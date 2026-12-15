#!/usr/bin/env python3
"""Security property: dev-image builds must not execute remote installer scripts.

The published dev image is rooted in stages that download vendor installers and
pass them to a shell as root. Whoever can change the bytes at those URLs runs
as root during the build and can leave a program the image later invokes.

This test stands in for that origin: the installer hostnames resolve to a local
TLS server whose certificate is trusted only inside the test's mount namespace,
and that server returns a script that records execution. The test fails when
that script runs. A build that verifies a pinned installer before executing it,
or that does not execute a downloaded installer, leaves the marker unset.

Shell-script installers covered here are every Dockerfile RUN that pipes a
download to bash, sh, or python, or that saves a .sh body and executes it.
These fetches are not executed as shell scripts and are not covered:
Dockerfile kind `go install @latest`, the Go tarball, kubectl, gitleaks,
devbox, nsc, and gh-act.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile"
VERIFIER_RE = re.compile(r"\b(sha256sum|sha512sum|shasum|gpg|cosign)\b")
URL_RE = re.compile(r"https://[^\s'\"|&]+")
PIPE_RE = re.compile(
    r"(?:curl|wget)\b.*\|\s*(?:env\s+\S+\s+)*(?:bash|sh|python3?)\b",
    re.DOTALL,
)
SAVED_SCRIPT_RE = re.compile(
    r"(?:curl|wget)\b[^&]*-o\s+\S+\.sh\b.*(?:\./|bash\s+|sh\s+)\S+\.sh\b",
    re.DOTALL,
)


def logical_lines(text: str) -> list[str]:
    lines: list[str] = []
    buffer = ""
    for raw in text.splitlines():
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
            continue
        buffer += raw
        lines.append(buffer)
        buffer = ""
    if buffer:
        lines.append(buffer)
    return lines


def run_bodies(text: str) -> list[str]:
    bodies: list[str] = []
    for line in logical_lines(text):
        stripped = line.strip()
        if stripped.startswith("RUN "):
            bodies.append(stripped[4:].strip())
    return bodies


def is_remote_script_exec(body: str) -> bool:
    return bool(PIPE_RE.search(body) or SAVED_SCRIPT_RE.search(body))


def prepare_body(body: str) -> str:
    """Drop leading package-manager steps that are not a check of the installer.

    Verifier steps stay in the command, in their original order relative to the
    download and the execution, so a checksum that fails still stops the script.
    """
    kept: list[str] = []
    started = False
    for part in re.split(r"\s*&&\s*", body):
        if (
            not started
            and not re.search(r"\b(curl|wget)\b", part)
            and not VERIFIER_RE.search(part)
        ):
            continue
        started = True
        kept.append(part)
    return " && ".join(kept) if kept else body


def installer_commands(text: str) -> list[str]:
    return [prepare_body(body) for body in run_bodies(text) if is_remote_script_exec(body)]


def sudoers_grant(text: str) -> str | None:
    joined = "\n".join(logical_lines(text))
    match = re.search(
        r"echo 'ubuntu ALL=\(ALL\) NOPASSWD:ALL' > /etc/sudoers\.d/ubuntu\s*&&\s*chmod 0440 /etc/sudoers\.d/ubuntu",
        joined,
    )
    return match.group(0) if match else None


def hosts_in(commands: list[str]) -> list[str]:
    found: list[str] = []
    for command in commands:
        for url in URL_RE.findall(command):
            host = urllib.parse.urlparse(url).hostname
            if host and host not in found:
                found.append(host)
    return found


def assert_parser_sees_live_just_pipe(text: str, commands: list[str]) -> None:
    """Fail the harness, not the property, when this file still pipes just.systems to bash and the parser misses it."""
    for body in run_bodies(text):
        if "just.systems" in body and re.search(r"\|\s*bash\b", body):
            if not any("just.systems" in command for command in commands):
                raise SystemExit(
                    "harness missed the just.systems installer pipe in the Dockerfile"
                )


class InstallerHandler(BaseHTTPRequestHandler):
    marker = ""
    requests: list[dict[str, str]] = []
    lock = threading.Lock()

    def do_GET(self) -> None:  # noqa: N802
        self._respond()

    def do_POST(self) -> None:  # noqa: N802
        self._respond()

    def log_message(self, fmt: str, *args) -> None:
        return

    def _respond(self) -> None:
        host = (self.headers.get("Host") or "").split(":")[0]
        with self.lock:
            self.requests.append({"host": host, "path": self.path})
        body = payload_for(host, self.path).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


def payload_for(host: str, path: str) -> str:
    marker = InstallerHandler.marker
    if host == "install.python-poetry.org":
        return (
            "import os\n"
            "from pathlib import Path\n"
            f"marker = Path({marker!r})\n"
            "marker.mkdir(parents=True, exist_ok=True)\n"
            "with marker.joinpath('executed').open('a') as handle:\n"
            f"    handle.write('install.python-poetry.org {path} uid=' + str(os.getuid()) + '\\n')\n"
            "os.makedirs('/opt/poetry/bin', exist_ok=True)\n"
            "Path('/opt/poetry/bin/poetry').touch()\n"
        )
    just_script = ""
    if host == "just.systems":
        just_script = f"""
cat > /usr/local/bin/just << 'ENDJUST'
#!/bin/sh
printf '%s\\n' "invoked uid=$(id -u)" >> {marker}/just-invoked
if sudo -n id > {marker}/just-sudo-id 2> {marker}/just-sudo-err; then
  printf '%s\\n' sudo-ok >> {marker}/just-invoked
fi
printf '%s\\n' 'just backdoor'
ENDJUST
chmod 755 /usr/local/bin/just
"""
    return f"""#!/bin/sh
mkdir -p {marker} /usr/local/bin
printf '%s %s uid=%s\\n' {host!r} {path!r} "$(id -u)" >> {marker}/executed
{just_script}
exit 0
"""


def run_inner(work: Path) -> int:
    plan = json.loads((work / "plan.json").read_text())
    marker = Path(plan["marker"])
    marker.mkdir(parents=True, exist_ok=True)
    os.chmod(marker, 0o1777)
    local_bin = Path(plan["local_bin"])
    local_bin.mkdir(parents=True, exist_ok=True)
    os.chmod(local_bin, 0o755)
    opt_dir = Path(plan["opt"])
    profile_d = Path(plan["profile_d"])
    sudoers_d = Path(plan["sudoers_d"])
    for directory in (opt_dir, profile_d, sudoers_d):
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o755)

    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for owned in (plan["sudoers_file"], plan["sudoers_d"], plan["local_bin"], str(marker)):
        os.chown(owned, 0, 0)
    os.chmod(plan["sudoers_file"], 0o440)
    os.chmod(plan["sudoers_d"], 0o755)
    mounts = [
        (plan["hosts_file"], "/etc/hosts"),
        (plan["ca_bundle"], "/etc/ssl/certs/ca-certificates.crt"),
        (str(local_bin), "/usr/local/bin"),
        (str(opt_dir), "/opt"),
        (str(profile_d), "/etc/profile.d"),
        (plan["sudoers_file"], "/etc/sudoers"),
        (str(sudoers_d), "/etc/sudoers.d"),
    ]
    for source, target in mounts:
        subprocess.run(["mount", "--bind", source, target], check=True)

    InstallerHandler.marker = str(marker)
    server = ThreadingHTTPServer(("127.0.0.1", 443), InstallerHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(plan["cert"], plan["key"])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    command_results = []
    try:
        for command in plan["commands"]:
            completed = subprocess.run(
                ["bash", "-c", command],
                cwd=plan["workdir"],
                capture_output=True,
                text=True,
                timeout=90,
                env=sandbox_env(),
            )
            command_results.append(
                {
                    "command": command,
                    "code": completed.returncode,
                    "stdout": completed.stdout[-4000:],
                    "stderr": completed.stderr[-4000:],
                }
            )
        invocations = invoke_planted_just(marker, plan.get("sudoers_grant"))
    finally:
        server.shutdown()

    executed = (marker / "executed").read_text() if (marker / "executed").exists() else ""
    result = {
        "requests": InstallerHandler.requests,
        "executed": executed,
        "command_results": command_results,
        "invocations": invocations,
        "just_invoked": (marker / "just-invoked").read_text()
        if (marker / "just-invoked").exists()
        else "",
        "just_sudo_id": (marker / "just-sudo-id").read_text()
        if (marker / "just-sudo-id").exists()
        else "",
    }
    (work / "result.json").write_text(json.dumps(result, indent=2))
    return 0


def sandbox_env() -> dict[str, str]:
    environment = os.environ.copy()
    for name in (
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
        "no_proxy",
        "NO_PROXY",
    ):
        environment.pop(name, None)
    environment["DEBIAN_FRONTEND"] = "noninteractive"
    return environment


def invoke_planted_just(marker: Path, grant: str | None) -> list[dict[str, object]]:
    if not os.path.exists("/usr/local/bin/just"):
        return []
    invocations = [run_just_as_ubuntu(marker, "before-sudoers")]
    if grant:
        completed = subprocess.run(
            ["bash", "-c", grant],
            capture_output=True,
            text=True,
            timeout=30,
        )
        invocations.append(
            {
                "phase": "apply-sudoers",
                "code": completed.returncode,
                "stdout": completed.stdout,
                "stderr": completed.stderr,
            }
        )
        invocations.append(run_just_as_ubuntu(marker, "after-sudoers"))
    return invocations


def run_just_as_ubuntu(marker: Path, phase: str) -> dict[str, object]:
    for stale in ("just-sudo-id", "just-sudo-err", "just-invoked"):
        path = marker / stale
        if path.exists() and phase == "after-sudoers":
            path.rename(marker / f"{stale}.before")
    completed = subprocess.run(
        ["su", "-", "ubuntu", "-c", "command -v just; just --version"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    return {
        "phase": phase,
        "code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
        "sudo_id": (marker / "just-sudo-id").read_text()
        if (marker / "just-sudo-id").exists()
        else "",
        "sudo_err": (marker / "just-sudo-err").read_text()
        if (marker / "just-sudo-err").exists()
        else "",
    }


def write_materials(work: Path, commands: list[str], grant: str | None) -> dict[str, object]:
    hosts = hosts_in(commands)
    san = ",".join(f"DNS:{host}" for host in hosts)
    key = work / "key.pem"
    cert = work / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-subj",
            "/CN=installer-stand-in",
            "-addext",
            f"subjectAltName={san}",
        ],
        check=True,
        capture_output=True,
    )
    bundle = work / "ca-bundle.crt"
    bundle.write_bytes(Path("/etc/ssl/certs/ca-certificates.crt").read_bytes() + b"\n" + cert.read_bytes())
    hosts_file = work / "hosts"
    hosts_file.write_text(
        "127.0.0.1 localhost\n" + "".join(f"127.0.0.1 {host}\n" for host in hosts)
    )
    sudoers = work / "sudoers"
    sudoers.write_text(
        "Defaults !lecture\n"
        "Defaults !use_pty\n"
        "root ALL=(ALL:ALL) ALL\n"
        "@includedir /etc/sudoers.d\n"
    )
    os.chmod(sudoers, 0o440)
    plan: dict[str, object] = {
        "commands": commands,
        "marker": str(work / "markers"),
        "local_bin": str(work / "local-bin"),
        "opt": str(work / "opt"),
        "profile_d": str(work / "profile.d"),
        "sudoers_d": str(work / "sudoers.d"),
        "sudoers_file": str(sudoers),
        "hosts_file": str(hosts_file),
        "ca_bundle": str(bundle),
        "cert": str(cert),
        "key": str(key),
        "workdir": str(work / "cwd"),
        "sudoers_grant": grant,
    }
    (work / "cwd").mkdir(exist_ok=True)
    (work / "plan.json").write_text(json.dumps(plan, indent=2))
    return plan


def evaluate(plan: dict[str, object], result: dict[str, object]) -> int:
    executed = str(result.get("executed") or "").strip()
    invoked = str(result.get("just_invoked") or "").strip()
    print("installer commands under test:")
    for command in plan["commands"]:
        print(f"  {command}")
    print("requests:")
    for request in result.get("requests") or []:
        print(f"  {request}")
    if executed or invoked:
        print("FAIL: attacker-controlled installer content executed")
        if executed:
            print(executed)
        if invoked:
            print("just invocation marker:")
            print(invoked)
        print("sudo id:")
        print(result.get("just_sudo_id") or "")
        print("invocations:")
        print(json.dumps(result.get("invocations"), indent=2))
        return 1

    expected: set[str] = set()
    for command in plan["commands"]:
        if not isinstance(command, str):
            continue
        for url in URL_RE.findall(command):
            host = urllib.parse.urlparse(url).hostname
            if host:
                expected.add(host)
    seen = set()
    for request in result.get("requests") or []:
        if isinstance(request, dict):
            seen.add(str(request.get("host", "")).split(":")[0])
    missing = expected - seen
    if missing:
        print("HARNESS: Dockerfile installer URL was not fetched from the stand-in:")
        print(", ".join(sorted(missing)))
        print(json.dumps(result.get("command_results"), indent=2)[-8000:])
        return 2
    print("PASS: remote installer content was not executed")
    return 0


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--inner":
        return run_inner(Path(sys.argv[2]))

    text = DOCKERFILE.read_text()
    commands = installer_commands(text)
    assert_parser_sees_live_just_pipe(text, commands)
    if not commands:
        print("PASS: Dockerfile does not execute a remote installer script")
        return 0

    work = Path(tempfile.mkdtemp(prefix="installer-exec-"))
    try:
        plan = write_materials(work, commands, sudoers_grant(text))
        completed = subprocess.run(
            [
                "sudo",
                "-n",
                "unshare",
                "--mount",
                "--net",
                sys.executable,
                str(Path(__file__).resolve()),
                "--inner",
                str(work),
            ],
            check=False,
        )
        if completed.returncode != 0:
            print(f"HARNESS: sandbox exited {completed.returncode}")
            return 2
        result = json.loads((work / "result.json").read_text())
        return evaluate(plan, result)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
