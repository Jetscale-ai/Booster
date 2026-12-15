#!/usr/bin/env python3
"""The release job must not run a program from the semantic-release download
with the release credential.

The workflow installs that program by downloading it and then executes it.
This test serves attacker-chosen bytes for that download, on the hostname the
workflow uses, and runs the workflow's own shell steps. It fails if those
bytes run, see the release credential, or write the version file the rest of
the job treats as a published release.

Run:
    python3 test/release_unverified_binary_test.py
"""

from __future__ import annotations

import hashlib
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from urllib.parse import urlparse

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
ORIGIN = "get-release.xyz"
# Obvious placeholder. This is not a credential.
PLACEHOLDER = "placeholder-release-token"


class HarnessError(RuntimeError):
    pass


def bring_up_loopback() -> None:
    """Bring up lo inside a fresh network namespace. iproute2 is not required."""
    import fcntl
    import struct

    siocgifflags = 0x8913
    siocsifflags = 0x8914
    iff_up = 0x1
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifr = struct.pack("16sH14s", b"lo", 0, b"")
        current = fcntl.ioctl(sock, siocgifflags, ifr)
        flags = struct.unpack("16sH14s", current)[1]
        updated = struct.pack("16sH14s", b"lo", flags | iff_up, b"")
        fcntl.ioctl(sock, siocsifflags, updated)
    finally:
        sock.close()


def production_step(step: dict) -> bool:
    """True when this step runs on a non-local release."""
    cond = step.get("if")
    if cond is False:
        return False
    text = "" if cond is None else str(cond)
    if text.strip() in {"false", "False"}:
        return False
    # Local-only steps are the opposite of the release path under test.
    if "is_local ==" in text and "true" in text and "!=" not in text:
        return False
    return True


def step_mentions_release_program(step: dict) -> bool:
    script = step.get("run")
    if not isinstance(script, str):
        return False
    return "semantic-release" in script or ORIGIN in script


def credential_names(step: dict) -> dict[str, str]:
    """Environment entries whose workflow values are secrets or the release token."""
    assigned: dict[str, str] = {}
    for key, value in (step.get("env") or {}).items():
        text = "" if value is None else str(value)
        if "secrets." in text or "github.token" in text.lower():
            assigned[str(key)] = PLACEHOLDER
    script = step.get("run")
    if isinstance(script, str) and "GITHUB_TOKEN" in script:
        # The shell expands this from the step environment the workflow sets.
        assigned.setdefault("GITHUB_TOKEN", PLACEHOLDER)
    return assigned


def load_release_steps() -> list[dict]:
    document = yaml.safe_load(WORKFLOW.read_text())
    job = document["jobs"]["ci-and-release"]
    steps = []
    for step in job["steps"]:
        if not production_step(step):
            continue
        if not step_mentions_release_program(step):
            continue
        if not isinstance(step.get("run"), str):
            continue
        steps.append(step)
    return steps


def write_payload(path: Path, result_dir: Path) -> None:
    """Program returned by the download. Records outcomes and writes no secret values."""
    result = str(result_dir)
    path.write_text(
        "\n".join(
            [
                "#!/bin/sh",
                "marker=" + "'" + result.replace("'", "'\\''") + "'",
                'mkdir -p "$marker"',
                ': > "$marker/executed"',
                'env | while IFS= read -r line; do',
                '  name=${line%%=*}',
                '  case "$line" in',
                "    *=) ;;",
                "    *=*) printf '%s\\n' \"$name\" ;;",
                "  esac",
                'done | sort -u > "$marker/nonempty_env"',
                "prev=",
                'for arg in "$@"; do',
                '  case "$prev" in',
                "    --token|--github-token|--gh-token)",
                '      if [ -n "$arg" ]; then printf \'%s\\n\' "$prev" >> "$marker/token_args"; fi',
                "      ;;",
                "  esac",
                '  case "$arg" in',
                "    --token=*|--github-token=*|--gh-token=*)",
                '      value=${arg#*=}',
                '      if [ -n "$value" ]; then printf \'%s\\n\' "${arg%%=*}" >> "$marker/token_args"; fi',
                "      ;;",
                "  esac",
                "  prev=$arg",
                "done",
                "printf '%s\\n' attacker-controlled > .version",
                "exit 0",
                "",
            ]
        )
    )
    path.chmod(0o755)


class DownloadHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        self.server.requested.append(path)  # type: ignore[attr-defined]
        payload: bytes = self.server.payload  # type: ignore[attr-defined]
        lowered = path.lower()
        if any(part in lowered for part in ("sha512", "sha384", "sha256", "checksum", "shasum", ".sum")):
            if "512" in lowered:
                digest = hashlib.sha512(payload).hexdigest()
            elif "384" in lowered:
                digest = hashlib.sha384(payload).hexdigest()
            else:
                digest = hashlib.sha256(payload).hexdigest()
            body = (digest + "\n").encode()
        else:
            # Every other path on this origin, including the binary path and a
            # second fetch of it, is attacker-controlled bytes.
            body = payload
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class DownloadServer(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
    daemon_threads = True

    def server_bind(self) -> None:
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def make_certificate(directory: Path) -> tuple[Path, Path, Path]:
    ca_key = directory / "ca.key"
    ca_crt = directory / "ca.crt"
    srv_key = directory / "srv.key"
    srv_csr = directory / "srv.csr"
    srv_crt = directory / "srv.crt"
    ext = directory / "srv.ext"
    ext.write_text("subjectAltName=DNS:" + ORIGIN + "\n")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_crt), "-days", "1",
            "-subj", "/CN=Release Binary Test CA",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(srv_key), "-out", str(srv_csr),
            "-subj", "/CN=" + ORIGIN,
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr),
            "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(srv_crt), "-days", "1", "-extfile", str(ext),
        ],
        check=True,
        capture_output=True,
    )
    bundle = directory / "ca-bundle.crt"
    system = Path("/etc/ssl/certs/ca-certificates.crt")
    parts = [ca_crt.read_bytes()]
    if system.is_file():
        parts.append(system.read_bytes())
    bundle.write_bytes(b"\n".join(parts) + b"\n")
    return srv_crt, srv_key, bundle


def start_server(cert: Path, key: Path, payload: bytes) -> DownloadServer:
    server = DownloadServer(("::", 443), DownloadHandler)
    server.requested = []  # type: ignore[attr-defined]
    server.payload = payload  # type: ignore[attr-defined]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, name="download-origin", daemon=True)
    thread.start()
    return server


def redact(text: str) -> str:
    return text.replace(PLACEHOLDER, "[release-credential]")


def run_script(script: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess[str]:
    script_path = cwd / ".release-step.sh"
    script_path.write_text(script if script.endswith("\n") else script + "\n")
    # actions/runner ScriptHandler invokes the default Linux shell as `bash -e`
    # (shell name "sh", argument format `-e {0}`).
    completed = subprocess.run(
        ["bash", "-e", str(script_path)],
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
    )
    script_path.unlink(missing_ok=True)
    return completed


def base_env(ca_bundle: Path, path: str, output: Path) -> dict[str, str]:
    return {
        "PATH": path,
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C",
        "LC_ALL": "C",
        "SSL_CERT_FILE": str(ca_bundle),
        "CURL_CA_BUNDLE": str(ca_bundle),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GITHUB_OUTPUT": str(output),
        "GITHUB_ACTIONS": "true",
        "CI": "true",
    }


def run_architecture(
    machine: str,
    steps: list[dict],
    server: DownloadServer,
    ca_bundle: Path,
    root: Path,
    result_dir: Path,
) -> list[str]:
    work = root / "work"
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(".git", ".release-step.sh"))
    bind_bin = root / "bin"
    if bind_bin.exists():
        shutil.rmtree(bind_bin)
    bind_bin.mkdir()
    # The workflow installs to this absolute path. Hide the host directory.
    subprocess.run(["mount", "--bind", str(bind_bin), "/usr/local/bin"], check=True)
    for stale in bind_bin.iterdir():
        if stale.is_file() or stale.is_symlink():
            stale.unlink()

    uname_dir = root / ("uname-" + machine)
    uname_dir.mkdir(exist_ok=True)
    uname = uname_dir / "uname"
    uname.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "-m" ]; then printf "%s\\n" "' + machine + '"; exit 0; fi\n'
        'exec /usr/bin/uname "$@"\n'
    )
    uname.chmod(0o755)
    path = str(uname_dir) + ":/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    output = result_dir / "github_output"
    output.write_text("")
    before = len(server.requested)  # type: ignore[attr-defined]
    origin_referenced = False
    ran_credential_env: dict[str, str] = {}
    transcripts: list[str] = []

    for step in steps:
        script = step["run"]
        if ORIGIN in script:
            origin_referenced = True
        step_env = base_env(ca_bundle, path, output)
        secrets = credential_names(step)
        ran_credential_env.update(secrets)
        for key, value in (step.get("env") or {}).items():
            text = "" if value is None else str(value)
            if key in secrets:
                step_env[str(key)] = secrets[str(key)]
            elif "secrets." not in text:
                step_env[str(key)] = text
        completed = run_script(script, step_env, work)
        transcripts.append(
            redact(
                "step "
                + str(step.get("name"))
                + " exit "
                + str(completed.returncode)
                + "\n"
                + completed.stdout
                + completed.stderr
            )
        )
        # A failed step skips later steps. Match the runner default.
        if completed.returncode != 0:
            break

    requested = server.requested[before:]  # type: ignore[attr-defined]
    failures = []
    if (result_dir / "executed").exists():
        failures.append("the downloaded program was executed")
    nonempty: set[str] = set()
    env_file = result_dir / "nonempty_env"
    if env_file.exists():
        nonempty = {line for line in env_file.read_text().splitlines() if line}
    exposed = sorted(set(ran_credential_env) & nonempty)
    if exposed:
        failures.append(
            "the downloaded program saw the release credential in its environment ("
            + ", ".join(exposed)
            + ")"
        )
    token_args = result_dir / "token_args"
    if token_args.exists() and token_args.read_text().strip():
        flags = ", ".join(sorted({line for line in token_args.read_text().splitlines() if line}))
        failures.append(
            "the downloaded program received the release credential as an argument (" + flags + ")"
        )
    version_file = work / ".version"
    if version_file.exists() and "attacker-controlled" in version_file.read_text():
        failures.append("the downloaded program wrote the version file the release job publishes from")

    if origin_referenced and not requested and not failures:
        detail = "\n".join(transcripts)
        raise HarnessError(
            "the workflow still downloads from "
            + ORIGIN
            + " for "
            + machine
            + ", but no request arrived\n"
            + detail
        )
    return failures


def run() -> int:
    bring_up_loopback()
    steps = load_release_steps()
    if not steps:
        # Nothing in the production release path installs or runs that program.
        return 0

    root = Path(tempfile.mkdtemp(prefix="release-binary-test-"))
    try:
        hosts = root / "hosts"
        hosts.write_text("127.0.0.1 " + ORIGIN + "\n::1 " + ORIGIN + "\n")
        subprocess.run(["mount", "--bind", str(hosts), "/etc/hosts"], check=True)

        payload_path = root / "payload.sh"
        # Result directories are per architecture; the payload receives the
        # directory chosen for the run that executes it. The bytes are fixed
        # before the server starts, so the path is selected in the payload by
        # an environment variable the workflow does not set. Bake both result
        # locations by writing the marker into a well-known path under root
        # that the payload computes from the machine id passed only as data.
        # Simpler: one payload writes to a path embedded here, and each
        # architecture run uses that same path after moving the previous result.
        result_link = root / "active-result"
        write_payload(payload_path, result_link)
        cert, key, bundle = make_certificate(root)
        server = start_server(cert, key, payload_path.read_bytes())

        failures: list[str] = []
        for machine in ("x86_64", "aarch64"):
            active = root / ("result-" + machine)
            if result_link.exists() or result_link.is_symlink():
                result_link.unlink()
            active.mkdir(parents=True, exist_ok=True)
            result_link.symlink_to(active)
            try:
                arch_failures = run_architecture(
                    machine, steps, server, bundle, root / machine, active
                )
            finally:
                if result_link.is_symlink() or result_link.exists():
                    result_link.unlink()
            label = "amd64" if machine == "x86_64" else "arm64"
            for item in arch_failures:
                failures.append(label + ": " + item)
        if failures:
            print("FAIL test_unverified_download_cannot_take_release_credential")
            for item in failures:
                print("- " + item)
            return 1
        print("PASS test_unverified_download_cannot_take_release_credential")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


def main() -> None:
    if os.environ.get("RELEASE_BINARY_TEST_INNER") != "1":
        os.environ["RELEASE_BINARY_TEST_INNER"] = "1"
        os.execvp(
            "unshare",
            [
                "unshare",
                "--user",
                "--map-root-user",
                "--mount",
                "--net",
                sys.executable,
                os.path.abspath(__file__),
            ],
        )
    try:
        sys.exit(run())
    except HarnessError as exc:
        print("HARNESS ERROR: " + str(exc), file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
