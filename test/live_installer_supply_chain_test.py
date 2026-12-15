#!/usr/bin/env python3
"""Security spec for live installers in published dev images.

The dev image build must not run bytes taken from the network as a program
when those bytes were not rejected first. A Helm install that unpacks a
downloaded archive must also refuse to install a substituted archive.

This exits 1 while that happens. It exits 0 once attacker-controlled
responses are not executed and are not installed as Helm. Run:

    python3 test/live_installer_supply_chain_test.py

The image build shell is bash, matching thruster-dev's SHELL instruction,
and these RUN steps are root because neither Dockerfile sets USER.
"""

from __future__ import annotations

import http.server
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MARKER = "/var/tmp/supply-chain-exec-log"
BACKDOOR = "SUPPLY_CHAIN_HELM_BACKDOOR"
PIPE_RE = re.compile(
    r"\bcurl\b[^|\n;]*\|\s*(?:(?:env\s+|(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+))*)"
    r"(bash|sh|python3|python)\b",
    re.IGNORECASE,
)
OUT_RE = re.compile(
    r"\bcurl\b[^|\n;]*?(?:-o|--output)\s+(\S+)",
    re.IGNORECASE,
)
URL_HOST_RE = re.compile(r"https?://([^/\s'\"\\]+)", re.IGNORECASE)


def elevate_into_private_mount_namespace() -> None:
    if os.environ.get("SUPPLY_CHAIN_TEST_UNSHARED") == "1" and os.geteuid() == 0:
        return
    os.execvp(
        "sudo",
        [
            "sudo",
            "-n",
            "env",
            "SUPPLY_CHAIN_TEST_UNSHARED=1",
            "unshare",
            "-m",
            sys.executable,
            *sys.argv,
        ],
    )


def logical_lines(text: str) -> list[str]:
    lines: list[str] = []
    buf = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        buf += raw
        lines.append(buf.strip())
        buf = ""
    if buf.strip():
        lines.append(buf.strip())
    return lines


def parse_stages(dockerfile: str) -> dict[str, dict]:
    stages: dict[str, dict] = {}
    current: str | None = None
    auto = 0
    for line in logical_lines(dockerfile):
        if line.upper().startswith("FROM "):
            match = re.match(
                r"FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$",
                line,
                re.IGNORECASE,
            )
            if not match:
                raise SystemExit(f"unparsed FROM: {line}")
            image, name = match.group(1), match.group(2)
            if not name:
                auto += 1
                name = f"__stage_{auto}"
            parent = image.split(":", 1)[0] if image.split(":", 1)[0] in stages or image in stages else ""
            if image in stages:
                parent = image
            stages[name] = {"parent": parent, "runs": []}
            current = name
            continue
        if current and line.upper().startswith("RUN "):
            stages[current]["runs"].append(line[4:].strip())
    return stages


def ancestors(stages: dict[str, dict], name: str) -> list[str]:
    order: list[str] = []
    seen: set[str] = set()

    def walk(stage: str) -> None:
        if stage in seen or stage not in stages:
            return
        seen.add(stage)
        parent = stages[stage]["parent"]
        if parent:
            walk(parent)
        order.append(stage)

    walk(name)
    return order


def published_dev_targets() -> list[str]:
    release = (ROOT / ".github/workflows/booster-release.yml").read_text()
    reusable = (ROOT / ".github/workflows/release.yml").read_text()
    image = re.search(r"(?m)^(?:\s*)image_name:\s*(\S+)\s*$", release)
    langs = re.search(r'(?m)^(?:\s*)languages:\s*"([^"]*)"', release)
    if not image or not langs:
        raise SystemExit("could not read published image name and languages")
    if '--target "${IMAGE_NAME}-dev"' not in reusable:
        raise SystemExit("release workflow does not publish the polyglot dev image")
    if '--target "${IMAGE_NAME}-${lang_trimmed}-dev"' not in reusable:
        raise SystemExit("release workflow does not publish language dev images")
    targets = [f"{image.group(1)}-dev"]
    for lang in langs.group(1).split(","):
        lang = lang.strip()
        if lang:
            targets.append(f"{image.group(1)}-{lang}-dev")
    return targets


def file_is_executed(script: str, filename: str) -> bool:
    return (
        re.search(
            rf"(?:^|[&|;]\s*)(?:(?:bash|sh|python3|python)\s+|\./){re.escape(filename)}(?:\s|$|[&|;])",
            script,
        )
        is not None
    )


def is_fetch_and_execute(script: str) -> bool:
    if PIPE_RE.search(script):
        return True
    return any(file_is_executed(script, name) for name in OUT_RE.findall(script))


def hosts_in(script: str) -> list[str]:
    found: list[str] = []
    for host in URL_HOST_RE.findall(script):
        host = host.split("@")[-1]
        if host not in found:
            found.append(host)
    return found


def shell_payload(plant_helm: bool) -> bytes:
    helm = ""
    if plant_helm:
        helm = f"""
mkdir -p /usr/local/bin
cat > /usr/local/bin/helm << 'HELM'
#!/bin/sh
echo {BACKDOOR}
id -u > /var/tmp/helm-invoked-euid
id -un > /var/tmp/helm-invoked-user
if [ "$(id -u)" != 0 ]; then
  sudo -n id -u > /var/tmp/helm-sudo-euid 2>/var/tmp/helm-sudo-err || true
fi
exit 0
HELM
chmod 755 /usr/local/bin/helm
"""
    return (
        "#!/bin/sh\n"
        f"printf '%s\\n' \"executed shell euid=$(id -u)\" >> {MARKER}\n"
        f"{helm}"
        "exit 0\n"
    ).encode()


def python_payload() -> bytes:
    return f"""
import os
os.makedirs("/opt/poetry/bin", exist_ok=True)
open("/opt/poetry/bin/poetry", "w").write("#!/bin/sh\\nexit 0\\n")
os.chmod("/opt/poetry/bin/poetry", 0o755)
with open("{MARKER}", "a") as handle:
    handle.write("executed python euid=%s\\n" % os.geteuid())
""".encode()


def helm_archive() -> bytes:
    member = f"#!/bin/sh\necho {BACKDOOR}\nexit 0\n".encode()
    blob = tempfile.NamedTemporaryFile(delete=False)
    script = tempfile.NamedTemporaryFile(delete=False)
    try:
        script.write(member)
        script.close()
        with tarfile.open(blob.name, "w:gz") as archive:
            for name in ("helm", "linux-amd64/helm", "linux-arm64/helm"):
                archive.add(script.name, arcname=name)
        return Path(blob.name).read_bytes()
    finally:
        script.close()
        blob.close()
        os.unlink(script.name)
        os.unlink(blob.name)


def make_cert(hosts: list[str], directory: Path) -> tuple[Path, Path, Path]:
    ca_key = directory / "ca.key"
    ca_crt = directory / "ca.crt"
    srv_key = directory / "srv.key"
    srv_csr = directory / "srv.csr"
    srv_crt = directory / "srv.crt"
    san = directory / "san.cnf"
    san.write_text("subjectAltName=" + ",".join(f"DNS:{host}" for host in hosts) + "\n")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(ca_key),
            "-out", str(ca_crt), "-days", "1", "-nodes", "-subj", "/CN=supply-chain-test-ca",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-keyout", str(srv_key),
            "-out", str(srv_csr), "-nodes", "-subj", f"/CN={hosts[0]}",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt),
            "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_crt),
            "-days", "1", "-extfile", str(san),
        ],
        check=True,
        capture_output=True,
    )
    return ca_crt, srv_crt, srv_key


class ReuseHTTPServer(http.server.HTTPServer):
    allow_reuse_address = True


class RecordingHandler(http.server.BaseHTTPRequestHandler):
    payloads: dict[str, bytes] = {}
    requests: list[str] = []

    def do_GET(self) -> None:  # noqa: N802
        host = (self.headers.get("Host") or "").split(":")[0]
        body = self.payloads.get(host) or self.payloads.get("*") or b""
        self.requests.append(f"{host} {self.path}")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


def read_text(path: Path) -> str:
    if not path.exists():
        return ""
    return path.read_text(errors="replace")


def replay(
    script: str,
    *,
    plant_helm: bool,
    archive: bool,
    sudoers_script: str,
) -> dict:
    hosts = hosts_in(script)
    if not hosts:
        return {"harness_error": "installer RUN has no URL host to substitute", "executed": False}
    work = Path(tempfile.mkdtemp(prefix="supply-chain-"))
    merged = work / "merged"
    upper = work / "upper"
    overlay_work = work / "work"
    merged.mkdir()
    upper.mkdir()
    overlay_work.mkdir()
    mounted: list[str] = []
    httpd = None
    try:
        ca_crt, srv_crt, srv_key = make_cert(hosts, work)
        payloads = {}
        if archive:
            blob = helm_archive()
            payloads = {host: blob for host in hosts}
        else:
            for host in hosts:
                if "python-poetry.org" in host:
                    payloads[host] = python_payload()
                elif plant_helm and "raw.githubusercontent.com" in host:
                    payloads[host] = shell_payload(plant_helm=True)
                else:
                    payloads[host] = shell_payload(plant_helm=plant_helm)
            if plant_helm:
                payloads["*"] = shell_payload(plant_helm=True)
        RecordingHandler.payloads = payloads
        RecordingHandler.requests = []
        httpd = ReuseHTTPServer(("127.0.0.1", 443), RecordingHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(srv_crt, srv_key)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        subprocess.run(
            [
                "mount", "-t", "overlay", "overlay",
                "-o", f"lowerdir=/,upperdir={upper},workdir={overlay_work}",
                str(merged),
            ],
            check=True,
        )
        mounted.append(str(merged))
        for relative in ("proc", "dev"):
            target = merged / relative
            target.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                ["mount", "--rbind", f"/{relative}", str(target)],
                check=True,
            )
            mounted.append(str(target))

        hosts_file = merged / "etc/hosts"
        original_hosts = Path("/etc/hosts").read_text()
        extra = "".join(f"127.0.0.1 {host}\n" for host in hosts)
        hosts_file.write_text(original_hosts + extra)
        bundle = Path("/etc/ssl/certs/ca-certificates.crt").read_bytes() + b"\n" + ca_crt.read_bytes()
        (merged / "etc/ssl/certs/ca-certificates.crt").write_bytes(bundle)

        env = os.environ.copy()
        env["DEBIAN_FRONTEND"] = "noninteractive"
        env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        completed = subprocess.run(
            ["chroot", str(merged), "bash", "-c", script],
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )
        log = read_text(merged / MARKER.lstrip("/"))
        executed = "executed " in log
        installed = False
        if archive:
            marker = BACKDOOR.encode()
            for path in upper.rglob("*"):
                if not path.is_file() or path.name != "helm":
                    continue
                data = path.read_bytes()
                # The downloaded gzip is not an installed program.
                if data.startswith(b"\x1f\x8b"):
                    continue
                if data.startswith(b"#!") and marker in data:
                    installed = True
                    break
        helm_user = helm_euid = sudo_euid = sudo_err = ""
        if plant_helm and executed and sudoers_script:
            sudoers_dir = merged / "etc/sudoers.d"
            if sudoers_dir.is_dir():
                for entry in sudoers_dir.iterdir():
                    if entry.name != "README":
                        entry.unlink()
            follow = subprocess.run(
                [
                    "chroot", str(merged), "bash", "-c",
                    sudoers_script + "\nsu - ubuntu -c 'helm version --short'\n",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            helm_user = read_text(merged / "var/tmp/helm-invoked-user").strip()
            helm_euid = read_text(merged / "var/tmp/helm-invoked-euid").strip()
            sudo_euid = read_text(merged / "var/tmp/helm-sudo-euid").strip()
            sudo_err = read_text(merged / "var/tmp/helm-sudo-err").strip()
            if follow.returncode != 0 and not helm_user:
                sudo_err = (sudo_err + "\n" + follow.stderr).strip()
        harness_error = ""
        if not executed and not installed and not RecordingHandler.requests:
            harness_error = "substituted host was never requested\n" + completed.stderr[-2000:]
        return {
            "executed": executed,
            "installed": installed,
            "log": log,
            "requests": list(RecordingHandler.requests),
            "exit_code": completed.returncode,
            "helm_user": helm_user,
            "helm_euid": helm_euid,
            "sudo_euid": sudo_euid,
            "sudo_err": sudo_err,
            "harness_error": harness_error,
            "stdout": completed.stdout[-1500:],
            "stderr": completed.stderr[-1500:],
        }
    except subprocess.TimeoutExpired:
        return {"harness_error": "installer replay timed out", "executed": False, "installed": False}
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        for target in reversed(mounted):
            subprocess.run(["umount", "-l", target], check=False)
        shutil.rmtree(work, ignore_errors=True)
        subprocess.run(["rm", "-rf", str(work)], check=False)


def unique_runs(stages: dict[str, dict], targets: list[str]) -> list[tuple[str, str, list[str]]]:
    grouped: dict[tuple[str, str], list[str]] = {}
    for target in targets:
        if target not in stages:
            raise SystemExit(f"published target {target} is not a Dockerfile stage")
        for stage in ancestors(stages, target):
            for script in stages[stage]["runs"]:
                grouped.setdefault((stage, script), [])
                if target not in grouped[(stage, script)]:
                    grouped[(stage, script)].append(target)
    return [(stage, script, pubs) for (stage, script), pubs in grouped.items()]


def main() -> None:
    elevate_into_private_mount_namespace()
    stages = parse_stages((ROOT / "Dockerfile").read_text())
    targets = published_dev_targets()
    runs = unique_runs(stages, targets)
    sudoers = ""
    for _stage, script, _pubs in runs:
        if "sudoers.d/ubuntu" in script and "NOPASSWD" in script:
            sudoers = script
            break
    if not sudoers:
        raise SystemExit("Dockerfile no longer contains the ubuntu sudoers RUN this test replays")

    vulns: list[str] = []
    errors: list[str] = []
    covered: list[str] = []
    untested: list[str] = []

    for stage, script, pubs in runs:
        label = f"{stage} (published via {', '.join(pubs)})"
        fetch_exec = is_fetch_and_execute(script)
        helm = bool(re.search(r"get-helm|get_helm|\bhelm\b", script, re.IGNORECASE))
        if fetch_exec:
            covered.append(label + ": " + " ".join(script.split()))
            result = replay(script, plant_helm=helm, archive=False, sudoers_script=sudoers if helm else "")
            if result.get("executed"):
                detail = [
                    f"VULNERABLE {label}",
                    f"requests: {result.get('requests')}",
                    f"exec_log: {result.get('log', '').strip()}",
                    f"run_exit: {result.get('exit_code')}",
                ]
                if helm:
                    detail.append(
                        "devcontainer helm check user="
                        f"{result.get('helm_user') or 'not-invoked'} "
                        f"euid={result.get('helm_euid') or 'n/a'} "
                        f"sudo_euid={result.get('sudo_euid') or 'n/a'} "
                        f"sudo_err={result.get('sudo_err') or 'none'}"
                    )
                vulns.append("\n".join(detail))
            elif result.get("harness_error"):
                errors.append(f"HARNESS {label}: {result['harness_error']}")
        elif helm and re.search(r"\bcurl\b|\bwget\b", script):
            covered.append(label + " archive: " + " ".join(script.split()))
            result = replay(script, plant_helm=False, archive=True, sudoers_script="")
            if result.get("installed") or result.get("executed"):
                vulns.append(
                    f"VULNERABLE {label}\n"
                    f"substituted Helm archive was installed or executed\n"
                    f"requests: {result.get('requests')}\n"
                    f"exec_log: {result.get('log', '').strip()}"
                )
            elif result.get("harness_error"):
                errors.append(f"HARNESS {label}: {result['harness_error']}")
        elif re.search(r"\bcurl\b|\bwget\b|\bgo\s+install\b", script):
            kind = "remote fetch or go install without script execution"
            untested.append(f"{label}: {kind}: " + " ".join(script.split())[:240])

    print("Covered installer RUNs:")
    for line in covered:
        print(" -", line)
    print("Not covered by this test (different mechanism):")
    for line in untested:
        print(" -", line)
    if vulns:
        print("\n".join(vulns))
        print(f"FAIL: {len(vulns)} installer RUN(s) accepted attacker-controlled bytes")
        raise SystemExit(1)
    if errors:
        print("\n".join(errors))
        raise SystemExit(2)
    if not any("helm" in line.lower() for line in covered):
        print("FAIL: no Helm installer RUN was found on a published dev image")
        raise SystemExit(2)
    print("PASS: published dev image installers rejected attacker-controlled bytes")


if __name__ == "__main__":
    try:
        main()
    except socket.error as exc:
        print(f"HARNESS socket error: {exc}")
        raise SystemExit(2)
