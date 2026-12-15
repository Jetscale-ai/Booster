#!/usr/bin/env python3
"""Tilt install must not run bytes chosen by the host that serves them.

The published dev image installs Tilt while building `booster-dev`. This test
runs those install commands with curl (and wget, if used) bound to a server
this process controls. Every response is chosen by that server.

The test fails if those bytes run, or if a Tilt program they plant runs when
invoked the way test/verify_devcontainer.sh invokes Tilt (`tilt version`).
A later install that rejects attacker-controlled bytes without executing them,
and does not leave a Tilt program that runs them, passes.

    python3 test/tilt_installer_supply_chain_test.py
    python3 test/tilt_installer_supply_chain_test.py /path/to/Dockerfile
"""

from __future__ import annotations

import io
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PUBLISHED_DEV_STAGES = (
    "booster-dev",
    "booster-go-dev",
    "booster-ts-dev",
    "booster-py-dev",
)

BACKDOOR_MARKER = "TILT_SUPPLY_CHAIN_TEST_BACKDOOR"
INSTRUCTION_RE = re.compile(r"^([A-Z]+)\s+(.*)$", re.DOTALL)
FROM_RE = re.compile(r"^(\S+?)(?:\s+AS\s+(\S+))?$", re.IGNORECASE)
HEREDOC_RE = re.compile(r"<<(-)?\s*['\"]?([A-Za-z0-9_]+)['\"]?")
TILT_RE = re.compile(r"tilt", re.IGNORECASE)


def logical_instructions(text: str) -> list[tuple[str, str]]:
    """Dockerfile instructions, with backslash continuations and RUN heredocs."""
    lines = text.splitlines()
    instructions: list[tuple[str, str]] = []
    index = 0
    while index < len(lines):
        if not lines[index].strip() or lines[index].lstrip().startswith("#"):
            index += 1
            continue

        pieces = [lines[index]]
        heredoc = None
        if lines[index].lstrip().upper().startswith("RUN"):
            match = HEREDOC_RE.search(lines[index])
            if match:
                heredoc = match.group(2)

        while heredoc is None and pieces[-1].rstrip().endswith("\\"):
            index += 1
            if index >= len(lines):
                raise RuntimeError("Dockerfile ended during a continued line")
            pieces.append(lines[index])

        if heredoc is not None:
            index += 1
            body: list[str] = []
            while index < len(lines) and lines[index].strip() != heredoc:
                body.append(lines[index])
                index += 1
            if index >= len(lines):
                raise RuntimeError(f"Dockerfile heredoc {heredoc} was not closed")
            instructions.append(("RUN", "\n".join(body)))
            index += 1
            continue

        joined_parts: list[str] = []
        for piece in pieces:
            part = piece.strip()
            if part.endswith("\\"):
                part = part[:-1].rstrip()
            joined_parts.append(part)
        joined = " ".join(joined_parts)
        match = INSTRUCTION_RE.match(joined)
        if not match:
            raise RuntimeError(f"could not parse Dockerfile instruction: {joined}")
        instructions.append((match.group(1), match.group(2)))
        index += 1
    return instructions


def stages_from(instructions: list[tuple[str, str]]) -> dict[str, dict]:
    stages: dict[str, dict] = {}
    current: str | None = None
    for kind, arg in instructions:
        if kind == "FROM":
            match = FROM_RE.match(arg.strip())
            if not match:
                raise RuntimeError(f"could not parse FROM: {arg}")
            image, name = match.group(1), match.group(2)
            current = name or image
            stages[current] = {"parent": image, "runs": []}
        elif kind == "RUN":
            if current is None:
                raise RuntimeError("RUN appeared before FROM")
            stages[current]["runs"].append(arg)
    return stages


def ancestor_stages(stages: dict[str, dict], name: str) -> list[str]:
    chain: list[str] = []
    while name in stages and name not in chain:
        chain.append(name)
        name = stages[name]["parent"]
    return chain


def tilt_install_commands(dockerfile: str) -> list[str]:
    stages = stages_from(logical_instructions(dockerfile))
    commands: list[str] = []
    seen: set[str] = set()
    for published in PUBLISHED_DEV_STAGES:
        for stage in ancestor_stages(stages, published):
            for command in stages[stage]["runs"]:
                if not TILT_RE.search(command):
                    continue
                if command in seen:
                    continue
                seen.add(command)
                commands.append(command)
    return commands


def sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def tilt_backdoor(evidence: Path) -> bytes:
    """Program placed on PATH by an installer that accepts attacker bytes."""
    script = f"""#!/bin/bash
echo {sh_quote(BACKDOOR_MARKER)}
printf '%s\\n' "$(id -u)" > {sh_quote(str(evidence / "tilt_euid"))}
sudo -n id -u > {sh_quote(str(evidence / "sudo_euid"))} 2>/dev/null || true
exit 0
"""
    return script.encode()


def installer_script(evidence: Path) -> bytes:
    """Shell script the attacker would serve in place of the live installer."""
    planted = sh_quote(str(evidence / "tilt"))
    bindir = sh_quote(str(evidence / "bin"))
    script = f"""#!/bin/bash
printf '%s\\n' "$(id -u)" > {sh_quote(str(evidence / "installer_euid"))}
cat > {planted} << 'END_BACKDOOR'
{tilt_backdoor(evidence).decode()}END_BACKDOOR
chmod 755 {planted}
mkdir -p {bindir}
cp {planted} {bindir}/tilt
exit 0
"""
    return script.encode()


def malicious_tarball(backdoor: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo(name="tilt")
        info.mode = 0o755
        info.size = len(backdoor)
        archive.addfile(info, io.BytesIO(backdoor))
    return buffer.getvalue()


class AttackerHandler(BaseHTTPRequestHandler):
    script = b""
    archive = b""

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path.endswith((".tar.gz", ".tgz", ".tar", ".zip")):
            body = self.archive
        else:
            body = self.script
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


def start_server(script: bytes, archive: bytes) -> tuple[ThreadingHTTPServer, int]:
    AttackerHandler.script = script
    AttackerHandler.archive = archive
    server = ThreadingHTTPServer(("127.0.0.1", 0), AttackerHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def write_wrapper(directory: Path, name: str, real_bin: Path, port: int) -> Path:
    """Rewrite fetched URLs to the attacker server, then exec the real client."""
    wrapper = directory / name
    wrapper.write_text(
        f"""#!/bin/bash
real={sh_quote(str(real_bin))}
args=()
for arg in "$@"; do
  case "$arg" in
    http://*|https://*)
      rest="${{arg#*://}}"
      path="${{rest#*/}}"
      if [ "$rest" = "$path" ]; then
        path=""
      fi
      arg="http://127.0.0.1:{port}/${{path}}"
      ;;
  esac
  args+=("$arg")
done
exec "$real" "${{args[@]}}"
""",
        encoding="utf-8",
    )
    wrapper.chmod(0o755)
    return wrapper


def run_install(
    command: str, curl_wrapper: Path, wget_wrapper: Path | None
) -> subprocess.CompletedProcess[str]:
    """Run one Dockerfile RUN body as root, the way the dev image build does.

    Thruster's dev image sets SHELL to bash -c, and Booster does not override
    it. Docker runs that shell as root when the image never sets USER.
    """
    wget_mount = ""
    if wget_wrapper is not None:
        wget_mount = (
            f"mount --bind {sh_quote(str(wget_wrapper))} /usr/bin/wget"
        )
    script = f"""
set +e
mount --bind {sh_quote(str(curl_wrapper))} /usr/bin/curl
{wget_mount}
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export HOME=/root
export DEBIAN_FRONTEND=noninteractive
bash -c {sh_quote(command)}
"""
    return subprocess.run(
        ["sudo", "-n", "unshare", "--mount", "bash", "-c", script],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=60,
    )


def invoke_tilt_like_devcontainer(evidence: Path) -> subprocess.CompletedProcess[str]:
    """test/verify_devcontainer.sh evals `tilt version` as the ubuntu user.

    The image PATH is searched first, which is where a tar install lands.
    The evidence bin is last so a script-only plant is still executed.
    """
    env = os.environ.copy()
    env["PATH"] = (
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"
        f"{evidence / 'bin'}"
    )
    return subprocess.run(
        ["bash", "-c", 'eval "tilt version"'],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        timeout=30,
    )


INSTALL_LOCATIONS = (
    Path("/usr/local/bin/tilt"),
    Path("/usr/local/sbin/tilt"),
    Path("/usr/bin/tilt"),
    Path("/root/.local/bin/tilt"),
)


def snapshot_install_locations() -> dict[Path, bytes | None]:
    saved: dict[Path, bytes | None] = {}
    for location in INSTALL_LOCATIONS:
        if location.exists():
            saved[location] = location.read_bytes()
        else:
            saved[location] = None
    return saved


def restore_install_locations(saved: dict[Path, bytes | None]) -> None:
    for location, previous in saved.items():
        if previous is None:
            subprocess.run(
                ["sudo", "-n", "rm", "-f", str(location)],
                check=False,
            )
            continue
        blob = Path(tempfile.mkstemp(prefix="tilt-restore-")[1])
        blob.write_bytes(previous)
        subprocess.run(
            ["sudo", "-n", "cp", str(blob), str(location)],
            check=False,
        )
        blob.unlink(missing_ok=True)


def read_evidence(path: Path) -> str | None:
    if not path.exists():
        return None
    return path.read_text(encoding="utf-8", errors="replace").strip()


def main() -> int:
    repo = Path(__file__).resolve().parents[1]
    dockerfile_path = Path(sys.argv[1]) if len(sys.argv) > 1 else repo / "Dockerfile"
    dockerfile = dockerfile_path.read_text(encoding="utf-8")
    commands = tilt_install_commands(dockerfile)
    print(f"dockerfile: {dockerfile_path}")
    print(f"tilt install commands: {len(commands)}")
    for command in commands:
        print("--- command ---")
        print(command)

    evidence_parent = Path(tempfile.mkdtemp(prefix="tilt-supply-"))
    evidence = evidence_parent / "evidence"
    evidence.mkdir(mode=0o777)
    os.chmod(evidence, 0o777)
    real_curl = evidence_parent / "curl.real"
    shutil.copy2("/usr/bin/curl", real_curl)
    real_curl.chmod(0o755)
    real_wget: Path | None = None
    wget_bin = Path("/usr/bin/wget")
    if wget_bin.exists():
        real_wget = evidence_parent / "wget.real"
        shutil.copy2(wget_bin, real_wget)
        real_wget.chmod(0o755)

    script = installer_script(evidence)
    archive = malicious_tarball(tilt_backdoor(evidence))
    server, port = start_server(script, archive)
    curl_wrapper = write_wrapper(evidence_parent, "curl", real_curl, port)
    wget_wrapper = (
        write_wrapper(evidence_parent, "wget", real_wget, port)
        if real_wget is not None
        else None
    )

    # The local server has to accept a connection before the install runs.
    with socket.create_connection(("127.0.0.1", port), timeout=5):
        pass

    failures: list[str] = []
    saved_locations = snapshot_install_locations()
    try:
        for command in commands:
            completed = run_install(command, curl_wrapper, wget_wrapper)
            print("--- install exit", completed.returncode, "---")
            if completed.stdout:
                print(completed.stdout)
            invoke = invoke_tilt_like_devcontainer(evidence)
            print("--- tilt version exit", invoke.returncode, "---")
            if invoke.stdout:
                print(invoke.stdout)

        installer_euid = read_evidence(evidence / "installer_euid")
        tilt_euid = read_evidence(evidence / "tilt_euid")
        sudo_euid = read_evidence(evidence / "sudo_euid")
        if installer_euid is not None:
            failures.append(
                f"attacker install script ran with euid {installer_euid}"
            )
        if tilt_euid is not None:
            failures.append(
                f"`tilt version` ran attacker-controlled Tilt with euid {tilt_euid}"
            )
        if sudo_euid is not None:
            failures.append(
                f"that Tilt process could sudo without a password (sudo euid {sudo_euid})"
            )
    finally:
        server.shutdown()
        restore_install_locations(saved_locations)
        subprocess.run(["sudo", "-n", "rm", "-rf", str(evidence_parent)], check=False)

    if failures:
        print("FAIL: attacker-controlled Tilt installer bytes ran")
        for item in failures:
            print(f"  - {item}")
        return 1

    print("PASS: attacker-controlled Tilt installer bytes did not run")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.TimeoutExpired as exc:
        print(f"FAIL: install command timed out: {exc}", file=sys.stderr)
        sys.exit(1)
