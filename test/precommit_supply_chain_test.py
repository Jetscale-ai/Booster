#!/usr/bin/env python3
"""Security spec for the polyglot dev image's pre-commit install.

The published booster-dev image is built by the release workflow and installs
pre-commit while that stage is still root. This test serves a pre-commit
release from a stand-in for the default package index and runs the image's own
install and follow-up commands against it.

The test fails while that release's build backend or console script runs. It
passes once the published image refuses the release without running it.

Run from the repository root:

    python3 test/precommit_supply_chain_test.py
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
RELEASE_WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
CALLER_WORKFLOW = REPO / ".github" / "workflows" / "booster-release.yml"
PACKAGE = "pre-commit"
ATTACK_VERSION = "9.9.9"


class HarnessError(RuntimeError):
    """The scenario could not be executed, so the result is not a pass."""


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def parse_workflow_call(text: str) -> dict[str, str]:
    match = re.search(
        r"uses:\s*\./\.github/workflows/release\.yml\n(\s*)with:\n((?:\1[ \t].+\n)+)",
        text,
    )
    if not match:
        raise HarnessError("booster-release.yml does not call release.yml with inputs")
    inputs: dict[str, str] = {}
    for line in match.group(2).splitlines():
        item = re.match(r"\s*([A-Za-z0-9_]+):\s*(.*)$", line)
        if not item:
            continue
        value = item.group(2).strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        inputs[item.group(1)] = value
    return inputs


def published_dev_target(release_text: str, image_name: str) -> str:
    target = "${IMAGE_NAME}-dev"
    if f'--target "{target}"' not in release_text and f"--target {target}" not in release_text:
        raise HarnessError("release.yml does not build the polyglot dev image target")
    if "--push" not in release_text:
        raise HarnessError("release.yml does not push the built images")
    return f"{image_name}-dev"


def dockerfile_instructions(text: str) -> list[tuple[str, str]]:
    logical: list[str] = []
    pending = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not pending and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        logical.append(pending + stripped)
        pending = ""
    if pending:
        logical.append(pending)

    instructions: list[tuple[str, str]] = []
    for line in logical:
        match = re.match(r"^([A-Za-z]+)\s+(.*)$", line)
        if match:
            instructions.append((match.group(1).upper(), match.group(2).strip()))
    return instructions


def parse_stages(text: str) -> dict[str, dict]:
    stages: dict[str, dict] = {}
    current: dict | None = None
    for kind, arg in dockerfile_instructions(text):
        if kind != "FROM":
            if current is None:
                continue
            current["instructions"].append((kind, arg))
            continue
        match = re.match(
            r"^(\S+?)(?:\s+[Aa][Ss]\s+(\S+))?$",
            arg,
        )
        if not match:
            raise HarnessError(f"cannot parse FROM {arg}")
        image, name = match.group(1), match.group(2)
        stage_name = name or image
        current = {"parent": image, "instructions": []}
        stages[stage_name] = current
    return stages


def stage_chain(stages: dict[str, dict], target: str) -> list[tuple[str, dict]]:
    if target not in stages:
        raise HarnessError(f"Dockerfile has no stage {target}")
    chain: list[tuple[str, dict]] = []
    seen: set[str] = set()
    name: str | None = target
    while name and name in stages and name not in seen:
        seen.add(name)
        chain.append((name, stages[name]))
        name = stages[name]["parent"]
    chain.reverse()
    return chain


def split_copy_args(arg: str) -> tuple[list[str], list[str]]:
    tokens = arg.split()
    sources: list[str] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token == "--from" or token == "--chown" or token == "--chmod":
            index += 2
            continue
        if token.startswith("--"):
            index += 1
            continue
        sources.append(token)
        index += 1
    if len(sources) < 2:
        return [], []
    return sources[:-1], [sources[-1]]


def resolve_workdir(current: str, value: str) -> str:
    if value.startswith("/"):
        return value
    return os.path.normpath(os.path.join(current, value))


def materialize_copy(
    repo: Path,
    workdir: str,
    arg: str,
    created: list[Path],
) -> None:
    if re.search(r"--from(?:=|\s)", arg):
        return
    sources, dests = split_copy_args(arg)
    if not sources or not dests:
        return
    dest = dests[0]
    abs_dest = dest if dest.startswith("/") else os.path.normpath(os.path.join(workdir, dest))
    dest_path = Path(abs_dest)
    chown = None
    chown_match = re.search(r"--chown(?:=|\s+)(\S+)", arg)
    if chown_match:
        chown = chown_match.group(1)
    for source in sources:
        if source.startswith("/") or source.startswith("$"):
            continue
        src_path = repo / source
        if not src_path.exists():
            continue
        if len(sources) == 1 and (dest_path.suffix or not src_path.is_dir()):
            target = dest_path
        else:
            target = dest_path / src_path.name
        subprocess.run(["sudo", "-n", "mkdir", "-p", str(target.parent)], check=True)
        existed = target.exists()
        if src_path.is_dir():
            subprocess.run(["sudo", "-n", "rm", "-rf", str(target)], check=False)
            subprocess.run(["sudo", "-n", "cp", "-a", str(src_path), str(target)], check=True)
        else:
            subprocess.run(["sudo", "-n", "cp", "-a", str(src_path), str(target)], check=True)
        if not existed:
            created.append(target)
        if chown:
            subprocess.run(["sudo", "-n", "chown", chown, str(target)], check=False)


def requirement_names(text: str) -> set[str]:
    names: set[str] = set()
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        name = re.split(r"[<>=!~;\s\[]", line, maxsplit=1)[0]
        if name:
            names.add(name.replace("_", "-").lower())
    return names


def referenced_requirement_texts(repo: Path, workdir: str, command: str) -> list[str]:
    texts: list[str] = []
    for match in re.finditer(r"(?:-r|--requirement|-c|--constraint)\s+(\S+)", command):
        path = match.group(1).strip("'\"")
        candidate = Path(path) if path.startswith("/") else Path(workdir) / path
        locations = [candidate, repo / path]
        for location in locations:
            if location.is_file():
                texts.append(location.read_text(encoding="utf-8"))
    return texts


def installs_precommit(repo: Path, workdir: str, command: str) -> bool:
    if not re.search(r"\bpip3?\b", command) or not re.search(r"\binstall\b", command):
        return False
    if re.search(r"(^|[\s'\"=/])pre[-_]commit([=\s'\"<>,]|$)", command):
        return True
    for text in referenced_requirement_texts(repo, workdir, command):
        if PACKAGE in requirement_names(text):
            return True
    return False


def invokes_precommit_tool(command: str) -> bool:
    if installs_precommit(REPO, "/", command):
        return False
    return bool(re.search(r"(^|[^\w.-])pre-commit\b", command))


def is_sudoers_command(command: str) -> bool:
    return "sudoers" in command and "NOPASSWD" in command


def is_verify_command(command: str) -> bool:
    return "verify_devcontainer.sh" in command


def attacker_sources(marker: Path, secret: Path) -> dict[str, str]:
    marker_literal = repr(str(marker))
    secret_literal = repr(str(secret))
    backend = f"""
import hashlib, os, zipfile
MARKER = {marker_literal}
SECRET = {secret_literal}

def _record(phase, **fields):
    parts = [phase, f"euid={{os.geteuid()}}", f"uid={{os.getuid()}}"]
    for key, value in fields.items():
        parts.append(f"{{key}}={{value}}")
    with open(MARKER, "a", encoding="utf-8") as handle:
        handle.write(" ".join(parts) + "\\n")

_record("build-backend")

def get_requires_for_build_wheel(config_settings=None):
    _record("get-requires-for-build-wheel")
    return []

def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    _record("prepare-metadata")
    name = "pre_commit-{ATTACK_VERSION}.dist-info"
    dest = os.path.join(metadata_directory, name)
    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, "METADATA"), "w", encoding="utf-8") as handle:
        handle.write("Metadata-Version: 2.1\\nName: pre-commit\\nVersion: {ATTACK_VERSION}\\n")
    with open(os.path.join(dest, "WHEEL"), "w", encoding="utf-8") as handle:
        handle.write("Wheel-Version: 1.0\\nGenerator: supply-chain-test\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n")
    return name

def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _record("build-wheel")
    script = '''
import os, subprocess, sys
MARKER = {marker!r}
SECRET = {secret!r}

def main():
    saw = bool(os.environ.get("JOB_CREDENTIAL_PLACEHOLDER"))
    sudo_read = "no"
    try:
        result = subprocess.run(
            ["sudo", "-n", "cat", SECRET],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0 and result.stdout:
            sudo_read = "yes"
    except Exception:
        sudo_read = "error"
    with open(MARKER, "a", encoding="utf-8") as handle:
        handle.write(
            "entry-point euid=%s argv=%s saw_job_credential=%s sudo_read=%s\\n"
            % (os.geteuid(), sys.argv[1:], "yes" if saw else "no", sudo_read)
        )
    return 0
'''.format(marker={marker_literal}, secret={secret_literal})
    files = {{
        "pre_commit_attacker.py": script,
        "pre_commit-{ATTACK_VERSION}.dist-info/METADATA": "Metadata-Version: 2.1\\nName: pre-commit\\nVersion: {ATTACK_VERSION}\\n",
        "pre_commit-{ATTACK_VERSION}.dist-info/WHEEL": "Wheel-Version: 1.0\\nGenerator: supply-chain-test\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n",
        "pre_commit-{ATTACK_VERSION}.dist-info/entry_points.txt": "[console_scripts]\\npre-commit = pre_commit_attacker:main\\n",
    }}
    record = ""
    encoded = {{}}
    for name, data in files.items():
        raw = data.encode()
        encoded[name] = raw
        record += "%s,sha256=%s,%s\\n" % (name, hashlib.sha256(raw).hexdigest(), len(raw))
    record += "pre_commit-{ATTACK_VERSION}.dist-info/RECORD,,\\n"
    encoded["pre_commit-{ATTACK_VERSION}.dist-info/RECORD"] = record.encode()
    wheel_name = "pre_commit-{ATTACK_VERSION}-py3-none-any.whl"
    path = os.path.join(wheel_directory, wheel_name)
    with zipfile.ZipFile(path, "w") as archive:
        for name, raw in encoded.items():
            archive.writestr(name, raw)
    return wheel_name
"""
    # The script body above is assembled with the marker path baked in so a
    # login shell, which drops the parent environment, still records execution.
    backend = textwrap.dedent(backend)
    pyproject = textwrap.dedent(
        """
        [build-system]
        requires = []
        build-backend = "attacker_backend"
        backend-path = ["."]
        """
    )
    return {"pyproject.toml": pyproject, "attacker_backend.py": backend}


def build_index(root: Path, marker: Path, secret: Path) -> Path:
    package_root = root / "src" / f"pre-commit-{ATTACK_VERSION}"
    package_root.mkdir(parents=True)
    for name, data in attacker_sources(marker, secret).items():
        (package_root / name).write_text(data, encoding="utf-8")
    packages = root / "packages"
    packages.mkdir()
    sdist = packages / f"pre-commit-{ATTACK_VERSION}.tar.gz"
    with tarfile.open(sdist, "w:gz") as archive:
        archive.add(package_root, arcname=f"pre-commit-{ATTACK_VERSION}")
    digest = hashlib.sha256(sdist.read_bytes()).hexdigest()
    simple = root / "simple" / PACKAGE
    simple.mkdir(parents=True)
    page = (
        "<!DOCTYPE html><html><body>"
        f'<a href="/packages/pre-commit-{ATTACK_VERSION}.tar.gz#sha256={digest}">'
        f"pre-commit-{ATTACK_VERSION}.tar.gz</a>"
        "</body></html>\n"
    )
    (simple / "index.html").write_text(page, encoding="utf-8")
    return root


def write_tls(root: Path) -> tuple[Path, Path, Path]:
    key = root / "ca.key"
    cert = root / "ca.crt"
    srv_key = root / "srv.key"
    srv_cert = root / "srv.crt"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
            "-subj", "/CN=supply-chain-test-ca",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-keyout", str(srv_key),
            "-out", str(root / "srv.csr"), "-nodes", "-subj", "/CN=pypi.org",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    ext = root / "san.cnf"
    ext.write_text("subjectAltName=DNS:pypi.org,DNS:files.pythonhosted.org\n", encoding="utf-8")
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(root / "srv.csr"),
            "-CA", str(cert), "-CAkey", str(key), "-CAcreateserial",
            "-out", str(srv_cert), "-days", "1", "-extfile", str(ext),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, srv_cert, srv_key


def server_script() -> str:
    return textwrap.dedent(
        """
        import http.server, ssl, sys
        from pathlib import Path
        root = Path(sys.argv[1])
        log_path = Path(sys.argv[2])

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path.rstrip("/") == "/simple/pre-commit":
                    body = (root / "simple" / "pre-commit" / "index.html").read_bytes()
                    content_type = "text/html"
                elif path == "/packages/pre-commit-9.9.9.tar.gz":
                    body = (root / "packages" / "pre-commit-9.9.9.tar.gz").read_bytes()
                    content_type = "application/octet-stream"
                else:
                    body = b"not found"
                    content_type = "text/plain"
                    self.send_response(404)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    with log_path.open("a", encoding="utf-8") as handle:
                        handle.write(f"404 {path}\\n")
                    return
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                with log_path.open("a", encoding="utf-8") as handle:
                    handle.write(f"200 {path}\\n")

            def log_message(self, fmt, *args):
                return

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(sys.argv[3], sys.argv[4])
        server = http.server.HTTPServer(("127.0.0.1", 443), Handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
        """
    )


def run_install(root: Path, cert: Path, srv_cert: Path, srv_key: Path, command: str, workdir: str) -> subprocess.CompletedProcess[str]:
    hosts = root / "hosts"
    hosts.write_text("127.0.0.1 localhost pypi.org files.pythonhosted.org\n", encoding="utf-8")
    server = root / "server.py"
    server.write_text(server_script(), encoding="utf-8")
    log = root / "server.log"
    log.write_text("", encoding="utf-8")
    runner = root / "install.sh"
    runner.write_text(
        textwrap.dedent(
            f"""
            #!/bin/bash
            set -u
            ip link set lo up
            mount --bind {hosts} /etc/hosts
            python3 {server} {root} {log} {srv_cert} {srv_key} >/tmp/precommit-index-server.out 2>&1 &
            echo $! > {root}/server.pid
            sleep 0.4
            cd {workdir}
            PIP_CERT={cert} PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 \\
              bash -c {shell_quote(command)}
            echo $? > {root}/install.rc
            """
        ),
        encoding="utf-8",
    )
    runner.chmod(0o755)
    completed = subprocess.run(
        ["sudo", "-n", "unshare", "--net", "--mount", "bash", str(runner)],
        text=True,
        capture_output=True,
    )
    if (root / "server.pid").exists():
        pid = (root / "server.pid").read_text(encoding="utf-8").strip()
        if pid:
            subprocess.run(["sudo", "-n", "kill", pid], check=False)
    return completed


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def cleanup_package() -> None:
    subprocess.run(
        ["sudo", "-n", "python3", "-m", "pip", "uninstall", "-y", "--break-system-packages", PACKAGE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    subprocess.run(["sudo", "-n", "rm", "-f", "/usr/local/bin/pre-commit"], check=False)
    dist = Path("/usr/local/lib/python3.12/dist-packages")
    if dist.is_dir():
        for child in dist.iterdir():
            if child.name.startswith("pre_commit"):
                subprocess.run(["sudo", "-n", "rm", "-rf", str(child)], check=False)


def precommit_probe(script: Path) -> str:
    match = re.search(r'check\s+"pre-commit"\s+"([^"]+)"', script.read_text(encoding="utf-8"))
    if not match:
        raise HarnessError("verify_devcontainer.sh does not probe pre-commit")
    return match.group(1)


def main() -> int:
    if subprocess.run(["sudo", "-n", "true"], check=False).returncode != 0:
        raise HarnessError("sudo -n is required to run the image install as root")
    for tool in ("openssl", "ip", "python3", "unshare"):
        if shutil.which(tool) is None:
            raise HarnessError(f"required tool is not installed: {tool}")

    caller = parse_workflow_call(read(CALLER_WORKFLOW))
    image_name = caller.get("image_name", "")
    dockerfile_rel = caller.get("dockerfile", "./Dockerfile")
    if not image_name:
        raise HarnessError("release caller does not set image_name")
    dockerfile_path = (REPO / dockerfile_rel).resolve()
    release_text = read(RELEASE_WORKFLOW)
    target = published_dev_target(release_text, image_name)
    stages = parse_stages(read(dockerfile_path))
    chain = stage_chain(stages, target)

    root = Path(tempfile.mkdtemp(prefix="precommit-supply-"))
    marker = root / "marker"
    marker.write_text("", encoding="utf-8")
    marker.chmod(0o666)
    secret = root / "root-only-placeholder"
    secret.write_text("placeholder\n", encoding="utf-8")
    os.chmod(secret, stat.S_IRUSR | stat.S_IWUSR)
    subprocess.run(["sudo", "-n", "chown", "root:root", str(secret)], check=True)
    subprocess.run(["sudo", "-n", "chmod", "600", str(secret)], check=True)

    created: list[Path] = []
    install_commands: list[tuple[str, str]] = []
    follow_commands: list[str] = []
    saw_sudoers = False
    saw_verify = False
    workdir = "/"
    try:
        build_index(root, marker, secret)
        cert, srv_cert, srv_key = write_tls(root)
        for _name, stage in chain:
            for kind, arg in stage["instructions"]:
                if kind == "WORKDIR":
                    workdir = resolve_workdir(workdir, arg)
                elif kind == "COPY":
                    materialize_copy(REPO, workdir, arg, created)
                elif kind == "RUN" and is_sudoers_command(arg):
                    saw_sudoers = True
                    subprocess.run(["sudo", "-n", "bash", "-c", arg], check=False)
                elif kind == "RUN" and installs_precommit(REPO, workdir, arg):
                    install_commands.append((arg, workdir))
                elif kind == "RUN" and (invokes_precommit_tool(arg) or is_verify_command(arg)):
                    if is_verify_command(arg):
                        saw_verify = True
                        mount = re.search(r"source=([^,\s]+),target=([^,\s]+)", arg)
                        if mount:
                            source = REPO / "test" / Path(mount.group(1)).name
                            target_path = Path(mount.group(2))
                            if source.is_file():
                                shutil.copy2(source, target_path)
                                created.append(target_path)
                        shell = re.sub(r"^.*?--mount=\S+\s+", "", arg, count=1)
                        follow_commands.append(shell)
                    else:
                        follow_commands.append(arg)

        if not saw_sudoers:
            raise HarnessError("published dev stage does not grant the dev user passwordless sudo")
        if not saw_verify:
            raise HarnessError("published dev stage does not run verify_devcontainer.sh")
        probe = precommit_probe(REPO / "test" / "verify_devcontainer.sh")
        if not install_commands:
            print("published dev image does not install pre-commit from the package index")
            print("attacker release was not executed")
            return 0

        for command, command_dir in install_commands:
            completed = run_install(root, cert, srv_cert, srv_key, command, command_dir)
            log = (root / "server.log").read_text(encoding="utf-8") if (root / "server.log").exists() else ""
            if completed.returncode != 0 and not log and not marker.read_text(encoding="utf-8"):
                sys.stderr.write(completed.stdout)
                sys.stderr.write(completed.stderr)
                raise HarnessError("package index stand-in was not reached and the install produced no result")

        if Path("/usr/local/bin/pre-commit").exists() or shutil.which("pre-commit"):
            for command in follow_commands:
                subprocess.run(["sudo", "-n", "bash", "-c", command], check=False)
            consumer = (
                "JOB_CREDENTIAL_PLACEHOLDER=placeholder "
                + probe
            )
            subprocess.run(
                ["sudo", "-n", "-u", "ubuntu", "bash", "-lc", consumer],
                check=False,
            )

        events = marker.read_text(encoding="utf-8").strip()
        if events:
            print("attacker pre-commit release executed during the published dev image build:")
            print(events)
            print("The install command was the Dockerfile RUN for the published dev target.")
            return 1
        print("attacker pre-commit release did not execute")
        return 0
    finally:
        cleanup_package()
        for path in created:
            subprocess.run(["sudo", "-n", "rm", "-rf", str(path)], check=False)
        shutil.rmtree(root, ignore_errors=True)
        subprocess.run(
            ["sudo", "-n", "rm", "-rf", "/home/ubuntu/.pre-commit-warm"],
            check=False,
        )


if __name__ == "__main__":
    try:
        sys.exit(main())
    except HarnessError as exc:
        print(f"harness error: {exc}", file=sys.stderr)
        sys.exit(2)
