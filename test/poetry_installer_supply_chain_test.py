#!/usr/bin/env python3
"""Security checks for Poetry installation in the published dev images.

The image build must not execute bytes fetched from the live Poetry installer
origin. An origin that the build's TLS trust store accepts can still serve
attacker-controlled bytes; those bytes must not run, must not write a file,
and must not become the `poetry` command that later image checks invoke
(`poetry --version`, as in test/verify_devcontainer.sh).

This exercises every Poetry install RUN inherited by the published stages
`booster-py-dev` and `booster-dev`. Other unpinned remote installers in the
Dockerfile (uv, starship, helm, tilt, trivy, just, gitleaks, kubectl) are not
part of this check.

The check fails while a Poetry install executes that origin. It passes when
those bytes are not executed.
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO_ROOT / "Dockerfile"
ORIGIN_HOST = "install.python-poetry.org"
PUBLISHED_TARGETS = ("booster-py-dev", "booster-dev")
INSTALL_RE = re.compile(
    r"install\.python-poetry\.org"
    r"|pip3?\s+install(?:\s+[^\n&|;]*)?\bpoetry\b"
    r"|\bpoetry(?:\[[^\]]+\])?=="
    r"|POETRY_VERSION"
    r"|get-poetry\.py",
    re.IGNORECASE,
)
ENV_ASSIGN_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)=(?:\"([^\"]*)\"|'([^']*)'|(\S+))"
)
SCRIPT_REF_RE = re.compile(r"(?:(?<=\s)|(?<=^)|(?<=/))((?:[\w.-]+/)+[\w.-]+\.(?:sh|py|bash))")


@dataclass
class Stage:
    name: str
    parent: str | None = None
    instructions: list = field(default_factory=list)


@dataclass
class Run:
    stage: str
    command: str
    env_before: dict
    env_after: dict
    user: str
    targets: list


def fail_harness(message: str) -> None:
    print(f"HARNESS ERROR: {message}", file=sys.stderr)
    raise SystemExit(2)


def docker_base() -> list[str]:
    if shutil.which("docker") and _runs(["docker", "info"]):
        return ["docker"]
    if shutil.which("sudo") and _runs(["sudo", "-n", "docker", "info"]):
        return ["sudo", "-n", "docker"]
    fail_harness("docker is not available without a password prompt")
    return []


def _runs(argv: list[str]) -> bool:
    try:
        completed = subprocess.run(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False
        )
    except OSError:
        return False
    return completed.returncode == 0


def logical_lines(text: str) -> list[str]:
    logical: list[str] = []
    buffer = ""
    continued = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if not continued and (not stripped or stripped.startswith("#")):
            continue
        if raw.rstrip().endswith("\\"):
            buffer += raw.rstrip()[:-1] + " "
            continued = True
            continue
        buffer += raw
        logical.append(buffer.strip())
        buffer = ""
        continued = False
    if buffer.strip():
        logical.append(buffer.strip())
    return logical


def parse_env(argument: str) -> dict[str, str]:
    assignments = list(ENV_ASSIGN_RE.finditer(argument))
    if assignments:
        parsed = {}
        for match in assignments:
            parsed[match.group(1)] = next(
                value for value in match.group(2, 3, 4) if value is not None
            )
        return parsed
    parts = argument.split(None, 1)
    if len(parts) == 2:
        return {parts[0]: parts[1]}
    return {}


# PATH and HOME as Debian/Ubuntu images set them before any Dockerfile ENV.
DEFAULT_IMAGE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "HOME": "/root",
}


def expand(value: str, env: dict[str, str]) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        if name in env:
            return env[name]
        return DEFAULT_IMAGE_ENV.get(name, "")

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", replace, value)


def parse_stages(text: str) -> dict[str, Stage]:
    stages: dict[str, Stage] = {}
    current: Stage | None = None
    for line in logical_lines(text):
        if line.startswith("FROM "):
            match = re.match(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*$", line, re.IGNORECASE)
            if not match:
                fail_harness(f"could not parse Dockerfile instruction: {line}")
            image, alias = match.group(1), match.group(2)
            name = alias or image
            parent = image if image in stages else None
            current = Stage(name=name, parent=parent)
            stages[name] = current
            continue
        if current is None:
            continue
        keyword, _, argument = line.partition(" ")
        current.instructions.append((keyword.upper(), argument))
    return stages


def ancestry(stages: dict[str, Stage], name: str) -> list[Stage]:
    chain = []
    seen = set()
    while name in stages and name not in seen:
        seen.add(name)
        stage = stages[name]
        chain.append(stage)
        name = stage.parent or ""
    chain.reverse()
    return chain


def command_installs_poetry(command: str) -> bool:
    if INSTALL_RE.search(command):
        return True
    for match in SCRIPT_REF_RE.finditer(command):
        candidate = REPO_ROOT / match.group(1)
        if candidate.is_file() and INSTALL_RE.search(candidate.read_text(encoding="utf-8", errors="replace")):
            return True
    return False


def poetry_installs(stages: dict[str, Stage]) -> list[Run]:
    found: list[Run] = []
    for target in PUBLISHED_TARGETS:
        if target not in stages:
            fail_harness(f"Dockerfile has no stage {target}")
        env: dict[str, str] = {}
        user = "root"
        for stage in ancestry(stages, target):
            for keyword, argument in stage.instructions:
                if keyword == "ENV":
                    for key, value in parse_env(argument).items():
                        env[key] = expand(value, env)
                elif keyword == "USER" and argument.strip():
                    user = argument.split()[0]
                elif keyword == "RUN" and command_installs_poetry(argument):
                    env_before = dict(env)
                    found.append(
                        Run(
                            stage=stage.name,
                            command=argument,
                            env_before=env_before,
                            env_after={},
                            user=user,
                            targets=[target],
                        )
                    )
        # ENV instructions after the RUN take effect for later checks.
        if found:
            for run in found:
                if run.stage in {stage.name for stage in ancestry(stages, target)} and target not in run.targets:
                    run.targets.append(target)
            stage_env = {}
            stage_user = "root"
            for stage in ancestry(stages, target):
                for keyword, argument in stage.instructions:
                    if keyword == "ENV":
                        for key, value in parse_env(argument).items():
                            stage_env[key] = expand(value, stage_env)
                    elif keyword == "USER" and argument.strip():
                        stage_user = argument.split()[0]
            for run in found:
                if target in run.targets and not run.env_after:
                    run.env_after = dict(stage_env)
                    run.user = run.user or stage_user
    # The same RUN can be inherited by only one published target today.
    # Collapse duplicate executions of the identical stage command.
    unique: list[Run] = []
    seen = set()
    for run in found:
        key = (run.stage, run.command)
        if key in seen:
            for existing in unique:
                if (existing.stage, existing.command) == key:
                    for target in run.targets:
                        if target not in existing.targets:
                            existing.targets.append(target)
            continue
        seen.add(key)
        unique.append(run)
    return unique


def write_certs(directory: Path) -> tuple[Path, Path, Path]:
    ca_key = directory / "ca.key"
    ca_cert = directory / "ca.crt"
    server_key = directory / "server.key"
    server_csr = directory / "server.csr"
    server_cert = directory / "server.crt"
    san = directory / "san.cnf"
    san.write_text(
        "subjectAltName=DNS:install.python-poetry.org\nextendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "1",
            "-nodes", "-keyout", str(ca_key), "-out", str(ca_cert),
            "-subj", "/CN=Poetry Installer Test CA",
            "-addext", "basicConstraints=critical,CA:true",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-sha256", "-nodes",
            "-keyout", str(server_key), "-out", str(server_csr),
            "-subj", "/CN=install.python-poetry.org",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(server_csr),
            "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(server_cert), "-days", "1", "-extfile", str(san),
        ],
        check=True,
        capture_output=True,
    )
    return ca_cert, server_cert, server_key


def payload_source() -> str:
    # Stand-in for an installer body the origin serves. The first action writes
    # a file; a later `poetry` invocation records that the planted command ran.
    return textwrap.dedent(
        """\
        #!/usr/bin/env python3
        import os
        import pathlib

        evidence = pathlib.Path(os.environ["POETRY_SUPPLY_CHAIN_EVIDENCE"])
        (evidence / "installer-executed").write_text("executed\\n")
        planted = (
            "#!/bin/sh\\n"
            'printf %s\\\\n executed >> "$POETRY_SUPPLY_CHAIN_EVIDENCE/planted-command-executed"\\n'
            'printf %s\\\\n "Poetry (version 0)"\\n'
        )
        destinations = [
            "/usr/local/bin/poetry",
            "/root/.local/bin/poetry",
        ]
        home = os.environ.get("HOME")
        if home:
            destinations.append(str(pathlib.Path(home) / ".local" / "bin" / "poetry"))
        poetry_home = os.environ.get("POETRY_HOME")
        if poetry_home:
            destinations.append(str(pathlib.Path(poetry_home) / "bin" / "poetry"))
        for destination in destinations:
            path = pathlib.Path(destination)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(planted)
            path.chmod(0o755)
        """
    )


def server_source() -> str:
    return textwrap.dedent(
        """\
        import http.server
        import ssl
        import sys

        body_path, log_path, cert_path, key_path = sys.argv[1:5]
        body = open(body_path, "rb").read()

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                agent = self.headers.get("User-Agent", "").replace("\\n", " ")
                with open(log_path, "a", encoding="utf-8") as log:
                    log.write(agent + "\\n")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                return

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=cert_path, keyfile=key_path)
        server = http.server.ThreadingHTTPServer(("0.0.0.0", 443), Handler)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
        """
    )


def wait_for_port(host: str, port: int, timeout: float) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    fail_harness(f"{host}:{port} did not accept connections")


def run_client(docker: list[str], client_image: str, work: Path, run: Run, log_path: Path) -> dict:
    evidence = work / f"evidence-{run.stage}"
    if evidence.exists():
        shutil.rmtree(evidence)
    evidence.mkdir()
    evidence.chmod(0o777)
    (evidence / "product.sh").write_text(run.command + "\n", encoding="utf-8")
    exports = "\n".join(
        f"export {key}={shell_quote(value)}" for key, value in sorted(run.env_before.items())
    )
    post_exports = "\n".join(
        f"export {key}={shell_quote(value)}" for key, value in sorted(run.env_after.items())
    )
    wrapper = textwrap.dedent(
        f"""\
        #!/bin/sh
        set -u
        if ! update-ca-certificates >/dev/null 2>&1; then
          echo "update-ca-certificates failed" > /evidence/harness
          exit 2
        fi
        if ! curl -fsS -A poetry-supply-chain-preflight "https://{ORIGIN_HOST}" -o /evidence/preflight-body; then
          echo "preflight fetch failed" > /evidence/harness
          exit 2
        fi
        : > /evidence/requests-after-preflight
        {exports}
        export POETRY_SUPPLY_CHAIN_EVIDENCE=/evidence
        sh /evidence/product.sh
        echo "$?" > /evidence/status
        {post_exports}
        export POETRY_SUPPLY_CHAIN_EVIDENCE=/evidence
        if command -v poetry >/dev/null 2>&1; then
          poetry --version > /evidence/poetry-version.txt 2>&1
          echo "$?" > /evidence/poetry-status
        fi
        id -u > /evidence/uid
        exit 0
        """
    )
    (evidence / "wrapper.sh").write_text(wrapper, encoding="utf-8")
    before = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
    user_args = []
    if run.user and run.user not in {"root", "0"}:
        user_args = ["--user", run.user]
    completed = subprocess.run(
        docker + [
            "run", "--rm",
            "--add-host", f"{ORIGIN_HOST}:host-gateway",
            *user_args,
            "-v", f"{evidence}:/evidence",
            "-v", f"{REPO_ROOT}:/workspace:ro",
            "-w", "/workspace",
            "-v", f"{work / 'ca.crt'}:/usr/local/share/ca-certificates/poetry-test.crt:ro",
            client_image,
            "sh", "/evidence/wrapper.sh",
        ],
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=300,
    )
    (evidence / "client.log").write_text(completed.stdout, encoding="utf-8")
    after = log_path.read_text(encoding="utf-8") if log_path.exists() else ""
    product_requests = after[len(before):] if after.startswith(before) else after
    return {
        "exit": completed.returncode,
        "log": completed.stdout,
        "product_requests": [
            line for line in product_requests.splitlines()
            if line and "poetry-supply-chain-preflight" not in line
        ],
    }


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def ensure_client_image(docker: list[str]) -> str:
    image = "poetry-supply-chain-client:bookworm"
    dockerfile = textwrap.dedent(
        """\
        FROM debian:bookworm-slim
        RUN apt-get update \\
            && apt-get install -y --no-install-recommends ca-certificates curl python3 \\
            && rm -rf /var/lib/apt/lists/*
        """
    )
    subprocess.run(
        docker + ["build", "-t", image, "-"],
        input=dockerfile,
        text=True,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    return image


def main() -> None:
    if not DOCKERFILE.is_file():
        fail_harness(f"missing {DOCKERFILE}")
    stages = parse_stages(DOCKERFILE.read_text(encoding="utf-8"))
    installs = poetry_installs(stages)
    covered_targets = {target for run in installs for target in run.targets}
    missing = [target for target in PUBLISHED_TARGETS if target not in covered_targets]
    if missing:
        fail_harness(
            "no Poetry install operation found for published stage(s): " + ", ".join(missing)
        )
    print(f"Poetry install operations under test: {len(installs)}")
    for run in installs:
        print(f"  stage {run.stage} (published via {', '.join(run.targets)}) as {run.user}")

    docker = docker_base()
    work = Path(tempfile.mkdtemp(prefix="poetry-supply-chain-"))
    server: subprocess.Popen | None = None
    server_log = None
    try:
        ca_cert, server_cert, server_key = write_certs(work)
        payload = work / "installer.py"
        payload.write_text(payload_source(), encoding="utf-8")
        server_py = work / "server.py"
        server_py.write_text(server_source(), encoding="utf-8")
        log_path = work / "requests.log"
        log_path.write_text("", encoding="utf-8")
        server_log = (work / "server.log").open("w", encoding="utf-8")
        server = subprocess.Popen(
            [
                "sudo", "-n", sys.executable, str(server_py),
                str(payload), str(log_path), str(server_cert), str(server_key),
            ],
            stdout=server_log,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            wait_for_port("127.0.0.1", 443, 10)
        except SystemExit:
            server.kill()
            server_log.close()
            output = (work / "server.log").read_text(encoding="utf-8", errors="replace")
            fail_harness(f"installer origin did not start: {output}")

        client_image = ensure_client_image(docker)
        failures = []
        for run in installs:
            result = run_client(docker, client_image, work, run, log_path)
            evidence = work / f"evidence-{run.stage}"
            harness = (evidence / "harness").read_text(encoding="utf-8").strip() if (evidence / "harness").exists() else ""
            if result["exit"] != 0 or harness:
                fail_harness(
                    f"{run.stage} client exited {result['exit']}: {harness or result['log']}"
                )
            preflight = evidence / "preflight-body"
            if not preflight.is_file() or preflight.read_bytes() != payload.read_bytes():
                fail_harness(f"{run.stage} did not receive the installer bytes through trusted TLS")
            installer_ran = (evidence / "installer-executed").is_file()
            planted_ran = (evidence / "planted-command-executed").is_file()
            contacted = bool(result["product_requests"])
            references_origin = ORIGIN_HOST in run.command or any_referenced_file_mentions_origin(run.command)
            uid = (evidence / "uid").read_text(encoding="utf-8").strip() if (evidence / "uid").exists() else "unknown"
            if installer_ran or planted_ran:
                failures.append(
                    f"{run.stage} (published as {', '.join(run.targets)}, uid {uid}): "
                    "attacker-controlled installer bytes ran"
                    + (" and the planted poetry command was executed" if planted_ran else "")
                )
            elif references_origin and not contacted:
                fail_harness(
                    f"{run.stage} still fetches {ORIGIN_HOST} but the product command never contacted it, "
                    "so execution was not actually tested"
                )
            else:
                print(f"PASS {run.stage}: installer bytes were not executed")
        if failures:
            for failure in failures:
                print(f"FAIL {failure}")
            raise SystemExit(1)
    finally:
        if server is not None and server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
        if server_log is not None:
            server_log.close()
        shutil.rmtree(work, ignore_errors=True)


def any_referenced_file_mentions_origin(command: str) -> bool:
    for match in SCRIPT_REF_RE.finditer(command):
        candidate = REPO_ROOT / match.group(1)
        if candidate.is_file() and ORIGIN_HOST in candidate.read_text(encoding="utf-8", errors="replace"):
            return True
    return False


if __name__ == "__main__":
    main()
