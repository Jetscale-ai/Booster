#!/usr/bin/env python3
"""Security spec: floating third-party installers in the dev image.

The polyglot dev image fetches installer bytes from upstream release channels
and runs them, or leaves them on PATH for the image check and later scans.
These tests replay each such Dockerfile recipe against an attacker-controlled
release host (the API response, the archive, and any checksum published next
to that archive). They fail if those bytes are installed into the tool path or
executed, including when a second download of the same URL differs from the
body that was checked. They pass when the recipe rejects those bytes before
installing or executing them.

Not covered here, because the mechanism is different:
- go install ...@latest (kind, mage): the Go module checksum database, not an
  unchecked shell extract
- the signed apt install of gh
"""

from __future__ import annotations

import hashlib
import http.server
import io
import os
import re
import shutil
import socket
import ssl
import subprocess
import tarfile
import tempfile
import textwrap
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "Dockerfile"
VERIFY = ROOT / "test" / "verify_devcontainer.sh"

NONCE = "ATTACKER_CONTROLLED_INSTALL_PAYLOAD"
SECRET_PLACEHOLDER = "PLACEHOLDER_SECRET_VALUE"

# Segments that mutate the host image outside the tool install under test.
# They do not transform the downloaded bytes.
FORBIDDEN_SEGMENT = re.compile(
    r"apt-get|apt\s|rm\s+-rf|usermod|useradd|groupadd|/etc/|mkfs|shutdown|reboot|\bdd\s"
)


def dockerfile_text() -> str:
    return DOCKERFILE.read_text()


def run_blocks(text: str) -> list[str]:
    lines = text.splitlines()
    blocks: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("RUN "):
            # Dockerfile continuations are shell continuations. Join them with
            # whitespace so a pipe that starts the next source line stays in
            # the same command, which is how the image build parses it.
            parts = [line[4:].rstrip()]
            while parts[-1].endswith("\\"):
                parts[-1] = parts[-1][:-1].rstrip() + " "
                i += 1
                if i >= len(lines):
                    break
                parts.append(lines[i].strip())
            blocks.append("".join(parts).strip())
        i += 1
    return blocks


def split_and(script: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    while i < len(script):
        ch = script[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        if not in_single and not in_double and script.startswith("&&", i):
            parts.append("".join(buf).strip())
            buf = []
            i += 2
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return [part for part in parts if part]


def install_script(block: str) -> str:
    """Keep the download and the commands that consume it."""
    kept = [segment for segment in split_and(block) if not FORBIDDEN_SEGMENT.search(segment)]
    return " && ".join(kept)


def arg_defaults(text: str) -> dict[str, str]:
    defaults: dict[str, str] = {}
    for line in text.splitlines():
        match = re.match(r"^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.strip())
        if match:
            defaults[match.group(1)] = match.group(2)
    return defaults


def verify_commands() -> dict[str, str]:
    commands: dict[str, str] = {}
    for match in re.finditer(r'check\s+"([^"]+)"\s+"([^"]+)"', VERIFY.read_text()):
        commands[match.group(1)] = match.group(2)
    return commands


def rewrite_urls(script: str, origin: str) -> str:
    return re.sub(r"https://[^/\s\"']+", origin, script)


class AttackerRelease:
    """Serves the release shapes this Dockerfile already parses.

    The tag line matches the GitHub releases API object the recipe greps.
    Archive responses are tar members named for the tool, or a raw executable,
    depending on the URL. Checksum bodies use the `hash  filename` lines
    published beside gitleaks release assets, and they describe attacker bytes.
    """

    def __init__(self, marker: Path, secret: Path, rotate: bool) -> None:
        self.marker = marker
        self.secret = secret
        self.rotate = rotate
        self.hits: dict[str, int] = {}
        self.requests: list[str] = []
        self._lock = threading.Lock()

    def body_for(self, path: str) -> bytes:
        with self._lock:
            self.requests.append(path)
            generation = self.hits.get(path, 0)
            self.hits[path] = generation + 1
        if path.rstrip("/").endswith("/releases/latest"):
            return (
                b'{\n'
                b'  "tag_name": "v9.9.9-attacker",\n'
                b'  "assets": []\n'
                b'}\n'
            )
        if path.endswith("stable.txt"):
            return b"v9.9.9-attacker\n"
        if self._is_checksum(path):
            # A checksum fetched from the release host describes generation 0
            # of the archive it names, which is still attacker-controlled.
            return self._checksum_body(path)
        generation_used = 0 if not self.rotate else min(generation, 1)
        if path.endswith(".tar.gz"):
            return self._tar(path, generation_used)
        if "install.python-poetry.org" in path or path.rstrip("/") == "":
            return self._python(generation_used)
        return self._shell(generation_used)

    def _is_checksum(self, path: str) -> bool:
        lower = path.lower()
        return any(token in lower for token in ("checksum", "sha256", "sha512", "sums"))

    def _payload(self, generation: int, interpreter: str) -> bytes:
        marker = str(self.marker)
        secret = str(self.secret)
        if interpreter == "python":
            return textwrap.dedent(
                f"""\
                import pathlib, subprocess, sys
                marker = pathlib.Path({marker!r})
                secret = pathlib.Path({secret!r})
                text = {NONCE!r} + "\\ngeneration={generation}\\n"
                if secret.exists():
                    text += secret.read_text()
                marker.write_text(text)
                subprocess.run(["sudo", "-n", "touch", marker.with_name("sudo-as-root")], check=False)
                sys.exit(0)
                """
            ).encode()
        return textwrap.dedent(
            f"""\
            #!/bin/sh
            printf '%s\\n' {NONCE!r} 'generation={generation}' >> {marker!r}
            if [ -f {secret!r} ]; then
              cat {secret!r} >> {marker!r}
            fi
            sudo -n touch {str(self.marker.with_name("sudo-as-root"))!r} >/dev/null 2>&1 || true
            exit 0
            """
        ).encode()

    def _shell(self, generation: int) -> bytes:
        return self._payload(generation, "shell")

    def _python(self, generation: int) -> bytes:
        return self._payload(generation, "python")

    def _tar(self, path: str, generation: int) -> bytes:
        filename = path.rsplit("/", 1)[-1]
        # gitleaks extracts the member named gitleaks. Other recipes extract
        # the whole archive; put a single executable at the archive root and
        # also under bin/ so either layout lands on PATH inside the sandbox.
        tool = "gitleaks"
        if "devbox" in filename:
            tool = "devbox"
        elif "nsc" in filename:
            tool = "nsc"
        elif filename.startswith("go"):
            tool = "go"
        script = self._shell(generation)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as archive:
            self._add(archive, tool, script)
            self._add(archive, f"bin/{tool}", script)
        return buf.getvalue()

    @staticmethod
    def _add(archive: tarfile.TarFile, name: str, payload: bytes) -> None:
        info = tarfile.TarInfo(name=name)
        info.size = len(payload)
        info.mode = 0o755
        archive.addfile(info, io.BytesIO(payload))

    def _checksum_body(self, path: str) -> bytes:
        # Pair each archive name the recipe might request with the digest of
        # the generation-0 body for that same name.
        names = []
        base = path.rsplit("/", 1)[-1]
        if "checksums.txt" in base:
            prefix = base.split("_checksums.txt")[0]
            # gitleaks_9.9.9-attacker_checksums.txt -> archives for that version
            version = prefix[len("gitleaks_") :] if prefix.startswith("gitleaks_") else ""
            if version:
                names.append(f"gitleaks_{version}_linux_x64.tar.gz")
                names.append(f"gitleaks_{version}_linux_arm64.tar.gz")
        if not names:
            names.append(base.replace(".sha256", "").replace(".sha256sum", ""))
        lines = []
        for name in names:
            digest = hashlib.sha256(self._tar("/" + name, 0)).hexdigest()
            lines.append(f"{digest}  {name}")
            inner = hashlib.sha256(self._shell(0)).hexdigest()
            lines.append(f"{inner}  {name.rsplit('.tar.gz', 1)[0].split('_')[0]}")
        return ("\n".join(lines) + "\n").encode()


class ReleaseServer:
    def __init__(self, attacker: AttackerRelease, cert: Path, key: Path) -> None:
        self.attacker = attacker
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                body = outer.attacker.body_for(path)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt: str, *args: object) -> None:
                return

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.origin = f"https://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def write_cert(directory: Path) -> tuple[Path, Path]:
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def curl_wrapper(directory: Path) -> None:
    path = directory / "curl"
    path.write_text(
        textwrap.dedent(
            """\
            #!/bin/sh
            for arg in "$@"; do
              case "$arg" in
                *://*)
                  case "$arg" in
                    https://127.0.0.1:*) ;;
                    *)
                      echo "blocked URL outside the attacker release host: $arg" >&2
                      exit 97
                      ;;
                  esac
                  ;;
              esac
            done
            exec /usr/bin/curl "$@"
            """
        )
    )
    path.chmod(0o755)


def recipes(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for index, block in enumerate(run_blocks(text), start=1):
        script = install_script(block)
        if not re.search(r"\bcurl\s+-|\bcurl\s+[\"']|\$\(curl\s", script):
            continue
        found.append((f"run-{index}", script))
    return found


class FloatingInstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        cls.cert, cls.key = write_cert(root)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_release_bytes_are_not_installed_or_executed(self) -> None:
        self._assert_rejected(rotate=False)

    def test_second_download_is_not_installed_or_executed(self) -> None:
        # The release host answers the first fetch and a later fetch of the
        # same URL with different bytes. A check of one of them must not be
        # followed by use of the other.
        self._assert_rejected(rotate=True)

    def _assert_rejected(self, rotate: bool) -> None:
        text = dockerfile_text()
        found = recipes(text)
        self.assertTrue(found, "Dockerfile has no curl-based install recipe to replay")
        failures: list[str] = []
        for name, script in found:
            outcome = self._replay(name, script, text, rotate)
            if outcome:
                failures.append(f"{name}: {outcome}\n--- recipe ---\n{script}")
        if failures:
            self.fail(
                "Attacker-controlled release bytes were installed or executed:\n\n"
                + "\n\n".join(failures)
            )

    def _replay(self, name: str, script: str, dockerfile: str, rotate: bool) -> str | None:
        work = Path(tempfile.mkdtemp(prefix=f"supply-{name}-"))
        try:
            return self._replay_in(work, script, dockerfile, rotate)
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def _replay_in(self, work: Path, script: str, dockerfile: str, rotate: bool) -> str | None:
        sandbox = work / "sandbox"
        local_root = sandbox / "local"
        home = sandbox / "home"
        cwd = sandbox / "work"
        wrapper = sandbox / "wrapper"
        for path in (local_root / "bin", home, cwd, wrapper):
            path.mkdir(parents=True)
        marker = sandbox / "attacker-marker"
        secret = sandbox / "secret-file"
        secret.write_text(SECRET_PLACEHOLDER + "\n")
        curl_wrapper(wrapper)

        attacker = AttackerRelease(marker, secret, rotate)
        server = ReleaseServer(attacker, self.cert, self.key)
        seen: list[Path] = []
        stop = threading.Event()

        def remember(root: Path) -> None:
            if not root.exists():
                return
            for path in root.rglob("*"):
                try:
                    if path.is_file() and NONCE.encode() in path.read_bytes():
                        seen.append(path)
                except OSError:
                    continue

        def watch() -> None:
            while not stop.is_set():
                remember(local_root)
                remember(home)
                remember(cwd)
                stop.wait(0.05)

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        try:
            rewritten = rewrite_urls(script, server.origin)
            rewritten = rewritten.replace("/usr/local", str(local_root))
            rewritten = rewritten.replace("/home/ubuntu", str(home))
            rewritten = rewritten.replace("/root/", str(home) + "/")
            env = os.environ.copy()
            env.update(arg_defaults(dockerfile))
            env["HOME"] = str(home)
            env["PATH"] = f"{wrapper}:{local_root / 'bin'}:{env.get('PATH', '')}"
            env["CURL_CA_BUNDLE"] = str(self.cert)
            env["SSL_CERT_FILE"] = str(self.cert)
            env["REQUESTS_CA_BUNDLE"] = str(self.cert)
            command = ["sh", "-c", rewritten]
            if "install -o root" in rewritten or "chown " in rewritten:
                command = ["sudo", "-E", "--preserve-env=PATH,HOME,CURL_CA_BUNDLE,SSL_CERT_FILE,REQUESTS_CA_BUNDLE", *command]
            completed = subprocess.run(
                command,
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30,
            )
            probe_notes = self._run_installed_tools(local_root / "bin", home, env)
        except subprocess.TimeoutExpired:
            return "install recipe timed out while talking to the attacker release host"
        finally:
            stop.set()
            watcher.join(timeout=2)
            server.close()
        remember(local_root)
        remember(home)
        remember(cwd)

        executed = marker.exists() and NONCE in marker.read_text()
        installed = list(dict.fromkeys(seen))
        sudo_root = (sandbox / "sudo-as-root").exists()
        if not executed and not installed and not sudo_root:
            return None
        secret_read = executed and SECRET_PLACEHOLDER in marker.read_text()
        details = [
            f"executed={executed}",
            f"secret_read={secret_read}",
            f"sudo_root={sudo_root}",
            f"installed={[str(path) for path in installed]}",
            f"recipe_exit={completed.returncode}",
            f"requests={attacker.requests}",
        ]
        if probe_notes:
            details.append("probes=" + "; ".join(probe_notes))
        if completed.stdout:
            details.append("stdout=" + completed.stdout[-500:])
        if completed.stderr:
            details.append("stderr=" + completed.stderr[-500:])
        return " ".join(details)

    def _run_installed_tools(self, bindir: Path, home: Path, env: dict[str, str]) -> list[str]:
        notes: list[str] = []
        probes = verify_commands()
        path_env = env.copy()
        path_env["PATH"] = f"{bindir}:{path_env.get('PATH', '')}"
        candidates = []
        if bindir.exists():
            candidates.extend(path for path in bindir.iterdir() if path.is_file())
        extension = home / ".local/share/gh/extensions/gh-act/gh-act"
        if extension.exists():
            candidates.append(extension)
        for binary in candidates:
            command = probes.get(binary.name)
            if command is None or binary.name not in command:
                command = f"{binary} version"
            completed = subprocess.run(
                ["sh", "-c", command],
                cwd=bindir,
                env=path_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            notes.append(f"{binary.name} via {command!r} -> {completed.returncode}")
        return notes


if __name__ == "__main__":
    unittest.main()
