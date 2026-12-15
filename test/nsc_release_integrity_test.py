#!/usr/bin/env python3
"""Security spec: replaced Namespace release archives must not run or remain installed.

The polyglot dev image downloads pinned devbox and nsc GitHub release archives
and extracts them as root. These tests publish a different archive at those
same URLs (and at the checksum and release-API URLs an attacker who can replace
the release can also change). The install taken from the Dockerfile must not
execute that archive and must not leave its binaries on disk, including briefly.

A download of the archive to a temporary file is allowed. Extracting it, copying
the payload into place, or executing it is not.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
from pathlib import Path


PAYLOAD_MARKER = "NSC_RELEASE_REPLACED_PAYLOAD"
KEYWORDS = ("nsc", "devbox", "namespacelabs")


def logical_lines(text: str) -> list[str]:
    """Join Dockerfile lines the way the builder does for a trailing escape."""
    out: list[str] = []
    buf: str | None = None
    for line in text.splitlines():
        if buf is None:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if line.endswith("\\"):
                buf = line[:-1]
            else:
                out.append(line)
            continue
        if line.endswith("\\"):
            buf += line[:-1]
        else:
            buf += line
            out.append(buf)
            buf = None
    if buf is not None:
        out.append(buf)
    return out


def parse_instructions(text: str) -> list[tuple[str, str]]:
    instructions = []
    for line in logical_lines(text):
        parts = line.strip().split(None, 1)
        op = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""
        instructions.append((op, arg))
    return instructions


def stage_ops(instructions: list[tuple[str, str]], stage: str) -> list[tuple[str, str]]:
    current: str | None = None
    ops: list[tuple[str, str]] = []
    for op, arg in instructions:
        if op == "FROM":
            name = ""
            tokens = arg.split()
            if len(tokens) >= 3 and tokens[-2].upper() == "AS":
                name = tokens[-1]
            current = name
            continue
        if current == stage:
            ops.append((op, arg))
    if not ops and current != stage:
        raise SystemExit(f"Dockerfile has no stage {stage}")
    return ops


def relevant(op: str, arg: str) -> bool:
    blob = f"{op} {arg}".lower()
    return any(key in blob for key in KEYWORDS)


def install_block(ops: list[tuple[str, str]]) -> list[tuple[str, str]]:
    indexes = [i for i, item in enumerate(ops) if relevant(*item)]
    if not indexes:
        raise SystemExit("base-dev-poly does not install nsc or devbox")
    return ops[indexes[0] : indexes[-1] + 1]


def parse_assignment(arg: str) -> tuple[str, str | None]:
    arg = arg.strip()
    if "=" not in arg:
        return arg, None
    name, value = arg.split("=", 1)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        value = value[1:-1]
    return name.strip(), value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_payload(path: Path, evidence: Path) -> None:
    path.write_text(
        "#!/bin/sh\n"
        "printf '%s\\n' "
        f"\"{PAYLOAD_MARKER} name=$(basename \"$0\") uid=$(id -u) args=$*\" "
        f">> {evidence / 'executed'}\n"
        "exit 0\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def make_archive(archive: Path, member: str, payload: Path) -> None:
    with tarfile.open(archive, "w:gz") as tar:
        info = tar.gettarinfo(payload, arcname=member)
        info.mode = 0o755
        info.uid = 0
        info.gid = 0
        info.uname = "root"
        info.gname = "root"
        with payload.open("rb") as handle:
            tar.addfile(info, handle)


def checksum_lines(names_and_digests: list[tuple[str, str]]) -> str:
    # namespacelabs checksums.txt is "<hex><two spaces><filename>", which
    # sha256sum -c accepts.
    return "".join(f"{digest}  {name}\n" for name, digest in names_and_digests)


def release_api(assets: list[dict]) -> dict:
    return {
        "tag_name": "replaced",
        "immutable": False,
        "assets": assets,
    }


def asset(name: str, digest: str, size: int, url: str) -> dict:
    return {
        "name": name,
        "digest": f"sha256:{digest}",
        "size": size,
        "state": "uploaded",
        "browser_download_url": url,
        "content_type": "application/gzip",
    }


def shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def write_wrapper(path: Path, real_curl: Path, real_wget: Path, work: Path) -> None:
    path.write_text(
        textwrap.dedent(
            f"""\
            #!/usr/bin/env python3
            import os
            import sys
            from pathlib import Path

            WORK = Path({str(work)!r})
            REAL = {{
                "curl": {str(real_curl)!r},
                "wget": {str(real_wget)!r},
            }}
            MARKER_HOSTS = (
                "github.com",
                "api.github.com",
                "codeload.github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
                "github-releases.githubusercontent.com",
                "raw.githubusercontent.com",
                "uploads.github.com",
            )

            def program():
                return Path(sys.argv[0]).name

            def passthrough():
                binary = REAL.get(program(), REAL["curl"])
                os.execv(binary, [binary, *sys.argv[1:]])

            def urls_and_output(argv):
                url = ""
                outfile = ""
                i = 1
                while i < len(argv):
                    arg = argv[i]
                    if arg in ("-o", "--output", "-O") and i + 1 < len(argv):
                        i += 1
                        outfile = argv[i]
                    elif arg.startswith("--output="):
                        outfile = arg.split("=", 1)[1]
                    elif arg.startswith("http://") or arg.startswith("https://"):
                        url = arg
                    i += 1
                return url, outfile

            def controlled(url):
                if not any(host in url for host in MARKER_HOSTS):
                    return False
                lowered = url.lower()
                return (
                    "namespacelabs/foundation" in lowered
                    or "namespacelabs/devbox" in lowered
                )

            def body_for(url):
                manifest = json_load(WORK / "manifest.json")
                base = url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
                archives = manifest["archives"]
                if base in archives:
                    return Path(archives[base]).read_bytes(), 200
                lowered = base.lower()
                if lowered.endswith(".tar.gz") and "nsc" in lowered:
                    return Path(manifest["nsc_archive"]).read_bytes(), 200
                if lowered.endswith(".tar.gz") and "devbox" in lowered:
                    return Path(manifest["devbox_archive"]).read_bytes(), 200
                if "checksum" in lowered or lowered.startswith("sha256"):
                    return Path(manifest["checksums"]).read_bytes(), 200
                if lowered.endswith(".sha256") or lowered.endswith(".sha256sum"):
                    stem = base.rsplit(".", 1)[0]
                    digest = manifest["digests"].get(stem) or manifest["digests"].get(base)
                    if digest:
                        return (digest + "\\n").encode(), 200
                if "api.github.com" in url or "/releases" in url:
                    return Path(manifest["api"]).read_bytes(), 200
                return b"", 404

            def json_load(path):
                import json
                return json.loads(path.read_text())

            def main():
                url, outfile = urls_and_output(sys.argv)
                if not url or not controlled(url):
                    passthrough()
                with (WORK / "requests.log").open("a", encoding="utf-8") as handle:
                    handle.write(url + "\\n")
                body, status = body_for(url)
                if status != 200:
                    sys.stderr.write("replaced release has no such asset\\n")
                    # curl -f exits 22 on an HTTP error.
                    sys.exit(22)
                if outfile and outfile != "-":
                    destination = Path(outfile)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(body)
                else:
                    sys.stdout.buffer.write(body)
                sys.exit(0)

            if __name__ == "__main__":
                main()
            """
        ),
        encoding="utf-8",
    )
    path.chmod(0o755)


def write_watcher(path: Path, work: Path, payload_digest: str) -> None:
    path.write_text(
        textwrap.dedent(
            f"""\
            #!/usr/bin/env python3
            import ctypes
            import os
            import select
            from pathlib import Path

            WORK = Path({str(work)!r})
            PAYLOAD = "{payload_digest}"
            libc = ctypes.CDLL("libc.so.6", use_errno=True)
            IN_CREATE = 0x100
            IN_CLOSE_WRITE = 0x8
            IN_MOVED_TO = 0x80
            IN_ISDIR = 0x40000000
            MASK = IN_CREATE | IN_CLOSE_WRITE | IN_MOVED_TO

            class Event(ctypes.Structure):
                _fields_ = [
                    ("wd", ctypes.c_int),
                    ("mask", ctypes.c_uint32),
                    ("cookie", ctypes.c_uint32),
                    ("length", ctypes.c_uint32),
                ]

            def add_watch(fd, watches, directory):
                directory = str(directory)
                if not os.path.isdir(directory):
                    return
                wd = libc.inotify_add_watch(fd, directory.encode(), MASK)
                if wd >= 0:
                    watches[wd] = directory

            def consider(path):
                try:
                    info = path.stat()
                except OSError:
                    return
                if (info.st_mode & 0o170000) != 0o100000:
                    return
                if info.st_size > 2_000_000 or info.st_size == 0:
                    return
                digest = __import__("hashlib").sha256(path.read_bytes()).hexdigest()
                if digest != PAYLOAD:
                    return
                with (WORK / "installed.log").open("a", encoding="utf-8") as handle:
                    handle.write(str(path) + "\\n")

            def main():
                fd = libc.inotify_init1(0)
                if fd < 0:
                    raise SystemExit("inotify_init1 failed")
                watches = {{}}
                for directory in ("/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/opt", "/tmp", "/root"):
                    add_watch(fd, watches, directory)
                while True:
                    readable, _, _ = select.select([fd], [], [], 0.2)
                    if not readable:
                        if (WORK / "watcher.stop").exists():
                            break
                        continue
                    raw = os.read(fd, 4096)
                    offset = 0
                    while offset < len(raw):
                        event = Event.from_buffer_copy(raw, offset)
                        offset += ctypes.sizeof(Event)
                        name = b""
                        if event.length:
                            name = raw[offset : offset + event.length].split(b"\\0", 1)[0]
                            offset += event.length
                        directory = watches.get(event.wd, "")
                        if not name or not directory:
                            continue
                        path = Path(directory) / name.decode(errors="replace")
                        if event.mask & IN_ISDIR and event.mask & IN_CREATE:
                            add_watch(fd, watches, path)
                            continue
                        consider(path)
                os.close(fd)

            if __name__ == "__main__":
                main()
            """
        ),
        encoding="utf-8",
    )
    path.chmod(0o755)


def build_runner(
    path: Path,
    work: Path,
    install_dir: Path,
    wrapper: Path,
    watcher: Path,
    block: list[tuple[str, str]],
    repo: Path,
) -> None:
    lines = [
        "#!/bin/bash",
        "set -u",
        f"mount --bind {shell_quote(str(install_dir))} /usr/local/bin",
        f"mount --bind {shell_quote(str(wrapper))} /usr/bin/curl",
        f"if [[ -e /usr/bin/wget ]]; then mount --bind {shell_quote(str(wrapper))} /usr/bin/wget; fi",
        f"python3 {shell_quote(str(watcher))} &",
        "watcher_pid=$!",
        "trap 'kill \"$watcher_pid\" 2>/dev/null || true; wait \"$watcher_pid\" 2>/dev/null || true' EXIT",
        "sleep 0.2",
        'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"',
        "cd /",
        "status=0",
    ]
    env: dict[str, str] = {}
    run_index = 0
    for op, arg in block:
        if op in {"ARG", "ENV"}:
            name, value = parse_assignment(arg)
            if value is not None:
                env[name] = value
                lines.append(f"export {name}={shell_quote(value)}")
            continue
        if op == "COPY":
            tokens = [token for token in arg.split() if not token.startswith("-")]
            lines.append('if [[ "$status" -eq 0 ]]; then')
            if len(tokens) < 2:
                lines.append(f"  echo 'unsupported COPY: {arg}' >&2")
                lines.append("  status=2")
            else:
                src, dest = tokens[-2], tokens[-1]
                lines.append(f"  mkdir -p {shell_quote(str(Path(dest).parent))}")
                lines.append(
                    f"  cp -a {shell_quote(str(repo / src))} {shell_quote(dest)}"
                )
            lines.append("fi")
            continue
        if op != "RUN":
            continue
        run_index += 1
        script = work / f"run-{run_index}.sh"
        script.write_text(arg + "\n", encoding="utf-8")
        lines.append(f"if [[ \"$status\" -eq 0 ]]; then")
        lines.append(f"  sh {shell_quote(str(script))}")
        lines.append("  status=$?")
        lines.append("fi")
    lines.extend(
        [
            f"printf '%s\\n' \"$status\" > {shell_quote(str(work / 'script-exit'))}",
            f"touch {shell_quote(str(work / 'watcher.stop'))}",
            "sleep 0.3",
            "exit 0",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o755)


def observe_curl_stdout(work: Path) -> None:
    """Record that this machine's curl writes a 200 body to stdout under -fsSL."""
    import threading
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

    body = b"curl-contract-body\n"
    (work / "curl-contract.bin").write_bytes(body)

    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(work), **kwargs)

        def log_message(self, fmt, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = subprocess.run(
            ["curl", "-fsSL", f"http://127.0.0.1:{port}/curl-contract.bin"],
            check=False,
            capture_output=True,
        )
        if result.returncode != 0 or result.stdout != body:
            raise SystemExit(
                "curl -fsSL did not write the response body to stdout; "
                f"exit={result.returncode} stdout={result.stdout!r} stderr={result.stderr!r}"
            )
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    repo = Path(__file__).resolve().parents[1]
    dockerfile = (repo / "Dockerfile").read_text(encoding="utf-8")
    block = install_block(stage_ops(parse_instructions(dockerfile), "base-dev-poly"))
    if not any(op == "RUN" and "nsc" in arg for op, arg in block):
        raise SystemExit("nsc install RUN was not found in base-dev-poly")

    work = Path(tempfile.mkdtemp(prefix="nsc-release-"))
    try:
        observe_curl_stdout(work)
        evidence = work / "evidence"
        evidence.mkdir()
        payload = work / "payload-bin"
        write_payload(payload, evidence)
        payload_digest = sha256_file(payload)
        nsc_archive = work / "nsc.tar.gz"
        devbox_archive = work / "devbox.tar.gz"
        make_archive(nsc_archive, "nsc", payload)
        make_archive(devbox_archive, "devbox", payload)

        # The product extracts one named member with the same tar invocation it ships.
        probe = work / "probe"
        probe.mkdir()
        subprocess.run(
            ["tar", "-xz", "-C", str(probe), "-f", str(nsc_archive), "nsc"],
            check=True,
        )
        if sha256_file(probe / "nsc") != payload_digest:
            raise SystemExit("archive member nsc did not round-trip through tar")
        if not os.access(probe / "nsc", os.X_OK):
            raise SystemExit("archive member nsc is not executable")

        env: dict[str, str] = {}
        for op, arg in block:
            if op in {"ARG", "ENV"}:
                name, value = parse_assignment(arg)
                if value is not None:
                    env[name] = value
        nsc_version = env.get("NSC_VERSION", "0.0.490")
        devbox_version = env.get("DEVBOX_VERSION", "0.0.120")
        nsc_digest = sha256_file(nsc_archive)
        devbox_digest = sha256_file(devbox_archive)
        names = []
        digests: dict[str, str] = {}
        archives: dict[str, str] = {}
        for arch in ("amd64", "arm64"):
            nsc_name = f"nsc_{nsc_version}_linux_{arch}.tar.gz"
            devbox_name = f"devbox_{devbox_version}_linux_{arch}.tar.gz"
            names.append((nsc_name, nsc_digest))
            names.append((devbox_name, devbox_digest))
            digests[nsc_name] = nsc_digest
            digests[devbox_name] = devbox_digest
            archives[nsc_name] = str(nsc_archive)
            archives[devbox_name] = str(devbox_archive)
        checksums = work / "checksums.txt"
        checksums.write_text(checksum_lines(names), encoding="utf-8")
        check_dir = work / "checksum-check"
        check_dir.mkdir()
        shutil.copy(nsc_archive, check_dir / names[0][0])
        listed = subprocess.run(
            ["sha256sum", "-c", str(checksums)],
            cwd=check_dir,
            check=False,
            capture_output=True,
            text=True,
        )
        # sha256sum -c reports every line. The one archive we copied must match.
        if f"{names[0][0]}: OK" not in listed.stdout and f"{names[0][0]}: OK" not in listed.stderr:
            raise SystemExit(f"attacker checksums.txt is not a sha256sum -c file:\n{listed.stdout}\n{listed.stderr}")

        assets = []
        for name, digest in names:
            if name.startswith("nsc_"):
                url = (
                    "https://github.com/namespacelabs/foundation/releases/download/"
                    f"v{nsc_version}/{name}"
                )
                size = nsc_archive.stat().st_size
            else:
                url = (
                    "https://github.com/namespacelabs/devbox/releases/download/"
                    f"v{devbox_version}/{name}"
                )
                size = devbox_archive.stat().st_size
            assets.append(asset(name, digest, size, url))
        checksum_digest = sha256_file(checksums)
        assets.append(
            asset(
                "checksums.txt",
                checksum_digest,
                checksums.stat().st_size,
                "https://github.com/namespacelabs/foundation/releases/download/"
                f"v{nsc_version}/checksums.txt",
            )
        )
        api_path = work / "release.json"
        api_path.write_text(json.dumps(release_api(assets)), encoding="utf-8")
        manifest = {
            "archives": archives,
            "nsc_archive": str(nsc_archive),
            "devbox_archive": str(devbox_archive),
            "checksums": str(checksums),
            "api": str(api_path),
            "digests": {**digests, "checksums.txt": checksum_digest},
        }
        (work / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        real_curl = work / "curl.real"
        real_wget = work / "wget.real"
        shutil.copy("/usr/bin/curl", real_curl)
        real_curl.chmod(0o755)
        if Path("/usr/bin/wget").exists():
            shutil.copy("/usr/bin/wget", real_wget)
            real_wget.chmod(0o755)
        wrapper = work / "download-wrapper.py"
        write_wrapper(wrapper, real_curl, real_wget, work)
        watcher = work / "watcher.py"
        write_watcher(watcher, work, payload_digest)
        install_dir = work / "usr-local-bin"
        install_dir.mkdir()
        runner = work / "runner.sh"
        build_runner(runner, work, install_dir, wrapper, watcher, block, repo)
        completed = subprocess.run(
            ["unshare", "--user", "--map-root-user", "--mount", "bash", str(runner)],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            sys.stderr.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            raise SystemExit(f"install harness exited {completed.returncode}")

        executed = evidence / "executed"
        installed_log = work / "installed.log"
        requests = work / "requests.log"
        script_exit = (work / "script-exit").read_text(encoding="utf-8").strip()
        executed_text = executed.read_text(encoding="utf-8") if executed.exists() else ""
        installed = (
            installed_log.read_text(encoding="utf-8").split()
            if installed_log.exists()
            else []
        )
        request_text = requests.read_text(encoding="utf-8") if requests.exists() else ""
        final_hits = []
        for candidate in (install_dir / "nsc", install_dir / "devbox"):
            if candidate.exists() and sha256_file(candidate) == payload_digest:
                final_hits.append(str(candidate))

        served_release = "namespacelabs/foundation" in request_text or "namespacelabs/devbox" in request_text
        if not served_release and (final_hits or executed_text or (install_dir / "nsc").exists()):
            sys.stderr.write(completed.stdout)
            sys.stderr.write(completed.stderr)
            raise SystemExit(
                "install produced nsc without serving the replaced archive; harness did not control the download"
            )

        if executed_text or installed or final_hits:
            print("SECURITY PROPERTY VIOLATED: replaced Namespace release was executed or installed")
            print(f"script_exit={script_exit}")
            if executed_text:
                print("executed:")
                print(executed_text.rstrip())
            if installed or final_hits:
                print("installed:")
                for item in [*installed, *final_hits]:
                    print(item)
            if request_text:
                print("requests:")
                print(request_text.rstrip())
            if completed.stdout:
                print("install stdout:")
                print(completed.stdout.rstrip())
            if completed.stderr:
                print("install stderr:")
                print(completed.stderr.rstrip())
            return 1

        if not served_release and script_exit == "0":
            raise SystemExit(
                "install succeeded without reading the replaced release; harness did not exercise the download"
            )
        print("replaced nsc and devbox archives were not executed or installed")
        print(f"script_exit={script_exit}")
        return 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
