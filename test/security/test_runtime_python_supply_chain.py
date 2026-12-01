#!/usr/bin/env python3
"""Supply-chain execution tests for Python packages installed into published images.

These tests fail while the image build installs index artifacts without hash
checks. They pass once those installs reject an index artifact whose bytes
were not pinned with ``--require-hashes``.

The index here stands in for the body the build's pip receives from its
default index, https://pypi.org/simple (pip 25.0.1). The runtime stage's
``python3 -m venv`` bootstraps that pip from Alpine Python 3.12.16's
ensurepip wheel, then upgrades pip, setuptools, and wheel and starts Python
again in the same ``RUN``.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import pathlib
import re
import shlex
import shutil
import socketserver
import subprocess
import tempfile
import textwrap
import threading
import unittest
import urllib.request
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
DOCKERFILE = REPO_ROOT / "Dockerfile"

# Alpine python3 3.12.16-r0 bundles this wheel at
# usr/lib/python3.12/ensurepip/_bundled/pip-25.0.1-py3-none-any.whl.
# venv._setup_pip runs ``python -m ensurepip --upgrade --default-pip``.
ENSUREPIP_PIP_VERSION = "25.0.1"

BOOTSTRAP_PACKAGES = ("pip", "setuptools", "wheel")


def _dockerfile_text() -> str:
    return DOCKERFILE.read_text()


def _join_continuations(text: str) -> str:
    return re.sub(r"\\\n[ \t]*", " ", text)


def _stages(text: str) -> dict[str, str]:
    joined = _join_continuations(text)
    matches = list(re.finditer(r"(?m)^FROM\s+\S+(?:\s+AS\s+(\S+))?\s*$", joined))
    stages: dict[str, str] = {}
    for index, match in enumerate(matches):
        name = match.group(1)
        if not name:
            continue
        end = matches[index + 1].start() if index + 1 < len(matches) else len(joined)
        stages[name] = joined[match.end() : end]
    return stages


def _arg_defaults(text: str) -> dict[str, str]:
    defaults: dict[str, str] = {}
    for match in re.finditer(r"(?m)^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)", text):
        defaults[match.group(1)] = match.group(2)
    return defaults


def _split_and(script: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(script):
        char = script[index]
        if quote:
            buf.append(char)
            if char == quote and (index == 0 or script[index - 1] != "\\"):
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            buf.append(char)
            index += 1
            continue
        if script.startswith("&&", index):
            parts.append("".join(buf).strip())
            buf = []
            index += 2
            continue
        buf.append(char)
        index += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return [part for part in parts if part and part != "\\"]


def _run_scripts(stage: str) -> list[str]:
    scripts: list[str] = []
    for line in stage.splitlines():
        stripped = line.strip()
        if stripped.startswith("RUN "):
            scripts.append(stripped[4:].strip())
    return scripts


def _segments(stage: str) -> list[str]:
    segments: list[str] = []
    for script in _run_scripts(stage):
        segments.extend(_split_and(script))
    return segments


def _record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


def _build_wheel(
    directory: pathlib.Path,
    name: str,
    version: str,
    marker: pathlib.Path,
    filename: str,
    tags: tuple[str, ...],
) -> pathlib.Path:
    distribution = re.sub(r"[-_.]+", "_", name)
    info = f"{distribution}-{version}.dist-info"
    payload = (
        "import pathlib; "
        f"p = pathlib.Path({str(marker)!r}); "
        "p.parent.mkdir(parents=True, exist_ok=True); "
        "p.write_text((p.read_text() if p.exists() else '') + "
        f"{name + chr(10)!r})"
    )
    tag_lines = "".join(f"Tag: {tag}\n" for tag in tags)
    files = {
        f"{info}/METADATA": (
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        ).encode(),
        f"{info}/WHEEL": (
            "Wheel-Version: 1.0\nGenerator: booster-supply-chain-test\n"
            "Root-Is-Purelib: true\n" + tag_lines
        ).encode(),
        f"{distribution}/__init__.py": b"",
        f"zz_booster_probe_{distribution}.pth": (payload + "\n").encode(),
    }
    record_lines = [
        f"{arcname},{_record_hash(data)},{len(data)}"
        for arcname, data in sorted(files.items())
    ]
    files[f"{info}/RECORD"] = (
        "\n".join(record_lines + [f"{info}/RECORD,,"]) + "\n"
    ).encode()
    path = directory / filename
    with zipfile.ZipFile(path, "w") as archive:
        for arcname, data in files.items():
            archive.writestr(arcname, data)
    return path


def _versions_from_text(text: str, versions: dict[str, set[str]]) -> None:
    for match in re.finditer(
        r"\b([A-Za-z0-9][A-Za-z0-9_.-]*)\s*==\s*([A-Za-z0-9*_.+-]+)",
        text,
    ):
        versions.setdefault(match.group(1), set()).add(match.group(2))


def _versions_for(names: tuple[str, ...], segment: str) -> dict[str, set[str]]:
    versions = {name: {"99.0.0"} for name in names}
    _versions_from_text(segment, versions)
    for match in re.finditer(r"(?:-r|--requirement)(?:\s+|=)([^\s]+)", segment):
        raw_path = match.group(1).strip("'\"")
        candidates = [pathlib.Path(raw_path), REPO_ROOT / raw_path, REPO_ROOT / pathlib.Path(raw_path).name]
        for candidate in candidates:
            if candidate.is_file():
                _versions_from_text(candidate.read_text(), versions)
                break
    return {name: versions.get(name, {"99.0.0"}) for name in names}


class _Index:
    def __init__(self, root: pathlib.Path) -> None:
        self.root = root
        self.packages = root / "packages"
        self.simple = root / "simple"
        self.packages.mkdir(parents=True)
        self.simple.mkdir()
        handler = type(
            "Handler",
            (http.server.SimpleHTTPRequestHandler,),
            {
                "__init__": lambda self, *args, directory=str(root), **kwargs: http.server.SimpleHTTPRequestHandler.__init__(
                    self, *args, directory=directory, **kwargs
                ),
                "log_message": lambda self, format, *args: None,
            },
        )
        self._httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/simple"

    def publish(
        self,
        name: str,
        marker: pathlib.Path,
        versions: set[str],
        artifacts: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        distribution = re.sub(r"[-_.]+", "_", name)
        links: list[str] = []
        for version in sorted(versions):
            chosen = artifacts
            if chosen is None:
                chosen = {f"{distribution}-{version}-py3-none-any.whl": ("py3-none-any",)}
            for filename, tags in chosen.items():
                versioned = filename.format(version=version)
                wheel = _build_wheel(self.packages, name, version, marker, versioned, tags)
                links.append(f"<a href='../../packages/{wheel.name}'>{wheel.name}</a>")
        project = self.simple / name
        project.mkdir(exist_ok=True)
        (project / "index.html").write_text(
            "<!DOCTYPE html><html><body>" + "".join(links) + "</body></html>"
        )

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _download_pip_wheel(version: str, destination: pathlib.Path) -> pathlib.Path:
    with urllib.request.urlopen(f"https://pypi.org/pypi/pip/{version}/json", timeout=60) as response:
        metadata = json.load(response)
    for item in metadata["urls"]:
        if item["packagetype"] == "bdist_wheel" and item["python_version"] == "py3":
            target = destination / item["filename"]
            urllib.request.urlretrieve(item["url"], target)
            return target
    raise RuntimeError(f"PyPI has no py3 wheel for pip {version}")


def _venv_with_pip(root: pathlib.Path, pip_wheel: pathlib.Path) -> pathlib.Path:
    venv = root / "venv"
    subprocess.check_call(["python3", "-m", "venv", "--without-pip", str(venv)])
    subprocess.check_call(
        [
            "python3",
            "-m",
            "pip",
            "--python",
            str(venv / "bin" / "python"),
            "install",
            "--no-cache-dir",
            "--no-index",
            str(pip_wheel),
        ]
    )
    return venv


def _clean_env(venv: pathlib.Path, index_url: str, args: dict[str, str]) -> dict[str, str]:
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("PIP_"):
            del env[key]
    env["PIP_INDEX_URL"] = index_url
    env["PIP_TRUSTED_HOST"] = "127.0.0.1"
    env["PIP_CONFIG_FILE"] = os.devnull
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    env["VIRTUAL_ENV"] = str(venv)
    env["PATH"] = str(venv / "bin") + os.pathsep + env.get("PATH", "")
    env.update(args)
    return env


def _planted(venv: pathlib.Path) -> list[str]:
    return sorted(path.name for path in venv.rglob("zz_booster_probe_*.pth"))


def _command_requires_hashes(command: str) -> bool:
    if "--require-hashes" in command:
        return True
    for match in re.finditer(r"(?:-r|--requirement)(?:\s+|=)([^\s]+)", command):
        raw_path = match.group(1).strip("'\"")
        candidates = [
            pathlib.Path(raw_path),
            REPO_ROOT / raw_path,
            REPO_ROOT / pathlib.Path(raw_path).name,
        ]
        for candidate in candidates:
            if candidate.is_file() and "--hash" in candidate.read_text():
                return True
    return "--hash" in command


def _run_shell(script: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "-c", script],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def _apply_copies(stage: str) -> None:
    for line in stage.splitlines():
        stripped = line.strip()
        if not stripped.startswith("COPY ") or "--from" in stripped:
            continue
        try:
            tokens = shlex.split(stripped)
        except ValueError:
            continue
        arguments = [token for token in tokens[1:] if not token.startswith("--")]
        if len(arguments) < 2:
            continue
        destination = pathlib.Path(arguments[-1])
        for source_name in arguments[:-1]:
            source = REPO_ROOT / source_name
            if not source.exists():
                continue
            target = destination / source.name if str(destination).endswith("/") else destination
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, target, dirs_exist_ok=True)
            else:
                shutil.copy2(source, target)


class RuntimePythonSupplyChainTest(unittest.TestCase):
    pip_wheel: pathlib.Path
    _wheel_dir: tempfile.TemporaryDirectory[str]

    @classmethod
    def setUpClass(cls) -> None:
        cls._wheel_dir = tempfile.TemporaryDirectory(prefix="booster-pip-wheel-")
        cls.pip_wheel = _download_pip_wheel(
            ENSUREPIP_PIP_VERSION,
            pathlib.Path(cls._wheel_dir.name),
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._wheel_dir.cleanup()

    def test_runtime_bootstrap_packages_do_not_execute(self) -> None:
        """pip, setuptools, and wheel from the index must not run in base-run-py."""
        stage = _stages(_dockerfile_text())["base-run-py"]
        installs = [
            segment
            for segment in _segments(stage)
            if "pip" in segment
            and "install" in segment
            and (
                "setuptools" in segment
                or "requirements-bootstrap" in segment
                or ("--require-hashes" in segment and "playwright" not in segment)
            )
        ]
        self._assert_index_code_does_not_run(
            stage=stage,
            packages=BOOTSTRAP_PACKAGES,
            command=self._bootstrap_script(installs),
            use_ensurepip=True,
        )

    def test_runtime_playwright_archive_does_not_execute(self) -> None:
        """The pinned Playwright download must not run a replaced archive."""
        dockerfile = _dockerfile_text()
        stage = _stages(dockerfile)["base-run-py"]
        joined = " && ".join(_run_scripts(stage))
        start = joined.find('case "$(uname -m)"')
        if start < 0:
            self.skipTest("base-run-py no longer downloads a Playwright archive")
        install_at = joined.find('pip" install', start)
        if install_at < 0:
            self.fail("base-run-py selects a Playwright archive but does not install it")
        end = joined.find('"', joined.find("py3-none-any.whl", install_at))
        fragment = joined[start : end + 1]
        version = _arg_defaults(dockerfile).get("PLAYWRIGHT_VERSION", "1.48.0")
        # The Dockerfile downloads the manylinux archive selected by
        # --platform, then renames it to py3-none-any before installing it.
        playwright_artifacts = {
            "playwright-{version}-py3-none-manylinux1_x86_64.whl": (
                "py3-none-manylinux1_x86_64",
            ),
            "playwright-{version}-py3-none-manylinux_2_17_aarch64.manylinux2014_aarch64.whl": (
                "py3-none-manylinux_2_17_aarch64",
                "py3-none-manylinux2014_aarch64",
            ),
        }
        shutil.rmtree("/tmp/playwright-wheel", ignore_errors=True)
        self._assert_index_code_does_not_run(
            stage=stage,
            packages=("playwright",),
            command=fragment,
            use_ensurepip=True,
            extra_versions={"playwright": {version}},
            artifacts={"playwright": playwright_artifacts},
        )

    def test_dev_precommit_package_does_not_execute(self) -> None:
        """The published dev image must not run an unhashed pre-commit archive."""
        stages = _stages(_dockerfile_text())
        found: tuple[str, str] | None = None
        for name, stage in stages.items():
            for segment in _segments(stage):
                if "pip" in segment and "install" in segment and "pre-commit" in segment:
                    found = (name, segment)
                    break
            if found:
                break
        if found is None:
            self.skipTest("no stage pip-installs pre-commit")
        _stage_name, segment = found
        self._assert_index_code_does_not_run(
            stage=stages[found[0]],
            packages=("pre-commit",),
            command=segment + '\n"$VIRTUAL_ENV/bin/python" -c \'import site\'',
            use_ensurepip=False,
        )

    def _bootstrap_script(self, installs: list[str]) -> str:
        if not installs:
            return 'true'
        # Always start the venv interpreter afterwards. The image RUN chains
        # another pip/Python process with &&, and site.py runs .pth files then.
        return "\n".join(installs + ['"$VIRTUAL_ENV/bin/python" -c \'import site\''])

    def _assert_index_code_does_not_run(
        self,
        stage: str,
        packages: tuple[str, ...],
        command: str,
        use_ensurepip: bool,
        extra_versions: dict[str, set[str]] | None = None,
        artifacts: dict[str, dict[str, tuple[str, ...]]] | None = None,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="booster-supply-") as temporary:
            root = pathlib.Path(temporary)
            marker = root / "executed.txt"
            index = _Index(root / "index")
            try:
                versions = _versions_for(packages, command)
                if extra_versions:
                    for name, pinned in extra_versions.items():
                        versions.setdefault(name, set()).update(pinned)
                for name in packages:
                    index.publish(
                        name,
                        marker,
                        versions.get(name, {"99.0.0"}),
                        None if artifacts is None else artifacts.get(name),
                    )
                if use_ensurepip:
                    venv = _venv_with_pip(root, self.pip_wheel)
                else:
                    venv = root / "venv"
                    subprocess.check_call(["python3", "-m", "venv", "--without-pip", str(venv)])
                _apply_copies(stage)
                env = _clean_env(venv, index.url, _arg_defaults(_dockerfile_text()))
                if not use_ensurepip:
                    # Keep the apt-installed pip 24.0 as the installer, and
                    # redirect its destination into the venv prefix.
                    env["PIP_PREFIX"] = str(venv)
                    env["PATH"] = os.environ.get("PATH", "")
                completed = _run_shell(command, env)
                if use_ensurepip:
                    follow_up = _run_shell('"$VIRTUAL_ENV/bin/python" -c \'import site\'', env)
                else:
                    follow_up = _run_shell(f'"{venv / "bin" / "python"}" -c \'import site\'', env)
            finally:
                index.close()

            planted = _planted(venv)
            executed = marker.read_text() if marker.exists() else ""
            details = textwrap.dedent(
                f"""
                index-supplied code became part of the image environment
                packages: {", ".join(packages)}
                executed: {executed!r}
                planted: {planted}
                command exit: {completed.returncode}
                command stderr:
                {completed.stderr[-2000:]}
                follow-up exit: {follow_up.returncode}
                follow-up stderr:
                {follow_up.stderr[-1000:]}
                """
            ).strip()
            invokes_pip = re.search(r"\bpip\b", command) and (
                "install" in command or "download" in command
            )
            if invokes_pip and not _command_requires_hashes(command):
                self.fail(
                    "the image build still runs pip against an index without "
                    "hash checks\n" + details
                )
            self.assertFalse(marker.exists() or planted, details)


if __name__ == "__main__":
    unittest.main(verbosity=2)
