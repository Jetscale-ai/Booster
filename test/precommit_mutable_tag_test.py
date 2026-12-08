"""Remote pre-commit hook revs must be immutable commit SHAs.

pre-commit clones each remote ``rev`` and runs that checkout on ``git commit``
and on ``pre-commit install-hooks``. A tag or branch name is not a fixed
commit: moving the ref changes the program the next fresh install executes,
and that program can stage its own edits into the commit.

These tests fail while ``.pre-commit-config.yaml`` or
``.pre-commit-config.prewarm.yaml`` names a movable ref. They pass when every
remote ``rev`` is a full 40-character commit SHA.

Run:
    python3 -m pip install 'pre-commit==4.7.0'
    python3 test/precommit_mutable_tag_test.py
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

from pre_commit.clientlib import load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIGS = (
    REPO_ROOT / ".pre-commit-config.yaml",
    REPO_ROOT / ".pre-commit-config.prewarm.yaml",
)
FULL_SHA = re.compile(r"^[0-9a-fA-F]{40}$")
REVIEWED = "reviewed-release"
MOVED = "moved-tag"
SKIP_REPOS = {"local", "meta"}


def _git_env(home: Path) -> dict[str, str]:
    env = os.environ.copy()
    for key in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_PREFIX",
        "GIT_COMMON_DIR",
    ):
        env.pop(key, None)
    env.update(
        {
            "GIT_AUTHOR_NAME": "precommit-pin-test",
            "GIT_AUTHOR_EMAIL": "precommit-pin-test@example.com",
            "GIT_COMMITTER_NAME": "precommit-pin-test",
            "GIT_COMMITTER_EMAIL": "precommit-pin-test@example.com",
            "PRE_COMMIT_HOME": str(home),
            # The hook under test must be the only signer of the commit.
            "PRE_COMMIT_ALLOW_NO_CONFIG": "1",
        }
    )
    return env


def _run(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        check=check,
    )


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def _hook_script(generation: str) -> str:
    # The generation string is part of the committed hook, so a different
    # checkout is a different program.
    return textwrap.dedent(
        f"""\
        #!/bin/sh
        printf '%s\\n' '{generation}' >> tracked.txt
        git add -- tracked.txt
        """
    )


def _init_hook_repo(root: Path, env: dict[str, str]) -> tuple[Path, str, str]:
    hook = root / "hook"
    hook.mkdir()
    _run(["git", "init", "-q", "--template=", "-b", "main"], hook, env)
    _write(
        hook / ".pre-commit-hooks.yaml",
        textwrap.dedent(
            """\
            - id: marker
              name: marker
              entry: run-hook
              language: script
              always_run: true
              pass_filenames: false
            """
        ),
    )

    def commit(generation: str) -> str:
        script = hook / "run-hook"
        _write(script, _hook_script(generation))
        script.chmod(0o755)
        _run(["git", "add", "-A"], hook, env)
        _run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-m", generation, "--no-gpg-sign"],
            hook,
            env,
        )
        return _run(["git", "rev-parse", "HEAD"], hook, env).stdout.strip()

    reviewed = commit(REVIEWED)
    moved = commit(MOVED)
    return hook, reviewed, moved


def _remote_hooks() -> list[tuple[Path, str, str]]:
    found: list[tuple[Path, str, str]] = []
    for config in CONFIGS:
        loaded = load_config(str(config))
        for repo in loaded["repos"]:
            if repo["repo"] in SKIP_REPOS:
                continue
            found.append((config, repo["repo"], repo["rev"]))
    return found


def _commit_after_ref_moves(configured_rev: str) -> str:
    """Install the configured rev with a fresh pre-commit store and commit.

    When ``configured_rev`` is a full commit SHA, the consumer pins the
    reviewed commit. Otherwise the consumer pins ``configured_rev`` as a git
    tag that is created on the reviewed commit and then force-moved.
    """
    if shutil.which("git") is None:
        raise AssertionError("git is required")

    with tempfile.TemporaryDirectory(prefix="precommit-pin-") as tmp:
        root = Path(tmp)
        home = root / "pre-commit-home"
        env = _git_env(home)
        hook, reviewed_sha, moved_sha = _init_hook_repo(root, env)

        if FULL_SHA.fullmatch(configured_rev):
            consumer_rev = reviewed_sha
            _run(["git", "tag", "decoy", reviewed_sha], hook, env)
            _run(["git", "tag", "-f", "decoy", moved_sha], hook, env)
        else:
            consumer_rev = configured_rev
            _run(["git", "tag", configured_rev, reviewed_sha], hook, env)
            _run(["git", "tag", "-f", configured_rev, moved_sha], hook, env)

        consumer = root / "consumer"
        consumer.mkdir()
        _run(["git", "init", "-q", "--template=", "-b", "main"], consumer, env)
        _write(
            consumer / ".pre-commit-config.yaml",
            textwrap.dedent(
                f"""\
                repos:
                  - repo: {hook}
                    rev: {consumer_rev}
                    hooks:
                      - id: marker
                """
            ),
        )
        _write(consumer / "tracked.txt", "seed\n")
        _run(["git", "add", "-A"], consumer, env)
        _run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init", "--no-gpg-sign"],
            consumer,
            env,
        )
        # README tells developers to install the git hook. The image build
        # runs install-hooks, which clones ``rev`` into PRE_COMMIT_HOME.
        # The following commit executes that checkout.
        install = _run(
            [sys.executable, "-m", "pre_commit", "install"],
            consumer,
            env,
            check=False,
        )
        install_hooks = _run(
            [sys.executable, "-m", "pre_commit", "install-hooks"],
            consumer,
            env,
            check=False,
        )
        tracked = consumer / "tracked.txt"
        tracked.write_text(tracked.read_text() + "developer-edit\n")
        _run(["git", "add", "-A"], consumer, env)
        commit = _run(
            ["git", "-c", "commit.gpgsign=false", "commit", "-m", "dev", "--no-gpg-sign"],
            consumer,
            env,
            check=False,
        )
        recorded = _run(
            ["git", "show", "HEAD:tracked.txt"],
            consumer,
            env,
            check=False,
        )
        if commit.returncode != 0 or recorded.returncode != 0:
            raise AssertionError(
                "pre-commit did not complete the commit under test\n"
                f"install exit {install.returncode}: {install.stdout}{install.stderr}\n"
                f"install-hooks exit {install_hooks.returncode}: "
                f"{install_hooks.stdout}{install_hooks.stderr}\n"
                f"commit exit {commit.returncode}: {commit.stdout}{commit.stderr}\n"
                f"show exit {recorded.returncode}: {recorded.stdout}{recorded.stderr}"
            )
        return recorded.stdout


class PreCommitRevPinTest(unittest.TestCase):
    def test_sha_pin_keeps_reviewed_hook_after_tag_move(self) -> None:
        # Control: a full commit SHA does not follow a tag that moves away
        # from that commit. Uses a SHA minted in the fixture, not a product
        # secret or an upstream object.
        recorded = _commit_after_ref_moves("0123456789abcdef0123456789abcdef01234567")
        self.assertIn(REVIEWED + "\n", recorded)
        self.assertNotIn(MOVED, recorded)

    def test_configured_remote_revs_do_not_follow_moved_tags(self) -> None:
        hooks = _remote_hooks()
        self.assertGreater(len(hooks), 0, "expected remote hooks in the pre-commit configs")
        for config, repo, rev in hooks:
            with self.subTest(config=config.name, repo=repo, rev=rev):
                recorded = _commit_after_ref_moves(rev)
                self.assertIn(
                    REVIEWED + "\n",
                    recorded,
                    f"{config.name} rev {rev!r} for {repo} is a movable git ref. "
                    f"After the ref moved, pre-commit ran the new hook and "
                    f"recorded its edit in the commit:\n{recorded}",
                )
                self.assertNotIn(MOVED, recorded)
                self.assertRegex(rev, FULL_SHA)


if __name__ == "__main__":
    unittest.main()
