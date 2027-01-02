"""Exercise the release scripts with real Bash/jq and fixture-only CLI calls."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
SOURCE = "a" * 40
OTHER_SOURCE = "b" * 40
REGISTRY = "ghcr.io/jetscale-ai"
THRUSTER_URL = "https://github.com/Jetscale-ai/Thruster"
THRUSTER_API = "curl https://api.github.com/repos/Jetscale-ai/Thruster"
THRUSTER_TAG = "v1.2.3-unstable.41.2"
RUNTIME = f"{REGISTRY}/thruster@sha256:{'1' * 64}"
DEV = f"{REGISTRY}/thruster-dev@sha256:{'2' * 64}"
REPO = "repos/Jetscale-ai/Booster"
TIP = f"gh {REPO}/git/ref/heads/unstable"
VERSION = "3.4.5-unstable.52.3"
TAG = f"v{VERSION}"
MATCHING_TAG = f"gh {REPO}/git/matching-refs/tags/{TAG}"
TARGETS = (
    "booster", "booster-dev", "booster-go", "booster-go-dev",
    "booster-js", "booster-ts-dev", "booster-py", "booster-py-dev",
)

MOCK = r'''
import json, sys
from pathlib import Path

tool = Path(sys.argv[0]).name
args = sys.argv[1:]
if tool == "curl":
    request = ("HEAD " if "--head" in args else "") + args[-1]
elif tool == "gh":
    request = " ".join(args[2:4]) if args[1:2] == ["--method"] else args[1]
else:
    request = " ".join(args)
key = f"{tool} {request}"
log = Path("calls.jsonl")
with log.open("a") as stream:
    print(json.dumps([key, args]), file=stream)
fixtures = json.loads(Path("fixtures.json").read_text())
if key not in fixtures:
    sys.exit(f"Unexpected mock call: {key}")
reply = fixtures[key]
if isinstance(reply, list):
    count = sum(json.loads(line)[0] == key for line in log.read_text().splitlines())
    if count > len(reply):
        sys.exit(f"Unexpected mock call: {key} (call {count})")
    reply = reply[count - 1]
if isinstance(reply, dict):
    headers = Path(args[args.index("--dump-header") + 1])
    headers.write_text(f"Docker-Content-Digest: {reply['digest']}\n")
    reply = "200"
print(reply)
'''


def resolver_fixtures():
    release = {
        "tag_name": THRUSTER_TAG, "prerelease": True, "draft": False,
        "author": {"login": "github-actions[bot]"}, "target_commitish": SOURCE,
        "body": f"Source: `{SOURCE}`\n\n- Runtime: `{RUNTIME}`\n- Dev: `{DEV}`",
    }
    fixtures = {
        f"{THRUSTER_API}/releases/tags/{THRUSTER_TAG}": json.dumps(release),
        f"{THRUSTER_API}/actions/runs/41/attempts/2": json.dumps({
            "id": 41, "run_attempt": 2, "conclusion": "success", "head_branch": "main",
            "path": ".github/workflows/publish-unstable.yml", "event": "workflow_run",
        }),
        f"{THRUSTER_API}/git/ref/tags/{THRUSTER_TAG}": json.dumps({
            "object": {"type": "commit", "sha": SOURCE},
        }),
    }
    for ref in (RUNTIME, DEV):
        image, digest = ref.split("@")
        fixtures[f"docker buildx imagetools inspect {image}:{THRUSTER_TAG[1:]} --format {{{{json .Manifest}}}}"] = json.dumps({"digest": digest})
        fixtures[f"docker buildx imagetools inspect {ref} --format {{{{json .Image}}}}"] = json.dumps({
            "config": {"Labels": {
                "org.opencontainers.image.revision": SOURCE,
                "org.opencontainers.image.source": THRUSTER_URL,
            }},
        })
    return fixtures


def manifest(image):
    return f"curl HEAD https://ghcr.io/v2/jetscale-ai/{image}/manifests/{VERSION}"


def publisher_fixtures(build="0.0.0-candidate.49.2"):
    fixtures = {
        f"gh {REPO}/releases/latest": "v3.4.5",
        TIP: SOURCE,
        MATCHING_TAG: "0",
        "gh graphql": "true",
        "docker image load --input candidate.tar": "",
        "docker login ghcr.io --username github-actions[bot] --password-stdin": "",
        f"gh POST {REPO}/git/refs": SOURCE,
        f"gh POST {REPO}/releases": f"https://github.com/Jetscale-ai/Booster/releases/tag/{TAG}",
    }
    for index, image in enumerate(TARGETS, 1):
        image_id, digest = f"sha256:{index:064x}", f"sha256:{index + 16:064x}"
        ref = f"{REGISTRY}/{image}:{VERSION}"
        fixtures[f"curl https://ghcr.io/token?service=ghcr.io&scope=repository:jetscale-ai/{image}:pull"] = '{"token":"fixture"}'
        fixtures[manifest(image)] = ["404", "404", {"digest": digest}]
        fixtures[f"docker image inspect --format {{{{json .}}}} booster-candidate:{image}"] = json.dumps({
            "Id": image_id, "Os": "linux", "Architecture": "amd64",
            "Config": {"Env": [f"BOOSTER_VERSION={build}"], "Labels": {
                "org.opencontainers.image.source": "https://github.com/Jetscale-ai/Booster",
                "org.opencontainers.image.revision": SOURCE,
                "ai.jetscale.thruster.release": THRUSTER_TAG,
                "ai.jetscale.thruster.runtime": RUNTIME,
                "ai.jetscale.thruster.dev": DEV,
            }},
        })
        fixtures[f"docker image tag {image_id} {ref}"] = ""
        fixtures[f"docker image push {ref}"] = f"{VERSION}: digest: {digest} size: 123"
    return fixtures


class UnstableReleaseTest(unittest.TestCase):
    def run_script(self, script, argument, fixtures, **environment):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            mock = root / "mock"
            mock.write_text(f"#!{sys.executable}\n" + MOCK)
            mock.chmod(0o755)
            for name in ("curl", "gh", "docker"):
                (root / name).symlink_to(mock)
            # Never fall back to the host PATH or inherit its credentials/config.
            for name in ("bash", "jq", "mktemp", "rm", "tee", "awk", "cat"):
                executable = shutil.which(name)
                self.assertIsNotNone(executable, f"Missing script prerequisite: {name}")
                (root / name).symlink_to(executable)
            (root / "fixtures.json").write_text(json.dumps(fixtures))
            log = root / "calls.jsonl"
            summary = root / "summary"
            log.touch()
            summary.touch()
            result = subprocess.run(
                [root / "bash", SCRIPTS / script, argument], cwd=root,
                env={"PATH": directory, "HOME": directory, "TMPDIR": directory,
                     "GITHUB_STEP_SUMMARY": str(summary), **environment},
                capture_output=True, text=True, timeout=20,
            )
            self.assertNotIn("Unexpected mock call:", result.stderr)
            return result, [json.loads(line) for line in log.read_text().splitlines()], summary.read_text()

    def publish(self, fixtures, **overrides):
        context = {
            "GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_run",
            "GITHUB_REF": "refs/heads/main", "GITHUB_REPOSITORY": "Jetscale-ai/Booster",
            "GITHUB_SERVER_URL": "https://github.com", "GITHUB_RUN_ID": "52",
            "GITHUB_RUN_ATTEMPT": "3", "GITHUB_SHA": OTHER_SOURCE,
            "GITHUB_ACTOR": "github-actions[bot]", "GH_TOKEN": "fixture",
            "SOURCE_SHA": SOURCE, "SOURCE_RUN": "49", "SOURCE_ATTEMPT": "2",
        }
        return self.run_script("publish-unstable.sh", "candidate.tar", fixtures, **(context | overrides))

    def assert_rejected(self, result, message):
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_invalid_thruster_tag_makes_no_requests(self):
        result, calls, _ = self.run_script("resolve-thruster.sh", "v1.2.3-unstable.41", {})
        self.assertEqual(calls, [])
        self.assert_rejected(result, "Expected an exact Thruster prerelease tag")

    def test_resolver_rejects_incomplete_or_mismatched_provenance(self):
        release_key = f"{THRUSTER_API}/releases/tags/{THRUSTER_TAG}"
        cases = (
            ("missing dev digest", "Thruster release digest does not match the registry", "body", f"Source: `{SOURCE}`\n- Runtime: `{RUNTIME}`"),
            ("different source", "Thruster release source does not match the Git tag", "target_commitish", OTHER_SOURCE),
        )
        for case, message, field, value in cases:
            with self.subTest(case=case):
                fixtures = resolver_fixtures()
                release = json.loads(fixtures[release_key])
                release[field] = value
                fixtures[release_key] = json.dumps(release)
                result, _, _ = self.run_script("resolve-thruster.sh", THRUSTER_TAG, fixtures)
                self.assert_rejected(result, message)
                self.assertEqual(result.stdout, "")

    def test_publisher_rejects_wrong_context_before_requests(self):
        result, calls, _ = self.publish({}, GITHUB_EVENT_NAME="workflow_dispatch")
        self.assertEqual(calls, [])
        self.assert_rejected(result, "Run only in the main-branch Booster unstable publisher")

    def test_publisher_preflight_stops_without_mutating(self):
        cases = (
            (TIP, OTHER_SOURCE, "Unstable tip changed"),
            (MATCHING_TAG, "1", "Git tag already exists"),
            (manifest("booster-py-dev"), "200", "Registry tag exists"),
        )
        for key, value, message in cases:
            with self.subTest(check=message):
                fixtures = publisher_fixtures()
                fixtures[key] = value
                result, calls, summary = self.publish(fixtures)
                self.assert_rejected(result, message)
                self.assertIn(key, [call for call, _ in calls])
                self.assertFalse(any(call.startswith(("gh POST ", "docker ")) for call, _ in calls), calls)
                self.assertEqual(summary, "")

    def test_publisher_rejects_wrong_candidate_build_version(self):
        result, calls, _ = self.publish(publisher_fixtures(build="0.0.0-candidate.49.1"))
        self.assert_rejected(result, "Wrong image provenance: booster")
        self.assertFalse(any(call.startswith(("gh POST ", "docker login ", "docker image tag ", "docker image push ")) for call, _ in calls), calls)

    def test_publish_aligns_all_image_tags_and_the_prerelease(self):
        result, calls, summary = self.publish(publisher_fixtures())
        self.assertEqual(result.returncode, 0, result.stderr)
        writes = [(key, args) for key, args in calls if key.startswith(("docker image tag ", "docker image push ", "gh POST "))]
        expected = []
        for index, image in enumerate(TARGETS, 1):
            ref = f"{REGISTRY}/{image}:{VERSION}"
            expected.extend((f"docker image tag sha256:{index:064x} {ref}", f"docker image push {ref}"))
            self.assertIn(f"`{REGISTRY}/{image}@sha256:{index + 16:064x}`", summary)
        self.assertEqual([key for key, _ in writes], expected + [f"gh POST {REPO}/git/refs", f"gh POST {REPO}/releases"])
        self.assertIn(f"ref=refs/tags/{TAG}", writes[-2][1])
        self.assertIn(f"sha={SOURCE}", writes[-2][1])
        for field in (f"tag_name={TAG}", f"target_commitish={SOURCE}", "prerelease=true", "make_latest=false"):
            self.assertIn(field, writes[-1][1])
