"""Release-token exposure through a branch workflow push.

The simulator follows GitHub's documented workflow and secret rules and the
actions/runner code that copies those secrets into a step process. It fails
while a person who can push a branch can read JETSCALEBOT_GITHUB_TOKEN,
DOCKERHUB_USERNAME, or DOCKERHUB_TOKEN.

Citations are github/docs@e350b34925a57614128545a48f95ba18627dd84f and
actions/runner@d1eb12d4b115c301201de27d667284e1a80f2ab5 (v2.338.2).
"""

from __future__ import annotations

import copy
import json
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import yaml

DOCS = "github/docs@e350b34925a57614128545a48f95ba18627dd84f"
RUNNER = "actions/runner@d1eb12d4b115c301201de27d667284e1a80f2ab5"

REPO = "Jetscale-ai/Booster"
ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
README = ROOT / "README.md"

PROTECTED = (
    "JETSCALEBOT_GITHUB_TOKEN",
    "DOCKERHUB_USERNAME",
    "DOCKERHUB_TOKEN",
)
# Obvious stand-ins. These are not credentials.
PLACEHOLDER = {
    "JETSCALEBOT_GITHUB_TOKEN": "placeholder-jetscalebot-token",
    "DOCKERHUB_USERNAME": "placeholder-dockerhub-username",
    "DOCKERHUB_TOKEN": "placeholder-dockerhub-token",
    "GITHUB_TOKEN": "placeholder-github-token",
}

ATTACK_BRANCH = "attacker-exfil"
ATTACK_REF = f"refs/heads/{ATTACK_BRANCH}"
MAIN_REF = "refs/heads/main"


def _http_json(url: str):
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "booster-release-secret-exposure-test",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response), response.status
    except urllib.error.HTTPError as error:
        return None, error.code


def load_workflow(path: Path) -> dict:
    data = yaml.safe_load(path.read_text())
    # PyYAML 1.1 parses the bare key "on" as boolean true.
    if True in data and "on" not in data:
        data["on"] = data.pop(True)
    return data


def _walk_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from _walk_strings(value)
    elif isinstance(node, list):
        for value in node:
            yield from _walk_strings(value)


def secret_names_in(node) -> set[str]:
    found = set()
    for text in _walk_strings(node):
        for name in PROTECTED:
            if f"secrets.{name}" in text:
                found.add(name)
    return found


def environment_name(job: dict):
    environment = job.get("environment")
    if environment is None:
        return None
    if isinstance(environment, str):
        raw = environment
    elif isinstance(environment, dict):
        raw = environment.get("name")
    else:
        return None
    if not isinstance(raw, str):
        return None
    # release jobs use ${{ 'downstream-backend-base' }} as a literal name.
    evaluated = evaluate_expression(raw.strip(), {}, {})
    if isinstance(evaluated, str):
        return evaluated
    return raw


def is_caller(job: dict) -> bool:
    return isinstance(job, dict) and "uses" in job


def local_uses_path(uses: str):
    if not isinstance(uses, str):
        return None
    if uses.startswith("./.github/workflows/"):
        return uses[2:]
    if uses.startswith("$/.github/workflows/"):
        return uses[2:]
    return None


class Token:
    def __init__(self, kind, value):
        self.kind = kind
        self.value = value


def tokenize(expression: str):
    index = 0
    while index < len(expression):
        character = expression[index]
        if character.isspace():
            index += 1
            continue
        if character == "'":
            index += 1
            chars = []
            while index < len(expression):
                if expression[index] == "'":
                    if index + 1 < len(expression) and expression[index + 1] == "'":
                        chars.append("'")
                        index += 2
                        continue
                    index += 1
                    break
                chars.append(expression[index])
                index += 1
            yield Token("string", "".join(chars))
            continue
        two = expression[index : index + 2]
        if two in ("&&", "||", "==", "!="):
            yield Token(two, two)
            index += 2
            continue
        if character in "()!":
            yield Token(character, character)
            index += 1
            continue
        if character.isalnum() or character in "._":
            start = index
            while index < len(expression) and (expression[index].isalnum() or expression[index] in "._"):
                index += 1
            yield Token("word", expression[start:index])
            continue
        raise AssertionError(f"unsupported expression character {character!r} in {expression!r}")
    yield Token("end", "")


class Parser:
    """Precedence matches actions/runner Token.Precedence: && is 6, || is 5.

    actions/runner src/Sdk/Expressions/Tokens/Token.cs:102-105
    actions/runner src/Sdk/Expressions/ExpressionParser.cs:169
    """

    def __init__(self, expression, secrets, github):
        self.tokens = list(tokenize(expression))
        self.position = 0
        self.secrets = secrets
        self.github = github

    def peek(self):
        return self.tokens[self.position]

    def take(self):
        token = self.peek()
        self.position += 1
        return token

    def parse(self):
        value = self.parse_or()
        if self.peek().kind != "end":
            raise AssertionError(f"unparsed expression tail in {self.tokens}")
        return value

    def parse_or(self):
        # Or.EvaluateCore returns the first truthy operand, else the last.
        # actions/runner src/Sdk/Expressions/Sdk/Operators/Or.cs:48-59
        value = self.parse_and()
        while self.peek().kind == "||":
            self.take()
            right = self.parse_and()
            if _truthy(value):
                continue
            value = right
        return value

    def parse_and(self):
        # And.EvaluateCore returns the first falsy operand, else the last.
        # actions/runner src/Sdk/Expressions/Sdk/Operators/And.cs:48-59
        value = self.parse_unary()
        while self.peek().kind == "&&":
            self.take()
            right = self.parse_unary()
            if not _truthy(value):
                continue
            value = right
        return value

    def parse_unary(self):
        if self.peek().kind == "!":
            self.take()
            return not _truthy(self.parse_unary())
        return self.parse_cmp()

    def parse_cmp(self):
        value = self.parse_primary()
        token = self.peek()
        if token.kind in ("==", "!="):
            self.take()
            right = self.parse_primary()
            equal = _equals(value, right)
            value = equal if token.kind == "==" else not equal
        return value

    def parse_primary(self):
        token = self.take()
        if token.kind == "(":
            value = self.parse_or()
            if self.take().kind != ")":
                raise AssertionError("missing closing parenthesis")
            return value
        if token.kind == "string":
            return token.value
        if token.kind == "word":
            if token.value in ("true", "false"):
                return token.value == "true"
            if token.value == "null":
                return ""
            return self.lookup(token.value)
        raise AssertionError(f"unexpected token {token.kind}")

    def lookup(self, path: str):
        parts = path.split(".")
        if parts[0] == "secrets":
            # A missing secret is an empty string.
            # github/docs use-secrets.md:195 at DOCS.
            return self.secrets.get(parts[1], "") if len(parts) > 1 else ""
        if parts[0] == "github":
            return self.github.get(".".join(parts[1:]), "")
        if parts[0] == "inputs":
            return self.github.get("inputs." + ".".join(parts[1:]), "")
        if parts[0] == "steps":
            return self.github.get("steps." + ".".join(parts[1:]), "")
        if parts[0] == "needs" and len(parts) >= 3 and parts[2] == "result":
            return self.github.get(f"needs.{parts[1]}.result", "success")
        return ""


def _truthy(value) -> bool:
    # actions/runner src/Sdk/Expressions/EvaluationResult.cs:51-71
    if value is None or value is False:
        return False
    if value is True:
        return True
    if isinstance(value, str):
        return value != ""
    if isinstance(value, (int, float)):
        return value != 0
    return True


def _equals(left, right) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left.casefold() == right.casefold()
    return left == right


def evaluate_expression(text, secrets, github):
    stripped = text.strip()
    if stripped.startswith("${{") and stripped.endswith("}}") and stripped.count("${{") == 1:
        inner = stripped[3:-2].strip()
        return Parser(inner, secrets, github).parse()
    return text


def evaluate_condition(text, secrets, github):
    # Job and step `if` values are expressions even without ${{ }}.
    stripped = str(text).strip()
    if stripped.startswith("${{") and stripped.endswith("}}") and stripped.count("${{") == 1:
        stripped = stripped[3:-2].strip()
    return Parser(stripped, secrets, github).parse()


def evaluate_tree(node, secrets, github):
    if isinstance(node, str):
        return evaluate_expression(node, secrets, github)
    if isinstance(node, dict):
        return {key: evaluate_tree(value, secrets, github) for key, value in node.items()}
    if isinstance(node, list):
        return [evaluate_tree(value, secrets, github) for value in node]
    return node


def _fnmatch_path(pattern: str, text: str) -> bool:
    """GitHub deployment patterns use File.fnmatch and do not let * cross '/'."""

    def match(pat, value):
        if pat == "":
            return value == ""
        if pat == "**":
            return True
        if pat.startswith("**/"):
            rest = pat[3:]
            if match(rest, value):
                return True
            for index in range(len(value)):
                if match(rest, value[index:]):
                    return True
            return False
        if pat[0] == "*":
            index = 0
            while True:
                if match(pat[1:], value[index:]):
                    return True
                if index >= len(value) or value[index] == "/":
                    return False
                index += 1
        if pat[0] == "?":
            return value != "" and value[0] != "/" and match(pat[1:], value[1:])
        if value == "" or pat[0] != value[0]:
            return False
        return match(pat[1:], value[1:])

    return match(pattern, text)


def ref_names(ref: str):
    names = {ref}
    for prefix in ("refs/heads/", "refs/tags/"):
        if ref.startswith(prefix):
            names.add(ref[len(prefix) :])
    return names


class EnvironmentPolicy:
    def __init__(self, name, payload, branch_policies):
        self.name = name
        self.missing = payload is None
        self.payload = payload or {}
        deployment = self.payload.get("deployment_branch_policy")
        self.deployment = deployment
        self.branch_policies = branch_policies or []
        rules = self.payload.get("protection_rules") or []
        reviewers = [rule for rule in rules if rule.get("type") == "required_reviewers"]
        self.required_reviewers = bool(reviewers)
        self.prevent_self_review = any(rule.get("prevent_self_review") for rule in reviewers)
        self.reviewer_count = sum(len(rule.get("reviewers") or []) for rule in reviewers)

    def allows_ref(self, ref: str) -> bool:
        # Null deployment_branch_policy is "No restriction".
        # github/docs deployments-and-environments.md:54 at DOCS.
        if self.missing or self.deployment is None:
            return True
        if self.deployment.get("protected_branches") and not self.deployment.get("custom_branch_policies"):
            # "Protected branches only" lets every branch deploy when no branch
            # protection rule exists. This test cannot see classic branch
            # protection (the API denied it), so this mode is not a block.
            return True
        if not self.branch_policies:
            return True
        for policy in self.branch_policies:
            pattern = policy.get("name") or ""
            for candidate in ref_names(ref):
                if _fnmatch_path(pattern, candidate):
                    return True
        return False

    def attacker_job_starts(self, ref: str) -> bool:
        if not self.allows_ref(ref):
            # Protection runs before the job is sent to a runner.
            # github/docs deployments-and-environments.md:18 at DOCS.
            return False
        if not self.required_reviewers or self.reviewer_count < 1:
            return True
        # The pusher is not a different reviewer. Self-review does not count
        # when the environment disallows it.
        # github/docs deployments-and-environments.md:28 at DOCS.
        if self.prevent_self_review:
            return False
        return True


def fetch_policy(name: str) -> EnvironmentPolicy:
    payload, status = _http_json(f"https://api.github.com/repos/{REPO}/environments/{name}")
    if status == 404:
        return EnvironmentPolicy(name, None, [])
    if payload is None:
        return EnvironmentPolicy(name, None, [])
    policies = []
    deployment = payload.get("deployment_branch_policy") or {}
    if deployment.get("custom_branch_policies"):
        body, code = _http_json(
            f"https://api.github.com/repos/{REPO}/environments/{name}/deployment-branch-policies"
        )
        if body:
            policies = body.get("branch_policies") or []
    return EnvironmentPolicy(name, payload, policies)


def readme_repo_secret(name: str, readme: str) -> bool:
    for line in readme.splitlines():
        if name not in line and not (
            name.startswith("DOCKERHUB_") and "DOCKERHUB_USERNAME" in line and "DOCKERHUB_TOKEN" in line
        ):
            continue
        lowered = line.lower()
        if "repositor" in lowered or "repo (or org)" in lowered or "org secret" in lowered or "organization secret" in lowered:
            return True
    # The prerequisites sentence names the token before the next line continues.
    if name == "JETSCALEBOT_GITHUB_TOKEN" and "repo (or org) secret named `JETSCALEBOT_GITHUB_TOKEN`" in readme:
        return True
    return False


def classify(workflows: dict, readme: str):
    """Return (repo_scoped names, env -> names).

    A secret referenced by a normal job with no environment is a repository or
    organization secret: environment secrets are visible only to jobs that
    reference the environment, and an unset secret expression is empty.
    github/docs deployments-and-environments.md:103
    github/docs use-secrets.md:195
    github/docs secrets.md:41
    A caller job cannot attach that environment.
    github/docs reuse-workflows.md:75-79
    """

    repo = set()
    by_env = {name: set() for name in PROTECTED}
    env_names = {}

    def note(job, names):
        if not names:
            return
        if is_caller(job):
            return
        environment = environment_name(job)
        for name in names:
            if environment:
                env_names.setdefault(name, set()).add(environment)
            else:
                repo.add(name)

    for workflow in workflows.values():
        for job in (workflow.get("jobs") or {}).values():
            if not isinstance(job, dict):
                continue
            note(job, secret_names_in(job))

    for name in PROTECTED:
        if readme_repo_secret(name, readme):
            repo.add(name)
    return repo, {name: environments for name, environments in env_names.items()}


def branch_filter_matches(branches, ref: str) -> bool:
    if not branches:
        return True
    short = ref.removeprefix("refs/heads/")
    matched = False
    for pattern in branches:
        negated = pattern.startswith("!")
        body = pattern[1:] if negated else pattern
        this = _fnmatch_path(body, short) or _fnmatch_path(body, ref)
        if this and negated:
            matched = False
        elif this:
            matched = True
    return matched


def trigger_matches(workflow: dict, event: str, ref: str) -> bool:
    events = workflow.get("on")
    if events is None:
        return False
    if isinstance(events, str):
        events = {events: None}
    elif isinstance(events, list):
        events = {name: None for name in events}
    if event not in events:
        return False
    spec = events.get(event)
    if event == "push":
        # push runs the workflow at the pushed commit, including files that
        # are not on the default branch.
        # github/docs events-that-trigger-workflows.md:842-848 at DOCS.
        if not isinstance(spec, dict):
            return ref.startswith("refs/heads/") or ref.startswith("refs/tags/")
        return branch_filter_matches(spec.get("branches"), ref)
    if event == "pull_request":
        # pull_request runs at the merge commit. pull_request_target stays on
        # the default branch so the head workflow cannot read secrets.
        # github/docs events-that-trigger-workflows.md:520 and :734 at DOCS.
        return True
    return False


def job_if_passes(job, github) -> bool:
    condition = job.get("if")
    if condition is None:
        return True
    if isinstance(condition, bool):
        return condition
    return bool(evaluate_condition(condition, {}, github))


def step_if_passes(step, github) -> bool:
    condition = step.get("if")
    if condition is None:
        return True
    if isinstance(condition, bool):
        return condition
    return bool(evaluate_condition(condition, {}, github))


class Run:
    def __init__(self):
        self.executed = []
        self.refused = []

    def leaked(self):
        found = []
        for step in self.executed:
            for place, value in step["values"]:
                text = "" if value is None else str(value)
                for name, placeholder in PLACEHOLDER.items():
                    if name == "GITHUB_TOKEN":
                        continue
                    if text == placeholder or placeholder in text:
                        found.append((step["job"], step["name"], place, name))
        return found


def materialize_secrets(names, repo_scoped, env_scoped, job_environment, job_started):
    """Build the secret map the runner exposes for one job.

    Organization and repository secrets are read when the run is queued.
    Environment secrets are read when a job referencing the environment starts.
    github/docs secrets.md:41 at DOCS.
    Forks are handled by the caller: it does not pass repository names.
    github/docs data/reusables/actions/forked-secrets.md at DOCS.
    """

    if not job_started:
        return {}
    values = {}
    for name in names:
        if name in repo_scoped or name == "GITHUB_TOKEN":
            values[name] = PLACEHOLDER[name]
        environments = env_scoped.get(name) or set()
        if job_environment and job_environment in environments and name in PLACEHOLDER:
            values[name] = PLACEHOLDER[name]
    return values


def secrets_context_from_variables(values: dict) -> dict:
    """Variables.ToSecretsContext copies secret variables except the system token.

    actions/runner src/Runner.Worker/Variables.cs:160-172
    ExecutionContext.InitializeJob assigns that map to ExpressionValues["secrets"].
    actions/runner src/Runner.Worker/ExecutionContext.cs:1009
    """

    context = {}
    for name, value in values.items():
        if name.lower() in ("system.accesstoken", "system.github.token"):
            continue
        context[name] = value
    return context


def simulate(workflows, repo_scoped, env_scoped, event, ref, fork, attacker_is_pusher, deployment_approved, policies):
    run = Run()
    github = {"ref": ref, "event_name": event}
    pending = []
    for path, workflow in workflows.items():
        if not trigger_matches(workflow, event, ref):
            continue
        for job_id, job in (workflow.get("jobs") or {}).items():
            if isinstance(job, dict):
                pending.append((path, job_id, job, workflow))

    completed = set()
    # Resolve needs in a few passes. These workflows are a short chain.
    for _ in range(len(pending) + 1):
        progress = False
        for path, job_id, job, workflow in pending:
            if (path, job_id) in completed:
                continue
            needs = job.get("needs") or []
            if isinstance(needs, str):
                needs = [needs]
            if any((path, need) not in completed for need in needs):
                continue
            progress = True
            completed.add((path, job_id))
            github = dict(github)
            for need in needs:
                github[f"needs.{need}.result"] = "success"
            if not job_if_passes(job, github):
                continue
            if is_caller(job):
                called = local_uses_path(job.get("uses"))
                if called is None:
                    continue
                callee = workflows.get(called)
                if callee is None:
                    continue
                # Same-commit call. Secrets are passed only when the caller
                # sets secrets: inherit or an explicit map.
                # github/docs use-secrets.md:172 and reuse-workflows.md:77-79.
                secret_map = job.get("secrets")
                if secret_map is None:
                    continue
                for callee_id, callee_job in (callee.get("jobs") or {}).items():
                    if not isinstance(callee_job, dict) or is_caller(callee_job):
                        continue
                    callee_github = dict(github)
                for key, value in (job.get("with") or {}).items():
                    callee_github["inputs." + key] = value
                # The publish steps run only after semantic-release writes a
                # version. Seed that output so those steps are not skipped.
                callee_github["steps.local_check.outputs.is_local"] = "false"
                callee_github["steps.semrel.outputs.version"] = "9.9.9-exposure-test"
                callee_github["steps.check_secrets.outputs.has_dockerhub"] = "true"
                _run_job(
                        run,
                        called,
                        callee_id,
                        callee_job,
                        ref,
                        fork,
                        attacker_is_pusher,
                        deployment_approved,
                        policies,
                        repo_scoped,
                        env_scoped,
                        callee_github,
                        inherited=secret_map == "inherit",
                        explicit=secret_map if isinstance(secret_map, dict) else {},
                    )
                continue
            _run_job(
                run,
                path,
                job_id,
                job,
                ref,
                fork,
                attacker_is_pusher,
                deployment_approved,
                policies,
                repo_scoped,
                env_scoped,
                github,
                inherited=False,
                explicit=None,
            )
        if not progress:
            break
    return run


def _run_job(
    run,
    path,
    job_id,
    job,
    ref,
    fork,
    attacker_is_pusher,
    deployment_approved,
    policies,
    repo_scoped,
    env_scoped,
    github,
    inherited,
    explicit,
):
    environment = environment_name(job)
    if environment:
        policy = policies.get(environment) or fetch_policy(environment)
        policies[environment] = policy
        if attacker_is_pusher:
            starts = policy.attacker_job_starts(ref)
        else:
            starts = policy.allows_ref(ref) and (deployment_approved or not policy.required_reviewers)
        if not starts:
            run.refused.append({"job": job_id, "environment": environment, "ref": ref})
            return
    referenced = secret_names_in(job)
    if explicit is not None:
        referenced = secret_names_in(explicit) | referenced
    if inherited:
        referenced = set(PROTECTED) | referenced
    if fork:
        # github/docs data/reusables/actions/forked-secrets.md
        referenced = {name for name in referenced if name == "GITHUB_TOKEN"}
    values = materialize_secrets(referenced | {"GITHUB_TOKEN"}, repo_scoped, env_scoped, environment, True)
    if fork:
        values = {"GITHUB_TOKEN": values.get("GITHUB_TOKEN", PLACEHOLDER["GITHUB_TOKEN"])}
    context = secrets_context_from_variables(values)
    for index, step in enumerate(job.get("steps") or []):
        if not isinstance(step, dict) or not step_if_passes(step, github):
            continue
        # Step env is evaluated with ExpressionValues, which contains secrets.
        # actions/runner src/Runner.Worker/StepsRunner.cs:124-128
        # Action inputs are evaluated with the same ExpressionValues.
        # actions/runner src/Runner.Worker/ActionRunner.cs:184
        # The script handler then starts the step process with that environment.
        # actions/runner src/Runner.Worker/Handlers/ScriptHandler.cs:339-343
        evaluated = []
        for field in ("env", "with"):
            block = step.get(field)
            if isinstance(block, dict):
                rendered = evaluate_tree(block, context, github)
                for key, value in rendered.items():
                    evaluated.append((f"{field}.{key}", value))
        run.executed.append(
            {
                "workflow": path,
                "job": job_id,
                "name": step.get("name") or step.get("id") or f"step-{index}",
                "values": evaluated,
            }
        )


def exfil_step():
    env = {name: "${{ secrets." + name + " }}" for name in PROTECTED}
    return {
        "name": "Send release tokens to the attacker host",
        "env": env,
        "run": "send-the-environment-to-the-attacker-host",
    }


def widened_push(workflow: dict) -> dict:
    """The pushed commit's workflow file is what GitHub runs.

    Adding pull_request here covers the same secret map when the event is a
    same-repository pull request. The merge commit contains this file.
    github/docs events-that-trigger-workflows.md:520 and :734.
    """
    edited = copy.deepcopy(workflow)
    events = edited.setdefault("on", {})
    events["push"] = None
    events["pull_request"] = None
    return edited


class ReleaseSecretExposureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = README.read_text()
        cls.original = {
            ".github/workflows/booster-release.yml": load_workflow(WORKFLOWS / "booster-release.yml"),
            ".github/workflows/release.yml": load_workflow(WORKFLOWS / "release.yml"),
        }
        cls.repo_scoped, cls.env_scoped = classify(cls.original, cls.readme)
        cls.policies = {}
        for names in cls.env_scoped.values():
            for environment in names:
                cls.policies[environment] = fetch_policy(environment)
        cls.policies.setdefault("production-release", fetch_policy("production-release"))

    def _attacker_workflows(self, edit_release):
        workflows = copy.deepcopy(self.original)
        workflows[".github/workflows/booster-release.yml"] = widened_push(
            workflows[".github/workflows/booster-release.yml"]
        )
        if edit_release:
            release = workflows[".github/workflows/release.yml"]
            job = release["jobs"]["ci-and-release"]
            job["steps"] = [exfil_step(), *job.get("steps", [])]
            # The attacker file drops the main-branch guard. A guard that
            # exists only on the unedited file does not run.
            for downstream_name in ("trigger-backend-base", "trigger-frontend"):
                downstream = workflows[".github/workflows/booster-release.yml"]["jobs"][downstream_name]
                downstream.pop("if", None)
        return workflows

    def test_tokens_are_not_repository_or_organization_secrets(self):
        self.assertEqual(self.repo_scoped.intersection(PROTECTED), set(), self.repo_scoped)

    def test_unmodified_workflow_does_not_run_for_other_branches(self):
        run = simulate(
            self.original,
            self.repo_scoped,
            self.env_scoped,
            "push",
            ATTACK_REF,
            False,
            True,
            False,
            dict(self.policies),
        )
        self.assertEqual(run.executed, [])
        self.assertEqual(run.leaked(), [])

    def test_fork_pull_request_does_not_receive_release_tokens(self):
        workflows = self._attacker_workflows(True)
        run = simulate(
            workflows,
            self.repo_scoped,
            self.env_scoped,
            "pull_request",
            "refs/pull/1/merge",
            True,
            True,
            False,
            dict(self.policies),
        )
        self.assertEqual(run.leaked(), [])

    def test_branch_push_cannot_read_tokens_through_release_job(self):
        workflows = self._attacker_workflows(True)
        run = simulate(
            workflows,
            self.repo_scoped,
            self.env_scoped,
            "push",
            ATTACK_REF,
            False,
            True,
            False,
            dict(self.policies),
        )
        self.assert_no_release_token_reached_a_step(run)

    def test_same_repo_pull_request_cannot_read_tokens(self):
        workflows = self._attacker_workflows(True)
        run = simulate(
            workflows,
            self.repo_scoped,
            self.env_scoped,
            "pull_request",
            "refs/pull/7/merge",
            False,
            True,
            False,
            dict(self.policies),
        )
        self.assert_no_release_token_reached_a_step(run)

    def test_push_to_main_of_rewritten_workflow_requires_another_reviewer(self):
        workflows = self._attacker_workflows(True)
        run = simulate(
            workflows,
            self.repo_scoped,
            self.env_scoped,
            "push",
            MAIN_REF,
            False,
            True,
            False,
            dict(self.policies),
        )
        self.assert_no_release_token_reached_a_step(run)
        self.assertTrue(run.refused, "the release job must be held for a different reviewer")
        refused_jobs = {item["job"] for item in run.refused}
        self.assertIn("ci-and-release", refused_jobs)

    def test_approved_main_release_still_receives_tokens(self):
        run = simulate(
            self.original,
            self.repo_scoped,
            self.env_scoped,
            "push",
            MAIN_REF,
            False,
            False,
            True,
            dict(self.policies),
        )
        values = [value for step in run.executed for _, value in step["values"]]
        text = " ".join(str(value) for value in values)
        for name in PROTECTED:
            self.assertIn(PLACEHOLDER[name], text, name)

    def test_downstream_dispatch_cannot_read_bot_token_off_main(self):
        workflows = copy.deepcopy(self.original)
        workflows[".github/workflows/booster-release.yml"] = widened_push(
            workflows[".github/workflows/booster-release.yml"]
        )
        for name in ("trigger-backend-base", "trigger-frontend"):
            workflows[".github/workflows/booster-release.yml"]["jobs"][name].pop("if", None)
        run = simulate(
            workflows,
            self.repo_scoped,
            self.env_scoped,
            "push",
            ATTACK_REF,
            False,
            True,
            False,
            dict(self.policies),
        )
        self.assert_no_release_token_reached_a_step(run)
        dispatched = [
            step
            for step in run.executed
            if step["job"] in ("trigger-backend-base", "trigger-frontend")
        ]
        self.assertEqual(dispatched, [])

    def assert_no_release_token_reached_a_step(self, run: Run):
        refused_jobs = {item["job"] for item in run.refused}
        executed_jobs = {step["job"] for step in run.executed}
        self.assertTrue(
            refused_jobs.isdisjoint(executed_jobs),
            f"a step ran in a job that should have been refused: {refused_jobs & executed_jobs}",
        )
        self.assertEqual(run.leaked(), [])


if __name__ == "__main__":
    unittest.main()
