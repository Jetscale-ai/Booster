# Booster Repository Operations

<!-- markdownlint-disable MD013 -->

**Status:** Operational Details **Scope:** `Jetscale-ai/Booster` only
**Authority:** [Repository Constitution](../AGENTS.md)

---

## 1. Verification Oracles

### Go Validation

```bash
go test -v ./...
```

### Docker Validation

```bash
docker build --target booster-dev -t booster-test:booster-dev .
docker build --target booster -t booster-test:booster .
```

To verify all named stages:

```bash
python3 - <<'PY'
import re, subprocess
from pathlib import Path
stages = re.findall(r'^FROM\\s+.+?\\s+AS\\s+([\\w-]+)\\s*$', Path("Dockerfile").read_text(), re.M)
for stage in stages:
    subprocess.check_call(["docker", "build", "--target", stage, "-t", f"booster-test:{stage}", "."])
PY
```

### Workflow Verification

```bash
gh run list --repo Jetscale-ai/Booster --limit 10
gh run view <run-id> --repo Jetscale-ai/Booster
gh run view <run-id> --repo Jetscale-ai/Booster --log-failed
```

---

## 2. Release Topology

### Reusable Release Workflow

- File: `.github/workflows/release.yml`
- Caller contract:
  - `image_name`
  - optional `languages`
  - optional `dockerfile`
  - optional `test_command`
- This workflow publishes images and exposes release metadata to callers.

### Top-Level Fan-Out

- File: `.github/workflows/booster-release.yml`
- After a successful release on `main`, Booster dispatches:
  - `backend-base/.github/workflows/release-backend-base.yml`
  - `frontend/.github/workflows/pipeline.yml`

---

## 3. Namespace CI Expectations

- Preferred runner profile: `namespace-profile-jetscale-build`
- Preferred checkout: `namespacelabs/nscloud-checkout-action` (v8 series)
- Preferred remote builder setup: `namespacelabs/nscloud-setup-buildx-action`
  (v0 series)
- Pin every third-party action to a full commit SHA with the release as a
  trailing comment (`uses: owner/action@<sha> # vX.Y.Z`). Release jobs hand
  these actions the bot and registry tokens, so a moving tag would let whoever
  controls it run code with those credentials. Bump SHAs through reviewed pull
  requests (Dependabot opens them weekly).
- Opt JavaScript actions into Node 24 when possible:
  `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24=true`
- Booster container images ship Node.js `24.23.0` (LTS) with npm `11.21.3`.
  `node:24.23.0` has no `alpine3.22` tag, so the musl build is copied from
  `node:24.23.0-alpine3.23` onto Thruster's Alpine 3.22 runtime. GitHub Actions
  runtime pinning is a separate concern.

If a CI warning mentions Node 20, first check whether it comes from:

1. a GitHub-maintained action pinned to an old major
2. a third-party action with `runs.using: node20`
3. a false-positive deprecation annotation after opting into Node 24

---

## 4. Safety Boundaries

- Do not change reusable workflow inputs without updating all known callers.
- Do not remove Docker image tags (`latest`, semantic version, `sha-*`) without
  a deliberate migration plan.
- Do not add runtime tooling to Alpine images unless it is required by multiple
  downstream repositories.

## 5. Materialize Governance Capabilities

Keep a trusted `Jetscale-ai/Governance` checkout next to `booster`. From that
Governance checkout, run:

```bash
pnpm materialize:runtimes
pnpm govern --repo ../booster --dry-run
pnpm govern --repo ../booster
```

Booster tracks the `baseline` selection in
[`.agents/imports.json`](imports.json), not the generated bridge files or IDE
projections. Re-run the commands after updating Governance or moving the
checkout. The baseline does not install or enable additional pre-commit hooks.

## 6. Proposed Delivery Operations

The delivery steps below depend on the
[delivery policy](../AGENTS.md#delivery-policy); until it takes effect, agents
must not commit or push. The activation checks verify prerequisites for the
[unstable lane](../AGENTS.md#unstable-prerelease-publication); they do not
ratify the amendment or authorize running the proposed workflows early.

### Deliver a task branch or PR

1. Record the request or approved standing instructions, actual actor, exact
   branch and remote, scope, validators, and GitHub/CI effects. Verify the live
   classic protection and applicable repository and inherited rulesets against
   the identity used for the actual push. Recheck rules, validated head and
   remote tip immediately before pushing. Stop on missing evidence, a changed
   tip, or a non-fast-forward update; do not bypass controls.
2. Run the applicable local checks in
   [Verification Oracles](#1-verification-oracles) and record results. Preserve
   attribution and use the `audit_log:` commit rationale for material changes.
   For a PR to `main`, record the DR-007 risk rating against the current head
   and check provider requirements and all applicable holds. Verify a person's
   own approval on that head for High or Critical PRs to `main` and for any
   `unstable` to `main` promotion. Recheck the head, rating, approvals and
   required checks immediately before merge.
3. Merge only under separate authorization. `main` can trigger stable image
   publication and the Backend Base and Frontend dispatches described above;
   establish the effects before merging and follow any applicable production
   gates. No step authorizes a manual stable release or downstream dispatch.

### Activate the unstable lane

Before the first candidate, verify and record the published Governance and
Booster revisions, the human ratifying commit, and the matching validation and
publication workflows on Booster `main`. Verify that same-repository `unstable`
push and dispatch select the exact candidate, PRs and forks cannot publish, and
stable release entry points (including manual dispatch) reject unstable input.
Inspect tag and release triggers, registry consumers, and downstream workflows
for any alias movement, dispatch, or deployment. Missing evidence or an unknown
consumer keeps the lane closed. Once the workflows land, consult the unstable
release runbook (`docs/unstable-release.md`) for workflow entry points, job and
monitoring limits, and operator recovery. Verify those bounds before activation.

### Validate, publish, and recover one unstable candidate

1. Verify the lane is active and idle, then record the approved task or
   dispatch, actual actor, `origin/unstable` tip, proposed SHA, workflow
   revisions, expected destinations, validation oracle, deadline and recovery
   owner. Coordinate with other writers. For a protected ref, record the current
   actor, applicable gate and ruleset IDs, ref scope, explicit direct-update
   exemption mode, membership evidence and verification time. An aggregate
   protection flag, shared credential, admin access or trial push does not prove
   exemption. Recheck before push; stop if anything changed.
2. Use one authorized push or one manual validation dispatch on same-repository
   `refs/heads/unstable`, not both. Record the validation run and attempt and
   verify successful Go tests and Docker build and smoke checks for all eight
   targets on the exact SHA. The approved CI publisher, not the operator,
   publishes with `GITHUB_TOKEN`. Confirm the publisher run and attempt, source
   and workflow revisions, eight GHCR digests, immutable image tags, Git tag
   target and matching prerelease. Monitor only within the runbook's bounds.
3. Stop on failed or missing validation, stale source, collision, partial or
   uncertain publication, or timeout. Reconcile the run, refs and all eight
   destinations read-only; record what is verified, what is missing and who owns
   recovery. Do not automatically rerun. Reuse an existing artifact only if
   source and digest provenance match exactly. An authorized recovery run must
   recheck the full gate and use a fresh immutable candidate version if
   republishing. Leave any partial publication untouched, keep consumers on
   their last verified digests, and roll code corrections forward in a new
   validated candidate. Never retreat by resetting `unstable` or moving an
   existing tag or alias.
