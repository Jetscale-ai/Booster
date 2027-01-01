# Jetscale Booster Constitution

<!-- markdownlint-disable MD013 -->

**Status:** Ratified baseline; governance and delivery amendment proposed
**Version:** 3.0.0 **Blueprint:** `library`
([library blueprint](https://github.com/Jetscale-ai/Governance/blob/main/.agents/codex/blueprints/library.md))
**Stack:** `go-mod`
([Go modules stack](https://github.com/Jetscale-ai/Governance/blob/main/.agents/codex/stacks/go-mod.md))
**Authority:**
[Supreme Constitution](https://github.com/Jetscale-ai/Governance/blob/main/AGENTS.md)
**Management Source:** `../governance/` (proposed)

This document is the delegated constitution for `Jetscale-ai/Booster`. It adapts
the Governance constitution to a shared CI/CD tooling repository that publishes
base images, reusable workflows, and downstream pipeline handoffs.

---

## 0. Situational Awareness (Required Context)

### 0.1 Universal Red Lines (Excerpt)

- The published baseline prohibits agent commits and pushes. The proposed
  [delivery policy](#delivery-policy) and
  [unstable lane](#unstable-prerelease-publication) grant nothing before their
  respective activation conditions are met.
- Agents must never create Git tags, publish releases, or move stable image
  aliases by hand.
- Agents must never output, log, or persist secrets.
- Agents must never impersonate humans.

### 0.2 Default Failure Mode

If instructions conflict, evidence is ambiguous, or blast radius is unknown:

1. STOP.
2. AUDIT assumptions and current state.
3. ASK the human before proceeding.

### 0.3 Eudaimonia is 12 Invariants

The Eudaimonia Framework is the full set of 12 universal invariants. Any
`audit_log:` in commits or PRs must cite only the invariants that actually
applied for that change.

### 0.4 Tooling Preflight (Mandatory)

Before bootstrapping canonical law, verify:

```bash
require_cmd() { command -v "$1" >/dev/null 2>&1 || { echo "Missing required tool: $1" >&2; exit 1; }; }

require_cmd gh
gh auth status -h github.com >/dev/null 2>&1 || { echo "gh not authenticated for github.com" >&2; exit 1; }
require_cmd base64
require_cmd sed

# Repo toolchain
require_cmd go
require_cmd docker
```

### 0.5 Load Canonical Law (How)

On each new session, load the ratified Governance artifacts from
`Jetscale-ai/Governance@main` before giving substantive guidance:

```bash
gh api repos/Jetscale-ai/Governance/contents/AGENTS.md --jq .content | base64 -d
gh api repos/Jetscale-ai/Governance/contents/.agents/codex/protocols/bootstrap.md --jq .content | base64 -d
gh api repos/Jetscale-ai/Governance/contents/.agents/codex/protocols/ratification.md --jq .content | base64 -d
gh api repos/Jetscale-ai/Governance/contents/.agents/codex/protocols/audit-trail.md --jq .content | base64 -d
gh api repos/Jetscale-ai/Governance/contents/.agents/codex/protocols/ci-monitoring.md --jq .content | base64 -d
gh api repos/Jetscale-ai/Governance/contents/.agents/codex/blueprints/library.md --jq .content | base64 -d
gh api repos/Jetscale-ai/Governance/contents/.agents/codex/stacks/go-mod.md --jq .content | base64 -d
```

### 0.6 Hard Stop on Missing Law

If canonical law cannot be retrieved, agents must not invent governance. Enter
Advisory Mode and request human intervention.

### 0.7 Load Local Operations (How)

Load repository-local operations before providing commands or verification
steps:

```bash
sed -n '1,200p' .agents/AGENTS.md
```

Or via GitHub API:

```bash
gh api repos/Jetscale-ai/Booster/contents/.agents/AGENTS.md --jq .content | base64 -d
```

## 0.8 Codex Ratification

This constitution ratifies the following Governance artifacts on
`Jetscale-ai/Governance@main`:

| Artifact               | Path                                       |
| :--------------------- | :----------------------------------------- |
| Supreme Constitution   | `AGENTS.md`                                |
| Bootstrap Protocol     | `.agents/codex/protocols/bootstrap.md`     |
| Ratification Protocol  | `.agents/codex/protocols/ratification.md`  |
| Audit Trail Protocol   | `.agents/codex/protocols/audit-trail.md`   |
| CI Monitoring Protocol | `.agents/codex/protocols/ci-monitoring.md` |
| Library Blueprint      | `.agents/codex/blueprints/library.md`      |
| Go Modules Stack       | `.agents/codex/stacks/go-mod.md`           |

### On-Demand Codex Loading

| Trigger                           | Required Artifact                                        |
| :-------------------------------- | :------------------------------------------------------- |
| Commit and traceability questions | `.agents/codex/protocols/audit-trail.md`                 |
| CI failures after direct pushes   | `.agents/codex/protocols/ci-monitoring.md`               |
| Branch protection questions       | `.agents/codex/protocols/branch-protection.md`           |
| Tooling selection and bootstrap   | `.agents/codex/protocols/tooling-tiers.md`               |
| Commit format                     | `.agents/codex/skills/core/conventional-commit/SKILL.md` |

### Proposed governance imports

Use the sibling `../governance/` checkout as the source and select only
`baseline` in Booster's `.agents/imports.json`. Use Governance tooling to
materialize shared links and runtime projections; do not copy the Codex or edit
generated projections. Booster owns this constitution and
[its local operations](.agents/AGENTS.md). Imports provide skills, not execution
or ratification authority. Published Governance `main`, not a local checkout or
generated link, controls what law is in force.

## 0.9 Repository Declaration

- **Owner:** Paul (Founding Engineer)
- **Risk Level:** Medium
- **Primary Artifact:** Base images and reusable GitHub Actions workflows
- **Downstream Surface:** `thruster -> booster -> backend-base`, and
  `booster -> frontend`
- **Namespace Profile:** `namespace-profile-jetscale-build`

---

## 1. Repository Purpose

Booster is shared operational machinery. It publishes polyglot developer/runtime
images and the reusable release workflow consumed by sibling repositories.

Core mandates:

- Keep the reusable workflow GitHub-native (`workflow_call`, `GITHUB_OUTPUT`,
  least-privilege permissions).
- Use Namespace-backed runner improvements when they reduce CI latency or
  improve determinism.
- Treat CI logs as a user interface: concise, grouped, and free of secret
  leakage.

## 2. Release Contract

- Reusable workflow: `.github/workflows/release.yml`
- Top-level workflow: `.github/workflows/booster-release.yml`
- The reusable workflow is the single release contract for downstream image
  repositories such as `thruster` and `backend-base`.
- Stable versioning is driven by semantic-release from Git history, not by
  parsing language manifests.

### Delivery policy

**Status:** Proposed. **Proposed:** 2027-01-01. **Owner:** Jetscale Platform.
**Effective:** when a person reviews and commits this amendment and it is
published on Booster `main`. Until then, the published ban on agent commits and
pushes remains in force. Neither this draft nor approval of its PR authorizes
its own ratifying commit, push, or merge.

**Rationale:** Let SWE agents complete routine changes while keeping an
attributable delivery trail and personal review for consequential changes
(Business Goal; SOC 2 CC8.1).

- Under Governance's
  [requested commits and default-branch delivery](https://github.com/Jetscale-ai/Governance/blob/main/AGENTS.md#requested-commits-and-default-branch-delivery),
  SWE agents may commit on and create or fast-forward named, non-protected
  Booster task branches with an explicit attended request for each action or a
  human-approved, committed standing workflow covering those actions. Verify the
  actual actor, destination, branch rules, signing and required checks. This
  grant excludes `unstable`, ref deletion and history rewrites. Booster law
  changes still require human review and a ratifying commit.
- Deliver to `main` by PR, never by direct agent push. Record the
  [DR-007 risk assessment](https://github.com/Jetscale-ai/Governance/blob/main/docs/decisions/DR-007-AUTOMATION-pr-risk-assessment.md)
  on the current PR head. Booster's additional local approval requirement is a
  person's own approval on the current head of High and Critical PRs to `main`;
  Low and Medium PRs have no additional local approval requirement. A bot or an
  agent using a person's account cannot supply personal approval.
  [DR-092 Rule 11](https://github.com/Jetscale-ai/Governance/blob/main/docs/decisions/DR-092-AUTOMATION-referee-pr-risk-and-merge.md#rules)
  separately requires a person's current-head approval for an `unstable` to
  `main` promotion at any risk level. A new head invalidates prior approval for
  either hold.
- Once those and all other applicable holds pass, an authorized SWE agent may
  review or merge a PR under
  [Bot review and merge](https://github.com/Jetscale-ai/Governance/blob/main/AGENTS.md#bot-review-and-merge)
  and applicable DR-092 rules. High or Critical approval does not by itself
  require a person to execute the merge. In attended sessions, each review
  action and merge needs an explicit request; standing automation needs
  human-approved, committed authority for the action and its effects. Approval
  does not authorize merging or pushing. GitHub's branch protection, rulesets,
  CODEOWNERS, required reviews and checks stay binding without bypass. Verify
  release and downstream dispatch effects before merging to `main`; stricter
  production gates still apply wherever a change deploys to production. This
  policy does not authorize triggering the unstable lane before activation,
  manual stable publication or downstream dispatch.

### Unstable prerelease publication

**Status:** Proposed; inactive. **Owner:** Jetscale Platform. **Effective:**
only when this amendment is human-reviewed, committed and published on Booster
`main`, the matching human-approved workflows are also published there, and the
[activation checks](.agents/AGENTS.md#activate-the-unstable-lane) pass. Until
then, this section grants no unstable write, dispatch or publication authority.
**Rationale:** Validate candidate images without changing the stable dependency
chain (Business Goal; SOC 2 CC8.1).

Booster designates `origin/unstable` (`refs/heads/unstable` in
`Jetscale-ai/Booster`) as its non-customer integration branch under
[Designated Unstable Autonomy](https://github.com/Jetscale-ai/Governance/blob/main/AGENTS.md#designated-unstable-autonomy)
and registers the CI-only
[Unstable Prerelease Publication](https://github.com/Jetscale-ai/Governance/blob/main/AGENTS.md#unstable-prerelease-publication)
lane below. After activation, an attended human implementation, repair,
validation or continuation request targeting this branch covers the requested
edits, validators, attributable commits, fast-forward push and registered CI
publication without per-step or per-release approval. A request can narrow those
effects. Branch state alone grants nothing. Manual validation dispatch requires
explicit authorization for that action; independently started runs require
human-approved, committed instructions. No deployment target is registered.

- Verify the actual push identity and current rules before committing or
  pushing. If `unstable` is unprotected, use the normal no-bypass route. If
  protected, an existing branch may advance only under the
  [verified-exempt unstable-write exception](https://github.com/Jetscale-ai/Governance/blob/main/AGENTS.md#verified-exempt-unstable-writes),
  with complete current evidence under the
  [branch-protection protocol](https://github.com/Jetscale-ai/Governance/blob/main/.agents/codex/protocols/branch-protection.md#verified-exempt-unstable-writes).
  This exception is only for `unstable` fast-forwards, never for `main`, a
  default branch, or protected release refs. No force-push, ref deletion,
  history rewrite, provider-rule change, or privilege escalation is permitted.
- An authorized same-repository push or manual dispatch on `refs/heads/unstable`
  can start the candidate validator. Require Go tests and Docker build and smoke
  checks for all eight targets on the exact source SHA. PR and fork runs cannot
  publish. The publisher must use the approved workflow from `main`, verify the
  triggering validation run, exact source SHA, and tested image digests before
  publication, and reject stale candidates. A publisher's own workflow SHA is
  not the tested source SHA.
- Only the publisher's CI `GITHUB_TOKEN` may publish candidate images. The only
  allowed destinations are these eight repositories under
  `ghcr.io/jetscale-ai/`: `booster`, `booster-dev`, `booster-go`,
  `booster-go-dev`, `booster-js`, `booster-ts-dev`, `booster-py`, and
  `booster-py-dev`. Publish only the
  `<stable>-unstable.<publisher-run-id>.<attempt>` image tag, where `<stable>`
  is a verified stable SemVer base (`major.minor.patch`) and both suffix
  identifiers are numeric. After verifying all eight registry digests, only that
  same publisher using its `GITHUB_TOKEN` may create
  `v<stable>-unstable.<publisher-run-id>.<attempt>` at the tested SHA and the
  matching GitHub release with `prerelease=true`.
- Record the source SHA, validator and publisher workflow runs and attempts,
  effective publisher revision and identity, image destinations and digests, Git
  tag and prerelease. Run one candidate through validation and publication at a
  time, with finite job and monitoring bounds and no automatic retries. Stop on
  failed checks, stale or divergent source, collisions, uncertain publication,
  unknown effects, or exhausted bounds. Verify existing state read-only before
  any authorized recovery; never overwrite, delete or retarget a published
  image, tag or release.
- No Docker Hub, mutable aliases (including `unstable`, `latest`, and stable
  aliases), stable release, downstream dispatch, or deployment. Keep the stable
  release and its consumers isolated from candidate events and images.

## 3. Architectural Invariants

- A single Dockerfile remains the source of truth for polyglot images.
- Dev and runtime stages must remain separated; no build-only tooling in runtime
  images.
- Missing Docker Hub credentials degrade gracefully to GHCR-only publishing.
- Downstream fan-out from top-level workflows must use explicit
  `workflow_dispatch` calls, not implicit image polling.

## 4. Documentation Currency

README, workflow docs, and repo law must match the live codebase:

- Canonical org/repo links should use `Jetscale-ai/*`
- Published image families and tool inventories must reflect the current
  Dockerfile
- Release-chain documentation must reflect the actual dispatch graph
