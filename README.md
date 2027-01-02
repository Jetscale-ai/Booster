# Booster

**Booster** is the heavy-lift infrastructure for Jetscale's CI/CD pipeline. It
provides:

1. **Unified Base Images**: Polyglot Docker images for Go, TypeScript, and
   Python.
2. **Reusable CI/CD Workflow**: A single GitHub Action that handles semantic
   versioning, Docker building, and publishing.

## Images

We publish two families of stable images to GHCR and Docker Hub:

### 1. Dev Images (`-dev`)

Based on **[Jetscale Thruster Dev](https://github.com/Jetscale-ai/Thruster)**
(Ubuntu 24.04). Includes build tools (`curl`, `git`, `make`, `jq`, `yq`,
`build-essential`) and language toolchains (Go 1.26.3, Node.js 24.23.0 with npm
11.21.3, Python, `poetry`, `uv`), plus operator CLIs like `gh`, Namespace
`devbox`, and `nsc`. Intended for: **CI Build Jobs**, **DevContainers**, **Local
Development**.

The Node.js CLIs (`pnpm`, `ts-node`, `tsc`) are pinned in
`tools/node/package.json` and installed from `tools/node/package-lock.json` with
`npm ci --ignore-scripts`. Bump them by editing `package.json` and regenerating
the lockfile with `npm install --package-lock-only --ignore-scripts`.

- `ghcr.io/jetscale-ai/booster-dev` (Polyglot)
- `ghcr.io/jetscale-ai/booster-go-dev`
- `ghcr.io/jetscale-ai/booster-ts-dev`
- `ghcr.io/jetscale-ai/booster-py-dev`

### 2. Runtime Images (no suffix)

Based on **[Jetscale Thruster](https://github.com/Jetscale-ai/Thruster)**
(Alpine 3.22). Minimal footprint, hardened. Intended for: **Production
Containers**. Runtime images ship the same Node.js 24.23.0 and npm 11.21.3
toolchain for JavaScript workloads.

- `ghcr.io/jetscale-ai/booster`
- `ghcr.io/jetscale-ai/booster-go`
- `ghcr.io/jetscale-ai/booster-js`
- `ghcr.io/jetscale-ai/booster-py`

## The Golden Path: Reusable CI/CD

To enable fully automated releases in your project, simply create a
`.github/workflows/release.yml` file:

```yaml
name: Release

on:
  push:
    branches: [main]

jobs:
  release:
    uses: Jetscale-ai/Booster/.github/workflows/release.yml@main
    with:
      image_name: my-service-name
      languages: "go" # or "ts", "py", "go,ts"
    secrets: inherit
```

**Prerequisites:**

1. Ensure your repo has a valid `Dockerfile`.
   - If using `languages: "go"`, your Dockerfile must have targets
     `booster-go-dev` and `booster-go` (or rely on the default behavior if you
     don't need multi-stage splitting in the standard way, though the workflow
     currently targets specific stages).
2. Create a repo (or org) secret named `JETSCALEBOT_GITHUB_TOKEN` containing a
   PAT with `repo`, `read:packages`, `write:packages`, and `workflow` scopes so
   `go-semantic-release` can create releases.
3. Ensure the default `GITHUB_TOKEN` retains write access to packages (for
   GHCR).
4. (Optional) Set `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` in repository
   secrets to publish to Docker Hub.

## Development

### Repo Layout

- `Dockerfile`: Single multi-stage file defining all image variants.
- `.github/workflows/release.yml`: The core logic.
- `.github/workflows/booster-release.yml`: Top-level release entrypoint and
  downstream dispatch.
- `.semrelrc`: Configuration for `go-semantic-release`.
- `requirements/`: Hash-locked Python packages that the `Dockerfile` installs
  with `pip --require-hashes` (pip/setuptools/wheel and Playwright in
  `booster-py`, Poetry and pre-commit in the dev images). Edit the `.in` files,
  then run `scripts/lock-python-requirements` (needs `uv`) to regenerate the
  `.txt` locks.
- `.pre-commit-config.yaml`: Pre-commit hooks for code quality.
- `.golangci.yml`: Go linter configuration.

### Pre-commit Setup

This project uses [pre-commit](https://pre-commit.com/) to enforce code quality
and formatting standards:

1. Install pre-commit hooks:

   ```bash
   pre-commit install
   ```

2. Run manually on all files:

   ```bash
   pre-commit run --all-files
   ```

The pre-commit hooks include:

- **Standard Hygiene**: Trailing whitespace, end-of-file fixes, merge conflict
  checks, YAML validation
- **Secrets Detection**: `gitleaks` scans for accidentally committed secrets
- **Markdown Formatting**: Prettier with prose wrapping for better diffs
- **Go Linting**: `golangci-lint` with auto-fix enabled
- **Go Formatting**: `gofmt` and `go mod tidy`
- **Unit Tests**: Runs `go test` before commit

Remote hooks in `.pre-commit-config.yaml` and `.pre-commit-config.prewarm.yaml`
are pinned to full commit SHAs, with the release tag kept in a `# frozen:`
comment. Git tags can be moved, so never pin a hook `rev` to a tag or branch.
Bump hooks with `pre-commit autoupdate --freeze` and review each new SHA against
the upstream release before merging.

### Pre-warming in Dev Images

The `booster-dev` image pre-warms all pre-commit hook environments used across
JetScale repos. This eliminates first-run latency when using the image as a
devcontainer base. The `.pre-commit-config.prewarm.yaml` file defines the
comprehensive set of hooks that get cached during image build:

- `pre-commit-hooks` v6.0.0 - standard hygiene
- `gitleaks` v8.30.1 - secrets detection
- `markdownlint-cli2` v0.22.1 - markdown linting
- `shellcheck-py` v0.11.0.1 - shell script linting
- `ruff-pre-commit` v0.15.12 - Python linting/formatting
- `codespell` v2.4.2 - spell checking
- `hadolint-py` v2.14.0 - Dockerfile linting
- `yamlfmt` v0.21.0 - YAML formatting
- `actionlint` v1.7.12 - GitHub Actions linting
- `golangci-lint` v2.12.0 - Go linting
- `pre-commit-golang` v1.0.0-rc.4 - Go formatting

When the image is used as a devcontainer, these hooks run instantly on first
commit instead of downloading and installing environments.

### GPG Signing in Devcontainers

The `booster-dev` image ships shared devcontainer GPG support:

- `devcontainer-init` copies GPG material from a readonly `/tmp/host-gnupg`
  mount into the container user's `~/.gnupg`, writes loopback pinentry config,
  marks the workspace as a Git safe directory, and optionally runs the repo
  setup command passed as arguments.
- `/etc/profile.d/jetscale-gpg-agent.sh` runs for login terminals, replaces
  Cursor's restricted GPG proxy with a container-local `gpg-agent` that allows
  loopback pinentry, and sets `GPG_TTY`.

**Per-repo devcontainer.json:**

Mount your host GPG home readonly and call the shared init before repo-local
setup:

```json
{
  "mounts": [
    "source=${localEnv:HOME}/.gnupg,target=/tmp/host-gnupg,type=bind,readonly"
  ],
  "postCreateCommand": "devcontainer-init .devcontainer/setup.sh",
  "remoteUser": "ubuntu"
}
```

Keep repo-local `.devcontainer/setup.sh` files focused on workspace bootstrap
(submodules, package install, build, and help text). Do not copy GPG material
into the workspace.

### Adding a new language

1. Update `Dockerfile`:
   - Add `booster-<lang>-dev` stage (Ubuntu).
   - Add `booster-<lang>` stage (Alpine).
2. Update `release.yml` if any special handling is needed (the loop is generic).
3. Update `README.md`.
4. Add language-specific pre-commit hooks to `.pre-commit-config.yaml`.

## Release Topology

- `thruster` dispatches `booster-release.yml` after a successful `main` release.
- `booster-release.yml` publishes Booster and then dispatches:
  - `backend-base/.github/workflows/release-backend-base.yml`
  - `frontend/.github/workflows/pipeline.yml`
- The shared reusable workflow adopts Namespace checkout/buildx optimizations
  and keeps GitHub Actions JavaScript runtime pinning separate from the shipped
  container toolchain. Booster images currently publish Node.js 24.23.0 with npm
  11.21.3.

### Unstable candidates

The [unstable release runbook](docs/unstable-release.md) describes the separate
GHCR-only lane, its version format, and how to validate with a specific Thruster
prerelease. Stable Booster continues to use the stable Thruster images and does
not consume the candidate override.

## Local Testing (act)

We use [nektos/act](https://github.com/nektos/act) to run GitHub Actions
locally.

1. Install `act` (e.g., `brew install act`).
2. Create a `.secrets` file in the root (gitignored) with your credentials

   ```sh
   DOCKERHUB_USERNAME=youruser
   DOCKERHUB_TOKEN=yourtoken
   GITHUB_TOKEN=yourtoken # Optional, act usually mocks this
   ```

3. Run the release workflow:

   ```bash
   mage LocalRelease
   ```

   Or manually:

   ```bash
   act push -j release --secret-file .secrets
   ```

## License

MIT
