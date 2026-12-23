# ==========================================
# 0. Global Setup
# ==========================================
# Node.js 24 LTS (Krypton). Node 25 is end of life and has no CVE-2026-111497 fix.
# 24.23.0 is the first 24.x that bundles npm 11.21.3 (http-cache-semantics 4.3.0,
# CVE-2026-93750). 24.24.0 has no alpine3.23 tag, which node-alpine below needs.
ARG NODE_VERSION=24.23.0

# Poetry installer and uv, shared by the Python and polyglot dev stages.
ARG POETRY_INSTALLER_COMMIT=73bd82b9d74950d7afff8976f19a3f217a7f2317
ARG POETRY_INSTALLER_SHA256=75745ca71373a7b22fa150953543f03d826a52f8e4bc4350328a33bddd668026
ARG UV_VERSION=0.13.15
ARG UV_SHA256_AMD64=0bfe1e1319fcf977189b2cae1e39de6525f9412714a580b5c6d209d03e7dceab
ARG UV_SHA256_ARM64=9c7ffc5ef480251577f6388ef1c09b5d717a61df5b23bdbd03ebf63ee9102767

# USES: Jetscale Thruster (Ubuntu 24.04 + Base Tools)
FROM ghcr.io/jetscale-ai/thruster-dev:latest AS dev-base

# Add build-essential (GCC/G++) and Starship (available to all users via /etc/profile.d)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Third-party binaries below are pinned to a release and checked against a
# SHA-256 recorded here before they are extracted or run. A checksum fetched
# from the same release host would not stop a replaced asset.
ARG STARSHIP_VERSION=1.28.0
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) STARSHIP_ARCH=x86_64; STARSHIP_SHA256=fbb1a6b10f148b0cc7a174601430d0f29b80df2a115f2ab2cfc3b1c744df0e04 ;; \
      arm64) STARSHIP_ARCH=aarch64; STARSHIP_SHA256=d29296faadd11db877086492dca0a3e8bb042ddaf9c3501323102a35ea20a499 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/starship.tar.gz" "https://github.com/starship/starship/releases/download/v${STARSHIP_VERSION}/starship-${STARSHIP_ARCH}-unknown-linux-musl.tar.gz"; \
    echo "${STARSHIP_SHA256}  $tmp/starship.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/starship.tar.gz" -C /usr/local/bin starship; \
    rm -r "$tmp"
RUN echo 'eval "$(starship init bash)"' >> /etc/profile.d/starship.sh

# USES: Jetscale Thruster (Alpine 3.22 + Hardened Runtime)
# Inherits: tini, ca-certificates, tzdata, bash, curl
FROM ghcr.io/jetscale-ai/thruster:latest AS runtime-base
# System libbrotli for curl and other apk consumers. CVE-2026-111497.
RUN set -eux; \
    apk add --no-cache --upgrade brotli-libs; \
    ver="$(awk '$0=="P:brotli-libs"{f=1} f && /^V:/{print substr($0,3); exit}' /lib/apk/db/installed)"; \
    test -n "${ver}"; \
    cmp="$(apk version -t "${ver}" "1.1.1-r0")"; \
    case "${cmp}" in \
      '='|'>') echo "brotli-libs ${ver} satisfies >= 1.1.1-r0" ;; \
      *) echo "brotli-libs ${ver} is older than 1.1.1-r0" >&2; exit 1 ;; \
    esac

# Official Node.js 24 LTS glibc build. Dev images copy /usr/local from here.
# Bookworm libbrotli1 security update: DLA-4855-1 (CVE-2026-111497).
FROM node:${NODE_VERSION}-bookworm-slim AS node-linux
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends libbrotli1; \
    ver="$(dpkg-query -W -f '${Version}' libbrotli1)"; \
    dpkg --compare-versions "${ver}" ge "1.0.9-2+deb12u1"; \
    echo "libbrotli1 ${ver} satisfies >= 1.0.9-2+deb12u1"; \
    rm -rf /var/lib/apt/lists/*

# 24.x releases since 24.22.1 have no alpine3.22 tag (oldest published variant is 3.23).
# Only /usr/local is copied onto Thruster's Alpine 3.22 runtime. The official
# musl build bundles Brotli and links libstdc++/libgcc, installed below.
FROM node:${NODE_VERSION}-alpine3.23 AS node-alpine
RUN set -eux; \
    apk add --no-cache --upgrade brotli-libs; \
    ver="$(awk '$0=="P:brotli-libs"{f=1} f && /^V:/{print substr($0,3); exit}' /lib/apk/db/installed)"; \
    test -n "${ver}"; \
    cmp="$(apk version -t "${ver}" "1.1.1-r0")"; \
    case "${cmp}" in \
      '='|'>') echo "brotli-libs ${ver} satisfies >= 1.1.1-r0" ;; \
      *) echo "brotli-libs ${ver} is older than 1.1.1-r0" >&2; exit 1 ;; \
    esac

# Test Assets (Source Code)
FROM dev-base AS assets
COPY test /test

# ==========================================
# 1. Base Toolchains (Clean)
# ==========================================

# --- Go Base ---
FROM dev-base AS base-dev-go
ARG GO_VERSION=1.26.10
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) GO_ARCH=amd64; GO_SHA256=ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5 ;; \
      arm64) GO_ARCH=arm64; GO_SHA256=3f4227ce7b206a513e794f1393adb473a07b46e94d18bd15d1c684bbb7319797 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/go.tar.gz" "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"; \
    echo "${GO_SHA256}  $tmp/go.tar.gz" | sha256sum -c -; \
    tar -C /usr/local -xzf "$tmp/go.tar.gz"; \
    rm -r "$tmp"
ENV PATH="/usr/local/go/bin:/root/go/bin:${PATH}"
RUN go install github.com/magefile/mage@latest

# --- TS Base ---
FROM dev-base AS base-dev-ts
COPY --from=node-linux /usr/local/ /usr/local/
# ts-node 10.9.2 reads typescript.sys, which TypeScript 7 removed.
RUN npm install -g pnpm ts-node typescript@6 \
    && rm -rf /var/lib/apt/lists/*

# --- Py Base ---
FROM dev-base AS base-dev-py
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*
ARG POETRY_INSTALLER_COMMIT
ARG POETRY_INSTALLER_SHA256
ARG UV_VERSION
ARG UV_SHA256_AMD64
ARG UV_SHA256_ARM64
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) UV_ARCH=x86_64; UV_SHA256="${UV_SHA256_AMD64}" ;; \
      arm64) UV_ARCH=aarch64; UV_SHA256="${UV_SHA256_ARM64}" ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/install-poetry.py" "https://raw.githubusercontent.com/python-poetry/install.python-poetry.org/${POETRY_INSTALLER_COMMIT}/install-poetry.py"; \
    echo "${POETRY_INSTALLER_SHA256}  $tmp/install-poetry.py" | sha256sum -c -; \
    curl -fsSL -o "$tmp/uv.tar.gz" "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${UV_ARCH}-unknown-linux-gnu.tar.gz"; \
    echo "${UV_SHA256}  $tmp/uv.tar.gz" | sha256sum -c -; \
    python3 "$tmp/install-poetry.py"; \
    tar -xzf "$tmp/uv.tar.gz" -C "$tmp"; \
    install -d /root/.local/bin; \
    install -m 0755 "$tmp/uv-${UV_ARCH}-unknown-linux-gnu/uv" "$tmp/uv-${UV_ARCH}-unknown-linux-gnu/uvx" /root/.local/bin/; \
    rm -r "$tmp"
ENV PATH="/root/.local/bin:${PATH}"

# --- Polyglot Base ---
FROM base-dev-ts AS base-dev-poly

# 1. Inherit Go Toolchain; place user-built binaries (Mage) in /usr/local/bin
COPY --from=base-dev-go /usr/local/go /usr/local/go
COPY --from=base-dev-go /root/go/bin/mage /usr/local/bin/mage
ENV PATH="/usr/local/go/bin:${PATH}"
RUN echo 'export PATH="/usr/local/go/bin:${PATH}"' > /etc/profile.d/golang.sh

# 2. GitHub CLI (gh)
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /etc/apt/keyrings/githubcli-archive-keyring.gpg \
    && chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends gh \
    && rm -rf /var/lib/apt/lists/*

# 2c. Namespace Devbox + Namespace CLI (nsc)
ARG DEVBOX_VERSION=0.0.120
ARG NSC_VERSION=0.0.490
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) ARCH=amd64; \
        DEVBOX_SHA256=e8c26c8d6ba9724803750458318c5ac3d9e6a0b8b7adf0d6a194968d025619d7; \
        NSC_SHA256=114a768fac4f377960cdbe0f2eacb7562ac1241ec9550209f7fa6559c97f28a8 ;; \
      arm64) ARCH=arm64; \
        DEVBOX_SHA256=85502f94bf92216c5cc59aaee48753da25661af59a79aebc42f3b4dd12a1af67; \
        NSC_SHA256=6d20f142ad52c318e676f6afc199cf0b4b75e762ad45b498a5423432fd1dba58 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/devbox.tar.gz" "https://github.com/namespacelabs/devbox/releases/download/v${DEVBOX_VERSION}/devbox_${DEVBOX_VERSION}_linux_${ARCH}.tar.gz"; \
    curl -fsSL -o "$tmp/nsc.tar.gz" "https://github.com/namespacelabs/foundation/releases/download/v${NSC_VERSION}/nsc_${NSC_VERSION}_linux_${ARCH}.tar.gz"; \
    echo "${DEVBOX_SHA256}  $tmp/devbox.tar.gz" | sha256sum -c -; \
    echo "${NSC_SHA256}  $tmp/nsc.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/devbox.tar.gz" -C /usr/local/bin devbox; \
    tar -xzf "$tmp/nsc.tar.gz" -C /usr/local/bin nsc; \
    rm -r "$tmp"; \
    test -x /usr/local/bin/devbox; \
    nsc version

# 3. Install Python Toolchain
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv sudo \
    && rm -rf /var/lib/apt/lists/*

# 4. Python Dev Tools (Poetry & UV) — installed to shared paths
ENV POETRY_HOME="/opt/poetry"
ARG POETRY_INSTALLER_COMMIT
ARG POETRY_INSTALLER_SHA256
ARG UV_VERSION
ARG UV_SHA256_AMD64
ARG UV_SHA256_ARM64
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) UV_ARCH=x86_64; UV_SHA256="${UV_SHA256_AMD64}" ;; \
      arm64) UV_ARCH=aarch64; UV_SHA256="${UV_SHA256_ARM64}" ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/install-poetry.py" "https://raw.githubusercontent.com/python-poetry/install.python-poetry.org/${POETRY_INSTALLER_COMMIT}/install-poetry.py"; \
    echo "${POETRY_INSTALLER_SHA256}  $tmp/install-poetry.py" | sha256sum -c -; \
    curl -fsSL -o "$tmp/uv.tar.gz" "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-${UV_ARCH}-unknown-linux-gnu.tar.gz"; \
    echo "${UV_SHA256}  $tmp/uv.tar.gz" | sha256sum -c -; \
    python3 "$tmp/install-poetry.py"; \
    ln -s /opt/poetry/bin/poetry /usr/local/bin/poetry; \
    tar -xzf "$tmp/uv.tar.gz" -C "$tmp"; \
    install -m 0755 "$tmp/uv-${UV_ARCH}-unknown-linux-gnu/uv" "$tmp/uv-${UV_ARCH}-unknown-linux-gnu/uvx" /usr/local/bin/; \
    rm -r "$tmp"

# ==========================================
# 5. PLATFORM ORCHESTRATION TOOLS
#    (Kind, Tilt, Helm, Kubectl)
# ==========================================

# Kind (via Go, then moved to /usr/local/bin for all users)
RUN go install sigs.k8s.io/kind@latest \
    && mv /root/go/bin/kind /usr/local/bin/kind

# Helm (release archive)
ARG HELM_VERSION=4.3.3
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) HELM_ARCH=amd64; HELM_SHA256=6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 ;; \
      arm64) HELM_ARCH=arm64; HELM_SHA256=4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/helm.tar.gz" "https://get.helm.sh/helm-v${HELM_VERSION}-linux-${HELM_ARCH}.tar.gz"; \
    echo "${HELM_SHA256}  $tmp/helm.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/helm.tar.gz" -C "$tmp"; \
    install -m 0755 "$tmp/linux-${HELM_ARCH}/helm" /usr/local/bin/helm; \
    rm -r "$tmp"

# Kubectl (Binary)
ARG KUBECTL_VERSION=1.37.4
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) KUBECTL_ARCH=amd64; KUBECTL_SHA256=dbb78632a3ce9f64c5dbe98bf4200d3063ef67f806745cdf95caf0e1497f4ca8 ;; \
      arm64) KUBECTL_ARCH=arm64; KUBECTL_SHA256=266da77a984d697e61062c7e37ddfee81b95804913ea7e564a9188a04784d871 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/kubectl" "https://dl.k8s.io/release/v${KUBECTL_VERSION}/bin/linux/${KUBECTL_ARCH}/kubectl"; \
    echo "${KUBECTL_SHA256}  $tmp/kubectl" | sha256sum -c -; \
    install -o root -g root -m 0755 "$tmp/kubectl" /usr/local/bin/kubectl; \
    rm -r "$tmp"

# Tilt (release archive)
ARG TILT_VERSION=0.38.0
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) TILT_ARCH=x86_64; TILT_SHA256=678bb3fbe9fe4ce6a62f67fd7c560cdc661b324a72e82cfd57e2e9b20ff03261 ;; \
      arm64) TILT_ARCH=arm64; TILT_SHA256=73d77eb5f1a3e7677006c2e624c0373585840d306c4c0f84d5d054c174306952 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/tilt.tar.gz" "https://github.com/tilt-dev/tilt/releases/download/v${TILT_VERSION}/tilt.${TILT_VERSION}.linux.${TILT_ARCH}.tar.gz"; \
    echo "${TILT_SHA256}  $tmp/tilt.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/tilt.tar.gz" -C /usr/local/bin tilt; \
    rm -r "$tmp"

# ==========================================
# 6. SECURITY & DEV WORKFLOW TOOLS
#    (Gitleaks, Trivy, Just, Pre-commit)
# ==========================================

# Gitleaks (secret detection — binary from GitHub Releases)
ARG GITLEAKS_VERSION=8.30.1
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) GITLEAKS_ARCH=x64; GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;; \
      arm64) GITLEAKS_ARCH=arm64; GITLEAKS_SHA256=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/gitleaks.tar.gz" "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GITLEAKS_ARCH}.tar.gz"; \
    echo "${GITLEAKS_SHA256}  $tmp/gitleaks.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/gitleaks.tar.gz" -C /usr/local/bin gitleaks; \
    rm -r "$tmp"

# Trivy (vulnerability scanner)
ARG TRIVY_VERSION=0.77.0
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) TRIVY_ARCH=64bit; TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;; \
      arm64) TRIVY_ARCH=ARM64; TRIVY_SHA256=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/trivy.tar.gz" "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TRIVY_ARCH}.tar.gz"; \
    echo "${TRIVY_SHA256}  $tmp/trivy.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/trivy.tar.gz" -C /usr/local/bin trivy; \
    rm -r "$tmp"

# Just (task runner)
ARG JUST_VERSION=1.59.0
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) JUST_ARCH=x86_64; JUST_SHA256=409044617b6f06517c1035e55ca38c8c856ff8b650e41bc2aa1ef82d5903a23e ;; \
      arm64) JUST_ARCH=aarch64; JUST_SHA256=23871b1702bfd550fb5f901778fd4290ecf2ee034a45a889fbe96d89b188086d ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/just.tar.gz" "https://github.com/casey/just/releases/download/${JUST_VERSION}/just-${JUST_VERSION}-${JUST_ARCH}-unknown-linux-musl.tar.gz"; \
    echo "${JUST_SHA256}  $tmp/just.tar.gz" | sha256sum -c -; \
    tar -xzf "$tmp/just.tar.gz" -C /usr/local/bin just; \
    rm -r "$tmp"

# Pre-commit (Git hook framework)
RUN python3 -m pip install --break-system-packages pre-commit

# Clean up
RUN rm -rf /root/.cache /root/go /go/pkg/mod

# ==========================================
# 2. DEV VERIFICATION (Logic Tests + Artifact Prep)
# ==========================================
# Here we run the "Heavy" tests (Unit Tests) and build the "Light" tests (Smoke Artifacts).

# --- Go Logic Check ---
FROM base-dev-go AS test-dev-go
COPY --from=assets /test/go /tmp/test-go
# A. Run Logic/Unit Tests (Requires Toolchain)
RUN cd /tmp/test-go && go run main.go
# B. Build Standalone Smoke Binary (For Runtime Check)
#    This binary relies solely on libc, no other dependencies.
RUN cd /tmp/test-go && go build -o /tmp/artifacts/smoke-go main.go
RUN touch /tmp/PASSED

# --- TS Logic Check ---
FROM base-dev-ts AS test-dev-ts
COPY --from=assets /test/ts /tmp/test-ts
# A. Run Logic/Unit Tests (Requires ts-node/DevDeps)
RUN cd /tmp/test-ts && ts-node index.ts
# B. Transpile to Standalone JS (For Runtime Check)
#    This script relies solely on standard node libs.
RUN mkdir -p /tmp/artifacts && \
    cd /tmp/test-ts && tsc && \
    cp /tmp/artifacts/index.js /tmp/artifacts/smoke-ts.js
RUN touch /tmp/PASSED

# --- Py Logic Check ---
FROM base-dev-py AS test-dev-py
COPY --from=assets /test/py /tmp/test-py
# A. Run Logic Tests
RUN cd /tmp/test-py && python3 main.py
# B. Prepare Smoke Script (For Runtime Check)
RUN mkdir -p /tmp/artifacts && cp /tmp/test-py/main.py /tmp/artifacts/smoke-py.py
RUN touch /tmp/PASSED

# --- Polyglot Integration Check ---
FROM base-dev-poly AS test-dev-poly
WORKDIR /app
# Gather Smoke Artifacts
COPY --from=test-dev-go /tmp/artifacts/smoke-go .
COPY --from=test-dev-ts /tmp/artifacts/smoke-ts.js .
COPY --from=test-dev-py /tmp/artifacts/smoke-py.py .
COPY --from=assets /test/verify_polyglot.sh .
COPY --from=assets /test/verify_versions.sh .
# Update script to look for "smoke-*" instead of "app-*"
RUN sed -i 's/app-/smoke-/g' verify_polyglot.sh
# Run Integration Check
RUN chmod +x verify_polyglot.sh verify_versions.sh && \
    ./verify_versions.sh && \
    ./verify_polyglot.sh
RUN touch /tmp/PASSED

# ==========================================
# 3. Final Release Images
# ==========================================

# --- DEV IMAGES ---
# Depend on Dev Tests passing.
FROM base-dev-go AS booster-go-dev
COPY --from=test-dev-go /tmp/PASSED /dev/null

# Build Metadata Injection (Dev)
# NOTE: Injected here (final stage) to avoid invalidating heavy base caches.
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"

FROM base-dev-ts AS booster-ts-dev
COPY --from=test-dev-ts /tmp/PASSED /dev/null

# Build Metadata Injection (Dev)
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"

FROM base-dev-py AS booster-py-dev
COPY --from=test-dev-py /tmp/PASSED /dev/null

# Build Metadata Injection (Dev)
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"

FROM base-dev-poly AS booster-dev
COPY --from=test-dev-poly /tmp/PASSED /dev/null

# Ensure the ubuntu user (from thruster-dev base) has sudo and a login shell
RUN usermod -aG sudo -s /bin/bash ubuntu \
    && echo 'ubuntu ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ubuntu \
    && chmod 0440 /etc/sudoers.d/ubuntu

# Shared devcontainer helpers for GPG signing and repository bootstrap.
COPY scripts/devcontainer-init /usr/local/bin/devcontainer-init
COPY scripts/jetscale-gpg-agent.sh /etc/profile.d/jetscale-gpg-agent.sh
RUN chmod 0755 /usr/local/bin/devcontainer-init \
    && chmod 0644 /etc/profile.d/jetscale-gpg-agent.sh

# GPG signing support for devcontainers (loopback pinentry mode).
RUN mkdir -p /home/ubuntu/.gnupg && \
    chmod 700 /home/ubuntu/.gnupg && \
    echo "pinentry-mode loopback" > /home/ubuntu/.gnupg/gpg.conf && \
    echo "allow-loopback-pinentry" > /home/ubuntu/.gnupg/gpg-agent.conf && \
    chown -R ubuntu:ubuntu /home/ubuntu/.gnupg

# SSH directory with correct permissions (users mount keys from host)
RUN mkdir -p /home/ubuntu/.ssh && \
    chmod 700 /home/ubuntu/.ssh && \
    chown ubuntu:ubuntu /home/ubuntu/.ssh

# Locale environment (prevents encoding issues in Python, Node.js, etc.)
ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# gh-act: local GitHub Actions runner (user-scoped gh extension)
ARG GH_ACT_VERSION=0.2.84
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
      amd64) GH_ACT_ARCH=amd64; GH_ACT_SHA256=6cb5a6a4300fbec03855f76ef4fd02fe90b3e9013b9e19533e2b473748acc610 ;; \
      arm64) GH_ACT_ARCH=arm64; GH_ACT_SHA256=71854f251ba11b0752144730ba3e06f1d623c52f7df20c15bdb0d053469a112f ;; \
      *) echo "Unsupported architecture: $(dpkg --print-architecture)" >&2; exit 1 ;; \
    esac; \
    tmp="$(mktemp -d)"; \
    curl -fsSL -o "$tmp/gh-act" "https://github.com/nektos/gh-act/releases/download/v${GH_ACT_VERSION}/linux-${GH_ACT_ARCH}"; \
    echo "${GH_ACT_SHA256}  $tmp/gh-act" | sha256sum -c -; \
    install -d -m 0755 /home/ubuntu/.local/share/gh/extensions/gh-act; \
    install -m 0755 "$tmp/gh-act" /home/ubuntu/.local/share/gh/extensions/gh-act/gh-act; \
    rm -r "$tmp"; \
    chown -R ubuntu:ubuntu /home/ubuntu/.local

# Pre-warm pre-commit hook environments for faster devcontainer startup.
# Run as ubuntu user so cache lands in /home/ubuntu/.cache/pre-commit/
COPY --chown=ubuntu:ubuntu .pre-commit-config.prewarm.yaml /home/ubuntu/.pre-commit-config.prewarm.yaml
RUN su - ubuntu -c '\
    cd /home/ubuntu && \
    git init -q .pre-commit-warm && \
    cd .pre-commit-warm && \
    pre-commit install-hooks -c /home/ubuntu/.pre-commit-config.prewarm.yaml && \
    cd .. && rm -rf .pre-commit-warm .pre-commit-config.prewarm.yaml'

# Devcontainer health-check: verify every tool is reachable as the ubuntu user
RUN --mount=from=assets,source=/test/verify_devcontainer.sh,target=/tmp/verify_devcontainer.sh \
    su - ubuntu -c 'bash /tmp/verify_devcontainer.sh'

# Build Metadata Injection (Dev)
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"

# --- RUNTIME IMAGES ---
# Depend on Runtime Capability Checks (Smoke Tests).
# We mount the artifacts. If they run, the image is good.
# We DO NOT install any dev dependencies.

FROM runtime-base AS base-run-go
RUN apk add --no-cache libc6-compat

FROM runtime-base AS base-run-node
COPY --from=node-alpine /usr/local/ /usr/local/
RUN apk add --no-cache libgcc libstdc++ \
    && ln -sf /usr/local/bin/node /usr/bin/node \
    && ln -sf /usr/local/bin/npm /usr/bin/npm \
    && ln -sf /usr/local/bin/npx /usr/bin/npx

FROM base-run-node AS base-run-js

FROM base-run-node AS base-run-py
# Playwright no longer hosts driver zips on playwright.azureedge.net, so a source
# build fails. The PyPI manylinux wheel ships the same driver package. It installs
# here as py3-none-any without its glibc node binary, and the driver runs on the
# image's musl Node.js through PLAYWRIGHT_NODEJS_PATH.
ARG PLAYWRIGHT_VERSION=1.48.0
ENV VIRTUAL_ENV=/opt/venv
RUN apk add --no-cache \
        python3 \
        py3-pip \
        py3-virtualenv \
        git \
        curl \
        unzip \
        chromium \
        chromium-chromedriver \
        nss \
        freetype \
        ttf-freefont \
        harfbuzz \
        libstdc++ \
    && python3 -m venv "${VIRTUAL_ENV}" \
    && "${VIRTUAL_ENV}/bin/pip" install --no-cache-dir --upgrade pip setuptools wheel \
    && case "$(uname -m)" in \
         x86_64) PLAYWRIGHT_WHEEL_PLATFORM=manylinux1_x86_64 ;; \
         aarch64) PLAYWRIGHT_WHEEL_PLATFORM=manylinux_2_17_aarch64 ;; \
         *) echo "Unsupported architecture for Playwright: $(uname -m)" >&2; exit 1 ;; \
       esac \
    && "${VIRTUAL_ENV}/bin/pip" download --no-cache-dir --no-deps --only-binary=:all: \
         --platform "${PLAYWRIGHT_WHEEL_PLATFORM}" --dest /tmp/playwright-wheel "playwright==${PLAYWRIGHT_VERSION}" \
    && mv /tmp/playwright-wheel/playwright-*.whl "/tmp/playwright-wheel/playwright-${PLAYWRIGHT_VERSION}-py3-none-any.whl" \
    && "${VIRTUAL_ENV}/bin/pip" install --no-cache-dir "/tmp/playwright-wheel/playwright-${PLAYWRIGHT_VERSION}-py3-none-any.whl" \
    && SITE_PACKAGES="$("${VIRTUAL_ENV}/bin/python3" -c 'import site; print(site.getsitepackages()[0])')" \
    && rm -f "${SITE_PACKAGES}/playwright/driver/node" \
    && rm -rf /tmp/playwright-wheel \
    && PLAYWRIGHT_NODEJS_PATH=/usr/local/bin/node "${VIRTUAL_ENV}/bin/playwright" --version \
    && PLAYWRIGHT_NODEJS_PATH=/usr/local/bin/node "${VIRTUAL_ENV}/bin/playwright" install chromium
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"
ENV PLAYWRIGHT_NODEJS_PATH=/usr/local/bin/node

FROM base-run-node AS base-run-poly
RUN apk add --no-cache libc6-compat python3 github-cli

# RELEASE TARGETS
# The RUN --mount instructions act as the verification step.
# If these commands fail, the build fails.
# If they succeed, the artifacts vanish, leaving a clean image.

FROM base-run-go AS booster-go
RUN --mount=from=test-dev-go,source=/tmp/artifacts/smoke-go,target=/tmp/check \
    /tmp/check

# Build Metadata Injection (Runtime)
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"

FROM base-run-js AS booster-js
RUN --mount=from=test-dev-ts,source=/tmp/artifacts/smoke-ts.js,target=/tmp/check.js \
    node /tmp/check.js

# Build Metadata Injection (Runtime)
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"

FROM base-run-py AS booster-py
RUN --mount=from=test-dev-py,source=/tmp/artifacts/smoke-py.py,target=/tmp/check.py \
    python3 /tmp/check.py

# Build Metadata Injection (Runtime)
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"

FROM base-run-poly AS booster
RUN --mount=from=test-dev-poly,source=/app,target=/tmp/tests \
    cd /tmp/tests && ./verify_polyglot.sh

# Build Metadata Injection (Runtime)
ARG JETSCALE_VERSION=0.0.0-dev
ARG JETSCALE_GIT_SHA=unknown
ARG JETSCALE_BUILD_TIME=unknown
ENV BOOSTER_VERSION="${JETSCALE_VERSION}" \
    BOOSTER_COMMIT_SHA="${JETSCALE_GIT_SHA}" \
    BOOSTER_BUILD_TIME="${JETSCALE_BUILD_TIME}"
