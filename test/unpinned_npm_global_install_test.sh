#!/bin/bash
# Fails while the dev image globally installs floating npm packages.
# Passes once that install can no longer select a newly published
# matching release or execute its lifecycle scripts.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DOCKERFILE="${ROOT}/Dockerfile"

NODE_VERSION="$(sed -n 's/^ARG NODE_VERSION=\([0-9][0-9.]*\).*/\1/p' "${DOCKERFILE}" | head -1)"
if [[ -z "${NODE_VERSION}" ]]; then
  echo "Dockerfile does not set ARG NODE_VERSION" >&2
  exit 2
fi

case "$(uname -m)" in
  x86_64|amd64) NODE_ARCH="x64" ;;
  aarch64|arm64) NODE_ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $(uname -m)" >&2
    exit 2
    ;;
esac

CACHE_DIR="${TMPDIR:-/tmp}/booster-node-${NODE_VERSION}-${NODE_ARCH}"
TARBALL="${CACHE_DIR}/node.tar.gz"
mkdir -p "${CACHE_DIR}"

if [[ ! -x "${CACHE_DIR}/node-v${NODE_VERSION}-linux-${NODE_ARCH}/bin/node" ]]; then
  if [[ ! -f "${TARBALL}" ]]; then
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.gz" -o "${TARBALL}.partial"
    mv "${TARBALL}.partial" "${TARBALL}"
  fi
  SUMS="$(curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt")"
  EXPECTED="$(printf '%s\n' "${SUMS}" | awk -v f="node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.gz" '$2==f {print $1}')"
  if [[ -z "${EXPECTED}" ]]; then
    echo "No published checksum for node v${NODE_VERSION} ${NODE_ARCH}" >&2
    exit 2
  fi
  ACTUAL="$(sha256sum "${TARBALL}" | awk '{print $1}')"
  if [[ "${ACTUAL}" != "${EXPECTED}" ]]; then
    echo "Node tarball checksum mismatch" >&2
    exit 2
  fi
  tar -xzf "${TARBALL}" -C "${CACHE_DIR}"
fi

exec "${CACHE_DIR}/node-v${NODE_VERSION}-linux-${NODE_ARCH}/bin/node" \
  "${ROOT}/test/unpinned_npm_global_install_test.mjs"
