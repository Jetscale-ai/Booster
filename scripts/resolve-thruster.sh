#!/usr/bin/env bash
set -euo pipefail

fail() { echo "$*" >&2; exit 1; }

# Thruster is public; a Booster job token is not needed for cross-repo reads.
api() {
  curl --fail --silent --show-error --connect-timeout 10 --max-time 30 \
    "https://api.github.com/repos/Jetscale-ai/Thruster/$1"
}
stable_pattern='v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
tag=${1:-}
if [[ -n $tag ]]; then
  [[ $tag =~ ^$stable_pattern-unstable\.([1-9][0-9]*)\.([1-9][0-9]*)$ ]] ||
    fail 'Expected an exact Thruster prerelease tag: vX.Y.Z-unstable.<run-id>.<attempt>.'
  run=${BASH_REMATCH[4]}
  attempt=${BASH_REMATCH[5]}
  release=$(api "releases/tags/$tag")
  jq -e --arg tag "$tag" '.tag_name == $tag and .prerelease and (.draft | not) and .author.login == "github-actions[bot]"' <<< "$release" >/dev/null ||
    fail "Not a published Thruster CI prerelease: $tag"
  api "actions/runs/$run/attempts/$attempt" | jq -e --argjson run "$run" --argjson attempt "$attempt" '
    .id == $run and .run_attempt == $attempt and .conclusion == "success" and
    .path == ".github/workflows/publish-unstable.yml" and .event == "workflow_run" and .head_branch == "main"
  ' >/dev/null || fail "Thruster publisher attempt did not succeed: $run/$attempt"
else
  release=$(api releases/latest)
  tag=$(jq -er 'select(.prerelease == false and .draft == false) | .tag_name' <<< "$release")
  [[ $tag =~ ^$stable_pattern$ ]] || fail 'No stable Thruster SemVer release.'
fi

source_sha=$(api "git/ref/tags/$tag" | jq -er '.object | select(.type == "commit") | .sha')
[[ $source_sha =~ ^[a-f0-9]{40}$ ]] || fail "No exact Thruster source commit for $tag."
if [[ $tag == *-unstable.* ]]; then
  jq -e --arg sha "$source_sha" '.target_commitish == $sha and (.body | split("\n") | index("Source: `" + $sha + "`")) != null' <<< "$release" >/dev/null ||
    fail "Thruster release source does not match the Git tag: $tag"
fi

resolve() {
  local image="ghcr.io/jetscale-ai/$1" label=$2 digest config ref
  digest=$(docker buildx imagetools inspect "$image:${tag#v}" --format '{{json .Manifest}}' | jq -er '.digest') ||
    fail "Cannot read the Thruster image tag: $image:${tag#v}"
  [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]] || fail "Invalid manifest digest for $image."
  ref="$image@$digest"
  if [[ $tag == *-unstable.* ]]; then
    jq -e --arg prefix "- $label: " --arg ref "$ref" '
      [.body | split("\n")[] | select(startswith($prefix))] == [$prefix + "`" + $ref + "`"]
    ' <<< "$release" >/dev/null || fail "Thruster release digest does not match the registry: $image"
  fi
  config=$(docker buildx imagetools inspect "$ref" --format '{{json .Image}}')
  jq -e --arg sha "$source_sha" --arg tag "${tag#v}" '
    (.config // .["linux/amd64"].config).Labels |
    .["org.opencontainers.image.revision"] == $sha and
    .["org.opencontainers.image.source"] == "https://github.com/Jetscale-ai/Thruster" and
    (($tag | contains("-unstable.")) or .["org.opencontainers.image.version"] == $tag)
  ' <<< "$config" >/dev/null || fail "Thruster image provenance does not match $tag: $image"
  printf '%s\n' "$ref"
}

runtime=$(resolve thruster Runtime)
dev=$(resolve thruster-dev Dev)
jq -n --arg release "$tag" --arg runtime "$runtime" --arg dev "$dev" '$ARGS.named'
