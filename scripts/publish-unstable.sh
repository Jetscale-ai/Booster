#!/usr/bin/env bash
set -euo pipefail

fail() { echo "$*" >&2; exit 1; }

[[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_EVENT_NAME:-} == workflow_run &&
   ${GITHUB_REF:-} == refs/heads/main && ${GITHUB_REPOSITORY:-} == Jetscale-ai/Booster ]] ||
  fail 'Run only in the main-branch Booster unstable publisher.'

repo="repos/$GITHUB_REPOSITORY"
run_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs"
registry=ghcr.io/jetscale-ai
stable_pattern='v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
digest_pattern='sha256:[a-f0-9]{64}'
targets=(booster booster-dev booster-go booster-go-dev booster-js booster-ts-dev booster-py booster-py-dev)

require_current_source() {
  local current
  current=$(gh api "$repo/git/ref/heads/unstable" --jq '.object.sha')
  [[ $current == "$SOURCE_SHA" ]] || fail 'Unstable tip changed; not publishing.'
}

stable=$(gh api "$repo/releases/latest" --jq 'select(.prerelease == false and .draft == false) | .tag_name')
[[ $stable =~ ^$stable_pattern$ ]] || fail 'No stable Booster SemVer baseline.'
[[ $GITHUB_RUN_ID =~ ^[1-9][0-9]*$ && $GITHUB_RUN_ATTEMPT =~ ^[1-9][0-9]*$ ]] || fail 'Invalid publication run identity.'
version="${stable#v}-unstable.$GITHUB_RUN_ID.$GITHUB_RUN_ATTEMPT"
tag="v$version"
require_current_source
[[ $(gh api "$repo/git/matching-refs/tags/$tag" --jq length) == 0 ]] || fail "Git tag already exists: $tag"
# shellcheck disable=SC2016 # $tag is a GraphQL variable, not a shell expansion.
[[ $(gh api graphql -f 'query=query($tag: String!) {
  repository(owner: "Jetscale-ai", name: "Booster") { release(tagName: $tag) { id } }
}' -f tag="$tag" --jq '.data.repository | . != null and .release == null') == true ]] || fail "Release already exists or could not be checked: $tag"

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export DOCKER_CONFIG="$work/docker"

declare -A tokens digests image_ids
manifest_status() {
  printf 'header = "Authorization: Bearer %s"\n' "${tokens[$1]}" |
    curl --config - --silent --show-error --head --connect-timeout 10 --max-time 30 \
      --header 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json' \
      --dump-header "$work/headers" --output /dev/null --write-out '%{http_code}' \
      "https://ghcr.io/v2/jetscale-ai/$1/manifests/$version"
}

for image in "${targets[@]}"; do
  token=$(curl --fail --silent --show-error --connect-timeout 10 --max-time 30 \
    "https://ghcr.io/token?service=ghcr.io&scope=repository:jetscale-ai/$image:pull" | jq -er '.token')
  [[ $token =~ ^[a-zA-Z0-9_./+=~-]+$ ]] || fail "Invalid registry response for $image."
  tokens[$image]=$token
  [[ $(manifest_status "$image") == 404 ]] || fail "Registry tag exists or could not be checked: $image:$version"
done

# Load the exact tested images as data; never execute candidate code with write credentials.
docker image load --input "$1"
for image in "${targets[@]}"; do
  metadata=$(docker image inspect --format '{{json .}}' "booster-candidate:$image")
  jq -e --arg sha "$SOURCE_SHA" --arg source "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
    --arg build "0.0.0-candidate.$SOURCE_RUN.$SOURCE_ATTEMPT" '
    .Os == "linux" and .Architecture == "amd64" and
    .Config.Labels["org.opencontainers.image.source"] == $source and
    .Config.Labels["org.opencontainers.image.revision"] == $sha and
    (.Config.Env | index("BOOSTER_VERSION=" + $build)) != null
  ' <<< "$metadata" >/dev/null || fail "Wrong image provenance: $image"
  image_ids[$image]=$(jq -er '.Id' <<< "$metadata")
  candidate_base=$(jq -ce '[.Config.Labels | .["ai.jetscale.thruster.release", "ai.jetscale.thruster.runtime", "ai.jetscale.thruster.dev"]]' <<< "$metadata")
  [[ ${base:-$candidate_base} == "$candidate_base" ]] || fail "Thruster inputs differ across targets: $image"
  base=$candidate_base
done
thruster_release=$(jq -er '.[0]' <<< "$base")
thruster_runtime=$(jq -er '.[1]' <<< "$base")
thruster_dev=$(jq -er '.[2]' <<< "$base")
[[ $thruster_release =~ ^$stable_pattern(-unstable\.[1-9][0-9]*\.[1-9][0-9]*)?$ &&
   $thruster_runtime =~ ^$registry/thruster@$digest_pattern$ &&
   $thruster_dev =~ ^$registry/thruster-dev@$digest_pattern$ ]] || fail 'Invalid Thruster inputs in tested images.'

printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
for image in "${targets[@]}"; do
  require_current_source
  ref="$registry/$image:$version"
  [[ $(manifest_status "$image") == 404 ]] || fail "Registry tag exists or could not be checked: $ref"
  docker image tag "${image_ids[$image]}" "$ref"
  docker image push "$ref" | tee "$work/push"
  digest=$(awk '$2 == "digest:" { print $3 }' "$work/push")
  [[ $digest =~ ^$digest_pattern$ ]] || fail "No push digest for $ref."
  [[ $(manifest_status "$image") == 200 ]] || fail "Cannot read published manifest: $ref"
  actual=$(awk 'tolower($1) == "docker-content-digest:" { sub(/\r$/, "", $2); print $2 }' "$work/headers")
  [[ $actual == "$digest" ]] || fail "Registry digest mismatch for $ref."
  digests[$image]=$digest
done

require_current_source
# Creating a ref refuses to replace an existing immutable tag.
created=$(gh api --method POST "$repo/git/refs" -f ref="refs/tags/$tag" -f sha="$SOURCE_SHA" --jq '.object.sha')
[[ $created == "$SOURCE_SHA" ]] || fail "Tag SHA mismatch: $tag"

# shellcheck disable=SC2016 # Backticks are Markdown code spans.
{
  printf 'Source: `%s`\n\n' "$SOURCE_SHA"
  printf -- '- Validation: [%s attempt %s](%s/%s/attempts/%s)\n' "$SOURCE_RUN" "$SOURCE_ATTEMPT" "$run_url" "$SOURCE_RUN" "$SOURCE_ATTEMPT"
  printf -- '- Publication: [%s attempt %s](%s/%s/attempts/%s) using the Booster GitHub Actions token\n' "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$run_url" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT"
  printf -- '- Publisher revision: `%s`\n' "$GITHUB_SHA"
  printf -- '- Thruster %s: `%s` and `%s`\n\n' "$thruster_release" "$thruster_runtime" "$thruster_dev"
  for image in "${targets[@]}"; do
    printf -- '- `%s/%s@%s`\n' "$registry" "$image" "${digests[$image]}"
  done
} > "$work/notes"
require_current_source
release_url=$(gh api --method POST "$repo/releases" -f tag_name="$tag" -f name="$tag" \
  -f target_commitish="$SOURCE_SHA" -F "body=@$work/notes" -F prerelease=true -f make_latest=false \
  --jq 'select(.prerelease == true and .draft == false) | .html_url')
[[ -n $release_url ]] || fail "Could not verify the prerelease: $tag"
{
  printf '## [Booster %s](%s)\n\n' "$tag" "$release_url"
  cat "$work/notes"
} >> "$GITHUB_STEP_SUMMARY"
