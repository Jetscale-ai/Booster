# Booster unstable releases

Booster candidates publish eight immutable GHCR images and one matching GitHub
prerelease. Stable releases continue to use stable Thruster images and run only
from `main`. Neither candidate validation nor publication pushes to Docker Hub,
moves `latest` or `unstable` aliases, or dispatches Backend Base or Frontend.

## Start one candidate

1. Complete the
   [activation checks](../.agents/AGENTS.md#activate-the-unstable-lane) before
   creating `unstable` or dispatching a candidate. Start `unstable` from the
   ratified `main` revision containing both workflows. Check the current ref
   protections, the publisher's Actions access to all eight GHCR packages and
   the Git tag rules. Successful stable publication uses a different path and
   does not prove the candidate publisher has these permissions.
2. Confirm no candidate is queued or running and coordinate with other writers.
   Do not advance `unstable` during validation or publication. A push to
   `unstable` selects the latest stable Thruster GitHub release, resolves both
   image tags to digests, and checks both image revisions against the Git tag.
   Use this path for the first candidate. Do not also dispatch it.
3. For a separate run on an existing `unstable` tip, manually dispatch
   `validate-unstable.yml` on ref `unstable`. Leave `thruster_prerelease` empty
   for stable or supply an exact Thruster Git tag, for example:

   ```sh
   gh workflow run validate-unstable.yml --repo Jetscale-ai/Booster \
     --ref unstable -f thruster_prerelease=v1.4.3-unstable.53190124871.1
   ```

   The resolver checks the Thruster prerelease and publisher attempt, Git tag,
   and both recorded GHCR digests. It fails instead of falling back to stable.
   The same override is not available to the stable Booster workflow.

4. Track both runs from the
   [Booster Actions page](https://github.com/Jetscale-ai/Booster/actions).
   Validation runs tests (15-minute job limit) alongside the image build, smoke
   checks and shared-layer archive upload (60-minute job limit). Publication has
   a 40-minute job limit. Allow at most 120 minutes from launch for queues, both
   runs and a final readback. Do not start another candidate or extend the
   deadline automatically if a run is still active at handoff.

   For the first candidate, record the build/archive duration, archive size and
   peak runner disk use. All eight images and the compressed archive must fit on
   one runner; the validator saves them together so shared layers travel once. A
   local Docker build does not prove hosted runner capacity.

## Verify and consume a publication

The `main` publisher checks that the successful validation was for the current
same-repository `unstable` SHA and used the validator and resolver versions on
`main`. It loads and republishes the tested images without executing or
rebuilding them. The release notes link the exact validation and publisher
attempts and record both Thruster digests and all eight Booster digests.

| Artifact                                 | Identifier                                                                                           |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| GHCR image tags                          | `<latest-stable-booster>-unstable.<publisher-run-id>.<publisher-attempt>`                            |
| Git tag and GitHub prerelease            | `v` plus the same version; the Git tag points to the tested `unstable` SHA                           |
| `BOOSTER_VERSION` embedded in the images | `0.0.0-candidate.<validator-run-id>.<validator-attempt>`; this identifies the build, not the release |

Verify the tag target, prerelease status, source SHA and all eight digests
before using any of these images:

- `ghcr.io/jetscale-ai/booster` and `ghcr.io/jetscale-ai/booster-dev`
- `ghcr.io/jetscale-ai/booster-go` and `ghcr.io/jetscale-ai/booster-go-dev`
- `ghcr.io/jetscale-ai/booster-js` and `ghcr.io/jetscale-ai/booster-ts-dev`
- `ghcr.io/jetscale-ai/booster-py` and `ghcr.io/jetscale-ai/booster-py-dev`

Use the recorded `image@sha256:…` for a separately authorized downstream test.
No downstream test or deployment is triggered by this publication.

## Stop and reconcile

If validation fails, the tip changes, a destination already exists, or either
run times out, stop and inspect the run, release, tag and eight exact registry
versions read-only. A partial publication is not a candidate that downstream
consumers can use. Record which writes are verified, which are missing or
uncertain, and the recovery owner. Leave existing outputs untouched. Do not move
tags, delete images, retry a write to find out whether it completed, or change a
stable alias to recover.

After reconciliation, an authorized recovery can validate anew and publish a
fresh version. Do not use a partial rerun of validation: the publisher requires
an image archive uploaded by the exact successful validation attempt. Keep
consumers on their previous verified digests until a complete publication is
available.
