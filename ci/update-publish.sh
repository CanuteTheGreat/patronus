#!/bin/bash
# update-publish.sh IMAGE-sysupgrade.tar [...]: add freshly built, release-signed router images to the update index the small routers read
# (GL-AX1800, GL-AR750S "Slate"; docs/UPDATE-POLICY.md "Small routers").
#
# HOSTING: a Forgejo generic package, `patronus-update` version `current` (flat files; anonymous download, which is all a device does):
#   https://git.canutethegreat.com/api/packages/CanuteTheGreat/generic/patronus-update/current/update-index.json
# Generic packages cannot overwrite a file, so each changed file is DELETEd and PUT again (images first, the index last).
#
# Steps: download the published index + its .asc (404 = first publish) and REFUSE to build on one whose signature is not the release
# key's; ci/update-index.py publish --partial (reads the board/version/track from each image, checks the release signature, the board's
# size budget, prunes old dailies, signs the new index with RELEASE_SIGNING_KEY); upload what changed; download the index again and
# compare. Environment (never on a command line, never logged):
#   UPDATE_PUBLISH_TOKEN    Forgejo token with package write access (a CI secret). Unset = "publishing is not configured": exit 0.
#   RELEASE_SIGNING_KEY     armoured release secret key (a CI secret). Unset = the same.
#   UPDATE_PUBLISH_URL      package base URL (default: the one above, minus the file name)
#   UPDATE_PUBKEY           release public key file (default keys/release-signing.asc)
#   UPDATE_PUBLISH_EXTRA    extra options for update-index.py publish (tests: --no-budget)
# The workflow step that calls this is continue-on-error: a failed publish never fails an image build.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
BASE=${UPDATE_PUBLISH_URL:-https://git.canutethegreat.com/api/packages/CanuteTheGreat/generic/patronus-update/current}
PUB=${UPDATE_PUBKEY:-$HERE/../keys/release-signing.asc}
[ $# -gt 0 ] || { echo "usage: update-publish.sh IMAGE.tar [...]"; exit 2; }
if [ -z "${UPDATE_PUBLISH_TOKEN:-}" ] || [ -z "${RELEASE_SIGNING_KEY:-}" ]; then
  echo "update-publish: publishing is not configured (UPDATE_PUBLISH_TOKEN / RELEASE_SIGNING_KEY not set): nothing published"
  # a SCHEDULED run on main exists to publish: it ends red (for weeks a missing token left it green and nothing was published); branches and manual runs stay green
  if [ "${GITHUB_EVENT_NAME:-}" = schedule ] && [ "${GITHUB_REF:-}" = refs/heads/main ]; then echo "update-publish: FAILING: the scheduled run on main must publish; set the missing secret" >&2; exit 1; fi
  exit 0
fi
W=$(mktemp -d "${TMPDIR:-/tmp}/update-publish.XXXXXX"); trap 'rm -rf "$W"' EXIT
# the token goes to curl through a config on stdin: not on a command line, not in the process list
cu() { printf 'header = "Authorization: token %s"\n' "$UPDATE_PUBLISH_TOKEN" | curl -K - -sS --max-time 600 "$@"; }
get() { code=$(cu -o "$2" -w '%{http_code}' "$BASE/$1") || return 2; case "$code" in 200) return 0;; 404) rm -f "$2"; return 1;; *) echo "update-publish: GET $1 -> HTTP $code" >&2; return 2;; esac; }
put() { cu -X DELETE -o /dev/null "$BASE/$1" || true
        code=$(cu -X PUT --upload-file "$2" -o /dev/null -w '%{http_code}' "$BASE/$1") || return 1
        case "$code" in 201|200) return 0;; *) echo "update-publish: PUT $1 -> HTTP $code" >&2; return 1;; esac; }
rc=0; get update-index.json "$W/update-index.json" || rc=$?
case $rc in
  0) get update-index.json.asc "$W/update-index.json.asc" || { echo "update-publish: the published index has no signature: refusing to build on it"; exit 1; }
     python3 "$HERE/update-index.py" verify --partial --dir "$W" --pubkey "$PUB" || { echo "update-publish: the published index does not verify against the release key: refusing to build on it"; exit 1; } ;;
  1) echo "update-publish: no index published yet: first publish" ;;
  *) echo "update-publish: cannot read the published index: nothing published"; exit 1 ;;
esac
args=(); for i in "$@"; do args+=(--image "$i"); done
python3 "$HERE/update-index.py" publish --partial --dir "$W" --pubkey "$PUB" ${UPDATE_PUBLISH_EXTRA:-} "${args[@]}" | tee "$W/publish.log"
# images first, the index last, so a device never sees an entry whose file is missing
for f in $(sed -n 's/^upload: //p' "$W/publish.log" | grep -v '^update-index'); do put "$f" "$W/$f"; done
put update-index.json.asc "$W/update-index.json.asc"
put update-index.json "$W/update-index.json"
for f in $(sed -n 's/^removed: //p' "$W/publish.log"); do cu -X DELETE -o /dev/null "$BASE/$f" || true; done
get update-index.json "$W/back.json" && cmp -s "$W/back.json" "$W/update-index.json" || { echo "update-publish: the published index is not what was uploaded"; exit 1; }
echo "update-publish: published $(python3 -c "import json,sys; print(len(json.load(open('$W/update-index.json'))['entries']))") entries to $BASE"
