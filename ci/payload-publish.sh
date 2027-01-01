#!/usr/bin/env bash
# The Patronus product as an ordinary, updatable Portage package (Ron 2026-12-07: "all Gentoo based projects must update via normal
# emerge, never need a new image").
#
#   payload-publish.sh gate                   print go=yes|no: did main change the shipped product since the last published version?
#   payload-publish.sh staged                 print/output built_x86_64=yes|no and built_aarch64=yes|no: the staged payload of THIS commit is already on the release `daily`
#                                             (an earlier run built it and then failed before publishing): the workflow does not build that architecture again
#   payload-publish.sh check-staged <file>    a staged payload that Portage could use: zstd-clean and holding ./bin/patronus-cli (publish refuses, and removes, a damaged one)
#   payload-publish.sh build <arch> <outdir>  build the payload with the image's own application stage (gentoo/live-iso/project/Dockerfile.app),
#                                             write <outdir>/patronus-payload-src-<sha12>-<arch>.tar.zst (arch = x86_64|aarch64) and stage it on
#                                             the GitHub release `daily` (the hand-over between the two arch runners)
#   payload-publish.sh publish <workdir>      fetch the two staged tarballs, attach them to the release `daily` under their final, immutable
#                                             names patronus-payload-<ver>_p<YYYYMMDDHHMM>-<arch>.tar.zst, commit
#                                             net-firewall/patronus/patronus-<ver>_p<stamp>.ebuild + Manifest DIST lines to the patronus-overlay
#                                             repository (fast-forward only), keep the newest 3 versions (older ones stay as alias ebuilds), delete older assets
#
# The ebuild is gentoo/live-iso/project/image/patronus-image.ebuild with PATRONUS_PAYLOAD_PUBLISHED=1: the very file the image installs from,
# so images and updates cannot drift (ci/check-image-ebuild-parity.sh). A 12-digit stamp is newer than the images' 8-digit stamps.
# Env: GH_RELEASE_TOKEN (GitHub token, repo scope; build + publish), OVERLAY_DEPLOY_KEY (write deploy key of patronus-overlay; publish).
# Neither is ever printed.
set -euo pipefail
cd "$(dirname "$0")/.."
. ci/overlay-aliases-index.sh
TEMPLATE=gentoo/live-iso/project/image/patronus-image.ebuild
PKG=net-firewall/patronus
GH_REPO=${GH_REPO:-CanuteTheGreat/patronus}
OV_URI=${OV_URI:-git@git.canutethegreat.com:CanuteTheGreat/patronus-overlay.git}
KEEP=${KEEP:-3}
RELTAG=${RELTAG:-daily}
# paths whose change changes the shipped product
PRODUCT_PATHS=(crates Cargo.toml Cargo.lock gentoo/net-firewall gentoo/net-misc gentoo/acct-user gentoo/acct-group gentoo/sec-keys gentoo/live-iso/project)

ver() { python3 -I ci/portage-version.py cargo-version; }   # X.Y.Z, or a refusal: never a version that makes a name Portage refuses
overlay_fetch() { # prints the overlay tip commit (empty when the repository is unreachable)
  git fetch -q --depth 1 "$OV_URI" main 2>/dev/null && git rev-parse FETCH_HEAD || true
}
newest_published() { # <tip>: path of the newest published ebuild in the overlay tip, if any
  git ls-tree -r --name-only "$1" -- "$PKG/" | grep -E '_p[0-9]{12}(-r[0-9]+)?\.ebuild$' | sort -V | tail -1 || true
}

gh_init() {
  api=https://api.github.com/repos/$GH_REPO
  H=(-H "Authorization: Bearer $GH_RELEASE_TOKEN" -H "Accept: application/vnd.github+json" -H "X-GitHub-Api-Version: 2022-11-28")
  rid=$(curl -fsS "${H[@]}" "$api/releases/tags/$RELTAG" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["id"])')
}
gh_assets() { curl -fsS "${H[@]}" "$api/releases/$rid/assets?per_page=100"; }
gh_delete_named() { # name...: delete assets of these names (idempotent)
  local id
  for id in $(gh_assets | python3 -I -c 'import json,sys
for a in json.load(sys.stdin):
    if a["name"] in sys.argv[1:]: print(a["id"])' "$@"); do curl -fsS -X DELETE "${H[@]}" "$api/releases/assets/$id" || true; done
}
gh_upload() { # file name   (retries; removes a partial asset between attempts)
  local f=$1 n=$2 try
  for try in 1 2 3 4 5 6; do
    gh_delete_named "$n"
    if curl -fsS --retry 3 "${H[@]}" -H 'Content-Type: application/zstd' --data-binary "@$f" "https://uploads.github.com/repos/$GH_REPO/releases/$rid/assets?name=$n" >/dev/null; then return 0; fi
    echo "upload of $n failed (attempt $try/6)"; sleep $((try * 20))
  done
  return 1
}

staged_ok() { # <file>: a whole payload tarball (zstd test + the CLI inside; the list goes through a variable: `| grep -q` under pipefail reports a closed pipe as a failure)
  local lst
  [ -s "$1" ] && zstd -tq "$1" 2>/dev/null && lst=$(zstd -dc "$1" | tar -t) && grep -qx './bin/patronus-cli' <<<"$lst"
}

case "${1:-}" in
check-staged)
  staged_ok "${2:?file}" && echo "ok" || { echo "damaged or incomplete payload ${2}"; exit 1; }
  ;;

staged)
  # anonymous listing of the public release: one request per run (the anonymous GitHub API allows 60 an hour per address)
  s12=$(git rev-parse --short=12 HEAD)
  assets=$(curl -fsS --retry 3 --max-time 60 -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$GH_REPO/releases/tags/$RELTAG" 2>/dev/null \
    | python3 -I -c 'import json,sys;print(json.dumps(json.load(sys.stdin)["assets"]))' 2>/dev/null) || assets="[]"
  for arch in x86_64 aarch64; do
    have=$(S12=$s12 ARCH=$arch python3 -I -c 'import json,os,sys
n="patronus-payload-src-%s-%s.tar.zst" % (os.environ["S12"], os.environ["ARCH"])
print("yes" if any(a.get("name")==n and a.get("state","uploaded")=="uploaded" and a.get("size",1)>0 for a in json.load(sys.stdin)) else "no")' <<<"$assets" 2>/dev/null) || have=no
    echo "staged payload of $s12 for $arch: $have$([ "$have" = yes ] && echo ' (not built again)')"
    [ -z "${GITHUB_OUTPUT:-}" ] || echo "built_$arch=$have" >> "$GITHUB_OUTPUT"
  done
  ;;

gate)
  # the newest published version records the source commit it was built from ("# payload-src: <sha>"); read anonymously (public mirror)
  OV_URI=${GATE_OV_URI:-https://github.com/CanuteTheGreat/patronus-overlay.git}
  tip=$(overlay_fetch)
  last=""
  if [ -n "$tip" ]; then
    f=$(newest_published "$tip")
    [ -z "$f" ] || last=$(git show "$tip:$f" | sed -n 's/^# payload-src: //p' | head -1)
  fi
  go=yes
  if [ -n "$last" ] && git cat-file -e "$last^{commit}" 2>/dev/null; then
    if git diff --quiet "$last" HEAD -- "${PRODUCT_PATHS[@]}"; then go=no; fi
  fi
  echo "last published source: ${last:-none}; head $(git rev-parse --short HEAD); go=$go"
  [ -z "${GITHUB_OUTPUT:-}" ] || echo "go=$go" >> "$GITHUB_OUTPUT"
  ;;

build)
  arch=${2:?x86_64|aarch64}; out=${3:?outdir}
  case "$arch:$(uname -m)" in x86_64:x86_64|aarch64:aarch64|aarch64:arm64) ;; *) echo "build $arch on a $(uname -m) host: the payload is built natively" >&2; exit 2 ;; esac
  mkdir -p "$out"; tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  . ci/buildinfo.sh   # commit + commit time from git; channel from the workflow (payload-nightly: daily)
  DOCKER_BUILDKIT=1 docker build -f gentoo/live-iso/project/Dockerfile.app --build-arg JOBS="${JOBS:-4}" \
    --build-arg PATRONUS_BUILD_COMMIT="${PATRONUS_BUILD_COMMIT:-}" --build-arg PATRONUS_BUILD_EPOCH="${PATRONUS_BUILD_EPOCH:-}" \
    --build-arg PATRONUS_BUILD_CHANNEL="${PATRONUS_BUILD_CHANNEL:-}" --output "type=local,dest=$tmp" . \
    > "$out/app-build-$arch.log" 2>&1 || { tail -40 "$out/app-build-$arch.log"; echo "application build failed"; exit 1; }
  P=$tmp/out/usr/share/patronus-image/payload
  { [ -x "$P/bin/patronus-cli" ] && [ -d "$P/files" ]; } || { echo "no payload in the build output"; ls "$tmp"; exit 1; }
  python3 gentoo/live-iso/common/check-cpu-baseline.py "$P/bin/patronus-cli" "$P/bin/patronus-web" "$P/bin/patronus-install"
  n=patronus-payload-src-$(git rev-parse --short=12 HEAD)-$arch.tar.zst
  tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$P" -c . | zstd -19 -T0 -q -o "$out/$n"
  ls -l "$out/$n"
  if [ -n "${GH_RELEASE_TOKEN:-}" ]; then gh_init; gh_upload "$out/$n" "$n"; echo "staged $n"; fi
  ;;

publish)
  dir=${2:?workdir}
  : "${GH_RELEASE_TOKEN:?}" "${OVERLAY_DEPLOY_KEY:?}"
  v=$(ver); [ -n "$v" ] || { echo "no workspace version"; exit 1; }
  src=$(git rev-parse HEAD); s12=$(git rev-parse --short=12 HEAD)
  stamp=$(date -u +%Y%m%d%H%M)
  PV=${v}_p${stamp}
  gh_init
  man=$(mktemp); eb=$(mktemp); kf=$(mktemp)
  trap 'rm -f "$kf" "$man" "$eb"' EXIT
  mkdir -p "$dir"
  for arch in x86_64 aarch64; do
    staged=patronus-payload-src-$s12-$arch.tar.zst
    f=$dir/$staged
    if [ ! -s "$f" ]; then
      curl -fsSL --retry 5 -o "$f" "https://github.com/$GH_REPO/releases/download/$RELTAG/$staged" \
        || { echo "no staged payload $staged (did the $arch build job upload it?)"; exit 1; }
    fi
    # Bind the commit-specific staging name to GitHub's upload-time digest, even for local copies.
    digest=$(gh_assets | python3 -I -c 'import json,sys
print(next(a["digest"] for a in json.load(sys.stdin) if a["name"] == sys.argv[1]))' "$staged") || exit 1
    [ "$digest" = "sha256:$(sha256sum "$f" | cut -d" " -f1)" ] || {
      echo "REJECTED $staged: upload SHA256 missing or mismatched" >&2; exit 1;
    }
    [ -s "$f" ] || { echo "empty $f"; exit 1; }
    # a damaged staged file must not be reused by every later run: remove it, the next run builds it again
    staged_ok "$f" || { echo "the staged payload $staged is damaged or incomplete: removed from the release, the next run builds it again"; gh_delete_named "$staged"; exit 1; }
    final=patronus-payload-$PV-$arch.tar.zst
    gh_upload "$f" "$final" || { echo "upload of $final failed"; exit 1; }
    python3 -I - "$f" "$final" >> "$man" <<'PY'
import hashlib, sys
f, name = sys.argv[1:3]
b = open(f, "rb").read()
print("DIST %s %d BLAKE2B %s SHA512 %s" % (name, len(b), hashlib.blake2b(b).hexdigest(), hashlib.sha512(b).hexdigest()))
PY
    # prove the published bytes are the ones we measured (what Portage will fetch)
    got=$(curl -fsSL --retry 5 "https://github.com/$GH_REPO/releases/download/$RELTAG/$final" | sha512sum | cut -d' ' -f1)
    want=$(sha512sum "$f" | cut -d' ' -f1)
    [ "$got" = "$want" ] || { echo "downloaded $final differs from the uploaded file"; exit 1; }
  done
  # the ebuild: the image template with the published marker
  { echo "# payload-src: $src"; sed -e 's/^PATRONUS_PAYLOAD_PUBLISHED=""/PATRONUS_PAYLOAD_PUBLISHED="1"/' "$TEMPLATE"; } > "$eb"
  grep -q '^PATRONUS_PAYLOAD_PUBLISHED="1"' "$eb" || { echo "template lost its PATRONUS_PAYLOAD_PUBLISHED marker"; exit 1; }
  # the cheap resolution check: the template and every ebuild of gentoo/ must hold their REQUIRED_USE with the image's own USE on every track
  python3 -I ci/check-overlay-resolves.py || { echo "an ebuild of the overlay would not resolve with the image's USE (see above): not publishing"; exit 1; }
  # overlay commit: fetch the tip, add ebuild + Manifest lines, prune, push (fast-forward only; retry when someone pushed meanwhile)
  chmod 600 "$kf"; printf '%s\n' "$OVERLAY_DEPLOY_KEY" > "$kf"
  export GIT_SSH_COMMAND="ssh -i $kf -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
  git config user.name "Patronus CI"; git config user.email "ci@patronus.invalid"
  ebname=patronus-$PV.ebuild
  for attempt in 1 2 3 4 5; do
    tip=$(overlay_fetch); [ -n "$tip" ] || { echo "overlay repository is unreachable"; exit 1; }
    export GIT_INDEX_FILE; GIT_INDEX_FILE=$(mktemp -u)
    git read-tree "$tip"
    blob=$(git hash-object -w "$eb"); git update-index --add --cacheinfo "100644,$blob,$PKG/$ebname"
    # the version an installed image carries must stay visible on every track: the same aliases overlay-sync.yml creates, and the same
    # refusal when a day has none (never push an overlay in which an image's package has no visible ebuild: CI run 63170)
    overlay_add_aliases "$v" || { echo "the overlay would have no image-build alias ebuild for a day (see above): not publishing"; exit 1; }
    # keep the newest KEEP published versions (the new one included); an older one becomes an alias, never deleted (ci/overlay-aliases-index.sh)
    overlay_prune_builds "$PKG" "$KEEP" || exit 1
    stamps=$(echo "$keepset" | sed -E 's/.*_p([0-9]{12}).*/\1/')
    mf=$(mktemp)
    { git show "$tip:$PKG/Manifest" 2>/dev/null || true; } | python3 -I ci/payload-manifest.py "$man" $stamps > "$mf"
    mb=$(git hash-object -w "$mf"); git update-index --add --cacheinfo "100644,$mb,$PKG/Manifest"; rm -f "$mf"
    tree=$(git write-tree)
    rc=0
    if [ "$tree" = "$(git rev-parse "$tip^{tree}")" ]; then echo "overlay already has this tree"
    else
      c=$(git commit-tree "$tree" -p "$tip" -m "net-firewall/patronus-$PV: prebuilt payload of patronus main $src")
      git push "$OV_URI" "$c:refs/heads/main" && echo "published $PKG-$PV as overlay commit $c" || rc=1
    fi
    rm -f "$GIT_INDEX_FILE"; unset GIT_INDEX_FILE
    [ "$rc" = 0 ] && break
    echo "overlay push raced (attempt $attempt); retrying"; sleep $((attempt * 5))
  done
  [ "$rc" = 0 ] || { echo "could not publish to the overlay"; exit 1; }
  # delete payload assets of pruned versions and the staged copies (keep the stamps that still have a DIST line in the overlay Manifest)
  keepstamps=$(git show "$(overlay_fetch):$PKG/Manifest" 2>/dev/null | sed -nE 's/.*_p([0-9]{12})-.*/\1/p' | sort -u | tr '\n' ' ')
  gh_assets | python3 -I -c 'import json,re,sys
keep = sys.argv[1].split()
for a in json.load(sys.stdin):
    n = a["name"]
    if not n.startswith("patronus-payload-"): continue
    m = re.match(r"patronus-payload-.*_p(\d{12})-", n)
    if n.startswith("patronus-payload-src-") or (m and m.group(1) not in keep): print(a["id"], n)' "$keepstamps" |
  while read -r id nm; do echo "removing $nm"; curl -fsS -X DELETE "${H[@]}" "$api/releases/assets/$id" || true; done
  ;;

*) sed -n '2,15p' "$0"; exit 64 ;;
esac
