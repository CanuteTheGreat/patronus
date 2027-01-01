#!/bin/bash
# router-payload.sh: the Patronus program of a small router (GL-AX1800, GL-AR750S) as a package of the board's binhost lane (docs/embedded-routers.md 14.8).
#   router-payload.sh version                      X.Y.Z_pYYYYMMDDHHMM: the Cargo version and the COMMIT time of the source (never the clock of the build host)
#   router-payload.sh pack BOARD BINARY OUTDIR     OUTDIR/patronus-router-BOARD-<version>.tar.xz: usr/bin/patronus-cli (+ the two links) and the package meta; prints the version
#   router-payload.sh sign TAR                     TAR.asc: the release key's detached signature (RELEASE_SIGNING_KEY), checked against keys/release-signing.asc at once
#   router-payload.sh verify TAR [ASC]             exit 0 only when ASC (default TAR.asc) is a good signature of TAR by the release key (RELEASE_PUBKEY, default keys/release-signing.asc)
#   router-payload.sh publish BOARD TAR VERSION    sign, then Forgejo generic package patronus-router-BOARD, version VERSION (tar, tar.asc, tar.sha256), then `current/VERSION` (the lane's watcher and ebuild read it)
#   router-payload.sh lists ROOT VERSION           record the program in an image root as the package the lane carries: world list, base list, contents
# The lane (gentoo-binhost overlay-boards/net-firewall/patronus) repackages exactly this tar into a signed gpkg, so a device updates the program with
# `patronus-pkg` (service restart of the web UI and the apply daemon, no reboot, no image). Env for publish: UPDATE_PUBLISH_TOKEN (Forgejo package write) and
# RELEASE_SIGNING_KEY (the release key, a CI secret). The lane (gentoo-binhost scripts/payload-verify.sh) takes a program package only with a good release signature: the
# publish token alone (write:package) can put a file on the server but cannot make the lane sign it, so it cannot push code onto a router.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
BASE=${ROUTER_PAYLOAD_URL:-https://git.canutethegreat.com/api/packages/CanuteTheGreat/generic}
CP=net-firewall/patronus
RESTART=${ROUTER_PAYLOAD_RESTART:-patronus-web patronus-applyd}
version() {
  local v e
  v=$(python3 -I "$REPO/ci/portage-version.py" cargo-version)
  e=${PATRONUS_BUILD_EPOCH:-$(git -C "$REPO" show -s --format=%ct HEAD 2>/dev/null || echo "${SOURCE_DATE_EPOCH:-}")}
  case "$e" in ''|*[!0-9]*) echo "router-payload: no commit time (PATRONUS_BUILD_EPOCH, a git checkout or SOURCE_DATE_EPOCH)" >&2; return 1;; esac
  echo "${v}_p$(date -u -d "@$e" +%Y%m%d%H%M)"
}
sign_tar() {   # TAR -> TAR.asc by the release key; refuses to leave one that does not verify
  local tar=$1 gh
  [ -n "${RELEASE_SIGNING_KEY:-}" ] || { echo "router-payload: RELEASE_SIGNING_KEY is not set: a program package is never published unsigned" >&2; return 1; }
  gh=$(mktemp -d "${TMPDIR:-/tmp}/relsign.XXXX"); chmod 700 "$gh"
  rm -f "$tar.asc"
  if printf '%s\n' "$RELEASE_SIGNING_KEY" | gpg --homedir "$gh" --batch --quiet --import 2>/dev/null \
     && gpg --homedir "$gh" --batch --quiet --pinentry-mode loopback --passphrase '' --armor --detach-sign --output "$tar.asc" "$tar" 2>/dev/null; then :
  else gpgconf --homedir "$gh" --kill all >/dev/null 2>&1 || true; rm -rf "$gh" "$tar.asc"; echo "router-payload: could not sign $tar with RELEASE_SIGNING_KEY" >&2; return 1; fi
  gpgconf --homedir "$gh" --kill all >/dev/null 2>&1 || true; rm -rf "$gh"
  verify_tar "$tar" "$tar.asc" || { rm -f "$tar.asc"; echo "router-payload: the signature does not verify with keys/release-signing.asc (RELEASE_SIGNING_KEY is not the release key)" >&2; return 1; }
}
verify_tar() {   # TAR ASC: a good signature of TAR by the release key, nothing else
  local pub=${RELEASE_PUBKEY:-$REPO/keys/release-signing.asc} gv rc
  [ -s "$2" ] && [ -s "$1" ] || { echo "router-payload: missing $1 or its signature $2" >&2; return 1; }
  gv=$(mktemp -d "${TMPDIR:-/tmp}/relver.XXXX"); chmod 700 "$gv"
  gpg --batch --quiet --dearmor < "$pub" > "$gv/k.gpg" 2>/dev/null
  GNUPGHOME=$gv gpgv --keyring "$gv/k.gpg" "$2" "$1" >/dev/null 2>&1; rc=$?
  rm -rf "$gv"; return $rc
}
case "${1:-}" in
  version) version ;;
  sign) sign_tar "${2:?tar}"; echo "router-payload: signed ${2}" ;;
  verify) if verify_tar "${2:?tar}" "${3:-$2.asc}"; then echo "router-payload: good release signature on $2"; else echo "router-payload: $2 is NOT signed by the release key: refused" >&2; exit 1; fi ;;
  pack)
    board=${2:?board}; bin=${3:?binary}; out=${4:?outdir}; ver=$(version); t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
    mkdir -p "$t/usr/bin" "$t/usr/share/patronus/pkg" "$out"
    install -m755 "$bin" "$t/usr/bin/patronus-cli"; ln -s patronus-cli "$t/usr/bin/patronus"; ln -s patronus-cli "$t/usr/bin/patronus-web"
    printf 'restart=%s\nchanges=Patronus %s (the program; web UI and apply daemon are restarted)\n' "$RESTART" "$ver" > "$t/usr/share/patronus/pkg/patronus.meta"
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$t" -cf - . | xz -9e > "$out/patronus-router-$board-$ver.tar.xz"
    echo "$ver" ;;
  publish)
    board=${2:?board}; tar=${3:?tar}; ver=${4:?version}
    if [ -z "${UPDATE_PUBLISH_TOKEN:-}" ] || [ -z "${RELEASE_SIGNING_KEY:-}" ]; then
      echo "router-payload: publishing is not configured (UPDATE_PUBLISH_TOKEN / RELEASE_SIGNING_KEY): nothing published"
      # a SCHEDULED run on main must publish: red, not silently green (branches and manual runs stay green)
      if [ "${GITHUB_EVENT_NAME:-}" = schedule ] && [ "${GITHUB_REF:-}" = refs/heads/main ]; then echo "router-payload: FAILING: the scheduled run on main must publish; set the missing secret (UPDATE_PUBLISH_TOKEN and RELEASE_SIGNING_KEY)" >&2; exit 1; fi
      exit 0
    fi
    cu() { printf 'header = "Authorization: token %s"\n' "$UPDATE_PUBLISH_TOKEN" | curl -K - -sS --max-time 600 "$@"; }
    n=patronus-router-$board
    put() { cu -X DELETE -o /dev/null "$BASE/$n/$1/$2" || true; code=$(cu -X PUT --upload-file "$3" -o /dev/null -w '%{http_code}' "$BASE/$n/$1/$2") || return 1
            case "$code" in 200|201) ;; *) echo "router-payload: PUT $1/$2 -> HTTP $code" >&2; return 1;; esac; }
    w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
    cp "$tar" "$w/$n-$ver.tar.xz"; sign_tar "$w/$n-$ver.tar.xz" || exit 1   # before anything is uploaded; the lane takes the package only with this signature
    ( cd "$w" && sha256sum "$n-$ver.tar.xz" > "$n-$ver.tar.xz.sha256" )
    put "$ver" "$n-$ver.tar.xz" "$w/$n-$ver.tar.xz"; put "$ver" "$n-$ver.tar.xz.asc" "$w/$n-$ver.tar.xz.asc"; put "$ver" "$n-$ver.tar.xz.sha256" "$w/$n-$ver.tar.xz.sha256"
    echo "$ver" > "$w/VERSION"; put current VERSION "$w/VERSION"
    echo "router-payload: published $n $ver ($(stat -c %s "$tar") bytes, signed) and current/VERSION" ;;
  lists)
    root=${2:?root}; ver=${3:?version}; d=$root/usr/share/patronus/pkg
    mkdir -p "$root/etc/patronus/pkg" "$d/contents/net-firewall"
    echo "$CP" >> "$root/etc/patronus/pkg/world"; sort -u -o "$root/etc/patronus/pkg/world" "$root/etc/patronus/pkg/world"
    echo "$CP $ver 1" >> "$d/base-installed"; sort -u -o "$d/base-installed" "$d/base-installed"
    printf 'usr/bin/patronus\nusr/bin/patronus-cli\nusr/bin/patronus-web\n' > "$d/contents/net-firewall/patronus" ;;
  *) echo "usage: router-payload.sh version | pack BOARD BINARY OUTDIR | sign TAR | verify TAR [ASC] | publish BOARD TAR VERSION | lists ROOT VERSION"; exit 2 ;;
esac
