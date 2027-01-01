#!/bin/bash
# router-payload.sh: the Patronus program of a small router (GL-AX1800, GL-AR750S) as a package of the board's binhost lane (docs/embedded-routers.md 14.8).
#   router-payload.sh version                      X.Y.Z_pYYYYMMDDHHMM: the Cargo version and the COMMIT time of the source (never the clock of the build host)
#   router-payload.sh pack BOARD BINARY OUTDIR     OUTDIR/patronus-router-BOARD-<version>.tar.xz: usr/bin/patronus-cli (+ the two links) and the package meta; prints the version
#   router-payload.sh publish BOARD TAR VERSION    Forgejo generic package patronus-router-BOARD, version VERSION, then `current/VERSION` (the lane's watcher and ebuild read it)
#   router-payload.sh lists ROOT VERSION           record the program in an image root as the package the lane carries: world list, base list, contents
# The lane (gentoo-binhost overlay-boards/net-firewall/patronus) repackages exactly this tar into a signed gpkg, so a device updates the program with
# `patronus-pkg` (service restart of the web UI and the apply daemon, no reboot, no image). Env for publish: UPDATE_PUBLISH_TOKEN (Forgejo package write).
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
case "${1:-}" in
  version) version ;;
  pack)
    board=${2:?board}; bin=${3:?binary}; out=${4:?outdir}; ver=$(version); t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
    mkdir -p "$t/usr/bin" "$t/usr/share/patronus/pkg" "$out"
    install -m755 "$bin" "$t/usr/bin/patronus-cli"; ln -s patronus-cli "$t/usr/bin/patronus"; ln -s patronus-cli "$t/usr/bin/patronus-web"
    printf 'restart=%s\nchanges=Patronus %s (the program; web UI and apply daemon are restarted)\n' "$RESTART" "$ver" > "$t/usr/share/patronus/pkg/patronus.meta"
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$t" -cf - . | xz -9e > "$out/patronus-router-$board-$ver.tar.xz"
    echo "$ver" ;;
  publish)
    board=${2:?board}; tar=${3:?tar}; ver=${4:?version}
    if [ -z "${UPDATE_PUBLISH_TOKEN:-}" ]; then
      echo "router-payload: publishing is not configured (UPDATE_PUBLISH_TOKEN): nothing published"
      # a SCHEDULED run on main must publish: red, not silently green (branches and manual runs stay green)
      if [ "${GITHUB_EVENT_NAME:-}" = schedule ] && [ "${GITHUB_REF:-}" = refs/heads/main ]; then echo "router-payload: FAILING: the scheduled run on main must publish; set the missing secret" >&2; exit 1; fi
      exit 0
    fi
    cu() { printf 'header = "Authorization: token %s"\n' "$UPDATE_PUBLISH_TOKEN" | curl -K - -sS --max-time 600 "$@"; }
    n=patronus-router-$board
    put() { cu -X DELETE -o /dev/null "$BASE/$n/$1/$2" || true; code=$(cu -X PUT --upload-file "$3" -o /dev/null -w '%{http_code}' "$BASE/$n/$1/$2") || return 1
            case "$code" in 200|201) ;; *) echo "router-payload: PUT $1/$2 -> HTTP $code" >&2; return 1;; esac; }
    put "$ver" "$n-$ver.tar.xz" "$tar"
    w=$(mktemp -d); trap 'rm -rf "$w"' EXIT; echo "$ver" > "$w/VERSION"; put current VERSION "$w/VERSION"
    echo "router-payload: published $n $ver ($(stat -c %s "$tar") bytes) and current/VERSION" ;;
  lists)
    root=${2:?root}; ver=${3:?version}; d=$root/usr/share/patronus/pkg
    mkdir -p "$root/etc/patronus/pkg" "$d/contents/net-firewall"
    echo "$CP" >> "$root/etc/patronus/pkg/world"; sort -u -o "$root/etc/patronus/pkg/world" "$root/etc/patronus/pkg/world"
    echo "$CP $ver 1" >> "$d/base-installed"; sort -u -o "$d/base-installed" "$d/base-installed"
    printf 'usr/bin/patronus\nusr/bin/patronus-cli\nusr/bin/patronus-web\n' > "$d/contents/net-firewall/patronus" ;;
  *) echo "usage: router-payload.sh version | pack BOARD BINARY OUTDIR | publish BOARD TAR VERSION | lists ROOT VERSION"; exit 2 ;;
esac
