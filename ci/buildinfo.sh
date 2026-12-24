# Source this: `. ci/buildinfo.sh` (or `. /w/src/ci/buildinfo.sh` inside a builder container).
# The ONE place a build (CI job, image build, ebuild) tells Patronus what it is. It exports
#   PATRONUS_BUILD_COMMIT   full git commit of the source
#   PATRONUS_BUILD_EPOCH    commit time, seconds since 1970 UTC (never the clock of the build host: same source, same binary)
#   PATRONUS_BUILD_CHANNEL  release | daily, ONLY when the caller says so (release.yml: release, the nightlies: daily).
#                           A build that does not say stays unknown. Nothing here guesses it.
# crates/patronus-core/build.rs reads these three; a missing or malformed one becomes the text "unknown".
# Values already in the environment win. Without a git checkout (a copied source tree) the commit comes
# from SOURCE_REV and the time from SOURCE_DATE_EPOCH, when those are set and well formed.
#
# pb_release_lines <repo-root>   prints the build lines of the release file (/etc/patronus-release, os-release style):
#   PATRONUS_VERSION, PATRONUS_CHANNEL, PATRONUS_COMMIT, PATRONUS_BUILD_EPOCH, PATRONUS_BUILD_TIME (Pacific)

_pb_root=${PB_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)}

pb_export() {
  local c e
  if [ -z "${PATRONUS_BUILD_COMMIT:-}" ]; then
    c=$(git -C "$_pb_root" rev-parse HEAD 2>/dev/null || true)
    [ -n "$c" ] || c=${SOURCE_REV:-}
    case "$c" in *[!0-9a-fA-F]*|"") c= ;; esac
    [ "${#c}" -ge 7 ] && PATRONUS_BUILD_COMMIT=$c
  fi
  if [ -z "${PATRONUS_BUILD_EPOCH:-}" ]; then
    e=$(git -C "$_pb_root" show -s --format=%ct HEAD 2>/dev/null || true)
    [ -n "$e" ] || e=${SOURCE_DATE_EPOCH:-}
    case "$e" in *[!0-9]*|"") e= ;; esac
    [ -n "$e" ] && PATRONUS_BUILD_EPOCH=$e
  fi
  case "${PATRONUS_BUILD_CHANNEL:-}" in release|daily) ;; *) unset PATRONUS_BUILD_CHANNEL ;; esac
  [ -n "${PATRONUS_BUILD_COMMIT:-}" ] && export PATRONUS_BUILD_COMMIT
  [ -n "${PATRONUS_BUILD_EPOCH:-}" ] && export PATRONUS_BUILD_EPOCH
  [ -n "${PATRONUS_BUILD_CHANNEL:-}" ] && export PATRONUS_BUILD_CHANNEL
  return 0
}

pb_release_lines() {
  local root=${1:-$_pb_root} v t=unknown
  v=$(sed -n '/^\[workspace\.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' "$root/Cargo.toml" | head -n1)
  [ -n "${PATRONUS_BUILD_EPOCH:-}" ] && t=$(TZ=America/Los_Angeles date -d "@$PATRONUS_BUILD_EPOCH" '+%Y-%m-%d %H:%M %Z')
  printf 'PATRONUS_VERSION=%s\nPATRONUS_CHANNEL=%s\nPATRONUS_COMMIT=%s\nPATRONUS_BUILD_EPOCH=%s\nPATRONUS_BUILD_TIME="%s"\n' \
    "${v:-unknown}" "${PATRONUS_BUILD_CHANNEL:-unknown}" "${PATRONUS_BUILD_COMMIT:-unknown}" "${PATRONUS_BUILD_EPOCH:-unknown}" "$t"
}

pb_export
