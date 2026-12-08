#!/bin/sh
# kernel-track.sh [--check|--bump|--print]: keep the embedded tier on the newest patch release of its pinned LTS line.
#   --print  show pinned vs newest (default)
#   --check  exit 1 when the pin is behind kernel.org by more than MAX_LAG_DAYS (CI red = the kernel lags again), or when a
#            NEWER LTS line than KERNEL_LINE exists and a recent OpenWrt release already carries its patch set (the line is
#            then behind what OpenWrt supports: move OWRT_TAG/KERNEL_LINE). A newer LTS line that no OpenWrt release carries
#            yet is printed as LINE-GAP (exit 0): see "What current means" in kernel.pin.
#   --line   only the line check (--check runs it after the patch check)
#   --bump   rewrite KERNEL_PATCH/KERNEL_SHA256 in kernel.pin to the newest patch of KERNEL_LINE (nothing else), print
#            "bump <old> <new>" on stdout (nothing when current). The caller builds, gates, merges and flashes (README.md chain).
# The line is configuration (kernel.pin KERNEL_LINE); MAX_LAG_DAYS, KERNEL_RELEASES_URL and KERNEL_SUMS_URL may be set in
# the environment (defaults below). Tests feed a local JSON/sums file through the two URL variables.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd); PIN=${KERNEL_PIN:-$HERE/kernel.pin}; MODE=${1:---print}
. "$PIN"
MAX_LAG_DAYS=${MAX_LAG_DAYS:-3}
REL=${KERNEL_RELEASES_URL:-https://www.kernel.org/releases.json}
major=${KERNEL_LINE%%.*}
SUMS=${KERNEL_SUMS_URL:-https://cdn.kernel.org/pub/linux/kernel/v$major.x/sha256sums.asc}
fetch() { case $1 in http*) curl -fsSL --max-time 60 "$1";; *) cat "$1";; esac; }
J=$(fetch "$REL")
# newest version of the line + its release date (releases.json lists only maintained lines; a line that is gone is an error)
new=$(printf '%s' "$J" | python3 -c '
import sys,json
line=sys.argv[1]; best=None
for r in json.load(sys.stdin)["releases"]:
    v=r["version"]
    if v.startswith(line+".") and r["moniker"] in ("longterm","stable"):
        best=(v,r.get("released",{}).get("isodate",""))
if not best: sys.exit(3)
print(best[0],best[1])' "$KERNEL_LINE") || { echo "kernel-track: kernel.org no longer lists line $KERNEL_LINE (EOL?): move KERNEL_LINE in $PIN" >&2; exit 3; }
nv=${new%% *}; nd=${new#* }; np=${nv##*.}
# LTS-line check. "Current" = the newest kernel.org LTS line whose patch set a recent OpenWrt RELEASE carries (kernel.pin).
# OWRT_TAGS (file, one tag per line) and OWRT_RAW (dir laid out <tag>/target/linux/generic/kernel-<line>) replace the network in tests.
owrt_tags() {
  if [ -n "${OWRT_TAGS:-}" ]; then cat "$OWRT_TAGS"
  else git ls-remote --tags --sort=-v:refname "$OWRT_GIT" 'v[0-9]*' | sed 's|.*refs/tags/||' | grep -v -e '\^{}' -e '-rc'; fi
}
owrt_has_line() {  # <tag> <line>
  if [ -n "${OWRT_RAW:-}" ]; then [ -e "$OWRT_RAW/$1/target/linux/generic/kernel-$2" ]
  else curl -fs -o /dev/null --max-time 60 "https://raw.githubusercontent.com/openwrt/openwrt/$1/target/linux/generic/kernel-$2"; fi
}
line_check() {
  nl=$(printf '%s' "$J" | python3 -c '
import sys,json
best=None
for r in json.load(sys.stdin)["releases"]:
    if r["moniker"]=="longterm":
        v=tuple(int(x) for x in r["version"].split(".")[:2])
        if best is None or v>best: best=v
print("%d.%d"%best if best else "")')
  [ -n "$nl" ] || { echo "kernel-track: kernel.org lists no longterm line" >&2; return 3; }
  newer=$(python3 -c 'import sys;a=[int(x) for x in sys.argv[1].split(".")];b=[int(x) for x in sys.argv[2].split(".")];print(1 if a>b else 0)' "$nl" "$KERNEL_LINE")
  [ "$newer" = 1 ] || { echo "kernel-track: line current ($KERNEL_LINE is the newest LTS line)"; return 0; }
  tags=$(owrt_tags | head -n 5)
  for t in $tags; do
    if owrt_has_line "$t" "$nl"; then
      echo "kernel-track: LINE-BEHIND newest LTS line $nl is carried by OpenWrt $t, the embedded tier is on $KERNEL_LINE (OWRT_TAG $OWRT_TAG): move OWRT_TAG and KERNEL_LINE in $PIN" >&2
      return 1
    fi
  done
  echo "kernel-track: LINE-GAP newest LTS line $nl is carried by no OpenWrt release yet (newest tag $(echo "$tags" | head -n 1)); the embedded tier stays on the newest patch of $KERNEL_LINE (kernel.pin: what current means)"
}
case $MODE in
  --print) echo "pinned $KERNEL_LINE.$KERNEL_PATCH newest $nv ($nd)";;
  --line) line_check; exit $?;;
  --check)
    rc=0; line_check || rc=1
    [ "$np" -le "$KERNEL_PATCH" ] && { echo "kernel-track: current ($KERNEL_LINE.$KERNEL_PATCH)"; exit $rc; }
    age=$(python3 -c 'import sys,datetime;d=datetime.date.fromisoformat(sys.argv[1][:10]);print((datetime.date.today()-d).days)' "$nd" 2>/dev/null || echo 999)
    if [ "$age" -gt "$MAX_LAG_DAYS" ]; then echo "kernel-track: LAG pinned $KERNEL_LINE.$KERNEL_PATCH, kernel.org has $nv since $nd ($age days > $MAX_LAG_DAYS)" >&2; exit 1; fi
    echo "kernel-track: $nv is only $age days old (limit $MAX_LAG_DAYS)"; exit $rc;;
  --bump)
    [ "$np" -le "$KERNEL_PATCH" ] && exit 0
    h=$(fetch "$SUMS" | awk -v f="linux-$nv.tar.xz" '$2==f{print $1}')
    [ ${#h} -eq 64 ] || { echo "kernel-track: no sha256 for linux-$nv.tar.xz in $SUMS" >&2; exit 4; }
    sed -i -e "s/^KERNEL_PATCH=.*/KERNEL_PATCH=$np/" -e "s/^KERNEL_SHA256=.*/KERNEL_SHA256=$h/" "$PIN"
    echo "bump $KERNEL_LINE.$KERNEL_PATCH $nv";;
  *) echo "usage: kernel-track.sh [--print|--check|--line|--bump]" >&2; exit 2;;
esac
