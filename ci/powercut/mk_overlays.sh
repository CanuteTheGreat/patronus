#!/bin/bash
# mk_overlays.sh: one small overlay (git, served by the box's git daemon) per bad-version scenario: version X (installed) and the one bad version Z.
#   needs /w/ovl-src (the overlay tree with the X and Y ebuilds)
set -euo pipefail
declare -A Z=([never-boots]=0.2.0_p202612270301 [no-network]=0.2.0_p202612270302 [selftest-fails]=0.2.0_p202612270303)
for sc in "${!Z[@]}"; do
  d=/w/ovl-$sc; rm -rf "$d" /w/overlay-$sc.git; cp -a /w/ovl-src "$d"
  e=$d/net-firewall/patronus
  cp "$e/patronus-0.2.0_p202612270200.ebuild" "$e/patronus-${Z[$sc]}.ebuild"
  rm -f "$e/patronus-0.2.0_p202612270200.ebuild"
  (cd "$d" && rm -rf .git && git init -q -b main && git add -A && git -c user.email=t@t -c user.name=t commit -qm "overlay for $sc" && git clone -q --bare . /w/overlay-$sc.git)
  echo "$sc ${Z[$sc]}"
done
