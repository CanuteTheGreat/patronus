#!/bin/bash
# inside pvr-lab: series.sh DIST  -> boots the pair of that image, installs the update, runs R8 x8, R7 x8, R7 cgroup-kill x8, link-local x4
set -u
export DIST=$1
L=/w/run/series-$DIST.log
{
/w/lab/lab.sh down >/dev/null 2>&1; /w/lab/lab.sh up || exit 1
/w/lab/r7r8.sh install
/w/lab/r7r8.sh r8 8
/w/lab/r7r8.sh r7 8
/w/lab/r7r8.sh r7cg 8
/w/lab/r7r8.sh ll 4
echo SERIES-DONE
} > $L 2>&1
