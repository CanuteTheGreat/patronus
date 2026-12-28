#!/bin/bash
# sync.sh [W]   (run on the machine that holds the repo checkout: pushes the lab files to the KVM host work dir)
# usage: sync.sh [W]   W default: the path in the host file ~/.habench.path
# The base image and the lab key are NOT part of it: mkbase.sh makes them on the host from the published image (no hand-made image, no house kit).
set -e
HERE=$(cd "$(dirname "$0")" && pwd); HOST=${LAB_HOST:-rw-man-06}
W=${1:-$(ssh $HOST 'cat ~/.habench.path')}
rsync -rlpz --no-g --no-o --exclude evidence --exclude run --exclude 'bin' --exclude '*.pid' --exclude ns.pid --exclude 'far' --exclude 'wg/peers' --exclude 'modem.log' --exclude 'labkey*' "$HERE/" $HOST:$W/lab/
ssh $HOST "chmod +x $W/lab/*.sh $W/lab/*.py"
echo "synced to $HOST:$W"
