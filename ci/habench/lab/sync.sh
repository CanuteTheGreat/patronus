#!/bin/bash
# sync.sh   (run on the machine that holds the repo checkout: pushes the lab files to the KVM host work dir; the r16 kit is pushed from HB_KIT_SRC)
# usage: sync.sh [W]   W default: the path in the host file ~/.habench.path
set -e
HERE=$(cd "$(dirname "$0")" && pwd); HOST=${LAB_HOST:-rw-man-06}
W=${1:-$(ssh $HOST 'cat ~/.habench.path')}
KIT=${HB_KIT_SRC:-$HOME/.ctg/cache/scratch/agent-runs/kingscross-ha-r16-20261224/kit}
rsync -rlpz --no-g --no-o --exclude evidence --exclude run --exclude 'bin' --exclude '*.pid' --exclude ns.pid --exclude 'far' --exclude 'wg/peers' --exclude 'modem.log' --exclude 'labkey*' "$HERE/" $HOST:$W/lab/
ssh $HOST "mkdir -p $W/kit"
rsync -rlpz --no-g --no-o --exclude 'house-portage-old' "$KIT/" $HOST:$W/kit/
ssh $HOST "chmod +x $W/lab/*.sh $W/lab/*.py $W/kit/*.sh"
echo "synced to $HOST:$W"
