#!/bin/bash
# Opt-in x86 KVM negative control. A stale frame fails the lease hypothesis.
set -euo pipefail
if [[ ${1:-} != --isolated ]]; then
    export ORIGINAL_NETNS
    ORIGINAL_NETNS=$(readlink /proc/self/ns/net)
    exec unshare --mount --net --pid --fork --kill-child --mount-proc bash "$0" --isolated "$@"
fi
shift
[[ $$ == 1 && -n ${ORIGINAL_NETNS:-} && $ORIGINAL_NETNS != "$(readlink /proc/self/ns/net)" ]] || exit 2
[[ $# == 3 && ($1 == signal || $1 == monitor) &&
   ($2 == kvm-clock || $2 == tsc) && ($3 == plain || $3 == queued) ]] || exit 2
mount -t sysfs sys /sys
mount -t tmpfs tmpfs /run
case ${GUARDED:-0} in
    0) init=init ;;
    1) init=guard-init ;;
    *) exit 2 ;;
esac
cp "$(dirname "$0")/$init" /run/init
cp "$(dirname "$0")/measure.py" /run/measure.py
cd /run
mkdir -p fs/{bin,lib,lib64,proc,sys,dev,tmp,run,etc}
install -m755 init fs/init
cp -L "$(command -v busybox)" fs/bin/busybox
cp -L "$(command -v nft)" fs/bin/nft
cp -L "$(command -v tc)" fs/bin/tc.real
ldd fs/bin/nft fs/bin/tc.real | awk '/=> \//{print $3}' | sort -u | xargs cp -L -t fs/lib
cp -L /lib64/ld-linux-x86-64.so.2 fs/lib64/
for m in nfnetlink nf_tables sch_netem; do
    zstd -dc "$(modinfo -n "$m")" >"fs/$m.ko"
done
(cd fs && find . | cpio -o -H newc) >ram
ip tuntap add wa mode tap
ip addr add 198.51.100.1/24 dev wa
ip link set wa up
tcpdump -tt -l -nn -Q in -i wa >frames 2>stats &
cap=$!
qemu-system-x86_64 -accel kvm -cpu host -nodefaults -no-reboot -display none \
    -qmp unix:/run/qmp,server=on,wait=off -serial file:guest -m 512 \
    -kernel "/boot/vmlinuz-$(uname -r)" -initrd ram \
    -append "console=ttyS0 quiet panic=1 clocksource=$2 $3" \
    -nic tap,ifname=wa,script=no,downscript=no,model=virtio-net-pci,mac=02:00:00:00:00:55 &
pid=$!
monitor() {
    python3 - "$1" <<'PY'
import json, socket, sys
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(3)
    sock.connect('/run/qmp')
    stream = sock.makefile('rb')
    assert 'QMP' in json.loads(stream.readline())
    for cmd in ('qmp_capabilities', sys.argv[1]):
        sock.sendall(json.dumps({'execute': cmd}).encode() + b'\n')
        while True:
            reply = json.loads(stream.readline())
            if 'error' in reply:
                raise RuntimeError(reply)
            if 'return' in reply:
                break
PY
}
sleep 3
grep -q clock= guest && grep -q 'echo request' frames || { head guest; exit 2; }
if [[ $1 == monitor ]]; then monitor stop; else kill -STOP "$pid"; fi
sleep 8
resume=$(date +%s.%N)
if [[ $1 == monitor ]]; then monitor cont; else kill -CONT "$pid"; fi
if [[ $init == guard-init ]]; then
    for i in {1..150}; do
        grep -q WAN_DOWN guest && break
        sleep .01
    done
    down=$(date +%s.%N)
fi
sleep 6
kill -INT "$cap"
wait "$cap"
cat stats guest
grep -q '^0 packets dropped' stats
tr -d '\r' <guest | grep -Fx "$2"
if [[ $init == guard-init ]]; then
    grep -q WAN_DOWN guest
    python3 measure.py "$resume" "$down" frames
    exit 0
fi
grep -Eq 'counter packets [1-9][0-9]* bytes [0-9]+ drop' guest
echo "resume=$resume"
awk -v t="$resume" '$1 >= t {print; stale++}
    END {print "post-resume frames", stale+0; exit (stale ? 1 : 0)}' frames
