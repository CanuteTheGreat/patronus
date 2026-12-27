#!/bin/bash
# Runs INSIDE the pvr-lab container on rw-man-02 (ubuntu:24.04 + qemu, /dev/kvm, /dev/net/tun, own netns; /w = the agent-workdir lease).
# usage: lab.sh provision | up | down
#   provision: boot the published Debian 12 cloud image once with cloud-init, install keepalived/nftables/tcpdump, power off -> golden.qcow2
#   up:        two copy-on-write overlays of golden (a, b), taps + bridge + client netns c + far netns f, qemu a and b, ssh ready
#   down:      stop qemu, remove taps/bridges/netns (only the ones this script created)
set -euo pipefail
W=${W:-/w}; R=$W/run; mkdir -p $R
DIST=${DIST:-debian}   # debian | ubuntu
if [[ $DIST == ubuntu ]]; then BASE=$W/ubuntu-26.04-server-cloudimg-amd64.img; else BASE=$W/debian-12-genericcloud-amd64.qcow2; fi
GOLD=$W/golden-$DIST.qcow2
KEY=$R/key
SSHO="-i $KEY -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o BatchMode=yes"
MGMT_MAC=52:54:00:aa:00:01
port() { case $1 in a) echo 2201;; b) echo 2202;; g) echo 2209;; esac; }
vmssh() { local v=$1; shift; ssh $SSHO -p "$(port $v)" root@127.0.0.1 "$@"; }
seed() {
    [[ -s $KEY ]] || ssh-keygen -q -t ed25519 -N '' -f $KEY
    mkdir -p $R/seed
    cat >$R/seed/user-data <<UD
#cloud-config
disable_root: false
ssh_pwauth: false
ssh_authorized_keys:
  - $(cat $KEY.pub)
package_update: true
packages: [keepalived, nftables, tcpdump, iputils-ping, iproute2, procps]
UD
    printf 'instance-id: pvr-1\nlocal-hostname: golden\n' >$R/seed/meta-data
    cat >$R/seed/network-config <<NC
version: 2
ethernets:
  mgmt:
    match: {macaddress: "$MGMT_MAC"}
    dhcp4: true
NC
    xorriso -as mkisofs -quiet -V cidata -J -r -o $R/seed.iso $R/seed/user-data $R/seed/meta-data $R/seed/network-config
}
qemu_vm() { # NAME DISK HOSTFWDPORT [extra -netdev/-device args...]
    local n=$1 d=$2 p=$3; shift 3
    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1024 -display none -daemonize -pidfile $R/$n.pid \
        -serial file:$R/$n.console -drive file=$d,if=virtio,format=qcow2 -drive file=$R/seed.iso,if=virtio,format=raw,readonly=on \
        -netdev user,id=m,hostfwd=tcp:127.0.0.1:$p-:22 -device virtio-net-pci,netdev=m,mac=$MGMT_MAC "$@"
}
waitssh() { local i; for ((i = 0; i < 120; i++)); do vmssh "$1" true 2>/dev/null && return 0; sleep 2; done; echo "no ssh to $1"; return 1; }
case ${1:-} in
provision)
    seed
    qemu-img create -q -f qcow2 -b $BASE -F qcow2 $GOLD 8G
    qemu_vm g $GOLD 2209
    waitssh g
    vmssh g 'cloud-init status --wait; dpkg -l keepalived nftables tcpdump | grep ^ii; systemctl cat keepalived | grep -E "ExecStart|PIDFile|Type|Restart|KillMode"; keepalived --version 2>&1 | head -1; uname -r; cat /etc/os-release | head -2'
    vmssh g 'systemctl disable keepalived >/dev/null 2>&1; cloud-init clean -l; poweroff' || true
    for i in $(seq 30); do [[ -e /proc/$(cat $R/g.pid 2>/dev/null || echo 0) ]] || break; sleep 1; done
    ls -l $GOLD
    ;;
up)
    seed
    for v in a b; do qemu-img create -q -f qcow2 -b $GOLD -F qcow2 $R/$v.qcow2; done
    ip link add lanbr type bridge; ip link set lanbr up
    ip link add farbr type bridge; ip link set farbr up
    ip tuntap add dev ta_lan mode tap; ip tuntap add dev tb_lan mode tap; ip tuntap add dev tb_far mode tap
    for t in ta_lan tb_lan; do ip link set $t master lanbr up; done
    ip link set tb_far master farbr up
    ip netns add c; ip netns add f
    ip link add vcx type veth peer name lan0 netns c; ip link set vcx master lanbr up
    ip link add vfx type veth peer name f0 netns f; ip link set vfx master farbr up
    ip -n c link set lo up; ip -n f link set lo up; ip -n c link set lan0 up; ip -n f link set f0 up
    ip -n c addr add 10.77.0.50/24 dev lan0
    ip -n f addr add 10.99.0.9/24 dev f0; ip -n f route add 10.77.0.0/24 via 10.99.0.1
    qemu_vm a $R/a.qcow2 2201 -netdev tap,id=l,ifname=ta_lan,script=no,downscript=no -device virtio-net-pci,netdev=l,mac=52:54:00:aa:0a:02
    qemu_vm b $R/b.qcow2 2202 -netdev tap,id=l,ifname=tb_lan,script=no,downscript=no -device virtio-net-pci,netdev=l,mac=52:54:00:aa:0b:02 \
        -netdev tap,id=f,ifname=tb_far,script=no,downscript=no -device virtio-net-pci,netdev=f,mac=52:54:00:aa:0b:03
    waitssh a; waitssh b
    vmssh a 'hostnamectl set-hostname pvr-a'; vmssh b 'hostnamectl set-hostname pvr-b'
    # name the lab NICs by MAC (no udev/ifupdown involvement: these NICs are ours)
    for v in a b; do
        vmssh $v 'for d in /sys/class/net/*; do n=$(basename $d); m=$(cat $d/address); case $m in 52:54:00:aa:0?:02) ip link set $n down; ip link set $n name lan0;; 52:54:00:aa:0b:03) ip link set $n down; ip link set $n name far0;; esac; done; ip -br link'
    done
    ;;
down)
    for v in a b g; do if [[ -s $R/$v.pid ]]; then kill "$(cat $R/$v.pid)" 2>/dev/null || true; fi; done
    sleep 2
    for t in ta_lan tb_lan tb_far; do ip link del $t 2>/dev/null || true; done
    ip link del vcx 2>/dev/null || true; ip link del vfx 2>/dev/null || true
    ip netns del c 2>/dev/null || true; ip netns del f 2>/dev/null || true
    ip link del lanbr 2>/dev/null || true; ip link del farbr 2>/dev/null || true
    rm -f $R/a.qcow2 $R/b.qcow2
    ;;
*) echo "usage: $0 provision|up|down"; exit 2;;
esac
