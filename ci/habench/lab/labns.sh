#!/bin/bash
# Root process of the habench lab network namespace.  usage (root): unshare --net --mount labns.sh W   (started by labctl.sh up)
set -euo pipefail
W=$1; L=$W/lab; cd "$L"; . ./lab.env
mount -t tmpfs tmpfs /run; mkdir -p /run/netns; mount -t sysfs sysfs /sys
echo $$ >ns.pid
for br in $BR_LAN $BR_WAN $BR_SYNC; do ip link add "$br" type bridge stp_state 0 mcast_snooping 0 ageing_time 30000; ip link set "$br" up; done
ip link set $BR_LAN type bridge group_fwd_mask 0x0   # keep the default (LLDP/STP frames are not forwarded)
for m in a b; do for l in lan wan sync; do t=TAP_${m}_$l; ip tuntap add dev ${!t} mode tap; ip link set ${!t} master $(eval echo \$BR_${l^^}) up; done; done
ip addr add $WS_IP/24 dev $BR_LAN; ip addr add $FIRST_CONTACT_WS/24 dev $BR_LAN; ip -6 addr add fda7:54c1:2161::254/64 dev $BR_LAN nodad
ip link add $MODEM_DEV type veth peer name ${MODEM_DEV}b
ip link set $MODEM_DEV address $MODEM_MAC; ip link set ${MODEM_DEV}b master $BR_WAN up; ip link set $MODEM_DEV up
ip addr add $MODEM_V4/24 dev $MODEM_DEV; ip -6 addr add $MODEM_V6/64 dev $MODEM_DEV nodad
ip link set lo up
for a in $FAR4; do ip addr add $a/32 dev lo; done
for a in $FAR6 $FAR6_EXTRA; do ip -6 addr add $a/128 dev lo nodad; done
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0
# the workstation stand-in must not learn routers (it is the lab host, not a client); bridges carry no RA handling
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
# kernel RA client namespace (legacy kit name `client`, $LANP.100)
ip netns add client
ip link add cl0 type veth peer name cl1; ip link set cl1 master $BR_LAN up; ip link set cl0 netns client
LANP=$LANP ip netns exec client sh -c 'ip link set lo up; ip link set cl0 up; ip addr add $LANP.100/24 dev cl0; sysctl -qw net.ipv6.conf.cl0.accept_ra=1 net.ipv6.conf.all.accept_ra=1 net.ipv6.conf.cl0.use_tempaddr=2'
exec sleep infinity
