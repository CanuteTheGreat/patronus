#!/bin/bash
# Run from the repository root. All devices and nftables live in disposable namespaces.
set -euo pipefail
if [[ ${1:-} != inside ]]; then
    export ORIGINAL_NETNS
    ORIGINAL_NETNS=$(readlink /proc/self/ns/net)
    exec unshare --mount --net --pid --fork --mount-proc bash "$0" inside
fi
[[ -n ${ORIGINAL_NETNS:-} && $ORIGINAL_NETNS != "$(readlink /proc/self/ns/net)" ]] || exit 2
mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run
mkdir -p /run/netns
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fence() { gentoo/net-firewall/patronus-wan-fence/files/patronus-wan-fence tap-a tap-b "$1"; }
fence none
ip link add modem type bridge
ip addr add 192.0.2.1/24 dev modem
ip link set modem up
for member in a b; do
    ip netns add "$member"
    ip link add "tap-$member" type veth peer name wan netns "$member"
    ip link set "tap-$member" master modem up
    ip -n "$member" link set wan address 02:00:00:00:00:42 up
    ip -n "$member" addr add 192.0.2.42/24 dev wan
done
probe() { ip netns exec "$1" ping -nqc1 -W1 192.0.2.1 >/dev/null; }
blocked() { if probe "$1"; then echo "leak on $1"; exit 1; fi; }
blocked a
blocked b
dnsmasq --conf-file=/dev/null --port=0 --interface=modem --bind-interfaces \
    --dhcp-range=192.0.2.40,192.0.2.50,1h --dhcp-host=02:00:00:00:00:42,192.0.2.42 \
    --dhcp-leasefile="$work/leases" --pid-file="$work/pid" --user=root --group=root
cat >"$work/lease" <<'SCRIPT'
#!/bin/sh
case "$reason" in BOUND|REBOOT|RENEW) echo "$new_ip_address" > "$result";; esac
SCRIPT
chmod +x "$work/lease"
ip link add lan type bridge
ip link set lan up
start_peer() {
    ip netns exec "$1" keepalived -n -l -P -f "$work/$1.conf" -p "$work/$1.pid" -r "$work/$1.vrrp" -b "$work/$1.bfd" -c "$work/$1.checkers" >"$work/$1.log" 2>&1 &
}
for member in a b; do
    if [[ $member == a ]]; then id=8 priority=200 peer=9; else id=9 priority=100 peer=8; fi
    ip link add port-$member type veth peer name lan-$member netns "$member"
    ip link set port-$member master lan up
    ip -n "$member" addr add 198.51.100.$id/24 dev lan-$member
    ip -n "$member" link set lan-$member up
    cat >"$work/$member.conf" <<CONF
vrrp_instance ROUTER {
    state BACKUP
    interface lan-$member
    virtual_router_id 69
    priority $priority
    advert_int 1
    unicast_src_ip 198.51.100.$id
    unicast_peer {
        198.51.100.$peer
    }
    virtual_ipaddress {
        198.51.100.1/24 dev lan-$member
    }
}
CONF
    start_peer "$member"
done
cat >"$work/observe" <<'SCRIPT'
#!/bin/sh
set -e
for m in a b; do
    addr=$(ip -n "$m" -4 addr show dev lan-$m) || exit 1
    case "$addr" in *"inet 198.51.100.1/24"*) echo "$m";; esac
done
SCRIPT
chmod +x "$work/observe"
gentoo/net-firewall/patronus-wan-fence/files/patronus-wan-arbiter tap-a tap-b "$work/observe" &
arbiter=$!
round=0
for pair in 'a b' 'b a' 'a b'; do
    read -r owner other <<<"$pair"
    ((++round))
    SECONDS=0
    if ((round == 2)); then
        ip -n a link set lan-a down
    elif ((round == 3)); then
        ip -n a link set lan-a up
    fi
    until [[ $("$work/observe") == "$owner" ]] && probe "$owner"; do
        if ((SECONDS > 10)); then cat "$work/"[ab].log; exit 1; fi
        sleep .1
    done
    echo "VIP and WAN owner=$owner after ~${SECONDS}s"
    if fence invalid; then exit 1; fi
    blocked "$other"
    probe "$owner"
    rm -f "$work/address"
    # A host AppArmor profile for /sbin/dhclient (Ubuntu's usr.sbin.dhclient, present on the HOGSMEADE guest) confines the exec by PATH even inside a
    # container (apparmor=unconfined only sets the initial profile): "can't create /tmp/.../a.leases: Permission denied", "execve (.../lease): Permission
    # denied" (runs 67884, 67907). Run a copy at a path no profile names, so the result does not depend on the host's profile.
    [[ -x /usr/local/sbin/nl-dhclient ]] || cp -p "$(command -v dhclient)" /usr/local/sbin/nl-dhclient
    ip netns exec "$owner" timeout 18 /usr/local/sbin/nl-dhclient -4 -1 -d -sf "$work/lease" \
        -e "result=$work/address" -pf "$work/client.pid" -lf "$work/$owner.leases" wan >"$work/client.log" 2>&1 &
    client=$!
    for ((i=0;i<160;i++)); do [[ -s $work/address ]] && break; sleep .1; done
    [[ $(cat "$work/address") == 192.0.2.42 ]] || { cat "$work/client.log"; exit 1; }
    kill "$client" || true
    wait "$client" || true
    echo "PASS owner=$owner DHCPv4=192.0.2.42 blocked=$other"
done
echo "Stopping arbiter"
touch /run/patronus-wan-arbiter.stop
wait "$arbiter"
echo "Arbiter stopped"
blocked a
blocked b
echo "PASS both modem ports closed"
