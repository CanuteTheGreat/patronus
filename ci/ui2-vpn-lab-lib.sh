# Shared by ui2-vpn-netlab-inner.sh and ui2-vpn-e2e.sh: a router (this network namespace) with a WAN and a LAN port,
# an "isp" namespace that holds an internet host (198.51.100.7), a "phone" namespace behind it and a "home" device.
vpn_topology() {
  local n
  for n in isp phone home site; do ip netns del $n 2>/dev/null || true; ip netns add $n; done
  ip link del wan0 2>/dev/null || true; ip link del lan0 2>/dev/null || true
  ip link add wan0 type veth peer name iw0 netns isp
  ip link add lan0 type veth peer name h0 netns home
  ip netns exec isp ip link add p1 type veth peer name p0 netns phone
  ip link set wan0 up; ip link set lan0 up
  ip addr add 192.0.2.1/24 dev wan0; ip addr add 192.168.50.1/24 dev lan0; ip route replace default via 192.0.2.2
  ip netns exec isp sh -c 'ip link set lo up; ip link set iw0 up; ip link set p1 up; ip addr add 192.0.2.2/24 dev iw0; ip addr add 203.0.113.1/24 dev p1; ip addr add 198.51.100.7/32 dev lo; sysctl -qw net.ipv4.ip_forward=1'
  ip netns exec isp ip link add p2 type veth peer name p3 netns site
  ip netns exec isp sh -c 'ip link set p2 up; ip addr add 203.0.114.1/24 dev p2'
  ip netns exec site sh -c 'ip link set lo up; ip link set p3 up; ip addr add 203.0.114.2/24 dev p3; ip route add default via 203.0.114.1'
  ip netns exec phone sh -c 'ip link set lo up; ip link set p0 up; ip addr add 203.0.113.2/24 dev p0; ip route add default via 203.0.113.1'
  ip netns exec home sh -c 'ip link set lo up; ip link set h0 up; ip addr add 192.168.50.10/24 dev h0; ip route add default via 192.168.50.1'
  sysctl -qw net.ipv4.ip_forward=1 || true
}
# vpn_phone_up CONF : a real WireGuard client in the phone namespace, configured only from the text of the QR code
vpn_phone_up() {
  local conf=$1 addr
  vpn_phone_down
  addr=$(sed -n 's/^Address = //p' "$conf" | head -1)
  ip netns exec phone ip link add wgc type wireguard
  wg-quick strip "$conf" > "$conf.setconf" 2>/dev/null || sed -e '/^Address/d;/^DNS/d' "$conf" > "$conf.setconf"
  ip netns exec phone wg setconf wgc "$conf.setconf"
  ip netns exec phone ip addr add "$addr" dev wgc; ip netns exec phone ip link set wgc up
  ip netns exec phone ip route add 10.99.0.0/24 dev wgc
  ip netns exec phone ip route add 192.168.50.0/24 dev wgc
  ip netns exec phone ip route add 198.51.100.0/24 dev wgc
}
vpn_phone_down() { ip netns exec phone ip link del wgc 2>/dev/null || true; }
# vpn_site_up PRIVATE_KEY_FILE OUR_PUBLIC_KEY : the other router of a site-to-site tunnel (network 192.168.7.0/24, host 192.168.7.1)
vpn_site_up() {
  ip netns exec site ip link del wgs 2>/dev/null || true
  ip netns exec site ip link add wgs type wireguard
  ip netns exec site wg set wgs private-key "$1" peer "$2" endpoint 192.0.2.1:51820 allowed-ips 192.168.50.0/24,10.99.0.1/32 persistent-keepalive 3
  ip netns exec site ip addr add 192.168.7.1/32 dev wgs; ip netns exec site ip link set wgs up
  ip netns exec site ip route add 192.168.50.0/24 dev wgs; ip netns exec site ip route add 10.99.0.1/32 dev wgs
}
vpn_site_down() { ip netns exec site ip link del wgs 2>/dev/null || true; }
