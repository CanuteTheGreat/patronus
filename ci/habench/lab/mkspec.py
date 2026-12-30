#!/usr/bin/env python3
"""mkspec.py spec|sql a|b   -> stdout.  The member configuration of the lab for HA v2, from lab.env (read as KEY=VALUE by labctl.sh, passed in the environment).

spec = the JSON for `patronus ha-sync configure --spec` (interfaces, virtual IPs, router advertisements, HA settings: typed store functions, no web login);
sql  = the `ha.v2` / `ha.gate*` / `ha.advert_ms` settings, which have no CLI or API yet (docs/HA-GATE.md: "off unless ha.v2"): rows of lan_settings.
Nothing here is a house value: the lab LAN prefix LANP and the addresses of lab.env only.
"""
import json
import os
import sys

kind, m = sys.argv[1], sys.argv[2]
V1 = os.environ.get("HA_MODE") == "v1"     # the OLD failover (ha.v2 off): controls only
E = os.environ
lanp = E["LANP"]
lan, wan, syn = E["LAN_DEV"], E["WAN_DEV"], E["SYNC_DEV"]
own = {"a": E["ALPHA_LAN_IP"], "b": E["BRAVO_LAN_IP"]}
sync_ip = {"a": E["SYNC_ALPHA"], "b": E["SYNC_BRAVO"]}
other = "b" if m == "a" else "a"
p6 = E["GW_VIP6"].rsplit("::", 1)[0]
own6 = {"a": p6 + "::8", "b": p6 + "::9"}
if kind == "spec":
    spec = {
        "interfaces": [
            {"name": lan, "ipv4_mode": "static", "ipv6_mode": "static", "ipv4": [own[m] + "/24"], "ipv6": [own6[m] + "/64"]},
            {"name": syn, "enabled": True, "ipv4_mode": "static", "ipv4": [sync_ip[m] + "/30"], "description": "HA sync link"},
            {"name": wan, "role": "wan", "enabled": True, "ipv4_mode": "dhcp", "ipv6_mode": "dhcp6", "pd_downstream": [lan],
             "dhcp6_duid": E["WAN_DUID"], "dhcp6_iaid": int(E["WAN_IAID"]), "metric": 10},
        ],
        # v2: the members keep their own NIC MACs; the product puts the provider-bound shared MAC (ha.gate.shared_mac) on the owner's port (s11)
        "vips": [
            {"name": "gateway4", "interface": "@lan", "address": E["GW_VIP4"] + "/24", "vrid": 51, "mode": "carp", "enabled": True},
            {"name": "gateway6", "interface": "@lan", "address": E["GW_VIP6"] + "/64", "vrid": 52 if V1 else 51, "mode": "carp", "enabled": True},
        ],
        "system_config": {"ssh.listen": own[m] + "," + own6[m]},
        "sysctls": {"net.ipv4.ip_forward": "1", "net.ipv6.conf.all.forwarding": "1"},
        "ra": [{"interface": "@lan", "enabled": True, "mode": "assisted", "dns_servers": E["GW_VIP6"], "min_interval": 200, "max_interval": 600,
                "description": "HA member"}],
        "ha": {"enabled": True, "priority": 150 if m == "a" else 100, "preempt": False, "peer": own[other], "sync": True,
               "sync_interface": syn, "sync_peer": sync_ip[other].split("/")[0]},
    }
    if E.get("HA_SETTINGS") == "1":
        # the settings-page lab: member a is a lone owner of the shared identity (HA v2, no peer yet); member b is a plain router
        # that the pairing on the settings page turns into the standby (it gets the shared addresses and the HA settings from the pairing)
        if m == "a":
            spec["ha"] = {"enabled": True, "priority": 150, "preempt": False, "sync": False}
        else:
            spec.pop("ha"); spec.pop("vips")
    if V1:
        spec["interfaces"][2]["mac"] = E["SHARED_WAN_MAC"]   # the old failover clones it by hook; v2 (>= s11) puts it on the owner's port itself
        spec["ha"]["standby"] = "vrrp"
    print(json.dumps(spec))
elif kind == "v1site":      # /etc/patronus/ha-fence.site of the old controller (service hooks, MACs, quiet probe)
    ll = [int(x, 16) for x in E["SHARED_WAN_MAC"].split(":")]
    ll[0] ^= 2
    ll6 = "fe80::%x:%x:%x:%x" % (ll[0] << 8 | ll[1], ll[2] << 8 | 0xFF, 0xFE00 | ll[3], ll[4] << 8 | ll[5])
    lanmac = E["ALPHA_LAN_MAC"] if m == "a" else E["BRAVO_LAN_MAC"]
    pd = "/var/lib/patronus/net/dhcp/pd-%s.state" % wan
    print("\n".join(["node=" + E["MEMBER_NAME_" + m.upper()], "wan_dev=" + wan, "lan_dev=" + lan, "wan_mac=" + E["SHARED_WAN_MAC"], "v6_ll=" + ll6,
                     "lan_mac=" + lanmac, "secret=" + E["PAIR_SECRET"], "pd_wanted=1", "ready_pd=test -s " + pd,
                     "quiet_probe=patronus ha-fence wan-quiet --dev %s --mac %s --window-ms 5000" % (wan, E["SHARED_WAN_MAC"]),
                     "wan_up_cmd=sh /etc/patronus/ha-wan-up.sh", "wan_down_cmd=sh /etc/patronus/ha-wan-down.sh",
                     "services_up=sh -c 'setsid nohup timeout 180 patronus apply >/var/log/patronus/ha-apply.log 2>&1 </dev/null &'",
                     "services_down=sh -c 'setsid nohup timeout 180 patronus apply >/var/log/patronus/ha-apply.log 2>&1 </dev/null &'"]))
elif kind in ("v1wanup", "v1wandown"):
    ll = [int(x, 16) for x in E["SHARED_WAN_MAC"].split(":")]
    ll[0] ^= 2
    ll6 = "fe80::%x:%x:%x:%x" % (ll[0] << 8 | ll[1], ll[2] << 8 | 0xFF, 0xFE00 | ll[3], ll[4] << 8 | ll[5])
    pd = "/var/lib/patronus/net/dhcp/pd-%s.state" % wan
    if kind == "v1wanup":
        print(f"""#!/bin/sh
# run by the fence controller when this member takes the WAN: clone the shared MAC, give the WAN the shared link-local address, start the DHCP client
ip link set dev {wan} address {E["SHARED_WAN_MAC"]} 2>/dev/null || {{ ip link set dev {wan} down; ip link set dev {wan} address {E["SHARED_WAN_MAC"]}; ip link set dev {wan} up; }}
ip -6 addr replace {ll6}/64 dev {wan} nodad
for a in $(ip -6 -o addr show dev {wan} scope link | awk '{{print $4}}' | cut -d/ -f1); do [ "$a" = "{ll6}" ] || ip -6 addr del "$a/64" dev {wan}; done
resolvconf -d ha-fallback >/dev/null 2>&1; rm -f /run/ha-fallback.resolv
setsid nohup timeout 120 patronus apply --phase interfaces >/var/log/patronus/ha-wan-up.log 2>&1 </dev/null &""")
    else:
        print(f"""#!/bin/sh
# run by the fence controller when this member gives the WAN up: stop the DHCP client, forget the PD state, keep a resolver
rc-service patronus-dhcpc.{wan} stop; rm -f {pd}
sleep 2
if ! grep -q '^nameserver' /etc/resolv.conf 2>/dev/null; then
  for n in {E["GW_VIP4"]} 1.1.1.1; do printf 'nameserver %s\\n' "$n"; done >/run/ha-fallback.resolv
  resolvconf -a ha-fallback </run/ha-fallback.resolv 2>/dev/null || cat /run/ha-fallback.resolv >/etc/resolv.conf
fi
true""")
else:
    if E.get("HA_SETTINGS") == "1":
        kv = {"ha.v2": "true"} if m == "a" else {}
        for k, v in kv.items():
            print("INSERT OR REPLACE INTO lan_settings (key, value, updated_at) VALUES ('%s', '%s', strftime('%%s','now'));" % (k, v))
        lp = E["GW_VIP4"].rsplit(".", 1)[0]
        if m == "a":
            print("INSERT OR REPLACE INTO dhcp_pools (interface, enabled, range_start, range_end, lease_time, gateway, dns_servers, description, updated_at) "
                  "VALUES ('%s', 1, '%s.120', '%s.199', 3600, '%s', '%s', 'habench lab', strftime('%%s','now'));" % (E["LAN_DEV"], lp, lp, E["GW_VIP4"], E["GW_VIP4"]))
        # lab only: no 30 minute soak of the updated standby before the hand-off (the unit tests and the product default keep 30)
        for k, v in (("update.ha_soak_min", "0"), ("update.track", "daily")):   # the lab mirrors offer _p builds (daily track); the owner's page never changes the track
            print("INSERT OR REPLACE INTO system_config (key, value, updated_at) VALUES ('%s', '%s', strftime('%%s','now'));" % (k, v))
        sys.exit(0)
    kv = {"ha.v2": "true", "ha.gate": "true", "ha.gate.shared_mac": E["SHARED_WAN_MAC"], "ha.gate.peer_node": E["MEMBER_NAME_" + other.upper()],
          "ha.gate.secret": E["PAIR_SECRET"], "ha.gate.sync_local": sync_ip[m].split("/")[0] + ":7001", "ha.gate.sync_peer": sync_ip[other].split("/")[0] + ":7001"}   # ip:port: the gate binds the value as a socket address
    if E.get("ADVERT_MS"):
        kv["ha.advert_ms"] = E["ADVERT_MS"]
    for k, v in kv.items():
        print("INSERT OR REPLACE INTO lan_settings (key, value, updated_at) VALUES ('%s', '%s', strftime('%%s','now'));" % (k, v.replace("'", "''")))
    # DHCPv4 for the clients that ask for it (cl_nd, cl_nm): a pool on the LAN, router and DNS = the shared virtual address (no CLI/API field for a member spec)
    lp = E["GW_VIP4"].rsplit(".", 1)[0]
    print("INSERT OR REPLACE INTO dhcp_pools (interface, enabled, range_start, range_end, lease_time, gateway, dns_servers, description, updated_at) "
          "VALUES ('%s', 1, '%s.120', '%s.199', 3600, '%s', '%s', 'habench lab', strftime('%%s','now'));" % (E["LAN_DEV"], lp, lp, E["GW_VIP4"], E["GW_VIP4"]))
