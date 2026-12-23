# Reply routing ("reply-to") for the second internet line

pfSense and OPNsense call it *reply-to*. A connection that **comes in** on an uplink (a port
forward, or a service on the router itself such as the web UI, SSH or a VPN) must be answered out
of the same uplink. Without it the reply follows the default route: with WAN1 as the default, a
client that reached WAN2 gets its answer from WAN1's address, or from nowhere (the upstream router
of WAN1 drops a source it did not give out), and the connection never completes.

## How it works

| Piece | Where | What |
|---|---|---|
| Uplink list | `patronus_config::policy::reply_wans` | every enabled interface whose `interfaces.reply_to` is not 0, whose role is not `lan`/`mgmt`, and that is the WAN role, carries a gateway (`gateway4`/`gateway6`, a Routing-page gateway row) or runs a DHCP client |
| Mark | same | uplink number = the interface's row id (1..255), mark `n << 24`, **mask `0xff000000`** |
| Firewall | `patronus-firewall` `nftables::reply_routing_script` | chain `reply_in` (prerouting, priority -151): first packet of a connection arriving on the uplink does `ct mark set ct mark & 0x00ffffff \| mark`; replies (`ct direction reply`) get it back as packet mark. Chain `reply_out` (type route, hook output, priority -150) does the same for the router's own replies and re-routes them |
| Routes | `patronus-network` `routes::reply_routes` | one table per uplink, numbered like its mark, holding `default via <gateway> dev <uplink>` in IPv4 and IPv6, reached through `ip rule fwmark 0xNN000000/0xff000000 lookup <table>` (pref 31500 + the uplink number, inside the 31000-31999 range Patronus owns, so adding a policy gateway never renumbers them) |

It is rendered only while **two or more** uplinks qualify: with one uplink every reply already leaves
by it, and a single-WAN box keeps exactly the rules it had.

### Gateways that change

A static gateway comes from the interface row. A DHCP, PPPoE or router-advertisement gateway is read
from the default route the kernel learned on the device (never one of Patronus' own, protocol 250-253
excluded for the table routes), at **every apply**. The gateway monitor (`patronus applyd`) also
re-applies the routes phase when it changes, within 3 seconds, with or without gateways on the
Routing page (without them it only watches the uplinks' default routes).

### Marks used by Patronus (do not clash)

| Bits | Owner |
|---|---|
| 0-15 + 16 (`0x1xxxx`) | policy routing: gateway `0x10000 + id` |
| 0-15 + 17 (`0x2xxxx`) | policy routing: gateway group `0x20000 + id` |
| 24-31 (`0xff000000`) | reply routing (this page); only the ct mark's top byte is ever written |

The restore keeps the low 24 bits of the packet mark (`meta mark & 0x00ffffff | <uplink mark>`, one rule per uplink because nft wants a constant on the right of `|`),
and the policy-routing chain `pbr` (mangle priority) runs after it and overwrites the whole mark, so a
firewall rule with a gateway still wins for the traffic it names. WireGuard `fwmark` is a separate
per-interface setting and not affected. Another feature that wants a mark must stay out of the top byte.

## Switch

On by default. Per interface: `PUT /api/interfaces/:name` with `"reply_to": false` (absent/null = unchanged,
true = on). `GET /api/interfaces` lists the active uplinks as `reply_routing: [{dev, role, mark,
gateway4, gateway6}]` (empty while off or with fewer than two uplinks) and each device's `config.reply_to_off`.
Strict reverse-path filtering would drop a packet that arrives on WAN2 from a source only reachable via
WAN1; the routes phase already loosens `rp_filter` to 2 on every device with a policy table.

## Proof

`ci/netlab/lane-b-reply-routing.sh` (tcpdump on both uplinks, a client behind each, DNAT and a local
service, IPv4 and IPv6): the failing case with the switch off (no answer, the SYN/ACK leaves by WAN1) and
the working case with it on (the SYN/ACK leaves by WAN2), WAN1 unchanged, gateway change, policy marks
side by side.
