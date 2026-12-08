# Inbound access through a relay (reachable behind CGNAT)

A WAN without a public address cannot accept connections. Cellular and
satellite lines (Starlink, LTE/5G home internet) usually sit behind the
carrier's NAT (CGNAT, `100.64.0.0/10`) or a double NAT, so the moment a
router fails over to such a backup line everything that dials INTO the site
stops: the road-warrior WireGuard VPN, port forwards, remote management.
Outbound traffic, including outgoing tunnels, keeps working.

Patronus solves it with a relay: an always-on host with a public address (any
small Linux VPS with `wireguard-tools` and `nftables`, e.g. a free-tier cloud
instance you already run).

```
road warrior --UDP 51820--> relay (public IP) ==WireGuard (router dials out)==> router relay0 --> hub wg0 / LAN
```

* The router keeps an **outgoing** WireGuard tunnel to the relay: a normal
  WireGuard tunnel on the VPN page (e.g. `relay0`, tunnel address
  `10.69.70.2/30`) whose only peer is the relay, with the relay's
  `address:port` as endpoint and a keepalive. It works through any NAT and,
  after a WAN failover, re-handshakes from the new source address on its own
  (the relay follows the new endpoint; nothing waits for DNS).
* The relay forwards the configured public ports (`udp/51820` for the
  router's road-warrior hub, or `tcp/443`, ...) through the tunnel to the
  router's tunnel address and masquerades them, so replies return the same
  way. A forwarded port reaches the router itself (its WireGuard hub listens
  on all addresses) or, with a port forward whose inbound interface is the
  relay tunnel, a LAN host.
* **Dynamic DNS follows the active WAN.** The address it publishes comes
  from the WAN that carries traffic now (gateway monitor order; a WAN whose
  gateway is down does not count). While no WAN has a public IPv4 it
  publishes the relay's address instead (`relay.mode = fallback`, default),
  or always the relay (`relay.mode = always`). A private or CGNAT address is
  never published (it is unreachable; `ddns.publish_private = 1` restores the
  old behaviour for internal names). DDNS runs within 15 s of a gateway
  changing state, not only every 5 minutes.

## Settings (`relay.*`, VPN page card "Inbound relay", `GET|PUT /api/vpn/relay`, `patronus relay set`)

| Key | Default | Meaning |
|---|---|---|
| `relay.interface` | empty (off) | WireGuard tunnel that carries the relay link; it must have exactly one enabled peer (the relay) with an endpoint |
| `relay.public_address` | empty | the relay's public IPv4 and/or IPv6 (what clients connect to; DDNS publishes it); private/CGNAT addresses are refused |
| `relay.mode` | `fallback` | `fallback`: DDNS publishes the relay only while no WAN has a public IPv4; `always`: always |
| `relay.forwards` | empty | public ports of the relay forwarded to the router, `udp/51820, tcp/443` (max 32) |
| `relay.host_wan_interface` | empty (any) | relay host: interface the forwards arrive on |
| `relay.host_tunnel_interface` | `patronus-relay` | relay host: name of its WireGuard interface |
| `ddns.publish_private` | `0` | publish a private address when that is all a WAN has |

All of them are part of the configuration export/import, revisions and
rollback (they live in the store's `lan_settings`).

## Setting up the relay host

1. On the relay: `(umask 077; wg genkey > /etc/wireguard/patronus-relay.key)`
   and `wg pubkey < /etc/wireguard/patronus-relay.key`. The private key never
   leaves the relay; the router only needs the public key.
2. On the router: add a WireGuard tunnel (e.g. `relay0`, `10.69.70.2/30`,
   any listen port) with one peer: the relay's public key, allowed IPs
   `10.69.70.1/32`, endpoint `<relay public address>:<tunnel port>`,
   keepalive 25. Then set the relay settings above.
3. Download the relay host config (`GET /api/vpn/relay/host-config`, the
   "Download relay host config" button, or `patronus relay host-config`), install it
   as `/etc/wireguard/patronus-relay.conf` on the relay and start
   `wg-quick@patronus-relay` (systemd) or `wg-quick.patronus-relay` (OpenRC:
   `ln -s wg-quick /etc/init.d/wg-quick.patronus-relay`). It creates the
   tunnel and one nft table `inet patronus_relay` (DNAT of each forward,
   masquerade into the tunnel) and removes the table when stopped.
4. Open on the relay's own firewall (host firewall AND the cloud provider's
   security list): the tunnel port (UDP) and every forwarded port. A host
   firewall with a FORWARD policy of drop (ufw) also needs a route rule per
   forward, e.g. `ufw route allow in on eth0 out on patronus-relay to
   10.69.70.2 port 51820 proto udp`.
5. Point clients at the DDNS name. Clients that keep the relay address
   (mode `always`) never notice a failover or an ISP address change.

`patronus relay status` / `GET /api/vpn/relay` show the tunnel (last
handshake, the relay endpoint), the WAN addresses, whether the router is
behind NAT and what DDNS publishes now.

## Choosing `fallback` or `always`

* `fallback` keeps the direct path while the primary WAN has a public
  address (no extra latency, no relay traffic) and moves clients to the relay
  only during the failover. Clients must re-resolve the name: WireGuard on
  iOS/macOS does that on every network change; Linux `wg-quick` and some
  Android builds only at tunnel start (toggle the tunnel, or run
  `reresolve-dns.sh` from wireguard-tools).
* `always` gives clients one stable endpoint (failovers and ISP address
  changes are invisible) at the cost of the relay hop (measured on one home
  setup: +~30 ms, direct 20 ms vs 52 ms from the same client) and of relay
  traffic (it counts against the relay's egress allowance) and it depends on
  the relay host staying up.

## Limits (honest)

* Only what you forward is reachable; the relay sees connection metadata
  (WireGuard payloads stay end-to-end encrypted).
* WireGuard inside WireGuard: the relay tunnel needs room for the inner
  packets. With the client MTU at 1420 and the relay tunnel at 1420 the
  kernel fragments the outer packets; keep clients at <= 1340 for no
  fragmentation, or let TCP MSS clamping on the hub handle it.
* IPv6: a backup line that hands out global IPv6 (Starlink does) can be
  reached directly over IPv6 if the upstream router lets it in; DDNS
  publishes the active WAN's global IPv6 as AAAA.
* pfSense and OPNsense have no built-in equivalent (they need a third-party
  tunnel service or a manual VPS setup); this is a Patronus feature.

## Proof

* netlab `ci/netlab/lane-f-relay-cgnat.sh`: two WANs, the backup behind a
  simulated carrier NAT, the relay on the internet running the GENERATED
  config with plain wg-quick, a road warrior that reaches the hub directly,
  then through the relay after the failover; DDNS publishes WAN1, then the
  relay, then WAN1 again; mode `always`; no private address published.
* unit tests `patronus-network` `relay::tests::*`,
  `ddns::tests::devices_follow_the_active_wan`.
