# IPv6 through a WAN failover

Claim C1900. Page: **IPv6 failover prefix** (`/svc/v6follow`), API `/api/svc/v6follow`,
code `crates/patronus-network/src/v6follow.rs`, netlab lane `ci/netlab/lane-e-v6-failover.sh`.

## The problem

With a primary and a backup uplink the LAN's IPv6 prefix belongs to one provider. When the
primary line fails the clients still hold addresses from the primary's prefix, the router
sends their packets out through the backup and the backup's provider drops them: a provider
filters the source address (BCP 38), so a packet that does not come from its own customer
prefix never arrives. IPv4 works through NAT; IPv6 has no NAT, so the LAN had no IPv6 at all
while on the backup.

## What Patronus does

1. **Every uplink may be delegated its own prefix.** Set the backup uplink's IPv6 mode to
   *DHCPv6* and its *delegate to* interface to the LAN (Interfaces page, `ipv6_mode: dhcp6`,
   `pd_downstream: [lan]`, the same fields as for the primary). Each uplink runs its own
   DHCPv6 client; each provider hands the LAN a different /64, so the LAN carries one
   delegated /64 per uplink next to its private (ULA) prefix.
2. **The active uplink's prefix is the preferred one.** The router compares the default route
   with the prefixes on the LAN every `interval` seconds (default 2). The uplink that carries
   the default route (the gateway group's table 4250 when there is one, else the lowest-metric
   default route; every next hop of a load-balanced route counts) keeps its prefix preferred.
   The prefix of every other uplink is *deprecated* (`preferred_lft 0`): hosts stop choosing
   it as a source address and keep it only for connections that already use it. The router
   advertisements follow the address lifetimes, so the change reaches the hosts as soon as
   the next advertisement is out: dnsmasq sends one on every address change, radvd gets
   explicit `prefix` blocks with the lifetimes and a reload (it advertises at once).
3. **A lost prefix is announced as deprecated, not forgotten.** When an uplink loses its
   delegation (line cut, lease expired) its DHCPv6 client removes the address from the LAN, and
   the prefix would silently vanish from the advertisements while hosts keep it *preferred*
   for hours. Patronus keeps a deprecated placeholder address (`<prefix>:feed:0:0:1`, preferred
   lifetime 0) for `withdraw_secs` (default 7200 s: hosts ignore valid-lifetime cuts below two
   hours, but they honour preferred 0 at once). When the delegation returns the placeholder is
   removed and the prefix is preferred again if its uplink is the active one.
4. **Fallback: NAT66.** A backup uplink whose provider delegates nothing (a CGNAT or consumer
   router that only SLAACs a /64 on the WAN, like a Wi-Fi uplink to a consumer router) can
   carry the LAN anyway: add it to *Masquerade the LAN's private prefix on* (`nat_wans`, e.g.
   `@opt1`) and its provider sees the LAN's private (ULA) prefix masqueraded behind the uplink's
   own address. The rule lives in the router's own nft table `ip6 patronus_v6nat` (it survives
   firewall applies and is removed when the setting is emptied); the private prefix is the ULA
   /64 on the LAN or `nat_internal`. Hosts whose only non-deprecated prefix is the ULA source
   from it, so they keep working IPv6 on that uplink without any delegation. It is outbound
   only (no inbound connections reach the LAN through it). Prefix translation (NPTv6) is not
   used for this: the uplink's /64 is on-link on the WAN, so every translated LAN address would
   need a neighbour-discovery answer from the router (a proxy NDP entry per host), whereas the
   masqueraded address is the router's own. Dual-stack hosts prefer IPv4 over a ULA source
   (RFC 6724); that is the right choice on a network without IPv6 delegation.

5. **The IPv6 default route follows the uplink the gateway monitor made active.** Gateway groups
   are usually IPv4 only, and a dead line whose modem stays up keeps its link and its router
   advertisements, so the IPv6 default would stay on it. While the IPv4 monitor has made another
   uplink active (gateway ranks, the same view dynamic DNS and the inbound relay use), that
   uplink's own advertised default is put in table 4251 behind the wg-quick rule pair (pref 32000
   `lookup main suppress_prefixlength 0`, pref 32010 `lookup 4251`). On the primary, or when the
   active uplink has no IPv6 router (a backup that is gone), the table and rules are removed.
6. **A LAN that can change uplinks leases no addresses.** A DHCPv6 lease keeps its lifetimes until
   the host renews (half the lease time, hours), so its address cannot be deprecated when the
   prefix moves: the host keeps sourcing from the dead line. When following is on and the LAN
   has a second uplink to move to (another delegation or a NAT66 uplink), a prefix-relative
   DHCPv6 pool on it hands out DNS and other options only (`ra-stateless`) and hosts take their
   global addresses by SLAAC; the Services page says so. (Measured on kingscross 2026-11-30: SLAAC
   addresses deprecated within ~5 s of the failover; a leased /128 stayed preferred.)

## Settings (typed, `/api/svc/v6follow`, GitOps and export carry them)

| key | default | meaning |
| --- | --- | --- |
| `enabled` | on | follow the active uplink; off removes placeholders and the NAT66 table |
| `withdraw_secs` | 7200 | how long a lost prefix is announced as deprecated (60 to 86400) |
| `interval` | 2 | seconds between checks (1 to 60) |
| `nat_wans` | empty | uplinks that masquerade the private prefix (comma separated, `@opt1` or a device) |
| `nat_internal` | empty | the private /64 (inside `fc00::/7`); empty = the ULA /64 on the LAN |

The GET answer carries the live state: the uplinks with the default route, which uplink
delegated which block, each LAN prefix as `preferred`, `deprecated` or `withdrawn` (with the
seconds left) and the active NAT66 rules.

## How the pieces fit

- The DHCP client's hook (`pd-hook-<dev>.sh`, generated for every uplink with a delegation)
  records the blocks the uplink holds in `<state>/dhcp/pd-<dev>.state`; that is how a LAN
  prefix is tied to its uplink.
- `patronus applyd` runs the `v6follow` applier every `interval` seconds and at boot
  (services phase, after DHCP). It changes only address lifetimes and the placeholder; the
  delegated addresses stay owned by the DHCP client (a renewal that resets a lifetime is put
  right at the next pass). When nothing is configured the pass reads the store and returns.
- radvd: `ra::resolve` hands `render_radvd` one block per /64 on a followed LAN with the
  lifetimes read from the interface; dnsmasq reads them from the interface itself.
- Both init systems are unaffected: no unit or script is added; applyd already runs under
  OpenRC and systemd.

## Limits, said once

- Connections that already use the lost prefix die with the line; new ones start from the
  active prefix as soon as the advertisement arrives (seconds with the default interval).
- With a load-balanced default route all uplinks are active, so all prefixes stay preferred
  and source selection cannot follow the route; use failover tiers for IPv6.
- A DHCP client that renews its lease resets that address's lifetimes; the deprecation is put
  back within one interval (at most one advertisement with the old lifetimes).
- The NAT66 fallback needs the uplink to give the router a global address (SLAAC or DHCPv6);
  without one the masqueraded packets have no usable source.
- When an uplink is a Wi-Fi client of a consumer router, whether that router delegates a prefix
  decides between a second delegation and NAT66. Measure it with a read-only DHCPv6 solicit
  (never a request) on the uplink before choosing.

## Proof

`ci/netlab/lane-e-v6-failover.sh` runs two real DHCPv6 providers (ISC dhcpd, radvd, replies
from a global address, source filter per BCP 38 with a counter) and the real dhcpcd, applyd,
radvd and dnsmasq; it reads the advertisements off the wire and drives a client with real
IPv6 traffic through: both prefixes on the LAN with the right lifetimes, failover, the
deprecated placeholder, the provider's filter dropping nothing once the prefix has moved,
failback, and the NAT66 fallback, each with both advertisement daemons where it applies.
