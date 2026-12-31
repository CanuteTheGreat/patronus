# Patronus router failover: design v2

Date: 2026-12-26/27. It **amends** the HA redesign document ("design.md", Dec 26); it replaces nothing in it. Where the two disagree, this file wins. Section numbers below refer to design.md.

Why v2 exists: E1 said "disproved" (design as written fails, amended design holds: 160 of 160 valid runs). E2 said "disproved" for one cell (PM: the design stays). The gate lane landed its module. The soak lane reproduced the Dec 26 house failure in the lab. PM decisions of Dec 26, 11:45 pm PT, make all ten E1 points requirements.

Sources: the E1 (LAN identity), E2 (WAN adoption), gate (docs/HA-GATE.md) and soak lane results of Dec 26. Numbers below are copied from them; this step measured nothing yet (measurements of the product follow in result.md).

## 1. What the experiments changed

### 1.1 Disproved / amended

| Item | design.md said | Now |
|---|---|---|
| 2.2.A, F "one identity, so nothing to withdraw" | takeover sends only GARP and an unsolicited NA | **False.** keepalived 2.2.8 announces the shared link-local with NAs whose **Router flag is clear**. A kernel with `accept_ra=1` deletes its RA-learned default route on such an NA. 25 of 25 runs of the unamended design: kernel-RA client v6 gap 12.1 s (13.2 s on pause), TCP broken. NetworkManager/networkd not affected. keepalived.conf cannot switch these NAs off. |
| 2.1 "LAN gateway MAC" row | one virtual MAC | **Two** virtual MACs per VRID: v4 `00:00:5e:00:01:<VRID>`, v6 `00:00:5e:00:02:<VRID>`. keepalived cannot mix families in one instance. |
| 2.2.C WAN lease adoption | adopt, then CONFIRM, then RENEW | **One REBIND(NA+PD)** after adoption. Sequential CONFIRM then RENEW cost +4.2 s p50 / +6.0 s p95 over today for a forgotten prefix; one REBIND costs +1.8 s. PM: this cell does not kill the design. |
| 2.2.E "admin-down WAN fences the standby" | link down | **False while a DHCP client runs** on it (dhcpcd raises the link). The fence is the gate (netdev egress table), and the standby runs no DHCP client. |
| 6.3 step 3 migration cost | "a few seconds" | **3.4 s of IPv6 once** (10 runs 3.37 to 3.63 s; v4 0.06 to 0.10 s). Target for this build: shorter with an immediate RA from `fe80::1` (see 5.6). |

### 1.2 The ten E1 requirements (PM: requirements, not suggestions)

R1. **Router-flag filter.** Takeover must never emit an NA with R=0 for the shared link-local.
 (a) `vrrp_min_garp on`, `vrrp_garp_master_repeat 1`;
 (b) a `tc clsact` egress u32 filter on the base NIC that drops ICMPv6 type 136 with R=0 whose source MAC is the v6 vMAC. nft/iptables cannot see these frames (keepalived uses a packet socket). The vMAC bytes follow the VRID. Installed **before** keepalived starts. The kernel's own NAs (R=1, because the LAN forwards) are not touched;
 (c) `notify_master` sends one unsolicited NA R=1,O=1 with the vMAC as target link-layer address, built in Rust (no `IPV6_CHECKSUM` on ICMPv6 raw sockets).
 **Regression test** that fails without (b)+(c) and passes with them, **runs in CI** (section 5.1).
R2. Two instances per VRID (v4, v6), two vMACs, `use_vmac` + `vmac_xmit_base`, one sync group with the WAN instances. No hand-made macvlan (its standby sends IGMP/MLD from the shared MAC and teaches the switch).
R3. `version 3` in every instance (else VRRPv2 rounds `advert_int 0.5` to whole seconds). Minimum advert_int accepted by keepalived: 0.01 s.
R4. Base-NIC and member hygiene: `net.ipv6.conf.all.forwarding=1` first, then `net.ipv6.conf.<base>.forwarding=0` (writing `all` resets the per-interface values); `accept_ra=0` on the LAN base NIC; `arp_ignore=1` (all and base), `arp_announce=2`; RA only from `fe80::1` (`AdvRASrcAddress`), never from the base link-local. Order of units: sysctl, tc filter, keepalived, radvd/dnsmasq.
R5. One-time move of a former single router: keep the old link-local briefly, one RA with lifetime 0 from it, remove the address, then keepalived. Cost stated as above. Try the **immediate RA from `fe80::1`** at the move (radvd needs about 2.5 s for its first RA) and report the new number.
R6. HA on/off for an already-converted router is invisible (20+20 runs, worst 0.18 s): a test, no design change.
R7. **Supervisor:** keepalived dying alone (kill -9, crash) leaves VIPs and vMAC on that member while the standby takes over: two owners of one vMAC. A supervisor must delete the vmac interfaces (and so the VIPs) as soon as keepalived is gone. Tested with real VMs.
R8. **Standby forward guard:** the standby owns a macvlan with the same MAC; when the owner's port vanishes a learning bridge floods vMAC unicast to it and it *forwards* (seen in kill runs). Until the member is MASTER: forward drop for the vmac interfaces (nft `iifname` in the forward hook; the `ip link set down` variant is the second choice). Tested with real VMs.
R9. CI client matrix: NetworkManager + systemd-networkd + kernel RA, 6 v6 + 2 v4 destinations each; pass = 0 changes of default-route set, gateway MAC, RA-learned routes; the kernel-RA client finds the NA bug. Recorded: planned 50, unplanned 50, HA on/off, single-router history (10 min on the legacy router with RA 600/1800, HA on, switch after 60 to 90 s).
R10. **Open points become work** (PM decisions 4 and 5): ICMPv6 redirects `fe80::1 to fe80::1` (find cause, stop them); Windows client; DHCP renewal at the switch.

### 1.3 Added by the PM after E1 (decisions 2 to 7)

* **Timing margin (D2).** The kill case took 2.89 s of 3.0 s. Choose `advert_int` so the **worst unplanned case in the lab stays under 2.0 s**, and measure CPU cost and false takeovers on slow embedded-class hardware (throttled/emulated), not only on the fast lab hosts. Rule: `advert_int` is a parameter with a measured range; the default is the smallest value that has 0 false takeovers on the slow target at the load level that target sees.
* **Redirects (D4).** Hypothesis to test first: the member whose vmac macvlan is up but not yet owner (or just now owner, before the address is installed) receives unicast for the vMAC, has forwarding on, finds `fe80::/64` on-link on the same interface and sends a redirect (item 11 and item 12 are one cause). R8 plus ordering (address before link up, `accept_dad=0`) should remove it; a drop of ICMPv6 type 137 sent from a vmac interface is a second line, not the fix. Proof by counters and capture, 0 redirects in N runs.
  **Result (Dec 29, brief item 7).** The cause is the kernel's own redirect rule, not a bug of ours: a router that forwards a packet out of the interface it arrived on to an on-link next hop sends the sender a redirect to that next hop. On a pair the next hop it names is a member's own link-local address, never the shared identity. Whether the Dec 26 redirects came through the standby (its virtual-MAC interface up before it owned anything) or through the owner could not be told afterwards: the standby's `hav6_<vrid>` has no link-local address in v2 and the guard drops what arrives on it, so the lab did not reproduce it from the standby. Instead of an unproven cause there is now a test that shows they cannot happen: the guard table has an `out` chain that drops ICMPv6 type 137 on the base NIC and on both virtual-MAC interfaces, and `ci/netlab/lane-g-ha-no-redirect.sh` makes a forwarding router that DOES send one (control, must fire), then applies `patronus ha-identity prepare` and checks zero redirects, a working forward path, and a counter that shows the kernel tried.
* **Windows and DHCP renewal (D5).** Required before "ready". Windows: use a copy of the Horcrux test lane's image or evaluation ISO if possible; if not, result.md says "impossible" plainly as an open point. DHCP renewal exactly at the switch: client unicast RENEW to the VIP while it moves, dnsmasq lease continuity on the warm standby.
* **Real VMs (D3):** supervisor and standby-never-forwards are tested with real VMs, not only namespaces.

## 2. The model after v2 (summary of the whole)

* Both members always fully running. One identity: LAN v4 VIP, v4 vMAC, v6 vMAC, `fe80::1`, ULA/PD addresses; WAN MAC + lease (+ record: DUID, IAID NA and PD, RA source and prefix).
* A role change is only: (1) vmac interfaces carry the addresses on the new owner (keepalived), (2) gate opens WAN (`ha_gate`), (3) adopted WAN state is installed in one `ip -batch`, (4) forwarding on, (5) conntrackd commit + the R=1 NA. **No service started, no applier run, no firewall reload, no unit (re)started.** Enforced by a test that compares process start times and the nft ruleset hash across a switch (`no_service_started_at_switch`).
* Safety of WAN ownership rests on the gate (kernel lease with 400 ms timeout, beacons, listen+probe), not on peer messages. Cost: a takeover includes a 700 ms probe window; the gate's own measured hand-over gap was 1.4 to 1.9 s. This is part of why `advert_int` must be small (section 3).

## 3. Timing budget (the 2.0 s rule)

worst unplanned (kill) = keepalived master-down (3 × advert_int + skew ≈ 3.75 × advert_int) + gate listen/probe (200 ms rank 0, probe 750 ms) + install (0.02 s) + client NUD/RA effects (≈ 0.4 s).

At advert_int 0.5 that is 1.9 s + 0.95 s + … = the 2.89 s measured. For < 2.0 s with margin the budget leaves about 0.6 s for master-down, so **advert_int 0.1 to 0.15 s** is the candidate range. Smaller means more wakeups and a risk of false takeover under CPU starvation; hence D2. The gate's probe window is not shortened (it is the safety argument). Alternative to evaluate: the WAN gate listens already while VRRP counts down (the member keeps the gate qualified, so the probe window overlaps master-down). To be measured in the product, not assumed.

False takeover criterion: on the slow target, with the artificial load of D2 (`taskset -c 6,7` only), 0 role changes in a 1-hour idle run and under a CPU-stress run at each candidate advert_int.

## 4. Slices of this build (each lands alone, off by default)

| # | Slice | Proof |
|---|---|---|
| 1 | `ha_identity` : pure renderers (keepalived v2 config, sysctl hygiene, tc filter, forward-guard nft, supervisor unit, NA builder) + the **router-flag regression lane** in CI | unit tests; CI lane fails when the filter is removed |
| 2 | Role change without starting any service: the notify path reduced to the five moves; the supervisor; the standby forward guard | VMs: process start times and nft hash unchanged, kill -9 keepalived leaves one owner, standby forwards nothing |
| 3 | Warm second router (services run gated, no Held wrappers), DHCP continuity | capture: standby silent; DHCP renew at the switch answered |
| 4 | WAN lease copy and adoption (one REBIND, accept_dad=0, private-source drop guard, confirm sockets closed before fallback) and the gate wired in | bench: first forwarded packet, forgotten PD, NAK, own MAC |
| 5 | Single-router identity (HA off), the one-time move with immediate RA | bench: history case |
| 6 | Bench runs (soak lane's `ci/habench`), advert_int selection, slow target, Windows lane, redirect cause | result.md numbers |

Old controller code (`ha_standby.rs`, orchestration of `ha_fence_ctl.rs`) is deleted **only** when its unit tests have been ported to the new "silent while down / nothing starts" tests.

All new behaviour is off by default (`ha.v2` setting absent or false): a current user sees no change.

## 5. Tests that must exist

5.1 **Router-flag regression** (R1). A lane builds the kernel-RA client (netns, `accept_ra=1`, default route learned from a radvd RA sourced from `fe80::1`) and a member with the vmac interface. Case A: keepalived (real binary) takes over without the filter: the client's default route is deleted: the lane asserts the *bug* is observable ("control must fire"). Case B: with the filter and our NA: 0 route changes. A lane that cannot see the bug in case A fails (so it cannot pass vacuously). Runs in CI in the netlab container (needs keepalived and radvd in the netlab image; if the CI host has no keepalived the lane fails, it does not skip).
5.2 R7/R8 on real VMs.
5.3 Bench series: planned, kill, pause, link pulled, HA on, HA off, single-router history, DHCP renewal at the switch, each with NetworkManager, systemd-networkd, kernel-RA client, Windows if possible.
5.4 Redirect count = 0 after the fix.

## 6. What this document does not claim

No real-modem measurement exists; the real provider times in `README-PM.md` (DHCPv4 under 1 s, DHCPv6 within 1 to 2 s, RA within 1 s, second router with the same MAC/DUID/IAID gets the same leases) are the normal profile and E2's slow modem is the bad one. Whether the real modem forwards the second router's traffic before any DHCP packet is unknown. House tests need a separate yes from the owner; nothing is prepared on house devices.

## Advert interval, measured (Dec 27)

Namespace bench, 20 runs per cell, collision-stagger gate, one-way kill of the master. Gap = longest reply gap seen by a kernel-RA client.

| advert | kill min/median/max | pause max | link max | stall that causes a false takeover |
|---|---|---|---|---|
| 100 ms | 0.98 / 1.22 / 1.35 s | 1.79 s | 1.35 s | about 300 ms (22 of 50) |
| 150 ms | 0.98 / 1.40 / 2.19 s | 1.88 s | 1.47 s | about 400 to 500 ms |
| 200 ms | 1.37 / 1.48 / 1.72 s | n/a | n/a | about 600 ms |
| 300 ms | 1.04 / 1.90 / 1.95 s | n/a | n/a | none up to 800 ms |

The default is 100 ms (`ha.advert_ms` overrides). In 30-minute idle windows with a CPU quota of 50 % and 20 % and busy loops on the same CPUs there were 0 role changes at every advert. A false takeover is safe (the gate keeps one owner) but costs clients about a second. These numbers come from an emulated slow target (cgroup quota), not embedded hardware.

## The v1 fence controller is removed (Dec 30, brief item 4)

Gone: `ha_fence_ctl.rs` (the controller), `ha_wan_quiet.rs` (its quiet probe), the `patronus-ha-fence` init script and service unit with
their PRIVILEGES entries, the controller start and the site-file rendering in the v1 applier, the fence branches of the standby and
interface planning. `patronus ha fence run` and `wan-quiet` still parse and answer with what to do. Kept: `ha_fence.rs` (the `Phase`,
`State` and `Watchdog` types the v2 gate is built on) and `ha fence withdraw-ra`.

A running old pair is NOT converted (decision Dec 30, 2026). The supported way: switch failover off on the old version, update both routers, pair
them again on the new version. A member that still has `/etc/patronus/ha-fence.site` with failover on is refused by the old-style applier and by
the package stop (`pkg_pretend`) with those three steps; after an update of a switched-off member `patronus ha-sync retire-v1` (run by the
package) removes what the old failover left (processes, WAN guard tables, site file, virtual IPs, `ha.*` settings, the cloned WAN MAC setting).
docs/HA-MAINTENANCE.md, "An old failover pair (v1): switch off, update, pair again", has the steps and the measured times.
The `HA_MODE=v1` path of the bench lab (`ci/habench/lab`) needs the previous package.
`ha sync maintenance` no longer asks the v1 controller whether the peer is ready to take the WAN.
