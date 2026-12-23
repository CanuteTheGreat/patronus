# House router HA pair: kingscross-alpha / kingscross-bravo

The house router of the reference install (the owner's home network) becomes an HA pair of two Patronus
VMs on one Horcrux host (azkaban). This page is the plan and the record; the product features it uses are
documented in [HA-MAINTENANCE.md](HA-MAINTENANCE.md) (VRRP, maintenance hand-off, configuration sync,
passive standby).

## Names and addresses

Groups use NATO words: `kingscross-alpha`, `kingscross-bravo`. The bare `kingscross` is the group /
service name: the LAN gateway `192.0.2.1` and its DNS name. Today 192.0.2.1 is alpha's own LAN
address; from step 2 on it is the VRRP virtual IP and each member keeps its own management address.

| | alpha | bravo |
| --- | --- | --- |
| Horcrux VM | id `kingscross-patronus` (Proxmox id 117), name `kingscross-alpha`, zvol disk | id/name `kingscross-bravo`, qcow2 disk |
| size | 2 vCPU, 2 GB | 2 vCPU, 2 GB |
| LAN (ens18, bridge `lan`) | 192.0.2.1/24 (= `kingscross`, later the VIP) | 192.0.2.9/24 static (management), gateway 192.0.2.1 |
| WAN (ens19, bridge `wan`, cable modem) | DHCP + DHCPv6 (lease bound to the NIC MAC, DUID and IAID) | administratively down; host-side drop of its tap |
| Starlink (Wi-Fi) | passed-through card `wlan0` (0000:ad:00.0) | none |
| role | active, sync source (`ha.cfgsync.push`) | passive standby, sync target (`ha.cfgsync.accept`, `ha.standby=passive`) |

DNS (alpha's dnsmasq): `kingscross` -> 192.0.2.1 (+ ULA), `kingscross-alpha` -> 192.0.2.1 (its
management address, the same for now), `kingscross-bravo` -> 192.0.2.9.

## Step 1 (2026-11-30): a passive second member, configuration in sync

- **Rename** without a restart: Horcrux `PUT /api/vms/<id>/config {"name": ...}` (QEMU process, taps,
  MACs and the Wi-Fi passthrough unchanged); host name through the store (`general.hostname`) and the
  `general` applier.
- **bravo** was seeded from an offline copy of alpha's disk (a ZFS snapshot clone, mounted on the host,
  never booted as alpha): in its store every client-facing service was removed (DHCP and DHCPv6 pools,
  router advertisements, DNS service, WireGuard interfaces and peers, the inbound relay, dynamic DNS,
  static routes and gateways, IP forwarding) and the member-specific settings were set (host name,
  LAN address, SSH listen address, WAN down with no DUID/IAID); outside the store it got its own SSH
  host keys (and an SSH-CA host certificate), web TLS key (its own sync pin), machine-id, DHCP DUID
  and RNG seed, and its own Rustinion enrolment. It was first booted on two isolated bridges, checked,
  then moved to `lan` / `wan`.
- **WAN guard on the host**: bravo's WAN NIC is on the modem bridge (ready for step 2) but every frame
  from or to its tap is dropped by `table bridge kx_bravo_wan_guard` on azkaban
  (`/etc/ctg-hostplat/kx-bravo-wan-guard.nft`, loaded at boot by `/etc/local.d`). So even a guest that
  brings ens19 up cannot reach the modem. Its counters show the modem's broadcasts being dropped.
- **Passive standby** (`ha.standby = passive`, HA-MAINTENANCE.md): the synced configuration is stored and
  goes through the normal appliers, but DHCP, DNS, RA, every VPN, VRRP, dynamic DNS and forwarding are
  held. bravo cannot take over by accident: it has no VIP, no WAN and no client service.
- **Configuration sync** (HA-MAINTENANCE.md "Configuration sync"): alpha pushes the firewall, aliases,
  schedules, NAT, DHCP, DNS and VPN sections over HTTPS to bravo with an operator API key made on bravo
  and bravo's TLS key pinned. Interfaces, addresses, host name, `ha.*`, accounts, TLS and API keys are
  member-specific and never sent; interface names travel as roles (`@lan`, `@wan`).

Checks before and after every change: gateway ping,
DNS (home name, internet, `kingscross`), WireGuard handshakes, DHCP offers on the LAN come from
192.0.2.1 only (nmap broadcast-dhcp-discover), one MAC per address for .1 and .9 (arping from the host),
bravo passive (forwarding 0/0, ens19 down, no dnsmasq/unbound/keepalived/radvd/kea/charon/openvpn/dhcpcd,
no WireGuard interface).

## Step 2 (planned): shared WAN identity on the cable modem

The cable ISP binds the IPv4 lease to the WAN MAC and DHCPv4 client id, and the IPv6 address and
delegated prefix to the DHCPv6 DUID + IAID (see the kingscross cutover notes in the Patronus skill:
`interfaces.dhcp6_iaid`, the DUID in `interfaces.dhcp6_duid`). A WAN hand-over keeps the same public
addresses only if the new master presents the same identity.

1. **One WAN identity per pair**: a typed HA setting (proposal `ha.wan_identity`: MAC, DHCPv4 client id,
   DHCPv6 DUID, IAID per WAN role) that is configuration of the *pair* (synced), applied to the WAN
   interface of whichever member is MASTER. Today these values live in alpha's own `interfaces` row
   and dhcpcd state: they move into the pair setting, alpha keeps using them.
2. **Only the MASTER's WAN link is up.** BACKUP keeps the WAN interface administratively down (as in
   step 1), so the shared MAC is never on the modem bridge twice. keepalived's notify (`render_notify`
   in ha.rs) drives it: on MASTER set the shared MAC, link up, start the DHCP clients (INIT-REBOOT with
   the last address = an immediate ACK from the same server), start the held services; on BACKUP/FAULT
   do the reverse *before* releasing the VIP. The Horcrux bridge relearns the MAC on the new tap at the
   first frame.
3. **Split brain is the real risk** (both MASTER -> the same MAC on two taps -> the modem flaps):
   - VRRP runs over the LAN *and* a dedicated sync link (a host-only bridge between the two VMs that also
     carries conntrackd); a node brings the WAN up only when the peer is silent on both, or when the peer
     has said it is giving up (maintenance hand-off).
   - A WAN bring-up is refused while the shared MAC is seen on the bridge from the peer (the BACKUP can
     watch the sync link for the peer's adverts; the host can be the arbiter: both members are guests of
     the same host, so a host-side check of "which tap carries the WAN MAC" is cheap and authoritative).
   - Horcrux gap to close first: a NIC link-state control (QEMU `set_link`) in the VM API, so the host
     guard of step 1 becomes "link off on the BACKUP's WAN NIC" driven by the HA role instead of a static
     drop table.
4. **Remove the static guard** (`kx_bravo_wan_guard`) only in the change that enables 2 and 3, in the
   same maintenance window, with automatic rollback (re-load the guard, bravo back to passive).

## Step 3 (planned): a host-owned Starlink uplink

The Starlink backup is reached over Wi-Fi by a card passed through to alpha. Passthrough cannot follow a
failover and the Starlink router does not allow a bridged (4-address) client, so the uplink moves to the
host:

- azkaban owns the Wi-Fi card (package-managed `wpa_supplicant` or `iwd` + a small routed uplink: the
  host takes Starlink's DHCP address on `wlan0` and offers a routed, NATed transfer network on a new
  host bridge `wan2` (e.g. 100.127.69.0/29, host .1). Inbound on `wlan0` is dropped on the host; the host
  forwards only `wan2` -> `wlan0`.
- Both routers get a `wan2` NIC: a normal second WAN (gateway 100.127.69.1) in a Patronus gateway group
  behind the cable WAN, so the existing multi-WAN failover and the inbound relay (`relay0`, CGNAT backup
  line) work unchanged on whichever member is MASTER. BACKUP holds it down like the cable WAN.
- The PSK moves from alpha's store to the host (secret handling: root 0600, never in a package or a log).
- Monitoring: the host uplink becomes a Rustinion check on azkaban (link, address, a probe through it).
- Until then alpha keeps the passthrough; bravo has no Starlink path (accepted for steps 1-2: Starlink is
  only the backup, and it is packed away in wet weather).

## Step 4 (planned): failover tests

Rehearse every case first in netlab (`ci/netlab/ha-services-test.sh`, `ha-sync-test.sh`) and on two lab VMs
with a fake cable modem (a DHCP/DHCPv6 server that binds leases to MAC/DUID/IAID like the real one), then
on the house pair inside the quiet window (01:00-05:00 Pacific), one case per window, with an automatic
rollback armed (snapshot both disks, re-load the WAN guard, bravo back to passive) and never together
with an access-point change.

| # | case | pass when |
| --- | --- | --- |
| 1 | planned hand-off alpha -> bravo (`POST /api/ha/maintenance`) and back | < 3 s of LAN ping loss, same public IPv4 and IPv6 prefix, DHCP renewals answered, WireGuard peers re-handshake within 2 min, established TCP survives (conntrackd) |
| 2 | alpha VM hard stop | bravo MASTER within 5 s, as in 1 |
| 3 | alpha keepalived / patronus-web crash | as in 2, alpha does not come back as MASTER while unhealthy |
| 4 | alpha LAN link cut (tap down) | bravo MASTER; alpha drops its WAN before bravo raises it (no MAC flap seen on the bridge) |
| 5 | failback / preemption | alpha MASTER again only after it is healthy; one short loss, no flapping |
| 6 | cable WAN down on the MASTER | multi-WAN moves to Starlink (`wan2`), DDNS publishes it or the relay keeps inbound working |
| 7 | split-brain attempt (VRRP blocked on the LAN only) | the sync link keeps one MASTER; never two WAN links up |
| 8 | DHCP continuity | clients keep their leases across 1-5 (the lease database is shared: Kea HA hot-standby, or dnsmasq's lease file synced to the BACKUP) |

Measurements go into a log next to this page; a case that fails is fixed in the product and re-run, never
waived.

### Isolated WAN fence test (development only)

The optional host package `net-firewall/patronus-wan-fence` installs a manual
filter primitive. It installs no boot service and makes no network changes
at install time. On a dedicated test bridge run `patronus-wan-fence TAP_A TAP_B none`
before attaching either guest. With the same ordered tap names, select
`a`, `b` or `none` in a single nftables transaction. The bridge prerouting
hook blocks standby MAC learning and postrouting blocks traffic to the standby.
The table is host-wide and supports one pair. The caller must verify the tap
mapping and serialize decisions. A failed transaction retains the previous
owner. Never grant guests permission to invoke this helper.

The experimental host process `patronus-wan-arbiter TAP_A TAP_B /absolute/observer`
locks a single pair, closes both ports at startup and on orderly shutdown.
The host can inhibit grants and request a fenced shutdown by creating
`/run/patronus-wan-arbiter.stop`. Remove it only before a deliberate restart.
It requires two consecutive matching observations before enabling a port.
The trusted host observer must report exactly one owner (a or b). Ambiguous,
failed or missing observations revoke the grant. A killed or frozen arbiter
can leave the last filter installed. The test observer reads network namespaces
and cannot inspect Horcrux guests. The separate host observer below needs a verified tap map. No boot service ships.

Run `sudo ci/netlab/lane-g-ha-wan.sh` on a disposable Linux VM with keepalived,
bridge nftables, iproute2, dnsmasq, ISC dhclient, ping, coreutils and util-linux.
Two real VRRP peers share a simulated modem. The test cuts and restores A's
LAN link, checking VIP ownership, port exclusion and DHCPv4 at each transition.
Both WAN interfaces stay up to stress the filter. This does not exercise
Patronus guest services, delegated prefixes or end-to-end client connectivity.
Keep the passive guard until boot ordering, rollback and full rehearsal pass.

While Wi-Fi remains passed through to alpha, bravo has cable only. If cable
fails while alpha is unavailable, bravo has no Internet fallback.

### VRRP service policy (opt-in, lab validation)

Build both nodes from the same revision with Gentoo USE=ha. Configure the
member addresses, CARP VIPs, sync link, conntrackd FTFW peer and VRRP before
selecting `patronus ha-sync standby vrrp`. Keep applyd running. This mode
leaves keepalived and conntrackd under the HA applier. The existing notify
hook commits the external connection cache on MASTER. The broker checks
MASTER, daemon state and actual ownership of every resolved CARP VIP. It
reapplies the WAN interface, routes, firewall and client services on role changes, disabling
the WAN first on loss, then forwarding, and enabling forwarding last on promotion. Management
filtering stays installed on both members. Check `patronus ha-sync status`
and verify conntrackd receive counters on both peers.

For dnsmasq configure a root-owned 0600 SSH config at
`/etc/patronus/ha-lease-ssh` on each member, with Host peer pointing to
the other management address, a dedicated IdentityFile, IdentitiesOnly yes,
and a pinned UserKnownHostsFile. Restrict each corresponding authorized key
to the peer address with `restrict,command="/usr/bin/patronus-ha-leases export"`.
The idle BACKUP pulls nonempty snapshots and checks role and daemon state
again before atomic replacement. Empty or invalid snapshots retain the last
copy. Check file freshness before handoff. This is asynchronous and can lose
recent allocations. It does not replicate Kea databases or ISP client state.

The default netlab job runs the WAN lane and lease transfer regression.
Do not enable this on the house pair until production fencing, WAN identity
including DHCPv6-PD, independent rollback and live service checks are rehearsed.

For the published image package enable USE=ha to pull the runtime daemons.
The cable interface must be the physical `wan` role on each node. Provision
the same MAC and DHCP identity fields separately in each member store.
During standby the interface plan disables that role without modifying the
stored identity. This requires Patronus-managed DHCP clients. Keep the host
tap fence in place independently of guest state.

The host helper `patronus-wan-observe` sends an ARP request on an untagged
LAN bridge and checks ingress tap and sender MAC for 250 ms. Its root-owned
`/etc/patronus-wan-observe.json` contains `bridge`, `source` (the host LAN
IPv4), `vip`, and objects `a` and `b` each containing the LAN `tap` and
`mac`. The arbiter arguments are the corresponding **WAN** taps in the same
order. This requires distinct LAN MACs and no VRRP virtual MAC. Revalidate
tap identity after VM recreation. Packet fixtures cover conflicting replies,
not bridge delivery or boot sequencing. Keep the passive guard in production.

### Frozen owner and the release requirement (2026-12-20)

The current VRRP checks are local. A paused member cannot run a demotion
hook. Its NIC retains its administrative state, and it may resume between
the last ownership check and a transmit. Neither a failed ARP probe nor
expiry of all peer heartbeats revokes this ability. The backup's own
carrier reports only its local link. Even a disconnected peer port may
reconnect with the old configuration.

For a portable cooperative handoff, require an authenticated release bound
to this ownership generation. The old owner must first lower WAN, verify
it is down, stop serving clients and durably inhibit reacquisition before
acknowledging. Reboot must preserve that inhibition. Simultaneous startup
must not let two candidates exchange releases and both activate. A timeout
without proof must leave the candidate down. Automatic recovery from an
unresponsive owner requires independent enforcement that survives resume.
A rollback timer is subject to the same ownership rule.

The round 5 initramfs raises both WAN links and runs a separate role
script. It is useful for reproducing the hazard but cannot validate
Patronus boot or service ordering. Do not remove the passive guard on
the strength of those timings.

### Why an expiring guest rule cannot authorize takeover

The isolated KVM test used a default-drop nftables netdev egress chain
on the WAN, with one absolute five-second `meta time` allowance and no
renewal. The pause lasted eight seconds. With QMP stop/cont and
kvm-clock the tap received 63 frames after resume. With SIGSTOP/SIGCONT
and TSC, a 150 ms guest netem queue released three previously accepted
echo requests after resume even though the clock advanced and the rule
dropped new traffic. A timeout set has the same downstream queue problem.
Even without a qdisc backlog a CPU could stop between check and transmit.
A guest clock test alone cannot establish wire exclusivity.

Reproduce on a disposable x86 KVM lab machine with a matching bootable
kernel, built-in virtio networking, zstd-compressed nfnetlink, nf_tables
and sch_netem modules, static BusyBox, glibc, nft, tc, ip, tcpdump, Python,
cpio and QEMU. From the repository root run

```sh
sudo bash ci/netlab/frozen-wan/probe.sh monitor kvm-clock plain
sudo bash ci/netlab/frozen-wan/probe.sh signal tsc queued
```

These are opt-in negative controls outside container netlab. Each prints
the guest counters and post-resume frames. A nonzero frame count exits 1.
A missing summary means the experiment did not complete. Zero in one
trial does not qualify a platform. Neither trial exercises router software.

For a shared WAN, keep the candidate down until authenticated release or
verified isolation. During a freeze this can mean an outage. Separate
member MACs can support independent leases where the provider permits
them. Check DHCPv4, DUID/IAID, delegated prefix and return routing before
relying on that mode. Different MACs neither silence the old transmitter
nor guarantee preservation of the public address or existing NAT sessions.

An optional site integration could disable the old switch port or power
off the old member through a management controller. Verify the target,
isolation and continued inhibition across restart before granting ownership.
A successful request alone, a VM pause, or an inconclusive response cannot
grant it. No such integration is required for cooperative release. Do not
arm a timer that blindly reactivates the previous owner during a partition.

### Automatic takeover qualification

The service target is automatic takeover of a frozen or dead master.
Allow a bounded queued burst on resume. Require both WAN admin-down
and the last old-owner transmission strictly before one second from
resume. Record the first-to-last span as well. A single late frame has
zero span and still fails. Check for a second lease, persistent ARP/ND
conflicts and loss of service on the new master. Monitor both LAN VRRP
and WAN traffic. A stale high-priority advertisement can demote the new
master even with nopreempt. A single old frame can move the shared MAC
back to the wrong switch port. External isolation remains optional for
sites requiring zero stale frames.

Run the guarded single-guest experiment on an isolated KVM lab host with
the dependencies above and a guest RTC that advances across pause.

```sh
sudo env GUARDED=1 bash ci/netlab/frozen-wan/probe.sh monitor kvm-clock queued
sudo env GUARDED=1 bash ci/netlab/frozen-wan/probe.sh signal tsc plain
```

The experiment renews a 450 ms nftables allowance and drops the link
on an RTC discontinuity. Host polling bounds shutdown from before the
resume command through observation of the serial marker. A missing RTC,
a clock that pauses with the guest or missing evidence cannot qualify
the platform. This experiment has no peer or generation journal. Never
use it as authorization to promote. Production also needs fresh ownership
proof before reactivation, including after a restart. Keep the passive
guard until the packaged pair passes the full service and rollback tests.

### The ha-fence controller (`patronus ha-fence run`, 2026-12-21)

WAN exclusivity is a Patronus feature, not a host feature: it works on bare
metal, any hypervisor and Horcrux alike, with no host fence. The controller
(`ha_fence_ctl.rs`, decision core in `ha_fence.rs`) runs on every member next
to keepalived. Config: `/etc/patronus/ha-fence.conf` (key=value: `node`,
`wan_dev`, `wan_mac`, `lan_dev`, `lan_mac`, `peer`, `listen`, `secret`, optional
`fence_timeout_ms`, `quiet_probe`, `wan_up_cmd`/`wan_down_cmd` (the DHCP client),
`services_up`/`services_down`, `keepalived_*`).

- **Gates first.** At start it installs two nftables egress gates and sets the
  WAN down. `patronus_ha_fence` drops everything from the WAN unless the
  shared MAC is in a timed allowance; ARP and neighbor advertisements need a
  further `l2` allowance. `patronus_ha_vrrp` drops VRRP adverts from the LAN
  device unless the controller keeps its allowance renewed (50 ms tick, 450 ms
  window). A controller that stops fails closed.
- **WAN down first.** The keepalived notify script takes the WAN down on any
  state but MASTER before it does anything else (`ha-notify.sh`, rendered by
  `render_notify`). The controller drops it again on demotion and renders the
  phase to `/var/lib/patronus/ha-fence`.
- **Proof to bring it up.** A VRRP master brings the WAN up only with a fresh
  peer message saying "WAN down, not owner" (peer released), or with the sync
  link silent for the fence timeout (default 1.5 s) and the WAN quiet
  probe confirming no frame of the shared MAC (peer dead on every path). The
  allowance is in place before the link goes up.
- **Resume watchdog.** Each tick compares monotonic time with the RTC (a paused
  guest's system clock stands still, its RTC does not). A jump makes the member
  `superseded`: WAN down, services stop, keepalived restarts at priority 1 with
  nopreempt, and it only becomes a plain backup after a re-sync with the peer's
  generation (or when the peer is dead on every path).
- **Newer owner outranks a stale one.** An owner's VRRP priority is
  `100 + generation` through a keepalived `vrrp_track_file`
  (`/run/patronus/ha-prio`, no reload: a reload drops the VIP). A resumed old
  master still believing it is MASTER advertises a lower priority than the real
  one and yields. The configured priority only decides the first election.
- **Silent L2, announce, readiness.** The new master announces (gratuitous ARP,
  unsolicited NA) only after the old owner has been quiet 300 ms on the WAN
  (raw AF_PACKET listener on the shared MAC). Services (DHCP server, DNS,
  WireGuard, probes) start only as owner with WAN up and a ready lease (v4, and
  the PD when wanted).
- **Master WAN carrier loss.** Carrier gone for 2 s after bring-up: WAN down,
  keepalived stopped so the peer takes over, restarted as a backup 10 s later.
- **No-owner recovery (2026-12-22).** The lab found a state in which both
  members are alive and VRRP is healthy but nobody owns the WAN (alpha `backup`,
  bravo `superseded`, no internet; 1 failback in ~13-27). Cause: keepalived runs
  one notify process per instance at the same moment and the old script
  aggregated the member state from a snapshot; the slower process published
  last, so a member whose two instances were both MASTER kept a stale `BACKUP`
  in `ha-state` for good. Two fixes: `ha-notify.sh` now records, aggregates
  and publishes inside one `flock` section, and the controller no longer
  trusts `ha-state` for fenced (ungrouped) members: it derives MASTER / FAULT /
  BACKUP from the per-instance files every tick (`aggregate_instances`).
  Belt and braces for any other cause (a crashed keepalived, a stuck
  election): a **no-owner watchdog**. When both members are alive on the sync
  link, neither holds the WAN and neither message says owner for
  `NO_OWNER_MS` = **15 s**, the pair breaks the tie by itself: the winner (the
  non-superseded member, else the lower node name) restarts keepalived clean, the
  loser is held out as `superseded` (FAULT-held, priority 1) until the winner
  owns. It never raises the WAN and never writes an owner phase: the WAN still
  comes up only through the normal VRRP master + peer-released proof, so it
  cannot create two owners. **Stated bound:** with both members running and in
  contact over the sync link, a state without a WAN owner ends within **30 s**
  (15 s detection + keepalived restart + VRRP election + release proof); one retry per 15 s while the cause persists.
- **Maintenance hand-off (2026-12-23).** `maintenance on` restarts the
  controller. If that restart lands while the peer is still inside its
  post-resume hold, the maintenance member can win the election and own the WAN
  again at priority 1; the released peer has the higher priority but runs
  `nopreempt`, so nothing ever moved the WAN (lab, 86 s until the operator ran
  `maintenance off`). The owner now knows it is in maintenance (the rendered
  keepalived priority is `MAINTENANCE_PRIORITY`) and, once its peer has been
  alive, released and a plain backup (not superseded) for `HANDOFF_MS` = **5 s**,
  hands the WAN over exactly like a carrier-loss hand-over: WAN down first,
  then keepalived stops so the peer sees the priority-0 advert and takes the WAN
  through the normal released proof. It never raises the WAN. A maintenance
  member also never wins the no-owner election against a peer that is not itself
  held out. **Stated bound:** a `maintenance on` hands the WAN to a healthy peer
  within the peer's hold release (about 8 s after a resume) + 5 s + the VRRP
  election (about 3 s).
- **Notify hook blind (2026-12-23).** The no-owner bound above held only while
  the keepalived notify hook ran. With the hook unusable for 18-30 s (a
  stuck `flock`, a full `/run`, a changed mode) the member's `ha-inst.*` files
  stayed at BACKUP while keepalived was MASTER with both virtual addresses on the
  LAN: 34-35.5 s without an owner in 10 of 10 lab cycles (the lab loop had widened
  its own bound by the blind time and called them passes). The controller now
  reads the virtual addresses of the keepalived conf on the LAN device as a
  second witness every tick (`reconcile_with_vips`): all of them present = MASTER
  (unless a track script holds FAULT), none present cannot be MASTER, anything in
  between or an unreadable list leaves what the notify files say. Lab: such a
  cycle now costs the same as a plain one (see the r15 result).
- **WAN proof and take-back (2026-12-23).** A maintenance hand-off, a failover or a
  boot hands the WAN to a member whose physical path (cable, bridge port, a guard
  that is still in place, the ISP answering the shared MAC) cannot be tried while
  the other member owns the MAC: two MACs on one modem is the very thing the fence
  prevents. So it is proven afterwards: an owner without an IPv4 lease
  `WAN_PROOF_MS` = **45 s** after bringing the link up hands the WAN back by
  itself (same safe order as the carrier-loss hand-over: WAN down, keepalived
  stopped, restarted as a plain backup 10 s later) **if a healthy peer waits**,
  and tells that peer (`wan_fail=1` in HAF1, kept for 10 minutes) so the peer does
  not hand it over again. Without a peer to go to it keeps trying (no flapping).
  A stale lease of the previous ownership is flushed whenever the WAN goes down,
  so the proof is always a fresh lease. `patronus ha-sync maintenance on` on the
  owner now refuses (`--force` overrides) unless the peer is heard right now
  (`/run/patronus/ha-peer`, written by the controller, judged by its age), did not
  fail its own proof and does not claim the WAN. **Stated bound:** a peer whose WAN
  does not work returns the WAN to the maintenance member within 45 s + keepalived
  hand-over (about 10 s) + the lease (about 15 s); the household is without
  internet for that long (measured in the lab: 57 s, no overlap). What cannot be
  proven beforehand: the peer's physical WAN path. Three details that matter:
  the failed proof is remembered across a restart of the controller
  (`/run/patronus/ha-wan-fail`, wall-clock expiry), because `maintenance on|off`
  re-applies HA and restarts it; a member in maintenance that nevertheless owns
  the WAN (it was handed back to it: fence controller says owner, MASTER, READY,
  the VIPs present) serves the household, it does not hold services as a standby
  (found in the lab: owner, forwarding 0, 40 s more without internet);
  `maintenance off` on the *owner* is refused while the peer's WAN is known dead
  (the restart would give the WAN to it). `maintenance on` is also refused for a
  moment after the peer's resume (not heard for 3 s): ask again after a few
  seconds.
- **Controller restart race (2026-12-23).** `maintenance off` straight after
  `maintenance on` restarted the supervised controller twice in a row and once
  failed with `supervise-daemon: /usr/bin/patronus is already running`: OpenRC's
  supervise-daemon refuses a start while the supervisor named in
  `/run/supervise-patronus-ha-fence.pid` is alive, and a `stop` can return while it
  is still leaving. The init script now waits for that supervisor before the start
  and after the stop (15 s, then the stuck supervisor is taken down after its
  command line is checked).
- **Peer sync protocol.** UDP port 3781 on the sync link, every 100 ms:
  `HAF1 node seq gen phase master wan_down tag`, `tag` = truncated SHA-256 of
  the shared secret and the body. A message older than 600 ms proves nothing.

### Apply-managed fencing on Gentoo

Build with `USE="ha cli nftables"`. Keep the distribution keepalived unit
disabled. The HA applier starts `patronus-ha-fence` through OpenRC or systemd.
The controller lowers the WAN, installs both gates, binds the sync socket and
clears stale role state before starting keepalived. The normal boot apply
starts the supervisor, so do not separately enable a second copy at boot.

Select VRRP standby mode, disable preemption, configure conntrack sync and
put all protected VIPs on the gated LAN. Install a root-owned mode 0600
`/etc/patronus/ha-fence.site` on each member. This file contains privileged
shell hooks. Never accept its contents from a peer or a web request. Use
one key=value per line. Supply distinct node names, wan_dev, lan_dev,
wan_mac, lan_mac, secret (at least 32 random characters shared by the pair),
v4 and v6_ll for announcements, quiet_probe, wan_up_cmd, wan_down_cmd,
services_up and services_down. With pd_wanted=1 also set ready_pd.
Hooks must return promptly. Start the DHCP client separately from services
that depend on its lease. The quiet probe must succeed only after independent
observation of a silent WAN. Missing evidence blocks timeout promotion.

Apply derives listen and peer from the configured sync interface and peer.
It writes the generated file atomically with mode 0600. The render preview
omits credentials and hooks. The gated WAN is excluded from link tracking.
The service appliers require the supervisor, lease readiness, MASTER and
every VIP. To retire a managed binding, disable HA first. The WAN remains
fenced until an operator has verified the other member is offline and
explicitly restored single-router networking. A site requiring zero stale
frames also needs an independent switch or power fence.
