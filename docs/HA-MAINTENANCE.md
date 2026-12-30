# HA maintenance mode and configuration sync (lane G)

Code: `crates/patronus-network/src/ha.rs` (VRRP, settings), `ha_maint.rs` (the hand-off procedure),
`crates/patronus-web/src/state/ha_maint.rs` (wiring), netlab `ci/netlab/ha-services-test.sh` (claim C89).

## Maintenance mode is a confirmed hand-off

`POST /api/ha/maintenance {"enabled": true, "force": false}`:

1. **Peer check.** The peer is watched for `ha.peer_check_secs` (default 4 s). It must prove it is alive:
   VRRP adverts keep arriving (this node is BACKUP), or the conntrackd sync channel receives packets
   (state sync on), or - unicast peer, this node MASTER - the peer's web port answers. With state sync on,
   a silent sync channel is a refusal too (established connections would be cut). If nothing can be
   proven the answer is HTTP 400 with the reasons; `force: true` skips the check and the wait.
2. **Lower the priority** (`ha.maintenance`, advertised priority 1).
3. **Wait** up to `ha.handoff_timeout` (default 60 s) until this node is BACKUP and carries none of the
   carp virtual IPs. Progress: `GET /api/ha/maintenance` (phase, virtual IPs left, message), the banner on
   the HA page, and `ha_maintenance` events in the event log. On timeout the priority is put back and
   the answer is an error: no half hand-over is left behind.
4. `{"enabled": false}` restores the priority and waits (`ha.rejoin_timeout`, default 300 s) until the node
   is serving again and its peer is visible.

## Automatic maintenance

With `ha.auto_maintenance` on (default), these actions on an HA node enter maintenance first
(refused with HTTP 409 and the reasons when the peer is not healthy; `?force=true` overrides):
firmware install, package update (`updates/apply`), reboot, shutdown.
After a reboot or firmware install the node comes back with `ha.maintenance_auto` set and leaves
maintenance by itself once healthy (at web start); after a package update the job's end triggers it. If the
action itself fails the node leaves maintenance at once.

## Settings (typed, `ha.*` in the store, API `PUT /api/ha/settings`, HA page)

| key | default | range |
| --- | --- | --- |
| `ha.auto_maintenance` | on | |
| `ha.handoff_timeout` | 60 | 5-3600 s |
| `ha.peer_check_secs` | 4 | 2-60 s |
| `ha.rejoin_timeout` | 300 | 10-3600 s |

keepalived writes its counters to `/run/patronus/keepalived.stats` (SIGUSR2); `conntrackd -s network` gives the sync counters.
Note: a peer configured with `nopreempt` does not take over from a MASTER that merely lowers its priority;
use preemption on HA pairs that use maintenance mode (the default).

## Configuration sync (phase 2, claim C88)

One node is the **source** (`ha.cfgsync.push`), the other the **target** (`ha.cfgsync.accept`); a node is
never both. The source looks every `ha.cfgsync.check_secs` (default 20 s) whether the switched-on
sections changed and pushes them to `POST /api/ha/sync/receive` on the target.

- **Sections** (one switch each, `ha.cfgsync.section.<name>`, all on by default): `firewall` (rules + the
  `firewall.*` settings), `aliases`, `schedules`, `nat`, `dhcp`, `dns`, `vpn` (WireGuard, IPsec, OpenVPN, L2TP).
  Interfaces, addresses, accounts, API keys, TLS and the `ha.*` keys are never sent. Interface device names in the rows
  travel as roles (`@wan`, `@lan`, `@opt1`) so the target resolves them on its own devices.
- **Transport.** curl over HTTPS to `ha.cfgsync.peer_url` (default `https://<ha.peer>`), the target's TLS public key
  pinned (`ha.cfgsync.peer_pin`, `sha256//...`, shown on the target's HA page): the API key
  (`ha.cfgsync.api_key`, an *operator* key made on the target, write-only in the API) is never sent to a server whose key
  does not match. Key and body go to curl on stdin, never on a command line.
- **Target.** Merges the sections into its own configuration, applies it through the normal appliers
  (`SystemManager::restore`: a revision "HA sync from <source>" is kept, the previous configuration is put back and
  re-applied when an applier refuses) and answers with the result. An unchanged push is acknowledged without
  applying anything.
- **Reporting.** Every push / receive is a row in `ha_sync_history` (measured data: not exported, pruned to
  `ha.cfgsync.history_keep` rows) and an `ha_sync` event. The source's HA page shows the last failure with the target's
  own reason; a failed push is retried after `ha.cfgsync.retry_secs`.
- **Not synced yet** (pfSense/OPNsense do): users and groups, authentication servers, certificates, traffic shaper,
  captive portal, wake-on-LAN, static routes, virtual IPs.

Typed settings: `ha.cfgsync.{push,accept,peer_url,peer_pin,api_key,check_secs (5-3600),retry_secs (10-3600),timeout_secs (5-600),history_keep (10-10000)}`.

## Passive standby (`ha.standby`)

`ha.standby` is a typed setting of the HA member (`off`, the default, or `passive`; `PUT /api/ha/settings`, the
HA page, `patronus ha sync standby passive|off`). A **passive** node is an HA member that *receives* the synchronised
configuration (the normal receive path: stored atomically, revision kept, every applier run) but serves nothing to
clients and can never take over by accident. It is the mode the second router of a pair runs first; VRRP-driven
takeover later leaves the mode and lets the same appliers run.

- **What is held** (`patronus_network::ha_standby::HELD`): DHCP (and router advertisements), DNS, DDNS, Kea DDNS,
  WireGuard, IPsec, OpenVPN, L2TP, UPnP, IGMP proxy, mDNS repeater, UDP broadcast relay, dynamic routing (FRR), the
  guest network, reverse proxy and web proxy, the SD-WAN edge agent, Wi-Fi access points, NAT64, VRRP/keepalived and
  connection-state sync, and **IP forwarding** (`net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` are written 0
  whatever the sysctls table says). The firewall, interfaces, routes, NTP, SSH, syslog and monitoring keep running: the
  node stays manageable and protected.
- **How.** Every held applier is wrapped (`Held`, in `lan::appliers_with()` and `vpn_appliers()`, so `patronus apply`,
  `applyd` and the web UI all get it). While passive the inner applier is run against an *empty configuration* (a
  store with all migrations and no rows), so each applier takes its own, tested "nothing configured" path: the daemon
  is stopped and disabled, its config file goes idle (dnsmasq: `port=0`, no DHCP), the interfaces Patronus created are
  removed (WireGuard). The real store is never touched, so leaving passive applies the received configuration
  unchanged. Exceptions where the empty path would start or restart something, and the explicit handling: the DNS mode
  defaults to `auto` (starts Unbound when installed), so the empty configuration carries `dns.mode=disabled`; FRR's
  empty path restarts the daemon without a routing protocol, so FRR is stopped explicitly before. Unit tests prove per
  applier that the daemon is stopped and nothing is started (`ha_standby::tests`). The periodic DDNS refresh of
  `patronus applyd` and the Wi-Fi channel service do nothing while passive. A report line starting
  `held (HA passive standby)` shows it in `patronus apply`; `render` says the same.
- **Leaving.** `PUT /api/ha/settings {"standby":"off"}` (or the HA page, or `patronus ha sync standby off`): forwarding
  and every held subsystem are applied at once from the stored configuration. Entering is the same call with `passive`;
  both are undone and refused with the reason when an applier rejects them.
- **Rules.** `passive` is refused together with `ha.cfgsync.push` (a passive member is never a sync source: switch the
  source role off first; the sync settings refuse `push` on a passive node). Virtual IPs and HA itself can be
  configured while passive: they are *held* (stay configured, keepalived is not run), not refused.
- **Member-specific, never synced.** Interfaces and addresses, the host name, `ssh.*`, accounts, TLS and every `ha.*`
  key (including `ha.standby`) are never exported by a source and a push naming them is refused by the target
  (`hasync` unit tests).


### Headless setup: `patronus ha sync`

Root CLI over the same typed functions as the API (same validation and refusals, store revisions):

| command | does |
| --- | --- |
| `status [--json]` | sync settings (never the key), this node's TLS pin, last push / receive, standby mode |
| `accept on\|off`, `standby passive\|off` | target side (standby applies at once) |
| `make-key [--name ha-sync]` | creates an operator API key like `POST /api/system/api-keys`; prints the token once, alone on stdout |
| `peer --url https://IP --pin sha256//... --key-stdin` | source side; the key is read from stdin, never argv |
| `push on\|off` | source role |
| `push-now [--dry-run]` | one push through the web pusher's code (`state::ha_sync::push_store`); `--dry-run` prints peer, sections and hash |

Example: on the target `KEY=$(patronus ha sync make-key); patronus ha sync accept on; patronus ha sync standby passive;
patronus ha sync status --json` (read `own_pin`); on the source `echo "$KEY" | patronus ha sync peer --url https://B
--pin sha256//... --key-stdin; patronus ha sync push on`.

### Sync v2: the whole configuration, a generation, a self-test of the standby (off by default)

Switch: `ha.cfgsync.v2` on BOTH nodes (HA page, "Whole configuration"; the API field `v2` of `PUT /api/ha/sync/settings`).
Off (the default) nothing changes: the section sync above runs as before, and a node with v2 off refuses a v2 document
(`409 v2_off`).

- **Whole configuration.** Every table travels except the per-node ones (`patronus_config::hasync_v2::LOCAL_TABLES` and
  `is_local_key`: interfaces, addresses, VLANs, bonds, bridges, PPPoE and Wi-Fi client links, web users, API keys, `ha_vips`,
  every `ha.*` / `ssh.*` / `web.*` / `setup.*` / `nic.*` / `node.*` key, host name, time zone, update bookkeeping). A table
  added later travels by itself; add a per-node table or key to that list instead. Interface columns travel as roles
  (`@wan`, `@opt1`); a role the receiver has no interface for is refused with the list (`422 roles_missing`, nothing changed).
  Rules the product writes itself (the anti-lockout rule) are not checked.
- **Generation and hash.** The source numbers the configuration (it only moves when the hash moves); the receiver stores
  the applied generation and hash and refuses an older generation (`409 generation_old`).
- **Schema window.** This build speaks schema 2 and still accepts 1 (N works with N+1). A newer schema is refused with
  `409 schema_too_new` and the sentence "update this node first"; the source then shows "paused", asks again every 120 s and
  writes one history line. Nothing is applied half way.
- **Self-test of the standby** after every apply and every 60 s (`GET /api/ha/sync/selftest`, `POST` to run it now): the
  node's own configuration hash equals the applied one, schema, store writable, disk free on `/` and `/var/lib/patronus`
  (200 MB, `PATRONUS_SELFTEST_MIN_FREE_MB`), firewall table (informational). The HA page shows generation, hash match, result and
  time in the browser's time zone; the source shows the peer's report next to its own.
- Netlab: `ci/netlab/ha-sync-v2-test.sh` (openrc and systemd).


### Restarting the identity unit on the active router

An update restarts `patronus-ha-identity` on the active router too. While keepalived (its main process and its VRRP child, both the
program `keepalived`, the child a child of the main one) runs, the unit loads its new rules with the old `master` set in the same nft
transaction and leaves the gate's `want` alone: the router stays the master. Without a running keepalived (boot, crash, `kill -9` of
everything, a pid file left over, a recycled pid) the unit starts as BACKUP with the gate closed. `ci/netlab/ha-units-test.sh` runs
both cases, and the stale-pid cases, under OpenRC and systemd.

## Moving a pair from the v1 fence controller to HA v2

**Stop until the conversion is published.** A package version that cannot convert a running v1 pair refuses to be installed over one
(`pkg_pretend`: HA on, `/etc/patronus/ha-fence.site` present, `ha.v2` not on): the message says to wait for the converting version or to
switch the failover off on both members first. `PATRONUS_ALLOW_V1_UPDATE=1 emerge ...` overrides it. Without the stop, both members of
a lab pair ended the update without an owner of the internet line. `ci/test-ha-v1-stop.sh` runs the real function against fixture stores.

The package update does it (`pkg_postinst` runs `patronus-cli ha-sync migrate-v2` on every member). It derives the gate keys
(`ha.gate`, `ha.gate.shared_mac`, `ha.gate.secret`, `ha.gate.peer_node`) from the fence site file `/etc/patronus/ha-fence.site`
and the peer status the v1 controller writes (`/run/patronus/ha-peer`), saves the old value of every key it touches under
`ha.v1_backup.*`, and switches `ha.v2` on. Nothing of v1 is deleted. It does nothing when HA is off or `ha.v2` is already set.

* `patronus ha sync migrate-v2 --dry-run` shows what would be set (the secret is never printed).
* A v1 pair keeps one VRID per address family (the old failover's virtual-router link-local belongs to the IPv6 one); v2 has one shared
  identity and refuses that (`all virtual IPs must be on one interface with one VRID`). The migration puts every enabled carp virtual IP on
  the VRID of the first IPv4 one and saves the old VRIDs under `ha.v1_backup.vips` (`--revert` puts them back). Virtual IPs on different
  interfaces are an error that changes nothing and names them: move them to one interface first. Measured on a live lab pair (VRID 51/52):
  without this step the update left both members BACKUP and the WAN down on both.
* A member whose peer node name is not known (the v1 controller was not running) stays on v1 and the message says so; pass
  `--peer-node NAME` or start the pair on v1 first.
* `patronus ha sync migrate-v2 --revert` puts every key back and sets `ha.v2=0`. It is refused once v2 has been applied on that member
  (`ha.v2.used_at`): after that the way back is the previous package.
* Update the standby first and the active member second; v1 and v2 members do not take part in one VRRP group.

Tested by `ci/netlab/lane-g-ha-migrate.sh` (real binary, real store).
