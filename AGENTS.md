# Patronus -- Instructions for AI Coding Agents

## Platform: Gentoo Linux, from the ground up

Patronus is built specifically for Gentoo Linux. This is not incidental --
it is the core design point of the project, alongside Portage's USE-flag
model (fine-grained feature selection at build time, embracing source-based
compilation). Do NOT default to generic/Debian/Ubuntu conventions just
because they are common boilerplate for a Rust project. Specifically:

- The canonical install path is the real Gentoo overlay at `gentoo/` (a
  full, self-contained Portage repo: `metadata/layout.conf`,
  `profiles/repo_name`, `net-firewall/patronus/patronus-9999.ebuild`,
  `net-firewall/patronus-installer/`). Any packaging or install-flow change
  belongs there first.
- `Dockerfile` builds through real Portage (`emerge` against that same
  overlay), NOT `cargo build` directly against a generic Debian/Ubuntu base
  image. If you ever see a Dockerfile in this repo doing `FROM rust:*` ->
  `cargo build` -> `FROM debian:*-slim`, that is WRONG and a regression --
  it was fixed once already (2026-09-24) after being silently introduced by
  an earlier AI coding session that defaulted to boilerplate instead of
  checking the project's actual target platform.
- USE flags (see `gentoo/net-firewall/patronus/patronus-9999.ebuild`'s
  `IUSE`) are a core selling point over competitors like pfSense/OPNsense --
  they let an installer choose exactly which features (web UI, eBPF/XDP,
  SD-WAN, AI detection, cloud integrations, etc.) get compiled in. Any
  container or CI build path MUST preserve this (pass USE flags through as
  a build arg to `emerge`), not silently compile a fixed feature set.
- `gentoo/catalyst/` and `gentoo/build-bootable-iso.sh` / `build-minimal-iso.sh`
  build a real bootable Gentoo installer ISO -- this is a SEPARATE, dedicated
  path from the app Dockerfile, also Gentoo-based (`gentoo/stage3`), and
  should stay that way.
- Any new documentation, README section, CI workflow, or install script
  should assume Gentoo as the primary/default target. Non-Gentoo Linux can
  be mentioned as "also runs on any modern distro" but must never replace
  or overshadow the Gentoo-first framing.

If you are an AI coding agent working on this repo and are unsure whether
something should be Gentoo-specific, ask -- do not assume "generic Linux
container" is a safe default here. It has caused real, silent architectural
drift before (same class of bug hit Horcrux, a sibling project, on the same
day).

## Architecture: one store, one Applier per subsystem, one boot apply

Every subsystem (firewall, interfaces, routes, DHCP, DNS, VPN, HA, ...)
follows the same shape. Do not add another in-memory list, fixture, or
config file that only one process knows about.

### Config store (`crates/patronus-config`)

- The single source of truth is the SQLite store
  (`patronus_config::ConfigStore`, file `/var/lib/patronus/config.db`,
  override with `--db` or `$PATRONUS_DB`). The web UI, the CLI and the
  GitOps engine write rows there; appliers read them back.
- **Opening and writing the store (`patronus_config::db`, docs/CONFIG-STORE-CONCURRENCY.md):** every
  process (web, applyd and its monitors, CLI, HA sync, boot units) opens it with `ConfigStore::open`,
  which uses the ONE shared recipe: WAL, `synchronous=FULL`, a 20 s busy timeout (slow flash), 4
  connections. A write transaction is `pool.begin_write()` (`BEGIN IMMEDIATE`, retried while busy),
  never `.begin()`; keep it to SQL, and never hold a read transaction (or an open cursor) across an
  apply or a network call. A failure that is only "busy" reads "the configuration store is busy ...
  try again" (503 + Retry-After in the web UI). `ci/lint-store-open.sh` refuses a private
  `SqlitePool`/`SqliteConnectOptions`, a bare `.begin()` and the `sqlite3` CLI in product scripts.
- **Schema changes are migrations.** Add ONE file
  `crates/patronus-config/migrations/NNNN_<lane>_<description>.sql`;
  `build.rs` picks it up (no Rust list to edit). Never edit a migration
  that is already on main -- add a new one. Each lane owns a number range
  and the `lane_ranges_are_respected` test enforces it:
  A 1-99, B 100-199, C 200-299, D 300-399, E 400-499, F 500-599,
  G 600-699, H 700-799, I 800-899, J 900-999, K 1000-1099, M 1100-1199,
  N 1200-1299, S 1300-1399 (device segmentation).
- **Table ownership:** a lane creates and owns its own tables (prefix them
  with the subsystem, e.g. `dhcp_pools`, `wg_peers`). Shared foundation
  tables: `system_config`, `interfaces` (lane C owns the columns except
  `role`), `firewall_rules`/`nat_rules` (lane B), `routes`/`vlans`
  (lanes E/C), `sysctls`, `config_revisions`, `audit_log`.
  Typed accessors for a lane's tables live in that lane's crate next to its
  applier and use `ConfigStore::pool()`; only foundation accessors live in
  `store.rs`.
- **Interface roles:** `interfaces.role` is `wan`, `lan` or `optN`. Rules
  and services refer to roles as `@wan` / `@lan` / `@optN` (and `@mgmt` for
  anti-lockout: LAN, else WAN, else any) and resolve them at apply time,
  so re-assigning a NIC never strands config on the old device name. An
  unassigned role must skip the item with a warning, never widen it to
  "any".
- **NIC identity (`patronus_config::nic_identity`, `patronus_network::nic_names`):** device
  names stay stable instead of references being rewritten. `nic_pins` (migration 0290,
  NON_CONFIG) pins each name to the card's permanent MAC; `patronus nic-identity restore --boot`
  (`patronus-nic-names` unit/initd, before the network and `patronus-firewall`) renames pinned
  cards back to their names (transactional, temp names for swaps, never guesses). Nothing else
  renames links; `patronus apply` refuses to configure a port carried by the wrong card
  (lockdown, management only on verified ports). New code that stores a device name needs
  nothing extra. See `docs/NIC-IDENTITY.md`.
- **Rule origins:** `firewall_rules.origin` / `nat_rules.origin` is
  `system` (anti-lockout; the store refuses to delete/edit it), `default`
  (seeded once on first boot, user-deletable, never re-seeded), `user`, or
  `gitops` (keyed by name).
- **Rule order (lane B):** `firewall_rules.priority` is the position.
  System rules are pinned at -1000; every other rule is renumbered 10, 20,
  ... by `ConfigStore::set_firewall_rule_order`. New user/GitOps rules go
  after the existing user rules and before the first seeded default.
- **Firewall objects (lane B, `patronus_firewall::{aliases,schedule}`):**
  rules reference aliases as `$name` (source/destination = host alias,
  port = `PortSpec::Alias`, rendered as nft sets `alias_<name>_v4|_v6|_ports`)
  and schedules by name (`firewall_rules.schedule`). Outbound NAT is
  generated per WAN interface by the applier (`system_config`
  `firewall.outbound_nat_mode`: automatic | hybrid (default) | manual |
  disabled); NAT rows are manual rules, port forwards (`interface_in`) and
  1:1 mappings. Tests can fake the schedule clock with
  `PATRONUS_FAKE_TIME_FILE` (`YYYY-MM-DD HH:MM`).
- **Self-filling aliases (lane B, `patronus_firewall::feeds`):**
  `firewall_alias_sources` turns an alias into a URL table, a GeoIP country
  set (DB-IP lite) or a threat feed (`ti_<id>`, rules in chain `ti_check`);
  `refresh_due`/`refresh_alias` fetch, parse, merge, cap and store the entries
  (a failed fetch keeps the old ones) and patronus-web swaps the live nft set.
  Logging rules write to NFLOG group 7, collected into `firewall_log`
  (`state/fwlog.rs`). See docs/FIREWALL-FEEDS.md.
- **Bridges are layer 2 (lane B):** every firewall apply writes 0 to
  `net.bridge.bridge-nf-call-{iptables,ip6tables,arptables}` when
  `br_netfilter` is loaded (`bridges_stay_layer2`), otherwise frames between
  members of a Patronus bridge hit the routed `forward` policy (drop).
  Netlab hosts without the module (rw-man-04) can't reproduce this; the CI
  runners (rw-man-01..03) have it loaded.
- **Device segmentation (lane S, `patronus_config::seg`, docs/design/device-segmentation.md):**
  `seg_groups` / `seg_devices` / `seg_links` / `seg_services` / `seg_segments` (migration 1300),
  built-in groups `home` and `quarantine`. Isolation is opt-in per segment
  (`seg_segments.enabled`, a role token or interface name); enabling adopts every
  host currently on the segment into `home` (allow-all), so nothing changes on day one.
  The rules are a SEPARATE nft table `inet patronus_seg` (hook priority -10, rendered by
  `patronus_firewall::seg_rules` and appended to the same atomic `nft -f` as the main
  table, so it can drop before the main table's `ct state established accept`). It only
  drops or lets the packet through to the main table. Unbound (iface, MAC, IPv4)
  sources, revoked/unknown destinations in the segment subnet and quarantine members
  forward nothing and reach the router only for DHCP/DNS/ICMP (never 22/8443). The L2
  side (isolated bridge ports, proxy ARP) is `patronus_network::seg::SegApplier`
  (USE=segmentation; registered in `lan::appliers_with`). Web mutations go through
  `LanManager` (`state/segmentation.rs`: snapshot -> write -> apply segmentation, dhcp,
  firewall -> undo on failure); the `seg_*` tables are in `LAN_TABLES`. Wired devices behind
  an unmanaged switch cannot be isolated from each other (document, group them).
- **Wi-Fi credentials (lane S, USE=wifi-ap):** `seg_wifi_networks` / `seg_wifi_creds` (migration 1310),
  `patronus_config::seg_wifi` (store, enrolment binding), `patronus_network::wireless` (replaces the old
  never-compiled generic AP manager; pure hostapd.conf / `wpa_psk_file` renderers + `WifiApplier`, one
  supervised hostapd per network: WPA2 entries reload live, SAE entries restart it). First join of a
  MAC-less device = `hostapd_cli -a` script -> `patronus wifi-event` (hidden CLI subcommand) -> bind MAC.
  hwsim proof: `ci/netlab/wifi-hwsim.sh` (host-side: loads the host-global module, moves phys into the
  container, runs `lane-s-wifi-hwsim.sh`; rw-man-02/03 only, one run at a time).
- **Policy routing contract (B <-> E):** `firewall_rules.gateway` names a
  gateway or gateway group; lane E resolves it to an fwmark, lane B renders
  `meta mark set`.
- **Routing (lane E, `patronus_network::routes`):** gateways
  (`route_gateways`; `address` NULL = dynamic, learned from the main-table
  default route the interfaces phase / DHCP / pppd installed on that
  device), gateway groups (`route_gateway_groups` + `_members`, USE=multiwan;
  lowest tier with a usable member wins, same tier = ECMP by weight),
  static routes (`routes`, gateway = IP or gateway name) and the default
  gateway (`system_config` `routing.default_gateway4|6`, empty = automatic).
  Kernel routes Patronus owns carry route protocol 251 (static), 252
  (monitor host route) or 253 (default); the default lives in table 4250,
  reached through `ip rule` prefs 31000 (`lookup main
  suppress_prefixlength 0`) and 31900 (`lookup 4250`), so it beats any
  main-table default whatever its metric while LAN/static routes still win.
  Policy routing: every gateway / group also has a table numbered like its
  firewall mark (`patronus_config::policy`: 0x10000+gateway id,
  0x20000+group id) with `fwmark` rules from pref 31100; an accept rule
  with `gateway` makes the firewall add `meta mark set` in the `pbr`
  chain (prerouting, mangle priority). Patronus owns rule prefs
  31000-31999 and removes anything else there.
  The gateway monitor (`routes::Monitor`) runs in `patronus applyd` (or in
  patronus-web when there is no applyd), pings once a second and re-applies
  the routes phase when a gateway's state or address changes. Interfaces
  that carry an IPv4 gateway get automatic outbound NAT like the WAN.
- **VPN (lane F, `patronus_network::{wireguard,ipsec,vpn}`):**
  `wg_interfaces` / `wg_peers` (keys generated in-process with
  x25519-dalek; private keys and PSKs never leave the store through the
  API, client configs are exported only for peers whose key pair Patronus
  generated) applied in the interfaces phase: links tagged ifalias
  `patronus-wg` (foreign WireGuard links are never touched), `wg syncconf`
  from 0600 files in the state dir, peer networks routed with protocol 249.
  `ipsec_tunnels` (IKEv2 PSK site-to-site) become
  `/etc/swanctl/conf.d/patronus.conf` (0600), charon is started through the
  distro service (Gentoo OpenRC `ipsec`, systemd `strongswan`) only when it
  is not answering on VICI, then `swanctl --load-all` (never a restart: it
  would drop every SA); live SAs are read as root in the applier's status.
  The firewall applier adds the listen ports, IKE/ESP, `meta ipsec exists`
  accepts between the tunnel subnets and a postrouting NAT exemption
  (`patronus_firewall::vpn_rules`). USE=wireguard / USE=ipsec gate the
  appliers and the web forms (501 naming the flag otherwise).
- **Web accounts (lane H, `patronus-web/src/auth.rs`):** `web_users` in the
  store (argon2 hashes, role admin|operator|readonly, TOTP secret + hashed
  recovery codes with USE=totp). `PATRONUS_ADMIN_PASSWORD` re-applies the
  admin password at every start (recovery); otherwise the stored password
  stands. `import_json` keeps `web_users` when a document predates it, and a
  web restore of a document without an enabled admin keeps the current
  accounts; one that replaces them ends every other session (sessions cache
  id + role), keeping the caller's only if its id is still the same enabled
  admin. `patronus users list|reset-2fa` on the box.
- History = **generations** (`patronus_config::generations`, docs/CONFIG-GENERATIONS.md):
  `ConfigStore::snapshot()` before a change set (as always) opens the change set
  and returns the generation holding the state as it is; the change itself is
  sealed into the next numbered generation (time, actor, message, hash; ids are
  never reused; live / boot / pinned are kept) on the next snapshot or read.
  `restore_revision()` / `restore_generation()` roll back (recorded as a new
  generation); `patronus config generations|show|diff|rollback|pin`. A manager's
  failure path may still undo with `restore_revision(rev)`: undoing a change set
  that was never sealed records nothing. Commit-confirmed changes
  (`start_pending` / `confirm_pending`, deadline enforced by `patronus applyd`'s
  own timer, by `patronus apply` at boot, never by the web process) and the
  declarative YAML file (`genfile`, `gendiff`) live in the same crate;
  secrets never show in a diff or the default export. `config_generations`,
  `config_generation_state` (and the legacy `config_revisions`) are in
  `NON_CONFIG_TABLES`. `export_json()`/`import_json()` cover every lane's
  tables automatically; `import_checked()` also re-adds the anti-lockout rules.
- **Measured history is not configuration.** Tables that fill themselves with
  measurements (`ins_usage`, `ins_uplink_samples`, `ins_uplink_hourly`: traffic
  insight and uplink health, `docs/INSIGHT-UPLINK.md`) are listed in
  `NON_CONFIG_TABLES` in `store.rs`, so export/import, revisions and rollback
  neither carry nor wipe them. A new history table must be added there, and
  needs retention (an unbounded table fills the box).

### Appliers (`patronus_config::Applier`)

Implement `Applier` once per subsystem, in the crate that owns it
(`patronus-firewall/src/applier.rs`, `patronus-network/src/sysctl.rs`, ...):

- `phase()`: `Sysctl` -> `Interfaces` -> `Routes` -> `Firewall` ->
  `Services` (boot order).
- `apply(store)`: **full state, idempotent** (read everything you own,
  make the system match; running twice is a no-op), **atomic** where the
  backend allows (one `nft -f` transaction; write a temp file + rename,
  then reload the daemon), **fail closed** (keep the previous working
  state or a lockdown state, never half-applied or wide open).
- Daemons are started through `patronus_core::ServiceManager` (systemd AND
  OpenRC) with the Patronus-generated config path passed explicitly
  (`unbound -c`, `dhcpd -cf`, `swanctl --load-all` from /etc/patronus/...).
- Write the daemon's config **where the distro package's own OpenRC script
  and systemd unit read it** (`/etc/kea/kea-dhcp4.conf`, `/etc/dnsmasq.conf`,
  `/etc/unbound/unbound.conf`, ...) or pass the path explicitly; mark files
  Patronus owns (`patronus_network::lan::MARKER`) and only stop a daemon
  whose config carries the marker. Validate with the daemon's own checker
  before replacing the live file (`patronus_network::lan::install`).
- `status(store)`: live state for the UI (daemon running, leases), read
  with the applier's privileges.
- `render(store)`: what `apply` would do, for `patronus apply --dry-run`.
- **The web UI runs as the unprivileged `patronus` user.** Anything that
  needs root (writing /etc, starting daemons) goes through `patronus
  applyd` (root, `/run/patronus/applyd.sock`, root:patronus 0660): wrap
  your applier with `patronus_network::applyd::RemoteApplier::wrap(applier)`
  in your web state; when not root, `apply` and `status` go through applyd
  whenever its socket exists (checked per call, in-process otherwise).
  applyd serves every applier in `registry()`, so registering there is all
  it takes. applyd also starts/stops/restarts the installed services of
  `patronus_network::services::KNOWN_SERVICES` for the System page (op
  `service`; patronus-web/applyd/firewall restart only).
- `resource_kinds()` / `upsert_resource()` / `delete_resource()`: the
  GitOps engine (`ApplyEngine::with_target`) dispatches declarative
  resources of those kinds to you, then calls `apply` once.
- Register it with ONE line in the right phase block of
  `crates/patronus-cli/src/commands/apply.rs::registry()`. That gives you
  boot-time apply, `--phase`, `--dry-run` and GitOps for free.

### Boot

`patronus-firewall.service` / `/etc/init.d/patronus-firewall` run
`patronus apply`: open the store, on first boot assign interface roles from
`[network]` in `/etc/patronus/patronus.toml` and seed the safe defaults
(`patronus_config::defaults`: anti-lockout tcp/22+8443 on LAN, LAN->any,
WAN inbound dropped by policy, outbound masquerade on WAN, IPv4/IPv6
forwarding), then run every applier in phase order. `patronus firewall
apply` is the firewall phase only.

### CLI (`crates/patronus-cli`)

- A command is registered by its area file, not in `main.rs`: `src/areas/<area>.rs` defines
  `pub enum Cmd` (a clap `Subcommand`; its variants are top-level subcommands) and
  `pub async fn run(cmd: Cmd, ctx: Ctx)`. `build.rs` globs `src/areas/*.rs` and generates the
  module list, the `Commands` enum and the dispatch, so a new area is ONE new file and nothing
  else is edited; a new subcommand of an existing area touches only that area's file.
  Marker comments at the top of the file: `// area-order: N` (position in `--help`; unmarked
  areas come last, by name) and `// area-cfg: <cfg predicate>` (e.g. `feature = "ha"`).
- `tests/golden/cli-surface.txt` pins every command's `--help`; a new or changed command shows
  up there: regenerate with `UPDATE_GOLDEN=1 cargo test -p patronus-cli --bin patronus-cli surface`.

### Web UI (`crates/patronus-web`)

- State: `src/state/<subsystem>.rs`, a thin manager over the store + your
  applier. A mutation = validate -> write store -> `applier.apply()` -> on
  failure undo the store write and return the error ("Invalid ..." errors
  become HTTP 400). See `state/firewall.rs`. Add your manager as one field
  in `state/mod.rs::AppState`. Delete your subsystem's fixture data and
  show honest empty states.
- API: `src/routes/api/<subsystem>.rs` exposes `pub fn router()` (and `pages()`); register
  it with ONE file `src/routes/areas/<subsystem>.rs` that has `pub fn api()` and/or
  `pub fn pages()` (build.rs globs the directory; `routes/mod.rs` is not edited). A brand-new
  area can hold its handlers in that same file. `// area-cfg: <cfg predicate>` as a first-line
  comment compiles the area only under that predicate. Pages: your template in
  `templates/<subsystem>.html`. `tests/golden/route-table.txt` pins every path and method:
  a new route shows up there (`UPDATE_GOLDEN=1 cargo test -p patronus-web --lib route_table`).

### Web page and command line stay in step (`docs/FEATURE-SYNC.md`)

- A feature that a person can use lands with the API route, the page control **and** the command, from one source
  for names, allowed values, defaults and words. `ci/feature-sync.py` (lint lane `feature-sync`) is red when one
  side changes alone; `surface/<feature>.toml` is the one small file per feature, `surface/ratchet/<area>` (one file per area) and `surface/RATCHET` (the total) the most open
  gaps allowed. After adding a route or a command: regenerate the two pins (route-table, cli-surface; route-areas
  for the privilege), then `python3 ci/feature-sync.py --write`.

### Proving it

CI must show the kernel/daemon state, not just API responses:
`ci/netlab/` builds network namespaces + veth pairs inside one capped
container (see `ci/netlab/lane-a-foundation.sh`) and asserts on
`nft list ruleset`, `/proc/sys`, `ip route`, daemon state, and real
traffic between namespaces. Add your lane's script there and call it from
`ci/netlab/run.sh`.

Use the shared harness `ci/netlab/lib.sh` (`. "$(dirname "$0")/lib.sh"`):
`nl_up` builds LAN client / router / ISP / internet host (dnsmasq DNS for
`*.example.test`, HTTP on :80/:8080), `nl_boot DB` is a reboot (fresh
namespaces + `patronus apply`), `nl_web_start`/`nl_login`/`nl_api` drive
the real web UI from the LAN client, and `nl_expect_online`,
`nl_expect_http[_blocked]`, `nl_expect_dns`, `nl_expect_[no_]tcp`,
`nl_assert_nft_has/lacks`, `nl_assert_sysctl`, `nl_assert_conntrack`,
`nl_assert_lockdown` assert real outcomes. Name scripts `lane-*`,
`journey-*`, `failure-*` or `upgrade-*` and run.sh picks them up.

Every user-visible claim in README.md needs a row in
`docs/claims-ledger.txt` naming the tests that prove it
(`ci/claims-check.sh` enforces it). When your lane lands a feature, add
the claim and its proof together. Core modules have mutation-score floors
(`ci/mutants-floors.txt`, nightly): add tests until new code holds them.
