<p align="center">
  <img src="branding/patronus-logo-official.png" alt="Patronus" width="260">
</p>

# Patronus

**An open-source firewall/router for Gentoo Linux, with an SD-WAN dashboard.**

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Platform: Gentoo](https://img.shields.io/badge/Platform-Gentoo-purple.svg)](https://www.gentoo.org/)

**Website and docs: [patronus.errant.solutions](https://patronus.errant.solutions)**

**Support the project:** Patronus is free and stays free. If it saves you time, you can leave a one-time tip, a monthly sponsorship or a crypto donation at [errant.solutions/support/patronus](https://errant.solutions/support/patronus/), or sponsor on [GitHub Sponsors](https://github.com/sponsors/CanuteTheGreat).

Patronus is built for Gentoo first: it ships as an ebuild in this
repository's own overlay (`gentoo/net-firewall/patronus/`), with USE flags
selecting what is compiled in (see [AGENTS.md](AGENTS.md)). It is written in
Rust and enforces its firewall with the kernel's nftables.

**Paid support plans** for businesses come with the stable 1.0 release; none are on sale before that, and until then help is by the public ways on the [support page](https://errant.solutions/support/#plans) and the issue tracker. A paid stable update channel is **planned after a stable 1.0** (the free channel stays complete).

Patronus is under active development. This README only states what the
product does today, and **every claim below is proven by a test that runs in
CI** -- the `[Cn]` marker after a claim is its row in
[docs/claims-ledger.txt](docs/claims-ledger.txt), which names the tests.
`ci/claims-check.sh` fails the build if a claim loses its proof. Features
that are not finished are listed separately under
[Being built](#being-built), without claims.

**[Roadmap to 1.0 (live checklist)](docs/ROADMAP.md)** | **[Installing from the ISO](docs/ISO-INSTALL.md)**

**[Versions, updates and rollback](docs/UPDATE-POLICY.md)** | **[Privacy: what a device sends out](docs/PRIVACY.md)** | **[Open-source licenses](docs/OPEN-SOURCE-LICENSES.md)** | **[Changelog](CHANGELOG.md)**

---

## What works today

### Router and firewall

- A fresh install routes: the first boot turns on forwarding, NATs the LAN
  out of the WAN, and a LAN client is online (ping, DNS, HTTP). [C1]
- The default ruleset is safe: drop policies, SSH and the web UI reachable
  from the LAN only (an anti-lockout rule that cannot be deleted), nothing
  accepted from the WAN. [C2]
- Filter and NAT rules added in the web UI / API are enforced by the kernel
  at once, and deleting a rule lifts it. [C3]
- Rule fields are validated before they reach nftables; ruleset-injection
  attempts are rejected. [C11]
- The Firewall page adds, edits, deletes, enables and reorders rules
  (accept, drop, or reject with a TCP reset; optional logging; per
  interface or role). Rules are evaluated in the order shown and the
  anti-lockout rule always stays first. [C15]
- IPv6: rules with IPv6 addresses match IPv6 traffic only, and IPv6 is
  routed, not NATed. [C16]
- Host and port aliases are nftables sets: rules use them as `$name`, and
  editing an alias changes what is blocked or allowed at once, without
  reloading the ruleset. [C17]
- URL-table aliases (like pfSense's "URL Table"): an alias whose addresses (or
  ports) come from a list on a web server, refreshed on a schedule you set,
  capped in size; a failed download keeps the previous list and the alias shows
  why. [C56]
- GeoIP blocking: a country-set alias holds every address range of the
  countries you pick (free DB-IP "country lite" database, downloaded monthly);
  use it as a source or destination in any rule. [C57]
- Threat-intelligence feeds (Spamhaus DROP/EDROP, FireHOL level 1, abuse.ch or a
  feed of your own): enabled feeds are refreshed, capped, and their addresses
  are dropped ahead of your rules; private ranges a feed lists are never
  blocked and an `ti_allow` alias exempts hosts. [C58]
- Firewall log viewer: packets that a logging rule (or a threat feed, or the
  default policy) drops or accepts are recorded with the rule that caught them;
  search by rule, action, address, port, interface or text, follow it live. [C59]
- Schedules: a rule can be limited to days and hours; it switches on and
  off on time, and after a reboot. [C18]
- Port forwards (protocol + external port to an internal host and port)
  let in exactly the forwarded traffic; NAT reflection lets LAN clients use
  the WAN address. [C19]
- Outbound NAT is automatic (every WAN interface), hybrid, manual or off,
  and 1:1 NAT maps an external address to an internal host both ways.
  [C20]

- Floating rules and interface groups: a firewall or NAT rule can name several
  interfaces at once (`@lan,@wan,eth3`), a direction (in, out or either side of
  the packet) and named interface groups (`@group:trusted`, edited on the API and
  in GitOps); they are rendered as nftables sets, a role nobody holds never widens
  a rule to every interface, and a group in use cannot be deleted. [C1911]

### Interfaces

- The Interfaces page assigns roles and addresses: static IPv4/IPv6, a DHCP
  WAN (dhcpcd, or busybox udhcpc), a PPPoE WAN, MTU and MAC. Changes reach
  the kernel at once, and a change that would cut off your own admin
  session is refused. [C21]
- VLANs (802.1Q and QinQ), bonds and bridges created on the Interfaces page
  exist in the kernel and carry traffic; an active-backup bond fails over
  when a member's link goes down; deleting one removes it. [C22]
- Interface configuration survives a reboot (`patronus apply` rebuilds it),
  and applying again changes nothing. [C23]

### Routing and multi-WAN

- The Routing page manages gateways (a fixed address, or dynamic: whatever
  the DHCP/PPPoE/static WAN currently uses) and monitors each one with a
  ping a second, showing online, packet loss, high latency or down. [C28]
- A gateway group (USE=multiwan) set as the default gateway fails over: when
  the tier-1 gateway stops answering, traffic moves to the next tier within
  seconds and comes back when it recovers; gateways in the same tier share
  the traffic (load balancing), and every uplink with a gateway gets
  outbound NAT. [C29]
- A Wi-Fi network can be an uplink (USE=wifi-client, e.g. the backup line of
  a satellite or mobile router's own Wi-Fi): wpa_supplicant joins it, the
  device gets its address by DHCP like a wired WAN, and as the lower tier of a
  gateway group it carries the traffic (with outbound NAT) when the wired WAN
  goes down and hands it back when the wired WAN returns; it reconnects by
  itself after a reboot, an iwd on the same radio is stopped first, and the
  status says in words why it is not connected (e.g. a wrong passphrase).
  Proven on the simulated radios of mac80211_hwsim, not on real radio
  hardware. [C85]
- Static routes go via an IP address or a named gateway, and all routing
  configuration survives a reboot (`patronus apply` rebuilds it; applying
  again changes nothing). [C30]
- Reply routing for the second internet line (pfSense/OPNsense "reply-to"): a
  connection that comes in on one uplink (a port forward, or a service on the
  router itself) is answered out of that same uplink even while another uplink
  carries the default route, in IPv4 and IPv6, following a gateway that changes
  address; on by default for every uplink, with a switch per interface. [C1910]
- Policy routing: a firewall pass rule can name a gateway or group, and the
  traffic it matches leaves through that uplink while everything else
  follows the default gateway. [C31]

### VPN

- WireGuard (USE=wireguard): the VPN page creates tunnels (key pair
  generated by Patronus, UDP port opened on the firewall) and peers; a
  road-warrior peer gets its own generated keys and its client config /
  QR code is downloaded from the page; a remote client with that config
  reaches the LAN through the tunnel, and tunnels come back after a reboot.
  [C32]
- IPsec (USE=ipsec): IKEv2 site-to-site tunnels with a pre-shared key, run
  by strongSwan (swanctl, started through OpenRC or systemd); traffic flows
  both ways between the two LANs without being NATed, live SA state shows
  on the page, and tunnels come back after a reboot. [C33]
- IPsec road warriors (USE=ipsec): an IKEv2 remote-access profile hands out
  addresses from a pool; users log in with a password (EAP-MSCHAPv2) or with
  a client certificate Patronus issues from its own CA (deleting the user
  revokes it). The page exports a ready-made setup file per user: iOS / macOS
  `.mobileconfig`, Android strongSwan `.sswan`, a Windows PowerShell script
  or the `.p12`. [C60]

### LAN services (DHCP, DNS, NTP)

- The DHCP page serves IPv4 pools with static mappings, DHCPv6 pools,
  IPv6 router advertisements and DHCP relay -- with Kea + radvd (USE=kea) or
  dnsmasq -- writing the config files those Gentoo packages read and
  starting them through OpenRC or systemd; clients get leases from the pool
  or their static mapping, and the lease table shows the server's real
  leases. [C24]
- The DNS page runs Unbound as the LAN resolver (or dnsmasq as a forwarder)
  with host overrides, domain overrides and a DNS block list (manual
  entries plus downloaded hosts/domain lists); LAN clients resolve the
  overrides and blocked names come back NXDOMAIN. [C25]
- The DNS page also carries a catalog of free filter lists (StevenBlack, OISD,
  Hagezi, Phishing Army, URLhaus and more, each with its licence), loaded as
  Unbound RPZ zones with scheduled refresh, per-list status and blocked-answer
  counts, an allow list (name, wildcard, regular expression) and a query log
  with Block and Allow buttons; routers with little RAM get the same lists as
  dnsmasq entries, capped by the board (docs/DNS-FILTERING.md). [C1204]
- Per-group DNS filtering: a policy chooses which lists filter a device (none, standard = the global selection and the
  default, strict, or your own), a device's policy beats its group's, every list is loaded once however many policies use
  it, and a client is followed across DHCP leases and IPv6 addresses without restarting Unbound; the page has a "test this
  device" lookup that names the list that blocked a name; the dnsmasq router tier filters for everyone and says so
  (docs/DNS-FILTERING.md, "Per-group filtering"). [C1385]
- The NTP page serves time to the LAN with chrony; dynamic DNS publishes
  the WAN address to a provider and re-checks it every 5 minutes. [C26]
- Inbound access survives a failover to a backup line behind carrier-grade
  NAT: the router keeps an outgoing WireGuard tunnel to a relay host with a
  public address, the relay forwards the chosen ports (the road-warrior VPN,
  port forwards) through it, and dynamic DNS follows the active WAN and
  publishes the relay while no WAN has a public IPv4 (never a private
  address). The relay's wg-quick configuration is generated by the router.
  [C1590] (docs/INBOUND-RELAY.md)
- The NTP server has an access list (extra allow and deny addresses or
  blocks, an explicit-only mode, rate limiting) and can use a GPS receiver,
  with an optional PPS pulse, read through gpsd as its own reference clock
  (USE=gps); a missing PPS device falls back to the GPS time instead of
  stopping chrony. Every value is a setting in the configuration, the API and
  the page. [C1304]
- First-run setup wizard: seven steps (welcome, general, time, WAN, LAN, optional
  password, review) set host name, domain, time zone, NTP servers, the WAN and
  LAN ports and the DHCP pool; the dashboard reminder stays until the wizard is
  completed or skipped. [C1710]
- LAN service configuration survives a reboot (`patronus apply` rewrites
  the configs and starts the daemons), and service files are never
  written from unvalidated input. [C27]

### Device segmentation

- Isolation between the devices of a LAN is opt-in per interface: turning it
  on adopts what is on the network into an allow-all group (nothing changes),
  then per-group default deny, group links and one-way service rules are
  enforced by their own nftables table that runs before the main ruleset.
  Unknown, spoofed or revoked devices forward nothing and never reach SSH or
  the admin UI, revoking a device cuts its running connections, and the
  state survives a reboot. Wired devices behind an unmanaged switch cannot be
  isolated from each other (docs/segmentation.md). [C62]
- DNS rebinding protection (Unbound `private-address`, dnsmasq
  `stop-dns-rebind`) strips private addresses from public answers, with an
  exception list; it is on for a new install and stays off for a store that
  predates it. [C63]
- Per-group and per-device DNS policy: Unbound answers differently for each
  group or device (block, allow and override rules, extra block lists, a
  family preset with safe search and adult/malware lists), devices cannot
  bypass it with another resolver, and queries can be logged per device
  (off by default, with retention, search and export). [C65]
- Parental time limits: weekly windows and a daily quota of active minutes per
  group or device cut a device's traffic in the kernel and restore it on time,
  warn before the cut, show a "time's up" page, keep DNS working, never open
  the admin UI, let parents add minutes or pause, and still block after a
  reboot. [C66]

- With USE=wifi-ap Patronus runs the access point (hostapd) with a passphrase
  per device, bound to the device's MAC: add, revoke and rotate are live on
  WPA2 (WPA3-SAE changes restart the access point), a device without a MAC is
  enrolled by its first join, and unknown devices can be held in quarantine
  until approved. Proven with real 802.11 associations on the simulated
  radios of mac80211_hwsim, not on real radio hardware. [C64]

- The access point's Wi-Fi channel is chosen automatically (the default for a
  new network): measured when the radio starts and re-checked every night, and
  it only moves when another channel is clearly and repeatedly better, by a
  channel switch announcement so connected devices follow without a
  disconnect. Proven on the simulated radios of mac80211_hwsim; the real
  measurement (neighbours heard, airtime) depends on the radio's driver.
  [C84]
- The web UI answers where a router's UI is expected, on the standard ports
  of every tier: `https://router-address` (HTTPS on 443) and
  `http://router-address` (port 80, which only redirects to HTTPS and serves
  nothing else but the answer to a pending certificate order). Nothing else listens by default; the old `:8443` is an
  opt-in extra port. The addresses, ports and certificate are settings
  (System page, API, `patronus.toml`, environment), the firewall's
  anti-lockout rule follows them, and the service runs as an unprivileged
  user that holds only the capability to bind these ports, on both OpenRC
  and systemd. [C86]
- Certificates: the web page, API and `patronus cert` manage your own CAs
  (root and intermediate), issued certificates, CSRs, PEM/PKCS#12 import and
  export, revocation with a published CRL and expiry warnings; a certificate
  can be put in use for the web UI (the listener reloads without a restart),
  the OpenVPN and IPsec servers and reverse-proxy sites. Public certificates
  come from Let's Encrypt or any ACME authority (HTTP-01, with port 80 open on
  the WAN only while the order is pending, or DNS-01 through Cloudflare,
  Route 53, DigitalOcean, Google Cloud DNS, GoDaddy or RFC 2136) and renew
  themselves 30 days before they expire, redeploying to what uses them.
  Private keys stay in 0600 files and leave only by an administrator's explicit
  export. [C2000]

### Configuration you can trust

- The configuration survives restarts and reboots: it lives in one SQLite
  store, and `patronus apply` loads it at boot. [C4]
- Applying is atomic and fails closed: a rule the kernel rejects is refused
  and the running ruleset stays as it was; a configuration that cannot load
  at boot falls back to a lockdown ruleset (LAN management only, nothing
  forwarded); if no firewall can be loaded at all, the box stops routing.
  [C5]
- A crash or power cut while editing or applying never corrupts the store or
  loses a saved rule, and the next boot enforces exactly what was saved.
  [C6]
- Every change is a numbered configuration generation with its time, who made
  it and a message; any two generations (or one and the live configuration)
  can be compared, secrets never show in a comparison, and a rollback is a new
  generation. [C7]
- Commit-confirmed changes: a change applied on trial is put back by the root
  daemon's own timer at its deadline unless an admin confirms it, also when the
  web UI is restarted or the box is rebooted in between. [C73]
- The whole configuration exports as one stable, readable YAML file (secrets
  left out unless asked for) that imports back as a new generation after a
  dry-run diff. [C74]
- Staged apply: firewall changes can be collected on the router instead of applied
  one by one (kept per signed-in admin, across reloads and a restart), read as a
  plain list of what changes, applied together as one numbered generation that
  is armed to roll itself back first, and checked afterwards (the router
  answers, the internet and DNS work, compared with before). A change that cuts
  the administrator's own connection - over the LAN or a VPN, IPv4 or IPv6 -
  comes back by itself at its deadline, also when the web service stops or
  crashes in the middle of the apply or the box reboots; whether a change could
  cut the connection is decided from the real path of that session. [C1800]
- Firewall truth: every rule shows how often it was hit and when last, every
  block in the log names the rule that decided it, blocks are logged by default
  with limits that keep a flood from filling the disk, "which rule decides this
  connection?" is answered for a source, destination and port without sending
  traffic (NAT, aliases, schedules and default rules included, and checked
  against real packets), a rule can remove itself after a time, and "allow this
  above rule N" puts an accept rule where it wins. [C1801]
- Custom DHCP options: each DHCP pool can hand out TFTP server and boot file
  (66/67), WINS, a domain search list, classless static routes, any other
  option code with a typed value and vendor-encapsulated option 43, checked
  before saving and rendered for both DHCP servers. [C2377]
- Host aliases take host names: the router asks its own resolver for the
  addresses again after their TTL, swaps the firewall set without reloading the
  rules, keeps the last good answer when a lookup fails, and shows the
  addresses and the time of the last answer. [C4140]
- Cron jobs: add a scheduled command (five cron fields, one-line command, run
  as nobody or root) in the web UI, the API or `patronus cron`; jobs are
  written to one managed /etc/cron.d file, a bad schedule is refused with the
  field named, and they survive a reboot. [C1777]
- Firewall rules have an address family for ICMP too: a "block ping" rule
  covers IPv4 and IPv6 unless you pick one, ICMP types have plain names (ping,
  ping reply), a blocking rule never touches neighbour discovery or the error
  messages, and ICMP rules made before the update stay IPv4 only (shown as
  such, with an offer to add IPv6). [C5120]
- Backup and restore: export the whole configuration and import it onto the
  same box or a replacement; an import that does not apply is reverted.
  [C8]
- Upgrades keep the configuration: stores written by earlier releases are
  migrated in place and their rules stay enforced. [C9]
- GitOps (USE=gitops): firewall rules kept as YAML in a git repository
  (`[gitops]` in patronus.toml) are applied by `patronus gitops sync` or the
  `patronus-gitops` service; later commits that change or delete a rule are
  followed, a broken commit is refused with the file named, and applied
  rules survive a reboot. [C38]
- GitOps resources beyond rules: aliases (host lists, URL tables, GeoIP
  country sets, threat feeds), WireGuard tunnels with their peers, IPsec
  tunnels, IPsec road-warrior profiles with their users, web accounts (only
  the password hash goes into git) and RBAC groups are applied from the same
  repository, enforced, followed on later commits, removed when their file is
  deleted and rebuilt from the store at boot. [C61]
- API keys for automation: bearer tokens (read-only or operator, never
  admin) for collectors and scripts; only a digest is stored and a revoked key
  stops working at once. [C39]
- Monitoring: `GET /api/status/summary` and `GET /metrics` (Prometheus text)
  report gateways, tunnels, conntrack, DHCP leases and services; gateway
  up/down, failover and tunnel changes are logged at `GET /api/events` and
  POSTed to signed webhooks. [C40]
- Traffic insight history (`/insights`, USE=insight for the monthly database
  job): the router adds up the kernel's per-flow byte counters by hour, per
  device and per direction, and names where the traffic went by country and
  ASN from the DB-IP lite databases (CC BY 4.0, refreshed monthly by
  `patronus ipdb update`). Per-device views (by address, or by device name
  once device segmentation knows it), a retention period, a top-N cap, and
  "do not record" for addresses, devices or groups (which also deletes what
  was recorded); the history survives restarts and reboots. [C70]
- Uplink health: every gateway's state, round trip and loss are recorded each
  minute with SLA numbers (availability, quality, outages, hourly bars for
  90 days). Extra TCP, HTTP and DNS probes run through the gateway's own
  interface, so an ISP that answers ping but has dead DNS shows as degraded;
  a probe marked critical counts as packet loss and fails the gateway group
  over. Probe failures, recoveries and SLA breaches go to the event log and
  the signed webhooks. [C71]
- High availability (USE=ha): virtual IPs that fail over between two firewalls
  with VRRP (keepalived), preemption and a maintenance mode, connection-state
  sync (conntrackd) so a failover keeps established connections, and alias
  addresses; configured from the HA page or `/api/ha`. [C42]
  Maintenance mode is a confirmed hand-off: it checks the other node is healthy
  (refuses with the reason otherwise), lowers the priority and waits until the
  peer carries every virtual IP; firmware upgrades, package updates, restarts
  and shutdowns on an HA node enter it by themselves and leave it once the node
  is back and healthy. [C89]
  Configuration sync: the source node pushes the switched-on sections (firewall
  rules, aliases, NAT, DHCP, DNS, VPN, schedules) to its peer over HTTPS with a
  dedicated API key and the peer's pinned TLS key; the peer applies them through
  its normal appliers, keeps a revision, undoes a push it cannot apply and
  reports the reason back to the source. [C88]
  A second router can run as a passive standby: it receives and stores the synchronised configuration
  (DHCP, DNS, VPN) but serves nothing and forwards nothing until the mode is switched off; set up headless
  with `patronus ha sync`. [C1611]
- Traffic shaping (USE=qos): CAKE, fq_codel or a rate limit per interface from
  the Traffic shaping page, applied with `tc` and re-applied at boot. [C45]
- External login: people on a RADIUS server (PAP, answers verified with the
  shared secret) can log in to the web UI; local accounts never fall back to
  RADIUS and RADIUS accounts never start as admin. [C44]
- IPv6 network prefix translation (NPTv6): map an internal (ULA) prefix to
  an external prefix in both directions from the firewall's NPTv6 tab. [C43]
- IPv6 through a WAN failover: a backup uplink can be delegated its own LAN
  prefix, the LAN's router advertisements keep the active uplink's prefix
  preferred and deprecate the other one (an uplink with no delegation can
  masquerade the LAN's private prefix instead, NAT66), so hosts keep working
  IPv6 on either line. [C1900]
- NIC offload: checksum, TSO, GSO, GRO, LRO and VLAN offload of a network card
  can be switched on or off per interface (page, API and `patronus offload`);
  the card's fixed features and unknown names are refused, one failing feature
  does not stop the others, and the setting is applied at boot and again after
  a driver reset. [C2850]
- IPv6 allow: a setting (`/api/firewall/ipv6`) that, when off, drops every IPv6
  packet except loopback in a table of its own inside the same transaction as the
  rules, so IPv4 and the admin's session are not touched; an admin connected
  over IPv6 cannot switch it off. [C2860]
- Stopping the web service: on TERM it finishes the changes it is writing, ends
  its log stream and websockets, refuses new changes with 503 and exits within
  seconds; the OpenRC script waits TERM, then KILL, and the systemd unit has a
  stop timeout, so a restart (an update, the System page) never fails with
  "refused to stop" and never cuts a change. [C2870]
- A commit-confirmed change that is still counting down when the box boots: if
  its deadline passes between the two boot passes, the second pass reverts it
  and applies every part of the configuration, so the firewall never keeps the
  trial's rules after the revert and the admin is never locked out. [C2871]
- config.xml import of an OPNsense port forward without an external port: every
  tcp/udp port goes to the local port, or the rule is imported switched off
  with a note when the protocol is not tcp/udp. [C2861]
- Updates and power: the System page checks and applies updates through
  Portage as background jobs, and reboots or powers off the box. [C41]
- Syslog (USE=syslog): forward the system log to remote collectors (UDP or
  TCP, from a chosen severity up) through an rsyslog drop-in written and
  validated by Patronus, and read the local log on the Syslog page. [C46]
- System log page (every tier, standard and router, access points too): the
  system log with the priority the logger recorded, from journald or the syslog
  file chosen at run time; filter by minimum priority, service, identifier with
  a wildcard, kernel only, text and time span, follow it live (pause and resume),
  see a separator at every boot, download the filtered view; filters stay in the
  address. [C1210]
- NetFlow / IPFIX export (USE=netflow): softflowd on a chosen interface
  exports flow records (v5, v9 or IPFIX) to a collector. [C47]
- IGMP proxy (USE=igmp): igmpproxy forwards multicast streams from the WAN to
  LAN interfaces, with the firewall rules it needs generated for it. [C48]
- Kea DDNS (USE=kea-ddns): DHCP clients get a DNS name and a reverse name when they get a
  lease, through Kea's DDNS daemon and signed RFC 2136 updates, either into the router's own
  Unbound (a built-in receiver, loopback only, TSIG required) or to your own DNS server;
  the records go when the lease does and the TSIG key is never shown again. [C1354]
- NAT64 / DNS64 (USE=nat64): IPv6-only clients reach IPv4-only servers through
  tayga, and Unbound answers AAAA queries for IPv4-only names with addresses
  in the NAT64 prefix. [C49]
- L2TP server (USE=l2tp): xl2tpd with PPP MS-CHAPv2 users managed on the L2TP
  page (L2TP itself is not encrypted: pair it with IPsec on untrusted
  networks). [C50]
- Intrusion detection and prevention (USE=intrusion-detection): Suricata
  watches an interface and alerts on your rules, or runs inline where `drop`
  rules really drop packets; the rules are checked by Suricata before they
  replace the running ones. [C51]
- Intrusion detection rule sets (USE=intrusion-detection): ET Open, the abuse.ch
  lists and your own URLs are downloaded by the product itself (a new one at
  once, the rest in a nightly window, or with one button), loaded with
  `suricata -T` before they replace the running ones (a broken download is
  refused and the old set keeps running); a policy per rule set, category or
  classtype and a per-SID override turns rules into alert, drop or off; an
  alert browser filters by time, address and rule, ranks the top talkers and
  suppresses or limits a rule from one alert. [C120]
- Dynamic routing (USE=dynamic-routing): BGP and OSPF through FRRouting, set up
  on the BGP / OSPF page; learned routes are installed in the kernel and the
  session state is shown live. [C52]
- Wake-on-LAN: saved hosts (MAC + interface) are woken with a magic packet
  broadcast on their network. [C53]
- Guest network (USE=guest, off by default): an isolated network for visitors on
  its own VLAN and/or Wi-Fi name, with its own DHCP and DNS. Guests get the
  internet and nothing else: they cannot reach the LAN, this router's web page
  or SSH (on any of its addresses), private ranges behind the WAN (the ISP
  modem's admin page), other guests, and nothing can start a connection into the
  guest network. Optional speed caps per guest network and per guest, an opening
  schedule or a "open for N minutes" window that closes by itself, allowed
  router services and internet ports, and a shared Wi-Fi password with
  time-limited vouchers (no login page). Every value is a setting with a default,
  in the configuration (export, history, rollback), on the Guest network page, in
  the API and in `patronus guest`, and every change is in the audit log. [C80]
  The guest Wi-Fi name is served by its own hostapd with client isolation; a
  voucher stops working when it expires. [C81] Not on an access-point unit or in
  the embedded router images: the page says so and why.
- Reverse proxy / load balancer (Reverse proxy page, HAProxy; Gentoo and ISO
  tier, not in the embedded router images): publish a LAN web service on the
  router's public address by host name and path, put several servers behind
  one name with a balance algorithm and health checks (a server that fails its
  check gets no traffic until it passes again), terminate TLS with a certificate
  file or pass TLS through by its server name, and redirect HTTP to HTTPS.
  "Publish a LAN service" makes the listener, the backend, the routing rule and
  the firewall rule in one step; the live statistics are haproxy's own. A new
  configuration is checked with `haproxy -c` before it replaces the running
  one: a refused one is undone and the old one keeps serving, and a listener on
  the web UI's port or another listener's port is refused with the reason.
  Every value is a setting in the configuration (export, history, rollback),
  the API and the page. [C1201]
- Packet capture (admin API `POST /api/system/capture`): captures packets on one
  interface with tcpdump, filtered by protocol, host and port (at most 500
  packets or 30 seconds), and returns the decoded lines. [C72]
- Migration from OpenWrt (`patronus import uci`, from a `sysupgrade -b` backup or
  straight from the running router with `--ssh root@router`): interfaces, DHCP
  pools and static leases (lease time, DNS record), the dnsmasq local domain,
  host records and per-domain forwarding, firewall defaults, zones, rules and
  port forwards, the WireGuard server with its key, port and every peer (old
  client configs keep working), static routes, mwan3 failover, DDNS, the ULA
  prefix and DHCPv6/RA, NTP, host name and the OpenSSH server settings; keys
  are never printed and everything it cannot translate is listed. [C75]
- Migration from pfSense and OPNsense (`patronus import pfsense|opnsense|xml
  config.xml`): a dry run by default that prints a coverage table (found, imported, skipped per
  area), every skipped item with its reason and a diff of what the configuration would become;
  `--apply` takes a configuration generation and applies it (with `--confirm-in` on trial). It
  carries interfaces and VLANs, DHCP pools and static leases, aliases, filter rules, port forwards
  and outbound NAT, gateways, static routes, DNS host records, host name and NTP; hashes, keys and
  certificates are never copied, the file is read by a parser that refuses DTDs and entities. On an
  installed system the imported VLAN, alias sets, rules, route and DHCP pool really work, also after
  a power cut. [C2100]
- SD-WAN edge (USE=sdwan): the edge agent enrolls this firewall with a
  Patronus SD-WAN dashboard using a one-time token, builds an encrypted
  WireGuard mesh to the other sites with their subnets routed through it,
  switches a site to its next endpoint when the preferred one stops working,
  and reports measured paths back to the dashboard. [C54]
- SD-WAN dashboard pages: Overview, Topology, SLA, Traffic and Security show
  what the dashboard's store holds right now (sites, paths and their recorded
  measurements, live flows classified by application, the audit log); with
  nothing enrolled they are empty, not filled with sample data. [C55]

### Administration

- The web UI and API require a login; each install gets its own admin
  password (there are no shipped default credentials), and repeated failed
  logins are locked out. [C10]
- Web accounts: admins add, disable and delete accounts with a role (admin,
  operator, read-only) on the System page; accounts are stored with the
  configuration and the last admin cannot be removed. [C34]
- Two-factor login (USE=totp): an account enrols an authenticator app
  (TOTP, QR code) and gets one-time recovery codes; from then on a password
  alone is refused. `patronus users reset-2fa` is the way back in. [C35]
- Backups from the web UI: create, download, upload and restore the whole
  configuration (admins only); a restore is applied to the whole system at
  once and undone if any part of it cannot be applied. [C36]
- Services (DHCP, DNS, IPsec, NTP, ...) can be started, stopped and
  restarted from the System page; the unprivileged web UI does it through
  the root apply broker. [C37]
- Licenses are on the device: the System page links to an Open-source licenses
  page (GPL-3.0-or-later for Patronus, the license text of every bundled Rust
  crate) that works offline and says why when the list is left out (router
  tier). [C82] CI refuses a dependency whose license is not on the allowlist.
  [C83]
- The dashboard is made of widgets each signed-in user arranges for themselves:
  Customize adds, removes and reorders them with the mouse (drag handle) or
  with buttons and the keyboard, the layout is stored per user in the
  configuration (exported, rolled back and restored with the rest), a
  read-only account keeps its own, a new release's widgets show up at their
  default place, and Reset restores the default. [C871]
- The header Search box finds pages and settings sections by name or keyword
  (ntp, wireguard, dns, dhcp reservation, backup, ...), lists the hits as you
  type, works from the keyboard (/, arrows, Enter, Escape) and opens the page
  scrolled to the matching section. [C1990]
- System activity (menu, and `GET /api/v1/system/activity`): the busiest
  processes with CPU, memory, threads and state sortable by any column, load,
  CPU and memory totals and a per-daemon rollup, read from `/proc` only so it
  works on the access-point image too; passwords and tokens on command lines
  are hidden before they leave the router, and a request never waits for a
  sample. [C872]
- Diagnostics has a TCP port test from the router: open, closed (refused) or
  filtered (no answer in time) with the resolved address and the latency,
  optionally through a chosen interface or source address, with a configurable
  timeout and a rate limit. [C873]
- Gentoo: installed by the in-tree ebuild (an `emerge` runs in CI), and every
  USE flag that maps to a cargo feature compiles on its own. [C12]
- The installer partitions a real disk, installs, and the installed system
  cold-boots (x86_64 VM, nightly). [C13]
- The installer can put WAN, LAN and a management network on a bond (LACP,
  active-backup, balance-xor) and VLAN tags, with DHCP, static or PPPoE on the
  WAN: at the first boot, with nobody at the console, the web UI (443, 80
  redirects) and SSH answer on the management VLAN and nowhere else, and the
  bond keeps it reachable when one member link is cut. [C87]

### SD-WAN dashboard

- The dashboard (`USE=dashboard`) runs as a 3-node HA cluster: writes
  replicate to every node and survive a leader failover. [C14]

---

## Being built

These exist partly in the source tree but are **not** usable end to end yet.
They are being wired up one subsystem at a time; each moves to
[What works today](#what-works-today) only together with its CI proof.

- Firewall: GeoIP/threat-feed blocking, URL-table aliases, IPv6 NPt.
- LAN services: DNS over TLS upstreams, DHCP-registered hostnames in DNS,
  captive portal.
- Routing: DHCPv6 prefix delegation on the WAN, dynamic routing via FRR.
- VPN: OpenVPN, IPsec road warriors (EAP / certificates), L2TP.
- Firewall HA (VRRP + state sync), LDAP/RADIUS login, API keys,
  metrics/alerts, diagnostics, captive portal, IDS/IPS, traffic shaping.
- SD-WAN path selection and policies in the dashboard.
- A VM variant of Patronus (working name Patronus VM) to run as a network service domain on the planned secure host of [Horcrux](https://github.com/CanuteTheGreat/horcrux), the security-first hypervisor OS from the same project. Nothing of it exists yet. The names Patronus Embedded (routers and access points), Patronus Full (the x86_64 ISO) and Patronus VM are a proposal; the products are not renamed.

Many Gentoo USE flags currently only pull in dependencies for these.

---

## Installation (Gentoo)

The overlay lives in this repository under `gentoo/`:

```bash
mkdir -p /var/db/repos/patronus
cp -r gentoo/* /var/db/repos/patronus/
chown -R portage:portage /var/db/repos/patronus
cat > /etc/portage/repos.conf/patronus.conf <<'EOF'
[patronus]
location = /var/db/repos/patronus
EOF
emerge net-firewall/patronus          # USE="web" (default) for the web UI
```

Prebuilt signed packages (nothing prebuilt is compiled): see [docs/BINHOST.md](docs/BINHOST.md) and https://binhost.errant.solutions/.

Tell Patronus which interface is which in `/etc/patronus/patronus.toml`
(the installer writes this for you):

```toml
[network]
wan_interfaces = ["eth0"]
lan_interfaces = ["eth1"]
```

Then enable the services (systemd shown; OpenRC scripts are installed too):

```bash
systemctl enable --now patronus-firewall   # runs `patronus apply` at boot
systemctl enable --now patronus-web        # https://<LAN address>
# sign in with a SYSTEM user in group patronus-admin or wheel (PAM); no built-in admin, no default password
groupadd -r patronus-admin && usermod -aG patronus-admin <you>
```

### Everyday commands

```bash
patronus apply --dry-run          # show what would be loaded (nft script, sysctls)
patronus apply                    # load the stored configuration now
patronus config generations       # configuration history (generations)
patronus config diff 12 live      # what differs (secrets masked)
patronus config rollback <id> [--confirm-in N]   # restore a generation and apply it
patronus config confirm | revert-now             # keep / undo a change on trial
patronus config export --declarative             # the whole config as one YAML file
patronus config import FILE [--dry-run]
patronus config export -o backup.json
patronus config import backup.json
```

Rules are managed in the web UI (Firewall page) or through the API, e.g.

```bash
curl -k -b jar -c jar -H 'content-type: application/json' \
  -d '{"username":"admin","password":"..."}' https://192.168.1.1/api/auth/login
curl -k -b jar -H 'content-type: application/json' https://192.168.1.1/api/firewall/rules \
  -d '{"name":"block-host","chain":"forward","action":"drop","interface":"@lan","protocol":"tcp","source":"any","destination":"198.51.100.20","port":"80","description":"block-host","enabled":true}'
```

---

## How it is tested

- **Netlab** (`ci/netlab/`, every push): a small internet in network
  namespaces -- a LAN client, the router running the real `patronus` and
  `patronus-web` binaries, an ISP and an internet host with DNS and HTTP --
  inside one capped container. Scenarios assert real traffic and kernel
  state: first boot, rules through the web API, reboots, failed applies,
  crashes mid-edit, backup/restore and upgrades.
- **Unit and integration tests** per crate, including real-nftables tests in
  a NET_ADMIN container.
- **Nightly** (`nightly-test-depth.yml`): mutation testing of the config
  store and firewall applier with minimum scores (`ci/mutants.sh`,
  `ci/mutants-floors.txt`), longer crash runs and an upgrade from the
  previous release; plus the installer in a VM.

## Development

```bash
cargo build -p patronus-cli -p patronus-web
cargo test -p patronus-config -p patronus-firewall -p patronus-web
ci/netlab/run.sh                       # needs Docker; builds and runs the netlab
ci/claims-check.sh                     # README claims vs. tests
```

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
