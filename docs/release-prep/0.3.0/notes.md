Patronus 0.3.0 is a big step: a new web interface, a certificate manager with Let's Encrypt, much better high availability, a Wi-Fi roaming and channel toolkit, signed firmware for the embedded routers, and update channels for installed systems. Patronus is still pre-1.0, so read the upgrade notes (see Upgrade notes below) before you update.

### Highlights

- A new web interface ("UI v2") with a seven-step first-run wizard, working search, and new Overview, Firewall, Network, VPN and Devices & Traffic sections.
- The web interface now answers on the standard ports: HTTPS on 443, and plain HTTP on 80 which only redirects to HTTPS (it used to be 8443).
- A certificate manager: your own certificate authority, import and export, expiry warnings, and Let's Encrypt (ACME) certificates that renew themselves.
- A much more robust high-availability pair: a confirmed maintenance hand-off, configuration sync, a passive standby and a "fence" that stops both routers from claiming the internet link at once.
- Update channels (stable, testing, daily, development) with a System > Updates page, plus a kept copy of the replaced version so you can go back. Installed systems follow releases unless you pick a channel that carries more.
- Embedded routers and access points (GL-AR750S, GL-AX1800) get signed firmware, a hardware watchdog with automatic return to the previous image, and Wi-Fi roaming improvements.
- Better multi-uplink behaviour: replies leave by the uplink the request came in on, IPv6 follows the active uplink, and gateway health checks are tunable.
- Setup safety nets: `patronus doctor` and a support bundle, detection of swapped WAN/LAN cables, and a LAN port that is never left without an address.

### New

#### Firewall
- Interface groups, and rules that apply to a list of interfaces or in either direction (floating rules).
- Reply routing: answers to connections that came in on an uplink leave through the same uplink, on by default for WAN interfaces.
- The firewall pages are rebuilt for large rule sets: compact table, one-box filter, clone, inline enable switch, bulk edit, reorder, and a live log that explains why a packet was allowed or blocked.
- An intrusion-detection rule-set manager (sources, per-category actions, suppress and threshold rules, alert history; needs the IDS add-on).
- A UPnP allow-list so only the clients and ports you name can open ports.
- Reliability: applying rules waits for a busy store and never replaces a running ruleset with the emergency lockdown set.

#### Network
- A new Network section: networks and VLANs, DHCP, DNS, internet links, routing, shaping, NTP, Wi-Fi and services.
- Gateway health checks with several targets, tunable intervals and thresholds, a failback delay and a gradual failback.
- IPv6 follows the active uplink (delegated prefix per WAN, with NAT66 as fallback).
- DHCP static leases can have their own lease time and can publish a DNS name even while the device is offline.
- Dynamic DNS can publish IPv4, IPv6 or both for one name.
- DNS filtering with a catalog of block lists, an allow list and per-group policies (None, Standard, Strict).
- A reverse proxy and load balancer service, UDP broadcast relay, mDNS reflection, Kea dynamic DNS names, and NTP access control with a GPS/PPS reference clock.
- Stable network card names: each name is tied to the card's hardware address, so moving the disk to other hardware does not shuffle your interfaces.
- A pinned DHCPv6 identity (DUID and IAID) so a replacement router gets the same IPv6 prefix from the provider.
- Inbound access through a relay when your uplink is behind carrier-grade NAT.
- GRE and VXLAN tunnels.
- Reliability: a LAN port with no address is taken over at boot with a safe address and DHCP pool, an address you set by hand is kept, and a boot-time check repairs the LAN once.

#### VPN
- New VPN pages: site-to-site, other clients (IPsec road warriors, OpenVPN, L2TP) and relay.
- "Add a phone" creates the tunnel, keys, address and firewall rules in one step and shows a QR code.
- An advanced tunnel editor with re-apply and peer fields; live peers show their configured names.
- IPsec accepts a public (for example Let's Encrypt) certificate without your own authority.
- Reliability: SD-WAN edge agents recover endpoint trials that WireGuard roamed onto a dead uplink.

#### Devices & Traffic
- New Devices & Traffic pages with a joined view of each device; byte counting is now on by default.
- Per-device and per-group DNS filtering policies.
- Notification channels: email, ntfy, Telegram, Discord and Slack, with a minimum severity, retries and an audit of failed deliveries.
- Internet speed tests with history and an optional schedule.
- A live status widget on the dashboard (interfaces, uplinks with round-trip time, services with a Restart button), a traffic tile, and a TCP port test.

#### System & updates
- A `daily` update channel for the rolling test builds (off unless you choose it); stable and testing never install a daily build.
- Every place that shows the version now shows the real build: `patronus --version`, `patronus status`, the web UI (About and the side bar, in your browser's time zone), `/api/system/build`, support bundles, `/etc/patronus-release` on every tier and the device report to Rustinion say the version, whether it is a release or a daily build, when it was built and from which commit.
- Update channels and an updates card in System, with a configurable mirror and optional binary package host; installed systems update as an ordinary Gentoo package.
- Your configuration files in `/etc/patronus` are merged with the new defaults on every update, with backups and a "restore the files from before the update" button.
- Configuration history: list every saved revision and restore one from the System page.
- `patronus doctor` (with optional repair and support bundle) and a dashboard banner when the setup looks wrong.
- Login messages and a pre-login banner built from real facts about the box.
- "Optional program X is not installed" is now a one-click install instead of an error, and failed installs are reported with a one-click repair.
- A real `patronus-be` boot-environment tool for ZFS installs.

#### High availability
- Confirmed maintenance hand-off, configuration sync between the pair, passive standby and an `ha-sync` command.
- A fence controller so two routers can never both own the WAN: a superseded member stays quiet, a lost-update state recovers by itself in about 30 seconds, and a healthy peer takes the WAN over by itself.
- DHCP leases are replicated and cable DHCP is held on the standby.
- The cluster page uses plain words (primary, election round, sync progress).

#### Wi-Fi
- Per-network automatic channel choice with a nightly re-check, channel width, and avoidance of channels used by your other access points.
- 802.11r fast roaming and active station steering between access points, which never touches a station during a live call.
- Wi-Fi client (uplink) mode, guest Wi-Fi, per-station link-quality counters, and a fix for idle phones being dropped after 5 minutes (new 1-hour default).
- WPA2 now asks for protected management frames (optional), with an explicit opt-out.
- The access point country must now be set by you (asked in the first-run form); Patronus never guesses it.

#### Certificates
- A certificate page, API and `patronus cert` command: own authorities, issuing, signing requests, revocation with a CRL, expiry warnings.
- Let's Encrypt (or any ACME authority) with either a port-80 proof or a DNS proof; short-lived certificates renew at one third of their life.
- A certificate can be used for the web UI, the OpenVPN server, IPsec road warriors or a reverse-proxy site.

#### Routers and embedded images
- GL-AR750S and GL-AX1800 images: a hardware profile decides what goes into the image; WireGuard, chrony and logging are included on the AX1800.
- Release-signed firmware: a device refuses unsigned, tampered or foreign-signed images, and the Device page can check a signed feed.
- A health supervisor with a hardware watchdog, a reboot back-off and a return to the previous image after three failed boots.
- Boot logs are kept on the persistent volume, and your identity (Wi-Fi settings, uplink, SSH keys) is backed up and restored automatically.
- The access point tier uses OpenSSH instead of Dropbear, and SSH and Wi-Fi never wait for the router at boot.
- Newer OpenWrt kernel lines (6.12.x) throughout.

#### Installer and ISO
- Secure Boot signing and OpenZFS 2.4 in the images; the disk key is sealed to the TPM only for a measured Secure Boot chain.
- A KDE edition of the live image, vim and neovim in place of nano, and a console menu that fits 24 rows.
- The installer handles bonds and VLANs, and an installed system keeps the console network tools.
- Release ISOs are built once a night, and a failing nightly ISO now blocks a release.

### Changed

- **The web UI default ports are now 443 (HTTPS) and 80 (redirect only), not 8443.** Port 8443 can be kept as an extra port with `extra_https_ports`; the container image still uses 8443 inside and publishes 443.
- The old `listen_port` and `use_tls` keys in `/etc/patronus/patronus.toml` were never read and are gone; TLS is always on.
- `[dhcp] enabled = false` is gone from the shipped `patronus.toml` (nothing read it); the first update comments it out on an existing system.
- Installed systems now update as a Gentoo package with a rollback copy of the replaced version.
- Replies on a second uplink now leave by that uplink (reply routing on by default for WAN interfaces).
- Optional features now appear as new USE flags: `ui-v2` (on by default), `wifi-client`, `guest`, `uci-import`, `license-bundle` (on), `mdns`, `udp-relay`, `kea-ddns`, `reverse-proxy`, `gps`.
- Setup state follows reality: a router configured by any path is shown as set up, and the web UI is more honest about what is not available.
- Monitoring ports in the container setup listen on loopback only.
- An update feed must now be fresh and revoked release keys are refused.

### Fixed

- Firewall and apply: no more lockdown set replacing a good ruleset; a LAN set by hand is no longer re-addressed.
- High availability: races where both routers brought the WAN up, or neither did, and a restart that waited on the old process.
- IPv6: a LAN that can change uplinks no longer hands out DHCPv6 leases that become wrong.
- Multi-uplink: a monitor address shared by two gateways no longer flips every cycle.
- DNS: the DNS query log is now readable by the web service, so its counters and size cap work (it had grown to 325 MB on one box).
- Wi-Fi: a roam stall of about a second is removed, and a station on two access points at once is no longer counted as a new association every round.
- Web UI: wide firewall tables scroll instead of widening the page, the login page fits phones, and the header search box shows on phones.
- Embedded: a half-written settings file can no longer stop the network, a proven image is never reverted because the uplink is down, and a firmware image check no longer fails when the unit has no clock.
- Updates: the rollback copy is now kept correctly during an update, and the login message and `patronus status` report real state.
- UPnP: IPv6 pinholes are off and only external ports are restricted.

### Security

- Embedded firmware is release-signed and checked twice; unsigned or tampered images are refused.
- A written threat model, tighter service sandboxing for several background services, and fewer container privileges.
- TPM disk unlock only for a measured Secure Boot chain, with explicit opt-in otherwise.
- UPnP is fail-closed: only listed clients and ports.
- Wi-Fi management-frame protection is requested for WPA2.
- Operators set the Grafana password in the container setup.

### Removed / Deprecated

- Removed the unused `listen_port` and `use_tls` settings and the `[dhcp] enabled` default.
- OpenVPN: the panel now says clearly when no OpenVPN engine is installed instead of failing on Apply; likewise IPsec when strongSwan is missing.
- `horcrux-be` is now only a compatibility name for `patronus-be`.
- nano is no longer in the live images.
- Embedded images: some unused tools were removed to stay inside the flash budget.

### Upgrade notes

Patronus is pre-1.0. Before 1.0 a minor release may change behaviour, so read the list below.

#### Who can upgrade from where

- **0.2.0 and the daily builds `0.2.0_pSTAMP`** go straight to 0.3.0 through the normal Gentoo update:
  `emaint sync -r patronus && emerge -avuUND --with-bdeps=y @world`
  Use `--pretend --verbose` first to see the package and kernel versions. Updates never reboot the box; reboot when it suits you, and restart the web service and apply daemon (the package restarts only those two).
- **0.1.x** is not supported ("update to the newest release"). The store migrations cover the 0.1.0 layout, but only updates from 0.2.0 are tested.
- **Embedded routers and access points** (GL-AR750S, GL-AX1800) take the signed 0.3.0 image through the firmware page or `patronus-flash`. Unsigned images are refused.
- **HA pair:** update the standby first, check it, then the active router. Never both at once.

#### What happens to your configuration

- The configuration store is migrated in place the first time 0.3.0 starts. Since 0.2.0 there are 28 new migrations; all only add tables or columns (plus a few default rows). None drops or rewrites your data, so **none is breaking**. One migration updates DNS policy rows to keep the meaning of "do not inherit global lists".
- New features are off or neutral for existing configurations, except where listed below.
- `/etc/patronus/patronus.toml` and `web-auth.toml` are merged, not replaced: new keys are added, your values are kept, conflicts are reported, removed keys are commented out. A timestamped backup is taken. Do not run `etc-update` on these files. Check System > "Configuration files after an update", or `patronus-cli config merge --status`; `--revert` restores the previous files.
- Network card names are now pinned to the cards' hardware addresses. That record is hardware state and is not part of exports or rollbacks.

#### Behaviour changes you must know

- **Web UI ports: 443 (HTTPS) and 80 (redirect to HTTPS only).** It used to be 8443. Update bookmarks and scripts, or keep the old port as an extra port (`extra_https_ports = [8443]`, setting `web.extra_https_ports`). The anti-lockout rule follows these ports. A port you stored yourself (setting `web.https_port`) is kept: stored settings win over the built-in default.
- The new web interface (UI v2) is the default (USE flag `ui-v2`, on by default).
- Reply routing is on for WAN interfaces: replies leave by the uplink the request came in on. Switch it off per interface if you relied on the old behaviour.
- The access point country is never guessed; set it in the Wi-Fi settings or the access point will show a banner.
- Update channels: **stable (default)**, **testing**, **daily** and **development** (System > Updates, `patronus update channel`). Stable gets tagged releases only. Patronus never updates itself on a timer; you click Check and Update. The new **daily** channel carries the rolling daily builds of main; leave it off unless you want test builds. A system on a daily build moves to the next release without a downgrade.
- The new pages apply a change at once; the "Review & apply" step is used when the router offers it.
- New USE flags: `ui-v2`, `wifi-client`, `guest`, `uci-import`, `license-bundle` (default on) and `gps`, `mdns`, `udp-relay`, `kea-ddns`, `reverse-proxy` (default off). Run the update with `--newuse` (already in the command above).
- Removed: the `listen_port` and `use_tls` keys, `[dhcp] enabled`, `horcrux-be` as a separate tool (compatibility name only), nano in the live images.
- OpenVPN and IPsec need their program installed (OpenVPN engine, strongSwan); the pages say so instead of failing.
- Installed images do not include every add-on; optional programs install with one click from the Packages page.

#### Rolling back

- **Configuration:** System > configuration history, or `patronus config revisions` then `patronus config rollback <id>`. An import that does not apply is reverted by itself. Update-time `.toml` changes: `patronus-cli config merge --revert`.
- **Product package:** the update keeps a binary package of the replaced version; `emerge --usepkgonly --oneshot =net-firewall/patronus-<previous>`.
- **Whole system on ZFS:** an `emerge` run takes a boot-environment snapshot `pre-upgrade-<date>-<time>`. Roll back with `patronus-be rollback` (or `patronus-be rollback <name>`) and reboot. You can also pick the previous kernel in the GRUB menu. Your data datasets are not rolled back. Without ZFS there are no boot environments: export your configuration first.
- **Embedded routers:** power-cycle if the new image does not come up; the previous slot returns by itself after the trial boots, and your settings are kept.
- Going back to 0.2.0 after the store was migrated is not tested; restore an export from before the update to be safe.

#### After the update

1. Run `patronus --version`: it prints the version, release or daily, the build time (Pacific) and the commit. `cat /etc/patronus-release` says the same.
2. Open `https://<router>/` (port 443) and check the dashboard and the Updates card.
3. Run `patronus status` and `patronus doctor`.
4. Check the configuration merge result on the System page.
5. Check your uplinks, Wi-Fi and, on an HA pair, `patronus status` on both nodes.
6. Reboot at a quiet time to start any new kernel, then check again.
