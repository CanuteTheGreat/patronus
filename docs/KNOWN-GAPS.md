# What works today and what does not

Patronus is pre-1.0 software. This page says what a standard install of the published daily server image did in a hands-on audit on 2026-12-22 (Pacific), and what it did not. It is a snapshot: the daily image changes, this page does not update itself, and the date above is the date it is true for.

## The audit in numbers

The audit compared Patronus with pfSense and OPNsense. It listed 697 administrator functions from their documentation and tried each one on the published daily server ISO, installed in virtual machines (several VMs for high availability, VPN and multi-WAN).

| Result | Functions |
|---|---|
| Works | 179 |
| Partial | 239 |
| Missing | 215 |
| Broken | 19 |
| Unproven (could not be tried in the lab) | 29 |
| Not applicable | 16 |

Source: the audit's function ledger (697 rows, 2026-12-22). The page does not claim parity with pfSense or OPNsense: more than half of the functions listed are partial, missing or broken.

## Works on a standard install

Each of these was shown working on the installed image in the audit:

* Firewall rules per interface with logging, aliases (hosts, networks, ports, URL tables, GeoIP countries), port forwards with NAT reflection, outbound NAT modes, GeoIP and DNS block lists.
* WireGuard: tunnels, peers, status, routing of allowed IPs, client export with QR code, a tunnel as a gateway.
* VLAN interfaces, static addresses, a caching resolver (Unbound), an NTP client, TOTP two-factor login for the web UI.
* Encrypted configuration backups, and scheduled backups to a remote target.
* When a WAN goes down, new connections use the second WAN.

## Not in the published image, or only after extra work

* **IPsec** (site-to-site and road warriors): strongSwan is not in the published image. The API answers "501" or "503" until it is installed, and in the audit it had to be installed by hand. Certificate-based site-to-site, route-based tunnels and connect/disconnect of single tunnels are missing.
* **OpenVPN**: not in the published image either; a server worked only after it was installed by hand. OpenVPN client, site-to-site and several instances are missing, and the status page is broken.
* **Intrusion detection and prevention (Suricata)**: not in the image; switching it on returns an error.
* **High availability**: keepalived is not in the image, but it installed from the Packages page and an address failover took about 3 seconds after a hard crash. Established TCP connections did not survive a WAN failover, state sync survives only with a specific outbound NAT setting, a WAN-only partition between the two nodes was not detected, and DNS did not answer on the shared address after a failover.
* **Remote syslog forwarding** fails: rsyslog is not in the image.
* **Certificates**: there is no certificate authority manager, no certificate create/import/renew, and no ACME (Let's Encrypt) client. The web UI certificate is set by two file paths.
* **Multi-WAN**: policy routing by gateway group is partial, replies to inbound connections on the second WAN leave through the default WAN, and there is no per-gateway DNS.
* **PPPoE** exists but was not run against a real PPPoE server.
* **pfSense/OPNsense configuration import**: not in the audited image. Since the audit it exists: `patronus import-pfsense` / `import-opnsense` (dry run by default) bring in interfaces, aliases, rules and NAT, and report what they skipped (for example an OPNsense port forward without an external port). Shown on an installed image, not on the audited one.

## Closed since the audit (tested on installed images, OpenRC and systemd)

These were found missing in the audit and are now in the code, each with an installed-image test on a daily image plus the changed binaries. They reach users with the next daily image. The audit counts above are not changed; the function ledger ([FEATURE-PARITY.md](FEATURE-PARITY.md)) is.

* **Cron jobs**: page, API and CLI; one managed crontab; cronie is a named component.
* **Custom DHCP options**: codes such as 43, 66, 67, 119 and 252 are sent in the form dnsmasq accepts and were seen on the wire.
* **FQDN aliases**: host names in host aliases are resolved periodically.
* **pfSense/OPNsense config.xml import**: see above.
* **NIC offload settings**: per-interface checksum/TSO/LRO toggles through ethtool. Only partly closed: the IPv6 allow toggle of the same pfSense page is not covered.

## In progress, not merged

A security suite (managed IDS rule sets, DNS filter catalog, brute-force bans, a LAN scan, CVE exposure of the router's own packages), a captive portal, and a reverse proxy with ACME certificates.

## Embedded routers

Images for the GL.iNet GL-AR750S (MIPS) and GL-AX1800 (aarch64) are in development. The project's own notes ([embedded-routers.md](embedded-routers.md)) record installs and tests on real units in November and December 2026; the 2026-12-22 audit did not boot these images (ledger row "unproven"). The GL-AX1800 image is a wired access point, not a router. The images are not on the download page.

## Installer and login

See [ISO-INSTALL.md](ISO-INSTALL.md). The web UI is on HTTPS port 443. There is no `admin` account; the web UI signs in with a system user ([WEB-LOGIN.md](WEB-LOGIN.md)).

## Where this comes from

The audit's counts are kept in `site/audit-summary.json` in the repository; the site build fails if this page and that file disagree. Everything on this page is a statement about the images tested on the date above.
