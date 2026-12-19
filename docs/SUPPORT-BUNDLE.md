# Support bundle and setup status (shared by the installer console, `patronus doctor` and the web UI)

Why: a user with a broken first boot could only send phone photos of the console. Every product that installs onto a bare box
(Patronus, Horcrux) writes the same bundle and the same status file, so support reads one format.

## `patronus doctor`

| Command | What it does |
|---|---|
| `patronus doctor` | per-port table (role, link, speed, MAC, address) and PASS / FAIL for each check with the exact fix; exit 1 when a check fails |
| `patronus doctor --repair` | runs the boot pass again (seed, every applier), then checks again |
| `patronus doctor --bundle` | writes the support bundle; the LAST stdout line is its path (nothing else on that line) |
| `patronus doctor --json` | the same result as JSON |

Output is plain words. Every suggested command is free of quote and backtick characters (typed on a bare console), and no
169.254 address is ever printed or advertised (a self-assigned address is shown as "no address").

Checks (stable ids): `roles` (cables or roles look swapped), `lan-dhcp-conflict` (another DHCP server on the LAN), `lan-address`,
`dhcpcd` (dhcpcd.conf layout: global noipv4ll + denyinterfaces), `dhcp-server` (udp 67 listener), `dhcp-firewall` (accept for
udp 67/68), `dns`, `firewall`, `web` (443 + 80).

Roles are never swapped automatically: a router that silently changes roles is worse than one that says so. The fix text names
the two cables (or console option 1 to change roles).

## Boot pass

At the end of every `patronus apply` that includes the services phase (not the early pass that defers daemons) Patronus runs the
LAN and firewall checks, repairs once when something repairable fails (heal_lan, interfaces, firewall, daemons), checks again, and for what
is still wrong it

1. prints the line on the console (`/dev/console`, prefixed `patronus:`) and into the boot log,
2. records a `system_events` row (`kind = setup_check`, `subject = <check id>`, severity `critical` for `roles` and `lan-address`,
   otherwise `warning`; the same row is not written twice within an hour). `patronus-web` delivers these rows through the
   notification channels,
3. writes `/run/patronus/setup-status.json`.

Every boot checks LAN leases. When no WAN has both a usable address and a working link, boot also sends
DHCP DISCOVER on connected LAN ports to detect swapped cables. With a working WAN the boot pass skips
active discovery and omits the competing-server check. Run `patronus doctor` for a full scan.

## `/run/patronus/setup-status.json` (read by the console and the web UI)

```json
{"ts": 1797500000,
 "ports": [{"name": "enp2s0", "role": "lan", "link": true, "speed_mbps": 1000, "duplex": "full",
            "mac": "52:54:00:12:34:57", "addrs": [{"cidr": "192.168.1.1/24", "ip": "192.168.1.1", "dynamic": false}]}],
 "findings": [{"id": "roles", "ok": false, "title": "Cables or roles look swapped", "detail": "...", "fix": "...", "repairable": false}],
 "upstream_seen": [["enp2s0", "10.0.2.2"]]}
```

tmpfs: gone after a reboot, rewritten by every boot pass and every `patronus doctor`. `upstream_seen` is the DHCP probe of the LAN
port (a server other than ours answered). The web UI cannot probe (needs root), it reads this field (at most 6 hours old).
The installer console (Horcrux `common/`, `liveinst.netdiag`) keeps its own `/run/live-installer/netstate.json`; on an installed
Patronus it may show the `findings` of the file above as its "Network status" problems.

## The bundle

`/root/patronus-support-<YYYYmmdd-HHMMSS>.tar.gz`, mode 0600, directory `patronus-support-<time>/` inside, text members only, secrets
redacted (every `key = value` / `key: value` line whose key contains password, passwd, secret, psk, token, private_key, passphrase,
api_key, preshared, auth_key or ends in hash keeps its key and shows `<redacted>`). Databases, keys and certificates are not
included. The layout is the same as the installer console's bundle (`liveinst.netdiag.make_bundle`):

| Member | Content |
|---|---|
| `files/<absolute path>` | `/etc/dhcpcd.conf`, `/etc/hostname`, `/etc/os-release`, `/etc/patronus/patronus.toml`, `/etc/dnsmasq.conf`, `/etc/conf.d/patronus`; logs (last 400 lines): `/var/log/patronus/boot-apply.log`, `/var/log/messages`, `/var/log/patronus-dnsmasq.log` |
| `cmd/doctor.txt`, `cmd/setup-status.json` | the check result (Patronus only) |
| `cmd/ip-addr.txt`, `ip-route.txt`, `ip-link.txt`, `ethtool.txt`, `dhcpcd-processes.txt`, `listening.txt`, `rc-status.txt`, `dmesg-net.txt`, `version.txt` | same labels as the installer console |
| `cmd/nft-ruleset.txt`, `dhcp-leases.txt`, `journal.txt` | Patronus extras |

Proof: `ci/netlab/lane-n-setup-redundancy.sh` (swapped cables, LAN without address, dhcpcd manager owning the LAN, DHCP server killed by
name, reboot, bundle).
