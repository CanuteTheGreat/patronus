# The `patronus` command line

Command-line interface of the Patronus router. It works on the same configuration store
as the web page (`/var/lib/patronus/config.db`, or `--db FILE` / `$PATRONUS_DB`).

## The commands, in groups

`patronus --help` lists the commands under these headings, most used first (the
list there is made from the program and checked by CI):

| Group | Commands |
|---|---|
| Internet and network | `bgp`, `ha`, `kea-ddns`, `nic-identity`, `offload`, `udp-relay`, `metrics` |
| Firewall | `firewall`, `ipdb` |
| VPN | `edge`, `relay` |
| Wi-Fi | `wifi`, `guest`, `captive-portal` |
| Users and security | `users`, `cert` |
| Updates and backup | `update`, `config`, `import` |
| This router | `status`, `doctor`, `logs`, `apply`, `services`, `completions` |
| Automation | `cron`, `gitops`, `plugin`, `ztp` |

`patronus services` lists what is not in that list: the commands the init system
and hostapd run, the old names of commands that moved (they still work with the same
output and exit code) and the removed commands. Every command shows an example
under `patronus COMMAND --help`; `-h` is short, `--help` is long.

New names: `import xml|pfsense|opnsense|uci` (was `import-*`), `update auto ...`
(was `autoupdate`), `wifi ap ...` (was `ap-wifi`), `wifi channel ...` (was
`wifi-chan`), `ha sync|fence|gate|link|identity ...` (was `ha-*`),
`config deploy|validate` (was `deploy`, `validate`).

Shell completion: `patronus completions bash|zsh|fish` (the Gentoo package installs
the bash and fish scripts).

## What a command promises

A command that changes something says so only when it did change it: the store, a file
or the system. If it cannot, it ends with a message and a non-zero exit code. CI runs
every changing command against a real store and fails when one reports success and
changes nothing (`crates/patronus-cli/tests/truthful.rs`, list in
`tests/golden/truthful.txt`); a new command must be added there.

## Removed commands

`init`, `site`, `tunnel`, `policy` and `daemon` came from the first SD-WAN prototype. They
edited a sample YAML file that nothing read, or printed example text. They are removed;
they still exist as names, print what to use instead and exit with code 2:

| Removed | Use instead |
|---|---|
| `init` | `patronus-install` (new machine), the first-run wizard on the web page, or `patronus config import FILE` |
| `site` | the Sites page of the SD-WAN dashboard |
| `tunnel` | the web page, VPN > WireGuard |
| `policy` | the web page, Firewall and Routing |
| `daemon` | the services `patronus-web` (web page) and `patronus applyd` (applies changes) |
| `ha sync migrate-v2` | nothing converts a running old failover pair: switch failover off on the old version, update both routers, pair them again (docs/HA-MAINTENANCE.md) |

`patronus metrics traffic|health|bandwidth` now reads the kernel's counters of the real
interfaces (it printed fixed numbers before).

## Examples

```bash
patronus status                    # what is running
patronus doctor                    # setup check with PASS/FAIL and the fix
patronus metrics traffic           # bytes and packets per interface since boot
patronus metrics bandwidth         # speed per interface right now
patronus config export > backup.json
patronus config import backup.json # replace the configuration and apply it
patronus bgp peer --address 192.0.2.1 --asn 65001 --router-id 192.0.2.2
patronus bgp status
patronus firewall apply            # load the stored rules
patronus cron add nightly "0 3 * * *" "patronus ipdb update"
```

## Installation

```bash
cargo install --path crates/patronus-cli
```

The package installs the program as `patronus-cli` with a link named `patronus`.

## Other programs

- `patronus-web`: the web page and API (a service; takes no options besides `--help`/`--version`).
- `patronus-install`: the installer (`--list-disks`, interactive, or `--config FILE [--disk DEV] [--yes]`).
- `patronus-bench`: measures this machine's TCP throughput, latency, connection rate and CPU/memory use.
  It measures loopback unless you pass `--target`; forwarding, NAT and VPN speed are measured with
  `iperf3` through the router (the benchmarks that printed fixed numbers were removed).
- `patronus-cni`: the Kubernetes plugin; the container runtime calls it.

## Links

- Source and releases: https://github.com/CanuteTheGreat/patronus
- Issues: https://github.com/CanuteTheGreat/patronus/issues
