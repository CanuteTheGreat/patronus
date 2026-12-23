# Gentoo integration

Patronus is packaged as the ebuild `net-firewall/patronus`. The USE flags choose which parts are compiled in. A USE flag that is declared in the ebuild does not mean the feature is finished or that its daemon is installed: see [KNOWN-GAPS.md](KNOWN-GAPS.md) for what worked on the published image on 2026-12-22.

## Add the overlay

```bash
eselect repository add patronus git https://github.com/CanuteTheGreat/patronus-overlay.git
emerge --sync patronus
emerge net-firewall/patronus
```

The overlay is a mirror of the ebuilds in this repository (`gentoo/net-firewall/patronus`). Updates and support scope: [UPDATE-POLICY.md](UPDATE-POLICY.md).

## USE flags

The authoritative list is the `IUSE` line of the ebuild in the repository. Groups, as declared:

| Area | Flags |
|---|---|
| Interfaces | `web`, `cli`, `api`, `dashboard` |
| Firewall backend | `nftables` (default), `iptables` |
| Network services | `dhcp`, `dns`, `unbound`, `bind`, `dnsmasq`, `kea`, `ntp`, `multiwan` |
| VPN | `vpn`, `wireguard`, `openvpn`, `ipsec` |
| HA | `ha` |
| Monitoring | `monitoring`, `prometheus`, `netflow`, `collectd` |
| Other | `vlan`, `qos`, `tc`, `syslog`, `sdwan`, `dynamic-routing` and more |
| Intrusion detection | `intrusion-detection`, `suricata`, `snort` |

Known mismatches between flags and the product (2026-12-22):

* `captive-portal`: the flag is declared, but the captive portal is in progress and not merged. Enabling the flag does not give you a captive portal.
* `acme`: no part of the product calls an ACME client; there is no certificate manager.
* `ipsec`, `openvpn`, `suricata`: the published image is built without these daemons; the features show errors until the packages are installed.

## Build from source

```bash
git clone https://github.com/CanuteTheGreat/patronus.git
cd patronus
cargo build --release
```

The ISO build and the CI that tests it are described in [BUILDING.md](https://github.com/CanuteTheGreat/patronus/blob/main/BUILDING.md).

## Architectures

x86_64 and aarch64 are built; aarch64 is tested under QEMU emulation only. riscv64 is not built or tested (see the [roadmap](ROADMAP.md)).
