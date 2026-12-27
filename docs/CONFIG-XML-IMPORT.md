# Importing a pfSense or OPNsense config.xml

`patronus import-pfsense FILE`, `patronus import-opnsense FILE` and `patronus import-xml FILE [--flavor auto|pfsense|opnsense]`
read the configuration export of a pfSense CE/Plus or OPNsense box (Diagnostics > Backup, `config.xml`) and turn it into Patronus
configuration. It works offline on the file; nothing has to be reachable.

## Safe by default

- **Dry run is the default.** The command prints a coverage table, the list of everything that was skipped with the reason, the
  sections of the file that have no mapping at all, and a **row diff** of the store as it would look afterwards (computed on a
  scratch copy: the live store and the running system are not touched).
- `--apply` takes a configuration generation first (kind `import`, see CONFIG-GENERATIONS.md), writes the store and applies it
  through the normal apply path. If the apply fails the previous configuration is put back. `--confirm-in SECONDS` arms the
  commit-confirmed timer (the router reverts by itself unless you confirm).
- `--stage` writes the store only; review with `patronus apply --dry-run`, then `patronus apply`.
- A second import of the same file adds nothing (rules, NAT rules, aliases, routes, leases are matched by name/address).

## Mapping the interfaces

pfSense and OPNsense name their ports `em0`, `igb1`, `vtnet0`. Pass the Patronus device with `--map`, by logical name or by
the physical device:

    patronus import-opnsense config.xml --map wan=enp0s2 --map lan=enp0s3 --apply

A VLAN follows the mapping of its parent (`vtnet0.20` becomes `enp0s3.20`). Without `--map` the source names are kept and the
dry run still lists them, so a wrong name is visible before anything is written.

## What is imported

| Area | pfSense | OPNsense | Patronus |
|---|---|---|---|
| Interfaces | `interfaces`: static IPv4, DHCP, MTU, DHCPv6/SLAAC/static IPv6, gateway of a static interface | same | interface rows with role `wan`, `lan`, `optN` |
| VLANs | `vlans` | `vlans` | 802.1Q/802.1ad VLAN interfaces named `<parent>.<id>` |
| DHCP | `dhcpd` pools (range, lease time, domain, DNS servers), static maps | `dhcpd` and the 26.x `dnsmasq` ranges and hosts with a MAC | DHCP pools and static leases |
| Aliases | `aliases` of type host, network, port (a nested alias of the same kind is flattened one level) | `OPNsense/Firewall/Alias` | firewall aliases (nft sets `alias_<name>_v4/_v6/_ports`) |
| Filter rules | `filter/rule` | `OPNsense/Firewall/Filter/rules` (ordered by sequence) | firewall rules; aliases are referenced as `$name`, "this firewall" destinations become input rules, `tcp/udp` becomes two rules, policy-routing gateway is kept when the gateway is imported |
| Port forwards | `nat/rule` | `nat/rule` | DNAT rules (target, local port, per-rule reflection) |
| Outbound NAT | hybrid / advanced rules | same | masquerade / SNAT; mode `automatic` is a Patronus default |
| Gateways, groups | `gateways` | `OPNsense/Gateways`, `gateways` | gateways with monitor address, gateway groups with tiers |
| Static routes | `staticroutes` | `staticroutes` | static routes via the named gateway's address |
| System | hostname, domain, time zone, DNS servers, NTP servers | same | general, DNS upstreams and local domain, NTP servers |
| DNS host overrides | `unbound/hosts`, `dnsmasq/hosts` | `OPNsense/unboundplus/hosts` | DNS host records |

## What is skipped, and why

Everything below is named in the report, with a reason; nothing is dropped silently.

- **Users, groups, password hashes, API keys, private keys, certificates, CAs, IPsec/WireGuard/OpenVPN keys, SNMP communities:**
  secrets are never copied. Accounts have to be created on Patronus (their own password or key); certificates are imported on the
  Certificates page. Only the user names appear in the report.
- **VPN definitions** (IPsec, OpenVPN, WireGuard of both products): not converted; re-create them on the VPN pages (the keys do
  not travel).
- **Floating rules, inverted (`not`) matches, rules with direction `out`, rules on VPN interface groups, protocols other than
  tcp/udp/icmp/any:** reported per rule.
- **URL-table, GeoIP, nested (network group), MAC and other dynamic alias types, host names inside aliases:** reported per alias
  or entry (use a feed alias).
- **Bridges, LAGG, GRE/GIF, PPPoE/L2TP/PPTP uplinks, wireless clones, virtual IPs/CARP, interface groups, traffic shaper,
  captive portal, cron, syslog, sysctl tunables, HA sync, Kea DHCP, DHCPv6/RA settings:** no import (listed under "sections
  without a mapping").
- IPv6 prefix tracking (`track6`, `idassoc6`): configure the WAN's DHCPv6-PD on the interface page.

## Reading the report

    coverage:
      area                            found  imported  skipped
      interfaces                          3         3        0
      firewall rules                     13        13        0
      ...
    skipped (N):
      users and groups: user root: not imported: ...
    sections without a mapping (N):
      OPNsense/Wireguard: WireGuard instances and peers ...

## Parser limits

The reader is a small purpose-built XML parser: `<!DOCTYPE` and `<!ENTITY` are refused (no external entities, no entity
expansion), only the five predefined entities and numeric references are decoded, and there are limits of 16 MiB, nesting depth 48
and 400 000 elements. Reading is done in the CLI process of the operator; nothing is fetched.

## Tests

- Unit tests (`cargo test -p patronus-cli --bins import_xml`): parser safety, both sanitized samples (`ci/fixtures/config-xml/`:
  a real OPNsense 26.7 export and a pfSense CE config, with hashes, keys and certificates removed), store round trip, re-run.
- Installed system: `tools/vmtest/scenarios/installed_configxml.py` (`--arg flavor=pfsense|opnsense`) installs the ISO in QEMU,
  uploads the sample, shows the dry run, applies, and proves the effects in the kernel on both init systems: VLAN interface and
  address, alias elements in the nft set, rules rendered against the sets, DNAT, static route in the routing table, a LAN client
  VM gets an address from the imported pool and its static lease and resolves the imported DNS host record, all again after a
  power cut. CI: `.forgejo/workflows/vmtest.yml` job `config-xml-import`.

Not covered: a web upload endpoint (the import is a CLI/offline operation), WireGuard/IPsec/OpenVPN conversion, Kea DHCP.
