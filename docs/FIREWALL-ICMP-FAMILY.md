# Firewall rules: address family and ICMP (ping)

## What was wrong (vmtest run 63925)

ICMP is two protocols: ICMP for IPv4 and ICMPv6 for IPv6. nftables matches them with different keywords
(`icmp`, `ipv6-icmp`), and a rule written as `meta l4proto icmp` only ever matches IPv4. A rule for
"ICMP" that named no address family was written exactly like that, while the rule list said
"IPv4 + IPv6" (`any`). So "block ping" stopped `ping` and left `ping -6` answering.
TCP and UDP were never affected: `tcp dport N` matches both families.

## What a rule means now

| Rule | Means |
|---|---|
| Protocol ICMP, family "IPv4 + IPv6" (the default, API: absent or `any`) | two nft rules, one per family (`icmp` and `icmpv6`) |
| Protocol ICMP, family IPv4 only / IPv6 only | one nft rule for that family |
| Protocol ICMP, an IPv6 address in source or destination | IPv6 (as before) |
| Protocol ICMP, a host alias | both families (as before) |
| TCP or UDP, no addresses, any family | one rule, matches both families (as before) |

The rule list has a column "IP" that says `IPv4 + IPv6`, `IPv4 only` or `IPv6 only`. An API call may also say
`"protocol": "icmpv6"`: that is ICMP with family IPv6.

## ICMP types by plain name

The rule has an ICMP type (API `icmp_type`, page "ICMP type"): `any` (default), `ping` (echo request),
`ping-reply` (echo reply). Each name maps to the right type in each family (`icmp type echo-request` and
`icmpv6 type echo-request`). Anything else is refused with 400, never widened to "all ICMP".

A blocking rule (drop, reject) with type `any` skips what the network needs: IPv4 destination-unreachable,
time-exceeded, parameter-problem and ICMPv6 destination-unreachable, packet-too-big, time-exceeded,
parameter-problem, router and neighbour discovery (plain and inverse), MLD. Those are also accepted
before every user rule in the input chain (`nftables::base_table_script`), so even a rule naming nothing
cannot cut them. Ping itself is answered by default only after all user rules.

## Rules that existed before the update

A stored ICMP rule that had no family, no IPv6 address and no alias did only IPv4. The update (migration
`0127_b_icmp_family.sql`) sets its family to IPv4, so it keeps doing exactly that, no accept rule gets
wider and no drop rule stricter. The list shows it as `IPv4 only` and offers "Also IPv6" (an edit that
sets the family to both; never done by itself). The same holds for a config document exported by an
older version and restored (`import_json`): rows without `icmp_type` are pinned the same way.
A GitOps or API call that sends a new rule without a family gets both families.

## Trace, export, import

* The rule tracer reads the live ruleset: IPv4 and IPv6 pings are traced against `icmp`/`icmpv6` rules separately.
* The export of the configuration carries `ip_version` and `icmp_type` (table `firewall_rules`).
* config.xml import (OPNsense/pfSense): `ipprotocol` inet/inet6/inet46 is the family; `icmpv6` implies IPv6;
  `echoreq` is `ping`, `echorep` is `ping-reply`; other ICMP types are listed as not imported.

## Proof

Unit tests: `a_ping_rule_without_family_covers_icmp_and_icmpv6`,
`a_blocking_icmp_rule_without_a_type_never_blocks_what_the_network_needs`,
`the_migration_pins_old_icmp_rules_to_ipv4_and_leaves_the_rest`.
Installed system, OpenRC and systemd: `tools/vmtest/scenarios/installed_block_ping.py` (`vmtest.yml`).
