# Floating rules and interface groups

A firewall rule or NAT rule names its interfaces in one field. Besides `any`, one device (`eth1`) or one
role (`@lan`, `@wan`, `@optN`, `@mgmt`) it now takes

* a **list**: `@lan,@wan,eth3` (comma separated, spaces ignored, duplicates dropped)
* an **interface group**: `@group:trusted`
* any mix of those: `@group:trusted,@wan`

The list is rendered as an nft set: `iifname { "eth1", "eth5" }`; a field that is exactly one group is the
named set of the group: `iifname @ifgrp_trusted` (the table declares `set ifgrp_<name> { type ifname; }` for
every group, filled with the group's devices at apply time). A single role that several interfaces hold
keeps the old layout (one rule per device).

## Semantics

* Order is the rule order: the first matching rule wins, exactly as for single-interface rules.
* An unassigned role, an unknown or empty group resolves to nothing. With nothing left the rule is
  **skipped with a warning** (never widened to "any interface"); with some tokens left it applies to those and
  warns about the others.
* Chains `input`, `forward`, `output`. `direction` (API field of a rule) says which side of the packet the
  `interface` list names: `in` (default; the output chain always means out), `out` (forward chain: the list is
  the outbound interface), `any` (the inbound OR the outbound interface; two nft rules). `in` + `interface_out`
  keeps working in the forward chain (list on both sides). `any` cannot be combined with `interface_out`.
  An input rule cannot be `out`, an output rule cannot be `in` (400).
* GET returns the same shape you PUT: `interface`, `interface_out`, `direction` (`in|out|any`).
* NAT rules take the same field (`interface`): outbound masquerade/SNAT, port forwards, 1:1.

## Interface groups

Stored in `interface_groups` + `interface_group_members` (migration 0120), part of the configuration
store (export/import, generations, rollback, the HA `firewall` sync section) and a GitOps kind
(`kind: InterfaceGroup`, `spec: {members: [..]}`). Members are device names or role tokens, resolved at apply
time, so re-assigning a NIC moves it in or out of the group without touching the rules. A group cannot contain a
group.

| Method | Path | |
|---|---|---|
| GET | `/api/firewall/interface-groups` | `[{name, description, members, token, devices, used_by}]` (`devices` = what the members resolve to now) |
| POST | `/api/firewall/interface-groups` | `{name, description, members: [..]}` (201); names: a letter, then letters/digits/`_`, at most 24 |
| GET/PUT/DELETE | `/api/firewall/interface-groups/:name` | PUT replaces the members; any change re-applies the firewall (undone if the apply fails) |

DELETE of a group a rule or NAT rule still names is refused (400 `Invalid request: interface group X is used by
rule "..."; remove it from those first`). The rule form offers `GET /api/firewall/interfaces` (roles, groups, devices).

## Limits

A VRF member's input rules are rewritten to also match the VRF device only for the single-device layout, not
inside lists or groups: name the VRF device in the list.

Proof: `ci/netlab/lane-b-interface-groups.sh`, unit tests in `patronus-firewall` (`ifgroups.rs`, `applier.rs`) and
`patronus-web` `state/firewall.rs`.
