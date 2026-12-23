-- Lane B: interface groups and floating rules.
-- A group is a named list of interfaces (devices or `@role` tokens, resolved at apply time, so
-- re-assigning a NIC never strands a group). A rule or NAT rule names it as `@group:NAME` in its
-- interface field; the firewall renders it as the nft set `ifgrp_NAME` (docs/FIREWALL-INTERFACES.md).
CREATE TABLE IF NOT EXISTS interface_groups (
    name TEXT PRIMARY KEY,
    description TEXT,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS interface_group_members (
    group_name TEXT NOT NULL REFERENCES interface_groups(name) ON DELETE CASCADE ON UPDATE CASCADE,
    member TEXT NOT NULL,        -- device name or @role
    position INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (group_name, member)
);
-- Floating rule direction "any": the rule's interface list matches the inbound OR the outbound
-- interface of a packet (the default 0 = the list matches the inbound interface, or the outbound
-- one in the output chain; an outbound-only rule keeps its list in interface_out).
ALTER TABLE firewall_rules ADD COLUMN match_either INTEGER NOT NULL DEFAULT 0;
