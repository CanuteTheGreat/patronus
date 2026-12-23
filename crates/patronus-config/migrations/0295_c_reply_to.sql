-- Reply routing ("reply-to", pfSense/OPNsense): replies to connections that CAME IN on an
-- uplink leave by that uplink, whatever the default route is. On by default for every
-- interface with the WAN role (or an upstream gateway); 0 turns it off for one interface.
-- Rendered by patronus-firewall (conntrack marks, mask 0xff000000) and patronus-network
-- routes (one table + fwmark rule per uplink). docs/REPLY-ROUTING.md.
ALTER TABLE interfaces ADD COLUMN reply_to INTEGER NOT NULL DEFAULT 1;
