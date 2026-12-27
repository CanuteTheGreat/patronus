-- Custom DHCPv4 options per pool (patronus-network/src/dhcp_options.rs): a JSON
-- list of {name?, code?, type?, value, vendor}. NULL/empty = none. Part of the
-- dhcp_pools row, so exports, revisions, generations and HA sync carry it.
ALTER TABLE dhcp_pools ADD COLUMN custom_options TEXT;
