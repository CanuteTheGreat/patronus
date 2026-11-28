-- Stable NIC identity (patronus_config::nic_identity, docs/NIC-IDENTITY.md).
--
-- Kernel device names (eth0, ens18, enp3s0) move when the same disk boots with the NICs on other
-- PCI slots, after a firmware or naming-policy change, or on another hypervisor. Every stored
-- reference (roles, addresses, DHCP/RA, VPN, routes, firewall, bonds, bridges, VLAN parents) is a
-- device NAME, so Patronus keeps the names stable instead: each name is pinned to the NIC's
-- permanent hardware MAC, and at boot, before any network configuration, the NIC with that MAC is
-- given that name again (`patronus nic-identity restore --boot`).
--
-- These are hardware facts of this machine, not configuration: both tables are NON_CONFIG
-- (export/import, revisions and rollback neither carry nor rewind them; a backup restored onto
-- new hardware learns that hardware's NICs).
CREATE TABLE IF NOT EXISTS nic_pins (
    name        TEXT PRIMARY KEY,      -- kernel device name the configuration uses
    hw_mac      TEXT NOT NULL,         -- PERMANENT MAC (ETHTOOL_GPERMADDR), lower-case colon form
    bus_hint    TEXT,                  -- where it sat when pinned (pci:0000:02:00.0, usb:...@pci:...)
    source      TEXT NOT NULL,         -- learned (boot/apply) | assigned (role set in UI/API) | manual (re-pin)
    recorded_at INTEGER NOT NULL
);

-- key/value state: 'boot_report' = JSON of what the last boot-time restore did
CREATE TABLE IF NOT EXISTS nic_identity_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
