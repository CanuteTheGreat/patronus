-- Stable NIC identity for interface roles. Device names (eth0, enp3s0, ...) move when the
-- kernel enumerates PCI differently; the role must follow the card. Recorded when a role is
-- assigned and checked at boot (patronus_config::nic_identity).
--
-- hw_mac: the NIC's PERMANENT hardware MAC (never the spoofed `mac` column above).
-- bus_hint: where it sits (`pci:0000:02:00.0`, `usb:1-2:1.0@pci:...`); separates cards that
--           share a MAC and shows the admin which slot the role belongs to.
ALTER TABLE interfaces ADD COLUMN hw_mac TEXT;
ALTER TABLE interfaces ADD COLUMN bus_hint TEXT;
