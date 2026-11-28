# Stable NIC identity for interface roles

A role (`wan`, `lan`, `mgmt`, `optN`) belongs to a **network card**, not to a
device name. Kernel names (`eth0`, `enp3s0`) move when PCI enumeration changes
(new kernel, added card, firmware update). Patronus therefore stores, next to
each role, the card's identity and checks it at every boot. This is the same on
Gentoo OpenRC and systemd builds and on every product tier.

## What is recorded

| Field | Meaning |
|---|---|
| `hw_mac` | The **permanent** (burned-in) MAC. Never the spoofed `mac` setting; read with `ethtool -P` or sysfs when the address is unmodified. |
| `bus_hint` | Where the card sits: `pci:0000:02:00.0`, or `usb:1-2:1.0@pci:0000:00:14.0`, `virtio:virtio0@pci:...`. |

Both are recorded automatically when a role is assigned: by the installer's
first boot (`patronus apply` backfills roles it seeded from `patronus.toml`),
by the Interfaces page / setup wizard / `PUT /api/interfaces/:name`, or by
`POST /api/interfaces/:name/pin`. Roles that predate this feature are
backfilled from whatever device carries the name at the first boot after the
upgrade. Virtual devices (bonds, VLANs, bridges, tunnels) have no hardware
identity and are never pinned.

## What boot does (`patronus apply`, and web start-up)

For every interface row with a role or a pin:

* Named device still has the recorded MAC: nothing changes (bus hint refreshed).
* Exactly one present NIC has the recorded MAC under another name: the role is
  **re-pinned** to that name in one transaction, together with the addresses,
  VLAN/PPPoE parents and bond/bridge memberships stored against the old name
  (swaps such as eth0 <-> eth1 work). Rules and services use `@wan`/`@lan`
  roles, so they follow without edits.
* Several NICs share the MAC (some USB adapters): the bus hint separates them if
  it can; otherwise **nothing is changed** and a warning is raised.
* The name is now a different card and the pinned one is gone (card replaced),
  the pinned card is missing, or a re-pin would collide with another configured
  entry: **nothing is changed**, warning raised. Patronus never adopts a
  different card on its own; re-pin it deliberately (below).

## Where warnings appear

* Console / boot log: `patronus apply` prints each line with a `!` and copies it
  to `/dev/console` (when writable); the web service logs them at `warn`.
* UI: the Interfaces page shows them in the red problem banner, and the edit form
  shows the pinned MAC/bus with a "pin the role to the NIC on this name now"
  checkbox (use after replacing a card).
* API: `GET /api/interfaces` has `nic_identity` and per-role `hw_mac`/`bus_hint`;
  `GET /api/interfaces/nic-identity` returns `{pinned, present, report}`
  where `report` = `{checked_at, renames[], recorded[], warnings[]}` and each
  warning has `kind` (`missing`, `ambiguous`, `mac_mismatch`, `rename_blocked`,
  `no_identity`), `interface`, `role`, `message`.

## API

| Call | Purpose |
|---|---|
| `GET /api/interfaces/nic-identity` | Pins, NICs present now, last boot report |
| `POST /api/interfaces/:name/pin` | Record MAC + bus of the NIC currently named `:name` (400 for absent/virtual/no permanent MAC) |
| `PUT /api/interfaces/:name` with `"repin": true` | Save and re-record the pin from the live device |

Config model: `patronus_network::netconf::IfaceConfig.{hw_mac,bus_hint}`
(stored in `interfaces.hw_mac` / `interfaces.bus_hint`, migration 0290).
Logic and tests: `crates/patronus-config/src/nic_identity.rs`.
