# NIC identity: port names that survive slot moves

Every setting Patronus stores for a port names a kernel device: the interface roles
(`wan`, `lan`, `optN`, `mgmt`), static addresses, DHCP server pools and RA, VPN binds, routes and
gateways, firewall and NAT rules, bond and bridge members, VLAN and PPPoE parents, device
segmentation, Wi-Fi. Kernel device names are not a property of the card: the same disk booted
with its NICs on other PCI slots (a VM moved to another hypervisor, a card moved to another slot,
a firmware update, a change of the naming policy) comes up with `enp0s3` where yesterday it had
`ens18`. Before NIC identity, such a box came up with WAN and LAN down and no firewall.

Patronus keeps the **names** stable instead of rewriting every reference:

1. Each port name is **pinned** to the card's permanent hardware MAC (`ETHTOOL_GPERMADDR`, the
   address `ethtool -P` shows; never a spoofed address or one a bond gave the port) and the bus
   position it had (`pci:0000:02:00.0`, `virtio:virtio2@pci:0000:00:12.0`, `usb:1-2:1.0@pci:...`).
2. At boot, before anything configures the network, `patronus nic-identity restore --boot`
   gives every pinned card its pinned name back. Then `patronus apply` runs as before, and every
   stored setting finds its cable.

## When a pin is recorded

* **First boot of an installation** and every later boot: present cards whose name and MAC nobody
  pinned yet are recorded (source `learned`), but only while every port name the configuration
  expects on a card is present. An installation upgraded from a version without NIC identity is
  therefore pinned at its first boot (or first `patronus apply`) with the names it is running on,
  and one that already came up with other names records nothing and says so (`LearnHeld`) instead
  of pinning the wrong state.
* **Assigning a role** on the Interfaces page, in the setup wizard or through the API pins the
  card on that name (source `assigned`), unless the name or the card is pinned already.
* **By hand**: `patronus nic-identity pin NAME [--replace]`, the Pin / Re-pin / Unpin buttons on
  the Interfaces page, `POST /api/interfaces/NAME/pin {"replace": bool}`,
  `DELETE /api/interfaces/NAME/pin`. Re-pin (`--replace`) is how a replaced card adopts the name.

Pins are a fact about this machine's hardware, not configuration: `nic_pins` and
`nic_identity_state` (migration 0290) are NON_CONFIG tables, so export/import, configuration
revisions, rollback and GitOps neither carry nor rewind them. A backup restored onto new hardware
learns the new cards at its first boot (with the names in the backup present) instead of
inheriting MACs that do not exist there.

## What the boot restore does

`patronus-nic-names.service` (systemd: ordered before `network-pre.target`, `dhcpcd`,
`systemd-networkd`, NetworkManager and `patronus-firewall`, which wants it) and
`/etc/init.d/patronus-nic-names` (OpenRC: `before net patronus-firewall`, and
`patronus-firewall` needs it) run `patronus nic-identity restore --boot` as root:

1. wait for udev (`udevadm settle`, 30 s at most), read every NIC from `/sys/class/net` plus the
   ethtool ioctl;
2. plan ([`plan_restore`]): a pinned card that came up under another name is renamed back when
   its pinned name is free afterwards, i.e. free now, held by a card that is itself renamed (a swap
   or a longer cycle), or held by a card nobody pinned, which is renamed aside to `pxparkN` and
   carries no configuration. Anything else blocks the rename, and a blocked rename blocks every
   rename that needed its card to move first (computed to a fixpoint, so two cards never end up
   with one name);
3. execute as one transaction: links that are up are taken down (only in this boot pass), every
   card goes to a temporary name (`pxtmpN`), then to its final name, links that were up come up
   again. Any failure (the kernel refuses a name, for example because it is another device's
   altname) puts every card back on the name it came up with;
4. verify every restored name now carries the pinned MAC; record new cards (see above); store the
   report for the Interfaces page and print every line to the boot log and the console.

The service never fails the boot: on a failure the names stay as they came up and the next
check (below) decides what is safe.

Nothing is guessed. These are reported and left exactly as they are:

| Finding | Meaning | What happens |
|---|---|---|
| `missing` | the pinned card is not present | nothing renamed |
| `ambiguous` | several cards share the pinned MAC and the bus position does not tell them apart | nothing renamed |
| `duplicate_pin` | two names are pinned to one card | nothing renamed |
| `mac_mismatch` | the pinned card is gone and an unknown card has the name (replaced card) | the name keeps its settings, as it did before NIC identity; re-pin to adopt the card |
| `blocked` | the pinned name is held by a virtual device or a pinned card that cannot move | nothing renamed for it or for renames that depended on it |
| `no_identity` | a configured port name is absent and was never pinned | cannot be recovered automatically; assign the port again |
| `learn_held` | configured port names are absent, so present cards were not recorded | nothing recorded |
| `parked` | an unknown card sat on a pinned name | renamed to `pxparkN`, no configuration |

## The guard in `patronus apply`

`patronus apply` (boot, reload, the second boot pass, rollback), applyd and the web UI never
rename a link. Every apply through the shipped applier registry (`patronus apply`, the root
broker `patronus applyd` that the web UI uses, the GitOps engine) first checks the live state
([`check`], `ApplierRegistry::with_guard`): a configured port name
that is carried by a card pinned to another name, or whose own pinned card is present under
another name while an unknown card has the name, is **misassigned**. Configuring it would put
that port's settings on another cable (the LAN's management access on the WAN, the WAN's DHCP
client on the LAN). Nothing is applied then (applyd and GitOps answer with the reason and
GitOps puts the store back); `patronus apply` also loads a lockdown ruleset whose
anti-lockout access is open only on ports whose card is verified (never on a misassigned port and
never on "any interface"; with none left, only the console works), prints why on the console and
exits with an error. A reboot (which runs the restore again) or a re-pin resolves it.

## Seeing it

* Interfaces page: a "NIC identity" section with what the last boot did (for example
  `WAN port came up as enp0s3; renamed back to ens18`), every pin with where its card is now, and
  Pin / Re-pin / Unpin; live findings appear in the problem banner (misassigned in red).
* `GET /api/interfaces/nic-identity`: `pins`, `present`, `boot_report`, `boot_lines`, `check`.
* `patronus nic-identity status [--json]` on the box; the boot log
  (`/var/log/patronus/boot-apply.log` on OpenRC, the journal of `patronus-nic-names` on systemd).

## Proof

* Unit tests: `patronus-config` `nic_identity::tests` (slot move, WAN/LAN swap, three-way cycle,
  shared MAC with and without a distinguishing bus position, missing and replaced cards, unknown
  card parked, dependent renames blocked to a fixpoint, duplicate pins, learning held on an
  upgraded box, up links refused outside boot, kernel refusal rolled back, rollback failure
  reported, NON_CONFIG persistence across export and revision rollback, re-pin rules),
  `patronus-network` `nic_names::tests` (first boot learns, slot move and swap restored without
  touching the configuration, report kept, guard sees an unrestored swap),
  `patronus-firewall` lockdown tests, `patronus-web` interfaces tests (role assignment pins,
  conflicts not overwritten, misassigned shown, boot report shown and never rewritten by a page).
* VM test: `tools/vmtest/scenarios/installed_firstrun.py` phase 3b boots the installed disk with
  its NICs on other PCI slots (and in swapped order), then back, and asserts the ports carry their
  pinned names, the WAN lease, the LAN DHCP server, forwarding and the firewall ruleset.

[`plan_restore`]: ../crates/patronus-config/src/nic_identity.rs
[`check`]: ../crates/patronus-config/src/nic_identity.rs
