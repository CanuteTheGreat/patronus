# NIC offload tunables

Claim C2850. Page: **NIC offload** (`/svc/offload`), API `/api/svc/offload`, CLI `patronus offload`,
code `crates/patronus-network/src/offload.rs`, migration `0285_c_nic_offload.sql`,
installed-system test `tools/vmtest/scenarios/installed_nic_offload.py`.

pfSense (System > Advanced > Networking) and OPNsense (Interfaces > Settings) let you switch hardware
offload on or off because some drivers corrupt traffic or break forwarding with it. Patronus does the
same per interface and per feature, through `ethtool -K`.

## What can be set

Only these names, nothing else ever reaches ethtool: `rx` (receive checksum), `tx` (transmit checksum),
`sg` (scatter-gather), `tso`, `gso`, `gro`, `lro`, `rxvlan`, `txvlan`, `rxhash`. Each row is
`interface` (a device name such as `enp0s3`, or a role `@wan`, `@lan`, `@opt1`), `feature`, `state` (`on` or `off`).
A feature without a row keeps the driver default.

A feature the card marks `[fixed]` in `ethtool -k` cannot be changed and is refused when you save it:
`gro is fixed off on enp0s3: this card cannot change it`. A feature the card does not list, an unknown
name, a name with shell or option text in it, and a device that does not exist are refused the same way (HTTP 400),
nothing is stored.

## When it is applied

* at every boot, in the interfaces phase, after the NIC identity step has put the pinned names back and the
  interfaces applier has run (roles are resolved to the device names of that moment);
* after every change in the UI, API or CLI;
* every 15 seconds by `patronus-applyd`: a driver reset or a link that comes up again puts features back,
  the watcher notices the difference and applies the stored setting again (quiet when nothing differs).

Switching features off runs before switching on (turning checksum off drags TSO/GSO off with it). Every
feature of every device is tried whatever happened to the one before; the failures are collected and
reported together in one error (`NIC offload: enp0s3: tso off failed (...)`), a device that is not there
at boot is a warning. After each change the state is read back: a driver that answers success but keeps the
old state is reported (`gro stays on`).

Removing a row stops managing the feature; the card keeps its present state until the next boot.

## CLI

    patronus offload show [DEVICE] [--json]      features, state now, changeable/fixed, what is set
    patronus offload set enp0s3 gro off          save and apply (refuses fixed/unknown)
    patronus offload unset enp0s3 gro
    patronus offload apply                       what the boot does

## Proof

Unit tests in `offload.rs` (parser, allowlist, fixed refusal, failure isolation, read-back, ordering) and
the installed-system test on a QEMU VM (virtio NIC) for both init systems: GRO switched off through the API is
off in `ethtool -k`, a fixed feature and unknown names are refused, a simulated driver reset is put right
by the watcher, and after a reboot the feature is still off.
