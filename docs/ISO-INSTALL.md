# Installing Patronus from the live ISO

Patronus ships a Gentoo-based **live + installer ISO** (x86_64 UEFI **and** legacy BIOS, aarch64 UEFI; hybrid:
the same file boots from a CD/VM *and* from a USB stick; see "Architectures"). It contains a **guided installer** (a text-mode wizard that works on a VGA/laptop screen and on a serial
console), an **unattended installer** driven by an answer file, and a live system you can look around in.
There is no default password anywhere: the installer makes you set one, and SSH on the installed system is
key-only unless you opt in.

## Download

| | URL |
|---|---|
| Latest **daily** test build (rolling pre-release, replaced after the QEMU test passed) | `https://patronus.errant.solutions/download/patronus-server-openrc-daily-x86_64.iso` |
| SHA256 of the daily | `https://patronus.errant.solutions/download/patronus-server-openrc-daily-x86_64.iso.sha256` |
| **Stable** build (only for `v*` releases that met the criteria below) | `https://patronus.errant.solutions/download/patronus-server-openrc-<tag>-x86_64.iso` (tag like `v0.2.0`) |

Always verify: `sha256sum -c patronus-server-openrc-daily-x86_64.iso.sha256` (run it next to the downloaded files).

> **Headless first:** Patronus is an appliance. Console (serial or VGA) + SSH + web UI + the unattended answer-file install are the supported way in on every architecture; there is no desktop. What is in the image, what is live-only, what is gated: [HEADLESS.md](HEADLESS.md).

### Image names

`<product>-<desktop-env or "server">-<init>-<channel>-<arch>.iso` (one scheme for Horcrux and Patronus, defined in `gentoo/live-iso/common/image-name.sh`): Patronus ships `server` images (no desktop, a firewall appliance) with `openrc` or `systemd`, channel `daily` or a release tag, arch `x86_64` or `aarch64`.
Old names keep working: the product-domain URL of `patronus-daily-<arch>.iso` (and its `.sha256` / `-test-evidence.tgz`) and of `patronus-<tag>-<arch>.iso` answers **301** to the new name.

| old name | new name |
|---|---|
| `patronus-server-openrc-daily-x86_64.iso` | `patronus-server-openrc-daily-x86_64.iso` |
| `patronus-server-openrc-daily-aarch64.iso` | `patronus-server-openrc-daily-aarch64.iso` |
| `patronus-<tag>-<arch>.iso` (stable) | `patronus-server-openrc-<tag>-<arch>.iso` |

The workflow's `only=` input and the status marker use `<desktop env>-<init>-<arch>`: `only=server-openrc-x86_64`, marker `daily-status-server-openrc-x86_64` (old: `daily-status`, `daily-status-aarch64`). The `.sha256` file names the NEW file name.

## OpenRC or systemd

Every edition and architecture is built on both init systems. The two images are the same product with the same installer; the file names differ only in the `<init>` token (`patronus-server-openrc-daily-x86_64.iso` and `patronus-server-systemd-daily-x86_64.iso`). The installed system keeps the init system of the ISO you booted: the installer has no switch for it. The systemd images use the same script-based initramfs and the same services, shipped as systemd units instead of OpenRC scripts.

A systemd download is listed on the download page only after its image was published, and images are published only after the QEMU tests passed, so a systemd image that is not listed yet has not passed.

## Architectures

| arch | boot | serial console | built on | tested with | assets |
|---|---|---|---|---|---|
| **x86_64** | UEFI **and** legacy BIOS (hybrid ISO) | `ttyS0` | CI host (`kvm-x86_64` runner) | QEMU/KVM, OVMF + SeaBIOS | `patronus-server-openrc-daily-x86_64.iso` |
| **aarch64** | UEFI only (GRUB `arm64-efi`, `EFI/BOOT/BOOTAA64.EFI`); there is no BIOS on arm64 | `ttyAMA0` (PL011) | CI host/05 (`arm64` runner, native Graviton build, no emulation) | QEMU `virt` + AAVMF; **TCG** (the Graviton hosts have no `/dev/kvm`), timeouts x3 | `patronus-server-openrc-daily-aarch64.iso` |
| riscv64 | UEFI only (GRUB `riscv64-efi`) | `ttyS0` | not built in CI yet | not tested | - |

Per-architecture facts (stage3 tag, GRUB target, EFI file name, serial device, squashfs filter, the **per-arch
binhost**) live in `build/live-iso/common/arch/<arch>.env|.binrepos.conf|.make.conf`. The rootfs build checks that
the binhost serves the rootfs's own `CHOST` (so an aarch64 build can never pull x86 packages or silently fall back
to compiling everything), and the BuildKit cache mounts are keyed by arch. Download URLs:

| | URL |
|---|---|
| daily aarch64 | `https://patronus.errant.solutions/download/patronus-server-openrc-daily-aarch64.iso` (+ `.sha256`) |
| stable aarch64 | `https://patronus.errant.solutions/download/patronus-server-openrc-<tag>-aarch64.iso` |

Each architecture has its own job, its own assets and its own status marker (`daily-status-server-openrc-x86_64`,
`daily-status-server-openrc-aarch64`), so a failing arch never blocks the other. Test evidence is attached per arch
(`patronus-server-openrc-daily-<arch>-test-evidence.tgz`). Build one yourself on a native host: `ARCH=aarch64 build/live-iso/build.sh -o ./iso`
(`ALLOW_EMULATED=1` is needed to build a foreign arch under qemu-user; not supported for the app stage).
On arm64 machines the ISO is written to the stick exactly as on x86 (`dd`); firmware must be UEFI (Secure Boot can stay on after the one-time key enrollment, tested in a virtual machine only: see [Secure Boot](#secure-boot)).
Test it in QEMU: `qemu-system-aarch64 -machine virt -cpu max -m 4G -drive if=pflash,format=raw,readonly=on,file=AAVMF_CODE.fd -drive if=pflash,format=raw,file=VARS.fd -device qemu-xhci -device usb-storage,drive=iso -drive if=none,id=iso,file=patronus-server-openrc-daily-aarch64.iso,format=raw -device virtio-gpu-pci -device usb-kbd -serial stdio`.

**riscv64** is not in CI: there is no RISC-V runner, the official binhost has only ~600 riscv64 packages (about 40 of the
ones the image needs would compile from source under emulation: QEMU, libvirt, docker, ZFS, GRUB, dracut, ...), no
`rust:bookworm` image and no `trunk` binary exist for it, and the registered binfmt handler needed for emulated builds is not present on the
runners. The code paths are ready (`arch/riscv64.env`, harness `--arch riscv64`); what is missing is a native builder or a
cross-compile stage for the app plus a long-running weekly emulated job.

## Write it to a USB stick (this ERASES the stick)

Linux (replace `/dev/sdX` - check with `lsblk`; **not** a partition like `sdX1`):

    sudo dd if=patronus-server-openrc-daily-x86_64.iso of=/dev/sdX bs=4M conv=fsync status=progress
    sync

macOS: `diskutil list`, `diskutil unmountDisk /dev/diskN`, then
`sudo dd if=patronus-server-openrc-daily-x86_64.iso of=/dev/rdiskN bs=4m`.

Windows: [Rufus](https://rufus.ie) -> select the ISO -> when asked choose **"Write in DD Image mode"**
(not "ISO Image mode"), or use balenaEtcher / `dd` for Windows. Ventoy also works.

The stick is a GPT disk with an EFI System Partition plus the ISO9660 data, so it boots on UEFI
machines (via `EFI/BOOT/BOOTX64.EFI`) and on BIOS machines (GRUB in the MBR).

## Boot menu

1. **Install Patronus (guided installer)** - the default entry; starts the wizard on the screen (tty1).
2. *Install Patronus - serial console (ttyS0 115200)* - the same wizard on the serial port (headless boxes, QEMU).
3. *Automated install from an answer file (ERASES the target disk)* - see "Unattended install"; if no
   answer file is found it falls back to the guided installer.
4. *Patronus - live system (no install)*, *live system, serial console* - a root shell on the console
   (no password: physical access only; **sshd is off** and root's password is locked).
5. *Install Patronus - safe graphics (nomodeset)* - the wizard with `nomodeset` for odd GPUs.

Pick the entry with the arrow keys within 5 s, otherwise the guided installer starts.

## The guided installer

Keys: **Tab / Shift-Tab / Up / Down** move between fields, **Enter** goes to the next field (and presses the
highlighted button), **Left / Right / Space** change a choice or tick a box, in a list **type to filter**,
**Ctrl-U** clears a field, **Ctrl-L** repaints, **Esc** asks whether to abort. Nothing is written to a disk
before you type `ERASE` on the summary screen.

1. **Language, keyboard and time zone** - installed-system locale, console keymap, time zone (type to filter the list).

   ![language, keyboard, time zone](images/installer/patronus/01-language-keyboard-timezone.png)

2. **Target disk** - every internal disk with model, size, bus type and its existing partitions; the USB stick you booted from is hidden.

   ![target disk](images/installer/patronus/03b-target-disk-selected.png)

3. **Interface assignment** (like OPNsense option 1) - choose the WAN and LAN interface from the list of NICs with link state, MAC and driver, or pick *Auto-detect* and unplug/replug the cable to identify a port. A Wi-Fi adapter can be the WAN (scan, SSID, passphrase) on NIC-less devices.

   ![interface assignment](images/installer/patronus/04b-interface-assignment-filled.png)

4. **WAN / LAN addressing** - host name (FQDN); WAN by DHCP or static address / gateway / DNS; the LAN address (default `192.168.1.1/24`), which is also where the web UI listens.

   ![WAN / LAN addressing](images/installer/patronus/05b-wan-lan-addressing-filled.png)

5. **Administrator account** - REQUIRED password (min. 12 characters, mixed, no guessable words; confirm; strength meter), an optional SSH public key, the notification e-mail, and the opt-in for SSH password login (off by default, with a warning when ticked). The password is for the console login (`root`). There is no web `admin` account: the web UI signs in with a system user of the installed box (group `patronus-admin`, see [WEB-LOGIN.md](WEB-LOGIN.md)), and `root` cannot sign in to the web UI. The installer also asks for a notification e-mail address and requires it.

   ![administrator account](images/installer/patronus/06b-administrator-account-filled.png)

6. **Summary** - everything you chose; you must type `ERASE` to confirm the wipe.

   ![summary](images/installer/patronus/07b-summary-confirmed.png)

7. **Installing** - progress bar and live log (full log: `/var/log/live-installer.log`).

   ![installing](images/installer/patronus/08-installing.png)

8. **Finished** - the web UI URL, how to log in, and a *Reboot* button (remove the stick first).

   Known problem (audit of 2026-12-22): older captures and this screen show `https://<ip>:8443/` and `admin` as the web login. Both are out of date. Fresh installs serve the web UI on the standard HTTPS port 443 (port 80 redirects to it), and `admin` is a reserved name that is not an account on the installed system. Use the system user from [WEB-LOGIN.md](WEB-LOGIN.md); the screen itself is product code and is not fixed yet.

The screenshots are real QEMU screen captures of the VGA console (`qemu-test.py --flow tui-vga`), taken by
the nightly test.

After the install: remove the stick and boot. The web UI is at `https://<ip>` (self-signed
certificate; sign in with the system administrator user, not `admin`: see [WEB-LOGIN.md](WEB-LOGIN.md)). The first-boot ruleset puts anti-lockout (SSH + web UI) on the LAN; the WAN drops everything inbound.

## Graphical installer (default)

The default boot entry, **Graphical install**, starts a kiosk (the `cage` Wayland compositor, one fullscreen window) running a
GTK4 installer. It is the same installer as the text one - both walk the same *stages* and write the same answer-file model - with:

* one screen per stage, a **step sidebar**, **Back / Next** (Alt+Left / Alt+Right), and an **Advanced options** expander on every screen that has expert settings;
* a **live disk-layout preview** (ESP/BIOS-boot, `/boot`, swap, root drawn to scale, next to the partitions that will be destroyed);
* **link state per NIC** (up / no link / Wi-Fi, address) refreshed live on the network screen;
* **mouse, keyboard and touch**: large hit targets, an **on-screen keyboard** (top right) for machines without a keyboard, a searchable list instead of drop-downs for long lists (time zone, keyboard layout);
* **HiDPI**: the interface scales with the screen (override with `LIVEINST_SCALE=2`), plus **High contrast** and **Larger text** switches (top right);
* product branding (colour and monogram from the product profile).

If there is no usable display (no DRM device, `nomodeset`, a serial console, or the GUI cannot start) the installer **falls back to the text
installer automatically**. The text installer can also be chosen directly: boot entry *Install (text mode)* (hotkey `2`). In the *Serial console* submenu the
*Graphical install* entry keeps the GUI on the screen and gives the UART a root shell (support, tests). The keyboard layout chosen on the first screen is applied to the compositor too.

Support and tests: `/usr/libexec/live-installer-atspi tree|press|focus|settext` talks to the GUI through AT-SPI (the accessibility tree
is complete: every control has a name), and `/run/live-installer/gui-status.json` records the current screen.

### Install stages

The installer is a list of small stages, like FreeBSD's `bsdinstall`. Each stage can describe what it will do (`plan`) without touching
anything, and applies it in sequence. The GUI, the text installer and the answer file all run the same list; `live-installer --plan --answers
answer.toml` prints the plan of an answer file.

| stage | what it does |
|---|---|
| `keymap` | install type (**Server**, default; *Workstation* is reserved for a later desktop profile), language, keyboard layout, time zone |
| `hostname` | host name (FQDN) |
| `disk` | file system, disk(s), partition layout (**ZFS** single/mirror by default, XFS fallback, ext4 manual) - see *File system and disk encryption* |
| `extract` | copy the system image to the new root |
| `rootpass` | administrator password (console `root`), e-mail, optional SSH key |
| `netconfig` | interfaces and addressing (link state live; Wi-Fi) |
| `services` | which optional services start at boot |
| `hardening` | SSH on/off, key-only (password login is an opt-in with a warning), kernel/network sysctl hardening, login-first vs open console menu |
| `use_flags` | Portage USE flags (below) |
| `finish` | boot loader, unmount |

On a **Server** install the graphical stack is removed again from the installed system (it is live-only); a future Workstation install keeps it.

### USE flags

The **Software** screen (graphical and text) lists *every* Portage USE flag with its description, grouped (security, networking,
virtualization, storage, graphics, audio/video, hardware, compression, languages, documentation/development, internationalization) and searchable by flag, description or package.

* **Presets**: *Recommended* (the tested image defaults; every package stays a pre-built binary), *Minimal* (no desktop/sound/docs/debug features), *Full* (extra protocols, compression, hardware features).
* **Portage sanity check**, live while you click: `REQUIRED_USE` violations are explained in plain language ("because 'c' is on, 'a' must be on"), USE-dependency and blocker conflicts between installed packages are reported the way Portage would, **product-critical flags** (listed in the profile, e.g. the QEMU/libvirt flags Patronus needs) are hard errors, and **security warnings** appear when a protective flag (`pam`, `ssl`, `seccomp`, ...) is switched off or a risky one (`debug`, `X` on a server) is switched on. Errors block *Next*.
* **Binary or source?** The installed system boots from the image's binaries. Every package whose USE set you change must be rebuilt from source later (`emerge`); the page shows how many, with a time and build-space estimate (heuristic, 4 cores). The choices are written to `/etc/portage/package.use/00-live-installer` and the package list to `/etc/live-installer/use-rebuild-pending`.
* Data source: `/usr/share/live-installer/portage-meta.json.xz` (about 37 KiB), generated at build time from the Portage tree (`use.desc`, `use.local.desc`) and the installed-package database (IUSE, USE, REQUIRED_USE, USE-dependent dependencies, blockers); the Portage tree itself is not shipped.

Answer file keys (all optional; see also the examples above):

```toml
[global]
install_type = "server"            # only "server" today

[services]
disable = ["docker"]               # optional services only (see the services screen)

[hardening]
ssh = true                         # false = no SSH server
sysctl = true                      # kernel/network hardening
ssh_password_auth = false
console_menu_open = false

[use_flags]
preset = "minimal"                 # recommended | minimal | full
enable  = ["spice"]
disable = ["debug"]                # checked with the same sanity check as the GUI; errors abort with ANSWER-FILE-ERROR
```

## Unattended install (answer file)

Boot the *Automated install* entry with an **answer file** available in one of two ways:

* a volume (USB stick, disk, virtual disk) whose file-system label is **`PATRONUS-ANSWERS`** (ext4, FAT or ISO9660) holding `answer.toml`; or
* the kernel argument `patronus.answers=https://server/answer.toml` (press `e` on the GRUB entry).

The file **must** carry a root password **hash** (never a plain password) and/or an SSH public key - without
either the installer refuses, because the system would be unreachable. Make a hash with
`openssl passwd -6` or `mkpasswd -m sha-512`.

```toml
[global]
keyboard = "us"
timezone = "Europe/Berlin"
wifi_country = "DE"                       # optional two-letter Wi-Fi regulatory country, stored in /etc/patronus/country; omit it and the Wi-Fi page warns until it is set
hostname = "patronus-1.example.com"
email = "ops@example.com"
root_password_hash = "$6$....."          # console login; omit if you only want key login
ssh_keys = ["ssh-ed25519 AAAA... admin@laptop"]
ssh_password_auth = false                 # default false: key-only root SSH

[disk]
# filesystem = "zfs"                      # omit it: the installer picks ZFS (>= 8 GB RAM, ZFS module available) or XFS; "ext4" is a manual choice only
# zfs_raid = "mirror"                     # with filesystem = "zfs" and two disks: disks = ["/dev/sda", "/dev/sdb"]
# encryption = "none"                     # default "auto": encrypted only with a working TPM 2.0 (never a passphrase), see below
disks = ["first"]                         # or ["/dev/nvme0n1"]; "first" = first internal non-USB disk >= 8 GB

[network.wan]
iface = "auto"                            # NIC name, or auto = first wired NIC with a link
mode = "dhcp"                             # or static: address / gateway / dns

[network.lan]
iface = "auto"                            # auto = the next wired NIC
address = "192.168.1.1/24"
```

The installed system has no built-in web `admin`: the web UI signs in with a system user in group `patronus-admin` (PAM; see [WEB-LOGIN.md](WEB-LOGIN.md)), and `root` is refused there. Known problem (audit of 2026-12-22): an answer-file install created only `root`, so no web login existed after it, and console login with the example password hash did not work in that test. Until that is fixed, use the guided installer if you want a web login at once, or give an SSH key in the answer file and add a web user afterwards as WEB-LOGIN.md describes (that second route was not tested).
The installer powers the machine off when it is done (`AUTOINSTALL-OK` on the console and in
`/var/log/autoinstall.log`). Invalid answer files stop with `ANSWER-FILE-ERROR ...` lines and start the guided installer instead.

### Bonds (LAGG / LACP), VLANs, PPPoE and a management network

The box can come up on a switch trunk at its **first boot, with nobody at the console**: WAN, LAN and an optional management
network may each sit on a plain port, a **bond** (LAGG: `802.3ad` LACP, `active-backup` or `balance-xor`) or a **VLAN tag**
(1-4094) on either; the WAN can be DHCP, static or PPPoE, also over a VLAN. When a management network is set, the anti-lockout
rule and the web UI move there and - by default - SSH and the web UI answer **only** on that network (a firewall rule placed ahead
of every user rule, so an "allow LAN to the firewall" rule cannot reopen them; setting `firewall.mgmt_only` - a checkbox on the Interfaces page,
`PUT /api/firewall/mgmt-only` and the declarative config - turns that off later).

The installer does not configure these devices itself. It writes them into the first-boot bootstrap file
`/etc/patronus/patronus.toml` (`[network]` roles, `[[network.bond]]`, `[[network.vlan]]`, `[firstboot]`); at the first boot
`patronus apply` seeds the config store from that file once and the interfaces applier creates the bond and the VLANs, so the
result is ordinary, editable configuration (Interfaces page, export/plan/apply). The same keys are read by the router tier's first
boot (same binary, same bootstrap parser).

```toml
[[network.bond]]                  # one bond can carry several networks (a trunk)
name = "bond0"
members = ["enp1s0", "enp2s0"]
mode = "802.3ad"                  # 802.3ad (LACP; the switch ports need LACP) | active-backup (any switch) | balance-xor
hash = "layer2+3"                 # layer2 | layer2+3 | layer3+4 (802.3ad, balance-xor)
lacp_rate = "fast"                # slow (default) | fast (802.3ad)

[network.wan]
iface = "bond0"                   # a port, a bond, or: bond = ["enp1s0", "enp2s0"] (+ bond_mode, bond_hash, lacp_rate, bond_name)
vlan = 100                        # 1-4094; 0 or absent = untagged
mode = "dhcp"                     # dhcp | static (address, gateway, dns) | pppoe (pppoe_user, pppoe_password, pppoe_service)

[network.lan]
iface = "bond0"                   # or "none" for no LAN
vlan = 30
address = "192.168.30.1/24"

[network.mgmt]                    # optional management network
iface = "bond0"                   # a port or a bond
vlan = 20
address = "10.20.0.1/24"          # mode = "static" (default) or "dhcp"; optional gateway
only = true                       # SSH + web UI answer only here (default true)
```

After that install, `https://10.20.0.1/` answers on VLAN 20 at the first boot and `http://10.20.0.1/` redirects to it; the LAN
and WAN VLANs do not offer SSH or the web UI. `live-installer --plan --answers FILE` prints the network part of the plan and every
problem in plain words (exit 2), for example `LAN: enp1s0 is a member of bond bond0; use the bond (optionally with a VLAN) instead`,
`WAN: VLAN tag 4095 must be a number from 1 to 4094 (0 = untagged)`, `Management network 192.168.1.0/24 overlaps the LAN network
192.168.1.1/24` or `bond bond0: port eth9 does not exist on this machine`. The answer-file install refuses with the same lines
(`ANSWER-FILE-ERROR`).

In the guided installer (graphical and text, also over the serial console) the optional screen **Bonds, VLANs and management
network** follows the LAN address screen: tick the first box, pick the bond member ports and mode (hash policy and LACP rate under
*Show advanced options*), choose whether WAN and LAN ride on their port or the bond, their VLAN tags, PPPoE, and the management
network (port or bond, VLAN, address, gateway, "only here"). Left unticked it changes nothing:

![bonds, VLANs and management network (off)](images/installer/patronus/07c-bonds-vlans-management.png)

Ticked, the rows for the bond members, the VLAN tags, PPPoE and the management network appear (the bond mode, hash policy and
LACP rate follow once member ports are chosen):

![bonds, VLANs and management network (on)](images/installer/patronus/07d-bonds-vlans-management-on.png)

Both screenshots come from the VGA text-installer run of the ISO test (`qemu-test.py --flow tui-vga`, which walks this screen on
every Patronus ISO). The review page lists the result:

```
Bond bond0 = enp1s0 + enp2s0 (802.3ad, hash layer2+3, LACP fast)
WAN bond0.100 (VLAN 100 on bond0): DHCP
LAN bond0.30 (VLAN 30 on bond0): 192.168.30.1/24
Management bond0.20 (VLAN 20 on bond0): 10.20.0.1/24 (SSH + web UI only here)
Created by the firewall at its first boot (no console needed); the installer only writes the bootstrap file
```

Proof: `tools/vmtest/scenarios/installed_lagg_vlan.py` (both inits, gated in `gentoo/live-iso/project/ci-gates.sh`) installs from
such an answer file into a guest whose two NICs go to a Linux 802.3ad bond on a VLAN-aware bridge, and checks at the first boot that
the web UI (443 + the 80 redirect) and SSH answer only on the management VLAN, that `/proc/net/bonding/bond0` shows the switch as LACP
partner with both members in one aggregator, that the WAN VLAN gets its lease from a fake ISP on the tag, and that cutting one member
keeps the box reachable. Installer unit tests: `gentoo/live-iso/common/tests/test_netvirt.py`.

## File system and disk encryption

Owner rule for Patronus and Horcrux installers: **ZFS is the default root file system, XFS the automatic fallback, ext4 only a manual choice.**

| situation | what the installer proposes |
|---|---|
| >= 8 GB RAM and a ZFS module exists for the image's kernel/architecture | **ZFS** pool `rpool` (single disk, or **mirror** with two disks: Advanced options -> *ZFS layout*) |
| < 8 GB RAM | **XFS** (plain) |
| no ZFS module for this kernel/architecture (for example riscv64, or a kernel newer than the ZFS release supports) | **XFS** (plain) |
| you pick it by hand (disk page, or `filesystem = "ext4"` in the answer file) | ext4 - listed last, never preselected, never the default anywhere |

The disk page shows *why* it proposed its choice ("XFS instead of ZFS: only 4.0 GB RAM (ZFS wants 8 GB or more)"). A firewall gets **no on-disk swap**
(no swap partition, no swap file, no swap zvol): compressed RAM (zram) is the only swap, on every file system.

**ZFS layout.** ESP/BIOS-boot + `/boot` (ext4, GRUB reads it; ZFS cannot be read by GRUB when encrypted) + the pool. Datasets are
boot-environment friendly: `rpool/ROOT/horcrux` is the root boot environment (the dataset and tool keep the shared installer's name; `patronus-be` is an alias of
`horcrux-be`), `home`, `var/log`, `var/lib/*` are shared datasets. `horcrux-be snapshot|create|rollback|activate` manages boot environments; every
`emerge` run first takes an automatic snapshot, and kernels are kept per boot environment in `/boot/be/<name>/` with a static `grub.cfg`.
ZFS uses lz4/zstd compression, `ashift=12`, autotrim.

**Kernel updates and ZFS.** `sys-fs/zfs` (OpenZFS 2.4: the kernel module is part of it, `USE=modules`; `sys-fs/zfs-kmod` is retired) is built with `USE=dist-kernel` (written to `/etc/portage/package.use/00-zfs`), so a
`gentoo-kernel-bin` update rebuilds the module in the same Portage transaction and before the new initramfs is generated. The kernel build tree
(`/usr/src/linux-<version>`, `/lib/modules/<version>/build`), headers and the compiler toolchain are kept on the installed system for that rebuild.

The image uses the stable OpenZFS series below the mask in `gentoo/live-iso/project/portage/package.mask/zfs` (2.4 and newer are masked: zfs and zfs-kmod stay a
matching pair). A module that supports an older kernel than the one Gentoo ships would make Portage hold the kernel back on a router, so CI watches it: the daily job
`zfs-lag` of `.forgejo/workflows/kernel-track.yml` (`gentoo/live-iso/project/zfs-kernel-lag.py`) is red when the newest kernel.org LTS line is beyond `Linux-Maximum`
of the newest OpenZFS release the image may use, and says whether lifting the mask would fix it. The installer's XFS default under 8 GB or without a module is unchanged.

**Disk encryption: never a passphrase at boot.** A firewall must come up with nobody at the console, so Patronus decides by itself:

* a **working TPM 2.0** (the installer seals and unseals a throw-away value as a self-test, so a TPM that is present but broken does not count) and ZFS ->
  **and Secure Boot enabled, in user mode and measured** (PCR 7 non-zero) -> the pool is **natively encrypted** (AES-256-GCM); its random 256-bit key is **sealed to the TPM** (policy: PCR 7 = Secure Boot state; the blobs
  are `/etc/tpm-unlock/key.{pub,priv}` and are also inside the initramfs). The initramfs (dracut module `tpm-unlock`) unseals it and loads it:
  the system boots unattended. The installer prints a **recovery key** (the same key as 64 hex digits) once on the last page and in the
  installer log; it is stored nowhere. If the TPM ever refuses (board replaced, firmware change that alters PCR 7, disk moved to another machine) the
  boot stops at the standard ZFS key prompt on the console and accepts the recovery key.
* **a working TPM but Secure Boot off, in setup mode, not measured, or BIOS boot** -> the disk is **not encrypted** and the installer says why. With Secure Boot
  off PCR 7 is the same constant on every boot, so a key sealed to it is released to ANY operating system started from a USB stick on that machine: it would only
  look like encryption. Enable Secure Boot (user mode, keys enrolled) in the firmware and install again. An administrator who accepts the weaker guarantee (a
  stolen *disk* stays unreadable, a stolen *machine* does not) sets `[disk] encryption = "tpm-no-secureboot"` in the answer file; the installer then reports
  `encrypted (disk-theft protection ONLY ...)` (never plain "encrypted"), and `/etc/tpm-unlock/state` records `"secureboot_bound": false` for the installed system.
  Extra PCRs are a profile choice (`tpm_pcrs = "7,11"`, for example 11 on a unified kernel image that measures kernel, initrd and command line there); PCRs that
  change with every firmware or boot-loader update (0, 2, 4) are refused, because a failed unseal means a prompt on a firewall. A signed-policy seal (PolicyAuthorize
  over a signed PCR 11 prediction) needs a unified kernel image boot path and is not implemented yet.
* **no TPM, a broken TPM, or the XFS fallback** -> the disk is **not encrypted** and nothing is asked at boot. The installer says so on the disk page,
  in the plan and in its log (`Disk encryption: NOT encrypted: <reason>`).
* Not offered for Patronus: passphrase-encrypted ZFS and XFS-in-LUKS (both need a typed passphrase at every boot). An answer file with a `passphrase` is rejected.
  `encryption = "none"` in the answer file turns the TPM encryption off.

Caveat: PCR 7 changes when Secure Boot is switched on/off or its keys change; the sealed key then no longer unseals and the recovery key is needed at the console. Re-sealing an installed system to a new TPM state is not automated yet (a reinstall, or `zfs change-key` + re-running the seal by hand, is the way); with Secure Boot on, see [Secure Boot](#secure-boot) for the kernel-update case.
The TPM unlock path is tested on x86_64 (UEFI + BIOS, software TPM); on aarch64 the encryption decision logic is unit-tested, the QEMU run is the unencrypted ZFS install.

## Security defaults

* **No default password.** The live image has root locked (the consoles auto-login for physical access; **sshd is off**). The guided installer requires a password (>= 12 characters); the answer file requires a hash and/or an SSH key.
* **Installed system:** `PermitRootLogin prohibit-password` and `PasswordAuthentication no` - root can log in over SSH only with the key you gave. If you tick *Allow SSH password login* (or set `ssh_password_auth = true`) the installer sets `PermitRootLogin yes` + `PasswordAuthentication yes` and warns you.
* The installer creates the first web-UI administrator as a system user (PAM); no web password is stored in a first-boot file.

## Secure Boot

**Supported on the standard-tier x86_64 ISO, with a one-time key enrollment** (free, no paid signing; arm64: same chain, not proven yet). The ISO
boots through shim (Microsoft-signed) into our GRUB and kernel, signed with our own key. The first time you boot it with
Secure Boot on, shim shows *"Verification failed: (0x1A) Security Violation"* and opens MokManager: press Enter, press a
key, choose **Enroll key from disk**, pick the USB stick, then **ENROLL_THIS_KEY_IN_MOKMANAGER.cer**, **Continue**,
**Yes**, **Reboot**. The installer then boots with Secure Boot on, and so does the installed appliance (same chain plus a
machine key for kernel updates, enrolled once at its first reboot with the password shown at the end of the install).
Leaving Secure Boot off also works. Details, the certificate fingerprint and the configuration options:
[SECURE-BOOT.md](SECURE-BOOT.md).

* **TPM disk encryption + Secure Boot on:** PCR 7 also records which certificate verified the boot files, so the first boot of
  a kernel signed with the machine key (after a kernel update) no longer matches the sealed policy and the console asks for
  the recovery key once. Automatic re-sealing is not implemented yet.
* **Embedded tier (GL-AR750S, GL-AX1800 images; in development, not booted on real units in the 2026-12-22 audit):** these boards boot through U-Boot, not UEFI; UEFI Secure Boot does not apply.
  Their images are verified by the sysupgrade checks and the release signatures; hardware-rooted verified boot depends on
  vendor-fused keys the boards do not expose.

## Target-hardware notes

**ThinkPad 21KH (i5-1335U, 16 GB, NVMe, Intel I219 wired, UEFI)** - expected to work, **not yet tested on the real laptop**:
firmware setup (F1); Secure Boot can stay enabled (one-time key enrollment, see [Secure Boot](#secure-boot)); F12 for the one-time boot menu, pick the USB stick (UEFI entry).
The kernel is Gentoo's generic distribution kernel with the full `linux-firmware` set (I219 uses the in-kernel `e1000e`;
the AX211 Wi-Fi needs `iwlwifi` firmware, included; use `iwctl` (or the installer's Wi-Fi screen)). NVMe installs as `/dev/nvme0n1`.
Hybrid graphics/touchpad/suspend were not exercised; the installer image is console-only (no desktop).

**Surface Pro (gen 1, Ivy Bridge i5-3317U, 4 GB, UEFI + Secure Boot, no Ethernet)** - **not tested on the real device**:
power off, hold *Volume Down* while pressing power to boot from USB (use a USB hub/adapter for the stick);
Secure Boot can stay on (enroll the key once, see [Secure Boot](#secure-boot)); the firmware menu is *Volume Up* while powering on.
The ISO is built for generic x86-64 (no AVX2 requirement), so it runs on Ivy Bridge. 4 GB RAM is enough for the live
system and installer (the live root is a RAM overlay; the 1.5 GB image is read from the stick). There is **no wired NIC**: the
installer works offline (installs from the image), but the web UI needs the network afterwards - plug a USB Ethernet
adapter or join Wi-Fi with `iwctl` (or the installer's Wi-Fi screen) (the Marvell 88W8797 `mwifiex_pcie` firmware ships in `linux-firmware`; unverified on this unit).
The Type Cover keyboard works if it presents as USB-HID (use a USB keyboard if the console does not react).

Patronus specifics: it is a firewall/router appliance. A laptop with one wired NIC needs a second (USB Ethernet) for a real WAN/LAN split; with a single port assign it as WAN and the anti-lockout rule lands there. The Surface Pro has no wired NIC: use Wi-Fi as WAN (installer Wi-Fi screen) plus a USB NIC for the LAN.

## What is tested automatically

`.forgejo/workflows/live-iso-<variant>.yml (one workflow per image since 2026-11-06)` (daily, and on every `v*` tag) builds the ISO on a CI host and runs
`gentoo/live-iso/common/qemu-test.py` under QEMU/KVM. Five QEMU runs per build (four full installs plus the no-answer-file check):

| run | firmware / media | installer | WAN / LAN | SSH |
|---|---|---|---|---|
| 1 | BIOS + CD | answer file (unattended) | DHCP / `10.77.0.1/24` | **password opt-in** |
| 2 | BIOS + CD | guided TUI over the **serial** console (scripted keystrokes) | DHCP / `10.77.0.1/24` | key-only |
| 3 | UEFI + USB stick | guided TUI on the **VGA** console (QMP keystrokes + screenshots) | DHCP / `10.77.0.1/24` | key-only |
| 4 | UEFI + USB stick | answer file (unattended) | DHCP / `10.77.0.1/24` | key-only |
| 5 | BIOS + CD | *Automated install* entry **without** an answer file: must refuse and start the guided installer on the VGA screen; the disk stays untouched | - | - |

Every run then reboots from the installed disk alone (no ISO) and asserts:

* the live system's sshd is **off** (nothing answers on port 22 while installing);
* the old default root password (`patronus`) is **rejected** on the console, the chosen one works;
* SSH **refuses password root login** (offered auth methods are `publickey` only; a real `sshpass` attempt is refused), **accepts the configured key**, and `sshd -T` shows `permitrootlogin without-password` / `passwordauthentication no` (runs with the opt-in: password login works and the config says `yes`);
* the web UI/API answers over HTTPS **on the chosen IP** (QEMU forwards to that exact guest address; the LAN address on the second NIC, while the WAN address does not answer), the admin login works (with the password typed in the wizard, or the generated first-boot password for answer-file runs);
* host name, time zone, root file system type.

Publishing happens only when all of that passed. The run's serial logs, per-screen text captures and PNG
screenshots are attached to the release as `patronus-server-openrc-daily-x86_64-test-evidence.tgz`. The workflow never turns the job
red on a failure (that would e-mail the owner); the result is recorded in the `daily-status-server-openrc-<arch>` release marker instead.
Unit tests of the installer's validation rules (`common/tests`) run first.

Build it yourself on any x86_64 Docker host: `gentoo/live-iso/build.sh -o ./iso` (BuildKit required; a
first build compiles QEMU/libvirt and takes ~1 hour, cached rebuilds take minutes).

Beyond the QEMU matrix, `gentoo/live-iso/project/ci-gates.sh` (x86_64) runs the vmtest scenario `tools/vmtest/scenarios/installed_firstrun.py`
against the same ISO: install, then through the installed web API a package-ownership check of the product files, a wizard that fails
half-way (readable sentence, nothing applied), the wizard with WAN = DHCP (200 and a dhcpcd client on the WAN port), then LAN pool +
reservation + static WAN, a reboot, and afterwards dnsmasq running, a second machine on the LAN receiving the reserved address, the static
default route present and no DHCP default route or `proto dhcp` LAN route from the system dhcpcd. The scenario never names a service
manager, so the OpenRC and the systemd ISO run it unchanged.

## Stable ISO criteria

A `v*` release gets a stable ISO attached (non-pre-release asset
`patronus-<tag>-x86_64.iso` + `.sha256`) only when, on the **tagged commit**:

1. the repository's own CI is not red (`failure`/`error`) for that commit;
2. the ISO builds from the tag from scratch-equivalent inputs (Gentoo stage3 + binhost, the tag's source);
3. ISO size < 2 GiB (release asset limit) and its SHA256 verifies;
4. **all five** QEMU runs above pass (both firmware types, both media types, unattended + serial wizard + VGA wizard), including the SSH/web assertions;
5. no step reported `FAIL` in the evidence bundle (attached to the release).

If any criterion fails, nothing is attached and the failure is recorded in the `daily-status-server-openrc-<arch>` marker
(mode `stable`). The previous release stays as is. Tags must be cut by the maintainers; the workflow
never creates tags or bumps versions.

## Console menu (installed system)

After the install, the system console (VGA tty1, and the serial line `ttyS0` when the install was done from a
serial/automated boot entry) shows an OPNsense-style menu instead of a bare shell. By default the console asks for
the root password first (log in, the menu starts); tick **Open console menu** in the installer (or
`console_menu_open = true` in `answer.toml` `[global]`) for the OPNsense behaviour where anyone at the console gets
the menu without a login. tty2-6 and SSH always give a normal login shell. `touch /etc/live-installer/no-console-menu`
turns the menu off.

| Option | What it does |
|---|---|
| 1 Assign interfaces | Pick WAN and LAN (written to `/etc/patronus/patronus.toml`, firewall re-applied). Link state is shown per NIC; `d` = identify a port by unplug/replug. |
| 2 Set interface IP address | DHCP or static (address/prefix, gateway, DNS) for one NIC; Wi-Fi NICs can (re)connect through iwd. Written to `/etc/dhcpcd.conf` (managed block) and applied at once. |
| 3 Reset the admin password | Sets a new web `admin` password directly in the product's database (argon2id), drops web sessions, optionally also sets the root console password. |
| 4 Reset to factory defaults | Type `RESET` to confirm; first writes a backup, then deletes the configuration database, re-applies the product's boot units and starts it with a new password. Interface roles and addresses are kept. |
| 5 / 6 | Power off / restart the machine (asks first). |
| 7 Ping host | Validated host name or address only (no shell metacharacters). |
| 8 Shell | Root shell; `exit` returns to the menu. |
| 9 Web UI URL and status | URL, uptime, service states, root fs, effective SSH settings, latest backups. |
| 10 Restore a configuration backup | Lists `/var/backups/patronus/*.tar.gz` and `*.tar.gz` on any attached USB stick. Refuses archives of another product, with paths outside the product's config paths, or with links; takes a `pre-restore` backup first. |
| 11 Create a configuration backup | `/var/backups/patronus/patronus-config-manual-<time>.tar.gz` (consistent SQLite copy while the service runs), optionally copied to a USB stick. |

Screens (real QEMU captures from the CI run, UEFI, VGA console): the login on a protected console, then the menu.

![VGA login](images/console-menu/vga-login.png)
![VGA console menu](images/console-menu/vga-menu.png)

Tests (QEMU, UEFI + BIOS, serial and VGA): the serial runs drive options 9, 7 (including a rejected `x;reboot`), 2,
3, 11, 4, 10 and 5, and log in to the web UI with the new password after each reset (the old one must fail); the VGA run
logs in on tty1 by keyboard and checks that `console-menu` is the process on tty1. Both products.

## How the product is installed, and what boot brings back

**Package-owned.** The image does not copy Patronus files into place. The application stage of the ISO build compiles the binaries and
stages them with the real ebuild's `files/` directory; `common/setup-rootfs.sh` then runs `/usr/libexec/project-image-packages`, which
merges them through Portage as `net-firewall/patronus` (plus `acct-user/patronus`, `acct-group/patronus` and the release-key package).
Every file (binaries, OpenRC scripts, systemd units and templates such as `patronus-dhcpc@.service`, config, the `patronus` PAM service,
state directories) is therefore owned by a package on the installed system: `qfile`, `qcheck`, file-collision protection, `emerge --depclean`
and the web UI's `emerge -1u net-firewall/patronus` all work. Init scripts and units are installed by glob over `files/`, so a service
file added there reaches the image without editing a list (`ci/check-image-ebuild-parity.sh` guards this; before it the image lost
`patronus-dhcpc` and the setup wizard failed with "service does not exist" on the installed system).

**Boot is two passes.** `patronus-firewall` runs before the network and applies sysctl, interfaces, routes, firewall and the service
configs; it can only queue the DHCP/DNS/NTP daemons (they need the network). `patronus-services` (OpenRC script / systemd unit,
enabled by the installer) runs after the network is up and re-applies the interfaces, routes and services phases inline, retrying a
failed apply (`PATRONUS_LATE_TRIES`, `PATRONUS_LATE_RETRY_DELAY` in `/etc/conf.d/patronus`). Every daemon Patronus configures
(dnsmasq, unbound, chrony, ...) is also enabled at boot (`rc-update add` / `systemctl enable`) and disabled again when nothing is
configured for it.

**One network manager per port.** The installer's system `dhcpcd` (a manager daemon in the default runlevel) manages every wired NIC
until Patronus configures one. It is also the only DHCP client the box can run: a second `dhcpcd <port>` cannot start beside a manager
(it hands its command line to the manager and exits). So a port Patronus puts in DHCP mode stays with that manager (Patronus asks it to
run DHCP there and the applier does not start its own `patronus-dhcpc` instance), while a port with a static address, a bridge/bond
member or a port kept down is taken away from it: the interfaces applier keeps a `# BEGIN patronus-managed` block in the system dhcpcd
config (`denyinterfaces <ports>`, in the global part of the file, before the first `interface` scope, because dhcpcd ignores it inside
one) and tells the running manager to let go (addresses stay, the installer's config sets `persistent`). A static entry that names an
address the manager had leased replaces it with a permanent one (the manager's copy has no connected route). Settings:
`network.system_dhcpcd` (`release` or `leave`), `network.system_dhcpcd_conf` and `network.system_dhcpcd_run`, on the Interfaces page and in
`PUT /api/interfaces/system-dhcpcd`. Without a system dhcpcd (embedded tiers, containers) nothing changes: Patronus runs its own
per-interface clients.

**A LAN port never runs a DHCP client (`dhcp-lan:`).** The block also carries a global `noipv4ll`, so no port the manager leaves running ends on a
169.254.x.x fallback. On every boot pass `patronus apply` checks the LAN-role port: when the store holds no addressing for it (the plain installer
leaves the static address to the system dhcpcd config; an older image's manager may even have fallen back to 169.254) Patronus adopts the
installer's `static ip_address` for that port from dhcpcd.conf, else a free `192.168.N.1/24`, makes it a static port (so it is denied to the manager and a
stray 169.254 address is removed) and adds a default pool (`.100-.199`, or `.200-.249` when the router sits there) when the port has none.
Ports that were set up (DHCP, static, none, disabled) and bridge/bond members are never touched. Proof: `ci/netlab/lane-n-dhcp-lan.sh` (real
system dhcpcd manager, real udhcpc client, tcpdump of the Discover/Offer/Request/ACK, renewal, reboot). The console menu shows
"LAN has no address" instead of a 169.254 Web UI URL.

**Setup wizard.** It is all-or-nothing: if any step fails, the interface configuration is restored and re-applied, the completed flag
stays unset, and the answer is one readable sentence ("Setup was not applied and nothing was changed. Configuring the WAN port ... failed: ...").

## Shared installer source

`build/live-iso/common` in Horcrux is the master; Patronus `gentoo/live-iso/common` is a vendored copy.
`sync-common.sh --write-hash` (Horcrux, after editing) records `common/TREE.sha256`; `sync-common.sh --from <horcrux checkout>`
(Patronus) copies it. CI runs `--check` in both repos (and `--upstream` in Patronus) before the unit tests, so hand edits or a
stale copy are caught.

## Known gaps

* **Secure Boot**: needs the one-time MokManager enrollment (see above); enrollment-free (turnkey) Secure Boot needs our own Microsoft-signed shim, see [secure-boot/shim-review.md](secure-boot/shim-review.md). riscv64 images are unsigned.
* **Real hardware**: only QEMU/KVM (OVMF + SeaBIOS, USB-storage and CD boot) is tested automatically. The ThinkPad and Surface Pro notes above are expectations, not results. In particular untested: Wi-Fi scan/connect (needs a real adapter; the code path is exercised only by unit logic), the *Auto-detect (replug the cable)* link detection (real PHYs only), NVMe/eMMC device naming (`part_path` is unit-tested), the large console font on high-DPI panels (`setfont ter-v32n` when the framebuffer is >= 1600 px wide), touch/Type Cover input.
* The installer is text mode (curses). A graphical installer is not provided.
* Installer language: only the *installed system's* locale/keymap are selectable; the wizard text is English.
* ZFS single-disk/mirror is the default; XFS has no RAID/LVM layout (use the ZFS mirror for two disks). Encrypted XFS is not offered (it would need a passphrase at boot). TPM unlock on aarch64 and on machines whose firmware does not expose a TPM 2.0 character device falls back to *not encrypted*; remote (network) unlock is not implemented.
* The notification e-mail is recorded in `/etc/patronus/notify-email`; the product does not read it yet.
* The live image has no desktop; the Portage tree is stripped from the image, so run `emerge-webrsync` before using `emerge` on a live/installed system.

## Legacy catalyst / `patronus-install` paths

The catalyst stage3/livecd scripts no longer set `root:patronus` / `patronus:patronus` (accounts are locked, sshd is `PermitRootLogin prohibit-password` + `PasswordAuthentication no`), and `patronus-install` writes `PasswordAuthentication no` and refuses a plaintext user password shorter than 12 characters.
