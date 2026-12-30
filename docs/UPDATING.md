# Updating an installed Patronus system (no new image)

Use the normal Gentoo workflow on a Patronus Full installation with the Patronus overlay and signed binhost configured.

```bash
emerge --sync
emerge --update --deep --newuse --with-bdeps=y --getbinpkg @world
```

Nothing has to be accepted by hand for Patronus's own configuration files: the new defaults of `/etc/patronus/patronus.toml` and
`web-auth.toml` are merged into the files you have (see "Configuration files" below). Check the intended package and kernel
versions first by adding `--pretend --verbose` to the world update. `etc-update` / `dispatch-conf` stay for other packages' files;
do not use them on `/etc/patronus/*.toml` (accepting the `._cfg` file replaces the file in use).

## What gets updated

| What | How it arrives |
|---|---|
| Patronus itself (`net-firewall/patronus`) | an ordinary ebuild in the `patronus` overlay, `net-firewall/patronus-<ver>_p<YYYYMMDDHHMM>`, published nightly when `main` changed the product (`ci/payload-publish.sh`); the binhost carries its signed binary package |
| Services | `pkg_postinst` restarts only the web service and the apply daemon (OpenRC `--ifstarted restart`, systemd `try-restart`); the firewall, DHCP and VPN keep running (nftables rules live in the kernel) and take the new binary at their next apply or start |
| Portage configuration for the update channel | `patronus update configure` (run by `pkg_postinst`) writes `repos.conf/patronus.conf` and the channel files; change channel/mirror/binhost with `patronus update channel` or System > Updates (stable / testing / development) |
| Configuration | `/etc/patronus/patronus.toml` and `web-auth.toml`: the new defaults are **merged** into your files (below). Other packages' files under `/etc` stay CONFIG_PROTECTed (`etc-update`/`dispatch-conf`). The router's own settings live in the config store and are never touched; the values older versions kept in these two files (`[web]`, `[update]`, the sign-in groups) are copied into the store once before the merge, see docs/SETTINGS.md |
| Kernel, initramfs, bootloader | `sys-kernel/installkernel` + dracut run on every kernel merge and `/etc/kernel/postinst.d/91-patronus-boot-entry` rewrites `grub.cfg`; the previous kernels stay in `/boot` and in the GRUB menu |

## After every update: is the new kernel really startable?

Portage merges `sys-kernel/gentoo-kernel-bin` before `sys-fs/zfs` (the module for that kernel). The kernel's dracut hook then fails
("Failed to find module zfs"), the package is recorded as installed, `/boot` has no image or initramfs, and no later update repairs it.
Both update paths run the same step after the world update (`patronus autoupdate post-update`; the unattended engine calls the same
function, and also when Patronus itself is already current):

* the newest installed kernel must have `/boot/vmlinuz-R`, an initramfs that holds the module of the root file system (zfs, xfs, ext4,
  btrfs: whichever is a module of that kernel), `/lib/modules/R/modules.dep` and an entry in the boot menu;
* if not: the plan is merged again (zfs now exists for that kernel), `emerge --config` of the kernel package runs the install hooks again,
  and the boot entry hook rewrites the menu. A kernel that still cannot start is moved out of the boot menu (to `/boot/not-startable/`), so the
  next start (a power cut is enough) does not try it first;
* the result is worded as what it is: "installed, needs a restart", "not startable: repaired, needs a restart", or "NOT startable" (a
  problem, listed under `problems` in `patronus autoupdate status`; the run is `failed`, not `updated`);
* an update that Portage left out because of a dependency conflict (it prints a warning and exits 0) is a problem too, named with its package;
* the directory modes of `/`, `/etc`, `/etc/ssh`, `/usr`, `/root` are repaired when group or others can write them.

Old marks of earlier images are removed by the same update (only our own): the OpenZFS 2.3 pair mask `/etc/portage/package.mask/zfs`
(exactly its three lines, not owned by a package; moved to `/var/lib/patronus/migrated/`) and the `sys-fs/zfs-kmod` line in the world file
(deselected once the tree offers sys-fs/zfs 2.4). With either left, Portage skipped the kernel and zfs silently.

## Configuration files: merge, not replace

The files you edit (`/etc/patronus/patronus.toml`, `/etc/patronus/web-auth.toml`) are never replaced by an update. The package keeps a copy
of the defaults it ships in `/usr/share/patronus/defaults/` and, after every update, merges the new defaults into your live file with a
three-way merge:

* **base** the defaults the previous version shipped (`/var/lib/patronus/config-base/`; a system installed before this mechanism uses
  the defaults it was shipped with, built into the program),
* **ours** your live `/etc/patronus/<file>`,
* **theirs** the defaults of the new version.

| Situation | Result |
|---|---|
| a key is new in the new version | **added** with its default and its comments, marked `# config-merge: <date>: new in <version>` |
| you changed a key, its default did not change | your value is **kept** |
| you changed a key and its default changed too | your value is **kept** and the **conflict** is reported (the new default is not applied) |
| you never changed a key and its default changed | it moves to the **new default** (reported as "defaults updated") |
| a key you have no longer exists in the new version | **commented out** with a note (`# config-merge: ... removed upstream`), never dropped; if you had changed its value, the value stays in the comment |
| you deleted a default key on purpose | it stays deleted |
| keys, sections and comments of your own | untouched; the order and formatting of your file are preserved |

Every merge takes a **timestamped backup** (`/var/lib/patronus/config-merge/backups/<file>.<time>.bak`, the newest 30 are kept), checks that the
result parses and passes the same checks the product applies to the file (types, ports, channel names, interface roles) **and** that every
value you had is still there, then replaces the file **atomically**. If anything fails nothing changes, the `._cfg` file stays for the next
attempt and the reason is printed (and shown on the System page). Afterwards the `._cfg0000_<file>` file Portage left is removed: it is
resolved.

It runs by itself after every update path: the package's `pkg_postinst` (OpenRC and systemd alike, also the image-installed package),
**System > Updates > Update Patronus / Update everything**, and `patronus update apply`. By hand:

```
patronus-cli config merge --dry-run     # the report and the diff, writes nothing
patronus-cli config merge               # merge now (idempotent: nothing to do when already merged)
patronus-cli config merge --status      # what the last update did: keys added, kept, conflicts
patronus-cli config merge --revert      # put the files back from the backups the last merge took
```

The **System** page shows the result of the last update (card "Configuration files after an update"): "configuration updated: N keys added,
M kept, K conflicts", the conflicts and the keys that were commented out, the diff, and the button **Restore the files from before the update**
(the same as `--revert`; a backup of the current file is kept before it is restored). Values that look like secrets (names containing
pass, secret, token, key) are hidden in the diff. A revert is not undone by the next `config merge` of the same version (the merged
default is already the base); the next package version merges again.

`[dhcp] enabled = false` is gone from the shipped `patronus.toml`: nothing ever read it (DHCP is configured in the config store, on the LAN page).
On an existing system the first merge comments it out with a note.

## Rollback

* Product: `pkg_preinst` keeps a binary package of the version it replaces. `emerge --usepkgonly --oneshot =net-firewall/patronus-<previous>`.
* To roll back only the kernel, choose the previous kernel entry in GRUB.
* For rollback on ZFS, run `horcrux-be snapshot pre-update` before emerging. To restore the prior root filesystem and its
  matching kernel, run `horcrux-be list`, then `horcrux-be rollback <environment>@pre-update` and reboot.
* Everything else: `emerge --usepkgonly --oneshot =<cat/pkg-version>` from `/var/cache/binpkgs` (`FEATURES=buildpkg` keeps what you built or installed).

## An HA pair

Update the standby first, check it, then the active router: `emerge -avuUND @world` on the standby, `patronus status` and the web UI on it, and only then
the same on the active node. Never both at once; a reboot (new kernel) is done standby first, one at a time, and the standby is only promoted by the
failover, never by hand during the update. The packages restart no dataplane service, so the active router keeps forwarding while it updates.

## Embedded routers and access points

These units are not a Gentoo install on a writable root: see `docs/embedded-routers.md` (section "Updating without a new image") for what the
package-level update can and cannot do per board, and `patronus-flash` for the trial/rollback path of a full image.

## Checking it works

The **CHECK Patronus Full world update and rollback** Forgejo workflow (`.forgejo/workflows/upgrade-path.yml`) runs every night
(cron `37 5 * * *` UTC = 21:37 PST, schedule only) and on dispatch. Nothing is built for it: it installs images that are
already published, pinned by sha256 in `ci/upgrade-path/baselines.json`.

- `previous`: the previous published nightly (rolling `daily` pre-release on the GitHub mirror, systemd x86_64). The rolling asset is
  replaced by every nightly; the pin moves on only when the release key signed the new sha256 (`fetch-baseline.sh`), and an asset
  whose bytes match neither the pin nor its signature fails the run.
- `oldest`: the oldest version still in use, v0.2.0 (the only stable release, 2026-10-30; openrc x86_64), which skips every nightly in between.
  Its x86_64 ISO on Forgejo is currently a corrupt file, so this baseline is reported as SKIPPED (a CI warning, not a pass) until a good ISO is re-published and
  its sha256 is put into `baselines.json`. No older published x86_64 image has a sha256 that matches its signature, so `previous` is the
  oldest verifiable baseline today.
- When the binhost lags the overlay (a newer Patronus package is published but not yet built as a binary), the update test holds back the
  unpublished versions and proves the update to the newest published binaries; it says so in its check line.

For each baseline the harness installs the image to a fresh ZFS disk, saves made-up data in it (an admin-edited `patronus.toml` with a
comment of its own, a firewall rule, a static route and a setting in the config store), and then does what a user does: `emerge --sync`,
`emerge -uUND --getbinpkg @world`. It checks that the plan selects a newer Patronus binary (and a newer distribution kernel when Gentoo
shipped one), that Portage really merged the binaries, that initramfs and GRUB keep a bootable pair, and reboots. After the reboot every
unit must be up (none failed), the web UI must answer, and the saved settings, the routing and the nftables ruleset must be what they
were (the LAN port's own IPv6 state and the origin of its connected prefix are excluded: they changed on purpose). No `._cfg` file may be
left. It then boots the cloned pre-update boot environment (`horcrux-be rollback`) and verifies the old package, kernel, settings,
routing and firewall again.

The last step injects a **failing update**: a local one-package overlay (`fault-overlay.sh`) whose `pkg_postinst` damages the box
(settings file overwritten, saved rule and route deleted, firewall flushed) and dies after the real `@world` update ran. The test proves
that the Portage hook took the pre-upgrade snapshot by itself, that `horcrux-be rollback` with no argument returns to it, and that after
the reboot the old product and kernel, the saved settings, services, routing and firewall are back and the failed package is gone.

By hand on an amd64 KVM test host (`INIT_MODE` is the baseline's init system; `fetch-baseline.sh previous|oldest FILE` downloads and verifies a baseline):

```bash
bash ci/upgrade-path/run-upgrade-audit.sh /path/to/previous-nightly.iso /path/to/workdir
```
