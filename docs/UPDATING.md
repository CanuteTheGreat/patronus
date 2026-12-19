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
| Configuration | `/etc/patronus/patronus.toml` and `web-auth.toml`: the new defaults are **merged** into your files (below). Other packages' files under `/etc` stay CONFIG_PROTECTed (`etc-update`/`dispatch-conf`). The router's own settings live in the config store and are never touched |
| Kernel, initramfs, bootloader | `sys-kernel/installkernel` + dracut run on every kernel merge and `/etc/kernel/postinst.d/91-patronus-boot-entry` rewrites `grub.cfg`; the previous kernels stay in `/boot` and in the GRUB menu |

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
* For rollback on ZFS, run `patronus-be snapshot pre-update` before emerging. To restore the prior root filesystem and its
  matching kernel, run `patronus-be list`, then `patronus-be rollback <environment>@pre-update` and reboot.
  (Routers installed before the tool got this name keep working with the old command name too: an `emerge` update
  of `net-firewall/patronus` installs `patronus-be` and no reinstall is needed.)
* Everything else: `emerge --usepkgonly --oneshot =<cat/pkg-version>` from `/var/cache/binpkgs` (`FEATURES=buildpkg` keeps what you built or installed).

## An HA pair

Update the standby first, check it, then the active router: `emerge -avuUND @world` on the standby, `patronus status` and the web UI on it, and only then
the same on the active node. Never both at once; a reboot (new kernel) is done standby first, one at a time, and the standby is only promoted by the
failover, never by hand during the update. The packages restart no dataplane service, so the active router keeps forwarding while it updates.

## Embedded routers and access points

These units are not a Gentoo install on a writable root: see `docs/embedded-routers.md` (section "Updating without a new image") for what the
package-level update can and cannot do per board, and `patronus-flash` for the trial/rollback path of a full image.

## Checking it works

Run the **CHECK Patronus Full world update and rollback** Forgejo workflow with the URL and published SHA256 of a previous
amd64 nightly. Select the init system used by the ISO. The source nightly must predate both a published Patronus binpkg and an available Gentoo distribution
kernel. The rolling `daily` URL can change. Verify the checksum and retain the ISO before running a repeatable proof.

The check uses the installer CI harness to install to a fresh ZFS disk. It verifies the Portage update plan selects binaries for
both Patronus and the kernel, runs the real world update, checks initramfs and GRUB entries, and reboots. It then boots a cloned
pre-update environment and verifies the old package and kernel. Both boots must start the firewall, apply daemon and web
services, serve the login endpoint, and match the original IPv4 routing and nftables state.

On an amd64 KVM test host, the same check takes an ISO whose checksum you have verified and a fresh work directory.

```bash
bash ci/upgrade-path/run-upgrade-audit.sh /path/to/previous-nightly.iso /path/to/workdir
```
