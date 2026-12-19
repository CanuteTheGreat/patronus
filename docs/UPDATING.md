# Updating an installed Patronus system (no new image)

Use the normal Gentoo workflow on a Patronus Full installation with the Patronus overlay and signed binhost configured.

```bash
emerge --sync
emerge --update --deep --newuse --with-bdeps=y --getbinpkg @world
etc-update
```

Review pending protected configuration changes with `etc-update` or `dispatch-conf`. Check the intended package and kernel
versions first by adding `--pretend --verbose` to the world update.

## What gets updated

| What | How it arrives |
|---|---|
| Patronus itself (`net-firewall/patronus`) | an ordinary ebuild in the `patronus` overlay, `net-firewall/patronus-<ver>_p<YYYYMMDDHHMM>`, published nightly when `main` changed the product (`ci/payload-publish.sh`); the binhost carries its signed binary package |
| Services | `pkg_postinst` restarts only the web service and the apply daemon (OpenRC `--ifstarted restart`, systemd `try-restart`); the firewall, DHCP and VPN keep running (nftables rules live in the kernel) and take the new binary at their next apply or start |
| Portage configuration for the update channel | `patronus update configure` (run by `pkg_postinst`) writes `repos.conf/patronus.conf` and the channel files; change channel/mirror/binhost with `patronus update channel` or System > Updates (stable / testing / development) |
| Configuration | files under `/etc` are CONFIG_PROTECTed: new defaults wait for `etc-update`/`dispatch-conf`. The router's own settings live in the config store and are never touched |
| Kernel, initramfs, bootloader | `sys-kernel/installkernel` + dracut run on every kernel merge and `/etc/kernel/postinst.d/91-patronus-boot-entry` rewrites `grub.cfg`; the previous kernels stay in `/boot` and in the GRUB menu |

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
