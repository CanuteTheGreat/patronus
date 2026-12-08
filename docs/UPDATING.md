# Updating an installed Patronus system (no new image)

An ISO is only for a fresh install. A system installed from ANY image, old or new, stays current with the normal Gentoo workflow:

```
emerge --sync                                  # Gentoo tree + the Patronus overlay (git), signed
emerge -avuUND --with-bdeps=y @world           # everything: product, services, kernel
etc-update          # or dispatch-conf: merge the new default config files (nothing is overwritten silently)
```

Binary packages come first (signed, fast): the project binhost (`/etc/portage/binrepos.conf/ctg-binhost.conf`, signature verified) and the
official Gentoo binhost. A package that is not there yet is built from source. `emerge -avuUND @world` alone (no sync) updates from the
binhosts only; that is enough for security updates and for the product.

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
* Kernel: choose the previous entry in the GRUB menu (a failed boot never removes it). On a ZFS install take `zfs snapshot -r <pool>/ROOT@pre-update` first.
* Everything else: `emerge --usepkgonly --oneshot =<cat/pkg-version>` from `/var/cache/binpkgs` (`FEATURES=buildpkg` keeps what you built or installed).

## An HA pair

Update the standby first, check it, then the active router: `emerge -avuUND @world` on the standby, `patronus status` and the web UI on it, and only then
the same on the active node. Never both at once; a reboot (new kernel) is done standby first, one at a time, and the standby is only promoted by the
failover, never by hand during the update. The packages restart no dataplane service, so the active router keeps forwarding while it updates.

## Embedded routers and access points

These units are not a Gentoo install on a writable root: see `docs/embedded-routers.md` (section "Updating without a new image") for what the
package-level update can and cannot do per board, and `patronus-flash` for the trial/rollback path of a full image.

## Checking it works

`ci/` runs this exact path nightly in QEMU: install an image, `emerge --sync`, `emerge -avuUND @world`, reboot, check the new version and services
(`.forgejo/workflows/upgrade-path-nightly.yml`). Locally: `emerge -pvuUND --with-bdeps=y @world` prints what would change without changing anything.
