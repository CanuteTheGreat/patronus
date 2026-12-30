#!/bin/sh
set -e
# Directory modes first (before any early exit below): the overlay directories (project/overlay, common/overlay, the app payload)
# come out of a git checkout, which keeps no directory modes, so they carry the build host's umask (0775 under a CI umask 002), and a
# Docker `COPY dir/ /` puts the mode of the copied directory onto the existing /etc and /usr. sshd then refuses the certificate login
# ("bad ownership or modes for directory /etc") and a group-writable /etc is wrong on a firewall (found on both house routers
# 2026-12-29). Normalise the directories every login depends on and fail the build if one is still writable by group or others.
chmod 0755 / /etc /usr
[ ! -d /etc/ssh ] || chmod 0755 /etc/ssh
[ ! -d /root ] || chmod 0700 /root
for d in / /etc /etc/ssh /usr /root; do
  [ -d "$d" ] || continue
  m=$(stat -c %a "$d")
  case "$d:$m" in /root:700|/root:0700) ;; /root:*) echo "image directory mode: $d is $m, must be 0700"; exit 1 ;; *:755|*:0755) ;; *) echo "image directory mode: $d is $m, must be 0755"; exit 1 ;; esac
done
# The product itself (binaries, init scripts, systemd units, config, PAM service, the patronus user/group and state directories) was installed by
# Portage in /usr/libexec/project-image-packages (net-firewall/patronus + acct-user/acct-group), so it is owned by a package. Nothing is created by hand here.
for f in /usr/bin/patronus-web /etc/init.d/patronus-dhcpc /usr/lib/systemd/system/patronus-dhcpc@.service /etc/pam.d/patronus; do
  [ -n "$(qfile -Cq "$f" 2>/dev/null)" ] || { echo "$f is not owned by any package: the product was not installed through Portage"; exit 1; }
done
getent passwd patronus >/dev/null || { echo "user patronus missing (acct-user/patronus)"; exit 1; }
# patronus-firewall = boot-time `patronus apply` (seeds + applies the ruleset); the stock
# nftables service is NOT enabled (patronus owns the ruleset)
# NOT in the live runlevel: the installer enables them on the installed system (profile services); "Try it live" starts
# patronus-applyd + patronus-web through live-product with a random admin password (firewall rules are not applied to the live host).
# every shipped binary must resolve its libraries on the live system
bad=0; for b in /usr/bin/patronus-cli /usr/bin/patronus-web /usr/bin/patronus-install; do
  if ldd $b | grep -q 'not found'; then echo "MISSING LIBS for $b:"; ldd $b | grep 'not found'; bad=1; fi; done
[ $bad = 0 ]
# the web UI login runs through PAM service 'patronus' (sysauth auto backend); a missing service file silently selects the shadow-file
# backend, which fails closed on yescrypt hashes (chpasswd / the console menu password reset): fail the build instead
[ -s /etc/pam.d/patronus ] && [ -e /etc/pam.d/system-auth ] || { echo "/etc/pam.d/patronus or system-auth missing: web login would fall back to the shadow backend"; exit 1; }
[ -e /etc/patronus/web-auth.toml ] || { echo "/etc/patronus/web-auth.toml missing"; exit 1; }
grep -q "BEGIN PGP PUBLIC KEY BLOCK" /usr/share/openpgp-keys/errantsolutions.asc || { echo "release signing key /usr/share/openpgp-keys/errantsolutions.asc missing"; exit 1; }
find /lib64 /usr/lib64 /lib /usr/lib -maxdepth 2 -name 'libpam.so.0' 2>/dev/null | grep -q . || { echo "libpam.so.0 missing"; exit 1; }
if [ "$(uname -m)" = riscv64 ]; then echo 'riscv64: no ZFS in the image (XFS fallback)'; exit 0; fi
# ZFS (default root file system + mirror installs): module + tools + dracut hook + a kernel build tree must be in the image
find /lib/modules -name 'zfs.ko*' | grep -q . || { echo "zfs.ko missing for the installed kernel"; exit 1; }
command -v zpool >/dev/null && command -v zgenhostid >/dev/null || { echo "zfs userland missing"; exit 1; }
[ -d /usr/lib/dracut/modules.d/90zfs ] || { echo "dracut zfs module missing"; exit 1; }
for k in /lib/modules/*; do [ -e "$k/build/Makefile" ] || { echo "no kernel build tree for $k: the zfs module could not be rebuilt on a kernel update"; exit 1; }; done
grep -qw dist-kernel /var/db/pkg/sys-fs/zfs-[0-9]*/USE && grep -qw modules /var/db/pkg/sys-fs/zfs-[0-9]*/USE || { echo "sys-fs/zfs without USE=\"dist-kernel modules\""; exit 1; }
! ls -d /var/db/pkg/sys-fs/zfs-kmod-* >/dev/null 2>&1 || { echo "the retired sys-fs/zfs-kmod is installed (OpenZFS >= 2.4 carries the module in sys-fs/zfs)"; exit 1; }
# TPM unlock: tools the installer seals with and the initramfs module unseals with
for t in tpm2_createprimary tpm2_create tpm2_load tpm2_unseal tpm2_createpolicy tpm2_pcrread; do command -v $t >/dev/null || { echo "tpm2-tools: $t missing"; exit 1; }; done
[ -d /usr/lib/dracut/modules.d/92tpm-unlock ] || { echo "dracut tpm-unlock module missing"; exit 1; }
[ -e /usr/lib64/libtss2-tcti-device.so.0 ] || [ -e /usr/lib/libtss2-tcti-device.so.0 ] || { echo "libtss2-tcti-device missing; tss libs: $(find / -xdev -name 'libtss2*' 2>/dev/null | grep -E 'device|tctildr' | head -20 | tr '\n' ' ')"; exit 1; }
