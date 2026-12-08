#!/bin/bash
# INSIDE the builder (Alpine, aarch64 musl): build the trimmed OpenSSH the AP images run instead of dropbear -> /out/sshd/tree.
# The userland of this image is Alpine, not Gentoo, so the "USE flags" of the Gentoo ebuild (net-misc/openssh) are the configure
# switches below:  -pam -kerberos -X -ldns -libedit -sctp -hpn -audit -selinux -security-key -zlib -lastlog/utmp/wtmp -static
#   (USE=-pam: no libpam, auth is pubkey/certificate only; -zlib: no compression; -security-key: no libfido2; sftp kept: modern scp needs it).
# Programs: sshd + sshd-session + sshd-auth (OpenSSH >= 10 splits the server), ssh-keygen, sftp-server, scp. NOT built: ssh, sftp, ssh-add,
# ssh-agent, ssh-keyscan, ssh-keysign, ssh-pkcs11-helper (an AP never needs a client). Source pinned + sha256 checked (sshd.pin).
# The only runtime library beyond musl is libcrypto.so.3, already in the image for patronus-web.
# Marker /out/stage-sshd.ok
set -euo pipefail
H=$(cd "$(dirname "$0")" && pwd); . "$H/sshd.pin"
J=${JOBS:-$(nproc)}
W=$(mktemp -d /tmp/sshd-build.XXXX); trap 'rm -rf "$W"' EXIT
cd "$W"
f=openssh-$SSHD_VERSION.tar.gz
if [ -s "/cache/$f" ] && echo "$SSHD_SHA256  /cache/$f" | sha256sum -c - >/dev/null 2>&1; then cp "/cache/$f" "$f"; else
  for u in $SSHD_URLS; do curl -sfL --retry 3 -o "$f" "$u" && echo "$SSHD_SHA256  $f" | sha256sum -c - >/dev/null 2>&1 && break; rm -f "$f"; done
  [ -s "$f" ] || { echo "stage-sshd: could not fetch a $f matching the pinned sha256"; exit 1; }
  [ ! -d /cache ] || cp "$f" /cache/ 2>/dev/null || true
fi
tar xzf "$f"; cd "openssh-$SSHD_VERSION"
apk add --no-cache --quiet zlib-dev >/dev/null 2>&1 || true   # configure probes zlib even with --without-zlib on some versions
CFLAGS="-Os -ffunction-sections -fdata-sections" LDFLAGS="-Wl,--gc-sections" ./configure --prefix=/usr --sysconfdir=/etc/ssh --libexecdir=/usr/lib/ssh \
  --without-pam --without-kerberos5 --without-selinux --without-ldns --without-libedit --without-audit --without-security-key-builtin \
  --without-zlib --disable-lastlog --disable-utmp --disable-utmpx --disable-wtmp --disable-wtmpx --disable-pututline --disable-pututxline \
  --disable-strip --with-privsep-path=/run/sshd --with-sandbox=seccomp_filter --with-mantype=cat > "$W/configure.log" 2>&1 || { tail -30 "$W/configure.log"; exit 1; }
make -j"$J" sshd sshd-session sshd-auth ssh-keygen sftp-server scp > "$W/make.log" 2>&1 || { tail -30 "$W/make.log"; exit 1; }
T=/out/sshd/tree; rm -rf /out/sshd; mkdir -p $T/usr/sbin $T/usr/bin $T/usr/lib/ssh
install -m755 -s sshd $T/usr/sbin/sshd
install -m755 -s sshd-session sshd-auth sftp-server $T/usr/lib/ssh/
install -m755 -s ssh-keygen scp $T/usr/bin/
# what the build was (feeds check-rootfs and docs): configure switches + sizes
{ echo "OpenSSH $SSHD_VERSION"; grep -E "^\s+(PAM|Kerberos|SELinux|zlib|libedit|sandbox|Privsep|Auditing)" "$W/configure.log" | sed 's/^ *//' || true; } > /out/sshd/BUILD-INFO.txt
( cd $T && ls -l usr/sbin/sshd usr/lib/ssh/* usr/bin/ssh-keygen usr/bin/scp | awk '{print $5, $9}' && du -sb . | cut -f1 | sed 's/$/ total/' ) | tee -a /out/sshd/BUILD-INFO.txt
for b in usr/sbin/sshd usr/lib/ssh/sshd-session usr/lib/ssh/sshd-auth usr/bin/ssh-keygen usr/lib/ssh/sftp-server usr/bin/scp; do [ -x "$T/$b" ] || { echo "stage-sshd: $b missing"; exit 1; }; done
touch /out/stage-sshd.ok
