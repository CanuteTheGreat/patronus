#!/bin/bash
# gpgv-build.sh: INSIDE the embedded builder (pembed-slate-img:ci): cross-build a STATIC gpgv for mips-unknown-linux-musl (big endian,
# soft float) and install it as /rootfs/usr/bin/gpgv, where pack.sh picks it up. It is what patronus-flash runs to check the release
# signature of an upgrade image (overlay/usr/libexec/patronus/fwcheck.sh, same scheme as the GL-AX1800), so every root must carry it
# (check-rootfs.sh). Only what the checker needs goes in, because the NOR tier has ~1 MiB to spare (nor-budget.sh):
#   - libgcrypt reduced to the digests gpgv uses (sha1 for v4 key fingerprints, sha256/sha512, md5 because gpgv refuses to start without its weak-digest list entry MD5, sha3 because libgcrypt md.c links cshake, crc because gpgv checks the CRC24 of an ASCII-armoured signature: without it every `.asc` file crashed gpgv
#     with "md_enable: algorithm 304 not available" + SIGSEGV on the Slate, found by the package gate on QEMU malta 2026-12-30; binary signatures never needed it)
#     and the EdDSA/ECC public key code of the release key (Ed25519); no ciphers, no KDFs, no asm, no jitter entropy
#   - gnupg itself: only g10/gpgv + the common/ and kbx/ libraries it links (no gpg, agent, dirmngr, scdaemon, keyboxd, tofu/sqlite)
# Idempotent: exits at once when /rootfs/usr/bin/gpgv exists. Sources: gpgv.pin (Portage atoms + sha256 of every distfile).
# Prints the measured sizes (GPGV-SIZE lines) that docs/embedded-routers.md 6g quotes.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); . "$HERE/gpgv.pin"
T=mips-unknown-linux-musl; P=/tmp/gpgv-prefix; B=/tmp/gpgv-build; J=${GPGV_JOBS:--j4}; DEST=${GPGV_DEST:-/rootfs/usr/bin/gpgv}
[ -x "$DEST" ] && { echo "gpgv-build: $DEST already there"; exit 0; }
DF=${DISTDIR:-/var/cache/distfiles}
for a in $GPGV_ATOMS; do $T-emerge -q --fetchonly --nodeps "=$a" >/dev/null 2>&1 || { echo "gpgv-build: cannot fetch $a (gone from the Gentoo tree? update gpgv.pin)"; exit 1; }; done
echo "$GPGV_SHA256" | sed '/^$/d' | (cd "$DF" && sha256sum -c - >/dev/null) || { echo "gpgv-build: a distfile does not match gpgv.pin"; exit 1; }
rm -rf "$P" "$B"; mkdir -p "$P" "$B"; cd "$B"
export CFLAGS="-Os -pipe -march=mips32r2 -msoft-float -ffunction-sections -fdata-sections" LDFLAGS="-Wl,--gc-sections -static"
src() { tar xf "$DF/$1.tar.bz2" -C "$B"; cd "$B/$1"; }
quiet() { "$@" > "$B/last.log" 2>&1 || { echo "gpgv-build: FAILED: $*" >&2; tail -n 25 "$B/last.log" | cut -c1-250 >&2; exit 1; }; }
src libgpg-error-1.61; quiet ./configure --host=$T --prefix=$P --disable-shared --enable-static --disable-nls --disable-doc --disable-tests --disable-languages; quiet make $J; quiet make install
src npth-1.8; quiet ./configure --host=$T --prefix=$P --disable-shared --enable-static; quiet make $J; quiet make install
src libassuan-3.0.0; quiet ./configure --host=$T --prefix=$P --disable-shared --enable-static --with-libgpg-error-prefix=$P; quiet make $J; quiet make install
sed -i 's/^#defined ASSUAN_NO_NPTH/#define ASSUAN_NO_NPTH/' "$P/include/assuan.h"   # libassuan 3.0.0's installed header has a typo (Gentoo's -r1 patches it)
src libksba-1.8.1; quiet ./configure --host=$T --prefix=$P --disable-shared --enable-static --with-libgpg-error-prefix=$P; quiet make $J; quiet make install
src libgcrypt-1.12.4
quiet ./configure --host=$T --prefix=$P --disable-shared --enable-static --disable-asm --disable-doc --disable-hmac-binary-check --disable-jent-support \
  --disable-padlock-support --disable-aesni-support --disable-pclmul-support --disable-sse41-support --disable-drng-support --disable-avx-support \
  --disable-avx2-support --disable-neon-support --disable-arm-crypto-support --disable-ppc-crypto-support --disable-O-flag-munging \
  --enable-ciphers= --enable-digests="md5 sha1 sha256 sha512 sha3 crc" --enable-pubkey-ciphers=ecc --enable-kdfs= --with-libgpg-error-prefix=$P
SUB="compat mpi cipher random src"   # not tests/: they need the KDFs this build leaves out
quiet make $J SUBDIRS="$SUB"; quiet make SUBDIRS="$SUB" install
src gnupg-2.5.24
quiet ./configure --host=$T --prefix=$P --with-libgpg-error-prefix=$P --with-libgcrypt-prefix=$P --with-libassuan-prefix=$P --with-npth-prefix=$P --with-libksba-prefix=$P \
  --disable-gpgsm --disable-scdaemon --disable-dirmngr --disable-keyboxd --disable-tpm2d --disable-tofu --disable-sqlite --disable-ntbtls --disable-gnutls --disable-libdns \
  --disable-wks-tools --disable-gpgtar --disable-doc --disable-nls --disable-photo-viewers --disable-card-support --disable-ccid-driver --disable-bzip2 --disable-zip \
  --disable-gpg-idea --disable-gpg-cast5 --disable-gpg-blowfish --disable-gpg-rmd160 --disable-gpg-rsa --disable-gpg-ecdsa --disable-gpg-ecdh
quiet make -C common $J; make -C regexp $J >/dev/null 2>&1 || true; quiet make -C kbx $J libkeybox.a libkeybox509.a; quiet make -C g10 $J gpgv
mkdir -p "$(dirname "$DEST")"; $T-strip --strip-unneeded g10/gpgv -o "$DEST"; chmod 755 "$DEST"
file "$DEST" | grep -E 'MIPS.*statically linked' >/dev/null || { echo "gpgv-build: $DEST is not a static MIPS binary"; exit 1; }
echo "GPGV-SIZE stripped=$(wc -c < "$DEST") xz9=$(xz -9e -c "$DEST" | wc -c)"
rm -rf "$P" "$B"
