#!/bin/sh
# fwcheck.sh: image validation for patronus-flash on the GL-AR750S (the same scheme as the GL-AX1800's, ci/embedded-aarch64/ax1800).
# Sourced, POSIX sh + busybox. Nothing here writes to flash. A Patronus Slate upgrade image is the sysupgrade tar assemble.sh makes:
#   sysupgrade-<board>/{CONTROL,kernel,root,patronus-release,patronus.sha256} + OpenWrt fwtool metadata trailer
# Checks (each one fails closed):
#   - fwtool metadata: present, supported_devices lists THIS board (BOARD= of the running /etc/patronus-release), dist is Patronus
#   - RELEASE SIGNATURE: the metadata's `patronus_sig` is a valid OpenPGP signature of patronus.sha256 by a key in the box's release
#     keyring (FW_KEYRING, the Errant Solutions release key built into this firmware), checked with gpgv BEFORE anything else is
#     read from the tar, so an unsigned, foreign-signed or modified image is refused before the root is even unpacked
#   - the tar holds exactly the sysupgrade directory's five members; sha256 of kernel, root and patronus-release match the signed
#     patronus.sha256 (streamed out of the tar: no second copy of a 15 MB root in RAM)
#   - kernel is an OpenWrt uImage, root is a squashfs, patronus-release names this board
# Not checked here: whether the root fits the UBI device (patronus-flash root does that while writing, and keeps the old root).
# Test hooks: FW_KEYRING, FW_RELEASE, FW_GPGV, FW_NO_KERNEL_MAGIC.
# The 16 MiB NOR tier ships WITHOUT gpgv (it does not fit the flash budget, docs 6i): there every Patronus image is refused here ("gpgv is
# missing"), i.e. fail closed, never "unchecked".
FW_KEYRING=${FW_KEYRING:-/usr/share/openpgp-keys/errantsolutions.gpg}
FW_RELEASE=${FW_RELEASE:-/etc/patronus-release}
FW_GPGV=${FW_GPGV:-gpgv}

fw_err() { echo "patronus-flash: REFUSED: $*" >&2; logger -t patronus-flash "REFUSED: $*" 2>/dev/null; return 1; }

fw_board() { sed -n 's/^BOARD=//p' "$FW_RELEASE" 2>/dev/null | head -n 1; }

# fw_hex <file> [skip] [len]: lower-case hex of bytes (xxd on the unit, od elsewhere)
fw_hex() {
  if command -v xxd >/dev/null 2>&1; then xxd -p -s "${2:-0}" ${3:+-l "$3"} "$1" | tr -d '\n'
  else dd if="$1" bs=1 skip="${2:-0}" ${3:+count="$3"} 2>/dev/null | od -An -tx1 -v | tr -d ' \n'; fi
}

# fw_meta <file>: print the fwtool metadata JSON (OpenWrt fwimage trailer: 'FWx0' crc type pad size, big-endian)
fw_meta() {
  n=$(wc -c < "$1"); [ "$n" -gt 64 ] || return 1
  t=$(fw_hex "$1" $((n - 16)) 16)
  [ "$(echo "$t" | cut -c1-8)" = 46577830 ] && [ "$(echo "$t" | cut -c17-18)" = 01 ] || return 1
  size=$(( 0x$(echo "$t" | cut -c25-32) )); [ "$size" -gt 24 ] && [ "$size" -lt "$n" ] || return 1
  tail -c "$size" "$1" | head -c $((size - 16)) | tail -c +9
}

fw_meta_ok() {
  b=$(fw_board); [ -n "$b" ] || { fw_err "cannot tell which board this is ($FW_RELEASE has no BOARD=)"; return 1; }
  m=$(fw_meta "$1") || { fw_err "$1 has no image metadata (not a Patronus sysupgrade image)"; return 1; }
  echo "$m" | tr -d ' \n' | grep '"supported_devices":\[[^]]*"'"$b"'"' >/dev/null || { fw_err "image metadata does not list $b"; return 1; }
  echo "$m" | tr -d ' \n' | grep '"dist":"Patronus"' >/dev/null || { fw_err "image metadata is not a Patronus image (use OpenWrt's own sysupgrade for OpenWrt images)"; return 1; }
}

# fw_sig_extract <image> <out>: the binary signature from the metadata's "patronus_sig" (base64) into <out>; 1 = none
fw_sig_extract() {
  s=$(fw_meta "$1" | tr -d ' \n' | sed -n 's/.*"patronus_sig":"\([A-Za-z0-9+/=]*\)".*/\1/p')
  [ -n "$s" ] || return 1
  printf '%s' "$s" | base64 -d > "$2" 2>/dev/null && [ -s "$2" ]
}

# fw_sig_ok <dir>: <dir>/patronus.sha256.sig is a good signature of <dir>/patronus.sha256 by a release key of this box
fw_sig_ok() {
  d=$1
  [ -s "$d/patronus.sha256.sig" ] || { fw_err "the image is not signed (no release signature): unsigned firmware is never installed"; return 1; }
  [ -s "$FW_KEYRING" ] || { fw_err "no release signing key on this box ($FW_KEYRING): cannot check the image"; return 1; }
  command -v "$FW_GPGV" >/dev/null 2>&1 || { fw_err "gpgv is missing: cannot check the release signature"; return 1; }
  g=$d/.gnupg; rm -rf "$g"; mkdir -p "$g" && chmod 700 "$g"
  # --ignore-time-conflict: the board has no RTC (a freshly booted unit reads 1970), so the key and every signature look "made in
  # the future"; the time of a release signature proves nothing here
  st=$(GNUPGHOME=$g "$FW_GPGV" --ignore-time-conflict --status-fd 1 --keyring "$FW_KEYRING" "$d/patronus.sha256.sig" "$d/patronus.sha256" 2>/dev/null); rm -rf "$g"
  # gpgv reports a signature by a REVOKED key as REVKEYSIG followed by a normal VALIDSIG and exits 0: refuse it explicitly
  echo "$st" | grep '^\[GNUPG:\] REVKEYSIG ' >/dev/null && { fw_err "the image is signed by a REVOKED release key: refused"; return 1; }
  fp=$(echo "$st" | sed -n 's/^\[GNUPG:\] VALIDSIG \([0-9A-F]*\) .*/\1/p' | head -n 1)
  [ -n "$fp" ] || { fw_err "release signature check FAILED: the image was modified or is not signed by the Patronus release key"; return 1; }
  echo "signature: good, release key $fp" >&2
}

fw_magic() { fw_hex "$1" 0 4; }

# fw_check_tar <image.tar> <outdir> [extract]: board + metadata + signature + hashes. The small parts land in <outdir>; with "extract"
# the root is written there too (and re-hashed from the file that will be flashed). Returns 0 only for a complete, signed image.
fw_check_tar() {
  img=$1; out=$2; ex=${3:-}
  [ -f "$img" ] || { fw_err "no such file $img"; return 1; }
  fw_meta_ok "$img" || return 1
  list=$(tar tf "$img" 2>/dev/null) || { fw_err "$img is not a tar (sysupgrade image)"; return 1; }
  dir=
  for m in $list; do
    case "$m" in sysupgrade-*/*) top=${m%%/*}; rest=${m#*/};; sysupgrade-*/) top=${m%/}; rest=;; *) fw_err "unexpected tar member '$m' (not a Patronus sysupgrade image)"; return 1;; esac
    [ -z "$dir" ] && dir=$top
    [ "$top" = "$dir" ] || { fw_err "tar members in more than one directory"; return 1; }
    case "$rest" in ""|CONTROL|kernel|root|patronus-release|patronus.sha256) ;; *) fw_err "unexpected tar member '$m'"; return 1;; esac
  done
  for f in kernel root patronus-release patronus.sha256; do echo "$list" | grep -x "$dir/$f" >/dev/null || { fw_err "image has no $f"; return 1; }; done
  rm -rf "$out"; mkdir -p "$out" || { fw_err "cannot create $out"; return 1; }
  tar xf "$img" -C "$out" "$dir/patronus.sha256" "$dir/patronus-release" 2>/dev/null || { fw_err "cannot unpack $img into $out (space?)"; return 1; }
  mv "$out/$dir/patronus.sha256" "$out/$dir/patronus-release" "$out/" && rmdir "$out/$dir"
  fw_sig_extract "$img" "$out/patronus.sha256.sig" || rm -f "$out/patronus.sha256.sig"
  # the signature first: nothing else of an unsigned or foreign image is trusted or parsed
  fw_sig_ok "$out" || return 1
  [ "$(grep -cE '^[0-9a-f]{64}  (kernel|root|patronus-release)$' "$out/patronus.sha256")" = 3 ] && [ "$(wc -l < "$out/patronus.sha256")" = 3 ] \
    || { fw_err "patronus.sha256 must list exactly kernel, root and patronus-release"; return 1; }
  for f in kernel root patronus-release; do
    want=$(sed -n "s/^\([0-9a-f]\{64\}\)  $f\$/\1/p" "$out/patronus.sha256")
    if [ "$f" = root ] && [ -n "$ex" ]; then
      tar xOf "$img" "$dir/root" > "$out/root" 2>/dev/null || { fw_err "cannot unpack the root into $out (not enough RAM/space in $(dirname "$out")?)"; rm -f "$out/root"; return 1; }
      got=$(sha256sum < "$out/root" | cut -d' ' -f1)
    else got=$(tar xOf "$img" "$dir/$f" 2>/dev/null | sha256sum | cut -d' ' -f1); fi
    [ "$got" = "$want" ] || { fw_err "sha256 of $f does not match the signed patronus.sha256 (corrupt download?)"; rm -f "$out/root"; return 1; }
  done
  [ -n "${FW_NO_KERNEL_MAGIC:-}" ] || [ "$(tar xOf "$img" "$dir/kernel" 2>/dev/null | head -c 4 | fw_hexs)" = 27051956 ] || { fw_err "kernel is not an OpenWrt uImage"; return 1; }
  if [ -n "$ex" ]; then [ "$(fw_magic "$out/root")" = 68737173 ] || { fw_err "root is not a squashfs"; rm -f "$out/root"; return 1; }
  else [ "$(tar xOf "$img" "$dir/root" 2>/dev/null | head -c 4 | fw_hexs)" = 68737173 ] || { fw_err "root is not a squashfs"; return 1; }; fi
  b=$(fw_board)
  grep -x "BOARD=$b" "$out/patronus-release" >/dev/null || { fw_err "patronus-release is not for $b"; rm -f "$out/root"; return 1; }
  return 0
}

# fw_hexs: hex of stdin
fw_hexs() { if command -v xxd >/dev/null 2>&1; then xxd -p | tr -d '\n'; else od -An -tx1 -v | tr -d ' \n'; fi; }
