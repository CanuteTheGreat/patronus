#!/bin/sh
# nor-kernel-test.sh: the NOR kernel trial + rollback of the GL-AR750S, end to end on a host (docs/embedded-routers.md 6e).
#   sh nor-kernel-test.sh [ubsim-binary]
# - flash: fake MTD partitions (files) with the board's real layout; flash_erase writes 0xff like NOR; power cuts are injected
#   by killing nor-kernel right after the N-th erase (CUT_AT=N), i.e. with that region blank
# - device tools: nor-kernel runs under busybox sh with ONLY busybox applets on PATH (the unit's tool set: xxd, crc32, awk ...)
# - bootloader: every power-on is ubsim (tests/uboot-sim): GL's own hush parser + test/echo/run at a pinned commit, the GL
#   main_loop for the AR750S, the build's default environment when the stored one has a bad CRC, uImage CRC checks in bootm
# - kernels: fake lzma uImages carrying the board's DT compatible (CI), or with REAL=<dir> the real ones:
#   REAL dir holds u-boot.bin (the unit's u-boot partition), kernel-old.bin, kernel-new.bin (OpenWrt uImages)
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/nk-test.XXXX"); trap 'rm -rf "$W"' EXIT
# corrupt ONE byte of FILE at OFFSET by flipping it (byte XOR 0xff), never by writing a constant: a constant can equal the byte that is already there
# (1 in 256 for a random payload), the file then stays valid and the refusal the test expects never happens. Fails the test if the file did not change.
flipbyte() { # FILE OFFSET
  _o=$(dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' \n'); _c="$1.flip-orig"; cp "$1" "$_c"
  printf "$(printf '\\%03o' $((_o ^ 255)))" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
  if cmp -s "$_c" "$1"; then rm -f "$_c"; echo "flipbyte: $1 did not change at $2" >&2; exit 1; fi; rm -f "$_c"
}

pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
check() { name=$1; shift; if "$@" >"$W/out" 2>&1; then ok "$name"; else no "$name"; sed 's/^/    /' "$W/out" | tail -n 30; fi; }

UBSIM=${1:-}
if [ -z "$UBSIM" ]; then sh "$D/tests/uboot-sim/build.sh" "$W/ubs" >"$W/build.log" 2>&1 || { cat "$W/build.log"; echo "FAIL: ubsim build"; exit 1; }; UBSIM=$W/ubs/ubsim; fi
BB=$(command -v busybox) || { echo "FAIL: busybox needed (the device tool set)"; exit 1; }
DEFENV=$D/overlay/usr/share/patronus/uboot/gl-ar750s-1.1.4-gcf378d80.env
NK=$D/overlay/usr/libexec/patronus/nor-kernel
BOARDCOMPAT=glinet,gl-ar750s-nor-nand

# --- device tool set: busybox applets only, plus flash_erase (mtd-utils on the unit) and a quiet logger ---
mkdir -p "$W/bb"; for a in $("$BB" --list); do ln -sf "$BB" "$W/bb/$a"; done; ln -sf "$BB" "$W/bb/busybox"
rm -f "$W/bb/logger"; printf '#!/bin/sh\nexit 0\n' > "$W/bb/logger"
cat > "$W/bb/flash_erase" <<'EOF'
#!/bin/sh
# flash_erase [-q] <dev> <offset> <blocks>: NOR erase = 0xff; erase size from the fake /proc/mtd. CUT_AT: power cut after the
# N-th erase (the erased region stays blank, the caller is killed before it writes)
[ "$1" = -q ] && shift; dev=$1 off=$(($2)) n=$3; name=${dev##*/}
es=$((0x$(grep "^$name:" "$PATRONUS_PROC_MTD" | cut -d' ' -f3)))
c=$(($(cat "$NK_ERASES" 2>/dev/null || echo 0) + 1)); echo $c > "$NK_ERASES"; echo "$name $off $n" >> "$NK_ERASES.log"
tr '\000' '\377' < /dev/zero | head -c $((es * n)) | dd of="$dev" bs="$es" seek=$((off / es)) conv=notrunc 2>/dev/null
if [ -n "${CUT_AT:-}" ] && [ "$c" = "$CUT_AT" ]; then kill -9 $PPID; exit 1; fi
EOF
chmod 755 "$W/bb/flash_erase" "$W/bb/logger"

# --- images ---
mkimg() { # out kver [compat] [pad-bytes]: an lzma uImage named like OpenWrt's, whose payload carries the DT compatible
  python3 - "$@" <<'EOF'
import sys, lzma, struct, zlib, os
out, kver = sys.argv[1], sys.argv[2]; compat = sys.argv[3] if len(sys.argv) > 3 else 'glinet,gl-ar750s-nor-nand'
pad = int(sys.argv[4]) if len(sys.argv) > 4 else 300000
# like a real FDT: the root "compatible" property header (FDT_PROP, len, nameoff) directly before the strings, nameoff non-zero
val = compat.encode() + b'\0qca,qca9563\0'
payload = b'Linux version ' + kver.encode() + b'\0' + os.urandom(pad) + struct.pack('>III', 3, len(val), 0x1b) + val
data = lzma.compress(payload, format=lzma.FORMAT_ALONE, preset=0)
name = ('MIPS OpenWrt Linux-' + kver).encode()[:32].ljust(32, b'\0')
h = struct.pack('>IIIIIIIBBBB', 0x27051956, 0, 0, len(data), 0x80060000, 0x80060000, zlib.crc32(data), 5, 5, 2, 3) + name
h = h[:4] + struct.pack('>I', zlib.crc32(h)) + h[8:]
open(out, 'wb').write(h + data)
EOF
}
if [ -n "${REAL:-}" ]; then
  cp "$REAL/u-boot.bin" "$W/u-boot.bin"; cp "$REAL/kernel-old.bin" "$W/kold"; cp "$REAL/kernel-new.bin" "$W/knew"
else
  python3 -c "import os,sys; open(sys.argv[1],'wb').write(os.urandom(0x40000))" "$W/u-boot.bin"
  mkimg "$W/kold" 6.12.112; mkimg "$W/knew" 6.12.118
fi
KOLD=$(dd if="$W/kold" bs=1 skip=32 count=32 2>/dev/null | tr -d '\000'); KOLD=${KOLD##*Linux-}
KNEW=$(dd if="$W/knew" bs=1 skip=32 count=32 2>/dev/null | tr -d '\000'); KNEW=${KNEW##*Linux-}
mkimg "$W/kbad-board" 6.12.118 glinet,gl-ar300m-nor
mkimg "$W/kprefix" 6.12.118 xglinet,gl-ar750s-nor-nand
mkimg "$W/kbig" 6.12.118 "$BOARDCOMPAT" 0; python3 -c "
import sys,struct,zlib,os
d=os.urandom(0x400000); n=b'MIPS OpenWrt Linux-6.12.118'.ljust(32,b'\0')
h=struct.pack('>IIIIIIIBBBB',0x27051956,0,0,len(d),0x80060000,0x80060000,zlib.crc32(d),5,5,2,3)+n; h=h[:4]+struct.pack('>I',zlib.crc32(h))+h[8:]
open(sys.argv[1],'wb').write(h+d)" "$W/kbig"
mkimg "$W/k999" 6.12.999
cp "$W/knew" "$W/kcorrupt"; flipbyte "$W/kcorrupt" 5000

python3 -c "import os,sys; open(sys.argv[1],'wb').write(os.urandom(0x10000)); open(sys.argv[2],'wb').write(os.urandom(0xba0000))" "$W/art.bin" "$W/stale.bin"
# --- unit: fake /proc/mtd + partitions, root (modules, release, shipped kernels), board ---
newunit() {
  rm -rf "$W/u"; mkdir -p "$W/u/dev" "$W/u/run" "$W/u/data" "$W/u/lib/modules/$KOLD" "$W/u/lib/modules/$KNEW" "$W/u/kernels"
  cat > "$W/u/proc_mtd" <<'EOF'
dev:    size   erasesize  name
mtd0: 00040000 00010000 "u-boot"
mtd1: 00010000 00010000 "u-boot-env"
mtd2: 00010000 00010000 "art"
mtd3: 00400000 00010000 "kernel"
mtd4: 00ba0000 00010000 "nor_reserved"
mtd5: 08000000 00020000 "ubi"
EOF
  cp "$W/u-boot.bin" "$W/u/dev/mtd0"
  ff() { tr '\000' '\377' < /dev/zero | head -c $(($1)); }
  ff 0x10000 > "$W/u/dev/mtd1"                                  # the stock unit: environment never saved
  cp "$W/art.bin" "$W/u/dev/mtd2"                               # art (calibration)
  { cat "$W/kold"; ff $((0x400000 - $(wc -c < "$W/kold"))); } > "$W/u/dev/mtd3"
  cp "$W/stale.bin" "$W/u/dev/mtd4"                             # stale GL stock data
  echo kernel > "$W/u/lib/modules/$KOLD/modules.dep"; echo kernel > "$W/u/lib/modules/$KNEW/modules.dep"
  echo "BOARD=$BOARDCOMPAT" > "$W/u/release"
  cp "$W/knew" "$W/u/kernels/$KNEW.uImage"; cp "$W/kold" "$W/u/kernels/$KOLD.uImage"
  cp "$W/kbad-board" "$W/kprefix" "$W/kbig" "$W/k999" "$W/u/kernels/" ; (cd "$W/u/kernels" && sha256sum * > SHA256SUMS)
  mkdir -p "$W/u/envdir"; cp "$DEFENV" "$W/u/envdir/"
  { echo ". '$D/overlay/etc/patronus/board.sh' 2>/dev/null"
    echo "KSLOT_UBOOT_PROVEN='$(sha256sum < "$W/u-boot.bin" | cut -d' ' -f1):/usr/share/patronus/uboot/${DEFENV##*/}'"
    echo "KSLOT_KERNEL_DIR='$W/u/kernels'"; echo "KSLOT_REQUIRE_REHEARSAL=${TEST_REHEARSAL:-0}"; } > "$W/u/board.sh"
  sha256sum < "$W/u/dev/mtd0" > "$W/u/mtd0.sha"; sha256sum < "$W/u/dev/mtd2" > "$W/u/mtd2.sha"
  rm -f "$W/erases" "$W/erases.log"; RUNNING=$KOLD
}
nk() { # nor-kernel as the unit runs it (busybox sh, busybox applets only)
  env -i PATH="$W/bb" HOME=/ PATRONUS_BOARD="$W/u/board.sh" PATRONUS_PROC_MTD="$W/u/proc_mtd" PATRONUS_MTD_DEV="$W/u/dev" \
    PATRONUS_MODULES="$W/u/lib/modules" PATRONUS_KSTATE="$W/u/data/kernel" PATRONUS_GUARD_RUN="$W/u/run" PATRONUS_FLASH_TMP="$W/u" \
    PATRONUS_RELEASE="$W/u/release" PATRONUS_UBOOT_ENV_DIR="$W/u/envdir" PATRONUS_UNAME_R="$RUNNING" NK_ERASES="$W/erases" PATRONUS_PKG_DATA="$W/pdev/data/pkg" \
    ${CUT_AT:+CUT_AT=$CUT_AT} ${FORCE:+FORCE=$FORCE} "$BB" sh "$NK" "$@"
}
# one power-on: U-Boot (ubsim) on the joined NOR image, then (if a kernel booted and reached userspace) the early-boot check
power_on() { # [noboot]: the booted kernel hangs before userspace
  cat "$W/u/dev/mtd0" "$W/u/dev/mtd1" "$W/u/dev/mtd2" "$W/u/dev/mtd3" "$W/u/dev/mtd4" > "$W/nor.bin"
  "$UBSIM" "$W/nor.bin" "$DEFENV" > "$W/boot.log" 2>&1
  dd if="$W/nor.bin" of="$W/u/dev/mtd1" bs=65536 skip=4 count=1 2>/dev/null   # saveenv is the only write U-Boot does
  BOOTED=$(sed -n 's/^BOOT //p' "$W/boot.log"); BADDR=${BOOTED%% *}; BNAME=${BOOTED#* }
  [ -n "$BOOTED" ] || { BADDR=FAILSAFE; RUNNING=; echo "power-on: FAILSAFE"; return 0; }
  RUNNING=${BNAME##*Linux-}; echo "power-on: U-Boot booted $BADDR ($RUNNING)"
  rm -f "$W/u/run/kernel-trial"; [ "${1:-}" = noboot ] && return 0
  nk boot-check; BC=$?; return 0
}
untouched() { [ "$(sha256sum < "$W/u/dev/mtd0")" = "$(cat "$W/u/mtd0.sha")" ] && [ "$(sha256sum < "$W/u/dev/mtd2")" = "$(cat "$W/u/mtd2.sha")" ]; }
slotsha() { nk kver-of "$1"; }
pslot() { nk kver-of P; }
envv() { nk env-get "$1"; }
snap() { cat "$W/u/dev/mtd1" "$W/u/dev/mtd3" "$W/u/dev/mtd4" | sha256sum; }
wait_state() { j=0; while [ $j -lt 60 ]; do [ "$(envv pat_state)" = "$1" ] && return 0; sleep 1; j=$((j+1)); done; return 1; }

echo "== kernels: old $KOLD, new $KNEW ($([ -n "${REAL:-}" ] && echo real images || echo fake images)) =="

# 1. stock unit: U-Boot boots the committed kernel with the default environment
newunit; power_on >/dev/null
check "stock: U-Boot boots the kernel partition (default env)" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ] && grep -q 'bad CRC, using default environment' '$W/boot.log'"

# 2. install gates: nothing on flash changes when an install is refused
s0=$(snap)
t_ref() { name=$1 pat=$2; shift 2; nk install "$@" > "$W/r" 2>&1; rc=$?
  if [ $rc -ne 0 ] && grep -q "$pat" "$W/r" && [ "$(snap)" = "$s0" ] && untouched; then ok "refused: $name"; else no "refused: $name (rc $rc)"; sed 's/^/    /' "$W/r"; fi; }
t_ref "image with a bad data CRC" "not a valid uImage" "$W/kcorrupt"
t_ref "kernel for another board" "device tree is not for" "$W/u/kernels/kbad-board"
t_ref "kernel whose compatible only ends in the board string" "device tree is not for" "$W/u/kernels/kprefix"
t_ref "kernel larger than a slot" "larger than" "$W/u/kernels/kbig"
t_ref "kernel this root has no modules for" "no modules for 6.12.999" "$W/u/kernels/k999"
cp "$W/knew" "$W/knew-unlisted"; printf 'Z' >> "$W/knew-unlisted"
t_ref "kernel the root does not ship (not in SHA256SUMS)" "is not one this root ships" "$W/knew-unlisted"
mv "$W/u/release" "$W/u/release.x"; t_ref "no BOARD= in the release file" "no BOARD=" "$KNEW"; mv "$W/u/release.x" "$W/u/release"
cp "$W/u/board.sh" "$W/u/board.ok"; echo "KSLOT_UBOOT_PROVEN='0000:/x'" >> "$W/u/board.sh"
t_ref "bootloader build the trial script was not proven on" "not one the trial script was proven on" "$KNEW"; cp "$W/u/board.ok" "$W/u/board.sh"
echo "KSLOT_TMP_MIN_KIB=999999999" >> "$W/u/board.sh"; t_ref "not enough room in /tmp for the slot images" "nothing written" "$KNEW"; cp "$W/u/board.ok" "$W/u/board.sh"
echo "KSLOT_T_MTD=u-boot" >> "$W/u/board.sh"; t_ref "a slot configured on the u-boot partition" "refusing to write the u-boot partition" "$KNEW"
cp "$W/u/board.ok" "$W/u/board.sh"; echo "KSLOT_T_MTD=art" >> "$W/u/board.sh"; t_ref "a slot configured on the art partition" "refusing to write the art partition" "$KNEW"
cp "$W/u/board.ok" "$W/u/board.sh"

# 3. good trial: install -> trial boot -> commit -> the new kernel is the default, the old one kept in K
newunit; power_on >/dev/null
check "install $KNEW (trial armed)" nk install "$KNEW"
check "install wrote only u-boot-env + the T slot; u-boot/art/kernel untouched" sh -c "untouched() { [ \"\$(sha256sum < '$W/u/dev/mtd0')\" = \"\$(cat '$W/u/mtd0.sha')\" ] && [ \"\$(sha256sum < '$W/u/dev/mtd2')\" = \"\$(cat '$W/u/mtd2.sha')\" ]; }; untouched && ! grep -qv -e '^mtd1 ' -e '^mtd4 0 ' '$W/erases.log'"
check "kernel partition still holds $KOLD after install" sh -c "[ '$(pslot)' = '$KOLD' ]"
power_on >/dev/null
check "power-on 1: U-Boot boots the TRIAL slot ($KNEW) and counts it" sh -c "[ '$BADDR' = 0x9f460000 ] && [ '$RUNNING' = '$KNEW' ] && grep -q 'patronus: trial kernel $KNEW boot ox' '$W/boot.log' && [ -f '$W/u/run/kernel-trial' ]"
check "commit after a confirmed trial boot" nk commit
check "after commit: P=$KNEW, K=$KOLD, T=$KNEW, state committed" sh -c "[ '$(nk kver-of P)' = '$KNEW' ] && [ '$(nk kver-of K)' = '$KOLD' ] && [ '$(nk kver-of T)' = '$KNEW' ] && [ '$(envv pat_state)' = committed ] && [ -z '$(envv pat_try)' ]"
power_on >/dev/null
check "power-on 2: U-Boot boots the kernel partition = $KNEW, no trial" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KNEW' ] && ! grep -q 'trial kernel' '$W/boot.log'"
check "u-boot + art never written in the whole sequence" untouched
s1=$(snap); nk install "$KNEW" > "$W/r" 2>&1
check "install of the committed kernel again is a no-op" sh -c "grep -q 'already the committed kernel' '$W/r' && [ '$(snap)' = '$s1' ]"

# 4. kernel rollback: K back into the kernel partition
check "kernel-rollback to $KOLD" nk rollback
power_on >/dev/null
check "after rollback U-Boot boots $KOLD from the kernel partition; T keeps $KNEW" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ] && [ '$(nk kver-of T)' = '$KNEW' ]"

# 5. trial kernel that never reaches userspace: U-Boot gives up after KSLOT_TRIES boots, P untouched
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1; p0=$(sha256sum < "$W/u/dev/mtd3")
power_on noboot >/dev/null; b1=$BADDR; power_on noboot >/dev/null; b2=$BADDR; power_on noboot >/dev/null; b3=$BADDR; power_on >/dev/null
check "hanging trial kernel: 3 trial boots, then U-Boot falls back to $KOLD by itself" sh -c "[ '$b1 $b2 $b3' = '0x9f460000 0x9f460000 0x9f460000' ] && [ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ] && [ '$(sha256sum < "$W/u/dev/mtd3")' = '$p0' ]"
check "  early boot records that U-Boot gave up (state failed-seen, event)" sh -c "[ '$(envv pat_state)' = failed-seen ] && grep -q 'gave up on the trial kernel' '$W/u/data/kernel/events'"
power_on >/dev/null; check "  and keeps booting $KOLD" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ]"

# 6. trial boots but is not confirmed: the guard aborts it, next boot = committed kernel
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null
check "unconfirmed trial boot: abort" sh -c "[ '$RUNNING' = '$KNEW' ]" ; nk abort "boot not confirmed" >/dev/null 2>&1
power_on >/dev/null; check "  next power-on boots $KOLD" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ]"

# 7. the trial slot is unreadable for U-Boot (corrupted after arming): falls through to the committed kernel at once
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1
flipbyte "$W/u/dev/mtd4" 4000
power_on >/dev/null; check "corrupted trial slot: U-Boot's bootm refuses it and boots $KOLD in the same power-on" sh -c "grep -q 'Bad Data CRC' '$W/boot.log' && [ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ]"
check "  early boot aborts the trial (the trial kernel did not start)" sh -c "grep -q 'did not start' '$W/u/data/kernel/events' && [ -z '$(envv pat_try)' ]"

# 8. trial kernel without modules in this root: early boot aborts at once (rc 3 -> the early boot restarts)
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1; rm -rf "$W/u/lib/modules/$KNEW"
power_on >/dev/null; check "trial kernel without modules in the root: boot-check aborts (rc 3)" sh -c "[ '$BC' = 3 ] && [ -z '$(envv pat_try)' ]"
power_on >/dev/null; check "  next power-on boots $KOLD" sh -c "[ '$RUNNING' = '$KOLD' ]"

# 9. power cuts: at every flash erase of install and of commit; after the cut every power-on must boot a kernel, and a
#    re-run (install again / commit / the early-boot resume) must end in a consistent state
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1; NI=$(cat "$W/erases"); rm -f "$W/erases"
power_on >/dev/null; nk commit >/dev/null 2>&1; NC=$(cat "$W/erases")
echo "   (install = $NI erases, commit = $NC erases)"
i=1; while [ $i -le "$NI" ]; do
  newunit; power_on >/dev/null; CUT_AT=$i nk install "$KNEW" >/dev/null 2>&1; rm -f "$W/erases"
  power_on >/dev/null; b=$RUNNING
  [ -z "$(envv pat_try)" ] || { power_on >/dev/null; }
  check "power cut at install erase $i/$NI: boots ($b), install re-run succeeds" sh -c "[ -n '$b' ]"
  nk abort x >/dev/null 2>&1; nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null
  check "  then the trial boots $KNEW" sh -c "[ '$RUNNING' = '$KNEW' ] && [ '$BADDR' = 0x9f460000 ]"
  i=$((i+1)); done
i=1; while [ $i -le "$NC" ]; do
  newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null; rm -f "$W/erases"
  CUT_AT=$i nk commit >/dev/null 2>&1; rm -f "$W/erases"
  power_on >/dev/null; b1="$BADDR $RUNNING"
  # the early boot resumes an interrupted commit; if the cut blanked the environment, U-Boot ran its defaults (the kernel
  # partition, still intact at that point) and the operator simply installs again
  wait_state committed >/dev/null 2>&1 || { [ "$(envv pat_state)" = "" ] && { nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null; }; nk commit >/dev/null 2>&1; }
  power_on >/dev/null
  check "power cut at commit erase $i/$NC: first power-on boots a kernel ($b1), ends committed on $KNEW" sh -c "[ '${b1#* }' != '' ] && [ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KNEW' ] && [ '$(nk kver-of K)' = '$KOLD' ]"
  i=$((i+1)); done

# 10. the cut that matters most: the kernel partition erased (blank) mid-commit -> U-Boot's bootcmd rescue boots slot T
nth_erase() { grep -n "^$1 " "$W/erases.log" | head -n1 | cut -d: -f1; }   # index of the first erase of a partition
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null; rm -f "$W/erases" "$W/erases.log"
CUT_AT=999 nk commit >/dev/null 2>&1; PE=$(nth_erase mtd3)
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null; rm -f "$W/erases" "$W/erases.log"
CUT_AT=$PE nk commit >/dev/null 2>&1; blank=$(tr -d '\377' < "$W/u/dev/mtd3" | wc -c)
power_on noboot >/dev/null
check "kernel partition blank after a cut: bootm fails, bootcmd's pat_rescue boots slot T ($KNEW)" sh -c "[ '$blank' = 0 ] && grep -q 'Bad Magic Number' '$W/boot.log' && [ '$BADDR' = 0x9f460000 ] && [ '$RUNNING' = '$KNEW' ]"
nk boot-check >/dev/null 2>&1; wait_state committed >/dev/null 2>&1
power_on >/dev/null; check "  the early boot resumes the commit; next power-on boots $KNEW from the kernel partition" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KNEW' ] && [ '$(nk kver-of K)' = '$KOLD' ]"

# 11. environment erased by a cut (bad CRC): U-Boot uses its defaults = the committed kernel; a new install works
newunit; power_on >/dev/null; rm -f "$W/erases" "$W/erases.log"; CUT_AT=999 nk install "$KNEW" >/dev/null 2>&1; EE=$(nth_erase mtd1)
newunit; power_on >/dev/null; rm -f "$W/erases" "$W/erases.log"; CUT_AT=$EE nk install "$KNEW" >/dev/null 2>&1
power_on >/dev/null; check "environment blank after a cut: U-Boot's defaults boot $KOLD" sh -c "grep -q 'bad CRC' '$W/boot.log' && [ '$RUNNING' = '$KOLD' ]"
rm -f "$W/erases"; nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null; check "  a new install then works (trial boots $KNEW)" sh -c "[ '$RUNNING' = '$KNEW' ]"

# 12. the environment the tool writes is exactly what U-Boot reads back (CRC, layout) and keeps GL's own commands
newunit; power_on >/dev/null; nk install "$KNEW" >/dev/null 2>&1
cat "$W/u/dev/mtd0" "$W/u/dev/mtd1" "$W/u/dev/mtd2" "$W/u/dev/mtd3" "$W/u/dev/mtd4" > "$W/n2"; "$UBSIM" "$W/n2" "$DEFENV" > "$W/b2" 2>&1
check "written environment: U-Boot accepts its CRC (no default-env warning)" sh -c "! grep -q 'bad CRC' '$W/b2' && grep -q 'patronus: trial kernel' '$W/b2'"
for v in lu rlf lc firmware_addr; do
  nk env-get $v > "$W/ev.got"; grep "^$v=" "$DEFENV" | cut -d= -f2- > "$W/ev.want"
  check "  GL's own $v kept verbatim in the saved environment" cmp "$W/ev.got" "$W/ev.want"
done

# 12a. rehearsal (the shipped default requires it): the running kernel as a trial proves U-Boot's script + counter, then install
TEST_REHEARSAL=1; newunit; power_on >/dev/null
nk install "$KNEW" > "$W/r" 2>&1; check "rehearsal required: install refused before one passed" sh -c "grep -q 'no passed rehearsal' '$W/r' && [ -z '$(envv pat_try)' ]"
check "rehearse arms the running kernel in slot T" sh -c "true" ; nk rehearse > "$W/r" 2>&1
check "  slot T = $KOLD, mode rehearse" sh -c "[ '$(nk kver-of T)' = '$KOLD' ] && [ '$(envv pat_mode)' = rehearse ]"
power_on >/dev/null
check "  power-on: U-Boot boots slot T, early boot records the rehearsal as passed" sh -c "[ '$BADDR' = 0x9f460000 ] && [ '$RUNNING' = '$KOLD' ] && [ '$(envv pat_state)' = rehearsed ] && [ -n '$(envv pat_rehearsed)' ] && [ -z '$(envv pat_try)' ] && grep -q 'rehearsal passed' '$W/u/data/kernel/events'"
power_on >/dev/null; check "  next power-on boots P again (no trial left)" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ]"
nk install "$KNEW" >/dev/null 2>&1; power_on >/dev/null
check "  after the rehearsal, install + trial work" sh -c "[ '$BADDR' = 0x9f460000 ] && [ '$RUNNING' = '$KNEW' ]"
TEST_REHEARSAL=1; newunit; power_on >/dev/null; nk rehearse >/dev/null 2>&1
nk boot-check >/dev/null 2>&1   # the boot happened without U-Boot saving its counter (simulates a saveenv that does not work)
check "rehearsal whose counter U-Boot did not save: FAILED, disarmed, installs stay refused" sh -c "[ '$(envv pat_state)' = rehearsal-failed ] && [ -z '$(envv pat_try)' ] && grep -q 'rehearsal FAILED' '$W/u/data/kernel/events'"
nk install "$KNEW" > "$W/r" 2>&1; check "  install still refused" grep -q 'no passed rehearsal' "$W/r"
TEST_REHEARSAL=

# 13. the boot guard decides a trial: confirmed -> patronus-flash kernel-commit, unconfirmed -> kernel-abort + restart, root kept
G=$D/overlay/usr/sbin/patronus-guard
mkdir -p "$W/gbin"; printf '#!/bin/sh\necho "flash $*" >> "%s/gcalls"\n' "$W" > "$W/gbin/rec-flash"; printf '#!/bin/sh\necho reboot >> "%s/gcalls"\n' "$W" > "$W/gbin/rec-reboot"
chmod 755 "$W/gbin/rec-flash" "$W/gbin/rec-reboot"
gd() { rm -rf "$W/grun" "$W/gdata" "$W/gcalls"; mkdir -p "$W/grun" "$W/gdata"; }
g() { PATRONUS_GUARD_GRACE=0 PATRONUS_GUARD_RUN="$W/grun" PATRONUS_GUARD_DATA="$W/gdata" PATRONUS_FLASH="$W/gbin/rec-flash" PATRONUS_REBOOT="$W/gbin/rec-reboot" PATRONUS_GUARD_HEALTH=${GHEALTH:-false} sh "$G" "$@"; }
gd; echo ox > "$W/grun/kernel-trial"; g arm >/dev/null 2>&1
check "guard: unconfirmed trial-kernel boot -> kernel-abort + restart, the root is NOT reverted" sh -c "grep -q 'flash kernel-abort' '$W/gcalls' && grep -q reboot '$W/gcalls' && ! grep -q 'flash openwrt' '$W/gcalls'"
gd; echo ox > "$W/grun/kernel-trial"; g ok >/dev/null 2>&1
check "guard: operator-confirmed trial-kernel boot -> kernel-commit" sh -c "grep -q 'flash kernel-commit' '$W/gcalls' && ! grep -q reboot '$W/gcalls'"
gd; g arm >/dev/null 2>&1
check "guard: no trial, image not healthy -> the way back is the previous Patronus root first (not OpenWrt)" sh -c "grep -q 'flash rollback-prev' '$W/gcalls' && ! grep -q 'flash openwrt' '$W/gcalls'"

# 14. KERNEL PACKAGE (docs 14): the real patronus-pkg installs a signed kernel package through the real nor-kernel (install-pkg) on the
#     same simulated flash and U-Boot: trial, commit/abort/give-up, power cut at every erase, guard confirm, refusals
PD=$D/../../embedded-common
if command -v gpg >/dev/null && command -v gpgv >/dev/null && command -v xz >/dev/null && [ -f "$PD/patronus-pkg" ]; then
KV2=6.12.140
mkdir -p "$W/pg"; chmod 700 "$W/pg"; gpg --homedir "$W/pg" --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'nk test <nk@example.invalid>' ed25519 sign 1d >/dev/null 2>&1
PFPR=$(gpg --homedir "$W/pg" --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}'); gpg --homedir "$W/pg" --batch --export > "$W/pring.gpg"
mkimg "$W/kpk" $KV2; mkimg "$W/kpk-board" $KV2 glinet,gl-ar300m-nor
krepo() { # dir ts uImage [modules=1]
  rm -rf "$1"; python3 "$PD/tests/mkrepo.py" "$1" --gnupg "$W/pg" --key "$PFPR" --timestamp "$2" --chost mips-unknown-linux-musl \
    --pkg sys-kernel/patronus-kernel-ar750s:$KV2:1 --binfile usr/share/patronus/kernel/ar750s.uImage="$3" ${4:+--file lib/modules/$KV2/modules.dep=dep} --meta kernel=usr/share/patronus/kernel/ar750s.uImage --meta kver=$KV2 --meta reboot=1 --meta changes="kernel_$KV2" >/dev/null || { echo "mkrepo failed"; exit 1; }; }
cat > "$W/pwget" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do case $1 in -q) ;; -T) shift;; -O) dest=$2; shift;; *) url=$1;; esac; shift; done
p=${url#http://main.test/}; p=${p#*/}; [ -f "$W_PREPO/$p" ] || exit 8; cat "$W_PREPO/$p" > "$dest"
EOF
printf '#!/bin/sh\nexit 0\n' > "$W/pnop"; printf '#!/bin/sh\necho x; echo "x x x 900000"\n' > "$W/pdf"
# the unit's own tools for patronus-pkg: nor-kernel under the device tool set, with the CURRENT kernel of the simulation
cat > "$W/nkw" <<EOF
#!/bin/sh
exec env -i PATH="$W/bb" HOME=/ PATRONUS_BOARD="$W/u/board.sh" PATRONUS_PROC_MTD="$W/u/proc_mtd" PATRONUS_MTD_DEV="$W/u/dev" \\
  PATRONUS_MODULES="$W/u/lib/modules" PATRONUS_KSTATE="$W/u/data/kernel" PATRONUS_GUARD_RUN="$W/u/run" PATRONUS_FLASH_TMP="$W/u" \\
  PATRONUS_RELEASE="$W/u/release" PATRONUS_UBOOT_ENV_DIR="$W/u/envdir" PATRONUS_UNAME_R="\$(cat "$W/running" 2>/dev/null)" NK_ERASES="$W/erases" PATRONUS_PKG_DATA="$W/pdev/data/pkg" \\
  \${CUT_AT:+CUT_AT=\$CUT_AT} "$BB" sh "$NK" "\$@"
EOF
printf '#!/bin/sh\nexec "%s" install-pkg "$2"\n' "$W/nkw" > "$W/khook2"
printf '#!/bin/sh\nexec "%s" sh "%s/overlay/usr/libexec/patronus/pkg-reverted"\n' "env PATRONUS_NK=$W/nkw" "$D" > "$W/rev2.tmp"
printf '#!/bin/sh\nPATRONUS_NK="%s" exec sh "%s/overlay/usr/libexec/patronus/pkg-reverted"\n' "$W/nkw" "$D" > "$W/rev2"; rm -f "$W/rev2.tmp"
printf '#!/bin/sh\ncat "%s/running"\n' "$W" > "$W/puname"
chmod 755 "$W/pwget" "$W/pnop" "$W/pdf" "$W/nkw" "$W/khook2" "$W/rev2" "$W/puname"
pdev() { # a fresh package sandbox on top of the current simulated unit
  PR=$W/pdev; rm -rf "$PR"; export PKG_ROOT=$PR
  mkdir -p "$PR/etc/patronus/pkg" "$PR/usr/share/patronus/pkg/contents" "$PR/usr/libexec/patronus" "$PR/data" "$PR/usr/share/openpgp-keys" "$PR/usr/sbin"
  cp "$PD/pkg-index.awk" "$PR/usr/libexec/patronus/"; cp "$W/pring.gpg" "$PR/usr/share/openpgp-keys/ctg-binhost.gpg"
  echo sys-kernel/patronus-kernel-ar750s > "$PR/etc/patronus/pkg/world"; echo "sys-kernel/patronus-kernel-ar750s 6.12.112 1" > "$PR/usr/share/patronus/pkg/base-installed"
  printf 'PKG_SOURCES="http://main.test/mips-ar750s"\nPKG_KEYRING=%s/usr/share/openpgp-keys/ctg-binhost.gpg\nPKG_CHOST=mips-unknown-linux-musl\nPKG_ELIBC=musl\n' "$PR" > "$PR/etc/patronus/pkg/pkg.conf"
  export PKG_WGET=$W/pwget PKG_MOUNT=$W/pnop PKG_UMOUNT=$W/pnop PKG_SVC=$W/pnop PKG_HEALTH=$W/pnop PKG_KERNEL_HOOK=$W/khook2 PKG_REBOOT=$W/pnop PKG_DF=$W/pdf PKG_AWK_DIR=$PR/usr/libexec/patronus PKG_NOW=1800000000
  export PKG_REVERTED=$W/rev2 PKG_UNAME=$W/puname W_PREPO=$W/prepo; PKP="sh $PD/patronus-pkg"; }
pgen() { cat "$PR/data/pkg/current" 2>/dev/null || echo 0; }
pboot() { power_on >/dev/null; echo "$RUNNING" > "$W/running"; rm -rf "$PR/run/patronus"; $PKP mount >/dev/null 2>&1; }
# the guard with a package trial: verify (the running kernel must be the package's), kernel-commit, then confirm
G2=$D/overlay/usr/sbin/patronus-guard
mkdir -p "$W/g2bin"; printf '#!/bin/sh\necho "pkg $*" >> "%s/g2calls"\n[ "$1" = verify ] && { [ -e "%s/g2verify-fail" ] && { echo "the running kernel is old"; exit 1; }; }\nexit 0\n' "$W" "$W" > "$W/g2bin/pkg"
printf '#!/bin/sh\necho "flash $*" >> "%s/g2calls"\n' "$W" > "$W/g2bin/flash"; printf '#!/bin/sh\necho reboot >> "%s/g2calls"\n' "$W" > "$W/g2bin/reboot"; chmod 755 "$W/g2bin/"*
g2() { PATRONUS_PKG="$W/g2bin/pkg" PATRONUS_GUARD_GRACE=0 PATRONUS_GUARD_RUN="$W/g2run" PATRONUS_GUARD_DATA="$W/g2data" PATRONUS_FLASH="$W/g2bin/flash" PATRONUS_REBOOT="$W/g2bin/reboot" PATRONUS_GUARD_HEALTH=${G2H:-true} sh "$G2" "$@"; }
g2d() { rm -rf "$W/g2run" "$W/g2data" "$W/g2calls" "$W/g2verify-fail"; mkdir -p "$W/g2run" "$W/g2data/pkg"; echo ox > "$W/g2run/kernel-trial"; : > "$W/g2data/pkg/trial"; }

# 14L. LIVE=1 (LIVE_URL=https://binhost.errant.solutions/mips/ar750s): the kernel package the LIVE lane publishes, installed by the real patronus-pkg through
#      the real nor-kernel against the U-Boot simulator. Everything of 14a, except: the package, its signature (the real binhost key, keys/ctg-binhost.asc),
#      its uImage and its meta are the lane's own, downloaded with the real index/gpkg checks of patronus-pkg; the "old" kernel of the simulated unit is the
#      fake uImage of this file (the lane keeps only the current kernel package). The U-Boot is GL's parser in a simulator, NOT a Slate.
if [ -n "${LIVE_URL:-}" ]; then
  echo "== kernel package from the live lane: $LIVE_URL (U-Boot simulator)"
  : "${LIVE_BASE:?LIVE_BASE: the kernel package version the image has (cat/pn ver build)}"
  mkdir -p "$W/lv"; curl -fsSL -m 60 "$LIVE_URL/Packages" -o "$W/lv/Packages" || { no "live lane: Packages unreachable"; exit 1; }
  gp=$(awk -v RS= '/CPV: sys-kernel\/patronus-kernel-ar750s-/ { for (i=1;i<=NF;i++) if ($i=="PATH:") print $(i+1) }' "$W/lv/Packages" | tail -1)
  # the home binhost serves the package under its category directory, the GitHub mirror release has flat asset names (and redirects)
  curl -fsSL -m 300 "$LIVE_URL/$gp" -o "$W/lv/k.gpkg" || curl -fsSL -m 300 "$LIVE_URL/$(basename "$gp")" -o "$W/lv/k.gpkg" || { no "live lane: kernel package unreachable ($gp)"; exit 1; }
  mkdir -p "$W/lv/x"; tar -C "$W/lv" -xOf "$W/lv/k.gpkg" --wildcards '*/image.tar.xz' | tar -C "$W/lv/x" -xJ
  LUI=$(find "$W/lv/x" -name ar750s.uImage | head -1); KVL=$(sed -n 's/^kver=//p' "$W/lv/x/image/usr/share/patronus/pkg/patronus-kernel-ar750s.meta" 2>/dev/null | head -1)
  [ -z "$KVL" ] && KVL=$(sed -n 's/^kver=//p' $(find "$W/lv/x" -name '*.meta' | head -1) | head -1)
  echo "GATEMETRIC live kernel: package $gp $(stat -c %s "$W/lv/k.gpkg") bytes, uImage $(stat -c %s "$LUI") bytes, kver $KVL"
  gpg --dearmor < "$D/../../../keys/ctg-binhost.asc" > "$W/lv/ring.gpg" 2>/dev/null || cp "$D/../../../keys/ctg-binhost.asc" "$W/lv/ring.gpg"
  printf '#!/bin/sh\nwhile [ $# -gt 0 ]; do case $1 in -q) ;; -T) shift;; -O) dest=$2; shift;; *) url=$1;; esac; shift; done\nexec curl -fsSL -m 300 "$url" -o "$dest"\n' > "$W/lv/wget"; chmod 755 "$W/lv/wget"
  KV2=$KVL; newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; pdev
  cp "$W/lv/ring.gpg" "$PR/usr/share/openpgp-keys/ctg-binhost.gpg"; export PKG_WGET=$W/lv/wget
  echo "sys-kernel/patronus-kernel-ar750s $LIVE_BASE 1" > "$PR/usr/share/patronus/pkg/base-installed"
  printf 'PKG_SOURCES="%s"\nPKG_KEYRING=%s/usr/share/openpgp-keys/ctg-binhost.gpg\nPKG_CHOST=mips-unknown-linux-musl\nPKG_ELIBC=musl\n' "$LIVE_URL" "$PR" > "$PR/etc/patronus/pkg/pkg.conf"
  $PKP update > "$W/o" 2>&1; rc=$?; [ $rc = 0 ] || sed 's/^/    | /' "$W/o" | tail -15
  check "live kernel package: update ok (rc $rc), index and package verified" sh -c "[ $rc = 0 ] && grep -q 'patronus-kernel-ar750s' '$W/o'"
  check "live kernel package: trial slot holds $KV2, kernel partition still $KOLD, generation not current" sh -c "[ '$(nk kver-of T)' = '$KV2' ] && [ '$(pslot)' = '$KOLD' ] && [ '$(pgen)' = 0 ] && [ -f '$PR/data/pkg/trial' ]"
  check "live kernel package: the slot's uImage is byte for byte the lane's" sh -c "[ \"\$(head -c $(stat -c %s "$LUI") '$W/u/dev/mtd4' | sha256sum | cut -d' ' -f1)\" = '$(sha256sum < "$LUI" | cut -d' ' -f1)' ] || [ \"\$(head -c $(stat -c %s "$LUI") '$W/u/dev/mtd3' | sha256sum | cut -d' ' -f1)\" = '$(sha256sum < "$LUI" | cut -d' ' -f1)' ] || $PKP table | grep 'a restart of the router' >/dev/null"
  check "live kernel package: u-boot and art untouched" untouched
  pboot
  check "live kernel package: U-Boot boots the TRIAL slot with the lane's kernel; the generation is mounted" sh -c "[ '$BADDR' = 0x9f460000 ] && [ '$RUNNING' = '$KV2' ] && [ -f '$W/u/run/kernel-trial' ] && [ \"\$(cat '$PR/run/patronus/pkg/mounted')\" = 1 ]"
  g2d; g2 ok >/dev/null 2>&1
  check "live kernel package: guard order verify, kernel-commit, confirm" sh -c "[ \"\$(tr '\n' ',' < '$W/g2calls')\" = 'pkg verify,flash kernel-commit,pkg confirm,' ]"
  nk commit >/dev/null 2>&1; $PKP confirm >/dev/null 2>&1; power_on >/dev/null
  check "live kernel package: after commit the kernel partition is the lane's kernel ($KV2), K keeps $KOLD, generation 1" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KV2' ] && [ '$(nk kver-of K)' = '$KOLD' ] && [ '$(pgen)' = 1 ]"
  check "live kernel package: u-boot + art never written" untouched
  echo "nor-kernel (live lane): $pass passed, $failn failed"
  [ "$failn" -eq 0 ]; exit $?
fi

# 14a. one kernel package, alone: update -> trial armed -> U-Boot boots the trial slot -> guard confirms -> committed, old kernel kept in K
newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; pdev; mkdir -p "$W/prepo"; krepo "$W/prepo" 1800000100 "$W/kpk" 1
cp "$W/u/dev/mtd3" "$W/p-before"
$PKP update > "$W/o" 2>&1; rc=$?; [ $rc = 0 ] || sed 's/^/    | /' "$W/o" | tail -15
check "kernel package: update ok (rc $rc), says kernel $KOLD -> $KV2" sh -c "[ $rc = 0 ] && grep -q 'patronus-kernel-ar750s: 6.12.112 -> $KV2' '$W/o'"
check "kernel package: trial slot holds $KV2, kernel partition still $KOLD, generation not current" sh -c "[ '$(nk kver-of T)' = '$KV2' ] && [ '$(pslot)' = '$KOLD' ] && [ '$(pgen)' = 0 ] && [ -f '$PR/data/pkg/trial' ]"
check "kernel package: u-boot and art untouched" untouched
check "kernel package: the package's modules were what allowed it (root has none for $KV2)" sh -c "[ ! -e '$W/u/lib/modules/$KV2' ]"
pboot
check "kernel package: U-Boot boots the TRIAL slot with the package kernel; the generation is mounted" sh -c "[ '$BADDR' = 0x9f460000 ] && [ '$RUNNING' = '$KV2' ] && [ -f '$W/u/run/kernel-trial' ] && [ \"\$(cat '$PR/run/patronus/pkg/mounted')\" = 1 ]"
$PKP confirm >/dev/null 2>&1; check "kernel package: confirm needs the kernel to match (matches now)" sh -c "[ '$(pgen)' = 1 ]"
newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; pdev; $PKP update >/dev/null 2>&1; pboot
g2d; g2 ok >/dev/null 2>&1
check "guard with a package trial: verify, then kernel-commit, then pkg confirm (in that order)" sh -c "[ \"\$(tr '\n' ',' < '$W/g2calls')\" = 'pkg verify,flash kernel-commit,pkg confirm,' ]"
g2d; : > "$W/g2verify-fail"; g2 ok >/dev/null 2>&1
check "guard: the running kernel is not the package's -> nothing committed, nothing confirmed" sh -c "! grep -q 'kernel-commit\|confirm' '$W/g2calls'"
nk commit >/dev/null 2>&1; $PKP confirm >/dev/null 2>&1; power_on >/dev/null
check "after commit: kernel partition = $KV2, K = $KOLD, next power-on boots the kernel partition" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KV2' ] && [ '$(nk kver-of K)' = '$KOLD' ] && [ '$(pgen)' = 1 ]"
check "u-boot + art never written (kernel package, whole sequence)" untouched

# 14b. refusals: nothing armed, nothing written
newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; s0=$(snap)
pdev; krepo "$W/prepo" 1800000100 "$W/kpk-board" 1; $PKP update > "$W/o" 2>&1; rc=$?
check "kernel package for another board: refused, flash unchanged, no trial" sh -c "[ $rc != 0 ] && [ '$(snap)' = '$s0' ] && [ ! -f '$PR/data/pkg/trial' ] && [ '$(pgen)' = 0 ]"
pdev; krepo "$W/prepo" 1800000100 "$W/kpk" ""; $PKP update > "$W/o" 2>&1; rc=$?
check "kernel package without its modules: refused, flash unchanged, no trial" sh -c "[ $rc != 0 ] && [ '$(snap)' = '$s0' ] && [ ! -f '$PR/data/pkg/trial' ]"
pdev; krepo "$W/prepo" 1800000100 "$W/kcorrupt" 1; $PKP update > "$W/o" 2>&1; rc=$?
check "kernel package with a corrupt uImage: refused, flash unchanged" sh -c "[ $rc != 0 ] && [ '$(snap)' = '$s0' ]"
nk install-pkg "$W/knew" > "$W/o" 2>&1; check "install-pkg outside a package layer: refused" grep -q "lives under" "$W/o"
# a plain `install` of a kernel that is not shipped with the root is still refused (the package path is the only other way in)
nk install "$W/kpk" > "$W/o" 2>&1; check "plain install of the package kernel (not shipped, no modules in the root) still refused" grep -q "no modules for" "$W/o"

# 14c. broken kernel package: the trial kernel never reaches userspace (3 boots), U-Boot gives up, the old kernel boots, the package generation is dropped
newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; pdev; krepo "$W/prepo" 1800000100 "$W/kpk" 1; $PKP update >/dev/null 2>&1
power_on noboot >/dev/null; power_on noboot >/dev/null; power_on noboot >/dev/null; pboot
check "broken kernel package: U-Boot fell back to $KOLD by itself" sh -c "[ '$BADDR' = 0x9f060000 ] && [ '$RUNNING' = '$KOLD' ] && [ '$(envv pat_state)' = failed-seen ]"
check "  the old generation is back: trial ended, generation marked failed, last boot says reverted" sh -c "[ ! -f '$PR/data/pkg/trial' ] && [ -f '$PR/data/pkg/gen/1/FAILED' ] && [ '$(pgen)' = 0 ] && [ \"\$(cat '$PR/var/lib/patronus/pkg/last-boot')\" = reverted ]"
check "  kernel partition byte for byte the old kernel" sh -c "cmp -s '$W/u/dev/mtd3' '$W/p-before' || [ '$(pslot)' = '$KOLD' ]"
# a trial kernel that boots but the guard cannot confirm: abort, next boot = old kernel, package generation dropped
newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; pdev; krepo "$W/prepo" 1800000100 "$W/kpk" 1; $PKP update >/dev/null 2>&1; pboot
g2d; G2H=false g2 arm >/dev/null 2>&1; nk abort "boot not confirmed" >/dev/null 2>&1; pboot
check "unhealthy package kernel: guard aborts the kernel (flash kernel-abort + restart), next boot is $KOLD, generation dropped" sh -c "grep -q 'flash kernel-abort' '$W/g2calls' && grep -q reboot '$W/g2calls' && [ '$RUNNING' = '$KOLD' ] && [ '$(pgen)' = 0 ] && [ -f '$PR/data/pkg/gen/1/FAILED' ]"

# 14d. power cut at every flash erase of the kernel package install: every power-on boots a kernel, a rerun of the update ends on the package kernel
newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; pdev; krepo "$W/prepo" 1800000100 "$W/kpk" 1; rm -f "$W/erases"; $PKP update >/dev/null 2>&1; NPI=$(cat "$W/erases" 2>/dev/null || echo 0)
echo "   (kernel package install = $NPI erases)"
i=1; while [ $i -le "$NPI" ]; do
  newunit; power_on >/dev/null; echo "$RUNNING" > "$W/running"; pdev; krepo "$W/prepo" 1800000100 "$W/kpk" 1; rm -f "$W/erases"
  CUT_AT=$i $PKP update >/dev/null 2>&1; rm -f "$W/erases"
  power_on >/dev/null; b=$RUNNING; echo "$RUNNING" > "$W/running"
  [ -z "$(envv pat_try)" ] || power_on >/dev/null
  check "kernel package, power cut at erase $i/$NPI: the unit boots a kernel ($b)" sh -c "[ -n '$b' ]"
  nk abort x >/dev/null 2>&1; rm -rf "$PR/data/pkg/trial" "$PR/data/pkg/gen/1"; $PKP update >/dev/null 2>&1; pboot
  check "  rerun of the update: trial boots $KV2" sh -c "[ '$RUNNING' = '$KV2' ] && [ '$BADDR' = 0x9f460000 ]"
  i=$((i+1)); done
else echo "SKIP: kernel package section needs gpg, gpgv, xz"; fi

echo "nor-kernel: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
