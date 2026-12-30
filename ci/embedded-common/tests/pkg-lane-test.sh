#!/bin/sh
# Host test of pkg-lane.py (the image build's way of taking a board lane): `sh ci/embedded-common/tests/pkg-lane-test.sh`. Needs python3, gpg, xz.
# A real signed lane (mkrepo.py) with a kernel package, hostapd and its library: the closure lands in the root with world/base-installed/contents,
# the kernel file goes where --extract-out says, and every refusal stops the build: unreachable lane, bad index signature, tampered package,
# foreign CHOST, a dependency the lane does not carry, a path outside the router's system dirs. Without a world list nothing is produced.
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/pkg-lane-test.XXXXXX"); trap 'rm -rf "$W"' EXIT
pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
has() { case "$2" in *"$3"*) ok "$1";; *) no "$1 (no '$3' in: $2)";; esac; }
mkkey() { mkdir -p "$W/gpg-$1"; chmod 700 "$W/gpg-$1"; gpg --homedir "$W/gpg-$1" --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "test $1 <$1@example.invalid>" ed25519 sign 1d >/dev/null 2>&1; }
mkkey bh; mkkey foreign
FPR=$(gpg --homedir "$W/gpg-bh" --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}'); FFPR=$(gpg --homedir "$W/gpg-foreign" --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}')
gpg --homedir "$W/gpg-bh" --batch --armor --export > "$W/key.asc"
printf 'FITBYTES' > "$W/fit"
mk() { # out [extra mkrepo options]
  o=$1; shift; python3 "$D/tests/mkrepo.py" "$o" --gnupg "$W/gpg-bh" --key "$FPR" --timestamp 1900000000 --chost aarch64-unknown-linux-musl \
    --pkg sys-kernel/patronus-kernel-ax1800:6.12.123-r1:1 --binfile usr/share/patronus/kernel/ax1800.fit="$W/fit" --file lib/modules/6.12.123/modules.dep=x --meta kernel=usr/share/patronus/kernel/ax1800.fit --meta kver=6.12.123 \
    --pkg net-wireless/hostapd:2.11-r100:1 --file usr/sbin/hostapd=bin --rdepend 'dev-libs/libnl:3 sys-libs/musl acct-user/x' \
    --pkg dev-libs/libnl:3.12.0:1 --file usr/lib/libnl-3.so.200=lib "$@" >/dev/null || { echo "mkrepo failed"; exit 1; }; }
mk "$W/lane"
run() { PKG_LANE_SOURCES="$SRC" python3 -I "$D/pkg-lane.py" install --root "$W/root" --lane arm64-ax1800 --chost "${CHOST:-aarch64-unknown-linux-musl}" --key "${KEY:-$W/key.asc}" \
        --world "${WORLD:-sys-kernel/patronus-kernel-ax1800 net-wireless/hostapd}" --cache "$W/cache" "$@" 2>&1; }
SRC="file://$W/lane"; rm -rf "$W/root"; mkdir -p "$W/root"
out=$(run --extract-out usr/share/patronus/kernel/ax1800.fit="$W/out-fit"); rc=$?
[ $rc = 0 ] && ok "installs the closure" || no "install failed: $out"
[ "$(cat "$W/root/etc/patronus/pkg/world" 2>/dev/null | tr '\n' ' ')" = "dev-libs/libnl net-wireless/hostapd sys-kernel/patronus-kernel-ax1800 " ] && ok "world = the closure, no acct-/libc entries" || no "world: $(cat "$W/root/etc/patronus/pkg/world")"
has "base-installed has version and build" "$(cat "$W/root/usr/share/patronus/pkg/base-installed")" "sys-kernel/patronus-kernel-ax1800 6.12.123-r1 1"
has "contents lists the kernel file" "$(cat "$W/root/usr/share/patronus/pkg/contents/sys-kernel/patronus-kernel-ax1800")" "usr/share/patronus/kernel/ax1800.fit"
[ "$(cat "$W/out-fit" 2>/dev/null)" = FITBYTES ] && ok "the kernel file went to --extract-out" || no "extract-out"
[ ! -e "$W/root/usr/share/patronus/kernel/ax1800.fit" ] && ok "and is not in the root" || no "fit in the root"
[ -f "$W/root/usr/sbin/hostapd" ] && [ -f "$W/root/usr/lib/libnl-3.so.200" ] && ok "files of hostapd and its library are in the root" || no "files"
# refusals
SRC="file://$W/nowhere"; rm -rf "$W/root"; out=$(run); rc=$?; [ $rc != 0 ] && has "unreachable lane: refused, says why" "$out" "cannot be read" || no "unreachable lane accepted"
has "unreachable lane names the lane URL" "$out" "binhost.errant.solutions/arm64/ax1800/Packages"
[ ! -e "$W/root/etc/patronus/pkg/world" ] && ok "no world list is written when refused" || no "world written on refusal"
mk "$W/lane-badsig" --bad-index-key "$W/gpg-foreign"
SRC="file://$W/lane-badsig"; out=$(run); [ $? != 0 ] && has "index signed by a foreign key: refused" "$out" "signature" || no "foreign index accepted"
SRC="file://$W/lane"; out=$(CHOST=mips-unknown-linux-musl run); [ $? != 0 ] && has "lane for another CHOST: refused" "$out" "CHOST" || no "wrong CHOST accepted"
out=$(WORLD="net-wireless/hostapd sys-kernel/nothing" run); [ $? != 0 ] && has "an atom the lane lacks: refused" "$out" "not in the lane" || no "missing atom accepted"
mk "$W/lane-tamper" --tamper net-wireless/hostapd
SRC="file://$W/lane-tamper"; out=$(run); [ $? != 0 ] && has "package changed after signing: refused" "$out" "differs" || no "tampered package accepted"
mk "$W/lane-escape" --escape net-wireless/hostapd
SRC="file://$W/lane-escape"; out=$(run); [ $? != 0 ] && has "path outside /usr /bin /sbin /lib: refused" "$out" "outside" || no "escape accepted"
python3 "$D/tests/mkrepo.py" "$W/lane-nodep" --gnupg "$W/gpg-bh" --key "$FPR" --timestamp 1900000000 --pkg net-wireless/hostapd:2.11-r100:1 --file usr/sbin/hostapd=bin --rdepend 'dev-libs/libnl:3' >/dev/null
SRC="file://$W/lane-nodep"; out=$(WORLD=net-wireless/hostapd run); [ $? != 0 ] && has "a dependency the lane does not carry: refused" "$out" "does not carry" || no "missing dependency accepted"
# the first source down, the second one used
SRC="file://$W/nowhere file://$W/lane"; rm -rf "$W/root"; mkdir -p "$W/root"; out=$(run --extract-out usr/share/patronus/kernel/ax1800.fit="$W/o2"); [ $? = 0 ] && ok "first source down: the second is used" || no "fallback failed: $out"
# stored lists: written from the lane, used when the lane does not answer (with the stored kernel tar), and said so
SRC="file://$W/lane"; rm -rf "$W/root" "$W/lists"; mkdir -p "$W/root"
out=$(run --lists-dir "$W/lists" --write-lists --extract-out usr/share/patronus/kernel/ax1800.fit="$W/o3"); [ $? = 0 ] && [ -s "$W/lists/world" ] && [ -s "$W/lists/contents/net-wireless/hostapd" ] && ok "--write-lists stores world, base list and contents" || no "write-lists: $out"
mkdir -p "$W/kt/usr/share/patronus/kernel" "$W/kt/lib/modules/6.12.123"; printf FITBYTES > "$W/kt/usr/share/patronus/kernel/ax1800.fit"; echo x > "$W/kt/lib/modules/6.12.123/modules.dep"
tar cJf "$W/kt.tar.xz" -C "$W/kt" .
SRC="file://$W/nowhere"; rm -rf "$W/root" "$W/o4"; mkdir -p "$W/root"
out=$(run --lists-dir "$W/lists" --fallback-tar "sys-kernel/patronus-kernel-ax1800=file://$W/kt.tar.xz" --extract-out usr/share/patronus/kernel/ax1800.fit="$W/o4"); rc=$?
[ $rc = 0 ] && ok "lane unreachable: the stored lists are used" || no "fallback failed: $out"
has "the fallback says so in the log" "$out" "LISTS STORED IN THE REPOSITORY"
[ "$(cat "$W/o4" 2>/dev/null)" = FITBYTES ] && [ -f "$W/root/lib/modules/6.12.123/modules.dep" ] && ok "kernel file and modules come from the stored kernel tar" || no "fallback kernel"
[ -s "$W/root/etc/patronus/pkg/world" ] && grep -q hostapd "$W/root/usr/share/patronus/pkg/base-installed" && ok "world and base list are the stored ones" || no "fallback lists"
has "the image records the source of its lists" "$(cat "$W/root/usr/share/patronus/pkg/lane-source" 2>/dev/null)" "stored lists of the repository"
rm -rf "$W/root" "$W/lists-none"; mkdir -p "$W/root"; out=$(run --lists-dir "$W/lists-none"); [ $? != 0 ] && has "no stored lists and no lane: refused" "$out" "Nothing was built" || no "no lists accepted"
echo "pkg-lane-test: $pass passed, $failn failed"; [ "$failn" = 0 ]
