#!/bin/sh
# Host test of patronus-pkg (no router, no root): `sh ci/embedded-common/tests/pkg-test.sh`. Needs python3, gpg + gpgv, xz, awk, tar.
# Real gpkg files and a real signed `Packages` index (mkrepo.py), two sources (main + mirror) behind a fake wget that logs every request.
# Proves: one package updated (service restart only, no reboot); a kernel package (staged, trial, confirmed after the restart); a broken
# kernel package put back (the bootloader reverted); a broken service package put back (health check); wrong/missing signature refused;
# full disk refused before any download; a power cut at every step; downgrade refused; index older than stored refused; first source
# down -> mirror; mirror stale; mirror with a wrong signature; tampered package, path escape, unlisted member refused.
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/pkg-test.XXXXXX"); [ -n "$W" ] && [ -d "$W" ] || { echo "FAIL: no temp dir"; exit 1; }; trap 'rm -rf "$W"' EXIT
pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
eq() { [ "$2" = "$3" ] && ok "$1" || no "$1 (got '$2', wanted '$3')"; }
has() { case "$2" in *"$3"*) ok "$1";; *) no "$1 (no '$3' in: $2)";; esac; }
hasnt() { case "$2" in *"$3"*) no "$1 (found '$3' in: $2)";; *) ok "$1";; esac; }
for t in python3 gpg gpgv xz awk tar sha1sum sha512sum; do command -v $t >/dev/null || { echo "FAIL: $t is missing"; exit 1; }; done

# ---------------------------------------------------------------- keys and fake world
mkkey() { mkdir -p "$W/gpg-$1"; chmod 700 "$W/gpg-$1"; gpg --homedir "$W/gpg-$1" --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "test $1 <$1@example.invalid>" ed25519 sign 1d >/dev/null 2>&1; }
mkkey bh; mkkey foreign
FPR=$(gpg --homedir "$W/gpg-bh" --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}')
gpg --homedir "$W/gpg-bh" --batch --export > "$W/ring.gpg"
CHOST=aarch64-unknown-linux-musl
repo() { # dir timestamp [mkrepo options after]
    out=$1; ts=$2; shift 2
    rm -rf "$out"; python3 "$D/tests/mkrepo.py" "$out" --gnupg "$W/gpg-bh" --key "$FPR" --timestamp "$ts" --chost $CHOST "$@" || { echo "mkrepo failed"; exit 1; }
}
V1="--pkg net-wireless/hostapd:2.11:1 --file usr/sbin/hostapd=hostapd-2.11 --meta restart=hostapd --meta changes=hostapd_2.11_fixes
    --pkg net-misc/openssh:10.2:1 --file usr/sbin/sshd=sshd-10.2 --meta restart=sshd
    --pkg sys-kernel/patronus-kernel-ax1800:6.12.113:1 --file usr/share/patronus/kernel/ax1800.fit=FIT-6.12.113 --file lib/modules/6.12.113/modules.dep=dep --meta kernel=usr/share/patronus/kernel/ax1800.fit --meta kver=6.12.113 --meta reboot=1 --meta changes=kernel_6.12.113"
# the sandbox "device"
newdev() {
    R=$W/dev; rm -rf "$R"; export PKG_ROOT=$R
    mkdir -p "$R/etc/patronus/pkg" "$R/usr/share/patronus/pkg/contents/net-wireless" "$R/usr/libexec/patronus" "$R/data" "$R/usr/share/openpgp-keys" "$R/usr/sbin" "$R/usr/bin" "$R/bin" "$R/lib" "$R/sbin"
    cp "$D/pkg-index.awk" "$R/usr/libexec/patronus/"; cp "$W/ring.gpg" "$R/usr/share/openpgp-keys/ctg-binhost.gpg"
    printf 'net-wireless/hostapd\nnet-misc/openssh\nsys-kernel/patronus-kernel-ax1800\n' > "$R/etc/patronus/pkg/world"
    printf 'net-wireless/hostapd 2.10 1\nnet-misc/openssh 10.0 1\nsys-kernel/patronus-kernel-ax1800 6.12.112 1\n' > "$R/usr/share/patronus/pkg/base-installed"
    printf 'usr/sbin/hostapd\nusr/sbin/hostapd_old_helper\n' > "$R/usr/share/patronus/pkg/contents/net-wireless/hostapd"
    mkdir -p "$R/usr/share/patronus/pkg/contents/net-misc"; printf 'usr/sbin/sshd\n' > "$R/usr/share/patronus/pkg/contents/net-misc/openssh"
    echo hostapd-2.10 > "$R/usr/sbin/hostapd"; echo helper > "$R/usr/sbin/hostapd_old_helper"; echo sshd-10.0 > "$R/usr/sbin/sshd"
    cat > "$R/etc/patronus/pkg/pkg.conf" <<CONF
PKG_SOURCES="http://main.test/arm64-ax1800 http://mirror.test/arm64-ax1800"
PKG_KEYRING=$R/usr/share/openpgp-keys/ctg-binhost.gpg
PKG_CHOST=$CHOST
PKG_ELIBC=musl
CONF
    : > "$W/mounts"; : > "$W/svc"; : > "$W/svc.hold"; : > "$W/reqs"; : > "$W/kernel"; : > "$W/reboot"; rm -f "$W/unhealthy" "$W/kernel-fail" "$W/reverted"
    echo 900000 > "$W/free"
    export PKG_WGET=$W/wget PKG_MOUNT=$W/mount PKG_SVC=$W/svc.sh PKG_HEALTH=$W/health.sh PKG_KERNEL_HOOK=$W/khook PKG_REBOOT=$W/reboot.sh PKG_DF=$W/df PKG_AWK_DIR=$R/usr/libexec/patronus PKG_NOW=1800000000
    export PKG_REVERTED=$W/reverted.sh PKG_UNAME=$W/uname.sh; echo 6.12.112 > "$W/uname"
}
cat > "$W/wget" <<'EOF2'
#!/bin/sh
# fake wget: -q -T N -O dest url ; main.test -> $W/main, mirror.test -> $W/mirror ; a missing dir = host down
while [ $# -gt 0 ]; do case $1 in -q) ;; -T) shift;; -O) dest=$2; shift;; *) url=$1;; esac; shift; done
echo "$url" >> "$W_REQS"
h=${url#http://}; host=${h%%/*}; p=${h#*/}; p=${p#*/}
case "$host" in main.test) b=$W_MAIN;; mirror.test) b=$W_MIRROR;; *) exit 4;; esac
[ -d "$b" ] || exit 4
case "$p" in *\?*) echo "QUERY STRING" >> "$W_REQS.bad";; esac
[ -f "$b/$p" ] || exit 8
cat "$b/$p" > "$dest"
EOF2
cat > "$W/mount" <<'EOF2'
#!/bin/sh
echo "mount $*" >> "$W_MOUNTS"
EOF2
printf '#!/bin/sh\necho "$1 $2" >> "$W_SVC"\n[ -s "$PKG_ROOT/run/patronus/health/hold" ] && echo held >> "$W_SVC.hold" || echo free >> "$W_SVC.hold"\n' > "$W/svc.sh"
printf '#!/bin/sh\n[ ! -e "$W_UNHEALTHY" ]\n' > "$W/health.sh"
printf '#!/bin/sh\n[ ! -e "$W_KFAIL" ] || exit 1\necho "$1 $2" >> "$W_KERNEL"\n' > "$W/khook"
printf '#!/bin/sh\necho reboot >> "$W_REBOOT"\n' > "$W/reboot.sh"
printf '#!/bin/sh\n[ -e "$W_REVERTED" ]\n' > "$W/reverted.sh"; printf '#!/bin/sh\ncat "$W_UNAME"\n' > "$W/uname.sh"; chmod +x "$W/uname.sh"
printf '#!/bin/sh\necho x; echo "x x x $(cat "$W_FREE")"\n' > "$W/df"
chmod +x "$W"/wget "$W"/mount "$W"/svc.sh "$W"/health.sh "$W"/khook "$W"/reboot.sh "$W"/reverted.sh "$W"/df
export W_UNAME=$W/uname W_REQS=$W/reqs W_MAIN=$W/main W_MIRROR=$W/mirror W_MOUNTS=$W/mounts W_SVC=$W/svc W_UNHEALTHY=$W/unhealthy W_KFAIL=$W/kernel-fail W_KERNEL=$W/kernel W_REBOOT=$W/reboot W_REVERTED=$W/reverted W_FREE=$W/free
export PKG_ALLOW_NO_WHITEOUT=1   # unprivileged runs cannot always make a 0/0 node; the real overlay section (10) below tests it for real
PK="${PKG_TEST_SH:-sh} $D/patronus-pkg"
gen() { cat "$R/data/pkg/current" 2>/dev/null || echo 0; }
inst() { $PK list | awk -v a="$1" '$1 == a { print $2 }'; }

# ---------------------------------------------------------------- 0. version order (PMS) and the index reader
vc() { awk -v mode=cmp -v a="$1" -v b="$2" -f "$D/pkg-index.awk" /dev/null; }
n=0; bad=0
for v in "1.0 1.0 0" "1.0 1.1 -1" "1.10 1.9 1" "1.0_rc1 1.0 -1" "1.0_p1 1.0 1" "1.0_alpha 1.0_beta -1" "1.0-r1 1.0 1" "1.0a 1.0 1" "1.0.1 1.0 1" "2.11 2.10 1" "6.12.113 6.12.112 1" "1.0_pre2 1.0_pre10 -1" "1.01 1.1 -1"; do
    set -- $v; n=$((n+1)); got=$(vc $1 $2); [ "$got" = "$3" ] || { echo "  vcmp $1 $2: got $got wanted $3"; bad=$((bad+1)); }
done
[ $bad = 0 ] && ok "version order follows PMS ($n cases)" || no "version order: $bad of $n wrong"
# the same under busybox awk when it is here
if command -v busybox >/dev/null; then got=$(busybox awk -v mode=cmp -v a=2.11 -v b=2.10 -f "$D/pkg-index.awk" /dev/null); eq "version order under busybox awk" "$got" 1; fi

# ---------------------------------------------------------------- 1. one userland package: only its service restarts, no reboot
newdev
repo "$W/main" 1800000100 $V1; mkdir -p "$W/mirror"; rm -rf "$W/mirror"
$PK update > "$W/o" 2>&1; rc=$?; out=$(cat "$W/o")
eq "update exit code" "$rc" 0
has "update says what changed" "$out" "net-wireless/hostapd: 2.10 -> 2.11"
# the kernel package is in the same plan: a kernel makes the whole update a trial; do the userland-only case next
newdev
repo "$W/main" 1800000100 --pkg net-wireless/hostapd:2.11:1 --file usr/sbin/hostapd=hostapd-2.11 --meta restart=hostapd --meta changes=hostapd_2.11_fixes
rm -rf "$W/mirror"
$PK update > "$W/o" 2>&1; rc=$?; out=$(cat "$W/o")
eq "one package: exit code" "$rc" 0
eq "one package: generation 1 is current" "$(gen)" 1
eq "one package: installed version is the new one" "$(inst net-wireless/hostapd)" 2.11
eq "one package: the others are untouched" "$(inst net-misc/openssh)" 10.0
eq "one package: only hostapd was restarted" "$(cat "$W/svc")" "restart hostapd"
eq "one package: the health supervisor was held while the service restarted" "$(cat "$W/svc.hold")" "held"
[ ! -e "$R/run/patronus/health/hold" ] && ok "one package: the hold is gone once the update is judged" || no "the hold stayed after a good update"
eq "one package: no reboot" "$(cat "$W/reboot")" ""
eq "one package: the base file is untouched (read-only base)" "$(cat "$R/usr/sbin/hostapd")" hostapd-2.10
[ -f "$R/data/pkg/layers/net-wireless/hostapd-2.11-1/usr/sbin/hostapd" ] && ok "one package: new file is in its own layer" || no "layer missing"
[ -c "$R/data/pkg/layers/net-wireless/hostapd-2.11-1/usr/sbin/hostapd_old_helper" ] 2>/dev/null && ok "one package: a file the new version dropped gets a whiteout" || { { [ "$(id -u)" != 0 ] || [ -e "$R/data/pkg/layers/net-wireless/hostapd-2.11-1/usr/sbin/hostapd_old_helper.whiteout-failed" ]; } && ok "one package: whiteout needs mknod of a 0/0 device (skipped here: $(ls "$R/data/pkg/layers/net-wireless/hostapd-2.11-1/usr/sbin/" | tr '\n' ' '))" || no "no whiteout"; }
has "one package: the overlay was stacked on the system dirs" "$(cat "$W/mounts")" "-t overlay overlay -o lowerdir=$R/data/pkg/layers/net-wireless/hostapd-2.11-1/usr:"
tbl=$($PK table); has "table: package, installed and available" "$tbl" "installed 2.10, available 2.11"; has "table: changes shown" "$tbl" "changes: hostapd_2.11_fixes"; has "table: service restart only" "$tbl" "only a restart of its service, no reboot"
has "status in words" "$($PK status)" "ok: Updated, only the service was restarted"
has "plan.json has the page's columns" "$(cat "$R/var/lib/patronus/pkg/plan.json")" '"package":"net-wireless/hostapd","installed":"2.10","available":"2.11","action":"update","changes":"hostapd_2.11_fixes","needs":"service"'
# no identifier on the wire: bare GETs of published files, no query string
hasnt "requests: no query string" "$(cat "$W/reqs.bad" 2>/dev/null)" "QUERY"
case "$(cat "$W/reqs")" in *main.test/arm64-ax1800/Packages*) ok "requests: index from the first source";; *) no "requests";; esac
# second run: nothing to do, no download
: > "$W/reqs"; $PK update > "$W/o" 2>&1; has "second run: up to date" "$(cat "$W/o")" "up to date"
eq "second run: fetched only the index (2 requests)" "$(wc -l < "$W/reqs" | tr -d ' ')" 2


# ---------------------------------------------------------------- helpers for the next cases
HOST="--pkg net-wireless/hostapd:2.11:1 --file usr/sbin/hostapd=hostapd-2.11 --meta restart=hostapd --meta changes=hostapd_2.11_fixes"
SAME="--pkg net-wireless/hostapd:2.10:1 --file usr/sbin/hostapd=hostapd-2.10 --pkg net-misc/openssh:10.0:1 --file usr/sbin/sshd=sshd-10.0"
KERN="--pkg sys-kernel/patronus-kernel-ax1800:6.12.113:1 --file usr/share/patronus/kernel/ax1800.fit=FIT-6.12.113 --file lib/modules/6.12.113/modules.dep=dep --meta kernel=usr/share/patronus/kernel/ax1800.fit --meta kver=6.12.113 --meta reboot=1 --meta changes=kernel_6.12.113"
boot() { rm -rf "$R/run/patronus"; : > "$W/mounts"; $PK mount > "$W/bo" 2>&1; }
nopart() { [ -z "$(ls "$R/data/pkg/layers" 2>/dev/null | head -n 1)" ] || [ -z "$(find "$R/data/pkg/layers" -mindepth 2 -maxdepth 2 2>/dev/null | head -n 1)" ]; }

# ---------------------------------------------------------------- 2. the kernel package alone
newdev; rm -rf "$W/mirror"
repo "$W/main" 1800000100 $SAME $KERN
$PK update > "$W/o" 2>&1; rc=$?; out=$(cat "$W/o")
eq "kernel only: exit code" "$rc" 0
has "kernel only: says what changes" "$out" "sys-kernel/patronus-kernel-ax1800: 6.12.112 -> 6.12.113"
hasnt "kernel only: userland packages are not touched" "$out" "net-wireless/hostapd: 2.10 ->"
eq "kernel only: the bootloader hook got the kernel image" "$(cut -d' ' -f1 "$W/kernel")" install
has "kernel only: hook path is the package's file" "$(cat "$W/kernel")" "usr/share/patronus/kernel/ax1800.fit"
[ -f "$R/data/pkg/trial" ] && ok "kernel only: a trial is armed" || no "no trial"
eq "kernel only: not current before the first confirmed boot" "$(gen)" 0
eq "kernel only: no service restarted, no reboot without --now" "$(cat "$W/svc")$(cat "$W/reboot")" ""
has "kernel only: page says it needs a restart" "$(cat "$R/var/lib/patronus/pkg/status.json")" "needs a restart"
has "kernel only: plan says restart" "$(cat "$R/var/lib/patronus/pkg/plan.json")" '"available":"6.12.113","action":"update","changes":"kernel_6.12.113","needs":"restart"'
boot; eq "kernel only: first boot mounts the trial generation" "$(cat "$R/run/patronus/pkg/mounted")" 1
$PK confirm >/dev/null 2>&1; rc=$?; eq "kernel only: the OLD kernel cannot confirm the new package" "$rc" 1; eq "kernel only: still a trial" "$(gen)" 0
echo 6.12.113 > "$W/uname"
$PK confirm >/dev/null 2>&1; eq "kernel only: confirm makes it current" "$(gen)" 1
[ ! -f "$R/data/pkg/trial" ] && ok "kernel only: trial cleared" || no "trial still there"
eq "kernel only: installed kernel version" "$(inst sys-kernel/patronus-kernel-ax1800)" 6.12.113
eq "kernel only: last boot kept" "$(cat "$R/var/lib/patronus/pkg/last-boot")" kept
# --now restarts
newdev; repo "$W/main" 1800000100 $SAME $KERN; $PK update --now > /dev/null 2>&1; eq "kernel: --now restarts" "$(cat "$W/reboot")" reboot

# ---------------------------------------------------------------- 3. a broken kernel package is put back by the bootloader
newdev; repo "$W/main" 1800000100 $SAME $KERN; $PK update >/dev/null 2>&1
touch "$W/reverted"; boot
eq "broken kernel: current stays the old generation" "$(gen)" 0
[ ! -f "$R/data/pkg/trial" ] && ok "broken kernel: trial ended" || no "trial kept"
[ -f "$R/data/pkg/gen/1/FAILED" ] && ok "broken kernel: generation marked failed" || no "not marked"
eq "broken kernel: last boot says reverted" "$(cat "$R/var/lib/patronus/pkg/last-boot")" reverted
eq "broken kernel: old kernel version still installed" "$(inst sys-kernel/patronus-kernel-ax1800)" 6.12.112
has "broken kernel: event says why" "$($PK events)" "the bootloader put the old kernel back"
# a kernel that never confirms and never gets reverted by the bootloader: the boots run out
newdev; repo "$W/main" 1800000100 $SAME $KERN; $PK update >/dev/null 2>&1
boot; eq "unconfirmed trial boot 1 mounts the new generation" "$(cat "$R/run/patronus/pkg/mounted")" 1
boot; eq "unconfirmed trial boot 2 mounts the new generation" "$(cat "$R/run/patronus/pkg/mounted")" 1
boot; eq "boots used up: back to the old generation" "$(gen)" 0
has "boots used up: event" "$($PK events)" "boots used up"
# the bootloader hook refuses (no way back): nothing is armed
newdev; repo "$W/main" 1800000100 $SAME $KERN; touch "$W/kernel-fail"; $PK update >/dev/null 2>&1; rc=$?
eq "kernel hook refuses: update refused" "$rc" 1
[ ! -f "$R/data/pkg/trial" ] && ok "kernel hook refuses: nothing armed" || no "armed"
eq "kernel hook refuses: generation unchanged" "$(gen)" 0

# ---------------------------------------------------------------- 4. a broken service package is put back
newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST; touch "$W/unhealthy"
$PK update > "$W/o" 2>&1; rc=$?
eq "broken service: exit code 2" "$rc" 2
eq "broken service: current is still the old generation" "$(gen)" 0
eq "broken service: restarted, then restarted again after going back" "$(cat "$W/svc" | tr '\n' ';')" "restart hostapd;restart hostapd;"
[ ! -e "$R/run/patronus/health/hold" ] && ok "broken service: the hold is gone after going back" || no "the hold stayed after a reverted update"
has "broken service: the base was stacked back last" "$(tail -n 4 "$W/mounts" | tr '\n' ' ')" "run/patronus/pkg/empty:$R/run/patronus/pkg/base/usr"
eq "broken service: old version" "$(inst net-wireless/hostapd)" 2.10
has "broken service: page says so" "$($PK status)" "reverted: The new version did not pass its health check"
nopart && ok "broken service: the failed layer is removed" || no "layer left: $(find "$R/data/pkg/layers" -mindepth 2 -maxdepth 2)"

# ---------------------------------------------------------------- 5. signatures
newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST; rm "$W/main/Packages.asc"
$PK update > "$W/o" 2>&1; rc=$?; eq "index without signature: refused" "$rc" 3; eq "index without signature: nothing installed" "$(inst net-wireless/hostapd)" 2.10
repo "$W/main" 1800000100 $HOST --bad-index-key "$W/gpg-foreign"
$PK update > "$W/o" 2>&1; rc=$?; eq "index signed by a foreign key: refused" "$rc" 3; has "index: reason in words" "$(cat "$W/o")" "index signature is wrong or the key is not ours"
repo "$W/main" 1800000100 $HOST; echo "# x" >> "$W/main/Packages"
$PK update > "$W/o" 2>&1; rc=$?; eq "index changed after signing: refused" "$rc" 3
repo "$W/main" 1800000100 $HOST --bad-manifest-key "$W/gpg-foreign" --bad-for net-wireless/hostapd
$PK update > "$W/o" 2>&1; rc=$?; eq "package signed by a foreign key: refused" "$rc" 1; has "package: reason" "$(cat "$W/o")" "Manifest signature is wrong or missing"
eq "package refused: still the old version" "$(inst net-wireless/hostapd)" 2.10; eq "package refused: no generation" "$(gen)" 0; nopart && ok "package refused: no layer left" || no "layer left"
repo "$W/main" 1800000100 $HOST --unsigned net-wireless/hostapd
$PK update > "$W/o" 2>&1; rc=$?; eq "package with an unsigned Manifest: refused" "$rc" 1
repo "$W/main" 1800000100 $HOST --tamper net-wireless/hostapd
$PK update > "$W/o" 2>&1; rc=$?; eq "package changed after signing: refused" "$rc" 1; has "tampered: reason" "$(cat "$W/o")" "hash differs"
repo "$W/main" 1800000100 $HOST --escape net-wireless/hostapd
$PK update > "$W/o" 2>&1; rc=$?; eq "image with a path outside the system dirs: refused" "$rc" 1; has "escape: reason" "$(cat "$W/o")" "outside the system dirs"
eq "all refusals: the services were never restarted" "$(cat "$W/svc")" ""

# ---------------------------------------------------------------- 6. full disk: refused before anything is downloaded
newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST; echo 100 > "$W/free"
$PK update > "$W/o" 2>&1; rc=$?; eq "full disk: refused" "$rc" 1; has "full disk: says so" "$(cat "$W/o")" "not enough room"
case "$(cat "$W/reqs")" in *gpkg*) no "full disk: a package was downloaded";; *) ok "full disk: nothing was downloaded";; esac
eq "full disk: nothing changed" "$(gen)" 0
echo 900000 > "$W/free"; $PK update >/dev/null 2>&1; eq "after space is back, the update goes through" "$(gen)" 1

# ---------------------------------------------------------------- 7. downgrade and old index
newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST; $PK update >/dev/null 2>&1
repo "$W/main" 1800000200 $SAME   # newer index that offers hostapd 2.10 again: a downgrade
: > "$W/reqs"; $PK update > "$W/o" 2>&1; rc=$?
eq "downgrade: no failure, nothing done" "$rc" 0; has "downgrade: refused in words" "$(cat "$W/o")" "net-wireless/hostapd: refused, the index offers 2.10 which is older than the installed 2.11"
eq "downgrade: still 2.11" "$(inst net-wireless/hostapd)" 2.11
case "$(cat "$W/reqs")" in *gpkg*) no "downgrade: downloaded";; *) ok "downgrade: nothing downloaded";; esac
repo "$W/main" 1800000050 $HOST   # a replayed, older index
$PK update > "$W/o" 2>&1; rc=$?; eq "index older than the stored one: refused" "$rc" 3; has "old index: reason" "$(cat "$W/o")" "index is older"

# ---------------------------------------------------------------- 8. sources: first one down, mirror stale, mirror with a wrong signature
newdev; repo "$W/mirror" 1800000100 $HOST; rm -rf "$W/main"
$PK update > "$W/o" 2>&1; rc=$?; eq "first source down: the mirror is used" "$rc" 0; eq "first source down: installed" "$(inst net-wireless/hostapd)" 2.11
has "first source down: the package came from the mirror" "$(cat "$W/reqs")" "http://mirror.test/arm64-ax1800/net-wireless/hostapd/hostapd-2.11-1.gpkg.tar"
newdev; repo "$W/main" 1800000300 $HOST; $PK update >/dev/null 2>&1   # device has seen index 300
repo "$W/mirror" 1800000100 --pkg net-wireless/hostapd:2.12:1 --file usr/sbin/hostapd=hostapd-2.12; rm -rf "$W/main"
$PK update > "$W/o" 2>&1; rc=$?; eq "mirror stale: refused" "$rc" 3; has "mirror stale: reason" "$(cat "$W/o")" "index is older"; eq "mirror stale: still 2.11" "$(inst net-wireless/hostapd)" 2.11
newdev; rm -rf "$W/main"; repo "$W/mirror" 1800000100 $HOST --bad-index-key "$W/gpg-foreign"
$PK update > "$W/o" 2>&1; rc=$?; eq "mirror with a wrong signature: refused" "$rc" 3; eq "mirror wrong signature: nothing installed" "$(inst net-wireless/hostapd)" 2.10
newdev; repo "$W/main" 1800000100 $HOST --bad-index-key "$W/gpg-foreign"; repo "$W/mirror" 1800000100 $HOST
$PK update > "$W/o" 2>&1; rc=$?; eq "first source answers with a bad signature: the mirror is used, the host is not trusted" "$rc" 0; eq "that installs the mirror's package" "$(inst net-wireless/hostapd)" 2.11
newdev; rm -rf "$W/main" "$W/mirror"; $PK update > "$W/o" 2>&1; rc=$?; eq "both sources down: no change, exit 3" "$rc" 3; has "both down: status" "$($PK status)" "nosource"
newdev; repo "$W/main" 1800000100 $HOST --chost x86_64-pc-linux-gnu 2>/dev/null || repo "$W/main" 1800000100 $HOST
sed -i 's/^CHOST: .*/CHOST: x86_64-pc-linux-gnu/' "$W/main/Packages"; (cd "$W" && gpg --homedir "$W/gpg-bh" --batch --pinentry-mode loopback --passphrase '' --yes --armor --detach-sign --output "$W/main/Packages.asc" "$W/main/Packages" 2>/dev/null)
rm -rf "$W/mirror"; $PK update > "$W/o" 2>&1; rc=$?; eq "lane for another CHOST: refused" "$rc" 3

# ---------------------------------------------------------------- 9. a power cut at every step, then the next boot and the next run
for step in index download verify unpack gen mount restart health current; do
    newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST
    PKG_CRASH_AT=$step $PK update >/dev/null 2>&1; rc=$?
    eq "power cut at $step: the run stopped" "$rc" 99
    boot; brc=$?
    eq "power cut at $step: the device boots" "$brc" 0
    v=$(inst net-wireless/hostapd); case "$v" in 2.10|2.11) ok "power cut at $step: a whole version is current ($v), never half";; *) no "power cut at $step: '$v'";; esac
    $PK update >/dev/null 2>&1; rc=$?; eq "power cut at $step: the next run completes" "$rc" 0
    eq "power cut at $step: ends on the new version" "$(inst net-wireless/hostapd)" 2.11
    boot; eq "power cut at $step: and boots into it" "$(cat "$R/run/patronus/pkg/mounted" 2>/dev/null)" "$(gen)"
done
for step in kernel trial; do
    newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $SAME $KERN
    PKG_CRASH_AT=$step $PK update >/dev/null 2>&1; rc=$?; eq "power cut at $step (kernel): the run stopped" "$rc" 99
    boot; eq "power cut at $step (kernel): the device boots" "$?" 0
    eq "power cut at $step (kernel): the old kernel is still the running one: no confirm" "$(echo 6.12.112 > "$W/uname"; $PK confirm >/dev/null 2>&1; echo $?)" 1
    boot; boot; boot
    eq "power cut at $step (kernel): boots run out, back on the old generation" "$(gen)" 0
    $PK update >/dev/null 2>&1; rc=$?; eq "power cut at $step (kernel): the next run arms it again" "$rc" 0
    [ -f "$R/data/pkg/trial" ] && ok "power cut at $step (kernel): trial armed after the rerun" || no "no trial"
done
# a cut while a layer is half unpacked: a generation naming it is never mounted
newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST; $PK update >/dev/null 2>&1
rm -f "$R/data/pkg/layers/net-wireless/hostapd-2.11-1/.ok"; boot; eq "a layer without its .ok marker: the previous generation is mounted" "$(gen)" 0


# a whiteout that cannot be made (mknod refused): the package is refused, the old version stays (never a dropped file left visible)
newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST
mkdir -p "$W/nomknod"; printf '#!/bin/sh\nexit 1\n' > "$W/nomknod/mknod"; chmod +x "$W/nomknod/mknod"
out=$(env -u PKG_ALLOW_NO_WHITEOUT PATH="$W/nomknod:$PATH" $PK update 2>&1); rc=$?
[ $rc -ne 0 ] && eq "no whiteout possible: the update is refused" "$(inst net-wireless/hostapd)" 2.10 || no "no whiteout possible: update rc=$rc: $out"
case "$out" in *"cannot make a whiteout"*) ok "no whiteout possible: the message says why";; *) no "no whiteout possible: message: $out";; esac

# ---------------------------------------------------------------- 10. the real kernel overlay (needs user namespaces; skipped where they are off)
if ! unshare -Urm true 2>/dev/null; then :
elif ! unshare -Urm sh -c 'mknod "$1" c 0 0' sh "$W/whiteout-probe" 2>/dev/null; then
    echo "SKIP: real overlay: this runner's user namespace cannot make a whiteout node (mknod c 0 0); a device does it as root"
fi
if unshare -Urm true 2>/dev/null && unshare -Urm sh -c 'mknod "$1" c 0 0' sh "$W/whiteout-probe2" 2>/dev/null; then
    newdev; rm -rf "$W/mirror"; repo "$W/main" 1800000100 $HOST
    cat > "$W/real.sh" <<RX
set -u
export PKG_MOUNT=mount
unset PKG_ALLOW_NO_WHITEOUT
cd "$W"
sh "$D/patronus-pkg" update >/dev/null 2>&1; echo "rc=\$?"
echo "hostapd=\$(cat "$R/usr/sbin/hostapd")"
echo "helper=\$([ -e "$R/usr/sbin/hostapd_old_helper" ] && echo visible || echo gone)"
echo "sshd=\$(cat "$R/usr/sbin/sshd")"
# a restart of the box: the stack is gone, the early boot mounts the current generation again
umount "$R/usr" 2>/dev/null; umount "$R/bin" "$R/sbin" "$R/lib" 2>/dev/null
echo "after-umount=\$(cat "$R/usr/sbin/hostapd")"
for d in usr bin sbin lib; do umount "$R/run/patronus/pkg/base/\$d" 2>/dev/null; done
rm -rf "$R/run/patronus"
sh "$D/patronus-pkg" mount >/dev/null 2>&1; echo "mount-rc=\$?"
echo "rebooted=\$(cat "$R/usr/sbin/hostapd")"
echo "helper2=\$([ -e "$R/usr/sbin/hostapd_old_helper" ] && echo visible || echo gone)"
# way back by hand: previous generation (the base) mounted over the stack
sh "$D/patronus-pkg" rollback >/dev/null 2>&1; echo "rollback-rc=\$?"
RX
    # the base's own copy of the old files must stay untouched (it is the read-only squashfs on the board)
    out=$(unshare -Urm sh "$W/real.sh" 2>&1)
    has "real overlay: update ran" "$out" "rc=0"
    has "real overlay: the new file is what the system sees" "$out" "hostapd=hostapd-2.11"
    has "real overlay: a file the new version dropped is gone (whiteout)" "$out" "helper=gone"
    has "real overlay: an untouched package still comes from the base" "$out" "sshd=sshd-10.0"
    has "real overlay: after the stack is gone the base is what is there" "$out" "after-umount=hostapd-2.10"
    has "real overlay: the early boot mounts the generation again" "$out" "rebooted=hostapd-2.11"
    eq "real overlay: the base files themselves were never written" "$(cat "$R/usr/sbin/hostapd") $(cat "$R/usr/sbin/hostapd_old_helper")" "hostapd-2.10 helper"
else
    echo "SKIP: user namespaces are not available here: the real overlay case did not run"
fi

echo "passed $pass failed $failn"; [ "$failn" = 0 ]
