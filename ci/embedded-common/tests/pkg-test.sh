#!/bin/sh
# Host tests for patronus-pkg + mk-layer.sh (signed package layers on the embedded tier): real throwaway gpg keys and real
# signed layers; every refusal must name its reason and leave the unit as it was. Needs gpg + gpgv + xz. Ends with a summary line.
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/pkg-test.XXXXXX"); trap 'rm -rf "$W"' EXIT
pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
for c in gpg gpgv xz tar; do command -v $c >/dev/null 2>&1 || { echo "FAIL: $c missing (install gnupg gpgv xz-utils)"; exit 1; }; done
R=$W/root; DATA=$W/data
mkimg() { rm -rf "$R"; mkdir -p "$R/etc" "$R/usr/bin" "$R/usr/sbin" "$R/usr/lib" "$R/usr/libexec/patronus" "$R/usr/share/patronus" "$DATA"
  printf 'BOARD=glinet,gl-ax1800\nINIT=openrc\nBUILD=img-1\n' > "$R/etc/patronus-release"
  echo base-cli > "$R/usr/bin/patronus-cli"; echo base-ap > "$R/usr/libexec/patronus/ap"; echo libssl-v1 > "$R/usr/lib/libssl.so.3"
  echo early > "$R/usr/libexec/patronus/early"; echo hostapd-base > "$R/usr/sbin/hostapd"; chmod 755 "$R/usr/bin/patronus-cli"; }
mkimg
mkkey() { g=$W/gpg-$1; mkdir -p "$g"; chmod 700 "$g"; gpg --homedir "$g" --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "t $1 <$1@example.invalid>" ed25519 sign 1d >/dev/null 2>&1; }
mkkey rel; mkkey foreign; gpg --homedir "$W/gpg-rel" --batch --export > "$W/keyring.gpg"
P() { env PKG_DIR="$DATA/pkg" PKG_ROOT="$R" PKG_RELEASE="$R/etc/patronus-release" PKG_KEYRING="$W/keyring.gpg" PKG_MOUNTED="$W/mounted" \
      PKG_FAKE_MOUNT=1 PKG_FAKE_SVC="$W/svc" PKG_HEALTH_CMD="${HC:-true}" PKG_HEALTH_GAP=0 PKG_HEALTH_WAIT=0 PKG_SETTLE=0 PKG_CONFIRM_DELAY=off PKG_NO_REBOOT=1 "$@"; }
PK() { P sh "$D/patronus-pkg" "$@"; }
# mklayer OUT KEY VERSION [extra mk-layer args]: new cli + ap script, built against the image root
mkdir -p "$W/stage/usr/bin" "$W/stage/usr/libexec/patronus"
mkl() { out=$1; key=$2; ver=$3; shift 3; echo "new-cli-$ver" > "$W/stage/usr/bin/patronus-cli"; echo "new-ap-$ver" > "$W/stage/usr/libexec/patronus/ap"
  GNUPGHOME_SIGN=$W/gpg-$key sh "$D/mk-layer.sh" -o "$out" -n patronus -v "$ver" -b glinet,gl-ax1800 -i openrc -r "patronus-web patronus-applyd" -R "$R" -N /usr/lib/libssl.so.3 "$@" "$W/stage" >/dev/null; }
refuses() { name=$1; pat=$2; shift 2; out=$("$@" 2>&1); rc=$?
  if [ $rc -ne 0 ] && case "$out" in *"$pat"*) true;; *) false;; esac; then ok "$name"; else no "$name (rc=$rc, wanted '$pat'): $out"; fi; }
st() { sed -n "s/^$1=//p" "$DATA/pkg/state" 2>/dev/null; }
reset() { rm -rf "$DATA/pkg" "$W/mounted" "$W/svc"; mkimg; }

# 1. a good layer: install stages only; activate makes it current as a trial; nothing in the image changes
mkl "$W/l1.tar.xz" rel 1.0
out=$(PK install "$W/l1.tar.xz" 2>&1) && ok "install: a release-signed layer is staged" || no "install good layer: $out"
[ -z "$(cat "$DATA/pkg/current" 2>/dev/null)" ] && ok "install alone does not activate" || no "install activated by itself"
[ "$(cat "$R/usr/bin/patronus-cli")" = base-cli ] && ok "the image file is untouched by install" || no "image file changed"
PK activate patronus-1.0 >/dev/null 2>&1 && [ "$(cat "$DATA/pkg/current")" = patronus-1.0 ] && [ "$(st status)" = trial ] && ok "activate (next boot): current = patronus-1.0, status trial" || no "activate"
out=$(PK install - < "$W/l1.tar.xz" 2>&1) && case "$out" in *"already staged"*) ok "install from stdin of an already staged layer is a no-op";; *) no "stdin reinstall: $out";; esac

# 2. every refusal names its reason and stages nothing
reset
unsigned() { mkdir -p "$W/u"; rm -rf "$W/u"/*; xz -dc "$W/l1.tar.xz" | tar -xf - -C "$W/u"; }
unsigned; rm "$W/u/manifest.sig"; (cd "$W/u" && tar -cf - manifest files | xz > "$W/unsigned.tar.xz")
refuses "refuses an unsigned layer" "not signed" PK install "$W/unsigned.tar.xz"
mkl "$W/foreign.tar.xz" foreign 1.0
refuses "refuses a layer signed by a foreign key" "signature check FAILED" PK install "$W/foreign.tar.xz"
unsigned; echo evil > "$W/u/files/usr/bin/patronus-cli"; (cd "$W/u" && tar -cf - manifest manifest.sig files | xz > "$W/tamper.tar.xz")
refuses "refuses a tampered file under the original signature" "sha256 mismatch" PK install "$W/tamper.tar.xz"
unsigned; sed -i 's/^version 1.0/version 9.9/' "$W/u/manifest"; (cd "$W/u" && tar -cf - manifest manifest.sig files | xz > "$W/tmf.tar.xz")
refuses "refuses a modified manifest" "signature check FAILED" PK install "$W/tmf.tar.xz"
GNUPGHOME_SIGN=$W/gpg-rel sh "$D/mk-layer.sh" -o "$W/wb.tar.xz" -n patronus -v 2.0 -b glinet,gl-ar750s-nor-nand "$W/stage" >/dev/null
refuses "refuses a layer for another board" "this unit is" PK install "$W/wb.tar.xz"
mkdir -p "$W/s2/usr/libexec/patronus"; echo x > "$W/s2/usr/libexec/patronus/early"
GNUPGHOME_SIGN=$W/gpg-rel sh "$D/mk-layer.sh" -o "$W/early.tar.xz" -n patronus -v 3.0 -b any "$W/s2" >/dev/null
refuses "refuses a boot-chain path (early) even when signed" "not allowed" PK install "$W/early.tar.xz"
mkdir -p "$W/s3/usr/bin"; echo x > "$W/s3/usr/bin/brand-new"
GNUPGHOME_SIGN=$W/gpg-rel sh "$D/mk-layer.sh" -o "$W/new.tar.xz" -n patronus -v 4.0 -b any "$W/s3" >/dev/null
refuses "refuses a file that is not in the image (a layer replaces, it cannot add)" "not in the image" PK install "$W/new.tar.xz"
mkdir -p "$W/s4/etc"; echo x > "$W/s4/etc/passwd"
GNUPGHOME_SIGN=$W/gpg-rel sh "$D/mk-layer.sh" -o "$W/etc.tar.xz" -n patronus -v 5.0 -b any "$W/s4" >/dev/null
refuses "refuses /etc (the persisted overlay owns it)" "not allowed" PK install "$W/etc.tar.xz"
unsigned; ln -s /etc/passwd "$W/u/files/evil"; (cd "$W/u" && tar -cf - manifest manifest.sig files | xz > "$W/sym.tar.xz")
refuses "refuses a symlink member" "special member" PK install "$W/sym.tar.xz"
unsigned; mkdir -p "$W/u/files/usr/bin"; echo x > "$W/u/files/usr/bin/extra"; (cd "$W/u" && tar -cf - manifest manifest.sig files | xz > "$W/extra.tar.xz")
refuses "refuses a file the manifest does not list" "manifest lists" PK install "$W/extra.tar.xz"
echo notatar > "$W/junk"; refuses "refuses a non-archive" "not a tar" PK install "$W/junk"
P env PKG_MAX_MB=0 sh "$D/patronus-pkg" install "$W/l1.tar.xz" > "$W/o" 2>&1; case "$(cat "$W/o")" in *larger*) ok "size limit refuses an oversized layer";; *) no "size limit: $(cat "$W/o")";; esac
refuses "refuses when the data volume is too small" "not enough space" env PKG_FREE_KB=100 sh -c "$(printf 'cd /; exec env PKG_DIR=%s PKG_ROOT=%s PKG_RELEASE=%s PKG_KEYRING=%s PKG_FREE_KB=100 sh %s install %s' "$DATA/pkg" "$R" "$R/etc/patronus-release" "$W/keyring.gpg" "$D/patronus-pkg" "$W/l1.tar.xz")"
[ ! -d "$DATA/pkg/layers" ] || [ -z "$(ls "$DATA/pkg/layers" 2>/dev/null)" ] && ok "nothing staged after the refusals" || no "refusals left layers: $(ls "$DATA/pkg/layers")"
echo libssl-v2 > "$R/usr/lib/libssl.so.3"
refuses "refuses a layer whose linked-against image file changed (drift)" "DRIFT" PK install "$W/l1.tar.xz"

# 3. boot trial: counted, dropped after MAX_TRIALS unconfirmed boots, confirmed by a healthy boot
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1
PK mount >/dev/null 2>&1; [ "$(st trials)" = 1 ] && ok "boot 1: trial counted, layer mounted" || no "trial count $(st trials)"
[ "$(wc -l < "$W/mounted")" = 2 ] && ok "boot 1: both layered files are mounted" || no "mounted list: $(cat "$W/mounted")"
PK mount >/dev/null 2>&1; [ "$(st trials)" = 2 ] && [ "$(cat "$DATA/pkg/current")" = patronus-1.0 ] && ok "boot 2 (unconfirmed): still on trial" || no "boot 2"
PK mount >/dev/null 2>&1; [ ! -f "$DATA/pkg/current" ] && [ "$(st status)" = reverted ] && ok "boot 3 (never confirmed twice): layer dropped, the image files are back" || no "boot 3: current=$(cat "$DATA/pkg/current" 2>/dev/null) status=$(st status)"
[ ! -s "$W/mounted" ] && ok "dropped layer mounts nothing" || no "mounted after drop"
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1; PK mount >/dev/null 2>&1
HC=true PK confirm-boot >/dev/null 2>&1; [ "$(st status)" = ok ] && [ "$(st trials)" = 0 ] && ok "healthy boot: confirm-boot makes it permanent (status ok)" || no "confirm-boot status $(st status)"
PK mount >/dev/null 2>&1; PK mount >/dev/null 2>&1; PK mount >/dev/null 2>&1; [ "$(cat "$DATA/pkg/current" 2>/dev/null)" = patronus-1.0 ] && ok "a confirmed layer survives any number of boots" || no "confirmed layer dropped"
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1; PK mount >/dev/null 2>&1
HC=false PK confirm-boot >/dev/null 2>&1; [ ! -f "$DATA/pkg/current" ] && [ "$(st status)" = reverted ] && ok "unhealthy boot: confirm-boot drops the layer (the unit then restarts on the image files)" || no "unhealthy confirm: $(st status)"

# 4. layer after layer: previous kept, a failed second layer goes back to the first
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1; PK confirm >/dev/null 2>&1
mkl "$W/l2.tar.xz" rel 2.0; PK install "$W/l2.tar.xz" --activate >/dev/null 2>&1
[ "$(cat "$DATA/pkg/current")" = patronus-2.0 ] && [ "$(cat "$DATA/pkg/previous")" = patronus-1.0 ] && ok "second layer: current 2.0, previous 1.0" || no "2nd layer pointers"
PK mount >/dev/null 2>&1; PK mount >/dev/null 2>&1; PK mount >/dev/null 2>&1
[ "$(cat "$DATA/pkg/current" 2>/dev/null)" = patronus-1.0 ] && [ "$(st status)" = ok ] && ok "unconfirmed 2.0 falls back to the confirmed 1.0, not to the bare image" || no "fallback to previous: $(cat "$DATA/pkg/current" 2>/dev/null)"
PK rollback >/dev/null 2>&1; [ ! -f "$DATA/pkg/current" ] && ok "rollback with no previous: image files" || no "rollback to image"

# 5. drift at boot: the image changed under the layer (a new image reuses the data volume)
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1; PK confirm >/dev/null 2>&1
echo libssl-v3 > "$R/usr/lib/libssl.so.3"; : > "$W/mounted"
PK mount >/dev/null 2>&1; [ "$(st status)" = drifted ] && [ ! -s "$W/mounted" ] && ok "boot after the image changed under it: layer NOT applied, status drifted, reason recorded" || no "drift not detected: $(st status)"
PK verify >/dev/null 2>&1 && no "verify should fail on drift" || ok "verify reports the drift"
sed -n 's/^reason=//p' "$DATA/pkg/state" | grep DRIFT >/dev/null && ok "drift reason names the file" || no "drift reason: $(cat "$DATA/pkg/state")"
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1; PK confirm >/dev/null 2>&1
printf 'BOARD=glinet,gl-ar750s-nor-nand\nINIT=openrc\n' > "$R/etc/patronus-release"; PK mount >/dev/null 2>&1; [ "$(st status)" = drifted ] && ok "a layer is not applied on another board" || no "board drift"
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1; PK confirm >/dev/null 2>&1
echo damaged >> "$DATA/pkg/layers/patronus-1.0/files/usr/bin/patronus-cli"; PK mount >/dev/null 2>&1
[ "$(st status)" = drifted ] && ok "a damaged layer file (size) is not mounted" || no "damaged layer: $(st status)"
PK verify >/dev/null 2>&1 && no "verify should fail on a damaged file" || ok "verify catches the damaged file (hash)"

# 6. live activation of the web services: stop, bind, start, health; failed health goes back
reset; : > "$W/svc"; PK install "$W/l1.tar.xz" >/dev/null 2>&1
HC=true PK activate patronus-1.0 --now >/dev/null 2>&1; [ "$(st status)" = ok ] && ok "live activate: healthy -> confirmed at once" || no "live activate: $(st status)"
[ "$(tr '\n' ' ' < "$W/svc")" = "stop patronus-web stop patronus-applyd start patronus-web start patronus-applyd " ] && ok "live activate stops then starts exactly the layer's services" || no "service calls: $(cat "$W/svc")"
reset; : > "$W/svc"; PK install "$W/l1.tar.xz" >/dev/null 2>&1
HC=false PK activate patronus-1.0 --now >/dev/null 2>&1 && no "live activate with a failing health check must fail" || { [ ! -f "$DATA/pkg/current" ] && ok "live activate: failed health check goes back to the image files" || no "no live rollback"; }
reset; mkdir -p "$W/s5/usr/sbin"; echo h2 > "$W/s5/usr/sbin/hostapd"
GNUPGHOME_SIGN=$W/gpg-rel sh "$D/mk-layer.sh" -o "$W/h.tar.xz" -n hostapd -v 1 -b any -r reboot "$W/s5" >/dev/null
PK install "$W/h.tar.xz" >/dev/null 2>&1; out=$(PK activate hostapd-1 --now 2>&1); case "$out" in *"cannot be restarted on a live unit"*) ok "a layer that needs a Wi-Fi/reboot restart is never applied live (next boot instead)";; *) no "live hostapd: $out";; esac

# 7. space policy: a second layer needs room; --replace-current gives the first one back
reset; PK install "$W/l1.tar.xz" --activate >/dev/null 2>&1; PK confirm >/dev/null 2>&1; mkl "$W/l2.tar.xz" rel 2.0
refuses "second layer without room is refused and says how to make room" "replace-current" env PKG_FREE_KB=4200 sh -c "$(printf 'exec env PKG_DIR=%s PKG_ROOT=%s PKG_RELEASE=%s PKG_KEYRING=%s PKG_FREE_KB=4000 PKG_FAKE_MOUNT=1 sh %s install %s' "$DATA/pkg" "$R" "$R/etc/patronus-release" "$W/keyring.gpg" "$D/patronus-pkg" "$W/l2.tar.xz")"
PK prune >/dev/null 2>&1; PK list | grep patronus-1.0 >/dev/null && ok "list/prune keep the current layer" || no "prune removed current"

# 9. layers from a Gentoo binary package (gpkg, xz): Manifest checked, only what the image has and layers may touch is kept
reset; mkdir -p "$W/gp/img/usr/libexec/patronus" "$W/gp/img/etc" "$W/gp/pk"; echo gpkg-ap > "$W/gp/img/usr/libexec/patronus/ap"; echo conf > "$W/gp/img/etc/new.conf"; echo gpkg-new > "$W/gp/img/usr/libexec/patronus/not-in-image"
mkgpkg() { (cd "$W/gp" && rm -rf pk/* && mkdir pk/p-1 && : > pk/p-1/gpkg-1 && echo meta | xz > pk/p-1/metadata.tar.xz && tar -C img -cf - . | xz > pk/p-1/image.tar.xz \
  && printf 'DATA gpkg-1 0 SHA512 x\nDATA image.tar.xz %s SHA512 %s BLAKE2B y\n' "$(wc -c < pk/p-1/image.tar.xz)" "${1:-$(sha512sum pk/p-1/image.tar.xz | cut -d' ' -f1)}" > pk/p-1/Manifest && tar -C pk -cf "$W/gp/p-1.gpkg.tar" p-1); }
mkgpkg
out=$(GNUPGHOME_SIGN=$W/gpg-rel sh "$D/mk-layer.sh" -o "$W/gp.tar.xz" -n gp -v 1 -b any -R "$R" -G "$W/gp/p-1.gpkg.tar" -F 2>&1) && PK install "$W/gp.tar.xz" >/dev/null 2>&1 && [ "$(PK list | wc -l)" = 1 ] && ok "binpkg -> layer: gpkg image layered, files outside the image/policy dropped (etc, not-in-image)" || no "gpkg layer: $out"
case "$out" in *"/etc/new.conf"*"not-in-image"*|*"not-in-image"*"/etc/new.conf"*) ok "mk-layer says which binpkg files were not layered";; *) no "dropped list: $out";; esac
mkgpkg deadbeef; refuses "binpkg whose image does not match its Manifest is refused at build" "does not match its Manifest" env GNUPGHOME_SIGN=$W/gpg-rel sh "$D/mk-layer.sh" -o "$W/gp2.tar.xz" -n gp -v 2 -b any -R "$R" -G "$W/gp/p-1.gpkg.tar" -F
for p in /usr/bin/patronus-cli /usr/sbin/hostapd /usr/libexec/patronus/ap; do sh "$D/patronus-pkg" path-ok $p && ok "policy allows $p" || no "policy rejects $p"; done
for p in /usr/libexec/patronus/early /usr/sbin/patronus-flash /usr/share/openpgp-keys/errantsolutions.gpg /etc/passwd /lib/modules/x.ko /usr/bin/gpgv /usr/sbin/patronus-pkg /usr/bin/../../etc/passwd; do sh "$D/patronus-pkg" path-ok $p && no "policy allows $p" || ok "policy refuses $p"; done

# 8. real bind mounts in a private mount namespace (skipped where unprivileged mount namespaces are not allowed)
if unshare -rm true 2>/dev/null; then
  reset; PK install "$W/l1.tar.xz" >/dev/null 2>&1
  cat > "$W/ns.sh" <<NS
set -e
export PKG_DIR=$DATA/pkg PKG_ROOT=$R PKG_RELEASE=$R/etc/patronus-release PKG_KEYRING=$W/keyring.gpg PKG_MOUNTED=$W/mounted-real PKG_FAKE_SVC=$W/svc PKG_HEALTH_CMD=true PKG_HEALTH_GAP=0 PKG_HEALTH_WAIT=0 PKG_SETTLE=0
sh $D/patronus-pkg activate patronus-1.0 --now >/dev/null
[ "\$(cat $R/usr/bin/patronus-cli)" = new-cli-1.0 ] && [ "\$(cat $R/usr/libexec/patronus/ap)" = new-ap-1.0 ] && echo MOUNTED
sh $D/patronus-pkg verify >/dev/null && echo VERIFIED
sh $D/patronus-pkg rollback --now >/dev/null
[ "\$(cat $R/usr/bin/patronus-cli)" = base-cli ] && echo UNMOUNTED
NS
  out=$(unshare -rm sh "$W/ns.sh" 2>&1)
  case "$out" in *MOUNTED*VERIFIED*UNMOUNTED*) ok "real bind mounts: the layered files replace the image files, verify passes, rollback restores them";; *) no "bind mount test: $out";; esac
  [ "$(cat "$R/usr/bin/patronus-cli")" = base-cli ] && ok "bind mounts stayed inside the private namespace" || no "leaked mount"
else echo "SKIP: unprivileged mount namespaces unavailable here (real bind-mount case)"; fi
echo "pkg tests: $pass passed, $failn failed"
[ $failn = 0 ]
