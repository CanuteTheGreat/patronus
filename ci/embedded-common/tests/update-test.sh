#!/bin/sh
# Host test of the small routers' automatic updates (no router, no root): `sh ci/embedded-common/tests/update-test.sh`.
# Needs python3, gpg + gpgv, mksquashfs, awk (best run in an Alpine container: its busybox sh/awk are the ones on the boards).
#  1. update-pick.awk against the vectors the Rust unit tests use (tests/update-vectors.tsv): versions, order, series, policy, tracks
#  2. ci/update-index.py: what it publishes and what it refuses (foreign/missing signature, unknown channel, NOR over budget)
#  3. patronus-update against a local HTTP server that logs every request, with the real GL-AX1800 patronus-flash on a fake UBI:
#     newer version installed on the right board; wrong board, bad index/image signatures, tampered image, lying size, other host,
#     full disk all refused; series edges (0.3.4 -> 0.4.0, 1.9 -> 2.0); track change without downgrade; policy None = no request at all
#     (manual check still works); restart not allowed = nothing staged and "needs a restart"; a power cut at every step and the next
#     run; boot-report after a good and after a reverted boot; the 16 MiB NOR tier (unverified, informational, never installs)
set -u
D=$(cd "$(dirname "$0")/.." && pwd); ROOT=$(cd "$D/../.." && pwd); AX=$ROOT/ci/embedded-aarch64/ax1800
W=$(mktemp -d "${TMPDIR:-/tmp}/update-test.XXXX"); SRVPID=
trap '[ -z "$SRVPID" ] || kill "$SRVPID" 2>/dev/null; rm -rf "$W"' EXIT
pass=0; failn=0; skip=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
sk() { echo "SKIP: $*"; skip=$((skip+1)); }
chk() { name=$1; shift; if "$@" >"$W/out" 2>&1; then ok "$name"; else no "$name"; sed 's/^/    /' "$W/out"; fi; }
has() { case "$1" in *"$2"*) return 0;; *) return 1;; esac; }
# eq NAME GOT WANT
eq() { [ "$2" = "$3" ] && ok "$1" || { no "$1 (got '$2', wanted '$3')"; }; }

# ============================================================ 1. vectors
n=0; bad=0
while IFS='|' read -r kind a b c d e f g h i j; do
  case "$kind" in '#'*|'') continue;; esac
  n=$((n+1))
  case "$kind" in
    ver) got=$(awk -v mode=ver -v a="$a" -f "$D/update-pick.awk" /dev/null); if [ "$b" = bad ]; then want=bad; else want="ok|$c|$d|$e"; fi
         [ "$got" = "$want" ] || { echo "  vector ver $a: got '$got' wanted '$want'"; bad=$((bad+1)); } ;;
    cmp) got=$(awk -v mode=cmp -v a="$a" -v b="$b" -f "$D/update-pick.awk" /dev/null); [ "$got" = "$c" ] || { echo "  vector cmp $a $b: got '$got' wanted '$c'"; bad=$((bad+1)); } ;;
    pick) # a=installed b=track c=policy d=supported e=entries f..j = install newer newest behind closed
      ents=; first=1; oldifs=$IFS; IFS=';'
      for en in $e; do tr=${en%%:*}; rest=${en#*:}; ver=${rest%%:*}; bd=; case "$rest" in *:*) bd=${rest#*:};; esac
        [ $first = 1 ] || ents="$ents,"; first=0
        ents="$ents{\"track\":\"$tr\",\"version\":\"$ver\",\"date\":\"2026-12-23\",\"board\":\"$bd\"}"; done
      IFS=$oldifs
      sup=; for s in $(echo "$d" | tr ',' ' '); do sup="${sup:+$sup,}\"$s\""; done
      printf '{"schema":1,"product":"patronus","generated":"2026-12-23T00:00:00Z","supported_series":[%s],"entries":[%s]}\n' "$sup" "$ents" > "$W/v.json"
      out=$(awk -v inst="$a" -v track="$b" -v pol="$c" -v arch=aarch64 -v init=openrc -v tier=embedded -v board=b1 -f "$D/update-pick.awk" "$W/v.json")
      g() { echo "$out" | sed -n "s/^$1=//p" | head -n 1; }
      got="$(g install)|$(g newer_series)|$(g newest)|$(g behind)|$(g closed)"; want="$f|$g|$h|$i|$j"
      [ "$got" = "$want" ] || { echo "  vector pick $a $b $c [$e]: got '$got' wanted '$want'"; bad=$((bad+1)); } ;;
    decide) # a=installed b=track c=policy d=origin e=supported f=entries g.. = install newer newest behind closed effective_track effective_policy
      ents=; first=1; oldifs=$IFS; IFS=';'
      for en in $f; do tr=${en%%:*}; rest=${en#*:}; ver=${rest%%:*}
        [ $first = 1 ] || ents="$ents,"; first=0
        ents="$ents{\"track\":\"$tr\",\"version\":\"$ver\",\"date\":\"2026-12-23\"}"; done
      IFS=$oldifs
      sup=; for s in $(echo "$e" | tr ',' ' '); do sup="${sup:+$sup,}\"$s\""; done
      printf '{"schema":1,"product":"patronus","generated":"2026-12-23T00:00:00Z","supported_series":[%s],"entries":[%s]}\n' "$sup" "$ents" > "$W/v.json"
      out=$(awk -v inst="$a" -v track="$b" -v pol="$c" -v origin="$d" -v arch=aarch64 -v init=openrc -v tier=embedded -v board=b1 -f "$D/update-pick.awk" "$W/v.json")
      o() { echo "$out" | sed -n "s/^$1=//p" | head -n 1; }
      got="$(o install)|$(o newer_series)|$(o newest)|$(o behind)|$(o closed)|$(o effective_track)|$(o effective_policy)"; want="$g|$h|$i|$j"
      [ "$got" = "$want" ] || { echo "  vector decide $a $b $c $d [$f]: got '$got' wanted '$want'"; bad=$((bad+1)); } ;;
  esac
done < "$D/tests/update-vectors.tsv"
[ "$n" -gt 60 ] && [ "$bad" = 0 ] && ok "update-pick.awk agrees with the Rust vectors ($n vectors)" || no "update-pick.awk vectors: $bad of $n disagree"
# messages the page shows (the same words as update_policy::pick)
printf '{"schema":1,"product":"patronus","generated":"2026-12-23T00:00:00Z","supported_series":["0.4"],"entries":[{"track":"stable","version":"0.4.0","date":"2026-12-23"}]}' > "$W/v.json"
out=$(awk -v inst=0.3.4 -v track=stable -v pol=in-series -v arch=a -v init=i -v tier=t -v board=b -f "$D/update-pick.awk" "$W/v.json")
has "$out" "note=Version 0.4.0 is a new series (0.4). It is shown, not installed: the policy is In-series. The installed series 0.3 gets no more fixes." && ok "note: new series shown, not installed; closed series says so" || { no "series note"; echo "$out"; }
out=$(awk -v inst=0.3.4 -v track=stable -v pol=none -v arch=a -v init=i -v tier=t -v board=b -f "$D/update-pick.awk" "$W/v.json")
has "$out" "Security fixes will not arrive. The Check and Update buttons still work." && ok "note: policy None says plainly that security fixes will not arrive" || no "none note"
printf '{"schema":2,"product":"p","generated":"x","entries":[]}' > "$W/v.json"; awk -v inst=0.3.4 -v track=stable -v pol=all -f "$D/update-pick.awk" "$W/v.json" >/dev/null 2>&1 && no "schema 2 accepted" || ok "update-pick.awk refuses schema 2"
printf '{"schema":1,"product":"p","generated":"x","entries":[{"track":"nightly","version":"0.3.0","date":"d"}]}' > "$W/v.json"; awk -v inst=0.3.4 -v track=stable -v pol=all -f "$D/update-pick.awk" "$W/v.json" >/dev/null 2>&1 && no "unknown track accepted" || ok "update-pick.awk refuses an unknown track (like Index::parse)"
printf '{"schema":1,"product":"p","generated":"x","entries":[{"track":"stable","version":"0.3.0"' > "$W/v.json"; awk -v inst=0.3.4 -v track=stable -v pol=all -f "$D/update-pick.awk" "$W/v.json" >/dev/null 2>&1 && no "truncated JSON accepted" || ok "update-pick.awk refuses truncated JSON"

for t in python3 gpg gpgv mksquashfs; do command -v $t >/dev/null || { no "$t is missing: the updater cases cannot run"; echo "passed $pass failed $failn"; exit 1; }; done

# ============================================================ 2. fixtures: keys, images
F=$W/f; mkdir -p "$F/bin" "$F/data" "$F/img" "$F/srv"
mkkey() { g=$F/gpg-$1; mkdir -p "$g"; chmod 700 "$g"; gpg --homedir "$g" --batch --pinentry-mode loopback --passphrase '' --quick-gen-key "test $1 <$1@example.invalid>" ed25519 sign 1d >/dev/null 2>&1; }
mkkey rel; mkkey foreign
KR=$F/keyring.gpg; gpg --homedir "$F/gpg-rel" --batch --export > "$KR"; gpg --homedir "$F/gpg-rel" --batch --armor --export > "$F/rel.pub.asc"
FPR=$(gpg --homedir "$F/gpg-rel" --with-colons --list-keys | awk -F: '/^fpr/{print $10; exit}')
gpg --homedir "$F/gpg-rel" --batch --armor --export-secret-keys > "$F/rel.sec.asc"
sigbin() { gpg --homedir "$F/gpg-$1" --batch --pinentry-mode loopback --passphrase '' --detach-sign --output - "$2" 2>/dev/null; }
sigasc() { gpg --homedir "$F/gpg-$1" --batch --pinentry-mode loopback --passphrase '' --yes --armor --detach-sign --output "$3" "$2" 2>/dev/null; }
printf 'glinet,gl-ax1800 qcom,ipq6018\n' | tr ' ' '\0' > "$F/compat"
cat > "$F/bin/ubinfo" <<'EOF'
#!/bin/sh
case "${2:-}" in
  -N) case "$3" in kernel) echo "Volume ID:   0 (on ubi0)"; echo "Name:   kernel"; echo "Size:     42 LEBs (5332992 bytes)";;
                   rootfs) echo "Volume ID:   1 (on ubi0)"; echo "Name:   rootfs"; echo "Size:     160 LEBs (x bytes)";; *) exit 1;; esac;;
  *) echo "Amount of available logical eraseblocks: 400 (50 MiB)";;
esac
EOF
printf '#!/bin/sh\necho reboot >> "%s/reboot.log"\n' "$W" > "$F/bin/reboot"
printf '#!/bin/sh\nexit 0\n' > "$F/bin/logger"
# a CI container (ubuntu) has no busybox wget: the same flags (-q -T SECS -O FILE|-) over curl, so the updater's real command line is what runs
command -v wget >/dev/null 2>&1 || { cat > "$F/bin/wget" <<'EOF'
#!/bin/sh
t=30; o=-; while [ $# -gt 1 ]; do case "$1" in -T) t=$2; shift;; -O) o=$2; shift;; esac; shift; done
exec curl -fsS --max-time "$t" -o "$o" "$1" 2>/dev/null
EOF
chmod +x "$F/bin/wget"; }
# df shim: free space in KiB from FREE_TMP / FREE_DATA (unset = a lot)
cat > "$F/bin/df" <<'EOF'
#!/bin/sh
p=$2; case "$p" in */data*) f=${FREE_DATA:-9000000};; *) f=${FREE_TMP:-9000000};; esac
echo "Filesystem 1024-blocks Used Available Capacity Mounted"; echo "x 9999999 1 $f 1% /"
EOF
# patronus-flash of the GL-AX1800 on the fake UBI
cat > "$F/bin/pflash" <<EOF
#!/bin/sh
export PATRONUS_DATA="$F/data" PATRONUS_LIB="$AX/overlay/usr/libexec/patronus" PATRONUS_DT_COMPAT="$F/compat" FW_UBINFO="$F/bin/ubinfo" FW_KEYRING="$KR"
exec sh "$AX/overlay/usr/sbin/patronus-flash" "\$@"
EOF
chmod +x "$F"/bin/*
# mkimg NAME VERSION CHANNEL EPOCH [BOARD] [INIT] [ROOT_PROFILE] [SIGNER]: a signed GL-AX1800-shaped sysupgrade tar + its armoured .asc
mkimg() { n=$1; ver=$2; ch=$3; ep=$4; bd=${5:-glinet,gl-ax1800}; init=${6:-openrc}; rp=${7:-}; sg=${8:-rel}
  s=$F/src-$n; rm -rf "$s"; mkdir -p "$s/r/etc" "$s/r/usr/sbin" "$s/t/sysupgrade-glinet_gl-ax1800"; T=$s/t/sysupgrade-glinet_gl-ax1800
  printf 'PATRONUS_VERSION=%s\nPATRONUS_CHANNEL=%s\nPATRONUS_BUILD_EPOCH=%s\nPATRONUS_TIER=embedded\nBOARD=%s\nBUILD=%s\nINIT=%s\n%s' "$ver" "$ch" "$ep" "$bd" "$n" "$init" "${rp:+ROOT_PROFILE=$rp
}" > "$s/r/etc/patronus-release"
  echo "INIT=$init" > "$s/r/etc/patronus-init"; for b in patronus-init patronus-flash etphonehome; do echo x > "$s/r/usr/sbin/$b"; done
  mksquashfs "$s/r" "$T/root" -quiet -noappend -all-root >/dev/null; printf '\320\015\376\355' > "$T/kernel"; head -c 200000 /dev/urandom >> "$T/kernel"
  cp "$s/r/etc/patronus-release" "$T/patronus-release"; echo CONTROL > "$T/CONTROL"; (cd "$T" && sha256sum kernel root > patronus.sha256)
  (cd "$s/t" && tar cf "$F/img/$n.tar" sysupgrade-glinet_gl-ax1800)
  sigbin "$sg" "$T/patronus.sha256" > "$s/sig"
  python3 - "$F/img/$n.tar" "$bd" "$AX/fwmeta.py" "$s/sig" <<'PY'
import base64, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("fwmeta", sys.argv[3]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[1], "rb").read()
meta = {"metadata_version": "1.1", "compat_version": "1.0", "supported_devices": [sys.argv[2]], "version": {"dist": "Patronus", "version": "t"}}
sig = open(sys.argv[4], "rb").read()
if sig: meta["patronus_sig"] = base64.b64encode(sig).decode()
payload = b"\0" * 8 + (json.dumps(meta) + "\n").encode()
open(sys.argv[1], "ab").write(payload + m.trailer_for(data, payload))
PY
  sigasc "$sg" "$F/img/$n.tar" "$F/img/$n.tar.asc"; }
E1=1798000000   # 2026-12-23
E2=1797400000
mkimg ax-0.3.1 0.3.1 release $E2; mkimg ax-0.3.4 0.3.4 release $E1; mkimg ax-0.4.0 0.4.0 release $E1; mkimg ax-1.9.3 1.9.3 release $E1; mkimg ax-2.0.0 2.0.0 release $E1
mkimg ax-0.4.0rc1 0.4.0-rc.1 release $E1; mkimg ax-0.3.4d 0.3.4 daily $E1; mkimg ax-0.3.5d 0.3.5 daily $((E1+86400*2)); mkimg ax-0.3.4sd 0.3.4 release $E1 glinet,gl-ax1800 systemd
mkimg ax-foreign 0.3.9 release $E1 glinet,gl-ax1800 openrc "" foreign
mkimg slate-0.3.4 0.3.4 release $E1 glinet,gl-ar750s-nor-nand
mkimg nor-0.3.4 0.3.4 release $E1 glinet,gl-ar750s-nor-nand openrc nor
mkimg bad-channel 0.3.4 unknown $E1

# ============================================================ 3. the publisher
PUBPY="python3 $ROOT/ci/update-index.py"
PUB() { $PUBPY "$@"; }
S=$F/srv; NOW=2026-12-23T20:00:00Z
RELEASE_SIGNING_KEY=$(cat "$F/rel.sec.asc"); export RELEASE_SIGNING_KEY
pubr() { PUB publish --pubkey "$F/rel.pub.asc" --now $NOW "$@"; }
rm -rf "$S"; mkdir -p "$S"
chk "publish: a signed release image is listed (index + .asc + image + image .asc)" pubr --dir "$S" --image "$F/img/ax-0.3.4.tar" --no-budget
[ -s "$S/update-index.json" ] && [ -s "$S/update-index.json.asc" ] && [ -s "$S/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar" ] && ok "publish: flat layout (index, .asc, image, image .asc)" || { no "publish layout: $(ls "$S")"; }
chk "publish: the signed index verifies with the release key (gpgv + pinned fingerprint)" sh -c "GNUPGHOME=$W gpgv --keyring $KR $S/update-index.json.asc $S/update-index.json"
py_idx() { python3 -c "import json,sys; i=json.load(open('$S/update-index.json')); $1"; }
eq "publish: entry fields (track, version, arch, init, tier, board, size, sha256, sig)" "$(py_idx "e=i['entries'][0]; import hashlib; print(e['track'],e['version'],e['arch'],e['init'],e['tier'],e['board'],e['size']==len(open('$S/'+e['image'],'rb').read()),e['sha256']==hashlib.sha256(open('$S/'+e['image'],'rb').read()).hexdigest(),e['sig'])")" \
  "stable 0.3.4 aarch64 openrc embedded glinet,gl-ax1800 True True patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar.asc"
eq "publish: schema 1, supported series = the newest release's" "$(py_idx "print(i['schema'], i['supported_series'], i['product'])")" "1 ['0.3'] patronus"
chk "publish: daily + release candidate + other boards/inits" pubr --dir "$S" --image "$F/img/ax-0.3.4d.tar" --image "$F/img/ax-0.4.0rc1.tar" --image "$F/img/ax-0.3.4sd.tar" --image "$F/img/slate-0.3.4.tar" --no-budget
eq "publish: tracks come from the image (release -> stable, daily -> daily with the build time as _p stamp, rc -> testing)" \
  "$(py_idx "print(sorted((e['track'],e['version'],e['board'][-8:],e['init']) for e in i['entries']))")" \
  "[('daily', '0.3.4_p202612230426', 'l-ax1800', 'openrc'), ('stable', '0.3.4', 'l-ax1800', 'openrc'), ('stable', '0.3.4', 'l-ax1800', 'systemd'), ('stable', '0.3.4', 'nor-nand', 'openrc'), ('testing', '0.4.0_rc1', 'l-ax1800', 'openrc')]"
PUBFAIL() { name=$1; pat=$2; shift 2; if "$@" >"$W/out" 2>&1; then no "$name (expected refusal)"; else grep "$pat" "$W/out" >/dev/null && ok "$name" || { no "$name (refused without '$pat')"; cat "$W/out"; }; fi; }
before=$(cksum "$S/update-index.json")
cp "$F/img/ax-foreign.tar" "$F/img/foreign-only.tar"; sigasc foreign "$F/img/ax-foreign.tar" "$F/img/foreign-only.tar.asc"
PUBFAIL "publish: refuses an image whose .asc is by a foreign key" "not a good signature by the release key" pubr --dir "$S" --image "$F/img/foreign-only.tar" --no-budget
cp "$F/img/ax-0.4.0.tar" "$F/img/noasc.tar"
PUBFAIL "publish: refuses an image with no .asc (unsigned images are never listed)" "no noasc.tar.asc" pubr --dir "$S" --image "$F/img/noasc.tar" --no-budget
cp "$F/img/ax-foreign.tar" "$F/img/metaforeign.tar"; sigasc rel "$F/img/metaforeign.tar" "$F/img/metaforeign.tar.asc"
PUBFAIL "publish: refuses an image whose patronus.sha256 is signed by a foreign key (the signature a device checks)" "inside the image does not verify" pubr --dir "$S" --image "$F/img/metaforeign.tar" --no-budget
PUBFAIL "publish: refuses a build that says neither release nor daily (its track would be a guess)" "neither release nor daily" pubr --dir "$S" --image "$F/img/bad-channel.tar" --no-budget
[ "$before" = "$(cksum "$S/update-index.json")" ] && ok "publish: a refused run changes nothing" || no "a refused publish changed the index"
PUBFAIL "publish: no signing key = no index" "RELEASE_SIGNING_KEY is not set" env -u RELEASE_SIGNING_KEY python3 "$ROOT/ci/update-index.py" publish --pubkey "$F/rel.pub.asc" --dir "$S" --image "$F/img/ax-0.4.0.tar" --no-budget
# NOR budget: the real nor-budget.sh; a root that fits and one that does not
mknor() { n=$1; sz=$2; s=$F/src-$n; rm -rf "$s"; mkdir -p "$s/t/sysupgrade-glinet_gl-ar750s"; T=$s/t/sysupgrade-glinet_gl-ar750s
  printf 'PATRONUS_VERSION=0.3.4\nPATRONUS_CHANNEL=release\nPATRONUS_BUILD_EPOCH=%s\nBOARD=glinet,gl-ar750s-nor-nand\nBUILD=%s\nINIT=openrc\nROOT_PROFILE=nor\n' $E1 "$n" > "$T/patronus-release"
  truncate -s "$sz" "$T/root"; truncate -s 3080192 "$T/kernel"; echo C > "$T/CONTROL"; (cd "$T" && sha256sum kernel root > patronus.sha256)
  (cd "$s/t" && tar cf "$F/img/$n.tar" sysupgrade-glinet_gl-ar750s); sigbin rel "$T/patronus.sha256" > "$s/sig"
  python3 - "$F/img/$n.tar" glinet,gl-ar750s-nor-nand "$AX/fwmeta.py" "$s/sig" <<'PY'
import base64, importlib.util, json, sys
spec = importlib.util.spec_from_file_location("fwmeta", sys.argv[3]); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
data = open(sys.argv[1], "rb").read(); meta = {"metadata_version": "1.1", "compat_version": "1.0", "supported_devices": [sys.argv[2]], "version": {"dist": "Patronus", "version": "t"}}
meta["patronus_sig"] = base64.b64encode(open(sys.argv[4], "rb").read()).decode()
payload = b"\0" * 8 + (json.dumps(meta) + "\n").encode(); open(sys.argv[1], "ab").write(payload + m.trailer_for(data, payload))
PY
  sigasc rel "$F/img/$n.tar" "$F/img/$n.tar.asc"; }
mknor nor-fits 11784192; mknor nor-over 13500000
SN=$F/srv-nor; mkdir -p "$SN"
chk "publish: a NOR root that fits the 16 MiB budget is listed (nor-budget.sh), as the board glinet,gl-ar750s-nor" pubr --dir "$SN" --image "$F/img/nor-fits.tar"
eq "publish: NOR entry has its own board key" "$(python3 -c "import json; print(json.load(open('$SN/update-index.json'))['entries'][0]['board'])")" "glinet,gl-ar750s-nor"
PUBFAIL "publish: refuses a NOR image that does not fit the NOR budget" "does not fit glinet,gl-ar750s-nor" pubr --dir "$SN" --image "$F/img/nor-over.tar"
# pruning: 5 dailies -> the newest 3 stay; their files go
SP=$F/srv-prune; mkdir -p "$SP"; i=0
for d in 1 2 3 4 5; do mkimg pd$d 0.3.4 daily $((E1 + d*3600)); pubr --dir "$SP" --image "$F/img/pd$d.tar" --no-budget >/dev/null 2>&1; done
eq "publish: only the newest 3 daily builds per board and init stay" "$(python3 -c "import json; print(len([e for e in json.load(open('$SP/update-index.json'))['entries'] if e['track']=='daily']))")" 3
eq "publish: files of pruned builds are removed" "$(ls "$SP"/*.tar | wc -l)" 3
chk "publish verify: files, sizes, hashes and signatures consistent" PUB verify --dir "$SP" --pubkey "$F/rel.pub.asc"
printf 'x' >> "$SP/$(ls "$SP" | grep '\.tar$' | head -1)"; PUBFAIL "publish verify: notices a changed image file" "does not match its entry" PUB verify --dir "$SP" --pubkey "$F/rel.pub.asc"


# -- 3b. ci/update-publish.sh against a fake Forgejo generic-package server (PUT/DELETE/GET, token required)
cat > "$W/pkg.py" <<'PY'
import http.server, sys, os
d, logf, portf, tok = sys.argv[1:5]
class H(http.server.BaseHTTPRequestHandler):
    def log_message(s, fmt, *a): pass
    def _log(s): open(logf, "a").write(f"{s.command} {s.path}\n")
    def _auth(s, need):
        s._log()
        if need and s.headers.get("Authorization") != "token " + tok: s.send_response(401); s.end_headers(); return False
        return True
    def _f(s): return os.path.join(d, os.path.basename(s.path))
    def do_GET(s):
        if not s._auth(False): return
        p = s._f()
        if not os.path.exists(p): s.send_response(404); s.end_headers(); return
        b = open(p, "rb").read(); s.send_response(200); s.send_header("Content-Length", str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_PUT(s):
        if not s._auth(True): return
        n = int(s.headers.get("Content-Length", 0)); b = s.rfile.read(n)
        if os.path.exists(s._f()): s.send_response(409); s.end_headers(); return   # generic packages cannot overwrite
        open(s._f(), "wb").write(b); s.send_response(201); s.end_headers()
    def do_DELETE(s):
        if not s._auth(True): return
        if os.path.exists(s._f()): os.unlink(s._f()); s.send_response(204)
        else: s.send_response(404)
        s.end_headers()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); open(portf, "w").write(str(srv.server_address[1])); srv.serve_forever()
PY
PK=$F/pkg; rm -rf "$PK"; mkdir -p "$PK"; PKLOG=$W/pkg.log; : > "$PKLOG"; rm -f "$W/pkgport"
python3 "$W/pkg.py" "$PK" "$PKLOG" "$W/pkgport" tok-123 2>/dev/null & PKPID=$!
i=0; while [ ! -s "$W/pkgport" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
PKURL=http://127.0.0.1:$(cat "$W/pkgport")/api/packages/x/generic/patronus-update/current
UP() { env UPDATE_PUBLISH_URL="$PKURL" UPDATE_PUBKEY="$F/rel.pub.asc" UPDATE_PUBLISH_EXTRA=--no-budget "$@" bash "$ROOT/ci/update-publish.sh" "$F/img/ax-0.3.4.tar"; }
out=$(env -u UPDATE_PUBLISH_TOKEN bash "$ROOT/ci/update-publish.sh" "$F/img/ax-0.3.4.tar" 2>&1); [ $? = 0 ] && has "$out" "not configured" && [ ! -s "$PKLOG" ] && ok "publish script: no token = not configured, exit 0, no request" || no "unconfigured publish: $out"
# a SCHEDULED run on main without the token must end RED (for weeks a missing secret left the nightly green and published nothing); branches, manual runs and publish=false stay green
for sc in "ci/update-publish.sh $F/img/ax-0.3.4.tar" "ci/embedded-common/router-payload.sh publish ax1800 $F/img/ax-0.3.4.tar 0.0.0_p1" "ci/embedded-mips/slate/nand-payload.sh publish"; do
  n=${sc%% *}
  out=$(env -u UPDATE_PUBLISH_TOKEN GITHUB_EVENT_NAME=schedule GITHUB_REF=refs/heads/main bash "$ROOT/${sc%% *}" ${sc#* } 2>&1); rc=$?
  [ $rc = 1 ] && [ ! -s "$PKLOG" ] && ok "$n: scheduled run on main without the token fails (rc 1)" || no "$n scheduled main without token: rc=$rc: $out"
  case "$n" in *nand-payload*) continue;; esac   # the green cases would start the cross build; its rule is the same early check
  for ev in "push refs/heads/main" "schedule refs/heads/ar750s" "workflow_dispatch refs/heads/main"; do
    out=$(env -u UPDATE_PUBLISH_TOKEN GITHUB_EVENT_NAME=${ev% *} GITHUB_REF=${ev#* } bash "$ROOT/${sc%% *}" ${sc#* } 2>&1); rc=$?
    [ $rc = 0 ] && ok "$n: without the token on '$ev' stays green" || no "$n ($ev): rc=$rc: $out"
  done
done
# the program package of a small router (router-payload.sh publish): signed by the release key, and what the lane may rely on. The publish token alone must not be able to put code on a router.
RP() { env ROUTER_PAYLOAD_URL="http://127.0.0.1:$(cat "$W/pkgport")/api/packages/x/generic" RELEASE_PUBKEY="$F/rel.pub.asc" "$@"; }
printf 'program\n' > "$W/prog.bin"; mkdir -p "$W/pl"; PV=$(RP bash "$ROOT/ci/embedded-common/router-payload.sh" pack ax1800 "$W/prog.bin" "$W/pl"); PT=$W/pl/patronus-router-ax1800-$PV.tar.xz
: > "$PKLOG"
out=$(RP env -u RELEASE_SIGNING_KEY UPDATE_PUBLISH_TOKEN=tok-123 bash "$ROOT/ci/embedded-common/router-payload.sh" publish ax1800 "$PT" "$PV" 2>&1); rc=$?
[ $rc = 0 ] && has "$out" "not configured" && [ ! -s "$PKLOG" ] && ok "program package: a token without the release key publishes nothing" || no "payload without key: rc=$rc $out"
out=$(RP env RELEASE_SIGNING_KEY="$(gpg --homedir "$F/gpg-foreign" --batch --armor --export-secret-keys 2>/dev/null)" UPDATE_PUBLISH_TOKEN=tok-123 bash "$ROOT/ci/embedded-common/router-payload.sh" publish ax1800 "$PT" "$PV" 2>&1); rc=$?
[ $rc != 0 ] && [ ! -s "$PKLOG" ] && ok "program package: a key that is not the release key publishes nothing" || no "payload with foreign key: rc=$rc $out"
out=$(RP env UPDATE_PUBLISH_TOKEN=tok-123 bash "$ROOT/ci/embedded-common/router-payload.sh" publish ax1800 "$PT" "$PV" 2>&1); rc=$?
PN=patronus-router-ax1800-$PV.tar.xz
[ $rc = 0 ] && [ -s "$PK/$PN" ] && [ -s "$PK/$PN.asc" ] && [ -s "$PK/$PN.sha256" ] && [ "$(cat "$PK/VERSION")" = "$PV" ] && ok "program package: published tar, .asc, .sha256 and current/VERSION" || no "payload publish: rc=$rc $out"
case "$out" in *tok-123*) no "program package: the token appeared in the output";; *) ok "program package: the token is never printed";; esac
a=$(grep -n "PUT .*/$PN.asc" "$PKLOG" | head -1 | cut -d: -f1); v=$(grep -n "PUT .*/VERSION" "$PKLOG" | head -1 | cut -d: -f1)
[ -n "$a" ] && [ -n "$v" ] && [ "$a" -lt "$v" ] && ok "program package: the signature is on the server before current/VERSION names the version" || no "upload order: asc=$a version=$v"
(cd "$PK" && sha256sum -c "$PN.sha256" >/dev/null 2>&1) && ok "program package: the published .sha256 matches the published tar" || no "published sha256 does not match"
RP bash "$ROOT/ci/embedded-common/router-payload.sh" verify "$PK/$PN" >/dev/null 2>&1 && ok "program package: what is on the server verifies against the release key" || no "published package does not verify"
# what the lane must refuse: one changed byte, no signature, a signature by another key
cp "$PK/$PN" "$W/pl/alt.tar.xz"; cp "$PK/$PN.asc" "$W/pl/alt.tar.xz.asc"; printf '\001' | dd of="$W/pl/alt.tar.xz" bs=1 seek=20 count=1 conv=notrunc 2>/dev/null
out=$(RP bash "$ROOT/ci/embedded-common/router-payload.sh" verify "$W/pl/alt.tar.xz" 2>&1); rc=$?; [ $rc = 1 ] && has "$out" "NOT signed by the release key" && ok "program package: one changed byte is refused" || no "changed byte: rc=$rc $out"
cp "$PK/$PN" "$W/pl/bare.tar.xz"; out=$(RP bash "$ROOT/ci/embedded-common/router-payload.sh" verify "$W/pl/bare.tar.xz" 2>&1); rc=$?; [ $rc = 1 ] && ok "program package: a package without signature is refused" || no "no signature: rc=$rc $out"
cp "$PK/$PN" "$W/pl/foreign.tar.xz"; sigasc foreign "$W/pl/foreign.tar.xz" "$W/pl/foreign.tar.xz.asc"
out=$(RP bash "$ROOT/ci/embedded-common/router-payload.sh" verify "$W/pl/foreign.tar.xz" 2>&1); rc=$?; [ $rc = 1 ] && ok "program package: a signature by another key is refused" || no "foreign signature: rc=$rc $out"
rm -f "$PK"/patronus-router-* "$PK/VERSION"; : > "$PKLOG"
out=$(UP UPDATE_PUBLISH_TOKEN=wrong 2>&1); [ $? != 0 ] && [ -z "$(ls "$PK")" ] && ok "publish script: a wrong token publishes nothing" || no "wrong token: $out"
out=$(UP UPDATE_PUBLISH_TOKEN=tok-123 2>&1); rc=$?
[ $rc = 0 ] && [ -s "$PK/update-index.json" ] && [ -s "$PK/update-index.json.asc" ] && [ -s "$PK/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar" ] && ok "publish script: first publish uploads image, image .asc, index and index .asc" || { no "first publish (rc=$rc): $out"; }
chk "publish script: what is on the server verifies (index signature, sizes, hashes)" PUB verify --dir "$PK" --pubkey "$F/rel.pub.asc"
case "$out" in *tok-123*) no "the token appeared in the output";; *) ok "publish script: the token is never printed";; esac
: > "$PKLOG"
out=$(env UPDATE_PUBLISH_URL="$PKURL" UPDATE_PUBKEY="$F/rel.pub.asc" UPDATE_PUBLISH_EXTRA=--no-budget UPDATE_PUBLISH_TOKEN=tok-123 bash "$ROOT/ci/update-publish.sh" "$F/img/ax-0.4.0.tar" 2>&1); rc=$?
[ $rc = 0 ] && python3 -c "import json; assert len(json.load(open('$PK/update-index.json'))['entries'])==2" && ok "publish script: a second image is added to the published index" || no "second publish (rc=$rc): $out"
n=$(grep -c 'GET /api/packages/x/generic/patronus-update/current/patronus-.*\.tar$' "$PKLOG" || true); [ "$n" = 0 ] && ok "publish script: older images are not downloaded again (only the index)" || no "downloaded $n images"
chk "publish script: the two-image state verifies" PUB verify --dir "$PK" --pubkey "$F/rel.pub.asc"
# an index on the host that is NOT signed by the release key is never built on
cp "$PK/update-index.json" "$W/idx.keep"; sigasc foreign "$PK/update-index.json" "$PK/update-index.json.asc"
out=$(env UPDATE_PUBLISH_URL="$PKURL" UPDATE_PUBKEY="$F/rel.pub.asc" UPDATE_PUBLISH_EXTRA=--no-budget UPDATE_PUBLISH_TOKEN=tok-123 bash "$ROOT/ci/update-publish.sh" "$F/img/ax-0.3.4d.tar" 2>&1); rc=$?
[ $rc != 0 ] && has "$out" "does not verify against the release key" && ok "publish script: a published index with a foreign signature is refused, not re-signed" || no "foreign published index: rc=$rc $out"
kill $PKPID 2>/dev/null

# ============================================================ 4. the updater against a local HTTP server
cat > "$W/srv.py" <<'PY'
import http.server, sys, os
d, logf, portf = sys.argv[1:4]
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory=d, **k)
    def log_message(s, fmt, *a): open(logf, "a").write(f"{s.command} {s.path}\n")
    def do_HEAD(s): open(logf, "a").write(f"HEAD {s.path}\n"); super().do_HEAD()
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); open(portf, "w").write(str(srv.server_address[1])); srv.serve_forever()
PY
LOG=$W/http.log; : > "$LOG"
# the main index: ax 0.3.4 (stable) 0.4.0 (stable); the daily/rc entries come later
M=$F/srv-main; mkdir -p "$M"
pubr --dir "$M" --image "$F/img/ax-0.3.4.tar" --image "$F/img/ax-0.4.0.tar" --no-budget --supported-series 0.3,0.4 >/dev/null
python3 "$W/srv.py" "$F/webroot" "$LOG" "$W/port" 2>/dev/null & SRVPID=$!
mkdir -p "$F/webroot"; i=0; while [ ! -s "$W/port" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
PORT=$(cat "$W/port"); URL=http://127.0.0.1:$PORT
serve() { rm -rf "$F/webroot"; mkdir -p "$F/webroot"; cp "$1"/* "$F/webroot/"; : > "$LOG"; }
# settings and the device
settings() { printf 'UPDATE_TRACK=%s\nUPDATE_POLICY=%s\nUPDATE_WINDOW_START=03:00\nUPDATE_WINDOW_END=05:00\nUPDATE_OFFSET_MIN=%s\nUPDATE_RESTART_IN_WINDOW=%s\nUPDATE_INDEX_URL=%s/update-index.json\n' "${1:-stable}" "${2:-in-series}" "${3:-10}" "${4:-yes}" "$URL" > "$F/settings"; }
# device VERSION [CHANNEL EPOCH BOARD INIT ROOT_PROFILE]
device() { printf 'PATRONUS_VERSION=%s\nPATRONUS_CHANNEL=%s\nPATRONUS_BUILD_EPOCH=%s\nBOARD=%s\nBUILD=dev\nINIT=%s\n%s' "$1" "${2:-release}" "${3:-$E2}" "${4:-glinet,gl-ax1800}" "${5:-openrc}" "${6:+ROOT_PROFILE=$6
}" > "$F/release"; echo "INIT=${5:-openrc}" > "$F/init"; }
reset() { rm -rf "$F/data" "$F/pu" "$F/tmp"; mkdir -p "$F/data" "$F/pu" "$F/tmp"; rm -f "$W/reboot.log"; : > "$LOG"; }
# PU args...: the updater as the device runs it; PU_HM/PU_TODAY say what local time it is
PU() { env PATH="$F/bin:$PATH" PU_DIR="$F/pu" PU_ENV=/nonexistent PU_RELEASE="$F/release" PU_INIT_FILE="$F/init" PU_FLASH="${PU_FLASH_T:-$F/bin/pflash}" PU_GUARD="${PU_GUARD_T:-/nonexistent}" PU_GPGV="${PU_GPGV_T:-gpgv}" PU_KEYRING="$KR" PU_FPR="$FPR" \
  PU_DATA="$F/data" PU_TMP="$F/tmp" PU_AWK_DIR="$D" PU_SETTINGS_CMD="cat $F/settings" PU_NOW="${NOW_E:-1800000000}" PU_HM="${HM:-03:30}" PU_TODAY="${TODAY:-2027-01-15}" PU_UNAME_M="${UNAME_M:-aarch64}" \
  PU_UBI_SYS="$F/ubisys" sh "$D/patronus-update" "$@"; }
reqs() { cat "$LOG" 2>/dev/null; }
status_field() { python3 -c "import json; print(json.load(open('$F/pu/status.json')).get('$1'))"; }
staged() { [ -f "$F/data/.upgrade/ready" ]; }
serve "$M"; settings stable in-series 10 yes; device 0.3.1 release $E2; reset

# -- 4a. policy None: no request at all; the manual Check still works
settings stable none 10 yes
HM=03:30 PU auto >/dev/null 2>&1; [ ! -s "$LOG" ] && ok "policy None: auto makes no network request at all" || { no "policy None made requests: $(reqs)"; }
HM=03:30 PU auto >/dev/null 2>&1; [ ! -f "$F/pu/status.json" ] && ok "policy None: auto touches nothing (no status written either)" || no "policy None wrote status"
out=$(PU check 2>&1); [ -s "$LOG" ] && has "$out" "0.4.0" && ok "policy None: the manual Check still looks (and says what is there): $out" || { no "manual check with policy None: $out"; }
has "$(status_field message)" "Security fixes will not arrive" && ok "policy None: the page text says security fixes will not arrive" || no "none warning missing: $(status_field message)"
staged && no "manual check staged an image" || ok "check installs nothing"
# -- 4b. in-series, restart allowed, in the window, right board: the newer version is installed and the router restarts
reset; settings stable in-series 10 yes; HM=03:30
PU auto >"$W/o" 2>&1; rc=$?; cat "$W/o" | sed 's/^/    /'
[ $rc = 0 ] && staged && [ -f "$W/reboot.log" ] && ok "in-series, restart allowed, in window: 0.3.1 -> 0.3.4 staged by patronus-flash and the router restarts" || no "install did not happen (rc=$rc)"
eq "status: result updated, from/to versions" "$(status_field last_result) $(status_field from_version) $(status_field to_version)" "updated 0.3.1 0.3.4"
has "$(reqs)" "GET /update-index.json.asc" && has "$(reqs)" "GET /patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar.asc" && ok "requests: index, index signature, image, image signature" || no "requests: $(reqs)"
has "$(reqs)" "?" && no "a request carried a query string: $(reqs)" || ok "privacy: no request carries a query string or identifier"
n=$(reqs | grep -vc '^GET /[A-Za-z0-9._+-]*$'); [ "$n" = 0 ] && ok "privacy: every request is a plain GET of a published file" || no "odd requests: $(reqs)"
[ -s "$F/pu/index.json" ] && python3 -c "import json; i=json.load(open('$F/pu/index.json')); assert i['schema']==1 and i['entries']" && ok "the checked index is kept for the page (index.json, schema 1)" || no "no cached index"
[ ! -d "$F/tmp/.patronus-update" ] && [ ! -d "$F/data/.patronus-update" ] && ok "download directories are cleaned up" || no "download left behind"
# the second run the same night does nothing (one attempt per night)
: > "$LOG"; PU auto >/dev/null 2>&1; [ ! -s "$LOG" ] && ok "one attempt per night: a second run in the window makes no request" || no "second run asked again"
# -- 4c. outside the window / before this device's offset
reset; HM=02:00 PU auto >/dev/null 2>&1; [ ! -s "$LOG" ] && ok "outside the window: no request" || no "ran outside the window"
HM=03:05 PU auto >/dev/null 2>&1; [ ! -s "$LOG" ] && ok "inside the window but before this device's offset (03:00 + 10 min): no request" || no "ran before its offset"
HM=03:10 PU auto >/dev/null 2>&1; [ -s "$LOG" ] && ok "at start + offset: runs" || no "did not run at its offset"
reset; HM=05:00 PU auto >/dev/null 2>&1; [ ! -s "$LOG" ] && ok "05:00 is outside the window" || no "ran at the window end"
# -- 4d. restart not allowed: nothing is installed, the page says it needs a restart
reset; settings stable in-series 10 no; HM=03:30 PU auto >"$W/o" 2>&1
! staged && [ ! -f "$W/reboot.log" ] && ok "restart not allowed: nothing staged, no restart" || no "installed without permission"
has "$(status_field message)" "Update available, needs a restart: version 0.3.4" && ok "restart not allowed: the page says 'Update available, needs a restart'" || no "message: $(status_field message)"
case "$(reqs)" in *tar*) no "image downloaded although it cannot be installed: $(reqs)";; *) ok "restart not allowed: not even downloaded";; esac
eq "restart not allowed: result skipped" "$(status_field last_result)" skipped
# -- 4e. series edges
reset; settings stable in-series 10 yes; device 0.3.4 release $E1; HM=03:30 PU auto >"$W/o" 2>&1
! staged && has "$(status_field message)" "Version 0.4.0 is a new series (0.4). It is shown, not installed" && ok "0.3.4 -> 0.4.0 under in-series: shown, not installed" || no "series edge in-series: $(status_field message)"
eq "  ...and a closed series is said plainly (supported series 0.3 and 0.4: not closed)" "$(has "$(status_field message)" 'gets no more fixes' && echo closed || echo open)" open
reset; settings stable all 10 yes; HM=03:30 PU auto >"$W/o" 2>&1; staged && eq "0.3.4 -> 0.4.0 under all: installed" "$(status_field to_version)" 0.4.0 || no "all did not install 0.4.0"
reset; settings stable in-series 10 yes; device 0.3.4 release $E1; M2=$F/srv-closed; mkdir -p "$M2"; pubr --dir "$M2" --image "$F/img/ax-0.4.0.tar" --no-budget --supported-series 0.4 >/dev/null; serve "$M2"; HM=03:30 PU auto >/dev/null 2>&1
has "$(status_field message)" "The installed series 0.3 gets no more fixes" && ok "a series the index no longer lists says: gets no more fixes" || no "closed series message: $(status_field message)"
M3=$F/srv-19; mkdir -p "$M3"; pubr --dir "$M3" --image "$F/img/ax-1.9.3.tar" --image "$F/img/ax-2.0.0.tar" --no-budget >/dev/null; serve "$M3"
reset; settings stable in-series 10 yes; device 1.9.2 release $E1; HM=03:30 PU auto >/dev/null 2>&1; eq "1.9.2 under in-series: 1.9.3 installed, 2.0.0 shown" "$(staged && echo staged) $(status_field to_version)" "staged 1.9.3"
M4=$F/srv-2; mkdir -p "$M4"; pubr --dir "$M4" --image "$F/img/ax-2.0.0.tar" --no-budget >/dev/null; serve "$M4"
reset; device 1.9.3 release $E1; HM=03:30 PU auto >/dev/null 2>&1; ! staged && has "$(status_field message)" "new series (2)" && ok "1.9 -> 2.0 under in-series: not installed, shown" || no "1.9->2.0 in-series: $(status_field message)"
reset; settings stable all 10 yes; HM=03:30 PU auto >/dev/null 2>&1; staged && eq "1.9 -> 2.0 under all: installed" "$(status_field to_version)" 2.0.0 || no "1.9->2.0 all"
# -- 4f. track change without downgrade
MS=$F/srv-only034; mkdir -p "$MS"; pubr --dir "$MS" --image "$F/img/ax-0.3.4.tar" --no-budget >/dev/null; serve "$MS"; reset; settings stable all 10 yes; device 0.3.5 daily $E1; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "You stay on 0.3.5_p" && has "$(status_field message)" "Nothing is downgraded" && ok "daily -> stable with an older stable: stays, nothing downgraded (says so)" || no "track change: $(status_field message)"
# -- 4g. the tracks: testing/daily entries
MD=$F/srv-tracks; mkdir -p "$MD"; pubr --dir "$MD" --image "$F/img/ax-0.3.4.tar" --image "$F/img/ax-0.4.0rc1.tar" --image "$F/img/ax-0.3.5d.tar" --no-budget --supported-series 0.3,0.4 >/dev/null; serve "$MD"
reset; settings testing all 10 yes; device 0.3.4 release $E1; HM=03:30 PU auto >/dev/null 2>&1; eq "testing + all: the release candidate" "$(status_field to_version)" 0.4.0_rc1
reset; settings stable all 10 yes; HM=03:30 PU auto >/dev/null 2>&1; ! staged && ok "stable + all: neither the rc nor the daily build" || no "stable took a pre-release"
reset; settings daily in-series 10 yes; HM=03:30 PU auto >/dev/null 2>&1; eq "daily + in-series: the daily of the installed series" "$(status_field to_version)" 0.3.5_p202612250426
# -- 4h. wrong board, wrong init
serve "$M"; reset; settings stable in-series 10 yes; device 0.3.1 release $E2 glinet,gl-mt6000; HM=03:30 PU auto >/dev/null 2>&1
! staged && case "$(reqs)" in *tar*) false;; *) true;; esac && ok "another board (no entry for it): nothing downloaded or installed" || no "wrong board: $(reqs)"
device 0.3.1 release $E2 glinet,gl-ax1800 systemd; reset; HM=03:30 PU auto >/dev/null 2>&1; ! staged && ok "another init system: no entry, nothing installed" || no "wrong init installed"
device 0.3.1 release $E2
# -- 4i. signature failures: index and image
bad_serve() { serve "$M"; }
serve "$M"; rm -f "$F/webroot/update-index.json.asc"; reset; HM=03:30 PU auto >"$W/o" 2>&1
! staged && has "$(status_field message)" "signature is missing" && ok "index without .asc: refused" || no "unsigned index accepted: $(status_field message)"
case "$(reqs)" in *tar*) no "downloaded an image after a bad index";; *) ok "  ...and no image was requested";; esac
serve "$M"; sigasc foreign "$F/webroot/update-index.json" "$F/webroot/update-index.json.asc"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "not the release key" && ok "index signed by a foreign key: refused" || no "foreign index accepted: $(status_field message)"
serve "$M"; sed -i 's/0.3.4/0.3.9/g' "$F/webroot/update-index.json"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "signature is bad" && ok "index changed after signing: refused" || no "tampered index accepted: $(status_field message)"
serve "$M"; gpg --homedir "$F/gpg-rel" --batch --pinentry-mode loopback --passphrase '' --yes --detach-sign --output "$F/webroot/update-index.json.asc" "$F/webroot/update-index.json" 2>/dev/null
reset; HM=03:30 PU auto >/dev/null 2>&1; staged && ok "a BINARY detached signature works as well as an armoured one (the Slate's gpgv cannot read armour; the updater converts)" || no "binary sig: $(status_field message)"
serve "$M"; printf 'garbage' > "$F/webroot/update-index.json.asc"; reset; HM=03:30 PU auto >/dev/null 2>&1; ! staged && ok "garbage signature: refused" || no "garbage sig accepted"
serve "$M"; sigasc foreign "$F/webroot/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar" "$F/webroot/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar.asc"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "not the release key" && ok "image .asc by a foreign key: refused, nothing staged" || no "foreign image sig: $(status_field message)"
serve "$M"; rm -f "$F/webroot/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar.asc"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "signature file could not be downloaded" && ok "image without .asc: refused" || no "missing image sig: $(status_field message)"
serve "$M"; printf 'x' >> "$F/webroot/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "does not match the signed index" && ok "tampered image (one byte more): refused, removed" || no "tampered image: $(status_field message)"
serve "$M"; python3 - "$F/webroot/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar" <<'PY'
import sys; p=sys.argv[1]; b=bytearray(open(p,'rb').read()); b[len(b)//2]^=1; open(p,'wb').write(b)
PY
reset; HM=03:30 PU auto >/dev/null 2>&1; ! staged && has "$(status_field message)" "does not match the signed index" && ok "tampered image (one bit flipped, same size): refused" || no "bit flip: $(status_field message)"
serve "$M"; head -c 3000000 /dev/zero >> "$F/webroot/patronus-0.3.4-glinet_gl-ax1800-openrc-sysupgrade.tar"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && [ -z "$(ls -A "$F/tmp" 2>/dev/null; ls -A "$F/data" 2>/dev/null)" ] && ok "a server that sends more than the signed size is cut off: refused, nothing left on disk" || no "oversize body: $(status_field message) $(ls -A "$F/tmp"; ls -A "$F/data")"
# a validly SIGNED index that names an image for another board / a tampered-but-index-consistent image: the board's own check refuses
mkidx() { # DIR IMAGE.tar [track] : a hand-made index signed with the release key (a publisher that lies about the board)
  d=$1; rm -rf "$d"; mkdir -p "$d"; cp "$2" "$d/x.tar"; cp "$2.asc" "$d/x.tar.asc"
  python3 - "$d" "${3:-stable}" "${4:-}" "${5:-}" <<'PY'
import hashlib, json, sys
d, tr, ver, img = sys.argv[1:5] if len(sys.argv) > 4 else (sys.argv[1], sys.argv[2], "", "")
b = open(d + "/x.tar", "rb").read()
e = {"track": tr, "version": ver or "0.3.9", "date": "2026-12-23", "arch": "aarch64", "init": "openrc", "tier": "embedded", "board": "glinet,gl-ax1800",
     "image": img or "x.tar", "size": len(b), "sha256": hashlib.sha256(b).hexdigest(), "sig": "x.tar.asc"}
json.dump({"schema": 1, "product": "patronus", "generated": "2026-12-23T20:00:00Z", "supported_series": [], "entries": [e]}, open(d + "/update-index.json", "w"))
PY
  sigasc rel "$d/update-index.json" "$d/update-index.json.asc"; }
mkimg ax-otherboard 0.3.9 release $E1 glinet,gl-mt6000
cp "$F/img/ax-otherboard.tar" "$F/img/ax-otherboard.tar.keep"; mkidx "$F/srv-liar" "$F/img/ax-otherboard.tar" stable 0.3.9; serve "$F/srv-liar"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "refused by the board's own check" && ok "a signed index naming an image built for another board: patronus-flash check refuses, nothing staged" || no "board mismatch image: $(status_field message)"
mkidx "$F/srv-liar2" "$F/img/ax-foreign.tar" stable 0.3.9; sigasc rel "$F/srv-liar2/x.tar" "$F/srv-liar2/x.tar.asc"; serve "$F/srv-liar2"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "signature check FAILED" && ok "image signed by a foreign key inside, index + .asc fine: the board's own signature check refuses it" || no "foreign-signed image accepted: $(status_field message)"
mkidx "$F/srv-host" "$F/img/ax-0.3.4.tar" stable 0.3.9 "http://other.example.invalid:1/x.tar"; serve "$F/srv-host"; reset; HM=03:30 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "not on the index host" && ok "an image URL on another host: refused (only the index host is contacted)" || no "other host: $(status_field message)"
mkidx "$F/srv-dot" "$F/img/ax-0.3.4.tar" stable 0.3.9 "../x.tar"; serve "$F/srv-dot"; reset; HM=03:30 PU auto >/dev/null 2>&1; ! staged && ok "an image path with '..': refused" || no "dotdot accepted"
# stale/replayed index: generated before the running build
M5=$F/srv-stale; mkdir -p "$M5"; PUB publish --dir "$M5" --image "$F/img/ax-0.3.4.tar" --pubkey "$F/rel.pub.asc" --no-budget --now 2026-11-01T00:00:00Z >/dev/null
serve "$M5"; reset; device 0.3.1 release $E1; HM=03:30 PU auto >/dev/null 2>&1; ! staged && has "$(status_field message)" "stale or replayed" && ok "an index dated before the running build: refused (stale/replayed)" || no "stale index: $(status_field message)"
device 0.3.1 release $E2
# -- 4j. full disk
serve "$M"; reset; HM=03:30 FREE_TMP=500 FREE_DATA=500 PU auto >/dev/null 2>&1
! staged && has "$(status_field message)" "Not enough free space" && ok "full disk (memory disk and settings volume): refused before downloading" || no "full disk: $(status_field message)"
case "$(reqs)" in *tar*) no "downloaded despite a full disk: $(reqs)";; *) ok "  ...nothing was downloaded";; esac
reset; HM=03:30 FREE_TMP=500 FREE_DATA=3000 PU auto >/dev/null 2>&1; has "$(status_field message)" "Not enough" && ok "AX: no room in RAM and not twice the image on /data: refused" || no "tmp full: $(status_field message)"
reset; HM=03:30 FREE_TMP=500 FREE_DATA=40000 PU auto >/dev/null 2>&1; staged && [ ! -d "$F/data/.patronus-update" ] && ok "AX: no RAM room but twice the image on /data: downloads to /data, installs, cleans up" || no "data download: $(status_field message)"
# -- 4k. a power cut in the middle: every step; the next night recovers
for step in after-index before-download mid-download after-download after-verify after-check before-flash; do
  reset; HM=03:30 PU_CRASH_AT=$step PU auto >/dev/null 2>&1; rc=$?
  [ $rc = 99 ] || { no "power cut at $step: the run did not stop (rc $rc)"; continue; }
  # the running image and the staging area are untouched until the flash step; nothing half-written is left that a boot would use
  if staged || [ -d "$F/data/.upgrade.new" ]; then no "power cut at $step: something was staged"; else ok "power cut at $step: nothing is staged, the running image is untouched"; fi
  TODAY=2027-01-16 HM=03:30 PU auto >/dev/null 2>&1
  staged && [ ! -d "$F/tmp/.patronus-update" ] && [ ! -d "$F/data/.patronus-update" ] && [ ! -d "$F/data/.upgrade.new" ] && ok "  ...next night: recovered, the update is installed, no leftovers" || no "  ...next night after $step: not recovered ($(status_field message))"
done
reset; HM=03:30 PU_CRASH_AT=after-flash PU auto >/dev/null 2>&1; rc=$?
[ $rc = 99 ] && staged && [ -s "$F/data/.upgrade/root" ] && ok "power cut right after staging: the staged upgrade is complete (installed and judged at the next boot)" || no "after-flash crash: rc $rc"
reset; mkdir -p "$F/data/.upgrade.new" "$F/tmp/.patronus-update"; echo partial > "$F/data/.upgrade.new/kernel"; echo part > "$F/tmp/.patronus-update/image.tar.part"
HM=03:30 PU auto >/dev/null 2>&1; staged && [ ! -d "$F/tmp/.patronus-update" ] && ok "leftovers of an earlier cut (half-extracted upgrade, partial download) are thrown away first" || no "leftovers not cleaned"
# -- 4l. boot-report: kept or put back
reset; HM=03:30 PU auto >/dev/null 2>&1; rm -rf "$F/data/.upgrade"   # as if the install had run at the boot
device 0.3.4 release $E1; printf '#!/bin/sh\necho "{\\"state\\":\\"ok\\"}"\n' > "$F/bin/guard-ok"; chmod +x "$F/bin/guard-ok"
NOW_E=1800000300 PU_GUARD_T=$F/bin/guard-ok PU_UPTIME=60 PU boot-report >/dev/null 2>&1; has "$(cat "$F/pu/status.json")" '"last_result":"updated"' && has "$(status_field message)" "passed its start-up checks" && ok "boot-report: the new image runs and passed its checks: kept" || no "boot-report kept: $(cat "$F/pu/status.json")"
[ ! -f "$F/pu/pending" ] && ok "boot-report: the pending record is cleared" || no "pending left"
device 0.3.1 release $E2; reset; HM=03:30 PU auto >/dev/null 2>&1; rm -rf "$F/data/.upgrade"
printf '#!/bin/sh\necho "{\\"state\\":\\"reverted\\"}"\n' > "$F/bin/guard-rev"; chmod +x "$F/bin/guard-rev"
env PATH="$F/bin:$PATH" PU_DIR="$F/pu" PU_RELEASE="$F/release" PU_INIT_FILE="$F/init" PU_DATA="$F/data" PU_GUARD="$F/bin/guard-rev" PU_UPTIME=60 PU_NOW=1800000300 PU_SETTINGS_CMD="cat $F/settings" sh "$D/patronus-update" boot-report >/dev/null 2>&1
eq "boot-report: the guard put the old image back: rolled-back, said plainly" "$(status_field last_result)" rolled-back
has "$(status_field message)" "did not pass its start-up checks; the previous image (0.3.1) was put back by itself" && ok "  ...with the words for the page" || no "rollback message: $(status_field message)"
# the real guard reports state "idle" after a revert and keeps the revert in its event log: that is what boot-report reads
printf '#!/bin/sh\necho "{\\"state\\":\\"idle\\",\\"events\\":[{\\"seq\\":1,\\"time\\":1800000200,\\"event\\":\\"reverted\\",\\"detail\\":\\"trial of x failed\\"}]}"\n' > "$F/bin/guard-evt"
printf '#!/bin/sh\necho "{\\"state\\":\\"idle\\",\\"events\\":[{\\"seq\\":1,\\"time\\":1700000000,\\"event\\":\\"reverted\\",\\"detail\\":\\"an older trial failed\\"}]}"\n' > "$F/bin/guard-oldevt"; chmod +x "$F/bin/guard-evt" "$F/bin/guard-oldevt"
BR() { env PATH="$F/bin:$PATH" PU_DIR="$F/pu" PU_RELEASE="$F/release" PU_INIT_FILE="$F/init" PU_DATA="$F/data" PU_GUARD="$1" PU_UPTIME=60 PU_NOW=1800000300 PU_SETTINGS_CMD="cat $F/settings" sh "$D/patronus-update" boot-report >/dev/null 2>&1; }
device 0.3.1 release $E2; reset; HM=03:30 PU auto >/dev/null 2>&1; rm -rf "$F/data/.upgrade"; BR "$F/bin/guard-evt"
eq "boot-report: state idle + a revert in the guard's event log after the update: rolled-back" "$(status_field last_result)" rolled-back
device 0.3.1 release $E2; reset; HM=03:30 PU auto >/dev/null 2>&1; rm -rf "$F/data/.upgrade"; BR "$F/bin/guard-oldevt"
eq "boot-report: a revert from before this update is not this update's: failed (interrupted), not rolled-back" "$(status_field last_result)" failed
reset; HM=03:30 PU auto >/dev/null 2>&1; rm -rf "$F/data/.upgrade"; device 0.3.1 release $E2
NOW_E=1800000300 PU_GUARD_T=$F/bin/guard-ok PU_UPTIME=60 PU boot-report >/dev/null 2>&1
has "$(status_field message)" "interrupted before it was installed" && eq "boot-report: a restart with the old image and no revert (power cut before the flash): failed, tried again, not 'rolled back'" "$(status_field last_result)" failed || no "interrupted: $(status_field message)"
# -- 4m. stacking: no update on top of a trial; a unit with no previous image yet is updated (the install makes the way back)
reset; mkdir -p "$F/data/.upgrade"; : > "$F/data/.upgrade/ready"; HM=03:30 PU auto >/dev/null 2>&1; has "$(status_field message)" "already staged" && ok "an upgrade already staged: nothing stacked on top" || no "stacked: $(status_field message)"
printf '#!/bin/sh\necho "{\\"state\\":\\"trial\\",\\"rollback_image\\":true}"\n' > "$F/bin/guard-trial"; printf '#!/bin/sh\necho "{\\"state\\":\\"idle\\",\\"rollback_image\\":false}"\n' > "$F/bin/guard-norb"; chmod +x "$F/bin/guard-"*
reset; PU_GUARD_T=$F/bin/guard-trial HM=03:30 PU auto >/dev/null 2>&1; has "$(status_field message)" "still on trial" && ok "the running image is still on trial: no update on top" || no "trial: $(status_field message)"
reset; PU_GUARD_T=$F/bin/guard-norb HM=03:30 PU auto >/dev/null 2>&1; staged && ok "no previous image yet (fresh unit): the update goes ahead, patronus-flash arms the way back" || no "norb: $(status_field message)"
# -- 4n. the clock
reset; NOW_E=1000 HM=03:30 PU auto >/dev/null 2>&1; [ ! -s "$LOG" ] && ok "clock not set (1970): no request, nothing decided on a wrong date" || no "ran with a 1970 clock"
device 0.3.1 release $E1; reset; NOW_E=$((E1 - 86400)) HM=03:30 PU auto >/dev/null 2>&1; [ ! -s "$LOG" ] && ok "clock earlier than this image's build (no time source yet): no request" || no "ran with a clock before the build"
reset; NOW_E=$((E1 + 3600)) HM=03:30 PU auto >/dev/null 2>&1; [ -s "$LOG" ] && ok "clock just after the build (2026): a sane clock, runs" || no "did not run with a 2026 clock"
device 0.3.1 release $E2
# -- 4o. the Slate NAND board: its own checks around patronus-flash (stub flash: the real one needs real UBI)
cat > "$F/bin/stubflash" <<EOF
#!/bin/sh
echo "\$*" >> "$W/stub.log"; exit 0
EOF
chmod +x "$F/bin/stubflash"
SL=$F/srv-slate; mkdir -p "$SL"; pubr --dir "$SL" --image "$F/img/slate-0.3.4.tar" --no-budget >/dev/null; serve "$SL"
slate_dev() { device 0.3.1 release $E2 glinet,gl-ar750s-nor-nand; }
mkdir -p "$F/ubisys/ubi0"; echo 2 > "$F/ubisys/ubi0/avail_eraseblocks"; echo 131072 > "$F/ubisys/ubi0/eraseblock_size"
reset; slate_dev; : > "$W/stub.log"
UNAME_M=mips HM=03:30 PU_FLASH_T=$F/bin/stubflash PU auto >/dev/null 2>&1; has "$(status_field message)" "has not been confirmed healthy" && ok "Slate NAND: an unconfirmed running root gets no update on top" || no "slate unproven: $(status_field message)"
touch "$F/data/.guard-proven"; rm -f "$F/pu/state.env"; : > "$LOG"
UNAME_M=mips HM=03:30 TODAY=2027-01-16 PU_FLASH_T=$F/bin/stubflash PU auto >/dev/null 2>&1; has "$(status_field message)" "Not enough flash beside the running and the previous root" && ! has "$(reqs)" tar && ok "Slate NAND: no UBI room beside rootfs/rootfs_prev: refused before downloading (the way back is never overwritten)" || no "slate flash room: $(status_field message) / $(reqs)"
echo 400 > "$F/ubisys/ubi0/avail_eraseblocks"; rm -f "$F/pu/state.env"; : > "$LOG"
UNAME_M=mips HM=03:30 TODAY=2027-01-17 PU_FLASH_T=$F/bin/stubflash PU auto >/dev/null 2>&1
has "$(cat "$W/stub.log" 2>/dev/null)" "check" && has "$(cat "$W/stub.log")" "sysupgrade" && has "$(cat "$W/stub.log")" "--now" && ok "Slate NAND: checks, then patronus-flash sysupgrade --now (it writes rootfs_new beside the running root and swaps by an atomic UBI rename)" || no "slate install: $(status_field message) / $(cat "$W/stub.log" 2>/dev/null)"
# -- 4p. the 16 MiB NOR tier: unverified, informational, never installs
SNN=$F/srv-nor2; mkdir -p "$SNN"; pubr --dir "$SNN" --image "$F/img/nor-fits.tar" >/dev/null; serve "$SNN"
reset; device 0.3.1 release $E2 glinet,gl-ar750s-nor-nand openrc nor; rm -f "$F/bin/stubflash.log"
UNAME_M=mips HM=03:30 PU_GPGV_T=/nonexistent PU_FLASH_T=$F/bin/stubflash PU auto >/dev/null 2>&1
has "$(status_field message)" "0.3.4" && has "$(status_field message)" "not offered on the 16 MiB NOR router" && ok "NOR: shows the newer version and says automatic updates are not offered, and why" || no "nor message: $(status_field message)"
eq "NOR: the status says unverified, informational" "$(status_field unverified)" True
has "$(status_field note)" "unverified, informational" && ok "NOR: note flagged 'unverified, informational'" || no "nor note: $(status_field note)"
[ -f "$F/pu/index.unverified" ] && ok "NOR: the cached index carries an 'unverified' marker file" || no "no unverified marker"
case "$(reqs)" in *tar*|*.asc*) no "NOR asked for an image or signature: $(reqs)";; *) ok "NOR: only the index was fetched, never an image";; esac
! staged && ! [ -s "$W/stub.log.nor" ] && ok "NOR: nothing installed" || no "nor installed"
# a lone NAND/AX board without gpgv is refused outright (fail closed), only the NOR tier may read an unverified index
reset; device 0.3.1 release $E2; serve "$M"; HM=03:30 PU_GPGV_T=/nonexistent PU auto >/dev/null 2>&1; has "$(status_field message)" "cannot verify signatures" && ! staged && ok "AX without gpgv: the index is not used (fail closed)" || no "ax no gpgv: $(status_field message)"

echo "passed $pass failed $failn skipped $skip"
[ "$failn" = 0 ]
