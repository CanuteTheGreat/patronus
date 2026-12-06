#!/bin/bash
# Host test for embedded-common/rustinion-agent: pinned fetch (wrong sha discarded), enrollment from a token file (token removed), status.
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/rustinion-test.XXXX"); trap 'rm -rf "$W"' EXIT
pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
mkdir -p "$W/bin" "$W/cfg"
printf '#!/bin/sh\nexit 0\n' > "$W/bin/logger"
# fake download: wget -O FILE URL writes $W/payload
cat > "$W/bin/wget" <<'S'
#!/bin/sh
while [ $# -gt 0 ]; do case $1 in -O) out=$2; shift;; esac; shift; done
cp "$W/payload" "$out"
S
chmod +x "$W"/bin/*
export W PATH="$W/bin:$PATH"
# fake agent binary: enroll writes device.json; daemon prints
cat > "$W/payload" <<'S'
#!/bin/sh
case "$1" in
  enroll) echo '{}' > "$RUSTINION_CONFIG_DIR/device.json" ;;
  daemon) echo daemon-started ;;
  --version) echo "rustinion 9.9.9" ;;
esac
S
sha=$(sha256sum "$W/payload" | cut -d' ' -f1)
a=arm64; case "$(uname -m)" in aarch64) a=arm64;; *) a=arm64;; esac
printf 'RUSTINION_VERSION=9.9.9\nRUSTINION_SHA256_arm64=%s\nRUSTINION_SHA256_mips=x\nRUSTINION_SHA256_mipsel=x\nRUSTINION_BASE_URL=http://x\n' "$sha" > "$W/pin"
# uname shim so the arch is arm64 on any host
printf '#!/bin/sh\n[ "$1" = -m ] && echo aarch64 || /bin/uname "$@"\n' > "$W/bin/uname"; chmod +x "$W/bin/uname"
export RUSTINION_PIN="$W/pin" RUSTINION_CONFIG_DIR="$W/cfg"
echo secret-token-value > "$W/cfg/enroll.token"
out=$(sh "$D/rustinion-agent" run 2>&1)
[ -x "$W/cfg/rustinion" ] && ok "pinned binary fetched and installed" || no "binary not installed"
[ -s "$W/cfg/device.json" ] && [ ! -e "$W/cfg/enroll.token" ] && ok "enrolled from the token file, token removed" || no "enrollment/token cleanup"
grep -q daemon-started <<<"$out" && ok "daemon started" || no "daemon not started"
grep -q secret-token-value <<<"$out" && no "token leaked into output" || ok "token never printed"
rm -rf "$W/cfg"; mkdir "$W/cfg"; echo evil > "$W/payload"; echo tok > "$W/cfg/enroll.token"
( timeout 5 sh "$D/rustinion-agent" run >"$W/o2" 2>&1 ); [ ! -e "$W/cfg/rustinion" ] && grep -q 'wrong sha256' "$W/o2" && ok "wrong sha256 discarded" || no "bad download accepted"
rm -rf "$W/cfg"; mkdir "$W/cfg"; cp "$W/payload" "$W/payload.keep"; ( timeout 4 sh "$D/rustinion-agent" run >/dev/null 2>&1 ); [ ! -e "$W/cfg/rustinion" ] && ok "no token and not enrolled: nothing is downloaded" || no "downloaded without a token"
echo "rustinion-agent tests: $pass passed, $failn failed"
[ "$failn" = 0 ]
