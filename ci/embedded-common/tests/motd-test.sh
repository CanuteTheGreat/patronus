#!/bin/sh
# Host test for embedded-common/patronus-motd (used by BOTH tiers): live facts only, nothing baked, no secrets, banner text identical
# in the script and /etc/issue.net, boot writes /run/patronus/issue. Fake /proc/net/tcp, release file and ha-sync shim; no root, no router.
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/motd-test.XXXX"); trap 'rm -rf "$W"' EXIT
pass=0; failn=0
ok() { echo "PASS: $*"; pass=$((pass+1)); }
no() { echo "FAIL: $*"; failn=$((failn+1)); }
has() { case "$2" in *"$3"*) ok "$1";; *) no "$1 (no '$3' in: $2)";; esac; }
lacks() { case "$2" in *"$3"*) no "$1 (found '$3' in: $2)";; *) ok "$1";; esac; }
BANNER='Authorized use only. Activity on this system is logged and monitored.'
M=$D/patronus-motd
PATRONUS_MOTD_DEFDEV=; export PATRONUS_MOTD_DEFDEV   # hermetic: never read the test host's routing table
[ "$(cat "$D/issue.net")" = "$BANNER" ] && ok "issue.net is exactly the banner sentence" || no "issue.net differs from the banner sentence"
grep -qF "$BANNER" "$M" && ok "generator carries the same sentence" || no "generator and issue.net disagree"
sh -n "$M" && ok "sh -n patronus-motd" || no "sh -n patronus-motd"

mkdir -p "$W/emb/etc/patronus" "$W/emb/proc/net" "$W/emb/run" "$W/bin"
printf 'PATRONUS_TIER=embedded\nBOARD=glinet,gl-ax1800\nBUILD=hogs-test-1\nBUILD_DATE=2026-12-06\nSOURCE=patronus abc1234\n' > "$W/emb/etc/patronus-release"
echo 'ROLE=ap' > "$W/emb/etc/patronus/board.sh"
# 0.0.0.0:443, 0.0.0.0:80, 127.0.0.1:8081, 0.0.0.0:22
printf '  sl  local_address rem_address   st\n   0: 00000000:01BB 00000000:0000 0A\n   1: 00000000:0050 00000000:0000 0A\n   2: 0100007F:1F91 00000000:0000 0A\n   3: 00000000:0016 00000000:0000 0A\n' > "$W/emb/proc/net/tcp"
echo '2: br-lan    inet 192.0.2.10/24 brd 192.0.2.255 scope global br-lan' > "$W/emb/ip"
out=$(PATRONUS_MOTD_ROOT=$W/emb PATRONUS_MOTD_IP=$W/emb/ip sh "$M" motd)
has "embedded: tier"            "$out" "Patronus embedded tier"
has "embedded: build id"        "$out" "build hogs-test-1 (2026-12-06), patronus abc1234, board glinet,gl-ax1800"
has "embedded: AP role"         "$out" "Role    : wired access point"
has "embedded: real URL, std port, no :443 suffix" "$out" "Web UI  : https://192.0.2.10 "
lacks "embedded: no port guess" "$out" ":8443"
lacks "embedded: no loopback-only listener shown" "$out" "8081"
has "embedded: ssh port"        "$out" "SSH     : port 22"
has "embedded: banner sentence" "$out" "$BANNER"
lacks "embedded: no placeholder" "$out" "<this-ip>"
lacks "embedded: no install date" "$out" "installed 20"
lacks "embedded: no HA line without ha-sync" "$out" "HA      :"

# a router's uplink address is not offered as a management URL; an AP whose only address is on the default-route interface keeps it
printf '2: eth1 inet 192.0.2.77/24 scope global eth1\n3: br-lan inet 192.0.2.10/24 scope global br-lan\n' > "$W/emb/ip2"
printf '  sl\n   0: 00000000:01BB 00000000:0000 0A\n' > "$W/emb/proc/net/tcp"
out=$(PATRONUS_MOTD_ROOT=$W/emb PATRONUS_MOTD_IP=$W/emb/ip2 PATRONUS_MOTD_DEFDEV=eth1 sh "$M" motd)
has "uplink address left out" "$out" "Web UI  : https://192.0.2.10 "
lacks "uplink address not shown" "$out" "192.0.2.77"
out=$(PATRONUS_MOTD_ROOT=$W/emb PATRONUS_MOTD_IP=$W/emb/ip PATRONUS_MOTD_DEFDEV=br-lan sh "$M" motd)
has "sole address kept even on the default-route interface" "$out" "https://192.0.2.10"

# nothing listening -> the message says so instead of inventing a URL
: > "$W/emb/proc/net/tcp"; printf '  sl\n' > "$W/emb/proc/net/tcp"
out=$(PATRONUS_MOTD_ROOT=$W/emb PATRONUS_MOTD_IP=$W/emb/ip sh "$M" motd)
has "web UI down is stated, not hidden" "$out" "Web UI  : not listening right now"
lacks "no URL invented while down" "$out" "https://"

# full tier: no release file, web UI configured on 8443 and listening on one address, ha-sync passive standby via a shim
mkdir -p "$W/full/etc/patronus" "$W/full/proc/net" "$W/full/etc/ssh/sshd_config.d"
printf '[web]\nlisten_addr = "0.0.0.0"\nlisten_port = 8443\n' > "$W/full/etc/patronus/patronus.toml"
printf 'Port 2222\n' > "$W/full/etc/ssh/sshd_config.d/50.conf"
# 192.0.2.9:8443 (0x090200C0:0x20FB), 192.0.2.9:2222 (0x08AE)
printf '  sl\n   0: 090200C0:20FB 00000000:0000 0A\n   1: 090200C0:08AE 00000000:0000 0A\n' > "$W/full/proc/net/tcp"
cat > "$W/bin/patronus" <<'S'
#!/bin/sh
case "$*" in --version) echo "patronus 9.9.9";; "ha-sync status") printf 'standby:      passive\npush (source): off\naccept (target): on\npeer url:     https://192.0.2.1\npeer pin:     sha256//SECRETISH\napi key set:  true\n';; *) exit 1;; esac
S
chmod +x "$W/bin/patronus"
cat > "$W/bin/id" <<'S'
#!/bin/sh
echo 0
S
chmod +x "$W/bin/id"
out=$(PATH="$W/bin:$PATH" PATRONUS_MOTD_ROOT=$W/full PATRONUS_MOTD_IP=/dev/null sh "$M" motd)
has "full: tier"               "$out" "Patronus full tier"
has "full: package version"    "$out" "Version : package patronus 9.9.9"
has "full: router role"        "$out" "Role    : router"
has "full: HA passive standby" "$out" "HA      : passive standby"
lacks "full: no pin/key material printed" "$out" "SECRETISH"
has "full: URL on the address it listens on, with the real port" "$out" "https://192.0.2.9:8443"
# standard tier (release file from ci/buildinfo.sh, no BUILD key): the Version line names the package version, channel, commit, build time
mkdir -p "$W/std/etc"
printf 'PATRONUS_TIER=standard\nPATRONUS_VERSION=0.2.1\nPATRONUS_CHANNEL=daily\nPATRONUS_COMMIT=abcdef0123456789\nPATRONUS_BUILD_TIME="2026-12-25 06:00 PST"\n' > "$W/std/etc/patronus-release"
sout=$(PATRONUS_MOTD_ROOT=$W/std PATRONUS_MOTD_IP=/dev/null sh "$M" motd)
has "standard: tier from the release file" "$sout" "Patronus standard tier"
has "standard: version line from the release file" "$sout" "Version : package patronus 0.2.1 daily (abcdef01), built 2026-12-25 06:00 PST"
lacks "standard: never 'build unknown'" "$sout" "build unknown"
has "full: non-default ssh port" "$out" "port 2222"
printf 'standby:      off\npush (source): on\naccept (target): off\npeer url:     https://192.0.2.9\n' > "$W/ha.txt"
cat > "$W/bin/patronus" <<'S'
#!/bin/sh
case "$*" in "ha-sync status") cat "$HAFILE";; --version) echo "patronus 9.9.9";; *) exit 1;; esac
S
out=$(HAFILE=$W/ha.txt PATH="$W/bin:$PATH" PATRONUS_MOTD_ROOT=$W/full PATRONUS_MOTD_IP=/dev/null sh "$M" motd)
has "full: HA primary names the peer" "$out" "HA      : primary, pushes configuration to 192.0.2.9"

# boot, full tier: baselayout's /etc/issue is rewritten in place, a stale static motd is emptied
mkdir -p "$W/b/etc" "$W/b/run"; echo 'old static  Web UI : https://<this-ip>:8443' > "$W/b/etc/motd"; echo '\n (\s \m \r) \t' > "$W/b/etc/issue"
PATRONUS_MOTD_ROOT=$W/b sh "$M" boot
[ ! -L "$W/b/etc/issue" ] && ok "boot (full): /etc/issue stays a regular file" || no "boot (full): issue became a link"
[ ! -s "$W/b/etc/motd" ] && ok "boot: static motd emptied" || no "boot: motd not emptied"
# the installer deletes the live medium's motd from the target: boot leaves an installed system an EMPTY /etc/motd, never a missing one
mkdir -p "$W/n/etc" "$W/n/run"; echo '\n' > "$W/n/etc/issue"
PATRONUS_MOTD_ROOT=$W/n sh "$M" boot
[ -f "$W/n/etc/motd" ] && [ ! -s "$W/n/etc/motd" ] && ok "boot: a missing motd becomes an empty file" || no "boot: missing motd not created"
has "boot (full): issue text" "$(cat "$W/b/etc/issue")" "Patronus full tier"
has "boot: issue keeps agetty escapes" "$(cat "$W/b/etc/issue")" '\n  \l'
has "boot: issue carries the notice" "$(cat "$W/b/etc/issue")" "$BANNER"
lacks "boot: old template gone" "$(cat "$W/b/etc/issue")" '\s \m \r'
# boot on the live installer medium: its own static motd stays (the live session marks itself with /run/live-installer/mode)
mkdir -p "$W/l/etc" "$W/l/run/live-installer"; echo live > "$W/l/run/live-installer/mode"; echo 'Install to disk : live-installer' > "$W/l/etc/motd"; echo '\n' > "$W/l/etc/issue"
PATRONUS_MOTD_ROOT=$W/l sh "$M" boot
has "boot (live medium): the live motd is kept" "$(cat "$W/l/etc/motd")" "live-installer"
has "boot (live medium): issue still written" "$(cat "$W/l/etc/issue")" "Patronus full tier"
# the live-installer service may not have written the mode file yet when this runs: rd.live.image on the command line marks the medium too
mkdir -p "$W/c/etc" "$W/c/proc"; echo 'BOOT_IMAGE=/boot/vmlinuz rd.live.image quiet' > "$W/c/proc/cmdline"; echo 'Install to disk : live-installer' > "$W/c/etc/motd"; echo '\n' > "$W/c/etc/issue"
PATRONUS_MOTD_ROOT=$W/c sh "$M" boot
has "boot (live medium, no mode file yet): the live motd is kept" "$(cat "$W/c/etc/motd")" "live-installer"
# boot, embedded: /etc/issue is the image's symlink, the runtime copy is written
mkdir -p "$W/e/etc" "$W/e/run"; ln -s /run/patronus/issue "$W/e/etc/issue"; : > "$W/e/etc/motd"
PATRONUS_MOTD_ROOT=$W/e sh "$M" boot
[ "$(readlink "$W/e/etc/issue")" = /run/patronus/issue ] && has "boot (embedded): runtime issue written" "$(cat "$W/e/run/patronus/issue")" "Patronus full tier" || no "boot (embedded): issue link/runtime copy"
echo "motd tests: $pass passed, $failn failed"
[ "$failn" = 0 ]
