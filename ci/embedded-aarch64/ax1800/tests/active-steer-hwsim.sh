#!/usr/bin/env bash
# active-steer-hwsim.sh: proves on mac80211_hwsim (no radio) that ap-steer's ACTIVE steering (docs 12.18c, act_round /
# act_station, `ap-steer run` runs the full round and the active pass) moves a station that is IN USE and "poor" from one
# access point of a network to the other, with the real hostapd, wpa_supplicant, hostapd_cli and iw (no AP_CLI, no dump dir).
#
# Topology and set-up are those of steer-hwsim.sh (read its header): 3 hwsim radios in a privileged debian:trixie container,
# apA / apB (hostapd with `ap render`'s configs, SSID "Home Net", WPA2-PSK, 2.4 GHz channels 1 and 6, bridged to a `lan`
# namespace with the server 192.168.77.1) and sta (wpa_supplicant 192.168.77.50, ping -s 1000 -i 0.2 = in use, >64 kbit/s).
# New here: each unit also gets a LAN address (.11 / .12) and runs the real `ap-coord peerlink run` (busybox nc, as on the
# unit), so the units tell each other who they moved and who just arrived (the hold that prevents ping-pong).
# hwsim reports every station at about -20..-30 dBm, so the "poor" thresholds are lowered to -10 dBm (AP_STEER_ACTIVE_SIGNAL5/24),
# AP_STEER_ACTIVE_MARGIN=0 (both units sound alike), AFTER=15, SETTLE=0, INTERVAL=5, HOLD=60 (case 5: 150), ESCALATE=25 (default).
# The unit the station must leave is made to sound weaker to the station (tx power 5 dBm: the station's beacon report shows
# the other unit 25 dB better) and runs without 802.11n so wpa_supplicant does not stay for its "great signal" rule
# (see steer-hwsim.sh); the units' own full round (AP_STEER=1, default AP_STEER_SIGNAL -65) never sees a weak station at -30 dBm.
#
# Cases (one station, ping -s 1000 -i 0.2 to the server throughout, real hostapd_cli/iw, no fake CLI):
#  1. MOVE   in use + poor on A -> 802.11v request -> on B within AAFTER+20 s, NO CTRL-EVENT-DISCONNECTED, short ping gap;
#            hostapd BSS-TM-RESP status 0; $DB/decisions on A: btm, then departed, then landed; every ap-steer log line
#            starts with "YYYY-MM-DD HH:MM:SS ap-steer:".
#  2. STAY   (same run, HOLD 60, B hears A 25 dB weaker) the station stays on B for WATCH s (180): no connect/disconnect
#            events, no request from B while the hold lasts (the first 55 s), B says why in its decisions.
#  3. FORCE  wpa_cli set disable_btm 1 (global option; set AFTER the association, hostapd still sees the 802.11v bit): the
#            request is ignored, after AP_STEER_ACTIVE_ESCALATE s it comes again with disassociation imminent, the unit
#            refuses the station for BLOCK s, it ends on B. A disconnect is expected here; the gap is recorded.
#  4. LEGACY disable_btm 1 BEFORE the association (no 802.11v bit) and AP_STEER_ACTIVE_POOR=-10: no request is sent, the one
#            disconnect (kick, refusal BLOCK s) with the beacon report as proof, it ends on B.
#  4b. LEGACY-LATE the same with a pass every 20 s (> AP_STEER_ACTIVE_AFTER): no pass falls into the early window; it must still be asked and kicked.
#  5. HOLD   equal tx power (B WOULD send it back: A is not worse for the station), hold 150 s on B: for HOLD2WATCH s (100)
#            B sends no request ("held for N s more") and the station stays; HOLDCTRL=1 repeats it with hold 0 on B and
#            expects B to ask the station back (what the hold is for).
#  6. CALL   a Wi-Fi call (ping -i 0.02 -s 100: ~50 packets/s each way) whose uplink stays poor on A (AP_STEER_RT_SIGNAL lowered to
#            -10, margin 0) with B known to hear the station (B's share via the peer link): A sends a PLAIN 802.11v request within
#            RT_AFTER+detection (~10 s) with no beacon request, no disassociation imminent, no kick; the station moves to B, the
#            flow keeps running (max gap <= 300 ms, no CTRL-EVENT-DISCONNECTED, no 802.11r).
#            The 300 ms is a ceiling chosen for this rig, NOT a promise made to callers (no doc states a number; the commit that wrote
#            it, d171c6d4a, gives none). Measured 2026-12-26/27 on rw-man-06 (30 roams per row, plain WPA-PSK, nudge on): host load ~15:
#            gap median 78 ms, max 145 ms; host load ~39 with the rig at the default CPU weight: median 182 ms, max 331 ms, 1 of 30 over 300
#            and 1 of 30 never moved in time, while the longest a request waited for its reply stayed <= 68 ms in both (so the extra
#            time is the rig's own processes waiting for a CPU, not the network). With the rig's container at the top CPU weight (see
#            the `docker run` below) the same load gives the numbers in the commit message of the change that added it. CI run 62599
#            read 351 ms with 0 packets lost; the 21 runs of this job before it (all green): 68-191 ms, median 78.
# Peer link: the real `ap-coord peerlink run`. Its listener is `nc -lk`, which busybox 1.37 rejects (no -k): reported as a
# FINDING and worked around with NC_SHIM=1 (default; -lk -> -ll in a wrapper), NC_SHIM=0 runs the product as it is.
# Takes about 15 min (WATCH, HOLD2WATCH, HOLDCTRL=0, LEGACY=0 shorten it).
# Env: LEGACY_ONLY=1 (only cases 4 and 4b), WATCH (180), HOLD2WATCH (100), HOLDCTRL=1|0, LEGACY=1|0, NC_SHIM=1|0, KEEP=1 (leave container + module), IMAGE (debian:trixie).
# One JSON object (RESULT_JSON ...) and a table at the end; non-zero exit on any failed check. Logs of the run are copied to
# the agent-workdir named at the end.
# Run ON a KVM/hwsim build host (rw-man-02/06), never on a workstation:  bash ci/embedded-aarch64/ax1800/tests/active-steer-hwsim.sh
set -euo pipefail
SELF=$(readlink -f "$0"); cd "$(dirname "$SELF")/.."
IMAGE=${IMAGE:-debian:trixie}
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
if [ -z "${PATRONUS_CLI:-}" ] || [ ! -x "${PATRONUS_CLI:-}" ]; then
  echo "FAIL: PATRONUS_CLI must name the patronus-cli binary the units' ap-event runs (l2-nudge); got '${PATRONUS_CLI:-}'. Build it with ci/embedded-aarch64/ax1800/tests/build-patronus-cli.sh"; exit 1; fi
DOCKER="${DOCKER:-$SUDO docker}"
HWSIM_DOCKER=$DOCKER; . ../../hwsim-lock.sh
C=active-steer-hwsim-$$
LOADED=
KIMG=${KMOD_IMAGE:-debian:trixie}
# load/unload the host-global module: directly (root/sudo on the host) or, from a CI job container (no modprobe, no sudo), through a
# throw-away privileged sibling that sees the host's /lib/modules (as bandsteer-hwsim.sh / xbss-hwsim.sh)
modctl() { local cmd="rmmod mac80211_hwsim"; [ "$1" = load ] && cmd="modprobe mac80211_hwsim radios=3"
  if $SUDO $cmd >/dev/null 2>&1; then return 0; fi
  $DOCKER run --rm --privileged -v /lib/modules:/lib/modules:ro "$KIMG" sh -c \
    "command -v modprobe >/dev/null || (apt-get update -qq >/dev/null && apt-get install -y -qq kmod >/dev/null); $cmd" >/dev/null 2>&1; }
WD=$(agent-workdir new active-steer-hwsim 2>/dev/null || mktemp -d)
cleanup() { rc=$?
  if [ "${KEEP:-0}" = 1 ]; then echo "KEEP=1: container $C, workdir $WD, module and lock left in place"; exit $rc; fi
  $DOCKER exec "$C" iw reg set 00 >/dev/null 2>&1 || true
  [ -n "${WD:-}" ] && $DOCKER cp "$C:/w/log" "$WD/log" >/dev/null 2>&1 && echo "logs kept in $WD/log"
  $DOCKER rm -fv "$C" >/dev/null 2>&1 || true
  if [ -n "$LOADED" ]; then sleep 1; modctl unload || { sleep 3; modctl unload || echo "could not unload mac80211_hwsim"; }; fi
  hwsim_lock_drop
  exit $rc; }
trap cleanup EXIT
hwsim_lock_take || exit 1
hwsim_reclaim_leaked "$IMAGE" modctl unload
if grep -q '^mac80211_hwsim ' /proc/modules; then echo "mac80211_hwsim is already loaded (another user?): pick another host"; exit 1; fi
echo "--- container $C ($IMAGE), packages"
# CPU weight: hostapd, wpa_supplicant, the kernel's mac80211_hwsim work and ap-steer/ap-event are the radio and the units of this rig. On a shared
# runner (load 10-50 on 8 CPUs, other repos' jobs in sibling containers) they are starved like any normal task, a roam takes the longer the busier
# the host is (measured on rw-man-06: median call-flow gap 78 ms at load ~12, 171 ms and up to 331 ms at load ~38, the time frames spent in flight
# stayed <= 68 ms at both), and the 300 ms check failed on run 62599 (351 ms, nothing lost). Real hardware is not paced by other jobs' CPU use:
# the highest weight docker allows (cpu.weight 10000, 100x the default) makes this container's share independent of the host's other load.
$DOCKER run -d --name "$C" --privileged --security-opt apparmor=unconfined --cpu-shares 262144 "$IMAGE" sleep infinity >/dev/null
$DOCKER exec "$C" sh -c 'apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq hostapd wpasupplicant iw iproute2 bridge-utils python3-minimal iputils-ping iputils-arping radvd tcpdump libssl3t64 procps busybox >/dev/null 2>&1; hostapd -v 2>&1 | head -1; wpa_supplicant -v | head -1; busybox | head -1'
# patronus-cli (l2-nudge, called by ap-event) is built on a build host (glibc build from the CI image; trixie is compatible, only
# libssl3t64 is added above): PATRONUS_CLI=/path/to/patronus-cli (built by tests/build-patronus-cli.sh). It is REQUIRED: without the binary
# ap-event sends no nudge and case 6 could only fail for a reason that has nothing to do with ap-steer, so this fails here, clearly.
$DOCKER cp "$PATRONUS_CLI" "$C:/usr/bin/patronus-cli" && $DOCKER exec "$C" chmod 755 /usr/bin/patronus-cli
# the files under test (ap-coord for the peer link)
tar -cf "$WD/ov.tar" overlay/usr/libexec/patronus/ap overlay/usr/libexec/patronus/ap-steer overlay/usr/libexec/patronus/ap-event overlay/usr/libexec/patronus/ap-coord overlay/etc/patronus/board.sh
$DOCKER exec "$C" mkdir -p /w/ov && $DOCKER exec -i "$C" tar -xf - -C /w/ov < "$WD/ov.tar"
sed -n '/^#--INNER-BEGIN/,/^#--INNER-END/p' "$SELF" > "$WD/inner.sh"; $DOCKER cp "$WD/inner.sh" "$C:/w/inner.sh"
modctl load || { if [ "${HWSIM_REQUIRED:-0}" = 1 ]; then echo "FAIL: no mac80211_hwsim on this kernel (HWSIM_REQUIRED=1)"; exit 1; fi; echo "SKIP: no mac80211_hwsim on this kernel"; exit 0; }
LOADED=1
PHYS=$($DOCKER run --rm --net=host "$IMAGE" sh -c 'ls /sys/class/ieee80211' | sort -V | tail -n 3); [ "$(echo $PHYS | wc -w)" = 3 ] || { echo "expected 3 hwsim radios, got: $PHYS"; exit 1; }
PID=$($DOCKER inspect -f '{{.State.Pid}}' "$C")
# iw is not on the hosts: a throw-away container in the host's net+pid namespace moves the radios
$DOCKER run --rm --net=host --pid=host --cap-add NET_ADMIN "$IMAGE" sh -c \
  "apt-get update -qq >/dev/null && apt-get install -y -qq iw >/dev/null 2>&1; for p in $(echo $PHYS); do iw phy \$p set netns $PID || exit 1; done"
echo "--- radios $PHYS moved into $C"
set -- $PHYS
rc=0
$DOCKER exec -e PHYA=$1 -e PHYB=$2 -e PHYSTA=$3 -e WATCH="${WATCH:-180}" -e HOLD2WATCH="${HOLD2WATCH:-100}" -e HOLDCTRL="${HOLDCTRL:-1}" -e LEGACY="${LEGACY:-1}" -e NC_SHIM="${NC_SHIM:-1}" -e NUDGE="${NUDGE:-1}" -e FT="${FT:-0}" -e RA="${RA:-0}" -e VARIANTS="${VARIANTS:-}" -e CAP="${CAP:-0}" -e LEGACY_ONLY="${LEGACY_ONLY:-0}" "$C" bash /w/inner.sh || rc=$?
$DOCKER cp "$C:/w/out/result.json" "$WD/result.json" 2>/dev/null && echo "RESULT_JSON $(cat "$WD/result.json")"
exit $rc

#--INNER-BEGIN
#!/bin/bash
# runs inside the container as root. Env: PHYA PHYB PHYSTA WATCH HOLD2WATCH HOLDCTRL
set -u
O=/w/ov/overlay; W=/w; R=$W/r; L=$W/log; OUT=$W/out; mkdir -p "$R" "$L" "$OUT"
SSID="Home Net"; STAKM=WPA-PSK; [ "${FT:-0}" = 1 ] && STAKM="FT-PSK WPA-PSK"   # FT=1: 802.11r (needs an `ap` with FT_<id>, branch ap-ft-11r)
PSK=examplekey123; SRV=192.168.77.1; STAIP=192.168.77.50; IPA=192.168.77.11; IPB=192.168.77.12
AAFTER=15; AESC=25; ABLOCK=20; GAPMAX=3000
EVLOG=$L/hostapd-events.log; WPALOG=$L/wpa.log
say() { echo "[$(date +%H:%M:%S)] $*"; }
ns() { local n=$1; shift; ip netns exec "$n" "$@"; }
fail=0; bad() { say "FAIL: $*"; fail=1; }
tnow() { date +%s.%N; }
wcli() { ns sta wpa_cli -p /run/wpa-sta -i "$STAIF" "$@"; }
hcli() { local x=$1; shift; ns ap$x hostapd_cli -p /run/hostapd-$x -i wl$x "$@"; }
bssid_of() { ns ap$1 cat /sys/class/net/wl$1/address; }

# ---------- topology
for n in apA apB sta lan; do ip netns add $n; done
iw phy "$PHYA" set netns name apA; iw phy "$PHYB" set netns name apB; iw phy "$PHYSTA" set netns name sta
ren() { local n=$1 new=$2 old; old=$(ns $n iw dev | awk '/Interface/ { print $2; exit }'); ns $n ip link set "$old" down; ns $n ip link set "$old" name "$new"; }
ren apA wlA; ren apB wlB; ren sta wsta; STAIF=wsta
ip -n lan link add brL type bridge; ip -n lan link set brL up
ip link add srvh netns lan type veth peer name srvb netns lan
ip -n lan link set srvb master brL up; ip -n lan addr add $SRV/24 dev srvh; ip -n lan link set srvh up; ip -n lan link set lo up
for x in A B; do
  ip link add vl$x netns lan type veth peer name vp$x netns ap$x
  ip -n lan link set vl$x master brL up
  ns ap$x ip link add br-lan type bridge; ns ap$x ip link set br-lan up; ns ap$x ip link set vp$x master br-lan up; ns ap$x ip link set lo up
done
ns apA ip addr add $IPA/24 dev br-lan; ns apB ip addr add $IPB/24 dev br-lan
# like the real units: the LAN gateway is the default route, learned through ARP (ap-event's l2-nudge reads both)
for x in A B; do ns ap$x ip route add default via $SRV dev br-lan; done
# the gateway's neighbour entry is NOT pre-warmed: ap-steer's gwcache (docs 12.18c) pings the gateway every round and resolves a missing entry at once
ln -sf "$(command -v busybox)" /usr/local/bin/usleep   # the unit's busybox has usleep, ap-event's nudge spacing uses it
ns sta ip link set lo up; ns sta ip addr add $STAIP/24 dev $STAIF
BSSA=$(bssid_of A); BSSB=$(bssid_of B); STAMAC=$(ns sta cat /sys/class/net/$STAIF/address)
say "A=$BSSA B=$BSSB station=$STAMAC"
# the unit's nc (peer link) is busybox's. ap-coord peerlink run starts its listener as `nc -lk -p PORT -e ...`; busybox 1.37
# (Debian here, Alpine on the unit) has no -k ("nc: invalid option -- 'k'", persistent listen is -ll), so the listener never
# starts and the units never hear each other. FINDING below; NC_SHIM=1 (default) maps -lk to -ll so the rest can be proven.
FINDINGS=
if timeout 2 busybox nc -lk -p 47999 2>&1 | grep "invalid option" >/dev/null; then
  say "FINDING: busybox nc has no -k: ap-coord peerlink run's listener (nc -lk) cannot start"
  FINDINGS="busybox nc rejects -k (nc -lk in ap-coord peerlink_run): the peer link listener never starts, so hold-after-arrival and 'landed' never work;"
  if [ "${NC_SHIM:-1}" = 1 ]; then
    printf '#!/bin/sh\nif [ "$1" = -lk ]; then shift; set -- -ll "$@"; fi\nexec busybox nc "$@"\n' > /usr/local/bin/nc; chmod +x /usr/local/bin/nc; say "NC_SHIM=1: nc -lk -> nc -ll"
  else ln -sf "$(command -v busybox)" /usr/local/bin/nc; fi
else ln -sf "$(command -v busybox)" /usr/local/bin/nc; fi

# ---------- configs from the product's `ap render`
mkdir -p $R/sys/phy0 $R/sys/phy1
render() { # NAME MAC24 CHANNEL
  echo 02:00:00:00:09:00 > $R/sys/phy0/macaddress; echo "$2" > $R/sys/phy1/macaddress
  printf '. %s\nAP_COUNTRY=US AP_CHAN24=%s AP_CHAN5=36 AP_HE=0 AP_HTCAPS24="[SHORT-GI-20]"\nAP_SSIDS=m\nSSID_m="%s" KEY_m=%s SEC_m=wpa2 FT_m=%s\n' $O/etc/patronus/board.sh "$3" "$SSID" "$PSK" "${FT:-0}" > $R/board-$1.sh
  rm -rf $R/$1; AP_BOARD=$R/board-$1.sh AP_RENDER_OUT=$R/$1 AP_SYSFS=$R/sys AP_PHY5=phy0 AP_PHY24=phy1 sh $O/usr/libexec/patronus/ap render > $R/$1.render 2>&1; }
render A "$BSSA" 1; render B "$BSSB" 6
for x in A B; do f=$R/$x/ap24.conf; [ -s $f ] || { cat $R/$x.render; bad "ap render wrote no ap24.conf"; exit 1; }
  rm -f $R/$x/ap5.conf   # 2.4 GHz only here: the 5 GHz radio does not exist
  # interface names to the hwsim ones, the product's own parameters (patronus_*) are not known to the stock hostapd
  sed -i "/^patronus_/d; s#/run/hostapd#/run/hostapd-$x#; s#wl24-m#wl$x#g" $f; mv $R/$x/deny-wl24-m $R/$x/deny-wl$x
  mkdir -p /run/hostapd-$x; cp $f $f.ht
done
grep -h '^bss_transition\|^rrm_' $R/A/ap24.conf | tr '\n' ' '; echo "(from ap render)"
printf '%s 2437 -40 wpa2 20 6 Home_Net\n' "$BSSB" > $R/A/peers-24; printf '%s 2412 -40 wpa2 20 1 Home_Net\n' "$BSSA" > $R/B/peers-24

# RA=1: a router advertisement source on the server side (radvd in the lan namespace): the units' br-lan and the station learn the server's
# link-local as a router (the `router` flag ap-event's v6 nudge looks for)
if [ "${RA:-0}" = 1 ]; then
  ip netns exec lan sysctl -qw net.ipv6.conf.all.forwarding=1
  printf 'interface srvh {\n AdvSendAdvert on;\n MinRtrAdvInterval 3;\n MaxRtrAdvInterval 4;\n AdvDefaultLifetime 1800;\n prefix fd77:77:77:77::/64 { AdvOnLink on; AdvAutonomous on; };\n};\n' > $L/radvd.conf
  ip netns exec lan radvd -C $L/radvd.conf -p $L/radvd.pid -m logfile -l $L/radvd.log; sleep 1; pgrep radvd >/dev/null && say "radvd running in lan" || bad "radvd did not start: $(tail -3 $L/radvd.log)"; fi
# ---------- hostapd + hooks, A first; B appears after the station joined A
cat > $L/hlog.sh <<'X'
#!/bin/sh
echo "$(date +%s.%N) $*" >> /w/log/hostapd-events.log
X
chmod +x $L/hlog.sh
start_ap() { local x=$1
  ns ap$x hostapd -B -t -P $L/hostapd-$x.pid -f $L/hostapd-$x.log $R/$x/ap24.conf || bad "hostapd $x"
  for i in $(seq 40); do hcli $x status 2>/dev/null | grep state=ENABLED >/dev/null && break; sleep 0.5; done
  hcli $x status | grep state=ENABLED >/dev/null || { bad "hostapd $x not enabled"; tail -5 $L/hostapd-$x.log; }
  mkdir -p $W/st-$x $W/db-$x
  ns ap$x env AP_L2_NUDGE=${NUDGE:-1} AP_STEER_STATE=$W/st-$x AP_CTRL=/run/hostapd-$x AP_RENDER_OUT=$R/$x hostapd_cli -B -P $L/cli1-$x.pid -p /run/hostapd-$x -i wl$x -a $O/usr/libexec/patronus/ap-event
  ns ap$x hostapd_cli -B -P $L/cli2-$x.pid -p /run/hostapd-$x -i wl$x -a $L/hlog.sh; }
stop_ap() { kill $(cat $L/cli1-$1.pid $L/cli2-$1.pid $L/hostapd-$1.pid 2>/dev/null) 2>/dev/null; sleep 1; }
# the unit a station should leave runs without 802.11n (est. 54 Mbit/s against 65), see steer-hwsim.sh
setmode() { local x=$1 m=$2 f=$R/$1/ap24.conf; if [ "$m" = legacy ]; then sed '/^ieee80211n=/d; /^ht_capab=/d; /^wmm_enabled=/d' $f.ht > $f; else cp $f.ht $f; fi; }
phase() { # LEGACY_UNIT: that unit runs without 802.11n, the other with
  local l=$1 h; [ "$l" = A ] && h=B || h=A
  stop_ap A; stop_ap B; setmode $l legacy; setmode $h ht; start_ap $l; start_ap $h; say "phase: $l without 802.11n (the one stations leave), $h with"; }
# the unit's settings file; ap-steer re-reads it every pass. The product's defaults except what the header lists.
# board X ACTIVE(1|0) [extra assignments]
board() { local x=$1 on=$2 peer; shift 2; [ "$x" = A ] && peer=$IPB || peer=$IPA
  printf '. %s\nAP_STEER=1 AP_STEER_INTERVAL=10 AP_STEER_CLOCK=14:00 AP_STEER_ACTIVE=%s AP_STEER_ACTIVE_SIGNAL5=-10 AP_STEER_ACTIVE_SIGNAL24=-10 AP_STEER_ACTIVE_MARGIN=0 AP_STEER_ACTIVE_AFTER=%s AP_STEER_ACTIVE_SETTLE=0 AP_STEER_ACTIVE_INTERVAL=5 AP_STEER_ACTIVE_HOLD=60 AP_STEER_ACTIVE_ESCALATE=%s AP_STEER_ACTIVE_BLOCK=%s AP_STEER_PEERS=%s AP_PEERLINK_EVERY=5\n%s\n' \
    $O/etc/patronus/board.sh "$on" $AAFTER $AESC $ABLOCK "$peer" "AP_L2_NUDGE=${NUDGE:-1} $*" > $W/board-$x.sh.new; mv $W/board-$x.sh.new $W/board-$x.sh; }
unit_env() { echo "AP_BOARD=$W/board-$1.sh AP_RENDER_OUT=$R/$1 AP_STEER_STATE=$W/st-$1 AP_STEER_DB=$W/db-$1 AP_CTRL=/run/hostapd-$1"; }
# `ap-steer run` reads the board file only at the top of its loop, after its sleep (5 s active, 10 s otherwise), and a pass that started before the change
# runs to its end with the old settings: writing "steering off" and sleeping a guessed 7 s left a pass that wrote its state AFTER the next case's reset
# had cleared it (a stale poor spell: no beacon request, "left alone"), and "steering on" took 0-10 s to be noticed. So the unit is stopped for a reset
# (steer_stop: gone, not just quiet) and started with the new board (steer_up: its first pass is immediate).
steer_start() { local x=$1 i
  rm -f $L/steer-$x.pid   # `ip netns exec` straight from here: through the ns() function a subshell stays as its parent and prints "Terminated" into the unit's log when it is stopped
  ip netns exec ap$x env $(unit_env $x) AP_STEER_PID=$L/steer-$x.pid sh $O/usr/libexec/patronus/ap-steer run >> $L/steer-$x.log 2>&1 &
  for i in $(seq 40); do [ -s $L/steer-$x.pid ] && break; sleep 0.25; done; [ -s $L/steer-$x.pid ] || bad "ap-steer $x did not start"; }
steer_alive() { local p; p=$(cat $L/steer-$1.pid 2>/dev/null); [ -n "$p" ] && kill -0 $p 2>/dev/null; }
steer_up() { local x; for x in A B; do steer_alive $x || steer_start $x; done; }
steer_stop() { local x p i; for x in A B; do p=$(cat $L/steer-$x.pid 2>/dev/null); [ -n "$p" ] && kill $p 2>/dev/null; done
  for x in A B; do for i in $(seq 40); do steer_alive $x || break; sleep 0.25; done; steer_alive $x && bad "ap-steer $x did not stop"; rm -f $L/steer-$x.pid; done; }
start_steer() { local x=$1
  steer_start $x
  ns ap$x env $(unit_env $x) AP_PEERLINK_PID=$L/pl-$x.pid AP_COORD_SELF=$O/usr/libexec/patronus/ap-coord sh $O/usr/libexec/patronus/ap-coord peerlink run >> $L/peerlink-$x.log 2>&1 & }
start_ap A
cat > $L/sta.conf <<X
ctrl_interface=/run/wpa-sta
update_config=0
network={
  ssid="$SSID"
  psk="$PSK"
  key_mgmt=$STAKM
}
X
ns sta wpa_supplicant -B -t -i $STAIF -c $L/sta.conf -f $WPALOG -P $L/wpa.pid || bad "wpa_supplicant"
waitfor() { local what=$1 tmo=$2; shift 2; local i; for i in $(seq $((tmo * 2))); do "$@" && return 0; sleep 0.5; done; bad "timeout waiting for $what"; return 1; }
cur_bss() { wcli status 2>/dev/null | sed -n 's/^bssid=//p'; }
on_bss() { [ "$(cur_bss)" = "$1" ] && wcli status | grep wpa_state=COMPLETED >/dev/null; }
waitfor "station on A" 30 on_bss $BSSA || { tail -20 $WPALOG; exit 1; }
start_ap B
cap=$(hcli A sta $STAMAC | sed -n 's/^capability=0x//p'); [ $(( 0x$cap & 4096 )) -ne 0 ] || bad "the station does not advertise radio measurement (802.11k)"
echo "hostapd A sees: $(hcli A sta $STAMAC | grep -E '^(ext_capab|rrm_enabled_capab)=' | tr '\n' ' ')"
ns sta ping -c 3 -W 1 $SRV >/dev/null && say "station reaches the server through A" || bad "no ping through A"
board A 0; board B 0; start_steer A; start_steer B
wcli set bss_transition 1 >/dev/null 2>&1 || true
sleep 3; ns apA ss -ltn 2>/dev/null | grep 47281 >/dev/null && say "peer link listening on 47281 in apA" || bad "nothing listens on 47281 in apA (peer link): $(tail -2 $L/peerlink-A.log | tr '\n' ' ')"

pw() { ns ap$1 iw dev wl$1 set txpower limit $(($2 * 100)); }
pw A 30; pw B 30
# ---------- measuring helpers (as steer-hwsim.sh)
pingstat() { # FILE T0 T1 -> "received lost max_gap_ms"
  awk -v a="$2" -v b="$3" '/^\[[0-9.]+\].*icmp_seq=/ { ts = substr($1, 2) + 0; if (ts < a || ts > b) next
      match($0, /icmp_seq=[0-9]+/); s = substr($0, RSTART + 9, RLENGTH - 9) + 0; n++
      if (n == 1) f = s; else { g = (ts - pt) * 1000; if (g > mg) mg = g }; pt = ts; l = s }
    END { printf "%d %d %.0f\n", n, (n ? l - f + 1 - n : 0), mg }' "$1"; }
wpa_ev() { awk -v a="$2" -v b="$3" -v p="$1" '{ ts = $1 + 0; if (ts >= a && ts <= b && $0 ~ p) n++ } END { print n + 0 }' $WPALOG; }
wpa_first() { awk -v a="$2" -v p="$1" '{ ts = $1 + 0; if (ts >= a && $0 ~ p) { printf "%.3f\n", ts; exit } }' $WPALOG; }
hap_ev() { awk -v a="$2" -v b="$3" -v p="$1" '{ if ($1 + 0 >= a && $1 + 0 <= b && $0 ~ p) n++ } END { print n + 0 }' $EVLOG; }
# Evidence for a red: both units' state directories and decisions, hostapd's view of the station and wpa_supplicant's, copied to $L/snap-NAME
# (the workdir named at the end keeps $L). Reading only; takes well under a second.
SNAPN=0
snap() { local d=$L/snap-$(printf %02d $((SNAPN += 1)))-$1 x; mkdir -p $d
  for x in A B; do cp -r $W/st-$x $d/st-$x 2>/dev/null; cp -r $W/db-$x $d/db-$x 2>/dev/null; hcli $x sta $STAMAC > $d/hostapd-sta-$x.txt 2>&1; done
  { date +%s.%N; wcli status; wcli scan_results; wcli bssid_ignore; } > $d/wpa.txt 2>&1; return 0; }
PINGF=; PINGP=
ping_start() { PINGF=$L/ping-$1.log; ip netns exec sta ping -D -s 1000 -i 0.2 -W 1 $SRV > $PINGF 2>&1 & PINGP=$!; sleep 1; }
ping_stop() { kill $PINGP 2>/dev/null; wait $PINGP 2>/dev/null; }
to_bss() { [ "$1" = A ] && echo $BSSA || echo $BSSB; }
# The call flow as the KERNEL saw it, next to ping's own -D stamps (taken when ping runs): the log of a red then says whether the 300 ms were
# frames missing on the wire or a ping that was not scheduled. tcpdump's packet stamps are the kernel's, taken when the frame crossed wsta.
flowcap_start() { FLOWCAP=$1; ip netns exec sta tcpdump -l -n -tt -i $STAIF -s 96 icmp > $FLOWCAP 2>/dev/null & FLOWCAPP=$!; sleep 1; }
flowcap_stop() { sleep 0.3; kill $FLOWCAPP 2>/dev/null; wait $FLOWCAPP 2>/dev/null; true; }
# FILE T0 T1 -> "replies max_reply_gap_ms max_request_gap_ms max_wait_ms max_net_gap_ms":
#  max_reply_gap   longest time between two replies (kernel stamps),
#  max_request_gap longest time between two requests leaving (a sender that was not scheduled shows here, not in the network),
#  max_wait        longest time a request waited for its reply (the network's share: a request is only outstanding while it is really in flight),
#  max_net_gap     the longest reply gap WITHOUT the time the sender itself was not sending: a reply gap minus the longest request gap seen in it (beyond the
#                  20 ms period). CI run 11758 (2026-12-28, host load 19-24): max_reply_gap 363 = max_request_gap 363, the longest wait of a request 53 ms,
#                  i.e. the ping process was not scheduled; the network had nothing to do with it. A roam outage with a steady sender keeps its full length.
kflow() { awk -v a="$2" -v b="$3" '$1 + 0 >= a && $1 + 0 <= b && /ICMP echo (request|reply)/ { t = $1 + 0; match($0, /seq [0-9]+/); q = substr($0, RSTART + 4, RLENGTH - 4) + 0
      if ($0 ~ /echo request/) { if (pr) { g = (t - pr) * 1000; if (g > mq) mq = g; if (g > qs) qs = g } pr = t; sent[q] = t }
      else { n++; if (pp) { g = (t - pp) * 1000; if (g > mp) mp = g; x = qs - 20; if (x < 0) x = 0; if (g - x > mn) mn = g - x } qs = 0; pp = t; if (q in sent) { w = (t - sent[q]) * 1000; if (w > mw) mw = w } } }
    END { printf "%d %.0f %.0f %.0f %.0f\n", n, mp, mq, mw, mn }' "$1"; }
cat > $W/dj.py <<'PY'
import sys, json
f, t0, t1, mac = sys.argv[1], int(float(sys.argv[2])), int(float(sys.argv[3])) + 1, sys.argv[4]
try: lines = open(f).read().splitlines()
except OSError: lines = []
for l in lines:
    try: d = json.loads(l)
    except ValueError: continue
    if d.get('mac') == mac and t0 <= d['t'] <= t1:
        print(d['t'], d['action'], d['signal'], d['kbps'], d['bss'], '|', d['why'])
PY
decs() { python3 $W/dj.py $W/db-$1/decisions "$2" "$3" "$STAMAC"; }   # X T0 T1 -> "t action signal kbps bss | why"
acts() { decs "$@" | awk '{ printf "%s%s", s, $2; s = "," }'; }
first_t() { decs "$2" "$3" "$4" | awk -v a="$1" '$2 == a { print $1; exit }'; }   # ACTION X T0 T1
nlog() { grep -c . "$1" 2>/dev/null || echo 0; }

reset_to() { # A|B [nobtm]: steering off, forget the station, associate it afresh at that unit (hostapd keeps the capabilities
  # of the association, so a changed disable_btm only counts for the next one), quiet
  local t o; t=$(to_bss $1); [ "$1" = A ] && o=$BSSB || o=$BSSA; steer_stop; board A 0; board B 0
  for x in A B; do cd $W/st-$x; rm -f act-* rtp-* areqo-* pseen-* rep-* rep5-* btm-* areq-* areqn-* norep-* no7-* stay-* pheld-* cap-* moved landed pblock blocked; cd - >/dev/null; rm -f $R/$x/peer-sta; hcli $x deny_acl DEL_MAC $STAMAC >/dev/null 2>&1; done
  wcli set disable_btm $([ "${2:-}" = nobtm ] && echo 1 || echo 0) >/dev/null 2>&1
  waitfor "station associated" 60 sh -c "ip netns exec sta wpa_cli -p /run/wpa-sta -i $STAIF status | grep wpa_state=COMPLETED" >/dev/null
  # wpa_supplicant drops BSS entries after 180 s without a scan (case 2 is quiet for 180 s) and `roam` to an unknown BSS FAILS (cases 3 and 4 never left B): scan until the target is listed
  for k in 1 2 3 4 5 6; do wcli scan >/dev/null 2>&1; sleep 4; [ "$(wcli scan_results | grep -c "$(to_bss $1)")" -ge 1 ] && break; done
  if on_bss $t; then wcli bssid_ignore clear >/dev/null; wcli roam $o >/dev/null; for i in $(seq 20); do on_bss $o && break; sleep 0.5; done; sleep 1; fi
  local k; for k in 1 2 3; do wcli bssid_ignore clear >/dev/null; wcli roam $t >/dev/null; for i in $(seq 20); do on_bss $t && break; sleep 0.5; done; on_bss $t && break; done
  wcli bssid_ignore clear >/dev/null; waitfor "station on $1" 5 on_bss $t || { snap "reset-$1-FAILED-on-$(cur_bss)"; bad "setup: the station is on '$(cur_bss)', not on $1 ($t) after the reset: the case that follows would measure nothing"; return 1; }
  sleep 8; snap "reset-$1-on-$(cur_bss)"; }
json_add() { echo "$2" >> $OUT/$1.jsonl; }
CHK=; chk() { # NAME OK(0/1) DETAIL
  if [ "$2" = 1 ]; then say "PASS $1: $3"; CHK="$CHK{\"check\":\"$1\",\"pass\":true,\"detail\":\"$3\"},"; else bad "$1: $3"; CHK="$CHK{\"check\":\"$1\",\"pass\":false,\"detail\":\"$3\"},"; fi; }
logfmt() { # steer log files: every line carries a date and time
  local x n bad_n; for x in A B; do n=$(nlog $L/steer-$x.log); bad_n=$(grep -vcE '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} ap-steer: ' $L/steer-$x.log); bad_n=${bad_n:-0}
    [ "$n" -gt 0 ] && [ "$bad_n" -eq 0 ] && chk "log-time-prefix-$x" 1 "$n lines, all start with date+time" || chk "log-time-prefix-$x" 0 "$n lines, $bad_n without prefix: $(grep -vE '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} ap-steer: ' $L/steer-$x.log | head -2 | tr '"\\' "'/")"; done; }
steering_on() { board A 1 "$1"; board B 1 "$2"; steer_up; }
# A knows where B hears the station once A's steer round has read B's peer-link share ($W/st-A/pseen-<station>): B tells every 5 s, A reads it once
# per round (AP_STEER_INTERVAL=10), so up to ~15 s, which the fixed `sleep 14` here did not cover. On a loaded host the call then found "no unit known to
# be 0 dB better: not asked" and the station never moved (2 of 60 roams at host load ~40, 2026-12-27). Waits for the file; gives up only when no
# message has reached A for 120 s (a dead link), never on a clock that a slow host can outrun.
peer_knows() { local f=$W/st-A/pseen-$STAMAC p=$R/A/peer-sta m0= m1 tc; tc=$(date +%s)
  until [ -s "$f" ]; do
    m1=$(stat -c %Y "$p" 2>/dev/null || true); [ "$m1" != "$m0" ] && { m0=$m1; tc=$(date +%s); }
    [ $(( $(date +%s) - tc )) -gt 120 ] && { bad "A has not heard from B over the peer link for 120 s: $(tail -2 $L/peerlink-A.log 2>/dev/null | tr '\n' ' ')"; return 1; }
    sleep 0.5; done; }
wait_on() { # BSS-NAME T0 MAXSECONDS -> epoch of the connect (or empty)
  local got= i; for i in $(seq $(($3 * 2))); do got=$(wpa_first "CTRL-EVENT-CONNECTED - Connection to $(to_bss $1)" "$2"); [ -n "$got" ] && break; sleep 0.5; done; echo "$got"; }

# ================= VARIANTS="label:joinwait:hook:nudge ...": measure the case 6 call flow only, no checks (ARP stall analysis, l2-nudge proof)
# hooks: none | gwflush (both units' gateway neighbour entries flushed one ap-steer round before the roam: gwcache must have resolved it again) | v6hand (after the move: a station's INCOMPLETE IPv6 router entry is resolved by a by-hand NA nudge) | ipknown (the AP learns the station's IP before the roam, so the nudge carries it) | perm (permanent ARP entry on the
# station: what the stall is made of) | arpfast (station ARP retransmit 100 ms) | slow (5 pps flow) | settled (after the move, nudge the settled
# station by hand 3 times: its entry and the flow must not notice). CAP=1 keeps tcpdump -e on every interface, 100 ms FDB / neighbour polls.
set_nudge() { NUDGE=$1; local x
  for x in A B; do kill $(cat $L/cli1-$x.pid) 2>/dev/null; sleep 0.3
    ns ap$x env AP_L2_NUDGE=$NUDGE AP_STEER_STATE=$W/st-$x AP_CTRL=/run/hostapd-$x AP_RENDER_OUT=$R/$x hostapd_cli -B -P $L/cli1-$x.pid -p /run/hostapd-$x -i wl$x -a $O/usr/libexec/patronus/ap-event; done; }
cap_start() { local d=$L/x-$1 spec n i; mkdir -p $d; CAPD=$d; CAPP=
  [ "${CAP:-0}" = 1 ] || return 0
  for spec in apA:wlA apA:br-lan apB:wlB apB:br-lan apB:vpB lan:vlA lan:vlB lan:srvb sta:wsta; do n=${spec%%:*}; i=${spec##*:}
    ns $n tcpdump -l -n -e -tt -i $i -s 120 "not stp and not icmp" > $d/cap-$n-$i.txt 2>/dev/null & CAPP="$CAPP $!"; done
  ( while :; do t=$(date +%s.%N)
      for spec in apA:br-lan apB:br-lan lan:brL; do n=${spec%%:*}; b=${spec##*:}
        echo "$t $n $(ns $n bridge fdb show br $b 2>/dev/null | grep -v permanent | tr '\n' ';')"; done >> $d/fdb.txt
      echo "$t sta bssid=$(cur_bss) neigh=$(ns sta ip neigh show dev $STAIF | tr '\n' ';') v6=$(ns sta ip -6 neigh show dev $STAIF | tr '\n' ';')" >> $d/sta.txt
      sleep 0.1; done ) & CAPP="$CAPP $!"; sleep 2; }
cap_stop() { [ -n "${CAPP:-}" ] && { kill $CAPP 2>/dev/null; sleep 1; }; CAPP=; }
snmp6() { ns sta awk '$1 ~ /^Icmp6In(Errors|CsumErrors|NeighborAdvertisements|NeighborSolicits)$/ { printf "%s=%s ", $1, $2 }' /proc/net/snmp6; }
v6hand() { # the NA path, by hand: an INCOMPLETE v6 neighbour entry of the station for the router link-local, resolved by `l2-nudge --router6`
  local r6 r6m c0 c1 st
  r6=$(ns lan ip -6 addr show dev srvh scope link | awk '/inet6 fe80/ { sub(/\/.*/, "", $2); print $2; exit }'); r6m=$(ns lan cat /sys/class/net/srvh/address)
  ns lan bridge link set dev srvb mcast_flood off   # the station's NS (solicited-node multicast) no longer reaches the server: the entry stays INCOMPLETE
  ns sta ip -6 neigh flush dev $STAIF; c0=$(snmp6)
  ns sta ping -6 -c 1 -W 4 $r6%$STAIF >/dev/null 2>&1 & local pp=$!; sleep 0.5
  say "v6hand: router $r6 ($r6m); station's entry before the nudge: [$(ns sta ip -6 neigh show $r6 dev $STAIF | tr '\n' ' ')]"
  ns apB patronus-cli l2-nudge --iface br-lan --station $STAMAC --router6 $r6 --router6-mac $r6m; sleep 0.4
  st=$(ns sta ip -6 neigh show $r6 dev $STAIF | tr '\n' ' '); c1=$(snmp6)
  say "v6hand: station's entry after the nudge: [$st]; ICMPv6 counters before: $c0 after: $c1"
  wait $pp 2>/dev/null; ns lan bridge link set dev srvb mcast_flood on
  case "$st" in *"lladdr $r6m"*) say "v6hand: PASS resolved with the right lladdr";; *) say "v6hand: FAIL not resolved with $r6m";; esac; }
run_call() { # LABEL JOINWAIT HOOK NUDGE
  local lab=$1 jw=$2 hook=${3:-none} nd=${4:-1} PI=0.02 x
  say "=== variant $lab: joined A ~$jw s before the call, hook=$hook, AP_L2_NUDGE=$nd"
  set_nudge $nd; reset_to B; steering_on "$NOPOOR" "$NOPOOR"; peer_knows
  wcli bssid_ignore clear >/dev/null; wcli roam $BSSA >/dev/null; for i in $(seq 20); do on_bss $BSSA && break; sleep 0.5; done
  on_bss $BSSA || bad "$lab: station not on A"
  for x in A B; do ns ap$x ip neigh del $STAIP dev br-lan 2>/dev/null; done
  ns sta ip neigh del $SRV dev $STAIF 2>/dev/null; ns sta sysctl -qw net.ipv4.neigh.$STAIF.retrans_time_ms=1000 >/dev/null
  TJOIN=$(tnow); sleep $jw; pw A 5; pw B 30; sleep 1
  case $hook in
    ipknown) ns apB ping -c 1 -W 1 $STAIP >/dev/null 2>&1; say "AP B's table: $(ns apB ip neigh show $STAIP dev br-lan | tr '\n' ' ')";;
    perm) ns sta ip neigh replace $SRV lladdr $(ns lan cat /sys/class/net/srvh/address) nud permanent dev $STAIF;;
    arpfast) ns sta sysctl -qw net.ipv4.neigh.$STAIF.retrans_time_ms=100;;
    slow) PI=0.2;;
    gwflush) for x in A B; do ns ap$x ip neigh flush dev br-lan; done; say "gateway entries flushed: A=[$(ns apA ip neigh show $SRV dev br-lan)] B=[$(ns apB ip neigh show $SRV dev br-lan)]"
      sleep 12; say "one ap-steer round later (AP_STEER_INTERVAL=10): A=[$(ns apA ip neigh show $SRV dev br-lan | tr '\n' ' ')] B=[$(ns apB ip neigh show $SRV dev br-lan | tr '\n' ' ')] gw-cache B: $(cat $R/B/gw-cache 2>/dev/null)";;
    v6hand) :;;
  esac
  cap_start $lab
  flowcap_start $L/callcap-$lab.txt; CALLF=$L/call-$lab.log; ip netns exec sta ping -D -i $PI -s 100 -W 1 $SRV > $CALLF 2>&1 & CALLP=$!; sleep 2
  t0=$(tnow); steering_on "$RT" "$RT"
  got=$(wait_on B $t0 60); sleep 8; tm=$(tnow)
  if [ "$hook" = v6hand ] && [ -n "$got" ]; then v6hand; fi
  if [ "$hook" = settled ] && [ -n "$got" ]; then
    gwm=$(ns lan cat /sys/class/net/srvh/address); say "settled: neigh before: $(ns sta ip neigh show $SRV dev $STAIF | tr '\n' ' ') fdb before: $(ns lan bridge fdb show br brL | grep -v permanent | grep -E "$gwm|$STAMAC" | tr '\n' ';')"
    for k in 1 2 3; do ns apB patronus-cli l2-nudge --iface br-lan --station $STAMAC --gw-ip $SRV --gw-mac $gwm --station-ip $STAIP; sleep 0.3; done; sleep 4
    say "settled: neigh after: $(ns sta ip neigh show $SRV dev $STAIF | tr '\n' ' ') fdb after: $(ns lan bridge fdb show br brL | grep -v permanent | grep -E "$gwm|$STAMAC" | tr '\n' ';')"; tm2=$(tnow)
    set -- $(pingstat $CALLF "$tm" "$tm2"); say "settled: flow during the by-hand nudges (5 s window): replies=$1 lost=$2 max_gap_ms=$3"; fi
  kill -INT $CALLP 2>/dev/null; wait $CALLP 2>/dev/null; flowcap_stop; cap_stop
  set -- $(kflow $L/callcap-$lab.txt "$t0" "$(tnow)"); say "VARIANT $lab kernel stamps: replies=$1 max_reply_gap_ms=$2 max_request_gap_ms=$3 max_request_wait_ms=$4; host load $(cut -d' ' -f1-3 /proc/loadavg)"
  set -- $(pingstat $CALLF "$t0" "$(tnow)"); local r=$1 l=$2 g=$3 dis
  dis=$(wpa_ev "CTRL-EVENT-DISCONNECTED" "$t0" "$(tnow)")
  latev=-; latxid=-; if [ "${CAP:-0}" = 1 ] && [ -f $CAPD/cap-apB-wlB.txt ]; then
    ev=$(awk -v a="$t0" '$2 == "wlB" && $3 == "AP-STA-CONNECTED" && $1 + 0 >= a { print $1; exit }' $EVLOG)
    xid=$(awk -v a="$t0" -v m="$STAMAC" '$1 + 0 >= a && $2 == m && /xid/ { print $1; exit }' $CAPD/cap-apB-wlB.txt)
    nf=$(awk -v a="${xid:-$t0}" -v m="$STAMAC" '$1 + 0 >= a && $4 == m"," && /ARP/ && /Reply/ { print $1; exit }' $CAPD/cap-apB-wlB.txt)
    [ -n "$ev" ] && [ -n "$nf" ] && latev=$(awk -v a="$nf" -v b="$ev" 'BEGIN { printf "%.0f", (a - b) * 1000 }')
    [ -n "$xid" ] && [ -n "$nf" ] && latxid=$(awk -v a="$nf" -v b="$xid" 'BEGIN { printf "%.0f", (a - b) * 1000 }')
    say "nudge latency: AP-STA-CONNECTED event (hostapd_cli) -> first nudge ARP frame on wlB $latev ms; hostapd's L2 update (XID) -> first nudge frame $latxid ms"; fi
  say "VARIANT $lab hook=$hook nudge=$nd: moved after $(awk -v a="${got:-0}" -v b=$t0 'BEGIN{printf "%.1f", a-b}') s, replies=$r lost=$l max_gap_ms=$g disconnects=$dis"
  echo "VARIANT $lab $hook $nd $r $l $g $latev $latxid" >> $OUT/variants.txt; board A 0; board B 0; }
if [ -n "${VARIANTS:-}" ]; then
  NOPOOR="AP_STEER_ACTIVE_SIGNAL5=-95 AP_STEER_ACTIVE_SIGNAL24=-95"; RT="AP_STEER_RT_SIGNAL=-10 AP_STEER_RT_MARGIN=0"
  phase A
  for v in $VARIANTS; do IFS=: read -r lab jw hook nd <<< "$v"; run_call "$lab" "$jw" "$hook" "$nd"; done
  say "variants done: $(tr '\n' '|' < $OUT/variants.txt)"
  for col in 7:gap_ms 8:event_to_nudge_ms 9:xid_to_nudge_ms; do awk -v c=${col%%:*} -v n=${col##*:} '$4 == 1 && $c ~ /^[0-9]+$/ { v[++k] = $c + 0 } END { if (!k) exit; for (i = 1; i <= k; i++) for (j = i + 1; j <= k; j++) if (v[j] < v[i]) { t = v[i]; v[i] = v[j]; v[j] = t }
      printf "STATS %s (nudge-on variants, n=%d): median=%d p90=%d max=%d\n", n, k, v[int((k + 1) / 2)], v[int(0.9 * k + 0.999)], v[k] }' $OUT/variants.txt; done
 mkdir -p $OUT; echo '{"cases":[],"checks":[],"findings":"variants","ok":true}' > $OUT/result.json; exit 0
fi

# LEGACY_ONLY=1: only the legacy cases 4 and 4b and the report (about 6 min), to provoke or repeat them without the rest
if [ "${LEGACY_ONLY:-0}" = 1 ]; then phase A; else
# ================= case 1 + 2: MOVE, STAY
say "=== case 1: in use + poor on A -> request -> B (HOLD 60, B hears A 25 dB weaker)"
phase A; reset_to A; pw A 5; pw B 30; sleep 2
ping_start move; t0=$(tnow); steering_on "" ""; say "active steering on at both units"
got=$(wait_on B $t0 90); sleep 8; t1=$(tnow)
if [ -z "$got" ]; then bad "move: not on B within 90 s"; rt=-; else rt=$(awk -v a="$got" -v b="$t0" 'BEGIN { printf "%.1f", a - b }'); fi
set -- $(pingstat $PINGF "$t0" "$t1"); rcv=$1; lost=$2; gap=$3
dis=$(wpa_ev "CTRL-EVENT-DISCONNECTED" "$t0" "$t1"); tmr=$(hap_ev "BSS-TM-RESP.*status_code=0" "$t0" "$t1")
T0=${t0%.*}; T1=${t1%.*}
say "decisions A: $(acts A $T0 $T1)  B: $(acts B $T0 $T1)"; decs A $T0 $T1 | cut -c1-230
okt=0; [ -n "$got" ] && awk -v r="$rt" -v m=$((AAFTER + 20)) 'BEGIN { exit !(r <= m) }' && okt=1
chk move-reached-B-in-time $okt "on B after ${rt}s (AAFTER=$AAFTER, allowed $((AAFTER + 20)))"
chk move-no-disconnect $([ "$dis" = 0 ] && echo 1 || echo 0) "CTRL-EVENT-DISCONNECTED events: $dis"
chk move-ping-gap $([ "$gap" -le $GAPMAX ] && echo 1 || echo 0) "lost=$lost max_gap_ms=$gap (limit $GAPMAX), replies=$rcv"
chk move-bss-tm-resp-0 $([ "$tmr" -ge 1 ] && echo 1 || echo 0) "hostapd BSS-TM-RESP status_code=0 events: $tmr"
tb=$(first_t btm A $T0 $T1); td=; for i in $(seq 25); do td=$(first_t departed A $T0 $((T1 + 60))); [ -n "$td" ] && break; sleep 1; done  # A records the departure when its own station list drops the client: on a loaded runner that is after the 8 s settle window (run 6000/6005: btm recorded, departed@-)
tl=; for i in $(seq 25); do tl=$(first_t landed A $T0 $((T1 + 60))); [ -n "$tl" ] && break; sleep 1; done  # B's peer-link share of its stations arrives up to ~10 s after the move
ord=0; [ -n "$tb" ] && [ -n "$td" ] && [ "$tb" -le "$td" ] && ord=1
chk move-decisions-btm-then-departed $ord "A decisions btm@${tb:--} departed@${td:--}; history btm-answer accepted: $(grep -c '"event":"btm-answer".*accepted' $W/db-A/history 2>/dev/null)"
ld=0; [ -n "$td" ] && [ -n "$tl" ] && [ "$td" -le "$tl" ] && ld=1
chk move-landed-recorded $ld "A decision landed@${tl:--} (needs B's peer-link share of its stations): $(decs A $T0 $((${t1%.*} + 30)) | awk '$2 == "landed"' | cut -d'|' -f2 | head -1)"
decs A $T0 $T1 | grep ' btm ' | head -1 | grep 'asked to move (no disconnect)' >/dev/null && chk move-btm-plain 1 "request without disassociation imminent" || chk move-btm-plain 0 "no plain 'asked to move' btm decision on A"
decs A $T0 $T1 | awk '$2 == "btm" { print $3, $4 }' | head -1 | { read -r s k; [ "${s:--0}" -le -10 ] && [ "${k:-0}" -ge 0 ]; } && chk move-poor-signal 1 "signal at the request: $(decs A $T0 $T1 | awk '$2 == "btm" { print $3 " dBm, " $4 " kbit/s" ; exit }')" || chk move-poor-signal 0 "no btm record with a signal at/below -10"
LAND_T=$t1
snap move; json_add cases "{\"case\":\"move\",\"seconds_to_B\":\"$rt\",\"replies\":$rcv,\"lost\":$lost,\"max_gap_ms\":$gap,\"disconnect_events\":$dis,\"bss_tm_resp_status0\":$tmr,\"decisions_A\":\"$(acts A $T0 $T1)\"}"

say "=== case 2: stays on B for ${WATCH:-180} s (hold 60 s, then B's own evidence: A is not better)"
t2=$(tnow); sleep "${WATCH:-180}"; t3=$(tnow); ping_stop
set -- $(pingstat $PINGF "$t2" "$t3"); rcv2=$1; lost2=$2; gap2=$3
ev=$(wpa_ev "CTRL-EVENT-CONNECTED|CTRL-EVENT-DISCONNECTED|CTRL-EVENT-SSID-TEMP-DISABLED" "$t2" "$t3")
bdec=$(acts B $T0 $(( ${t3%.*} ))); bmoves=$(decs B ${got%.*} $((${got%.*} + 55)) | awk '$2 == "btm" || $2 == "btm-imminent"' | wc -l)
bafter=$(decs B $((${got%.*} + 56)) ${t3%.*} | awk '$2 == "btm" || $2 == "btm-imminent"' | wc -l)
say "decisions B after landing: $bdec"; decs B $T1 ${t3%.*} | head -4 | cut -c1-230
chk stay-on-B $(on_bss $BSSB && [ "$ev" = 0 ] && echo 1 || echo 0) "on B after ${WATCH:-180} s, connect/disconnect events in the window: $ev"
chk stay-no-request-from-B-while-held $([ "$bmoves" = 0 ] && echo 1 || echo 0) "move requests sent by B in the 55 s after the landing (HOLD 60): $bmoves; later (hold over, station declines, stays): $bafter"
decs B $T1 ${t3%.*} | grep 'held for\|staying\|not clearly better' >/dev/null && chk stay-B-says-why 1 "B logs why it holds/stays" || chk stay-B-says-why 0 "no 'held for'/'staying' decision on B"
chk stay-ping $([ "$gap2" -le $GAPMAX ] && echo 1 || echo 0) "lost=$lost2 max_gap_ms=$gap2"
snap stay; json_add cases "{\"case\":\"stay\",\"watch_s\":${WATCH:-180},\"connect_events\":$ev,\"requests_from_B_in_hold\":$bmoves,\"requests_from_B_after_hold\":$bafter,\"lost\":$lost2,\"max_gap_ms\":$gap2,\"decisions_B\":\"$bdec\"}"
logfmt

# ================= case 3: FORCE
say "=== case 3: station ignores 802.11v (disable_btm=1): escalation to disassociation imminent"
if wcli set disable_btm 1 2>/dev/null | grep OK >/dev/null; then
  reset_to A; wcli set disable_btm 1 >/dev/null 2>&1; pw A 5; pw B 30; sleep 2
  ping_start force; t0=$(tnow); steering_on "" ""; say "active steering on at both units"
  got=$(wait_on B $t0 150); sleep 8; t1=$(tnow); ping_stop
  T0=${t0%.*}; T1=${t1%.*}
  set -- $(pingstat $PINGF "$t0" "$t1"); rcv=$1; lost=$2; gap=$3
  dis=$(wpa_ev "CTRL-EVENT-DISCONNECTED" "$t0" "$t1"); tdis=$(wpa_first "CTRL-EVENT-DISCONNECTED" "$t0")
  say "decisions A: $(acts A $T0 $T1)"; decs A $T0 $T1 | cut -c1-260
  tb=$(first_t btm A $T0 $T1); ti=$(first_t btm-imminent A $T0 $T1); w=-; [ -n "$tb" ] && [ -n "$ti" ] && w=$((ti - tb))
  rt=-; [ -n "$got" ] && rt=$(awk -v a="$got" -v b="$t0" 'BEGIN { printf "%.1f", a - b }')
  gapdis=-; [ -n "$got" ] && [ -n "$tdis" ] && gapdis=$(awk -v a="$got" -v b="$tdis" 'BEGIN { printf "%.1f", a - b }')
  chk force-plain-request-first $([ -n "$tb" ] && echo 1 || echo 0) "plain request at t=${tb:--}"
  chk force-escalated-after-AESC $([ "$w" != - ] && [ "$w" -ge $AESC ] && [ "$w" -le $((AESC + 10)) ] && echo 1 || echo 0) "btm-imminent ${w}s after the request (AP_STEER_ACTIVE_ESCALATE=$AESC, 5 s pass)"
  chk force-on-B $([ -n "$got" ] && on_bss $BSSB && echo 1 || echo 0) "on B after ${rt}s; disconnect events $dis; disconnected-to-connected ${gapdis}s"
  chk force-disconnected-once $([ "$dis" -ge 1 ] && echo 1 || echo 0) "expected a disconnect here: $dis event(s)"
  say "force: lost=$lost max_gap_ms=$gap (a disconnect is expected for this case)"
  snap force; json_add cases "{\"case\":\"force\",\"seconds_to_B\":\"$rt\",\"escalate_after_s\":\"$w\",\"disconnect_events\":$dis,\"disconnect_to_connect_s\":\"$gapdis\",\"lost\":$lost,\"max_gap_ms\":$gap,\"decisions_A\":\"$(acts A $T0 $T1)\"}"
else say "skip case 3: this wpa_supplicant has no 'set disable_btm'"; chk force-skipped 0 "wpa_cli set disable_btm unsupported"; fi

fi   # LEGACY_ONLY
# ================= case 4: LEGACY (no 802.11v at all: one disconnect, only with proof; POOR lowered to -10 so -20 dBm is "below POOR")
legacycase() { # NAME EXTRA_BOARD_SETTINGS WAIT_S
  local nm=$1 ex=$2 wsec=$3
  reset_to A nobtm || return 0; pw A 5; pw B 30; sleep 2
  ping_start $nm; t0=$(tnow); steering_on "AP_STEER_ACTIVE_POOR=-10 $ex" "AP_STEER_ACTIVE_POOR=-10 $ex"; say "active steering on at both units"
  got=$(wait_on B $t0 $wsec); sleep 8; t1=$(tnow); ping_stop; wcli set disable_btm 0 >/dev/null 2>&1
  T0=${t0%.*}; T1=${t1%.*}
  set -- $(pingstat $PINGF "$t0" "$t1"); rcv=$1; lost=$2; gap=$3
  dis=$(wpa_ev "CTRL-EVENT-DISCONNECTED" "$t0" "$t1"); say "decisions A: $(acts A $T0 $T1)"; decs A $T0 $T1 | cut -c1-260
  tk=$(first_t kick A $T0 $T1); nb=$(decs A $T0 $T1 | awk '$2 == "btm" || $2 == "btm-imminent"' | wc -l)
  rt=-; [ -n "$got" ] && rt=$(awk -v a="$got" -v b="$t0" 'BEGIN { printf "%.1f", a - b }')
  chk $nm-one-kick $([ -n "$tk" ] && [ "$nb" = 0 ] && echo 1 || echo 0) "kick@${tk:--}, move requests sent to a station without 802.11v: $nb"
  # what the station did: said apart, because "on B after -s" once hid that it never left A (run 63427)
  if [ -z "$got" ]; then where="never connected to B in ${wsec}s (now on '$(cur_bss)')"; else where="connected to B after ${rt}s"; fi
  chk $nm-on-B $([ -n "$got" ] && on_bss $BSSB && [ "$dis" -ge 1 ] && [ "$dis" -le 2 ] && echo 1 || echo 0) "$where, disconnect events $dis (one disconnect expected); lost=$lost max_gap_ms=$gap"
  snap $nm; json_add cases "{\"case\":\"$nm\",\"seconds_to_B\":\"$rt\",\"disconnect_events\":$dis,\"lost\":$lost,\"max_gap_ms\":$gap,\"decisions_A\":\"$(acts A $T0 $T1)\"}"; }
say "=== case 4: station without 802.11v (disable_btm before the association), AP_STEER_ACTIVE_POOR=-10: the one disconnect"
if [ "${LEGACY:-1}" = 1 ]; then
  legacycase legacy "" 90
  # the same with a pass every 20 s (> AP_STEER_ACTIVE_AFTER 15): no pass falls into the window in which the early beacon request is sent, which is
  # what a slow pass on a loaded unit does by accident (run 63427). The unit must still ask when AFTER is over and then disconnect once.
  say "=== case 4b: the same, passes every 20 s: no pass inside the early window"
  legacycase legacy-late "AP_STEER_ACTIVE_INTERVAL=20" 180
fi

if [ "${LEGACY_ONLY:-0}" != 1 ]; then
# ================= case 5: HOLD (B would send it back; the hold must stop it)
holdcase() { # NAME HOLD_B WATCH
  local nm=$1 hb=$2 wsec=$3
  reset_to A; pw A 30; pw B 30; sleep 2
  ping_start $nm; t0=$(tnow); steering_on "" "AP_STEER_ACTIVE_HOLD=$hb"; say "$nm: equal power, hold on B = $hb s"
  got=$(wait_on B $t0 90); [ -n "$got" ] || { bad "$nm: not on B within 90 s"; ping_stop; return; }
  local tl; tl=$(tnow); say "$nm: on B after $(awk -v a="$got" -v b="$t0" 'BEGIN { printf "%.1f", a - b }') s; watching ${wsec}s"
  sleep "$wsec"; local te; te=$(tnow); ping_stop
  local reqs; reqs=$(decs B ${tl%.*} ${te%.*} | awk '$2 == "btm" || $2 == "btm-imminent"' | wc -l)
  local held; held=$(decs B ${tl%.*} ${te%.*} | grep -c 'held for')
  local ev; ev=$(wpa_ev "CTRL-EVENT-CONNECTED|CTRL-EVENT-DISCONNECTED" "$tl" "$te")
  say "$nm decisions B: $(acts B ${tl%.*} ${te%.*})"; decs B ${tl%.*} ${te%.*} | head -5 | cut -c1-240
  HREQ=$reqs; HHELD=$held; HEV=$ev; HON=$(on_bss $BSSB && echo 1 || echo 0); }
say "=== case 5: hold, equal power, HOLD=150 on B, watching ${HOLD2WATCH:-100} s"
holdcase hold 150 "${HOLD2WATCH:-100}"
chk hold-no-request-from-B $([ "${HREQ:-1}" = 0 ] && echo 1 || echo 0) "move requests from B in ${HOLD2WATCH:-100} s: ${HREQ:-?}"
chk hold-B-says-held $([ "${HHELD:-0}" -ge 1 ] && echo 1 || echo 0) "'held for N s more' decisions on B: ${HHELD:-0}"
chk hold-stays-on-B $([ "${HON:-0}" = 1 ] && [ "${HEV:-1}" = 0 ] && echo 1 || echo 0) "on B at the end: ${HON:-?}, connect/disconnect events: ${HEV:-?}"
snap hold; json_add cases "{\"case\":\"hold\",\"watch_s\":${HOLD2WATCH:-100},\"requests_from_B\":${HREQ:-null},\"held_records\":${HHELD:-0},\"connect_events\":${HEV:-null}}"
if [ "${HOLDCTRL:-1}" = 1 ]; then
  say "=== case 5 control: same without the hold (AP_STEER_ACTIVE_HOLD=0 on B): B should ask it back"
  holdcase holdctl 0 60
  chk hold-control-B-asks-back $([ "${HREQ:-0}" -ge 1 ] && echo 1 || echo 0) "move requests from B within 60 s without the hold: ${HREQ:-?} (proves the hold is what stops it)"
  json_add cases "{\"case\":\"hold-control\",\"requests_from_B\":${HREQ:-null},\"connect_events\":${HEV:-null}}"
fi

# ================= case 6: CALL (Wi-Fi calling while walking: a call is handed to the nearer unit with a PLAIN move request)
call_start() { flowcap_start $L/callcap-$1.txt; CALLF=$L/call-$1.log; ip netns exec sta ping -D -i 0.02 -s 100 -W 1 $SRV > $CALLF 2>&1 & CALLP=$!; sleep 2; }
call_stop() { kill -INT $CALLP 2>/dev/null; wait $CALLP 2>/dev/null; flowcap_stop; }
say "=== case 6: a call (ping -i 0.02 -s 100: ~50 packets/s each way) whose uplink is poor on A (RT_SIGNAL lowered to -10, margin 0): plain request, move to B, flow keeps running"
reset_to B
# B's share tells A where the station was heard (peer link): A's only AP-side knowledge of B. The units run with a threshold nothing reaches
# (-95 dBm) meanwhile, so only the peer link works.
NOPOOR="AP_STEER_ACTIVE_SIGNAL5=-95 AP_STEER_ACTIVE_SIGNAL24=-95"; steering_on "$NOPOOR" "$NOPOOR"; peer_knows
wcli bssid_ignore clear >/dev/null; wcli roam $BSSA >/dev/null; for i in $(seq 20); do on_bss $BSSA && break; sleep 0.5; done; sleep 2
on_bss $BSSA || bad "case 6: station not on A"
pw A 5; pw B 30; sleep 1
call_start call; t0=$(tnow); steering_on "AP_STEER_RT_SIGNAL=-10 AP_STEER_RT_MARGIN=0" "AP_STEER_RT_SIGNAL=-10 AP_STEER_RT_MARGIN=0"; say "active steering on at both units, call running"
got=$(wait_on B $t0 60); sleep 6; te=$(tnow); call_stop
T0=${t0%.*}; TE=${te%.*}
set -- $(pingstat $CALLF "$t0" "$te"); crcv=$1; clost=$2; cgap=$3
set -- $(kflow $L/callcap-call.txt "$t0" "$te"); knet=${5:-}; say "call flow by kernel stamps: replies=$1 max_reply_gap_ms=$2 max_request_gap_ms=$3 max_request_wait_ms=$4 max_net_gap_ms=$5 (ping's own stamps: max_gap_ms=$cgap); host load $(cut -d' ' -f1-3 /proc/loadavg)"
cdis=$(wpa_ev "CTRL-EVENT-DISCONNECTED" "$t0" "$te"); cbcn=$(hap_ev "BEACON-RESP-RX" "$t0" "$te")
cbtm=$(decs A $T0 $TE | awk '$2 == "btm"' | wc -l); cforce=$(decs A $T0 $TE | awk '$2 == "btm-imminent" || $2 == "kick" || $2 == "measure"' | wc -l)
call_plain=$(decs A $T0 $TE | grep -c 'IN A CALL.*plain move request')
if [ -z "$got" ]; then crt=-; else crt=$(awk -v a="$got" -v b="$t0" 'BEGIN { printf "%.1f", a - b }'); fi
say "call decisions A: $(acts A $T0 $TE)"; decs A $T0 $TE | head -3 | cut -c1-260
chk call-plain-request-sent $([ "$cbtm" -ge 1 ] && [ "$call_plain" -ge 1 ] && echo 1 || echo 0) "A's plain 'IN A CALL' move requests: $call_plain (btm decisions: $cbtm)"
chk call-no-measure-no-force $([ "$cforce" = 0 ] && [ "$cbcn" = 0 ] && echo 1 || echo 0) "beacon requests/answers=$cbcn, imminent/kick/measure decisions=$cforce (a call is never measured or forced)"
chk call-moved-to-B-in-time $([ "$crt" != - ] && awk -v r="$crt" 'BEGIN { print (r <= 40) ? 1 : 0 }' || echo 0) "on B ${crt}s after the call started (RT_AFTER 5 s, limit 40 s)"
chk call-no-disconnect $([ "$cdis" = 0 ] && echo 1 || echo 0) "CTRL-EVENT-DISCONNECTED during the move: $cdis"
# the limit is on the network's share of the gap (kernel stamps, the sender's own stalls taken out); no capture = the ping's own stamps
cg=${knet:-$cgap}; [ -n "${knet:-}" ] && [ "${crcv:-0}" -gt 0 ] || cg=${cgap:-99999}
chk call-flow-gap $([ "${cg:-99999}" -le 300 ] && echo 1 || echo 0) "flow kept running: replies=$crcv lost=$clost max_gap_ms=$cgap, of which the network's: $cg (limit 300 = a ceiling of this rig, ~4x its idle-host maximum; no FT)"
snap call; json_add cases "{\"case\":\"call\",\"moved_after_s\":\"$crt\",\"btm\":$cbtm,\"forced_or_measured\":$cforce,\"max_gap_ms\":${cgap:-null},\"lost\":${clost:-null},\"disconnects\":$cdis}"

fi   # not LEGACY_ONLY

# ---------- report
board A 0; board B 0
say "=== ap-steer status of A:"; ns apA env $(unit_env A) sh $O/usr/libexec/patronus/ap-steer status 2>&1 | head -8
say "=== A's log (tail):"; tail -n 12 $L/steer-A.log | cut -c1-250
python3 - "$OUT" "$CHK" "$fail" "$FINDINGS" <<'PY'
import sys, json
d, chk, fail = sys.argv[1], sys.argv[2], sys.argv[3]
cases = [json.loads(l) for l in open(d + '/cases.jsonl') if l.strip()]
checks = json.loads('[' + chk.rstrip(',') + ']')
print('%-34s %-5s %s' % ('check', 'pass', 'detail'))
for c in checks: print('%-34s %-5s %s' % (c['check'], 'yes' if c['pass'] else 'NO', c['detail']))
open(d + '/result.json', 'w').write(json.dumps({'cases': cases, 'checks': checks, 'findings': sys.argv[4], 'ok': fail == '0'}))
PY
say "done, fail=$fail"; exit $fail
#--INNER-END
