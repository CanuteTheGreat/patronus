#!/usr/bin/env bash
# xbss-hwsim.sh: host-side runner for xbss-scenario.sh on mac80211_hwsim (x86_64 rw-man-02/03; the module is
# host-global: lock, refuse if loaded, load 4 radios, move them into a test container, always unload).
# Proves the Patronus hostapd (hostapd/APKBUILD, patronus-xbss.diff) deletes a station on the old BSS of a radio BEFORE
# creating it on the new one, and that the same scenario with Alpine's stock hostapd shows the overlap the IPQ6018
# firmware asserts on (so the check can go red). Then automatic channel selection (acs-scenario.sh) with the configs the
# image's `ap render` writes, regulatory domain US (host-global like the module: set for the run, reset to 00 after).
# Then 802.11r fast transition (ft-scenario.sh: FT-PSK roams must never make one MAC a peer on two BSSes of one radio,
# docs 12.6e). Then channel coordination between two units of one network (coord-scenario.sh: 4 radios, two units in private mount
# namespaces, docs 12.17).
# Usage: ci/embedded-aarch64/ax1800/tests/xbss-hwsim.sh   (SCENARIOS="xbss ft acs coord" by default)
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${XBSS_IMAGE:-alpine:3.24}
SUDO=; [ "$(id -u)" = 0 ] || SUDO=sudo
DOCKER="${DOCKER:-$SUDO docker}"
C=xbss-hwsim-$$
# host-wide mutex (docker network): job containers do not share /tmp, a flock never excluded a run in another one
HWSIM_DOCKER=$DOCKER; . ../../hwsim-lock.sh
LOADED=
KIMG=${KMOD_IMAGE:-debian:trixie}
# load/unload the host-global module: directly (root/sudo on the host) or, from a CI job container, through a
# throw-away privileged sibling that sees the host's /lib/modules (as ci/netlab/wifi-hwsim.sh does)
modctl() { local cmd="rmmod mac80211_hwsim"; [ "$1" = load ] && cmd="modprobe mac80211_hwsim radios=4"
  if $SUDO $cmd >/dev/null 2>&1; then return 0; fi
  $DOCKER run --rm --privileged -v /lib/modules:/lib/modules:ro "$KIMG" sh -c \
    "command -v modprobe >/dev/null || (apt-get update -qq >/dev/null && apt-get install -y -qq kmod >/dev/null); $cmd" >/dev/null 2>&1; }
regset() { $DOCKER run --rm --net=host --cap-add NET_ADMIN "$IMAGE" sh -c "apk add -q --no-cache iw >/dev/null && iw reg set $1" >/dev/null 2>&1; }
cleanup() { $DOCKER rm -fv "$C" >/dev/null 2>&1 || true
  # unload only what THIS run loaded (a second run's rmmod removed the radios of a running one)
  if [ -n "$LOADED" ]; then regset 00 || true; sleep 1; modctl unload || { sleep 2; modctl unload || echo "could not unload mac80211_hwsim"; }; fi
  hwsim_lock_drop; }
# The module is host-global and $LOCK is not shared with runs in other job containers: when it is loaded, wait for the
# other run (a few minutes) instead of failing (65 min, as long as the lock wait in hwsim-lock.sh; 20 min failed run 2629); a scenario container of ours older than STALE_MIN (a cancelled job never
# ran its cleanup) is removed and the module it left is unloaded.
STALE_MIN=${HWSIM_STALE_MIN:-60}; WAIT_MIN=${HWSIM_WAIT_MIN:-65}; t0=$(date +%s)
trap cleanup EXIT
hwsim_lock_take || exit 1
hwsim_reclaim_leaked "$IMAGE" modctl unload
while grep -q '^mac80211_hwsim ' /proc/modules; do
  removed=0
  for o in $($DOCKER ps -a --filter name=xbss-hwsim- --format '{{.Names}}' 2>/dev/null); do
    age=$(( $(date +%s) - $(date -d "$($DOCKER inspect -f '{{.Created}}' "$o")" +%s) ))
    [ $age -gt $((STALE_MIN * 60)) ] && { echo "removing stale $o (${age}s old)"; $DOCKER rm -fv "$o" >/dev/null; removed=1; }
  done
  if [ $removed = 1 ] && [ -z "$($DOCKER ps --filter name=xbss-hwsim- -q 2>/dev/null)" ]; then
    echo "unloading the mac80211_hwsim the stale run left"; modctl unload; continue; fi
  [ $(( $(date +%s) - t0 )) -gt $((WAIT_MIN * 60)) ] && { echo "mac80211_hwsim still loaded after ${WAIT_MIN} min (another user?): refusing"; exit 1; }
  echo "mac80211_hwsim is loaded by another run: waiting"; sleep 20
  hwsim_reclaim_leaked "$IMAGE" modctl unload   # a module a killed run left idle is reclaimed while waiting too (run 10550)
done
$DOCKER run -d --name "$C" --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
  --memory 2g --cpus 2 "$IMAGE" sleep infinity >/dev/null
$DOCKER exec "$C" apk add -q --no-cache bash hostapd wpa_supplicant iw iproute2 iputils abuild build-base openssl-dev libnl3-dev linux-headers util-linux
$DOCKER exec "$C" mkdir -p /w/h
tar -cf - stage-hostapd.sh hostapd tests/xbss-scenario.sh tests/ft-scenario.sh tests/acs-scenario.sh tests/coord-scenario.sh overlay/usr/libexec/patronus/ap overlay/usr/libexec/patronus/ap-coord overlay/etc/patronus/board.sh \
  | $DOCKER exec -i "$C" tar -xf - -C /w/h
echo "--- building the Patronus hostapd package (x86_64, same APKBUILD as the image)"
$DOCKER exec "$C" sh -c 'mkdir -p /out /cache && bash /w/h/stage-hostapd.sh >/dev/null && mkdir -p /opt/ph && tar -xzf /out/hostapd/*/hostapd-2.11-r1*.apk -C /opt/ph usr/sbin/hostapd 2>/dev/null; /opt/ph/usr/sbin/hostapd -v 2>&1 | head -1'
case " ${SCENARIOS:-xbss ft acs coord} " in *" ft "*)
  # Alpine's wpa_supplicant is built without 802.11r: the FT client is wpa_supplicant 2.11 from w1.fi (same sha512 as
  # Alpine's aports), configured like Alpine's plus CONFIG_IEEE80211R
  echo "--- building wpa_supplicant 2.11 with 802.11r (FT client for ft-scenario.sh)"
  $DOCKER exec "$C" sh -c 'set -e; cd /tmp && wget -q https://w1.fi/releases/wpa_supplicant-2.11.tar.gz \
    && echo "912ea06f74e30a8e36fbb68064d6cdff218d8d591db0fc5d75dee6c81ac7fc0a  wpa_supplicant-2.11.tar.gz" | sha256sum -c - >/dev/null \
    && tar xzf wpa_supplicant-2.11.tar.gz && cd wpa_supplicant-2.11/wpa_supplicant \
    && printf "CONFIG_DRIVER_NL80211=y\nCONFIG_LIBNL32=y\nCONFIG_IEEE80211R=y\nCONFIG_IEEE80211N=y\nCONFIG_IEEE80211AC=y\nCONFIG_IEEE80211AX=y\nCONFIG_CTRL_IFACE=y\nCONFIG_WNM=y\nCONFIG_SAE=y\nCONFIG_TLS=openssl\n" > .config \
    && { make -j2 wpa_supplicant wpa_cli > /tmp/ws-build.log 2>&1 || { tail -30 /tmp/ws-build.log; exit 1; }; } && mkdir -p /opt/ws && cp wpa_supplicant wpa_cli /opt/ws/ && /opt/ws/wpa_supplicant -v | head -1';;
esac
modctl load || hwsim_skip_or_fail "this kernel has no mac80211_hwsim"
LOADED=1
PID=$($DOCKER inspect -f '{{.State.Pid}}' "$C")
PHYS=$($DOCKER run --rm --net=host "$IMAGE" sh -c 'ls /sys/class/ieee80211' | sort -V | tail -n 4); [ "$(echo $PHYS | wc -w)" = 4 ] || { echo "expected 4 hwsim radios"; exit 1; }
$DOCKER run --rm --net=host --pid=host --cap-add NET_ADMIN "$IMAGE" sh -c \
  "apk add -q --no-cache iw && for p in $(echo $PHYS); do iw phy \$p set netns $PID || exit 1; done"
echo "--- radios $PHYS moved into $C"
rc=0
case " ${SCENARIOS:-xbss ft acs coord} " in *" xbss "*)
echo "=== stock hostapd (Alpine): the overlap must be visible"
hwsim_run xbss-stock-hostapd $DOCKER exec -e HOSTAPD=/usr/sbin/hostapd -e EXPECT=overlap "$C" sh /w/h/tests/xbss-scenario.sh || rc=1
echo "=== Patronus hostapd"
hwsim_run xbss-patronus-hostapd $DOCKER exec -e HOSTAPD=/opt/ph/usr/sbin/hostapd -e EXPECT=sync "$C" sh /w/h/tests/xbss-scenario.sh || rc=1;; esac
case " ${SCENARIOS:-xbss ft acs coord} " in *" ft "*)
echo "=== 802.11r fast transition, stock hostapd (Alpine): FT to a second BSS of the radio must show the overlap"
hwsim_run ft-stock-hostapd $DOCKER exec -e HOSTAPD=/usr/sbin/hostapd -e EXPECT=overlap -e AP_DIR=/w/h/overlay -e WPA_SUPPLICANT=/opt/ws/wpa_supplicant -e WPA_CLI=/opt/ws/wpa_cli "$C" sh /w/h/tests/ft-scenario.sh || rc=1
echo "=== 802.11r fast transition, Patronus hostapd (raw over-the-air/over-DS, the image's per-network render on two units, 20 ms flow FT vs plain)"
hwsim_run ft-patronus-hostapd $DOCKER exec -e HOSTAPD=/opt/ph/usr/sbin/hostapd -e EXPECT=sync -e AP_DIR=/w/h/overlay -e WPA_SUPPLICANT=/opt/ws/wpa_supplicant -e WPA_CLI=/opt/ws/wpa_cli ${FT_CASES:+-e FT_CASES="$FT_CASES"} "$C" sh /w/h/tests/ft-scenario.sh || rc=1;; esac
case " ${SCENARIOS:-xbss ft acs coord} " in *" acs "*)
echo "=== automatic channel selection (Patronus hostapd, ap render configs, regulatory domain US)"
regset US || { echo "could not set the regulatory domain"; rc=1; }
hwsim_run acs $DOCKER exec -e HOSTAPD=/opt/ph/usr/sbin/hostapd -e AP_DIR=/w/h/overlay ${ACS_CASES:+-e ACS_CASES="$ACS_CASES"} "$C" sh /w/h/tests/acs-scenario.sh || rc=1;; esac
case " ${SCENARIOS:-xbss ft acs coord} " in *" coord "*)
echo "=== channel coordination between two access points of one network (Patronus hostapd, ap start, regulatory domain US)"
regset US || { echo "could not set the regulatory domain"; rc=1; }
hwsim_run coord $DOCKER exec -e HOSTAPD=/opt/ph/usr/sbin/hostapd -e AP_DIR=/w/h/overlay ${COORD_CASES:+-e COORD_CASES="$COORD_CASES"} "$C" sh /w/h/tests/coord-scenario.sh || rc=1;; esac
hwsim_summary || rc=1
exit $rc
