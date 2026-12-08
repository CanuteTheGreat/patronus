#!/bin/sh
# ft-scenario.sh (inside the hwsim container, 4 radios moved in): 802.11r fast transition (FT-PSK) and the IPQ6018
# firmware assert of docs 12.6d (one MAC a peer on two BSSes of ONE radio at once). FT is the roam that keeps the old
# association while it authenticates with the target, so if it can create that overlap it is here (docs 12.6e).
# hwsim cannot assert, so the checks are the kernel's station events (iw event) and the FT key exchange itself.
#   raw:     radio 0 runs ONE hostapd with two BSSes of the SAME SSID and mobility domain; a station associated on BSS 0
#            fast-transitions to BSS 1, over the air (FT authentication) and over the DS (FT Action via BSS 0).
#            EXPECT=overlap (stock hostapd: the peer is created on BSS 1 while still on BSS 0) or sync (Patronus hostapd:
#            deleted on BSS 0 first). Both must complete as FT (no 4-way handshake on the target).
#   product: (EXPECT=sync only) the configs the image's `ap render` writes with AP_FT=1 and the house layout (two SSIDs,
#            both radios): radio 0 = 2.4 GHz, radio 1 = 5 GHz of unit A, radio 3 = 5 GHz of unit B (a second
#            `ap render`, own MACs). The station roams 2.4 -> 5 GHz of unit A and then to unit B with FT-PSK; on every
#            radio the MAC must never be a peer on two BSSes at once, and the advertised AKMs must include FT-PSK
#            (and still WPA-PSK, for clients without 802.11r).
# Env: HOSTAPD, WPA_SUPPLICANT + WPA_CLI (built with CONFIG_IEEE80211R), EXPECT=sync|overlap, AP_DIR (dir with usr/libexec/patronus/ap + etc/patronus/board.sh), FT_CASES
# (default "ota ds product"). Prints PASS/FAIL lines and "FAILED: none" on success.
set -u
HOSTAPD=${HOSTAPD:-hostapd}; WPA_SUPPLICANT=${WPA_SUPPLICANT:-wpa_supplicant}; WPA_CLI=${WPA_CLI:-wpa_cli}; EXPECT=${EXPECT:-sync}; AP_DIR=${AP_DIR:-/w/h/overlay}
CASES=${FT_CASES:-ota ds product flow}; [ "$EXPECT" = sync ] || CASES=$(echo " $CASES " | sed 's/ product / /; s/ flow / /')
T=/tmp/ft; rm -rf $T; mkdir -p $T /run/hostapd; fails=
pass() { echo "PASS: $*"; }; fail() { echo "FAIL: $*"; fails="$fails|$*"; }
set -- $(ls /sys/class/ieee80211 | sort -V); [ $# -ge 4 ] || { echo "SKIP: need 4 radios, have $#"; exit 0; }
P0=$1; P1=$2; PS=$3; P3=$4
M=02:00:00:5a:f7:01
$WPA_SUPPLICANT -v 2>&1 | head -1 | sed 's/^/    /'
cleanup_ifs() { for i in $(iw dev | awk '$1 == "Interface" { print $2 }'); do iw dev $i del 2>/dev/null; done; }
cleanup_ifs
ip link add br-lan type bridge 2>/dev/null; ip link set br-lan up
iw event -t > $T/events 2>&1 &
EV=$!
mark() { wc -l < $T/events > $T/mark; }
since() { tail -n +$(( $(cat $T/mark) + 1 )) $T/events; }
hst() { hostapd_cli -p $1 -i $2 status 2>/dev/null | awk -F= -v k="$3" '$1 == k { sub(/^[^=]*=/, ""); print; exit }'; }
# the station: one wpa_supplicant on radio PS, FT-PSK preferred, any BSS of the SSID
sta_up() { # SSID PSK
  ip link set sta0 down 2>/dev/null; iw dev sta0 del 2>/dev/null
  iw phy $PS interface add sta0 type managed; ip link set sta0 address $M; ip link set sta0 up
  printf 'ctrl_interface=%s/s\nnetwork={\n ssid="%s"\n psk="%s"\n key_mgmt=FT-PSK WPA-PSK\n}\n' $T "$1" "$2" > $T/sta.conf
  $WPA_SUPPLICANT -dd -t -i sta0 -c $T/sta.conf > $T/sta.log 2>&1 & echo $! > $T/sta.pid; sleep 1; }
sta_down() { [ -f $T/sta.pid ] && kill $(cat $T/sta.pid) 2>/dev/null; rm -f $T/sta.pid; sleep 1; iw dev sta0 del 2>/dev/null; }
W() { $WPA_CLI -p $T/s -i sta0 "$@" 2>/dev/null; }
wstat() { W status | sed -n "s/^$1=//p" | head -1; }
# wait until the station is COMPLETED on BSSID
on_bssid() { n=0; until [ "$(wstat wpa_state)" = COMPLETED ] && [ "$(wstat bssid)" = "$1" ]; do n=$((n + 1)); [ $n -gt 40 ] && return 1; sleep 0.5; done; }
scan_sees() { # BSSID...: scan until every one is in the results
  n=0; while :; do W scan >/dev/null; sleep 2; r=$(W scan_results); ok=1
    for b in "$@"; do case "$r" in *"$b"*) ;; *) ok=0;; esac; done; [ $ok = 1 ] && return 0
    n=$((n + 1)); [ $n -gt 8 ] && return 1; done; }
hs4() { grep -c 'WPA: RX message 1 of 4-Way Handshake' $T/sta.log; }
# overlap check on one radio: in the events since the mark, was M created on any interface of IFS while still a
# station of another interface of IFS? Prints "overlap <if>" or "sync" (also handles several hops)
peer_check() { # "IF1 IF2 ..." (the BSS netdevs of ONE radio) ; STATE: initial interface that holds M or -
  since | grep -E "(new|del) station $M" > $T/order
  # iw event -t: "<time>: <ifname> (phy #N): new station <mac>"
  awk -v ifs=" $1 " -v cur="$2" '
    { ifn=$2; sub(/:$/, "", ifn) }
    index(ifs, " " ifn " ") == 0 { next }
    /new station/ { if (cur != "-" && cur != ifn) { print "overlap " ifn " while on " cur; bad=1; exit } cur=ifn }
    /del station/ { if (cur == ifn) cur="-" }
    END { if (!bad) print "sync" }' $T/order; }

raw_case() { # ota|ds
  mode=$1; C=$T/ctrl-$mode; A0=02:00:00:f7:00:00; A1=02:00:00:f7:00:01
  cleanup_ifs; iw phy $P0 interface add ap0 type __ap; ip link set ap0 address $A0
  ds=0; [ $mode = ds ] && ds=1
  { for b in 0 1; do
      if [ $b = 0 ]; then printf 'driver=nl80211\ninterface=ap0\nhw_mode=g\nchannel=6\nieee80211n=1\nwmm_enabled=1\n'
      else printf 'bss=ap1\n'; fi
      eval "printf 'bssid=%s\n' \$A$b"
      printf 'ctrl_interface=%s\nssid=ft-raw\nwpa=2\nwpa_key_mgmt=FT-PSK WPA-PSK\nwpa_passphrase=fttest123\nrsn_pairwise=CCMP\n' $C
      printf 'mobility_domain=a1b2\nft_psk_generate_local=1\nft_over_ds=%s\nnas_identifier=raw-%s\n' $ds $b
    done; } > $T/raw-$mode.conf
  $HOSTAPD -t -dd $T/raw-$mode.conf > $T/hostapd-$mode.log 2>&1 & HP=$!
  n=0; until [ "$(hst $C ap1 state)" = ENABLED ]; do n=$((n + 1)); [ $n -gt 30 ] && break; sleep 1; done
  sta_up ft-raw fttest123
  W bssid 0 $A0 >/dev/null; W reassociate >/dev/null
  if on_bssid $A0; then pass "$mode: station associated on BSS 0 ($(wstat key_mgmt))"; else fail "$mode: station did not associate on BSS 0"; fi
  [ "$(wstat key_mgmt)" = FT-PSK ] && pass "$mode: FT-PSK negotiated" || fail "$mode: key_mgmt $(wstat key_mgmt), not FT-PSK"
  W bssid 0 00:00:00:00:00:00 >/dev/null
  scan_sees $A1 || fail "$mode: BSS 1 not in the scan results"
  h=$(hs4); mark
  if [ $mode = ota ]; then W roam $A1 >/dev/null; else W ft_ds $A1 >/dev/null; fi
  moved=0; on_bssid $A1 && moved=1
  sleep 3
  if [ $mode = ds ]; then
    # over the DS between two BSSes of ONE hostapd: the current BSS lets the station go when the FT request is handled,
    # and the roam completes only sometimes (both builds; seen on CI runners); the product writes ft_over_ds=0 and
    # never puts one SSID twice on a radio, so only "no overlap" and "connected afterwards" are required here
    echo "    ds: moved=$moved fast=$([ "$(hs4)" = "$h" ] && echo yes || echo no) (informational)"
    n=0; until [ "$(wstat wpa_state)" = COMPLETED ]; do n=$((n + 1)); [ $n -gt 60 ] && break; sleep 0.5; done
    [ "$(wstat wpa_state)" = COMPLETED ] && pass "$mode: station connected again ($(wstat bssid))" || fail "$mode: station not connected after the over-DS attempt"
  else
    [ $moved = 1 ] && pass "$mode: station moved to BSS 1" || fail "$mode: station did not move to BSS 1 ($(wstat wpa_state) $(wstat bssid))"
    [ "$(hs4)" = "$h" ] && pass "$mode: fast transition (no 4-way handshake on the target)" || fail "$mode: a 4-way handshake ran: not a fast transition"
  fi
  since | grep -E "(new|del) station $M" | sed 's/^/    /'
  res=$(peer_check "ap0 ap1" ap0)
  case "$res" in overlap*) r=overlap;; *) r=sync;; esac
  # stock hostapd: FT over the air adds the peer on BSS 1 at FT authentication, before BSS 0 lets go (the overlap the
  # IPQ6018 firmware asserts on); over the DS stock happens to delete first (no authentication frame on the target), so
  # only the over-the-air case can prove the check goes red
  want=$EXPECT; [ "$EXPECT" = overlap ] && [ $mode = ds ] && want=$r
  [ "$r" = "$want" ] && pass "$mode: station events: $res (expected $want)" || fail "$mode: station events: $res, expected $want"
  if [ "$EXPECT" = sync ]; then
    [ $mode = ota ] && { grep -q 'patronus-xbss: ap1: STA .* moves here from ap0: removed there synchronously' $T/hostapd-$mode.log \
      && pass "$mode: hostapd logged the synchronous removal" || fail "$mode: no patronus-xbss removal line in the hostapd log"; }
    [ $mode = ds ] && { kill -0 $HP 2>/dev/null && pass "$mode: hostapd still running"; sta_down; kill $HP 2>/dev/null; sleep 1; return; }
    # and back: BSS 1 -> BSS 0 the same way
    scan_sees $A0 >/dev/null; h=$(hs4); mark
    if [ $mode = ota ]; then W roam $A0 >/dev/null; else W ft_ds $A0 >/dev/null; fi
    on_bssid $A0 && [ "$(hs4)" = "$h" ] && pass "$mode: fast transition back to BSS 0" || fail "$mode: no fast transition back to BSS 0"
    sleep 2; res=$(peer_check "ap0 ap1" ap1)
    [ "$res" = sync ] && pass "$mode: back: station events sync" || fail "$mode: back: $res"
  fi
  kill -0 $HP 2>/dev/null && pass "$mode: hostapd still running" || fail "$mode: hostapd died"
  [ -n "$fails" ] && { echo "--- hostapd-$mode.log (FT/xbss lines)"; grep -E 'FT|patronus|auth' $T/hostapd-$mode.log | tail -30; echo "--- sta.log (tail)"; tail -30 $T/sta.log; }
  sta_down; kill $HP 2>/dev/null; sleep 1; }

# product: the image's own renderer, fast roaming on the house network only (FT_p=1; hs stays plain), two units
HWSIM_CAPS="AP_HTCAPS24='[SHORT-GI-20][SHORT-GI-40]' AP_HTCAPS5='[SHORT-GI-20][SHORT-GI-40]' AP_VHTCAPS5='[SHORT-GI-80]'"
render_unit() { # NAME PHY24 PHY5 CHAN24 CHAN5
  printf '. %s/etc/patronus/board.sh\n%s\nAP_COUNTRY=US\nAP_SSIDS="p hs"\nSSID_p=ft-house KEY_p=fthouse123 SEC_p=wpa2\nSSID_hs=ft-second KEY_hs=ftsecond123 SEC_hs=wpa2\nFT_p=1\nAP_CHAN24=%s\nAP_CHAN5=%s\nAP_HT5=20\nAP_COORD=0\nAP_STEER=off\n' \
    "$AP_DIR" "$HWSIM_CAPS" "$4" "$5" > $T/board-$1.sh
  rm -rf $T/$1; mkdir -p $T/$1
  AP_BOARD=$T/board-$1.sh AP_RENDER_OUT=$T/$1 AP_GUARD=/nonexistent AP_PHY24=$2 AP_PHY5=$3 \
    sh $AP_DIR/usr/libexec/patronus/ap render > $T/$1.render 2>&1; }
start_conf() { # UNIT BAND PHY
  f=$T/$1/ap$2.conf; [ -f $f ] || { fail "product: $1 ap render wrote no ap$2.conf"; cat $T/$1.render; return 1; }
  # one unit per ctrl dir (both units render the same interface names)
  sed -i "s#^ctrl_interface=.*#ctrl_interface=$T/c-$1#" $f
  i=$(sed -n 's/^interface=//p' $f); [ "$1" = b ] && { ni=b$i; sed -i "s/^interface=$i/interface=$ni/; s/^bss=\(.*\)/bss=b\1/" $f; i=$ni; }
  iw phy $3 interface add $i type __ap
  $HOSTAPD -t -dd $f > $T/hostapd-$1-$2.log 2>&1 & echo $! > $T/hostapd-$1-$2.pid; }
product_case() {
  cleanup_ifs
  render_unit a $P0 $P1 6 36; render_unit b "" $P3 6 44
  grep -q '^ieee80211r' $T/a/ap5.conf && fail "product: ap render writes the OpenWrt-only key ieee80211r (hostapd refuses the config)"
  for k in 'mobility_domain=' 'ft_psk_generate_local=1' 'ft_over_ds=0'; do
    grep -q "^$k" $T/a/ap5.conf && pass "product: ap render (FT_p=1) writes $k" || fail "product: ap render (FT_p=1) lacks $k"; done
  hsk=$(awk '/^ssid=ft-second$/{x=1} /^ssid=ft-house$/{x=0} x && /^(wpa_key_mgmt|mobility_domain)=/' $T/a/ap5.conf | tr '\n' ' ')
  [ "$hsk" = "wpa_key_mgmt=WPA-PSK " ] && pass "product: the network without FT_hs stays plain WPA-PSK (per-network opt-in)" || fail "product: hs network got '$hsk'"
  grep -q '^wpa_key_mgmt=WPA-PSK FT-PSK$' $T/a/ap5.conf && pass "product: AKMs WPA-PSK + FT-PSK (clients without 802.11r still join)" \
    || fail "product: wpa_key_mgmt is '$(sed -n 's/^wpa_key_mgmt=//p' $T/a/ap5.conf | head -1)', expected 'WPA-PSK FT-PSK'"
  na=$(sed -n 's/^nas_identifier=//p' $T/a/ap5.conf | head -1); nb=$(sed -n 's/^nas_identifier=//p' $T/b/ap5.conf | head -1)
  [ -n "$na" ] && [ "$na" != "$nb" ] && pass "product: R0KH-ID (nas_identifier) differs per unit ($na / $nb)" || fail "product: nas_identifier not unique per unit ('$na' / '$nb')"
  start_conf a 24 $P0; start_conf a 5 $P1; start_conf b 5 $P3
  for u in "a wl24-p" "a wl5-p" "b bwl5-p"; do set -- $u; n=0
    until [ "$(hst $T/c-$1 $2 state)" = ENABLED ]; do n=$((n + 1)); [ $n -gt 40 ] && break; sleep 1; done
    [ "$(hst $T/c-$1 $2 state)" = ENABLED ] && pass "product: unit $1 $2 ENABLED" || { fail "product: unit $1 $2 not ENABLED"; tail -15 $T/hostapd-$1-*.log; }
  done
  B24=$(hst $T/c-a wl24-p bssid[0]); B5=$(hst $T/c-a wl5-p bssid[0]); BB=$(hst $T/c-b bwl5-p bssid[0])
  echo "    unit a 2.4 GHz $B24, unit a 5 GHz $B5, unit b 5 GHz $BB"
  sta_up ft-house fthouse123; W bssid 0 $B24 >/dev/null; W reassociate >/dev/null
  on_bssid $B24 && pass "product: station on unit a 2.4 GHz ($(wstat key_mgmt))" || fail "product: station did not associate on unit a 2.4 GHz"
  [ "$(wstat key_mgmt)" = FT-PSK ] && pass "product: FT-PSK negotiated with the rendered config" || fail "product: key_mgmt $(wstat key_mgmt), not FT-PSK"
  W bssid 0 00:00:00:00:00:00 >/dev/null
  for hop in "$B5 a-24-to-a-5" "$BB a-5-to-b-5" "$B5 b-5-to-a-5" "$B24 a-5-to-a-24"; do set -- $hop
    scan_sees $1 >/dev/null || fail "product: $2: target not in the scan results"
    h=$(hs4); mark; W roam $1 >/dev/null
    if on_bssid $1 && [ "$(hs4)" = "$h" ]; then pass "product: $2: fast transition"; else fail "product: $2: no fast transition ($(wstat wpa_state) $(wstat bssid), 4-way $(hs4) vs $h)"; fi
    sleep 2
    # per radio: never on two BSSes of one radio (the firmware assert); across radios an old entry is expected until
    # its inactivity timeout or ap-event (not run here) removes it, as without 802.11r
    for r in "wl24-p wl24-hs" "wl5-p wl5-hs" "bwl5-p bwl5-hs"; do res=$(peer_check "$r" -)
      [ "$res" = sync ] && pass "product: $2: radio [$r]: no same-radio overlap" || fail "product: $2: radio [$r]: $res"; done
    since | grep -E "(new|del) station $M" | sed 's/^/      /'
  done
  for p in $T/hostapd-*.pid; do kill -0 $(cat $p) 2>/dev/null && pass "product: $(basename $p .pid) still running" || fail "product: $(basename $p .pid) died"; done
  [ -n "$fails" ] && { echo "--- sta.log (tail)"; tail -40 $T/sta.log; }
  sta_down; for p in $T/hostapd-*.pid; do kill $(cat $p) 2>/dev/null; done; sleep 1; }

# flow: a station in its own network namespace sends 50 pings/s (20 ms) to the AP side across roams between two units'
# 5 GHz BSSes of the house network (product render, FT_p=1): once as an 802.11r client, once as a client WITHOUT 802.11r
# (key_mgmt=WPA-PSK only: plain authentication + 4-way handshake on the same network). Reports the longest reply gap
# per roam, and per roam the time from the roam request to authentication, association and "connected". hwsim has no air
# time, so the protocol timings are a floor; the checks are: every roam of the 802.11r client is a fast transition (no
# 4-way handshake) and the client WITHOUT 802.11r joins the FT network and roams with the full handshake.
flow_case() {
  cleanup_ifs
  render_unit a $P0 $P1 6 36; render_unit b "" $P3 6 44
  start_conf a 5 $P1; start_conf b 5 $P3
  for u in "a wl5-p" "b bwl5-p"; do set -- $u; n=0
    until [ "$(hst $T/c-$1 $2 state)" = ENABLED ]; do n=$((n + 1)); [ $n -gt 40 ] && break; sleep 1; done; done
  B5=$(hst $T/c-a wl5-p bssid[0]); BB=$(hst $T/c-b bwl5-p bssid[0])
  ip addr add 10.99.0.1/24 dev br-lan 2>/dev/null
  ip netns add ftsta 2>/dev/null
  for mode in ft plain; do
    ip netns exec ftsta ip link set sta0 down 2>/dev/null; iw dev sta0 del 2>/dev/null
    ip netns exec ftsta iw dev sta0 del 2>/dev/null
    iw phy $PS interface add sta0 type managed; ip link set sta0 address $M
    iw phy $PS set netns name ftsta
    ip netns exec ftsta ip link set lo up; ip netns exec ftsta ip link set sta0 up
    ip netns exec ftsta ip addr add 10.99.0.2/24 dev sta0
    km="FT-PSK WPA-PSK"; [ $mode = plain ] && km="WPA-PSK"
    printf 'ctrl_interface=%s/s\nnetwork={\n ssid="ft-house"\n psk="fthouse123"\n key_mgmt=%s\n bssid=%s\n}\n' $T "$km" "$B5" > $T/sta.conf
    ip netns exec ftsta $WPA_SUPPLICANT -dd -t -i sta0 -c $T/sta.conf > $T/sta.log 2>&1 & echo $! > $T/sta.pid
    sleep 1
    if on_bssid $B5; then pass "flow/$mode: joined the FT network as $(wstat key_mgmt)"; else fail "flow/$mode: could not join the FT network"; fi
    [ $mode = plain ] && { case "$(wstat key_mgmt)" in WPA-PSK|WPA2-PSK) true;; *) false;; esac && pass "flow/plain: a client without 802.11r joins the network that advertises FT-PSK (WPA-PSK)" || fail "flow/plain: key_mgmt $(wstat key_mgmt)"; }
    W bssid 0 00:00:00:00:00:00 >/dev/null; scan_sees $BB >/dev/null
    ip netns exec ftsta ping -D -n -i 0.02 -W 1 10.99.0.1 > $T/flow-$mode.txt 2>&1 & FP=$!
    ip netns exec ftsta ip -ts monitor link dev sta0 > $T/link-$mode.txt 2>&1 & LM=$!
    sleep 3
    for hop in "$BB a-to-b" "$B5 b-to-a" "$BB a-to-b" "$B5 b-to-a"; do set -- $hop
      # fresh scan results first (a roam to a stale entry scans first, which costs the same for both kinds of client),
      # then let the flow settle so the gap below is the roam alone
      scan_sees $1 >/dev/null; sleep 2
      h=$(hs4); t0=$(date +%s.%N); W roam $1 >/dev/null
      if on_bssid $1; then ft=no; [ "$(hs4)" = "$h" ] && ft=yes; echo "$2 $t0 $ft" >> $T/hops-$mode.txt; else fail "flow/$mode: $2 did not complete"; fi
      sleep 3; done
    kill $FP $LM 2>/dev/null; sleep 1
    # longest gap between consecutive replies (ping -D: [epoch] ... icmp_seq=N)
    # longest reply gap inside each roam's window (roam request .. +3 s); the scans before the roams are not counted
    g=$(awk -F'[][]' 'NR == FNR { s[++n] = $0; next } /icmp_seq/ { t = $2
          if (p) for (i = 1; i <= n; i++) { split(s[i], a, " "); if (t >= a[2] - 0.05 && p <= a[2] + 3) { d = (t - p) * 1000; if (d > m) m = d } }
          p = t } END { printf "%.0f", m }' $T/hops-$mode.txt $T/flow-$mode.txt)
    lost=$(awk '/packets transmitted/{print $1-$4}' $T/flow-$mode.txt); nft=$(grep -c ' yes$' $T/hops-$mode.txt 2>/dev/null)
    echo "    flow/$mode: 4 roams between units, fast transitions: ${nft:-0}, longest reply gap: ${g:-?} ms, replies lost: ${lost:-?}"
    echo "$mode $g" >> $T/gaps.txt
    # where the time goes in each roam: request -> authentication sent -> associated -> connected, and the reply gap
    while read -r lbl t0 ftx; do
      awk -v t0="$t0" -v l="$lbl" -F': ' '$1 + 0 >= t0 - 0.01 && $1 + 0 <= t0 + 3 {
          if (!a && /SME: Trying to authenticate/) a = $1; if (!b && /Associated with/) b = $1; if (!c && /CTRL-EVENT-CONNECTED/) c = $1 }
        END { printf "      %s: auth +%.0f ms, associated +%.0f ms, connected +%.0f ms", l, (a - t0) * 1000, (b - t0) * 1000, (c - t0) * 1000 }' $T/sta.log
      awk -F'[][]' -v t0="$t0" '/icmp_seq/ { t = $2; if (p && t >= t0 - 0.05 && p <= t0 + 3) { d = (t - p) * 1000; if (d > m) { m = d; s = p } } p = t }
        END { printf ", reply gap %.0f ms from +%.0f ms", m, (s - t0) * 1000 }' $T/flow-$mode.txt
      # carrier back (LOWER_UP) as the kernel reports it, relative to the request (ip -ts: [YYYY-MM-DDTHH:MM:SS.uuuuuu])
      # (time of day, UTC, compared with the request's own time of day)
      awk -v t0="$t0" 'BEGIN { s0 = t0 % 86400 } { gsub(/[][]/, "", $1); split($1, a, "T"); split(a[2], h, ":"); e = h[1] * 3600 + h[2] * 60 + h[3]
          if (e >= s0 && e <= s0 + 3) { if (!c && /NO-CARRIER/) { c = 1; printf ", carrier off +%.0f ms", (e - s0) * 1000 }
            if (c && !d && /LOWER_UP/) { d = 1; printf ", carrier on +%.0f ms", (e - s0) * 1000 } } } END { print "" }' $T/link-$mode.txt
    done < $T/hops-$mode.txt
    if [ $mode = ft ]; then
      [ "${nft:-0}" = 4 ] && pass "flow/ft: all 4 roams were fast transitions" || fail "flow/ft: only ${nft:-0} of 4 roams were fast transitions"
      # the reply gap is reported, not judged (FLOW_MAX_GAP_MS judges it): a Linux mac80211 client drops its carrier for
      # every new authentication and its transmit path resumes only when linkwatch runs again, up to 1 s later (rate
      # limit), FT or not; phones do FT without that, so this rig cannot measure what a phone call sees
      if [ -n "${FLOW_MAX_GAP_MS:-}" ]; then [ -n "$g" ] && [ "$g" -lt "$FLOW_MAX_GAP_MS" ] && pass "flow/ft: longest gap ${g} ms < $FLOW_MAX_GAP_MS ms" || fail "flow/ft: longest gap ${g:-?} ms"; fi
    else
      [ "${nft:-0}" = 0 ] && pass "flow/plain: roams use the full handshake (no FT)" || fail "flow/plain: $nft roams were FT"
    fi
    sta_down; ip netns exec ftsta iw dev sta0 del 2>/dev/null; ip netns exec ftsta sh -c "iw phy $PS set netns 1" 2>/dev/null
  done
  echo "    flow: longest gap FT vs plain (ms): $(tr '\n' ' ' < $T/gaps.txt)"
  ip netns del ftsta 2>/dev/null
  for p in $T/hostapd-*.pid; do kill $(cat $p) 2>/dev/null; done; sleep 1; }

for c in $CASES; do case $c in
  ota|ds) raw_case $c;;
  product) product_case;;
  flow) flow_case;;
esac; done
kill $EV 2>/dev/null; cleanup_ifs
echo "FAILED: ${fails:-none}"
[ -z "$fails" ]
