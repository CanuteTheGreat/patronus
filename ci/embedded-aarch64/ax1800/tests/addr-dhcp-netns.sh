#!/bin/sh
# ap-addr back to DHCP, with a real bridge in a network namespace and a stand-in DHCP client that answers after a chosen
# time (or never), like busybox udhcpc: `deconfig` at once (the script then adds the fallback addresses), `bound` when the
# server answers, optionally a `renew` with ANOTHER address later. What it proves:
#  - while DHCP is still being asked, no link-local/fallback address is announced as "the new address" and confirm is refused;
#  - the old address stays up, so the owner cannot be locked out, and an unconfirmed trial brings everything back;
#  - the address announced and confirmed is the one the server gave, also when the lease changes meanwhile.
# Needs root (ip netns, unshare). Env: DELAYS="5 20 60 never"  QUICK=1 (short windows)  REPEAT=N
#   S=<ap-addr>  U=<udhcpc default.script>  (to run another version of the scripts, e.g. the one before a fix).
set -u
D=$(cd "$(dirname "$0")/.." && pwd)
S=${S:-$D/overlay/usr/libexec/patronus/ap-addr}; U=${U:-$D/overlay/usr/share/udhcpc/default.script}
DELAYS=${DELAYS:-"5 20 60 never"}; REPEAT=${REPEAT:-1}; QUICK=${QUICK:-0}
[ "$(id -u)" = 0 ] || { echo "SKIP: needs root"; exit 0; }
NS=rtg-adhcp-$$; ip netns add $NS 2>/dev/null || { echo "SKIP: no network namespaces"; exit 0; }
T=$(mktemp -d); pass=0; fail=0
cleanup() { for p in $(ip netns pids $NS 2>/dev/null); do kill "$p" 2>/dev/null; done; ip netns del $NS; rm -rf "$T"; }
trap cleanup EXIT
ok() { echo "PASS: $1"; pass=$((pass + 1)); }; no() { echo "FAIL: $1"; fail=$((fail + 1)); }
cat > "$T/fakedhcp" <<'F'
#!/bin/sh
# stand-in for `udhcpc -f -i IF -s SCRIPT -p PIDFILE ...`
while [ $# -gt 0 ]; do case $1 in -p) P=$2; shift;; -s) SC=$2; shift;; -i) interface=$2; shift;; esac; shift; done
export interface; echo $$ > "$P"
"$SC" deconfig
d=$(cat "$FAKE/delay"); [ "$d" = never ] && exec sleep 3600
sleep "$d"; ip=198.51.100.50 mask=24 router=198.51.100.1 dns=198.51.100.53 "$SC" bound
if [ -f "$FAKE/change" ]; then sleep "$(cat "$FAKE/change")"; ip=198.51.100.51 mask=24 router=198.51.100.1 dns=198.51.100.53 "$SC" renew; fi
exec sleep 3600
F
chmod +x "$T/fakedhcp"
RUN=$T/run; mkdir -p "$RUN"
# /run/systemd is hidden from the script: it would hand the trial to the host's systemd (outside the namespace) instead of setsid
A() { ip netns exec $NS unshare -m sh -c 'mount -t tmpfs t /run/systemd 2>/dev/null; exec "$@"' sh env AP_ENV=$T/ap.env AP_ADDR_RUN=$RUN AP_ADDR_TMP=$T AP_ADDR_NET=$T/net AP_ADDR_PIDDIR=$T AP_ADDR_UDHCPC_SCRIPT=$U AP_ADDR_DHCP=$T/fakedhcp FAKE=$T sh "$S" "$@"; }
V() { ip netns exec $NS ip -4 -o addr show dev br-lan; }
setup() { # old = static 192.0.2.10/24, new = DHCP
  for p in $(ip netns pids $NS 2>/dev/null); do kill "$p" 2>/dev/null; done
  ip netns exec $NS ip link del br-lan 2>/dev/null; rm -rf "$RUN"; mkdir -p "$RUN" "$T/net"; rm -f "$T"/ap.env* "$T/resolv.conf.auto" "$T/udhcpc-br-lan.pid"
  ip netns exec $NS sh -c 'ip link add br-lan type bridge; ip link set br-lan up; ip addr add 192.0.2.10/24 dev br-lan; ip route add default via 192.0.2.1'
  echo "AP_ADDR=192.0.2.10/24 AP_GW=192.0.2.1 AP_DNS=192.0.2.1" > "$T/ap.env.addr-prev"; echo "AP_ADDR=" > "$T/ap.env"
  echo "$1" > "$T/delay"; rm -f "$T/change"; [ -n "${2:-}" ] && echo "$2" > "$T/change"
  # the unit booted on DHCP earlier: its link-local fallback list is still in the run dir (what made the old script announce it)
  echo "169.254.52.86/16" > "$RUN/ap-addr.fallback"; }
has() { case "$1" in *"$2"*) return 0;; esac; return 1; }
lease_wait() { i=0; while [ $i -lt $2 ]; do case "$(A status)" in *"new=$1"*) return 0;; esac; sleep 1; i=$((i + 1)); done; return 1; }
dhcp_case() { # delay
  d=$1; if [ "$d" = never ]; then W=25; [ "$QUICK" = 1 ] && W=12; else W=$((d + 40)); [ "$QUICK" = 1 ] && W=$((d + 30)); fi
  L="dhcp after $d s"; [ -n "${2:-}" ] && L="$L, lease changes"; setup "$d" "${2:-}"
  A trial "$W" > /dev/null || { no "$L: trial start"; return; }
  sleep 4
  st=$(A status); a=$(V)
  if [ "$d" = never ] || [ "$d" -gt 4 ]; then
    has "$st" "pending=yes" && ! has "$st" "169.254" && ! has "$a" "169.254" && has "$a" "192.0.2.10/24" && has "$st" "waiting=dhcp" \
      && ok "$L: while DHCP is asked no link-local address is announced or added, the old address stays: $(echo $st)" || no "$L: waiting state: $(echo $st) / $(echo $a)"
    A confirm > /dev/null 2>&1 && no "$L: confirm accepted before any lease" || ok "$L: confirm refused while there is no lease"
  fi
  if [ "$d" = never ]; then
    left=$(( W - 4 )); sleep $((left + 8))
    a=$(V); r=$(ip netns exec $NS ip route show default)
    has "$a" "192.0.2.10/24" && ! has "$a" "169.254" && ! has "$a" "198.51.100" && has "$r" "via 192.0.2.1" && [ ! -e "$T/ap.env.addr-pending" ] && grep -q '^AP_ADDR=192.0.2.10/24' "$T/ap.env" \
      && ok "$L: no answer at all: reverted by itself, old address, route and settings back, nothing self-made left: $(echo $a)" || no "$L: revert: $a / $r / $(cat "$T/ap.env")"
    nrun=$(ip netns pids $NS | while read -r p; do tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null; echo; done | grep -c 'fakedhcp')
    [ "$nrun" = 0 ] && ok "$L: the DHCP client is stopped after the revert" || no "$L: DHCP client still running ($nrun)"
    return
  fi
  lease_wait "198.51.100.50/24" $((d + 10)) || { no "$L: lease never announced: $(A status | tr '\n' ' ')"; return; }
  has "$(A status)" "waiting=dhcp" && no "$L: still waiting after the lease" || ok "$L: the lease is announced as the new address"
  case "$(A status)" in *169.254*) no "$L: link-local announced";; esac
  if [ -n "${2:-}" ]; then # lease changes
    sleep "$2"; sleep 2
    lease_wait "198.51.100.51/24" 5 && ok "$L: lease changed, the NEW lease is announced" || no "$L: change not followed: $(A status | tr '\n' ' ')"
  fi
  A confirm > /dev/null 2>&1 && ok "$L: confirm accepted" || no "$L: confirm"
  sleep 3; a=$(V); want=198.51.100.50; [ -n "${2:-}" ] && want=198.51.100.51
  has "$a" "$want/24" && ! has "$a" "192.0.2.10/" && ! has "$a" "169.254" && [ -n "$(ip netns exec $NS ip route show default | grep "via 198.51.100.1")" ] \
    && ok "$L: confirmed: the leased address $want only, default route via the lease: $(echo $a)" || no "$L: after confirm: $a"
  grep -q '^AP_ADDR=$' "$T/ap.env" && ok "$L: settings stay DHCP" || no "$L: ap.env: $(cat "$T/ap.env")"
}
lateleaserevert() { # lease arrives, nobody confirms: everything of the trial goes
  L="dhcp after 3 s, unconfirmed"; setup 3; A trial 14 > /dev/null; sleep 8
  has "$(V)" "198.51.100.50/24" || no "$L: no lease address in the trial: $(V)"
  sleep 12; a=$(V); r=$(ip netns exec $NS ip route show default)
  has "$a" "192.0.2.10/24" && ! has "$a" "198.51.100" && ! has "$a" "169.254" && has "$r" "via 192.0.2.1" && ok "$L: reverted: old address back, lease address gone: $(echo $a)" || no "$L: $a / $r"
}
n=0; while [ $n -lt "$REPEAT" ]; do n=$((n + 1)); [ "$REPEAT" -gt 1 ] && echo "--- repeat $n of $REPEAT"
  for d in $DELAYS; do dhcp_case "$d"; done
  [ "$QUICK" = 1 ] || { dhcp_case 5 6; lateleaserevert; }
done
echo "address back to DHCP: $pass passed, $fail failed"; [ $fail -eq 0 ]
