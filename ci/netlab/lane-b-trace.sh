#!/usr/bin/env bash
# Lane B: "which rule decides this?" (POST /api/firewall/trace) and the hit counters,
# checked against REAL packets.
#
# For every case the lane (1) asks the API which rule decides a connection, without
# sending anything, then (2) sends that connection for real and reads what the kernel
# did: did it get through, and which rules' nft counters moved. The answer is correct
# only when the verdict matches what happened AND the rule named as the decider is a
# rule whose counter moved (the default policy: the `#d-<chain>` counter). Cases cover
# forward and input, drop / reject / accept, host and port aliases, schedules (mocked
# clock), port forwards, NAT reflection, 1:1 NAT, ICMP, UDP, IPv4 and IPv6, a disabled
# rule, and traffic the router starts itself.
#
# Topology: lib.sh + IPv6 (see lane-b-firewall.sh).
# Result: /t/trace-result.json {"cases": N, "correct": M, "decider_verified": K}
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-b-trace.db
rm -f "$DB"
nl_write_installer_toml
FAKE=/t/lane-b-trace-fake-now
export PATRONUS_FAKE_TIME_FILE=$FAKE PATRONUS_SCHEDULE_TICK_SECS=1
echo "2026-10-12 10:00" > "$FAKE"   # a Monday morning

V6_CLIENT=fd00:50::10
V6_INET=2001:db8:100::10
V6_RTR_LAN=fd00:50::1

cat > "$NL_T/lb-tcp6.py" <<'EOF'
import socket, sys
s = socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.listen(64)
while True:
    c, a = s.accept(); c.sendall((a[0] + "\n").encode()); c.close()
EOF
cat > "$NL_T/tr-udp.py" <<'EOF'
# UDP echo server: tr-udp.py ADDR PORT [v6]
import socket, sys
fam = socket.AF_INET6 if len(sys.argv) > 3 else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    d, a = s.recvfrom(512); s.sendto(d, a)
EOF
cat > "$NL_T/tr-probe.py" <<'EOF'
# tr-probe.py PROTO SRC DST PORT -> accept | refused | timeout | unreach
import socket, subprocess, sys
proto, src, dst, port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
if proto in ("icmp", "icmpv6"):
    r = subprocess.run(["ping", "-c1", "-W2", "-I", src, dst], capture_output=True)
    print("accept" if r.returncode == 0 else "timeout"); sys.exit(0)
kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
s = socket.socket(fam, kind); s.settimeout(2.0)
try:
    s.bind((src, 0))
    if proto == "tcp":
        s.connect((dst, port)); print("accept")
    else:
        s.connect((dst, port)); s.send(b"ping"); s.recv(64); print("accept")
except ConnectionRefusedError:
    print("refused")
except socket.timeout:
    print("timeout")
except OSError as e:
    print("unreach" if e.errno in (101, 113) else "error:%s" % e)
EOF
cat > "$NL_T/tr-tags.py" <<'EOF'
# tr-tags.py < `nft -j list ruleset`  ->  {"12": packets, "n4f": .., "default:forward": ..}
import json, sys
d = json.load(sys.stdin); out = {}
for it in d.get("nftables", []):
    r = it.get("rule")
    if not r or r.get("table") != "patronus": continue
    last = (r.get("comment") or "").split()[-1:] or [""]
    t = last[0]
    if not t.startswith("#"): continue
    t = t[1:]
    key = t[1:] if t.startswith("r") else (t if t.startswith("n") else ("default:" + t[2:] if t.startswith("d-") else None))
    if key is None: continue
    for e in r.get("expr", []):
        if "counter" in e: out[key] = out.get(key, 0) + e["counter"]["packets"]
print(json.dumps(out))
EOF
cat > "$NL_T/tr-check.py" <<'EOF'
# tr-check.py NAME REAL TRACE.json BEFORE.json AFTER.json  -> prints one line, exit 1 when wrong
import json, sys
name, real, tf, bf, af = sys.argv[1:6]
t = json.load(open(tf)); b = json.load(open(bf)); a = json.load(open(af))
moved = {k for k, v in a.items() if v > b.get(k, 0)}
if "error" in t:
    print(f"WRONG {name}: the API said {t['error']}"); sys.exit(1)
v = t["verdict"]
want = {"accept": ["accept"], "drop": ["timeout"], "reject": ["refused"], "unreachable": ["unreach"]}[v]
d = t["decided_by"]
key = None
if d.get("id"): key = str(d["id"])
elif d.get("nat_id"): key = ("n%df" % d["nat_id"], "n%d" % d["nat_id"])
elif d["kind"] == "default": key = "default:" + d["chain"]
problems = []
if real not in want: problems.append(f"trace says {v}, the packet got '{real}'")
if not t["complete"]: problems.append("incomplete: " + "; ".join(t["unknown"]))
verified = False
if key is not None:
    keys = key if isinstance(key, tuple) else (key,)
    if not any(k in moved for k in keys): problems.append(f"decider {keys} ({d.get('name') or d.get('text')}) never counted; moved={sorted(moved)}")
    else: verified = True
tag = "ok" if not problems else "WRONG"
print(f"{tag} {name}: {v} by {d['kind']} {d.get('id') or d.get('nat_id') or ''} '{d.get('name') or d.get('text')}' real={real} decider_counted={verified}" + ("" if not problems else " :: " + " | ".join(problems)))
print("VERIFIED" if verified else "UNVERIFIED", file=sys.stderr)
sys.exit(1 if problems else 0)
EOF

add_v6() {
  R ip -6 addr add $V6_RTR_LAN/64 dev $NL_LAN_IF nodad
  R ip -6 addr add 2001:db8:113::2/64 dev $NL_WAN_IF nodad
  R ip -6 route add default via 2001:db8:113::1
  C ip -6 addr add $V6_CLIENT/64 dev lan0 nodad
  C ip -6 route add default via $V6_RTR_LAN
  ISP ip -6 addr add 2001:db8:113::1/64 dev up0 nodad
  ISP ip -6 addr add 2001:db8:100::1/64 dev down0 nodad
  ISP ip -6 route add fd00:50::/64 via 2001:db8:113::2
  ISP sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
  INET ip -6 addr add $V6_INET/64 dev inet0 nodad
  INET ip -6 route add default via 2001:db8:100::1
  for p in 9000 8080; do nl_bg INET python3 "$NL_T/lb-tcp6.py" :: $p; done
  nl_bg C python3 "$NL_T/lb-tcp6.py" :: 9000
  nl_bg R python3 "$NL_T/lb-tcp6.py" :: 2222
  for _ in $(seq 1 30); do INET python3 "$NL_T/nl-conn.py" $V6_INET 9000 >/dev/null 2>&1 && break; sleep 0.1; done
}
boot() {
  nl_up; add_v6
  for p in 7000 9001; do nl_bg INET python3 "$NL_T/nl-tcp.py" 0.0.0.0 $p; done
  for p in 5000 5353; do nl_bg INET python3 "$NL_T/tr-udp.py" 0.0.0.0 $p; done
  nl_bg C python3 "$NL_T/nl-tcp.py" 0.0.0.0 7001
  nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "boot: patronus apply failed"; }
  nl_ok "boot: patronus apply"
}
api_ok() { nl_api "$@"; case "$NL_CODE" in 2??) ;; *) nl_fail "$1 $2: HTTP $NL_CODE $(cat "$NL_OUT")" ;; esac; }
json_id() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["id"])' "$NL_OUT"; }
rule() { # NAME ACTION DEST PORT [extra json] [PROTO]
  local port=""
  [ -n "$4" ] && port=",\"port\":\"$4\""
  printf '{"name":"%s","chain":"forward","action":"%s","interface":"@lan","protocol":"%s","source":"any","destination":"%s"%s,"description":"%s","enabled":%s%s}' \
    "$1" "$2" "${6:-tcp}" "$3" "$port" "$1" "${EN:-true}" "${5:-}"
}

TAGS() { R nft -j list ruleset | python3 "$NL_T/tr-tags.py"; }
CASES=0; CORRECT=0; VERIFIED=0; BAD=()
# case NAME NS SRC DST PROTO PORT [IN]
case_() {
  local name=$1 ns=$2 src=$3 dst=$4 proto=$5 port=$6 in=${7:-auto}
  CASES=$((CASES + 1))
  TAGS > /tmp/tr-before.json
  local real
  real=$($ns python3 "$NL_T/tr-probe.py" "$proto" "$src" "$dst" "$port")
  sleep 0.4
  TAGS > /tmp/tr-after.json
  nl_api POST /firewall/trace "{\"src\":\"$src\",\"dst\":\"$dst\",\"proto\":\"$proto\",\"dport\":$port,\"in\":\"$in\"}"
  cp "$NL_OUT" /tmp/tr-trace.json
  [ "$NL_CODE" = 200 ] || { echo "WRONG $name: HTTP $NL_CODE $(cat /tmp/tr-trace.json)"; BAD+=("$name"); return 0; }
  local line st
  st=0; line=$(python3 "$NL_T/tr-check.py" "$name" "$real" /tmp/tr-trace.json /tmp/tr-before.json /tmp/tr-after.json 2>/tmp/tr-ver) || st=$?
  echo "$line"
  if [ $st -eq 0 ]; then CORRECT=$((CORRECT + 1)); else BAD+=("$name"); fi
  if grep -q '^VERIFIED' /tmp/tr-ver; then VERIFIED=$((VERIFIED + 1)); fi
  return 0
}

echo "=== boot + web UI"
boot
nl_expect_online
nl_web_start "$DB"
nl_login

echo "=== hit counters exist and count"
NL_NFT_RAW=1 nl_assert_nft_has "#d-forward" "#d-input"
nl_api GET /firewall/rules
python3 - "$NL_OUT" <<'PY'
import json, sys
rules = json.load(open(sys.argv[1]))
assert rules, "no rules"
print("rules:", len(rules))
PY

echo "=== configure"
ISP ip route replace 192.168.50.0/24 via $NL_RTR_WAN
ISP ip route add 203.0.113.50/32 via $NL_RTR_WAN
api_ok POST /firewall/aliases '{"name":"tr_bad","type":"host","entries":["198.51.100.20"]}'
api_ok POST /firewall/aliases '{"name":"tr_ports","type":"port","entries":["80"]}'
api_ok POST /firewall/rules "$(rule tr-block-9000 drop $NL_WWW 9000)"
BLOCK=$(json_id)
api_ok POST /firewall/rules "$(rule tr-reject-8080 reject $NL_WWW 8080)"
api_ok POST /firewall/rules "$(rule tr-alias-block drop '$tr_bad' '$tr_ports')"
api_ok POST /firewall/schedules '{"name":"tr_work","days":["mon","tue","wed","thu","fri"],"start":"09:00","end":"17:00"}'
api_ok POST /firewall/rules "$(rule tr-sched-block drop $NL_WWW 7000 ',"schedule":"tr_work"')"
api_ok POST /firewall/rules "$(rule tr-icmp-block drop $NL_BLOCKED '' '' icmp)"
api_ok POST /firewall/rules "$(rule tr-udp-block drop $NL_WWW 5000 '' udp)"
api_ok POST /firewall/rules "$(rule tr-v6-block drop $V6_INET 9000)"
api_ok POST /firewall/rules "$(EN=false rule tr-disabled drop $NL_WWW 9001)"
api_ok POST /firewall/nat '{"name":"tr-pf","rule_type":"DNAT","interface":"@wan","protocol":"tcp","external_port":"8022","target":"192.168.50.10:9000","reflection":true,"description":"tr-pf","enabled":true}'
api_ok POST /firewall/nat '{"name":"tr-pf2","rule_type":"DNAT","interface":"@wan","protocol":"tcp","external_port":"8044","target":"192.168.50.10:7001","description":"tr-pf2","enabled":true}'
api_ok POST /firewall/nat '{"name":"tr-1to1","rule_type":"1:1","interface":"@wan","external_address":"203.0.113.50","target":"192.168.50.10","description":"tr-1to1","enabled":true}'
api_ok POST /firewall/rules '{"name":"tr-allow-1to1","chain":"forward","action":"accept","interface":"@wan","protocol":"tcp","source":"any","destination":"192.168.50.10","port":"9000","description":"tr-allow-1to1","enabled":true}'
sleep 1

CL=$NL_CLIENT
echo "=== LAN client to the internet (forward)"
case_ lan-allowed-web          C $CL $NL_WWW tcp 80
case_ lan-block-rule-drop      C $CL $NL_WWW tcp 9000
case_ lan-reject-rule          C $CL $NL_WWW tcp 8080
case_ alias-and-port-alias     C $CL $NL_BLOCKED tcp 80
case_ alias-member-other-port  C $CL $NL_BLOCKED tcp 8080
case_ alias-nonmember-same-port C $CL $NL_WWW tcp 80
case_ disabled-rule-ignored    C $CL $NL_WWW tcp 9001
case_ icmp-blocked             C $CL $NL_BLOCKED icmp 0
case_ icmp-allowed             C $CL $NL_WWW icmp 0
case_ udp-blocked              C $CL $NL_WWW udp 5000
case_ udp-allowed              C $CL $NL_WWW udp 5353

echo "=== schedule at a mocked clock"
case_ schedule-inside-window   C $CL $NL_WWW tcp 7000
echo "2026-10-12 18:30" > "$FAKE"
for _ in $(seq 1 30); do grep -q tr-sched-block <<<"$(R nft list ruleset)" || break; sleep 0.5; done
case_ schedule-outside-window  C $CL $NL_WWW tcp 7000
echo "2026-10-12 10:00" > "$FAKE"
for _ in $(seq 1 30); do grep -q tr-sched-block <<<"$(R nft list ruleset)" && break; sleep 0.5; done
case_ schedule-back-inside     C $CL $NL_WWW tcp 7000

echo "=== IPv6"
case_ v6-block-rule            C $V6_CLIENT $V6_INET tcp 9000
case_ v6-allowed               C $V6_CLIENT $V6_INET tcp 8080
case_ v6-wan-to-lan-default    INET $V6_INET $V6_CLIENT tcp 9000

echo "=== to the router (input)"
case_ lan-to-router-web        C $CL $NL_RTR_LAN tcp 8443
case_ lan-to-router-ssh        C $CL $NL_RTR_LAN tcp 22
case_ lan-to-router-2222       C $CL $NL_RTR_LAN tcp 2222
case_ wan-to-router-ssh        INET $NL_WWW $NL_RTR_WAN tcp 22
case_ wan-to-router-web        INET $NL_WWW $NL_RTR_WAN tcp 8443
case_ v6-lan-to-router-2222    C $V6_CLIENT $V6_RTR_LAN tcp 2222

echo "=== from the WAN: default policy, port forward, 1:1, reflection"
case_ wan-to-lan-allowed-by-rule ISP 203.0.113.1 $CL tcp 9000
case_ wan-to-lan-default-drop  ISP 203.0.113.1 $CL tcp 9005
case_ port-forward-hit         ISP 203.0.113.1 $NL_RTR_WAN tcp 8022
case_ port-forward-other-port  ISP 203.0.113.1 $NL_RTR_WAN tcp 8023
case_ one-to-one-hit           ISP 203.0.113.1 203.0.113.50 tcp 9000
case_ one-to-one-other-port    ISP 203.0.113.1 203.0.113.50 tcp 9002
case_ port-forward-own-accept  ISP 203.0.113.1 $NL_RTR_WAN tcp 8044
case_ port-forward-own-miss    ISP 203.0.113.1 $NL_RTR_WAN tcp 8045
case_ nat-reflection           C $CL $NL_RTR_WAN tcp 8022

echo "=== router-generated traffic (output)"
case_ router-to-internet       R $NL_RTR_WAN $NL_WWW tcp 80 local
case_ router-to-blocked-port   R $NL_RTR_WAN $NL_WWW tcp 9000 local

echo "=== rule edits change the answer"
api_ok PUT /firewall/rules/$BLOCK "$(rule tr-block-9000 accept $NL_WWW 9000)"
sleep 1
case_ edited-to-accept         C $CL $NL_WWW tcp 9000
api_ok DELETE /firewall/rules/$BLOCK
sleep 1
case_ deleted-rule-default     C $CL $NL_WWW tcp 9000

echo
echo "cases=$CASES correct=$CORRECT decider_verified_by_counter=$VERIFIED"
printf '{"cases": %d, "correct": %d, "decider_verified": %d, "wrong": %s}\n' "$CASES" "$CORRECT" "$VERIFIED" \
  "$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${BAD[@]:-}")" | tee /t/trace-result.json
[ "$CASES" -ge 30 ] || nl_fail "fewer than 30 trace cases ($CASES)"
[ "$CORRECT" = "$CASES" ] || nl_fail "wrong answers: ${BAD[*]}"
nl_ok "all $CASES trace answers match what real packets did"
