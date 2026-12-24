#!/usr/bin/env bash
# Benchmark (not a CI lane: shared hosts make speed numbers noisy; run by hand with `lab-run.sh`).
# Lane B cost: what the per-rule hit counters (and a long rule list) cost the data path.
#
# The router forwards between a LAN client and a server behind the WAN. The user rules are
# rendered by the product from the store (60 and 1,000 distinct drop rules that do not
# match the test flow, with the allow rule for the test flow LAST, so every NEW flow walks
# the whole list). Variants: 0, 60 and 1,000 rules, each with the counters as shipped and
# with the counters stripped from the very same ruleset.
#
# Per variant, measured: bulk TCP throughput (4 streams, iperf3), UDP loss at a fixed rate,
# new connections per second (the path that walks the rule list), host CPU use during the
# bulk run, kernel memory the ruleset took, and (1,000 rules) the web service's own cost:
# RSS, CPU while the hit sampler runs, API latency of rules list and trace.
# Writes /t/cost-result.json. No assertion on speed (a shared host); it asserts only that
# nothing was lost on the way and that the numbers exist.
set -euo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/cost.db
RESULT=/t/cost-result.json
rm -f "$DB" "$RESULT"
nl_write_installer_toml
command -v iperf3 >/dev/null || nl_fail "iperf3 is not installed in the lab"

cpu_sample() { awk '/^cpu /{busy=$2+$3+$4+$7+$8+$9; idle=$5+$6; print busy, idle}' /proc/stat; }
cpu_pct() { # BUSY0 IDLE0 BUSY1 IDLE1
  python3 -c 'import sys; b0,i0,b1,i1=map(int,sys.argv[1:5]); print(round(100.0*(b1-b0)/max(1,(b1-b0)+(i1-i0)),1))' "$@"
}
memkb() { awk '/^(MemAvailable):/{print $2}' /proc/meminfo; }
slab_unrec_kb() { awk '/^SUnreclaim:/{print $2}' /proc/meminfo; }

# N user rules straight into the store (the product renders them like any other rule)
add_rules() { # N
  python3 - "$DB" "$1" <<'PY'
import sqlite3, sys, time
db, n = sys.argv[1], int(sys.argv[2])
c = sqlite3.connect(db, timeout=30)
now = int(time.time())
c.execute("delete from firewall_rules where name like 'cost-%'")
rows = []
for i in range(n):
    a, b = divmod(i, 250)
    rows.append((f"cost-{i}", 1, "forward", "drop", f"10.{50 + a}.{b + 1}.0/24", None, "tcp", None,
                 '{"Single":%d}' % (20000 + i % 4000), None, None, f"cost rule {i}", 5, "user", now, now, 0))
c.executemany(
    "insert into firewall_rules (name, enabled, chain, action, source, destination, protocol, sport, dport,"
    " interface_in, interface_out, comment, priority, origin, created_at, updated_at, log)"
    " values (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
# the allow rule of the test flow comes LAST (after all of them, before the default LAN allow)
c.execute("delete from firewall_rules where name = 'cost-allow'")
c.execute("insert into firewall_rules (name, enabled, chain, action, source, destination, protocol, sport, dport,"
          " interface_in, interface_out, comment, priority, origin, created_at, updated_at, log)"
          " values ('cost-allow',1,'forward','accept','192.168.50.0/24',null,'tcp',null,null,null,null,'cost allow',6,'user',?,?,0)", (now, now))
c.commit()
PY
}

strip_counters() { # reload the very same ruleset without the counters
  R nft list ruleset >/t/cost-rs.nft
  python3 - <<'PY'
import re
s = open("/t/cost-rs.nft").read()
s = re.sub(r" counter packets \d+ bytes \d+", "", s)
open("/t/cost-rs-nocounter.nft", "w").write("flush ruleset\n" + s)
PY
  R nft -f /t/cost-rs-nocounter.nft
}

CPS_PY=/t/cost-cps.py
cat >"$CPS_PY" <<'PY'
import asyncio, sys, time
host, port, secs, conc = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), int(sys.argv[4])
ok = fail = 0
async def worker(end):
    global ok, fail
    while time.time() < end:
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 3)
            w.close()
            ok += 1
        except Exception:
            fail += 1
async def main():
    end = time.time() + secs
    await asyncio.gather(*[worker(end) for _ in range(conc)])
asyncio.run(main())
print(ok, fail)
PY

measure() { # LABEL
  local label=$1 b0 i0 b1 i1 tcp udp loss cps ok fail cpu
  # new connections per second through the whole rule list
  read -r ok fail < <(C python3 "$CPS_PY" $NL_WWW 9000 8 48)
  cps=$(python3 -c "print(round($ok/8.0))")
  # bulk TCP, 4 streams
  read -r b0 i0 < <(cpu_sample)
  C iperf3 -c $NL_WWW -t 8 -P 4 -J >"$NL_OUT" 2>/dev/null || { cat "$NL_OUT"; nl_fail "iperf3 tcp"; }
  read -r b1 i1 < <(cpu_sample)
  cpu=$(cpu_pct "$b0" "$i0" "$b1" "$i1")
  tcp=$(nl_json "$NL_OUT" "round(d['end']['sum_received']['bits_per_second']/1e6)")
  # UDP at a fixed rate: loss
  C iperf3 -c $NL_WWW -u -b 100M -t 6 -J >"$NL_OUT" 2>/dev/null || { cat "$NL_OUT"; nl_fail "iperf3 udp"; }
  loss=$(nl_json "$NL_OUT" "round(d['end']['sum']['lost_percent'],3)")
  echo "    $label: tcp ${tcp} Mbit/s, host cpu ${cpu}%, udp loss ${loss}%, ${cps} new connections/s (failed $fail)"
  VARS+=("{\"variant\":\"$label\",\"tcp_mbit\":$tcp,\"host_cpu_pct\":$cpu,\"udp_loss_pct\":$loss,\"cps\":$cps,\"cps_failed\":$fail}")
}

echo "=== boot, start the iperf3 server behind the WAN"
nl_boot "$DB"
INET iperf3 -s -D
sleep 1
VARS=()
MEM=()

REPS=${COST_REPS:-3}
for N in 0 60 1000; do
  echo "=== $N rules (the product renders them from the store; $REPS rounds, counters and stripped, interleaved)"
  M0=$(memkb); U0=$(slab_unrec_kb)
  if [ "$N" -gt 0 ]; then add_rules "$N"; fi
  nl_apply "$DB" || { cat "$NL_OUT"; nl_fail "apply with $N rules"; }
  M1=$(memkb); U1=$(slab_unrec_kb)
  if [ "$N" -gt 0 ]; then
    RULES=$(R nft -s list chain inet patronus forward | grep -c 'cost rule' || true)
    [ "$RULES" -ge "$N" ] || nl_fail "only $RULES of $N rules are in the forward chain"
    MEM+=("{\"rules\":$N,\"in_ruleset\":$RULES,\"mem_available_delta_kb\":$((M0 - M1)),\"slab_unreclaimable_delta_kb\":$((U1 - U0))}")
  fi
  for rep in $(seq 1 "$REPS"); do
    nl_apply "$DB" >/dev/null
    measure "$N rules, counters"
    strip_counters
    measure "$N rules, no counters"
  done
  nl_apply "$DB" >/dev/null
done

echo "=== the web service with 1,000 rules"
nl_web_start "$DB"; nl_login
sleep 12   # the sampler has run a few times
RSS=$(ps -o rss= -p "$NL_WEB_PID" | tr -d ' ')
T0=$(awk '{print $14+$15}' /proc/"$NL_WEB_PID"/stat); S0=$SECONDS
sleep 20
T1=$(awk '{print $14+$15}' /proc/"$NL_WEB_PID"/stat); S1=$SECONDS
WEBCPU=$(python3 -c "print(round(100.0*($T1-$T0)/100.0/($S1-$S0),2))")
t() { local s e; s=$(date +%s%N); "$@" >/dev/null; e=$(date +%s%N); echo $(( (e - s) / 1000000 )); }
nl_api GET /firewall/rules; [ "$NL_CODE" = 200 ] || nl_fail "list rules: $NL_CODE"
LIST_MS=$(t nl_api GET /firewall/rules)
HITS_MS=$(t nl_api GET /firewall/rules/hits)
TRACE_MS=$(t nl_api POST /firewall/trace "{\"src\":\"$NL_CLIENT\",\"dst\":\"$NL_WWW\",\"proto\":\"tcp\",\"dport\":9000}")
nl_api POST /firewall/trace "{\"src\":\"$NL_CLIENT\",\"dst\":\"$NL_WWW\",\"proto\":\"tcp\",\"dport\":9000}"
[ "$(nl_json "$NL_OUT" "d['verdict']")" = accept ] || nl_fail "trace over 1,000 rules: $(cat "$NL_OUT")"
[ "$(nl_json "$NL_OUT" "d['decided_by']['name']")" = cost-allow ] || nl_fail "trace names the wrong rule: $(cat "$NL_OUT")"
WEB="{\"rules\":1000,\"rss_kb\":$RSS,\"cpu_pct_20s\":$WEBCPU,\"list_rules_ms\":$LIST_MS,\"hits_ms\":$HITS_MS,\"trace_ms\":$TRACE_MS}"
nl_ok "web service with 1,000 rules: rss ${RSS} kB, cpu ${WEBCPU}% (sampler running), list ${LIST_MS} ms, trace ${TRACE_MS} ms (names cost-allow)"
nl_web_stop

python3 - "$WEB" "${VARS[@]}" <<PY
import json, statistics, sys
web = json.loads(sys.argv[1]); runs = [json.loads(a) for a in sys.argv[2:]]
mem = json.loads("[" + '''$(IFS=,; echo "${MEM[*]}")''' + "]")
by = {}
for r in runs:
    by.setdefault(r["variant"], []).append(r)
summary = []
for name, rs in by.items():
    def med(k): return statistics.median(x[k] for x in rs)
    def rng(k): return [min(x[k] for x in rs), max(x[k] for x in rs)]
    summary.append({"variant": name, "rounds": len(rs), "tcp_mbit_median": med("tcp_mbit"), "tcp_mbit_range": rng("tcp_mbit"),
                    "udp_loss_pct_median": med("udp_loss_pct"), "udp_loss_pct_range": rng("udp_loss_pct"),
                    "cps_median": med("cps"), "cps_range": rng("cps"), "host_cpu_pct_median": med("host_cpu_pct"),
                    "cps_failed_total": sum(x["cps_failed"] for x in rs)})
json.dump({"summary": summary, "runs": runs, "memory": mem, "web": web, "cpus": $(nproc)}, open("$RESULT", "w"), indent=1)
for x in summary:
    print(f"{x['variant']:28s} tcp {x['tcp_mbit_median']:>7} Mbit/s {x['tcp_mbit_range']}  loss {x['udp_loss_pct_median']}%  cps {x['cps_median']} {x['cps_range']}  cpu {x['host_cpu_pct_median']}%  failed {x['cps_failed_total']}")
PY
pkill -x iperf3 || true
nl_down
echo "LANE B COST: DONE"
