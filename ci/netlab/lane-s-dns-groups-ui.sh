#!/usr/bin/env bash
# Lane S (UI): per-group DNS filtering driven in a real browser (ci/dns-groups-e2e.py, Playwright + Firefox) against
# the shipped patronus-web in the netlab router with a real Unbound: the "Filtering policies" card (built-ins, a
# policy made with a list ticked, edited, assigned to a group and a device with one select each, deleted), the
# "Test this device" answer, the same selects on the Segmentation page, and the layout at 1280 and 390 px in light
# and dark. The behaviour behind it is proven with real queries from three client namespaces by lane-s-dns-groups.sh.
set -Eeuo pipefail
. "$(dirname "$0")/lib.sh"

DB=/t/lane-s-dnsg-ui.db
UP=198.51.100.56
LS=198.51.100.57
L=$NL_T/dnsg-ui-lists
PW=/opt/pw
export PATRONUS_DNSFILTER_TICK_SECS=1
[ -x "$PW/bin/playwright" ] || nl_fail "Playwright/Firefox are not preinstalled at $PW (ci/netlab/run.sh does it before the scenarios start)"
[ -f "$NL_T/dns-groups-e2e.py" ] || { echo "SKIP lane-s-dns-groups-ui: ci/dns-groups-e2e.py was not copied next to the scenarios"; exit 0; }
rm -f "$DB" "$NL_T/nl-jar"
nl_write_installer_toml
pkill -x unbound 2>/dev/null || true; rm -f /run/unbound.pid
rm -rf /var/lib/patronus/dnsbl /var/log/unbound "$L"; mkdir -p "$L"
trap 'rc=$?; set +e; pkill -x unbound 2>/dev/null; rm -f /run/unbound.pid /run/openrc/started/unbound; exit $rc' EXIT
printf '0.0.0.0 ads1.adnet.lab.example\n0.0.0.0 ads2.adnet.lab.example\n' > "$L/ui.hosts"
unbound_alive() { ps -eo stat=,comm= | awk '$2=="unbound" && $1 !~ /^Z/ {f=1} END{exit !f}'; }

cat > "$NL_T/dnsg-http.py" <<'PY'
import functools, http.server, socketserver, sys
addr, port, root = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class S(http.server.ThreadingHTTPServer):
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = addr, port
S((addr, port), functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)).serve_forever()
PY
nl_boot "$DB"
INET ip addr add $UP/24 dev inet0; INET ip addr add $LS/24 dev inet0
nl_bg INET dnsmasq --no-daemon --no-resolv --no-hosts --user=root --bind-interfaces \
  --listen-address=$UP --pid-file=/tmp/nl-dnsmasq-up.pid --address=/lab.example/$NL_WWW
nl_bg INET sh -c "exec python3 $NL_T/dnsg-http.py $LS 8000 $L > $NL_T/dnsg-lists.log 2>&1"
for _ in $(seq 1 40); do INET bash -c "exec 3<>/dev/tcp/$LS/8000" 2>/dev/null && break; sleep 0.25; done
sqlite3 "$DB" "INSERT INTO seg_groups (name, description, intra, internet, quarantine, builtin) VALUES ('g-ui','','1','allow',0,0);
 INSERT INTO seg_devices (name, mac, group_id, kind, segment, ip4, state, created_at) VALUES
  ('d-ui','02:aa:00:00:77:01',(SELECT id FROM seg_groups WHERE name='g-ui'),'wired','@lan','192.168.50.77','active',0)"
nl_web_start "$DB"; nl_login
nl_api_ok "dns settings" PUT /dns/settings "{\"mode\":\"resolver\",\"dnssec\":false,\"upstreams\":\"$UP\",\"log_queries\":false}"
nl_wait 30 unbound_alive || nl_fail "unbound is not running"
SHOTS=$NL_T/dnsg-shots
out=$(C env BASE_URL="$NL_UI" E2E_USER=admin E2E_PASSWORD="$NL_PASS" E2E_LIST_URL="http://$LS:8000/ui.hosts" \
      E2E_BLOCKED=ads1.adnet.lab.example E2E_SHOTS="$SHOTS" "$PW/bin/python" "$NL_T/dns-groups-e2e.py" firefox 2>&1) && rc=0 || rc=$?
echo "$out"
[ "$rc" = 0 ] || nl_fail "the per-group DNS filtering page e2e failed (exit $rc)"
nl_ok "Filtering policies card driven in Firefox: $(grep -c '^PASS:' <<<"$out") checks"
nl_web_stop
echo "PASS lane-s-dns-groups-ui"
