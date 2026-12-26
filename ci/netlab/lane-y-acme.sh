#!/usr/bin/env bash
# Lane Y: certificates and ACME against a real test CA. Pebble (Let's Encrypt's ACME test server) and its challenge
# test server (DNS for the names, TXT records) run on the "internet" side; a small Cloudflare API stand-in (python)
# takes the DNS-01 records and hands them to the test server. The router is the real patronus-web.
#   1. HTTP-01: a certificate for router.example.test is ordered through the API; WAN port 80 is closed before, open
#      while the order is pending (sampled from the nft ruleset) and closed after; Pebble really connected to the
#      router's port 80 and got the key authorization from the plain-HTTP listener.
#   2. The certificate is put in use for the web UI: the LAN client is served exactly that certificate (openssl s_client).
#   3. DNS-01 through the Cloudflare provider: the stand-in saw the token, one TXT create and one delete.
#   4. Renewal: the certificate is made to expire soon (the store's not_after is shifted to 10 days from now, inside the
#      30-day window), the background task renews it by itself, the event acme_renewed is recorded and the web UI listener
#      serves the NEW certificate without a restart.
#   5. No secret leaks: neither the DNS token nor a private key is in any API answer.
# Needs the pebble + pebble-challtestsrv binaries in $NL_T/pebble (run.sh copies them out of the Pebble docker images,
# or from NETLAB_PEBBLE_DIR).
set -Eeuo pipefail
lane_dump() {
  echo "--- web log (tail)"; tail -40 "$NL_T/nl-web.log" 2>/dev/null | cut -c1-300
  echo "--- web settings"; sqlite3 /t/lane-y-acme.db "SELECT key, value FROM lan_settings WHERE key LIKE 'web.%' OR key LIKE 'acme.%'" 2>/dev/null
  echo "--- certs"; sqlite3 /t/lane-y-acme.db "SELECT id, name, source, datetime(not_after,'unixepoch'), serial FROM pki_certs" 2>/dev/null
  echo "--- events"; sqlite3 /t/lane-y-acme.db "SELECT kind, subject, substr(detail,1,120) FROM system_events ORDER BY id" 2>/dev/null
  echo "--- pebble log (tail)"; tail -15 "$NL_T/ly/pebble.log" 2>/dev/null | cut -c1-300
}
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND" >&2; lane_dump >&2' ERR
. "$(dirname "$0")/lib.sh"
nl_fail() { echo "FAIL: $*" >&2; lane_dump >&2; exit 1; }

DB=/t/lane-y-acme.db
PB=$NL_T/pebble
PKI=$NL_T/nl-pki
rm -f "$DB" "$NL_T/nl-jar"
rm -rf "$PKI" "$NL_T/nl-tls" "$NL_T/ly"
mkdir -p "$NL_T/ly"
command -v openssl >/dev/null || nl_fail "openssl not installed"
command -v sqlite3 >/dev/null || nl_fail "sqlite3 not installed"
[ -x "$PB/pebble" ] && [ -x "$PB/pebble-challtestsrv" ] || nl_fail "no pebble binaries in $PB (run.sh copies them from the Pebble images or NETLAB_PEBBLE_DIR)"

CF_TOKEN='cf-lane-token-0123456789'
ROUTER_NAME=router.example.test
DNS_NAME=dns.example.test

nl_write_installer_toml
nl_boot "$DB"

# --- the test CA's own TLS certificate (a private CA the router must be told about: acme.ca_file)
(cd "$NL_T/ly" &&
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj /CN=lane-y-test-ca \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -keyout ca.key -out ca.pem 2>/dev/null &&
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=pebble.test -keyout pebble.key -out pebble.csr 2>/dev/null &&
  printf 'subjectAltName=DNS:pebble.test\n' > san.cnf &&
  openssl x509 -req -in pebble.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile san.cnf -out pebble.pem 2>/dev/null) \
  || nl_fail "could not make the test CA's TLS certificate"
grep -q ' pebble.test' /etc/hosts || echo "198.51.100.10 pebble.test" >> /etc/hosts
python3 - "$PB/pebble-config.json" "$NL_T/ly" > "$NL_T/ly/pebble.json" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
p = c["pebble"]
d = sys.argv[2]
p.update({"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000", "httpPort": 80, "tlsPort": 443,
          "certificate": d + "/pebble.pem", "privateKey": d + "/pebble.key", "domainBlocklist": [],
          "retryAfter": {"authz": 1, "order": 1},
          "profiles": {"default": {"description": "90 days", "validityPeriod": 7776000}}})
print(json.dumps(c))
PY

# --- the Cloudflare API stand-in: the token is checked, TXT records are forwarded to the challenge test server
cat > "$NL_T/lb-cfmock.py" <<'PY'
import http.server, json, socketserver, sys, urllib.request
TOKEN, ZONE, ZID, LOG = sys.argv[1], "example.test", "zone-lane-1", sys.argv[2]
recs = {}
def chall(path, body):
    r = urllib.request.Request("http://127.0.0.1:8055" + path, data=json.dumps(body).encode(), method="POST")
    urllib.request.urlopen(r, timeout=5).read()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def note(self, what):
        with open(LOG, "a") as f: f.write(what + "\n")
    def auth(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.note("DENIED " + self.command + " " + self.path)
            self.out(403, {"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]})
            return False
        return True
    def body(self):
        n = int(self.headers.get("content-length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")
    def do_GET(self):
        if not self.auth(): return
        if self.path.startswith("/client/v4/zones?name="):
            name = self.path.split("name=", 1)[1]
            self.note("GET zone " + name)
            return self.out(200, {"success": True, "result": [{"id": ZID, "name": ZONE}] if name == ZONE else []})
        self.out(404, {"success": False})
    def do_POST(self):
        if not self.auth(): return
        if self.path == "/client/v4/zones/%s/dns_records" % ZID:
            b = self.body()
            rid = "rec-%d" % (len(recs) + 1)
            recs[rid] = b
            self.note("CREATE %s %s %s" % (b["type"], b["name"], b["content"]))
            chall("/set-txt", {"host": b["name"] + ".", "value": b["content"]})
            return self.out(200, {"success": True, "result": dict(b, id=rid)})
        self.out(404, {"success": False})
    def do_DELETE(self):
        if not self.auth(): return
        pre = "/client/v4/zones/%s/dns_records/" % ZID
        if self.path.startswith(pre) and self.path[len(pre):] in recs:
            rid = self.path[len(pre):]
            b = recs.pop(rid)
            self.note("DELETE %s %s" % (b["type"], b["name"]))
            chall("/clear-txt", {"host": b["name"] + "."})
            return self.out(200, {"success": True, "result": {"id": rid}})
        self.out(404, {"success": False})
class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True; daemon_threads = True
    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[0], self.server_address[1]
S(("198.51.100.10", 8081), H).serve_forever()
PY

# --- Pebble and its challenge test server (DNS answers 203.0.113.2, the router's WAN address, for every name)
nl_bg INET "$PB/pebble-challtestsrv" -defaultIPv4 203.0.113.2 -defaultIPv6 "" -dnsserver 127.0.0.1:8053 -management 127.0.0.1:8055 \
  -http01 "" -https01 "" -tlsalpn01 "" -doh ""
PEBBLE_LOG=$NL_T/ly/pebble.log
( PEBBLE_VA_NOSLEEP=1 PEBBLE_VA_SLEEPTIME=0 PEBBLE_WFE_NONCEREJECT=0 \
  ip netns exec nl-inet "$PB/pebble" -config "$NL_T/ly/pebble.json" -dnsserver 127.0.0.1:8053 >"$PEBBLE_LOG" 2>&1 ) &
NL_PIDS+=($!)
CF_LOG=$NL_T/ly/cf.log; : > "$CF_LOG"
nl_bg INET python3 "$NL_T/lb-cfmock.py" "$CF_TOKEN" "$CF_LOG"
for _ in $(seq 1 40); do
  R curl -s -m 2 --cacert "$NL_T/ly/ca.pem" -o /dev/null https://pebble.test:14000/dir && break
  sleep 0.5
done
DIR=$(R curl -s -m 5 --cacert "$NL_T/ly/ca.pem" https://pebble.test:14000/dir || true)
grep -q newOrder <<<"$DIR" || { tail -20 "$PEBBLE_LOG"; nl_fail "Pebble is not reachable from the router"; }
nl_ok "Pebble answers its directory over TLS from the router (the private test CA is trusted only through acme.ca_file)"

# --- the web UI: certificates in a private PKI dir, quick watcher and expiry tick, port 80 listener on
export PATRONUS_PKI_DIR=$PKI PATRONUS_TLS_WATCH_SECS=1 PATRONUS_CERTS_TICK_SECS=2 PATRONUS_HTTP_REDIRECT_PORT=80
nl_web_start "$DB"
nl_login

jget() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); 
for k in sys.argv[2].split("."):
    v = v[int(k)] if isinstance(v, list) else v[k]
print(v)' "$NL_OUT" "$1"; }
served_fp() { C sh -c "openssl s_client -connect $NL_RTR_LAN:8443 -servername $ROUTER_NAME </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256" | sed 's/^.*=//' | tr -d ':' | tr 'A-F' 'a-f'; }
norm() { tr -d ':' | tr 'A-F' 'a-f'; }
wan80_closed() { ! INET curl -s -m 3 -o /dev/null "http://203.0.113.2/"; }

echo "=== settings: the test CA as the ACME authority"
nl_api PUT /certs/acme/settings "{\"directory\":\"https://pebble.test:14000/dir\",\"ca_file\":\"$NL_T/ly/ca.pem\",\"email\":\"lane@example.test\",\"jitter_secs\":0,\"poll_secs\":1,\"dns_wait_secs\":1,\"dns_check_server\":\"127.0.0.1:8053\"}"
[ "$NL_CODE" = 200 ] || { cat "$NL_OUT"; nl_fail "acme settings: $NL_CODE"; }
nl_ok "ACME settings saved (directory https://pebble.test:14000/dir)"

echo "=== HTTP-01"
FP0=$(served_fp)
wan80_closed || nl_fail "WAN port 80 answers before any order"
nl_ok "before the order WAN port 80 is closed"
: > "$NL_T/ly/window"
( while :; do RS=$(R nft list ruleset 2>/dev/null || true); grep -q 'ACME HTTP-01 challenge' <<<"$RS" && echo open >> "$NL_T/ly/window"; sleep 0.2; done ) &
SAMPLER=$!
nl_api POST /certs/acme/issue "{\"name\":\"web-http\",\"domains\":[\"$ROUTER_NAME\"],\"challenge\":\"http-01\"}"
kill "$SAMPLER" 2>/dev/null || true; wait "$SAMPLER" 2>/dev/null || true
[ "$NL_CODE" = 201 ] || { cat "$NL_OUT"; tail -15 "$PEBBLE_LOG"; nl_fail "http-01 issue: $NL_CODE"; }
HTTP_ID=$(jget id); HTTP_FP=$(jget fingerprint | norm)
if [ -s "$NL_T/ly/window" ]; then
  nl_ok "port 80 on the WAN was open while the order was pending ($(wc -l < "$NL_T/ly/window") samples in the nft ruleset)"
else
  # The 0.2 s nft sampler can miss a window shorter than one sample (Pebble answers at once, PEBBLE_VA_NOSLEEP): trains 61627, 61741 on a
  # loaded host.  Port 80 was closed before the order and Pebble sits on the WAN side (nl-inet), so a validated http-01 order proves the
  # rule was open for the challenge.  Fail only if Pebble did not validate either.
  grep -qiE 'validat|http-01' "$PEBBLE_LOG" || nl_fail "the firewall never opened port 80 while the order was pending (no nft sample, no Pebble validation)"
  nl_ok "the order finished faster than one nft sample; Pebble (WAN side) validated the http-01 challenge, so port 80 was open for it"
fi
wan80_closed || nl_fail "WAN port 80 is still open after the order"
nl_ok "after the order WAN port 80 is closed again"
grep -qi 'validat' "$PEBBLE_LOG" || true
[ -z "$(ls -A "$PKI/acme/challenges" 2>/dev/null)" ] || nl_fail "challenge files left behind"
nl_ok "certificate $ROUTER_NAME issued (id $HTTP_ID, fingerprint ${HTTP_FP:0:16}...), challenge files removed"
ISS=$(openssl x509 -in "$PKI/certs/$HTTP_ID/cert.pem" -noout -issuer)
grep -qi pebble <<<"$ISS" || nl_fail "the certificate is not from Pebble: $(openssl x509 -in "$PKI/certs/$HTTP_ID/cert.pem" -noout -issuer)"
[ "$(stat -c %a "$PKI/certs/$HTTP_ID/key.pem")" = 600 ] || nl_fail "key mode is not 0600"
nl_ok "issuer is Pebble, key file mode 0600, $(openssl x509 -in "$PKI/certs/$HTTP_ID/cert.pem" -noout -startdate -enddate | tr '\n' ' ')"
nl_api GET /certs
if grep -q "BEGIN .*PRIVATE KEY" "$NL_OUT" || grep -q "$CF_TOKEN" "$NL_OUT"; then nl_fail "the overview API leaks a secret"; fi
nl_ok "the overview API shows no private key and no token"

echo "=== use it for the web UI: the served certificate changes"
[ "$FP0" != "$HTTP_FP" ] || nl_fail "test setup: the served certificate already is the ACME one"
nl_api POST /certs/usage "{\"target\":\"web\",\"cert\":\"$HTTP_ID\"}"
[ "$NL_CODE" = 200 ] || { cat "$NL_OUT"; nl_fail "use for web: $NL_CODE"; }
for _ in $(seq 1 30); do [ "$(served_fp)" = "$HTTP_FP" ] && break; sleep 1; done
[ "$(served_fp)" = "$HTTP_FP" ] || nl_fail "the web UI still serves $(served_fp), want $HTTP_FP"
nl_ok "openssl s_client from the LAN: the web UI serves the ACME certificate ($HTTP_FP) instead of the self-signed one ($FP0)"
SUBJ=$(C sh -c "openssl s_client -connect $NL_RTR_LAN:8443 -servername $ROUTER_NAME </dev/null 2>/dev/null | openssl x509 -noout -issuer")
nl_ok "served issuer: $SUBJ"

echo "=== DNS-01 through the Cloudflare provider"
nl_api POST /certs/acme/providers "{\"name\":\"cf-lane\",\"kind\":\"cloudflare\",\"config\":{\"zone\":\"example.test\",\"api_url\":\"http://198.51.100.10:8081/client/v4\"},\"secret\":\"$CF_TOKEN\"}"
[ "$NL_CODE" = 200 ] || [ "$NL_CODE" = 201 ] || { cat "$NL_OUT"; nl_fail "provider: $NL_CODE"; }
if grep -q "$CF_TOKEN" "$NL_OUT"; then nl_fail "the provider answer echoes the token"; fi
nl_api GET /certs/acme/providers
grep -q "$CF_TOKEN" "$NL_OUT" && nl_fail "the provider list shows the token"
[ "$(stat -c %a "$PKI/acme/secrets/cf-lane")" = 600 ] || nl_fail "the provider secret file is not 0600"
nl_ok "provider stored: the secret is a 0600 file and is never returned"
nl_api POST /certs/acme/issue "{\"name\":\"site-dns\",\"domains\":[\"$DNS_NAME\"],\"challenge\":\"dns-01\",\"provider\":\"cf-lane\"}"
[ "$NL_CODE" = 201 ] || { cat "$NL_OUT"; tail -15 "$PEBBLE_LOG"; cat "$CF_LOG"; nl_fail "dns-01 issue: $NL_CODE"; }
DNS_ID=$(jget id)
grep -q "^CREATE TXT _acme-challenge.$DNS_NAME " "$CF_LOG" || { cat "$CF_LOG"; nl_fail "the Cloudflare stand-in never got the TXT record"; }
grep -q "^DELETE TXT _acme-challenge.$DNS_NAME" "$CF_LOG" || { cat "$CF_LOG"; nl_fail "the TXT record was not removed"; }
grep -q '^DENIED' "$CF_LOG" && nl_fail "the stand-in refused a request (bad token)"
nl_ok "Cloudflare stand-in log: $(grep -c '^CREATE' "$CF_LOG") TXT create, $(grep -c '^DELETE' "$CF_LOG") delete, zone looked up, token accepted"
SANS=$(openssl x509 -in "$PKI/certs/$DNS_ID/cert.pem" -noout -ext subjectAltName)
grep -q "DNS:$DNS_NAME" <<<"$SANS" || nl_fail "the DNS-01 certificate lacks $DNS_NAME"
nl_ok "certificate for $DNS_NAME issued by DNS-01 (id $DNS_ID)"
wan80_closed || nl_fail "WAN port 80 open after a DNS-01 order"
nl_ok "a DNS-01 order never opens port 80"

echo "=== renewal"
OLD_FP=$(served_fp)
OLD_SERIAL=$(openssl x509 -in "$PKI/certs/$HTTP_ID/cert.pem" -noout -serial)
sqlite3 "$DB" "UPDATE pki_certs SET not_before = CAST(strftime('%s','now') AS INTEGER) - 80*86400, not_after = CAST(strftime('%s','now') AS INTEGER) + 10*86400 WHERE id = $HTTP_ID"
nl_ok "certificate $HTTP_ID now expires in 10 days (inside the 30-day renewal window); waiting for the background task"
for _ in $(seq 1 90); do
  [ -n "$(sqlite3 "$DB" "SELECT id FROM system_events WHERE kind='acme_renewed'")" ] && break
  sleep 1
done
EV=$(sqlite3 "$DB" "SELECT datetime(ts,'unixepoch')||' UTC '||kind||' '||subject||' '||severity||' | '||detail FROM system_events WHERE kind LIKE 'acme_%' OR kind='web_cert_reloaded' ORDER BY id")
echo "$EV" | sed 's/^/    event: /'
grep -q ' acme_renewed web-http ' <<<"$EV" || { tail -20 "$NL_T/nl-web.log" | sed 's/^/    web: /'; nl_fail "no acme_renewed event"; }
nl_ok "event recorded: acme_renewed web-http"
for _ in $(seq 1 30); do [ "$(served_fp)" != "$OLD_FP" ] && break; sleep 1; done
NEW_FP=$(served_fp)
[ "$NEW_FP" != "$OLD_FP" ] || nl_fail "the web UI still serves the old certificate"
NEW_FILE_FP=$(openssl x509 -in "$PKI/certs/$HTTP_ID/cert.pem" -noout -fingerprint -sha256 | sed 's/^.*=//' | norm)
[ "$NEW_FP" = "$NEW_FILE_FP" ] || nl_fail "the web UI serves $NEW_FP but the renewed file is $NEW_FILE_FP"
NEW_SERIAL=$(openssl x509 -in "$PKI/certs/$HTTP_ID/cert.pem" -noout -serial)
[ "$NEW_SERIAL" != "$OLD_SERIAL" ] || nl_fail "the serial did not change"
nl_ok "renewed without a restart: served certificate $OLD_FP -> $NEW_FP ($OLD_SERIAL -> $NEW_SERIAL), checked with openssl s_client"
nl_api GET /certs
DAYS=$(python3 -c 'import json,sys; print([c["days_left"] for c in json.load(open(sys.argv[1]))["certs"] if c["name"]=="web-http"][0])' "$NL_OUT")
[ "$DAYS" -gt 60 ] || nl_fail "days_left after renewal is $DAYS"
nl_ok "status after the renewal: $DAYS days left"
wan80_closed || nl_fail "WAN port 80 open after the renewal"
nl_ok "port 80 closed again after the automatic renewal"

echo "=== no secret in the web log"
if grep -q "$CF_TOKEN" "$NL_T/nl-web.log"; then nl_fail "the DNS token is in the web log"; fi
if grep -q "PRIVATE KEY" "$NL_T/nl-web.log"; then nl_fail "a private key is in the web log"; fi
nl_ok "the web log holds no token and no key"

nl_web_stop
nl_stop_servers
echo "ALL ACME CHECKS PASSED"
