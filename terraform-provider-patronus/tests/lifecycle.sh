#!/bin/bash
set -euo pipefail
# Run only in a disposable, network-isolated container with its own NET_ADMIN.
test -f /.dockerenv
test "$(ip -o link show up | cut -d" " -f2)" = lo:
cd "$(mktemp -d)"
export HOME=$PWD
export PATH="/work:$PATH" TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1
export PATRONUS_DB=$PWD/config.db PATRONUS_TLS_DIR=$PWD/certs PATRONUS_HTTPS_PORT=8443 PATRONUS_HTTP_REDIRECT_PORT=0 PATRONUS_WEB_EXTRA_HTTPS_PORTS=none PATRONUS_TLS_IP=127.0.0.1
export PATRONUS_ADMIN_PASSWORD="T!9$(openssl rand -hex 16)"
export PATRONUS_API_URL=https://127.0.0.1:8443
ip link add lab0 type dummy
ip addr add 198.51.100.2/24 dev lab0
ip link set lab0 up
/work/target/debug/patronus-web >web.log 2>&1 &
pid=$!
trap 'tail -15 web.log; if kill -0 "$pid" 2>/dev/null; then kill "$pid"; wait "$pid" || true; fi' EXIT
until curl -ks "$PATRONUS_API_URL/login" >/dev/null; do kill -0 "$pid"; sleep 1; done
export SSL_CERT_FILE=$PATRONUS_TLS_DIR/cert.pem
test -s "$SSL_CERT_FILE"
api(){ curl --cacert "$SSL_CERT_FILE" -sS --fail-with-body -H "Content-Type: application/json" "$PATRONUS_API_URL/api/$1" "${@:2}"; }
api auth/login -c cookies -d "{\"username\":\"admin\",\"password\":\"$PATRONUS_ADMIN_PASSWORD\"}" >login.json
api system/api-keys -b cookies -d '{"name":"terraform","scope":"operator"}' >key.json
PATRONUS_API_TOKEN=$(python3 -c 'import json; print(json.load(open("key.json"))["token"])')
export PATRONUS_API_TOKEN
op(){ api "$1" -H "Authorization: Bearer $PATRONUS_API_TOKEN" "${@:2}"; }
sql(){ sqlite3 "$PATRONUS_DB" "$1"; }
counts(){ sql "select (select count(*) from firewall_rules where origin='user'),(select count(*) from nat_rules where origin='user'),(select count(*) from vlans),(select count(*) from route_gateway_groups),(select count(*) from route_gateway_group_members),(select count(*) from route_gateways);"; }
baseline=$(sql "select id,name,origin from firewall_rules union all select id,name,origin from nat_rules")
echo "Seeded rows: $baseline"
echo "Before $(counts)"
test "$(counts)" = '0|0|0|0|0|0'
op routing/gateways -d '{"name":"labgw","interface":"lab0","address":"198.51.100.1","monitor_enabled":false}'
export TF_CLI_CONFIG_FILE=$PWD/dev.tfrc
echo 'provider_installation {
 dev_overrides {
  "patronus/patronus" = "/work/bin"
 }
}' >dev.tfrc
cp /work/terraform-provider-patronus/examples/main.tf .
tf(){ terraform "$@" -no-color; }
tf apply -auto-approve
echo "Applied $(counts)"
test "$(counts)" = '1|1|1|1|1|1'
test "$(terraform output -raw observed_description)" = 'Block test port'
tf plan -detailed-exitcode
for kind in firewall_rule nat_rule interface gateway_group; do
 case "$kind" in
 firewall_rule) id=$(sql "select id from firewall_rules where name='tf-filter'");;
 nat_rule) id=$(sql "select id from nat_rules where name='tf-nat'");;
 interface) id=tf101;;
 gateway_group) id=tfgroup;;
 esac
 addr=patronus_$kind.lab
 terraform state rm "$addr"
 terraform import -no-color "$addr" "$id"
done
tf plan -detailed-exitcode
sed -i 's/Block test port/Updated filter/' main.tf
tf apply -auto-approve
test "$(sql "select comment from firewall_rules where name='tf-filter'")" = 'Updated filter'
test "$(terraform output -raw observed_description)" = 'Updated filter'
sed -i 's/Lab VLAN/Updated VLAN/; s/Lab outbound/Updated NAT/; s/Lab upstream/Updated group/' main.tf
tf apply -auto-approve
test "$(sql "select comment from nat_rules where name='tf-nat' union all select description from vlans union all select description from route_gateway_groups")" = "$(printf 'Updated NAT\nUpdated VLAN\nUpdated group')"
tf plan -detailed-exitcode
cp main.tf good
sed -i '/action .*deny/a\  source_port = "33"' main.tf
if tf plan >bad.log 2>&1; then exit 1; fi
cat bad.log
grep -q 'Unsupported argument' bad.log
grep -q 'source_port' bad.log
mv good main.tf
tf destroy -auto-approve
test "$(counts)" = '0|0|0|0|0|1'
op routing/gateways/labgw -X DELETE
echo "After $(counts)"
test "$(counts)" = '0|0|0|0|0|0'
test "$baseline" = "$(sql "select id,name,origin from firewall_rules union all select id,name,origin from nat_rules")"
echo 'PASS real lifecycle'
