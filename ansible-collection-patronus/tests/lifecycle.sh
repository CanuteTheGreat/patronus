#!/bin/bash
set -euo pipefail
# Run only in a disposable, network-isolated container with its own NET_ADMIN.
test -f /.dockerenv
test "$(ip -o link show up | cut -d" " -f2)" = lo:
cd "$(mktemp -d)"
export HOME=$PWD
export PATH="/work/venv/bin:$PATH"
export PATRONUS_DB=$PWD/config.db PATRONUS_TLS_DIR=$PWD/certs PATRONUS_HTTPS_PORT=8443 PATRONUS_HTTP_REDIRECT_PORT=0 PATRONUS_WEB_EXTRA_HTTPS_PORTS=none PATRONUS_TLS_IP=127.0.0.1
export PATRONUS_ADMIN_PASSWORD="T!9$(openssl rand -hex 16)"
export PATRONUS_API_URL=https://127.0.0.1:8443
ip link add lab0 type dummy
ip addr add 198.51.100.2/24 dev lab0
ip link set lab0 up
/work/target/debug/patronus-web >web.log 2>&1 &
pid=$!
trap 'if kill -0 "$pid" 2>/dev/null; then kill "$pid"; wait "$pid" || true; fi' EXIT
until curl -ks "$PATRONUS_API_URL/login" >/dev/null; do kill -0 "$pid"; sleep 1; done
export SSL_CERT_FILE=$PATRONUS_TLS_DIR/cert.pem
test -s "$SSL_CERT_FILE"
api(){ curl --cacert "$SSL_CERT_FILE" -sS --fail-with-body -H "Content-Type: application/json" "$PATRONUS_API_URL/api/$1" "${@:2}"; }
api auth/login -c cookies -d "{\"username\":\"admin\",\"password\":\"$PATRONUS_ADMIN_PASSWORD\"}" >login.json
api system/api-keys -b cookies -d '{"name":"ansible","scope":"operator"}' >key.json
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
export PATRONUS_CA_PATH=$SSL_CERT_FILE
export ANSIBLE_COLLECTIONS_PATH=$PWD/collections
collection=/work/ansible-collection-patronus
mkdir -p collections/ansible_collections/patronus
ln -s "$collection" collections/ansible_collections/patronus/firewall
for kind in firewall_rule nat_rule interface gateway_group; do
    ansible-doc "patronus.firewall.$kind" >doc
    grep -qi "patronus.firewall.$kind" doc
done
play() {
    local expected=$1
    shift
    ansible-playbook -i localhost, "$collection/playbooks/example.yml" "$@" | tee output
    grep -Eq "ok=4 +changed=$expected +unreachable=0 +failed=0" output
    echo "Store counts $(counts)"
}
empty='0|0|0|0|0|1'
full='1|1|1|1|1|1'
snapshot() {
    for table in firewall_rules nat_rules vlans route_gateway_groups route_gateway_group_members; do
        sql "SELECT * FROM $table;"
    done
}
play 4 --check --diff
test "$(counts)" = "$empty"
play 4
test "$(counts)" = "$full"
before=$(snapshot)
play 0
test "$(snapshot)" = "$before"
play 4 --check --diff -e notes=Updated
test "$(grep -c '^+.*Updated' output)" = 4
test "$(snapshot)" = "$before"
play 4 --check -e resource_state=absent
test "$(snapshot)" = "$before"
play 4 -e notes=Updated
test "$(snapshot)" != "$before"
play 0 -e notes=Updated
if PATRONUS_API_TOKEN=wrong-token ansible-playbook -i localhost, "$collection/playbooks/example.yml" >bad 2>&1; then
    exit 1
fi
grep 'Check the Patronus API token' bad
! grep -qF 'wrong-token' bad || exit 1
play 4 -e resource_state=absent
test "$(counts)" = "$empty"
test "$(sql "select id,name,origin from firewall_rules union all select id,name,origin from nat_rules")" = "$baseline"
play 0 -e resource_state=absent
echo 'Lifecycle passed'
