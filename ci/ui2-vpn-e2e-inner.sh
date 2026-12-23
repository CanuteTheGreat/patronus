#!/usr/bin/env bash
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null && apt-get install -y -qq wireguard-tools nftables iproute2 zbar-tools curl jq iputils-ping strongswan-swanctl charon-systemd >/dev/null 2>&1
pip install -q --root-user-action=ignore --break-system-packages playwright=="$PWV" >/dev/null 2>&1 || true
. /ci/ui2-vpn-lab-lib.sh
# no init in this container: a stand-in "systemctl" that starts charon, which is all the IPsec applier asks of the init system
mkdir -p /run/systemd/system
cat > /usr/local/bin/systemctl <<'SH'
#!/bin/sh
case "$1" in
 restart|start|reload-or-restart) pkill -x charon-systemd 2>/dev/null; sleep 1; nohup $(command -v charon-systemd || echo /usr/sbin/charon-systemd) >/tmp/charon.log 2>&1 & sleep 3; exit 0;;
 is-active) if pgrep -x charon-systemd >/dev/null; then echo active; exit 0; else echo inactive; exit 3; fi;;
 *) exit 0;;
esac
SH
chmod +x /usr/local/bin/systemctl
vpn_topology
PW="E2e-$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')-Pw1"
mkdir -p /tmp/auth /shots; rm -rf /var/lib/patronus
PATRONUS_AUTH_ETC=/tmp/auth PATRONUS_ADMIN_PASSWORD="$PW" PATRONUS_HTTPS_PORT=8443 PATRONUS_HTTP_REDIRECT_PORT=0 RUST_LOG=info /patronus-web >/tmp/web.log 2>&1 &
WEB=$!; trap 'kill $WEB 2>/dev/null || true' EXIT
B=https://localhost:8443
for _ in $(seq 1 60); do curl -ksf -o /dev/null $B/login && break; sleep 1; done
CJ=/tmp/cj; curl -ksf -c $CJ -H 'content-type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PW\"}" $B/api/auth/login >/dev/null
for r in 'wan0 {"role":"wan","ipv4_mode":"static","ipv4":["192.0.2.1/24"],"gateway4":"192.0.2.2"}' 'lan0 {"role":"lan","ipv4_mode":"static","ipv4":["192.168.50.1/24"]}'; do
  curl -ksf -b $CJ -X PUT -H 'content-type: application/json' -d "${r#* }" "$B/api/interfaces/${r%% *}" >/dev/null
done
# the browser sits on the home network, like a real admin: adding a tunnel in the same namespace makes Chromium abort requests (ERR_NETWORK_CHANGED)
BASE_URL=https://192.168.50.1:8443 E2E_USER=admin E2E_PASSWORD="$PW" ip netns exec home python3 /ci/ui2-vpn-e2e.py "${E2E_BROWSERS:-chromium,firefox}" || { echo "--- web log"; tail -25 /tmp/web.log | cut -c1-300; exit 1; }
