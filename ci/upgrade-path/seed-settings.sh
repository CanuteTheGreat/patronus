#!/usr/bin/env bash
# Runs in the disposable guest running the BASELINE image: saves made-up settings the way an admin does (an edited
# /etc/patronus/patronus.toml, rows in the config store) and applies them, so the update has real saved data to keep.
set -euo pipefail
now=$(date +%s)
sqlite3 -cmd ".timeout 30000" /var/lib/patronus/config.db "
INSERT INTO firewall_rules (name, enabled, chain, action, protocol, destination, dport, interface_in, comment, priority, created_at, updated_at)
 VALUES ('upgrade-qa-block', 1, 'forward', 'drop', 'tcp', '198.51.100.20', '{\"Single\":80}', '$(sed -n 's/^lan_interface *= *\"\(.*\)\"/\1/p' /etc/patronus/patronus.toml | head -1)', 'upgrade-qa saved rule', 0, $now, $now);
INSERT INTO routes (destination, prefix_len, gateway, interface, metric, description, enabled, created_at, updated_at)
 VALUES ('192.0.2.0', 24, '10.77.0.2', '$(sed -n 's/^lan_interface *= *\"\(.*\)\"/\1/p' /etc/patronus/patronus.toml | head -1)', 50, 'upgrade-qa saved route', 1, $now, $now);
INSERT OR REPLACE INTO system_config (key, value, updated_at) VALUES ('upgrade_qa.note', 'saved before the update', $now);"
sed -i 's/^hostname = .*/hostname = "upgrade-qa-gw"/; s/^forwarders = .*/forwarders = ["9.9.9.9", "149.112.112.112"]/' /etc/patronus/patronus.toml
printf '\n# upgrade-qa: admin comment that must survive the update\n[upgrade_qa]\nowner = "qa"\n' >> /etc/patronus/patronus.toml
patronus apply >/tmp/seed-apply.log 2>&1 || { tail -n 20 /tmp/seed-apply.log >&2; exit 1; }
route=$(ip route show 192.0.2.0/24)
[[ $route == *10.77.0.2* ]]
ruleset=$(nft list ruleset)
[[ $ruleset == *'upgrade-qa saved rule'* ]]
