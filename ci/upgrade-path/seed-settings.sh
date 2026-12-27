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
# (daily: this test updates to the newest PUBLISHED build; stable and testing deliberately hide the published _p builds.)
# An admin edit of a key the product READS from the file in the baseline and, from the settings-registry release on, imports into the
# store once ([update] channel: "Old [web] and [update] values were copied into the database once at the first start of this version").
# ([system] hostname and [dns] forwarders are not read by any release; the new default file drops them, so they prove nothing.)
sed -i '/^channel *=/d' /etc/patronus/patronus.toml
if grep -q '^\[update\]' /etc/patronus/patronus.toml; then
    sed -i '/^\[update\]/a channel = "daily"' /etc/patronus/patronus.toml
else
    printf '\n[update]\nchannel = "daily"\n' >> /etc/patronus/patronus.toml
fi
printf '\n# upgrade-qa: admin comment that must survive the update\n[upgrade_qa]\nowner = "qa"\n' >> /etc/patronus/patronus.toml
patronus apply >/tmp/seed-apply.log 2>&1 || { tail -n 20 /tmp/seed-apply.log >&2; exit 1; }
route=$(ip route show 192.0.2.0/24)
[[ $route == *10.77.0.2* ]]
ruleset=$(nft list ruleset)
[[ $ruleset == *'upgrade-qa saved rule'* ]]
