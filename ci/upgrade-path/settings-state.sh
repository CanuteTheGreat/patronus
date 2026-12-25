#!/usr/bin/env bash
# Runs in the guest: prints the saved settings in a form that must be identical before and after an update (or a rollback).
set -euo pipefail
echo '--- store'
sqlite3 -batch -cmd ".timeout 30000" /var/lib/patronus/config.db "
SELECT 'rule', name, enabled, chain, action, protocol, destination, dport, interface_in FROM firewall_rules WHERE name LIKE 'upgrade-qa%' ORDER BY name;
SELECT 'route', destination, prefix_len, gateway, interface, metric, enabled FROM routes WHERE description LIKE 'upgrade-qa%' ORDER BY destination;
SELECT 'config', key, value FROM system_config WHERE key LIKE 'upgrade_qa.%' ORDER BY key;"
echo '--- patronus.toml'
# update.channel: the effective value is the store's when the release keeps it there (imported once from the file), else the file's
store=$(sqlite3 -batch -cmd ".timeout 30000" /var/lib/patronus/config.db "SELECT value FROM system_config WHERE key='update.channel'" | tr -d '"')
file=$(awk '/^\[/ {s=$0} s=="[update]" && /^channel *=/ {gsub(/^[^"]*"|".*$/, ""); print; exit}' /etc/patronus/patronus.toml)
echo "update.channel=${store:-$file}"
grep -E '^owner *=' /etc/patronus/patronus.toml | sort
grep -c '^# upgrade-qa: admin comment that must survive the update$' /etc/patronus/patronus.toml
echo '--- unmerged configuration files'
find /etc /var/lib/patronus -name '._cfg*' 2>/dev/null | sort
