#!/usr/bin/env bash
# Runs in the baseline guest (version X installed, Portage tree synced): saved settings, update settings, local mirrors.
#   guest_prep.sh MIRROR_OVERLAY_URL MIRROR_BINHOST_URL
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [[ -z $(sqlite3 /var/lib/patronus/config.db "select 1 from firewall_rules where name='upgrade-qa-block'") ]]; then bash "$here/seed-settings.sh"; fi
patronus update set --track daily --updates all >/dev/null 2>&1
patronus update channel --mirror "$1" --binhost "$2" >/dev/null 2>&1
kv() { sqlite3 -cmd ".timeout 30000" /var/lib/patronus/config.db "INSERT INTO system_config (key,value,updated_at) VALUES ('$1','$2',strftime('%s','now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value"; }
kv update.safe_swap on
kv update.offset_min 0
kv update.chosen yes
# the overlay is cloned fresh by the engine's own sync, like on a machine that never synced it
rm -rf /var/db/repos/patronus /var/cache/binpkgs/net-firewall /var/cache/binpkgs/Packages /var/cache/binhost/patronus
sync
