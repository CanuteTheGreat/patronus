#!/usr/bin/env bash
# Runs in the guest. Prints what must be identical before and after an update, a power cut and a recovery:
# the saved settings (ci/upgrade-path/settings-state.sh), routing and the saved firewall rule, and the state of the package.
#   guest_fp.sh INIT            -> fingerprint on stdout
#   guest_fp.sh INIT --package  -> the package check only: version, complete or not, leftovers
set -uo pipefail
init=${1:-openrc}
here=$(cd "$(dirname "$0")" && pwd)

package_state() {
    local v n
    v=$(portageq best_version / net-firewall/patronus 2>/dev/null)
    n=$(ls -d /var/db/pkg/net-firewall/patronus-[0-9]* 2>/dev/null | wc -l)
    echo "version=${v}"
    echo "vdb_entries=${n}"
    echo "merging_dirs=$(ls -d /var/db/pkg/net-firewall/-MERGING-patronus* /var/db/pkg/*/-MERGING-patronus* 2>/dev/null | sort -u | wc -l)"
    # every file the package database lists is present with the recorded md5 (a half merge fails this)
    local bad
    bad=$(qcheck net-firewall/patronus 2>&1 | grep -E 'MD5-DIGEST|MTIME|AFK|MISSING|obj|sym' | grep -v ' /etc/' | head -n 5)
    echo "qcheck_bad=${bad:-none}"
    # (only the package's own files: the update of other packages leaves its protected /etc files for etc-update, by design)
    echo "unmerged_cfg=$({ find /etc/patronus /var/lib/patronus -name '._cfg*'; find /etc -maxdepth 3 -name '._cfg*patronus*'; } 2>/dev/null | sort -u | wc -l)"
    # the binary starts
    patronus --version >/dev/null 2>&1 && echo "cli_runs=yes" || echo "cli_runs=no"
}

if [[ ${2:-} == --package ]]; then package_state; exit 0; fi

echo '--- package'; package_state
echo '--- settings'; bash "$here/settings-state.sh"
echo '--- routing and rules'
lan=$(sed -n 's/^lan_interface *= *"\(.*\)"/\1/p' /etc/patronus/patronus.toml | head -1)
ip -4 route show table main | grep -v 'proto dhcp' | sed 's/ metric [0-9]*//' | sort
ip -4 rule list | sort
echo "forward=$(sysctl -n net.ipv4.ip_forward)"
echo "lan=${lan}"
echo '--- saved firewall rule'
nft list ruleset 2>/dev/null | grep 'upgrade-qa' | sed -E 's/ counter packets [0-9]+ bytes [0-9]+//; s/ counter / /; s/ #r[0-9]+"/"/' | sort
echo '--- services'
case $init in
    systemd) for s in patronus-firewall patronus-applyd patronus-web; do echo "$s=$(systemctl is-active $s)"; done
             echo "failed=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')" ;;
    openrc)  for s in patronus-firewall patronus-applyd patronus-web; do rc-service $s status >/dev/null 2>&1 && echo "$s=active" || echo "$s=inactive"; done
             echo "failed=$(rc-status --crashed 2>/dev/null | awk 'NF && $1 != "Runlevel:" && $1 != "Dynamic" {print $1}' | tr '\n' ' ')" ;;
esac
