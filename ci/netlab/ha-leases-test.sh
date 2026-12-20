#!/bin/bash
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed "s|^state=.*|state=$work/state|;s|/var/lib/misc|$work|g" gentoo/net-firewall/patronus/files/patronus-ha-leases >"$work/helper"
export PATH="$work:$PATH"
cd "$work"
printf '#!/bin/sh\ntest -f running\n' >pgrep
printf '#!/bin/sh\ncat incoming\nif test -f race; then echo "MASTER 2" >state; fi\n' >ssh
chmod +x ssh pgrep
echo 'BACKUP 1' >state
echo '12345 02:00:00:00:00:01 192.0.2.11 client *' >incoming
sh helper pull
cp incoming expected
echo invalid >incoming
if sh helper pull; then exit 1; fi
sed 's/client/other/' expected >incoming
touch running
if sh helper pull; then exit 1; fi
rm running
touch race
if sh helper pull; then exit 1; fi
cmp expected dnsmasq.leases
touch running
sh helper export | cmp expected -
echo "PASS lease transfer and promotion race"
