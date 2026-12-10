#!/bin/bash
# mkdata.sh OUT.img [no-apenv]: a fresh settings disk (ext4, label patronus_data) holding the fixture and a provisioned ap.env
set -eu
PD=${PHYS_DELAY:-0}
H=$(cd "$(dirname "$0")" && pwd); out=$1; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir -p "$T/fixture/sysfs/phy0" "$T/fixture/sysfs/phy1" "$T/patronus/etc/init.d" "$T/patronus/etc/runlevels/default" "$T/patronus/etc/patronus"
echo 02:00:00:00:24:00 > "$T/fixture/sysfs/phy0/macaddress"; echo 02:00:00:00:50:00 > "$T/fixture/sysfs/phy1/macaddress"
echo "$PD" > "$T/fixture/phys-delay"; cp "$H/fixture/hostapd" "$H/fixture/iw" "$T/fixture/"; cp "${CI_KEY_PUB:?CI_KEY_PUB}" "$T/fixture/authorized_keys"
cp "$H/fixture/gate-fixture.initd" "$T/patronus/etc/init.d/gate-fixture"; ln -s /etc/init.d/gate-fixture "$T/patronus/etc/runlevels/default/gate-fixture"
if [ "${2:-}" != no-apenv ]; then cat > "$T/patronus/etc/patronus/ap.env" <<'E2'
AP_COUNTRY=US
AP_SYSFS=/run/fake-sysfs
AP_DRIVER_DIR=/run/fake-sysfs
AP_SSIDS="p934 hogs"
SSID_p934="Gate Net"    KEY_p934="gatepassphrase-1"    SEC_p934=wpa2+3
SSID_hogs="Gate Guests" KEY_hogs="gatepassphrase-2"    SEC_hogs=wpa2
AP_ADDR=
AP_BOOT_GOOD=10
E2
fi
rm -f "$out"; truncate -s 128M "$out"; mke2fs -q -F -t ext4 -L patronus_data -E root_owner=0:0 -d "$T" "$out"
