#!/bin/bash
# corrupt.sh DISK what...: damage settings files on a (powered-off) unit's disk, as a power cut in the middle of a write could:
#   apenv-garbage   ap.env cut off inside a quoted value     keys-empty   root's authorized_keys empty (zero-length file after a cut)
#   apenv-empty     ap.env zero length
set -eu
d=$1; shift; T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
for w in "$@"; do case $w in
  apenv-garbage) printf 'AP_COUNTRY=US\nAP_SSIDS="p934 hogs"\nSSID_p934="Gate Net"    KEY_p934="gatepassph' > "$T/f"; debugfs -w -R "rm /patronus/etc/patronus/ap.env" "$d" >/dev/null 2>&1; debugfs -w -R "write $T/f /patronus/etc/patronus/ap.env" "$d" >/dev/null 2>&1;;
  apenv-empty) : > "$T/f"; debugfs -w -R "rm /patronus/etc/patronus/ap.env" "$d" >/dev/null 2>&1; debugfs -w -R "write $T/f /patronus/etc/patronus/ap.env" "$d" >/dev/null 2>&1;;
  keys-empty) : > "$T/f"; debugfs -w -R "rm /patronus/root/.ssh/authorized_keys" "$d" >/dev/null 2>&1; debugfs -w -R "write $T/f /patronus/root/.ssh/authorized_keys" "$d" >/dev/null 2>&1;;
  *) echo "unknown $w" >&2; exit 2;; esac; done
