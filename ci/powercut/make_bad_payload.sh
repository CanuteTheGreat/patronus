#!/bin/bash
# make_bad_payload.sh SRC_PAYLOAD OUT_PAYLOAD SCENARIO : a copy of a payload whose boot-time files are broken the way the scenario says.
#   never-boots   the boot apply (patronus-firewall) hangs for good when the machine has been up for less than 5 minutes
#   no-network    the boot apply leaves the WAN port down when the machine has been up for less than 5 minutes
#   selftest-fails  patronus-web cannot start (the updater's own self-test after the install, "the web page answers", fails)
# "Less than 5 minutes up" is what makes the first two invisible to the updater's own check right after the install (the machine has been up
# longer then) and visible at the next start of the machine, like a real boot-only fault.
set -euo pipefail
src=$1; out=$2; sc=$3
rm -rf "$out"; cp -a "$src" "$out"; chmod -R u+w "$out"
f=$out/files
UP='[ "$(cut -d. -f1 /proc/uptime)" -lt 300 ]'
case $sc in
  never-boots)
    python3 - "$f" <<'PY'
import sys
f=sys.argv[1]
p=f+"/patronus-firewall.initd"; s=open(p).read()
s=s.replace("start() {\n", "start() {\n\tif [ \"$(cut -d. -f1 /proc/uptime)\" -lt 300 ]; then sleep 100000; fi\n",1); open(p,"w").write(s)
p=f+"/patronus-firewall.service"; s=open(p).read()
s=s.replace("ExecStart=/usr/bin/patronus apply\n","ExecStartPre=/bin/sh -c 'if [ $(cut -d. -f1 /proc/uptime) -lt 300 ]; then sleep 100000; fi'\nExecStart=/usr/bin/patronus apply\nTimeoutStartSec=infinity\n",1); open(p,"w").write(s)
PY
    ;;
  no-network)
    python3 - "$f" <<'PY'
import sys
f=sys.argv[1]
p=f+"/patronus-firewall.initd"; s=open(p).read()
s=s.replace("\tfix_store_perms\n\teend \"${rc}\" \"boot apply failed, see ${log}\"","\tfix_store_perms\n\tif [ \"$(cut -d. -f1 /proc/uptime)\" -lt 300 ]; then (sleep 20; ip link set enp0s3 down) >/dev/null 2>&1 & fi\n\teend \"${rc}\" \"boot apply failed, see ${log}\"",1); open(p,"w").write(s)
p=f+"/patronus-firewall.service"; s=open(p).read()
s=s.replace("ExecStart=/usr/bin/patronus apply\n","ExecStart=/usr/bin/patronus apply\nExecStartPost=/bin/sh -c 'if [ $(cut -d. -f1 /proc/uptime) -lt 300 ]; then (sleep 20; ip link set enp0s3 down) >/dev/null 2>&1 & fi'\n",1); open(p,"w").write(s)
PY
    ;;
  selftest-fails)
    python3 - "$f" <<'PY'
import sys
f=sys.argv[1]
p=f+"/patronus-web.initd"; s=open(p).read()
s=s.replace("start_pre() {","start_pre() {\n\teerror \"self-test failed (power-cut test)\"; return 1",1) if "start_pre() {" in s else s+"\nstart_pre() {\n\teerror \"self-test failed (power-cut test)\"\n\treturn 1\n}\n"
open(p,"w").write(s)
p=f+"/patronus-web.service"; s=open(p).read()
s=s.replace("[Service]\n","[Service]\nExecStartPre=/bin/false\n",1); open(p,"w").write(s)
PY
    ;;
  *) echo "unknown scenario $sc" >&2; exit 2;;
esac
diff -ru "$src/files" "$out/files" | head -30 || true
