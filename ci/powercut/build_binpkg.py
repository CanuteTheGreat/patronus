#!/usr/bin/env python3
"""build_binpkg.py COMBO VERSION PAYLOAD_DIR_ON_HOST [OVERLAY_NAME [BINHOST_DIR]]: boot base3 (a disposable copy), build a binary package of
net-firewall/patronus-VERSION from the payload (copied into the guest), SIGNED with the test key (/w/pckey, trusted by the guest's Portage), from the
overlay git://10.0.2.2:9418/OVERLAY_NAME.git (default overlay), and put it, with a fresh Packages index, into BINHOST_DIR (default /w/binhost/amd64)."""
import os, sys, time, subprocess
def say(m): print(time.strftime("%H:%M:%S"), "build_binpkg:", m, flush=True)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box
combo, ver, payhost = sys.argv[1:4]
ovl = sys.argv[4] if len(sys.argv) > 4 else "overlay"
binhost = sys.argv[5] if len(sys.argv) > 5 else "/w/binhost/amd64"
pay = "/var/tmp/pcpaybuild"
O = f"/w/out/{combo}"
box = Box(os.environ.get("PC_BASE") or f"{O}/base3.raw", f"{O}/OVMF_VARS.fd", f"{O}/test_key", f"{O}/builder", seed=3)
say(f"start {ver}"); box.start_disk(); box.start_vm(); say("vm started"); assert box.wait_ssh(), "no ssh in the builder"; say("ssh up"); time.sleep(20)
os.system(f"timeout 300 tar -C /w/pckey -c . | ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1 'rm -rf /root/pcgpg; mkdir -m700 /root/pcgpg; tar -x -C /root/pcgpg'")
os.system(f"timeout 300 tar -C {payhost} -c . | ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1 'rm -rf {pay}; mkdir {pay}; tar -x -C {pay}; chmod -R a+rX {pay}'")
say("payload in")
rc, out = box.ssh(f"""set -e
rm -rf /var/db/repos/patronus
git clone -q --depth 1 git://10.0.2.2:9418/{ovl}.git /var/db/repos/patronus
LOCAL=$(gpg --homedir /root/pcgpg --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '/^fpr/{{print $10; exit}}')
echo "local key $LOCAL"
mkdir -p /usr/share/patronus-image; ln -sfn {pay} /usr/share/patronus-image/payload
rm -rf /var/cache/binpkgs/net-firewall/patronus
FEATURES=binpkg-signing BINPKG_GPG_SIGNING_GPG_HOME=/root/pcgpg BINPKG_GPG_SIGNING_KEY="$LOCAL" \\
  emerge --ask=n --color=n -1 --buildpkg --buildpkgonly --usepkg=n --getbinpkg=n --nodeps --autounmask=n =net-firewall/patronus-{ver} 2>&1 | tail -3
ls -la /var/cache/binpkgs/net-firewall/patronus/""", timeout=1200)
say(f"emerge rc={rc}"); print(out[-800:], flush=True)
ssh = f"ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1"
os.makedirs(binhost, exist_ok=True)
os.system(f"{ssh} 'cd /var/cache/binpkgs && tar -c Packages net-firewall/patronus/patronus-{ver}-1.gpkg.tar' | tar -x -C {binhost}")
box.ssh("sync; poweroff", timeout=10); time.sleep(15)
box.shutdown()
