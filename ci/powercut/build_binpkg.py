#!/usr/bin/env python3
"""build_binpkg.py COMBO VERSION PAYLOAD_DIR_IN_GUEST [SUFFIX]: boot base2 (a disposable copy), build a binary package of net-firewall/patronus-VERSION from the
payload staged in the guest, SIGNED with the guest's own local Portage key (which its Portage trusts), and put it, with a fresh Packages index, into /w/binhost/amd64."""
import os, sys, time, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box
combo, ver, pay = sys.argv[1:4]
O = f"/w/out/{combo}"
box = Box(f"{O}/base2.raw", f"{O}/OVMF_VARS.fd", f"{O}/test_key", f"{O}/builder", seed=3)
box.start_disk(); box.start_vm(); assert box.wait_ssh(); time.sleep(20)
os.system(f"tar -C /w/pckey -c . | ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1 'rm -rf /root/pcgpg; mkdir -m700 /root/pcgpg; tar -x -C /root/pcgpg'")
rc, out = box.ssh(f"""set -e
git clone -q --depth 1 git://10.0.2.2:9418/overlay.git /var/db/repos/patronus
LOCAL=$(gpg --homedir /root/pcgpg --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '/^fpr/{{print $10; exit}}')
echo "local key $LOCAL"
mkdir -p /usr/share/patronus-image; ln -sfn {pay} /usr/share/patronus-image/payload
rm -rf /var/cache/binpkgs/net-firewall/patronus
FEATURES=binpkg-signing BINPKG_GPG_SIGNING_GPG_HOME=/root/pcgpg BINPKG_GPG_SIGNING_KEY="$LOCAL" \\
  emerge --ask=n --color=n -1 --buildpkg --buildpkgonly --usepkg=n --getbinpkg=n --nodeps --autounmask=n =net-firewall/patronus-{ver} 2>&1 | tail -3
ls -la /var/cache/binpkgs/net-firewall/patronus/""", timeout=1200)
print(rc, out[-800:])
ssh = f"ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1"
os.makedirs("/w/binhost/amd64", exist_ok=True)
os.system(f"{ssh} 'cd /var/cache/binpkgs && tar -c Packages net-firewall/patronus/patronus-{ver}-1.gpkg.tar' | tar -x -C /w/binhost/amd64")
box.ssh("sync; poweroff", timeout=10); time.sleep(15)
box.shutdown()
