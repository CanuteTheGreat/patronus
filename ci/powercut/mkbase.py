#!/usr/bin/env python3
"""mkbase.py COMBO: base1.raw (version X installed, tree synced) -> base2.raw: the saved settings, update settings, mirrors and the binpkg key of the
test binhost in place, rebooted once, fingerprint taken, powered off cleanly. This image is what every cut cycle starts from."""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box, sh

combo = sys.argv[1]; init = combo.split("-")[0]
O = f"/w/out/{combo}"
box = Box(f"{O}/base1.raw", f"{O}/OVMF_VARS.fd", f"{O}/test_key", f"{O}/mkbase", seed=7)
box.start_disk(); box.start_vm()
assert box.wait_ssh(), "no ssh"
time.sleep(30)
def put():
    os.system(f"tar -C /w/guest-scripts -c . | ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1 'rm -rf /root/pc; mkdir /root/pc; tar -x -C /root/pc'")
put()
os.system(f"scp -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null /w/binhost/pc-binhost.pub root@10.77.0.1:/root/pc-binhost.pub")
rc, out = box.ssh(r"""set -e
FPR=$(gpg --batch --with-colons --show-keys /root/pc-binhost.pub | awk -F: '/^fpr/{print $10; exit}')
gpg --homedir /etc/portage/gnupg --batch --import /root/pc-binhost.pub 2>&1 | tail -1
echo "$FPR:6:" | gpg --homedir /etc/portage/gnupg --batch --import-ownertrust 2>&1 | tail -1
gpg --homedir /etc/portage/gnupg --batch --check-trustdb 2>&1 | tail -2
# the settings of every update: Portage verifies binary packages (FEATURES binpkg-request-signature is off, the binrepos of the image say verify-signature = true for theirs)
bash /root/pc/guest_prep.sh git://10.0.2.2:9418/overlay.git http://10.0.2.2:8000/binhost/amd64
echo prepped""", timeout=300)
print(rc, out[-600:], flush=True)
box.ssh("reboot", timeout=15)
time.sleep(15)
assert box.wait_ssh()
time.sleep(90)
put()
rc, out = box.ssh(f"bash /root/pc/guest_fp.sh {init}", timeout=120)
open(f"{O}/fp0.txt", "w").write(out); print(out)
box.ssh("sync; poweroff", timeout=10)
for _ in range(100):
    if box.qemu.poll() is not None: break
    time.sleep(3)
time.sleep(2)
subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "raw", "-S", "4096", f"nbd+unix:///?socket={box.sock}", f"{O}/base2.raw"], check=True)
print(sh(f"du -sh {O}/base2.raw").stdout)
box.stop_disk()
