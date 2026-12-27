#!/usr/bin/env python3
"""reinstall_x.py COMBO SRC_SPEC DST_LAYER PAYLOAD_X_DIR: boots SRC_SPEC (base.raw+layers, version X), installs the NEW build of version X over it with real Portage
(the image's own ebuild, the same version number: a re-merge), removes the overlay and the binary package again, powers off cleanly and keeps what it changed as the sparse layer DST (a few hundred MB, not another 7 GB image).
This is how a changed engine gets into the baselines without the hours of an install and of the @world update."""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box, sh

combo, src, dst, payx = sys.argv[1:5]
box = None
O = f"/w/out/{combo}"
X = "0.2.0_p202612270100"
box = Box(src, f"{O}/OVMF_VARS.fd", f"{O}/test_key", f"{O}/reinstall", seed=13)
box.start_disk(); box.start_vm()
assert box.wait_ssh(), "no ssh"
time.sleep(40)
k = f"-i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -q"
os.system(f"tar -C {payx} -c . | ssh {k} root@10.77.0.1 'rm -rf /var/tmp/pcpayX; mkdir /var/tmp/pcpayX; tar -x -C /var/tmp/pcpayX; chmod -R a+rX /var/tmp/pcpayX'")
rc, out = box.ssh(f"""set -e
rm -rf /var/db/repos/patronus
git clone -q --depth 1 git://10.0.2.2:9418/overlay.git /var/db/repos/patronus
mkdir -p /usr/share/patronus-image
ln -sfn /var/tmp/pcpayX /usr/share/patronus-image/payload
FEATURES="-binpkg-request-signature" emerge --ask=n --color=n -1 --buildpkg=n --usepkg=n --getbinpkg=n --nodeps --autounmask=n =net-firewall/patronus-{X} 2>&1 | tail -4
rm -f /usr/share/patronus-image/payload
rm -rf /var/db/repos/patronus /var/cache/binpkgs/net-firewall /var/cache/binpkgs/Packages /var/cache/binhost/patronus /var/tmp/pcpayX
find /var/lib/patronus/autoupdate -mindepth 1 ! -name '.keep*' -delete   # (the package owns the .keep file: qcheck must stay clean)
portageq best_version / net-firewall/patronus
patronus-cli autoupdate --help | grep -c -i recover
sync""", timeout=900)
print(rc, out[-900:], flush=True)
box.ssh("sync; poweroff", timeout=10)
for _ in range(100):
    if box.qemu.poll() is not None: break
    time.sleep(3)
time.sleep(2)
box.ctl_cmd("FLUSH")
box.stop_disk()
os.replace(box.delta, dst)        # the delta file IS the layer: only the blocks the guest wrote are allocated (a copy would turn written zero blocks into holes)
print("layer", dst, sh(f"du -sh {dst}").stdout)
