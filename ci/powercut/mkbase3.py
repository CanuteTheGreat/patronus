#!/usr/bin/env python3
"""mkbase3.py COMBO: base2.raw (version X) -> base3.raw: everything the update engine's `@world` step would update (the long part: dozens of
packages, a ZFS rebuild) is already done, patronus itself is still X. A cut campaign on this image spends its time in the phases of the Patronus
package, the restart and the reboot instead of 30 minutes of compiling. The world phase itself is cut on base2 (campaign.py --world)."""
import os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box, sh

combo = sys.argv[1]; init = combo.split("-")[0]
O = f"/w/out/{combo}"
box = Box(f"{O}/base2.raw", f"{O}/OVMF_VARS.fd", f"{O}/test_key", f"{O}/mkbase3", seed=11)
box.start_disk(); box.start_vm()
assert box.wait_ssh(), "no ssh"
time.sleep(45)
box.ssh("setsid nohup emerge --ask=n --color=n --nospinner --quiet-build=y --getbinpkg --usepkg --update --changed-use --newuse --deep --with-bdeps=y --keep-going --exclude net-firewall/patronus @world > /root/world.out 2>&1 < /dev/null &", timeout=30)
t0 = time.time(); n = 0
while True:
    rc, o = box.ssh("pgrep -x emerge >/dev/null && echo busy || echo done", timeout=60)
    if "done" in o: break
    n += 1
    if n % 15 == 1:   # every 5 minutes: where the guest's emerge is (a real signal from the guest, not a timer)
        print("world running", round(time.time() - t0), "s:", box.ssh("tail -n 1 /root/world.out | cut -c1-160", timeout=60)[1].strip(), flush=True)
    time.sleep(20)
print("world done after", round(time.time() - t0), flush=True)
rc, o = box.ssh("tail -n 5 /root/world.out", timeout=30); print(o)
box.ssh("sync; reboot", timeout=15)
time.sleep(15)
assert box.wait_ssh()
time.sleep(90)
os.system(f"tar -C /w/guest-scripts -c . | ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1 'rm -rf /root/pc; mkdir /root/pc; tar -x -C /root/pc'")
rc, out = box.ssh(f"bash /root/pc/guest_fp.sh {init}", timeout=120)
open(f"{O}/fp3.txt", "w").write(out)
rc, o = box.ssh("emerge --ask=n --pretend --update --deep --newuse --changed-use --with-bdeps=y --exclude net-firewall/patronus @world 2>&1 | tail -n 4", timeout=300); print("pretend:", o)
box.ssh("sync; poweroff", timeout=10)
for _ in range(100):
    if box.qemu.poll() is not None: break
    time.sleep(3)
time.sleep(2)
subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "raw", "-S", "4096", f"nbd+unix:///?socket={box.sock}", f"{O}/base3.raw"], check=True)
print(sh(f"du -sh {O}/base3.raw").stdout)
box.stop_disk()
