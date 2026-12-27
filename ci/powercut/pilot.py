#!/usr/bin/env python3
"""pilot.py COMBO: one update without a cut, with a timeline of what the machine is doing (for choosing the cut points)."""
import json, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box

combo = sys.argv[1]
init = combo.split("-")[0]
O = f"/w/out/{combo}"
box = Box(f"{O}/base2.raw", f"{O}/OVMF_VARS.fd", f"{O}/test_key", f"{O}/pilot", seed=1)
box.start_disk(); box.start_vm()
assert box.wait_ssh(), "no ssh"
time.sleep(60)
box.ssh("rm -rf /root/pc; mkdir /root/pc")
os.system(f"tar -C /w/guest-scripts -c . | ssh -q -i {box.key} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@10.77.0.1 'tar -x -C /root/pc'")
t0 = time.time()
print("start update", flush=True)
box.ssh("setsid nohup patronus autoupdate run --now > /root/au.out 2>&1 < /dev/null &", timeout=30)
PROBE = r"""
j=/var/lib/patronus/autoupdate/run.json
echo "J=$(sed -n 's/.*"phase": *"\([A-Za-z]*\)".*/\1/p' $j 2>/dev/null)"
echo "E=$(tail -n1 /var/log/emerge.log 2>/dev/null | cut -c1-110)"
echo "P=$(ps -eo comm | grep -E '^(emerge|quickpkg|git|tar|zfs|patronus-be|horcrux-be|grub-mkconfig|dracut|installkernel|python3|ebuild.sh|wget|rsync)' | sort | uniq -c | tr '\n' ' ')"
echo "L=$(ls -t /var/log/patronus-autoupdate/ 2>/dev/null | head -1)"
echo "DONE=$(pgrep -f '[p]atronus autoupdate run' >/dev/null && echo no || echo yes)"
"""
tl = []
last = None
while True:
    rc, out = box.ssh(PROBE, timeout=30)
    t = round(time.time() - t0, 1)
    snap = out.strip()
    if snap != last:
        tl.append((t, snap)); last = snap
        print(t, snap.replace("\n", " | "), flush=True)
    if "DONE=yes" in out and t > 20:
        break
    time.sleep(2)
t_end = time.time() - t0
print("update finished after", round(t_end, 1))
rc, out = box.ssh("cat /root/au.out; ls /var/log/patronus-autoupdate/; tail -n 60 /var/log/patronus-autoupdate/run-*.log | cut -c1-200; patronus autoupdate status", timeout=60)
print(out)
json.dump({"timeline": tl, "t_end": t_end}, open(f"{O}/pilot-timeline.json", "w"), indent=1)
# reboot, measure
t1 = time.time()
box.ssh("reboot", timeout=15)
time.sleep(10)
ok = box.wait_ssh()
print("reboot to ssh:", round(time.time() - t1, 1), ok, flush=True)
time.sleep(60)
rc, out = box.ssh(f"bash /root/pc/guest_fp.sh {init}", timeout=120)
print(out)
open(f"{O}/pilot-fp1.txt", "w").write(out)
box.ssh("sync; poweroff", timeout=10)
time.sleep(20)
box.shutdown()
