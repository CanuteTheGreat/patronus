"""Install the published daily Patronus ISO ONCE (unattended) and keep the installed disk as the baseline for tests that only change binaries.

    python3 -m vmtest run scenarios/install_baseline.py --arg iso=patronus-...iso --keep-disks --out OUT
    -> OUT/fw/disk0.qcow2 is the installed system (power-off, never booted); later scenarios take --arg base_disk=<copy of it>  (vmtest/payload.py)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test  # noqa: E402
from vmtest.recipes import PW, make_answers, unattended_install  # noqa: E402


def define(args):
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args["iso"], iso_media="usb", firmware="uefi",
                  disks=[Disk("24G")], extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8", boot_timeout=420,
                  nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac="52:54:00:01:00:01")])

    def run(m):
        unattended_install(m, m.fw)
        m.check("baseline-installed", True, "disk0.qcow2 holds the installed daily image")

    return Test("install-baseline", nodes=[fw], networks=[Network("lan")], run=run, timeout=3000)
