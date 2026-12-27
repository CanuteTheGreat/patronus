"""Test a change on an INSTALLED published image the way a user gets it: install the daily ISO ONCE per init system (scenarios/install_baseline.py),
keep that disk, and put the changed binaries on a throw-away overlay of it (no new ISO build per change).

    --arg base_disk=/path/openrc.qcow2     boot an overlay of the kept installed disk instead of installing from `iso`
    --arg payload_dir=/path/bin            patronus-cli / patronus-web (+ anything else in there) as built by `cargo build --release`

Scenario use:  fw = NodeSpec(..., disks=payload.disks(args, [Disk("24G")]), ...);  payload.provision(m, fw, args, unattended_install)  instead of the
install call;  payload.deploy(m, fw, args)  once the first boot is up (before any product call).
"""
import os
import subprocess
import tempfile

LABEL = "PAYLOAD"
BIN_DIR = "/usr/bin"


def disks(args, default):
    from vmtest import Disk
    return [Disk(path=args["base_disk"])] if args.get("base_disk") else default


def _image(payload_dir):
    img = os.path.join(tempfile.mkdtemp(prefix="payload-"), "payload.img")
    subprocess.check_call(["mke2fs", "-q", "-t", "ext4", "-L", LABEL, "-d", payload_dir, img, "512M"])
    return img


def provision(m, fw, args, unattended_install):
    """Install from the ISO, or (base_disk) boot the kept installed disk with the payload drive attached."""
    if args.get("base_disk"):
        fw.eject_media()
        fw.reset_nvram()
        if args.get("payload_dir"):
            fw.spec.extra_drives = [(_image(args["payload_dir"]), "usb")]
        m.check(f"{fw.name}:baseline-disk", True, args["base_disk"])
    else:
        unattended_install(m, fw)


def deploy(m, fw, args, units=("patronus-applyd", "patronus-web")):
    """Replace the product binaries by the payload's (atomic rename, so a running daemon is not 'text file busy') and restart the daemons."""
    if not (args.get("base_disk") and args.get("payload_dir")):
        return
    names = sorted(os.listdir(args["payload_dir"]))
    fw.succeed("mkdir -p /mnt/payload && mount -o ro -L %s /mnt/payload" % LABEL, timeout=60)
    for n in names:
        fw.succeed(f"install -m 755 /mnt/payload/{n} {BIN_DIR}/.{n}.new && mv -f {BIN_DIR}/.{n}.new {BIN_DIR}/{n}")
    fw.succeed("umount /mnt/payload")
    for u in units:                       # a long-running applyd keeps the OLD appliers: restart every daemon that runs the product binaries
        if fw.unit_active(u):
            fw.restart_unit(u)
            fw.wait_for_unit(u, 300)
    m.check(f"{fw.name}:payload-deployed", True, " ".join(names))
