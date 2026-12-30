"""Test a change on an INSTALLED published image the way a user gets it: install the daily ISO ONCE per init system (scenarios/install_baseline.py),
keep that disk, and put the changed binaries on a throw-away overlay of it (no new ISO build per change).

    --arg base_disk=/path/openrc.qcow2     boot an overlay of the kept installed disk instead of installing from `iso`
    --arg payload_dir=/path/bin            patronus-cli / patronus-web (+ anything else in there) as built by `cargo build --release`

With only `payload_dir` (no base_disk) the ISO is installed as before and the payload goes on top of the installed system: that is how vmtest.yml tests the code of
ITS COMMIT on the published image without a new image (one `product` job builds the binaries once per run; every scenario job downloads them).
A `COMMIT` file in the payload dir names the commit it was built from; `needs()` turns a missing feature into a clear red.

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


def names(payload_dir):
    return sorted(n for n in os.listdir(payload_dir) if n not in ("COMMIT", "HISTORY") and os.path.isfile(os.path.join(payload_dir, n)))


def commit(args):
    """the commit the payload was built from ('' = no payload / unknown)"""
    try:
        return open(os.path.join(args["payload_dir"], "COMMIT")).read().split()[0]
    except (KeyError, OSError, IndexError):
        return ""


def _image(payload_dir):
    img = os.path.join(tempfile.mkdtemp(prefix="payload-"), "payload.img")
    mb = max(256, sum(os.path.getsize(os.path.join(payload_dir, n)) for n in names(payload_dir)) // (1 << 20) * 2 + 64)
    subprocess.check_call(["mke2fs", "-q", "-t", "ext4", "-L", LABEL, "-d", payload_dir, img, f"{mb}M"])
    return img


def is_ancestor(since, built, run=subprocess.run, history=None):
    """True when commit `since` is contained in `built`. The scenario jobs check out ONE commit (shallow), so the product job writes the history of the
    commit it built (`HISTORY`, one hash per line) next to the binaries; without that file git decides (a full checkout)."""
    if history:
        return any(h.startswith(since) or since.startswith(h) for h in history)
    return run(["git", "merge-base", "--is-ancestor", since, built], capture_output=True).returncode == 0


def history(args):
    try:
        return [l.strip() for l in open(os.path.join(args["payload_dir"], "HISTORY")) if l.strip()]
    except (KeyError, OSError):
        return None


def needs(m, args, since, what, run=subprocess.run):
    """The scenario needs the product as of commit `since` (the commit that added `what`). With a payload the product IS the commit under test; if that
    does not contain `since` the run is RED with a sentence that names the cause instead of a 404 from the missing feature."""
    built = commit(args)
    if not built:
        m.note("product-version", True, f"no payload: the product is the one on the image; {what} (commit {since}) is not checked")
        return
    ok = is_ancestor(since, built, run, history(args))
    m.check(f"product-has-commit-{since[:8]}", ok,
            f"{what}: needs commit {since}; the product under test was built from {built[:12]}" if ok else
            f"package of commit {since} did not arrive: the product under test was built from {built[:12]}, which does not contain it ({what})")
    if not ok:
        raise AssertionError(f"package of commit {since} did not arrive ({what}); product built from {built[:12]}")


def provision(m, fw, args, unattended_install):
    """Install from the ISO, or (base_disk) boot the kept installed disk with the payload drive attached."""
    if args.get("base_disk"):
        fw.eject_media()
        fw.reset_nvram()
        if args.get("payload_dir"):
            fw.spec.extra_drives = [(_image(args["payload_dir"]), "usb")]
        m.check(f"{fw.name}:baseline-disk", True, args["base_disk"])
    else:
        unattended_install(m, fw)       # ends with the media and extra drives taken away: the next start is the first boot of the installed system
        if args.get("payload_dir"):
            fw.spec.extra_drives = [(_image(args["payload_dir"]), "usb")]


def deploy(m, fw, args, units=("patronus-applyd", "patronus-web")):
    """Replace the product binaries by the payload's (atomic rename, so a running daemon is not 'text file busy') and restart the daemons."""
    if not args.get("payload_dir"):
        return
    files = names(args["payload_dir"])
    fw.succeed("mkdir -p /mnt/payload && mount -o ro -L %s /mnt/payload" % LABEL, timeout=60)
    for n in files:
        fw.succeed(f"install -m 755 /mnt/payload/{n} {BIN_DIR}/.{n}.new && mv -f {BIN_DIR}/.{n}.new {BIN_DIR}/{n}")
    fw.succeed("umount /mnt/payload")
    install_web_init(m, fw, args)
    for u in units:                       # a long-running applyd keeps the OLD appliers: restart every daemon that runs the product binaries
        if fw.unit_active(u):
            fw.restart_unit(u)
            fw.wait_for_unit(u, 300)
    m.check(f"{fw.name}:payload-deployed", True, " ".join(files))


def install_web_init(m, fw, args):
    """The patronus-web init script / unit of THIS commit on the installed (older) image, as the package update puts them (the daily ISO still
    has the old script: its stop is TERM then KILL after 5 s). `--arg initfiles=DIR` names another source (a lab without the tree)."""
    d = args.get("initfiles") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "gentoo", "net-firewall", "patronus", "files")
    if fw.init.name == "openrc":
        src, dst, mode = "patronus-web.initd", "/etc/init.d/patronus-web", "755"
    else:
        src, dst, mode = "patronus-web.service", "/etc/systemd/system/patronus-web.service", "644"
    path = os.path.join(d, src)
    if not os.path.isfile(path):
        return
    fw.put_file(path, dst, mode)
    fw.succeed(fw.init.reload_units())
    m.check(f"{fw.name}:web-init-of-this-commit", True, f"{src} -> {dst}")
