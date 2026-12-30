"""Kernel update on an INSTALLED system, as a user gets it: install from a published ISO (XFS or ZFS root, OpenRC or systemd),
put the old marks of earlier images back (the OpenZFS pair mask, `sys-fs/zfs-kmod` in the world file, /etc 0775), update, restart
into the new kernel.

    python3 -m vmtest run scenarios/kernel_update.py --arg iso=X.iso --arg cli=/path/patronus-cli [--arg fs=zfs|xfs]
        [--arg flow=manual|auto|badkernel] [--arg state=natural|reinstall]

flow=manual     `patronus update apply --scope world` (the job the System page runs)
flow=auto       `patronus autoupdate run --now` (the unattended engine; XFS root needs safe-swap, which this sets)
flow=badkernel  the new kernel cannot start (initramfs without the root file system's module): the post-update step must not call it
                done, must keep it out of the boot menu, and the machine must come back on the old kernel after a restart
state=natural   the image is older than the binhost: the update brings a NEW kernel (an early-December/November image)
state=reinstall the kernel and zfs are unmerged and put back by the update: Portage merges the kernel BEFORE zfs, its dracut hook
                fails, the package is recorded as installed and /boot has no image (the state alpha was in on 2026-12-29)

`cli` is the patronus-cli built from the branch: the lab stand-in for "the Patronus package was updated first" (the package of a
branch that is not landed yet cannot come from the overlay).
"""
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Nic, NodeSpec, Test  # noqa: E402
from vmtest.recipes import PROJECTS, make_answers, unattended_install  # noqa: E402

MASK = "# keep zfs and zfs-kmod a matching pair (stable zfs-kmod lags the ~arch zfs userland)\n>=sys-fs/zfs-2.4\n>=sys-fs/zfs-kmod-2.4\n"


def define(args):
    project = "patronus"
    fs, flow, state = args.get("fs", "zfs"), args.get("flow", "manual"), args.get("state", "natural")
    answers, key = make_answers(project, fs=fs, **({"zfs_pool": "rpool"} if fs == "zfs" else {}))
    nics = [Nic("user", forwards={}), Nic("user", subnet="10.77.0.0/24", guest_ip="10.77.0.1", forwards={"ssh": 22})]
    node = NodeSpec(name=project, mem=int(args.get("mem", 6144)), cpus=int(args.get("cpus", 3)), iso=args["iso"], iso_media=args.get("media", "usb"), firmware=args.get("mode", "uefi"),
                    disks=[Disk("40G")], extra_drives=[(answers, "usb")], nics=nics, ssh_key=key, console="none", boot_timeout=420)

    def run(m):
        n = m[project]
        sh = n.succeed

        def kernels():
            return sh("qlist -Iv sys-kernel/gentoo-kernel-bin | tr '\\n' ' '").strip()

        def newest_release():
            return sh("ls -1 /lib/modules | sort -V | tail -1").strip()

        m.phase(f"install ({fs} root, {flow}, {state})")
        unattended_install(m, n, install_timeout=6000, keys=["\r"] if args.get("menu") == "old" else None)
        n.start()
        m.check("installed-boots-to-login", n.q.expect(r"login:", n.T(420)), "")
        n.wait_for_ssh(180)
        init = n.init.name
        m.note("init-system", True, init)
        old_running = sh("uname -r").strip()
        m.note("before", True, f"running {old_running}; {kernels()}; root on {sh('findmnt -no FSTYPE /').strip()}")
        m.check("root-file-system-is-what-was-asked", sh("findmnt -no FSTYPE /").strip() == fs, fs)

        m.phase("the state of an installed system of an earlier image")
        sh("mkdir -p /etc/portage/package.mask")
        if not n.execute("test -f /etc/portage/package.mask/zfs")[0] == 0:
            n.put_file(_tmp(MASK), "/etc/portage/package.mask/zfs")
        if n.execute("grep -qx sys-fs/zfs-kmod /var/lib/portage/world")[0] != 0:
            sh("echo sys-fs/zfs-kmod >> /var/lib/portage/world")
        sh("chmod 0775 /etc /usr")
        marks = sh("cat /etc/portage/package.mask/zfs; grep -x sys-fs/zfs-kmod /var/lib/portage/world; stat -c '%a %n' /etc /usr")
        m.check("old-marks-and-modes-are-in-place", ">=sys-fs/zfs-2.4" in marks and "775 /etc" in marks and "775 /usr" in marks, marks)
        if state == "reinstall":
            # the kernel and zfs are put back by the update in the order Portage chooses
            sh("emerge --ask=n -C sys-kernel/gentoo-kernel-bin sys-fs/zfs 2>&1 | tail -3", timeout=900)
            sh("grep -qx sys-kernel/gentoo-kernel-bin /var/lib/portage/world || echo sys-kernel/gentoo-kernel-bin >> /var/lib/portage/world; "
               "grep -qx sys-fs/zfs /var/lib/portage/world || echo sys-fs/zfs >> /var/lib/portage/world")
            m.note("unmerged", True, sh("ls /boot; qlist -Iv sys-fs/zfs sys-kernel/gentoo-kernel-bin | tr '\\n' ' '"))
        sh("mv /usr/bin/patronus-cli /usr/bin/patronus-cli.image")   # a running binary cannot be written over
        _push(n, args["cli"], "/usr/bin/patronus-cli")
        if flow == "hold":     # lab: keep the installed VM for hand work; ssh port in <out>/hold.port, stop by creating <out>/hold.stop
            import time
            out = os.path.dirname(os.path.dirname(key)) if False else args.get("holddir", "/tmp")
            open(os.path.join(out, "hold.port"), "w").write(f"{n.ssh.port} {key}\n")
            while not os.path.exists(os.path.join(out, "hold.stop")):
                time.sleep(5)
            return
        m.check("the-new-patronus-cli-answers-post-update", n.execute("patronus-cli autoupdate post-update --help")[0] == 0, "")
        m.note("check-before", True, n.execute("patronus-cli autoupdate post-update --check")[1].strip())

        m.phase(f"update ({flow})")
        if flow == "auto":
            _standin(m, n, sh)
            if fs != "zfs":
                sh("python3 - <<'E'\nimport sqlite3\nc=sqlite3.connect('/var/lib/patronus/config.db')\nc.execute(\"insert or replace into system_config(key,value,updated_at) values('update.safe_swap','on',strftime('%s','now'))\")\nc.commit()\nE", timeout=30)
            sh("patronus-cli update set --updates all 2>&1 | tail -2; patronus-cli update channel 2>&1 | tail -3", timeout=60)
            rc, out = n.execute("patronus-cli autoupdate run --now 2>&1 | tail -30", timeout=5400)
            m.note("auto-run", True, out[-1500:])
            st = n.execute("patronus-cli autoupdate status 2>&1")[1]
            m.note("auto-status", True, st[-1500:])
        else:
            # as the System page does it: the check job syncs the trees, then the apply job merges
            for what in ("check", "apply --scope world"):
                out = n.execute(f"patronus-cli update {what} 2>&1 | tail -3", timeout=300)[1]
                m.note(f"job-{what.split()[0]}-started", True, out)
                n.wait_until(lambda: n.execute("! pgrep -f '[u]pdate/exit-' >/dev/null && ! pgrep -x emerge >/dev/null && ! pgrep -x emaint >/dev/null")[0] == 0,
                             5400, 30, f"the {what} job finished")
                rc, log = n.execute("f=$(ls -t /var/lib/patronus/update/*-*.log | head -1); echo $f; tail -80 $f; echo exit=$(cat $(ls -t /var/lib/patronus/update/exit-* | head -1))")
                m.note(f"job-{what.split()[0]}-log", True, log[-3500:])
                if what == "check":
                    m.check("the-check-job-passed", "exit=0" in log, log[-300:])

        m.phase("after the update")
        post = n.execute("patronus-cli autoupdate post-update --check; echo rc=$?")[1]
        m.note("post-update-check", True, post.strip())
        new_rel = newest_release()
        files = sh(f"ls -l /boot | grep -E '{re.escape(new_rel)}' | tr '\\n' ' '")
        m.note("boot-files", True, files)
        marks = n.execute("ls /etc/portage/package.mask/; grep -c zfs-kmod /var/lib/portage/world; stat -c '%a %n' / /etc /etc/ssh /usr /root")[1]
        m.note("marks-and-modes-after", True, marks)

        if flow == "badkernel":
            _bad_kernel(m, n, sh, old_running, new_rel, kernels)
        else:
            m.check("the-new-kernel-is-startable", f"vmlinuz-{new_rel}" in files and f"initramfs-{new_rel}.img" in files, files)
            m.check("old-mask-is-gone", "zfs" not in sh("ls /etc/portage/package.mask/ | tr '\\n' ' '"), marks)
            m.check("zfs-kmod-is-gone-from-world", sh("grep -c zfs-kmod /var/lib/portage/world || true").strip() == "0", "")
            m.check("directory-modes-are-0755", all(f"755 {d}" in marks for d in ("/etc", "/usr")) and "775" not in marks, marks)
            if new_rel != old_running:
                m.check("status-says-restart-needed-not-done", "needs a restart" in post or "restart" in n.execute("patronus-cli autoupdate status 2>&1")[1].lower(), post)
            m.phase("restart into the new kernel")
            _restart(n)
            now = sh("uname -r").strip()
            m.check("running-the-new-kernel", now == new_rel, f"{old_running} -> {now}")
            m.check("root-file-system-came-up", sh("findmnt -no FSTYPE /").strip() == fs, "")
            m.check("services-are-up", n.execute(n.init.is_active("patronus-web"))[0] == 0 or n.execute("pgrep -f [p]atronus-web >/dev/null")[0] == 0, init)
            m.check("modes-held-after-restart", "775" not in sh("stat -c '%a' /etc /usr"), "")
        shutil.rmtree(os.path.dirname(key), ignore_errors=True)

    return Test(f"kernel-update-{fs}-{flow}-{state}", nodes=[node], run=run, timeout=3 * 3600,
                description="old marks + kernel update on an installed system, restart into the new kernel")


STANDIN_EBUILD = """# LAB ONLY: a stand-in for a newer Patronus version so that the unattended engine takes its world step (the version of a branch that
# is not landed cannot come from the overlay): it installs what the installed package holds
EAPI=8
DESCRIPTION="lab stand-in for a newer patronus"
HOMEPAGE="https://example.invalid"
LICENSE="GPL-3"
SLOT="0"
KEYWORDS="amd64 ~amd64"
S="${WORKDIR}"
src_unpack() { :; }
src_install() {
	local t p arrow target rest
	while read -r t p arrow target rest; do
		case ${t} in
			obj) mkdir -p "${ED}$(dirname "${p}")"; cp -a "${p}" "${ED}${p}" ;;
			sym) mkdir -p "${ED}$(dirname "${p}")"; ln -s "${target}" "${ED}${p}" ;;
		esac
	done < CONTENTS_OF_INSTALLED
}
"""
NEWVER = "0.2.0_p202612312359"


def _standin(m, n, sh):
    """The unattended engine only takes its world step for a NEWER Patronus version that it can fetch as a binary package: make one.
    The overlay is redirected (git insteadOf) to a local copy with one more ebuild, and its binary package is built here."""
    import base64
    inst = sh("ls -d /var/db/pkg/net-firewall/patronus-[0-9]* | head -1").strip()
    eb = STANDIN_EBUILD.replace("CONTENTS_OF_INSTALLED", inst + "/CONTENTS")
    b64 = base64.b64encode(eb.encode()).decode()
    sh(f"echo {b64} | base64 -d > /tmp/standin.ebuild; set -e; cd /root; rm -rf ov.git w; git clone -q --bare --depth 1 https://github.com/CanuteTheGreat/patronus-overlay.git ov.git; git clone -q ov.git w; "
       f"cp /tmp/standin.ebuild w/net-firewall/patronus/patronus-{NEWVER}.ebuild; cd w; git add -A; "
       "git -c user.name=lab -c user.email=lab@example.invalid commit -q -m standin; git push -q origin HEAD; "
       "git config --global url.file:///root/ov.git.insteadOf https://github.com/CanuteTheGreat/patronus-overlay.git", timeout=300)
    # the gentoo tree (the image has none) and the overlay come from the check job, as on a router that was checked before
    out = n.execute("patronus-cli update check 2>&1 | tail -2", timeout=300)[1]
    n.wait_until(lambda: n.execute("! pgrep -f '[u]pdate/exit-' >/dev/null && ! pgrep -x emerge >/dev/null && ! pgrep -x emaint >/dev/null")[0] == 0, 1800, 30, "the check job finished")
    m.note("standin-check", True, out)
    sh(f"emerge -1 --buildpkgonly --nodeps --usepkg=n --getbinpkg=n =net-firewall/patronus-{NEWVER} 2>&1 | tail -2", timeout=900)
    # the binhost lags the tree (glibc, fontconfig have no binary yet): without these two the 3-CPU lab VM compiles them
    sh('echo \'EMERGE_DEFAULT_OPTS="${EMERGE_DEFAULT_OPTS} --exclude=sys-libs/glibc --exclude=media-libs/fontconfig"\' >> /etc/portage/make.conf')
    sh("patronus-cli update set --track daily 2>&1 | tail -1")
    m.note("standin-plan", True, n.execute("patronus-cli autoupdate plan 2>&1 | grep -E 'would_install|note'")[1].strip())


def _restart(n):
    """Restart the installed system and wait for ssh again (the console of this node is a login prompt: no shell for `Node.reboot`).
    A trial kernel that panics restarts the machine by itself (panic=30), so the wait is long."""
    import time
    n.execute("(sleep 2; reboot) >/dev/null 2>&1 &", timeout=30)
    time.sleep(40)
    n.wait_for_ssh(900)


def _push(n, local, remote):
    """A big file through the ssh channel (put_file sends it through the shell in 2 kB pieces)."""
    import shlex
    import subprocess
    with open(local, "rb") as f:
        r = subprocess.run(n.ssh._base() + ["sh", "-c", shlex.quote(f"cat > {remote} && chmod 755 {remote}")], stdin=f, capture_output=True, timeout=900)
    assert r.returncode == 0, r.stderr


def _tmp(text):
    import tempfile
    f = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    f.write(text)
    f.close()
    return f.name


def _bad_kernel(m, n, sh, old_running, new_rel, kernels):
    """The newest kernel's initramfs cannot mount the root file system. The step after the update must say so (never "done"), keep the
    kernel out of the boot menu, and a restart must bring the old kernel back."""
    m.phase("a kernel that does not start")
    cfg = sh("grep -c 'vmlinuz-%s' /boot/grub/grub.cfg || true" % new_rel).strip()
    m.note("menu-entries-for-the-new-kernel-before", True, cfg)
    # break it: an initramfs of the new kernel that holds no root file system module (dracut without zfs/xfs, hostonly off)
    sh(f"cp /boot/initramfs-{new_rel}.img /root/initramfs-good.img; "
       f"dracut --force --omit 'zfs xfs' --no-hostonly /boot/initramfs-{new_rel}.img {new_rel} 2>&1 | tail -2", timeout=600)
    out = n.execute("patronus-cli autoupdate post-update --check; echo rc=$?")[1]
    m.check("check-says-not-startable", "NOT startable" in out or "lacks" in out or "PROBLEM" in out, out.strip())
    # nothing can rebuild it now: the repair (emerge --config runs dracut again) fails
    sh("D=$(command -v dracut); mount --bind /bin/false $D")
    out = n.execute("patronus-cli autoupdate post-update; echo rc=$?", timeout=1800)[1]
    sh("umount $(command -v dracut)")
    m.note("post-update-on-a-bad-kernel", True, out[-1200:])
    m.check("post-update-does-not-call-it-done", "rc=1" in out and "PROBLEM" in out, out[-400:])
    files = sh("ls /boot /boot/not-startable 2>&1 | tr '\\n' ' '")
    if sh("test -e /etc/horcrux/be.conf && echo be || echo plain").strip() == "plain":
        # grub-mkconfig systems: the image is moved out of /boot and the menu has no entry for it
        m.check("the-bad-kernel-is-out-of-the-boot-menu", f"vmlinuz-{new_rel} " not in files + " " and f"vmlinuz-{new_rel}" in files, files)
        m.check("menu-has-no-entry-for-it", sh("grep -c '%s' /boot/grub/grub.cfg || true" % new_rel).strip() == "0", "")
    else:
        # ZFS boot environments: the new kernel boots ONCE (patronus-be trial), the known-good one stays the default
        m.check("the-new-kernel-is-a-one-shot-trial", "boots ONCE" in out or "trial" in sh("patronus-be kernels; grep -a next_entry /boot/grub/grubenv || true"), out[-300:])
    _restart(n)
    now = sh("uname -r").strip()
    m.check("the-old-kernel-came-back", now == old_running, f"running {now}, expected {old_running}")
