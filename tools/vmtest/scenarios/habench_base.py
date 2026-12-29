"""Base image of the HA bench lab (ci/habench/lab), made from the PUBLISHED Patronus image and the package of the commit under test.

Nothing hand-made: the lab used to start from a "r16 lab parity image" that nobody could rebuild (it was lost on 2026-12-27). Now:

 1. the published OpenRC image (GitHub release `daily`, sha256 pinned by the caller) is installed unattended (recipes.unattended_install),
 2. radvd (the one HA dependency the image does not ship) comes from the Gentoo binhost as a binary package,
 3. the product of the commit under test is installed as a package: ci/habench/lab/mkpkg.sh builds payload.tar (bin/ + files/ of THAT commit) and
    this scenario merges it through the image's own ebuild template from a local repo (USE=ha), the same way an update reaches an installed router,
 4. the Portage tree (fetched only for the merge) is removed again, so the image is the published one plus those packages; power off, keep the disk.

    python3 -m vmtest run scenarios/habench_base.py --keep-disks --out OUT \\
        --arg iso=patronus-server-openrc-daily-x86_64.iso --arg payload=payload.tar --arg template=patronus-image.ebuild \\
        --arg version=0.2.0_p202612271808 --arg keydir=DIR
    -> OUT/fw/disk0.qcow2 = the base image; DIR/key = the root ssh key the image accepts (the lab's `labkey`)

The scenario ends with a start test: the installed disk boots again, the merged package answers `qlist`, `patronus ha-gate` and `patronus ha-identity`
exist, keepalived and radvd are there, the web UI answers.
"""
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test  # noqa: E402
from vmtest.recipes import PW, make_answers, unattended_install  # noqa: E402


def define(args):
    keydir = args["keydir"]
    os.makedirs(keydir, exist_ok=True)
    answers, key = make_answers("patronus", work=keydir)
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args["iso"], iso_media="usb", firmware="uefi",
                  disks=[Disk("24G")], extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8", boot_timeout=420,
                  nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"),     # WAN by DHCP: the internet for emerge-webrsync and the binhost
                        Nic("user", subnet="10.77.0.0/24", guest_ip="10.77.0.1", forwards={"ssh": 22}, mac="52:54:00:01:00:01")])   # LAN: ssh is only open there

    def run(m):
        n = m.fw
        ver = args["version"]
        m.phase("install the published image")
        unattended_install(m, n)

        m.phase("first boot, radvd, the package of the commit under test")
        # the payload (about 170 MB) and the ebuild template travel on a labelled drive, like vmtest/payload.py does for binaries
        d = tempfile.mkdtemp(prefix="hbpkg-")
        shutil.copy(args["payload"], os.path.join(d, "payload.tar"))
        shutil.copy(args["template"], os.path.join(d, "patronus-image.ebuild"))
        mb = os.path.getsize(args["payload"]) // (1 << 20) * 2 + 64
        img = os.path.join(d, "..", f"hbpkg-{os.getpid()}.img")
        subprocess.check_call(["mke2fs", "-q", "-t", "ext4", "-L", "HBPKG", "-d", d, img, f"{mb}M"])
        n.spec.extra_drives = [(img, "usb")]
        n.start()
        n.wait_for_ssh(420)
        n.wait_for_unit("patronus-web", 300)
        n.succeed("emerge-webrsync >/root/webrsync.log 2>&1 || (tail -20 /root/webrsync.log; exit 1)", timeout=900)
        n.succeed("emerge --oneshot --getbinpkg --usepkg net-misc/radvd >/root/radvd.log 2>&1 || (tail -20 /root/radvd.log; exit 1)", timeout=900)
        m.check("radvd-installed", n.execute("test -x /usr/sbin/radvd")[0] == 0, "net-misc/radvd from the binhost")
        # local repository with the image's ebuild template and the payload of the commit
        n.succeed("mkdir -p /var/db/repos/habench-local/{metadata,profiles,net-firewall/patronus} /var/tmp/hb-payload /etc/portage/repos.conf",
                  "echo habench-local > /var/db/repos/habench-local/profiles/repo_name",
                  "printf 'masters = gentoo\\nthin-manifests = true\\n' > /var/db/repos/habench-local/metadata/layout.conf",
                  "printf '[habench-local]\\nlocation = /var/db/repos/habench-local\\n' > /etc/portage/repos.conf/habench-local.conf")
        n.succeed("mkdir -p /mnt/hbpkg && mount -o ro -L HBPKG /mnt/hbpkg",
                  f"cp /mnt/hbpkg/patronus-image.ebuild /var/db/repos/habench-local/net-firewall/patronus/patronus-{ver}.ebuild",
                  "chmod -R a+rX /var/db/repos/habench-local",
                  "mkdir -p /var/tmp/hb-payload", "tar -C /var/tmp/hb-payload -xf /mnt/hbpkg/payload.tar && test -x /var/tmp/hb-payload/bin/patronus-cli && ls /var/tmp/hb-payload/files | wc -l", "umount /mnt/hbpkg")
        # patronus-install is the installer, not part of what is tested: take the image's own copy when the payload has none
        n.succeed("test -x /var/tmp/hb-payload/bin/patronus-install || cp /usr/bin/patronus-install /var/tmp/hb-payload/bin/", "chmod -R a+rX /var/tmp/hb-payload")
        # the accounts of the package (acct-user/acct-group patronus, patronus-ha): the published image may predate the newest one; same commit's ebuilds, local repo
        n.succeed("cp -r /var/tmp/hb-payload/acct/acct-user /var/tmp/hb-payload/acct/acct-group /var/db/repos/habench-local/ && chmod -R a+rX /var/db/repos/habench-local",
                  "emerge --noreplace --oneshot --usepkg=n --getbinpkg=n --nodeps acct-group/patronus acct-user/patronus acct-group/patronus-ha acct-user/patronus-ha "
                  ">/root/acct.log 2>&1 || (tail -30 /root/acct.log; exit 1)", timeout=600)
        # the package's fowners need these names: say which one is missing here, not later as a bare "fowners failed"
        n.succeed("getent passwd patronus patronus-ha && getent group patronus patronus-ha || (cat /root/acct.log | tail -30; exit 1)")
        n.succeed("mkdir -p /etc/portage/package.use && echo 'net-firewall/patronus ha' > /etc/portage/package.use/patronus-ha",
                  "emerge --deselect net-firewall/patronus >/dev/null 2>&1; true")
        n.succeed(f"PATRONUS_IMAGE_PAYLOAD=/var/tmp/hb-payload emerge --oneshot --usepkg=n --getbinpkg=n --nodeps =net-firewall/patronus-{ver}::habench-local "
                  ">/root/pkg.log 2>&1 || (tail -30 /root/pkg.log; grep -iE 'chown|fowners|invalid|unknown|No such' /var/tmp/portage/net-firewall/patronus-*/temp/build.log | tail -15; getent passwd patronus patronus-ha; getent group patronus patronus-ha; exit 1)", timeout=900)
        n.succeed("emerge --noreplace --nodeps net-firewall/patronus >/dev/null 2>&1; true")
        m.check("package-merged", f"patronus-{ver}" in n.succeed("qlist -Iv net-firewall/patronus"), ver)
        n.succeed("qlist net-firewall/patronus | grep -q patronus-ha-identity", "qlist net-firewall/patronus | grep -q patronus-ha-gate")
        n.succeed("patronus ha-gate --help >/dev/null 2>&1; patronus ha-identity --help >/dev/null")
        n.succeed("cat /usr/lib/patronus-release")
        # back to the published state: no Portage tree, no payload, no webrsync debris
        n.succeed("rm -rf /var/db/repos/gentoo/* /var/tmp/hb-payload /var/tmp/hb-payload.tar /root/*.log /var/cache/distfiles/* /var/tmp/portage/* 2>/dev/null; sync; fstrim -a 2>/dev/null; true")
        n.power_off(120)
        n.spec.extra_drives = []
        os.unlink(img)
        shutil.rmtree(d, ignore_errors=True)
        m.check("base-ready", True, "OUT/fw/disk0.qcow2")

        m.phase("start test of the base image")
        n.start()
        n.wait_for_ssh(300)
        n.wait_for_unit("patronus-web", 300)
        for what, cmd in [("keepalived", "test -x /usr/sbin/keepalived || test -x /usr/bin/keepalived"), ("radvd", "test -x /usr/sbin/radvd"),
                          ("conntrackd", "command -v conntrackd"), ("sqlite3", "command -v sqlite3"), ("tcpdump", "command -v tcpdump"),
                          ("ha-identity-initd", "test -x /etc/init.d/patronus-ha-identity"), ("ha-gate-initd", "test -x /etc/init.d/patronus-ha-gate"),
                          ("ha-subcommands", "patronus ha-gate --help >/dev/null 2>&1; patronus ha-identity --help >/dev/null"),
                          ("web-login-page", "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1/login | grep -q 200")]:
            m.check(f"start-test:{what}", n.execute(cmd, 30)[0] == 0, cmd)
        m.check("start-test:package", f"patronus-{ver}" in n.succeed("qlist -Iv net-firewall/patronus"), ver)
        n.power_off(120)

    return Test("habench-base", nodes=[fw], networks=[Network("lan")], run=run, timeout=5400)
