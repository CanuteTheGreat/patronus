"""Settings-page lab base image (ci/ha-v2/settings-lab.sh): the habench base (below) PLUS the Portage tree kept and the two newer packages an update offers.

The member is installed from the published image with package S1 (the commit under test). Two newer versions of the SAME commit are built here as binary packages (S2 = the
update, S3 = a version whose web service cannot start, so its own self-test fails after the install); they leave the VM as a binhost tree (OUT/binhost.tar), never stay on the disk.
The update settings point at the lab's mirrors (git://10.66.69.254 overlay, http://10.66.69.254:8080 binhost). Derived from the habench base:

Base image of the HA bench lab (ci/habench/lab), made from the PUBLISHED Patronus image and the package of the commit under test.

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
        shutil.copy(args["payload_good"], os.path.join(d, "payload-good.tar"))
        shutil.copy(args["payload_bad"], os.path.join(d, "payload-bad.tar"))
        mb = os.path.getsize(args["payload"]) // (1 << 20) * 6 + 64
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
        n.succeed("mkdir -p /etc/portage/package.use && echo 'net-firewall/patronus ha' > /etc/portage/package.use/patronus-ha",
                  "emerge --deselect net-firewall/patronus >/dev/null 2>&1; true")
        n.succeed(f"PATRONUS_IMAGE_PAYLOAD=/var/tmp/hb-payload emerge --oneshot --usepkg=n --getbinpkg=n --nodeps =net-firewall/patronus-{ver}::habench-local "
                  ">/root/pkg.log 2>&1 || (tail -30 /root/pkg.log; exit 1)", timeout=900)
        n.succeed("emerge --noreplace --nodeps net-firewall/patronus >/dev/null 2>&1; true")
        m.check("package-merged", f"patronus-{ver}" in n.succeed("qlist -Iv net-firewall/patronus"), ver)
        n.succeed("qlist net-firewall/patronus | grep -q patronus-ha-identity", "qlist net-firewall/patronus | grep -q patronus-ha-gate")
        n.succeed("patronus ha-gate --help >/dev/null 2>&1; patronus ha-identity --help >/dev/null")
        n.succeed("cat /usr/lib/patronus-release")
        # the offered packages: the same commit as S2 (good) and S3 (its web service cannot start), built as binary packages for the lab binhost
        # the lab binhost is not signed (the real one is; ci/powercut covers signed packages): no signature is requested for it. /etc/portage/make.conf is a FILE on the image, so make.conf.d is not read
        n.succeed('echo \'FEATURES="${FEATURES} -binpkg-request-signature binpkg-ignore-signature"\' >> /etc/portage/make.conf')
        n.succeed("mount -o ro -L HBPKG /mnt/hbpkg")
        for tag, v in (("good", args["to_version"]), ("bad", args["bad_version"])):
            n.succeed(f"mkdir -p /var/tmp/hb-pay-{tag} && tar -C /var/tmp/hb-pay-{tag} -xf /mnt/hbpkg/payload-{tag}.tar",
                      f"test -x /var/tmp/hb-pay-{tag}/bin/patronus-install || cp /usr/bin/patronus-install /var/tmp/hb-pay-{tag}/bin/", f"chmod -R a+rX /var/tmp/hb-pay-{tag}",
                      f"cp /var/db/repos/habench-local/net-firewall/patronus/patronus-{ver}.ebuild /var/db/repos/habench-local/net-firewall/patronus/patronus-{v}.ebuild")
            n.succeed(f"PATRONUS_IMAGE_PAYLOAD=/var/tmp/hb-pay-{tag} emerge --oneshot --buildpkg --buildpkgonly --usepkg=n --getbinpkg=n --nodeps --autounmask=n "
                      f"=net-firewall/patronus-{v}::habench-local >/root/build-{tag}.log 2>&1 || (tail -30 /root/build-{tag}.log; exit 1)", timeout=900)
            m.check(f"binpkg-{tag}", n.execute(f"ls /var/cache/binpkgs/net-firewall/patronus/ | grep -q {v}")[0] == 0, v)
        n.succeed("umount /mnt/hbpkg", "mkdir -p /var/tmp/binhost/amd64 && cd /var/cache/binpkgs && cp -a Packages net-firewall /var/tmp/binhost/amd64/ && tar -C /var/tmp -cf /var/tmp/binhost.tar binhost")
        # out of the guest over ssh (a plain stream; get_file would base64 the 200 MB through the command line)
        with open(os.path.join(m.out, "binhost.tar"), "wb") as f:
            r = subprocess.run(n.ssh._base() + ["cat", "/var/tmp/binhost.tar"], stdout=f, timeout=900)
        m.check("binhost-copied", r.returncode == 0 and os.path.getsize(os.path.join(m.out, "binhost.tar")) > 1 << 20, "OUT/binhost.tar")
        n.succeed("rm -rf /var/cache/binpkgs /var/tmp/binhost /var/tmp/binhost.tar /var/tmp/hb-pay-good /var/tmp/hb-pay-bad",
                  "rm -f /var/db/repos/habench-local/net-firewall/patronus/patronus-" + args["to_version"] + ".ebuild /var/db/repos/habench-local/net-firewall/patronus/patronus-" + args["bad_version"] + ".ebuild")
        # the update settings of the lab: the engine syncs the overlay and fetches binary packages from the lab's own mirrors (never from the internet)
        n.succeed("patronus update set --track daily --updates all >/dev/null 2>&1; true",
                  f"patronus update channel --mirror {args.get('mirror','git://10.66.69.254/overlay.git')} --binhost {args.get('binhost','http://10.66.69.254:8080/binhost')} >/root/channel.log 2>&1 || (cat /root/channel.log; exit 1)")
        # back to the published state, except the Portage tree (an update needs it): no payload, no webrsync debris
        n.succeed("rm -rf /var/tmp/hb-payload /var/tmp/hb-payload.tar /root/*.log /var/cache/distfiles/* /var/tmp/portage/* 2>/dev/null; sync; fstrim -a 2>/dev/null; true")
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

    return Test("settings-base", nodes=[fw], networks=[Network("lan")], run=run, timeout=5400)
