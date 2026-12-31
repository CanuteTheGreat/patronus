"""Run the Portage proof in the live-ISO test harness's installed guest."""

import importlib.util
import os
from pathlib import Path
import subprocess
import sys


def main():
    iso, workdir, init, memory = sys.argv[1:]
    work = Path(workdir)
    script_dir = Path(__file__).resolve().parent
    common = script_dir.parent.parent / "gentoo/live-iso/common"
    sys.path.insert(0, str(common))
    spec = importlib.util.spec_from_file_location("qemu_test", common / "qemu-test.py")
    suite = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = suite
    spec.loader.exec_module(suite)

    # The harness is HEAD's, the image is an OLD published one: installer checks for features the old image never had
    # (editor package set, newer console texts ...) say nothing about the update. They are recorded as gaps; the checks
    # that prove the old image installed, booted, serves its web UI and accepts the test key still stop the run.
    essential = {
        "answer-file-built", "grub-menu-reached", "grub-entry-chosen", "live-userland-up",
        "answer-file-accepted", "installer-finished", "vm-stopped-after-install", "installed-boots-to-login",
        "web-api-health", "ssh-key-login-accepted",
    }
    gaps = []

    class UpdateProof(suite.Runner):
        def step(self, name, ok, info=""):
            if ok or name in essential or name.startswith("health-"):
                return super().step(name, ok, info)
            gaps.append(name)
            self.res["steps"][name] = {"ok": False, "info": info, "baseline_gap": True}
            print(f"[GAP] {name} {info}", flush=True)

        def health_script(self, *args, **kwargs):
            # The directory-mode gate (/, /etc, /usr must be 755 and not group-writable; added 2026-12-30) is an installer expectation newer
            # than the published baseline image, whose / and /etc/unbound/var carry other modes. It says nothing about the update: show the
            # lines as NOTE, not BAD. The update itself still has to leave the guest healthy for every other check.
            return "{ " + super().health_script(*args, **kwargs) + "\n} | sed 's/^BAD directory mode/NOTE (newer than the baseline image) directory mode/'"

        def qemu_args(self, iso, installed, nvars):
            args = super().qemu_args(iso, installed, nvars)
            if installed:
                args.remove("-no-reboot")
                # The shared harness restricts the guest's user network by default (`,restrict=on`: no way out, and QEMU then sends no router option,
                # so the WAN lease has no default route; run 11727/11870 'Network is unreachable' at first boot). The INSTALL stays offline (the baseline
                # must be the published image, not one brought current by the installer), but the installed guest has to reach the binhost to update.
                args = [a.replace(",restrict=on", "") for a in args]
            return args

        def health(self, label, *args, **kwargs):
            super().health(label, *args, **kwargs)
            if label == "first-boot":
                with (work / "checks.log").open("w") as checks:
                    print(f"CHECK {init} ZFS installation and first boot passed"
                          + (f" ({len(gaps)} installer expectations newer than the baseline image: {', '.join(gaps)})" if gaps else ""),
                          file=checks, flush=True)
                    subprocess.run(
                        ["bash", script_dir / "update-guest.sh", work, init, str(suite.FWD_SSH), self.key],
                        stdout=checks,
                        check=True,
                    )
                # The remaining installer checks assume the freshly installed
                # first boot, not a guest that was updated, rebooted and rolled
                # back. The update proof is complete here.
                raise SystemExit(0)

    # The harness's answer file picks the Minimal USE preset (an installer test). That rewrites */* -introspection etc. into the guest's package.use, so
    # the guest's plain `emerge -uUND @world` wants glib/harfbuzz/... with USE the binhost never published and plans source builds (run 12197 'previous':
    # glib, harfbuzz, zfs) that say nothing about the published image. The update proof starts from the image's own defaults: no [use_flags] section.
    plain_answer_toml = suite.answer_toml

    def answer_toml(*args, **kwargs):
        text = plain_answer_toml(*args, **kwargs)
        return text.replace('[use_flags]\npreset = "minimal"\n\n', "").replace('[use_flags]\npreset = "minimal"\n', "")

    suite.answer_toml = answer_toml
    suite.Runner = UpdateProof
    # how the baseline image boots: the v0.2.0 ISO does not start from a USB stick under UEFI, it does from the optical drive
    media = os.environ.get("UPGRADE_MEDIA", "usb")
    sys.argv = [
        str(common / "qemu-test.py"), "--iso", iso, "--project", "patronus",
        "--mode", "uefi", "--media", media, "--flow", "auto", "--fs", "zfs",
        "--zfs-raid", "single", "--init", init, "--mem", memory, "--keep-disks",
        "--out", str(work / "install"),
    ]
    suite.main()


if __name__ == "__main__":
    main()
