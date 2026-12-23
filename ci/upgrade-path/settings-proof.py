"""Lab proof for the settings-in-the-database change: install the previous nightly in the live-ISO harness's guest,
put values in the OLD files, upgrade to a payload built from the tree under test (image ebuild template, no binhost),
reboot, compare, roll the binaries back, compare again. Run on a KVM host by hand (see settings-guest.sh)."""

import importlib.util
from pathlib import Path
import subprocess
import sys


def main():
    iso, workdir, init, memory, payload = sys.argv[1:]
    work = Path(workdir)
    script_dir = Path(__file__).resolve().parent
    common = script_dir.parent.parent / "gentoo/live-iso/common"
    sys.path.insert(0, str(common))
    spec = importlib.util.spec_from_file_location("qemu_test", common / "qemu-test.py")
    suite = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = suite
    spec.loader.exec_module(suite)

    # The baseline is the PREVIOUS release: installed-system gates added after it was built (editor defaults, 2026-12-22)
    # cannot pass on it and say nothing about settings. Every other gate still runs.
    suite.HG.editor_defaults_gate = lambda sh, step: True

    class SettingsProof(suite.Runner):
        def qemu_args(self, iso, installed, nvars):
            args = super().qemu_args(iso, installed, nvars)
            if installed:
                args.remove("-no-reboot")
            return args

        def health(self, label, *args, **kwargs):
            super().health(label, *args, **kwargs)
            if label == "first-boot":
                web_user = suite.PROJECTS["patronus"]["web_user"]
                with (work / "checks.log").open("w") as checks:
                    print(f"CHECK {init} installation and first boot of the previous release passed", file=checks, flush=True)
                    subprocess.run(
                        ["bash", script_dir / "settings-guest.sh", work, init, str(suite.FWD_SSH), self.key,
                         web_user, suite.PW, payload],
                        stdout=checks,
                        check=True,
                    )
                raise SystemExit(0)

    suite.Runner = SettingsProof
    sys.argv = [
        str(common / "qemu-test.py"), "--iso", iso, "--project", "patronus",
        "--mode", "uefi", "--media", "usb", "--flow", "auto", "--fs", "zfs",
        "--zfs-raid", "single", "--init", init, "--mem", memory, "--keep-disks",
        "--out", str(work / "install"),
    ]
    suite.main()


if __name__ == "__main__":
    main()
