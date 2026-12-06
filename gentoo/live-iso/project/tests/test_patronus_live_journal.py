import os
import pathlib
import subprocess
import tempfile
import unittest


PROJECT = pathlib.Path(__file__).resolve().parents[1]


class LiveJournalTest(unittest.TestCase):
    def test_enables_only_with_the_live_persistence_overlay(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = pathlib.Path(tmp)
            helper = directory / "helper"
            source = (PROJECT / "overlay/usr/libexec/patronus-live-journal").read_text()
            helper.write_text(source.replace("/run/", f"{directory}/run/").replace(
                "/var/log", f"{directory}/var/log").replace("/etc/machine-id", f"{directory}/machine-id"))
            machine_id = "0" * 32
            (directory / "machine-id").write_text(machine_id + "\n")
            (directory / "run/live-installer").mkdir(parents=True)
            (directory / "var/log").mkdir(parents=True)
            binaries = directory / "bin"
            binaries.mkdir()
            calls = directory / "calls"
            for name in ("mountpoint", "systemctl", "journalctl"):
                command = binaries / name
                command.write_text(f'#!/bin/sh\necho "{name} $*" >> "{calls}"\n')
                command.chmod(0o755)
            findmnt = binaries / "findmnt"
            findmnt.write_text(
                f'#!/bin/sh\ncase "$2" in\nTARGET,FSTYPE) echo "{directory}/var/log overlay";;\n'
                f'OPTIONS) echo "rw,upperdir={directory}/run/live-persist/overlays/var_log/upper";;\nesac\n'
            )
            findmnt.chmod(0o755)
            env = {"PATH": f"{binaries}:/usr/bin:/bin"}
            state = directory / "run/live-installer/persist-state"
            state.write_text("locked\n")
            subprocess.run(["sh", helper], env=env, check=True)
            self.assertFalse(calls.exists())

            journal = directory / "var/log/journal"
            for i in (1, 2):
                old = journal / str(i).zfill(32)
                old.mkdir(parents=True)
                (old / "system.journal").touch()
                marker = old / ".patronus-live-journal"
                marker.touch()
                os.utime(marker, (i, i))
            state.write_text("active\n")
            subprocess.run(["sh", helper], env=env, check=True)
            override = directory / "run/systemd/journald.conf.d/90-patronus-live-persistence.conf"
            self.assertIn("Storage=persistent", override.read_text())
            self.assertIn("SystemMaxUse=32M", override.read_text())
            self.assertEqual(sorted(p.name for p in journal.iterdir()), [machine_id, str(2).zfill(32)])
            self.assertEqual(calls.read_text().splitlines()[-2:], [
                "systemctl restart systemd-journald.service", "journalctl --flush",
            ])
            subprocess.run(["sh", helper], env=env, check=True)
            self.assertEqual(calls.read_text().count("restart"), 1)
