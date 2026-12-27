"""Pure-python checks (no QEMU): init renderers, serial framing, hub switching, scenario init-call gate."""
import os
import re
import socket
import struct
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from vmtest import guest  # noqa: E402
from vmtest.netsim import Hub  # noqa: E402


class Init(unittest.TestCase):
    def test_every_op_rendered_for_both(self):
        for name, i in guest.INITS.items():
            for op in ("is_active", "is_failed", "start", "stop", "restart", "enable", "disable"):
                c = getattr(i, op)("horcrux-api")
                self.assertIn("horcrux-api", c, (name, op))
            for op in ("boot_complete", "status_all", "diag"):
                self.assertTrue(getattr(i, op)())
        self.assertIn("systemctl", guest.INITS["systemd"].start("x"))
        self.assertIn("rc-service", guest.INITS["openrc"].start("x"))

    def test_quoting(self):
        self.assertIn("'a b; rm -rf /'", guest.INITS["openrc"].start("a b; rm -rf /"))
        self.assertIn("'a b; rm -rf /'", guest.INITS["systemd"].start("a b; rm -rf /"))

    def test_serial_frame_marker_not_in_echo(self):
        line, rid = guest.wrap_for_serial("echo hi")
        self.assertNotIn(f"@@E{rid}@@", line)      # the tty echo of the typed line must not look like the end marker
        self.assertNotIn(f"@@S{rid}@@", line)
        self.assertNotIn("\n", line)


class NicSlot(unittest.TestCase):
    def test_default_is_first_free_slot(self):
        from vmtest.node import nic_device_arg
        self.assertEqual(nic_device_arg("virtio-net-pci", 0, "52:54:00:01:00:00"), "virtio-net-pci,netdev=n0,mac=52:54:00:01:00:00")

    def test_pinned_slot_keeps_mac_and_netdev(self):
        from vmtest.node import nic_device_arg
        self.assertEqual(nic_device_arg("virtio-net-pci", 1, "52:54:00:01:00:01", 0x11),
                         "virtio-net-pci,netdev=n1,mac=52:54:00:01:00:01,bus=pcie.0,addr=0x11")


class SocketPath(unittest.TestCase):
    """A deep evidence dir must not push the QEMU unix sockets over sun_path (107 bytes)."""

    def test_deep_out_dir_gets_short_socket_paths(self):
        from vmtest.qemu import Qemu
        deep = "/workspace/CanuteTheGreat/patronus/iso-out-server-openrc-x86_64/evidence/installed-firstrun/fw"
        q = Qemu("fw-boot0", ["true"], deep)
        try:
            for p in (q.qmp_path, q.ser_path):
                self.assertLess(len(p), 108, p)
        finally:
            if q.sock_dir:
                import shutil
                shutil.rmtree(q.sock_dir, ignore_errors=True)

    def test_short_out_dir_is_unchanged(self):
        from vmtest.qemu import Qemu
        q = Qemu("n1", ["true"], "/tmp/o")
        self.assertEqual(q.ser_path, "/tmp/o/n1.serial")
        self.assertIsNone(q.sock_dir)


class HubTest(unittest.TestCase):
    def _port(self, hub):
        s = socket.create_connection(("127.0.0.1", hub.port))
        s.settimeout(0.5)
        return s

    def _frame(self, dst, src):
        return bytes.fromhex(dst.replace(":", "")) + bytes.fromhex(src.replace(":", "")) + b"\x08\x00" + b"x" * 50

    def _send(self, s, f):
        s.sendall(struct.pack(">I", len(f)) + f)

    def _recv(self, s):
        try:
            h = s.recv(4)
            return s.recv(struct.unpack(">I", h)[0]) if h else None
        except socket.timeout:
            return None

    def test_partition_and_heal(self):
        import tempfile
        h = Hub("t", tempfile.mkdtemp(), pcap=True)
        A, B = "52:54:00:01:00:00", "52:54:00:02:00:00"
        h.register(A, "a"); h.register(B, "b")
        a, b = self._port(h), self._port(h)
        time.sleep(0.3)                                          # let the hub accept both before the first frame
        self._send(a, self._frame("ff:ff:ff:ff:ff:ff", A)); time.sleep(0.2)
        self.assertIsNotNone(self._recv(b))                      # broadcast flooded
        self._send(b, self._frame(A, B)); time.sleep(0.2)
        self.assertIsNotNone(self._recv(a))                      # unicast learned
        h.partition(["a"], ["b"])
        self._send(a, self._frame(B, A)); time.sleep(0.2)
        self.assertIsNone(self._recv(b))
        self.assertGreaterEqual(h.stats["dropped"], 1)
        h.heal()
        self._send(a, self._frame(B, A)); time.sleep(0.2)
        self.assertIsNotNone(self._recv(b))
        h.close()


class NoInitCallsInScenarios(unittest.TestCase):
    """OWNER RULE: scenarios never name an init system; the guest layer does."""
    PAT = re.compile(r"\b(systemctl|rc-service|rc-update|journalctl|rc-status)\b")

    def test_scenarios_are_init_agnostic(self):
        d = os.path.join(HERE, "..", "scenarios")
        for f in sorted(os.listdir(d)):
            if not f.endswith(".py"):
                continue
            for n, line in enumerate(open(os.path.join(d, f)), 1):
                if line.lstrip().startswith("#") or "vmtest:init-ok" in line:
                    continue
                self.assertFalse(self.PAT.search(line), f"{f}:{n} names an init system: {line.strip()}")


if __name__ == "__main__":
    unittest.main()


class PayloadNeeds(unittest.TestCase):
    """payload.needs: a scenario that needs commit X on a product built from a commit without X is RED with the cause, not a 404 later"""

    class M:
        def __init__(self):
            self.checks, self.notes = [], []

        def check(self, name, ok, detail=""):
            self.checks.append((name, ok, detail))

        def note(self, name, ok, detail=""):
            self.notes.append((name, ok, detail))

    def _args(self, built):
        import tempfile
        d = tempfile.mkdtemp()
        if built is not None:
            open(os.path.join(d, "COMMIT"), "w").write(built + "\n")
        open(os.path.join(d, "patronus-web"), "w").write("x")
        return {"payload_dir": d}

    def _run(self, rc):
        import subprocess
        return lambda cmd, **k: subprocess.CompletedProcess(cmd, rc)

    def test_contains_the_commit(self):
        from vmtest import payload
        m = self.M()
        payload.needs(m, self._args("b" * 40), "a" * 8, "feature", run=self._run(0))
        self.assertTrue(m.checks[0][1])

    def test_older_product_is_red_with_the_cause(self):
        from vmtest import payload
        m = self.M()
        with self.assertRaises(AssertionError) as e:
            payload.needs(m, self._args("b" * 40), "a" * 8, "FQDN aliases", run=self._run(1))
        self.assertFalse(m.checks[0][1])
        self.assertIn("package of commit aaaaaaaa did not arrive", m.checks[0][2])
        self.assertIn("did not arrive", str(e.exception))

    def test_history_file_decides_in_a_shallow_checkout(self):
        from vmtest import payload
        import tempfile
        a = self._args("b" * 40)
        open(os.path.join(a["payload_dir"], "HISTORY"), "w").write("b" * 40 + "\n" + "a" * 40 + "\n")
        m = self.M()
        payload.needs(m, a, "a" * 8, "feature", run=self._run(128))       # git itself would say 'unknown commit' in a shallow clone
        self.assertTrue(m.checks[0][1])
        with self.assertRaises(AssertionError):
            payload.needs(self.M(), a, "d" * 8, "feature", run=self._run(128))

    def test_without_payload_nothing_is_claimed(self):
        from vmtest import payload
        m = self.M()
        payload.needs(m, {}, "a" * 8, "feature")
        self.assertEqual(m.checks, [])
        self.assertTrue(m.notes)

    def test_payload_files_exclude_the_commit_marker(self):
        from vmtest import payload
        a = self._args("c" * 40)
        self.assertEqual(payload.names(a["payload_dir"]), ["patronus-web"])
        self.assertEqual(payload.commit(a), "c" * 40)
