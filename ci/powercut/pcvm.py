#!/usr/bin/env python3
"""Power-cut test VM library: a Patronus disk on a lossy NBD disk (lossy_nbd.py), QEMU with a LAN tap, ssh and a client.

Runs inside a container with /dev/kvm, /dev/net/tun and NET_ADMIN (its own network namespace: the tap `lan0`
is the "LAN client" side, 10.77.0.50, the guest's WAN is QEMU user networking with internet access).
"""
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LAN_GUEST, LAN_CLIENT = "10.77.0.1", "10.77.0.50"
OVMF_CODE = "/usr/share/OVMF/OVMF_CODE_4M.fd"
TRAFFIC_PORT = 18080


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)


def ovmf_code():
    for p in ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/qemu/OVMF_CODE.fd"):
        if os.path.exists(p):
            return p
    raise SystemExit("no OVMF")


class Box:
    """One disk state: base.raw (read only) + a delta, served lossily; one QEMU at a time."""

    def __init__(self, base, nvars_base, key, work, name="box", mem=4096, smp=2, seed=None):
        # base = "base.raw" or "base.raw+layer1+layer2" (layers: sparse files holding the blocks a step changed, oldest first)
        self.base, *self.layers = base.split("+")
        self.nvars_base, self.key, self.work, self.name = nvars_base, key, work, name
        self.mem, self.smp = mem, smp
        self.seed = seed if seed is not None else random.SystemRandom().randrange(1 << 32)
        os.makedirs(work, exist_ok=True)
        self.delta = f"{work}/delta.raw"
        self.nvars = f"{work}/OVMF_VARS.fd"
        self.sock, self.ctl = f"{work}/nbd.sock", f"{work}/ctl.sock"
        self.srv = None
        self.qemu = None
        self.serial_log = f"{work}/serial.log"
        self.boots = 0

    # ---- the disk
    def start_disk(self):
        for p in (self.delta,):
            if os.path.exists(p):
                os.unlink(p)
        shutil.copyfile(self.nvars_base, self.nvars)
        self.srv = subprocess.Popen(
            ["python3", f"{HERE}/lossy_nbd.py", "--base", self.base, "--delta", self.delta, "--sock", self.sock,
             "--ctl", self.ctl, "--seed", str(self.seed)] + [x for l in self.layers for x in ("--layer", l)], stdout=open(f"{self.work}/nbd.log", "w"), stderr=subprocess.STDOUT)
        for _ in range(1200):      # 2 minutes: reading the layers of a 20 GiB disk on a busy host takes its time
            if os.path.exists(self.sock) and os.path.exists(self.ctl):
                try:       # the sockets of a dead earlier server are files too: only a connect proves this server is the one listening
                    t = socket.socket(socket.AF_UNIX); t.connect(self.sock); t.close()
                    return
                except OSError:
                    pass
            time.sleep(0.1)
        raise RuntimeError("lossy_nbd did not start")

    def ctl_cmd(self, cmd):
        s = socket.socket(socket.AF_UNIX)
        s.connect(self.ctl)
        s.sendall(cmd.encode())
        d = s.recv(65536).decode()
        s.close()
        return json.loads(d) if d.strip() else {}

    def stop_disk(self):
        if self.srv and self.srv.poll() is None:
            try:
                self.ctl_cmd("QUIT")
            except Exception:
                pass
            try:
                self.srv.wait(10)
            except subprocess.TimeoutExpired:
                self.srv.kill()

    # ---- the VM
    def qemu_args(self, extra=()):
        a = ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "qemu64,+ssse3,+sse4.1,+sse4.2,+popcnt,+cx16",
             "-smp", str(self.smp), "-m", str(self.mem), "-display", "none",
             "-blockdev", f"driver=nbd,node-name=d0,server.type=unix,server.path={self.sock},discard=ignore",
             "-device", "virtio-blk-pci,drive=d0,bootindex=0",
             "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0,mac=52:54:00:00:00:01",
             "-netdev", "tap,id=n1,ifname=lan0,script=no,downscript=no", "-device", "virtio-net-pci,netdev=n1,mac=52:54:00:00:00:02",
             "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code()}", "-drive", f"if=pflash,format=raw,file={self.nvars}",
             "-chardev", f"file,id=ser,path={self.serial_log},append=on", "-serial", "chardev:ser",
             "-qmp", f"unix:{self.work}/qmp.sock,server=on,wait=off", "-pidfile", f"{self.work}/qemu.pid"]
        return a + list(extra)

    def start_vm(self):
        self.setup_lan()
        self.boots += 1
        with open(self.serial_log, "a") as f:
            f.write(f"\n=== BOOT {self.boots} {time.strftime('%H:%M:%S')} ===\n")
        for _ in range(12):     # the tap device may still be held by the QEMU of an earlier run that is going away
            self.qemu = subprocess.Popen(self.qemu_args(), stdout=open(f"{self.work}/qemu.out", "a"), stderr=subprocess.STDOUT)
            time.sleep(3)
            if self.qemu.poll() is None:
                break
            time.sleep(5)
        self.t_start = time.time()

    def setup_lan(self):
        if not os.path.exists("/sys/class/net/lan0"):
            sh("ip tuntap add dev lan0 mode tap")
        sh(f"ip addr replace {LAN_CLIENT}/24 dev lan0; ip link set lan0 up")
        # the guest's WAN network (QEMU user net) is reached through the router: this is what a LAN client does
        sh(f"ip route replace 10.0.2.0/24 via {LAN_GUEST} dev lan0")

    def kill_vm(self):
        """kill -9: the power goes. Returns the time it happened."""
        t = time.time()
        if self.qemu and self.qemu.poll() is None:
            self.qemu.send_signal(signal.SIGKILL)
            self.qemu.wait()
        return t

    def cut(self):
        """kill -9 QEMU, then the disk loses what the guest never flushed (random: none, a prefix, a random subset of sectors)."""
        t = self.kill_vm()
        r = self.ctl_cmd("CUT")
        r["t"] = t
        return r

    def vm_alive(self):
        return self.qemu is not None and self.qemu.poll() is None

    # ---- ssh
    def ssh(self, cmd, timeout=60, stdin=None, check=False):
        base = ["ssh", "-q", "-i", self.key, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "ConnectTimeout=5", "-o", "BatchMode=yes", f"root@{LAN_GUEST}", cmd]
        try:
            r = subprocess.run(base, capture_output=True, text=True, timeout=timeout, input=stdin)
        except subprocess.TimeoutExpired:
            return 124, "timeout"
        return r.returncode, (r.stdout + r.stderr)

    def wait_ssh(self, stall=420, total=None):
        """Wait for sshd. No fixed limit: ends when the console log has not moved for `stall` seconds (or the VM died)."""
        last, last_t, n = -1, time.time(), 0
        while True:
            rc, out = self.ssh("echo up", timeout=15)
            if rc == 0 and "up" in out:
                return True
            n += 1
            try:
                sz = os.path.getsize(self.serial_log)
            except OSError:
                sz = 0
            if sz != last:
                last, last_t = sz, time.time()
            if not self.vm_alive():
                return False
            if time.time() - last_t > stall and time.time() - self.t_start > stall:
                return False
            if total and time.time() - self.t_start > total:
                return False
            time.sleep(3)

    def shutdown(self):
        self.kill_vm()
        self.stop_disk()


def _cli():
    """pcvm.py up|down|cut|ssh WORKDIR [args]: a detached VM for hand work (state in WORKDIR/box.json)."""
    import sys
    cmd, work = sys.argv[1], sys.argv[2]
    st = f"{work}/box.json"
    if cmd == "up":
        base, nvars, key = sys.argv[3:6]
        b = Box(base, nvars, key, work)
        b.start_disk()
        b.setup_lan()
        # detach QEMU from this process so the VM outlives it
        b.boots = 1
        with open(b.serial_log, "a") as f:
            f.write("=== BOOT 1 ===\n")
        p = subprocess.Popen(b.qemu_args(), stdout=open(f"{work}/qemu.out", "a"), stderr=subprocess.STDOUT, start_new_session=True)
        json.dump({"base": base, "nvars": nvars, "key": key, "srv": b.srv.pid, "qemu": p.pid, "seed": b.seed}, open(st, "w"))
        b.srv.stdout = None
        os._exit(0)
    d = json.load(open(st))
    b = Box(d["base"], d["nvars"], d["key"], work, seed=d["seed"])
    if cmd == "ssh":
        rc, out = b.ssh(" ".join(sys.argv[3:]), timeout=3600)
        print(out, end="")
        sys.exit(rc)
    if cmd == "start":      # QEMU again on the disk server that is still running (the guest's reboot ended the old one: a power cycle)
        b.boots = 2
        with open(b.serial_log, "a") as f:
            f.write("=== BOOT (again) ===\n")
        p = subprocess.Popen(b.qemu_args(), stdout=open(f"{work}/qemu.out", "a"), stderr=subprocess.STDOUT, start_new_session=True)
        d["qemu"] = p.pid
        json.dump(d, open(st, "w"))
        os._exit(0)
    if cmd == "ctl":
        print(json.dumps(b.ctl_cmd(" ".join(sys.argv[3:]))))
    if cmd == "down":
        for k in ("qemu", "srv"):
            try:
                os.kill(d[k], signal.SIGKILL)
            except ProcessLookupError:
                pass


if __name__ == "__main__":
    _cli()
