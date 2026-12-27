#!/usr/bin/env python3
"""A disk that loses what the guest never flushed: an NBD server for QEMU for power-cut tests.

kill -9 of QEMU alone loses nothing a guest wrote: the writes are already in the host's page cache. A real
power cut loses the volatile cache of the disk. This server plays that disk:

  * the base image (raw, read only) is never written; every guest write goes to a copy-on-write delta file;
  * a write is VOLATILE until the guest sends FLUSH (or the write carries FUA): volatile writes are held in
    memory, the guest reads them back like a disk cache would;
  * on `CUT` (control socket) the volatile writes are resolved the way a disk with a write cache does it when
    the power goes: all lost, a random prefix kept, or a random subset of the 4 KiB sectors kept (writes
    reordered and torn). What is kept is written to the delta; the rest is gone for good.

The server stays up across the guest's death so the next QEMU attaches to the state the cut left.

    lossy_nbd.py --base base.raw --delta delta.raw --sock nbd.sock --ctl ctl.sock [--seed N]

Control (one line per connection on --ctl): `CUT` -> JSON of what was kept/lost; `STAT`; `FLUSH` (clean stop:
everything volatile becomes durable); `QUIT`.
"""
import argparse
import json
import os
import random
import socket
import struct
import sys
import threading

BS = 4096
NBD_MAGIC = 0x4e42444d41474943
IHAVEOPT = 0x49484156454F5054
REQ_MAGIC = 0x25609513
REP_MAGIC = 0x67446698
OPT_REPLY_MAGIC = 0x3e889045565a9
CMD_READ, CMD_WRITE, CMD_DISC, CMD_FLUSH = 0, 1, 2, 3
FLAG_FUA = 1 << 0
# transmission flags: HAS_FLAGS | SEND_FLUSH | SEND_FUA
TFLAGS = (1 << 0) | (1 << 2) | (1 << 3)


def sparse_blocks(fd, size):
    """bitmap of the 4 KiB blocks a sparse file holds data for (a layer is a sparse file: only the blocks it changes are there)"""
    have = bytearray((size + BS - 1) // BS)
    pos = 0
    while pos < size:
        try:
            d = os.lseek(fd, pos, os.SEEK_DATA)
        except OSError:
            break
        h = os.lseek(fd, d, os.SEEK_HOLE)
        for b in range(d // BS, min((h + BS - 1) // BS, len(have))):
            have[b] = 1
        pos = h
    return have


class Disk:
    def __init__(self, base, delta, rng, layers=()):
        self.base = os.open(base, os.O_RDONLY)
        self.size = os.fstat(self.base).st_size
        # read-only layers over the base (oldest first), each a sparse file holding only the blocks it changes
        self.layers = []
        for l in layers:
            fd = os.open(l, os.O_RDONLY)
            self.layers.insert(0, (fd, sparse_blocks(fd, self.size)))
        self.delta = os.open(delta, os.O_RDWR | os.O_CREAT, 0o600)
        os.ftruncate(self.delta, self.size)
        self.nblk = (self.size + BS - 1) // BS
        self.have = bytearray(self.nblk)          # 1 = block lives in the delta
        self.vol = {}                             # block -> bytes (volatile, unflushed)
        self.order = []                           # blocks in the order they were first made volatile
        self.rng = rng
        self.lock = threading.Lock()
        self.stats = dict(reads=0, writes=0, flushes=0, fua=0, cuts=0)

    def _blk(self, b):
        v = self.vol.get(b)
        if v is not None:
            return v
        off = b * BS
        n = min(BS, self.size - off)
        d = os.pread(self.fd_of(b), n, off)
        return d.ljust(BS, b"\0")

    def fd_of(self, b):
        """the file a block is read from: the delta, else the newest layer that has it, else the base"""
        if self.have[b]:
            return self.delta
        for fd, h in self.layers:
            if h[b]:
                return fd
        return self.base

    def read(self, off, ln):
        with self.lock:
            self.stats["reads"] += 1
            out = bytearray()
            pos, end = off, off + ln
            while pos < end:
                b = pos // BS
                o = pos - b * BS
                take = min(BS - o, end - pos)
                if b in self.vol or take < BS:
                    out += self._blk(b)[o:o + take]
                    pos += take
                    continue
                # run of whole blocks not volatile: one pread from the right file
                run = 1
                fd = self.fd_of(b)
                while pos + (run + 1) * BS <= end and (b + run) not in self.vol and self.fd_of(b + run) == fd and run < 256:
                    run += 1
                out += os.pread(fd, run * BS, pos).ljust(run * BS, b"\0")
                pos += run * BS
            return bytes(out[:ln])

    def write(self, off, data, fua):
        with self.lock:
            self.stats["writes"] += 1
            pos, end = off, off + len(data)
            touched = []
            while pos < end:
                b = pos // BS
                o = pos - b * BS
                take = min(BS - o, end - pos)
                cur = bytearray(self._blk(b))
                cur[o:o + take] = data[pos - off:pos - off + take]
                if b not in self.vol:
                    self.order.append(b)
                self.vol[b] = bytes(cur)
                touched.append(b)
                pos += take
            if fua:
                self.stats["fua"] += 1
                # FUA: this write is durable now (and, as on a real disk, what it overwrote earlier in cache with it)
                for b in touched:
                    self._persist(b)

    def _persist(self, b):
        d = self.vol.pop(b, None)
        if d is None:
            return
        off = b * BS
        os.pwrite(self.delta, d[:min(BS, self.size - off)], off)
        self.have[b] = 1

    def flush(self):
        with self.lock:
            self.stats["flushes"] += 1
            for b in list(self.vol):
                self._persist(b)
            self.order = []
            os.fsync(self.delta)

    def export(self, path):
        """Write base + delta as one sparse raw image (after a clean stop: everything volatile is flushed first)."""
        self.flush()
        chunk = 1 << 20
        with self.lock, open(path, "wb") as out:
            out.truncate(self.size)
            for off in range(0, self.size, chunk):
                n = min(chunk, self.size - off)
                b0, b1 = off // BS, (off + n + BS - 1) // BS
                data = bytearray(os.pread(self.base, n, off).ljust(n, b"\0"))
                for b in range(b0, b1):
                    fd = self.fd_of(b)
                    if fd != self.base:
                        o = b * BS - off
                        d = os.pread(fd, min(BS, self.size - b * BS), b * BS)
                        data[o:o + len(d)] = d
                if data.count(0) != len(data):
                    out.seek(off)
                    out.write(data)
        return dict(path=path)

    def cut(self):
        """The power goes: decide what of the volatile writes reached the platters."""
        with self.lock:
            self.stats["cuts"] += 1
            pending = [b for b in self.order if b in self.vol]
            mode = self.rng.choice(["none", "prefix", "subset", "subset", "torn-heavy"])
            kept = []
            if mode == "none":
                pass
            elif mode == "prefix":
                n = self.rng.randint(0, len(pending))
                kept = pending[:n]
            elif mode == "subset":
                p = self.rng.random()
                kept = [b for b in pending if self.rng.random() < p]
            else:  # torn-heavy: half of the blocks, random ones
                kept = [b for b in pending if self.rng.random() < 0.5]
            for b in kept:
                self._persist(b)
            lost = len(pending) - len(kept)
            self.vol.clear()
            self.order = []
            os.fsync(self.delta)
            return dict(mode=mode, volatile_blocks=len(pending), kept=len(kept), lost=lost, **self.stats)


def recv_all(c, n):
    buf = bytearray()
    while len(buf) < n:
        x = c.recv(n - len(buf))
        if not x:
            raise EOFError
        buf += x
    return bytes(buf)


def serve_client(c, disk):
    try:
        c.sendall(struct.pack(">QQH", NBD_MAGIC, IHAVEOPT, 3))        # FIXED_NEWSTYLE | NO_ZEROES
        recv_all(c, 4)                                                 # client flags
        while True:
            magic, opt, ln = struct.unpack(">QII", recv_all(c, 16))
            data = recv_all(c, ln) if ln else b""
            if opt == 1:                                               # EXPORT_NAME
                c.sendall(struct.pack(">QH", disk.size, TFLAGS))
                break
            if opt in (6, 7):                                          # INFO / GO
                info = struct.pack(">HQH", 0, disk.size, TFLAGS)
                c.sendall(struct.pack(">QIII", OPT_REPLY_MAGIC, opt, 3, len(info)) + info)
                c.sendall(struct.pack(">QIII", OPT_REPLY_MAGIC, opt, 1, 0))
                if opt == 7:
                    break
                continue
            if opt == 2:                                               # ABORT
                c.sendall(struct.pack(">QIII", OPT_REPLY_MAGIC, opt, 1, 0))
                return
            c.sendall(struct.pack(">QIII", OPT_REPLY_MAGIC, opt, 0x80000001, 0))   # unsupported
        while True:
            magic, flags, typ, handle, off, ln = struct.unpack(">IHHQQI", recv_all(c, 28))
            if magic != REQ_MAGIC:
                return
            if typ == CMD_READ:
                if off + ln > disk.size:
                    c.sendall(struct.pack(">IIQ", REP_MAGIC, 22, handle))
                    continue
                d = disk.read(off, ln)
                c.sendall(struct.pack(">IIQ", REP_MAGIC, 0, handle) + d)
            elif typ == CMD_WRITE:
                d = recv_all(c, ln)
                if off + ln > disk.size:
                    c.sendall(struct.pack(">IIQ", REP_MAGIC, 22, handle))
                    continue
                disk.write(off, d, bool(flags & FLAG_FUA))
                c.sendall(struct.pack(">IIQ", REP_MAGIC, 0, handle))
            elif typ == CMD_FLUSH:
                disk.flush()
                c.sendall(struct.pack(">IIQ", REP_MAGIC, 0, handle))
            elif typ == CMD_DISC:
                return
            else:
                c.sendall(struct.pack(">IIQ", REP_MAGIC, 95, handle))
    except (EOFError, ConnectionError, struct.error):
        pass
    finally:
        c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--layer", action="append", default=[], help="read-only sparse layer over the base (repeat, oldest first)")
    ap.add_argument("--delta", required=True)
    ap.add_argument("--sock", required=True)
    ap.add_argument("--ctl", required=True)
    ap.add_argument("--seed", type=int, default=None)
    a = ap.parse_args()
    seed = a.seed if a.seed is not None else random.SystemRandom().randrange(1 << 32)
    disk = Disk(a.base, a.delta, random.Random(seed), a.layer)
    for p in (a.sock, a.ctl):
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
    ls = socket.socket(socket.AF_UNIX)
    ls.bind(a.sock)
    ls.listen(4)
    cs = socket.socket(socket.AF_UNIX)
    cs.bind(a.ctl)
    cs.listen(4)

    def accept_nbd():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=serve_client, args=(c, disk), daemon=True).start()

    threading.Thread(target=accept_nbd, daemon=True).start()
    print(f"lossy_nbd: seed {seed}, {disk.size} bytes, ready", flush=True)
    while True:
        c, _ = cs.accept()
        cmd = c.recv(64).decode().strip()
        if cmd == "CUT":
            r = disk.cut()
            r["seed"] = seed
            c.sendall((json.dumps(r) + "\n").encode())
        elif cmd == "STAT":
            c.sendall((json.dumps(dict(disk.stats, volatile=len(disk.vol))) + "\n").encode())
        elif cmd.startswith("EXPORT "):
            c.sendall((json.dumps(disk.export(cmd.split(" ", 1)[1])) + "\n").encode())
        elif cmd == "FLUSH":
            disk.flush()
            c.sendall(b"{}\n")
        elif cmd == "QUIT":
            c.sendall(b"{}\n")
            c.close()
            disk.flush()
            sys.exit(0)
        c.close()


if __name__ == "__main__":
    main()
