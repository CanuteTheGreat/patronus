#!/usr/bin/env python3
"""Small lab helpers: echo server (internet host), prober (LAN client), sniffer (member WAN egress).
Usage: tools.py echo OUT.json | probe OUT.json V4DST V6DST | sniff OUT.json IFACE
Each runs until SIGTERM and then writes its JSON."""
import json
import select
import signal
import socket
import struct
import sys
import time

PORT = 7777
STOP = False


def stop(*a):
    global STOP
    STOP = True


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)


def echo(out):
    socks = []
    for fam, addr in ((socket.AF_INET, "203.0.113.7"), (socket.AF_INET6, "2001:db8:ffff::7")):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((addr, PORT))
        socks.append(s)
    log = []
    while not STOP:
        r, _, _ = select.select(socks, [], [], 0.2)
        for s in r:
            d, a = s.recvfrom(512)
            now = time.time()
            log.append((4 if s.family == socket.AF_INET else 6, struct.unpack("!I", d[:4])[0], now, a[0]))
            try:
                s.sendto(d, a)
            except OSError:
                pass
    json.dump(log, open(out, "w"))


def probe(out, d4, d6, pps=50):
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s4.setblocking(False)
    s6.setblocking(False)
    sent, got = [], []
    pending = {4: {}, 6: {}}
    st = {"4": {"last_reply": None, "last_loss": None}, "6": {"last_reply": None, "last_loss": None}}
    seq = 0
    nxt = time.time()
    last_status = 0
    while not STOP:
        now = time.time()
        if now >= nxt:
            pkt = struct.pack("!Id", seq, now)
            for fam, s, dst in ((4, s4, (d4, PORT)), (6, s6, (d6, PORT, 0, 0))):
                try:
                    s.sendto(pkt, dst)
                except OSError:
                    pass
                sent.append((fam, seq, now))
                pending[fam][seq] = now
            seq += 1
            nxt += 1.0 / pps
        r, _, _ = select.select([s4, s6], [], [], max(0, min(0.005, nxt - time.time())))
        for s in r:
            try:
                d, a = s.recvfrom(512)
            except OSError:
                continue
            fam = 4 if s is s4 else 6
            q = struct.unpack("!I", d[:4])[0]
            t = time.time()
            got.append((fam, q, t))
            pending[fam].pop(q, None)
            st[str(fam)]["last_reply"] = t
        now = time.time()
        for fam in (4, 6):
            for q in [q for q, ts in pending[fam].items() if now - ts > 0.5]:
                st[str(fam)]["last_loss"] = max(st[str(fam)]["last_loss"] or 0, pending[fam].pop(q))
        if now - last_status > 0.2:
            last_status = now
            tmp = out + ".status.tmp"
            json.dump(st, open(tmp, "w"))
            import os
            os.replace(tmp, out + ".status")
    json.dump({"sent": sent, "got": got}, open(out, "w"))


def sniff(out, iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((iface, 0))
    log = []
    while not STOP:
        r, _, _ = select.select([s], [], [], 0.2)
        if not r:
            continue
        try:
            d, addr = s.recvfrom(2048)
        except OSError:  # interface down: ENETDOWN until it comes up
            time.sleep(0.005)
            continue
        now = time.time()
        if addr[2] != 4:  # PACKET_OUTGOING only
            continue
        et = struct.unpack("!H", d[12:14])[0]
        if et == 0x0800 and len(d) > 42 and d[23] == 17:
            if struct.unpack("!H", d[36:38])[0] == PORT:
                log.append((4, now, socket.inet_ntoa(d[26:30]), socket.inet_ntoa(d[30:34]), struct.unpack("!I", d[42:46])[0]))
        elif et == 0x86DD and len(d) > 62 and d[20] == 17:
            if struct.unpack("!H", d[56:58])[0] == PORT:
                log.append((6, now, socket.inet_ntop(socket.AF_INET6, d[22:38]), socket.inet_ntop(socket.AF_INET6, d[38:54]),
                            struct.unpack("!I", d[62:66])[0]))
    json.dump(log, open(out, "w"))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "echo":
        echo(sys.argv[2])
    elif cmd == "probe":
        probe(sys.argv[2], sys.argv[3], sys.argv[4])
    elif cmd == "sniff":
        sniff(sys.argv[2], sys.argv[3])
