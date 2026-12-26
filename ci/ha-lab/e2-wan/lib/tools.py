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
                if fam == 6 and d6 == "-":
                    continue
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


TCPPORT = 7778


def tcpecho(out, addr):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((addr, TCPPORT))
    ls.listen(8)
    ls.settimeout(0.2)
    conns = []
    while not STOP:
        try:
            c, _ = ls.accept()
            c.setblocking(False)
            conns.append(c)
        except OSError:
            pass
        for c in list(conns):
            try:
                d = c.recv(4096)
                if d:
                    c.send(d)
                else:
                    conns.remove(c)
            except BlockingIOError:
                pass
            except OSError:
                conns.remove(c)
        time.sleep(0.002)


def tcpprobe(out, dst, pps=50):
    """one long-lived TCP connection, a 16-byte record every 20 ms, echoed back"""
    s = socket.socket()
    s.settimeout(5)
    s.connect((dst, TCPPORT))
    s.setblocking(False)
    sent, got, buf, seq = [], [], b"", 0
    nxt = time.time()
    st = {"last_reply": None}
    while not STOP:
        now = time.time()
        if now >= nxt:
            try:
                s.send(struct.pack("!Id", seq, now))
            except OSError:
                pass
            sent.append((seq, now))
            seq += 1
            nxt += 1.0 / pps
        r, _, _ = select.select([s], [], [], max(0, min(0.005, nxt - time.time())))
        if r:
            try:
                d = s.recv(4096)
            except (BlockingIOError, OSError):
                d = b""
            buf += d
            while len(buf) >= 12:
                q, ts = struct.unpack("!Id", buf[:12])
                buf = buf[12:]
                got.append((q, time.time()))
    json.dump({"sent": sent, "got": got}, open(out, "w"))


def icmpprobe(out, dst, pps=50):
    """ICMP echo flow like ping, but it keeps going through send errors (iputils ping gives up on some of them)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.setblocking(False)
    ident = 0x4242

    def csum(b):
        if len(b) % 2:
            b += b"\0"
        t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
        t = (t >> 16) + (t & 0xFFFF)
        t += t >> 16
        return ~t & 0xFFFF
    sent, got, seq = [], [], 0
    nxt = time.time()
    while not STOP:
        now = time.time()
        if now >= nxt:
            body = struct.pack("!d", now) + b"x" * 16
            hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq & 0xFFFF)
            pkt = struct.pack("!BBHHH", 8, 0, csum(hdr + body), ident, seq & 0xFFFF) + body
            try:
                s.sendto(pkt, (dst, 0))
            except OSError:
                pass
            sent.append((seq, now))
            seq += 1
            nxt += 1.0 / pps
        r, _, _ = select.select([s], [], [], max(0, min(0.005, nxt - time.time())))
        if r:
            try:
                d, a = s.recvfrom(2048)
            except OSError:
                continue
            ihl = (d[0] & 0xF) * 4
            if d[ihl] == 0 and struct.unpack("!H", d[ihl + 4:ihl + 6])[0] == ident:
                got.append((struct.unpack("!H", d[ihl + 6:ihl + 8])[0], time.time()))
    json.dump({"sent": sent, "got": got}, open(out, "w"))


def sniff4(out, iface):
    """every IPv4 packet the member sends out of its WAN: (proto, time, src, dst, dport)"""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((iface, 0))
    log = []
    while not STOP:
        r, _, _ = select.select([s], [], [], 0.2)
        if not r:
            continue
        try:
            d, addr = s.recvfrom(2048)
        except OSError:
            time.sleep(0.005)
            continue
        now = time.time()
        if addr[2] != 4 or struct.unpack("!H", d[12:14])[0] != 0x0800:
            continue
        proto = d[23]
        src, dst = socket.inet_ntoa(d[26:30]), socket.inet_ntoa(d[30:34])
        dport = struct.unpack("!H", d[36:38])[0] if proto in (6, 17) else 0
        if dst == "203.0.113.7":
            log.append((proto, now, src, dst, dport))
    json.dump(log, open(out, "w"))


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
    elif cmd == "sniff4":
        sniff4(sys.argv[2], sys.argv[3])
    elif cmd == "icmpprobe":
        icmpprobe(sys.argv[2], sys.argv[3])
    elif cmd == "tcpecho":
        tcpecho(sys.argv[2], sys.argv[3])
    elif cmd == "tcpprobe":
        tcpprobe(sys.argv[2], sys.argv[3])
