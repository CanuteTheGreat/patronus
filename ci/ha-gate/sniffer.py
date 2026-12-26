#!/usr/bin/env python3
"""Modem-side sniffer + fake modem for the HA gate netns tests.

Runs inside the modem namespace. Records every frame the members put on their two WAN ports
(frames RECEIVED on pa / pb), one line per frame: t_ns monotonic, port, kind, src. Also plays the
modem: a gratuitous ARP from br0 once a second (so a listening member can tell a live medium
from a dead one) unless the `quiet` file exists.

usage: sniffer.py OUT PA PB BR SHARED_MAC QUIET_FILE   (SIGTERM = flush and exit)
kinds: D data frame of the shared MAC, P/O/B probe/own/bye beacon, X anything else from a member
"""
import os, select, signal, socket, struct, sys, time

out, pa, pb, br, shared, quiet = sys.argv[1:7]
SHARED = bytes(int(x, 16) for x in shared.split(":"))
BEACON_DST = bytes.fromhex("030000484701")
KIND = {1: "P", 2: "O", 3: "B"}

def raw(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((dev, 0))
    s.setblocking(False)
    return s

socks = {raw(pa): "A", raw(pb): "B"}
tx = raw(br)
brmac = open(f"/sys/class/net/{br}/address").read().strip()
BRMAC = bytes(int(x, 16) for x in brmac.split(":"))
arp = (b"\xff" * 6 + BRMAC + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) +
       BRMAC + socket.inet_aton("192.0.2.1") + b"\x00" * 6 + socket.inet_aton("192.0.2.1"))
rows = []
stop = False
def on_term(*_):
    global stop
    stop = True
signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)
next_arp = time.monotonic()
while not stop:
    now = time.monotonic()
    if now >= next_arp:
        next_arp = now + 1.0
        if not os.path.exists(quiet):
            try:
                tx.send(arp)
            except OSError:
                pass
    r, _, _ = select.select(list(socks), [], [], 0.02)
    for s in r:
        while True:
            try:
                f, addr = s.recvfrom(4096)
            except BlockingIOError:
                break
            t = time.monotonic_ns()
            if addr[2] == socket.PACKET_OUTGOING or len(f) < 14:
                continue
            src = f[6:12]
            if f[12:14] == b"\x88\xb5" and f[0:6] == BEACON_DST:
                kind = KIND.get(f[18], "X")
            elif src == SHARED:
                kind = "D"
            else:
                kind = "X"
            rows.append((t, socks[s], kind, src.hex()))
with open(out, "w") as fh:
    for r in rows:
        fh.write("%d %s %s %s\n" % r)
