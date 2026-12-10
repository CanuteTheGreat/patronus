#!/usr/bin/env python3
"""hub.py PORT STATEFILE [LEASES]: an L2 learning switch for QEMU `-netdev socket,connect=127.0.0.1:PORT` NICs (4-byte
big-endian length + Ethernet frame) with an emulated ROUTER on it: ARP + DHCP server for 10.66.69.0/24, router at 10.66.69.1.
STATEFILE holds the router state, re-read every second:  "down" | "up" | "up-after N" (answers DHCP only N s after "up-after"
was written).  Frames between the NICs (AP <-> AP) always pass, router or not.  Events go to stdout with a timestamp."""
import socket, struct, sys, time, select, os, threading
PORT = int(sys.argv[1]); STATE = sys.argv[2]
RMAC = bytes.fromhex("0200000000a1"); RIP = bytes([10, 66, 69, 1]); MASK = bytes([255, 255, 255, 0])
leases = {}
if len(sys.argv) > 3:
    for l in open(sys.argv[3]):
        l = l.split()
        if len(l) == 2: leases[bytes.fromhex(l[0].replace(":", ""))] = bytes(int(x) for x in l[1].split("."))
t0 = time.time()
def log(*a): print("%7.1f" % (time.time() - t0), *a, flush=True)
def router_up():
    try: s = open(STATE).read().split()
    except Exception: return False
    if not s: return False
    if s[0] == "up": return True
    if s[0] == "up-after" and len(s) == 2: return time.time() - os.stat(STATE).st_mtime >= float(s[1])
    return False
def csum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b)); s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def ip_udp(src, dst, sp, dp, payload, dmac, smac):
    udp = struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, src, dst)
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return dmac + smac + b"\x08\x00" + hdr + udp
def dhcp_reply(req, mtype):
    chaddr = req[28:34]; ip = leases.get(chaddr)
    if ip is None:
        ip = bytes([10, 66, 69, 100 + len(leases)]); leases[chaddr] = ip
    opts = bytes([53, 1, mtype, 54, 4]) + RIP + bytes([51, 4]) + struct.pack("!I", 600) + bytes([1, 4]) + MASK + bytes([3, 4]) + RIP + bytes([6, 4]) + RIP + bytes([255])
    bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128s", 2, 1, 6, 0, struct.unpack("!I", req[4:8])[0], 0, 0x8000, b"\0" * 4, ip, b"\0" * 4, b"\0" * 4, req[28:44], b"", b"") + b"\x63\x82\x53\x63" + opts
    return ip_udp(RIP, bytes([255] * 4), 67, 68, bootp, b"\xff" * 6, RMAC), ip
def router_rx(fr):
    """frame from a NIC -> list of frames the router answers with"""
    et = fr[12:14]
    if et == b"\x08\x06" and len(fr) >= 42 and fr[20:22] == b"\x00\x01" and fr[38:42] == RIP and router_up():
        return [fr[6:12] + RMAC + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + RMAC + RIP + fr[22:28] + fr[28:32]]
    if et == b"\x08\x00" and fr[23] == 17 and fr[34:38] == struct.pack("!HH", 68, 67):
        b = fr[42:]
        if len(b) < 240 or b[236:240] != b"\x63\x82\x53\x63": return []
        o = b[240:]; mt = None; i = 0
        while i < len(o) and o[i] != 255:
            if o[i] == 0: i += 1; continue
            if o[i] == 53: mt = o[i + 2]
            i += 2 + o[i + 1]
        mac = ":".join("%02x" % x for x in b[28:34])
        if mt in (1, 3):
            if not router_up(): log("dhcp", "DISCOVER" if mt == 1 else "REQUEST", mac, "(router down: no answer)"); return []
            r, ip = dhcp_reply(b, 2 if mt == 1 else 5); log("dhcp", "OFFER" if mt == 1 else "ACK", mac, ".".join(map(str, ip))); return [r]
    return []
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", PORT)); srv.listen(8)
conns = {}; bufs = {}; table = {}
def send(c, fr):
    try: c.sendall(struct.pack("!I", len(fr)) + fr)
    except Exception: pass
log("hub listening", PORT)
while True:
    r, _, _ = select.select([srv] + list(conns), [], [], 1)
    for s in r:
        if s is srv:
            c, _ = srv.accept(); conns[c] = 1; bufs[c] = b""; log("nic connected"); continue
        d = s.recv(65536)
        if not d:
            del conns[s]; bufs.pop(s); s.close()
            for m in [m for m, c in table.items() if c is s]: del table[m]
            log("nic gone"); continue
        bufs[s] += d
        while len(bufs[s]) >= 4:
            n = struct.unpack("!I", bufs[s][:4])[0]
            if len(bufs[s]) < 4 + n: break
            fr = bufs[s][4:4 + n]; bufs[s] = bufs[s][4 + n:]
            if len(fr) < 14: continue
            table[fr[6:12]] = s
            for a in router_rx(fr): send(s, a) if a[0:6] == fr[6:12] else [send(c, a) for c in conns]
            dst = fr[0:6]
            if dst != b"\xff" * 6 and dst in table:
                if table[dst] is not s: send(table[dst], fr)
            else:
                for c in conns:
                    if c is not s: send(c, fr)
