"""Minimal DHCPv4 / DHCPv6 / RA codecs for the E2 lab (stdlib only)."""
import socket
import struct

MAGIC = b"\x63\x82\x53\x63"


# ---------------------------------------------------------------- DHCPv4
def parse4(data):
    if len(data) < 240 or data[236:240] != MAGIC:
        return None
    p = {
        "op": data[0], "xid": data[4:8], "flags": data[10:12],
        "ciaddr": socket.inet_ntoa(data[12:16]),
        "yiaddr": socket.inet_ntoa(data[16:20]),
        "chaddr": data[28:34], "opts": {},
    }
    i = 240
    while i < len(data):
        c = data[i]
        if c == 255:
            break
        if c == 0:
            i += 1
            continue
        ln = data[i + 1]
        p["opts"][c] = data[i + 2:i + 2 + ln]
        i += 2 + ln
    return p


def build4(op, xid, flags, ciaddr, yiaddr, chaddr, opts):
    b = struct.pack("!BBBB4sHH4s4s4s4s", op, 1, 6, 0, xid, 0, 0 if flags is None else struct.unpack("!H", flags)[0],
                    socket.inet_aton(ciaddr), socket.inet_aton(yiaddr),
                    socket.inet_aton("0.0.0.0"), socket.inet_aton("0.0.0.0"))
    b += chaddr + b"\0" * (16 - len(chaddr)) + b"\0" * 192 + MAGIC
    for c, v in opts:
        b += bytes([c, len(v)]) + v
    return b + b"\xff"


# ---------------------------------------------------------------- DHCPv6
SOLICIT, ADVERTISE, REQUEST, CONFIRM, RENEW, REBIND, REPLY, RELEASE = 1, 2, 3, 4, 5, 6, 7, 8
O_CLIENTID, O_SERVERID, O_IA_NA, O_IAADDR, O_ORO, O_ELAPSED = 1, 2, 3, 5, 6, 8
O_STATUS, O_RAPID, O_IA_PD, O_IAPREFIX = 13, 14, 25, 26


def opts6_parse(b):
    out = []
    i = 0
    while i + 4 <= len(b):
        c, ln = struct.unpack("!HH", b[i:i + 4])
        out.append((c, b[i + 4:i + 4 + ln]))
        i += 4 + ln
    return out


def opt6(code, payload):
    return struct.pack("!HH", code, len(payload)) + payload


def parse6(data):
    if len(data) < 4:
        return None
    msg = {"type": data[0], "xid": data[1:4], "opts": opts6_parse(data[4:])}
    msg["clientid"] = next((v for c, v in msg["opts"] if c == O_CLIENTID), None)
    msg["serverid"] = next((v for c, v in msg["opts"] if c == O_SERVERID), None)
    msg["ia_na"], msg["ia_pd"] = [], []
    for c, v in msg["opts"]:
        if c == O_IA_NA and len(v) >= 12:
            iaid, t1, t2 = struct.unpack("!III", v[:12])
            addrs = []
            for sc, sv in opts6_parse(v[12:]):
                if sc == O_IAADDR and len(sv) >= 24:
                    addrs.append(socket.inet_ntop(socket.AF_INET6, sv[:16]))
            msg["ia_na"].append((iaid, addrs))
        if c == O_IA_PD and len(v) >= 12:
            iaid, t1, t2 = struct.unpack("!III", v[:12])
            pfx = []
            for sc, sv in opts6_parse(v[12:]):
                if sc == O_IAPREFIX and len(sv) >= 25:
                    pfx.append((socket.inet_ntop(socket.AF_INET6, sv[9:25]), sv[8]))
            msg["ia_pd"].append((iaid, pfx))
    return msg


def ia_na_opt(iaid, addr, t1=1000, t2=1600, pref=2000, valid=3600, status=None):
    sub = b""
    if addr:
        sub += opt6(O_IAADDR, socket.inet_pton(socket.AF_INET6, addr) + struct.pack("!II", pref, valid))
    if status is not None:
        sub += opt6(O_STATUS, struct.pack("!H", status[0]) + status[1].encode())
    return opt6(O_IA_NA, struct.pack("!III", iaid, t1, t2) + sub)


def ia_pd_opt(iaid, prefix, plen, t1=1000, t2=1600, pref=2000, valid=3600, status=None):
    sub = b""
    if prefix:
        sub += opt6(O_IAPREFIX, struct.pack("!IIB", pref, valid, plen) + socket.inet_pton(socket.AF_INET6, prefix))
    if status is not None:
        sub += opt6(O_STATUS, struct.pack("!H", status[0]) + status[1].encode())
    return opt6(O_IA_PD, struct.pack("!III", iaid, t1, t2) + sub)


def status_opt(code, msg=""):
    return opt6(O_STATUS, struct.pack("!H", code) + msg.encode())


# ------------------------------------------------------------------- RA
def build_ra(src_mac, lifetime=1800, prefix="2001:db8:a::", plen=64):
    # ICMPv6 RA body without checksum (the kernel fills it for raw ICMPv6 sockets)
    hdr = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, lifetime, 0, 0)
    pinfo = struct.pack("!BBBBIII16s", 3, 4, plen, 0x80, 2592000, 604800, 0, socket.inet_pton(socket.AF_INET6, prefix))
    slla = bytes([1, 1]) + src_mac
    return hdr + slla + pinfo
