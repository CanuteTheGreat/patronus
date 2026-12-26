#!/usr/bin/env python3
"""Fake provider modem for the E2 lab. Runs inside the `isp` namespace.

Serves DHCPv4, DHCPv6 (IA_NA + IA_PD), router advertisements, and gates forwarded
traffic by what it has bound (like a modem / access switch with IP source guard).
All behaviour that differs between variants is in the JSON config (see VARIANTS in e2lab.py).
"""
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dhcpcodec as dc  # noqa: E402

CFG = json.loads(sys.argv[1])
IFACE = CFG.get("iface", "br0")
ME4 = "198.51.100.1"
LOCK = threading.Lock()
LOG = open(CFG["log"], "a", buffering=1)
# bindings: v4 {mac: ip}; v6 {duid_hex: {"na":addr,"pd":prefix,"ll":addr}}
ST = {"v4": {}, "v6": {}, "locked_mac": CFG.get("mac_lock"), "forgot4": False, "forgot6": False}
if CFG.get("seed") and os.path.exists(CFG["seed"]):
    ST.update(json.load(open(CFG["seed"])))
    if CFG.get("mac_lock"):
        ST["locked_mac"] = CFG["mac_lock"]
SERVER_DUID = bytes.fromhex("000300010200e2ffff01")
POOL_NEW4 = "198.51.100.11"
POOL_NEW6, POOL_NEW_PD = "2001:db8:a::11", "2001:db8:101::"
POOL4, POOL6, POOL_PD = "198.51.100.10", "2001:db8:a::10", "2001:db8:100::"


def log(*a):
    LOG.write("%.6f %s\n" % (time.time(), " ".join(str(x) for x in a)))


def sh(cmd):
    subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def mac_s(b):
    return ":".join("%02x" % x for x in b)


# ------------------------------------------------------------------ gate
def gate_init():
    lock = ""
    if ST["locked_mac"]:
        lock = 'ether saddr != %s drop' % ST["locked_mac"]
    sh("nft delete table inet gate 2>/dev/null")
    rules = """table inet gate {
  set v4ok { type ipv4_addr; }
  set v6ok { type ipv6_addr; flags interval; }
  chain gate { type filter hook prerouting priority -150; policy accept;
    iifname != "%s" accept
    %s
    meta l4proto udp udp dport { 67, 547 } accept
    meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-report, mld2-listener-report } accept
    ip saddr 0.0.0.0 accept
    ip6 saddr :: accept
    ip6 saddr fe80::/10 accept
    ip saddr @v4ok accept
    ip6 saddr @v6ok accept
    counter drop
  }
}""" % (IFACE, lock)
    p = subprocess.run(["nft", "-f", "-"], input=rules.encode(), capture_output=True)
    if p.returncode:
        log("GATE-INIT-FAIL", p.stderr.decode())
    for ip in set(ST["v4"].values()):
        gate4(ip, True)
    for b in ST["v6"].values():
        gate6(b.get("na"), True)
        if b.get("pd"):
            gate6("%s/%d" % (b["pd"], CFG.get("pd_len", 56)), True)
            route_pd(b["pd"], b["ll"], True)


def gate4(ip, on):
    sh("nft %s element inet gate v4ok { %s }" % ("add" if on else "delete", ip))
    log("GATE4", ip, "open" if on else "closed")


def gate6(x, on):
    if not x:
        return
    sh("nft %s element inet gate v6ok { %s }" % ("add" if on else "delete", x))
    log("GATE6", x, "open" if on else "closed")


def route_pd(prefix, ll, on):
    if not prefix:
        return
    if on:
        sh("ip -6 route replace %s/%d via %s dev %s" % (prefix, CFG.get("pd_len", 56), ll, IFACE))
    else:
        sh("ip -6 route del %s/%d dev %s" % (prefix, CFG.get("pd_len", 56), IFACE))
    log("PDROUTE", prefix, "on" if on else "off")


def delayed(d, fn, *a):
    if d and d > 0:
        threading.Timer(d, fn, a).start()
    else:
        fn(*a)


# ------------------------------------------------------------------ v4
def serve4():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
    s.bind(("0.0.0.0", 67))
    log("DHCP4 listening")
    while True:
        data, src = s.recvfrom(2048)
        p = dc.parse4(data)
        if not p or p["op"] != 1 or 53 not in p["opts"]:
            continue
        threading.Thread(target=handle4, args=(s, p), daemon=True).start()


def reply4(s, p, mtype, ip):
    o = [(53, bytes([mtype])), (54, socket.inet_aton(ME4))]
    if mtype != 6:
        o += [(51, struct.pack("!I", CFG.get("lease4", 3600))), (58, struct.pack("!I", CFG.get("lease4", 3600) // 2)),
              (59, struct.pack("!I", CFG.get("lease4", 3600) * 7 // 8)), (1, socket.inet_aton("255.255.255.0")),
              (3, socket.inet_aton(ME4)), (6, socket.inet_aton("203.0.113.53"))]
    pkt = dc.build4(2, p["xid"], p["flags"], "0.0.0.0", ip if mtype != 6 else "0.0.0.0", p["chaddr"], o)
    dst = (p["ciaddr"], 68) if p["ciaddr"] != "0.0.0.0" else ("255.255.255.255", 68)
    s.sendto(pkt, dst)
    log("DHCP4-TX", {2: "OFFER", 5: "ACK", 6: "NAK"}[mtype], ip, mac_s(p["chaddr"]))


def handle4(s, p):
    mt = p["opts"][53][0]
    mac = mac_s(p["chaddr"])
    log("DHCP4-RX", {1: "DISCOVER", 3: "REQUEST", 7: "RELEASE", 8: "INFORM"}.get(mt, mt), mac)
    if ST["locked_mac"] and mac != ST["locked_mac"]:
        log("DHCP4-IGNORED-MACLOCK", mac)
        return
    d = CFG.get("v4_delay", 0)
    with LOCK:
        have = ST["v4"].get(mac)
    if mt == 1:
        ip = POOL_NEW4 if (CFG.get("new_address") and ST["forgot4"]) else (have or POOL4)
        delayed(d, reply4, s, p, 2, ip)
        with LOCK:
            ST.setdefault("offered", {})[mac] = ip
    elif mt == 3:
        want = socket.inet_ntoa(p["opts"][50]) if 50 in p["opts"] else p["ciaddr"]
        sid = p["opts"].get(54)
        if sid and socket.inet_ntoa(sid) != ME4:
            return
        with LOCK:
            ok = (have == want) or (sid is not None and ST.get("offered", {}).get(mac) == want)
        if ok:
            with LOCK:
                old = ST["v4"].get(mac)
                ST["v4"][mac] = want
                ST["forgot4"] = False

            def go():  # the provider's gate opens together with the ACK, not when the request arrives
                if old and old != want:
                    gate4(old, False)
                gate4(want, True)
                reply4(s, p, 5, want)
            delayed(d, go)
        else:
            delayed(d, reply4, s, p, 6, "0.0.0.0")
    elif mt == 7:
        with LOCK:
            ip = ST["v4"].pop(mac, None)
        if ip:
            gate4(ip, False)


# ------------------------------------------------------------------ v6
def serve6():
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ifi = socket.if_nametoindex(IFACE)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
    s.bind(("::", 547))
    mreq = socket.inet_pton(socket.AF_INET6, "ff02::1:2") + struct.pack("@I", ifi)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)
    log("DHCP6 listening")
    while True:
        data, src = s.recvfrom(4096)
        m = dc.parse6(data)
        if not m or not m["clientid"]:
            continue
        threading.Thread(target=handle6, args=(s, m, src), daemon=True).start()


def handle6(s, m, src):
    names = {1: "SOLICIT", 3: "REQUEST", 4: "CONFIRM", 5: "RENEW", 6: "REBIND", 8: "RELEASE"}
    t = m["type"]
    if t not in names:
        return
    duid = m["clientid"].hex()
    ll = src[0].split("%")[0]
    log("DHCP6-RX", names[t], duid[-8:], "na=%s" % m["ia_na"], "pd=%s" % m["ia_pd"])
    if ST["locked_mac"]:
        # DUID-LL/LLT carry the MAC in the tail: lock on it like the v4 side
        if ST["locked_mac"].replace(":", "") not in duid:
            log("DHCP6-IGNORED-MACLOCK", duid[-12:])
            return
    d = CFG.get("v6_delay", 0)
    with LOCK:
        b = ST["v6"].get(duid)
    pd_len = CFG.get("pd_len", 56)
    newaddr = CFG.get("new_address") and ST["forgot6"]
    out = []
    post = []
    mtype = dc.REPLY
    if t in (dc.SOLICIT, dc.REQUEST):
        na = (POOL_NEW6 if newaddr else (b or {}).get("na") or POOL6)
        pd = (POOL_NEW_PD if newaddr else (b or {}).get("pd") or POOL_PD)
        for iaid, _ in m["ia_na"]:
            out.append(dc.ia_na_opt(iaid, na, CFG.get("t1", 1000), CFG.get("t2", 1600)))
        for iaid, _ in m["ia_pd"]:
            out.append(dc.ia_pd_opt(iaid, pd, pd_len, CFG.get("t1", 1000), CFG.get("t2", 1600)))
        mtype = dc.ADVERTISE if t == dc.SOLICIT else dc.REPLY
        if t == dc.REQUEST:
            with LOCK:
                ST["v6"][duid] = {"na": na, "pd": pd, "ll": ll}
                ST["forgot6"] = False
            post.append(lambda: gate6(na, True))
            post.append(lambda: gate6("%s/%d" % (pd, pd_len), True))
            post.append(lambda: route_pd(pd, ll, True))
    elif t == dc.CONFIRM:
        ok = bool(b) and all(a in (b.get("na"),) for _, addrs in m["ia_na"] for a in addrs) and not (CFG.get("forget_v6") == "all" and ST["forgot6"])
        out.append(dc.status_opt(0 if ok else 4, "ok" if ok else "NotOnLink"))
        if ok:
            post.append(lambda: gate6(b["na"], True))
            if b.get("pd") and not (CFG.get("forget_v6") in ("pd", "all") and ST["forgot6"]):
                # any successful exchange from this DUID re-validates its whole binding (snooping style)
                post.append(lambda: gate6("%s/%d" % (b["pd"], pd_len), True))
                post.append(lambda: route_pd(b["pd"], ll, True))
    elif t in (dc.RENEW, dc.REBIND):
        for iaid, addrs in m["ia_na"]:
            if b and b.get("na") and not (CFG.get("forget_v6") == "all" and ST["forgot6"]):
                out.append(dc.ia_na_opt(iaid, b["na"], CFG.get("t1", 1000), CFG.get("t2", 1600)))
                post.append(lambda: gate6(b["na"], True))
            else:
                out.append(dc.ia_na_opt(iaid, None, status=(3, "NoBinding")))
        for iaid, pfx in m["ia_pd"]:
            lost = CFG.get("forget_v6") in ("pd", "all") and ST["forgot6"]
            if b and b.get("pd") and not lost:
                out.append(dc.ia_pd_opt(iaid, b["pd"], pd_len, CFG.get("t1", 1000), CFG.get("t2", 1600)))
                post.append(lambda: gate6("%s/%d" % (b["pd"], pd_len), True))
                post.append(lambda: route_pd(b["pd"], ll, True))
            else:
                out.append(dc.ia_pd_opt(iaid, None, 0, status=(3, "NoBinding")))
        out.append(dc.status_opt(0, "ok"))
    elif t == dc.RELEASE:
        return
    pkt = bytes([mtype]) + m["xid"] + dc.opt6(dc.O_CLIENTID, m["clientid"]) + dc.opt6(dc.O_SERVERID, SERVER_DUID) + b"".join(out)

    def tx():
        for f in post:
            f()
        s.sendto(pkt, (src[0], src[1], 0, src[3]))
        log("DHCP6-TX", {2: "ADVERTISE", 7: "REPLY"}[mtype], duid[-8:])
    delayed(d, tx)


# ------------------------------------------------------------------- RA
def ra_loop():
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    ifi = socket.if_nametoindex(IFACE)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, ifi)
    mac = bytes.fromhex(open("/sys/class/net/%s/address" % IFACE).read().strip().replace(":", ""))
    ra = dc.build_ra(mac)

    def send(dst):
        s.sendto(ra, (dst, 0, 0, ifi))
        log("RA-TX", dst)

    def periodic():
        time.sleep(CFG.get("ra_phase", 0))
        while True:
            send("ff02::1")
            time.sleep(CFG.get("ra_period", 10))
    threading.Thread(target=periodic, daemon=True).start()

    r = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
    r.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFACE.encode())
    r.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, "ff02::2") + struct.pack("@I", ifi))
    # ICMP6_FILTER: block everything except type 133 (RS)
    f = bytearray(b"\xff" * 32)
    f[133 // 8] &= ~(1 << (133 % 8)) & 0xff
    r.setsockopt(socket.IPPROTO_ICMPV6, 1, bytes(f))
    while True:
        data, src = r.recvfrom(2048)
        if CFG.get("rs_reply") is None:
            log("RS-IGNORED", src[0])
            continue
        log("RS-RX", src[0])
        delayed(CFG["rs_reply"], send, "ff02::1")


# ------------------------------------------------------------ control
def flip():
    """The router port changed (A down, shared MAC about to appear elsewhere): apply the variant's rules."""
    with LOCK:
        if CFG.get("forget_v4"):
            for mac, ip in list(ST["v4"].items()):
                gate4(ip, False)
                del ST["v4"][mac]
            ST["forgot4"] = True
        fv6 = CFG.get("forget_v6")
        if fv6:
            ST["forgot6"] = True
            for duid, b in ST["v6"].items():
                if fv6 in ("pd", "all"):
                    gate6("%s/%d" % (b["pd"], CFG.get("pd_len", 56)), False)
                    route_pd(b["pd"], b["ll"], False)
                if fv6 == "all":
                    gate6(b["na"], False)
        if CFG.get("revalidate"):
            for ip in set(ST["v4"].values()):
                gate4(ip, False)
            for duid, b in ST["v6"].items():
                gate6(b["na"], False)
                gate6("%s/%d" % (b["pd"], CFG.get("pd_len", 56)), False)
            ST["reval"] = True
    log("FLIP applied")


def dump(path):
    with LOCK:
        json.dump({k: v for k, v in ST.items() if k in ("v4", "v6", "locked_mac")}, open(path, "w"))


def control():
    path = CFG["ctl"]
    if os.path.exists(path):
        os.unlink(path)
    c = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    c.bind(path)
    while True:
        data, peer = c.recvfrom(4096)
        cmd = data.decode().split()
        if cmd[0] == "flip":
            flip()
        elif cmd[0] == "dump":
            dump(cmd[1])
        if peer:
            c.sendto(b"ok", peer)


if __name__ == "__main__":
    gate_init()
    for fn in (serve4, serve6, ra_loop):
        threading.Thread(target=fn, daemon=True).start()
    threading.Thread(target=control, daemon=True).start()
    open(CFG["ready"], "w").write("ready")
    signal.signal(signal.SIGTERM, lambda *a: os._exit(0))
    while True:
        time.sleep(3600)
