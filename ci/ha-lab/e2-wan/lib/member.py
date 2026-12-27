#!/usr/bin/env python3
"""Member B's takeover, run inside ns b with private /var/lib/dhcpcd (the replicated lease files live there).

  member.py adopt   CTL OUT       design 2.2.C: take shared WAN MAC (already on wan0), adopt replicated lease statically,
                                  forward at once, confirm in the background, fall back to a full dhcpcd exchange on NAK
  member.py current CTL OUT       today: dhcpcd (already running, waiting for carrier) does everything after link-up
  member.py current-ownmac / adopt-ownmac: same, but the WAN carries B's own MAC (negative control for MAC-locking modems)

CTL is a FIFO: the harness writes "go" when A is fenced. t0 is taken right after, just before `ip link set wan0 up`."""
import json
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dhcpcodec as dc  # noqa: E402

DB = "/var/lib/dhcpcd"
LABDIR = [None]
ARM = [None]
DH = [None]
EV = []
T0 = [None]


def mark(name, **kw):
    EV.append(dict(t=time.time(), ev=name, **kw))


def ipb(lines):
    p = subprocess.run(["ip", "-force", "-batch", "-"], input="\n".join(lines) + "\n", capture_output=True, text=True)
    if p.returncode:
        mark("ip-batch-error", err=p.stderr.strip()[:300])


def sysctl(*kv):
    subprocess.run(["sysctl", "-qw"] + list(kv), capture_output=True)


def load_lease():
    """parse the replicated dhcpcd lease files (raw DHCP messages) + the RA state record"""
    L = {}
    p4 = dc.parse4(open(DB + "/wan0.lease", "rb").read())
    o = p4["opts"]
    L["ip4"] = p4["yiaddr"]
    L["plen4"] = bin(struct.unpack("!I", o[1])[0]).count("1")
    L["router4"] = socket.inet_ntoa(o[3][:4])
    L["server4"] = socket.inet_ntoa(o[54])
    L["mac"] = p4["chaddr"]
    raw6 = open(DB + "/wan0.lease6", "rb").read()
    m6 = dc.parse6(raw6)
    L["duid"], L["server6"] = m6["clientid"], m6["serverid"]
    L["iaid_na"], na = m6["ia_na"][0]
    L["na6"] = na[0]
    L["iaid_pd"], pd = m6["ia_pd"][0]
    L["pd6"], L["pdlen"] = pd[0]
    ra = json.load(open(DB + "/ra.json"))  # replicated alongside: RA source and on-link prefix
    L.update(ra)
    return L


def gua_lan(pd):
    return pd.rstrip(":") + "::1/64" if not pd.endswith("::") else pd + "1/64"


# ----------------------------------------------------------- fallback
FB = {"failed": set(), "proc": None, "lock": threading.Lock()}


def fallback(fam, L):
    """drop the adopted state of one family and run a full dhcpcd exchange (today's path)"""
    with FB["lock"]:
        if fam in FB["failed"]:
            return
        FB["failed"].add(fam)
        mark("fallback-start", fam=fam)
        if FB["proc"]:
            FB["proc"].terminate()
            FB["proc"].wait()
        if fam == 4:
            ipb(["addr del %s/%d dev wan0" % (L["ip4"], L["plen4"]), "route del default via %s dev wan0" % L["router4"]])
            try:
                os.unlink(DB + "/wan0.lease")
            except FileNotFoundError:
                pass
        else:
            ipb(["addr del %s/128 dev wan0" % L["na6"], "route del ::/0 via %s dev wan0" % L["ra_src"],
                 "addr del %s dev lan0" % gua_lan(L["pd6"])])
            try:
                os.unlink(DB + "/wan0.lease6")
            except FileNotFoundError:
                pass
        flags = []
        if FB["failed"] == {4}:
            flags = ["-4"]
        elif FB["failed"] == {6}:
            flags = ["-6"]
        FB["proc"] = subprocess.Popen(["dhcpcd", "-B", "-f", LABDIR[0] + "/dhcpcd.conf"] + flags + ["-j", LABDIR[0] + "/dhcpcd-fb.log", "wan0"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ------------------------------------------------------------ confirm
def confirm4(L):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wan0")
    s.bind(("0.0.0.0", 68))
    xid = os.urandom(4)
    opts = [(53, b"\x03"), (50, socket.inet_aton(L["ip4"])), (61, b"\x01" + L["mac"]), (55, bytes([1, 3, 6, 51, 58, 59]))]
    pkt = dc.build4(1, xid, b"\x80\x00", "0.0.0.0", "0.0.0.0", L["mac"], opts)
    for wait in (2, 4, 8):
        s.sendto(pkt, ("255.255.255.255", 67))
        mark("confirm4-tx")
        end = time.time() + wait
        while time.time() < end:
            r, _, _ = select.select([s], [], [], max(0.01, end - time.time()))
            if not r:
                break
            p = dc.parse4(s.recv(2048))
            if p and p["xid"] == xid and 53 in p["opts"]:
                if p["opts"][53][0] == 5:
                    mark("confirm4-ack")
                    s.close()
                    return True
                if p["opts"][53][0] == 6:
                    mark("confirm4-nak")
                    s.close()  # release UDP 68/546 first: the full DHCP client must be able to bind them
                    fallback(4, L)
                    return False
    mark("confirm4-timeout")
    s.close()  # release UDP 68/546 first: the full DHCP client must be able to bind them
    fallback(4, L)
    return False


def msg6(mtype, L, ia_na=True, ia_pd=False, serverid=False):
    xid = os.urandom(3)
    b = bytes([mtype]) + xid + dc.opt6(dc.O_CLIENTID, L["duid"]) + dc.opt6(dc.O_ELAPSED, b"\0\0")
    if serverid:
        b += dc.opt6(dc.O_SERVERID, L["server6"])
    if ia_na:
        b += dc.ia_na_opt(L["iaid_na"], L["na6"], 0, 0)
    if ia_pd:
        b += dc.ia_pd_opt(L["iaid_pd"], L["pd6"], L["pdlen"], 0, 0)
    return xid, b


def exch6(s, L, mtype, **kw):
    ifi = socket.if_nametoindex("wan0")
    xid, pkt = msg6(mtype, L, **kw)
    for wait in (2, 4, 8):
        s.sendto(pkt, ("ff02::1:2", 547, 0, ifi))
        mark("confirm6-tx", mt=mtype)
        end = time.time() + wait
        while time.time() < end:
            r, _, _ = select.select([s], [], [], max(0.01, end - time.time()))
            if not r:
                break
            m = dc.parse6(s.recv(4096))
            if m and m["xid"] == xid and m["type"] == dc.REPLY:
                return m
    return None


def status_of(m):
    """first status code found anywhere in the reply (top level or inside IAs)"""
    codes = []
    for c, v in m["opts"]:
        if c == dc.O_STATUS:
            codes.append(struct.unpack("!H", v[:2])[0])
        if c in (dc.O_IA_NA, dc.O_IA_PD):
            for sc, sv in dc.opts6_parse(v[12:]):
                if sc == dc.O_STATUS:
                    codes.append(struct.unpack("!H", sv[:2])[0])
    return codes


def confirm6(L, combined=False):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"wan0")
    s.bind(("::", 546))
    if combined:  # adopt-v2: one REBIND for the address AND the prefix (one round trip instead of two)
        m = exch6(s, L, dc.REBIND, ia_na=True, ia_pd=True)
        if m is None or any(c != 0 for c in status_of(m)):
            mark("confirm6-fail", codes=status_of(m) if m else "timeout")
            s.close()  # release UDP 68/546 first: the full DHCP client must be able to bind them
            fallback(6, L)
            return False
        mark("confirm6-ok")
        s.close()
        return True
    m = exch6(s, L, dc.CONFIRM)
    if m is None or any(c != 0 for c in status_of(m)):
        mark("confirm6-fail", codes=status_of(m) if m else "timeout")
        s.close()  # release UDP 68/546 first: the full DHCP client must be able to bind them
        fallback(6, L)
        return False
    mark("confirm6-na-ok")
    m = exch6(s, L, dc.RENEW, ia_na=False, ia_pd=True, serverid=True)
    if m is None or any(c != 0 for c in status_of(m)):
        mark("confirm6-pd-fail", codes=status_of(m) if m else "timeout")
        s.close()  # release UDP 68/546 first: the full DHCP client must be able to bind them
        fallback(6, L)
        return False
    mark("confirm6-ok")
    s.close()
    return True


# ------------------------------------------------------------- arms
def adopt():
    mark("t0")
    T0[0] = time.time()
    L = load_lease()
    mark("lease-parsed")
    ipb(["link set wan0 up", "link set lan0 up",
         "addr add %s/%d dev wan0" % (L["ip4"], L["plen4"]),
         "route replace default via %s dev wan0" % L["router4"],
         "addr add %s/128 dev wan0 nodad" % L["na6"],
         "route replace %s dev wan0" % L["ra_prefix"],
         "route replace ::/0 via %s dev wan0" % L["ra_src"],
         "addr replace %s dev lan0 nodad" % gua_lan(L["pd6"])])
    sysctl("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    mark("adopted")
    th = [threading.Thread(target=confirm4, args=(L,)), threading.Thread(target=confirm6, args=(L, ARM[0] == "adopt-v2"))]
    for t in th:
        t.start()
    return L, th


def current():
    mark("t0")
    T0[0] = time.time()
    ipb(["link set wan0 up", "link set lan0 up"])
    sysctl("net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1")
    mark("link-up-forwarding-on")
    # Action order of today's controller: WanUp, then the DHCP client is (re)started ("Renew"). dhcpcd raises an
    # administratively-down link by itself, so it must not run on the standby before the takeover.
    DH[0] = subprocess.Popen(["dhcpcd", "-B", "-f", LABDIR[0] + "/dhcpcd.conf", "-j", LABDIR[0] + "/dhcpcd-cur.log", "wan0"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    mark("dhcpcd-started")
    return None, []


def main():
    arm, ctl, out = sys.argv[1], sys.argv[2], sys.argv[3]
    LABDIR[0] = sys.argv[4]
    ARM[0] = arm
    open(LABDIR[0] + "/member-ready", "w").write("1")
    fd = os.open(ctl, os.O_RDONLY)
    os.read(fd, 8)  # blocks until the harness says go
    L, th = (adopt() if arm.startswith("adopt") else current())
    dhcpcd = DH[0]
    # wait for the harness to end the run
    while not os.path.exists(ctl + ".end"):
        time.sleep(0.1)
    for t in th:
        t.join(timeout=1)
    json.dump({"t0": T0[0], "events": EV, "failed": sorted(FB["failed"])}, open(out, "w"))
    for p in (FB["proc"], dhcpcd):
        if p:
            p.terminate()


if __name__ == "__main__":
    main()
