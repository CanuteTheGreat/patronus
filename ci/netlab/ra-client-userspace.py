#!/usr/bin/env python3
"""ra-client-userspace.py DEV [LOG]   (netlab/lab client emulation, run inside a client namespace)

Behaves like a LAN client that handles router advertisements in USER SPACE: NetworkManager 1.x with accept_ra=0 (libndp), systemd-networkd.
  * sends router solicitations at start (3 times, like libndp)
  * a router advertisement with Router Lifetime > 0 from link-local source S: S becomes a default router; its default route is APPENDED with
    the same metric as the others (two routers = one ECMP default route, `ip -6 route get` hashes the flow onto one of them)
  * a router advertisement with Router Lifetime 0 from S: S's default route is removed (RFC 4861 6.2.5)
  * a router that is not heard again for its lifetime is dropped
  * neighbour advertisements (router flag clear or not) are IGNORED: the kernel does not remove a route that user space installed
  * SLAAC addresses from prefix information options (autonomous flag): EUI-64 plus one random temporary (privacy) address
It never reads routes back from the kernel. This is exactly the behaviour that made the Dec 26 house run fail."""
import os, random, socket, struct, subprocess, sys, time, select

dev = sys.argv[1]
logf = open(sys.argv[2], 'a', buffering=1) if len(sys.argv) > 2 else sys.stderr
def log(*a): print(f'{time.time():.3f}', *a, file=logf)
def ip(*a):
    r = subprocess.run(['ip', '-6', *a], capture_output=True, text=True)
    return r.returncode == 0, r.stderr.strip()

idx = socket.if_nametoindex(dev)
mac = bytes.fromhex(open(f'/sys/class/net/{dev}/address').read().strip().replace(':', ''))
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
f = [0xffffffff] * 8; f[134 // 32] &= ~(1 << (134 % 32))   # ICMP6_FILTER: let only RAs in
s.setsockopt(socket.IPPROTO_ICMPV6, 1, struct.pack('8I', *f))
mreq = socket.inet_pton(socket.AF_INET6, 'ff02::1') + struct.pack('I', idx)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, mreq)

routers = {}   # source LL -> expiry (monotonic)
addrs = set()
temps = set()
def eui64(prefix):
    m = bytearray(mac); m[0] ^= 2
    return socket.inet_ntop(socket.AF_INET6, prefix[:8] + bytes(m[:3]) + b'\xff\xfe' + bytes(m[3:]))
def temp(prefix):
    return socket.inet_ntop(socket.AF_INET6, prefix[:8] + os.urandom(8))
def add_router(src, life):
    new = src not in routers
    routers[src] = time.monotonic() + life
    if new:
        ok, err = ip('route', 'append', 'default', 'via', src, 'dev', dev, 'metric', '1024', 'proto', 'ra')
        log('router-add', src, f'lifetime={life}', 'ok' if ok else err)
def del_router(src, why):
    if src in routers:
        del routers[src]
        ok, err = ip('route', 'del', 'default', 'via', src, 'dev', dev, 'proto', 'ra')
        log('router-del', src, why, 'ok' if ok else err)
def rs():
    pkt = struct.pack('!BBHI', 133, 0, 0, 0) + bytes([1, 1]) + mac
    try: s.sendto(pkt, ('ff02::2', 0, 0, idx))
    except OSError as e: log('rs failed', e)

log('start', dev)
for i in range(3):
    rs(); time.sleep(1.0 if i < 2 else 0)
while True:
    now = time.monotonic()
    for src, exp in list(routers.items()):
        if now >= exp: del_router(src, 'expired')
    r, _, _ = select.select([s], [], [], 1.0)
    if not r: continue
    data, anc, flags, addr = s.recvmsg(2048, 256)
    if len(data) < 16 or data[0] != 134: continue
    src = addr[0].split('%')[0]
    if not src.startswith('fe80'): continue
    life = struct.unpack('!H', data[6:8])[0]
    if life > 0: add_router(src, life)
    else: del_router(src, 'router lifetime 0')
    i = 16
    while life > 0 and i + 2 <= len(data) and data[i + 1] > 0:
        t, l = data[i], data[i + 1] * 8
        if t == 3 and l == 32 and (data[i + 3] & 0x40):          # prefix information, autonomous flag
            plen, valid, pref, pfx = data[i + 2], struct.unpack('!I', data[i + 4:i + 8])[0], struct.unpack('!I', data[i + 8:i + 12])[0], data[i + 16:i + 32]
            if plen == 64 and valid > 0 and not pfx.startswith(b'\xfe\x80'):
                a = eui64(pfx)
                if a not in addrs:
                    ok, err = ip('addr', 'add', a + '/64', 'dev', dev, 'valid_lft', str(min(valid, 86400)), 'preferred_lft', str(min(pref, valid)))
                    addrs.add(a); log('addr', a, 'ok' if ok else err)
                if bytes(pfx[:8]) not in temps:
                    a = temp(pfx); temps.add(bytes(pfx[:8]))
                    ok, err = ip('addr', 'add', a + '/64', 'dev', dev, 'valid_lft', str(min(valid, 86400)), 'preferred_lft', str(min(pref, valid)))
                    addrs.add(a); log('temp addr', a, 'ok' if ok else err)
        i += l
