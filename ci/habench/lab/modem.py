#!/usr/bin/env python3
"""Stand-in cable modem + ISP edge for the lab pair (runs on the `wan` bridge host side).

 * DHCPv4 (198.51.100.0/24, router 198.51.100.1) and DHCPv6 IA_NA + IA_PD (/56 from 2001:db8:5500::/48), like the house ISP.
 * ONE binding at a time: the first client MAC (v4) / DUID+IAID (v6) that gets a lease owns it; any other identity is
   IGNORED (no reply) until that lease has expired without renewal. Binding events go to modem.log.
 * Router advertisements from 00:1c:73:00:00:99 every 1.0-3.2 s (the house upstream router's measured cadence).
 * The delegated prefix is routed to whichever link-local source last renewed/requested it.

 r16: RA cadence MEASURED on the house router (read-only, Dec 24 2026 22:3x: the expiry of the RA default route on alpha is refreshed every 3.1-3.9 s),
 so the default is RA_MIN=3.0 .. RA_MAX=4.0 (r15 used 1.0-3.2). A router solicitation gets an RA after 0-0.5 s (the house dhcpcd log: RS at 21:47:40,
 RA in the same second). PD_STICKY=1: the provider's route for the delegated prefix is not moved by a request from another link-local address.
Usage: modem.py DEV SHARED_MAC LOG

 habench knobs (environment, all optional) and live control (file MODEM_CTL, default modem.ctl next to LOG; one command per line, consumed when read):
   DHCP4_DELAY=s  DHCP6_DELAY=s   every DHCPv4 / DHCPv6 reply is held back this long (a slow real modem: seconds). The modem is single threaded, so a
                                  slow reply also delays the next one, like the real one.
   RA_MIN RA_MAX                  RA interval (default 3.0 .. 4.0, the house ISP's measured cadence);  RS_DELAY=s  answer to a router solicitation (0..0.5)
   LEASE_BIND=mac|duid            nothing else: the binding is always MAC (v4) and DUID+IAID (v6), as the real one.
   V4_LEASE=s (600)  V6_VALID=s (3600)
 control commands:  silent on|off      no DHCP/RA answer at all (labctl.sh also drops the forwarded traffic)
                    nak-next           the next DHCPv4 REQUEST gets a NAK; the next DHCPv6 renew/rebind gets status NoBinding (2)
                    reset-leases       forget both bindings and the lease table: an INIT-REBOOT REQUEST is NAKed until a DISCOVER/SOLICIT
                    delay4 S | delay6 S | ra S1 S2   change the knobs live
"""
import socket as s, struct as t, select, time, random, subprocess, sys, ipaddress, os
DEV, MACS, LOG = sys.argv[1], sys.argv[2], sys.argv[3]
RA_MIN, RA_MAX = float(os.environ.get('RA_MIN', 3.0)), float(os.environ.get('RA_MAX', 4.0))
PD_STICKY = os.environ.get('PD_STICKY', '0') == '1'   # r16: the provider's route for the delegated prefix is NOT moved by a request from another link-local address (worst case; unknown for the real provider)
pd_ll = {'ll': None}
V4_LEASE, V6_T1, V6_T2, V6_PREF, V6_VALID = int(os.environ.get('V4_LEASE', 600)), 300, 480, 1800, int(os.environ.get('V6_VALID', 3600))
K = {'d4': float(os.environ.get('DHCP4_DELAY', 0)), 'd6': float(os.environ.get('DHCP6_DELAY', 0)), 'rs': float(os.environ.get('RS_DELAY', 0.5)),
     'silent': False, 'nak': False, 'unknown': False}
CTL = os.environ.get('MODEM_CTL') or os.path.join(os.path.dirname(os.path.abspath(LOG)), 'modem.ctl')
BIND_HOLD = V4_LEASE  # a binding lasts one lease after the last renewal
log = open(LOG, 'a', buffering=1)
def say(*a): print(f'{time.time():.3f}', *a, file=log)
idx = s.if_nametoindex(DEV)
GW4, YOUR4 = '198.51.100.1', '198.51.100.10'
v4 = s.socket(s.AF_INET, s.SOCK_DGRAM); v4.setsockopt(s.SOL_SOCKET, s.SO_BROADCAST, 1)
v4.setsockopt(s.SOL_SOCKET, s.SO_BINDTODEVICE, DEV.encode() + b'\0'); v4.setsockopt(s.SOL_SOCKET, s.SO_REUSEADDR, 1); v4.bind(('', 67))
v6 = s.socket(s.AF_INET6, s.SOCK_DGRAM); v6.setsockopt(s.SOL_SOCKET, s.SO_REUSEADDR, 1)
v6.setsockopt(s.IPPROTO_IPV6, s.IPV6_JOIN_GROUP, s.inet_pton(s.AF_INET6, 'ff02::1:2') + t.pack('I', idx)); v6.bind(('::', 547))
ra = s.socket(s.AF_INET6, s.SOCK_RAW, s.IPPROTO_ICMPV6)
ra.setsockopt(s.IPPROTO_IPV6, s.IPV6_MULTICAST_HOPS, 255); ra.setsockopt(s.IPPROTO_IPV6, s.IPV6_MULTICAST_IF, idx)
ra.setsockopt(s.SOL_SOCKET, s.SO_BINDTODEVICE, DEV.encode() + b'\0')
_f = [0xffffffff] * 8; _f[133 // 32] &= ~(1 << (133 % 32))          # ICMP6_FILTER: 1 = block; let only router solicitations (133) in
ra.setsockopt(s.IPPROTO_ICMPV6, 1, b''.join(t.pack('I', x) for x in _f))
ra.setsockopt(s.IPPROTO_IPV6, s.IPV6_JOIN_GROUP, s.inet_pton(s.AF_INET6, "ff02::2") + t.pack("I", idx))
rs_due = []
bind4 = {'mac': None, 'until': 0}
bind6 = {'id': None, 'until': 0}
def alive(b): return b['id' if 'id' in b else 'mac'] is not None and time.time() < b['until']
def opt(k, b): return t.pack('!HH', k, len(b)) + b
def opts(d):
    o = {}
    while len(d) >= 4:
        k, l = t.unpack('!HH', d[:4]); o[k] = d[4:4+l]; d = d[4+l:]
    return o
def v4opts(d):
    o = {}; i = 240
    while i < len(d) and d[i] != 255:
        if d[i] == 0: i += 1; continue
        o[d[i]] = d[i+2:i+2+d[i+1]]; i += 2 + d[i+1]
    return o
SDUID = b'\0\3\0\1' + bytes.fromhex('02cc00000001')
def handle4(d):
    if len(d) < 241 or d[0] != 1: return
    mac = d[28:34].hex(':'); o = v4opts(d); mt = o.get(53, b'\0')[0]
    if mt not in (1, 3): return
    if K['silent']: return
    now = time.time()
    if K['d4']: time.sleep(K['d4'])
    if mt == 1: K['unknown'] = False
    if mt == 3 and (K['nak'] or K['unknown']):
        K['nak'] = False; nak = b'\x02\x01\x06\x00' + d[4:8] + b'\0' * 20 + d[24:28] + d[28:44] + b'\0' * 192 + b'\x63\x82\x53\x63' + bytes([53, 1, 6, 54, 4]) + s.inet_aton(GW4) + b'\xff'
        v4.sendto(nak.ljust(300, b'\0'), ('255.255.255.255', 68)); say('v4 NAK', mac); return
    if bind4['mac'] not in (None, mac) and now < bind4['until']:
        say('v4 IGNORED (modem bound to another MAC)', mac, 'bound', bind4['mac']); return
    if mt == 3 and o.get(50) and s.inet_ntoa(o[50]) != YOUR4:
        say('v4 NAK wrong addr', mac); return
    first = bind4['mac'] != mac or now >= bind4['until']
    bind4.update(mac=mac, until=now + BIND_HOLD)
    ip = s.inet_aton
    r = b'\x02\x01\x06\x00' + d[4:8] + b'\0\0\0\0' + b'\0\0\0\0' + ip(YOUR4) + b'\0\0\0\0' + d[24:28] + d[28:44] + b'\0' * 192 + b'\x63\x82\x53\x63'
    r += bytes([53, 1, 2 if mt == 1 else 5, 54, 4]) + ip(GW4) + bytes([51, 4]) + t.pack('!I', V4_LEASE) + bytes([58, 4]) + t.pack('!I', V4_LEASE // 2) + bytes([59, 4]) + t.pack('!I', V4_LEASE * 7 // 8)
    r += bytes([1, 4]) + ip('255.255.255.0') + bytes([3, 4]) + ip(GW4) + bytes([6, 4]) + ip('1.1.1.1') + b'\xff'
    dst = '255.255.255.255' if (d[10] & 0x80 or d[12:16] == b'\0\0\0\0') else s.inet_ntoa(d[12:16])
    v4.sendto(r.ljust(300, b'\0'), (dst, 68))
    say('v4', 'OFFER' if mt == 1 else 'ACK', mac, YOUR4, 'NEWBIND' if first else 'renew')
PDNET = ipaddress.IPv6Network('2001:db8:5500::/56')
def handle6(d, a):
    if d[0] not in (1, 3, 5, 6): return
    if K['silent']: return
    o = opts(d[4:]); duid = o.get(1, b''); iana = o.get(3, b''); iapd = o.get(25, b'')
    if K['d6']: time.sleep(K['d6'])
    if d[0] == 1: K['unknown'] = False
    if d[0] in (5, 6) and (K['nak'] or K['unknown']):
        K['nak'] = False; v6.sendto(bytes([7]) + d[1:4] + opt(1, duid) + opt(2, SDUID) + opt(13, t.pack('!H', 2) + b'NoBinding'), (a[0], 546, 0, idx)); say('v6 NoBinding', a[0]); return
    ident = (duid.hex(), iana[:4].hex() if iana else '', iapd[:4].hex() if iapd else '')
    now = time.time()
    if bind6['id'] not in (None, ident) and now < bind6['until']:
        say('v6 IGNORED (modem bound to another DUID/IAID)', ident, 'bound', bind6['id']); return
    first = bind6['id'] != ident or now >= bind6['until']
    if d[0] in (3, 5, 6): bind6.update(id=ident, until=now + V6_VALID)
    elif d[0] == 1: bind6.update(id=ident, until=now + V6_VALID)
    body = opt(1, duid) + opt(2, SDUID)
    if iana:
        ia = iana[:4] + t.pack('!II', V6_T1, V6_T2) + opt(5, ipaddress.IPv6Address('2001:db8:ffff::10').packed + t.pack('!II', V6_PREF, V6_VALID))
        body += opt(3, ia)
    if iapd:
        pd = t.pack('!IIB', V6_PREF, V6_VALID, 56) + PDNET.network_address.packed
        body += opt(25, iapd[:4] + t.pack('!II', V6_T1, V6_T2) + opt(26, pd))
    body += opt(7, b'\xff')
    r = bytes([2 if d[0] == 1 else 7]) + d[1:4] + body
    v6.sendto(r, (a[0], 546, 0, idx))
    ll = a[0].split('%')[0]
    if iapd and d[0] in (3, 5, 6):
        if PD_STICKY and pd_ll['ll'] not in (None, ll):
            say('v6 PD route NOT moved (sticky): stays via', pd_ll['ll'], 'request came from', ll)
        else:
            pd_ll['ll'] = ll
            subprocess.run(['ip', '-6', 'route', 'replace', str(PDNET), 'via', ll, 'dev', DEV], capture_output=True)
    say('v6', {1: 'ADVERTISE', 3: 'REPLY-request', 5: 'REPLY-renew', 6: 'REPLY-rebind'}[d[0]], ident[0][-12:], 'NEWBIND' if first else 'renew', 'via', ll)
def send_ra():
    if K['silent']: return
    # router advertisement, M+O flags, router lifetime 1800, no prefix (like the ISP edge); source = the upstream router
    pkt = t.pack('!BBHBBHII', 134, 0, 0, 64, 0xc0, 1800, 0, 0) + b'\x01\x01' + bytes.fromhex('001c73000099')
    try: ra.sendto(pkt, ('ff02::1', 0, 0, idx))
    except OSError as e: say('ra err', e)
def ctl():
    global RA_MIN, RA_MAX
    try: cmds = open(CTL).read().split('\n'); os.truncate(CTL, 0)
    except OSError: return
    for c in cmds:
        w = c.split()
        if not w: continue
        say('ctl', c)
        if w[0] == 'silent': K['silent'] = w[1] == 'on'
        elif w[0] == 'nak-next': K['nak'] = True
        elif w[0] == 'reset-leases': bind4.update(mac=None, until=0); bind6.update(id=None, until=0); K['unknown'] = True
        elif w[0] == 'delay4': K['d4'] = float(w[1])
        elif w[0] == 'delay6': K['d6'] = float(w[1])
        elif w[0] == 'ra': RA_MIN, RA_MAX = float(w[1]), float(w[2])
open(CTL, 'a').close()
next_ra = time.time() + random.uniform(1, 5)   # first one soon after a modem start, then RA_MIN..RA_MAX
say('modem up', DEV, 'shared mac', MACS)
while True:
    ctl()
    to = min(0.5, max(0, next_ra - time.time()))
    if rs_due: to = min(to, max(0, min(rs_due) - time.time()))
    for sock in select.select([v4, v6, ra], [], [], to)[0]:
        try:
            d, a = sock.recvfrom(4096)
            if sock is ra:
                if d[:1] == b'\x85':
                    rs_due.append(time.time() + random.uniform(0, K['rs'])); say('ra: solicitation from', a[0].split('%')[0])
                continue
            handle4(d) if sock is v4 else handle6(d, a)
        except Exception as e: say('err', repr(e))
    if rs_due and time.time() >= min(rs_due):
        rs_due.clear(); send_ra(); say('ra: solicited')
    if time.time() >= next_ra:
        send_ra(); next_ra = time.time() + random.uniform(RA_MIN, RA_MAX); say('ra: unsolicited, next in %.0f s' % (next_ra - time.time()))
