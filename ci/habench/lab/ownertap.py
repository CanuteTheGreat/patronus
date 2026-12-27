#!/usr/bin/env python3
"""ownertap.py DIR SHARED_MAC TAP_A TAP_B   (runs inside the lab namespace; labctl.sh owner start DIR)
The modem-side WAN owner tap. One tcpdump per member WAN tap (frames the guest SENDS into the WAN bridge: -Q in on the tap).
DIR/owner.log, one line per frame whose Ethernet source is the shared (ISP-bound) WAN MAC:
    <epoch.ms> <a|b> <srcmac> <kind>          kind = arp | dhcp4 | dhcp6 | ra | ns | na | rs | icmp6 | icmp4 | tcp | udp | ip4 | ip6 | other
DIR/owner.all.log: same for every other source MAC (member's own MAC frames, for diagnosis).
Run bench side: owners in a window = set of members that appear in owner.log in it."""
import subprocess, sys, os, re, threading, time
d, mac, ta, tb = sys.argv[1:5]; mac = mac.lower(); os.makedirs(d, exist_ok=True)
fo = open(os.path.join(d, 'owner.log'), 'a', buffering=1); fa = open(os.path.join(d, 'owner.all.log'), 'a', buffering=1)
lock = threading.Lock()
rx = re.compile(r'^(\d+\.\d+) ([0-9a-f:]{17}) > ([0-9a-f:]{17}), ethertype (\w+) \(0x([0-9a-f]+)\), length \d+: (.*)$')
def kind(et, rest):
    if et == 'ARP': return 'arp'
    if 'router advertisement' in rest: return 'ra'
    if 'router solicitation' in rest: return 'rs'
    if 'neighbor solicitation' in rest: return 'ns'
    if 'neighbor advertisement' in rest: return 'na'
    if '.546' in rest or '.547' in rest: return 'dhcp6'
    if '.67 ' in rest or '.68 ' in rest or 'BOOTP' in rest: return 'dhcp4'
    if 'ICMP6' in rest: return 'icmp6'
    if 'ICMP' in rest: return 'icmp4'
    if et == 'IPv4': return 'tcp' if 'Flags' in rest else ('udp' if 'UDP' in rest else 'ip4')
    if et == 'IPv6': return 'tcp' if 'Flags' in rest else ('udp' if 'UDP' in rest else 'ip6')
    return 'other'
def run(m, tap):
    p = subprocess.Popen(['tcpdump', '-l', '-e', '-nn', '-tt', '-Q', 'in', '-i', tap], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    for line in p.stdout:
        g = rx.match(line.strip())
        if not g: continue
        t, src, dst, et, _, rest = g.groups()
        out = '%.3f %s %s %s\n' % (float(t), m, src, kind(et, rest))
        with lock: (fo if src == mac else fa).write(out)
for m, tap in (('a', ta), ('b', tb)): threading.Thread(target=run, args=(m, tap), daemon=True).start()
while True: time.sleep(3600)
