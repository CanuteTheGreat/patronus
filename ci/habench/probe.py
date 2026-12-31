#!/usr/bin/env python3
"""probe.py: the client-side probes of the HA bench. Runs INSIDE one client (network namespace or VM), stdlib only.

  probe.py --name NAME --out DIR [--env FILE]

Streams (every one is judged by its own "gap" = time between two successes):
  icmp4:<dst> icmp6:<dst>   6+ destinations per family, 5 pps each (raw ICMP echo)
  vpn4 vpn6                 echo through the WireGuard tunnel (10.99.0.1 / fd99::1), 5 pps
  call4 call6               call-like UDP, 50 pps, 160 byte payload (RTP-like), echo on udp/5004
  dns                       2 Hz A/AAAA queries to the resolver the client uses
  tcp                       one long download (HTTP /bulk, rate limited); a reset or 30 s stall = tcp_drop
  ssh                       one long ssh session printing a time stamp every 0.5 s; EOF = ssh_drop
  dhcp                      DHCPDISCOVER with a private chaddr every 10 s (OFFER time); RENEW_CMD, when set, also runs

Output (DIR/events.jsonl, one JSON object per line, wall clock seconds):
  {"ev":"gap","s":STREAM,"t0":last_ok,"t1":next_ok,"gap":SECONDS}   a gap of at least the stream's threshold, written when it ends
  {"ev":"down","s":STREAM,"since":T}                                 written once when a stream has been silent for 5 s
  {"ev":"tcp_drop"|"ssh_drop","t":T,"why":...}
  {"ev":"hb","t":T,"ok":{stream:count},"sent":{stream:count}}        every 10 s (rates for the report)
It never logs one line per probe: 24 h x 6 clients stays small. Probe parameters come from the environment (see ENV below).
"""
import argparse, json, os, random, select, signal, socket, struct, subprocess, sys, threading, time

ENV = {
    'DEST4': '1.1.1.1 8.8.8.8 9.9.9.9 198.51.100.50 198.51.100.51 198.51.100.52',
    'DEST6': '2606:4700:4700::1111 2001:4860:4860::8888 2620:fe::fe 2001:db8:ffff::50 2001:db8:ffff::51 2001:db8:ffff::52',
    'VPN4': '10.99.0.1', 'VPN6': 'fd99::1',
    'HTTP_PORT': '8000', 'SSH_PORT': '2200', 'SSH_KEY': '', 'SSH_USER': 'root', 'UDP_PORT': '5004',
    'ICMP_PPS': '5', 'CALL_PPS': '50', 'DNS_SERVER': '', 'DNS_NAME': 'far.test', 'DHCP_IF': '', 'RENEW_CMD': '',
    'TCP_RATE_KBPS': '2000', 'NO_VPN': '0', 'NO_SSH': '0', 'NO_TCP': '0', 'NO_DHCP': '0',
}
THRESH = {'icmp': 0.8, 'vpn': 0.8, 'call': 0.2, 'dns': 1.6, 'tcp': 2.0, 'ssh': 2.0, 'dhcp': 25.0}


def thresh(stream):
    return THRESH.get(stream.split(':')[0].rstrip('46'), 1.0)


class Out:
    def __init__(self, path):
        self.f = open(path, 'a', buffering=1)
        self.lock = threading.Lock()

    def w(self, **kw):
        with self.lock:
            self.f.write(json.dumps(kw, separators=(',', ':')) + '\n')


class Tracker:
    """last success per stream; the monitor thread turns silence into events."""

    def __init__(self, out):
        self.out, self.last, self.down, self.ok_n, self.sent_n = out, {}, set(), {}, {}
        self.lock = threading.Lock()
        self.born = time.time()

    def register(self, s):
        with self.lock:
            self.last.setdefault(s, time.time())

    def sent(self, s):
        self.sent_n[s] = self.sent_n.get(s, 0) + 1

    def ok(self, s, now=None):
        now = now or time.time()
        with self.lock:
            prev = self.last.get(s, now)
            self.last[s] = now
            self.ok_n[s] = self.ok_n.get(s, 0) + 1
            gap = now - prev
            was_down = s in self.down
            self.down.discard(s)
        if gap >= thresh(s) or was_down:
            self.out.w(ev='gap', s=s, t0=round(prev, 3), t1=round(now, 3), gap=round(gap, 3))

    def monitor(self):
        hb = time.time()
        while True:
            time.sleep(0.25)
            now = time.time()
            with self.lock:
                items = list(self.last.items())
            for s, t in items:
                if now - t > (thresh(s) if s == 'dhcp' else 5) and s not in self.down:
                    self.down.add(s)
                    self.out.w(ev='down', s=s, since=round(t, 3))
            if now - hb >= 10:
                hb = now
                agg = {}
                for k, v in self.ok_n.items():
                    agg[k.split(':')[0]] = agg.get(k.split(':')[0], 0) + v
                sent = {}
                for k, v in self.sent_n.items():
                    sent[k.split(':')[0]] = sent.get(k.split(':')[0], 0) + v
                self.out.w(ev='hb', t=round(now, 3), ok=agg, sent=sent)


def cksum(b):
    if len(b) % 2:
        b += b'\0'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    s += s >> 16
    return (~s) & 0xffff


def icmp_loop(tr, family, dests, pps, tag):
    """one raw socket per family; replies are matched by (id, seq) to the stream they were sent for"""
    if not dests:
        return
    if family == 4:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        typ, rtyp = 8, 0
    else:
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        typ, rtyp = 128, 129
        f = [0xffffffff] * 8
        f[rtyp // 32] &= ~(1 << (rtyp % 32))
        s.setsockopt(socket.IPPROTO_ICMPV6, 1, struct.pack('8I', *f))
    ident = (os.getpid() ^ (family << 12) ^ hash(tag)) & 0xffff
    names = {d: f'{tag}{family}:{d}' if tag == 'icmp' else f'{tag}{family}' for d in dests}
    for n in set(names.values()):
        tr.register(n)
    pending = {}

    def rx():
        while True:
            try:
                data, addr = s.recvfrom(2048)
            except OSError:
                time.sleep(0.05)
                continue
            if family == 4:
                data = data[(data[0] & 15) * 4:]
            if len(data) < 8 or data[0] != rtyp:
                continue
            _, _, _, i, q = struct.unpack('!BBHHH', data[:8])
            if i != ident:
                continue
            d = pending.pop(q, None)
            if d:
                tr.ok(names[d])
    threading.Thread(target=rx, daemon=True).start()
    seq, period = 0, 1.0 / pps
    nxt = time.time()
    while True:
        for d in dests:
            seq = (seq + 1) & 0xffff
            pl = struct.pack('!BBHHH', typ, 0, 0, ident, seq) + b'habench-' + struct.pack('!d', time.time())
            if family == 4:
                pl = pl[:2] + struct.pack('!H', cksum(pl)) + pl[4:]
            pending[seq] = d
            if len(pending) > 4000:
                pending.clear()
            try:
                s.sendto(pl, (d, 0))
            except OSError:
                pass
            tr.sent(names[d])
        nxt += period
        time.sleep(max(0, nxt - time.time()))
        if nxt < time.time() - 1:
            nxt = time.time()


def call_loop(tr, family, dst, port, pps):
    name = f'call{family}'
    tr.register(name)
    s = socket.socket(socket.AF_INET if family == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind(('', 0))
    s.setblocking(False)

    def rx():
        while True:
            try:
                r, _, _ = select.select([s], [], [], 1)
                if r:
                    d, _ = s.recvfrom(512)
                    if len(d) >= 8:
                        tr.ok(name)
            except OSError:
                time.sleep(0.05)
    threading.Thread(target=rx, daemon=True).start()
    seq, nxt = 0, time.time()
    while True:
        seq += 1
        try:
            s.sendto(struct.pack('!Id', seq, time.time()) + b'\0' * 148, (dst, port))
        except OSError:
            pass
        tr.sent(name)
        nxt += 1.0 / pps
        time.sleep(max(0, nxt - time.time()))
        if nxt < time.time() - 1:
            nxt = time.time()


def resolver():
    try:
        for l in open('/etc/resolv.conf'):
            p = l.split()
            if len(p) >= 2 and p[0] == 'nameserver':
                return p[1]
    except OSError:
        pass
    return None


def dns_query(server, name, qtype, timeout=1.2):
    fam = socket.AF_INET6 if ':' in server else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    tid = random.randrange(65536)
    q = struct.pack('!HHHHHH', tid, 0x0100, 1, 0, 0, 0)
    for lab in name.split('.'):
        q += bytes([len(lab)]) + lab.encode()
    q += b'\0' + struct.pack('!HH', qtype, 1)
    try:
        s.sendto(q, (server, 53))
        d, _ = s.recvfrom(1500)
        return len(d) >= 12 and struct.unpack('!H', d[:2])[0] == tid and (d[3] & 15) == 0
    except OSError:
        return False
    finally:
        s.close()


def dns_loop(tr, env):
    tr.register('dns')
    n = 0
    while True:
        t = time.time()
        srv = env['DNS_SERVER'] or resolver()
        n += 1
        tr.sent('dns')
        if srv and dns_query(srv, f'h{n % 50}.{env["DNS_NAME"]}', 28 if n % 2 else 1):
            tr.ok('dns')
        time.sleep(max(0, 0.5 - (time.time() - t)))


def tcp_loop(tr, out, host, port, kbps):
    tr.register('tcp')
    while True:
        try:
            s = socket.create_connection((host, port), timeout=5)
            s.settimeout(30)
            s.sendall(b'GET /bulk HTTP/1.0\r\nHost: far\r\n\r\n')
            got = 0
            while True:
                d = s.recv(65536)
                if not d:
                    break  # the server finished its 200 MB: a planned reconnect, not a drop
                got += len(d)
                tr.sent('tcp')
                tr.ok('tcp')
                time.sleep(len(d) / (kbps * 1000.0))
            s.close()
        except OSError as e:
            out.w(ev='tcp_drop', t=round(time.time(), 3), why=str(e)[:80])
            time.sleep(1)


def ssh_loop(tr, out, host, port, user, key):
    tr.register('ssh')
    if key:  # ssh refuses a private key that others can read (the lab key is world readable so every client can reach it): use a private copy
        import shutil, tempfile
        kd = tempfile.mkdtemp(prefix='habench-')
        shutil.copy(key, kd + '/k')
        os.chmod(kd + '/k', 0o600)
        key = kd + '/k'
    while True:
        cmd = ['ssh', '-p', str(port), '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'BatchMode=yes',
               '-o', 'ConnectTimeout=5', '-o', 'ServerAliveInterval=3', '-o', 'ServerAliveCountMax=20', '-o', 'LogLevel=ERROR']
        if key:
            cmd += ['-i', key]
        cmd += [f'{user}@{host}', 'while :; do date +%s.%N; sleep 0.5; done']
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        except OSError as e:
            out.w(ev='ssh_drop', t=round(time.time(), 3), why=str(e)[:80])
            time.sleep(5)
            continue
        started = False
        for line in p.stdout:
            started = True
            tr.sent('ssh')
            tr.ok('ssh')
        p.wait()
        out.w(ev='ssh_drop', t=round(time.time(), 3), why='eof rc=%s started=%s' % (p.returncode, started))
        time.sleep(2)


def dhcp_loop(tr, out, ifname, renew_cmd, trigger):
    """DISCOVER with a private chaddr over a packet socket (no UDP/68 clash with the client's own DHCP daemon); OFFER = the server is alive.
    A link toggle on the client (what a restart does) makes the packet socket raise ENETDOWN: the socket is made again, the thread never dies."""
    tr.register('dhcp')
    if not ifname:
        return
    ETH_P_IP = 0x0800
    mine = bytes([0x02, 0xba, 0xbe, 0x00, os.getpid() >> 8 & 255, os.getpid() & 255])
    sock, recent = None, []
    while True:
        try:
            if sock is None:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
                sock.bind((ifname, ETH_P_IP))
            xid = random.randrange(2 ** 32)
            recent = (recent + [xid])[-3:]
            pay = struct.pack('!BBBBIHHIIII', 1, 1, 6, 0, xid, 0, 0x8000, 0, 0, 0, 0) + mine + b'\0' * 10 + b'\0' * 192
            pay += b'\x63\x82\x53\x63' + b'\x35\x01\x01' + b'\x37\x03\x01\x03\x06' + b'\xff'
            udp = struct.pack('!HHHH', 68, 67, 8 + len(pay), 0) + pay
            iph = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, b'\0\0\0\0', b'\xff\xff\xff\xff')
            iph = iph[:10] + struct.pack('!H', cksum(iph)) + iph[12:]
            t0 = time.time()
            tr.sent('dhcp')
            sock.send(b'\xff' * 6 + mine + b'\x08\x00' + iph + udp)
            deadline = t0 + 9   # the product's own DHCP server needs 3..5 s for an OFFER (address check before it offers)
            got = False
            while time.time() < deadline and not got:
                r, _, _ = select.select([sock], [], [], 0.5)
                if not r:
                    continue
                f = sock.recv(2048)
                # Ethernet 14 + IPv4 20 + UDP 8 = BOOTP at 42; server port 67 -> client port 68; the xid is at BOOTP offset 4
                if len(f) > 282 and f[23] == 17 and f[34:38] == b'\x00\x43\x00\x44' and struct.unpack('!I', f[46:50])[0] in recent:
                    got = True
            if got:
                tr.ok('dhcp')
        except OSError as e:
            out.w(ev='dhcp_sock_error', t=round(time.time(), 3), why=str(e)[:60])
            try:
                sock and sock.close()
            except OSError:
                pass
            sock = None
            time.sleep(1)
            continue
        if renew_cmd:
            try:
                rc = subprocess.run(renew_cmd, shell=True, timeout=20, capture_output=True).returncode
            except subprocess.TimeoutExpired:
                rc = 124
            if rc != 0:
                out.w(ev='renew_fail', t=round(time.time(), 3), rc=rc)
        trigger.wait(10)
        trigger.clear()


def _opts(b):
    o, i = {}, 0
    while i < len(b) and b[i] != 255:
        if b[i] == 0:
            i += 1
            continue
        if i + 1 >= len(b):
            break
        o[b[i]] = b[i + 2:i + 2 + b[i + 1]]
        i += 2 + b[i + 1]
    return o


MT = {1: 'DISCOVER', 2: 'OFFER', 3: 'REQUEST', 4: 'DECLINE', 5: 'ACK', 6: 'NAK', 7: 'RELEASE', 8: 'INFORM'}


def parse_dhcp(f, mac):
    """Ethernet frame -> dict of a DHCP message whose chaddr is `mac` (the client's OWN hardware address), else None"""
    if len(f) < 14 + 20 + 8 + 240 or f[12:14] != b'\x08\x00' or f[23] != 17:
        return None
    ihl = (f[14] & 15) * 4
    u = 14 + ihl
    sp, dp = struct.unpack('!HH', f[u:u + 4])
    if (sp, dp) not in ((68, 67), (67, 68)):
        return None
    b = f[u + 8:]
    if len(b) < 240 or b[28:34] != mac or b[236:240] != b'\x63\x82\x53\x63':
        return None
    t = _opts(b[240:]).get(53, b'\0')[0]
    return {'mt': MT.get(t, str(t)), 'xid': struct.unpack('!I', b[4:8])[0], 'ciaddr': socket.inet_ntoa(b[12:16]), 'yiaddr': socket.inet_ntoa(b[16:20])}


def dhcp_sniff(out, ifname, seen):
    """RENEW_ASSERT: every DHCP frame (both directions) that carries the client's own MAC becomes a dhcp_msg event: the client's own lease evidence"""
    while True:
        try:
            ETH_P_ALL = 0x0003   # outgoing frames (the REQUEST) reach only ETH_P_ALL packet sockets; a socket bound to ETH_P_IP sees the ACK but never the REQUEST
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            sock.bind((ifname, ETH_P_ALL))
            mac = sock.getsockname()[4][:6]
            while True:
                f = sock.recv(2048)
                m = parse_dhcp(f, mac)
                if m:
                    out.w(ev='dhcp_msg', t=round(time.time(), 3), **m)
                    seen.append(m['mt'])
        except OSError as e:
            out.w(ev='dhcp_sock_error', t=round(time.time(), 3), why='sniff ' + str(e)[:60])
            time.sleep(1)


def v4_addr(ifname):
    try:
        r = subprocess.run(['ip', '-4', '-o', 'addr', 'show', 'dev', ifname, 'scope', 'global'], capture_output=True, text=True, timeout=5).stdout.split()
        return r[r.index('inet') + 1].split('/')[0] if 'inet' in r else None
    except (OSError, subprocess.SubprocessError):
        return None


def renew_loop(out, ifname, renew_cmd, trig, seen, wait_s=20.0):
    """RENEW_ASSERT: on SIGUSR2 run the renew command ONCE and write renew_try (command start/end, rc, lease address before and after).
    The ACK is not decided here: judge.renewal_check reads it from the dhcp_msg events."""
    out.w(ev='renew_cfg', t=round(time.time(), 3), supported=bool(renew_cmd), cmd=renew_cmd or None)
    while renew_cmd:
        trig.wait()
        trig.clear()
        before, t0, n0 = v4_addr(ifname), time.time(), len(seen)
        try:
            rc = subprocess.run(renew_cmd, shell=True, timeout=20, capture_output=True).returncode
        except subprocess.TimeoutExpired:
            rc = 124
        t1 = time.time()
        end = time.time() + (wait_s if rc == 0 else 0.0)   # the lease address is read after the server's answer (ACK or NAK) had its chance
        while time.time() < end and not {'ACK', 'NAK'} & set(seen[n0:]):
            time.sleep(0.2)
        time.sleep(0.5)
        out.w(ev='renew_try', t0=round(t0, 3), t1=round(t1, 3), rc=rc, before=before, after=v4_addr(ifname))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--name', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--env', help='file with KEY=VALUE lines overriding the defaults')
    ap.add_argument('--renew-assert', action='store_true', help='opt-in: record the client\'s own DHCP frames and renew once per SIGUSR2 (bench --assert-renew)')
    a = ap.parse_args()
    env = dict(ENV)
    env.update({k: v for k, v in os.environ.items() if k in ENV})
    if a.env:
        for l in open(a.env):
            l = l.strip()
            if l and not l.startswith('#') and '=' in l:
                k, v = l.split('=', 1)
                env[k.strip()] = v.strip().strip('"')
    os.makedirs(a.out, exist_ok=True)
    out = Out(os.path.join(a.out, 'events.jsonl'))
    out.w(ev='start', t=round(time.time(), 3), name=a.name, pid=os.getpid())
    tr = Tracker(out)
    d4, d6 = env['DEST4'].split(), env['DEST6'].split()
    pps = float(env['ICMP_PPS'])
    trig = threading.Event()
    signal.signal(signal.SIGUSR1, lambda *_: trig.set())
    th = [threading.Thread(target=tr.monitor, daemon=True),
          threading.Thread(target=icmp_loop, args=(tr, 4, d4, pps, 'icmp'), daemon=True),
          threading.Thread(target=icmp_loop, args=(tr, 6, d6, pps, 'icmp'), daemon=True),
          threading.Thread(target=call_loop, args=(tr, 4, d4[2 % len(d4)], int(env['UDP_PORT']), float(env['CALL_PPS'])), daemon=True),
          threading.Thread(target=call_loop, args=(tr, 6, d6[2 % len(d6)], int(env['UDP_PORT']), float(env['CALL_PPS'])), daemon=True),
          threading.Thread(target=dns_loop, args=(tr, env), daemon=True)]
    if env['NO_VPN'] != '1':
        th += [threading.Thread(target=icmp_loop, args=(tr, 4, [env['VPN4']], pps, 'vpn'), daemon=True),
               threading.Thread(target=icmp_loop, args=(tr, 6, [env['VPN6']], pps, 'vpn'), daemon=True)]
    if env['NO_TCP'] != '1':
        th.append(threading.Thread(target=tcp_loop, args=(tr, out, d4[0], int(env['HTTP_PORT']), float(env['TCP_RATE_KBPS'])), daemon=True))
    if env['NO_SSH'] != '1':
        th.append(threading.Thread(target=ssh_loop, args=(tr, out, d4[1 % len(d4)], int(env['SSH_PORT']), env['SSH_USER'], env['SSH_KEY']), daemon=True))
    if env['NO_DHCP'] != '1' and env['DHCP_IF']:
        th.append(threading.Thread(target=dhcp_loop, args=(tr, out, env['DHCP_IF'], '' if a.renew_assert else env['RENEW_CMD'], trig), daemon=True))   # assert mode: the one triggered renewal is the only one
    if a.renew_assert and env['DHCP_IF']:
        rtrig, seen = threading.Event(), []
        signal.signal(signal.SIGUSR2, lambda *_: rtrig.set())
        th += [threading.Thread(target=renew_loop, args=(out, env['DHCP_IF'], env['RENEW_CMD'], rtrig, seen), daemon=True)]
        if env['RENEW_CMD']:
            th.append(threading.Thread(target=dhcp_sniff, args=(out, env['DHCP_IF'], seen), daemon=True))
    for t in th:
        t.start()
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))
    while True:
        time.sleep(3600)


if __name__ == '__main__':
    main()
