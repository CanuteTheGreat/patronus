#!/usr/bin/env python3
"""habench far side ("the internet"), runs in the root of the lab namespace (every FAR address is on lo).
  TCP 8000   HTTP: /ping -> 'pong', /bulk -> 200 MB of zeros, /bulk?n=BYTES
  UDP 5004   echo
  UDP/TCP 53 DNS: A/AAAA for *.far.test (-> first FAR4/FAR6 address by name hash), a few real-looking names, NODATA for others
usage: far.py [http|udp|dns|all]
(sshd on 2200 and the WireGuard peer are started by far.sh)"""
import socket, socketserver, struct, sys, threading, hashlib, http.server

FAR4 = ['1.1.1.1', '8.8.8.8', '9.9.9.9', '198.51.100.50', '198.51.100.51', '198.51.100.52']
FAR6 = ['2606:4700:4700::1111', '2001:4860:4860::8888', '2620:fe::fe', '2001:db8:ffff::50', '2001:db8:ffff::51', '2001:db8:ffff::52']
NAMES = {'one.one.one.one': 0, 'dns.google': 1, 'dns9.quad9.net': 2, 'example.com': 3, 'www.example.org': 4, 'time.far.example': 5}

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def address_string(self): return self.client_address[0]
    def do_GET(self):
        p, _, q = self.path.partition('?')
        if p == '/bulk':
            n = 200 * 1024 * 1024
            if q.startswith('n='):
                n = int(q[2:])
            self.send_response(200); self.send_header('Content-Length', str(n)); self.send_header('Content-Type', 'application/octet-stream'); self.end_headers()
            blk = b'\0' * 65536
            try:
                while n > 0:
                    k = min(n, len(blk)); self.wfile.write(blk[:k]); n -= k
            except (BrokenPipeError, ConnectionResetError): pass
        else:
            b = b'pong\n'
            self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)

class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True; request_queue_size = 128; address_family = socket.AF_INET6; allow_reuse_address = True
    def server_bind(self):   # no reverse lookup (it hangs without DNS)
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        socket.socket.bind(self.socket, self.server_address); self.server_name = 'far'; self.server_port = self.server_address[1]

def http_srv():
    TS(('::', 8000), H).serve_forever()

def udp_echo():
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1); s.bind(('::', 5004))
    # reply from the address the packet was sent to (bound wildcard would pick another source): use recvmsg pktinfo
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s4.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1); s4.bind(('0.0.0.0', 5004))
    def v6():
        while True:
            try: d, anc, fl, a = s.recvmsg(2048, 256)
            except OSError: continue
            try: s.sendmsg([d], anc and [(socket.IPPROTO_IPV6, socket.IPV6_PKTINFO, anc[0][2])], 0, a)
            except OSError:
                try: s.sendto(d, a)
                except OSError: pass
    def v4():
        while True:
            try: d, anc, fl, a = s4.recvmsg(2048, 256)
            except OSError: continue
            try: s4.sendmsg([d], [(socket.IPPROTO_IP, socket.IP_PKTINFO, anc[0][2])] if anc else [], 0, a)
            except OSError:
                try: s4.sendto(d, a)
                except OSError: pass
    threading.Thread(target=v6, daemon=True).start(); v4()

def qname(d, i):
    labs = []
    while d[i]:
        n = d[i]; labs.append(d[i+1:i+1+n].decode('ascii', 'replace')); i += n + 1
    return '.'.join(labs).lower(), i + 1

def answer(d):
    if len(d) < 12: return None
    tid = d[:2]; name, i = qname(d, 12); qt, = struct.unpack('!H', d[i:i+2]); q = d[12:i+4]
    idx = None
    if name in NAMES: idx = NAMES[name]
    elif name.endswith('.far.test') or name == 'far.test': idx = int(hashlib.md5(name.encode()).hexdigest(), 16) % 6
    rr = b''
    if idx is None:          # any other name: A 93.184.216.34 like the r16 lab's inet resolver (the kit's DNS checks use names such as lab-check.example.test)
        if qt == 1: rr = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_aton('93.184.216.34')
        return tid + struct.pack('!HHHHH', 0x8180, 1, 1 if rr else 0, 0, 0) + q + rr
    if qt == 1: rr = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + socket.inet_pton(socket.AF_INET, FAR4[idx])
    elif qt == 28: rr = b'\xc0\x0c' + struct.pack('!HHIH', 28, 1, 30, 16) + socket.inet_pton(socket.AF_INET6, FAR6[idx])
    return tid + struct.pack('!HHHHH', 0x8180, 1, 1 if rr else 0, 0, 0) + q + rr

def dns_udp():
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1); s.bind(('::', 53))
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s4.setsockopt(socket.IPPROTO_IP, socket.IP_PKTINFO, 1); s4.bind(('0.0.0.0', 53))
    def loop(sock, v6):
        while True:
            d, anc, fl, a = sock.recvmsg(1500, 256)
            try:
                r = answer(d)
                if r:
                    lvl = socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP; typ = socket.IPV6_PKTINFO if v6 else socket.IP_PKTINFO
                    try: sock.sendmsg([r], [(lvl, typ, anc[0][2])] if anc else [], 0, a)
                    except OSError: sock.sendto(r, a)
            except Exception: pass
    threading.Thread(target=loop, args=(s, True), daemon=True).start(); loop(s4, False)

if __name__ == '__main__':
    what = sys.argv[1] if len(sys.argv) > 1 else 'all'
    th = []
    if what in ('http', 'all'): th.append(threading.Thread(target=http_srv, daemon=True))
    if what in ('udp', 'all'): th.append(threading.Thread(target=udp_echo, daemon=True))
    if what in ('dns', 'all'): th.append(threading.Thread(target=dns_udp, daemon=True))
    for t in th: t.start()
    for t in th: t.join()
