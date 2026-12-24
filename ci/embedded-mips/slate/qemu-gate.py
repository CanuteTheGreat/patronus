#!/usr/bin/env python3
"""qemu-gate.py <openrc|systemd> <bundle-dir>: boot the GL-AR750S ("Slate") Patronus root under QEMU malta (MIPS 24Kc, big endian, 128 MB, OpenWrt's malta/be
kernel of the Slate's own release) and test the router role end to end. The board's radios, switch and NAND cannot be emulated: this proves the root (init
system, services, web UI, firewall in the kernel, DHCP/DNS to a LAN client, settings persistence across a guest restart, boot guard, memory), not the
board drivers. The test unit is a throwaway one (qemu-bundle.sh): a fresh ssh key, never a real unit's files.

Bundle layout (qemu-bundle.sh): vmlinux.elf, ci_ed25519 (the gate's ssh key), <init>/root.img (the shipped NOR root + malta kernel modules, squashfs),
<init>/images/*.tar (the release-signed upgrade image the same build made and the images patronus-flash must refuse: unsigned, tampered, foreign, ...).
Env: GATE_SSHP/GATE_WEBP/GATE_HTTPP/GATE_INJP (host ports, defaults 23222/28443/28080/22224), RESULTS (dir), BOOT_TIMEOUT (s, default 2400),
GATE_QEMU (default qemu-system-mips), GATE_LAN (router LAN address, default 10.0.66.1), GATE_HOLD (s: keep the unit up after the checks).
stdlib only (python3.9+); needs qemu-system-mips, ssh, mke2fs. Prints PASS:/FAIL: per check and GATEMETRIC lines, ends with "FAILED: none" (exit 0) or
"FAILED: <names>" (exit 1)."""
import http.client, json, shlex, os, re, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time

INIT = sys.argv[1]; B = os.path.abspath(sys.argv[2])
SSHP = int(os.environ.get("GATE_SSHP", 23222)); WEBP = int(os.environ.get("GATE_WEBP", 28443)); HTTPP = int(os.environ.get("GATE_HTTPP", 28080))
INJP = int(os.environ.get("GATE_INJP", 22224)); TMO = int(os.environ.get("BOOT_TIMEOUT", 2400)); QEMU = os.environ.get("GATE_QEMU", "qemu-system-mips")
LAN = os.environ.get("GATE_LAN", "10.0.66.1")
RES = os.environ.get("RESULTS", "/tmp/slate-qemu-" + INIT); os.makedirs(RES, exist_ok=True)
W = tempfile.mkdtemp(prefix="slate-qemu.", dir=os.environ.get("TMPDIR") or None)
KEY = os.path.join(B, "ci_ed25519"); PW = "Correct-Horse-Battery-9"; USER = "cigate"
fails = []; QP = None; COOKIE = ""; LANC = None; RID = None
TLS = ssl.create_default_context(); TLS.check_hostname = False; TLS.verify_mode = ssl.CERT_NONE


def out(s):
    print(s, flush=True)
    with open(os.path.join(RES, "results.txt"), "a") as f: f.write(s + "\n")


def check(name, fn):
    try:
        r = fn()
        if r is False: raise AssertionError("returned False")
        out("PASS: " + name)
    except Exception as e:
        fails.append(name); out("FAIL: " + name)
        for l in (str(e) or e.__class__.__name__).strip().splitlines()[-12:]: out("    " + l[:300])


def need(cond, msg):
    if not cond: raise AssertionError(msg)


# ------------------------------------------------------------------ guest access
SSHO = ["-i", KEY, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=20",
        "-o", "ServerAliveInterval=15", "-o", "KexAlgorithms=curve25519-sha256", "-o", "BatchMode=yes"]


def R(cmd, timeout=120):
    p = subprocess.run(["ssh"] + SSHO + ["-p", str(SSHP), "root@127.0.0.1", cmd], capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).strip()


def Rok(cmd, timeout=120):
    rc, o = R(cmd, timeout); need(rc == 0, f"`{cmd[:90]}` rc={rc}: {o[-400:]}"); return o


def web(method, path, body=None, auth=True, port=None, timeout=300):
    h = {"content-type": "application/json"}
    if auth and COOKIE: h["cookie"] = COOKIE
    last = None
    for attempt in range(6):    # a handshake the emulated 24Kc could not finish (or a connection the user-mode network dropped) is retried; a refused request is not
        c = http.client.HTTPSConnection("127.0.0.1", port or WEBP, timeout=timeout, context=TLS)
        try:
            c.request(method, path, json.dumps(body) if body is not None else None, h)
            r = c.getresponse(); data = r.read().decode("utf-8", "replace"); hd = dict((k.lower(), v) for k, v in r.getheaders())
            return r.status, data, hd
        except (ssl.SSLError, ConnectionError, http.client.HTTPException, socket.timeout) as e:
            last = e; time.sleep(5)
        finally: c.close()
    raise AssertionError(f"{method} {path}: no answer after retries: {last!r}")


def jget(path):
    c, t, _ = web("GET", path); need(c == 200, f"GET {path}: {c} {t[:200]}"); return json.loads(t)


# ------------------------------------------------------------------ the LAN client: raw frames over a QEMU socket netdev (no privileges, no extra guest OS)
class Lan:
    MAC = bytes.fromhex("02c19a7e0001")

    def __init__(self):
        self.s = None; self.frames = []; self.lock = threading.Lock(); self.ip = None; self.rmac = None

    def connect(self, timeout=60):
        t = time.time()
        while time.time() - t < timeout:
            try: self.s = socket.create_connection(("127.0.0.1", INJP), 5); self.s.settimeout(None); break
            except OSError: time.sleep(1)
        need(self.s, "inject socket not up")
        threading.Thread(target=self._rd, daemon=True).start()

    def _rd(self):
        buf = b""; s = self.s
        while True:
            try: d = s.recv(65536)
            except OSError: return
            if not d: return
            buf += d
            while len(buf) >= 4:
                n = struct.unpack("!I", buf[:4])[0]
                if len(buf) < 4 + n: break
                f = buf[4:4 + n]; buf = buf[4 + n:]
                self._rx(f)

    def _rx(self, f):
        if len(f) >= 42 and f[12:14] == b"\x08\x06" and struct.unpack("!H", f[20:22])[0] == 1 and self.ip and f[38:42] == socket.inet_aton(self.ip):
            # ARP request for our leased address: answer, so the router can reach us whatever its neighbour table holds
            self.send(f[6:12] + self.MAC + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + self.MAC + socket.inet_aton(self.ip) + f[22:28] + f[28:32])
        with self.lock: self.frames.append(f)

    def send(self, f):
        f = f + bytes(max(0, 60 - len(f)))        # Ethernet minimum: the emulated NIC of newer QEMU drops runt frames (a 42-byte ARP reply never reached the guest)
        try: self.s.sendall(struct.pack("!I", len(f)) + f)
        except OSError: pass

    @staticmethod
    def csum(b):
        if len(b) % 2: b += b"\0"
        c = sum(struct.unpack("!%dH" % (len(b) // 2), b)); c = (c & 0xFFFF) + (c >> 16); c = (c & 0xFFFF) + (c >> 16); return ~c & 0xFFFF

    def udp(self, dmac, sip, dip, sport, dport, payload):
        u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, socket.inet_aton(sip), socket.inet_aton(dip))
        h = h[:10] + struct.pack("!H", self.csum(h)) + h[12:]
        return dmac + self.MAC + b"\x08\x00" + h + u

    def udp_frames(self, dport, since):
        with self.lock: fs = self.frames[since:]
        for f in fs:
            if len(f) > 42 and f[12:14] == b"\x08\x00" and f[23] == 17 and struct.unpack("!H", f[36:38])[0] == dport:
                yield f, f[42:]

    def mark(self):
        with self.lock: return len(self.frames)

    def dhcp(self, hostname, timeout=240):
        xid = 0x5a1a7e01

        def pkt(opts):
            return struct.pack("!BBBBIHHIIII", 1, 1, 6, 0, xid, 0, 0x8000, 0, 0, 0, 0) + self.MAC + bytes(10) + bytes(192) + b"\x63\x82\x53\x63" + opts + b"\xff"
        host = bytes([12, len(hostname)]) + hostname.encode()

        def talk(opts, want):
            m = self.mark(); t = time.time(); last = 0
            while time.time() - t < timeout:
                if time.time() - last > 20:
                    self.send(self.udp(b"\xff" * 6, "0.0.0.0", "255.255.255.255", 68, 67, pkt(opts))); last = time.time()
                for f, p in self.udp_frames(68, m):
                    if len(p) < 240 or p[0] != 2 or struct.unpack("!I", p[4:8])[0] != xid: continue
                    o = self.opts(p)
                    # the emulator's own user-mode network answers DHCP on the bridge too: only the router counts
                    if o.get(54) == socket.inet_aton(LAN) and o.get(53) == bytes([want]): return f, p, o
                time.sleep(0.5)
            raise AssertionError(f"no DHCP {'OFFER' if want == 2 else 'ACK'} from {LAN} within {timeout}s ({self.mark() - m} frames seen)")
        f, p, o = talk(bytes([53, 1, 1]) + host + bytes([55, 3, 1, 3, 6]), 2)
        offered = p[16:20]
        f, p, o = talk(bytes([53, 1, 3, 50, 4]) + offered + bytes([54, 4]) + socket.inet_aton(LAN) + host, 5)
        self.ip = socket.inet_ntoa(p[16:20]); self.rmac = f[6:12]
        self.announce()
        return {"ip": self.ip, "router": socket.inet_ntoa(o.get(3, b"\0\0\0\0")[:4]), "dns": socket.inet_ntoa(o.get(6, b"\0\0\0\0")[:4]),
                "lease": struct.unpack("!I", o.get(51, b"\0\0\0\0"))[0]}

    def announce(self):
        """gratuitous ARP for the leased address: the router learns our MAC at once (the reply of a DNS query must not wait for an ARP round trip)"""
        ip = socket.inet_aton(self.ip)
        self.send(b"\xff" * 6 + self.MAC + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + self.MAC + ip + bytes(6) + ip)

    def diag(self):
        """what the client saw, and the router's view (neighbour table, DNS listeners, dnsmasq log): evidence for a DNS timeout"""
        with self.lock: fs = list(self.frames)
        kinds = {}
        for f in fs:
            k = "arp" if f[12:14] == b"\x08\x06" else "ip%d" % f[23] if f[12:14] == b"\x08\x00" and len(f) > 23 else "ip6" if f[12:14] == b"\x86\xdd" else "other"
            kinds[k] = kinds.get(k, 0) + 1
        try:
            g = R("ip neigh show dev br-lan; ping -c2 -W5 %s >/dev/null 2>&1; echo ping-rc=$?; ip neigh show dev br-lan; netstat -lnu | grep ':53 '; grep -i dnsmasq /var/log/messages | tail -3 | cut -c1-120" % self.ip, 90)[1]
        except Exception as e: g = repr(e)
        arp, ipb = b"\x08\x06", socket.inet_aton(self.ip)
        asked = sum(1 for f in fs if f[12:14] == arp and f[20:22] == b"\x00\x01" and f[38:42] == ipb)
        return "client saw %d frames %s, ARP requests for %s: %d; guest: %s" % (len(fs), kinds, self.ip, asked, g.replace("\n", " | "))

    @staticmethod
    def opts(p):
        o = {}; i = 240
        while i < len(p) and p[i] != 255:
            if p[i] == 0: i += 1; continue
            o[p[i]] = p[i + 2:i + 2 + p[i + 1]]; i += 2 + p[i + 1]
        return o

    def dns(self, name, timeout=90):
        q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
        qid = 0x4d41; msg = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q
        m = self.mark(); t = time.time(); last = 0
        while time.time() - t < timeout:
            if time.time() - last > 8:
                self.send(self.udp(self.rmac, self.ip, LAN, 5353, 53, msg)); last = time.time()
            for f, p in self.udp_frames(5353, m):
                if len(p) >= 12 and struct.unpack("!H", p[:2])[0] == qid:
                    rcode = p[3] & 15; an = struct.unpack("!H", p[6:8])[0]; addrs = []
                    i = 12
                    while p[i] != 0: i += 1 + p[i]
                    i += 5
                    for _ in range(an):
                        while True:
                            if p[i] & 0xC0 == 0xC0: i += 2; break
                            if p[i] == 0: i += 1; break
                            i += 1 + p[i]
                        typ, _c, _ttl, ln = struct.unpack("!HHIH", p[i:i + 10]); i += 10
                        if typ == 1: addrs.append(socket.inet_ntoa(p[i:i + 4]))
                        i += ln
                    return rcode, addrs
            time.sleep(0.4)
        raise AssertionError(f"no DNS answer for {name} from {LAN}; " + self.diag())


# ------------------------------------------------------------------ the emulator
def qemu_start(n, data):
    global QP
    cmd = [QEMU, "-M", "malta", "-cpu", "24Kc", "-m", "128", "-kernel", os.path.join(B, "vmlinux.elf"),
           "-drive", f"file={W}/root.img,format=raw,if=ide,index=0", "-drive", f"file={data},format=raw,if=ide,index=1,cache=unsafe",   # a throwaway disk: no host flushes (dnsmasq fsyncs its lease file; under a low IO priority host that stalled DNS for minutes)
           "-append", "root=/dev/sda rootfstype=squashfs ro console=ttyS0 init=/usr/sbin/patronus-init patronus.data=/dev/sdb panic=-1",
           "-nographic", "-monitor", "none", "-serial", "file:" + os.path.join(RES, f"serial-boot{n}.txt"), "-no-reboot",
           # eth0 = LAN port (the emulator's user network 10.0.66.0/24: ssh, web 443 and the http redirect on 80 are forwarded to the router's LAN address)
           "-netdev", f"user,id=lan,net=10.0.66.0/24,host=10.0.66.2,dhcpstart=10.0.66.20,hostfwd=tcp:127.0.0.1:{SSHP}-{LAN}:22,hostfwd=tcp:127.0.0.1:{WEBP}-{LAN}:443,hostfwd=tcp:127.0.0.1:{HTTPP}-{LAN}:80",
           "-device", "pcnet,netdev=lan,romfile=",
           # eth1 = WAN (DHCP from the emulator's network, real egress)
           "-netdev", "user,id=wan,net=10.0.2.0/24", "-device", "pcnet,netdev=wan,romfile=",
           # eth2 = a second LAN port with the test client behind it (frames over a local socket)
           "-netdev", f"socket,id=inj,listen=127.0.0.1:{INJP}", "-device", "pcnet,netdev=inj,mac=02:c1:9a:7e:00:fe,romfile="]
    QP = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    return QP


def qemu_stop():
    global QP
    if QP and QP.poll() is None: QP.kill()
    if QP: QP.wait(); QP = None


def GM(k, v): out(f"GATEMETRIC {k}={v}")


def boot(n, data):
    t0 = time.time(); qemu_start(n, data)
    while True:
        if QP.poll() is not None:
            out(f"FAIL: boot {n}: QEMU exited ({QP.returncode})"); fails.append(f"boot {n}: QEMU exited"); return False
        if time.time() - t0 > TMO:
            out(f"FAIL: boot {n}: no ssh within {TMO}s"); fails.append(f"boot {n}: no ssh"); return False
        try:
            rc, o = R("true", 90)
            if rc == 0: break
        except subprocess.TimeoutExpired: pass
        time.sleep(5)
    for _ in range(120):        # the web UI and the apply finish a little after sshd
        rc, o = R("grep -c patronus-started /tmp/boot-times 2>/dev/null; true", 60)
        if o.strip().endswith("1"): break
        time.sleep(3)
    GM("boot%d_s" % n, int(time.time() - t0)); return True


def stats(tag):
    rc, o = R("free -k | sed -n 2p; for p in $(pidof patronus-web patronus-cli dnsmasq etphonehome ntpd dropbear); do echo \"rss $(sed -n 's/^Name:[[:space:]]*//p' /proc/$p/status) $(sed -n 's/^VmRSS:[[:space:]]*//p' /proc/$p/status) hwm $(sed -n 's/^VmHWM:[[:space:]]*//p' /proc/$p/status)\"; done", 60)
    open(os.path.join(RES, f"stats-{tag}.txt"), "w").write(o)
    m = re.search(r"^Mem:\s+(\d+)\s+(\d+)\s+(\d+)\s+\d+\s+\d+\s+(\d+)", o, re.M)
    if m: GM(f"guest_{tag}_total_mb", int(m.group(1)) // 1024); GM(f"guest_{tag}_avail_mb", int(m.group(4)) // 1024)
    for l in o.splitlines():
        m = re.match(r"rss (\S+) (\d+) kB hwm (\d+) kB", l)
        if m: GM(f"rss_{tag}_{m.group(1)}_kb", m.group(2)); GM(f"hwm_{tag}_{m.group(1)}_kb", m.group(3))


# ------------------------------------------------------------------ checks
SERVICES = ("dropbear" if INIT == "openrc" else "patronus-dropbear", "patronus-web", "patronus-applyd", "patronus-etph", "patronus-boot-logs", "patronus-health", "dnsmasq")


def init_checks(tag):
    pid1 = Rok("cat /proc/1/comm").strip()
    want = "openrc-init" if INIT == "openrc" else "systemd"
    need(pid1 == want, f"PID 1 is {pid1!r}, want {want!r}")
    if INIT == "openrc":
        o = Rok("rc-status -a")
        bad = [l for l in o.splitlines() if re.search(r"\[\s*(crashed|stopped|inactive)\b", l) and "Runlevel" not in l]
        bad = [l for l in bad if not re.search(r"\b(killprocs|savecache|mount-ro)\b", l)]    # shutdown-runlevel services are stopped by design
        need(not bad, "services not running:\n" + "\n".join(bad))
        for s in SERVICES: need(re.search(rf"^\s*{s}\s+\[\s*started", o, re.M), f"{s} not started:\n{o[-600:]}")
    else:
        o = Rok("systemctl --failed --no-legend --plain; echo ---; systemctl list-units --type=service --state=running --no-legend --plain | cut -d' ' -f1")
        failed, _, running = o.partition("---\n")
        need(not failed.strip(" \n-"), "failed units:\n" + failed)
        for s in SERVICES: need(re.search(rf"^{s}(\.service)?$", running, re.M), f"{s} not running:\n{running}")
    GM(f"{tag}_init", pid1)


def times():
    o = Rok("cat /tmp/boot-times"); ev = {}
    for l in o.splitlines():
        p = l.split(None, 1)
        if len(p) == 2:
            try: ev.setdefault(p[1], float(p[0]))
            except ValueError: pass
    for k in ("patronus-started", "network-up", "dropbear-up", "modules-loaded"):
        if k in ev: GM("t_" + k.replace("-", "_") + "_s", ev[k])
    need("patronus-started" in ev, "no patronus-started marker:\n" + o)
    need("NO-DATA" not in o, "the settings disk was not mounted:\n" + o)


def first_run():
    global COOKIE
    c, t, h = web("GET", "/", auth=False)
    need(c in (302, 303, 307, 308) and "/first-run" in h.get("location", ""), f"GET / before setup: {c} {h.get('location')}")
    c, t, _ = web("GET", "/first-run", auth=False); need(c == 200 and "Create administrator" in t, f"/first-run page: {c}")
    c, t, _ = web("GET", "/api/firewall/rules", auth=False); need(c == 403, f"API open before setup: {c}")
    code = Rok("cat /run/patronus/first-run-code").strip().splitlines()[-1]; need(len(code) == 14, f"setup code {code!r}")
    c, t, _ = web("POST", "/api/first-run", {"username": USER, "password": PW, "confirm": PW, "setup_code": ""}, auth=False); need(c == 403, f"claim without the setup code: {c}")
    c, t, _ = web("POST", "/api/first-run", {"username": USER, "password": "short", "confirm": "short", "setup_code": code}, auth=False); need(c == 400, f"weak password: {c} {t[:100]}")
    c, t, _ = web("POST", "/api/first-run", {"username": USER, "password": PW, "confirm": PW, "setup_code": code}, auth=False); need(c == 200, f"claim: {c} {t[:150]}")
    c, t, _ = web("POST", "/api/first-run", {"username": USER + "b", "password": PW + "z", "confirm": PW + "z", "setup_code": code}, auth=False); need(c == 409, f"second claim: {c}")
    login()


def login():
    global COOKIE
    c, t, h = web("POST", "/api/auth/login", {"username": USER, "password": PW}, auth=False); need(c == 200, f"login: {c} {t[:150]}")
    sc = h.get("set-cookie", ""); need("=" in sc, "no session cookie"); COOKIE = sc.split(";")[0]


def web_ports():
    c, t, h = web("GET", "/login", auth=False); need(c == 200, f"https /login: {c}")
    hc = http.client.HTTPConnection("127.0.0.1", HTTPP, timeout=120); hc.request("GET", "/login"); r = hc.getresponse(); r.read(); loc = r.getheader("location") or ""; hc.close()
    need(r.status in (301, 302, 307, 308) and loc.startswith("https://"), f"http :80 -> {r.status} {loc!r}")
    n = Rok("netstat -ltn | grep -E ':(443|80) ' | wc -l").strip(); need(n == "2", f"listeners on 443/80: {n}")


RULE = {"name": "slate-gate allow 8080", "enabled": True, "chain": "input", "action": "accept", "protocol": "tcp", "port": "8080", "interface": "any",
        "source": "any", "destination": "any", "description": "gate rule"}


def nft_input(): return Rok("nft list chain inet patronus input")


def fw_rule():
    global RID
    c, t, _ = web("POST", "/api/firewall/rules", RULE); need(c == 201, f"add rule: {c} {t[:200]}"); RID = json.loads(t)["id"]
    c, t, _ = web("POST", "/api/firewall/rules/apply"); need(c == 200, f"apply: {c} {t[:200]}")
    need("8080" in nft_input(), "rule not in the kernel's nft chain after apply:\n" + nft_input()[-600:])


UP_RULE = "Upstream management via eth1"     # the throwaway unit's MGMT_NET/UPLINKS (qemu-bundle.sh: 192.0.2.0/24 over eth1)
LEGACY = {"name": "House LAN management via eth1", "enabled": True, "chain": "input", "action": "accept", "protocol": "tcp", "port": "22",
          "interface": "eth1", "source": "192.0.2.0/24", "destination": "any", "description": "hand-added (the Slate's ids 8/9)"}


def rule_names():
    c, t, _ = web("GET", "/api/firewall/rules"); need(c == 200, f"list rules: {c}")
    j = json.loads(t); j = j if isinstance(j, list) else (j.get("rules") or j.get("items") or [])
    return [r.get("name") for r in j]


def mgmt_in_nft(tag):
    n = nft_input()
    need(UP_RULE in n and "192.0.2.0/24" in n, f"{tag}: the store's management rule is not in the kernel's chain:\n" + n[-700:])
    need("patronus-boot-mgmt" not in n, f"{tag}: the boot-time safety-net rule was needed (the store rule did not come from the store):\n" + n[-700:])


def mgmt_seeded():
    # seeded on first boot from the unit's MGMT_NET/UPLINKS by `patronus-cli apply`: in the store (API), in the kernel, no boot rule
    names = rule_names(); need(names.count(UP_RULE) == 1, f"{UP_RULE!r} x{names.count(UP_RULE)} in the API list: {names}")
    mgmt_in_nft("after boot apply")


def web_restart():
    # the real init system's restart of the web service (it re-reads the stored ruleset at start), then a firewall apply: the rule stays
    Rok("rc-service patronus-web restart" if INIT == "openrc" else "systemctl restart patronus-web", 180)
    for _ in range(60):
        try:
            c, _, _ = web("GET", "/login", auth=False)
            if c == 200: break
        except Exception: pass
        time.sleep(3)
    else: need(False, "web UI did not come back after the service restart")
    mgmt_in_nft("after the web service restart"); login()
    c, t, _ = web("POST", "/api/firewall/rules/apply"); need(c == 200, f"apply after the restart: {c} {t[:150]}")
    mgmt_in_nft("after the web restart and a firewall apply"); need(rule_names().count(UP_RULE) == 1, "duplicate management rule after the restart")


def legacy_rule_added():
    c, t, _ = web("POST", "/api/firewall/rules", LEGACY); need(c == 201, f"add the hand-made management rule: {c} {t[:200]}")
    c, t, _ = web("POST", "/api/firewall/rules/apply"); need(c == 200, f"apply: {c} {t[:150]}")


def legacy_replaced():
    names = rule_names()
    need(names.count(UP_RULE) == 1 and LEGACY["name"] not in names, f"boot seeding must replace the hand-made rule, not duplicate it: {names}")


def fw_fail_closed():
    before = nft_input()
    bad = dict(RULE, name="slate-gate bad", action="bogus-action", port="99999")
    c, t, _ = web("POST", "/api/firewall/rules", bad); need(c in (400, 422), f"invalid rule accepted: {c} {t[:150]}")
    c, t, _ = web("POST", "/api/firewall/rules/apply"); need(c == 200, f"apply after the refused rule: {c} {t[:150]}")
    need(nft_input() == before, "the kernel's rules changed after a refused rule")


def history_rollback():
    h = jget("/api/system/history"); need(h, "no configuration revisions")
    # a revision holds the state BEFORE the change that created it: the revision our change makes is the way back

    c, t, _ = web("POST", "/api/firewall/rules", dict(RULE, name="slate-gate rollback me", port="8081")); need(c == 201, f"add rule 2: {c} {t[:150]}")
    c, t, _ = web("POST", "/api/firewall/rules/apply"); need(c == 200, f"apply: {c}")
    need("8081" in nft_input(), "second rule not applied")
    h2 = jget("/api/system/history"); need(len(h2) > len(h) or h2[0]["id"] != h[0]["id"], "the change made no revision")
    c, t, _ = web("GET", f"/api/system/history/{h2[0]['id']}/diff"); need(c == 200, f"diff: {c} {t[:100]}")
    back = h2[0]["id"]; c, t, _ = web("POST", f"/api/system/history/{back}/restore"); need(c == 200, f"restore revision {back}: {c} {t[:200]}")
    n = nft_input(); need("8081" not in n and "8080" in n, "restore did not put the kernel's rules back:\n" + n[-500:])
    rules = web("GET", "/api/firewall/rules")[1]; need("rollback me" not in rules, "rolled-back rule still listed")


def dhcp_dns(lan, lease):
    Rok("ip link set eth2 up && ip link set eth2 master br-lan"); time.sleep(2)
    L = lan.dhcp("gate-phone"); lease.update(L)
    need(L["router"] == LAN and L["dns"] == LAN, f"lease options: {L}")
    need(L["ip"].startswith("10.0.66.") and 100 <= int(L["ip"].split(".")[3]) <= 249, f"lease {L['ip']} outside the pool")
    time.sleep(2)
    leases = web("GET", "/api/dhcp/leases")[1]; need("02:c1:9a:7e:00:01" in leases.lower() and L["ip"] in leases, f"lease not listed by the API: {leases[:300]}")
    GM("dhcp_lease", L["ip"])


def dns_local():
    c, t, _ = web("POST", "/api/dns/hosts", {"hostname": "gatehost", "domain": "gate.test", "address": "10.0.66.77", "description": "gate"}); need(c in (200, 201), f"add host: {c} {t[:150]}")
    c, t, _ = web("POST", "/api/dns/apply"); need(c == 200, f"dns apply: {c} {t[:150]}")
    time.sleep(3)
    rc, a = LANC.dns("gatehost.gate.test"); need(rc == 0 and a == ["10.0.66.77"], f"A gatehost.gate.test -> rcode {rc} {a}")
    rc, a = LANC.dns("nohost.gate.test"); need(a == [], f"an unknown name got {a}"); GM("dns_unknown_rcode", rc)


def dns_rollback():
    h = jget("/api/system/history")
    cand = [r for r in h if "host" in (r.get("summary") or "").lower() or "dns" in (r.get("summary") or "").lower()]
    need(cand, "no revision mentions the DNS host change: " + json.dumps(h[:4]))
    c, t, _ = web("POST", f"/api/system/history/{cand[0]['id']}/restore"); need(c == 200, f"restore: {c} {t[:150]}")
    time.sleep(3)
    rc, a = LANC.dns("gatehost.gate.test"); need(a == [], f"the DNS host survived the rollback: rcode {rc} {a}")
    h2 = jget("/api/system/history"); c, t, _ = web("POST", f"/api/system/history/{h2[0]['id']}/restore"); need(c == 200, f"undo the rollback: {c} {t[:150]}")
    time.sleep(3)
    rc, a = LANC.dns("gatehost.gate.test"); need(a == ["10.0.66.77"], f"the DNS host did not come back with the undo: {rc} {a}")


def general_set():
    g = jget("/api/system/general"); need(isinstance(g, dict) and "settings" in g, "general settings: " + json.dumps(g)[:200])
    c, t, _ = web("PUT", "/api/system/general", {"hostname": "slate-gate2", "domain": "gate.test", "timezone": "America/Los_Angeles"}); need(c == 200, f"PUT general: {c} {t[:200]}")
    g = jget("/api/system/general"); need("slate-gate2" in json.dumps(g), "host name not stored: " + json.dumps(g)[:200])
    need("slate-gate2" in Rok("hostname"), "host name not applied live")


def syslog_view():
    # the system log page API on the image's real busybox syslogd (facility.level written into each line)
    Rok('logger -p daemon.err -t gate-ident "gate err line"; logger -p daemon.info -t gate-ident "gate info line"'); time.sleep(2)
    pid = Rok("pgrep -f '[p]atronus-web' | head -1").split()[0]
    rss = lambda: int(Rok("awk '/^VmRSS:/{print $2}' /proc/%s/status" % pid))
    r0 = rss()
    d = jget("/api/logs/system?identifier=gate-ident&min_priority=err")
    need(d["backend"] == "files", "backend: " + json.dumps(d)[:200])
    msgs = [e["message"] for e in d["entries"] if e["type"] == "line"]
    need(msgs == ["gate err line"], "min_priority=err: " + json.dumps(d)[:400])
    need(d["entries"][0]["priority"] == 3 and d["entries"][0]["facility"] == "daemon", "priority/facility not read from the line: " + json.dumps(d["entries"][0]))
    d = jget("/api/logs/system?identifier=gate-*")
    need(sorted(e["priority"] for e in d["entries"]) == [3, 6], "wildcard identifier: " + json.dumps(d)[:400])
    d = jget("/api/logs/system?limit=2000")
    need(any(e["type"] == "boot" for e in d["entries"]), "no boot separator (boot record / kernel line): " + json.dumps(d["entries"][:3])[:300])
    c, t, _ = web("PUT", "/api/logs/system/settings", {"settings": {"logview.max_limit": "99999"}}); need(c == 400, f"bad setting accepted: {c}")
    c, t, _ = web("GET", "/logs"); need(c == 200 and 'id="sl-pane"' in t, f"/logs page: {c}")
    r1 = rss(); out(f"patronus-web VmRSS before the log reads: {r0} kB, after: {r1} kB"); GM("web_rss_logs_kb", f"{r0}->{r1}")
    need(r1 - r0 < 8192, f"patronus-web grew by {r1 - r0} kB reading the log (budget 8192)")


def boot_guard():
    o = R("patronus-guard status")[1]; need("armed" in o, "guard not armed at boot: " + o)
    Rok("patronus-guard ok"); o = R("patronus-guard status")[1]; need(re.search(r"\bok\b", o), "guard not confirmed: " + o)


# ------------------------------------------------------------------ the updater on the real MIPS busybox (docs/embedded-routers.md 13)
# What this proves: patronus-update (busybox sh/awk/wget/sha256sum) + the image's own gpgv verify a signed index and image fetched from a local
# server over the WAN port, refuse a foreign signature / a tampered image, and ask nothing but plain GETs; the NOR rules (no gpgv = shown as
# unverified, never installed) are run with this root's tools by pointing PU_RELEASE/PU_GPGV at a NOR-like setup. What it cannot prove: the install itself
# (this gate has no UBI: patronus-flash cannot write a volume here; the host tests drive it with a stub and a fake UBI).
UPDP = int(os.environ.get("GATE_UPDP", 28099)); UPDIR = [None]; UPDLOG = os.path.join(W, "updhttp.log")


def updater():
    import hashlib, http.server
    if not shutil.which("gpg"): out("SKIP: no gpg on this host: the updater checks are not covered"); return
    if not os.path.exists(os.path.join(IMG, "unsigned.tar")): out("SKIP: no image in the bundle to derive the updater's test image from"); return
    root = os.path.join(W, "upd"); os.makedirs(root, exist_ok=True)

    def mk(name):
        h = os.path.join(root, "gpg-" + name); os.makedirs(h, mode=0o700, exist_ok=True)
        g = lambda *a: subprocess.run(["gpg", "--homedir", h, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""] + list(a), check=True, capture_output=True, text=True)
        g("--quick-generate-key", f"patronus gate {name} <gate@invalid.example>", "ed25519", "sign", "never")
        fpr = [l.split(":")[9] for l in g("--with-colons", "--fingerprint").stdout.splitlines() if l.startswith("fpr:")][0]
        return g, fpr
    gu, fpr = mk("release"); gf, _ = mk("foreign")
    kr = os.path.join(root, "key.gpg"); open(kr, "wb").write(subprocess.run(["gpg", "--homedir", os.path.join(root, "gpg-release"), "--export"], check=True, capture_output=True).stdout)
    rel = Rok("cat /etc/patronus-release"); board = re.search(r"^BOARD=(.*)$", rel, re.M).group(1); iname = re.search(r"^INIT=(.*)$", rel, re.M)
    init = iname.group(1) if iname else INIT
    # the bundle's image, signed by the gate's THROWAWAY key (sig-variants.py --foreign): the guest's patronus-flash accepts it only with FW_KEYRING
    # pointing at that key, so the whole chain runs on the real image without the real release key
    vd = os.path.join(root, "variants"); subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools/sig-variants.py"), os.path.join(IMG, "unsigned.tar"), vd,
                                                          "--foreign", os.path.join(root, "gpg-release")], check=True, capture_output=True)
    tar = open(os.path.join(vd, "foreign.tar"), "rb").read(); name = f"patronus-98.0.0-{board.replace(',', '_')}-{init}-sysupgrade.tar"

    def build(d, sign, tamper=False, bd=None):
        os.makedirs(d, exist_ok=True); data = tar
        e = {"track": "stable", "version": "98.0.0", "date": time.strftime("%Y-%m-%d", time.gmtime()), "arch": "mips", "init": init, "tier": "embedded", "board": bd or board,
             "image": name, "size": len(tar), "sha256": hashlib.sha256(tar).hexdigest(), "sig": name + ".asc"}
        if tamper: data = tar[:-1] + bytes([tar[-1] ^ 1])
        open(os.path.join(d, name), "wb").write(data)
        idx = {"schema": 1, "product": "patronus", "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "supported_series": ["98.0"], "entries": [e]}
        open(os.path.join(d, "update-index.json"), "w").write(json.dumps(idx, indent=1))
        for f in (name, "update-index.json"):
            sign("--yes", "--armor", "--detach-sign", "--output", os.path.join(d, f + ".asc"), os.path.join(d, f))
    build(os.path.join(root, "good"), gu); build(os.path.join(root, "foreign"), gf); build(os.path.join(root, "tampered"), gu, tamper=True); build(os.path.join(root, "nor"), gu, bd="glinet,gl-ar750s-nor")

    class H(http.server.SimpleHTTPRequestHandler):
        def __init__(s, *a, **k): super().__init__(*a, directory=UPDIR[0], **k)
        def log_message(s, fmt, *a): open(UPDLOG, "a").write(f"{s.command} {s.path}\n")
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", UPDP), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        scp = subprocess.run(["scp", "-O", "-q"] + SSHO + ["-P", str(SSHP), kr, "root@127.0.0.1:/data/u.gpg"], capture_output=True, text=True, timeout=120)
        need(scp.returncode == 0, "scp key: " + scp.stderr[-200:])
        Rok(f"printf 'UPDATE_INDEX_URL=http://10.0.2.2:{UPDP}/update-index.json\\n' > /data/u.env; printf 'UPDATE_POLICY=all\\n' > /data/u.set; grep -v '^ROOT_PROFILE=' /etc/patronus-release > /tmp/rel-nand; mkdir -p /data/ut; rm -rf /var/lib/patronus/update")
        E = f"PU_ENV=/data/u.env PU_KEYRING=/data/u.gpg PU_FPR={fpr} FW_KEYRING=/data/u.gpg"; EN = E + " PU_TMP=/data/ut PU_SETTINGS_CMD='cat /data/u.set' PU_RELEASE=/tmp/rel-nand"   # EN: the NAND profile of this root (the bundle root is the NOR profile with gpgv put back)

        def serve(d): UPDIR[0] = os.path.join(root, d); open(UPDLOG, "w").close()
        def reqs(): return open(UPDLOG).read().split("\n")[:-1]
        def status(): return json.loads(Rok("cat /var/lib/patronus/update/status.json"))
        need(Rok("command -v patronus-update") and Rok("test -s /usr/libexec/patronus/update-pick.awk; echo ok").endswith("ok"), "updater not in the image")
        serve("good")
        rc, o = R("wget -q -T 20 -O - http://10.0.2.2:%d/update-index.json | head -c 40" % UPDP, 60); need("schema" in o, f"the guest cannot reach the host's index server over the WAN port: {rc} {o}")
        serve("good")
        rc, o = R(f"{EN} patronus-update check", 300); st = status()
        need("Update available: version 98.0.0" in o and "needs a restart" in o, f"check: {rc} {o}")
        need(st["last_result"] == "skipped" and st["unverified"] is False and st["newest_seen"] == "98.0.0", json.dumps(st))
        need(reqs() == ["GET /update-index.json", "GET /update-index.json.asc"], "check requested: " + str(reqs()))
        GM("upd_check", "verified_by_real_gpgv")
        serve("foreign"); rc, o = R(f"{EN} patronus-update check", 300)
        need(rc != 0 and "not the release key" in o and not [r for r in reqs() if r.endswith(".tar")], f"foreign-signed index: rc={rc} {o} {reqs()}")
        serve("tampered"); rc, o = R(f"{EN} patronus-update install --all-series", 900)
        need(rc != 0 and "does not match the signed index" in o, f"tampered image: rc={rc} {o}")
        need(not R("ls /data/ut/.patronus-update /data/.patronus-update /tmp/.patronus-update 2>/dev/null")[1], "the refused download was not removed")
        serve("good"); rc, o = R(f"{EN} patronus-update install --all-series", 1800); st = status()
        # the chain up to patronus-flash must pass on this MIPS root: index + image signatures (gpgv), size, sha256, patronus-flash check; the flash step itself has no UBI here
        need("signature" not in o and "does not match" not in o and "refused by the board" not in o, f"the verify chain refused the good image: rc={rc} {o}")
        need(any(r.endswith("-sysupgrade.tar") for r in reqs()) and any(r.endswith("-sysupgrade.tar.asc") for r in reqs()), "image not fetched: " + str(reqs()))
        GM("upd_install_chain", "ok:" + ("installed" if rc == 0 else "stopped_at_flash_no_ubi")); out("  .. install ended: " + o.strip().splitlines()[-1][:200])
        bad = [r for r in reqs() if not re.match(r"^GET /[A-Za-z0-9._+-]+$", r)]; need(not bad, "odd requests: " + str(bad))
        # NOR rules with this root's real tools: no gpgv -> informational, never installs
        need("ROOT_PROFILE=nor" in rel, "this root's release file lacks ROOT_PROFILE=nor (assemble.sh NOR profile marker)")
        serve("nor"); rc, o = R(f"{E} PU_GPGV=/nonexistent patronus-update install --all-series", 300); st = status()
        need(st["unverified"] is True and "not offered" in o and "Install a new image by hand" in o, f"NOR: rc={rc} {o} {json.dumps(st)}")
        need(reqs() == ["GET /update-index.json"], "NOR asked for more than the index: " + str(reqs()))
        # policy None asks nothing
        serve("good"); Rok(f"rm -rf /var/lib/patronus/update; {E} PU_HM=03:30 patronus-update auto; true"); need(reqs() == [], "policy None made requests: " + str(reqs()))
    finally:
        srv.shutdown()
        R("rm -rf /data/ut /data/u.gpg /data/u.env /data/u.set /tmp/rel-nand /var/lib/patronus/update /data/.patronus-update /tmp/.patronus-update", 60)


BANNER = "Authorized use only. Activity on this system is logged and monitored."


def motd_banner():
    """login message + pre-login banner (embedded-common/patronus-motd): banner file, dropbear started with it, the banner a client
    sees BEFORE authenticating, the live message of an interactive login (nothing baked), /etc/issue written at boot"""
    need(Rok("cat /etc/issue.net").strip() == BANNER, "/etc/issue.net is not the banner text")
    args = Rok('for p in /proc/[0-9]*; do [ -r $p/cmdline ] || continue; c=$(tr "\\000" " " < $p/cmdline); case "$c" in *dropbear*) echo "$c";; esac; done')
    need("-b /etc/issue.net" in args, f"dropbear runs without -b /etc/issue.net: [{args}]")
    p = subprocess.run(["ssh", "-o", "LogLevel=INFO", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none", "-o", "StrictHostKeyChecking=no",
                        "-o", "UserKnownHostsFile=/dev/null", "-o", "KexAlgorithms=curve25519-sha256", "-p", str(SSHP), "root@127.0.0.1", "true"],
                       capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL)
    need(BANNER in p.stdout + p.stderr, "no banner before login: " + (p.stdout + p.stderr)[-300:])
    # stdin stays open while the (emulated, slow) login shell reads /etc/profile: an immediate EOF closes the session before the message is printed
    ssh = " ".join(["ssh", "-tt"] + [shlex.quote(a) for a in SSHO] + ["-p", str(SSHP), "root@127.0.0.1"])
    p = subprocess.run(["sh", "-c", "{ sleep 40; echo exit; } | " + ssh + " 2>&1"], capture_output=True, text=True, timeout=180)
    li = (p.stdout + p.stderr).replace("\r", "")
    for want in ("Patronus embedded tier", "Version : build ", "Role    :", "Web UI  : https://", BANNER):
        need(want in li, f"login message lacks {want!r}: {li[-400:]}")
    for bad in ("<this-ip>", "installed 20", ":8443"):
        need(bad not in li, f"login message carries a baked/placeholder fact {bad!r}: {li[-400:]}")
    Rok("test -L /etc/issue && grep -q '^Patronus embedded tier' /etc/issue && ! test -s /etc/motd")


def etph():
    Rok("pgrep etphonehome >/dev/null"); Rok("test -x /usr/sbin/etphonehome")


# ------------------------------------------------------------------ release signatures of upgrade images (patronus-flash check/root, real gpgv on MIPS)
IMG = os.path.join(B, INIT, "images")
FWT = "/data/fwt.tar"      # the throwaway settings disk (64 MB): one image at a time, 12-15 MB each


def fw_push(name):
    p = subprocess.run(["scp", "-O", "-q"] + SSHO + ["-P", str(SSHP), os.path.join(IMG, name + ".tar"), "root@127.0.0.1:" + FWT], capture_output=True, text=True, timeout=900)
    need(p.returncode == 0, f"scp {name}.tar: {p.stderr[-300:]}")


def fw_good():
    if not os.path.exists(os.path.join(IMG, "signed.tar")):
        out("SKIP: no release-signed image in the bundle (built without RELEASE_SIGNING_KEY): the positive case is not covered"); return
    fw_push("signed"); t = time.time()
    rc, o = R(f"patronus-flash check {FWT}", timeout=1800); GM("fwcheck_secs", int(time.time() - t))
    need(rc == 0, f"a release-signed image was refused: {o[-500:]}")
    need("signature: good, release key" in o and "OK:" in o, "no signature verdict: " + o[-300:])
    need(not R("ls /data/.fwcheck* /tmp/pf 2>/dev/null")[1], "check left files behind")
    Rok(f"rm -f {FWT}")


def fw_bad(name, msg):
    if not os.path.exists(os.path.join(IMG, name + ".tar")):
        need(name != "unsigned", "bundle has no unsigned.tar"); out(f"SKIP: no {name}.tar in the bundle (unsigned build: only the cases that do not need a signature are made)"); return
    fw_push(name)
    rc, o = R(f"patronus-flash check {FWT}", timeout=1800)
    need(rc != 0 and msg in o, f"check of a {name} image: rc={rc} (wanted a refusal naming '{msg}'): {o[-400:]}")
    rc, o = R(f"patronus-flash root {FWT}", timeout=1800)       # the install path refuses it too, before any volume is touched
    need(rc != 0 and msg in o and "wrote " not in o, f"root of a {name} image: rc={rc}: {o[-400:]}")
    Rok(f"rm -f {FWT}")


def main():
    global LANC, COOKIE
    shutil.copy(os.path.join(B, INIT, "root.img"), os.path.join(W, "root.img"))
    data = os.path.join(W, "data.img")
    subprocess.run(["truncate", "-s", "64M", data], check=True)
    subprocess.run(["mke2fs", "-q", "-F", "-t", "ext4", "-L", "patronus_data", data], check=True)
    open(os.path.join(RES, "results.txt"), "w").close()
    LANC = Lan(); t00 = time.time(); lease = {}
    # ---------------- boot 1: fresh settings disk
    if not boot(1, data): return finish()
    LANC.connect()
    check("boot 1: boot markers (settings disk mounted, patronus started)", times)
    check(f"boot 1: init system {INIT}: PID 1, every service up, 0 crashed/failed", lambda: init_checks("boot1"))
    check("boot 1: ETPhoneHome router client running (baked into every Slate image)", etph)
    check("boot 1: login message is live and the pre-login banner is shown", motd_banner)
    check("boot 1: release signature: a release-signed upgrade image passes patronus-flash check (gpgv + keyring of the image, on MIPS)", fw_good)
    for name, msg in (("unsigned", "not signed"), ("tampered", "signature check FAILED"), ("foreign", "signature check FAILED"),
                      ("rootswap", "does not match the signed"), ("wrongboard", "does not list"), ("extra", "unexpected tar member")):
        check(f"boot 1: release signature: a {name} image is refused by check and by root, nothing written", lambda n=name, m=msg: fw_bad(n, m))
    check("boot 1: router role: first-run claim (setup code; weak, mismatch, second claim refused) and login", first_run)
    check("boot 1: web UI on 443 and the plain-http redirect on 80, both listening", web_ports)
    check("boot 1: boot guard armed, `patronus-guard ok` confirms the boot", boot_guard)
    check("boot 1: updater on the real busybox + gpgv: signed index verified, foreign/tampered refused, image chain up to patronus-flash, NOR rules, policy None silent", updater)
    check("boot 1: management from the upstream LAN is a system rule in the store (API) and the kernel, seeded from the unit's MGMT_NET, no boot-time rule", mgmt_seeded)
    check("boot 1: the web service restarted by the init system and a firewall apply both keep the management rule", web_restart)
    check("boot 1: firewall rule added through the web API is in the kernel's nft chain after apply", fw_rule)
    check("boot 1: an invalid firewall rule is refused and the kernel's rules stay exactly as they were", fw_fail_closed)
    check("boot 1: config change recorded as a revision; restoring the earlier revision removes it from nft", history_rollback)
    check("boot 1: a hand-made equivalent management rule is added (seeding must replace it on the next boot)", legacy_rule_added)
    check("boot 1: DHCP: a LAN client behind eth2 gets a lease from the router (pool, router + DNS options) and the API lists it", lambda: dhcp_dns(LANC, lease))
    check("boot 1: DNS: the router answers a local host record to that client; an unknown name gets no address", lambda: dns_local() if lease else need(False, "no lease"))
    check("boot 1: DNS change rolled back through the revision history and undone again", lambda: dns_rollback() if lease else need(False, "no lease"))
    check("boot 1: system settings (host name, domain, time zone) saved through the web API and applied", general_set)
    check("boot 1: system log page API on the real busybox syslogd: logger -p daemon.err appears, min_priority filter, wildcard, boot separator, bad setting 400, RSS within budget", syslog_view)
    time.sleep(30); stats("boot1")
    Rok("logger -t boot-log-proof slate-clean-reboot")
    c, t, _ = web("POST", "/api/system/reboot", {})
    check("boot 1: restart from the web UI (POST /api/system/reboot) accepted", lambda: need(c == 202, f"{c} {t[:100]}"))
    try: QP.wait(timeout=300)
    except subprocess.TimeoutExpired: pass
    qemu_stop()
    # ---------------- boot 2: the same settings disk
    LANC = Lan(); COOKIE = ""
    if not boot(2, data): return finish()
    LANC.connect()
    check("boot 2: boot markers, settings disk mounted", times)
    check("boot 2: login message and pre-login banner", motd_banner)
    check("boot 2: previous boot log survived restart", lambda: Rok("patronus logs --previous-boot | grep -F slate-clean-reboot"))
    check(f"boot 2: init system {INIT}: PID 1, every service up, 0 crashed/failed", lambda: init_checks("boot2"))

    def p1():
        n = nft_input(); need("8080" in n, "firewall rule gone after the restart:\n" + n[-500:]); need("8081" not in n, "rolled-back rule came back")
    check("boot 2: the firewall rule persisted across the restart (settings disk) and is applied at boot", p1)

    def p2():
        global COOKIE
        c, t, h = web("GET", "/", auth=False); need(c in (302, 303, 307, 308) and "first-run" not in h.get("location", ""), f"first-run again: {c} {h.get('location')}")
        COOKIE = ""; c, t, _ = web("GET", "/api/firewall/rules"); need(c == 401, f"API without login: {c}")
        login(); c, t, _ = web("GET", "/api/firewall/rules"); need(c == 200 and "slate-gate allow 8080" in t, f"rules via API: {c}")
    check("boot 2: no first-run again, the API still needs a login, the same password works, the rule is listed", p2)
    check("boot 2: web UI on 443 and the http redirect on 80", web_ports)
    def p5():
        login(); legacy_replaced(); mgmt_in_nft("boot 2")
    check("boot 2: the hand-made management rule was replaced by the store's system rule (no duplicate) and the rule is applied at boot", p5)

    def p3():
        g = jget("/api/system/general"); j = json.dumps(g)
        need("slate-gate2" in j and "gate.test" in j and "America/Los_Angeles" in j, "general settings lost: " + j[:300])
        hn = Rok("hostname"); need("slate-gate2" in hn, "host name not applied at boot: " + hn)
        tz = Rok("cat /etc/TZ 2>/dev/null; echo ---; date +%Z; ls /usr/share/zoneinfo 2>&1 | head -2"); GM("tz_check", tz.replace("\n", " | ")[:80])
    check("boot 2: system settings (host name, domain, time zone) persisted and applied at boot", p3)

    def p4():
        Rok("ip link set eth2 up && ip link set eth2 master br-lan"); time.sleep(2)
        L = LANC.dhcp("gate-phone"); need(L["ip"] == lease.get("ip"), f"the same client got {L['ip']}, had {lease.get('ip')}")
        rc, a = LANC.dns("gatehost.gate.test"); need(a == ["10.0.66.77"], f"DNS host record lost after the restart: {rc} {a}")
    check("boot 2: DHCP lease kept (same client, same address) and the DNS record still answers", lambda: p4() if lease else need(False, "no lease in boot 1"))
    check("boot 2: boot guard armed again, confirmed", boot_guard)
    time.sleep(60); stats("boot2")
    GM("gate_s", int(time.time() - t00))
    if os.environ.get("GATE_HOLD"):
        out(f"HOLD: unit up for {os.environ['GATE_HOLD']}s (web on 127.0.0.1:{WEBP}, user {USER})"); time.sleep(int(os.environ["GATE_HOLD"]))
    return finish()


def finish():
    qemu_stop()
    shutil.rmtree(W, ignore_errors=True)
    if not fails: out("FAILED: none"); return 0
    out("FAILED: " + "; ".join(fails)); return 1


if __name__ == "__main__":
    rc = 1
    try: rc = main()
    except KeyboardInterrupt: rc = 130
    finally: qemu_stop()
    sys.exit(rc)
