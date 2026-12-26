"""Namespace topology for the E2 lab. One Lab = one isolated copy (several can run in parallel).

   isp ns:  br0 (modem, 198.51.100.1/24, fe80::1)  dummy0 = "the internet" (203.0.113.7, 2001:db8:ffff::7)
              |- pa -- wan0 [ns a]     both members' WAN carry the SHARED MAC 02:e2:00:00:00:99
              |- pb -- wan0 [ns b]
   sw ns:   lbr (LAN switch)  la -- lan0 [a], lb -- lan0 [b], lc -- eth0 [c = LAN client]
   Both members' lan0 carry the shared LAN MAC, v4 gateway 10.66.69.1, link-local fe80::1 (E1's subject, used here only as a fixture).
"""
import json
import os
import shutil
import signal
import subprocess
import time

HERE = os.path.dirname(os.path.abspath(__file__))
WAN_MAC = "02:e2:00:00:00:99"
LAN_MAC = "02:e2:00:00:00:01"
INET4, INET6 = "203.0.113.7", "2001:db8:ffff::7"


def run(cmd, check=True, **kw):
    p = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)
    if check and p.returncode:
        raise RuntimeError("cmd failed (%d): %s\n%s%s" % (p.returncode, cmd, p.stdout, p.stderr))
    return p


class Lab:
    def __init__(self, n, workdir):
        self.n = n
        self.w = os.path.join(workdir, "lab%d" % n)
        shutil.rmtree(self.w, ignore_errors=True)
        os.makedirs(self.w)
        self.ns = {k: "e2%d-%s" % (n, k) for k in ("isp", "a", "b", "sw", "c")}
        self.procs = []
        self.up = False

    # -- helpers
    def x(self, who, cmd, check=True):
        c = cmd if isinstance(cmd, str) else " ".join(cmd)
        return run("ip netns exec %s %s" % (self.ns[who], c), check=check)

    def ipb(self, who, lines):
        """one `ip -batch` process for many commands"""
        p = subprocess.run(["ip", "-n", self.ns[who], "-force", "-batch", "-"], input="\n".join(lines) + "\n",
                           capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError("ip batch failed in %s: %s" % (who, p.stderr))

    def spawn(self, who, argv, out=None):
        cmd = ["ip", "netns", "exec", self.ns[who]] + argv
        f = open(os.path.join(self.w, out), "ab") if out else subprocess.DEVNULL
        p = subprocess.Popen(cmd, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
        self.procs.append(p)
        return p

    def spawn_private(self, who, argv, tag, out=None):
        """run in ns `who` with a private mount ns so dhcpcd's /var/lib/dhcpcd and /run/dhcpcd are per member"""
        db = os.path.join(self.w, "db-" + tag)
        rn = os.path.join(self.w, "run-" + tag)
        os.makedirs(db, exist_ok=True)
        os.makedirs(rn, exist_ok=True)
        wrapper = ('mount --bind "$1" /var/lib/dhcpcd && mount --bind "$2" /run/dhcpcd && shift 2 && exec "$@"')
        return self.spawn(who, ["unshare", "-m", "--propagation", "private", "sh", "-c", wrapper, "sh", db, rn] + argv, out)

    def db(self, tag):
        return os.path.join(self.w, "db-" + tag)

    # -- build / destroy
    def build(self):
        for ns in self.ns.values():
            run("ip netns del %s 2>/dev/null; ip netns add %s" % (ns, ns), check=False)
            run("ip netns add %s" % ns, check=False)
            run("ip -n %s link set lo up" % ns)
        isp = self.ns["isp"]
        for who in ("isp", "a", "b"):
            run("ip netns exec %s sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0" % self.ns[who])
        self.ipb("isp", [
            "link add br0 type bridge stp_state 0 ageing_time 30000",
            "link set br0 address 02:e2:00:00:00:fe",
        ])
        self.x("isp", "sysctl -qw net.ipv6.conf.br0.addr_gen_mode=1 net.ipv6.conf.br0.accept_ra=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        self.ipb("isp", [
            "link set br0 up",
            "addr add 198.51.100.1/24 dev br0",
            "addr add fe80::1/64 dev br0 nodad",
            "addr add 2001:db8:a::1/64 dev br0 nodad",
            "link add dummy0 type dummy", "link set dummy0 up",
            "addr add %s/32 dev dummy0" % INET4, "addr add %s/128 dev dummy0 nodad" % INET6,
        ])
        for who, pe in (("a", "pa"), ("b", "pb")):
            self.ipb("isp", ["link add %s type veth peer name wan0 netns %s" % (pe, self.ns[who])])
            self.ipb(who, ["link set wan0 address %s" % WAN_MAC])
            self.ipb("isp", ["link set %s master br0" % pe, "link set %s up" % pe])
        self.ipb("sw", ["link add lbr type bridge stp_state 0", "link set lbr up"])
        for who, pe in (("a", "la"), ("b", "lb"), ("c", "lc")):
            peer = "eth0" if who == "c" else "lan0"
            self.ipb("sw", ["link add %s type veth peer name %s netns %s" % (pe, peer, self.ns[who])])
            self.ipb("sw", ["link set %s master lbr" % pe, "link set %s up" % pe])
        for who in ("a", "b"):
            self.ipb(who, ["link set lan0 address %s" % LAN_MAC])
            self.x(who, "sysctl -qw net.ipv6.conf.wan0.addr_gen_mode=0 "
                         "net.ipv6.conf.wan0.accept_ra=0 net.ipv6.conf.lan0.addr_gen_mode=1 net.ipv6.conf.lan0.accept_ra=0 "
                         "net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0")
            nf = os.path.join(self.w, "nat.nft")
            open(nf, "w").write('table ip nat {\n chain post {\n  type nat hook postrouting priority 100;\n  oifname "wan0" masquerade\n }\n}\n')
            self.x(who, "nft -f %s" % nf)
        # LAN client
        self.ipb("c", ["link set eth0 up", "addr add 10.66.69.100/24 dev eth0", "route add default via 10.66.69.1",
                       "addr add 2001:db8:100::100/64 dev eth0 nodad", "route add ::/0 via fe80::1 dev eth0"])
        self.up = True

    def destroy(self):
        for p in self.procs:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for p in self.procs:
            try:
                p.wait(timeout=5)
            except Exception:
                pass
        self.procs = []
        for ns in self.ns.values():
            run("ip netns pids %s | xargs -r kill -9 2>/dev/null; ip netns del %s" % (ns, ns), check=False)

    # -- member state fixtures
    def lan_side(self, who, gua=True, up=False):
        self.ipb(who, ["addr add 10.66.69.1/24 dev lan0", "addr add fe80::1/64 dev lan0 nodad"] +
                 (["addr add 2001:db8:100::1/64 dev lan0 nodad"] if gua else []) + (["link set lan0 up"] if up else []))

    def wan_steady(self, who, lease):
        """what dhcpcd would have configured: used for the owner A (and as the adopted state of B)"""
        self.ipb(who, [
            "link set wan0 up",
            "addr add %s/%d dev wan0" % (lease["ip4"], lease["plen4"]),
            "route replace default via %s dev wan0" % lease["router4"],
            "addr add %s/128 dev wan0 nodad" % lease["na6"],
            "route replace %s dev wan0" % lease["ra_prefix"],
            "route replace ::/0 via %s dev wan0" % lease["ra_src"],
        ])

    def forwarding(self, who, on):
        v = "1" if on else "0"
        if on:
            self.x(who, "sysctl -qw net.ipv6.conf.wan0.accept_ra=2 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        else:
            self.x(who, "sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0")
