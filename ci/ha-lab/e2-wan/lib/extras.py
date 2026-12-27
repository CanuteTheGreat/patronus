#!/usr/bin/env python3
"""Small kernel/daemon facts the adopt path depends on, each measured (evidence for design-changes.md).
  extras.py OUTDIR
X1  dhcpcd brings an administratively DOWN interface up by itself (so a 'fenced' standby must not run it)
X2  time until a freshly created link-local address is usable after link-up: kernel default vs accept_dad=0 (50 each)
X3  addresses on a link that goes down: kept or flushed (v4, v6) with keep_addr_on_down 0/1"""
import json
import os
import subprocess
import sys
import time

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
NS = "e2x"


def sh(c, check=False):
    return subprocess.run(c, shell=True, capture_output=True, text=True)


sh("ip netns del %s; ip netns add %s" % (NS, NS))
sh("ip -n %s link add v0 type veth peer name v1" % NS)
sh("ip -n %s link set v1 up" % NS)
res = {}


def ns(c):
    return sh("ip netns exec %s %s" % (NS, c))


# X1
sh("mkdir -p /tmp/e2x-db /tmp/e2x-run")
open("/tmp/e2x.conf", "w").write("nohook resolv.conf, hostname, ntp.conf, yp.conf\nnoipv4ll\n")
before = ns("ip -br link show v0").stdout.split()[1:2]
p = subprocess.Popen(["ip", "netns", "exec", NS, "unshare", "-m", "--propagation", "private", "sh", "-c",
                      'mount --bind /tmp/e2x-db /var/lib/dhcpcd && mount --bind /tmp/e2x-run /run/dhcpcd && exec dhcpcd -B -f /tmp/e2x.conf v0'],
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.5)
after = ns("ip -br link show v0").stdout.split()[1:2]
p.terminate()
p.wait()
res["X1_dhcpcd_raises_admin_down_link"] = {"state_before": before, "state_after_1.5s_with_dhcpcd_running": after,
                                           "raised": after[:1] == ["UP"] and before[:1] == ["DOWN"]}
# X2
ns("ip link set v0 down")


def sample(sysctls):
    t = []
    for _ in range(50):
        ns("ip link set v0 down")
        ns("sysctl -qw net.ipv6.conf.v0.addr_gen_mode=0 " + sysctls)
        ns("ip -6 addr flush dev v0")
        t0 = time.time()
        ns("ip link set v0 up")
        while time.time() - t0 < 3:
            o = ns("ip -6 addr show dev v0 scope link").stdout
            if "inet6 fe80" in o and "tentative" not in o:
                break
            time.sleep(0.005)
        t.append(round(time.time() - t0, 3))
    t.sort()
    return {"n": len(t), "min": t[0], "median": t[len(t) // 2], "p95": t[int(len(t) * .95)], "max": t[-1]}


res["X2_linklocal_usable_after_linkup_s"] = {
    "kernel_default": sample("net.ipv6.conf.v0.accept_dad=1 net.ipv6.conf.v0.dad_transmits=1"),
    "dad_transmits_0_only": sample("net.ipv6.conf.v0.accept_dad=1 net.ipv6.conf.v0.dad_transmits=0"),
    "accept_dad_0": sample("net.ipv6.conf.v0.accept_dad=0 net.ipv6.conf.v0.dad_transmits=0")}
# X3
x3 = {}
for keep in (0, 1):
    ns("ip link set v0 down")
    ns("sysctl -qw net.ipv6.conf.v0.keep_addr_on_down=%d net.ipv6.conf.v0.accept_dad=0" % keep)
    ns("ip link set v0 up")
    ns("ip addr add 198.51.100.77/24 dev v0")
    ns("ip addr add 2001:db8:a::77/128 dev v0 nodad")
    ns("ip link set v0 down")
    o = ns("ip addr show dev v0").stdout
    x3["keep_addr_on_down=%d" % keep] = {"v4_kept": "198.51.100.77" in o, "v6_global_kept": "2001:db8:a::77" in o, "v6_linklocal_kept": "inet6 fe80" in o}
    ns("ip addr flush dev v0")
res["X3_addresses_after_link_down"] = x3
sh("ip netns del %s" % NS)
json.dump(res, open(out + "/extras.json", "w"), indent=1)
print(json.dumps(res, indent=1))
