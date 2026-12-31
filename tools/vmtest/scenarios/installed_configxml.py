"""pfSense / OPNsense config.xml import on a real installed Patronus (OpenRC and systemd images, one script).

 fw  = Patronus installed from the ISO by the unattended installer, WAN = QEMU user net, LAN = hub `lan`
 cli = Alpine live, LAN = hub `lan`

The sanitized sample config.xml of one product (`--arg flavor=pfsense|opnsense`, ci/fixtures/config-xml/) is uploaded to the
firewall and imported with `patronus import-pfsense|import-opnsense`:
 - the dry run (default) prints the coverage table and the skipped list, shows a store diff and writes nothing
 - a config.xml of the other product is refused when the flavor is forced
 - --apply writes a configuration generation (kind import) and applies it; a second import adds nothing
 - real effects, not report lines: the VLAN interface exists with its address, the alias is an nft set with its elements, the
   imported rules are rendered in nft, the static route is in the kernel, the DNAT is in nft, the LAN client gets an address
   from the imported DHCP pool and, with the sample's MAC, its static lease, and resolves the imported DNS host record
 - all of it survives a power cut (cold boot from the store)
    python3 -m vmtest run scenarios/installed_configxml.py --arg iso=patronus-...iso --arg flavor=opnsense
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test, cache  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

ALPINE = ("https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/x86_64/alpine-virt-3.24.4-x86_64.iso",
          "157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f")
FW_LAN_MAC = "52:54:00:01:00:01"
STATIC_MAC = "aa:bb:cc:00:00:01"      # the sample's static lease: 192.168.1.50 (printer)
POOL_MAC = "52:54:00:02:00:01"
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
FIX = os.path.join(ROOT, "ci", "fixtures", "config-xml")
SAMPLES = {"pfsense": "pfsense-ce-sanitized.xml", "opnsense": "opnsense-26.7-sanitized.xml"}
CMD = {"pfsense": "import-pfsense", "opnsense": "import-opnsense"}
OTHER = {"pfsense": "import-opnsense", "opnsense": "import-pfsense"}


def define(args):
    flavor = args.get("flavor", "opnsense")
    assert flavor in SAMPLES, flavor
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8", boot_timeout=420,
                  nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac=FW_LAN_MAC)])
    cli = NodeSpec(name="cli", mem=512, cpus=1, iso=args.get("client_iso") or cache.fetch(*ALPINE), disks=[Disk("1G")],
                   nics=[Nic("user", forwards={}), Nic("lan", mac=POOL_MAC)])

    def run(m):
        RTR = "192.168.1.1"

        m.phase("install the firewall, boot the client")
        payload.provision(m, m.fw, args, unattended_install)
        m.cli.start()
        m.cli.wait_for_shell()
        m.cli.succeed("ip link set eth1 up")

        m.phase("firewall first boot")
        m.fw.start()
        m.check("fw-boots-to-login", m.fw.q.expect(r"login:", m.fw.T(420)), "")
        m.fw.wait_for_shell()
        m.fw.wait_for_unit(P["svc"], 300)
        payload.deploy(m, m.fw, args)     # base_disk + payload_dir: the changed binaries on the installed daily image, as an update puts them
        payload.needs(m, args, "4cc277668", "pfSense/OPNsense config.xml import")
        payload.needs(m, args, "bb8543883", "OPNsense forward without an external port")
        m.fw.wait_until_succeeds(f"timeout 3 bash -c ': </dev/tcp/127.0.0.1/{P['port']}'", 120, 3)
        m.check(f"{P['svc']}-active", True, m.fw.init.name)

        m.phase(f"upload the {flavor} config.xml and import it")
        devs = m.fw.succeed("for d in /sys/class/net/*; do n=${d##*/}; if [ -e $d/device ]; then echo $n $(cat $d/address); fi; done").split("\n")
        lan = next(l.split()[0] for l in devs if FW_LAN_MAC in l)
        wan = next(l.split()[0] for l in devs if l.strip() and FW_LAN_MAC not in l)
        m.fw.put_file(os.path.join(FIX, SAMPLES[flavor]), "/root/config.xml", "600")
        maps = f"--map wan={wan} --map lan={lan}"
        cmd = CMD[flavor]
        before = m.fw.succeed("nft list ruleset | wc -l; ip -br link | wc -l").split()
        dry = m.fw.succeed(f"patronus {cmd} /root/config.xml {maps} 2>&1", timeout=180)
        print("--- dry run report (head):\n" + "\n".join(dry.splitlines()[:40]), flush=True)
        m.check("dry-run-coverage-table", "coverage:" in dry and "firewall rules" in dry and "dhcp pools" in dry and "aliases" in dry, "")
        m.check("dry-run-lists-skipped-with-reasons", "skipped (" in dry and "users and groups: user " in dry and "sections without a mapping" in dry, "")
        m.check("dry-run-is-a-dry-run", "dry run: nothing was written" in dry and "store changes (diff" in dry, "")
        leak = [w for w in ("$2y$", "$2b$", "PRIVATE KEY", "REDACTED") if w in dry]
        m.check("report-has-no-secret", not leak, str(leak))
        after = m.fw.succeed("nft list ruleset | wc -l; ip -br link | wc -l").split()
        _, vl = m.fw.execute("ip -d link show | grep -c 'vlan protocol' || true")
        m.check("dry-run-wrote-nothing", before == after and vl.strip().splitlines()[-1] == "0", f"{before} -> {after}")
        wrong = m.fw.execute(f"patronus {OTHER[flavor]} /root/config.xml {maps} 2>&1", timeout=60)
        # the wording may change; what must hold: refused, and the message names both products and the option that is wrong
        m.check("wrong-flavor-refused", wrong[0] != 0 and "pfSense" in wrong[1] and "OPNsense" in wrong[1] and "--flavor" in wrong[1], wrong[1].strip()[:120])
        evil = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a SYSTEM \"file:///etc/passwd\">]><pfsense>&a;</pfsense>"
        m.fw.succeed(f"printf '%s' '{evil}' > /root/evil.xml")
        rc, out = m.fw.execute(f"patronus import-xml /root/evil.xml 2>&1", timeout=60)
        m.check("doctype-refused", rc != 0 and "DOCTYPE" in out and "root:" not in out, out.strip()[:120])

        rep = m.fw.succeed(f"patronus {cmd} /root/config.xml {maps} --apply 2>&1", timeout=600)
        print("--- apply output (tail):\n" + "\n".join(rep.splitlines()[-40:]), flush=True)
        m.check("apply-succeeds", "alias pfg_web_ports: created" in rep and "vlans: 1 written" in rep, "")
        gens = m.fw.succeed("patronus config generations 2>&1", timeout=60)
        m.check("import-is-a-generation", "import" in gens, gens.strip().splitlines()[-1] if gens.strip() else "")
        again = m.fw.succeed(f"patronus {cmd} /root/config.xml {maps} --stage 2>&1", timeout=120)
        m.check("second-import-adds-nothing", "alias pfg_web_ports: already present" in again, "")
        m.fw.succeed("patronus apply 2>&1", timeout=300)

        def effects(tag):
            # VLAN interface exists with the imported id and address
            ip = m.fw.wait_until_succeeds(f"ip -d addr show dev {lan}.20 | grep -E 'vlan protocol 802.1Q id 20|inet 10.20.0.1/24'", 120, 3)
            m.check(f"{tag}:vlan-interface", "id 20" in ip and "10.20.0.1/24" in ip, f"{lan}.20")
            m.check(f"{tag}:lan-address", RTR + "/24" in m.fw.succeed(f"ip -4 -o addr show dev {lan}"), RTR)
            # alias = nft set with its elements
            host = m.fw.succeed("nft list set inet patronus alias_pfg_blocklist_v4")
            m.check(f"{tag}:alias-in-nft-set", "203.0.113.5" in host and "203.0.113.6" in host, "alias_pfg_blocklist_v4")
            ports = m.fw.succeed("nft list set inet patronus alias_pfg_web_ports_ports")
            m.check(f"{tag}:port-alias-in-nft-set", all(p in ports for p in ("80", "443", "8443")), "alias_pfg_web_ports_ports")
            # imported rules are rendered, referencing the sets
            rs = m.fw.succeed("nft list ruleset")
            m.check(f"{tag}:rule-rendered-with-alias-set", "@alias_pfg_blocklist_v4" in rs and "@alias_pfg_web_ports_ports" in rs, "")
            blk = [l for l in rs.splitlines() if "@alias_pfg_blocklist_v4" in l]
            m.check(f"{tag}:block-rule-drops", any("drop" in l for l in blk), blk[0].strip() if blk else "")
            if flavor == "pfsense":
                m.check(f"{tag}:port-forward-dnat", "dnat" in rs and "10.20.0.10" in rs, "")
            else:
                # the OPNsense export of this forward has NO destination port (any port -> local 80): imported with the same meaning,
                # every tcp port of the WAN goes to 10.20.0.10:80
                dn = [l for l in rs.splitlines() if "dnat ip to 10.20.0.10:80" in l]
                m.check(f"{tag}:port-forward-without-external-port-is-rendered", any("tcp dport 1-65535" in l for l in dn), dn[0].strip() if dn else "no dnat line")
                m.check(f"{tag}:apply-report-has-no-skipped-port-forward", not any("NAT rule" in l and "skipped" in l for l in rep.splitlines()), "")
            # static route in the kernel
            rt = m.fw.wait_until_succeeds("ip route show 172.16.50.0/24 | grep 'via 10.0.2.2'", 120, 3)
            m.check(f"{tag}:static-route", "via 10.0.2.2" in rt, rt.strip())

        def lan_checks(tag):
            # the pool: a client with a MAC the sample does not know gets an address from 192.168.1.100-199
            m.cli.succeed(f"killall udhcpc 2>/dev/null; ip link set eth1 down; ip link set eth1 address {POOL_MAC}; ip link set eth1 up; ip -4 addr flush dev eth1; true")
            try:
                m.cli.wait_until_succeeds("udhcpc -i eth1 -n -q -t 5 -T 2 -s /usr/share/udhcpc/default.script", 150, 3)
            except Exception:
                for what, cmd_ in (("addresses", "ip -br addr; ip -br link"), ("udp listeners", "ss -lunp"),
                                   ("input rules", "nft list chain inet patronus input 2>&1 | head -60"),  # vmtest:init-ok
                                   ("dhcp logs", "journalctl --no-pager -n 60 -u kea-dhcp4 -u dnsmasq 2>&1 | tail -80; ls /etc/kea /etc/dnsmasq.d 2>&1; cat /etc/kea/kea-dhcp4.conf 2>&1 | head -80")):  # vmtest:init-ok
                    try:
                        _rc, out = m.fw.execute(cmd_, 60)
                    except Exception as ex:
                        out = f"(could not run: {ex})"
                    print(f"--- fw {what}:\n{out}", flush=True)
                raise
            ip4 = m.cli.succeed("ip -4 -o addr show dev eth1")
            last = int(ip4.split("inet 192.168.1.")[1].split("/")[0]) if "inet 192.168.1." in ip4 else 0
            m.check(f"{tag}:pool-address", 100 <= last <= 199, ip4.strip())
            # the static lease: the sample's printer MAC gets 192.168.1.50
            m.cli.succeed(f"killall udhcpc 2>/dev/null; ip link set eth1 down; ip link set eth1 address {STATIC_MAC}; ip link set eth1 up; ip -4 addr flush dev eth1; true")
            m.cli.wait_until_succeeds("udhcpc -i eth1 -n -q -t 5 -T 2 -s /usr/share/udhcpc/default.script", 150, 3)
            ip4 = m.cli.succeed("ip -4 -o addr show dev eth1")
            m.check(f"{tag}:static-lease", "192.168.1.50/" in ip4, ip4.strip())
            out = m.cli.wait_until_succeeds(f"nslookup intranet.lan.example {RTR} | grep -A3 '^Name' | grep 10.20.0.10", 90, 3)
            m.check(f"{tag}:dns-host-record", "10.20.0.10" in out, "intranet.lan.example")

        m.phase("effects of the import")
        effects("import")
        lan_checks("import")

        m.phase("power cut: the imported configuration comes back from the store")
        m.fw.crash()
        m.fw.start()
        m.check("fw-boots-after-power-cut", m.fw.q.expect(r"login:", m.fw.T(420)), "")
        m.fw.wait_for_shell()
        m.fw.wait_for_unit(P["svc"], 300)
        effects("cold-boot")
        lan_checks("cold-boot")

    return Test(f"installed-configxml-{flavor}", nodes=[fw, cli], networks=[Network("lan")], run=run, timeout=5400,
                description=f"Patronus VM imports a {flavor} config.xml; VLAN, alias set, rules, DHCP pool and route are real")
