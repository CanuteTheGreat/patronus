"""Stopping patronus-web on a real Patronus VM (OpenRC and systemd images, one script).

 fw = Patronus installed from the ISO by the unattended installer (payload of THIS commit deployed)

CI run 68585: restarting patronus-web on the OpenRC image failed with "start-stop-daemon: 1 process refused to stop".
The web service had no signal handling and the init script no retry. Now a stop (TERM) must:
  1. end within a few seconds although a log event stream is open and changes are being written,
  2. answer every change that it took with 201 only when the change is in the store (it finishes what it writes),
  3. leave no process behind and start again cleanly,
and a change that is inside nft at the moment of the stop (held there on purpose by a slow nft stand-in, CI runs 72099 and
74703: systemd's default stop killed the nft of a running change, 500 "nft script failed: " with no reason) is finished, not cut:
201, and the rule is in the store AND in the kernel, or in neither;
and a service that cannot answer TERM at all (frozen with SIGSTOP) must still be gone after the init
system's own TERM, wait, KILL (OpenRC retry=TERM/30/KILL/5, systemd TimeoutStopSec=35s).

    python3 -m vmtest run scenarios/web_stop.py --arg iso=patronus-server-openrc-...iso --arg payload_dir=...
"""
import json
import os
import shlex
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from vmtest import Disk, Network, Nic, NodeSpec, Test  # noqa: E402
from vmtest import payload  # noqa: E402
from vmtest.recipes import PROJECTS, PW, make_answers, unattended_install  # noqa: E402

ROUNDS = 3
STOP_MAX = 12      # seconds a stop may take with a stream open and writes running (the service needs 1 to 3)
SLOW_STOP = 12     # seconds a service that is slow to answer TERM (a write that takes long) is given: it must not be killed before its own grace (25 s)
FROZEN_MIN, FROZEN_MAX = 25, 55   # TERM never answered: the init system's wait (30 s / 35 s, longer than the service's own 25 s grace), then KILL

SSE_SH = """#!/bin/sh
# an open log event stream, as the Logs page holds it; its curl exit code lands in /tmp/sse.rc
rm -f /tmp/sse.rc /tmp/sse.out
curl -sk -N -m 900 -b /tmp/vmt.jar -o /tmp/sse.out "https://127.0.0.1:PORT/api/logs/system/stream"
echo $? > /tmp/sse.rc
"""

WRITES_SH = """#!/bin/sh
# changes, one after the other, until the service is gone: name and HTTP code of each answer
: > /tmp/writes.log; : > /tmp/writes.err
i=0
while [ $i -lt 300 ]; do
  i=$((i+1))
  name="stop-ROUND-$i"
  body="{\\"name\\":\\"$name\\",\\"chain\\":\\"input\\",\\"action\\":\\"accept\\",\\"interface\\":\\"any\\",\\"protocol\\":\\"tcp\\",\\"source\\":\\"any\\",\\"destination\\":\\"any\\",\\"port\\":\\"$((20000+i))\\",\\"description\\":\\"$name\\",\\"enabled\\":true}"
  code=$(curl -sk -m 30 -b /tmp/vmt.jar -X POST -H 'content-type: application/json' -d "$body" -o /tmp/writes.body -w '%{http_code}' "https://127.0.0.1:PORT/api/firewall/rules")
  echo "$name $code" >> /tmp/writes.log
  case "$code" in 201) ;; *) echo "$name $code $(head -c 300 /tmp/writes.body 2>/dev/null | tr '\\n' ' ')" >> /tmp/writes.err; break ;; esac
done
echo done > /tmp/writes.done
"""


def define(args):
    P = PROJECTS["patronus"]
    answers, key = make_answers("patronus")
    fw = NodeSpec(name="fw", mem=int(args.get("mem", 3072)), cpus=2, iso=args.get("iso"), iso_media="usb", firmware="uefi",
                  disks=payload.disks(args, [Disk("24G")]), extra_drives=[(answers, "usb")], ssh_key=key, login_password=PW, console_menu_key="8",
                  boot_timeout=420, nics=[Nic("user", forwards={}, mac="52:54:00:01:00:00"), Nic("lan", mac="52:54:00:01:00:01")])  # the NICs of the baseline install (pinned names)

    def run(m):
        fw_ = m.fw
        port = P["port"]

        def api(method, path, body=None):
            c = ["curl", "-sk", "-m", "40", "-b", "/tmp/vmt.jar", "-c", "/tmp/vmt.jar", "-X", method,
                 "-H", "content-type: application/json", "-o", "/tmp/vmt.out", "-w", "%{http_code}"]
            if body is not None:
                c += ["-d", json.dumps(body)]
            c.append(f"https://127.0.0.1:{port}/api{path}")
            code = fw_.execute(" ".join(shlex.quote(x) for x in c), 90)[1].strip().splitlines()[-1:] or ["0"]
            out = fw_.execute("cat /tmp/vmt.out", 30)[1]
            try:
                return int(code[0]), out
            except ValueError:
                return 0, out

        def login():
            fw_.wait_until(lambda: api("POST", "/auth/login", {"username": P["web_user"], "password": PW})[0] == 200, 180, 3, "web login")

        def web_pids():
            return fw_.execute("ps -eo pid,comm | awk '$2==\"patronus-web\" {print $1}'", 30)[1].split()

        def put(path, text):
            fw_.succeed(f"cat > {path} <<'EOF'\n{text}\nEOF\nchmod 755 {path}")

        m.phase("install the firewall")
        payload.provision(m, fw_, args, unattended_install)
        m.phase("first boot")
        fw_.start()
        m.check("fw-boots-to-login", fw_.q.expect(r"login:", fw_.T(420)), "")
        fw_.wait_for_shell()
        fw_.wait_for_unit(P["svc"], 300)
        payload.deploy(m, fw_, args)
        fw_.wait_for_unit("patronus-applyd", 120)
        fw_.wait_for_unit(P["svc"], 120)
        put("/tmp/sse.sh", SSE_SH.replace("PORT", str(port)))
        login()

        for rnd in range(1, ROUNDS + 1):
            m.phase(f"stop {rnd}: log event stream open, changes being written")
            fw_.succeed("rm -f /tmp/writes.done; (setsid /tmp/sse.sh >/dev/null 2>&1 &) ; sleep 2")
            put("/tmp/writes.sh", WRITES_SH.replace("PORT", str(port)).replace("ROUND", str(rnd)))
            fw_.succeed("(setsid /tmp/writes.sh >/dev/null 2>&1 &); sleep 1")
            hello = fw_.execute("head -c 400 /tmp/sse.out", 30)[1]
            m.check(f"stream-open-{rnd}", "event: hello" in hello, hello[:120])
            fw_.wait_until(lambda: int(fw_.execute("grep -c ' 201$' /tmp/writes.log", 20)[1].strip() or 0) >= 3, 90, 1, "changes are flowing")
            t0 = time.time()
            fw_.succeed(fw_.init.stop(fw_._unit(P["svc"])), timeout=90)
            took = time.time() - t0
            m.check(f"stop-is-quick-{rnd}", took < STOP_MAX, f"{took:.1f}s with a stream open and changes running (limit {STOP_MAX}s)")
            m.check(f"no-process-left-{rnd}", not web_pids(), str(web_pids()))
            fw_.wait_until(lambda: fw_.execute("cat /tmp/sse.rc", 20)[0] == 0, 30, 1, "stream client ended")
            m.check(f"stream-ended-{rnd}", True, "curl rc " + fw_.execute("cat /tmp/sse.rc", 20)[1].strip())
            fw_.wait_until(lambda: fw_.execute("test -f /tmp/writes.done", 20)[0] == 0, 60, 1, "writer ended")
            fw_.succeed(fw_.init.start(fw_._unit(P["svc"])), timeout=120)
            fw_.wait_for_unit(P["svc"], 120)
            login()
            code, out = api("GET", "/firewall/rules")
            names = {r["name"] for r in json.loads(out.strip().splitlines()[0])} if code == 200 else set()
            log = fw_.execute("cat /tmp/writes.log", 20)[1].strip().splitlines()
            answered = [l.split()[0] for l in log if l.endswith(" 201")]
            missing = [n for n in answered if n not in names]
            m.check(f"answered-changes-are-stored-{rnd}", code == 200 and answered and not missing,
                    f"{len(answered)} answered 201, missing from the store: {missing}; answers: {' '.join(l.split()[1] for l in log)}")
            odd = [l for l in log if l.split()[1] not in ("201", "503", "000")]
            why = ""
            if odd:   # an answer that is neither done nor refused: keep what the service said, the run log must show the cause
                why = " | body: " + fw_.execute("cat /tmp/writes.err 2>/dev/null", 20)[1].strip()[:400]
                why += " | service log: " + fw_.unit_log(P["svc"], 40)[-1500:]
            m.check(f"no-half-answers-{rnd}", not odd, str(odd)[:200] + why)

        m.phase("stop while nft is running a change (held there on purpose): the change is finished, store and kernel agree")
        # a stand-in nft IN PLACE OF the real binary (run 75739: a stand-in in /usr/local/sbin was found by the systemd unit's PATH
        # but never by the OpenRC service's). The real nft is moved aside and the stand-in takes its path, so it is found under any PATH
        # and by a full path. PrivateTmp hides /tmp from the unit, so the marker lives in /var/lib/patronus, which the service may write:
        # while the switch file exists the stand-in waits 4 s INSIDE the nft call, after the store row is written and before the kernel
        # gets the change.
        real_nft = fw_.execute("readlink -f \"$(command -v nft)\"", 20)[1].strip().splitlines()[-1]
        m.check("real-nft-found", real_nft.startswith("/"), real_nft)
        fw_.succeed(f"mv {shlex.quote(real_nft)} {shlex.quote(real_nft)}.real")
        put(real_nft, """#!/bin/sh
if [ -f /var/lib/patronus/slow-nft.on ] && [ "$(id -un)" = patronus ]; then echo $$ > /var/lib/patronus/slow-nft.started; sleep 4; fi
exec REAL.real "$@"
""".replace("REAL", real_nft))
        fw_.succeed("rm -f /var/lib/patronus/slow-nft.started /tmp/slow.code; touch /var/lib/patronus/slow-nft.on; chown patronus /var/lib/patronus/slow-nft.on")
        slow_body = json.dumps({"name": "slow-nft", "chain": "input", "action": "accept", "interface": "any", "protocol": "tcp", "source": "any",
                                "destination": "any", "port": "29999", "description": "slow-nft", "enabled": True})
        fw_.succeed("(setsid sh -c " + shlex.quote(
            # download-allow: a POST to the service under test on 127.0.0.1, not a file download
            f"curl -sk -m 60 -b /tmp/vmt.jar -X POST -H 'content-type: application/json' -d {shlex.quote(slow_body)} -o /tmp/slow.body -w '%{{http_code}}' "
            f"https://127.0.0.1:{port}/api/firewall/rules > /tmp/slow.code") + " </dev/null >/dev/null 2>&1 &)")
        try:
            fw_.wait_until(lambda: fw_.execute("test -s /var/lib/patronus/slow-nft.started", 20)[0] == 0, 30, 0.2, "nft of the change is running")
        except Exception as e:   # say where the change went instead of only timing out
            seen = fw_.execute("echo code=$(cat /tmp/slow.code 2>&1); head -c 300 /tmp/slow.body 2>&1; echo; ls -l " + shlex.quote(real_nft) + " /var/lib/patronus/slow-nft.* 2>&1", 30)[1]
            m.check("stand-in-nft-is-the-one-the-service-runs", False, f"{e} | {seen.strip()[:500]} | service log: {fw_.unit_log(P['svc'], 30)[-800:]}")
            raise
        m.check("stand-in-nft-is-the-one-the-service-runs", True, "the service's nft call went through the stand-in")
        t0 = time.time()
        fw_.succeed(fw_.init.stop(fw_._unit(P["svc"])), timeout=90)
        took = time.time() - t0
        fw_.wait_until(lambda: fw_.execute("test -s /tmp/slow.code", 20)[0] == 0, 30, 0.5, "the change was answered")
        slow_code = fw_.execute("cat /tmp/slow.code", 20)[1].strip()
        slow_body_out = fw_.execute("head -c 400 /tmp/slow.body", 20)[1].strip()
        fw_.succeed(f"rm -f /var/lib/patronus/slow-nft.on; mv -f {shlex.quote(real_nft)}.real {shlex.quote(real_nft)}")
        m.check("change-inside-nft-is-finished", slow_code == "201", f"HTTP {slow_code} {slow_body_out} (stop took {took:.1f}s)")
        m.check("no-process-left-slow-nft", not web_pids(), str(web_pids()))
        fw_.succeed(fw_.init.start(fw_._unit(P["svc"])), timeout=120)
        fw_.wait_for_unit(P["svc"], 120)
        login()
        code, out = api("GET", "/firewall/rules")
        in_store = code == 200 and "slow-nft" in {r["name"] for r in json.loads(out.strip().splitlines()[0])}
        in_kernel = fw_.execute("nft list chain inet patronus input | grep -c 29999", 30)[1].strip() not in ("", "0")
        m.check("store-and-kernel-agree-after-stop", in_store == in_kernel and (slow_code != "201" or in_store),
                f"answer {slow_code}: rule in the store {in_store}, in the kernel {in_kernel}")

        m.phase("a service that is slow to answer TERM is waited for, not killed (the old default gave it 5 s and then KILLed a change in the middle)")
        pids = web_pids()
        m.check("running-before-slow-stop", len(pids) >= 1, str(pids))
        fw_.succeed("kill -STOP " + " ".join(pids))
        fw_.succeed(f"rm -f /tmp/slowstop.txt; (setsid sh -c 't0=$(date +%s); {fw_.init.stop(fw_._unit(P['svc']))} >/dev/null 2>&1; echo $? $(( $(date +%s) - t0 )) > /tmp/slowstop.txt' </dev/null >/dev/null 2>&1 &)")
        time.sleep(SLOW_STOP)
        fw_.execute("kill -CONT " + " ".join(pids), 20)   # systemd sends SIGCONT with its TERM: the process may be gone already
        fw_.wait_until(lambda: fw_.execute("test -s /tmp/slowstop.txt", 20)[0] == 0, 90, 1, "the stop ended")
        rc_took = fw_.execute("cat /tmp/slowstop.txt", 20)[1].split()
        clean = "TERM received" in fw_.unit_log(P["svc"], 300) + fw_.execute("tail -n 300 /var/log/patronus/web.log 2>/dev/null", 20)[1]
        m.check("slow-stop-is-clean", rc_took[:1] == ["0"] and not web_pids() and clean,
                f"stop rc {rc_took[:1]} after {rc_took[1:]} s, service said it was stopping on TERM: {clean}")
        fw_.succeed(fw_.init.start(fw_._unit(P["svc"])), timeout=120)
        fw_.wait_for_unit(P["svc"], 120)
        login()

        m.phase("a service that never answers TERM is ended by the init system's own TERM, wait, KILL")
        pids = web_pids()
        m.check("running-before-freeze", len(pids) >= 1, str(pids))
        fw_.succeed("kill -STOP " + " ".join(pids))
        t0 = time.time()
        fw_.execute(fw_.init.stop(fw_._unit(P["svc"])), 120)
        took = time.time() - t0
        # OpenRC: TERM, wait, KILL.  systemd continues a stopped process together with its TERM, so the service answers it at once.
        lo = FROZEN_MIN if fw_.init.name == "openrc" else 0
        m.check("frozen-service-is-killed", not web_pids() and lo <= took <= FROZEN_MAX,
                f"gone after {took:.0f}s ({lo} to {FROZEN_MAX}s on {fw_.init.name})")
        fw_.succeed(fw_.init.start(fw_._unit(P["svc"])), timeout=120)
        fw_.wait_for_unit(P["svc"], 120)
        login()
        code, out = api("GET", "/firewall/rules")
        m.check("starts-again-after-kill", code == 200, f"HTTP {code}")
        m.note("init-system", True, fw_.init.name)
        m.fw.screenshot("fw-after-web-stop")

    return Test("web-stop", nodes=[fw], networks=[Network("lan")], run=run, timeout=3600,
                description="patronus-web stops in seconds with an open event stream and running changes; frozen service is killed by the init system")
