#!/usr/bin/env python3
"""scenarios.py COMBO SCENARIO...: a new version that goes wrong, with nobody at the console. SCENARIO is one of
  never-boots      the machine hangs in its start when the new version runs (the next starts are counted; after the second failed one it is taken back)
  no-network       the machine starts, but the WAN port is down (measured by the confirmation after the start)
  selftest-fails   the updater's own check right after the install fails (the web page does not come up)
Each runs the real update engine (update.safe_swap on) from the baseline (version X, @world done) against a mirror that offers only the bad version,
and passes when the machine ends on X, complete, healthy, routing, with the same configuration, without anybody touching it."""
import json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcvm import Box, sh
import campaign
from campaign import Run, X

ZVER = {"never-boots": "0.2.0_p202612270301", "no-network": "0.2.0_p202612270302", "selftest-fails": "0.2.0_p202612270303"}


def one(combo, sc, out):
    r = Run(combo, out, seed=hash(sc) & 0xffff)
    r.base = campaign.disk_spec(r.O, "pre")
    res = dict(combo=combo, scenario=sc, began=time.strftime("%F %T"), version_offered=ZVER[sc])
    box = Box(r.base, f"{r.O}/OVMF_VARS.fd", f"{r.O}/test_key", f"{out}/box-{sc}", seed=5)
    try:
        box.start_disk(); box.start_vm()
        assert box.wait_ssh(), "baseline did not boot"
        time.sleep(45); r.put_scripts(box)
        # The guest's own hourly trigger (patronus-autoupdate.timer, 10 min after a boot, then every hour) updates inside the update window (default 03:00-05:00 by
        # the guest's clock) from the channel of the baseline, i.e. to Y: run 75078 (2027-01-02, the scenarios started while the guest clock was in the window) had
        # never-boots start from Y, roll back to Y and wait the 3 hours for an X that cannot come. Moved to 12 hours away from the guest clock; the update below is `--now`.
        box.ssh("h=$(( (10#$(date +%H) + 12) % 24 )); s=$(printf %02d:00 $h); e=$(printf %02d:00 $(( (h + 1) % 24 ))); "
                "for kv in update.window_start=$s update.window_end=$e; do sqlite3 -cmd '.timeout 30000' /var/lib/patronus/config.db "
                "\"INSERT INTO system_config (key,value,updated_at) VALUES ('${kv%%=*}','${kv#*=}',strftime('%s','now')) ON CONFLICT(key) DO UPDATE SET value=excluded.value\"; done", timeout=60)
        ok0, fp = r.settled(box)
        res["baseline_ok"] = ok0 and r.version_of(fp) == X
        # the bad versions only misbehave in the first 5 minutes after a start (a boot-only fault): the update itself runs later
        while True:
            rc, o = box.ssh("cut -d. -f1 /proc/uptime", timeout=20)
            if rc == 0 and o.strip().isdigit() and int(o.strip()) >= 330:
                break
            time.sleep(10)
        box.ssh(f"patronus update channel --mirror git://10.0.2.2:9418/overlay-{sc}.git --binhost http://10.0.2.2:8000/binhost-{sc}/amd64", timeout=60)
        o = r.run_long(box, "PATRONUS_AU_TRIAL_SECS=120 PATRONUS_AU_CONFIRM_SECS=240 patronus autoupdate run --now", "scen")
        res["update_run"] = o.strip()[-600:]
        rc, o = box.ssh("ls /var/lib/patronus/autoupdate/ /etc/systemd/system/patronus-update-* /etc/init.d/patronus-update-* 2>&1 | head -30; grep -c . /var/lib/patronus/autoupdate/trial.json", timeout=30)
        res["hook_files"] = o.strip()[-700:]
        if sc != "selftest-fails":
            # the reboot the update asks for sooner or later; nobody at the console from here on
            box.ssh("sync; setsid nohup reboot > /dev/null 2>&1 < /dev/null &", timeout=30)
            t0 = time.time(); res["timeline"] = []
            last = ""
            while time.time() - t0 < 3 * 3600:
                time.sleep(30)
                rc, o = box.ssh("echo up; ls /var/lib/patronus/autoupdate/trial.json 2>/dev/null; grep -o 'version=.*' /dev/null; qlist -Iv net-firewall/patronus 2>/dev/null | head -2; uptime -s", timeout=25)
                st = o.replace("\n", " | ")[:200]
                if st != last:
                    res["timeline"].append([round(time.time() - t0), st]); last = st
                if rc == 0 and "trial.json" not in o and "patronus-0.2.0_p202612270100" in o:
                    break
                if not box.vm_alive():
                    res["vm_died"] = True; break
            res["seconds_to_settle"] = round(time.time() - t0)
            time.sleep(60)
        time.sleep(15)
        r.put_scripts(box)
        okf, fpf = r.settled(box)
        diff = r.compare(fpf)
        rc, st = box.ssh("patronus autoupdate status 2>&1 | head -12; ls /var/lib/patronus/autoupdate/trial.json /var/lib/patronus/autoupdate/run.json 2>&1 | head", timeout=60)
        res["status"] = st.strip()[-900:]
        rc, bl = box.ssh("tail -n 25 /var/log/patronus-autoupdate/run-*.log 2>/dev/null | tail -n 25", timeout=60)
        res["log_tail"] = bl.strip()[-1500:]
        res["final"] = dict(ok=okf, version=r.version_of(fpf), package_complete=bool(r.package_complete(fpf)), config_diff=diff,
                            web=r.web_login(), traffic=r.traffic(), services=r.services_ok(fpf))
        res["final"]["fp_package"] = "\n".join(fpf.splitlines()[:8])
        res["returned_to_old_version"] = bool(okf and r.version_of(fpf) == X and r.package_complete(fpf) and not diff)
    except Exception as e:                       # noqa
        res["error"] = repr(e); res["returned_to_old_version"] = False
    finally:
        try:
            res["serial_boots"] = open(box.serial_log, errors="replace").read().count("=== BOOT")
        except Exception:
            pass
        box.shutdown()
        json.dump(res, open(f"{out}/scenario-{sc}.json", "w"), indent=1)
        print(time.strftime("%H:%M:%S"), combo, sc, "returned_to_old_version =", res.get("returned_to_old_version"), flush=True)
        sh(f"rm -rf {out}/box-{sc}/delta.raw")


if __name__ == "__main__":
    combo = sys.argv[1]
    out = f"/w/out/{combo}/scenarios"; os.makedirs(out, exist_ok=True)
    sh("pkill -f '[t]raffic-ok-server' || true")
    import subprocess
    subprocess.Popen(["python3", "-c", "import http.server as h\nclass H(h.BaseHTTPRequestHandler):\n def do_GET(s):\n  s.send_response(200); s.end_headers(); s.wfile.write(b'traffic-ok')\n def log_message(*a): pass\nh.HTTPServer(('127.0.0.1', %d), H).serve_forever()  # traffic-ok-server" % campaign.TRAFFIC_PORT], start_new_session=True)
    time.sleep(1)
    for sc in sys.argv[2:]:
        one(combo, sc, out)
