#!/usr/bin/env python3
"""bench.py: the Patronus HA bench. Seeded random fault injector + client-side judge + modem-side owner count.

  bench.py plan   --seed S --n N [--gap MIN:MAX] [--max-dwell S] [--only a,b]      print the plan (same seed = same plan)
  bench.py run    --seed S (--hours H | --faults N) --out DIR [--gap MIN:MAX] ...   run it against the lab (labctl.sh)
  bench.py report DIR                                                              numbers from DIR/results.jsonl
  bench.py control --kind nm_old_router|double_owner|gateway_change --out DIR       "the bench can fail": run ONE fault known to expose a bug

The lab is `ci/habench/lab/labctl.sh` (see lab/README.md); the bench only calls its commands, so another lab can replace it.
Layout of DIR: plan.json run.json results.jsonl faults/<idx>/{views-*.json,owner.log slice} clients/<name>/events.jsonl owner/owner.log resources.jsonl
No product code is touched. Results are never re-tuned: limits come from design 5.2/5.3 (judge.py).
"""
import argparse, json, os, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import faults as F  # noqa: E402
import judge as J   # noqa: E402

RECOVER_S = 300      # design 5.5: single owner and green standby within 5 minutes
GREEN_HOLD_S = 10


def now():
    return time.time()


def log(*a):
    print(time.strftime('%F %T'), *a, flush=True)


class Lab:
    """thin wrapper around labctl.sh; every call is a subprocess so a hung lab op cannot hang the bench (timeouts)"""

    def __init__(self, labctl):
        self.labctl = labctl

    def run(self, *args, timeout=120, check=False):
        try:
            p = subprocess.run([self.labctl, *map(str, args)], capture_output=True, text=True, timeout=timeout)
            rc, out = p.returncode, (p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            rc, out = 124, 'timeout'
        if check and rc:
            raise RuntimeError(f'labctl {" ".join(map(str, args))}: rc={rc} {out[-300:]}')
        return rc, out

    def json(self, *args, timeout=60):
        rc, out = self.run(*args, timeout=timeout)
        try:
            return json.loads(out[out.index('{'):out.rindex('}') + 1]) if rc == 0 else None
        except ValueError:
            return None

    def status(self):
        return self.json('status') or {}

    def clients(self):
        rc, out = self.run('client', 'list')
        return [l.split()[0] for l in out.splitlines() if len(l.split()) >= 2 and l.split()[1] == 'present'] if rc == 0 else []

    def view(self, name):
        return self.json('client', 'view', name)


def green(st):
    """both members running, exactly one MASTER and one BACKUP, owner is one member"""
    if not st:
        return False
    vms, ha = st.get('vms', {}), st.get('ha', {})
    if any(vms.get(m) != 'running' for m in ('a', 'b')):
        return False
    roles = sorted(str(ha.get(m, '?')).upper() for m in ('a', 'b'))
    return roles == ['BACKUP', 'MASTER'] and st.get('owner') in ('a', 'b')


class StartStateBad(Exception):
    """the lab is still broken when the next fault should start: the run stops (exit 4), the fault is not run and not counted"""


class Bench:
    def __init__(self, a):
        self.a = a
        self.out = os.path.abspath(a.out)
        os.makedirs(self.out, exist_ok=True)
        self.lab = Lab(a.labctl)
        self.names = []
        self.err_classes = {}
        self.assert_renew = bool(getattr(a, 'assert_renew', False))
        self.renew_ok, self.renew_fired = {}, None

    # ---- clients and the owner tap -------------------------------------------------------
    def start_probes(self):
        self.names = self.lab.clients()
        probe = os.path.join(HERE, 'probe.py')
        for n in self.names:
            d = os.path.join(self.out, 'clients', n)
            os.makedirs(d, exist_ok=True)
            envf = os.path.join(os.path.dirname(self.a.labctl), 'clients', n + '.env')
            cmd = [self.a.labctl, 'client', 'exec', n, 'python3', probe, '--name', n, '--out', d]
            if os.path.exists(envf):
                cmd += ['--env', envf]
            self.renew_ok[n] = self.has_renew_cmd(envf)
            if self.assert_renew:
                cmd.append('--renew-assert')
            subprocess.Popen(cmd, stdout=open(os.path.join(d, 'probe.out'), 'a'), stderr=subprocess.STDOUT, start_new_session=True)
        os.makedirs(os.path.join(self.out, 'owner'), exist_ok=True)
        self.lab.run('owner', 'start', os.path.join(self.out, 'owner'))
        log('probes started on', self.names)

    @staticmethod
    def has_renew_cmd(envf):
        """does this client have a renew command (clients/NAME.env RENEW_CMD=...)? Without one it can not be asked to renew: 'unsupported'"""
        try:
            return any(l.strip().startswith('RENEW_CMD=') and l.split('=', 1)[1].strip().strip('"') for l in open(envf))
        except OSError:
            return False

    def trigger_renew(self, delay):
        """opt-in (--assert-renew): ask every supporting client for ONE renewal `delay` s from now (SIGUSR2 to its probe); returns the timer"""
        def go():
            for n in self.names:
                if self.renew_ok.get(n):   # by PID (the probe's own start event): the shared hosts' pkill guard refuses patterns without the run's name
                    pid = next((e['pid'] for e in reversed(self.events(n)) if e.get('ev') == 'start' and 'pid' in e), None)
                    if pid:
                        self.lab.run('client', 'exec', n, 'kill', '-USR2', pid)
            self.renew_fired = now()
        t = threading.Timer(delay, go)
        t.start()
        return t

    def wait_renew_try(self, since, timeout=60):
        """every supporting client has written its renew_try for the trigger (the try ends after the server answered or after 20 s)"""
        end = now() + timeout
        while now() < end:
            if all(any(e.get('ev') == 'renew_try' and e['t0'] >= since for e in self.events(n)) for n in self.names if self.renew_ok.get(n)):
                return True
            time.sleep(1)
        return False

    def stop_probes(self):
        self.lab.run('owner', 'stop')
        for n in self.names:
            self.lab.run('client', 'exec', n, 'sh', '-c', "pkill -f '[p]robe.py --name %s '" % n)

    def events(self, n):
        return J.load_events(os.path.join(self.out, 'clients', n, 'events.jsonl'))

    def open_down(self):
        """clients that still have a stream with no success for 5 s"""
        bad = {}
        for n in self.names:
            st = {}
            for e in self.events(n)[-400:]:
                if e.get('ev') == 'down':
                    st[e['s']] = 1
                elif e.get('ev') == 'gap':
                    st.pop(e['s'], None)
            if st:
                bad[n] = sorted(st)
        return bad

    # ---- one fault -----------------------------------------------------------------------
    def resolve(self, role, st):
        o = st.get('owner')
        if o not in ('a', 'b'):
            o = 'a'
        return o if role == 'owner' else ('b' if o == 'a' else 'a')

    def inject(self, f, st):
        """-> (undo callable, members touched). Blocks for the fault's own dwell."""
        p, L = f['params'], self.lab
        t = self.resolve(p['role'], st)
        name, dwell = f['fault'], p.get('dwell', 0)
        def sleep():  # hold the fault, and look at every client half way through it (the state the clients live in DURING the fault)
            time.sleep(dwell / 2.0)
            self.mid = self.snapshot()
            time.sleep(dwell / 2.0)
        if name == 'kill9':
            L.run('vm', 'kill', t); sleep(); L.run('vm', 'start', t, timeout=180)
        elif name == 'pause':
            L.run('vm', 'pause', t); sleep(); L.run('vm', 'resume', t)
        elif name == 'crash':
            L.run('vm', 'crash', t); sleep()
            if L.run('vm', 'state', t)[1].strip() != 'running':
                L.run('vm', 'start', t, timeout=180)
        elif name == 'link_down':
            L.run('link', 'down', t, p['link']); sleep(); L.run('link', 'up', t, p['link'])
        elif name == 'netem':
            L.run('netem', t, p['link'], f"loss={p['loss']}", f"delay={p['delay']}"); sleep(); L.run('netem', t, p['link'], 'clear')
        elif name == 'partition':
            L.run('partition', 'on'); sleep(); L.run('partition', 'off')
        elif name in ('disk_full', 'rofs'):
            op = 'diskfull' if name == 'disk_full' else 'rofs'
            L.run('guest', t, op, 'on', timeout=180); sleep(); L.run('guest', t, op, 'off', timeout=180)
        elif name == 'modem_silent':
            L.run('modem', 'silent', 'on'); sleep(); L.run('modem', 'silent', 'off')
        elif name == 'modem_nak':
            L.run('modem', 'resetleases'); L.run('modem', 'nak'); sleep()
        elif name == 'rolling_update':
            L.run('update', t, timeout=1800)
        elif name == 'reboot_both':
            L.run('vm', 'reboot', 'a'); L.run('vm', 'reboot', 'b')
        elif name == 'clock_jump':
            s = p['seconds']
            L.run('guest', t, 'clock', f'{s:+d}'); sleep(); L.run('guest', t, 'clock', f'{-s:+d}')
        elif name == 'handoff':
            L.run('ha', 'handoff', timeout=300); sleep(); L.run('ha', 'handback', timeout=300)
        else:
            raise ValueError(name)
        return t

    def snapshot(self):
        return {n: self.lab.view(n) for n in self.names}

    def wait_green(self, timeout):
        """seconds until green (lab status) AND no client stream silent, held GREEN_HOLD_S; None on timeout"""
        t0, held = now(), None
        while now() - t0 < timeout:
            ok = green(self.lab.status()) and not self.open_down()
            if ok:
                held = held or now()
                if now() - held >= GREEN_HOLD_S:
                    return round(held - t0, 1)
            else:
                held = None
            time.sleep(2)
        return None

    def own_lls(self, st):
        return [x for x in (st.get('own_ll') or {}).values()], st.get('shared_ll')

    def confhash(self):
        cmd = os.environ.get('HABENCH_CONFHASH_CMD')
        if not cmd:
            return None
        hs = {}
        for m in ('a', 'b'):
            rc, out = self.lab.run('guest', m, 'exec', cmd, timeout=60)
            hs[m] = out.strip().split()[0] if rc == 0 and out.strip() else None
        return hs

    def restart_stuck(self):
        """a client that still has a silent stream while the routers are green is stuck on stale state (a kept old router): toggle its network, as a person would, and say so"""
        stuck = self.open_down()
        for n in stuck:
            self.lab.run('client', 'restart', n, timeout=90)
        if stuck:
            time.sleep(25)
        return sorted(stuck)

    def load_sample(self):
        """host CPU pressure (cumulative 'some' stall us) and the members' steal/total jiffies, from labctl load (evidence for void faults)"""
        try:
            rc, out = self.lab.run('load', timeout=40)
            return json.loads(out.strip().splitlines()[-1])
        except Exception as e:  # noqa: BLE001
            log(f'load sample: {e!r}')
            return None

    @staticmethod
    def load_verdict(l0, l1, wall_s, max_psi, max_steal):
        """-> (void, reason, numbers). A fault measured while the host or a member's vCPU was starved says nothing about the product."""
        if not l0 or not l1:
            return True, 'no load sample', {}
        n = {'host_psi_some_pct': round((l1['psi_some_us'] - l0['psi_some_us']) / (wall_s * 1e6) * 100, 2)}
        why = []
        if n['host_psi_some_pct'] > max_psi:
            why.append(f"host CPU pressure {n['host_psi_some_pct']}% > {max_psi}%")
        for m in sorted(l0.get('members', {})):
            a, b = l0['members'][m], l1['members'].get(m)
            if b and b['total'] < a['total']:
                # the guest's counters restarted: the member was rebooted (kill9, crash, reboot_both) during the fault; nothing to compare
                n[f'steal_{m}_pct'] = None; continue
            if not b or b['total'] == a['total']:
                why.append(f'member {m}: no guest sample'); continue
            n[f'steal_{m}_pct'] = round((b['steal'] - a['steal']) / (b['total'] - a['total']) * 100, 2)
            if n[f'steal_{m}_pct'] > max_steal:
                why.append(f"member {m} steal {n[f'steal_{m}_pct']}% > {max_steal}%")
        return bool(why), '; '.join(why), n

    def wait_quiet_roles(self, quiet_s=45, max_wait_s=150):
        """A fault never starts inside the settle window of a role change (the returning member takes the role back after keepalived's
        preempt delay, then the gate damps a quick re-claim): wait until neither member had a VRRP transition for `quiet_s` seconds."""
        cmd = 'n=$(tail -1 /run/patronus/ha-v2-notify.log 2>/dev/null | cut -d. -f1); [ -n "$n" ] && echo $(( $(date +%s) - n )) || echo 9999'
        t_end = now() + max_wait_s
        while now() < t_end:
            ages = []
            for m in ('a', 'b'):
                rc, out = self.lab.run('guest', m, 'exec', cmd, timeout=60)
                try:
                    ages.append(int(out.strip().split()[-1]))
                except (ValueError, IndexError):
                    ages.append(0)
            if min(ages) >= quiet_s:
                return
            time.sleep(5)

    def probe(self, what, fd):
        try:
            self.lab.run('probe', what, fd, timeout=90)
        except Exception as e:  # noqa: BLE001  evidence only: never decides a fault
            log(f'probe {what}: {e!r}')

    def capture(self, tag, fd):
        try:
            self.lab.run('capture', tag, fd, timeout=90)
        except Exception as e:  # noqa: BLE001  evidence only: never decides a fault
            log(f'capture {tag}: {e!r}')

    def one_fault(self, f):
        i = f['idx']
        fd = os.path.join(self.out, 'faults', f'{i:04d}')
        rep = 0
        while os.path.exists(fd):  # one directory per fault RUN: a repeat of the same idx must not overwrite the earlier one
            rep += 1
            fd = os.path.join(self.out, 'faults', f'{i:04d}-r{rep}')
        os.makedirs(fd, exist_ok=True)
        st0 = self.lab.status()
        pre_wait = None
        if not green(st0):  # the previous fault left it broken: wait, then record that this fault started from a bad state
            pre_wait = self.wait_green(RECOVER_S)
            st0 = self.lab.status()
        restarted_before = self.restart_stuck() if green(st0) else []
        # never measure on top of a running outage: a fault that starts while the routers are not green, or while a client still has no
        # internet after the stuck-client restart, would only repeat the earlier failure (a run once did that for an hour). Stop and say so.
        bad = [] if (green(st0) and not self.open_down()) else (sorted(self.open_down()) or ['routers not green'])
        if bad:
            raise StartStateBad(i, bad)
        self.wait_quiet_roles()
        pre = self.snapshot()
        self.capture('pre', fd)  # invalid-drop counters, conntrack -S / entries, role logs of both members, client routes / neighbours / retransmits
        l0 = self.load_sample()
        self.probe('start', fd)  # members: the gate's owner set every 100 ms + a capture of the shared MAC's frames, for 90 s
        t0 = now()
        self.mid = None
        err = None
        timer = self.trigger_renew(getattr(self.a, 'renew_at', 0.5)) if self.assert_renew else None
        try:
            tgt = self.inject(f, st0)
        except Exception as e:  # noqa: BLE001
            tgt, err = None, repr(e)
        t_end = now()
        self.capture('thaw', fd)  # right after the injector returned (the pause fault: after the resume)
        for dt in (3, 10, 25):  # light captures of the stalled flows' tables, the gate and the role files at thaw + dt s
            threading.Timer(dt, self.capture, (f't{dt}', fd)).start()
        mid_views = self.mid or self.snapshot()
        rec_s = self.wait_green(RECOVER_S)
        recovered = rec_s is not None
        t1 = now()
        time.sleep(3)
        time.sleep(max(0.0, 62 - (now() - t0)))  # the probe window is 60 s after the fault
        self.probe('fetch', fd)
        self.capture('end', fd)
        l1 = self.load_sample()
        pause_rule = f['fault'] == J.PAUSE_FAULT and getattr(self.a, 'pause_conn_steal', None)  # fault 17 only: see judge.pause_steal_rule
        void, void_why, load_n = self.load_verdict(l0, l1, max(1.0, now() - t0), getattr(self.a, 'max_psi', 10.0),
                                                   pause_rule or getattr(self.a, 'max_steal', 3.0))
        post_st = self.lab.status()
        post = self.snapshot()
        own, shared = self.own_lls(post_st or st0)
        renewal = None
        if self.assert_renew:   # opt-in: the DHCP renewal at the switch (design 5.3), judged from each client's own trace
            timer.join()
            self.wait_renew_try(t0)
        events = {n: self.events(n) for n in self.names}
        renew_restarted = []
        if self.assert_renew:
            renewal = {n: J.renewal_check(events[n], t0, t1 + 1, bool(self.renew_ok.get(n))) for n in self.names}
            # a REQUEST that got no answer leaves networkd in RENEWING (it retries after about half the time to T2): `networkctl renew` then returns 0 and sends nothing,
            # so every later fault of the run would fail the same way. Toggle that client's network like a person would, and say so.
            renew_restarted = [n for n, r in renewal.items() if r['status'] == 'fail']
        per_client = {n: J.client_summary(events[n], t0 - 1, t1 + 1) for n in self.names}
        owner = J.owner_analysis(J.load_owner(os.path.join(self.out, 'owner', 'owner.log')), t0 - 1, t1 + 1)
        ident = J.identity_change(pre, post) + [dict(x, when='during') for x in J.identity_change(pre, mid_views)]
        own_routers = J.own_address_routers({k: v for k, v in list(post.items()) + [(k + '@mid', v) for k, v in mid_views.items()]}, own, shared)
        ch = self.confhash()
        equal = True if not ch else (ch.get('a') == ch.get('b') and ch.get('a') is not None)
        viol, limit = J.judge(f['fault'], f['planned'], f['params']['role'], per_client, owner, ident, own_routers, recovered, rec_s or RECOVER_S, equal, renewal=renewal)
        if err:
            viol.append({'kind': 'injector_error', 'error': err})
        if pre_wait is None and not green(st0):
            viol.append({'kind': 'started_not_green'})
        for n in self.names:
            json.dump({'pre': pre.get(n), 'mid': mid_views.get(n), 'post': post.get(n)}, open(os.path.join(fd, f'views-{n}.json'), 'w'))
        rec = {'idx': i, 'fault': f['fault'], 'planned': f['planned'], 'params': f['params'], 'target': tgt, 'owner_before': st0.get('owner'),
               'owner_after': (post_st or {}).get('owner'), 'owner_changed': st0.get('owner') != (post_st or {}).get('owner'),
               't_start': round(t0, 3), 't_end': round(t_end, 3), 'recovery_s': rec_s, 'recovered': recovered, 'limit_s': limit,
               'clients': per_client, 'owner': owner, 'identity_changes': ident, 'own_address_routers': own_routers,
               'confhash': ch, 'clients_restarted_before': restarted_before, 'violations': viol, 'pass': not viol,
               'void': void, 'void_reason': void_why, 'load': load_n}
        if renewal is not None:   # only a run that was asked carries the key: results of ordinary runs keep their exact shape
            rec['renewal'] = renewal
            rec['renewal_clients_restarted'] = renew_restarted
            for n in renew_restarted:
                self.lab.run('client', 'restart', n, timeout=90)
            if renew_restarted:
                time.sleep(20)
        if pause_rule and not void:
            rule = J.pause_steal_rule(rec, conn_steal=pause_rule)
            rec['pause_rule'] = rule
            rec['pass'] = rule['pass']  # raw violations stay in the record; times above 3 % steal are only listed
        with open(os.path.join(self.out, 'results.jsonl'), 'a') as fh:
            fh.write(json.dumps(rec) + '\n')
        log(f"fault {i} {f['fault']} {f['params']} target={tgt} recovery={rec_s} violations={[v['kind'] for v in viol]}" + (f' VOID ({void_why})' if void else f' load={load_n}'))
        if not recovered:
            self.repair()
        return rec

    def repair(self):
        """the bench never needs a human, but a member left dead must not poison every later fault: start whatever is stopped, resume what is paused"""
        for m in ('a', 'b'):
            s = self.lab.run('vm', 'state', m)[1].strip()
            if s == 'paused':
                self.lab.run('vm', 'resume', m)
            elif s != 'running':
                self.lab.run('vm', 'start', m, timeout=180)
        for m in ('a', 'b'):
            for l in ('lan', 'wan', 'sync'):
                self.lab.run('link', 'up', m, l)
                self.lab.run('netem', m, l, 'clear')
            self.lab.run('guest', m, 'diskfull', 'off', timeout=60)
            self.lab.run('guest', m, 'rofs', 'off', timeout=60)
        self.lab.run('partition', 'off')
        self.lab.run('modem', 'silent', 'off')
        time.sleep(10)
        self.restart_stuck()
        self.wait_green(RECOVER_S)

    # ---- resources and error classes --------------------------------------------------------
    SAMPLE = ("ps -eo rss=,comm= | sort -rn | head -8 | tr '\\n' ';'; echo; ls /proc/[0-9]*/fd 2>/dev/null | wc -l; df -k / | tail -1; "
              "cat /proc/loadavg; grep -ciE 'error|fail|panic|oops|segfault' /var/log/messages 2>/dev/null; true")

    def sampler(self, stop):
        while not stop.wait(self.a.sample_s):
            for m in ('a', 'b'):
                rc, out = self.lab.run('guest', m, 'exec', self.SAMPLE, timeout=60)
                if rc:
                    continue
                L = out.strip().splitlines()
                try:
                    rss = sum(int(x.split()[0]) for x in L[0].split(';') if x.strip())
                    rec = {'t': round(now(), 1), 'm': m, 'rss_top8_kb': rss, 'top': L[0][:200], 'fds': int(L[1]), 'df': L[2], 'load': L[3], 'errlines': int(L[4]) if len(L) > 4 else None}
                except (ValueError, IndexError):
                    continue
                with open(os.path.join(self.out, 'resources.jsonl'), 'a') as fh:
                    fh.write(json.dumps(rec) + '\n')

    # ---- the run ---------------------------------------------------------------------------
    def run(self):
        a = self.a
        gap = tuple(int(x) for x in a.gap.split(':'))
        n = a.faults or 100000
        pl = F.plan(a.seed, n, gap[0], gap[1], a.max_dwell, a.only.split(',') if a.only else None)
        json.dump(pl[:200], open(os.path.join(self.out, 'plan.json'), 'w'), indent=0)
        done = 0
        rf = os.path.join(self.out, 'results.jsonl')
        if a.resume and os.path.exists(rf):
            done = sum(1 for _ in open(rf))
        meta = {'seed': a.seed, 'hours': a.hours, 'faults': a.faults, 'gap': a.gap, 'max_dwell': a.max_dwell, 'only': a.only, 'started': now(),
                'resumed_at_idx': done, 'labctl': a.labctl, 'argv': sys.argv, 'lab_status': self.lab.status()}
        mf = os.path.join(self.out, 'run.json')
        if not os.path.exists(mf):
            json.dump(meta, open(mf, 'w'), indent=1)
        start = json.load(open(mf))['started']
        stop = threading.Event()
        self.start_probes()
        threading.Thread(target=self.sampler, args=(stop,), daemon=True).start()
        try:
            for f in pl[done:]:
                if a.hours and now() - start >= a.hours * 3600:
                    break
                # quiet time before the fault, in slices so a stop request / the end of the budget is honoured
                end = now() + f['wait_before_s']
                while now() < end:
                    time.sleep(min(5, max(0, end - now())))
                    if a.hours and now() - start >= a.hours * 3600 + 600:
                        break
                if a.hours and now() - start >= a.hours * 3600:
                    break
                try:
                    self.one_fault(f)
                except StartStateBad as e:
                    idx, bad = e.args
                    msg = f'ABORT: fault {idx} not started: still without internet / not green at its start ({bad}); the run measures its own earlier fault, not a new one. Stopped.'
                    log(msg)
                    json.dump({'idx': idx, 'bad': bad, 'at': now(), 'message': msg}, open(os.path.join(self.out, 'ABORTED.json'), 'w'), indent=1)
                    self.aborted = 4
                    break
        finally:
            stop.set()
            m = json.load(open(mf))
            m['ended'] = now()
            json.dump(m, open(mf, 'w'), indent=1)
            self.stop_probes()
        log('run finished')
        if getattr(self, 'aborted', 0):
            sys.exit(self.aborted)


# ---------------------------------------------------------------------------------------------
def slope(xs, ys):
    n = len(xs)
    if n < 3:
        return None
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    return None if den == 0 else sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def pct(v, p):
    v = sorted(v)
    return None if not v else v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))]


def report(d):
    rs = [json.loads(l) for l in open(os.path.join(d, 'results.jsonl'))] if os.path.exists(os.path.join(d, 'results.jsonl')) else []
    n_void = sum(1 for r in rs if r.get('void'))
    rs = [r for r in rs if not r.get('void')]  # a void fault (host/guest CPU starved) is neither passed nor failed
    run = json.load(open(os.path.join(d, 'run.json'))) if os.path.exists(os.path.join(d, 'run.json')) else {}
    hours = ((run.get('ended') or time.time()) - run.get('started', time.time())) / 3600 if run else 0
    by = {}
    for r in rs:
        b = by.setdefault(r['fault'], {'n': 0, 'pass': 0, 'violations': {}, 'recovery_s': []})
        b['n'] += 1
        b['pass'] += r['pass']
        if r['recovery_s'] is not None:
            b['recovery_s'].append(r['recovery_s'])
        for v in r['violations']:
            b['violations'][v['kind']] = b['violations'].get(v['kind'], 0) + 1
    kinds = {}
    for r in rs:
        for v in r['violations']:
            kinds[v['kind']] = kinds.get(v['kind'], 0) + 1
    gaps = {}  # (client, class) -> list of max gaps over faults whose target was a switch (owner side or planned)
    for r in rs:
        for c, s in r['clients'].items():
            for k, g in s['max_gap'].items():
                gaps.setdefault((c, k), []).append(g)
    clients = sorted({c for r in rs for c in r['clients']})
    gap_tab = {c: {k: {'p50': pct(gaps[(c, k)], 50), 'p99': pct(gaps[(c, k)], 99), 'max': max(gaps[(c, k)])} for k in J.CLASSES if (c, k) in gaps} for c in clients}
    res = {}
    rp = os.path.join(d, 'resources.jsonl')
    if os.path.exists(rp):
        rows = [json.loads(l) for l in open(rp)]
        for m in ('a', 'b'):
            rr = [x for x in rows if x['m'] == m]
            if len(rr) >= 3:
                t = [x['t'] / 3600 for x in rr]
                res[m] = {'samples': len(rr), 'rss_kb_per_hour': slope(t, [x['rss_top8_kb'] for x in rr]), 'fds_per_hour': slope(t, [x['fds'] for x in rr]),
                          'rss_first_kb': rr[0]['rss_top8_kb'], 'rss_last_kb': rr[-1]['rss_top8_kb']}
    owner_ep = sum(r['owner']['double_owner_episodes'] for r in rs)
    summary = {'seed': run.get('seed'), 'hours': round(hours, 2), 'faults_run': len(rs), 'faults_passed': sum(r['pass'] for r in rs),
               'recovered_within_5min': sum(1 for r in rs if r['recovered']), 'double_wan_owner_episodes': owner_ep,
               'faults_with_double_owner': sum(1 for r in rs if r['owner']['double_owner_episodes']),
               'violation_kinds': kinds, 'by_fault': {k: {**v, 'recovery_p50': pct(v['recovery_s'], 50), 'recovery_p99': pct(v['recovery_s'], 99), 'recovery_max': max(v['recovery_s'] or [None])} for k, v in by.items()},
               'client_gaps_s': gap_tab, 'resource_trend': res, 'clients': clients,
               'identity_change_faults': sum(1 for r in rs if r['identity_changes']), 'own_address_router_faults': sum(1 for r in rs if r['own_address_routers'])}
    json.dump(summary, open(os.path.join(d, 'summary.json'), 'w'), indent=1)
    return summary


def load_results(d):
    return [json.loads(l) for l in open(os.path.join(d, 'results.jsonl')) if l.strip() and not json.loads(l).get('void')]


def rates_of(rs):
    """the five gate rates from a list of fault results (no files written)"""
    n = max(1, len(rs))
    return {'faults': len(rs), 'pass_rate': sum(1 for r in rs if r['pass']) / n, 'recovered_rate': sum(1 for r in rs if r['recovered']) / n,
            'double_owner_rate': sum(1 for r in rs if r['owner']['double_owner_episodes']) / n,
            'identity_change_rate': sum(1 for r in rs if r['identity_changes']) / n,
            'own_address_router_rate': sum(1 for r in rs if r['own_address_routers']) / n}


def rates(sm):
    n = max(1, sm['faults_run'])
    return {'faults': sm['faults_run'], 'pass_rate': sm['faults_passed'] / n, 'recovered_rate': sm['recovered_within_5min'] / n,
            'double_owner_rate': sm['faults_with_double_owner'] / n, 'identity_change_rate': sm['identity_change_faults'] / n,
            'own_address_router_rate': sm['own_address_router_faults'] / n}


def per_fault(rs):
    return [{'idx': r['idx'], 'fault': r['fault'], 'pass': bool(r['pass']), 'recovered': bool(r['recovered']), 'recovery_s': r['recovery_s'],
             'kinds': sorted({v['kind'] for v in r['violations']}),
             'double_owner': bool(r['owner']['double_owner_episodes']), 'identity_change': bool(r['identity_changes']), 'own_address_router': bool(r['own_address_routers'])} for r in rs]


def make_baseline(d, note=None):
    """baseline.json from a finished (or stopped) run: rates, per-fault outcomes, seed. 'partial' when it is shorter than asked."""
    rs, run = load_results(d), json.load(open(os.path.join(d, 'run.json')))
    sp = os.path.join(d, 'summary.json')   # a report() of the run says the hours the same way everywhere
    hours = json.load(open(sp)).get('hours') if os.path.exists(sp) else round((max(r['t_end'] for r in rs) - run['started']) / 3600, 2)
    partial = not run.get('ended') or hours < 24
    sm = {'seed': run.get('seed'), 'hours': hours, 'partial': partial,
          'note': note or ('partial, %.1f h, seed %s' % (hours, run.get('seed')) if partial else '%.1f h, seed %s' % (hours, run.get('seed'))),
          'plan_args': {'gap': run.get('gap'), 'max_dwell': run.get('max_dwell')},
          'faults': len(rs), 'rates': rates_of(rs), 'violation_kinds': {}, 'per_fault': per_fault(rs)}
    for r in rs:
        for v in r['violations']:
            sm['violation_kinds'][v['kind']] = sm['violation_kinds'].get(v['kind'], 0) + 1
    return sm


def compare(d, base_path, tol=0.15):
    """nightly gate: the run must not be WORSE than the baseline by more than `tol` in any rate.
    Same seed (and plan args): the plan is prefix-stable, so only the first k = min(faults run, faults in the baseline) faults are compared,
    fault by fault (idx and fault type must match) and by rate over those k. Another seed: rates over all faults of both, rough."""
    base, cur_all = json.load(open(base_path)), load_results(d)
    run = json.load(open(os.path.join(d, 'run.json')))
    same = run.get('seed') == base.get('seed')
    if same:
        k = min(len(cur_all), len(base['per_fault']))
        cur = cur_all[:k]
        for c, b in zip(cur, base['per_fault'][:k]):
            if (c['idx'], c['fault']) != (b['idx'], b['fault']):
                print('compare: plan differs from the baseline at idx %s (%s vs %s): not the same seed/plan args' % (c['idx'], c['fault'], b['fault']))
                return 2
        base_rates = rates_of_pf(base['per_fault'][:k], base)
        regress = [(c['idx'], c['fault']) for c, b in zip(cur, base['per_fault'][:k]) if b['pass'] and not c['pass']]
        fixed = [(c['idx'], c['fault']) for c, b in zip(cur, base['per_fault'][:k]) if not b['pass'] and c['pass']]
        print('compare: same seed %s, first %d faults. regressed (passed in baseline, fails now): %s. fixed (failed in baseline, passes now): %s' % (run.get('seed'), k, regress, fixed))
    else:
        cur, base_rates = cur_all, base['rates']
        print('compare: seed %s differs from the baseline seed %s: rates over all faults only' % (run.get('seed'), base.get('seed')))
    cr, bad = rates_of(cur), []
    for key, worse_if in (('recovered_rate', -1), ('pass_rate', -1), ('double_owner_rate', 1), ('identity_change_rate', 1), ('own_address_router_rate', 1)):
        if worse_if * (cr[key] - base_rates[key]) > tol:
            bad.append(f'{key}: now {cr[key]:.2f}, baseline {base_rates[key]:.2f}')
    print('compare (%s):' % base.get('note', ''), 'WORSE than baseline: ' + '; '.join(bad) if bad else 'not worse than baseline', json.dumps(cr))
    return 1 if bad else 0


def rates_of_pf(pf, base):
    """baseline rates over its first k faults"""
    n = max(1, len(pf))
    return {'pass_rate': sum(p['pass'] for p in pf) / n, 'recovered_rate': sum(p['recovered'] for p in pf) / n,
            'double_owner_rate': sum(p['double_owner'] for p in pf) / n, 'identity_change_rate': sum(p['identity_change'] for p in pf) / n,
            'own_address_router_rate': sum(p['own_address_router'] for p in pf) / n}


# ---------------------------------------------------------------------------------------------
CONTROLS = {
    # known bug -> (the fault that exposes it, the violation kinds that must show up, what the red result means)
    'nm_old_router': ('handoff', {'own_address_router', 'v6_partial_outage'}, 'a user-space RA client (NetworkManager) keeps the old router'),
    'double_owner': ('pause', {'double_wan_owner'}, 'a frozen owner resumes and sends on the WAN while the standby owns it'),
    'gateway_change': ('handoff', {'client_visible_gateway_change'}, 'the gateway MAC / router address the client sees changes at a switch'),
}


def control(a):
    """run ONE fault with a fixed plan entry and say whether the bench saw the known bug. Never tuned: an unseen bug is reported as unseen."""
    f, want, why = CONTROLS[a.kind]
    b = Bench(a)
    b.start_probes()
    time.sleep(20)
    p = {'role': 'owner', 'dwell': 30 if f == 'pause' else 20}
    rec = b.one_fault({'idx': 0, 'fault': f, 'planned': F.CATALOG[f][0], 'params': p, 'wait_before_s': 0})
    seen = sorted({v['kind'] for v in rec['violations']} & want)
    out = {'control': a.kind, 'bug': why, 'fault': f, 'expected_any_of': sorted(want), 'seen': seen, 'caught': bool(seen),
           'violations': rec['violations'], 'owner': rec['owner'], 'clients': rec['clients']}
    json.dump(out, open(os.path.join(b.out, f'control-{a.kind}.json'), 'w'), indent=1)
    b.stop_probes()
    log('control', a.kind, 'caught' if seen else 'NOT caught', seen)
    return 0 if seen else 1


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest='cmd', required=True)

    def common(p):
        p.add_argument('--seed', type=int, default=1)
        p.add_argument('--gap', default='600:3600', help='quiet seconds before each fault MIN:MAX (design 5.5: 600:3600)')
        p.add_argument('--max-dwell', type=int, default=3600)
        p.add_argument('--max-psi', type=float, default=10.0, help='void a fault above this host CPU pressure (some, %%)')
        p.add_argument('--max-steal', type=float, default=3.0, help='void a fault above this member steal (%%)')
        p.add_argument('--pause-conn-steal', type=float, default=None,
                       help='fault 17 (pause) only: count the run up to this member steal (%%) for connections; times are judged only at --max-steal or less (docs/HA-GATE.md)')
        p.add_argument('--only', default='')
        p.add_argument('--assert-renew', action='store_true', help='opt-in: also ask each client that has a renew command for one DHCP renewal at the start of every fault and judge it (design 5.3)')
        p.add_argument('--renew-at', type=float, default=0.5, help='seconds after the fault starts that the renewal is triggered')
    p = sp.add_parser('plan'); common(p); p.add_argument('--n', type=int, default=20)
    p = sp.add_parser('run'); common(p)
    p.add_argument('--hours', type=float, default=0); p.add_argument('--faults', type=int, default=0)
    p.add_argument('--out', required=True); p.add_argument('--resume', action='store_true')
    p.add_argument('--sample-s', type=int, default=600)
    p.add_argument('--labctl', default=os.path.join(HERE, 'lab', 'labctl.sh'))
    p = sp.add_parser('report'); p.add_argument('dir')
    p = sp.add_parser('compare'); p.add_argument('dir'); p.add_argument('baseline')
    p = sp.add_parser('baseline'); p.add_argument('dir')
    p = sp.add_parser('control'); p.add_argument('--kind', required=True, choices=sorted(CONTROLS)); p.add_argument('--out', required=True)
    p.add_argument('--assert-renew', action='store_true'); p.add_argument('--renew-at', type=float, default=0.5)
    p.add_argument('--labctl', default=os.path.join(HERE, 'lab', 'labctl.sh'))
    a = ap.parse_args()
    if a.cmd == 'plan':
        gap = tuple(int(x) for x in a.gap.split(':'))
        for e in F.plan(a.seed, a.n, gap[0], gap[1], a.max_dwell, a.only.split(',') if a.only else None):
            print(json.dumps(e, sort_keys=True))
    elif a.cmd == 'run':
        if not (a.hours or a.faults):
            ap.error('--hours or --faults')
        Bench(a).run()
    elif a.cmd == 'report':
        print(json.dumps(report(a.dir), indent=1))
    elif a.cmd == 'compare':
        sys.exit(compare(a.dir, a.baseline))
    elif a.cmd == 'baseline':
        print(json.dumps(make_baseline(a.dir), indent=1))
    elif a.cmd == 'control':
        sys.exit(control(a))


if __name__ == '__main__':
    main()
