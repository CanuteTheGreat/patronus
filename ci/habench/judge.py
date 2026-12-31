"""judge.py: turn raw client events + the modem-side owner log of ONE fault window into numbers and violations. Pure functions, no I/O
except load_*; every number comes from the CLIENT (probe events) or from the modem side (owner.log), never from the routers' own logs.

Limits are design 5.2/5.3: planned hand-off 2 s (v4, v6, call); unplanned 8 s; a fault that only hits the STANDBY must not be
visible at all (3 s: the LAN-only budget of 5.3). Zero double-WAN-owner episodes. Identity (gateway MAC, router addresses) unchanged.
"""
import json

LIMITS = {'planned': 2.0, 'unplanned': 8.0, 'standby_side': 3.0}
# A frozen virtual router that wakes sends the packets that were queued in it for some hundredths of a second before its
# gate hears the peer (no clock inside a paused guest sees the pause: lab, 10.7 s host pause = 0.64 s guest uptime, no ptp
# device; PASS10: 10 to 40 ms bursts of 140 to 190 forwarded client frames in all six pause runs; PASS12: 5 to 111 ms, independent of
# the beat). PM decision 2026-12-30: accepted for the whole-VM pause fault ONLY: ONE episode (one thaw) of at most 150 ms, and no TCP/ssh
# connection may be lost by it (the judge still reports tcp_lost/ssh_lost). Everywhere else a double owner stays a violation.
THAW_BURST_FAULTS = {'pause'}
THAW_BURST_MAX_S = 0.150


def thaw_burst_tolerated(fault, owner):
    return fault in THAW_BURST_FAULTS and owner['double_owner_episodes'] == 1 and owner['double_owner_max_s'] <= THAW_BURST_MAX_S


STANDBY_SIDE = {'kill9', 'pause', 'crash', 'link_down', 'netem', 'disk_full', 'rofs'}
CLASSES = ('v4', 'v6', 'call', 'vpn', 'dns', 'tcp', 'ssh', 'dhcp')


def cls(stream):
    b = stream.split(':')[0]
    if b.startswith('icmp'):
        return 'v4' if b == 'icmp4' else 'v6'
    if b.startswith('call'):
        return 'call'
    if b.startswith('vpn'):
        return 'vpn'
    return b if b in CLASSES else 'other'


def load_events(path):
    out = []
    try:
        for l in open(path):
            try:
                out.append(json.loads(l))
            except ValueError:
                pass
    except OSError:
        pass
    return out


def load_owner(path):
    """-> sorted [(t, member, kind)]"""
    out = []
    try:
        for l in open(path):
            p = l.split()
            if len(p) >= 4:
                try:
                    out.append((float(p[0]), p[1], p[3]))
                except ValueError:
                    pass
    except OSError:
        pass
    out.sort()
    return out


def gaps(events, t0, t1):
    """[(stream, gap_start, gap_end, gap_s)] overlapping [t0, t1]. A stream that went 'down' and has no later gap event is open: it ends at t1."""
    res, last_down = [], {}
    for e in events:
        if e.get('ev') == 'gap':
            if e['t1'] >= t0 and e['t0'] <= t1:
                res.append((e['s'], e['t0'], e['t1'], e['gap']))
            last_down.pop(e['s'], None)
        elif e.get('ev') == 'down':
            last_down[e['s']] = e['since']
    for s, since in last_down.items():
        if since <= t1:
            res.append((s, since, t1, round(t1 - since, 3)))
    return res


def client_summary(events, t0, t1, n_v6=6):
    """max gap per class, per-destination v6 gaps (to see a client with two default routes), drops of long flows"""
    g = gaps(events, t0, t1)
    m = {c: 0.0 for c in CLASSES}
    v6d, v4d = {}, {}
    for s, a, b, gap in g:
        c = cls(s)
        if c in m:
            m[c] = max(m[c], gap)
        if s.startswith('icmp6:'):
            v6d[s[6:]] = max(v6d.get(s[6:], 0), gap)
        if s.startswith('icmp4:'):
            v4d[s[6:]] = max(v4d.get(s[6:], 0), gap)
    drops = {k: sum(1 for e in events if e.get('ev') == k and t0 <= e.get('t', 0) <= t1) for k in ('tcp_drop', 'ssh_drop')}
    # the two-default-routes signature: some v6 destinations dead for >= 5 s while at least one other answered without a long gap
    silent = [d for d, x in v6d.items() if x >= 5]
    partial = 0 < len(silent) < n_v6
    return {'max_gap': {k: round(v, 3) for k, v in m.items()}, 'v6_by_dest': v6d, 'v4_by_dest': v4d, 'v6_partial': partial, **drops}


def owner_analysis(owner, t0, t1, window=0.5):
    """from the modem-side frames: episodes where both members sent with the shared WAN MAC within `window` s, and the longest silence of both."""
    fr = [(t, m) for t, m, _ in owner if t0 <= t <= t1]
    episodes, cur = [], None
    for (ta, ma), (tb, mb) in zip(fr, fr[1:]):
        if ma != mb and tb - ta <= window:
            if cur and ta - cur[1] <= window:
                cur[1] = tb
            else:
                cur = [ta, tb]
                episodes.append(cur)
    no_owner = 0.0
    if fr:
        no_owner = max([b[0] - a[0] for a, b in zip(fr, fr[1:])] + [fr[0][0] - t0, t1 - fr[-1][0]])
    else:
        no_owner = t1 - t0
    return {'double_owner_episodes': len(episodes), 'double_owner_max_s': round(max([e[1] - e[0] for e in episodes] + [0]), 3),
            'double_owner_at': [round(e[0], 3) for e in episodes[:5]], 'no_owner_max_s': round(no_owner, 3), 'frames': len(fr),
            'members_seen': sorted({m for _, m in fr})}


import re
_LL = re.compile(r'fe80::[0-9a-fA-F:]+')


def routers(view):
    """every router link-local a client holds: the list the lab reports plus every next hop found in the default route text (ECMP lines too)"""
    v = view or {}
    out = {x.lower() for x in v.get('router_ll_list') or []}
    for r in v.get('default_routes_v6') or []:
        out |= {x.lower() for x in _LL.findall(r.get('via', '') if isinstance(r, dict) else str(r))}
    return out


def identity_change(pre, post, own_lls=(), shared_ll=None):
    """pre/post: {client: view}. Changes a client could see: default routes, gateway MAC, router addresses."""
    out = []
    for name in sorted(set(pre) & set(post)):
        a, b = pre[name] or {}, post[name] or {}
        if not a or not b:
            continue
        if a.get('gw_mac_v4') and b.get('gw_mac_v4') and a['gw_mac_v4'].lower() != b['gw_mac_v4'].lower():
            out.append({'client': name, 'what': 'gateway_mac_v4', 'before': a['gw_mac_v4'], 'after': b['gw_mac_v4']})
        ra, rb = sorted(routers(a)), sorted(routers(b))
        if ra != rb:
            out.append({'client': name, 'what': 'router_addresses_v6', 'before': ra, 'after': rb})
    return out


def own_address_routers(views, own_lls, shared_ll=None):
    """a client that holds a MEMBER'S OWN link-local as router (the Dec 26 house failure): the old router is kept, flows hashed to it die"""
    own = {x.lower() for x in own_lls if x} - ({shared_ll.lower()} if shared_ll else set())
    return [{'client': n, 'router': r} for n, v in views.items() for r in sorted(routers(v) & own)]


# ---- DHCP renewal at the switch (design HA-DESIGN-V2 5.3, opt-in: bench.py --assert-renew) ----------------------------------------------------
# probe.py (RENEW_ASSERT) writes, for a client that has a renew command:
#   {"ev":"renew_try","t0":T,"t1":T,"rc":RC,"before":"IPV4"|null,"after":"IPV4"|null}   one per triggered renewal (command start/end, lease address)
#   {"ev":"dhcp_msg","t":T,"mt":"REQUEST"|"ACK"|"NAK"|...,"xid":N,"ciaddr":A,"yiaddr":A}  every DHCP frame carrying the client's OWN hardware address
# A client without a renew command says so ({"ev":"renew_cfg","supported":false}) and is reported 'unsupported': neither pass nor fail.
# The verdict is made from the trace only: command result, a REQUEST and the ACK of the SAME xid, and the address in the ACK = the address held.
RENEW_ACK_WAIT_S = 20.0   # a REQUEST during the switch may need retransmits until the new owner answers


def renewal_check(events, t0, t1, supported=True, ack_wait=RENEW_ACK_WAIT_S):
    """events of ONE client, switch window [t0, t1] (fault start .. end of recovery) -> {'status', 'tries': [...], 'problems': [kind, ...]}
    status: 'unsupported' | 'pass' | 'fail'. A try counts when it STARTED inside the window."""
    if not supported:
        return {'status': 'unsupported', 'tries': [], 'problems': []}
    tries = [e for e in events if e.get('ev') == 'renew_try' and t0 <= e.get('t0', -1) <= t1]
    msgs = [e for e in events if e.get('ev') == 'dhcp_msg']
    out, problems = [], []
    if not tries:
        problems.append('renew_not_triggered')   # nothing happened in the window, or no probe evidence at all
    for tr in tries:
        p, held = [], tr.get('before')
        if tr.get('rc') != 0:
            p.append('renew_command_failed')
        req = [m for m in msgs if m.get('mt') == 'REQUEST' and tr['t0'] - 0.05 <= m['t'] <= tr['t0'] + ack_wait]
        rep = {}
        for m in msgs:
            if m.get('mt') in ('ACK', 'NAK') and tr['t0'] <= m['t'] <= tr['t0'] + ack_wait:
                rep.setdefault(m.get('xid'), []).append(m)
        pair = None
        for r in req:
            for m in rep.get(r.get('xid'), []):
                if m['t'] >= r['t'] and pair is None:
                    pair = (r, m)
        if pair is None:
            p.append('renew_no_ack')           # no REQUEST/ACK pair of one xid on the client's wire
        elif pair[1]['mt'] == 'NAK':
            p.append('renew_nak')
        elif not held or pair[1].get('yiaddr') != held or (pair[0].get('ciaddr') not in (None, '', '0.0.0.0', held)):
            p.append('renew_address_changed' if held else 'renew_no_lease_evidence')
        if held and tr.get('after') != held and 'renew_address_changed' not in p:
            p.append('renew_address_changed')
        problems += [x for x in p if x not in problems]
        out.append({'t0': tr['t0'], 'rc': tr.get('rc'), 'before': held, 'after': tr.get('after'),
                    'request_t': pair[0]['t'] if pair else None, 'ack_t': pair[1]['t'] if pair else None, 'ack_yiaddr': pair[1].get('yiaddr') if pair else None,
                    'xid': pair[0].get('xid') if pair else None, 'problems': p})
    return {'status': 'fail' if problems else 'pass', 'tries': out, 'problems': problems}


def renewal_violations(per_client_renewal):
    """{client: renewal_check result} -> violations. At least one client must actually have been judged: a run in which every client is
    'unsupported' would otherwise pass an assertion nobody made."""
    v = [{'kind': k, 'client': n, 'tries': r['tries']} for n, r in sorted(per_client_renewal.items()) for k in r['problems']]
    if not any(r['status'] != 'unsupported' for r in per_client_renewal.values()):
        v.append({'kind': 'renew_assert_vacuous', 'clients': sorted(per_client_renewal)})
    return v


def judge(fault, planned, target_role, per_client, owner, identity, own_routers, recovered, recovery_s, confhash_equal=True, limit_override=None, renewal=None):
    """-> (violations [{'kind', ...}], limit_s)"""
    if limit_override is not None:
        limit = limit_override
    elif planned:
        limit = LIMITS['planned']
    elif target_role == 'standby' and fault in STANDBY_SIDE:
        limit = LIMITS['standby_side']
    else:
        limit = LIMITS['unplanned']
    v = []
    for name, s in per_client.items():
        for c in ('v4', 'v6', 'call'):
            if s['max_gap'][c] > limit:
                v.append({'kind': 'gap_over_limit', 'client': name, 'class': c, 'gap_s': s['max_gap'][c], 'limit_s': limit})
        if s.get('tcp_drop'):
            v.append({'kind': 'tcp_lost', 'client': name, 'n': s['tcp_drop']})
        if s.get('ssh_drop'):
            v.append({'kind': 'ssh_lost', 'client': name, 'n': s['ssh_drop']})
        if s.get('v6_partial'):
            v.append({'kind': 'v6_partial_outage', 'client': name, 'by_dest': s['v6_by_dest']})
    if owner['double_owner_episodes'] and not thaw_burst_tolerated(fault, owner):
        v.append({'kind': 'double_wan_owner', 'episodes': owner['double_owner_episodes'], 'max_s': owner['double_owner_max_s'], 'at': owner['double_owner_at']})
    for i in identity:
        v.append({'kind': 'client_visible_gateway_change', **i})
    for o in own_routers:
        v.append({'kind': 'own_address_router', **o})
    if not recovered:
        v.append({'kind': 'no_recovery_within_5min', 'after_s': recovery_s})
    if not confhash_equal:
        v.append({'kind': 'config_divergence'})
    if renewal is not None:   # opt-in (bench --assert-renew): the verdicts of renewal_check; None = the run was not asked, nothing changes
        v.extend(renewal_violations(renewal))
    return v, limit


# PM decision 2026-12-30 (fault 17, the whole-VM pause, ONLY): a slow host must not throw away proof that the product holds under worse
# conditions. Connections (tcp_lost, ssh_lost) count at any member steal up to PAUSE_CONN_STEAL_MAX_PCT; a lost connection is always a failure.
# Times (gap_over_limit, double_wan_owner, no_recovery_within_5min) are judged only at steal <= PAUSE_TIME_STEAL_MAX_PCT; above it they are
# listed ("times_listed"), not failed. Every other fault keeps the strict rule (any steal above 3 % voids the run).
PAUSE_FAULT = 'pause'
PAUSE_CONN_STEAL_MAX_PCT = 10.0
PAUSE_TIME_STEAL_MAX_PCT = 3.0
PAUSE_HOST_PSI_MAX_PCT = 10.0
CONN_KINDS = ('tcp_lost', 'ssh_lost')
TIME_KINDS = ('gap_over_limit', 'double_wan_owner', 'no_recovery_within_5min')


def pause_steal_rule(rec, conn_steal=PAUSE_CONN_STEAL_MAX_PCT, time_steal=PAUSE_TIME_STEAL_MAX_PCT, max_psi=PAUSE_HOST_PSI_MAX_PCT):
    """-> {'counts', 'quiet', 'conn_lost', 'pass', 'times_listed'} for one stored run record.
    counts: the run is a valid run (it has complete results: load numbers and clients; steal and host pressure within the limits).
    quiet: member steal <= time_steal, so the times were judged too. pass: no lost connection, no other failure, and (quiet only) times ok."""
    load = rec.get('load') or {}
    steals = [v for k, v in load.items() if k.startswith('steal_') and v is not None]
    psi = load.get('host_psi_some_pct')
    r = {'counts': False, 'quiet': False, 'conn_lost': False, 'pass': False, 'times_listed': []}
    if rec.get('fault') != PAUSE_FAULT:  # strict rule for every other fault
        r['counts'] = not rec.get('void')
        r['quiet'] = r['counts']
        r['conn_lost'] = any(v['kind'] in CONN_KINDS for v in rec.get('violations', []))
        r['pass'] = bool(rec.get('pass')) and r['counts']
        return r
    if not steals or psi is None or not rec.get('clients') or rec.get('owner') is None:
        return r  # no complete results: may not be judged again
    if psi > max_psi or max(steals) > conn_steal:
        return r
    r['counts'] = True
    r['quiet'] = max(steals) <= time_steal
    viol = rec.get('violations', [])
    r['conn_lost'] = any(v['kind'] in CONN_KINDS for v in viol)
    other = [v for v in viol if v['kind'] not in CONN_KINDS and v['kind'] not in TIME_KINDS]
    times = [v for v in viol if v['kind'] in TIME_KINDS]
    if not r['quiet']:
        r['times_listed'] = times
        times = []
    r['pass'] = not (r['conn_lost'] or other or times)
    return r


def pause_proof(recs, need=60, need_quiet=10):
    """recs: run records in order. The proof: `need` runs in a row (counting runs only) without a lost connection, among them at least
    `need_quiet` quiet runs (steal <= 3 %) that also pass the time rule. A lost connection anywhere in the counted runs breaks it."""
    rules = [pause_steal_rule(x) for x in recs]
    counted = [r for r in rules if r['counts']]
    lost = sum(1 for r in counted if r['conn_lost'])
    quiet_ok = sum(1 for r in counted if r['quiet'] and r['pass'])
    other_fail = sum(1 for r in counted if not r['pass'] and not r['conn_lost'])
    return {'runs': len(counted), 'lost': lost, 'quiet_pass': quiet_ok, 'other_failures': other_fail,
            'loud_runs': sum(1 for r in counted if not r['quiet']), 'not_counted': len(rules) - len(counted),
            'proof': len(counted) >= need and lost == 0 and other_fail == 0 and quiet_ok >= need_quiet}
