"""faults.py: the fault catalog of design 5.5 and the seeded plan.

plan(seed, n, ...) uses ONLY random.Random(seed): same seed = same plan, byte for byte (tests/test_habench.py). Roles ("owner", "standby")
are resolved at run time from the lab status, everything else (fault, member, link, durations, gaps between faults) is fixed by the seed.
Every fault lists its class: planned (a hand-off the operator asked for, limits of design 5.2) or unplanned (5.3).
"""
import random

# name: (planned?, weight, one-line description). Weights only shape how often the random scheduler picks a kind.
CATALOG = {
    'kill9':          (False, 10, 'kill -9 of a member VM (qemu), start it again after the dwell'),
    'pause':          (False, 10, 'guest pause 1..120 s then resume (a frozen member that wakes up)'),
    'crash':          (False,  6, 'sysrq-c kernel crash of a member, it reboots by itself or is started again'),
    'link_down':      (False, 12, 'LAN, WAN or sync link of one member down 1 s .. 5 min'),
    'netem':          (False, 10, 'packet loss / delay on one path of one member 30..300 s'),
    'partition':      (False,  5, 'both members cut off on every link 1..120 s'),
    'disk_full':      (False,  5, 'disk full on one member 30..300 s'),
    'rofs':           (False,  5, 'read-only remount of the root file system of one member 30..300 s'),
    'modem_silent':   (False,  6, 'the modem answers nothing 1 min .. 1 h (capped by --max-dwell)'),
    'modem_nak':      (False,  5, 'modem forgets the leases, then NAKs the next request'),
    'rolling_update': (True,   5, 'rolling update of one member (planned, one member at a time)'),
    'reboot_both':    (False,  4, 'both members rebooted together'),
    'clock_jump':     (False,  5, 'clock jump +-10 s .. 2 h on one member'),
    'handoff':        (True,   6, 'planned hand-off owner -> standby (maintenance on, then off)'),
}
ROLES = ('owner', 'standby')
LINKS = ('lan', 'wan', 'sync')


def one(rng, name, max_dwell):
    """parameters of one fault, drawn from rng in a fixed order"""
    role = rng.choice(ROLES)
    p = {'role': role}
    cap = lambda x: min(x, max_dwell)
    if name == 'kill9':
        p['dwell'] = cap(rng.randint(20, 150))
    elif name == 'pause':
        p['dwell'] = cap(rng.choice([1, 2, 5, 10, 20, 30, 60, 90, 120]))
    elif name == 'crash':
        p['dwell'] = cap(rng.randint(30, 120))
    elif name == 'link_down':
        p['link'] = rng.choice(LINKS)
        p['dwell'] = cap(rng.choice([1, 2, 5, 10, 30, 60, 120, 300]))
    elif name == 'netem':
        p['link'] = rng.choice(LINKS)
        p['loss'] = rng.choice([0, 5, 20, 40, 60])
        p['delay'] = rng.choice([0, 50, 200, 800]) if p['loss'] else rng.choice([50, 200, 800])
        p['dwell'] = cap(rng.randint(30, 300))
    elif name == 'partition':
        p['dwell'] = cap(rng.choice([1, 5, 20, 60, 120]))
    elif name in ('disk_full', 'rofs'):
        p['dwell'] = cap(rng.randint(30, 300))
    elif name == 'modem_silent':
        p['dwell'] = cap(rng.choice([60, 120, 300, 600, 1800, 3600]))
    elif name == 'modem_nak':
        p['dwell'] = 30
    elif name == 'rolling_update':
        p['dwell'] = 0
    elif name == 'reboot_both':
        p['dwell'] = 0
    elif name == 'clock_jump':
        p['seconds'] = rng.choice([-1, 1]) * rng.choice([10, 60, 600, 3600, 7200])
        p['dwell'] = 30
    elif name == 'handoff':
        p['dwell'] = cap(rng.randint(20, 60))
    return p


def plan(seed, n, gap_min=600, gap_max=3600, max_dwell=3600, only=None):
    """list of {idx, fault, planned, params, wait_before_s}; wait_before_s is the quiet time before this fault (10..60 min in design 5.5)"""
    rng = random.Random(seed)
    names = [k for k in CATALOG if (not only or k in only)]
    weights = [CATALOG[k][1] for k in names]
    out = []
    for i in range(n):
        name = rng.choices(names, weights)[0]
        wait = rng.randint(gap_min, gap_max)
        out.append({'idx': i, 'fault': name, 'planned': CATALOG[name][0], 'params': one(rng, name, max_dwell), 'wait_before_s': wait})
    return out
