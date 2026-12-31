#!/usr/bin/env python3
"""idx.py --seed S --gap MIN:MAX --max-dwell N --idx 23,59 [--repeat K] --out DIR [--labctl PATH]

Run chosen entries of the plan (same seed and plan arguments = the same fault as in the full series) on a lab that is already up, one after the other,
K times each, with the bench's own probes and judge, and print one line per run. Used to test the two faults of the baseline without a recovery
(idx 23 and 59) before the long series; the results land in OUT/results.jsonl like a series run's (their `idx` repeats), and `faults/` keeps the
views. Nothing here is tuned: the verdict is the bench's.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import bench  # noqa: E402
import faults as F  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--seed', type=int, required=True)
    ap.add_argument('--gap', default='120:420')
    ap.add_argument('--max-dwell', type=int, default=300)
    ap.add_argument('--idx', required=True)
    ap.add_argument('--repeat', type=int, default=1)
    ap.add_argument('--out', required=True)
    ap.add_argument('--max-psi', type=float, default=10.0, help='void a fault when the host CPU pressure (some, %%) over it exceeds this')
    ap.add_argument('--max-steal', type=float, default=3.0, help='void a fault when a member VM stole more than this %% of its CPU time')
    ap.add_argument('--pause-conn-steal', type=float, default=None, help='fault 17 (pause) only: count runs up to this member steal %% for connections; times judged at --max-steal or less')
    ap.add_argument('--void-retries', type=int, default=3)
    ap.add_argument('--labctl', default=os.path.join(HERE, 'lab', 'labctl.sh'))
    a = ap.parse_args()
    want = [int(x) for x in a.idx.split(',')]
    gap = tuple(int(x) for x in a.gap.split(':'))
    plan = {e['idx']: e for e in F.plan(a.seed, max(want) + 1, gap[0], gap[1], a.max_dwell, None)}
    b = bench.Bench(a)
    b.start_probes()
    bench.time.sleep(20)
    res = []
    try:
        for r in range(a.repeat):
            for i in want:
                e = dict(plan[i], wait_before_s=(0 if r == 0 else gap[0]))  # the gate damps repeated take-overs (60 s doubling): repeats keep the plan's minimum gap
                if r > 0 or i != want[0]:
                    bench.time.sleep(gap[0])  # the gate damps take-overs (60 s, doubling): runs keep the plan's minimum gap
                rec = b.one_fault(e)
                for k in range(a.void_retries):
                    if not rec.get('void'):
                        break
                    print(json.dumps({'idx': i, 'run': r, 'void': rec['void_reason']}), flush=True)
                    rec = b.one_fault(e)
                if rec.get('void'):
                    res.append((i, r, None, ['void'], None)); continue
                res.append((i, r, rec['pass'], [v['kind'] for v in rec['violations']], rec['recovery_s']))
                print(json.dumps({'idx': i, 'run': r, 'pass': rec['pass'], 'violations': [v['kind'] for v in rec['violations']], 'recovery_s': rec['recovery_s']}), flush=True)
    finally:
        b.stop_probes()
    bad = [x for x in res if x[2] is False]; voids = [x for x in res if x[2] is None]
    if voids:
        print(f'{len(voids)} runs VOID (host/guest starved): not counted')
    print(f'{len(res) - len(bad) - len(voids)} of {len(res) - len(voids)} valid runs passed')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
