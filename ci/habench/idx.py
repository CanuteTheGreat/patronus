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
                e = dict(plan[i], wait_before_s=0)
                rec = b.one_fault(e)
                res.append((i, r, rec['pass'], [v['kind'] for v in rec['violations']], rec['recovery_s']))
                print(json.dumps({'idx': i, 'run': r, 'pass': rec['pass'], 'violations': [v['kind'] for v in rec['violations']], 'recovery_s': rec['recovery_s']}), flush=True)
    finally:
        b.stop_probes()
    bad = [x for x in res if not x[2]]
    print(f'{len(res) - len(bad)} of {len(res)} runs passed')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
