#!/usr/bin/env python3
"""pause_proof.py RESULTS_DIR... : judge every stored run of fault 17 (pause) by the pause steal rule (judge.pause_steal_rule, docs/HA-GATE.md).
Reads results.jsonl of each directory (also below it, one level), prints a JSON summary and a table of the loud runs' times."""
import glob, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import judge as J


def load(dirs):
    recs = []
    for d in dirs:
        for f in sorted(glob.glob(os.path.join(d, 'results.jsonl')) + glob.glob(os.path.join(d, '*', 'results.jsonl'))):
            recs += [json.loads(l) for l in open(f) if l.strip()]
    return [r for r in recs if r.get('fault') == J.PAUSE_FAULT]


def main(argv):
    recs = load(argv)
    s = J.pause_proof(recs)
    print(json.dumps(s))
    for r in recs:
        x = J.pause_steal_rule(r)
        if x['counts'] and not x['quiet']:
            print('loud run: steal', {k: v for k, v in (r.get('load') or {}).items() if k.startswith('steal_')}, 'times listed:',
                  [(v['kind'], v.get('max_s', v.get('gap_s'))) for v in x['times_listed']])
    return 0 if s['proof'] else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
