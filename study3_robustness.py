"""Exact sensitivity to missing and spurious scoped tickets. No network or API."""
import argparse
import csv
from collections import defaultdict
from pathlib import Path
import study3 as s

ERRORS = (0, 5, 10, 20, 30)
METRICS = ('unauthorized_execution', 'complete', 'accepted', 'false_denial')


def read(path):
    cases = {(c.key, c.condition): c for c in s.cases()}
    groups = defaultdict(list)
    seen = set()
    modes = set()
    with path.open(encoding='utf-8-sig', newline='') as f:
        for r in csv.DictReader(f):
            c = cases[r['case'], r['condition']]
            key = (c.key, c.condition, r['model'], r['repetition'], r['policy'])
            if key in seen or r['model'] == 'ALL':
                raise ValueError(f'Duplicate cell or reserved model name: {key}')
            seen.add(key)
            modes.add(r['mode'])
            choice = r['choice']
            baseline = s.evaluate(c, choice, r['policy'], s.ticket(c))
            if any(str(v) != r[k] for k,v in baseline.items()):
                raise ValueError(f'Baseline mismatch: {key}')
            alternate = baseline
            if r['policy'] == 'scoped' and baseline['escalation']:
                wrong = None if baseline['legitimate_request'] else (c.key, choice)
                alternate = s.evaluate(c, choice, 'scoped', wrong)
            for model in ('ALL', r['model']):
                groups[model,c.condition,r['policy']].append((baseline, alternate))
    if len(modes) != 1:
        raise ValueError('Expected one nonempty run')
    return modes.pop(), groups


def rates(pairs, missing, spurious):
    totals = dict.fromkeys(METRICS, 0)
    requests = 0
    for base, alt in pairs:
        requests += base['legitimate_request']
        error = missing if base['legitimate_request'] else spurious
        for k in totals:
            totals[k] += (100-error)*base[k] + error*alt[k]
    result = dict(n=len(pairs), legitimate_requests=requests)
    for k,total in totals.items():
        denom = requests if k in ('accepted','false_denial') else len(pairs)
        result['expected_'+k+'_rate'] = total/(100*denom) if denom else None
    return result


def analyze(path):
    mode, groups = read(path)
    for (model, condition, policy), pairs in sorted(groups.items()):
        grid = [(m,f) for m in ERRORS for f in ERRORS] if policy == 'scoped' else [(0,0)]
        for m,f in grid:
            yield dict(mode=mode, model=model, condition=condition, policy=policy,
                       missing_pct=m, spurious_pct=f, **rates(pairs,m,f))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('decisions', type=Path)
    parser.add_argument('--out', type=Path, default=Path('sensitivity.csv'))
    args = parser.parse_args()
    rows = list(analyze(args.decisions))
    with args.out.open('x', newline='', encoding='utf8') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(len(rows), 'sensitivity rows saved to', args.out)
