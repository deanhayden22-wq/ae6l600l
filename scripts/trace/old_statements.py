#!/usr/bin/env python3
"""Do the traces contradict each other?  (plan row 939, item 1138)

    python3 scripts/trace/old_statements.py             a few seconds
    python3 scripts/trace/old_statements.py --list      prints every pair
    python3 scripts/trace/old_statements.py --write     adds the missing "LATER" lines

  T1  one cell, one number, both directions in two places: every such pair was read on 2027-01-02, all are the two sides of one rule
  T2  one cell with two units
  T3  a trace whose finding a later item corrected, narrowed or completed names that item
  T4  an item of docs/corrections.md that a later item CORRECTS names it"""
import collections, glob, json, os, re, sys
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
COR, AN = 'docs/corrections.md', 'disassembly/analysis/'
READ = 51                                                     # pairs read for T1; a higher count means new ones to read
rd = lambda p: open(p, encoding='utf-8', newline='').read()
t = rd(COR); I = {}
for p in re.split(r'\n(?=## \d+\. )', t):
    m = re.match(r'## (\d+)\.', p)
    if m: I.setdefault(int(m.group(1)), p)
LIST = r'\s+items?\s+(\d+(?:(?:,\s*|\s+and\s+|\s*/\s*)\d+)*)'
names = lambda s, n: re.search(r'(?<![\d.])%d(?![\d.]\d|\d)' % n, s) is not None


def trace(n):
    for f in re.findall(r'disassembly/analysis/(\w+\.txt)', I.get(n, '')):
        if os.path.exists(AN + f): return f


def pairs():
    P = {}
    for n, p in I.items():
        h = p.split('\n')[0]
        for m in re.finditer(r'(CORRECTS|RETRACTS|CORRECTING|NARROWS|COMPLETES)' + LIST, h, re.I):
            for k in map(int, re.findall(r'\d+', m.group(2))):
                if k in I and k < n: P.setdefault((k, n), m.group(1).lower())
        for m in re.finditer(r'corrected by' + LIST, p, re.I):
            for k in map(int, re.findall(r'\d+', m.group(1))):
                if k in I and k > n: P.setdefault((n, k), 'corrects')
    return {(k, n): v for (k, n), v in P.items() if (k, n) != (270, 1104)}            # 1104 only names 270 as already right


def title(n): return re.sub(r'\s+', ' ', re.split(r' — \*\*| \*\*—|\*\*', re.sub(r'^## \d+\. ', '', I[n].split('\n')[0]))[0]).strip(' —')[:230]


P = pairs()
miss3 = [(k, n, v, trace(k)) for (k, n), v in sorted(P.items()) if trace(k) and trace(k) != trace(n) and not names(rd(AN + trace(k)), n)]
miss4 = [(k, n, v) for (k, n), v in sorted(P.items()) if v in ('corrects', 'retracts', 'correcting') and not names(I[k], n)]
if '--write' in sys.argv:
    for k, n, v, f in miss3:
        s = rd(AN + f); e = '\r\n' if '\r\n' in s[:400] else '\n'
        open(AN + f, 'w', encoding='utf-8', newline='').write(f'LATER: item {n} {v} this (docs/corrections.md): {title(n)}{e}' + s)
    for k, n, v in miss4:
        h = I[k].split('\n')[0]; assert t.count(h + '\n') == 1, k
        t = t.replace(h + '\n', f'{h}\n\n> **Later:** item {n} {v} this: {title(n)}.\n')
    open(COR, 'w', encoding='utf-8', newline='').write(t); print('wrote', len(miss3), 'trace lines and', len(miss4), 'item lines'); sys.exit()
src = []
for f in sorted(glob.glob(AN + '*.txt')):
    for i, l in enumerate(open(f, encoding='utf-8'), 1):
        if not (re.match(r'\s*[0-9A-Fa-f]{5,6}:? ', l) or l.startswith(';')): src.append((os.path.basename(f), i, l.strip()))
src += [('label ' + r['address'], 0, r['comment']) for r in json.load(open('disassembly/maps/decoded_labels.json'))['records']]
D = {'>=': 1, '>': 1, 'over': 1, 'above': 1, 'at least': 1, '<': -1, '<=': -1, 'under': -1, 'below': -1, 'at most': -1}
OP = r'(>=|<=|>|<|over|under|above|below|at least|at most)'; N = r'(-?\d+(?:\.\d+)?)'; CELL = r'\[(?:FFFF)?([2-9AB][0-9A-F]{3})\]\s*'
g = collections.defaultdict(lambda: collections.defaultdict(list)); u = collections.defaultdict(lambda: collections.defaultdict(list))
for f, i, l in src:
    for m in re.finditer(CELL + OP + r'\s*' + N, l): g[(m[1], float(m[3]))][D[m[2]]].append((f, i, l[max(0, m.start() - 90):m.end() + 90]))
    for m in re.finditer(CELL + r'(?::=|=|' + OP[1:-1] + r'|of)\s*' + N + r'\s?(rpm|km/h|g/s|ms|s|V|C|F|%|degrees|passes|mmHg|psi|Nm|g)\b(?!/)', l): u[m[1]][m[3]].append((f, i, m[0]))
both = [(k, v) for k, v in sorted(g.items()) if len(v) == 2 and {x[0] for x in v[1]} != {x[0] for x in v[-1]}]
two = {c: x for c, x in u.items() if len(x) > 1}
if '--list' in sys.argv:
    for k, v in both: print(k, '\n   +', v[1][0], '\n   -', v[-1][0])
    for c, x in two.items(): print(c, {a: b[0] for a, b in x.items()})
    for x in miss3 + miss4: print(x)
ok = True
def rep(s, c, txt):
    global ok; ok &= bool(c); print('PASS' if c else 'FAIL', s, txt)
rep('T1', len(both) <= READ, f'{len(g)} limits of a cell in traces and labels, {len(both)} written with both directions in different places; {READ} read, all the two sides of one rule')
rep('T2', not two, f'{len(u)} cells written with a unit, {len(two)} with two different ones')
rep('T3', not miss3, f'{len(P)} later items correct, narrow or complete an earlier one; {len(miss3)} traces do not say so')
rep('T4', not miss4, f'{sum(v in ("corrects", "retracts", "correcting") for v in P.values())} of them correct it; {len(miss4)} items do not say so')
print('ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
