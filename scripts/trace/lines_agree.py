#!/usr/bin/env python3
"""Plan row 1201, item 1201: do the findings of this line (items 972 to 1200) agree with those of the other three lines on the same subject?  Goes on from item 1115 (lane4), which compared the lines some hours earlier.

  Each pair: a number read out of the other line's item and one out of ours, by text, and how far apart they may be.      M1  pairs      M2  page lines changed here whose old text still stands in another line: git takes the changed one in a merge, unless that line changed it too      Reads git branches only.
"""
import math, os, re, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__)); OK = []
def git(*a): return subprocess.run(['git', *a], cwd=H, capture_output=True, text=True).stdout
def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


def items(ref): t = git('show', ref + ':docs/corrections.md'); return {int(m.group(1)): m.group(0) for m in re.finditer(r'^## (\d+)\. .*?(?=^## \d+\. |\Z)', t, re.M | re.S)}


if __name__ == '__main__':
    R = {'first': 'origin/batch-70-rows-2027-01-01', 'tandem': 'origin/tandem-batch-75-rows-2027-01-02', 'lane4': 'origin/lane4-newest-19g-everywhere-2027-01-02'}; I = {k: items(v) for k, v in R.items()}; O = {int(m.group(1)): m.group(0) for m in re.finditer(r'^## (\d+)\. .*?(?=^## \d+\. |\Z)', open(os.path.join(H, '..', '..', 'docs', 'corrections.md'), encoding='utf-8').read(), re.M | re.S)}
    num = lambda s, p: [float(x.replace('−', '-')) for x in re.search(p, s, re.S).groups()]
    P = [('knock steps in the new pedal range, a minute', 'lane4', 1109, r'(\d+) s since 20\.18a with (\d+) knock steps', 987, r'(\d+) events in (\d+) s', 'rate'),
         ('plate added at half pedal, points', 'lane4', 1119, r'\*\*Throttle:\*\* \+1 to \+([\d.]+) points', 994, r'adds 5 to ([\d.]+) points', .5),
         ('fuel after a cut: command now / with 20.19g against wideband now / then', 'lane4', 1110, r'commanded ([\d.]+) instead of ([\d.]+)', 989, r'now (\d+\.\d) at 0\.8 s, forecast (\d+\.\d)', 'ratio'),
         ('pull at a press, 3rd gear, degrees', 'first', 699, r'coasting to 65 % in 0\.1 s \| −(\d+)°', 629, r'20\.19f \| [\d.]+ \| [\d.]+ \| ([\d.]+)', 1)]
    bad = 0
    for n, l, a, p, b, q, tol in P:
        x, y = num(I[l][a], p), num(O[b], q)
        if tol == 'rate': r1, r2 = x[1] / x[0] * 60, y[0] / y[1] * 60; u = math.sqrt(x[1]) / x[0] * 60 + math.sqrt(y[0]) / y[1] * 60; ok = abs(r1 - r2) < u; t = f'{r1:.1f} (item {a}) and {r2:.1f} (item {b})'
        elif tol == 'ratio': r1, r2 = x[0] / x[1], y[1] / y[0]; ok = abs(r1 - r2) < .02; t = f'x {r1:.3f} (item {a}) and x {r2:.3f} (item {b})'
        else: ok = abs(x[0] - y[0]) <= tol; t = f'{x[0]:g} (item {a}) and {y[0]:g} (item {b})'
        bad += not ok; print(f'     {n}: {t} {"agree" if ok else "DIFFER"}')
    say('M1', not bad, 'the numbers agree'); base = git('merge-base', R['lane4'], 'HEAD').strip(); f = 'docs/next-steps-with-the-car.md'; o, me = git('show', base + ':' + f).split('\n'), open(os.path.join(H, '..', '..', f), encoding='utf-8').read().split('\n')
    gone = [x for x in o if x.strip() and x not in me]; both = {k: [x[:90] for x in gone if x not in git('show', v + ':' + f).split('\n')] for k, v in R.items()}; say('M2', len(gone) < 20, f'{f}: {len(gone)} lines of the common start changed here; changed in another line too (to join by hand): {both}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
