#!/usr/bin/env python3
"""Run the check script of every corrections item in a range again, on the labels and pages as they are now.
   python3 scripts/trace/run_item_checks.py 800 894 [at a time, default 2]
The script of an item is the scripts/trace/emu_*.py its text in docs/corrections.md names.  Passed = exit code 0 and no line with FAIL."""
import os, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')


def scripts(lo, hi, skip=()):
    out = {}
    for x in re.split(r'\n## (?=\d+\. )', open(os.path.join(R, 'docs/corrections.md')).read())[1:]:
        n = int(x.split('.')[0]); m = re.search(r'scripts/trace/(emu_\w+\.py)(?: (?!\()([\w-]+))?', x)
        if lo <= n <= hi and m and m[1] not in skip: out[n] = [m[1]] + ([m[2]] if m[2] else [])
    return out


def one(job):
    n, a = job; t = time.time(); p = subprocess.run([sys.executable, os.path.join('scripts', 'trace', a[0])] + a[1:], cwd=R, capture_output=True, text=True)
    bad = [l for l in p.stdout.splitlines() if re.match(r'\s*FAIL', l)]; ok = p.returncode == 0 and not bad
    print(f'  {n} {"ok  " if ok else "FAIL"} {a[0]} {time.time() - t:.0f} s', *([' | '.join(bad)[:300] or p.stderr[-300:]] if not ok else []), flush=True)
    return n, ok, sum(l.startswith('PASS') for l in p.stdout.splitlines())


def run(lo, hi, jobs=2, skip=()):
    with ThreadPoolExecutor(jobs) as p: return list(p.map(one, scripts(lo, hi, skip).items()))


if __name__ == '__main__':
    r = run(int(sys.argv[1]), int(sys.argv[2]), int((sys.argv + [2])[3])); bad = [n for n, ok, _ in r if not ok]
    print(len(r), 'check scripts,', sum(k for *_, k in r), 'checks passed,', len(bad), 'scripts failed', bad); sys.exit(bool(bad))
