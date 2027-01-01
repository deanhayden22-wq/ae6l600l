#!/usr/bin/env python3
"""Runs every scripts/trace/emu_*.py and lists what does not pass. Four at a time, about an hour.

    python3 scripts/trace/run_all_emulations.py [workers] [part of a name]

KNOWN holds scripts that stop for a known reason that is not an error in a finding."""
import glob, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
PIN = 'pinned to the 20.19e build of 2026-11-22; the repo has the later one'
KNOWN = {**{f'emu_{n}.py': PIN for n in ('base_timing', 'fn_077FA0', 'fns_01AF24_01991A', 'fns_03D856_02EB02', 'idle_speed', 'ol_enrichment', 'overrun_timing',
                                         'throttle_plate', 'timing_040528', 'timing_sum')},
         'emu_stub_shapes_a.py': 'needs the stub_classes.json of batch 2', 'emu_stub_shapes_b.py': 'needs the stub_classes.json of batch 2'}


def one(f):
    t = time.time()
    try:
        r = subprocess.run([sys.executable, f], cwd=ROOT, capture_output=True, text=True, timeout=5400, env={**os.environ, 'PYTHONPATH': 'scripts/trace:scripts'})
        out = (r.stdout + r.stderr).strip().split('\n'); bad = r.returncode != 0 or any(' FAIL ' in f' {l} ' for l in out[-40:])
    except subprocess.TimeoutExpired:
        out, bad = ['took over 90 minutes'], True
    n = os.path.basename(f)
    print(f'{"known" if bad and n in KNOWN else "FAIL " if bad else "ok   "} {time.time() - t:6.0f} s  {n}  {(KNOWN.get(n) or out[-1][:110]) if bad else ""}', flush=True)
    return n, bad


if __name__ == '__main__':
    a = sys.argv[1:]; w = int(a[0]) if a and a[0].isdigit() else 4; part = next((x for x in a if not x.isdigit()), '')
    os.chdir(ROOT); files = sorted(f for f in glob.glob('scripts/trace/emu_*.py') if part in f)
    with ThreadPoolExecutor(w) as p: res = list(p.map(one, files))
    new = [n for n, b in res if b and n not in KNOWN]; old = [n for n, b in res if b and n in KNOWN]
    print(f'{len(res)} scripts: {len(res) - len(new) - len(old)} pass, {len(old)} known, {len(new)} fail {new}'); sys.exit(bool(new))
