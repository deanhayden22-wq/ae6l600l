#!/usr/bin/env python3
"""Row 263: the checks repaired after running all emulation scripts once more. The full run is scripts/trace/run_all_emulations.py (about an hour)."""
import glob, hashlib, re, subprocess, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import run_all_emulations as R
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


if __name__ == '__main__':
    import os; os.chdir(R.ROOT)
    fixed = ['emu_rtos_core.py', 'emu_launch_closure.py', 'emu_ssm_ids.py', 'emu_old_names_in_notes.py', 'emu_definition_fuel_tables.py']
    with R.ThreadPoolExecutor(3) as p: r = dict(p.map(R.one, ['scripts/trace/' + f for f in fixed]))
    report('A1', not any(r.values()), f'repaired scripts pass: {[f for f in fixed if not r[f]]}')
    now = hashlib.md5(open(glob.glob('rom/*20.19e*.bin')[0], 'rb').read()).hexdigest()
    pins = [f for f in R.KNOWN if R.KNOWN[f] == R.PIN]
    old = [f for f in pins if now not in open('scripts/trace/' + f).read()]
    report('A2', len(old) == 10 == len(pins), f'{len(old)} scripts name an older 20.19e build than the one in the repo ({now[:8]}), left as they are')
    names = {os.path.basename(f) for f in glob.glob('scripts/trace/emu_*.py')}
    report('A3', set(R.KNOWN) <= names, f'{len(names)} scripts, {len(R.KNOWN)} with a known reason')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
