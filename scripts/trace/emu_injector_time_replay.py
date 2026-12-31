#!/usr/bin/env python3
"""Injector time from log channels by item 115's formula, against the log and against the whole program."""
import glob, os, statistics as st, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import defs, emu_editor_limits as M, log_replay as P
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'log_extracts'); OK = []; d = defs.load()


def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


def dead(rom, volts=14.):
    t = d.get('Injector Latency_'); v = [6.5, 9., 11.5, 14., 16.5]; z = t.read(rom)[1]
    i = max(k for k in range(4) if v[k] <= volts); return z[i] + (z[i + 1] - z[i]) * (volts - v[i]) / (v[i + 1] - v[i])


FLOW = {}
def formula(rom, load, ffb, afc, afl):
    k = id(rom)
    if k not in FLOW: FLOW[k] = (d.get('Injector Flow Scaling').read_raw(rom)[0] / 1000, dead(rom))
    return 14.7 / ffb * (1 + (afc + afl) / 100) * load * FLOW[k][0] + FLOW[k][1]


if __name__ == '__main__':
    e, c = M.ROMS['20.19e'], M.ROMS['20.19c']
    report('J1', abs(dead(e) - .80625) < 1e-4 and dead(e) == dead(c), f'dead time at 14 V {dead(e):.4f} ms in both builds')
    A = []; B = []
    for p in sorted(glob.glob(D + '/20.19?_*.csv')):
        rom = '20.19e' if '20.19e' in p else '20.19c'
        for i, (r, o, R) in enumerate(P.replay(rom, P.load(p), trims=True)):
            if i < 10 or r['IPW'] <= 0 or o['IPW'] <= 0: continue
            A.append(o['IPW'] / formula(M.ROMS[rom], o['load'], o['FFB'], r['AFC'], r['AFL'])); B.append(r['IPW'] - formula(M.ROMS[rom], r['load'], r['FFB'], r['AFC'], r['AFL']))
    A.sort(); q = lambda v, p: v[int(p * (len(v) - 1))]
    report('J2', q(A, .02) > .9 and q(A, .98) < 1.1 and abs(st.median(A) - 1) < .03, f'{len(A)} rows: program / formula {q(A, .02):.3f} to {q(A, .98):.3f} (2 to 98 %), middle {st.median(A):.3f}; the per-injector table is not in the formula')
    report('J3', abs(st.median(B)) < .256, f'log minus formula, middle {st.median(B):.2f} ms')
    comp = [v for k in 'ABCD' for row in d.get(f'Per Injector Pulse Width Compensation {k}').read(e) for v in row]
    report('J4', min(comp) > -10.2 and max(comp) < 8.7, f'per-injector tables {min(comp):.2f} to {max(comp):.2f} %')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
