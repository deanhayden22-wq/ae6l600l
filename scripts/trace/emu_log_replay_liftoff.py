#!/usr/bin/env python3
"""Lift-off, fuel cut, clutch-lift timing pull: the whole program on stretches of the car's logs."""
import os, statistics as st, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import log_replay as P
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'log_extracts'); OK = []


def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


def coast(name, rom, force=None):
    rows = P.load(f'{D}/{name}.csv'); a, b, t = [], [], []
    for r, o, R in P.replay(rom, rows, trims=True, force=force):
        a.append(r['IPW'] == 0); b.append(o['IPW'] == 0); t.append(o['Timing'] - r['Timing'])
    i = a.index(True); return a, b, [t[k] for k in range(i + 6, len(a) - 1) if a[k] and a[k + 1]], (b.index(True) if any(b) else None), i


def shift(name, t0, clutch=True):
    rows = P.load(f'{D}/{name}.csv'); R = P.Replay('20.19c', rows[0], trims=True); d = []; pull = 0.
    for r in rows:
        down = int(clutch and r['time'] >= t0 - .021 and r['Accelerator'] < 1); R.e.set({0x65D0: down, 0x65B4: down})
        if clutch and abs(r['time'] - t0) < .021: R.e.set({0x6634: 12.})          # rpm rising by 12 in half a turn, once: too short for a 25 Hz log
        else: R.e.free(0x6634)
        o = R.step(r); pull = max(pull, R.e.f(0x7EC8))
        if r['time'] > t0 + .03 and r['Accelerator'] < 1 and r['time'] < t0 + .65: d.append(o['Timing'] - r['Timing'])
    return st.median(d), max(map(abs, d)), pull


if __name__ == '__main__':
    a, b, t, sb, sa = coast('coast_20.19e_1356', '20.19e')
    report('L1', abs(sb - sa) <= 1 and sum(x and y for x, y in zip(a, b)) >= .95 * sum(a) and max(map(abs, t)) < 1, f'highway lift, 20.19e: cut starts at row {sa} in the log, {sb} in the program; {sum(a)} rows cut in the log, {sum(b)} in the program; timing on the 20 degree level within {max(map(abs, t)):.2f}')
    a, b, t, sb, sa = coast('coast_20.19c_2020', '20.19c')
    report('L2', sb is not None and abs(sb - sa) <= 3, f'5th gear, 2030 rpm: cut starts at row {sa} in the log, {sb} in the program')
    a, b, t, sb, sa = coast('coast_20.19c_2020', '20.19c', {0x65BF: 1})
    report('L3', sb is None or sum(x and y for x, y in zip(a, b)) < .2 * sum(a), f'the same with the power steering switch on: {sum(b)} rows cut in the program')
    for n, t0, lim in (('1175', 1175.88, .5), ('1198', 1198.0, .5), ('1210', 1210.44, 2.)):          # 1210: pressure falls 100 mmHg per log row there, and the pull is set by pressure
        m0, _, _ = shift(f'shift_20.19c_{n}', t0, False); m1, w, p = shift(f'shift_20.19c_{n}', t0)
        report('L4', m0 > 7 and abs(m1) < lim, f'gear change at {n} s: timing off by {m0:.1f} with the clutch up, {m1:.2f} (largest {w:.2f}) with the clutch down; pull {p:.2f} degrees')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
