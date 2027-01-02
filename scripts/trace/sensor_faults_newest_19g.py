#!/usr/bin/env python3
"""Plan row 920, item 1121: a sensor fails while driving: 20.19f against the newest 20.19g (fb8cf11), whole program.

  Each of twelve sensor inputs goes to 0 V and to 5 V after 6.5 s (the method of emu_sensor_failures.py, item 300), at half pedal 3000 and 3600 rpm (inside the pedal edit) and at full pedal.
  Pressure and airflow are given, the same for both files; the real engine would take in about 5 % more at half pedal with the new file (item 998).
  N1  the same codes in the same order, and no code in one file only      N2  the end state: what differs between the files by more than it differs without a fault
  N3  the same time to motor off, limp and fuel cut"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_sensor_failures as E, files_19g
files_19g.put(E.M.ROMS); E.STATE.update({'half 3000': dict(rpm=3000., pedal=2.2, map=1250., maf=3.0, speed=105.), 'half 3600': dict(rpm=3600., pedal=2.3, map=1400., maf=3.25, speed=120.)})
N = ('20.19f', '20.19g newest'); ST = ('half 3000', 'half 3600', 'full pedal'); OK = []


def say(n, c, t): OK.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


if __name__ == '__main__':
    J = [(n, s, q, v) for s in ST for q, v in [(None, 0)] + [(q, v) for q in E.SENSOR for v in (0, 5)] for n in N]
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 8) as p: R = {r[0]: r[1:] for r in p.imap_unordered(E.job, J, 1)}
    c = lambda k: [x for _, x in R[k][2]]; bad = []; diff = []; ev = []
    for s in ST:
        a, b = (R[(n, s, None, 0)][1] for n in N); print('%-10s no fault     %s' % (s, ', '.join('%s %.1f / %.1f' % (k, a[k], b[k]) for k in a if abs(a[k] - b[k]) > .05)))
        for q in E.SENSOR:
            for v in (0, 5):
                x, y = (R[(n, s, q, v)] for n in N); u, w = x[1], y[1]; cx, cy = (c((n, s, q, v)) for n in N)
                if cx != cy: bad.append((s, q, v, cx, cy))
                d = {k: (u[k], w[k]) for k in u if k not in ('plate target', 'plate', 'torque', 'pedal', 'target psi') and abs(w[k] - u[k]) > .05 and abs((w[k] - u[k]) - (b[k] - a[k])) > max(.3, .02 * abs(u[k]))}
                e = {k: (x[4].get(k), y[4].get(k)) for k in ('motor off', 'limp', 'cut', 'MAP flag') if x[4].get(k) != y[4].get(k)}
                if d: diff.append((s, q, v, d))
                if e: ev.append((s, q, v, e))
                print('%-10s %-17s %d V  %-34s plate %5.1f / %5.1f  timing %5.1f / %5.1f  duty %4.0f / %4.0f  load %.2f / %.2f  injector %6.0f / %6.0f' % (s, q, v, ' '.join(cx[:4]), u['plate'], w['plate'], u['timing'], w['timing'], u['duty'], w['duty'], u['load'], w['load'], u['inj us'], w['inj us']))
    say('N1', not bad, 'the same codes in the same order in both files' if not bad else 'codes differ: %s' % bad)
    say('N2', not diff, 'end states that differ by more than without a fault: %s' % (diff or 'none'))
    say('N3', not ev, 'motor off, limp and fuel cut come at the same time' if not ev else 'times differ: %s' % ev)
    print('ALL PASS' if all(OK) else 'NOT ALL PASS', len(OK))
