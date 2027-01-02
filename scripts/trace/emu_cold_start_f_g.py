#!/usr/bin/env python3
"""Plan rows 1255 and 1257, item 1255: what does 20.19g change against 20.19f in a cold start and at warm idle with the air conditioning on?

  The seven logged starts of item 1244, every logged pedal, rpm and airflow, through 20.19f and the 20.19g of origin/main (sha256 2434179d4b43, the one to flash; the file of that name on this branch is an older one); then warm idle (900 rpm asked, 85 C) with the air conditioning bytes off and on through 20.19c, f and g.
  J1  largest and mean difference in timing, mixture asked, injector time and torque asked, 20.19g less 20.19f      J2  warm idle: idle speed target, timing and idle air, air conditioning off and on, by tune      Logs are only read.
"""
import glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import window_b_in_logs as W
OK = []; K = ('Timing', 'FFB', 'IPW', 'RQTQ')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def main_g():
    import subprocess, hashlib, emu_editor_limits as M
    b = subprocess.run(['git', 'show', 'origin/main:rom/AE5L600L 20g rev 20.19g.bin'], capture_output=True, cwd=H).stdout; assert hashlib.sha256(b).hexdigest().startswith('2434179d4b43'), 'not the 20.19g of main'; M.ROMS['20.19g'] = b


def run(k):
    import log_replay as P
    main_g()
    (n, f, rows, ect, t0), v = k; R = P.ColdStart(v, rows[0]); o = []; last = rows[0]['time']
    for r in rows:
        dt = r['time'] - last; last = r['time']; R.e.set({0x65C0: int(r['MPH'] < 2), 0x65D0: int(r['MPH'] < 2)}); q = R.step(r, ms=max(10, round((dt if 0 < dt < 1 else .04) * 100) * 10)); o.append((r['time'] - t0, [q[x] for x in K]))
    return f, v, o


def idle(k):
    import log_replay as P
    main_g()
    v, ac, rpm = k; r = {'RPM': rpm, 'MAF': 4., 'mrp': -9.5, 'ATM(psi)': 14.3, 'MPH': 0., 'Accelerator': 0., 'Throttle': 2.5, 'ECT': 185., 'IAT': 95., 'AFC': 0., 'AFL': 0.}; R = P.Replay(v, r, force={0x65C0: 1, 0x65D0: 0, 0x5BE3: ac, 0x5BE2: ac}, trims=True); q = R.step(r, ms=3000); e = R.e
    return k, (e.f(0x895C), q['Timing'], e.f(0x8A5C))


if __name__ == '__main__':
    F = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*/log[0-9]*.csv'))) if '_stale' not in f]
    with Pool(3) as p: C = [c for c in p.map(W.find, F, 4) if c]; J = p.map_async(idle, [(v, a, r) for v in ('20.19c', '20.19f', '20.19g') for a in (0, 1) for r in (750., 900., 1000.)], 1); D = {(f, v): o for f, v, o in p.imap_unordered(run, [(c, v) for c in C for v in ('20.19f', '20.19g')], 1)}; I = dict(J.get())
    for c in C:
        a, b = D[c[1], '20.19f'], D[c[1], '20.19g']; t = []
        for i, k in enumerate(K): d = [(y[1][i] - x[1][i], x[0]) for x, y in zip(a, b) if x[0] > .5]; m = max(d, key=lambda z: abs(z[0])); t.append(f'{k} {m[0]:+.2f} at {m[1]:.0f} s (mean {st.mean(z[0] for z in d):+.2f})')
        print(f'     {c[1]}, coolant {c[3]} F: largest difference ' + '; '.join(t))
    say('J1', len(D) == 2 * len(C), f'{len(C)} starts')
    for v in ('20.19c', '20.19f', '20.19g'): print(f'     warm idle {v}: ' + '; '.join(f'A/C {"on" if a else "off"}: target {I[v, a, 900.][0]:.0f} rpm, timing ' + ' / '.join(f'{I[v, a, r][1]:.1f}' for r in (750., 900., 1000.)) + f' at 750 / 900 / 1000 rpm, air term {I[v, a, 900.][2]:.2f}' for a in (0, 1)))
    say('J2', all(abs(I['20.19f', a, r][j] - I['20.19g', a, r][j]) < .05 for a in (0, 1) for r in (750., 900., 1000.) for j in range(3)), '20.19g and 20.19f are the same at warm idle, air conditioning off and on'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
