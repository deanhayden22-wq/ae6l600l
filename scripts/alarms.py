#!/usr/bin/env python3
"""What in a log means: stop and look.  Used by after_a_drive.py; item 1292.

    python3 scripts/alarms.py "logs/<folder>" [...]

  boost     boost over 20 psi for 0.5 s (the limit of docs/next-steps-with-the-car.md)
  knock     FBKC at -2.8 or lower, or the learned correction FLKC at -2.0 or lower under load 1.0 and more
  learning  IAM under 1.0 for 0.3 s (the first row of a log can read 0)
  lean      wideband 0.7 and more over the commanded mixture for 0.4 s, load 1.3 and more, command under 13.5, no fuel cut in the second before
  duty      wastegate duty 0 for 0.3 s with boost over 12 psi and the pedal over 60 % (boost switched off, code P0108 or the boost limit, item 358)
  hot       coolant over 225 F for 5 s
  injectors open 100 % of the time or more, rpm x pulse / 1200, in any row (item 1611)
Each hit is one line: file, time, what, and rpm, load, pedal.  Logs are only read.
"""
import csv, glob, os, sys
K = ('time', 'RPM', 'MAF', 'Accelerator', 'MAP', 'ATM(psi)', 'FBKC', 'FLKC', 'IAM', 'wbo2', 'FFB', 'wgdc', 'ECT', 'IPW')


def files(L): return sorted(f for p in L for f in (glob.glob(os.path.join(glob.escape(p), 'log[0-9]*.csv')) if os.path.isdir(p) else [p]) if '_stale' not in f and os.path.isfile(f))


def scan(f):
    """[(kind, start, seconds, worst value, rpm, load, pedal)]"""
    o = []; on = {}; cut = last = None
    with open(f, errors='replace') as h:
        for q in csv.DictReader(h):
            try: t, r, m, a, p, at, fb, fl, ia, w, c, d, e, ip = [float(q[k]) for k in K]
            except (KeyError, TypeError, ValueError): continue
            L = m * 60 / max(r, 1); b = p - at; cut = t if ip < .1 else cut; gap = last is not None and not 0 <= t - last < .5; last = t
            T = {'boost': (b > 20, .5, b), 'knock': (fb <= -2.8 or fl <= -2 and L >= 1, 0, min(fb, fl)), 'learning': (ia < 1, .3, ia), 'lean': (w - c >= .7 and L >= 1.3 and 9 < c < 13.5 and (cut is None or t - cut > 1), .4, w - c),
                 'duty': (d == 0 and b > 12 and a > 60, .3, b), 'hot': (e > 225, 5, e), 'injectors': (r * ip >= 120000, 0, r * ip / 1200)}
            for k, (hit, need, v) in T.items():
                if k in on and (gap or not hit):
                    x = on.pop(k)
                    if x[1] >= need: o.append((k, *x))
                if hit:
                    x = on.setdefault(k, [t, 0, v, r, L, a]); x[1] = t - x[0]
                    if abs(v) > abs(x[2]) if k != 'learning' else v < x[2]: x[2:] = [v, r, L, a]
    return sorted(o + [(k, *x) for k, x in on.items() if x[1] >= {'boost': .5, 'learning': .3, 'lean': .4, 'duty': .3, 'hot': 5}.get(k, 0)], key=lambda x: x[1])


def lines(F, most=12):
    A = [(os.path.basename(f)[:7], x) for f in F for x in scan(f)]
    if not A: return ['stop and look: nothing']
    return [f'STOP AND LOOK: {len(A)}'] + [f'  {n} at {x[1]:.1f} s, {x[0]} {x[3]:.2f} for {x[2]:.1f} s, {x[4]:.0f} rpm, load {x[5]:.2f}, pedal {x[6]:.0f} %' for n, x in A[:most]] + ([f'  and {len(A) - most} more: python3 scripts/alarms.py'] if len(A) > most else [])


if __name__ == '__main__':
    F = files(sys.argv[1:])
    if not F: print(__doc__); sys.exit(2)
    print('\n'.join(lines(F, 200)))
