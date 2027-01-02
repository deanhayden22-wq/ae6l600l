#!/usr/bin/env python3
"""One command after a drive: runs the log scripts one after the other and puts the short answer on top.

    python3 scripts/after_a_drive.py "logs/<folder>"            short answer, then everything
    python3 scripts/after_a_drive.py "logs/<folder>" --short    the short answer only

Runs check_19g.py (is every edit in and does it act), check_car.py (is the car in order), score_log.py (knock by zone), knock_or_noise.py, which_cylinder.py and loud_cylinder.py (need the knock channels of logs/logcfg.txt), alarms.py (what means stop and look, item 1292), and looks at the warm idle itself
(items 1258 and 1263: airflow under 4.35 g/s = air conditioning off).  Logs are only read.  Plan row 1276, item 1276.
"""
import csv, glob, os, re, statistics as st, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H]; RUN = ('check_19g', 'check_car', 'score_log', 'knock_or_noise', 'which_cylinder', 'loud_cylinder')
WANT = (('timing', 11.9, 1.0), ('airflow', 3.77, .3), ('plate', 1.98, .6), ('trim', 1.6, 4.5))   # 20.19e, air conditioning off, item 1263; the width is the middle 80 of 100, rounded up


def idle(files):
    o = []
    for f in files:
        B = []; run = 0
        for q in csv.DictReader(open(f, errors='replace')):
            try: r, m, v, a, e, t, k, l, p, c, g = [float(q[x]) for x in ('RPM', 'MAF', 'MPH', 'Accelerator', 'ECT', 'Timing', 'FBKC', 'FLKC', 'Throttle', 'AFC', 'AFL')]
            except (KeyError, TypeError, ValueError): continue
            run = run + 1 if v < 1 and a < .3 and e > 175 and 770 <= r <= 840 else 0
            if run <= 75: B = []; continue
            B.append((t - k - l, m, p, c + g))
            if len(B) == 50: o.append([st.mean(x[i] for x in B) for i in range(4)]); B = []
    off = [x for x in o if x[1] < 4.35]; on = [x for x in o if x[1] > 4.75]; s = f'warm idle: {len(off) / 30:.1f} minutes with the air conditioning off, {len(on) / 30:.1f} on'
    if len(off) < 10: return s + '; under 20 s off, not judged'
    w = [(n, st.median(x[i] for x in off), a, d) for i, (n, a, d) in enumerate(WANT)]; return s + '; off: ' + ', '.join(f'{n} {v:.1f} (20.19e {a:.1f}{"" if abs(v - a) <= d else ", LOOK"})' for n, v, a, d in w)


def new_bytes(files):
    """the four one-byte channels of item 1277: what they say about items 1258 (air conditioning), 901 (neutral, clutch) and 1252 (throttle closed)"""
    A = [0, 0]; N = [0, 0]; C = [0, 0]; T = [0, 0]; n = 0
    for f in files:
        B = []; run = 0
        for q in csv.DictReader(open(f, errors='replace')):
            try: ac, tc, ne, cl, r, m, v, a, e = [float(q[x]) for x in ('ACon', 'ThrClosed', 'Neutral', 'Clutch', 'RPM', 'MAF', 'MPH', 'Accelerator', 'ECT')]
            except (KeyError, TypeError, ValueError): continue
            n += 1; run = run + 1 if v < 1 and a < .3 and e > 175 and 770 <= r <= 840 else 0; B = B + [(m, ac)] if run > 75 else []
            if len(B) == 50:
                x = st.mean(b[0] for b in B)
                if x < 4.35 or x > 4.75: A[(x > 4.75) == (st.mean(b[1] for b in B) > .5)] += 1
                B = []
            if v > 15 and a > 5 and any(abs(r / v - g) < .02 * g for g in (186, 102, 82, 62, 38)): N[ne == 0] += 1; C[cl == 0] += 1
            if a < .3 and v > 15: T[tc == 1] += 1
    if not n: return 'A/C, neutral, clutch and throttle-closed bytes: not in these logs; use logs/logcfg.txt of item 1277'
    p = lambda x: f'{100 * x[1] / sum(x):.0f} % of {sum(x)}' if sum(x) else 'no rows'
    return f'bytes of item 1277: air conditioning agrees with the airflow rule {p(A)} idles; driving in gear with the pedal down: neutral byte 0 in {p(N)} rows, clutch byte 0 in {p(C)} (near 100 = they are what we think); pedal up over 15 mph: throttle-closed byte 1 in {p(T)}'


def main(a):
    short = '--short' in a; L = [x for x in a if not x.startswith('--')]
    if not L: print(__doc__); return 2
    F = sorted(f for p in L for f in (glob.glob(os.path.join(glob.escape(p), 'log[0-9]*.csv')) if os.path.isdir(p) else [p]) if '_stale' not in f and os.path.isfile(f))
    if not F: print('no log files in ' + ', '.join(L)); return 2
    O = {}; bad = []
    for n in RUN:
        r = subprocess.run([sys.executable, os.path.join(H, n + '.py'), *L], capture_output=True, text=True); O[n] = (r.stdout + r.stderr).rstrip()
        if 'Traceback' in r.stderr: bad.append(n)
    g = O['check_19g'].splitlines(); s = O['score_log'].splitlines(); print(f'SHORT, {len(F)} log files'); pick = lambda w: [x.split('  ->  ')[0].split(',')[0].split(':')[0].strip() for x in g if re.search(r'->  ' + w, x)]
    import alarms; print('\n'.join('  ' + x for x in alarms.lines(F)))
    for l in g:
        if re.match(r'1 ', l): print('  tune: ' + l[3:])
    print('  edits as forecast: ' + ('; '.join(pick('AS FORECAST')) or 'none')); print('  edits not seen: ' + ('; '.join(x for x in pick('(?!AS FORECAST|too few)')) or 'none')); print('  too few rows for: ' + ('; '.join(pick('too few')) or 'none'))
    for i, l in enumerate(s):
        if ' min, ' in l and i: print(f'  knock, {s[i - 1].split(",")[0]}: {l.strip()}')
    c = O['check_car'].splitlines(); print('  car: ' + (c[-1] if c else 'no answer')); [print('    ' + x.strip()) for x in c if re.match(r'\s*look', x, re.I)]; print('  ' + idle(F))
    print('  ' + new_bytes(F))
    import fault_modes as FM; h = [f'{k} {o[k][0]:.0f} s, {os.path.basename(f)} t {o[k][1]:.0f} ({FM.MARKS[k][1]})' for f, o in map(FM.one, F) for k in FM.MARKS if o[k][0] >= FM.MARKS[k][0]]; print('  fault modes (item 1721): ' + ('; '.join(h) or 'no mark of a stored code'))
    for n in ('knock_or_noise', 'which_cylinder', 'loud_cylinder'): print(f'  {n}: ' + (O[n].splitlines() or ['no answer'])[-1])
    if bad: print('  STOPPED WITH AN ERROR: ' + ', '.join(bad))
    if not short:
        for n in RUN: print(f'\n===== {n}.py\n{O[n]}')
    return 1 if bad else 0


if __name__ == '__main__': sys.exit(main(sys.argv[1:]))
