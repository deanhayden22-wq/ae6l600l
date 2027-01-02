#!/usr/bin/env python3
"""Plan row 730, item 930: why engine speed sometimes dips under 600 rpm when the clutch goes in, and mostly does not.

  a return = warm, pedal closed for a second, engine speed falls through 1100 rpm.  Dip = the lowest speed in the 2.5 s after.  Air now = MAF x 1000 / rpm (g per 1000 turns x 16.7).
  learned air of a log = what the plate holds over pedal table + air floor while driving at a steady light pedal (method of item 910), in units of the floor table
  L1  how often, by folder      L2  by learned air of the log      L3  by how fast the speed falls      L4  plate and air while it falls, dips against the rest      L5  how they end
Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
import second_read_plate_target as P
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median
K = ('time', 'RPM', 'ECT', 'MPH', 'Accelerator', 'Throttle', 'Timing', 'MAF', 'IPW', 'AFR', 'IAT'); ROMS = dict(M.ROMS)                                                                         # a copy: P.log reads M.ROMS, which is changed below


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    n = re.search(r'20\.1\d[a-g]?', f).group(); R = []; o = []; i = 30
    P.M.ROMS = dict(ROMS, **{'20.19c': ROMS[n], '20.19e': ROMS[n]}); a = [x[2] for x in P.log(f)[1]]            # P.log picks one of these two names
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    while i < len(R) - 110:
        if R[i][2] > 165 and R[i][1] < 1100 <= R[i - 1][1] and max(x[4] for x in R[i - 25:i + 20]) <= .3 and R[i + 62][0] - R[i - 25][0] < 4.5:
            A = R[i:i + 62]; k = min(range(len(A)), key=lambda j: A[j][1]); D = R[i - 20:i + 30]; at = [x for x in D if 800 <= x[1] < 1300 and x[0] <= A[k][0]]
            o.append(dict(low=A[k][1], t=R[i][0], dt=A[k][0] - R[i][0], slope=(R[i][1] - R[i - 8][1]) / (R[i][0] - R[i - 8][0]), plate=md(x[5] for x in at) if at else None, air=md(x[7] * 1000 / x[1] for x in at) if at else None, tim=md(x[6] for x in at) if at else None, mph=R[i][3], iat=R[i][10], after=max(x[1] for x in R[i + k:i + k + 50]), afr=max(x[9] for x in A[:k + 1]))); i += 62
        i += 1
    return f[len(LOGS):], md(a) if len(a) > 150 else None, o


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv')), 1)
    G = collections.defaultdict(list); O = []; sh = lambda q: sum(x['low'] < 600 for x in q) / len(q)
    for f, a, o in Z:
        for x in o: x['f'] = f; x['a'] = a; O.append(x); G[f.split('/')[0]].append(x)
    print('   folder: returns, share under 600 rpm, middle of the lowest speeds, learned air of its logs')
    for k, q in G.items():
        if len(q) > 5: print(f'     {k:24}{len(q):4} {sh(q):5.0%} {md(x["low"] for x in q):6.0f}   ' + ' '.join(sorted({f'{x["a"]:.2f}' for x in q if x['a'] is not None})))
    for nm, key, B in (('learned air', 'a', ((-2, .6), (.6, 1.2), (1.2, 2), (2, 9))), ('fall of engine speed, rpm a second', 'slope', ((-3000, -1000), (-1000, -700), (-700, -400), (-400, 50))), ('plate at 1300 to 800 rpm', 'plate', ((0, 3), (3, 4), (4, 5), (5, 6), (6, 12))), ('air per turn', 'air', ((0, 4), (4, 4.5), (4.5, 5), (5, 6), (6, 20))), ('timing', 'tim', ((-20, 11), (11, 14), (14, 18), (18, 40))), ('intake air F', 'iat', ((0, 60), (60, 90), (90, 120), (120, 200)))):
        print(f'   by {nm}: ' + ', '.join(f'{a} to {b}: {sh(q):.0%} of {len(q)} ({md(x["low"] for x in q):.0f})' for a, b in B for q in [[x for x in O if x[key] is not None and a <= x[key] < b]] if q))
    L = [(f, a, [x for x in o]) for f, a, o in Z if a is not None and len(o) >= 3]; J = [x for x in L if re.match('[78]-', x[0])]; N = [x for x in L if not re.match('[78]-', x[0])]
    for f, a, o in sorted(J, key=lambda x: x[1]): print(f'     {f:34} learned {a:.2f}: {sum(x["low"] < 600 for x in o)} of {len(o)}, fall {md(x["slope"] for x in o):.0f}, plate {md([x["plate"] for x in o if x["plate"]] or [0]):.1f}, air {md([x["air"] for x in o if x["air"]] or [0]):.1f}')
    al = lambda q: [x for z in q for x in z[2]]; lo, hi, no = al([x for x in J if x[1] < 1.4]), al([x for x in J if x[1] >= 1.4]), al(N)
    print('   July and August:', f'learned under 1.4 {sh(lo):.0%} of {len(lo)}, 1.4 or more {sh(hi):.0%} of {len(hi)}; November and December {sh(no):.0%} of {len(no)}')
    for a, b in ((-3000, -900), (-900, -500), (-500, 50)): print(f'     fall {a} to {b}: ' + ' / '.join(f'{sh(q):.0%} of {len(q)}' for w in (lo, hi, no) for q in [[x for x in w if a <= x['slope'] < b]] if q))
    say('L1', .02 < sh(O) < .15, f'{sum(x["low"] < 600 for x in O)} of {len(O)} returns dip under 600 rpm ({sh(O):.0%})')
    say('L2', sh(lo) > 4 * sh(hi), f'in the hot months {sh(lo):.0%} in the {sum(x[1] < 1.4 for x in J)} logs with little learned air against {sh(hi):.0%} in the other {sum(x[1] >= 1.4 for x in J)}')
    f = lambda w, a, b: [x for x in w if a <= x['slope'] < b]; say('L3', all(sh(f(lo, *c)) > 3 * sh(f(hi, *c)) for c in ((-3000, -900), (-900, -500))) and sh(f(hi, -3000, -900)) > 3 * sh(f(hi, -500, 50)), 'at the same speed of fall too; and a fast fall dips more with either')
    d = [x for x in O if x['low'] < 600]; r = [x for x in O if x['low'] >= 700 and x['slope'] < -500]; g = lambda q, k: md(x[k] for x in q if x[k] is not None); say('L4', g(d, 'plate') < g(r, 'plate'), f'while it falls: plate {g(d, "plate"):.1f} against {g(r, "plate"):.1f}, air {g(d, "air"):.1f} against {g(r, "air"):.1f}, timing {g(d, "tim"):.0f} against {g(r, "tim"):.0f} (dips against fast falls that stay over 700)')
    say('L5', all(x['after'] > 600 for x in d), f'all {len(d)} dips recover, lowest {min(x["low"] for x in d):.0f} rpm, {md(x["dt"] for x in d):.1f} s after 1100 rpm; {sum(x["mph"] > 3 for x in d)} of them still rolling')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
