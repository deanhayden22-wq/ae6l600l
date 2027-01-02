#!/usr/bin/env python3
"""Plan row 921, item 1122: items 981, 986 and 987 of the other line worked out again from the same logs, with rules of my own, written before their scripts were read.

  Raw logger files only (log0*.csv), read from the main checkout.  load = MAF x 60 / rpm.  A knock step = FBKC lower than one row before by 1 degree or more; steps less than 2 s apart are one event.
  S1  gear changes: pedal let go (under 5 %) for 0.15 to 2.0 s at over 8 mph, pressed again over 12 %, rpm per mph at least 12 % lower 0.5 s later than before the lift.  Looked at: the 3 s after the press.
      Counted only when a row of them lies in 1800..3200 rpm, load 0.85..1.35.  Knocked = a knock step in those rows.
  S2  the cells of base timing that the newest 20.19g raises over 20.19f: seconds in them, knock steps in them, and seconds at a timing at least as high as the new file would give (base + knock advance x IAM, without and with the middle coolant and air term)
      20.19e and 20.19f have the same base timing in these cells [printed]
  S3  the pedal cells that the newest 20.19g raises: seconds, events, and the rate elsewhere under load (load over 0.8, 2000..5500 rpm), tunes from 20.18a on"""
import collections, csv, glob, math, os, re, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
L = '/home/dean/personal/ae6l600l/logs'; COL = ('time', 'RPM', 'MPH', 'MAF', 'Accelerator', 'FBKC', 'Timing', 'IAM', 'IAT')


def read(f):
    rev = (re.search(r'20\.\d+[a-z]?', f) or [None])[0]; out = []
    with open(f, errors='replace', newline='') as h:
        r = csv.reader(h); head = next(r)
        if any(c not in head for c in COL): return f, rev, []
        ix = [head.index(c) for c in COL]
        for x in r:
            try: v = [float(x[i]) for i in ix]
            except (ValueError, IndexError): continue
            if out and not 0 < v[0] - out[-1][0] < 2: v.append(1)        # a gap: no step across it
            else: v.append(0)
            out.append(v)
    return f, rev, out


def events(R, keep):
    """Indexes of knock events whose first step is at a row for which keep is true."""
    out = []; last = -9.
    for i in range(1, len(R)):
        if not R[i][9] and R[i][5] <= R[i - 1][5] - 1:
            if R[i][0] - last > 2 and keep(i): out.append(i)
            last = R[i][0]
    return out


def dt(R, i): return 0. if i + 1 >= len(R) or R[i + 1][9] else R[i + 1][0] - R[i][0]


def load(r): return r[3] * 60 / r[1] if r[1] > 300 else 0.


def shifts(R, win=3.):
    out = []; i = 1; n = len(R)
    while i < n:
        if R[i][4] < 5 <= R[i - 1][4] and R[i][2] > 8 and R[i - 1][4] > 8:
            j = i
            while j < n and R[j][4] < 12 and R[j][0] - R[i][0] < 2.2: j += 1
            if j < n and R[j][4] >= 12 and .15 <= R[j][0] - R[i][0] <= 2.0:
                k = j
                while k < n and R[k][0] - R[j][0] < .5: k += 1
                if k < n and R[k][2] > 8:
                    a, b = R[i - 1][1] / max(R[i - 1][2], 1), R[k][1] / R[k][2]
                    if b < .88 * a:
                        w = [q for q in range(j, n) if R[q][0] - R[j][0] <= win]
                        cell = [q for q in w if 1800 <= R[q][1] <= 3200 and .85 <= load(R[q]) <= 1.35]
                        if cell: out.append((len(cell), any(q and R[q][5] <= R[q - 1][5] - 1 for q in cell), i, sum(bool(q) and R[q][5] <= R[q - 1][5] - 1 for q in w)))
            i = j
        i += 1
    return out


class Map:
    """A defined 2-D table with straight-line reading between its points; x is the first axis (load or pedal), y the second (rpm)."""
    def __init__(s, d, name, rom):
        t = d.get(name); s.x, s.y = (list(a.read(rom)) for a in (t.x_axis, t.y_axis)); v = t.read(rom); s.v = [list(r) for r in v] if isinstance(v[0], (list, tuple)) else [v[i * len(s.x):(i + 1) * len(s.x)] for i in range(len(s.y))]
    def at(s, x, y):
        def w(a, q):
            if q <= a[0]: return 0, 0.
            if q >= a[-1]: return len(a) - 2, 1.
            i = max(k for k in range(len(a) - 1) if a[k] <= q); return i, (q - a[i]) / (a[i + 1] - a[i])
        i, p = w(s.x, x); j, q = w(s.y, y); v = s.v; return (1 - q) * ((1 - p) * v[j][i] + p * v[j][i + 1]) + q * ((1 - p) * v[j + 1][i] + p * v[j + 1][i + 1])


def job(f): return read(f)


def main():
    import defs, emu_editor_limits as M, files_19g
    files_19g.put(M.ROMS); d = defs.load(); f0, g0 = M.ROMS['20.19f'], M.ROMS['20.19g newest']
    F = sorted(glob.glob(L + '/**/log0*.csv', recursive=True)); F = [f for f in F if '_stale' not in f and re.search(r'20\.1[89]', f)]
    with get_context('fork').Pool(8) as p: A = [x for x in p.imap(job, F, 1) if x[2] and x[1]]
    revs = sorted({a[1] for a in A}); hours = sum(dt(R, i) for _, _, R in A for i in range(len(R))) / 3600; print('%d logger files, %.1f hours: %s' % (len(A), hours, ', '.join('%s %d' % (r, sum(a[1] == r for a in A)) for r in revs)))
    step = sorted(dt(A[0][2], i) for i in range(len(A[0][2]))); print('one row is %.3f s (median of the first file)' % step[len(step) // 2])
    print('\nS1 gear changes through the cells'); Z = {}
    for r in revs:
        q = [(f, s) for f, v, R in A if v == r for s in shifts(R)]; Z[r] = (len(q), sum(s[1] for _, s in q), len({f for f, s in q if s[1]}), len({f for f, _ in q}))
        print('   %-7s %4d changes, %3d knocked (%.1f %%), in %d of %d files' % (r, Z[r][0], Z[r][1], 100 * Z[r][1] / max(1, Z[r][0]), Z[r][2], Z[r][3]))
    (n1, k1, *_), (n2, k2, *_) = Z.get('20.18', (0, 0, 0, 0)), Z.get('20.18a', (0, 0, 0, 0)); N, K = n1 + n2, k1 + k2
    print('   chance of %d or more of the %d knocks falling on 20.18 if both tunes were alike: %.4f' % (k1, K, sum(math.comb(n1, k) * math.comb(n2, K - k) for k in range(k1, min(n1, K) + 1)) / math.comb(N, K)))
    print('   longest run of steps in one knocked change: %s' % ', '.join('%s %s' % (r, sorted((s[3] for a in A if a[1] == r for s in shifts(a[2]) if s[1]), reverse=True)) for r in ('20.18', '20.18a', '20.19e')))
    for w in (1.5, 3.0):
        q = {r: [s for a in A if a[1] == r for s in shifts(a[2], w)] for r in ('20.18', '20.18a')}; print('   within %.1f s of the press: %s' % (w, ', '.join('%s %d of %d, two steps or more %d' % (r, sum(s[1] for s in v), len(v), sum(s[1] and s[3] > 1 for s in v)) for r, v in q.items())))
    a, b = (sum(s[1] and s[3] > 1 for s in q[r]) for r in ('20.18', '20.18a')); print('   chance of all %d with two steps or more falling on 20.18: %.4f' % (a, math.comb(n1, a) / math.comb(N, a)) if not b else '')
    B = [[Map(d, 'Base Timing Primary ' + c, r) for r in (f0, g0)] for c in ('Cruise', 'Non-Cruise')]; assert B[0][0].v == B[1][0].v and B[0][1].v == B[1][1].v; K = Map(d, 'Knock Correction Advance Max Non-Cruise', g0); base = d.get('Requested Torque Base (RPM)'); bx, bv = list(base.axes[0].read(f0)), list(base.read(f0)); P = [Map(d, 'Requested Torque (Accelerator Pedal) SI-DRIVE Sport', r) for r in (f0, g0)]; T = [Map(d, 'Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)', r) for r in (f0, g0)]
    bv = [v[0] if isinstance(v, (list, tuple)) else v for v in (bv if len(bv) == len(bx) else bv[0])]
    def lim(r): i = max([k for k in range(len(bx) - 1) if bx[k] <= r] or [0]); q = min(1., max(0., (r - bx[i]) / (bx[i + 1] - bx[i]))); return bv[i] + q * (bv[i + 1] - bv[i])
    plate = lambda k, pedal, r: T[k].at(P[k].at(pedal, r) / lim(r), r)
    for n, (a, b) in (('base timing', B[1]), ('pedal', P), ('throttle', T)):
        c = [(a.y[j], a.x[i], b.v[j][i] - a.v[j][i]) for j in range(len(a.y)) for i in range(len(a.x)) if abs(b.v[j][i] - a.v[j][i]) > .01]; print('\n%s: %d cells raised or lowered, rpm %g to %g, x %.2f to %.2f, by %.2f to %.2f' % ((n, len(c)) + tuple(f(q[i] for q in c) for i in range(3) for f in (min, max))))
    e = Map(d, 'Base Timing Primary Non-Cruise', M.ROMS['20.19e']); print('   20.19e against 20.19f in these cells: largest difference %.2f' % max(abs(e.v[j][i] - B[1][0].v[j][i]) for j in range(len(e.y)) for i in range(len(e.x)) if abs(B[1][1].v[j][i] - B[1][0].v[j][i]) > .01))
    print('\nS2 rows where the new base timing is at least 0.2 deg higher'); z = collections.defaultdict(float); ev = 0; off = []; rows = []
    for f, v, R in A:
        up = {}
        for i, r in enumerate(R):
            if 3000 < r[1] < 6000:
                l = load(r)
                if 1 < l < 3:
                    a, b = B[1][0].at(l, r[1]), B[1][1].at(l, r[1])
                    if b - a >= .2:
                        t = dt(R, i); z['all'] += t; z[v] += t; up[i] = 1
                        q = r[6] - K.at(l, r[1]) * r[7]; rows.append((q - b, t))
                        if v in ('20.19e', '20.19f'): off.append(q - a)
        ev += len(events(R, lambda i: i in up))
    off.sort(); mid = off[len(off) // 2]; z['as high'] = sum(t for q, t in rows if q >= 0); z['fair'] = sum(t for q, t in rows if q >= mid)
    print('   %.1f minutes in %.1f hours (%s); knock events in them: %d; seconds at the new timing or more: %.0f' % (z['all'] / 60, hours, ', '.join('%s %.0f s' % (r, z[r]) for r in revs), ev, z['as high']))
    print('   the coolant and air terms take a middle %.2f deg there (20.19e and f against their own map); with that allowed for, seconds at the new timing or more: %.0f' % (mid, z['fair']))
    print('\nS3 rows where the new file asks for more torque or plate at mid pedal (2 points of plate or more), tunes from 20.18a on'); m = [0., 0, set()]; o = [0., 0]; H2 = 0.; n = 0
    for f, v, R in A:
        if v == '20.18': continue
        n += 1; mid = {}; oth = {}
        for i, r in enumerate(R):
            t = dt(R, i); H2 += t
            if 1500 < r[1] < 6500 and r[4] > 20:
                x = [plate(k, r[4], r[1]) for k in (0, 1)]
                if x[1] - x[0] >= 2: mid[i] = 1; m[0] += t; continue
            if 2000 <= r[1] <= 5500 and load(r) > .8: oth[i] = 1; o[0] += t
        e = len(events(R, lambda i: i in mid)); m[1] += e; o[1] += len(events(R, lambda i: i in oth))
        if e: m[2].add(f)
    print('   in them: %.0f s in %.1f hours = %.0f s an hour; %d events in %d of %d files = %.0f an hour; other driving under load: %.0f s, %d events = %.0f an hour' % (m[0], H2 / 3600, m[0] / (H2 / 3600), m[1], len(m[2]), n, m[1] / m[0] * 3600, o[0], o[1], o[1] / o[0] * 3600))


if __name__ == '__main__': main()
