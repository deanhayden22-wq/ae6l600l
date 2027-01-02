#!/usr/bin/env python3
"""Plan row 775, item 975: did the new airflow curve of 20.19f do its job on the car?

  need = how far the curve of the tune is off: in closed loop (1 + (AFC + AFL) / 100) x front AFR / 14.7, in open loop (1 + AFL / 100) x wideband (0.16 s later) / FFB.  Over 1 = the curve reads too little air (lean without trims).
  Warm, 60 s after a start, airflow steady within 8 % for 0.5 s, moving, front sensor over 14.2 in closed loop (item 934).  20.19f: 12-31.  20.19e: 12-9, 11-24 and 11-28, the nearest in air temperature.
  C1  what the curve changed      C2  closed loop: need by sensor volts, both tunes      C3  open loop: the same      C4  does need x curve agree: the same true air from both tunes?      C5  forecast for the curve of 20.19g, from the true air of both      Logs and bins are only read.
"""
import bisect, collections, csv, glob, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
L = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; CUR = {r: tuple(struct.unpack('>54f', M.ROMS[r][a:a + 216]) for a in (887748, 887964)) for r in ('20.19e', '20.19f', '20.19g')}


def air(r, v): X, Y = CUR[r]; i = min(max(bisect.bisect(X, v), 1), 53); return Y[i - 1] + (Y[i] - Y[i - 1]) * (v - X[i - 1]) / (X[i] - X[i - 1])


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; r = os.path.basename(os.path.dirname(f)).split()[-1]; t0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MPH', 'MAF', 'MAF(V)', 'AFR', 'AFC', 'AFL', 'wbo2', 'FFB', 'IPW', 'ECT')])
        except Exception: pass
    for i in range(14, len(R) - 6):
        x = R[i]
        if x[1] < 260: t0 = x[0]
        if i % 3 or x[2] < 10 or x[11] < 165 or x[10] < 1 or (t0 is not None and x[0] - t0 < 60): continue
        w = [y[3] for y in R[i - 12:i + 1]]
        if max(w) > 1.08 * min(w): continue
        if x[6]: 
            if 14.2 <= x[5] < 15.5: o.append(('closed', x[4], (1 + (x[6] + x[7]) / 100) * x[5] / 14.7, x[3]))
        elif x[9] < 14.5 and all(y[6] == 0 for y in R[i - 14:i]) and 9.5 < R[i + 4][8] < 17: o.append(('open', x[4], (1 + x[7] / 100) * R[i + 4][8] / x[9], x[3]))
    return r, f, o


def table(D, kind, r, lo=40):
    C = collections.defaultdict(lambda: collections.defaultdict(list))
    for q, f, o in D:
        if q == r:
            for k, v, n, a in o:
                if k == kind: C[int(v / .1 + 1e-6)][f].append(n)
    o = {}
    for c, w in C.items():
        v = [x for z in w.values() for x in z]
        if len(v) >= lo: o[c] = (100 * (md(v) - 1), len(v), len(w))
    return o


if __name__ == '__main__':
    with Pool(6) as p: D = p.map(log, [f for d in ('12-31 20.19f', '12-9 20.19e', '11-24 20.19e', '11-28 20.19e') for f in sorted(glob.glob(L + d + '/log[0-9]*.csv'))], 1)
    g = [(v / 10, 100 * (air('20.19f', v / 10) / air('20.19e', v / 10) - 1)) for v in range(10, 46, 2)]; say('C1', CUR['20.19f'] != CUR['20.19e'], f'20.19g has {"the same curve as" if CUR["20.19g"] == CUR["20.19f"] else "another curve than"} 20.19f, % against it: ' + ', '.join(f'{v / 20:.2f} V {100 * (air("20.19g", v / 20) / air("20.19f", v / 20) - 1):+.1f}' for v in range(20, 92) if abs(air('20.19g', v / 20) / air('20.19f', v / 20) - 1) > .002) + f';  20.19f against 20.19e, % air: ' + ', '.join(f'{v:.1f} V {x:+.1f}' for v, x in g if abs(x) > .05))
    c = {k: {r: table(D, k, r) for r in ('20.19e', '20.19f')} for k in ('closed', 'open')}
    for n, k in (('C2', 'closed'), ('C3', 'open')):
        a, b = c[k]['20.19e'], c[k]['20.19f']; both = sorted(a.keys() & b.keys()); print(f'   {k} loop: volts from, need in 20.19e, in 20.19f (rows)'); [print(f'     {v / 10:.1f} V  {a[v][0]:+5.1f} ({a[v][1]})   {b[v][0]:+5.1f} ({b[v][1]})   curve {100 * (air("20.19f", v / 10 + .05) / air("20.19e", v / 10 + .05) - 1):+.1f}') for v in both]
        m = [st.fmean(abs(t[v][0]) for v in both) for t in (a, b)] if both else [0, 0]; say(n, len(both) > 3, f'{k} loop, mean error without its sign over {len(both)} steps: 20.19e {m[0]:.1f} %, 20.19f {m[1]:.1f} %')
    d = [((1 + b[v][0] / 100) * air('20.19f', v / 10 + .05) / ((1 + a[v][0] / 100) * air('20.19e', v / 10 + .05)) - 1) * 100 for k in c for a, b in [(c[k]['20.19e'], c[k]['20.19f'])] for v in a.keys() & b.keys()]; say('C4', abs(md(d)) < 4, f'true air from 20.19f against 20.19e at the same volts: {md(d):+.1f} % in the middle, {min(d):+.1f} to {max(d):+.1f}')
    Q = {}
    for q, f, o in D:
        for k, v, n, a in o: Q.setdefault((k, int(v / .1 + 1e-6)), collections.defaultdict(list))[f].append(n * air(q, v) / air('20.19g', v))
    r = random.Random(5); e = {}; print('   20.19g: what the true air of both tunes together says its curve will show, + lean, - rich (range over logs)')
    for k in sorted(Q):
        w = {f: v for f, v in Q[k].items() if len(v) >= 15}
        if len(w) >= 3: m = [md(v) for v in w.values()]; z = sorted(st.fmean(r.choices(m, k=len(m))) for _ in range(300)); e[k] = [100 * (x - 1) for x in (st.fmean(m), z[15], z[284])]; print(f'     {k[0]:6} {k[1] / 10:.1f} V  {e[k][0]:+5.1f} ({e[k][1]:+.1f} to {e[k][2]:+.1f})  {len(m)} logs')
    say('C5', max(x[0] for x in e.values()) < 5, '20.19g, sure to be over 1 % off: ' + (', '.join(f'{k} {v / 10:.1f} V {x[0]:+.1f}' for (k, v), x in e.items() if x[2] < -1 or x[1] > 1) or 'none'))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
