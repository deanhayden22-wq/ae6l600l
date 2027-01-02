#!/usr/bin/env python3
"""Plan row 728, item 928: does the car show the step of item 152, a closed-loop aim 0.06 lambda (0.88 AFR) richer for up to 15 s after a lean spell?

  aim = 14.7 + "CL Fueling Target Compensation A (Load)" + "... Imm. Cruise (ECT)";  value = front sensor, middle of 0.8 s, less the aim, in closed loop, by time since the injectors came back from a fuel cut of 0.3 s or more
  L1  how the value is spread 2 to 8 s after a cut, and far from any cut      L2  how long it lasts and how it ends
  L3  coolant under 70 C: the step is barred there                             L4  what it costs
Logs are only read.
"""
import csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, emu_editor_limits as M
from second_read_injector_pulse import grid, interp
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; R9 = M.ROMS['20.19e']; md = st.median
K = ('time', 'RPM', 'IPW', 'ECT', 'AFR', 'CL/OL', 'MAF', 'MAP', 'wbo2', 'Accelerator', 'AFC', 'AFL')
_d = defs.load(); _d = {t.name: t for t in (_d.tables.values() if isinstance(_d.tables, dict) else _d.tables)}


def two(n):
    t = _d[n]; ax = [[float(v) for v in a.read(R9)] for a in t.axes if a.name]; V = t.read(R9)
    f = lambda x, X: next((((x - X[i]) / (X[i + 1] - X[i]), i) for i in range(len(X) - 1) if x <= X[i + 1]), (1., len(X) - 2)) if x > X[0] else (0., 0)
    def g(x, y):
        a, i = f(x, ax[0]); b, j = f(y, ax[1]); return (V[j][i] * (1 - a) + V[j][i + 1] * a) * (1 - b) + (V[j + 1][i] * (1 - a) + V[j + 1][i + 1] * a) * b
    return g


A, C = two('CL Fueling Target Compensation A (Load)'), two('CL Fueling Target Compensation Imm. Cruise (ECT)'); G = grid(R9, 0xAB004)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; o = []; far = []; tm = {}; ends = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    D = [None] * len(R)
    for i, x in enumerate(R):
        if x[2] > 0 and x[5] == 8 and x[1] > 500:
            ld = 60 * x[6] / x[1] * G(x[7] / .01933677, x[1]); D[i] = x[4] - 14.7 - A(ld, x[1]) - C(x[3], ld)
    def sm(i):
        w = [v for v in D[max(0, i - 10):i + 11] if v is not None]; return md(w) if len(w) > 15 else None
    cut = -99.; i = 1; g = 0.
    while i < len(R):
        if R[i][2] > 0 and R[i - 1][2] <= 0:
            j = i - 1
            while j > 0 and R[j][2] <= 0: j -= 1
            L = R[i - 1][0] - R[j][0]; cut = R[i][0]
            if L >= .3:
                W = []; g = 0.; k = i
                while k < len(R) and R[k][2] > 0 and R[k][0] - cut < 60: g += R[k][6] * max(0., min(.2, R[k][0] - R[k - 1][0])); W.append((R[k][0] - cut, sm(k) if k % 5 == 0 else None, g, R[k][1])); k += 1
                W = [w for w in W if w[1] is not None]
                if W: o.append((L, R[i][3], W, [cut - x for x in ends if cut - x < 120]))
                ends.append(cut)
        elif R[i][2] > 0 and R[i][0] - cut > 30 and R[i][3] >= 170 and i % 5 == 0:
            v = sm(i)
            if v is not None: far.append(v)
        i += 1
    for i in range(5, len(R), 5):
        v = sm(i)
        if R[i][3] >= 165 and v is not None and R[i][0] - R[i - 5][0] < 1:
            z = tm.setdefault('on' if -1.15 <= v < -.55 else 'off' if abs(v) < .3 else 'other', [0., [], 0., 0.]); z[0] += R[i][0] - R[i - 5][0]; z[1].append(R[i][10] + R[i][11]); d = R[i][11] - R[i - 5][11]; z[2] += max(0, d); z[3] += min(0, d)
    return o, far, tm


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19*/log*.csv')), 1)
    O = [x for z in Z for x in z[0]]; F = [v for z in Z for v in z[1]]; warm = [x for x in O if x[1] >= 165 and x[0] >= 1]; cold = [x for x in O if x[1] < 152 and x[0] >= 1]
    B = [round(-1.5 + .15 * k, 2) for k in range(16)]
    def hist(n, q): print(f'   {n:36} {len(q):6} values, % from {B[0]} in steps of 0.15: ' + ' '.join(f'{100 * sum(b <= v < b + .15 for v in q) / len(q):3.0f}' for b in B)); return sum(-1.15 <= v < -.6 for v in q) / len(q)
    a = {}
    for u, w in ((1.5, 3), (3, 5), (5, 8), (8, 12), (12, 15), (15, 18), (18, 22), (22, 30), (30, 40), (42, 60)): a[u] = hist(f'warm, cut of 1 s or more, {u} to {w} s', [v[1] for x in warm for v in x[2] if u <= v[0] < w])
    f = hist('warm, over 30 s since any cut', F); c = hist('coolant under 152 F, 1.5 to 8 s', [v[1] for x in cold for v in x[2] if 1.5 <= v[0] < 8])
    say('L1', a[3] > 3 * f, f'share near the step (0.6 to 1.15 richer than the aim): {a[3]:.0%} 3 to 5 s after a cut, {a[18]:.0%} after 18 s, {f:.0%} far from any cut')
    say('L3', c < a[3] / 2, f'cold, where the code bars it: {c:.0%}')
    E = []; n = 0
    for L, e, W, pr in warm:
        if W[-1][0] < 4: continue
        n += 1; w = [w for w in W if 1.5 <= w[0] <= 3]
        if len(w) < 4 or md(x[1] for x in w) > -.5: continue
        k = next((w for w, w2, w3 in zip(W, W[1:], W[2:]) if w[0] > 2 and w[1] > -.4 and w2[1] > -.4 and w3[1] > -.4), None); lim = 0
        for x in sorted(pr + [0], reverse=True): lim = min(41.9, max(0, lim - (last - x) if x != max(pr + [0]) else 0) + 15.); last = x
        E.append((k[0] if k else None, k[2] if k else None, W[-1][0], L, lim))
    print(f'   {n} returns with 4 s or more of fuel after; {len(E)} start on the step')
    for nm, q in (('no other cut in the 45 s before', [x for x in E if x[4] < 15.1]), ('others, counts added up', [x for x in E if x[4] >= 15.1])):
        e = [x for x in q if x[2] > 20]; t = [x[0] for x in e if x[0]]; print(f'     {nm}: {len(e)} with 20 s of fuel, over by ' + ', '.join(f'{u} s {sum(v <= u for v in t) / len(e):.0%}' for u in (4, 6, 8, 10, 12, 14, 15, 16, 17, 18, 20)))
    k = [(x[0] if x[0] else x[2], x[4], x[0] is not None) for x in E]; late = [x for x in k if x[0] > x[1] + 2.5]; near = [x for x in k if x[2] and abs(x[0] - x[1] - 1) < 1.5]
    say('L2', len(late) / len(k) < .1, f'{len(late)} of {len(k)} last over 2.5 s longer than the counter allows (15 s a cut, added up, 42 s at most); {len(near)} end within 1.5 s of it, {sum(x[2] and x[0] < x[1] - 1 for x in k)} earlier')
    T = {}
    for z in Z:
        for m, v in z[2].items(): u = T.setdefault(m, [0., [], 0., 0.]); u[0] += v[0]; u[1] += v[1]; u[2] += v[2]; u[3] += v[3]
    h = sum(v[0] for v in T.values()); print('   warm closed loop: ' + '; '.join(f'{m} {v[0] / 3600:.1f} h ({v[0] / h:.0%}), AFC + AFL {md(v[1]):+.1f} %, AFL moves up {v[2] / v[0] * 60:.2f} and down {-v[3] / v[0] * 60:.2f} a minute' for m, v in T.items()))
    say('L4', .05 < T['on'][0] / h < .5, f'the step is on in {T["on"][0] / h:.0%} of warm closed-loop driving')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
