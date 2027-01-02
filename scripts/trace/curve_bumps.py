#!/usr/bin/env python3
"""Plan row 1302, item 1302, second part: do the bumps of the tuned airflow curve make the steps in the fuel trim, at idle and in light driving?

  Curve = "MAF Sensor Scaling" of the tune that made the log; bump = tuned over stock airflow at the same volts.  Trim as in leak_or_curve.py, means over 0.02 V per log, airflow steady within 10 % over 1 s.
  Volts are worked back from the logged airflow through that curve, because logged volts are cut off to steps of 0.02.
  B1  control: on average those volts lie about half a step above the logged ones, and no log lies outside one step by more than 2 mV      B2  trim against bump, 1.20 to 1.90 V, a straight trend taken out of both: slope (curve alone wrong = -1), correlation, and how many ways of sliding one along the other fit as well
  B3  the curve changed between 20.19b and 20.19c: where it went down by more than 1 %, did the trim go up?      B4  the idle step: volts with the air conditioning off and on, the step of the bump, the step of the trim
  B5  tuned curve times (1 + trim): is it smoother against stock?  Values at the points, a candidate only      Logs and bins are only read.
"""
import collections, csv, math, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); S = os.path.dirname(H); sys.path[:0] = [H, S]
import alarms as A, idle_reading_19g as I
L = os.path.expanduser('~/personal/ae6l600l/logs/'); BIN = lambda t: I.curve(open(os.path.join(S, '..', 'rom', 'ae5l600l.bin' if t == 'stock' else f'AE5L600L 20g rev {t}.bin'), 'rb').read()); OK = []; VS = [round(1.2 + .02 * i, 2) for i in range(36)]
G = {'20.18a': 0, '20.19': 0, '20.19b': 1, '20.19c': 2, '20.19e': 2, '20.19f': 2}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def one(a):
    f, c = a; X = []; o = collections.defaultdict(list); idle = [[], []]; cut = -9; bad = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: X.append([float(q[x]) for x in ('time', 'RPM', 'MAF', 'MPH', 'ECT', 'FFB', 'wbo2', 'AFC', 'AFL', 'MAF(V)')])
        except (KeyError, TypeError, ValueError): pass
    for i in range(25, len(X)):
        x = X[i]; cut = x[0] if x[6] > 16.5 else cut
        if x[4] < 175 or x[1] < 700 or not 14.1 < x[5] < 15 or x[0] - cut < 1.5: continue
        m = [y[2] for y in X[i - 25:i + 1]]
        if max(m) - min(m) > .1 * x[2]: continue
        y = x[7] + x[8] + 100 * (x[6] / x[5] - 1); u = I.at(c[::-1], x[2]); bad.append(u - x[9])
        if 1.19 <= u < 1.91: o[round(u / .02)].append(y)
        if x[3] < 1 and x[1] < 900: idle[x[2] > 4.55].append((u, y))
    return f, {k: st.mean(v) for k, v in o.items() if len(v) > 25}, [(st.median(a for a, _ in v), st.mean(b for _, b in v)) if len(v) > 200 else None for v in idle], st.mean(bad) if bad else 0


def flat(x, y): n = len(x); mx = st.mean(x); my = st.mean(y); b = sum((u - mx) * (v - my) for u, v in zip(x, y)) / sum((u - mx) ** 2 for u in x); return [v - my - b * (u - mx) for u, v in zip(x, y)]


def dot(a, b): return sum(u * v for u, v in zip(a, b))


if __name__ == '__main__':
    F = [(f, t) for x in sorted(os.listdir(L)) if os.path.isdir(L + x) and x.split()[-1] in G for f in A.files([L + x]) for t in [x.split()[-1]]]; CV = {t: BIN(t) for t in (*G, 'stock', '20.19g')}
    with Pool(5) as p: Z = list(zip([t for _, t in F], p.map(one, [(f, CV[t]) for f, t in F], 1)))
    m = [1000 * z[3] for _, z in Z if z[3]]; say('B1', 5 < st.mean(m) < 15 and -2 < min(m) and max(m) < 21.6, f'{len(m)} logs, volts from the airflow less logged volts {st.mean(m):.1f} mV on average, one log {min(m):.1f} to {max(m):.1f}: half a logging step of 19.6 mV is 9.8'); same = lambda a, b: all(abs(I.at(CV[a], v) / I.at(CV[b], v) - 1) < .001 for v in VS); print(f'     same curve from 1.2 to 1.9 V: 20.18a and 20.19 {same("20.18a", "20.19")}, 20.19 and b {same("20.19", "20.19b")}, b and c {same("20.19b", "20.19c")}, c and e {same("20.19c", "20.19e")}, e and f {same("20.19e", "20.19f")}, f and g {same("20.19f", "20.19g")}')
    bump = lambda t, v: 100 * math.log(I.at(CV[t], v) / I.at(CV['stock'], v)); T = {}
    for g in (0, 1, 2):
        D = collections.defaultdict(list); [D[k].append(v) for t, z in Z if G[t] == g for k, v in z[1].items()]; T[g] = {round(k * .02, 2): st.mean(v) for k, v in D.items() if len(v) > 2}; t = next(a for a in G if G[a] == g); x = sorted(v for v in T[g] if v in VS)
        if len(x) < 15: print(f'     curve of {t}: too few logs'); continue
        a = flat(x, [bump(t, v) for v in x]); b = flat(x, [T[g][v] for v in x]); sl = dot(a, b) / dot(a, a); r = dot(a, b) / math.sqrt(dot(a, a) * dot(b, b)); ch = [dot(a, b[j:] + b[:j]) <= dot(a, b) for j in range(len(b))]; say('B2', sum(ch) / len(ch) < .05, f'curve of {t}: {len(x)} steps of 0.02 V, slope {sl:.2f}, correlation {r:.2f}; of {len(ch)} ways to slide one along the other {sum(ch)} fit as well')
    for v in VS: print(f'     {v:.2f} V: 20.18a {I.at(CV["20.18a"], v):5.2f} g/s, {bump("20.18a", v):+5.1f} % on stock, trim {T[0].get(v, float("nan")):+.1f}; 20.19c {I.at(CV["20.19c"], v):5.2f} g/s, {bump("20.19c", v):+5.1f} %, trim {T[2].get(v, float("nan")):+.1f}')
    x = [v for v in VS if v in T[0] and v in T[2]]; a = [bump('20.19c', v) - bump('20.18a', v) for v in x]; b = [T[2][v] - T[0][v] for v in x]
    u = [(p, q) for p, q in zip(a, b) if abs(p) > 1]; w = [q for p, q in zip(a, b) if abs(p) < .1]; say('B3', bool(u) and st.mean(q for _, q in u) > 0 > st.mean(p for p, _ in u), f'curve 20.18a to c lower by {-st.mean(p for p, _ in u):.1f} % at {len(u)} steps from {min(v for v, p in zip(x, a) if abs(p) > 1):.2f} to {max(v for v, p in zip(x, a) if abs(p) > 1):.2f} V: trim there {st.mean(q for _, q in u):+.1f} %; at the {len(w)} steps left alone {st.mean(w):+.1f} (spread {st.pstdev(w):.1f})')
    W = [(t, z[2]) for t, z in Z if all(z[2])]; d = [(w[1][1] - w[0][1], -(bump(t, w[1][0]) - bump(t, w[0][0])), w[0][0], w[1][0]) for t, w in W]; say('B4', len(d) > 5, f'idle, same log, {len(d)} logs: off {st.median(x[2] for x in d):.2f} V, on {st.median(x[3] for x in d):.2f} V; trim step {st.mean(x[0] for x in d):+.1f} %, the bumps alone give {st.mean(x[1] for x in d):+.1f} %')
    x = sorted(v for v in T[2] if v in VS); r0 = [bump('20.19c', v) for v in x]; r1 = [u + T[2][v] for u, v in zip(r0, x)]; ro = lambda r: math.sqrt(st.mean((r[i + 2] - 2 * r[i] + r[i - 2]) ** 2 for i in range(2, len(r) - 2))); say('B5', ro(r1) < ro(r0), f'roughness against stock {ro(r0):.1f} as it is, {ro(r1):.1f} with the trim put in; then {min(r1):+.1f} to {max(r1):+.1f} % on stock instead of {min(r0):+.1f} to {max(r0):+.1f}')
    near = lambda v: st.mean(T[2][u] for u in sorted(T[2], key=lambda u: abs(u - v))[:2]); print('     points now -> with the trim put in: ' + ', '.join(f'{v:.3f} V {g:.2f} -> {g * (1 + near(v) / 100):.2f}' for v, g in zip(*CV['20.19c']) if 1.2 <= v <= 1.91)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
