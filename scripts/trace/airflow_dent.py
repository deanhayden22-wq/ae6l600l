#!/usr/bin/env python3
"""Plan row 742, item 942: the dent in the fuel correction at 6 to 8 g/s.  Steady warm closed-loop rows of item 934, front sensor over 14.2 AFR, tunes 20.19 to 20.19f.

  B1  "MAF Sensor Scaling" point by point: how far a point stands over the line between its neighbours, and how evenly the curve grows, tuned and stock      L1  the jump of the correction between 6-7.8 and 7.8-10 g/s at the same rpm (1400 to 2600), day by day
  L2  the correction at each point of the curve at that rpm, and at 700 to 1000 rpm (standing, compressor or fans on)      L3  factors from one half of the logs tried on the other half
"""
import glob, math, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import airflow_curve_lean_step as Q, emu_editor_limits as M
OK = []; av = st.fmean; PT = range(11, 24)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


if __name__ == '__main__':
    fl = lambda n, a: struct.unpack('>54f', M.ROMS[n][a:a + 216]); C, V = fl('20.19c', 887964), fl('20.19c', 887748)
    same = [n for n in M.ROMS if fl(n, 887964)[10:24] == C[10:24] and fl(n, 887748)[10:24] == V[10:24]]; sl = lambda n: [math.log(c / b) / (w - v) for b, c, v, w in zip(fl(n, 887964)[10:24], fl(n, 887964)[11:25], fl(n, 887748)[10:24], fl(n, 887748)[11:25])]
    UP = {i: C[i] / math.exp(math.log(C[i - 1]) + (V[i] - V[i - 1]) / (V[i + 1] - V[i - 1]) * math.log(C[i + 1] / C[i - 1])) - 1 for i in PT}
    print('   point: volts, g/s, how far it stands over the line between its neighbours'); [print(f'     {i:2} {V[i]:.3f} V {C[i]:5.2f} g/s {UP[i]:+.1%}') for i in PT]
    a, b = sl('20.19c'), sl('stock'); say('B1', UP[15] > .05 and max(a) / min(a) > 3 * max(b) / min(b), f'growth per volt (log) between neighbours from 1.28 V on: tuned {min(a):.1f} to {max(a):.1f}, stock {min(b):.1f} to {max(b):.1f}; the same numbers in {len(same)} bins: {same}')
    with Pool(8) as p: Z = p.map(Q.log, sorted(glob.glob(Q.LOGS + '*20.19*/log*.csv')), 1)
    D = {}
    for f, o in Z: D.setdefault(f.split('/')[0], []).extend(r for r in o if r[5] > 14.2)
    mid = lambda r: 1400 <= r[2] < 2600; J = []
    for d, o in D.items():
        a, b = [r[3] for r in o if 6 <= r[0] < 7.84 and mid(r)], [r[3] for r in o if 7.84 <= r[0] < 10 and mid(r)]
        if min(len(a), len(b)) >= 30: J.append((av(b) - av(a), d, len(a), len(b)))
    j = [x[0] for x in J]; say('L1', sum(x > 2 for x in j) >= len(j) - 1 and len(j) >= 5, 'jump by day, 1400 to 2600 rpm: ' + ', '.join(f'{d} {x:+.1f} ({a}, {b})' for x, d, a, b in J))
    T = [r for o in D.values() for r in o]; near = lambda r: min(range(54), key=lambda i: abs(C[i] - r[0])); H_ = {}
    print('   point: correction at 1400 to 2600 rpm (rows), at 700 to 1000 rpm (rows)')
    for r in T: H_.setdefault((near(r), 'mid' if mid(r) else 'low' if 700 <= r[2] < 1000 else 'x'), []).append(r[3])
    for i in PT: print(f'     {C[i]:5.2f} g/s: ' + '   '.join(f'{av(q):+5.1f} ({len(q)})' if len(q) > 40 else '   -  ' for q in (H_.get((i, 'mid'), []), H_.get((i, 'low'), []))))
    m = lambda i, k: av(H_[i, k]); say('L2', m(14, 'mid') - m(14, 'low') > 2, f'at 6.4 g/s the correction is {m(14, "low"):+.1f} % standing and {m(14, "mid"):+.1f} % at 1400 to 2600 rpm: that part follows rpm, not the curve')
    q = [(UP[i], m(i, 'mid'), len(H_[i, 'mid'])) for i in range(14, 23)]; c = st.correlation([x[0] for x in q], [x[1] for x in q]); say('L4', max(q)[1] == min(x[1] for x in q), f'the point that stands highest over its neighbours ({max(q)[0]:+.1%}) has the lowest correction ({max(q)[1]:+.1f} %); over all nine points the link is weak, correlation {c:+.2f}')
    h = [[r for k, (f, o) in enumerate(Z) for r in o if k % 2 == z and r[5] > 14.2 and mid(r) and 14 <= near(r) <= 22] for z in (0, 1)]; res = []
    for a, b in (h, h[::-1]):
        K = {i: av(q) if len(q) > 25 else 0 for i in range(14, 23) for q in [[r[3] for r in a if near(r) == i]]}; g = lambda b, K: [av(q) for i in range(14, 23) for q in [[r[3] - K.get(i, 0) for r in b if near(r) == i]] if len(q) > 25]; res.append((st.pstdev(g(b, {})), st.pstdev(g(b, K))))
    say('L3', all(y < x for x, y in res), 'spread between the points (standard deviation) before and after factors taken from the other half of the logs: ' + ', '.join(f'{x:.1f} to {y:.1f} %' for x, y in res))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
