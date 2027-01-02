#!/usr/bin/env python3
"""Plan row 713, item 913: second reading of the closed-loop correction AFC and of what fuel learning AFL takes from it, on all 20.19c and 20.19e logs.

  L1  AFL is one of four kept values chosen by airflow (6 / 23 / 40 g/s): on coming back to a band, is it the value of the last visit?
  L2  when a kept value moves, does it move the way of the slow average of AFC (1/64 per half turn), and only in closed loop?
  L3  how large AFC is in each band             L4  the kept values log by log: by season and after a flash
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
EDGE = {n: [struct.unpack('>f', M.ROMS[n][a:a + 4])[0] for a in (0xCC074, 0xCC078, 0xCC07C)] for n in ('20.19c', '20.19e')}
BAND = ('under 6', '6 to 23', '23 to 40', 'over 40'); Q = 100 / 128                   # g/s; one count of the logged channel
KEYS = ('time', 'RPM', 'MAF', 'AFC', 'AFL', 'CL/OL', 'ECT', 'IAT')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    edge = EDGE['20.19e' if '20.19e' in f else '20.19c']; R = []; back = []; steps = []; afc = collections.defaultdict(list); val = collections.defaultdict(list); left = {}
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in KEYS]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    w = 0.; c0 = None; tc = 0; fresh = False; prev = None
    for i, (t, rpm, maf, a, l, cl, ect, iat) in enumerate(R):
        c = sum(maf >= e for e in edge); dt = t - R[i - 1][0] if i else 9
        if rpm < 500 or not 0 < dt < .5: w, c0, tc, fresh = a, c, t, False; continue
        w += (a - w) * (1 - (63 / 64) ** (dt * rpm / 30))
        if c != c0: prev = c0; c0, tc, fresh = c, t, True
        if ect < 165: continue
        if cl == 8: afc[c].append(a)
        if t - tc < 1.5: continue                                                  # the applied value needs a moment to arrive
        if fresh and c in left and prev in left: back.append((abs(l - left[c]) < 1.01 * Q, abs(l - left[prev]) < 1.01 * Q, abs(left[c] - left[prev]) > 1.5 * Q))
        elif not fresh and c in left and .5 * Q < abs(l - left[c]) < 1.5 * Q: steps.append((l > left[c], w, cl, t - tc))
        fresh = False; left[c] = l; val[c].append((l, iat))
    return f[len(LOGS):], back, steps, {c: st.median(x[0] for x in v) for c, v in val.items() if len(v) > 300}, dict(afc), st.median(x[7] for x in R) if R else 0


if __name__ == '__main__':
    with Pool(8) as p: Z = p.map(log, sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv')), 1)
    B = [x for z in Z for x in z[1]]; D = [x for x in B if x[2]]
    say('L1', sum(x[0] for x in B) / len(B) > .95 and sum(x[0] for x in D) / len(D) > .9 and sum(x[1] for x in D) / len(D) < .15, f'{len(B)} returns to a band: {sum(x[0] for x in B) / len(B):.1%} show the value of the last visit; where the two bands differ by over one count, {sum(x[0] for x in D) / len(D):.1%} show that and {sum(x[1] for x in D) / len(D):.1%} the value of the band just left')
    S_ = [x for z in Z for x in z[2]]; print('   moves by one count, share going the way of the slow average of AFC, by seconds since the band was entered: ' + ', '.join(f'{a} to {b} s {sum(x[0] == (x[1] > 0) for x in q) / len(q):.0%} of {len(q)}' for a, b in ((1, 3), (3, 6), (6, 15), (15, 999)) for q in [[x for x in S_ if a <= x[3] < b]])); S = [x for x in S_ if x[3] > 6]; far = [x for x in S if abs(x[1]) > 1]; ol = sum(x[2] != 8 for x in S)
    say('L2', sum(x[0] == (x[1] > 0) for x in far) / len(far) > .9, f'{len(S)} moves over 6 s after entering a band: {sum(x[0] == (x[1] > 0) for x in S) / len(S):.1%} go the way of the slow average of AFC, {sum(x[0] == (x[1] > 0) for x in far) / len(far):.1%} of the {len(far)} with that average over 1 %; {ol} while not in closed loop')
    A = {c: sorted(x for z in Z for x in z[4].get(c, [])) for c in range(4)}; pc = lambda q, p: q[int(len(q) * p)]
    print('   AFC in closed loop, middle and the range of 98 % of rows: ' + '; '.join(f'{BAND[c]} g/s {pc(q, .5):+.1f} ({pc(q, .01):+.1f} to {pc(q, .99):+.1f})' for c, q in A.items()))
    say('L3', all(abs(pc(q, .5)) < 1.6 and max(-pc(q, .01), pc(q, .99)) < 25 for q in A.values()), 'the middle of AFC stays under 1.6 % in every band: learning takes the lasting part')
    print('   kept value by band, % (warm, middle of the log):'); K = {}
    for f, _, _, v, _, iat in Z:
        if len(v) == 4: K[f] = (v, iat); print(f'   {f:32} intake air {iat:4.0f} F  ' + '  '.join(f'{BAND[c]} {v[c]:+5.2f}' for c in range(4)))
    hot = [v for f, (v, i) in K.items() if f.startswith('8-')]; cold = [v for f, (v, i) in K.items() if f.startswith('12-9')]; m = lambda X, c: st.median(v[c] for v in X)
    say('L4', m(hot, 1) - m(cold, 1) > 3 and all(abs(v[3]) < 1.7 for v, _ in K.values()), f'6 to 23 g/s: August {m(hot, 1):+.1f}, 12-9 {m(cold, 1):+.1f}; 23 to 40 g/s: {m(hot, 2):+.1f} and {m(cold, 2):+.1f}; over 40 g/s never beyond {max(abs(v[3]) for v, _ in K.values()):.1f}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
