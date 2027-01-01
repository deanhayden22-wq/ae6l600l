#!/usr/bin/env python3
"""The whole program fed with stretches of the car's own logs: do torque request, boost target, wastegate duty, mixture, timing and injector time come out as logged?"""
import glob, os, statistics as st, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import log_replay as P
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'log_extracts'); OK = []
LIMIT = {'RQTQ': 1.5, 'Trgt_Boost': .15, 'wgdc': .5, 'FFB': .1, 'Timing': .4, 'IPW': .256}         # middle of the absolute difference; the log stores IPW in steps of 0.256 ms


def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


def one(path):
    name = os.path.basename(path)[:-4]; rows = P.load(path); d = {k: [] for k in LIMIT}
    for i, (r, o, R) in enumerate(P.replay(name.split('_')[0], rows, trims=True)):
        l = P.logged(r)
        if i >= 10: [d[k].append(abs(o[k] - l[k])) for k in LIMIT if l[k] == l[k]]
    return name, len(rows), {k: (st.median(v), sorted(v)[int(.9 * (len(v) - 1))]) for k, v in d.items()}, R.e.bad


if __name__ == '__main__':
    import multiprocessing as mp
    with mp.Pool(4) as p:
        for name, n, d, bad in p.imap(one, sorted(glob.glob(D + '/20.19*.csv'))):
            lim = {**LIMIT, 'FFB': .5} if name == '20.19c_cruise' else LIMIT
            report(name, all(d[k][0] <= lim[k] for k in lim) and not bad, f'{n} rows; middle / 90 % difference: ' + ', '.join(f'{k} {a:.2f} / {b:.2f}' for k, (a, b) in d.items()))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
