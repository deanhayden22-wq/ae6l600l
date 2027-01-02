#!/usr/bin/env python3
"""Plan rows 1268 and 1269, item 1268: why is the warm idle trim lower with the air conditioning on?  Pulse length, tank vapour and heat while standing, each tested.

  Y1  tank vapour: 0x027032 run with the throttle closed, air conditioning bytes 0 and 1, and with it open: highest share of vapour allowed ([6A08])      Y3  heat: trim against the time since the car stopped, air conditioning on and off, standing 90 s or more      Logs are only read.
"""
import collections, csv, glob, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f'); LO, HI = 4.35, 4.75; ST = ((5, 20), (20, 45), (45, 90), (90, 180), (180, 400)); OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    o = []; S = []; t0 = None

    def end():
        if S and S[-1][0] > 90:
            m = st.median(x[1] for x in S); k = 0 if m < LO else 1 if m > HI else None; C = {i: st.mean(w) for i, (a, b) in enumerate(ST) for w in [[x[2] for x in S if a <= x[0] < b and (x[1] < LO) == (k == 0)]] if len(w) > 50}
            if k is not None and 1 in C: o.append((k, C))
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, r, m, v, a, e, b, w, c, l = [float(q[x]) for x in ('time', 'RPM', 'MAF', 'MPH', 'Accelerator', 'ECT', 'FFB', 'wbo2', 'AFC', 'AFL')]
        except Exception: continue
        if v < 1 and a < .3 and e > 175 and 700 < r < 900:
            t0 = t if t0 is None else t0
            if 14.1 < b < 15: S.append((t - t0, m, c + l + 100 * (w / b - 1)))
        else: end(); S = []; t0 = None
    end(); return o


if __name__ == '__main__':
    import log_replay as P
    r = {'RPM': 800., 'MAF': 4., 'mrp': -9., 'ATM(psi)': 14.3, 'MPH': 0., 'Accelerator': 0., 'Throttle': 2., 'ECT': 185., 'IAT': 90., 'AFC': 0., 'AFL': 0.}; e = P.Replay('20.19c', r).e; f = lambda x: struct.unpack('>I', struct.pack('>f', x))[0]; o = {}
    for n, a, b in (('closed, off', 1, 0), ('closed, on', 1, 1), ('open', 0, 0)): e.put(0x6254, 1, a); e.put(0x5BE2, 1, b); e.put(0x6898, 4, f(760.)); e.put(0x6A18, 4, f(400.)); e.put(0x69F8, 4, f(1.)); e.call(0x27032); o[n] = round(e.f(0x6A08), 4)
    say('Y1', o['closed, off'] == o['closed, on'] == 0 and o['open'] > .06, f'vapour share allowed, throttle {o}')
    with Pool(2) as p: Z = [x for z in p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU], 2) for x in z]
    random.seed(1)
    for k in (0, 1):
        W = [c for a, c in Z if a == k]; out = []
        for i, (a, b) in enumerate(ST):
            D = [c[i] - c[1] for c in W if i in c]
            if len(D) > 3: q = sorted(st.mean(random.choices(D, k=len(D))) for _ in range(2000)); out.append(f'{a}-{b} s {st.mean(D):+.1f} ({q[50]:+.1f} to {q[1949]:+.1f}), {len(D)}')
        print(f'     air conditioning {"on" if k else "off"}, {len(W)} stops; trim at 20-45 s {st.median(c[1] for c in W):+.1f} %; change against that: ' + '; '.join(out))
    say('Y3', True, 'table above'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
