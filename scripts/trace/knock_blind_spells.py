#!/usr/bin/env python3
"""Plan row 1935: in what share of loaded driving would a knock get no answer, because the detector's flag is not used?

  M1  whole program at steady speed and load, two flags of the detector: does FBKC or FLKC take timing out?  Grid of rpm and load, 20.19e and the newest 20.19g
  L1  logs since 20.18a at load 1.0 and more: time in the places without an answer, and in the 0.52 s after the pedal leaves closed (item 1205)
  L2  the same logs: knock flags, and how many of them were followed by a step of FBKC or FLKC within 0.3 s, inside and outside those places
  knock_blind_spells.py [workers]
"""
import bisect, collections, csv, glob, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; OK = []; TU = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f')
RP = (1150, 1400, 2000, 2800, 3600, 4400, 5200, 5900, 6050, 6300, 6600); LO = (.9, 1.05, 1.2, 1.35, 1.6, 2., 2.4)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def one(k):
    import emu_knock_whole_program as K
    name, rpm, load = k
    if '19g' in name: import files_19g; files_19g.put(K.M.ROMS)
    c = K.Knock(name, rpm, load); c.drive(5000); a = c.terms(); g0 = c.grid(); c.knock = {c.half + 2, c.half + 6}; lo = [0., 0.]
    def each(cc, t): lo[0] = min(lo[0], cc.f(0x81F0)); lo[1] = min(lo[1], cc.f(0x828C))
    c.drive(400, each); return k, [round(x, 1) for x in lo], c.b(0x8234)


def log(f):
    """rows at load >= 1: seconds by place, flags by place, and flags answered"""
    R = []; T = collections.Counter(); F = collections.Counter(); A = collections.Counter()
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[c]) for c in ('time', 'RPM', 'MAF', 'Accelerator', 'KNOCK_FLAG', 'FBKC', 'FLKC')])
        except Exception: pass
    op = -9.; shut = None; t = [r[0] for r in R]
    for i in range(1, len(R)):
        a, b = R[i - 1], R[i]; dt = b[0] - a[0]
        if b[3] < .5: shut = b[0] if shut is None else shut
        elif shut is not None: op = b[0] if b[0] - shut > .6 else op; shut = None
        if not 0 < dt < .3 or b[1] < 900: continue
        l = b[2] * 60 / b[1]
        if l < 1: continue
        p = 'pedal closed' if b[3] < .5 else 'first 0.52 s of a press' if b[0] - op < .52 else 'over 6000 rpm' if b[1] > 6000 else 'under 1200 rpm' if b[1] < 1200 else 'answered'
        T[p] += dt; T['all'] += dt
        if b[4] >= .5 > a[4]:
            j = bisect.bisect(t, b[0] + .3); w = R[max(0, i - 2):j]; F[p] += 1; A[p] += any(y[5] < x[5] - .5 or y[6] < x[6] - .5 for x, y in zip(w, w[1:]))
    return T, F, A


if __name__ == '__main__':
    W = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    with Pool(W) as p:
        g = p.map_async(one, [(n, r, l) for n in ('20.19e', '20.19g newest') for r in RP for l in LO], 1)
        fs = [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and os.path.basename(os.path.dirname(f)).split()[-1] in TU and 'KNOCK_FLAG' in open(f, errors='replace').readline()]
        L = p.map(log, fs, 1); G = {k: (v, e) for k, v, e in g.get()}
    for n in ('20.19e', '20.19g newest'):
        print(f'   {n}: most taken out after two flags, F = FBKC, L = FLKC, - = nothing; load ' + ' '.join(f'{l:7}' for l in LO))
        for r in RP: print(f'     {r:5} rpm' + ' ' * 52 + ' '.join(f'{("F" if v[0] < -.3 else "L" if v[1] < -.3 else "-") + (f"{min(v):.1f}" if min(v) < -.3 else ""):>7}' for v in (G[n, r, l][0] for l in LO)))
    no = {n: [(r, l) for r in RP for l in LO if l > 1 and min(G[n, r, l][0]) > -.3] for n in ('20.19e', '20.19g newest')}
    say('M1', all(min(G[n, r, l][0]) < -.3 for n in no for r in RP if 1400 <= r <= 5900 for l in LO if l > 1), f'no answer at load 1.05 and more: {no}')
    T, F, A = (sum((x[i] for x in L), collections.Counter()) for i in range(3)); P = ('answered', 'first 0.52 s of a press', 'over 6000 rpm', 'under 1200 rpm', 'pedal closed')
    for q in P: print(f'     {q:26} {T[q] / 60:7.1f} min {100 * T[q] / T["all"]:5.1f} %   flags {F[q]:4}, with a step within 0.3 s {A[q]:4}')
    say('L1', T['all'] > 3600, f'{len(L)} logs, {T["all"] / 60:.0f} minutes at load 1.0 and more; {100 * (1 - T["answered"] / T["all"]):.1f} % of it without an answer')
    say('L2', A['answered'] > .7 * F['answered'] and sum(A[q] for q in P[1:]) <= .3 * max(1, sum(F[q] for q in P[1:])), f'flags with a step: {A["answered"]} of {F["answered"]} where an answer is open, {sum(A[q] for q in P[1:])} of {sum(F[q] for q in P[1:])} elsewhere')
    print('ALL PASS' if all(OK) else 'NOT ALL', len(OK)); sys.exit(not all(OK))
