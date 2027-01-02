#!/usr/bin/env python3
"""Plan row 1900: steady knock with the timing answer fed back.  Where does the ECU end?

  The whole program of 20.19e at 3500 rpm; its knock flag comes from the ECU's own detector (as in item 1735, made-up signal), and the knock gets weaker with the timing taken out (FBKC + FLKC + lost IAM share):
  a knocking firing is N times normal with nothing taken out and normal again once `need` degrees are out.  Load 2.0 = the learned table FLKC answers, load 1.2 = the quick correction FBKC.
  Control "told": the flag is set at every firing that still knocks, so a detector that misses nothing.
  K1  control: the ECU takes out about what is needed      K2  one cylinder, steady, weak: less is taken out than needed      K3  knock now and then: about as in the control
  steady_weak_knock.py [workers] [seconds] [all]      without `all`: load 2.0 only, 4 times normal and 5 degrees needed, about 2 minutes
"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_baseline_in_a_cut as B, emu_knock_whole_program as K
WHO = ('told, one cylinder', 'one cylinder', 'one cylinder, 1 in 3', 'all'); MS = 30000


def run(k):
    load, who, n, need, ms = k; c = K.Knock('20.19e', 3500, load); c.drive(6000); d = B.Det(1, 11, 3500., load); r = d.r; L = .02
    for _ in range(300): d.fire(L)
    base = c.f(0x7E90); E = c.e; rec = []; st = [0]

    def go(l, r4=None):
        if l is E.crank:
            out = max(0., -(c.f(0x81F0) + c.f(0x828C)) + 5.27 * (1 - c.f(0x3234))); i = st[0] = st[0] + 1
            turn = who == 'all' or i % 4 == 2 and (who != WHO[2] or r.random() < 1 / 3); amp = n ** max(0., 1 - out / need) if turn else 1.; d.c = (i - 1) % 4
            flag = int(turn and out < need) if who == WHO[0] else d.fire(L * amp)[0]
            E.put(0x81BA, 1, flag); rec.append((out, turn and out < need, flag))
        K.Q.Fast.go(E, l, r4)
    E.go = go; c.drive(ms); h = rec[len(rec) // 3:]; kn = [x for x in h if x[1]]
    return k, sum(x[0] for x in h) / len(h), 100 * len(kn) / max(1, sum(1 for i, x in enumerate(h) if who == 'all' or i % 4 == 0)), sum(x[2] for x in rec), sum(x[1] for x in rec), c.terms(), c.grid(), min(x[0] for x in h), max(x[0] for x in h)


if __name__ == '__main__':
    W = int(sys.argv[1]) if len(sys.argv) > 1 else 6; ms = int(sys.argv[2]) * 1000 if len(sys.argv) > 2 else 15000; full = 'all' in sys.argv
    J = [(l, w, n, q, ms) for l in (2., 1.2) for w in WHO for n in (4, 8) for q in (2., 5.) if (w != WHO[0] or n == 4) and (full or (l, n, q) == (2., 4, 5.))]; R = {}
    print('load, who knocks, how loud, degrees needed | degrees out, mean (least to most) over the last two thirds | flags, knocking firings | FBKC, FLKC, IAM at the end | learned cells')
    with Pool(W) as p:
        for z in p.imap(run, J, 1): R[z[0][:4]] = z; k = z[0]; print(f'   {k[0]} {k[1]:21s} x{k[2]} {k[3]:.0f} | {z[1]:5.2f} ({z[7]:.1f} to {z[8]:.1f}) | {z[3]:4d}, {z[4]:4d} | {z[5]} | {z[6]}', flush=True)
    ok = []
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t)
    say('K1', all(z[1] > .9 * k[3] for k, z in R.items() if k[1] == WHO[0]), 'told of every knock: at least what is needed is taken out')
    say('K2', all(z[1] < .3 * k[3] and z[3] <= 12 and z[4] > 5 * z[3] for k, z in R.items() if k[1] in (WHO[1], WHO[3])), 'steady knock in one cylinder or all: under a third of what is needed is taken out, and the knock goes on')
    say('K3', all(.15 * k[3] < z[1] < .9 * k[3] for k, z in R.items() if k[1] == WHO[2]), 'every third firing of one cylinder: more, but still less than needed')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
