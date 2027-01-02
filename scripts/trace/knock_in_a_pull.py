#!/usr/bin/env python3
"""Plan row 1930: knock at every firing during a pull, with the timing answer fed back.  How much timing does the ECU take out, and when does it stop?

  The whole program of 20.19e, 2500 to 5500 rpm at load 2.0, in 3 s (2nd gear) or 7 s (4th gear).  Knock flag from the ECU's own detector on a made-up signal; a knocking firing is N times normal with nothing taken out, normal once 5 degrees are out.
  told = the flag is set at every firing that still knocks (a detector that misses nothing).  At the end of the first pull 5 s of light load at 2500 rpm, then a second pull: what was learned?
  Knock begins where load passes 1.5 (the ECU answers knock there), or from the first firing of the pull (under load 1 the ECU hears it but does not answer).
  P1  told: about 5 degrees from 3000 rpm up       P2  one cylinder or all at every firing: under half of that, and nothing when it began under load 1       P3  knock in one firing of three: between the two      P4  no knock: nothing taken out
  knock_in_a_pull.py [workers] [all]
"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_baseline_in_a_cut as B, emu_knock_whole_program as K
NEED = 5.; WHO = ('none', 'told, one cylinder', 'one cylinder', 'all', 'one cylinder, 1 in 3'); BOX = (2500, 3100, 3700, 4300, 4900, 5501)


def run(k):
    who, n, sec, lo = k; c = K.Knock('20.19e', 2500, .6); c.drive(6000); d = B.Det(1, 11, 2500., .6); r = d.r; L = .02
    for _ in range(300): d.fire(L)
    E = c.e; now = [2500., 0]; rec = []; i = [0]

    def go(l, r4=None):
        if l is E.crank:
            out = max(0., -(c.f(0x81F0) + c.f(0x828C)) + 5.27 * (1 - c.f(0x3234))); i[0] += 1; d.c = (i[0] - 1) % 4; d.rpm = now[0]
            turn = now[1] and c.f(0x63F8) >= lo and (who == 'all' or who != 'none' and i[0] % 4 == 2 and (who != WHO[4] or r.random() < 1 / 3)); kn = bool(turn and out < NEED)
            f = int(kn) if who == WHO[1] else d.fire(L * (n ** max(0., 1 - out / NEED) if turn else 1.))[0]
            E.put(0x81BA, 1, f); rec.append((now[1], now[0], out, kn, f))
        K.Q.Fast.go(E, l, r4)
    E.go = go; T = []
    for p in (1, 2):
        t = 0
        while t < sec * 1000:
            now[:] = [2500 + 3000 * t / (sec * 1000), p]; c.at(now[0], min(2., .8 + t * .003)); c.e.c and d.e.ram_f32(B.A(0x63F8), 2.); c.drive(50); t += 50
        T.append(c.terms()); now[:] = [2500., 0]; c.at(2500, .6); d.e.ram_f32(B.A(0x63F8), .6); c.drive(5000)
    o = []
    for p in (1, 2):
        for a, b in zip(BOX, BOX[1:]): q = [x for x in rec if x[0] == p and a <= x[1] < b]; o.append((sum(x[2] for x in q) / max(1, len(q)), sum(x[3] for x in q), sum(x[4] for x in q)))
    return k, o, T, c.grid()


if __name__ == '__main__':
    W = int(sys.argv[1]) if len(sys.argv) > 1 else 6; full = 'all' in sys.argv; J = [(w, n, s, lo) for s in ((3, 7) if full else (3,)) for w in WHO for n in ((4, 8) if full and w not in WHO[:2] else (4,)) for lo in ((1.5, 0.) if w in WHO[2:4] else (1.5,))]; R = {}
    print('who, how loud, seconds, knock from which load on | first pull: degrees out by rpm from ' + ', '.join(map(str, BOX[:-1])) + ' (flags / knocking firings) | second pull | learned cells')
    with Pool(W) as p:
        for k, o, T, g in p.imap(run, J, 1):
            R[k] = o; f = lambda v: ', '.join(f'{a:.1f} ({c}/{b})' for a, b, c in v); print(f'   {k[0]:21s} x{k[1]} {k[2]} s, from load {k[3]} | {f(o[:5])} | {f(o[5:])} | {g}', flush=True)
    m = lambda w: [sum(x[0] for x in o[i] ) / 4 for k, v in R.items() if k[0] == w for o in [(v[1:5], v[6:10])] for i in (0, 1)]; ok = []
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t)
    fm = lambda w: ', '.join(f'{x:.1f}' for x in m(w)); t = min(m(WHO[1]))
    say('P1', t > 3.5, f'told of every knock, degrees out from 3100 rpm up, each pull: {fm(WHO[1])}')
    z = [x[0] for k, v in R.items() if k[3] == 0. for x in v]; say('P2', max(m(WHO[2]) + m(WHO[3])) < .5 * t and max(z) < .1, f'one cylinder {fm(WHO[2])}; all {fm(WHO[3])} (pull 1, 2; order as above); begun under load 1: {max(z):.1f} at most')
    say('P3', min(m(WHO[4])) > .2, f'one firing in three of one cylinder {fm(WHO[4])}'); say('P4', max(m('none')) < .5, f'no knock {fm("none")}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
