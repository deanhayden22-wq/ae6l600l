#!/usr/bin/env python3
"""Plan row 1204, item 1204: does the knock baseline sink while no fuel burns, so that the first firings after a cut raise the knock flag?

  The ECU's own code runs, one call per firing: detector 0x043782 with the gain choice 0x043B7C, gain setter 0x043D68 (rates), rpm change 0x043F78 every 64 ms.  The signal is made up: noise of a given spread round a level, lower by a factor during the cut.  How much lower the real signal gets is in no log.
  C1  the baseline follows: how far it is down after a cut of 0.5, 1, 2 and 5 s      C2  flags in the 30 firings after the cut against 30 in steady driving, by the drop of the signal      C3  the same with no cut (control) and with the signal not lower in the cut (control)      C4  how many firings until the flags stop      20.19e; the code and tables are the same in all files (item 148).
  The numbers of item 1204 are those of --full (five minutes on four free cores); without it a quarter of the cases run.
"""
import math, os, random, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import sh2e_emu as E
ROM = open(os.path.join(H, '..', '..', 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read(); A = lambda a: 0xFFFF0000 | a; OK = []; RANGE = 2 ** (55 / 32)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


class Det:
    def __init__(s, seed, noise, rpm=2600., load=.5):
        s.e = e = E.Emu(ROM); [e.stub(a, r0=0) for a in (0x317C, 0x3190)]; e.ram_u8(A(0x65F6), 1); e.call(0x43FE0); e.ram_u8(A(0x65F6), 0); e.ram_u16(A(0x67EC), 4000); e.ram_f32(A(0x63F8), load); s.r = random.Random(seed); s.noise = noise; s.rpm = rpm; s.ms = 0.; s.c = 0

    def fire(s, level, drpm=0.):
        """one firing: the signal behind the gain step the ECU has chosen, one 10 bit reading"""
        e = s.e; s.c = (s.c + 1) % 4; e.steps = 0; s.rpm += drpm; dt = 30000 / s.rpm; s.ms += dt; e.ram_f32(A(0x6624), s.rpm)
        if s.ms >= 64: s.ms -= 64; e.call(0x43F78)
        e.ram_u8(A(0x81AC), s.c); g, w = e.read_u8(A(0x81D0 + s.c)), e.read_u8(A(0x81B6 + s.c)); v = level * 2 ** (s.r.gauss(0, s.noise) / 32) * 2 ** g / (RANGE if w else 1); v = min(round(v / .0048828) * .0048828, 1023 * .0048828)
        e.ram_f32(A(0x4304), v); e.call(0x43782); f = e.read_u8(A(0x81BA)); b = e.read_f32(A(0x8148)); th = e.read_f32(A(0x8154)); sg = e.read_f32(A(0x8138)); e.call(0x43B7C); e.call(0x43D68); return f, b, th, sg, dt


def run(k):
    drop, cut, noise, seed = k; d = Det(seed, noise); L = .02
    for _ in range(300): d.fire(L)
    st = [d.fire(L) for _ in range(160)]; b0 = sum(x[1] for x in st[-40:]) / 40; m0 = sum(x[2] - x[1] for x in st[-40:]) / 40; t = 0; c = []
    while t < cut: x = d.fire(L * drop, -.6); t += x[4] / 1000; c.append(x)
    a = [d.fire(L, 2.) for _ in range(60)]; return k, sum(x[0] for x in st), b0, c[-1][1] if c else b0, [x[0] for x in a], m0


if __name__ == '__main__':
    full = '--full' in sys.argv; DD, CC, SS = ((1., .7, .5, .25, .125), (.5, 1., 2., 5.), 2) if full else ((1., .5, .25, .125), (.5, 2.), 1)
    J = [(d, c, n, s) for d in DD for c in CC for n in (8, 14) for s in range(SS)] + [(1., 0., n, s) for n in (8, 14) for s in range(SS)]
    with Pool(4) as p: R = p.map(run, J, 2)
    m = lambda v: sum(v) / max(len(v), 1); pick = lambda **q: [r for r in R if all(r[0][('drop', 'cut', 'noise').index(k)] == v for k, v in q.items())]
    say('C1', m([r[3] - r[2] for r in pick(drop=.25, cut=2.)]) < -30, 'baseline lower at the end of the cut, counts (32 = half the signal): ' + '; '.join(f'signal x {d}: ' + ', '.join(f'{c} s {m([r[3] - r[2] for r in pick(drop=d, cut=c)]):+.0f}' for c in CC) for d in DD[1:]) + f'; the threshold sits {m([r[5] for r in R]):.0f} over the baseline')
    print('C2   flags in the first 30 firings after the cut (steady driving: ' + ', '.join(f'noise {n}: {m([r[1] for r in pick(noise=n)]) * 30 / 160:.2f}' for n in (8, 14)) + ')'); hi = []
    for d in DD:
        print(f'       signal x {d}: ' + '; '.join(f'noise {n}: ' + ', '.join(f'{c} s {m([sum(r[4][:30]) for r in pick(drop=d, cut=c, noise=n)]):.1f}' for c in CC) for n in (8, 14))); hi.append(m([sum(r[4][:30]) for r in pick(drop=d, cut=2.)]))
    say('C2', hi[-1] > hi[0] + 1, f'mean after 2 s by drop: {[round(x, 1) for x in hi]}'); c0 = m([sum(r[4][:30]) for r in pick(cut=0.)]); say('C3', hi[0] < 1 and c0 < 1, f'controls: no cut {c0:.1f}, cut with the same signal {hi[0]:.1f}')
    q = [[i for i, x in enumerate(r[4]) if x] for r in R if r[0][0] <= .5 and r[0][1] >= 1]; q = [x for x in q if x]; say('C4', len(q) > 2, f'{len(q)} runs with flags (signal halved or less, cut 1 s and more): last flag at firing {m([x[-1] + 1 for x in q]):.0f} on average, at most {max(x[-1] + 1 for x in q)}; first at {m([x[0] + 1 for x in q]):.0f}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
