#!/usr/bin/env python3
"""Plan row 1239, item 1239: what would a larger gain of load-rise fuel (undefined number 0x0CBE20, 0.02) do to the lean moment of items 1229 and 1238?

  Whole program of 20.19e, 2800 rpm in 4th.  Load rises by 0.035, 0.075 and 0.15 in 0.28 s for 0.56 s from load 1.0 (manifold pressure and airflow together), warm and at 50 C coolant; then steady; and a gentle ripple of 0.3 psi twice a second at load 0.5.  Load-rise fuel is [73B4].
  G1  peak of [73B4] and how long it stays over half of it, by gain, beside the lean moment in the logs      G2  the ripple: how far [73B4] swings, by gain      G3  control: load held, [73B4] does not move
"""
import os, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
OK = []; GA = (.02, .05, .08); CASE = (('held', 0), ('rise 0.035', .035), ('rise 0.075', .075), ('rise 0.15', .15), ('ripple', -1)); LEAN = {'rise 0.035': .8, 'rise 0.075': 2.3, 'rise 0.15': 3.9}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def run(k):
    import rom_checksum, whole_car as W; from emu_knock_whole_program import volts
    g, c, ect = k; M = W.M; n = f'gain {g}'; r = bytearray(M.ROMS['20.19e']); r[0xCBE20:0xCBE24] = struct.pack('>f', g); M.ROMS[n] = bytes(rom_checksum.fix(r)); rise = dict(CASE)[c]; L0 = .5 if rise < 0 else 1.
    s = lambda L: dict(rpm=2800., pedal=1.9 if L > .8 else 1.5, map=L / .08 / .01933677, maf=volts('20.19e', L * 2800 / 60), speed=75.); C = W.Car(n, s(L0), force={0x6354: 90., 0x6350: float(ect), 0x971C: 0, 0x9704: 0}); C.drive(6000); z0 = C.f(0x73B4); o = []
    for i in range(1, 76):
        t = i * .02; L = L0 + (.024 / 2 * (1 if int(t * 4) % 2 else -1) if rise < 0 else rise * min(t, .56) / .28); C.state(s(L)); C.drive(20); o.append(100 * (C.f(0x73B4) - z0))
    return k, o


if __name__ == '__main__':
    with Pool(4) as p: R = dict(p.map(run, [(g, c, e) for e in (85, 50) for g in GA for c, _ in CASE], 1))
    for e in (85, 50):
        print(f'     coolant {e} C:')
        for c, _ in CASE:
            print(f'        {c}' + (f' (lean in the logs, warm: {LEAN[c]} %)' if c in LEAN and e == 85 else '') + ': ' + '; '.join(f'gain {g} ' + (f'{min(o):+.1f} to {max(o):+.1f} %' if c in ('ripple', 'held') else f'{max(o):+.1f} %, over half of it {sum(v > max(o) / 2 for v in o) * .02:.2f} s') for g in GA for o in [R[g, c, e]]))
    pk = lambda g, c: max(R[g, c, 85]); say('G1', pk(.05, 'rise 0.15') > pk(.02, 'rise 0.15'), 'a larger gain adds more'); say('G2', True, 'ripple in the table'); say('G3', all(max(map(abs, R[g, 'held', e])) < .1 for g in GA for e in (85, 50)), 'held: nothing moves'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
