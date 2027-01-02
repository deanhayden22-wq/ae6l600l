#!/usr/bin/env python3
"""Plan row 915, item 1116: how far are the throttle and torque checks from a limp mode with the newest 20.19g (more torque from mid pedal)?

  T1  the 26 answers of the torque self-test (P0606) on the newest file, from two starting states
  T2  the area summed while driving (P0605) holds the edited pedal map: are the sums of the newest file right, and would one wrong byte be seen?
  T3  a press from closed to half pedal, held, and to full pedal, in the whole program: any code, any throttle fault byte, how far the plate trails its target
  T4  the same with a plate ten times slower than the model's: how near P2119 comes
  throttle_checks_newest_19g.py [workers]"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_staged_19f as F, files_19g, emu_torque_self_tests as Q, rom_checksum as rc
W = F.W; files_19g.put(W.M.ROMS); N = ('20.19f', '20.19g newest'); OK = []
BYTES = {0x972C: 0, 0x972D: 0, 0x972E: 0, 0x972A: 0, 0x973A: 0, 0x9731: 0}


def say(n, c, t): OK.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


class Car(W.Car):
    rate = 2.
    def drive(s, ms, each=None):
        def step(e, _):
            goal = e.f(0x2150) if e.b(0x973A) else e.f(0x8CE0); s.plate += max(-s.rate, min(s.rate, (goal - s.plate) * .2)); p = max(0, min(65535, round(s.plate / 125 * 65536)))
            s.good.update({W.PLATE1: p, W.PLATE2: max(0, min(65535, round((p / 65536 * 125 + 31.25) / 156.25 * 65536))), **s.valve.step(e)}); e.count({**s.good, **s.bad}); s.t += 1
            if each: each(s, s.t, goal)
        s.e.run(ms, each=step, rpm=lambda: s.rpm); return s


def press(k):
    n, rpm, v, rate = k; st = lambda v, mp, g: dict(rpm=float(rpm), speed=rpm / 42., pedal=v, map=mp, maf=F.volts('20.19f', rpm / 60 * g))
    c = Car(n, st(.9, 400., .5), force={0x6354: 90., 0x6350: 88., 0x6364: 20., 0x971C: 0, 0x9704: 0}); c.rate = rate; c.drive(3000); t0 = c.t; far = [0, 0., 0.]; cnt = [0]; seen = set()
    def each(s, t, goal):
        d = goal - s.plate; far[1] = max(far[1], d); far[2] = max(far[2], -d); far[0] += abs(d) > 5; cnt[0] = max(cnt[0], s.u16(0x9760))
        for a in BYTES:
            if s.b(a): seen.add(a)
    c.state(st(v, 1100., 1.9)); c.drive(3000, each); top = c.f(0x8CE0); c.state(st(.9, 500., .4)); c.drive(1500, each)
    return k, round(c.f(0x64D8)), round(top, 1), far, cnt[0], [hex(a) for a in sorted(seen)], c.said(t0), dict(c.e.bad)


if __name__ == '__main__':
    w = int(sys.argv[1]) if len(sys.argv) > 1 else 4; new = W.M.ROMS['20.19g newest']
    r = [Q.tests(bytes(new), f)[0] for f in (0., 1.)]; say('T1', r == [[], []], f'26 answers on the newest file, wrong ones: {r}')
    old = W.M.ROMS['20.19f']; d = [a for a in range(0xF8900, 0xFC000) if new[a] != old[a]]; bad = bytearray(new); bad[d[0]] ^= 1; say('T2', d and not rc.check(bytes(new))[0] and rc.check(bytes(bad))[0], f'{len(d)} bytes differ from 20.19f in the area summed while driving, {d[0]:#x} to {d[-1]:#x}; all sums of the newest file are right; one changed bit there is seen')
    with Pool(w) as p: R = p.map(press, [(n, r, v, q) for q in (2., .2, .05) for n in N for r in (2800, 3600, 4400) for v in (2.2, 4.4)], 1)
    for x in R: x[6][:] = [y for y in x[6] if y[1] != 'P0462']                     # fuel gauge: not fed by the model, the same in every run
    for k, ped, top, far, cnt, seen, said, bad in R: print('  ', *k, '| plate asked for', top, '| ms over 5 off', far[0], 'most short %.1f, most over %.1f' % tuple(far[1:]), '| count [9760]', cnt, '| fault bytes', seen, '| codes', said, '|', bad)
    say('T3', all(not x[5] and not x[6] for x in R if x[0][3] == 2.), 'no fault byte and no code in any press with a normal plate')
    g = {x[0]: (x[4], [c for _, c in x[6]]) for x in R}; full = [(g[N[0], r, 4.4, q], g[N[1], r, 4.4, q]) for r in (2800, 3600, 4400) for q in (2., .2, .05)]
    say('T4', all(a == b for a, b in full), 'press to full pedal and back: the same count and codes with both files, also with a slow plate')
    say('T5', all(not g[n, r, 2.2, .2][1] for n in N for r in (2800, 3600, 4400)) and all(g[n, r, 4.4, .2][1] == ['P2119'] for n in N for r in (2800, 3600, 4400)), 'plate ten times slower: P2119 after full pedal, none after half pedal, with both files')
    print('   count [9760] after half pedal, limit 31, 20.19f then newest:', {(r, q): (g[N[0], r, 2.2, q][0], g[N[1], r, 2.2, q][0]) for q in (2., .2) for r in (2800, 3600, 4400)})
    print('ALL PASS' if all(OK) else 'NOT ALL', len(OK))
