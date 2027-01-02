#!/usr/bin/env python3
"""The valet-mode build (scripts/patchbuild/valet_mode.py) in the whole program, against 20.19g.  About a minute on 4 cores.
  S  valet off, and a lost setting: every RAM byte outside the patch's own 16 equals 20.19g, every 50 ms, in six driving states.  Left out: UNUSED, the
     program's own look-up of the Intelligent map, which it does on every pass and throws away unless the selector is 3
  L  valet on, light pedal under the cap: nothing differs but the selector byte and UNUSED
  H  the button as the stalk code 17 in [4484], standing, engine idling or stopped: on after 5 s, off after the next hold
  P  standing with valet on: cut from 3000 rpm, fuel back at 2979; 20.19g cuts from 4000
  T  full pedal with valet on: torque, plate, boost target, cuts; the ECU's own test of its doubled values (0x08641C) finds both sides equal
  K  the start-up clear 0x010124: marker kept = setting kept, marker gone = zeroed = off
  C  cruise control's torque floor [60AC] with valet on: does it pass the cap?"""
import os, random, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/patchbuild', 'scripts/trace', 'scripts', 'scripts/mapping']
import valet_mode as V, whole_car as W
BASE = open(V.BASE, 'rb').read(); ROM = V.build(BASE)[0]
ST, WK = V.STATE & 0xFFFF, V.WORK & 0xFFFF
MINE = {*range(ST, ST + 8), *range(WK, WK + 8)}
UNUSED = {a + i for a in (0x859C, 0x85B0, 0x85F4, 0x85F8, 0x868C, 0x871C) for i in range(4)}      # map value, its step since the last pass, kept previous value + check word, two inverted copies
D = lambda rpm, pedal, mp, maf, speed: dict(rpm=rpm, pedal=pedal, map=mp, maf=maf, speed=speed)
IDLE, REV, ROLL = D(900., .5, 300., 1.3, 0.), D(3600., 1.3, 400., 1.8, 0.), D(1500., .9, 450., 1.4, 6.)


def car(rom, state, word=None, gear=4, **k):
    c = W.Car(rom=rom, state=state, gear=gear, **k)
    if word is not None: c.e.put(ST, 4, word); c.e.put(ST + 4, 4, ~word)
    return c


MIXED = [D(r, p, m, a, v) for r, p, m, a, v in ((1200., .9, 420., 1.5, 12.), (2200., 1.6, 700., 2.2, 30.), (3600., 3.3, 1500., 3.3, 60.), (5200., 3.3, 1650., 3.9, 90.), (4100., .5, 250., 1.5, 88.),
                                                 (2400., 1.1, 520., 1.7, 70.), (900., .5, 300., 1.3, 0.))]


def same(job):
    name, state, gear, word = job; steps = state if isinstance(state, list) else [state]; on = word == V.ON
    a, b = car(BASE, steps[0], gear=gear), car(ROM, steps[0], word, gear); diff = {}; skip = MINE | UNUSED | ({0x5DB5} if on else set())
    for t in range(56):
        if len(steps) > 1 and t % 8 == 0: a.state(steps[t // 8]); b.state(steps[t // 8])
        a.drive(50); b.drive(50); x, y = bytes(a.e.c.ram), bytes(b.e.c.ram)
        if x != y: diff.update({i: t for i in range(0x2000, 0xBE00) if x[i] != y[i] and i not in skip and i not in diff})
    return (f'{"L" if on else "S"} {name:20} setting {"on" if on else "lost" if word is None else "off"}', not diff and b.b(0x5DB5) == 3 * on and a.e.said == b.e.said,
            f'{len(diff)} bytes differ ' + ' '.join(hex(i) for i in sorted(diff)[:8]) + f'; torque {b.f(0x8558):.0f}')


def hold(job):
    name, state = job; c = car(ROM, state, V.OFF); seen = []
    def press(on, ms): c.e.set({0x4485: 17 if on else 16}); c.drive(ms); seen.append((c.b(0x5FD6), c.b(WK), c.b(0x5DB5)))
    press(0, 200); press(1, 4900); press(1, 200); press(1, 3000); press(0, 200); press(1, 4900); press(1, 200)
    return f'H {name}', seen == [(0, 0, 0), (1, 0, 0), (1, 1, 3), (1, 1, 3), (0, 1, 3), (1, 1, 3), (1, 0, 0)], str(seen)


def parked(job):
    c = car(job[0], REV, V.ON, 6); c.rpm = 2500.; out = []
    for r in (2500., 2990., 3010., 2990., 2970., 3990., 4010., 3990., 3970., 2970.):
        c.state({**REV, 'rpm': r}); c.drive(120); out.append((int(r), c.b(0x7CB9), c.b(0x7D80) or c.b(0x7D81)))
    want = [0, 0, 1, 1, 0, 1, 1, 1, 1, 0] if job[1] == 'valet' else [0, 0, 0, 0, 0, 0, 1, 1, 0, 0]
    return f'P {job[1]}', [x[1] for x in out] == want, str(out)


def torque(job):
    rom, name, rpm, gear = job; c = car(rom, D(rpm, 3.3, 760., 2.35, 60.), V.ON, gear); cuts = set()
    c.drive(6000, each=lambda c, t: cuts.add(c.b(0x7D80) | c.b(0x7D81)))
    c.e.c.stub[0x8641C >> 1] = 0; c.e.call(0x8641C); pair = c.b(0xA595), c.b(0xA596)
    return (f'T {name} {rpm:.0f} rpm gear {gear}', pair[0] == pair[1] and (name != 'valet' or (c.f(0x8558) <= 200.01 and cuts == {0})),
            f'torque {c.f(0x8558):.0f} plate {c.f(0x8CE0):.1f} boost target {c.f(0x5CA4):.0f} duty {c.f(0x5C98):.1f} cuts {sorted(cuts)} doubled sums {pair} codes {[x for _, x in c.e.said]}')


def cruise(job):
    rom, name = job; c = car(rom, D(3000., .5, 500., 1.9, 100.), V.ON, 5, force={0x6155: 1, 0x60AC: 300.}); c.drive(4000)
    return f'C {name}', True, f'floor 300 asked: torque {c.f(0x8558):.0f} plate {c.f(0x8CE0):.1f}'


def kept(job):
    import emu_flags_415C_36BE as F
    A = lambda a: 0xFFFF0000 | a; out = []
    for mark, bad in ((0xAA55, 0), (0xAA55, 1), (0, 0)):
        e = F.Emu(ROM); r = random.Random(1)
        for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): e.stub(x, r0=0)
        for a in range(0x2000, 0x4000, 4): e.write(A(a), 4, r.getrandbits(32))
        e.write(A(0x2000), 2, mark); e.write(A(0x5B8D), 1, 0); e.write(V.STATE, 4, V.ON); e.write(V.STATE + 4, 4, ~V.ON & 0xFFFFFFFF)
        e.stub(0xFDB4, r0=0, fn=lambda x: x.write(A(0x5B8D), 1, bad) if x.R[4] == 16 else None)
        e.call(0x10124, max_steps=5_000_000)
        for a, v in ((V.BUTTON, 0), (V.IGNITION, 1)): e.write(a, 1, v)
        for i in range(8): e.write(V.WORK + i, 1, 0)
        e.write(V.SPEED, 4, 0); e.steps = 0; e.call(int.from_bytes(ROM[V.TICK_LITERAL:V.TICK_LITERAL + 4], 'big')); out.append((e.read(V.WORK, 1), e.read(V.WORK + 2, 1)))
    return 'K marker kept / a kept value bad / battery off', out == [(1, 1), (0, 2), (0, 2)], f'(in force, setting) {out}'


STATES = [('cruise', 'cruise', 4), ('full pedal', 'full pedal', 4), ('idle', IDLE, 6), ('standing, 3600 rpm', REV, 6), ('rolling 6 km/h', ROLL, 1), ('mixed drive', MIXED, 3)]
JOBS = [(same, (n, s, g, w)) for n, s, g in STATES for w in (None, V.OFF)] + [(same, ('cruise', 'cruise', 4, V.ON)), (same, ('rolling 6 km/h', ROLL, 1, V.ON))] + [(hold, ('engine idling', IDLE)), (hold, ('engine stopped', D(0., .5, 760., 1., 0.)))] \
    + [(parked, (ROM, 'valet')), (parked, (BASE, '20.19g')), (kept, 0), (cruise, (ROM, 'valet')), (cruise, (BASE, '20.19g'))] \
    + [(torque, (ROM, 'valet', r, g)) for r, g in ((2000., 2), (2500., 3), (3000., 4), (3500., 3), (4000., 3), (4400., 2))] + [(torque, (BASE, '20.19g', 3000., 4))]


def go(j):
    f, a = j
    try: return f(a)
    except Exception as x: return f'{f.__name__} {a[1] if isinstance(a, tuple) else a}', False, repr(x)


if __name__ == '__main__':
    bad = 0
    with Pool(min(4, os.cpu_count())) as p:
        for n, ok, text in p.imap(go, JOBS, chunksize=1): bad += not ok; print('PASS' if ok else 'FAIL', n, '|', text, flush=True)
    print('ALL PASS' if not bad else f'{bad} FAILED'); sys.exit(bool(bad))
