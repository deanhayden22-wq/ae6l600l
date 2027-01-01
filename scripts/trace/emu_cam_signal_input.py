#!/usr/bin/env python3
"""Corrections item 320: how the two cam signals tell the first engine turn from the second.

  I1  same code and limits in stock, 20.19c and 20.19e
  A1  truth table of 0x007950: number of cam signals seen at slot 0 and slot 18 -> which turn
  B1  crank wheel + cam pulses, all start teeth: teeth until the engine position is known, and it is right afterwards
  B2  no cam pulses at all: position is never found; with the cam fault byte [4170] = 1 it is taken blindly
  B3  the first position needs at least 60 degrees of turning since the search began
  C1  position known, then every single cam pulse removed in turn: does the position jump, and for how long
  C2  the same with one extra pulse
  C3  position known, then all cam pulses gone: the position carries on
  C4  the same tests with [4170] = 1 (cam fault stored): no jumps
  D1  position known: how early or late one cam pulse may arrive
"""
import multiprocessing as mp
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call

CLOCK = 4e6
WHEEL = list(range(0, 13)) + list(range(15, 31)) + [33]
ok = True
#            deg of 720 of each half-turn check (step 0, 6, 12, 18) and the cams that pulse before it
CHECK = {180: (0, 1), 360: (0,), 540: (1,), 720: (0, 1)}


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def run(rpm=200, start=0, cycles=5, lead=30, drop=None, extra=None, none_from=None, fault=0, fault_from=0, move=None):
    """-> list of (deg, synced, step, right step, events posted) after each half-turn check"""
    e = mk(C)
    for a in range(0x4000, 0x4300):
        e.write(A(a), 1, 0)
    log = []
    e.stub(0x76B0, r0=0)
    e.stub(0x7A4C, r0=0)
    e.stub(0x7A6E, r0=0)
    e.stub(0x7B14, r0=0)
    e.stub(0xFDB4, fn=lambda m: log.append((m.R[4] & 0xFF, m.R[5] & 0xFF)))
    for s in (0x71CC, 0xE6E4, 0xE6C4):
        e.stub(s, r0=0)
    call(e, 0x7034)
    log.clear()
    ev = [(c * 720 + 360 * t + 10 * q, 1, None) for c in range(cycles) for t in (0, 1) for q in WHEEL][start:]
    t0 = ev[0][0]
    n = 0
    for c in range(cycles):
        for d, cams in CHECK.items():
            for k in cams:
                at = c * 720 + d - lead
                if n != drop and (none_from is None or n < none_from):
                    if move and move[0] == n:
                        at += move[1]
                    ev.append((at - .5, 0, k))
                n += 1
    if extra:
        ev.append((extra[0], 0, extra[1]))
    prev, out, t, last = None, [], 0., 0
    for deg, crank, k in sorted(ev, key=lambda x: x[:2]):
        if deg < t0:
            continue
        if not crank:
            e.call(0x713C, regs={4: k})
            continue
        if deg >= fault_from:
            e.write(A(0x4170), 1, fault)
        p = 10. if prev is None else (deg - prev) / (6 * rpm)
        prev = deg
        t += p
        e.mmio(0xFFFFF6D0, min(int(p * CLOCK), 0xFFFFFFFF))
        e.mmio(0xFFFFF434, int(t * CLOCK) & 0xFFFFFFFF)
        call(e, 0x7110)
        # slot 0 is wheel place 18 (180 deg), slot 18 is place 0
        if deg % 180 == 0:
            out.append((deg, e.read(A(0x4166), 1), e.read(A(0x4167), 1), ((deg - 180) % 720) // 30, [x for x in log[last:] if x[0] == 13]))
            last = len(log)
    return out


def bad(o):
    """(first synced deg, number of checks with the wrong step, most step events between two checks once running)"""
    s = [x for x in o if x[1]]
    return (s[0][0] if s else None), sum(x[2] != x[3] for x in s), max([len(x[4]) for x in s[1:]] or [0])


def job(k):
    return bad(run(**k))


def main():
    rng = ((0x6FF0, 0x7BD0), (0x7C24, 0x7CB8), (0x11968, 0x119E8), (0xC00A4, 0xC00AC), (0xD8A34, 0xD8A35), (0xD8AD0, 0xD8B00), (0x22F56, 0x22F8A))
    diff = [k for k, b in BINS.items() if any(b[lo:hi] != C[lo:hi] for lo, hi in rng)]
    report('I1', not diff and C[0xC00AA] != 90, f'same code and limits {diff}; option byte 0x0C00AA = {C[0xC00AA]} (0x007C24 runs only at 90)')
    t = {}
    for half in (0, 6):
        for n, (a, b) in enumerate(((0, 0), (1, 0), (1, 1))):
            e = mk(C)
            e.write(A(0x4194), 1, a)
            e.write(A(0x4195), 1, b)
            e.call(0x7950, regs={4: half})
            t[half, n] = e.R[0] & 0xFF
    report('A1', t == {(0, 0): 255, (0, 1): 1, (0, 2): 0, (6, 0): 255, (6, 1): 0, (6, 2): 1}, f'(half, cams seen) -> turn (255 = unknown): {t}')
    first = 14
    J = {'B1': [dict(start=s) for s in range(60)], 'B2': [dict(none_from=0), dict(none_from=0, fault=1)], 'B3': [dict(start=s, cycles=3) for s in range(5, 20)],
         'C1': [dict(drop=first + i) for i in range(6)], 'C2': [dict(extra=(2 * 720 + d, k)) for d in (330.5, 510.5) for k in (0, 1)], 'C3': [dict(none_from=first)],
         'C4': [dict(drop=first + i, fault=1, fault_from=1440) for i in range(6)] + [dict(none_from=first, fault=1, fault_from=1440)],
         'D1': [dict(move=(16, v)) for v in range(-160, 60, 10)]}
    flat = [k for v in J.values() for k in v]
    with mp.get_context('fork').Pool(8) as p:
        it = iter(p.map(job, flat, chunksize=2))
    R = {n: [next(it) for _ in v] for n, v in J.items()}
    st = [x[0] - ([10 * q + 360 * t for t in (0, 1) for q in WHEEL][i]) if x[0] is not None else None for i, x in enumerate(R['B1'])]
    report('B1', None not in st and all(x[1] == 0 for x in R['B1']), f'crank degrees until the position is known: {min(s for s in st if s is not None)} to {max(s for s in st if s is not None)}; wrong afterwards: {sum(x[1] for x in R["B1"])}')
    report('B2', R['B2'][0][0] is None and R['B2'][1][0] is not None, f'no cam pulses (first known, wrong checks, events): fault 0 {R["B2"][0]}, fault 1 {R["B2"][1]}')
    pos = [360 * h + 10 * q for h in (0, 1) for q in WHEEL]
    tr = {pos[k['start']]: x[0] for k, x in zip(J['B3'], R['B3'])}
    report('B3', all(v - s >= 60 for s, v in tr.items()) and any(v > 180 for s, v in tr.items() if s < 180), f'first tooth at -> known at (degrees; checks at 180, 360): {tr}')
    c1 = [x[1] for x in R['C1']]
    report('C1', c1 == [0, 0, 1, 1, 1, 1] and all(x[2] == 6 for x in R['C1']), f'one pulse lost (single, single, pair, pair, pair, pair): checks with the position one turn out = {c1}')
    o = {x[0]: x[2:4] + ([b for _, b in x[4]],) for x in run(drop=16)[11:15]}
    print('     after a lost pulse, crank degree: (step, right step, steps served):', o)
    c2 = [x[1] for x in R['C2']]
    report('C2', c2 == [0, 1, 1, 0], f'one extra pulse (same cam again, other cam; before 360 and 540): {c2}')
    report('C3', R['C3'][0][1] == 0, f'all pulses gone while running: wrong checks {R["C3"][0][1]}')
    report('C4', all(x[1] == 0 for x in R['C4']), f'with [4170] = 1: wrong checks {[x[1] for x in R["C4"]]}')
    d1 = [k['move'][1] - 30 for k, x in zip(J['D1'], R['D1']) if x[1] == 0]
    report('D1', d1 == list(range(min(d1), max(d1) + 1, 10)), f'a pulse of a pair may arrive {-min(d1)} to {-max(d1)} degrees before the check')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
