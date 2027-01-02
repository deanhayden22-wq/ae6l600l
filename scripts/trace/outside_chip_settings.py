#!/usr/bin/env python3
"""Plan row 1813, item 1741: the settings in the chips outside the processor: which function writes each register, and how often again.
Bus chip: registers through 0x006BF0 (write) and 0x006BC4 (read).  Driver chips 0 and 1: 16-bit words through 0x00CC80.
The start list, every periodic list, the crank list and one round of the idle loop run for real; every register write is noted."""
import collections, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_chip_register_recheck as K, emu_editor_limits as M, emu_start_list as SL, whole_ecu as W
from emu_slow_things import RUN
OK = []


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def listen(e, who, D, reg):
    """put the two bus routines and the serial word routine in, as a chip that remembers"""
    def wr(m):
        r, v = m.R[4] & 0xFF, m.R[5] & 0xFF; D[who[0]][f'bus {r}'].append(v); reg[r] = v

    def word(m): D[who[0]][f'driver {m.R[4] & 0xFF} word {m.R[5] & 0xFF:02X}'].append(m.R[6] & 0xFF); m.R[0] = 0xD400
    return {0x6BF0: wr, 0x6BC4: lambda m: m.R.__setitem__(0, reg.get(m.R[4] & 0xFF, 2 if m.R[4] & 0xFF == 17 else 0)), 0xCC80: word}


def whole(b):
    D = collections.defaultdict(lambda: collections.defaultdict(list)); who = ['start']; reg = {}; at = SL.Hw.attach

    def attach(hw, e):
        at(hw, e); mine = listen(e, who, D, reg); s0 = e.stub
        for a, f in mine.items(): s0(a, fn=f)
        e.stub = lambda a, *p, **k: None if a in mine else s0(a, *p, **k)
    SL.Hw.attach = attach; W.STUBS = tuple(s for s in W.STUBS if s not in (0xCA72,))
    try: E = W.Ecu(M.ROMS[b], force=RUN, raw={**{a: 0x8000 for a in range(0x4024, 0x4064, 2)}, 0x4040: 39000}, codes={'P0108'})
    finally: SL.Hw.attach = at
    who[0] = 'warm up'; E.run(36)
    n = {}
    for r, l in sorted(E.lists.items()):
        who[0] = r
        for _, _, f in sorted(l):
            E.call(f)
    who[0] = 'pairs'
    for _ in range(5): E.call(0x4B50C)
    who[0] = 'after a disturbance'; reg[13] ^= 0x10; E.call(0x4B50C); E.call(0x4B50C)
    return 'whole', {k: {a: list(v) for a, v in d.items()} for k, d in D.items()}, {hex(k): v for k, v in E.bad.items()}


def idle(b):
    D = collections.defaultdict(lambda: collections.defaultdict(list)); who = ['idle']; e = K.car()
    for a, f in listen(e, who, D, {}).items(): e.stub(a, fn=f)
    for a in (0xE6E4, 0xE6C4): e.stub(a, r0=0)          # bit set / clear in a processor register, interrupts held
    e.steps = 0; e.call(0xE1B0, stop_at=(0xE276,), max_steps=10**6)
    who[0] = 'reset'
    for f in (0xBE58, 0xCB08): e.steps = 0; e.call(f, max_steps=10**5)
    who[0] = 'front sensor step'; A = SL.A; e.write(A(0x40F5), 1, 1); e.write(A(0x40F4), 1, 1); e.write(A(0x40F3), 1, 0)
    try: e.steps = 0; e.call(0x4F5E, regs={4: 0}, max_steps=10**4)
    except Exception: pass                               # the rest of the step waits for the converter
    who[0] = 'knock window'
    for c in range(4): e.steps = 0; e.call(0xAB60, regs={4: c}, max_steps=10**4)
    return b, {k: {a: list(v) for a, v in d.items()} for k, d in D.items()}, {}


def job(j): return (whole if j[0] else idle)(j[1])


if __name__ == '__main__':
    with Pool(4) as p: X = dict((r[0], r[1:]) for r in p.imap(job, [(1, '20.19c')] + [(0, b) for b in M.ROMS if b in ('stock', '20.19c', '20.19e')]))
    T = collections.defaultdict(dict); base = X['20.19c'][0]
    for _, (d, bad) in (('', X['whole']), ('', X['20.19c'])):
        if bad: print('   did not run:', bad)
        for w, r in d.items():
            for a, v in r.items(): T[a][w] = v
    for a in sorted(T, key=lambda a: (a.split()[0], int(a.split()[1]), a)): print(f'   {a}:', ', '.join(f'{w}: {" ".join(f"{x:02X}" for x in v[:5])}' for w, v in T[a].items()))
    say('R1', {a for a in T if 'idle' in T[a]} == {'bus 1', 'bus 15', 'bus 20'} | {f'driver {c} word {w}' for c in (0, 1) for w in ('A4', 'A8')}, 'written every round of the idle loop, 1 to 4 ms: bus registers 1, 15, 20 and two settings of each driver chip')
    say('R2', {a for a in T if 'pairs' in T[a]} == {f'bus {r}' for r in range(3, 13)} , 'bus registers 3 to 12: one pair every 8 ms, all five pairs in 40 ms')
    say('R3', 'front sensor step' in T['bus 2'] and len(T['bus 18']['knock window']) == 4, 'bus register 2 at each front sensor step, 18 (knock gain) at each knock window')
    say('R6', T['bus 13'].get('after a disturbance') == T['bus 13']['start'], f'bus register 13 with one bit turned over: read back and written right once, within 8 ms ({T["bus 13"].get("after a disturbance")})')
    once = sorted(a for a in T if not set(T[a]) - {'start', 'reset', 'warm up'}); say('R4', once == ['bus 32', 'driver 0 word F8', 'driver 1 word F8'], f'written at key-on only: {once}')
    say('R5', len(X) == 4 and all(X[b][0] == base for b in X if b != 'whole'), 'idle loop, sensor step and knock window: the same in ' + ', '.join(b for b in X if b != 'whole'))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
