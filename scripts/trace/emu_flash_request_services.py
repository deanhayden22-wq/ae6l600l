#!/usr/bin/env python3
"""Row 189: service 0x10 (change of session): when is the hand-over to the flash loader refused?"""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s)
class Go(Exception): pass
def ask(rom, sid, data, now=1, volts=12.5, rpm=0., coolant=80., speed=0., alone=0, access=1, handler=None):
    """-> 'yes', 'no xx' or 'hands over'"""
    e = mk(rom[:0x99D9A] + b'\x00\x09' + rom[0x99D9C:]); out = []   # 0x099D9A (interrupts off) left out: the emulator has no SR
    for a, v in ((0x4130, volts), (0x6624, rpm), (0x6350, coolant), (0x6600, speed)): e.write(A(a), 4, T.f2b(v))
    for a, v in ((0xB018, now), (0xB01A, alone), (0xB019, access)): e.write(A(a), 1, v)
    def get(e):
        for i in range(min(e.R[6], len(data))): e.write((e.R[5] + i) & 0xFFFFFFFF, 1, data[i])
    e.stub(0x9D052, fn=get); e.stub(0x98686, fn=lambda e: out.append(e.R[5]))
    for x in (0x9CFEE, 0x9CABE, 0x6BF0, 0x6BC4, 0xBE81C, 0xBE82C, 0xC77C, 0x59348): e.stub(x, r0=0)
    def go(e): raise Go('hands over')
    e.stub(0x1296, fn=go)
    try: e.call(handler or 0x99B3C, regs={4: len(data), 5: 0}, max_steps=10 ** 5)
    except Go: return 'hands over'
    return f'no {out[0]:02X}' if out else 'yes'
if __name__ == '__main__':
    good = {n: (ask(R, 0x10, [3]), ask(R, 0x10, [2], now=3)) for n, R in BINS.items()}
    report('S1', set(good.values()) == {('yes', 'hands over')}, f'key on, engine off, 12.5 V: step 1 (session 3) and step 2 (session 2) {good}')
    v = {x: ask(C, 0x10, [3], volts=x) for x in (9.9, 10., 13.9, 14., 14.4)}
    v2 = {x: ask(C, 0x10, [2], now=3, volts=x) for x in v}
    report('S2', list(v.values()) == ['no 22', 'yes', 'yes', 'no 22', 'no 22'] and [q == 'no 22' for q in v2.values()] == [q == 'no 22' for q in v.values()], f'battery voltage, both steps: {v}')
    r = {x: (ask(C, 0x10, [3], rpm=x), ask(C, 0x10, [2], now=3, rpm=x)) for x in (0., 99., 100., 800.)}
    report('S3', list(r.values()) == [('yes', 'hands over')] * 2 + [('no 22',) * 2] * 2, f'engine speed: {r}')
    s = {x: ask(C, 0x10, [3], speed=x) for x in (0., .9, 1., 30.)}; k = {x: ask(C, 0x10, [3], coolant=x) for x in (-41., -40., 110., 214., 215.)}
    report('S4', list(s.values()) == ['yes', 'yes', 'no 22', 'no 22'] and list(k.values()) == ['no 22', 'yes', 'yes', 'yes', 'no 22'], f'speed {s}; coolant {k}')
    o = (ask(C, 0x10, [2], now=1), ask(C, 0x10, [2], now=3, access=0))
    report('S5', set(o) == {'no 22'}, f'step 2 without step 1, or without the access step in between: {o}')
    b = (ask(C, 0x10, [0x43]), ask(C, 0x10, [0x43], alone=1), ask(C, 0x10, [3], alone=1), ask(C, 0x10, [0x42], now=0x43, alone=1), ask(C, 0x10, [0x43], alone=1, rpm=800.), ask(C, 0x10, [0x43], alone=1, volts=14.))
    report('S6', b == ('no 22', 'yes', 'no 22', 'hands over', 'yes', 'no 22'), f'second pair 43 / 42, only when no other unit was heard on the bus: {b}')
    h = {f'{sid:02X}': ask(C, sid, d, now=3, handler=a) for sid, a, d in ((0x31, 0x9A190, [1, 2, 2, 2]), (0x34, 0x9A200, [4, 0x33, 0xFF, 0x30, 0, 0, 1, 0]), (0x35, 0x9A254, [4, 0x33, 0, 0, 0, 0, 1, 0]), (0x37, 0x9A2A8, []))}
    report('S7', set(h.values()) == {'no 22'}, f'erase, download, upload and end-of-transfer are always refused by the running program: {h}')
    q = {n: ask(C, 0x85, [2], now=n, handler=0x9A2E4) for n in (1, 3)}
    report('S8', q == {1: 'no 22', 3: 'yes'}, f'service 85 (stop storing codes) by session: {q}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
