#!/usr/bin/env python3
"""Plan row 963, item 1161: 52 sensor and output functions read blind, the points that differed.

    python3 scripts/trace/blind_small_sensors.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
import glob
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def mk(u8=(), u16=(), f=(), lo=0x2100, hi=0xA800):
    """fresh machine: memory 0, then the given cells"""
    e = E.Emu(IMG); e.init[:] = b'\x01' * len(e.init)
    for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    put(e, u8, u16, f); return e


def put(e, u8=(), u16=(), f=()):
    for a, v in dict(u8).items(): e.ram_u8(A(a), v)
    for a, v in dict(u16).items(): e.ram_u16(A(a), v)
    for a, v in dict(f).items(): e.ram_f32(A(a), float(v))


def go(e, a, **k): e.steps = 0; e.call(a, **k); return e


# N1 wake-up timer at key-off: reset when it is about to run out, not when it is far off
def recheck(count, setting=60):
    hit = []; e = mk(u8={0x8EE2: 0}, u16={0x8EDE: count, 0x8EE0: setting}); e.stub(0x5CC9A, r0=0); e.stub(0xC8E8, r0=0); e.stub(0x5CC72, r0=0, fn=lambda _: hit.append(1)); go(e, 0x5CA42); return len(hit)
r = {n: recheck(n) for n in (0, 30, 57, 58, 60, 61, 500)}; tell('N1', list(r.values()) == [0, 0, 0, 1, 1, 1, 1], f'timer set to 60 minutes: reset or not, by minutes counted: {r}')
# N2 fan rule: the standing count moves only at 40 km/h and over
def stand(v):
    e = mk(u16={0x691C: 1000, 0x67EC: 60000}, f={0x65FC: v}); [go(e, 0x258DE) for _ in range(100)]; return e.read_u16(A(0x691C))
r = {v: stand(v) for v in (0., 10., 39.9, 40., 99., 100.)}; tell('N2', r[10.] == r[39.9] == 1000 and r[40.] == r[99.] == 900 and r[100.] == 800, f'[691C] from 1000 after 100 calls of 64 ms, by km/h: {r}')
# N3 outside air estimate: how fast it climbs, by air flow
def climb(flow):
    e = mk(u8={0x691E: 1, 0x691F: 1}, f={0x2270: 10., 0x63C4: flow, 0x6364: 60., 0x6350: 85., 0x682C: -40.}); [go(e, 0x25B28) for _ in range(100)]; return round(e.read_f32(A(0x2270)) - 10, 2)
r = {x: climb(x) for x in (10., 15., 20., 30., 60., 100.)}; tell('N3', r[15.] == 0 and .4 < r[30.] < .6 and r[60.] == r[100.], f'rise of [2270] in C after 100 calls of 1.024 s, by air flow g/s: {r}')
# N4 0x059348 fills port registers
e = mk(); w = []; old = e.write
def spy(a, n, v): w.append((a & 0xFFFFFFFF, v)); return None if a & 0xFFFFFFFF >= 0xFFFFF000 else old(a, n, v)
e.write = spy; go(e, 0x59348); io = [x for x in w if x[0] >= 0xFFFFF000]
tell('N4', len(io) == 43 and min(io)[0] == 0xFFFFF720 and max(io)[0] == 0xFFFFF778, f'{len(io)} words from 0x{min(io)[0]:08X} to 0x{max(io)[0]:08X}; not 0: ' + ', '.join(f'0x{a & 0xFFFF:04X} = 0x{v:04X}' for a, v in io if v))
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
