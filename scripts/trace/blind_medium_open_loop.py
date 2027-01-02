#!/usr/bin/env python3
"""Plan row 949, item 1148: points the blind reading of the open loop, transient fuel and fuel cut functions turned up.

    python3 scripts/trace/blind_medium_open_loop.py"""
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


# O1 the flag at 300 km/h is a window
def win(load, v):
    e = mk(u16={0x7C22: 18749}, f={0x63F8: load, 0x65FC: v}); e.stub(0x22F92, r0=0); go(e, 0x3A4FE); return e.read_u8(A(0x7C20))
r = {x: win(*x) for x in ((4.95, 300.5), (6., 310.), (5.01, 301.5), (4.95, 310.), (6., 300.5))}
tell('O1', list(r.values()) == [1, 0, 0, 0, 0], f'(load, km/h) -> [7C20] on the 18750th call: {r}')
# O2 after-start fuel has two floors
def floor(ready, t, start=.3, code=0):
    e = mk(u16={0x7A1C: 188, 0x67EC: t}, f={0x7A18: start}); e.stub(0x21D9A, r0=ready); e.stub(0x21DAE, r0=0); e.stub(0x29808, r0=code); e.stub(0x29818, r0=0)
    for _ in range(40): go(e, 0x36D14)
    return round(e.read_f32(A(0x7A18)), 3)
r = dict(not_ready=floor(0, 2000), ready=floor(2, 2000), code_stored=floor(0, 2000, code=1), after_90_s=floor(0, 11250), from_0_1=floor(0, 2000, .1))
tell('O2', list(r.values()) == [.2, 0, 0, 0, .2], f'after-start fuel [7A18] after 40 steps: {r}')
# O3 ready front sensor and a spent start term skip the 6 s wait
def skip(ready, term):
    e = mk(f={0x7374: term}); e.stub(0x22F92, r0=0); e.stub(0x21D9A, r0=ready); e.stub(0x21DAE, r0=0); go(e, 0x36C48); return e.read_u16(A(0x7A1C))
r = {(a, b): skip(a, b) for a in (0, 2) for b in (0., .1)}
tell('O3', r == {(0, 0.): 1, (0, .1): 1, (2, 0.): 188, (2, .1): 1}, f'count [7A1C] after one pass, by (front sensor state, start term [7374]): {r}')
# O4 the limit of the closed loop target while accelerating
def lim(iat):
    e = mk(u8={0x7BE0: 1, 0x7BE1: 1}, f={0x6364: iat, 0x7BD8: 1.05}); v = []
    for _ in range(3): go(e, 0x39D1C); v.append(round(e.read_f32(A(0x7BDC)), 3))
    put(e, u8={0x7BE0: 0}); n = 0
    while e.read_f32(A(0x7BDC)) < 1.049 and n < 2000: go(e, 0x39D1C); n += 1
    return v, n
r = {t: lim(t) for t in (0., 10., 20., 40.)}
tell('O4', r[10.][0] == [.95, .85, .85] and r[40.][0] == [.95, .95, .95], f'limit [7BDC] on passes 1 to 3, then passes of 8 ms until it is 1.05 again, by intake air C: {r}')
# O5 speed signal suspect: a total of loaded time, and only a fall to standstill
def slip():
    e = mk(u8={0x65C0: 0}, f={0x65FC: 0., 0x6624: 1500.}); n = 0
    for k in range(4000):
        on = k % 220 < 20; put(e, f={0x63F8: .6 if on else .2}); go(e, 0x3B810); n += on
        if e.read_u8(A(0x7CD3)): return n, k + 1
    return None
def fall(to):
    e = mk(u8={0x65C0: 0}, f={0x65FC: 120., 0x6624: 3000., 0x63F8: .2})
    for _ in range(300): go(e, 0x3B810)
    put(e, f={0x65FC: to}); hit = 0
    for _ in range(300): go(e, 0x3B810); hit |= e.read_u8(A(0x7CD3))
    return hit
r, q = slip(), {v: fall(v) for v in (0., .9, 1., 40., 60.)}
tell('O5', r and r[0] == 125 and q == {0.: 1, .9: 1, 1.: 0, 40.: 0, 60.: 0}, f'short loads of 0.16 s at standstill: set after (loaded passes, all passes) {r}; speed falls from 120 km/h to -> set: {q}')
# O6 the factor part [7AC0]
def part(gate, now, before):
    e = mk(u8={0x7ADC: gate, 0x7AD2: now, 0x7AD3: before}, f={0x7AC0: .5}); go(e, 0x37E70); return round(e.read_f32(A(0x7AC0)), 3)
r = {(g, w): part(g, *x) for g in (0, 1) for w, x in (('cut just ended', (0, 1)), ('otherwise', (0, 0)))}
tell('O6', r == {(0, 'cut just ended'): 0, (0, 'otherwise'): .5, (1, 'cut just ended'): 1, (1, 'otherwise'): .5}, f'[7AC0] from 0.5 after one pass, by (gate [7ADC], case): {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
