#!/usr/bin/env python3
"""Plan row 956, item 1155: 46 functions of the tuned area read blind, the points that differed.

    python3 scripts/trace/blind_rest_tuned.py"""
import struct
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


# R1 the two knock learning windows: fr4 = rpm, fr5 = load; each writes four bytes, all must be 1
def window(fn, base, img=None):
    e = mk() if img is None else E.Emu(img)
    if img is not None:
        for a in range(0x8000, 0x8400, 4): e.write(A(a), 4, 0)
        for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    def ok(rpm, load): e.steps = 0; e.call(fn, fregs={4: float(rpm), 5: load}); return all(e.read_u8(A(base + k)) for k in range(4))
    up = [r for r in range(1000, 7001, 50) if ok(r, 2.)]; lo = [n / 100 for n in range(50, 450, 5) if ok(3000, n / 100)]
    return f'{up[0]} to {up[-1]} rpm, load {lo[0]} to {lo[-1]}'
S_ = open('rom/ae5l600l.bin', 'rb').read()
r = {(w, n): window(fn, b, i) for n, i in (('20.19c', None), ('stock', S_)) for w, fn, b in (('IAM window 0x045F9A', 0x45F9A, 0x8287), ('FLKC window 0x046A4A', 0x46A4A, 0x82AD))}
tell('R1', r['IAM window 0x045F9A', '20.19c'] != r['FLKC window 0x046A4A', '20.19c'], 'seen with rpm and load rising: ' + '; '.join(f'{k[0]} {k[1]}: {v}' for k, v in r.items()))
# R2 which window goes where: the permission byte each caller makes from it
def gate(fn, base, out):
    v = []
    for on in (0, 1):
        e = mk(); e.stub(0x45F9A, r0=0); e.stub(0x46A4A, r0=0); put(e, u8={base + k: on for k in range(4)}, f={0x6624: 3000., 0x63F8: 2., 0x6350: 85.}); go(e, fn, max_steps=100000); v.append(e.read_u8(A(out)))
    return v
r = [gate(0x45A3E, 0x8287, 0x8277), gate(0x467AE, 0x82AD, 0x829E)]
tell('R2', r == [[0, 1], [0, 1]], f'[8287..828A] all 0 / all 1 -> [8277] (IAM learning) {r[0]}; [82AD..82B0] all 0 / all 1 -> [829E] (FLKC learning) {r[1]}')
# R3 tip-in factor: written only with bit 1 of [8075]
def tip(bit, start, calls=40):
    e = mk(u8={0x8075: bit, 0x65C5: 1}, f={0x8068: start})
    for _ in range(calls): go(e, 0x4248C)
    return round(e.read_f32(A(0x8068)), 3)
r = {'bit clear': tip(0, .7), 'bit set, 20 calls': tip(2, .7, 20), 'bit set, 40 calls': tip(2, .7, 40)}; w = [struct.unpack('>f', IMG[a:a + 4])[0] for a in (0xD2C9C, 0xD2CA4)]
tell('R3', r['bit clear'] == .7 and r['bit set, 20 calls'] == w[0] and r['bit set, 40 calls'] == w[1], f'[8068] from 0.7: {r}; manual car numbers 0x0D2C9C, 0x0D2CA4 = {w}')
# R4 hot enrichment: the throttle gate has a wide hysteresis
e = mk(f={0x7A34: 2400.}); v = []
for thr in (20., 29., 31., 20., 9.5, 8.5, 20.): put(e, f={0x7A30: thr}); go(e, 0x3700A); v.append((thr, e.read_u8(A(0x7A3C))))
tell('R4', [x for _, x in v] == [0, 0, 1, 1, 1, 0, 0], f'(throttle, gate [7A3C]) at 2400 rpm: {v}')
# R5 flow filter share: 0.5 only while falling and within 16 passes of a load drop
def share(target, lag, since):
    e = mk(u8={0x7A52: since}, f={0x7A60: target, 0x7A54: lag, 0x63FC: 0.}); go(e, 0x37492); return round(e.read_f32(A(0x7A58)), 3)
r = {'rising': share(2., 1., 0), 'falling, 5 passes after': share(1., 2., 5), 'falling, 30 passes after': share(1., 2., 30)}
tell('R5', list(r.values()) == [.25, .5, .25], f'filter share: {r}')
# R6 [77F4] stays 0 at any engine speed
def seen(rpm):
    e = mk(u16={0x7860: 60000}, f={0x6624: rpm, 0x62F8: 0., 0x6354: 80., 0x63C4: 50.})
    for _ in range(3): go(e, 0x33DBE)
    return e.read_u8(A(0x786C)), e.read_u8(A(0x786D)), e.read_f32(A(0x77F4))
r = {x: seen(x) for x in (3000., 9990., 10010., 12000.)}
tell('R6', all(v[0] + v[1] == 1 and v[2] == 0 for v in r.values()), f'([786C], [786D], [77F4]) by rpm, both bytes must be 1: {r}')
# R7 exhaust temperature estimate: how long it takes
e = mk(f={0x6624: 3000., 0x63F8: .5, 0x7F48: 25., 0x7E90: 25.}); k = 0
for _ in range(4000): go(e, 0x36848)
a = e.read_f32(A(0x79A4)); b = e.read_f32(A(0x79A8)); put(e, f={0x6624: 6000., 0x63F8: 3.}); t = {}
for n in range(1, 3000):
    go(e, 0x36848); x, y = e.read_f32(A(0x79A4)), e.read_f32(A(0x79A8))
    for s in (5, 10, 30): 
        if n == round(s / .128): t[s] = (round(x), round(y))
tell('R7', t[5][1] < t[10][1] < y, f'cells ([79A4], [79A8]) at 3000 rpm, load 0.5: ({a:.0f}, {b:.0f}); then 6000 rpm, load 3: after s {t}; in the end ({x:.0f}, {y:.0f})')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
