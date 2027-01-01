#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cruise_unit_messages_trace.txt -- frames 0x515 and 0x520 (0x017AB8, 0x017DF4) and the
bytes [5F95], [5DE1], [7E76], [6167], [6168] (Batch 19 row 97, corrections item 292).

    python3 scripts/trace/emu_cruise_unit_messages.py          (well under a minute)

  I1  code and limits identical in 20.19c, stock and 20.19e
  A1  which message boxes are read; where every bit of 0x515 and 0x520 goes, and the scales
  A2  which frame and bit [5F95]..[5F9A] come from (0x017F1C)
  B1  no frame: passes until [5F4A]; counted only with [5F00] = 1; fixed values
  B2  counter of 0x520 stands still: passes until [5F4C]
  B3  CAN hardware fault: both at once.  Low voltage: nothing counted, fixed values
  C1  the two frames compared: [5F46] agree, [5F47] disagree for 63 passes
  D1  [5F95] = bit 7 of its frame byte; [5DE1] truth table; [7E76] against rpm
  E1  [6167]: speed jumps with the permit on; how many, and that it stays
  E2  [6168]: a button held from key-on; how many passes, and that a later press does not count
  G1  what the hold controller does with the request: target speed, [616C], [616D]
  F1  random frames write only the function's own block
"""
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
B = lambda e, a, v: e.write(A(a), 1, v)
b = lambda e, a: e.read(A(a), 1)
f = lambda e, a: round(T.b2f(e.read(A(a), 4)), 3)
G = lambda v: (v << 8) | (v ^ 255)
BITS = list(range(0x5F3D, 0x5F46))


def mk(volt=12.5, judged=1, miss=(), hw=0, sel=1):
    e = T.machine(C); e.boxes = []; e.miss = set(miss)
    for a in range(0x5E40, 0x5F60, 4): e.write(A(a), 4, 0)
    for a in (0x5F4A, 0x5F4C): e.write(A(a), 2, G(0))
    e.write(A(0x5E40), 2, G(hw)); F(e, 0x4130, volt); B(e, 0x5E42, judged); B(e, 0x5F00, sel)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)          # interrupt mask save / restore

    def box(m):
        i = (m.R[4] - 0x63690) // 16; m.boxes.append(T.U32(C, m.R[4])); m.R[0] = 1 if i in m.miss else 0
    e.stub(0x5EA4, fn=box)          # 0 = new message, 1 = none (0x005FA0)
    return e


def run(e, fn, n=1):
    for _ in range(n): e.steps = 0; e.call(fn)


def frame(e, at, data):
    for i, v in enumerate(data): B(e, at + i, v)


def main():
    rng = [(0x017AB8, 0x017F1C), (0x0183DC, 0x01841C), (0x0155F8, 0x015624), (0x01A32E, 0x01A728), (0x01B828, 0x01BA34), (0x01BC4C, 0x01BD34),
           (0x03E8DC, 0x03EB90), (0x0983E4, 0x098460), (0xC21C0, 0xC21C2), (0xC21B0, 0xC21B4), (0xC21F6, 0xC21FC), (0xC2214, 0xC2218), (0xC234C, 0xC2350)]
    report('I1', all(C[x:y] == i[x:y] for x, y in rng for i in (T.STOCK, T.REV_E)), 'code and limits the same in three bins')

    # A1
    e = mk(); run(e, 0x17AB8); boxes = list(e.boxes); base = None; got = {}
    for at, name in ((0x5F1C, 0x515), (0x5F24, 0x520)):
        for i in range(8):
            for k in range(8):
                e = mk(); d = [0] * 8; d[i] = 1 << k; frame(e, at, d); run(e, 0x17AB8)
                hit = [(hex(a), b(e, a)) for a in [0x5F3C] + BITS if b(e, a)] + [(hex(a), f(e, a)) for a in (0x5F2C, 0x5F30, 0x5F34) if f(e, a)]
                if hit: got[(hex(name), i, k)] = hit
    for x in sorted(got): print('     ', x, got[x])
    bit = lambda n, i, k: got.get((hex(n), i, k), [])
    ok = [hex(x) for x in boxes] == ['0x515', '0x520'] and all(bit(0x515, 5, k) == [(hex(0x5F3D + k), 1)] for k in range(4)) \
        and all(bit(0x520, 4, k) == [(hex(0x5F41 + k), 1)] for k in range(4)) and bit(0x520, 0, 0) == [('0x5f45', 1)] \
        and bit(0x515, 0, 7) == [('0x5f2c', 2.56)] and bit(0x515, 2, 0) == [('0x5f30', 25.6)] and bit(0x520, 2, 0) == [('0x5f34', 25.6)] \
        and len(got) == 8 + 16 + 4 + 5 + 16 + 4
    report('A1', ok, f'boxes {[hex(x) for x in boxes]}; {len(got)} of 128 bits are used')

    # A2: where [5F95]..[5F9A] come from
    src = {}
    for at, name in ((0x5F79, 0x501), (0x5F81, 0x512), (0x5F89, 0x513)):
        for i in range(8):
            for k in range(8):
                e = mk()
                for a in range(0x5F58, 0x5FA4, 4): e.write(A(a), 4, 0)
                d = [0] * 8; d[i] = 1 << k; frame(e, at, d); run(e, 0x17F1C)
                for a in range(0x5F95, 0x5F9B):
                    if b(e, a): src.setdefault(hex(a), []).append((hex(name), i, k))
    e = mk(miss={1, 2, 11})
    for a in range(0x5F58, 0x5FA4, 4): e.write(A(a), 4, 0)
    B(e, 0x5F95, 1); n = 0
    while b(e, 0x5F95) and n < 400: run(e, 0x17F1C); n += 1
    report('A2', src.get('0x5f95') == [('0x512', 1, 7)] and n < 400, f'{src}; [5F95] back to 0 after {n} passes without frames')

    # B1
    def until(e, a, lim=400):
        for n in range(1, lim + 1):
            run(e, 0x17AB8)
            if b(e, a) == 1: return n
        return None
    r = {}
    for nm, miss in (('0x515', {17}), ('0x520', {18}), ('both', {17, 18})):
        e = mk(miss=miss); frame(e, 0x5F1C, [100, 100, 0, 0, 0, 15, 0, 0]); r[nm] = until(e, 0x5F4A)
        r[nm + ' values'] = [f(e, 0x5F2C), f(e, 0x5F30), f(e, 0x5F34)] + [b(e, a) for a in BITS]
    r['[5F00]=0'] = until(mk(miss={17, 18}, sel=0), 0x5F4A); r['not judged'] = until(mk(miss={17, 18}, judged=0), 0x5F4A)
    report('B1', r['0x515'] == r['0x520'] == r['both'] == 63 and r['[5F00]=0'] is None and r['not judged'] is None and not any(r['both values']), str(r))
    # B2: 0x520 arrives, its high nibble never moves / moves
    e = mk(); n1 = until(e, 0x5F4C); e = mk(sel=0); n0 = until(e, 0x5F4C); e = mk(); mv = 0
    for i in range(200): frame(e, 0x5F24, [(i & 15) << 4]); run(e, 0x17AB8); mv |= b(e, 0x5F4C)
    report('B2', n1 in (63, 64) and n0 is None and mv == 0, f'stuck counter {n1} passes; with [5F00] = 0 {n0}; moving counter {mv}')
    # B3
    e = mk(hw=1); run(e, 0x17AB8); h = (b(e, 0x5F4A), b(e, 0x5F4C)); e = mk(volt=8.0, miss={17, 18})
    frame(e, 0x5F1C, [100, 100, 0, 0, 0, 15]); n = until(e, 0x5F4A)
    report('B3', h == (1, 1) and n is None and f(e, 0x5F30) == 0, f'hardware fault at once {h}; 8.0 V {n}, value {f(e, 0x5F30)}, boxes read {len(e.boxes)}')

    # C1
    def cmp_(p, q, v1, v2, s1, s2, n):
        e = mk(); B(e, 0x5F3D, p); B(e, 0x5F41, q); F(e, 0x5F30, v1); F(e, 0x5F34, v2); B(e, 0x5F40, s1); B(e, 0x5F44, s2); run(e, 0x17D32, n)
        return b(e, 0x5F46), b(e, 0x5F47)
    t = {'agree': cmp_(1, 1, 60, 60, 0, 0, 1), 'agree 0.05': cmp_(1, 1, 60, 60.05, 0, 0, 1), 'none': cmp_(0, 0, 60, 60, 0, 0, 200),
         'one asks x62': cmp_(1, 0, 60, 60, 0, 0, 62), 'one asks x63': cmp_(1, 0, 60, 60, 0, 0, 63), 'value 1 apart x63': cmp_(1, 1, 60, 61, 0, 0, 63), 'cancel bit differs x63': cmp_(1, 1, 60, 60, 1, 0, 63)}
    e = mk(); B(e, 0x5F3D, 1); run(e, 0x17D32, 63); B(e, 0x5F41, 1); run(e, 0x17D32, 5); keep = (b(e, 0x5F46), b(e, 0x5F47))
    e = mk(); B(e, 0x5F3D, 1); B(e, 0x5F41, 1); run(e, 0x17D32); B(e, 0x5F41, 0); hold = 0
    while b(e, 0x5F46) and hold < 99: run(e, 0x17D32); hold += 1
    report('C1', t == {'agree': (1, 0), 'agree 0.05': (1, 0), 'none': (0, 0), 'one asks x62': (0, 0), 'one asks x63': (0, 1), 'value 1 apart x63': (0, 1),
                       'cancel bit differs x63': (0, 1)} and keep == (1, 1) and hold == 63, f'{t}; after a mismatch, agreeing again {keep}; request held {hold} passes')

    # D1
    v = []
    for x in (0x00, 0x80, 0x7F, 0xFF): e = mk(); e.R[4] = x; e.steps = 0; e.call(0x183DC); v.append(b(e, 0x5F95))
    q = {}
    for a in (0, 1):
        for c in (0, 1, 2, 3): e = mk(); B(e, 0xAD44, a); B(e, 0xA179, c); run(e, 0x155F8); q[a, c] = b(e, 0x5DE1)
    report('D1a', v == [0, 1, 0, 1] and all(q[a, c] == (1 if a == 1 or c & 1 else 0) for a, c in q), f'[5F95] {v}; [5DE1] {q}')
    m = {}
    for clt in (-30.0, 20.0, 90.0):
        e = mk(); F(e, 0x6350, clt); B(e, 0x7E76, 1); up = dn = None
        for rpm in range(0, 1200, 10):
            F(e, 0x6624, rpm); run(e, 0x3E8DC)
            if b(e, 0x7E76) == 0: up = rpm; break
        for rpm in range(1200, -1, -10):
            F(e, 0x6624, rpm); run(e, 0x3E8DC)
            if b(e, 0x7E76) == 1: dn = rpm; break
        m[clt] = (up, dn)
    report('D1b', all(x and y and y < x for x, y in m.values()), f'[7E76] 1 -> 0 at rpm, 0 -> 1 at rpm: {m}')

    # E1
    def jumps(step, permit=1, n=400):
        e = mk(); e.stub(0x297A0, r0=0); B(e, 0x6165, permit); s = 50.0; F(e, 0x612C, s)
        for i in range(1, n + 1):
            if i % 4 == 0: s = 50.0 + (step if s == 50.0 else 0)
            F(e, 0x5FFC, s); run(e, 0x1A50C)
            if b(e, 0x6167) == 1: return i, b(e, 0x6167)
        return None, 0
    j = {x: jumps(x)[0] for x in (0.5, 0.9, 1.1, 5.0)}; off = jumps(5.0, 0)[0]
    e = mk(); e.stub(0x297A0, r0=0); B(e, 0x6167, 1); F(e, 0x5FFC, 50.0); F(e, 0x612C, 50.0); run(e, 0x1A50C, 100)
    report('E1', j[0.5] is None and j[0.9] is None and j[1.1] and j[5.0] == j[1.1] and off is None and b(e, 0x6167) == 1,
           f'limit byte {C[0xC21B1]}, step {T.b2f(T.U32(C, 0xC234C))}: calls until set by step size {j}; permit off {off}; stays {b(e, 0x6167)}')
    # E2
    def held(btn, first=1, n=400):
        e = mk(); e.write(A(0x8C98), 2, 100); B(e, 0x65AE, 0)
        for i in range(1, n + 1):
            B(e, btn, 1 if i >= first else 0); run(e, 0x1A32E)
            if b(e, 0x6168) == 1: return i
        return None
    h = {hex(x): held(x) for x in (0x5FCB, 0x5FCC, 0x5FCF, 0x5FD7, 0x5FC1)}; late = {x: held(0x5FCB, x) for x in (10, 30, 60)}; other = held(0x5FCA)
    report('E2', all(h.values()) and len(set(h.values())) == 1 and late[60] is None and other is None, f'held from the start: {h}; pressed first at pass n: {late}; other byte {other}')

    # G1: the consumers
    def tgt(ask, cap, sel=1, agree=1):
        e = mk(sel=sel); B(e, 0x5F46, agree); B(e, 0x6155, 1); B(e, 0x615F, 0); F(e, 0x5F30, ask); F(e, 0x20CC, cap); F(e, 0x20C4, cap); F(e, 0x5FFC, cap); F(e, 0x61B0, cap)
        run(e, 0x1B828); return f(e, 0x61B0)
    lo = round(T.b2f(T.U32(C, 0xC2360)), 3)
    g = [tgt(80, 100), tgt(120, 100), tgt(0, 100), tgt(80, 100, sel=0), tgt(80, 100, agree=0)]

    def brk(v, sel=1, n=1):
        e = mk(sel=sel); F(e, 0x5F38, v); run(e, 0x1A60E, n); return b(e, 0x616C)
    lim = T.U16(C, 0xC21FC) if hasattr(T, 'U16') else int.from_bytes(C[0xC21FC:0xC21FE], 'big')
    k = [brk(0.5, n=400), brk(0.5, sel=0), brk(0, n=lim), brk(0, n=lim + 1), brk(0.01, n=lim + 1)]

    def low(v, n, eng=1):
        e = mk(); B(e, 0x5F46, 1); B(e, 0x6155, eng); F(e, 0x5F30, v); run(e, 0x1A6B8, n); return b(e, 0x616D)
    z = [low(lo - 1, 62), low(lo - 1, 63), low(lo + 1, 200), low(lo - 1, 200, 0)]
    report('G1', g == [80.0, 100.0, lo, 100.0, 100.0] and k == [1, 0, 1, 0, 0] and z == [0, 1, 0, 0],
           f'target speed [61B0] {g} (floor {lo}); [616C] {k} (held {lim} passes after the request is 0); [616D] {z}')

    # F1
    random.seed(1); w = set(); e = mk(); e0 = e.write

    def wr(a, s, v): w.add(a & 0xFFFF) if a >= 0xFFFF2000 else None; return e0(a, s, v)
    for i in range(1500):
        frame(e, 0x5F1C, [random.randrange(256) for _ in range(16)]); e.miss = {x for x in (17, 18) if random.random() < .3}
        e.write = wr; run(e, 0x17AB8); run(e, 0x17D32); e.write = e0
    out = sorted(hex(x) for x in w if not 0x5F2C <= x <= 0x5F54 and not 0xB000 <= x)
    report('F1', bool(w) and set(out) <= {'0x5e45'}, f'{len(w)} cells written; outside [5F2C]..[5F54]: {out}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    sys.exit(main())
