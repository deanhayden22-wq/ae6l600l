#!/usr/bin/env python3
"""Emulation checks for the idle-air term [8AFC] of 0x053ED8 (batch 7, cluster 4: "the idle-air sum terms").

    python3 scripts/trace/emu_idle_air_retard_term.py           # exit 0, about 50 s (8,812 checks)
    python3 scripts/trace/emu_idle_air_retard_term.py --quick

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/idle_air_retard_term_trace.txt.

ROM and a Python transcription start from the same random RAM; every byte written is compared.  Nothing is
stubbed.  The library routines 0x0BE8E4 (2-D record lookup) and 0x0BEA40 (lag with snap), decoded by the function
programme, are run from the ROM on both sides.

Passes: A static, three bins: code, the five records, the eight constants
        B the function, random and targeted states;  C scenarios: warm, cold, the decay;  D coverage
"""
import hashlib
import json
import os
import random
import struct
import sys
import time
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
import sh2e_emu as E            # noqa: E402
import function_census as FC    # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()   # rebuilt in place; not pinned
BINS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', R19E))

QUICK = '--quick' in sys.argv
RNG = random.Random(2026121908)
NCASE = 0
T0 = time.time()
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000
SNAP = 0x3B960000
REC_W = 0x0AF0E4                                   # on coolant [6350] and the latched coolant [6354]
REC_T = {(1, True): 0x0AF020, (1, False): 0x0AF058, (0, True): 0x0AF03C, (0, False): 0x0AF074}


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def s8(x):
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def calb(a):
    return struct.unpack_from('>I', ROM, a)[0]


def special(bits):
    return (bits & 0x7F800000) == 0x7F800000


def farith(a_bits, b_bits, op):
    """One SH-2E add or multiply: exact, rounded toward zero."""
    a, b = b2f(a_bits), b2f(b_bits)
    if special(a_bits) or special(b_bits):
        return f2b(a + b if op == '+' else a * b)
    q = Fraction(a) + Fraction(b) if op == '+' else Fraction(a) * Fraction(b)
    if q == 0:
        return f2b(a + b if op == '+' else a * b)
    return E.rz_bits(q)


_EMU = None
_CACHE = {}


def rom_f(addr, r4=0, fr=None):
    global _EMU
    fr = fr or {}
    key = (addr, r4, tuple(sorted(fr.items())))
    if key in _CACHE:
        return _CACHE[key]
    if _EMU is None:
        _EMU = E.Emu(ROM)
    for k, v in fr.items():
        _EMU.FR[k] = v
    assert _EMU.call(addr, regs={4: r4}) == 'return'
    if len(_CACHE) < 300000:
        _CACHE[key] = _EMU.FR[0]
    return _EMU.FR[0]


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(A | a, 0)
    def s8(self, a): return s8(self.u8(a))

    def u32(self, a):
        return struct.unpack('>I', bytes(self.b.get((A | a) + i, 0) for i in range(4)))[0]

    def w32(self, a, v):
        for i, byte in enumerate(struct.pack('>I', v & 0xFFFFFFFF)):
            self.b[(A | a) + i] = byte
            self.w[(A | a) + i] = byte


# ---- the model -------------------------------------------------------------------------------------------
def m_053ED8(m):
    state = m.u8(0x8970)
    b4 = m.s8(0x65C5) == 1                         # 0x022CF4()
    b8 = m.s8(0x67FC) == 1                         # 0x023E48()
    b12 = m.s8(0x647C) != 1                        # 0x021016() answers 2 then, 0 when the byte is 1
    w = rom_f(0x0BE8E4, REC_W, {4: m.u32(0x6350), 5: m.u32(0x6354)})
    m.w32(0x8B08, w)
    odd = state in (4, 7, 8)
    if b4:
        k = calb(0x0D6708) if odd else calb(0x0D6704)
    elif m.u8(0x65C0) == 1:
        k = calb(0x0D66F8) if odd else f2b(1.0)
    else:
        k = calb(0x0D6700) if odd else calb(0x0D66FC)
    m.w32(0x8B0C, k)
    x = m.u32(0x7FBC)
    if ROM[0x0D6184] == 90:
        x = farith(x, m.u32(0x8000), '+')
    m.w32(0x8B10, x)
    t = rom_f(0x0BE8E4, REC_T[(1 if m.u8(0x8E7E) == 1 else 0, b12)], {4: x, 5: m.u32(0x895C)})
    m.w32(0x8B04, t)
    p = farith(farith(t, w, '*'), k, '*')
    m.w32(0x8B00, p)
    old = m.u32(0x8AFC)
    if b2f(p) > b2f(old):
        m.w32(0x8AFC, p)                           # up at once
    else:
        kk = calb(0x0D66F4) if b8 else calb(0x0D66F0)
        m.w32(0x8AFC, rom_f(0x0BEA40, 0, {4: p, 5: old, 6: kk, 7: SNAP}))


# ---- emulator side ---------------------------------------------------------------------------------------
FL = {0x895C: (0.0, 650.0, 800.0, 1000.0, 1999.0, 2000.0, 2500.0, -5.0),
      0x7FBC: (0.0, 0.0, 1.0, 2.0, 3.0, 7.5, 14.0, 21.0, 30.0, -3.0),
      0x8000: (0.0, 0.0, 0.5, 5.0, 12.0, 20.04, -1.0),
      0x6350: (-45.0, -40.0, 0.0, 20.0, 60.0, 65.0, 70.0, 75.0, 80.0, 90.0, 110.0, 130.0),
      0x6354: (-45.0, -40.0, -10.0, 20.0, 60.0, 90.0),
      0x8AFC: (0.0, 0.0, 0.001, 0.5, 1.0, 1.9, 4.0, 7.3, 50.0, -1.0)}
BY = {0x8970: (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xFF), 0x8E7E: (0, 1, 1, 2), 0x65C0: (0, 1, 1, 2), 0x65C5: (0, 0, 1, 2),
      0x67FC: (0, 1, 2), 0x647C: (0, 1, 1, 2)}


def random_image():
    img = {}
    for a, vals in FL.items():
        r = RNG.random()
        bits = (f2b(RNG.choice(vals)) if r < 0.6 else f2b(RNG.uniform(-10.0, 30.0)) if r < 0.92 else
                RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000, 0x80000000, RNG.randrange(1 << 32))))
        for i, byte in enumerate(struct.pack('>I', bits)):
            img[(A | a) + i] = byte
    for a, vals in BY.items():
        img[A | a] = RNG.choice(vals)
    for a in range(0x8B00, 0x8B14):
        img[A | a] = RNG.randrange(256)
    return img


def new_emu(img):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()


def compare(img, tag):
    e = new_emu(img)
    ok(e.call(0x053ED8) == 'return', '0x053ED8 returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    m_053ED8(m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    return m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x053ED8, 0x05408C), (0x0D66F0, 0x0D670C), (0x0D6184, 0x0D6185), (0x0AF020, 0x0AF090),
                       (0x0AF0E4, 0x0AF100), (0x022CF4, 0x022CFE), (0x023E48, 0x023E52), (0x021016, 0x021026)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    ok([b2f(calb(a)) for a in (0x0D66F0, 0x0D66F4)] == [0.5, 0.0625], 'the two decay weights')
    ok([b2f(calb(a)) for a in (0x0D66F8, 0x0D66FC, 0x0D6700, 0x0D6704, 0x0D6708)] == [1.0] * 5,
       'all five state factors are 1.0')
    ok(ROM[0x0D6184] == 90, 'calibration byte 0x0D6184 is 90: [8000] is added to [7FBC]')

    def look(rec, a, b):
        return b2f(rom_f(0x0BE8E4, rec, {4: f2b(a), 5: f2b(b)}))
    for rec in REC_T.values():
        ok(look(rec, 0.0, 800.0) == 0.0 and look(rec, -5.0, 800.0) == 0.0, f'record {rec:#08x}: 0 at and below 0')
        ok(all(look(rec, x, 0.0) == look(rec, x, 2000.0) for x in (1.0, 5.0, 9.5, 30.0)), 'no dependence on the target')
    ok(look(0x0AF020, 14.0, 800.0) == look(0x0AF03C, 99.0, 800.0) == 1.8984375, 'records A end at 1.898')
    ok(look(0x0AF058, 21.0, 800.0) == look(0x0AF074, 99.0, 800.0) == 1.28125, 'records B end at 1.281')
    ok(all(look(0x0AF020, x, 0.0) == look(0x0AF03C, x, 0.0) and look(0x0AF058, x, 0.0) == look(0x0AF074, x, 0.0)
           for x in (0.5, 2.0, 3.0, 7.0, 13.0, 20.0)), 'the two members of each pair hold the same data')
    ok(abs(look(REC_W, 80.0, 20.0) - 1.0) < 1e-4 and abs(look(REC_W, 70.0, 20.0) - 1.6) < 1e-4
       and abs(look(REC_W, 20.0, 20.0) - 3.6) < 1e-4 and abs(look(REC_W, -40.0, -40.0) - 3.8) < 1e-4,
       'the coolant factor: 3.8 cold, 3.6 at 20, 1.6 at 70, 1.0 from 80')
    ok(all(look(REC_W, c, -40.0) == look(REC_W, c, 60.0) for c in (-20.0, 35.0, 65.0, 75.0, 100.0)),
       'the coolant factor does not depend on [6354]')


def pass_b():
    for i in range(400 if QUICK else 4000):
        compare(random_image(), f'case {i}')
    # every state against the three selector bytes
    for state in range(10):
        for c5 in (0, 1):
            for c0 in (0, 1, 2):
                for e7e in (0, 1):
                    for b647 in (0, 1):
                        img = random_image()
                        img.update({A | 0x8970: state, A | 0x65C5: c5, A | 0x65C0: c0, A | 0x8E7E: e7e, A | 0x647C: b647})
                        m = compare(img, f'state {state} {c5} {c0} {e7e} {b647}')
                        ok(m.u32(0x8B0C) == f2b(1.0), 'the state factor is 1.0 in every state as shipped')


def pass_c():
    def run(old, x, r, cool, n=1, b67fc=0, b647c=0):
        img = {A | a: 0 for a in list(BY) + list(range(0x8B00, 0x8B14))}
        img[A | 0x67FC], img[A | 0x647C] = b67fc, b647c
        for a, v in ((0x895C, 800.0), (0x7FBC, x), (0x8000, r), (0x6350, cool), (0x6354, 20.0), (0x8AFC, old)):
            for i, byte in enumerate(struct.pack('>f', v)):
                img[(A | a) + i] = byte
        outs = []
        for _ in range(n):
            m = compare(img, f'scenario {old} {x} {r} {cool}')
            img = dict(m.b)
            outs.append(b2f(m.u32(0x8AFC)))
        return outs

    # 1. warm, no retard: the term is 0 and stays 0
    ok(run(0.0, 0.0, 0.0, 90.0, 3) == [0.0, 0.0, 0.0], 'no retard: 0')
    # 2. warm, 4 degrees of [7FBC]: records A give 0.898, at once
    ok(abs(run(0.0, 4.0, 0.0, 90.0)[0] - 0.8984375) < 1e-3, 'warm, 4 degrees: 0.898 on the first pass')
    # 3. the two retards add: 3 + 4 reads the record at 7
    ok(run(0.0, 3.0, 4.0, 90.0) == run(0.0, 7.0, 0.0, 90.0), '[7FBC] + [8000]')
    # 4. cold: 20 degrees of retard at 20 C: 1.898 * 3.6 = 6.83
    v = run(0.0, 0.0, 20.0, 20.0)[0]
    ok(abs(v - 1.8984375 * 3.6) < 2e-3, f'cold, 20 degrees at 20 C: {v:.3f}')
    # 5. with byte [647C] == 1 the gentler records B are used: 21 degrees and more give 1.281
    ok(abs(run(0.0, 25.0, 0.0, 90.0, b647c=1)[0] - 1.28125) < 1e-3, 'records B: 1.281')
    # 6. the retard gone: the term moves half the distance each pass and snaps to 0 inside 0.0046
    d = run(2.0, 0.0, 0.0, 90.0, 10)
    ok(d[:3] == [1.0, 0.5, 0.25] and d[7] == 0.0078125 and d[8] == 0.0, f'decay by halves, then 0: {d}')
    # 7. with byte [67FC] == 1 the step is 0.0625 of the distance per pass: a slow decay
    d = run(2.0, 0.0, 0.0, 90.0, 3, b67fc=1)
    ok(d == [1.875, 1.7578125, 1.64794921875], f'the slow decay: {d}')


def pass_d():
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    c = FC.Census(ROM)
    c.lit_addrs = set()
    end = int(by[0x053ED8]['end'], 16)
    _, visited, _ = c.walk(0x053ED8, commit=False, limit=20000)
    body = sorted(a for a in visited if 0x053ED8 <= a < end)
    ok(len(body) == by[0x053ED8]['insns'] == 162, f'{len(body)} instructions')
    ok(by[0x053ED8]['callers'] == ['0x04907C'], 'called from the 8-tick task 0x04907C')
    return len(body), [a for a in body if a not in EXECUTED]


def main():
    pass_a()
    pass_b()
    pass_c()
    total, missing = pass_d()
    ok(not missing, f'never executed: {[hex(a) for a in missing]}')
    print(f'coverage: {total - len(missing)} of {total} instructions executed')
    print(f'emu_idle_air_retard_term: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
