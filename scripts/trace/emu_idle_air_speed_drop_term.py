#!/usr/bin/env python3
"""Emulation checks for the idle-air term [8B5C] of 0x054852 (batch 7, cluster 4, second term).

    python3 scripts/trace/emu_idle_air_speed_drop_term.py           # exit 0, about 17 s (13,005 checks)
    python3 scripts/trace/emu_idle_air_speed_drop_term.py --quick

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/idle_air_speed_drop_term_trace.txt.

ROM and a Python transcription start from the same random RAM; every byte written is compared.  Nothing is
stubbed.  The library routines 0x0BE830 (1-D record lookup) and 0x0BE960 (float max), decoded by the function
programme, are run from the ROM on both sides.  fmac is taken fused (one rounding toward zero), as the emulator
does; the ROM's own FPU self-test does not tell fused from unfused.

Passes: A static, three bins;  B the function, random and targeted states;  C scenarios;  D coverage
"""
import hashlib
import json
import math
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
RNG = random.Random(2026121909)
NCASE = 0
T0 = time.time()
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000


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


def calf(a):
    return b2f(calb(a))


def fused(terms, fallback):
    """Exact value of a sum of products, rounded once toward zero; non-finite operands go through Python."""
    if not all(math.isfinite(b2f(x)) for t in terms for x in t):
        return f2b(fallback())
    q = sum((Fraction(b2f(t[0])) * Fraction(b2f(t[1])) if len(t) == 2 else Fraction(b2f(t[0]))) for t in terms)
    return E.rz_bits(q) if q != 0 else f2b(fallback())


def fsub(a, b):
    return fused([(a,), (b ^ 0x80000000,)], lambda: b2f(a) - b2f(b))


def fmac(f0, fm, fn):
    return fused([(f0, fm), (fn,)], lambda: b2f(f0) * b2f(fm) + b2f(fn))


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


def fmax(a, b):
    return rom_f(0x0BE960, 0, {4: a, 5: b})


def rec(r, x):
    return rom_f(0x0BE830, r, {4: x})


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(A | a, 0)
    def s8(self, a): return s8(self.u8(a))

    def u32(self, a):
        return struct.unpack('>I', bytes(self.b.get((A | a) + i, 0) for i in range(4)))[0]

    def f(self, a): return b2f(self.u32(a))

    def w8(self, a, v):
        self.b[A | a] = v & 0xFF
        self.w[A | a] = v & 0xFF

    def w32(self, a, v):
        for i, byte in enumerate(struct.pack('>I', v & 0xFFFFFFFF)):
            self.b[(A | a) + i] = byte
            self.w[(A | a) + i] = byte


# ---- the model -------------------------------------------------------------------------------------------
def m_054852(m):
    en = m.s8(0x65C5) == 1                          # 0x022CF4()
    released, neutral = m.u8(0x64F5), m.u8(0x65C0)
    speed, n, dn = m.f(0x65FC), m.u32(0x6640), m.u32(0x6644)
    if not (speed > calf(0x0D6720)):                # the walking-pace flag: set at 4.0 and below ...
        m.w8(0x8BD0, 1)
    elif speed > calf(0x0D6724):                    # ... cleared above 5.0, kept in between
        m.w8(0x8BD0, 0)
    gain = calb(0x0D671C) if 0.0 > b2f(dn) else calb(0x0D6718)
    old = m.u32(0x8B5C)
    if not en:
        m.w32(0x8B50, 0)
        m.w32(0x8B5C, 0)
    elif neutral == 1 or released == 1:
        m.w32(0x8B50, 0)
        m.w32(0x8B5C, fmax(fsub(old, calb(0x0D6714)), 0))
    elif m.s8(0x8BD0) == 0 or m.u8(0x8BCC) < ROM[0x0D6185]:
        m.w32(0x8B50, 0)
        m.w32(0x8B5C, fmax(fsub(old, calb(0x0D6710)), 0))
    else:
        rpm = m.u32(0x6624)
        fall = rec(0x0AEFE4, rpm)
        m.w32(0x8BAC, fall)
        below = rec(0x0AEFF0, rpm)
        m.w32(0x8BB0, below)
        cand = fsub(m.u32(0x8B50), fall)
        m.w32(0x8B54, cand)
        follow = fmac(m.u32(0x8BA8), gain, fsub(m.u32(0x8BA4), below))
        ref = fmax(follow, cand)
        m.w32(0x8B50, ref)
        d = fsub(n, ref)
        m.w32(0x8B58, d)
        air = rec(0x0AEFFC, d)
        m.w32(0x8BB4, air)
        m.w32(0x8B5C, fmax(fsub(old, calb(0x0D670C)), air))
    if neutral == 0 and released == 0 and m.u8(0x8BD0) == 1:
        m.w8(0x8BCC, min(m.u8(0x8BCC) + 1, 0xFF))
    else:
        m.w8(0x8BCC, 0)
    m.w32(0x8BA4, n)
    m.w32(0x8BA8, dn)


# ---- emulator side ---------------------------------------------------------------------------------------
FL = {0x65FC: (0.0, 3.9, 4.0, 4.1, 4.9, 5.0, 5.1, 30.0, -1.0),
      0x6624: (0.0, 700.0, 999.0, 1500.0, 2000.0, 2500.0, 3000.0, 6000.0),
      0x6640: (0.0, 600.0, 750.0, 800.0, 1200.0, 2000.0),
      0x6644: (0.0, 0.0, -1.0, -50.0, -100.0, 20.0, 100.0, -0.0),
      0x8B50: (0.0, 500.0, 700.0, 790.0, 1150.0, 2500.0),
      0x8B5C: (0.0, 0.0, 0.004, 0.005, 0.0051, 0.5, 1.0, 1.01, 4.0, 10.0, 12.0, -1.0),
      0x8BA4: (0.0, 650.0, 800.0, 1250.0, 2100.0),
      0x8BA8: (0.0, -30.0, -100.0, 50.0)}
BY = {0x65C5: (1, 1, 1, 0, 2), 0x64F5: (0, 0, 0, 1, 2), 0x65C0: (0, 0, 0, 1, 2), 0x8BD0: (0, 1, 1, 2, 0xFF),
      0x8BCC: (0, 1, 7, 8, 9, 0x7F, 0x80, 0xFE, 0xFF)}


def random_image():
    img = {}
    for a, vals in FL.items():
        r = RNG.random()
        bits = (f2b(RNG.choice(vals)) if r < 0.55 else f2b(RNG.uniform(-900.0, 3000.0)) if r < 0.9 else
                RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000, 0x80000000, RNG.randrange(1 << 32))))
        for i, byte in enumerate(struct.pack('>I', bits)):
            img[(A | a) + i] = byte
    for a, vals in BY.items():
        img[A | a] = RNG.choice(vals)
    for a in (0x8B54, 0x8B58, 0x8BAC, 0x8BB0, 0x8BB4):
        for i in range(4):
            img[(A | a) + i] = RNG.randrange(256)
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
    ok(e.call(0x054852) == 'return', '0x054852 returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    m_054852(m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    return m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x054852, 0x054AFC), (0x0D670C, 0x0D6728), (0x0D6185, 0x0D6186), (0x0AEFE4, 0x0AF008)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
        for r in (0x0AEFE4, 0x0AEFF0, 0x0AEFFC):
            for off in (4, 8):
                p = struct.unpack_from('>I', ROM, r + off)[0]
                ok(rom[p:p + 40] == ROM[p:p + 40], f'{name}: the data of record {r:#08x} differs')
    ok([round(calf(a), 6) for a in (0x0D670C, 0x0D6710, 0x0D6714, 0x0D6718, 0x0D671C, 0x0D6720, 0x0D6724)] ==
       [0.005, 0.01, 1.0, 0.7, 2.0, 4.0, 5.0], 'the seven constants')
    ok(ROM[0x0D6185] == 8, 'the count limit is 8')

    def look(r, x):
        return b2f(rec(r, f2b(x)))
    ok([look(0x0AEFE4, x) for x in (0.0, 2000.0, 2500.0, 3000.0, 9000.0)] == [10.0, 10.0, 55.0, 100.0, 100.0], 'record 0x0AEFE4')
    ok([look(0x0AEFF0, x) for x in (0.0, 1000.0, 2000.0, 5000.0)] == [10.0, 10.0, 20.0, 50.0], 'record 0x0AEFF0')
    ok([look(0x0AEFFC, x) for x in (50.0, 0.0, -100.0, -300.0, -500.0, -900.0)] == [0.0, 0.0, 2.0, 6.0, 10.0, 10.0],
       'record 0x0AEFFC: 0 at no drop, 2 per 100 down to 10 at -500')
    ok(abs(look(0x0AEFFC, -1.0) - 0.1) < 1e-6, 'and 0.1 one unit below')


def pass_b():
    for i in range(500 if QUICK else 6000):
        compare(random_image(), f'case {i}')
    for en in (0, 1):
        for neutral in (0, 1, 2):
            for released in (0, 1, 2):
                for flag in (0, 1):
                    for count in (0, 7, 8, 0xFF):
                        for speed in (3.0, 4.5, 6.0):
                            img = random_image()
                            img.update({A | 0x65C5: en, A | 0x65C0: neutral, A | 0x64F5: released, A | 0x8BD0: flag,
                                        A | 0x8BCC: count})
                            for i, byte in enumerate(struct.pack('>f', speed)):
                                img[(A | 0x65FC) + i] = byte
                            compare(img, f'{en} {neutral} {released} {flag} {count} {speed}')


def pass_c():
    names = {'speed': 0x65FC, 'rpm': 0x6624, 'ne': 0x6640, 'dne': 0x6644, 'term': 0x8B5C}

    def put(img, **kw):
        for name, v in kw.items():
            if name in names:
                for i, byte in enumerate(struct.pack('>f', v)):
                    img[(A | names[name]) + i] = byte
            else:
                img[A | {'released': 0x64F5, 'neutral': 0x65C0, 'en': 0x65C5}[name]] = v
        return img

    def start(**kw):
        img = {A | a: 0 for a in BY}
        for a in list(FL) + [0x8B54, 0x8B58, 0x8BAC, 0x8BB0, 0x8BB4]:
            for i in range(4):
                img[(A | a) + i] = 0
        img[A | 0x65C5] = 1
        return put(img, **kw)

    def run(img, steps, **kw):
        outs = []
        for _ in range(steps):
            m = compare(put(img, **kw), 'scenario')
            img = dict(m.b)
            outs.append((round(m.f(0x8B5C), 4), round(m.f(0x8B50), 2), m.u8(0x8BCC)))
        return img, outs

    # 1. pedal on, in gear, 3 km/h, engine speed steady at 900: eight steps arm it; from the ninth the reference
    #    sits 10 below the speed of the step before, and the term stays 0
    img, o = run(start(speed=3.0, rpm=900.0, ne=900.0), 12)
    ok([x[2] for x in o] == list(range(1, 13)) and [x[1] for x in o] == [0.0] * 8 + [890.0] * 4, f'armed on the 9th: {o}')
    ok(all(x[0] == 0.0 for x in o), 'steady speed: no air')
    # 2. the speed sags 60 a step: the reference falls only 10 a step (record 0x0AEFE4), so the gap opens by 50
    #    a step and the term follows record 0x0AEFFC of the gap: 1.04 at -50, then 2, 3 .. 8
    seq = []
    for k in range(1, 9):
        img, o = run(img, 1, ne=900.0 - 60.0 * k, dne=-60.0)
        seq.append(o[0])
    ok([x[0] for x in seq] == [1.0404, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0], f'the term grows with the gap: {seq}')
    ok([x[1] for x in seq] == [890.0, 880.0, 870.0, 860.0, 850.0, 840.0, 830.0, 820.0], 'the reference falls 10 a step')
    # 3. the speed recovers to 900, rising 60 a step: the term falls only 0.005 a step while armed, and the
    #    reference jumps to 900 - 10 + 0.7 * 60 = 932
    img, o = run(img, 3, ne=900.0, dne=60.0)
    ok([x[0] for x in o] == [7.995, 7.99, 7.985] and [x[1] for x in o] == [810.0, 932.0, 932.0], f'recovery: {o}')
    # 4. above 5 km/h the flag clears: count and reference to 0, the term falls 0.01 a step
    img, o = run(img, 2, speed=5.1)
    ok(o == [(7.975, 0.0, 0), (7.965, 0.0, 0)], f'above 5: {o}')
    # 5. pedal released: 1.0 a step
    img, o = run(img, 6, released=1)
    ok([x[0] for x in o] == [6.965, 5.965, 4.965, 3.965, 2.965, 1.965], f'released: {o}')
    img, o = run(img, 3)
    ok([x[0] for x in o] == [0.965, 0.0, 0.0], 'and it stops at 0')
    # 6. the enable byte off: 0 at once
    _, o = run(put(dict(img), term=7.0), 1, en=0)
    ok(o[0][0] == 0.0, 'disabled: 0')
    # 7. the record tops out: a gap of 500 and more gives 10
    img3, _ = run(start(speed=3.0, rpm=900.0, ne=900.0), 10)
    _, o = run(img3, 1, ne=100.0)
    ok(o[0][0] == 10.0, f'the most it can be is 10: {o}')


def pass_d():
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    c = FC.Census(ROM)
    c.lit_addrs = set()
    end = int(by[0x054852]['end'], 16)
    _, visited, _ = c.walk(0x054852, commit=False, limit=20000)
    body = sorted(a for a in visited if 0x054852 <= a < end)
    ok(len(body) == by[0x054852]['insns'] == 193, f'{len(body)} instructions')
    ok(by[0x054852]['callers'] == ['0x04AA58'], 'called from the crank-synchronous task 0x04AA58')
    return len(body), [a for a in body if a not in EXECUTED]


def main():
    pass_a()
    pass_b()
    pass_c()
    total, missing = pass_d()
    ok(not missing, f'never executed: {[hex(a) for a in missing]}')
    print(f'coverage: {total - len(missing)} of {total} instructions executed')
    print(f'emu_idle_air_speed_drop_term: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
