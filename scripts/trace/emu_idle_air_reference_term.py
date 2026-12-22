#!/usr/bin/env python3
"""Emulation checks for the idle-air term [8B30] of 0x054260 (batch 7, cluster 4, fourth and last term).

    python3 scripts/trace/emu_idle_air_reference_term.py           # exit 0, about 40 s (25,423 checks)
    python3 scripts/trace/emu_idle_air_reference_term.py --quick

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/idle_air_reference_term_trace.txt.

ROM and a Python transcription start from the same random RAM; every byte written is compared.  Nothing is
stubbed.  The library routines 0x0BE554 (saturating add), 0x0BE960 / 0x0BE970 (float max / min) and 0x0BE56C
(clamp), decoded by the function programme, are run from the ROM on both sides.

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
RNG = random.Random(2026121911)
NCASE = 0
T0 = time.time()
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000
STATE = (0x5BE3, 0x65BF, 0x65C6, 0x65C7, 0x65C8, 0x65C9)       # the six bytes whose stillness is counted
PREV = (0x8B44, 0x8B45, 0x8B46, 0x8B47, 0x8B48, 0x8B49)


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


def exact(a_bits, b_bits, op):
    a, b = b2f(a_bits), b2f(b_bits)
    py = {'+': lambda: a + b, '-': lambda: a - b, '*': lambda: a * b}[op]
    if not (math.isfinite(a) and math.isfinite(b)):
        return f2b(py())
    q = {'+': Fraction(a) + Fraction(b), '-': Fraction(a) - Fraction(b), '*': Fraction(a) * Fraction(b)}[op]
    return E.rz_bits(q) if q != 0 else f2b(py())


_EMU = None
_CACHE = {}


def rom_f(addr, fr):
    global _EMU
    key = (addr, tuple(sorted(fr.items())))
    if key in _CACHE:
        return _CACHE[key]
    if _EMU is None:
        _EMU = E.Emu(ROM)
    for k, v in fr.items():
        _EMU.FR[k] = v
    assert _EMU.call(addr) == 'return'
    if len(_CACHE) < 300000:
        _CACHE[key] = _EMU.FR[0]
    return _EMU.FR[0]


def fmax(a, b): return rom_f(0x0BE960, {4: a, 5: b})
def fmin(a, b): return rom_f(0x0BE970, {4: a, 5: b})
def clamp(v, lo, hi): return rom_f(0x0BE56C, {4: v, 5: lo, 6: hi})


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(A | a, 0)
    def s8(self, a): return s8(self.u8(a))
    def u16(self, a): return (self.u8(a) << 8) | self.u8(a + 1)

    def u32(self, a):
        return struct.unpack('>I', bytes(self.b.get((A | a) + i, 0) for i in range(4)))[0]

    def f(self, a): return b2f(self.u32(a))

    def put(self, a, n, v):
        for i in range(n):
            byte = (v >> (8 * (n - 1 - i))) & 0xFF
            self.b[(A | a) + i] = byte
            self.w[(A | a) + i] = byte

    def w8(self, a, v): self.put(a, 1, v)
    def w16(self, a, v): self.put(a, 2, v)
    def w32(self, a, v): self.put(a, 4, v)


# ---- the model -------------------------------------------------------------------------------------------
def m_054260(m):
    cur = [m.u8(a) for a in STATE]
    load = cur[0]
    i_old, p_old = m.u32(0x8B2C), m.u32(0x8B34)                # read at entry, before anything is written
    still = all(cur[k] == m.u8(PREV[k]) for k in range(6))
    m.w16(0x8B4A, min(m.u16(0x8B4A) + 1, 0xFFFF) if still else 0)
    narrow = m.s8(0x3444) == 1
    m.w32(0x8B3C, calb(0x0D62D0 if narrow else 0x0D62D4))      # the lower bound of the slow part
    m.w32(0x8B40, calb(0x0D62EC if narrow else 0x0D62F0))      # the lower bound of the quick part
    count = m.u16(0x8B4A)
    go = m.u8(0x8B1C) == 1 and count != 0 and count >= struct.unpack_from('>H', ROM, 0x0D61BE)[0]
    if go:
        if load == 1:
            have = m.s8(0x3448) == 1
            if have:
                m.w32(0x8B38, exact(m.u32(0x344C), m.u32(0x8B28), '-'))
        else:
            have = m.s8(0x3446) == 1
            if have:
                m.w32(0x8B38, exact(m.u32(0x3454), m.u32(0x8B28), '-'))
        go = have and load in (0, 1)
    if go:
        err, out = m.f(0x8B38), m.f(0x8B30)
        v = i_old
        if not (calf(0x0D62B0) > err) and calf(0x0D62B8) > out:
            v = exact(v, calb(0x0D62BC), '+')
        elif not (err > calf(0x0D62AC)) and out > calf(0x0D62B4):
            v = exact(v, calb(0x0D62C4), '-')
        elif 0.0 > m.f(0x8B2C):
            v = fmin(exact(v, calb(0x0D62C0), '+'), 0)
        else:
            v = fmax(exact(v, calb(0x0D62C8), '-'), 0)
        m.w32(0x8B2C, clamp(v, m.u32(0x8B3C), calb(0x0D62CC)))
        if m.s8(0x8B1D) == 0:
            e_bits = m.u32(0x8B38)
            if not (calf(0x0D62DC) > err):
                p = fmax(exact(exact(e_bits, calb(0x0D62DC), '-'), calb(0x0D62E0), '*'), p_old)
                m.w8(0x8B1D, 1)
            elif not (err > calf(0x0D62D8)):
                p = fmin(exact(exact(e_bits, calb(0x0D62D8), '-'), calb(0x0D62E0), '*'), p_old)
                m.w8(0x8B1D, 1)
            elif 0.0 > m.f(0x8B34):
                p = fmin(exact(m.u32(0x8B34), calb(0x0D62E4), '+'), 0)
            else:
                p = fmax(exact(m.u32(0x8B34), calb(0x0D62E8), '-'), 0)
            m.w32(0x8B34, clamp(p, m.u32(0x8B40), calb(0x0D62F4)))
        m.w32(0x8B30, exact(m.u32(0x8B2C), m.u32(0x8B34), '+'))
    for k in range(6):
        m.w8(PREV[k], cur[k])


# ---- emulator side ---------------------------------------------------------------------------------------
FL = {0x8B28: (0.0, 1.0, 2.0, 2.4, 2.5, 2.6, 3.0, 3.5),
      0x344C: (2.0, 2.5, 3.0, 3.01, 0.0),
      0x3454: (2.0, 2.5, 2.8, 3.0, 0.0),
      0x8B2C: (0.0, 0.0, 0.0001, 0.0002, 0.0003, -0.0001, -0.0003, 0.5, 1.7995, 1.8, -1.8, -1.7995, 3.0),
      0x8B34: (0.0, 0.0, 0.0001, 0.0003, -0.0001, 0.2, 0.4999, 0.5, 0.9, -0.3),
      0x8B30: (0.0, 0.5, 0.6999, 0.7, 0.7001, -1.2499, -1.25, -1.2501, 2.0, -2.0),
      0x8B38: (0.0, 0.2999, 0.3, 0.3001, 0.4999, 0.5, 0.5001, 1.0, -0.4999, -0.5, -0.5001, -1.0)}
BY = {0x8B1C: (1, 1, 1, 0, 2), 0x8B1D: (0, 0, 1, 2), 0x3444: (0, 1, 2), 0x3446: (0, 1, 1, 2), 0x3448: (0, 1, 1, 2)}


def random_image():
    img = {}
    for a, vals in FL.items():
        r = RNG.random()
        bits = (f2b(RNG.choice(vals)) if r < 0.6 else f2b(RNG.uniform(-3.0, 3.0)) if r < 0.92 else
                RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000, 0x80000000, RNG.randrange(1 << 32))))
        for i, byte in enumerate(struct.pack('>I', bits)):
            img[(A | a) + i] = byte
    for a in (0x8B3C, 0x8B40):
        for i in range(4):
            img[(A | a) + i] = RNG.randrange(256)
    for a, vals in BY.items():
        img[A | a] = RNG.choice(vals)
    same = RNG.random() < 0.75
    for k in range(6):
        v = RNG.choice((0, 0, 1, 1, 2)) if k == 0 else RNG.choice((0, 1, 2, 0xFF))
        img[A | STATE[k]] = v
        img[A | PREV[k]] = v if same or RNG.random() < 0.8 else (v ^ 1)
    c = RNG.choice((0, 1, 123, 124, 125, 126, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF))
    img[A | 0x8B4A], img[A | 0x8B4B] = c >> 8, c & 0xFF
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
    ok(e.call(0x054260) == 'return', '0x054260 returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    m_054260(m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    return m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x054260, 0x054618), (0x0D62AC, 0x0D62F8), (0x0D61BE, 0x0D61C0)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    want = [-0.5, 0.3, -1.25, 0.7, 0.0008, 0.0002, 0.0008, 0.0002, 1.8, 0.0, -1.8, -0.5, 0.5, 1.0, 0.0002, 0.0002, 0.0,
            0.0, 0.5]
    ok([round(calf(0x0D62AC + 4 * i), 6) for i in range(19)] == want, 'the nineteen constants')
    ok(struct.unpack_from('>H', ROM, 0x0D61BE)[0] == 125, 'the stillness count is 125')


def pass_b():
    for i in range(600 if QUICK else 8000):
        compare(random_image(), f'case {i}')
    for load in (0, 1, 2):
        for b46 in (0, 1):
            for b48 in (0, 1):
                for en in (0, 1):
                    for armed in (0, 1):
                        for count in (0, 124, 125):
                            img = random_image()
                            for k in range(6):
                                img[A | PREV[k]] = img[A | STATE[k]] = (load if k == 0 else 1)
                            img.update({A | 0x3446: b46, A | 0x3448: b48, A | 0x8B1C: en, A | 0x8B1D: armed,
                                        A | 0x8B4A: 0, A | 0x8B4B: count})
                            compare(img, f'{load} {b46} {b48} {en} {armed} {count}')


def pass_c():
    def start(ref, measured, narrow=0):
        img = {A | a: 0 for a in list(BY) + list(STATE) + list(PREV) + [0x8B4A, 0x8B4B]}
        for a in list(FL) + [0x8B3C, 0x8B40]:
            for i in range(4):
                img[(A | a) + i] = 0
        img[A | 0x8B1C], img[A | 0x3446], img[A | 0x3444] = 1, 1, narrow
        for a, v in ((0x3454, ref), (0x8B28, measured)):
            for i, byte in enumerate(struct.pack('>f', v)):
                img[(A | a) + i] = byte
        return img

    def run(img, passes):
        out = []
        for k in range(passes):
            m = compare(img, f'scenario pass {k}')
            img = dict(m.b)
            out.append((m.f(0x8B30), m.f(0x8B2C), m.f(0x8B34), m.u8(0x8B1D)))
        return img, out

    # 1. nothing for the first 124 passes of an unchanged state; on the 125th the error is formed
    img, o = run(start(3.0, 2.0), 130)
    ok(all(x[0] == 0.0 for x in o[:124]) and o[124][0] > 0.0, f'the 125th pass is the first to act: {o[123:126]}')
    # 2. an error of 1.0: the quick part jumps to (1.0 - 0.5) * 1.0 = 0.5 once and is then held; the slow part
    #    steps 0.0008 a pass until the sum reaches 0.7 and stops there
    ok(abs(o[124][2] - 0.5) < 1e-6 and o[124][3] == 1 and abs(o[124][1] - 0.0008) < 1e-9, f'first acting pass: {o[124]}')
    img, o2 = run(img, 400)
    ok(abs(o2[-1][2] - 0.5) < 1e-6, 'the quick part is held')
    top = max(x[0] for x in o2)
    ok(top < 0.7009 and abs(o2[-1][0] - top) < 0.001, f'the sum stops rising at 0.7: {top}')
    # 3. an error of 0.4 (above 0.3, under 0.5): only the slow part moves, 0.0008 a pass, up to a sum of 0.7
    img, o = run(start(2.4, 2.0), 1100)
    ok(o[124][2] == 0.0 and o[124][3] == 0 and abs(o[124][1] - 0.0008) < 1e-9, f'slow part only: {o[124]}')
    ok(abs(o[-1][0] - 0.7) < 0.0009, f'and it stops at 0.7: {o[-1]}')
    # 4. an error of -1.0 with the wide bounds: the slow part runs down 0.0008 a pass until the sum is -1.25;
    #    the quick part cannot go below 0
    img, o = run(start(2.0, 3.0), 2000)
    ok(o[-1][2] == 0.0 and abs(o[-1][0] + 1.25) < 0.0009, f'down to -1.25: {o[-1]}')
    # 5. with kept byte [3444] == 1 the slow part cannot go below 0 either: the term stays 0
    img, o = run(start(2.0, 3.0, narrow=1), 400)
    ok(o[-1][0] == 0.0, f'narrow bounds: {o[-1]}')
    # 6. a change of any of the six bytes restarts the wait; the term keeps its value meanwhile
    img, o = run(start(2.4, 2.0), 400)
    held = o[-1][0]
    img[A | 0x65C7] = 1
    img, o = run(img, 126)
    ok(all(x[0] == held for x in o[:125]) and o[125][0] != held,
       'held for 125 passes after a change (the pass that sees it counts 0), then on')


def pass_d():
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    c = FC.Census(ROM)
    c.lit_addrs = set()
    end = int(by[0x054260]['end'], 16)
    _, visited, _ = c.walk(0x054260, commit=False, limit=20000)
    body = sorted(a for a in visited if 0x054260 <= a < end)
    ok(len(body) == by[0x054260]['insns'] == 327, f'{len(body)} instructions')
    ok(by[0x054260]['callers'] == ['0x04907C'], 'called from the 8-tick task 0x04907C')
    return len(body), [a for a in body if a not in EXECUTED]


def main():
    pass_a()
    pass_b()
    pass_c()
    total, missing = pass_d()
    ok(not missing, f'never executed: {[hex(a) for a in missing]}')
    print(f'coverage: {total - len(missing)} of {total} instructions executed')
    print(f'emu_idle_air_reference_term: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
