#!/usr/bin/env python3
"""Emulation checks for the idle-air term [8A14] of 0x052BCE: the learned air (batch 7, cluster 4, third term).

    python3 scripts/trace/emu_idle_air_learned_term.py           # exit 0, about 27 s (19,845 checks)
    python3 scripts/trace/emu_idle_air_learned_term.py --quick

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/idle_air_learned_term_trace.txt.

ROM and a Python transcription start from the same random RAM; every byte written is compared.  Stubbed: the
interrupt-mask pair 0x00317C / 0x003190 inside the guarded record write 0x0BDBCC (the emulator does not write
SR; the repo's convention).  0x0BDBCC itself, the clamp 0x0BE56C and the saturating add 0x0BE554, all decoded by
the function programme, are run from the ROM on both sides.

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
RNG = random.Random(2026121910)
NCASE = 0
T0 = time.time()
M32 = 0xFFFFFFFF
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000
KEPT = {2: 0x3428, 3: 0x3430, 4: 0x3438}                    # the learned cell of each condition
BOUNDS = {1: {1: (0x0D6600, 0x0D660C), 0: (0x0D6600, 0x0D660C)},
          2: {1: (0x0D65D8, 0x0D65DC), 0: (0x0D65E8, 0x0D65EC)},
          3: {1: (0x0D65F8, 0x0D6604), 0: (0x0D6610, 0x0D6618)},
          4: {1: (0x0D65FC, 0x0D6608), 0: (0x0D6614, 0x0D661C)}}


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def s16(x):
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def calb(a):
    return struct.unpack_from('>I', ROM, a)[0]


def calf(a):
    return b2f(calb(a))


def calw(a):
    return struct.unpack_from('>h', ROM, a)[0]


def farith(a_bits, b_bits, sign=1):
    a, b = b2f(a_bits), b2f(b_bits) * sign
    if not (math.isfinite(a) and math.isfinite(b)):
        return f2b(a + b)
    q = Fraction(a) + Fraction(b)
    return E.rz_bits(q) if q != 0 else f2b(a + b)


def stub_sr(e):
    e.stub(0x00317C, r0=0)
    e.stub(0x003190)


_EMU = None


def clamp150(bits):
    global _EMU
    if _EMU is None:
        _EMU = E.Emu(ROM)
    _EMU.FR[4], _EMU.FR[5], _EMU.FR[6] = bits, f2b(-150.0), f2b(150.0)
    assert _EMU.call(0x0BE56C) == 'return'
    return _EMU.FR[0]


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(A | a, 0)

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

    def guarded(self, a, bits):
        """0x0BDBCC(record, value), run from the ROM on the record as it stands."""
        e = E.Emu(ROM)
        lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
        e.init[lo:hi] = b'\x01' * (hi - lo)
        for i in range(-8, 16):
            e.ram[((A | a) + i) - E.RAM_LO] = self.b.get((A | a) + i, 0)
        stub_sr(e)
        e.FR[4] = bits
        assert e.call(0x0BDBCC, regs={4: A | a}) == 'return'
        for addr, v in e.writes.items():
            if not (E.STACK_TOP - 0x400 <= addr < E.STACK_TOP):
                self.b[addr] = v
                self.w[addr] = v


# ---- the model -------------------------------------------------------------------------------------------
def m_052BCE(m):
    fb = m.f(0x8998)
    load, kept_flag, level = m.u8(0x5BE3), m.u8(0x3470), m.u8(0x65C3)
    allowed = struct.unpack('b', bytes([m.u8(0x8A20)]))[0] == 1
    high = allowed and not (calf(0x0D65C8) > fb)
    low = allowed and not high and (calf(0x0D65CC) > fb)
    m.w16(0x8A28, min(m.u16(0x8A28) + 1, 0xFFFF) if high else 0)
    m.w16(0x8A2A, min(m.u16(0x8A2A) + 1, 0xFFFF) if low else 0)
    if calf(0x0D65C0) > m.f(0x6354) and kept_flag == 1:
        cond = 1
    elif load == 1:
        cond = 4 if level != 0 else 3
    else:
        cond = 2
    if m.u16(0x8912) == (calw(0x0D6218) & 0xFFFF):          # the sample pass
        v = m.u32(0x8A1C) if cond == 1 else m.u32(KEPT[cond])
        lo_a, hi_a = BOUNDS[cond][1 if kept_flag == 1 else 0]
        limit = calw(0x0D6248) & M32
        if high and (s16(m.u16(0x8A28)) & M32) >= limit:
            v = farith(v, calb(0x0D65D0))
            m.w16(0x8A28, 0)
        elif low and (s16(m.u16(0x8A2A)) & M32) >= limit:
            v = farith(v, calb(0x0D65D4), -1)
            m.w16(0x8A2A, 0)
        if b2f(v) > calf(lo_a):
            if calf(hi_a) > b2f(v):
                at_bound = 0
            else:
                v, at_bound = calb(hi_a), 1
        else:
            v, at_bound = calb(lo_a), 1
        m.w8(0x8A22, at_bound)
        if cond == 1:
            m.w32(0x8A1C, v)
        else:
            m.w32(0x8A1C, 0)
            m.guarded(KEPT[cond], v)
    total = farith(m.u32(0x8A1C), m.u32(0x3428))
    if load == 1:
        total = farith(total, m.u32(0x3430 if level == 0 else 0x3438))
    c = clamp150(total)
    m.w32(0x8A18, c)
    m.w32(0x8A14, clamp150(c))


# ---- emulator side ---------------------------------------------------------------------------------------
FL = {0x8998: (0.0, 0.0999, 0.1, 0.1001, -0.0999, -0.1, -0.1001, 2.0, -2.0),
      0x6354: (-41.0, -40.0, -39.0, 20.0, 90.0),
      0x8A1C: (0.0, 0.0, 0.5, 0.93, 1.0, -0.95, -1.0, 3.0),
      0x3428: (0.0, 0.3, 0.55, 0.6, 5.95, 6.0, -0.55, -0.6, 9.0, 140.0),
      0x3430: (0.0, 0.95, 1.0, 5.95, 6.0, -0.95, -1.0, 200.0),
      0x3438: (0.0, 0.95, 1.0, 5.95, 6.0, -0.95, -1.0, -200.0),
      0x8A14: (0.0, 1.0)}
BY = {0x5BE3: (0, 0, 1, 1, 2), 0x3470: (0, 0, 1, 1, 2), 0x65C3: (0, 0, 1, 2), 0x8A20: (1, 1, 1, 0, 2), 0x8A22: (0, 1)}


def random_image():
    img = {}
    for a, vals in FL.items():
        r = RNG.random()
        bits = (f2b(RNG.choice(vals)) if r < 0.7 else f2b(RNG.uniform(-8.0, 8.0)) if r < 0.93 else
                RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000, 0x80000000, RNG.randrange(1 << 32))))
        for i, byte in enumerate(struct.pack('>I', bits)):
            img[(A | a) + i] = byte
    for a in (0x342C, 0x3434, 0x343C, 0x8A18):                 # the guards of the kept cells, and a work cell
        for i in range(4):
            img[(A | a) + i] = RNG.randrange(256)
    for a, vals in BY.items():
        img[A | a] = RNG.choice(vals)
    for a in (0x8A28, 0x8A2A):
        v = RNG.choice((0, 1, 248, 249, 250, 251, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF))
        img[A | a], img[(A | a) + 1] = v >> 8, v & 0xFF
    v = RNG.choice((8, 8, 8, 0, 7, 9, 0x0108))
    img[A | 0x8912], img[A | 0x8913] = v >> 8, v & 0xFF
    return img


def new_emu(img):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte
    stub_sr(e)
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()


def compare(img, tag):
    e = new_emu(img)
    ok(e.call(0x052BCE) == 'return', '0x052BCE returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    m_052BCE(m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    return m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x052BCE, 0x052F50), (0x0D65C0, 0x0D6620), (0x0D6218, 0x0D621A), (0x0D6248, 0x0D624A)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    ok(calf(0x0D65C0) == -40.0, 'the cold condition needs a latched coolant below -40')
    ok([round(calf(a), 6) for a in (0x0D65C8, 0x0D65CC, 0x0D65D0, 0x0D65D4)] == [0.1, -0.1, 0.08, 0.08],
       'feedback thresholds +-0.1, steps 0.08')
    ok((calw(0x0D6218), calw(0x0D6248)) == (8, 250), 'sample pass 8, count 250')
    want = {1: {1: (-1.0, 1.0), 0: (-1.0, 1.0)}, 2: {1: (-0.6, 0.6), 0: (-0.6, 6.0)},
            3: {1: (-1.0, 1.0), 0: (-1.0, 6.0)}, 4: {1: (-1.0, 1.0), 0: (-1.0, 6.0)}}
    got = {c: {k: tuple(round(calf(a), 6) for a in BOUNDS[c][k]) for k in (1, 0)} for c in BOUNDS}
    ok(got == want, f'the bounds: {got}')


def pass_b():
    for i in range(500 if QUICK else 5000):
        compare(random_image(), f'case {i}')
    for load in (0, 1):
        for level in (0, 1):
            for kept_flag in (0, 1):
                for allowed in (0, 1):
                    for fb in (0.5, 0.0, -0.5):
                        for count in (249, 250):
                            for cool in (-41.0, 20.0):
                                img = random_image()
                                img.update({A | 0x5BE3: load, A | 0x65C3: level, A | 0x3470: kept_flag, A | 0x8A20: allowed,
                                            A | 0x8912: 0, A | 0x8913: 8, A | 0x8A28: 0, A | 0x8A29: count,
                                            A | 0x8A2A: 0, A | 0x8A2B: count})
                                for a, v in ((0x8998, fb), (0x6354, cool)):
                                    for i, byte in enumerate(struct.pack('>f', v)):
                                        img[(A | a) + i] = byte
                                compare(img, f'{load} {level} {kept_flag} {allowed} {fb} {count} {cool}')


def pass_c():
    def start(cells=None):
        cells = cells or {}
        img = {A | a: 0 for a in BY}
        for a in list(FL) + [0x342C, 0x3434, 0x343C, 0x8A18]:
            for i in range(4):
                img[(A | a) + i] = 0
        for a in (0x8A28, 0x8A29, 0x8A2A, 0x8A2B, 0x8912, 0x8913):
            img[A | a] = 0
        img[A | 0x8A20] = 1
        for i, byte in enumerate(struct.pack('>f', 90.0)):
            img[(A | 0x6354) + i] = byte
        # the three kept cells as valid guarded records holding 0.0
        m = Mem(img)
        for a in (0x3428, 0x3430, 0x3438):
            m.guarded(a, cells.get(a, 0))
        return dict(m.b)

    def run(img, passes, fb, load=0, level=0):
        img[A | 0x5BE3], img[A | 0x65C3] = load, level
        for i, byte in enumerate(struct.pack('>f', fb)):
            img[(A | 0x8998) + i] = byte
        out = []
        for k in range(passes):
            img[A | 0x8913] = k % 8 + 1                     # word [8912] runs 1 .. 8: every eighth pass is a sample
            m = compare(img, f'scenario pass {k}')
            img = dict(m.b)
            out.append((round(m.f(0x3428), 4), round(m.f(0x3430), 4), round(m.f(0x3438), 4), round(m.f(0x8A14), 4)))
        return img, out

    # 1. feedback inside +-0.1: nothing is learned
    img, o = run(start(), 600, 0.05)
    ok(o[-1] == (0.0, 0.0, 0.0, 0.0), f'feedback 0.05: {o[-1]}')
    # 2. feedback at +0.5 with no load: the base cell steps +0.08 on the first sample pass after 250 passes, and
    #    again every 256 passes (250 counted, then the wait for the next sample pass)
    img, o = run(start(), 1100, 0.5)
    steps = [k for k in range(1, 1100) if o[k][0] != o[k - 1][0]]
    ok(steps == [255, 511, 767, 1023], f'the base cell steps on passes {steps}')
    ok(abs(o[-1][0] - 0.32) < 1e-4 and o[-1][3] == o[-1][0], f'four steps of 0.08, and the term is the cell: {o[-1]}')
    # 3. the same with the load byte on: the load cell learns, the base cell does not, and the term is their sum
    img, o = run(start({0x3428: f2b(2.0)}), 600, 0.5, load=1)
    ok(o[-1][0] == 2.0 and abs(o[-1][1] - 0.16) < 1e-4 and o[-1][2] == 0.0 and abs(o[-1][3] - 2.16) < 1e-4,
       f'load on, level 0: {o[-1]}')
    img, o = run(start({0x3428: f2b(2.0)}), 600, -0.5, load=1, level=1)
    ok(o[-1][0] == 2.0 and o[-1][1] == 0.0 and abs(o[-1][2] + 0.16) < 1e-4 and abs(o[-1][3] - 1.84) < 1e-4,
       f'load on, level 1, feedback negative: {o[-1]}')
    # 4. the bounds: the base cell stops at 6.0 and at -0.6
    img, o = run(start({0x3428: f2b(5.95)}), 600, 0.5)
    ok(o[-1][0] == 6.0, f'upper bound 6.0: {o[-1]}')
    img, o = run(start({0x3428: f2b(-0.55)}), 600, -0.5)
    ok(abs(o[-1][0] + 0.6) < 1e-6, f'lower bound -0.6: {o[-1]}')
    # 5. learning switched off (byte [8A20] != 1): the cells are still clamped and rewritten, never stepped
    img = start({0x3428: f2b(1.0)})
    img[A | 0x8A20] = 0
    img, o = run(img, 600, 0.5)
    ok(o[-1][0] == 1.0, f'not allowed: {o[-1]}')
    # 6. the kept flag [3470] == 1 narrows the bounds, and the clamp acts on the next sample pass without any
    #    step: a base cell of 3.0 is cut to 0.6, a load cell of 3.0 to 1.0
    img = start({0x3428: f2b(3.0), 0x3430: f2b(3.0)})
    img[A | 0x3470] = 1
    img, o = run(img, 8, 0.0)
    ok(abs(o[6][0] - 3.0) < 1e-6 and abs(o[7][0] - 0.6) < 1e-6, f'the base cell is cut on the sample pass: {o[6:]}')
    img, o = run(img, 8, 0.0, load=1)
    ok(abs(o[7][1] - 1.0) < 1e-6 and abs(o[7][3] - 1.6) < 1e-6, f'the load cell too; the term is then 1.6: {o[7]}')


def pass_d():
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    c = FC.Census(ROM)
    c.lit_addrs = set()
    end = int(by[0x052BCE]['end'], 16)
    _, visited, _ = c.walk(0x052BCE, commit=False, limit=20000)
    body = sorted(a for a in visited if 0x052BCE <= a < end)
    ok(len(body) == by[0x052BCE]['insns'] == 256, f'{len(body)} instructions')
    ok(by[0x052BCE]['callers'] == ['0x04907C'], 'called from the 8-tick task 0x04907C')
    return len(body), [a for a in body if a not in EXECUTED]


def main():
    pass_a()
    pass_b()
    pass_c()
    total, missing = pass_d()
    ok(not missing, f'never executed: {[hex(a) for a in missing]}')
    print(f'coverage: {total - len(missing)} of {total} instructions executed')
    print(f'emu_idle_air_learned_term: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
