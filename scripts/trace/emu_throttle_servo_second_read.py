#!/usr/bin/env python3
"""Emulation checks for the throttle servo 0x057018 (batch 7, cluster 1): every function of its closure
against a Python model written from the listing, then the whole pass, then closed-loop runs.

    python3 scripts/trace/emu_throttle_servo_second_read.py            # exit 0, a few minutes
    python3 scripts/trace/emu_throttle_servo_second_read.py --quick    # a tenth of the cases
    python3 scripts/trace/emu_throttle_servo_second_read.py --sim      # also print the closed-loop tables

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/throttle_servo_second_read_trace.txt.

The servo is integer code.  The model below (class Servo) is a transcription of the 24 functions
0x056EB4 .. 0x0578CE; "pass" means: the ROM function and the model function start from the same random RAM
and every RAM byte either of them writes is compared.  Library helpers decoded by the function programme
(helpers_*_trace.txt) are modelled from their contracts, except the 16.16 divide 0x0BE654 and the two
table readers 0x0BE8C4 / 0x0BE8AC, for which the model calls the ROM's own routine.

Passes
  A   static, three bins: the code 0x056EB4 .. 0x057992, the calibration block 0x0D6160 .. 0x0D6280, the five
      table records and the helpers are byte-identical; the calibration words the notes quote.
  B   each function alone, random state (valid and broken guarded pairs, both modes, edges).
  C   the whole pass 0x057018 up to the hand-over to the PWM writer 0x007DA4: every RAM byte, and the duty.
  D   who runs it and how often: 0x007F44 posts event 27 on every second call; 0x0579B4 clears [8D52];
      the init seeds of 0x056E78 and the percent copy of 0x0579A0.
  E   closed-loop runs against a simple plant (NOT in the ROM: an assumed motor) -- only to show what the
      controller does with a target it can reach: where the plate settles relative to the target.
  F   coverage: every instruction of the servo's functions ran in B / C (two arms excepted, and why).
  G   the lead filter alone: its output for a steady input and its lead on a ramp.
"""
import hashlib
import os
import random
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E            # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()   # rebuilt in place; not pinned
BINS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', R19E))

QUICK = '--quick' in sys.argv
RNG = random.Random(20261219)
NCASE = 0
T0 = time.time()
M32 = 0xFFFFFFFF
f2b, b2f = E.f2b, E.b2f


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def s32(x):
    x &= M32
    return x - (1 << 32) if x & 0x80000000 else x


def s16(x):
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def s8(x):
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def cal16(a):
    return struct.unpack_from('>h', ROM, a)[0]


def calu16(a):
    return struct.unpack_from('>H', ROM, a)[0]


def cal8(a):
    return struct.unpack_from('>b', ROM, a)[0]


# ---- library helpers, from their contracts (helpers_*_trace.txt) --------------------------------------
def clamp(x, hi, lo):                    # 0x0BDD5A(value, UPPER, LOWER), signed 32
    x, hi, lo = s32(x), s32(hi), s32(lo)
    return hi if x >= hi else (x if x > lo else lo)


def clamp16(x):
    return clamp(x, 0x7FFF, -0x8000)


def absdiff(a, b):                       # 0x0BDD88, signed compare, result modulo 2^32
    a, b = s32(a), s32(b)
    return (a - b) & M32 if a > b else (b - a) & M32


def add_sat8(a, b):                      # 0x0BE53C
    return min((a & 0xFF) + (b & 0xFF), 0xFF)


def add_sat16(a, b):                     # 0x0BE554
    return min((a & 0xFFFF) + (b & 0xFFFF), 0xFFFF)


def pack16(v):                           # 0x0BE9B0: value in the high word, its complement in the low word
    v &= 0xFFFF
    return (v << 16) | (~v & 0xFFFF)


def chk32(long_):                        # 0x0BE990 on the long itself: 0 means the pair is consistent
    return (0xFFFF - (long_ & 0xFFFF) - (long_ >> 16)) & 0xFFFF


def wmean(a, b, k):                      # 0x0BDD1C, all u16: weight k/65536 on a
    a, b, k = a & 0xFFFF, b & 0xFFFF, k & 0xFFFF
    if k == 0:
        return b
    if b >= a:
        return a + (((b - a) * (0x10000 - k)) >> 16)
    return a - (((a - b) * (0x10000 - k)) >> 16)


def tdiv(x, d):                          # truncation toward zero, as the "add d-1 when negative, shift" idioms do
    x = s32(x)
    return -((-x) // d) if x < 0 else x // d


_EMU = None
_CACHE = {}


def rom_call(addr, r4=0, r5=0, r6=0, fr4=None):
    """r0 of a ROM library routine (the ROM's own code, in a private emulator)."""
    global _EMU
    key = (addr, r4 & M32, r5 & M32, r6 & M32, fr4)
    if key in _CACHE:
        return _CACHE[key]
    if _EMU is None:
        _EMU = E.Emu(ROM)
    e = _EMU
    if fr4 is not None:
        e.FR[4] = fr4
    assert e.call(addr, regs={4: r4, 5: r5, 6: r6}) == 'return'
    if len(_CACHE) < 400000:
        _CACHE[key] = e.R[0]
    return e.R[0]


def qdiv(a, b):                          # 0x0BE654: (a * 65536) / b, saturating (item 102)
    return rom_call(0x0BE654, a, b)


def tbl_i(rec, x):                       # 0x0BE8C4: u16 cells on a signed-long axis, integer interpolation
    return rom_call(0x0BE8C4, rec, x)


def tbl_f(rec, bits):                    # 0x0BE8AC: u16 cells on a float axis, truncated
    return rom_call(0x0BE8AC, rec, 0, 0, fr4=bits)


# ---- the model ---------------------------------------------------------------------------------------
class Mem:
    """Big-endian RAM image with a record of every byte written."""

    def __init__(self, image):
        self.b = dict(image)             # address -> byte
        self.w = {}

    def u8(self, a):
        return self.b.get(a, 0)

    def s8(self, a):
        return s8(self.u8(a))

    def u16(self, a):
        return (self.u8(a) << 8) | self.u8(a + 1)

    def s16(self, a):
        return s16(self.u16(a))

    def u32(self, a):
        return (self.u16(a) << 16) | self.u16(a + 2)

    def s32(self, a):
        return s32(self.u32(a))

    def put(self, a, n, v):
        for i in range(n):
            byte = (v >> (8 * (n - 1 - i))) & 0xFF
            self.b[a + i] = byte
            self.w[a + i] = byte

    def w8(self, a, v): self.put(a, 1, v)
    def w16(self, a, v): self.put(a, 2, v)
    def w32(self, a, v): self.put(a, 4, v)


A = 0xFFFF0000                            # all RAM addresses below are A | offset


class Servo:
    """One transcription per ROM function.  m is a Mem."""

    def __init__(self, m):
        self.m = m

    # 0x056EB4: the enable byte
    def f_056EB4(self):
        m = self.m
        m.w8(A | 0x8D54, 1 if (m.s8(A | 0x8CA9) == 1 and m.u8(A | 0x973A) == 0) else 0)

    # 0x056ED4: disabled -- preset the lead-filter state so that its first output equals the target
    def f_056ED4(self):
        m = self.m
        t, meas = m.u16(A | 0x8D5E), m.u16(A | 0x624A)
        x = clamp(s32(cal16(0x0D618A) * meas), 0x10000000, 0xF07FFF81)
        num = s32((((t << 7) - x) & M32) << 3)
        q = qdiv(num, s32((cal16(0x0D618C) & 0xFFFF) << 16))
        m.w16(A | 0x8D18, clamp16(q))
        m.w32(A | 0x8D48, pack16(calu16(0x0D618E)))
        m.w16(A | 0x8D32, calu16(0x0D618E))

    # 0x056F40: target rounding, raw error, in-position counter
    def f_056F40(self):
        m = self.m
        if m.s8(A | 0x624C) == 1:
            tq = m.u16(A | 0x8D5E)
        else:
            tq = min(m.u16(A | 0x8D5E) + 2, 0xFFFF) & 0xFFFC
        m.w16(A | 0x8D3C, tq)
        m.w16(A | 0x8D14, clamp16(m.u16(A | 0x8D3C) - m.u16(A | 0x624A)))
        mag = absdiff(m.s16(A | 0x8D14), 0) & 0xFFFF
        if mag > calu16(0x0D61FA):
            m.w8(A | 0x8D62, 0)
        else:
            m.w8(A | 0x8D62, add_sat8(m.u8(A | 0x8D62), 1))

    # 0x05703C: the lead filter's state update and its two products
    def f_05703C(self):
        m = self.m
        m.w16(A | 0x8D1A, m.u16(A | 0x8D18))
        xp = m.s16(A | 0x8D1A)
        a = tdiv(s32(cal16(0x0D6190) * xp), 4096)
        m.w32(A | 0x8D08, a)
        m.w16(A | 0x8D18, clamp16(s32((m.u16(A | 0x624A) << 3) + a)))
        x = m.s16(A | 0x8D18)
        m.w32(A | 0x8D0C, tdiv(s32(cal16(0x0D618A) * x), 128))
        m.w32(A | 0x8D10, tdiv(s32(cal16(0x0D6192) * xp), 128))

    # 0x0570C0: (B + C) / 8, rounded half away from zero
    def f_0570C0(self):
        m = self.m
        s = s32(m.u32(A | 0x8D0C) + m.u32(A | 0x8D10))
        r = s32(s + 4) if s >= 0 else s32(s - 4)
        return tdiv(r, 8)

    # 0x0570E4: store the filter output, rounded to a multiple of 4 unless byte [624C] == 1
    def f_0570E4(self, r4):
        m = self.m
        if m.s8(A | 0x624C) == 1:
            y = clamp16(r4)
        else:
            r4 = s32(r4 + 2) if s32(r4) >= 0 else s32(r4 - 2)
            y = clamp16(r4) & 0xFFFFFFFC
        m.w16(A | 0x8D16, y)

    def f_057194(self):
        self.f_05703C()
        self.f_0570E4(self.f_0570C0())

    # 0x0571A4: "settled" branch -- both gains relax toward their rest values
    def f_0571A4(self):
        m = self.m
        r = wmean((cal16(0x0D6194) + 0x8000) & 0xFFFF, (m.s16(A | 0x8D26) + 0x8000) & 0xFFFF, 0x1000)
        m.w16(A | 0x8D26, s16(r) - 0x8000)
        if chk32(m.u32(A | 0x8D44)) == 0:
            r = wmean((cal16(0x0D6196) + 0x8000) & 0xFFFF, (m.s16(A | 0x8D44) + 0x8000) & 0xFFFF, 0x1000)
            m.w32(A | 0x8D44, pack16(s16(r) - 0x8000))
        else:
            m.w32(A | 0x8D44, pack16(calu16(0x0D619A)))
        m.w16(A | 0x8D22, calu16(0x0D6198))
        m.w16(A | 0x8D24, calu16(0x0D619A))

    # 0x05721E: "moving" branch -- both gains from tables of |error|, with a held maximum / minimum
    def f_05721E(self):
        m = self.m
        m.w16(A | 0x8D5A, absdiff(m.s16(A | 0x8D14), 0))
        m.w16(A | 0x8D1E, s16(tbl_i(0x0AE850, m.u16(A | 0x8D5A))) - 0x8000)
        m.w16(A | 0x8D20, s16(tbl_i(0x0AE85C, m.u16(A | 0x8D5A))) - 0x8000)
        if m.s16(A | 0x8D1E) > m.s16(A | 0x8D22):
            m.w16(A | 0x8D22, m.u16(A | 0x8D1E))
        if not (m.s16(A | 0x8D20) >= m.s16(A | 0x8D24)):
            m.w16(A | 0x8D24, m.u16(A | 0x8D20))
        r6 = tdiv(s32(cal16(0x0D619C) * m.s16(A | 0x8D22)), 256)
        if r6 >= 0x7FFF:
            r6 = 0x7FFF
        m.w16(A | 0x8D26, r6 if r6 > m.s16(A | 0x8D1E) else m.s16(A | 0x8D1E))
        r6 = tdiv(s32(cal16(0x0D619E) * m.s16(A | 0x8D24)), 256)
        if not (r6 > -0x8000):
            r6 = -0x8000
        v = m.u16(A | 0x8D20) if r6 >= m.s16(A | 0x8D20) else (r6 & 0xFFFF)
        m.w32(A | 0x8D44, pack16(v))

    # 0x0572FE: proportional term, and the integrator's input with its anti-windup
    def f_0572FE(self):
        m = self.m
        ef = m.s16(A | 0x8D1C)
        m.w16(A | 0x8D28, clamp16(tdiv(s32(m.s16(A | 0x8D26) * ef), 256)))
        prev = m.s16(A | 0x8D3A)
        if prev >= cal16(0x0D61A0) and ef > 0:
            r0 = 0
        elif prev > cal16(0x0D61A2) or ef >= 0:
            r0 = ef
        else:
            r0 = 0
        m.w16(A | 0x8D2A, r0)
        return r0

    # 0x05735A: reversal flag and the feed-forward size from |target step|
    def f_05735A(self):
        m = self.m
        d, dp = m.s16(A | 0x8D2C), m.s16(A | 0x8D56)
        if (m.s8(A | 0x8D64) == 0 and d > 0 and dp < 0) or (d < 0 and dp > 0):
            m.w8(A | 0x8D51, 1)
        m.w8(A | 0x8D64, 1)
        m.w16(A | 0x8D2E, s16(tbl_i(0x0AE868, m.u16(A | 0x8D5C))) - 0x8000)

    # 0x0573A2: feed-forward on a reversal: the full table value, signed by the step
    def f_0573A2(self):
        m = self.m
        if m.s16(A | 0x8D2C) > 0:
            m.w16(A | 0x8D30, m.u16(A | 0x8D2E))
        else:
            m.w16(A | 0x8D30, clamp16(-m.s16(A | 0x8D2E)))
        m.w8(A | 0x8D51, 0)

    # 0x057430: feed-forward otherwise: scaled by the time since the target last moved
    def f_057430(self):
        m = self.m
        g = m.s16(A | 0x8D2E) if m.s16(A | 0x8D2C) > 0 else -m.s16(A | 0x8D2E)
        p = tdiv(s32(g * m.u16(A | 0x8D3E)), 16384)
        m.w16(A | 0x8D30, tdiv(p, 4))

    # 0x057492: clear the kept integrator when the target has crossed the reference position
    def f_057492(self):
        m = self.m
        if m.s8(A | 0x2172) != 1:
            return
        if not ((m.s16(A | 0x8D5C) & M32) > (cal16(0x0D61FE) & M32)):
            return
        if m.s8(A | 0x8D52) != 0:
            return
        if chk32(m.u32(A | 0x8D48)) != 0:
            m.w32(A | 0x8D48, pack16(calu16(0x0D618E)))
        v = m.s16(A | 0x8D48)
        t, ref = m.u16(A | 0x8D3C), m.u16(A | 0x8D60)
        if v < 0:
            if t > ref + calu16(0x0D6200):
                m.w32(A | 0x8D48, pack16(calu16(0x0D61A4)))
            elif t >= ref:
                m.w32(A | 0x8D48, pack16(0))
        elif v > 0:
            if not (t >= ref - calu16(0x0D6202)):
                m.w32(A | 0x8D48, pack16(calu16(0x0D61A6)))
            elif not (t > ref):
                m.w32(A | 0x8D48, pack16(0))

    # 0x05755A: the integrator
    def f_05755A(self):
        m = self.m
        if (m.s8(A | 0x8D63) == 0 and cal8(0x0D617A) == 0 and m.s8(A | 0x8D66) == 1
                and m.s8(A | 0x8D65) == 0):
            m.w16(A | 0x8D32, calu16(0x0D61A8))
        else:
            if chk32(m.u32(A | 0x8D48)) != 0:
                m.w32(A | 0x8D48, pack16(calu16(0x0D618E)))
            m.w16(A | 0x8D32, clamp16(m.s16(A | 0x8D48) + m.s16(A | 0x8D30)))
        if chk32(m.u32(A | 0x8D48)) != 0:
            m.w32(A | 0x8D48, pack16(calu16(0x0D618E)))
            return
        if chk32(m.u32(A | 0x8D44)) != 0:
            m.w32(A | 0x8D44, pack16(calu16(0x0D619A)))
        acc = s32(m.s16(A | 0x8D44) * m.s16(A | 0x8D2A) + ((m.s16(A | 0x8D32) << 8) & M32))
        m.w32(A | 0x8D48, pack16(clamp16(tdiv(acc, 256))))

    # 0x05763E: the integral term that goes into the sum
    def f_05763E(self):
        m = self.m
        if chk32(m.u32(A | 0x8D48)) != 0:
            m.w32(A | 0x8D48, pack16(calu16(0x0D618E)))
        i_new, i_old = m.s16(A | 0x8D48), m.s16(A | 0x8D32)
        if i_new == -0x8000 and i_old == -0x8000 and cal16(0x0D61AA) == -0x8000 and cal16(0x0D61AC) == -0x8000:
            m.w16(A | 0x8D34, 0x7FFF)
        else:
            m.w16(A | 0x8D34, clamp16(tdiv(s32(cal16(0x0D61AA) * i_new + cal16(0x0D61AC) * i_old), 4096)))
        m.w8(A | 0x8D63, 1)

    # 0x057738: a constant offset by the sign of the error (both constants are 0 in every bin)
    def f_057738(self):
        m = self.m
        ef = m.s16(A | 0x8D1C)
        if ef == 0 or (m.s8(A | 0x8D52) == 0 and m.s16(A | 0x8D2C) != 0):
            m.w16(A | 0x8D36, 0)
        elif ef > 0:
            m.w16(A | 0x8D36, calu16(0x0D61AE))
        else:
            m.w16(A | 0x8D36, calu16(0x0D61B0))

    # 0x05776A: the controller core
    def f_05776A(self):
        m = self.m
        if m.s8(A | 0x8D50) == 0:
            self.f_0571A4()
        else:
            self.f_05721E()
        m.w16(A | 0x8D5C, absdiff(m.s16(A | 0x8D2C), 0))
        self.f_0572FE()
        self.f_05735A()
        if m.s8(A | 0x8D52) == 1 or m.s16(A | 0x8D2C) == 0:
            m.w16(A | 0x8D30, 0)
            r0 = add_sat16(m.u16(A | 0x8D3E), calu16(0x0D61FC))
        else:
            if m.s8(A | 0x8D51) == 1:
                self.f_0573A2()
            else:
                self.f_057430()
            r0 = 0
        m.w16(A | 0x8D3E, r0)
        self.f_057492()
        self.f_05755A()
        self.f_05763E()
        self.f_057738()
        m.w8(A | 0x8D52, 1)

    # 0x056FB0: filtered error, the settled / moving flag, the core, the sum
    def f_056FB0(self):
        m = self.m
        self.f_057194()
        m.w16(A | 0x8D1C, clamp16(m.u16(A | 0x8D3C) - m.s16(A | 0x8D16)))
        mag = absdiff(m.s16(A | 0x8D14), 0) & 0xFFFF
        if mag > calu16(0x0D61FA):
            flag = 1
        else:
            flag = 0 if (m.s8(A | 0x8D62) & M32) > (cal8(0x0D6179) & M32) else 1
        m.w8(A | 0x8D50, flag)
        self.f_05776A()
        m.w16(A | 0x8D38, clamp16(m.s16(A | 0x8D28) + m.s16(A | 0x8D34) + m.s16(A | 0x8D36)))

    # 0x0577E6: battery-voltage gain and the +-100 % limit
    def f_0577E6(self):
        m = self.m
        g = tbl_f(0x0AE874, m.u32(A | 0x6598)) & 0xFFFF
        lim = calu16(0x0D6204)
        m.w16(A | 0x8D3A, clamp(tdiv(s32(g * m.s16(A | 0x8D38)), 256), lim, -lim))

    # 0x05782C: direction byte
    def f_05782C(self):
        m = self.m
        m.w8(A | 0x8D53, 1 if m.s16(A | 0x8D3A) < 0 else 0)

    # 0x05783C: magnitude: ceiling by voltage, snap to full above one threshold, zero below another
    def f_05783C(self):
        m = self.m
        lim = tbl_f(0x0AE880, m.u32(A | 0x6598)) & 0xFFFF
        mag = absdiff(m.s16(A | 0x8D3A), 0) & 0xFFFF
        if mag > lim and m.s8(A | 0x8D65) == 1:
            m.w16(A | 0x8D40, lim)
            m.w8(A | 0x8D55, 1)
            return
        if mag > calu16(0x0D6206):
            m.w16(A | 0x8D40, calu16(0x0D620A))
        elif mag >= calu16(0x0D6208):
            m.w16(A | 0x8D40, mag)
        else:
            m.w16(A | 0x8D40, calu16(0x0D620C))
        m.w8(A | 0x8D55, 0)

    # 0x057018 up to the float handed to 0x007DA4 by the output stage 0x0578CE
    def f_057018(self):
        m = self.m
        self.f_056EB4()
        if m.u8(A | 0x8D54) == 0:
            self.f_056ED4()
        else:
            self.f_056F40()
            self.f_056FB0()
        if m.s8(A | 0x8D54) == 1:
            self.f_0577E6()
        else:
            m.w16(A | 0x8D3A, 0)
        self.f_05782C()
        self.f_05783C()
        duty = m.u16(A | 0x8D40) / 2048.0
        return -duty if m.s8(A | 0x8D53) == 1 else duty


# ---- emulator side -------------------------------------------------------------------------------------
BLOCK = (0x8D00, 0x8D70)
INPUTS = (0x624A, 0x624B, 0x624C, 0x8CA9, 0x973A, 0x2172, 0x6598, 0x6599, 0x659A, 0x659B)
PAIRS = (0x8D44, 0x8D48)


def new_emu():
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    e.stub(0x00317C, r0=0)                 # the interrupt-mask pair of the output stage
    e.stub(0x003190, r0=0)
    return e


def random_image(mode):
    """A RAM image for the servo: {address: byte}."""
    img = {}
    for off in range(*BLOCK):
        img[A | off] = RNG.randrange(256)
    small = RNG.random() < 0.6

    def word(off, v):
        img[A | off], img[A | off + 1] = (v >> 8) & 0xFF, v & 0xFF

    def near(c, spread):
        return max(0, min(0xFFFF, c + RNG.randint(-spread, spread)))

    target = RNG.choice((0, 1, 2, 3, 100, 1000, 2000, 3400, 0x7FFF, 0x8000, 0xFFFD, 0xFFFE, 0xFFFF,
                         RNG.randrange(0, 3600), RNG.randrange(0, 0x10000)))
    word(0x8D5E, target)
    word(0x624A, near(target, RNG.choice((0, 3, 16, 17, 40, 400))) if small else RNG.randrange(0x10000))
    word(0x8D60, near(target, RNG.choice((0, 4, 5, 6, 50))))
    img[A | 0x624C] = RNG.choice((0, 1, 1, 2, 0xFF))
    img[A | 0x8CA9] = RNG.choice((1, 1, 1, 0, 2))
    img[A | 0x973A] = RNG.choice((0, 0, 0, 1, 0x80))
    img[A | 0x2172] = RNG.choice((1, 1, 0, 2))
    volts = RNG.choice((5.0, 6.0, 9.0, 11.3, 12.0, 13.8, 14.0, 14.4, 16.0, 18.0))
    for i, byte in enumerate(struct.pack('>I', f2b(volts))):
        img[A | 0x6598 + i] = byte
    if small:                               # plausible magnitudes, so the non-saturated arms are exercised
        for off in (0x8D14, 0x8D16, 0x8D1C, 0x8D28, 0x8D2A, 0x8D2C, 0x8D30, 0x8D32, 0x8D34, 0x8D36, 0x8D38,
                    0x8D3A, 0x8D56):
            word(off, RNG.choice((0, 0, 1, -1, 5, -5, RNG.randint(-3000, 3000))) & 0xFFFF)
        for off in (0x8D18, 0x8D1A):
            word(off, RNG.randint(-20000, 20000) & 0xFFFF)
        for off in (0x8D1E, 0x8D20, 0x8D22, 0x8D24, 0x8D26, 0x8D2E):
            word(off, RNG.randint(0, 2500))
        word(0x8D3E, RNG.choice((0, 1311, 2622, 0xFFFF, RNG.randrange(0x10000))))
        word(0x8D5C, RNG.choice((0, 5, 10, 11, 16, 66, 197, 500)))
        for off in (0x8D50, 0x8D51, 0x8D52, 0x8D54, 0x8D62, 0x8D63, 0x8D64, 0x8D65, 0x8D66):
            img[A | off] = RNG.choice((0, 1, 1, 0, 2, 11, 12, 0xFF))
    for off in PAIRS:                       # guarded pairs: mostly valid
        if RNG.random() < 0.85:
            v = RNG.choice((0, 1, 0xFFFF, 0x7FFF, 0x8000, 1280, 768, RNG.randrange(0x10000),
                            RNG.randint(-2500, 2500) & 0xFFFF))
            for i, byte in enumerate(struct.pack('>I', pack16(v))):
                img[A | off + i] = byte
    if mode == 'edges':
        for off in (0x8D18, 0x8D1A, 0x8D14, 0x8D1C, 0x8D2C, 0x8D3A, 0x8D32):
            if RNG.random() < 0.3:
                word(off, RNG.choice((0x7FFF, 0x8000, 0x8001, 0xFFFF, 0)))
    return img


def load(e, img):
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte
    e.writes.clear()


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()                          # every pc the ROM ran in passes B and C (coverage, pass F)


FUNCS = [   # ROM entry, model method, takes r4?, returns r0?
    (0x056EB4, 'f_056EB4', False, False), (0x056ED4, 'f_056ED4', False, False),
    (0x056F40, 'f_056F40', False, False), (0x05703C, 'f_05703C', False, False),
    (0x0570C0, 'f_0570C0', False, True), (0x0570E4, 'f_0570E4', True, False),
    (0x057194, 'f_057194', False, False), (0x0571A4, 'f_0571A4', False, False),
    (0x05721E, 'f_05721E', False, False), (0x0572FE, 'f_0572FE', False, True),
    (0x05735A, 'f_05735A', False, False), (0x0573A2, 'f_0573A2', False, False),
    (0x057430, 'f_057430', False, False), (0x057492, 'f_057492', False, False),
    (0x05755A, 'f_05755A', False, False), (0x05763E, 'f_05763E', False, False),
    (0x057738, 'f_057738', False, False), (0x05776A, 'f_05776A', False, False),
    (0x056FB0, 'f_056FB0', False, False), (0x0577E6, 'f_0577E6', False, False),
    (0x05782C, 'f_05782C', False, False), (0x05783C, 'f_05783C', False, False),
]


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x056EB4, 0x057994), (0x0D6160, 0x0D6280), (0x0AE850, 0x0AE88C), (0x0BDD1C, 0x0BDD9C),
                       (0x0BE53C, 0x0BE568), (0x0BE654, 0x0BE7F8), (0x0BE8AC, 0x0BE8E4), (0x0BE990, 0x0BE9C0),
                       (0x007F44, 0x007F68), (0x0579B4, 0x057A88), (0x04AFC4, 0x04AFEA), (0x011C10, 0x011C88)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    want = {0x0D618A: 2883, 0x0D618C: -4248, 0x0D618E: 0, 0x0D6190: -2219, 0x0D6192: -2686, 0x0D6194: 768,
            0x0D6196: 1280, 0x0D6198: 768, 0x0D619A: 1280, 0x0D619C: 230, 0x0D619E: 282, 0x0D61A0: 2048,
            0x0D61A2: -2048, 0x0D61A4: 0, 0x0D61A6: 0, 0x0D61A8: 0, 0x0D61AA: 240, 0x0D61AC: 240, 0x0D61AE: 0,
            0x0D61B0: 0, 0x0D61FA: 16, 0x0D61FC: 1311, 0x0D61FE: 10, 0x0D6200: 5, 0x0D6202: 5, 0x0D6204: 2048,
            0x0D6206: 1828, 0x0D6208: 20, 0x0D620A: 2048, 0x0D620C: 0}
    for a, v in want.items():
        ok(cal16(a) == v, f'calibration word {a:#08x} = {cal16(a)}, expected {v}')
    ok(cal8(0x0D6179) == 11 and cal8(0x0D617A) == 0, 'calibration bytes 0x0D6179 / 0x0D617A')
    ok(struct.unpack_from('>I', ROM, 0x011C74)[0] == 0x0004AFC4 and
       struct.unpack_from('>HH', ROM, 0x011C70) == (0xFFFF, 0), 'row 12 of table 0x011C10 is {FFFF, 0, 0x04AFC4}')


def pass_b():
    n = 300 if QUICK else 3000
    for entry, name, takes, returns in FUNCS:
        for i in range(n):
            img = random_image('edges' if i % 3 == 0 else 'plain')
            r4 = RNG.choice((0, 1, -1, 2, -2, 3, -3, 32767, -32768, 40000, -40000, RNG.randint(-70000, 70000)))
            e = new_emu()
            load(e, img)
            ok(e.call(entry, regs={4: r4}) == 'return', f'{entry:#08x} returns')
            EXECUTED.update(e.executed)
            m = Mem(img)
            sv = Servo(m)
            ret = getattr(sv, name)(r4) if takes else getattr(sv, name)()
            got = nonstack(e)
            ok(got == m.w, f'{name} case {i}: ROM and model wrote different bytes: '
                           f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
            if returns:
                ok(s32(e.R[0]) == s32(ret), f'{name} case {i}: r0 {s32(e.R[0])} != {ret}')


def pass_b2():
    """Targeted cases the random states reach only rarely: the four exits of 0x057492, and the tail of the
    output stage 0x0578CE after its call of 0x007DA4."""
    for v in (-300, -1, 1, 300, 0):
        for ref in (1000, 2000):
            for dt in (-7, -6, -5, -4, -1, 0, 1, 4, 5, 6, 7):
                for b52 in (0, 1):
                    for mag in (10, 11):
                        img = random_image('plain')

                        def word(off, val):
                            img[A | off], img[A | off + 1] = (val >> 8) & 0xFF, val & 0xFF
                        img[A | 0x2172], img[A | 0x8D52] = 1, b52
                        word(0x8D5C, mag)
                        word(0x8D60, ref)
                        word(0x8D3C, ref + dt)
                        for i, byte in enumerate(struct.pack('>I', pack16(v))):
                            img[A | 0x8D48 + i] = byte
                        e = new_emu()
                        load(e, img)
                        ok(e.call(0x057492) == 'return', '0x057492 returns')
                        EXECUTED.update(e.executed)
                        m = Mem(img)
                        Servo(m).f_057492()
                        ok(nonstack(e) == m.w, f'0x057492 v={v} ref={ref} dt={dt} [8D52]={b52} |step|={mag}')
    for cmd, neg in ((0, 0), (20, 0), (1000, 1), (2048, 0), (2048, 1)):
        e = new_emu()
        e.ram_u16(0xFFFF8D40, 0)
        e.ram_u16(0xFFFF8D38, 0)
        e.ram_u8(0xFFFF8D54, 0)
        e.ram_f32(0xFFFF6598, 14.0)
        seen = []
        e.stub(0x007DA4, fn=lambda em: seen.append(b2f(em.FR[4])))
        # with [8D54] == 0 the stage zeroes [8D3A]; drive the magnitude through the arm that copies it
        ok(e.call(0x0578CE) == 'return' and seen == [0.0], 'output stage, servo disabled: duty 0.0')
        EXECUTED.update(e.executed)


def run_pass(e):
    """0x057018 in the emulator up to the call of 0x007DA4; returns the duty float handed over."""
    ok(e.call(0x057018, stop_at=(0x007DA4,)) == 0x007DA4, '0x057018 reaches the PWM writer')
    return b2f(e.FR[4])


def pass_c():
    n = 400 if QUICK else 6000
    for i in range(n):
        img = random_image('edges' if i % 4 == 0 else 'plain')
        e = new_emu()
        load(e, img)
        duty = run_pass(e)
        EXECUTED.update(e.executed)
        m = Mem(img)
        want = Servo(m).f_057018()
        got = nonstack(e)
        ok(got == m.w, f'whole pass case {i}: '
                       f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
        ok(duty == want, f'whole pass case {i}: duty {duty} != {want}')


def pass_d():
    # 0x007F44: event 27 on every call whose counter byte [41D9] is odd; the byte counts calls
    posted = []
    e = new_emu()
    e.stub(0x00FDB4, fn=lambda em: posted.append((em.R[4], em.R[5])))
    for k in range(8):
        before = e.read_u8(0xFFFF41D9)
        ok(e.call(0x007F44) == 'return', '0x007F44 returns')
        ok(e.read_u8(0xFFFF41D9) == (before + 1) & 0xFF, 'byte [41D9] += 1')
    ok(posted == [(27, 0)] * 4, f'event 27 posted on calls 2, 4, 6, 8: {posted}')
    # 0x0579B4 (task 9): the bytes it clears, and the words it hands to the servo
    e = new_emu()
    for a in (0xFFFF8D52, 0xFFFF8D63, 0xFFFF8D64):
        e.ram_u8(a, 1)
    e.ram_f32(0xFFFF8CE0, 50.0)
    e.ram_f32(0xFFFF2150, 12.5)
    e.ram_f32(0xFFFF20F4, 10.0)
    e.ram_u16(0xFFFF8D5E, 1600)
    e.ram_u16(0xFFFF8D2C, 7)
    e.ram_u8(0xFFFF8D65, 1)
    e.ram_u8(0xFFFF8CAF, 0)
    ok(e.call(0x0579B4) == 'return', '0x0579B4 returns')
    ok([e.read_u8(a) for a in (0xFFFF8D52, 0xFFFF8D63, 0xFFFF8D64)] == [0, 0, 0], '[8D52] [8D63] [8D64] cleared')
    ok(e.read_u16(0xFFFF8D5E) == 1638 and e.read_u16(0xFFFF8D58) == 1600, 'target count = round(32.768 * 50)')
    ok(e.read_u16(0xFFFF8D60) == 410, 'reference count = round(32.768 * 12.5)')
    ok(E.s32(e.read_u16(0xFFFF8D56)) == 7 and e.read_u8(0xFFFF8D66) == 1 and e.read_u8(0xFFFF8D65) == 0,
       'previous step and the [8CAF] copy')
    ok(s16(e.read_u16(0xFFFF8D2C)) == 38, f'step = 1638 - 1600: {s16(e.read_u16(0xFFFF8D2C))}')
    # 0x056E78 (init): the seeds.  0x0579A0 (task 9): the command as a float percent.
    e = new_emu()
    ok(e.call(0x056E78) == 'return', '0x056E78 returns')
    want = {}
    for a, n_, v in ((0xFFFF8D22, 2, 768), (0xFFFF8D24, 2, 1280), (0xFFFF8D26, 2, 768),
                     (0xFFFF8D44, 4, pack16(1280)), (0xFFFF8D48, 4, pack16(0)), (0xFFFF8D63, 1, 1), (0xFFFF8D64, 1, 1)):
        for i in range(n_):
            want[a + i] = (v >> (8 * (n_ - 1 - i))) & 0xFF
    ok(nonstack(e) == want, f'init seeds: {nonstack(e)}')
    for cmd in (0, 1, -1, 20, 1024, -1024, 2048, -2048):
        e = new_emu()
        e.ram_u16(0xFFFF8D3A, cmd & 0xFFFF)
        ok(e.call(0x0579A0) == 'return', '0x0579A0 returns')
        ok(abs(e.read_f32(0xFFFF8D4C) - cmd * 100.0 / 2048.0) < 1e-4, f'[8D4C] for command {cmd}')
        ok(set(nonstack(e)) == set(range(0xFFFF8D4C, 0xFFFF8D50)), '0x0579A0 writes [8D4C] only')


# ---- closed loop (pass E) ------------------------------------------------------------------------------
def closed_loop(target_counts, start, steps, volts=14.0, gain=0.9, tau=12.0, show=False, round4=True):
    """The MODEL of the servo against an assumed plant: velocity = gain * duty counts, first-order lag tau
    passes.  The plant is NOT from the ROM; it only has to be something a PI loop can hold."""
    img = {A | off: 0 for off in range(*BLOCK)}
    m = Mem(img)

    def w16(off, v):
        m.b[A | off], m.b[A | off + 1] = (v >> 8) & 0xFF, v & 0xFF

    for i, byte in enumerate(struct.pack('>I', f2b(volts))):
        m.b[A | 0x6598 + i] = byte
    m.b[A | 0x8CA9], m.b[A | 0x973A], m.b[A | 0x624C] = 1, 0, (0 if round4 else 1)
    pos, vel = float(start), 0.0
    w16(0x8D5E, target_counts[0])
    w16(0x8D60, 0)
    m.b[A | 0x8D54] = 0
    # one disabled pass presets the filter, as the ROM does before enabling
    w16(0x624A, int(round(pos)))
    m.b[A | 0x8CA9] = 0
    Servo(m).f_057018()
    m.b[A | 0x8CA9] = 1
    hist = []
    prev_t = target_counts[0]
    for k in range(steps):
        t = target_counts[min(k // 4, len(target_counts) - 1)]
        if k % 4 == 0:                       # task 9: a new target sample every 8 ticks = 4 servo passes
            w16(0x8D58, m.u16(A | 0x8D5E))
            w16(0x8D56, m.u16(A | 0x8D2C))
            w16(0x8D5E, t)
            w16(0x8D2C, clamp16(t - prev_t) & 0xFFFF)
            prev_t = t
            m.b[A | 0x8D52] = m.b[A | 0x8D63] = m.b[A | 0x8D64] = 0
        w16(0x624A, max(0, min(0xFFFF, int(round(pos)))))
        duty = Servo(m).f_057018()
        vel += (gain * duty * 2048.0 / 20.0 - vel) / tau
        pos += vel
        hist.append((k, t, int(round(pos)), m.s16(A | 0x8D14), m.s16(A | 0x8D1C), m.s16(A | 0x8D28),
                     m.s16(A | 0x8D34), m.s16(A | 0x8D38), duty, m.u8(A | 0x8D50)))
    return hist


def pass_e(show):
    rows = []
    for tgt in (400, 1000, 1638, 2000, 3000, 3400):
        for round4 in (True, False):
            h = closed_loop([tgt], tgt - 300, 4000, round4=round4)
            tail = [r[2] for r in h[-400:]]
            rows.append((tgt, round4, min(tail), max(tail), sum(tail) / len(tail), h[-1][8]))
    for tgt, round4, lo, hi, mean, duty in rows:
        tq = (min(tgt + 2, 0xFFFF) & 0xFFFC) if round4 else tgt
        # the plate settles where the lead filter's output equals the (rounded) target
        ok(abs(mean - tq / 0.99832) <= 6.0, f'target {tgt}: settles at {mean:.1f}, expected about {tq / 0.99832:.1f}')
        ok(hi - lo <= 12, f'target {tgt}: residual motion {lo}..{hi}')
    if show:
        print('\nClosed loop against an ASSUMED plant (not in the ROM).  Last 400 of 4000 passes:')
        print('  target  rounding  settles at (min .. max, mean)   mean - target   duty at the end')
        for tgt, round4, lo, hi, mean, duty in rows:
            print(f'  {tgt:>6}  {"to 4" if round4 else "none":<8}  {lo:>5} .. {hi:<5} {mean:>8.1f}   '
                  f'{mean - tgt:>+8.1f}        {duty:+.4f}')
        h = closed_loop([1000] * 3 + [1400], 1000 / 0.99832, 60)
        print('\n  A step 1000 -> 1400 at pass 12 (pass, target, position, e, ef, P, I, sum, duty, moving):')
        for r in h[8:40]:
            print('   ', r)


def pass_g():
    """The lead filter by itself (model, validated in pass B): its output for a steady input, and how far it
    leads a ramp."""
    def fresh():
        m = Mem({A | off: 0 for off in range(*BLOCK)})
        m.b[A | 0x624C] = 1                  # no rounding
        return m

    def w16(m, off, v):
        m.b[A | off], m.b[A | off + 1] = (v >> 8) & 0xFF, v & 0xFF

    rest = {}
    for pos in (500, 1000, 2000, 3000, 3400):
        m = fresh()
        w16(m, 0x624A, pos)
        sv = Servo(m)
        for _ in range(200):
            sv.f_057194()
        rest[pos] = m.s16(A | 0x8D16)
    ok(rest == {500: 499, 1000: 998, 2000: 1997, 3000: 2995, 3400: 3391}, f'filter output at rest: {rest}')
    for v in (1, 2, 5, 10, 20):
        m = fresh()
        pos = 500
        w16(m, 0x624A, pos)
        w16(m, 0x8D5E, pos)
        sv = Servo(m)
        sv.f_056ED4()
        lead = []
        for _ in range(60):
            pos += v
            w16(m, 0x624A, pos)
            sv.f_057194()
            lead.append(m.s16(A | 0x8D16) - pos)
        mean = sum(lead[-20:]) / 20.0 / v
        ok(13.0 <= mean <= 14.0, f'ramp of {v} per pass: the output leads by {mean:.2f} passes')


def pass_f():
    """Coverage: every instruction of the 24 servo functions was executed by passes B and C, except the
    arms listed (each needs a calibration value no bin has)."""
    import json
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as FC          # noqa: E402  (read-only: its walk gives each function's instruction addresses)
    c = FC.Census(ROM)
    c.lit_addrs = set()
    entries = [f[0] for f in FUNCS] + [0x057018, 0x0578CE]
    missing = []
    total = 0
    for entry in entries:
        end = int(by[entry]['end'], 16)
        _, visited, _ = c.walk(entry, commit=False, limit=20000)
        body = sorted(a for a in visited if entry <= a < end)
        ok(len(body) == by[entry]['insns'], f'{entry:#08x}: {len(body)} instructions, census {by[entry]["insns"]}')
        total += len(body)
        missing += [a for a in body if a not in EXECUTED]
    # Arms no state can reach with the shipped constants:
    #   0x057684..0x057694 (0x05763E): past the test of cal word 0x0D61AA against -32768 (it is 240); the 0x7FFF
    #       store would need 0x0D61AA and 0x0D61AC both -32768.
    #   0x05728A..0x05728E, 0x05729E (0x05721E): the negative-product rounding and the 0x7FFF ceiling of
    #       230 * [8D22] / 256.  [8D22] has just been raised to at least [8D1E] = record 0x0AE850 - 0x8000,
    #       which is 704..768, so the product is positive and far below 0x7FFF * 256.
    dead = set(range(0x057684, 0x057696, 2)) | {0x05728A, 0x05728C, 0x05728E, 0x05729E}
    left = [a for a in missing if a not in dead]
    ok(not left, f'never executed: {[hex(a) for a in left]}')
    ok(set(missing) == dead, f'the unexecuted set is exactly the two unreachable arms: {sorted(hex(a) for a in set(missing) ^ dead)}')
    cells = [struct.unpack_from('>H', ROM, struct.unpack_from('>I', ROM, 0x0AE850 + 8)[0] + 2 * i)[0] - 0x8000
             for i in range(4)]
    ok(cells == [768, 768, 768, 704], f'record 0x0AE850 cells - 0x8000: {cells}')
    return total, len(missing)


def main():
    pass_a()
    pass_b()
    pass_b2()
    pass_c()
    pass_d()
    pass_e('--sim' in sys.argv)
    pass_g()
    total, missed = pass_f()
    print(f'coverage: {total - missed} of {total} servo instructions executed; the other {missed} are two arms no '
          'state reaches with the shipped constants (pass F)')
    print(f'emu_throttle_servo_second_read: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
