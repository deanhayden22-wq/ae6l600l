#!/usr/bin/env python3
"""Emulation check for the idle-speed-target cluster: 0x050DE2 and its nine callees
(0x0518BE, 0x050E0C, 0x051400, 0x05149A, 0x051558, 0x0518FC, 0x0513BA, 0x0516B0, 0x0517A0), the
[0xFFFF8910] writer 0x050A5A, the [0xFFFF897E] writer 0x051A50, the init stubs 0x050A24 / 0x050A48 /
0x050DCC / 0x055588 / 0x01DA98, and the input writers 0x04FBE0 ([85D7]), 0x026650 ([69E4]), 0x055896
([8C44]), 0x01DAAE ([6254]) and (selected outputs only) 0x022760.

Settled after adversarial review (2026-11-28): the state sweep now runs at [6354] below AND at 119 (the
[65F6] arm stores state 1 whatever [6354] is); 0x051A50, 0x04FBE0 and the start of 0x050A5A after a reset
are checked as explicit call sequences, because the random cases alone did not pin "the 6th call", "one
pass below 0.001 is enough" and "no 18-pass dwell while [8916] is still saturated from the init stub".

    python3 scripts/trace/emu_idle_speed.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin -- the code of the cluster is
               byte-identical in all three (asserted); only cells of the four 'Idle Speed Target' tables differ.

What it does
------------
Every function is executed in scripts/sh2e_emu.py with every callee run from ROM (nothing stubbed, except the
two interrupt-mask helpers 0x00317C / 0x003190 and 0x022CB6 inside 0x022760) and compared against a Python
model written from the bytes (disassembly/analysis/idle_speed_trace.txt). Per case it asserts

  * the exact SET of non-stack RAM bytes written and every written byte, bit for bit
  * the exact SET of RAM cells read before being written in the same call
  * callee-saved state: r8-r14, r15, GBR, fr12-fr15 restored

Float arithmetic in the model is exact and rounded TOWARD ZERO (the emulator's and the SH7058's only mode,
corrections items 106 / 110). Table values come from an emulator call of 0x0BE830 itself (bit-exact
composition) and are checked separately against linear interpolation of desc_types.read_table().

Names are neutral on purpose: nothing in this script establishes what a RAM cell physically is.
"""
import hashlib
import itertools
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
import sh2e_emu as E          # noqa: E402
import desc_types as DT       # noqa: E402

BINS = {
    '20.19c': ('rom/AE5L600L 20g rev 20.19c.bin', '92cae8275cd4f9b473a3a9e36efe6449'),
    'stock': ('rom/ae5l600l.bin', 'a8ea39d447f977e270e27ee670243c88'),
    '20.19e': ('rom/AE5L600L 20g rev 20.19e.bin', 'a249be081121f49f20ae0b32f079f114'),
}
ROMS = {}
for _k, (_p, _md5) in BINS.items():
    _b = open(os.path.join(REPO, _p), 'rb').read()
    assert hashlib.md5(_b).hexdigest() == _md5, f'wrong bin for {_k}'
    ROMS[_k] = _b
ROM = ROMS['20.19c']
T0 = time.time()

f2b, b2f = E.f2b, E.b2f
RAM_LO = E.RAM_LO
F0 = 0x00000000
FLT_MAX = 0x7F7FFFFF

# ------------------------------------------------------------------ entries
FN_TOP, FN_MAIN = 0x050DE2, 0x050E0C
FN_8934, FN_8968, FN_8954, FN_VOLT, FN_8948 = 0x0518BE, 0x051400, 0x05149A, 0x051558, 0x0518FC
FN_MAX, FN_8958, FN_FINAL = 0x0513BA, 0x0516B0, 0x0517A0
FN_8910, FN_897E = 0x050A5A, 0x051A50
FN_LOOKUP = 0x0BE830

# ------------------------------------------------------------------ descriptors (record addresses)
D_STEP_DN_B, D_STEP_DN_A, D_STEP_UP = 0x0AEAE4, 0x0AEAF8, 0x0AEB0C
D_A, D_A0, D_B, D_B0 = 0x0AEB20, 0x0AEB34, 0x0AEB48, 0x0AEB5C
D_C, D_C0a, D_C0b = 0x0AEB70, 0x0AEB84, 0x0AEB98
D_D0a, D_D0b, D_D = 0x0AEBAC, 0x0AEBC0, 0x0AEBD4
D_8968, D_CRANK, D_DECAY, D_8C44 = 0x0AEBFC, 0x0AEC10, 0x0AEC24, 0x0AEC38
ALL_DESC = (D_STEP_DN_B, D_STEP_DN_A, D_STEP_UP, D_A, D_A0, D_B, D_B0, D_C, D_C0a, D_C0b, D_D0a, D_D0b, D_D,
            D_8968, D_CRANK, D_DECAY, D_8C44)
NAMED = {D_A: (0x0D6F34, 'Idle Speed Target A'), D_B: (0x0D6F74, 'Idle Speed Target B'),
         D_C: (0x0D6FB4, 'Idle Speed Target C'), D_D: (0x0D7054, 'Idle Speed Target D')}


def u(a):
    return 0xFFFF0000 | a


# ------------------------------------------------------------------ float helpers on BITS
def _bin(xb, yb, op):
    x, y = b2f(xb), b2f(yb)
    if op == '+':
        s, ex = x + y, (lambda: Fraction(x) + Fraction(y))
    elif op == '-':
        s, ex = x - y, (lambda: Fraction(x) - Fraction(y))
    elif op == '*':
        s, ex = x * y, (lambda: Fraction(x) * Fraction(y))
    else:
        raise ValueError(op)
    if not (math.isfinite(x) and math.isfinite(y)):
        return f2b(s)
    q = ex()
    if q == 0:
        return f2b(s)
    return E.rz_bits(q)


def fadd(a, b):
    return _bin(a, b, '+')


def fsub(a, b):
    """fsub FRm,FRn with a = FRn, b = FRm: a - b"""
    return _bin(a, b, '-')


def fmul(a, b):
    return _bin(a, b, '*')


def fgt(a, b):
    """fcmp/gt: T = a > b, false when either is NaN"""
    return b2f(a) > b2f(b)


def fmax(a, b):
    """0x0BE960(fr4 = a, fr5 = b): a if a > b else b"""
    return a if fgt(a, b) else b


def fmin(a, b):
    """0x0BE970(fr4 = a, fr5 = b): a if b > a else b"""
    return a if fgt(b, a) else b


def safe_div(nb, db):
    """0x0BE628(fr4 = n, fr5 = d)"""
    n, d = b2f(nb), b2f(db)
    if not (d == 0.0):
        if d != d or n != n or not (math.isfinite(n) and math.isfinite(d)):
            return f2b(n / d) if d != 0 else F0
        q = Fraction(n) / Fraction(d)
        if q == 0:
            return f2b(n / d)
        return E.rz_bits(q)
    if n == 0.0:
        return F0
    return FLT_MAX if n > 0.0 else (FLT_MAX | 0x80000000)


def outside(xb, cb, wb):
    """0x0BE608(fr4 = x, fr5 = centre, fr6 = half-width): 1 when x is outside [c - w, c + w]"""
    if fgt(fsub(cb, wb), xb):
        return 1
    if fgt(xb, fadd(cb, wb)):
        return 1
    return 0


def scale8(raw, scale_f, off_f):
    """0x0BE588: fr0 = fr4 * (float)(r4 & 0xFF) + fr5 (exact for the integer operands used here)"""
    q = Fraction(scale_f) * (raw & 0xFF) + Fraction(off_f)
    return E.rz_bits(q) if q != 0 else F0


def clamp(xb, lob, hib):
    """0x0BE56C(fr4 = x, fr5 = lo, fr6 = hi)"""
    if not fgt(xb, lob):
        return lob
    if fgt(hib, xb):
        return xb
    return hib


def sat16(v):
    return min((v & 0xFFFF) + 1, 0xFFFF)


# ------------------------------------------------------------------ model memory
_HELPER = {}
_LK = {}


def lookup(rom, desc, xb):
    """0x0BE830(r4 = desc, fr4 = x) executed from ROM; returns fr0 BITS"""
    k = (id(rom), desc, xb)
    if k not in _LK:
        e = _HELPER.setdefault(id(rom), E.Emu(rom))
        e.FR[4] = xb
        assert e.call(FN_LOOKUP, regs={4: desc}) == 'return'
        _LK[k] = e.FR[0]
    return _LK[k]


class Mem:
    """the model's view of RAM: a snapshot taken before the call, plus the bytes it writes and the cells it
    reads before writing them"""

    def __init__(self, rom, ram):
        self.rom = rom
        self.ram = bytearray(ram)
        self.w = {}
        self.reads = set()

    def _r(self, a, n):
        a = u(a)
        if not all((a + i) in self.w for i in range(n)):
            self.reads.add(a)
        o = a - RAM_LO
        return int.from_bytes(self.ram[o:o + n], 'big')

    def r8(self, a):
        return self._r(a, 1)

    def r16(self, a):
        return self._r(a, 2)

    def r32(self, a):
        return self._r(a, 4)

    def _w(self, a, n, v):
        a = u(a)
        b = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')
        o = a - RAM_LO
        self.ram[o:o + n] = b
        for i in range(n):
            self.w[a + i] = b[i]

    def w8(self, a, v):
        self._w(a, 1, v)

    def w16(self, a, v):
        self._w(a, 2, v)

    def w32(self, a, v):
        self._w(a, 4, v)

    def cf(self, a):
        return struct.unpack_from('>I', self.rom, a)[0]

    def cw(self, a):
        return struct.unpack_from('>H', self.rom, a)[0]

    def cb(self, a):
        return self.rom[a]

    def lk(self, desc, xb):
        return lookup(self.rom, desc, xb)


# =================================================================== models (written from the bytes)
def model_0518BE(m):
    """[8934]"""
    flag = m.r8(0x65C5) == 1
    b65C0, b5BE3, b5DB9 = m.r8(0x65C0), m.r8(0x5BE3), m.r8(0x5DB9)
    if flag:
        f = m.cf(0x0D6518)
    elif b65C0 != 0:
        f = F0
    else:
        f = m.cf(0x0D651C)
    if not (b5DB9 == 1 and b5BE3 == 0):
        f = F0
    m.w32(0x8934, f)


def select_table(st, r11, r8, r10):
    """the descriptor 0x050E0C looks up for state byte st (None = keep the previous [892C])"""
    if st == 1:
        return D_A if r11 == 1 else D_A0
    if st == 2:
        return D_B if r11 == 1 else D_B0
    if st == 4 or (st == 7 and r10 != 1):
        return D_C if r11 == 1 else (D_C0a if r8 == 0 else D_C0b)
    if st == 8 or (st == 7 and r10 == 1):
        return D_D if r11 == 1 else (D_D0a if r8 == 0 else D_D0b)
    return None


def next_state(m, old, r11, r9, r13, r10, r12, f65F6, w67EC, t6354):
    """the [8971] decision of 0x050E0C (050F1E..051086); None = no store"""
    def early():
        return 1 if fgt(m.cf(0x0D64CC), t6354) else 2

    if f65F6:
        return 1
    if w67EC < m.cw(0x0D621C):
        return early()
    if m.r8(0x8976) == 0:
        if r10 == 1:
            return early()
        if m.r8(0x8996) == 0:
            return early()
    if r11 == 0 and r9 == 1 and m.r8(0x8994) == 0:
        return 7
    if r10 == 1 and old == 8:
        return 8
    to64 = False
    if r13 == 0:
        to64 = True
    else:
        if r11 == 0 and r9 == 0 and m.r8(0x8994) == 1:
            to64 = True
        if not to64 and old == 7:
            if m.r8(0x8977) == 1:
                to64 = True
            elif r12 == 0 and m.r8(0x8995) == 1:
                to64 = True
        if not to64 and old in (1, 2) and r11 == 0 and r9 == 0:
            to64 = True
    if to64:
        return 8 if r10 == 1 else 4
    if old in (1, 2, 8):
        return 7
    return None


def model_050E0C(m):
    w67EC = m.r16(0x67EC)
    ect, t6354, spd = m.r32(0x6350), m.r32(0x6354), m.r32(0x65FC)
    b5BE3 = m.r8(0x5BE3)
    b65C6, b65C7, b65C8 = m.r8(0x65C6), m.r8(0x65C7), m.r8(0x65C8)
    b8E0A, b8E0B = m.r8(0x8E0A), m.r8(0x8E0B)
    r11 = 1 if m.r8(0x65C5) == 1 else 0
    b8A74 = m.r8(0x8A74)
    r13 = m.r8(0x85D7)
    r9 = m.r8(0x65C0)
    f65F6 = m.r8(0x65F6) == 1
    m.r8(0x726C)                       # 0x02F8EA is called, its result is discarded
    b65C3 = m.r8(0x65C3)
    r8 = m.r8(0x8A9D)
    m.r8(0x65CE)                       # read into the frame, never used
    r10 = m.r8(0x69E4)
    r12 = m.r8(0x8C44)
    # ---- 050EBC: passes since [8A74] was last 1
    m.w16(0x897C, 0 if b8A74 == 1 else sat16(m.r16(0x897C)))
    # ---- 050ED4: latch [8976]
    if f65F6:
        m.w8(0x8976, 0)
    elif r11 == 0 and r9 == 0:
        m.w8(0x8976, 1)
    elif r11 == 1 and not fgt(m.cf(0x0D64D8), spd):
        m.w8(0x8976, 1)
    elif r13 == 0 and not fgt(m.cf(0x0D64D4), spd):
        m.w8(0x8976, 1)
    # ---- 050F0C
    old = m.r8(0x8971)
    if not fgt(m.cf(0x0D64D0), ect):
        m.w8(0x8996, 1)
    new = next_state(m, old, r11, r9, r13, r10, r12, f65F6, w67EC, t6354)
    if new is not None:
        m.w8(0x8971, new)
    # ---- 051088
    m.w8(0x8994, r9)
    m.w8(0x8995, r12)
    code = 2 if m.r8(0x971D) != 0 else 0
    st = m.r8(0x8971)
    if code == 2 and r11 == 0:
        st = 4
    m.w8(0x8970, st)
    tgt = m.r32(0x892C)
    desc = select_table(st, r11, r8, r10)
    if desc is not None:
        tgt = m.lk(desc, ect)
    m.w32(0x892C, tgt)
    cur = m.r32(0x8924)
    falling = fgt(cur, tgt)
    if falling:
        sdesc = D_STEP_DN_B if r8 == 1 else D_STEP_DN_A
    else:
        sdesc = D_STEP_UP
    step = m.lk(sdesc, ect)
    m.w32(0x8978, step)
    if st == 7:
        if falling:
            new_cur = fmax(fsub(cur, step), tgt)
        else:
            new_cur = fmin(fadd(cur, step), tgt)
    else:
        new_cur = tgt
    m.w32(0x8924, new_cur)
    m.w32(0x8920, new_cur)
    dist = fsub(tgt, cur) & 0x7FFFFFFF
    m.w32(0x8928, safe_div(fmul(dist, f2b(8.0)), step))
    if r11 == 0 and r9 == r8:
        m.w8(0x8977, 0)
    else:
        m.w8(0x8977, 0 if outside(tgt, cur, 0x3E480000) else 1)
    # ---- 051216: [8980] and the floor [8940]
    if b5BE3 == 1:
        if b65C3 == 0:
            m.w16(0x8980, 0)
            sel = 2
        else:
            m.w16(0x8980, sat16(m.r16(0x8980)))
            sel = 3
    else:
        m.w16(0x8980, 0)
        sel = 0
    if m.r16(0x897E) > m.cw(0x0D6220):
        if sel == 2:
            f = m.cf(0x0D64EC)
        elif sel == 3 and m.r16(0x8980) >= m.cw(0x0D621E):
            f = m.cf(0x0D64F0)
        else:
            f = F0
    else:
        f = m.cf(0x0D64E8)
    m.w32(0x8940, f)
    # ---- 0512F6: [8972], [898E], floor [8930]
    if b8E0A == 1:
        if b8E0B == 1:
            f72 = 1
        else:
            f72 = 1 if m.r16(0x898E) >= m.cw(0x0D6224) else 0
    else:
        f72 = 0
    m.w8(0x8972, f72)
    m.w16(0x898E, sat16(m.r16(0x898E)) if b8E0A == 1 else 0)
    if b65C6 == 1 or b65C7 == 1 or b65C8 == 1 or m.r8(0x8972) == 1:
        m.w32(0x8930, m.cf(0x0D64F4))
    else:
        m.w32(0x8930, F0)
    # ---- 05135A: floor [8938]
    hold = True
    if b8A74 != 1 and m.r16(0x897C) > m.cw(0x0D6226):
        if m.r16(0x897C) > m.cw(0x0D6228):
            hold = False
        elif not fgt(m.r32(0x8934), F0):
            hold = False
    if hold:
        m.w32(0x8938, m.cf(0x0D64F8))
    else:
        m.w32(0x8938, fmax(fsub(m.r32(0x8938), m.cf(0x0D64FC)), F0))


def model_051400(m):
    a, b = m.r32(0x9164), m.r32(0x9168)
    b85D7, b9124, b9125, b36E8 = m.r8(0x85D7), m.r8(0x9124), m.r8(0x9125), m.r8(0x36E8)
    if (b9124 == 1 or b9125 == 1) and b85D7 == 1 and b36E8 == 1:
        m.w8(0x8993, 1)
        m.w16(0x898C, sat16(m.r16(0x898C)))
    else:
        m.w8(0x8993, 0)
        m.w16(0x898C, 0)
    if m.r8(0x8993) == 1 and m.r16(0x898C) >= m.cw(0x0D622A):
        v = fmax(a, b)
        m.w32(0x896C, v)
        m.w32(0x8968, m.lk(D_8968, m.r32(0x896C)))
    else:
        m.w32(0x8968, F0)


def model_05149A(m):
    flag = m.r8(0x65C5) == 1
    code = 2 if m.r8(0x971D) != 0 else 0
    b65C0 = m.r8(0x65C0)
    if flag and code == 0 and b65C0 == 0:
        m.w32(0x8954, m.cf(0x0D6504))
    else:
        m.w32(0x8954, fmax(fsub(m.r32(0x8954), m.cf(0x0D6508)), F0))


def model_051558(m):
    volt = m.r32(0x4130)
    w67EC = m.r16(0x67EC)
    rpm, t6354 = m.r32(0x6624), m.r32(0x6354)
    crank = m.r8(0x726C) == 1
    m.w32(0x894C, m.cf(0x0D6274))
    late = w67EC >= m.cw(0x0D61B4)
    if late and fgt(m.r32(0x894C), volt):
        if m.r16(0x8982) >= m.cw(0x0D61B6):
            m.w8(0x8973, 1)
        c = sat16(m.r16(0x8982))
    else:
        m.w8(0x8973, 0)
        c = 0
    m.w16(0x8982, c)
    if late and fgt(m.cf(0x0D627C), volt):
        if m.r16(0x8984) >= m.cw(0x0D61B8):
            m.w8(0x8974, 1)
        c = sat16(m.r16(0x8984))
    else:
        c = 0
    m.w16(0x8984, c)
    m.w16(0x8986, sat16(m.r16(0x8986)) if m.r8(0x8973) == 0 else 0)
    if m.r8(0x8973) != 1 and m.r16(0x8986) > m.cw(0x0D61B2):
        m.w32(0x8944, F0)
    else:
        m.w32(0x8944, m.cf(0x0D6270))
    if crank:
        v = m.lk(D_CRANK, t6354)
        m.w8(0x8990, 0)
        m.w16(0x8988, 0)
    else:
        v = m.r32(0x8950)
        if not fgt(m.cf(0x0D6500), rpm):
            m.w8(0x8990, 1)
    if m.r8(0x8990) == 1:
        m.w16(0x8988, sat16(m.r16(0x8988)))
    if m.r8(0x8990) == 1 and m.r16(0x8988) >= m.cw(0x0D622C):
        v = fmax(fsub(v, m.lk(D_DECAY, t6354)), F0)
    m.w32(0x8950, v)


def model_0518FC(m):
    b65C6, b65C7, b65C8 = m.r8(0x65C6), m.r8(0x65C7), m.r8(0x65C8)
    m.r8(0x65CE)                       # read, overwritten before use
    flag = m.r8(0x65C5) == 1
    b65C0, b5BE7, b5BE3, b65C3 = m.r8(0x65C0), m.r8(0x5BE7), m.r8(0x5BE3), m.r8(0x65C3)
    f75 = 1 if (b65C6 == 1 or b65C7 == 1 or b65C8 == 1) else 0
    m.w8(0x8975, f75)
    if flag or b65C0 != 0 or b5BE7 != 0:
        f = F0
    elif b5BE3 == 0:
        f = m.cf(0x0D6520) if f75 == 0 else m.cf(0x0D6524)
    elif f75 == 0:
        f = m.cf(0x0D6528)
    elif b65C3 != 0:
        f = m.cf(0x0D6534)
    else:
        f = m.cf(0x0D652C) if m.r8(0x8974) == 0 else m.cf(0x0D6530)
    m.w32(0x8948, f)


def model_0513BA(m):
    v = fmax(m.r32(0x8940), m.r32(0x8930))
    v = fmax(m.r32(0x8938), v)
    v = fmax(m.r32(0x8968), v)
    v = fmax(m.r32(0x8944), v)
    v = fmax(m.r32(0x8950), v)
    v = fmax(m.r32(0x8954), v)
    m.w32(0x893C, v)


def model_0516B0(m):
    b65C0, b5BE7, b5BE3, b65C3 = m.r8(0x65C0), m.r8(0x5BE7), m.r8(0x5BE3), m.r8(0x65C3)
    flag = m.r8(0x65C5) == 1
    if flag or b65C0 != 0 or b5BE7 != 1:
        m.w32(0x8958, 0x46480000)                  # 12800.0, pool 0x05179C
    elif b5BE3 == 1:
        m.w32(0x8958, m.cf(0x0D6514) if b65C3 == 1 else m.cf(0x0D6510))
    elif b65C3 == 0:
        m.w32(0x8958, m.cf(0x0D650C))
    # else: no store


def model_0517A0(m):
    ect, f5E70 = m.r32(0x6350), m.r32(0x5E70)
    b36BA, b36BC, b8F13 = m.r8(0x36BA), m.r8(0x36BC), m.r8(0x8F13)
    b5BE3, b8F24, b8C44 = m.r8(0x5BE3), m.r8(0x8F24), m.r8(0x8C44)
    test = 1 if (m.r8(0x8F22) & 0x10) else 0
    lo, hi = f2b(-100.0), f2b(300.0)
    adj_a = clamp(scale8(b36BA, 25.0, -3200.0), lo, hi)
    adj_b = clamp(scale8(b36BC, 25.0, -3200.0), lo, hi)
    m.w32(0x8960, adj_a if b5BE3 == 0 else adj_b)
    if b8F24 == 1 and test == 1:
        v = scale8(b8F13, 25.0, 0.0)
    elif b8C44 == 1:
        v = m.lk(D_8C44, ect)
    else:
        v = fmax(m.r32(0x8920), m.r32(0x893C))
        v = fmin(v, m.r32(0x8958))
        v = fadd(v, m.r32(0x8960))
        v = fsub(v, m.r32(0x8934))
        v = fsub(v, m.r32(0x8948))
        v = fmax(v, fmin(f5E70, m.cf(0x0D6280)))
    m.w32(0x895C, v)
    m.w32(0x8964, m.r32(0x895C))


CHAIN = ((0x0518BE, model_0518BE), (0x050E0C, model_050E0C), (0x051400, model_051400),
         (0x05149A, model_05149A), (0x051558, model_051558), (0x0518FC, model_0518FC),
         (0x0513BA, model_0513BA), (0x0516B0, model_0516B0), (0x0517A0, model_0517A0))


def model_050DE2(m):
    for _, f in CHAIN:
        f(m)


def model_050A5A(m):
    rpm, f8B60 = m.r32(0x6624), m.r32(0x8B60)
    b7C9D, b6254, b85D7 = m.r8(0x7C9D), m.r8(0x6254), m.r8(0x85D7)
    f65F6 = m.r8(0x65F6) == 1
    b65D0, b65C0 = m.r8(0x65D0), m.r8(0x65C0)
    flag = m.r8(0x65C5) == 1
    w67EC = m.r16(0x67EC)
    c9742 = m.r8(0x9742) != 0
    c9707 = m.r8(0x9707) != 0
    c9704 = m.r8(0x9704) != 0
    crank = m.r8(0x726C) == 1
    b8E98 = m.r8(0x8E98)
    m.w16(0x8916, 0 if b6254 == 0 else sat16(m.r16(0x8916)))
    m.w16(0x8918, 0 if b85D7 == 0 else sat16(m.r16(0x8918)))
    m.w16(0x891A, 0 if b7C9D == 1 else sat16(m.r16(0x891A)))
    thr = fadd(m.r32(0x895C), m.cf(0x0D64B8))
    opt = m.cb(0x0D617E) == 90
    trig = False
    if b6254 == 1 and m.r16(0x8916) == m.cw(0x0D6214) and opt:
        trig = True
    elif b85D7 == 1 and m.r16(0x8918) == m.cw(0x0D6214) and not opt:
        trig = True
    else:
        prev = m.r32(0x890C)
        if (not fgt(thr, prev)) and fgt(thr, rpm):
            trig = True
        elif b7C9D == 0 and m.r16(0x891A) == m.cw(0x0D6216):
            trig = True
    m.w8(0x8914, 1 if trig else 0)
    if m.r8(0x8914) == 1:
        t = m.cw(0x0D6218)
    else:
        t = m.r16(0x8912)
        t = (t - 1) & 0xFFFF if t > 1 else m.cw(0x0D6218)
    m.w16(0x8912, t)
    m.w32(0x890C, rpm)
    idle = m.r32(0x895C)
    if crank:
        m.w8(0x891C, 0)
    elif not fgt(idle, rpm):
        m.w8(0x891C, 1)
    sample = m.r16(0x8912) == m.cw(0x0D6218)
    if sample:
        if f65F6:
            m.w8(0x8911, 0)
        elif w67EC > m.cw(0x0D621A) and m.r8(0x891C) == 0:
            m.w8(0x8911, 1)
    if f65F6:
        m.w8(0x891D, 0)
        m.w8(0x891E, 0)
    elif fgt(m.cf(0x0D64C4), m.cf(0x0D64C0)):
        if not fgt(fadd(idle, m.cf(0x0D64C0)), rpm):
            m.w8(0x891D, 1)
            m.w8(0x891E, 1)
    else:
        if not fgt(fadd(idle, m.cf(0x0D64C0)), rpm):
            m.w8(0x891D, 1)
        if m.r8(0x891D) == 1 and fgt(fadd(idle, m.cf(0x0D64C4)), rpm):
            m.w8(0x891E, 1)
    if crank:
        m.w8(0x891F, 0)
    elif b6254 == 0:
        m.w8(0x891F, 1)
    if not sample:
        return
    out = 0
    while True:
        if fgt(f8B60, m.cf(0x0D64C8)):
            break
        if b65D0 == 0 and b65C0 == 0 and flag and m.cb(0x0D6180) != 0:
            break
        ok = False
        if b6254 == 1 and m.r16(0x8916) >= m.cw(0x0D6214) and opt:
            ok = True
        elif b85D7 == 1 and m.r16(0x8918) >= m.cw(0x0D6214) and not opt:
            ok = True
        if not ok:
            break
        if c9742 or c9707 or c9704 or m.cb(0x0D617F) != 0 or crank:
            break
        if not fgt(m.cf(0x0D64BC), m.r32(0x8AE4)):
            if m.r8(0x8911) != 1 and m.r8(0x891E) != 1 and m.r8(0x891F) != 1:
                break
        if b8E98 != 0:
            break
        out = 1
        break
    m.w8(0x8910, out)


def model_051A50(m):
    """the [897E] writer (reached through the thunk 0x050E08 from 0x04A6FA)"""
    volt = m.r32(0x4130)
    cnt = m.r16(0x897E)
    b5BE3 = m.r8(0x5BE3)
    thr = fsub(0x414CCCCC, m.cf(0x0D64E4))
    if fgt(thr, volt) and b5BE3 == 1:
        if m.r16(0x898A) >= m.cw(0x0D6222):
            m.w8(0x8991, 1)
        else:
            m.w16(0x898A, sat16(m.r16(0x898A)))
    else:
        m.w8(0x8991, 0)
        m.w16(0x898A, 0)
    if m.r8(0x8991) == 1 and m.r8(0x8992) == 0:
        cnt = 0
    m.w16(0x897E, sat16(cnt))
    m.w8(0x8992, m.r8(0x8991))


def model_04FBE0(m):
    """the [85D7] writer"""
    x = m.r32(0x8584)
    if m.r8(0x65CA) == 1:
        lo, hi = m.cf(0x0C3444), m.cf(0x0C344C)
    else:
        lo, hi = m.cf(0x0C3448), m.cf(0x0C3450)
    if fgt(lo, x):
        m.w8(0x8731, 1)
    elif not fgt(hi, x):
        m.w8(0x8731, 0)
    m.w16(0x85D4, sat16(m.r16(0x85D4)) if m.r8(0x8731) == 1 else 0)
    if m.r8(0x8731) == 1 and m.r16(0x85D4) >= m.cw(0x0C30B0):
        m.w8(0x85D7, 1)
    else:
        m.w8(0x85D7, 0)


def model_026650(m):
    """clears [69E4] / [69E5]"""
    t6354, ect, x = m.r32(0x6354), m.r32(0x6350), m.r32(0x63D4)
    lim = m.lk(0x0AAF48, t6354)
    if fgt(ect, m.cf(0x0C34C8)) or not fgt(lim, x):
        m.w8(0x69E4, 0)
    if fgt(ect, m.cf(0x0C34CC)) or not fgt(lim, x):
        m.w8(0x69E5, 0)


def model_055896(m):
    """[8C44] = 1 when [8C41] == 1 or [8C42] == 0"""
    if m.r8(0x8C41) == 1:
        v = 1
    else:
        v = 0 if m.r8(0x8C42) != 0 else 1
    m.w8(0x8C44, v)


def model_0555A0(m):
    """[8C40] / [8C41] (first half of 0x055568, which then tail-calls 0x055896)"""
    rpm, spd, ect = m.r32(0x6624), m.r32(0x65FC), m.r32(0x6350)
    b65C0, b85D7 = m.r8(0x65C0), m.r8(0x85D7)
    flag = m.r8(0x65C5) == 1
    c9704 = m.r8(0x9704) != 0
    c971C = m.r8(0x971C) != 0
    c9705 = m.r8(0x9705) != 0
    r13, r14 = m.r8(0x8C40), m.r8(0x8C41)
    if fgt(m.cf(0x0D6774), spd):
        m.w8(0x8C4D, 1)
    elif not fgt(m.cf(0x0D6778), spd):
        m.w8(0x8C4D, 0)
    if fgt(m.cf(0x0D677C), ect):
        m.w8(0x8C4E, 1)
    elif not fgt(m.cf(0x0D6780), ect):
        m.w8(0x8C4E, 0)
    go = False
    if (not flag) and b65C0 == 0 and b85D7 == 1 and not fgt(m.cf(0x0D6770), spd):
        if m.r8(0x8C4D) == 1 and m.r8(0x8C4E) == 1:
            go = True
    if go:
        m.w32(0x8C48, m.lk(0x0AEEA8, ect))
        above = fgt(rpm, m.r32(0x8C48))
        if above:
            r13 = 1
        if r13 == 1 and not (c9704 or c971C or c9705):
            r14 = 1
        elif not above:
            r13 = r14 = 0
    else:
        r13 = r14 = 0
    m.w8(0x8C40, r13)
    m.w8(0x8C41, r14)


def model_055568(m):
    model_0555A0(m)
    model_055896(m)


def model_055856(m):
    """[8C42] / [8C43]"""
    out = outside(m.r32(0x8C20), m.r32(0x8C24), 0x3B960000)
    if m.r8(0x8C41) == 1:
        m.w8(0x8C42, 0)
        if not out:
            m.w8(0x8C43, 1)
    else:
        m.w8(0x8C43, 0)
        if not out:
            m.w8(0x8C42, 1)


def model_01DAAE(m):
    """the per-pass writer of byte [6254] (called from 0x04907C through 0x01D31C, before 0x050DE2 / 0x050A5A)"""
    plate, ref = m.r32(0x62DC), m.r32(0x8798)
    b62A8, b62A9, b2170, b844E = m.r8(0x62A8), m.r8(0x62A9), m.r8(0x2170), m.r8(0x844E)
    gA = m.r8(0x972C) != 0             # getter 0x029AB0
    gB = m.r8(0x972D) != 0             # getter 0x029AC0
    lo = fadd(ref, m.cf(0x0C32D4))
    hi = fadd(lo, m.cf(0x0C32D8))
    if fgt(plate, lo):                 # 01DAF6 fcmp/gt fr9,fr15
        if fgt(plate, hi):             # 01DB04 fcmp/gt fr14,fr15
            m.w8(0x6256, 1)
    else:
        m.w8(0x6256, 0)
    if b844E == 0:
        m.w8(0x6258, 1)
    if b62A8 == 0 and b62A9 == 0 and b2170 == 0:
        m.w8(0x6252, 1)
    else:
        clr = False
        if m.r8(0x6256) == 0:
            if m.r8(0x6257) == 1:
                clr = True
        if not clr and m.r8(0x6258) == 1:
            clr = True
        if clr:
            m.w8(0x6252, 0)
    if m.r8(0x6252) == 1:
        m.w8(0x6253, 1)
    elif b844E == 1 and fgt(lo, plate):        # 01DB52 fcmp/gt fr15,fr9
        m.w8(0x6253, 1)
    elif b844E != 0:
        pass
    elif fgt(hi, plate):                       # 01DB5A fcmp/gt fr15,fr14
        pass
    else:
        m.w8(0x6253, 0)
    v = 0
    if m.r8(0x6252) == 1:
        v = 1
    elif m.r8(0x6253) == 1 and m.r8(0x6259) == 1 and not gA and not gB:
        v = 1
    m.w8(0x6255, v)
    if v == 1:
        m.w16(0x6250, sat16(m.r16(0x6250)))
    else:
        m.w16(0x6250, 0)
    ok = m.r16(0x6250) >= m.cw(0x0C3078) and not gA and not gB
    m.w8(0x6254, 1 if ok else 0)
    m.w8(0x6257, m.r8(0x6256))
    m.w8(0x6259, m.r8(0x6253))


# =================================================================== emulator harness
_rng = random.Random(0x050E0C)
SENT = {8: 0x88888888, 9: 0x99999999, 10: 0xAAAAAAAA, 11: 0xBBBBBBBB, 12: 0xCCCCCCCC, 13: 0xDDDDDDDD,
        14: 0xEEEEEEEE}
FSENT = {12: 0x3F8CCCCD, 13: 0x40133333, 14: 0x40566666, 15: 0x408CCCCD}
GBR_SENT = 0xFFFF1234
CALLS = {}


def poke(e, a, n, v):
    o = u(a) - RAM_LO
    e.ram[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')


def peek(e, a, n):
    o = u(a) - RAM_LO
    return int.from_bytes(e.ram[o:o + n], 'big')


def run_checked(e, entry, model, pokes=(), tag=''):
    """poke inputs, run `entry` in the emulator, run `model` on the pre-call RAM, compare everything"""
    for a, n, v in pokes:
        poke(e, a, n, v)
    snap = bytes(e.ram)
    e.init = bytearray(len(e.init))
    e.uninit_reads.clear()
    e.writes.clear()
    e.stack_low = E.STACK_TOP
    e.steps = 0
    regs = {i: _rng.getrandbits(32) for i in range(8)}
    regs.update(SENT)
    for i in range(12):
        e.FR[i] = _rng.getrandbits(32)
    for i, v in FSENT.items():
        e.FR[i] = v
    e.gbr = GBR_SENT
    assert e.call(entry, regs=regs) == 'return'
    for i, v in SENT.items():
        assert e.R[i] == v, f'{entry:06X}: r{i} not preserved {tag}'
    assert e.R[15] == E.STACK_TOP, f'{entry:06X}: r15 not restored'
    assert e.gbr == GBR_SENT, f'{entry:06X}: GBR not restored'
    for i, v in FSENT.items():
        assert e.FR[i] == v, f'{entry:06X}: fr{i} not preserved'
    m = Mem(e.rom, snap)
    model(m)
    if dict(e.writes) != m.w:
        ks = sorted(set(e.writes) | set(m.w))
        bad = [(hex(k), e.writes.get(k), m.w.get(k)) for k in ks if e.writes.get(k) != m.w.get(k)]
        raise AssertionError(f'{entry:06X} WRITE MISMATCH {tag}\n (addr, emu, model): {bad[:24]}')
    if e.uninit_reads != m.reads:
        raise AssertionError(f'{entry:06X} READ-SET MISMATCH {tag}\n emu-only {sorted(map(hex, e.uninit_reads - m.reads))}'
                             f'\n model-only {sorted(map(hex, m.reads - e.uninit_reads))}')
    CALLS[entry] = CALLS.get(entry, 0) + 1
    return m


def rf(*vals):
    return f2b(_rng.choice(vals))


def rbyte(*weights):
    """a byte drawn mostly from {0, 1} with a few other values"""
    return _rng.choice((0, 0, 0, 1, 1, 1, 2, 0x80, 0xFF)) if not weights else _rng.choice(weights)


def cal_f(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def cal_w(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


# =================================================================== 1. bins and helper stubs
def check_bins():
    print('== 1. bins: the cluster code is identical; calibration differences')
    c, s, n = ROMS['20.19c'], ROMS['stock'], ROMS['20.19e']
    for lo, hi, what in ((0x050A24, 0x051B06, 'idle cluster code + pools 0x050A24..0x051B06'),
                         (0x022760, 0x022D00, '0x022760 code'), (0x0AEAE4, 0x0AEC4C, 'descriptor records'),
                         (0x0D6170, 0x0D6290, 'cal words 0x0D6170..'), (0x0D64A0, 0x0D6540, 'cal floats 0x0D64A0..'),
                         (0x0D67C8, 0x0D6848, 'axes 0x0D67C8 / 0x0D6808'), (0x0D7094, 0x0D7120, 'tables 0x0D7094..')):
        assert c[lo:hi] == s[lo:hi] == n[lo:hi], what
        print(f'   identical in stock / 20.19c / 20.19e: {what}')
    diff = [a for a in range(0x0D6ED4, 0x0D7094) if c[a] != s[a]]
    cells = sorted({a & ~1 for a in diff})
    assert c[0x0D6ED4:0x0D7094] == n[0x0D6ED4:0x0D7094]
    by = {}
    for a in cells:
        for d, (data, name) in NAMED.items():
            if data <= a < data + 32:
                by.setdefault(name, []).append((a - data) // 2)
    assert sum(len(v) for v in by.values()) == len(cells) == 31, (len(cells), by)
    for name, idx in by.items():
        print(f'   stock != 20.19c in {name}: cells {idx}')
    assert by == {'Idle Speed Target A': [11, 12, 13, 14, 15], 'Idle Speed Target B': [11, 12, 13, 14, 15],
                  'Idle Speed Target C': list(range(16)), 'Idle Speed Target D': [11, 12, 13, 14, 15]}
    print('   20.19c == 20.19e over 0x0D6ED4..0x0D7094 (all idle tables)')
    for d in ALL_DESC:
        for k in ROMS:
            assert DT.typecode(ROMS[k], d) == 0x08 and not DT.is_2d(ROMS[k], d)


def check_stubs():
    print('== 2. helper stubs')
    e = E.Emu(ROM)
    for entry, addr, fn in ((0x022CF4, 0x65C5, lambda b: int(b == 1)), (0x022F92, 0x65F6, lambda b: int(b == 1)),
                            (0x02F8EA, 0x726C, lambda b: int(b == 1)), (0x0299AC, 0x971D, lambda b: 2 if b else 0),
                            (0x029B60, 0x9742, lambda b: 2 if b else 0), (0x0297D0, 0x9707, lambda b: 2 if b else 0),
                            (0x0297A0, 0x9704, lambda b: 2 if b else 0),
                            (0x05EB3E, 0x8F22, lambda b: 1 if b & 0x10 else 0)):
        for b in range(256):
            e.writes.clear()
            poke(e, addr, 1, b)
            assert e.call(entry, regs={0: 0x12345678}) == 'return'
            assert e.R[0] == fn(b), (hex(entry), b, e.R[0])
            assert not e.writes
        print(f'   0x{entry:06X}: r0 = f(byte [{addr:04X}]) for all 256 values, no RAM write')
    for entry in (0x0614E8, 0x0614EC, 0x0614F0):
        assert e.call(entry, regs={0: 0x55}) == 'return' and e.R[0] == 0
    print('   0x0614E8 / 0x0614EC / 0x0614F0: r0 = 0')
    for a, b in ((1.5, -2.25), (700.0, 800.0), (-3.0, -3.0), (0.0, 1e30)):
        e.FR[4], e.FR[5] = f2b(a), f2b(b)
        assert e.call(0x0BEAB0) == 'return'
        assert e.FR[0] == (fsub(f2b(a), f2b(b)) & 0x7FFFFFFF)
    print('   0x0BEAB0: fr0 = |fr4 - fr5|')


# =================================================================== 3. tables
def interp(axis, vals, x):
    if x <= axis[0]:
        return vals[0]
    if x >= axis[-1]:
        return vals[-1]
    for i in range(len(axis) - 1):
        if axis[i] <= x <= axis[i + 1]:
            t = (x - axis[i]) / (axis[i + 1] - axis[i])
            return vals[i] + t * (vals[i + 1] - vals[i])
    raise AssertionError


def check_tables():
    print('== 3. descriptor records (0x0BE830 run from ROM against desc_types.read_table)')
    xs = [-60.0, -40.0, -35.0, -10.0, 0.0, 5.0, 20.0, 45.0, 59.9, 60.0, 65.0, 69.0, 70.0, 75.0, 90.0, 110.0, 150.0]
    for k, rom in ROMS.items():
        for d in ALL_DESC:
            t = DT.read_table(rom, d)
            axis, vals = t['axes']['x'], t['values']
            xx = xs if d != D_8968 else [-5.0, 0.0, 5.0, 10.0, 15.0, 19.9, 20.0, 30.0, 60.0, 80.0]
            for x in xx:
                got = b2f(lookup(rom, d, f2b(x)))
                want = interp(axis, vals, x)
                assert abs(got - want) <= 2e-3 * max(1.0, abs(want)), (k, hex(d), x, got, want)
    hdr = ' '.join(f'{int(x):>5d}' for x in DT.read_table(ROM, D_A)['axes']['x'])
    print(f'   axis 0x0D67C8 (definition axis name "Coolant Temperature", raw deg C): {hdr}')
    rows = ((D_A, 'state 1, flag=1  A  '), (D_A0, 'state 1, flag=0     '), (D_B, 'state 2, flag=1  B  '),
            (D_B0, 'state 2, flag=0     '), (D_C, 'state 4/7 flag=1 C  '), (D_C0a, 'state 4/7 flag=0 a  '),
            (D_C0b, 'state 4/7 flag=0 b  '), (D_D, 'state 8/7 flag=1 D  '), (D_D0a, 'state 8/7 flag=0 a  '),
            (D_D0b, 'state 8/7 flag=0 b  '), (D_8C44, '[8C44] == 1 override'), (D_CRANK, '[8950] crank value  '))
    for k in ('stock', '20.19c', '20.19e'):
        print(f'   -- {k}')
        for d, name in rows:
            v = DT.read_table(ROMS[k], d)['values']
            print(f'   0x{d:06X} {name}: ' + ' '.join(f'{x:5.0f}' for x in v))
    for d, name in ((D_STEP_UP, 'rising step  rpm/pass'), (D_STEP_DN_A, 'falling step, [8A9D]!=1'),
                    (D_STEP_DN_B, 'falling step, [8A9D]==1'), (D_DECAY, '[8950] decay rpm/pass')):
        v = DT.read_table(ROM, d)['values']
        print(f'   0x{d:06X} {name}: ' + ' '.join(f'{x:.4f}' for x in v))
        for k in ROMS:
            assert DT.read_table(ROMS[k], d)['values'] == v
    t = DT.read_table(ROM, D_8968)
    print(f'   0x{D_8968:06X} [8968] floor: axis {t["axes"]["x"]} -> {t["values"]}')
    c, s = ROMS['20.19c'], ROMS['stock']
    for d in (D_A, D_B, D_C, D_D):
        assert DT.read_table(c, d)['values'] == DT.read_table(c, D_A)['values']
    print('   20.19c / 20.19e: tables A, B, C and D hold the same 16 values (asserted)')
    assert DT.read_table(s, D_A)['values'] == DT.read_table(s, D_B)['values'] == DT.read_table(s, D_D)['values']
    assert DT.read_table(s, D_C)['values'] != DT.read_table(s, D_A)['values']
    print('   stock: A == B == D, C differs (asserted)')


# =================================================================== 4. 0x050E0C
MAIN_IN8 = (0x5BE3, 0x65C6, 0x65C7, 0x65C8, 0x8E0A, 0x8E0B, 0x65C5, 0x8A74, 0x85D7, 0x65C0, 0x65F6, 0x726C,
            0x65C3, 0x8A9D, 0x65CE, 0x69E4, 0x8C44, 0x971D)
MAIN_ST8 = (0x8976, 0x8971, 0x8996, 0x8994, 0x8977, 0x8995, 0x8970, 0x8972)
MAIN_ST16 = (0x897C, 0x8980, 0x897E, 0x898E)
MAIN_ST32 = (0x892C, 0x8924, 0x8934, 0x8938, 0x8920, 0x8928, 0x8978, 0x8940, 0x8930)


def rand_main(rom):
    r = _rng
    p = []
    for a in MAIN_IN8:
        p.append((a, 1, rbyte()))
    for a in (0x8976, 0x8996, 0x8994, 0x8977, 0x8995, 0x8972):
        p.append((a, 1, rbyte()))
    p.append((0x8971, 1, r.choice((0, 1, 2, 3, 4, 5, 7, 7, 8, 8, 0x87))))
    p.append((0x8970, 1, r.choice((0, 1, 2, 4, 7, 8))))
    p.append((0x67EC, 2, r.choice((0, 1, 624, 625, 626, 0x7FFF, 0x8000, 0xFFFF))))
    p.append((0x6350, 4, rf(-50.0, -40.0, -12.5, 0.0, 33.0, 59.0, 69.99, 70.0, 70.01, 85.0, 110.0, 130.0)))
    p.append((0x6354, 4, rf(-40.0, 20.0, 118.99, 119.0, 119.5, 150.0)))
    p.append((0x65FC, 4, rf(0.0, 3.99, 4.0, 4.01, 60.0, 509.0, 510.0, 600.0)))
    p.append((0x897C, 2, r.choice((0, 1, 23, 24, 25, 26, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF))))
    p.append((0x8980, 2, r.choice((0, 1, 5, 0xFFFE, 0xFFFF))))
    p.append((0x897E, 2, r.choice((0, 1, 3515, 3516, 3517, 0x8000, 0xFFFF))))
    p.append((0x898E, 2, r.choice((0, 1, 7, 0xFFFF))))
    tgt = r.choice((700.0, 800.0, 1000.0, 1200.0, 1500.0, 1700.0, 0.0))
    p.append((0x892C, 4, f2b(tgt)))
    p.append((0x8924, 4, f2b(tgt + r.choice((0.0, 0.1, -0.1, 0.19, -0.19, 0.1953125, -0.1953125, 0.2, -0.2, 0.3,
                                             -0.3, 3.0, -3.0, 4.0, -4.0, 250.0, -250.0, 900.0, -650.0)))))
    p.append((0x8934, 4, rf(0.0, 0.0, -1.0, 1.0, 100.0)))
    p.append((0x8938, 4, rf(0.0, 100.0, 749.0, 750.0, 751.0, 1500.0)))
    return p


def check_main():
    print('== 4. 0x050E0C against the model')
    n = 0
    for k, count in (('20.19c', 6000), ('stock', 2000), ('20.19e', 400)):
        e = E.Emu(ROMS[k])
        for _ in range(count):
            run_checked(e, FN_MAIN, model_050E0C, rand_main(ROMS[k]), k)
            n += 1
    print(f'   {n} random cases (edge-weighted inputs and state, three bins): write set, values, read set, '
          f'callee-saved registers all equal')

    # exhaustive sweep of the state decision: the shipped flag [65C5] == 1 with [6354] below and AT the 119.0
    # split (cal 0x0D64CC), and flag 0 with [6354] below it
    e = E.Emu(ROM)
    seen = {}
    cnt = 0
    base = {a: 0 for a in MAIN_IN8}
    for flag, hot in ((1, 0), (1, 1), (0, 0)):
        t6354 = 119.0 if hot else 20.0
        for old, f65F6, w, b8976, b85D7, b69E4, b8996, b8977, b65C0, misc in itertools.product(
                (1, 2, 4, 7, 8), (0, 1), (624, 625), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1), (0, 1), range(8)):
            b8C44, b8995, b8994 = misc & 1, (misc >> 1) & 1, (misc >> 2) & 1
            d = dict(base)
            d.update({0x65C5: flag, 0x65F6: f65F6, 0x85D7: b85D7, 0x69E4: b69E4, 0x65C0: b65C0, 0x8C44: b8C44})
            p = [(a, 1, v) for a, v in d.items()]
            p += [(0x8971, 1, old), (0x8976, 1, b8976), (0x8996, 1, b8996), (0x8977, 1, b8977), (0x8995, 1, b8995),
                  (0x8994, 1, b8994), (0x67EC, 2, w), (0x6350, 4, f2b(50.0)), (0x6354, 4, f2b(t6354)),
                  (0x65FC, 4, f2b(0.0)), (0x892C, 4, f2b(800.0)), (0x8924, 4, f2b(800.0)), (0x897C, 2, 100),
                  (0x8980, 2, 0), (0x897E, 2, 0xFFFF), (0x898E, 2, 0), (0x8934, 4, F0), (0x8938, 4, F0)]
            run_checked(e, FN_MAIN, model_050E0C, p, 'sweep')
            cnt += 1
            if flag == 1:
                key = (old, f65F6, w < 625, b8976, b85D7, b69E4, b8996, b8977, b8C44, b8995, hot)
                new = peek(e, 0x8971, 1)
                assert seen.setdefault(key, new) == new, key
    print(f'   {cnt} sweep cases (old state x [65F6] x [67EC] 624/625 x [8976] x [85D7] x [69E4] x [8996] x [8977] '
          f'x [65C0] x [8C44] x [8995] x [8994]; flag [65C5] = 1 at [6354] = 20 and 119, flag 0 at 20)')
    print('   with [65C5] == 1 the new state does not depend on [65C0] or [8994] (asserted over the sweep)')

    # the closed form of the state decision for [65C5] == 1, asserted against the swept emulator results.
    # hot = ([6354] >= 119): it turns 1 into 2 on the [67EC] and [8976] arms ONLY -- the [65F6] arm (050F24
    # bra 0x051084) stores 1 whatever [6354] is.
    def closed(old, f65F6, early, b8976, b85D7, b69E4, b8996, b8977, b8C44, b8995, hot):
        if f65F6:
            return 1
        if early or (b8976 == 0 and (b69E4 == 1 or b8996 == 0)):
            return 2 if hot else 1
        if b69E4 == 1 and old == 8:
            return 8
        if b85D7 == 0:
            return 8 if b69E4 == 1 else 4
        if old == 7 and (b8977 == 1 or (b8C44 == 0 and b8995 == 1)):
            return 8 if b69E4 == 1 else 4
        if old in (1, 2, 8):
            return 7
        return old

    for key, new in seen.items():
        assert closed(*key) == new, (key, new)
    n2 = sum(1 for key, new in seen.items() if new == 2)
    assert n2 and all(key[-1] == 1 and key[1] == 0 for key, new in seen.items() if new == 2)
    print(f'   closed form of the [8971] decision for [65C5] == 1: equal on all {len(seen)} distinct keys '
          f'([6354] below and at 119); state 2 on {n2} keys, none of them with [65F6] == 1')
    # the [65F6] arm at four [6354] values and two [67EC] values: always state 1
    for w, t in itertools.product((0, 5000), (20.0, 118.99, 119.0, 130.0)):
        d = dict(base)
        d.update({0x65C5: 1, 0x65F6: 1})
        p = [(a, 1, v) for a, v in d.items()]
        p += [(0x8971, 1, 2), (0x8976, 1, 0), (0x8996, 1, 0), (0x67EC, 2, w), (0x6350, 4, f2b(50.0)),
              (0x6354, 4, f2b(t)), (0x65FC, 4, F0), (0x892C, 4, f2b(800.0)), (0x8924, 4, f2b(800.0))]
        run_checked(e, FN_MAIN, model_050E0C, p, 'f65F6')
        assert peek(e, 0x8971, 1) == 1 and peek(e, 0x8970, 1) == 1, (w, t)
    for t, want in ((118.99, 1), (119.0, 2), (130.0, 2)):
        d = dict(base)
        d.update({0x65C5: 1})
        p = [(a, 1, v) for a, v in d.items()]
        p += [(0x8971, 1, 1), (0x8976, 1, 0), (0x8996, 1, 0), (0x67EC, 2, 100), (0x6350, 4, f2b(50.0)),
              (0x6354, 4, f2b(t)), (0x65FC, 4, F0), (0x892C, 4, f2b(800.0)), (0x8924, 4, f2b(800.0))]
        run_checked(e, FN_MAIN, model_050E0C, p, 'early')
        assert peek(e, 0x8971, 1) == want, (t, want)
    print('   [65F6] == 1 -> state 1 at [6354] = 20 / 118.99 / 119 / 130 ([67EC] 0 and 5000); '
          '[65F6] == 0, [67EC] = 100: 118.99 -> 1, 119 -> 2, 130 -> 2 (asserted)')


def state_grid():
    """coolant x condition grid: which table 0x050E0C reads, all three bins"""
    print('== 5. coolant x condition grid through 0x050E0C ([892C] = table value written this pass)')
    ects = (-40.0, -20.0, 0.0, 20.0, 40.0, 50.0, 60.0, 65.0, 69.0, 70.0, 80.0, 90.0, 110.0)
    conds = (
        ('A  first 625 passes / [65F6]==1 / not yet driven', dict(old=1, w=0), 1, D_A),
        ('B  as A but latched ECT [6354] >= 119', dict(old=1, w=0, t6354=119.0), 2, D_B),
        ('C  driven, [69E4]==0, pedal not released', dict(old=1, w=625, b8976=1, b85D7=0), 4, D_C),
        ('C  via ramp state 7, [69E4]==0, pedal released', dict(old=1, w=625, b8976=1, b85D7=1), 7, D_C),
        ('D  driven, [69E4]==1, pedal not released', dict(old=1, w=625, b8976=1, b85D7=0, b69E4=1), 8, D_D),
        ('D  via ramp state 7, [69E4]==1', dict(old=7, w=625, b8976=1, b85D7=1, b69E4=1, b8977=0), 7, D_D),
    )
    for k in ('stock', '20.19c', '20.19e'):
        rom = ROMS[k]
        e = E.Emu(rom)
        print(f'   -- {k}   ECT: ' + ' '.join(f'{x:6.0f}' for x in ects))
        for name, c, want_state, want_desc in conds:
            row = []
            for ect in ects:
                p = [(a, 1, 0) for a in MAIN_IN8]
                p += [(0x65C5, 1, 1), (0x85D7, 1, c.get('b85D7', 0)), (0x69E4, 1, c.get('b69E4', 0)),
                      (0x8971, 1, c['old']), (0x8976, 1, c.get('b8976', 0)), (0x8996, 1, 0),
                      (0x8977, 1, c.get('b8977', 0)), (0x8995, 1, 0), (0x8994, 1, 0), (0x67EC, 2, c['w']),
                      (0x6350, 4, f2b(ect)), (0x6354, 4, f2b(c.get('t6354', 20.0))), (0x65FC, 4, F0),
                      (0x892C, 4, f2b(1234.0)), (0x8924, 4, f2b(1234.0)), (0x897C, 2, 100), (0x8980, 2, 0),
                      (0x897E, 2, 0xFFFF), (0x898E, 2, 0), (0x8934, 4, F0), (0x8938, 4, F0)]
                run_checked(e, FN_MAIN, model_050E0C, p, 'grid')
                assert peek(e, 0x8970, 1) == want_state, (name, ect, peek(e, 0x8970, 1))
                got = peek(e, 0x892C, 4)
                assert got == lookup(rom, want_desc, f2b(ect)), (name, ect)
                row.append(b2f(got))
            print(f'   {name:<50s} [8970]={want_state}  ' + ' '.join(f'{x:6.0f}' for x in row))
    print('   (each row asserted bit-exact against 0x0BE830 on the named record: A 0x0AEB20, B 0x0AEB48, '
          'C 0x0AEB70, D 0x0AEBD4)')


def check_ramp():
    """state 7: the ramp, its completion flag [8977] and the 7 -> 4 hand-over, pass by pass (stock bin, where
    A and C differ)"""
    print('== 6. state-7 ramp, pass by pass (stock bin: A = 1300 and C = 800 at 50 C)')
    rom = ROMS['stock']
    e = E.Emu(rom)
    p = [(a, 1, 0) for a in MAIN_IN8]
    p += [(0x65C5, 1, 1), (0x85D7, 1, 1), (0x8971, 1, 1), (0x8976, 1, 1), (0x8996, 1, 0), (0x8977, 1, 0),
          (0x8995, 1, 0), (0x8994, 1, 0), (0x67EC, 2, 1000), (0x6350, 4, f2b(50.0)), (0x6354, 4, f2b(20.0)),
          (0x65FC, 4, F0), (0x892C, 4, f2b(1300.0)), (0x8924, 4, f2b(1300.0)), (0x897C, 2, 100), (0x8980, 2, 0),
          (0x897E, 2, 0xFFFF), (0x898E, 2, 0), (0x8934, 4, F0), (0x8938, 4, F0)]
    step = b2f(lookup(rom, D_STEP_DN_A, f2b(50.0)))
    hist = []
    for i in range(1, 2000):
        run_checked(e, FN_MAIN, model_050E0C, p if i == 1 else (), 'ramp')
        st, cur, tgt = peek(e, 0x8970, 1), b2f(peek(e, 0x8924, 4)), b2f(peek(e, 0x892C, 4))
        hist.append((i, st, cur, tgt, peek(e, 0x8977, 1), b2f(peek(e, 0x8928, 4))))
        if st == 4:
            break
    n7 = sum(1 for h in hist if h[1] == 7)
    for h in hist[:3] + hist[-3:]:
        print(f'   pass {h[0]:4d}: [8970]={h[1]} [8924]={h[2]:9.4f} [892C]={h[3]:6.1f} [8977]={h[4]} [8928]={h[5]:9.2f}')
    assert hist[0][1] == 7 and hist[0][3] == 800.0 and abs(hist[0][2] - (1300.0 - step)) < 1e-3
    assert hist[-1][1] == 4 and hist[-1][2] == 800.0
    want = math.ceil(500.0 / step)
    assert abs(n7 - want) <= 3, (n7, want)
    print(f'   falling step 0x0AEAF8(50 C) = {step:.6f} rpm/pass; {n7} passes in state 7 for 500 rpm '
          f'(500 / step = {500.0 / step:.1f}); then [8977] = 1 and the next pass stores state 4')
    assert abs(hist[0][5] - 8.0 * 500.0 / step) < 1.0
    print(f'   [8928] on the first pass = 8 * |[892C] - old [8924]| / step = {hist[0][5]:.1f}')
    # rising: stock C -> D at 50 C (800 -> 1300) with [69E4] = 1 in state 7
    p2 = [(0x69E4, 1, 1), (0x8971, 1, 7), (0x8977, 1, 0)]
    up = b2f(lookup(rom, D_STEP_UP, f2b(50.0)))
    n7 = 0
    for i in range(1, 400):
        run_checked(e, FN_MAIN, model_050E0C, p2 if i == 1 else (), 'ramp-up')
        if peek(e, 0x8970, 1) == 8:
            break
        assert peek(e, 0x8970, 1) == 7
        n7 += 1
    assert peek(e, 0x8970, 1) == 8 and b2f(peek(e, 0x8924, 4)) == 1300.0
    assert i == n7 + 1 and n7 == math.ceil(500.0 / up), (i, n7, up)
    print(f'   rising step 0x0AEB0C(50 C) = {up:.6f} rpm/pass: 800 -> 1300 took {n7} passes in state 7 '
          f'(500 / step = {500.0 / up:.1f}); pass {i} is the first state-8 pass')


def check_floors():
    """the three floors 0x050E0C writes, on the shipped calibration"""
    print('== 7. floors written by 0x050E0C (20.19c; the cells are identical in stock and 20.19e)')
    e = E.Emu(ROM)

    def run(**kw):
        d = {a: 0 for a in MAIN_IN8}
        d[0x65C5] = 1
        st = {0x8971: 4, 0x8976: 1, 0x8996: 1, 0x8977: 1, 0x8995: 0, 0x8994: 0, 0x8972: 0}
        w = {0x67EC: 1000, 0x897C: 0xFFFF, 0x8980: 0, 0x897E: 0xFFFF, 0x898E: 0}
        f = {0x6350: f2b(90.0), 0x6354: f2b(20.0), 0x65FC: F0, 0x892C: f2b(800.0), 0x8924: f2b(800.0),
             0x8934: F0, 0x8938: F0}
        for k2, v in kw.items():
            a = int(k2[1:], 16)
            if a in d:
                d[a] = v
            elif a in st:
                st[a] = v
            elif a in w:
                w[a] = v
            else:
                f[a] = v
        p = [(a, 1, v) for a, v in d.items()] + [(a, 1, v) for a, v in st.items()]
        p += [(a, 2, v) for a, v in w.items()] + [(a, 4, v) for a, v in f.items()]
        run_checked(e, FN_MAIN, model_050E0C, p, 'floors')
        return b2f(peek(e, 0x8940, 4)), b2f(peek(e, 0x8930, 4)), b2f(peek(e, 0x8938, 4))

    rows = (
        ('nothing active, [897E] saturated', {}, (0.0, 0.0, 0.0)),
        ('[5BE3]==1, [65C3]==0', dict(a5BE3=1), (750.0, 0.0, 0.0)),
        ('[5BE3]==1, [65C3]==1', dict(a5BE3=1, a65C3=1), (800.0, 0.0, 0.0)),
        ('[897E] == 3516 (<= cal 0x0D6220)', dict(a897E=3516), (800.0, 0.0, 0.0)),
        ('[897E] == 3517', dict(a897E=3517), (0.0, 0.0, 0.0)),
        ('[65C6]==1', dict(a65C6=1), (0.0, 750.0, 0.0)),
        ('[65C7]==1', dict(a65C7=1), (0.0, 750.0, 0.0)),
        ('[65C8]==1', dict(a65C8=1), (0.0, 750.0, 0.0)),
        ('[8E0A]==1 (cal 0x0D6224 = 0 -> at once)', dict(a8E0A=1), (0.0, 750.0, 0.0)),
        ('[8E0B]==1 alone', dict(a8E0B=1), (0.0, 0.0, 0.0)),
        ('[8A74]==1', dict(a8A74=1), (0.0, 0.0, 750.0)),
        ('[8A74]==0, [897C] was 23 (-> 24, not > 24)', dict(a897C=23), (0.0, 0.0, 750.0)),
        ('[8A74]==0, [897C] was 24 (-> 25): decay 750/pass', dict(a897C=24, a8938=f2b(750.0)), (0.0, 0.0, 0.0)),
    )
    for name, kw, want in rows:
        got = run(**kw)
        assert got == want, (name, got, want)
        print(f'   {name:<48s} [8940]={got[0]:5.0f} [8930]={got[1]:5.0f} [8938]={got[2]:5.0f}')


# =================================================================== 8. the small callees
def check_small():
    print('== 8. the eight other callees of 0x050DE2 against their models')
    for k in ('20.19c', 'stock'):
        rom = ROMS[k]
        e = E.Emu(rom)
        n = 1500 if k == '20.19c' else 400
        for _ in range(n):
            run_checked(e, FN_8934, model_0518BE,
                        [(0x65C5, 1, rbyte()), (0x65C0, 1, rbyte()), (0x5BE3, 1, rbyte()), (0x5DB9, 1, rbyte()),
                         (0x8934, 4, rf(5.0, 0.0))], k)
            run_checked(e, FN_8968, model_051400,
                        [(0x9164, 4, rf(-5.0, 0.0, 10.0, 15.0, 19.0, 20.0, 35.0, 70.0)),
                         (0x9168, 4, rf(-5.0, 0.0, 10.0, 15.0, 19.0, 20.0, 35.0, 70.0)),
                         (0x85D7, 1, rbyte(1, 1, 1, 0, 2)), (0x9124, 1, rbyte(1, 1, 0, 2)),
                         (0x9125, 1, rbyte(1, 0, 0, 0xFF)), (0x36E8, 1, rbyte(1, 1, 1, 0, 2)),
                         (0x898C, 2, _rng.choice((0, 1, 373, 374, 375, 376, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF))),
                         (0x8993, 1, rbyte()), (0x8968, 4, rf(1.0)), (0x896C, 4, rf(2.0))], k)
            run_checked(e, FN_8954, model_05149A,
                        [(0x65C5, 1, rbyte()), (0x971D, 1, rbyte()), (0x65C0, 1, rbyte()),
                         (0x8954, 4, rf(0.0, 100.0, 799.0, 800.0, 801.0, 2400.0, -5.0))], k)
            run_checked(e, FN_VOLT, model_051558,
                        [(0x4130, 4, rf(0.0, 11.0, 11.49, 11.5, 11.51, 11.99, 12.0, 12.01, 14.2)),
                         (0x67EC, 2, _rng.choice((0, 1249, 1250, 1251, 0x8000, 0xFFFF))),
                         (0x6624, 4, rf(0.0, 300.0, 649.9, 650.0, 650.1, 800.0, 3000.0)),
                         (0x6354, 4, rf(-40.0, 20.0, 90.0)), (0x726C, 1, rbyte()),
                         (0x8982, 2, _rng.choice((0, 1, 1249, 1250, 1251, 0xFFFF))),
                         (0x8984, 2, _rng.choice((0, 1, 1249, 1250, 1251, 0xFFFF))),
                         (0x8986, 2, _rng.choice((0, 1, 37499, 37500, 37501, 0xFFFE, 0xFFFF))),
                         (0x8988, 2, _rng.choice((0, 1, 92, 93, 94, 95, 0xFFFF))),
                         (0x8973, 1, rbyte()), (0x8974, 1, rbyte()), (0x8990, 1, rbyte()),
                         (0x8950, 4, rf(0.0, 0.5, 0.9765625, 1.0, 300.0, 650.0)),
                         (0x8944, 4, rf(3.0)), (0x894C, 4, rf(4.0))], k)
            run_checked(e, FN_8948, model_0518FC,
                        [(0x65C6, 1, rbyte()), (0x65C7, 1, rbyte()), (0x65C8, 1, rbyte()), (0x65CE, 1, rbyte()),
                         (0x65C5, 1, rbyte(0, 0, 0, 1, 2)), (0x65C0, 1, rbyte(0, 0, 0, 1)),
                         (0x5BE7, 1, rbyte(0, 0, 0, 1)), (0x5BE3, 1, rbyte()), (0x65C3, 1, rbyte()),
                         (0x8974, 1, rbyte()), (0x8975, 1, rbyte()), (0x8948, 4, rf(7.0))], k)
            run_checked(e, FN_MAX, model_0513BA,
                        [(a, 4, rf(0.0, 0.0, 0.0, 650.0, 750.0, 800.0, 850.0, -1.0, 12800.0))
                         for a in (0x8940, 0x8930, 0x8938, 0x8968, 0x8944, 0x8950, 0x8954)] + [(0x893C, 4, rf(9.0))], k)
            run_checked(e, FN_8958, model_0516B0,
                        [(0x65C0, 1, rbyte(0, 0, 0, 1)), (0x5BE7, 1, rbyte(1, 1, 1, 0, 2)), (0x5BE3, 1, rbyte()),
                         (0x65C3, 1, rbyte()), (0x65C5, 1, rbyte(0, 0, 0, 1, 2)), (0x8958, 4, rf(1.0, 2.0))], k)
            run_checked(e, FN_FINAL, model_0517A0,
                        [(0x6350, 4, rf(-40.0, 20.0, 90.0)), (0x5E70, 4, rf(0.0, 0.0, 500.0, 900.0, 999.0, 1000.0, 1500.0, -3.0)),
                         (0x36BA, 1, _rng.choice((0x80, 0x80, 0x7B, 0x7C, 0x7D, 0x84, 0x8C, 0x8D, 0, 0xFF, _rng.randrange(256)))),
                         (0x36BC, 1, _rng.choice((0x80, 0x80, 0x7B, 0x7C, 0x7D, 0x84, 0x8C, 0x8D, 0, 0xFF, _rng.randrange(256)))),
                         (0x8F13, 1, _rng.randrange(256)), (0x5BE3, 1, rbyte()),
                         (0x8F24, 1, rbyte(0, 0, 0, 1, 2)), (0x8C44, 1, rbyte(0, 0, 0, 1, 2)),
                         (0x8F22, 1, _rng.choice((0, 0, 0x10, 0x10, 0xEF, 0xFF, 0x01))),
                         (0x8920, 4, rf(700.0, 800.0, 1234.5, 1700.0)), (0x893C, 4, rf(0.0, 650.0, 750.0, 800.0, 850.0)),
                         (0x8958, 4, rf(12800.0, 12800.0, 0.0, 760.0)), (0x8934, 4, rf(0.0, 0.0, 50.0)),
                         (0x8948, 4, rf(0.0, 0.0, 100.0)), (0x8960, 4, rf(1.0)), (0x895C, 4, rf(2.0)),
                         (0x8964, 4, rf(3.0))], k)
    for fn in (FN_8934, FN_8968, FN_8954, FN_VOLT, FN_8948, FN_MAX, FN_8958, FN_FINAL):
        print(f'   0x{fn:06X}: {CALLS[fn]} cases')
    # shipped-calibration consequences, asserted on the emulator
    e = E.Emu(ROM)
    for b5BE3, b65C3, b65C0, b5BE7, b5DB9 in [(a, b, c, d, f) for a in (0, 1) for b in (0, 1) for c in (0, 1)
                                              for d in (0, 1) for f in (0, 1)]:
        base = [(0x65C5, 1, 1), (0x5BE3, 1, b5BE3), (0x65C3, 1, b65C3), (0x65C0, 1, b65C0), (0x5BE7, 1, b5BE7),
                (0x5DB9, 1, b5DB9), (0x65C6, 1, 1), (0x65C7, 1, 0), (0x65C8, 1, 0), (0x65CE, 1, 0), (0x8974, 1, 1),
                (0x8958, 4, f2b(5.0)), (0x8948, 4, f2b(5.0)), (0x8934, 4, f2b(5.0)), (0x971D, 1, 0),
                (0x8954, 4, f2b(5.0))]
        run_checked(e, FN_8958, model_0516B0, base)
        run_checked(e, FN_8948, model_0518FC)
        run_checked(e, FN_8934, model_0518BE)
        run_checked(e, FN_8954, model_05149A)
        assert peek(e, 0x8958, 4) == f2b(12800.0) and peek(e, 0x8948, 4) == F0 and peek(e, 0x8934, 4) == F0
        assert b65C0 == 1 or peek(e, 0x8954, 4) == F0
    print('   with [65C5] == 1: [8958] = 12800, [8948] = 0, [8934] = 0 for every [5BE3]/[65C3]/[65C0]/[5BE7]/[5DB9] '
          '(asserted, 32 combinations); [8954] = cal 0x0D6504 = 0 when [65C0] == 0 and [971D] == 0')
    # adjust byte: -3200 + 25 * raw clamped to [-100, 300]
    for raw in range(256):
        for b5BE3 in (0, 1, 2):
            run_checked(e, FN_FINAL, model_0517A0,
                        [(0x36BA, 1, raw), (0x36BC, 1, 0x80), (0x5BE3, 1, b5BE3), (0x8F24, 1, 0), (0x8C44, 1, 0),
                         (0x8F22, 1, 0), (0x8920, 4, f2b(800.0)), (0x893C, 4, F0), (0x8958, 4, f2b(12800.0)),
                         (0x8934, 4, F0), (0x8948, 4, F0), (0x5E70, 4, F0), (0x6350, 4, f2b(90.0)), (0x8F13, 1, 0)])
            adj = b2f(peek(e, 0x8960, 4))
            want = max(-100.0, min(300.0, -3200.0 + 25.0 * raw)) if b5BE3 == 0 else 0.0
            assert adj == want and b2f(peek(e, 0x895C, 4)) == 800.0 + want, (raw, b5BE3, adj)
    print('   [8960] = clamp(-3200 + 25 * byte, -100, 300): byte [36BA] when [5BE3] == 0, byte [36BC] otherwise; '
          '0x80 -> 0; all 256 values asserted; [895C] moves by exactly that amount')
    for raw in (0, 1, 28, 32, 40, 255):
        run_checked(e, FN_FINAL, model_0517A0, [(0x8F24, 1, 1), (0x8F22, 1, 0x10), (0x8F13, 1, raw)])
        assert b2f(peek(e, 0x895C, 4)) == 25.0 * raw
        run_checked(e, FN_FINAL, model_0517A0, [(0x8F24, 1, 1), (0x8F22, 1, 0xEF), (0x8F13, 1, raw), (0x8C44, 1, 1)])
        assert b2f(peek(e, 0x895C, 4)) == 1000.0
    print('   override 1: [8F24] == 1 and bit 4 of [8F22] -> [895C] = 25 * byte [8F13]; override 2: [8C44] == 1 -> '
          '0x0AEC38(ECT) = 1000 (asserted)')


# =================================================================== 9. the whole chain, pass by pass
CHAIN_IN = {
    # byte inputs of the chain (address: default)
    0x5BE3: 0, 0x65C6: 0, 0x65C7: 0, 0x65C8: 0, 0x8E0A: 0, 0x8E0B: 0, 0x65C5: 1, 0x8A74: 0, 0x85D7: 1, 0x65C0: 0,
    0x65F6: 0, 0x726C: 0, 0x65C3: 0, 0x8A9D: 0, 0x65CE: 0, 0x69E4: 0, 0x8C44: 0, 0x971D: 0, 0x5DB9: 0, 0x5BE7: 0,
    0x9124: 0, 0x9125: 0, 0x36E8: 0, 0x36BA: 0x80, 0x36BC: 0x80, 0x8F13: 0, 0x8F24: 0, 0x8F22: 0,
}


def kernel_init(e):
    """RAM 0xFFFF4000..0xFFFFBF9F is zero at every reset (corrections item 117); then the init stubs"""
    for a in range(0x4000, 0xBFA0):
        e.ram[a] = 0
    for fn in (0x050A24, 0x050A48, 0x050DCC):
        assert e.call(fn) == 'return'


def check_init():
    print('== 9. init stubs 0x050A24 / 0x050A48 / 0x050DCC / 0x055588 / 0x01DA98 (all on the [8EDC] == 0 path of '
          '0x047C40: bytes 047C66-047C6E, not emulated)')
    e = E.Emu(ROM)
    poke(e, 0x65C0, 1, 1)
    for fn, want in ((0x050A24, {0x8906: 0xFF, 0x8907: 0xFF, 0x8908: 0xFF, 0x8909: 0xFF, 0x890B: 1}),
                     (0x050A48, {0x8912: 0x00, 0x8913: 0x08, 0x891A: 0xFF, 0x891B: 0xFF, 0x8916: 0xFF, 0x8917: 0xFF,
                                 0x8918: 0xFF, 0x8919: 0xFF}),
                     (0x050DCC, {0x897C: 0xFF, 0x897D: 0xFF, 0x8986: 0xFF, 0x8987: 0xFF, 0x8970: 1, 0x8971: 1,
                                 0x897E: 0xFF, 0x897F: 0xFF}),
                     (0x055588, {0x8C42: 1, 0x8C4C: 1, 0x8C4D: 1, 0x8C4E: 1, 0x8C4F: 1}),
                     (0x01DA98, {0x6250: ROM[0x0C3078], 0x6251: ROM[0x0C3079], 0x6252: 1, 0x6253: 1, 0x6254: 1, 0x6255: 1,
                                 0x6259: 1})):
        e.writes.clear()
        assert e.call(fn) == 'return'
        assert dict(e.writes) == {u(a): v for a, v in want.items()}, (hex(fn), e.writes)
        print(f'   0x{fn:06X}: ' + ', '.join(f'[{a:04X}]={v:02X}' for a, v in sorted(want.items())))


def chain_pass(e, changes=()):
    return run_checked(e, FN_TOP, model_050DE2, changes, 'chain')


def check_chain():
    print('== 10. 0x050DE2 (all nine callees in order), pass by pass from a kernel start')
    for k in ('stock', '20.19c'):
        rom = ROMS[k]
        e = E.Emu(rom)
        kernel_init(e)
        p = [(a, 1, v) for a, v in CHAIN_IN.items()]
        p += [(0x67EC, 2, 0), (0x6350, 4, f2b(20.0)), (0x6354, 4, f2b(20.0)), (0x65FC, 4, F0),
              (0x4130, 4, f2b(14.0)), (0x6624, 4, F0), (0x9164, 4, F0), (0x9168, 4, F0), (0x5E70, 4, F0),
              (0x69E4, 1, 1), (0x726C, 1, 1)]
        chain_pass(e, p)
        log = []

        def show(tag):
            s = (f'{tag:<46s} [8970]={peek(e, 0x8970, 1)} [892C]={b2f(peek(e, 0x892C, 4)):7.1f} '
                 f'[8920]={b2f(peek(e, 0x8920, 4)):7.1f} [893C]={b2f(peek(e, 0x893C, 4)):6.1f} '
                 f'[8950]={b2f(peek(e, 0x8950, 4)):6.1f} [895C]={b2f(peek(e, 0x895C, 4)):7.1f}')
            log.append(s)
            print('   ' + s)

        show(f'{k}: pass 1, cranking, 20 C')
        assert peek(e, 0x8970, 1) == 1 and b2f(peek(e, 0x8950, 4)) == 650.0
        a20 = b2f(lookup(rom, D_A, f2b(20.0)))
        assert b2f(peek(e, 0x895C, 4)) == a20 == 1500.0
        # engine fires: not cranking, rpm above 650, pass counter running
        w = 0
        chain_pass(e, [(0x726C, 1, 0), (0x6624, 4, f2b(1500.0))])
        for i in range(93):
            w += 1
            chain_pass(e, [(0x67EC, 2, w)])
        assert b2f(peek(e, 0x8950, 4)) == 650.0 - 0.9765625, b2f(peek(e, 0x8950, 4))
        show('after 94 running passes ([8950] starts to decay)')
        for i in range(700):
            w += 1
            chain_pass(e, [(0x67EC, 2, w)])
        assert b2f(peek(e, 0x8950, 4)) == 0.0
        show(f'[67EC]={w}: still state 1 (not driven, cold)')
        assert peek(e, 0x8970, 1) == 1
        # warm-up without driving: still table A until the flag [69E4] clears AND ECT has reached 70
        for ect in (40.0, 60.0, 69.0):
            w += 1
            chain_pass(e, [(0x67EC, 2, w), (0x6350, 4, f2b(ect))])
            assert peek(e, 0x8970, 1) == 1
            assert peek(e, 0x895C, 4) == lookup(rom, D_A, f2b(ect))
        show('warming, not driven: table A')
        w += 1
        chain_pass(e, [(0x67EC, 2, w), (0x6350, 4, f2b(71.0))])
        assert peek(e, 0x8996, 1) == 1 and peek(e, 0x8970, 1) == 1      # [69E4] still 1
        w += 1
        chain_pass(e, [(0x67EC, 2, w), (0x69E4, 1, 0)])
        show('ECT 71, [69E4] cleared, pedal released: state 7')
        assert peek(e, 0x8970, 1) == 7
        for i in range(20):
            w += 1
            chain_pass(e, [(0x67EC, 2, w)])
        show('20 passes later')
        assert peek(e, 0x8970, 1) == 4
        assert peek(e, 0x895C, 4) == lookup(rom, D_C, f2b(71.0))
        # [5BE3] request: floor 750 and the second adjust byte
        w += 1
        chain_pass(e, [(0x67EC, 2, w), (0x5BE3, 1, 1), (0x36BC, 1, 0x82)])
        show('[5BE3]=1, [36BC]=0x82 (+50)')
        base = b2f(lookup(rom, D_C, f2b(71.0)))
        assert b2f(peek(e, 0x8940, 4)) == 750.0 and b2f(peek(e, 0x8960, 4)) == 50.0
        assert b2f(peek(e, 0x895C, 4)) == max(base, 750.0) + 50.0
        # low battery: [8973] after 1250 + 1 consecutive low passes -> floor 800
        w = 2000
        chain_pass(e, [(0x67EC, 2, w), (0x5BE3, 1, 0), (0x4130, 4, f2b(11.9))])
        assert b2f(peek(e, 0x8944, 4)) == 0.0
        for i in range(1250):
            chain_pass(e)
        assert peek(e, 0x8973, 1) == 1 and b2f(peek(e, 0x8944, 4)) == 800.0 and peek(e, 0x8974, 1) == 0
        show('battery 11.9 V for 1251 passes: [8973]=1, [8944]=800')
        assert b2f(peek(e, 0x895C, 4)) == max(base, 800.0)
        chain_pass(e, [(0x4130, 4, f2b(14.0))])
        assert peek(e, 0x8973, 1) == 0 and b2f(peek(e, 0x8944, 4)) == 800.0 and peek(e, 0x8986, 2) == 1
        for i in range(50):
            chain_pass(e)
        assert b2f(peek(e, 0x8944, 4)) == 800.0 and peek(e, 0x8986, 2) == 51
        chain_pass(e, [(0x8986, 2, 37498)])           # skip ahead: the counter is poked, not run
        chain_pass(e)
        assert b2f(peek(e, 0x8944, 4)) == 800.0 and peek(e, 0x8986, 2) == 37500
        chain_pass(e)
        assert b2f(peek(e, 0x8944, 4)) == 0.0 and peek(e, 0x8986, 2) == 37501
        show('voltage back: [8944] holds 800 until [8986] > 37500')
    print(f'   0x050DE2: {CALLS[FN_TOP]} chained passes, every pass equal to the nine models applied in order')

    # random walk on the chain: 3000 passes with inputs flipping
    e = E.Emu(ROM)
    kernel_init(e)
    p = [(a, 1, v) for a, v in CHAIN_IN.items()]
    p += [(0x67EC, 2, 0), (0x6350, 4, f2b(20.0)), (0x6354, 4, f2b(20.0)), (0x65FC, 4, F0), (0x4130, 4, f2b(14.0)),
          (0x6624, 4, f2b(900.0)), (0x9164, 4, F0), (0x9168, 4, F0), (0x5E70, 4, F0)]
    chain_pass(e, p)
    w = 0
    lo = hi = None
    for i in range(3000):
        ch = []
        w = min(w + _rng.choice((1, 1, 1, 40)), 0xFFFF)
        ch.append((0x67EC, 2, w))
        if _rng.random() < 0.05:
            a = _rng.choice(tuple(CHAIN_IN))
            if a in (0x36BA, 0x36BC):
                ch.append((a, 1, _rng.choice((0x80, 0x7C, 0x84, 0x8C, 0x90))))
            elif a == 0x8F22:
                ch.append((a, 1, _rng.choice((0, 0x10))))
            elif a == 0x8F13:
                ch.append((a, 1, _rng.randrange(256)))
            else:
                ch.append((a, 1, _rng.choice((0, 1))))
        if _rng.random() < 0.05:
            ch.append((0x6350, 4, rf(-20.0, 20.0, 50.0, 65.0, 72.0, 90.0, 105.0)))
        if _rng.random() < 0.03:
            ch.append((0x65FC, 4, rf(0.0, 3.0, 5.0, 60.0)))
        if _rng.random() < 0.03:
            ch.append((0x4130, 4, rf(11.0, 11.8, 12.5, 14.0)))
        if _rng.random() < 0.03:
            ch.append((0x6624, 4, rf(0.0, 500.0, 700.0, 2500.0)))
        if _rng.random() < 0.02:
            ch.append((_rng.choice((0x9164, 0x9168)), 4, rf(0.0, 15.0, 25.0, 50.0)))
        if _rng.random() < 0.01:
            ch.append((0x5E70, 4, rf(0.0, 900.0, 1200.0)))
        chain_pass(e, ch)
        v = b2f(peek(e, 0x895C, 4))
        lo = v if lo is None else min(lo, v)
        hi = v if hi is None else max(hi, v)
    print(f'   random walk: 3000 more passes with inputs flipping; [895C] ranged {lo:.1f} .. {hi:.1f}')


def check_65C0():
    """with the shipped flag, byte [65C0] does not reach [895C]: two chains from a kernel start, same inputs
    except [65C0]"""
    print('== 10b. byte [65C0] and the target, flag [65C5] == 1')
    ea, eb = E.Emu(ROMS['stock']), E.Emu(ROMS['stock'])
    for e in (ea, eb):
        kernel_init(e)
    p = [(a, 1, v) for a, v in CHAIN_IN.items()]
    p += [(0x67EC, 2, 0), (0x6350, 4, f2b(20.0)), (0x6354, 4, f2b(20.0)), (0x65FC, 4, F0), (0x4130, 4, f2b(14.0)),
          (0x6624, 4, f2b(900.0)), (0x9164, 4, F0), (0x9168, 4, F0), (0x5E70, 4, F0), (0x69E4, 1, 1)]
    chain_pass(ea, p)
    chain_pass(eb, p)
    w = 0
    diff94 = 0
    for i in range(900):
        w = min(w + _rng.choice((1, 1, 40)), 0xFFFF)
        ch = [(0x67EC, 2, w)]
        if _rng.random() < 0.08:
            a = _rng.choice((0x5BE3, 0x65C6, 0x8E0A, 0x8A74, 0x85D7, 0x69E4, 0x65F6, 0x65C3, 0x8A9D, 0x971D, 0x726C,
                             0x5BE7, 0x5DB9))
            ch.append((a, 1, _rng.choice((0, 1))))
        if _rng.random() < 0.05:
            ch.append((0x6350, 4, rf(-20.0, 20.0, 50.0, 65.0, 72.0, 90.0)))
        if _rng.random() < 0.05:
            ch.append((0x65FC, 4, rf(0.0, 5.0, 60.0)))
        chain_pass(ea, ch + [(0x65C0, 1, 0)])
        chain_pass(eb, ch + [(0x65C0, 1, _rng.choice((0, 1, 1, 2)))])
        for a, n in ((0x895C, 4), (0x8964, 4), (0x8920, 4), (0x893C, 4), (0x8970, 1), (0x8971, 1), (0x8958, 4),
                     (0x8948, 4), (0x8934, 4), (0x8954, 4)):
            assert peek(ea, a, n) == peek(eb, a, n), (i, hex(a))
        diff94 += peek(ea, 0x8994, 1) != peek(eb, 0x8994, 1)
    assert diff94 > 100
    print(f'   900 passes of two chains (stock bin) that differ only in byte [65C0] (0 against random 0 / 1 / 2): '
          f'[895C] [8964] [8920] [893C] [8970] [8971] [8958] [8948] [8934] [8954] equal on every pass; only the '
          f'memory byte [8994] differs ({diff94} passes)')


def check_formula():
    """the closed form of the final target for the shipped flag, asserted over random states of the chain"""
    print('== 11. closed form of [895C] for [65C5] == 1 (shipped), no override')
    n = 0
    for k in ('20.19c', 'stock'):
        rom = ROMS[k]
        e = E.Emu(rom)
        for _ in range(800):
            p = rand_main(rom)
            p = [x for x in p if x[0] not in (0x65C5, 0x8C44)] + [(0x65C5, 1, 1), (0x8C44, 1, 0)]
            p += [(0x5DB9, 1, rbyte()), (0x5BE7, 1, rbyte()), (0x9124, 1, rbyte()), (0x9125, 1, rbyte()),
                  (0x36E8, 1, rbyte()), (0x36BA, 1, _rng.choice((0x80, 0x7C, 0x84, 0x90))),
                  (0x36BC, 1, _rng.choice((0x80, 0x7E, 0x88))), (0x8F24, 1, 0), (0x8F22, 1, 0), (0x8F13, 1, 3),
                  (0x4130, 4, rf(11.0, 11.9, 14.0)), (0x6624, 4, rf(0.0, 600.0, 900.0)),
                  (0x9164, 4, rf(0.0, 15.0, 30.0)), (0x9168, 4, rf(0.0, 15.0, 30.0)),
                  (0x5E70, 4, rf(0.0, 0.0, 900.0, 1500.0)),
                  (0x898C, 2, _rng.choice((0, 374, 375, 0xFFFF))), (0x8993, 1, rbyte()),
                  (0x8982, 2, _rng.choice((0, 1250, 0xFFFF))), (0x8984, 2, _rng.choice((0, 1250))),
                  (0x8986, 2, _rng.choice((0, 37500, 37501, 0xFFFF))), (0x8988, 2, _rng.choice((0, 93, 94))),
                  (0x8973, 1, rbyte(0, 1)), (0x8974, 1, rbyte(0, 1)), (0x8990, 1, rbyte(0, 1)),
                  (0x8950, 4, rf(0.0, 300.0, 650.0)), (0x8954, 4, rf(0.0, 0.0, 500.0, 2000.0)),
                  (0x8958, 4, rf(0.0, 12800.0))]
            chain_pass(e, p)
            g = lambda a: b2f(peek(e, a, 4))      # noqa: E731
            floor = max(g(0x8940), g(0x8930), g(0x8938), g(0x8968), g(0x8944), g(0x8950), g(0x8954))
            assert g(0x893C) == floor
            assert g(0x8958) == 12800.0 and g(0x8948) == 0.0 and g(0x8934) == 0.0
            raw = peek(e, 0x36BA, 1) if peek(e, 0x5BE3, 1) == 0 else peek(e, 0x36BC, 1)
            adj = max(-100.0, min(300.0, -3200.0 + 25.0 * raw))
            base = b2f(fadd(f2b(max(g(0x8920), floor)), f2b(adj)))      # the one inexact step: one fadd
            want = max(base, min(g(0x5E70), 1000.0))
            assert g(0x895C) == want == g(0x8964), (g(0x895C), want)
            assert abs(want - max(max(g(0x8920), floor) + adj, min(g(0x5E70), 1000.0))) < 1e-3
            n += 1
    print(f'   [895C] = max( max([8920], [893C]) + adj, min([5E70], 1000) ), [893C] = max of the seven floors, '
          f'adj = clamp(25 * byte - 3200, -100, 300): {n} random chain states (bit-exact with the fadd '
          f'truncated; within 0.001 rpm of the real-number formula)')


# =================================================================== 12. 0x050A5A
A5A_IN8 = (0x7C9D, 0x6254, 0x85D7, 0x65F6, 0x65D0, 0x65C0, 0x65C5, 0x9742, 0x9707, 0x9704, 0x726C, 0x8E98)


def rand_a5a():
    r = _rng
    p = [(a, 1, rbyte()) for a in A5A_IN8]
    p += [(0x9742, 1, r.choice((0, 0, 0, 0, 1))), (0x9707, 1, r.choice((0, 0, 0, 0, 1))),
          (0x9704, 1, r.choice((0, 0, 0, 0, 0x80))), (0x8E98, 1, r.choice((0, 0, 0, 1, 0x80))),
          (0x726C, 1, r.choice((0, 0, 0, 1))), (0x65F6, 1, r.choice((0, 0, 0, 1))),
          (0x6254, 1, r.choice((1, 1, 1, 0, 2)))]
    idle = r.choice((700.0, 800.0, 1500.0))
    p += [(0x895C, 4, f2b(idle)),
          (0x6624, 4, f2b(idle + r.choice((-50.0, -0.5, 0.0, 0.5, 1.0, 1.5, 699.0, 700.0, 701.0, 2000.0)))),
          (0x890C, 4, f2b(idle + r.choice((-50.0, 0.0, 699.0, 700.0, 701.0, 2000.0)))),
          (0x8B60, 4, rf(0.0, 99.0, 100.0, 100.5, 300.0)), (0x8AE4, 4, rf(0.0, 0.24, 0.25, 0.26, 5.0)),
          (0x67EC, 2, r.choice((0, 255, 256, 257, 0x8000, 0xFFFF))),
          (0x8916, 2, r.choice((0, 16, 17, 18, 19, 0xFFFE, 0xFFFF))),
          (0x8918, 2, r.choice((0, 16, 17, 18, 19, 0xFFFF))),
          (0x891A, 2, r.choice((0, 6, 7, 8, 9, 0xFFFF))),
          (0x8912, 2, r.choice((0, 1, 2, 3, 7, 8, 9, 0x8000, 0xFFFF)))]
    p += [(a, 1, rbyte()) for a in (0x8910, 0x8911, 0x8914, 0x891C, 0x891D, 0x891E, 0x891F)]
    return p


def check_a5a():
    print('== 12. 0x050A5A (writer of byte [8910]) against the model')
    n = 0
    for k, count in (('20.19c', 6000), ('stock', 1000)):
        e = E.Emu(ROMS[k])
        for _ in range(count):
            run_checked(e, FN_8910, model_050A5A, rand_a5a(), k)
            n += 1
    print(f'   {n} random cases: write set, values, read set, callee-saved registers all equal')
    # (1) straight after a reset: the init stub 0x050A48 leaves [8916] = 0xFFFF and the count saturates, so with
    #     [6254] == 1 from the FIRST pass the test [8916] >= 18 is true at once and trigger (a) ([8916] == 18)
    #     never fires: [8910] is written on the first clock reload, pass 8.  No 18-pass dwell.
    base = [(a, 1, 0) for a in A5A_IN8] + [(0x65C5, 1, 1), (0x6254, 1, 1), (0x895C, 4, f2b(800.0)),
                                              (0x6624, 4, f2b(2500.0)), (0x8B60, 4, F0), (0x67EC, 2, 0)]
    e = E.Emu(ROM)
    kernel_init(e)
    first = None
    for i in range(1, 40):
        run_checked(e, FN_8910, model_050A5A, base if i == 1 else (), 'reset')
        assert peek(e, 0x8916, 2) == 0xFFFF and peek(e, 0x8914, 1) == 0
        assert peek(e, 0x8912, 2) == (8 - i % 8)
        if first is None and peek(e, 0x8910, 1) == 1:
            first = i
    assert first == 8, first
    print(f'   after a reset (RAM zero + init stubs), [6254] = 1 on every pass, [8AE4] = 0: [8916] stays 0xFFFF, no '
          f'trigger fires, [8910] first 1 on pass {first} = the first reload of the 8-pass clock (no 18-pass dwell)')
    # the same with the [8AE4] permission refused and no other permission: [8910] stays 0
    e = E.Emu(ROM)
    kernel_init(e)
    for i in range(1, 40):
        run_checked(e, FN_8910, model_050A5A, base + [(0x8AE4, 4, f2b(1.0))] if i == 1 else (), 'reset')
        assert peek(e, 0x8910, 1) == 0
    print('   the same with [8AE4] = 1.0 (>= 0.25) and none of [8911] / [891E] / [891F]: [8910] stays 0 (asserted)')
    # (2) once [6254] has been 0 on a pass the count restarts from 0 and the dwell applies: [8910] becomes 1 on
    #     the 18th consecutive pass with [6254] == 1, which is also trigger (a)
    e = E.Emu(ROM)
    kernel_init(e)
    p = [(a, 1, 0) for a in A5A_IN8] + [(0x65C5, 1, 1), (0x6254, 1, 0), (0x895C, 4, f2b(800.0)),
                                           (0x6624, 4, f2b(2500.0)), (0x8B60, 4, F0), (0x8AE4, 4, f2b(1.0)),
                                           (0x67EC, 2, 2000)]
    run_checked(e, FN_8910, model_050A5A, p, 'seq')               # the pass with [6254] == 0
    assert peek(e, 0x891F, 1) == 1 and peek(e, 0x8910, 1) == 0 and peek(e, 0x8916, 2) == 0
    first = None
    for i in range(1, 60):
        run_checked(e, FN_8910, model_050A5A, [(0x6254, 1, 1)] if i == 1 else (), 'seq')
        if first is None and peek(e, 0x8910, 1) == 1:
            first = i
            assert peek(e, 0x8916, 2) == 18 and peek(e, 0x8914, 1) == 1
    assert first == 18, first
    print(f'   after one pass with [6254] == 0 (which also sets [891F]): [8910] first 1 on consecutive [6254] == 1 '
          f'pass {first} (= cal 0x0D6214 = 18; [8916] == 18 is trigger (a))')
    # [7C9D] = 1 does not set [8910] and does not clear it
    for v in (1, 0, 1, 1, 0):
        for i in range(20):
            run_checked(e, FN_8910, model_050A5A, [(0x7C9D, 1, v)], 'seq')
            assert peek(e, 0x8910, 1) == 1
    run_checked(e, FN_8910, model_050A5A, [(0x6254, 1, 0), (0x7C9D, 1, 1)], 'seq')
    for i in range(20):
        run_checked(e, FN_8910, model_050A5A, (), 'seq')
    assert peek(e, 0x8910, 1) == 0
    print('   [8910] stays 1 through any [7C9D] pattern while [6254] == 1, and is 0 with [7C9D] == 1 once '
          '[6254] == 0: it is not a copy of [7C9D] (asserted)')
    # the sampling period: let every trigger pass, then watch the counter free-run
    run_checked(e, FN_8910, model_050A5A, [(0x6254, 1, 1), (0x7C9D, 1, 0), (0x6624, 4, f2b(2500.0)),
                                           (0x890C, 4, f2b(2500.0))], 'seq')
    for i in range(48):
        run_checked(e, FN_8910, model_050A5A, (), 'seq')
    seq = []
    for i in range(40):
        run_checked(e, FN_8910, model_050A5A, (), 'seq')
        assert peek(e, 0x8914, 1) == 0
        seq.append(peek(e, 0x8912, 2))
    per = [i for i, v in enumerate(seq) if v == 8]
    assert len(per) == 5 and all(b - a == 8 for a, b in zip(per, per[1:])), per
    assert set(seq) == set(range(1, 9))
    print(f'   [8912] free-runs 8, 7, ... 1, 8 (cal 0x0D6218 = 8) between triggers: {seq[:18]}')


# =================================================================== 13. input writers
def check_writers():
    print('== 13. writers of the inputs')
    e = E.Emu(ROM)
    for _ in range(3000):
        run_checked(e, FN_897E, model_051A50,
                    [(0x4130, 4, rf(0.0, 12.0, 12.5, 12.507, 12.508, 12.509, 12.6, 14.0)), (0x5BE3, 1, rbyte()),
                     (0x897E, 2, _rng.choice((0, 1, 3515, 3516, 0xFFFE, 0xFFFF))),
                     (0x898A, 2, _rng.choice((0, 4, 5, 6, 0xFFFF))), (0x8991, 1, rbyte()), (0x8992, 1, rbyte())])
    thr = b2f(fsub(0x414CCCCC, struct.unpack_from('>I', ROM, 0x0D64E4)[0]))
    nq = cal_w(ROM, 0x0D6222)
    print(f'   0x051A50 ([897E]): 3000 random cases against the model')
    # explicit sequence from a reset: calls 1..5 raise [898A] to 5 with [8991] still 0; the 6th consecutive
    # qualifying call finds [898A] >= 5 on entry, sets [8991] = 1 and restarts [897E] at 1
    e2 = E.Emu(ROM)
    kernel_init(e2)
    hist = []
    for i in range(1, 10):
        run_checked(e2, FN_897E, model_051A50, [(0x4130, 4, f2b(12.0)), (0x5BE3, 1, 1)] if i == 1 else (), 'seq')
        hist.append((peek(e2, 0x898A, 2), peek(e2, 0x8991, 1), peek(e2, 0x897E, 2)))
    assert hist[:nq] == [(i, 0, 0xFFFF) for i in range(1, nq + 1)], hist
    assert hist[nq:] == [(nq, 1, i) for i in range(1, 10 - nq)], hist
    # a break on the 6th call restarts the count; [5BE3] = 2 never qualifies
    e2 = E.Emu(ROM)
    kernel_init(e2)
    poke(e2, 0x5BE3, 1, 1)
    out = []
    for v in [12.0] * nq + [14.0] + [12.0] * (nq + 2):
        run_checked(e2, FN_897E, model_051A50, [(0x4130, 4, f2b(v))], 'seq')
        out.append((peek(e2, 0x898A, 2), peek(e2, 0x8991, 1), peek(e2, 0x897E, 2)))
    assert [o[1] for o in out] == [0] * (2 * nq + 1) + [1, 1] and out[-2][2] == 1 and out[-1][2] == 2, out
    e2 = E.Emu(ROM)
    kernel_init(e2)
    for i in range(12):
        run_checked(e2, FN_897E, model_051A50, [(0x4130, 4, f2b(12.0)), (0x5BE3, 1, 2)], 'seq')
        assert peek(e2, 0x8991, 1) == 0 and peek(e2, 0x898A, 2) == 0 and peek(e2, 0x897E, 2) == 0xFFFF
    print(f'      low = ([4130] < 12.8 - cal 0x0D64E4 = {thr:.3f} and [5BE3] == 1).  From a reset, calls 1..{nq} with '
          f'low raise [898A] to {nq} and leave [8991] = 0; the {nq + 1}th consecutive low call sets [8991] = 1 and '
          f'[897E] = 1; [897E] then counts on, also after low ends (asserted).  One call without low restarts the '
          f'{nq + 1}; [5BE3] = 2 never qualifies')
    for _ in range(3000):
        run_checked(e, 0x04FBE0, model_04FBE0,
                    [(0x8584, 4, rf(0.0, 0.0005, 0.001, 0.0011, 0.1, 0.2519, 0.252, 0.2521, 5.0, 60.0)),
                     (0x65CA, 1, rbyte()), (0x8731, 1, rbyte()), (0x85D4, 2, _rng.choice((0, 1, 2, 3, 4, 0xFFFF))),
                     (0x85D7, 1, rbyte())])
    print('   0x04FBE0 ([85D7]): 3000 random cases against the model')
    # explicit sequence: ONE pass below lo latches [8731]; [85D7] follows on the 3rd pass of that hold although
    # [8584] was back above lo; the hold ends only at hi
    e2 = E.Emu(ROM)
    kernel_init(e2)
    got = []
    for x in (0.5, 0.0005, 0.1, 0.1, 0.1, 0.2519, 0.252, 0.1):
        run_checked(e2, 0x04FBE0, model_04FBE0, [(0x8584, 4, f2b(x))], 'seq')
        got.append((peek(e2, 0x8731, 1), peek(e2, 0x85D4, 2), peek(e2, 0x85D7, 1)))
    assert got == [(0, 0, 0), (1, 1, 0), (1, 2, 0), (1, 3, 1), (1, 4, 1), (1, 5, 1), (0, 0, 0), (0, 0, 0)], got
    print(f'      [8731] latches 1 on any pass with [8584] < {cal_f(ROM, 0x0C3444):.3f} and holds until [8584] >= '
          f'{cal_f(ROM, 0x0C344C):.3f}; [85D7] = 1 from the {cal_w(ROM, 0x0C30B0)}rd consecutive pass with [8731] == 1.  '
          f'Sequence 0.5, 0.0005, 0.1, 0.1, 0.1, 0.2519, 0.252, 0.1 -> [85D7] = 0 0 0 1 1 1 0 0 (asserted): one '
          f'pass below the low threshold is enough')
    for _ in range(2000):
        run_checked(e, 0x026650, model_026650,
                    [(0x6354, 4, rf(-40.0, 0.0, 20.0, 50.0, 90.0)),
                     (0x6350, 4, rf(20.0, 59.9, 60.0, 60.1, 69.9, 70.0, 70.1, 90.0)),
                     (0x63D4, 4, rf(0.0, 209.0, 210.0, 500.0, 1239.0, 1240.0, 1241.0, 5000.0)),
                     (0x69E4, 1, rbyte()), (0x69E5, 1, rbyte())])
    t = DT.read_table(ROM, 0x0AAF48)
    print(f'   0x026650 ([69E4]): 2000 cases. byte [69E4] := 0 when [6350] > {cal_f(ROM, 0x0C34C8):.0f} or '
          f'[63D4] >= 0x0AAF48([6354]) ({min(t["values"]):.0f}..{max(t["values"]):.0f}); it is only ever set by '
          f'0x026634 (init)')
    for a in range(256):
        for b in (0, 1, 2, 0xFF):
            run_checked(e, 0x055896, model_055896, [(0x8C41, 1, a), (0x8C42, 1, b), (0x8C44, 1, 0x55)])
    print('   0x055896 ([8C44]): [8C44] = 1 if [8C41] == 1 or [8C42] == 0, else 0 (1024 cases)')
    for k in ('20.19c', 'stock'):
        e2 = E.Emu(ROMS[k])
        for _ in range(1500):
            run_checked(e2, 0x055568, model_055568,
                        [(0x6624, 4, rf(500.0, 999.0, 1000.0, 1001.0, 2500.0)), (0x65FC, 4, rf(0.0, 1.9, 2.0, 3.9, 4.0, 14.9, 15.0, 40.0)),
                         (0x6350, 4, rf(-10.0, 54.9, 55.0, 59.9, 60.0, 90.0)), (0x65C0, 1, rbyte(0, 0, 0, 1)),
                         (0x85D7, 1, rbyte(1, 1, 1, 0, 2)), (0x65C5, 1, rbyte(0, 0, 0, 1, 2)),
                         (0x9704, 1, rbyte(0, 0, 0, 0, 1)), (0x971C, 1, rbyte(0, 0, 0, 0, 1)),
                         (0x9705, 1, rbyte(0, 0, 0, 0, 1)), (0x8C40, 1, rbyte()), (0x8C41, 1, rbyte()),
                         (0x8C42, 1, rbyte()), (0x8C4D, 1, rbyte()), (0x8C4E, 1, rbyte()), (0x8C48, 4, rf(1.0)),
                         (0x8C44, 1, 0x55)], k)
            run_checked(e2, 0x055856, model_055856,
                        [(0x8C20, 4, rf(0.0, 1.0, 1.004, 1.0046, 1.005, 2.0)), (0x8C24, 4, rf(1.0)),
                         (0x8C41, 1, rbyte()), (0x8C42, 1, rbyte()), (0x8C43, 1, rbyte())], k)
    print('   0x055568 (= 0x0555A0 then 0x055896) and 0x055856: 3000 cases each against the models')
    # shipped flag: [8C41] is never 1, so [8C42] (1 from the init stub 0x055588) is never cleared and [8C44] = 0
    e2 = E.Emu(ROM)
    kernel_init(e2)
    assert e2.call(0x055588) == 'return'
    assert peek(e2, 0x8C42, 1) == 1 and peek(e2, 0x8C4D, 1) == 1 and peek(e2, 0x8C4E, 1) == 1
    poke(e2, 0x65C5, 1, 1)
    for _ in range(3000):
        run_checked(e2, 0x055568, model_055568,
                    [(0x6624, 4, rf(500.0, 1000.0, 1001.0, 2500.0, 6000.0)), (0x65FC, 4, rf(0.0, 2.0, 4.0, 15.0, 40.0)),
                     (0x6350, 4, rf(-10.0, 54.9, 55.0, 60.0, 90.0)), (0x65C0, 1, rbyte(0, 0, 1)),
                     (0x85D7, 1, rbyte(1, 1, 0)), (0x9704, 1, rbyte(0, 0, 0, 1)), (0x971C, 1, rbyte(0, 0, 0, 1)),
                     (0x9705, 1, rbyte(0, 0, 0, 1))], 'flag1')
        assert peek(e2, 0x8C40, 1) == 0 and peek(e2, 0x8C41, 1) == 0 and peek(e2, 0x8C44, 1) == 0
        run_checked(e2, 0x055856, model_055856, [(0x8C20, 4, rf(0.0, 1.0, 2.0)), (0x8C24, 4, rf(0.0, 1.0, 2.0))], 'flag1')
        assert peek(e2, 0x8C42, 1) == 1
    print('   with byte [65C5] == 1 (shipped): from the init stub 0x055588 ([8C42] = 1) on, [8C40] = [8C41] = 0, '
          '[8C42] = 1 and [8C44] = 0 on every one of 3000 random passes -- the 0x0AEC38 override of 0x0517A0 is '
          'never taken')
    # without the init stub 0x055588 (the [8EDC] != 0 path of 0x047C40 skips it) [8C42] stays 0 and 0x055896
    # would give [8C44] = 1; the pass body that calls it is gated on the same byte, so this never runs on the car
    e2 = E.Emu(ROM)
    kernel_init(e2)
    poke(e2, 0x65C5, 1, 1)
    run_checked(e2, 0x055568, model_055568, [(0x6624, 4, f2b(800.0))], 'nostub')
    assert peek(e2, 0x8C42, 1) == 0 and peek(e2, 0x8C44, 1) == 1
    print('   0x055568 from RAM zero WITHOUT the init stub 0x055588: [8C42] = 0 -> [8C44] = 1 (asserted)')
    # [6254]: the per-pass writer 0x01DAAE against the model, then the start after a reset
    e2 = E.Emu(ROM)
    for _ in range(4000):
        ref = _rng.choice((0.0, 0.5, 1.0, 3.0))
        plate = ref + _rng.choice((-1.0, 0.0, 0.5, 0.96, 0.97, 0.98, 1.0, 1.09, 1.0921, 1.093, 1.1, 2.0, 50.0))
        p = [(0x62DC, 4, f2b(plate)), (0x8798, 4, f2b(ref)), (0x62A8, 1, rbyte(0, 0, 0, 1)),
             (0x62A9, 1, rbyte(0, 0, 0, 1)), (0x2170, 1, rbyte(0, 0, 0, 1)), (0x844E, 1, rbyte(0, 0, 1, 1, 2)),
             (0x972C, 1, rbyte(0, 0, 0, 0, 1)), (0x972D, 1, rbyte(0, 0, 0, 0, 0x80)),
             (0x6250, 2, _rng.choice((0, 1, 2, 3, 4, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF)))]
        p += [(a, 1, rbyte()) for a in (0x6252, 0x6253, 0x6254, 0x6255, 0x6256, 0x6257, 0x6258, 0x6259)]
        run_checked(e2, 0x01DAAE, model_01DAAE, p, '6254')
    print('   0x01DAAE ([6254]): 4000 random cases against the model (write set, values, read set)')
    # first run after the init stub 0x01DA98: [6254] stays 1 unless a code byte is set, or the trio is not
    # all zero with [844E] == 0 and the plate at or above [8798] + 0.97 + 0.1221
    for b2170, b844E, plate, code in itertools.product((0, 1), (0, 1), (0.0, 5.0), (0, 1)):
        e2 = E.Emu(ROM)
        kernel_init(e2)
        assert e2.call(0x01DA98) == 'return'
        run_checked(e2, 0x01DAAE, model_01DAAE, [(0x2170, 1, b2170), (0x844E, 1, b844E), (0x62DC, 4, f2b(plate)),
                                                 (0x972C, 1, code)], 'start')
        want = 0 if (code or (b2170 and b844E == 0 and plate == 5.0)) else 1
        assert peek(e2, 0x6254, 1) == want, (b2170, b844E, plate, code)
    print('      first run after the init stub 0x01DA98 ([6254] = 1, [6250] = 3): [6254] stays 1 unless byte [972C] '
          '/ [972D] != 0, or ([62A8] [62A9] [2170] not all 0 and [844E] == 0 and [62DC] >= [8798] + 1.0921) '
          '(16 cases asserted)')
    # the two writers in pass order (0x01DAAE at 049132 -> 01D3EE, 0x050A5A at 04951E) from a reset with every
    # input zero: [6254] == 1 on pass 1, so 0x050A5A never sees a zero count
    e2 = E.Emu(ROM)
    kernel_init(e2)
    assert e2.call(0x01DA98) == 'return'
    first = None
    for i in range(1, 60):
        run_checked(e2, 0x01DAAE, model_01DAAE, (), 'start')
        assert peek(e2, 0x6254, 1) == 1
        ch = [(0x65C5, 1, 1), (0x895C, 4, f2b(800.0)), (0x6624, 4, f2b(900.0))] if i == 1 else []
        ch.append((0x726C, 1, 1 if i <= 30 else 0))               # "cranking" byte for the first 30 passes
        run_checked(e2, FN_8910, model_050A5A, ch, 'start')
        assert peek(e2, 0x8916, 2) == 0xFFFF
        if i <= 30:
            assert peek(e2, 0x8910, 1) == 0
        elif first is None and peek(e2, 0x8910, 1) == 1:
            first = i
    assert first == 32, first
    print(f'      reset, 0x01DAAE then 0x050A5A each pass, inputs zero, [726C] = 1 for 30 passes: [8910] = 0 while '
          f'[726C] == 1 and 1 on pass {first}, the first clock reload after it clears (no 18-pass dwell)')
    # [6354]: latched copy of [4144]
    e2 = E.Emu(ROM)
    poke(e2, 0x4144, 4, f2b(23.5))
    poke(e2, 0x65F6, 1, 1)
    e2.writes.clear()
    assert e2.call(0x01F870) == 'return'
    assert [peek(e2, a, 4) for a in (0x635C, 0x6358, 0x6354, 0x6350)] == [f2b(23.5)] * 4 and peek(e2, 0x6363, 1) == 1
    n = 0
    for _ in range(600):
        v, old6354 = _rng.choice((-20.0, 15.0, 88.0)), f2b(_rng.choice((1.0, 2.0)))
        b65C2, b6360, b9705, b72A1 = rbyte(0, 1, 1), rbyte(0, 0, 1), rbyte(0, 0, 0, 1), rbyte(0, 3)
        for a, nb, val in ((0x4144, 4, f2b(v)), (0x6354, 4, old6354), (0x65C2, 1, b65C2), (0x6360, 1, b6360),
                           (0x9705, 1, b9705), (0x72A1, 1, b72A1), (0x65F6, 1, rbyte()), (0x65BD, 1, rbyte()),
                           (0x61F4, 1, rbyte()), (0x65C0, 1, rbyte()), (0x6362, 1, 0), (0x6361, 1, rbyte())):
            poke(e2, a, nb, val)
        assert e2.call(0x01F6E0) == 'return'
        if b65C2 == 1 and b6360 == 0:
            want = f2b(70.0) if b9705 else f2b(v)
        else:
            want = old6354
        assert peek(e2, 0x6354, 4) == want and peek(e2, 0x6360, 1) == b65C2
        n += 1
    print(f'   [6354]: 0x01F870 (init) copies [4144] into [635C] [6358] [6354] [6350]; 0x01F6E0 reloads [6354] from '
          f'[4144] (70.0 when byte [9705] != 0) only on a 0 -> 1 step of byte [65C2] ({n} cases)')
    # [8E0A] / [8E0B] from [8E09]
    e2 = E.Emu(ROM)
    for a in (0x00317C, 0x003190, 0x00E6E4, 0x0BE81C, 0x0BE82C):
        e2.stub(a, r0=0)
    for b in range(256):
        poke(e2, 0x8E09, 1, b)
        assert e2.call(0x058FDE) == 'return'
        assert peek(e2, 0x8E0A, 1) == (1 if b else 0) and peek(e2, 0x8E0B, 1) == (0 if b in (0, 1) else 1), b
    print('   0x058FDE: [8E0A] = ([8E09] != 0), [8E0B] = ([8E09] not in {0, 1}) for all 256 values '
          '(0x00317C / 0x003190 / 0x00E6E4 / 0x0BE81C / 0x0BE82C stubbed)')
    # 0x022760: selected outputs only
    e = E.Emu(ROM)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190, r0=0)
    e.stub(0x022CB6, r0=0)
    n = 0
    for _ in range(1500):
        w447C, w447E, w4480, b4482 = (_rng.getrandbits(16) for _ in range(4))
        b4482 &= 0xFF
        ins = {0x5EE6: rbyte(), 0x5EE5: rbyte(), 0x5EF9: rbyte(), 0x5EE7: rbyte(), 0x6620: rbyte(), 0x5EE4: rbyte(),
               0x69A9: rbyte(), 0x69AA: rbyte(), 0x8E46: rbyte()}
        old65C3, old65E4 = _rng.choice((0, 1)), _rng.choice((0, 1))
        cnt = _rng.choice((0, 748, 749, 750, 751, 0xFFFF))
        for a, v in ins.items():
            poke(e, a, 1, v)
        poke(e, 0x447C, 2, w447C)
        poke(e, 0x447E, 2, w447E)
        poke(e, 0x4480, 2, w4480)
        poke(e, 0x4482, 1, b4482)
        poke(e, 0x67EC, 2, _rng.getrandbits(16))
        poke(e, 0x2220, 2, _rng.choice((0, 1)))
        poke(e, 0x65C3, 1, old65C3)
        poke(e, 0x65E4, 1, old65E4)
        poke(e, 0x65E2, 2, cnt)
        assert e.call(0x022760) == 'return'
        g = lambda a: peek(e, a, 1)     # noqa: E731
        assert g(0x65C5) == 1 and g(0x65B1) == 1            # byte 0x0C303F = 0x55 != 0xAA
        assert g(0x65C0) == (1 if (w447C & 0x10) == 0 else 0)
        assert g(0x65CE) == 0
        assert g(0x65C6) == (1 if (ins[0x5EE6] or ins[0x5EE5]) else 0)
        b65B2 = 1 if (ROM[0x0C3041] != 90 and (b4482 & 4) == 0) else 0
        assert g(0x65C7) == (1 if (b65B2 or ins[0x5EF9]) else 0)
        assert g(0x65C8) == (1 if ins[0x5EE7] else 0)
        raw = 1 if (b4482 & 8) == 0 else 0
        c2 = 0 if raw != old65E4 else min(cnt + 1, 0xFFFF)
        want = old65C3
        if raw == 1 and c2 >= cal_w(ROM, 0x0C30BA):
            want = 1
        if raw != 1 and c2 >= cal_w(ROM, 0x0C30BC):
            want = 0
        assert g(0x65C3) == want, (raw, old65E4, cnt, old65C3, g(0x65C3))
        n += 1
    assert ROM[0x0C303F] == ROMS['stock'][0x0C303F] == ROMS['20.19e'][0x0C303F] == 0x55
    assert ROM[0x0C3041] == 90 and ROM[0x0C3042] == 90
    print(f'   0x022760 (selected outputs, {n} cases, 0x00317C / 0x003190 / 0x022CB6 stubbed):')
    print('      [65C5] = [65B1] = 1 always (byte 0x0C303F = 0x55 != 0xAA in all three bins)')
    print('      [65C0] = 1 iff bit 4 of word [447C] is 0 (given [65B1] != 0);  [65CE] = 0 always')
    print('      [65C6] = ([5EE6] or [5EE5]) != 0;  [65C7] = [5EF9] != 0 (cal 0x0C3041 = 90);  [65C8] = [5EE7] != 0')
    print(f'      [65C3] = bit 3 of byte [4482] == 0, held for {cal_w(ROM, 0x0C30BA)} calls in either direction')


def print_cals():
    print('== 14. calibration cells read by the cluster (identical in stock / 20.19c / 20.19e, asserted in 1.)')
    f = ((0x0D64CC, '[6354] threshold state 1 / 2'), (0x0D64D0, 'ECT that sets latch [8996]'),
         (0x0D64D4, 'speed for latch [8976], pedal not released'), (0x0D64D8, 'speed for latch [8976], any pedal'),
         (0x0D64E8, 'floor [8940] while [897E] <= 0x0D6220'), (0x0D64EC, 'floor [8940], [5BE3]==1, [65C3]==0'),
         (0x0D64F0, 'floor [8940], [5BE3]==1, [65C3]!=0'), (0x0D64F4, 'floor [8930]'),
         (0x0D64F8, 'floor [8938]'), (0x0D64FC, 'decay of [8938] per pass'), (0x0D6500, 'rpm that arms the [8950] decay'),
         (0x0D6504, '[8954] load value'), (0x0D6508, '[8954] decay per pass'),
         (0x0D650C, '[8958] cap'), (0x0D6510, '[8958] cap'), (0x0D6514, '[8958] cap'),
         (0x0D6518, '[8934] subtrahend, flag == 1'), (0x0D651C, '[8934] subtrahend, flag != 1'),
         (0x0D6520, '[8948] subtrahend'), (0x0D6524, '[8948]'), (0x0D6528, '[8948]'), (0x0D652C, '[8948]'),
         (0x0D6530, '[8948]'), (0x0D6534, '[8948]'), (0x0D6270, 'floor [8944]'),
         (0x0D6274, 'battery V below which [8973] counts'), (0x0D627C, 'battery V below which [8974] counts'),
         (0x0D6280, 'cap on the [5E70] lower bound'), (0x0D64E4, '[897E]: 12.8 - this = V threshold'),
         (0x0D64B8, '0x050A5A: rpm above idle target for the falling-crossing trigger'),
         (0x0D64BC, '0x050A5A: [8AE4] below this permits'), (0x0D64C0, '0x050A5A: rpm above target that arms [891D]'),
         (0x0D64C4, '0x050A5A: rpm above target for [891E]'), (0x0D64C8, '0x050A5A: [8B60] above this forces 0'))
    for a, what in f:
        v = [cal_f(ROMS[k], a) for k in ('stock', '20.19c', '20.19e')]
        assert v[0] == v[1] == v[2]
        print(f'   f32 0x{a:06X} = {v[0]:<8g} {what}')
    w = ((0x0D621C, 'passes after start that force state 1 / 2'), (0x0D621E, '[8980] count for 0x0D64F0'),
         (0x0D6220, '[897E] window for the 0x0D64E8 floor'), (0x0D6224, '[898E] count for [8972]'),
         (0x0D6226, '[897C] hold of floor [8938]'), (0x0D6228, '[897C] second hold'),
         (0x0D622A, '[898C] count before floor [8968]'), (0x0D622C, '[8988] count before [8950] decays'),
         (0x0D61B2, '[8986] hold of floor [8944]'), (0x0D61B4, '[67EC] before the battery tests'),
         (0x0D61B6, '[8982] count for [8973]'), (0x0D61B8, '[8984] count for [8974]'),
         (0x0D6222, '[898A] count for [8991]'), (0x0D6214, '0x050A5A: [8916] / [8918] count'),
         (0x0D6216, '0x050A5A: [891A] count trigger'), (0x0D6218, '0x050A5A: sample period'),
         (0x0D621A, '0x050A5A: [67EC] for [8911]'))
    for a, what in w:
        v = [cal_w(ROMS[k], a) for k in ('stock', '20.19c', '20.19e')]
        assert v[0] == v[1] == v[2]
        print(f'   u16 0x{a:06X} = {v[0]:<8d} {what}')
    for a, what in ((0x0D617E, '0x050A5A: 90 selects [6254], else [85D7]'), (0x0D617F, '0x050A5A: non-zero forces 0'),
                    (0x0D6180, '0x050A5A: non-zero forces 0 when [65D0] == [65C0] == 0'),
                    (0x0C303F, '0x022760: != 0xAA makes [65C5] = 1')):
        v = [ROMS[k][a] for k in ('stock', '20.19c', '20.19e')]
        assert v[0] == v[1] == v[2]
        print(f'   u8  0x{a:06X} = {v[0]:<8d} {what}')
    # the overrun resume threshold table of 0x03AB94 (verified in fns_03AF88_03AB94_trace.txt), for the bottom line
    for k in ('stock', '20.19c', '20.19e'):
        v = DT.read_table(ROMS[k], 0x0AD40C)['values']
        print(f'   0x0AD40C {k:<7s}: ' + ' '.join(f'{x:5.0f}' for x in v))


def main():
    check_bins()
    check_stubs()
    check_tables()
    check_main()
    state_grid()
    check_ramp()
    check_floors()
    check_small()
    check_init()
    check_chain()
    check_65C0()
    check_formula()
    check_a5a()
    check_writers()
    print_cals()
    total = sum(CALLS.values())
    print('== checked calls per entry: ' + ', '.join(f'0x{k:06X} {v}' for k, v in sorted(CALLS.items())))
    print(f'ALL CHECKS PASSED  ({total} checked emulator calls, {time.time() - T0:.0f} s)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
