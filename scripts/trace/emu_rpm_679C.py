#!/usr/bin/env python3
"""Emulation check for the engine-speed block 0xFFFF6624..0xFFFF67E4: ROM functions 0x023286 (the
crank-synchronous wrapper), 0x0232A6 (copy of the position chain's speed and its filters), 0x02362C (mode
byte [6790]), 0x023762 (writer of record [679C]), the reset 0x0238EA, the pedal-deviation filter
0x0235F8, the history shifter 0x0238B2, the delta function 0x023434, two readers of [679C] (0x04004A:
the Engine Speed axis of the four Base Timing maps; 0x043368: the timing addend [80DC]) and the path of
the requested torque to byte [5D28] and out of the ECU (0x014DEE -> 0x014540 -> 0x005FD8).

    python3 scripts/trace/emu_rpm_679C.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Trace:         disassembly/analysis/rpm_679C_trace.txt

What it does
------------
P1-P4, P6: every function is run in scripts/sh2e_emu.py (real callees, from ROM) against a Python MODEL
written from the bytes; per case the script asserts that every non-stack RAM byte the ROM wrote equals the
model's (the exact SET of written bytes too) and that r8-r14, r15, GBR and fr12-fr15 are restored.
P5 runs the ROM code alone, call after call, over synthetic crank-speed sequences (the state stays in the
emulator's RAM) and prints / asserts how far [679C] is from [6624].
P7 / P8 run the readers and the transmit path with recorders on the lookup helper and on the on-chip
mailbox registers. P10 runs the block, 0x0238B2, 0x023434 and 0x043368 together on a ramp; P11 runs the
whole of 0x01FE46.

ROUNDING: the models use the exact result rounded TOWARD ZERO (only sh2e_emu.rz_bits is shared with the
emulator); fmac is taken as fused, as the emulator takes it. No claim depends on the last bit of a float.

Names are neutral: nothing here establishes what a RAM cell physically is. [6624] is the cell the SSM
getters 0x05D334 / 0x05D354 pack (P8 checks that), i.e. the standard logged engine speed.

Stubs: the critical-section pair 0x00317C / 0x003190 (the emulator raises on `ldc sr`), and in P8 the pair
0x0BE81C / 0x0BE82C for the same reason.

Deterministic (own LCG, no random module). Runs in about three minutes; 16,413 asserted checks.

Repaired 2026-11-29 after an adversarial review (trace: REVIEW HISTORY). What changed here:
  P1  the time constant of the [6794] lag at each breakpoint, from one ROM step (it is NOT the same at every
      speed: 0 at 300, 0.054 s at 400, 0.09 .. 0.10 s from 1600 up)
  P2  the outcome of a NaN in each float input is asserted (a NaN in [65FC] / [8570] / [8564] passes)
  P5  three history cases: lift-off after a mode-1 acceleration, its mirror, a reversal inside mode 1 --
      the sign of [679C] - [6624] is not tied to the present direction of the speed
  P6  the write set of the reset 0x0238EA and the cells it leaves alone
  P8  0x0166BA is no longer stubbed: 189 calls suppressed, first hand-over on call 190; table 0x063690;
      [5D8C] against [8558]
  P10 (new) [80DC] with the whole chain running, for three ASSUMED tick lengths
  P11 (new) the guards on the two g/rev stores of 0x01FE46
"""
import hashlib
import math
import os
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402
import desc_types as DT       # noqa: E402

BIN = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
REAL = open(BIN, 'rb').read()
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
REV_E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
assert hashlib.md5(REAL).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'

f2b, b2f = E.f2b, E.b2f
M32 = 0xFFFFFFFF
NAN = 0x7FC00000
PINF = 0x7F800000
CHECKS = [0]


def ok(cond, msg):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError(msg)


def U8(img, a): return img[a]
def U16(img, a): return struct.unpack_from('>H', img, a)[0]
def U32(img, a): return struct.unpack_from('>I', img, a)[0]
def FB(img, a): return U32(img, a)
def F(img, a): return b2f(U32(img, a))


# --------------------------------------------------------------------------------------------------
# model arithmetic: exact, rounded toward zero
# --------------------------------------------------------------------------------------------------
def _fin(*bits):
    return all(math.isfinite(b2f(b)) for b in bits)


def _rz(q, fallback):
    return f2b(fallback) if q == 0 else E.rz_bits(q)


def fadd(a, b):
    x, y = b2f(a), b2f(b)
    if not _fin(a, b):
        return f2b(x + y)
    return _rz(Fraction(x) + Fraction(y), x + y)


def fsub(a, b):
    x, y = b2f(a), b2f(b)
    if not _fin(a, b):
        return f2b(x - y)
    return _rz(Fraction(x) - Fraction(y), x - y)


def fmul(a, b):
    x, y = b2f(a), b2f(b)
    if not _fin(a, b):
        return f2b(x * y)
    return _rz(Fraction(x) * Fraction(y), x * y)


def fmac(f0, m, n):
    """FRn = FR0 * FRm + FRn, one rounding (fused)."""
    x, y, z = b2f(f0), b2f(m), b2f(n)
    if not _fin(f0, m, n):
        return f2b(x * y + z)
    return _rz(Fraction(x) * Fraction(y) + Fraction(z), x * y + z)


def gt(a, b):
    """a > b as fcmp/gt decides it (False if either is NaN)."""
    return b2f(a) > b2f(b)


def fabs(a):
    return a & 0x7FFFFFFF


def fmin(f4, f5):            # 0x0BE970: fr4 if fr5 > fr4 else fr5
    return f4 if gt(f5, f4) else f5


def fmax(f4, f5):            # 0x0BE960: fr4 if fr4 > fr5 else fr5
    return f4 if gt(f4, f5) else f5


def fclamp(x, lo, hi):       # 0x0BE56C
    if not gt(x, lo):
        return lo
    if gt(hi, x):
        return x
    return hi


def fdiv0(a, b):             # 0x0BE628
    x, y = b2f(a), b2f(b)
    if y == 0.0:
        if x == 0.0:
            return 0
        return 0x7F7FFFFF if x > 0 else 0xFF7FFFFF if x < 0 else f2b(x)
    if not _fin(a, b):
        return f2b(x / y)
    return _rz(Fraction(x) / Fraction(y), x / y)


def isnan(b):
    return (b & 0x7F800000) == 0x7F800000 and (b & 0x007FFFFF) != 0


def lag(A, B, k, eps):
    """0x0BEA40 (helpers_wrap_trace.txt): A when B is Inf/NaN; r = A + (1-k)*(B-A); A when eps > |A-r|."""
    if (B & 0x7F800000) == 0x7F800000:
        return A
    d = fsub(B, A)
    om = fsub(f2b(1.0), k)
    r = fmac(om, d, A)
    if gt(eps, fabs(fsub(A, r))):
        return A
    return r


def i2f(v):
    """float fpul,frn of a signed long, rounded toward zero."""
    v &= M32
    if v & 0x80000000:
        v -= 1 << 32
    return 0 if v == 0 else E.rz_bits(Fraction(v))


def ck(bits):                # REC8 check word (helpers_desc_read_trace.txt)
    return ~((bits >> 16) + (bits & 0xFFFF)) & 0xFFFF


def sb(v):
    v &= 0xFF
    return v - 256 if v & 0x80 else v


EPS = f2b(0.1953125)
HALF = f2b(0.5)
QUART = f2b(0.25)
ZERO = 0


# --------------------------------------------------------------------------------------------------
# machine
# --------------------------------------------------------------------------------------------------
def machine(img):
    e = E.Emu(img)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190)
    return e


_LK = {}


def lookup1(img, rec, x):
    """ROM 0x0BE830 on this image: r4 = record, fr4 = x; returns fr0 bits."""
    k = (id(img), rec, x)
    if k not in _LK:
        e = machine(img)
        e.FR[4] = x
        e.call(0x0BE830, regs={4: rec})
        _LK[k] = e.FR[0]
    return _LK[k]


def lookup_u8(img, rec, x):
    """ROM 0x0BE874 on this image: r4 = record, fr4 = x; returns r0."""
    k = (id(img), 'u8', rec, x)
    if k not in _LK:
        e = machine(img)
        e.FR[4] = x
        e.call(0x0BE874, regs={4: rec})
        _LK[k] = e.R[0]
    return _LK[k]


class Mem:
    """The model's view of RAM: reads fall through to the poked start state; writes are recorded."""

    def __init__(self, start):
        self.start = dict(start)
        self.w = {}

    def rb(self, a):
        a &= M32
        return self.w.get(a, self.start.get(a, 0))

    def r(self, a, n=4):
        return int.from_bytes(bytes(self.rb(a + i) for i in range(n)), 'big')

    def wr(self, a, n, v):
        for i, b in enumerate((v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')):
            self.w[(a + i) & M32] = b

    def rec_validate(self, a):
        """0x0BDCB6: 0 = valid (both check words refreshed), 1 = invalid (untouched)."""
        c = ck(self.r(a, 4))
        if c == self.r(a + 4, 2) or c == self.r(a + 6, 2):
            self.wr(a + 4, 2, c)
            self.wr(a + 6, 2, c)
            return 0
        return 1

    def rec_write(self, a, bits):
        """0x0BDBCC: NaN is refused (nothing written)."""
        if isnan(bits):
            return 1
        self.wr(a + 4, 2, ck(bits))
        self.wr(a, 4, bits)
        self.wr(a + 6, 2, ck(bits))
        return 0


def pokes_to_bytes(pokes):
    out = {}
    for a, (n, v) in pokes.items():
        for i, b in enumerate((v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')):
            out[(a + i) & M32] = b
    return out


SAVED = (8, 9, 10, 11, 12, 13, 14)
STATS = {}
COV = {}


def run_case(img, entry, pokes, model, tag, arg=0):
    """Run entry(r4 = arg) on img with RAM = pokes ({addr: (size, value)}); compare with model(Mem)."""
    e = machine(img)
    start = pokes_to_bytes(pokes)
    for a, b in start.items():
        e.ram_u8(a, b)
    rg = {4: arg}
    for i, r in enumerate(SAVED):
        rg[r] = 0xA5A50000 + 0x1111 * (i + 1)
    e.gbr = 0xFFFF1234
    for n in (12, 13, 14, 15):
        e.FR[n] = 0x40000000 + n
    e.call(entry, regs=rg)
    for r in SAVED:
        ok(e.R[r] == rg[r], f'{tag}: r{r} not restored')
    ok(e.R[15] == E.STACK_TOP and e.gbr == 0xFFFF1234, f'{tag}: r15/GBR not restored')
    for n in (12, 13, 14, 15):
        ok(e.FR[n] == 0x40000000 + n, f'{tag}: fr{n} not restored')
    m = Mem(start)
    model(m)
    got = dict(e.writes)
    if got != m.w:
        bad = sorted(set(got) | set(m.w))
        lines = [f'  {a:08X}: rom {got.get(a)!r} model {m.w.get(a)!r}' for a in bad if got.get(a) != m.w.get(a)]
        raise AssertionError(f'{tag}: RAM writes differ\n' + '\n'.join(lines[:40]))
    CHECKS[0] += 1
    STATS[entry] = STATS.get(entry, 0) + 1
    COV.setdefault(entry, set()).update(e.executed)
    return e, m


class LCG:
    def __init__(self, seed):
        self.s = seed & M32

    def u32(self):
        self.s = (self.s * 1664525 + 1013904223) & M32
        return self.s

    def uni(self, lo, hi):
        return lo + (hi - lo) * (self.u32() / 4294967296.0)

    def pick(self, seq):
        return seq[self.u32() % len(seq)]


# --------------------------------------------------------------------------------------------------
# RAM cells (neutral handles)
# --------------------------------------------------------------------------------------------------
A_SPD_SRC = 0xFFFF4150      # f32: 1.2e8 / [4158]            (writer 0x007B14, flags_415C_36BE_trace.txt)
A_PER_SRC = 0xFFFF4158      # long: sum of the last six step periods, 4,000,000 counts per second
A_N = 0xFFFF6624            # f32: copy of [4150] taken by 0x0232A6
A_REC1 = 0xFFFF6794         # REC8: lag of [6624], k = record 0x0AAFAC([6624])
A_REC2 = 0xFFFF679C         # REC8: the cell this file is about
A_REC3 = 0xFFFF67A4         # REC8: offset ( [679C] - [6624] ) kept for the mode-0 branch
A_MODE = 0xFFFF6790         # byte: 1 selects the lag branch of 0x023762


# --------------------------------------------------------------------------------------------------
# models
# --------------------------------------------------------------------------------------------------
def model_0232A6(img):
    def model(m):
        v = m.r(A_SPD_SRC)
        m.wr(A_N, 4, v)
        m.wr(0xFFFF67AC, 4, ~m.r(A_N) & M32)
        t = lag(m.r(A_N), m.r(0xFFFF6628), FB(img, 0x0C31EC), EPS)
        m.wr(0xFFFF6628, 4, fmin(t, fadd(m.r(A_N), FB(img, 0x0C31E8))))
        m.wr(0xFFFF662C, 4, lag(m.r(A_N), m.r(0xFFFF662C), FB(img, 0x0C31F0), EPS))
        old = m.r(A_REC1) if m.rec_validate(A_REC1) == 0 else m.r(A_N)
        k = lookup1(img, 0x0AAFAC, m.r(A_N))
        m.wr(0xFFFF67C8, 4, k)
        m.rec_write(A_REC1, lag(m.r(A_N), old, m.r(0xFFFF67C8), EPS))
        m.wr(0xFFFF67B0, 4, ~m.r(A_REC1) & M32)
        m.wr(0xFFFF6630, 4, lag(m.r(A_N), m.r(0xFFFF6630), FB(img, 0x0C31F4), EPS))
        m.wr(0xFFFF6634, 4, fmul(fadd(fsub(m.r(A_N), m.r(0xFFFF67BC)), m.r(0xFFFF6634)), HALF))
        m.wr(0xFFFF6638, 4, fmul(fadd(fsub(m.r(0xFFFF662C), m.r(0xFFFF67D4)), m.r(0xFFFF6638)), HALF))
        m.wr(0xFFFF663C, 4, fmul(fadd(fsub(m.r(0xFFFF6630), m.r(0xFFFF67D8)), m.r(0xFFFF663C)), HALF))
        m.wr(0xFFFF67D0, 4, m.r(0xFFFF67CC))
        acc = fadd(ZERO, m.r(0xFFFF67D0))
        m.wr(0xFFFF67CC, 4, fmul(i2f(m.r(A_PER_SRC)), QUART))
        m.wr(0xFFFF6648, 4, fadd(m.r(0xFFFF67CC), acc))
        q = fdiv0(f2b(6.0e7), m.r(0xFFFF6648))
        m.wr(0xFFFF6640, 4, fmin(q, f2b(12800.0)))
        m.wr(0xFFFF6644, 4, fsub(m.r(0xFFFF6640), m.r(0xFFFF67DC)))
        m.wr(0xFFFF67BC, 4, m.r(A_N))
        m.wr(0xFFFF67D4, 4, m.r(0xFFFF662C))
        m.wr(0xFFFF67D8, 4, m.r(0xFFFF6630))
        m.wr(0xFFFF67DC, 4, m.r(0xFFFF6640))
    return model


def model_02362C(img):
    def model(m):
        n, ld, pd = m.r(A_N), m.r(0xFFFF63E0), m.r(0xFFFF678C)
        a, b = m.r(0xFFFF8564), m.r(0xFFFF8570)
        gear = m.rb(0xFFFF6810)
        c = lambda adr: FB(img, adr)                                     # noqa: E731
        if not gt(c(0x0C3200), n):
            m.wr(0xFFFF67E0, 1, 1)
        elif gt(c(0x0C31FC), n):
            m.wr(0xFFFF67E0, 1, 0)
        if not gt(c(0x0C3208), n):
            m.wr(0xFFFF67E1, 1, 0)
        elif gt(c(0x0C3204), n):
            m.wr(0xFFFF67E1, 1, 1)
        if not gt(c(0x0C3210), ld):
            m.wr(0xFFFF67E2, 1, 1)
        elif gt(c(0x0C320C), ld):
            m.wr(0xFFFF67E2, 1, 0)
        if not gt(c(0x0C3218), ld):
            m.wr(0xFFFF67E3, 1, 0)
        elif gt(c(0x0C3214), ld):
            m.wr(0xFFFF67E3, 1, 1)
        if not gt(c(0x0C3224), pd):
            m.wr(0xFFFF67E4, 1, 0)
        elif gt(c(0x0C3220), pd):
            m.wr(0xFFFF67E4, 1, 1)
        c5 = m.rb(0xFFFF65C5)
        mode = int(
            (m.rb(0xFFFF8075) & 2) == 0 and m.rb(0xFFFF8C54) == 0 and not gt(b, a)
            and m.rb(0xFFFF67E0) == 1 and m.rb(0xFFFF67E1) == 1 and m.rb(0xFFFF67E2) == 1
            and m.rb(0xFFFF67E3) == 1 and not gt(c(0x0C321C), m.r(0xFFFF65FC))
            and gear >= U8(img, 0x0C3032) and not gear > U8(img, 0x0C3033)
            and (c5 == 1 or (c5 == 0 and m.rb(0xFFFF5E94) != 0))
            and m.rb(0xFFFF67E4) == 1)
        m.wr(A_MODE, 1, mode)
    return model


def model_023762(img):
    def model(m):
        f14 = m.r(A_REC1)
        f15 = m.r(A_REC3) if m.rec_validate(A_REC3) == 0 else ZERO
        f5 = m.r(A_REC2) if m.rec_validate(A_REC2) == 0 else f14
        if sb(m.rb(A_MODE)) == 1:
            f15 = fsub(f5, m.r(A_N))
            f14 = lag(f14, f5, FB(img, 0x0C3230), EPS)
        else:
            mag = fabs(fsub(f15, ZERO))
            if gt(FB(img, 0x0C3228), mag):
                f15 = ZERO
                f14 = fadd(m.r(A_N), ZERO)
            else:
                f15 = fmul(f15, FB(img, 0x0C322C))
                f14 = fadd(m.r(A_N), f15)
        m.rec_write(A_REC3, f15)
        m.wr(0xFFFF67B8, 4, ~m.r(A_REC3) & M32)
        m.rec_write(A_REC2, f14)
        m.wr(0xFFFF67B4, 4, ~m.r(A_REC2) & M32)
    return model


def model_023286(img):
    a, b, c = model_0232A6(img), model_02362C(img), model_023762(img)

    def model(m):
        if m.rb(0xFFFF65F1) != 0:
            return
        a(m)
        b(m)
        c(m)
    return model


def model_0238EA(img):
    def model(m):
        if sb(m.rb(0xFFFF65F6)) != 1:
            return
        for adr in (0xFFFF67DC, 0xFFFF67D8, 0xFFFF67D4, 0xFFFF67BC, 0xFFFF6640, 0xFFFF6630, 0xFFFF662C,
                    0xFFFF6628, 0xFFFF6624):
            m.wr(adr, 4, 0)
        m.rec_write(A_REC1, 0)
        m.rec_write(A_REC2, 0)
        for adr in (0xFFFF6644, 0xFFFF663C, 0xFFFF6638, 0xFFFF6634):
            m.wr(adr, 4, 0)
        m.rec_write(A_REC3, 0)
        m.wr(0xFFFF67AC, 4, ~m.r(A_N) & M32)
        m.wr(0xFFFF67B0, 4, ~m.r(A_REC1) & M32)
        m.wr(0xFFFF67B4, 4, ~m.r(A_REC2) & M32)
        m.wr(0xFFFF67B8, 4, ~m.r(A_REC3) & M32)
        p = fmul(i2f(m.r(A_PER_SRC)), QUART)
        m.wr(0xFFFF6648, 4, p)
        m.wr(0xFFFF67CC, 4, p)
        m.wr(0xFFFF67D0, 4, p)
        # 0x0239F2 (callee, 39 instructions): its writes are taken from the ROM run (see check_reset)
    return model


def model_0235F8(img):
    def model(m):
        ped = m.r(0xFFFF64D8)
        m.wr(0xFFFF6788, 4, lag(ped, m.r(0xFFFF6788), FB(img, 0x0C31F8), f2b(0.00390625)))
        m.wr(0xFFFF678C, 4, fabs(fsub(ped, m.r(0xFFFF6788))))
    return model


def model_0238B2(img):
    def model(m):
        for off in range(52, 0, -4):
            m.wr(0xFFFF6654 + off, 4, m.r(0xFFFF6650 + off))
            m.wr(0xFFFF668C + off, 4, m.r(0xFFFF6688 + off))
        m.wr(0xFFFF6654, 4, m.r(A_N))
        m.wr(0xFFFF668C, 4, m.r(A_REC2))
    return model


def model_023434(img):
    def model(m):
        n, s = m.r(A_N), m.r(A_REC1)
        m.wr(0xFFFF664C, 4, fsub(n, m.r(0xFFFF67C0)))
        m.wr(0xFFFF6650, 4, fsub(s, m.r(0xFFFF67C4)))
        m.wr(0xFFFF67C0, 4, n)
        m.wr(0xFFFF67C4, 4, s)
    return model


def model_043368(img):
    def model(m):
        d = m.r(0xFFFF6650)
        g = i2f(m.rb(0xFFFF6810))
        if sb(m.rb(A_MODE)) == 1:
            m.wr(0xFFFF80E0, 4, lookup1(img, 0x0AE260, d))
            rec = 0x0ADFF4 if m.rb(0xFFFF5FB8) != 0 else 0x0ADFE8
            m.wr(0xFFFF80E4, 1, lookup_u8(img, rec, g))
            i = m.rb(0xFFFF80E4)
            diff = fsub(m.r(0xFFFF6654 + 4 * i), m.r(0xFFFF668C + 4 * i))
            x = fmac(diff, FB(img, 0x0D2D1C), m.r(0xFFFF80E0))
            m.wr(0xFFFF80DC, 4, fclamp(x, FB(img, 0x0D2D14), FB(img, 0x0D2D18)))
        else:
            m.wr(0xFFFF80DC, 4, ZERO)
    return model


# --------------------------------------------------------------------------------------------------
# case builders
# --------------------------------------------------------------------------------------------------
def rec(addr, bits, good=True):
    """pokes of a REC8 at addr."""
    c = ck(bits) if good else (ck(bits) ^ 0x5A5A)
    return {addr: (4, bits), addr + 4: (2, c), addr + 6: (2, c)}


def mode1_pokes(n=3000.0, load=2.0):
    """A state in which 0x02362C stores byte [6790] = 1 (all eleven conditions met)."""
    p = {A_N: (4, f2b(n)), 0xFFFF63E0: (4, f2b(load)), 0xFFFF678C: (4, f2b(0.0)),
         0xFFFF8564: (4, f2b(120.0)), 0xFFFF8570: (4, f2b(120.0)), 0xFFFF65FC: (4, f2b(60.0)),
         0xFFFF6810: (1, 3), 0xFFFF65C5: (1, 1), 0xFFFF5E94: (1, 0), 0xFFFF8075: (1, 0), 0xFFFF8C54: (1, 0),
         0xFFFF67E0: (1, 0), 0xFFFF67E1: (1, 0), 0xFFFF67E2: (1, 0), 0xFFFF67E3: (1, 0), 0xFFFF67E4: (1, 0)}
    return p


# --------------------------------------------------------------------------------------------------
# P1  0x0232A6
# --------------------------------------------------------------------------------------------------
def check_0232A6():
    print('P1  0x0232A6: copy of [4150] into [6624] and the filters')
    g = LCG(0x232A6)
    n_cases = 0
    for img, name in ((REAL, '20.19c'), (STOCK, 'stock'), (REV_E, '20.19e')):
        mdl = model_0232A6(img)
        specials = [0.0, 0.1, 299.0, 300.0, 350.0, 799.5, 3000.0, 6400.0, 6500.0, 9000.0, 12800.0, 20000.0, -50.0]
        for i in range(90 if img is REAL else 25):
            v = specials[i] if i < len(specials) else g.uni(0.0, 8000.0)
            near = g.u32() % 3 == 0                  # previous values close to v (exercises the snap)
            def prev():
                return f2b(v + g.uni(-0.3, 0.3)) if near else f2b(g.uni(0.0, 8000.0))
            per = int(1.2e8 / v) if v > 20.0 else g.pick([0, 1, 5000000, 0x7FFFFFFF, 0xFFFFFFFF, 0x80000000])
            p = {A_SPD_SRC: (4, f2b(v)), A_PER_SRC: (4, per & M32),
                 0xFFFF6628: (4, prev()), 0xFFFF662C: (4, prev()), 0xFFFF6630: (4, prev()),
                 0xFFFF6634: (4, f2b(g.uni(-50, 50))), 0xFFFF6638: (4, f2b(g.uni(-50, 50))),
                 0xFFFF663C: (4, f2b(g.uni(-50, 50))), 0xFFFF67BC: (4, prev()), 0xFFFF67D4: (4, prev()),
                 0xFFFF67D8: (4, prev()), 0xFFFF67DC: (4, prev()), 0xFFFF67CC: (4, f2b(g.uni(0, 60000.0))),
                 0xFFFF67D0: (4, f2b(g.uni(0, 60000.0)))}
            p.update(rec(A_REC1, prev(), good=(g.u32() % 4 != 0)))
            run_case(img, 0x0232A6, p, mdl, f'P1 {name} #{i}')
            n_cases += 1
    # specials: NaN / Inf source, NaN previous values, record with ONE good check word, zero period
    for v in (NAN, PINF, 0xFF800000, f2b(3000.0)):
        for old in (NAN, PINF, f2b(2500.0)):
            p = {A_SPD_SRC: (4, v), A_PER_SRC: (4, 40000), 0xFFFF6628: (4, old), 0xFFFF662C: (4, old),
                 0xFFFF6630: (4, old), 0xFFFF67CC: (4, f2b(10000.0))}
            p.update(rec(A_REC1, old))
            p[A_REC1 + 6] = (2, 0x1234)              # second check word damaged: still valid, and repaired
            run_case(REAL, 0x0232A6, p, model_0232A6(REAL), 'P1 special')
            n_cases += 1
    # worked example, printed: steady 3000 rev/min
    per = 40000                                       # 180 degrees at 3000 rev/min = 10 ms = 40,000 counts
    p = {A_SPD_SRC: (4, f2b(3000.0)), A_PER_SRC: (4, per), 0xFFFF67CC: (4, f2b(per * 0.25))}
    p.update(rec(A_REC1, f2b(2900.0)))
    e, m = run_case(REAL, 0x0232A6, p, model_0232A6(REAL), 'P1 example')
    k = b2f(m.r(0xFFFF67C8))
    print(f'    [4150] = 3000.0, [4158] = {per}, previous [6794] = 2900.0  ->  [6624] = {b2f(m.r(A_N))}, '
          f'k = 0x0AAFAC(3000) = {k:.6f}, [6794] = {b2f(m.r(A_REC1)):.4f}, [6648] = {b2f(m.r(0xFFFF6648))}, '
          f'[6640] = {b2f(m.r(0xFFFF6640))}')
    ok(b2f(m.r(A_N)) == 3000.0 and m.r(0xFFFF67AC) == (~f2b(3000.0) & M32), 'P1: [6624] / complement')
    ok(abs(k - 0.1015625) < 1e-6, 'P1: k at 3000')
    ok(abs(b2f(m.r(A_REC1)) - (3000.0 - (1 - k) * 100.0)) < 1e-3, 'P1: [6794] lag step')
    ok(b2f(m.r(0xFFFF6648)) == 20000.0 and b2f(m.r(0xFFFF6640)) == 3000.0, 'P1: [6648] / [6640]')
    # k * speed = 300 at every breakpoint of record 0x0AAFAC (10 points), in all three bins
    for img in (REAL, STOCK, REV_E):
        t = DT.read_table(img, 0x0AAFAC)
        for x, y in zip(t['axes']['x'], t['values']):
            ok(abs(x * y - 300.0) < 0.05, f'P1: 0x0AAFAC k*speed at {x}')
    print('    record 0x0AAFAC: k * speed = 300 at each of its 10 breakpoints (300..6400), three bins')
    # What that makes of the lag in TIME (review C05). One ROM step at each breakpoint: previous [6794] = n - 100,
    # input n -> the error left is 100 * (1 - k). Calls are 30 / n seconds apart, so the time constant is
    # -(30 / n) / ln(1 - k). It is NOT the same at every speed: k = 1 at 300 means no filtering at all.
    t = DT.read_table(REAL, 0x0AAFAC)
    taus = []
    for x, kk in zip(t['axes']['x'], t['values']):
        p = {A_SPD_SRC: (4, f2b(x)), A_PER_SRC: (4, int(1.2e8 / x)), 0xFFFF67CC: (4, f2b(3.0e7 / x))}
        p.update(rec(A_REC1, f2b(x - 100.0)))
        e, m = run_case(REAL, 0x0232A6, p, model_0232A6(REAL), f'P1 tau {x}')
        left = (x - b2f(m.r(A_REC1))) / 100.0
        ok(abs(left - (1.0 - kk)) < 1e-4, f'P1: one step at {x} leaves 1 - k of the error ({left})')
        taus.append(0.0 if left <= 0.0 else -(30.0 / x) / math.log(left))
    want = [0.0, 0.054, 0.072, 0.080, 0.087, 0.090, 0.094, 0.095, 0.097, 0.098]
    for x, tau, w in zip(t['axes']['x'], taus, want):
        ok(abs(tau - w) < 0.0006, f'P1: time constant at {x}: {tau}')
    ok(taus[0] == 0.0 and taus[1] < 0.56 * taus[-1] and taus[3] < 0.83 * taus[-1],
       'P1: the time constant depends on speed below about 1600 rev/min')
    ok(all(0.090 <= tau <= 0.098 for x, tau in zip(t['axes']['x'], taus) if x >= 1600.0),
       'P1: 0.09 .. 0.10 s from 1600 rev/min up')
    print('    time constant of the [6794] lag, -(30 / n) / ln(1 - k), from one ROM step at each breakpoint:')
    print('      ' + '  '.join(f'{x:.0f}: {tau:.3f} s' for x, tau in zip(t['axes']['x'], taus)))
    n_cases += len(taus)
    print(f'    {n_cases} cases bit-exact (three bins; NaN / Inf source; invalid and half-damaged record)')


# --------------------------------------------------------------------------------------------------
# P2  0x02362C
# --------------------------------------------------------------------------------------------------
def check_02362C():
    print('P2  0x02362C: the mode byte [6790]')
    mdl = model_02362C(REAL)
    n_cases = 0

    def run(p, tag):
        nonlocal n_cases
        e, m = run_case(REAL, 0x02362C, p, mdl, tag)
        n_cases += 1
        return m.rb(A_MODE), m

    # all conditions met -> 1 (flags start 0 and are SET by this very call where the "on" threshold is passed)
    md, m = run(mode1_pokes(), 'P2 base')
    ok(md == 1, 'P2: base state gives 1')
    # each single condition broken -> 0
    breaks = [
        ('byte [8075] bit 1 set', {0xFFFF8075: (1, 2)}),
        ('byte [8C54] != 0', {0xFFFF8C54: (1, 1)}),
        ('[8570] > [8564]', {0xFFFF8570: (4, f2b(120.5))}),
        ('speed [6624] 1400 with flag 0', {A_N: (4, f2b(1400.0))}),
        ('speed 4600', {A_N: (4, f2b(4600.0))}),
        ('[63E0] 0.9', {0xFFFF63E0: (4, f2b(0.9))}),
        ('[63E0] 3.1', {0xFFFF63E0: (4, f2b(3.1))}),
        ('[65FC] 19.9', {0xFFFF65FC: (4, f2b(19.9))}),
        ('byte [6810] 1', {0xFFFF6810: (1, 1)}),
        ('byte [6810] 6', {0xFFFF6810: (1, 6)}),
        ('byte [65C5] 0 and [5E94] 0', {0xFFFF65C5: (1, 0)}),
        ('byte [65C5] 2', {0xFFFF65C5: (1, 2), 0xFFFF5E94: (1, 4)}),
        ('[678C] 33', {0xFFFF678C: (4, f2b(33.0))}),
    ]
    for name, ch in breaks:
        p = mode1_pokes()
        p.update(ch)
        md, _ = run(p, 'P2 ' + name)
        ok(md == 0, f'P2: {name} must give 0')
    for name, ch in [('[8564] > [8570]', {0xFFFF8564: (4, f2b(200.0))}),
                     ('byte [65C5] 0 with [5E94] 4', {0xFFFF65C5: (1, 0), 0xFFFF5E94: (1, 4)}),
                     ('byte [8075] = 1 (bit 0 only)', {0xFFFF8075: (1, 1)}),
                     ('byte [6810] 2', {0xFFFF6810: (1, 2)}), ('byte [6810] 5', {0xFFFF6810: (1, 5)}),
                     ('[65FC] exactly 20', {0xFFFF65FC: (4, f2b(20.0))})]:
        p = mode1_pokes()
        p.update(ch)
        md, _ = run(p, 'P2 ' + name)
        ok(md == 1, f'P2: {name} must give 1')
    # hysteresis: value between the two thresholds keeps the flag as found
    hyst = [  # cell, flag, (below-off value, between, at/above-on), flag when low, flag when high
        (A_N, 0xFFFF67E0, (1449.0, 1500.0, 1550.0), 0, 1),
        (A_N, 0xFFFF67E1, (4399.0, 4450.0, 4500.0), 1, 0),
        (0xFFFF63E0, 0xFFFF67E2, (0.94, 0.97, 1.0), 0, 1),
        (0xFFFF63E0, 0xFFFF67E3, (2.94, 2.97, 3.0), 1, 0),
        (0xFFFF678C, 0xFFFF67E4, (17.7, 25.0, 32.3), 1, 0),
    ]
    for cell, flag, (lo, mid, hi), f_lo, f_hi in hyst:
        for prev in (0, 1):
            for val, want in ((lo, f_lo), (mid, prev), (hi, f_hi)):
                p = mode1_pokes()
                for fl in (0xFFFF67E0, 0xFFFF67E1, 0xFFFF67E2, 0xFFFF67E3, 0xFFFF67E4):
                    p[fl] = (1, 1)
                p[flag] = (1, prev)
                p[cell] = (4, f2b(val))
                md, m = run(p, f'P2 hyst {flag:08X} {val}')
                ok(m.rb(flag) == want, f'P2: flag {flag:08X} at {val} from {prev}: {m.rb(flag)} != {want}')
    # random states
    g = LCG(0x2362C)
    ones = 0
    for i in range(400):
        p = mode1_pokes(n=g.pick([1400.0, 1500.0, 1600.0, 3000.0, 4420.0, 4600.0]),
                        load=g.pick([0.9, 0.97, 1.5, 2.96, 3.2]))
        p[0xFFFF678C] = (4, f2b(g.pick([0.0, 10.0, 20.0, 40.0])))
        p[0xFFFF8564] = (4, f2b(g.pick([100.0, 120.0, 130.0])))
        p[0xFFFF65FC] = (4, f2b(g.pick([0.0, 19.0, 20.0, 80.0])))
        p[0xFFFF6810] = (1, g.pick([0, 1, 2, 3, 4, 5, 6, 0xFF]))
        p[0xFFFF65C5] = (1, g.pick([0, 1, 1, 1, 2, 0xFF]))
        p[0xFFFF5E94] = (1, g.pick([0, 1, 4, 0x80]))
        p[0xFFFF8075] = (1, g.pick([0, 0, 0, 1, 2, 3, 0xFD, 0xFF]))
        p[0xFFFF8C54] = (1, g.pick([0, 0, 0, 1, 0x80]))
        for fl in (0xFFFF67E0, 0xFFFF67E1, 0xFFFF67E2, 0xFFFF67E3, 0xFFFF67E4):
            p[fl] = (1, g.pick([0, 1, 1, 2]))
        md, _ = run(p, f'P2 random {i}')
        ones += md
    # NaN inputs: every fcmp/gt is false
    # A NaN in [6624], [63E0] or [678C] gives mode 0 (a flag byte goes to 0). A NaN in [65FC], [8570] or [8564]
    # PASSES its condition (023722 / 0236EE branch to "mode 0" on T = 1 only): the mode byte stays 1.
    nan_mode = {}
    for cell in (A_N, 0xFFFF63E0, 0xFFFF678C, 0xFFFF8564, 0xFFFF8570, 0xFFFF65FC):
        p = mode1_pokes()
        for fl in (0xFFFF67E0, 0xFFFF67E1, 0xFFFF67E2, 0xFFFF67E3, 0xFFFF67E4):
            p[fl] = (1, 1)
        p[cell] = (4, NAN)
        md, m = run(p, f'P2 NaN {cell:08X}')
        nan_mode[cell] = (md, tuple(m.rb(0xFFFF67E0 + i) for i in range(5)))
    ok(nan_mode[A_N] == (0, (1, 0, 1, 1, 1)), f'P2: NaN [6624] {nan_mode[A_N]}')
    ok(nan_mode[0xFFFF63E0] == (0, (1, 1, 1, 0, 1)), 'P2: NaN [63E0]')
    ok(nan_mode[0xFFFF678C] == (0, (1, 1, 1, 1, 0)), 'P2: NaN [678C]')
    for cell in (0xFFFF8564, 0xFFFF8570, 0xFFFF65FC):
        ok(nan_mode[cell] == (1, (1, 1, 1, 1, 1)), f'P2: a NaN in {cell:08X} passes its condition (mode byte 1)')
    print('    NaN: in [6624] / [63E0] / [678C] -> mode byte 0 (flags [67E1] / [67E3] / [67E4] := 0); in [65FC] / [8570] /')
    print('      [8564] -> the condition PASSES and the mode byte stays 1')
    print(f'    {n_cases} cases bit-exact: each of the 13 single breaks gives 0, the 6 edge states give 1,')
    print(f'    5 hysteresis flags x 2 previous states x 3 values, 400 random states ({ones} gave 1), NaN inputs')
    c = lambda a: F(REAL, a)                                             # noqa: E731
    print(f'    thresholds (same in stock / 20.19c / 20.19e): speed on >= {c(0x0C3200)} off < {c(0x0C31FC)}; '
          f'on < {c(0x0C3204)} off >= {c(0x0C3208)};')
    print(f'      [63E0] on >= {c(0x0C3210)} off < {c(0x0C320C):.2f}; on < {c(0x0C3214):.2f} off >= {c(0x0C3218)}; '
          f'[678C] on < {c(0x0C3220):.1f} off >= {c(0x0C3224):.1f}; [65FC] >= {c(0x0C321C)}; '
          f'byte [6810] in {U8(REAL, 0x0C3032)}..{U8(REAL, 0x0C3033)}')
    for a in range(0x0C31E8, 0x0C3234, 4):
        ok(FB(REAL, a) == FB(STOCK, a) == FB(REV_E, a), f'P2: cal {a:06X} differs between bins')
    ok(REAL[0x0C3032:0x0C3034] == STOCK[0x0C3032:0x0C3034] == REV_E[0x0C3032:0x0C3034], 'P2: gear bounds')


# --------------------------------------------------------------------------------------------------
# P3  0x023762
# --------------------------------------------------------------------------------------------------
def check_023762():
    print('P3  0x023762: the writer of record [679C]')
    g = LCG(0x23762)
    n_cases = 0
    for img, name in ((REAL, '20.19c'), (STOCK, 'stock'), (REV_E, '20.19e')):
        mdl = model_023762(img)
        for i in range(160 if img is REAL else 30):
            n = g.uni(500.0, 7000.0)
            p = {A_N: (4, f2b(n)), A_MODE: (1, g.pick([0, 1, 1, 0, 2, 0xFF, 0x81]))}
            p.update(rec(A_REC1, f2b(n + g.uni(-300, 300))))
            p.update(rec(A_REC2, f2b(n + g.pick([g.uni(-300, 300), g.uni(-0.2, 0.2)])), good=(g.u32() % 5 != 0)))
            p.update(rec(A_REC3, f2b(g.pick([g.uni(-300, 300), 0.0, 0.0009, -0.0009, 0.001, 0.0011, -0.5])),
                         good=(g.u32() % 5 != 0)))
            run_case(img, 0x023762, p, mdl, f'P3 {name} #{i}')
            n_cases += 1
    # NaN / Inf in the cells
    for bad in (NAN, PINF, 0xFF800000):
        for cell in (A_REC1, A_REC2, A_REC3):
            for mode in (0, 1):
                p = {A_N: (4, f2b(3000.0)), A_MODE: (1, mode)}
                p.update(rec(A_REC1, f2b(2900.0)))
                p.update(rec(A_REC2, f2b(2880.0)))
                p.update(rec(A_REC3, f2b(-100.0)))
                p.update(rec(cell, bad))
                run_case(REAL, 0x023762, p, model_023762(REAL), 'P3 special')
                n_cases += 1
        for mode in (0, 1):
            p = {A_N: (4, bad), A_MODE: (1, mode)}
            p.update(rec(A_REC1, f2b(2900.0)))
            p.update(rec(A_REC2, f2b(2880.0)))
            p.update(rec(A_REC3, f2b(-100.0)))
            run_case(REAL, 0x023762, p, model_023762(REAL), 'P3 special N')
            n_cases += 1

    # worked examples, printed and asserted
    def one(mode, n, s1, s2, off, good2=True, good3=True):
        p = {A_N: (4, f2b(n)), A_MODE: (1, mode)}
        p.update(rec(A_REC1, f2b(s1)))
        p.update(rec(A_REC2, f2b(s2), good=good2))
        p.update(rec(A_REC3, f2b(off), good=good3))
        e, m = run_case(REAL, 0x023762, p, model_023762(REAL), 'P3 example')
        return b2f(m.r(A_REC2)), b2f(m.r(A_REC3)), m

    y, o, m = one(1, 3000.0, 2900.0, 2880.0, 5.0)
    print(f'    mode 1: [6624] 3000, [6794] 2900, old [679C] 2880 -> [679C] = {y:.4f} (= 2900 + 0.7*(2880-2900)), '
          f'[67A4] = {o} (= old [679C] - [6624])')
    ok(abs(y - 2886.0) < 1e-3 and o == -120.0, 'P3: mode-1 example')
    ok(m.r(0xFFFF67B4) == (~m.r(A_REC2) & M32) and m.r(0xFFFF67B8) == (~m.r(A_REC3) & M32), 'P3: complements')
    y, o, _ = one(1, 3000.0, 2900.0, 2899.9, 5.0)
    print(f'    mode 1, old [679C] within 0.1953125 of the result: [679C] = {y} (snap to [6794])')
    ok(y == 2900.0, 'P3: snap')
    y, o, _ = one(1, 3000.0, 2900.0, 1234.0, 5.0, good2=False)
    print(f'    mode 1, record [679C] INVALID: [679C] = {y}, [67A4] = {o} (old value replaced by [6794])')
    ok(y == 2900.0 and o == -100.0, 'P3: invalid record 2')
    y, o, _ = one(0, 3000.0, 2900.0, 2880.0, -120.0)
    print(f'    mode 0: [6624] 3000, [67A4] -120 -> [67A4] = {o:.4f} (x 0.95), [679C] = {y:.4f}; [6794] and the old '
          f'[679C] are not used')
    ok(abs(o + 114.0) < 1e-3 and abs(y - 2886.0) < 1e-3, 'P3: mode-0 example')
    y, o, _ = one(0, 3000.0, 2900.0, 2880.0, 0.00099)
    ok(o == 0.0 and y == 3000.0, 'P3: mode-0 snap of the offset')
    y2, o2, _ = one(0, 3000.0, 2900.0, 2880.0, 0.001)
    print(f'    mode 0, |[67A4]| = 0.00099 -> offset {o} and [679C] = {y}; 0.001 -> offset {o2:.6f} (not below the '
          f'threshold {F(REAL, 0x0C3228):.6f}, so x 0.95)')
    ok(abs(o2 - 0.00095) < 1e-6, 'P3: threshold is strict')
    y, o, _ = one(0, 3000.0, 2900.0, 2880.0, -120.0, good3=False)
    ok(o == 0.0 and y == 3000.0, 'P3: invalid offset record reads as 0')
    y, o, _ = one(2, 3000.0, 2900.0, 2880.0, -120.0)
    ok(abs(o + 114.0) < 1e-3, 'P3: any byte other than 1 takes the mode-0 branch')
    print(f'    {n_cases + 8} cases bit-exact (three bins; mode bytes 0 / 1 / 2 / 0x81 / 0xFF; invalid records; '
          f'NaN / Inf)')


# --------------------------------------------------------------------------------------------------
# P4  0x023286
# --------------------------------------------------------------------------------------------------
def check_023286():
    print('P4  0x023286: the wrapper and its gate byte [65F1]')
    g = LCG(0x23286)
    mdl = model_023286(REAL)
    n = 0
    for gate in (0, 0, 0, 1, 2, 3, 4, 5, 0xFF):
        for j in range(8):
            v = g.uni(900.0, 6500.0)
            p = mode1_pokes(n=v + g.uni(-200, 200), load=g.pick([0.5, 2.0, 3.5]))
            p[0xFFFF65F1] = (1, gate)
            p[A_SPD_SRC] = (4, f2b(v))
            p[A_PER_SRC] = (4, int(1.2e8 / v))
            p[0xFFFF67CC] = (4, f2b(1.2e8 / v * 0.25))
            p.update(rec(A_REC1, f2b(v + g.uni(-200, 200))))
            p.update(rec(A_REC2, f2b(v + g.uni(-200, 200))))
            p.update(rec(A_REC3, f2b(g.uni(-200, 200))))
            for fl in (0xFFFF67E0, 0xFFFF67E1, 0xFFFF67E2, 0xFFFF67E3, 0xFFFF67E4):
                p[fl] = (1, g.pick([0, 1]))
            e, m = run_case(REAL, 0x023286, p, mdl, f'P4 gate {gate} #{j}')
            if gate:
                ok(not e.writes, 'P4: a non-zero gate byte must write nothing')
            n += 1
    # call order, with recorders
    order = []
    e = machine(REAL)
    for adr in (0x0232A6, 0x02362C, 0x023762):
        e.stub(adr, fn=lambda em, a=adr: order.append(a))
    e.ram_u8(0xFFFF65F1, 0)
    e.call(0x023286)
    ok(order == [0x0232A6, 0x02362C, 0x023762], f'P4: order {order}')
    order.clear()
    e.ram_u8(0xFFFF65F1, 6)
    e.call(0x023286)
    ok(order == [], 'P4: gate')
    # the caller: 0x04A94C(step) -> 0x022DB0 stores byte [65F1] = step mod 6 -> 0x023286
    ran = []
    for step in range(24):
        e = machine(REAL)
        for adr in (0x043750, 0x02EF3C, 0x02FA84, 0x02FC5C, 0x02FD42, 0x02F974, 0x033304, 0x032B10, 0x031D1E,
                    0x03297A, 0x031A6A, 0x039820, 0x03C392, 0x03E8DC, 0x0758C4, 0x03D552, 0x03D68C, 0x03D856,
                    0x03D648, 0x046C68, 0x0471E8, 0x022F8A, 0x0BE81C, 0x0BE82C):
            e.stub(adr)
        e.stub(0x0232A6, fn=lambda em, s=step: ran.append(s))
        e.stub(0x02362C)
        e.stub(0x023762)
        e.ram_u8(0xFFFF8EDC, 0)
        e.ram_u32(0xFFFF4154, 40000)
        e.call(0x04A94C, regs={4: step})
        ok(e.read_u8(0xFFFF65F1) == step % 6, 'P4: [65F1] = step mod 6')
    ok(ran == [0, 6, 12, 18], f'P4: steps that run the block: {ran}')
    e = machine(REAL)
    e.stub(0x0232A6, fn=lambda em: ran.append('x'))
    e.ram_u8(0xFFFF8EDC, 1)
    e.call(0x04A94C, regs={4: 0})
    ok(ran == [0, 6, 12, 18], 'P4: byte [8EDC] != 0 stops 0x04A94C before anything is called')
    print(f'    {n} whole-wrapper cases bit-exact; order 0x0232A6, 0x02362C, 0x023762; nothing written when byte')
    print('    [65F1] != 0; through 0x04A94C(step) the block runs at steps 0, 6, 12, 18 of 0..23 only (once per')
    print('    six steps = once per 180 degrees of crank), and not at all while byte [8EDC] != 0')


# --------------------------------------------------------------------------------------------------
# P5  sequences: the ROM code over accelerating / decelerating crank speed
# --------------------------------------------------------------------------------------------------
class Crank:
    """Constant acceleration a (rev/min per second) from n0; yields per 180 degrees of crank the period
    in counts of the 4,000,000 counts-per-second clock (flags_415C_36BE_trace.txt) and the true speed at
    the end of the half revolution."""

    def __init__(self, n0, a):
        self.n0, self.a, self.t, self.k = n0, a, 0.0, 0

    def speed(self, t):
        return self.n0 + self.a * t

    def next(self):
        # angle(t) in rev = (n0*t + a*t^2/2) / 60 ; next boundary at (k+1)/2 rev
        self.k += 1
        target = self.k * 30.0                        # n0*t + a*t^2/2 = 30*k
        if self.a == 0.0:
            t = target / self.n0
        else:
            disc = self.n0 * self.n0 + 2.0 * self.a * target
            if disc <= 0.0:
                return None
            t = (-self.n0 + math.sqrt(disc)) / self.a
        dt = t - self.t
        self.t = t
        return int(round(dt * 4.0e6)), self.speed(t)


def feed(e, counts):
    """Give the block what 0x007B14 gives it: long [4158] = the six-step sum, f32 [4150] = 1.2e8 / sum."""
    e.ram_u32(A_PER_SRC, counts)
    e.ram_u32(A_SPD_SRC, fdiv0(f2b(1.2e8), i2f(counts)))


def seq_machine(mode1, n0, settle=400):
    """An emulator holding the block's state, settled at steady speed n0."""
    e = machine(REAL)
    for a, b in pokes_to_bytes(mode1_pokes(n=n0)).items():
        e.ram_u8(a, b)
    if not mode1:
        e.ram_u32(0xFFFF8570, f2b(500.0))              # [8570] > [8564]: the rise ramp is holding back
    e.ram_u8(0xFFFF65F1, 0)
    c = Crank(n0, 0.0)
    for _ in range(settle):
        cnt, _n = c.next()
        feed(e, cnt)
        e.call(0x023286)
    return e


def ramp(e, n0, n1, a, on_call=None):
    """Run 0x023286 once per 180 degrees along a constant-acceleration ramp n0 -> n1. Returns rows of
    (t, true speed, [6624], [6794], [679C], [67A4], byte [6790])."""
    c = Crank(n0, a)
    rows = []
    while True:
        r = c.next()
        if r is None:
            break
        cnt, ntrue = r
        if (a > 0 and ntrue > n1) or (a < 0 and ntrue < n1):
            break
        feed(e, cnt)
        if on_call:
            on_call(e, c.t, ntrue)
        e.call(0x023286)
        rows.append((c.t, ntrue, e.read_f32(A_N), e.read_f32(A_REC1), e.read_f32(A_REC2), e.read_f32(A_REC3),
                     e.read_u8(A_MODE)))
    return rows


def at_speed(rows, n):
    return min(rows, key=lambda r: abs(r[2] - n))


def check_sequences():
    print('P5  sequences of 0x023286 calls (one per 180 degrees of crank) on synthetic crank speed')
    # steady state: every cell equals the speed, both modes
    for mode1 in (True, False):
        e = seq_machine(mode1, 3000.0)
        n, s1, s2, off = (e.read_f32(a) for a in (A_N, A_REC1, A_REC2, A_REC3))
        ok(e.read_u8(A_MODE) == (1 if mode1 else 0), 'P5: mode byte in the settled state')
        ok(n == 3000.0 and s1 == 3000.0 and s2 == 3000.0 and off == 0.0, f'P5: steady state {n} {s1} {s2} {off}')
    print('    steady 3000 rev/min, either mode: [6624] = [6794] = [679C] = 3000.0 exactly, [67A4] = 0')

    # ---- mode 1 (byte [6790] = 1 throughout): accelerating
    print('    MODE 1 (byte [6790] = 1 on every call), ramp 1600 -> 4400 rev/min; d = [679C] - [6624] in rev/min;')
    print('    "formula" = -a * (0.1 + 40 / speed), the steady-ramp lag of the two filters:')
    print('      a rev/min/s   d at 2000   d at 3000   d at 4000   formula at 3000   largest |d|   [6624]/[679C] at 3000')
    table = {}
    for a in (500.0, 1000.0, 2000.0, 3000.0, 5000.0):
        e = seq_machine(True, 1600.0)
        rows = ramp(e, 1600.0, 4400.0, a)
        ok(all(r[6] == 1 for r in rows), 'P5: mode stays 1 on the ramp')
        d = {n: at_speed(rows, n) for n in (2000.0, 3000.0, 4000.0)}
        dd = {n: d[n][4] - d[n][2] for n in d}
        big = max(abs(r[4] - r[2]) for r in rows)
        form = -a * (0.1 + 40.0 / d[3000.0][2])
        table[a] = dd
        print(f'      {a:9.0f}   {dd[2000.0]:9.1f}   {dd[3000.0]:9.1f}   {dd[4000.0]:9.1f}   {form:15.1f}   '
              f'{big:11.1f}   {d[3000.0][2] / d[3000.0][4]:.4f}')
        ok(all(r[4] <= r[2] + 1e-3 for r in rows), 'P5: [679C] never above [6624] while accelerating in mode 1')
        if a <= 2000.0:                                # the ramp lasts long enough to reach the steady lag
            ok(abs(dd[3000.0] - form) < 0.08 * abs(form), f'P5: steady-ramp lag at 3000, a = {a}: {dd[3000.0]} vs {form}')
            ok(abs(dd[4000.0] + a * (0.1 + 40.0 / d[4000.0][2])) < 0.08 * a * 0.11, 'P5: steady-ramp lag at 4000')
    ok(abs(table[1000.0][3000.0] / table[500.0][3000.0] - 2.0) < 0.05, 'P5: lag proportional to a')

    # ---- mode 1: decelerating
    print('    MODE 1, ramp 4400 -> 1600 rev/min (decelerating):')
    print('      a rev/min/s   d at 4000   d at 3000   d at 2000   formula at 3000')
    for a in (-500.0, -1000.0, -2000.0, -3000.0):
        e = seq_machine(True, 4400.0)
        e.ram_u8(0xFFFF67E1, 1)                        # upper-speed flag already on (4400 is inside its band)
        rows = ramp(e, 4400.0, 1600.0, a)
        ok(all(r[6] == 1 for r in rows[2:]), 'P5: mode 1 on the way down')
        d = {n: at_speed(rows, n) for n in (4000.0, 3000.0, 2000.0)}
        dd = {n: d[n][4] - d[n][2] for n in d}
        form = -a * (0.1 + 40.0 / d[3000.0][2])
        print(f'      {a:9.0f}   {dd[4000.0]:9.1f}   {dd[3000.0]:9.1f}   {dd[2000.0]:9.1f}   {form:15.1f}')
        ok(all(r[4] >= r[2] - 1e-3 for r in rows), 'P5: [679C] never below [6624] while decelerating in mode 1')
        if a >= -2000.0:
            ok(abs(dd[3000.0] - form) < 0.08 * abs(form), f'P5: decel lag at 3000, a = {a}')

    # ---- mode 0 throughout: [679C] == [6624] on every call
    for a, n0, n1 in ((3000.0, 1600.0, 6500.0), (5000.0, 1600.0, 6500.0), (-3000.0, 6500.0, 1600.0)):
        e = seq_machine(False, n0)
        rows = ramp(e, n0, n1, a)
        ok(all(r[6] == 0 for r in rows), 'P5: mode 0')
        ok(all(r[4] == r[2] and r[5] == 0.0 for r in rows), 'P5: mode 0 from a zero offset: [679C] == [6624] bit for bit')
    print('    MODE 0 (byte [6790] = 0 on every call, offset [67A4] = 0): [679C] == [6624] bit for bit on every call')
    print('      of ramps at +3000, +5000 and -3000 rev/min/s between 1600 and 6500 rev/min')

    # ---- [6624] against the true crank speed (context: what the logged cell itself lags by)
    e = seq_machine(False, 1600.0)
    rows = ramp(e, 1600.0, 6500.0, 3000.0)
    r = at_speed(rows, 3000.0)
    print(f'    context: at +3000 rev/min/s [6624] itself (mean over the last 180 degrees) reads {r[2] - r[1]:.1f} rev/min '
          f'against the speed at the end of that half revolution (3000 rev/min)')
    ok(-20.0 < r[2] - r[1] < -10.0, 'P5: [6624] half-revolution lag')

    # ---- mode 1 -> mode 0 during an acceleration (here: speed passes 4500, the upper band edge)
    e = seq_machine(True, 1600.0)
    rows = ramp(e, 1600.0, 6400.0, 2000.0)
    sw = next(i for i, r in enumerate(rows) if r[6] == 0)
    ok(rows[sw - 1][6] == 1 and rows[sw][2] >= 4500.0 and rows[sw - 1][2] < 4500.0, 'P5: switch at the 4500 threshold')
    off0 = rows[sw - 1][5]
    for j in range(0, 40):
        ok(abs(rows[sw + j][5] - off0 * 0.95 ** (j + 1)) < 2e-3 * abs(off0), 'P5: offset decays by 0.95 per call')
        ok(abs(rows[sw + j][4] - (rows[sw + j][2] + rows[sw + j][5])) < 1e-2, 'P5: [679C] = [6624] + offset')
    n10 = next(j for j in range(len(rows) - sw) if abs(rows[sw + j][5]) < 0.1 * abs(off0))
    n1 = next(j for j in range(len(rows) - sw) if abs(rows[sw + j][5]) < 1.0)
    print(f'    MODE 1 -> 0 on a +2000 rev/min/s ramp (speed passes 4500): last mode-1 d = {rows[sw - 1][4] - rows[sw - 1][2]:.1f}, '
          f'kept offset [67A4] = {off0:.1f};')
    print(f'      first mode-0 d = {rows[sw][4] - rows[sw][2]:.1f}; then x 0.95 per call: below 10 % after {n10 + 1} calls '
          f'({(rows[sw + n10][0] - rows[sw][0]):.2f} s here), below 1 rev/min after {n1 + 1} calls '
          f'({(rows[sw + n1][0] - rows[sw][0]):.2f} s)')
    ok(40 <= n10 + 1 <= 46, 'P5: 45 calls to 10 %')

    # how many calls until the offset is exactly 0 (steady speed, mode 0, from -200)
    e = seq_machine(False, 3000.0, settle=4)
    for a, b in pokes_to_bytes(rec(A_REC3, f2b(-200.0))).items():
        e.ram_u8(a, b)
    c = Crank(3000.0, 0.0)
    calls = 0
    while e.read_f32(A_REC3) != 0.0:
        cnt, _n = c.next()
        feed(e, cnt)
        e.call(0x023286)
        calls += 1
        ok(calls < 400, 'P5: offset never reaches 0')
    print(f'      from an offset of -200 the stored offset is exactly 0 after {calls} calls '
          f'({calls / 2} revolutions; {calls / 2 / 3000 * 60:.1f} s at 3000 rev/min)')
    ok(230 <= calls <= 245, 'P5: calls to zero')

    # ---- mode 0 -> mode 1 during an acceleration (the rise ramp releases at t = 0.3 s)
    e = seq_machine(False, 2000.0)

    def release(em, t, ntrue):
        if t >= 0.3:
            em.ram_u32(0xFFFF8570, f2b(120.0))

    rows = ramp(e, 2000.0, 4300.0, 2000.0, on_call=release)
    sw = next(i for i, r in enumerate(rows) if r[6] == 1)
    ok(all(r[4] == r[2] for r in rows[:sw]), 'P5: equal before the release')
    seq = [rows[sw + j][4] - rows[sw + j][2] for j in range(0, 12)]
    print(f'    MODE 0 -> 1 on a +2000 rev/min/s ramp (the [8570] > [8564] condition ends at 0.3 s): d on the next 12 calls')
    print('      ' + ' '.join(f'{x:.0f}' for x in seq))
    ok(seq[0] < 0 and all(seq[j + 1] <= seq[j] + 1e-3 for j in range(8)), 'P5: d grows smoothly after the switch')
    ok(abs(rows[sw][4] - (rows[sw][3] + 0.7 * (rows[sw - 1][4] - rows[sw][3]))) < 0.05, 'P5: first mode-1 call is a lag step from the old [679C]')

    # ---- the sign of d is NOT tied to the present direction of the speed (review C10) ----------------
    # (a) part-load acceleration in mode 1, then a lift-off: pedal deviation 40 (>= 32.3) and 0.5 g/rev (< 0.95)
    #     force mode 0 on every call, and the engine falls at -1500 rev/min/s. The offset handed over is the
    #     NEGATIVE one of the acceleration, so [679C] stays BELOW the falling [6624].
    e = seq_machine(True, 1600.0)
    up = ramp(e, 1600.0, 3500.0, 2000.0)
    ok(all(r[6] == 1 for r in up) and up[-1][4] < up[-1][2], 'P5: mode-1 acceleration before the lift-off')
    e.ram_u32(0xFFFF678C, f2b(40.0))
    e.ram_u32(0xFFFF63E0, f2b(0.5))
    dn = ramp(e, up[-1][1], 1100.0, -1500.0)
    ok(len(dn) >= 120 and all(r[6] == 0 for r in dn), 'P5: the lift-off state gives mode 0 on every call')
    dd = [r[4] - r[2] for r in dn]
    ok(all(x < 0.0 for x in dd[:120]), 'P5: after a mode-1 acceleration [679C] stays BELOW a falling [6624] in mode 0')
    ok(all(abs(dd[i + 1] / dd[i] - 0.95) < 1e-3 for i in range(60)), 'P5: that offset shrinks by 0.95 per call')
    ok(-235.0 < dd[0] < -215.0 and -26.0 < dd[44] < -21.0 and -1.2 < dd[105] < -0.9, f'P5: lift-off sizes {dd[0]} {dd[44]} {dd[105]}')
    print('    MODE 1 at +2000 rev/min/s to 3500, then LIFT-OFF ([678C] = 40, [63E0] = 0.5 -> mode 0) with the engine')
    print(f'      falling at -1500 rev/min/s: d = {dd[0]:.1f} {dd[1]:.1f} {dd[2]:.1f} {dd[3]:.1f} .. {dd[44]:.1f} at call 45 .. '
          f'{dd[105]:.2f} at call 106;')
    print(f'      d < 0 on {sum(x < 0 for x in dd[:120])} of the first 120 calls; [6624] / [679C] on the first call '
          f'{dn[0][2] / dn[0][4]:.3f} (the map speed is BELOW the logged one, the load above)')
    # (b) the mirror: mode-1 deceleration, then mode 0 (the rise ramp holding) while the engine accelerates
    e = seq_machine(True, 4400.0)
    e.ram_u8(0xFFFF67E1, 1)
    dn = ramp(e, 4400.0, 2500.0, -2000.0)
    ok(all(r[6] == 1 for r in dn[2:]) and dn[-1][4] > dn[-1][2], 'P5: mode-1 deceleration before the mirror case')
    e.ram_u32(0xFFFF8570, f2b(500.0))
    up = ramp(e, dn[-1][1], 5200.0, 3000.0)
    ok(len(up) >= 60 and all(r[6] == 0 for r in up), 'P5: mode 0 while the rise ramp holds')
    dd = [r[4] - r[2] for r in up]
    ok(all(x > 0.0 for x in dd[:60]), 'P5: after a mode-1 deceleration [679C] stays ABOVE a rising [6624] in mode 0')
    print(f'    mirror (MODE 1 at -2000 to 2500, then mode 0 accelerating at +3000): d = {dd[0]:.1f} {dd[1]:.1f} {dd[2]:.1f} .., '
          f'> 0 on {sum(x > 0 for x in dd[:60])} of the first 60 calls')
    # (c) a reversal inside mode 1: d keeps the old sign for several calls
    e = seq_machine(True, 1600.0)
    up = ramp(e, 1600.0, 3500.0, 2000.0)
    dn = ramp(e, up[-1][1], 2500.0, -2000.0)
    ok(all(r[6] == 1 for r in up + dn), 'P5: mode 1 through the reversal')
    dd = [r[4] - r[2] for r in dn]
    neg = next(i for i, x in enumerate(dd) if x >= 0.0)
    ok(5 <= neg <= 9 and all(x < 0.0 for x in dd[:neg]), f'P5: reversal inside mode 1: d negative for {neg} calls')
    print(f'    reversal inside MODE 1 (+2000 then -2000 at 3500): d stays negative for the first {neg} calls of the '
          f'deceleration ({" ".join(f"{x:.0f}" for x in dd[:neg + 2])})')

    # ---- a speed oscillation in mode 1: what the two filters pass
    print('    MODE 1, speed = 3000 + 50 * sin(2 pi f t): amplitude left in [679C]')
    for f_hz in (1.0, 3.0, 6.0, 10.0):
        e = seq_machine(True, 3000.0)
        t = 0.0
        lo, hi = 1e9, -1e9
        for i in range(700):
            n = 3000.0 + 50.0 * math.sin(2 * math.pi * f_hz * t)
            dt = 30.0 / n
            t += dt
            feed(e, int(round(dt * 4.0e6)))
            e.call(0x023286)
            if i > 300:
                y = e.read_f32(A_REC2)
                lo, hi = min(lo, y), max(hi, y)
        amp = (hi - lo) / 2.0
        print(f'      f = {f_hz:4.1f} Hz: +-{amp:5.1f} of +-50')
        ok(amp < 50.0, 'P5: attenuation')
    ok(amp < 12.0, 'P5: 10 Hz attenuated below a quarter')


# --------------------------------------------------------------------------------------------------
# P6  reset, pedal deviation, histories, deltas
# --------------------------------------------------------------------------------------------------
def check_small():
    print('P6  0x0238EA (reset), 0x0235F8 ([678C]), 0x0238B2 (histories), 0x023434 (deltas)')
    g = LCG(0x238EA)
    # reset: only while byte [65F6] == 1
    for gate in (0, 1, 2, 0xFF):
        p = {0xFFFF65F6: (1, gate), A_PER_SRC: (4, 48000), A_N: (4, f2b(2500.0))}
        for adr in (0xFFFF6628, 0xFFFF662C, 0xFFFF6630, 0xFFFF6634, 0xFFFF6638, 0xFFFF663C, 0xFFFF6640,
                    0xFFFF6644, 0xFFFF67BC, 0xFFFF67D4, 0xFFFF67D8, 0xFFFF67DC):
            p[adr] = (4, f2b(g.uni(1.0, 5000.0)))
        p.update(rec(A_REC1, f2b(2400.0)))
        p.update(rec(A_REC2, f2b(2300.0)))
        p.update(rec(A_REC3, f2b(-200.0)))
        e = machine(REAL)
        for a, b in pokes_to_bytes(p).items():
            e.ram_u8(a, b)
        sub = {}
        e.stub(0x0239F2, fn=lambda em: sub.setdefault('called', True))
        e.call(0x0238EA)
        m = Mem(pokes_to_bytes(p))
        model_0238EA(REAL)(m)
        ok(dict(e.writes) == m.w, f'P6: reset writes (gate {gate})')
        ok(bool(sub) == (gate == 1), 'P6: 0x0239F2 called only on the reset path')
        if gate == 1:
            ok(all(m.r(a) == 0 for a in (A_N, A_REC1, A_REC2, A_REC3, 0xFFFF6640)), 'P6: reset zeroes')
            ok(m.rec_validate(A_REC2) == 0 and m.rec_validate(A_REC3) == 0, 'P6: reset leaves VALID records')
            ok(b2f(m.r(0xFFFF67CC)) == 12000.0 and b2f(m.r(0xFFFF67D0)) == 12000.0, 'P6: period seeds')
        else:
            ok(not e.writes, 'P6: no reset unless byte [65F6] == 1')
    print('    0x0238EA: byte [65F6] == 1 -> [6624] [6628] [662C] [6630] [6634..6644] [67BC] [67D4] [67D8] [67DC] = 0,')
    print('      records [6794] [679C] [67A4] = 0.0 (valid), complements refreshed, [6648] = [67CC] = [67D0] = 0.25 * [4158];')
    print('      any other byte: nothing written (4 gate values, exact write set)')
    # what the reset does NOT touch (review): pre-fill the whole block with 0xA5 and look at the write set
    e = machine(REAL)
    for a in range(0xFFFF6620, 0xFFFF67E8):
        e.ram_u8(a, 0xA5)
    e.ram_u8(0xFFFF65F6, 1)
    e.ram_u32(A_PER_SRC, 48000)
    e.stub(0x0239F2)
    e.call(0x0238EA)
    wr = sorted(a for a in e.writes if 0xFFFF6620 <= a < 0xFFFF67E8)
    spans = []
    for a in wr:
        if spans and a == spans[-1][1] + 1:
            spans[-1][1] = a
        else:
            spans.append([a, a])
    ok(spans == [[0xFFFF6624, 0xFFFF664B], [0xFFFF6794, 0xFFFF67BF], [0xFFFF67CC, 0xFFFF67DF]],
       'P6: reset write set ' + ' '.join(f'{lo:08X}-{hi:08X}' for lo, hi in spans))
    for a in ([A_MODE, 0xFFFF6788, 0xFFFF678C, 0xFFFF67C0, 0xFFFF67C4, 0xFFFF67C8, 0xFFFF664C, 0xFFFF6650]
              + list(range(0xFFFF67E0, 0xFFFF67E5)) + list(range(0xFFFF6654, 0xFFFF66C4))):
        ok(e.read_u8(a) == 0xA5, f'P6: the reset leaves {a:08X} alone')
    print('      write set of the reset inside the block: 6624..664B, 6794..67BF, 67CC..67DF. NOT touched: the mode byte')
    print('      [6790], the flag bytes [67E0..67E4], [6788] / [678C], [67C0] / [67C4] / [67C8], [664C] / [6650] and both')
    print('      histories [6654..668B] / [668C..66C3] (only the zero-fill of a reset clears those)')
    # after a reset record [679C] is valid 0.0: first calls
    e = machine(REAL)
    for a, b in pokes_to_bytes(mode1_pokes(n=0.0)).items():
        e.ram_u8(a, b)
    e.ram_u8(0xFFFF65F6, 1)
    e.ram_u32(A_PER_SRC, 0)
    e.stub(0x0239F2)
    e.call(0x0238EA)
    e.ram_u8(0xFFFF65F1, 0)
    c = Crank(800.0, 0.0)
    seen = []
    for i in range(6):
        cnt, _n = c.next()
        feed(e, cnt)
        e.call(0x023286)
        seen.append((e.read_f32(A_N), e.read_f32(A_REC1), e.read_f32(A_REC2), e.read_u8(A_MODE)))
    print('    after the reset, steady 800 rev/min ([6624], [6794], [679C], mode) on the next calls:')
    print('      ' + '  '.join(f'({a:.0f}, {b:.0f}, {c_:.0f}, {d})' for a, b, c_, d in seen))
    ok(all(s[3] == 0 and s[2] == s[0] for s in seen), 'P6: below 1450 the mode is 0 and [679C] follows [6624]')
    # reset RAM (all zero, records INVALID because the check word of 0.0 is 0xFFFF)
    e = machine(REAL)
    for a in range(0xFFFF6620, 0xFFFF67E8):
        e.ram_u8(a, 0)
    for a, b in pokes_to_bytes(mode1_pokes(n=0.0)).items():
        e.ram_u8(a, b)
    e.ram_u8(0xFFFF65F1, 0)
    feed(e, 40000)
    e.call(0x023286)
    ok(e.read_f32(A_N) == 3000.0 and e.read_f32(A_REC1) == 3000.0 and e.read_f32(A_REC2) == 3000.0,
       'P6: zero-filled RAM: invalid records are seeded with the first speed')
    print('    zero-filled RAM (records invalid: CK(0.0) = 0xFFFF, stored 0): the first call at 3000 gives [6794] = [679C] = 3000')

    for i in range(60):
        p = {0xFFFF64D8: (4, f2b(g.uni(0.0, 100.0))), 0xFFFF6788: (4, f2b(g.uni(0.0, 100.0)))}
        if i % 5 == 0:
            p[0xFFFF6788] = (4, f2b(b2f(p[0xFFFF64D8][1]) + g.uni(-0.004, 0.004)))
        run_case(REAL, 0x0235F8, p, model_0235F8(REAL), f'P6 0235F8 #{i}')
    e, m = run_case(REAL, 0x0235F8, {0xFFFF64D8: (4, f2b(60.0)), 0xFFFF6788: (4, f2b(20.0))}, model_0235F8(REAL), 'x')
    print(f'    0x0235F8: [64D8] 60, [6788] 20 -> [6788] = {b2f(m.r(0xFFFF6788)):.3f} (lag k = {F(REAL, 0x0C31F8):.3f}), '
          f'[678C] = |[64D8] - [6788]| = {b2f(m.r(0xFFFF678C)):.3f}')
    ok(abs(b2f(m.r(0xFFFF6788)) - 20.72) < 1e-3 and abs(b2f(m.r(0xFFFF678C)) - 39.28) < 1e-3, 'P6: 0235F8 example')
    # a step of the pedal cell by s leaves [678C] above 32.3 for how many calls of 0x0235F8?
    for step_size in (20.0, 40.0, 60.0, 100.0):
        e = machine(REAL)
        e.ram_u32(0xFFFF64D8, f2b(step_size))
        e.ram_u32(0xFFFF6788, f2b(0.0))
        e.ram_u32(0xFFFF678C, f2b(0.0))
        n_hi = n_mid = 0
        for i in range(400):
            e.call(0x0235F8)
            v = e.read_f32(0xFFFF678C)
            n_hi += v >= 32.3
            n_mid += v >= 17.8
        print(f'      a step of [64D8] by {step_size:5.1f}: [678C] >= 32.3 on {n_hi} calls, >= 17.8 on {n_mid} calls of 0x0235F8')
        ok((n_hi == 0) == (step_size * (1 - 0.018) < 32.3), 'P6: pedal step vs the off threshold')

    for i in range(20):
        p = {A_N: (4, f2b(g.uni(0, 7000))), A_REC2: (4, f2b(g.uni(0, 7000)))}
        for off in range(0, 56, 4):
            p[0xFFFF6654 + off] = (4, g.u32())
            p[0xFFFF668C + off] = (4, g.u32())
        e, m = run_case(REAL, 0x0238B2, p, model_0238B2(REAL), f'P6 0238B2 #{i}')
        ok(m.r(0xFFFF6654) == p[A_N][1] and m.r(0xFFFF668C) == p[A_REC2][1], 'P6: newest entries')
        ok(m.r(0xFFFF6658) == p[0xFFFF6654][1] and m.r(0xFFFF66C0) == p[0xFFFF66BC][1], 'P6: shift by one')
    print('    0x0238B2: 14-entry histories, newest first: [6654 + 4i] = [6624] i calls ago, [668C + 4i] = [679C] i calls ago')
    for i in range(30):
        p = {A_N: (4, f2b(g.uni(0, 7000))), A_REC1: (4, f2b(g.uni(0, 7000))),
             0xFFFF67C0: (4, f2b(g.uni(0, 7000))), 0xFFFF67C4: (4, f2b(g.uni(0, 7000)))}
        run_case(REAL, 0x023434, p, model_023434(REAL), f'P6 023434 #{i}')
    print('    0x023434: [664C] = [6624] - [67C0]; [6650] = [6794] - [67C4]; then [67C0] = [6624], [67C4] = [6794]')


# --------------------------------------------------------------------------------------------------
# P7  two readers of [679C]
# --------------------------------------------------------------------------------------------------
def check_readers():
    print('P7  readers: 0x04004A (Base Timing maps) and 0x043368 (timing addend [80DC])')
    names = {0x0AE31C: 'Base Timing Primary Cruise', 0x0AE354: 'Base Timing Reference Cruise (AVCS related)',
             0x0AE338: 'Base Timing Primary Non-Cruise', 0x0AE370: 'Base Timing Reference Non-Cruise (AVCS related)'}
    try:
        import defs
        d = defs.load()
        for r, nm in names.items():
            t = d.at(U32(REAL, r + 12))
            ok(t and t[0].name == nm, f'P7: definition of record {r:06X}')
            ax = {a.address: a.name for a in t[0].axes}
            ok(ax.get(U32(REAL, r + 4)) == 'Engine Load' and ax.get(U32(REAL, r + 8)) == 'Engine Speed',
               f'P7: axes of {r:06X}: {ax}')
        print('    definitions joined on the DATA pointer: the four records are the four Base Timing maps; +4 axis')
        print('      "Engine Load", +8 axis "Engine Speed" (axis pointers match the definition addresses)')
    except ImportError:
        print('    (scripts/defs.py not importable: definition join skipped)')

    def run_timing(p_extra, c5=1):
        e = machine(REAL)
        seen = []

        def lk(em):
            seen.append((em.R[4], em.FR[4], em.FR[5]))
            em.FR[0] = f2b(10.0)
        e.stub(0x0BE8E4, fn=lk)
        base = {0xFFFF6624: (4, f2b(3000.0)), 0xFFFF63F8: (4, f2b(1.75)), 0xFFFF90A8: (4, f2b(0.25)),
                A_REC2: (4, f2b(2877.0)), 0xFFFF804C: (4, f2b(1111.0)), 0xFFFF65C5: (1, c5),
                0xFFFF7BE2: (1, 0), 0xFFFF7F60: (2, 100), 0xFFFF8075: (1, 0), 0xFFFF7F3C: (4, f2b(1.0)),
                0xFFFF7F62: (1, 1)}
        base.update(p_extra)
        for a, b in pokes_to_bytes(base).items():
            e.ram_u8(a, b)
        for a in range(0xFFFF7F0C, 0xFFFF7F60):
            if not e.init[a - E.RAM_LO]:
                e.ram_u8(a, 0)
        e.call(0x04004A)
        return e, seen

    e, seen = run_timing({})
    ok([s[0] for s in seen] == [0x0AE31C, 0x0AE354, 0x0AE338, 0x0AE370], 'P7: four lookups, in order')
    ok(all(s[1] == f2b(1.75) and s[2] == f2b(2877.0) for s in seen), 'P7: fr4 = [63F8], fr5 = [679C]')
    ok(e.read_f32(0xFFFF7F4C) == 2877.0, 'P7: [7F4C] = [679C]')
    print('    0x04004A: [7F4C] = [679C]; the four lookups get fr4 = [63F8] (Engine Load) and fr5 = [7F4C] (Engine Speed),')
    print('      NOT [6624] (3000.0 in this run, [679C] = 2877.0)')
    # the alternative source [804C]: word [7F60] <= word 0x0D29D4 and byte [8075] bits 1 and 0 set and limit > [6624]
    lim = U16(REAL, 0x0D29D4)
    cases = 0
    for w in (0, lim, lim + 1):
        for b in (0, 1, 2, 3):
            for c5 in (0, 1):
                for n in (3000.0, 7000.0):
                    e, seen = run_timing({0xFFFF7F60: (2, w), 0xFFFF8075: (1, b), 0xFFFF6624: (4, f2b(n))}, c5=c5)
                    thr = F(REAL, 0x0D2B10) if c5 == 1 else F(REAL, 0x0D2B14)
                    alt = (w <= lim) and (b & 3) == 3 and thr > n
                    want = 1111.0 if alt else 2877.0
                    ok(e.read_f32(0xFFFF7F4C) == want and all(s[2] == f2b(want) for s in seen),
                       f'P7: [7F4C] source w={w} b={b} c5={c5} n={n}')
                    cases += 1
    print(f'      {cases} states: [7F4C] = [804C] instead only when word [7F60] <= {lim} and byte [8075] bits 0 and 1 are both')
    print(f'      set and limit > [6624], limit = {F(REAL, 0x0D2B10)} when byte [65C5] == 1 (so never) and '
          f'{F(REAL, 0x0D2B14)} otherwise')

    # 0x043368
    g = LCG(0x43368)
    for i in range(120):
        p = {0xFFFF6650: (4, f2b(g.uni(-60, 60))), 0xFFFF6810: (1, g.pick([1, 2, 3, 4, 5, 6])),
             A_MODE: (1, g.pick([0, 1, 1, 1, 2])), 0xFFFF5FB8: (1, g.pick([0, 1]))}
        for off in range(0, 56, 4):
            p[0xFFFF6654 + off] = (4, f2b(3000.0 + g.uni(-40, 40)))
            p[0xFFFF668C + off] = (4, f2b(3000.0 + g.uni(-40, 40)))
        run_case(REAL, 0x043368, p, model_043368(REAL), f'P7 043368 #{i}')
    for dn, want in ((10.0, -0.2), (-10.0, 0.2), (25.0, -0.5), (100.0, -0.5), (-100.0, 0.5)):
        p = {0xFFFF6650: (4, f2b(0.0)), 0xFFFF6810: (1, 3), A_MODE: (1, 1), 0xFFFF5FB8: (1, 0),
             0xFFFF6654: (4, f2b(3000.0 + dn)), 0xFFFF668C: (4, f2b(3000.0))}
        e, m = run_case(REAL, 0x043368, p, model_043368(REAL), 'P7 example')
        ok(abs(b2f(m.r(0xFFFF80DC)) - want) < 1e-4, f'P7: [80DC] at {dn}: {b2f(m.r(0xFFFF80DC))}')
        ok(m.rb(0xFFFF80E4) == 0, 'P7: history index 0 (both index tables are all zero)')
    p[A_MODE] = (1, 0)
    e, m = run_case(REAL, 0x043368, p, model_043368(REAL), 'P7 mode 0')
    ok(m.r(0xFFFF80DC) == 0, 'P7: [80DC] = 0 in mode 0')
    for img in (REAL, STOCK, REV_E):
        ok([F(img, a) for a in (0x0D2D14, 0x0D2D18)] == [-0.5, 0.5] and abs(F(img, 0x0D2D1C) + 0.02) < 1e-6, 'P7: cal')
        ok(DT.read_table(img, 0x0ADFE8)['values'] == [0] * 5 and DT.read_table(img, 0x0ADFF4)['values'] == [0] * 5,
           'P7: index tables')
    print('    0x043368: byte [6790] == 1 -> [80DC] = clamp([80E0] + ([6654 + 4i] - [668C + 4i]) * -0.02, -0.5, +0.5),')
    print('      [80E0] = record 0x0AE260([6650]), i = byte [80E4] = 0 (records 0x0ADFE8 / 0x0ADFF4 are all zero);')
    print('      otherwise [80DC] = 0.  [6624] 10 above [679C] -> -0.2; 25 or more above -> -0.5 (126 cases bit-exact)')


# --------------------------------------------------------------------------------------------------
# P8  requested torque -> [5D8C] -> byte [5D28] -> the message record 0x0636C0
# --------------------------------------------------------------------------------------------------
class PEmu(E.Emu):
    """Emulator with the on-chip block 0xFFFFD000..0xFFFFDFFF as plain memory (reads of unwritten bytes 0)."""

    def __init__(self, img):
        super().__init__(img)
        self.periph = {}
        self.plog = []

    def read(self, a, n):
        a &= M32
        if 0xFFFFD000 <= a < 0xFFFFE000:
            return int.from_bytes(bytes(self.periph.get(a + i, 0) for i in range(n)), 'big')
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if 0xFFFFD000 <= a < 0xFFFFE000:
            self.plog.append((a, n, v & ((1 << (8 * n)) - 1)))
            for i, b in enumerate((v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')):
                self.periph[a + i] = b
            return
        super().write(a, n, v)


def check_frame():
    print('P8  [8558] -> [5D8C] (0x014DEE) -> byte [5D28] (0x014540) -> record 0x0636C0 (0x005FD8)')
    rec_ = 0x0636C0
    ident, flags, slot, dlc, buf = U32(REAL, rec_), REAL[rec_ + 4], REAL[rec_ + 5], REAL[rec_ + 6], U32(REAL, rec_ + 8)
    ok((ident, flags, slot, dlc, buf) == (0x410, 0, 4, 8, 0xFFFF5D27), 'P8: record 0x0636C0')
    for img in (STOCK, REV_E):
        ok(img[rec_:rec_ + 16] == REAL[rec_:rec_ + 16], 'P8: record identical in the three bins')
    print(f'    record 0x0636C0: long +0 = 0x{ident:03X}, byte +4 = {flags}, byte +5 = {slot} (slot), byte +6 = {dlc} (length), '
          f'long +8 = 0x{buf:08X} (buffer)')
    k26 = F(REAL, 0x0C14B4)

    def run(req, mp, p0, floor, add, flag, sendable=True, busy=False):
        e = PEmu(REAL)
        e.stub(0x00317C, r0=0)
        e.stub(0x003190)
        e.stub(0x0BE81C, r0=0)
        e.stub(0x0BE82C)
        for a in range(0xFFFF5D20, 0xFFFF5E00):
            e.ram_u8(a, 0)
        for a, (n, v) in {0xFFFF8558: (4, f2b(req)), 0xFFFF620C: (4, f2b(mp)), 0xFFFF5CA8: (4, f2b(p0)),
                          0xFFFF85E4: (4, f2b(floor)), 0xFFFF5D90: (4, f2b(add)), 0xFFFF64F5: (1, flag),
                          0xFFFF6210: (4, 0), 0xFFFF8438: (4, 0), 0xFFFF6624: (4, f2b(3210.0)),
                          0xFFFF6254: (1, 0), 0xFFFF85D7: (1, 0), 0xFFFF65AB: (1, 0), 0xFFFF5BE3: (1, 0),
                          0xFFFF8E98: (1, 0 if sendable else 1), 0xFFFFB01B: (1, 0), 0xFFFF5E4C: (1, 0),
                          0xFFFF5E54: (1, 0)}.items():
            for i, b in enumerate(v.to_bytes(n, 'big')):
                e.ram_u8(a + i, b)
        e.stub(0x029B40, r0=0)
        if busy:
            e.periph[0xFFFFD022] = 0x00
            e.periph[0xFFFFD023] = 0x10
        e.call(0x014DEE)
        v8c = e.read_f32(0xFFFF5D8C)
        e.call(0x014540)
        return e, v8c

    n = 0
    for req, mp, p0, floor, add, flag in ((150.0, 760.0, 760.0, 0.0, 0.0, 0), (150.0, 1500.0, 760.0, 0.0, 12.0, 0),
                                          (150.0, 400.0, 760.0, 0.0, 12.0, 0), (20.0, 760.0, 760.0, 55.0, 12.0, 0),
                                          (300.0, 1800.0, 760.0, 0.0, 30.0, 0), (300.0, 1800.0, 760.0, 0.0, 30.0, 1),
                                          (0.4, 760.0, 760.0, 0.0, 0.0, 0), (1.3, 760.0, 760.0, 0.0, 0.0, 0)):
        e, v8c = run(req, mp, p0, floor, add, flag)
        t94 = max((mp - p0) * k26, 0.0)
        want = 0.0 if flag == 1 else max(req + t94, floor) + add
        ok(abs(v8c - want) < 1e-3 * max(1.0, abs(want)), f'P8: [5D8C] {v8c} vs {want}')
        byte = e.read_u8(0xFFFF5D28)
        ok(byte == max(0, min(255, int(v8c / 1.6 + 0.5))), f'P8: byte [5D28] {byte} for {v8c}')
        ok(e.read_u8(0xFFFF5D2A) == max(0, min(255, int(add / 1.6 + 0.5))), 'P8: byte [5D2A] from [5D90]')
        ok(e.read_u8(0xFFFF5D2C) | (e.read_u8(0xFFFF5D2D) << 8) == 3210, 'P8: bytes 5..6 = [6624], low byte first')
        ok(e.read_u8(0xFFFF5D27) == 0 and e.read_u8(0xFFFF5D29) == 0 and e.read_u8(0xFFFF5D2B) == 0
           and e.read_u8(0xFFFF5D2E) == 0, 'P8: bytes 0, 2, 4, 7 with their sources at 0')
        frame = bytes(e.read_u8(0xFFFF5D27 + i) for i in range(8))
        box = 0xFFFFD100 + 32 * slot + 8
        ok(bytes(e.periph.get(box + i, 0xEE) for i in range(8)) == frame, 'P8: the eight buffer bytes are copied to the slot')
        words = [(a, v) for a, n_, v in e.plog if n_ == 2]
        ok(words == [(0xFFFFD032, 0x0010), (0xFFFFD022, 0x0010)], f'P8: register writes {words}')
        n += 1
        if n in (2, 5):
            print(f'    [8558] {req}, [620C] {mp}, [5CA8] {p0}, [85E4] {floor}, [5D90] {add} -> [5D8C] = {v8c:.2f} -> byte [5D28] = '
                  f'{byte} (x 1.6 = {byte * 1.6:.1f}); frame {frame.hex()} copied to 0x{box:08X}..; word 0x0010 to 0xFFFFD032 then 0xFFFFD022')
    # the other five bytes of the buffer: sources and scales
    def full(extra):
        e = PEmu(REAL)
        e.stub(0x00317C, r0=0)
        e.stub(0x003190)
        e.stub(0x0BE81C, r0=0)
        e.stub(0x0BE82C)
        for a in range(0xFFFF5D20, 0xFFFF5E00):
            e.ram_u8(a, 0)
        for a in (0xFFFF6254, 0xFFFF85D7, 0xFFFF65AB, 0xFFFF5BE3, 0xFFFF8E98, 0xFFFFB01B, 0xFFFF5E4C, 0xFFFF5E54):
            e.ram_u8(a, 0)
        e.ram_u32(0xFFFF6624, f2b(0.0))
        e.stub(0x029B40, r0=extra.pop('r029B40', 0))
        for a, (n_, v) in extra.items():
            for i, b in enumerate(v.to_bytes(n_, 'big')):
                e.ram_u8(a + i, b)
        e.call(0x014540)
        return bytes(e.read_u8(0xFFFF5D27 + i) for i in range(8))

    ok(full({0xFFFF5D58: (4, f2b(100.0))}) == bytes([50, 0, 0, 0, 0, 0, 0, 0]), 'P8: byte 0 = [5D58] / 2')
    ok(full({0xFFFF5DA8: (4, f2b(160.0))}) == bytes([0, 0, 100, 0, 0, 0, 0, 0]), 'P8: byte 2 = [5DA8] / 1.6')
    ok(full({0xFFFF5D90: (4, f2b(16.0))}) == bytes([0, 0, 0, 10, 0, 0, 0, 0]), 'P8: byte 3 = [5D90] / 1.6')
    ok(full({0xFFFF5DAC: (4, f2b(100.0))}) == bytes([0, 0, 0, 0, 255, 0, 0, 0]), 'P8: byte 4 = [5DAC] / 0.392')
    ok(full({0xFFFF6624: (4, f2b(6500.0))}) == bytes([0, 0, 0, 0, 0, 0x64, 0x19, 0]), 'P8: bytes 5, 6 = [6624]')
    for adr, bit in ((0xFFFF6254, 0x80), (0xFFFF85D7, 0x40), (0xFFFF5D79, 0x20), (0xFFFF5D7A, 0x10),
                     (0xFFFF65AB, 0x08), (0xFFFF5BE3, 0x04), (0xFFFF5DD7, 0x01)):
        ok(full({adr: (1, 1)})[7] == bit, f'P8: byte 7 bit of {adr:08X}')
        ok(full({adr: (1, 2)})[7] == 0, f'P8: byte 7 bit of {adr:08X} needs the byte == 1')
    ok(full({'r029B40': 2})[7] == 0x02 and full({'r029B40': 1})[7] == 0, 'P8: byte 7 bit 1 = (0x029B40() == 2)')
    print('    buffer layout (each byte checked alone): 0 = [5D58] / 2; 1 = [5D8C] / 1.6; 2 = [5DA8] / 1.6; 3 = [5D90] / 1.6;')
    print('      4 = [5DAC] / 0.392; 5, 6 = trunc([6624] + 0.5) low byte first; 7 = flag bits 0x80 [6254], 0x40 [85D7],')
    print('      0x20 [5D79], 0x10 [5D7A], 0x08 [65AB], 0x04 [5BE3], 0x02 (0x029B40() == 2), 0x01 [5DD7] (each "byte == 1")')
    e, v8c = run(150.0, 760.0, 760.0, 0.0, 0.0, 0, sendable=False)
    ok(not e.plog and e.read_u8(0xFFFF5D28) == 94, 'P8: 0x016708 != 0: buffer packed, nothing handed to the slot')
    e, v8c = run(150.0, 760.0, 760.0, 0.0, 0.0, 0, busy=True)
    ok(not e.plog, 'P8: slot bit still set in word 0xFFFFD022: 0x005FD8 returns without copying')
    e, v8c = run(500.0, 760.0, 760.0, 0.0, 0.0, 0)
    ok(e.read_u8(0xFFFF5D28) == 255, 'P8: saturates at 255 (= 408 at 1.6 per count)')
    # [5D8C] is BUILT ON the requested torque, it is not a copy: equal to [8558] only with no pressure term,
    # no binding floor and [5D90] = 0 (review C27)
    for req, mp, p0, floor, add, want in ((150.0, 700.0, 760.0, 0.0, 0.0, 150.0), (150.0, 1500.0, 760.0, 0.0, 12.0, 354.4),
                                          (150.0, 400.0, 760.0, 0.0, 12.0, 162.0), (20.0, 760.0, 760.0, 55.0, 12.0, 67.0)):
        e, v8c = run(req, mp, p0, floor, add, 0)
        ok(abs(v8c - want) < 1e-3, f'P8: [5D8C] = {v8c} for [8558] = {req} (want {want})')
    e, v8c = run(150.0, float('nan'), 760.0, 0.0, 12.0, 0)
    ok(e.read_f32(0xFFFF5D94) == 0.0 and v8c == 162.0, 'P8: a NaN pressure term is replaced by 0.0 (0x0BE960)')
    e, v8c = run(float('nan'), 760.0, 760.0, 55.0, 12.0, 0)
    ok(v8c == 67.0, 'P8: a NaN sum is replaced by the floor [85E4] (0x0BE960)')
    # the addend [5D90] is never 0 on a pass: 0x014E58, called at 014404 right before 0x014DEE (014408) in
    # 0x01436E, stores record 0x0AAA34([6624]) -- 28 at or below 800 rev/min .. 54 at or above 6400
    ok(U16(REAL, 0x014404) == 0xB528 and 0x014404 + 4 + 2 * 0x528 == 0x014E58, 'P8: 014404 bsr 0x014E58')
    ok(U16(REAL, 0x014408) == 0xB4F1 and 0x014408 + 4 + 2 * 0x4F1 == 0x014DEE, 'P8: 014408 bsr 0x014DEE')
    t90 = DT.read_table(REAL, 0x0AAA34)
    ok(t90['axes']['x'][0] == 800.0 and t90['axes']['x'][-1] == 6400.0 and t90['values'][0] == 28.0
       and t90['values'][-1] == 54.0 and min(t90['values']) == 28.0, 'P8: record 0x0AAA34 runs 28 .. 54 over 800 .. 6400')
    for img in (STOCK, REV_E):
        ok(DT.read_table(img, 0x0AAA34) == t90, 'P8: record 0x0AAA34 identical in the three bins')
    for nv, want in ((500.0, 28.0), (800.0, 28.0), (3000.0, 39.0), (6400.0, 54.0), (7000.0, 54.0)):
        e = machine(REAL)
        e.ram_u32(A_N, f2b(nv))
        e.call(0x014E58)
        ok(e.read_f32(0xFFFF5D90) == want and e.read_f32(0xFFFF5E1C) == want, f'P8: [5D90] at {nv}')
    print('    [5D90] = record 0x0AAA34([6624]) (0x014E58, called right before 0x014DEE): 28 at <= 800 rev/min .. 39 at 3000')
    print('      .. 54 at >= 6400: [5D8C] is always at least 28 above max([8558] + pressure term, [85E4])')
    print(f'    {n} cases: [5D8C] = 0 when byte [64F5] == 1, else max([8558] + max(([620C] - [5CA8]) * {k26:.2f}, 0), [85E4]) + [5D90];')
    print('      byte [5D28] = clamp(trunc([5D8C] / 1.6 + 0.5), 0, 255); nothing is sent when 0x016708 returns non-zero')
    print('      or while the slot bit is still set in word 0xFFFFD022')
    # the caller's divider and the start delay: 0x01430A with the REAL 0x0166BA, from zero-filled RAM (the state
    # after any reset). 0x0166BA returns 1 on calls 1..189 and 0 from call 190 on (its counter saturates at 255);
    # byte [5DF3] keeps counting meanwhile, so the group goes out on call 190 itself and then on every 10th call.
    ok(REAL[0x0C1492] == STOCK[0x0C1492] == REV_E[0x0C1492] == 190, 'P8: ROM byte 0x0C1492')
    e = PEmu(REAL)
    sent, alt, slow, res = [], [], [], []
    calls = [0]
    e.stub(0x014540, fn=lambda em: sent.append(calls[0]))
    e.stub(0x0BF66E, fn=lambda em: alt.append(calls[0]))
    e.stub(0x014A18, fn=lambda em: slow.append(calls[0]))
    for adr in (0x01469A, 0x01497C, 0x014BEE):
        e.stub(adr)
    for a in list(range(0xFFFF5DF0, 0xFFFF5E00)) + list(range(0xFFFF5E48, 0xFFFF5E58)):
        e.ram_u8(a, 0)
    for i in range(1, 301):
        calls[0] = i
        e.steps = 0
        e.call(0x01430A)
        res.append(e.read_u8(0xFFFF5E53))
    ok(res[:189] == [1] * 189 and res[189:] == [0] * 111, 'P8: 0x0166BA returns 1 on calls 1..189, 0 from call 190')
    ok(sent == list(range(190, 301, 10)), f'P8: 0x014540 runs on calls {sent}')
    ok(slow == [190, 240, 290], f'P8: 0x014A18 (the 50-call group) runs on calls {slow}')
    ok(alt == [], 'P8: 0x0BF66E not called with bit 0 of byte [5DFD] clear')
    ok(e.read_u8(0xFFFF5E50) == 0xFF and e.read_u8(0xFFFF5E51) == 0x00 and e.read_u8(0xFFFF5E52) == 0xFF,
       'P8: the start counter saturates at 255 (value : ~value word [5E50], plain copy [5E52])')
    e.ram_u8(0xFFFF5DFD, 1)
    sent.clear()
    for i in range(301, 321):
        calls[0] = i
        e.steps = 0
        e.call(0x01430A)
    ok(sent == [] and alt == [310, 320], f'P8: bit 0 of byte [5DFD] replaces 0x014540 by 0x0BF66E ({alt})')
    print('    0x01430A with the real 0x0166BA from zero-filled RAM: nothing on calls 1..189, 0x014540 on call 190 and then')
    print('      on every 10th call (200, 210, ..); with bit 0 of byte [5DFD] set 0x0BF66E runs instead (fixed ROM bytes)')
    # the record table 0x063690 that 0x016544 hands to 0x005C84 (r5 = table, r6 = 19): first long and byte +4
    ids = [(U32(REAL, 0x063690 + 16 * i), REAL[0x063690 + 16 * i + 4], REAL[0x063690 + 16 * i + 5]) for i in range(19)]
    ok([i[0] for i in ids] == [0x411, 0x501, 0x512, 0x410, 0x420, 0x412, 0x601, 0x600, 0x514, 0x422, 0x421, 0x513,
                               0x7E8, 0x7DF, 0x7E0, 0x7E8, 0x620, 0x515, 0x520], 'P8: first longs of table 0x063690')
    ok(all((b4 == 0) == (ident in (0x410, 0x411, 0x412, 0x600, 0x601, 0x7E8)) for ident, b4, _ in ids),
       'P8: byte +4 is 0 for 0x410 / 0x411 / 0x412 / 0x600 / 0x601 / 0x7E8 and 1 for the other records')
    ok(REAL[0x063690:0x0637C0] == STOCK[0x063690:0x0637C0] == REV_E[0x063690:0x0637C0], 'P8: table identical in three bins')
    print('    table 0x063690, 19 records (first long : byte +4 : slot): '
          + ' '.join(f'{a:03X}:{b}:{c}' for a, b, c in ids))
    # every call site of the transmit function 0x005FD8 passes a record with byte +4 = 0 (ROM bytes only: the r4
    # literal, the call literal, the jsr / jmp that follows), and no byte +4 = 1 record has a literal of its own
    sites = {0x014678: 0x0636C0, 0x0BF692: 0x0636C0, 0x01495E: 0x063690, 0x0149FC: 0x0636E0, 0x014C88: 0x0636F0,
             0x014BD4: 0x063700, 0x09D100: 0x063780, 0x09D7F6: 0x063780}
    for a, ra in sites.items():
        w0, w1 = U16(REAL, a), U16(REAL, a + 2)
        ok(w0 >> 8 == 0xD4 and U32(REAL, ((a + 4) & ~3) + (w0 & 0xFF) * 4) == ra, f'P8: {a:06X} loads r4 = record {ra:06X}')
        ok(w1 >> 12 == 0xD and U32(REAL, ((a + 6) & ~3) + (w1 & 0xFF) * 4) == 0x005FD8, f'P8: {a:06X} + 2 loads 0x005FD8')
        rn = (w1 >> 8) & 0xF
        ok(any(U16(REAL, a + 4 + 2 * j) in (0x400B | (rn << 8), 0x402B | (rn << 8)) for j in range(5)),
           f'P8: jsr / jmp @r{rn} after {a:06X}')
        ok(REAL[ra + 4] == 0, f'P8: record {ra:06X} has byte +4 = 0')
    ok(sorted({U32(REAL, ra) for ra in sites.values()}) == [0x410, 0x411, 0x412, 0x600, 0x601, 0x7E8],
       'P8: the records handed to 0x005FD8')
    lit = set()
    for a in range(0, len(REAL) - 3, 2):
        v = U32(REAL, a)
        if 0x063690 < v < 0x0637C0 and (v - 0x063690) % 16 == 0:
            lit.add(v)
    ok(lit == {0x0636C0, 0x0636E0, 0x0636F0, 0x063700, 0x063780} and all(REAL[v + 4] == 0 for v in lit),
       'P8: only byte +4 = 0 records have a literal of their own')
    print('    all eight call sites of 0x005FD8 pass a record with byte +4 = 0 (0x410 x2, 0x411, 0x412, 0x600, 0x601,')
    print('      0x7E8 x2); no record with byte +4 = 1 has a literal of its own in the image')
    # the SSM getters of ids 0x0E / 0x0F pack [6624]
    ok(U32(REAL, 0x06423C + 4 * 0x0E) == 0x05D334 and U32(REAL, 0x06423C + 4 * 0x0F) == 0x05D354, 'P8: getter table')
    for v in (0.0, 812.3, 3000.0, 6543.21):
        e = machine(REAL)
        e.ram_u32(A_N, f2b(v))
        e.ram_u32(A_REC2, f2b(1.0))
        e.call(0x05D334)
        hi = e.R[0]
        e.call(0x05D354)
        lo = e.R[0] & 0xFF
        ok(hi * 256 + lo == int(v / 0.25 + 0.5), f'P8: SSM 0x0E/0x0F at {v}')
    print('    getters 0x05D334 / 0x05D354 (table 0x06423C entries 0x0E / 0x0F): 0x05D334 returns the high byte and')
    print('      0x05D354 the whole 16-bit value (the low byte is used) of trunc([6624] / 0.25 + 0.5): the cell behind')
    print('      those two ids is [6624], not [679C]')


# --------------------------------------------------------------------------------------------------
# P10  [80DC] with the whole chain running, for three ASSUMED tick lengths
# --------------------------------------------------------------------------------------------------
def check_chain():
    print('P10 [80DC] on a steady mode-1 ramp with the whole chain running (0x023286 and 0x043368 once per 180 degrees,')
    print('    0x0238B2 every 8 ticks, 0x023434 every 32 ticks). THE TICK LENGTH IS NOT IN THE BYTES: three assumed values.')
    t = DT.read_table(REAL, 0x0AE260)
    xs, ys = t['axes']['x'], t['values']
    slopes = [(ys[i + 1] - ys[i]) / (xs[i + 1] - xs[i]) for i in range(len(xs) - 1)]
    ok(all(abs(sl - 32.0 / 450.0) < 1e-5 for sl in slopes) and xs[0] == -40.0 and xs[-1] == 40.0,
       'P10: record 0x0AE260 has one slope, 0.0711 per rev/min, between -40 and +40')
    print(f'    record 0x0AE260: uniform slope {slopes[0]:.4f} per rev/min of [6650], ends {ys[0]:.3f} / {ys[-1]:.3f} at -40 / +40')

    def chain(tick, a, n0, n1):
        e = seq_machine(True, n0)
        if a < 0:
            e.ram_u8(0xFFFF67E1, 1)
        e.ram_u8(0xFFFF5FB8, 0)
        for adr in range(0xFFFF664C, 0xFFFF66C4):
            e.ram_u8(adr, 0)
        for adr in range(0xFFFF80DC, 0xFFFF80E8):
            e.ram_u8(adr, 0)
        e.ram_u32(0xFFFF67C0, f2b(n0))
        e.ram_u32(0xFFFF67C4, f2b(n0))
        for _ in range(14):
            e.call(0x0238B2)
        c = Crank(n0, a)
        k = 0
        rows = []
        while True:
            r = c.next()
            if r is None:
                break
            cnt, ntrue = r
            if (a > 0 and ntrue > n1) or (a < 0 and ntrue < n1):
                break
            while (k + 1) * tick <= c.t:                 # the timer tasks that fall before this crank event
                k += 1
                e.steps = 0
                if k % 8 == 5:
                    e.call(0x0238B2)
                if k % 32 == 13:
                    e.call(0x023434)
            feed(e, cnt)
            e.steps = 0
            e.call(0x023286)
            e.call(0x043368)
            rows.append((e.read_f32(A_N), e.read_u8(A_MODE), e.read_f32(0xFFFF6650), e.read_f32(0xFFFF80E0),
                         e.read_f32(0xFFFF6654) - e.read_f32(0xFFFF668C), e.read_f32(0xFFFF80DC)))
        return rows

    res = {}
    for tick in (0.0005, 0.001, 0.002):
        for a in (500.0, 1000.0, 2000.0):
            rows = chain(tick, a, 1800.0, 4200.0)
            ok(all(r[1] == 1 for r in rows), 'P10: mode 1 on the ramp')
            win = [r for r in rows if 2600.0 <= r[0] <= 3800.0]
            # the two terms: [80E0] has the sign of the change of [6794], -0.02 * ([6624] - [679C]) the opposite one
            ok(all(r[3] > 0.0 and r[4] > 0.0 for r in win), 'P10: accelerating: [80E0] > 0 and [6624] - [679C] > 0')
            ok(all(abs(r[5] - max(-0.5, min(0.5, r[3] - 0.02 * r[4]))) < 2e-3 for r in win), 'P10: [80DC] from its two terms')
            res[(tick, a)] = (min(r[5] for r in win), max(r[5] for r in win),
                              min(r[3] for r in win), max(r[3] for r in win),
                              min(-0.02 * r[4] for r in win), max(-0.02 * r[4] for r in win))
    print('      tick (assumed)  a rev/min/s   [80E0] min..max     -0.02 * ([6624] - [679C])     [80DC] min..max   (2600..3800 rev/min)')
    for (tick, a), v in res.items():
        print(f'      {tick * 1000:6.1f} ms     {a:9.0f}      {v[2]:+.3f} .. {v[3]:+.3f}      {v[4]:+.3f} .. {v[5]:+.3f}          '
              f'{v[0]:+.3f} .. {v[1]:+.3f}')
    for tick in (0.0005, 0.001, 0.002):
        ok(res[(tick, 2000.0)][0] == -0.5 and res[(tick, 2000.0)][1] == -0.5,
           'P10: at +2000 rev/min/s the speed term outweighs the saturated table: [80DC] = -0.5 for any tick length')
    ok(res[(0.0005, 500.0)][1] < 0.0 and res[(0.002, 500.0)][0] > 0.0,
       'P10: at +500 rev/min/s the SIGN of [80DC] depends on the assumed tick length')
    ok(res[(0.001, 500.0)][0] < 0.0 < res[(0.001, 500.0)][1], 'P10: at 1 ms and +500 the two terms nearly cancel')
    rows = chain(0.001, -1000.0, 4300.0, 2000.0)
    win = [r for r in rows if 2600.0 <= r[0] <= 3800.0]
    ok(all(r[3] < 0.0 and r[4] < 0.0 for r in win), 'P10: decelerating: both terms change sign')
    print('    The two terms of [80DC] have OPPOSITE signs on a steady ramp and the same order of size; which one wins below')
    print('    about 1500 rev/min/s depends on the tick length. ([6650] steps between two values on a ramp, because a')
    print('    32-tick window holds a varying whole number of 180-degree calls; hence the min..max ranges.)')


# --------------------------------------------------------------------------------------------------
# P11  the guards on the two g/rev stores of 0x01FE46 (review C15)
# --------------------------------------------------------------------------------------------------
def check_grev():
    print('P11 0x01FE46 (whole function, zero-filled RAM, airflow 40 g/s through [69F4]): the two g/rev stores')

    def run(n_bits, s_bits):
        e = machine(REAL)
        for a in range(0xFFFF4000, 0xFFFFBFA0):          # the state after a reset (poweron_state_trace.txt)
            e.ram[a - E.RAM_LO] = 0
            e.init[a - E.RAM_LO] = 1
        e.ram_u32(A_N, n_bits)
        e.ram_u32(A_REC2, s_bits)
        e.ram_u32(0xFFFF63E0, f2b(5.5))
        e.ram_u32(0xFFFF63DC, f2b(6.5))
        e.ram_u32(0xFFFF69F4, f2b(40.0))
        e.call(0x01FE46)
        return e

    lim = F(REAL, 0x020384)
    ok(lim == 8.0 and F(REV_E, 0x020384) == 8.0 and F(STOCK, 0x020384) == 4.0, 'P11: pool word 0x020384')
    n = 0
    for nv, sv in ((3000.0, 2900.0), (0.1, 2900.0), (3000.0, 0.1), (0.0, 0.0), (0.1953125, 0.1953125), (0.2, 0.2),
                   (None, 2900.0), (3000.0, None)):
        e = run(NAN if nv is None else f2b(nv), NAN if sv is None else f2b(sv))
        ok(e.read_f32(0xFFFF63C4) == 40.0, 'P11: [63C4]')
        for val, cell, keep in ((nv, 0xFFFF63E0, 5.5), (sv, 0xFFFF63DC, 6.5)):
            if val is not None and val > 0.1953125:
                ok(cell in e.writes and abs(e.read_f32(cell) - min(40.0 * 60.0 / val, lim)) < 1e-5,
                   f'P11: {cell:08X} = min([63C4] * 60 / speed, 8.0) at {val}')
            else:
                ok(cell not in e.writes and e.read_f32(cell) == keep, f'P11: {cell:08X} is NOT written at {val}')
        n += 1
    print(f'    {n} cases: [63E0] is stored only when [6624] > 0.1953125 and [63DC] only when [679C] > 0.1953125;')
    print('      at or below that (or NaN) the cell keeps its previous value')


# --------------------------------------------------------------------------------------------------
def check_coverage():
    print('P9  coverage of the modelled functions')
    import sh2e_disasm as D
    spans = {0x023286: (0x023286, 0x0232A2), 0x0232A6: (0x0232A6, 0x023434), 0x02362C: (0x02362C, 0x023762),
             0x023762: (0x023762, 0x0238B2), 0x0235F8: (0x0235F8, 0x02362C), 0x0238B2: (0x0238B2, 0x0238EA),
             0x023434: (0x023434, 0x023458), 0x043368: (0x043368, 0x0433F6)}
    pools = {0x023762: [(0x0237BC, 0x023858)]}
    allx = set()
    for s in COV.values():
        allx |= s
    for ent, (lo, hi) in spans.items():
        want = [a for a in range(lo, hi, 2) if not any(p0 <= a < p1 for p0, p1 in pools.get(ent, []))]
        miss = [a for a in want if a not in allx]
        ok(not miss, f'P9: {ent:06X} not executed: ' + ' '.join(f'{a:06X}' for a in miss[:12]))
        print(f'    0x{ent:06X}: all {len(want)} instructions executed')
    del D


def main():
    check_0232A6()
    check_02362C()
    check_023762()
    check_023286()
    check_sequences()
    check_small()
    check_readers()
    check_frame()
    check_chain()
    check_grev()
    check_coverage()
    print(f'OK  {CHECKS[0]} asserted checks; model-vs-ROM cases per function: '
          + ', '.join(f'0x{k:06X} {v}' for k, v in sorted(STATS.items())))


if __name__ == '__main__':
    main()
