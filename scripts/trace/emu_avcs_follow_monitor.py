#!/usr/bin/env python3
"""Emulation checks for the cam target-following monitor 0x090930 (batch 7, cluster 2, first family): the code
that reports DTC records 20 / 21 (P0011 / P0021 by the record table of dtc_flag_bytes_trace.txt).

    python3 scripts/trace/emu_avcs_follow_monitor.py           # exit 0, about a minute
    python3 scripts/trace/emu_avcs_follow_monitor.py --quick

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/avcs_follow_monitor_trace.txt.

The model (functions m_*) is a transcription of 0x09111A / 0x091128, 0x090A2C, 0x090966, 0x090E2A, 0x090B38,
0x090BE0, 0x090DC8, 0x090AFC and the entry 0x090930.  ROM and model start from the same random RAM; every RAM
byte either writes is compared, and so is every call that leaves the family:
    0x0582D2(75)      the per-monitor enable list -- STUBBED (its body 0x0A6742 is not decoded); the stub's
                      return value is an input of the case
    0x058318(...)     the result recorder -- STUBBED, arguments compared (r4, r5, r6, r7 and the stacked word)
    0x09ED90 / 0x09EDEC   DTC report "fail" / "pass" -- STUBBED, the record number compared
Run for real inside the emulator: 0x0584C8 (byte [AE09]), 0x0582AC (byte [36F4]), 0x022F92 (byte [65F6]),
0x0BEAB0, 0x0BE554.

Passes
  A   static, three bins: code, calibration, pointer records identical; the constants quoted in the trace.
  B   each function alone;  C  the whole pass 0x090930;  D  instruction coverage of the family.
  E   scenarios on the model + ROM together: a healthy cam (pass after one window), a cam that lags by a fixed
      error (fail when the summed error passes the threshold), a moving target (the window does not advance).
"""
import hashlib
import os
import random
import struct
import sys
import time
from fractions import Fraction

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
RNG = random.Random(2026121902)
NCASE = 0
T0 = time.time()
M32 = 0xFFFFFFFF
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000
REC = (0x0982F4, 0x098354)                # per-channel pointer records
RES = (0x098344, 0x0983A4)                # per-channel result-byte records
DTC = (20, 21)


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def s16(x):
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


def s8(x):
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def calf(a):
    return struct.unpack_from('>f', ROM, a)[0]


def calb(a):
    return struct.unpack_from('>I', ROM, a)[0]


def calw(a):
    return struct.unpack_from('>h', ROM, a)[0]


def ptr(rec, off):
    return struct.unpack_from('>I', ROM, rec + off)[0]


def fadd(a_bits, b_bits):
    """Single-precision add, rounded toward zero (the SH7058 FPU has no other mode)."""
    a, b = b2f(a_bits), b2f(b_bits)
    if a != a or b != b or a in (float('inf'), float('-inf')) or b in (float('inf'), float('-inf')):
        return f2b(a + b)
    q = Fraction(a) + Fraction(b)
    return E.rz_bits(q) if q != 0 else f2b(a + b)


def fsub(a_bits, b_bits):
    return fadd(a_bits, b_bits ^ 0x80000000)


def scaled(x_bits):
    """trunc(clamp(x / 0.5, -32768, 32767)) as 0x090BE0 does it; x / 0.5 is exact."""
    v = b2f(x_bits) / 0.5
    if not (32767.0 > v):
        v = 32767.0
    elif not (v > -32768.0):
        v = -32768.0
    return int(v)                           # toward zero


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(a, 0)
    def s8(self, a): return s8(self.u8(a))
    def u16(self, a): return (self.u8(a) << 8) | self.u8(a + 1)
    def s16(self, a): return s16(self.u16(a))
    def u32(self, a): return (self.u16(a) << 16) | self.u16(a + 2)
    def f(self, a): return b2f(self.u32(a))

    def put(self, a, n, v):
        for i in range(n):
            byte = (v >> (8 * (n - 1 - i))) & 0xFF
            self.b[a + i] = byte
            self.w[a + i] = byte

    def w8(self, a, v): self.put(a, 1, v)
    def w16(self, a, v): self.put(a, 2, v)
    def w32(self, a, v): self.put(a, 4, v)


def add_sat16(a, b):
    return min((a & 0xFFFF) + (b & 0xFFFF), 0xFFFF)


# ---- the model -------------------------------------------------------------------------------------------
def m_091128(m, ch):
    rec = REC[ch]
    tgt = m.u32(A | (0x9244 if ch == 0 else 0x9248))
    if not (calf(0x0C54F8) > m.f(A | 0x6624)):
        m.w32(ptr(rec, 44), fsub(tgt, m.u32(ptr(rec, 40))))
    m.w32(ptr(rec, 40), tgt)


def m_09111A(m):
    m_091128(m, 0)
    m_091128(m, 1)


def m_090A2C(m):
    if m.u8(A | 0x65F6) == 1:
        m.w8(A | 0xAC07, 0)
        m.w32(A | 0xAC0C, 0)
        m.w32(A | 0xAC28, 0)
        return
    if m.s8(A | 0xAC07) == 1 or m.u8(A | 0x91F9) != 1:
        return
    s0 = fadd(m.u32(A | 0xAC0C), m.u32(A | 0x9244))
    m.w32(A | 0xAC0C, s0)
    s1 = fadd(m.u32(A | 0xAC28), m.u32(A | 0x9248))
    m.w32(A | 0xAC28, s1)
    lim = calf(0x0C54C4)
    if not (lim > b2f(s0)) and not (lim > b2f(s1)):
        m.w8(A | 0xAC07, 1)


def m_090966(m, lst):
    en = 1 if m.s8(A | 0xAE09) == 1 else 0
    d0, d1 = abs(m.f(A | 0xAC08)), abs(m.f(A | 0xAC24))
    if (en == 1 and s8(lst) == 1 and m.f(A | 0x6350) > calf(0x0C54B8)
            and not (calf(0x0C54BC) > m.f(A | 0x6624)) and m.u8(A | 0x91F9) == 1 and m.u8(A | 0xAC07) == 1):
        m.w8(A | 0xAC05, 1)
        if calf(0x0C54C0) > d0 and calf(0x0C54C0) > d1:
            cnt = m.u16(A | 0xAC60)
            if cnt >= (calw(0x0C49BC) & 0xFFFF):
                m.w8(A | 0xAC06, 1)
            m.w16(A | 0xAC60, add_sat16(cnt, 1))
            return
    else:
        m.w8(A | 0xAC05, 0)
    m.w8(A | 0xAC06, 0)
    m.w16(A | 0xAC60, 0)


def m_090E2A(m):
    code = m.u8(A | 0x36F4)
    alt = code == 0xA5                       # 0x0582AC returns 2
    m.w16(A | 0xAC00, calw(0x0C49C4 if alt else 0x0C49C2))
    base = 0x0C54E8 if alt else 0x0C54D8
    for i, dst in enumerate((0xAC10, 0xAC14, 0xAC2C, 0xAC30)):
        m.w32(A | dst, calb(base + 4 * i))


def m_090B38(m, ch):
    rec, res = REC[ch], RES[ch]
    err = m.f(A | (0x91A4 if ch == 0 else 0x91A8))
    pos = m.f(A | (0x9164 if ch == 0 else 0x9168))
    p0, p4 = ptr(rec, 0), ptr(rec, 4)
    if m.s8(A | 0xAC05) != 1:
        m.w16(p0, 0)
        m.w16(p4, 0)
        return
    if err > calf(0x0C54D0) or calf(0x0C54CC) > err:
        m.w16(p4, 0)
        if calf(0x0C54C8) > pos:
            m.w16(p0, 0)
        else:
            cnt = m.s16(p0)
            if (cnt & M32) >= (calw(0x0C49BE) & M32):
                m.w8(ptr(res, 0), 1)
            m.w16(p0, add_sat16(cnt, 1))
    else:
        m.w16(p0, 0)
        cnt = m.s16(p4)
        if (cnt & M32) >= (calw(0x0C49C0) & M32):
            m.w8(ptr(res, 4), 1)
        m.w16(p4, add_sat16(cnt, 1))


def m_090BE0(m, ch, calls):
    rec, res = REC[ch], RES[ch]
    err = m.u32(A | (0x91A4 if ch == 0 else 0x91A8))
    tgt = m.f(A | (0x9244 if ch == 0 else 0x9248))
    if m.s8(A | 0xAC06) != 1:
        return
    p8, p16, p20 = ptr(rec, 8), ptr(rec, 16), ptr(rec, 20)
    if (m.s16(p8) & M32) >= (m.s16(A | 0xAC00) & M32):
        pos, post = m.u32(p16), m.u32(ptr(rec, 24))
        neg, negt = m.u32(p20), m.u32(ptr(rec, 28))
        if b2f(pos) > b2f(post) or b2f(negt) > b2f(neg):
            m.w8(ptr(res, 8), 1)
        else:
            m.w8(ptr(res, 12), 1)
        calls.append(('rec', ptr(rec, 64), ptr(rec, 48), scaled(pos) & M32, ptr(rec, 56), scaled(post) & 0xFFFF))
        calls.append(('rec', ptr(rec, 68), ptr(rec, 52), scaled(neg) & M32, ptr(rec, 60), scaled(negt) & 0xFFFF))
        m.w16(p8, 0)
        m.w32(p16, 0)
        m.w32(p20, 0)
        return
    if abs(tgt) > calf(0x0C54D4):
        if 0.0 > b2f(err):
            m.w32(p20, fadd(m.u32(p20), err))
        else:
            m.w32(p16, fadd(m.u32(p16), err))
        m.w16(p8, add_sat16(m.u16(p8), 1))


def m_090DC8(m, ch, calls):
    res = RES[ch]
    b = [ptr(res, 4 * i) for i in range(4)]
    if m.s8(b[0]) == 1 or m.s8(b[2]) == 1:
        calls.append(('fail', DTC[ch]))
        for a in (b[0], b[2], b[1], b[3]):
            m.w8(a, 0)
    if m.s8(b[1]) == 1 and m.s8(b[3]) == 1:
        calls.append(('pass', DTC[ch]))
        for a in (b[0], b[2], b[1], b[3]):
            m.w8(a, 0)


def m_090AFC(m, calls):
    m_090E2A(m)
    for ch in (0, 1):
        m_090B38(m, ch)
        m_090BE0(m, ch, calls)
        m_090DC8(m, ch, calls)


def m_090930(m, lst, calls):
    m_09111A(m)
    m_090A2C(m)
    m_090966(m, lst)
    m_090AFC(m, calls)


# ---- emulator side ---------------------------------------------------------------------------------------
RANGES = ((0xAC00, 0xAC64), (0x30DC, 0x313C))
FLOATS = (0x9244, 0x9248, 0x91A4, 0x91A8, 0x9164, 0x9168, 0x6350, 0x6624)
INTERESTING = (0.0, -0.0, 0.5, 1.0, 1.07, 1.0700001, -1.07, 3.0, 20.0, 27.0, 26.999, 60.0, 60.001, 100.0, 100.001,
               -100.0, -100.001, 500.0, 499.9, 1300.0, 1299.9, 3000.0, -3000.0, 5300.0, 5300.5, -5300.0, -5300.5,
               8000.0, 7999.9, 16383.5, 16384.0, -16384.0, -16384.5, 1e9, -1e9)


def random_image():
    img = {}
    for lo, hi in RANGES:
        for off in range(lo, hi):
            img[A | off] = RNG.randrange(256)

    def put(off, n, v):
        for i in range(n):
            img[A | off + i] = (v >> (8 * (n - 1 - i))) & 0xFF

    def fl():
        r = RNG.random()
        if r < 0.5:
            return f2b(RNG.choice(INTERESTING))
        if r < 0.9:
            return f2b(RNG.uniform(-6000.0, 9000.0))
        return RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000, RNG.randrange(1 << 32)))

    for off in FLOATS + (0xAC08, 0xAC0C, 0xAC10, 0xAC14, 0xAC24, 0xAC28, 0xAC2C, 0xAC30, 0xAC40, 0xAC44, 0xAC48,
                         0xAC50, 0xAC54, 0xAC58):
        put(off, 4, fl())
    put(0x6350, 4, f2b(RNG.choice((20.0, 60.0, 60.5, 90.0))))
    put(0x6624, 4, f2b(RNG.choice((0.0, 499.0, 500.0, 1299.0, 1300.0, 2500.0))))
    for off in (0xAC00, 0xAC18, 0xAC1A, 0xAC34, 0xAC36, 0xAC4C, 0xAC4E, 0xAC5C, 0xAC5E, 0xAC60):
        put(off, 2, RNG.choice((0, 1, 15, 16, 17, 46, 47, 48, 312, 313, 314, 468, 469, 470, 0x7FFF, 0x8000,
                                0xFFFE, 0xFFFF, RNG.randrange(0x10000))))
    for off in (0xAC05, 0xAC06, 0xAC07, 0xAC1C, 0xAC1D, 0xAC1E, 0xAC1F, 0xAC20, 0xAC21, 0xAC38, 0xAC39, 0xAC3A,
                0xAC3B, 0xAC3C, 0xAC3D):
        put(off, 1, RNG.choice((0, 1, 1, 0, 2, 0xFF)))
    img[A | 0x91F9] = RNG.choice((1, 1, 1, 0, 2))
    img[A | 0xAE09] = RNG.choice((1, 1, 1, 0, 2))
    img[A | 0x36F4] = RNG.choice((0, 0, 0xFF, 0xA5, 1))
    img[A | 0x65F6] = RNG.choice((0, 0, 0, 1, 2))
    return img


def new_emu(img, lst, calls):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte
    e.stub(0x0582D2, r0=lst & M32)
    e.stub(0x058318, fn=lambda em: calls.append(('rec', em.R[4], em.R[5], em.R[6], em.R[7],
                                                 em.read_u32(em.R[15]) & 0xFFFF)))
    e.stub(0x09ED90, fn=lambda em: calls.append(('fail', em.R[4])))
    e.stub(0x09EDEC, fn=lambda em: calls.append(('pass', em.R[4])))
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()
FUNCS = [   # ROM entry, regs, model call
    (0x09111A, {}, lambda m, lst, c: m_09111A(m)),
    (0x090A2C, {}, lambda m, lst, c: m_090A2C(m)),
    (0x090966, {}, lambda m, lst, c: m_090966(m, lst)),
    (0x090E2A, {}, lambda m, lst, c: m_090E2A(m)),
    (0x090B38, {4: REC[0], 5: RES[0], 6: 0}, lambda m, lst, c: m_090B38(m, 0)),
    (0x090B38, {4: REC[1], 5: RES[1], 6: 1}, lambda m, lst, c: m_090B38(m, 1)),
    (0x090BE0, {4: REC[0], 5: RES[0], 6: 0}, lambda m, lst, c: m_090BE0(m, 0, c)),
    (0x090BE0, {4: REC[1], 5: RES[1], 6: 1}, lambda m, lst, c: m_090BE0(m, 1, c)),
    (0x090DC8, {4: RES[0], 5: 20}, lambda m, lst, c: m_090DC8(m, 0, c)),
    (0x090DC8, {4: RES[1], 5: 21}, lambda m, lst, c: m_090DC8(m, 1, c)),
    (0x090AFC, {}, lambda m, lst, c: m_090AFC(m, c)),
    (0x090930, {}, lambda m, lst, c: m_090930(m, lst, c)),
]


def compare(entry, regs, model, img, lst, tag):
    calls_e, calls_m = [], []
    e = new_emu(img, lst, calls_e)
    ok(e.call(entry, regs=regs) == 'return', f'{entry:#08x} returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    model(m, lst, calls_m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    ok(calls_e == calls_m, f'{tag}: calls differ: {calls_e} / {calls_m}')
    return e, m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x090930, 0x091260), (0x0C54B0, 0x0C5510), (0x0C49B0, 0x0C49D0), (0x0982F0, 0x0983B4),
                       (0x0584C8, 0x0584D2), (0x0582AC, 0x0582E0), (0x0A6728, 0x0A6742)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
        ok(rom[0x0C474A] == 0, f'{name}: cal byte 0x0C474A (0 = the enable list is consulted)')
    want_f = {0x0C54B8: 60.0, 0x0C54BC: 1300.0, 0x0C54C0: 1.07, 0x0C54C4: 8000.0, 0x0C54C8: 27.0, 0x0C54CC: -100.0,
              0x0C54D0: 100.0, 0x0C54D4: 0.0, 0x0C54D8: 5300.0, 0x0C54DC: -5300.0, 0x0C54E0: 5300.0,
              0x0C54E4: -5300.0, 0x0C54E8: 3000.0, 0x0C54EC: -3000.0, 0x0C54F0: 3000.0, 0x0C54F4: -3000.0,
              0x0C54F8: 500.0}
    for a, v in want_f.items():
        ok(abs(calf(a) - v) < 1e-5 * max(1.0, abs(v)), f'float {a:#08x} = {calf(a)}')
    want_w = {0x0C49BC: 47, 0x0C49BE: 313, 0x0C49C0: 16, 0x0C49C2: 313, 0x0C49C4: 469}
    for a, v in want_w.items():
        ok(calw(a) == v, f'word {a:#08x} = {calw(a)}')
    ok([ptr(REC[0], 4 * i) & 0xFFFF for i in range(24)] ==
       [0xAC4C, 0xAC4E, 0xAC18, 0xAC1A, 0xAC40, 0xAC44, 0xAC10, 0xAC14, 0x30DC, 0x30E0, 0xAC48, 0xAC08, 0x30E4,
        0x30EC, 0x30F4, 0x30FC, 0x3104, 0x3108, 0xAC1C, 0xAC1D, 0xAC1E, 0xAC1F, 0xAC20, 0xAC21], 'record 0x0982F4')
    ok([ptr(REC[1], 4 * i) & 0xFFFF for i in range(24)] ==
       [0xAC5C, 0xAC5E, 0xAC34, 0xAC36, 0xAC50, 0xAC54, 0xAC2C, 0xAC30, 0x310C, 0x3110, 0xAC58, 0xAC24, 0x3114,
        0x311C, 0x3124, 0x312C, 0x3134, 0x3138, 0xAC38, 0xAC39, 0xAC3A, 0xAC3B, 0xAC3C, 0xAC3D], 'record 0x098354')


def pass_bc():
    n = 250 if QUICK else 2500
    for entry, regs, model in FUNCS:
        for i in range(n):
            img = random_image()
            lst = RNG.choice((1, 1, 1, 0, 2, 0xFF))
            compare(entry, regs, model, img, lst, f'{entry:#08x} case {i}')


def pass_b2():
    """Targeted: the steady-count arm of 0x090966 (all preconditions true, both target rates under 1.07)."""
    for d0 in (0.0, 1.0, 1.0699999, 1.07, -1.0, -1.07, 2.0):
        for d1 in (0.0, 1.069, 1.07, 5.0):
            for cnt in (0, 46, 47, 48, 0xFFFE, 0xFFFF):
                for cool in (60.0, 60.001):
                    for rpm in (1299.99, 1300.0):
                        img = random_image()

                        def put(off, n_, v):
                            for i in range(n_):
                                img[A | off + i] = (v >> (8 * (n_ - 1 - i))) & 0xFF
                        put(0xAC08, 4, f2b(d0))
                        put(0xAC24, 4, f2b(d1))
                        put(0xAC60, 2, cnt)
                        put(0x6350, 4, f2b(cool))
                        put(0x6624, 4, f2b(rpm))
                        img[A | 0x91F9] = img[A | 0xAE09] = img[A | 0xAC07] = 1
                        compare(0x090966, {}, lambda m, lst, c: m_090966(m, lst), img, 1,
                                f'0x090966 d0={d0} d1={d1} cnt={cnt} cool={cool} rpm={rpm}')


def pass_d():
    import json
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as FC          # noqa: E402
    c = FC.Census(ROM)
    c.lit_addrs = set()
    total, missing = 0, []
    for entry in (0x090930, 0x09111A, 0x091128, 0x090A2C, 0x090966, 0x090AFC, 0x090E2A, 0x090B38, 0x090BE0, 0x090DC8):
        end = int(by[entry]['end'], 16)
        _, visited, _ = c.walk(entry, commit=False, limit=20000)
        body = sorted(a for a in visited if entry <= a < end)
        ok(len(body) == by[entry]['insns'], f'{entry:#08x}: {len(body)} instructions, census {by[entry]["insns"]}')
        total += len(body)
        missing += [a for a in body if a not in EXECUTED]
    ok(not missing, f'never executed: {[hex(a) for a in missing]}')
    return total


def scenario(err0, err1, steps, moving=False, code=0):
    """ROM and model side by side from reset-zero RAM: warm engine, cams active, constant error per channel."""
    img = {}
    for lo, hi in RANGES:
        for off in range(lo, hi):
            img[A | off] = 0

    def putf(off, v):
        for i, byte in enumerate(struct.pack('>I', f2b(v))):
            img[A | off + i] = byte

    putf(0x6350, 90.0)
    putf(0x6624, 2500.0)
    putf(0x9164, 20.0)
    putf(0x9168, 20.0)
    putf(0x91A4, err0)
    putf(0x91A8, err1)
    img[A | 0x91F9], img[A | 0xAE09], img[A | 0x36F4], img[A | 0x65F6] = 1, 1, code, 0
    events = []
    for k in range(steps):
        tgt = 25.0 + (3.0 * (k % 2) if moving else 0.0)
        putf(0x9244, tgt)
        putf(0x9248, tgt)
        _e, m = compare(0x090930, {}, lambda mm, lst, c: (m_090930(mm, lst, c), events.extend((k, x) for x in c)),
                        img, 1, f'scenario pass {k}')
        img = dict(m.b)
    return events, img


def pass_e():
    # a healthy cam: no error, target 25.  [AC07] sets on pass 319 (the 320th: 320 * 25 = 8000); the steady flag
    # 47 passes later, on pass 366, when the window also starts; it holds 313 sums after pass 678 and is judged
    # on pass 679 (0-based): 680 passes of 64 ticks from a start.
    ev, img = scenario(0.0, 0.0, 800)
    verdicts = [(k, x) for k, x in ev if x[0] in ('fail', 'pass')]
    ok(verdicts[:2] == [(679, ('pass', 20)), (679, ('pass', 21))], f'healthy cam: {verdicts[:4]}')
    ok(all(x[0] != 'fail' for _k, x in ev), 'healthy cam never fails')
    # 16.9 degrees of standing error: 313 * 16.9 = 5289.7 < 5300 passes; 17.0 -> 5321 > 5300 fails
    ev, _ = scenario(16.9, -16.9, 800)
    ok([x for _k, x in ev if x[0] in ('fail', 'pass')][:2] == [('pass', 20), ('pass', 21)], f'16.9 deg: {ev[:6]}')
    ev, _ = scenario(17.0, -17.0, 800)
    ok([x for _k, x in ev if x[0] in ('fail', 'pass')][:2] == [('fail', 20), ('fail', 21)], f'17.0 deg: {ev[:6]}')
    # the 0xA5 mode: window 469, threshold 3000 -> 6.4 degrees
    ev, _ = scenario(6.3, 6.5, 1000, code=0xA5)
    ok([x for _k, x in ev if x[0] in ('fail', 'pass')][:2] == [('pass', 20), ('fail', 21)], f'0xA5 mode: {ev[:6]}')
    # a target that moves 3 degrees every pass: the steady flag never sets, nothing is judged
    ev, img = scenario(30.0, 30.0, 800, moving=True)
    ok(not ev and img[A | 0xAC06] == 0, f'moving target: {ev[:4]}')


def main():
    pass_a()
    pass_bc()
    pass_b2()
    pass_e()
    total = pass_d()
    print(f'coverage: all {total} instructions of the family executed')
    print(f'emu_avcs_follow_monitor: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
