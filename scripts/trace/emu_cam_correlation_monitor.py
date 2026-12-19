#!/usr/bin/env python3
"""Emulation checks for the cam reference learning and crank / cam correlation monitor 0x06E7D8 (batch 7,
cluster 2, third family): DTC records 117 / 116 (P0016 / P0018 by the record table of dtc_flag_bytes_trace.txt).

    python3 scripts/trace/emu_cam_correlation_monitor.py           # exit 0, about five minutes
    python3 scripts/trace/emu_cam_correlation_monitor.py --quick   # about three and a half minutes

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/cam_correlation_monitor_trace.txt.

ROM and a Python transcription of the twelve functions start from the same random RAM; every byte written and
every call that leaves the family is compared.  Stubbed: 0x0582D2(76) (the enable list, not decoded; its answer
is an input of the case), 0x09ED90 / 0x09EDEC (DTC "fail" / "pass"; the record number is compared).
The library routines 0x0BE830, 0x0BEA40, 0x0BE598, 0x0BE5D8, 0x0BE960, 0x0BE970, 0x0BE9A0 (decoded by the
function programme) are run from the ROM on both sides.

Passes: A static, three bins;  B each function and the whole pass;  C coverage;
D scenarios from a start: the reference is learned after a steady warm idle with both cam targets at 0; a rest
angle 9 degrees off the reference fails after 2,500 passes; a target above 0.01 at idle stops everything;
byte [8F15] == 90 zeroes the learned state and holds off learning, but the edge-angle half still fails.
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
RNG = random.Random(2026121904)
NCASE = 0
T0 = time.time()
M32 = 0xFFFFFFFF
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000
BANK = (0x097918, 0x097954)
COMMON = 0x097990
DTC = (117, 116)
ANGLE = 0x3B340000                        # 0.002746582 = 180 / 65536: degrees per count of a kept word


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


def calw(a):
    return struct.unpack_from('>h', ROM, a)[0]


def ptr(rec, off):
    return struct.unpack_from('>I', ROM, rec + off)[0]


def fadd(a_bits, b_bits):
    a, b = b2f(a_bits), b2f(b_bits)
    if a != a or b != b or abs(a) == float('inf') or abs(b) == float('inf'):
        return f2b(a + b)
    q = Fraction(a) + Fraction(b)
    return E.rz_bits(q) if q != 0 else f2b(a + b)


def fsub(a_bits, b_bits):
    return fadd(a_bits, b_bits ^ 0x80000000)


def fabs_bits(bits):
    return bits & 0x7FFFFFFF


def absdiff(a_bits, b_bits):
    """0x0BEAB0: |fr4 - fr5| (the sign bit cleared after a truncating subtract)."""
    return rom_f(0x0BEAB0, fr={4: a_bits, 5: b_bits})


_EMU = None
_CACHE = {}


def _rom(addr, r4, fr):
    global _EMU
    key = (addr, r4, tuple(sorted(fr.items())))
    if key in _CACHE:
        return _CACHE[key]
    if _EMU is None:
        _EMU = E.Emu(ROM)
    e = _EMU
    for k, v in fr.items():
        e.FR[k] = v
    assert e.call(addr, regs={4: r4}) == 'return'
    out = (e.R[0], e.FR[0])
    if len(_CACHE) < 300000:
        _CACHE[key] = out
    return out


def rom_r(addr, r4=0, fr=None):
    return _rom(addr, r4, fr or {})[0]


def rom_f(addr, r4=0, fr=None):
    return _rom(addr, r4, fr or {})[1]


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


def reached(m, counter, limit_word):
    """cmp/hs on two sign-extended words."""
    return (m.s16(counter) & M32) >= (limit_word & M32)


# ---- the model -------------------------------------------------------------------------------------------
def m_06E876(m, bank):
    rec = BANK[bank]
    raw = m.u32(A | (0x91AC if bank == 0 else 0x91B0))
    t1 = rom_f(0x0BE830, ptr(rec, 52), {4: m.u32(A | 0x6350)})
    t2 = rom_f(0x0BE830, ptr(rec, 56), {4: m.u32(A | 0x6624)})
    m.w32(ptr(rec, 0), fadd(fadd(raw, t1), t2))
    m.w32(ptr(rec, 4), rom_f(0x0BEA40, 0, {4: m.u32(ptr(rec, 0)), 5: m.u32(ptr(rec, 4)),
                                           6: struct.unpack_from('>I', ROM, 0x0C54FC)[0], 7: ANGLE}))


def m_06E864(m):
    m_06E876(m, 0)
    m_06E876(m, 1)


def m_06E8E0(m):
    en = m.s8(A | 0xAE09) == 1
    rpm = m.f(A | 0x6624)
    same1 = m.u8(A | 0x969C) == m.u8(A | 0x65BF)
    same2 = m.u8(A | 0x969D) == m.u8(A | 0x65C0)
    m.w16(A | 0x9688, add_sat16(m.u16(A | 0x9688), 1) if same1 else 0)
    m.w16(A | 0x968A, add_sat16(m.u16(A | 0x968A), 1) if same2 else 0)
    good = (en and m.u8(A | 0x65BD) == 1 and m.u8(A | 0x9124) == 1
            and not (calf(0x0C5500) > rpm) and calf(0x0C5504) > rpm
            and m.u16(A | 0x67EE) >= (calw(0x0C49C6) & 0xFFFF)
            and same1 and m.u16(A | 0x9688) >= (calw(0x0C49C8) & 0xFFFF)
            and same2 and m.u16(A | 0x968A) >= (calw(0x0C49C8) & 0xFFFF))
    m.w8(A | 0x967A, 1 if good else 0)
    m.w8(A | 0x969C, m.u8(A | 0x65BF))
    m.w8(A | 0x969D, m.u8(A | 0x65C0))


def m_06EA58(m, lst):
    c = COMMON
    p68, p72, f44, f36, f40 = ptr(c, 68), ptr(c, 72), ptr(c, 44), ptr(c, 36), ptr(c, 40)
    cool = m.f(A | 0x6350)
    learned = m.s8(ptr(c, 64))
    lim = calf(0x0C5508)
    if (m.s8(A | 0x967A) == 1 and s8(lst) == 1 and 0.01 > m.f(A | 0x9244) and 0.01 > m.f(A | 0x9248)
            and lim > abs(m.f(A | 0x915C)) and lim > abs(m.f(A | 0x9160))):
        if calf(0x0C550C) > cool:
            m.w16(p68, 0)
            m.w8(f44, 0)
        else:
            if reached(m, p68, calw(0x0C49CA)):
                m.w8(f44, 1)
            m.w16(p68, add_sat16(m.u16(p68), 1))
        if calf(0x0C5510) > cool:
            m.w16(p72, 0)
            m.w8(f36, 0)
            m.w8(f40, 0)
        else:
            if reached(m, p72, calw(0x0C49CA)):
                m.w8(f36, 1)
            if learned == 1:
                if reached(m, p72, calw(0x0C49CA)):
                    m.w8(f40, 1)
            else:
                m.w8(f40, 0)
            m.w16(p72, add_sat16(m.u16(p72), 1))
    else:
        m.w16(p68, 0)
        m.w16(p72, 0)
        m.w8(f44, 0)
        m.w8(f36, 0)
        m.w8(f40, 0)


def m_06EBBE(m, bank):
    rec, c = BANK[bank], COMMON
    ref = rom_f(0x0BE598, m.u16(ptr(rec, 28)), {4: ANGLE, 5: 0})
    d = b2f(absdiff(m.u32(ptr(rec, 4)), ref))
    thr = calf(ptr(c, 76))
    p32 = ptr(rec, 32)
    if m.s8(ptr(c, 40)) == 1:
        if d > thr:
            if reached(m, p32, calw(0x0C49CC)):
                m.w8(ptr(rec, 8), 1)
            m.w16(p32, add_sat16(m.u16(p32), 1))
        else:
            m.w16(p32, 0)
            m.w8(ptr(rec, 12), 1)
            m.w8(ptr(rec, 16), 1)
    else:
        m.w16(p32, 0)
    if d > thr:
        m.w8(ptr(rec, 16), 0)


def m_06EBAE(m):
    m_06EBBE(m, 0)
    m_06EBBE(m, 1)


def m_06EC64(m, bank):
    rec, c = BANK[bank], COMMON
    x = m.f(A | (0x9154 if bank == 0 else 0x9158))
    p36, p40 = ptr(rec, 36), ptr(rec, 40)
    if m.s8(ptr(c, 44)) != 1:
        m.w16(p36, 0)
        m.w16(p40, 0)
        return
    if calf(ptr(rec, 44)) > x or x > calf(ptr(rec, 48)):
        if reached(m, p36, calw(ptr(c, 84))):
            m.w8(ptr(rec, 20), 1)
        m.w16(p36, add_sat16(m.u16(p36), 1))
        m.w16(p40, 0)
    else:
        if reached(m, p40, calw(ptr(c, 88))):
            m.w8(ptr(rec, 24), 1)
        m.w16(p40, add_sat16(m.u16(p40), 1))
        m.w16(p36, 0)


def m_06EC4E(m):
    m_06EC64(m, 0)
    m_06EC64(m, 1)


def m_06ED64(m, bank, calls):
    rec = BANK[bank]
    b = [ptr(rec, o) for o in (8, 20, 12, 24)]
    if m.s8(b[0]) == 1 or m.s8(b[1]) == 1:
        calls.append(('fail', DTC[bank]))
        for a in b:
            m.w8(a, 0)
    if m.s8(b[2]) == 1 and m.s8(b[3]) == 1:
        calls.append(('pass', DTC[bank]))
        for a in b:
            m.w8(a, 0)


def m_06ED56(m, calls):
    m_06ED64(m, 0, calls)
    m_06ED64(m, 1, calls)


def reset_window(m):
    c = COMMON
    m.w16(ptr(c, 32), 0)
    m.w32(ptr(c, 4), 0)
    m.w32(ptr(c, 16), 0)
    m.w32(ptr(c, 8), f2b(100.0))
    m.w32(ptr(c, 20), f2b(100.0))
    m.w32(ptr(c, 24), 0)
    m.w32(ptr(c, 28), f2b(10000.0))


def m_06EDC6(m):
    c = COMMON
    state = m.s8(ptr(c, 64))
    if m.s8(A | 0x8F15) == 90:
        m.w16(ptr(c, 64), rom_r(0x0BE9A0, 0))
        return
    go = m.s8(ptr(c, 36)) == 1 and ((m.s8(ptr(c, 48)) == 1 and m.s8(ptr(c, 52)) == 1) or state == 0)
    if not go:
        reset_window(m)
        return
    p32 = ptr(c, 32)
    if not reached(m, p32, calw(0x0C49D2)):
        m.w16(p32, add_sat16(m.u16(p32), 1))
        for hi, lo, src in ((4, 8, m.u32(ptr(c, 0))), (16, 20, m.u32(ptr(c, 12))), (24, 28, m.u32(A | 0x6624))):
            m.w32(ptr(c, hi), rom_f(0x0BE960, 0, {4: m.u32(ptr(c, hi)), 5: src}))
            m.w32(ptr(c, lo), rom_f(0x0BE970, 0, {4: m.u32(ptr(c, lo)), 5: src}))
        return
    s0 = b2f(absdiff(m.u32(ptr(c, 4)), m.u32(ptr(c, 8))))
    s1 = b2f(absdiff(m.u32(ptr(c, 16)), m.u32(ptr(c, 20))))
    sr = b2f(absdiff(m.u32(ptr(c, 24)), m.u32(ptr(c, 28))))
    lim = calf(ptr(c, 80))
    if not (lim > s0 and lim > s1 and calf(0x0C552C) > sr):
        reset_window(m)
        return
    for hi, lo, dst in ((4, 8, 56), (16, 20, 60)):
        mean = b2f(fadd(m.u32(ptr(c, hi)), m.u32(ptr(c, lo)))) * 0.5          # exact halving
        word = rom_r(0x0BE5D8, 0, {4: f2b(mean), 5: ANGLE, 6: 0})
        m.w32(ptr(c, dst), ((word & 0xFFFF) << 16) | (~word & 0xFFFF))
    m.w16(ptr(c, 64), rom_r(0x0BE9A0, 1))
    c_ = COMMON
    m.w32(ptr(c_, 4), 0)
    m.w32(ptr(c_, 16), 0)
    m.w32(ptr(c_, 8), f2b(100.0))
    m.w32(ptr(c_, 20), f2b(100.0))
    m.w32(ptr(c_, 24), 0)
    m.w32(ptr(c_, 28), f2b(10000.0))
    m.w16(p32, 0)


def m_06E7D8(m, lst, calls):
    m_06E864(m)
    m_06E8E0(m)
    m_06EA58(m, lst)
    m_06EBAE(m)
    m_06EC4E(m)
    m_06ED56(m, calls)
    m_06EDC6(m)


# ---- emulator side ---------------------------------------------------------------------------------------
RANGES = ((0x9650, 0x96A0), (0x24E8, 0x24F4))
FLOATS = (0x91AC, 0x91B0, 0x9154, 0x9158, 0x915C, 0x9160, 0x9244, 0x9248, 0x6350, 0x6624)
VALS = (0.0, -0.0, 0.0099, 0.01, 0.0101, 0.5, 0.999, 1.0, 1.001, 2.0, 8.4, 8.5, 8.6, 16.99, 17.0, 20.0, 30.0, 33.0,
        38.5, 41.6, 55.0, 55.01, 59.99, 60.0, 69.99, 70.0, 90.0, 100.0, 599.9, 600.0, 700.0, 999.9, 1000.0, 10000.0,
        -5.0)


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
        if r < 0.6:
            return f2b(RNG.choice(VALS))
        if r < 0.93:
            return f2b(RNG.uniform(-10.0, 120.0))
        return RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000, RNG.randrange(1 << 32)))

    for off in FLOATS + (0x9650, 0x9654, 0x9658, 0x965C, 0x9660, 0x9664, 0x9668, 0x966C, 0x9670, 0x9674):
        put(off, 4, fl())
    put(0x6350, 4, f2b(RNG.choice((20.0, 59.9, 60.0, 65.0, 69.9, 70.0, 90.0))))
    put(0x6624, 4, f2b(RNG.choice((0.0, 599.0, 600.0, 750.0, 999.0, 1000.0, 2500.0))))
    for off in (0x9678, 0x9688, 0x968A, 0x968C, 0x968E, 0x9690, 0x9692, 0x9694, 0x9696, 0x9698, 0x969A):
        put(off, 2, RNG.choice((0, 1, 58, 59, 124, 125, 126, 374, 375, 376, 624, 625, 626, 2499, 2500, 2501,
                                0x7FFF, 0x8000, 0xFFFE, 0xFFFF, RNG.randrange(0x10000))))
    for off in (0x967A, 0x967B, 0x967C, 0x967D, 0x967E, 0x967F, 0x9680, 0x9681, 0x9682, 0x9683, 0x9684, 0x9685,
                0x9686, 0x9687):
        put(off, 1, RNG.choice((0, 1, 1, 1, 0, 2, 0xFF)))
    put(0x67EE, 2, RNG.choice((0, 58, 59, 60, 5000, 0xFFFF)))
    for off, choices in ((0x65BD, (1, 1, 1, 0, 2)), (0x9124, (1, 1, 1, 0, 2)), (0x65BF, (0, 1, 2)), (0x65C0, (0, 1, 2)),
                         (0x969C, (0, 1, 2)), (0x969D, (0, 1, 2)), (0x8F15, (0, 0, 0, 90, 89, 91)),
                         (0xAE09, (1, 1, 1, 0, 2))):
        img[A | off] = RNG.choice(choices)
    # the kept reference words: mostly valid pairs near a plausible rest angle; the state word 0 / 1
    for off in (0x24E8, 0x24EC):
        word = RNG.choice((0, 0xFFFF, 12016, 14000, 15144, RNG.randrange(0x10000)))
        put(off, 4, (word << 16) | (~word & 0xFFFF))
    put(0x24F0, 2, RNG.choice((0x00FF, 0x01FE, 0x01FE, 0x02FD, RNG.randrange(0x10000))))
    return img


def new_emu(img, lst, calls):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte

    def lst_stub(em):
        calls.append(('list', em.R[4]))
        em.R[0] = lst & M32
    e.stub(0x0582D2, fn=lst_stub)
    e.stub(0x09ED90, fn=lambda em: calls.append(('fail', em.R[4])))
    e.stub(0x09EDEC, fn=lambda em: calls.append(('pass', em.R[4])))
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()
FUNCS = [
    (0x06E864, {}, lambda m, lst, c: m_06E864(m)),
    (0x06E8E0, {}, lambda m, lst, c: m_06E8E0(m)),
    (0x06EA58, {}, lambda m, lst, c: m_06EA58(m, lst)),
    (0x06EBAE, {}, lambda m, lst, c: m_06EBAE(m)),
    (0x06EC4E, {}, lambda m, lst, c: m_06EC4E(m)),
    (0x06ED56, {}, lambda m, lst, c: m_06ED56(m, c)),
    (0x06EDC6, {}, lambda m, lst, c: m_06EDC6(m)),
    (0x06E7D8, {}, lambda m, lst, c: m_06E7D8(m, lst, c)),
]


def compare(entry, regs, model, img, lst, tag):
    calls_e, calls_m = [], []
    e = new_emu(img, lst, calls_e)
    ok(e.call(entry, regs=regs) == 'return', f'{entry:#08x} returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    model(m, lst, calls_m)
    lists = [c for c in calls_e if c[0] == 'list']
    ok(all(c == ('list', 76) for c in lists), f'{tag}: the enable list is asked for monitor 76: {lists}')
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    ok([c for c in calls_e if c[0] != 'list'] == calls_m, f'{tag}: reports differ: {calls_e} / {calls_m}')
    return m, calls_m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x06E7D8, 0x06EFE4), (0x0C54FC, 0x0C5534), (0x0C49C6, 0x0C49D6), (0x097918, 0x0979F0),
                       (0x0ABAE4, 0x0ABB14), (0x0BE960, 0x0BE980), (0x0BEA40, 0x0BEA6C)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    want_f = {0x0C54FC: 0.5, 0x0C5500: 600.0, 0x0C5504: 1000.0, 0x0C5508: 1.0, 0x0C550C: 60.0, 0x0C5510: 70.0,
              0x0C5514: 8.5, 0x0C5518: 17.0, 0x0C551C: 55.0, 0x0C5520: 17.0, 0x0C5524: 55.0, 0x0C5528: 2.0,
              0x0C552C: 100.0}
    for a, v in want_f.items():
        ok(abs(calf(a) - v) < 1e-5 * max(1.0, abs(v)), f'float {a:#08x} = {calf(a)}')
    want_w = {0x0C49C6: 59, 0x0C49C8: 375, 0x0C49CA: 375, 0x0C49CC: 2500, 0x0C49CE: 2500, 0x0C49D0: 125, 0x0C49D2: 625}
    for a, v in want_w.items():
        ok(calw(a) == v, f'word {a:#08x} = {calw(a)}')
    ok([ptr(COMMON, 4 * i) for i in range(23)] ==
       [A | x for x in (0x965C, 0x9660, 0x9664, 0x966C, 0x9670, 0x9674, 0x9650, 0x9654, 0x9678, 0x967B, 0x967C, 0x967D,
                        0x9680, 0x9685, 0x24E8, 0x24EC, 0x24F0, 0x968C, 0x968E)] + [0x0C5514, 0x0C5528, 0x0C49CE, 0x0C49D0],
       'record 0x097990')
    ok([ptr(BANK[0], 4 * i) for i in range(15)] ==
       [A | x for x in (0x9658, 0x965C, 0x967E, 0x967F, 0x9680, 0x9681, 0x9682, 0x24E8, 0x9690, 0x9692, 0x9694)] +
       [0x0C5518, 0x0C551C, 0x0ABAE4, 0x0ABAFC], 'record 0x097918')
    ok([ptr(BANK[1], 4 * i) for i in range(15)] ==
       [A | x for x in (0x9668, 0x966C, 0x9683, 0x9684, 0x9685, 0x9686, 0x9687, 0x24EC, 0x9696, 0x9698, 0x969A)] +
       [0x0C5520, 0x0C5524, 0x0ABAF0, 0x0ABB08], 'record 0x097954')
    ok(abs(b2f(ANGLE) - 180.0 / 65536.0) < 1e-12, 'the angle unit is 180 / 65536')


def pass_b():
    n = 250 if QUICK else 2500
    for entry, regs, model in FUNCS:
        for i in range(n):
            compare(entry, regs, model, random_image(), RNG.choice((1, 1, 1, 1, 0, 2, 0xFF)), f'{entry:#08x} case {i}')


def pass_b2():
    """Targeted: 0x06EA58 with its preconditions true, across both coolant limits and the count limit."""
    for cool in (20.0, 59.99, 60.0, 65.0, 69.99, 70.0, 90.0):
        for state in (0x00FF, 0x01FE, 0x02FD):
            for c68 in (0, 374, 375, 0xFFFF):
                for c72 in (0, 374, 375, 0xFFFF):
                    for rate in (0.0, 0.999, 1.0):
                        img = random_image()

                        def put(off, n_, v):
                            for i in range(n_):
                                img[A | off + i] = (v >> (8 * (n_ - 1 - i))) & 0xFF
                        put(0x6350, 4, f2b(cool))
                        put(0x24F0, 2, state)
                        put(0x968C, 2, c68)
                        put(0x968E, 2, c72)
                        put(0x9244, 4, f2b(0.0))
                        put(0x9248, 4, f2b(0.005))
                        put(0x915C, 4, f2b(rate))
                        put(0x9160, 4, f2b(-0.5))
                        img[A | 0x967A] = 1
                        compare(0x06EA58, {}, lambda m, lst, c: m_06EA58(m, lst), img, 1,
                                f'0x06EA58 cool={cool} state={state:#x} c68={c68} c72={c72} rate={rate}')


def pass_c():
    import json
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as FC          # noqa: E402
    c = FC.Census(ROM)
    c.lit_addrs = set()
    total, missing = 0, []
    for entry in (0x06E7D8, 0x06E864, 0x06E876, 0x06E8E0, 0x06EA58, 0x06EBAE, 0x06EBBE, 0x06EC4E, 0x06EC64, 0x06ED56,
                  0x06ED64, 0x06EDC6):
        end = int(by[entry]['end'], 16)
        _, visited, _ = c.walk(entry, commit=False, limit=20000)
        body = sorted(a for a in visited if entry <= a < end)
        ok(len(body) == by[entry]['insns'], f'{entry:#08x}: {len(body)} instructions, census {by[entry]["insns"]}')
        total += len(body)
        missing += [a for a in body if a not in EXECUTED]
    return total, missing


def scenario(steps, rest0=33.0, rest1=33.0, target=0.0, shift_at=None, shift=0.0, learned=None, edge0=33.0,
             hold90=None, start=None, probe=None):
    """ROM and model side by side from zeroed monitor RAM (or from the image `start`): warm steady idle, cams at
    rest.  hold90 = (first, end): the passes on which byte [8F15] is 90."""
    img = dict(start) if start is not None else {}
    if start is None:
        for lo, hi in RANGES:
            for off in range(lo, hi):
                img[A | off] = 0

    def put(off, n, v):
        for i in range(n):
            img[A | off + i] = (v >> (8 * (n - 1 - i))) & 0xFF

    def putf(off, v):
        put(off, 4, f2b(v))

    putf(0x6350, 90.0)
    putf(0x6624, 750.0)
    putf(0x9154, edge0)
    putf(0x9158, 33.0)
    put(0x67EE, 2, 5000)
    for off in (0x65BD, 0x9124, 0xAE09):
        img[A | off] = 1
    if start is None:
        put(0x24F0, 2, 0x00FF)                # state 0: nothing learned
        putf(0x9654, 10000.0)                 # what the init routine 0x06E79C leaves: the three window minima
        putf(0x9664, 100.0)
        putf(0x9674, 100.0)
    if learned is not None:
        word = int(round(learned / b2f(ANGLE)))
        put(0x24E8, 4, (word << 16) | (~word & 0xFFFF))
        put(0x24EC, 4, (word << 16) | (~word & 0xFFFF))
        put(0x24F0, 2, 0x01FE)
    events, state_at = [], None
    for k in range(steps):
        off0 = shift if (shift_at is not None and k >= shift_at) else 0.0
        putf(0x91AC, rest0 + off0)
        putf(0x91B0, rest1)
        putf(0x9244, target)
        putf(0x9248, target)
        img[A | 0x8F15] = 90 if (hold90 is not None and hold90[0] <= k < hold90[1]) else 0
        m, calls = compare(0x06E7D8, {}, lambda mm, lst, c: m_06E7D8(mm, lst, c), img, 1, f'scenario pass {k}')
        events += [(k, c) for c in calls]
        img = dict(m.b)
        if probe is not None and k == probe[0]:
            probe[1].update(img)
        if state_at is None and img[A | 0x24F0] == 1 and not (hold90 and k < hold90[1]):
            state_at = k
    return events, img, state_at


def pass_d():
    def kept(img, off):
        return ((img[A | off] << 8) | img[A | off + 1]) * b2f(ANGLE)

    # 1. Nothing learned yet, warm steady idle, both targets 0.  The two "unchanged for 375 passes" counters make
    #    [967A] = 1 on pass 374 (0-based); the warm counters set [967B] / [967D] on pass 749; the 625-pass window
    #    is judged and the reference stored on pass 1374: 1,375 passes of 8 ticks.
    ev, img, at = scenario(1450)
    ok(at == 1374, f'the reference is learned on pass {at}')
    ref0 = kept(img, 0x24E8)
    filt0 = b2f(struct.unpack('>I', bytes(img[A | 0x965C + i] for i in range(4)))[0])
    ok(abs(ref0 - filt0) < 0.01, f'the kept reference {ref0:.3f} is the filtered value {filt0:.3f}')
    ok(not [x for x in ev if x[1][0] == 'fail'], 'no failure in a steady idle')
    ok([c for k, c in ev if c[0] == 'pass'][:2] == [('pass', 117), ('pass', 116)], f'both records pass: {ev[:4]}')
    global LEARNED_AT, REFERENCE, IMG1
    LEARNED_AT, REFERENCE, IMG1 = at, ref0, img
    # 2. A reference is kept, and the rest value of bank 0 is 9 degrees away from it from the start: the
    #    "away" count starts with [967C] on pass 749 and reaches 2,500 -> record 117 fails on pass 3249.
    ev, img, _ = scenario(3300, learned=ref0, shift_at=0, shift=9.0)
    f117 = [k for k, c in ev if c == ('fail', 117)]
    ok(f117[:1] == [3249], f'9 degrees off: first failure at pass {f117[:1]}')
    ok(not [k for k, c in ev if c == ('fail', 116)], 'bank 1 does not fail')
    ok(abs(kept(img, 0x24E8) - ref0) < 0.01, 'the reference is not re-learned while the value is away from it')
    # 3. 8 degrees away: no failure, and the reference is re-learned onto the new value
    ev, img, _ = scenario(1500, learned=ref0, shift_at=0, shift=8.0)
    ok(not [k for k, c in ev if c[0] == 'fail'], '8 degrees off: no failure')
    ok(abs(kept(img, 0x24E8) - (ref0 + 8.0)) < 0.01, f'the reference followed: {kept(img, 0x24E8):.3f}')
    # 4. A cam target of 0.02 at idle: nothing is learned and nothing is judged
    ev, img, at = scenario(1500, target=0.02)
    ok(at is None and not ev and img[A | 0x967B] == 0 and img[A | 0x967D] == 0, f'target 0.02: {ev[:3]} {at}')
    # 5 and 6 continue from the end of scenario 1 (IMG1: reference kept, ready flags set, both records passing).
    # 5. Byte [8F15] == 90 (SSM setting 0x2A3, ssm_writable_settings_trace_2026-12-11.txt) for 700 passes: one
    #    last PASS on its first pass (the ready flags are computed before the learner zeroes the state), then no
    #    verdict; the state byte and [967C] are 0, the reference WORDS and the window count are left as they
    #    were.  Released: the frozen window runs on, and the reference is learned again when it is full.
    def word(image, off):
        return (image[A | off] << 8) | image[A | off + 1]

    w0, held = word(IMG1, 0x9678), {}
    ev, img, at = scenario(1400, start=IMG1, hold90=(0, 700), probe=(699, held))
    ok([e for e in ev if e[0] < 700] == [(0, ('pass', 117)), (0, ('pass', 116))], f'[8F15] == 90: {ev[:4]}')
    ok(held[A | 0x24F0] == 0 and held[A | 0x967C] == 0 and held[A | 0x967B] == 1, 'held: state 0, [967C] 0, [967B] 1')
    ok(word(held, 0x9678) == w0 and word(held, 0x24E8) == word(IMG1, 0x24E8)
       and word(held, 0x24EC) == word(IMG1, 0x24EC), 'held: the window count and both reference words are untouched')
    ok(at == 700 + 625 - w0, f'released on pass 700 with {w0} passes in the window: learned again on pass {at}')
    ok([e for e in ev if e[0] >= 700][:2] == [(at + 1, ('pass', 117)), (at + 1, ('pass', 116))], 'and passing again')
    # 6. The edge-angle half needs neither a reference nor [8F15] != 90: with [9154] = 60 (outside 17 .. 55) and
    #    [8F15] == 90 held throughout, record 117 fails from the 2,500th counted pass on, on every pass.
    ev, img, at = scenario(2510, start=IMG1, edge0=60.0, hold90=(0, 2510))
    ok(ev[0] == (0, ('pass', 116)) and [e for e in ev[1:] if e[1] != ('fail', 117)] == [], f'edge 60: {ev[:3]}')
    ok([k for k, c in ev[1:]] == list(range(2500, 2510)), f'edge 60: fails on {[k for k, c in ev[1:]][:3]}..')
    ok(at is None and img[A | 0x24F0] == 0, 'and nothing is learned while [8F15] == 90')


LEARNED_AT = REFERENCE = IMG1 = None


def main():
    pass_a()
    pass_b()
    pass_b2()
    pass_d()
    total, missing = pass_c()
    # Arms that need an argument no caller passes: 0x06E876 with r5 != 0 (06E89A), 0x06EA58's own r5 != 0
    # (06EA8C .. 06EA96; it loads r5 = 0 itself), 0x06EC64 with r6 != 0 (06ECDC).
    dead = [0x06E89A, 0x06EA8C, 0x06EA8E, 0x06EA90, 0x06EA92, 0x06EA94, 0x06EA96, 0x06ECDC]
    ok(missing == dead, f'never executed: {[hex(a) for a in missing]}')
    print(f'reference learned on pass {LEARNED_AT} of a steady warm idle (8 ticks per pass): {REFERENCE:.3f} degrees')
    print(f'coverage: {total - len(missing)} of {total} instructions executed'
          + ('' if not missing else '; not executed: ' + ', '.join(f'{a:#08x}' for a in missing)))
    print(f'emu_cam_correlation_monitor: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
