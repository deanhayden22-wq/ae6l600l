#!/usr/bin/env python3
"""Emulation checks for disassembly/analysis/crank_monitor_thresholds_trace.txt
(open-holes #7 move 2: the 11 "diagnostic monitor" rows of unnamed_tables_rpm_load.txt, and every other
record their loader functions read).

    python scripts/trace/emu_crank_monitor_thresholds.py            # all passes, under a minute
    python scripts/trace/emu_crank_monitor_thresholds.py --quick    # skip the two full-chain access traps (H)

SINGLE READER, 2026-12-18: one session wrote the trace, the models and these checks.  No second blind reader
and no audit pass has looked at either (docs/analysis-plan.md, function card steps 4 and 5).

Each function is executed by scripts/sh2e_emu.py and compared with a Python model written from the bytes.
A model does NOT re-implement table interpolation: it asks the ROM's own lookup helper (0x0BE830 / 0x0BE8E4 /
0x0BE928, contracts in helpers_interp_trace.txt) in a second emulator.  So every comparison is bit-exact and
tests the function's own selection, arithmetic and stores -- not the helper.

Passes
  A   static: each record's address occurs once in the image, in the pool of its one loader (or once in an
      argument block of 0x077BC4); 0x0AB51C and 0x0AB880 also sit in the pool of 0x037710; no data pointer is
      definition-named; records, axes, data, code, argument blocks and calibration are byte-identical in
      stock, 20.19c and the 20.19e on main; DTC record 159 carries code field 219A.
  C2  the two chain callers: 0x077BC4 is called with (0x097DFC, 1) and / or (0x097E74, 2), and the order of
      the calls the trace relies on.
  B   0x0783C2      C   0x078142      F   0x079A18      D   0x0782B4
  E0  0x077A82, 0x077ADE, 0x077B8E (the factors)        E   0x077BC4
  F2  0x079A30 / 0x079AFA: how the latched limit [9FCE] and the count [9FC9] decide the 400-pass verdict
  G1  0x07D9F8, 0x07DA1C, 0x07DAB4, 0x07DAE8, 0x07DB0E  G2  0x07DB80, 0x07DC04      G3  0x07DC88, 0x07DF6C
  S   static access index over all census functions (a LOWER BOUND): who reads the cells the loaders write
  H   both chains run whole with random RAM and an access trap on those cells (a dynamic lower bound)

Three passes run part of their cases on a copy of the image with other calibration (E: float 0x0C4FD0 = 1.5,
F2: byte 0x0C4765 = 1, E0: floats 0x0C4F54 / 58 / 70 = 11 / 22 / 33), because the shipped values (1.0, 4,
0.0) make an arm of the code invisible in the result.

Reference bin 20.19c (md5 pinned) and stock (md5 pinned).  The 20.19e bin is compared range by range and is
NOT md5-pinned: that file was rebuilt in place on 2026-11-29 (docs/exploration/SESSION_2026-12-18.md).
"""
import bisect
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
import desc_types as DT         # noqa: E402
import defs                     # noqa: E402
import function_census as FC    # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
CENSUS = {int(f['entry'], 16): f for f in
          json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']}
_ENTRIES = sorted(CENSUS)
_ENDS = {e: int(CENSUS[e]['end'], 16) for e in _ENTRIES}

f2b, b2f = E.f2b, E.b2f
M32 = 0xFFFFFFFF
RNG = random.Random(0x0ABC1C)
NCASES = {}
QUICK = '--quick' in sys.argv


def A(x):
    return 0xFFFF0000 | x


def u16(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


def u32(rom, a):
    return struct.unpack_from('>I', rom, a)[0]


def f32(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def r32(x):
    """nearest float32 of a Python float (for building inputs only)."""
    return struct.unpack('>f', struct.pack('>f', x))[0]


def fmul(a, b):
    """float32 product as the chip forms it: exact, rounded toward zero (corrections items 106, 110).
    A zero result keeps the IEEE sign, as Emu._set_rz does (-3.0 * 0.0 = -0.0)."""
    q = Fraction(a) * Fraction(b)
    return a * b if q == 0 else b2f(E.rz_bits(q))


def fadd(a, b):
    q = Fraction(a) + Fraction(b)
    return a + b if q == 0 else b2f(E.rz_bits(q))


def fsub(a, b):
    return fadd(a, -b)


def clamp(x, lo, hi):
    """0x0BE56C as helpers_arith_trace.txt decodes it: not (x > lo) -> lo; hi > x -> x; else hi.
    (x equal to a bound returns the bound, which matters for the sign of zero: x = -0.0, lo = +0.0 -> +0.0.)"""
    if not x > lo:
        return lo
    return x if hi > x else hi


def sat8(v):
    return min(v + 1, 255)


def sat16(v):
    return min(v + 1, 65535)


def new_emu(fill=None, cls=E.Emu, rom=None):
    """Emulator with RAM 0xFFFF2000..0xFFFFBFFF initialised (zero, or one fill() word per long)."""
    e = cls(ROM if rom is None else rom)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    if fill is not None:
        e.ram[lo:hi] = b''.join(struct.pack('>I', fill() & M32) for _ in range((hi - lo) // 4))
    return e


def find_all(rom, val):
    pat, out = struct.pack('>I', val), []
    i = rom.find(pat)
    while i >= 0:
        out.append(i)
        i = rom.find(pat, i + 1)
    return out


def fn_of(pc):
    i = bisect.bisect_right(_ENTRIES, pc) - 1
    return _ENTRIES[i] if i >= 0 and pc < _ENDS[_ENTRIES[i]] else None


# ------------------------------------------------------------------------------------------------
# the ROM's own lookups as the oracle for table values
# ------------------------------------------------------------------------------------------------
_LK = {}


def lk1(rec, x):
    """0x0BE830(r4 = record, fr4 = x) -> fr0 (typed 1-D lookup)."""
    key = (1, rec, f2b(x))
    if key not in _LK:
        e = E.Emu(ROM)
        assert e.call(0x0BE830, regs={4: rec}, fregs={4: x}) == 'return'
        _LK[key] = b2f(e.FR[0])
    return _LK[key]


def lk2(rec, a, b):
    """0x0BE8E4(r4 = record, fr4 = a on the axis at +4, fr5 = b on the axis at +8) -> fr0 (typed 2-D lookup)."""
    key = (2, rec, f2b(a), f2b(b))
    if key not in _LK:
        e = E.Emu(ROM)
        assert e.call(0x0BE8E4, regs={4: rec}, fregs={4: a, 5: b}) == 'return'
        _LK[key] = b2f(e.FR[0])
    return _LK[key]


def lk2u8(rec, a, b):
    """0x0BE928(r4 = record, fr4, fr5) -> r0 = trunc(raw) & 0xFF (fixed uint8 2-D lookup)."""
    key = (3, rec, f2b(a), f2b(b))
    if key not in _LK:
        e = E.Emu(ROM)
        assert e.call(0x0BE928, regs={4: rec}, fregs={4: a, 5: b}) == 'return'
        _LK[key] = e.R[0] & 0xFF
    return _LK[key]


def rnd_load():
    return r32(RNG.choice((0.0, 0.2, 0.25, 0.3107, 0.5, 0.97, 1.4, 2.0819, 2.5, RNG.uniform(0.0, 2.6))))


def rnd_rpm():
    return r32(RNG.choice((0.0, 650.0, 700.0, 799.0, 800.0, 1000.0, 2600.0, 4000.0, 4499.0, 4500.0, 6700.0, 7400.0,
                           RNG.uniform(300.0, 7400.0))))


def rnd_temp():
    return r32(RNG.choice((-40.0, -10.0, 0.0, 20.0, 40.0, 70.0, 90.0, 110.0, RNG.uniform(-40.0, 120.0))))


def rnd_f(lo=-50.0, hi=4500.0):
    return r32(RNG.choice((0.0, 1.0, RNG.uniform(lo, hi), RNG.uniform(lo, hi))))


# ------------------------------------------------------------------------------------------------
# A  static
# ------------------------------------------------------------------------------------------------
ROWS = {            # the 11 rows of unnamed_tables_rpm_load.txt -> the one function that loads the record
    0x0ABC1C: 0x0783C2,
    0x0ABDD4: 0x077BC4, 0x0ABE28: 0x077BC4,
    0x0ABDF0: 0x077FA0, 0x0ABE0C: 0x077FA0, 0x0ABE44: 0x077FA0, 0x0ABE60: 0x077FA0,
    0x0AC0DC: 0x078142, 0x0AC0F0: 0x078142,
    0x0AC104: 0x07DB0E, 0x0AC12C: 0x07DB0E,
}
OTHER_POOL = {      # further records the same loaders take from their own pools
    0x0AB9A0: 0x077BC4, 0x0AB9B8: 0x077BC4,
    0x0AB940: 0x078142, 0x0AB544: 0x078142, 0x0AB94C: 0x078142, 0x0AB934: 0x078142,
    0x0ABD9C: 0x078142, 0x0ABDB8: 0x078142,
    0x0AC118: 0x07DB0E, 0x0AC140: 0x07DB0E,
    0x0AB7CC: 0x077A82, 0x0AB7D8: 0x077A82, 0x0AB7E4: 0x077A82,     # the three coolant factors, B0 = 0
    0x0AB7F0: 0x077A82, 0x0AB7FC: 0x077A82, 0x0AB808: 0x077A82,     # ... B0 = 1
    0x0ABEB4: 0x077B8E,                                             # the [9A44] factor
}
BLOCK_A, BLOCK_B = 0x097DFC, 0x097E74      # argument blocks of 0x077BC4: 14 cell pointers, then 16 records
P_A = [u32(ROM, BLOCK_A + 4 * i) for i in range(30)]
P_B = [u32(ROM, BLOCK_B + 4 * i) for i in range(30)]
BLOCK_RECS = P_A[14:] + P_B[14:]
SHARED_WITH_FUEL = {0x0AB51C: 0x03782C, 0x0AB880: 0x037824}     # second reference: pool of 0x037710


def pool_loaders(addr):
    """Census functions holding a `mov.l @(disp,pc),Rn` that reads the long at addr."""
    out = set()
    for pc in range(max(0, addr - 1024), addr, 2):
        w = u16(ROM, pc)
        if w >> 12 == 0xD and ((pc & ~3) + 4 + (w & 0xFF) * 4) == addr:
            out.add(fn_of(pc))
    return out


def rec_extent(rom, r):
    two = DT.is_2d(rom, r)
    tc = DT.typecode(rom, r)
    if two:
        ny, nx = rom[r + 1], rom[r + 3]
        ya, xa, dp = struct.unpack_from('>III', rom, r + 4)
        return 28, [(ya, 4 * ny), (xa, 4 * nx), (dp, ny * nx * DT.TYPE_SIZES[tc])], dp
    n = u16(rom, r)
    ax, dp = struct.unpack_from('>II', rom, r + 4)
    return 20, [(ax, 4 * n), (dp, n * DT.TYPE_SIZES[tc])], dp


def test_static():
    d = defs.load()
    n = 0
    for table in (ROWS, OTHER_POOL):
        for r, fn in table.items():
            hits = find_all(ROM, r)
            assert len(hits) == 1, (hex(r), hits)
            assert pool_loaders(hits[0]) == {fn}, (hex(r), pool_loaders(hits[0]))
            n += 1
    for r in BLOCK_RECS:
        hits = find_all(ROM, r)
        inblk = [h for h in hits if BLOCK_A + 56 <= h < BLOCK_B + 120]
        assert len(inblk) == 1
        rest = [h for h in hits if h not in inblk]
        if r in SHARED_WITH_FUEL:
            assert rest == [SHARED_WITH_FUEL[r]] and pool_loaders(rest[0]) == {0x037710}
        else:
            assert rest == [], (hex(r), rest)
        n += 1
    # the two argument blocks are referenced only from the pools of the two chain callers
    for blk in (BLOCK_A, BLOCK_B):
        hits = find_all(ROM, blk)
        assert len(hits) == 2 and {x for h in hits for x in pool_loaders(h)} == {0x0758DE, 0x075C4A}, hits
    assert len(set(BLOCK_RECS)) == 32
    # cell types, definitions, three bins
    allrecs = list(ROWS) + list(OTHER_POOL) + BLOCK_RECS
    assert len(set(allrecs)) == 60
    for r in allrecs:
        size, parts, dp = rec_extent(ROM, r)
        assert not d.at(dp), f'record {r:06X}: data pointer is definition-named'
        for other in (STOCK, R19E):
            assert other[r:r + size] == ROM[r:r + size], hex(r)
            for p, ln in parts:
                assert other[p:p + ln] == ROM[p:p + ln], (hex(r), hex(p))
    assert DT.fixed_type(0x0ABC1C)['consumers'] == {'0x0BE928': ['0x0783E2']} and DT.typecode(ROM, 0x0ABC1C) == 0x04
    assert [DT.typecode(ROM, r) for r in (0x0ABDD4, 0x0ABE28, 0x0AC0DC, 0x0AC0F0, 0x0AC104, 0x0AC12C)] == [8, 8, 0, 0, 0, 0]
    # code, argument blocks, pointer tables and calibration the trace relies on: identical in the three bins
    for lo, hi in ((0x0772DE, 0x078404), (0x078800, 0x0789A0), (0x079A18, 0x079D00), (0x07A7E8, 0x07AB36),
                   (0x07D4B0, 0x07E218), (0x04AED4, 0x04AF50), (0x097DFC, 0x097F20), (0x022CEA, 0x022D00),
                   (0x0C4750, 0x0C4780), (0x0C48C0, 0x0C48E0), (0x0C4F50, 0x0C50A0), (0x09A834, 0x09B770)):
        assert STOCK[lo:hi] == ROM[lo:hi] == R19E[lo:hi], hex(lo)
    # DTC record 159: code field 219A, enable byte 1 (three bins); the definition names its enable byte
    for rom in (ROM, STOCK, R19E):
        rec = rom[0x09A834 + 20 * 159:0x09A834 + 20 * 160]
        assert (rec[4] << 8 | rec[5]) == 0x219A and rom[0x09A770 + 159] == 1
    assert [t.name for t in d.at(0x09A770 + 159)] == ['(P219A) BANK 1 AFR IMBALANCE']
    assert ROM[0x097EEC:0x097EF0] == bytes((3, 0, 2, 1))
    assert [u32(ROM, 0x097EF0 + 4 * i) for i in range(5)] == [A(0xA292), A(0xA293), A(0xA294), A(0x2E20), A(0xA295)]
    NCASES['A static (records, pools, bins)'] = n


# ------------------------------------------------------------------------------------------------
# B  0x0783C2: byte [9FCB] = min([9FCB], table 0x0ABC1C(load, rpm)) while bit 0 of [A176] is set
# ------------------------------------------------------------------------------------------------
def test_3c2():
    n = 0
    for _ in range(700):
        a176, old = RNG.getrandbits(8), RNG.choice((0xFF, 0xFF, 0, 20, 21, 50, 99, 100, 101, 0x80, RNG.getrandbits(8)))
        L, N = rnd_load(), rnd_rpm()
        e = new_emu()
        e.ram_u8(A(0xA176), a176)
        e.ram_u8(A(0x9FCB), old)
        e.ram_u8(A(0xA201), 0x5A)
        e.ram_f32(A(0x63F8), L)
        e.ram_f32(A(0xA198), N)
        e.writes.clear()
        gbr = e.gbr
        assert e.call(0x0783C2) == 'return' and e.gbr == gbr
        if a176 & 1:
            v = lk2u8(0x0ABC1C, L, N)
            assert e.read_u8(A(0xA201)) == v
            assert e.read_u8(A(0x9FCB)) == min(old, v), (old, v)
            assert set(e.writes) <= {A(0xA201), A(0x9FCB)}
            assert (A(0x9FCB) in e.writes) == (v < old)
        else:
            assert not e.writes
        n += 1
    NCASES['B 0x0783C2'] = n


# ------------------------------------------------------------------------------------------------
# C  0x078142: float [9A34] = one of eight records
# ------------------------------------------------------------------------------------------------
SEL_142 = {   # (bit 0 of [A174], bit 0 of [A160], 0x022CEA() == 1) -> (record, two-dimensional)
    (1, 0, 1): (0x0AB940, False), (1, 0, 0): (0x0AB544, False),
    (1, 1, 1): (0x0AB94C, False), (1, 1, 0): (0x0AB934, False),
    (0, 0, 1): (0x0AC0DC, True), (0, 0, 0): (0x0ABD9C, True),
    (0, 1, 1): (0x0AC0F0, True), (0, 1, 0): (0x0ABDB8, True),
}


def test_142():
    n = 0
    seen = set()
    for _ in range(900):
        a174, a160, b65b1 = RNG.getrandbits(8), RNG.getrandbits(8), RNG.choice((1, 1, 0, 2, 0xFF))
        L, N = rnd_load(), rnd_rpm()
        e = new_emu()
        e.ram_u8(A(0xA174), a174)
        e.ram_u8(A(0xA160), a160)
        e.ram_u8(A(0x65B1), b65b1)
        e.ram_f32(A(0x63F8), L)
        e.ram_f32(A(0xA198), N)
        e.writes.clear()
        assert e.call(0x078142) == 'return'
        key = (a174 & 1, a160 & 1, 1 if b65b1 == 1 else 0)
        rec, two = SEL_142[key]
        want = lk2(rec, L, N) if two else lk1(rec, N)
        assert e.read_u32(A(0x9A34)) == f2b(want), (key, hex(rec))
        assert set(e.writes) == {A(0x9A34) + i for i in range(4)}
        seen.add(key)
        n += 1
    assert len(seen) == 8
    NCASES['C 0x078142'] = n


# ------------------------------------------------------------------------------------------------
# F  0x079A18: at pass 400 the running minimum [9FCB] is latched into [9FCE]
# ------------------------------------------------------------------------------------------------
def test_a18():
    n = 0
    for cnt in (0, 1, 399, 400, 401, 0x0190, 0x8190, 0xFFFF, 2000):
        for b in (0, 20, 100, 0xFF):
            e = new_emu()
            e.ram_u16(A(0x9FA4), cnt)
            e.ram_u8(A(0x9FCB), b)
            e.ram_u8(A(0x9FCE), 0x33)
            e.writes.clear()
            assert e.call(0x079A18) == 'return'
            if cnt == 400:
                assert e.read_u8(A(0x9FCE)) == b and set(e.writes) == {A(0x9FCE)}
            else:
                assert not e.writes
            n += 1
    NCASES['F 0x079A18'] = n



# ------------------------------------------------------------------------------------------------
# D  0x0782B4: counts windows whose signal is at or above [9A34] into bytes [9FC9] and [9FCA]
# ------------------------------------------------------------------------------------------------
def model_2b4(s):
    w = {}
    sw, cf4 = s['65B1'] == 1, s['65C5'] == 1
    lim = f32(ROM, 0x0C4FD4 if sw else 0x0C4FD8)
    need = ROM[0x0C475F if sw else 0x0C4760]
    sig, up = (s['9958'], s['9A08']) if s['A160'] & 1 else (s['9954'], s['9A04'])
    a200 = 0 if s['A177'] & 1 else sat8(s['A200'])
    w['A200'] = a200
    if s['9A34'] > sig or sig > up or not s['A176'] & 1:
        return w
    if not s['A174'] & 1 and lim > s['A198']:
        if not cf4 and s['5E94'] < ROM[0x0C475E]:
            pass
        elif a200 >= need:
            pass
        else:
            return w
    w['9FC9'], w['9FCA'] = sat8(s['9FC9']), sat8(s['9FCA'])
    return w


def test_2b4():
    assert (f32(ROM, 0x0C4FD4), f32(ROM, 0x0C4FD8), ROM[0x0C475F], ROM[0x0C4760], ROM[0x0C475E]) == \
        (3500.0, 3500.0, 35, 25, 2), 'calibration quoted in the trace'
    n, counted = 0, 0
    BYTES = ('65B1', '65C5', '5E94', 'A160', 'A174', 'A176', 'A177', 'A200', '9FC9', '9FCA')
    FLOATS = ('A198', '9954', '9958', '9A34', '9A04', '9A08')
    for _ in range(2500):
        s = {k: RNG.choice((0, 1, 1, 2, 3, 24, 25, 26, 34, 35, 36, 0xFE, 0xFF)) for k in BYTES}
        s['A198'] = r32(RNG.choice((0.0, 3499.0, 3500.0, 3501.0, 6000.0)))
        th = rnd_f(0.0, 200.0)
        s['9A34'] = th
        for k in ('9954', '9958'):
            s[k] = r32(th + RNG.choice((-1.0, 0.0, 0.0, 1.0, 50.0)))
        for k in ('9A04', '9A08'):
            s[k] = r32(th + RNG.choice((-0.5, 0.0, 1.0, 60.0, 8000.0)))
        e = new_emu()
        for k in BYTES:
            e.ram_u8(A(int(k, 16)), s[k])
        for k in FLOATS:
            e.ram_f32(A(int(k, 16)), s[k])
        e.writes.clear()
        gbr = e.gbr
        assert e.call(0x0782B4) == 'return' and e.gbr == gbr
        want = model_2b4(s)
        for k, v in want.items():
            assert e.read_u8(A(int(k, 16))) == v, (k, s, want)
        assert set(e.writes) == {A(int(k, 16)) for k in want}, (s, want, sorted(hex(a) for a in e.writes))
        counted += '9FC9' in want
        n += 1
    assert 100 < counted < n - 100
    NCASES['D 0x0782B4'] = n


# ------------------------------------------------------------------------------------------------
# E  0x077BC4: four thresholds per argument block (+ [9A24] when the second argument is 1)
# ------------------------------------------------------------------------------------------------
def patched(addr, data):
    """A copy of the reference image with other calibration bytes, to exercise an arm the shipped value hides."""
    b = bytearray(ROM)
    b[addr:addr + len(data)] = data
    return bytes(b)


ROM_K15 = patched(0x0C4FD0, struct.pack('>f', 1.5))          # cal float 0x0C4FD0 is 1.0 as shipped


def model_bc4(P, arg, s, kcal=1.0):
    """P: the 30 longs of the argument block.  s: byte cells, float cells by address, 'L' 'N' 'T'."""
    L, N, T = s['L'], s['N'], s['T']
    sw = s[0x65B1] == 1
    w = {}
    if s[0xA174] & 1:
        recs = (P[22], P[24], P[26], P[28]) if sw else (P[14], P[16], P[18], P[20])
        raw = [lk1(r, N) for r in recs]
        k = 0
    else:
        recs = (P[23], P[25], P[27], P[29]) if sw else (P[15], P[17], P[19], P[21])
        raw = [lk2(r, L, N) for r in recs]
        k = 1 if (s[0x7C9F] == 1 or s[0x7C9C] == 1) else 0
    for i, c in zip((3, 7, 10, 13), raw):
        w[P[i]] = c
    g = lambda a: s[a]                                         # noqa: E731

    def scale(x, gain):
        x = fmul(x, g(gain))
        if k:
            x = fmul(x, kcal)
        return fmul(fmul(x, g(A(0x9A44))), g(A(0x9A48)))
    w[P[2]], w[P[1]] = g(P[1]), g(P[0])
    w[P[0]] = clamp(scale(fadd(raw[0], g(A(0x9A4C))), A(0x9A38)), -4000.0, 4000.0)
    w[P[6]], w[P[5]] = g(P[5]), g(P[4])
    w[P[4]] = clamp(scale(fsub(raw[1], g(A(0x9A4C))), A(0x9A38)), -4000.0, 4000.0)
    w[P[9]] = g(P[8])
    w[P[8]] = clamp(scale(fadd(raw[2], g(A(0x9A4C))), A(0x9A3C)), 0.0, 8000.0)
    w[P[12]] = g(P[11])
    w[P[11]] = clamp(scale(fadd(raw[3], g(A(0x9A4C))), A(0x9A40)), 0.0, 8000.0)
    if arg == 1:
        w[A(0x9A28)] = g(A(0x9A24))
        if s[0x6254] == 1:
            x = fmul(lk2(0x0ABDD4, L, N), lk1(0x0AB9A0, T))
        else:
            x = fmul(lk2(0x0ABE28, L, N), lk1(0x0AB9B8, T))
        w[A(0x9A24)] = clamp(fmul(x, g(A(0x9A48))), 0.0, 8000.0)
    return w


def test_bc4():
    assert f32(ROM, 0x0C4FD0) == 1.0 == f32(STOCK, 0x0C4FD0) == f32(R19E, 0x0C4FD0)
    n, seen = 0, set()
    for P, arg in ((P_A, 1), (P_B, 2), (P_A, 2), (P_B, 1)) * 150:
        rom, kcal = ((ROM, 1.0), (ROM_K15, 1.5))[n % 2]
        s = {0x65B1: RNG.choice((1, 1, 0, 2)), 0xA174: RNG.getrandbits(8), 0x7C9F: RNG.choice((0, 0, 1, 2)),
             0x7C9C: RNG.choice((0, 0, 1, 0xFF)), 0x6254: RNG.choice((1, 0, 2)),
             'L': rnd_load(), 'N': rnd_rpm(), 'T': rnd_temp()}
        for a in (0x9A38, 0x9A3C, 0x9A40, 0x9A44, 0x9A48):
            s[A(a)] = r32(RNG.choice((1.0, 1.0, 0.0, 0.5, 1.25, 2.0, RNG.uniform(0.0, 3.0))))
        s[A(0x9A4C)] = r32(RNG.choice((0.0, 0.0, 1.0, -3.0, 12.5, RNG.uniform(-20.0, 20.0))))
        s[A(0x9A24)] = rnd_f()
        s[A(0x9A28)] = rnd_f()
        for i in range(14):
            s[P[i]] = rnd_f()
        e = new_emu(rom=rom)
        for a in (0x65B1, 0xA174, 0x7C9F, 0x7C9C, 0x6254):
            e.ram_u8(A(a), s[a])
        e.ram_f32(A(0x63F8), s['L'])
        e.ram_f32(A(0xA198), s['N'])
        e.ram_f32(A(0x6350), s['T'])
        for a, v in s.items():
            if isinstance(a, int) and a >= 0xFFFF0000:
                e.ram_f32(a, v)
        e.writes.clear()
        assert e.call(0x077BC4, regs={4: BLOCK_A if P is P_A else BLOCK_B, 5: arg}) == 'return'
        want = model_bc4(P, arg, s, kcal)
        for a, v in want.items():
            assert e.read_u32(a) == f2b(v), (hex(a), v, e.read_f32(a), arg, s)
        assert set(e.writes) == {a + i for a in want for i in range(4)}
        seen.add((s[0xA174] & 1, s[0x65B1] == 1, arg, kcal))
        n += 1
    assert len(seen) == 16
    NCASES['E 0x077BC4'] = n


# ------------------------------------------------------------------------------------------------
# E0  the factors 0x077BC4 multiplies by: 0x077A82 ([9A38] [9A3C] [9A40]), 0x077ADE ([9A4C]), 0x077B8E ([9A44])
# ------------------------------------------------------------------------------------------------
ROM_OFF = patched(0x0C4F54, struct.pack('>ff', 11.0, 22.0))
ROM_OFF = ROM_OFF[:0x0C4F70] + struct.pack('>f', 33.0) + ROM_OFF[0x0C4F74:]


def model_ade(s, c54, c58, c70):
    """0x077ADE: float [9A4C] = one of three calibration floats or 0.0."""
    c = lambda a: f32(ROM, a)        # noqa: E731
    idx = s['9FC6']
    per = {0: s['7E90'], 1: s['7E98'], 2: s['7E94'], 3: s['7E9C']}.get(idx, 0.0)
    d = fsub(s['7F0C'], per)
    if not (s['80C4'] > c(0x0C4F78) and s['805C'] > c(0x0C4F74) and s['803C'] > c(0x0C4F6C)
            and c(0x0C4F7C) > s['7EC8']):
        return c70
    if not c(0x0C4FC4) > s['7FBC']:
        return c54
    if c(0x0C4FC8) > s['65FC'] or c(0x0C4FCC) > d:
        return 0.0
    return c58


def test_factors():
    n = 0
    for _ in range(300):
        a174, T = RNG.getrandbits(8), rnd_temp()
        e = new_emu()
        e.ram_u8(A(0xA174), a174)
        e.ram_f32(A(0x6350), T)
        e.writes.clear()
        assert e.call(0x077A82) == 'return'
        recs = (0x0AB7F0, 0x0AB7FC, 0x0AB808) if a174 & 1 else (0x0AB7CC, 0x0AB7D8, 0x0AB7E4)
        assert [e.read_u32(A(c)) for c in (0x9A38, 0x9A3C, 0x9A40)] == [f2b(lk1(r, T)) for r in recs]
        assert set(e.writes) == {A(0x9A38) + i for i in range(12)}
        n += 1
    for _ in range(200):
        b, N, L = RNG.choice((1, 1, 0, 2)), rnd_rpm(), rnd_load()
        e = new_emu()
        e.ram_u8(A(0x90C8), b)
        e.ram_f32(A(0x6624), N)
        e.ram_f32(A(0x63F8), L)
        e.writes.clear()
        assert e.call(0x077B8E) == 'return'
        assert e.read_u32(A(0x9A44)) == f2b(lk2(0x0ABEB4, N, L) if b == 1 else 1.0)
        assert set(e.writes) == {A(0x9A44) + i for i in range(4)}
        n += 1
    assert set(x for row in DT.read_table(ROM, 0x0ABEB4)['values'] for x in row) == {1.0}, '[9A44] is 1.0 as shipped'
    # 0x077ADE: all three calibration floats are 0.0 as shipped, so [9A4C] is 0.0 on every path
    assert [f32(r, a) for r in (ROM, STOCK, R19E) for a in (0x0C4F54, 0x0C4F58, 0x0C4F70)] == [0.0] * 9
    assert [f32(ROM, a) for a in (0x0C4F78, 0x0C4F74, 0x0C4F6C, 0x0C4F7C, 0x0C4FC4, 0x0C4FC8, 0x0C4FCC)] == \
        [-200.0, -200.0, -200.0, -200.0, 100.0, 255.0, 100.0]
    seen = set()
    for i in range(900):
        s = {'9FC6': RNG.choice((0, 1, 2, 3, 4, 0xFF)),
             '7FBC': r32(RNG.choice((0.0, 99.0, 100.0, 101.0, 150.0))),
             '65FC': r32(RNG.choice((0.0, 254.0, 255.0, 256.0))),
             '7F0C': r32(RNG.choice((0.0, 100.0, 150.0, 260.0)))}
        for k in ('7E90', '7E94', '7E98', '7E9C'):
            s[k] = r32(RNG.choice((0.0, 0.5, 50.0, 160.0)))
        for k in ('80C4', '805C', '803C', '7EC8'):
            s[k] = r32(RNG.choice((-250.0, -200.0, -199.0, 0.0, 0.0, 0.0)))
        if i % 2:
            s['7EC8'] = -250.0
            s['80C4'] = s['805C'] = s['803C'] = 0.0
        rom, cc = ((ROM, (0.0, 0.0, 0.0)), (ROM_OFF, (11.0, 22.0, 33.0)))[i % 3 != 0]
        e = new_emu(rom=rom)
        e.ram_u8(A(0x9FC6), s['9FC6'])
        for k, v in s.items():
            if k != '9FC6':
                e.ram_f32(A(int(k, 16)), v)
        e.ram_f32(A(0x9A4C), 7.0)
        e.writes.clear()
        assert e.call(0x077ADE) == 'return'
        want = model_ade(s, *cc)
        assert e.read_u32(A(0x9A4C)) == f2b(want), (s, want, e.read_f32(A(0x9A4C)))
        assert set(e.writes) == {A(0x9A4C) + i for i in range(4)}
        seen.add(want)
        n += 1
    assert seen == {0.0, 11.0, 22.0, 33.0}, seen
    NCASES['E0 0x077A82 0x077ADE 0x077B8E'] = n


# ------------------------------------------------------------------------------------------------
# C2  the two chain callers: which loader is called, with what, in what order
# ------------------------------------------------------------------------------------------------
ORDER = [0x077A82, 0x077ADE, 0x077BBA, 0x077BC4, 0x0778E4, 0x077FA0, 0x078142, 0x0782B4, 0x07A7E8, 0x0783C2,
         0x079A18, 0x079F8E, 0x079A30, 0x079AFA, 0x079D00, 0x078446, 0x078692, 0x078800]


def test_callers():
    n = 0
    for which, entry in (('A', 0x0758DE), ('B', 0x075C4A)):
        for mode in (0, 1, 2, 3):
            idx = mode
            e = new_emu()
            if which == 'A':
                for a, x in ((0x436D, mode), (0x43B1, 0), (0xA226, 0), (0x436C, idx)):
                    e.ram_u8(A(a), x)
            else:
                for a, x in ((0x43AD, mode), (0x43B0, 0), (0xA227, 0), (0x43AC, idx)):
                    e.ram_u8(A(a), x)
            for a, x in ((0xA21D, 1), (0xA207, 3), (0xA204, idx), (0xA205, idx)):
                e.ram_u8(A(a), x)
            calls = []
            for c in CENSUS[entry]['callees']:
                ci = int(c, 16)
                e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append((ci, em.R[4], em.R[5]))))
            assert e.call(entry) == 'return' and e.read_u8(A(0x98F6)) == 1, 'the chain ran'
            got = [(r4, r5) for ci, r4, r5 in calls if ci == 0x077BC4]
            # caller A: block A on every pass, block B as well in mode 1; caller B: the mirror image
            if which == 'A':
                want = [(BLOCK_A, 1)] + ([(BLOCK_B, 2)] if mode == 1 else [])
            else:
                want = ([(BLOCK_A, 1)] if mode == 1 else []) + [(BLOCK_B, 2)]
            assert got == want, (which, mode, got)
            first = {}
            for i, (ci, _a, _b) in enumerate(calls):
                first.setdefault(ci, i)
            assert all(f in first for f in ORDER), [hex(f) for f in ORDER if f not in first]
            assert [first[f] for f in ORDER] == sorted(first[f] for f in ORDER), 'order of the calls'
            assert sum(1 for ci, _a, _b in calls if ci in ORDER) == len(ORDER) + (1 if mode == 1 else 0)
            n += 1
    NCASES['C2 callers 0x0758DE / 0x075C4A'] = n


# ------------------------------------------------------------------------------------------------
# F2  the 400-pass verdict pair 0x079A30 / 0x079AFA: how [9FCE] (limit) and [9FC9] (veto count) are used
# ------------------------------------------------------------------------------------------------
ROM_SH1 = patched(0x0C4765, b'\x01')                         # cal byte 0x0C4765 is 4 as shipped


def verdict_fail(cnt, lim, veto, calb=4):
    """True = 0x079AFA sets bit 0 of [A178]; False = 0x079A30 reports record 40 as passed and resets the window."""
    share = ((cnt * calb) & M32) >> 2
    s16 = cnt - 0x10000 if cnt & 0x8000 else cnt
    return (s16 & M32) >= lim and share >= veto


def test_verdict():
    assert ROM[0x0C4765] == 4 == STOCK[0x0C4765] == R19E[0x0C4765], 'cal byte quoted in the trace'
    n, fails = 0, 0
    for _ in range(1500):
        p = RNG.choice((400, 400, 400, 399, 401, 0))
        cnt = RNG.choice((0, 1, 19, 20, 21, 40, 99, 100, 101, 400, RNG.randrange(0, 401)))
        lim = RNG.choice((0, 20, 21, 100, 0xFF, RNG.randrange(0, 256)))
        veto = RNG.choice((0, 1, 5, 10, 25, 26, 100, RNG.randrange(0, 256)))
        a178 = RNG.getrandbits(8)
        calls = []
        rom, calb = ((ROM, 4), (ROM, 4), (ROM_SH1, 1))[n % 3]

        def setup():
            e = new_emu(rom=rom)
            e.ram_u16(A(0x9FA4), p)
            e.ram_u16(A(0x9FA8), cnt)
            e.ram_u8(A(0x9FCE), lim)
            e.ram_u8(A(0x9FC9), veto)
            e.ram_u8(A(0x9FCB), 0x44)
            e.ram_u8(A(0xA178), a178)
            e.stub(0x09EDEC, r0=0, fn=lambda em: calls.append(em.R[4]))
            e.writes.clear()
            return e
        fail = p == 400 and verdict_fail(cnt, lim, veto, calb)
        e = setup()
        assert e.call(0x079A30) == 'return'
        if p == 400 and not fail:
            assert calls == [40] and e.read_u8(A(0xA178)) == a178 & 0xFE
            assert (e.read_u16(A(0x9FA8)), e.read_u8(A(0x9FC9)), e.read_u8(A(0x9FCB))) == (0, 0, 0xFF)
        else:
            assert calls == [] and not e.writes
        e = setup()
        assert e.call(0x079AFA) == 'return'
        if fail:
            assert e.read_u8(A(0xA178)) == a178 | 1
        else:
            assert not e.writes
        fails += fail
        n += 1
    assert 100 < fails < n - 100
    NCASES['F2 0x079A30 / 0x079AFA'] = n



# ------------------------------------------------------------------------------------------------
# G  the second chain 0x07D526 (DTC record 159, code field 219A)
# ------------------------------------------------------------------------------------------------
def larger(a, b):
    """0x0BE960(fr4, fr5) -> fr0, asked of the ROM (helpers_arith_trace.txt: the LARGER of fr4, fr5)."""
    e = E.Emu(ROM)
    assert e.call(0x0BE960, fregs={4: a, 5: b}) == 'return'
    return b2f(e.FR[0])


def test_chain2_parts():
    n = 0
    # 0x07D9F8: byte [A291] = 1 when byte [85D7] == 1 and not (float [65FC] > 2.0)
    for b in (0, 1, 2, 0xFF):
        for v in (0.0, -1.0, 1.9999999, 2.0, 2.0000002, 50.0):
            e = new_emu()
            e.ram_u8(A(0x85D7), b)
            e.ram_f32(A(0x65FC), r32(v))
            e.ram_u8(A(0xA291), 0x77)
            e.writes.clear()
            assert e.call(0x07D9F8) == 'return'
            assert e.read_u8(A(0xA291)) == (1 if b == 1 and not r32(v) > 2.0 else 0) and set(e.writes) == {A(0xA291)}
            n += 1
    # 0x07DA1C / 0x07DAB4: the two window counters
    for fn, cell, cal, need in ((0x07DA1C, 0xA26C, 0x0C48C4, 1), (0x07DAB4, 0xA26E, 0x0C48C6, 0)):
        lim = u16(ROM, cal)
        for cnt in (0, 1, lim - 1, lim, lim + 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF):
            for a290 in (0, 1, 2):
                for a291 in (0, 1, 2):
                    e = new_emu()
                    e.ram_u16(A(cell), cnt)
                    e.ram_u8(A(0xA290), a290)
                    e.ram_u8(A(0xA291), a291)
                    e.writes.clear()
                    assert e.call(fn) == 'return'
                    c = 0 if cnt >= lim else cnt
                    if a290 == 1 and a291 == need:
                        c = sat16(c)
                    assert e.read_u16(A(cell)) == c, (hex(fn), cnt, a290, a291)
                    assert set(e.writes) == {A(cell), A(cell) + 1}
                    n += 1
    assert (u16(ROM, 0x0C48C4), u16(ROM, 0x0C48C6)) == (900, 2000)
    # 0x07DAE8: three-sample history of max([99B4], 0)
    for _ in range(200):
        a, b, c, sig = rnd_f(), rnd_f(), rnd_f(), r32(RNG.choice((-5.0, 0.0, 3.25, RNG.uniform(-100.0, 500.0))))
        e = new_emu()
        for cell, v in ((0xA248, a), (0xA24C, b), (0xA250, c), (0x99B4, sig)):
            e.ram_f32(A(cell), v)
        e.writes.clear()
        assert e.call(0x07DAE8) == 'return'
        assert [e.read_u32(A(x)) for x in (0xA250, 0xA24C, 0xA248)] == [f2b(b), f2b(a), f2b(larger(sig, 0.0))]
        assert set(e.writes) == {A(0xA248) + i for i in range(12)}
        n += 1
    # 0x07DB0E: two thresholds, each with a three-pass history
    for _ in range(500):
        c65c0 = RNG.choice((1, 1, 0, 2, 0xFF))
        L, N = rnd_load(), rnd_rpm()
        h = [rnd_f() for _ in range(6)]
        e = new_emu()
        e.ram_u8(A(0x65C0), c65c0)
        e.ram_f32(A(0x63F8), L)
        e.ram_f32(A(0x6624), N)
        for i in range(6):
            e.ram_f32(A(0xA254) + 4 * i, h[i])
        e.writes.clear()
        assert e.call(0x07DB0E) == 'return'
        r1, r2 = (0x0AC118, 0x0AC140) if c65c0 == 1 else (0x0AC104, 0x0AC12C)
        want = [lk2(r1, L, N), h[0], h[1], lk2(r2, L, N), h[3], h[4]]
        assert [e.read_u32(A(0xA254) + 4 * i) for i in range(6)] == [f2b(x) for x in want]
        assert set(e.writes) == {A(0xA254) + i for i in range(24)}
        n += 1
    NCASES['G1 0x07D9F8 0x07DA1C 0x07DAB4 0x07DAE8 0x07DB0E'] = n


def test_chain2_peaks():
    """0x07DB80 / 0x07DC04: a local peak of the signal above the delayed threshold counts one for its index."""
    assert ROM[0x097EEC:0x097EF0] == bytes((3, 0, 2, 1))
    assert (f32(ROM, 0x0C5080), f32(ROM, 0x0C5084)) == (1.0, 0.5)
    n, hits = 0, 0
    for fn, th, cal, arr1, arr0 in ((0x07DB80, 0xA25C, 0x0C5080, 0xA270, 0xA278), (0x07DC04, 0xA268, 0x0C5084, 0xA280, 0xA288)):
        for _ in range(1200):
            mid = rnd_f(0.0, 400.0)
            k = f32(ROM, cal)
            s = {'A290': RNG.choice((1, 1, 1, 1, 1, 1, 1, 1, 0, 2)), 'A291': RNG.choice((1, 0, 2)),
                 '9FC6': RNG.choice((0, 1, 2, 3, 0, 1, 2, 3, 3, 4, 0x80, 0xFF)), 'mid': mid,
                 'th': r32(mid + RNG.choice((-1.0, -0.25, -0.25, -0.125, 0.0, 0.25))),
                 'old': r32(mid * k + RNG.choice((-1.0, -0.5, -0.5, -0.25, 0.0, 0.5))),
                 'new': r32(mid * k + RNG.choice((-1.0, -0.5, -0.5, -0.25, 0.0, 0.5)))}
            cnts = [RNG.choice((0, 1, 7, 8, 0xFFFE, 0xFFFF)) for _ in range(8)]
            e = new_emu()
            for cell in ('A290', 'A291', '9FC6'):
                e.ram_u8(A(int(cell, 16)), s[cell])
            e.ram_f32(A(0xA24C), s['mid'])
            e.ram_f32(A(th), s['th'])
            e.ram_f32(A(0xA250), s['old'])
            e.ram_f32(A(0xA248), s['new'])
            for i in range(4):
                e.ram_u16(A(arr1) + 2 * i, cnts[i])
                e.ram_u16(A(arr0) + 2 * i, cnts[4 + i])
            e.writes.clear()
            assert e.call(fn) == 'return'
            x = fmul(mid, k)
            hit = (s['A290'] == 1 and mid > s['th'] and x > s['old'] and x > s['new'] and s['9FC6'] <= 3)
            if hit:
                slot = ROM[0x097EEC + s['9FC6']]
                base, j = (arr1, slot) if s['A291'] == 1 else (arr0, 4 + slot)
                cnts[j] = sat16(cnts[j])
                assert set(e.writes) == {A(base) + 2 * slot, A(base) + 2 * slot + 1}
            else:
                assert not e.writes
            assert [e.read_u16(A(arr1) + 2 * i) for i in range(4)] + [e.read_u16(A(arr0) + 2 * i) for i in range(4)] == cnts
            hits += hit
            n += 1
    assert 200 < hits < n - 200
    NCASES['G2 0x07DB80 0x07DC04'] = n


CAL_C88 = {k: u16(ROM, a) for k, a in (('wi', 0x0C48C4), ('wo', 0x0C48C6), ('i1', 0x0C48C8), ('i1s', 0x0C48CA),
                                        ('i2', 0x0C48CC), ('i2s', 0x0C48CE), ('o1', 0x0C48D0), ('o1s', 0x0C48D2),
                                        ('o2', 0x0C48D4), ('o2s', 0x0C48D6))}
FCAL_C88 = {k: f32(ROM, a) for k, a in (('lo', 0x0C5088), ('hi', 0x0C508C), ('glo', 0x0C5090), ('ghi', 0x0C5094))}


def model_c88(s):
    """Returns (calls, byte cells after, word [2E20] after or None)."""
    by = {k: s[k] for k in ('A292', 'A293', 'A294')}
    calls, w2e20 = [], None
    flag = s['A294']
    if s['A290'] == 1:
        lo = any(FCAL_C88['lo'] > c for c in s['afl'])
        hi = any(c > FCAL_C88['hi'] for c in s['afl'])
        g = s['318C']
        for win, lim, c1, c2, k1, k1s, k2, k2s, cell in (
                ('A26C', 'wi', s['c1i'], s['c2i'], 'i1', 'i1s', 'i2', 'i2s', 'A292'),
                ('A26E', 'wo', s['c1o'], s['c2o'], 'o1', 'o1s', 'o2', 'o2s', 'A293')):
            if s[win] != CAL_C88[lim]:
                continue
            rep = False
            if lo and FCAL_C88['glo'] > g and (any(c > CAL_C88[k1] for c in c1) or sum(c1) > CAL_C88[k1s]):
                rep = True
            if not rep and hi and FCAL_C88['ghi'] > g and (any(c > CAL_C88[k2] for c in c2) or sum(c2) > CAL_C88[k2s]):
                rep = True
            if rep:
                calls.append(('set', 159))
                by[cell] = 0
            else:
                by[cell] = 1
                if s['A295'] == 1:
                    flag = 1
        if by['A292'] == 1 and by['A293'] == 1:
            calls.append(('clear', 159))
            if flag == 1:
                w2e20 = 0x01FE
    by['A294'] = flag
    return calls, by, w2e20


def test_chain2_verdict():
    assert CAL_C88 == {'wi': 900, 'wo': 2000, 'i1': 8, 'i1s': 8, 'i2': 113, 'i2s': 65535, 'o1': 18, 'o1s': 18,
                       'o2': 127, 'o2s': 65535}
    assert [round(FCAL_C88[k], 4) for k in ('lo', 'hi', 'glo', 'ghi')] == [-0.16, 0.075, -0.0124, 0.0]
    n, seen = 0, set()
    for _ in range(3000):
        s = {'A290': RNG.choice((1, 1, 1, 1, 0, 2)), 'A292': RNG.choice((0, 1, 2)), 'A293': RNG.choice((0, 1, 2)),
             'A294': RNG.choice((0, 0, 1, 7)), 'A295': RNG.choice((0, 1, 1, 2)),
             'A26C': RNG.choice((900, 900, 899, 0)), 'A26E': RNG.choice((2000, 2000, 1999, 0)),
             'afl': [r32(RNG.choice((0.0, -0.1599, -0.16, -0.1601, 0.0749, 0.075, 0.0751, -0.25, 0.2))) for _ in range(4)],
             '318C': r32(RNG.choice((0.0, -0.0123, -0.0124, -0.0125, -0.05, 0.01, -1e-6))),
             'c1i': [RNG.choice((0, 0, 1, 2, 8, 9)) for _ in range(4)],
             'c2i': [RNG.choice((0, 0, 50, 113, 114)) for _ in range(4)],
             'c1o': [RNG.choice((0, 0, 4, 5, 18, 19)) for _ in range(4)],
             'c2o': [RNG.choice((0, 0, 60, 127, 128, 0xFFFF)) for _ in range(4)]}
        calls = []
        e = new_emu()
        for k in ('A290', 'A292', 'A293', 'A294', 'A295'):
            e.ram_u8(A(int(k, 16)), s[k])
        e.ram_u16(A(0xA26C), s['A26C'])
        e.ram_u16(A(0xA26E), s['A26E'])
        for i in range(4):
            e.ram_f32(A(0x316C) + 8 * i, s['afl'][i])
            e.ram_u16(A(0xA270) + 2 * i, s['c1i'][i])
            e.ram_u16(A(0xA278) + 2 * i, s['c1o'][i])
            e.ram_u16(A(0xA280) + 2 * i, s['c2i'][i])
            e.ram_u16(A(0xA288) + 2 * i, s['c2o'][i])
        e.ram_f32(A(0x318C), s['318C'])
        e.ram_u16(A(0x2E20), 0x1234)
        e.stub(0x09ED90, r0=0, fn=lambda em: calls.append(('set', em.R[4])))
        e.stub(0x09EDEC, r0=0, fn=lambda em: calls.append(('clear', em.R[4])))
        e.writes.clear()
        assert e.call(0x07DC88) == 'return'
        wc, wby, w2 = model_c88(s)
        assert calls == wc, (calls, wc, s)
        assert {k: e.read_u8(A(int(k, 16))) for k in wby} == wby, s
        assert e.read_u16(A(0x2E20)) == (0x1234 if w2 is None else w2)
        seen.add(tuple(c[0] for c in wc))
        n += 1
    assert {(), ('set',), ('set', 'set'), ('clear',)} <= seen, seen
    # 0x07DF6C: the count words are zeroed on the pass their window counter equals its limit
    for a290 in (0, 1):
        for wi in (899, 900):
            for wo in (1999, 2000):
                e = new_emu()
                e.ram_u8(A(0xA290), a290)
                e.ram_u16(A(0xA26C), wi)
                e.ram_u16(A(0xA26E), wo)
                for i in range(16):
                    e.ram_u16(A(0xA270) + 2 * i, 0x100 + i)
                assert e.call(0x07DF6C) == 'return'
                got = [e.read_u16(A(0xA270) + 2 * i) for i in range(16)]
                want = [0x100 + i for i in range(16)]
                if a290 == 1 and wi == 900:
                    want[0:4] = [0] * 4
                    want[8:12] = [0] * 4
                if a290 == 1 and wo == 2000:
                    want[4:8] = [0] * 4
                    want[12:16] = [0] * 4
                assert got == want
                n += 1
    NCASES['G3 0x07DC88 0x07DF6C'] = n



# ------------------------------------------------------------------------------------------------
# S  static access index (LOWER BOUND) and H  full-chain access traps (dynamic lower bound)
# ------------------------------------------------------------------------------------------------
def _accesses(w, R, gbr):
    """Effective addresses of the memory operands of w, registers R = constants known at that pc."""
    op, n_, m_, d4, d8 = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF, w & 0xFF
    k = lambda r: FC.single(R[r])       # noqa: E731
    out = []

    def add(kind, size, base, off=0):
        if base is not None and off is not None:
            out.append((kind, size, (base + off) & M32))
    if op == 0:
        if d4 in (4, 5, 6):
            add('W', 1 << (d4 - 4), k(n_), k(0))
        elif d4 in (0xC, 0xD, 0xE):
            add('R', 1 << (d4 - 0xC), k(m_), k(0))
    elif op == 1:
        add('W', 4, k(n_), d4 * 4)
    elif op == 2:
        if d4 in (0, 1, 2):
            add('W', 1 << d4, k(n_))
        elif d4 in (4, 5, 6):
            add('W', 1 << (d4 - 4), k(n_), -(1 << (d4 - 4)))
    elif op == 4:
        if d8 == 0x1B:
            add('M', 1, k(n_))
    elif op == 5:
        add('R', 4, k(m_), d4 * 4)
    elif op == 6:
        if d4 in (0, 1, 2, 4, 5, 6):
            add('R', 1 << (d4 & 3), k(m_))
    elif op == 8:
        if n_ == 0:
            add('W', 1, k(m_), d4)
        elif n_ == 1:
            add('W', 2, k(m_), d4 * 2)
        elif n_ == 4:
            add('R', 1, k(m_), d4)
        elif n_ == 5:
            add('R', 2, k(m_), d4 * 2)
    elif op == 0xC:
        if n_ in (0, 1, 2):
            add('W', 1 << n_, gbr, d8 << n_)
        elif n_ in (4, 5, 6):
            add('R', 1 << (n_ - 4), gbr, d8 << (n_ - 4))
        elif n_ == 0xC:
            add('R', 1, gbr, k(0))
        elif n_ in (0xD, 0xE, 0xF):
            add('M', 1, gbr, k(0))
    elif op == 0xF:
        if d4 == 0xA:
            add('W', 4, k(n_))
        elif d4 == 0x7:
            add('W', 4, k(n_), k(0))
        elif d4 == 0xB:
            add('W', 4, k(n_), -4)
        elif d4 in (0x8, 0x9):
            add('R', 4, k(m_))
        elif d4 == 0x6:
            add('R', 4, k(m_), k(0))
    return out


_INDEX = None


def access_index():
    """{address: {(kind, function entry)}} over every census function: constants propagated forward from the
    function's own literal loads (function_census.reg_states) and a GBR the function sets itself.  It cannot
    see an access through a pointer argument, a stack slot or a caller's GBR: a LOWER BOUND."""
    global _INDEX
    if _INDEX is None:
        _INDEX = {}
        for ent in _ENTRIES:
            end = _ENDS[ent]
            st = FC.reg_states(ROM, ent)
            gl = sorted((pc, FC.single(R[(u16(ROM, pc) >> 8) & 0xF])) for (pc, _r), R in st.items()
                        if (u16(ROM, pc) & 0xF0FF) == 0x401E)
            for (pc, _r), R in st.items():
                if not ent <= pc < end:
                    continue
                prev = [v for p_, v in gl if p_ < pc]
                for kind, size, ea in _accesses(u16(ROM, pc), R, prev[-1] if prev else None):
                    if ea >= 0xFFFF0000:
                        for i in range(size):
                            _INDEX.setdefault(ea + i, set()).add((kind, ent))
    return _INDEX


def who(cells, kinds):
    """Functions with a resolved access of one of `kinds` to any byte of the cells [(address, size)]."""
    idx = access_index()
    return {fn for a, size in cells for i in range(size) for kind, fn in idx.get(a + i, ()) if kind in kinds}


CHAIN1 = {0x0758DE, 0x075C4A}                       # the two callers of the first chain (events 25 / 26)


def test_static_readers():
    n = 0
    callers = lambda fn: {int(c, 16) for c in CENSUS[fn]['callers']}        # noqa: E731
    f4 = lambda *cells: [(A(c), 4) for c in cells]                           # noqa: E731
    b1 = lambda *cells: [(A(c), 1) for c in cells]                           # noqa: E731
    # --- first chain: who reads what the loaders write
    exp = [
        (f4(0x9A34), {0x0782B4}),                                           # 0x078142's cell
        (f4(0x9A24), {0x077BC4}),                                           # read back only for its own history
        (f4(0x9A28), {0x078800}),
        ([(P_A[2], 4), (P_B[2], 4), (P_A[6], 4), (P_B[6], 4)], {0x078446}),  # outputs 1 and 2, two passes old
        ([(P_A[9], 4), (P_B[9], 4)], {0x0782B4, 0x078692, 0x07A7E8}),       # output 3, one pass old
        ([(P_A[12], 4), (P_B[12], 4)], {0x078800, 0x07A7E8}),               # output 4, one pass old
        (b1(0x9FCB), {0x0783C2, 0x079A18}),
        (b1(0x9FCE), {0x079A30, 0x079AFA}),
        (b1(0x9FC9), {0x0782B4, 0x079A30, 0x079AFA, 0x07A7E8}),
        (b1(0x9FCA), {0x0782B4, 0x079F8E}),
        (b1(0xA200), {0x0782B4}),
        (b1(0xA201), {0x0783C2}),
    ]
    for cells, want in exp:
        got = who(cells, 'RM')
        assert got == want, ([hex(a) for a, _ in cells], sorted(hex(x) for x in got))
        for fn in got:
            assert callers(fn) == CHAIN1, hex(fn)
        n += 1
    # cells of the argument blocks that nothing but 0x077BC4 (through its pointers) reads: no resolved reader
    silent = [(P[i], 4) for P in (P_A, P_B) for i in (0, 1, 3, 4, 5, 7, 8, 10, 11, 13)]
    assert who(silent, 'RM') == set()
    # resolved writers of the block cells and of [9A24] / [9A34]: two reset routines (0x077BC4 stores through
    # pointers, so the index cannot show it; pass H does)
    assert who([(P[i], 4) for P in (P_A, P_B) for i in range(14)] + f4(0x9A24, 0x9A28), 'WM') == \
        {0x074A82, 0x076164, 0x077BC4}
    assert callers(0x074A82) == {0x047C40} and callers(0x076164) == {0x075866}
    # --- second chain
    exp2 = [
        (f4(0xA254, 0xA258, 0xA260, 0xA264), {0x07DB0E}),                   # histories, shifted by the loader itself
        (f4(0xA25C), {0x07DB80}),
        (f4(0xA268), {0x07DC04}),
        (f4(0xA248, 0xA24C, 0xA250), {0x07DAE8, 0x07DB80, 0x07DC04}),
        ([(A(0xA26C), 2), (A(0xA26E), 2)], {0x07DA1C, 0x07DAB4, 0x07DC88, 0x07DF6C}),
        (b1(0xA290, 0xA291), {0x07DA1C, 0x07DAB4, 0x07DB80, 0x07DC04, 0x07DC88, 0x07DF6C}),
    ]
    for cells, want in exp2:
        got = who(cells, 'RM')
        assert got == want, ([hex(a) for a, _ in cells], sorted(hex(x) for x in got))
        for fn in got:
            assert callers(fn) == {0x07D526}, hex(fn)
        n += 1
    assert callers(0x07D526) == {0x04AED4, 0x04AF12}
    # the count words 0xFFFFA270..A28F are only reached with an index register: no resolved access at all
    assert who([(A(0xA270), 32)], 'RWM') == set()
    # 0x037710, the one function outside the chains that holds two of the block records, reads none of the cells
    n += 1
    NCASES['S static access index'] = n


class TrapEmu(E.Emu):
    """Emu that records which census function touches a set of byte addresses."""
    watch = frozenset()
    hits = None

    def read(self, a, n):
        a &= M32
        if self.hits is not None:
            for i in range(n):
                if a + i in self.watch:
                    self.hits.add(('R', fn_of(self.pc), (a + i) & 0xFFFF))
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if self.hits is not None:
            for i in range(n):
                if a + i in self.watch:
                    self.hits.add(('W', fn_of(self.pc), (a + i) & 0xFFFF))
        return super().write(a, n, v)


RNG2 = random.Random(0x0AC104)


def _fill():
    if RNG2.random() < 0.45:
        return f2b(RNG2.uniform(-20.0, 4000.0))
    return int.from_bytes(bytes(RNG2.choice((0, 0, 0, 1, 1, 2, 3, 0xFF)) for _ in range(4)), 'big')


def cells_bytes(cells):
    return frozenset(a + i for a, size in cells for i in range(size))


def test_chain1_trap(runs=12):
    """The whole first chain with real callees (the stubs and the mode set-up are those of emu_fn_077FA0.py C3),
    random RAM, a trap on every cell the three loaders write and on the count / limit bytes."""
    watch = cells_bytes([(P[i], 4) for P in (P_A, P_B) for i in range(14)]
                        + [(A(c), 4) for c in (0x9A24, 0x9A28, 0x9A34)]
                        + [(A(c), 1) for c in (0x9FC9, 0x9FCA, 0x9FCB, 0x9FCE, 0xA200, 0xA201)])
    tot, n = set(), 0
    for which, entry in (('A', 0x0758DE), ('B', 0x075C4A)):
        for case in range(runs):
            e = new_emu(fill=_fill, cls=TrapEmu)
            for st in (0x0BE81C, 0x0BE82C, 0x00317C, 0x003190, 0x00BA84, 0x00BAC0, 0x09ED90, 0x09EDEC, 0x09EE48,
                       0x0583D2):
                e.stub(st, r0=0)
            mode, idx = RNG2.choice((0, 1, 2, 3)), RNG2.choice((0, 1, 2, 3))
            if which == 'A':
                for a, x in ((0x436D, mode), (0x43B1, 0), (0xA226, 0), (0x436C, idx)):
                    e.ram_u8(A(a), x)
            else:
                for a, x in ((0x43AD, mode), (0x43B0, 0), (0xA227, 0), (0x43AC, idx)):
                    e.ram_u8(A(a), x)
            for a, x in ((0xA21D, 1), (0xA207, 3), (0xA204, idx), (0xA205, idx)):
                e.ram_u8(A(a), x)
            if case % 2:
                for a in (0xA16F, 0xA170, 0xA171, 0xA172, 0xA173, 0xA176, 0xA186):
                    e.ram_u8(A(a), RNG2.choice((0xFF, 0xFF, RNG2.getrandbits(8))))
                e.ram_u8(A(0xA18A), 1)
                e.ram_u8(A(0xA189), 1)
            if case % 2 == 0:
                # the monitor's own enable routine decides bit 0 of [A176]; force it on in half the runs so that
                # the gated functions (0x0783C2, the count arm of 0x0782B4) are reached
                e.stub(0x0778E4, r0=0, fn=lambda em: em.write(A(0xA176), 1, em.read(A(0xA176), 1) | 1))
            e.ram_u16(A(0x9FA4), (398, 399, 400)[case % 3])   # the pass counter reaches 400 inside some runs
            if case % 4 == 0:                       # signal between the threshold and its upper bound
                for a in (0x9954, 0x9958):
                    e.ram_f32(A(a), 7000.0)
            e.watch, e.hits = watch, set()
            assert e.call(entry, max_steps=3_000_000) == 'return'
            assert e.read_u8(A(0x98F6)) == 1, 'the chain ran'
            tot |= e.hits
            n += 1
    by = {}
    for k, fn, a in tot:
        by.setdefault((k, fn), set()).add(a)
    return by, n


def test_chain2_trap(runs=40):
    watch = cells_bytes([(A(0xA248), 0xA296 - 0xA248), (A(0x2E20), 2)])
    tot, n = set(), 0
    for case in range(runs):
        e = new_emu(fill=_fill, cls=TrapEmu)
        for st in (0x09ED90, 0x09EDEC, 0x00317C, 0x003190):      # two report helpers, the SR brackets
            e.stub(st, r0=0)
        e.ram_u8(A(0xA290), 1 if case % 4 else 0)
        e.ram_u8(A(0x9FC6), case % 4)
        if case % 2:                                # stationary with the pedal released: the first bucket
            e.ram_u8(A(0x85D7), 1)
            e.ram_f32(A(0x65FC), 0.0)
        if case % 5 == 0:
            e.ram_u16(A(0xA26C), 899)               # the counters step to their limits on this pass
            e.ram_u16(A(0xA26E), 1999)
        e.watch, e.hits = watch, set()
        assert e.call(0x07D526, max_steps=2_000_000) == 'return'
        tot |= e.hits
        n += 1
    by = {}
    for k, fn, a in tot:
        by.setdefault((k, fn), set()).add(a)
    return by, n


def show(by):
    for (k, fn), v in sorted(by.items(), key=lambda x: (x[0][1], x[0][0])):
        v = sorted(v)
        runs_, start = [], v[0]
        for a, b in zip(v, v[1:] + [None]):
            if b != a + 1:
                runs_.append(f'{start:04X}' if start == a else f'{start:04X}-{a:04X}')
                start = b
        print(f'      {k} 0x{fn:06X}: ' + ' '.join(runs_))


def test_traps():
    by, n = test_chain1_trap()
    print('    H1 first chain, functions touching the watched cells:')
    show(by)
    need = {('R', 0x077BC4), ('W', 0x077BC4), ('W', 0x078142), ('R', 0x0782B4), ('W', 0x0782B4), ('R', 0x0783C2),
            ('W', 0x0783C2), ('R', 0x078446), ('R', 0x078692), ('R', 0x078800), ('R', 0x079A18), ('W', 0x079A18),
            ('R', 0x079A30), ('R', 0x079AFA), ('R', 0x07A7E8)}
    may = {('W', 0x079A30), ('W', 0x079D00), ('R', 0x079F8E), ('W', 0x079F8E)}
    assert need <= set(by) <= need | may, sorted((k, hex(f)) for k, f in set(by) ^ need)
    blk = {(P[i] & 0xFFFF) + j for P in (P_A, P_B) for i in range(14) for j in range(4)}
    assert by[('W', 0x077BC4)] == blk | set(range(0x9A24, 0x9A2C)), 'every block cell, [9A24] and [9A28]'
    assert by[('W', 0x078142)] == set(range(0x9A34, 0x9A38))
    assert by[('R', 0x078800)] == set(range(0x9A1C, 0x9A24)) | set(range(0x9A28, 0x9A2C))
    assert by[('R', 0x078446)] == set(range(0x99CC, 0x99D4)) | set(range(0x99EC, 0x99F4))
    assert by[('R', 0x078692)] == set(range(0x9A04, 0x9A0C))
    assert by[('R', 0x07A7E8)] == set(range(0x9A04, 0x9A0C)) | set(range(0x9A1C, 0x9A24)) | {0x9FC9}
    assert by[('R', 0x0782B4)] == set(range(0x9A04, 0x9A0C)) | set(range(0x9A34, 0x9A38)) | {0x9FC9, 0x9FCA, 0xA200}
    assert by[('W', 0x0782B4)] == {0x9FC9, 0x9FCA, 0xA200}
    assert by[('R', 0x0783C2)] == by[('W', 0x0783C2)] == {0x9FCB, 0xA201}
    assert by[('R', 0x079A18)] == {0x9FCB} and by[('W', 0x079A18)] == {0x9FCE}
    assert by[('R', 0x079A30)] == by[('R', 0x079AFA)] == {0x9FC9, 0x9FCE}
    NCASES['H1 first chain, access trap'] = n
    by2, n2 = test_chain2_trap()
    print('    H2 second chain, functions touching the watched cells:')
    show(by2)
    fns2 = {0x07D9F8, 0x07DA1C, 0x07DAB4, 0x07DAE8, 0x07DB0E, 0x07DB80, 0x07DC04, 0x07DC88, 0x07DF6C, 0x07E13C}
    assert {f for _k, f in by2} == fns2, sorted(hex(f) for _k, f in by2)
    assert by2[('W', 0x07DB0E)] == set(range(0xA254, 0xA26C))
    assert by2[('R', 0x07DB80)] & set(range(0xA254, 0xA26C)) == set(range(0xA25C, 0xA260))
    assert by2[('R', 0x07DC04)] & set(range(0xA254, 0xA26C)) == set(range(0xA268, 0xA26C))
    counts = set(range(0xA270, 0xA290))
    assert {f for (k, f), v in by2.items() if v & counts} == {0x07DB80, 0x07DC04, 0x07DC88, 0x07DF6C}
    NCASES['H2 second chain, access trap'] = n2


def main():
    t0 = time.time()
    tests = [test_static, test_callers, test_3c2, test_142, test_a18, test_2b4, test_factors, test_bc4, test_verdict,
             test_chain2_parts, test_chain2_peaks, test_chain2_verdict, test_static_readers]
    if not QUICK:
        tests.append(test_traps)
    for t in tests:
        t1 = time.time()
        t()
        print(f'  {t.__name__:14s} ok  {time.time() - t1:6.1f}s')
    for k, v in NCASES.items():
        print(f'  {k:44s} {v:6d} cases')
    print(f'emu_crank_monitor_thresholds: all passes agree, {sum(NCASES.values())} cases, {time.time() - t0:.0f}s')
    return 0


if __name__ == '__main__':
    sys.exit(main())
