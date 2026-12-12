#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/timing_040528_trace.txt.

    python3 scripts/trace/emu_timing_040528.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also read    : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin (latest flashed) for the
               calibration comparison (every scalar, record, axis and data block named is asserted identical).

Functions run in scripts/sh2e_emu.py with their callees executed from ROM:
  0x040516  the entry the task calls (bsr 0x040520, then tail-branch to 0x040528)
  0x040520  [7F82] = 0
  0x040528  (GBR 0xFFFF7F74)  the function under trace: writes float [7F74]
  0x021016 / 0x02F8EA / 0x022CF4 / 0x0BEAB0   its four small callees
  0x0BE830 / 0x0BE8E4 on the eight records   (which argument feeds which axis)
  0x040478 / 0x0404BA  the two other writers of the 0x7F74 block (start-up seed, re-arm)
  0x0232A6  the writer of [6630] and [663C] (two of the float inputs)
  0x051B06  the writer of [89AC]; 0x0517A0 the writer of [895C] and [8960]; 0x051D70 the [89C8] gate
  0x03F368  whole function: where +[7F74] goes (EIGHT cells: [7E90..7E9C] through three clamp stages,
            [7EB0..7EBC] unclamped), one run per path, and the tail formula over a grid of limits
A Python model written from the bytes is compared per case on every RAM cell the function writes, on the
exact set of RAM bytes written, on the set of RAM cells read before being written (so the ORDER of the
short-circuit gates is checked, not just their conjunction), and on the output-store / gate-branch address
the emulator actually executed.  Table lookups are compared to a Python bilinear interpolation with
tolerance 1e-4 (no claim depends on the last bit of a float; corrections item 110).  A reader / writer scan
(CFG constant propagation from every census function, as fn_dump does) re-derives who touches the 0x7F74
block and the cells 0xFFFF7E90..0xFFFF7EBF; it is a LOWER BOUND.

Added by the settle pass (2026-11-28): the shipped calibration is degenerate (0x0AE158 and 0x0ADC28 flat,
the A and B record pairs identical, 0x0D2B20 = 0), so four statements of the trace are also run on PATCHED
ROM COPIES in which the degeneracy is removed (test_patched); NaN inputs (test_nan); the band flags in the
emulator and the reachability of path B from a reset, seeded or not (test_band, test_band_emu, test_noseed);
the tail of 0x03F368 (test_F368_tail).

Names are neutral on purpose: [xxxx] is RAM 0xFFFFxxxx; N = [6624], T = [895C].  Nothing here establishes
what an input IS.  Deterministic (fixed RNG seed); exits 0 when every assertion holds; runs in about a minute.
"""
import bisect
import hashlib
import json
import math
import os
import random
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
import sh2e_emu as E            # noqa: E402
import desc_types as DT         # noqa: E402

BIN = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
ROM = open(BIN, 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
assert hashlib.md5(R19E).hexdigest() == 'a249be081121f49f20ae0b32f079f114', 'wrong 20.19e bin'

f2b, b2f = E.f2b, E.b2f
M32 = 0xFFFFFFFF
RNG = random.Random(0x040528)
NCASES = {}
K6965 = b2f(0x428B4CCC)

REC_L = 0x0AE158            # 1-D float32 x9, axis fed [663C]
REC_M = 0x0ADC28            # 1-D uint8 x8, axis fed [7FBC]
REC_A = {0: 0x0AE3A8, 2: 0x0AE3C4}      # path A, by selector
REC_B = {0: 0x0AE3E0, 2: 0x0AE3FC}      # path B
REC_C = {0: 0x0AE418, 2: 0x0AE434}      # path C
RECORDS = [REC_M, REC_L, 0x0AE3A8, 0x0AE3C4, 0x0AE3E0, 0x0AE3FC, 0x0AE418, 0x0AE434]


def A(x):
    return 0xFFFF0000 | x


def u8(rom, a):
    return rom[a]


def u16(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


def u32(rom, a):
    return struct.unpack_from('>I', rom, a)[0]


def f32(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def fgt(x, y):
    """fcmp/gt FRm,FRn with FRn = x, FRm = y: T = (x > y); false when either is NaN"""
    return x > y


def rz(q, fallback):
    if not math.isfinite(fallback):
        return b2f(f2b(fallback))
    if q == 0:
        return b2f(f2b(fallback))
    return b2f(E.rz_bits(q))


def rz_add(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return x + y
    return rz(Fraction(x) + Fraction(y), x + y)


def rz_sub(x, y):
    return rz_add(x, -y)


def rz_mul(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return x * y
    return rz(Fraction(x) * Fraction(y), x * y)


def qf(x):
    return b2f(f2b(x))


def close(a, b, tol=1e-4):
    return abs(a - b) <= tol * max(1.0, abs(b))


def lin(ax, x):
    """index and fraction on a clamped axis"""
    if x <= ax[0]:
        return 0, 0.0
    if x >= ax[-1]:
        return len(ax) - 2, 1.0
    for i in range(len(ax) - 1):
        if ax[i] <= x <= ax[i + 1]:
            return i, (x - ax[i]) / (ax[i + 1] - ax[i])
    raise AssertionError


def interp1(rec, x, rom=ROM):
    t = DT.read_table(rom, rec)
    ax, v = t['axes']['x'], t['values']
    i, f = lin(ax, x)
    return v[i] + (v[i + 1] - v[i]) * f


def interp2(rec, a4, a8, rom=ROM):
    """a4 feeds the +4 axis (read_table 'y'), a8 the +8 axis ('x'); values[x][y]"""
    t = DT.read_table(rom, rec)
    ay, ax, v = t['axes']['y'], t['axes']['x'], t['values']
    i, fi = lin(ay, a4)
    j, fj = lin(ax, a8)
    lo = v[j][i] + (v[j][i + 1] - v[j][i]) * fi
    hi = v[j + 1][i] + (v[j + 1][i + 1] - v[j + 1][i]) * fi
    return lo + (hi - lo) * fj


# ------------------------------------------------------------------ emulator harness
SENT = {8: 0x88888888, 9: 0x99999999, 10: 0xAAAAAAAA, 11: 0xBBBBBBBB, 12: 0xCCCCCCCC, 13: 0xDDDDDDDD,
        14: 0xEEEEEEEE}
FSENT = {12: 0x3F8CCCCD, 13: 0x40133333, 14: 0x40566666, 15: 0x408CCCCD}
GBR_SENT = 0xFFFF1234


def poke(e, a, n, v):
    """write RAM WITHOUT marking it initialised: its first read lands in uninit_reads"""
    o = a - E.RAM_LO
    e.ram[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')


def pokef(e, a, x):
    poke(e, a, 4, f2b(x))


def peek(e, a, n):
    o = a - E.RAM_LO
    return int.from_bytes(e.ram[o:o + n], 'big')


def peekf(e, a):
    return b2f(peek(e, a, 4))


def fresh(e):
    e.init = bytearray(len(e.init))
    e.ram = bytearray(len(e.ram))
    e.uninit_reads.clear()
    e.writes.clear()
    e.executed.clear()
    e.stack_low = E.STACK_TOP
    e.steps = 0


def soft(e):
    """keep RAM contents, forget what was written / initialised (for sequences)"""
    e.init = bytearray(len(e.init))
    e.uninit_reads.clear()
    e.writes.clear()
    e.executed.clear()
    e.stack_low = E.STACK_TOP
    e.steps = 0


def run(e, entry, check_saved=True, regs_extra=None, fregs=None, stop_at=()):
    regs = {i: RNG.getrandbits(32) for i in range(8)}
    regs.update(SENT)
    if regs_extra:
        regs.update(regs_extra)
    for i in range(12):
        e.FR[i] = RNG.getrandbits(32)
    for i, v in FSENT.items():
        e.FR[i] = v
    e.gbr = GBR_SENT
    r = e.call(entry, regs=regs, fregs=fregs, stop_at=stop_at)
    if not stop_at:
        assert r == 'return'
    if check_saved and not stop_at:
        for i, v in SENT.items():
            assert e.R[i] == v, f'{entry:06X}: r{i} not preserved'
        assert e.R[15] == E.STACK_TOP, 'r15 not restored'
        assert e.gbr == GBR_SENT, 'GBR not restored'
        for i, v in FSENT.items():
            assert e.FR[i] == v, f'{entry:06X}: fr{i} not preserved'
    return r


def wset(cells):
    s = set()
    for a, n in cells:
        s |= {a + i for i in range(n)}
    return s


def count(k, n=1):
    NCASES[k] = NCASES.get(k, 0) + n


# ================================================================== calibration
CAL_F = (0xD2B20, 0xD2B28, 0xD2B2C, 0xD2B30, 0xD2B34, 0xD2B38, 0xD2B3C, 0xD2B40, 0xD2B44, 0xD2B48)


def cals(rom):
    k = {'%05X' % a: f32(rom, a) for a in CAL_F}
    k['D29B4'] = u16(rom, 0xD29B4)
    return k


K = cals(ROM)


def rec_extent(rom, rec):
    """(record bytes, [(axis addr, n floats)], (data addr, n cells, cell size))"""
    if DT.is_2d(rom, rec):
        ny, nx = rom[rec + 1], rom[rec + 3]
        ya, xa, dp = struct.unpack_from('>III', rom, rec + 4)
        return 28, [(ya, ny), (xa, nx)], (dp, ny * nx, DT.TYPE_SIZES[DT.typecode(rom, rec)])
    n = u16(rom, rec)
    ax, dp = struct.unpack_from('>II', rom, rec + 4)
    return 20, [(ax, n)], (dp, n, DT.TYPE_SIZES[DT.typecode(rom, rec)])


def test_calibration():
    print('calibration (20.19c; asserted identical in stock and 20.19e)')
    assert K == dict([('D2B20', 0.0), ('D2B28', 2300.0), ('D2B2C', 14.0), ('D2B30', 20.0), ('D2B34', 300.0),
                      ('D2B38', 400.0), ('D2B3C', 195.0), ('D2B40', -200.0), ('D2B44', -199.0),
                      ('D2B48', 2000.0), ('D29B4', 0)]), K
    assert cals(STOCK) == K and cals(R19E) == K
    print('  scalars:', ', '.join('0x0%s = %g' % (k, v) for k, v in K.items()))
    # code of the whole 0x040478..0x040918 block (three functions + this one + pools) and of the callees
    for a, b in ((0x040478, 0x040918), (0x021016, 0x021026), (0x02F8EA, 0x02F8F4), (0x022CF4, 0x022CFE),
                 (0x022F92, 0x022F9C), (0x0BEAB0, 0x0BEAB8), (0x0232A6, 0x023558), (0x03F368, 0x03FB88),
                 (0x0C31E8, 0x0C31F8), (0x0D2976, 0x0D2977)):
        assert ROM[a:b] == STOCK[a:b] == R19E[a:b], f'{a:06X}..{b:06X} differs between bins'
    # every context routine the analysis file quotes (function .. end of its pools), the runtime library, and
    # the idle-side scalars: identical in the three bins
    for a, b in ((0x0238EA, 0x023A70), (0x02B334, 0x02B780), (0x047C40, 0x0487A0), (0x04907C, 0x049A7A),
                 (0x04AA58, 0x04AE6A), (0x050DE2, 0x0513BA), (0x0517A0, 0x051A04), (0x051B06, 0x051D2C),
                 (0x051D70, 0x052048), (0x053248, 0x053440), (0x05EB3E, 0x05EB4A), (0x05EBA8, 0x05EBAC),
                 (0x0BE4FA, 0x0BEAB8), (0x0D654C, 0x0D6550), (0x0D6280, 0x0D6284), (0x0D6218, 0x0D621A),
                 (0x0D6538, 0x0D6540)):
        assert ROM[a:b] == STOCK[a:b] == R19E[a:b], f'{a:06X}..{b:06X} differs between bins'
    for rec in RECORDS:
        n, axes, (dp, cells, w) = rec_extent(ROM, rec)
        assert ROM[rec:rec + n] == STOCK[rec:rec + n] == R19E[rec:rec + n], hex(rec)
        for a, m in axes:
            assert ROM[a:a + 4 * m] == STOCK[a:a + 4 * m] == R19E[a:a + 4 * m], hex(a)
        assert ROM[dp:dp + cells * w] == STOCK[dp:dp + cells * w] == R19E[dp:dp + cells * w], hex(dp)
        assert DT.fixed_type(rec) is None                      # typed wrappers: the typecode byte is live
        t = DT.read_table(ROM, rec)
        flat = [x for row in t['values'] for x in (row if isinstance(row, list) else [row])]
        dims = ('%dx%d' % (ROM[rec + 1], ROM[rec + 3])) if t['dim'] == '2D' else 'x%d' % u16(ROM, rec)
        print('  record 0x%06X %s %-7s %-4s scale %s bias %s  data %g .. %g%s'
              % (rec, t['dim'], t['type_name'], dims, t['scale'], t['bias'], min(flat), max(flat),
                 '  FLAT' if min(flat) == max(flat) else ''))
    # geometry facts the analysis file states
    tl, tm = DT.read_table(ROM, REC_L), DT.read_table(ROM, REC_M)
    assert tl['typecode'] == 0 and tl['values'] == [-200.0] * 9
    assert tl['axes']['x'] == [-20.0, -10.0, -5.0, -2.0, 0.0, 2.0, 5.0, 10.0, 20.0]
    assert tm['typecode'] == 4 and tm['values'] == [1.0] * 8 and (tm['scale'], tm['bias']) == (1.0, 0.0)
    assert all(close(a, b) for a, b in zip(tm['axes']['x'], [0, 3.2, 6.4, 8, 9.6, 11.4, 13, 14]))
    for r0, r2 in ((0x0AE3A8, 0x0AE3C4), (0x0AE3E0, 0x0AE3FC)):
        assert DT.read_table(ROM, r0)['values'] == DT.read_table(ROM, r2)['values']
        assert DT.read_table(ROM, r0)['axes'] == DT.read_table(ROM, r2)['axes']
    c0, c2 = DT.read_table(ROM, 0x0AE418), DT.read_table(ROM, 0x0AE434)
    assert c0['values'] != c2['values'] and c0['axes']['x'] == [750.0, 1000.0] and c2['axes']['x'] == [0.0, 1000.0]
    assert c0['axes']['y'] == c2['axes']['y'] == [-75.0, -50.0, -30.0, -15.0, 0.0, 15.0, 30.0, 50.0, 75.0]
    ta = DT.read_table(ROM, 0x0AE3A8)
    assert ta['axes']['y'] == [-200.0, -100.0, -50.0, -25.0, 0.0, 25.0, 50.0, 100.0, 200.0]
    assert ta['axes']['x'] == [700.0, 1250.0, 1500.0]
    tb = DT.read_table(ROM, 0x0AE3E0)
    assert tb['axes']['y'] == ta['axes']['y'] and tb['axes']['x'] == [-20.0, -15.0, -10.0, -5.0, 0.0, 5.0, 10.0,
                                                                       15.0, 20.0]
    for rec in (0x0AE3A8, 0x0AE3C4, 0x0AE3E0, 0x0AE3FC, 0x0AE418, 0x0AE434):
        t = DT.read_table(ROM, rec)
        assert (t['scale'], t['bias']) == (0.15625, -20.0) and t['typecode'] == 4
        if rec not in (0x0AE3E0, 0x0AE3FC):                    # A and C records: 0.0 where the +4 axis is 0
            assert all(row[4] == 0.0 for row in t['values'])
        else:                                                  # B records: 0.0 only in the centre plane
            assert [row[4] == 0.0 for row in t['values']] == [False] * 4 + [True] + [False] * 4
    # reachable half of the path-A records: +4 axis <= 0
    lo_a = min(min(row[:5]) for row in ta['values'])
    assert (lo_a, max(max(row[:5]) for row in ta['values'])) == (-4.53125, 0.0)
    allc = [x for r in (c0, c2) for row in r['values'] for x in row]
    assert (min(allc), max(allc)) == (-8.59375, 6.5625)
    assert ROM[0x0D2976] == 90
    print('  path-A records, reachable half (+4 axis <= 0): %g .. 0;  path-C records: %g .. %g'
          % (lo_a, min(allc), max(allc)))
    count('calibration')


# ================================================================== small callees
def test_small(e):
    print('\nsmall callees')
    for v in (0, 1, 2, 0x7F, 0x80, 0xFF):
        fresh(e)
        poke(e, A(0x647C), 1, v)
        run(e, 0x021016)
        assert e.R[0] == (0 if v == 1 else 2) and e.uninit_reads == {A(0x647C)} and not e.writes
        fresh(e)
        poke(e, A(0x726C), 1, v)
        run(e, 0x02F8EA)
        assert e.R[0] == (1 if v == 1 else 0) and e.uninit_reads == {A(0x726C)} and not e.writes
        fresh(e)
        poke(e, A(0x65C5), 1, v)
        run(e, 0x022CF4)
        assert e.R[0] == (1 if v == 1 else 0) and e.uninit_reads == {A(0x65C5)} and not e.writes
        fresh(e)
        poke(e, A(0x65F6), 1, v)
        run(e, 0x022F92)
        assert e.R[0] == (1 if v == 1 else 0) and e.uninit_reads == {A(0x65F6)} and not e.writes
        fresh(e)
        poke(e, A(0x7F82), 1, v)
        run(e, 0x040520)
        assert peek(e, A(0x7F82), 1) == 0 and set(e.writes) == {A(0x7F82)} and not e.uninit_reads
        count('small', 5)
    for x, y in ((700.0, 650.0), (650.0, 700.0), (0.0, 0.0), (-3.5, 2.25), (1e9, -1e9), (750.0, 750.0)):
        fresh(e)
        run(e, 0x0BEAB0, fregs={4: x, 5: y})
        assert e.fr(0) == abs(rz_sub(qf(x), qf(y))) and not e.writes and not e.uninit_reads
        count('small')
    print('  0x021016: r0 = 0 if byte [647C] == 1 else 2;  0x02F8EA / 0x022CF4 / 0x022F92: r0 = (byte == 1) of '
          '[726C] / [65C5] / [65F6]')
    print('  0x040520: byte [7F82] = 0 (only write);  0x0BEAB0: fr0 = |fr4 - fr5|')


# ================================================================== table lookups: which argument is which axis
def test_tables(e):
    print('\nrecords through the real wrappers (argument -> axis)')
    worst = 0.0
    tl = DT.read_table(ROM, REC_L)
    for x in [-1e6, -25.0, -20.0, -19.99, -7.3, -2.0, 0.0, 1.1, 5.0, 12.5, 20.0, 25.0, 1e6]:
        fresh(e)
        run(e, 0x0BE830, regs_extra={4: REC_L}, fregs={4: x})
        assert f2b(e.fr(0)) == f2b(-200.0), (x, e.fr(0))        # flat float32 record: exactly -200
        fresh(e)
        run(e, 0x0BE830, regs_extra={4: REC_M}, fregs={4: x})
        assert f2b(e.fr(0)) == f2b(1.0), (x, e.fr(0))           # flat uint8 record, scale 1, bias 0: exactly 1
        count('tables', 2)
    assert tl['scale'] is None
    for rec in (0x0AE3A8, 0x0AE3C4, 0x0AE3E0, 0x0AE3FC, 0x0AE418, 0x0AE434):
        t = DT.read_table(ROM, rec)
        ay, ax = t['axes']['y'], t['axes']['x']
        p4 = sorted(set(ay + [ay[0] - 50, ay[-1] + 50] + [(a + b) / 2 for a, b in zip(ay, ay[1:])]
                        + [ay[0] + 0.3 * (ay[1] - ay[0]), ay[-2] + 0.8 * (ay[-1] - ay[-2])]))
        p8 = sorted(set(ax + [ax[0] - 50, ax[-1] + 50] + [(a + b) / 2 for a, b in zip(ax, ax[1:])]
                        + [ax[0] + 0.25 * (ax[1] - ax[0])]))
        for a4 in p4:
            for a8 in p8:
                fresh(e)
                run(e, 0x0BE8E4, regs_extra={4: rec}, fregs={4: a4, 5: a8})
                want = interp2(rec, qf(a4), qf(a8))
                worst = max(worst, abs(e.fr(0) - want))
                assert close(e.fr(0), want), (hex(rec), a4, a8, e.fr(0), want)
                count('tables')
        # grid points return the cell exactly (in the read_table orientation values[+8 index][+4 index])
        for j, a8 in enumerate(ax):
            for i, a4 in enumerate(ay):
                fresh(e)
                run(e, 0x0BE8E4, regs_extra={4: rec}, fregs={4: a4, 5: a8})
                assert close(e.fr(0), t['values'][j][i], 1e-6)
                count('tables')
    print('  0x0BE8E4(rec, fr4, fr5): fr4 runs along the +4 axis (9 points), fr5 along the +8 axis; clamped at '
          'both ends; worst |emu - bilinear| = %.2e' % worst)
    print('  0x0AE158 returns exactly -200.0 and 0x0ADC28 exactly 1.0 for every input tried')


# ================================================================== 0x040528 model
IN_F = dict(f6624=0x6624, f6630=0x6630, f895C=0x895C, f65FC=0x65FC, f663C=0x663C, f7FBC=0x7FBC, f7F8C=0x7F8C)
IN_B = dict(b647C=0x647C, b6254=0x6254, b726C=0x726C, b65C0=0x65C0, b5BE2=0x5BE2, b65C6=0x65C6, b65C7=0x65C7,
            b65C8=0x65C8, b8A74=0x8A74, b8E09=0x8E09, b65C5=0x65C5,
            b7F80=0x7F80, b7F81=0x7F81, b7FA4=0x7FA4, b7FA5=0x7FA5, b7FA6=0x7FA6, b7FA7=0x7FA7, b7FA8=0x7FA8,
            b7FA9=0x7FA9, b7FAA=0x7FAA, b7FAB=0x7FAB, b7FAC=0x7FAC, b7FAD=0x7FAD, b7FAE=0x7FAE)
IN_W = dict(w67EC=0x67EC)
# noise cells: private outputs the function overwrites before reading (must never show as inputs)
NOISE_F = (0x7F74, 0x7F78, 0x7F7C, 0x7F84, 0x7F88, 0x7F90, 0x7F94, 0x7F98, 0x7F9C, 0x7FA0)


def model(c, k=K, rom=ROM):
    """Python model of 0x040528 written from the listing.  Returns (out, writes, reads, path)."""
    N, F, T, V, D, I = c['f6624'], c['f6630'], c['f895C'], c['f65FC'], c['f663C'], c['f7FBC']
    b = {n: c[n] & 0xFF for n in IN_B}
    sel = 0 if b['b647C'] == 1 else 2
    crank = 1 if b['b726C'] == 1 else 0
    f65c5 = 1 if b['b65C5'] == 1 else 0
    out, wr = {}, {}
    rd = {'f6624', 'f6630', 'f895C', 'f65FC', 'f663C', 'f7FBC', 'f7F8C', 'w67EC', 'b647C', 'b6254', 'b726C',
          'b65C0', 'b5BE2', 'b65C6', 'b65C7', 'b65C8', 'b8A74', 'b8E09', 'b65C5', 'b7F81'}

    def setb(name, v):
        out[name] = v & 0xFF
        b[name] = v & 0xFF
        wr[name] = 1

    def setf(name, v):
        out[name] = v
        wr[name] = 4

    # 0405B0: one-way latch
    if crank == 0 and not fgt(rz_add(T, k['D2B20']), N):
        setb('b7F80', 1)
    setf('f7F78', rz_sub(F, N))
    e = rz_sub(N, T)
    setf('f7F7C', -e)
    # 0405DC: [7FA4]
    if fgt(k['D2B2C'], V):
        setb('b7FA4', 1)
    elif not fgt(k['D2B30'], V):
        setb('b7FA4', 0)
    # 0405F6: [7FA5]
    if fgt(N, k['D2B38']):
        setb('b7FA5', 1)
    elif not fgt(N, k['D2B34']):
        setb('b7FA5', 0)
    setf('f7F84', e)
    L = interp1(REC_L, D, rom)
    setf('f7F88', L)
    # 04062C: [7FA6]
    if fgt(L, e):
        setb('b7FA6', 1)
    elif not fgt(rz_add(L, k['D2B3C']), e):
        setb('b7FA6', 0)
    else:
        rd.add('b7FA6')
    # 04064C: [7FA7]
    w7 = True
    if fgt(e, k['D2B44']):
        setb('b7FA7', 1)
    elif not fgt(e, k['D2B40']):
        setb('b7FA7', 0)
    else:
        w7 = False
    # 0406F2: r13
    if b['b7FA6'] == 1:
        r13 = 1
    else:
        if not w7:
            rd.add('b7FA7')
        r13 = 1 if b['b7FA7'] == 1 else 0
    dT = abs(rz_sub(T, c['f7F8C']))
    setf('f7F90', dT)
    m = interp1(REC_M, I, rom)
    setf('f7FA0', m)
    r14 = b['b7F81']
    if 'b7FA5' not in wr:
        rd.add('b7FA5')
    path = None
    if b['b7FA5'] != 1:
        path = 'Z1'
    elif fgt(N, k['D2B28']):
        path = 'Z2'
    elif not ((c['w67EC'] & 0xFFFF) > k['D29B4']):
        path = 'Z3'
    elif b['b6254'] != 1:
        path = 'Z4'
    else:
        if 'b7F80' not in wr:
            rd.add('b7F80')
        if b['b7F80'] != 1:
            path = 'Z5'
        else:
            if 'b7FA4' not in wr:
                rd.add('b7FA4')
            if b['b7FA4'] != 1:
                path = 'Z6'
    if path:
        setf('f7F74', 0.0)
    else:
        if fgt(T, N):
            r14 = 1
        changed = False
        chain = [('b7FA9', 'b65C0'), ('b7FAA', 'b5BE2'), ('b7FAB', 'b65C6'), ('b7FAC', 'b65C7'),
                 ('b7FAD', 'b65C8'), ('b7FA8', 'b8E09'), ('b7FAE', 'b8A74')]
        if f65c5:
            chain = chain[1:]
        for prev, cur in chain:
            rd.add(prev)
            if b[prev] != b[cur]:
                changed = True
                break
        if not changed and not fgt(k['D2B48'], dT):
            changed = True
        if changed or (r13 == 1 and r14 != 0):
            path = 'C'
            v = interp2(REC_C[sel], rz_sub(F, N), T, rom)
            setf('f7F9C', v)
            setf('f7F74', v)
        elif r13 == 1:
            path = 'A'
            v = interp2(REC_A[sel], -e, T, rom)
            setf('f7F94', v)
            setf('f7F74', v)
            r14 = 0
        else:
            path = 'B'
            v = interp2(REC_B[sel], -e, D, rom)
            setf('f7F98', v)
            setf('f7F74', rz_mul(qf(v), qf(m)))
            r14 = 1
    setb('b7F81', r14)
    setb('b7FA9', b['b65C0'])
    setb('b7FAA', b['b5BE2'])
    setb('b7FAB', b['b65C6'])
    setb('b7FAC', b['b65C7'])
    setb('b7FAD', b['b65C8'])
    setb('b7FAE', b['b8A74'])
    setf('f7F8C', T)
    setb('b7FA8', b['b8E09'])
    return out, wr, rd, path


def addr_of(name):
    return A(int(name[1:], 16))


def load(e, c, noise=True):
    for n, a in IN_F.items():
        pokef(e, A(a), c[n])
    for n, a in IN_B.items():
        poke(e, A(a), 1, c[n])
    poke(e, A(0x67EC), 2, c['w67EC'])
    if noise:
        for a in NOISE_F:
            poke(e, A(a), 4, RNG.getrandbits(32) & 0x7F7FFFFF | 0x40000000)
        poke(e, A(0x7F82), 1, 0x5A)


LOOKUP_CELLS = {'f7F88', 'f7FA0', 'f7F94', 'f7F98', 'f7F9C', 'f7F74'}
# the four stores to [7F74] and the six "bra 0x040886" of the gates: which one the emulator executed
OUT_STORE = {0x040836: 'A', 0x04085E: 'B', 0x040884: 'C', 0x04088C: 'Z'}
GATE_BRA = {0x04072E: 'Z1', 0x04073A: 'Z2', 0x04074A: 'Z3', 0x040754: 'Z4', 0x040762: 'Z5', 0x040770: 'Z6'}


def exec_path(e):
    """the path the emulator took, from the addresses it executed (independent of the model)"""
    p = [v for a, v in OUT_STORE.items() if a in e.executed]
    assert len(p) == 1, p
    if p[0] != 'Z':
        assert not any(a in e.executed for a in GATE_BRA)
        return p[0]
    g = [v for a, v in GATE_BRA.items() if a in e.executed]
    assert len(g) == 1, g
    return g[0]


def check(e, c, entry=0x040528, noise=True, k=K, rom=ROM):
    fresh(e)
    load(e, c, noise)
    run(e, entry)
    out, wr, rd, path = model(c, k, rom)
    assert exec_path(e) == path, (exec_path(e), path, c)
    for n, v in out.items():
        a = addr_of(n)
        if n[0] == 'f':
            g = peekf(e, a)
            if n in LOOKUP_CELLS:
                assert close(g, v), (n, g, v, path, c)
            else:
                assert f2b(g) == f2b(v), (n, g, v, path, c)
        else:
            assert peek(e, a, 1) == v, (n, peek(e, a, 1), v, path, c)
    cells = [(addr_of(n), s) for n, s in wr.items()]
    if entry == 0x040516:
        cells.append((A(0x7F82), 1))
        assert peek(e, A(0x7F82), 1) == 0
    assert set(e.writes) == wset(cells), (path, sorted(hex(x) for x in set(e.writes) ^ wset(cells)), c)
    assert e.uninit_reads == {addr_of(n) for n in rd}, \
        (path, sorted(hex(x) for x in e.uninit_reads ^ {addr_of(n) for n in rd}), c)
    # the output equals the selected lookup cell bit for bit (path B: times [7FA0])
    g = peekf(e, A(0x7F74))
    if path == 'A':
        assert f2b(g) == peek(e, A(0x7F94), 4)
    elif path == 'C':
        assert f2b(g) == peek(e, A(0x7F9C), 4)
    elif path == 'B':
        assert f2b(g) == f2b(rz_mul(peekf(e, A(0x7F98)), peekf(e, A(0x7FA0))))
    else:
        assert f2b(g) == 0
    return path, g


def base_case():
    """a state in which every gate passes and nothing has changed since the previous call"""
    return dict(f6624=820.0, f6630=800.0, f895C=750.0, f65FC=0.0, f663C=1.5, f7FBC=0.0, f7F8C=750.0,
                w67EC=500, b647C=0, b6254=1, b726C=0, b65C0=0, b5BE2=0, b65C6=0, b65C7=0, b65C8=0, b8A74=0,
                b8E09=0, b65C5=0, b7F80=1, b7F81=0, b7FA4=1, b7FA5=1, b7FA6=0, b7FA7=1, b7FA8=0, b7FA9=0,
                b7FAA=0, b7FAB=0, b7FAC=0, b7FAD=0, b7FAE=0)


def test_gates(e):
    print('\n0x040528: gates one at a time (base = every gate open, nothing changed, [7F81] = 0, N > T)')
    c = base_case()
    p, g = check(e, c)
    assert p == 'A'
    print('  base case: N %.0f T %.0f -> path A, [7F74] = %.5f' % (c['f6624'], c['f895C'], g))
    count('gates')
    edits = [
        ('[7FA5] held at 0 (300 < N <= 400)', dict(f6624=350.0, f895C=300.0, f7F8C=300.0, b7FA5=0), 'Z1'),
        ('[7FA5] held at 1 (N = 350)', dict(f6624=350.0, f895C=300.0, f7F8C=300.0, b7FA5=1), 'A'),
        ('N = 400.0 exactly, [7FA5] was 0 (not > 400: held)', dict(f6624=400.0, f895C=380.0, b7FA5=0), 'Z1'),
        ('N = 300.0 exactly, [7FA5] was 1 (not > 300: cleared)', dict(f6624=300.0, f895C=280.0, b7FA5=1), 'Z1'),
        ('N = 2300.0 exactly (not > 2300: passes)', dict(f6624=2300.0, f895C=2250.0, f7F8C=2250.0), 'A'),
        ('N = 2300.25', dict(f6624=2300.25, f895C=2250.0, f7F8C=2250.0), 'Z2'),
        ('[67EC] = 0', dict(w67EC=0), 'Z3'),
        ('[67EC] = 1', dict(w67EC=1), 'A'),
        ('[67EC] = 0x8000 (compared unsigned)', dict(w67EC=0x8000), 'A'),
        ('[67EC] = 0xFFFF', dict(w67EC=0xFFFF), 'A'),
        ('[6254] = 0', dict(b6254=0), 'Z4'),
        ('[6254] = 2', dict(b6254=2), 'Z4'),
        ('[6254] = 0xFF', dict(b6254=0xFF), 'Z4'),
        ('[7F80] = 0, N < T (latch not set this call)', dict(b7F80=0, f6624=700.0), 'Z5'),
        ('[7F80] = 0, N >= T (latch set this call, used at once)', dict(b7F80=0), 'A'),
        ('[7F80] = 0, N >= T but [726C] = 1 (latch not set)', dict(b7F80=0, b726C=1), 'Z5'),
        ('[7F80] = 0, N == T exactly (>=: set)', dict(b7F80=0, f6624=750.0), 'A'),
        ('[7FA4] held 0 (14 <= V < 20)', dict(f65FC=15.0, b7FA4=0), 'Z6'),
        ('[7FA4] held 1 (V = 15)', dict(f65FC=15.0, b7FA4=1), 'A'),
        ('V = 14.0 exactly, [7FA4] was 0 (not < 14: held)', dict(f65FC=14.0, b7FA4=0), 'Z6'),
        ('V = 20.0 exactly, [7FA4] was 1 (not < 20: cleared)', dict(f65FC=20.0, b7FA4=1), 'Z6'),
        ('V = 13.99, [7FA4] was 0 (set)', dict(f65FC=13.99, b7FA4=0), 'A'),
        ('[65C0] changed', dict(b65C0=1), 'C'),
        ('[65C0] changed but [65C5] = 1 (test skipped)', dict(b65C0=1, b65C5=1), 'A'),
        ('[5BE2] changed', dict(b5BE2=1), 'C'),
        ('[65C6] changed', dict(b65C6=3), 'C'),
        ('[65C7] changed', dict(b65C7=1), 'C'),
        ('[65C8] changed', dict(b65C8=0x80), 'C'),
        ('[8E09] changed', dict(b8E09=1), 'C'),
        ('[8A74] changed', dict(b8A74=1), 'C'),
        ('|T - [7F8C]| = 2000 exactly (not < 2000)', dict(f7F8C=2750.0), 'C'),
        ('|T - [7F8C]| = 1999.75', dict(f7F8C=2749.75), 'A'),
        ('[7F81] = 1', dict(b7F81=1), 'C'),
        ('[7F81] = 0xFF (any non-zero byte)', dict(b7F81=0xFF), 'C'),
        ('T > N: [7F81] set this call, path C at once', dict(f6624=740.0), 'C'),
        ('selector [647C] = 1 -> record 0x0AE3A8', dict(b647C=1), 'A'),
        ('band flags both 0 held (e = -199.5): path B', dict(f6624=550.5, b7FA6=0, b7FA7=0), 'B'),
        ('e = -200 exactly, [7FA6] was 0: path B', dict(f6624=550.0, b7FA6=0, b7FA7=1), 'B'),
        ('e = -200 exactly, [7FA6] was 1: path C ([7F81] set by T > N)', dict(f6624=550.0, b7FA6=1), 'C'),
    ]
    for name, ed, want in edits:
        c = base_case()
        c.update(ed)
        p, g = check(e, c)
        assert p == want, (name, p, want)
        print('  %-58s -> %-2s [7F74] = %9.5f' % (name, p, g))
        count('gates')
    assert len(edits) == 39
    print('  (1 base case + %d edited cases)' % len(edits))


VALS = dict(
    f6624=[0.0, 250.0, 300.0, 300.5, 350.0, 400.0, 400.5, 549.0, 550.0, 551.0, 600.0, 650.0, 700.0, 745.0,
           750.0, 760.0, 800.0, 900.0, 1000.0, 1200.0, 1500.0, 2000.0, 2300.0, 2300.5, 3000.0, 7000.0],
    f6630=[0.0, 500.0, 640.0, 700.0, 745.0, 750.0, 765.0, 780.0, 800.0, 830.0, 875.0, 1000.0, 1500.0, 2500.0],
    f895C=[0.0, 500.0, 650.0, 700.0, 750.0, 800.0, 975.0, 1000.0, 1250.0, 1400.0, 1500.0, 1800.0, 3000.0],
    f65FC=[0.0, 5.0, 13.9, 14.0, 15.0, 19.9, 20.0, 60.0, 255.0],
    f663C=[-50.0, -20.0, -12.0, -3.0, 0.0, 0.5, 4.0, 11.0, 20.0, 50.0],
    f7FBC=[0.0, 1.6, 3.2, 7.0, 14.0, 20.0, -3.0],
    w67EC=[0, 1, 2, 100, 0x7FFF, 0x8000, 0xFFFF],
)
BYTE_FLAG = [0, 1, 1, 1, 0, 2, 0xFF]


def rand_case():
    c = {k: RNG.choice(v) for k, v in VALS.items()}
    r = RNG.random()
    if r < 0.5:
        c['f7F8C'] = c['f895C']
    elif r < 0.8:
        c['f7F8C'] = c['f895C'] + RNG.choice([-2500.0, -2000.0, -1999.5, -50.0, 0.5, 100.0, 2000.0, 2100.0])
    else:
        c['f7F8C'] = RNG.choice(VALS['f895C'])
    if RNG.random() < 0.35:                       # put e = N - T near the band edges
        c['f6624'] = c['f895C'] + RNG.choice([-400.0, -200.5, -200.0, -199.5, -199.0, -198.5, -100.0, -5.5,
                                               -5.0, -4.5, 0.0, 0.5, 30.0, 120.0, 250.0])
    for k in ('b647C', 'b726C', 'b65C5'):
        c[k] = RNG.choice([0, 0, 1, 1, 2, 0xFF])
    c['b6254'] = RNG.choice([1, 1, 1, 1, 0, 2, 0xFF])
    for k in ('b7F80', 'b7FA4', 'b7FA5'):
        c[k] = RNG.choice([1, 1, 1, 0, 2, 0xFF])
    c['b7F81'] = RNG.choice([0, 0, 0, 1, 1, 0x80, 0xFF])
    c['b7FA6'] = RNG.choice([0, 0, 1, 2])
    c['b7FA7'] = RNG.choice([0, 1, 1, 0xFF])
    pairs = [('b65C0', 'b7FA9'), ('b5BE2', 'b7FAA'), ('b65C6', 'b7FAB'), ('b65C7', 'b7FAC'), ('b65C8', 'b7FAD'),
             ('b8E09', 'b7FA8'), ('b8A74', 'b7FAE')]
    for cur, prev in pairs:
        c[cur] = RNG.choice([0, 1, 2, 0x80, 0xFF])
        c[prev] = c[cur]
    if RNG.random() < 0.3:
        cur, prev = RNG.choice(pairs)
        c[prev] = (c[cur] + RNG.choice([1, 2, 0x80])) & 0xFF
    return c


def test_random(e, n=9000):
    print('\n0x040528 against the model: %d random cases (every written cell, write set, read-before-write '
          'set, callee-saved registers)' % n)
    paths = {}
    lo, hi = 0.0, 0.0
    for i in range(n):
        c = rand_case()
        entry = 0x040516 if i % 5 == 0 else 0x040528
        p, g = check(e, c, entry)
        paths[p] = paths.get(p, 0) + 1
        lo, hi = min(lo, g), max(hi, g)
        count('0x040516' if entry == 0x040516 else '0x040528')
    print('  paths taken:', dict(sorted(paths.items())))
    print('  [7F74] over all cases: %g .. %g' % (lo, hi))
    for p in ('A', 'B', 'C', 'Z1', 'Z2', 'Z3', 'Z4', 'Z5', 'Z6'):
        assert paths.get(p, 0) > 0, p
    assert -8.59375 - 1e-6 <= lo and hi <= 6.5625 + 1e-6


def test_output_grid(e):
    """the three live formulas over a grid, gates open"""
    print('\n0x040528 output over a grid (gates open)')
    n = 0
    # path A: [7F81] = 0 and N >= T
    print('  path A  [7F74] = rec(T - N, T), selector 0 (0x0AE3A8) | selector 2 (0x0AE3C4)   (identical data)')
    for T in (650.0, 700.0, 800.0, 975.0, 1250.0, 1400.0, 1500.0, 1700.0):
        row = []
        for over in (0.0, 10.0, 25.0, 60.0, 100.0, 150.0, 198.0, 400.0):
            vals = []
            for b647c in (1, 0):
                c = base_case()
                c.update(f895C=T, f7F8C=T, f6624=T + over, f6630=T + over + 7.0, b647C=b647c)
                if T + over > 2300.0:
                    continue
                p, g = check(e, c)
                assert p == 'A' and g <= 0.0
                vals.append(g)
                n += 1
            assert vals[0] == vals[1]
            row.append('%6.3f' % vals[0])
        print('    T %6.0f  N-T = 0,10,25,60,100,150,198,400: %s' % (T, ' '.join(row)))
    # path C: [7F81] = 1
    for b647c, rec in ((1, 0x0AE418), (0, 0x0AE434)):
        print('  path C  [7F74] = rec([6630] - N, T), [647C] %s 1 (0x%06X)' % ('==' if b647c == 1 else '!=', rec))
        for T in (0.0, 500.0, 750.0, 875.0, 1000.0, 1300.0):
            row = []
            for d in (-100.0, -75.0, -40.0, -15.0, -5.0, 0.0, 5.0, 15.0, 40.0, 75.0, 100.0):
                c = base_case()
                Nv = 900.0
                c.update(f895C=T, f7F8C=T, f6624=Nv, f6630=Nv + d, b647C=b647c, b7F81=1)
                p, g = check(e, c)
                assert p == 'C'
                row.append('%6.3f' % g)
                n += 1
            print('    T %6.0f  [6630]-N = -100..100: %s' % (T, ' '.join(row)))
    # path B (band flags forced clear and held: e in (-200, -199]); output = rec(T - N, [663C]) * rec_M([7FBC])
    print('  path B  [7F74] = rec(T - N, [663C]) * 0x0ADC28([7FBC])  -- reachable only with both band flags 0')
    for D in (-25.0, -20.0, -10.0, -2.5, 0.0, 2.5, 10.0, 20.0):
        row = []
        for I in (0.0, 5.0, 14.0, 30.0):
            for b647c in (1, 0):
                c = base_case()
                c.update(f895C=900.0, f7F8C=900.0, f6624=700.5, f663C=D, f7FBC=I, b7FA6=0, b7FA7=0, b647C=b647c)
                p, g = check(e, c)
                assert p == 'B' and close(g, interp2(0x0AE3E0, 199.5, D))
                n += 1
            row.append('%6.3f' % g)
        print('    [663C] %6.1f  T-N = 199.5, [7FBC] = 0,5,14,30: %s' % (D, ' '.join(row)))
    count('grid', n)


def band_step(p6, p7, e_, L=-200.0):
    """the two band flags after one call, from the listing 0x040624..0x0406F0 (shipped scalars, LOW = L)"""
    n6 = 1 if fgt(L, e_) else (0 if not fgt(rz_add(L, K['D2B3C']), e_) else p6)
    n7 = 1 if fgt(e_, K['D2B44']) else (0 if not fgt(e_, K['D2B40']) else p7)
    return n6, n7


H14 = 2.0 ** -14        # N and T above 512 are multiples of 2^-14, so E = N - T is too: the nearest E to a threshold
BAND_E = [-300.0, -200.0 - H14, -200.0, -200.0 + H14, -199.5, -199.0 - H14, -199.0, -199.0 + H14,
          -100.0, -5.0 - H14, -5.0, -5.0 + H14, -1.0, 0.0, 1.0, 300.0]


def test_band():
    """exhaustive over the two band flags: when is r13 == 0 (path B) possible with the shipped scalars?"""
    print('\nband flags [7FA6] / [7FA7] with the shipped scalars (model; test_band_emu runs the same transitions '
          'in the emulator)')
    es = [x / 4.0 for x in range(-4 * 260, 4 * 60)] + BAND_E + [b2f(f2b(-200.0) + 1), b2f(f2b(-200.0) - 1),
                                                                  b2f(f2b(-199.0) - 1), b2f(f2b(-199.0) + 1)]
    assert all(qf(x) == x for x in es)
    b_states = set()
    for e_ in es:
        for p6 in (0, 1):
            for p7 in (0, 1):
                n6, n7 = band_step(p6, p7, e_)
                if n6 != 1 and n7 != 1:
                    b_states.add((e_, p6, p7))
                    assert -200.0 <= e_ <= -199.0 and p6 == 0 and (e_ == -200.0 or p7 == 0), (e_, p6, p7)
    assert b_states
    # from the start-up state ([7FA6] = 1 by 0x040478, [7FA7] = 0) a walk that never lands exactly on -200.0
    # never clears both
    for trial in range(400):
        p6, p7 = 1, 0
        x = RNG.uniform(-400.0, 400.0)
        for step in range(400):
            x += RNG.uniform(-60.0, 60.0)
            x = max(-600.0, min(600.0, x))
            e_ = qf(x)
            if e_ == -200.0:
                continue
            p6, p7 = band_step(p6, p7, e_)
            assert p6 == 1 or p7 == 1
    print('  r13 = 0 (path B) needs -200 <= N - T <= -199 AND [7FA6] already 0 AND ([7FA7] already 0 or '
          'N - T == -200.0 exactly)')
    print('  160,000 random-walk steps from the start-up state that avoid N - T == -200.0: never both 0')
    # reachability of "path B possible" = ([7F80] == 1, [7FA6] != 1, [7FA7] != 1), over the abstract state
    # ([7FA6], [7FA7], [7F80]).  Transitions: one call with E = N - T from every class of the thresholds
    # (-200, -199, -5, 0) and [726C] in {0, 1}; the seed 0x040478 ([7FA6] = 1); the re-arm 0x0404BA ([7F80] = 0).
    # The latch sets when [726C] != 1 and not (T + 0.0 > N), i.e. for finite inputs E >= 0 -- and that same
    # call sets [7FA7] (E > -199).  Start states: reset without the seed (0, 0, 0) and with it (1, 0, 0).
    def reach(e_set):
        seen, todo = set(), [(0, 0, 0), (1, 0, 0)]
        while todo:
            st = todo.pop()
            if st in seen:
                continue
            seen.add(st)
            p6, p7, la = st
            todo.append((1, p7, la))                     # 0x040478
            todo.append((p6, p7, 0))                     # 0x0404BA with [65F6] == 1
            for e_ in e_set:
                for crank in (0, 1):
                    n6, n7 = band_step(p6, p7, e_)
                    todo.append((n6, n7, 1 if (la or (crank == 0 and not fgt(0.0, e_))) else 0))
        return seen
    no200 = reach([x for x in BAND_E if x != -200.0])
    with200 = reach(BAND_E)
    assert (0, 0, 1) not in no200 and (0, 0, 1) in with200
    assert (0, 0, 0) in no200                             # both flags 0 is reachable, but only with the latch 0
    print('  state search over ([7FA6], [7FA7], [7F80]) from a reset WITH and WITHOUT the 0x040478 seed, with the '
          're-arm 0x0404BA:')
    print('    ([7FA6], [7FA7], [7F80]) = (0, 0, 1) is reached only if some call has N - T == -200.0 exactly '
          '(finite inputs)')
    count('band')


def test_band_emu(e):
    """the same band transitions in the emulator (gates open, so the path shows r13)"""
    print('\nband flags in the emulator: 0x040528 with the gates open over E = N - T and the two previous flags')
    T = 750.0
    n = nb = 0
    for e_ in BAND_E + [x / 2.0 for x in range(-2 * 215, -2 * 185)] + [-10.0, -5.5, -4.5, 25.0]:
        N = rz_add(T, e_)
        assert rz_sub(N, T) == e_                         # the function sees exactly this E
        for p6 in (0, 1):
            for p7 in (0, 1):
                c = base_case()
                c.update(f895C=T, f7F8C=T, f6624=N, f6630=N, b7FA6=p6, b7FA7=p7)
                p, g = check(e, c)
                n6, n7 = band_step(p6, p7, e_)
                assert (peek(e, A(0x7FA6), 1), peek(e, A(0x7FA7), 1)) == (n6, n7)
                # gates open, nothing changed: B exactly when both flags end != 1
                assert (p == 'B') == (n6 != 1 and n7 != 1), (e_, p6, p7, p)
                if p == 'B':
                    nb += 1
                    assert -200.0 <= e_ <= -199.0 and p6 == 0 and (e_ == -200.0 or p7 == 0)
                n += 1
    print('  %d emulated cases: flags equal the model on every one; path B in %d of them, all with -200 <= E <= '
          '-199, [7FA6] already 0 and ([7FA7] already 0 or E == -200.0)' % (n, nb))
    # what path B can output with the shipped records: its +4 input T - N is 199 .. 200
    lo, hi = 1e9, -1e9
    for e_ in (-200.0, -199.5, -199.0):
        for D in (-25.0, -20.0, -15.0, -10.0, -5.0, 0.0, 5.0, 10.0, 15.0, 20.0, 25.0):
            for b647c in (1, 0):
                c = base_case()
                c.update(f895C=T, f7F8C=T, f6624=rz_add(T, e_), f6630=T, f663C=D, b7FA6=0, b7FA7=0, b647C=b647c)
                p, g = check(e, c)
                assert p == 'B'
                lo, hi = min(lo, g), max(hi, g)
                n += 1
    assert close(lo, 2.959375) and close(hi, 5.9375), (lo, hi)
    print('  path B output over [663C] = -25 .. 25 at E = -200, -199.5, -199, both selectors: %.4f .. %.4f'
          % (lo, hi))
    count('band emu', n)


# ================================================================== from a reset WITHOUT the 0x040478 seed
def test_noseed(e):
    print('\nfrom an all-zero block WITHOUT the start-up seed 0x040478 (the N6 question): can path B run?')
    fresh(e)
    env = dict(f65FC=0.0, f663C=0.0, f7FBC=0.0, w67EC=50, b647C=1, b6254=1, b726C=0, b65C0=0, b5BE2=0, b65C6=0,
               b65C7=0, b65C8=0, b8A74=0, b8E09=0, b65C5=0, f895C=750.0)
    st = {n: 0 for n in IN_B if n.startswith('b7F')}
    st['f7F8C'] = 0.0
    rows = [(550.5, 'E = -199.5, latch 0'), (850.0, 'N = T + 100: latch set, and [7FA7] set by the SAME call'),
            (550.5, 'E = -199.5 again'), (550.25, 'E = -199.75'), (551.0, 'E = -199.0'), (560.0, 'E = -190')]
    seen = []
    for N, note in rows:
        inp = dict(env)
        inp.update(f6624=N, f6630=N)
        p, g = seq_step(e, st, inp)
        seen.append(p)
        print('  N %7.2f T 750 -> %-2s  [7F80] %d [7FA6] %d [7FA7] %d   %s'
              % (N, p, st['b7F80'], st['b7FA6'], st['b7FA7'], note))
        count('noseed')
    assert seen == ['Z5', 'A', 'C', 'C', 'C', 'C'], seen
    # random walks from the all-zero block, no seed, never exactly -200.0: path B never
    nb = 0
    for trial in range(8):
        st = {n: 0 for n in IN_B if n.startswith('b7F')}
        st['f7F8C'] = 0.0
        x = RNG.choice([-199.5, -150.0, 40.0, -260.0])
        for step in range(150):
            x = max(-320.0, min(250.0, x + RNG.choice([-60.0, -20.0, -0.75, -0.25, 0.25, 0.75, 20.0, 60.0])))
            if x == -200.0:
                x = -199.75
            inp = dict(env)
            inp.update(f6624=750.0 + x, f6630=750.0 + x, b726C=RNG.choice([0, 0, 0, 1]))
            p, g = seq_step(e, st, inp)
            nb += p == 'B'
            count('noseed')
    assert nb == 0
    print('  8 x 150 random-walk calls from the all-zero block (E never exactly -200.0, many of them inside '
          '(-200, -199]): path B never ran')
    # and the exact value does open it, seeded or not
    st = {n: 0 for n in IN_B if n.startswith('b7F')}
    st['f7F8C'] = 0.0
    seen = []
    for N in (850.0, 550.0, 550.5, 551.0, 551.25):
        inp = dict(env)
        inp.update(f6624=N, f6630=N)
        seen.append(seq_step(e, st, inp)[0])
        count('noseed')
    assert seen == ['A', 'B', 'B', 'B', 'C'], seen
    print('  N - T = +100, -200.0, -199.5, -199.0, -198.75 -> %s: the exact -200.0 opens B, and it holds while '
          '-200 <= E <= -199' % ' '.join(seen))


# ================================================================== NaN inputs (run without the model)
def raw_call(e, vals, first=False):
    """poke the given inputs (state stays in RAM), run 0x040528, return the executed path"""
    if first:
        fresh(e)
    else:
        soft(e)
    for n, v in vals.items():
        a = A(int(n[1:], 16))
        if n[0] == 'f':
            pokef(e, a, v)
        elif n[0] == 'w':
            poke(e, a, 2, v)
        else:
            poke(e, a, 1, v)
    run(e, 0x040528)
    return exec_path(e)


def test_nan(e):
    print('\nNaN inputs (every fcmp/gt is false on a NaN; emulator only, the lookups are not modelled for NaN)')
    nan = float('nan')
    flags = lambda: tuple(peek(e, A(a), 1) for a in (0x7F80, 0x7FA4, 0x7FA5, 0x7FA6, 0x7FA7))
    seeded = dict(base_case(), b7F80=0, b7F81=0, b7FA6=1, b7FA7=0)      # as after 0x040478: latch 0, [7FA6] = 1
    # T = NaN
    p1 = raw_call(e, dict(seeded, f895C=nan), first=True)
    f1 = flags()
    assert p1 == 'C' and f1 == (1, 1, 1, 0, 0), (p1, f1)
    p2 = raw_call(e, dict(f895C=750.0, f6624=550.5, f6630=550.5))       # E = -199.5; [7F8C] is still NaN
    f2 = flags()
    assert p2 == 'C' and f2 == (1, 1, 1, 0, 0), (p2, f2)
    p3 = raw_call(e, dict(f895C=750.0, f6624=550.5, f6630=550.5))
    assert p3 == 'B', p3
    p4 = raw_call(e, dict(f895C=750.0, f6624=760.0, f6630=760.0))       # E = +10: [7FA7] set again
    assert p4 == 'C' and flags()[4] == 1                                 # ([7F81] was set by path B)
    print('  T = NaN (latch 0, [7FA6] = 1 before): path %s; [7F80] = %d, [7FA6] = %d, [7FA7] = %d -- the latch is '
          'SET and both band flags CLEARED in one call' % (p1, f1[0], f1[3], f1[4]))
    print('  then E = -199.5 twice: %s (|T - NaN| is not < 2000), then %s -- path B without an exact -200.0; '
          'E = +10 ends it (%s)' % (p2, p3, p4))
    # N = NaN
    p = raw_call(e, dict(seeded, f6624=nan), first=True)
    f = flags()
    assert p == 'Z1' and f == (1, 1, 0, 0, 0), (p, f)
    print('  N = NaN: path %s ([7FA5] cleared), and [7F80] = %d (latch set), [7FA6] = %d, [7FA7] = %d' %
          (p, f[0], f[3], f[4]))
    # V = NaN
    p = raw_call(e, dict(base_case(), f65FC=nan), first=True)
    f = flags()
    assert p == 'Z6' and f[1] == 0, (p, f)
    print('  V = NaN: [7FA4] cleared -> path %s' % p)
    count('nan', 6)


# ================================================================== patched ROM copies: remove the degeneracies
def patched(*edits):
    r = bytearray(ROM)
    for a, bs in edits:
        r[a:a + len(bs)] = bs
    return bytes(r)


def test_patched():
    print('\nPATCHED ROM COPIES (the shipped calibration is degenerate; each statement is re-run where it shows)')
    pf = lambda *xs: b''.join(struct.pack('>f', x) for x in xs)
    n = 0
    # (a) 0x0AE158 no longer flat: -280 .. -120 over its axis -20 .. 20
    assert u32(ROM, REC_L + 8) == 0x0D3CE4 and u32(ROM, REC_L + 4) == 0x0D3CC0
    ra = patched((0x0D3CE4, pf(-280.0, -260.0, -240.0, -220.0, -200.0, -180.0, -160.0, -140.0, -120.0)))
    ea = E.Emu(ra)
    lows = []
    for D in (-30.0, -20.0, -10.0, -5.0, -2.0, 0.0, 1.0, 2.0, 5.0, 10.0, 15.0, 20.0, 40.0):
        got = []
        for other in (dict(f6630=700.0, f7FBC=0.0, f895C=750.0), dict(f6630=1900.0, f7FBC=9.0, f895C=600.0,
                                                                      f7F8C=600.0, f6624=1100.0, f65FC=9.0)):
            c = base_case()
            c.update(other, f663C=D)
            check(ea, c, rom=ra)
            got.append(peekf(ea, A(0x7F88)))
            n += 1
        assert got[0] == got[1]                               # same [663C], other inputs different: same LOW
        lows.append(got[0])
    assert all(close(x, y) for x, y in zip(lows, [-280.0, -280.0, -260.0, -240.0, -220.0, -200.0, -190.0, -180.0,
                                                  -160.0, -140.0, -130.0, -120.0, -120.0])), lows
    # and the flag [7FA6] uses that LOW: E = -230 sets it on the shipped ROM, not with D = -20 (LOW = -280)
    c = base_case()
    c.update(f6624=520.0, f6630=520.0, f663C=-20.0, b7FA6=0, b7FA7=0)
    check(ea, c, rom=ra)
    got_p = peek(ea, A(0x7FA6), 1)
    es = E.Emu(ROM)
    check(es, c)
    assert (got_p, peek(es, A(0x7FA6), 1)) == (0, 1)
    n += 2
    print('  (a) 0x0AE158 data -280 .. -120: [7F88] = %s for [663C] = -30 .. 40 -- it follows [663C] and nothing '
          'else; [7FA6] at E = -230, [663C] = -20: %d (shipped ROM: 1)' % (' '.join('%g' % x for x in lows), got_p))
    # (b) 0x0ADC28 no longer flat: bytes 1 .. 8 over its axis 0 .. 14
    assert u32(ROM, REC_M + 8) == 0x0D32B8
    rb = patched((0x0D32B8, bytes([1, 2, 3, 4, 5, 6, 7, 8])))
    eb = E.Emu(rb)
    ms = []
    for I in (-3.0, 0.0, 1.6, 3.2, 8.0, 12.2, 14.0, 30.0):
        outs = {}
        for name, ed in (('A', {}), ('B', dict(f6624=550.5, b7FA6=0, b7FA7=0)), ('C', dict(b7F81=1))):
            c = base_case()
            c.update(ed, f7FBC=I)
            p, g = check(eb, c, rom=rb)
            ps, gs = check(es, c)
            assert p == ps == name
            outs[name] = (g, gs, peekf(eb, A(0x7FA0)))
            n += 2
        m = outs['A'][2]
        ms.append(m)
        assert outs['A'][0] == outs['A'][1] and outs['C'][0] == outs['C'][1]          # A and C: untouched
        assert close(outs['B'][0], outs['B'][1] * m) and outs['B'][1] != 0.0          # B: times the record
    assert all(close(x, y) for x, y in zip(ms, [1.0, 1.0, 1.5, 2.0, 4.0, 6.5, 8.0, 8.0])), ms
    print('  (b) 0x0ADC28 data 1 .. 8: [7FA0] = %s for [7FBC] = -3 .. 30 -- it follows [7FBC]; path B output is '
          'multiplied by it, paths A and C are bit-identical to the shipped ROM' % ' '.join('%g' % x for x in ms))
    # (c) the second record of the A pair +5.0 deg (raw +32), of the B pair +10.0 deg (raw +64)
    da, db = ROM[0x0D4E84:0x0D4E84 + 27], ROM[0x0D4F84:0x0D4F84 + 81]
    assert u32(ROM, 0x0AE3C4 + 12) == 0x0D4E84 and u32(ROM, 0x0AE3FC + 12) == 0x0D4F84
    assert max(da) + 32 < 256 and max(db) + 64 < 256
    rc = patched((0x0D4E84, bytes(x + 32 for x in da)), (0x0D4F84, bytes(x + 64 for x in db)))
    ec = E.Emu(rc)
    sel = {}
    for v in (0, 1, 2, 0x7F, 0x80, 0xFF):
        for name, ed, off in (('A', {}, 5.0), ('B', dict(f6624=550.5, b7FA6=0, b7FA7=0), 10.0)):
            c = base_case()
            c.update(ed, b647C=v)
            p, g = check(ec, c, rom=rc)
            ps, gs = check(es, c)
            assert p == ps == name
            d = g - gs
            assert close(d, 0.0 if v == 1 else off), (name, v, d)
            sel[(name, v)] = d
            n += 2
    print('  (c) second A record +5.0 deg, second B record +10.0 deg: output shift for [647C] = 0, 1, 2, 0x7F, '
          '0x80, 0xFF: A %s | B %s  -- the FIRST record only for [647C] == 1'
          % (' '.join('%g' % sel[('A', v)] for v in (0, 1, 2, 0x7F, 0x80, 0xFF)),
             ' '.join('%g' % sel[('B', v)] for v in (0, 1, 2, 0x7F, 0x80, 0xFF))))
    # (d) the latch threshold 0x0D2B20 = +50 / -50: set when N >= T + c
    res = []
    for cv in (50.0, -50.0):
        rd_ = patched((0x0D2B20, pf(cv)))
        ed_ = E.Emu(rd_)
        kd = cals(rd_)
        for dn_, want in ((-0.25, 0), (0.0, 1), (0.25, 1)):
            c = base_case()
            c.update(b7F80=0, f6624=750.0 + cv + dn_, f6630=750.0 + cv + dn_)
            check(ed_, c, k=kd, rom=rd_)
            got = peek(ed_, A(0x7F80), 1)
            assert got == want, (cv, dn_, got)
            res.append('N = T%+g%+g: %d' % (cv, dn_, got))
            n += 1
    print('  (d) 0x0D2B20 = +50 / -50, [7F80] after one call: %s  -- set when N >= T + 0x0D2B20' % '; '.join(res))
    count('patched', n)


# ================================================================== the other writers of the block
def test_init(e):
    print('\n0x040478 (start-up seed) and 0x0404BA (re-arm when byte [65F6] == 1)')
    srcs = [(0x65C0, 0x7FA9), (0x5BE2, 0x7FAA), (0x65C6, 0x7FAB), (0x65C7, 0x7FAC), (0x65C8, 0x7FAD),
            (0x8A74, 0x7FAE), (0x8E09, 0x7FA8)]
    for trial in range(40):
        vals = {s: RNG.getrandbits(8) for s, _ in srcs}
        T = RNG.choice([650.0, 750.0, 1200.0, 0.0])
        # 0x040478
        fresh(e)
        for s, v in vals.items():
            poke(e, A(s), 1, v)
        pokef(e, A(0x895C), T)
        run(e, 0x040478)
        for s, d in srcs:
            assert peek(e, A(d), 1) == vals[s]
        assert peekf(e, A(0x7F8C)) == T and peek(e, A(0x7FA6), 1) == 1 and peek(e, A(0x7FA4), 1) == 1
        assert set(e.writes) == wset([(A(d), 1) for _, d in srcs] + [(A(0x7F8C), 4), (A(0x7FA6), 1),
                                                                      (A(0x7FA4), 1)])
        assert e.uninit_reads == {A(s) for s, _ in srcs} | {A(0x895C)}
        # 0x0404BA
        for f6 in (0, 1, 2, 0xFF):
            fresh(e)
            for s, v in vals.items():
                poke(e, A(s), 1, v)
            pokef(e, A(0x895C), T)
            poke(e, A(0x65F6), 1, f6)
            for a in (0x7F80, 0x7F81, 0x7F82):
                poke(e, A(a), 1, 0x77)
            pokef(e, A(0x7F74), 3.25)
            run(e, 0x0404BA)
            if f6 == 1:
                for s, d in srcs:
                    assert peek(e, A(d), 1) == vals[s]
                assert peekf(e, A(0x7F8C)) == T and peek(e, A(0x7F74), 4) == 0
                assert [peek(e, A(a), 1) for a in (0x7F80, 0x7F81, 0x7F82)] == [0, 0, 0]
                assert set(e.writes) == wset([(A(d), 1) for _, d in srcs] + [(A(0x7F8C), 4), (A(0x7F74), 4),
                                                                              (A(0x7F80), 3)])
            else:
                assert not e.writes and e.uninit_reads == {A(0x65F6)}
            count('init')
        count('init')
    print('  0x040478: [7FA9..7FAE], [7FA8] = current bytes, [7F8C] = [895C], [7FA6] = 1, [7FA4] = 1')
    print('  0x0404BA: nothing unless byte [65F6] == 1; then the same seven bytes and [7F8C], and '
          '[7F74] = 0.0, [7F80] = [7F81] = [7F82] = 0')


# ================================================================== sequences: the two one-way bytes
def seq_step(e, st, inp):
    """one call of 0x040516 with the block state carried in the emulator AND in the model"""
    c = dict(st)
    c.update(inp)
    soft(e)
    load(e, c, noise=False)
    run(e, 0x040516)
    out, wr, rd, path = model(c)
    for n, v in out.items():
        a = addr_of(n)
        if n[0] == 'f':
            g = peekf(e, a)
            assert close(g, v) if n in LOOKUP_CELLS else f2b(g) == f2b(v), (n, g, v)
        else:
            assert peek(e, a, 1) == v, (n, peek(e, a, 1), v)
    for n in list(st):
        if n in out:
            st[n] = out[n]
    return path, peekf(e, A(0x7F74))


def test_sequence(e):
    print('\nsequence from a reset (RAM zero), start-up seed 0x040478, then 0x040516 once per row')
    fresh(e)
    env = dict(f65FC=0.0, f663C=0.0, f7FBC=0.0, w67EC=0, b647C=1, b6254=1, b726C=1, b65C0=0, b5BE2=0, b65C6=0,
               b65C7=0, b65C8=0, b8A74=0, b8E09=0, b65C5=0, f895C=1200.0)
    for n, a in list(IN_F.items()) + list(IN_B.items()):
        if n in env:
            (pokef(e, A(a), env[n]) if n[0] == 'f' else poke(e, A(a), 1, env[n]))
    run(e, 0x040478)
    st = {n: peek(e, A(a), 1) for n, a in IN_B.items() if n.startswith('b7F')}
    st['f7F8C'] = peekf(e, A(0x7F8C))
    assert (st['b7FA4'], st['b7FA6'], st['b7F80'], st['b7F81']) == (1, 1, 0, 0)
    #        N      [6630]   T     [726C] [67EC]  note
    rows = [(0.0, 0.0, 1200.0, 1, 0, 'cranking'),
            (250.0, 60.0, 1200.0, 1, 0, 'cranking'),
            (900.0, 300.0, 1200.0, 0, 1, 'fired, N < T: latch [7F80] still 0'),
            (1250.0, 700.0, 1200.0, 0, 5, 'N >= T: [7F80] set'),
            (1500.0, 1100.0, 1200.0, 0, 9, 'overshoot 300'),
            (1400.0, 1300.0, 1150.0, 0, 20, 'overshoot 250'),
            (1250.0, 1320.0, 1100.0, 0, 40, 'overshoot 150'),
            (1100.0, 1250.0, 1050.0, 0, 60, 'overshoot 50'),
            (1005.0, 1120.0, 1000.0, 0, 80, 'overshoot 5'),
            (990.0, 1040.0, 1000.0, 0, 90, 'FIRST N < T: [7F81] set'),
            (1010.0, 1000.0, 1000.0, 0, 95, 'above again: stays path C'),
            (1100.0, 1010.0, 1000.0, 0, 99, 'overshoot 100: path C, not A'),
            (960.0, 1000.0, 950.0, 0, 120, ''),
            (760.0, 800.0, 750.0, 0, 400, ''),
            (720.0, 760.0, 750.0, 0, 420, 'dip'),
            (790.0, 750.0, 750.0, 0, 440, 'flare'),
            (750.0, 750.0, 750.0, 0, 460, 'steady')]
    seen = []
    for N, F, T, crank, cnt, note in rows:
        inp = dict(env)
        inp.update(f6624=N, f6630=F, f895C=T, b726C=crank, w67EC=cnt)
        p, g = seq_step(e, st, inp)
        seen.append(p)
        print('  N %6.0f [6630] %6.0f T %6.0f [726C] %d -> %-2s [7F74] %8.4f  [7F80] %d [7F81] %d   %s'
              % (N, F, T, crank, p, g, st['b7F80'], st['b7F81'], note))
        count('sequence')
    assert seen == ['Z1', 'Z1', 'Z5', 'A', 'A', 'A', 'A', 'A', 'A', 'C', 'C', 'C', 'C', 'C', 'C', 'C', 'C'], seen
    assert st['b7F80'] == 1 and st['b7F81'] == 1
    # the two bytes survive every later call until 0x0404BA runs with [65F6] == 1
    for i in range(300):
        inp = dict(env)
        N = RNG.choice(VALS['f6624'])
        inp.update(f6624=N, f6630=qf(N + RNG.uniform(-90, 90)), f895C=RNG.choice([700.0, 750.0, 900.0, 1500.0]),
                   b726C=RNG.choice([0, 0, 0, 1]), w67EC=RNG.choice([0, 3, 900]), f65FC=RNG.choice([0.0, 30.0]),
                   b6254=RNG.choice([0, 1, 1]), b65C0=RNG.choice([0, 1]))
        p, g = seq_step(e, st, inp)
        assert p != 'A' and p != 'B', p
        assert st['b7F80'] == 1 and st['b7F81'] == 1
        count('sequence')
    print('  300 more random calls: [7F80] and [7F81] stay 1, path A never recurs')
    soft(e)
    poke(e, A(0x65F6), 1, 1)
    run(e, 0x0404BA)
    assert peek(e, A(0x7F80), 1) == 0 and peek(e, A(0x7F81), 1) == 0
    st['b7F80'] = st['b7F81'] = 0
    for n, a in IN_B.items():
        if n.startswith('b7FA') and n not in ('b7FA4', 'b7FA5', 'b7FA6', 'b7FA7'):
            st[n] = peek(e, A(a), 1)
    st['f7F8C'] = peekf(e, A(0x7F8C))
    inp = dict(env)
    inp.update(f6624=1300.0, f6630=1250.0, f895C=1200.0, b726C=0, w67EC=10,
               **{k: peek(e, A(IN_B[k]), 1) for k in ('b65C0', 'b5BE2', 'b65C6', 'b65C7', 'b65C8', 'b8A74', 'b8E09')})
    inp['f895C'] = st['f7F8C'] if abs(st['f7F8C'] - 1200.0) < 2000 else 1200.0
    inp['f6624'] = inp['f895C'] + 100.0
    p, g = seq_step(e, st, inp)
    assert p == 'A', p
    print('  after 0x0404BA with [65F6] = 1: both bytes 0, next call with N = T + 100 is path A again '
          '([7F74] = %.4f)' % g)
    count('sequence')


# ================================================================== writer of [6630] / [663C]
def test_232A6(e):
    print('\n0x0232A6 (writer of [6624], [6630], [663C]): the two cells this function reads')
    kf = f32(ROM, 0xC31F4)
    worst = 0.0
    e = E.Emu(ROM)
    e.stub(0x00317C, r0=0)            # critical section enter / leave inside 0x0BDBCC (ldc sr raises in the emulator)
    e.stub(0x003190)
    for trial in range(60):
        fresh(e)
        raw = RNG.choice([650.0, 700.0, 755.0, 800.0, 1200.0, 3000.0])
        old30 = raw + RNG.choice([-300.0, -40.0, -5.0, 0.0, 5.0, 40.0, 300.0])
        prev30 = old30 + RNG.choice([-6.0, -1.0, 0.0, 1.0, 6.0])
        old3c = RNG.choice([-8.0, -1.0, 0.0, 1.0, 8.0])
        pokef(e, A(0x4150), raw)
        poke(e, A(0x4158), 4, 80000)
        pokef(e, A(0x6630), old30)
        pokef(e, A(0x67D8), prev30)
        pokef(e, A(0x663C), old3c)
        run(e, 0x0232A6, check_saved=False)
        assert peekf(e, A(0x6624)) == raw
        new30 = peekf(e, A(0x6630))
        want30 = raw + (1.0 - kf) * (old30 - raw)
        if abs(old30 - raw) >= 0.1953125:               # inside the snap window 0x0BEA40 returns the new value
            assert close(new30, want30, 2e-5), (raw, old30, new30, want30)
        else:
            assert new30 == raw
        worst = max(worst, abs(new30 - want30))
        assert close(peekf(e, A(0x663C)), 0.5 * ((new30 - prev30) + old3c), 1e-4)
        assert peekf(e, A(0x67D8)) == new30
        count('0x0232A6')
    print('  [6624] = [4150];  [6630] = lag([6624], old [6630], k = 0x0C31F4 = %.5f) via 0x0BEA40;' % kf)
    print('  [663C] = 0.5 * (([6630] - [67D8]) + [663C]), [67D8] = the previous [6630]   (60 cases)')


# ================================================================== consumer 0x03F368
F368_BASE = {A(0x6624): 3000.0, A(0x62F8): 0.5, A(0x65FC): 1.0, A(0x6350): 90.0, A(0x7F68): 0.25,
             A(0x7F0C): 30.0, A(0x7F6C): 0.125, A(0x8028): -0.5, A(0x81DC): 2.0, A(0x81E0): 3.0,
             A(0x81E4): 4.0, A(0x81E8): 5.0, A(0x7EC0): K6965, A(0x7EC4): K6965, A(0x7EE4): -20.0,
             A(0x7EC8): 0.0, A(0x7F1C): 22.0, A(0x7EDC): 12.0}


CL_CELLS = (0x7E90, 0x7E94, 0x7E98, 0x7E9C)       # slot totals after the three clamp stages
RAW_CELLS = (0x7EB0, 0x7EB4, 0x7EB8, 0x7EBC)      # slot totals minus min([7EC0], [7EC4]), no clamp
OTHER_CELLS = (0x7EA0, 0x7EA4, 0x7EA8, 0x7EAC)    # the second output set (no [7F74] in it)
CMP_HI = 0xBE00                                   # RAM below the stack area is compared byte for byte


def f368(img, b, f, f7f74, stop=None):
    e = E.Emu(img)
    for a, v in F368_BASE.items():
        e.ram_f32(a, v)
    for a, v in f.items():
        e.ram_f32(a, v)
    for a, v in b.items():
        e.ram_u8(a, v)
    e.ram_f32(A(0x7F74), f7f74)
    r = e.call(0x03F368, stop_at={stop} if stop else ())
    return r, e


def ram_diff(e0, e1):
    """4-byte cells below the stack area whose bytes differ, apart from the input [7F74] itself"""
    return sorted({(E.RAM_LO + o) & ~3 for o in range(CMP_HI) if e0.ram[o] != e1.ram[o]} - {A(0x7F74)})


def test_F368_paths():
    print('\n0x03F368 per path: which RAM cells does [7F74] 0 -> D move?  (ALL RAM below the stack compared)')
    alt = bytearray(ROM)
    alt[0x0D2976] = 0
    alt = bytes(alt)
    paths = [  # name, bytes, floats, image, address that must be reached, carries [7F74]?
        ('[8F16]=3 -> 03F43C', {A(0x8F16): 3}, {}, ROM, 0x03F43C, False),
        ('[8F16]=1 -> 03F468', {A(0x8F16): 1}, {}, ROM, 0x03F468, False),
        ('chain 03F470 -> 03F494', {A(0x8F24): 1, A(0x8F22): 0x20, A(0x85D7): 1},
         {A(0x7F68): -1.0, A(0x6624): 1000.0}, ROM, 0x03F494, False),
        ('chain 03F49A -> 03F4D6', {A(0x7F03): 1}, {A(0x6624): 800.0}, ROM, 0x03F4D6, False),
        ('[7D18]=1 -> 03F5DC', {A(0x7D18): 1}, {}, ROM, 0x03F5DC, False),
        ('sixteen-term sum 03F618', {}, {}, ROM, 0x03F618, True),
        ('sum at idle-like inputs', {}, {A(0x6624): 760.0, A(0x7F0C): 12.0}, ROM, 0x03F618, True),
        ('sum, [8F16]=2', {A(0x8F16): 2}, {}, ROM, 0x03F7A0, True),
        ('max form 03F6AC ([0D2976]=0)', {}, {}, alt, 0x03F6AC, True),
    ]
    eight = sorted(A(x) for x in CL_CELLS + RAW_CELLS)
    for name, b, f, img, stop, carries in paths:
        assert f368(img, b, f, 0.0, stop)[0] == stop, name
        assert f368(img, b, f, 0.0, 0x03F88E)[0] == 0x03F88E, name
        r0, e0 = f368(img, b, f, 0.0)
        read74 = bool({0x03F62A, 0x03F6F2} & e0.executed)
        assert read74 == carries, name
        for dlt in (-4.53125, 6.5625, -8.59375):
            r1, e1 = f368(img, b, f, dlt)
            assert r0 == r1 == 'return'
            moved = ram_diff(e0, e1)
            if carries:
                # with the limits of F368_BASE (no clamp stage binds): exactly the EIGHT cells, each by dlt
                assert moved == eight, (name, [hex(x) for x in moved])
                for a in eight:
                    assert abs(peekf(e1, a) - peekf(e0, a) - dlt) < 1e-4, (name, hex(a))
            else:
                assert moved == [], (name, [hex(x) for x in moved])
            count('0x03F368 path')
        print('  %-30s reaches %06X; [7E90] %.4f -> %.4f, [7EB0] %.4f -> %.4f with [7F74] 0 -> -8.59375  (%s)'
              % (name, stop, peekf(e0, A(0x7E90)), peekf(e1, A(0x7E90)), peekf(e0, A(0x7EB0)),
                 peekf(e1, A(0x7EB0)), 'EIGHT cells move 1:1, nothing else' if carries else 'no RAM byte differs'))
    users = [pc for pc in range(0x03F368, 0x03FA8C, 2)
             if (u16(ROM, pc) >> 12) == 0xD and ((pc & ~3) + 4 + 4 * (u16(ROM, pc) & 0xFF)) == 0x03F81C]
    assert users == [0x03F628, 0x03F6F0], [hex(u) for u in users]
    assert u32(ROM, 0x03F81C) == A(0x7F74)
    # both uses add: fmov.s @r2,frX ; fadd frX,fr6
    assert [u16(ROM, a) for a in (0x03F62A, 0x03F62C)] == [0xF928, 0xF690]
    assert [u16(ROM, a) for a in (0x03F6F2, 0x03F6F4)] == [0xF828, 0xF680]
    # every store to sp+20 (the function called at 0x03F900 / 914 / 928 / 93C) loads 0x0BE970 (min)
    st20 = [pc for pc in range(0x03F368, 0x03FA8C, 2) if u16(ROM, pc) in (0x1F55, 0x1F25)]
    assert st20 == [0x03F460, 0x03F5CA, 0x03F60E, 0x03F6AA, 0x03F6AE], [hex(x) for x in st20]
    assert u32(ROM, 0x03F55C) == u32(ROM, 0x03F804) == 0x000BE970
    print('  pool 0x03F81C (0xFFFF7F74) is loaded at 03F628 and 03F6F0 only; both are followed by fadd into fr6')


def test_F368_tail():
    """the common tail 0x03F8F2..0x03FA26 over a grid of limits: where the +[7F74] in a slot total ends up"""
    print('\n0x03F368 tail on the sum path: [7EB0 + 4k] = S_k - min([7EC0], [7EC4]);  [7E90 + 4k] = '
          'clamp(clamp(clamp(S_k, -20, [7EC0]), -20, [7EC4]) - [7EC8], [7EE4], 69.65)')
    assert u32(ROM, 0x03FB78) == A(0x7F04) and u32(ROM, 0x03FB80) == 0xC1A00000 and u32(ROM, 0x03FB84) == 0x428B4CCC
    cl = lambda x, lo, hi: min(max(x, lo), hi)
    n = sets = follow_cl = follow_raw = 0
    shown = {}
    for c0 in (K6965, 20.0, 5.0):
        for c4 in (K6965, 25.0, 8.0):
            for e4 in (-20.0, 10.0, 28.0):
                for c8 in (0.0, 3.0):
                    for f0c in (30.0, 60.0, -40.0):
                        fl = {A(0x7EC0): c0, A(0x7EC4): c4, A(0x7EE4): e4, A(0x7EC8): c8, A(0x7F0C): f0c}
                        res = {}
                        for d in (0.0, -8.59375, 6.5625):
                            r, es_ = f368(ROM, {}, fl, d, 0x03F8F2)
                            assert r == 0x03F8F2
                            S = [es_.read_f32(es_.R[15] + 12), es_.fr(13), es_.fr(12), es_.fr(15)]
                            r, e = f368(ROM, {}, fl, d)
                            assert r == 'return' and 0x03F62A in e.executed
                            for k in range(4):
                                want_raw = S[k] - min(c0, c4)
                                want_cl = cl(cl(cl(S[k], -20.0, c0), -20.0, c4) - c8, e4, K6965)
                                assert close(peekf(e, A(RAW_CELLS[k])), want_raw), (fl, d, k)
                                assert close(peekf(e, A(CL_CELLS[k])), want_cl), (fl, d, k)
                            res[d] = (S, [peekf(e, A(a)) for a in CL_CELLS], [peekf(e, A(a)) for a in RAW_CELLS])
                            n += 1
                        sets += 1
                        ok_cl = ok_raw = True
                        for d in (-8.59375, 6.5625):
                            for k in range(4):
                                assert abs(res[d][0][k] - res[0.0][0][k] - d) < 1e-4       # S_k carries +[7F74]
                                ok_raw &= abs(res[d][2][k] - res[0.0][2][k] - d) < 1e-4
                                ok_cl &= abs(res[d][1][k] - res[0.0][1][k] - d) < 1e-4
                        follow_cl += ok_cl
                        follow_raw += ok_raw
                        shown[(c0, c4, e4, c8, f0c)] = res
    assert follow_raw == sets and 0 < follow_cl < sets
    print('  %d whole runs (%d limit sets x [7F74] = 0, -8.59375, +6.5625): both formulas hold in every run'
          % (n, sets))
    print('  [7EB0..7EBC] follow [7F74] 1:1 in %d of %d limit sets; [7E90..7E9C] in %d of %d (only where no clamp '
          'stage binds)' % (follow_raw, sets, follow_cl, sets))
    for key, note in (((K6965, K6965, -20.0, 0.0, 30.0), 'shipped-like limits'),
                      ((20.0, K6965, -20.0, 0.0, 30.0), '[7EC0] = 20'),
                      ((K6965, 8.0, -20.0, 0.0, 30.0), '[7EC4] = 8'),
                      ((K6965, K6965, 28.0, 0.0, -40.0), '[7EE4] = 28, low total'),
                      ((K6965, K6965, -20.0, 3.0, 60.0), '[7EC8] = 3, high total')):
        res = shown[key]
        print('    %-22s [7F74] 0 / -8.59 / +6.56:  [7E90] %8.4f %8.4f %8.4f   [7EB0] %9.4f %9.4f %9.4f'
              % (note, res[0.0][1][0], res[-8.59375][1][0], res[6.5625][1][0],
                 res[0.0][2][0], res[-8.59375][2][0], res[6.5625][2][0]))
    count('0x03F368 tail', n)


# ================================================================== the idle side: [89AC], [895C] / [8960], [89C8]
def test_89AC():
    print('\n0x051B06 (the two stores to [89AC] found): [89AC] = N directly, or its 0x0BEA40 lag')
    e = E.Emu(ROM)
    k = f32(ROM, 0xD654C)
    assert k == 0.25 and u32(ROM, 0x051D04) == A(0x8A0C) and u32(ROM, 0x051CF0) == A(0x6624)
    n = nd = 0
    for b8a0e in (0, 1, 0xFF):
        for b8910 in (0, 1, 2):
            for b8914 in (0, 1, 2):
                for N, old in ((800.0, 700.0), (650.0, 900.0), (750.0, 750.0625), (1200.0, 0.0)):
                    fresh(e)
                    pokef(e, A(0x42FC), 300.0)
                    pokef(e, A(0x6624), N)
                    pokef(e, A(0x89AC), old)
                    pokef(e, A(0x89A0), 250.0)
                    for a, v in ((0x8A0E, b8a0e), (0x8910, b8910), (0x8914, b8914)):
                        poke(e, A(a), 1, v)
                    run(e, 0x051B06)
                    direct = (b8a0e == 0 and b8910 == 1) or b8914 == 1
                    got = peekf(e, A(0x89AC))
                    assert (0x051BA6 in e.executed) == direct and (0x051BB6 in e.executed) == (not direct)
                    if direct or abs(old - N) < 0.1953125:
                        assert f2b(got) == f2b(N)
                    else:
                        assert close(got, N + (1.0 - k) * (old - N), 2e-5), (N, old, got)
                    assert peek(e, A(0x8A0E), 1) == b8910
                    assert {A(0x89AC) + i for i in range(4)} <= set(e.writes)
                    nd += direct
                    n += 1
    print('  %d runs: [89AC] = [6624] when ([8A0E] == 0 and [8910] == 1) or [8914] == 1 (%d runs); otherwise '
          'lag([6624], [89AC], k = f32 0x0D654C = %g, snap 0.1953125); then [8A0E] = [8910]' % (n, nd, k))
    count('0x051B06', n)


def test_T_writer():
    print('\n0x0517A0 (the store to [895C] at 0x05189C): the stored-offset term [8960] and the three paths')
    e = E.Emu(ROM)
    assert u32(ROM, 0x0519B8) == A(0x36BA) and u32(ROM, 0x0519BC) == A(0x36BC) and u32(ROM, 0x0519EC) == A(0x8964)
    assert [u32(ROM, a) for a in (0x0519D8, 0x0519DC, 0x0519E4, 0x0519E8)] == [0xC5480000, 0x41C80000, 0x43960000,
                                                                               0xC2C80000]
    assert f32(ROM, 0xD6280) == 1000.0
    FL = {0x6350: 85.0, 0x5E70: 600.0, 0x8920: 800.0, 0x893C: 700.0, 0x8958: 1500.0, 0x8934: 10.0, 0x8948: 5.0}

    def go(by, fl=None):
        fresh(e)
        f = dict(FL)
        f.update(fl or {})
        for a, v in f.items():
            pokef(e, A(a), v)
        for a in (0x36BA, 0x36BC, 0x5BE3, 0x8F24, 0x8F22, 0x8C44, 0x8F13):
            poke(e, A(a), 1, by.get(a, 0))
        run(e, 0x0517A0)
        assert set(e.writes) == wset([(A(0x8960), 4), (A(0x895C), 4), (A(0x8964), 4)])
        assert peek(e, A(0x8964), 4) == peek(e, A(0x895C), 4)
        return peekf(e, A(0x8960)), peekf(e, A(0x895C)), f

    n = 0
    offs = []
    for byte in (0, 100, 123, 124, 125, 127, 128, 129, 132, 139, 140, 141, 200, 255):
        want = min(300.0, max(-100.0, -3200.0 + 25.0 * byte))
        offs.append('%d:%g' % (byte, want))
        for b5be3 in (0, 1, 2, 0xFF):
            other = (byte * 7 + 13) & 0xFF
            by = {0x5BE3: b5be3, 0x36BA: byte if b5be3 == 0 else other, 0x36BC: other if b5be3 == 0 else byte}
            off, T, f = go(by)
            assert off == want, (byte, b5be3, off)
            x = min(max(f[0x8920], f[0x893C]), f[0x8958]) + off - f[0x8934] - f[0x8948]
            assert close(T, max(x, min(f[0x5E70], 1000.0)))
            n += 1
    print('  [8960] = clamp(-3200 + 25 * byte, -100, 300); byte = [36BA] when [5BE3] == 0, else [36BC]:  %s'
          % '  '.join(offs))
    for trial in range(40):
        fl = {0x8920: RNG.choice([600.0, 750.0, 1300.0]), 0x893C: RNG.choice([0.0, 700.0, 1400.0]),
              0x8958: RNG.choice([650.0, 900.0, 3000.0]), 0x8934: RNG.choice([0.0, 25.0, 200.0]),
              0x8948: RNG.choice([0.0, 50.0]), 0x5E70: RNG.choice([0.0, 500.0, 900.0, 1200.0])}
        byte = RNG.choice([124, 126, 128, 131, 140])
        off, T, f = go({0x36BA: byte}, fl)
        x = min(max(f[0x8920], f[0x893C]), f[0x8958]) + off - f[0x8934] - f[0x8948]
        assert close(T, max(x, min(f[0x5E70], 1000.0))), (fl, byte, T)
        n += 1
    print('  default path, 40 random input sets: [895C] = max( min(max([8920], [893C]), [8958]) + [8960] - [8934] '
          '- [8948], min([5E70], 1000.0) )')
    for b8f13 in (0, 28, 30, 60, 255):
        for b8c44 in (0, 1):
            off, T, f = go({0x8F24: 1, 0x8F22: 0x10, 0x8F13: b8f13, 0x8C44: b8c44, 0x36BA: 128})
            assert T == 25.0 * b8f13
            n += 1
    for by in ({0x8F24: 1, 0x8F22: 0xEF, 0x8C44: 1}, {0x8F24: 2, 0x8F22: 0x10, 0x8C44: 1}, {0x8C44: 1}):
        off, T, f = go({**by, 0x36BA: 128}, {0x6350: RNG.choice([-50.0, 20.0, 85.0, 130.0])})
        assert T == 1000.0                                # record 0x0AEC38: every cell 1000.0 in the three bins
        n += 1
    # the stores to the two offset bytes found: 0x05E788 / 0x05E798 (word = (v << 8) | (~v & 0xFF), v = r4 & 0xFF,
    # through 0x0BE9A0) and the default writer 0x05CFC8 (v = 0x80 in both, 0 in word [36B8])
    fresh(e)
    for a in (0x36B8, 0x36BA, 0x36BC):
        poke(e, A(a), 2, 0x1234)
    run(e, 0x05CFC8)
    assert [peek(e, A(a), 2) for a in (0x36B8, 0x36BA, 0x36BC)] == [0x00FF, 0x807F, 0x807F]
    assert set(e.writes) == wset([(A(0x36B8), 6)]) and not e.uninit_reads
    for a in (0x6350, 0x5E70, 0x8920, 0x893C, 0x8958, 0x8934, 0x8948):
        pokef(e, A(a), FL[a])
    for a in (0x5BE3, 0x8F24, 0x8F22, 0x8C44, 0x8F13):
        poke(e, A(a), 1, 0)
    run(e, 0x0517A0)
    assert peek(e, A(0x8960), 4) == 0                       # the default 0x80 is an offset of 0.0
    n += 1
    sets = []
    for entry, cell, b5be3 in ((0x05E788, 0x36BA, 0), (0x05E798, 0x36BC, 1)):
        for v in (0x7C, 0x7E, 0x80, 0x82, 0x8C, 0x1FF, 0x12345678 + 0x85):
            fresh(e)
            run(e, entry, regs_extra={4: v})
            vb = v & 0xFF
            assert peek(e, A(cell), 2) == (vb << 8) | (~vb & 0xFF) and set(e.writes) == wset([(A(cell), 2)])
            assert not e.uninit_reads
            for a in (0x6350, 0x5E70, 0x8920, 0x893C, 0x8958, 0x8934, 0x8948):
                pokef(e, A(a), FL[a])
            for a, x in ((0x5BE3, b5be3), (0x8F24, 0), (0x8F22, 0), (0x8C44, 0), (0x8F13, 0)):
                poke(e, A(a), 1, x)
            poke(e, A(0x36BA if cell == 0x36BC else 0x36BC), 2, 0x807F)
            run(e, 0x0517A0)
            want = min(300.0, max(-100.0, -3200.0 + 25.0 * vb))
            assert peekf(e, A(0x8960)) == want, (hex(entry), v)
            if entry == 0x05E788:
                sets.append('0x%02X:%+g' % (vb, want))
            n += 1
    assert u32(ROM, 0x05E908) == A(0x36BA) and u32(ROM, 0x05E90C) == A(0x36BC) and u32(ROM, 0x05D234) == A(0x36B8)
    for a, b in ((0x05E788, 0x05E7A8), (0x05E904, 0x05E910), (0x05CFC8, 0x05CFF4), (0x05D230, 0x05D238)):
        assert ROM[a:b] == STOCK[a:b] == R19E[a:b]
    print('  stores found: 0x05CFC8 writes words [36B8] = 0x00FF, [36BA] = [36BC] = 0x807F (byte 0x80 -> [8960] = 0); '
          '0x05E788 / 0x05E798 write word [36BA] / [36BC] = (v << 8) | (~v & 0xFF), v = r4 & 0xFF;  then [8960] = %s'
          % '  '.join(sets))
    t = DT.read_table(ROM, 0x0AEC38)
    assert t['values'] == [1000.0] * 16 and ROM[0x0D70FE:0x0D70FE + 32] == STOCK[0x0D70FE:0x0D70FE + 32] \
        == R19E[0x0D70FE:0x0D70FE + 32]
    print('  [8F24] == 1 and ([8F22] & 0x10) != 0: [895C] = 25 * byte [8F13];  else [8C44] == 1: lookup(0x0AEC38, '
          '[6350]) (flat 1000.0);  else the default path')
    count('0x0517A0', n)


def test_idle_gate():
    print('\n0x051D70: when the "Idle Speed Error" [89C8] = [89AC] - [895C] is formed')
    e = E.Emu(ROM)
    w = u16(ROM, 0xD6218)
    assert u32(ROM, 0x052000) == A(0x8912) and u32(ROM, 0x052004) == 0x000D6218 and u32(ROM, 0x052008) == A(0x8910)
    assert STOCK[0xD6218:0xD621A] == R19E[0xD6218:0xD621A] == ROM[0xD6218:0xD621A]
    n = 0
    for w8912 in (w, w ^ 1, w ^ 0x8000, 0):
        for b8910 in (0, 1, 2):
            for b65c5 in (0, 1, 2):
                fresh(e)
                for a, v in ((0x6634, 3.0), (0x6624, 780.0), (0x89AC, 781.5), (0x895C, 750.0)):
                    pokef(e, A(a), v)
                poke(e, A(0x8912), 2, w8912)
                poke(e, A(0x8910), 1, b8910)
                poke(e, A(0x65C5), 1, b65c5)
                run(e, 0x051D70)
                gate = (w8912 == w and b8910 == 1)
                assert (A(0x89C8) in e.writes) == gate and (0x051DB6 in e.executed) == gate
                if gate:
                    assert peekf(e, A(0x89C8)) == 31.5
                    assert (0x051DB0 in e.executed) == (b65c5 != 1)      # 0x0AF0AC unless [65C5] == 1 (0x0AF0C8)
                else:
                    assert not e.writes
                n += 1
    print('  %d runs: [89C8] is stored and the 2-D lookup run only when word [8912] == word 0x0D6218 (0x%04X) and '
          'byte [8910] == 1; otherwise the function writes nothing.  Record 0x0AF0C8 when [65C5] == 1, else '
          '0x0AF0AC' % (n, w))
    count('0x051D70', n)


# ================================================================== reader / writer scan (lower bound)
def test_scan():
    print('\nreader / writer scan of 0xFFFF7F74..0xFFFF7FAF and 0xFFFF7E90..0xFFFF7EBF (CFG constant propagation '
          'from every census function; lower bound)')
    import function_census as fc
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    ents = sorted(int(f['entry'], 16) for f in cen)
    acc = {}
    acc2 = {}                                             # the output cells of 0x03F368
    for entry in ents:
        st = fc.reg_states(ROM, entry)
        gbrs = {fc.single(s[(fc.u16(ROM, pc) >> 8) & 0xF]) for (pc, r), s in st.items()
                if (fc.u16(ROM, pc) >> 12) == 4 and (fc.u16(ROM, pc) & 0xFF) == 0x1E}
        gbr = next(iter(gbrs)) if len(gbrs) == 1 and None not in gbrs else None
        for (pc, role), s in st.items():
            w = fc.u16(ROM, pc)
            op, n, m, d4 = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF
            out = []
            if op == 6 and d4 in (0, 1, 2, 4, 5, 6) and s[m]:
                out = [(v, (1, 2, 4)[d4 & 3], 'R') for v in s[m]]
            elif op == 2 and d4 in (0, 1, 2, 4, 5, 6) and s[n]:
                sz = (1, 2, 4)[d4 & 3]
                out = [((v - (sz if d4 >= 4 else 0)) & M32, sz, 'W') for v in s[n]]
            elif op == 8 and n in (4, 5) and s[m]:
                sz = 1 if n == 4 else 2
                out = [((v + d4 * sz) & M32, sz, 'R') for v in s[m]]
            elif op == 8 and n in (0, 1) and s[m]:
                sz = 1 if n == 0 else 2
                out = [((v + d4 * sz) & M32, sz, 'W') for v in s[m]]
            elif op == 5 and s[m]:
                out = [((v + d4 * 4) & M32, 4, 'R') for v in s[m]]
            elif op == 1 and s[n]:
                out = [((v + d4 * 4) & M32, 4, 'W') for v in s[n]]
            elif op == 0 and d4 in (0xC, 0xD, 0xE) and s[m] and s[0]:
                out = [((v + r) & M32, (1, 2, 4)[d4 - 0xC], 'R') for v in s[m] for r in s[0]]
            elif op == 0 and d4 in (4, 5, 6) and s[n] and s[0]:
                out = [((v + r) & M32, (1, 2, 4)[d4 - 4], 'W') for v in s[n] for r in s[0]]
            elif op == 0xC and n in (4, 5, 6) and gbr is not None:
                sz = (1, 2, 4)[n - 4]
                out = [((gbr + (w & 0xFF) * sz) & M32, sz, 'R')]
            elif op == 0xC and n in (0, 1, 2) and gbr is not None:
                sz = (1, 2, 4)[n]
                out = [((gbr + (w & 0xFF) * sz) & M32, sz, 'W')]
            elif op == 0xC and n in (0xC, 0xD, 0xE, 0xF) and gbr is not None and s[0]:
                out = [((gbr + r) & M32, 1, 'R' if n == 0xC else 'W') for r in s[0]]
            elif op == 0xF and d4 in (8, 9) and s[m]:
                out = [(v, 4, 'R') for v in s[m]]
            elif op == 0xF and d4 == 6 and s[m] and s[0]:
                out = [((v + r) & M32, 4, 'R') for v in s[m] for r in s[0]]
            elif op == 0xF and d4 == 0xA and s[n]:
                out = [(v, 4, 'W') for v in s[n]]
            elif op == 0xF and d4 == 0xB and s[n]:
                out = [((v - 4) & M32, 4, 'W') for v in s[n]]
            elif op == 0xF and d4 == 7 and s[n] and s[0]:
                out = [((v + r) & M32, 4, 'W') for v in s[n] for r in s[0]]
            f = ents[bisect.bisect_right(ents, pc) - 1]
            for a, sz, kind in out:
                for t in range(a, a + sz):
                    if A(0x7F74) <= t <= A(0x7FAF):
                        acc.setdefault((t, kind), set()).add((pc, f))
                    if A(0x7E90) <= t <= A(0x7EBF):
                        acc2.setdefault((t & ~3, kind), set()).add((pc, f))
    own = {0x040478, 0x0404BA, 0x040516, 0x040520, 0x040528}
    foreign = {}
    for (t, kind), sites in acc.items():
        for pc, f in sites:
            if f not in own:
                foreign.setdefault((f, kind), set()).add((t, pc))
    for (f, kind), s in sorted(foreign.items()):
        first = {}
        for t, pc in sorted(s):
            first.setdefault(pc, t)
        print('  outside the block\'s own functions: %06X %s %s'
              % (f, kind, ', '.join('[%04X] at %06X' % (t & 0xFFFF, pc) for pc, t in sorted(first.items()))))
    assert set(foreign) == {(0x03F368, 'R'), (0x02B334, 'R')}, foreign
    assert {pc for t, pc in foreign[(0x03F368, 'R')]} == {0x03F62A, 0x03F6F2}
    assert {t for t, pc in foreign[(0x03F368, 'R')]} == set(range(A(0x7F74), A(0x7F78)))
    assert foreign[(0x02B334, 'R')] == {(A(0x7F82), 0x02B3BA)}
    w74 = {pc for t in range(A(0x7F74), A(0x7F78)) for pc, f in acc.get((t, 'W'), ())}
    assert w74 == {0x040508, 0x040836, 0x04085E, 0x040884, 0x04088C}, sorted(map(hex, w74))
    w80 = {pc for pc, f in acc[(A(0x7F80), 'W')]}
    w81 = {pc for pc, f in acc[(A(0x7F81), 'W')]}
    w82 = {pc for pc, f in acc[(A(0x7F82), 'W')]}
    assert w80 == {0x040502, 0x0405C4} and w81 == {0x04050A, 0x040890} and w82 == {0x04050C, 0x040526}
    print('  writers of [7F74]: %s' % ' '.join('%06X' % x for x in sorted(w74)))
    print('  writers of [7F80]: 040502 (0, 0x0404BA) 0405C4 (1);  [7F81]: 04050A (0) 040890;  [7F82]: 04050C (0) '
          '040526 (0) -- never a non-zero store')
    # 0x02B334 compares the [7F82] byte with 4 (0x02B624..0x02B628)
    assert [u16(ROM, a) for a in (0x02B624, 0x02B626, 0x02B628)] == [0xE018, 0x00FC, 0x8804]
    # the eight cells [7F74] reaches in 0x03F368: who else touches them
    for cells, wr in ((CL_CELLS, (0x03F9FA, 0x03FA0A, 0x03FA18, 0x03FA26)),
                      (OTHER_CELLS, (0x03FA38, 0x03FA4A, 0x03FA5C, 0x03FA6E)),
                      (RAW_CELLS, (0x03F908, 0x03F91C, 0x03F930, 0x03F944))):
        for c, pc in zip(cells, wr):
            assert acc2[(A(c), 'W')] == {(pc, 0x03F368)}, (hex(c), acc2.get((A(c), 'W')))
    rd_cl = sorted({f for c in CL_CELLS for pc, f in acc2.get((A(c), 'R'), ())})
    rd_raw = sorted({f for c in RAW_CELLS for pc, f in acc2.get((A(c), 'R'), ())})
    assert rd_raw == [], [hex(x) for x in rd_raw]
    assert {0x0410D4, 0x0448F4, 0x05D37E} <= set(rd_cl)
    lits = [a for a in range(0, len(ROM) - 3, 2) if A(0x7EB0) <= u32(ROM, a) <= A(0x7EBF)]
    assert lits == [], [hex(x) for x in lits]
    print('  [7E90..7E9C]: written by 0x03F368 only; read by %s' % ' '.join('%06X' % x for x in rd_cl))
    print('  [7EB0..7EBC]: written by 0x03F368 only (03F908 03F91C 03F930 03F944); NO reader found, and no 32-bit '
          'word 0xFFFF7EB0..0xFFFF7EBF anywhere in the ROM')
    count('scan')


EMULATED = ('small', 'tables', 'gates', 'grid', '0x040516', '0x040528', 'band emu', 'noseed', 'nan', 'patched',
            'init', 'sequence', '0x0232A6', '0x051B06', '0x0517A0', '0x051D70', '0x03F368 path', '0x03F368 tail')


def main():
    test_calibration()
    e = E.Emu(ROM)
    test_small(e)
    test_tables(e)
    test_gates(e)
    test_output_grid(e)
    test_random(e)
    test_band()
    test_band_emu(e)
    test_noseed(e)
    test_nan(e)
    test_patched()
    test_init(e)
    test_sequence(e)
    test_232A6(e)
    test_89AC()
    test_T_writer()
    test_idle_gate()
    test_F368_paths()
    test_F368_tail()
    test_scan()
    print('\ncases:', dict(sorted(NCASES.items())))
    assert set(NCASES) == set(EMULATED) | {'scan', 'calibration', 'band'}, sorted(NCASES)
    print('total %d emulated cases, all assertions hold' % sum(NCASES[k] for k in EMULATED))


if __name__ == '__main__':
    main()
