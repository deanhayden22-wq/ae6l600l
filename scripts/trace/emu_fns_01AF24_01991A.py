#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/fns_01AF24_01991A_trace.txt.

    python3 scripts/trace/emu_fns_01AF24_01991A.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also read    : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin (latest flashed): the code of
               0x018DC0..0x01BA34 and every scalar, record, axis and data block named here are asserted
               identical in the three images.

Functions run in scripts/sh2e_emu.py, callees executed from ROM unless stated:
  0x01A0E0  the runner: 19 calls in order (callees stubbed to a log), then the tail branch to 0x01AF24
  0x01AF24  (GBR 0xFFFF6130)  the two set-point records: guarded records 0xFFFF20CC and 0xFFFF20C4
  0x01912E  (GBR 0xFFFF6080)  counters, three flags, [60BC], and the two sub-rate groups (callees stubbed to
            a log for the model comparison; run from ROM in the closed-sequence demonstration)
  0x01991A  (GBR 0xFFFF6078)  the gain record 0xFFFF6078 and the integrator record 0xFFFF6080
  0x01B7C4, 0x003944, 0x003A20, 0x019FF0, 0x019D28, 0x019D3E, 0x019F8E, 0x01A694, 0x01A946  small callees
            and the two next stages of the output
  0x018DC0  (context) the writer of S, [6054], [6060], [6064]: a model of those four outputs only
  0x01A1B8  (context) the writer of byte [6154];  0x01B640 the re-seed of records 20CC / 20C4;
  0x05E18A  the byte getter of record 20CC;  0x019D7A (property test only: record 6088 follows [609C])
Added by the settle pass (test_review; REVIEW HISTORY of the trace file), each against a model:
  0x01962C  (group 2 of 0x01912E) the proportional term [6090], with record 0x0AACEC([620C], [6624])
  0x019566  (group 1) [60C8] and the lagged factor [60B0]
  0x0193F0  (through the bare branch 0x01912A) the every-pass runner of 0x019D7A / 0x019F12 / 0x019F8E
  0x0190B0  the init routine: [60C0], records 6070 / 6078 / 6080 / 6088, [6100], [6104], [6129]..[612B], [6120]
  0x01A50C  (runner call 5) counters [6152] / [6153], flags [6167] / [616A], the 400.0 test on [620C]
  0x0BDCB6  accepts a record when EITHER check word matches and rewrites both (single-word repair)
  0x01A32E  byte [61AC] = byte [61AB] (two lines only);  0x019F8E with [6064] = 0;  the [615F] rise of
            0x01AF24 above S = 100
  0x01A168  (64-tick task) the chain 0x01A1B8, 0x01A220 (byte [616F]), 0x01A2B0 (counter [614A], a third
            400.0 test on [620C]), 0x01A31C (byte [6170]);  0x01A7A4 tail (property test only): byte [6165]
            is 0 whenever byte [616F], [6170], [616A] or [616D] is non-zero
A Python model written from the bytes is compared per case on every RAM cell the function may write, and the
set of RAM bytes written is checked against the model's list.  Float arithmetic in the model is exact and
rounded toward zero like the emulator's, so that compare decisions agree; float results are still compared
with a tolerance of 1e-5 (no claim depends on the last bit of a float; corrections item 110).  Table values
are taken from the ROM's own 0x0BE830 / 0x0BE8E4 in a second emulator and cross-checked against a Python
bilinear interpolation of desc_types.read_table (tolerance 1e-4).

Stubs: the critical-section pair 0x00317C / 0x003190 (the emulator raises on `ldc sr`).

Names are neutral on purpose: [xxxx] is RAM 0xFFFFxxxx; S = f32 [5FFC], A = record 20CC, B = record 20C4,
T = f32 [61B0], U = record 6080, G = record 6078.  Nothing here establishes what an input IS.
Deterministic (fixed RNG seed); exits 0 when every assertion holds; runs in about 2.5 minutes.
"""
import hashlib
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
RNG = random.Random(0x01AF24)
COV = {}


def A(x):
    return 0xFFFF0000 | x


def u8(rom, a):
    return rom[a]


def s8(v):
    v &= 0xFF
    return v - 256 if v & 0x80 else v


def u16(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


def sx16(v):
    v &= 0xFFFF
    return (v | 0xFFFF0000) if v & 0x8000 else v


def f32(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def qf(x):
    return b2f(f2b(x))


# ---- float32 arithmetic, exact and rounded toward zero (as scripts/sh2e_emu.py does it) ----
def _rz(q, fb):
    if not math.isfinite(fb):
        return qf(fb)
    if q == 0:
        return qf(fb)
    return b2f(E.rz_bits(q))


def fadd(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return qf(x + y)
    return _rz(Fraction(x) + Fraction(y), x + y)


def fsub(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return qf(x - y)
    return _rz(Fraction(x) - Fraction(y), x - y)


def fmul(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return qf(x * y)
    return _rz(Fraction(x) * Fraction(y), x * y)


def fdiv(x, y):
    return _rz(Fraction(x) / Fraction(y), x / y)


def fmac(acc, a, b):
    """fmac fr0,FRm,FRn: FRn = fr0 * FRm + FRn, rounded once"""
    return _rz(Fraction(a) * Fraction(b) + Fraction(acc), a * b + acc)


def ftrc(x):
    if x != x:
        return -2 ** 31
    if x >= 2 ** 31:
        return 2 ** 31 - 1
    if x < -2 ** 31:
        return -2 ** 31
    return int(x)


def i2f(n):
    return b2f(E.rz_bits(Fraction(n))) if n else 0.0


def clamp(x, lo, hi):
    """0x0BE56C: fr4 = x, fr5 = lo, fr6 = hi"""
    if not (x > lo):
        return lo
    if hi > x:
        return x
    return hi


def fmax(a, b):
    """0x0BE960"""
    return a if a > b else b


def fmin(a, b):
    """0x0BE970"""
    return a if b > a else b


def window_out(x, c, w):
    """0x0BE608: 1 when x is outside [c - w, c + w]"""
    if fsub(c, w) > x:
        return 1
    if x > fadd(c, w):
        return 1
    return 0


def lag(new, old, k, eps):
    """0x0BEA40 for finite arguments: r = new + (1 - k) * (old - new); new when eps > |new - r|"""
    d = fsub(old, new)
    one_k = fsub(1.0, k)
    r = fmac(new, one_k, d)
    if eps > abs(fsub(new, r)):
        return new
    return r


def safe_div(x, y):
    """0x0BE628"""
    if y != 0:
        return fdiv(x, y)
    if x == 0:
        return 0.0
    return b2f(0x7F7FFFFF) if x > 0 else b2f(0xFF7FFFFF)


def sat16(v):
    return min((v & 0xFFFF) + 1, 0xFFFF)


def ck16(bits):
    hi, lo = bits >> 16, bits & 0xFFFF
    sx = lambda w: w - 0x10000 if w & 0x8000 else w     # noqa: E731
    return (~(sx(hi) + sx(lo))) & 0xFFFF


def close(a, b, tol=1e-5):
    if a != a or b != b:
        return a != a and b != b
    return abs(a - b) <= tol * max(1.0, abs(b))


# ---- emulator plumbing ----
def new_emu(rom=ROM):
    e = E.Emu(rom)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190)
    return e


LK = new_emu()
_LC = {}


def L1(rec, x):
    k = (rec, f2b(x))
    if k not in _LC:
        LK.call(0x0BE830, regs={4: rec}, fregs={4: x})
        _LC[k] = LK.fr(0)
    return _LC[k]


def L2(rec, x, y):
    """fr4 = x feeds the record's +4 axis, fr5 = y its +8 axis"""
    k = (rec, f2b(x), f2b(y))
    if k not in _LC:
        LK.call(0x0BE8E4, regs={4: rec}, fregs={4: x, 5: y})
        _LC[k] = LK.fr(0)
    return _LC[k]


def put_rec(e, addr, val, good=True):
    bits = f2b(val)
    e.ram_u32(addr, bits)
    c = ck16(bits) if good else (ck16(bits) ^ 0x5A5A)
    e.ram_u16(addr + 4, c)
    e.ram_u16(addr + 6, c)


def ram_f(e, a):
    return b2f(int.from_bytes(e.ram[a - E.RAM_LO:a - E.RAM_LO + 4], 'big'))


def ram_b(e, a, n=1):
    return int.from_bytes(e.ram[a - E.RAM_LO:a - E.RAM_LO + n], 'big')


def interp1(ax, vals, x):
    if x <= ax[0]:
        return vals[0]
    if x >= ax[-1]:
        return vals[-1]
    for i in range(len(ax) - 1):
        if ax[i] <= x <= ax[i + 1]:
            t = (x - ax[i]) / (ax[i + 1] - ax[i])
            return vals[i] + t * (vals[i + 1] - vals[i])
    raise AssertionError


# ======================================================================================================
# calibration
# ======================================================================================================
CAL_B = [0xC21AE, 0xC21AF, 0xC21B0, 0xC21B1, 0xC21B2, 0xC21B3, 0xC21B4, 0xC21B5]
CAL_W = [0xC21C0, 0xC21DA, 0xC21DE, 0xC21E0, 0xC21E2, 0xC21E4, 0xC21E6, 0xC21E8, 0xC21EC, 0xC21EE, 0xC21F0,
         0xC21F2, 0xC21F4, 0xC2202, 0xC2204, 0xC2206, 0xC2208]
CAL_F = [0xC223C, 0xC2288, 0xC228C, 0xC2290, 0xC233C, 0xC2340, 0xC2344, 0xC2348, 0xC234C, 0xC23A4,
         0xC264C, 0xC2650, 0xC2654, 0xC2658, 0xC265C, 0xC2660,
         0xC226C, 0xC22B4, 0xC22B8, 0xC22BC, 0xC22C0, 0xC22C4, 0xC22C8, 0xC22CC, 0xC22D0, 0xC22D4, 0xC22D8,
         0xC22DC, 0xC22E0, 0xC22E4, 0xC22E8, 0xC22EC, 0xC22F0, 0xC22F4, 0xC22F8, 0xC2330, 0xC2334, 0xC2338,
         0xC2350, 0xC2354, 0xC2358, 0xC235C, 0xC2378, 0xC237C, 0xC2380, 0xC2384, 0xC2390, 0xC2394, 0xC2398,
         0xC239C, 0xC23A0, 0xC26AC, 0xC26B0, 0xC26B4, 0xC26B8, 0xC26BC, 0xC26C0]
RECS_AF24 = [0x0AAC1C, 0x0AAC28, 0x0AAC34, 0x0AAC40, 0x0AADB0]
RECS_991A = [0x0AAB54, 0x0AAB68, 0x0AAB7C, 0x0AAB90, 0x0AABA4, 0x0AAD78]
RECS_OTHER = [0x0AAB40, 0x0AABB8]
RECS_GROUP = [0x0AAAF0, 0x0AAB04, 0x0AAB18, 0x0AAB2C, 0x0AACEC, 0x0AABCC]     # 0x01962C and 0x01A50C (settle pass)
RECS_UNDECODED = [0x0AADCC, 0x0AACD0, 0x0AAD08, 0x0AAD24, 0x0AAD40, 0x0AAD5C, 0x0AAC04, 0x0AAC10, 0x0AAD94]
RECS_ALL = RECS_AF24 + RECS_991A + RECS_OTHER + RECS_GROUP + RECS_UNDECODED


def cf(a):
    return f32(ROM, a)


def cw(a):
    return u16(ROM, a)


def cb(a):
    return u8(ROM, a)


def show_calibration():
    print('== calibration: stock / 20.19c / 20.19e ==')
    for nm, img in (('stock', STOCK), ('20.19e', R19E)):
        assert img[0x018DC0:0x01BA34] == ROM[0x018DC0:0x01BA34], nm
        assert img[0x0AAAF0:0x0AADE8] == ROM[0x0AAAF0:0x0AADE8], nm
        assert img[0xC21A0:0xC3020] == ROM[0xC21A0:0xC3020], nm       # every scalar, axis and data block used
        for a in CAL_B:
            assert img[a] == ROM[a], (nm, hex(a))
        for a in CAL_W:
            assert img[a:a + 2] == ROM[a:a + 2], (nm, hex(a))
        for a in CAL_F:
            assert img[a:a + 4] == ROM[a:a + 4], (nm, hex(a))
        for r in RECS_ALL:
            assert DT.read_table(img, r) == DT.read_table(ROM, r), (nm, hex(r))
    import json
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    sub = [f for f in cen if 0x018DC0 <= int(f['entry'], 16) < 0x01BA34]
    cen_recs = sorted({int(d, 16) for f in sub for d in f.get('descriptors', [])})
    assert cen_recs == sorted(RECS_ALL), [hex(x) for x in set(cen_recs) ^ set(RECS_ALL)]
    assert len(sub) == 52 and sum(f['insns'] for f in sub) == 4765
    cen_cal = sorted({int(c, 16) for f in sub for c in f.get('cal', [])})
    assert len(cen_cal) == 143 and all(0xC21A0 <= a < 0xC3020 for a in cen_cal), len(cen_cal)
    print('  code 0x018DC0..0x01BA34, the record block 0x0AAAF0..0x0AADE8, the calibration block 0xC21A0..0xC3020,'
          ' %d scalars and %d tables: identical in the three images'
          % (len(CAL_B) + len(CAL_W) + len(CAL_F), len(RECS_ALL)))
    print('  census: %d functions / %d instructions in 0x018DC0..0x01BA34 reference exactly these %d records, and'
          % (len(sub), sum(f['insns'] for f in sub), len(RECS_ALL)))
    print('  %d calibration literals, all inside 0xC21A0..0xC3020 (0x%05X .. 0x%05X)'
          % (len(cen_cal), cen_cal[0], cen_cal[-1]))
    print('  bytes : ' + ' '.join('%05X=%d' % (a, cb(a)) for a in CAL_B))
    print('  words : ' + ' '.join('%05X=%d' % (a, cw(a)) for a in CAL_W))
    for i in range(0, len(CAL_F), 6):
        print('  floats: ' + ' '.join('%05X=%.6g' % (a, cf(a)) for a in CAL_F[i:i + 6]))
    for r in RECS_ALL:
        t = DT.read_table(ROM, r)
        if t['dim'] == '1D':
            v = t['values']
            print('  rec 0x%06X 1-D %-7s x%-2d axis %g..%g  data %.6g..%.6g%s' % (
                r, t['type_name'], len(v), t['axes']['x'][0], t['axes']['x'][-1], min(v), max(v),
                '  FLAT' if max(v) - min(v) < 1e-9 else ''))
        else:
            flat = [c for row in t['values'] for c in row]
            print('  rec 0x%06X 2-D %-7s +4 axis x%d %g..%g, +8 axis x%d %g..%g  data %.6g..%.6g' % (
                r, t['type_name'], len(t['axes']['y']), t['axes']['y'][0], t['axes']['y'][-1],
                len(t['axes']['x']), t['axes']['x'][0], t['axes']['x'][-1], min(flat), max(flat)))


# ======================================================================================================
# small callees
# ======================================================================================================
def cdiv(a, b):
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def crem(a, b):
    return a - cdiv(a, b) * b


def model_B7C4(direction, step, x):
    step &= 0xFF
    d = s8(direction) * step
    n = ftrc(fadd(x, 0.5))
    s = n + d
    s = max(-2 ** 31, min(2 ** 31 - 1, s))
    if step:
        s = cdiv(s, step) * step
    return s


def test_small():
    print('== small callees ==')
    e = new_emu()
    n = 0
    for a in list(range(-40, 41)) + [1000, -1000, 65535, 2 ** 31 - 1, -2 ** 31 + 1, 123456789]:
        for b in (1, 2, 3, 5, 7, 16, 255):
            e.call(0x003944, regs={1: a & M32, 0: b})
            assert E.s32(e.R[0]) == cdiv(a, b), ('div', a, b, E.s32(e.R[0]))
            e.call(0x003A20, regs={1: a & M32, 0: b})
            assert E.s32(e.R[0]) == crem(a, b), ('rem', a, b, E.s32(e.R[0]))
            n += 2
    print('  0x003944 r0 = r1 / r0 and 0x003A20 r0 = r1 %% r0 (C signed, truncating; sign of r1): %d cases' % n)
    n = 0
    for direction in (0, 1, -1):
        for step in (0, 1, 5, 10):
            for x in [0.0, 0.4, 0.5, 2.0, 37.0, 39.4, 39.5, 40.0, 42.4, 42.5, 44.9, 45.0, 99.99, 100.0, 143.7,
                      144.0, 229.6, 255.0, -3.2, -7.5] + [qf(RNG.uniform(0, 250)) for _ in range(40)]:
                e.call(0x01B7C4, regs={4: direction & M32, 5: step}, fregs={4: x})
                assert E.s32(e.R[0]) == model_B7C4(direction, step, x), (direction, step, x, E.s32(e.R[0]))
                n += 1
    COV.setdefault(0x01B7C4, set()).update(e.executed)
    print('  0x01B7C4(r4 = dir, r5 = step, fr4 = x) = ((trunc(x + 0.5) + dir*step) / step) * step, step 0 -> '
          'no quantising: %d cases' % n)
    for x, want in ((42.4, (40, 45, 35)), (45.0, (45, 50, 40)), (47.6, (45, 50, 40)), (39.5, (40, 45, 35))):
        got = tuple(model_B7C4(d, 5, x) for d in (0, 1, -1))
        assert got == want, (x, got)
        print('    x = %-5g step 5: dir 0 -> %d, dir +1 -> %d, dir -1 -> %d' % ((x,) + got))

    # which argument feeds which axis of the two 2-D records
    t = DT.read_table(ROM, 0x0AADB0)
    assert t['axes']['y'] == [4.0, 10.0, 50.0] and t['axes']['x'] == [40.0, 80.0, 120.0]
    assert close(L2(0x0AADB0, 50.0, 40.0), t['values'][0][2], 1e-4) and close(L2(0x0AADB0, 50.0, 40.0), 13.0, 1e-4)
    assert close(L2(0x0AADB0, 4.0, 120.0), 6.0, 1e-4) and close(L2(0x0AADB0, 4.0, 40.0), 5.0, 1e-4)
    t = DT.read_table(ROM, 0x0AAD78)
    assert len(t['axes']['y']) == 11 and len(t['axes']['x']) == 9
    assert close(L2(0x0AAD78, -1.0, -5.0), 49.0013, 1e-4) and close(L2(0x0AAD78, 1.0, 2.0), 49.9992, 1e-4)
    assert close(L2(0x0AAD78, 1.0, -5.0), 0.999466, 1e-4) and close(L2(0x0AAD78, -1.0, 2.0), 0.999466, 1e-4)
    for _ in range(300):
        x, y = qf(RNG.uniform(-1.3, 1.3)), qf(RNG.uniform(-6, 3))
        ax4, ax8 = t['axes']['y'], t['axes']['x']
        rows = [interp1(ax4, row, x) for row in t['values']]
        assert close(L2(0x0AAD78, x, y), interp1(ax8, rows, y), 1e-4), (x, y)
    print('  0x0AADB0: fr4 -> +4 axis {4,10,50}, fr5 -> +8 axis {40,80,120}; (50, 40) -> 13, (4, 120) -> 6')
    print('  0x0AAD78: fr4 -> +4 axis (11 points -1..1), fr5 -> +8 axis (9 points -5..2); corners 49.0 / 50.0 on the')
    print('            same-sign diagonal, 0.9995 on the other; 300 random points equal bilinear interpolation')
    for rec in RECS_AF24[:4] + RECS_991A[:5] + RECS_OTHER:
        t = DT.read_table(ROM, rec)
        ax = t['axes']['x']
        for _ in range(60):
            x = qf(RNG.uniform(ax[0] - 0.3 * (ax[-1] - ax[0]), ax[-1] + 0.3 * (ax[-1] - ax[0])))
            assert close(L1(rec, x), interp1(ax, t['values'], x), 1e-4), (hex(rec), x)
    print('  the eleven 1-D records: 60 random points each equal linear interpolation, clamped at both ends')

    # 0x01A694 / 0x01A946: the bounds and the steps
    for m in (0, 1, 2, 0xFF):
        e = new_emu()
        e.ram_u8(A(0x5F00), m)
        e.call(0x01A694)
        e.call(0x01A946)
        lo, hi = ram_f(e, A(0x6134)), ram_f(e, A(0x6138))
        v = [ram_f(e, A(0x613C)), ram_f(e, A(0x6140)), ram_f(e, A(0x6144))]
        assert lo == cf(0xC2354 if m == 1 else 0xC2350) and hi == cf(0xC235C if m == 1 else 0xC2358)
        assert v == [cf(0xC237C if m == 1 else 0xC2378), cf(0xC2380), cf(0xC2384)]
        assert set(e.writes) == set(range(A(0x6134), A(0x6148)))
    print('  0x01A694: [6134] = %g, [6138] = %g; 0x01A946: [613C] = %g, [6140] = %g, [6144] = %g (byte [5F00] == 1'
          ' selects a second set of cells holding the same numbers)' % (lo, hi, v[0], v[1], v[2]))

    # 0x019FF0, 0x019D28, 0x019D3E, 0x019F8E
    n = 0
    for _ in range(300):
        e = new_emu()
        c = {k: qf(RNG.uniform(-3, 3)) for k in (0x60E0, 0x60E4, 0x60E8, 0x60EC, 0x6098)}
        for k, v in c.items():
            e.ram_f32(A(k), v)
        x = qf(RNG.uniform(-50, 350))
        e.call(0x019FF0, fregs={4: x})
        k = fmul(fmul(c[0x60E0], c[0x60E4]), c[0x60E8])
        want = fadd(fmac(x, k, c[0x60EC]), c[0x6098])
        assert close(e.fr(0), want) and not e.writes, (x, c)
        n += 1
    print('  0x019FF0(fr4 = x) = x + [60E0]*[60E4]*[60E8]*[60EC] + [6098], no store: %d cases' % n)
    n = 0
    for _ in range(400):
        e = new_emu()
        act = RNG.choice([0, 1, 1, 1, 2])
        u, ff, bf = qf(RNG.uniform(-50, 400)), qf(RNG.uniform(-100, 200)), qf(RNG.uniform(0.5, 1.5))
        p = qf(RNG.uniform(300, 900))
        e.ram_u8(A(0x6155), act)
        e.ram_f32(A(0x6080), u)
        e.ram_f32(A(0x6090), ff)
        e.ram_f32(A(0x6898), p)
        e.call(0x019D28)
        assert set(e.writes) == set(range(A(0x60B4), A(0x60B8))) and ram_f(e, A(0x60B4)) == L1(0x0AABB8, p)
        e.ram_f32(A(0x60B4), bf)
        e.writes.clear()
        e.call(0x019D3E)
        want = clamp(fmul(fadd(u, ff), bf), cf(0xC22D8), cf(0xC22DC)) if act == 1 else 0.0
        assert set(e.writes) == set(range(A(0x609C), A(0x60A0))) and close(ram_f(e, A(0x609C)), want), (act, u, ff, bf)
        n += 1
    print('  0x019D28: [60B4] = rec 0x0AABB8([6898]); 0x019D3E: [609C] = clamp(([6080] + [6090]) * [60B4], %g, %g)'
          ' when byte [6155] == 1, else 0: %d cases' % (cf(0xC22D8), cf(0xC22DC), n))
    n = 0
    for _ in range(400):
        e = new_emu()
        p, ns, sel = qf(RNG.uniform(-20, 330)), qf(RNG.choice([0.0, 1500.0, RNG.uniform(1500, 8000)])), RNG.choice([0, 1, 2, 3, 4])
        e.ram_f32(A(0x6088), p)
        e.ram_f32(A(0x6064), ns)
        e.ram_u8(A(0x5DB5), sel)
        e.call(0x019F8E)
        raw = safe_div(fmul(p, b2f(0x45DB5612)), ns)
        hi = cf({2: 0xC2334, 3: 0xC2338}.get(sel, 0xC2330))
        assert close(ram_f(e, A(0x610C)), raw) and close(ram_f(e, A(0x60AC)), clamp(raw, 0.0, hi)), (p, ns, sel)
        assert set(e.writes) == set(range(A(0x60AC), A(0x60B0))) | set(range(A(0x610C), A(0x6110)))
        n += 1
    assert cb(0xC21AE) == 2 and close(b2f(0x45DB5612), 716.2 * 9.8, 1e-6)
    print('  0x019F8E (byte 0xC21AE == 2): [610C] = [6088] * 7018.759 / [6064]; [60AC] = clamp([610C], 0, %g | %g | %g'
          ' by byte [5DB5] = other | 2 | 3): %d cases; 7018.759 = 716.2 * 9.8' % (cf(0xC2330), cf(0xC2334), cf(0xC2338), n))


# ======================================================================================================
# 0x01A0E0: the runner
# ======================================================================================================
RUNNER_CALLS = [0x01A60E, 0x01A694, 0x01A6B8, 0x01A32E, 0x01A50C, 0x01A7A4, 0x01A8F4, 0x01A96E, 0x01AA7E, 0x01A946,
                0x01AB1A, 0x0BB52C, 0x01ACCE, 0x01AD2C, 0x01AD7E, 0x01ADDC, 0x01AC90, 0x01B6EC, 0x01B640, 0x01AF24]


def test_runner():
    print('== 0x01A0E0: the runner ==')
    e = new_emu()
    log = []
    for t in RUNNER_CALLS:
        e.stub(t, fn=(lambda em, t=t: log.append((t, em.R[4], em.pr, em.R[15]))))
    e.call(0x01A0E0)
    assert [x[0] for x in log] == RUNNER_CALLS, [hex(x[0]) for x in log]
    assert log[11][1] == 0, 'r4 = 0 for 0x0BB52C'
    assert log[-1][2] == E.RETURN_MAGIC and log[-1][3] == E.STACK_TOP, 'tail branch: PR and r15 restored'
    assert not e.writes
    COV.setdefault(0x01A0E0, set()).update(e.executed)
    print('  20 targets in order, 0x0BB52C with r4 = 0; the last, 0x01AF24, is entered by bra with the caller\'s PR')
    print('  and stack pointer restored (it returns to the caller of 0x01A0E0); no store of its own')
    print('  order: ' + ' '.join('%06X' % t for t in RUNNER_CALLS))


# ======================================================================================================
# 0x01AF24
# ======================================================================================================
AF_BYTES = [0x615F, 0x6161, 0x6158, 0x6169, 0x5F00, 0x5F46, 0x6154, 0x6166, 0x6155, 0x6156, 0x615B, 0x615A,
            0x615C, 0x616B, 0x6160, 0x616E, 0x6162, 0x6163, 0x6164, 0x61A6, 0x61A7, 0x61A8, 0x61A9, 0x61AA, 0x61AD]
AF_CNT = [0x618A, 0x618C, 0x618E, 0x6190, 0x6192, 0x6194]
AF_FLT = [0x5FFC, 0x6134, 0x6138, 0x6140, 0x6144]
AF_OUT_F = [0x6130, 0x6174, 0x6178]
AF_PREV = {0x61A6: 0x6154, 0x61A7: 0x615F, 0x61A8: 0x6161, 0x61A9: 0x6158, 0x61AA: 0x6169, 0x61AD: 0x5F46}


def model_AF24(st):
    """st: {cell: value}; A = st['A'], B = st['B'] (the float fields of records 20CC / 20C4).
    Returns (out, path) where out maps cells to final values; 'A'/'B' None means "no store" (NaN)."""
    b = lambda k: st[k] & 0xFF          # noqa: E731
    S, LO, HI = st[0x5FFC], st[0x6134], st[0x6138]
    fr14 = sp0 = st['A']
    fr9 = sp4 = st['B']
    r12, r10 = b(0x5F00), b(0x5F46)
    sp28 = fsub(st['B'], cf(0xC2398))
    sp32 = ftrc(fadd(st['A'], 0.5))
    cnt = {k: st[k] for k in AF_CNT}
    out = {}
    path = []
    r5 = 0
    inhibit = 0
    if b(0x6166) == 1:
        fr14 = sp0 = 0.0
        inhibit = 1
        path.append('clrA')
    if b(0x6155) == 0:
        fr9 = sp4 = 0.0
        inhibit = 1
        path.append('clrB')
    if inhibit:
        for k in (0x618E, 0x6190, 0x618A, 0x618C):
            cnt[k] = 0
    else:
        # block 2 / 3: A = B = clamp(S)
        if b(0x6156) == 1 or (b(0x615B) == 1 and r12 == 0):
            fr14 = sp0 = fr9 = sp4 = clamp(S, LO, HI)
            r5 = 1
            path.append('set')
        if b(0x615B) == 1 and r12 != 0:
            fr14 = sp0 = fr9 = sp4 = clamp(i2f(model_B7C4(0, cb(0xC21B3), S)), LO, HI)
            r5 = 1
            path.append('setq')
        # block 4: byte [6158]
        if b(0x6158) == 0:
            if b(0x61A9) == 1:
                if b(0x616B) == 1:
                    fr14 = sp0 = clamp(S, LO, HI)
                    path.append('58fall+')
                fr9 = sp4 = fr14
                r5 = 1
                path.append('58fall')
            cnt[0x618E] = 0
        else:
            took = False
            if b(0x61A9) == 0:
                out[0x6130] = fsub(fr14, S)
                fr9 = sp4 = fadd(S, L2(0x0AADB0, out[0x6130], S))
                cnt[0x618E] = 0
                took = True
                path.append('58rise')
            elif b(0x61A6) == 1 and b(0x6154) == 0:
                out[0x6130] = fsub(fr14, S)
                fr9 = sp4 = fmax(sp4, fadd(S, L2(0x0AADB0, out[0x6130], S)))
                cnt[0x618E] = 0
                took = True
                path.append('58ovr')
            if not took:
                if cnt[0x618E] >= cw(0xC2202):
                    out[0x6178] = L1(0x0AAC40, S)
                    fr9 = sp4 = fadd(sp4, out[0x6178])
                    cnt[0x618E] = 0
                    path.append('58step')
                elif cnt[0x618E] < 0xFFFF:
                    cnt[0x618E] += 1
            r5 = 1
        # block 5: byte [6169]
        if b(0x6169) == 0:
            if b(0x61AA) == 1:
                if b(0x616B) == 1:
                    fr14 = sp0 = clamp(S, LO, HI)
                fr9 = sp4 = fr14
                r5 = 1
                path.append('69fall')
            cnt[0x6190] = 0
        else:
            r5 = 1
            if b(0x61AA) == 0:
                fr9 = sp4 = fsub(S, cf(0xC239C))
                cnt[0x6190] = 0
                path.append('69rise')
            elif cnt[0x6190] >= cw(0xC2202):
                fr9 = sp4 = fsub(fr9, cf(0xC23A0))
                cnt[0x6190] = 0
                path.append('69step')
            elif cnt[0x6190] < 0xFFFF:
                cnt[0x6190] += 1
        # block 6: byte [615A]
        if b(0x615A) == 1:
            if r12 == 0:
                fr14 = fsub(fr14, st[0x6144])
            else:
                fr14 = i2f(model_B7C4(-1, cb(0xC21B4), fr14))
                if crem(sp32, cb(0xC21B3)) != 0:
                    fr14 = fadd(fr14, i2f(cb(0xC21B4)))
            fr14 = sp0 = fr9 = sp4 = clamp(fr14, LO, HI)
            r5 = 1
            path.append('down')
        # block 7: byte [615C]
        if b(0x615C) == 1:
            if r12 == 0:
                fr14 = fadd(fr14, st[0x6140])
            else:
                fr14 = i2f(model_B7C4(1, cb(0xC21B5), fr14))
            fr14 = sp0 = fr9 = sp4 = clamp(fr14, LO, HI)
            r5 = 1
            path.append('up')
        # block 8: byte [615F]
        r13 = b(0x615F)
        if r13 == 0:
            cnt[0x618A] = 0
        else:
            if b(0x61A7) == 0:
                sp4 = fsub(S, L1(0x0AAC1C, S))          # fr9 is NOT updated
                cnt[0x618A] = 0
                path.append('5Frise')
            elif cnt[0x618A] >= cw(0xC2204):
                fr9 = sp4 = fsub(fr9, cf(0xC2394))
                cnt[0x618A] = 0
                path.append('5Fstep')
            elif cnt[0x618A] < 0xFFFF:
                cnt[0x618A] += 1
            r5 = 1
        # block 9 / 10
        if b(0x6160) == 1:
            fr14 = sp0 = sp4 = clamp(S, LO, HI)
            r5 = 1
            path.append('60')
        if b(0x616E) == 1:
            sp4 = fr14
            r5 = 1
            path.append('6E')
        # block 11: byte [6161]
        r14 = b(0x6161)
        if r14 == 0:
            cnt[0x618C] = 0
        elif b(0x61A8) == 0:
            if r10 == 0:
                sp4 = fadd(L1(0x0AAC28, S), S)
                r5 = 1
                path.append('61rise')
            cnt[0x618C] = 0
        elif b(0x61AD) != r10:
            fr14 = sp0 = sp4 = clamp(S, LO, HI)
            cnt[0x618C] = 0
            r5 = 1
            path.append('61chg')
        elif r10 != 0:
            cnt[0x618C] = 0
        else:
            if cnt[0x618C] >= cw(0xC2206):
                out[0x6174] = L1(0x0AAC34, S)
                fr9 = sp4 = fadd(sp4, out[0x6174])
                cnt[0x618C] = 0
                path.append('61step')
            elif cnt[0x618C] < 0xFFFF:
                cnt[0x618C] += 1
            r5 = 1
        # block 12
        if r13 != 1 and r14 != 1 and b(0x61AD) != r10:
            sp4 = fr14
            r5 = 1
            path.append('46chg')
        # block 13
        if b(0x6161) == 0 and b(0x61A8) == 1 and r10 == 0 and b(0x6162) != 1 and b(0x6163) != 1:
            r5 = 1
            sp4 = S if b(0x6164) == 1 else fr14
            path.append('61fall')
        # block 14
        if not (b(0x61AD) == 1 and r10 == 1):
            if b(0x6162) == 1:
                sp0 = sp4 = clamp(S, LO, HI)
                r5 = 1
                path.append('62')
            if b(0x6163) == 1:
                sp0 = sp4 = clamp(HI, LO, HI)
                r5 = 1
                path.append('63')
    # block 15
    if (not inhibit) and r5 == 0 and b(0x6164) == 1 and r10 == 0:
        k = sx16(cw(0xC2208))
        if r12 != 0:
            c = sx16(cnt[0x6194])
            if c >= k:
                sp4 = fmax(sp0, sp28)
                cnt[0x6194] = 0
                path.append('64a')
            elif c < 0xFFFFFFFF:
                cnt[0x6194] = (cnt[0x6194] + 1) & 0xFFFF
            cnt[0x6192] = 0
        else:
            c = sx16(cnt[0x6192])
            if c >= k:
                sp4 = fmax(HI, sp28)
                cnt[0x6192] = 0
                path.append('64b')
            elif c < 0xFFFFFFFF:
                cnt[0x6192] = (cnt[0x6192] + 1) & 0xFFFF
            cnt[0x6194] = 0
    else:
        cnt[0x6192] = 0
        cnt[0x6194] = 0
    out['A'] = sp0
    out['B'] = clamp(sp4, 0.0, cf(0xC2390))
    out.update(cnt)
    for p, src in AF_PREV.items():
        out[p] = b(src)
    return out, path


def af_case(rnd):
    st = {}
    for k in AF_BYTES:
        r = rnd.random()
        st[k] = 0 if r < 0.72 else (1 if r < 0.96 else rnd.choice([2, 0x80, 0xFF]))
    st[0x6155] = rnd.choice([1, 1, 1, 1, 1, 1, 0, 2])
    st[0x6166] = rnd.choice([0] * 12 + [1, 2])
    for k in AF_CNT:
        st[k] = rnd.choice([0, 0, 1, 2, 13, 14, 15, 16, 17, 300, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF])
    st[0x5FFC] = qf(rnd.choice([0.0, 20.0, 36.9, 37.0, 40.0, 42.4, 47.5, 60.0, 80.0, 99.6, 120.0, 143.9, 144.0, 150.0,
                                200.0, rnd.uniform(0, 256)]))
    st['A'] = qf(rnd.choice([0.0, 37.0, 42.0, 45.0, 47.3, 80.0, 100.0, 144.0, rnd.uniform(0, 160)]))
    st['B'] = qf(rnd.choice([0.0, 37.0, 44.0, 80.0, 100.0, 144.0, 229.0, 230.0, rnd.uniform(0, 240)]))
    st[0x6134], st[0x6138] = cf(0xC2350), cf(0xC2358)
    st[0x6140], st[0x6144] = cf(0xC2380), cf(0xC2384)
    if rnd.random() < 0.08:                 # other bounds / steps, to show they are read and not constants
        st[0x6134], st[0x6138] = qf(rnd.uniform(20, 60)), qf(rnd.uniform(100, 200))
        st[0x6140], st[0x6144] = qf(rnd.uniform(0.5, 6)), qf(rnd.uniform(0.5, 6))
    return st


def run_AF24(st, entry=0x01AF24):
    e = new_emu()
    for k in AF_BYTES:
        e.ram_u8(A(k), st[k])
    for k in AF_CNT:
        e.ram_u16(A(k), st[k])
    for k in AF_FLT:
        e.ram_f32(A(k), st[k])
    put_rec(e, 0xFFFF20CC, st['A'])
    put_rec(e, 0xFFFF20C4, st['B'])
    for k in AF_OUT_F:
        e.ram_f32(A(k), -777.0)
    e.call(entry)
    COV.setdefault(0x01AF24, set()).update(e.executed)
    assert e.gbr == 0 and e.R[15] == E.STACK_TOP
    return e


AF_ALLOWED = (set(range(0xFFFF20C4, 0xFFFF20D4)) | set(range(A(0x6130), A(0x6134))) | set(range(A(0x6174), A(0x617C)))
              | set(range(A(0x618A), A(0x6196))) | set(range(A(0x61A6), A(0x61AB))) | {A(0x61AD)})


def check_AF24(st):
    out, path = model_AF24(st)
    e = run_AF24(st)
    assert not e.uninit_reads, [hex(x) for x in e.uninit_reads]
    assert set(e.writes) <= AF_ALLOWED, [hex(x) for x in set(e.writes) - AF_ALLOWED]
    for rec, key in ((0xFFFF20CC, 'A'), (0xFFFF20C4, 'B')):
        v = ram_f(e, rec)
        assert close(v, out[key]), (key, v, out[key], path, st)
        c = ck16(ram_b(e, rec, 4))
        assert ram_b(e, rec + 4, 2) == c and ram_b(e, rec + 6, 2) == c
        assert set(range(rec, rec + 8)) <= set(e.writes)
    for k in AF_CNT:
        assert ram_b(e, A(k), 2) == out[k], (hex(k), ram_b(e, A(k), 2), out[k], path, st)
    for k in AF_PREV:
        assert ram_b(e, A(k)) == out[k] and A(k) in e.writes, hex(k)
    for k in AF_OUT_F:
        if k in out:
            assert close(ram_f(e, A(k)), out[k]) and A(k) in e.writes, (hex(k), path)
        else:
            assert A(k) not in e.writes, (hex(k), path)
    return out, path, e


def base_AF(**kw):
    st = {k: 0 for k in AF_BYTES}
    st.update({k: 0 for k in AF_CNT})
    st[0x6155] = 1
    st[0x5FFC] = 100.0
    st['A'] = 100.0
    st['B'] = 100.0
    st[0x6134], st[0x6138] = cf(0xC2350), cf(0xC2358)
    st[0x6140], st[0x6144] = cf(0xC2380), cf(0xC2384)
    for k, v in kw.items():
        st[int(k[1:], 16) if k[0] == 'c' else k] = v
    return st


def test_AF24():
    print('== 0x01AF24: records 20CC (A) and 20C4 (B) ==')
    seen = {}
    n = 0
    for _ in range(9000):
        st = af_case(RNG)
        out, path, e = check_AF24(st)
        for p in path:
            seen[p] = seen.get(p, 0) + 1
        n += 1
    for _ in range(600):                    # quiet passes: only byte [6164] and the two late counters vary
        st = base_AF(c6164=RNG.choice([1, 1, 1, 0, 2]), c5F00=RNG.choice([0, 1, 2]), c5F46=RNG.choice([0, 0, 0, 1]),
                     c6192=RNG.choice([0, 1, 2, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF]),
                     c6194=RNG.choice([0, 1, 2, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF]),
                     A=qf(RNG.uniform(30, 150)), B=qf(RNG.uniform(0, 240)))
        out, path, e = check_AF24(st)
        for p in path:
            seen[p] = seen.get(p, 0) + 1
        n += 1
    print('  %d random cases: A, B, six counters, six previous-state bytes and [6130] [6174] [6178] equal the model;'
          % n)
    print('  no store outside records 20C4 / 20CC, [6130], [6174], [6178], [618A]..[6194], [61A6]..[61AA], [61AD]')
    print('  model branches taken: ' + ' '.join('%s=%d' % kv for kv in sorted(seen.items())))
    need = {'clrA', 'clrB', 'set', 'setq', '58fall', '58fall+', '58rise', '58ovr', '58step', '69fall', '69rise',
            '69step', 'down', 'up', '5Frise', '5Fstep', '60', '6E', '61rise', '61chg', '61step', '46chg', '61fall',
            '62', '63', '64a', '64b'}
    assert need <= set(seen), need - set(seen)

    def show(title, st, wantA=None, wantB=None):
        out, path, e = check_AF24(st)
        if wantA is not None:
            assert close(out['A'], wantA, 1e-4), (title, out['A'])
        if wantB is not None:
            assert close(out['B'], wantB, 1e-4), (title, out['B'])
        print('    %-62s A %-8.6g B %-8.6g' % (title, out['A'], out['B']))
        return out

    print('  directed cases (S = 100, A = B = 100, byte [6155] = 1, bounds 37 / 144 unless stated):')
    show('nothing set', base_AF(), 100, 100)
    show('byte [6166] = 1: A := 0 (B kept)', base_AF(c6166=1), 0, 100)
    show('byte [6155] = 0: B := 0 (A kept)', base_AF(c6155=0), 100, 0)
    show('byte [6156] = 1, S = 20: A = B = clamp(S, 37, 144)', base_AF(c6156=1, c5FFC=20.0), 37, 37)
    show('byte [6156] = 1, S = 200', base_AF(c6156=1, c5FFC=200.0), 144, 144)
    show('byte [615B] = 1, [5F00] = 0, S = 62.4: A = B = S', base_AF(c615B=1, c5FFC=qf(62.4)), 62.4, 62.4)
    show('byte [615B] = 1, [5F00] = 1, S = 62.4: A = B = 60 (multiple of 5)', base_AF(c615B=1, c5F00=1, c5FFC=qf(62.4)), 60, 60)
    show('byte [615A] = 1, [5F00] = 0: A = B = A - [6144] (1.6)', base_AF(c615A=1), 98.4, 98.4)
    show('byte [615C] = 1, [5F00] = 0: A = B = A + [6140] (1.6)', base_AF(c615C=1), 101.6, 101.6)
    show('byte [615A] = 1, [5F00] = 1, A = 100: next lower multiple of 5', base_AF(c615A=1, c5F00=1), 95, 95)
    show('byte [615A] = 1, [5F00] = 1, A = 98', base_AF(c615A=1, c5F00=1, A=98.0, B=98.0), 95, 95)
    show('byte [615C] = 1, [5F00] = 1, A = 98: next higher multiple of 5', base_AF(c615C=1, c5F00=1, A=98.0, B=98.0), 100, 100)
    show('byte [615C] = 1, [5F00] = 0, A = 143.5: clamped at [6138]', base_AF(c615C=1, A=143.5, B=143.5), 144, 144)
    show('byte [6158] 0 -> 1, S = 60, A = 100: B = S + rec AADB0(A - S, S)', base_AF(c6158=1, c5FFC=60.0), 100,
         60.0 + L2(0x0AADB0, 40.0, 60.0))
    show('byte [6158] held, counter [618E] = 15: B += rec AAC40(S) (0.3)', base_AF(c6158=1, c61A9=1, c618E=15), 100, 100.3)
    show('byte [6158] held, counter 14: B unchanged, counter + 1', base_AF(c6158=1, c61A9=1, c618E=14), 100, 100)
    show('byte [6158] 1 -> 0, [616B] = 0, B = 120: B := A', base_AF(c61A9=1, B=120.0), 100, 100)
    show('byte [6158] 1 -> 0, [616B] = 1, S = 110: A = B = S', base_AF(c61A9=1, c616B=1, c5FFC=110.0), 110, 110)
    show('byte [6169] 0 -> 1: B = S - 15', base_AF(c6169=1), 100, 85)
    show('byte [6169] held, counter [6190] = 15: B -= 0.241', base_AF(c6169=1, c61AA=1, c6190=15), 100, 99.759)
    show('byte [615F] 0 -> 1: B = S - rec AAC1C(S) (100), floor 0', base_AF(c615F=1), 100, 0)
    show('byte [615F] held, counter [618A] = 15: B -= 0.241', base_AF(c615F=1, c61A7=1, c618A=15), 100, 99.759)
    show('byte [6161] 0 -> 1, [5F46] = 0, S = 60: B = S + rec AAC28(S)', base_AF(c6161=1, c5FFC=60.0), 100,
         60.0 + L1(0x0AAC28, 60.0))
    show('byte [6161] held, counter [618C] = 15: B += rec AAC34(S) (0.3)', base_AF(c6161=1, c61A8=1, c618C=15), 100, 100.3)
    show('byte [6161] 1 -> 0, [6164] = 1, S = 113: B := S', base_AF(c61A8=1, c6164=1, c5FFC=113.0), 100, 113)
    show('byte [6161] 1 -> 0, [6164] = 0, B = 120: B := A', base_AF(c61A8=1, B=120.0), 100, 100)
    show('byte [6163] = 1: A = B = [6138]', base_AF(c6163=1), 144, 144)
    show('byte [6164] = 1 alone, [5F00] = 0, counter [6192] = 1: B = max([6138], B - 40)', base_AF(c6164=1, c6192=1), 100, 144)
    show('byte [6164] = 1 alone, [5F00] = 1, counter [6194] = 1, B = 200: B = max(A, B - 40)',
         base_AF(c6164=1, c5F00=1, c6194=1, B=200.0), 100, 160)
    show('B above 230 with nothing set: stored B = clamp(B, 0, 230)', base_AF(B=240.0), 100, 230)

    # NaN in A: the store is refused (0x0BDBCC), the record keeps its bytes
    st = base_AF()
    st['A'] = float('nan')
    e = run_AF24(st)
    assert ram_b(e, 0xFFFF20CC, 4) == f2b(float('nan')) and not (set(range(0xFFFF20CC, 0xFFFF20D4)) & set(e.writes))
    print('    A = NaN: no store to record 20CC (0x0BDBCC refuses a NaN)')

    # entered through the runner's tail branch: same result
    st = base_AF(c615C=1)
    e = new_emu()
    for t in RUNNER_CALLS[:-1]:
        e.stub(t)
    for k in AF_BYTES:
        e.ram_u8(A(k), st[k])
    for k in AF_CNT:
        e.ram_u16(A(k), st[k])
    for k in AF_FLT:
        e.ram_f32(A(k), st[k])
    put_rec(e, 0xFFFF20CC, st['A'])
    put_rec(e, 0xFFFF20C4, st['B'])
    assert e.call(0x01A0E0) == 'return' and e.R[15] == E.STACK_TOP
    assert close(ram_f(e, 0xFFFF20CC), 101.6, 1e-4) and close(ram_f(e, 0xFFFF20C4), 101.6, 1e-4)
    print('  through 0x01A0E0 (19 callees stubbed): same stores, returns to the caller of 0x01A0E0')

    # sequences: a held byte [6158] steps B by 0.3 every 16th pass
    st = base_AF(c6158=1, c5FFC=100.0)
    hist = []
    for i in range(70):
        out, path, e = check_AF24(st)
        hist.append(out['B'])
        st = dict(st)
        st['A'], st['B'] = out['A'], out['B']
        for k in AF_CNT:
            st[k] = out[k]
        for k in AF_PREV:
            st[k] = out[k]
    steps = [i for i in range(1, 70) if hist[i] != hist[i - 1]]
    assert steps == [16, 32, 48, 64], steps
    assert close(hist[0], 100.0 + L2(0x0AADB0, 0.0, 100.0)) and close(hist[64], hist[0] + 4 * 0.3, 1e-4)
    print('  byte [6158] held 70 passes from S = A = 100: pass 0 B = %g, then +0.3 at passes %s (every %d passes: the'
          % (hist[0], steps, steps[1] - steps[0]))
    print('  counter counts 0..15 and the step is taken on the pass that finds it at %d)' % cw(0xC2202))


# ======================================================================================================
# 0x01912E
# ======================================================================================================
G1 = [0x019566, 0x019460, 0x0196E6, 0x019720, 0x01991A, 0x019D28]
G2 = [0x01962C, 0x019D3E]
P_F = [0x61B0, 0x6898, 0x620C, 0x6624, 0x8434, 0x64A8, 0x85DC, 0x6064, 0x6088, 0x6080, 0x5FFC, 0x20CC, 0x6100, 0x60C0]
P_W = [0x6114, 0x6116, 0x611A, 0x611C, 0x611E, 0x6122, 0x6124]
P_B = [0x6155, 0x7C9D, 0x6129]
P_OUT_B = [0x6126, 0x6127, 0x6128, 0x6129]
P_ALLOWED = (set(range(A(0x6100), A(0x6104))) | set(range(A(0x60BC), A(0x60C0))) | set(range(A(0x6114), A(0x6118)))
             | set(range(A(0x611A), A(0x6120))) | set(range(A(0x6122), A(0x612A))))


def model_912E(st, mode=None):
    mode = cb(0xC21AE) if mode is None else mode
    o = {}
    T, S, Aset, U = st[0x61B0], st[0x5FFC], st[0x20CC], st[0x6080]
    D = abs(fsub(T, st[0x6100]))
    o[0x611A] = sat16(st[0x611A]) if cf(0xC226C) > D else 0
    o[0x611C] = sat16(st[0x611C]) if cf(0xC22B4) > D else 0
    if (window_out(st[0x6088], 0.0, st[0x60C0]) == 0 and U > cf(0xC22F0) and not (Aset > S)
            and (st[0x7C9D] & 0xFF) == 1):
        o[0x611E] = sat16(st[0x611E])
        o[0x6128] = 1
    else:
        o[0x611E] = 0
        o[0x6128] = 0
    if L1(0x0AAB40, st[0x6624]) > fsub(st[0x6898], st[0x620C]):
        o[0x6126] = 1 if sx16(st[0x6122]) >= sx16(cw(0xC21E2)) else 0
        o[0x6122] = sat16(st[0x6122])
    else:
        o[0x6126] = 0
        o[0x6122] = 0
    if cf(0xC22D0) > D:
        o[0x6127] = 1 if sx16(st[0x6124]) >= sx16(cw(0xC21E4)) else 0
        o[0x6124] = sat16(st[0x6124])
    else:
        o[0x6127] = 0
        o[0x6124] = 0
    o[0x6100] = T
    if s8(mode) == 1:
        o[0x60BC] = st[0x64A8]
    elif s8(mode) == 2:
        o[0x60BC] = safe_div(safe_div(fmul(st[0x85DC], st[0x6064]), b2f(0x44330CCC)), b2f(0x411CCCCC))
    else:
        o[0x60BC] = st[0x8434]
    edge = (st[0x6155] & 0xFF) == 1 and (st[0x6129] & 0xFF) == 0
    calls = []
    c = st[0x6114]
    if edge or c == 0:
        calls += G1
        c = cw(0xC21DA)
    if c > 0:
        c -= 1
    o[0x6114] = c
    c = st[0x6116]
    if edge or c == 0:
        calls += G2
        c = cw(0xC21DE)
    if c > 0:
        c -= 1
    o[0x6116] = c
    o[0x6129] = st[0x6155] & 0xFF
    return o, calls


def p_case(rnd):
    st = {}
    st[0x61B0] = qf(rnd.choice([100.0, 100.0, 60.0, rnd.uniform(30, 150)]))
    st[0x6100] = qf(st[0x61B0] + rnd.choice([0.0, 0.0, 0.04, -0.04, 0.05, 0.0500001, 0.06, 0.3, 0.49, 0.5, 0.51, -0.7, 3.0]))
    st[0x6898] = qf(rnd.choice([760.0, 700.0, 600.0]))
    st[0x620C] = qf(st[0x6898] - rnd.choice([400.0, 80.0, 50.5, 50.0008, 50.0, 49.9, 10.0, -100.0]))
    st[0x6624] = qf(rnd.uniform(500, 7000))
    st[0x8434], st[0x64A8] = qf(rnd.uniform(0, 300)), qf(rnd.uniform(0, 300))
    st[0x85DC] = qf(rnd.uniform(0, 400))
    st[0x6064] = qf(rnd.choice([1500.0, 3000.0, 0.0, rnd.uniform(1500, 8000)]))
    st[0x6088] = qf(rnd.choice([0.0, 0.5, -0.5, 1.0, 50.0, 320.0]))
    st[0x60C0] = qf(rnd.choice([0.0, 0.5, 1.0, 400.0]))
    st[0x6080] = qf(rnd.choice([0.0, 100.0, 320.0, 320.5, 400.0]))
    st[0x5FFC] = qf(rnd.choice([99.0, 100.0, 101.0]))
    st[0x20CC] = qf(rnd.choice([99.0, 100.0, 101.0]))
    for k in P_W:
        st[k] = rnd.choice([0, 0, 1, 2, 15, 16, 124, 125, 374, 375, 376, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF])
    st[0x6155] = rnd.choice([0, 1, 1, 2])
    st[0x6129] = rnd.choice([0, 1, 1, 2])
    st[0x7C9D] = rnd.choice([0, 1, 1, 2])
    return st


def run_912E(st, rom=ROM, stub=True):
    e = new_emu(rom)
    for k in P_F:
        e.ram_f32(A(k) if k != 0x20CC else 0xFFFF20CC, st[k])
    for k in P_W:
        e.ram_u16(A(k), st[k])
    for k in P_B:
        e.ram_u8(A(k), st[k])
    log = []
    if stub:
        for t in G1 + G2:
            e.stub(t, fn=(lambda em, t=t: log.append(t)))
    e.call(0x01912E)
    COV.setdefault(0x01912E, set()).update(e.executed)
    assert e.gbr == 0 and e.R[15] == E.STACK_TOP
    return e, log


def check_912E(st, rom=ROM, mode=None):
    o, calls = model_912E(st, mode)
    e, log = run_912E(st, rom)
    assert not e.uninit_reads, [hex(x) for x in e.uninit_reads]
    assert log == calls, ([hex(x) for x in log], [hex(x) for x in calls])
    assert set(e.writes) <= P_ALLOWED, [hex(x) for x in set(e.writes) - P_ALLOWED]
    for k in (0x6100, 0x60BC):
        assert close(ram_f(e, A(k)), o[k]) and A(k) in e.writes, (hex(k), ram_f(e, A(k)), o[k])
    for k in P_W:
        assert ram_b(e, A(k), 2) == o[k], (hex(k), ram_b(e, A(k), 2), o[k], st)
    for k in P_OUT_B:
        assert ram_b(e, A(k)) == o[k] and A(k) in e.writes, (hex(k), ram_b(e, A(k)), o[k], st)
    return o, calls


def base_P(**kw):
    st = {k: 0.0 for k in P_F}
    st.update({k: 0 for k in P_W})
    st.update({0x6155: 1, 0x6129: 1, 0x7C9D: 0})
    st.update({0x61B0: 100.0, 0x6100: 100.0, 0x6898: 760.0, 0x620C: 400.0, 0x6624: 3000.0, 0x85DC: 150.0,
               0x6064: 3000.0, 0x5FFC: 100.0, 0x20CC: 100.0, 0x60C0: 1.0})
    for k, v in kw.items():
        st[int(k[1:], 16)] = v
    return st


def test_912E():
    print('== 0x01912E: counters, flags [6126] [6127] [6128], [60BC], the two groups ==')
    n = 0
    f = {0x6126: 0, 0x6127: 0, 0x6128: 0}
    for _ in range(5000):
        st = p_case(RNG)
        o, calls = check_912E(st)
        for k in f:
            f[k] += o[k]
        n += 1
    print('  %d random cases equal the model on [6100] [60BC], seven counters, bytes [6126]..[6129] and the list of'
          ' callees entered' % n)
    print('  flags set in those cases: [6126] %d, [6127] %d, [6128] %d' % (f[0x6126], f[0x6127], f[0x6128]))
    assert all(v > 20 for v in f.values())
    # [60BC] by the selector byte 0xC21AE (patched copies; the shipped value is 2)
    for mode in (0, 1, 2, 3, 0xFF):
        img = bytearray(ROM)
        img[0xC21AE] = mode
        for _ in range(40):
            check_912E(p_case(RNG), bytes(img), mode)
    st = base_P()
    o, _ = check_912E(st)
    assert close(o[0x60BC], 150.0 * 3000.0 / 716.2 / 9.8, 1e-5)
    print('  [60BC] = [85DC] * [6064] / 716.2 / 9.8 with byte 0xC21AE = 2 (shipped): 150 * 3000 -> %.4f;' % o[0x60BC])
    print('  on patched copies: byte 1 -> [64A8], byte 0 / 3 / 0xFF -> [8434] (200 cases)')
    # [6126]: 375 consecutive passes with rec AAB40([6624]) > [6898] - [620C]
    st = base_P(c620C=730.0)
    first = None
    for i in range(380):
        o, _ = check_912E(st)
        if o[0x6126] and first is None:
            first = i
        st = dict(st)
        for k in P_W:
            st[k] = o[k]
        st[0x6129] = o[0x6129]
    assert first == cw(0xC21E2), first
    st[0x620C] = 700.0
    o, _ = check_912E(st)
    assert o[0x6126] == 0 and o[0x6122] == 0
    print('  [6898] - [620C] = 30 (< rec 0x0AAB40 = %.4f): byte [6126] first 1 on pass %d (0-based), i.e. after %d'
          % (L1(0x0AAB40, 3000.0), first, first))
    print('  full passes; one pass with the difference at 60 clears flag and counter')
    # [6127]: 375 passes with |T - T_prev| < 0.5 ; [611A] / [611C] count passes with |dT| < 0.05
    st = base_P()
    first = None
    for i in range(380):
        o, _ = check_912E(st)
        if o[0x6127] and first is None:
            first = i
        st = dict(st)
        for k in P_W:
            st[k] = o[k]
    assert first == cw(0xC21E4) and o[0x611A] == 380 and o[0x611C] == 380
    st[0x6100] = 100.3
    o, _ = check_912E(st)
    assert o[0x611A] == 0 and o[0x611C] == 0 and o[0x6127] == 1
    st[0x6100] = 100.6
    o, _ = check_912E(st)
    assert o[0x6127] == 0 and o[0x6124] == 0
    print('  T steady: byte [6127] first 1 on pass %d; |T - [6100]| = 0.3 zeroes [611A] and [611C] (limit %g) but not'
          % (first, cf(0xC226C)))
    print('  [6127] (limit %g); 0.6 clears [6127]' % cf(0xC22D0))
    # [6128] needs [6080] > 320 strictly
    o, _ = check_912E(base_P(c6080=320.0, c7C9D=1))
    assert o[0x6128] == 0
    o, _ = check_912E(base_P(c6080=qf(320.001), c7C9D=1))
    assert o[0x6128] == 1 and o[0x611E] == 1
    o, _ = check_912E(base_P(c6080=qf(320.001), c7C9D=1, c20CC=100.5))
    assert o[0x6128] == 0
    o, _ = check_912E(base_P(c6080=qf(320.001), c7C9D=1, c6088=1.5))
    assert o[0x6128] == 0
    print('  byte [6128] = 1 needs [6080] > %g strictly (320.0 -> 0, 320.001 -> 1), |[6088]| <= [60C0], not A > S, and'
          % cf(0xC22F0))
    print('  byte [7C9D] == 1')
    # the schedule
    st = base_P(c6155=0, c6129=0)
    runs = []
    for i in range(70):
        if i == 40:
            st[0x6155] = 1
        o, calls = check_912E(st)
        if calls:
            runs.append((i, len(calls)))
        st = dict(st)
        for k in P_W:
            st[k] = o[k]
        st[0x6129] = o[0x6129]
    assert runs == [(0, 8), (16, 8), (32, 8), (40, 8), (56, 8)], runs
    print('  schedule from counters 0: both groups on passes 0, 16, 32; byte [6155] 0 -> 1 on pass 40 runs both at once')
    print('  and restarts the count (next run pass 56).  Period = word 0xC21DA / 0xC21DE = %d / %d passes'
          % (cw(0xC21DA), cw(0xC21DE)))


# ======================================================================================================
# 0x01991A
# ======================================================================================================
Q_F = [0x5FFC, 0x61B0, 0x6054, 0x6060, 0x620C, 0x6088, 0x20CC, 0x6094, 0x6098, 0x60BC, 0x60C0, 0x6104]
Q_B = [0x6155, 0x6154, 0x65C5, 0x5E93, 0x5E92, 0x5FC0, 0x6126, 0x6127, 0x6128, 0x6129]
Q_W = [0x611C, 0x611E]
Q_OUT_F = [0x60F4, 0x6110, 0x60E0, 0x60E4, 0x60E8, 0x60EC, 0x60A4, 0x6104]
Q_ALLOWED = (set(range(A(0x6078), A(0x6088))) | {A(0x60B8)}
             | set().union(*[set(range(A(k), A(k) + 4)) for k in Q_OUT_F]))
EPS = b2f(0x39800000)


def model_991A(st, cal=None):
    """st['G'], st['U']: float fields of records 6078 / 6080; st['Gok'], st['Uok']: check words good.
    cal: {address: value} overrides for patched images."""
    cal = cal or {}
    F = lambda a: cal.get(a, cf(a))            # noqa: E731
    W = lambda a: cal.get(a, cw(a))            # noqa: E731
    Bc = lambda a: cal.get(a, cb(a))           # noqa: E731
    b = lambda k: st[k] & 0xFF                 # noqa: E731
    o = {}
    path = []
    G = st['G'] if st['Gok'] else 1.0
    U = st['U'] if st['Uok'] else 0.0
    S, T, a, e60, P, x88 = st[0x5FFC], st[0x61B0], st[0x6054], st[0x6060], st[0x620C], st[0x6088]
    run = 1 if b(0x65C5) == 1 else 0
    raw = o[0x60F4] = L2(0x0AAD78, a, e60)
    L68 = o[0x6110] = L1(0x0AAB68, S)
    sp32 = fadd(st[0x6094], L68)
    L7C = o[0x60E0] = L1(0x0AAB7C, e60)
    Er = fsub(T, S)
    g = b(0x5FC0)
    idx = 6 if g >= 6 else (g if g > 1 else 1)
    kg = o[0x60E4] = cal.get(0xC26AC + 4 * (idx - 1), cf(0xC26AC + 4 * (idx - 1)))
    L90 = o[0x60E8] = L1(0x0AAB90, S)
    LA4 = o[0x60EC] = L1(0x0AABA4, P)
    act = b(0x6155)
    if act == 0 or b(0x6154) == 1:
        tgt = Gn = 1.0
        path.append('g-off')
    else:
        unity = False
        if not (st[0x611C] >= W(0xC21E0)):
            unity = True
            path.append('g-settle')
        elif s8(Bc(0xC21AF)) == 1 and run == 0 and b(0x5E93) > b(0x5E92):
            unity = True
            path.append('g-5E93')
        else:
            if F(0xC22B8) > -Er:
                chk = True
            elif F(0xC22BC) > a:
                chk = True
            else:
                chk = False
            if chk:
                if F(0xC22C0) > Er:
                    unity = True
                elif not (F(0xC22C4) > a):
                    unity = True
            path.append('g-unity' if unity else 'g-table')
        if unity:
            tgt = 1.0
            Gn = lag(1.0, G, F(0xC22CC), EPS)
        else:
            tgt = raw
            Gn = lag(raw, G, F(0xC22C8), EPS)
    o[0x60A4] = tgt
    o['G'] = Gn
    Lim = L1(0x0AAB54, S)
    sat = 0
    if (act == 1 and (run == 1 or s8(Bc(0xC21B0)) == 0) and b(0x6126) == 1 and b(0x6127) == 1
            and not (F(0xC22D4) > Er) and not (Lim > x88)):
        sat = 1
    o[0x60B8] = sat
    dT = abs(fsub(T, st[0x6104]))
    dAT = abs(fsub(st[0x20CC], T))
    if act != 1:
        Un = 0.0
        path.append('u-off')
    else:
        Un = U
        clampit = True
        K = fmul(fmul(L7C, kg), L90)
        if b(0x6129) == 0:
            if st[0x60BC] > sp32:
                Un = fadd(fadd(fmac(st[0x6094], K, LA4), st[0x6098]), L68)
                path.append('u-init-cap')
            else:
                Un = fadd(fmac(st[0x60BC], K, LA4), st[0x6098])
                path.append('u-init')
        else:
            hold = None
            if not (F(0xC22E0) > Er) and (F(0xC22E4) > Er):
                hold = 'u-band'
            elif (S > T and window_out(x88, 0.0, st[0x60C0]) == 0 and (F(0xC22E8) > dT)
                    and not (F(0xC22EC) > dAT)):
                hold = 'u-coast'
            elif sat == 1:
                hold = 'u-sat'
            elif b(0x6128) == 1 and st[0x611E] >= W(0xC21E6):
                Un = 0.0
                clampit = False
                path.append('u-zero')
            elif b(0x6154) != 0:
                hold = 'u-ovr'
            elif F(0xC22D8) > x88:
                hold = 'u-lo'
            elif not (F(0xC22DC) > x88):
                hold = 'u-hi'
            else:
                Un = fadd(fmac(U, fmul(K, LA4), Gn), st[0x6098])
                path.append('u-int')
            if hold:
                path.append(hold)
        if clampit:
            Un = clamp(Un, F(0xC22F4), F(0xC22F8))
    o['U'] = Un
    o[0x6104] = T
    return o, path


def q_case(rnd):
    st = {}
    st[0x5FFC] = qf(rnd.choice([100.0, 60.0, 37.0, rnd.uniform(10, 200)]))
    st[0x61B0] = qf(st[0x5FFC] + rnd.choice([0.0, 0.0, 0.3, 0.49, 0.5, 0.6, 2.0, -0.2, -1.0, -4.0, rnd.uniform(-6, 6)]))
    st[0x6054] = qf(rnd.choice([0.0, -0.31, -0.3, -0.29, 0.09, 0.1, 0.11, rnd.uniform(-1.2, 1.2)]))
    st[0x6060] = qf(rnd.choice([0.0, st[0x5FFC] - st[0x61B0], rnd.uniform(-6, 3)]))
    st[0x620C] = qf(rnd.uniform(50, 900))
    st[0x6088] = qf(rnd.choice([-1.0, 0.0, 0.5, 100.0, 319.9, 320.0, 321.0, rnd.uniform(0, 320)]))
    st[0x20CC] = qf(st[0x61B0] + rnd.choice([0.0, 0.04, 0.05, 0.06, 3.0, -3.0]))
    st[0x6094] = qf(rnd.uniform(0, 60))
    st[0x6098] = qf(rnd.choice([0.0, 0.0, rnd.uniform(-1, 1)]))
    st[0x60BC] = qf(rnd.uniform(0, 120))
    st[0x60C0] = qf(rnd.choice([0.0, 1.0, 400.0]))
    st[0x6104] = qf(st[0x61B0] + rnd.choice([0.0, 0.0, 0.1, -0.1]))
    st[0x6155] = rnd.choice([1, 1, 1, 1, 1, 0, 2])
    st[0x6154] = rnd.choice([0, 0, 0, 0, 1, 2])
    st[0x65C5] = rnd.choice([1, 1, 1, 0, 2])
    st[0x5E93], st[0x5E92] = rnd.choice([0, 1, 5, 200]), rnd.choice([0, 1, 5, 200])
    st[0x5FC0] = rnd.choice([0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0xFF])
    st[0x6126], st[0x6127] = rnd.choice([0, 1, 1, 2]), rnd.choice([0, 1, 1, 2])
    st[0x6128] = rnd.choice([0, 0, 1, 2])
    st[0x6129] = rnd.choice([1, 1, 1, 1, 0, 2])
    st[0x611C] = rnd.choice([0, 374, 375, 376, 5000, 0xFFFF])
    st[0x611E] = rnd.choice([0, 124, 125, 126, 0xFFFF])
    st['G'] = qf(rnd.choice([1.0, 1.0, 0.999466, rnd.uniform(0.5, 50)]))
    st['U'] = qf(rnd.choice([0.0, 50.0, 319.9, 320.0, rnd.uniform(0, 320)]))
    st['Gok'] = rnd.random() > 0.05
    st['Uok'] = rnd.random() > 0.05
    return st


def run_991A(st, rom=ROM):
    e = new_emu(rom)
    for k in Q_F:
        e.ram_f32(A(k) if k != 0x20CC else 0xFFFF20CC, st[k])
    for k in Q_B:
        e.ram_u8(A(k), st[k])
    for k in Q_W:
        e.ram_u16(A(k), st[k])
    for k in (0x60E0, 0x60E4, 0x60E8, 0x60EC, 0x60F4, 0x6110, 0x60A4):
        e.ram_f32(A(k), -555.0)
    e.ram_u8(A(0x60B8), 0x77)
    put_rec(e, A(0x6078), st['G'], st['Gok'])
    put_rec(e, A(0x6080), st['U'], st['Uok'])
    e.call(0x01991A)
    COV.setdefault(0x01991A, set()).update(e.executed)
    assert e.gbr == 0 and e.R[15] == E.STACK_TOP
    return e


def check_991A(st, rom=ROM, cal=None):
    o, path = model_991A(st, cal)
    e = run_991A(st, rom)
    assert not e.uninit_reads, [hex(x) for x in e.uninit_reads]
    assert set(e.writes) <= Q_ALLOWED, [hex(x) for x in set(e.writes) - Q_ALLOWED]
    for k in Q_OUT_F:
        assert close(ram_f(e, A(k)), o[k]) and A(k) in e.writes, (hex(k), ram_f(e, A(k)), o[k], path, st)
    assert ram_b(e, A(0x60B8)) == o[0x60B8] and A(0x60B8) in e.writes, (path, st)
    for rec, key in ((0x6078, 'G'), (0x6080, 'U')):
        v = ram_f(e, A(rec))
        assert close(v, o[key]), (key, v, o[key], path, st)
        c = ck16(ram_b(e, A(rec), 4))
        assert ram_b(e, A(rec) + 4, 2) == c and ram_b(e, A(rec) + 6, 2) == c
    return o, path, e


def base_Q(**kw):
    st = {k: 0.0 for k in Q_F}
    st.update({k: 0 for k in Q_B})
    st.update({0x611C: 400, 0x611E: 0})
    st.update({0x5FFC: 100.0, 0x61B0: 100.0, 0x620C: 400.0, 0x6088: 50.0, 0x20CC: 100.0, 0x6094: 20.0,
               0x60BC: 30.0, 0x60C0: 1.0, 0x6104: 100.0, 0x6155: 1, 0x6129: 1, 0x65C5: 1, 0x5FC0: 5,
               'G': 1.0, 'U': 50.0, 'Gok': True, 'Uok': True})
    for k, v in kw.items():
        st[int(k[1:], 16) if k[0] == 'c' else k] = v
    return st


def test_991A():
    print('== 0x01991A: record 6078 (G) and record 6080 (U) ==')
    seen = {}
    n = 0
    for _ in range(6000):
        st = q_case(RNG)
        o, path, e = check_991A(st)
        for p in path:
            seen[p] = seen.get(p, 0) + 1
        n += 1
    print('  %d random cases equal the model on G, U (with both check words), [60F4] [6110] [60E0] [60E4] [60E8] [60EC]'
          % n)
    print('  [60A4] [6104] and byte [60B8]; no store outside those and records 6078 / 6080')
    print('  model branches taken: ' + ' '.join('%s=%d' % kv for kv in sorted(seen.items())))
    assert {'g-off', 'g-settle', 'g-unity', 'g-table', 'u-off', 'u-init', 'u-init-cap', 'u-sat', 'u-zero', 'u-ovr',
            'u-lo', 'u-hi', 'u-int'} <= set(seen), seen
    assert 'u-band' not in seen and 'u-coast' not in seen and 'g-5E93' not in seen
    print('  NOT reachable with the shipped scalars (0 of %d): the E band hold (0xC22E0 = 0xC22E4 = 0), the S > T hold'
          % n)
    print('  (0xC22E8 = 0 can never exceed an absolute value), the [5E93] > [5E92] gate (byte 0xC21AF = 0)')
    # the same three on patched copies
    img = bytearray(ROM)
    img[0xC22E0:0xC22E4] = struct.pack('>f', -0.5)
    img[0xC22E4:0xC22E8] = struct.pack('>f', 0.5)
    img[0xC22E8:0xC22EC] = struct.pack('>f', 0.2)
    img[0xC21AF] = 1
    img[0xC21B0] = 0
    for i in range(6):
        img[0xC26AC + 4 * i:0xC26B0 + 4 * i] = struct.pack('>f', 1.0 + 0.25 * i)
    cal = {0xC22E0: qf(-0.5), 0xC22E4: 0.5, 0xC22E8: qf(0.2), 0xC21AF: 1, 0xC21B0: 0}
    cal.update({0xC26AC + 4 * i: 1.0 + 0.25 * i for i in range(6)})
    seen2 = {}
    for _ in range(2500):
        st = q_case(RNG)
        o, path, e = check_991A(st, bytes(img), cal)
        for p in path:
            seen2[p] = seen2.get(p, 0) + 1
    assert {'u-band', 'u-coast', 'g-5E93'} <= set(seen2), seen2
    print('  patched copy (0xC22E0 = -0.5, 0xC22E4 = 0.5, 0xC22E8 = 0.2, bytes 0xC21AF = 1, 0xC21B0 = 0, six distinct'
          ' 0xC26AC factors):')
    print('  2500 cases equal the model; branches: ' + ' '.join('%s=%d' % kv for kv in sorted(seen2.items())))

    def show(title, st, wantU=None, wantG=None, wantsat=None):
        o, path, e = check_991A(st)
        if wantU is not None:
            assert close(o['U'], wantU, 1e-4), (title, o['U'], wantU)
        if wantG is not None:
            assert close(o['G'], wantG, 1e-4), (title, o['G'], wantG)
        if wantsat is not None:
            assert o[0x60B8] == wantsat, title
        print('    %-66s G %-9.6g U %-9.6g [60B8] %d  %s' % (title, o['G'], o['U'], o[0x60B8], '+'.join(path)))
        return o

    print('  directed cases (S = 100, T = 100, U = 50, G = 1, [6088] = 50, byte [6155] = [6129] = 1, [611C] = 400):')
    k0 = L1(0x0AAB7C, 0.0) * L1(0x0AAB90, 100.0) * L1(0x0AABA4, 400.0)
    show('E = 0, [6060] = 0: U += rec AAB7C(0) * 1 * rec AAB90(S) * rec AABA4 * G', base_Q(), 50.0 + k0, 1.0, 0)
    km = L1(0x0AAB7C, -1.0) * L1(0x0AAB90, 100.0)
    g1 = 1.0 + 0.125 * (L2(0x0AAD78, 0.0, -1.0) - 1.0)
    show('T = 101, [6060] = -1 (S - T): gain table, U rises', base_Q(c61B0=101.0, c6060=-1.0), 50.0 + km * g1, g1, 0)
    kp = L1(0x0AAB7C, 1.0) * L1(0x0AAB90, 100.0)
    g2 = 1.0 + 0.125 * (L2(0x0AAD78, 0.0, 1.0) - 1.0)
    show('T = 99, [6060] = +1: gain table, U falls', base_Q(c61B0=99.0, c6060=1.0), 50.0 + kp * g2, g2, 0)
    show('byte [6155] = 0: G = 1, U = 0', base_Q(c6155=0), 0.0, 1.0, 0)
    show('byte [6155] = 2: gain branch runs, U = 0', base_Q(c6155=2, c61B0=101.0, c6060=-1.0), 0.0, None, 0)
    show('byte [6154] = 1: G = 1, U held', base_Q(c6154=1, c61B0=101.0, c6060=-1.0, G=3.0), 50.0, 1.0, 0)
    show('[611C] = 374 (< 375): G -> 1 at 0.2 per call, U integrates', base_Q(c611C=374, G=3.0, c61B0=101.0, c6060=-1.0),
         50.0 + km * 2.6, 2.6, 0)
    show('[6088] = 320 (not < 0xC22DC): U held', base_Q(c6088=320.0, c61B0=101.0, c6060=-1.0), 50.0, None, 0)
    show('[6088] = -1 (< 0xC22D8): U held', base_Q(c6088=-1.0, c61B0=101.0, c6060=-1.0), 50.0, None, 0)
    show('[6126] = [6127] = 1, E = 0.5, [6088] = 320: byte [60B8] = 1, U held',
         base_Q(c6126=1, c6127=1, c61B0=100.5, c6060=-0.5, c6088=320.0), 50.0, None, 1)
    show('same with E = 0.49: [60B8] = 0', base_Q(c6126=1, c6127=1, c61B0=qf(100.49), c6060=-0.49, c6088=320.0),
         50.0, None, 0)
    show('same with byte [65C5] = 0 (byte 0xC21B0 = 1): [60B8] = 0',
         base_Q(c6126=1, c6127=1, c61B0=100.5, c6060=-0.5, c6088=320.0, c65C5=0), 50.0, None, 0)
    show('[6128] = 1 and [611E] = 125: U := 0', base_Q(c6128=1, c611E=125), 0.0, None, 0)
    show('[6128] = 1 and [611E] = 124: U integrates', base_Q(c6128=1, c611E=124), 50.0 + k0, None, 0)
    show('U = 319.99, T = 105, [6060] = -5: clamped at 0xC22F8', base_Q(U=qf(319.99), c61B0=105.0, c6060=-5.0), 320.0)
    show('U = 0.1, T = 95, [6060] = 5: clamped at 0xC22F4', base_Q(U=qf(0.1), c61B0=95.0, c6060=5.0), 0.0)
    l68 = L1(0x0AAB68, 100.0)
    show('byte [6129] = 0, [60BC] = 30 > [6094] + rec AAB68(S): U = [6094] + rec + K',
         base_Q(c6129=0, c6094=20.0, c60BC=30.0), 20.0 + l68 + k0)
    show('byte [6129] = 0, [60BC] = 12: U = [60BC] + K', base_Q(c6129=0, c6094=20.0, c60BC=12.0), 12.0 + k0)
    show('record 6080 check words bad: U read as 0', base_Q(Uok=False), 0.0 + k0)
    show('record 6078 check words bad: G read as 1', base_Q(Gok=False, G=7.0, c61B0=101.0, c6060=-1.0), None, g1)

    # the gain lag converges on the table value, and on 1.0
    st = base_Q(c61B0=102.0, c6060=-2.0, c6054=-0.5)
    tgt = L2(0x0AAD78, -0.5, -2.0)
    hit = None
    for i in range(200):
        o, path, e = check_991A(st)
        st = dict(st)
        st['G'] = o['G']
        if hit is None and o['G'] == tgt:
            hit = i
    assert path[0] == 'g-table' and o['G'] == tgt and hit is not None, (o['G'], tgt)
    assert hit == 82, hit
    print('  [6054] = -0.5, [6060] = -2 held, G from 1: G lands exactly on rec 0x0AAD78 = %g on call number %d'
          ' (0-based index %d; lag weight 0xC22C8 = %g per call, snap %g)' % (tgt, hit + 1, hit, cf(0xC22C8), EPS))
    # gain-branch truth table on E and [6054]
    print('  gain branch (table = lag toward rec 0x0AAD78, unity = lag toward 1.0), [611C] >= 375:')
    lo_a, hi_a = cf(0xC22BC), cf(0xC22C4)
    for Ev in (-1.0, 0.0, 1.0):
        row = []
        for av in (-0.5, b2f(f2b(lo_a) + 1), lo_a, 0.0, b2f(f2b(hi_a) - 1), hi_a, 0.5):
            o, path, e = check_991A(base_Q(c61B0=100.0 + Ev, c6054=qf(av)))
            row.append('%s' % ('T' if path[0] == 'g-table' else 'U'))
            want_table = (av < hi_a) if Ev > 0 else ((av >= lo_a) if Ev < 0 else True)
            assert (path[0] == 'g-table') == want_table, (Ev, av, path)
        print('    E = %+g: [6054] = -0.5, just below -0.3, -0.3, 0, just below 0.1, 0.1, 0.5 -> %s' % (Ev, ' '.join(row)))
    print('    i.e. E > 0: table while [6054] < 0xC22C4 (0.1); E < 0: table while [6054] >= 0xC22BC (-0.3); E == 0: table')


# ======================================================================================================
# the sequence the task runs, callees from ROM
# ======================================================================================================
def test_sequence():
    print('== 0x01912E with its callees from ROM: T above S, then below ==')
    e = new_emu()
    for a in range(0xFFFF4000, 0xFFFFBFA0, 4):
        e.ram_u32(a, 0)
    for a in range(0xFFFF2000, 0xFFFF4000, 4):
        e.ram_u32(a, 0)
    put_rec(e, 0xFFFF20CC, 100.0)
    put_rec(e, 0xFFFF20C4, 100.0)
    e.ram_u8(A(0x6155), 1)
    e.ram_u8(A(0x65C5), 1)
    e.ram_u8(A(0x5FC0), 5)
    for k, v in ((0x5FFC, 98.0), (0x61B0, 100.0), (0x6100, 100.0), (0x6104, 100.0), (0x6898, 760.0), (0x620C, 400.0),
                 (0x6624, 2500.0), (0x6064, 2500.0), (0x85DC, 60.0), (0x6060, -2.0), (0x6054, 0.0)):
        e.ram_f32(A(k), v)
    e.ram_u16(A(0x611C), 400)
    rows = []
    for i in range(16 * 30):
        if i == 16 * 15:
            e.ram_f32(A(0x5FFC), 102.0)
            e.ram_f32(A(0x6060), 2.0)
        e.writes.clear()
        e.call(0x01912E)
        if A(0x6080) in e.writes:
            rows.append((i, ram_f(e, A(0x6080)), ram_f(e, A(0x6078)), ram_f(e, A(0x609C))))
    us = [r[1] for r in rows]
    assert [r[0] for r in rows] == list(range(0, 480, 16)), [r[0] for r in rows]
    assert all(us[i + 1] > us[i] for i in range(1, 14)), us[:15]
    assert all(us[i + 1] < us[i] for i in range(16, 29)), us[15:]
    assert ram_b(e, A(0x6080) + 4, 2) == ck16(ram_b(e, A(0x6080), 4))
    print('  record 6080 is written on passes 0, 16, 32 ... only (30 writes in 480 passes)')
    print('  S = 98, T = 100, [6060] = -2 for 240 passes, then S = 102, [6060] = +2:')
    print('    pass   U (rec 6080)   G (rec 6078)   [609C]')
    for r in rows[:4] + rows[13:19] + rows[-2:]:
        print('    %4d   %-12.6g   %-12.6g   %.6g' % r)


# ======================================================================================================
# context: where the inputs S, [6054], [6060], [6064] and byte [6154] come from
# ======================================================================================================
def model_8DC0(st, f97a0):
    """One call of 0x018DC0 on a pass where its divider wraps.  Returns {cell: value}."""
    o = {}
    c = sat16(st[0x606A])
    if sx16(c) >= sx16(cw(0xC21C0)):
        c = 0
    o[0x606A] = c
    if c != 0:
        return o
    hist = [st[0x5FFC]] + list(st['hist'])                # hist[0] = [5FFC], hist[1..20] = [6000]..[604C]
    x = fsub(hist[0], st[0x61B0]) if (st[0x6155] & 0xFF) == 1 else 0.0
    o[0x6060] = clamp(x, -128.0, 128.0)
    o[0x6064] = clamp(lag(st[0x6624], st[0x6064], cf(0xC2260), b2f(0x3E480000)), cf(0xC2264), cf(0xC2268))
    for i in range(20, 0, -1):
        hist[i] = hist[i - 1]
    k = L2(0x0AADCC, hist[1], o[0x6060])
    src = 0.0
    if f97a0 == 0 and (st[0x5F58] & 0xFF) == 0 and (st[0x5F96] & 0xFF) == 1:
        if (st[0x5F00] & 0xFF) == 1:
            src = fmul(st[0x5FA0], cf(0xC2244 if (st[0x5F03] & 0xFF) == 1 else 0xC2240))
        else:
            src = st[0x5FA0]
        v = lag(src, hist[1], k, b2f(0x3B800000))
    else:
        v = cf(0xC223C)
    o[0x605C] = src
    hist[0] = o[0x5FFC] = fmin(v, 256.0)
    n = min(cb(0xC21AC), 20)
    if cf(0xC2248) > v or not (cf(0xC224C) > v):
        d = 0.0
    else:
        d = fsub(v, hist[n])
        if not (cf(0xC2250) > d) and (cf(0xC2254) > d):
            d = 0.0
    o[0x6050] = clamp(d, -128.0, 128.0)
    o[0x6054] = lag(o[0x6050], st[0x6054], cf(0xC2258), b2f(0x3B800000))
    o['hist'] = hist[1:]
    return o


def test_context():
    print('== context: the writers of S, [6054], [6060], [6064] (0x018DC0) and of byte [6154] (0x01A1B8) ==')
    n = fired = 0
    for _ in range(1500):
        st = {0x606A: RNG.choice([3, 3, 3, 0, 1, 2, 0xFFFF]), 0x6155: RNG.choice([1, 1, 0, 2]),
              0x5F58: RNG.choice([0, 0, 0, 1]), 0x5F96: RNG.choice([1, 1, 1, 0, 2]), 0x5F00: RNG.choice([0, 1, 2]),
              0x5F03: RNG.choice([0, 1]), 0x5FFC: qf(RNG.uniform(0, 250)), 0x61B0: qf(RNG.uniform(0, 250)),
              0x6624: qf(RNG.uniform(0, 9000)), 0x6064: qf(RNG.uniform(1500, 8000)),
              0x5FA0: qf(RNG.choice([RNG.uniform(0, 300), 29.9, 30.0, 264.9, 265.0])), 0x6054: qf(RNG.uniform(-2, 2))}
        base = st[0x5FFC]
        st['hist'] = [qf(base + RNG.uniform(-3, 3)) for _ in range(20)]
        f = RNG.choice([0, 0, 0, 1])
        e = new_emu()
        e.stub(0x0297A0, r0=f)
        for k in (0x6155, 0x5F58, 0x5F96, 0x5F00, 0x5F03):
            e.ram_u8(A(k), st[k])
        e.ram_u16(A(0x606A), st[0x606A])
        for k in (0x5FFC, 0x61B0, 0x6624, 0x6064, 0x5FA0, 0x6054):
            e.ram_f32(A(k), st[k])
        for i, v in enumerate(st['hist']):
            e.ram_f32(A(0x6000) + 4 * i, v)
        for k in (0x5FA4, 0x5FA8, 0x6050, 0x6058, 0x605C, 0x6060):
            e.ram_f32(A(k), 0.0)
        e.ram_u8(A(0x6068), 0)
        e.ram_u8(A(0x606C), 0)
        e.call(0x018DC0)
        o = model_8DC0(st, f)
        assert ram_b(e, A(0x606A), 2) == o[0x606A]
        if o[0x606A] != 0:
            assert set(e.writes) == {A(0x606A), A(0x606B)}
        else:
            fired += 1
            for k in (0x6060, 0x6064, 0x605C, 0x5FFC, 0x6050, 0x6054):
                assert close(ram_f(e, A(k)), o[k]), (hex(k), ram_f(e, A(k)), o[k], st)
            for i, v in enumerate(o['hist']):
                assert ram_f(e, A(0x6000) + 4 * i) == v, i
        n += 1
    assert cw(0xC21C0) == 4 and cb(0xC21AC) == 8 and cf(0xC223C) == 10.0
    print('  0x018DC0, %d calls (%d on a wrapping pass of its divider, word 0xC21C0 = %d):' % (n, fired, cw(0xC21C0)))
    print('    [6060] = clamp([5FFC] - [61B0], -128, 128) when byte [6155] == 1, else 0   (the OLD [5FFC])')
    print('    [6064] = clamp(lag([6624] -> [6064], weight %g), %g, %g)' % (cf(0xC2260), cf(0xC2264), cf(0xC2268)))
    print('    [5FFC] = min(256, lag([5FA0] (x %g when byte [5F00] == 1) -> old [5FFC], weight rec 0x0AADCC))'
          % cf(0xC2240))
    print('             or %g when 0x0297A0() != 0, byte [5F58] != 0 or byte [5F96] != 1' % cf(0xC223C))
    print('    [6054] = lag(d -> [6054], weight %g), d = new value - the value %d wraps earlier, 0 inside +-%g and'
          % (cf(0xC2258), cb(0xC21AC), cf(0xC2254)))
    print('             outside %g <= value < %g' % (cf(0xC2248), cf(0xC224C)))
    n = ones = 0
    for mode in (2, 1, 0):
        img = bytearray(ROM)
        img[0xC21AE] = mode
        for _ in range(250):
            e = new_emu(bytes(img))
            act = RNG.choice([1, 1, 1, 0, 2])
            v = {0x60A8: qf(RNG.uniform(0, 300)), 0x64A8: qf(RNG.uniform(0, 300)), 0x85DC: qf(RNG.uniform(0, 300)),
                 0x60AC: qf(RNG.uniform(0, 300))}
            c0 = RNG.choice([0, 1, 0xFFFE, 0xFFFF])
            for k, x in v.items():
                e.ram_f32(A(k), x)
            e.ram_u8(A(0x6155), act)
            e.ram_u16(A(0x6148), c0)
            e.call(0x01A1B8)
            hit = act == 1 and cw(0xC21EC) == 0 and ((v[0x85DC] > v[0x60AC]) if mode == 2 else (v[0x64A8] > v[0x60A8]))
            assert ram_b(e, A(0x6154)) == (1 if hit else 0), (mode, act, v)
            assert ram_b(e, A(0x6148), 2) == (sat16(c0) if hit else 0)
            ones += hit
            n += 1
    assert cw(0xC21EC) == 0
    print('  0x01A1B8, %d calls (%d with the flag set): byte [6154] = 1 when byte [6155] == 1 and [85DC] > [60AC]'
          % (n, ones))
    print('    (byte 0xC21AE = 2, word 0xC21EC = 0 as shipped; on patched copies with the byte 0 / 1: [64A8] > [60A8])')
    # 0x01B640: re-seed of records 20C4 / 20CC
    n = 0
    for okB in (True, False):
        for okA in (True, False):
            for act in (0, 1, 2):
                for sv in (60.0, 100.0, 130.0):
                    e = new_emu()
                    e.ram_u8(A(0x6155), act)
                    e.ram_f32(A(0x5FFC), sv)
                    put_rec(e, 0xFFFF20C4, 77.0, okB)
                    put_rec(e, 0xFFFF20CC, 88.0, okA)
                    e.call(0x01B640)
                    a, b = ram_f(e, 0xFFFF20CC), ram_f(e, 0xFFFF20C4)
                    if okA and okB:
                        assert (a, b) == (88.0, 77.0)
                    else:
                        want = fmin(sv, cf(0xC23A4)) if act == 1 else 0.0
                        assert (a, b) == (want, want), (okA, okB, act, sv, a, b)
                    n += 1
    print('  0x01B640, %d calls: records 20CC and 20C4 are left alone when both check; if either fails both become'
          % n)
    print('    min(S, %g) when byte [6155] == 1, else 0' % cf(0xC23A4))
    # 0x05E18A: the byte getter of A
    for v, want in ((0.0, 0), (99.4, 99), (99.5, 100), (144.0, 144), (254.6, 255), (300.0, 255), (-5.0, 0)):
        e = new_emu()
        put_rec(e, 0xFFFF20CC, v)
        e.call(0x05E18A)
        assert e.R[0] == want, (v, e.R[0])
    assert ROM[0x064664:0x064668] == bytes.fromhex('0005E18A')
    print('  0x05E18A (pointer at ROM 0x064664): r0 = clamp(trunc(A + 0.5), 0, 255), one count per unit of A')
    # 0x019D7A (not modelled): record 6088 follows [609C] in bounded steps, and is 0 while byte [6155] != 1
    for c6120 in (0, 0xFFFF):
        e = new_emu()
        e.ram_u8(A(0x6155), 1)
        e.ram_u16(A(0x6120), c6120)
        put_rec(e, A(0x6088), 10.0)
        seq = []
        for tgt, calls in ((60.0, 300), (20.0, 300)):
            e.ram_f32(A(0x609C), tgt)
            for _ in range(calls):
                e.writes.clear()
                e.call(0x019D7A)
                assert set(e.writes) <= set(range(A(0x6088), A(0x6090)))
                seq.append(ram_f(e, A(0x6088)))
        up, down = seq[:300], seq[300:]
        assert all(b >= a for a, b in zip(up, up[1:])) and up[-1] == 60.0 and max(up) == 60.0
        assert all(b <= a for a, b in zip(down, down[1:])) and down[-1] == 20.0 and min(down) == 20.0
        steps_up = sum(1 for a, b in zip([10.0] + up, up) if b != a)
        steps_dn = sum(1 for a, b in zip([60.0] + down, down) if b != a)
        assert ram_b(e, A(0x6088) + 4, 2) == ck16(ram_b(e, A(0x6088), 4))
        e.ram_u8(A(0x6155), 0)
        e.call(0x019D7A)
        assert ram_f(e, A(0x6088)) == 0.0
        print('  0x019D7A (word [6120] = 0x%04X): record 6088 from 10 reaches [609C] = 60 in %d calls and then 20 in %d,'
              ' monotonic, no overshoot; byte [6155] = 0 -> 0' % (c6120, steps_up, steps_dn))


# ======================================================================================================
# settle pass: the disputed claims and the items the reviewer found missing, each re-checked on the ROM
# ======================================================================================================
def sx8(v):
    v &= 0xFF
    return (v | 0xFFFFFF00) if v & 0x80 else v


def sat8(v):
    return min((v & 0xFF) + 1, 0xFF)


def put_rec2(e, addr, val, ok4=True, ok6=True):
    bits = f2b(val)
    e.ram_u32(addr, bits)
    c = ck16(bits)
    e.ram_u16(addr + 4, c if ok4 else (c ^ 0x5A5A))
    e.ram_u16(addr + 6, c if ok6 else (c ^ 0x5A5A))


R_F = [0x6624, 0x620C, 0x5FFC, 0x61B0, 0x6060, 0x60B0, 0x6070]
R_OUT = [0x60C4, 0x60F8, 0x60FC, 0x60CC, 0x60D0, 0x6090]


def model_962C(st):
    """0x01962C: the proportional term [6090]"""
    o = {}
    S, T = st[0x5FFC], st[0x61B0]
    o[0x60C4] = L1(0x0AAB18, st[0x6060])
    o[0x60F8] = L1(0x0AAAF0, S)
    o[0x60FC] = L1(0x0AAB04, S)
    o[0x60CC] = L1(0x0AAB2C, S)
    o[0x60D0] = L2(0x0AACEC, st[0x620C], st[0x6624])          # fr4 = [620C] -> +4 axis, fr5 = [6624] -> +8 axis
    Er = fsub(T, S)
    if (st[0x6155] & 0xFF) == 1 and (o[0x60F8] > Er or not (o[0x60FC] > Er)):
        v = fmul(fmul(fmul(fmul(o[0x60C4], st[0x60B0]), o[0x60CC]), o[0x60D0]), st[0x6070])
        o[0x6090] = clamp(v, cf(0xC228C), cf(0xC2290))
    else:
        o[0x6090] = 0.0
    return o


def run_962C(st):
    e = new_emu()
    for k in R_F:
        e.ram_f32(A(k), st[k])
    e.ram_u8(A(0x6155), st[0x6155])
    for k in R_OUT:
        e.ram_f32(A(k), -999.0)
    e.call(0x01962C)
    COV.setdefault(0x01962C, set()).update(e.executed)
    assert not e.uninit_reads and e.R[15] == E.STACK_TOP
    assert set(e.writes) == set().union(*[set(range(A(k), A(k) + 4)) for k in R_OUT])
    return {k: ram_f(e, A(k)) for k in R_OUT}


def base_R(**kw):
    st = {0x6624: 3000.0, 0x620C: 300.0, 0x5FFC: 98.0, 0x61B0: 100.0, 0x6060: -2.0, 0x60B0: 1.0, 0x6070: 1.0,
          0x6155: 1}
    for k, v in kw.items():
        st[int(k[1:], 16)] = v
    return st


def model_A50C(st, f97):
    """0x01A50C on one call; f97 = the result of 0x0297A0()"""
    o = {}
    c = sat16(st[0x6188])
    if sx16(c) >= sx16(cw(0xC21C0)):
        c = 0
    o[0x6188] = c
    if c != 0:
        return o
    S, prev = st[0x5FFC], st[0x612C]
    ok = (f97 & 0xFF) == 0
    d = abs(fsub(S, prev))
    if ok and (st[0x6165] & 0xFF) == 1 and not (cf(0xC234C) > d):
        o[0x6152] = sat8(st[0x6152])
    else:
        o[0x6152] = 0
    if sx8(o[0x6152]) > sx8(cb(0xC21B1)):
        o[0x6167] = 1
    dS = fsub(S, prev)
    if (ok and (st[0x6155] & 0xFF) == 1 and (st[0x6154] & 0xFF) == 0 and (st[0x6254] & 0xFF) == 0
            and not (cf(0xC2348) > st[0x620C]) and not (L1(0x0AABCC, S) > dS)):
        o[0x6153] = sat8(st[0x6153])
    else:
        o[0x6153] = 0
    o[0x616A] = 1 if sx8(o[0x6153]) > sx8(cb(0xC21B2)) else 0
    o[0x612C] = S
    return o


def run_A50C(st, f97):
    e = new_emu()
    e.stub(0x0297A0, r0=f97)
    for k in (0x620C, 0x5FFC, 0x612C):
        e.ram_f32(A(k), st[k])
    for k in (0x6254, 0x6165, 0x6152, 0x6153, 0x6155, 0x6154):
        e.ram_u8(A(k), st[k])
    e.ram_u16(A(0x6188), st[0x6188])
    e.ram_u8(A(0x6167), 0x33)
    e.ram_u8(A(0x616A), 0x55)
    e.call(0x01A50C)
    COV.setdefault(0x01A50C, set()).update(e.executed)
    assert not e.uninit_reads and e.gbr == 0 and e.R[15] == E.STACK_TOP
    return e


def check_A50C(st, f97=0):
    o = model_A50C(st, f97)
    e = run_A50C(st, f97)
    want = {A(0x6188), A(0x6189)}
    assert ram_b(e, A(0x6188), 2) == o[0x6188]
    if 0x612C in o:
        want |= {A(0x6152), A(0x6153), A(0x616A)} | set(range(A(0x612C), A(0x6130)))
        assert ram_b(e, A(0x6152)) == o[0x6152] and ram_b(e, A(0x6153)) == o[0x6153], (st, f97)
        assert ram_b(e, A(0x616A)) == o[0x616A] and ram_f(e, A(0x612C)) == o[0x612C], (st, f97)
        if 0x6167 in o:
            want.add(A(0x6167))
            assert ram_b(e, A(0x6167)) == 1
        else:
            assert ram_b(e, A(0x6167)) == 0x33
    assert set(e.writes) == want, [hex(x) for x in set(e.writes) ^ want]
    return o


def base_A5(**kw):
    st = {0x620C: 600.0, 0x5FFC: 101.0, 0x612C: 100.0, 0x6254: 0, 0x6165: 0, 0x6152: 0, 0x6153: 7, 0x6155: 1,
          0x6154: 0, 0x6188: 3}
    for k, v in kw.items():
        st[int(k[1:], 16)] = v
    return st


H_SUB = [0x019D7A, 0x019F12, 0x019F8E]


def model_93F0(st):
    o = {}
    if (st[0x64F5] & 0xFF) == 0 and (st[0x612B] & 0xFF) == 1:
        o[0x6120] = 0
    else:
        o[0x6120] = sat16(st[0x6120])
    o[0x612B] = st[0x64F5] & 0xFF
    calls = []
    c = st[0x6118]
    if ((st[0x6155] & 0xFF) == 1 and (st[0x612A] & 0xFF) == 0) or c == 0:
        calls = list(H_SUB)
        c = cw(0xC21E8)
    if c > 0:
        c -= 1
    o[0x6118] = c
    o[0x612A] = st[0x6155] & 0xFF
    return o, calls


def run_93F0(st, entry=0x0193F0, rom=ROM):
    e = new_emu(rom)
    log = []
    for t in H_SUB:
        e.stub(t, fn=(lambda em, t=t: log.append(t)))
    for k in (0x6155, 0x64F5, 0x612A, 0x612B):
        e.ram_u8(A(k), st[k])
    for k in (0x6118, 0x6120):
        e.ram_u16(A(k), st[k])
    e.call(entry)
    COV.setdefault(0x0193F0, set()).update(x for x in e.executed if 0x0193F0 <= x < 0x019460)
    assert not e.uninit_reads and e.gbr == 0 and e.R[15] == E.STACK_TOP
    assert set(e.writes) == {A(0x6118), A(0x6119), A(0x6120), A(0x6121), A(0x612A), A(0x612B)}
    return e, log


def test_review():
    print('== settle pass: disputed claims and the reviewer\'s missed items ==')

    # ---- C13: the rise of byte [615F] in 0x01AF24 stores clamp(S - 100, 0, 230), not always 0
    for S, want in ((60.0, 0.0), (100.0, 0.0), (100.5, 0.5), (150.0, 50.0), (200.0, 100.0), (256.0, 156.0)):
        out, path, e = check_AF24(base_AF(c615F=1, c5FFC=S))
        assert path == ['5Frise'] and close(out['B'], want, 1e-6) and out['A'] == 100.0, (S, out['B'])
    out, path, e = check_AF24(base_AF(c615F=1, c5FFC=150.0, c6161=1, c61A8=1, c618C=15))
    assert path == ['5Frise', '61step'] and close(out['B'], 50.3, 1e-6), (path, out['B'])
    print('  0x01AF24, byte [615F] 0 -> 1: stored B = clamp(S - rec 0x0AAC1C(S), 0, 230) = 0 for S = 60 and 100, 0.5 for')
    print('    100.5, 50 for 150, 100 for 200, 156 for 256; with a held [6161] step on the same pass (S = 150): 50.3')
    img = bytearray(ROM)
    img[0xC2204:0xC2206] = struct.pack('>H', 11)
    img[0xC2394:0xC2398] = struct.pack('>f', 0.5)
    for cnt, wantB, wantC in ((11, 99.5, 0), (10, 100.0, 11)):
        e = new_emu(bytes(img))
        st = base_AF(c615F=1, c61A7=1, c618A=cnt)
        for k in AF_BYTES:
            e.ram_u8(A(k), st[k])
        for k in AF_CNT:
            e.ram_u16(A(k), st[k])
        for k in AF_FLT:
            e.ram_f32(A(k), st[k])
        put_rec(e, 0xFFFF20CC, st['A'])
        put_rec(e, 0xFFFF20C4, st['B'])
        e.call(0x01AF24)
        assert close(ram_f(e, 0xFFFF20C4), wantB, 1e-6) and ram_b(e, A(0x618A), 2) == wantC
    print('    held: B -= f32 [0xC2394] when [618A] >= word 0xC2204 (a copy patched to 11 / 0.5 is followed: counter 11')
    print('    -> B 99.5, counter 10 -> counter 11)')

    # ---- 0x01962C: the proportional term [6090]; [620C] acts through record 0x0AACEC
    t = DT.read_table(ROM, 0x0AACEC)
    assert t['axes']['y'] == [200.0, 300.0, 600.0, 700.0, 800.0]
    assert t['axes']['x'] == [1500.0, 1600.0, 2500.0, 3000.0, 4000.0]
    flat = [c for row in t['values'] for c in row]
    assert close(min(flat), 1.00002, 1e-5) and close(max(flat), 1.50002, 1e-5)
    assert ROM[0x0AACEC:0x0AACEC + 17] == bytes.fromhex('00050005000C2ADC000C2AF0000C2B0408')
    # which argument feeds which axis: (fr4 = 700, fr5 = 1600) is the cell values[x = 1600][y = 700] = 1.3198
    assert close(L2(0x0AACEC, 700.0, 1600.0), t['values'][1][3], 1e-5) and close(t['values'][1][3], 1.31984, 1e-5)
    assert close(L2(0x0AACEC, 800.0, 1500.0), 1.00002, 1e-5) and close(L2(0x0AACEC, 700.0, 1500.0), 1.10011, 1e-5)
    n = live = 0
    for _ in range(1500):
        S = qf(RNG.uniform(30, 210))
        st = {0x5FFC: S,
              0x61B0: qf(S + RNG.choice([0.0, 0.001, -0.001, 0.0012207, -0.0012207, 0.00123, -0.00123, 0.002, -0.002,
                                         2.0, -2.0, RNG.uniform(-6, 6)])),
              0x6060: qf(RNG.choice([0.0, 2.0, -2.0, RNG.uniform(-120, 120), RNG.uniform(-3, 3)])),
              0x620C: qf(RNG.choice([200.0, 300.0, 600.0, 700.0, 800.0, RNG.uniform(100, 900)])),
              0x6624: qf(RNG.choice([1500.0, 1600.0, 2500.0, 3000.0, 4000.0, RNG.uniform(500, 7000)])),
              0x60B0: qf(RNG.choice([1.0, 1.0, RNG.uniform(0, 3)])), 0x6070: qf(RNG.choice([1.0, 1.0, RNG.uniform(0.5, 6)])),
              0x6155: RNG.choice([1, 1, 1, 0, 2])}
        o = model_962C(st)
        got = run_962C(st)
        for k in R_OUT:
            assert close(got[k], o[k]), (hex(k), got[k], o[k], st)
        live += o[0x6090] != 0.0
        n += 1
    print('  0x01962C, %d random cases equal the model on [60C4] [60F8] [60FC] [60CC] [60D0] [6090] (%d with a non-zero'
          ' [6090]); it writes those six floats only' % (n, live))
    row = []
    for P in (200.0, 300.0, 600.0, 700.0, 800.0):
        got = run_962C(base_R(c620C=P))
        row.append((P, got[0x60D0], got[0x6090]))
    assert close(row[1][2], 12.4114, 1e-4) and close(row[2][2], 16.1324, 1e-4) and close(row[3][2], 18.6171, 1e-4)
    assert row[0][2] == row[1][2] and close(row[4][2], 17.3748, 1e-4)
    print('    S = 98, T = 100, [6060] = -2, [60B0] = [6070] = 1, [6624] = 3000:  ' +
          '  '.join('[620C] %g -> rec %.4f, [6090] %.2f' % r for r in row))
    for dT, live in ((-0.002, True), (-0.0012, False), (0.0, False), (0.0012, False), (0.002, True)):
        got = run_962C(base_R(c5FFC=100.0, c61B0=qf(100.0 + dT), c620C=600.0))
        assert (got[0x6090] != 0.0) == live, (dT, got[0x6090])
    assert run_962C(base_R(c6155=0))[0x6090] == 0.0 and run_962C(base_R(c6155=2))[0x6090] == 0.0
    assert run_962C(base_R(c6060=-100.0, c60B0=3.0))[0x6090] == cf(0xC2290) == 320.0
    assert run_962C(base_R(c6060=100.0, c60B0=3.0))[0x6090] == cf(0xC228C) == -320.0
    print('    [6090] = 0 while rec 0x0AAAF0(S) <= T - S < rec 0x0AAB04(S) (-0.00122 .. +0.00122) and while byte [6155]'
          ' != 1; clamped to %g .. %g' % (cf(0xC228C), cf(0xC2290)))

    # ---- 0x019566: [60C8] and the lagged factor [60B0]
    assert [cf(0xC264C + 4 * i) for i in range(6)] == [1.0] * 6 and cf(0xC2288) == 0.75
    img = bytearray(ROM)
    for i in range(6):
        img[0xC264C + 4 * i:0xC2650 + 4 * i] = struct.pack('>f', 1.0 + 0.5 * i)
    for _ in range(300):
        g = RNG.choice([0, 1, 2, 3, 4, 5, 6, 7, 0x80, 0xFF])
        old, eps = qf(RNG.uniform(0, 4)), qf(RNG.choice([0.0, 0.007629395, 0.5]))
        e = new_emu(bytes(img))
        e.ram_u8(A(0x5FC0), g)
        e.ram_f32(A(0x60B0), old)
        e.ram_f32(A(0x60C0), eps)
        e.call(0x019566)
        COV.setdefault(0x019566, set()).update(e.executed)
        idx = 6 if g >= 6 else (g if g > 1 else 1)
        c8 = qf(1.0 + 0.5 * (idx - 1))
        assert ram_f(e, A(0x60C8)) == c8 and close(ram_f(e, A(0x60B0)), lag(c8, old, cf(0xC2288), eps)), (g, old, eps)
        assert set(e.writes) == set(range(A(0x60C8), A(0x60CC))) | set(range(A(0x60B0), A(0x60B4)))
    e = new_emu()
    e.ram_u8(A(0x5FC0), 3)
    e.ram_f32(A(0x60B0), 0.0)
    e.ram_f32(A(0x60C0), b2f(0x3BFA0000))
    seq = []
    for _ in range(6):
        e.call(0x019566)
        seq.append(ram_f(e, A(0x60B0)))
    assert seq == [0.75, 0.9375, 0.984375, 1.0, 1.0, 1.0], seq
    print('  0x019566: [60C8] = f32 [0xC264C + 4(k - 1)] (six, all 1.0), [60B0] = lag toward it (weight 0xC2288 = %g,'
          ' snap [60C0]); from 0 with [60C0] = 0.00763: %s' % (cf(0xC2288), seq[:4]))

    # ---- 0x0193F0 (entered through the bare branch 0x01912A): runs its three callees on every pass as shipped
    assert ROM[0x01912A:0x01912E] == bytes.fromhex('A1610009') and cw(0xC21E8) == 1
    for _ in range(600):
        st = {0x6155: RNG.choice([0, 1, 1, 2]), 0x64F5: RNG.choice([0, 0, 1, 2]), 0x612A: RNG.choice([0, 1, 2]),
              0x612B: RNG.choice([0, 1, 2]), 0x6118: RNG.choice([0, 0, 1, 2, 16, 0x8000, 0xFFFF]),
              0x6120: RNG.choice([0, 1, 0xFFFE, 0xFFFF])}
        o, calls = model_93F0(st)
        e, log = run_93F0(st, RNG.choice([0x0193F0, 0x01912A]))
        assert log == calls, (st, log)
        assert ram_b(e, A(0x6118), 2) == o[0x6118] and ram_b(e, A(0x6120), 2) == o[0x6120], st
        assert ram_b(e, A(0x612A)) == o[0x612A] and ram_b(e, A(0x612B)) == o[0x612B], st
    st = {0x6155: 0, 0x64F5: 0, 0x612A: 0, 0x612B: 0, 0x6118: 0, 0x6120: 0}
    runs = []
    for i in range(40):
        if i == 20:
            st[0x6155] = 1
        e, log = run_93F0(st, 0x01912A)
        runs.append(len(log))
        st = dict(st)
        for k in (0x6118, 0x6120):
            st[k] = ram_b(e, A(k), 2)
        for k in (0x612A, 0x612B):
            st[k] = ram_b(e, A(k))
    assert runs == [3] * 40, runs
    img = bytearray(ROM)
    img[0xC21E8:0xC21EA] = struct.pack('>H', 16)
    st = {0x6155: 0, 0x64F5: 0, 0x612A: 0, 0x612B: 0, 0x6118: 0, 0x6120: 0}
    runs = []
    for i in range(40):
        e, log = run_93F0(st, 0x0193F0, bytes(img))
        runs.append(len(log))
        st = dict(st)
        st[0x6118] = ram_b(e, A(0x6118), 2)
    assert [i for i, r in enumerate(runs) if r] == [0, 16, 32], runs
    print('  0x0193F0 (0x01912A is `bra 0x0193F0`): 600 random cases equal the model; with the shipped reload word'
          ' 0xC21E8 = 1')
    print('    it calls 0x019D7A, 0x019F12, 0x019F8E on every one of 40 passes from zeroed RAM; a copy patched to 16'
          ' runs them on passes 0, 16, 32')

    # ---- 0x0190B0: the init routine
    for mode, want in ((0, 0x3AFA0000), (1, 0x3AC80000), (2, 0x3BFA0000), (3, 0x3AFA0000), (0xFF, 0x3AFA0000)):
        img = bytearray(ROM)
        img[0xC21AE] = mode
        for act in (0, 1):
            e = new_emu(bytes(img))
            e.ram_u8(A(0x6155), act)
            e.ram_u8(A(0x64F5), 7)
            e.ram_f32(A(0x61B0), 88.5)
            for r in (0x6070, 0x6078, 0x6080, 0x6088):
                put_rec(e, A(r), 55.0, good=False)
            e.call(0x0190B0)
            COV.setdefault(0x0190B0, set()).update(e.executed)
            assert not e.uninit_reads and e.gbr == 0
            assert ram_b(e, A(0x60C0), 4) == want
            assert [ram_f(e, A(r)) for r in (0x6070, 0x6078, 0x6080, 0x6088)] == [1.0, 1.0, 0.0, 0.0]
            for r in (0x6070, 0x6078, 0x6080, 0x6088):
                assert ram_b(e, A(r) + 4, 2) == ram_b(e, A(r) + 6, 2) == ck16(ram_b(e, A(r), 4))
            assert ram_f(e, A(0x6100)) == 88.5 and ram_f(e, A(0x6104)) == 88.5
            assert (ram_b(e, A(0x6129)), ram_b(e, A(0x612A)), ram_b(e, A(0x612B))) == (act, act, 7)
            assert ram_b(e, A(0x6120), 2) == 0xFFFF
            assert set(e.writes) == (set(range(A(0x6070), A(0x6090))) | set(range(A(0x60C0), A(0x60C4)))
                                     | set(range(A(0x6100), A(0x6108))) | {A(0x6120), A(0x6121)}
                                     | {A(0x6129), A(0x612A), A(0x612B)})
    assert cb(0xC21AE) == 2
    print('  0x0190B0 (init): records 6070 = 6078 = 1.0, 6080 = 6088 = 0.0, [6100] = [6104] = T, bytes [6129] = [612A] ='
          ' byte [6155],')
    print('    [612B] = byte [64F5], word [6120] = 0xFFFF, [60C0] = %.9g (byte 0xC21AE = 2; %.9g for 1, %.9g otherwise)'
          % (b2f(0x3BFA0000), b2f(0x3AC80000), b2f(0x3AFA0000)))
    hits = {}
    for a in range(0, len(ROM) - 3, 2):
        v = struct.unpack_from('>I', ROM, a)[0]
        if v in (0xFFFF6078, 0xFFFF6080):
            hits.setdefault(v, []).append(a)
    assert hits == {0xFFFF6078: [0x0192E0, 0x019B34], 0xFFFF6080: [0x0192E4]}, hits
    print('    ROM-wide, the long 0xFFFF6080 occurs once (0x0192E4, the pool of 0x0190B0 and 0x01912E) and 0xFFFF6078')
    print('    twice (0x0192E0, 0x019B34): the pointer-literal routes to record 6080 are 0x0190B0 (0.0) and 0x01991A')

    # ---- 0x01A50C: counters [6152] / [6153], flags [6167] / [616A]; the 400.0 test on [620C]
    assert cf(0xC2348) == 400.0 and cf(0xC234C) == 1.0 and cb(0xC21B1) == 10 and cb(0xC21B2) == 10 and cw(0xC21C0) == 4
    n = body = cnt = 0
    for _ in range(2500):
        S0 = qf(RNG.uniform(20, 200))
        st = {0x620C: qf(RNG.choice([399.75, 400.0, 600.0, 200.0, RNG.uniform(100, 900)])),
              0x612C: S0,
              0x5FFC: qf(S0 + RNG.choice([0.0, 0.3, 0.32, 0.3216, 0.33, 0.99, 1.0, 1.01, 3.0, -0.5, -1.0, -3.0])),
              0x6254: RNG.choice([0, 0, 0, 1, 0x80]), 0x6165: RNG.choice([0, 1, 1, 2]),
              0x6152: RNG.choice([0, 5, 9, 10, 11, 0x7F, 0x80, 0xFE, 0xFF]),
              0x6153: RNG.choice([0, 5, 9, 10, 11, 0x7F, 0x80, 0xFE, 0xFF]),
              0x6155: RNG.choice([1, 1, 1, 0, 2]), 0x6154: RNG.choice([0, 0, 0, 1, 2]),
              0x6188: RNG.choice([3, 3, 3, 3, 0, 1, 2, 4, 0x7FFF, 0xFFFE, 0xFFFF])}
        o = check_A50C(st, RNG.choice([0, 0, 0, 0, 1, 0x100]))
        body += 0x612C in o
        cnt += o.get(0x6153, 0) != 0
        n += 1
    print('  0x01A50C, %d random cases equal the model (%d on a wrapping pass of its divider [6188], word 0xC21C0 = %d;'
          ' %d with [6153] counting)' % (n, body, cw(0xC21C0), cnt))
    o1 = check_A50C(base_A5(c620C=399.75))
    o2 = check_A50C(base_A5(c620C=400.0))
    o3 = check_A50C(base_A5(c620C=600.0))
    assert (o1[0x6153], o2[0x6153], o3[0x6153]) == (0, 8, 8)
    assert check_A50C(base_A5(c5FFC=qf(100.3)))[0x6153] == 0 and check_A50C(base_A5(c5FFC=qf(100.33)))[0x6153] == 8
    assert check_A50C(base_A5(c6155=0))[0x6153] == 0 and check_A50C(base_A5(c6154=1))[0x6153] == 0
    assert check_A50C(base_A5(c6254=1))[0x6153] == 0 and check_A50C(base_A5(), 1)[0x6153] == 0
    assert check_A50C(base_A5(c6153=9))[0x616A] == 0 and check_A50C(base_A5(c6153=10))[0x616A] == 1
    assert 0x6153 not in check_A50C(base_A5(c6188=0))
    o4 = check_A50C(base_A5(c6165=1, c6152=10))
    assert o4[0x6152] == 11 and o4.get(0x6167) == 1 and 0x6167 not in check_A50C(base_A5(c6165=1, c6152=9))
    print('    byte [6153] from 7, S risen by 1.0, byte [6155] = 1, bytes [6154] = [6254] = 0, 0x0297A0() = 0:')
    print('    [620C] = 399.75 -> 0 (reset), 400.0 -> 8, 600.0 -> 8;  a rise of 0.30 (< rec 0x0AABCC = %.4f) -> 0;'
          % L1(0x0AABCC, 100.0))
    print('    byte [616A] = ([6153] > byte 0xC21B2 = %d): 10 -> 0, 11 -> 1;  byte [6167] is set (never cleared here)'
          % cb(0xC21B2))
    print('    when [6152] > byte 0xC21B1 = %d, [6152] counting body runs with byte [6165] == 1 and |dS| >= %g'
          % (cb(0xC21B1), cf(0xC234C)))

    # ---- 0x0BDCB6: EITHER check word is enough, and both are rewritten
    res = []
    for ok4, ok6 in ((True, True), (False, True), (True, False), (False, False)):
        e = new_emu()
        put_rec2(e, A(0x6080), 50.0, ok4, ok6)
        e.call(0x0BDCB6, regs={4: A(0x6080)})
        good = ck16(f2b(50.0))
        valid = (e.R[0] & 0xFF) == 0
        assert valid == (ok4 or ok6)
        if valid:
            assert ram_b(e, A(0x6084), 2) == good and ram_b(e, A(0x6086), 2) == good
            assert set(e.writes) == set(range(A(0x6084), A(0x6088)))
        else:
            assert not e.writes
        res.append(valid)
    assert res == [True, True, True, False]
    # a single bad check word of record 6080 does not reset U in 0x01991A, and is repaired
    for ok4, ok6 in ((False, True), (True, False)):
        st = base_Q()
        e = new_emu()
        for k in Q_F:
            e.ram_f32(A(k) if k != 0x20CC else 0xFFFF20CC, st[k])
        for k in Q_B:
            e.ram_u8(A(k), st[k])
        for k in Q_W:
            e.ram_u16(A(k), st[k])
        put_rec(e, A(0x6078), 1.0)
        put_rec2(e, A(0x6080), 50.0, ok4, ok6)
        e.call(0x01991A)
        o, path = model_991A(st)
        assert close(ram_f(e, A(0x6080)), o['U']) and o['U'] > 49.0, ram_f(e, A(0x6080))
    # 0x01B640: one bad word in each record -> no re-seed, the words are repaired
    e = new_emu()
    e.ram_u8(A(0x6155), 1)
    e.ram_f32(A(0x5FFC), 60.0)
    put_rec2(e, 0xFFFF20C4, 77.0, False, True)
    put_rec2(e, 0xFFFF20CC, 88.0, True, False)
    e.call(0x01B640)
    assert (ram_f(e, 0xFFFF20CC), ram_f(e, 0xFFFF20C4)) == (88.0, 77.0)
    for rec, v in ((0xFFFF20C4, 77.0), (0xFFFF20CC, 88.0)):
        assert ram_b(e, rec + 4, 2) == ram_b(e, rec + 6, 2) == ck16(f2b(v))
    assert set(e.writes) == set(range(0xFFFF20C8, 0xFFFF20CC)) | set(range(0xFFFF20D0, 0xFFFF20D4))
    print('  0x0BDCB6: r0 = 0 when EITHER check word matches, and it then rewrites both (no float is touched); only')
    print('    both-wrong fails.  Record 6080 with one bad word: 0x01991A integrates from the stored 50.0, not from the')
    print('    0.0 default; records 20C4 / 20CC with one bad word each: 0x01B640 does not re-seed and the words are repaired')

    # ---- 0x01A32E: byte [61AC] is a real cell (the previous value of byte [61AB])
    assert ROM[0x01A3A4:0x01A3A8] == bytes.fromhex('C45BC05C')
    for w8c98, c617c, prev, want in ((0, 0, 0, 0), (0xFFFF, 0xFFFE, 0, 1), (0xFFFF, 0xFFFE, 1, 1), (0, 0, 1, 0)):
        e = new_emu()
        for a in range(0xFFFF5F00, 0xFFFF6200, 4):
            e.ram_u32(a, 0)
        e.ram_u8(A(0x65AE), 0)
        e.ram_u16(A(0x8C98), w8c98)
        e.ram_u16(A(0x617C), c617c)
        e.ram_u8(A(0x61AC), prev)
        assert e.call(0x01A32E) == 'return' and not e.uninit_reads
        assert ram_b(e, A(0x61AB)) == want and ram_b(e, A(0x61AC)) == want and A(0x61AC) in e.writes
    print('  0x01A32E: 01A3A4 / 01A3A6 store byte [61AB] to byte [61AC] (GBR 0xFFFF6150 + 91 / + 92) on every call')

    # ---- 0x019F8E: [6064] is the divisor; 0 with a non-zero numerator gives +-FLT_MAX, hence the clamp bounds
    for p, ns, want in ((50.0, 0.0, 350.0), (0.0, 0.0, 0.0), (-5.0, 0.0, 0.0), (50.0, 2500.0, None)):
        e = new_emu()
        e.ram_f32(A(0x6088), p)
        e.ram_f32(A(0x6064), ns)
        e.ram_u8(A(0x5DB5), 0)
        e.call(0x019F8E)
        if want is None:
            assert close(ram_f(e, A(0x60AC)), 50.0 * 7018.759 / 2500.0, 1e-5)
        else:
            assert ram_f(e, A(0x60AC)) == want, (p, ns, ram_f(e, A(0x60AC)))
    o, _ = check_912E(base_P(c6064=0.0))
    assert o[0x60BC] == 0.0
    print('  0x019F8E with [6064] = 0: [6088] = 50 -> [60AC] = 350 (FLT_MAX clamped), 0 -> 0, -5 -> 0;  0x01912E with')
    print('    [6064] = 0: [60BC] = 0 through the product (its divisors are the constants 716.2 and 9.8)')

    # ---- 0x019F12 (the middle call of 0x0193F0): with byte 0xC21AE == 2 it stores [60A8] = 0.0, no record read
    assert ROM[0x019F24:0x019F2C] == bytes.fromhex('D64860608802' '8921')
    for c5 in (0, 1):
        e = new_emu()
        e.ram_f32(A(0x6624), 3000.0)
        e.ram_u8(A(0x65C5), c5)
        e.ram_f32(A(0x60A8), 77.0)
        e.call(0x019F12)
        assert ram_f(e, A(0x60A8)) == 0.0 and set(e.writes) == set(range(A(0x60A8), A(0x60AC)))
        assert not e.uninit_reads and not ({0x019F36, 0x019F5A, 0x019F68} & e.executed)
    print('  0x019F12 as shipped (byte 0xC21AE == 2): [60A8] = 0.0 and none of its three record lookups is executed')


def model_A2B0(st):
    """0x01A2B0: the word counter [614A]"""
    d = fsub(st[0x5FFC], st[0x61B0])                 # S - T
    c = st[0x614A]
    count = False
    if (st[0x6155] & 0xFF) == 1:
        inband = (cf(0xC233C) > d) and (cf(0xC2340) > -d)
        if (not inband and cw(0xC21F2) == 0 and (st[0x6154] & 0xFF) == 0 and not (st[0x6088] > cf(0xC2344))
                and (st[0x6254] & 0xFF) == 0 and not (cf(0xC2348) > st[0x620C])):
            count = True
    if not count:
        return 0, True
    if c == 0xFFFF:
        return c, False                              # saturated: no store
    return (c + 1) & 0xFFFF, True


def test_monitors():
    print('== settle pass: the 64-tick chain 0x01A168 and the tail of 0x01A7A4 ==')
    assert (cw(0xC21EE), cw(0xC21F0), cw(0xC21F2), cw(0xC21F4)) == (9375, 0, 0, 9375)
    assert (cf(0xC233C), cf(0xC2340), cf(0xC2344), cf(0xC2348)) == (15.0, 15.0, 320.0, 400.0)
    # 0x01A168: order of the four
    e = new_emu()
    log = []
    for t in (0x01A1B8, 0x01A220, 0x01A2B0, 0x01A31C):
        e.stub(t, fn=(lambda em, t=t: log.append((t, em.pr, em.R[15]))))
    e.call(0x01A168)
    COV.setdefault(0x01A168, set()).update(e.executed)
    assert [x[0] for x in log] == [0x01A1B8, 0x01A220, 0x01A2B0, 0x01A31C] and not e.writes
    assert log[-1][1] == E.RETURN_MAGIC and log[-1][2] == E.STACK_TOP
    # 0x01A2B0 and 0x01A31C against the model
    n = cnt = 0
    for _ in range(2500):
        T = qf(RNG.uniform(40, 140))
        st = {0x61B0: T,
              0x5FFC: qf(T + RNG.choice([0.0, 14.9, 15.0, 15.1, -14.9, -15.0, -15.1, 30.0, -30.0, RNG.uniform(-40, 40)])),
              0x620C: qf(RNG.choice([399.75, 400.0, 600.0, 200.0, RNG.uniform(100, 900)])),
              0x6088: qf(RNG.choice([0.0, 50.0, 320.0, 320.1, RNG.uniform(0, 330)])),
              0x6155: RNG.choice([1, 1, 1, 1, 0, 2]), 0x6154: RNG.choice([0, 0, 0, 0, 1, 2]),
              0x6254: RNG.choice([0, 0, 0, 0, 1, 0x80]),
              0x614A: RNG.choice([0, 1, 5, 9374, 9375, 9376, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF])}
        e = new_emu()
        for k in (0x61B0, 0x5FFC, 0x620C, 0x6088):
            e.ram_f32(A(k), st[k])
        for k in (0x6155, 0x6154, 0x6254):
            e.ram_u8(A(k), st[k])
        e.ram_u16(A(0x614A), st[0x614A])
        e.ram_u8(A(0x6170), 0x55)
        e.call(0x01A2B0)
        COV.setdefault(0x01A2B0, set()).update(e.executed)
        want, stored = model_A2B0(st)
        assert not e.uninit_reads and ram_b(e, A(0x614A), 2) == want, (st, ram_b(e, A(0x614A), 2), want)
        assert set(e.writes) == ({A(0x614A), A(0x614B)} if stored else set()), st
        e.writes.clear()
        e.call(0x01A31C)
        COV.setdefault(0x01A31C, set()).update(e.executed)
        flag = 1 if sx16(want) >= sx16(cw(0xC21F4)) else 0
        assert ram_b(e, A(0x6170)) == flag and set(e.writes) == {A(0x6170)}
        cnt += want != 0
        n += 1
    print('  0x01A2B0 + 0x01A31C, %d random cases equal the model (%d with the counter non-zero afterwards)' % (n, cnt))

    def one(**kw):
        st = {0x61B0: 100.0, 0x5FFC: 120.0, 0x620C: 600.0, 0x6088: 50.0, 0x6155: 1, 0x6154: 0, 0x6254: 0, 0x614A: 5}
        for k, v in kw.items():
            st[int(k[1:], 16)] = v
        e = new_emu()
        for k in (0x61B0, 0x5FFC, 0x620C, 0x6088):
            e.ram_f32(A(k), st[k])
        for k in (0x6155, 0x6154, 0x6254):
            e.ram_u8(A(k), st[k])
        e.ram_u16(A(0x614A), st[0x614A])
        e.call(0x01A2B0)
        assert ram_b(e, A(0x614A), 2) == model_A2B0(st)[0]
        return ram_b(e, A(0x614A), 2)

    assert (one(c620C=399.75), one(c620C=400.0), one(c620C=600.0)) == (0, 6, 6)
    assert (one(c5FFC=qf(114.9)), one(c5FFC=115.0), one(c5FFC=85.0), one(c5FFC=qf(85.1))) == (0, 6, 6, 0)
    assert (one(c6155=0), one(c6154=1), one(c6254=1), one(c6088=320.0), one(c6088=qf(320.1))) == (0, 0, 0, 6, 0)
    print('    word [614A] from 5 with S = T + 20, byte [6155] = 1, bytes [6154] = [6254] = 0, [6088] = 50:')
    print('    [620C] = 399.75 -> 0, 400.0 -> 6, 600.0 -> 6;  S - T = 14.9 -> 0, 15.0 -> 6;  T - S = 15.0 -> 6, 14.9 -> 0;')
    print('    [6088] = 320.0 -> 6, 320.1 -> 0;  byte [6170] = ([614A] >= word 0xC21F4 = %d)' % cw(0xC21F4))
    # 0x01A220: byte [616F]
    for c, want in ((0, 0), (9374, 0), (9375, 1), (9376, 1), (0x7FFF, 1), (0x8000, 1), (0xFFFF, 1)):
        e = new_emu()
        e.ram_u16(A(0x6148), c)
        e.ram_u8(A(0x616F), 0x55)
        e.call(0x01A220)
        COV.setdefault(0x01A220, set()).update(e.executed)
        assert ram_b(e, A(0x616F)) == want and set(e.writes) == {A(0x616F)}, (c, ram_b(e, A(0x616F)))
    img = bytearray(ROM)
    img[0xC21F0:0xC21F2] = struct.pack('>H', 1)
    e = new_emu(bytes(img))
    e.ram_u16(A(0x6148), 9999)
    e.call(0x01A220)
    COV.setdefault(0x01A220, set()).update(e.executed)
    assert ram_b(e, A(0x616F)) == 0
    print('  0x01A220: byte [616F] = ([6148] >= word 0xC21EE = %d) while word 0xC21F0 == 0 (shipped); 0 on a copy with'
          ' the word 1' % cw(0xC21EE))
    # 0x01A7A4 (not modelled): from a state that gives byte [6165] = 1, any one of the four flag bytes gives 0
    def perm(**kw):
        e = new_emu()
        for a in range(0xFFFF5F00, 0xFFFF6200, 4):
            e.ram_u32(a, 0)
        e.ram_u8(A(0x8E98), 0)
        e.ram_u8(A(0x5FCA), 1)
        e.ram_u8(A(0x5FC0), 3)
        e.ram_u8(A(0x65C5), 1)
        for k, v in ((0x6624, 2000.0), (0x6634, 0.0), (0x5FFC, 80.0)):
            e.ram_f32(A(k), v)
        for k, v in kw.items():
            e.ram_u8(A(int(k[1:], 16)), v)
        e.ram_u8(A(0x6165), 0x55)
        assert e.call(0x01A7A4) == 'return' and not e.uninit_reads and set(e.writes) == {A(0x6165)}
        return ram_b(e, A(0x6165))

    assert perm() == 1
    for k in ('c616F', 'c6170', 'c616A', 'c616D'):
        for v in (1, 2, 0x80, 0xFF):
            assert perm(**{k: v}) == 0, (k, v)
    print('  0x01A7A4 (runner call 6; tail only): from a state where it stores byte [6165] = 1, a non-zero byte [616F],')
    print('    [6170], [616A] or [616D] alone gives byte [6165] = 0 (the byte whose 0 clears the latch [6155] in 0x0BB52C)')


def check_coverage():
    print('== coverage ==')
    import function_census as fc
    ends = {0x01A0E0: 0x01A138, 0x01AF24: 0x01B640, 0x01912E: 0x0193F0, 0x01991A: 0x019D28, 0x01B7C4: 0x01B7FA,
            0x01962C: 0x0196E6, 0x019566: 0x01962C, 0x0193F0: 0x019460, 0x0190B0: 0x01912A, 0x01A50C: 0x01A60E,
            0x01A168: 0x01A17A, 0x01A220: 0x01A244, 0x01A2B0: 0x01A31C, 0x01A31C: 0x01A32E}
    for entry, end in ends.items():
        reach = {pc for (pc, _role) in fc.reg_states(ROM, entry) if entry <= pc < end}
        miss = sorted(reach - COV.get(entry, set()))
        assert not miss, (hex(entry), [hex(x) for x in miss])
        print('  0x%06X: all %d reachable instructions executed' % (entry, len(reach)))


if __name__ == '__main__':
    show_calibration()
    test_small()
    test_runner()
    test_AF24()
    test_912E()
    test_991A()
    test_sequence()
    test_context()
    test_review()
    test_monitors()
    check_coverage()
    print('ALL OK')
