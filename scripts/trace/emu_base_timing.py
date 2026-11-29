#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/base_timing_trace.txt: the closed-throttle timing value [7F18]
(0x03FCA2), the byte [85D7] that steers the blend toward it, and the writer chain of that byte.

    python3 scripts/trace/emu_base_timing.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also read    : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin (latest flashed): every code
               range, record and scalar named here is asserted equal in the three bins or printed as different.

Functions run in scripts/sh2e_emu.py with their callees executed from ROM:
  0x03FCA2 (GBR 0xFFFF7F10)  [7F18] and its parts, with its callee 0x040314 ([7F2C]) and 0x021016
  0x0402D6 / 0x0402E4         init and reset of the 0x7F20 / 0x7F28 / 0x7F65 state
  0x04FBE0 (GBR 0xFFFF8584)  the only run-time writer of byte [85D7]
  0x04F574 (GBR 0xFFFF85D4)  the init writer of [85D7] (= 1)
  0x0BDD9C                    inverse 2-D lookup (all five cell types, on synthetic records built in RAM and
                              on the definition-named record 0x0AF2D4)
  0x0BD68C, 0x0BCB2A, 0x0BCD46, 0x0BCBBA, 0x0BCEA4 with r4 = 0     the cells [8584] [8574] [85DC] [85C0] [85B8]
  0x04F2FC whole task (0x04F574 first)                    pedal [64D8] -> [85D7] over sequences
  the chain 0x03FBBC -> 0x03FCA2 -> 0x04004A tail (0x04024A..0x040284) -> 0x03F368 -> SSM getter 0x05D37E
  over a closed-throttle coast, in the three bins.
Added by the settling pass (2026-11-28, after the adversarial review):
  test_gate        the three callers 0x047C40 / 0x04AA58 / 0x04907C with every callee stubbed and recorded,
                   per value of the gate byte [8EDC]: the inits and the tasks run on [8EDC] == 0 only
  test_FBBC        the blend weight 0x03FBBC against a model, incl. the ONE-CALL jump of k at x >= 6000
  0x040314 and 0x0BCEA4 record selection on PATCHED copies in which the candidate records hold different data
                   (with the shipped data the records are pairwise identical and cannot be told apart)
  test_task        flat rows and the per-gear limit ([8584] is NOT the pedal there), the two thresholds +- ulp,
                   in-situ read / write sets of all 19 routines of the task, a differential run on the cut tier
                   [7C9A], and the selector-1/2/3 caller 0x04F368
  0x0BDD9C         ties of the row minimum / maximum (first index wins)
Added by the independent audit (2026-11-28):
  test_audit       A the [8731] latch counts passes in the 0.001 .. 0.252 band; B the speed gate at 6.0 km/h and
                   at the stock edge in the three bins; C the FBKC reader 0x04438C of k (head exit 3 at 044442);
                   D a NaN speed at an end of k
Python models written from the bytes are compared per case on every output cell, on the set of RAM bytes
written and on the set of RAM cells read.  Table lookups are compared to a Python interpolation with
tolerance 1e-4 (no claim depends on the last bit of a float; corrections item 110).
A writer / reader scan (CFG constant propagation from every census function, as fn_dump does) re-derives the
writers of [85D7] and of the 0x7F14..0x7F65 cells; such a scan is a LOWER BOUND (a base register taken from a
stack slot is not followed), so a raw scan of every literal that could base-reach [85D7] is printed with it.

An optional last section prints [log] statistics from logs/11-20 20.19c/1120 20.19c.csv when that file is
present (corroboration only; skipped when absent).

Names are neutral on purpose: [xxxx] is RAM 0xFFFFxxxx.  Deterministic (fixed RNG seed); exits 0 when every
assertion holds; runs in about three and a half minutes.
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
BINS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', R19E))

f2b, b2f = E.f2b, E.b2f
M32 = 0xFFFFFFFF
RNG = random.Random(0x03FCA2)
NCASES = {}
K6965 = b2f(0x428B4CCC)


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


def qf(x):
    return b2f(f2b(x))


def fgt(x, y):
    """fcmp/gt FRm,FRn with FRn = x, FRm = y: T = (x > y); false when either is NaN"""
    return x > y


def rz(q, fallback):
    if not math.isfinite(fallback) or q == 0:
        return b2f(f2b(fallback))
    return b2f(E.rz_bits(q))


def rz_add(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return x + y
    return rz(Fraction(x) + Fraction(y), x + y)


def rz_sub(x, y):
    return rz_add(x, -y)


def fmin(a, b):     # 0x0BE970: fr4 = a, fr5 = b -> a if b > a else b
    return a if fgt(b, a) else b


def fmax(a, b):     # 0x0BE960: a if a > b else b
    return a if fgt(a, b) else b


def outside(x, c, w):   # 0x0BE608: 1 if x is outside [c - w, c + w]
    return 1 if (fgt(rz_sub(c, w), x) or fgt(x, rz_add(c, w))) else 0


def interp1(rec, x, rom=ROM):
    """0x0BE830 as a Python model: clamp at both axis ends, linear between"""
    t = DT.read_table(rom, rec)
    ax, vals = t['axes']['x'], t['values']
    if x <= ax[0]:
        return vals[0]
    if x >= ax[-1]:
        return vals[-1]
    for i in range(len(ax) - 1):
        if ax[i] <= x <= ax[i + 1]:
            return vals[i] + (vals[i + 1] - vals[i]) * (x - ax[i]) / (ax[i + 1] - ax[i])
    raise AssertionError


def _pos(ax, x):
    if x <= ax[0]:
        return 0, 0.0
    if x >= ax[-1]:
        return len(ax) - 1, 0.0
    for i in range(len(ax) - 1):
        if ax[i] <= x <= ax[i + 1]:
            return i, (x - ax[i]) / (ax[i + 1] - ax[i])
    raise AssertionError


def interp2(rec, a4, a8, rom=ROM):
    """0x0BE8E4 as a Python model: fr4 = a4 on the +4 axis, fr5 = a8 on the +8 axis, bilinear, clamped"""
    t = DT.read_table(rom, rec)
    y, x, v = t['axes']['y'], t['axes']['x'], t['values']       # read_table: 'y' = +4 axis, 'x' = +8 axis
    i, fi = _pos(y, a4)
    j, fj = _pos(x, a8)
    i2 = min(i + 1, len(y) - 1)
    j2 = min(j + 1, len(x) - 1)
    r0 = v[j][i] + (v[j][i2] - v[j][i]) * fi
    r1 = v[j2][i] + (v[j2][i2] - v[j2][i]) * fi
    return r0 + (r1 - r0) * fj


def close(a, b, tol=1e-4):
    if isinstance(a, float) and math.isnan(a):
        return isinstance(b, float) and math.isnan(b)
    return abs(a - b) <= tol * max(1.0, abs(b))


def count(k, n=1):
    NCASES[k] = NCASES.get(k, 0) + n


# ------------------------------------------------------------------ emulator harness
SENT = {8: 0x88888888, 9: 0x99999999, 10: 0xAAAAAAAA, 11: 0xBBBBBBBB, 12: 0xCCCCCCCC, 13: 0xDDDDDDDD,
        14: 0xEEEEEEEE}
FSENT = {12: 0x3F8CCCCD, 13: 0x40133333, 14: 0x40566666, 15: 0x408CCCCD}
GBR_SENT = 0xFFFF1234


def new_emu(rom=ROM):
    e = E.Emu(rom)
    e.stub(0x00317C, r0=0)          # critical-section enter (ldc sr is not emulated; rtos_core_trace.txt)
    e.stub(0x003190)                # leave
    return e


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


def load_state(e, spec, c):
    """poke every input cell of spec = {name: (addr, size)} from dict c ('f' names are floats)"""
    for k, (a, n) in spec.items():
        if k.startswith('f'):
            pokef(e, a, c[k])
        else:
            poke(e, a, n, c[k])


# ================================================================== calibration
REC_FCA2 = (0x0ADB24, 0x0ADB38, 0x0ADB9C, 0x0ADBB0, 0x0AE2E4, 0x0AE300)
REC_0314 = (0x0ADB4C, 0x0ADB60, 0x0ADB74, 0x0ADB88)
SCAL_FCA2 = (0xD2AD8, 0xD2ADC, 0xD2AE0, 0xD2AE4, 0xD2AE8, 0xD2AEC, 0xD2AF0, 0xD2AF4, 0xD2AF8, 0xD2AFC, 0xD2B00,
             0xD2B04)


def cals(rom):
    d = {('%05X' % a): f32(rom, a) for a in SCAL_FCA2}
    d['C1491'] = u8(rom, 0xC1491)
    d['D29B2'] = u16(rom, 0xD29B2)
    return d


def test_calibration():
    print('calibration (stock / 20.19c / 20.19e)')
    # code and literal pools: identical in the three bins
    code = ((0x03FBBC, 0x040108, '0x03FBBC + 0x03FCA2 + pools'), (0x0402D6, 0x0403C4, '0x0402D6 0x0402E4 0x040314'),
            (0x04024A, 0x040284, '0x04004A tail'), (0x021016, 0x021026, '0x021016'),
            (0x022CF4, 0x022CFE, '0x022CF4'), (0x022962, 0x022974, '[65C5] writer excerpt'),
            (0x04F2FC, 0x04F56C, '0x04F2FC 0x04F368'), (0x04F574, 0x04F6E8, '0x04F574'),
            (0x04FBE0, 0x04FD1C, '0x04FBE0 + pool'), (0x0BCB2A, 0x0BCEA4, '0x0BCB2A 0x0BCBBA 0x0BCD46'),
            (0x0BCEA4, 0x0BD514, '0x0BCEA4'), (0x0BD68C, 0x0BD7C0, '0x0BD68C'), (0x0BDD9C, 0x0BE4FA, '0x0BDD9C'),
            (0x0717B2, 0x0717DA, '0x0717B2'), (0x0297A0, 0x0297B0, '0x0297A0'), (0x0299BC, 0x0299CC, '0x0299BC'),
            (0x03F368, 0x03FB88, '0x03F368'), (0x05D37E, 0x05D396, '0x05D37E'),
            (0x04ABEC, 0x04AC6A, '0x04AA58 call sites'), (0x049286, 0x049290, '0x04907C call sites'),
            (0x0495E8, 0x0495EC, '0x04907C -> 0x04F2FC'), (0x048138, 0x04813C, '0x047C40 -> 0x0402D6'),
            (0x048198, 0x04819C, '0x047C40 -> 0x04F574'),
            (0x047C40, 0x047D40, '0x047C40 head: gate [8EDC] and its two non-zero paths'),
            (0x04AA58, 0x04AA6A, '0x04AA58 head: gate'), (0x04907C, 0x0490E8, '0x04907C head: gate'),
            (0x04F6E8, 0x04F9D8, '0x04F6E8 + pool'), (0x04F9D8, 0x04FAA8, '0x04F9D8 + pool'))
    for a, b, nm in code:
        assert ROM[a:b] == STOCK[a:b] == R19E[a:b], f'{nm}: {a:06X}..{b:06X} differs between bins'
    print('  code ranges identical in the three bins: %d ranges, %d bytes' % (len(code), sum(b - a for a, b, _ in code)))
    # scalars
    cs = [cals(r) for _, r in BINS]
    print('  scalar      stock      20.19c     20.19e')
    for k in sorted(cs[0]):
        vals = [c[k] for c in cs]
        flag = '' if vals[0] == vals[1] == vals[2] else '   <-- differs'
        print('  0x0%s  %10.6g %10.6g %10.6g%s' % (k, vals[0], vals[1], vals[2], flag))
    c = cs[1]
    assert cs[1] == cs[2], '20.19c and 20.19e differ in a 0x03FCA2 scalar'
    diff = sorted(k for k in c if cs[0][k] != c[k])
    assert diff == ['D2ADC'], diff
    # the scalars of the blend weight 0x03FBBC
    kf = [[f32(r, a) for a in (0xD2AC0, 0xD2AC4, 0xD2AC8, 0xD2ACC, 0xD2AD0, 0xD2AD4)] for _, r in BINS]
    assert kf[0] == kf[1] == kf[2] and kf[1][:4] == [6000.0, 6000.0, 200.0, 0.0] and kf[1][4] == kf[1][5]
    assert abs(kf[1][4] - 0.0156) < 1e-6
    print('  0x0D2AC0 / C4 / C8 / CC / D0 / D4 = 6000 / 6000 / 200 / 0 / 0.0156 / 0.0156 (k of 0x03FBBC; same in the '
          'three bins)')
    assert c['D2AD8'] == 0.0 and c['D2AE0'] == 20.0 and c['D2AE8'] == 10.0 and c['D2AEC'] == 700.0
    assert c['D2AF0'] == 600.0 and c['D2AF4'] == K6965 and c['D2AF8'] == K6965 and c['D2AFC'] == -3.0
    assert c['D2B00'] == 10000.0 and c['C1491'] == 0 and c['D29B2'] == 38
    assert abs(c['D2AE4'] - 0.07) < 1e-6 and abs(c['D2B04'] - 0.35) < 1e-6
    assert cs[0]['D2ADC'] == 4.0 and abs(c['D2ADC'] - 8.05153) < 1e-4
    # records
    for rec in REC_FCA2 + REC_0314:
        ts = [DT.read_table(r, rec) for _, r in BINS]
        same = ts[0] == ts[1] == ts[2]
        two = ts[1]['dim'] == '2D'
        print('  record 0x%06X %s %s  %s' % (rec, ts[1]['dim'], ts[1]['type_name'],
                                             'same in the three bins' if same else 'DIFFERS'))
        if two:
            print('      +4 axis', [round(v, 3) for v in ts[1]['axes']['y']], ' +8 axis',
                  [round(v, 3) for v in ts[1]['axes']['x']])
            for nm, t in zip(('stock', '20.19c', '20.19e'), ts):
                if nm == '20.19c' or not same:
                    for j, row in enumerate(t['values']):
                        print('      %-6s +8=%-5g' % (nm, t['axes']['x'][j]), [round(v, 3) for v in row])
        else:
            print('      axis  ', [round(v, 3) for v in ts[1]['axes']['x']])
            for nm, t in zip(('stock', '20.19c', '20.19e'), ts):
                if nm == '20.19c' or not same:
                    print('      %-6s' % nm, [round(v, 3) for v in t['values']])
        if rec == 0x0ADB38:
            assert not same and ts[1] == ts[2]
            assert [round(v, 2) for v in ts[1]['values']] == [11.99] * 5 + [14.1, 16.21, 20.08, 20.08]
            assert [round(v, 2) for v in ts[0]['values']][-2:] == [23.95, 23.95], ts[0]['values']
        else:
            assert same, hex(rec)
    # definition names by DATA pointer (definitions are ground truth for identity; a name can still be wrong)
    try:
        import defs
        d = defs.load()
        want = {0x0ADB38: 'Base Timing Idle Minimum', 0x0ADB4C: 'Base Timing Idle A (In-Gear)',
                0x0ADB60: 'Base Timing Idle B (In-Gear)', 0x0ADB74: 'Base Timing Idle A (Neutral)',
                0x0ADB88: 'Base Timing Idle B (Neutral)',
                0x0AF2D4: 'Requested Torque (Accelerator Pedal) SI-DRIVE Sport',
                0x0AF2F0: 'Requested Torque (Accelerator Pedal) SI-DRIVE Sport Sharp',
                0x0AF30C: 'Requested Torque (Accelerator Pedal) SI-DRIVE Intelligent',
                0x0AF29C: 'Requested Torque Limit A (Per Gear/Engine Speed)',
                0x0AF2B8: 'Requested Torque Limit B (Per Gear/Engine Speed)'}
        for rec, nm in want.items():
            two = DT.is_2d(ROM, rec)
            data = u32(ROM, rec + (12 if two else 8))
            got = [t.name for t in d.at(data)]
            assert got == [nm], (hex(rec), got)
        for rec in (0x0ADB24, 0x0ADB9C, 0x0ADBB0, 0x0AE2E4, 0x0AE300):
            two = DT.is_2d(ROM, rec)
            assert d.at(u32(ROM, rec + (12 if two else 8))) == [], hex(rec)
        assert [t.name for t in d.at(0xD2ADC)] == ['Base Timing Idle Minimum Vehicle Speed Enable']
        t = d.at(u32(ROM, 0x0AF2D4 + 12))[0]
        assert [(a.name, a.address) for a in t.axes] == [('Accelerator Pedal Angle', u32(ROM, 0x0AF2D4 + 4)),
                                                         ('Engine Speed', u32(ROM, 0x0AF2D4 + 8))]
        t = d.at(u32(ROM, 0x0ADB38 + 8))[0]
        assert [(a.name, a.address) for a in t.axes] == [('Engine Speed', u32(ROM, 0x0ADB38 + 4))]
        print('  definitions by data pointer: 0x0ADB38 "Base Timing Idle Minimum" (axis "Engine Speed"); 0x0ADB4C / '
              '60 / 74 / 88 "Base Timing Idle A / B (In-Gear / Neutral)";')
        print('    0x0D2ADC "Base Timing Idle Minimum Vehicle Speed Enable"; 0x0AF2D4 "Requested Torque (Accelerator '
              'Pedal) SI-DRIVE Sport" (+4 axis "Accelerator Pedal Angle", +8 axis "Engine Speed");')
        print('    0x0ADB24 0x0ADB9C 0x0ADBB0 0x0AE2E4 0x0AE300: no definition')
    except ImportError:
        print('  (scripts/defs.py not importable: definition names not checked)')
    # the [85D7] chain
    for a, n in ((0xC30B0, 2), (0xC3444, 16), (0xF8A87, 1), (0xC303F, 1), (0xF8AB4, 12), (0xF8AC0, 12),
                 (0xC4C04, 16), (0x0AF1C0, 12), (0x0AF328, 28)):
        assert ROM[a:a + n] == STOCK[a:a + n] == R19E[a:a + n], hex(a)
    assert u16(ROM, 0xC30B0) == 3 and u8(ROM, 0xF8A87) == 0 and u8(ROM, 0xC303F) == 0x55
    assert abs(f32(ROM, 0xC3444) - 0.001) < 1e-9 and f32(ROM, 0xC3444) == f32(ROM, 0xC3448)
    assert abs(f32(ROM, 0xC344C) - 0.252) < 1e-7 and f32(ROM, 0xC344C) == f32(ROM, 0xC3450)
    assert [f32(ROM, a) for a in (0xF8AB4, 0xF8AB8, 0xF8ABC)] == [0.0, 500.0, 510.0]
    assert [f32(ROM, a) for a in (0xF8AC0, 0xF8AC4, 0xF8AC8)] == [100.0, 100.0, 100.0]
    print('  [85D7] chain: word 0x0C30B0 = 3; f32 0x0C3444 = 0x0C3448 = %.6g; 0x0C344C = 0x0C3450 = %.6g; byte '
          '0x0F8A87 = 0; byte 0x0C303F = 0x55;' % (f32(ROM, 0xC3444), f32(ROM, 0xC344C)))
    print('    0x0F8AB4 / B8 / BC = 0 / 500 / 510; 0x0F8AC0 / C4 / C8 = 100 / 100 / 100  (same in the three bins)')
    maps = [[DT.read_table(r, rec) for rec in (0x0AF2D4, 0x0AF2F0, 0x0AF30C)] for _, r in BINS]
    for (nm, _), m in zip(BINS, maps):
        v = m[0]['values']
        assert m[0]['values'] == m[1]['values'] == m[2]['values'], nm
        assert all(row[0] == 0.0 for row in v), nm
        assert all(row[1] > 0.0 for row in v), nm          # strictly above 0 from the first breakpoint on
        print('  %-6s 0x0AF2D4 = 0x0AF2F0 = 0x0AF30C; column pedal = 0 is all 0.0; column pedal = %.3g: %s'
              % (nm, m[0]['axes']['y'][1], [round(row[1], 2) for row in v]))
    assert maps[1][0]['values'] != maps[0][0]['values'] and maps[1][0]['values'] != maps[2][0]['values']
    print('  0x0AF2D4 data differs stock / 20.19c / 20.19e (pedal map retunes); the pedal = 0 column is 0 in all')
    # shape facts the [85D7] reading rests on (and where [8584] stops being the pedal)
    for (nm, _), m in zip(BINS, maps):
        v = m[0]['values']
        assert max(max(row) for row in v) == 382.796875, nm
        assert all(c >= row[1] for row in v for c in row[1:]), nm      # no cell beyond pedal 0.5 is below that column
        flat = sum(1 for row in v for i in range(1, len(row)) if row[i] == row[i - 1])
        down = [(m[0]['axes']['x'][j], m[0]['axes']['y'][i]) for j, row in enumerate(v)
                for i in range(1, len(row)) if row[i] < row[i - 1]]
        print('  %-6s 0x0AF2D4: max %.4g; %d flat steps along the pedal axis; falling steps at (engine speed, pedal): %s'
              % (nm, 382.796875, flat, down or 'none'))
        assert flat > 0
        assert down == ([(6400.0, 100.0)] if nm == '20.19c' else []), (nm, down)
    # the limit records on the [85B8] path (missed by the first trace; found by the review)
    lim = [[DT.read_table(r, rec) for rec in (0x0AF29C, 0x0AF2B8)] for _, r in BINS]
    for (nm, _), m in zip(BINS, lim):
        assert m[0]['values'] == m[1]['values'] and m[0]['axes'] == lim[0][0]['axes'], nm
        assert m[0]['axes']['x'] == [1.0, 2.0, 3.0, 4.0, 5.0, 6.0], nm        # +8 axis: fed with float(byte [6810])
        rows = [sorted(set(row)) for row in m[0]['values']]
        print('  %-6s 0x0AF29C = 0x0AF2B8 (limit records), one value per +8 row 1..6: %s'
              % (nm, [r_[0] if len(r_) == 1 else r_ for r_ in rows]))
        assert rows == ([[500.0]] * 6 if nm == 'stock' else [[500.0]] * 3 + [[350.0]] * 3), (nm, rows)
    for rec in (0x0AF1C0, 0x0AF1D8, 0x0AF1F4, 0x0AF210, 0x0AF328):
        ts = [DT.read_table(r, rec) for _, r in BINS]
        assert ts[0] == ts[1] == ts[2], hex(rec)
    print('  of the records and scalars named in the analysis file, the ones that differ between the bins: 0x0ADB38, '
          'f32 0x0D2ADC,')
    print('    the pedal records 0x0AF2D4 / 0x0AF2F0 / 0x0AF30C (data; 20.19e also two +8 breakpoints) and the limit '
          'records 0x0AF29C / 0x0AF2B8')
    count('calibration')


# ================================================================== 0x03FCA2
I_FCA2 = dict(f6624=(A(0x6624), 4), f65FC=(A(0x65FC), 4), f6350=(A(0x6350), 4), f6354=(A(0x6354), 4),
              f63F8=(A(0x63F8), 4), f6898=(A(0x6898), 4), w67EC=(A(0x67EC), 2),
              b5DB8=(A(0x5DB8), 1), b5BE2=(A(0x5BE2), 1), b8BA1=(A(0x8BA1), 1), b3158=(A(0x3158), 1),
              b8910=(A(0x8910), 1), b3202=(A(0x3202), 1), b65C0=(A(0x65C0), 1), b647C=(A(0x647C), 1),
              f7F10=(A(0x7F10), 4), f7F14=(A(0x7F14), 4), f7F20=(A(0x7F20), 4), f7F28=(A(0x7F28), 4),
              f7F30=(A(0x7F30), 4), f7F38=(A(0x7F38), 4), b7F64=(A(0x7F64), 1), b7F65=(A(0x7F65), 1))
O_FCA2 = dict(f7F14=A(0x7F14), f7F18=A(0x7F18), f7F1C=A(0x7F1C), f7F20=A(0x7F20), f7F24=A(0x7F24),
              f7F28=A(0x7F28), f7F2C=A(0x7F2C), f7F30=A(0x7F30), f7F34=A(0x7F34), f7F38=A(0x7F38),
              f7F50=A(0x7F50), f7F54=A(0x7F54))
W_FCA2 = wset([(a, 4) for a in O_FCA2.values()] + [(A(0x7F64), 1), (A(0x7F65), 1)])


def model_0314(c, rom=ROM):
    """0x040314: [7F2C] = record chosen by [65C0] and 0x021016 (0 when [647C] == 1, else 2), at [6350]"""
    sel = 0 if c['b647C'] == 1 else 2
    if c['b65C0'] == 0:
        rec = 0x0ADB60 if sel else 0x0ADB4C
    else:
        rec = 0x0ADB88 if sel else 0x0ADB74
    return interp1(rec, c['f6350'], rom), rec


def model_FCA2(c, rom=ROM, k=None):
    k = k or cals(rom)
    rpm, spd, ect = c['f6624'], c['f65FC'], c['f6350']
    o = {}
    w = set()
    f2c, _ = model_0314(c, rom)
    o['f7F2C'] = f2c
    cur = c['f7F28']
    if not outside(cur, f2c, 0.3515625):
        f28 = f2c
    elif fgt(f2c, cur):                                   # 03FD22: T = ([7F2C] > [7F28])
        f28 = fmin(rz_add(cur, k['D2AE0']), f2c)
    else:
        f28 = fmax(rz_sub(cur, k['D2AE0']), f2c)
    o['f7F28'] = f28
    im = interp1(0x0ADB38, rpm, rom)
    o['f7F24'] = f28 if fgt(k['D2ADC'], spd) else fmax(f28, im)        # 03FD56: T = (0x0D2ADC > [65FC])
    k1 = not outside(c['f7F10'], 1.0, 0.00390625)
    if c['b5DB8'] == 1:
        tt = interp1(0x0ADB9C, ect, rom)
        f20 = tt if k1 else fmin(tt, rz_add(c['f7F20'], k['D2AE4']))
    else:
        f20 = k['D2AE8'] if k1 else fmax(rz_sub(c['f7F20'], k['D2AE4']), k['D2AE8'])
    o['f7F20'] = f20
    b64 = c['b7F64']
    if fgt(k['D2AF0'], rpm):                              # 03FDE8: T = (0x0D2AF0 > x)
        b64 = 1
        w.add(A(0x7F64))
    elif not fgt(k['D2AEC'], rpm):                        # 03FE84: T = (0x0D2AEC > x) keeps
        b64 = 0
        w.add(A(0x7F64))
    o['b7F64'] = b64
    o['f7F34'] = k['D2AF4'] if c['b5BE2'] == 0 else k['D2AF8']
    f30 = c['f7F30']
    if c['b8BA1'] == 1 and b64 == 1:
        f1c = interp2(0x0AE300, c['f63F8'], rpm, rom)
    else:
        f30 = fmax(f20, o['f7F24']) if k['C1491'] == 1 else o['f7F24']
        f1c = fmin(f30, o['f7F34'])
        w |= wset([(A(0x7F30), 4)])
    o['f7F30'] = f30
    o['f7F1C'] = f1c
    f38 = c['f7F38']
    wr38 = True
    if fgt(k['D2AFC'], c['f6354']):                       # 03FEEE: T = (0x0D2AFC > [6354])
        f38 = 0.0
    elif c['b3158'] == 1 and c['b3202'] == 1:
        f38 = 0.0
    elif fgt(spd, 1.0) or c['w67EC'] >= k['D29B2']:       # 03FF02: T = ([65FC] > 1.0); 03FF0E: T = ([67EC] >= cal)
        f38 = fmax(rz_sub(f38, k['D2B04']), 0.0)
    elif fgt(k['D2B00'], rpm):                            # 03FF16: T = (0x0D2B00 > x)
        f38 = interp1(0x0ADBB0, ect, rom)
    else:
        wr38 = False
    if wr38:
        w |= wset([(A(0x7F38), 4)])
    o['f7F38'] = f38
    b65 = c['b7F65']
    if c['b8910'] == 1:
        b65 = 1
        w.add(A(0x7F65))
    o['b7F65'] = b65
    if b65 == 1:
        o['f7F50'] = interp1(0x0ADB24, c['f6898'], rom)
        o['f7F54'] = interp2(0x0AE2E4, c['f63F8'], rpm, rom)
        o['f7F14'] = fmin(rz_add(c['f7F14'], k['D2AD8']), o['f7F50'])
        o['f7F18'] = rz_add(fmin(rz_sub(f1c, o['f7F14']), o['f7F54']), f38)
        w |= wset([(A(0x7F50), 4), (A(0x7F54), 4)])
    else:
        o['f7F14'] = 0.0
        o['f7F18'] = rz_add(f1c, f38)
    w |= wset([(A(x), 4) for x in (0x7F2C, 0x7F28, 0x7F24, 0x7F20, 0x7F34, 0x7F1C, 0x7F14, 0x7F18)])
    return o, w


def base_FCA2():
    return dict(f6624=2500.0, f65FC=60.0, f6350=90.0, f6354=90.0, f63F8=0.3, f6898=600.0, w67EC=5000,
                b5DB8=0, b5BE2=0, b8BA1=0, b3158=0, b8910=0, b3202=0, b65C0=0, b647C=0,
                f7F10=0.0, f7F14=0.0, f7F20=10.0, f7F28=11.9921875, f7F30=0.0, f7F38=0.0, b7F64=0, b7F65=0)


def run_FCA2(e, c, rom=ROM, kk=None, tag='0x03FCA2'):
    c = {k: (qf(v) if k.startswith('f') else v) for k, v in c.items()}
    fresh(e)
    load_state(e, I_FCA2, c)
    run(e, 0x03FCA2)
    want, w = model_FCA2(c, rom, kk)
    for k, a in O_FCA2.items():
        got = peekf(e, a)
        if k in want:
            assert close(got, want[k]), (k, got, want[k], c)
        else:
            assert got == 0.0, (k, got)                   # not written on this path: still the zero fill
    assert peek(e, A(0x7F64), 1) == want['b7F64'] and peek(e, A(0x7F65), 1) == want['b7F65'], c
    assert set(e.writes) <= W_FCA2, sorted(hex(x) for x in set(e.writes) - W_FCA2)
    assert set(e.writes) == w, (sorted(hex(x) for x in set(e.writes) ^ w), c)
    rd = {a for a, n in I_FCA2.values()}
    assert e.uninit_reads <= rd | {A(0x7F2C), A(0x7F24), A(0x7F1C), A(0x7F34), A(0x7F50), A(0x7F54)}, \
        sorted(hex(x) for x in e.uninit_reads - rd)
    count(tag)
    return {k: peekf(e, a) for k, a in O_FCA2.items()}


def test_FCA2(e):
    print('\n0x03FCA2 (with 0x040314 and 0x021016 run from ROM): every output cell against the model')
    k = cals(ROM)
    # the Python table models against the ROM lookup routines (axis order of the 2-D records)
    for rec in REC_FCA2 + REC_0314:
        t = DT.read_table(ROM, rec)
        if t['dim'] == '1D':
            ax = t['axes']['x']
            for x in [ax[0] - 50.0, ax[-1] + 50.0] + ax + [(ax[i] + ax[i + 1]) * 0.375 for i in range(len(ax) - 1)]:
                e.call(0x0BE830, regs={4: rec}, fregs={4: x})
                assert close(e.fr(0), interp1(rec, qf(x))), (hex(rec), x)
                count('lookup oracle')
        else:
            for a4 in (0.1, 0.19, 0.25, 0.5, 0.79, 0.9):
                for a8 in (300.0, 400.0, 450.0, 520.0, 600.0, 700.0, 800.0, 900.0):
                    e.call(0x0BE8E4, regs={4: rec}, fregs={4: a4, 5: a8})
                    assert close(e.fr(0), interp2(rec, qf(a4), qf(a8))), (hex(rec), a4, a8)
                    count('lookup oracle')
    # 1. directed cases: the floor and its speed gate (ECT 90: [7F2C] = 11.99)
    print('  floor: [7F24] = max([7F28], 0x0ADB38(x)) when NOT (0x0D2ADC > [65FC]); else [7F28]')
    print('    x     [65FC]   [7F2C]  [7F28]  0x0ADB38(x) [7F24]  [7F1C]  [7F18]')
    enable = k['D2ADC']
    below = b2f(f2b(enable) - 1)
    for rpm in (700.0, 1200.0, 1300.0, 1500.0, 1700.0, 1800.0, 2500.0, 6000.0):
        for spd in (0.0, below, enable, 60.0):
            c = base_FCA2()
            c.update(f6624=rpm, f65FC=spd)
            o = run_FCA2(e, c)
            im = interp1(0x0ADB38, rpm)
            if spd >= enable:
                assert close(o['f7F24'], max(11.9921875, im)) and close(o['f7F18'], max(11.9921875, im))
            else:
                assert o['f7F24'] == 11.9921875 and o['f7F18'] == 11.9921875
            if spd in (below, enable):
                print('    %-5g %-8s %-7.4g %-7.4g %-11.4g %-7.4g %-7.4g %-7.4g'
                      % (rpm, 'cal-1ulp' if spd == below else '= cal', o['f7F2C'], o['f7F28'], im, o['f7F24'],
                         o['f7F1C'], o['f7F18']))
    # 2. [7F28] slews to [7F2C] by 0x0D2AE0 per call, snaps inside +-0.3515625
    for cur in (11.9921875, 11.9921875 + 0.3515625, b2f(f2b(11.9921875 + 0.3515625) + 1), 11.9921875 - 0.3515625,
                b2f(f2b(11.9921875 - 0.3515625) - 1), 40.0, 31.99, 32.0, -30.0, -8.0, 0.0):
        c = base_FCA2()
        c.update(f7F28=cur, f65FC=0.0)
        o = run_FCA2(e, c)
        want = 11.9921875 if abs(cur - 11.9921875) <= 0.3515625 else (
            max(cur - 20.0, 11.9921875) if cur > 11.9921875 else min(cur + 20.0, 11.9921875))
        assert close(o['f7F28'], want), (cur, o['f7F28'], want)
    print('  [7F28]: snaps to [7F2C] inside +-0.3515625 (edges included), else steps by 0x0D2AE0 = %g toward it'
          % k['D2AE0'])
    # 3. 0x040314 selection
    for b65c0 in (0, 1, 2, 0x80):
        for b647c in (0, 1, 2):
            for ect in (-40.0, 20.0, 65.0, 70.0, 75.0, 80.0, 110.0, 130.0):
                c = base_FCA2()
                c.update(b65C0=b65c0, b647C=b647c, f6350=ect, f7F28=15.0)
                o = run_FCA2(e, c)
                v, rec = model_0314(c)
                assert close(o['f7F2C'], v)
    # The shipped data cannot tell the four records apart (they are identical), so the record CHOICE is taken
    # from a patched copy in which each record holds its own constant: the emulated [7F2C] names the record.
    img = bytearray(ROM)
    mark = {}
    for i, rec in enumerate((0x0ADB4C, 0x0ADB60, 0x0ADB74, 0x0ADB88)):
        dptr, n = u32(ROM, rec + 8), u16(ROM, rec)
        assert n == 16 and DT.typecode(ROM, rec) == 0x04
        img[dptr:dptr + n] = bytes([0x40 + 0x10 * i] * n)
        mark[(0x40 + 0x10 * i) * 0.3515625 - 20.0] = rec
    e3 = new_emu(bytes(img))
    seen = {}
    for b65c0 in (0, 1, 2, 0x7F, 0x80, 0xFF):
        for b647c in (0, 1, 2, 0x80, 0x81, 0xFF):
            fresh(e3)
            pokef(e3, A(0x6350), 85.0)
            poke(e3, A(0x65C0), 1, b65c0)
            poke(e3, A(0x647C), 1, b647c)
            run(e3, 0x040314)
            rec = mark[peekf(e3, A(0x7F2C))]                 # KeyError if the value is none of the four marks
            assert set(e3.writes) == wset([(A(0x7F2C), 4)])
            assert e3.uninit_reads <= {A(0x6350), A(0x65C0), A(0x647C)}
            seen.setdefault((b65c0 == 0, b647c == 1), set()).add(rec)
            count('0x040314 patched records')
    assert seen == {(True, True): {0x0ADB4C}, (True, False): {0x0ADB60}, (False, True): {0x0ADB74},
                    (False, False): {0x0ADB88}}, seen
    print('  0x040314 on a patched copy (each idle record its own constant): [65C0] == 0 -> 0x0ADB4C if [647C] == 1 '
          'else 0x0ADB60;')
    print('    [65C0] != 0 -> 0x0ADB74 if [647C] == 1 else 0x0ADB88; lookup at [6350]  (the shipped records are '
          'identical: no effect today)')
    # 4. [7F64] hysteresis and the 0x0AE300 path
    for rpm in (300.0, 450.0, b2f(f2b(600.0) - 1), 600.0, 650.0, b2f(f2b(700.0) - 1), 700.0, 900.0):
        for b64 in (0, 1):
            for b8ba1 in (0, 1, 2):
                for load in (0.1, 0.3, 0.9):
                    c = base_FCA2()
                    c.update(f6624=rpm, b7F64=b64, b8BA1=b8ba1, f63F8=load, f65FC=0.0)
                    o = run_FCA2(e, c)
                    n64 = 1 if rpm < 600.0 else (0 if rpm >= 700.0 else b64)
                    assert peek(e, A(0x7F64), 1) == n64
                    if b8ba1 == 1 and n64 == 1:
                        assert close(o['f7F1C'], interp2(0x0AE300, qf(load), qf(rpm)))
                    else:
                        assert o['f7F1C'] == 11.9921875
    print('  [7F64] = 1 when 0x0D2AF0 (600) > x, = 0 when NOT (0x0D2AEC (700) > x), else kept; [8BA1] == 1 and '
          '[7F64] == 1: [7F1C] = 0x0AE300([63F8], x)')
    # 5. [7F38]
    for f6354 in (-3.5, b2f(f2b(-3.0) + 1), -3.0, 20.0):       # f2b(-3.0)+1 is just below -3.0
        for b3158, b3202 in ((0, 0), (1, 0), (1, 1), (0, 1), (2, 1)):
            for spd in (0.0, 1.0, b2f(f2b(1.0) + 1), 30.0):
                for w67 in (0, 37, 38, 39, 0x8000, 0xFFFF):
                    for f38 in (0.0, 0.2, 8.125):
                        for ect in (5.0, 20.0, 90.0):
                            c = base_FCA2()
                            c.update(f6354=f6354, b3158=b3158, b3202=b3202, f65FC=spd, w67EC=w67, f7F38=f38,
                                     f6350=ect)
                            o = run_FCA2(e, c)
                            if f6354 < -3.0 or (b3158 == 1 and b3202 == 1):
                                assert o['f7F38'] == 0.0
                            elif spd > 1.0 or w67 >= 38:
                                assert close(o['f7F38'], max(f38 - k['D2B04'], 0.0))
                            else:
                                assert close(o['f7F38'], interp1(0x0ADBB0, ect))
    print('  [7F38] = 0 if 0x0D2AFC (-3) > [6354] or ([3158] == 1 and [3202] == 1); else max([7F38] - 0x0D2B04 '
          '(0.35), 0) if [65FC] > 1.0 or [67EC] >= 38 (unsigned);')
    print('           else 0x0ADBB0([6350]) (x < 10000 always)')
    # 6. [7F65] latch and its branch
    for b8910 in (0, 1, 2):
        for b65 in (0, 1, 2):
            for f14 in (0.0, 0.02, 5.0):
                for rpm in (500.0, 2500.0):
                    c = base_FCA2()
                    c.update(b8910=b8910, b7F65=b65, f7F14=f14, f6624=rpm)
                    o = run_FCA2(e, c)
                    n65 = 1 if b8910 == 1 else b65
                    assert peek(e, A(0x7F65), 1) == n65
                    if n65 == 1:
                        assert close(o['f7F14'], min(f14, 0.0390625)) and close(o['f7F54'], 29.921875)
                        assert close(o['f7F18'], min(o['f7F1C'] - o['f7F14'], 29.921875) + o['f7F38'])
                    else:
                        assert o['f7F14'] == 0.0 and close(o['f7F18'], o['f7F1C'] + o['f7F38'])
    print('  [7F65] := 1 when [8910] == 1 (never cleared here); [7F65] == 1: [7F14] = min([7F14] + 0x0D2AD8 (0.0), '
          '0x0ADB24([6898])), [7F18] = min([7F1C] - [7F14], 0x0AE2E4([63F8], x)) + [7F38];')
    print('           else [7F14] = 0.0, [7F18] = [7F1C] + [7F38]')
    # 7. random
    for _ in range(2500):
        c = dict(f6624=RNG.choice((RNG.uniform(200, 900), RNG.uniform(900, 7000))), f65FC=RNG.uniform(0, 120),
                 f6350=RNG.uniform(-45, 120), f6354=RNG.uniform(-10, 100), f63F8=RNG.uniform(0, 1.2),
                 f6898=RNG.uniform(400, 900), w67EC=RNG.choice((0, 10, 37, 38, 1000, 60000)),
                 b5DB8=RNG.choice((0, 1, 1, 2)), b5BE2=RNG.choice((0, 1)), b8BA1=RNG.choice((0, 1, 1, 3)),
                 b3158=RNG.choice((0, 1)), b8910=RNG.choice((0, 0, 1)), b3202=RNG.choice((0, 1)),
                 b65C0=RNG.choice((0, 1)), b647C=RNG.choice((0, 1)),
                 f7F10=RNG.choice((0.0, 1.0, 0.5, 0.997, 0.99, RNG.random())), f7F14=RNG.uniform(0, 0.1),
                 f7F20=RNG.uniform(5, 20), f7F28=RNG.uniform(-10, 45), f7F30=RNG.uniform(0, 30),
                 f7F38=RNG.uniform(0, 9), b7F64=RNG.choice((0, 1)), b7F65=RNG.choice((0, 1)))
        if RNG.random() < 0.3:
            c['f65FC'] = RNG.uniform(0, 2)
        run_FCA2(e, c)
    # 8. the branches that the shipped calibration closes, on patched copies (model must still hold)
    img = bytearray(ROM)
    img[0xC1491] = 1
    struct.pack_into('>f', img, 0xD2AF4, 15.0)
    struct.pack_into('>f', img, 0xD2AF8, 18.0)
    struct.pack_into('>f', img, 0xD2AD8, 0.01)
    img = bytes(img)
    e2 = new_emu(img)
    kk = cals(img)
    for _ in range(1500):
        c = base_FCA2()
        c.update(f6624=RNG.uniform(500, 4000), f65FC=RNG.uniform(0, 30), f6350=RNG.uniform(0, 110),
                 b5DB8=RNG.choice((0, 1)), b5BE2=RNG.choice((0, 1)), f7F10=RNG.choice((0.0, 1.0, 0.5, 0.999, 1.004)),
                 f7F20=RNG.uniform(8, 18), f7F28=RNG.uniform(5, 25), b7F65=RNG.choice((0, 1)),
                 f7F14=RNG.uniform(0, 0.06), b8910=RNG.choice((0, 1)))
        run_FCA2(e2, c, img, kk, tag='0x03FCA2 patched cal')
    print('  dead by calibration in the three bins (exercised on a patched copy, model holds):')
    print('    byte 0x0C1491 = 0 -> [7F30] = [7F24], so [7F20] (0x0ADB9C / 0x0D2AE8, [5DB8], k) never reaches [7F1C];')
    print('    0x0D2AF4 = 0x0D2AF8 = 69.65 -> the min with [7F34] and byte [5BE2] change nothing below 69.65;')
    print('    0x0D2AD8 = 0.0 -> [7F14] cannot rise above its start; RAM zero + the [7F65] != 1 branch make it 0.0')
    # 9. the three bins on the coast grid
    print('  [7F18] on a warm closed-throttle coast ([6350] = 90, [65C0] = 0, [7F38] = 0, [8BA1] = 0), by x and [65FC]:')
    print('    x      ' + '  '.join('%-22s' % ('%s [65FC]=5 / 60' % nm) for nm, _ in BINS))
    for rpm in (800.0, 1200.0, 1400.0, 1600.0, 1800.0, 2000.0, 3000.0, 5000.0):
        row = []
        for nm, rom in BINS:
            er = new_emu(rom)
            vals = []
            for spd in (5.0, 60.0):
                c = base_FCA2()
                c.update(f6624=rpm, f65FC=spd)
                o = run_FCA2(er, c, rom, tag='0x03FCA2 three bins')
                vals.append(o['f7F18'])
            row.append('%-22s' % ('%.2f / %.2f' % tuple(vals)))
            if nm != 'stock':
                assert close(vals[1], max(11.9921875, interp1(0x0ADB38, rpm, rom)))
                assert vals[0] == 11.9921875                 # 5 km/h is below the 8.05 enable
            else:
                assert close(vals[0], max(11.9921875, interp1(0x0ADB38, rpm, rom)))   # stock enable is 4.0
        print('    %-6g ' % rpm + '  '.join(row))


def test_init(e):
    print('\n0x0402D6 (init) and 0x0402E4 (reset on [65F6] == 1)')
    fresh(e)
    pokef(e, A(0x7F20), 3.0)
    run(e, 0x0402D6, check_saved=False)
    assert peek(e, A(0x7F60), 2) == 0xFFFF and peekf(e, A(0x7F20)) == f32(ROM, 0xD2AE8)
    assert set(e.writes) == wset([(A(0x7F60), 2), (A(0x7F20), 4)])
    count('0x0402D6')
    # 0x0402D6 has no rts: it falls through into 0x0402E4, so with [65F6] == 1 the init call resets as well
    assert u16(ROM, 0x0402E2) == 0xF587 and u16(ROM, 0x0402E4) == 0x4F22
    fresh(e)
    poke(e, A(0x65F6), 1, 1)
    pokef(e, A(0x6350), 90.0)
    pokef(e, A(0x7F28), 33.0)
    poke(e, A(0x7F65), 1, 1)
    poke(e, A(0x7F62), 1, 7)
    run(e, 0x0402D6, check_saved=False)
    assert peekf(e, A(0x7F28)) == peekf(e, A(0x7F2C)) == 11.9921875 and peek(e, A(0x7F65), 1) == 0
    assert peek(e, A(0x7F60), 2) == 0xFFFF and peek(e, A(0x7F62), 1) == 0 and peekf(e, A(0x7F3C)) == 1.0
    count('0x0402D6')
    for b65f6 in (0, 1, 2):
        for b65c0 in (0, 1):
            for ect in (20.0, 90.0):
                fresh(e)
                poke(e, A(0x65F6), 1, b65f6)
                poke(e, A(0x65C0), 1, b65c0)
                pokef(e, A(0x6350), ect)
                pokef(e, A(0x7F28), 33.0)
                poke(e, A(0x7F65), 1, 1)
                poke(e, A(0x7F62), 1, 7)
                run(e, 0x0402E4, check_saved=False)
                if b65f6 == 1:
                    v, _ = model_0314(dict(b647C=0, b65C0=b65c0, f6350=ect))
                    assert close(peekf(e, A(0x7F2C)), v) and peekf(e, A(0x7F28)) == peekf(e, A(0x7F2C))
                    assert peekf(e, A(0x7F3C)) == 1.0 and peek(e, A(0x7F65), 1) == 0 and peek(e, A(0x7F62), 1) == 0
                    assert set(e.writes) == wset([(A(0x7F2C), 4), (A(0x7F28), 4), (A(0x7F3C), 4), (A(0x7F65), 1),
                                                  (A(0x7F62), 1)])
                else:
                    assert not e.writes
                count('0x0402E4')
    print('  0x0402D6: word [7F60] = 0xFFFF, [7F20] = 0x0D2AE8.  0x0402E4, only when byte [65F6] == 1: [7F62] = 0, '
          '0x040314, [7F28] = [7F2C], [7F3C] = 1.0, [7F65] = 0')


# ================================================================== the coast sequence, three bins
def test_coast():
    print('\nclosed-throttle coast, chain 0x03FBBC -> 0x03FCA2 -> 0x04004A tail -> 0x03F368 -> SSM 0x05D37E')
    print('  ([6350] = 90, [65FC] = 60, [7F48] = 28.5 held, RAM zero otherwise; [7EC0] = [7EC4] = 69.65, [7EE4] = -20;')
    print('   one 0x03FBBC call per pass is an ASSUMPTION of this sequence: the two task rates are not established)')
    for nm, rom in BINS:
        e = new_emu(rom)
        fresh(e)
        e.init = bytearray(b'\x01' * len(e.init))
        e.ram_f32(A(0x7F10), 1.0)
        e.ram_f32(A(0x7F28), 11.9921875)
        e.ram_f32(A(0x7F48), 28.5)
        for a, v in ((0x7EC0, K6965), (0x7EC4, K6965), (0x7EE4, -20.0), (0x6350, 90.0), (0x6354, 90.0),
                     (0x65FC, 60.0), (0x63F8, 0.25)):
            e.ram_f32(A(a), v)
        e.ram_u16(A(0x67EC), 5000)
        im = DT.read_table(rom, 0x0ADB38)['values']
        plan = [(0, 2500.0)] * 3 + [(1, 2500.0)] * 70 + [(1, 1700.0)] * 3 + [(1, 1500.0)] * 3 + [(0, 2500.0)] * 70
        log = []
        for i, (b85, rpm) in enumerate(plan):
            e.ram_u8(A(0x85D7), b85)
            e.ram_f32(A(0x6624), rpm)
            run(e, 0x03FBBC, check_saved=False)
            run(e, 0x03FCA2)
            run(e, 0x04024A, check_saved=False, regs_extra={12: 0xFFFF7F60}, stop_at=(0x040284,))
            run(e, 0x03F368, check_saved=False)
            run(e, 0x05D37E, check_saved=False)
            byte = e.R[0] & 0xFF
            k, f18, f0c, f90 = (e.read_f32(A(x)) for x in (0x7F10, 0x7F18, 0x7F0C, 0x7E90))
            log.append((i, b85, rpm, k, f18, f0c, f90, byte))
        for i in (2, 3, 4, 35, 66, 67, 68, 72, 75, 78, 79, 110, 143, 148):
            _, b85, rpm, k, f18, f0c, f90, byte = log[i]
            print('  %-6s pass %3d [85D7]=%d x=%-5g k=%.4f [7F18]=%6.3f [7F0C]=%6.3f [7E90]=%6.3f SSM byte %3d = %5.1f deg'
                  % (nm, i, b85, rpm, k, f18, f0c, f90, byte, byte * 0.5 - 64))
        # k reaches 0 after 65 calls with [85D7] == 1; then [7F0C] = [7F18] = record value
        assert log[2][5] == 28.5 and log[2][3] == 1.0
        assert abs(log[67][3]) < 1e-6 and close(log[67][5], log[67][4]) and close(log[67][4], im[-1])
        assert close(log[72][6], im[-1])
        assert log[72][7] == int((im[-1] + 64) / 0.5 + 0.5)
        assert close(log[75][5], interp1(0x0ADB38, 1700.0, rom)) and close(log[78][5], interp1(0x0ADB38, 1500.0, rom))
        assert log[-1][5] == 28.5 and log[-1][3] == 1.0
        for i in range(4, 67):                                  # monotone slide between the two ends
            assert log[i][5] <= log[i - 1][5] + 1e-6
        count('coast sequence', len(plan))
    print('  20.19c / 20.19e: 20.08 -> SSM byte 168 = 20.0 deg;  stock: 23.95 -> byte 176 = 24.0 deg')
    # the one-call jump of k (0x03FBBC, x >= 6000 with k at an end): the slide is skipped
    for x0, want in ((6000.0, 0), (5999.0, 64)):
        e = new_emu()
        fresh(e)
        e.init = bytearray(b'\x01' * len(e.init))
        for a, v in ((0x7F10, 1.0), (0x7F28, 11.9921875), (0x7F48, 28.5), (0x6350, 90.0), (0x6354, 90.0),
                     (0x65FC, 60.0), (0x63F8, 0.25), (0x6624, x0)):
            e.ram_f32(A(a), v)
        e.ram_u16(A(0x67EC), 5000)
        e.ram_u8(A(0x85D7), 1)
        first = None
        for i in range(70):
            run(e, 0x03FBBC, check_saved=False)
            run(e, 0x03FCA2)
            run(e, 0x04024A, check_saved=False, regs_extra={12: 0xFFFF7F60}, stop_at=(0x040284,))
            if first is None and e.read_f32(A(0x7F10)) == 0.0:
                assert e.read_f32(A(0x7F0C)) == e.read_f32(A(0x7F18)) and close(e.read_f32(A(0x7F18)), 20.078125)
                first = i
        assert first == want, (x0, first)
        count('coast k jump', 70)
    print('  20.19c, [85D7] = 1 from k = 1: x = 6000 -> k = 0 and [7F0C] = [7F18] = 20.08 after ONE 0x03FBBC call; '
          'x = 5999 -> after 65 calls')


# ================================================================== the gate byte [8EDC] in the three callers
_CENSUS = None


def census():
    global _CENSUS
    if _CENSUS is None:
        _CENSUS = {int(f['entry'], 16): f for f in json.load(open(os.path.join(
            REPO, 'disassembly', 'maps', 'function_census.json')))['functions']}
    return _CENSUS


def calls_of(entry, gate, r0map=None, ram=None):
    """run entry with EVERY callee the census lists replaced by a recording stub; returns the call order"""
    e = E.Emu(ROM)
    e.init = bytearray(b'\x01' * len(e.init))
    log = []
    for c in census()[entry]['callees']:
        t = int(c, 16)
        e.stub(t, r0=(r0map or {}).get(t, 0), fn=lambda emu, t=t: log.append(t))
    e.ram_u8(A(0x8EDC), gate)
    for a, v in (ram or {}).items():
        e.ram_u8(a, v)
    e.writes.clear()
    assert e.call(entry, regs={4: 0}) == 'return'
    return log, {a for a in e.writes if a < A(0xBE00)}


def test_gate():
    print('\nthe gate byte [8EDC] in the three callers (every callee stubbed and recorded; the gate itself is decoded in')
    print('revlim_freeze_gate_trace.txt: zero after every reset, made non-zero at most once per reset, before 0x047C40)')
    # bytes: each caller loads the literal 0xFFFF8EDC, reads the byte and tests it for zero before anything else
    assert ROM[0x047C66:0x047C70] == bytes.fromhex('D226' '6620' '626C' '2228' '8967') and u32(ROM, 0x047D00) == A(0x8EDC)
    assert ROM[0x04AA5C:0x04AA66] == bytes.fromhex('D295' '6620' '2668' '8901' 'A1FD') and u32(ROM, 0x04ACB4) == A(0x8EDC)
    assert ROM[0x049086:0x049090] == bytes.fromhex('D211' '6620' '626C' '2228' '892B') and u32(ROM, 0x0490CC) == A(0x8EDC)
    gates = (0x00, 0x01, 0x5A, 0xA5, 0xFE, 0xFF)
    # 0x047C40: the init.  0x006BC4(17) is stubbed to return 2 (bit 1 set: 047D4E takes the straight-line path)
    for g in gates:
        log, w = calls_of(0x047C40, g, r0map={0x006BC4: 2})
        if g == 0:
            assert 0x0402D6 in log and 0x04F574 in log and log.index(0x0402D6) < log.index(0x04F574), g
            n0 = len(log)
        else:
            assert 0x0402D6 not in log and 0x04F574 not in log, hex(g)
            pre = [0x006B5A, 0x0067DC, 0x05AA74]                    # the three calls before the gate test (047C50..047C62)
            assert log == pre + ([0x022724, 0x021F4A, 0x03E6B8, 0x03E6E0, 0x09E178, 0x0A67CC, 0x05AA9A, 0x05B1F6, 0x05CAD8,
                                  0x05AEB8, 0x091368, 0x028200] if g == 0xFF else
                                 [0x02271C, 0x05AA9A, 0x05B1F6, 0x05CAD8, 0x05CA22, 0x05B0A0]), (hex(g), log)
        count('gate 0x047C40')
    log, _ = calls_of(0x047C40, 0, r0map={0x006BC4: 0})          # bit 1 clear on both reads: the 047D68 block runs
    assert 0x00FACA in log and 0x0402D6 in log and 0x04F574 in log    # (the stub returns; whether 0x00FACA does is
    count('gate 0x047C40')                                            #  not decoded here)
    print('  0x047C40: [8EDC] == 0 -> %d calls, 0x0402D6 and 0x04F574 among them in that order; [8EDC] = 01 / 5A / A5 / '
          'FE -> 3 + 6 calls (0x02271C ..), FF -> 3 + 12 calls (0x022724 ..);' % n0)
    print('            neither non-zero list holds 0x0402D6 or 0x04F574: on such a start [85D7] [8731] [85D4] keep the '
          'reset zero fill')
    # 0x04AA58: the caller of 0x03FCA2
    for g in gates:
        log, w = calls_of(0x04AA58, g)
        if g == 0:
            idx = [log.index(t) for t in (0x03FCA2, 0x04004A, 0x03F00C, 0x03F368)]
            assert idx == sorted(idx), idx
        else:
            assert not log and not w, hex(g)
        count('gate 0x04AA58')
    print('  0x04AA58: [8EDC] == 0 -> 0x03FCA2, 0x04004A, 0x03F00C, 0x03F368 in that order; any non-zero value -> '
          'no call, no RAM write')
    # 0x04907C: the caller of 0x03FBBC and 0x04F2FC
    for g in gates:
        for b8320 in (0x00, 0x10, 0x11):
            log, w = calls_of(0x04907C, g, ram={A(0x8320): b8320})
            if g == 0:
                assert log.index(0x03FBBC) < log.index(0x0402E4) < log.index(0x04F2FC), g
            else:
                assert 0x03FBBC not in log and 0x04F2FC not in log and 0x0402E4 not in log, hex(g)
                assert w == ({A(0x8320)} if g == 0xFF else set()), (hex(g), sorted(w))
            count('gate 0x04907C')
    print('  0x04907C: [8EDC] == 0 -> 0x03FBBC, then 0x0402E4, then 0x04F2FC; non-zero -> neither is called (0xFF: '
          'only byte [8320] is written)')
    # consequence for the flag on a start with a non-zero gate: no init, no run-time writer
    e = new_emu()
    fresh(e)
    e.init = bytearray(b'\x01' * len(e.init))
    assert e.read_u8(A(0x85D7)) == 0 and e.read_u8(A(0x8731)) == 0 and e.read_u16(A(0x85D4)) == 0


# ================================================================== 0x03FBBC: the blend weight k = [7F10]
def model_FBBC(k, x, spd, b85, rom=ROM):
    """written from the bytes 03FBD4..03FC94 (T-bit senses in the analysis file)"""
    c0, c4, c8, cc, dn, up = (f32(rom, a) for a in (0xD2AC0, 0xD2AC4, 0xD2AC8, 0xD2ACC, 0xD2AD0, 0xD2AD4))
    at_end = (not outside(k, 0.0, 0.00390625)) or (not outside(k, 1.0, 0.00390625))
    if b85 == 1:
        jump = at_end and (((not fgt(c0, x)) and b85 == 0) or ((not fgt(c4, x)) and b85 == 1)
                           or (not fgt(c8, spd)) or fgt(cc, spd))
        new = 0.0 if jump else rz_sub(k, dn)
    else:
        jump = at_end and (((not fgt(c0, x)) and b85 == 0) or ((not fgt(c4, x)) and b85 == 1)
                           or (not fgt(c8, spd)) or fgt(cc, spd))
        new = 1.0 if jump else rz_add(k, up)
    return min(max(new, 0.0), 1.0)


def test_FBBC(e):
    print('\n0x03FBBC (the blend weight k = [7F10]; contract in overrun_timing_trace.txt, re-run here for the jump)')
    n = 0
    for b85 in (0, 1, 2, 0xFF):
        for k in (0.0, 0.003, 0.0039, 0.004, 0.0156, 0.5, 0.99, 0.996, 0.997, 1.0):
            for x in (800.0, 2500.0, b2f(f2b(6000.0) - 1), 6000.0, 6800.0):
                for spd in (-0.1, 0.0, 60.0, b2f(f2b(200.0) - 1), 200.0):
                    fresh(e)
                    pokef(e, A(0x7F10), k)
                    pokef(e, A(0x6624), x)
                    pokef(e, A(0x65FC), spd)
                    poke(e, A(0x85D7), 1, b85)
                    run(e, 0x03FBBC)
                    want = model_FBBC(qf(k), qf(x), qf(spd), b85)
                    assert close(peekf(e, A(0x7F10)), want, 1e-6), (b85, k, x, spd, peekf(e, A(0x7F10)), want)
                    assert set(e.writes) == wset([(A(0x7F10), 4)])
                    assert e.uninit_reads <= {A(0x7F10), A(0x6624), A(0x65FC), A(0x85D7)}
                    n += 1
    count('0x03FBBC', n)
    # the jump, in plain cases
    for x, want in ((5999.0, 1.0 - f32(ROM, 0xD2AD0)), (6000.0, 0.0)):
        fresh(e)
        pokef(e, A(0x7F10), 1.0)
        pokef(e, A(0x6624), x)
        pokef(e, A(0x65FC), 60.0)
        poke(e, A(0x85D7), 1, 1)
        run(e, 0x03FBBC)
        assert close(peekf(e, A(0x7F10)), want, 1e-6), (x, peekf(e, A(0x7F10)))
    print('  %d cases equal the model.  [85D7] == 1: k steps down by 0x0D2AD0, EXCEPT when k is within 0.0039 of 0 or 1'
          % n)
    print('  and (x >= 0x0D2AC4 = 6000 or [65FC] >= 200 or [65FC] < 0): then k = 0.0 in that one call.  [85D7] != 1: '
          'the same toward 1.0')
    print('  (the x test there is x >= 0x0D2AC0 = 6000 and needs [85D7] == 0).  k = 1, x = 5999 -> 0.9844; x = 6000 -> 0.0')


# ================================================================== 0x04FBE0 and 0x04F574
def model_FBE0(c, rom=ROM):
    x = c['f8584']
    if c['b65CA'] == 1:
        lo, hi = f32(rom, 0xC3444), f32(rom, 0xC344C)
    else:
        lo, hi = f32(rom, 0xC3448), f32(rom, 0xC3450)
    b31 = c['b8731']
    w = wset([(A(0x85D4), 2), (A(0x85D7), 1)])
    if fgt(lo, x):                                        # 04FC06: T = (lo > [8584])
        b31 = 1
        w.add(A(0x8731))
    elif not fgt(hi, x):                                  # 04FC12: T = (hi > [8584]) keeps
        b31 = 0
        w.add(A(0x8731))
    cnt = min(c['w85D4'] + 1, 0xFFFF) if b31 == 1 else 0
    sx = lambda v: (v | 0xFFFF0000) if v & 0x8000 else v      # noqa: E731   mov.w loads sign-extend
    flag = 1 if (b31 == 1 and sx(cnt) >= sx(u16(rom, 0xC30B0))) else 0     # 04FC40 cmp/hs: unsigned
    return dict(b8731=b31, w85D4=cnt, b85D7=flag), w


def test_FBE0(e):
    print('\n0x04FBE0 (the run-time writer of byte [85D7])')
    lo, hi = f32(ROM, 0xC3444), f32(ROM, 0xC344C)
    xs = (-5.0, 0.0, b2f(f2b(lo) - 1), lo, b2f(f2b(lo) + 1), 0.1, b2f(f2b(hi) - 1), hi, b2f(f2b(hi) + 1), 0.5, 40.0,
          float('nan'))
    for x in xs:
        for b65ca in (0, 1, 2):
            for b31 in (0, 1, 2):
                for cnt in (0, 1, 2, 3, 4, 0x7FFE, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF):
                    c = dict(f8584=qf(x), b65CA=b65ca, b8731=b31, w85D4=cnt)
                    fresh(e)
                    pokef(e, A(0x8584), x)
                    poke(e, A(0x65CA), 1, b65ca)
                    poke(e, A(0x8731), 1, b31)
                    poke(e, A(0x85D4), 2, cnt)
                    poke(e, A(0x85D7), 1, 0x77)
                    run(e, 0x04FBE0, check_saved=False)
                    want, w = model_FBE0(c)
                    got = dict(b8731=peek(e, A(0x8731), 1), w85D4=peek(e, A(0x85D4), 2), b85D7=peek(e, A(0x85D7), 1))
                    assert got == want, (c, got, want)
                    assert set(e.writes) == w, (c, sorted(hex(v) for v in set(e.writes) ^ w))
                    assert e.uninit_reads <= {A(0x8584), A(0x65CA), A(0x8731), A(0x85D4)}
                    count('0x04FBE0')
    print('  [8731] := 1 when %.6g > [8584]; := 0 when NOT (%.6g > [8584]); else kept  (both cal pairs equal)'
          % (lo, hi))
    print('  word [85D4] = sat16([85D4] + 1) while [8731] == 1, else 0;  [85D7] = 1 iff [8731] == 1 and [85D4] >= 3')
    # sequence from the init state
    fresh(e)
    e.init = bytearray(b'\x01' * len(e.init))
    run(e, 0x04F574, check_saved=False)
    assert e.read_u8(A(0x85D7)) == 1 and e.read_u8(A(0x8731)) == 1 and e.read_u16(A(0x85D4)) == 3
    assert [e.read_u8(A(0x8730 + i)) for i in range(4)] == [1, 1, 1, 1] and e.read_u8(A(0x873B)) == 1
    count('0x04F574')
    seq = [0.0, 0.0, 0.1, 0.3, 0.1, 0.0005, 0.0, 0.0, 0.0, 0.0, 0.2, 0.0, 0.0, 0.0]
    out = []
    for x in seq:
        e.ram_f32(A(0x8584), x)
        run(e, 0x04FBE0, check_saved=False)
        out.append(e.read_u8(A(0x85D7)))
    print('  0x04F574 (init): [85D7] = 1, [8731] = 1, word [85D4] = word 0x0C30B0 = 3')
    print('  then [8584] =', seq)
    print('       [85D7] =', out)
    assert out == [1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1], out
    print('  -> set on the 3rd consecutive call with [8731] == 1; a value between 0.001 and 0.252 neither latches nor')
    print('     clears [8731], but it does count while the latch is set (test_audit A)')


# ================================================================== 0x0BDD9C inverse 2-D lookup
TYPES = {0x00: ('f', 4), 0x04: ('B', 1), 0x08: ('H', 2), 0x0C: ('b', 1), 0x10: ('h', 2)}


def build_record(e, base, n4, n8, tc, ax4, ax8, cells, scale=1.0, bias=0.0):
    """a 2-D record in RAM: +0 word n4, +2 word n8, +4 axis4, +8 axis8, +12 data, +16 typecode, +20 scale, +24 bias"""
    a4, a8, dp = base + 0x40, base + 0x100, base + 0x200
    e.ram_u16(base, n4)
    e.ram_u16(base + 2, n8)
    e.ram_u32(base + 4, a4)
    e.ram_u32(base + 8, a8)
    e.ram_u32(base + 12, dp)
    e.ram_u8(base + 16, tc)
    e.ram_u8(base + 17, 0)
    e.ram_u16(base + 18, 0)
    e.ram_f32(base + 20, scale)
    e.ram_f32(base + 24, bias)
    for i, v in enumerate(ax4):
        e.ram_f32(a4 + 4 * i, v)
    for i, v in enumerate(ax8):
        e.ram_f32(a8 + 4 * i, v)
    ch, w = TYPES[tc]
    for j in range(n8):
        for i in range(n4):
            v = cells[j][i]
            if ch == 'f':
                e.ram_f32(dp + (j * n4 + i) * 4, v)
            elif w == 1:
                e.ram_u8(dp + j * n4 + i, v & 0xFF)
            else:
                e.ram_u16(dp + (j * n4 + i) * 2, v & 0xFFFF)


def model_inverse(ax4, ax8, cells, tc, scale, bias, target, y):
    """0x0BDD9C: the +4-axis coordinate at which the record, interpolated on the +8 axis at y, equals target.
    Cells are compared in RAW units (target converted with (target - bias) / scale unless typecode 0)."""
    n4, n8 = len(ax4), len(ax8)
    j = n8 - 1
    while j >= 0 and ax8[j] > y:                       # 0BDDC2: walk down while axis8[j] > y
        j -= 1
    if j < 0:
        j, fj = 0, 0.0
    elif j >= n8 - 1:
        j, fj = n8 - 1, 0.0
    else:
        fj = (ax8[j] - y) / (ax8[j] - ax8[j + 1])
    t = target if tc == 0 else (target - bias) / scale
    row = []
    for i in range(n4):
        v = float(cells[j][i])
        if fj != 0.0:
            v = v + (float(cells[j + 1][i]) - v) * fj
        row.append(v)
    idx, frac = None, 0.0
    vmax = vmin = row[0]
    imax = imin = 0
    if row[0] == t:
        idx = 0
    else:
        for i in range(1, n4):
            cur, prev = row[i], row[i - 1]
            if (not (t > cur) and t > prev) or (not (cur > t) and prev > t):
                idx, frac = i - 1, (t - prev) / (cur - prev)
                break
            if cur > vmax:
                vmax, imax = cur, i
            elif vmin > cur:
                vmin, imin = cur, i
    if idx is None:
        idx, frac = (imin if vmax > t else imax), 0.0
    r = ax4[idx]
    if frac != 0.0:
        r = r + (ax4[idx + 1] - ax4[idx]) * frac
    return r


def test_BDD9C(e):
    print('\n0x0BDD9C (inverse 2-D lookup: record, fr4 = target VALUE, fr5 = +8-axis coordinate -> +4-axis coordinate)')
    # a. the definition-named record
    t = DT.read_table(ROM, 0x0AF2D4)
    ax4, ax8 = t['axes']['y'], t['axes']['x']
    raw = [[u16(ROM, u32(ROM, 0x0AF2D4 + 12) + 2 * (j * len(ax4) + i)) for i in range(len(ax4))]
           for j in range(len(ax8))]
    sc, bi = t['scale'], t['bias']
    n = 0
    for rpm in (500.0, 800.0, 1000.0, 2500.0, 3000.0, 6400.0, 6450.0, 6475.0, 6500.0, 7000.0):
        for ped in (0.0, 0.0005, 0.1, 0.25, 0.5, 3.0, 8.0, 20.0, 50.0, 73.0, 80.0, 100.0):
            tq = interp2(0x0AF2D4, ped, rpm)
            for target in (tq, tq * 0.5, -1.0, 0.0, 600.0):
                fresh(e)
                e.call(0x0BDD9C, regs={4: 0x0AF2D4}, fregs={4: target, 5: rpm})
                got = e.fr(0)
                want = model_inverse(ax4, ax8, raw, 0x08, sc, bi, qf(target), qf(rpm))
                assert close(got, want, 2e-3), (rpm, ped, target, got, want)
                assert not e.writes                       # no RAM outside its frame
                n += 1
            # round trip where the row is strictly rising at this pedal
            fresh(e)
            e.call(0x0BDD9C, regs={4: 0x0AF2D4}, fregs={4: tq, 5: rpm})
            j, _ = _pos(ax8, rpm)
            if ped <= 16.0:
                assert close(e.fr(0), ped, 2e-3), (rpm, ped, e.fr(0))
    count('0x0BDD9C 0x0AF2D4', n)
    for rpm in (800.0, 2500.0, 6500.0):
        e.call(0x0BDD9C, regs={4: 0x0AF2D4}, fregs={4: 0.0, 5: rpm})
        assert e.fr(0) == 0.0
    print('  on 0x0AF2D4: %d cases equal the model; target 0.0 returns pedal 0.0 exactly at every engine speed;' % n)
    print('  forward 0x0BE8E4 then inverse returns the pedal (checked for pedal <= 16 %)')
    # b. synthetic records of every cell type, monotone and not
    base = A(0x9000)
    n = 0
    for tc in (0x00, 0x04, 0x08, 0x0C, 0x10):
        for trial in range(120):
            n4, n8 = RNG.randint(2, 7), RNG.randint(1, 5)
            ax4 = sorted(RNG.sample(range(0, 400), n4))
            ax8 = sorted(RNG.sample(range(100, 900), n8))
            lo, hi = {0x00: (-50, 50), 0x04: (0, 255), 0x08: (0, 60000), 0x0C: (-128, 127),
                      0x10: (-30000, 30000)}[tc]
            mode = trial % 3
            cells = []
            for j in range(n8):
                if mode == 0:
                    row = sorted(RNG.sample(range(lo, hi + 1), n4))
                elif mode == 1:
                    row = sorted(RNG.sample(range(lo, hi + 1), n4), reverse=True)
                else:
                    row = [RNG.randint(lo, hi) for _ in range(n4)]
                cells.append([float(v) for v in row] if tc == 0 else row)
            scale, bias = (1.0, 0.0) if tc == 0 else (RNG.choice((0.5, 0.0078125, 2.0)), RNG.choice((0.0, -20.0)))
            fresh(e)
            e.init = bytearray(b'\x01' * len(e.init))
            build_record(e, base, n4, n8, tc, [float(v) for v in ax4], [float(v) for v in ax8], cells, scale, bias)
            for _ in range(6):
                y = RNG.choice((ax8[0] - 5.0, ax8[-1] + 5.0, float(RNG.choice(ax8)), RNG.uniform(ax8[0], ax8[-1])))
                phys = lambda v: v if tc == 0 else v * scale + bias      # noqa: E731
                target = RNG.choice((phys(RNG.uniform(lo, hi)), phys(float(cells[0][0])), phys(lo - 3.0),
                                     phys(hi + 3.0), phys(float(RNG.choice(RNG.choice(cells))))))
                e.call(0x0BDD9C, regs={4: base}, fregs={4: target, 5: y})
                got = e.fr(0)
                want = model_inverse([float(v) for v in ax4], [float(v) for v in ax8], cells, tc, scale, bias,
                                     qf(target), qf(y))
                if not close(got, want, 5e-3):
                    # a bracket decided by the last bit of an interpolated cell: accept either neighbour bracket
                    alt = [model_inverse([float(v) for v in ax4], [float(v) for v in ax8], cells, tc, scale, bias,
                                         qf(target) + d, qf(y)) for d in (-1e-3, 1e-3)]
                    assert any(close(got, a, 5e-3) for a in alt), (tc, cells, ax4, ax8, target, y, got, want)
                n += 1
    count('0x0BDD9C synthetic', n)
    print('  synthetic records in RAM, cell types float32 / uint8 / uint16 / int8 / int16, rising, falling and '
          'unordered rows: %d cases equal the model' % n)
    # c. no bracket and the row minimum / maximum occurs more than once: the FIRST index is returned
    #    (0BE022 / 0BE02C are strict compares, so a later equal cell never replaces the running index)
    n = 0
    for tc in (0x00, 0x04, 0x08, 0x0C, 0x10):
        for trial in range(40):
            n4 = RNG.randint(3, 7)
            ax4 = [float(v) for v in sorted(RNG.sample(range(0, 400), n4))]
            lo_, hi_ = {0x00: (-50, 50), 0x04: (10, 240), 0x08: (10, 60000), 0x0C: (-100, 100),
                        0x10: (-30000, 30000)}[tc]
            row = [RNG.randint(lo_, hi_) for _ in range(n4)]
            a, b = sorted(RNG.sample(range(n4), 2))
            ext = (min(row) - 1) if trial % 2 == 0 else (max(row) + 1)     # a tied extreme at indices a < b
            row[a] = row[b] = ext
            cells = [[float(v) for v in row] if tc == 0 else row]
            fresh(e)
            e.init = bytearray(b'\x01' * len(e.init))
            build_record(e, base, n4, 1, tc, ax4, [500.0], cells, 1.0, 0.0)
            target = float(ext - 2) if trial % 2 == 0 else float(ext + 2)  # outside the row: no bracket
            e.call(0x0BDD9C, regs={4: base}, fregs={4: target, 5: 500.0})
            assert e.fr(0) == ax4[a], (tc, row, target, e.fr(0), ax4)
            assert e.fr(0) == model_inverse(ax4, [500.0], cells, tc, 1.0, 0.0, target, 500.0)
            n += 1
    count('0x0BDD9C ties', n)
    print('  no bracket with the row minimum (target below the row) or maximum (target above it) tied at two indices: '
          'the first index is returned, %d cases' % n)
    # d. a flat stretch: a target equal to a plateau returns the FIRST breakpoint of the plateau (bracket
    #    row[i-1] < t <= row[i] with fraction 1.0), not the coordinate the forward lookup started from
    fresh(e)
    e.init = bytearray(b'\x01' * len(e.init))
    build_record(e, base, 5, 1, 0x00, [0.0, 10.0, 20.0, 30.0, 40.0], [500.0], [[0.0, 5.0, 9.0, 9.0, 9.0]])
    e.call(0x0BDD9C, regs={4: base}, fregs={4: 9.0, 5: 500.0})
    assert e.fr(0) == 20.0, e.fr(0)
    count('0x0BDD9C ties')
    print('  plateau: row 0 / 5 / 9 / 9 / 9 on axis 0 / 10 / 20 / 30 / 40, target 9 -> 20 (the first angle of the plateau)')
    print('  (first bracket from the +4 axis start; no bracket: +4 breakpoint of the row minimum if target < row max, '
          'else of the row maximum; never extrapolates)')


# ================================================================== 0x0BD68C / 0x0BCB2A / 0x0BCD46 / 0x0BCBBA, r4 = 0
def ck(bits):
    s = lambda v: v - 0x10000 if v & 0x8000 else v     # noqa: E731
    return (~(s(bits >> 16) + s(bits & 0xFFFF))) & 0xFFFF


def poke_rec8(e, a, x, valid=True):
    b = f2b(x)
    poke(e, a, 4, b)
    c = ck(b) if valid else (ck(b) ^ 0x1234)
    poke(e, a + 4, 2, c)
    poke(e, a + 6, 2, c)


def flow(e, n, start):
    """0x0717B2(n): byte [979D] = sat8([979D] + 1) if it equals n, else 0xFF"""
    return min(start + 1, 0xFF) if start == n else 0xFF


def test_chain_units(e):
    print('\nthe cells between the pedal request and [85D7] (r4 = 0 entries, callees from ROM)')
    t = DT.read_table(ROM, 0x0AF2D4)
    ax4, ax8 = t['axes']['y'], t['axes']['x']
    raw = [[u16(ROM, u32(ROM, 0x0AF2D4 + 12) + 2 * (j * len(ax4) + i)) for i in range(len(ax4))]
           for j in range(len(ax8))]
    zt = DT.read_table(ROM, 0x0AF328)
    # --- 0x0BD68C(0): [8584]
    for tq in (0.0, 0.004, 1.2, 2.5, 60.0, 194.4, 400.0, -3.0):
        for rpm in (700.0, 2500.0, 6480.0):
            for b65c5 in (0, 1, 2):
                for b5e94 in (0, 3):
                    for f979 in (17, 4):
                        fresh(e)
                        pokef(e, A(0x8574), tq)
                        pokef(e, A(0x85A0), rpm)
                        poke(e, A(0x65C5), 1, b65c5)
                        poke(e, A(0x5E94), 1, b5e94)
                        poke(e, A(0x979D), 1, f979)
                        run(e, 0x0BD68C, regs_extra={4: 0})
                        # 0BD70E: record 0x0AF2D4 if 0x022CF4() != 0 or [5E94] >= byte 0x0F8A87 (0): always here
                        want = model_inverse(ax4, ax8, raw, 0x08, t['scale'], t['bias'], qf(tq), qf(rpm))
                        got = peekf(e, A(0x8584))
                        assert close(got, want, 2e-3), (tq, rpm, got, want)
                        assert peek(e, A(0x86B4), 4) == (~peek(e, A(0x8584), 4)) & M32
                        assert peek(e, A(0x878C), 4) == 0x0AF2D4 and peek(e, A(0x8790), 4) == 0x0AF328
                        assert peek(e, A(0x979D), 1) == flow(e, 17, f979)
                        assert set(e.writes) == wset([(A(0x8584), 4), (A(0x86B4), 4), (A(0x878C), 4), (A(0x8790), 4),
                                                      (A(0x979D), 1)])
                        assert e.uninit_reads <= {A(0x8574), A(0x85A0), A(0x65C5), A(0x5E94), A(0x979D)}
                        count('0x0BD68C')
    assert all(v == 0.0 for row in zt['values'] for v in row)
    print('  0x0BD68C(0): [8584] = 0x0BDD9C(0x0AF2D4, target [8574], +8 coordinate [85A0]); [86B4] = ~bits; the other '
          'record 0x0AF328 (all zero) needs 0x022CF4() == 0 AND [5E94] < byte 0x0F8A87 = 0: unreachable')
    # --- 0x0BCB2A(0): [8574]
    for f85dc in (0.0, 3.0, 150.0, -2.0):
        for f60ac in (0.0, 40.0, 200.0):
            for b6155 in (0, 1, 2):
                for f85c0 in (500.0, 100.0, 0.0):
                    for f979 in (10, 0):
                        fresh(e)
                        pokef(e, A(0x85DC), f85dc)
                        pokef(e, A(0x60AC), f60ac)
                        poke(e, A(0x6155), 1, b6155)
                        pokef(e, A(0x85C0), f85c0)
                        poke(e, A(0x979D), 1, f979)
                        run(e, 0x0BCB2A, regs_extra={4: 0})
                        v = fmax(f85dc, f60ac) if b6155 == 1 else f85dc
                        want = fmin(v, f85c0)
                        assert peekf(e, A(0x8574)) == want, (f85dc, f60ac, b6155, f85c0)
                        assert peek(e, A(0x8698), 4) == (~f2b(want)) & M32
                        assert set(e.writes) == wset([(A(0x8574), 4), (A(0x8698), 4), (A(0x979D), 1)])
                        assert e.uninit_reads <= {A(0x85DC), A(0x60AC), A(0x6155), A(0x85C0), A(0x979D)}
                        count('0x0BCB2A')
    print('  0x0BCB2A(0): [8574] = min(([6155] == 1 ? max([85DC], [60AC]) : [85DC]), [85C0]); [8698] = ~bits')
    # --- 0x0BCD46(0): [85DC] follows [85B8]
    up0, up1, dn = f32(ROM, 0xF8AC0), f32(ROM, 0xF8AC4), f32(ROM, 0xF8AC8)
    for tgt in (0.0, 5.0, 250.0, 380.0):
        for cur in (0.0, 5.0, 120.0, 380.0):
            for d in (0.0, 30.0, -30.0):
                for b5def in (0, 1):
                    for b8737 in (0, 1):
                        for valid in (True, False):
                            for b873b in (0, 1):
                                fresh(e)
                                pokef(e, A(0x85B8), tgt)
                                pokef(e, A(0x85BC), d)
                                poke_rec8(e, A(0x85DC), cur, valid)
                                poke(e, A(0x5DEF), 1, b5def)
                                poke(e, A(0x8737), 1, b8737)
                                poke(e, A(0x873B), 1, b873b)
                                poke(e, A(0x979D), 1, 8)
                                run(e, 0x0BCD46, regs_extra={4: 0})
                                c0 = cur if (valid and b8737 != 0) else tgt
                                if fgt(0.0, rz_sub(tgt, c0)):                 # 0BCDE0: T = (0 > target - current)
                                    want = fmax(rz_sub(rz_add(c0, d), dn), tgt)
                                else:
                                    want = fmin(rz_add(rz_add(c0, d), up0 if b5def == 0 else up1), tgt)
                                got = peekf(e, A(0x85DC))
                                assert close(got, want), (tgt, cur, d, b5def, b8737, valid, got, want)
                                assert peek(e, A(0x85E0), 2) == ck(f2b(got)) == peek(e, A(0x85E2), 2)
                                assert peek(e, A(0x8694), 4) == (~f2b(got)) & M32
                                assert peek(e, A(0x8737), 1) == (1 if b8737 == 0 else b8737)
                                assert peek(e, A(0x979D), 1) == (9 if b873b else 8)
                                count('0x0BCD46')
    print('  0x0BCD46(0): [85DC] moves toward [85B8]: up by at most [85BC] + %g, down by at most %g - [85BC] per '
          'call; = [85B8] on the first call ([8737] == 0) or when its check words are bad' % (up0, dn))
    # --- 0x0BCBBA(0): [85C0]
    for f5e60 in (0.0, 250.0, 700.0):
        for b971c in (0, 1):
            for b9704 in (0, 1):
                for b65c5 in (0, 1):
                    for gear in (0, 1, 3, 6):
                        fresh(e)
                        pokef(e, A(0x5E60), f5e60)
                        poke(e, A(0x971C), 1, b971c)
                        poke(e, A(0x9704), 1, b9704)
                        poke(e, A(0x65C5), 1, b65c5)
                        poke(e, A(0x6810), 1, gear)
                        poke(e, A(0x979D), 1, 9)
                        run(e, 0x0BCBBA, regs_extra={4: 0})
                        f14 = f32(ROM, 0xF8ABC) if b971c else f5e60
                        if b65c5 != 1:
                            want = fmax(f14, f32(ROM, 0xF8AB4))
                        elif b9704 == 0:
                            want = interp1(0x0AF1C0, float(gear))
                        else:
                            want = f32(ROM, 0xF8AB8)
                        assert close(peekf(e, A(0x85C0)), want), (f5e60, b971c, b9704, b65c5, gear)
                        assert peekf(e, A(0x8560)) == f14
                        assert peek(e, A(0x86B8), 4) == (~peek(e, A(0x85C0), 4)) & M32
                        if b65c5 == 1:
                            assert peekf(e, A(0x85C0)) == 500.0
                        count('0x0BCBBA')
    print('  0x0BCBBA(0): [85C0] = 500.0 whenever [65C5] == 1 (record 0x0AF1C0 is 500 at every gear, 0x0F8AB8 = 500);'
          ' with [65C5] != 1 it is max([5E60] or 510, 0.0)')
    # --- 0x0BCEA4(0): the request [85B8] from the pedal cell [64D8] and the engine-speed cell [679C]
    for rec in (0x0AF1D8, 0x0AF1F4, 0x0AF210):
        assert all(v == 1.0 for row in DT.read_table(ROM, rec)['values'] for v in row), hex(rec)
    n = 0
    for mode in (0, 1, 2, 3, 7):
        for b5db8 in (0, 1):
            for ped in (0.0, 0.0005, 0.3, 12.0, 60.0, 100.0):
                for rpm in (700.0, 2600.0, 6400.0):
                    for gear, f85c4, prev, flags in ((3, 500.0, 40.0, 1), (1, 50.0, 0.0, 1), (5, 500.0, 90.0, 0)):
                        fresh(e)
                        poke(e, A(0x5E94), 1, 0)
                        poke(e, A(0x6810), 1, gear)
                        poke(e, A(0x5DB8), 1, b5db8)
                        poke(e, A(0x65C5), 1, 1)
                        poke(e, A(0x5DB5), 1, mode)
                        pokef(e, A(0x679C), rpm)
                        pokef(e, A(0x64D8), ped)
                        pokef(e, A(0x65FC), 50.0)
                        pokef(e, A(0x85C4), f85c4)
                        for a in (0x85EC, 0x85F4, 0x85FC):
                            poke_rec8(e, A(a), prev)
                        for a in (0x8738, 0x8739, 0x873A):
                            poke(e, A(a), 1, flags)
                        run(e, 0x0BCEA4, regs_extra={4: 0})
                        g = float(gear)
                        c8 = fmin(interp2(0x0AF29C, rpm, g), interp2(0x0AF2D4, ped, rpm))
                        c12 = fmin(f85c4, interp2(0x0AF30C, ped, rpm))
                        c16 = fmin(interp2(0x0AF2B8, rpm, g), interp2(0x0AF2F0, ped, rpm))
                        if mode == 1 or (mode not in (2, 3) and b5db8 == 0):
                            sel = c8
                        elif mode == 2:
                            sel = c16
                        else:
                            sel = c12
                        pv = prev if flags else sel
                        assert close(peekf(e, A(0x85B8)), sel), (mode, b5db8, ped, rpm, peekf(e, A(0x85B8)), sel)
                        assert abs(peekf(e, A(0x85BC)) - (sel - pv)) < 1e-2, (mode, ped, rpm, peekf(e, A(0x85BC)))
                        assert peekf(e, A(0x85A0)) == qf(rpm)
                        assert close(peekf(e, A(0x85EC)), c8) and close(peekf(e, A(0x85F4)), c12)
                        assert close(peekf(e, A(0x85FC)), c16)
                        assert peek(e, A(0x8680), 4) == (~peek(e, A(0x85B8), 4)) & M32
                        if ped == 0.0:
                            assert peekf(e, A(0x85B8)) == 0.0
                        n += 1
    count('0x0BCEA4', n)
    print('  0x0BCEA4(0): [85A0] = [679C]; [85B8] = min(0x0AF29C([679C], gear byte [6810]), 0x0AF2D4([64D8], [679C])) '
          'for [5DB5] == 1 or ([5DB5] not 2 / 3 and [5DB8] == 0);')
    print('               = min(0x0AF2B8(..), 0x0AF2F0(..)) for [5DB5] == 2; = min([85C4], 0x0AF30C(..)) otherwise; '
          '[85BC] = its step since the last call; 0.0 at pedal 0.0  (%d cases)' % n)
    # The shipped data cannot separate the candidates: the three pedal records are identical and so are the two
    # limit records.  On a patched copy with five DIFFERENT records the emulated cells name the record used.
    img = bytearray(ROM)
    for rec, add in ((0x0AF2F0, 1280), (0x0AF30C, 2560)):              # Sport Sharp + 10.0, Intelligent + 20.0
        dptr, n4, n8 = u32(ROM, rec + 12), u16(ROM, rec), u16(ROM, rec + 2)
        for i in range(n4 * n8):
            v = u16(ROM, dptr + 2 * i)
            if v:
                struct.pack_into('>H', img, dptr + 2 * i, min(v + add, 65535))
    dptr, n4, n8 = u32(ROM, 0x0AF2B8 + 12), u16(ROM, 0x0AF2B8), u16(ROM, 0x0AF2B8 + 2)
    for i in range(n4 * n8):
        struct.pack_into('>H', img, dptr + 2 * i, 300 * 128)             # limit B = 300 everywhere
    img = bytes(img)
    e4 = new_emu(img)
    n = 0
    for mode in (0, 1, 2, 3, 4, 0xFF):
        for b5db8 in (0, 1, 2):
            for ped, rpm, gear, f85c4 in ((40.0, 2500.0, 3, 500.0), (100.0, 5000.0, 4, 500.0), (100.0, 5000.0, 2, 120.0),
                                          (12.0, 1500.0, 5, 500.0), (60.0, 3000.0, 6, 90.0)):
                fresh(e4)
                poke(e4, A(0x5E94), 1, 0)
                poke(e4, A(0x6810), 1, gear)
                poke(e4, A(0x5DB8), 1, b5db8)
                poke(e4, A(0x65C5), 1, 1)
                poke(e4, A(0x5DB5), 1, mode)
                pokef(e4, A(0x679C), rpm)
                pokef(e4, A(0x64D8), ped)
                pokef(e4, A(0x65FC), 50.0)
                pokef(e4, A(0x85C4), f85c4)
                for a in (0x85EC, 0x85F4, 0x85FC):
                    poke_rec8(e4, A(a), 0.0)
                for a in (0x8738, 0x8739, 0x873A):
                    poke(e4, A(a), 1, 1)
                run(e4, 0x0BCEA4, regs_extra={4: 0})
                g = float(gear)
                la, lb = interp2(0x0AF29C, rpm, g, img), interp2(0x0AF2B8, rpm, g, img)
                ps, pi, pp = (interp2(r_, ped, rpm, img) for r_ in (0x0AF2D4, 0x0AF30C, 0x0AF2F0))
                assert len({round(v, 2) for v in (ps, pi, pp)}) == 3 and la != lb
                # the four lookups land in their own cells: which record each call used
                assert close(peekf(e4, A(0x8718)), ps) and close(peekf(e4, A(0x871C)), pi)
                assert close(peekf(e4, A(0x8720)), pp) and close(peekf(e4, A(0x8708)), la)
                ca, cb, cc = fmin(la, ps), fmin(f85c4, pi), fmin(lb, pp)
                assert len({round(v, 2) for v in (ca, cb, cc)}) == 3, (ca, cb, cc)
                want = ca if mode == 1 else cc if mode == 2 else cb if mode == 3 else (ca if b5db8 == 0 else cb)
                assert close(peekf(e4, A(0x85B8)), want), (mode, b5db8, ped, rpm, gear, peekf(e4, A(0x85B8)), ca, cb, cc)
                assert close(peekf(e4, A(0x85EC)), ca) and close(peekf(e4, A(0x85F4)), cb)
                assert close(peekf(e4, A(0x85FC)), cc)
                n += 1
    count('0x0BCEA4 patched records', n)
    print('  0x0BCEA4(0) on a patched copy (Sport Sharp + 10, Intelligent + 20, limit B = 300; five different records):')
    print('    A = min(0x0AF29C, 0x0AF2D4), B = min([85C4], 0x0AF30C), C = min(0x0AF2B8, 0x0AF2F0); [5DB5] == 1 -> A, 2 -> C, '
          '3 -> B, else A if [5DB8] == 0 else B  (%d cases, the three candidates different in each)' % n)
    # --- [65C5]: 022962..022972 stores (byte 0x0C303F != 0xAA) into [65B1] and [65C5]
    assert ROM[0x022962:0x022974] == bytes.fromhex('D61E6260E6AA32608F01E001E000C007C01B')
    assert u32(ROM, 0x0229DC) == 0x000C303F and u8(ROM, 0xC303F) != 0xAA
    print('  [65C5] is written only at 022972 (scan below) with (byte 0x0C303F != 0xAA) = 1 in the three bins (0x55)')


# ================================================================== the whole task 0x04F2FC
def task_emu(rom=ROM, b65c5=1):
    e = new_emu(rom)
    fresh(e)
    e.init = bytearray(b'\x01' * len(e.init))            # power-on: 0xFFFF4000.. is zero-filled (item 117)
    e.ram_u8(A(0x65C5), b65c5)
    run(e, 0x04F574, check_saved=False)
    return e


def task_pass(e, pedal, rpm, spd=50.0):
    e.ram_f32(A(0x64D8), pedal)
    e.ram_f32(A(0x679C), rpm)
    e.ram_f32(A(0x6624), rpm)
    e.ram_f32(A(0x65FC), spd)
    run(e, 0x04F2FC, check_saved=False)
    return e.read_u8(A(0x85D7))


def test_task():
    print('\nwhole task 0x04F2FC after the init 0x04F574 (RAM zero, [65C5] = 1): pedal cell [64D8] -> byte [85D7]')
    e = task_emu()
    assert e.read_u8(A(0x85D7)) == 1
    seq = [0.0] * 4 + [20.0] * 4 + [0.0] * 6 + [0.1] * 4 + [0.3] * 3 + [0.1] * 4 + [0.0005] * 5 + [0.002] * 3 + \
          [100.0] * 6 + [0.0] * 10
    out, eq = [], []
    for p in seq:
        out.append(task_pass(e, p, 2500.0))
        eq.append(e.read_f32(A(0x8584)))
    print('  [64D8]  ' + ' '.join('%-6g' % p for p in seq[:26]))
    print('  [8584]  ' + ' '.join('%-6.4g' % p for p in eq[:26]))
    print('  [85D7]  ' + ' '.join('%-6d' % p for p in out[:26]))
    print('  [64D8]  ' + ' '.join('%-6g' % p for p in seq[26:]))
    print('  [8584]  ' + ' '.join('%-6.4g' % p for p in eq[26:]))
    print('  [85D7]  ' + ' '.join('%-6d' % p for p in out[26:]))
    want = [1] * 4 + [0] * 4 + [0, 0, 1, 1, 1, 1] + [1] * 4 + [0] * 3 + [0] * 4 + [0, 0, 1, 1, 1] + [1] * 3 + \
           [0] * 6 + [0, 0, 1, 1, 1, 1, 1, 1, 1, 1]
    assert out == want, (out, want)
    assert e.read_f32(A(0x85A0)) == 2500.0               # [85A0] = [679C]
    count('task sequence', len(seq))
    print('  -> in THIS sequence (2500 rpm, gear 3: the row is strictly rising at these pedals and no limit binds) [8584]')
    print('     equals [64D8]; that is not general (test_task_review a).  [85D7] sets on the 3rd pass with [8584] < 0.001')
    print('     (a pedal lift reaches [85DC] in the same pass: its own step [85BC] is added to the rate limit),')
    print('     clears on the first pass with [8584] >= 0.252, and holds its state in between')
    # settled flag over a pedal x engine-speed x mode grid
    n = 0
    for nm, rom in BINS:
        for mode, b5db8 in ((0, 0), (1, 0), (2, 0), (3, 0), (0, 1)):
            e = task_emu(rom)
            e.ram_u8(A(0x5DB5), mode)
            e.ram_u8(A(0x5DB8), b5db8)
            for gear in ((1, 3, 5) if (nm == '20.19c' and mode == 0 and not b5db8) else (3,)):
                e.ram_u8(A(0x6810), gear)
                for rpm in (800.0, 2500.0, 6400.0):
                    for ped in (0.0, 0.0009, 0.26, 8.0, 100.0, 0.0):
                        for _ in range(5):
                            f = task_pass(e, ped, rpm)
                        eqp = e.read_f32(A(0x8584))
                        if ped < 0.001:
                            assert f == 1 and eqp < 0.001, (nm, mode, b5db8, gear, rpm, ped, eqp)
                        elif mode == 3 or b5db8:
                            pass                          # candidate limited by [85C4]: reported below
                        else:
                            assert f == 0 and eqp >= 0.252, (nm, mode, b5db8, gear, rpm, ped, eqp)
                        n += 1
    count('task grid', n)
    print('  grid (3 bins x mode byte [5DB5] 0..3 / [5DB8] x gear byte [6810] x engine speed x pedal, 5 passes each, '
          '%d settled points):' % n)
    print('    pedal < 0.001 -> [85D7] = 1 in every case;  pedal >= 0.26 -> [85D7] = 0 for [5DB5] in 0..2 with '
          '[5DB8] = 0')
    # mode 3 / [5DB8] != 0: the candidate is min([85C4], map); report what this RAM-zero run gives
    for mode, b5db8 in ((3, 0), (0, 1)):
        e = task_emu()
        e.ram_u8(A(0x5DB5), mode)
        e.ram_u8(A(0x5DB8), b5db8)
        for _ in range(9):
            f = task_pass(e, 40.0, 2500.0)
        print('    [5DB5] = %d, [5DB8] = %d, pedal 40: [85C4] = %g, [85B8] = %g, [85D7] = %d (candidate '
              'min([85C4], map); [85C4] comes from 0x0BD514, not decoded)'
              % (mode, b5db8, e.read_f32(A(0x85C4)), e.read_f32(A(0x85B8)), f))
    # the other request [60AC] under [6155] == 1 holds the flag off with the pedal released
    e = task_emu()
    e.ram_u8(A(0x6155), 1)
    e.ram_f32(A(0x60AC), 60.0)
    for _ in range(9):
        f = task_pass(e, 0.0, 2500.0)
    assert f == 0 and e.read_f32(A(0x8574)) == 60.0
    e.ram_u8(A(0x6155), 0)
    for _ in range(9):
        f = task_pass(e, 0.0, 2500.0)
    assert f == 1
    count('task [60AC]', 18)
    print('    pedal 0 with [6155] == 1 and [60AC] = 60: [8574] = 60, [85D7] = 0; with [6155] = 0: [85D7] = 1')
    # with [65C5] != 1 the limit [85C0] = max([5E60], 0) = 0 from RAM zero pins [8574] at 0
    e = task_emu(b65c5=0)
    for _ in range(9):
        f = task_pass(e, 40.0, 2500.0)
    assert f == 1 and e.read_f32(A(0x85C0)) == 0.0
    print('    (with [65C5] = 0 and [5E60] = 0 the limit [85C0] is 0 and [85D7] stays 1 at any pedal: not this ROM, '
          'whose byte 0x0C303F makes [65C5] = 1)')


# ================================================================== whole task: what the review added
TASK_SEQ = ((0x0BD514, 0), (0x0BCEA4, 0), (0x0BCD46, 0), (0x0BCBBA, 0), (0x0BCB2A, 0), (0x0BCAA0, 0), (0x04F6E8, None),
            (0x0BC728, 0), (0x0BC87C, 0), (0x04F9D8, None), (0x0BC608, 0), (0x0BC57C, 0), (0x04FB0A, None),
            (0x04FAC8, None), (0x04FAA8, None), (0x0BC468, 0), (0x0BD68C, 0), (0x04FBE0, None), (0x04FC54, None))
TASK_CHAIN = (0x0BCEA4, 0x0BCD46, 0x0BCBBA, 0x0BCB2A, 0x0BD68C, 0x04FBE0)
CHAIN_CELLS = wset([(A(a), n) for a, n in ((0x85B8, 4), (0x85BC, 4), (0x85DC, 8), (0x85C0, 4), (0x8574, 4), (0x85A0, 4),
                                           (0x8584, 4), (0x8731, 1), (0x85D4, 2), (0x85D7, 1), (0x85EC, 8), (0x85F4, 8),
                                           (0x85FC, 8), (0x85C4, 4), (0x8737, 1), (0x8738, 4))])


def task_set(e, ped, rpm, gear=3, m5=0, m8=0, tier=0):
    e.ram_f32(A(0x64D8), ped)
    e.ram_f32(A(0x679C), rpm)
    e.ram_f32(A(0x6624), rpm)
    e.ram_f32(A(0x65FC), 50.0)
    e.ram_u8(A(0x6810), gear)
    e.ram_u8(A(0x5DB5), m5)
    e.ram_u8(A(0x5DB8), m8)
    e.ram_u8(A(0x7C9A), tier)


def watch_reads(e):
    """record, byte by byte, every RAM read of a cell the running routine has not written yet (the emulator's own
    uninit_reads keeps only the start address of such a read, not its size)"""
    log = set()
    orig = e.read

    def rd_(a, n):
        a &= M32
        if E.RAM_LO <= a and a + n - 1 <= E.RAM_HI and not all(e.init[a - E.RAM_LO:a - E.RAM_LO + n]):
            log.update(range(a, a + n))
        return orig(a, n)
    e.read = rd_
    return log


def task_plan():
    r = random.Random(5)
    plan = [(0.0, 2500.0, 3, 0)] * 3 + [(20.0, 2500.0, 3, 0)] * 2 + [(60.0, 800.0, 3, 4)] * 2 + [(0.0, 3000.0, 4, 4)] * 4 + \
           [(100.0, 5000.0, 4, 2)] * 2 + [(0.1, 1500.0, 2, 1)] * 2 + [(0.0, 1500.0, 2, 0)] * 4
    for _ in range(26):
        plan.append((r.choice((0.0, 0.0005, 0.1, 0.3, 5.0, 40.0, 100.0)), r.choice((700.0, 1500.0, 2500.0, 5000.0, 6450.0)),
                     r.choice((1, 3, 4, 6)), r.choice((0, 1, 2, 3, 4))))
    return plan


def test_task_review():
    print('\nwhole task 0x04F2FC, the points the review raised')
    roms = dict(BINS)
    # a. [8584] is NOT the pedal on a flat stretch of the row, on a falling stretch, or under the per-gear limit
    print('  a. [8584] against the pedal cell [64D8] (settled; [5DB5] = [5DB8] = 0):')
    print('     bin     pedal  engine speed  gear   [85B8]    [8584]')
    for nm, ped, rpm, gear, w85b8, w8584 in (
            ('20.19c', 60.0, 800.0, 3, 160.0, 44.0), ('stock', 60.0, 800.0, 3, 167.15625, 25.0),
            ('stock', 50.0, 1200.0, 3, 192.03125, 37.0), ('20.19c', 100.0, 5000.0, 4, 350.0, 80.0),
            ('20.19c', 90.0, 5000.0, 4, 350.0, 80.0), ('20.19e', 100.0, 5000.0, 6, 350.0, 80.0),
            ('20.19c', 100.0, 1600.0, 4, 350.0, 98.5019), ('20.19c', 100.0, 800.0, 4, 184.6015625, 100.0),
            ('stock', 100.0, 5000.0, 4, 371.25, 100.0), ('20.19c', 100.0, 5000.0, 3, 366.953125, 100.0),
            ('20.19c', 100.0, 6400.0, 3, 70.0, 16.9216), ('20.19c', 30.0, 3000.0, 3, None, 30.0),
            ('20.19c', 0.1, 2000.0, 3, None, 0.1)):
        e = task_emu(roms[nm])
        task_set(e, ped, rpm, gear)
        for _ in range(3):
            run(e, 0x04F2FC, check_saved=False)
        g85b8, g8584 = e.read_f32(A(0x85B8)), e.read_f32(A(0x8584))
        print('     %-7s %-6g %-13g %-5d %9.4f %9.4f%s'
              % (nm, ped, rpm, gear, g85b8, g8584, '' if close(g8584, ped, 1e-3) else '   <-- not the pedal'))
        assert close(g8584, w8584, 1e-4) and (w85b8 is None or close(g85b8, w85b8)), (nm, ped, rpm, gear, g85b8, g8584)
        assert e.read_u8(A(0x85D7)) == (1 if ped < 0.2 else 0)
        count('task flat / limit', 3)
    # b. the two thresholds act on [8584]; in pedal terms they hold only to within the float steps of the round trip
    print('  b. [8731] against a pedal within 2 float steps of cal 0x0C3448 (set) / 0x0C3450 (clear).  Asserted: -2 steps')
    print('     sets / keeps, +2 steps does not set / clears.  The -1 / 0 / +1 outcomes are printed, NOT asserted: they are')
    print('     last-bit results of this emulator (round toward zero, fused fmac; corrections item 110)')
    for nm, rom in BINS:
        lo, hi = f32(rom, 0xC3448), f32(rom, 0xC3450)
        for rpm in (800.0, 6450.0):
            st, kp = {}, {}
            for du in (-2, -1, 0, 1, 2):
                e = task_emu(rom)
                task_set(e, 20.0, rpm)
                run(e, 0x04F2FC, check_saved=False)
                assert e.read_u8(A(0x8731)) == 0
                task_set(e, b2f(f2b(lo) + du), rpm)
                for _ in range(2):
                    run(e, 0x04F2FC, check_saved=False)
                st[du] = e.read_u8(A(0x8731))
                e = task_emu(rom)
                task_set(e, b2f(f2b(hi) + du), rpm)
                for _ in range(2):
                    run(e, 0x04F2FC, check_saved=False)
                kp[du] = e.read_u8(A(0x8731))
                count('task thresholds', 5)
            assert st[-2] == 1 and st[2] == 0 and kp[-2] == 1 and kp[2] == 0, (nm, rpm, st, kp)
            print('     %-6s engine speed %-5g set at lo-1 / lo / lo+1: %d %d %d    still set at hi-1 / hi / hi+1: %d %d %d'
                  % (nm, rpm, st[-1], st[0], st[1], kp[-1], kp[0], kp[1]))
    # c. in-situ read / write sets of the 19 routines (the task run call by call next to the real 0x04F2FC)
    plan = task_plan()
    e1, e2 = task_emu(), task_emu()
    rd = {t: set() for t, _ in TASK_SEQ}
    rdb = {t: set() for t, _ in TASK_SEQ}            # the same, as exact BYTES
    wr = {t: set() for t, _ in TASK_SEQ}
    seen_bytes = watch_reads(e2)
    for i, (ped, rpm, gear, tier) in enumerate(plan):
        m5, m8 = (0, 1, 2, 3, 0)[i % 5], (i // 7) % 2
        for e in (e1, e2):
            task_set(e, ped, rpm, gear, m5, m8, tier)
        run(e1, 0x04F2FC, check_saved=False)
        for t, sel in TASK_SEQ:
            e2.init = bytearray(len(e2.init))
            e2.uninit_reads.clear()
            e2.writes.clear()
            seen_bytes.clear()
            run(e2, t, check_saved=False, regs_extra={4: 0 if sel is None else sel})
            rd[t] |= {a for a in e2.uninit_reads if a < A(0xBE00)}
            rdb[t] |= {a for a in seen_bytes if a < A(0xBE00)}
            wr[t] |= {a for a in e2.writes if a < A(0xBE00)}
        e2.init = bytearray(b'\x01' * len(e2.init))
        assert e1.ram[:0xBE00] == e2.ram[:0xBE00], i          # the call-by-call run IS the task
    count('task in-situ sets', 2 * len(plan))
    fmt = lambda s_: ' '.join('%04X' % (a & 0xFFFF) for a in sorted(s_))     # noqa: E731
    print('  c. the task run call by call (RAM equal to the real 0x04F2FC after each of %d passes); read sets (cells read'
          % len(plan))
    print('     before the routine wrote them), union over the passes:')
    for t, _ in TASK_SEQ:
        print('     %06X%s  reads %s' % (t, ' *' if t in TASK_CHAIN else '  ', fmt(rd[t])))
    chain_rd = set()
    for t in TASK_CHAIN:
        chain_rd |= rdb[t]                                     # exact bytes read by the six chain routines
    feed = {t: wr[t] & chain_rd for t, _ in TASK_SEQ if t not in TASK_CHAIN}
    for t, hit in feed.items():
        if hit:
            print('     non-chain %06X writes cells a chain routine (*) reads: %s' % (t, fmt(hit)))
    assert set().union(*feed.values()) == wset([(A(0x85C4), 4), (A(0x979D), 1)]), fmt(set().union(*feed.values()))
    assert {t for t, hit in feed.items() if hit - {A(0x979D)}} == {0x0BD514}
    assert rd[0x0BD514] <= {A(x) for x in (0x5E76, 0x5E94, 0x65C5, 0x679C, 0x85C4, 0x979D)}, fmt(rd[0x0BD514])
    assert wr[0x04F9D8] == {A(0x85D6), A(0x85D8), A(0x873C)} and A(0x7C9A) in rd[0x04F9D8]
    assert {A(0x85D8), A(0x8584)} <= rd[0x04F6E8] and wset([(A(0x8588), 16)]) <= wr[0x04F6E8]
    assert {A(x) for x in (0x8588, 0x858C, 0x8590, 0x8594)} <= rd[0x0BC728] and A(0x8588) in rd[0x04F9D8]
    assert A(0x7C9A) not in set().union(*[rd[t] for t, _ in TASK_SEQ if t != 0x04F9D8])
    print('     -> the tier [7C9A] is read by 0x04F9D8 only; it writes [85D6] [85D8] [873C]; [85D8] is read by 0x04F6E8')
    print('        (04F7AC), whose outputs [8588] [858C] [8590] [8594] are read by 0x0BC728 and 0x04F9D8.  The only cells a')
    print('        non-chain routine writes and a chain routine reads are [85C4] (0x0BD514, which reads [5E76] [5E94]')
    print('        [65C5] [679C]) and the step byte [979D].  A lower bound over these passes, not a proof.')
    # d. differential: vary the tier and the cut-side state bytes, everything else equal
    def trace(tier_of, pre=None):
        e = task_emu()
        if pre:
            pre(e)
        out = []
        for i, (ped, rpm, gear, _) in enumerate(plan):
            task_set(e, ped, rpm, gear, (0, 1, 2, 3, 0)[i % 5], (i // 7) % 2, tier_of(i))
            run(e, 0x04F2FC, check_saved=False)
            out.append((tuple(e.read_u32(A(a)) for a in (0x85B8, 0x85BC, 0x85DC, 0x85C0, 0x8574, 0x85A0, 0x8584))
                        + (e.read_u8(A(0x8731)), e.read_u16(A(0x85D4)), e.read_u8(A(0x85D7))),
                        (e.read_u8(A(0x85D8)), e.read_u8(A(0x85D6)), e.read_u8(A(0x873C)), e.read_u32(A(0x8588)),
                         e.read_u32(A(0x8590)))))
        return out
    base_ = trace(lambda i: 0)
    # the tier the ladder can write (0 .. 4, overrun_ladder_trace.txt) against byte cal 0x0D617C
    assert [u8(r, 0xD617C) for _, r in BINS] == [5, 5, 5] and [u8(r, 0xD617B) for _, r in BINS] == [13, 13, 13]
    assert len({f32(r, 0xD6434) for _, r in BINS}) == 1 and abs(f32(ROM, 0xD6434) - 0.1) < 1e-6
    t = trace(lambda i: (1, 2, 3, 4, 4)[i % 5])
    assert t == base_                                    # chain cells AND cut-side cells identical: dead by calibration
    count('task tier differential', len(plan))
    moved = 0
    for tier_of, pre in ((lambda i: random.Random(i).choice((0, 5, 6, 0x7F, 0xFF)), None),
                         (lambda i: 4, lambda e: (e.ram_u8(A(0x85D8), 1), e.ram_u8(A(0x85D6), 0),
                                                  e.ram_u8(A(0x873C), 1)))):
        t = trace(tier_of, pre)
        assert [a[0] for a in t] == [a[0] for a in base_]
        moved += sum(1 for a, b in zip(t, base_) if a[1] != b[1])
        count('task tier differential', len(plan))
    assert moved > 0
    print('  d. differential: [7C9A] cycling 1 .. 4 (all the ladder writes): EVERY compared cell equals the tier-0 run --')
    print('     0x04F9D8 tests [7C9A] >= byte cal 0x0D617C = 5, so the tier is dead there by calibration.  [7C9A] forced to')
    print('     5 or more, or [85D8] / [85D6] / [873C] preset: the cut-side cells differ on %d passes, and [85B8] [85BC]'
          % moved)
    print('     [85DC] [85C0] [8574] [85A0] [8584] [8731] [85D4] [85D7] are still bit-identical on all')
    # e. the selector-1/2/3 caller 0x04F368 (critical sections stubbed)
    e = task_emu()
    for ped in (0.0, 30.0, 0.0, 0.0, 0.0):
        task_set(e, ped, 2500.0)
        run(e, 0x04F2FC, check_saved=False)
    e.writes.clear()
    run(e, 0x04F368, check_saved=False)
    w = {a for a in e.writes if a < A(0xBE00)}
    ok = set()
    for a, b in ((0x8604, 0x867B), (0x86C4, 0x86C7), (0x86E0, 0x86E7), (0x8708, 0x872F), (0x8740, 0x8797)):
        ok |= {A(x) for x in range(a, b + 1)}
    assert w <= ok and not (w & CHAIN_CELLS) and not (w & chain_rd), fmt(w - ok)

    def flags(inter):
        e = task_emu()
        out = []
        for i, (ped, rpm, gear, tier) in enumerate(plan):
            task_set(e, ped, rpm, gear, (0, 1, 2, 3, 0)[i % 5], (i // 7) % 2, tier)
            run(e, 0x04F2FC, check_saved=False)
            out.append(tuple(e.read_u32(A(a)) for a in (0x8584, 0x85B8, 0x8574)) + (e.read_u8(A(0x85D7)),))
            if inter:
                run(e, 0x04F368, check_saved=False)
        return out
    assert flags(False) == flags(True)
    count('task 0x04F368', 2 * len(plan) + 1)
    print('  e. 0x04F368 (the same library routines with selectors 1 / 2 / 3): writes only inside [8604..867B] [86C4..86C7]')
    print('     [86E0..86E7] [8708..872F] [8740..8797]; no cell of the [85D7] chain; [8584] [85B8] [8574] [85D7] unchanged')
    print('     with it run after every pass')
    # f. pedal at or above the 0.5 breakpoint: flag 0 in every gear, although [8584] may not be the pedal
    n = 0
    for nm, rom in BINS:
        for m5 in (0, 2):
            e = task_emu(rom)
            for gear in (1, 4, 6):
                for rpm in (800.0, 3000.0, 5000.0, 6450.0):
                    for ped in (0.5, 16.5, 60.0, 100.0):
                        task_set(e, ped, rpm, gear, m5)
                        run(e, 0x04F2FC, check_saved=False)
                        assert e.read_u8(A(0x85D7)) == 0 and e.read_f32(A(0x8584)) >= 0.4999, \
                            (nm, m5, gear, rpm, ped, e.read_f32(A(0x8584)))
                        if nm != 'stock' and gear >= 4:
                            assert e.read_f32(A(0x85B8)) <= 350.0, (nm, gear, rpm, ped)
                            if ped == 100.0 and rpm in (3000.0, 5000.0):       # rows whose pedal-80 cell is 350.0
                                assert e.read_f32(A(0x85B8)) == 350.0 and close(e.read_f32(A(0x8584)), 80.0, 1e-5)
                        n += 1
                task_set(e, 0.0, 3000.0, gear, m5)
                for k in range(3):
                    run(e, 0x04F2FC, check_saved=False)
                    assert e.read_u8(A(0x85D7)) == (1 if k == 2 else 0)
                n += 3
    count('task grid 2', n)
    print('  f. pedal 0.5 .. 100 in gears 1 / 4 / 6, [5DB5] 0 / 2, three bins: [8584] >= 0.5 and [85D7] = 0 on the first pass;')
    print('     20.19c / 20.19e gears 4 and 6: [85B8] <= 350 at any pedal, and [8584] = 80.0 at pedal 100 for 3000 / 5000 rpm')
    print('     (the lowest angle at which the row reaches 350)  (%d passes)' % n)


# ================================================================== writer / reader scan (lower bound)
def test_scan():
    print('\nwriter / reader scan (CFG constant propagation from every census function; LOWER BOUND)')
    import function_census as fc
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    ents = sorted(int(f['entry'], 16) for f in cen)
    tg = {A(x): {'r': set(), 'w': set()} for x in (0x85D7, 0x8731, 0x85D4, 0x8584, 0x8574, 0x85A0, 0x85DC, 0x85C0,
                                                   0x85B8, 0x65C5, 0x7F18, 0x7F1C, 0x7F14, 0x7F65, 0x7F2C, 0x7F28,
                                                   0x7F24, 0x7F38, 0x7F10, 0x7F0C, 0x85D6, 0x85D8, 0x873C, 0x8588,
                                                   0x858C, 0x8590, 0x8594, 0x8EDC)}
    visited = set()
    for entry in ents:
        st = fc.reg_states(ROM, entry)
        gbrs = {fc.single(s[(fc.u16(ROM, pc) >> 8) & 0xF]) for (pc, r), s in st.items()
                if (fc.u16(ROM, pc) >> 12) == 4 and (fc.u16(ROM, pc) & 0xFF) == 0x1E}
        gbr = next(iter(gbrs)) if len(gbrs) == 1 and None not in gbrs else None
        for (pc, role), s in st.items():
            visited.add(pc)
            w = fc.u16(ROM, pc)
            op, n, m, d4 = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF
            acc = []
            if op == 0x6 and d4 in (0, 1, 2, 4, 5, 6) and s[m]:
                acc = [(v, (1, 2, 4)[d4 & 3], 'r') for v in s[m]]
            elif op == 0x2 and d4 in (0, 1, 2) and s[n]:
                acc = [(v, (1, 2, 4)[d4], 'w') for v in s[n]]
            elif op == 0x2 and d4 in (4, 5, 6) and s[n]:
                acc = [((v - (1, 2, 4)[d4 - 4]) & M32, (1, 2, 4)[d4 - 4], 'w') for v in s[n]]
            elif op == 0x8 and n in (4, 5) and s[m]:
                acc = [((v + d4 * (n - 3)) & M32, n - 3, 'r') for v in s[m]]
            elif op == 0x8 and n in (0, 1) and s[m]:
                acc = [((v + d4 * (n + 1)) & M32, n + 1, 'w') for v in s[m]]
            elif op == 0x5 and s[m]:
                acc = [((v + d4 * 4) & M32, 4, 'r') for v in s[m]]
            elif op == 0x1 and s[n]:
                acc = [((v + d4 * 4) & M32, 4, 'w') for v in s[n]]
            elif op == 0x0 and d4 in (0xC, 0xD, 0xE) and s[m] and s[0]:
                acc = [((v + r) & M32, (1, 2, 4)[d4 - 0xC], 'r') for v in s[m] for r in s[0]]
            elif op == 0x0 and d4 in (0x4, 0x5, 0x6) and s[n] and s[0]:
                acc = [((v + r) & M32, (1, 2, 4)[d4 - 0x4], 'w') for v in s[n] for r in s[0]]
            elif op == 0xC and n in (4, 5, 6) and gbr is not None:
                acc = [((gbr + (w & 0xFF) * (1, 2, 4)[n - 4]) & M32, (1, 2, 4)[n - 4], 'r')]
            elif op == 0xC and n in (0, 1, 2) and gbr is not None:
                acc = [((gbr + (w & 0xFF) * (1, 2, 4)[n]) & M32, (1, 2, 4)[n], 'w')]
            elif op == 0xC and n in (0xC, 0xD, 0xE, 0xF) and gbr is not None and s[0]:
                acc = [((gbr + r) & M32, 1, 'r' if n == 0xC else 'w') for r in s[0]]
            elif op == 0xF and d4 in (0x8, 0x9) and s[m]:
                acc = [(v, 4, 'r') for v in s[m]]
            elif op == 0xF and d4 == 0x6 and s[m] and s[0]:
                acc = [((v + r) & M32, 4, 'r') for v in s[m] for r in s[0]]
            elif op == 0xF and d4 == 0xA and s[n]:
                acc = [(v, 4, 'w') for v in s[n]]
            elif op == 0xF and d4 == 0xB and s[n]:
                acc = [((v - 4) & M32, 4, 'w') for v in s[n]]
            elif op == 0xF and d4 == 0x7 and s[n] and s[0]:
                acc = [((v + r) & M32, 4, 'w') for v in s[n] for r in s[0]]
            for a, sz, kind in acc:
                for t in tg:
                    if a <= t < a + sz:
                        tg[t][kind].add(pc)
    own = lambda pc: ents[bisect.bisect_right(ents, pc) - 1]      # noqa: E731
    for t in sorted(tg):
        ws = sorted(tg[t]['w'])
        print('  [%04X] written at %-40s read at %d sites in %d functions'
              % (t & 0xFFFF, ' '.join('%06X' % p for p in ws) or '-', len(tg[t]['r']),
                 len({own(p) for p in tg[t]['r']})))
    assert tg[A(0x85D7)]['w'] == {0x04F590, 0x04FC4A}
    assert tg[A(0x8731)]['w'] == {0x04F58E, 0x04FC10, 0x04FC1A} and tg[A(0x85D4)]['w'] == {0x04F596, 0x04FC30}
    assert tg[A(0x8584)]['w'] == {0x0BD744} and tg[A(0x8574)]['w'] == {0x0BCB90} and tg[A(0x85A0)]['w'] == {0x0BD424}
    assert tg[A(0x85C0)]['w'] == {0x0BCD1C} and tg[A(0x85B8)]['w'] == {0x0BD442} and tg[A(0x65C5)]['w'] == {0x022972}
    assert tg[A(0x7F18)]['w'] == {0x03FFA2, 0x03FFB6} and tg[A(0x7F18)]['r'] == {0x04024C}
    assert tg[A(0x7F1C)]['w'] == {0x03FEE8} and tg[A(0x7F1C)]['r'] == {0x03F498, 0x03FF88, 0x03FFAC}
    assert tg[A(0x7F14)]['w'] == {0x03FF84, 0x03FFA8} and tg[A(0x7F65)]['w'] == {0x03FF4C, 0x04030C}
    assert tg[A(0x7F2C)]['w'] == {0x040348} and tg[A(0x7F28)]['w'] == {0x03FD1A, 0x03FD3A, 0x03FD48, 0x040302}
    assert tg[A(0x7F10)]['w'] == {0x03FC94} and tg[A(0x7F0C)]['w'] == {0x040270, 0x040282}
    assert len(tg[A(0x85D7)]['r']) == 59
    # the cut-side cells of the same task (review): who writes and who reads them
    assert tg[A(0x85D8)]['w'] == {0x04FA56, 0x04FA62} and tg[A(0x85D6)]['w'] == {0x04FA36, 0x04FA3C}
    assert tg[A(0x873C)]['w'] == {0x04FA6C}
    assert 0x04F7AC in tg[A(0x85D8)]['r'] and {own(p) for p in tg[A(0x85D8)]['r']} == {0x04F6E8}
    assert [tg[A(x)]['w'] for x in (0x8588, 0x858C, 0x8590, 0x8594)] == [{0x04F8BA}, {0x04F8CE}, {0x04F8EE}, {0x04F90C}]
    assert {own(p) for x in (0x8588, 0x858C, 0x8590, 0x8594) for p in tg[A(x)]['r']} == {0x0BC728, 0x04F9D8}
    print('  [85D8] is read at %s (0x04F6E8); [8588] [858C] [8590] [8594] are read in 0x0BC728 and 0x04F9D8 only'
          % ' '.join('%06X' % p for p in sorted(tg[A(0x85D8)]['r'])))
    assert {0x047C68, 0x04AA5E, 0x049088} <= tg[A(0x8EDC)]['r']
    print('  [85DC] [85EC] [85F4] [85FC] are REC8 records written through 0x0BDBCC(r4 = address): the scan does not '
          'follow a pointer passed to a callee (0BCD76 / 0BCE12, 0BD462 / 0BD476 / 0BD48A, 04F5A2..04F5C2)')
    # raw scan: every literal long that could base-reach [85D7] (GBR byte displacement <= 255)
    lits = {}
    for a in range(0, 0xC0000, 2):
        v = u32(ROM, a)
        if A(0x85D7) - 255 <= v <= A(0x85D7):
            lits.setdefault(v, []).append(a)
    print('  raw scan: literal 0xFFFF85D7 at %d pool sites; other literals within 255 below it: %s'
          % (len(lits[A(0x85D7)]), ' '.join('%04X' % (v & 0xFFFF) for v in sorted(lits) if v != A(0x85D7))))
    # every instruction that loads the literal 0xFFFF85D7: the first use of that register is a byte READ
    loaders = {}
    for site in lits[A(0x85D7)]:
        for pc in range(max(0, site - 1024), site, 2):
            w = u16(ROM, pc)
            if (w >> 12) == 0xD and ((pc + 4) & ~3) + (w & 0xFF) * 4 == site:
                rn, use = (w >> 8) & 0xF, None
                for q in range(pc + 2, pc + 16, 2):
                    x = u16(ROM, q)
                    op, nn, mm, d = x >> 12, (x >> 8) & 0xF, (x >> 4) & 0xF, x & 0xF
                    if op == 6 and mm == rn and d == 0:
                        use = 'read'
                    elif op == 2 and nn == rn and d in (0, 1, 2, 4, 5, 6):
                        use = 'STORE'
                    elif (op in (0xD, 0xE, 9) and nn == rn) or (op == 6 and nn == rn and mm != rn):
                        use = 'reloaded'
                    if use:
                        break
                loaders[pc] = use
    code_loaders = {pc: u_ for pc, u_ in loaders.items() if pc in visited}
    assert set(code_loaders.values()) == {'read'} and len(code_loaders) == 59 == len(tg[A(0x85D7)]['r'])
    assert {pc for pc in loaders if pc not in visited} == {0x03FB9A}       # a pool word of 0x03FACE, not code
    print('  the %d instructions that load that literal (in CFG-reached code) each use it first for mov.b @Rn,Rm: '
          'reads only' % len(code_loaders))
    gb = sorted((int(f['entry'], 16), int(g, 16)) for f in cen for g in f.get('gbr', [])
                if int(g, 16) <= A(0x85D7) <= int(g, 16) + 255)
    print('  census functions whose GBR can reach [85D7]: '
          + ', '.join('%06X (GBR+%d)' % (en, A(0x85D7) - g) for en, g in gb))
    assert {en for en, g in gb} == {0x04F574, 0x04F9D8, 0x04FBE0, 0x0BC468, 0x0BC57C, 0x0BC87C, 0x0BCAA0, 0x0BCBBA,
                                    0x0BD514, 0x0BD68C}
    # none of those eight others has a GBR byte store / bit operation at that displacement
    for en, g in gb:
        if en in (0x04F574, 0x04FBE0):
            continue
        f = next(x for x in cen if int(x['entry'], 16) == en)
        d = A(0x85D7) - g
        for pc in range(en, int(f['end'], 16), 2):
            w = u16(ROM, pc)
            assert w != (0xC000 | d), (hex(en), hex(pc))
            assert (w >> 8) not in (0xCD, 0xCE, 0xCF), (hex(en), hex(pc))
    count('scan')


# ================================================================== [log] corroboration (optional, never proof)
def test_log():
    path = os.path.join(REPO, 'logs', '11-20 20.19c', '1120 20.19c.csv')
    print('\n[log] logs/11-20 20.19c/1120 20.19c.csv (20.19c on the car; corroboration only)')
    if not os.path.exists(path):
        print('  log not present in this checkout: skipped')
        return
    import csv
    rows = list(csv.DictReader(open(path)))

    def col(k):
        out = []
        for r in rows:
            try:
                out.append(float(r[k]))
            except (ValueError, KeyError):
                out.append(float('nan'))
        return out
    acc, rpm, mph, tim, ipw, ect = (col(k) for k in ('Accelerator', 'RPM', 'MPH', 'Timing', 'IPW', 'ECT'))
    run_, runs = 0, []
    for i, r in enumerate(rows):
        if r.get('seam') == '1':
            run_ = 0
        run_ = run_ + 1 if acc[i] == 0.0 else 0
        runs.append(run_)
    low = sorted({a for a in acc if a < 1.0})
    print('  %d samples at 40 ms; logged pedal values below 1 %%: %s' % (len(rows), low))
    sel = [i for i in range(len(rows)) if runs[i] >= 75 and mph[i] >= 6.0 and rpm[i] >= 1850 and ect[i] >= 176]
    hit = sum(1 for i in sel if tim[i] == 20.0)
    cut = [i for i in sel if ipw[i] == 0.0]
    fuel = [i for i in sel if ipw[i] > 0.0]
    print('  pedal 0.0 for >= 75 samples (3 s), >= 6 mph, >= 1850 rpm, ECT >= 176 F: %d samples, timing == 20.0 in %d '
          '(%.1f %%)' % (len(sel), hit, 100.0 * hit / len(sel)))
    print('    of them IPW == 0: %d, timing == 20.0 in %d;  IPW > 0: %d, timing == 20.0 in %d'
          % (len(cut), sum(1 for i in cut if tim[i] == 20.0), len(fuel), sum(1 for i in fuel if tim[i] == 20.0)))
    mid = [i for i in range(len(rows)) if runs[i] >= 75 and mph[i] >= 6.0 and 1250 <= rpm[i] < 1750 and ect[i] >= 176]
    ok = sum(1 for i in mid if abs(tim[i] - interp1(0x0ADB38, rpm[i])) <= 1.0)
    print('  same with 1250 <= rpm < 1750: %d samples, |timing - 0x0ADB38(rpm)| <= 1.0 in %d (%.1f %%)'
          % (len(mid), ok, 100.0 * ok / len(mid)))
    slow = [i for i in range(len(rows)) if runs[i] >= 75 and mph[i] < 4.0 and rpm[i] >= 500 and ect[i] >= 176]
    near = sum(1 for i in slow if 10.0 <= tim[i] <= 14.0)
    print('  pedal 0.0 below 4 mph: %d samples, timing within 10 .. 14 in %d (%.1f %%) -- the 11.99 idle value plus '
          'other terms' % (len(slow), near, 100.0 * near / len(slow)))
    assert len(sel) == 5006 and hit == 4880 and len(cut) == 4731 and sum(1 for i in cut if tim[i] == 20.0) == 4730
    assert len(mid) == 2322 and ok == 2012
    count('log')


# ================================================================== independent audit (2026-11-28)
def test_audit():
    """Inputs the earlier tests did not use.  A: the [8731] latch counts passes in the 0.001 .. 0.252 band
    (the flag is NOT 'third consecutive pass below 0.001').  B: 0x03FCA2 at a speed between the stock (4.0) and
    tuned (8.05) enable speeds, and at the stock edge, in the three bins.  C: k = [7F10] has a second reader,
    0x04438C (FBKC), whose head exit 3 (044410..044442) branches to the relax block 0x0447A6 whenever k is
    outside 1 +- 2^-8.  D: 0x03FBBC with a NaN speed at an end of k."""
    print('\nAUDIT (independent pass, 2026-11-28): inputs the tests above do not use')
    e = new_emu()
    # A -- the latch [8731] holds through the band and the count runs on it
    seqs = (([1.0, 0.0, 0.1, 0.1, 0.1], [0, 0, 0, 1, 1]),
            ([1.0, 0.0005, 0.2, 0.2, 0.3, 0.0], [0, 0, 0, 1, 0, 0]),
            ([0.3, 0.1, 0.1, 0.1, 0.1], [0, 0, 0, 0, 0]))
    for b65ca in (0, 1):
        for seq, want in seqs:
            fresh(e)
            e.init = bytearray(b'\x01' * len(e.init))
            poke(e, A(0x65CA), 1, b65ca)
            out = []
            for x in seq:
                e.ram_f32(A(0x8584), x)
                run(e, 0x04FBE0, check_saved=False)
                out.append(e.read_u8(A(0x85D7)))
            assert out == want, (b65ca, seq, out, want)
            count('audit')
    print('  A  from zero RAM, [8584] = 1.0, 0.0, 0.1, 0.1, 0.1 -> [85D7] = 0, 0, 0, 1, 1: ONE pass below 0.001 latches')
    print('     [8731] and the two passes after it count while [8584] sits in 0.001 .. 0.252; 0.1 from a clear')
    print('     latch never sets ([65CA] 0 and 1).  So: set on the third consecutive pass with [8731] == 1.')
    # B -- the speed gate where stock and tuned differ
    for name, rom in BINS:
        eb = new_emu(rom)
        lo = f32(rom, 0xD2ADC)
        for spd in (6.0, 4.0, b2f(f2b(4.0) - 1), 8.0):
            c = base_FCA2()
            c.update(f6624=1900.0, f65FC=spd, f7F28=11.9921875)
            o = run_FCA2(eb, c, rom, tag='audit')
            floor = interp1(0x0ADB38, 1900.0, rom)
            want = floor if not fgt(lo, qf(spd)) else 11.9921875
            assert close(o['f7F18'], want), (name, spd, o['f7F18'], want)
            if spd == 6.0:
                print('  B  %-6s x = 1900, [65FC] = 6.0 km/h (enable %.5g): [7F18] = %.4g' % (name, lo, o['f7F18']))
    print('     (stock takes the floor between 4.0 and 8.05 km/h, the tunes do not; the stock edge 4.0 takes it,')
    print('      one ulp below does not)')
    # C -- the FBKC reader of k
    e = new_emu()
    hits = {}
    for k in (1.0, b2f(f2b(1.0) - 1), 1.0 - 0.00390625, 0.996, 1.0 - f32(ROM, 0xD2AD0), 0.5, 0.0):
        fresh(e)
        pokef(e, A(0x7F10), k)
        pokef(e, A(0x63F8), 1.5)          # load above the [824A] limit so head exit 4 does not fire
        pokef(e, A(0x6624), 3000.0)
        r = e.call(0x04438C, regs={i: 0 for i in range(15)}, stop_at={0x044442})
        hits[k] = (r != 'return' and e.pc == 0x044442)
        assert hits[k] == bool(outside(qf(k), 1.0, 0.00390625)), (k, r, hex(e.pc))
        count('audit')
    print('  C  0x04438C (FBKC; fn_0448F4_trace.txt) reaches 044442 bra 0x0447A6 (relax [81F0] by +0.35 toward 0)')
    print('     for k =', ', '.join('%.9g' % k for k in hits if hits[k]), '; not for',
          ', '.join('%.9g' % k for k in hits if not hits[k]))
    print('     -> from the first 0x03FBBC step after [85D7] goes to 1 (k = 0.984375) until k is back within 2^-8')
    print('        of 1.0 (64 up-steps after [85D7] returns to 0), FBKC takes its relax exit, not its step blocks')
    # D -- NaN speed at an end
    e = new_emu()
    for b85, k, want in ((1, 1.0, 0.0), (0, 0.0, 1.0), (1, 0.5, 0.5 - f32(ROM, 0xD2AD0))):
        fresh(e)
        pokef(e, A(0x7F10), k)
        pokef(e, A(0x6624), 2000.0)
        poke(e, A(0x65FC), 4, 0x7FC00000)
        poke(e, A(0x85D7), 1, b85)
        run(e, 0x03FBBC)
        assert close(peekf(e, A(0x7F10)), want, 1e-6), (b85, k, peekf(e, A(0x7F10)))
        count('audit')
    print('  D  0x03FBBC with [65FC] = NaN: k at an end jumps to the far end (fcmp/gt is false on NaN, so the bf at')
    print('     03FC22 / 03FC76 is taken); k = 0.5 just steps')


def main():
    test_calibration()
    e = new_emu()
    test_FCA2(e)
    test_init(e)
    test_gate()
    test_FBBC(e)
    test_coast()
    test_FBE0(e)
    test_BDD9C(e)
    test_chain_units(e)
    test_task()
    test_task_review()
    test_scan()
    test_log()
    test_audit()
    print('\ncases:', dict(sorted(NCASES.items())))
    print('total %d emulated cases, all assertions hold'
          % sum(v for k, v in NCASES.items() if k not in ('scan', 'calibration', 'log')))


if __name__ == '__main__':
    main()
