#!/usr/bin/env python3
"""emu_tipin_enrichment.py -- emulation evidence for disassembly/analysis/tipin_enrichment_trace.txt

    python3 scripts/trace/emu_tipin_enrichment.py          # prints tables, asserts, exits 0
    python3 scripts/trace/emu_tipin_enrichment.py C H      # only the named sections

Reference image: rom/AE5L600L 20g rev 20.19c.bin (md5 92cae8275cd4f9b473a3a9e36efe6449).
Stock rom/ae5l600l.bin and rom/AE5L600L 20g rev 20.19e.bin are read in section Z only.
Deterministic (fixed seed).  Runs in a few minutes.

Every function is run in scripts/sh2e_emu.py against a MODEL written from the byte reading
in the analysis file.  Per case the script compares, bit for bit, every RAM byte the function
writes outside its stack frame (values AND the exact set of addresses) and every call it
makes into the stubbed driver entry.

Sections
  T  the table records: data pointer -> definition name (scripts/defs.py), the lookups run
     from ROM against linear interpolation of desc_types.read_table()
  A  0x03AA00: [7C50] = max([6898], [5CA8]) - [620C]
  B  0x03A9B8: [7C54] = base table A/B([62E4]) by byte [844F]; [7C58] = ECT table B/C([6350])
  C  0x03A684 whole (209 instructions, every one executed): baseline, each gate alone with the
     float32 neighbours of every threshold, every byte input over all 256 values, NaN inputs,
     16,000 random states (and 1,500 each on stock and 20.19e) -- model vs ROM, write set, call list
  D  sequences: 0x01F588 then 0x03A684 per pass over throttle traces: the applied counter
     (5 pulses), the 22-pass reset, the negative-change reset, the cumulative limit
  E  the D-(ECT) factor: 0x03A5E4 (init), 0x03A8C8 (decay), 0x03A97A (re-seed) -- shipped
     tables give [7C38] = 1.0; an in-memory copy with the table at 2.0 shows the decay
  F  0x03A610: the fixed pulse [0x0CC49C] on a 1 -> 0 change of byte [7C9D]
  G  the message row: 0x00DCE4(0, 7, ptr) -> 0x04AF88 -> 0x03DC46 -> 0x03DCB6 x 4 ->
     0x009C00(k, trunc(A / 0.25)); the byte [8EDC] gate; the word [7D80] channel mask; the ROM
     enable byte 0x063E34[k] (in-memory copies); every resolvable call of 0x00DCE4 in the image:
     row 7 is requested by 0x03A610 and 0x03A684 only
  H  0x00A280 (the asynchronous driver entry behind 0x009C00) over its five paths with the
     peripheral words served and every peripheral write captured; one amount through the idle,
     running and both armed paths in numbers
  N  end to end: 0x03A684 with every function real down to the pulse-width registers
     u16 [0xFFFFF640 + 2k] (idle injectors): register = min((trunc(4 A) + L) >> 4, 0xFFFF);
     no RAM write in 0xFFFF7D84..0xFFFF7E47 (the logged-IPW cell and the scheduling records)
  M  byte [A232] onward: 0x07CB28, 0x07CB30 (128 instructions), 0x07CC30 (80), 0x07CCD0 (84)
     against models; the 0x09ED90 / 0x09EDEC gate bytes; the writers of byte [7E50]
  I  0x0BC1E0: byte [844F] (the A/B table selector) is 0 for every input with the shipped
     bytes at 0x0F8A84 / 0x0F8A86; a copy with [0x0F8A84] = 2 can give 1
  J  0x03C6F0 / 0x03C6E0: byte [7D18] = byte [7D11] held for u16 [0x0CBDA6] further calls
  K  0x01DAAE: byte [6254] (model vs ROM over random states); the init 0x01DA98; sequences for
     the latch [6253], the override [6252] and the clear; the writers of word [2170] and byte
     [62A8] (0x01F148, 0x01EBE0, 0x01EC2A, 0x01ED6C), u16 [8C98] (0x055F62);
     0x04F2CC / 0x04F2E8: byte [844E] and [8434]; 0x01F478 / 0x01F4AE: [62DC]
  L  0x0139F0 ([5CA8]), 0x024CF8 / 0x024D30 ([6898]) and 0x023B18 (byte [67FC])
  O  call order: 0x01D31C (straight line: ... 0x01F4AE, 0x01F588 ... 0x01DAAE) and the task-9 runner
     0x04907C with every callee stubbed: 0x01D31C, 0x03AB90, 0x03A610, 0x03A97A, 0x03A684 once per
     pass, 0x04F1E8 and 0x07CB1A after them; the init 0x047C40 reaches 0x01D26A (-> 0x01DA98) and
     calls 0x048732 (-> 0x01D1FC -> 0x01EC2A) only when word [36BE] == 0x4055
  P  what the calibration does: the amount over [62E4] x "Boost Error" x RPM, stock and 20.19c
     (model), and every threshold the trace quotes found by bisection on the ROM ITSELF
     (0x03A684 real, real lookups, float32 exact)
  Z  stock vs 20.19c vs 20.19e: bytes of every function used, every calibration value

Stubs: the critical-section pairs 0x00317C / 0x003190 and 0x0BE81C / 0x0BE82C, and 0x00E6E4
(they execute ldc sr, on which the emulator raises; rtos_core_trace.txt / helpers: they change
the SR mask only; 0x00E6E4 sets or clears bits of one peripheral word).  0x009C00 is stubbed in
sections C / D / F / G to record its arguments and run real in H / N.  Section M stubs the two
status getters 0x03AB20 / 0x0584C8 of 0x07CB30 (their results are inputs of the model) and
records the calls of 0x09ED90 / 0x09EDEC; section L stubs the five getters of 0x023B18;
section K stubs the record writer 0x0BDBCC and, for 0x01ED6C, its six callees.

  Q  independent audit (2026-11-29): the byte [972C] / [972D] exception to the override (both bytes force
     [6254] = 0 and [62DC] = 7.0, so their onset is a step in [62E4] with G3 open: pulses); byte [65F6] == 1
     lifts the five-pulse burst limit (0x03A97A zeroes AGE and N every pass: twelve pulses at 2.0 per pass,
     then none while S is held); the 20.19c thresholds again at 1200 / 3600 RPM, 20 C, 1800 RPM and 0 RPM

History: sections M, the K sequences and writers, the L 0x023B18 block, the G enable-byte
copies, the H numbers and the ROM bisection in P were added on 2026-11-28 by the third decode
that settled the adversarial review (REVIEW HISTORY in the trace).  The K print used to say
"third consecutive pass" beside a list whose first 1 is the fourth entry; the 21.45 / 13.40
openings at boost error 0 came from a 0.05-step model grid and were never asserted -- both
are replaced by assertions on the ROM.

ROUNDING: the model computes each fadd / fsub / fmul exactly and rounds TOWARD ZERO, as the
emulator does (corrections items 106 / 110).  The table lookups inside the model are the ROM's
own 0x0BE830 / 0x0BE874 / 0x0BE8AC run standalone (verified in helpers_interp_trace.txt) and
are tied to the table data in section T.  No statement in the trace rests on the last bit.
Names are neutral: nothing here establishes what a RAM cell physically is.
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
import sh2e_emu as E          # noqa: E402
import desc_types as T        # noqa: E402
import defs as DEFS           # noqa: E402

BIN = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
ROM = open(BIN, 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
ROM_STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
ROM_E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
f2b, b2f = E.f2b, E.b2f
M32 = 0xFFFFFFFF
random.seed(20261128)
CHECKS = [0]
COVER = {}


def ok(cond, msg):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError(msg)


def u16(rom, a): return struct.unpack_from('>H', rom, a)[0]
def u32(rom, a): return struct.unpack_from('>I', rom, a)[0]
def romf(rom, a): return struct.unpack_from('>f', rom, a)[0]
def sx8(v): return E.sext(v, 8)
def sx16(v): return E.sext(v, 16)


def sar(v, n):
    return (E.s32(v) >> n) & M32


def isnan_b(b):
    return (b & 0x7F800000) == 0x7F800000 and (b & 0x007FFFFF) != 0


def same(a, b):
    return a == b or (isnan_b(a) and isnan_b(b))


# ------------------------------------------------------------------ emulator with MMIO capture
class PEmu(E.Emu):
    def __init__(self, rom=ROM):
        super().__init__(rom)
        self.mmio_writes = []

    def write(self, a, n, v):
        a &= M32
        if 0xFFFFE000 <= a <= 0xFFFFFFFF:
            self.mmio_writes.append((a, n, v & ((1 << (8 * n)) - 1)))
            self.mmios[a] = v & ((1 << (8 * n)) - 1)
            return
        super().write(a, n, v)


def cover(e, name):
    COVER.setdefault(name, set()).update(e.executed)


# ------------------------------------------------------------------ float model primitives
def arith(op, xb, yb):
    x, y = b2f(xb), b2f(yb)
    fn = {'+': lambda p, q: p + q, '-': lambda p, q: p - q, '*': lambda p, q: p * q}[op]
    if not (math.isfinite(x) and math.isfinite(y)):
        try:
            return f2b(fn(x, y))
        except (OverflowError, ValueError):
            return f2b(math.nan)
    q = fn(Fraction(x), Fraction(y))
    return f2b(fn(x, y)) if q == 0 else E.rz_bits(q)


def fadd(p, q): return arith('+', p, q)
def fsub(p, q): return arith('-', p, q)
def fmul(p, q): return arith('*', p, q)
def gt(n, m): return b2f(n) > b2f(m)       # fcmp/gt FRm,FRn: T = (FRn > FRm), false with NaN


def nxt(b, k=1):
    """the float32 k steps above (k > 0) or below a positive finite value, as bits."""
    return b + k


ONE = f2b(1.0)
ZERO = 0x00000000

# ------------------------------------------------------------------ ROM routines used as model primitives
_CACHE = {}


def romcall(rom, fn, regs=None, fbits=None):
    """Run a (verified) library routine standalone.  Returns (r0, fr0 bits)."""
    key = (id(rom), fn, tuple(sorted((regs or {}).items())), tuple(sorted((fbits or {}).items())))
    if key not in _CACHE:
        e = E.Emu(rom)
        for k, v in (fbits or {}).items():
            e.FR[k] = v
        e.call(fn, regs=regs or {})
        _CACHE[key] = (e.R[0], e.FR[0])
    return _CACHE[key]


def lk(rec, xb, rom=ROM): return romcall(rom, 0x0BE830, {4: rec}, {4: xb})[1]       # f32 1-D lookup
def lk8(rec, xb, rom=ROM): return romcall(rom, 0x0BE874, {4: rec}, {4: xb})[0]      # fixed-u8 1-D -> r0
def lk16(rec, xb, rom=ROM): return romcall(rom, 0x0BE8AC, {4: rec}, {4: xb})[0]     # fixed-u16 1-D -> r0
def fmax(a, b, rom=ROM): return romcall(rom, 0x0BE960, None, {4: a, 5: b})[1]
def fmin(a, b, rom=ROM): return romcall(rom, 0x0BE970, None, {4: a, 5: b})[1]
def outside(x, c, h, rom=ROM): return romcall(rom, 0x0BE608, None, {4: x, 5: c, 6: h})[0] & 0xFF


# ------------------------------------------------------------------ addresses
A_LAT, A_ECT, A_DTH, A_RPM = 0xFFFF734C, 0xFFFF6350, 0xFFFF62E4, 0xFFFF6624
A_TGT, A_MAP, A_ATM, A_ECT2 = 0xFFFF5CA8, 0xFFFF620C, 0xFFFF6898, 0xFFFF6354
A_IDLE, A_SEL, A_HOLD, A_CRANK, A_CS, A_GATE = (0xFFFF6254, 0xFFFF844F, 0xFFFF7D18, 0xFFFF726C,
                                                0xFFFF67FC, 0xFFFF8EDC)
A_MASK, A_CUT1, A_DRPM, A_N = 0xFFFF7D80, 0xFFFF7C9D, 0xFFFF6634, 0xFFFF67EC
G = 0xFFFF7C30                       # the block: f32 at +0 .. +0x28, bytes at +0x2C .. +0x34
A_FIX, A_FIXL = 0xFFFF7C28, 0xFFFF7C2C
A_AMT, A_F34, A_DFAC, A_OUT, A_OUTL, A_F44 = G, G + 4, G + 8, G + 12, G + 16, G + 20
A_CUM, A_CTHR, A_BERR, A_BASE, A_ECTC = G + 24, G + 28, G + 32, G + 36, G + 40
A_CNT, A_NTHR, A_FLAG, A_DLY, A_C62, A_PREV, A_AGE = (G + 44, G + 45, G + 46, 0xFFFF7C60, 0xFFFF7C62,
                                                      0xFFFF7C63, G + 52)
A_7E50, A_A232 = 0xFFFF7E50, 0xFFFFA232

R_RPM, R_BERR, R_AECT = 0x0AC7B0, 0x0AC7C4, 0x0AC7D8
R_NTHR_A, R_NTHR_B, R_CTHR_A, R_CTHR_B = 0x0AC7EC, 0x0AC7F8, 0x0AD3D8, 0x0AD3EC
R_BASE_A, R_BASE_B, R_ECT_B, R_ECT_C, R_DLY, R_ECT_D = 0x0AD368, 0x0AD37C, 0x0AD390, 0x0AD3A4, 0x0AD3B8, 0x0AD3C4
C_STEPN, C_RSTN, C_RSTC = 0x0CBC07, 0x0CBC08, 0x0CBC09
C_DRPM, C_FIX, C_MINTH, C_MINAMT, C_DACT, C_STEP = 0x0CC498, 0x0CC49C, 0x0CC4A0, 0x0CC4A4, 0x0CC4A8, 0x0CC4AC

NAMES = {   # record -> (data pointer, definition name)
    R_RPM: (0x0CD118, 'Tip-in Enrichment Compensation (RPM)'),
    R_BERR: (0x0CD14C, 'Tip-in Enrichment Compensation (Boost Error)'),
    R_AECT: (0x0CD155, 'Tip-in Enrichment Compensation A (ECT)'),
    R_NTHR_A: (0x0CD165, 'Tip-in Enrichment Disable Applied Counter Threshold A (ECT)'),
    R_NTHR_B: (0x0CD175, 'Tip-in Enrichment Disable Applied Counter Threshold B (ECT)'),
    R_CTHR_A: (0x0CEE60, 'Tip-in Enrichment Disable Throttle Cumulative Threshold A (ECT)'),
    R_CTHR_B: (0x0CEE80, 'Tip-in Enrichment Disable Throttle Cumulative Threshold B (ECT)'),
    R_BASE_A: (0x0CED50, 'Throttle Tip-in Enrichment A'),
    R_BASE_B: (0x0CEDBC, 'Throttle Tip-in Enrichment B'),
    R_ECT_B: (0x0CEDE0, 'Tip-in Enrichment Compensation B (ECT)'),
    R_ECT_C: (0x0CEE00, 'Tip-in Enrichment Compensation C (ECT)'),
    R_ECT_D: (0x0CEE40, 'Tip-in Enrichment Compensation D (ECT)'),
}
SCALARS = {
    C_RSTN: ('u8', 'Tip-in Enrichment Applied Counter Reset'),
    C_RSTC: ('u8', 'Tip-in Throttle Cumulative Reset'),
    C_MINTH: ('f32', 'Minimum Tip-in Enrichment Activation (Throttle)'),
    C_MINAMT: ('f32', 'Minimum Tip-in Enrichment Activation'),
    C_DACT: ('f32', 'Tip-in Enrichment Compensation D (ECT) Activation'),
    C_DRPM: ('f32', 'Overrun Enrich RPM Delta Activation'),
    C_FIX: ('f32', 'Overrun initial injector enrichment (pulsewidth)'),
}


def expand(W):
    out = {}
    for a, (n, v) in W.items():
        for i in range(n):
            out[a + i] = (v >> (8 * (n - 1 - i))) & 0xFF
    return out


def stub_crit(e, log=None):
    def enter(em):
        if log is not None:
            log.append(('enter', em.R[4]))
    def leave(em):
        if log is not None:
            log.append(('leave', em.R[4]))
    e.stub(0x00317C, r0=0x5A, fn=enter)
    e.stub(0x003190, fn=leave)


def stub_crit2(e):
    def enter(em):
        em.write(em.R[4], 4, 0x000000A0)         # 0x0BE81C stores the old mask through r4
    e.stub(0x0BE81C, fn=enter)
    e.stub(0x0BE82C)


# ====================================================================== T  tables
def interp(axis, vals, x):
    if x <= axis[0]:
        return vals[0]
    if x >= axis[-1]:
        return vals[-1]
    for i in range(len(axis) - 1):
        if axis[i] <= x <= axis[i + 1]:
            if axis[i + 1] == axis[i]:
                return vals[i]
            t = (x - axis[i]) / (axis[i + 1] - axis[i])
            return vals[i] + t * (vals[i + 1] - vals[i])
    raise AssertionError('axis')


def section_T():
    d = DEFS.load()
    print('T  records, data pointers and definition names (joined on the DATA pointer)')
    for rec, (dp, name) in sorted(NAMES.items()):
        ok(u32(ROM, rec + 8) == dp, f'{rec:06X} data pointer')
        hit = d.at(dp)
        ok(hit and any(t.name == name for t in hit), f'{dp:06X} definition name {name}')
        tb = T.read_table(ROM, rec)
        ax, vals = tb['axes']['x'], tb['values']
        fx = tb['fixed']
        n = 0
        xs = sorted(set(ax + [ax[0] - 5.0, ax[-1] + 7.0] + [(ax[i] + ax[i + 1]) / 2 for i in range(len(ax) - 1)]
                        + [ax[i] * 0.75 + ax[i + 1] * 0.25 for i in range(len(ax) - 1)]))
        for x in xs:
            xb = f2b(x)
            want = interp(ax, vals, b2f(xb))
            if fx is not None:
                got = lk8(rec, xb) if fx['cell_typecode'] == 0x04 else lk16(rec, xb)
                ok(abs(got - want) <= 1.0, f'{rec:06X} fixed lookup at {x}: {got} vs {want}')
            else:
                got = b2f(lk(rec, xb))
                ok(abs(got - want) <= 1e-4 * max(1.0, abs(want)), f'{rec:06X} lookup at {x}: {got} vs {want}')
            n += 1
        print(f'   0x{rec:06X} data 0x{dp:06X} {tb["type_name"]:7s} x{len(ax):2d} {"fixed " if fx else "scaled"} '
              f'axis {ax[0]:g}..{ax[-1]:g}  values {min(vals):g}..{max(vals):g}  "{name}"  ({n} points)')
    tip = [t for t in d.tables if 'ip-in' in t.name]
    ok(len(tip) == 17 and {t.address for t in tip} == {dp for dp, _ in NAMES.values()} | {C_RSTN, C_RSTC, C_MINTH,
                                                                                          C_MINAMT, C_DACT},
       f'the definitions named "Tip-in": {len(tip)}')
    print(f'   {len(tip)} definitions carry "Tip-in" in their name: the 12 tables above and the 5 scalars below; every '
          f'one is accounted for')
    dly = T.read_table(ROM, R_DLY)
    ok(d.at(u32(ROM, R_DLY + 8)) in (None, []), 'the delay record 0x0AD3B8 has no definition')
    print(f'   0x{R_DLY:06X} data 0x{u32(ROM, R_DLY + 8):06X} fixed u16, values {min(dly["values"])}..'
          f'{max(dly["values"])}: no definition names it')
    for a, (kind, name) in sorted(SCALARS.items()):
        hit = d.at(a)
        ok(hit and any(t.name == name for t in hit), f'{a:06X} definition name {name}')
        v = ROM[a] if kind == 'u8' else romf(ROM, a)
        print(f'   0x{a:06X} {kind:3s} = {v:g}  "{name}"')
    for a in (C_STEPN, C_STEP, 0x0CBDA6, 0x0F8A84, 0x0F8A86, 0x0D63C0, 0x0C3078, 0x0C32D4, 0x0C32D8):
        ok(d.at(a) in (None, []), f'{a:06X} is not definition-named')
    print('   no definition at 0x0CBC07, 0x0CC4AC, 0x0CBDA6, 0x0F8A84, 0x0F8A86, 0x0D63C0, 0x0C3078, 0x0C32D4, 0x0C32D8')
    # axis names
    names = {}
    for t in d.tables:
        for ax in t.axes:
            if ax.address:
                names.setdefault(ax.address, set()).add(ax.name)
    for rec, want in ((R_BASE_A, 'Throttle Angle Change'), (R_BASE_B, 'Throttle Angle Change'),
                      (R_RPM, 'Engine Speed'), (R_BERR, 'Boost Error'), (R_ECT_C, 'Coolant Temperature'),
                      (R_ECT_D, 'Coolant Temperature'), (R_CTHR_B, 'Coolant Temperature')):
        ap = u32(ROM, rec + 4)
        ok(names.get(ap) == {want}, f'{rec:06X} axis {ap:06X}: {names.get(ap)}')
    # two more inputs, from bytes (added at step 4): each is the fr4 of a 0x0BE830 lookup whose axis is definition-named
    ok(u16(ROM, 0x036094) == 0xD280 and u32(ROM, 0x036298) == 0xFFFF62DC and u16(ROM, 0x036096) == 0xF428
       and u16(ROM, 0x0360BE) == 0xD47B and u32(ROM, 0x0362AC) == 0x0AC5D0 and u16(ROM, 0x0360C4) == 0x420B
       and u32(ROM, 0x0AC5D0 + 4) == 0x0CCD88 and names[0x0CCD88] == {'Throttle Plate Opening Angle'},
       '[62DC] -> axis "Throttle Plate Opening Angle"')
    ok(u16(ROM, 0x02F99A) == 0xD225 and u32(ROM, 0x02FA30) == 0xFFFF620C and u16(ROM, 0x02F99C) == 0xF428
       and u16(ROM, 0x02F9A6) == 0xD425 and u32(ROM, 0x02FA3C) == 0x0AC34C and u16(ROM, 0x02F9AA) == 0x420B
       and u32(ROM, 0x0AC34C + 4) == 0x0CC840 and names[0x0CC840] == {'Manifold Pressure'},
       '[620C] -> axis "Manifold Pressure"')
    ok(names[0x0C36F8] == {'Atmospheric Pressure'}, 'axis 0x0C36F8 (x = [6898], hole9_identity_trace.txt)')
    print('   [62DC] is the fr4 of T(0x0AC5D0) at 0360C4, axis 0x0CCD88 "Throttle Plate Opening Angle"; [620C] the fr4 of '
          'T(0x0AC34C) at 02F9AA, axis 0x0CC840 "Manifold Pressure"')
    print('   axis names (definition): [62E4] -> "Throttle Angle Change" (0x0CED08 / 0x0CED74), [6624] -> "Engine Speed" '
          '(0x0CD0D8),\n   [7C50] -> "Boost Error" (0x0CD128), [6350] -> "Coolant Temperature" (0x0CC624), '
          '[6354] -> "Coolant Temperature" (0x0CC664)')


# ====================================================================== A  0x03AA00
def section_A():
    n = 0
    vals = [0.0, 100.0, 504.0, 759.9, 760.0, 760.1, 1000.0, 1898.0, -5.0]
    for atm in vals:
        for tgt in vals:
            for mp in (0.0, 250.0, 760.0, 1500.0):
                e = E.Emu(ROM)
                e.ram_f32(A_ATM, atm); e.ram_f32(A_TGT, tgt); e.ram_f32(A_MAP, mp)
                e.call(0x03AA00)
                cover(e, '03AA00')
                want = fsub(fmax(f2b(atm), f2b(tgt)), f2b(mp))
                ok(e.writes == expand({A_BERR: (4, want)}), f'03AA00 {atm} {tgt} {mp}')
                ok(abs(b2f(want) - (max(atm, tgt) - mp)) < 1e-3, '03AA00 value')
                ok(not e.uninit_reads, f'03AA00 reads {e.uninit_reads}')
                n += 1
    ok(len({a for a in COVER['03AA00'] if 0x03AA00 <= a < 0x03AA24}) == 18, '03AA00 coverage')
    print(f'A  0x03AA00: {n} cases; [7C50] = max([6898], [5CA8]) - [620C]; reads exactly those three cells, '
          f'writes [7C50] only')


# ====================================================================== B  0x03A9B8
def m_base(dth, ect, sel):
    base = lk(R_BASE_A if sel == 1 else R_BASE_B, dth)
    ectc = lk(R_ECT_B if sel == 1 else R_ECT_C, ect)
    return base, ectc


def section_B():
    n = 0
    tb = T.read_table(ROM, R_BASE_B)
    xs = [-3.0, 0.0, 0.5, 0.85, 0.98, 1.0, 1.5, 2.35, 3.0, 10.0, 31.3, 31.31, 60.0]
    for sel in (0, 1, 2, 0xFF):
        for dth in xs:
            for ect in (-45.0, -40.0, -5.0, 20.0, 55.0, 60.0, 90.0, 110.0, 130.0):
                e = E.Emu(ROM)
                e.ram_f32(A_DTH, dth); e.ram_f32(A_ECT, ect); e.ram_u8(A_SEL, sel)
                e.call(0x03A9B8)
                cover(e, '03A9B8')
                base, ectc = m_base(f2b(dth), f2b(ect), sel)
                ok(e.writes == expand({A_BASE: (4, base), A_ECTC: (4, ectc)}), f'03A9B8 {sel} {dth} {ect}')
                ok(not e.uninit_reads, f'03A9B8 reads {e.uninit_reads}')
                n += 1
    ok(len({a for a in COVER['03A9B8'] if 0x03A9B8 <= a < 0x03AA00}) == 36, '03A9B8 coverage')
    print(f'B  0x03A9B8: {n} cases; [7C54] = T(0x0AD368 if byte [844F] == 1 else 0x0AD37C, [62E4]); [7C58] = '
          f'T(0x0AD390 if byte [844F] == 1 else 0x0AD3A4, [6350]); all 36 instructions executed')
    print('   base B at [62E4] = ' + ', '.join(f'{x:g}: {b2f(lk(R_BASE_B, f2b(x))):g}' for x in
                                             (0.0, 0.85, 0.98, 2.35, 5.86, 15.6, 31.3, 60.0)))
    ok(tb['values'][0] == 424.0 and tb['values'][-1] == 1568.0, 'base B ends')


# ====================================================================== C  0x03A684
BASE_STATE = dict(lat=f2b(700.0), ect=f2b(90.0), dth=f2b(3.0), rpm=f2b(2400.0), tgt=f2b(900.0), map=f2b(400.0),
                  atm=f2b(760.0), dfac=ONE, cum=f2b(0.0), idle=0, sel=0, hold=0, crank=0, cs=0, gate=0,
                  age=0, cnt=0, flag=0, mask=0)


def m_dispatch(amt, gate, mask):
    """0x00DCE4(0, 7, ptr) -> 0x04AF88 -> 0x03DC46 -> 0x03DCB6: (calls, extra writes)."""
    calls, W = [], {}
    if gate != 0:
        return calls, W
    p = int(b2f(amt) / 0.25) & M32 if math.isfinite(b2f(amt)) else None
    for ch in range(4):
        if (mask >> ch) & 1:
            continue
        calls.append((ch, p))
        W[A_7E50] = (1, 1)
        W[A_A232] = (1, 1)
    return calls, W


def m_tipin(S, rom=ROM):
    W = {}
    age = min(S['age'] + 1, 255)
    W[A_AGE] = (1, age)
    cnt, cum, dth = S['cnt'], S['cum'], S['dth']
    if gt(ZERO, dth):                                   # 0.0 > [62E4]
        cnt = 0; W[A_CNT] = (1, 0)
        cum = ZERO; W[A_CUM] = (4, ZERO)
    else:
        if age >= rom[C_RSTN]:
            cnt = 0; W[A_CNT] = (1, 0)
        if age >= rom[C_RSTC]:
            cum = ZERO; W[A_CUM] = (4, ZERO)
    sel = S['sel']
    nthr = lk8(R_NTHR_A if sel == 1 else R_NTHR_B, S['ect'], rom) & 0xFF
    cthr = lk(R_CTHR_A if sel == 1 else R_CTHR_B, S['ect'], rom)
    W[A_NTHR] = (1, nthr); W[A_CTHR] = (4, cthr)
    berr = fsub(fmax(S['atm'], S['tgt'], rom), S['map'])
    W[A_BERR] = (4, berr)
    base = lk(R_BASE_A if sel == 1 else R_BASE_B, dth, rom)
    ectc = lk(R_ECT_B if sel == 1 else R_ECT_C, S['ect'], rom)
    W[A_BASE] = (4, base); W[A_ECTC] = (4, ectc)
    calls, why = [], None
    if gt(u32(rom, C_MINTH), dth):
        why = 'min-throttle'
    elif cnt >= nthr:
        why = 'counter'
    elif S['idle'] != 0:
        why = '[6254]'
    elif S['crank'] != 0:
        why = '[726C]'
    elif not gt(cthr, cum):
        why = 'cumulative'
    elif S['hold'] != 0:
        why = '[7D18]'
    else:
        f44 = lk(R_AECT, S['ect'], rom) if S['cs'] == 1 else ONE
        W[A_F44] = (4, f44)
        x = fmul(base, lk(R_RPM, S['rpm'], rom))
        x = fmul(x, lk(R_BERR, berr, rom))
        x = fmul(x, ectc)
        if not gt(u32(rom, C_DACT), dth):               # [62E4] >= [0x0CC4A8] (or NaN): the D factor too
            x = fmul(x, S['dfac'])
        x = fmul(x, f44)
        W[A_AMT] = (4, x)
        if gt(u32(rom, C_MINAMT), x):
            why = 'min-amount'
        else:
            W[A_OUT] = (4, x)
            W[A_OUTL] = (4, fadd(x, S['lat']))
            calls, w2 = m_dispatch(x, S['gate'], S['mask'])
            W.update(w2)
            cnt = min(cnt + 1, 255); W[A_CNT] = (1, cnt)
            cum = fadd(cum, dth); W[A_CUM] = (4, cum)
            W[A_FLAG] = (1, S['flag'] | 0x80)
            W[A_AGE] = (1, 0)
    if why is not None:
        W[A_FLAG] = (1, S['flag'] & 0x7F)
    return W, calls, why


def poke_tipin(e, S):
    for k, a in (('lat', A_LAT), ('ect', A_ECT), ('dth', A_DTH), ('rpm', A_RPM), ('tgt', A_TGT), ('map', A_MAP),
                 ('atm', A_ATM), ('dfac', A_DFAC), ('cum', A_CUM)):
        e.ram_u32(a, S[k])
    for k, a in (('idle', A_IDLE), ('sel', A_SEL), ('hold', A_HOLD), ('crank', A_CRANK), ('cs', A_CS),
                 ('gate', A_GATE), ('age', A_AGE), ('cnt', A_CNT), ('flag', A_FLAG)):
        e.ram_u8(a, S[k])
    e.ram_u16(A_MASK, S['mask'])


def r_tipin(S, rom=ROM):
    e = PEmu(rom)
    log = []
    stub_crit(e, log)
    e.stub(0x009C00, fn=lambda em: log.append(('9C00', em.R[4], em.R[5])))
    poke_tipin(e, S)
    e.call(0x03A684)
    return e, log


def check_tipin(S, tag, rom=ROM, name='03A684'):
    W, calls, why = m_tipin(S, rom)
    e, log = r_tipin(S, rom)
    if rom is ROM:
        cover(e, name)
    got = e.writes
    want = expand(W)
    amt = W.get(A_AMT, (4, 0))[1]
    if isnan_b(amt):                                    # NaN payloads are not modelled: compare the address set
        ok(set(got) == set(want), f'{tag}: write set (NaN amount)')
    else:
        ok(got == want, f'{tag}: writes differ: ' + ', '.join(
            f'{a:08X} rom {got.get(a)} model {want.get(a)}' for a in sorted(set(got) | set(want))
            if got.get(a) != want.get(a)))
        gc = [(x[1], x[2]) for x in log if x[0] == '9C00']
        ok(gc == calls, f'{tag}: 0x009C00 calls {gc} vs {calls}')
    ok(not e.uninit_reads, f'{tag}: unlisted input read {sorted(hex(a) for a in e.uninit_reads)}')
    ok(not e.mmio_writes, f'{tag}: peripheral write')
    fired = why is None
    kinds = [x[0] for x in log]
    if fired:
        ok(kinds[0] == 'enter' and kinds[-1] == 'leave' and log[0][1] == 16 and log[-1][1] == 0x5A,
           f'{tag}: the dispatch is inside the critical section (mask 16), {log}')
    else:
        ok(log == [], f'{tag}: no call on a non-firing pass')
    return W, calls, why


def rnd_state():
    S = dict(BASE_STATE)
    S['lat'] = f2b(random.choice([0.0, 673.25, 1124.75, 3147.0]))
    S['ect'] = f2b(random.choice([-45.0, -40.0, -12.5, 0.0, 33.0, 59.0, 60.0, 90.0, 110.0, 125.0]))
    S['dth'] = f2b(random.choice([-10.0, -0.5, 0.0, 0.5, 0.84, 0.85, 0.86, 0.99, 1.0, 1.01, 2.0, 5.0, 12.0,
                                  31.3, 80.0, random.uniform(-5, 40)]))
    S['rpm'] = f2b(random.choice([0.0, 500.0, 800.0, 1000.0, 2000.0, 3300.0, 4800.0, 7000.0,
                                  random.uniform(0, 7000)]))
    S['atm'] = f2b(random.choice([0.0, 600.0, 760.0]))
    S['tgt'] = f2b(random.choice([300.0, 760.0, 1200.0, 1898.0]))
    S['map'] = f2b(random.choice([200.0, 500.0, 700.0, 740.0, 760.0, 1100.0, 1900.0, random.uniform(150, 1900)]))
    S['dfac'] = f2b(random.choice([1.0, 1.0, 1.0, 0.0, 2.5]))
    S['cum'] = f2b(random.choice([0.0, 5.0, 22.9, 23.0, 23.1, 40.0, random.uniform(0, 30)]))
    for key, p in (('idle', 0.1), ('hold', 0.1), ('crank', 0.1), ('gate', 0.1)):
        S[key] = random.choice([1, 0x80, 0xFF, 2]) if random.random() < p else 0
    S['sel'] = random.choice([0, 0, 1, 2])
    S['cs'] = random.choice([0, 1, 2])
    S['age'] = random.choice([0, 1, 5, 20, 21, 22, 100, 254, 255])
    S['cnt'] = random.choice([0, 0, 1, 2, 3, 4, 5, 6, 255])
    S['flag'] = random.choice([0, 0x80, 0x7F, 0xFF, 0x01])
    S['mask'] = random.choice([0, 0, 0, 1, 3, 0xF, 0xFFFF])
    return S


def section_C():
    S = dict(BASE_STATE)
    W, calls, why = check_tipin(S, 'baseline')
    amt = W[A_AMT][1]
    ok(why is None and len(calls) == 4, 'baseline fires on four channels')
    print(f'C  0x03A684 baseline: [62E4] = 3.0, [6624] = 2400, [6350] = 90, [7C50] = 900 - 400 = 500 -> amount '
          f'[7C30] = {b2f(amt):.4f} = base {b2f(W[A_BASE][1]):g} * rpm {b2f(lk(R_RPM, S["rpm"])):g} * '
          f'boost-error {b2f(lk(R_BERR, W[A_BERR][1])):g} * ect {b2f(W[A_ECTC][1]):g} * [7C38] 1.0 * [7C44] 1.0;')
    print(f'   [7C3C] = amount, [7C40] = amount + [734C] = {b2f(W[A_OUTL][1]):.4f}; 0x009C00 calls {calls} '
          f'(r5 = trunc(amount / 0.25) = {calls[0][1]}); counter 0 -> {W[A_CNT][1]}, cumulative 0 -> '
          f'{b2f(W[A_CUM][1]):g}, bit 7 of [7C5E] set, age -> {W[A_AGE][1]}')
    n = 1
    # ---- each gate alone, with the float neighbours of every threshold
    minth, minamt, dact = u32(ROM, C_MINTH), u32(ROM, C_MINAMT), u32(ROM, C_DACT)
    rows = []
    for name, ch, expect in (
            ('[62E4] one ulp below [0x0CC4A0]', dict(dth=minth - 1), 'min-throttle'),
            ('[62E4] == [0x0CC4A0]', dict(dth=minth), None),
            ('[62E4] = 0.0', dict(dth=ZERO), 'min-throttle'),
            ('[62E4] = -0.0', dict(dth=0x80000000), 'min-throttle'),
            ('[62E4] = -1.0', dict(dth=f2b(-1.0), cnt=3, cum=f2b(9.0)), 'min-throttle'),
            ('counter 4 (threshold 5)', dict(cnt=4), None),
            ('counter 5 (threshold 5)', dict(cnt=5), 'counter'),
            ('counter 0x80 (unsigned compare)', dict(cnt=0x80), 'counter'),
            ('byte [6254] = 1', dict(idle=1), '[6254]'),
            ('byte [6254] = 0x80', dict(idle=0x80), '[6254]'),
            ('byte [726C] = 1', dict(crank=1), '[726C]'),
            ('cumulative one ulp below the threshold', dict(cum=lk(R_CTHR_B, f2b(90.0)) - 1), None),
            ('cumulative == threshold', dict(cum=lk(R_CTHR_B, f2b(90.0))), 'cumulative'),
            ('cumulative NaN', dict(cum=f2b(math.nan)), 'cumulative'),
            ('byte [7D18] = 1', dict(hold=1), '[7D18]'),
            ('byte [67FC] = 1 (A (ECT) factor)', dict(cs=1), None),
            ('byte [844F] = 1 (A tables)', dict(sel=1), None),
            ('byte [8EDC] = 1 (handler gate)', dict(gate=1), None),
            ('word [7D80] = 0x000F (all channels masked)', dict(mask=0x000F), None),
            ('word [7D80] = 0x0005', dict(mask=0x0005), None),
            ('boost error 0 ([620C] = 900)', dict(map=f2b(900.0)), 'min-amount'),
            ('[62E4] one ulp below [0x0CC4A8], [7C38] = 2.0', dict(dth=dact - 1, dfac=f2b(2.0)), None),
            ('[62E4] == [0x0CC4A8], [7C38] = 2.0', dict(dth=dact, dfac=f2b(2.0)), None),
            ('age 20 -> 21 (reset at 22)', dict(age=20, cnt=5, cum=f2b(30.0)), 'counter'),
            ('age 21 -> 22: counter and cumulative reset', dict(age=21, cnt=5, cum=f2b(30.0)), None),
            ('age 255 saturates', dict(age=255, cnt=9, cum=f2b(99.0)), None),
            ('[62E4] NaN (passes the min-throttle gate)', dict(dth=f2b(math.nan)), None)):
        S = dict(BASE_STATE); S.update(ch)
        W, calls, why = check_tipin(S, name)
        ok(why == expect, f'{name}: {why} vs {expect}')
        rows.append((name, why, len(calls), W))
        n += 1
    for name, why, nc, W in rows:
        amt = b2f(W[A_AMT][1]) if A_AMT in W else None
        print(f'   {name:48s} -> {"FIRE" if why is None else "no (" + why + ")":18s} calls {nc}'
              + (f'  amount {amt:.3f}' if amt is not None else ''))
    # the min-amount edge: find states that straddle [0x0CC4A4] exactly
    S = dict(BASE_STATE); S['map'] = f2b(900.0 - 48.0949)
    lo = hi = None
    for k in range(0, 300):
        S2 = dict(S); S2['map'] = f2b(870.0 + k * 0.05)
        W, calls, why = check_tipin(S2, f'min-amount scan {k}')
        n += 1
        a = b2f(W[A_AMT][1])
        if why is None and (lo is None or a < lo):
            lo = a
        if why == 'min-amount' and (hi is None or a > hi):
            hi = a
    ok(lo is not None and hi is not None and hi < 250.0 <= lo, f'min-amount edge {hi} {lo}')
    print(f'   min-amount edge: smallest firing amount {lo:.4f}, largest non-firing {hi:.4f} ([0x0CC4A4] = '
          f'{romf(ROM, C_MINAMT):g}; a pulse exactly equal to it fires: the test is [0x0CC4A4] > amount)')
    S = dict(BASE_STATE)
    # craft amount == 250 exactly: base 1000 (in a ROM copy) is not needed -- use an in-memory copy of the scalar
    Wb, _, _ = m_tipin(S)
    rom2 = bytearray(ROM); rom2[C_MINAMT:C_MINAMT + 4] = struct.pack('>I', Wb[A_AMT][1]); rom2 = bytes(rom2)
    W, calls, why = check_tipin(S, 'amount == threshold (copy)', rom2); n += 1
    ok(why is None, 'amount == threshold fires')
    rom3 = bytearray(ROM); rom3[C_MINAMT:C_MINAMT + 4] = struct.pack('>I', Wb[A_AMT][1] + 1); rom3 = bytes(rom3)
    W, calls, why = check_tipin(S, 'amount one ulp below threshold (copy)', rom3); n += 1
    ok(why == 'min-amount', 'amount below threshold does not fire')
    # ---- every byte input over all 256 values
    for key in ('idle', 'sel', 'hold', 'crank', 'cs', 'gate', 'age', 'cnt', 'flag'):
        for v in range(256):
            S = dict(BASE_STATE); S[key] = v
            check_tipin(S, f'{key} = {v}')
            n += 1
    for m in (0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x8000, 0xFFF0, 0xFFFF):
        S = dict(BASE_STATE); S['mask'] = m
        W, calls, why = check_tipin(S, f'mask {m:#x}')
        ok(len(calls) == 4 - bin(m & 0xF).count('1'), f'mask {m:#x}: {calls}')
        n += 1
    # ---- random states
    fires = 0
    whys = {}
    for i in range(16000):
        S = rnd_state()
        W, calls, why = check_tipin(S, f'random {i}')
        fires += why is None
        whys[why] = whys.get(why, 0) + 1
        n += 1
    body = {a for a in COVER['03A684'] if 0x03A684 <= a < 0x03A826}
    ok(len(body) == 209, f'0x03A684: {len(body)} of 209 instructions executed')
    print(f'   {n} cases in all (256 values of each byte input, 16,000 random states: {fires} fire; exits '
          + ', '.join(f'{k}: {v}' for k, v in sorted(whys.items(), key=lambda kv: str(kv[0])) if k) + ');')
    print('   every case: model == ROM for every byte written outside the stack, the exact write set, the list of '
          '0x009C00 calls, no unlisted input read, no peripheral write; all 209 instructions executed')
    # the three "jsr @r5" (fn_dump: target not statically resolved) land on 0x0BE830
    S = dict(BASE_STATE); S['cs'] = 1
    e = PEmu(ROM); stub_crit(e); e.stub(0x009C00)
    poke_tipin(e, S)
    seen = []
    e.R[15] = E.STACK_TOP; e.pr = E.RETURN_MAGIC; e.pc = 0x03A684
    while e.pc != E.RETURN_MAGIC:
        if e.pc == 0x0BE830:
            seen.append((e.pr - 4, e.R[4]))
        if e.pc in e.stubs:
            r0, fr0, fn = e.stubs[e.pc]
            if fn:
                fn(e)
            if r0 is not None:
                e.R[0] = r0 & M32
            e.pc = e.pr
            continue
        e.step()
    sites = [(f'{a:06X}', f'{r:06X}') for a, r in seen]
    ok([a for a, r in seen] == [0x03A718, 0x03A9E2, 0x03A9F0, 0x03A76E, 0x03A77E, 0x03A78C],
       f'0x0BE830 call sites {sites}')
    print(f'   0x0BE830 is entered from (jsr site, record): {sites} -- the three "jsr @r5" at 03A76E / 03A77E / '
          f'03A78C reach it through the pointer saved at @r15')
    # stock and 20.19e: the same model with that image's tables and scalars
    for rom, tag in ((ROM_STOCK, 'stock'), (ROM_E, '20.19e')):
        f = 0
        for i in range(1500):
            W, calls, why = check_tipin(rnd_state(), f'{tag} random {i}', rom)
            f += why is None
        print(f'   {tag}: 1,500 random states, model (with that image\'s calibration) == ROM; {f} fire')


# ====================================================================== D  sequences
def seq_run(throttle, state=None, verbose=False):
    """0x01F588 then 0x03A684 per pass.  Returns per-pass (dth, fired, cnt, cum, age)."""
    e = PEmu(ROM)
    stub_crit(e)
    calls = []
    e.stub(0x009C00, fn=lambda em: calls.append((em.R[4], em.R[5])))
    S = dict(BASE_STATE)
    if state:
        S.update(state)
    poke_tipin(e, S)
    for a in range(0xFFFF62DC, 0xFFFF6338, 4):
        e.ram_f32(a, throttle[0])
    out = []
    for th in throttle:
        e.ram_f32(0xFFFF62DC, th)
        e.call(0x01F588)
        nb = len(calls)
        e.writes.clear()
        Sm = dict(S)
        Sm.update(dth=e.read_u32(A_DTH), cum=e.read_u32(A_CUM), age=e.read_u8(A_AGE), cnt=e.read_u8(A_CNT),
                  flag=e.read_u8(A_FLAG))
        W, mc, why = m_tipin(Sm)
        e.call(0x03A684)
        ok(e.writes == expand(W), 'sequence: model == ROM')
        ok(calls[nb:] == mc, 'sequence: calls')
        out.append((b2f(e.read_u32(A_DTH)), why is None, e.read_u8(A_CNT), b2f(e.read_u32(A_CUM)),
                    e.read_u8(A_AGE), b2f(e.read_u32(A_AMT)) if why in (None, 'min-amount') else None, why))
    return out


def section_D():
    # D0: 0x01F588 alone: [62E4] = [62DC] now - [62DC] two calls earlier
    e = E.Emu(ROM)
    for a in range(0xFFFF62DC, 0xFFFF6338, 4):
        e.ram_f32(a, 0.0)
    hist = []
    n = 0
    for i in range(40):
        th = random.choice([0.0, 1.5, 3.25, 10.0, 47.5, 80.0])
        hist.append(th)
        e.ram_f32(0xFFFF62DC, th)
        e.call(0x01F588)
        cover(e, '01F588')
        p = lambda k: hist[-1 - k] if len(hist) > k else 0.0        # noqa: E731
        ok(e.read_u32(A_DTH) == fsub(f2b(th), f2b(p(2))), '[62E4]')
        ok(e.read_u32(0xFFFF62E8) == fsub(f2b(th), f2b(p(4))), '[62E8]')
        ok(e.read_u32(0xFFFF62EC) == fsub(f2b(th), f2b(p(8))), '[62EC]')
        n += 1
    ok(len({a for a in COVER['01F588'] if 0x01F588 <= a < 0x01F5D0}) == 36, '01F588 coverage')
    print(f'D  0x01F588: {n} calls; [62E4] = [62DC] - [62DC] two calls earlier ([62E8] four, [62EC] eight); '
          f'36 of 36 instructions')
    # D1: a steady ramp of 1.5 per pass from 5.0 for 40 passes, then held
    th = [5.0] * 3 + [5.0 + 1.5 * i for i in range(1, 41)] + [65.0] * 30
    out = seq_run(th)
    fired = [i for i, r in enumerate(out) if r[1]]
    ok(fired == [3, 4, 5, 6, 7, 29, 30, 31, 32, 33], f'ramp: {fired}')
    print(f'   D1 ramp 1.5 per pass for 40 passes: fires on passes {fired} -- five consecutive passes (counter 1..5), '
          f'"counter" for the next 21, then age 22 clears counter and cumulative and five more follow;')
    print(f'      [62E4] on the firing passes {[round(out[i][0], 3) for i in fired[:5]]} (the first is a one-pass '
          f'change, the rest two-pass changes)')
    print('      pass: [62E4] fired counter cumulative age why')
    for i in list(range(2, 10)) + list(range(27, 35)):
        r = out[i]
        print(f'      {i:3d}: {r[0]:6.2f} {str(r[1]):5s} {r[2]:3d} {r[3]:7.3f} {r[4]:3d} {r[6]}')
    # D1b: a 10-pass ramp, then held: the counter is cleared 22 passes after the last pulse
    th = [5.0] * 3 + [5.0 + 1.5 * i for i in range(1, 11)] + [20.0] * 40
    out = seq_run(th)
    fired = [i for i, r in enumerate(out) if r[1]]
    ok(fired == [3, 4, 5, 6, 7], f'short ramp: {fired}')
    last = fired[-1]
    reset = [i for i in range(last + 1, len(out)) if out[i][2] == 0][0]
    ok(reset - last == 22 and out[reset][3] == 0.0 and out[reset - 1][2] == 5, f'counter reset {reset - last} passes on')
    print(f'   D1b ramp for 10 passes then held: fires {fired}; counter 5 and cumulative {out[last][3]:g} are kept until '
          f'pass {reset} = {reset - last} passes after the last pulse ([0x0CBC08] = [0x0CBC09] = 22), then both 0')
    # D2: step, wait, step
    th = [10.0] * 3 + [14.0] * 30 + [18.0] * 30
    out = seq_run(th)
    fired = [i for i, r in enumerate(out) if r[1]]
    ok(fired == [3, 4, 33, 34], f'steps: {fired}')
    print(f'   D2 a 4-point step at pass 3 and again at pass 33: fires on passes {fired} -- twice per step, because '
          f'the change is taken over two passes; counter after the second step {out[34][2]} (reset in between at age 22)')
    # D3: a negative two-pass change resets counter and cumulative at once
    th = [10.0] * 3 + [12.0, 14.0, 16.0, 18.0] + [13.0] + [15.0, 17.0, 19.0, 21.0, 23.0, 25.0, 27.0, 29.0]
    out = seq_run(th)
    neg = [i for i, r in enumerate(out) if r[0] < 0]
    fired = [i for i, r in enumerate(out) if r[1]]
    ok(neg == [7, 8] and all(out[i][2] == 0 and out[i][3] == 0.0 for i in neg), f'negative change clears {neg}')
    ok(fired == [3, 4, 5, 6, 9, 10, 11, 12, 13], f'D3 fired {fired}')
    print(f'   D3 ramp 2 per pass, one drop of 5 at pass 7, ramp again: [62E4] < 0 on passes {neg} -> counter 0 and '
          f'cumulative 0 there; fired {fired} (four before the drop, five after)')
    # D4: the cumulative limit: counter threshold raised in an in-memory copy is not needed -- use big steps
    th = [0.0] * 3 + [8.0 * i for i in range(1, 9)] + [64.0] * 5
    out = seq_run(th)
    fired = [i for i, r in enumerate(out) if r[1]]
    blocked = [r[6] for r in out[fired[-1] + 1:fired[-1] + 3]]
    print(f'   D4 ramp 8 per pass: fires {fired}; cumulative after each {[round(out[i][3], 2) for i in fired]}; the '
          f'next passes stop on {blocked} (threshold {b2f(lk(R_CTHR_B, f2b(90.0))):.4f})')
    ok(blocked[0] == 'cumulative', 'cumulative limit reached before the counter')


# ====================================================================== E  the D-(ECT) factor
def m_dfac(S, rom=ROM):
    W = {}
    dly = lk16(R_DLY, S['ect2'], rom) & 0xFFFF
    W[A_DLY] = (2, dly)
    c = S['c62']
    if c > 0:
        c = (sx8(c) - 1) & 0xFF
        W[A_C62] = (1, c)
    f15, f14 = S['f34'], S['f38']
    if c == 0:
        c = rom[C_STEPN]; W[A_C62] = (1, c)
        v = fmax(fsub(S['f34'], u32(rom, C_STEP)), ONE, rom)
        f15 = f14 = v
    if outside(S['f34'], ONE, 0x39000000, rom) == 0 and S['crank'] == 0:
        f14 = ONE
    elif not (S['n'] >= dly):
        v = lk(R_ECT_D, S['ect2'], rom)
        f15 = f14 = v
        c = rom[C_STEPN]; W[A_C62] = (1, c)
    W[A_F34] = (4, f15); W[A_DFAC] = (4, f14)
    return W


def r_dfac(S, rom=ROM):
    e = E.Emu(rom)
    e.ram_u32(A_ECT2, S['ect2']); e.ram_u16(A_N, S['n']); e.ram_u32(A_F34, S['f34']); e.ram_u32(A_DFAC, S['f38'])
    e.ram_u8(A_C62, S['c62']); e.ram_u8(A_CRANK, S['crank'])
    e.call(0x03A8C8)
    return e


def section_E():
    # init 0x03A5E4
    n = 0
    for ect in (-40.0, 0.0, 85.0):
        for cut in (0, 1, 0x80):
            e = E.Emu(ROM)
            e.ram_f32(A_ECT2, ect); e.ram_u8(A_CUT1, cut)
            e.call(0x03A5E4)
            cover(e, '03A5E4')
            v = lk(R_ECT_D, f2b(ect))
            ok(e.writes == expand({A_PREV: (1, cut), A_C62: (1, ROM[C_STEPN]), A_F34: (4, v), A_DFAC: (4, v)}),
               '03A5E4')
            ok(v == ONE, 'shipped D (ECT) table = 1.0')
            n += 1
    # 0x03A97A
    for flag in (0, 1, 2, 0xFF):
        e = E.Emu(ROM)
        e.ram_u8(0xFFFF65F6, flag); e.ram_f32(A_ECT2, 20.0)
        e.ram_u8(A_AGE, 77); e.ram_u8(A_CNT, 4)
        e.call(0x03A97A)
        cover(e, '03A97A')
        v = lk(R_ECT_D, f2b(20.0))
        want = expand({A_F34: (4, v), A_DFAC: (4, v), A_AGE: (1, 0), A_CNT: (1, 0), A_C62: (1, ROM[C_STEPN])}) \
            if flag == 1 else {}
        ok(e.writes == want, f'03A97A flag {flag}')
        n += 1
    # 0x03A8C8, shipped and in a copy with D = 2.0 below 40 C and a 100-pass delay
    rom2 = bytearray(ROM)
    dp, dq = u32(ROM, R_ECT_D + 8), u32(ROM, R_DLY + 8)
    for i in range(8):
        rom2[dp + 2 * i:dp + 2 * i + 2] = struct.pack('>H', 4096)          # raw 4096 * 2^-11 = 2.0
        rom2[dq + 2 * i:dq + 2 * i + 2] = struct.pack('>H', 100)
    rom2 = bytes(rom2)
    ok(b2f(lk(R_ECT_D, f2b(0.0), rom2)) == 2.0, 'copy: D = 2.0')
    for rom, tag in ((ROM, 'shipped'), (rom2, 'copy')):
        for i in range(3000):
            S = dict(ect2=f2b(random.choice([-40.0, 0.0, 35.0, 45.0, 90.0])), n=random.choice([0, 1, 99, 100, 101, 750,
                                                                                               0x8000, 0xFFFF]),
                     f34=f2b(random.choice([0.0, 1.0, 1.0001, 1.00012, 1.0002, 0.9999, 0.99985, 1.05, 1.096, 1.2,
                                            2.0, 3.5])),
                     f38=f2b(random.choice([0.0, 1.0, 2.0])), c62=random.choice([0, 1, 2, 3, 0x7F, 0x80, 0xFF]),
                     crank=random.choice([0, 0, 1, 0x80]))
            e = r_dfac(S, rom)
            cover(e, '03A8C8 ' + tag)
            ok(e.writes == expand(m_dfac(S, rom)), f'03A8C8 {tag} {S}')
            n += 1
    cs = {a for a in COVER['03A8C8 shipped'] if 0x03A8C8 <= a < 0x03A97A}
    cc = {a for a in COVER['03A8C8 copy'] if 0x03A8C8 <= a < 0x03A97A}
    ok(len(cc) == 89 and sorted(cc - cs) == list(range(0x03A950, 0x03A962, 2)),
       f'03A8C8 coverage {len(cs)} / {len(cc)}: {[hex(a) for a in sorted(cc - cs)]}')
    # shipped: from init the factor is 1.0 and stays 1.0
    S = dict(ect2=f2b(-20.0), n=0, f34=ONE, f38=ONE, c62=ROM[C_STEPN], crank=1)
    for i in range(50):
        if i == 10:
            S['crank'] = 0
        W = m_dfac(S)
        e = r_dfac(S)
        ok(e.writes == expand(W), 'shipped sequence')
        S['n'] = min(S['n'] + 1, 0xFFFF) if S['crank'] == 0 else 0
        S['f34'], S['f38'], S['c62'] = W[A_F34][1], W[A_DFAC][1], W.get(A_C62, (1, S['c62']))[1]
        ok(S['f38'] == ONE and S['f34'] == ONE, 'shipped: [7C38] stays 1.0')
    # copy: held at 2.0 for 100 passes of [67EC], then -0.096 per call down to 1.0
    S = dict(ect2=f2b(0.0), n=0, f34=f2b(2.0), f38=f2b(2.0), c62=1, crank=0)
    tr = []
    for i in range(125):
        W = m_dfac(S, rom2)
        S['n'] += 1
        S['f34'], S['f38'], S['c62'] = W[A_F34][1], W[A_DFAC][1], W.get(A_C62, (1, S['c62']))[1]
        tr.append(b2f(S['f38']))
    ok(all(v == 2.0 for v in tr[:100]) and tr[100] < 2.0 and tr[-1] == 1.0, 'copy: hold then decay')
    print(f'E  0x03A5E4 / 0x03A97A / 0x03A8C8: {n} cases, model == ROM.  0x03A8C8: 89 of 89 instructions in the copy, '
          f'{len(cs)} with the shipped tables -- 03A950..03A960 (re-seed while [67EC] < delay) cannot run with delay 0.')
    print(f'   shipped: "Tip-in Enrichment Compensation D (ECT)" = 1.0 at every cell and the delay record 0x0AD3B8 '
          f'= 0 -> [7C34] = [7C38] = 1.0 from init on (50-call sequence).')
    print(f'   copy (D = 2.0, delay 100): [7C38] = 2.0 while [67EC] < 100, then '
          f'{", ".join(f"{v:.3f}" for v in tr[100:104])} ... {tr[110]:.3f}, 1.0 from call '
          f'{[i for i, v in enumerate(tr) if v == 1.0][0]} (step [0x0CC4AC] = {romf(ROM, C_STEP):g} every '
          f'[0x0CBC07] = {ROM[C_STEPN]} call)')


# ====================================================================== F  0x03A610
def section_F():
    n = fires = 0
    thr = u32(ROM, C_DRPM)

    def run(prev, cur, idle, drpm, hold, lat=f2b(800.0), gate=0, mask=0):
        e = PEmu(ROM)
        log = []
        stub_crit(e, log)
        e.stub(0x009C00, fn=lambda em: log.append(('9C00', em.R[4], em.R[5])))
        e.ram_u8(A_PREV, prev); e.ram_u8(A_CUT1, cur); e.ram_u8(A_IDLE, idle); e.ram_u32(A_DRPM, drpm)
        e.ram_u8(A_HOLD, hold); e.ram_u32(A_LAT, lat); e.ram_u8(A_GATE, gate); e.ram_u16(A_MASK, mask)
        e.call(0x03A610)
        cover(e, '03A610')
        fire = prev == 1 and cur == 0 and idle == 1 and gt(thr, drpm) and hold == 0
        W = {A_PREV: (1, cur)}
        calls = []
        if fire:
            amt = u32(ROM, C_FIX)
            W[A_FIX] = (4, amt); W[A_FIXL] = (4, fadd(amt, lat))
            calls, w2 = m_dispatch(amt, gate, mask)
            W.update(w2)
        ok(e.writes == expand(W), f'03A610 {prev} {cur} {idle} {b2f(drpm)} {hold}')
        ok([(x[1], x[2]) for x in log if x[0] == '9C00'] == calls, '03A610 calls')
        ok(not e.uninit_reads, f'03A610 reads {e.uninit_reads}')
        return fire, calls

    for prev in (0, 1, 2, 0x81):
        for cur in (0, 1, 0x80):
            for idle in (0, 1, 2, 0xFF):
                for drpm in (thr - 1, thr, thr + 1, f2b(-100.0), f2b(0.0), f2b(math.nan)):
                    for hold in (0, 1):
                        f, c = run(prev, cur, idle, drpm, hold)
                        n += 1; fires += f
    f, c = run(1, 0, 1, f2b(-30.0), 0)
    ok(f and c == [(k, 5600) for k in range(4)], f'fixed pulse calls {c}')
    f, c2 = run(1, 0, 1, f2b(-30.0), 0, gate=1); ok(f and c2 == [], 'gate')
    f, c3 = run(1, 0, 1, f2b(-30.0), 0, mask=0x000A); ok([k for k, p in c3] == [0, 2], 'mask')
    ok(len({a for a in COVER['03A610'] if 0x03A610 <= a < 0x03A684}) == 58, '03A610 coverage')
    print(f'F  0x03A610: {n + 3} cases ({fires} fire); fires only when byte [7C63] == 1 (the [7C9D] of the previous '
          f'call), byte [7C9D] == 0, byte [6254] == 1, [0x0CC498] = {romf(ROM, C_DRPM):g} > [6634], byte [7D18] == 0;')
    print(f'   then [7C28] = [0x0CC49C] = {romf(ROM, C_FIX):g}, [7C2C] = that + [734C], and the same message row: '
          f'0x009C00 calls {c}; [7C63] = [7C9D] on every call; 58 of 58 instructions')


# ====================================================================== G  the message row
def section_G():
    ok(u32(ROM, 0x011B98) == 0x011D1C, 'table 0 of 0x00DCE4')
    row = 0x011D1C + 8 * 7
    ok(u16(ROM, row) == 0xFFFF and u16(ROM, row + 2) == 1 and u32(ROM, row + 4) == 0x04AF88, 'row 7')
    ok(u16(ROM, row + 8) == 0xFFFF and u16(ROM, row + 10) == 2 and u32(ROM, row + 12) == 0x04AF9A, 'row 8')
    ok(ROM[0x063E30:0x063E38] == bytes([0, 1, 2, 3, 1, 1, 1, 1]), 'channel table')
    n = 0
    for amt in (250.0, 424.0, 626.3, 1568.0, 1400.0, 0.2, 0.25, 9999.9, 262136.0):
        for gate in (0, 1, 0xA5, 0xFF):
            for mask in (0, 1, 6, 0xF, 0xFFF0, 0xFFFF):
                e = PEmu(ROM)
                calls = []
                e.stub(0x009C00, fn=lambda em: calls.append((em.R[4], em.R[5])))
                e.ram_f32(0xFFFF7C3C, amt); e.ram_u8(A_GATE, gate); e.ram_u16(A_MASK, mask)
                e.call(0x00DCE4, regs={4: 0, 5: 7, 6: 0xFFFF7C3C})
                cover(e, 'row')
                mc, W = m_dispatch(f2b(amt), gate, mask)
                ok(calls == mc and e.writes == expand(W) and e.R[0] == 0, f'row 7 {amt} {gate} {mask}')
                n += 1
    # row 8: 0x04AF9A -> 0x03DCB6 for ONE channel (no caller requests it; run for the contract)
    n8 = 0
    for ch in (0, 1, 2, 3):
        for gate in (0, 1):
            for mask in (0, 1 << ch, 0xF ^ (1 << ch)):
                e = PEmu(ROM)
                calls = []
                e.stub(0x009C00, fn=lambda em: calls.append((em.R[4], em.R[5])))
                e.ram_u32(0xFFFF7C00, ch); e.ram_f32(0xFFFF7C04, 800.0); e.ram_u8(A_GATE, gate); e.ram_u16(A_MASK, mask)
                e.call(0x00DCE4, regs={4: 0, 5: 8, 6: 0xFFFF7C00})
                want = [(ch, 3200)] if gate == 0 and not (mask >> ch) & 1 else []
                ok(calls == want, f'row 8 ch {ch} gate {gate} mask {mask}: {calls}')
                n8 += 1
    # the ROM enable byte 0x063E34[k] (03DCFA..03DD00): all four are 1; in a copy with one cleared that channel's
    # 0x009C00 call is skipped, and bytes [7E50] / [A232] are still written
    nen = 0
    for off in (None, 0, 1, 2, 3):
        rom2 = bytearray(ROM)
        if off is not None:
            rom2[0x063E34 + off] = 0
        e = PEmu(bytes(rom2))
        calls = []
        e.stub(0x009C00, fn=lambda em: calls.append((em.R[4], em.R[5])))
        e.ram_f32(0xFFFF7C3C, 424.0); e.ram_u8(A_GATE, 0); e.ram_u16(A_MASK, 0)
        e.call(0x00DCE4, regs={4: 0, 5: 7, 6: 0xFFFF7C3C})
        ok(calls == [(k, 1696) for k in range(4) if k != off], f'enable byte {off}: {calls}')
        ok(e.writes == expand({A_7E50: (1, 1), A_A232: (1, 1)}), f'enable byte {off}: writes')
        nen += 1
    rom2 = bytearray(ROM); rom2[0x063E30:0x063E34] = bytes([3, 2, 1, 0])
    e = PEmu(bytes(rom2))
    calls = []
    e.stub(0x009C00, fn=lambda em: calls.append((em.R[4], em.R[5])))
    e.ram_f32(0xFFFF7C3C, 424.0); e.ram_u8(A_GATE, 0); e.ram_u16(A_MASK, 0)
    e.call(0x00DCE4, regs={4: 0, 5: 7, 6: 0xFFFF7C3C})
    ok(calls == [(3, 1696), (2, 1696), (1, 1696), (0, 1696)], f'channel map copy: {calls}')
    print(f'   0x03DCB6: the driver is called for channel k only when ROM byte 0x063E34[k] == 1 (shipped '
          f'{list(ROM[0x063E34:0x063E38])}; {nen} cases, copies with one byte cleared skip that channel only), with '
          f'r4 = byte 0x063E30[k] (shipped {list(ROM[0x063E30:0x063E34])})')
    for v in range(256):
        e = E.Emu(ROM)
        e.ram_u8(A_FLAG, v)
        e.call(0x03AA24)
        ok(e.R[0] == (v >> 7) and not e.writes, '03AA24')
    print(f'   row 8 (0x04AF9A): {n8} cases, one 0x009C00(channel, trunc(A / 0.25)) call; 0x03AA24: r0 = bit 7 of byte '
          f'[7C5E] (256 values)')
    print(f'G  0x00DCE4(0, 7, ptr): {n} cases; row 7 of table 0x011D1C = (0xFFFF, 1 argument, 0x04AF88): the long at '
          f'ptr is copied to the frame and 0x04AF88 is called directly; byte [8EDC] != 0 -> nothing;')
    print('   else 0x03DC46 -> 0x03DCB6 for channels 0..3 in order, each skipped when bit k of word [7D80] is set: '
          '0x009C00(r4 = byte 0x063E30[k] = k, r5 = trunc(A / 0.25)) when byte 0x063E34[k] == 1, byte [7E50] = 1, '
          'byte [A232] = 1; r0 = 0')


def row_users():
    """Every resolvable call of 0x00DCE4: (function, site, r4, r5) by CFG constant propagation
    (scripts/mapping/function_census.reg_states, read-only)."""
    import json
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as fc          # noqa: E402
    out = []
    for line in open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')):
        if not line.startswith('{"entry"'):
            continue
        f = json.loads(line.rstrip(',\n'))
        if '0x00DCE4' not in f['callees']:
            continue
        entry = int(f['entry'], 16)
        st = fc.reg_states(ROM, entry)
        for (pc, role), R in sorted(st.items()):
            w = u16(ROM, pc)
            if role is None and (w & 0xF0FF) == 0x400B and R[(w >> 8) & 0xF] and 0xDCE4 in R[(w >> 8) & 0xF]:
                a = fc.call_args(ROM, st, pc)
                one = lambda v: next(iter(v)) if v is not None and len(v) == 1 else None      # noqa: E731
                out.append((entry, pc, one(a[4]), one(a[5])))
    return out


def section_G2():
    users = row_users()
    seven = [(f, pc) for f, pc, r4, r5 in users if r4 == 0 and r5 == 7]
    eight = [(f, pc) for f, pc, r4, r5 in users if r4 == 0 and r5 == 8]
    unres = [(f, pc) for f, pc, r4, r5 in users if r4 == 0 and r5 is None]
    ok(seven == [(0x03A610, 0x03A66A), (0x03A684, 0x03A7E2)], f'row 7 users {seven}')
    ok(eight == [] and unres == [], f'row 8 users {eight}, unresolved rows {unres}')
    lits = [i for i in range(0, len(ROM) - 3, 2) if ROM[i:i + 4] == b'\x00\x00\xDC\xE4']
    blk = [(i, u32(ROM, i)) for i in range(0, len(ROM) - 3, 2) if 0xFFFF7C28 <= u32(ROM, i) < 0xFFFF7C68]
    ok(len(blk) == 12 and all(0x03A828 <= i < 0x03AAA4 for i, v in blk), f'pointers into the block {blk}')
    print(f'   every long in the image that points into 0xFFFF7C28..0xFFFF7C67 ({len(blk)} of them) sits in the literal '
          f'pools 0x03A828..0x03AAA0 of the block\'s own functions')
    print(f'   0x00DCE4 call sites resolved by constant propagation: {len(users)} (literal 0x0000DCE4 at {len(lits)} pool '
          f'words); table 0 row 7 is requested only at 03A66A (0x03A610) and 03A7E2 (0x03A684); row 8 (0x04AF9A, one '
          f'channel) by none; no table-0 call has an unresolved row')


# ====================================================================== H  0x00A280
P_F440, P_F666, P_F66A, P_F66C = 0xFFFFF440, 0xFFFFF666, 0xFFFFF66A, 0xFFFFF66C
DREC = 0xFFFF4284
A_L = 0xFFFF4280
A_OVF = 0xFFFF4294


def m_a4e0(k, w, wr, rec):
    w &= M32
    rec['ovf'] = (w - 0xFFFF) & M32 if w > 0xFFFF else 0
    reg = min(w, 0xFFFF)
    wr.append((0xFFFFF640 + 2 * k, 2, reg)); wr.append((0xFFFFF640 + 2 * k, 2, reg))
    return reg


def m_a280(k, P, rec, mm, L):
    """rec: b22, b24, w20, l12, ovf.  mm: f440, f666, reg.  Returns (path, mmio writes, e6e4 calls, rec')."""
    rec = dict(rec)
    wr, calls = [], []
    mask = u16(ROM, 0x011A7C + 12 * k + 8)
    R = (mm['reg'] + rec['ovf']) & M32
    if rec['b24'] == 1:
        w = (sar(P, 4) + R) & M32
        t = 0x7FFF if w > 0x7FFF else w
        d = (t + sx16(mm['f440']) - sx16(rec['w20'])) & 0xFFFF
        path = 'deferred-far'
        if d < 0x8000:
            w = (w + sar(rec['l12'], 4)) & M32
            calls.append((P_F66C, sx16(mask) & M32, 0))
            rec['b24'] = 0; rec['b22'] = 0
            path = 'deferred-merge'
        if w > 3:
            m_a4e0(k, w, wr, rec)
            wr.append((P_F666, 2, mask)); wr.append((P_F66A, 2, (~mask) & 0xFFFF))
        else:
            path += '-tiny'
    elif mm['reg'] == 0:
        path = 'idle'
        m_a4e0(k, sar((P + L) & M32, 4), wr, rec)
        wr.append((P_F666, 2, mask))
        rec['b22'] = 1
    elif mm['f666'] & mask:
        path = 'running'
        m_a4e0(k, (sar(P, 4) + R) & M32, wr, rec)
        wr.append((P_F666, 2, mask))
    else:
        w = sar((P + L) & M32, 4)
        t = 0x7FFF if w > 0x7FFF else w
        d = (t + sx16(mm['f440']) - sx16(rec['w20'])) & 0xFFFF
        if d < 0x8000:
            path = 'armed-merge'
            m_a4e0(k, (w + sar(rec['l12'], 4)) & M32, wr, rec)
            wr.append((P_F666, 2, mask))
        else:
            path = 'armed-before'
            wr.append((P_F66A, 2, (~mask) & 0xFFFF))
            m_a4e0(k, w, wr, rec)
            wr.append((P_F666, 2, mask))
            calls.append((P_F66C, mask, 1))
            rec['b24'] = 1; rec['b22'] = 1
    return path, wr, calls, rec


def r_a280(k, P, rec, mm, L, entry=0x00A280):
    e = PEmu(ROM)
    stub_crit2(e)
    calls = []
    e.stub(0x00E6E4, fn=lambda em: calls.append((em.R[4], em.R[5], em.R[6])))
    d = DREC + 28 * k
    e.ram_u8(d + 22, rec['b22']); e.ram_u8(d + 24, rec['b24']); e.ram_u16(d + 20, rec['w20'])
    e.ram_u32(d + 12, rec['l12']); e.ram_u32(A_OVF + 28 * k, rec['ovf']); e.ram_u32(A_L, L)
    e.mmio(P_F440, mm['f440']); e.mmio(P_F666, mm['f666']); e.mmio(P_F66A, 0)
    e.mmio(0xFFFFF640 + 2 * k, mm['reg'])
    e.call(entry, regs={4: k, 5: P})
    out = dict(b22=e.read_u8(d + 22), b24=e.read_u8(d + 24), w20=e.read_u16(d + 20), l12=e.read_u32(d + 12),
               ovf=e.read_u32(A_OVF + 28 * k))
    return e, calls, out


def section_H():
    ok(ROM[0x009C00:0x009C04] == bytes.fromhex('A33E0009'), '0x009C00 = bra 0x00A280 / nop')
    for k in range(4):
        ok(u32(ROM, 0x011A7C + 12 * k) == 0xFFFFF640 + 2 * k and u16(ROM, 0x011A7C + 12 * k + 8) == 1 << k,
           'driver channel table')
    paths = {}
    n = 0
    for i in range(6000):
        k = random.randrange(4)
        P = random.choice([0, 1, 15, 16, 47, 48, 1000, 1696, 2504, 5600, 6272, 40000, 600000, 1048560, 2000000,
                           random.randrange(0, 20000)])
        L = random.choice([0, 2693, 3225, 4499, 6857, 12588])
        rec = dict(b22=random.choice([0, 1]), b24=random.choice([0, 0, 1, 2]),
                   w20=random.choice([0x0000, 0x0100, 0x1000, 0x7FFF, 0x8000, 0xC000, random.randrange(0x10000)]),
                   l12=random.choice([0, 1600, 8000, 40000, 0xFFFFFFF0]), ovf=random.choice([0, 0, 0, 5, 70000]))
        mm = dict(f440=random.choice([0x0000, 0x00F0, 0x1234, 0x7000, 0xFFF0, random.randrange(0x10000)]),
                  f666=random.choice([0, 1 << k, 0xF ^ (1 << k), 0xF]),
                  reg=random.choice([0, 0, 1, 3, 4, 200, 0x7FFF, 0xFFFF]))
        path, wr, mc, rec2 = m_a280(k, P, rec, mm, L)
        e, calls, out = r_a280(k, P, rec, mm, L)
        cover(e, '00A280')
        ok(e.mmio_writes == wr, f'00A280 {path} k {k} P {P} L {L} {rec} {mm}: mmio {e.mmio_writes} vs {wr}')
        ok(calls == mc, f'00A280 {path}: 0x00E6E4 calls {calls} vs {mc}')
        ok(out == rec2, f'00A280 {path}: record {out} vs {rec2}')
        paths[path] = paths.get(path, 0) + 1
        n += 1
    body = {a for a in COVER['00A280'] if 0x00A280 <= a < 0x00A470}
    ok(len(body) == 229, f'0x00A280: {len(body)} of 229 instructions executed')
    print(f'H  0x00A280 (0x009C00 is "bra 0x00A280"): {n} cases, every peripheral write in order, the 0x00E6E4 calls '
          f'and the driver-record bytes == model; 229 of 229 instructions; paths {dict(sorted(paths.items()))}')
    # the idle path in numbers
    for P, L in ((1696, 4499), (5600, 2693), (6272, 12588), (2000000, 2693)):
        path, wr, mc, rec2 = m_a280(2, P, dict(b22=0, b24=0, w20=0, l12=0, ovf=0), dict(f440=0x100, f666=0, reg=0), L)
        ok(path == 'idle' and wr[0][2] == min((P + L) >> 4, 0xFFFF), 'idle width')
        print(f'   idle channel 2, P = {P}, L = {L}: u16 [0xFFFFF644] = {wr[0][2]} (twice) = min((P + L) >> 4, 0xFFFF), '
              f'then u16 [0xFFFFF666] = 0x0004, byte drec+22 = 1, overflow cell {rec2["ovf"]}')
    # one amount, A = 424 (P = 1696), L = 4499, channel 1, through four states of the channel -- the ROM itself
    P, L, k = 1696, 4499, 1
    REG = 0xFFFFF640 + 2 * k
    z = dict(b22=0, b24=0, w20=0, l12=0, ovf=0)
    e, c, out = r_a280(k, P, z, dict(f440=0x0100, f666=0, reg=0), L)
    ok(e.mmio_writes == [(REG, 2, 387), (REG, 2, 387), (P_F666, 2, 2)] and c == [] and out['b22'] == 1, 'idle 387')
    e, c, out = r_a280(k, P, z, dict(f440=0x0100, f666=0x0002, reg=300), L)
    ok(e.mmio_writes == [(REG, 2, 406), (REG, 2, 406), (P_F666, 2, 2)] and c == [] and out == z, 'running 406')
    r = dict(z); r.update(w20=0x0200, l12=8000)
    e, c, out = r_a280(k, P, r, dict(f440=0x0100, f666=0, reg=300), L)
    ok(e.mmio_writes == [(REG, 2, 887), (REG, 2, 887), (P_F666, 2, 2)] and c == [] and out == r, 'armed-merge 887')
    r = dict(z); r.update(w20=0x2000, l12=8000)
    e, c, out = r_a280(k, P, r, dict(f440=0x0100, f666=0, reg=300), L)
    ok(e.mmio_writes == [(P_F66A, 2, 0xFFFD), (REG, 2, 387), (REG, 2, 387), (P_F666, 2, 2)]
       and c == [(P_F66C, 2, 1)] and out['b24'] == 1 and out['b22'] == 1, 'armed-before')
    print(f'   A = 424 -> P = {P}, L = {L}, channel {k} (ROM): idle -> register {(P + L) >> 4} (a pulse of its own, '
          f'latency included); pulse RUNNING with register 300 -> 300 + (P >> 4) = 406 (the running pulse is '
          f'lengthened, no latency);')
    print('   ARMED (counts 8000) with the start inside the window -> ((P + L) >> 4) + (8000 >> 4) = 887, one merged '
          'pulse; armed with the start beyond it -> [0xFFFFF66A] = ~mask, register 387, [0xFFFFF666] = mask, '
          '0x00E6E4(0xFFFFF66C, mask, 1), drec+24 = drec+22 = 1')


# ====================================================================== N  end to end
def section_N():
    n = 0
    for dth, rpm, mp, ect, L in ((3.0, 2400.0, 400.0, 90.0, 4499), (0.9, 800.0, 300.0, 90.0, 2693),
                                 (31.3, 5000.0, 300.0, -40.0, 12588), (12.0, 3200.0, 700.0, 20.0, 3225),
                                 (1.2, 2000.0, 852.0, 90.0, 4499), (1.2, 2000.0, 900.0, 90.0, 4499)):
        S = dict(BASE_STATE); S.update(dth=f2b(dth), rpm=f2b(rpm), map=f2b(mp), ect=f2b(ect), lat=f2b(L / 4.0))
        W, calls, why = m_tipin(S)
        e = PEmu(ROM)
        stub_crit(e); stub_crit2(e)
        e.stub(0x00E6E4, fn=lambda em: ok(False, '0x00E6E4 on the idle path'))
        poke_tipin(e, S)
        e.ram_u32(A_L, L)
        for k in range(4):
            e.ram_u8(DREC + 28 * k + 24, 0); e.ram_u8(DREC + 28 * k + 22, 0); e.ram_u32(A_OVF + 28 * k, 0)
            e.mmio(0xFFFFF640 + 2 * k, 0)
        e.mmio(P_F666, 0); e.mmio(P_F440, 0x0100)
        e.call(0x03A684)
        cover(e, 'e2e')
        if why is not None:
            ok(e.mmio_writes == [], 'no pulse')
            print(f'N  [62E4] {dth:g}, RPM {rpm:g}, [620C] {mp:g}, ECT {ect:g}: no pulse ({why}; amount '
                  f'{b2f(W[A_AMT][1]) if A_AMT in W else float("nan"):.2f})')
            n += 1
            continue
        A = b2f(W[A_AMT][1])
        reg = min((int(A * 4) + L) >> 4, 0xFFFF)
        want = []
        for k in range(4):
            want += [(0xFFFFF640 + 2 * k, 2, reg), (0xFFFFF640 + 2 * k, 2, reg), (P_F666, 2, 1 << k)]
        ok(e.mmio_writes == want, f'end to end: {e.mmio_writes} vs {want}')
        ok(all(e.read_u8(DREC + 28 * k + 22) == 1 for k in range(4)), 'drec+22')
        ok(not any(0xFFFF7D84 <= a < 0xFFFF7E48 for a in e.writes),
           'no write in [7D84]..[7DA0] / the scheduling records 0xFFFF7DA8..0xFFFF7E47')
        ok(all(0xFFFF7C30 <= a <= 0xFFFF7C64 or a in (A_7E50, A_A232) or 0xFFFF4284 <= a < 0xFFFF4284 + 112
               for a in e.writes), f'end-to-end write set {sorted(hex(a) for a in e.writes)}')
        print(f'N  [62E4] {dth:g}, RPM {rpm:g}, [620C] {mp:g}, ECT {ect:g}, L {L}: amount {A:.3f} -> '
              f'u16 [0xFFFFF640 / 642 / 644 / 646] = {reg} each = (trunc(4 * {A:.3f}) + {L}) >> 4, each followed by '
              f'u16 [0xFFFFF666] = 1 << k')
        n += 1
    print(f'   {n} cases, every function real from 0x03A684 to the registers (critical-section helpers stubbed); the '
          f'RAM written is 0xFFFF7C30..7C64, bytes [7E50] and [A232] and the driver records 0xFFFF4284..42F3 -- '
          f'nothing in 0xFFFF7D84..0xFFFF7E47 ([7D84] = the cell the IPW getter 0x05D478 reads, injector_path_trace.txt)')


# ====================================================================== M  byte [A232] onward; byte [7E50]
MB = 0xFFFFA228          # [A228] flag, [A229..A22C] counters, [A22D..A230] status bytes, [A231] counter, [A232] flag


def m_cb30(st, rpm, w, lat, n67ec, r_ab20, r_84c8):
    """0x07CB30: the new ([A228], [A231], [A232])."""
    q = romcall(ROM, 0x0BE628, None, {4: 0x4CE4E1C0, 5: f2b(rpm)})[1]          # 1.2e8 / [6624] (0x0BE628 = fr4 / fr5)
    hi = fadd(q, f2b(-1000.0))
    inwin = all(gt(fadd(f2b(x), f2b(lat)), f2b(1000.0)) and gt(hi, fadd(f2b(x), f2b(lat))) for x in w)
    if ((r_84c8 & 0xFF) == 1 and n67ec > 125 and gt(f2b(rpm), f2b(500.0)) and inwin and (r_ab20 & 0xFF) == 0
            and st['a232'] == 0):
        c = min(st['a231'] + 1, 255)
        return dict(a228=1 if c >= 2 else 0, a231=c, a232=0)
    return dict(a228=0, a231=0, a232=0)


def r_cb30(st, rpm, w, lat, n67ec, r_ab20, r_84c8):
    e = PEmu(ROM)
    log = []
    stub_crit(e, log)
    e.stub(0x03AB20, r0=r_ab20); e.stub(0x0584C8, r0=r_84c8)
    e.ram_f32(A_RPM, rpm); e.ram_f32(A_LAT, lat); e.ram_u16(A_N, n67ec)
    for j in range(4):
        e.ram_f32(0xFFFF7D94 + 4 * j, w[j])
    e.ram_u8(MB, st['a228']); e.ram_u8(MB + 9, st['a231']); e.ram_u8(MB + 10, st['a232'])
    e.call(0x07CB30)
    cover(e, '07CB30')
    ok(set(e.writes) <= {MB, MB + 9, MB + 10}, f'07CB30 write set {sorted(hex(a) for a in e.writes)}')
    ok(MB in e.writes and MB + 10 in e.writes, '07CB30 writes [A228] and [A232] on every call')
    ok(not e.uninit_reads and not e.mmio_writes, '07CB30 inputs')
    ok([x[0] for x in log] == ['enter', 'leave'] and log[0][1] == 16, '07CB30: [A232] is copied and cleared inside '
       'one critical section')
    return dict(a228=e.read_u8(MB), a231=e.read_u8(MB + 9), a232=e.read_u8(MB + 10))


def section_M():
    e = E.Emu(ROM)
    e.call(0x07CB28, regs={4: 3}, fregs={4: 424.0})
    ok(e.writes == {MB + 10: 1}, '07CB28')
    ok(b2f(0x4CE4E1C0) == 120000000.0, 'literal 0x07CD40')
    n = 0
    for i in range(4000):
        st = dict(a228=random.choice([0, 1]), a231=random.choice([0, 1, 2, 5, 254, 255]),
                  a232=random.choice([0, 0, 1, 2]))
        rpm = random.choice([0.0, 400.0, 500.0, 500.1, 800.0, 3000.0, 6500.0])
        lat = random.choice([0.0, 673.25, 1124.75])
        w = [random.choice([0.0, 300.0, 326.0, 327.0, 1000.0, 2500.0, 9000.0, 30000.0, 150000.0]) for _ in range(4)]
        if random.random() < 0.5:
            w = [2500.0] * 4
        args = (st, rpm, w, lat, random.choice([0, 125, 126, 5000]), random.choice([0, 0, 0, 1]),
                random.choice([1, 1, 1, 0, 2]))
        ok(r_cb30(*args) == m_cb30(*args), f'07CB30 {args}')
        n += 1
    ok(len({a for a in COVER['07CB30'] if 0x07CB30 <= a < 0x07CC30}) == 128, '07CB30 coverage')
    st = dict(a228=0, a231=0, a232=0)
    tr = []
    for i in range(10):
        if i == 5:
            st['a232'] = 1                              # an asynchronous pulse since the previous call
        st = r_cb30(st, 3000.0, [2500.0] * 4, 673.25, 5000, 0, 1)
        tr.append(st['a228'])
    ok(tr == [0, 1, 1, 1, 1, 0, 0, 1, 1, 1], f'[A228] sequence {tr}')
    print(f'M  0x07CB28: byte [A232] = 1, arguments unused.  0x07CB30: {n} random states == model, writes only bytes '
          f'[A228], [A231], [A232]; 128 of 128 instructions.')
    print(f'   steady conditions, byte [A232] set before the sixth call: byte [A228] = {tr} -- an asynchronous pulse '
          f'holds [A228] at 0 for two calls (the counter [A231] restarts and [A228] needs it at 2)')
    # 0x07CC30: the four counters
    n2 = 0
    for i in range(3000):
        a228 = random.choice([0, 1, 1, 2])
        stat = [random.choice([0, 1, 2, 3, 4, 0xFF]) for _ in range(4)]
        cnt = [random.choice([0, 1, 9, 10, 254, 255]) for _ in range(4)]
        e = E.Emu(ROM)
        e.ram_u8(MB, a228)
        for j in range(4):
            e.ram_u8(MB + 1 + j, cnt[j]); e.ram_u8(MB + 5 + j, stat[j])
        e.call(0x07CC30)
        cover(e, '07CC30')
        ok(set(e.writes) <= set(range(MB + 1, MB + 9)), '07CC30 write set')
        want = [(min(cnt[j] + 1, 255) if stat[j] in (1, 2, 3) else 0) for j in range(4)] if a228 == 1 else cnt
        ok([e.read_u8(MB + 1 + j) for j in range(4)] == want and
           [e.read_u8(MB + 5 + j) for j in range(4)] == [0xFF] * 4, f'07CC30 {a228} {stat} {cnt}')
        n2 += 1
    ok(len({a for a in COVER['07CC30'] if 0x07CC30 <= a < 0x07CCD0}) == 80, '07CC30 coverage')
    # 0x07CCD0: the two monitor calls
    codes = [0x82, 0x85, 0x84, 0x83]
    lim = ROM[0x0C47CB]
    n3 = 0
    for i in range(3000):
        a228 = random.choice([0, 1, 1, 2])
        cnt = [random.choice([0, 1, lim - 1, lim, lim + 1, 0x80, 255]) for _ in range(4)]
        e = E.Emu(ROM)
        calls = []
        e.stub(0x09ED90, fn=lambda em: calls.append(('set', em.R[4])))
        e.stub(0x09EDEC, fn=lambda em: calls.append(('clear', em.R[4])))
        e.ram_u8(MB, a228)
        for j in range(4):
            e.ram_u8(MB + 1 + j, cnt[j])
        e.call(0x07CCD0)
        cover(e, '07CCD0')
        want = []
        if a228 == 1:
            for j in range(4):
                if cnt[j] >= lim:
                    want.append(('set', codes[j]))
                elif cnt[j] == 0:
                    want.append(('clear', codes[j]))
        ok(calls == want and not e.writes, f'07CCD0 {a228} {cnt}: {calls}')
        n3 += 1
    ok(len({a for a in COVER['07CCD0'] if 0x07CCD0 <= a < 0x07CDCE}) == 84, '07CCD0 coverage')
    d = DEFS.load()
    names = []
    for c in codes:
        hit = d.at(0x09A770 + c)
        ok(hit and 'INJECTOR CIRCUIT MALFUNCTION' in hit[0].name and ROM[0x09A770 + c] == 1, f'index {c:#x}')
        names.append(hit[0].name.split(')')[0] + ')')
    for a, code in ((0x09A79A, 'P0131'), (0x09A79B, 'P0132')):
        hit = d.at(a)
        ok(hit and code in hit[0].name, f'{code} is defined at index {a - 0x09A770:#x}, not at 0x82..0x85')
    # 0x09ED90 / 0x09EDEC: the first gate after byte [B71C] is byte 0x09A770[r4] == 1 (bytes; not decoded further)
    for a in (0x09ED9E, 0x09EDFA):
        pool = ((a + 4) & ~3) + (u16(ROM, a) & 0xFF) * 4
        ok(u16(ROM, a) >> 8 == 0xD6 and u32(ROM, pool) == 0x0009A770 and u16(ROM, a + 2) == 0x60E3
           and u16(ROM, a + 4) == 0x006C and u16(ROM, a + 6) == 0x8801 and u16(ROM, a + 8) >> 8 == 0x8B,
           f'{a:06X}: gate on byte 0x09A770[r4]')
    print(f'   0x07CC30: {n2} random states; only when byte [A228] == 1: counter [A229 + j] += 1 (saturating) when status '
          f'byte [A22D + j] is 1, 2 or 3, else := 0; the four status bytes := 0xFF on every call; 80 of 80 instructions')
    print(f'   0x07CCD0: {n3} random states; no RAM write; only when byte [A228] == 1: 0x09ED90(index) when counter j >= '
          f'byte [0x0C47CB] = {lim}, 0x09EDEC(index) when counter j == 0; indices {[hex(c) for c in codes]}; 84 of 84')
    print(f'   the definitions name the bytes 0x09A770 + index {names} "INJECTOR CIRCUIT MALFUNCTION CYLINDER 1 / 2 / 3 / '
          f'4" (all 1); 0x09ED90 / 0x09EDEC return at once unless that byte is 1 (09ED9E..09EDA6, 09EDFA..09EE02)')
    # byte [7E50]: set by 0x03DD46, zeroed by 0x03D708 (03D7D4..03D7DC) and 0x03DBFC (03DC30..03DC38)
    e = E.Emu(ROM)
    e.call(0x03DD46)
    ok(e.writes == {A_7E50: 1}, '03DD46')
    e = E.Emu(ROM)
    e.stub(0x009D48)
    for a in range(0xFFFF7DA8, 0xFFFF7E48):
        e.ram_u8(a, 0)
    e.ram_u8(A_7E50, 1)
    e.call(0x03DBFC)
    ok(e.read_u8(A_7E50) == 0 and A_7E50 in e.writes, '03DBFC zeroes [7E50]')
    ok(u16(ROM, 0x03D7D4) == 0xE000 and u32(ROM, 0x03D9C0) == 0xFFFF7E48 and u16(ROM, 0x03D7D6) == 0xD67A
       and u16(ROM, 0x03D7DC) == 0x8068, '03D7D4..03D7DC: mov #0,r0 / r6 = 0xFFFF7E48 / mov.b r0,@(8,r6)')
    ok(u32(ROM, 0x03E154) == 0x0003DD46 and u32(ROM, 0x03E2AC) == 0x0003DD46, 'pool words of 0x03DFC8 / 0x03E168')
    print('   byte [7E50]: := 1 by 0x03DD46 (called from 0x03DCB6, 0x03DFC8, 0x03E168); := 0 by 0x03DBFC (emulated) and '
          '0x03D708 (03D7D4..03D7DC, bytes)')


# ====================================================================== I  0x0BC1E0 -> byte [844F]
def m_sel(rom, b65c0, f8550, b8910):
    b84, b86 = rom[0x0F8A84], rom[0x0F8A86]
    if b86 == 1 and b84 != 0:
        return 1
    if b86 == 1:
        return 0
    if b65c0 != 0:
        return 0
    if gt(u32(rom, 0x0F8AA0), f8550):
        return 0
    if b84 == 1 and b8910 == 0:
        return 1
    return 1 if b84 >= 2 else 0


def section_I():
    rom2 = bytearray(ROM); rom2[0x0F8A84] = 2; rom2 = bytes(rom2)
    rom3 = bytearray(ROM); rom3[0x0F8A84] = 1; rom3 = bytes(rom3)
    rom4 = bytearray(ROM); rom4[0x0F8A86] = 1; rom4[0x0F8A84] = 1; rom4 = bytes(rom4)
    res = {}
    for rom, tag in ((ROM, 'shipped'), (rom2, '[F8A84] = 2'), (rom3, '[F8A84] = 1'), (rom4, '[F8A86] = [F8A84] = 1')):
        seen = set()
        for i in range(400):
            e = E.Emu(rom)
            b65c0 = random.choice([0, 0, 1, 0x80]); b8910 = random.choice([0, 1])
            f8550 = f2b(random.choice([0.0, 0.2, 0.2599, 0.26, 0.2601, 1.0, 50.0]))
            e.ram_u8(0xFFFF65C0, b65c0); e.ram_u8(0xFFFF8910, b8910); e.ram_u32(0xFFFF8550, f8550)
            e.ram_u32(0xFFFF4158, random.choice([0, 4000, 100000, 3000000]))
            e.ram_f32(0xFFFF8434, random.uniform(0, 90)); e.ram_f32(0xFFFF8798, random.uniform(0, 3))
            for a in range(0xFFFF8478, 0xFFFF8478 + 4 * 52, 4):
                e.ram_f32(a, random.uniform(0, 90))
            e.ram_u8(A_SEL, random.choice([0, 1, 7]))
            e.call(0x0BC1E0)
            if rom is ROM:
                cover(e, '0BC1E0')
            got = e.read_u8(A_SEL)
            ok(got == m_sel(rom, b65c0, f8550, b8910), f'0BC1E0 {tag}')
            ok(A_SEL in e.writes, '[844F] written on every call')
            seen.add(got)
        res[tag] = sorted(seen)
    ok(res['shipped'] == [0], 'shipped: [844F] = 0 always')
    ok(res['[F8A84] = 2'] == [0, 1], 'copy can give 1')
    print(f'I  0x0BC1E0 writes byte [844F] on every call; shipped bytes [0x0F8A84] = {ROM[0x0F8A84]}, [0x0F8A86] = '
          f'{ROM[0x0F8A86]} -> values seen over 400 random states: {res["shipped"]}; in-memory copies: '
          + '; '.join(f'{k}: {v}' for k, v in res.items() if k != 'shipped'))


# ====================================================================== J  0x03C6F0 / 0x03C6E0 -> byte [7D18]
def section_J():
    lim = u16(ROM, 0x0CBDA6)
    n = 0
    for v in range(256):
        e = E.Emu(ROM)
        e.ram_u8(0xFFFF7D10, v)
        e.call(0x03C6E0)
        ok(e.writes == {0xFFFF7D11: 1 if v < 8 else 0}, '03C6E0')
        n += 1
    e = E.Emu(ROM)
    st = dict(b11=0, b22=0, b23=0, w1c=0, b18=0)
    for a, k in ((0xFFFF7D11, 'b11'), (0xFFFF7D22, 'b22'), (0xFFFF7D23, 'b23'), (0xFFFF7D18, 'b18')):
        e.ram_u8(a, 0)
    e.ram_u16(0xFFFF7D1C, 0)
    tr = []
    seq = [0] * 5 + [1] * 10 + [0] * (lim + 20) + [1] * 3 + [0] * 4
    for i, b11 in enumerate(seq):
        e.ram_u8(0xFFFF7D11, b11)
        e.call(0x03C6F0)
        cover(e, '03C6F0')
        if st['b23'] == 1 and b11 == 0:
            st['b22'] = 1
        elif b11 == 1:
            st['b22'] = 0
        if st['b22'] == 1:
            st['w1c'] = min(st['w1c'] + 1, 0xFFFF)
        elif st['b22'] == 0:
            st['w1c'] = 0
        st['b18'] = 1 if b11 == 1 else (0 if st['w1c'] > lim else (1 if st['b22'] == 1 else 0))
        st['b23'] = b11
        ok((e.read_u8(0xFFFF7D18), e.read_u8(0xFFFF7D22), e.read_u8(0xFFFF7D23), e.read_u16(0xFFFF7D1C)) ==
           (st['b18'], st['b22'], st['b23'], st['w1c']), f'03C6F0 step {i}')
        tr.append(st['b18'])
        n += 1
    first1 = tr.index(1); fall = 15
    hold = sum(tr[fall:fall + lim + 20])
    ok(tr[:5] == [0] * 5 and hold == lim, f'hold {hold}')
    print(f'J  0x03C6E0: byte [7D11] = (u8 [7D10] < 8) (256 values).  0x03C6F0: byte [7D18] = 1 while [7D11] == 1 and '
          f'for {hold} further calls after it falls (u16 [0x0CBDA6] = {lim}), 0 otherwise and 0 from zeroed RAM '
          f'({n - 256} sequence steps, model == ROM)')


# ====================================================================== K  0x01DAAE -> byte [6254]
K0 = 0xFFFF6250


def m_idle(S, st):
    st = dict(st)
    th, lrn = S['th'], S['lrn']
    lo = fadd(lrn, u32(ROM, 0x0C32D4))
    hi = fadd(lo, u32(ROM, 0x0C32D8))
    if not gt(th, lo):
        st['b6'] = 0
    elif gt(th, hi):
        st['b6'] = 1
    if S['b844e'] == 0:
        st['b8'] = 1
    if S['a8'] == 0 and S['a9'] == 0 and S['l70'] == 0:
        st['b2'] = 1
    elif (st['b6'] == 0 and st['b7'] == 1) or st['b8'] == 1:
        st['b2'] = 0
    if st['b2'] == 1:
        st['b3'] = 1
    elif S['b844e'] == 1 and gt(lo, th):
        st['b3'] = 1
    elif S['b844e'] == 0 and not gt(hi, th):
        st['b3'] = 0
    if st['b2'] == 1:
        st['b5'] = 1
    elif st['b3'] == 1 and st['b9'] == 1 and S['s1'] == 0 and S['s2'] == 0:
        st['b5'] = 1
    else:
        st['b5'] = 0
    st['w0'] = min(st['w0'] + 1, 0xFFFF) if st['b5'] == 1 else 0
    st['b4'] = 1 if (st['w0'] >= u16(ROM, 0x0C3078) and S['s1'] == 0 and S['s2'] == 0) else 0
    st['b7'] = st['b6']; st['b9'] = st['b3']
    return st


def poke_idle(e, S, st):
    e.ram_u32(0xFFFF62DC, S['th']); e.ram_u32(0xFFFF8798, S['lrn'])
    e.ram_u8(0xFFFF62A8, S['a8']); e.ram_u8(0xFFFF62A9, S['a9']); e.ram_u8(0xFFFF2170, S['l70'])
    e.ram_u8(0xFFFF844E, S['b844e']); e.ram_u8(0xFFFF972C, S['s1']); e.ram_u8(0xFFFF972D, S['s2'])
    e.ram_u16(K0, st['w0'])
    for i in range(2, 10):
        e.ram_u8(K0 + i, st[f'b{i}'])


def read_idle(e):
    st = {'w0': e.read_u16(K0)}
    for i in range(2, 10):
        st[f'b{i}'] = e.read_u8(K0 + i)
    return st


def section_K():
    n = 0
    for i in range(6000):
        S = dict(th=f2b(random.choice([0.0, 0.5, 0.96, 0.97, 0.98, 1.09, 1.0921, 1.1, 2.0, 30.0])),
                 lrn=f2b(random.choice([0.0, 0.0, 0.25])), a8=random.choice([0, 1]), a9=random.choice([0, 1]),
                 l70=random.choice([0, 1]), b844e=random.choice([0, 1, 2]), s1=random.choice([0, 0, 0, 1]),
                 s2=random.choice([0, 0, 0, 1]))
        st = {'w0': random.choice([0, 1, 2, 3, 4, 0xFFFE, 0xFFFF])}
        for j in range(2, 10):
            st[f'b{j}'] = random.choice([0, 1])
        e = E.Emu(ROM)
        poke_idle(e, S, st)
        e.call(0x01DAAE)
        cover(e, '01DAAE')
        ok(read_idle(e) == m_idle(S, st), f'01DAAE {S} {st}')
        ok(not e.uninit_reads, f'01DAAE reads {e.uninit_reads}')
        n += 1
    body = {a for a in COVER['01DAAE'] if 0x01DAAE <= a < 0x01DBDE}
    ok(len(body) == 152, f'01DAAE coverage {len(body)}')
    print(f'K  0x01DAAE: {n} random states, model == ROM for u16 [6250] and bytes [6252..6259]; 152 of 152 instructions.')
    # ---- the init 0x01DA98 (0x047C40 -> 0x01D26A -> here): the flag starts at 1
    e = E.Emu(ROM)
    e.call(0x01DA98)
    ok(e.writes == expand({K0: (2, u16(ROM, 0x0C3078)), K0 + 2: (1, 1), K0 + 3: (1, 1), K0 + 4: (1, 1), K0 + 5: (1, 1),
                           K0 + 9: (1, 1)}) and not e.uninit_reads, f'01DA98 writes {e.writes}')
    zero = {'w0': 0}
    for j in range(2, 10):
        zero[f'b{j}'] = 0
    init = dict(zero); init.update(w0=u16(ROM, 0x0C3078), b2=1, b3=1, b4=1, b5=1, b9=1)
    print(f'   init 0x01DA98: bytes [6252] = [6253] = [6254] = [6255] = [6259] = 1, word [6250] = word [0x0C3078] = '
          f'{u16(ROM, 0x0C3078)}; nothing else')

    def idle_seq(seq, st, a8=0, a9=0, l70=0, s1=0):
        """(plate [62DC], byte [844E]) per pass through the ROM; every pass also checked against the model."""
        e = E.Emu(ROM)
        out = []
        for th, c in seq:
            S = dict(th=th if isinstance(th, int) else f2b(th), lrn=f2b(0.0), a8=a8, a9=a9, l70=l70, b844e=c,
                     s1=s1, s2=0)
            poke_idle(e, S, st)
            e.call(0x01DAAE)
            new = read_idle(e)
            ok(new == m_idle(S, st), f'idle sequence step {S} {st}')
            st = new
            out.append(st['b4'])
        return out

    lo = fadd(f2b(0.0), u32(ROM, 0x0C32D4)); hi = fadd(lo, u32(ROM, 0x0C32D8))
    # (1) the author's drive-like sequence (override off through byte [62A8] = 1, state all zero)
    seq = [(0.3, 1)] * 6 + [(0.3, 0), (1.5, 0), (4.0, 0), (9.0, 0)] + [(0.3, 0), (0.3, 1), (0.3, 1), (0.3, 1), (0.3, 1)]
    tr = idle_seq(seq, zero, a8=1)
    ok(tr[:6] == [0, 0, 0, 1, 1, 1] and tr[6:10] == [1, 0, 0, 0] and tr[10:] == [0, 0, 0, 0, 1],
       f'idle sequence {tr}')
    print(f'   override off (byte [62A8] = 1), state zero, ([62DC], [844E]) = {seq[:7]} ...: byte [6254] = {tr} -- 1 '
          f'from the FOURTH pass, 0 in the pass [62DC] >= [8798] + {b2f(hi):.4f} with [844E] == 0 '
          f'(u16 [0x0C3078] = {u16(ROM, 0x0C3078)})')
    # (2) "four consecutive passes below LO" is sufficient, not necessary: ONE latch pass is enough
    a = idle_seq([(0.3, 1)] + [(5.0, 1)] * 6, zero, l70=1)
    ok(a == [0, 0, 0, 1, 1, 1, 1], f'latch sequence {a}')
    a3 = idle_seq([(0.3, 1), (5.0, 1), (5.0, 0), (5.0, 1), (5.0, 1), (5.0, 1), (0.3, 1), (0.3, 1), (0.3, 1), (0.3, 1)],
                  zero, l70=1)
    ok(a3 == [0] * 9 + [1], f'latch cleared before the count {a3}')
    print(f'   one pass with [844E] == 1 and [62DC] = 0.3, then [62DC] = 5.0 with [844E] still 1: {a} -- the latch '
          f'[6253] carries it to 1 on the fourth pass; cleared in between ([844E] == 0 at 5.0): {a3}')
    # (3) the override [6252]: bytes [62A8], [62A9], [2170] all zero -> 1 on every pass, whatever the plate does
    nb = 0
    for th in (0.3, 5.0, 20.0):
        for c in (0, 1):
            b = idle_seq([(th, c)] * 16, init)
            ok(b == [1] * 16, f'override after init, plate {th}, [844E] {c}: {b}')
            nb += 1
    b2 = idle_seq([(20.0, 0)] * 8, zero)
    ok(b2 == [0, 0, 1, 1, 1, 1, 1, 1], f'override from zero state {b2}')
    bf = idle_seq([(0.3, 1)] * 6, init, s1=1)
    ok(bf == [0] * 6, f'fault byte {bf}')
    print(f'   bytes [62A8] = [62A9] = [2170] = 0 after the init: byte [6254] = 1 on all 16 passes for [62DC] = 0.3 / 5.0 '
          f'/ 20.0 and [844E] = 0 / 1 ({nb} runs); from an all-zero state {b2}; with byte [972C] != 0 it is 0')
    # (4) after the init with byte [2170] = 1: it stays 1 until a pass with [844E] == 0 and [62DC] >= HI
    c1 = idle_seq([(0.3, 1)] * 4 + [(20.0, 0)] * 3 + [(0.3, 1)] * 6, init, l70=1)
    ok(c1 == [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 1, 1], f'after init, byte [2170] = 1: {c1}')
    c2 = idle_seq([(0.3, 1)] * 3 + [(20.0, 1)] * 5 + [(0.3, 1)] * 5 + [(20.0, 1)] * 5, init, l70=1)
    ok(c2 == [1] * 18, f'[844E] never 0: {c2}')
    c3 = idle_seq([(0.3, 1)] * 2 + [(1.05, 0)] * 4 + [(hi, 0)] * 2, init, l70=1)
    ok(c3 == [1] * 6 + [0, 0], f'[844E] == 0 below HI: {c3}')
    print(f'   after the init with byte [2170] = 1: closed x 4, ([62DC] 20, [844E] 0) x 3, closed x 6: {c1}')
    print(f'   [844E] held at 1 while [62DC] goes 0.3 / 20 / 0.3 / 20: {c2[:6]}... (never 0); [844E] == 0 at [62DC] = '
          f'1.05 (between LO and HI) keeps it 1, at HI clears it: {c3}')
    # (5) the float32 edges of LO and HI
    for thb, want in ((hi - 1, 1), (hi, 0), (hi + 1, 0)):
        ok(idle_seq([(0.3, 1)] * 5 + [(thb, 0)], zero, l70=1)[-1] == want, f'HI edge {thb:#x}')
    for thb, want in ((lo - 1, 1), (lo, 0), (lo + 1, 0)):
        ok(idle_seq([(thb, 1)] * 5, zero, l70=1)[-1] == want, f'LO edge {thb:#x}')
    print(f'   edges ([8798] = 0): the latch needs [62DC] < LO = {b2f(lo):.7f} (LO itself does not latch); the clear '
          f'needs [62DC] >= HI = {b2f(hi):.7f} (one float below does not clear)')
    # ---- the three bytes of the override: writers of word [2170] (value byte = its high byte) and byte [62A8]
    ok(romcall(ROM, 0x0BE9A0, {4: 1})[0] & 0xFFFF == 0x01FE and romcall(ROM, 0x0BE9A0, {4: 0})[0] & 0xFFFF == 0x00FF,
       '0x0BE9A0 pair')
    cal = u16(ROM, 0x0C308E)
    nw = 0
    for d1 in (0, 1, 2):
        for a9 in (0, 1):
            for c98 in (0, cal - 1, cal, cal + 1, 0x7FFF, 0x8000, 0xFFFF):
                for l70 in (0, 1, 0xFE):
                    for ac in (0, 1):
                        e = E.Emu(ROM)
                        e.ram_u8(0xFFFF62D1, d1); e.ram_u8(0xFFFF62A9, a9); e.ram_u16(0xFFFF8C98, c98)
                        e.ram_u16(0xFFFF2170, (l70 << 8) | (~l70 & 0xFF)); e.ram_u8(0xFFFF62AC, ac)
                        e.ram_f32(0xFFFF6298, 1.0); e.ram_f32(0xFFFF629C, 1.0)
                        e.stub(0x0BDBCC)
                        e.call(0x01F148)
                        fire = d1 != 1 and a9 == 0 and c98 >= cal and l70 == 0
                        w = e.writes
                        ok((w.get(0xFFFF2170), w.get(0xFFFF2171), w.get(0xFFFF62A8)) ==
                           ((1, 0xFE, 1) if fire else (None, None, None)), f'01F148 {d1} {a9} {c98} {l70}')
                        ok(set(w) <= {0xFFFF2170, 0xFFFF2171, 0xFFFF2172, 0xFFFF2173, 0xFFFF62A8}, '01F148 write set')
                        nw += 1
    for b in (0, 1, 2):
        e = E.Emu(ROM)
        e.ram_u8(0xFFFF366C, b); e.ram_f32(0xFFFF6228, 3.0)
        e.call(0x01EBE0)
        ok((e.writes.get(0xFFFF2170), e.writes.get(0xFFFF2171)) == ((0, 0xFF) if b == 1 else (None, None)), '01EBE0')
    e = E.Emu(ROM)
    e.stub(0x0BDBCC)
    e.call(0x01EC2A)
    ok(e.writes == expand({0xFFFF2170: (2, 0x00FF), 0xFFFF2172: (2, 0x00FF)}), '01EC2A')
    for r1, r2 in ((0, 0), (1, 0), (0, 1), (1, 1)):
        e = E.Emu(ROM)
        for a, r in ((0x01EC90, r1), (0x01ECDC, r2), (0x01EF06, None), (0x01EF78, None), (0x01EFAA, None),
                     (0x01F148, None)):
            e.stub(a, r0=r)
        e.ram_u16(0xFFFF8C98, 5); e.ram_u8(0xFFFF2EB8, 0)
        e.call(0x01ED6C)
        bad = 1 if (r1 or r2) else 0
        ok(e.writes[0xFFFF62D1] == bad and ((0xFFFF2170 in e.writes) == bool(bad)) and
           (not bad or (e.writes[0xFFFF2170], e.writes[0xFFFF2171]) == (0, 0xFF)), f'01ED6C {r1} {r2}')
    # the two checks 0x01ED6C calls: pairs through 0x0BE980 (real), guarded float records through 0x0BDCB6 (stubbed)
    for w70, w72, rec, want in ((0x01FE, 0x00FF, 0, 0), (0x00FF, 0x00FF, 0, 0), (0x0101, 0x00FF, 0, 1),
                                (0x01FE, 0x0000, 0, 1), (0x01FE, 0x00FF, 1, 1)):
        e = E.Emu(ROM)
        e.ram_u16(0xFFFF2170, w70); e.ram_u16(0xFFFF2172, w72)
        e.stub(0x0BDCB6, r0=rec)
        e.call(0x01EC90)
        ok(e.R[0] & 0xFF == want and not e.writes, f'01EC90 {w70:04X} {w72:04X} {rec}: {e.R[0]}')
    for w78, w74, w76, rec, want in ((0x00FF, 0x00FF, 0x00FF, 0, 0), (0x0001, 0x00FF, 0x00FF, 0, 1),
                                     (0x00FF, 0x0202, 0x00FF, 0, 1), (0x00FF, 0x00FF, 0x0100, 0, 1),
                                     (0x00FF, 0x00FF, 0x00FF, 1, 1)):
        e = E.Emu(ROM)
        e.ram_u16(0xFFFF2178, w78); e.ram_u16(0xFFFF2174, w74); e.ram_u16(0xFFFF2176, w76)
        e.stub(0x0BDCB6, r0=rec)
        e.call(0x01ECDC)
        ok(e.R[0] & 0xFF == want and not e.writes, f'01ECDC {w78:04X} {w74:04X} {w76:04X} {rec}: {e.R[0]}')
    e = E.Emu(ROM)
    e.ram_u16(0xFFFF8C98, 0); e.ram_u16(0xFFFF8C9A, 0)
    tr98 = []
    for b in [1] * 10 + [0] + [1] * 3 + [2]:
        e.ram_u8(0xFFFF65A9, b)
        e.call(0x055F62)
        tr98.append(e.read_u16(0xFFFF8C98))
    ok(tr98 == list(range(1, 11)) + [0, 1, 2, 3, 0], f'[8C98] {tr98}')
    print(f'   word [2170] (value:~value; byte [2170] is the value): := 0x01FE with byte [62A8] := 1 by 0x01F148 exactly '
          f'when byte [62D1] != 1, byte [62A9] == 0, u16 [8C98] >= word [0x0C308E] = {cal} and byte [2170] == 0 '
          f'({nw} cases);')
    print('   := 0x00FF by 0x01EBE0 when byte [366C] == 1, by 0x01EC2A always, and by 0x01ED6C when 0x01EC90() or '
          '0x01ECDC() is non-zero (then byte [62D1] = 1) -- 0x01EC90: pair [2170], records [2150] / [2160] or pair '
          '[2172] fails its check; 0x01ECDC: records [2158] / [2168] or pairs [2178] / [2174] / [2176];')
    print('   u16 [8C98] counts 0x055F62 calls while byte [65A9] == 1, else 0')
    # 0x04F2CC: byte [844E]
    thr = u32(ROM, 0x0D63C0)
    for b in (thr - 1, thr, thr + 1, f2b(0.0), f2b(50.0), f2b(math.nan)):
        e = E.Emu(ROM)
        e.ram_u32(0xFFFF8434, b)
        e.call(0x04F2CC)
        ok(e.writes == {0xFFFF844E: 0 if gt(b, thr) else 1}, '04F2CC')
    e = E.Emu(ROM)
    e.ram_f32(0xFFFF8550, 12.5)
    e.call(0x04F2E8)
    ok(e.writes == expand({0xFFFF8434: (4, f2b(12.5))}), '04F2E8')
    ok(u16(ROM, 0x04F26C) == 0xE201 and u32(ROM, 0x04F2C0) == 0xFFFF844E and u16(ROM, 0x04F270) == 0x2620,
       '04F26C..04F270: byte [844E] = 1 in the init 0x04F26C')
    print(f'   0x04F2CC: byte [844E] = NOT([8434] > [0x0D63C0] = {romf(ROM, 0x0D63C0):g}); 0x04F2E8: [8434] = [8550]; '
          f'the init 0x04F26C stores 1 (04F26C..04F270)')
    # 0x01F478 / 0x01F4AE: [62DC]
    for raw, off, s1, s2 in ((10.0, 0.8, 0, 0), (0.5, 0.8, 0, 0), (40.0, 0.0, 1, 0), (40.0, 0.0, 0, 3)):
        e = E.Emu(ROM)
        e.ram_f32(0xFFFF44B4, raw); e.ram_f32(0xFFFF20F4, off); e.ram_u8(0xFFFF972C, s1); e.ram_u8(0xFFFF972D, s2)
        e.call(0x01F478)
        e.call(0x01F4AE)
        want = fmax(fsub(f2b(raw), f2b(off)), ZERO) if (s1 == 0 and s2 == 0) else u32(ROM, 0x0C32D0)
        ok(e.read_u32(0xFFFF62DC) == want and e.read_u32(0xFFFF62D4) == fmax(fsub(f2b(raw), f2b(off)), ZERO),
           '[62DC]')
    print(f'   0x01F478 / 0x01F4AE: [62D4] = max([44B4] - [20F4], 0); [62DC] = [62D4], or [0x0C32D0] = '
          f'{romf(ROM, 0x0C32D0):g} when byte [972C] or [972D] is non-zero')


# ====================================================================== L  [5CA8] and [6898]
def section_L():
    d = DEFS.load()
    ok(any(t.name == 'Target Boost_' for t in d.at(u32(ROM, 0x0AA9F0 + 12))), 'AA9F0 = Target Boost_')
    ok(any(t.name == 'Target Boost Compensation (ECT)' for t in d.at(u32(ROM, 0x0AA900 + 8))), 'AA900')
    ok(any(t.name == 'Target Boost Compensation (IAT)_' for t in d.at(u32(ROM, 0x0AA974 + 8))), 'AA974')
    n = 0
    for i in range(300):
        e = E.Emu(ROM)
        tq = random.choice([0.0, 100.0, 240.0, 300.0, 360.0, 400.0]); rpm = random.choice([800.0, 2400.0, 3000.0, 6400.0])
        ect = random.choice([-20.0, 50.0, 90.0]); iat = random.choice([-20.0, -5.0, 30.0])
        f0 = random.choice([1.0, 0.9]); f4 = random.choice([1.0, 1.1]); b3 = random.choice([0, 0, 90])
        atm = random.choice([600.0, 760.0])
        e.ram_f32(0xFFFF8558, tq); e.ram_f32(A_RPM, rpm); e.ram_f32(A_ECT, ect); e.ram_f32(0xFFFF6364, iat)
        e.ram_f32(0xFFFF5CF0, f0); e.ram_f32(0xFFFF5CF4, f4); e.ram_u8(0xFFFF5D03, b3); e.ram_f32(A_ATM, atm)
        e.call(0x0139F0)
        if b3 == 90:
            want = u32(ROM, 0x0C0C04)
        else:
            t2 = romcall(ROM, 0x0BE8E4, {4: 0x0AA9F0}, {4: f2b(tq), 5: f2b(rpm)})[1]
            want = fmul(fmul(fmul(fmul(t2, f2b(f0)), lk(0x0AA900, f2b(ect))), f2b(f4)), lk(0x0AA974, f2b(iat)))
        ok(e.read_u32(A_TGT) == want and e.read_u32(0xFFFF5CA4) == fsub(want, f2b(atm)), '0139F0')
        ok(not e.uninit_reads, f'0139F0 reads {e.uninit_reads}')
        n += 1
    for bit in (0, 1):
        e = E.Emu(ROM)
        e.ram_u8(0xFFFF61F4, 0xFE | bit); e.ram_f32(0xFFFF2210, 745.5); e.ram_f32(0xFFFF2208, 3.0)
        e.ram_u16(0xFFFF68A0, 7)
        e.call(0x024CF8)
        ok(e.read_f32(A_ATM) == (0.0 if bit else 745.5), '024CF8')
    for r in (0, 1, 2):
        e = E.Emu(ROM)
        e.stub(0x05CC9A, r0=r)
        e.ram_f32(0xFFFF2210, 700.25); e.ram_f32(0xFFFF2208, 2.0); e.ram_u16(0xFFFF68A0, 0xFFFF)
        e.ram_f32(A_ATM, 1.0); e.ram_f32(0xFFFF689C, 1.0)
        e.call(0x024D30)
        ok(e.read_f32(A_ATM) == (700.25 if r == 1 else 1.0) and e.read_f32(0xFFFF689C) == (2.0 if r == 1 else 1.0)
           and e.read_u16(0xFFFF68A0) == 0xFFFF, '024D30')
    n18 = 0
    lim = u16(ROM, 0x0C3060)
    for i in range(1500):
        g = [random.choice([0, 0, 0, 1]) for _ in range(5)]
        fd, fe = random.choice([0, 1, 2]), random.choice([0, 1])
        b58 = random.choice([0, 0, 1])
        cnt = random.choice([0, lim - 1, lim, lim + 1, 0xFFFF]); rpm = random.choice([800.0, 5999.0, 6000.0, 6001.0])
        old = random.choice([0, 1, 7])
        e = E.Emu(ROM)
        for a, r in zip((0x0297B0, 0x0297D0, 0x029828, 0x029848, 0x029B40), g):
            e.stub(a, r0=r)
        e.ram_f32(A_RPM, rpm); e.ram_u16(A_N, cnt); e.ram_u8(0xFFFF3158, b58)
        e.ram_u8(A_CS, old); e.ram_u8(A_CS + 1, fd); e.ram_u8(A_CS + 2, fe)
        e.call(0x023B18)
        cover(e, '023B18')
        if cnt <= lim or gt(f2b(6000.0), f2b(rpm)):
            want = {A_CS: 1 if ((fd == 1 or fe == 1) and not any(g) and b58 == 0) else 0}
        else:
            want = {}
        ok(e.writes == want and not e.uninit_reads, f'023B18 {g} {fd} {fe} {b58} {cnt} {rpm}')
        n18 += 1
    ok(len({a for a in COVER['023B18'] if 0x023B18 <= a < 0x023BA4}) == 70, '023B18 coverage')
    print(f'L  0x023B18: {n18} cases; while u16 [67EC] <= word [0x0C3060] = {lim} or 6000.0 > [6624]: byte [67FC] = 1 '
          f'if (byte [67FD] == 1 or byte [67FE] == 1) and the five getters 0x0297B0 / 0x0297D0 / 0x029828 / 0x029848 / '
          f'0x029B40 return 0 and byte [3158] == 0, else 0; otherwise not written; 70 of 70 instructions')
    print(f'   0x0139F0: {n} cases; [5CA8] = "Target Boost_"([8558], [6624]) * [5CF0] * "Target Boost Compensation '
          f'(ECT)"([6350]) * [5CF4] * "Target Boost Compensation (IAT)_"([6364]), or [0x0C0C04] = '
          f'{romf(ROM, 0x0C0C04):g} when byte [5D03] == 90; [5CA4] = [5CA8] - [6898].')
    print('   0x024CF8: [6898] = [2210] (0.0 when bit 0 of byte [61F4] is set); 0x024D30: [6898] = [2210] only when '
          '0x05CC9A() == 1 (stubbed)')


# ====================================================================== O  call order
def run_outer(entry, lo, hi, setup=None):
    """Run the body lo..hi and treat every call that leaves it as a stub: returns the call order."""
    e = PEmu(ROM)
    if setup:
        setup(e)
    e.R[15] = E.STACK_TOP; e.pr = E.RETURN_MAGIC; e.pc = entry
    order = []
    while e.pc != E.RETURN_MAGIC:
        if not (lo <= e.pc < hi):
            order.append(e.pc)
            e.pc = e.pr
            continue
        e.step()
    return order


def section_O():
    o = run_outer(0x01D31C, 0x01D31C, 0x01D402)
    want = [0x00317C, 0x01F416, 0x003190, 0x00317C, 0x01E816, 0x01E9F0, 0x003190, 0x00317C, 0x01E208, 0x003190,
            0x00317C, 0x01EACA, 0x003190, 0x00317C, 0x01ED6C, 0x01EDD4, 0x01EECC, 0x003190, 0x00317C, 0x01DF06,
            0x003190, 0x01D540, 0x00317C, 0x01DC9E, 0x003190, 0x00317C, 0x01F3D8, 0x01F478, 0x01F4AE, 0x01F3F6,
            0x01F588, 0x01F5F2, 0x01F4E0, 0x01F5D0, 0x01F6C0, 0x01F492, 0x003190, 0x00317C, 0x01DAAE, 0x003190]
    ok(o == want, f'0x01D31C order {[hex(x) for x in o]}')
    cond = [a for a in range(0x01D31C, 0x01D402, 2) if (u16(ROM, a) >> 8) in (0x89, 0x8B, 0x8D, 0x8F)]
    ok(cond == [], '0x01D31C has no conditional branch')
    o = run_outer(0x04907C, 0x04907C, 0x049A7A, lambda e: e.ram_u8(A_GATE, 0))
    idx = {t: [i for i, x in enumerate(o) if x == t] for t in (0x01D31C, 0x03A610, 0x03A97A, 0x03A684, 0x03AB90)}
    ok(all(len(v) == 1 for v in idx.values()), f'each once: {idx}')
    ok(idx[0x01D31C][0] < idx[0x03AB90][0] < idx[0x03A610][0] < idx[0x03A97A][0] < idx[0x03A684][0],
       f'order {idx}')
    ok(idx[0x03A684][0] == idx[0x03A97A][0] + 1, '0x03A97A is the call before 0x03A684')
    o1 = run_outer(0x04907C, 0x04907C, 0x049A7A, lambda e: e.ram_u8(A_GATE, 1))
    ok(not any(t in o1 for t in idx), 'gate byte 1: none of them is called')
    late = {t: [i for i, x in enumerate(o) if x == t] for t in (0x04F1E8, 0x055F62, 0x07CB1A)}
    ok(all(len(v) == 1 and v[0] > idx[0x03A684][0] for v in late.values()), f'late calls {late}')
    oi = run_outer(0x047C40, 0x047C40, 0x0486EE, lambda e: (e.ram_u8(A_GATE, 0), e.ram_u16(0xFFFF36BE, 0)))
    ok(oi.count(0x01D26A) == 1 and oi.count(0x03A5E4) == 1 and oi.count(0x04F26C) == 1, 'init 0x047C40 calls')
    od = run_outer(0x01D26A, 0x01D26A, 0x01D2FC)
    ok(od.count(0x01DA98) == 1 and od.count(0x01EBE0) == 1 and
       [a for a in range(0x01D26A, 0x01D2FC, 2) if (u16(ROM, a) >> 8) in (0x89, 0x8B, 0x8D, 0x8F)] == [],
       '0x01D26A: straight line through 0x01DA98')
    # 0x01EC2A (word [2170] := 0x00FF) is reached only through 0x048732 -> 0x01D1FC; the init calls 0x048732 only
    # when the word [36BE] it read at entry is 0x4055 (047C44..047C48, 047D9C..047DA6)
    n32 = []
    for w36 in (0x0000, 0x4054, 0x4055, 0xFFFF):
        ow = run_outer(0x047C40, 0x047C40, 0x0486EE, lambda e: (e.ram_u8(A_GATE, 0), e.ram_u16(0xFFFF36BE, w36)))
        ok(ow.count(0x048732) == (1 if w36 == 0x4055 else 0) and ow.count(0x01D26A) == 1, f'init, word [36BE] {w36:#x}')
        n32.append(ow.count(0x048732))
    ok(run_outer(0x048732, 0x048732, 0x048DB8).count(0x01D1FC) == 1 and
       run_outer(0x01D1FC, 0x01D1FC, 0x01D26A).count(0x01EC2A) == 1 and
       [a for a in range(0x01D1FC, 0x01D26A, 2) if (u16(ROM, a) >> 8) in (0x89, 0x8B, 0x8D, 0x8F)] == [],
       '0x048732 -> 0x01D1FC -> 0x01EC2A')
    print(f'O  0x01D31C (no conditional branch, {len(want)} calls in fixed order): ... 0x01F478, 0x01F4AE ([62DC]), '
          f'0x01F3F6, 0x01F588 ([62E4]) ... 0x01DAAE ([6254]) last.')
    print(f'   0x04907C with byte [8EDC] = 0 and every callee stubbed: {len(o)} calls; 0x01D31C is call {idx[0x01D31C][0] + 1}, '
          f'0x03AB90 (overrun tier, [7C9D]) {idx[0x03AB90][0] + 1}, 0x03A610 {idx[0x03A610][0] + 1}, 0x03A97A '
          f'{idx[0x03A97A][0] + 1}, 0x03A684 {idx[0x03A684][0] + 1} -- each exactly once per pass; with [8EDC] = 1 none '
          f'is called ({len(o1)} calls)')
    print(f'   later in the same pass: 0x04F1E8 ([8434], [844F], [844E]) is call {late[0x04F1E8][0] + 1}, 0x055F62 '
          f'([8C98]) {late[0x055F62][0] + 1}, 0x07CB1A (reads byte [A232]) {late[0x07CB1A][0] + 1} -- so 0x01DAAE sees the '
          f'[844E] of the PREVIOUS pass')
    print(f'   the init 0x047C40 with byte [8EDC] = 0 (every callee stubbed, {len(oi)} calls): 0x01D26A is call '
          f'{oi.index(0x01D26A) + 1} (a straight line that calls 0x01DA98 and 0x01EBE0), 0x03A5E4 {oi.index(0x03A5E4) + 1}, '
          f'0x04F26C {oi.index(0x04F26C) + 1}')
    print(f'   the init calls 0x048732 (-> 0x01D1FC -> 0x01EC2A: word [2170] := 0x00FF) only when word [36BE] == 0x4055: '
          f'calls for [36BE] = 0 / 0x4054 / 0x4055 / 0xFFFF: {n32}')


# ====================================================================== P  what the calibration does
def m_amount(rom, dth, rpm, berr, ect):
    """the amount with byte [844F] != 1 (B base, C (ECT)), [7C38] = 1.0, [7C44] = 1.0 -- model only."""
    x = fmul(lk(R_BASE_B, f2b(dth), rom), lk(R_RPM, f2b(rpm), rom))
    x = fmul(x, lk(R_BERR, f2b(berr), rom))
    x = fmul(x, lk(R_ECT_C, f2b(ect), rom))
    return b2f(x)


def section_P():
    dths = (0.85, 2.35, 5.86, 11.7, 21.5, 31.3)
    bes = (0.0, 24.0, 48.0, 96.0, 192.0, 348.0)
    print('P  amount [7C30] (PW units) by the model, byte [844F] = 0, ECT 90, [7C38] = [7C44] = 1.0; "*" = at or above '
          'the minimum (a pulse)')
    for rom, tag in ((ROM_STOCK, 'stock'), (ROM, '20.19c = 20.19e')):
        mn = romf(rom, C_MINAMT)
        for rpm in (1200.0, 2400.0, 4800.0):
            print(f'   {tag}, RPM {rpm:g}, minimum {mn:g}; columns = "Boost Error" [7C50] {bes}')
            for dth in dths:
                row = []
                for be in bes:
                    a = m_amount(rom, dth, rpm, be, 90.0)
                    row.append(f'{a:7.1f}{"*" if a >= mn else " "}')
                print(f'      [62E4] {dth:5.2f}: ' + ' '.join(row))
    # two statements the ANSWER makes about 20.19c, checked on a grid
    mn = romf(ROM, C_MINAMT)
    worst = min(m_amount(ROM, d, r, b, t) for d in (0.85, 0.9, 0.98, 1.5, 5.0, 31.3, 80.0)
                for r in (800.0, 1000.0, 2000.0, 4000.0, 7000.0) for b in (96.19, 150.0, 348.0, 600.0)
                for t in (60.0, 90.0, 110.0))
    ok(worst >= mn, f'20.19c: every opening >= 0.85 with boost error >= 96.19 and RPM >= 800 fires ({worst})')
    best0 = max(m_amount(ROM, d, 7000.0, 0.0, 90.0) for d in (0.85, 5.0, 31.3, 80.0))
    ok(abs(best0 - 1568.0 * 1.9921875 * 0.1171875) < 0.01 and best0 >= mn, f'boost error 0 maximum {best0}')
    print(f'   20.19c, warm, RPM >= 800 (model): the smallest amount with "Boost Error" >= 96.19 is {worst:.1f} >= {mn:g} '
          f'-> every opening that passes the 0.85 gate gives a pulse there; the largest amount at boost error 0 is '
          f'{best0:.1f}.  Stock: the factor at boost error 0 is {b2f(lk(R_BERR, f2b(0.0), ROM_STOCK)):g} and the RPM '
          f'factor at 0 RPM is {b2f(lk(R_RPM, f2b(0.0), ROM_STOCK)):g}')
    def min_be(rom, dth, rpm):
        mn_ = romf(rom, C_MINAMT)
        if m_amount(rom, dth, rpm, 600.0, 90.0) < mn_:
            return None
        lo_, hi_ = 0.0, 600.0
        if m_amount(rom, dth, rpm, 0.0, 90.0) >= mn_:
            return 0.0
        for _ in range(40):
            mid = (lo_ + hi_) / 2
            if m_amount(rom, dth, rpm, mid, 90.0) >= mn_:
                hi_ = mid
            else:
                lo_ = mid
        return hi_
    print('   smallest "Boost Error" [7C50] that gives a pulse, warm (x 0.01933677 = psi by the axis definition):')
    res = {}
    for rom, tag in ((ROM_STOCK, 'stock '), (ROM, '20.19c')):
        for rpm in (800.0, 2400.0, 4800.0):
            row = []
            for dth in (0.85, 5.86, 31.3):
                v = min_be(rom, dth, rpm)
                res[(tag, rpm, dth)] = v
                row.append(f'[62E4] {dth:g}: ' + ('none' if v is None else f'{v:6.1f} ({v * 0.01933677:.2f} psi)'))
            print(f'      {tag} RPM {rpm:4g}:  ' + '   '.join(row))
    ok(380.0 < res[('stock ', 2400.0, 0.85)] < 395.0 and 35.0 < res[('20.19c', 2400.0, 0.85)] < 45.0, f'{res}')
    cold = m_amount(ROM, 31.3, 6400.0, 348.0, -40.0)
    print(f'   largest amount on 20.19c: {cold:.1f} (base 1568 * 1.9921875 * 1.0 * 3.5 at -40 C); warm {m_amount(ROM, 31.3, 6400.0, 348.0, 90.0):.1f}')

    # ---- the same thresholds on the ROM ITSELF: 0x03A684 real with its real lookups; [7C50] = max(0, be) - 0 = be
    def rom_fire(rom, dthb, rpmb, be, ect=90.0):
        S = dict(BASE_STATE)
        S.update(dth=dthb, rpm=rpmb, tgt=f2b(be), atm=f2b(0.0), map=f2b(0.0), ect=f2b(ect))
        e, log = r_tipin(S, rom)
        ok(e.read_u32(A_BERR) == f2b(be), 'the boost-error cell is the value asked for')
        return any(x[0] == '9C00' for x in log), (e.read_f32(A_AMT) if A_AMT in e.writes else None)

    def first_true(pred, lo_, hi_):
        """smallest float32 bit pattern in (lo_, hi_] for which pred holds (pred monotone, positive floats)."""
        ok(not pred(lo_) and pred(hi_), 'bisection bracket')
        while hi_ - lo_ > 1:
            mid = (lo_ + hi_) // 2
            if pred(mid):
                hi_ = mid
            else:
                lo_ = mid
        return hi_

    print('   ON THE ROM (0x03A684 real, float32 bisection; warm, [7C38] = [7C44] = 1.0, byte [844F] = 0):')
    rb = {}
    for rom, tag in ((ROM_STOCK, 'stock'), (ROM, '20.19c'), (ROM_E, '20.19e')):
        gate, mnr = u32(rom, C_MINTH), romf(rom, C_MINAMT)
        row = []
        for rpm in (800.0, 2400.0, 4800.0):
            ok(not rom_fire(rom, gate, f2b(rpm), 0.0)[0], 'no pulse at the gate opening with boost error 0')
            b = first_true(lambda bb: rom_fire(rom, gate, f2b(rpm), b2f(bb))[0], 1, f2b(600.0))
            f1, a1 = rom_fire(rom, gate, f2b(rpm), b2f(b))
            f0, a0 = rom_fire(rom, gate, f2b(rpm), b2f(b - 1))
            ok(f1 and a1 >= mnr and not f0 and a0 < mnr, f'{tag} {rpm}: threshold amounts {a0} {a1}')
            rb[(tag, rpm)] = b2f(b)
            row.append(f'{rpm:g} RPM: {b2f(b):.2f} ({b2f(b) * 0.01933677:.2f} psi)')
        print(f'      {tag}: smallest "Boost Error" for a pulse at the smallest opening that passes the gate '
              f'([62E4] = {b2f(gate):.8f}): ' + ', '.join(row))
    ok(all(abs(rb[('20.19c', r)] - v) < 0.05 for r, v in ((800.0, 73.76), (2400.0, 40.37), (4800.0, 28.96))), f'{rb}')
    ok(all(abs(rb[('stock', r)] - v) < 0.05 for r, v in ((800.0, 445.37), (2400.0, 387.76), (4800.0, 337.35))), f'{rb}')
    ok(all(rb[('20.19e', r)] == rb[('20.19c', r)] for r in (800.0, 2400.0, 4800.0)), '20.19e == 20.19c')
    gate = u32(ROM, C_MINTH)
    r0 = {}
    for rpm in (2400.0, 4800.0):
        d = first_true(lambda dd: rom_fire(ROM, dd, f2b(rpm), 0.0)[0], gate, f2b(200.0))
        ok(rom_fire(ROM, d, f2b(rpm), 0.0)[1] >= mn > rom_fire(ROM, d - 1, f2b(rpm), 0.0)[1], 'threshold opening')
        r0[rpm] = b2f(d)
    ok(abs(r0[2400.0] - 21.406) < 0.005 and abs(r0[4800.0] - 13.371) < 0.005, f'boost error 0 openings {r0}')
    ok(rom_fire(ROM, f2b(21.41), f2b(2400.0), 0.0)[0] and not rom_fire(ROM, f2b(21.40), f2b(2400.0), 0.0)[0] and
       rom_fire(ROM, f2b(13.38), f2b(4800.0), 0.0)[0] and not rom_fire(ROM, f2b(13.37), f2b(4800.0), 0.0)[0],
       'on a 0.01 grid: fires at 21.41 / 13.38, not at 21.40 / 13.37')
    f800, a800 = rom_fire(ROM, f2b(200.0), f2b(800.0), 0.0)
    ok(not f800 and abs(a800 - 1568.0 * 1.15625 * 0.1171875) < 0.01, f'800 RPM, boost error 0: {a800}')
    rmin = first_true(lambda rr: rom_fire(ROM, f2b(40.0), rr, 0.0)[0], f2b(800.0), f2b(2400.0))
    ok(1603.0 < b2f(rmin) < 1605.0, f'smallest RPM at boost error 0: {b2f(rmin)}')
    print(f'      20.19c at "Boost Error" 0 (factor 0.1171875): a pulse needs [62E4] >= {r0[2400.0]:.3f} at 2400 RPM and '
          f'>= {r0[4800.0]:.3f} at 4800 RPM; below {b2f(rmin):.0f} RPM no opening gives one (800 RPM: at most '
          f'{a800:.2f} < {mn:g})')
    worst = None
    for d in (b2f(gate), 0.9, 0.98, 1.5, 5.0, 31.3, 80.0):
        for r in (800.0, 1000.0, 2000.0, 4000.0, 7000.0):
            for b in (96.19, 150.0, 348.0, 600.0):
                for t in (60.0, 90.0, 110.0):
                    f, a = rom_fire(ROM, f2b(d), f2b(r), b, t)
                    ok(f, f'ROM grid: {d} {r} {b} {t} fires')
                    worst = a if worst is None or a < worst else worst
    ok(abs(worst - 291.086) < 0.01, f'ROM grid smallest amount {worst}')
    fs0, as0 = rom_fire(ROM_STOCK, f2b(31.3), f2b(2400.0), 0.0)
    fs1, as1 = rom_fire(ROM_STOCK, f2b(31.3), f2b(0.0), 600.0)
    ok(not fs0 and as0 == 0.0 and not fs1 and as1 == 0.0, 'stock: amount 0.0 at boost error 0 and at 0 RPM')
    fw, aw = rom_fire(ROM, f2b(31.3), f2b(6400.0), 348.0, 90.0)
    fc, ac = rom_fire(ROM, f2b(31.3), f2b(6400.0), 348.0, -40.0)
    ok(fw and fc and aw == 3123.75 and ac == 10933.125, f'largest amounts {aw} {ac}')
    print(f'      20.19c grid RPM >= 800 x "Boost Error" >= 96.19 x [62E4] >= gate x ECT >= 60 (420 runs): every one fires, '
          f'smallest amount {worst:.3f}; stock gives amount 0.0 at boost error 0 and at 0 RPM; largest amount {aw:g} '
          f'warm, {ac:g} at -40 C')


# ====================================================================== Z  the three bins
RANGES = [(0x03A5E4, 0x03AAA4, 'the tip-in block 0x03A5E4..0x03AA30 and its literal pools'),
          (0x01F478, 0x01F5D0, '0x01F478 / 0x01F4AE / 0x01F4E0 / 0x01F588'), (0x01F628, 0x01F6C0, 'their pools'),
          (0x01DAAE, 0x01DC14, '0x01DAAE'), (0x00DCE4, 0x00DD52, '0x00DCE4'), (0x00DE08, 0x00DE14, 'its pool'),
          (0x011B98, 0x011BA8, 'table pointers'), (0x011D1C, 0x011D64, 'rows 0..8'),
          (0x04AF88, 0x04AFB2, '0x04AF88 / 0x04AF9A'), (0x04B068, 0x04B06C, 'pool'), (0x04B0B8, 0x04B0C0, 'pool'),
          (0x03DC46, 0x03DD50, '0x03DC46 / 0x03DCB6 / 0x03DD46'), (0x03DED8, 0x03DEF4, 'pool'),
          (0x063DDC, 0x063DFC, 'bit table'), (0x063E30, 0x063E38, 'channel table'),
          (0x009C00, 0x009C04, '0x009C00'), (0x00A280, 0x00A590, '0x00A280 / 0x00A4E0 / 0x00A55E'),
          (0x011848, 0x011874, '0x011848'), (0x011A7C, 0x011AAC, 'driver channel table'),
          (0x07CB28, 0x07CB30, '0x07CB28'), (0x023E48, 0x023E52, '0x023E48'), (0x022F92, 0x022F9C, '0x022F92'),
          (0x0BC1E0, 0x0BC328, '0x0BC1E0'), (0x03C6E0, 0x03C76C, '0x03C6E0 / 0x03C6F0'),
          (0x04F2CC, 0x04F2E8, '0x04F2CC'), (0x0139F0, 0x013B00, '0x0139F0'), (0x024CF8, 0x024D7C, '0x024CF8 / 0x024D30'),
          (0x0BE830, 0x0BEC80, 'lookup library'), (0x0BE53C, 0x0BE630, 'arithmetic library'),
          (0x0AC7B0, 0x0AC804, 'records 0x0AC7B0..0x0AC7F8'), (0x0AD368, 0x0AD400, 'records 0x0AD368..0x0AD3EC'),
          # added by the third decode (settle and repair)
          (0x01DA98, 0x01DAAE, '0x01DA98'), (0x07CAF0, 0x07CE48, '0x07CAF0..0x07CDCE and pools'),
          (0x01F148, 0x01F20E, '0x01F148'), (0x01F31C, 0x01F364, 'its pool'),
          (0x01EBE0, 0x01EC58, '0x01EBE0 / 0x01EC20 / 0x01EC2A'), (0x01EC90, 0x01EDD4, '0x01EC90 / 0x01ECDC / 0x01ED6C'),
          (0x01EE1C, 0x01EE88, 'their pools'), (0x055F62, 0x055FB8, '0x055F62'), (0x0560C8, 0x0560DC, 'its pool'),
          (0x023B18, 0x023BA4, '0x023B18'), (0x023CDC, 0x023D08, 'its pool'),
          (0x09ED90, 0x09EDA8, '0x09ED90 gate'), (0x09EDEC, 0x09EE04, '0x09EDEC gate'), (0x09EF58, 0x09EF60, 'pool'),
          (0x04F1E8, 0x04F2FC, '0x04F1E8 / 0x04F26C / 0x04F2CC / 0x04F2E8'), (0x03D7D4, 0x03D7DE, '0x03D708 tail'),
          (0x03DBFC, 0x03DC46, '0x03DBFC'), (0x02F57E, 0x02F640, '0x02F57E'), (0x02F6A0, 0x02F6E0, 'its pool'),
          (0x03606C, 0x0360C8, '0x03606C head'), (0x036298, 0x0362B0, 'pool'), (0x02F974, 0x02F9AE, '0x02F974 head'),
          (0x02FA2C, 0x02FA44, 'pool'), (0x047C40, 0x047E10, '0x047C40 head'), (0x01D26A, 0x01D2FC, '0x01D26A'),
          (0x01D444, 0x01D4A4, 'its pool'), (0x09A7F2, 0x09A7F6, 'enable bytes of indices 0x82..0x85'),
          (0x0C47CB, 0x0C47CC, 'counter limit'), (0x0C3078, 0x0C307A, 'word [0x0C3078]'),
          (0x0C308E, 0x0C3090, 'word [0x0C308E]'), (0x0C32D0, 0x0C32DC, '[0x0C32D0..D8]'),
          (0x0D63C0, 0x0D63C4, '[0x0D63C0]'), (0x0C3060, 0x0C3062, 'word [0x0C3060]'),
          (0x048732, 0x048904, '0x048732 head'), (0x048B4C, 0x048B50, 'pool'), (0x01D1FC, 0x01D26A, '0x01D1FC'),
          (0x01D428, 0x01D42C, 'pool'), (0x047EF4, 0x047EF8, 'pool words of 0x047C40')]


def table_vals(rom, rec):
    tb = T.read_table(rom, rec)
    return tb['axes']['x'], tb['values']


def section_Z():
    for lo, hi, what in RANGES:
        ok(ROM_STOCK[lo:hi] == ROM[lo:hi] == ROM_E[lo:hi], f'{what} differs between bins')
    print(f'Z  code, literal pools, descriptor records and code-side constant tables identical in stock / 20.19c / 20.19e: {len(RANGES)} ranges, '
          f'{sum(h - l for l, h, w in RANGES)} bytes')
    bins = (('stock', ROM_STOCK), ('20.19c', ROM), ('20.19e', ROM_E))
    print('   scalars (raw):')
    for a, kind, what in ((C_MINTH, 'f32', 'Minimum Tip-in Enrichment Activation (Throttle)'),
                          (C_MINAMT, 'f32', 'Minimum Tip-in Enrichment Activation'),
                          (C_DACT, 'f32', 'Tip-in Enrichment Compensation D (ECT) Activation'),
                          (C_RSTN, 'u8', 'Tip-in Enrichment Applied Counter Reset'),
                          (C_RSTC, 'u8', 'Tip-in Throttle Cumulative Reset'),
                          (C_STEPN, 'u8', '(no definition) D-factor step interval'),
                          (C_STEP, 'f32', '(no definition) D-factor step'),
                          (C_DRPM, 'f32', 'Overrun Enrich RPM Delta Activation'),
                          (C_FIX, 'f32', 'Overrun initial injector enrichment (pulsewidth)'),
                          (0x0CBDA6, 'u16', '(no definition) [7D18] hold'),
                          (0x0F8A84, 'u8', '(no definition) selector byte of [844F]'),
                          (0x0F8A86, 'u8', '(no definition) selector byte of [844F]')):
        vals = [(r[a] if kind == 'u8' else u16(r, a) if kind == 'u16' else romf(r, a)) for _, r in bins]
        print(f'     0x{a:06X} {kind:3s} ' + ' / '.join(f'{v:.9g}' for v in vals) + f'   {what}'
              + ('' if vals[0] == vals[1] == vals[2] else '   <-- differs'))
        ok(vals[1] == vals[2], '20.19c == 20.19e')
    print('   tables (physical values as the code sees them; 20.19e == 20.19c asserted for axis and data):')
    for rec in (R_BASE_A, R_BASE_B, R_RPM, R_BERR, R_AECT, R_ECT_B, R_ECT_C, R_ECT_D, R_NTHR_A, R_NTHR_B, R_CTHR_A,
                R_CTHR_B, R_DLY):
        ax, vs = table_vals(ROM_STOCK, rec)
        ax2, vc = table_vals(ROM, rec)
        ax3, ve = table_vals(ROM_E, rec)
        ok(ax2 == ax3 and vc == ve, f'{rec:06X}: 20.19c == 20.19e')
        nm = NAMES.get(rec, (0, '(no definition) delay'))[1]
        diff = [w for w, c in (('axis', ax != ax2), ('data', vs != vc)) if c]
        print(f'     0x{rec:06X} "{nm}"' + (f'   <-- stock differs in {" and ".join(diff)}' if diff else ''))
        print('        axis   ' + ' '.join(f'{x:g}' for x in ax2))
        if ax != ax2:
            print('        stock axis ' + ' '.join(f'{x:g}' for x in ax))
        print('        stock  ' + ' '.join(f'{v:g}' for v in vs))
        if vs != vc:
            print('        20.19c ' + ' '.join(f'{v:g}' for v in vc))
    ok(table_vals(ROM, R_BASE_A)[1] == table_vals(ROM, R_BASE_B)[1], 'A == B base in 20.19c')
    ok(table_vals(ROM, R_ECT_B)[1] == table_vals(ROM, R_ECT_C)[1], 'B == C (ECT) in 20.19c')


# ====================================================================== Q  independent audit (2026-11-29)
def q_fault_run(fault, plate, b62a8=0, b844e=1, rom=ROM):
    """Every function REAL, once per pass: 0x01F4AE, 0x01F588, 0x01DAAE, 0x03A684 (the order of 0x01D31C and
    0x04907C; 0x01F478 is replaced by poking [62D4] directly).  The init 0x01DA98 runs first.
    Returns per-pass rows and the passes in which 0x009C00 was called."""
    e = PEmu(rom)
    stub_crit(e)
    calls = []
    cur = [0]
    e.stub(0x009C00, fn=lambda em: calls.append((cur[0], em.R[4], em.R[5])))
    e.call(0x01DA98)
    for a, f in ((A_ECT, 90.0), (A_ECT2, 90.0), (A_RPM, 2400.0), (A_TGT, 150.0), (A_MAP, 50.0), (A_ATM, 100.0),
                 (0xFFFF8798, 0.0), (A_DFAC, 1.0), (A_LAT, 1100.0)):
        e.ram_f32(a, f)
    for a in (A_CRANK, A_HOLD, A_SEL, A_CS, A_GATE, 0xFFFF62A9, 0xFFFF2170, 0xFFFF972D):
        e.ram_u8(a, 0)
    e.ram_u8(0xFFFF62A8, b62a8)
    e.ram_u8(0xFFFF844E, b844e)
    e.ram_u16(A_MASK, 0)
    rows = []
    for p, (fl, pl) in enumerate(zip(fault, plate)):
        cur[0] = p
        e.ram_u8(0xFFFF972C, fl)
        e.ram_f32(0xFFFF62D4, pl)
        for fn in (0x01F4AE, 0x01F588, 0x01DAAE, 0x03A684):
            e.call(fn)
        rows.append((e.read_f32(0xFFFF62DC), e.read_f32(A_DTH), e.read_u8(A_IDLE), e.read_u8(0xFFFF6252)))
    return rows, sorted(set(c[0] for c in calls)), calls


def q_burst(b65f6, n=60, dth=2.0, rom=ROM):
    """0x03A97A then 0x03A684 per pass (both real; 0x03A97A is call 56, 0x03A684 call 57 of the pass)."""
    e = PEmu(rom)
    stub_crit(e)
    fired = []
    cur = [0]
    e.stub(0x009C00, fn=lambda em: fired.append(cur[0]))
    for a, f in ((A_ECT, 90.0), (A_ECT2, 90.0), (A_RPM, 3000.0), (A_ATM, 300.0), (A_DFAC, 1.0), (A_F34, 1.0),
                 (A_DTH, dth)):
        e.ram_f32(a, f)
    e.ram_u8(0xFFFF65F6, b65f6)
    for p in range(n):
        cur[0] = p
        e.call(0x03A97A)
        e.call(0x03A684)
    return sorted(set(fired)), e.read_f32(A_CUM), e.read_u8(A_AGE), e.read_u8(A_CNT)


def q_fire(dthb, rpm, berr, ect=90.0, rom=ROM):
    """0x03A684 real, one call, every gate open; berr enters as [6898] with [5CA8] = [620C] = 0."""
    e = PEmu(rom)
    stub_crit(e)
    calls = []
    e.stub(0x009C00, fn=lambda em: calls.append(em.R[5]))
    e.ram_u32(A_DTH, dthb)
    for a, f in ((A_ECT, ect), (A_RPM, rpm), (A_TGT, 0.0), (A_ATM, berr), (A_MAP, 0.0), (A_DFAC, 1.0),
                 (A_LAT, 1000.0)):
        e.ram_f32(a, f)
    e.call(0x03A684)
    return b2f(e.read(A_AMT, 4)), bool(calls)


def q_bisect(fn, lo, hi):
    a, b = f2b(lo), f2b(hi)
    ok(not fn(a) and fn(b), 'Q bisection bracket')
    while b - a > 1:
        m = (a + b) // 2
        if fn(m):
            b = m
        else:
            a = m
    return b2f(b)


def section_Q():
    print('\n== Q  independent audit (2026-11-29): paths and inputs the passes above do not use')
    # Q1  the F1 / F2 exception to the override.  01DBB0..01DBBA: byte [6254] = 0 while byte [972C] or [972D] is
    # non-zero, whatever [6252] is; 01F4C2..01F4D4: the same bytes make [62DC] = 7.0.  So the pass in which one of
    # them becomes non-zero and the next see [62E4] = 7.0 - the plate two passes earlier, with G3 open.
    n = 14
    fl = [0] * 6 + [1] * 4 + [0] * 4
    for b62a8 in (0, 1):
        rows, passes, calls = q_fault_run(fl, [3.0] * n, b62a8=b62a8)
        ok(all(r[3] == 1 for r in rows), 'Q1: the override [6252] stays 1 ([844E] held at 1 since the init)')
        ok([r[2] for r in rows] == [1] * 6 + [0] * 4 + [1] * 4, f'Q1: [6254] {[r[2] for r in rows]}')
        ok([b2f(f2b(r[0])) for r in rows] == [3.0] * 6 + [7.0] * 4 + [3.0] * 4, 'Q1: [62DC] = 7.0 while F1')
        ok([r[1] for r in rows][6:8] == [4.0, 4.0], 'Q1: [62E4] = 7.0 - 3.0 on the onset pass and the next')
        ok(passes == [6, 7], f'Q1: pulses on the two onset passes only, {passes}')
        ok([c[1] for c in calls] == [0, 1, 2, 3] * 2, 'Q1: all four channels')
        print(f'  [62A8] = {b62a8}, [62A9] = [2170] = 0, [6252] = 1 throughout, plate 3.0, byte [972C] 0 x6, 1 x4, 0 x4:'
              f' [6254] = {"".join(str(r[2]) for r in rows)}, pulses in passes {passes}, P = {calls[0][2]}')
    # the plate before the onset decides: 6.0 -> [62E4] = 1.0 fires, 6.5 -> 0.5 does not
    for pl, want in ((6.0, [6, 7]), (6.5, [])):
        rows, passes, _ = q_fault_run(fl, [pl] * n)
        ok(passes == want, f'Q1: plate {pl} before the onset: pulses {passes}')
    # no fault: the override holds [6254] = 1 and nothing fires, whatever the plate does
    rows, passes, _ = q_fault_run([0] * n, [0.0, 0.0, 10.0, 20.0, 30.0, 40.0, 50.0, 60.0] + [3.0] * 6)
    ok(passes == [] and all(r[2] == 1 for r in rows), 'Q1: override, no fault byte: no pulse')
    print('  plate 6.0 before the onset fires on both onset passes, 6.5 does not; with no fault byte the override'
          ' blocks a 0 -> 60 opening')
    # Q2  byte [65F6] == 1: 0x03A97A zeroes AGE and N every pass, so the five-pulse burst limit is gone and S is
    # never aged out (AGE never reaches 22): a sustained opening of 2.0 per pass gives twelve pulses, then none.
    f0, cum0, age0, n0 = q_burst(0)
    f1, cum1, age1, n1 = q_burst(1)
    f2, _, _, _ = q_burst(2)
    ok(f0 == [0, 1, 2, 3, 4, 26, 27, 28, 29, 30, 52, 53, 54, 55, 56], f'Q2: [65F6] = 0 bursts {f0}')
    ok(f2 == f0, 'Q2: [65F6] = 2 is not 1')
    ok(f1 == list(range(12)) and b2f(f2b(cum1)) == 24.0 and age1 == 1 and n1 == 0,
       f'Q2: [65F6] = 1: {f1}, S {cum1}, AGE {age1}, N {n1}')
    print(f'  [62E4] = 2.0 every pass, 60 passes: [65F6] = 0 -> pulses {f0};  [65F6] = 1 -> pulses {f1}, then none'
          f' (S = {cum1}, AGE = {age1})')
    # Q3  the 20.19c thresholds again, with inputs pass P does not use (0x03A684 real, float32 bisection)
    th = u32(ROM, C_MINTH)
    for rpm, ect, want in ((1200.0, 90.0, 63.522), (800.0, 20.0, 32.649), (3600.0, 90.0, 31.539)):
        x = q_bisect(lambda xb: q_fire(th, rpm, b2f(xb), ect)[1], 0.0, 340.0)
        ok(abs(x - want) < 0.001, f'Q3: boost error threshold at {rpm} RPM, {ect} C: {x}')
        print(f'  [62E4] = 0.85: fires from boost error {x:.3f} at {rpm:.0f} RPM, {ect:.0f} C')
    for rpm, want in ((1800.0, 28.4875), (3600.0, 14.871)):
        x = q_bisect(lambda xb: q_fire(xb, rpm, 0.0)[1], 0.85, 40.0)
        ok(abs(x - want) < 0.0005, f'Q3: [62E4] threshold at boost error 0, {rpm} RPM: {x}')
        print(f'  boost error 0: fires from [62E4] = {x:.4f} at {rpm:.0f} RPM')
    a0, f0 = q_fire(th, 0.0, 96.1898)
    ok(f0 and a0 == 251.75, f'Q3: boost error 96.19 at 0 RPM: {a0}')
    ok(q_fire(f2b(40.0), 1600.0, 0.0) == (249.78515625, False) and q_fire(f2b(40.0), 1610.0, 0.0)[1],
       'Q3: boost error 0: 1600 RPM never fires, 1610 does')
    print(f'  boost error 96.19 at 0 RPM: amount {a0} -> fires (R = 1.0 at 0 RPM on 20.19c);'
          ' boost error 0: 1600 RPM gives at most 249.79, 1610 RPM fires')


SECTIONS = [('T', section_T), ('A', section_A), ('B', section_B), ('C', section_C), ('D', section_D),
            ('E', section_E), ('F', section_F), ('G', section_G), ('G', section_G2), ('H', section_H),
            ('N', section_N), ('M', section_M), ('I', section_I), ('J', section_J), ('K', section_K), ('L', section_L),
            ('O', section_O), ('P', section_P), ('Q', section_Q), ('Z', section_Z)]


def main():
    want = set(sys.argv[1:])
    for name, fn in SECTIONS:
        if not want or name in want:
            fn()
            sys.stdout.flush()
    print(f'\nall assertions passed: {CHECKS[0]} checks')
    return 0


if __name__ == '__main__':
    sys.exit(main())
