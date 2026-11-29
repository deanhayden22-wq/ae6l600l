#!/usr/bin/env python3
"""emu_boost_control.py -- emulation evidence for disassembly/analysis/boost_control_trace.txt

    python3 scripts/trace/emu_boost_control.py          # prints tables, asserts, exits 0
    python3 scripts/trace/emu_boost_control.py B C      # only the named sections
    python3 scripts/trace/emu_boost_control.py G FULL   # G with the two 4,500-pass wind-down courses unseeded

Reference image: rom/AE5L600L 20g rev 20.19c.bin (md5 92cae8275cd4f9b473a3a9e36efe6449).
Stock rom/ae5l600l.bin and rom/AE5L600L 20g rev 20.19e.bin are read in sections P and Z (and the
ROM runs of P).  Deterministic (fixed seed).  About 4 minutes.

Repaired 2026-11-29 by the third, deciding decode (REVIEW HISTORY of the analysis file): section G now holds the
error from the FIRST pass after reset and asserts the pass numbers (I = 0 after pass 1, 5.0 first at pass 15), the
stock run that reaches the -90 floor, the 20.19c / 20.19e corner that reaches it, and the stock hold band of the
target gate; section C asserts the hold of latch byte [5D04] on byte [7BE0] alone and the seven lookups of a
pass; section H loops over the 195 records the table has and asserts that the four gate bytes do not latch.

Every function is run in scripts/sh2e_emu.py against a MODEL written from the byte reading in the
analysis file.  Per case the script compares, bit for bit, every RAM byte the function writes
outside its stack frame (values AND the exact set of addresses) and asserts that the function read
no RAM cell the case did not set (emu.uninit_reads empty), so the declared inputs are complete.

Sections
  T  records: data pointer -> definition name (scripts/defs.py), scalar definitions by address
  A  the small block functions: 0x013B88 (error), 0x013B00 (target atm factor), 0x013B1A (gear
     factor), 0x013936 / 0x013960 / 0x01398E (fine-correction scan), 0x0139B0 (IAM latch),
     0x0141D6 (cut latch [5D08])
  B  0x013B98 (153 instructions): P and I terms, both activation gates -- every threshold with its
     float32 neighbours, NaN, 5,000 random states; many-pass integrator courses
  C  0x013D58 (506 instructions, every one executed): 3,000 random states on the shipped image and
     2,000 on a copy with byte 0x0C0BAC = 1 and the ramp constants / zero tables made non-zero
     (the branches the shipped calibration never takes); the course of the latch byte [5D04]; the
     lookups of one pass counted at the entries of 0x0BE830 / 0x0BE8E4
  D  0x01383C (125 instructions, every one executed): the five modes, the 23-pass toggle, the call
     into 0x005C2E (fr4 = [5C98] / 100)
  E  0x005C2E and the compare-match handler 0x00EE5C against models; a duty sweep to the on / off
     intervals written to the compare register 0xFFFFF4E2
  F  0x03BD38 (67 instructions): model vs ROM, the hysteresis, the 63-pass count, byte [7CE8];
     0x03D2FC real: [7CE8] == 1 -> word [7D80] = 0xFFFF
  G  the eight functions in task order (0x013936 .. 0x01383C) run pass after pass on the ROM alone:
     integral wind-up to its ceiling from a zero-filled block (pass numbers asserted), where the
     wind-down rests and when it reaches the -90 floor (stock; a 20.19c / 20.19e corner), the reset
     by each gate, the target-boost activation gate and its hold band, the cap latch
  H  0x028210 run whole: which status bits set bytes [9707] [9718] [971A] [9721] (black-box scan
     over every (index, mask) of the 195 records of table 0x09A834), joined to the definition
     names; one emulator kept across calls: the four bytes do not latch
  K  the fault loop back into the duty: records 55 / 56 / 57, the monitors 0x08DA2C (and callees) and 0x08DBC0
     (record 57 from the boost-limit cut byte [7CE8]), the report pair 0x09ED90 / 0x09EDEC real, the enable writer
     0x09DEAC of byte [AD44], and the chain 0x03BD38 -> 0x08DBC0 -> 0x028210 -> the block in task order on the
     three images (this section was present but undocumented in the docstring and in the analysis file until the
     AUDIT of 2026-11-29)
  S  the getters: 0x05D54A (getter table 0x06423C index 0x30), 0x05D31E (index 0x0D)
  P  what the calibration does (ROM runs on stock / 20.19c / 20.19e); a STATIC map (table interpolation in
     double precision, not ROM lookups) of where the integral can sit on its -90 floor
  U  AUDIT (2026-11-29): the duty's diagnostic consumers 0x08DA92 / 0x08DADE / 0x08DB0C / 0x08DB4E against a model
     and the loop through 0x09ED90 / 0x028210 (real) to byte [971A]; the G2c start; the 5.0 .. 5.17 band below a
     duty of 5; runner modes 1 and 3 holding P and I; the fuel cut's saturation and a NaN [620C]
  Z  stock vs 20.19c vs 20.19e: bytes of every function used, every calibration value

Stubs: the critical-section pair 0x0BE81C / 0x0BE82C and 0x00317C / 0x003190 (they execute ldc sr,
on which the emulator raises; rtos_core / helpers contracts: SR mask only), 0x00E6E4 in section
E (sets / clears bits of one peripheral word; recorded), and in section U 0x09ED90 / 0x09EDEC (U1 only, to record
r4) and the task-activation service 0x002EDC (U2 / U3; it executes ldc sr).  Everything else runs real.

ROUNDING: the model computes each fadd / fsub / fmul / fdiv exactly and rounds TOWARD ZERO, fmac
fused, as the emulator does (corrections items 106 / 110).  The lookups, min / max / clamp /
hysteresis in the model are the ROM's own library routines run standalone (verified in batch 1).
No statement in the trace rests on the last bit of a float.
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
RNG = random.Random(20261129)
FULL = 'FULL' in sys.argv          # run the two 4,500-pass wind-down courses of G 2c unseeded (about 3 more minutes)
CHECKS = [0]
COVER = {}


def ok(cond, msg):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError(msg)


def u16(rom, a): return struct.unpack_from('>H', rom, a)[0]
def u32(rom, a): return struct.unpack_from('>I', rom, a)[0]
def romf(rom, a): return struct.unpack_from('>f', rom, a)[0]
def sx8(v): return E.sext(v & 0xFF, 8) & M32


def isnan_b(b):
    return (b & 0x7F800000) == 0x7F800000 and (b & 0x007FFFFF) != 0


class PEmu(E.Emu):
    """emulator with peripheral writes captured (0xFFFFE000 ..)."""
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


class LEmu(E.Emu):
    """emulator that records every entry into the two typed lookups, with the record address in r4."""
    def __init__(self, rom=ROM):
        super().__init__(rom)
        self.lookups = []

    def step(self):
        if self.pc in (0x0BE830, 0x0BE8E4):
            self.lookups.append((self.pc, self.R[4]))
        super().step()


def cover(e, name):
    COVER.setdefault(name, set()).update(e.executed)


# ------------------------------------------------------------------ float model primitives (bits in, bits out)
def arith(op, xb, yb):
    x, y = b2f(xb), b2f(yb)
    fn = {'+': lambda p, q: p + q, '-': lambda p, q: p - q, '*': lambda p, q: p * q,
          '/': lambda p, q: p / q}[op]
    if not (math.isfinite(x) and math.isfinite(y)) or (op == '/' and y == 0.0):
        try:
            return f2b(fn(x, y))
        except (OverflowError, ValueError, ZeroDivisionError):
            return f2b(math.nan)
    q = fn(Fraction(x), Fraction(y))
    return f2b(fn(x, y)) if q == 0 else E.rz_bits(q)


def fadd(p, q): return arith('+', p, q)
def fsub(p, q): return arith('-', p, q)
def fmul(p, q): return arith('*', p, q)
def fdiv(p, q): return arith('/', p, q)


def fmac(acc, a, b):
    """fmac FR0,FRm,FRn: FRn = FR0 * FRm + FRn, rounded once (the emulator's fused reading)."""
    x, y, z = b2f(a), b2f(b), b2f(acc)
    if not (math.isfinite(x) and math.isfinite(y) and math.isfinite(z)):
        try:
            return f2b(x * y + z)
        except (OverflowError, ValueError):
            return f2b(math.nan)
    q = Fraction(x) * Fraction(y) + Fraction(z)
    return f2b(x * y + z) if q == 0 else E.rz_bits(q)


def gt(a, b):
    """a > b on float32 bits; false when either is NaN (fcmp/gt FRm,FRn: T = FRn > FRm)."""
    return b2f(a) > b2f(b)


F = f2b
ZERO, ONE, HUNDRED = F(0.0), F(1.0), F(100.0)

# ------------------------------------------------------------------ ROM library routines as model primitives
_CACHE = {}
_ROMKEEP = {}


def _romkey(rom):
    """content key of an image.  AUDIT 2026-11-29: the cache used to be keyed by id(rom), and a temporary patched
    copy (alt_rom(), the a5 copy of section D, ...) freed and re-allocated at the same address then served the
    previous copy's cached lookups -- the full run failed in section D ("runner a5: write set ... [5CE4]") while
    "T A B C D" alone passed.  The image is now held (so its id cannot be reused) and keyed by its md5."""
    ent = _ROMKEEP.get(id(rom))
    if ent is None or ent[0] is not rom:
        ent = (rom, hashlib.md5(rom).digest())
        _ROMKEEP[id(rom)] = ent
    return ent[1]


def romcall(rom, fn, regs=None, fbits=None):
    key = (_romkey(rom), fn, tuple(sorted((regs or {}).items())), tuple(sorted((fbits or {}).items())))
    if key not in _CACHE:
        e = E.Emu(rom)
        for k, v in (fbits or {}).items():
            e.FR[k] = v
        e.call(fn, regs=regs or {})
        if len(_CACHE) > 400000:
            _CACHE.clear()
        _CACHE[key] = (e.R[0], e.FR[0])
    return _CACHE[key]


def lk(rec, xb, rom=ROM): return romcall(rom, 0x0BE830, {4: rec}, {4: xb})[1]
def lk2(rec, xb, yb, rom=ROM): return romcall(rom, 0x0BE8E4, {4: rec}, {4: xb, 5: yb})[1]
def fmax(a, b, rom=ROM): return romcall(rom, 0x0BE960, None, {4: a, 5: b})[1]
def fmin(a, b, rom=ROM): return romcall(rom, 0x0BE970, None, {4: a, 5: b})[1]
def clampf(x, lo, hi, rom=ROM): return romcall(rom, 0x0BE56C, None, {4: x, 5: lo, 6: hi})[1]
def outside(x, c, h, rom=ROM): return romcall(rom, 0x0BE608, None, {4: x, 5: c, 6: h})[0] & 0xFF
def hyst(prev, x, thr, band, rom=ROM): return romcall(rom, 0x0BE800, {4: prev}, {4: x, 5: thr, 6: band})[0] & M32
def satadd8(a, b): return min((a & 0xFF) + (b & 0xFF), 0xFF)
def satadd16(a, b): return min((a & 0xFFFF) + (b & 0xFFFF), 0xFFFF)
def f2u8(x, scale, off, rom=ROM): return romcall(rom, 0x0BE5A8, None, {4: x, 5: scale, 6: off})[0] & 0xFF


# ------------------------------------------------------------------ addresses (neutral handles)
RPM, RQTQ, ATM, MAP, IAT, ECT, LOAD, SPEED = (0xFFFF6624, 0xFFFF8558, 0xFFFF6898, 0xFFFF620C, 0xFFFF6364,
                                               0xFFFF6350, 0xFFFF63F8, 0xFFFF65FC)
DUTY, TESTD, ERR, TREL, TGT, PT, IT, OUT = (0xFFFF5C98, 0xFFFF5C9C, 0xFFFF5CA0, 0xFFFF5CA4, 0xFFFF5CA8,
                                            0xFFFF5CAC, 0xFFFF5CB0, 0xFFFF5CB4)
INITV, CAP, CAPP, MAXC, MAXV, CATM, CIAT, CIAT2, CECT = (0xFFFF5CB8, 0xFFFF5CBC, 0xFFFF5CC0, 0xFFFF5CC4,
                                                         0xFFFF5CC8, 0xFFFF5CCC, 0xFFFF5CD0, 0xFFFF5CD4,
                                                         0xFFFF5CD8)
SUM, ALT, ALTV = 0xFFFF5CDC, 0xFFFF5CE0, 0xFFFF5CE4
TRAW, TECT, TATM, TGEAR, TIAT, GRAMP = (0xFFFF5CE8, 0xFFFF5CEC, 0xFFFF5CF0, 0xFFFF5CF4, 0xFFFF5CF8,
                                        0xFFFF5CFC)
B_TEST, B_IDX, B_CNT, B_TTEST, B_CAPL, B_FINE, B_IAML, B_DIS, B_CUTD, B_ALTL = (
    0xFFFF5D00, 0xFFFF5D01, 0xFFFF5D02, 0xFFFF5D03, 0xFFFF5D04, 0xFFFF5D05, 0xFFFF5D06, 0xFFFF5D07,
    0xFFFF5D08, 0xFFFF5D09)
INEG, IPOS, W_TOG, B_P79C8, B_TOGF, B_TOGS, B_G1, B_G2 = (0xFFFF5D0C, 0xFFFF5D10, 0xFFFF5D14, 0xFFFF5D16,
                                                          0xFFFF5D17, 0xFFFF5D18, 0xFFFF5D19, 0xFFFF5D1A)
B_85D7, B_65F6, B_9718, B_971A, B_9707, B_9721, B_9713 = (0xFFFF85D7, 0xFFFF65F6, 0xFFFF9718, 0xFFFF971A,
                                                          0xFFFF9707, 0xFFFF9721, 0xFFFF9713)
B_65C5, B_79C8, B_79C7, B_7BE0, B_7BE1, B_5E94 = (0xFFFF65C5, 0xFFFF79C8, 0xFFFF79C7, 0xFFFF7BE0,
                                                  0xFFFF7BE1, 0xFFFF5E94)
B_36F4, B_96A8, B_96A9, B_8F1E, B_726E, B_7C68 = (0xFFFF36F4, 0xFFFF96A8, 0xFFFF96A9, 0xFFFF8F1E,
                                                  0xFFFF726E, 0xFFFF7C68)
B_6810, B_61F4, IAM, B_3244, FLK = 0xFFFF6810, 0xFFFF61F4, 0xFFFF3234, 0xFFFF3244, 0xFFFF3248
Q4138, W4404, W4406, W4408, W440A, B440C, B440D, B440E, B440F = (0xFFFF4138, 0xFFFF4404, 0xFFFF4406,
                                                                 0xFFFF4408, 0xFFFF440A, 0xFFFF440C,
                                                                 0xFFFF440D, 0xFFFF440E, 0xFFFF440F)
CUT, CUTCNT, CUTLIM, CUTST = 0xFFFF7CE8, 0xFFFF7CE9, 0xFFFF7CEC, 0xFFFF7CF0

# records (table descriptors) and the definition that names each DATA pointer (None = no definition)
RECS = {
    0x0AA9D4: (0x0C1150, 'Initial Wastegate Duty_'),
    0x0AA9B8: (0x0C0F58, 'Max Wastegate Duty_'),
    0x0AA980: (0x0C0E7C, 'Initial/Max Wastegate Duty Compensation (Atm. Pressure)'),
    0x0AA888: (0x0C0C94, 'Initial/Max Wastegate Duty Compensation (IAT)'),
    0x0AA89C: (0x0C0CA4, None),
    0x0AA8B0: (0x0C0CB4, 'Initial/Max Wastegate Duty Compensation (ECT)'),
    0x0AA950: (0x0C0DC0, None), 0x0AA95C: (0x0C0DE8, None), 0x0AA968: (0x0C0E10, None),
    0x0AA914: (0x0C0D28, 'Turbo Dynamics Proportional'),
    0x0AA8C4: (0x0C0CC4, 'TD Proportional Compensation (IAT)'),
    0x0AA928: (0x0C0D60, 'Turbo Dynamics Integral Negative'),
    0x0AA8D8: (0x0C0CD4, 'TD Integral Negative Compensation (IAT)'),
    0x0AA93C: (0x0C0D98, 'Turbo Dynamics Integral Positive'),
    0x0AA8EC: (0x0C0CE4, 'TD Integral Positive Compensation (IAT)'),
    0x0AA99C: (0x0C0EC4, 'Target Boost Compensation (Atm. Pressure)_'),
    0x0ADA24: (0x0D2560, 'Boost Limit (Fuel Cut)_'),
    0x0AA9F0: (0x0C1340, 'Target Boost_'),
    0x0AA900: (0x0C0CF4, 'Target Boost Compensation (ECT)'),
    0x0AA974: (0x0C0E3C, 'Target Boost Compensation (IAT)_'),
}
# scalar calibration: address -> (kind, definition name or None)
SCAL = {
    0x0C0BAC: ('u8', None), 0x0C0BAD: ('u8', 'Boost Control Disable Delay (Fine Correction)'),
    0x0C0BB0: ('f32', None), 0x0C0BB4: ('f32', None), 0x0C0BB8: ('f32', None), 0x0C0BBC: ('f32', None),
    0x0C0BC0: ('f32', None), 0x0C0BC4: ('f32', None),
    0x0C0BC8: ('f32', 'Boost disable during fuel cut-Boost(psi) threshold'),
    0x0C0BCC: ('f32', 'Boost disable during fuel cut-Load threshold'),
    0x0C0BD0: ('f32', 'Boost disable during fuel cut-RPM threshold'),
    0x0C0BD4: ('f32', 'TD Activation Thresholds (Target Boost)_'), 0x0C0BD8: ('f32', '(second cell of 0x0C0BD4)'),
    0x0C0BDC: ('f32', 'TD Integral Negative Activation (Boost Error)'),
    0x0C0BE0: ('f32', 'TD Integral Positive Activation (Boost Error)'),
    0x0C0BE4: ('f32', 'TD Integral Negative Activation (Wastegate Duty)'),
    0x0C0BE8: ('f32', 'TD Activation Thresholds (RPM)'), 0x0C0BEC: ('f32', '(second cell of 0x0C0BE8)'),
    0x0C0BF0: ('f32', 'TD Integral Cumulative Range (WGDC Correction)'),
    0x0C0BF4: ('f32', '(second cell of 0x0C0BF0)'),
    0x0C0BF8: ('f32', 'Boost Control Disable (Fine Correction)'),
    0x0C0BFC: ('f32', 'Boost Control Disable (IAM)'), 0x0C0C00: ('f32', '(second cell of 0x0C0BFC)'),
    0x0C0C04: ('f32', None),
    0x0C0C08: ('f32', 'Target Boost Compensation (1st Gear) Speed Disable'),
    0x0C0C0C: ('f32', 'Target Boost Compensation (1st Gear)'), 0x0C0C10: ('f32', None),
    0x014004: ('f32', 'Max Wastegate Duty Limit Post-Compensation'),
    0x0C009E: ('u16', 'Wastegate Duty Cycle Frequency'),
    0x0CC534: ('f32', None), 0x0CBC0D: ('u8', None),
}


def cf(a, rom=ROM): return u32(rom, a)          # calibration float as bits


def expand(W):
    out = {}
    for a, (n, v) in W.items():
        for i in range(n):
            out[a + i] = (v >> (8 * (n - 1 - i))) & 0xFF
    return out


class St:
    """a set of RAM inputs: addr -> (size, value).  The model may read only what is set."""
    def __init__(self):
        self.c = {}

    def f(self, a, bits=None):
        if bits is not None:
            self.c[a] = (4, bits & M32)
            return self
        n, v = self.c[a]
        assert n == 4
        return v

    def b(self, a, v=None):
        if v is not None:
            self.c[a] = (1, v & 0xFF)
            return self
        n, x = self.c[a]
        assert n == 1
        return x

    def w(self, a, v=None):
        if v is not None:
            self.c[a] = (2, v & 0xFFFF)
            return self
        n, x = self.c[a]
        assert n == 2
        return x

    def load(self, e):
        for a, (n, v) in self.c.items():
            {1: e.ram_u8, 2: e.ram_u16, 4: e.ram_u32}[n](a, v)

    def apply(self, W):
        for a, (n, v) in W.items():
            self.c[a] = (n, v)


def stub_sr(e):
    def enter(em):
        em.write(em.R[4], 4, 0x000000A0)
    e.stub(0x0BE81C, fn=enter)
    e.stub(0x0BE82C)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190)


def run_cmp(tag, entry, st, W, rom=ROM, name=None, stop_at=(), fregs=None, pre=None, cls=E.Emu):
    """run `entry` on a fresh emulator loaded with st; compare its write set with the model's W."""
    e = cls(rom)
    stub_sr(e)
    if pre:
        pre(e)
    st.load(e)
    r = e.call(entry, stop_at=stop_at, fregs=fregs)
    cover(e, name or entry)
    want = expand(W)
    got = dict(e.writes)
    if got != want:
        diff = sorted(set(got) ^ set(want))
        bad = sorted(a for a in set(got) & set(want) if got[a] != want[a])
        raise AssertionError(f'{tag}: write set differs: only-one-side {[hex(a) for a in diff][:12]} '
                             f'value {[(hex(a), got[a], want[a]) for a in bad][:12]}')
    CHECKS[0] += 1
    ok(not e.uninit_reads, f'{tag}: read of unset RAM {[hex(a) for a in sorted(e.uninit_reads)][:8]}')
    return e, r


SPECIALS = [F(0.0), 0x80000000, F(1.0), F(-1.0), F(100.0), F(1e30), F(-1e30), 0x7FC00000, F(5.0), F(80.0)]


def rf(lo, hi, special=0.04):
    if RNG.random() < special:
        return RNG.choice(SPECIALS)
    return F(RNG.uniform(lo, hi))


def rb(vals=(0, 1), wild=0.08):
    if RNG.random() < wild:
        return RNG.choice([2, 4, 90, 0x7F, 0x80, 0xFF, RNG.randrange(256)])
    return RNG.choice(vals)


def near(bits):
    """a float32 and its two neighbours."""
    if bits & 0x7FFFFFFF == 0:
        return [0x80000001, 0x80000000, 0x00000000, 0x00000001]
    return [bits - 1, bits, bits + 1]


# ====================================================================== T  tables and scalars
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
    for rec, (dp, name) in sorted(RECS.items()):
        two = T.is_2d(ROM, rec)
        got_dp = u32(ROM, rec + (12 if two else 8))
        ok(got_dp == dp, f'{rec:06X} data pointer {got_dp:06X}')
        hit = [t.name for t in d.at(dp)]
        if name is None:
            ok(not hit, f'{dp:06X} unexpectedly defined: {hit}')
        else:
            ok(name in hit, f'{dp:06X} definition name {name} not in {hit}')
        tb = T.read_table(ROM, rec)
        if two:
            ax4, ax8 = u32(ROM, rec + 4), u32(ROM, rec + 8)
            print(f'   0x{rec:06X} 2-D {tb["type_name"]:7s} +4 axis 0x{ax4:06X} x{ROM[rec + 1]:2d}  +8 axis 0x{ax8:06X} '
                  f'x{ROM[rec + 3]:2d}  data 0x{dp:06X}  {name or "(no definition)"}')
            # corner + centre check of the 2-D lookup against the table cells
            a4, a8, v = tb['axes']['y'], tb['axes']['x'], tb['values']
            for i8 in (0, len(a8) - 1):
                for i4 in (0, len(a4) - 1):
                    got = b2f(lk2(rec, F(a4[i4]), F(a8[i8])))
                    ok(abs(got - v[i8][i4]) < 1e-3 * max(1.0, abs(v[i8][i4])), f'{rec:06X} corner {i4},{i8}')
            ok(b2f(lk2(rec, F(-1e9), F(-1e9))) == b2f(lk2(rec, F(a4[0]), F(a8[0]))), f'{rec:06X} clamps low')
            ok(b2f(lk2(rec, F(1e9), F(1e9))) == b2f(lk2(rec, F(a4[-1]), F(a8[-1]))), f'{rec:06X} clamps high')
        else:
            ax = u32(ROM, rec + 4)
            print(f'   0x{rec:06X} 1-D {tb["type_name"]:7s} axis 0x{ax:06X} x{u16(ROM, rec):2d}  data 0x{dp:06X}  '
                  f'{name or "(no definition)"}')
            a, v = tb['axes']['x'], tb['values']
            for x in [a[0] - 5, a[0], (a[0] + a[1]) / 2, a[len(a) // 2], a[-1], a[-1] + 5]:
                got = b2f(lk(rec, F(x)))
                want = interp(a, v, b2f(F(x)))
                ok(abs(got - want) < 2e-3 * max(1.0, abs(want)), f'{rec:06X} at {x}: {got} vs {want}')
    print('   scalars (definition by address; None = no definition)')
    for a, (kind, name) in sorted(SCAL.items()):
        hit = [t.name for t in d.at(a)]
        if name is None or name.startswith('('):
            ok(not hit, f'{a:06X} unexpectedly defined {hit}')
        else:
            ok(name in hit, f'{a:06X}: {name} not in {hit}')
        v = {'u8': ROM[a], 'u16': u16(ROM, a), 'f32': romf(ROM, a)}[kind]
        print(f'   0x{a:06X} {kind:3s} = {v!r:22}  {name or "(no definition)"}')
    # the axis names the block's inputs are fed to (definition axis at the +4 / +8 pointer)
    t = d.get('Initial Wastegate Duty_')
    ok([(ax.name, ax.address) for ax in t.axes] == [('Requested Torque', 0x0C10E0), ('Engine Speed', 0x0C111C)],
       'Initial Wastegate Duty_ axes')
    ok(u32(ROM, 0x0AA9D4 + 4) == 0x0C10E0 and u32(ROM, 0x0AA9D4 + 8) == 0x0C111C, 'AA9D4 axis pointers')
    t = d.get('Turbo Dynamics Proportional')
    ok([(ax.name, ax.address) for ax in t.axes] == [('Boost Error', 0x0C0D04)], 'TD P axis')
    t = d.get('Boost Limit (Fuel Cut)_')
    ok([(ax.name, ax.address) for ax in t.axes] == [('Atmospheric Pressure', 0x0D2530), ('Engine Speed', 0x0D2548)],
       'Boost limit axes')
    ok(u32(ROM, 0x0ADA24 + 4) == 0x0D2530 and u32(ROM, 0x0ADA24 + 8) == 0x0D2548, 'ADA24 axis pointers')
    print('   axis names: [8558] -> "Requested Torque", [6624] -> "Engine Speed", [5CA0] -> "Boost Error", '
          '[6898] -> "Atmospheric Pressure", [6364] -> "Intake Temperature", [6350] -> "Coolant Temperature"')


# ====================================================================== A  small functions
def m_err(s):
    return {ERR: (4, fsub(s.f(TGT), s.f(MAP)))}


def m_tatm(s, rom=ROM):
    return {TATM: (4, lk2(0x0AA99C, s.f(ATM), s.f(RPM), rom))}


def m_gear(s, rom=ROM):
    ramp, speed = s.f(GRAMP), s.f(SPEED)
    l0 = 1 if s.b(B_61F4) & 0x80 else 0
    if s.b(B_6810) == 1 and not gt(speed, cf(0x0C0C08, rom)):
        new = fmax(fsub(ramp, cf(0x0C0C10, rom)), cf(0x0C0C0C, rom), rom)
    else:
        new = fmin(fadd(ramp, cf(0x0C0C10, rom)), ONE, rom)
    return {GRAMP: (4, new), TGEAR: (4, ONE if l0 == 1 else new)}


def m_fine1(s, rom=ROM):
    idx = s.b(B_IDX)
    k = 34 if idx >= 35 else idx
    v = s.f(FLK + 8 * k)
    if gt(cf(0x0C0BF8, rom), v):
        return {B_CNT: (1, satadd8(s.b(B_CNT), 1))}
    return {}


def m_fine2(s, rom=ROM):
    if sx8(s.b(B_CNT)) >= sx8(rom[0x0C0BAD]):
        return {B_FINE: (1, 1), B_IDX: (1, 0), B_CNT: (1, 0)}
    return {B_IDX: (1, satadd8(s.b(B_IDX), 1))}


def m_fine3(s):
    if sx8(s.b(B_IDX)) >= 35 or (s.b(B_3244) & 1) == 0:
        return {B_FINE: (1, 0), B_IDX: (1, 0), B_CNT: (1, 0)}
    return {}


def m_iam(s, rom=ROM):
    iam = s.f(IAM)
    if gt(cf(0x0C0BFC, rom), iam) and s.b(B_FINE) == 1:
        return {B_DIS: (1, 1), B_IAML: (1, 1)}
    if s.b(B_IAML) == 0:
        return {B_DIS: (1, 0)}
    if gt(cf(0x0C0C00, rom), iam):
        return {B_DIS: (1, 1)}
    return {B_DIS: (1, 0), B_IAML: (1, 0)}


def m_cutd(s, rom=ROM):
    r0 = 1 if s.b(B_7C68) == 1 else 0
    if gt(cf(0x0C0BC8, rom), s.f(MAP)):
        return {B_CUTD: (1, 0)}
    if gt(cf(0x0C0BCC, rom), s.f(LOAD)):
        return {}
    if gt(cf(0x0C0BD0, rom), s.f(RPM)):
        return {}
    if r0 == 1:
        return {B_CUTD: (1, 1)}
    return {}


def section_A():
    n = 0
    # 0x013B88
    for _ in range(400):
        s = St().f(TGT, rf(0, 2500)).f(MAP, rf(0, 2500))
        run_cmp('013B88', 0x013B88, s, m_err(s)); n += 1
    s = St().f(TGT, F(1794.0)).f(MAP, F(1700.0))
    e, _ = run_cmp('013B88', 0x013B88, s, m_err(s))
    ok(e.read_f32(ERR) == 94.0, '[5CA0] = [5CA8] - [620C]')
    # 0x013B00
    for _ in range(300):
        s = St().f(ATM, rf(300, 900)).f(RPM, rf(0, 8000))
        run_cmp('013B00', 0x013B00, s, m_tatm(s)); n += 1
    # 0x013B1A, shipped and a copy with a live 1st-gear factor (0.8, step 0.05, speed limit 30)
    alt = bytearray(ROM)
    struct.pack_into('>fff', alt, 0x0C0C08, 30.0, 0.8, 0.05)
    alt = bytes(alt)
    for rom in (ROM, alt):
        for _ in range(500):
            s = St().f(GRAMP, rf(0, 1.2)).f(SPEED, rf(0, 60)).b(B_6810, rb((0, 1, 2, 3))).b(B_61F4, rb((0, 0x80)))
            run_cmp('013B1A', 0x013B1A, s, m_gear(s, rom), rom=rom); n += 1
    # shipped: factor stays 1.0 from 1.0 whatever the gear byte
    for g in range(7):
        for sp in (0.0, 1.0, 50.0):
            s = St().f(GRAMP, ONE).f(SPEED, F(sp)).b(B_6810, g).b(B_61F4, 0)
            e, _ = run_cmp('013B1A', 0x013B1A, s, m_gear(s))
            ok(e.read_f32(TGEAR) == 1.0 and e.read_f32(GRAMP) == 1.0, 'gear factor 1.0 on the shipped image')
    # from the reset value 0.0 it is 1.0 after one call (step 0x0C0C10 = 1.0), also in "first gear" at rest
    for g, sp in ((1, 0.0), (0, 0.0), (1, 20.0)):
        s = St().f(GRAMP, ZERO).f(SPEED, F(sp)).b(B_6810, g).b(B_61F4, 0)
        e, _ = run_cmp('013B1A', 0x013B1A, s, m_gear(s))
        ok(e.read_f32(TGEAR) == 1.0, 'gear factor after reset')
    # copy: byte [6810] == 1 and speed <= 30 ramps down to 0.8, anything else ramps up to 1.0
    s = St().f(GRAMP, ONE).f(SPEED, F(10.0)).b(B_6810, 1).b(B_61F4, 0)
    seq = []
    for k in range(6):
        W = m_gear(s, alt)
        run_cmp('013B1A seq', 0x013B1A, s, W, rom=alt)
        s.apply(W); seq.append(round(b2f(s.f(TGEAR)), 4))
    ok(seq == [0.95, 0.9, 0.85, 0.8, 0.8, 0.8], f'gear ramp {seq}')
    s.b(B_61F4, 0x80)
    W = m_gear(s, alt); run_cmp('013B1A', 0x013B1A, s, W, rom=alt)
    ok(W[TGEAR][1] == ONE and b2f(W[GRAMP][1]) < 0.81, 'bit 7 of [61F4] forces the factor to 1.0')
    # fine-correction scan
    for _ in range(600):
        s = St().b(B_IDX, RNG.choice([0, 1, 17, 33, 34, 35, 36, 200, 255, RNG.randrange(256)]))
        s.b(B_CNT, RNG.choice([0, 1, 2, 3, 254, 255, RNG.randrange(256)]))
        k = 34 if s.b(B_IDX) >= 35 else s.b(B_IDX)
        s.f(FLK + 8 * k, RNG.choice(near(cf(0x0C0BF8)) + [F(0.0), F(-1.0), F(-3.0), F(-8.0), 0x7FC00000]))
        run_cmp('013936', 0x013936, s, m_fine1(s)); n += 1
        s2 = St().b(B_IDX, s.b(B_IDX)).b(B_CNT, s.b(B_CNT))
        run_cmp('013960', 0x013960, s2, m_fine2(s2)); n += 1
        s3 = St().b(B_IDX, s.b(B_IDX)).b(B_3244, RNG.randrange(256))
        run_cmp('01398E', 0x01398E, s3, m_fine3(s3)); n += 1
    # whole scan on the ROM: k cells below the threshold -> flag when k >= 2 (byte 0x0C0BAD)
    def scan(cells_below, bit0=1, passes=80):
        e = E.Emu(ROM)
        for k in range(35):
            e.ram_f32(FLK + 8 * k, -3.0 if k in cells_below else 0.0)
        for a in (B_IDX, B_CNT, B_FINE):
            e.ram_u8(a, 0)
        e.ram_u8(B_3244, 0x0A | bit0)
        hist = []
        for _ in range(passes):
            for fn in (0x013936, 0x013960, 0x01398E):
                e.steps = 0
                e.call(fn)
            hist.append(e.read_u8(B_FINE))
        return hist
    h0 = scan(set())
    h1 = scan({7})
    h2 = scan({3, 20})
    h3 = scan({0, 1})
    hb = scan({0, 1}, bit0=0)
    ok(max(h0) == 0 and max(h1) == 0, 'fewer than 2 cells below the threshold: flag stays 0')
    ok(h2.index(1) == 20 and min(h2[20:]) == 1, f'2 cells (3, 20): flag from pass 21 on, never dropped: {h2[:30]}')
    ok(h3.index(1) == 1 and min(h3[1:]) == 1, 'cells 0, 1: flag from pass 2')
    ok(max(hb) == 0, 'bit 0 of [3244] clear: flag held 0')
    print(f'A  small functions: {n} model-vs-ROM cases (0x013B88, 0x013B00, 0x013B1A, 0x013936, 0x013960, '
          f'0x01398E); fine-correction scan: flag [5D05] = 1 from the pass at which the 2nd cell below '
          f'{romf(ROM, 0x0C0BF8)} is met (cells 3 and 20: pass 21), held while each 35-cell scan finds 2 again')
    # 0x0139B0
    m = 0
    for _ in range(800):
        s = St().f(IAM, RNG.choice(near(cf(0x0C0BFC)) + near(cf(0x0C0C00)) + [F(0.0), F(1.0), F(0.3), F(0.6),
                                                                              0x7FC00000]))
        s.b(B_FINE, rb()).b(B_IAML, rb())
        run_cmp('0139B0', 0x0139B0, s, m_iam(s)); m += 1
    # course: IAM 1.0 -> 0.4 with the fine flag -> set; held up to 0.65; released at 0.65
    s = St().f(IAM, ONE).b(B_FINE, 0).b(B_IAML, 0).b(B_DIS, 0)
    course = []
    for iam, fine in ((1.0, 0), (0.4, 0), (0.4, 1), (0.55, 0), (0.6499, 0), (0.65, 0), (0.6, 0), (0.4, 0)):
        s.f(IAM, F(iam)).b(B_FINE, fine)
        W = m_iam(s)
        s2 = St(); s2.c = {k: v for k, v in s.c.items() if k != B_DIS}
        run_cmp('0139B0 course', 0x0139B0, s2, W)
        s.apply(W); course.append(s.b(B_DIS))
    ok(course == [0, 0, 1, 1, 1, 0, 0, 0], f'IAM latch course {course}')
    print(f'   0x0139B0: {m} cases; byte [5D07] sets only with [3234] < {romf(ROM, 0x0C0BFC)} AND [5D05] == 1, then '
          f'holds while [3234] < {romf(ROM, 0x0C0C00):.2f}: course {course}')
    # 0x0141D6
    m = 0
    alt = bytearray(ROM)
    struct.pack_into('>f', alt, 0x0C0BD0, 3000.0)
    alt = bytes(alt)
    for rom in (ROM, alt):
        for _ in range(500):
            s = St().f(MAP, RNG.choice(near(cf(0x0C0BC8)) + [rf(0, 2500)]))
            s.f(LOAD, RNG.choice(near(cf(0x0C0BCC)) + [rf(0, 4)])).f(RPM, RNG.choice(near(cf(0x0C0BD0, rom)) + [rf(0, 9000)]))
            s.b(B_7C68, rb())
            W = m_cutd(s, rom)
            run_cmp('0141D6', 0x0141D6, s, W, rom=rom); m += 1
    # shipped: the set branch needs [6624] >= 12800
    sets = 0
    for _ in range(600):
        s = St().f(MAP, rf(0, 2500, 0)).f(LOAD, rf(0, 4, 0)).f(RPM, rf(0, 9000, 0)).b(B_7C68, 1)
        if m_cutd(s).get(B_CUTD) == (1, 1):
            sets += 1
    ok(sets == 0, 'shipped 0x0C0BD0 = 12800: byte [5D08] is never set below 12800 rpm')
    s = St().f(MAP, F(1300.0)).f(LOAD, F(2.0)).f(RPM, F(12800.0)).b(B_7C68, 1)
    ok(m_cutd(s) == {B_CUTD: (1, 1)}, 'set at 12800')
    print(f'   0x0141D6: {m} cases; [5D08] := 0 when [620C] < {romf(ROM, 0x0C0BC8)}; := 1 only with [620C] >= that, '
          f'[63F8] >= {romf(ROM, 0x0C0BCC):.2f}, [6624] >= {romf(ROM, 0x0C0BD0)} and byte [7C68] == 1 -- never below '
          f'12800 rpm (600 random states)')


# ====================================================================== B  0x013B98
def m_td(s, rom=ROM):
    W = {}
    err, tr, iat, rpm, acc = s.f(ERR), s.f(TREL), s.f(IAT), s.f(RPM), s.f(IT)
    g1, g2 = s.b(B_G1), s.b(B_G2)
    if gt(cf(0x0C0BD4, rom), tr):
        g1 = 1; W[B_G1] = (1, 1)
    elif not gt(cf(0x0C0BD8, rom), tr):
        g1 = 0; W[B_G1] = (1, 0)
    if gt(cf(0x0C0BE8, rom), rpm):
        g2 = 1; W[B_G2] = (1, 1)
    elif not gt(cf(0x0C0BEC, rom), rpm):
        g2 = 0; W[B_G2] = (1, 0)
    if g1 == 1 or g2 == 1:
        W[PT] = (4, ZERO); W[IT] = (4, ZERO)
        return W
    W[PT] = (4, fmul(lk(0x0AA914, err, rom), lk(0x0AA8C4, iat, rom)))
    duty = s.f(DUTY)
    if gt(cf(0x0C0BDC, rom), err) and not gt(cf(0x0C0BE4, rom), duty):
        step = fmul(lk(0x0AA928, err, rom), lk(0x0AA8D8, iat, rom))
        W[INEG] = (4, step)
        W[IT] = (4, fmax(fadd(acc, step), cf(0x0C0BF0, rom), rom))
    elif not gt(cf(0x0C0BE0, rom), err) and gt(s.f(MAXC), duty):
        step = fmul(lk(0x0AA93C, err, rom), lk(0x0AA8EC, iat, rom))
        W[IPOS] = (4, step)
        W[IT] = (4, fmin(fadd(acc, step), cf(0x0C0BF4, rom), rom))
    return W


def td_state(**kw):
    s = St()
    s.f(ERR, kw.get('err', F(0.0))).f(TREL, kw.get('tr', F(800.0))).f(IAT, kw.get('iat', F(30.0)))
    s.f(RPM, kw.get('rpm', F(4000.0))).f(IT, kw.get('acc', F(0.0))).f(DUTY, kw.get('duty', F(50.0)))
    s.f(MAXC, kw.get('maxc', F(80.0))).b(B_G1, kw.get('g1', 0)).b(B_G2, kw.get('g2', 0))
    return s


def section_B():
    n = 0
    thr = {a: cf(a) for a in (0x0C0BD4, 0x0C0BD8, 0x0C0BDC, 0x0C0BE0, 0x0C0BE4, 0x0C0BE8, 0x0C0BEC)}
    # every threshold with its neighbours, both old gate values
    for g1 in (0, 1):
        for g2 in (0, 1):
            for tr in near(thr[0x0C0BD4]) + near(thr[0x0C0BD8]) + [0x7FC00000]:
                s = td_state(tr=tr, g1=g1, g2=g2); run_cmp('TD tr', 0x013B98, s, m_td(s), name=0x013B98); n += 1
            for rpm in near(thr[0x0C0BE8]) + near(thr[0x0C0BEC]) + [0x7FC00000]:
                s = td_state(rpm=rpm, g1=g1, g2=g2); run_cmp('TD rpm', 0x013B98, s, m_td(s), name=0x013B98); n += 1
    for err in near(thr[0x0C0BDC]) + near(thr[0x0C0BE0]) + [0x7FC00000, F(-300.0), F(500.0), F(4.0), F(0.0)]:
        for duty in near(thr[0x0C0BE4]) + near(F(80.0)) + [F(50.0), 0x7FC00000]:
            for acc in (F(0.0), F(4.99), F(5.0), F(-89.99), F(-90.0), F(20.0)):
                s = td_state(err=err, duty=duty, acc=acc); run_cmp('TD err', 0x013B98, s, m_td(s), name=0x013B98)
                n += 1
    for _ in range(5000):
        s = td_state(err=rf(-400, 500), tr=rf(-400, 1400), iat=rf(-50, 120), rpm=rf(0, 8000), acc=rf(-95, 20),
                     duty=rf(0, 100), maxc=rf(0, 100), g1=rb(), g2=rb())
        run_cmp('TD rnd', 0x013B98, s, m_td(s), name=0x013B98); n += 1
    fn_cov('0x013B98', 0x013B98, 0x013CCA)
    print(f'B  0x013B98: {n} cases model == ROM (exact write set and values), every instruction executed')

    # gate behaviour in numbers
    def gates(tr, rpm, g1, g2):
        s = td_state(tr=F(tr), rpm=F(rpm), g1=g1, g2=g2, err=F(60.0))
        W = m_td(s); run_cmp('TD gate', 0x013B98, s, W)
        s.apply(W)
        return s.b(B_G1), s.b(B_G2), b2f(s.f(PT))
    lo, hi = romf(ROM, 0x0C0BD4), romf(ROM, 0x0C0BD8)
    ok(gates(lo - 0.01, 4000, 0, 0)[0] == 1 and gates(lo, 4000, 0, 0)[0] == 0, 'target gate closes below 0x0C0BD4')
    ok(gates(hi - 0.01, 4000, 1, 0)[0] == 1 and gates(hi, 4000, 1, 0)[0] == 0, 'target gate opens at 0x0C0BD8')
    ok(gates(hi - 0.01, 4000, 0, 0)[0] == 0, 'between the two the gate byte is kept (0 after reset = open)')
    ok(gates(800, 1899.9, 0, 0)[1] == 1 and gates(800, 1900, 0, 0)[1] == 0 and gates(800, 1999.9, 1, 1)[1] == 1
       and gates(800, 2000, 0, 1)[1] == 0, 'engine-speed gate 1900 / 2000')
    ok(gates(lo - 1, 4000, 0, 0)[2] == 0.0 and gates(800, 1500, 0, 0)[2] == 0.0, 'either gate: P = 0')
    p = gates(800, 4000, 0, 0)[2]
    print(f'   gates: byte [5D19] := 1 when [5CA4] < {lo:.3f}, := 0 when [5CA4] >= {hi:.3f}, kept between; byte [5D1A] '
          f':= 1 when [6624] < 1900, := 0 when >= 2000; either == 1 -> [5CAC] = [5CB0] = 0.  Open, err 60, 30 C: P = {p:.4f}')

    # the P table and the two I branches, in numbers (30 deg: IAT factor 1.015625)
    rows = []
    for err in (-200.0, -103.43, -51.8945, -10.0, 0.0, 4.9, 5.0, 5.1, 5.18, 30.0, 104.644, 205.0, 206.0, 206.86, 300.0, 413.72, 600.0):
        s = td_state(err=F(err), acc=F(1.0), duty=F(50.0))
        W = m_td(s); run_cmp('TD num', 0x013B98, s, W)
        rows.append((err, b2f(W[PT][1]), b2f(W[IT][1]) - 1.0 if IT in W else None,
                     'neg' if INEG in W else ('pos' if IPOS in W else '-')))
    print('   err [5CA0]    P [5CAC]   I step   branch     (20.19c, [6364] = 30, duty 50, limit 80, I = 1.0 before)')
    for err, p, di, br in rows:
        print(f'   {err:9.3f}  {p:9.4f}  {"" if di is None else format(di, "8.4f"):>8}   {br}')
    d = {r[0]: r for r in rows}
    ok(d[4.9][3] == 'neg' and d[5.0][3] == 'neg' and d[5.1][3] == 'neg' and d[5.18][3] == 'pos',
       '20.19c: the negative branch is taken up to err < 5.1715 (0x0C0BDC), the positive one from there')
    ok(d[0.0][2] < 0 and d[5.1][2] < 0, 'err 0 .. 5.17 still integrates DOWN (last cell of the negative table)')
    ok(abs(d[206.86][2]) < 1e-6 and abs(d[300.0][2]) < 1e-6 and d[205.0][2] > 0.9, 'positive table: 0 from err 206.86 up')
    # stock for contrast: dead band 0 <= err < 5
    rs = {}
    for err in (-10.0, -0.1, 0.0, 2.0, 4.9, 5.0, 40.0, 300.0):
        s = td_state(err=F(err), acc=F(1.0), duty=F(50.0), tr=F(800.0))
        W = m_td(s, ROM_STOCK); run_cmp('TD stock', 0x013B98, s, W, rom=ROM_STOCK)
        rs[err] = (b2f(W[IT][1]) - 1.0 if IT in W else None, 'neg' if INEG in W else ('pos' if IPOS in W else '-'))
    ok(rs[-0.1][1] == 'neg' and rs[0.0][1] == '-' and rs[4.9][1] == '-' and rs[5.0][1] == 'pos' and rs[300.0][0] > 2.4,
       f'stock branches {rs}')
    print(f'   stock: err < 0 negative; 0 <= err < 5 NO integration; err >= 5 positive (step at 300: {rs[300.0][0]:.3f})')

    # integrator courses (model == ROM at every pass)
    def course(err, duty, maxc, acc0, passes, rom=ROM):
        s = td_state(err=F(err), duty=F(duty), maxc=F(maxc), acc=F(acc0))
        out = []
        for _ in range(passes):
            W = m_td(s, rom); run_cmp('TD course', 0x013B98, s, W, rom=rom)
            s.apply(W); out.append(b2f(s.f(IT)))
        return out
    up = course(100.0, 50.0, 80.0, 0.0, 40)
    ok(up[-1] == 5.0 and max(up) == 5.0, 'I ceiling 5.0 (0x0C0BF4)')
    first5 = next(i for i, v in enumerate(up) if v == 5.0) + 1
    frozen = course(100.0, 80.0, 80.0, 2.0, 5)
    ok(frozen == [2.0] * 5, 'I+ frozen when duty is not below the limit [5CC4]')
    dn = course(-120.0, 50.0, 80.0, 5.0, 400)
    ok(dn[-1] == -90.0, 'I floor -90 (0x0C0BF0)')
    lowd = course(-120.0, 4.99, 80.0, 1.0, 5)
    ok(lowd == [1.0] * 5, 'I- frozen when duty < 5 (0x0C0BE4)')
    ups = course(100.0, 50.0, 90.0, 0.0, 60, ROM_STOCK)
    ok(ups[-1] == 15.0, 'stock I ceiling 15')
    print(f'   courses of 0x013B98 ALONE (20.19c, 30 C; the previous duty and limit are inputs held by the case, 50 / 80): '
          f'err +100 from I = 0: +{up[0]:.4f} per pass, ceiling 5.0 reached at pass {first5} (in task order from a zero-filled '
          f'block it is pass 15: G 1); duty at the limit: I frozen; err -120 from I = 5: {dn[0] - 5.0:.4f} per pass down to '
          f'-90.0 with the duty held at 50 (in task order the duty moves with I: G 2); duty < 5: frozen.  Stock ceiling 15.0.')


def fn_cov(name, lo, hi, key=None):
    """assert that every instruction address of [lo, hi) was executed by the cases so far."""
    got = COVER.get(key if key is not None else lo, set())
    miss = [a for a in range(lo, hi, 2) if a not in got]
    ok(not miss, f'{name}: not executed {[hex(a) for a in miss][:20]}')


# ====================================================================== C  0x013D58
def m_wg(s, rom=ROM):
    W = {}
    rpm, rq, atm, iat, ect = s.f(RPM), s.f(RQTQ), s.f(ATM), s.f(IAT), s.f(ECT)
    v = dict(s.c)                                   # working copy: later steps read what earlier ones stored

    def put(a, n, x):
        W[a] = (n, x); v[a] = (n, x)

    def g(a): return v[a][1]
    put(INITV, 4, lk2(0x0AA9D4, rq, rpm, rom))
    put(CATM, 4, lk2(0x0AA980, atm, rpm, rom))
    put(CIAT, 4, lk(0x0AA888, iat, rom))
    put(CIAT2, 4, lk(0x0AA89C, iat, rom))
    put(CECT, 4, lk(0x0AA8B0, ect, rom))
    put(MAXV, 4, lk2(0x0AA9B8, rq, rpm, rom))
    if s.b(B_65C5) == 1:
        rec = 0x0AA950
    elif s.b(B_5E94) == 4:
        rec = 0x0AA95C
    else:
        rec = 0x0AA968
    put(ALTV, 4, lk(rec, rpm, rom))
    put(MAXC, 4, clampf(fmul(fmul(fmul(g(MAXV), g(CATM)), g(CIAT)), g(CECT)), ZERO, cf(0x014004, rom), rom))
    f = [0] * 11
    gate = (s.b(B_85D7) == 1 or s.b(B_65F6) == 1 or s.b(B_DIS) == 1 or s.b(B_9718) != 0 or s.b(B_971A) != 0
            or s.b(B_9707) != 0 or s.b(B_CUTD) == 1 or s.b(B_9721) != 0)
    if gate:
        f[9] = f[3] = f[2] = f[1] = 1
    elif rom[0x0C0BAC] == 0:
        f[5] = f[4] = 1
    else:
        c8 = s.b(B_79C8)
        if c8 == 1:
            f[10] = f[8] = f[6] = f[4] = f[3] = f[2] = 1
        elif s.b(B_P79C8) == 1 and c8 == 0:
            if s.b(B_79C7) == 1:
                f[9] = f[5] = f[4] = f[3] = f[2] = 1
            else:
                f[10] = f[7] = f[4] = f[3] = f[2] = 1
        elif c8 != 0:
            f[5] = f[4] = 1
        elif s.b(B_ALTL) == 1:
            if gt(s.f(SUM), s.f(ALT)):
                f[10] = f[7] = f[4] = f[3] = f[2] = 1
            else:
                f[9] = f[5] = f[4] = f[3] = f[2] = 1
        else:
            f[5] = f[4] = 1
    if f[1]:
        put(OUT, 4, ZERO)
    if f[2]:
        put(PT, 4, ZERO)
    if f[3]:
        put(IT, 4, ZERO)
    if f[4]:
        x = fmac(g(PT), fmul(fmul(g(INITV), g(CATM)), g(CIAT)), g(CECT))
        x = fadd(x, g(IT))
        put(SUM, 4, clampf(x, ZERO, g(MAXC), rom))
    if f[5]:
        put(OUT, 4, g(SUM))
    if f[6]:
        x = fmul(fmul(fmul(g(ALTV), g(CATM)), g(CIAT2)), g(CECT))
        put(ALT, 4, fmin(x, g(SUM), rom))
    if f[7]:
        put(ALT, 4, fmin(fadd(g(ALT), cf(0x0C0BC4, rom)), g(SUM), rom))
    if f[8]:
        put(B_ALTL, 1, 1)
    if f[9]:
        put(B_ALTL, 1, 0)
    if f[10]:
        put(OUT, 4, g(ALT))
    l76 = s.b(B_CAPL)
    e0 = 1 if s.b(B_7BE0) == 1 else 0
    if s.b(B_CAPL) != 1:
        if e0 and s.b(B_7BE1) == 1:
            put(CAPP, 4, g(OUT))
            put(CAP, 4, fmax(fsub(g(CAPP), cf(0x0C0BBC, rom)), cf(0x0C0BB8, rom), rom))
            put(DUTY, 4, fmin(g(OUT), g(CAP), rom))
            l76 = 1
        else:
            put(CAP, 4, HUNDRED)
            put(DUTY, 4, fmin(g(OUT), g(CAP), rom))
    else:
        put(CAPP, 4, g(CAP))
        if e0:
            put(CAP, 4, fmax(fsub(g(CAPP), cf(0x0C0BBC, rom)), cf(0x0C0BB8, rom), rom))
        else:
            put(CAP, 4, fmin(fadd(g(CAPP), cf(0x0C0BC0, rom)), g(OUT), rom))
        put(DUTY, 4, fmin(g(OUT), g(CAP), rom))
    if outside(g(CAP), g(OUT), F(0.00390625), rom) == 0:
        l76 = 0
    put(B_CAPL, 1, l76)
    put(B_P79C8, 1, s.b(B_79C8))
    return W


WG_BYTES = (B_85D7, B_65F6, B_DIS, B_9718, B_971A, B_9707, B_CUTD, B_9721, B_9713, B_65C5, B_79C8, B_79C7,
            B_7BE0, B_7BE1, B_5E94, B_CAPL, B_ALTL, B_P79C8)


def wg_state(gates=0.0, **kw):
    s = St()
    s.f(RPM, kw.get('rpm', F(4000.0))).f(RQTQ, kw.get('rq', F(300.0))).f(ATM, kw.get('atm', F(760.0)))
    s.f(IAT, kw.get('iat', F(30.0))).f(ECT, kw.get('ect', F(90.0)))
    s.f(PT, kw.get('p', F(0.0))).f(IT, kw.get('i', F(0.0))).f(SUM, kw.get('sum', F(0.0)))
    s.f(ALT, kw.get('alt', F(0.0))).f(CAP, kw.get('cap', F(100.0)))
    for a in WG_BYTES:
        s.b(a, 0)
    for k, a in (('b85d7', B_85D7), ('b65f6', B_65F6), ('dis', B_DIS), ('b9718', B_9718), ('b971a', B_971A),
                 ('b9707', B_9707), ('cutd', B_CUTD), ('b9721', B_9721), ('b9713', B_9713), ('b65c5', B_65C5),
                 ('b79c8', B_79C8), ('b79c7', B_79C7), ('b7be0', B_7BE0), ('b7be1', B_7BE1), ('b5e94', B_5E94),
                 ('capl', B_CAPL), ('altl', B_ALTL), ('p79c8', B_P79C8)):
        if k in kw:
            s.b(a, kw[k])
    return s


def wg_random(gate_p):
    s = wg_state(rpm=rf(500, 7500), rq=rf(-20, 420), atm=rf(380, 800), iat=rf(-50, 120), ect=rf(-50, 120),
                 p=rf(-20, 20), i=rf(-95, 20), sum=rf(0, 100), alt=rf(0, 100), cap=rf(0, 110))
    for a in (B_85D7, B_65F6, B_DIS, B_9718, B_971A, B_9707, B_CUTD, B_9721):
        s.b(a, rb((0, 1), 0.3) if RNG.random() < gate_p else 0)
    s.b(B_9713, rb())
    for a in (B_65C5, B_79C8, B_79C7, B_7BE0, B_7BE1, B_CAPL, B_ALTL, B_P79C8):
        s.b(a, rb())
    s.b(B_5E94, RNG.choice([0, 1, 2, 3, 4, 5, 0xFF]))
    return s


def alt_rom():
    """a copy that makes the calibration-dead branches of 0x013D58 live."""
    r = bytearray(ROM)
    r[0x0C0BAC] = 1
    struct.pack_into('>ffff', r, 0x0C0BB8, 20.0, 3.0, 2.0, 1.5)      # floor, down step, up step, alt step
    for dp, base in ((0x0C0DC0, 30.0), (0x0C0DE8, 40.0), (0x0C0E10, 50.0)):
        for k in range(5):
            struct.pack_into('>f', r, dp + 4 * k, base + 3.0 * k)
    return bytes(r)


def section_C():
    n = 0
    for _ in range(3000):
        s = wg_random(0.12)
        run_cmp('WG', 0x013D58, s, m_wg(s), name='wg'); n += 1
    alt = alt_rom()
    for _ in range(2000):
        s = wg_random(0.05)
        run_cmp('WG alt', 0x013D58, s, m_wg(s, alt), rom=alt, name='wg'); n += 1
    # each gate alone, each of the two byte senses
    for a, vals in ((B_85D7, (1, 2, 0xFF)), (B_65F6, (1, 2)), (B_DIS, (1, 2)), (B_9718, (1, 2, 0xFF)),
                    (B_971A, (1, 0x80)), (B_9707, (1, 7)), (B_CUTD, (1, 2)), (B_9721, (1, 0x40)), (B_9713, (1, 0xFF))):
        for x in vals:
            s = wg_state(p=F(3.0), i=F(2.0)); s.b(a, x)
            W = m_wg(s); e, _ = run_cmp('WG gate', 0x013D58, s, W, name='wg'); n += 1
            eq1 = a in (B_85D7, B_65F6, B_DIS, B_CUTD)
            closed = (x == 1) if eq1 else (x != 0)
            if a == B_9713:
                closed = False
            ok((e.read_f32(DUTY) == 0.0 and e.read_f32(PT) == 0.0 and e.read_f32(IT) == 0.0) == closed,
               f'gate {a:08X} = {x}: closed {closed}')
    fn_cov('0x013D58', 0x013D58, 0x013F82, key='wg')
    fn_cov('0x013D58', 0x01400C, 0x0141D6, key='wg')
    print(f'C  0x013D58: {n} cases model == ROM (exact write set and values; 3,000 shipped image, 2,000 on a copy '
          f'with byte 0x0C0BAC = 1); all 506 instructions executed')
    print('   gates, each alone (others 0): [85D7] == 1, [65F6] == 1, [5D07] == 1, [5D08] == 1, [9718] != 0, '
          '[971A] != 0, [9707] != 0, [9721] != 0 -> [5C98] = [5CB4] = 0, [5CAC] = [5CB0] = 0; byte [9713] is read '
          '(0x0298B4) and ignored')

    # the open path in numbers (20.19c, warm, sea level)
    rows = []
    for rq, rpm, p, i in ((300.0, 4000.0, 0.0, 0.0), (300.0, 4000.0, 6.0, 5.0), (300.0, 4000.0, -15.0, -90.0),
                          (360.0, 1600.0, 0.0, 0.0), (360.0, 1600.0, 10.0, 5.0), (240.0, 3200.0, 0.0, 0.0),
                          (350.0, 6400.0, 5.0, 5.0), (0.0, 1600.0, 5.0, 5.0)):
        s = wg_state(rq=F(rq), rpm=F(rpm), p=F(p), i=F(i))
        W = m_wg(s); e, _ = run_cmp('WG num', 0x013D58, s, W)
        rows.append((rq, rpm, p, i, e.read_f32(INITV), e.read_f32(MAXV), e.read_f32(MAXC), e.read_f32(SUM),
                     e.read_f32(DUTY)))
        ok(e.read_f32(DUTY) == e.read_f32(OUT) == e.read_f32(SUM), 'open path: [5C98] = [5CB4] = [5CDC]')
        ok(e.read_f32(CAP) == 100.0 and e.read_u8(B_CAPL) == 0, 'cap 100, latch 0')
    print('   [8558]  [6624]     P      I   initial     max   limit[5CC4]  [5CDC]=[5C98]   (comps 1.0)')
    for r in rows:
        print('   %6.1f  %6.0f  %5.1f  %5.1f  %7.3f %7.3f   %7.3f      %7.3f' % r[:8])
    ok(rows[3][5] == 90.0 and rows[3][6] == 80.0 and rows[4][8] == 80.0,
       '20.19c: a Max cell of 90 gives the limit 80 (0x014004) and the duty cannot pass 80')
    ok(rows[6][6] == 0.0 and rows[6][8] == 0.0, '20.19c: at 6400 rpm both tables are 0 -> duty 0 whatever P and I are')
    ok(rows[2][8] == 0.0, 'the sum clamps at 0')
    # compensations: ECT and IAT scale BOTH the initial value and the limit
    for ect, want in ((0.0, 0.0), (10.0, 0.0), (15.0, 0.5), (20.0, 1.0), (90.0, 1.0)):
        s = wg_state(rq=F(300.0), rpm=F(4000.0), ect=F(ect))
        W = m_wg(s); e, _ = run_cmp('WG ect', 0x013D58, s, W)
        ok(abs(e.read_f32(CECT) - want) < 1e-6, f'ECT factor at {ect}')
        ok(abs(e.read_f32(MAXC) - e.read_f32(MAXV) * want) < 1e-3 and abs(e.read_f32(DUTY) - e.read_f32(INITV) * want) < 1e-3,
           'ECT factor on both')
    print('   20.19c "Initial/Max Wastegate Duty Compensation (ECT)": 0.0 at and below 10 C, 1.0 from 20 C: the duty '
          'and its limit are 0 on a cold engine (stock: 1.0 everywhere)')

    # the alternate mode on the copy: what it would do
    s = wg_state(rq=F(300.0), rpm=F(4000.0), b79c8=1, b65c5=1, p=F(4.0), i=F(3.0))
    W = m_wg(s, alt); e, _ = run_cmp('WG alt num', 0x013D58, s, W, rom=alt)
    ok(e.read_u8(B_ALTL) == 1 and e.read_f32(PT) == 0.0 and e.read_f32(IT) == 0.0 and e.read_f32(DUTY) == e.read_f32(ALT),
       'alt mode entry')
    a_entry = e.read_f32(ALT)
    s.apply(W); s.b(B_79C8, 0)
    seq = []
    for _ in range(40):
        W = m_wg(s, alt); e, _ = run_cmp('WG alt seq', 0x013D58, s, W, rom=alt)
        s.apply(W); seq.append((round(e.read_f32(DUTY), 3), e.read_u8(B_ALTL)))
    ok(seq[0][0] == round(a_entry + 1.5, 3) and seq[-1][1] == 0 and seq[-1][0] == round(e.read_f32(SUM), 3),
       f'alt mode exit ramp {seq[:4]} .. {seq[-1]}')
    print(f'   copy with byte 0x0C0BAC = 1: byte [79C8] == 1 stores [5C98] = min(record(RPM) * comps, [5CDC]) = '
          f'{a_entry:.3f} with P = I = 0 and latches [5D09]; after [79C8] falls the duty climbs by 0x0C0BC4 per pass '
          f'until it meets [5CDC] ({seq[-1][0]}), then [5D09] = 0.  Shipped byte 0x0C0BAC = 0: none of this runs.')

    # the cap / latch tail: shipped constants make it inert
    worst = 0.0
    for _ in range(1500):
        s = wg_random(0.0)
        s.f(CAP, rf(0, 110, 0)).b(B_CAPL, rb((0, 1), 0)).b(B_7BE0, rb((0, 1), 0)).b(B_7BE1, rb((0, 1), 0))
        W = m_wg(s)
        d, o = b2f(W[DUTY][1]), b2f(W[OUT][1])
        if not (math.isnan(d) or math.isnan(o)):
            # with latch == 1 and a stale cap below the duty the duty follows the cap for that one pass only
            if s.b(B_CAPL) != 1:
                ok(d == o, 'shipped: latch 0 -> [5C98] == [5CB4]')
            worst = max(worst, abs(d - o))
    s = wg_state(rq=F(300.0), rpm=F(4000.0), b7be0=1, b7be1=1)
    seq = []
    for k in range(6):
        if k == 3:
            s.b(B_7BE0, 0)
        W = m_wg(s); e, _ = run_cmp('WG cap seq', 0x013D58, s, W)
        s.apply(W); seq.append((e.read_f32(DUTY) == e.read_f32(OUT), e.read_f32(CAP), e.read_u8(B_CAPL)))
    ok([x[0] for x in seq] == [True] * 6 and [x[2] for x in seq] == [1, 1, 1, 0, 0, 0] and seq[0][1] == 100.0,
       f'cap course {seq}')
    print(f'   cap tail, shipped (0x0C0BB8 = 100, 0x0C0BBC = 0, 0x0C0BC0 = 0): with bytes [7BE0] == [7BE1] == 1 the cap '
          f'is max([5CB4] - 0, 100) = 100 and byte [5D04] is set, but [5C98] stays [5CB4] (course {[x[2] for x in seq]})')
    # the latch byte [5D04] (third decode, 2026-11-29): SET by a pass with [7BE0] == 1 and [7BE1] == 1, then HELD by
    # [7BE0] == 1 alone ([7BE1] is not read on the latched path 014146-014156); cleared in the first pass with
    # [7BE0] != 1, in which the cap is min(100 + 0, [5CB4]) = [5CB4]; [7BE0] == 1 alone does not set it
    crs = [(0, 0), (1, 1), (1, 0), (1, 0), (1, 2), (0, 1), (0, 1), (1, 0), (1, 1), (0, 0)]
    s = wg_state(rq=F(300.0), rpm=F(4000.0))
    got = []
    for a, b in crs:
        s.b(B_7BE0, a).b(B_7BE1, b)
        W = m_wg(s); e, _ = run_cmp('WG latch', 0x013D58, s, W)
        s.apply(W)
        got.append((e.read_u8(B_CAPL), e.read_f32(CAP), e.read_f32(OUT), e.read_f32(DUTY)))
    ok([g[0] for g in got] == [0, 1, 1, 1, 1, 0, 0, 0, 1, 0], f'latch course {[g[0] for g in got]}')
    ok(all(g[3] == g[2] for g in got), 'latch course: [5C98] == [5CB4] in every pass')
    ok(all(g[1] == (g[2] if k in (5, 9) else 100.0) for k, g in enumerate(got)),
       f'latch course: the cap is 100.0, or [5CB4] in the pass that clears the latch {[g[1] for g in got]}')
    print(f'   latch byte [5D04], shipped, ([7BE0], [7BE1]) = {crs}: {[g[0] for g in got]} -- set by (1, 1), held by '
          f'[7BE0] == 1 alone, cleared by the first pass with [7BE0] != 1 (cap = [5CB4] in that pass, 100.0 in every other); '
          f'[5C98] == [5CB4] throughout')
    # the lookups of one pass: seven, of which TWO are of the four records only the alternate branch uses --
    # 0x0AA89C always (013E26) and ONE of 0x0AA950 / 0x0AA95C / 0x0AA968 (013E4C-013E66)
    nl = 0
    for b65c5, b5e94, rec in ((1, 0, 0x0AA950), (1, 4, 0x0AA950), (0, 4, 0x0AA95C), (2, 4, 0x0AA95C), (0, 0, 0x0AA968),
                              (0, 5, 0x0AA968), (0xFF, 0xFF, 0x0AA968)):
        for rom_ in (ROM, alt):
            for extra in ({}, {'b85d7': 1}, {'b79c8': 1}):
                s = wg_state(b65c5=b65c5, b5e94=b5e94, **extra)
                e, _ = run_cmp('WG lookups', 0x013D58, s, m_wg(s, rom_), rom=rom_, cls=LEmu)
                ok(e.lookups == [(0x0BE8E4, 0x0AA9D4), (0x0BE8E4, 0x0AA980), (0x0BE830, 0x0AA888), (0x0BE830, 0x0AA89C),
                                 (0x0BE830, 0x0AA8B0), (0x0BE8E4, 0x0AA9B8), (0x0BE830, rec)],
                   f'lookups {b65c5} {b5e94}: {[(hex(a), hex(r)) for a, r in e.lookups]}')
                nl += 1
    print(f'   lookups per pass ({nl} cases, shipped image and copy, normal / disable / alternate path): always seven -- '
          f'0x0AA9D4, 0x0AA980, 0x0AA888, 0x0AA89C, 0x0AA8B0, 0x0AA9B8 and ONE of 0x0AA950 (byte [65C5] == 1) / 0x0AA95C '
          f'(byte [5E94] == 4) / 0x0AA968')
    # copy: the cap as it would work with a down step 3, floor 20, up step 2
    s = wg_state(rq=F(300.0), rpm=F(4000.0), b7be0=1, b7be1=1)
    seq = []
    for k in range(40):
        if k == 12:
            s.b(B_7BE0, 0)
        W = m_wg(s, alt_noalt()); e, _ = run_cmp('WG cap copy', 0x013D58, s, W, rom=alt_noalt())
        s.apply(W); seq.append(round(e.read_f32(DUTY), 2))
    ok(abs(seq[0] - seq[11] - 33.0) < 0.02 and abs(seq[12] - seq[11] - 2.0) < 0.02, f'cap ramp {seq[:14]}')
    ok(abs(seq[-1] - (seq[0] + 3.0)) < 0.02, f'cap recovers {seq[-3:]}')
    print(f'   copy (down 3 / floor 20 / up 2, byte 0x0C0BAC left 0): duty {seq[:13]} .. then up by 2 per pass to {seq[-1]}')


_ALTN = []


def alt_noalt():
    if not _ALTN:
        r = bytearray(ROM)
        struct.pack_into('>fff', r, 0x0C0BB8, 20.0, 3.0, 2.0)
        _ALTN.append(bytes(r))
    return _ALTN[0]


# ====================================================================== D  0x01383C
def m_5c2e(dutyfrac_bits, period):
    x = b2f(fmul(dutyfrac_bits, F(65536.0)))
    if x != x:
        q = -0x80000000                                       # ftrc of NaN (the emulator's value)
    elif x >= 2.0 ** 31:
        q = 0x7FFFFFFF
    elif x < -2.0 ** 31:
        q = -0x80000000
    else:
        q = int(x)                                            # ftrc: toward zero
    p = (q * period) >> 16                                    # 0x0BE9C0: floor, saturating
    p = max(-0x80000000, min(0x7FFFFFFF, p))
    return {Q4138: (4, q & M32), W4408: (2, p & 0xFFFF)}


def m_run(s, rom=ROM):
    """the runner; returns (W, fr4 bits passed to 0x005C2E)."""
    W = {}
    v36 = s.b(B_36F4)
    d = 1 if v36 == 0xFF else (2 if v36 == 0xA5 else 0)
    a = 1 if s.b(B_96A8) == 1 else (2 if s.b(B_96A9) == 1 else 0)
    b = 1 if s.b(B_8F1E) & 4 else 0
    c = 1 if s.b(B_726E) == 1 else 0
    f17 = 0
    cur = dict(s.c)
    if s.b(B_TEST) == 90:
        W[DUTY] = (4, clampf(s.f(TESTD), ZERO, HUNDRED, rom))
    elif d == 2 and gt(cf(0x0C0BB0, rom), s.f(SPEED)):
        W[DUTY] = (4, cf(0x0C0BB4, rom))
    elif a == 1 and b == 1:
        if s.b(B_TOGF) == 0:
            W[W_TOG] = (2, 0); W[B_TOGS] = (1, 0)
            tog = 0
        else:
            cnt = satadd16(s.w(W_TOG), 1)
            tog = s.b(B_TOGS)
            if cnt >= 23:
                cnt = 0
                tog = 1 if tog == 0 else 0
                W[B_TOGS] = (1, tog)
            W[W_TOG] = (2, cnt)
        W[DUTY] = (4, ZERO if tog == 0 else HUNDRED)
        f17 = 1
    elif c == 1:
        W[DUTY] = (4, ZERO)
    else:
        for m in (m_err, m_td, m_cutd, m_wg):
            st = St(); st.c = cur
            w = m(st) if m is m_err else m(st, rom)
            W.update(w)
            cur = dict(cur); cur.update(w)
    W[B_TOGF] = (1, f17)
    duty = W[DUTY][1] if DUTY in W else s.f(DUTY)
    return W, fdiv(duty, HUNDRED)


def run_state(mode=None):
    """a full input state for the runner (every cell any callee reads)."""
    s = wg_random(0.1)
    s.f(TGT, rf(200, 2000)).f(MAP, rf(200, 2000)).f(TREL, rf(-400, 1400)).f(ERR, rf(-400, 500))
    s.f(DUTY, rf(0, 100)).f(MAXC, rf(0, 100)).f(LOAD, rf(0, 4)).f(SPEED, rf(0, 200)).f(TESTD, rf(-20, 130))
    s.b(B_G1, rb()).b(B_G2, rb()).b(B_7C68, rb())
    s.b(B_TEST, 0).b(B_36F4, 0).b(B_96A8, 0).b(B_96A9, 0).b(B_8F1E, 0).b(B_726E, 0)
    s.b(B_TOGF, rb()).b(B_TOGS, rb()).w(W_TOG, RNG.choice([0, 1, 21, 22, 23, 24, 0xFFFE, 0xFFFF]))
    s.w(W4404, RNG.choice([10000, 16375, 0, 0xFFFF]))
    if mode == 'test':
        s.b(B_TEST, 90)
    elif mode == 'a5':
        s.b(B_36F4, 0xA5)
    elif mode == 'tog':
        s.b(B_96A8, 1).b(B_8F1E, RNG.choice([4, 5, 0xFF, 0x0C]))
    elif mode == 'zero':
        s.b(B_726E, 1)
    elif mode == 'mix':
        s.b(B_TEST, RNG.choice([0, 90, 91])).b(B_36F4, RNG.choice([0, 0xA5, 0xFF, 1]))
        s.b(B_96A8, rb()).b(B_96A9, rb()).b(B_8F1E, RNG.randrange(256)).b(B_726E, rb())
    return s


def section_D():
    n = 0
    a5 = bytearray(ROM)
    struct.pack_into('>ff', a5, 0x0C0BB0, 30.0, 42.0)
    a5 = bytes(a5)
    for mode, cnt, rom in (('test', 200, ROM), ('a5', 200, ROM), ('a5', 300, a5), ('tog', 400, ROM), ('zero', 150, ROM),
                           (None, 600, ROM), ('mix', 800, ROM), ('mix', 300, a5)):
        for _ in range(cnt):
            s = run_state(mode)
            W, fr4 = m_run(s, rom)
            W.update(m_5c2e(fr4, s.w(W4404)))
            seen = []
            e = E.Emu(rom)
            stub_sr(e)
            s.load(e)
            # record fr4 at the tail jump, then let 0x005C2E run real
            r = e.call(0x01383C, stop_at={0x005C2E})
            ok(r == 0x005C2E, 'runner reaches 0x005C2E')
            got4 = e.FR[4]
            ok(got4 == fr4 or (isnan_b(got4) and isnan_b(fr4)), f'runner fr4 {got4:08X} vs {fr4:08X} ({mode})')
            pr = e.pr
            ok(pr == E.RETURN_MAGIC, 'tail jump: PR restored before 0x005C2E')
            while e.pc != E.RETURN_MAGIC:
                e.step()
            cover(e, 'run')
            want = expand(W)
            got = dict(e.writes)
            ok(got == want, f'runner {mode}: write set '
               f'{[hex(a) for a in sorted(set(got) ^ set(want))][:10]} {[(hex(a), got[a], want[a]) for a in sorted(set(got) & set(want)) if got[a] != want[a]][:6]}')
            ok(not e.uninit_reads, f'runner {mode}: unset read {[hex(a) for a in sorted(e.uninit_reads)][:6]}')
            n += 1
    fn_cov('0x01383C', 0x01383C, 0x013936, key='run')
    fn_cov('0x005C2E', 0x005C2E, 0x005C5E, key='run')
    print(f'D  0x01383C + 0x005C2E: {n} cases model == ROM (exact write set, fr4 at the tail jump); every instruction '
          f'of both executed')
    # mode priorities in numbers
    s = run_state(); s.b(B_TEST, 90).f(TESTD, F(37.5)).b(B_726E, 1).b(B_36F4, 0xA5)
    W, fr4 = m_run(s)
    ok(b2f(W[DUTY][1]) == 37.5 and abs(b2f(fr4) - 0.375) < 1e-7, 'byte [5D00] == 90: duty = clamp([5C9C], 0, 100), first')
    for t, want in ((-5.0, 0.0), (140.0, 100.0)):
        s.f(TESTD, F(t)); ok(b2f(m_run(s)[0][DUTY][1]) == want, 'test duty clamp')
    # the 23-pass toggle on the ROM
    e = E.Emu(ROM)
    stub_sr(e)
    s = run_state('tog'); s.b(B_TOGF, 0).b(B_TOGS, 1).w(W_TOG, 9)
    s.load(e)
    seq = []
    for _ in range(100):
        e.steps = 0
        e.call(0x01383C)
        seq.append(int(e.read_f32(DUTY)))
    runs = []
    for x in seq:
        if runs and runs[-1][0] == x:
            runs[-1][1] += 1
        else:
            runs.append([x, 1])
    ok(runs[:4] == [[0, 23], [100, 23], [0, 23], [100, 23]], f'toggle runs {runs}')
    print(f'   byte [96A8] == 1 with bit 2 of [8F1E]: duty alternates 0 / 100 every 23 passes, starting at 0: {runs[:4]}')
    # shipped 0x0C0BB0 = 0: the [36F4] == 0xA5 branch needs [65FC] < 0
    s = run_state('a5'); s.f(SPEED, F(-1.0))
    ok(m_run(s)[0][DUTY] == (4, cf(0x0C0BB4)), '[36F4] == 0xA5 and [65FC] < 0x0C0BB0 stores 0x0C0BB4')
    print(f'   byte [36F4] == 0xA5 and [65FC] < {romf(ROM, 0x0C0BB0)} (0x0C0BB0) stores {romf(ROM, 0x0C0BB4)} (0x0C0BB4): '
          f'with the shipped 0.0 that needs a negative [65FC]')


# ====================================================================== E  PWM: 0x005C2E, 0x00EE5C
TSR, TCNT, GR, TIOR = 0xFFFFF480, 0xFFFFF4E0, 0xFFFFF4E2, 0xFFFFF4EB


def m_pwm(st, tcnt, gr, tior):
    """the compare-match handler 0x00EE5C.  st: dict per, on, onq, offq, b8, b9, b10.  Returns (st', mmio writes)."""
    s = dict(st)
    wr = [(TSR, 2, 0x7BFF)]
    per, on = s['per'], s['on']
    if s['b9'] == 1:
        if on < 126:
            s['onq'], s['offq'] = 0, per
        elif ((per - on) & 0xFFFF) < 126:
            s['onq'], s['offq'] = per, 0
        else:
            s['onq'], s['offq'] = on, (per - on) & 0xFFFF
    if s['b8'] == 1:
        s['b10'] = 1
        if s['offq'] != 0:
            tior = (tior & 0xF8) | 1
            wr.append((TIOR, 1, tior))
            s['b8'] = 0; s['b9'] = 0
        r13 = s['onq']
    else:
        s['b10'] = 0
        r13 = s['offq']
        if s['onq'] != 0:
            tior = (tior & 0xF8) | 2
            wr.append((TIOR, 1, tior))
            s['b8'] = 1
            if s['b9'] == 1:
                r13 = 0
        s['b9'] = 1
    sx = lambda x: E.sext(x & 0xFFFF, 16)
    r4 = (sx(tcnt) - sx(gr) + 1) & M32
    if not (E.s32(r13 & 0xFFFF) >= E.s32(r4 & 0xFFFF)):
        r13 = r4
    wr.append((GR, 2, (sx(gr) + r13) & 0xFFFF))
    return s, wr


def pwm_run(st, tcnt, gr, tior):
    e = PEmu(ROM)
    stub_sr(e)
    e.mmio(TSR, 0x0400); e.mmio(TCNT, tcnt); e.mmio(GR, gr); e.mmio(TIOR, tior)
    e.ram_u16(W4404, st['per']); e.ram_u16(W4406, st['onq']); e.ram_u16(W4408, st['on']); e.ram_u16(W440A, st['offq'])
    e.ram_u8(B440C, st['b8']); e.ram_u8(B440D, st['b9']); e.ram_u8(B440E, st['b10'])
    e.call(0x00EE5C)
    cover(e, 'pwm')
    out = dict(per=e.read_u16(W4404), onq=e.read_u16(W4406), on=e.read_u16(W4408), offq=e.read_u16(W440A),
               b8=e.read_u8(B440C), b9=e.read_u8(B440D), b10=e.read_u8(B440E))
    return out, e.mmio_writes, e


def section_E():
    n = 0
    for _ in range(600):
        frac = RNG.choice([F(0.0), F(1.0), F(0.5), F(0.8), F(0.0126), F(0.0125), F(0.9874), F(0.9875), rf(0, 1, 0),
                           F(-0.25), F(1.5), 0x7FC00000])
        per = RNG.choice([10000, 16375, 1, 0, 0xFFFF])
        s = St().w(W4404, per)
        e = E.Emu(ROM)
        s.load(e)
        e.FR[4] = frac
        e.call(0x005C2E)
        want = expand(m_5c2e(frac, per))
        ok(dict(e.writes) == want, f'005C2E {b2f(frac)} {per}: {e.writes} vs {want}')
        ok(not e.uninit_reads, '005C2E inputs')
        n += 1
    e = E.Emu(ROM); e.ram_u16(W4404, 10000); e.FR[4] = F(0.75); e.call(0x005C2E)
    ok(e.read_u32(Q4138) == 0xC000 and e.read_u16(W4408) == 7500, '0.75 -> 0xC000 -> 7500 of 10000')
    print(f'E  0x005C2E: {n} cases; long [4138] = trunc(fr4 * 65536), word [4408] = ([4138] * word [4404]) >> 16 '
          f'(0.75 of 10000 -> 7500)')
    m = 0
    for _ in range(3000):
        per = RNG.choice([10000, 16375, 200, 252, 0xFFFF, RNG.randrange(65536)])
        st = dict(per=per, on=RNG.choice([0, 1, 125, 126, 127, per // 2, max(per - 127, 0), max(per - 126, 0),
                                          max(per - 125, 0), per, RNG.randrange(65536)]) & 0xFFFF,
                  onq=RNG.choice([0, 100, 5000, RNG.randrange(65536)]), offq=RNG.choice([0, 100, 5000, RNG.randrange(65536)]),
                  b8=RNG.choice([0, 1, 1, 2]), b9=RNG.choice([0, 1, 1, 2]), b10=RNG.choice([0, 1]))
        gr = RNG.randrange(65536)
        tcnt = (gr + RNG.choice([0, 1, 5, 50, 200, 40000, RNG.randrange(65536)])) & 0xFFFF
        tior = RNG.randrange(256)
        want, wr = m_pwm(st, tcnt, gr, tior)
        got, gw, _ = pwm_run(st, tcnt, gr, tior)
        ok(got == want, f'00EE5C state {st} -> {got} vs {want}')
        ok(gw == wr, f'00EE5C mmio {st} tcnt {tcnt} gr {gr}: {gw} vs {wr}')
        m += 1
    fn_cov('0x00EE5C', 0x00EE5C, 0x00EF8C, key='pwm')
    print(f'   0x00EE5C (compare-match handler, pointer at 0x0FFE70 through the stub 0x0024CC): {m} cases model == ROM, '
          f'RAM state and every peripheral write in order; every instruction executed')
    # a duty sweep through the real pair: on / off intervals between successive compare values
    print('   duty -> word [4408] -> intervals to the next compare value (period word [4404] = 10000):')
    for duty in (0.0, 1.0, 1.25, 1.27, 30.0, 55.0, 80.0, 98.73, 98.75, 100.0):
        e = E.Emu(ROM); e.ram_u16(W4404, 10000); e.FR[4] = fdiv(F(duty), HUNDRED); e.call(0x005C2E)
        on = e.read_u16(W4408)
        st = dict(per=10000, on=on, onq=0, offq=10000, b8=0, b9=1, b10=0)
        gr = 1000
        tior = 0x01
        ivals = []
        for k in range(6):
            st, wr, _ = pwm_run(st, (gr + 3) & 0xFFFF, gr, tior)
            for a, nn, vv in wr:
                if a == TIOR:
                    tior = vv
            new = [vv for a, nn, vv in wr if a == GR][0]
            ivals.append(((new - gr) & 0xFFFF, tior & 7))
            gr = new
        hi = sum(iv for iv, t in ivals[2:6] if t == 1)       # interval that ends with "low at match" = time high
        lo = sum(iv for iv, t in ivals[2:6] if t == 2)
        print(f'     {duty:6.2f} %  on-count {on:5d}  (interval, low-3-bits of 0xFFFFF4EB) x6: {ivals}')
        if on < 126:
            ok(all(t == 1 for _, t in ivals) and all(iv == 10000 for iv, _ in ivals[1:]), 'below 126 counts: never switched on')
        elif 10000 - on < 126:
            ok(all(t == 2 for _, t in ivals[1:]), 'within 126 counts of the period: never switched off')
        else:
            ok(hi == 2 * on and lo == 2 * (10000 - on), f'duty {duty}: high {hi} low {lo}')
    print('   so the on-time is word [4408] counts in every word-[4404] period, except that an on-time below 126 '
          'counts is 0 % and one within 126 counts of the period is 100 % (1.26 % of 10000)')


# ====================================================================== F  0x03BD38
def m_cut(s, rom=ROM):
    W = {}
    l0 = 2 if s.b(B_9707) != 0 else 0
    lim = lk2(0x0ADA24, s.f(ATM), s.f(RPM), rom)
    W[CUTLIM] = (4, lim)
    r0 = hyst(s.b(CUTST), s.f(MAP), lim, cf(0x0CC534, rom), rom)
    stt = 1 if r0 == 1 else 0
    W[CUTST] = (1, stt)
    cnt = satadd8(s.b(CUTCNT), 1) if (l0 == 0 and stt == 1) else 0
    W[CUTCNT] = (1, cnt)
    W[CUT] = (1, 1 if sx8(cnt) >= sx8(rom[0x0CBC0D]) else 0)
    return W


def section_F():
    n = 0
    for _ in range(2500):
        atm, rpm = rf(380, 800), rf(500, 7000)
        lim = lk2(0x0ADA24, atm, rpm)
        s = St().f(ATM, atm).f(RPM, rpm).b(B_9707, rb((0, 0, 0, 1)))
        s.f(MAP, RNG.choice(near(lim) + near(fsub(lim, cf(0x0CC534))) + [rf(0, 2600)]))
        s.b(CUTST, rb()).b(CUTCNT, RNG.choice([0, 1, 61, 62, 63, 64, 127, 128, 254, 255]))
        run_cmp('03BD38', 0x03BD38, s, m_cut(s), stop_at={0x03D2FC}, name='cut'); n += 1
    fn_cov('0x03BD38', 0x03BD38, 0x03BDBE, key='cut')
    print(f'F  0x03BD38: {n} cases model == ROM up to the tail jump into 0x03D2FC; every instruction executed')
    # course on the ROM, 0x03D2FC real
    def course(maps, b9707=0, rom=ROM, atm=760.0, rpm=4000.0):
        e = E.Emu(rom)
        stub_sr(e)
        for a in range(0xFFFF7C90, 0xFFFF7D90):
            e.ram_u8(a, 0)
        for a in range(0xFFFFA17E, 0xFFFFA182):
            e.ram_u8(a, 0)
        e.ram_f32(ATM, atm); e.ram_f32(RPM, rpm); e.ram_u8(B_9707, b9707)
        out = []
        for mp in maps:
            e.ram_f32(MAP, mp)
            e.steps = 0
            e.call(0x03BD38)
            out.append((e.read_u8(CUTST), e.read_u8(CUTCNT), e.read_u8(CUT), e.read_u16(0xFFFF7D80)))
        return out, e.read_f32(CUTLIM)
    c, lim = course([2069.0] * 70)
    ok(lim == 2069.0, '20.19c limit at 760 / 4000 = 2069')
    first = next(i for i, x in enumerate(c) if x[2] == 1) + 1
    ok(first == 63 and c[62][3] == 0xFFFF and c[61][3] == 0, f'cut at pass {first}')
    c2, _ = course([2069.0] * 30 + [2068.9] * 40)            # dips below the limit but stays inside the band
    ok(next(i for i, x in enumerate(c2) if x[2] == 1) + 1 == 63, 'the count runs on inside the hysteresis band')
    c3, _ = course([2069.0] * 62 + [1900.9] + [2069.0] * 5)
    ok(c3[62][:3] == (0, 0, 0) and c3[-1][2] == 0, 'one pass below limit - 168 restarts the count')
    c4, _ = course([2100.0] * 70 + [1901.0, 1901.0, 1900.9, 1950.0])
    ok(c4[69][2] == 1 and c4[70][2] == 1 and c4[71][2] == 1 and c4[72][:3] == (0, 0, 0) and c4[72][3] == 0
       and c4[73][2] == 0, f'release below limit - 168: {c4[68:]}')
    c5, _ = course([2100.0] * 70, b9707=1)
    ok(all(x[1] == 0 and x[2] == 0 for x in c5) and c5[-1][0] == 1, 'byte [9707] != 0: the count is held at 0')
    cs, lims = course([1650.0] * 70, rom=ROM_STOCK)
    ok(lims == 1650.0, f'stock limit at 760 / 4000 = {lims}')
    print(f'   limit [7CEC] at [6898] = 760, [6624] = 4000: {lim} (stock {lims}).  [620C] >= limit: state byte [7CF0] = 1, '
          f'count [7CE9] +1 per pass; byte [7CE8] = 1 from pass {first} (count >= {ROM[0x0CBC0D]}) and word [7D80] = 0xFFFF '
          f'(0x03D2FC real).  The state holds down to limit - {romf(ROM, 0x0CC534)}; one pass below that: state, count and '
          f'cut byte all 0.  Byte [9707] != 0 holds the count at 0.')


# ====================================================================== G  whole passes on the ROM
ORDER = (0x013936, 0x013960, 0x01398E, 0x0139B0, 0x013B1A, 0x013B00, 0x0139F0, 0x01383C)
ALLB = (B_85D7, B_65F6, B_9718, B_971A, B_9707, B_9721, B_9713, B_65C5, B_79C8, B_79C7, B_7BE0, B_7BE1, B_5E94,
        B_36F4, B_96A8, B_96A9, B_8F1E, B_726E, B_7C68, B_6810, B_61F4)


def fresh(rom=ROM, **kw):
    """a zero-filled block (as after reset) with warm, sea-level inputs."""
    e = E.Emu(rom)
    stub_sr(e)
    for a in range(0xFFFF5C98, 0xFFFF5D1C):
        e.ram_u8(a, 0)
    for a in ALLB:
        e.ram_u8(a, 0)
    e.ram_u8(B_65C5, 1)
    for k in range(35):
        e.ram_f32(FLK + 8 * k, 0.0)
    e.ram_u8(B_3244, 0x0B)
    e.ram_f32(IAM, 1.0)
    e.ram_u16(W4404, u16(rom, 0x0C009E))
    for a, v in ((RPM, 4000.0), (RQTQ, 350.0), (ATM, 760.0), (IAT, 30.0), (ECT, 90.0), (LOAD, 2.0), (SPEED, 80.0),
                 (MAP, 760.0)):
        e.ram_f32(a, kw.get({RPM: 'rpm', RQTQ: 'rq', ATM: 'atm', IAT: 'iat', ECT: 'ect', LOAD: 'load', SPEED: 'speed',
                             MAP: 'map'}[a], v))
    return e


def one_pass(e, err=None):
    """one pass in task order.  With err, [620C] is set after 0x0139F0 (which stores the target [5CA8]) and before
    the runner, so that 0x013B88 computes [5CA0] == err in this very pass."""
    for fn in ORDER[:-1]:
        e.steps = 0
        e.call(fn)
    if err is not None:
        e.ram_f32(MAP, e.read_f32(TGT) - err)
    e.steps = 0
    e.call(ORDER[-1])


def snap(e):
    return dict(tgt=e.read_f32(TGT), trel=e.read_f32(TREL), err=e.read_f32(ERR), p=e.read_f32(PT), i=e.read_f32(IT),
                init=e.read_f32(INITV), lim=e.read_f32(MAXC), duty=e.read_f32(DUTY), on=e.read_u16(W4408),
                g1=e.read_u8(B_G1), g2=e.read_u8(B_G2), a=e.read_f32(CATM), b=e.read_f32(CIAT), c=e.read_f32(CECT),
                cap=e.read_f32(CAP), capl=e.read_u8(B_CAPL), out=e.read_f32(OUT))


def section_G():
    # 1. underboost held at err = +100 from the FIRST pass after reset: P at once, I from the second pass (the
    #    positive branch needs previous limit [5CC4] > previous duty [5C98], and both are 0 after reset: 013C6C-013C76)
    e = fresh()
    hist = []
    for k in range(40):
        one_pass(e, err=100.0); hist.append(snap(e))
    h = hist[-1]
    t = h['tgt']
    ok(t == 1794.0 and h['trel'] == 1034.0, f'20.19c target at 350 / 4000 = {t}')
    ok(h['g1'] == 0 and h['g2'] == 0 and h['err'] == 100.0 and h['i'] == 5.0, f'G1 {h}')
    ok(abs(h['duty'] - min(h['init'] + h['p'] + 5.0, h['lim'])) < 1e-4, 'duty = min(initial + P + I, limit)')
    ok(h['on'] == (int(b2f(fmul(fdiv(F(h['duty']), HUNDRED), F(65536.0)))) * 10000) >> 16, 'on-count from the duty')
    stp = hist[1]['i']
    first5 = next(k for k, x in enumerate(hist, 1) if x['i'] == 5.0)
    ok(hist[0]['i'] == 0.0 and hist[0]['p'] == h['p'] and abs(hist[0]['duty'] - (h['init'] + h['p'])) < 1e-4,
       f'G1 pass 1: P but no I step {hist[0]}')
    ok(0.3709 < stp < 0.3710 and abs(hist[13]['i'] - 13 * stp) < 1e-4 and hist[13]['i'] < 5.0 and first5 == 15,
       f'G1: I after pass 2 = {stp}, after pass 14 = {hist[13]["i"]}, 5.0 first at pass {first5}')
    e2 = fresh()
    e2.ram_f32(MAXC, 80.0)                       # NOT a reset state: a previous limit above the previous duty
    one_pass(e2, err=100.0)
    ok(snap(e2)['i'] == stp, 'with a previous limit > previous duty the first pass does step')
    print(f'G  task order {[hex(f) for f in ORDER]}, zero-filled block, 20.19c, warm, 760:')
    print(f'   1. [8558] 350, 4000 rpm: target [5CA8] = {t}, [5CA4] = {h["trel"]}.  [620C] held 100 below from pass 1: '
          f'P = {h["p"]:.4f} from pass 1; I = {hist[0]["i"]} after pass 1 (previous limit 0 is not > previous duty 0), '
          f'+{stp:.4f} per pass from pass 2, {hist[13]["i"]:.4f} after pass 14, {h["i"]} first at pass {first5}; '
          f'initial {h["init"]:.3f}, limit {h["lim"]:.3f}, duty {h["duty"]:.3f}, on-count {h["on"]}')
    # 2. overboost: I winds down, P negative; the negative branch needs the previous duty >= 5, so I rests where
    #    initial * A * B * C + P + I first falls below 5 -- here far above the floor
    hist = []
    for k in range(700):
        one_pass(e, err=-150.0); hist.append(snap(e))
    h = hist[-1]
    k5 = next(i for i, x in enumerate(hist) if x['duty'] < 5.0) + 1
    ok(h['duty'] < 5.0 and hist[k5 - 1]['i'] == h['i'] and hist[k5 - 2]['duty'] >= 5.0 and h['i'] > -90.0, f'G2 {h}')
    ok(h['init'] * h['a'] * h['b'] * h['c'] + h['p'] + h['i'] < 5.0 <= h['init'] * h['a'] * h['b'] * h['c'] + h['p']
       + hist[k5 - 2]['i'], 'G2: I rests where initial * A * B * C + P + I first falls below 5')
    print(f'   2. [620C] held 150 above: P = {h["p"]:.4f}, I {hist[1]["i"] - hist[0]["i"]:.4f} per pass; the duty falls below 5 '
          f'at pass {k5} and I rests at {h["i"]:.3f} (duty {h["duty"]:.3f}): initial * A * B * C + P = '
          f'{h["init"] * h["a"] * h["b"] * h["c"] + h["p"]:.3f}, so I stops at the first value under 5 minus that')
    #    2b. the -90 floor IS reached when initial * A * B * C + P >= 95.  Stock: 2000 rpm, torque 350, IAT 60 C, err -30
    es = fresh(ROM_STOCK, rpm=2000.0, rq=350.0, iat=60.0)
    hs = []
    for k in range(600):
        one_pass(es, err=-30.0); hs.append(snap(es))
    x = hs[-1]
    kf = next(k for k, y in enumerate(hs, 1) if y['i'] == -90.0)
    xs = x['init'] * x['a'] * x['b'] * x['c'] + x['p']
    ok(x['g1'] == 0 and x['g2'] == 0 and x['i'] == -90.0 and kf == 537 and x['duty'] >= 5.0 and xs >= 95.0
       and abs(x['duty'] - (xs - 90.0)) < 1e-3, f'G2b stock {x} at pass {kf}')
    print(f'      2b. STOCK, 2000 rpm, [8558] 350, [6364] 60, [5CA0] held at -30: initial {x["init"]} * A {x["a"]} * B '
          f'{x["b"]:.4f} * C {x["c"]} + P {x["p"]:.4f} = {xs:.3f} >= 95: I = -90.0 from pass {kf}, duty {x["duty"]:.3f} '
          f'(the negative branch keeps running against the floor)')
    #    2c. 20.19c / 20.19e: [6898] 670 (A = 1.25), [8558] 360.  At 2300 rpm the sum is 94.79 and I rests just above
    #        the floor; at 2200 rpm, with the target gate held open inside its hold band, it is 95.57 and I reaches it.
    #        The step is -0.0198 per pass: about 4,500 passes from I = 0.  By default the course is run for 60
    #        passes from I = 0 and then continued from I seeded at -89.0; "FULL" on the command line runs it whole.
    for tag, rom in (('20.19c', ROM), ('20.19e', ROM_E)):
        ec = fresh(rom, rpm=2300.0, rq=360.0, atm=670.0)
        hc = []
        for k in range(60):
            one_pass(ec, err=4.0); hc.append(snap(ec))
        x = hc[-1]
        x23 = x['init'] * x['a'] * x['b'] * x['c'] + x['p']
        dstep = hc[-1]['i'] - hc[-2]['i']
        ok(x['g1'] == 0 and x['g2'] == 0 and x['a'] == 1.25 and x['lim'] == 80.0 and x['duty'] == 80.0
           and 94.7 < x23 < 95.0 and -0.0199 < dstep < -0.0198 and abs(x['i'] - 59 * dstep) < 1e-3, f'G2c 2300 {x}')
        if FULL:
            n23 = 60
            while n23 < 6000:
                one_pass(ec, err=4.0); n23 += 1
            rest = snap(ec)
            ok(abs(rest['i'] - (-89.7995)) < 1e-3, f'G2c full 2300 {rest}')
        else:
            ec.ram_f32(IT, -89.0)
            for k in range(80):
                one_pass(ec, err=4.0)
            rest = snap(ec)
        ok(-90.0 < rest['i'] < -89.78 and rest['duty'] < 5.0 and x23 + rest['i'] < 5.0, f'G2c 2300 rest {rest}')
        ec = fresh(rom, rpm=2400.0, rq=360.0, atm=670.0)
        for k in range(3):
            one_pass(ec, err=4.0)
        o = snap(ec)
        ok(o['trel'] == 780.0 and o['g1'] == 0, f'G2c gate opened at 2400 {o}')
        ec.ram_f32(RPM, 2200.0)
        hc = []
        for k in range(60):
            one_pass(ec, err=4.0); hc.append(snap(ec))
        x = hc[-1]
        x22 = x['init'] * x['a'] * x['b'] * x['c'] + x['p']
        ok(x['trel'] == 625.0 and romf(rom, 0x0C0BD4) <= 625.0 < romf(rom, 0x0C0BD8) and x['g1'] == 0 and x['g2'] == 0
           and x['a'] == 1.25 and x['b'] == 1.0 and x['c'] == 1.0 and x['lim'] == 80.0 and x['duty'] == 80.0
           and x22 >= 95.0, f'G2c 2200 {x}')
        if FULL:
            nf = 60
            while snap(ec)['i'] != -90.0:
                one_pass(ec, err=4.0); nf += 1
            ok(nf == 4536, f'G2c full course: floor at pass {nf} of the 2200 rpm passes')
        else:
            ec.ram_f32(IT, -89.0)
        for k in range(80):
            one_pass(ec, err=4.0)
        fl = snap(ec)
        ok(fl['i'] == -90.0 and fl['duty'] >= 5.0 and abs(fl['duty'] - (x22 - 90.0)) < 1e-3, f'G2c 2200 floor {fl}')
        ecl = fresh(rom, rpm=2200.0, rq=360.0, atm=670.0)
        ecl.ram_u8(B_G1, 1)                       # the same point reached with the gate closed: it stays closed
        for k in range(5):
            one_pass(ecl, err=4.0)
        cl = snap(ecl)
        ok(cl['trel'] == 625.0 and cl['g1'] == 1 and cl['p'] == 0.0 and cl['i'] == 0.0, f'G2c closed {cl}')
        print(f'      2c. {tag}, [6898] 670, [8558] 360, [5CA0] held at +4 (negative branch, {dstep:.4f} per pass): 2300 rpm: '
              f'sum {x23:.3f} < 95, I rests at {rest["i"]:.3f}{"" if FULL else " (seeded at -89.0; -89.7995 unseeded)"}, '
              f'duty {rest["duty"]:.3f}; 2200 rpm after the gate opened at 2400 ([5CA4] 625.0, hold band): sum {x22:.3f} >= 95, '
              f'I = -90.0{"" if FULL else " (seeded at -89.0; pass 4536 unseeded)"}, duty {fl["duty"]:.3f}; the same point '
              f'with the gate byte closed before: P = I = 0')
    # 3. accelerator-released flag: everything to 0 in that pass; I restarts from 0
    e = fresh()
    e.ram_f32(MAP, 1794.0 - 100.0)
    for k in range(30):
        one_pass(e)
    pre = snap(e)
    e.ram_u8(B_85D7, 1)
    one_pass(e)
    z = snap(e)
    ok(pre['i'] > 0 and z['duty'] == 0.0 and z['i'] == 0.0 and z['p'] == 0.0 and z['on'] == 0, f'G3 {z}')
    e.ram_u8(B_85D7, 0)
    one_pass(e)
    b = snap(e)
    ok(0 < b['i'] < 0.5 and b['duty'] > 50.0, f'G3 back {b}')
    print(f'   3. byte [85D7] = 1 for one pass: I {pre["i"]:.3f} -> 0, P -> 0, duty -> 0, on-count 0; next pass I = {b["i"]:.4f}, '
          f'duty {b["duty"]:.3f}')
    # 4. the target gate: [8558] 240 at 3200 rpm -> target below the 20.19c threshold -> open loop
    e = fresh(rq=240.0, rpm=3200.0)
    for k in range(20):
        one_pass(e, err=150.0)
    h = snap(e)
    t = h['tgt']
    ok(t == 1277.0 and h['trel'] == 517.0 and h['err'] == 150.0 and h['g1'] == 1 and h['p'] == 0.0 and h['i'] == 0.0
       and abs(h['duty'] - h['init']) < 1e-4, f'G4 {h}')
    ee = fresh(ROM_E, rq=240.0, rpm=3200.0)
    for k in range(20):
        one_pass(ee, err=150.0)
    ok(snap(ee) == h, 'G4: 20.19e identical at this point')
    #    stock at the same point: [5CA4] = 210.0 is EXACTLY the lower threshold 0x0C0BD4: not below it (no close), not
    #    at or above 0x0C0BD8 = 260 (no open): the gate byte keeps the value it had -- history decides
    lo_s, hi_s = romf(ROM_STOCK, 0x0C0BD4), romf(ROM_STOCK, 0x0C0BD8)
    res = {}
    for name, rq0 in (('zero', None), ('from100', 100.0), ('from280', 280.0)):
        es = fresh(ROM_STOCK, rq=(240.0 if rq0 is None else rq0), rpm=3200.0)
        if rq0 is not None:
            for k in range(5):
                one_pass(es, err=150.0)
            res[name + '_pre'] = snap(es)
            es.ram_f32(RQTQ, 240.0)
        for k in range(20):
            one_pass(es, err=150.0)
        res[name] = snap(es)
    ok(lo_s == 210.0 and hi_s == 260.0 and all(res[k]['tgt'] == 970.0 and res[k]['trel'] == 210.0
                                                for k in ('zero', 'from100', 'from280')), f'G4 stock point {res}')
    ok(res['zero']['g1'] == 0 and res['zero']['p'] > 0 and res['zero']['i'] > 0, f'G4 stock from zero fill {res["zero"]}')
    ok(res['from100_pre']['g1'] == 1 and res['from100']['g1'] == 1 and res['from100']['p'] == 0.0
       and res['from100']['i'] == 0.0, f'G4 stock from torque 100 {res["from100"]}')
    ok(res['from280_pre']['g1'] == 0 and res['from280_pre']['trel'] >= hi_s and res['from280']['g1'] == 0
       and res['from280']['p'] == res['zero']['p'], f'G4 stock from torque 280 {res["from280"]}')
    print(f'   4. [8558] 240, 3200 rpm: 20.19c / 20.19e target {t} -> [5CA4] = {h["trel"]:.1f} < {romf(ROM, 0x0C0BD4):.2f}: byte '
          f'[5D19] = 1, P = I = 0 with [620C] 150 low; duty = initial = {h["duty"]:.3f}.  Stock: target {res["zero"]["tgt"]} -> '
          f'[5CA4] = {res["zero"]["trel"]} = the lower threshold {lo_s} exactly (hold band {lo_s} <= x < {hi_s}): the gate byte '
          f'is KEPT.  From a zero-filled start or coming from [8558] 280 ([5CA4] {res["from280_pre"]["trel"]}): open, P '
          f'{res["zero"]["p"]:.3f}, I {res["zero"]["i"]:.3f}, duty {res["zero"]["duty"]:.3f}; coming from [8558] 100 ([5CA4] '
          f'{res["from100_pre"]["trel"]}): closed, P = I = 0, duty {res["from100"]["duty"]:.3f}')
    # 5. each gate byte alone
    res = {}
    for a, val in ((B_85D7, 1), (B_65F6, 1), (B_9718, 1), (B_971A, 1), (B_9707, 1), (B_9721, 1), (B_726E, 1)):
        e = fresh()
        e.ram_f32(MAP, 1694.0)
        for k in range(10):
            one_pass(e)
        ok(snap(e)['duty'] > 50, 'running')
        e.ram_u8(a, val)
        one_pass(e)
        res[a] = snap(e)
        ok(res[a]['duty'] == 0.0 and res[a]['on'] == 0, f'gate {a:08X}')
    ok(res[B_726E]['i'] > 0 and res[B_85D7]['i'] == 0.0, 'byte [726E] zeroes the duty but leaves P and I as they were')
    print('   5. each of bytes [85D7] [65F6] [9718] [971A] [9707] [9721] set alone: duty 0 and P = I = 0 in that pass; byte '
          f'[726E] == 1: duty 0 but 0x013B98 / 0x013D58 do not run, so I keeps its value ({res[B_726E]["i"]:.3f})')
    # 6. IAM route
    e = fresh()
    e.ram_f32(MAP, 1694.0)
    for k in (3, 20):
        e.ram_f32(FLK + 8 * k, -3.0)
    e.ram_f32(IAM, 0.4)
    seq = []
    for k in range(30):
        one_pass(e); seq.append((e.read_u8(B_FINE), e.read_u8(B_DIS), snap(e)['duty'] > 0))
    kd = next(i for i, x in enumerate(seq) if x[1] == 1) + 1
    ok(kd == 21 and seq[kd - 1][2] is False and seq[kd - 2][2] is True, f'G6 {seq}')
    e.ram_f32(IAM, 0.7)
    one_pass(e)
    ok(e.read_u8(B_DIS) == 0 and snap(e)['duty'] > 0, 'released at IAM 0.7')
    print(f'   6. [3234] = 0.4 with two fine-correction cells at -3.0: byte [5D07] = 1 and duty 0 from pass {kd} (when the '
          f'scan meets the second cell); [3234] = 0.7: released in one pass')
    # 7. the cap latch byte [5D04] in task order on the shipped image
    e = fresh()
    crs = [(0, 0), (1, 1), (1, 0), (1, 0), (1, 2), (0, 1), (0, 1), (1, 0), (1, 1), (0, 0)]
    got = []
    for a, b in crs:
        e.ram_u8(B_7BE0, a); e.ram_u8(B_7BE1, b)
        one_pass(e, err=100.0)
        x = snap(e)
        got.append((x['capl'], x['cap'], x['duty'] == x['out']))
    ok([g[0] for g in got] == [0, 1, 1, 1, 1, 0, 0, 0, 1, 0] and all(g[2] for g in got)
       and [g[1] == 100.0 for g in got] == [True, True, True, True, True, False, True, True, True, False], f'G7 {got}')
    print(f'   7. ([7BE0], [7BE1]) = {crs}: byte [5D04] = {[g[0] for g in got]}; [5C98] == [5CB4] in every pass; cap [5CBC] '
          f'100.0 except in the two passes that clear the latch (there it is [5CB4])')


# ====================================================================== H  0x028210 status bits -> gate bytes
def section_H():
    d = DEFS.load()
    REC = 0x09A834
    # the record table: 195 records of 20 bytes, 0x09A834 .. 0x09B76F (special_exit_gate_trace.txt X8 / K30).  Every
    # record 0 .. 194 carries 0x0009EF10 or 0x0002BE1x at +12 and 0x01000000 or 0 at +16; the 20 bytes at 0x09B770
    # (000989A4 at +12) do not: another layout starts there.
    NREC = 195
    lay = lambda k: (u32(ROM, REC + 20 * k + 12) in (0x0009EF10, 0x0002BE10, 0x0002BE1A)
                     and u32(ROM, REC + 20 * k + 16) in (0x01000000, 0))
    ok(all(lay(k) for k in range(NREC)) and not lay(NREC) and REC + 20 * NREC == 0x09B770,
       'record table 0x09A834: 195 records')
    FL = (B_9707, B_9718, B_971A, B_9721)

    def run(cells, ad44=1, b36f4=0, b647e=1, b6480=0):
        e = E.Emu(ROM)
        stub_sr(e)
        for i in range(0x100):
            e.ram_u8(0xFFFFAD52 + i, 0)
        for i in range(0x200):
            e.ram_u8(0xFFFF3836 + i, 0)
        for a in range(0xFFFF9704, 0xFFFF9730):
            e.ram_u8(a, 0x5A)
        e.ram_u8(0xFFFFAD44, ad44); e.ram_u8(B_36F4, b36f4); e.ram_u8(0xFFFF647E, b647e); e.ram_u8(0xFFFF6480, b6480)
        for a, m in cells:
            e.ram_u8(a, e.read_u8(a) | m)
        e.call(0x028210, max_steps=2_000_000)
        return tuple(1 if e.read_u8(a) != 0 else 0 for a in FL), e
    base, e0 = run([])
    ok(base == (0, 0, 0, 0), f'no status bit: all four gate bytes 0 ({base})')
    hits = {a: [] for a in FL}
    seen = set()
    for k in range(NREC):
        idx, mask = ROM[REC + 20 * k + 2], ROM[REC + 20 * k + 3]
        code = u16(ROM, REC + 20 * k + 4)
        for arr, cell in (('AD52', 0xFFFFAD52 + idx), ('3836', 0xFFFF3836 + 2 * idx)):
            if mask == 0 or (cell, mask) in seen:
                continue
            seen.add((cell, mask))
            r, _ = run([(cell, mask)])
            for a, x in zip(FL, r):
                if x:
                    hits[a].append((k, arr, idx, mask, code))
    names = {}
    for a in FL:
        for (k, arr, idx, mask, code) in hits[a]:
            nm = [t.name for t in d.at(0x09A770 + k)]
            names[k] = nm[0] if nm else '(no definition)'
    want = {B_9707: {59, 52, 53}, B_971A: {55, 56, 57}}
    for a, ks in want.items():
        got = {k for (k, arr, _, _, _) in hits[a] if arr == '3836'}
        ok(got == ks and all(arr == '3836' for (_, arr, _, _, _) in hits[a]), f'{a:08X}: records {sorted(got)} vs {sorted(ks)}')
    print('H  0x028210 run whole with byte [AD44] = 1, [36F4] = 0, [647E] = 1, one status bit at a time over every (index, '
          f'mask) of the {NREC} records of 0x09A834 (0 .. {NREC - 1}) in both status arrays:')
    for a in FL:
        print(f'   byte [{a & 0xFFFF:04X}] != 0 from:')
        for (k, arr, idx, mask, code) in hits[a]:
            print(f'      record {k:3d}  array 0xFFFF{"AD52" if arr == "AD52" else "3836"} index 0x{idx:02X} mask 0x{mask:02X}  '
                  f'code {code:04X}  {names[k]}')
    ok({k for (k, _, _, _, _) in hits[B_9718]} == {95, 97, 99, 100, 101, 102, 103, 104, 105, 106},
       f'[9718] records {sorted(k for (k, _, _, _, _) in hits[B_9718])}')
    ok({(k, arr) for (k, arr, _, _, _) in hits[B_9721]} == {(112, 'AD52'), (111, 'AD52'), (110, 'AD52'), (107, '3836'), (191, '3836')},
       f'[9721] records {sorted((k, arr) for (k, arr, _, _, _) in hits[B_9721])}')
    # enables: [AD44] == 1 or byte [36F4] in {0xFF, 0xA5}; [9718] also needs NOT ([647E] == 1 and [6480] == 1)
    cell = (0xFFFF3836 + 2 * ROM[REC + 20 * 55 + 2], ROM[REC + 20 * 55 + 3])
    r = {(ad, b36): run([cell], ad44=ad, b36f4=b36)[0][2] for ad in (0, 1, 2) for b36 in (0, 0xFF, 0xA5, 1)}
    ok(all(v == (1 if (ad == 1 or b36 in (0xFF, 0xA5)) else 0) for (ad, b36), v in r.items()), f'[971A] enables {r}')
    c07 = (0xFFFF3836 + 2 * ROM[REC + 20 * 52 + 2], ROM[REC + 20 * 52 + 3])
    r07 = {(ad, b36): run([c07], ad44=ad, b36f4=b36)[0][0] for ad in (0, 1, 2) for b36 in (0, 0xFF, 0xA5, 1)}
    ok(all(v == (1 if (ad == 1 or b36 in (0xFF, 0xA5)) else 0) for (ad, b36), v in r07.items()), f'[9707] enables {r07}')
    c18e = (0xFFFF3836 + 2 * ROM[REC + 20 * 99 + 2], ROM[REC + 20 * 99 + 3])
    r18e = {(ad, b36): run([c18e], ad44=ad, b36f4=b36)[0][1] for ad in (0, 1, 2) for b36 in (0, 0xFF, 0xA5, 1)}
    ok(all(v == (1 if (ad == 1 or b36 in (0xFF, 0xA5)) else 0) for (ad, b36), v in r18e.items()), f'[9718] enables {r18e}')
    c18 = (0xFFFFAD52 + ROM[REC + 20 * 103 + 2], ROM[REC + 20 * 103 + 3])
    r18 = {(x, y): run([c18], b647e=x, b6480=y)[0][1] for x in (0, 1, 2) for y in (0, 1, 2)}
    ok(all(v == (1 if (x == 1 or y == 1) else 0) for (x, y), v in r18.items()), f'[9718] vs [647E] / [6480] {r18}')
    # [9721]: the status bits count only with [AD44] == 1 (not with [36F4] alone)
    c21 = (0xFFFFAD52 + ROM[REC + 20 * 112 + 2], ROM[REC + 20 * 112 + 3])
    r21 = {(ad, b36): run([c21], ad44=ad, b36f4=b36)[0][3] for ad in (0, 1) for b36 in (0, 0xFF)}
    ok(r21 == {(0, 0): 0, (0, 0xFF): 0, (1, 0): 1, (1, 0xFF): 1}, f'[9721] enables {r21}')
    print('   enables: [9707] / [971A] / [9718] need byte [AD44] == 1 or byte [36F4] in {0xFF, 0xA5}; [9721] needs '
          '[AD44] == 1; [9718] also needs byte [647E] == 1 or byte [6480] == 1 (0x020FF6 / 0x021006 return 0)')
    # no latch inside 0x028210 (third decode): ONE emulator kept across calls; each of the four bytes is recomputed on
    # every call and follows its status bit and its enable.  (What sets or holds a status bit is not decoded.)
    seqb = [0, 1, 1, 0, 0, 1, 0]
    for out, (k, arr) in ((B_9707, (52, '3836')), (B_971A, (55, '3836')), (B_9718, (103, 'AD52')), (B_9721, (112, 'AD52'))):
        idx, mask = ROM[REC + 20 * k + 2], ROM[REC + 20 * k + 3]
        c = (0xFFFF3836 + 2 * idx) if arr == '3836' else (0xFFFFAD52 + idx)
        e = E.Emu(ROM)
        stub_sr(e)
        for i in range(0x100):
            e.ram_u8(0xFFFFAD52 + i, 0)
        for i in range(0x200):
            e.ram_u8(0xFFFF3836 + i, 0)
        for a in range(0xFFFF9704, 0xFFFF9730):
            e.ram_u8(a, 0)
        e.ram_u8(0xFFFFAD44, 1); e.ram_u8(B_36F4, 0); e.ram_u8(0xFFFF647E, 1); e.ram_u8(0xFFFF6480, 0)
        e.ram_u8(0xFFFF24F6, 0)
        got = []
        for bit in seqb + [1]:
            e.ram_u8(c, mask if bit else 0)
            e.steps = 0
            e.call(0x028210, max_steps=2_000_000)
            got.append(1 if e.read_u8(out) != 0 else 0)
        e.ram_u8(0xFFFFAD44, 0)                      # the status bit still set, the enable dropped
        e.steps = 0
        e.call(0x028210, max_steps=2_000_000)
        got.append(1 if e.read_u8(out) != 0 else 0)
        ok(got == seqb + [1, 0] and not e.uninit_reads, f'{out:08X} follows its status bit: {got} {sorted(e.uninit_reads)}')
    #   byte [24F6] is the one other RAM cell 0x028210 reads in these runs (028400); five values of it move none of the four
    c07b = (0xFFFF3836 + 2 * ROM[REC + 20 * 52 + 2], ROM[REC + 20 * 52 + 3])
    for v in (0, 1, 2, 0x5A, 0xFF):
        for cells, want in (([], (0, 0, 0, 0)), ([c07b], (1, 0, 0, 0))):
            e = E.Emu(ROM)
            stub_sr(e)
            for i in range(0x100):
                e.ram_u8(0xFFFFAD52 + i, 0)
            for i in range(0x200):
                e.ram_u8(0xFFFF3836 + i, 0)
            for a in range(0xFFFF9704, 0xFFFF9730):
                e.ram_u8(a, 0x5A)
            e.ram_u8(0xFFFFAD44, 1); e.ram_u8(B_36F4, 0); e.ram_u8(0xFFFF647E, 1); e.ram_u8(0xFFFF6480, 0)
            e.ram_u8(0xFFFF24F6, v)
            for a, m in cells:
                e.ram_u8(a, m)
            e.call(0x028210, max_steps=2_000_000)
            ok(tuple(1 if e.read_u8(a) != 0 else 0 for a in FL) == want and not e.uninit_reads, f'[24F6] = {v}')
    print(f'   no latch in 0x028210: one emulator kept across calls, status bit {seqb + [1]} then byte [AD44] = 0 with the bit '
          f'set: each of [9707] [971A] [9718] [9721] = {seqb + [1, 0]} -- recomputed on every call (byte [24F6], the one '
          'other cell read, tried at 0, 1, 2, 0x5A, 0xFF: no effect on the four bytes)')
    en = {k: (ROM[0x09A770 + k], ROM_STOCK[0x09A770 + k]) for k in (52, 53, 59, 55, 56, 57)}
    print(f'   definition switch bytes 0x09A770 + record (20.19c, stock): {en}')


# ====================================================================== K  the fault loop back into the duty (AUDIT)
A_STAT, A_STAT2, A_NT, A_STATE = 0xFFFF3836, 0xFFFFAD52, 0xFFFFADAC, 0xFFFFAE12
B_AE08, B_AE09, B_AD44, B_B71C, B_97F9, W_67EC = 0xFFFFAE08, 0xFFFFAE09, 0xFFFFAD44, 0xFFFFB71C, 0xFFFF97F9, 0xFFFF67EC
W_A87C, W_A87E, B_A880, B_A881, B_A882 = 0xFFFFA87C, 0xFFFFA87E, 0xFFFFA880, 0xFFFFA881, 0xFFFFA882
DTC_REC, DTC_SW, DTC_LISTS = 0x09A834, 0x09A770, 0x0AA3E4


def dtc_bit(k, rom=ROM):
    """(address of the status byte in array 0xFFFF3836, mask) of DTC record k: record bytes +2 (index) and +3 (mask)."""
    return A_STAT + 2 * rom[DTC_REC + 20 * k + 2], rom[DTC_REC + 20 * k + 3]


def dtc_list(n, rom=ROM):
    """the record numbers 0x0A6742 walks for list n: pointer at 0x0AA3E4 + 8n, bytes up to the first >= 0xC3."""
    a, out = u32(rom, DTC_LISTS + 8 * n), []
    while rom[a] < 0xC3:
        out.append(rom[a]); a += 1
    return out


def k_reports(e):
    """stub the report pair and record (kind, record number)."""
    got = []
    e.stub(0x09ED90, fn=lambda em: got.append(('FAIL', em.R[4] & M32)))
    e.stub(0x09EDEC, fn=lambda em: got.append(('PASS', em.R[4] & M32)))
    return got


def m_wgdiag(s, rom=ROM):
    """model of 0x08DA2C (with 0x08DA52, 0x08DA92, 0x08DADE, 0x08DB0C, 0x08DB4E): the write set and the reports."""
    W, rep = {}, []
    st = s.b(B_97F9)
    W[B_A881] = (1, st)                                                    # 08DA2E-08DA36
    en = 1 if (s.b(B_AE09) == 1 and (rom[0x0C474A] != 0 or not dtc_list(70, rom)) and s.w(W_67EC) >= 125) else 0
    W[B_A880] = (1, en)                                                    # 0x08DA52
    old, duty = s.b(B_A882), s.f(DUTY)
    c55, c56 = s.w(W_A87C), s.w(W_A87E)
    sx = lambda v: E.sext(v, 16) & M32
    # 0x08DA92: record 55 counts while 75.0 > duty and the status is 2 or 3
    if en == 0 or not gt(u32(rom, 0x08DBA0), duty):
        c55 = 0; W[W_A87C] = (2, 0)
    elif st in (2, 3):
        c55 = satadd16(c55, 1); W[W_A87C] = (2, c55)
    elif old == 0 and st == 0:
        c55 = 0; W[W_A87C] = (2, 0)
    # 0x08DADE
    if en == 1:
        if sx(c55) >= sx(u16(rom, 0x0D8AB4)):
            rep.append(('FAIL', 55))
        elif old == 0 and st == 0:
            rep.append(('PASS', 55))
    # 0x08DB0C: record 56 counts while NOT (25.0 > duty) and the status is 1
    if en == 0 or gt(u32(rom, 0x08DBB8), duty):
        c56 = 0; W[W_A87E] = (2, 0)
    elif st == 1:
        c56 = satadd16(c56, 1); W[W_A87E] = (2, c56)
    elif old == 0 and st == 0:
        c56 = 0; W[W_A87E] = (2, 0)
    # 0x08DB4E
    if en == 1:
        if sx(c56) >= sx(u16(rom, 0x0D8AB6)):
            rep.append(('FAIL', 56))
        elif old == 0 and st == 0:
            rep.append(('PASS', 56))
    W[B_A882] = (1, st)                                                    # 08DA48-08DA50
    return W, rep


def k_arrays(e):
    for i in range(0x200):
        e.ram_u8(A_STAT + i, 0)
    for arr in (A_STAT2, A_NT, A_STATE):
        for i in range(0x100):
            e.ram_u8(arr + i, 0)
    for a in (0xFFFF9FE2, 0xFFFF9FE4, 0xFFFFAD50, 0xFFFFAD51, 0xFFFFAF3B, 0xFFFFAF5D, 0xFFFFAF5E, 0xFFFF24F6, B_B71C):
        e.ram_u8(a, 0)


def section_K():
    print('K  the fault loop back into the duty (audit pass)')
    # --- bytes: records 55 / 56 / 57 share status byte [386E]; the lists; the two pool floats; the counts; switches
    ok([(ROM[DTC_REC + 20 * k + 2], ROM[DTC_REC + 20 * k + 3], u16(ROM, DTC_REC + 20 * k + 4)) for k in (55, 56, 57)]
       == [(0x1C, 0x01, 0x0245), (0x1C, 0x02, 0x0246), (0x1C, 0x08, 0x0244)], 'records 55 / 56 / 57')
    ok(dtc_bit(57) == (0xFFFF386E, 0x08) and dtc_bit(55) == (0xFFFF386E, 0x01) and dtc_bit(56) == (0xFFFF386E, 0x02), 'bits')
    for r in (ROM, ROM_E, ROM_STOCK):
        ok(dtc_list(70, r) == [] and dtc_list(71, r) == [55, 56] and r[0x0C474A] == 0, 'lists 70 / 71')
        ok(romf(r, 0x08DBA0) == 75.0 and romf(r, 0x08DBB8) == 25.0 and u16(r, 0x0D8AB4) == 5 and u16(r, 0x0D8AB6) == 5,
           'solenoid monitor constants')
        ok([r[DTC_SW + k] for k in (52, 53, 59, 55, 56, 57, 191)] == [1] * 7, 'switch bytes of the MAP / wastegate records')
    for lo, hi in ((0x08DA2C, 0x08DC2C), (0x09ED90, 0x09EE48), (0x0A1CC0, 0x0A2548), (0x0A58D6, 0x0A5AF0),
                   (0x0A6728, 0x0A67CC), (0x03BDBE, 0x03BDC8), (0x0584BE, 0x0584D2), (0x0582D2, 0x0582E0),
                   (DTC_REC, 0x09B770), (0x0AA2E0, 0x0AA664), (0x0D8AA0, 0x0D8AC0), (0x04A03E, 0x04A420)):
        ok(ROM_STOCK[lo:hi] == ROM[lo:hi] == ROM_E[lo:hi], f'{lo:06X}..{hi:06X} differs between images')
    sw = [k for k in range(195) if ROM_STOCK[DTC_SW + k] != ROM[DTC_SW + k]]
    ok(ROM[DTC_SW:DTC_SW + 195] == ROM_E[DTC_SW:DTC_SW + 195] and len(sw) == 34 and {107, 110, 111, 112} <= set(sw)
       and all(ROM_STOCK[DTC_SW + k] == 1 and ROM[DTC_SW + k] == 0 for k in sw), f'switch table differences {sw}')
    print(f'   records 55 / 56 / 57 (codes 0245 / 0246 / 0244): status byte [386E], masks 01 / 02 / 08; inhibit list 70 '
          f'empty, list 71 = {dtc_list(71)}; pool floats 0x08DBA0 = 75.0, 0x08DBB8 = 25.0; counts 0x0D8AB4 / 0x0D8AB6 = 5 / 5; '
          'code, records and lists byte-identical in the three images')
    print(f'   switch table 0x09A770: 34 bytes are 1 in stock and 0 in 20.19c / 20.19e, among them records 107, 110, 111, '
          f'112 (four of the five records behind byte [9721]); the seven of 52 53 59 55 56 57 191 are 1 in all three')
    # --- 0x03BDBE
    for v in (0, 1, 2, 0x80, 0xFF):
        e = E.Emu(ROM); e.ram_u8(CUT, v); e.call(0x03BDBE)
        ok(e.R[0] == (1 if v == 1 else 0) and not e.writes and not e.uninit_reads, f'03BDBE {v}')
    # --- 0x08DBC0: every gate combination
    n = 0
    for b36 in (0, 0xFF, 0xA5, 1):
        for ae in (0, 1, 2):
            for cut in (0, 1, 2):
                for b55, b56 in ((0, 0), (1, 0), (0, 1)):
                    e = E.Emu(ROM); stub_sr(e)
                    for i in range(0x200):
                        e.ram_u8(A_STAT + i, 0)
                    for k, on in ((55, b55), (56, b56)):
                        if on:
                            c, m = dtc_bit(k); e.ram_u8(c, e.read_u8(c) | m)
                    e.ram_u8(B_36F4, b36); e.ram_u8(B_AE08, ae); e.ram_u8(CUT, cut)
                    got = k_reports(e)
                    e.call(0x08DBC0)
                    cover(e, 'dbc0')
                    want = []
                    if b36 not in (0xFF, 0xA5) and ae == 1 and not (b55 or b56):
                        want = [('FAIL', 57)] if cut == 1 else [('PASS', 57)]
                    ok(got == want and not e.uninit_reads and all(a >= 0xFFFFBF00 for a in e.writes),
                       f'08DBC0 {(b36, ae, cut, b55, b56)}: {got} vs {want}')
                    n += 1
    fn_cov('0x08DBC0', 0x08DBC0, 0x08DC14, key='dbc0')
    print(f'   0x08DBC0: {n} gate cases, every instruction executed: reports record 57 as FAILED (0x09ED90) iff byte [7CE8] '
          '== 1 and as PASSED (0x09EDEC) otherwise, and only with byte [36F4] not 0xFF / 0xA5, byte [AE08] == 1 and no '
          'status bit of record 55 or 56 (list 71); no other RAM write')
    # --- the solenoid-circuit monitors 0x08DA2C: model vs ROM
    n = 0
    for _ in range(3000):
        s = St()
        s.b(B_97F9, RNG.choice([0, 0, 1, 2, 3, 4, 0xFF])).b(B_A882, RNG.choice([0, 0, 1, 2, 3]))
        s.b(B_A881, RNG.randrange(256)).b(B_A880, RNG.randrange(256))
        s.b(B_AE09, rb((0, 1, 1, 1))).w(W_67EC, RNG.choice([0, 124, 125, 126, 5000, 0x7FFF, 0x8000, 0xFFFF]))
        s.f(DUTY, RNG.choice(near(F(75.0)) + near(F(25.0)) + [F(0.0), F(80.0), F(50.0), rf(0, 100)]))
        s.w(W_A87C, RNG.choice([0, 1, 3, 4, 5, 6, 0x7FFF, 0xFFFE, 0xFFFF])).w(W_A87E, RNG.choice([0, 1, 3, 4, 5, 6, 0xFFFF]))
        W, rep = m_wgdiag(s)
        e = E.Emu(ROM); stub_sr(e)
        got = k_reports(e)
        s.load(e)
        e.call(0x08DA2C)
        cover(e, 'wgdiag')
        gw = {a: v for a, v in e.writes.items() if a < 0xFFFFBF00}
        ok(gw == expand(W) and got == rep and not e.uninit_reads,
           f'08DA2C: writes {sorted((hex(a), v) for a, v in gw.items())} vs {sorted((hex(a), v) for a, v in expand(W).items())}; '
           f'{got} vs {rep}; {[hex(a) for a in sorted(e.uninit_reads)]}')
        n += 1
    for lo, hi in ((0x08DA2C, 0x08DA52), (0x08DA52, 0x08DA92), (0x08DA92, 0x08DADE), (0x08DADE, 0x08DB0C),
                   (0x08DB0C, 0x08DB4E), (0x08DB4E, 0x08DB7C)):
        fn_cov(f'0x{lo:06X}', lo, hi, key='wgdiag')
    print(f'   0x08DA2C and its five callees: {n} cases model == ROM (exact write set, the reports with their record '
          'numbers), every instruction executed.  Record 55 counts a pass with byte [A881] in {2, 3} only while 75.0 > '
          '[5C98]; record 56 a pass with [A881] == 1 only while NOT (25.0 > [5C98]); 5 counted passes report FAILED')
    # --- the report pair, real: the status bit of array 0xFFFF3836 is set by the first FAILED report and cleared by the
    #     first PASSED report; nothing is written with the switch byte != 1 or byte [B71C] != 0
    def report(fn, k, pre=0, rom=ROM, b71c=0, b36=0):
        e = E.Emu(rom); stub_sr(e); k_arrays(e)
        c, m = dtc_bit(k, rom)
        e.ram_u16(c, (pre << 8) | (~pre & 0xFF))
        e.ram_u8(B_36F4, b36); e.ram_u8(B_B71C, b71c)
        q = []
        e.stub(0x00DCE4, fn=lambda em: q.append(tuple(em.read(em.R[6] + 4 * i, 4) for i in range(3))))
        e.call(fn, regs={4: k}, max_steps=2_000_000)
        return {a: v for a, v in e.writes.items() if a < 0xFFFFBF00}, q, e
    for k in (55, 56, 57, 52, 53, 59):
        c, m = dtc_bit(k)
        idx = ROM[DTC_REC + 20 * k + 2]
        w, q, e = report(0x09ED90, k)
        stv = 0x30 if ROM[DTC_REC + 20 * k + 7] >= 2 else 0x20           # 0A24A6-0A24CC (byte [AF3B] = 0 here)
        ok(w == {c: m, c + 1: ~m & 0xFF, A_STAT2 + idx: m, A_NT + idx: 0, A_STATE + k: stv} and q == [(k, 32, 0)]
           and not e.uninit_reads, f'FAILED report {k}: {[(hex(a), hex(v)) for a, v in sorted(w.items())]} {q}')
        w, q, e = report(0x09EDEC, k, pre=0xFF)
        ok(w == {c: ~m & 0xFF, c + 1: m, A_NT + idx: 0, A_STATE + k: 0x10} and q == [] and not e.uninit_reads,
           f'PASSED report {k}: {[(hex(a), hex(v)) for a, v in sorted(w.items())]} {q}')
        for fn in (0x09ED90, 0x09EDEC):
            ok(report(fn, k, pre=0x55, b71c=1)[0] == {}, f'{fn:06X}({k}) with byte [B71C] = 1 writes nothing')
            alt = bytearray(ROM); alt[DTC_SW + k] = 0
            ok(report(fn, k, pre=0x55, rom=bytes(alt))[0] == {}, f'{fn:06X}({k}) with the switch byte 0 writes nothing')
    for k in (107, 110, 111, 112):
        ok(report(0x09ED90, k)[0] == {} and report(0x09EDEC, k, pre=0xFF)[0] == {}
           and report(0x09ED90, k, rom=ROM_E)[0] == {} and report(0x09ED90, k, rom=ROM_STOCK)[0] != {},
           f'record {k}: no report on 20.19c / 20.19e (switch byte 0), a report on stock')
    print('   0x09ED90(k) / 0x09EDEC(k) real, k = 55 56 57 52 53 59, byte [36F4] = 0: FAILED sets the record bit in word '
          '[0xFFFF3836 + 2 * index] (value : ~value) and in byte [0xFFFFAD52 + index]; PASSED clears the bit of the 3836 '
          'array only; both write nothing with byte [B71C] != 0 or the switch byte 0x09A770 + k != 1 (0x00DCE4 stubbed: '
          'FAILED posts (k, 32, 0) to it).  Records 107 110 111 112: no report on 20.19c / 20.19e, a report on stock')
    # --- 0x09DEAC, the writer of the enable byte [AD44] (called through 0x09DE16 at 04A3B4, before 0x028210)
    EIGHT = (0xFFFF3706, 0xFFFF3708, 0xFFFF370A, 0xFFFF370C, 0xFFFF370E, 0xFFFF3710, 0xFFFF3712, 0xFFFF3714)
    n = 0
    for _ in range(2500):
        s = St()
        m36 = RNG.choice([0, 0, 0, 0, 1, 0xFF, 0xA5])
        b8e98 = RNG.choice([0, 0, 0, 0, 1])
        s.b(B_36F4, m36).b(0xFFFF8E98, b8e98).b(B_65F6, rb()).b(0xFFFFAE0F, rb()).b(0xFFFFA179, RNG.randrange(256))
        s.b(0xFFFF69D3, RNG.randrange(256)).b(0xFFFF69D4, RNG.randrange(256)).b(B_AD44, RNG.choice([0, 1, 1, 2]))
        allge = RNG.random() < 0.5
        for a in EIGHT:
            s.b(a, RNG.choice([3, 4, 0x7F, 0x80, 0xFF]) if allge else RNG.choice([0, 1, 2, 3, 5]))
        anyb = RNG.random() < 0.3
        for i in range(90):
            s.b(A_STAT2 + i, 0)
        if anyb:
            s.b(A_STAT2 + RNG.randrange(90), RNG.choice([1, 0x80]))
        all3 = all(s.b(a) >= 3 for a in EIGHT)
        f, bit0, ad44, r7 = s.b(B_65F6) == 1, s.b(0xFFFFA179) & 1, s.b(B_AD44), 1
        W = {}
        if b8e98 != 0:
            ad44 = 0; W[B_AD44] = (1, 0); W[0xFFFFAD4B] = (1, 0); r7 = 0
        elif m36 == 0xA5:
            W[0xFFFFAD4B] = (1, 3)
        elif m36 == 0xFF:
            if not anyb:
                W[0xFFFFAD4B] = (1, 1 if f else 3); r7 = 0
            elif f:
                W[0xFFFFAD4B] = (1, 1)
            elif s.b(0xFFFFAE0F) == 1:
                W[0xFFFFAD4B] = (1, 4)
            else:
                ad44 = 1; W[B_AD44] = (1, 1); W[0xFFFFAD4B] = (1, 1)
        elif bit0:
            if not all3:
                ad44 = 1; W[B_AD44] = (1, 1)
            W[0xFFFFAD4B] = (1, 2)
        elif not all3:
            ad44 = 1; W[B_AD44] = (1, 1); W[0xFFFFAD4B] = (1, 1)
        else:
            ad44 = 0; W[B_AD44] = (1, 0); W[0xFFFFAD4B] = (1, 1 if f else 0); r7 = 0
        W[0xFFFFAD46] = (1, ad44); W[0xFFFFAD45] = (1, r7)
        if b8e98 == 0:
            W[0xFFFF36EC] = (2, ((ad44 & 0xFF) << 8) | (~ad44 & 0xFF))
        e = E.Emu(ROM); stub_sr(e)
        s.load(e)
        e.call(0x09DEAC)
        cover(e, 'ad44')
        gw = {a: v for a, v in e.writes.items() if a < 0xFFFFBF00}
        ok(gw == expand(W), f'09DEAC: {sorted((hex(a), v) for a, v in gw.items())} vs {sorted((hex(a), v) for a, v in expand(W).items())} '
                           f'm36 {m36:02X} 8E98 {b8e98} all3 {all3} any {anyb} f {f} bit0 {bit0}')
        n += 1
    fn_cov('0x09DEAC', 0x09DEAC, 0x09DF94, key='ad44')
    fn_cov('0x09DE3C', 0x09DE3C, 0x09DEAC, key='ad44')
    fn_cov('0x09E134', 0x09E134, 0x09E154, key='ad44')
    print(f'   0x09DEAC: {n} cases model == ROM, every instruction executed: with byte [8E98] == 0 and byte [36F4] not 0xFF / '
          '0xA5, byte [AD44] := 1 unless ALL EIGHT bytes [3706] [3708] [370A] [370C] [370E] [3710] [3712] [3714] are >= 3; '
          'with all eight >= 3 it is kept when bit 0 of byte [A179] is set and := 0 otherwise; byte [8E98] != 0: := 0')
    # --- the chain in task order on the ROM: 0x03BD38 (32-tick task, twice per pass of the 64-tick one), then of the
    #     64-tick task 0x08DBC0 (04A37E), 0x028210 (04A3C6) and the eight block functions (04A3D8 .. 04A402)
    def chain_emu(rom, **kw):
        e = fresh(rom, **kw)
        k_arrays(e)
        for a in range(0xFFFF7C90, 0xFFFF7D90):
            e.ram_u8(a, 0)
        for a in range(0xFFFFA17E, 0xFFFFA182):
            e.ram_u8(a, 0)
        for a in range(0xFFFF9704, 0xFFFF9730):
            e.ram_u8(a, 0)
        e.ram_u8(B_AD44, 1); e.ram_u8(B_AE08, 1); e.ram_u8(0xFFFF647E, 1); e.ram_u8(0xFFFF6480, 0)
        e.stub(0x00DCE4)
        return e

    def chain_pass(e, mp, cut_calls=2):
        e.ram_f32(MAP, mp)
        for fn in (0x03BD38,) * cut_calls + (0x08DBC0, 0x028210):
            e.steps = 0
            e.call(fn, max_steps=3_000_000)
        one_pass(e)
        return dict(cut=e.read_u8(CUT), cnt=e.read_u8(CUTCNT), st=e.read_u8(0xFFFF386E), dis=e.read_u8(B_971A),
                    duty=e.read_f32(DUTY), p=e.read_f32(PT), i=e.read_f32(IT), fc=e.read_u16(0xFFFF7D80))
    for tag, rom, lo, over in (('20.19c', ROM, 1700.0, 2100.0), ('20.19e', ROM_E, 1600.0, 2100.0), ('stock', ROM_STOCK, 1400.0, 1700.0)):
        e = chain_emu(rom)
        h = [chain_pass(e, lo) for _ in range(20)]
        ok(h[-1]['i'] > 4.0 and h[-1]['duty'] > 50.0 and h[-1]['dis'] == 0 and h[-1]['st'] == 0, f'K chain {tag} before {h[-1]}')
        h += [chain_pass(e, over) for _ in range(40)]
        first = next(k for k, x in enumerate(h) if x['cut'] == 1)
        ok(first == 51 and h[50]['cnt'] == 62 and h[50]['duty'] > 0.0 and h[50]['dis'] == 0
           and h[51] == dict(cut=1, cnt=64, st=0x08, dis=1, duty=0.0, p=0.0, i=0.0, fc=0xFFFF)
           and all(x['duty'] == 0.0 and x['dis'] == 1 and x['i'] == 0.0 for x in h[51:]), f'K chain {tag} cut {h[49:53]}')
        hb = [chain_pass(e, over - 100.0) for _ in range(3)]              # inside the 168 band: the cut and the disable hold
        ok(all(x['cut'] == 1 and x['dis'] == 1 and x['duty'] == 0.0 for x in hb), f'K chain {tag} band {hb}')
        hr = [chain_pass(e, over - 300.0) for _ in range(4)]
        ok(hr[0]['cut'] == 0 and hr[0]['st'] == 0 and hr[0]['dis'] == 0 and hr[0]['duty'] > 40.0 and hr[0]['fc'] == 0
           and abs(hr[0]['i']) < 0.5, f'K chain {tag} release {hr[0]}')
        ok(not e.uninit_reads, f'K chain {tag}: unset RAM read {[hex(a) for a in sorted(e.uninit_reads)][:8]}')
        print(f'   chain on the ROM, {tag}: [620C] at {over:.0f} from pass 21: cut byte [7CE8] = 1 in pass {first + 1} (count 64 after '
              f'two calls of 0x03BD38); in that same pass word [386E] = 0x08F7, byte [971A] = 1, duty {h[first - 1]["duty"]:.3f} -> 0.0, '
              f'P = I = 0.  Held while the cut holds (3 passes at {over - 100:.0f}, inside the 168 band).  First pass at '
              f'{over - 300:.0f}: cut 0, bit cleared, [971A] = 0, duty {hr[0]["duty"]:.3f}, I = {hr[0]["i"]:.4f} (restarted from 0)')
    #     the enables: byte [AD44] != 1 -> the bit is set but [971A] stays 0; byte [AE08] != 1 -> no report, bit stays clear
    for ad44, ae08, wst, wdis in ((0, 1, 0x08, 0), (1, 0, 0x00, 0), (1, 1, 0x08, 1)):
        e = chain_emu(ROM)
        e.ram_u8(B_AD44, ad44); e.ram_u8(B_AE08, ae08)
        for _ in range(36):
            x = chain_pass(e, 2100.0)
        ok(x['cut'] == 1 and x['st'] == wst and x['dis'] == wdis and (x['duty'] == 0.0) == bool(wdis), f'K enables {(ad44, ae08)} {x}')
    #     a hold: the bit is not cleared while 0x08DBC0 is gated off -- byte [AE08] dropped during the cut
    e = chain_emu(ROM)
    for _ in range(36):
        x = chain_pass(e, 2100.0)
    e.ram_u8(B_AE08, 0)
    y = [chain_pass(e, 1500.0) for _ in range(5)]
    ok(x['dis'] == 1 and all(v['cut'] == 0 and v['st'] == 0x08 and v['dis'] == 1 and v['duty'] == 0.0 for v in y), f'K hold {y}')
    e.ram_u8(B_AE08, 1)
    z = chain_pass(e, 1500.0)
    ok(z['st'] == 0 and z['dis'] == 0 and z['duty'] > 40.0, f'K hold released {z}')
    print('   enables: with byte [AD44] != 1 the bit is set but byte [971A] stays 0 (duty not zeroed); with byte [AE08] != 1 '
          'nothing is reported.  HOLD: byte [AE08] dropped while the bit is set -> the cut ends, the bit and [971A] stay 1, '
          'duty 0.0 for 5 passes, until the first pass with [AE08] == 1 again')
    # --- the solenoid monitors, real reports, into the duty: 5 passes of 0x08DA2C with status 2 and a duty under 75
    for stv, k, mask in ((2, 55, 0x01), (3, 55, 0x01), (1, 56, 0x02)):
        e = chain_emu(ROM)
        for a in (B_A880, B_A881, B_A882):
            e.ram_u8(a, 0)
        e.ram_u16(W_A87C, 0); e.ram_u16(W_A87E, 0)
        e.ram_u8(B_AE09, 1); e.ram_u16(W_67EC, 1000); e.ram_u8(B_97F9, 0)
        pre = chain_pass(e, 1700.0)
        ok(25.0 < pre['duty'] < 75.0, f'K monitor pre {pre}')
        e.ram_u8(B_97F9, stv)
        sts = []
        for j in range(6):
            e.steps = 0
            e.call(0x08DA2C, max_steps=2_000_000)
            sts.append(e.read_u8(0xFFFF386E))
        ok(sts == [0, 0, 0, 0, mask, mask], f'K monitor status {stv}: {sts}')
        x = chain_pass(e, 1700.0)
        ok(x['dis'] == 1 and x['duty'] == 0.0 and x['i'] == 0.0, f'K monitor -> duty {x}')
        e.ram_u8(B_97F9, 0)
        sts = []
        for j in range(3):
            e.steps = 0
            e.call(0x08DA2C, max_steps=2_000_000)
            sts.append(e.read_u8(0xFFFF386E))
        ok(sts == [mask, 0, 0], f'K monitor clear {stv}: {sts}')       # PASSED needs status 0 now AND in the pass before
        x = chain_pass(e, 1700.0)
        ok(x['dis'] == 0 and x['duty'] > 25.0, f'K monitor back {x}')
    e = chain_emu(ROM, rq=100.0, rpm=2400.0)                              # a 75.0 duty: record 55 cannot count
    for a in (B_A880, B_A881, B_A882):
        e.ram_u8(a, 0)
    e.ram_u16(W_A87C, 0); e.ram_u16(W_A87E, 0)
    e.ram_u8(B_AE09, 1); e.ram_u16(W_67EC, 1000); e.ram_u8(B_97F9, 2)
    x = chain_pass(e, 760.0)
    ok(x['duty'] == 75.0, f'K 75 {x}')
    for j in range(12):
        e.steps = 0
        e.call(0x08DA2C, max_steps=2_000_000)
    ok(e.read_u8(0xFFFF386E) == 0 and e.read_u16(W_A87C) == 0, 'K: status 2 with a duty of exactly 75.0 never counts')
    print('   0x08DA2C real into the duty: status byte [97F9] = 2 or 3 with the duty under 75 -> record 55 bit at the 5th '
          'pass, status 1 with the duty at 25 or more -> record 56 bit at the 5th pass; next 64-tick pass byte [971A] = 1, '
          'duty 0.0, I = 0; cleared at the 2nd pass with status 0.  With the duty at exactly 75.0 (20.19c, [8558] 100, 2400 '
          'rpm) status 2 never counts')


# ====================================================================== S  getters
def section_S():
    ok(u32(ROM, 0x06423C + 4 * 0x30) == 0x0005D54A and u32(ROM, 0x06423C + 4 * 0x0D) == 0x0005D31E
       and u32(ROM, 0x06423C + 4 * 0x23) == 0x0005D4A6, 'getter table entries 0x30, 0x0D, 0x23')
    n = 0
    for duty in [0.0, 0.195, 0.196, 0.197, 1.0, 39.2, 50.0, 80.0, 99.9, 100.0, 101.0, 150.0, -3.0] + \
                [RNG.uniform(0, 100) for _ in range(100)]:
        e = E.Emu(ROM); e.ram_f32(DUTY, duty); e.call(0x05D54A)
        want = f2u8(F(duty), u32(ROM, 0x05D610), ZERO)
        ok(e.R[0] == want and not e.writes and not e.uninit_reads, f'05D54A {duty}')
        ok(abs(want - max(0.0, min(255.0, math.floor(b2f(F(duty)) / b2f(u32(ROM, 0x05D610)) + 0.5)))) <= 1, 'f2u8')
        n += 1
    e = E.Emu(ROM); e.ram_f32(DUTY, 80.0); e.call(0x05D54A)
    b80 = e.R[0]
    e = E.Emu(ROM); e.ram_f32(MAP, 1794.0); e.call(0x05D31E)
    ok(e.R[0] == 239, f'05D31E 1794 -> {e.R[0]}')
    print(f'S  getter table 0x06423C: index 0x30 = 0x05D54A: r0 = clamp(trunc([5C98] / 0.392 + 0.5), 0, 255) '
          f'({n} cases; 80.0 -> {b80}, x 100/255 = {b80 * 100 / 255:.2f}); index 0x0D = 0x05D31E: [620C] / 7.500635 '
          f'(1794 -> 239); index 0x23 = 0x05D4A6 reads [689C], not the [6898] this block uses')


# ====================================================================== P  what the calibration does
def section_P():
    print('P  calibration effects, ROM runs (0x013D58 real; [6350] = 90, [6364] = 25 (factor 1.0 in every image), [6898] = 760, gates 0, P = I = 0)')
    for tag, rom in (('stock', ROM_STOCK), ('20.19c', ROM), ('20.19e', ROM_E)):
        tb_i = T.read_table(rom, 0x0AA9D4)
        tb_m = T.read_table(rom, 0x0AA9B8)
        lim = romf(rom, 0x014004)
        clipped = over = 0
        mx = 0.0
        for i8, rpm in enumerate(tb_m['axes']['x']):
            for i4, rq in enumerate(tb_m['axes']['y']):
                e = E.Emu(rom)
                s = wg_state(rq=F(rq), rpm=F(rpm), iat=F(25.0))
                s.load(e)
                e.call(0x013D58)
                ok(e.read_f32(CIAT) == 1.0 and e.read_f32(CECT) == 1.0 and e.read_f32(CATM) == 1.0, 'factors 1.0')
                cell_m, cell_i = tb_m['values'][i8][i4], tb_i['values'][i8][i4]
                ok(abs(e.read_f32(MAXV) - cell_m) < 1e-3 and abs(e.read_f32(INITV) - cell_i) < 1e-3, 'cells')
                ok(abs(e.read_f32(MAXC) - min(cell_m, lim)) < 1e-3, f'{tag} limit at {rq},{rpm}')
                ok(abs(e.read_f32(DUTY) - min(cell_i, cell_m, lim)) < 1e-3, f'{tag} duty at {rq},{rpm}')
                mx = max(mx, e.read_f32(DUTY))
                if cell_m > lim:
                    clipped += 1
                if cell_i > min(cell_m, lim):
                    over += 1
        print(f'   {tag:7s} limit 0x014004 = {lim}: {clipped} of {13 * 15} "Max Wastegate Duty_" cells are above it (clipped); '
              f'{over} initial cells exceed their own limit; largest open-loop duty {mx:.3f}')
        if tag == '20.19c':
            ok(clipped > 0, '20.19c has Max cells above 80')
        if tag == 'stock':
            ok(clipped == 0, 'stock has none above 90')
    # the largest target and where the TD gate is open, per rev (sea level, warm)
    for tag, rom in (('stock', ROM_STOCK), ('20.19c', ROM), ('20.19e', ROM_E)):
        tb = T.read_table(rom, 0x0AA9F0)
        lo, hi = romf(rom, 0x0C0BD4), romf(rom, 0x0C0BD8)
        cells = [v for row in tb['values'] for v in row]
        n_open = sum(1 for v in cells if v - 760.0 >= hi)
        n_band = sum(1 for v in cells if lo <= v - 760.0 < hi)
        print(f'   {tag:7s} "Target Boost_" max {max(cells):.0f} ({(max(cells) - 760) * 0.01933677:.2f} psi over 760); TD gate '
              f'{lo:.1f} / {hi:.1f} ({lo * 0.01933677:.2f} / {hi * 0.01933677:.2f} psi): {n_open} of {len(cells)} cells open it, '
              f'{n_band} lie in the hold band')
    # where the integral can sit on its floor: a STATIC map (see floor_map); the emulated corner of G 2c lies inside it
    fm, npts = floor_map()
    for tag in ('stock', '20.19c', '20.19e'):
        h = fm[tag]
        rng = lambda k: (min(x[k] for x in h), max(x[k] for x in h))
        print(f'   {tag:7s} static map (double-precision interpolation, NOT the ROM lookup): initial * A * B * C + P >= 95 with '
              f'[5CA4] >= 0x0C0BD4 at {len(h)} of {npts} grid points: [6898] {rng(0)}, [6624] {rng(1)}, [8558] {rng(2)}')
    ok((670, 2200, 360, 30.0) in fm['20.19c'] and (670, 2300, 360, 30.0) not in fm['20.19c'],
       'static map agrees with the two emulated 20.19c points of G 2c')
    ok(fm['20.19c'] == fm['20.19e'] and all(x[0] <= 670 and x[2] >= 360 and 2175 <= x[1] <= 2300 for x in fm['20.19c']),
       '20.19c / 20.19e: the static region is the corner [6898] <= 670, [8558] >= 360, 2175..2300 rpm')
    ok((760, 2000, 350, 60.0) in fm['stock'] and any(x[0] == 760 for x in fm['stock']) and len(fm['stock']) > 20 * len(fm['20.19c']),
       'stock: the static region is wide and includes sea level')


def floor_map():
    """STATIC map, not emulation: the tables read with scripts/desc_types.py and interpolated in double precision
    (the ROM lookups run in float32, so a point on an edge can differ).  Where can initial * A * B * C + P reach 95
    -- the condition for the integral to sit on its -90 floor (G 2b / 2c) -- at an error just under the negative
    activation, with the engine-speed gate open (>= 1900) and the target gate at least holdable ([5CA4] >= 0x0C0BD4)?
    Grid: [6898] 440..760 step 10, [6624] 1900..3000 step 25, [8558] 200..370 step 10, [6364] 10 / 30 / 60, [6350] 90."""
    def lk2s(tb, xq, yq):
        return interp(tb['axes']['x'], [interp(tb['axes']['y'], row, yq) for row in tb['values']], xq)

    def lk1s(tb, xq):
        return interp(tb['axes']['x'], tb['values'], xq)
    out = {}
    for tag, rom in (('stock', ROM_STOCK), ('20.19c', ROM), ('20.19e', ROM_E)):
        ini, ta, tb_, tc = (T.read_table(rom, r) for r in (0x0AA9D4, 0x0AA980, 0x0AA888, 0x0AA8B0))
        tg, ga, gi, ge = (T.read_table(rom, r) for r in (0x0AA9F0, 0x0AA99C, 0x0AA974, 0x0AA900))
        tp, tpi = T.read_table(rom, 0x0AA914), T.read_table(rom, 0x0AA8C4)
        lo, neg = romf(rom, 0x0C0BD4), romf(rom, 0x0C0BDC)
        hits = []
        for iat in (10.0, 30.0, 60.0):
            b, pmax = lk1s(tb_, iat), lk1s(tp, neg - 0.01) * lk1s(tpi, iat)
            c, fi, fe = lk1s(tc, 90.0), lk1s(gi, iat), lk1s(ge, 90.0)
            for atm in range(440, 761, 10):
                for rpm in range(1900, 3001, 25):
                    a, fa = lk2s(ta, rpm, atm), lk2s(ga, rpm, atm)
                    for rq in range(200, 371, 10):
                        if lk2s(ini, rpm, rq) * a * b * c + pmax >= 95.0 and lk2s(tg, rpm, rq) * fa * fi * fe - atm >= lo:
                            hits.append((atm, rpm, rq, iat))
        out[tag] = hits
    return out, 3 * len(range(440, 761, 10)) * len(range(1900, 3001, 25)) * len(range(200, 371, 10))


# ====================================================================== Z  three images
CODE = [(0x013830, 0x014274), (0x03BD38, 0x03BDF8), (0x005A80, 0x005C84), (0x00EE5C, 0x00EFA4), (0x05D31E, 0x05D334),
        (0x05D54A, 0x05D560), (0x0582AC, 0x0582D2), (0x0281DC, 0x0281F6), (0x05EAA2, 0x05EAAE), (0x02F8FE, 0x02F908),
        (0x022F92, 0x022F9C), (0x02997C, 0x02999C), (0x0297D0, 0x0297E0), (0x029A00, 0x029A10), (0x0298B4, 0x0298C4),
        (0x022CF4, 0x022CFE), (0x03AB20, 0x03AB2A), (0x01CF16, 0x01CF22), (0x046ACC, 0x046AE2), (0x028210, 0x029750),
        (0x03D2FC, 0x03D45A), (0x0AA888, 0x0AAA0C), (0x0ADA24, 0x0ADA40)]


def section_Z():
    print('Z  stock / 20.19c / 20.19e')
    for lo, hi in CODE:
        ds = [a for a in range(lo, hi) if ROM_STOCK[a] != ROM[a]]
        de = [a for a in range(lo, hi) if ROM_E[a] != ROM[a]]
        if (lo, hi) == (0x013830, 0x014274):
            ok(ds == [0x014005] and de == [], f'code {lo:06X}: stock diffs {[hex(a) for a in ds]}')
        else:
            ok(not ds and not de, f'{lo:06X}..{hi:06X} differs: {[hex(a) for a in ds][:5]} {[hex(a) for a in de][:5]}')
    print('   code and records identical in the three images over every function and record used; the one differing '
          'byte in 0x013830..0x014274 is 0x014005, inside the pool literal 0x014004 (stock 90.0, 20.19c / 20.19e 80.0)')
    print('   scalar                                                              stock        20.19c       20.19e')
    for a, (kind, name) in sorted(SCAL.items()):
        vals = [{'u8': r[a], 'u16': u16(r, a), 'f32': round(romf(r, a), 4)}[kind] for r in (ROM_STOCK, ROM, ROM_E)]
        mark = '' if vals[0] == vals[1] == vals[2] else '   <-- differs'
        print(f'   0x{a:06X} {kind:3s} {(name or "(no definition)")[:52]:52s} {vals[0]!s:>12} {vals[1]!s:>12} {vals[2]!s:>12}{mark}')
    ok(romf(ROM, 0x0C0BD4) == romf(ROM_E, 0x0C0BD4) and romf(ROM_STOCK, 0x0C0BD4) == 210.0, 'TD target gate values')
    print('   record     definition                                                 stock vs 20.19c   20.19e vs 20.19c')
    for rec, (dp, name) in sorted(RECS.items()):
        a = T.read_table(ROM, rec)
        st = 'same' if T.read_table(ROM_STOCK, rec) == a else 'DIFFERS'
        ev = 'same' if T.read_table(ROM_E, rec) == a else 'DIFFERS'
        print(f'   0x{rec:06X}   {(name or "(no definition)")[:56]:56s} {st:>10}        {ev:>10}')
    exp_e = {0x0AA9D4, 0x0AA9B8, 0x0AA9F0}
    got_e = {rec for rec in RECS if T.read_table(ROM_E, rec) != T.read_table(ROM, rec)}
    ok(got_e == exp_e, f'20.19e differs from 20.19c in {sorted(hex(x) for x in got_e)}')
    same_s = {rec for rec in RECS if T.read_table(ROM_STOCK, rec) == T.read_table(ROM, rec)}
    ok(same_s == {0x0AA950, 0x0AA95C, 0x0AA968, 0x0AA900}, f'stock == 20.19c only in {sorted(hex(x) for x in same_s)}')


# ====================================================================== U  the independent audit (2026-11-29)
def section_U():
    """AUDIT: the duty's diagnostic consumers 0x08DA92 / 0x08DADE / 0x08DB0C / 0x08DB4E (callees of 0x08DA2C) and
    the loop through 0x09ED90 and 0x028210 back to byte [971A]; the 2400 rpm start of the G2c corner; the 5.0 ..
    5.17 error band below a duty of 5; runner modes 1-3 holding P and I; the fuel cut's saturation and NaN."""
    A87C, A87E, A880, A881, A882 = 0xFFFFA87C, 0xFFFFA87E, 0xFFFFA880, 0xFFFFA881, 0xFFFFA882
    lim = (u16(ROM, 0x0D8AB4), u16(ROM, 0x0D8AB6))
    ok(lim == (5, 5) and romf(ROM, 0x08DBA0) == 75.0 and romf(ROM, 0x08DBB8) == 25.0, f'monitor constants {lim}')
    for r in (ROM_STOCK, ROM_E):
        ok(r[0x08DA2C:0x08DBC0] == ROM[0x08DA2C:0x08DBC0] and (u16(r, 0x0D8AB4), u16(r, 0x0D8AB6)) == lim
           and all(r[0x09A770 + k] == 1 for k in (55, 56, 57)), 'monitor bytes / limits / enables in the three images')

    def mon(duty, a880, a881, a882, lo, hi):
        e = E.Emu(ROM); stub_sr(e)
        rep = []
        e.stub(0x09ED90, fn=lambda em: rep.append(('set', em.R[4])))
        e.stub(0x09EDEC, fn=lambda em: rep.append(('clr', em.R[4])))
        e.ram_f32(DUTY, duty); e.ram_u16(A87C, lo); e.ram_u16(A87E, hi)
        e.ram_u8(A880, a880); e.ram_u8(A881, a881); e.ram_u8(A882, a882)
        for fn in (0x08DA92, 0x08DADE, 0x08DB0C, 0x08DB4E):
            e.steps = 0; e.call(fn)
            cover(e, fn)
        ok(not e.uninit_reads, f'U1 unset read {e.uninit_reads}')
        return e.read_u16(A87C), e.read_u16(A87E), rep

    def model(duty, a880, a881, a882, lo, hi):
        if a880 == 0 or not (75.0 > duty): lo2 = 0
        elif a881 in (2, 3): lo2 = min(lo + 1, 0xFFFF)
        elif a882 != 0: lo2 = lo
        elif a881 == 0: lo2 = 0
        else: lo2 = lo
        rep = []
        if a880 == 1:
            if lo2 >= lim[0]: rep.append(('set', 55))
            elif a882 == 0 and a881 == 0: rep.append(('clr', 55))
        if a880 == 0 or 25.0 > duty: hi2 = 0
        elif a881 == 1: hi2 = min(hi + 1, 0xFFFF)
        elif a882 != 0: hi2 = hi
        elif a881 == 0: hi2 = 0
        else: hi2 = hi
        if a880 == 1:
            if hi2 >= lim[1]: rep.append(('set', 56))
            elif a882 == 0 and a881 == 0: rep.append(('clr', 56))
        return lo2, hi2, rep
    n = 0
    for duty in (0.0, 24.99, 25.0, 50.0, 74.99, 75.0, 80.0, 100.0):
        for a880 in (0, 1, 2):
            for a881 in (0, 1, 2, 3, 4):
                for a882 in (0, 1, 3):
                    for lo in (0, 3, 4, 0xFFFF):
                        for hi in (0, 4, 9):
                            got, want = mon(duty, a880, a881, a882, lo, hi), model(duty, a880, a881, a882, lo, hi)
                            ok(got == want, f'U1 {duty} {a880} {a881} {a882} {lo} {hi}: {got} vs {want}')
                            n += 1
    ok(n == 4320, 'U1 case count')

    def loop(seq, ad44=1):
        """0x08DA92 .. 0x08DB4E with 0x09ED90 / 0x09EDEC REAL, then 0x028210, on one emulator.  [A882] is set to
        this call's [A881] after the four, as 0x08DA2C does (08DA48 .. 08DA50).  0x002EDC (task activation,
        ldc sr) is stubbed."""
        e = E.Emu(ROM); stub_sr(e); e.stub(0x002EDC, r0=0)
        for i in range(0x100):
            e.ram_u8(0xFFFFAD52 + i, 0)
        for i in range(0x200):
            e.ram_u8(0xFFFF3836 + i, 0)
        for a in range(0xFFFF9704, 0xFFFF9730):
            e.ram_u8(a, 0x5A)
        e.ram_u8(0xFFFFAD44, ad44); e.ram_u8(B_36F4, 0); e.ram_u8(0xFFFF647E, 1); e.ram_u8(0xFFFF6480, 0)
        e.ram_u16(A87C, 0); e.ram_u16(A87E, 0); e.ram_u8(A880, 1); e.ram_u8(A882, 0)
        out = []
        for duty, a881 in seq:
            e.ram_f32(DUTY, duty); e.ram_u8(A881, a881)
            for fn in (0x08DA92, 0x08DADE, 0x08DB0C, 0x08DB4E, 0x028210):
                e.steps = 0; e.call(fn, max_steps=2_000_000)
            e.ram_u8(A882, a881)
            out.append(e.read_u8(B_971A))
        ok(set(e.uninit_reads) <= {0xFFFF24F6, 0xFFFF4579, 0xFFFF457B, 0xFFFF5B94, 0xFFFFB71C, 0xFFFFBEC8},
           f'U2 unset reads {sorted(hex(a) for a in e.uninit_reads)}')
        return out
    r70 = loop([(70.0, 2)] * 6)
    r80 = loop([(80.0, 2)] * 6)
    r30 = loop([(30.0, 1)] * 6)
    r20 = loop([(20.0, 1)] * 6)
    rad = loop([(70.0, 2)] * 6, ad44=0)
    ok(r70 == [0, 0, 0, 0, 1, 1] and r30 == [0, 0, 0, 0, 1, 1] and r80 == [0] * 6 and r20 == [0] * 6 and rad == [0] * 6,
       f'U2 {r70} {r80} {r30} {r20} {rad}')
    hold = loop([(70.0, 2)] * 6 + [(0.0, 1)] * 3 + [(70.0, 3)] * 2 + [(0.0, 0)] * 3)
    ok(hold == [0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0], f'U3 {hold}')
    print('U  AUDIT.  0x08DA92 / 0x08DADE / 0x08DB0C / 0x08DB4E (callees of 0x08DA2C, task 0x04907C) == model in '
          f'{n} cases: duty < 75 with [97F9] 2 / 3 counts toward record 55, duty >= 25 with [97F9] == 1 toward 56, '
          f'report at a count of {lim[0]}.')
    print(f'   U2 loop with 0x09ED90 / 0x09EDEC / 0x028210 real, byte [971A] per call: duty 70 [97F9] 2 {r70}; duty 80 '
          f'{r80}; duty 30 [97F9] 1 {r30}; duty 20 {r20}; [AD44] 0 {rad}')
    print(f'   U3 hold: [97F9] 2 x6, 1 x3 (duty 0), 3 x2, 0 x3 -> [971A] {hold} (cleared at the 2nd call with 0)')

    # U4 the G2c 2200 rpm corner starts from two steps below 0
    for rom in (ROM, ROM_E):
        ec = fresh(rom, rpm=2400.0, rq=360.0, atm=670.0)
        for k in range(3):
            one_pass(ec, err=4.0)
        i3 = snap(ec)['i']
        ok(-0.0398 < i3 < -0.0396, f'U4 I after the three 2400 rpm passes {i3}')
    print(f'   U4 the G2c course opens the gate with three passes at 2400 rpm: I = {i3} when the 2200 rpm passes start')

    # U5 the 5.0 .. 5.17 band of 0x013B98
    def td(err, duty, rom=ROM):
        e = E.Emu(rom); stub_sr(e)
        for a in range(0xFFFF5C98, 0xFFFF5D1C):
            e.ram_u8(a, 0)
        for a, v in ((ERR, err), (TREL, 1000.0), (IT, 1.0), (IAT, 30.0), (RPM, 4000.0), (DUTY, duty), (MAXC, 80.0)):
            e.ram_f32(a, v)
        e.steps = 0; e.call(0x013B98)
        return e.read_f32(IT)
    band = {(er, du): td(er, du) for er in (4.99, 5.0, 5.1, 5.2) for du in (3.0, 6.0)}
    ok(band[(4.99, 3.0)] == 1.0 and band[(5.0, 3.0)] > 1.0 and band[(5.1, 3.0)] > 1.0 and band[(5.0, 6.0)] < 1.0
       and band[(5.1, 6.0)] < 1.0 and band[(5.2, 3.0)] > 1.0 and band[(5.2, 6.0)] > 1.0, f'U5 {band}')
    ok(td(2.0, 3.0, ROM_STOCK) == 1.0 and td(2.0, 6.0, ROM_STOCK) == 1.0, 'U5 stock: nothing between 0 and 5')
    print('   U5 0x013B98, I from 1.0, previous limit 80: ' +
          ', '.join(f'E {er} duty {du} -> {v:.5f}' for (er, du), v in band.items()))

    # U6 runner mode 3 (then 1) hold P and I
    e = fresh()
    for k in range(30):
        one_pass(e, err=100.0)
    s0 = snap(e)
    e.ram_u8(B_96A8, 1); e.ram_u8(B_8F1E, 4)
    hist = []
    for k in range(30):
        one_pass(e, err=-50.0); hist.append(snap(e))
    ok(all(h['i'] == s0['i'] == 5.0 and h['p'] == s0['p'] and h['err'] == s0['err'] for h in hist)
       and [h['duty'] for h in hist[:24]] == [0.0] * 23 + [100.0], f'U6 mode 3 {hist[-1]}')
    e.ram_u8(B_96A8, 0)
    one_pass(e, err=-50.0); s1 = snap(e)
    ok(s1['i'] < 5.0 and s1['p'] < 0.0, f'U6 first normal pass {s1}')
    e.ram_u8(B_TEST, 90); e.ram_f32(TESTD, 150.0)
    one_pass(e, err=+50.0); s2 = snap(e)
    ok(s2['duty'] == 100.0 and s2['i'] == s1['i'] and s2['p'] == s1['p'] and s2['on'] == 10000, f'U6 mode 1 {s2}')
    print(f'   U6 mode 3 for 30 passes: I {hist[-1]["i"]} and P {hist[-1]["p"]:.4f} held; first normal pass after a phase '
          f'of 100: I {s1["i"]:.4f}; mode 1 with [5C9C] 150: duty 100, I and P held')

    # U7 fuel cut: saturation and NaN [620C]
    def cut(maps):
        e = E.Emu(ROM); stub_sr(e)
        for a in range(0xFFFF7C90, 0xFFFF7D90):
            e.ram_u8(a, 0)
        for a in range(0xFFFFA17E, 0xFFFFA182):
            e.ram_u8(a, 0)
        e.ram_f32(ATM, 760.0); e.ram_f32(RPM, 4000.0); e.ram_u8(B_9707, 0)
        out = []
        for mp in maps:
            e.write(MAP, 4, mp)
            e.steps = 0; e.call(0x03BD38)
            out.append((e.read_u8(CUTST), e.read_u8(CUTCNT), e.read_u8(CUT), e.read_u16(0xFFFF7D80)))
        return out
    c = cut([F(2100.0)] * 300)
    ok(c[-1] == (1, 255, 1, 0xFFFF) and next(i for i, x in enumerate(c, 1) if x[1] == 255) == 255, f'U7 sat {c[-1]}')
    c = cut([0x7FC00000] * 70)
    ok(c[0][:3] == (1, 1, 0) and c[61][2] == 0 and c[62] == (1, 63, 1, 0xFFFF), f'U7 NaN {c[62]}')
    print('   U7 0x03BD38: 300 passes over the limit -> count 255 from pass 255, cut held; [620C] NaN -> state 1, cut '
          'from pass 63')


SECTIONS = [('T', section_T), ('A', section_A), ('B', section_B), ('C', section_C), ('D', section_D), ('E', section_E),
            ('F', section_F), ('G', section_G), ('H', section_H), ('K', section_K), ('S', section_S), ('U', section_U), ('P', section_P),
            ('Z', section_Z)]


def main():
    want = set(sys.argv[1:]) - {'FULL'}
    for name, fn in SECTIONS:
        if want and name not in want:
            continue
        fn()
        sys.stdout.flush()
    print(f'\nOK  {CHECKS[0]} asserted checks, exit 0')


if __name__ == '__main__':
    main()
