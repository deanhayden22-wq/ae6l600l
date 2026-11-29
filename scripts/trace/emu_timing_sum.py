#!/usr/bin/env python3
"""Emulation of the ignition timing sum 0x03F368 and the base-map blend 0x04004A (function programme batch 6).

    python3 scripts/trace/emu_timing_sum.py          # exits 0; prints inputs -> outputs and asserts every contract

Stubs: only the critical-section pair 0x00317C / 0x003190 used inside 0x0BDBCC (the emulator raises on ldc sr).
Self-contained apart from scripts/sh2e_emu.py (the emulator), scripts/desc_types.py (table reader, used only as an
independent cross-check of the ROM lookups) and scripts/mapping/function_census.py (CFG register propagation for
the writer scan).  Reference bin rom/AE5L600L 20g rev 20.19c.bin; stock and 20.19e are opened for the
calibration comparison.  Deterministic (fixed seed).

Every contract in disassembly/analysis/timing_sum_trace.txt is checked here by running the ROM code, with its
real callees, against a Python model written from the listing:

  test_calibration   every scalar / table the trace quotes, in the three bins
  test_F368          0x03F368 whole: every path, every output cell, exact write set, 3 ROM images
  test_sum_terms     the sixteen terms one at a time (sign), the per-cylinder terms, the mode adders
  test_clamps        the three clamp stages and the two subtractions, with crossed bounds
  test_counters      the [7F01] / [7F02] down-counters and the 0x0D2A0C chain over sequences (the window is AT MOST
                     10 calls)
  test_04004A        0x04004A whole: axis select, four maps, both blends, filter, [7F0C]; 3 ROM images
  test_04004A_seq    the filter and the k blend over sequences of passes with state carried
  test_writers       each term's writer run whole (contract of the term table)
  test_modes         the bytes that choose a path ([8F24] keep-alive, [62F8]) and the [803C] writer
  test_ssm           the SSM getters / setters and their table slots
  test_pass          SUBSET passes (17 functions, k seeded 1.0, the [8258] writer not run): base map + coolant +
                     intake-air against the definition tables; the per-gear term; [90A8] / [7F3C] on [7F0C]
  test_full_slice    FULL-SLICE passes: all 54 calls of task 0x04AA58 from 04AB28 to 04AC66 (read from the bytes)
                     plus the writers of the other tasks -> the logged byte; the k = 0 state; [90A8] through [8258]
  test_scan          writer scan (CFG constant propagation; a lower bound) of the cells of the sum
  test_audit         AUDIT: 0x02BB10 (the reader of [7EA0..7EAC]) and the [6BE5] store of 0x02B334; new inputs
                     for 0x03F368 / 0x04004A; the span that makes the [7F48] filter mean unreachable in the tune

Settled 2026-11-29 after an adversarial review (REVIEW HISTORY in the trace).  The cases that review added draw from
a private random generator (class private_rng), so every randomised case of the original tests is unchanged.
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
RNG = random.Random(0x03F368)
NCASES = {}
K6965 = b2f(0x428B4CCC)          # the literal at 0x03FB84 (69.64999)


class private_rng:
    """cases added on 2026-11-29 (REVIEW HISTORY) draw from their own generator, so that every randomised case of
    the original tests -- and every count the trace quotes from them -- stays exactly as it was"""

    def __init__(self, seed, burn=0):
        self.seed, self.burn = seed, burn

    def __enter__(self):
        global RNG
        self.saved = RNG
        RNG = random.Random(self.seed)

    def __exit__(self, *exc):
        global RNG
        RNG = self.saved
        for _ in range(self.burn):          # the 32-bit draws the replaced original code made at this point
            RNG.getrandbits(32)
        return False


def A(x):
    return 0xFFFF0000 | x


def count(k, n=1):
    NCASES[k] = NCASES.get(k, 0) + n


def u8(rom, a):
    return rom[a]


def u16(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


def u32(rom, a):
    return struct.unpack_from('>I', rom, a)[0]


def f32(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def q(x):
    """a Python float as the RAM holds it (float32, denormals flushed)"""
    return b2f(f2b(x))


def sx16(v):
    v &= 0xFFFF
    return (v | 0xFFFF0000) if v & 0x8000 else v


def close(a, b, tol=2e-6):
    if isinstance(a, float) and math.isnan(a):
        return isinstance(b, float) and math.isnan(b)
    return abs(a - b) <= tol * max(1.0, abs(a), abs(b))


# ------------------------------------------------------------------ float model (exact, rounded toward zero)
def fgt(x, y):
    """fcmp/gt FRm,FRn with FRn = x, FRm = y: T = (x > y); false when either is NaN"""
    return x > y


def rz(qv, fallback):
    if not math.isfinite(fallback) or qv == 0:
        return b2f(f2b(fallback))
    return b2f(E.rz_bits(qv))


def add(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return x + y
    return rz(Fraction(x) + Fraction(y), x + y)


def sub(x, y):
    return add(x, -y)


def mul(x, y):
    if not (math.isfinite(x) and math.isfinite(y)):
        return x * y
    return rz(Fraction(x) * Fraction(y), x * y)


def fmac(acc, a, b):
    """fmac fr0,FRm,FRn: FRn = fr0 * FRm + FRn, rounded once (the emulator's fused form)"""
    if not (math.isfinite(acc) and math.isfinite(a) and math.isfinite(b)):
        return acc + a * b
    return rz(Fraction(a) * Fraction(b) + Fraction(acc), acc + a * b)


def fmin(a, b):     # 0x0BE970: fr4 = a, fr5 = b -> a if b > a else b
    return a if fgt(b, a) else b


def fmax(a, b):     # 0x0BE960: fr4 = a, fr5 = b -> a if a > b else b
    return a if fgt(a, b) else b


def clamp(x, lo, hi):   # 0x0BE56C: fr4 = x, fr5 = lo, fr6 = hi; the LOW test comes first
    if not fgt(x, lo):
        return lo
    if fgt(hi, x):
        return x
    return hi


def outside(x, c, w):   # 0x0BE608: 1 when x is outside [c - w, c + w]
    return 1 if (fgt(sub(c, w), x) or fgt(x, add(c, w))) else 0


def lag(a, b, k, eps):  # 0x0BEA40: fr4 = a (target), fr5 = b (fed back), fr6 = k, fr7 = eps
    if not math.isfinite(b):
        return a
    r = fmac(a, sub(1.0, k), sub(b, a))
    return a if fgt(eps, abs(sub(a, r))) else r


# ------------------------------------------------------------------ ROM callees used by the models ("real callees")
_LK = {}


def lookup1(rom, rec, x):
    """0x0BE830 run from ROM: r4 = record, fr4 = x -> fr0"""
    key = (id(rom), rec, f2b(x))
    if key not in _LK:
        e = E.Emu(rom)
        e.call(0x0BE830, regs={4: rec}, fregs={4: x})
        _LK[key] = e.fr(0)
    return _LK[key]


def lookup2(rom, rec, x, y):
    """0x0BE8E4 run from ROM: r4 = record, fr4 = x (the +4 axis), fr5 = y (the +8 axis) -> fr0"""
    key = (id(rom), rec, f2b(x), f2b(y))
    if key not in _LK:
        e = E.Emu(rom)
        e.call(0x0BE8E4, regs={4: rec}, fregs={4: x, 5: y})
        _LK[key] = e.fr(0)
    return _LK[key]


def lookup_u8(rom, rec, x):
    """0x0BE874 run from ROM (fixed uint8 cells): r4 = record, fr4 = x -> r0"""
    e = E.Emu(rom)
    e.call(0x0BE874, regs={4: rec}, fregs={4: x})
    return e.R[0] & 0xFF


def interp1(rom, rec, x):
    """independent 1-D check through desc_types (double arithmetic; compare with a tolerance only)"""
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


# ------------------------------------------------------------------ emulator harness
SENT = {8: 0x88888888, 9: 0x99999999, 10: 0xAAAAAAAA, 11: 0xBBBBBBBB, 12: 0xCCCCCCCC, 13: 0xDDDDDDDD,
        14: 0xEEEEEEEE}
FSENT = {12: 0x3F8CCCCD, 13: 0x40133333, 14: 0x40566666, 15: 0x408CCCCD}
GBR_SENT = 0xFFFF1234
STACK_FLOOR = 0xFFFFB000        # every write at or above this is the callee's stack


def new_emu(rom, cells):
    """cells: {address: float | ('b', v) | ('w', v)}"""
    e = E.Emu(rom)
    e.stub(0x00317C, r0=0)          # critical-section enter (the emulator raises on ldc sr; rtos_core_trace.txt)
    e.stub(0x003190)                # leave
    for a, v in cells.items():
        if isinstance(v, tuple):
            (e.ram_u8 if v[0] == 'b' else e.ram_u16)(a, v[1])
        else:
            e.ram_f32(a, v)
    return e


def run(e, entry, check_saved=True, stop_at=()):
    regs = {i: RNG.getrandbits(32) for i in range(8)}
    regs.update(SENT)
    for i in range(12):
        e.FR[i] = RNG.getrandbits(32)
    for i, v in FSENT.items():
        e.FR[i] = v
    e.gbr = GBR_SENT
    r = e.call(entry, regs=regs, stop_at=stop_at)
    if not stop_at:
        assert r == 'return'
        if check_saved:
            for i, v in SENT.items():
                assert e.R[i] == v, '%06X: r%d not preserved' % (entry, i)
            assert e.R[15] == E.STACK_TOP, 'r15 not restored'
            assert e.gbr == GBR_SENT, 'GBR not restored'
            for i, v in FSENT.items():
                assert e.FR[i] == v, '%06X: fr%d not preserved' % (entry, i)
    return r


def ram_writes(e):
    return {a for a in e.writes if a < STACK_FLOOR}


def cellset(cells):
    s = set()
    for a, n in cells:
        s |= {a + i for i in range(n)}
    return s


def patched(rom, edits):
    img = bytearray(rom)
    for a, b in edits.items():
        img[a:a + len(b)] = b
    return bytes(img)


def F(x):
    return struct.pack('>f', x)


# ================================================================== 0x03F368: model written from the listing
F368_F = (0x6624, 0x62F8, 0x65FC, 0x6350, 0x7F68, 0x7FBC, 0x7F0C, 0x8258, 0x7EDC, 0x7F1C, 0x8260, 0x81F0,
          0x81DC, 0x81E0, 0x81E4, 0x81E8, 0x7F6C, 0x7F74, 0x8000, 0x81EC, 0x8028, 0x8038, 0x803C, 0x805C,
          0x8084, 0x80B4, 0x80C4, 0x80E8, 0x80F0, 0x8088, 0x808C, 0x8090, 0x8094, 0x80B8, 0x80DC, 0x7EE0,
          0x7EC0, 0x7EC4, 0x7EC8, 0x7EE4)
F368_B = (0x8F16, 0x8F24, 0x85D7, 0x5BE3, 0x65BF, 0x7D18, 0x8F22, 0x7F01, 0x7F02, 0x7F03, 0x7F04)
# the sixteen terms in the order 0x03F618 .. 0x03F674 adds them, with their signs
SUM16 = ((0x7F0C, +1), (0x7F68, +1), (0x7F6C, +1), (0x7F74, +1), (0x7FBC, -1), (0x8000, -1), (0x81EC, +1),
         (0x8028, +1), (0x8038, -1), (0x803C, +1), (0x805C, +1), (0x8084, -1), (0x80B4, +1), (0x80C4, +1),
         (0x80E8, -1), (0x80F0, +1))
OUT9 = (0x7E90, 0x7E94, 0x7E98, 0x7E9C)     # logged cells (cylinder slots 0..3)
OUTA = (0x7EA0, 0x7EA4, 0x7EA8, 0x7EAC)     # second output set
OUTB = (0x7EB0, 0x7EB4, 0x7EB8, 0x7EBC)     # slot totals minus min([7EC0], [7EC4])


def model_F368(c, rom):
    """c: {0xNNNN: value}; returns (outputs {0xNNNN: value}, path name, slot totals S)"""
    g = c.get
    x, a62f8, spd, ect = g(0x6624), g(0x62F8), g(0x65FC), g(0x6350)
    t68, tbc, base = g(0x7F68), g(0x7FBC), g(0x7F0C)
    mode = g(0x8F16) & 0xFF
    out = {}
    # --- the two down-counters (03F3C6 .. 03F432)
    cnt1, cnt2 = g(0x7F01) & 0xFF, g(0x7F02) & 0xFF
    b5be3, b65bf = g(0x5BE3) & 0xFF, g(0x65BF) & 0xFF
    if b5be3 == 1:
        cnt1 = 0
        out[0x7F01] = cnt1
    elif (g(0x7F03) & 0xFF) == 1:
        cnt1 = rom[0x0D2974]
        out[0x7F01] = cnt1
    elif cnt1 > 0:
        cnt1 = (cnt1 - 1) & 0xFF
        out[0x7F01] = cnt1
    out[0x7F03] = b5be3
    if b65bf == 1:
        cnt2 = 0
        out[0x7F02] = cnt2
    elif (g(0x7F04) & 0xFF) == 1:
        cnt2 = rom[0x0D2975]
        out[0x7F02] = cnt2
    elif cnt2 > 0:
        cnt2 = (cnt2 - 1) & 0xFF
        out[0x7F02] = cnt2
    out[0x7F04] = b65bf
    cal = lambda a: f32(rom, a)
    per = [g(0x81DC), g(0x81E0), g(0x81E4), g(0x81E8)]
    idl = [g(0x8088), g(0x808C), g(0x8090), g(0x8094)]
    S = None
    if mode == 3:                                                   # 03F43C
        v = sub(fmac(base, g(0x8258), 0.5), cal(0x0D2A34))
        S, path = [v] * 4, 'mode3'
    elif mode == 1:                                                 # 03F468
        S, path = [g(0x7EDC)] * 4, 'mode1'
    elif ((g(0x8F24) & 0xFF) == 1 and (g(0x8F22) & 0x20) and (g(0x85D7) & 0xFF) == 1
          and not fgt(t68, 0.0) and fgt(cal(0x0D2A08), x)):         # 03F470 .. 03F498
        S, path = [g(0x7F1C)] * 4, 'chain1'
    elif (fgt(cal(0x0D2A0C), a62f8) and fgt(cal(0x0D2A10), spd) and not fgt(cal(0x0D2A14), x)
          and fgt(cal(0x0D2A18), x) and cnt1 > 0 and b5be3 == 0 and not fgt(cal(0x0D2A1C), ect)):
        S, path = [cal(0x0D2A38)] * 4, 'chain2'                     # 03F49A .. 03F4DA
    elif (fgt(cal(0x0D2A20), a62f8) and fgt(cal(0x0D2A24), spd) and not fgt(cal(0x0D2A28), x)
          and fgt(cal(0x0D2A2C), x) and cnt2 > 0 and b65bf == 0 and not fgt(cal(0x0D2A30), ect)):
        S, path = [cal(0x0D2A3C)] * 4, 'chain3'                     # 03F584 .. 03F5C2
    elif (g(0x7D18) & 0xFF) == 1:                                   # 03F5DC
        f8 = add(add(base, g(0x8260)), g(0x81F0))
        S, path = [add(p, f8) for p in per], 'b7D18'
    else:
        if rom[0x0D2976] == 90:                                     # 03F618: the sixteen-term sum
            f6 = 0.0
            first = True
            for a, sgn in SUM16:
                v = g(a)
                if first:
                    f6, first = v, False
                else:
                    f6 = add(f6, v) if sgn > 0 else sub(f6, v)
            S = [add(add(idl[i], f6), per[i]) for i in range(4)]
            path = 'sum'
        else:                                                       # 03F6AC: the max / min form
            m = fmin(g(0x805C), g(0x803C))
            for a in (0x8028, 0x80C4, 0x7F6C, 0x80F0):
                m = fmin(m, g(a))
            f6 = add(add(base, t68), g(0x7F74))
            f6 = sub(f6, fmax(tbc, g(0x8000)))
            f6 = add(f6, g(0x81EC))
            f6 = sub(f6, g(0x8038))
            f6 = sub(f6, g(0x8084))
            f6 = add(f6, g(0x80B4))
            f6 = add(f6, m)
            f6 = sub(f6, g(0x80E8))
            S = [add(add(per[i], f6), idl[i]) for i in range(4)]
            path = 'maxform'
        if mode != 2 and mode < 0xF0:                               # 03F76E
            S = [add(add(s, g(0x80B8)), g(0x80DC)) for s in S]
        else:
            if mode == 2:                                           # 03F7A0
                extra = g(0x7EE0)
                path += '+mode2'
            else:                                                   # 03F7A8: record 0x0AB69C on [6350], + n
                n = {0xF1: 1.0, 0xF2: 2.0, 0xF3: 3.0, 0xF4: 4.0, 0xF5: 5.0}.get(mode, 0.0)
                extra = add(lookup1(rom, 0x0AB69C, ect), n)
                path += '+modeF%X' % (mode & 0xF)
            S = [add(s, extra) for s in S]
    # --- common tail 03F88E
    if rom[0x0D2976] == 90:
        f0 = sub(add(add(base, t68), g(0x7F6C)), tbc)
    else:
        f0 = sub(add(fmin(g(0x7F6C), 0.0), add(base, t68)), tbc)
    cap0, cap1, sb, lo = g(0x7EC0), g(0x7EC4), g(0x7EC8), g(0x7EE4)
    mn = fmin(cap0, cap1)
    for i in range(4):
        out[OUTB[i]] = sub(S[i], mn)
        out[OUT9[i]] = clamp(sub(clamp(clamp(S[i], -20.0, cap0), -20.0, cap1), sb), lo, K6965)
        out[OUTA[i]] = clamp(add(per[i], f0), -20.0, K6965)
    return out, path, S


def base_F368():
    c = {a: 0.0 for a in F368_F}
    c.update({a: 0 for a in F368_B})
    c.update({0x6624: 3000.0, 0x62F8: 20.0, 0x65FC: 60.0, 0x6350: 90.0, 0x7EC0: K6965, 0x7EC4: K6965,
              0x7EE4: -20.0, 0x7F0C: 25.0})
    return c


def cells_of(c):
    return {A(a): (('b', v) if a in F368_B else q(v)) for a, v in c.items()}


def run_F368(c, rom=ROM, stop=None):
    e = new_emu(rom, cells_of(c))
    r = run(e, 0x03F368, stop_at={stop} if stop else ())
    return e, r


def check_F368(c, rom=ROM, want_path=None):
    c = {a: (v if a in F368_B else q(v)) for a, v in c.items()}
    want, path, S = model_F368(c, rom)
    e, _ = run_F368(c, rom)
    assert not e.uninit_reads, ('input the model does not list', sorted(hex(a) for a in e.uninit_reads))
    wr = set()
    for a, v in want.items():
        if a in OUT9 or a in OUTA or a in OUTB:
            got = e.read_f32(A(a))
            assert f2b(got) == f2b(v) or (math.isnan(got) and math.isnan(v)), \
                ('cell %04X' % a, got, v, path, {hex(k): w for k, w in c.items()})
            wr |= cellset([(A(a), 4)])
        else:
            assert e.read_u8(A(a)) == v, ('byte %04X' % a, e.read_u8(A(a)), v, path)
            wr.add(A(a))
    assert ram_writes(e) == wr, ('write set', path, sorted(hex(a) for a in ram_writes(e) ^ wr))
    if want_path:
        assert path == want_path, (path, want_path)
    count('0x03F368 whole runs')
    return want, path, S


def rnd_float(lo=-40.0, hi=40.0):
    return q(RNG.uniform(lo, hi))


def rnd_F368(kind):
    c = base_F368()
    for a in F368_F:
        c[a] = rnd_float()
    c[0x6624] = q(RNG.choice([0.0, 549.9, 550.0, 800.0, 1299.9, 1300.0, 1999.9, 2000.0, 3500.0, 6500.0]))
    c[0x62F8] = q(RNG.choice([0.0, 0.5, 0.879, 0.88, 5.0, 60.0]))
    c[0x65FC] = q(RNG.choice([0.0, 1.99, 2.0, 30.0, 120.0]))
    c[0x6350] = q(RNG.choice([-40.0, 20.0, 79.9, 80.0, 95.0, 118.9, 119.0, 130.0]))
    c[0x7F68] = q(RNG.choice([-3.8671875, 0.0, 2.109375, 8.0859375]))
    c[0x7EC0] = q(RNG.choice([K6965, K6965, 28.0, 8.0, -2.07, -25.0]))
    c[0x7EC4] = q(RNG.choice([K6965, K6965, 30.0, 5.0, -30.0]))
    c[0x7EC8] = q(RNG.choice([0.0, 0.0, 7.3828125, 20.0390625]))
    c[0x7EE4] = q(RNG.choice([-20.0, -20.0, -39.0, 10.0, 75.0]))
    for a in (0x8F24, 0x85D7, 0x5BE3, 0x65BF, 0x7D18, 0x7F03, 0x7F04):
        c[a] = RNG.choice([0, 0, 1, 1, 2, 0xFF])
    c[0x8F22] = RNG.choice([0x00, 0x20, 0xDF, 0xFF])
    c[0x7F01] = RNG.choice([0, 1, 5, 10, 0x80, 0xFF])
    c[0x7F02] = RNG.choice([0, 1, 7, 0xFF])
    c[0x8F16] = RNG.choice([0, 0, 0, 0, 1, 2, 3, 4, 0x7F, 0xEF, 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xFF])
    if kind == 'sum':
        c.update({0x8F16: RNG.choice([0, 0, 0, 2, 0xF0, 0xF3, 0xFF, 4]), 0x8F24: 0, 0x7D18: 0, 0x5BE3: 1, 0x65BF: 1})
    elif kind == 'chain1':
        c.update({0x8F16: 0, 0x8F24: 1, 0x8F22: 0x20, 0x85D7: 1})
    elif kind == 'chain2':
        c.update({0x8F16: 0, 0x8F24: 0, 0x5BE3: 0, 0x7F03: RNG.choice([0, 1]), 0x62F8: 0.5, 0x65FC: 1.0,
                  0x6350: q(RNG.choice([79.9, 80.0, 95.0]))})
    elif kind == 'b7D18':
        c.update({0x8F16: RNG.choice([0, 2, 0xF1]), 0x8F24: 0, 0x7D18: 1, 0x5BE3: 1, 0x65BF: 1})
    return c


def test_F368():
    print('\n0x03F368 whole runs against the model: every output cell bit for bit, exact write set, no unlisted input')
    alt_max = patched(ROM, {0x0D2976: bytes([0])})                    # the max / min form
    alt_c3 = patched(ROM, {0x0D2A20: F(0.9), 0x0D2A24: F(3.0), 0x0D2A28: F(500.0), 0x0D2A2C: F(1400.0),
                           0x0D2A30: F(70.0), 0x0D2975: bytes([6]), 0x0D2A3C: F(7.5)})   # chain 3 made reachable
    seen = {}
    plan = [('any', ROM, 700), ('sum', ROM, 500), ('chain1', ROM, 150), ('chain2', ROM, 200), ('b7D18', ROM, 150),
            ('any', alt_max, 300), ('sum', alt_max, 250), ('any', alt_c3, 250), ('chain2', alt_c3, 150),
            ('any', STOCK, 150), ('any', R19E, 150)]
    for kind, img, n in plan:
        for _ in range(n):
            c = rnd_F368(kind)
            if img is alt_c3 and RNG.random() < 0.5:
                c.update({0x8F16: 0, 0x8F24: 0, 0x65BF: 0, 0x7F04: RNG.choice([0, 1]), 0x62F8: 0.5, 0x65FC: 1.0,
                          0x6624: q(RNG.choice([499.0, 500.0, 900.0, 1399.0, 1400.0])),
                          0x6350: q(RNG.choice([69.0, 70.0, 95.0])), 0x5BE3: 1})
            _, path, _ = check_F368(c, img)
            seen[path] = seen.get(path, 0) + 1
    for p in sorted(seen):
        print('  path %-18s %5d runs' % (p, seen[p]))
    need = {'mode3', 'mode1', 'chain1', 'chain2', 'chain3', 'b7D18', 'sum', 'sum+mode2', 'sum+modeF0', 'sum+modeF1',
            'sum+modeF2', 'sum+modeF3', 'sum+modeF4', 'sum+modeF5', 'sum+modeF6', 'sum+modeFF', 'maxform',
            'maxform+mode2'}
    assert need <= set(seen), sorted(need - set(seen))
    # chain 3 can never pass with the shipped calibration: it needs x >= 0.0 and 0.0 > x at once
    for name, img in BINS:
        assert f32(img, 0x0D2A28) == 0.0 and f32(img, 0x0D2A2C) == 0.0
        assert img[0x0D2976] == 90 and img[0x0D2974] == 10 and img[0x0D2975] == 0
    # path address reached, one run per path (the address the trace names)
    stops = [('mode3', {0x8F16: 3}, ROM, 0x03F43C), ('mode1', {0x8F16: 1}, ROM, 0x03F468),
             ('chain1', {0x8F24: 1, 0x8F22: 0x20, 0x85D7: 1, 0x6624: 1500.0}, ROM, 0x03F494),
             ('chain2', {0x7F03: 1, 0x6624: 800.0, 0x62F8: 0.5, 0x65FC: 1.0}, ROM, 0x03F4D6),
             ('chain3', {0x7F04: 1, 0x6624: 800.0, 0x62F8: 0.5, 0x65FC: 1.0, 0x5BE3: 1}, alt_c3, 0x03F5C0),
             ('b7D18', {0x7D18: 1}, ROM, 0x03F5DC), ('sum', {}, ROM, 0x03F618),
             ('maxform', {}, alt_max, 0x03F6AC), ('sum+mode2', {0x8F16: 2}, ROM, 0x03F7A0),
             ('sum+modeF3', {0x8F16: 0xF3}, ROM, 0x03F7D2)]
    for path, upd, img, stop in stops:
        c = base_F368()
        c.update(upd)
        check_F368(c, img, want_path=path)
        assert run_F368(c, img, stop)[1] == stop, (path, hex(stop))
        assert run_F368(c, img, 0x03F88E)[1] == 0x03F88E
    print('  each path reaches its address and the common tail 03F88E (10 paths); chain 3 (03F584) only in a '
          'patched image: 0x0D2A28 = 0x0D2A2C = 0.0 in the three bins')
    # every indirect call goes to 0x0BE970: the five stores to sp+20 all carry that literal
    lit = {0x03F45C: 0x03F55C, 0x03F5C8: 0x03F804, 0x03F60A: 0x03F804, 0x03F6A6: 0x03F804, 0x03F6AC: 0x03F804}
    for pc, pool in lit.items():
        w = u16(ROM, pc)
        assert (w >> 12) == 0xD and ((pc & ~3) + 4 + 4 * (w & 0xFF)) == pool and u32(ROM, pool) == 0x000BE970
    stores = [pc for pc in range(0x03F368, 0x03FA8C, 2) if u16(ROM, pc) in (0x1F55, 0x1F25)]
    assert stores == [0x03F460, 0x03F5CA, 0x03F60E, 0x03F6AA, 0x03F6AE], [hex(s) for s in stores]
    print('  the five stores to sp+20 (03F460 03F5CA 03F60E 03F6AA 03F6AE) all hold 0x0BE970 (min)')


def test_sum_terms():
    print('\nthe sixteen terms, one at a time (all others 0, bounds wide): change of the four logged cells')
    c0 = base_F368()
    c0[0x7F0C] = 0.0
    ref, path, _ = check_F368(c0)
    assert path == 'sum' and all(ref[a] == 0.0 for a in OUT9)
    for a, sgn in SUM16:
        c = dict(c0)
        c[a] = 1.5
        w, path, _ = check_F368(c)
        assert path == 'sum' and all(w[o] == sgn * 1.5 for o in OUT9) and all(w[o] == sgn * 1.5 - K6965 for o in OUTB) \
            or all(close(w[o], sgn * 1.5 - K6965) for o in OUTB), (hex(a), w)
        # second output set: only [7F0C] [7F68] [7F6C] (+) and [7FBC] (-)
        exp2 = {0x7F0C: 1.5, 0x7F68: 1.5, 0x7F6C: 1.5, 0x7FBC: -1.5}.get(a, 0.0)
        assert all(w[o] == exp2 for o in OUTA), (hex(a), w)
        print('  [%04X] = 1.5 -> [7E90..7E9C] %+.1f   [7EA0..7EAC] %+.1f' % (a, w[0x7E90], w[0x7EA0]))
    # per-cylinder terms and the two late adders
    for k in range(4):
        for base_a, nm in ((0x8088, 'idle trim'), (0x81DC, 'per-cylinder')):
            c = dict(c0)
            c[base_a + 4 * k] = 2.25
            w, _, _ = check_F368(c)
            assert [w[o] for o in OUT9] == [2.25 if i == k else 0.0 for i in range(4)], (hex(base_a), k, w)
            assert [w[o] for o in OUTA] == [(2.25 if (i == k and base_a == 0x81DC) else 0.0) for i in range(4)]
    for a in (0x80B8, 0x80DC):
        for mode, exp in ((0, 3.0), (4, 3.0), (0xEF, 3.0), (2, 0.0), (0xF0, None), (0xF5, None)):
            c = dict(c0)
            c[a], c[0x8F16] = 3.0, mode
            w, path, _ = check_F368(c)
            if exp is None:       # F0..F5: record 0x0AB69C + n instead
                n = {0xF0: 0.0, 0xF5: 5.0}[mode]
                exp = add(lookup1(ROM, 0x0AB69C, 90.0), n)
            assert all(w[o] == exp for o in OUT9), (hex(a), mode, w)
    c = dict(c0)
    c[0x7EE0], c[0x8F16] = -6.5, 2
    assert all(check_F368(c)[0][o] == -6.5 for o in OUT9)
    print('  slot k: + [8088 + 4k] + [81DC + 4k];  + [80B8] + [80DC] unless [8F16] == 2 (then + [7EE0]) or '
          '[8F16] >= 0xF0 (then + record 0x0AB69C([6350]) + n, n = 1..5 for 0xF1..0xF5, else 0)')
    v = lookup1(ROM, 0x0AB69C, 90.0)
    assert close(v, 6.00128173828125, 1e-6)
    assert all(close(x, 6.00128173828125, 1e-9) for x in DT.read_table(ROM, 0x0AB69C)['values'])
    print('  record 0x0AB69C is %.5f in every cell (three bins)' % v)
    for _, img in BINS:
        assert all(close(x, 6.00128173828125, 1e-9) for x in DT.read_table(img, 0x0AB69C)['values'])
    # mode 3 and mode 1 and the [7D18] path
    c = dict(c0)
    c.update({0x8F16: 3, 0x7F0C: 10.0, 0x8258: 5.2734375})
    w, path, _ = check_F368(c)
    assert path == 'mode3' and all(w[o] == 10.0 + 0.5 * 5.2734375 - f32(ROM, 0x0D2A34) for o in OUT9)
    c = dict(c0)
    c.update({0x8F16: 1, 0x7EDC: 12.0})
    assert all(check_F368(c)[0][o] == 12.0 for o in OUT9)
    c = dict(c0)
    c.update({0x7D18: 1, 0x7F0C: 10.0, 0x8260: 5.25, 0x81F0: -1.5, 0x81DC: 0.5, 0x81E8: 0.25, 0x8028: -9.0,
              0x80B8: 3.0, 0x8088: 2.0})
    w, path, _ = check_F368(c)
    assert path == 'b7D18' and [w[o] for o in OUT9] == [14.25, 13.75, 13.75, 14.0]
    print('  [8F16] == 3: [7F0C] + 0.5*[8258] - 0x0D2A34;  [8F16] == 1: [7EDC];  [7D18] == 1: '
          '[7F0C] + [8260] + [81F0] + [81DC + 4k] (no other term)')


def test_clamps():
    print('\nthe clamp chain: [7E90] = clamp( clamp( clamp(S, -20, [7EC0]), -20, [7EC4]) - [7EC8], [7EE4], 69.65 )')
    n = 0
    rows = []
    for S0 in (-60.0, -25.0, -20.0, -5.0, 0.0, 12.0, 30.0, 69.0, K6965, 75.0, 120.0):
        for cap0 in (K6965, 28.0, -2.07, -25.0):
            for cap1 in (K6965, 20.0, -30.0):
                for sb in (0.0, 7.3828125, 100.0):
                    for lo in (-20.0, 10.0, 75.0):
                        c = base_F368()
                        c.update({0x7F0C: S0, 0x7EC0: cap0, 0x7EC4: cap1, 0x7EC8: sb, 0x7EE4: lo})
                        w, path, S = check_F368(c)
                        assert path == 'sum' and S[0] == q(S0)
                        n += 1
                        if (S0, cap0, cap1, sb, lo) in ((30.0, K6965, K6965, 0.0, -20.0), (30.0, 28.0, 20.0, 0.0, -20.0),
                                                        (30.0, -25.0, K6965, 0.0, -20.0), (75.0, K6965, K6965, 7.3828125, -20.0),
                                                        (12.0, K6965, K6965, 100.0, -20.0), (30.0, K6965, K6965, 0.0, 75.0),
                                                        (-60.0, K6965, K6965, 0.0, -20.0), (30.0, 28.0, K6965, 7.3828125, 10.0)):
                            rows.append((S0, cap0, cap1, sb, lo, w[0x7E90], w[0x7EB0]))
    for r in rows:
        print('  S %7.2f  [7EC0] %7.2f  [7EC4] %7.2f  [7EC8] %7.2f  [7EE4] %6.1f  ->  [7E90] %8.4f   [7EB0] %9.4f' % r)
    print('  %d whole runs; crossed bounds included: a cap below -20 gives -20 at that stage (the LOW test of '
          '0x0BE56C comes first), [7EE4] above 69.65 gives [7EE4]' % n)
    # stage order matters: the subtraction comes AFTER both caps and BEFORE the last clamp
    c = base_F368()
    c.update({0x7F0C: 75.0, 0x7EC8: 7.3828125})
    w, _, _ = check_F368(c)
    assert w[0x7E90] == sub(K6965, 7.3828125) and close(w[0x7E90], 62.2672)
    c.update({0x7F0C: -15.0, 0x7EC8: 20.0390625})
    w, _, _ = check_F368(c)
    assert w[0x7E90] == -20.0            # -15 - 20.04 = -35.04 -> floor [7EE4] = -20
    c.update({0x7F0C: -30.0, 0x7EC8: 0.0, 0x7EE4: -39.0})
    w, _, _ = check_F368(c)
    assert w[0x7E90] == -20.0            # the caps' own floor is the literal -20.0, whatever [7EE4] is
    print('  S = 75 with [7EC8] = 7.38 logs 62.27 (cap first, then subtract);  S = -30 with [7EE4] = -39 logs -20.0 '
          '(the literal floor of the cap stages)')


def test_counters():
    print('\nthe [7F01] / [7F02] down-counters and the 0x0D2A0C chain (fixed 4.0) over a sequence of calls')
    st = base_F368()
    st.update({0x6624: 800.0, 0x62F8: 0.5, 0x65FC: 1.0, 0x6350: 90.0, 0x7F0C: 14.0})
    seq = [1, 1] + [0] * 13 + [1, 0, 0, 2, 0]
    line = []
    for i, b in enumerate(seq):
        st[0x5BE3] = b
        w, path, _ = check_F368(st)
        for a in (0x7F01, 0x7F02, 0x7F03, 0x7F04):
            if a in w:
                st[a] = w[a]
        line.append((b, st[0x7F01], path, w[0x7E90]))
    print('   [5BE3] ' + ' '.join('%3d' % r[0] for r in line))
    print('   [7F01] ' + ' '.join('%3d' % r[1] for r in line))
    print('   [7E90] ' + ' '.join('%3.0f' % r[3] for r in line))
    paths = [r[2] for r in line]
    assert paths[:2] == ['sum', 'sum'] and paths[2:12] == ['chain2'] * 10 and paths[12:16] == ['sum'] * 4
    # here the value before the 2 was 0, not 1: no reload; and 2 is not 0, so the chain fails on that call.
    # (After a 1 the 2 DOES reload -- the sequences further down.)
    assert paths[16:18] == ['chain2'] * 2 and paths[18] == 'sum' and paths[19] == 'chain2'
    assert [r[1] for r in line][2:13] == [10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0]
    print('  [7F01] is loaded with byte 0x0D2974 (10) on the call after [5BE3] was 1 and counts down to 0; with [5BE3] '
          'going STRAIGHT to 0 the fixed 4.0 (0x0D2A38) is put out for those 10 calls (x 800, [62F8] 0.5, [65FC] 1.0, '
          '[6350] 90)')

    # the window is AT MOST 10 calls (review item C08): the reload happens on the first call with [5BE3] != 1 after a
    # call with [5BE3] == 1, whatever the new value is, and the counter runs down on every later call with
    # [5BE3] != 1 -- while the chain itself passes only with [5BE3] == 0
    def seq_run(seq):
        st = base_F368()
        st.update({0x6624: 800.0, 0x62F8: 0.5, 0x65FC: 1.0, 0x6350: 90.0, 0x7F0C: 14.0})
        rows = []
        for b in seq:
            st[0x5BE3] = b
            w, path, _ = check_F368(st)
            for a in (0x7F01, 0x7F02, 0x7F03, 0x7F04):
                if a in w:
                    st[a] = w[a]
            rows.append((b, st[0x7F01], path, w[0x7E90]))
        return rows
    with private_rng(0xC08):
        cases = (('1 -> 0 directly', [1, 1] + [0] * 14, 10, 10),
                 ('1 -> 2 (three calls) -> 0', [1, 1, 2, 2, 2] + [0] * 12, 7, 10),
                 ('1 -> 2 (nine calls) -> 0', [1, 1] + [2] * 9 + [0] * 4, 1, 10),
                 ('1 -> 2 (eleven calls) -> 0', [1, 1] + [2] * 11 + [0] * 4, 0, 10),
                 ('1 -> 0xFF (one call) -> 0', [1, 1, 0xFF] + [0] * 11, 9, 10),
                 ('1 -> 0, one call at 2 inside the window', [1, 1, 0, 0, 0, 2] + [0] * 10, 9, 10),
                 ('never 1', [2, 2, 0, 0, 0], 0, 0))
        for nm, seq, n4, first in cases:
            rows = seq_run(seq)
            got4 = sum(1 for r in rows if r[2] == 'chain2')
            assert got4 == n4, (nm, got4)
            assert all((r[3] == 4.0) == (r[2] == 'chain2') for r in rows)
            after1 = [r[1] for i, r in enumerate(rows) if i and rows[i - 1][0] == 1 and r[0] != 1]
            assert after1 == ([first] if first else []), (nm, after1)        # the reload, whatever [5BE3] became
            assert all(r[2] != 'chain2' for r in rows if r[0] != 0)           # the chain needs [5BE3] == 0 on that call
            print('   %-42s [5BE3] %s' % (nm, ' '.join('%3d' % r[0] for r in rows)))
            print('   %-42s [7F01] %s   -> %d calls at 4.0' % ('', ' '.join('%3d' % r[1] for r in rows), got4))
    print('  the reload to 10 happens on ANY first call with [5BE3] != 1 after a call with [5BE3] == 1 (to 2 or 0xFF as '
          'well as to 0) and the counter runs down on every later call with [5BE3] != 1, so the 4.0 window is AT MOST '
          '10 calls: 10, 7, 1, 0, 9, 9 in the sequences above')


# ================================================================== 0x04004A: model written from the listing
B4A_F = (0x6624, 0x63F8, 0x90A8, 0x679C, 0x804C, 0x7F3C, 0x7F5C, 0x7F48, 0x7F18, 0x7F10)
B4A_B = (0x65C5, 0x7BE2, 0x8075, 0x7F62)
B4A_W = (0x7F60,)
MAP_A, MAP_B, MAP_C, MAP_D = 0x0AE31C, 0x0AE354, 0x0AE338, 0x0AE370   # order of the four calls 04016E .. 04019A
EPS = 0.3515625                 # literal 0x04037C


def model_4004A(c, rom):
    g = c.get
    x, load, w = g(0x6624), g(0x63F8), g(0x90A8)
    out = {}
    thr = f32(rom, 0x0D2B14) if (g(0x65C5) & 0xFF) != 1 else f32(rom, 0x0D2B10)
    cnt, lim = sx16(g(0x7F60)), sx16(u16(rom, 0x0D29D4))             # mov.w sign-extends both; cmp/hi is unsigned
    b = g(0x8075) & 0xFF
    if not (cnt > lim) and (b & 2) and fgt(thr, x) and (b & 1):
        y, sel = g(0x804C), 'lagged'
    else:
        y, sel = g(0x679C), 'normal'
    out[0x7F4C] = y
    f = g(0x7F3C)
    a, bb, cc, d = (lookup2(rom, r, load, y) for r in (MAP_A, MAP_B, MAP_C, MAP_D))
    v40 = fmac(a, -fmax(sub(a, bb), 0.0), f)                           # A - f*max(A - B, 0)
    v44 = fmac(cc, -fmax(sub(cc, d), 0.0), f)                          # C - f*max(C - D, 0)
    out[0x7F40], out[0x7F44] = v40, v44
    v58 = fmac(mul(w, v44), sub(1.0, w), v40)                          # w*[7F44] + (1 - w)*[7F40]
    out[0x7F58] = v58
    prev = g(0x7F5C)
    if (g(0x7F62) & 0xFF) == 0:
        prev = v58
        out[0x7F62] = 1
    if not fgt(f32(rom, 0x0D2B08), sub(prev, v58)):                    # previous - new >= 0x0D2B08: average
        v48, br = mul(add(prev, v58), 0.5), 'average'
    elif (g(0x7BE2) & 0xFF) == 1:
        v48, br = lag(v58, g(0x7F48), f32(rom, 0x0D2B0C), EPS), 'lag'
    else:
        v48, br = v58, 'direct'
    out[0x7F48] = v48
    out[0x7F5C] = v58
    k, idle = g(0x7F10), g(0x7F18)
    if fgt(v48, idle) or not outside(k, 0.0, 0.00390625):
        out[0x7F0C], tl = lag(v48, idle, k, EPS), 'blend'
    else:
        out[0x7F0C], tl = v48, 'map'
    return out, (sel, br, tl), (a, bb, cc, d)


def base_4004A():
    c = {a: 0.0 for a in B4A_F}
    c.update({a: 0 for a in B4A_B})
    c.update({0x7F60: 0xFFFF, 0x6624: 3000.0, 0x679C: 3000.0, 0x63F8: 1.2, 0x7F10: 1.0, 0x7F18: 12.0,
              0x7F62: 1, 0x7F5C: 15.0, 0x7F48: 15.0})
    return c


def cells_4004A(c):
    out = {}
    for a, v in c.items():
        out[A(a)] = ('b', v) if a in B4A_B else ('w', v) if a in B4A_W else q(v)
    return out


def check_4004A(c, rom=ROM):
    c = {a: (v if (a in B4A_B or a in B4A_W) else q(v)) for a, v in c.items()}
    want, br, maps = model_4004A(c, rom)
    e = new_emu(rom, cells_4004A(c))
    run(e, 0x04004A)
    assert not e.uninit_reads, sorted(hex(a) for a in e.uninit_reads)
    wr = set()
    exact = True
    for a, v in want.items():
        if a == 0x7F62:
            assert e.read_u8(A(a)) == v
            wr.add(A(a))
            continue
        got = e.read_f32(A(a))
        assert close(got, v), ('cell %04X' % a, got, v, br, {hex(k): w for k, w in c.items()})
        exact &= (f2b(got) == f2b(v))
        wr |= cellset([(A(a), 4)])
    assert ram_writes(e) == wr, sorted(hex(a) for a in ram_writes(e) ^ wr)
    count('0x04004A whole runs')
    if exact:
        count('0x04004A bit-exact')
    return want, br, maps


def rnd_4004A():
    c = base_4004A()
    c[0x6624] = q(RNG.choice([500.0, 800.0, 1000.0, 2350.0, 3000.0, 5999.0, 6000.0, 6800.0, 7400.0]))
    c[0x679C] = q(RNG.choice([400.0, 800.0, 1000.0, 1750.0, 2400.0, 3150.0, 4200.0, 5550.0, 7000.0, 8000.0]))
    c[0x804C] = q(RNG.choice([900.0, 2000.0, 3300.0, 6100.0]))
    c[0x63F8] = q(RNG.choice([0.1, 0.27, 0.4, 0.65, 0.8, 1.07, 1.2, 1.9, 2.5, 3.2, 4.0, 4.5]))
    c[0x90A8] = q(RNG.choice([0.0, 0.0, 1.0, 1.0, 0.25, 0.5, 0.71875]))
    c[0x7F3C] = q(RNG.choice([0.0, 1.0, 1.0, 0.5, 0.3]))
    c[0x7F5C] = q(RNG.uniform(-10.0, 80.0))
    c[0x7F48] = q(RNG.uniform(-10.0, 45.0))
    c[0x7F18] = q(RNG.choice([11.9921875, 20.078125, 23.90625, 40.0, -5.0]))
    c[0x7F10] = q(RNG.choice([0.0, 1.0, 1.0, 0.00390625, 0.004, 0.015625, 0.5, 0.984375, -0.00390625, -0.01]))
    c[0x65C5] = RNG.choice([0, 1, 2])
    c[0x7BE2] = RNG.choice([0, 1, 1, 2])
    c[0x8075] = RNG.choice([0, 1, 2, 3, 3, 0xFF, 0xFC])
    c[0x7F62] = RNG.choice([0, 1, 1, 1, 2])
    c[0x7F60] = RNG.choice([0, 1, 87, 88, 89, 0x7FFF, 0x8000, 0xFFFF])
    return c


def test_04004A():
    print('\n0x04004A whole runs against the model (ROM lookups as callees): every output cell, exact write set')
    # a ROM image whose four maps differ, so both max() terms and both blends are exercised:
    # B (Reference Cruise) = A - 4 raw counts in every cell, D (Reference Non-Cruise) = C + 3, C = A + 9
    da, db, dc, dd = (u32(ROM, r + 12) for r in (MAP_A, MAP_B, MAP_C, MAP_D))
    n = 17 * 18
    img = bytearray(ROM)
    for i in range(n):
        v = ROM[da + i]
        img[db + i] = max(v - 4, 0)
        img[dc + i] = min(v + 9, 255)
        img[dd + i] = min(v + 12, 255)
    img = bytes(img)
    seen = {}
    for rom_, cnt in ((ROM, 500), (img, 900), (STOCK, 400), (R19E, 100)):
        for _ in range(cnt):
            _, br, _ = check_4004A(rnd_4004A(), rom_)
            for i, name in enumerate(br):
                seen[(i, name)] = seen.get((i, name), 0) + 1
    print('  branches taken: ' + ', '.join('%s %d' % (k[1], v) for k, v in sorted(seen.items())))
    assert {k[1] for k in seen} == {'lagged', 'normal', 'average', 'lag', 'direct', 'blend', 'map'}
    print('  %d of %d runs bit-identical to the model, the rest within 2e-6 relative (never asserted to the last bit)'
          % (NCASES.get('0x04004A bit-exact', 0), NCASES['0x04004A whole runs']))

    # --- which record is which, and what the "Reference" record does
    c = base_4004A()
    c.update({0x63F8: 1.2, 0x679C: 3000.0, 0x7F3C: 1.0, 0x90A8: 0.0, 0x7F10: 1.0})
    w, br, (a, b, cc, d) = check_4004A(c, img)
    scale = DT.read_table(ROM, MAP_A)['scale']
    assert close(a - b, 4 * scale, 1e-6) and close(cc - a, 9 * scale, 1e-6) and close(d - cc, 3 * scale, 1e-6)
    assert close(w[0x7F40], b) and close(w[0x7F44], cc) and close(w[0x7F58], b)
    c[0x7F3C] = 0.0
    w0, _, _ = check_4004A(c, img)
    assert close(w0[0x7F40], a) and close(w0[0x7F44], cc)
    c[0x7F3C] = 0.25
    wq, _, _ = check_4004A(c, img)
    assert close(wq[0x7F40], a - 0.25 * (a - b)) and close(wq[0x7F44], cc)
    c.update({0x7F3C: 1.0, 0x90A8: 1.0})
    w1, _, _ = check_4004A(c, img)
    assert close(w1[0x7F58], cc)
    c[0x90A8] = 0.25
    w2, _, _ = check_4004A(c, img)
    assert close(w2[0x7F58], 0.25 * cc + 0.75 * b)
    print('  patched image (B = A - 1.41, C = A + 3.16, D = C + 1.05 deg) at load 1.2, speed 3000:')
    print('    [7F3C] = 1: [7F40] = B = %.4f (A = %.4f);  [7F3C] = 0: [7F40] = A;  [7F3C] = 0.25: A - 0.25*(A - B) = %.4f'
          % (b, a, wq[0x7F40]))
    print('    [7F44] = C = %.4f for every [7F3C] because D > C: the second record of a pair can only LOWER the first'
          % cc)
    print('    [90A8] = 0 -> [7F58] = [7F40];  1 -> [7F44];  0.25 -> 0.25*[7F44] + 0.75*[7F40] = %.4f' % w2[0x7F58])

    # --- the engine-speed input of the maps
    c = base_4004A()
    c.update({0x679C: 2000.0, 0x804C: 5000.0, 0x6624: 3000.0, 0x8075: 3, 0x7F60: 88, 0x65C5: 0})
    w, br, _ = check_4004A(c)
    assert br[0] == 'lagged' and w[0x7F4C] == 5000.0
    for upd in ({0x7F60: 89}, {0x8075: 2}, {0x8075: 1}, {0x6624: 6000.0}, {0x65C5: 1}, {0x7F60: 0xFFFF}):
        c2 = dict(c)
        c2.update(upd)
        w, br, _ = check_4004A(c2)
        assert br[0] == 'normal' and w[0x7F4C] == 2000.0, upd
    print('  [7F4C] (the +8 axis input) = [679C]; = [804C] only while word [7F60] <= 88 and bits 1 and 0 of [8075] are '
          'set and x < 6000.0 with [65C5] != 1 (with [65C5] == 1 the limit is 0x0D2B10 = 0.0: never)')
    # axis roles: the +4 axis is [63F8], the +8 axis is [7F4C] -- independent check through desc_types
    # (desc_types calls the +4 axis "y" and the +8 axis "x"; values[x index][y index])
    t = DT.read_table(ROM, MAP_A)
    for iy, ix in ((0, 0), (4, 6), (8, 10), (16, 17), (3, 3), (12, 1)):
        load, spd = t['axes']['y'][iy], t['axes']['x'][ix]
        c = base_4004A()
        c.update({0x63F8: load, 0x679C: spd})
        w, _, (a, _, _, _) = check_4004A(c)
        assert close(a, t['values'][ix][iy], 1e-6), (load, spd, a, t['values'][ix][iy])
        c.update({0x63F8: spd, 0x679C: load})          # swapped arguments do NOT give the cell
        if (iy, ix) == (4, 6):
            assert not close(check_4004A(c)[2][0], t['values'][ix][iy], 1e-6)
        count('map cell check')
    print('  at axis points the looked-up value equals the definition cell (+4 axis = [63F8] "Engine Load", '
          '+8 axis = [7F4C] "Engine Speed"; 6 cells)')


def test_04004A_seq():
    print('\n0x04004A over sequences of passes (state carried): the filter [7F48] and the blend [7F0C]')
    st = base_4004A()
    st.update({0x7F62: 0, 0x7F5C: 99.0, 0x7F48: 0.0, 0x7F10: 1.0, 0x7F18: 12.0, 0x7BE2: 1, 0x63F8: 1.2})
    hist = []
    for i, spd in enumerate([3000.0] * 3 + [5900.0] * 8):
        st[0x679C] = spd
        w, br, _ = check_4004A(st)
        for a, v in w.items():
            st[a] = v
        hist.append((spd, w[0x7F58], w[0x7F48], w[0x7F0C], br[1]))
    for h in hist:
        print('    speed %6.0f  map blend [7F58] %8.4f  filtered [7F48] %8.4f  [7F0C] %8.4f  (%s)' % h)
    assert hist[0][4] == 'lag' and close(hist[0][2], 0.5 * hist[0][1])     # first call: [7F5C] := [7F58]; lag from 0
    assert hist[-1][2] == hist[-1][1]                                      # snapped onto the map value
    print('  with [7BE2] == 1 the map value passes a lag (k = 0x0D2B0C = 0.5, snap 0.35); with [7BE2] != 1 it is '
          'taken directly; first call after byte [7F62] = 0 seeds the "previous" cell')
    # the average branch: previous - new >= 44.0 (0x0D2B08)
    for prev, new_load, exp in ((62.0, 4.0, 'average'), (40.0, 4.0, 'direct')):
        c = base_4004A()
        c.update({0x7F5C: prev, 0x63F8: new_load, 0x679C: 7000.0, 0x7BE2: 0})
        w, br, _ = check_4004A(c)
        assert br[1] == exp, (br, w)
        if exp == 'average':
            assert close(w[0x7F48], 0.5 * (prev + w[0x7F58]))
    print('  average branch: only when the previous map value exceeds the new one by >= 44.0 deg (then [7F48] = mean)')
    # the k blend: all four cases of the tail
    rows = []
    for v48_gt, k in ((True, 1.0), (True, 0.5), (True, 0.0), (False, 1.0), (False, 0.5), (False, 0.004), (False, 0.0)):
        c = base_4004A()
        c.update({0x7F18: 12.0 if v48_gt else 40.0, 0x7F10: k, 0x7BE2: 0})
        w, br, _ = check_4004A(c)
        rows.append((w[0x7F48], c[0x7F18], k, w[0x7F0C], br[2]))
    for r in rows:
        print('    [7F48] %8.4f  [7F18] %6.2f  k %6.4f  ->  [7F0C] %8.4f  (%s)' % r)
    m = rows[0][0]
    assert rows[0][3] == m and close(rows[1][3], 0.5 * m + 6.0) and rows[2][3] == 12.0
    assert rows[3][3] == m and rows[4][3] == m and rows[5][3] == m and rows[6][3] == 40.0
    print('  [7F48] > [7F18]: [7F0C] = k*[7F48] + (1 - k)*[7F18];  [7F48] <= [7F18]: [7F0C] = [7F48] unless |k| <= '
          '0.0039, when it is [7F18] (the idle-side value ABOVE the map value is used only at k ~ 0)')


# ================================================================== the writers of the terms (whole functions)
def sx8u(v):
    v &= 0xFF
    return (v | 0xFFFFFF00) if v & 0x80 else v


def run_fn(rom, entry, cells):
    e = new_emu(rom, {A(a): v for a, v in cells.items()})
    run(e, entry)
    assert not e.uninit_reads, ('%06X reads an input the model does not list' % entry,
                                sorted(hex(a) for a in e.uninit_reads))
    return e


def expect(e, entry, floats=None, bytes_=None, words=None, tol=None):
    """assert the cells and the exact write set"""
    wr = set()
    for a, v in (floats or {}).items():
        got = e.read_f32(A(a))
        ok = (f2b(got) == f2b(v)) if tol is None else close(got, v, tol)
        assert ok, ('%06X: cell %04X' % (entry, a), got, v)
        wr |= cellset([(A(a), 4)])
    for a, v in (bytes_ or {}).items():
        assert e.read_u8(A(a)) == (v & 0xFF), ('%06X: byte %04X' % (entry, a), e.read_u8(A(a)), v)
        wr.add(A(a))
    for a, v in (words or {}).items():
        assert e.read_u32(A(a)) == v, ('%06X: long %04X' % (entry, a), hex(e.read_u32(A(a))), hex(v))
        wr |= cellset([(A(a), 4)])
    assert ram_writes(e) == wr, ('%06X write set' % entry, sorted(hex(a) for a in ram_writes(e) ^ wr))
    count('writer %06X' % entry)


def B(v):
    return ('b', v)


def guard(v):
    """the long 0x0BDBCC writes at record + 4: CK:CK with CK = ~(sext16(high half) + sext16(low half))"""
    b = f2b(v)
    ck = (~(sx16(b >> 16) + sx16(b))) & 0xFFFF
    return (ck << 16) | ck


def test_writers():
    print('\nthe writers of the terms, each run whole from ROM against its contract')
    # ---- 0x0403C4 -> [7F68]: one of four ECT records
    recs = {(0, 1): 0x0ADBC4, (0, 0): 0x0ADBD8, (1, 1): 0x0ADBEC, (1, 0): 0x0ADC00}
    for name, img in BINS:
        for b90be in (0, 1, 2):
            for b6254 in (0, 1, 2):
                for ect in (-45.0, -40.0, 5.0, 35.0, 50.0, 75.0, 90.0, 95.0, 100.0, 110.0, 130.0):
                    e = run_fn(img, 0x0403C4, {0x6350: q(ect), 0x90BE: B(b90be), 0x6254: B(b6254)})
                    rec = recs[(1 if b90be else 0, 1 if b6254 == 1 else 0)]
                    v = lookup1(img, rec, q(ect))
                    assert close(v, interp1(img, rec, ect), 1e-5)
                    expect(e, 0x0403C4, floats={0x7F68: v})
        vals = [DT.read_table(img, r)['values'] for r in recs.values()]
        assert vals[0] == vals[1] == vals[2] == vals[3], name
        at50 = 1.0546875 if name == 'stock' else 0.0
        assert vals[0] == [8.0859375] * 4 + [7.03125, 5.625, 3.8671875, 3.1640625, 2.109375, at50] + [0.0] * 4 \
            + [-2.109375, -3.8671875], name
    print('  0x0403C4: [7F68] = record([6350]); [90BE] == 0 -> 0x0ADBC4 ([6254] == 1) / 0x0ADBD8, else 0x0ADBEC / '
          '0x0ADC00; the four records are equal in each of the three bins: +8.09 up to -10, 0.0 at 50..90 '
          '(stock: 1.05 at 50), -2.11 at 100, -3.87 at 110')
    # ---- 0x040420 -> [7F6C] = record 0x0ADC14([6364]) * record 0x0AE38C(x, [63F8])
    for name, img in BINS:
        for iat in (-40.0, 20.0, 25.0, 40.0, 60.0, 110.0):
            for x, load in ((800.0, 0.2), (3000.0, 0.4), (3000.0, 0.5), (3000.0, 0.6), (6500.0, 1.6), (500.0, 3.0)):
                e = run_fn(img, 0x040420, {0x6364: q(iat), 0x6624: q(x), 0x63F8: q(load)})
                act = lookup2(img, 0x0AE38C, q(x), q(load))
                v = mul(lookup1(img, 0x0ADC14, q(iat)), act)
                expect(e, 0x040420, floats={0x7F70: act, 0x7F6C: v})
                if name == '20.19c':
                    assert close(act, min(max((load - 0.4) / 0.2, 0.0), 1.0), 1e-4)
    t = DT.read_table(ROM, 0x0ADC14)['values']
    assert t[:6] == [0.0] * 6 and close(t[6], -1.0546875) and close(t[-1], -6.6796875)
    ts = DT.read_table(STOCK, 0x0ADC14)['values']
    print('  0x040420: [7F6C] = 0x0ADC14([6364]) * 0x0AE38C(x, [63F8]); the factor is 0 up to load 0.4 and 1 from 0.6 '
          '(three bins); 20.19c record 0 .. -6.68 (0 up to 10, -1.05 at 20), stock %.2f .. %.2f' % (max(ts), min(ts)))
    # ---- 0x041DA8 -> [8038] (and the kept record [3204])
    for v8f04 in (-3.0, 0.0, 0.5, 2.0, 5.0, 7.0, 255.0):
        for b85d7 in (0, 1, 2):
            e = run_fn(ROM, 0x041DA8, {0x8F04: q(v8f04), 0x85D7: B(b85d7), 0x3204: 0.0, 0x3208: 0.0})
            v = clamp(q(v8f04), 0.0, 5.0)
            expect(e, 0x041DA8, floats={0x3204: v, 0x8038: v if b85d7 == 0 else 0.0},
                   words={0x3208: guard(v)})
    print('  0x041DA8: record [3204] = clamp([8F04], 0, 5.0); [8038] = [3204] while byte [85D7] == 0, else 0.0')
    # ---- 0x042A32 -> [8084]
    for name, img in BINS:
        assert f32(img, 0x0D2CA8) == 0.0 and f32(img, 0x0D2CAC) == 10.0
    for old in (0.0, 4.0, 10.0, 25.0):
        for b in (0, 1, 2):
            e = run_fn(ROM, 0x042A32, {0x8084: q(old), 0x7EEB: B(b)})
            expect(e, 0x042A32, floats={0x8084: 0.0 if b == 1 else fmax(sub(q(old), 10.0), 0.0)})
    print('  0x042A32: [8084] = 0x0D2CA8 (0.0) while byte [7EEB] == 1, else max([8084] - 10.0, 0): 0.0 from a zero start')
    # ---- 0x04317A + 0x0431B0 -> [80C4]
    for name, img in BINS:
        assert img[0x0D2987] == 0 and img[0x0D2988] == 0 and f32(img, 0x0D2D10) == 0.0
        assert all(v == 0.0390625 for v in DT.read_table(img, 0x0ADFC0)['values'])
        assert all(v == 1.0 for row in DT.read_table(img, 0x0AE530)['values'] for v in row)
    for c8, old in ((0, 0.0), (0, -3.0), (1, 0.0390625), (1, -3.0), (5, 2.0), (0xFF, 0.0), (0x80, -1.0)):
        cells = {0x6624: 3000.0, 0x6350: 90.0, 0x6364: 30.0, 0x80C8: B(c8), 0x80C4: q(old)}
        e = run_fn(ROM, 0x0431B0, cells)
        if sx8u(c8) > sx8u(ROM[0x0D2988]):
            expect(e, 0x0431B0, floats={0x80C4: fmin(add(q(old), 0.0), 0.0)})
        else:
            expect(e, 0x0431B0, floats={0x80D0: 0.0390625, 0x80D4: 1.0, 0x80C4: 0.0390625}, bytes_={0x80CA: 1})
    st = {0x6624: 3000.0, 0x6350: 90.0, 0x6364: 30.0, 0x80C8: B(0xFF), 0x80C9: B(0), 0x80DA: B(0), 0x80C4: 0.0,
          0x80CA: B(0), 0x80D0: 0.0, 0x80D4: 0.0}
    seq = []
    for i, b80c9 in enumerate([0, 0, 1, 1, 1, 0, 1, 1]):
        st[0x80C9] = B(b80c9)
        e = new_emu(ROM, {A(a): v for a, v in st.items()})
        run(e, 0x04317A)
        run(e, 0x0431B0)
        st.update({0x80C8: B(e.read_u8(A(0x80C8))), 0x80DA: B(e.read_u8(A(0x80DA))), 0x80C4: e.read_f32(A(0x80C4))})
        seq.append(st[0x80C4])
    assert seq == [0.0, 0.0, 0.0390625, 0.0, 0.0, 0.0, 0.0390625, 0.0], seq
    print('  0x04317A / 0x0431B0: [80C4] = 0x0ADFC0(x) * 0x0AE530([6350], [6364]) = 0.039 on the ONE call after byte '
          '[80C9] rises, then min([80C4] + 0.0, 0) = 0.0: sequence %s' % seq)
    # ---- 0x043464 (0x04346E then 0x0434F2) -> [80E8]
    for name, img in BINS:
        assert f32(img, 0x0D2D20) == 100.0 and f32(img, 0x0D2D24) == 0.0 and f32(img, 0x0D2D30) == 0.0
        assert f32(img, 0x0D2D34) == 0.0 and f32(img, 0x0D2D28) == 10000.0 and f32(img, 0x0D2D2C) == 10000.0
        assert all(v == 0 for v in DT.read_table(img, 0x0AE000)['values'])
    alt = patched(ROM, {0x0D2D24: F(5.0), 0x0D2D28: F(600.0), 0x0D2D34: F(6.0), 0x0D2D30: F(1.5),
                        u32(ROM, 0x0AE000 + 8): bytes([4] * 8)})

    def model_3464(c, img):
        ec, pv = c[0x80EC] & 0xFF, c[0x80ED] & 0xFF
        b = c[0x5BE3] & 0xFF
        cal = lambda a: f32(img, a)
        if fgt(cal(0x0D2A0C), c[0x62F8]) or not fgt(cal(0x0D2D20), c[0x62F8]):
            ec = 0
        elif (b == 0 and pv == 1 and fgt(cal(0x0D2D24), c[0x65FC]) and not fgt(cal(0x0D2D28), c[0x6624])
              and fgt(cal(0x0D2D2C), c[0x6624]) and not fgt(cal(0x0D2A1C), c[0x6350])):
            ec = lookup_u8(img, 0x0AE000, c[0x6624])
        elif ec > 0:
            ec -= 1
        v = fmax(sub(c[0x80E8], cal(0x0D2D30)), 0.0) if ec == 0 else cal(0x0D2D34)
        return ec, b, v

    n = 0
    for img in (ROM, alt, STOCK):
        for _ in range(150):
            c = {0x62F8: q(RNG.choice([0.5, 0.88, 5.0, 99.0, 100.0])), 0x65FC: q(RNG.choice([0.0, 1.0, 4.9, 5.0, 60.0])),
                 0x6624: q(RNG.choice([500.0, 600.0, 800.0, 3000.0, 9999.0, 10000.0])),
                 0x6350: q(RNG.choice([20.0, 79.0, 80.0, 95.0])), 0x5BE3: RNG.choice([0, 0, 1, 2]),
                 0x80EC: RNG.choice([0, 0, 1, 3, 0xFF]), 0x80ED: RNG.choice([0, 1, 1, 2]),
                 0x80E8: q(RNG.choice([0.0, 0.0, 1.0, 6.0]))}
            cells = {a: (B(v) if a in (0x5BE3, 0x80EC, 0x80ED) else v) for a, v in c.items()}
            e = new_emu(img, {A(a): v for a, v in cells.items()})
            run(e, 0x043464)
            assert not e.uninit_reads
            ec, pv, v = model_3464(c, img)
            assert e.read_u8(A(0x80EC)) == ec and e.read_u8(A(0x80ED)) == pv and f2b(e.read_f32(A(0x80E8))) == f2b(v), \
                (c, ec, pv, v, e.read_u8(A(0x80EC)), e.read_f32(A(0x80E8)))
            if img is not alt:
                # shipped: the counter is never loaded (it only counts a preset value down) and [80E8] can
                # only be set to 0.0 (0x0D2D34) or kept (decay step 0x0D2D30 = 0.0)
                assert v == (0.0 if ec else c[0x80E8]) and (ec == 0 or ec == c[0x80EC] - 1)
            n += 1
            count('writer 043464')
    print('  0x043464: counter [80EC] can be loaded only with 0.0 > [65FC] (0x0D2D24) from record 0x0AE000, all 0; '
          '[80E8] = 0x0D2D34 (0.0) while the counter runs, else max([80E8] - 0.0, 0): 0.0 from a zero start '
          '(%d runs, incl. a patched image that arms it)' % n)

    # ---- 0x04359C (with 0x0436B6) -> [80F0]: the per-gear record times 0x0D2D48
    gear_rec = {1: 0x0AE54C, 2: 0x0AE568, 3: 0x0AE584, 4: 0x0AE5A0, 5: 0x0AE5BC}

    def model_359C(c, img):
        cal = lambda a: f32(img, a)
        x, load = c[0x6624], c[0x63F8]
        out = {}
        f8, f9 = c[0x80F8] & 0xFF, c[0x80F9] & 0xFF
        if not fgt(cal(0x0D2D38), x):
            f8 = 1
            out[0x80F8] = 1
        elif fgt(cal(0x0D2D3C), x):
            f8 = 0
            out[0x80F8] = 0
        if not fgt(cal(0x0D2D40), load):
            f9 = 1
            out[0x80F9] = 1
        elif fgt(cal(0x0D2D44), load):
            f9 = 0
            out[0x80F9] = 0
        rec = None
        zero = False
        if c[0x61F4] & 0x80:
            return out, None, 0.0
        if (c[0x971C] & 0xFF) != 0 or ((c[0x65C5] & 0xFF) == 1 and (c[0x9704] & 0xFF) != 0):
            rec = 0x0AE584
        elif f8 == 1 and f9 == 1 and (c[0x65C0] & 0xFF) == 0:
            rec = gear_rec.get(c[0x6812] & 0xFF)
            zero = rec is None
        else:
            return out, None, 0.0
        tv = 0.0 if zero else lookup2(img, rec, load, x)
        return out, tv, mul(cal(0x0D2D48), tv)

    live = patched(ROM, {0x0D2D48: F(1.0)})
    nz = 0
    for name, img in BINS + (('20.19c with 0x0D2D48 = 1.0', live),):
        mx = 0.0
        for _ in range(260):
            c = {0x6624: q(RNG.choice([900.0, 999.0, 1000.0, 1050.0, 1100.0, 2000.0, 4000.0, 5000.0, 6000.0, 10500.0, 11000.0])),
                 0x63F8: q(RNG.choice([0.5, 0.94, 0.95, 0.99, 1.0, 2.0, 2.5, 2.75, 3.0, 3.6])),
                 0x80F8: RNG.choice([0, 1]), 0x80F9: RNG.choice([0, 1]), 0x61F4: RNG.choice([0, 0, 0, 0x80, 0x7F]),
                 0x971C: RNG.choice([0, 0, 0, 1]), 0x9704: RNG.choice([0, 0, 1]), 0x65C5: RNG.choice([0, 1]),
                 0x65C0: RNG.choice([0, 0, 0, 1]), 0x6812: RNG.choice([0, 1, 2, 3, 4, 5, 5, 5, 6])}
            cells = {a: (v if a in (0x6624, 0x63F8) else B(v)) for a, v in c.items()}
            e = run_fn(img, 0x04359C, cells)
            out, tv, v = model_359C(c, img)
            fl = {0x80F0: v}
            if tv is not None:
                fl[0x80F4] = tv
            expect(e, 0x04359C, floats=fl, bytes_=out)
            mx = max(mx, abs(v))
            if tv:
                nz += 1
        if img is live:
            assert mx == 13.0, mx
        else:
            assert mx == 0.0 and f32(img, 0x0D2D48) == 0.0, (name, mx)
        print('  0x04359C in %-28s largest |[80F0]| over 260 runs: %.2f' % (name + ':', mx))
    assert nz > 20
    t5 = DT.read_table(ROM, 0x0AE5BC)
    assert max(max(r) for r in t5['values']) == 13.0 and all(all(v == 0.0 for v in r) for r in DT.read_table(STOCK, 0x0AE5BC)['values'])
    for name, img in BINS:
        for g in (1, 2, 3, 4):
            assert all(all(v == 0.0 for v in r) for r in DT.read_table(img, gear_rec[g])['values'])
    print('  0x04359C: [80F0] = f32 0x0D2D48 * record(gear [6812])([63F8], x); 0x0D2D48 is 0.0 in the three bins, so the '
          'term is 0.0 whatever the records hold (20.19c 5th-gear record: 9 / 13 at load 2.5 / 3.0)')

    # ---- 0x044188 -> [81DC] [81E0] [81E4] [81E8]
    pc_rec = (0x0AE5D8, 0x0AE5F4, 0x0AE610, 0x0AE62C)
    mx = 0.0
    for name, img in BINS:
        assert f32(img, 0x0D2D98) == 7000.0 and f32(img, 0x0D2D9C) == 0.0 and f32(img, 0x0D2DA0) == 60.0
        for r in pc_rec[:3]:
            assert all(all(v == 0.0 for v in row) for row in DT.read_table(img, r)['values'])
        for _ in range(60):
            x = q(RNG.choice([1000.0, 1600.0, 2000.0, 2400.0, 3000.0, 5200.0, 6999.0, 7000.0]))
            load = q(RNG.choice([-0.1, 0.0, 0.5, 1.0, 1.15, 1.3, 1.8, 2.3, 3.0]))
            ect = q(RNG.choice([59.9, 60.0, 90.0]))
            b = RNG.choice([0, 0, 0, 1, 2])
            e = run_fn(img, 0x044188, {0x6624: x, 0x63F8: load, 0x6350: ect, 0x726C: B(b)})
            on = fgt(7000.0, x) and not fgt(0.0, load) and not fgt(60.0, ect) and b != 1
            vals = [lookup2(img, r, x, load) if on else 0.0 for r in pc_rec]
            expect(e, 0x044188, floats=dict(zip((0x81DC, 0x81E0, 0x81E4, 0x81E8), vals)))
            mx = max(mx, max(vals))
    assert close(mx, 1.0546875)
    print('  0x044188: [81DC + 4k] = record k (0x0AE5D8 / 5F4 / 610 / 62C)(x, [63F8]) while x < 7000, [63F8] >= 0.0, '
          '[6350] >= 60 and byte [726C] != 1, else 0.0; records 0..2 all zero, record 3 up to %.2f (three bins)' % mx)

    # ---- 0x042D54 -> [8088 + 4k] from the kept records [320C + 8k]
    for name, img in BINS:
        assert f32(img, 0x0D2CC8) == -4.5 and f32(img, 0x0D2CCC) == 4.0 and f32(img, 0x0D2CC0) == 1000.0 \
            and f32(img, 0x0D2CC4) == 0.5
    for x in (700.0, 1999.0, 2000.0, 3000.0):
        for b8098 in (0x00, 0x40, 0xBF, 0xFF):
            recs_ = [q(v) for v in (-6.0, -1.40625, 3.515625, 9.0)]
            cells = {0x6624: q(x), 0x8098: B(b8098)}
            for k, v in enumerate(recs_):
                cells[0x320C + 8 * k] = v
            e = new_emu(ROM, {A(a): v for a, v in cells.items()})
            run(e, 0x042D54)
            on = fgt(2000.0, q(x)) and (b8098 & 0x40)
            assert not e.uninit_reads or not on
            expect(e, 0x042D54, floats={0x8088 + 4 * k: (clamp(recs_[k], -4.5, 4.0) if on else 0.0) for k in range(4)})
    for load, x, old, exp in ((0.3, 800.0, 0x00, 0x40), (0.5, 800.0, 0x40, 0x00), (0.3, 1000.0, 0x40, 0x00),
                              (0.49, 999.0, 0x8F, 0xCF), (0.3, 800.0, 0xFF, 0xFF), (1.0, 3000.0, 0xFF, 0xBF)):
        e = run_fn(ROM, 0x042D20, {0x6624: q(x), 0x63F8: q(load), 0x8098: B(old)})
        expect(e, 0x042D20, bytes_={0x8098: exp})
    print('  0x042D54: [8088 + 4k] = clamp(record [320C + 8k], -4.5, 4.0) while x < 2000 and bit 6 of [8098], else 0.0; '
          '0x042D20 sets bit 6 exactly when x < 1000.0 and [63F8] < 0.5')

    # ---- 0x042F48 -> [80B8] and the kept record [322C]
    def model_2F48(c, img):
        cal = lambda a: f32(img, a)
        new, store, bc = 0.0, None, None
        if (c[0x7BE2] & 0xFF) == 1 and not fgt(cal(0x0D2CF4), c[0x3234]):
            if (c[0x81BA] & 0xFF) != 0:
                new = fmax(sub(c[0x80B8], cal(0x0D2CE0)), 0.0)
                store = new
            elif not (sx8u(c[0x80C0]) > sx8u(img[0x0D2986])):
                new = c[0x322C]
            elif (c[0x7BE0] & 0xFF) != 1:
                new = fmax(sub(c[0x80B8], cal(0x0D2CE4)), 0.0)
            elif (c[0x7BE1] & 0xFF) == 1:
                bc = lookup1(img, 0x0ADFAC, c[0x6364])
                ceil_ = add(fmin(sub(c[0x8258], c[0x8260]), cal(0x0D2CD8)), bc)
                new = fmin(add(c[0x80B8], cal(0x0D2CDC)), ceil_)
                store = new
            else:
                new = c[0x80B8]
        return new, store, bc

    for name, img in BINS:
        for _ in range(220):
            iam = q(RNG.choice([0.0, 0.5, 0.59, 0.6, 0.8, 1.0, 1.0]))
            kam = q(RNG.choice([0.0, 5.2734375, 7.3828125]))
            c = {0x6364: q(RNG.choice([-10.0, 25.0, 60.0])), 0x3234: iam, 0x322C: q(RNG.choice([0.0, 0.7, 3.0])),
                 0x81BA: RNG.choice([0, 0, 0, 1]), 0x7BE2: RNG.choice([0, 1, 1, 1, 2]), 0x7BE1: RNG.choice([0, 1, 1]),
                 0x7BE0: RNG.choice([0, 1, 1, 1]), 0x80C0: RNG.choice([0, 38, 39, 39, 100, 0xFF]),
                 0x80B8: q(RNG.choice([0.0, 0.05, 0.5, 1.0, 2.5, 3.1])), 0x8258: kam, 0x8260: mul(kam, iam)}
            cells = {a: (B(v) if a in (0x81BA, 0x7BE2, 0x7BE1, 0x7BE0, 0x80C0) else v) for a, v in c.items()}
            cells[0x3230] = 0.0
            e = new_emu(img, {A(a): v for a, v in cells.items()})
            run(e, 0x042F48)
            new, store, bc = model_2F48(c, img)
            fl = {0x80B8: new}
            wd = {}
            if store is not None:
                sv = clamp(store, f32(img, 0x0D2CE8), f32(img, 0x0D2CEC))
                fl[0x322C] = sv
                wd[0x3230] = guard(sv)
            if bc is not None:
                fl[0x80BC] = bc
            expect(e, 0x042F48, floats=fl, words=wd)
        # where the up-step settles: 15 calls from 0.0 with no knock, the counter past 38, [7BE0] = [7BE1] = 1.
        # The settled value depends on [8258] as well as on IAM and the calibration (review items C29 / C14):
        #     [80B8] -> min([8258] - [8260], f32 0x0D2CD8) + record 0x0ADFAC([6364]),   [8260] = [8258] * IAM
        rec0 = DT.read_table(img, 0x0ADFAC)['values'][0]
        cap = f32(img, 0x0D2CD8)
        table = {}
        with private_rng(0xC29, burn=24 * 20):
            for iam in (1.0, 0.8, 0.6):
                for kam in (0.0, 2.0, 5.2734375, 7.3828125):
                    v, rec = 0.0, 0.0
                    k60 = mul(q(kam), q(iam))
                    for _ in range(15):
                        c = {0x6364: 25.0, 0x3234: q(iam), 0x322C: rec, 0x81BA: B(0), 0x7BE2: B(1), 0x7BE1: B(1),
                             0x7BE0: B(1), 0x80C0: B(100), 0x80B8: v, 0x8258: q(kam), 0x8260: k60, 0x3230: 0.0}
                        e = new_emu(img, {A(a): w for a, w in c.items()})
                        run(e, 0x042F48)
                        v, rec = e.read_f32(A(0x80B8)), e.read_f32(A(0x322C))
                        count('0x042F48 settle')
                    want = add(fmin(sub(q(kam), k60), cap), lookup1(img, 0x0ADFAC, 25.0))
                    assert v == want, (name, iam, kam, v, want)
                    table[(iam, kam)] = v
        for iam in (1.0, 0.8, 0.6):
            print('  0x042F48 in %-7s IAM %.1f settles at [80B8] = %s   (0x0ADFAC %.2f, 0x0D2CD8 %.1f)'
                  % (name, iam, '  '.join('%.4f at [8258] %.2f' % (table[(iam, k)], k)
                                          for k in (0.0, 2.0, 5.2734375, 7.3828125)), rec0, cap))
        if name == 'stock':
            assert all(close(table[(1.0, k)], 3.1640625) for k in (0.0, 2.0, 5.2734375, 7.3828125))
            assert [round(table[(0.8, k)], 2) for k in (0.0, 2.0, 5.2734375, 7.3828125)] == [3.16, 3.56, 4.22, 4.64]
        else:
            assert all(table[(1.0, k)] == 0.0 for k in (0.0, 2.0, 5.2734375, 7.3828125))      # IAM 1.0: 0 for any [8258]
            assert [round(table[(0.8, k)], 2) for k in (0.0, 2.0, 5.2734375, 7.3828125)] == [0.0, 0.4, 1.0, 1.0]
    for name, img in BINS:
        assert close(f32(img, 0x0D2CF4), 0.6) and close(f32(img, 0x0D2CE0), 0.1) and close(f32(img, 0x0D2CE4), 0.1)
        assert f32(img, 0x0D2CDC) == 1.0 and f32(img, 0x0D2CE8) == 0.0 and f32(img, 0x0D2CEC) == 3.0 and img[0x0D2986] == 38
    assert f32(STOCK, 0x0D2CD8) == 3.0 and f32(ROM, 0x0D2CD8) == 1.0 and f32(R19E, 0x0D2CD8) == 1.0
    assert all(close(v, 3.1640625) for v in DT.read_table(STOCK, 0x0ADFAC)['values'])
    assert all(v == 0.0 for v in DT.read_table(ROM, 0x0ADFAC)['values'] + DT.read_table(R19E, 0x0ADFAC)['values'])
    print('  0x042F48: [80B8] = 0 unless byte [7BE2] == 1 and [3234] >= 0.6; knock byte [81BA] != 0: -0.1 (floor 0); '
          'counter [80C0] <= 38: reload record [322C]; then [7BE0] != 1: -0.1; [7BE1] == 1: min([80B8] + 1.0, '
          'min([8258] - [8260], 0x0D2CD8) + 0x0ADFAC([6364])); the record keeps clamp(value, 0, 3.0)')

    # ---- 0x043368 -> [80DC]
    for name, img in BINS:
        assert f32(img, 0x0D2D14) == -0.5 and f32(img, 0x0D2D18) == 0.5 and close(f32(img, 0x0D2D1C), -0.02)
        assert all(v == 0 for v in DT.read_table(img, 0x0ADFE8)['values'] + DT.read_table(img, 0x0ADFF4)['values'])
    t = DT.read_table(ROM, 0x0AE260)
    assert t['axes']['x'] == [-40.0, -25.0, -15.0, 0.0, 15.0, 25.0, 40.0] and close(t['values'][0], -2.8444444) \
        and close(t['values'][-1], 2.8444444)
    for _ in range(120):
        d = q(RNG.choice([-60.0, -40.0, -7.5, 0.0, 3.0, 15.0, 40.0]))
        h0, h1 = q(RNG.choice([3000.0, 3010.0, 2990.0])), q(RNG.choice([3000.0, 3004.0]))
        gear, b6790, b5fb8 = RNG.choice([1, 3, 5]), RNG.choice([0, 1, 1, 2]), RNG.choice([0, 1])
        e = run_fn(ROM, 0x043368, {0x6650: d, 0x6810: B(gear), 0x6790: B(b6790), 0x5FB8: B(b5fb8), 0x6654: h0, 0x668C: h1})
        if b6790 != 1:
            expect(e, 0x043368, floats={0x80DC: 0.0})
        else:
            v0 = lookup1(ROM, 0x0AE260, d)
            v = clamp(fmac(v0, sub(h0, h1), f32(ROM, 0x0D2D1C)), -0.5, 0.5)
            expect(e, 0x043368, floats={0x80E0: v0, 0x80DC: v}, bytes_={0x80E4: 0})
            assert abs(v) <= 0.5
    print('  0x043368: [80DC] = 0 unless byte [6790] == 1; then clamp(0x0AE260([6650]) - 0.02*([6654] - [668C]), -0.5, '
          '+0.5) (the index records 0x0ADFE8 / 0x0ADFF4 are all 0, so slot 0 of both history arrays)')

    # ---- 0x044296 -> [81EC]
    for b6254 in (0, 1):
        for b970e in (0, 1):
            for b9718 in (0, 1):
                e = run_fn(ROM, 0x044296, {0x6254: B(b6254), 0x970E: B(b970e), 0x9718: B(b9718), 0x81F0: -1.40625,
                                           0x8260: 5.2734375, 0x828C: -0.25})
                v = 0.0 if b6254 == 1 else (add(add(q(-1.40625), 5.2734375), -0.25) if not (b970e or b9718) else q(-1.40625))
                expect(e, 0x044296, floats={0x81EC: v})
    print('  0x044296: [81EC] = 0 while byte [6254] == 1; else [81F0] + [8260] + [828C], or [81F0] alone while byte '
          '[970E] or [9718] is non-zero')
    # ---- 0x0459F6 -> [8260] = [8258] * [3234] (byte 0x0D299B = 0)
    for name, img in BINS:
        assert img[0x0D299B] == 0
    e = run_fn(ROM, 0x0459F6, {0x7F4C: 3000.0, 0x63F8: 1.2, 0x3234: 0.75, 0x8258: 5.2734375})
    expect(e, 0x0459F6, floats={0x8260: mul(5.2734375, 0.75)})
    # ---- 0x03FFD6 -> [7F3C]
    for name, img in BINS:
        assert f32(img, 0x0D2B18) == 0.0 and f32(img, 0x0D2B1C) == 1.0
    n = 0
    for b971b in (0, 1):
        for vals in ((0.0, 0.0, 0.0, 0.0), (5.0, 5.0, 12.0, 12.0), (-0.5, 0.0, 0.0, 0.0), (0.0, 0.0, 0.0, -1.0)):
            for b91f9 in (0, 1, 2):
                for old in (1.0, 0.4, 0.0):
                    cells = {0x9230: q(vals[0]), 0x9234: q(vals[1]), 0x9164: q(vals[2]), 0x9168: q(vals[3]),
                             0x91F9: B(b91f9), 0x971B: B(b971b), 0x7F3C: q(old)}
                    e = new_emu(ROM, {A(a): v for a, v in cells.items()})
                    run(e, 0x03FFD6)
                    if b971b:
                        expect(e, 0x03FFD6, floats={0x7F3C: 1.0})
                    elif min(vals) >= 0.0 and b91f9 == 1:
                        expect(e, 0x03FFD6, floats={0x7F3C: fmax(sub(q(old), 1.0), 0.0)})
                    else:
                        expect(e, 0x03FFD6)
                    n += 1
    print('  0x03FFD6: [7F3C] = 1.0 while byte [971B] != 0; else, when [9230] [9234] [9164] [9168] are all >= 0.0 '
          '(0x0D2B18) and byte [91F9] == 1, max([7F3C] - 1.0 (0x0D2B1C), 0) -- 0.0 in one call; else unchanged (%d runs)' % n)

    # ---- 0x0430DC -> byte [80C9], the byte whose rising edge arms the one-call [80C4] (added 2026-11-29)
    with private_rng(0x430DC):
        thr = (0x0D2CF8, 0x0D2CFC, 0x0D2D08, 0x0D2D0C, 0x0D2D00, 0x0D2D04)
        for name, img in BINS:
            assert [f32(img, a) for a in thr] == [0.0, 0.0, 0.0, 0.0, 200.0, 0.0], name
        armed = patched(ROM, {0x0D2D00: F(80.0), 0x0D2D04: F(900.0)})        # an image in which it CAN rise
        n = set_runs = 0
        for img in (ROM, STOCK, R19E, armed):
            for _ in range(150):
                c = {0x62F4: q(RNG.choice([-1.0, 0.0, 5.0])), 0x64E0: q(RNG.choice([-1.0, 0.0, 5.0])),
                     0x62DC: q(RNG.choice([-1.0, 0.0, 5.0])), 0x63F8: q(RNG.choice([-0.1, 0.0, 1.0])),
                     0x6350: q(RNG.choice([79.9, 80.0, 90.0, 199.9, 200.0, 215.0])),
                     0x6624: q(RNG.choice([-1.0, 0.0, 0.5, 800.0, 900.0, 900.5, 3000.0]))}
                b65f6, b726c, b6254 = (RNG.choice([0, 0, 0, 1, 2]) for _ in range(3))
                old = RNG.choice([0, 1])
                cells = dict(c)
                cells.update({0x65F6: B(b65f6), 0x726C: B(b726c), 0x6254: B(b6254), 0x80C9: B(old)})
                e = run_fn(img, 0x0430DC, cells)
                cal = lambda a: f32(img, a)
                if b65f6 == 1:
                    want, stored = 0, True                                   # 043122
                elif (fgt(cal(0x0D2CF8), c[0x62F4]) or fgt(cal(0x0D2CFC), c[0x64E0]) or fgt(cal(0x0D2D08), c[0x62DC])
                      or fgt(cal(0x0D2D0C), c[0x63F8]) or fgt(cal(0x0D2D00), c[0x6350]) or fgt(c[0x6624], cal(0x0D2D04))
                      or b726c == 1 or b6254 != 0):
                    want, stored = old, False                                # no store: kept
                else:
                    want, stored = 1, True                                   # 043168
                expect(e, 0x0430DC, bytes_={0x80C9: want} if stored else None)
                assert e.read_u8(A(0x80C9)) == want
                if want == 1 and old == 0:
                    set_runs += 1
                    # on the shipped images that takes coolant >= 200 with engine speed <= 0
                    assert img is armed or (c[0x6350] >= 200.0 and c[0x6624] <= 0.0)
                n += 1
        # directed: the one state that sets it, and each single condition failed in turn
        def go(img, upd, old=0):
            cells = {0x62F4: 5.0, 0x64E0: 5.0, 0x62DC: 5.0, 0x63F8: 1.0, 0x6350: 215.0, 0x6624: 0.0, 0x65F6: B(0),
                     0x726C: B(0), 0x6254: B(0), 0x80C9: B(old)}
            cells.update(upd)
            e = run_fn(img, 0x0430DC, cells)
            return e.read_u8(A(0x80C9)), ram_writes(e)
        for img in (ROM, STOCK, R19E):
            assert go(img, {}) == (1, {A(0x80C9)})                              # coolant 215, engine speed 0.0: set
            assert go(img, {0x6350: 200.0}) == (1, {A(0x80C9)})                 # >= 200.0 exactly
            for upd in ({0x6350: 199.9}, {0x6624: 0.5}, {0x6624: 800.0}, {0x62F4: -1.0}, {0x64E0: -1.0},
                        {0x62DC: -1.0}, {0x63F8: -0.1}, {0x726C: B(1)}, {0x6254: B(1)}, {0x6254: B(2)}):
                assert go(img, upd) == (0, set()) and go(img, upd, old=1) == (1, set()), upd      # kept, no store
            assert go(img, {0x65F6: B(1)}, old=1) == (0, {A(0x80C9)})           # cleared
            assert go(img, {0x6350: 90.0, 0x6624: 800.0}) == (0, set())         # a warm running engine: never set
            n += 26
        assert go(armed, {0x6350: 90.0, 0x6624: 800.0}) == (1, {A(0x80C9)})
        n += 1
    # ---- 0x04209A (whole function run; only the [804C] excerpt 0420B6..0420C8 / 0421B0..0421C6 is asserted)
    with private_rng(0x4209A):
        n209 = 0
        for img in (ROM, STOCK, R19E):
            for b8075 in (0x00, 0x01, 0x02, 0x03, 0xFD, 0xFF):
                for x, old, kk in ((3000.0, 2500.0, 0.25), (3000.0, 2999.9, 0.5), (1500.0, 4000.0, 0.0625),
                                   (800.0, 800.0, 1.0)):
                    e = new_emu(img, {A(0x6624): q(x), A(0x804C): q(old), A(0x8058): q(kk), A(0x8075): B(b8075)})
                    run(e, 0x04209A)
                    want = lag(q(x), q(old), q(kk), 0.1953125) if b8075 & 2 else q(x)
                    assert e.read_f32(A(0x804C)) == want, (hex(b8075), x, old, kk)
                    n209 += 1
    print('  0x04209A: [804C] = x while bit 1 of byte [8075] is clear; = 0x0BEA40(x, old [804C], k = [8058], snap '
          '0.1953) while it is set (%d whole runs; the rest of the function is not asserted)' % n209)
    print('  0x0430DC: byte [80C9] = 0 while byte [65F6] == 1; = 1 when [62F4] [64E0] [62DC] [63F8] are all >= 0.0, '
          '[6350] >= f32 0x0D2D00 (200.0), NOT (x > f32 0x0D2D04 (0.0)), byte [726C] != 1 and byte [6254] == 0; else '
          'kept (%d runs, three bins + a patched image): on the shipped images it rises only with [6350] >= 200 and '
          'x <= 0, so the one-call [80C4] = 0.039 needs that' % n)


# ================================================================== path inputs and the [803C] writer
def test_modes():
    print('\nthe inputs that choose a path of 0x03F368, and the [803C] writer, run whole from ROM')
    # ---- 0x05E99E: byte [8F24] (the 03F470 chain) is a keep-alive of byte [8F12] == 0x5A
    e = new_emu(ROM, {})
    e.stub(0x0BE81C)                 # critical-section pair with the mask saved through r4 (rtos_core_trace.txt)
    e.stub(0x0BE82C)
    seq = []
    for i, wr in enumerate([0x5A] + [None] * 9 + [0x5A, None, 0x5A] + [None] * 8):
        if wr is not None:
            assert e.call(0x05E878, regs={4: wr}) == 'return'       # SSM setter of address 0x18B
        run(e, 0x05E99E)
        assert e.read_u8(A(0x8F12)) == 0                            # 0x05D078(0) on every call
        seq.append(e.read_u8(A(0x8F24)))
    assert seq == [1] * 7 + [0] * 3 + [1] * 2 + [1] * 7 + [0] * 2, seq
    for name, img in BINS:
        assert u32(img, SET_TABLE + 4 * 0x18B) == 0x05E878 and u32(img, SET_TABLE + 4 * 0x18A) == 0x05E872
    print('  0x05E99E: byte [8F24] = 1 for the 7 calls that follow a write of 0x5A to byte [8F12] (SSM address 0x18B, '
          'setter 0x05E878), then 0; [8F12] is cleared on every call: sequence %s' % ''.join(map(str, seq)))
    # ---- byte [8F22] (bit 5 = the second condition of chain 1): three stores found, two of them store 0.
    # 0x05E994 = 0x05E99E then 0x05E9F0, and 0x05E9F0 clears [8F22] / [8F23] whenever byte [8F24] == 0 -- so a bit 5
    # written through SSM address 0x18A lasts only while the 0x5A keep-alive holds [8F24] at 1  (added 2026-11-29)
    for name, img in BINS:
        assert u16(img, 0x05E996) == 0xB002 and u16(img, 0x05E99A) == 0xA029      # bsr 0x05E99E / bra 0x05E9F0
    e = new_emu(ROM, {})
    e.stub(0x0BE81C)
    e.stub(0x0BE82C)

    def bit5():
        assert e.call(0x05EB32) == 'return'
        return e.R[0] & 0xFF
    assert e.call(0x05E872, regs={4: 0x20}) == 'return' and e.read_u8(A(0x8F22)) == 0x20 and bit5() == 1
    assert e.call(0x05E994) == 'return'                              # no keep-alive: cleared at once
    assert e.read_u8(A(0x8F22)) == 0 and e.read_u8(A(0x8F24)) == 0 and bit5() == 0
    e.call(0x05E878, regs={4: 0x5A})
    e.call(0x05E994)
    e.call(0x05E872, regs={4: 0x20})
    hist = []
    for _ in range(9):
        e.call(0x05E994)
        hist.append((e.read_u8(A(0x8F24)), bit5()))
    assert hist == [(1, 1)] * 6 + [(0, 0)] * 3, hist
    for v, want in ((0x00, 0), (0x20, 1), (0xDF, 0), (0xFF, 1)):
        e.ram_u8(A(0x8F22), v)
        assert bit5() == want
    e = new_emu(ROM, {A(0x8F22): B(0xFF), A(0x8F23): B(0xFF)})
    assert e.call(0x05E96C) == 'return'                              # the init (caller 0x047C40) stores 0 as well
    assert e.read_u8(A(0x8F22)) == 0 and e.read_u8(A(0x8F23)) == 0
    print('  byte [8F22]: setter 0x05E872 (SSM address 0x18A) stores the value; 0x05E9F0 (tail of 0x05E994) stores 0 '
          'whenever byte [8F24] == 0 and the init 0x05E96C stores 0; 0x05EB32 returns bit 5.  A written bit 5 is '
          'gone on the next 0x05E994 call without the keep-alive and lasts 6 calls after the last 0x5A')
    # ---- 0x01F4E0: f32 [62F8] = max([62DC] - [8798], 0) unless byte [6311]
    n = 0
    for _ in range(160):
        c = {0x62DC: q(RNG.choice([0.0, 0.3, 0.9, 1.5, 4.0, 35.0, 81.0])), 0x8798: q(RNG.choice([0.0, 0.5, 1.2])),
             0x844E: RNG.choice([0, 1]), 0x5E96: RNG.choice([0, 1, 2, 3]), 0x634C: RNG.choice([0, 1]),
             0x6311: RNG.choice([0, 1])}
        cells = {a: (v if a in (0x62DC, 0x8798) else B(v)) for a, v in c.items()}
        e = run_fn(ROM, 0x01F4E0, cells)
        lo = add(c[0x8798], f32(ROM, 0x0C32DC))
        b634c = 1 if fgt(lo, c[0x62DC]) else (c[0x634C] if fgt(add(lo, f32(ROM, 0x0C32E0)), c[0x62DC]) else 0)
        if c[0x844E] == 0 or c[0x5E96] >= 2:
            b6311 = 0
        else:
            b6311 = 1 if b634c == 1 else c[0x6311]
        want = 0.0 if b6311 else fmax(sub(c[0x62DC], c[0x8798]), 0.0)
        assert f2b(e.read_f32(A(0x62F8))) == f2b(want), (c, e.read_f32(A(0x62F8)), want)
        assert e.read_u8(A(0x6311)) == b6311
        n += 1
        count('writer 01F4E0')
    print('  0x01F4E0: [62F8] = max([62DC] - [8798], 0), or 0.0 while byte [6311] != 0 (%d runs)' % n)
    # ---- 0x041E00: [803C]
    def model_1E00(c, img):
        req, cnt = c[0x5E64], c[0x8048] & 0xFFFF
        lt1 = fgt(1.0, req)
        out = {}
        if (lt1 or not (sx16(cnt) >= sx16(u16(img, 0x0D29CC)))) and (c[0x5DD8] & 0xFF) == 1 and not lt1:
            t = lookup1(img, 0x0ADE1C, req)
            out[0x8044] = t
            if img[0x0D2983] == 0xAA:
                out[0x803C] = fmin(add(sub(c[0x8258], c[0x81EC]), t), 0.0)
            else:
                out[0x803C] = t
            flag = 1
        else:
            out[0x803C] = fmin(add(c[0x803C], lookup1(img, 0x0ADE30, c[0x6624])), 0.0)
            flag = 0
        cnt2 = 0 if lt1 else min(cnt + 1, 0xFFFF)
        return out, flag, cnt2

    alt = patched(ROM, {0x0D2983: bytes([0])})
    for img in (ROM, alt, STOCK):
        for _ in range(120):
            c = {0x5E64: q(RNG.choice([0.0, 0.99, 1.0, 1.9607843, 3.9, 7.8431373, 25.0, 100.0])),
                 0x6624: q(RNG.choice([300.0, 600.0, 800.0, 3000.0])), 0x8258: q(RNG.choice([0.0, 5.2734375])),
                 0x81EC: q(RNG.choice([0.0, 5.2734375, 3.8671875, -1.40625])), 0x803C: q(RNG.choice([0.0, -4.921875, -20.0390625])),
                 0x5DD8: RNG.choice([0, 1, 1, 2]), 0x8048: RNG.choice([0, 1, 124, 125, 126, 0xFFFF])}
            cells = {a: (B(v) if a == 0x5DD8 else ('w', v) if a == 0x8048 else v) for a, v in c.items()}
            e = new_emu(img, {A(a): v for a, v in cells.items()})
            run(e, 0x041E00)
            assert not e.uninit_reads
            out, flag, cnt2 = model_1E00(c, img)
            for a, v in out.items():
                assert f2b(e.read_f32(A(a))) == f2b(v), (hex(a), e.read_f32(A(a)), v, c)
            assert e.read_u8(A(0x8040)) == flag and e.read_u16(A(0x8048)) == cnt2
            assert out[0x803C] <= 0.0
            count('writer 041E00')
    for name, img in BINS:
        assert img[0x0D2983] == 0xAA and u16(img, 0x0D29CC) == 125
    print('  0x041E00: while byte [5DD8] == 1, [5E64] >= 1.0 and word [8048] < 125: [803C] = min(([8258] - [81EC]) + '
          '0x0ADE1C([5E64]), 0) (byte 0x0D2983 == 0xAA; the bare record otherwise); else [803C] = min([803C] + '
          '0x0ADE30(x), 0).  Never above 0.  0.0 from a zero start while the request stays below 1.0')


# ================================================================== SSM getters / setters
GET_TABLE, SET_TABLE = 0x06423C, 0x064F7C        # 848 getters, then 848 setters (index = SSM address)


def pack8(v, off, step):
    """0x0BE5A8: r0 = clamp(trunc((fr4 - fr6) / fr5 + 0.5), 0, 255), fr6 = off, fr5 = step (model in doubles)"""
    return max(0, min(255, int(math.floor((v - off) / step + 0.5)))) if (v - off) / step + 0.5 >= 0 else 0


def test_ssm():
    print('\nSSM: which cell each logged timing value reads (logs/logcfg.txt ids), getters run from ROM')
    slots = {0x11: 0x05D37E, 0xF9: 0x05DFEC, 0x199: 0x05E5F4, 0x28: 0x05D4DA, 0x3C: 0x05D6A2, 0x3D: 0x05D6B8}
    for name, img in BINS:
        for sid, fn in slots.items():
            assert u32(img, GET_TABLE + 4 * sid) == fn, (name, hex(sid))
        assert u32(img, SET_TABLE + 4 * 0x2B5) == 0x05E8D0 and u32(img, GET_TABLE + 4 * 0x2B5) == 0x05E75E
        assert u32(img, SET_TABLE + 4 * 0x6F) == 0x05E774 and u32(img, GET_TABLE + 4 * 0x6F) == 0x05DC6E
    assert SET_TABLE == GET_TABLE + 4 * 848
    rows = []
    for v in (-25.0, -20.0, -4.9609375, 0.0, 11.9921875, 14.8046875, 20.078125, 23.90625, 32.03125, 62.26, K6965):
        e = new_emu(ROM, {A(0x7E90): q(v)})
        run(e, 0x05D37E)
        byte = e.R[0]
        assert byte == pack8(q(v), -64.0, 0.5) and not ram_writes(e)
        rows.append((v, byte, (byte - 128) / 2.0))
        assert byte == 255 or abs((byte - 128) / 2.0 - v) <= 0.25 + 1e-6      # the byte saturates at 255 = 63.5 deg
        count('ssm getter')
    print('  id 0x11 "Ignition Total Timing" -> 0x05D37E: byte = trunc(([7E90] + 64) / 0.5 + 0.5); logcfg (x - 128) / 2')
    print('     ' + '  '.join('%.2f->%d->%.1f' % r for r in rows))
    for v in (0.0, 0.5, 0.75, 1.0):
        e = new_emu(ROM, {A(0x3234): q(v)})
        run(e, 0x05DFEC)
        assert e.R[0] == pack8(v, 0.0, 0.0625) and e.R[0] / 16.0 == v
        count('ssm getter')
    print('  id 0xF9 "IAM" -> 0x05DFEC: byte = [3234] / 0.0625; logcfg x / 16  (so [3234] is the logged IAM, 0..1)')
    for v in (-8.0, -1.40625, -0.25, 0.0, 1.75):
        e = new_emu(ROM, {A(0x828C): q(v)})
        run(e, 0x05E5F4)
        assert e.R[0] == pack8(v, -32.0, 0.25) and abs(e.R[0] * 0.25 - 32.0 - v) <= 0.125
        count('ssm getter')
    print('  id 0x199 "Fine Learning Knock Correction" -> 0x05E5F4: byte = ([828C] + 32) / 0.25; logcfg x*0.25 - 32')
    e = new_emu(ROM, {A(0x8260): 5.2734375, A(0x828C): -1.40625})
    run(e, 0x05D4DA)
    assert e.R[0] == pack8(5.2734375 - 1.40625, -64.0, 0.5)
    print('  id 0x28 -> 0x05D4DA: byte = ([8260] + [828C] + 64) / 0.5 (not in logcfg);  "Feedback Knock Correction" is '
          'logged as the float at 0xFF81F0 = [81F0] read directly (paramid 0xFF81F0, isfloat)')
    # the setters
    for v in (0, 1, 2, 3, 0xF3):
        e = new_emu(ROM, {})
        assert e.call(0x05E8D0, regs={4: v}) == 'return'
        assert e.read_u8(A(0x8F16)) == v and ram_writes(e) == {A(0x8F16)}
    for v in (0, 3, 5, 200):
        e = new_emu(ROM, {})
        assert e.call(0x05E774, regs={4: v}) == 'return'
        assert e.read_f32(A(0x8F04)) == float(v) and ram_writes(e) == cellset([(A(0x8F04), 4)])
    print('  SSM address 0x2B5: setter 0x05E8D0 writes byte [8F16] = the value (getter 0x05E75E reads it back); '
          'address 0x6F: setter 0x05E774 writes f32 [8F04] = the byte as a float')


# ================================================================== whole passes
_TB = {}


def interp2(rom, rec, a4, a8):
    """independent bilinear through desc_types (doubles): "y" = the +4 axis, "x" = the +8 axis, values[x][y]"""
    if (id(rom), rec) not in _TB:
        _TB[(id(rom), rec)] = DT.read_table(rom, rec)
    t = _TB[(id(rom), rec)]

    def pos(ax, v):
        if v <= ax[0]:
            return 0, 0, 0.0
        if v >= ax[-1]:
            return len(ax) - 1, len(ax) - 1, 0.0
        for i in range(len(ax) - 1):
            if ax[i] <= v <= ax[i + 1]:
                return i, i + 1, (v - ax[i]) / (ax[i + 1] - ax[i])
        raise AssertionError
    i0, i1, fy = pos(t['axes']['y'], a4)
    j0, j1, fx = pos(t['axes']['x'], a8)
    V = t['values']
    lo = V[j0][i0] + (V[j0][i1] - V[j0][i0]) * fy
    hi = V[j1][i0] + (V[j1][i1] - V[j1][i0]) * fy
    return lo + (hi - lo) * fx


PASS_ORDER = (0x0403C4, 0x040420, 0x042A32, 0x044188, 0x044296, 0x03FFD6, 0x04004A, 0x042D20, 0x042D54, 0x042F48,
              0x04317A, 0x0431B0, 0x043368, 0x043464, 0x04359C, 0x03F00C, 0x03F368)


def one_pass(img, load, x, ect, iat, gear=3, passes=3, extra=None):
    e = new_emu(img, {})                     # RAM all zero, as after the reset fill of 0xFFFF4000..BF9F
    for a, v in ((0x6624, x), (0x679C, x), (0x63F8, load), (0x6350, ect), (0x6364, iat), (0x65FC, 60.0),
                 (0x62F8, 20.0), (0x7F10, 1.0), (0x3234, 1.0)):
        e.ram_f32(A(a), q(v))
    e.ram_u8(A(0x6812), gear)
    e.ram_u8(A(0x6810), gear)
    for a, v in (extra or {}).items():
        (e.ram_u8(A(a), v[1]) if isinstance(v, tuple) else e.ram_f32(A(a), q(v)))
    run(e, 0x03FA8C)                          # init of the bounds block ([7EC0] = [7EC4] = [7ECC] = 69.65, [7EDC] = 12.0)
    e.ram_u8(A(0x65F6), 1)
    run(e, 0x0402D6)                          # init + reset of the base block ([7F60] = 0xFFFF, [7F3C] = 1.0, [7F62] = 0)
    e.ram_u8(A(0x65F6), 0)
    for _ in range(passes):
        for fn in PASS_ORDER:
            run(e, fn)
    return e


def test_pass():
    print('\nSUBSET passes from zeroed RAM: 17 functions (PASS_ORDER) = 15 of the 54 that task 0x04AA58 calls from '
          '04AB28 to 04AC66 plus two writers of other tasks, k = [7F10] SEEDED 1.0, the writers of [8258] / [8260] / '
          '[7F18] / [7F10] NOT run -- so the '
          'knock-advance term [81EC] is 0 by construction.  This checks base map + coolant + intake-air against the '
          'definition tables; it is NOT what a pass of the task logs (test_full_slice is)')
    print('   bin      load   speed   ECT   IAT | base map   ECT term  IAT term  cyl3 | [7E90]   [7E9C]  -> byte of the subset')
    pts = [(0.65, 1600.0, 90.0, 25.0), (1.2, 3000.0, 90.0, 30.0), (2.135, 4400.0, 90.0, 40.0), (2.6, 5200.0, 95.0, 45.0),
           (1.0, 2000.0, 20.0, 5.0), (3.0, 6000.0, 105.0, 60.0), (0.4, 2400.0, 90.0, 50.0), (1.55, 3500.0, 100.0, 35.0)]
    for name, img in BINS:
        for load, x, ect, iat in pts:
            e = one_pass(img, load, x, ect, iat)
            base = interp2(img, MAP_A, load, x)
            t_ect = interp1(img, 0x0ADBD8, ect)
            t_iat = interp1(img, 0x0ADC14, iat) * interp2(img, 0x0AE38C, x, load)
            cyl3 = interp2(img, 0x0AE62C, x, load) if ect >= 60.0 else 0.0
            got0, got3 = e.read_f32(A(0x7E90)), e.read_f32(A(0x7E9C))
            assert close(e.read_f32(A(0x7F0C)), base, 2e-4), (name, load, x, e.read_f32(A(0x7F0C)), base)
            assert close(e.read_f32(A(0x7F68)), t_ect, 2e-4) and close(e.read_f32(A(0x7F6C)), t_iat, 2e-4)
            assert abs(got0 - (base + t_ect + t_iat)) < 2e-3, (name, load, x, got0, base, t_ect, t_iat)
            assert abs(got3 - (base + t_ect + t_iat + cyl3)) < 2e-3
            # every other term of the sum is 0.0 on these SUBSET passes (most of their writers are not run)
            for a, _ in SUM16[3:]:
                assert e.read_f32(A(a)) == 0.0, (name, hex(a), e.read_f32(A(a)))
            assert e.read_f32(A(0x80B8)) == 0.0 and e.read_f32(A(0x80DC)) == 0.0
            assert e.read_f32(A(0x7EC0)) == K6965 and e.read_f32(A(0x7EC4)) == K6965 and e.read_f32(A(0x7EE4)) == -20.0
            run(e, 0x05D37E)
            byte = e.R[0]
            print('   %-7s %5.2f  %6.0f  %4.0f  %4.0f | %8.4f  %8.4f  %8.4f  %4.2f | %7.4f %7.4f  -> %5.1f'
                  % (name, load, x, ect, iat, base, t_ect, t_iat, cyl3, got0, got3, (byte - 128) / 2.0))
            count('whole pass')
    # the per-gear term in a whole pass: 5th gear at the cell that holds 13.0 in 20.19c
    live = patched(ROM, {0x0D2D48: F(1.0)})
    a = one_pass(ROM, 3.0, 4000.0, 90.0, 20.0, gear=5)
    b = one_pass(live, 3.0, 4000.0, 90.0, 20.0, gear=5)
    c = one_pass(ROM, 3.0, 4000.0, 90.0, 20.0, gear=3)
    assert a.read_u8(A(0x80F8)) == 1 and a.read_u8(A(0x80F9)) == 1 and a.read_f32(A(0x80F4)) == 13.0
    assert a.read_f32(A(0x80F0)) == 0.0 and b.read_f32(A(0x80F0)) == 13.0
    assert a.read_f32(A(0x7E90)) == c.read_f32(A(0x7E90)) and close(b.read_f32(A(0x7E90)) - a.read_f32(A(0x7E90)), 13.0, 1e-6)
    print('  5th gear, load 3.0, 4000 rpm in 20.19c: record value [80F4] = 13.0, [80F0] = 0.0, [7E90] = %.4f (same as in '
          '3rd); with 0x0D2D48 patched to 1.0 the same pass gives [80F0] = 13.0 and [7E90] = %.4f'
          % (a.read_f32(A(0x7E90)), b.read_f32(A(0x7E90))))
    # the definition scales these records x * -0.12 (32BITBASE scaling "PerGearIgnitionCompensation"): that is
    # what the pass gives when the multiplier holds -0.12
    neg = patched(ROM, {0x0D2D48: F(-0.12)})
    d = one_pass(neg, 3.0, 4000.0, 90.0, 20.0, gear=5)
    assert close(d.read_f32(A(0x80F0)), -1.56, 1e-6) and close(d.read_f32(A(0x7E90)) - a.read_f32(A(0x7E90)), -1.56, 1e-5)
    print('  with 0x0D2D48 = -0.12 (the factor the definition scaling x * -0.12 assumes): [80F0] = %.2f, [7E90] = %.4f'
          % (d.read_f32(A(0x80F0)), d.read_f32(A(0x7E90))))
    # [90A8] and [7F3C] make no difference to the BASE-MAP value in 20.19c (four equal maps, equal axes); [7F3C]
    # does nothing through B / D in stock either.  (In the subset [7E90] moves only with [7F0C]: the [8258] writer,
    # the other consumer of [90A8], is not run here -- test_full_slice.)
    for name, img in BINS:
        ta, tb, tc, td = (DT.read_table(img, r) for r in (MAP_A, MAP_B, MAP_C, MAP_D))
        eq_ab = ta['values'] == tb['values'] and ta['axes'] == tb['axes']
        eq_cd = tc['values'] == td['values'] and tc['axes'] == td['axes']
        eq_ac = ta['values'] == tc['values']
        assert eq_ab and eq_cd and eq_ac == (name != 'stock') and ta['axes'] == tc['axes'], name
        outs = []
        for w in (0.0, 1.0):
            for f in (0.0, 1.0):
                e = one_pass(img, 1.2, 3000.0, 90.0, 20.0, extra={0x90A8: w})
                e.ram_f32(A(0x7F3C), f)
                e.ram_u8(A(0x91F9), 0)
                for fn in PASS_ORDER:
                    run(e, fn)
                outs.append(e.read_f32(A(0x7E90)))
                count('whole pass')
        assert outs[0] == outs[1] and outs[2] == outs[3], (name, outs)
        if name != 'stock':
            assert close(outs[0], outs[2], 1e-6)
        print('  %-7s SUBSET, load 1.2, 3000 rpm: [90A8] = 0 -> %.4f, [90A8] = 1 -> %.4f; [7F3C] 0 or 1 changes '
              'nothing (Primary == Reference in every cell and on every axis point)' % (name, outs[0], outs[2]))


# ================================================================== the FULL task slice (review items C34 / C18)
def slice_calls(rom):
    """the calls of task 0x04AA58 from 04AB28 to 04AC66, read from the bytes: mov.l @(pool),r2 / jsr @r2 / nop"""
    out, pc = [], 0x04AB26
    while pc <= 0x04AC64:
        w = u16(rom, pc)
        assert (w >> 8) == 0xD2 and u16(rom, pc + 2) == 0x420B and u16(rom, pc + 4) == 0x0009, hex(pc)
        out.append(u32(rom, (pc & ~3) + 4 + 4 * (w & 0xFF)))
        pc += 6
    return out


# writers of sum terms / of their inputs that run in OTHER tasks (0x04907C every 8 ticks, 0x049CF0 every 32):
# [7F68], [7F6C], [8038], [803C], [804C], [805C], [80B4], byte [80C9], word [7F60], byte [80C0],
# and k = [7F10].  With the slice (which reaches [7F74] [7FBC] [8028] through 0x040516 / 0x040918 / 0x0419BA) every
# one of the twenty addends of the normal path has its writer run.
K_WRITER = 0x03FBBC
OTHER_NO_K = (0x0403C4, 0x040420, 0x041DA8, 0x041E00, 0x04209A, 0x042506, 0x042ED8, 0x0430DC, 0x04029A, 0x043022)
OTHER_TASKS = OTHER_NO_K + (K_WRITER,)
KCA_1, KCA_2 = 0x0AE680, 0x0AE69C          # the records 0x045970 blends into [8258] with w = [90A8]


def full_start(img, load, x, ect, iat, iam=1.0, extra=None):
    e = new_emu(img, {})                      # RAM all zero, as after the reset fill of 0xFFFF4000..BF9F
    e.stub(0x0BE81C)                          # critical-section pair with the mask saved through r4
    e.stub(0x0BE82C)
    for a, v in ((0x6624, x), (0x679C, x), (0x63F8, load), (0x6350, ect), (0x6354, ect), (0x6364, iat), (0x65FC, 60.0),
                 (0x62F8, 20.0), (0x3234, iam)):
        e.ram_f32(A(a), q(v))
    e.ram_u8(A(0x6812), 3)
    e.ram_u8(A(0x6810), 3)
    for a, v in (extra or {}).items():
        (e.ram_u8(A(a), v[1]) if isinstance(v, tuple) else e.ram_f32(A(a), q(v)))
    assert e.call(0x03FA8C) == 'return'       # init of the bounds block
    e.ram_u8(A(0x65F6), 1)
    assert e.call(0x0402D6) == 'return'       # init + reset of the base block
    e.ram_u8(A(0x65F6), 0)
    return e


def full_passes(e, order, n, other=OTHER_TASKS):
    for _ in range(n):
        for fn in tuple(other) + tuple(order):
            assert e.call(fn) == 'return', hex(fn)        # nothing skipped, nothing stubbed but the SR pairs
        count('full-slice pass')


def full_settled(img, load, x, ect, iat, order, **kw):
    """2 interleaved passes, 70 more calls of the k writer 0x03FBBC, 3 more passes (k reaches 1.0 in 65 calls)"""
    e = full_start(img, load, x, ect, iat, **kw)
    full_passes(e, order, 2)
    for _ in range(70):
        assert e.call(K_WRITER) == 'return'
    full_passes(e, order, 3)
    return e


def test_full_slice():
    print('\nFULL-SLICE passes from zeroed RAM: every function task 0x04AA58 calls from 04AB28 (0x042A32) to 04AC66 '
          '(0x03F368), in task order, plus the writers of the other tasks; nothing forced but the inputs')
    full = slice_calls(ROM)
    assert len(full) == 54 and full[0] == 0x042A32 and full[-1] == 0x03F368
    assert slice_calls(STOCK) == full and slice_calls(R19E) == full
    idx = {f: i for i, f in enumerate(full)}
    # the order the claims lean on: [8258] (0x045970) -> [8260] (0x0459F6) -> [81EC] (0x044296) -> [7F18] (0x03FCA2)
    # -> [7F0C] (0x04004A) -> [80B8] (0x042F48) -> the sum; and none of PASS_ORDER's 13 slice members is missing
    chain = (0x045970, 0x0459F6, 0x044296, 0x03FCA2, 0x04004A, 0x042F48, 0x03F00C, 0x03F368)
    assert [idx[f] for f in chain] == sorted(idx[f] for f in chain)
    sub = [f for f in PASS_ORDER if f in idx]
    assert len(PASS_ORDER) == 17 and len(sub) == 15 and set(PASS_ORDER) - set(idx) == {0x0403C4, 0x040420}
    print('  %d calls read from the bytes (same list in the three bins); PASS_ORDER holds 15 of them (+ 2 writers of '
          'other tasks) and none of 0x045970 0x0459F6 0x03FCA2' % len(full))
    # the three addend writers the slice reaches through a wrapper: bsr / jsr targets read from the census
    cen = {int(f['entry'], 16): f for f in
           json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']}
    for wrap, writer in ((0x040516, 0x040528), (0x040918, 0x0410D4), (0x0419BA, 0x041BE4)):
        assert wrap in idx and '0x%06X' % writer in cen[wrap]['callees'], hex(wrap)
    # and every addend of the normal path has its writer in the slice or in OTHER_TASKS
    addend_writer = {0x7F0C: 0x04004A, 0x7F68: 0x0403C4, 0x7F6C: 0x040420, 0x7F74: 0x040516, 0x7FBC: 0x040918,
                     0x8000: 0x0415B8, 0x81EC: 0x044296, 0x8028: 0x0419BA, 0x8038: 0x041DA8, 0x803C: 0x041E00,
                     0x805C: 0x042506, 0x8084: 0x042A32, 0x80B4: 0x042ED8, 0x80C4: 0x0431B0, 0x80E8: 0x043464,
                     0x80F0: 0x04359C, 0x8088: 0x042D54, 0x81DC: 0x044188, 0x80B8: 0x042F48, 0x80DC: 0x043368}
    assert set(a for a, _ in SUM16) <= set(addend_writer) and len(addend_writer) == 20
    assert all(f in idx or f in OTHER_TASKS for f in addend_writer.values())
    for f in (0x045970, 0x0459F6, 0x03FCA2, 0x0448F4, 0x04438C, 0x0415B8):
        assert f not in PASS_ORDER
    print('   bin      load   speed   ECT   IAT | base map  ECT term  IAT term  [8258] | [7E90]  -> logged')
    pts = [(0.65, 1600.0, 90.0, 25.0), (1.2, 3000.0, 90.0, 30.0), (2.135, 4400.0, 90.0, 40.0), (2.6, 5200.0, 95.0, 45.0),
           (1.0, 2000.0, 20.0, 5.0), (3.0, 6000.0, 105.0, 60.0), (0.4, 2400.0, 90.0, 50.0), (1.55, 3500.0, 100.0, 35.0)]
    quoted = {}
    for name, img in BINS:
        for load, x, ect, iat in pts:
            e = full_settled(img, load, x, ect, iat, full)
            base = interp2(img, MAP_A, load, x)
            t_ect = interp1(img, 0x0ADBD8, ect)
            t_iat = interp1(img, 0x0ADC14, iat) * interp2(img, 0x0AE38C, x, load)
            kca = interp2(img, KCA_1, load, x)                    # w = [90A8] = 0: the first record alone
            got = e.read_f32(A(0x7E90))
            assert e.read_f32(A(0x7F10)) == 1.0 and close(e.read_f32(A(0x7F0C)), base, 2e-4)
            assert close(e.read_f32(A(0x7F68)), t_ect, 2e-4) and close(e.read_f32(A(0x7F6C)), t_iat, 2e-4)
            assert close(e.read_f32(A(0x8258)), kca, 2e-4), (name, load, x, e.read_f32(A(0x8258)), kca)
            assert e.read_f32(A(0x8260)) == e.read_f32(A(0x8258)) == e.read_f32(A(0x81EC))     # IAM 1.0, no FBKC / FLKC
            assert abs(got - (base + t_ect + t_iat + kca)) < 2e-3, (name, load, x, got, base, t_ect, t_iat, kca)
            # in THESE runs (every input not listed above at its RAM-zero value) the other terms stay 0.0
            for a, _ in SUM16[3:]:
                if a != 0x81EC:
                    assert e.read_f32(A(a)) == 0.0, (name, hex(a), e.read_f32(A(a)))
            assert e.read_f32(A(0x80B8)) == 0.0 and e.read_f32(A(0x80DC)) == 0.0 and e.read_f32(A(0x81F0)) == 0.0
            assert e.read_u8(A(0x6254)) == 0 and e.read_u8(A(0x85D7)) == 0 and e.read_u8(A(0x7D18)) == 0
            run(e, 0x05D37E)
            logged = (e.R[0] - 128) / 2.0
            quoted[(name, load, x)] = (got, logged)
            print('   %-7s %5.2f  %6.0f  %4.0f  %4.0f | %8.4f  %8.4f  %8.4f  %6.4f | %7.4f  -> %5.1f'
                  % (name, load, x, ect, iat, base, t_ect, t_iat, kca, got, logged))
    # the figures the trace quotes
    assert close(quoted[('20.19c', 1.2, 3000.0)][0], 18.3203125, 1e-6) and quoted[('20.19c', 1.2, 3000.0)][1] == 18.5
    assert close(quoted[('20.19c', 2.135, 4400.0)][0], 15.5078, 1e-5) and close(quoted[('20.19c', 3.0, 6000.0)][0], 10.3178, 1e-5)
    assert close(quoted[('stock', 1.2, 3000.0)][0], 19.1016, 1e-5) and quoted[('stock', 1.2, 3000.0)][1] == 19.0
    assert close(quoted[('20.19c', 0.65, 1600.0)][0], 21.1328, 1e-5)          # a cell where the [8258] records hold 0
    assert quoted[('20.19e', 1.2, 3000.0)] == quoted[('20.19c', 1.2, 3000.0)]
    # the shortcut (70 bare calls of the k writer) against 80 honestly interleaved passes, 20.19c
    e = full_start(ROM, 1.2, 3000.0, 90.0, 30.0)
    full_passes(e, full, 80)
    assert e.read_f32(A(0x7E90)) == quoted[('20.19c', 1.2, 3000.0)][0] and e.read_f32(A(0x7F10)) == 1.0
    print('  [7E90] = base map + coolant + intake-air + [8258] to within 0.002 at the 24 points (IAM 1.0, [81F0] = '
          '[828C] = 0, w = [90A8] = 0): 20.19c load 1.2 / 3000 / 90 C / IAT 30 = 14.80 + 0.0 - 1.76 + 5.27 = 18.32 -> '
          'logged 18.5 (80 interleaved passes give the same cell)')

    # ---- the state right after a reset: k = [7F10] = 0 until 0x03FBBC has run
    print('  k = [7F10] = 0 (no 0x03FBBC call yet):')
    for name, img in (('20.19c', ROM), ('stock', STOCK)):
        for load, x in ((1.2, 3000.0), (0.4, 2400.0)):
            e = full_start(img, load, x, 90.0, 30.0)
            full_passes(e, full, 3, other=OTHER_NO_K)            # everything but the k writer
            mapv, idle = e.read_f32(A(0x7F48)), e.read_f32(A(0x7F18))
            assert e.read_f32(A(0x7F10)) == 0.0 and e.read_f32(A(0x7F0C)) == idle
            assert close(mapv, interp2(img, MAP_A, load, x), 2e-4)
            row = [e.read_f32(A(0x7F0C))]
            for ncall in (1, 32, 40):
                for _ in range(ncall):
                    assert e.call(0x03FBBC) == 'return'
                full_passes(e, full, 1, other=())
                row.append(e.read_f32(A(0x7F0C)))
            kk = e.read_f32(A(0x7F10))
            assert kk == 1.0 and row[3] == mapv
            if mapv < idle:        # a map value BELOW the idle-side value is taken as soon as |k| > 0.0039: one step
                assert row[1] == mapv and row[2] == mapv
            else:                  # a map value ABOVE it is reached in proportion to k
                assert idle < row[1] < row[2] < mapv and close(row[1], 0.0156 * mapv + (1 - 0.0156) * idle, 1e-4)
            print('   %-7s load %.1f / %4.0f rpm: map %.4f, idle side [7F18] %.4f -> [7F0C] %.4f at k = 0; %.4f after '
                  'ONE 0x03FBBC call; %.4f after 33; %.4f after 73 (k = 1)' % (name, load, x, mapv, idle, *row))
    e = full_start(ROM, 1.2, 3000.0, 90.0, 30.0)
    full_passes(e, full, 3, other=OTHER_NO_K)
    assert e.read_f32(A(0x7F0C)) == 20.078125 and e.read_f32(A(0x7E90)) == 23.59375

    # ---- the Cruise weight w = [90A8] and the Reference weight f = [7F3C], forced, in the full slice
    for name, img in BINS:
        k1, k2 = DT.read_table(img, KCA_1), DT.read_table(img, KCA_2)
        assert k1['axes']['y'] == k2['axes']['y']
        if name == 'stock':
            assert k1['axes'] == k2['axes'] and k1['values'] != k2['values']
        else:      # same data, DIFFERENT engine-speed axes
            assert k1['values'] == k2['values'] and k1['axes']['x'] != k2['axes']['x']
            assert k1['axes']['x'] == [800.0, 1200.0, 1600.0, 1900.0, 2200.0, 2600.0, 3000.0, 3300.0, 3700.0, 4000.0,
                                       4400.0, 4800.0, 5200.0, 5550.0, 5900.0, 6200.0, 6600.0, 7000.0]
            assert k2['axes']['x'] == [800.0, 1200.0, 1600.0, 2000.0, 2400.0, 2800.0, 3200.0, 3600.0, 4000.0, 4400.0,
                                       4800.0, 5200.0, 5600.0, 6000.0, 6400.0, 6800.0, 7200.0, 7600.0]
            assert (u32(img, KCA_1 + 8), u32(img, KCA_2 + 8)) == (0x0D58BC, 0x0D5A7C)
            assert [round(v, 2) for v in k1['axes']['y'][:5]] == [0.27, 0.5, 0.65, 0.94, 1.2] and k1['axes']['y'][-3:] == \
                [3.533750057220459, 3.7668750286102295, 4.0]
            for i, row in enumerate(k1['values']):                    # values[engine-speed row][load column]
                assert row[:4] == [0.0] * 4 and row[4:15] == [5.2734375] * 11, i
                top = (5.2734375, 5.2734375) if i < 7 else (6.328125, 6.328125) if i == 7 else \
                    (6.6796875, 7.3828125) if i == 8 else (7.3828125, 7.3828125)
                assert (row[15], row[16]) == top, (i, row[15:])
            worst, region = 0.0, []
            for li in range(0, 77):
                ld = 0.2 + li * 0.05
                for sp in range(800, 7601, 50):
                    d = abs(interp2(img, KCA_1, ld, float(sp)) - interp2(img, KCA_2, ld, float(sp)))
                    worst = max(worst, d)
                    if d > 1e-9:
                        region.append((ld, sp))
            assert close(worst, 0.791015625, 1e-6)
            assert min(r[0] for r in region) > 3.53 and min(r[1] for r in region) > 3000 and max(r[1] for r in region) < 4400
            print('  %-7s records 0x0AE680 / 0x0AE69C: same data, engine-speed axes differ; they give different values '
                  'only for load > 3.53 and 3000 < speed < 4400, by at most %.4f' % (name, worst))
        wpts = ((4.0, 3500.0), (3.8, 3450.0), (1.2, 3000.0), (3.9, 5000.0))
        for load, x in wpts:
            r = []
            for w in (0.0, 1.0):
                e = full_settled(img, load, x, 90.0, 30.0, full, extra={0x90A8: w})
                assert e.read_f32(A(0x90A8)) == w                       # nothing in the slice writes it
                r.append((e.read_f32(A(0x7E90)), e.read_f32(A(0x7F0C)), e.read_f32(A(0x8258))))
            assert close(r[0][2], interp2(img, KCA_1, load, x), 2e-4) and close(r[1][2], interp2(img, KCA_2, load, x), 2e-4)
            d90, d0c, d58 = r[1][0] - r[0][0], r[1][1] - r[0][1], r[1][2] - r[0][2]
            assert abs(d90 - (d0c + d58)) < 2e-5                        # [7E90] moves by base map + [8258], nothing else
            if name != 'stock':
                assert d0c == 0.0                                       # the base-map value does not see w
                if (load, x) == (4.0, 3500.0):
                    assert close(r[0][0], 6.5430, 1e-4) and close(r[1][0], 5.7520, 1e-4) and close(d58, -0.791015625, 1e-5)
                elif (load, x) == (3.8, 3450.0):
                    assert close(r[0][0], 7.8940, 1e-4) and close(r[1][0], 7.3292, 1e-4)
                else:
                    assert d90 == 0.0
            elif (load, x) == (1.2, 3000.0):
                assert close(r[0][1], 14.2773, 1e-5) and close(r[1][1], 24.3359, 1e-5)
            print('   %-7s load %.1f / %4.0f rpm: w = 0 -> [7E90] %7.4f ([7F0C] %7.4f, [8258] %.4f);  w = 1 -> %7.4f '
                  '(%7.4f, %.4f)' % (name, load, x, r[0][0], r[0][1], r[0][2], r[1][0], r[1][1], r[1][2]))
        # f: 1.0 from the reset and held while byte [91F9] != 1; falls to 0.0 in one call with [91F9] == 1 (0x03FFD6)
        r = []
        for b91f9 in (0, 1):
            e = full_settled(img, 1.2, 3000.0, 90.0, 30.0, full, extra={0x91F9: ('b', b91f9)})
            r.append((e.read_f32(A(0x7F3C)), e.read_f32(A(0x7F0C)), e.read_f32(A(0x7E90))))
        assert r[0][0] == 1.0 and r[1][0] == 0.0 and r[0][1:] == r[1][1:], (name, r)
    print('  20.19c / 20.19e (IAM 1.0, no knock event): w = [90A8] leaves [7F0C] untouched and moves [7E90] by exactly '
          'the change of [8258] (-0.79 at load 4.0 / '
          '3500, -0.56 at 3.8 / 3450, 0 at 1.2 / 3000 and 3.9 / 5000); stock: w moves [7F0C] 14.28 -> 24.34 at 1.2 / '
          '3000.  f = [7F3C] 1.0 or 0.0 changes neither [7F0C] nor [7E90] in the three bins')


# ================================================================== writer scan (CFG constant propagation; a lower bound)
def test_scan():
    print('\nwriter scan of the cells of the sum (every census function, CFG constant propagation; a LOWER BOUND: '
          'a store through a pointer argument or a stack-held base is not seen)')
    import function_census as fc
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    ents = sorted(int(f['entry'], 16) for f in cen)
    want = {
        0x7F0C: {0x04004A}, 0x7F68: {0x0403C4}, 0x7F6C: {0x040420}, 0x7F74: {0x0404BA, 0x040528},
        0x7FBC: {0x040970, 0x0410D4}, 0x8000: {0x0415B8, 0x0418FC, 0x0011B0, 0x0011B8},
        0x81EC: {0x04427C, 0x044296}, 0x8028: {0x041954, 0x041BE4}, 0x8038: {0x041DA8}, 0x803C: {0x041E00},
        0x805C: {0x042506}, 0x8084: {0x042A18, 0x042A32}, 0x80B4: {0x042ED8}, 0x80C4: {0x0431B0, 0x0432B8},
        0x80E8: {0x04343C, 0x0434F2}, 0x80F0: {0x04356C, 0x04359C}, 0x8088: set(),
        0x81DC: {0x044188, 0x04421E}, 0x80B8: {0x042F48}, 0x80DC: {0x043368}, 0x7EE0: set(),
        0x7EDC: {0x03FA8C}, 0x7F1C: {0x03FCA2}, 0x8F16: {0x05E8D0}, 0x8F24: {0x05E99E}, 0x7D18: {0x03C6F0},
        0x7E90: {0x03F368}, 0x7EA0: {0x03F368}, 0x7EB0: {0x03F368}, 0x7F48: {0x04004A}, 0x7F3C: {0x03FFD6, 0x0402E4},
        0x7F60: {0x04029A, 0x0402D6}, 0x8F04: {0x05D032, 0x05E774}, 0x8260: {0x04592E, 0x0459F6},
    }
    found = {a: set() for a in want}
    readers = {0x7E90: set(), 0x7EA0: set(), 0x7EB0: set(), 0x7F0C: set(), 0x7F48: set()}
    for entry in ents:
        st = fc.reg_states(ROM, entry)
        gbrs = {fc.single(s[(fc.u16(ROM, pc) >> 8) & 0xF]) for (pc, r), s in st.items()
                if (fc.u16(ROM, pc) >> 12) == 4 and (fc.u16(ROM, pc) & 0xFF) == 0x1E}
        gbr = next(iter(gbrs)) if len(gbrs) == 1 and None not in gbrs else None
        for (pc, role), s in st.items():
            w = fc.u16(ROM, pc)
            op, n, m, d4 = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF
            wr, rd = [], []
            if op == 0x2 and d4 in (0, 1, 2) and s[n]:
                wr = [(v, 1 << d4) for v in s[n]]
            elif op == 0x8 and n in (0, 1) and s[m]:
                wr = [((v + d4 * (n + 1)) & M32, n + 1) for v in s[m]]
            elif op == 0x1 and s[n]:
                wr = [((v + d4 * 4) & M32, 4) for v in s[n]]
            elif op == 0x0 and d4 in (4, 5, 6) and s[n] and s[0]:
                wr = [((v + r) & M32, 1 << (d4 - 4)) for v in s[n] for r in s[0]]
            elif op == 0xC and n in (0, 1, 2) and gbr is not None:
                wr = [((gbr + (w & 0xFF) * (1 << n)) & M32, 1 << n)]
            elif op == 0xF and d4 == 0xA and s[n]:
                wr = [(v, 4) for v in s[n]]
            elif op == 0xF and d4 == 0x7 and s[n] and s[0]:
                wr = [((v + r) & M32, 4) for v in s[n] for r in s[0]]
            elif op == 0xF and d4 == 0x8 and s[m]:
                rd = [(v, 4) for v in s[m]]
            elif op == 0xF and d4 == 0x6 and s[m] and s[0]:
                rd = [((v + r) & M32, 4) for v in s[m] for r in s[0]]
            elif op == 0x6 and d4 == 2 and s[m]:
                rd = [(v, 4) for v in s[m]]
            fn = ents[bisect.bisect_right(ents, pc) - 1]
            for a, sz in wr:
                for t in found:
                    if a <= A(t) < a + sz:
                        found[t].add(fn)
            for a, sz in rd:
                for t in readers:
                    if a <= A(t) < a + sz:
                        readers[t].add(fn)
    for t in sorted(want):
        assert found[t] == want[t], ('[%04X]' % t, sorted(hex(f) for f in found[t]))
        print('  [%04X] written in: %s' % (t, ' '.join('%06X' % f for f in sorted(found[t])) or '(no store found)'))
    assert readers[0x7E90] == {0x0243B6, 0x02B68E, 0x02BB10, 0x036848, 0x0410D4, 0x0448F4, 0x046CEA, 0x05D37E,
                               0x07760E, 0x077ADE, 0x0A8768}, sorted(hex(f) for f in readers[0x7E90])
    assert readers[0x7EA0] == {0x02BB10} and readers[0x7EB0] == set()
    assert readers[0x7F0C] == {0x03F368} or 0x03F368 in readers[0x7F0C]
    print('  [7E90] read in: %s' % ' '.join('%06X' % f for f in sorted(readers[0x7E90])))
    print('  [7EA0] read in: 02BB10;  [7EB0..7EBC]: no reader found;  [7F0C] read in: %s;  [7F48] read in: %s'
          % (' '.join('%06X' % f for f in sorted(readers[0x7F0C])), ' '.join('%06X' % f for f in sorted(readers[0x7F48]))))
    # [8088 + 4k]: the stores are indexed by a LOOP register (042D9A, 042E78), which constant propagation cannot
    # follow -- "no store found" above is the scan's limit, not the answer.  The long 0xFFFF8088 occurs at two
    # aligned places, the pools of 0x03F368 (reader) and of 0x042D54 / 0x042E6A (writers; run in test_writers).
    occ = []
    i = ROM.find(struct.pack('>I', 0xFFFF8088))
    while i >= 0:
        if not i & 1:
            occ.append(i)
        i = ROM.find(struct.pack('>I', 0xFFFF8088), i + 1)
    assert occ == [0x03F84C, 0x042EBC], [hex(o) for o in occ]
    print('  [8088 + 4k]: indexed stores at 042D9A (0x042D54) and 042E78 (0x042E6A), base literal 0xFFFF8088 at '
          '0x042EBC -- invisible to the scan above, proven by running them')
    # the long 0xFFFF7EE0 and 0xFFFF7EB0..BF occur nowhere in the ROM as an aligned literal
    for v in [0xFFFF7EE0] + list(range(0xFFFF7EB0, 0xFFFF7EC0)):
        b = struct.pack('>I', v)
        i = ROM.find(b)
        while i >= 0:
            assert i & 1, hex(i)
            i = ROM.find(b, i + 1)
    count('scan')


# ================================================================== calibration, three bins
def test_calibration():
    print('\ncalibration that enters, stock / 20.19c / 20.19e (asserted)')
    same = [('b', 0x0D2974, 10), ('b', 0x0D2975, 0), ('b', 0x0D2976, 90), ('f', 0x0D2A08, 2000.0),
            ('f', 0x0D2A0C, 0.87981), ('f', 0x0D2A10, 2.0), ('f', 0x0D2A14, 550.0), ('f', 0x0D2A18, 1300.0),
            ('f', 0x0D2A1C, 80.0), ('f', 0x0D2A20, 0.0), ('f', 0x0D2A24, 0.0), ('f', 0x0D2A28, 0.0), ('f', 0x0D2A2C, 0.0),
            ('f', 0x0D2A30, 119.0), ('f', 0x0D2A34, 0.0), ('f', 0x0D2A38, 4.0), ('f', 0x0D2A3C, 0.0),
            ('f', 0x0D2B08, 44.0), ('f', 0x0D2B0C, 0.5), ('f', 0x0D2B10, 0.0), ('f', 0x0D2B14, 6000.0),
            ('f', 0x0D2B18, 0.0), ('f', 0x0D2B1C, 1.0), ('w', 0x0D29D4, 88), ('f', 0x0D2D48, 0.0),
            ('f', 0x0D2CA8, 0.0), ('f', 0x0D2CAC, 10.0), ('f', 0x0D2D10, 0.0), ('f', 0x0D2D34, 0.0),
            ('f', 0x0D2CC8, -4.5), ('f', 0x0D2CCC, 4.0), ('f', 0x0D2D14, -0.5), ('f', 0x0D2D18, 0.5),
            ('f', 0x0D2D98, 7000.0), ('f', 0x0D2D9C, 0.0), ('f', 0x0D2DA0, 60.0), ('b', 0x0D299B, 0),
            ('b', 0x0D2983, 0xAA), ('w', 0x0D29CC, 125)]
    for kind, a, v in same:
        for name, img in BINS:
            got = img[a] if kind == 'b' else u16(img, a) if kind == 'w' else f32(img, a)
            assert (got == v) if kind != 'f' else close(got, v, 1e-5), (name, hex(a), got, v)
    print('  identical in the three bins: %d scalars (path constants 0x0D2974..0x0D2A3C, 0x0D2B08..0x0D2B1C, the '
          'per-gear multiplier 0x0D2D48 = 0.0, the clamps of the per-cylinder and [80DC] terms, ...)' % len(same))
    diff = [(0x0D2D38, 11000.0, 1000.0), (0x0D2D3C, 10000.0, 1100.0), (0x0D2D40, 0.0, 0.95), (0x0D2D44, 0.0, 1.0),
            (0x0D2CD8, 3.0, 1.0)]
    for a, vs, vc in diff:
        assert close(f32(STOCK, a), vs) and close(f32(ROM, a), vc) and close(f32(R19E, a), vc), hex(a)
        print('  f32 0x%06X: stock %-8g 20.19c %-8g 20.19e %-8g' % (a, f32(STOCK, a), f32(ROM, a), f32(R19E, a)))
    recs = [(MAP_A, 'Base Timing Primary Cruise'), (MAP_C, 'Base Timing Primary Non-Cruise'),
            (MAP_B, 'Base Timing Reference Cruise'), (MAP_D, 'Base Timing Reference Non-Cruise'),
            (0x0ADBC4, 'ECT Imm. Non-Cruise A'), (0x0ADBD8, 'ECT Imm. Non-Cruise B'), (0x0ADBEC, 'ECT Imm. Cruise A'),
            (0x0ADC00, 'ECT Imm. Cruise B'), (0x0ADC14, 'Timing Compensation A (IAT)'), (0x0AE38C, 'IAT Activation'),
            (0x0AE54C, 'Per Gear 1st'), (0x0AE568, 'Per Gear 2nd'), (0x0AE584, 'Per Gear 3rd'), (0x0AE5A0, 'Per Gear 4th'),
            (0x0AE5BC, 'Per Gear 5th'), (0x0AE5D8, 'Per Cylinder A'), (0x0AE5F4, 'Per Cylinder B'),
            (0x0AE610, 'Per Cylinder C'), (0x0AE62C, 'Per Cylinder D'), (0x0ADFAC, 'Timing Compensation B (IAT)'),
            (0x0AB69C, '(no definition) mode 0xF0..F5 adder'), (0x0ADE1C, '(no definition) [803C] request'),
            (0x0ADE30, '(no definition) [803C] recovery step'),
            (0x0AE260, '(no definition) [80DC]'), (0x0AE000, '"Low Pulse Width ..." = [80EC] count'),
            (0x0ADFC0, '(no definition) [80C4]'), (0x0AE680, 'Knock Correction Advance Max Cruise'),
            (0x0AE69C, 'Knock Correction Advance Max Non-Cruise')]

    def flat(t):
        v = t['values']
        return [x for row in v for x in row] if isinstance(v[0], list) else list(v)
    exp_same = {0x0AE38C, 0x0AE54C, 0x0AE568, 0x0AE584, 0x0AE5A0, 0x0AE5D8, 0x0AE5F4, 0x0AE610, 0x0AE62C, 0x0AB69C,
                0x0ADE1C, 0x0ADE30, 0x0AE260, 0x0AE000, 0x0ADFC0}
    for rec, nm in recs:
        vals = [flat(DT.read_table(img, rec)) for _, img in BINS]
        sc = vals[0] == vals[1]
        ce = vals[1] == vals[2]
        assert ce, hex(rec)                               # 20.19c == 20.19e for every record of the sum
        assert sc == (rec in exp_same), (hex(rec), sc)
        print('  0x%06X %-40s stock %8.3f..%-8.3f 20.19c %8.3f..%-8.3f %s'
              % (rec, nm, min(vals[0]), max(vals[0]), min(vals[1]), max(vals[1]),
                 'same in the three bins' if sc else 'stock differs; 20.19c == 20.19e'))
    # every one-megabyte bin in rom/: ASSERTED (review: this sweep used to be printed only, and compared the 306 data
    # bytes without the axis arrays -- the four base-map records have four separate axis-array pairs)
    import glob

    def raw2d(img, rec):
        n4, n8 = u16(img, rec), u16(img, rec + 2)                    # points on the +4 axis, on the +8 axis
        a4, a8, d = u32(img, rec + 4), u32(img, rec + 8), u32(img, rec + 12)
        return (n4, n8), img[a4:a4 + 4 * n4], img[a8:a8 + 4 * n8], img[d:d + n4 * n8]
    ptrs = [tuple(u32(ROM, r + o) for o in (4, 8, 12)) for r in (MAP_A, MAP_B, MAP_C, MAP_D)]
    assert ptrs == [(0x0D4688, 0x0D46CC, 0x0D4714), (0x0D4A08, 0x0D4A4C, 0x0D4A94), (0x0D4848, 0x0D488C, 0x0D48D4),
                    (0x0D4BC8, 0x0D4C0C, 0x0D4C54)], ptrs        # four separate axis pairs, four data blocks
    n = k = kca_axes_differ = kca_data_equal = 0
    bad = []
    for path in sorted(glob.glob(os.path.join(REPO, 'rom', '*.bin'))):
        img = open(path, 'rb').read()
        if len(img) != 0x100000:
            continue
        n += 1
        ra, rb, rc, rd = (raw2d(img, r) for r in (MAP_A, MAP_B, MAP_C, MAP_D))
        assert ra[0] == (17, 18) and len(ra[3]) == 306
        ok = (f32(img, 0x0D2D48) == 0.0 and img[0x0D2976] == 90 and ra == rb and rc == rd)   # dims, both axes, data
        k += ok
        if not ok:
            bad.append(os.path.basename(path))
        q1, q2 = raw2d(img, 0x0AE680), raw2d(img, 0x0AE69C)
        kca_axes_differ += (q1[2] != q2[2])
        kca_data_equal += (q1[3] == q2[3])
        assert q1[1] == q2[1]                                        # the load axes are equal everywhere
    assert k == n and not bad, ('a bin in rom/ breaks the statement in timing_sum_trace.txt ANSWER 6 / 8', bad)
    assert n >= 20
    assert kca_axes_differ == kca_data_equal == n - 1                # every tune rev; stock: equal axes, different data
    print('  all %d bins in rom/ (asserted): f32 0x0D2D48 = 0.0, byte 0x0D2976 = 90, and Reference == Primary for the '
          'dimensions, BOTH axis arrays and the 306 data bytes (A == B, C == D)' % n)
    print('  records 0x0AE680 / 0x0AE69C ([8258]): equal data and DIFFERENT engine-speed axes in %d of the %d bins '
          '(every tune rev); stock has equal axes and different data' % (kca_axes_differ, n))
    count('calibration')


# ================================================================== AUDIT (2026-11-29): 0x02BB10 and the [6BE5] gate
def model_2BB10(c, rom):
    """0x02BB10 from its listing: the monitor on [7E90 + 4k] - [7EA0 + 4k]"""
    rec = lookup1(rom, 0x0AB69C, c[0x6350])
    ex = any(fgt(sub(c[0x7E90 + 4 * k], c[0x7EA0 + 4 * k]), rec) for k in range(4))
    en = c['6BE5'] != 0
    r1 = c['B71C'] == 0
    r6, r5 = ex and en, en and not ex
    cnt = add(float(r6), c[0x6C20] if r6 else 0.0)
    ok = add(float(r5), c[0x6C1C] if r5 else 0.0)
    thra, thrb = mul(float(u16(rom, 0x0C4A70)), 32.0), mul(float(u16(rom, 0x0C4A72)), 32.0)
    e0, dc = mul(cnt, 32.0), mul(ok, 32.0)
    over = fgt(e0, thra)
    fail = 1 if ((c['6C2D'] != 0 or over) and r1) else 0
    done = 1 if (r1 and (over or fgt(dc, thrb) or c['6C2C'] != 0)) else 0
    return ({0x6BE0: e0, 0x6BDC: dc, 0x6C20: cnt, 0x6C1C: ok},
            {0x6BEC: fail, 0x6BED: done, 0x6C2D: fail, 0x6C2C: done})


def check_2BB10(c, rom):
    fl, by = model_2BB10(c, rom)
    cells = {A(a): q(v) for a, v in c.items() if isinstance(a, int)}
    for k in ('6BE5', 'B71C', '6C2C', '6C2D'):
        cells[A(int(k, 16))] = ('b', c[k])
    e = new_emu(rom, cells)
    run(e, 0x02BB10)
    assert not e.uninit_reads, sorted(hex(a) for a in e.uninit_reads)
    wr = set()
    for a, v in fl.items():
        assert f2b(e.read_f32(A(a))) == f2b(q(v)), ('02BB10 cell %04X' % a, e.read_f32(A(a)), v)
        wr |= cellset([(A(a), 4)])
    for a, v in by.items():
        assert e.read_u8(A(a)) == v, ('02BB10 byte %04X' % a, e.read_u8(A(a)), v)
        wr.add(A(a))
    assert ram_writes(e) == wr, sorted(hex(a) for a in ram_writes(e) ^ wr)
    count('0x02BB10 whole runs')
    return fl, by


def run_2B334(rom, fbc, mode, b82, b9, stub=1):
    """0x02B334 whole; the two status calls stubbed, the counter chain satisfied by its inputs -> byte [6BE5]"""
    cells = {A(0x7FBC): q(fbc), A(0x6350): 20.0, A(0x65FC): 0.0, A(0x62F8): 0.0, A(0x6BF8): 1000.0,
             A(0x6BFC): 1000.0, A(0x8F16): ('b', mode), A(0x7F82): ('b', b82), A(0x69E7): ('b', b9),
             A(0x67FC): ('b', 0), A(0x726C): ('b', 0), A(0x65C0): ('b', 0), A(0x6C25): ('b', 0),
             A(0x8910): ('b', 0), A(0x69E5): ('b', 0), A(0x8A9D): ('b', 0)}
    e = new_emu(rom, cells)
    e.stub(0x0584D2, r0=stub)
    e.stub(0x0582D2, r0=stub)
    run(e, 0x02B334)
    count('0x02B334 whole runs')
    return e.read_u8(A(0x6BE5))


def test_audit():
    print('\nAUDIT: the reader of [7EA0..7EAC] (0x02BB10) and its enable; new inputs for 0x03F368 / 0x04004A; '
          'the filter mean')
    R = random.Random(0x2BB10)
    for name, img in BINS:
        assert u16(img, 0x0C4A70) == 156 and u16(img, 0x0C4A72) == 156
        for x in (-40.0, 20.0, 90.0, 150.0):
            assert lookup1(img, 0x0AB69C, x) == lookup1(img, 0x0AB660, x) == b2f(f2b(6.00128173828125))
    for img in (ROM, STOCK, R19E):
        for _ in range(300):
            c = {0x6350: q(R.choice([-40.0, 20.0, 90.0, 120.0]))}
            for k in range(4):
                c[0x7EA0 + 4 * k] = q(R.uniform(-20, 40))
                c[0x7E90 + 4 * k] = q(c[0x7EA0 + 4 * k] + R.choice([0.0, 5.9, 6.0, 6.00128, 6.002, 7.38, -3.0]))
            c[0x6C20] = q(R.choice([0.0, 1.0, 155.0, 156.0, 157.0, 1e6]))
            c[0x6C1C] = q(R.choice([0.0, 1.0, 155.0, 156.0, 157.0]))
            c.update({'6BE5': R.choice([0, 1, 2]), 'B71C': R.choice([0, 0, 1]), '6C2C': R.choice([0, 1]),
                      '6C2D': R.choice([0, 1])})
            check_2BB10(c, img)
    st = {0x6350: 20.0, 0x6C20: 0.0, 0x6C1C: 0.0, '6BE5': 1, 'B71C': 0, '6C2C': 0, '6C2D': 0}
    for k in range(4):
        st[0x7EA0 + 4 * k] = st[0x7E90 + 4 * k] = 10.0
    st[0x7E90] = 17.375                                 # slot 0 alone, 7.375 above its reference
    first = None
    for n in range(1, 200):
        fl, by = check_2BB10(st, ROM)
        st.update({0x6C20: fl[0x6C20], 0x6C1C: fl[0x6C1C], '6C2C': by[0x6C2C], '6C2D': by[0x6C2D]})
        if by[0x6BEC] and first is None:
            first = n
    assert first == 157, first
    st.update({0x6C20: 100.0, '6C2D': 0, '6C2C': 0, 0x7E90: 10.0})
    fl, by = check_2BB10(st, ROM)
    assert fl[0x6C20] == 0.0 and fl[0x6C1C] == 1.0             # one call without exceed zeroes the count
    st.update({'6C2D': 1, '6C2C': 1})
    assert check_2BB10(st, ROM)[1][0x6BEC] == 1                 # the latch holds
    st['B71C'] = 1
    fl, by = check_2BB10(st, ROM)
    assert by[0x6BEC] == 0 and by[0x6BED] == 0                   # [B71C] != 0 clears both
    st.update({'B71C': 0, '6BE5': 0, '6C2D': 0, '6C2C': 0, 0x6C20: 5.0, 0x6C1C: 5.0, 0x7E90: 30.0})
    fl, by = check_2BB10(st, ROM)
    assert fl[0x6C20] == 0.0 and fl[0x6C1C] == 0.0 and by[0x6BEC] == 0
    print('  0x02BB10: 900 randomised runs bit for bit; 7.375 above the reference latches [6BEC] on call 157; '
          'reset / hold / clear / disabled as stated')
    n = 0
    for img in (ROM, STOCK, R19E):
        rec = lookup1(img, 0x0AB660, q(20.0))
        for fbc in (0.0, 5.9, 6.0, rec, 6.002, 10.0):
            for mode in (0, 1, 2, 3, 0xEF, 0xF0, 0xF5, 0xFF):
                for b82 in (0, 4):
                    for b9 in (0, 1):
                        want = (not fgt(rec, q(fbc))) and (mode == 0 or mode >= 0xF0) and b82 != 4 and b9 != 0
                        assert run_2B334(img, fbc, mode, b82, b9) == int(want), (fbc, mode, b82, b9)
                        n += 1
        assert run_2B334(img, 10.0, 0, 0, 1, stub=0) == 0
    print('  0x02B334: [6BE5] = 1 only with [7FBC] >= 6.00128, [8F16] 0 or >= 0xF0, [7F82] != 4, [69E7] != 0 '
          '(%d runs, status calls stubbed to 1; 0 with them returning 0)' % n)
    # new inputs for the two functions of the trace (wide magnitudes, unusual mode bytes; w / f outside [0, 1])
    alt7 = patched(ROM, {0x0D2976: bytes([7])})
    seen = {}
    for img in (ROM, STOCK, R19E, alt7):
        for _ in range(250):
            c = rnd_F368(R.choice(['any', 'sum', 'b7D18']))
            for a in F368_F:
                if a not in (0x6624, 0x62F8, 0x65FC, 0x6350):
                    c[a] = q(R.choice([R.uniform(-500, 500), R.uniform(-1e4, 1e4), R.uniform(-3, 3)]))
            c[0x8F16] = R.choice([0x05, 0x10, 0x55, 0x80, 0xA0, 0xE0, 0xEE, 0xF7, 0xFA, 0xFE, 0x02, 0xF0])
            _, path, _ = check_F368(c, img)
            seen[path] = seen.get(path, 0) + 1
    assert {'sum', 'maxform', 'b7D18', 'sum+modeF7', 'sum+modeFE', 'maxform+modeFA'} <= set(seen)
    for img in (ROM, STOCK, R19E):
        for _ in range(300):
            c = rnd_4004A()
            c[0x90A8] = q(R.choice([-0.5, 1.5, 0.75, 2.0]))
            c[0x7F3C] = q(R.choice([0.75, 2.0, -1.0]))
            c[0x7F60] = R.choice([88, 89, 0x7FFE])
            c[0x8075] = R.choice([3, 7, 0x83])
            c[0x6624] = q(R.choice([100.0, 5999.0, 6000.0]))
            check_4004A(c, img)
    print('  0x03F368: 1,000 runs with terms to 1e4 and mode bytes 0x05 .. 0xFE (paths %s); 0x04004A: 900 runs '
          'with w, f outside [0, 1]' % ', '.join(sorted(seen)))
    # the 44.0 mean of the [7F48] filter: the four maps' span per bin
    span = {}
    for name, img in BINS:
        vals = []
        for rec in (MAP_A, MAP_B, MAP_C, MAP_D):
            for row in DT.read_table(img, rec)["values"]:
                vals.extend(row if hasattr(row, '__iter__') else [row])
        span[name] = (min(vals), max(vals))
        assert f32(img, 0x0D2B08) == 44.0
    assert span['20.19c'] == span['20.19e'] == (1.09375, 32.03125)
    assert span['stock'] == (-16.484375, 45.0390625)
    print('  filter mean (drop >= 44.0): map span 20.19c / 20.19e %.2f (unreachable), stock %.2f'
          % (span['20.19c'][1] - span['20.19c'][0], span['stock'][1] - span['stock'][0]))


def main():
    test_calibration()
    test_F368()
    test_sum_terms()
    test_clamps()
    test_counters()
    test_04004A()
    test_04004A_seq()
    test_writers()
    test_modes()
    test_ssm()
    test_pass()
    with private_rng(0xC34):
        test_full_slice()
    test_scan()
    with private_rng(0xA0D17):
        test_audit()
    print()
    for k in sorted(NCASES):
        print('  %-28s %6d cases' % (k, NCASES[k]))
    print('  %-28s %6d cases' % ('TOTAL (runs of ROM code)', sum(v for k, v in NCASES.items()
                                                                 if k not in ('0x04004A bit-exact', 'scan', 'calibration'))))
    print('ALL OK')


if __name__ == '__main__':
    main()
