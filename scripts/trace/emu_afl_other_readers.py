#!/usr/bin/env python3
"""emu_afl_other_readers.py -- emulation evidence for disassembly/analysis/afl_other_readers_trace.txt

What else reads logged AFL [0xFFFF7878] and logged AFC [0xFFFF76D4]?  This script runs, in scripts/sh2e_emu.py,
the ROM code of the readers the batch-4 traces left unfollowed, and of the functions their outputs feed, and
compares every result with a MODEL written here from the byte reading in the analysis file.

    python3 scripts/trace/emu_afl_other_readers.py        # prints tables, asserts, exit 0

Reference image: rom/AE5L600L 20g rev 20.19c.bin (md5 92cae8275cd4f9b473a3a9e36efe6449).  Deterministic.

  A  0x026FA8 (tail-branches into 0x02782C): [6A30], [6A34], bit 5 of [6A52], bit 7 of [6A53], [6A00], [6A04]
     -- edges of every compare, random; 0x02782C entered directly with r5 = 1 (the zero arm)
  B  0x071AB2 -> 0x071AFA: [97B0] and its lag [97B4]; the two "1.0" exits
  C  0x03D23A: the [7D68] step (down 0x0CC554, up [7D70], floor 0, ceiling 0.25) and the flag [7D7B]
  D  0x03CD4A whole (every callee from ROM): [7D76] [7D77] [7D74] [7D78] [7D68] [7D7B], the kept record
     0xFFFF31E0 and its flag word 0xFFFF31DC, [7D79], [7D7C]
  E  where the outputs go:
     E1 0x027132  [69FC] stepped every [6A26] passes, capped by min([6A08], [6A04])
     E2 0x027032  [6A2C] [6A10] [6A0C] [6A08] (reader of bit 7 of [6A53] / bit 5 of [6A52])
     E3 0x027538  [6A3C] [69F4] [69F0];  E4 0x00652E  [4140], u16 [4420];  E5 0x0272E2 whole on its
        0x027538 arm: mode byte [6A45] = 4 and the on-time word [4420]
     E6 0x0371E6  [7A44] = 100 * [7D68] * [7A48] (the writer the batch-3 trace could not find); bound
     E6b 0x037186 whole: the r4 = 0xFFFF7A44 / fr4 = [7D68] hand-over; [7A44] becomes non-zero
     E7 0x03CFDA  [7D6C], [7D7A];  E8 0x027750  byte [6A28] (0x0C428C > [7D68] and word [6A24] >= 94)
     E9 0x071D14  [97CB] [97C9] [97BC] (the 0.2 > [7D68] term);  E10 0x071F48 / 0x07200C / 0x072066 and
        0x072108 / 0x072218 / 0x072272: the counters on [97B4] and the calls of 0x09ED90 / 0x09EDEC with
        r4 = 31 / 32; 0x09ED90 / 0x09EDEC index the byte table 0x09A770 with r4
     E11 0x03D0B8 [7D58] and its three lags (context: verified in injector_path_trace.txt)
     E12 0x0724C8 word [97AC]: loaded with 703 after 40 passes with [97B4] outside its two thresholds
     E13 0x0268AE whole: two terms of bit 7 of [6A29] -- byte [787E] != 0 with [6364] < 55.0, and word
         [97AC] != 0 (the other terms of that 428-instruction gate are not modelled)
  F  sequences: F1 [7D68] learning run through 0x03CD4A (first step on the 100th qualifying pass, +0.000488
     per pass, ceiling 0.25, -0.000244 per pass, floor 0; [7D74] reset blocks 201 passes);
     F2 [6A04] against [7D68] and AFL, and 100 * [7D68] * [6A04] = (1 + AFL) * [6A30] while unclipped;
     F3 [7A44] >= 0 over the reachable [7D68] x [7A48] box, so [7A44] > -1.0 always
  Added by the settling decode (third decode, 2026-11-28; each answers a review item):
  A  (extended) the strict +-2^-18 window and the sign of [6A04] (review item A5)
  C / D  (extended) one NaN lag; byte [7D7B] and the record write on a pass held at the floor / ceiling
  G  [7D68] -> [6A04] -> [69FC] -> the |[69FC]| <= 2^-11 term of gate byte [7884], 0x034778 run from ROM (item R2)
  H  0x026E06 clears bit 6 of byte [6A29] every pass; the six other stores cannot set it
  J  0x0A1CC0 (first callee of 0x09ED90) sets, 0x0A58D6 (of 0x09EDEC) clears the index bit in the pair array
     0xFFFF3836; record table 0x09A834; the byte [36F4] dispatch of the two wrappers
  K  0x026FFC ([69F8]), 0x037492 ([7A58]), 0x03735A ([7A54]), 0x03726A ([7A48]): the [63FC] inputs
  L  0x033D1C: [77E0] / [77E4] from [7A44] (an addend of the closed-loop target sum of 0x033460)
  M  0x0A86DC: byte [AF75] export of [76D4]; 0x073164 copy (bytes)
  S  resolved-access scan over every census function: reader / writer sets of [6A29] [76D4] [7878] [7A44] [7D68]
     [7874] [6A04] [6A00] [63FC] (needs scripts/mapping/function_census.py and disassembly/maps/function_census.json,
     read-only; a LOWER BOUND)
  Z  stock vs 20.19c vs 20.19e: code, pools, structs, records and calibration read here

Stubs (each is an assumption, so each is stated):
  0x00317C / 0x003190   SR mask enter / leave used inside 0x0BDBCC (the emulator raises on ldc sr)
  E5 only: 0x0281DC, 0x05EA5A, 0x029A40 (callees of 0x0272E2, not decoded): r0 forced 0
  E10 only: 0x09ED90 / 0x09EDEC captured (r4 recorded, not run) in the counter tests; they are run from ROM
            once each with their own callees 0x0A1CC0 0x0A240C 0x0A4FE4 0x0A50A0 0x0A58D6 0x0A5ABC 0x0A5AF0
            0x0A5D40 captured, to show the table index.
  J only: the same eight callees captured to show the byte [36F4] dispatch; 0x0A1CC0 and 0x0A58D6 are then run
          whole from ROM on their own (index 31 / 32 / 157).
Everything else runs from ROM: 0x0BE830, 0x0BE8E4, 0x0BE56C, 0x0BE608, 0x0BE628, 0x0BE960, 0x0BE970,
0x0BEA40, 0x0BE53C, 0x0BE554, 0x0BE9A0, 0x0BE9C0, 0x0BDBCC, 0x0BE5A8, 0x022F92, 0x0278D2, 0x0278DE, 0x01CF52,
0x0298C8, 0x029BA4, 0x0297F4, 0x029824 (the last two inside 0x034778, section G).
"""
import math
import os
import random
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402

ROM_PATH = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
STOCK_PATH = os.path.join(REPO, 'rom', 'ae5l600l.bin')
R19E_PATH = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin')
ROM = open(ROM_PATH, 'rb').read()
RNG = random.Random(20261128)
NCHECK = 0
NAN = float('nan')
INF = float('inf')


def check(cond, msg):
    global NCHECK
    NCHECK += 1
    if not cond:
        raise AssertionError(msg)


def say(*a):
    print(*a)


# ------------------------------------------------------------------ float model (exact, then truncated)
def F(x):
    return E.b2f(E.f2b(x))


def _fin(*v):
    return all(math.isfinite(x) for x in v)


def _rz(exact, fallback):
    q = exact()
    if q == 0:
        return F(fallback)
    return E.b2f(E.rz_bits(q))


def fadd(a, b):
    return _rz(lambda: Fraction(a) + Fraction(b), a + b) if _fin(a, b) else F(a + b)


def fsub(a, b):
    return _rz(lambda: Fraction(a) - Fraction(b), a - b) if _fin(a, b) else F(a - b)


def fmul(a, b):
    return _rz(lambda: Fraction(a) * Fraction(b), a * b) if _fin(a, b) else F(a * b)


def fdiv(a, b):
    if b == 0.0:
        if a == 0 or a != a:
            return NAN
        return math.copysign(INF, a) * math.copysign(1.0, b)
    return _rz(lambda: Fraction(a) / Fraction(b), a / b) if _fin(a, b) else F(a / b)


def fmac(f0, fm, fn):
    if _fin(f0, fm, fn):
        return _rz(lambda: Fraction(f0) * Fraction(fm) + Fraction(fn), f0 * fm + fn)
    return F(f0 * fm + fn)


def up1(x):
    b = E.f2b(x)
    return E.b2f(b + 1) if x >= 0 else E.b2f(b - 1)


def dn1(x):
    b = E.f2b(x)
    if x == 0:
        return -E.b2f(1)
    return E.b2f(b - 1) if x > 0 else E.b2f(b + 1)


def same(a, b):
    return E.f2b(a) == E.f2b(b) or (a != a and b != b)


# verified runtime-library contracts (helpers_*_trace.txt), as models
def clamp(x, lo, hi):                       # 0x0BE56C
    if not (x > lo):
        return lo
    if hi > x:
        return x
    return hi


def outside(x, c, w):                       # 0x0BE608
    if fsub(c, w) > x:
        return 1
    if x > fadd(c, w):
        return 1
    return 0


def fmax(a, b):                             # 0x0BE960
    return a if a > b else b


def fmin(a, b):                             # 0x0BE970
    return a if b > a else b


def lag(A, B, k, eps):                      # 0x0BEA40
    if (E.f2b(B) & 0x7F800000) == 0x7F800000:
        return A
    d = fsub(B, A)
    r = fmac(fsub(1.0, k), d, A)
    if eps > abs(fsub(A, r)):
        return A
    return r


def sdiv(a, b):                             # 0x0BE628: fr4 / fr5, /0 -> 0 or +-FLT_MAX (not reached with b == 0 here)
    return fdiv(a, b)


def sat8(v):
    return min(v + 1, 255)


def sat16(v):
    return min(v + 1, 65535)


def s8(v):
    v &= 0xFF
    return v - 256 if v & 0x80 else v


def ck(bits):                               # REC8 check word (helpers_desc_read_trace.txt, 0x0BDBCC)
    hi, lo = bits >> 16, bits & 0xFFFF
    sx = lambda v: v - 0x10000 if v & 0x8000 else v   # noqa: E731
    return (~(sx(hi) + sx(lo))) & 0xFFFF


def cb(a, rom=ROM):
    return rom[a]


def cw(a, rom=ROM):
    return struct.unpack('>H', rom[a:a + 2])[0]


def cl(a, rom=ROM):
    return struct.unpack('>I', rom[a:a + 4])[0]


def cf(a, rom=ROM):
    return struct.unpack('>f', rom[a:a + 4])[0]


# ------------------------------------------------------------------ emulator plumbing
def put(e, a, kind, v):
    if kind == 'u8':
        e.ram_u8(a, v & 0xFF)
    elif kind == 'u16':
        e.ram_u16(a, v & 0xFFFF)
    elif kind == 'u32':
        e.ram_u32(a, v & 0xFFFFFFFF)
    elif kind == 'f32':
        e.ram_f32(a, v)
    elif kind == 'rec':
        b = E.f2b(v)
        e.ram_u32(a, b)
        e.ram_u16(a + 4, ck(b))
        e.ram_u16(a + 6, ck(b))
    else:
        raise ValueError(kind)


def new_emu(rom=ROM):
    e = E.Emu(rom)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190)
    return e


def run(entry, ram, regs=None, fregs=None, stubs=None, allow_uninit=(), e=None):
    if e is None:
        e = new_emu()
    for k, v in (stubs or {}).items():
        e.stub(k, **v)
    for a, kind, v in ram:
        put(e, a, kind, v)
    e.writes = {}
    e.uninit_reads = set()
    e.steps = 0
    e.call(entry, regs=regs, fregs=fregs)
    bad = {a for a in e.uninit_reads if a not in allow_uninit and a < 0xFFFFB000}
    check(not bad, f'{entry:06X}: uninitialised reads {sorted(hex(x) for x in bad)}')
    return e


def wr(e, lo=0xFFFF0000, hi=0xFFFFB000):
    """RAM bytes written below the stack area."""
    return {a for a in e.writes if lo <= a < hi}


def span(a, n):
    return set(range(a, a + n))


_T1 = {}


def T1(desc, x):
    """0x0BE830 run from ROM (verified library) as the table oracle."""
    k = (desc, E.f2b(x))
    if k not in _T1:
        e = E.Emu(ROM)
        e.call(0x0BE830, regs={4: desc}, fregs={4: x})
        _T1[k] = e.fr(0)
    return _T1[k]


def T2(desc, a, b):
    e = E.Emu(ROM)
    e.call(0x0BE8E4, regs={4: desc}, fregs={4: a, 5: b})
    return e.fr(0)


def rf(lo, hi):
    return F(RNG.uniform(lo, hi))


# ================================================================== A  0x026FA8 + 0x02782C
A620C, A6364, A7D68, A7878 = 0xFFFF620C, 0xFFFF6364, 0xFFFF7D68, 0xFFFF7878
A6A00, A6A04, A6A30, A6A34, A6A52, A6A53 = 0xFFFF6A00, 0xFFFF6A04, 0xFFFF6A30, 0xFFFF6A34, 0xFFFF6A52, 0xFFFF6A53
C4284, C4288, C427C, C4280 = cf(0xC4284), cf(0xC4288), cf(0xC427C), cf(0xC4280)
EPS22 = cf(0x027904)          # 3.814697e-06 = 2^-18
K100 = cf(0x027908)
K0125 = cf(0x027910)


def m_02782C(g, afl, t30, t34, b52, b53, r5=0):
    """Body 0x02782C with struct 0x06381C.  Returns (b53, v6A00, v6A04)."""
    if r5 & 0xFF:
        g, afl = 0.0, 0.0
    if not (C4280 > g):
        b53 |= 0x80
    elif C427C > g:
        b53 &= 0x7F
    v = fmul(fadd(afl, 1.0), t30)
    if (b53 & 0x80) and (b52 & 0x20):
        v = fmul(v, t34)
    if outside(g, 0.0, EPS22):
        q = fmin(fdiv(v, fmul(g, K100)), K0125)
    else:
        q = K0125
    return b53, v, q


def m_026FA8(p, t, g, afl, b52, b53):
    t30 = T1(0x0AB140, p)
    t34 = T1(0x0AB154, t)
    if not (C4284 > t):
        b52 |= 0x20
    elif C4288 > t:
        b52 &= 0xDF
    b53, v, q = m_02782C(g, afl, t30, t34, b52, b53)
    return t30, t34, b52, b53, v, q


def sec_A():
    say('A  0x026FA8 -> 0x02782C   [6A00] = (1 + [7878]) * [6A30] (* [6A34]),  [6A04] = min([6A00] / (100 * [7D68]), 0.125)')
    check(cl(0x06381C) == A6A53 and cl(0x063820) == A6A00 and cl(0x063824) == A6A04, 'struct 0x06381C')
    check((C4284, C4288, C427C) == (-40.0, -39.0, 0.0) and abs(C4280 - 4e-06) < 1e-11, 'cal A')
    check(EPS22 == 2.0 ** -18 and K100 == 100.0 and K0125 == 0.125, 'consts A')
    ps = [0.0, 191.0, 192.0, 200.0, 224.0, 300.0, 384.0, 416.0, 600.0, NAN]
    ts = [-60.0, dn1(-40.0), -40.0, up1(-40.0), -39.5, dn1(-39.0), -39.0, 20.0, 55.0, 90.0, NAN]
    gs = [0.0, -0.0, dn1(0.0), -1e-3, dn1(EPS22), EPS22, up1(EPS22), dn1(C4280), C4280, up1(C4280), 1e-4, 0.001, 0.01,
          0.05, 0.1, 0.2, 0.25, NAN]
    afls = [-0.25, -0.1, 0.0, 0.004, 0.1, 0.25]
    n = 0
    cases = [(p, t, g, a, b52, b53) for p in ps for t in ts for g in gs for a in (0.0, 0.1)
             for b52 in (0x00, 0x20) for b53 in (0x00, 0x80)]
    cases += [(rf(150, 450), rf(-50, 100), rf(0, 0.25), RNG.choice(afls), RNG.randrange(256), RNG.randrange(256))
              for _ in range(1500)]
    for p, t, g, a, b52, b53 in cases:
        p, t, g, a = F(p), F(t), F(g), F(a)
        e = run(0x026FA8, [(A620C, 'f32', p), (A6364, 'f32', t), (A7D68, 'f32', g), (A7878, 'f32', a),
                           (A6A52, 'u8', b52), (A6A53, 'u8', b53)])
        t30, t34, m52, m53, v, q = m_026FA8(p, t, g, a, b52, b53)
        check(same(e.read_f32(A6A30), t30) and same(e.read_f32(A6A34), t34), f'A tables {p} {t}')
        check(e.read_u8(A6A52) == m52 and e.read_u8(A6A53) == m53, f'A flags {p} {t} {g} {b52:02X} {b53:02X}')
        check(same(e.read_f32(A6A00), v), f'A [6A00] {p} {t} {g} {a}: {e.read_f32(A6A00)} vs {v}')
        check(same(e.read_f32(A6A04), q), f'A [6A04] {p} {t} {g} {a}: {e.read_f32(A6A04)} vs {q}')
        check(wr(e) <= span(A6A30, 8) | {A6A52, A6A53} | span(A6A00, 8), f'A write set {sorted(hex(x) for x in wr(e))}')
        n += 1
    # the r5 != 0 arm of 0x02782C (no caller passes it): AFL and [7D68] read as 0
    for b53 in (0x00, 0x80):
        e = run(0x02782C, [(A6A30, 'f32', 0.3), (A6A34, 'f32', 1.0), (A6A52, 'u8', 0x20), (A6A53, 'u8', b53),
                           (A7D68, 'f32', 0.2), (A7878, 'f32', 0.2)], regs={4: 0x06381C, 5: 1})
        m53, v, q = m_02782C(F(0.2), F(0.2), F(0.3), 1.0, 0x20, b53, r5=1)
        check(e.read_u8(A6A53) == m53 == b53 and same(e.read_f32(A6A00), v) and same(e.read_f32(A6A04), q)
              and q == 0.125 and same(v, F(0.3)), 'A r5 arm')
        n += 1
    say(f'   {n} cases: tables, both flag bits, [6A00], [6A04] and the write set match the model')
    say('   [620C]   [6A30]      [7D68]     AFL     [6A00]      [6A04]')
    for p, g, a in ((192.0, 0.05, 0.0), (224.0, 0.05, 0.0), (320.0, 0.0, 0.0), (320.0, 2e-6, 0.0), (320.0, 0.01, 0.0),
                    (320.0, 0.05, 0.0), (320.0, 0.05, 0.1), (320.0, 0.05, -0.1), (320.0, 0.25, 0.0), (416.0, 0.25, 0.25),
                    (416.0, 0.02, 0.0), (416.0, 0.028, 0.0), (416.0, 0.03, 0.0)):
        g, a = F(g), F(a)
        t30, t34, m52, m53, v, q = m_026FA8(p, 40.0, g, a, 0x20, 0x00)
        say(f'   {p:6.1f}   {t30:.6f}   {g:<9g}  {a:+.2f}   {v:.6f}   {q:.6f}')
    # edges
    _, _, _, m53, _, _ = m_026FA8(320.0, 40.0, dn1(C4280), 0.0, 0, 0)
    check(m53 == 0, 'bit 7 not set below 0x0C4280')
    _, _, _, m53, _, _ = m_026FA8(320.0, 40.0, C4280, 0.0, 0, 0)
    check(m53 == 0x80, 'bit 7 set at 0x0C4280')
    _, _, _, m53, _, _ = m_026FA8(320.0, 40.0, 0.0, 0.0, 0, 0x80)
    check(m53 == 0x80, 'bit 7 HELD at [7D68] = 0.0 (cleared only below 0x0C427C = 0.0)')
    _, _, _, m53, _, _ = m_026FA8(320.0, 40.0, F(-1e-30), 0.0, 0, 0x80)
    check(m53 == 0x00, 'bit 7 cleared below 0.0')
    _, _, _, m53, _, q = m_026FA8(320.0, 40.0, NAN, 0.0, 0, 0)
    check(m53 == 0x80 and q == 0.125, 'NaN [7D68]: bit 7 set, [6A04] = 0.125')
    say('   bit 7 of [6A53]: set when !(4e-06 > [7D68]) (also NaN), cleared only when 0.0 > [7D68]; held between')
    # ---- review item A5: the window is STRICT, and the sign of [6A04] is the sign of the quotient, not of [7D68]
    say('   A5 edge and sign cases, ROM against the model ([6364] = 40, both flag bytes 0):')
    say('      [620C]   [7D68]              AFL     [6A00]        [6A04]')

    def a5(p, g, afl):
        g, afl = F(g), F(afl)
        e = run(0x026FA8, [(A620C, 'f32', p), (A6364, 'f32', 40.0), (A7D68, 'f32', g), (A7878, 'f32', afl),
                           (A6A52, 'u8', 0), (A6A53, 'u8', 0)])
        m = m_026FA8(p, 40.0, g, afl, 0, 0)
        v, q = e.read_f32(A6A00), e.read_f32(A6A04)
        check(same(v, m[4]) and same(q, m[5]), f'A5 {p} {g} {afl}: {v} {q} vs {m[4]} {m[5]}')
        say(f'      {p:6.1f}   {g!r:<18}  {afl:+.2f}   {v!r:<12}  {q!r}')
        return v, q

    for g in (EPS22, -EPS22, dn1(EPS22), 0.0, NAN):
        check(a5(416.0, g, 0.0)[1] == 0.125, f'A5 {g}: inside (or NaN) -> 0.125')
    v, q = a5(416.0, up1(EPS22), 0.0)
    check(q == 0.125, 'A5 just above +2^-18: quotient 916 capped at 0.125')
    v, q = a5(416.0, -up1(EPS22), 0.0)
    check(q < -900.0, 'A5 just below -2^-18: the minimum is the (large negative) quotient')
    v, q = a5(416.0, -0.05, 0.0)
    check(v > 0 and q < 0, 'A5 negative [7D68], [6A00] > 0 -> negative [6A04]')
    v, q = a5(100.0, -0.05, 0.0)
    check(v == 0.0 and q == 0.0 and E.f2b(q) == 0x80000000, 'A5 negative [7D68], [6A00] = 0 -> -0.0')
    v, q = a5(416.0, -0.05, -1.5)
    check(v < 0 and q > 0, 'A5 negative [7D68], [6A00] < 0 (AFL -1.5) -> POSITIVE [6A04]')
    v, q = a5(416.0, 0.05, -1.5)
    check(v < 0 and q < 0, 'A5 positive [7D68], [6A00] < 0 -> negative [6A04]')
    v, q = a5(416.0, 0.05, NAN)
    check(v != v and q == 0.125, 'A5 NaN quotient -> 0.125 (0x0BE970 returns its fr5)')
    v, q = a5(416.0, INF, INF)
    check(q == 0.125, 'A5 Inf / Inf -> NaN -> 0.125')
    v, q = a5(416.0, INF, 0.0)
    check(q == 0.0, 'A5 [7D68] = +Inf -> 0.0')
    say('   [6A04] = 0.125 for -2^-18 <= [7D68] <= +2^-18 and for a NaN [7D68]; outside that (strict) it is')
    say('   min([6A00] / (100 * [7D68]), 0.125): its sign is the sign of the QUOTIENT -- negative only when [6A00] and [7D68]')
    say('   differ in sign, -0.0 when [6A00] = 0 with [7D68] < 0.  0x03D23A never returns a negative [7D68] (floor 0.0).')


# ================================================================== B  0x071AFA
A65F6, A7449, A653C, A77C8, A76D4, A97B0, A97B4 = (0xFFFF65F6, 0xFFFF7449, 0xFFFF653C, 0xFFFF77C8, 0xFFFF76D4,
                                                 0xFFFF97B0, 0xFFFF97B4)
C50B4 = cf(0xC50B4)
EPS11 = cf(0x071C28)          # 0.00048828125 = 2^-11


def m_071AFA(b65f6, b7449, o2, tgt, afc, afl, old):
    if b65f6 == 1 or b7449 == 0:
        return 1.0, 1.0
    x = fadd(fadd(fsub(o2, tgt), afc), afl)
    v = fmax(x, 0.0)
    return v, lag(v, old, C50B4, EPS11)


def sec_B():
    say('B  0x071AB2 -> 0x071AFA   [97B0] = max([653C] - [77C8] + [76D4] + [7878], 0),  [97B4] = lag([97B0], [97B4], k 0.125)')
    check(cw(0x071AB2) == 0xA022 and C50B4 == 0.125 and EPS11 == 2.0 ** -11, 'B consts')
    n = 0
    vals = [0.0, 0.5, 0.9, 1.0, 1.1, 1.5, 2.0, -1.0, NAN, INF]
    cases = []
    for f6 in (0, 1, 2, 0xFF):
        for b in (0, 1, 0x80, 0xFF):
            cases.append((f6, b, 1.02, 1.0, 1.05, 0.03, 1.0))
    for o2 in vals:
        for afc in (0.0, 0.75, 1.0, 1.25, NAN):
            for afl in (-0.25, 0.0, 0.25):
                for old in (0.0, 1.0, 1.3, NAN, INF):
                    cases.append((0, 1, o2, 1.0, afc, afl, old))
    cases += [(0, 1, rf(0.7, 1.4), rf(0.7, 1.2), rf(0.75, 1.25), rf(-0.25, 0.25), rf(0.5, 1.5)) for _ in range(2000)]
    for f6, b, o2, tgt, afc, afl, old in cases:
        o2, tgt, afc, afl, old = F(o2), F(tgt), F(afc), F(afl), F(old)
        e = run(0x071AB2, [(A65F6, 'u8', f6), (A7449, 'u8', b), (A653C, 'f32', o2), (A77C8, 'f32', tgt),
                           (A76D4, 'f32', afc), (A7878, 'f32', afl), (A97B0, 'f32', 7.0), (A97B4, 'f32', old)])
        v, w = m_071AFA(f6, b, o2, tgt, afc, afl, old)
        check(same(e.read_f32(A97B0), v) and same(e.read_f32(A97B4), w),
              f'B {f6} {b} {o2} {tgt} {afc} {afl} {old}: {e.read_f32(A97B0)} {e.read_f32(A97B4)} vs {v} {w}')
        check(wr(e) <= span(A97B0, 8), 'B write set')
        n += 1
    say(f'   {n} cases match; byte [65F6] == 1 or byte [7449] == 0 gives [97B0] = [97B4] = 1.0')
    say('   [653C]  [77C8]  AFC [76D4]  AFL [7878]   [97B0]     [97B4] after 1 / 8 / 40 passes from 1.0')
    for o2, tgt, afc, afl in ((1.0, 1.0, 1.0, 0.0), (1.0, 1.0, 1.1, 0.05), (1.0, 1.0, 1.25, 0.25), (1.0, 1.0, 0.8, -0.1),
                              (1.05, 1.0, 1.0, 0.0), (0.9, 1.0, 0.75, -0.25), (0.2, 1.3, 0.75, -0.25)):
        w = 1.0
        out = []
        o2, tgt, afc, afl = F(o2), F(tgt), F(afc), F(afl)
        e = new_emu()
        for i in range(1, 41):
            e = run(0x071AB2, [(A65F6, 'u8', 0), (A7449, 'u8', 1), (A653C, 'f32', o2), (A77C8, 'f32', tgt),
                               (A76D4, 'f32', afc), (A7878, 'f32', afl), (A97B0, 'f32', 0.0), (A97B4, 'f32', w)], e=e)
            v, w2 = m_071AFA(0, 1, o2, tgt, afc, afl, w)
            check(same(e.read_f32(A97B4), w2), 'B seq')
            w = w2
            if i in (1, 8, 40):
                out.append(w)
        say(f'   {o2:5.2f}   {tgt:5.2f}   {afc:5.2f}       {afl:+5.2f}       {v:.5f}   {out[0]:.5f} / {out[1]:.5f} / {out[2]:.5f}')
    v, _ = m_071AFA(0, 1, F(0.2), F(1.3), 0.75, -0.25, 1.0)
    check(v == 0.0, 'B floor 0')


# ================================================================== C  0x03D23A
A7D70, A7D74, A7D76, A7D77, A7D78, A7D79, A7D7A, A7D7B, A7D7C = (0xFFFF7D70, 0xFFFF7D74, 0xFFFF7D76, 0xFFFF7D77,
                                                               0xFFFF7D78, 0xFFFF7D79, 0xFFFF7D7A, 0xFFFF7D7B,
                                                               0xFFFF7D7C)
A7D5C, A7D60, A7D64, A7D6C, A7D58 = 0xFFFF7D5C, 0xFFFF7D60, 0xFFFF7D64, 0xFFFF7D6C, 0xFFFF7D58
CBC10, CBD94 = cb(0xCBC10), cw(0xCBD94)
CC54C, CC550, CC554 = cf(0xCC54C), cf(0xCC550), cf(0xCC554)
K025 = cf(0x03D2F8)


def m_03D23A(r4, f4, f5, f6, b76, b78, w74, step):
    """Returns (fr0, [7D7B])."""
    if b76 != 1:
        return f6, 0
    if not (b78 >= CBC10):
        return f6, 0
    if r4 & 0xFF:
        return f6, 0
    if not (w74 >= CBD94):
        return f6, 0
    if (not (CC54C > f5)) and (not (CC54C > f4)):
        return fmax(fsub(f6, CC554), 0.0), 1
    if (CC550 > f5) and (CC550 > f4):
        return fmin(fadd(f6, step), K025), 1
    return f6, 0


def sec_C():
    say('C  0x03D23A   [7D68] step: each lag >= 1.05 or NaN -> max(g - 0.000244, 0); both < 0.95 -> min(g + [7D70], 0.25)')
    check((CBC10, CBD94) == (100, 201) and K025 == 0.25, 'C ints')
    check(abs(CC54C - 1.05) < 1e-6 and abs(CC550 - 0.95) < 1e-6 and abs(CC554 - 0.000244) < 1e-9, 'C floats')
    lags = [0.5, dn1(CC550), CC550, up1(CC550), 1.0, dn1(CC54C), CC54C, up1(CC54C), 1.5, NAN]
    gs = [0.0, 0.0001, CC554, 0.1, 0.2497, 0.25, 0.3, -0.1]
    n = 0
    cases = []
    for f4 in lags:
        for f5 in lags:
            for g in gs:
                cases.append((0, f4, f5, g, 1, 100, 201, F(0.000488)))
    for b76 in (0, 1, 2, 0xFF):
        for b78 in (0, 99, 100, 127, 128, 255):
            for w74 in (0, 200, 201, 0x7FFF, 0x8000, 0xFFFF):
                for r4 in (0, 1, 0x100, 0xFF):
                    cases.append((r4, 0.9, 0.9, 0.1, b76, b78, w74, F(0.000488)))
                    cases.append((r4, 1.1, 1.1, 0.1, b76, b78, w74, F(0.000488)))
    cases += [(RNG.choice((0, 0, 0, 1)), rf(0.8, 1.2), rf(0.8, 1.2), rf(0, 0.25), RNG.choice((1, 1, 1, 0)),
               RNG.randrange(256), RNG.randrange(65536), RNG.choice((F(0.000488), F(0.0002441)))) for _ in range(3000)]
    for r4, f4, f5, g, b76, b78, w74, step in cases:
        f4, f5, g = F(f4), F(f5), F(g)
        e = run(0x03D23A, [(A7D76, 'u8', b76), (A7D78, 'u8', b78), (A7D74, 'u16', w74), (A7D70, 'f32', step),
                           (A7D7B, 'u8', 0x55)], regs={4: r4}, fregs={4: f4, 5: f5, 6: g})
        r, fl = m_03D23A(r4, f4, f5, g, b76, b78, w74, step)
        check(same(e.fr(0), r) and e.read_u8(A7D7B) == fl, f'C {r4} {f4} {f5} {g} {b76} {b78} {w74}: {e.fr(0)} {e.read_u8(A7D7B)} vs {r} {fl}')
        check(wr(e) <= {A7D7B}, 'C write set')
        n += 1
    say(f'   {n} cases match (fr0 and byte [7D7B]); writes only [7D7B]')
    say('   gates: byte [7D76] == 1, byte [7D78] >= 100 (0x0CBC10), r4 low byte == 0, word [7D74] >= 201 (0x0CBD94)')
    say('   fr4 = fast lag, fr5 = slow lag     result for g = 0.1, step 0.000488')
    for f4, f5 in ((0.9, 0.9), (0.9, 1.0), (dn1(CC550), dn1(CC550)), (CC550, 0.9), (1.0, 1.0), (1.1, 1.0), (CC54C, CC54C),
                   (dn1(CC54C), 1.2), (1.2, 1.2), (NAN, NAN), (NAN, 0.9)):
        f4, f5 = F(f4), F(f5)
        r, fl = m_03D23A(0, f4, f5, F(0.1), 1, 100, 201, F(0.000488))
        say(f'   {f4:<12.9g} {f5:<12.9g}   {r:.7f}  [7D7B] = {fl}')
    check(m_03D23A(0, F(1.2), F(1.2), F(0.0001), 1, 100, 201, F(0.000488)) == (0.0, 1), 'C floor')
    check(m_03D23A(0, F(0.9), F(0.9), F(0.2497), 1, 100, 201, F(0.000488)) == (0.25, 1), 'C ceiling')
    check(m_03D23A(0, NAN, NAN, F(0.1), 1, 100, 201, F(0.000488))[1] == 1, 'C NaN lags step DOWN')
    # ---- review: the DOWN step needs EACH lag to be >= 1.05 or NaN (one NaN with the other >= 1.05 also steps down);
    #      and the flag [7D7B] is set whenever the step code is reached, also when the value is held by a clamp
    say('   one NaN lag (ROM):')
    for f4, f5, want in ((NAN, 1.1, 'down'), (1.1, NAN, 'down'), (NAN, NAN, 'down'), (NAN, 0.9, 'none'), (0.9, NAN, 'none'),
                         (NAN, 1.0, 'none'), (1.0, NAN, 'none')):
        e = run(0x03D23A, [(A7D76, 'u8', 1), (A7D78, 'u8', 100), (A7D74, 'u16', 201), (A7D70, 'f32', F(0.000488)),
                           (A7D7B, 'u8', 0x55)], regs={4: 0}, fregs={4: F(f4), 5: F(f5), 6: F(0.1)})
        r, fl = e.fr(0), e.read_u8(A7D7B)
        got = 'down' if (fl == 1 and r < F(0.1)) else 'up' if (fl == 1 and r > F(0.1)) else 'none'
        check(got == want and (fl == 1) == (want != 'none'), f'C one-NaN {f4} {f5}: {got}')
        say(f'      fr4 = {f4!r:<5} fr5 = {f5!r:<5} -> {got}')
    say('   clamped steps still set byte [7D7B] (ROM):')
    for g, lagv, want in ((0.0, 2.0, 0.0), (F(0.0001), 2.0, 0.0), (0.25, 0.5, 0.25), (F(0.2499), 0.5, 0.25)):
        e = run(0x03D23A, [(A7D76, 'u8', 1), (A7D78, 'u8', 100), (A7D74, 'u16', 201), (A7D70, 'f32', F(0.000488)),
                           (A7D7B, 'u8', 0)], regs={4: 0}, fregs={4: F(lagv), 5: F(lagv), 6: g})
        check(e.fr(0) == want and e.read_u8(A7D7B) == 1, f'C clamp flag {g} {lagv}')
        say(f'      [7D68] = {g:<10g} both lags {lagv}: returns {e.fr(0):g}, [7D7B] = {e.read_u8(A7D7B)}')


# ================================================================== D  0x03CD4A whole
A7448, A7453, A6A29, A61F4, A9714, A8F24, A6254, A7885, A7C68, AA56A, AACE6, AAF3B, A94B1 = (
    0xFFFF7448, 0xFFFF7453, 0xFFFF6A29, 0xFFFF61F4, 0xFFFF9714, 0xFFFF8F24, 0xFFFF6254, 0xFFFF7885, 0xFFFF7C68,
    0xFFFFA56A, 0xFFFFACE6, 0xFFFFAF3B, 0xFFFF94B1)
A69FC, A7A14, A69F0, A31DC, A31E0 = 0xFFFF69FC, 0xFFFF7A14, 0xFFFF69F0, 0xFFFF31DC, 0xFFFF31E0
CBC0F, CC548 = cb(0xCBC0F), cf(0xCC548)
EPS12 = cf(0x03CEE0)          # 2^-12
EPS11D = cf(0x03CEEC)         # 2^-11

D_BYTES = (('b7448', A7448), ('b7453', A7453), ('b6A29', A6A29), ('b61F4', A61F4), ('b9714', A9714), ('b8F24', A8F24),
           ('b6254', A6254), ('b7885', A7885), ('b7C68', A7C68), ('bA56A', AA56A), ('bACE6', AACE6), ('bAF3B', AAF3B),
           ('b94B1', A94B1), ('b7D76', A7D76), ('b7D77', A7D77), ('b7D78', A7D78), ('b7D79', A7D79), ('b7D7B', A7D7B),
           ('b7D7C', A7D7C))
D_FLOATS = (('f69FC', A69FC), ('f7A14', A7A14), ('f69F0', A69F0), ('f7D5C', A7D5C), ('f7D64', A7D64), ('g', A7D68),
            ('step', A7D70))


def d_base():
    return dict(b7448=1, b7453=1, b6A29=0x80, b61F4=0, b9714=0, b8F24=0, b6254=0, b7885=0, b7C68=0, bA56A=0, bACE6=0,
                bAF3B=0, b94B1=0, b7D76=0, b7D77=0, b7D78=150, b7D79=0, b7D7B=0, b7D7C=0, w7D74=300,
                f69FC=F(0.05), f7A14=0.0, f69F0=F(0.3), f7D5C=F(0.9), f7D64=F(0.9), g=F(0.1), step=F(0.000488),
                w31DC=0x00FF, rec=F(0.05))


def m_03CD4A(s):
    o = {}
    c1 = 1 if s8(s['b7448']) == 1 else 0
    c2 = 1 if s8(s['b7453']) == 1 else 0
    bit7 = 1 if s['b6A29'] & 0x80 else 0
    bit6 = 1 if s['b6A29'] & 0x40 else 0
    bit2 = 1 if s['b61F4'] & 0x04 else 0
    alt = (s8(s['bA56A']) == 1) or (s['bACE6'] == 1)
    r7 = 1 if (alt and outside(s['f69F0'], 0.0, EPS12)) else 0
    common = (c1 and c2 and s['b9714'] == 0 and bit6 == 0 and CBC0F == 0 and not (s['f7A14'] > CC548)
              and s['b8F24'] == 0 and s['b94B1'] == 0)
    b76 = b77 = 0
    if common:
        if bit7 == 1 and bit2 == 0 and outside(s['f69FC'], 0.0, EPS11D) and r7 == 0:
            b76 = 1
        elif r7 == 1:
            b77 = 1
    o['b7D76'], o['b7D77'] = b76, b77
    if s['b7C68'] == 0 and s8(s['b7D79']) == 1 and s['b6254'] == 1:
        w74 = 0
    else:
        w74 = sat16(s['w7D74'])
    o['w7D74'] = w74
    b78 = sat8(s['b7D78']) if b76 == 1 else 0
    o['b7D78'] = b78
    r14 = s['w31DC'] >> 8
    if s['bAF3B'] == 1 and s['b7D7C'] == 0:
        r14 = 0
    g, fl = m_03D23A(s['b7885'], s['f7D5C'], s['f7D64'], s['g'], b76, b78, w74, s['step'])
    o['g'], o['b7D7B'] = g, fl
    o['rec'] = s['rec']
    o['rec_written'] = False
    if fl == 1:
        if g == g:                              # 0x0BDBCC refuses NaN
            o['rec'] = g
            o['rec_written'] = True
        r14 = 1
    r14 &= 0xFF
    o['w31DC'] = (r14 << 8) | (~r14 & 0xFF)
    o['b7D79'] = s['b7C68']
    o['b7D7C'] = s['bAF3B']
    return o


def run_03CD4A(s, e=None):
    ram = [(a, 'u8', s[k]) for k, a in D_BYTES] + [(a, 'f32', s[k]) for k, a in D_FLOATS]
    ram += [(A7D74, 'u16', s['w7D74']), (A31DC, 'u16', s['w31DC']), (A31E0, 'rec', s['rec'])]
    return run(0x03CD4A, ram, e=e)


def cmp_03CD4A(s, tag):
    e = run_03CD4A(s)
    o = m_03CD4A(s)
    got = dict(b7D76=e.read_u8(A7D76), b7D77=e.read_u8(A7D77), w7D74=e.read_u16(A7D74), b7D78=e.read_u8(A7D78),
               b7D7B=e.read_u8(A7D7B), w31DC=e.read_u16(A31DC), b7D79=e.read_u8(A7D79), b7D7C=e.read_u8(A7D7C))
    for k, v in got.items():
        check(v == o[k], f'D {tag} {k}: {v} vs {o[k]}  state {s}')
    check(same(e.read_f32(A7D68), o['g']), f'D {tag} [7D68] {e.read_f32(A7D68)} vs {o["g"]}')
    check(same(e.read_f32(A31E0), o['rec']), f'D {tag} record {e.read_f32(A31E0)} vs {o["rec"]}')
    b = e.read_u32(A31E0)
    check(e.read_u16(A31E0 + 4) == ck(b) and e.read_u16(A31E0 + 6) == ck(b), f'D {tag} record check words')
    allowed = ({A7D76, A7D77, A7D78, A7D79, A7D7B, A7D7C} | span(A7D74, 2) | span(A7D68, 4) | span(A31DC, 2)
               | (span(A31E0, 8) if o['rec_written'] else set()))
    check(wr(e) <= allowed, f'D {tag} write set {sorted(hex(x) for x in wr(e) - allowed)}')
    return o


def sec_D():
    say('D  0x03CD4A whole   gate bytes [7D76] / [7D77], counters [7D74] / [7D78], [7D68], record 0xFFFF31E0, flag word 0xFFFF31DC')
    check(CBC0F == 0 and CC548 == 1.0 and EPS12 == 2.0 ** -12 and EPS11D == 2.0 ** -11, 'D consts')
    s = d_base()
    o = cmp_03CD4A(s, 'base')
    check(o['b7D76'] == 1 and o['b7D77'] == 0 and o['b7D78'] == 151 and o['w7D74'] == 301 and o['b7D7B'] == 1
          and same(o['g'], fadd(F(0.1), F(0.000488))) and o['rec_written'] and o['w31DC'] == 0x01FE, 'D base result')
    say(f'   base (all gates pass, lags 0.9): [7D76] = 1, [7D78] 150 -> 151, [7D68] 0.1 -> {o["g"]:.7f}, record written, [31DC] = 0x01FE')
    n = 1
    # every gate term flipped, one at a time: [7D76] must drop
    flips = [('b7448', 0), ('b7448', 2), ('b7453', 0), ('b9714', 1), ('b6A29', 0xC0), ('b6A29', 0x00), ('b61F4', 0x04),
             ('b8F24', 1), ('b94B1', 1), ('f7A14', up1(1.0)), ('f69FC', EPS11D), ('f69FC', 0.0), ('f69FC', -EPS11D)]
    for k, v in flips:
        s = d_base()
        s[k] = v
        o = cmp_03CD4A(s, f'flip {k}')
        check(o['b7D76'] == 0 and o['b7D78'] == 0 and o['b7D7B'] == 0 and same(o['g'], F(0.1)), f'D flip {k} must block')
        n += 1
    for k, v in (('f7A14', 1.0), ('f69FC', up1(EPS11D)), ('f69FC', -up1(EPS11D)), ('b6A29', 0xBF), ('b61F4', 0xFB)):
        s = d_base()
        s[k] = v
        o = cmp_03CD4A(s, f'edge {k}')
        check(o['b7D76'] == 1, f'D edge {k} must pass')
        n += 1
    say('   [7D76] = 1 needs: bytes [7448] == 1 and [7453] == 1, bit 7 of [6A29] set and bit 6 clear, bit 2 of [61F4] clear,')
    say('      bytes [9714], [8F24], [94B1] == 0, byte 0x0CBC0F == 0, !([7A14] > 1.0), |[69FC]| > 2^-11, and NOT the alternate state')
    # the alternate state ([A56A] == 1 or [ACE6] == 1) with [69F0] non-zero: [7D77] = 1 instead
    for a56, ace, f0, want in ((1, 0, 0.3, (0, 1)), (0, 1, 0.3, (0, 1)), (1, 0, 0.0, (1, 0)), (1, 0, EPS12, (1, 0)),
                               (1, 0, up1(EPS12), (0, 1)), (0, 2, 0.3, (1, 0)), (0xFF, 0, 0.3, (1, 0))):
        s = d_base()
        s['bA56A'], s['bACE6'], s['f69F0'] = a56, ace, F(f0)
        o = cmp_03CD4A(s, 'alt')
        check((o['b7D76'], o['b7D77']) == want, f'D alt {a56} {ace} {f0}: {(o["b7D76"], o["b7D77"])}')
        n += 1
    s = d_base()
    s['bA56A'], s['b6A29'] = 1, 0x00
    o = cmp_03CD4A(s, 'alt no bit7')
    check((o['b7D76'], o['b7D77']) == (0, 1), 'D [7D77] does not need bit 7 of [6A29]')
    n += 1
    say('   ([A56A] == 1 or [ACE6] == 1) and |[69F0]| > 2^-12: [7D76] = 0, [7D77] = 1 (the [7D6C] learner 0x03CFDA runs instead)')
    # counter [7D74]
    for c68, p79, b62, w, want in ((0, 1, 1, 500, 0), (0, 1, 0, 500, 501), (1, 1, 1, 500, 501), (0, 0, 1, 500, 501),
                                   (0, 1, 1, 65535, 0), (1, 0, 0, 65535, 65535), (0, 0xFF, 1, 7, 8)):
        s = d_base()
        s['b7C68'], s['b7D79'], s['b6254'], s['w7D74'] = c68, p79, b62, w
        o = cmp_03CD4A(s, 'cnt74')
        check(o['w7D74'] == want and o['b7D79'] == c68, f'D [7D74] {c68} {p79} {b62} {w}: {o["w7D74"]}')
        n += 1
    say('   word [7D74]: 0 on a pass with byte [7C68] == 0, previous [7C68] (byte [7D79]) == 1 and byte [6254] == 1; else +1, saturating')
    # [7885] != 0 blocks the step but not the counters
    s = d_base()
    s['b7885'] = 1
    o = cmp_03CD4A(s, '7885')
    check(o['b7D76'] == 1 and o['b7D78'] == 151 and o['b7D7B'] == 0 and same(o['g'], F(0.1)) and not o['rec_written'],
          'D [7885] blocks the step')
    n += 1
    say('   byte [7885] != 0 (AFL still lagging towards its cell, afl_learning_trace.txt): no step, no record write; counters run')
    # flag word [31DC]
    for w, af, p7c, fl_lags, want in ((0x00FF, 0, 0, 1.0, 0x00FF), (0x01FE, 0, 0, 1.0, 0x01FE), (0x01FE, 1, 0, 1.0, 0x00FF),
                                      (0x01FE, 1, 1, 1.0, 0x01FE), (0x00FF, 1, 0, 0.9, 0x01FE), (0x7F80, 0, 0, 1.0, 0x7F80),
                                      (0x1234, 0, 0, 1.0, 0x12ED)):
        s = d_base()
        s['w31DC'], s['bAF3B'], s['b7D7C'], s['f7D5C'], s['f7D64'] = w, af, p7c, F(fl_lags), F(fl_lags)
        o = cmp_03CD4A(s, '31DC')
        check(o['w31DC'] == want and o['b7D7C'] == af, f'D [31DC] {w:04X} {af} {p7c}: {o["w31DC"]:04X}')
        n += 1
    say('   word [31DC] = (v << 8) | ~v: v = 1 once a step has been stored; v = 0 on a 0 -> 1 edge of byte [AF3B]; else its old high byte')
    # a NaN [7D68] does not survive a step: 0x0BE970 / 0x0BE960 return their fr5 (0.25 / 0.0) when fr4 is NaN
    s = d_base()
    s['g'] = NAN
    o = cmp_03CD4A(s, 'nan up')
    check(o['b7D7B'] == 1 and o['rec_written'] and o['g'] == 0.25, 'D NaN up-step -> 0.25')
    s = d_base()
    s['g'], s['f7D5C'], s['f7D64'] = NAN, F(1.1), F(1.1)
    o = cmp_03CD4A(s, 'nan down')
    check(o['b7D7B'] == 1 and o['rec_written'] and o['g'] == 0.0, 'D NaN down-step -> 0.0')
    say('   a NaN [7D68] is replaced by 0.25 on an up-step and by 0.0 on a down-step (min / max return their constant)')
    n += 2
    # ---- review: a pass that reaches the step code with the value pinned at a clamp still writes the record and
    #      forces word [31DC] = 0x01FE -- so [31DC] = 0x01FE does not show that a non-zero value was ever learned
    s = d_base()
    s['g'], s['f7D5C'], s['f7D64'], s['w31DC'], s['rec'] = 0.0, F(2.0), F(2.0), 0x00FF, F(0.05)
    o = cmp_03CD4A(s, 'floor record')
    check(o['g'] == 0.0 and o['b7D7B'] == 1 and o['rec_written'] and o['rec'] == 0.0 and o['w31DC'] == 0x01FE,
          'D floor pass rewrites the record with 0.0 and sets [31DC] = 0x01FE')
    s = d_base()
    s['g'], s['w31DC'], s['rec'] = 0.25, 0x00FF, F(0.05)
    o = cmp_03CD4A(s, 'ceiling record')
    check(o['g'] == 0.25 and o['b7D7B'] == 1 and o['rec_written'] and o['w31DC'] == 0x01FE, 'D ceiling pass')
    say('   [7D68] = 0.0 with both lags 2.0 (held at the floor): [7D7B] = 1, record 0xFFFF31E0 rewritten with 0.0, [31DC] 0x00FF -> 0x01FE')
    n += 2
    # random
    for i in range(6000):
        s = d_base()
        for k, _ in D_BYTES:
            if RNG.random() < 0.25:
                s[k] = RNG.choice((0, 1, 1, 0, 2, 0x40, 0x80, 0xC0, 0xFF, 0x04, RNG.randrange(256)))
        s['b7D78'] = RNG.choice((0, 98, 99, 100, 150, 254, 255))
        s['w7D74'] = RNG.choice((0, 199, 200, 201, 300, 65534, 65535))
        s['f69FC'] = RNG.choice((0.0, F(0.05), EPS11D, up1(EPS11D), F(-0.01)))
        s['f69F0'] = RNG.choice((0.0, F(0.3), EPS12, up1(EPS12)))
        s['f7A14'] = RNG.choice((0.0, F(0.15), 1.0, up1(1.0), F(0.3)))
        s['f7D5C'], s['f7D64'] = rf(0.85, 1.15), rf(0.85, 1.15)
        s['g'] = RNG.choice((0.0, F(0.0001), F(0.1), F(0.2499), 0.25))
        s['step'] = RNG.choice((F(0.000488), F(0.0002441)))
        s['w31DC'] = RNG.choice((0x00FF, 0x01FE))
        cmp_03CD4A(s, f'rand {i}')
        n += 1
    say(f'   {n} whole-function cases match the model (every written byte, the record and its check words, the write set)')


# ================================================================== E  where the outputs go
A6A26, A6A48, A6A08, A6A0C, A6A10, A6A18, A6A2C, A69F4, A69F8, A6A3C, A6898 = (
    0xFFFF6A26, 0xFFFF6A48, 0xFFFF6A08, 0xFFFF6A0C, 0xFFFF6A10, 0xFFFF6A18, 0xFFFF6A2C, 0xFFFF69F4, 0xFFFF69F8,
    0xFFFF6A3C, 0xFFFF6898)
C4254, C4258, C425C, C4260, C41FC = cf(0xC4254), cf(0xC4258), cf(0xC425C), cf(0xC4260), cf(0xC41FC)


def m_027132(cnt, per, b29, v, fast, slow, g, hi04, hi08):
    """Returns (cnt', [69FC]')."""
    c = sat8(cnt)
    if not (c >= per):
        return c, v
    if not (b29 & 0x80) or (b29 & 0x40):
        return 0, 0.0
    if C4254 > fast:
        v = fsub(v, T1(0x0AB208, g))
    elif C4258 > slow:
        v = fadd(v, T1(0x0AB1CC, g))
    elif C425C > slow:
        v = fadd(v, T1(0x0AB1E0, g))
    elif C4260 > slow:
        pass
    else:
        v = fsub(v, T1(0x0AB1F4, g))
    return 0, clamp(fmin(v, hi08), 0.0, hi04)


def sec_E1():
    say('E1 0x027132   [69FC] (a fraction): stepped once per [6A26] passes, then clamp(min(v, [6A08]), 0, [6A04])')
    check((cl(0xC4254), cl(0xC4258), cl(0xC425C), cl(0xC4260)) == (0x3F4CCCCC, 0x3F73328B, 0x3F866666, 0x3FA66666),
          'E1 cal: 0.79999995, 0.94999, 1.05, 1.3')
    steps = [T1(d, 0.1) for d in (0x0AB208, 0x0AB1CC, 0x0AB1E0, 0x0AB1F4)]
    for d in (0x0AB208, 0x0AB1CC, 0x0AB1E0, 0x0AB1F4):
        check(T1(d, 0.0) == T1(d, 0.25) == T1(d, 0.1), 'E1 step tables are flat over [7D68]')
    say(f'   step tables (flat over [7D68] 0..0.25): AB208 {steps[0]:.9f}  AB1CC {steps[1]:.9f}  AB1E0 {steps[2]:.9f}  AB1F4 {steps[3]:.9f}')
    n = 0
    cases = []
    for fast in (0.7, dn1(C4254), C4254, 1.0):
        for slow in (0.9, dn1(C4258), C4258, 1.0, dn1(C425C), C425C, 1.2, dn1(C4260), C4260, 1.5, NAN):
            for v in (0.0, 0.03, 0.0695, 0.2):
                for hi04, hi08 in ((0.125, F(0.07)), (0.02, F(0.07)), (0.125, 0.0), (0.0, F(0.07)), (-0.01, F(0.07))):
                    cases.append((23, 24, 0x80, F(v), fast, slow, F(0.05), F(hi04), hi08))
    for cnt, per in ((0, 24), (22, 24), (23, 24), (24, 24), (254, 255), (255, 255), (0, 1), (126, 127), (127, 128), (200, 2)):
        for b29 in (0x00, 0x80, 0xC0, 0x40):
            cases.append((cnt, per, b29, F(0.03), 1.0, 1.0, F(0.05), 0.125, F(0.07)))
    for cnt, per, b29, v, fast, slow, g, hi04, hi08 in cases:
        fast, slow = F(fast), F(slow)
        e = run(0x027132, [(A6A48, 'u8', cnt), (A6A26, 'u8', per), (A6A29, 'u8', b29), (A69FC, 'f32', v),
                           (A7D5C, 'f32', fast), (A7D60, 'f32', slow), (A7D68, 'f32', g), (A6A04, 'f32', hi04),
                           (A6A08, 'f32', hi08)])
        c2, v2 = m_027132(cnt, per, b29, v, fast, slow, g, hi04, hi08)
        check(e.read_u8(A6A48) == c2 and same(e.read_f32(A69FC), v2),
              f'E1 {cnt} {per} {b29:02X} {v} {fast} {slow}: {e.read_u8(A6A48)} {e.read_f32(A69FC)} vs {c2} {v2}')
        check(wr(e) <= {A6A48} | span(A69FC, 4), 'E1 write set')
        n += 1
    say(f'   {n} cases match.  [7D5C] < 0.8: -AB208;  else [7D60] < 0.94999: +AB1CC;  < 1.05: +AB1E0;  < 1.3: hold;  else -AB1F4')
    say('   bit 7 of [6A29] clear, or bit 6 set: [69FC] = 0 at the period;  the upper limit is min([6A08], [6A04]), the lower 0')
    c2, v2 = m_027132(23, 24, 0x80, F(0.03), 1.0, 1.0, F(0.05), F(0.02), F(0.07))
    check(same(v2, F(0.02)), 'E1 [6A04] cap binds')
    c2, v2 = m_027132(23, 24, 0x80, F(0.0695), 1.0, 1.0, F(0.05), 0.125, F(0.07))
    check(same(v2, F(0.07)), 'E1 [6A08] cap binds')


def m_027032(p6898, rpm, x62f8, b6254, b5be2, b53, b52, v6a18, v69f8):
    if b6254 == 1:
        base = T1(0x0AB230 if b5be2 == 1 else 0x0AB244, p6898)
    else:
        base = T1(0x0AB258, p6898)
    v = base
    if (b53 & 0x80) and (b52 & 0x20):
        a = T1(0x0AB168, rpm)
        b = T1(0x0AB17C, x62f8)
        v = fmul(fmul(v, a), b)
    mx = T1(0x0AB21C, v6a18)
    if outside(mx, 0.0, cf(0x027240)):
        if outside(v69f8, 0.0, cf(0x027240)):
            c08 = clamp(sdiv(mx, v69f8), 0.0, v)
        else:
            c08 = v
    else:
        c08 = 0.0
    return base, v, mx, c08


def sec_E2():
    say('E2 0x027032   [6A2C] = base table([6898]); [6A10] = [6A2C] (* two flat tables on bit 7 of [6A53] and bit 5 of [6A52]);')
    say('              [6A0C] = table 0x0AB21C([6A18]);  [6A08] = clamp([6A0C] / [69F8], 0, [6A10])')
    n = 0
    for b6254 in (0, 1, 2):
        for b5be2 in (0, 1):
            for b53 in (0x00, 0x80):
                for b52 in (0x00, 0x20):
                    for v6a18 in (0.0, 20.0, 100.0, 300.0, 600.0):
                        for v69f8 in (0.0, 0.004, 0.01, 2.0, 10.0, 60.0):
                            v6a18, v69f8 = F(v6a18), F(v69f8)
                            e = run(0x027032, [(A6898, 'f32', 760.0), (0xFFFF6624, 'f32', 2500.0),
                                               (0xFFFF62F8, 'f32', 3.0), (A6254, 'u8', b6254),
                                               (0xFFFF5BE2, 'u8', b5be2), (A6A53, 'u8', b53), (A6A52, 'u8', b52),
                                               (A6A18, 'f32', v6a18), (A69F8, 'f32', v69f8)])
                            base, v, mx, c08 = m_027032(760.0, 2500.0, 3.0, b6254, b5be2, b53, b52, v6a18, v69f8)
                            check(same(e.read_f32(A6A2C), base) and same(e.read_f32(A6A10), v)
                                  and same(e.read_f32(A6A0C), mx) and same(e.read_f32(A6A08), c08),
                                  f'E2 {b6254} {b5be2} {b53} {b52} {v6a18} {v69f8}')
                            check(wr(e) <= span(A6A2C, 4) | span(A6A10, 4) | span(A6A0C, 4) | span(A6A08, 4), 'E2 write set')
                            n += 1
    b258 = T1(0x0AB258, 760.0)
    check(T1(0x0AB230, 760.0) == 0.0 and T1(0x0AB244, 760.0) == 0.0, 'E2 the two [6254] == 1 base tables are zero')
    check(all(T1(0x0AB258, x) == b258 for x in (0.0, 200.0, 650.0, 1100.0, 2000.0)), 'E2 0x0AB258 flat')
    check(all(T1(0x0AB168, x) == 1.0 for x in (0.0, 600.0, 2500.0, 9000.0)) and
          all(T1(0x0AB17C, x) == 1.0 for x in (0.0, 3.0, 20.0)), 'E2 multiplier tables flat 1.0')
    say(f'   {n} cases match.  Base: byte [6254] == 1 -> table 0x0AB230 / 0x0AB244 = 0.0 (so [6A08] = 0);  else 0x0AB258 = {b258:.7f} flat')
    say('   the bit-7 arm multiplies by tables 0x0AB168([6624]) and 0x0AB17C([62F8]), both flat 1.0: no numeric effect in these bins')
    say(f'   so [6A08] <= {b258:.7f}, and [69FC] <= min({b258:.7f}, [6A04])')


def m_027538(p6898, p620c, v69f8, v69fc, v6a0c):
    a = fmax(p6898, C41FC)
    dp = fsub(a, p620c)
    f = clamp(fmul(v69f8, v69fc), 0.0, v6a0c)
    return a, f, T2(0x0AB288, dp, f)


def sec_E3():
    say('E3 0x027538   [6A3C] = max([6898], 0x0C41FC);  [69F4] = clamp([69F8] * [69FC], 0, [6A0C]);  [69F0] = table 0x0AB288([6A3C] - [620C], [69F4])')
    n = 0
    for p6898 in (760.0, 600.0, -5.0):
        for p620c in (200.0, 400.0, 700.0):
            for v69f8 in (0.0, 3.0, 12.0, 60.0):
                for v69fc in (0.0, 0.01, 0.07, 0.125):
                    for v6a0c in (0.0, 0.3, 0.8):
                        v69f8 = F(v69f8)
                        e = run(0x027538, [(A6898, 'f32', p6898), (A620C, 'f32', p620c), (A69F8, 'f32', v69f8),
                                           (A69FC, 'f32', F(v69fc)), (A6A0C, 'f32', F(v6a0c))])
                        a, f, d = m_027538(p6898, p620c, v69f8, F(v69fc), F(v6a0c))
                        check(same(e.read_f32(A6A3C), a) and same(e.read_f32(A69F4), f) and same(e.read_f32(A69F0), d),
                              f'E3 {p6898} {p620c} {v69f8} {v69fc} {v6a0c}')
                        check(0.0 <= d <= 1.0, 'E3 duty range')
                        check(wr(e) <= span(A6A3C, 4) | span(A69F0, 8), 'E3 write set')
                        n += 1
    say(f'   {n} cases match; table 0x0AB288 cells lie in 0.0534 .. 1.0, so [69F0] is 0..1')
    say('   [6A3C]-[620C]  [69F4]   [69F0]')
    for dp, f in ((100.0, 0.05), (100.0, 0.3), (300.0, 0.05), (300.0, 0.3), (300.0, 0.8), (500.0, 0.3)):
        say(f'   {dp:8.1f}      {f:.2f}    {T2(0x0AB288, dp, F(f)):.5f}')


def m_00652E(duty, period):
    q = int(fmul(duty, 65536.0))                     # ftrc: toward zero
    p = (q * period) >> 16                           # 0x0BE9C0 on non-negative operands
    return q & 0xFFFFFFFF, p & 0xFFFF


def sec_E4():
    say('E4 0x00652E   long [4140] = trunc(fr4 * 65536);  u16 [4420] = ([4140] * u16 [441C]) >> 16')
    n = 0
    for duty in (0.0, 0.001, 0.0534, 0.25, 0.5, 0.75, 0.999, 1.0):
        for period in (0, 1, 1000, 12500, 40000, 65535):
            e = run(0x00652E, [(0xFFFF441C, 'u16', period)], fregs={4: F(duty)})
            q, p = m_00652E(F(duty), period)
            check(e.read_u32(0xFFFF4140) == q and e.read_u16(0xFFFF4420) == p, f'E4 {duty} {period}')
            check(wr(e) <= span(0xFFFF4140, 4) | span(0xFFFF4420, 2), 'E4 write set')
            n += 1
    say(f'   {n} cases match.  duty 0.5, period 12500 -> on-time word {m_00652E(0.5, 12500)[1]};  duty 1.0 -> {m_00652E(1.0, 12500)[1]}')


def sec_E5():
    say('E5 0x0272E2 whole, on its 0x027538 arm: [6A45] = 4, fr4 = clamp([69F0], 0, 1) to 0x00652E')
    n = 0
    for v69fc, p620c, period in ((0.0, 400.0, 12500), (0.03, 400.0, 12500), (0.07, 300.0, 12500), (0.07, 650.0, 40000)):
        ram = [(0xFFFF8E98, 'u8', 0), (0xFFFFACDF, 'u8', 0), (AA56A, 'u8', 0), (AACE6, 'u8', 0), (0xFFFF6A27, 'u8', 0),
               (A6A29, 'u8', 0x80), (A6898, 'f32', 760.0), (A620C, 'f32', p620c), (A69F8, 'f32', 20.0),
               (A69FC, 'f32', F(v69fc)), (A6A0C, 'f32', F(0.8)), (0xFFFF441C, 'u16', period)]
        e = run(0x0272E2, ram, stubs={0x0281DC: dict(r0=0), 0x05EA5A: dict(r0=0), 0x029A40: dict(r0=0)})
        a, f, d = m_027538(760.0, p620c, 20.0, F(v69fc), F(0.8))
        q, p = m_00652E(clamp(d, 0.0, 1.0), period)
        check(e.read_u8(0xFFFF6A45) == 4 and same(e.read_f32(A69F0), d) and e.read_u16(0xFFFF4420) == p
              and e.read_u32(0xFFFF4140) == q, f'E5 {v69fc} {p620c}')
        say(f'   [69FC] = {v69fc:<5g} [69F8] = 20  [6A3C]-[620C] = {760 - p620c:5.0f}:  [69F4] = {f:.4f}  [69F0] = {d:.5f}  period {period}: on-time word [4420] = {p}')
        n += 1
    e = run(0x0272E2, [(0xFFFF8E98, 'u8', 0), (0xFFFFACDF, 'u8', 0), (AA56A, 'u8', 0), (AACE6, 'u8', 0),
                       (0xFFFF6A27, 'u8', 0), (A6A29, 'u8', 0x00), (0xFFFF441C, 'u16', 12500), (A69F0, 'f32', 0.4),
                       (A69F4, 'f32', 0.2), (A69FC, 'f32', 0.05)],
            stubs={0x0281DC: dict(r0=0), 0x05EA5A: dict(r0=0), 0x029A40: dict(r0=0)})
    check(e.read_u8(0xFFFF6A45) == 7 and e.read_f32(A69F0) == 0.0 and e.read_f32(A69F4) == 0.0 and e.read_f32(A69FC) == 0.0
          and e.read_u16(0xFFFF4420) == 0, 'E5 mode 7')
    say('   bits 7, 6, 5 of [6A29] clear (other state bytes 0): mode 7 = 0x0275D2: [69F4] = [69F0] = [69FC] = 0, on-time word 0')


A7A44, A7A48, A7A5C, A7A68 = 0xFFFF7A44, 0xFFFF7A48, 0xFFFF7A5C, 0xFFFF7A68
CC294, C4200 = cf(0xCC294), cf(0xC4200)


def m_0371E6(g, g2, b61f4, b8f24, ba56a, bace6, b7a5c, v7a68, v7a48):
    if (b61f4 & 0x04) or b8f24 == 1:
        return 0.0
    if s8(ba56a) == 1 or bace6 == 1:
        return fmin(fmul(fmul(g2, v7a48), 100.0), CC294)
    if s8(b7a5c) != 1 and (C4200 > v7a68):
        return 0.0
    return fmul(fmul(g, v7a48), 100.0)


def sec_E6():
    say('E6 0x0371E6 (r4 = 0xFFFF7A44 from 0x037186)   [7A44] = 100 * [7D68] * [7A48]')
    check(CC294 == 0.5 and C4200 == -40.0 and cf(0x0373CC) == 100.0, 'E6 cal')
    n = 0
    lo = INF
    hi = -INF
    for g in (0.0, 0.001, 0.05, 0.1, 0.2, 0.25):
        for v48 in (0.0, 0.001, 0.03, 0.07, 0.125):
            for b61f4, b8f24, ba56a, bace6, b5c, v68 in ((0, 0, 0, 0, 0, 80.0), (4, 0, 0, 0, 0, 80.0), (0, 1, 0, 0, 0, 80.0),
                                                        (0, 0, 1, 0, 0, 80.0), (0, 0, 0, 1, 0, 80.0),
                                                        (0, 0, 0, 0, 0, -41.0), (0, 0, 0, 0, 1, -41.0),
                                                        (0, 0, 0, 0, 0, -40.0), (0, 2, 2, 2, 0, 80.0)):
                e = run(0x0371E6, [(A61F4, 'u8', b61f4), (A8F24, 'u8', b8f24), (AA56A, 'u8', ba56a),
                                   (AACE6, 'u8', bace6), (A7A5C, 'u8', b5c), (A7A68, 'f32', v68),
                                   (A7A48, 'f32', F(v48)), (A7A44, 'f32', 9.0)],
                        regs={4: A7A44}, fregs={4: F(g), 5: F(0.2)})
                m = m_0371E6(F(g), F(0.2), b61f4, b8f24, ba56a, bace6, b5c, v68, F(v48))
                check(same(e.read_f32(A7A44), m), f'E6 {g} {v48} {b61f4} {b8f24} {ba56a} {bace6} {b5c} {v68}')
                check(wr(e) <= span(A7A44, 4), 'E6 write set')
                lo, hi = min(lo, m), max(hi, m)
                n += 1
    say(f'   {n} cases match; over [7D68] 0..0.25 and [7A48] 0..0.125 the result spans {lo:g} .. {hi:g}')
    check(lo >= 0.0 and hi <= 3.125, 'E6 bound')
    say('   0 when bit 2 of [61F4] is set or byte [8F24] == 1, or (byte [7A5C] != 1 and [7A68] < -40.0);')
    say('   with byte [A56A] == 1 or [ACE6] == 1: min(100 * [7D6C] * [7A48], 0.5) instead')
    # the caller passes r4 = 0xFFFF7A44, fr4 = [7D68], fr5 = [7D6C]: bytes
    check(cl(0x0373AC) == 0xFFFF7A6C and cw(0x0371CA) == 0x64E3 and cw(0x0371CC) == 0x74D8, 'E6 r4 = 0xFFFF7A6C - 40')
    check(0xFFFF7A6C - 40 == A7A44, 'E6 pointer')



def sec_E6b():
    say('E6b 0x037186 whole (the caller, every callee from ROM): it hands 0x0371E6 r4 = 0xFFFF7A44, fr4 = [7D68], fr5 = [7D6C]')
    base = [(A7D68, 'f32', F(0.1)), (A7D6C, 'f32', F(0.2)), (A6A29, 'u8', 0x80), (A69F4, 'f32', F(0.3)),
            (0xFFFF6350, 'f32', 80.0), (0xFFFF63FC, 'f32', 0.0), (0xFFFF63C4, 'f32', 10.0), (A61F4, 'u8', 0),
            (A8F24, 'u8', 0), (AA56A, 'u8', 0), (AACE6, 'u8', 0), (AAF3B, 'u8', 0), (0xFFFF8E98, 'u8', 0),
            (0xFFFF726D, 'u8', 0), (A65F6, 'u8', 0), (0xFFFF8EAC, 'f32', 0.0), (0xFFFF3194, 'rec', 0.0),
            (0xFFFF319C, 'rec', 0.0),
            # the block's own state, zero as after a reset (corrections item 117)
            (0xFFFF7A44, 'f32', 0.0), (0xFFFF7A48, 'f32', 0.0), (0xFFFF7A4C, 'f32', 0.0), (0xFFFF7A50, 'u8', 0),
            (0xFFFF7A51, 'u8', 0), (0xFFFF7A52, 'u8', 0), (0xFFFF7A54, 'f32', 0.0), (0xFFFF7A58, 'f32', 0.0),
            (0xFFFF7A5C, 'u8', 0), (0xFFFF7A60, 'f32', 0.0), (0xFFFF7A64, 'f32', 0.0), (0xFFFF7A68, 'f32', 0.0),
            (0xFFFF7A6C, 'u8', 0), (0xFFFF7A70, 'f32', 0.0), (0xFFFF7A74, 'u8', 0), (0xFFFF7A75, 'u8', 0)]
    e = new_emu()
    first = None
    for i in range(1, 401):
        e = run(0x037186, base if i == 1 else [], e=e)
        v48, v44 = e.read_f32(A7A48), e.read_f32(A7A44)
        check(same(v44, fmul(fmul(F(0.1), v48), 100.0)), f'E6b pass {i}: [7A44] {v44} vs 100 * 0.1 * {v48}')
        check(0.0 <= v48 <= 0.125, 'E6b [7A48] range')
        if first is None and v44 > 0:
            first = i
        if i in (1, 2, 5, 20, 100, 400):
            say(f'   pass {i:3d}: [7A60] = {e.read_f32(0xFFFF7A60):.3f}  [7A54] = {e.read_f32(0xFFFF7A54):.5f}  [7A48] = {v48:.6f}  [7A44] = {v44:.6f}')
    check(first is not None and e.read_f32(A7A44) > 0.25, f'E6b [7A44] becomes non-zero (first pass {first})')
    say(f'   [7D68] = 0.1, [69F4] = 0.3, [63C4] = 10: [7A44] is non-zero from pass {first} and settles near 100 * 0.1 * 0.3 / 10 = 0.3')
    # with [7D68] = 0 the term stays 0
    base0 = [(a, k, (0.0 if a == A7D68 else v)) for a, k, v in base]
    e = new_emu()
    for i in range(1, 60):
        e = run(0x037186, base0 if i == 1 else [], e=e)
    check(e.read_f32(A7A44) == 0.0 and e.read_f32(A7A48) > 0.0, 'E6b [7D68] = 0 -> [7A44] = 0')
    say('   with [7D68] = 0.0 (its value after a reset) [7A44] stays 0.0 although [7A48] is non-zero')


def m_03CFDA(s):
    b7a = sat8(s['b7D7A']) if s8(s['b7D77']) == 1 else 0
    g2 = s['g2']
    if not (s8(s['bA56A']) == 1 or s['bACE6'] == 1):
        return b7a, s['g']
    if s8(s['b7D77']) != 1 or not (b7a >= CBC10) or s['b7885'] != 0 or not (s['w7D74'] >= CBD94):
        return b7a, g2
    c558, c55c, c560, c564 = cf(0xCC558), cf(0xCC55C), cf(0xCC560), cf(0xCC564)
    if (not (c558 > s['f7D64'])) and (not (c558 > s['f7D5C'])):
        return b7a, fmax(fsub(g2, c560), 0.0)
    if (c55c > s['f7D64']) and (c55c > s['f7D5C']):
        return b7a, fmin(fadd(g2, c564), 0.25)
    return b7a, g2


def sec_E7():
    say('E7 0x03CFDA   [7D6C]: copy of [7D68] unless byte [A56A] == 1 or [ACE6] == 1; then its own step on [7D77] / [7D7A]')
    check(cl(0x063DC8) == A7D58 and cl(0x063DCC) == A7D5C and cl(0x063DD0) == A7D60 and cl(0x063DD4) == A7D64
          and cl(0x063DD8) == A7D6C, 'struct 0x063DC8')
    n = 0
    for i in range(3000):
        s = dict(b7D77=RNG.choice((0, 1, 1, 2)), b7D7A=RNG.choice((0, 98, 99, 100, 200, 255)), bA56A=RNG.choice((0, 0, 1)),
                 bACE6=RNG.choice((0, 0, 1)), b7885=RNG.choice((0, 0, 0, 1)), w7D74=RNG.choice((0, 200, 201, 65535)),
                 f7D64=rf(0.85, 1.15), f7D5C=rf(0.85, 1.15), g=rf(0, 0.25), g2=RNG.choice((0.0, F(0.0001), F(0.1), 0.25)))
        e = run(0x03CFDA, [(A7D77, 'u8', s['b7D77']), (A7D7A, 'u8', s['b7D7A']), (AA56A, 'u8', s['bA56A']),
                           (AACE6, 'u8', s['bACE6']), (A7885, 'u8', s['b7885']), (A7D74, 'u16', s['w7D74']),
                           (A7D64, 'f32', s['f7D64']), (A7D5C, 'f32', s['f7D5C']), (A7D68, 'f32', s['g']),
                           (A7D6C, 'f32', s['g2'])])
        b7a, g2 = m_03CFDA(s)
        check(e.read_u8(A7D7A) == b7a and same(e.read_f32(A7D6C), g2), f'E7 {s}')
        check(wr(e) <= {A7D7A} | span(A7D6C, 4), 'E7 write set')
        n += 1
    say(f'   {n} random cases match')


def sec_E8():
    say('E8 0x027750   byte [6A28] = 1 iff word [6A24] >= 94 (0x0C41EE) and 0x0C428C (0.0) > [7D68]')
    n = 0
    for w in (0, 93, 94, 0x7FFF, 0x8000, 0xFFFF):
        for g in (dn1(0.0), -0.01, 0.0, 0.01, NAN):
            e = run(0x027750, [(A7D68, 'f32', g), (0xFFFF6A24, 'u16', w)])
            want = 1 if (w >= cw(0xC41EE) and cf(0xC428C) > g) else 0
            check(e.read_u8(0xFFFF6A28) == want and wr(e) <= {0xFFFF6A28}, f'E8 {w} {g}')
            n += 1
    check(cw(0xC41EE) == 94 and cf(0xC428C) == 0.0, 'E8 cal')
    say(f'   {n} cases match: with [7D68] >= 0 (its floor) the byte is 0')


C4782, C48D8, C50A4 = cb(0xC4782), cw(0xC48D8), cf(0xC50A4)


def sec_E9():
    say('E9 0x071D14   [97CB] = |[69F0]| > 2^-12;  [97C9] counts such passes;  [97BC] = [97BA] == 1 and')
    say('              ([97CB] == 0 or ([97C9] >= 20 and word [6A22] >= 20 and 0.2 > [7D68]))')
    check((C4782, C48D8) == (20, 20) and cl(0xC50A4) == 0x3E4CCCCC, 'E9 cal: 20, 20, 0.19999999')
    check(cl(0x097B98) == 0xFFFF97BA and cl(0x097B9C) == 0xFFFF97BB and cl(0x097BA0) == 0xFFFF97BC
          and cl(0x097BA4) == 0xFFFF97BD, 'struct 0x097B98')
    n = 0
    for duty in (0.0, EPS12, up1(EPS12), 0.3):
        for c9 in (0, 18, 19, 20, 255):
            for w22 in (0, 19, 20, 0x8000):
                for g in (0.0, dn1(C50A4), C50A4, 0.25, NAN):
                    for ba in (0, 1, 2):
                        duty = F(duty)
                        e = run(0x071D14, [(A69F0, 'f32', duty), (0xFFFF97C9, 'u8', c9), (0xFFFF97CB, 'u8', 9),
                                           (0xFFFF6A22, 'u16', w22), (A7D68, 'f32', g), (0xFFFF97BA, 'u8', ba),
                                           (0xFFFF97BC, 'u8', 9)])
                        nz = outside(duty, 0.0, EPS12)
                        c = sat8(c9) if nz else 0
                        ok = 1 if (ba == 1 and (nz == 0 or (c >= C4782 and w22 >= C48D8 and C50A4 > g))) else 0
                        check(e.read_u8(0xFFFF97CB) == nz and e.read_u8(0xFFFF97C9) == c and e.read_u8(0xFFFF97BC) == ok,
                              f'E9 {duty} {c9} {w22} {g} {ba}')
                        check(wr(e) <= {0xFFFF97C9, 0xFFFF97CB, 0xFFFF97BC}, 'E9 write set')
                        n += 1
    say(f'   {n} cases match')


def sec_E10():
    say('E10 the counters on [97B4] and the report calls')
    for a, v in ((0x097B50, 0xFFFF97B8), (0x097B54, 0xFFFF255C), (0x097B58, 0xFFFF97E0), (0x097B5C, 0xFFFF97E1),
                 (0x097B60, 0xFFFF97DC), (0x097B64, 0xFFFF97DE), (0x097B68, 0xFFFF97B9), (0x097B6C, 0xFFFF255E),
                 (0x097B70, 0xFFFF97E2), (0x097B74, 0xFFFF97E3), (0x097B78, 0xFFFF97DD), (0x097B7C, 0xFFFF97DF),
                 (0x097BA8, 0xFFFF97E5), (0x097BAC, 0xFFFF97E6)):
        check(cl(a) == v, f'struct word {a:06X}')
    cap = []

    def grab(tag):
        return dict(fn=lambda em: cap.append((tag, em.R[4] & 0xFFFFFFFF)))

    stubs = {0x09ED90: grab('ED90'), 0x09EDEC: grab('EDEC')}
    c50a8, c50ac, c50b0 = cf(0xC50A8), cf(0xC50AC), cf(0xC50B0)
    check(c50a8 == 0.0 and abs(c50ac - 1.15) < 1e-6 and abs(c50b0 - 0.85) < 1e-6, 'E10 cal')
    check((cb(0xC4783), cb(0xC4784), cb(0xC4785), cb(0xC4786), cb(0xC4787), cb(0xC4788), cb(0xC4789), cb(0xC478A))
          == (39, 5, 255, 39, 39, 5, 255, 39), 'E10 counts')
    n = 0
    # ---- 0x071F48 (high side) and 0x072108 (low side): event counters
    for fn, thr_a, cnt_a, cnt2_a, ev_a, gate_a, high in ((0x071F48, 0xFFFF97A4, 0xFFFF97DC, 0xFFFF97DE, 0xFFFF97B8, 0xFFFF97BB, True),
                                                       (0x072108, 0xFFFF97A8, 0xFFFF97DD, 0xFFFF97DF, 0xFFFF97B9, 0xFFFF97BC, False)):
        for x in (0.5, 0.7, dn1(F(0.73)), F(0.73), 1.0, dn1(F(1.3)), F(1.3), 1.5, NAN):
            for gate in (0, 1):
                for cc in (0, 1):
                    for c1 in (0, 38, 39, 255):
                        for ev in (0, 4, 255):
                            thr = F(1.3) if high else F(0.73)
                            x = F(x)
                            e = run(fn, [(A97B4, 'f32', x), (0xFFFF97CC, 'u8', cc), (thr_a, 'f32', thr),
                                         (cnt_a, 'u8', c1), (cnt2_a, 'u8', c1), (ev_a, 'u8', ev), (gate_a, 'u8', gate)])
                            if high:
                                hit = gate == 1 and not (fadd(thr, c50a8) > x if cc else thr > x)
                            else:
                                hit = gate == 1 and (fsub(thr, c50a8) > x if cc else thr > x)
                            me, ma, mb = ev, c1, c1
                            act, oth = (cnt2_a, cnt_a) if cc else (cnt_a, cnt2_a)
                            cur = c1
                            if hit:
                                if cur >= 39:
                                    me = sat8(ev)
                                    cur = 0
                                cur = sat8(cur)
                            else:
                                cur = 0
                            check(e.read_u8(act) == cur and e.read_u8(oth) == 0 and e.read_u8(ev_a) == me,
                                  f'E10 {fn:06X} {x} {gate} {cc} {c1} {ev}: {e.read_u8(act)} {e.read_u8(oth)} {e.read_u8(ev_a)}')
                            n += 1
    say(f'   0x071F48 / 0x072108: {n} cases match.  0x071F48 counts passes with [97B4] >= [97A4] ([97BB] == 1);')
    say('   0x072108 counts passes with [97B4] < [97A8] ([97BC] == 1); the 40th consecutive pass, then every 39th, adds 1 to byte [97B8] / [97B9]')
    # ---- 0x07200C / 0x072218: the event count reaches the limit -> 0x09ED90(31 / 32)
    m = 0
    for fn, ev_a, gate_a, flag_a, idx in ((0x07200C, 0xFFFF97B8, 0xFFFF97BB, 0xFFFF97E5, 31),
                                          (0x072218, 0xFFFF97B9, 0xFFFF97BC, 0xFFFF97E6, 32)):
        for v637c in (5.0, dn1(cf(0xD88FC)), cf(0xD88FC), 12.0):
            for ev in (0, 4, 5, 254, 255):
                for gate in (0, 1):
                    cap.clear()
                    e = run(fn, [(0xFFFF637C, 'f32', v637c), (ev_a, 'u8', ev), (gate_a, 'u8', gate), (flag_a, 'u8', 9)],
                            stubs=stubs)
                    lim = 255 if cf(0xD88FC) > v637c else 5
                    want = gate == 1 and ev >= lim
                    check(cap == ([('ED90', idx)] if want else []) and e.read_u8(flag_a) == (1 if want else 0),
                          f'E10 {fn:06X} {v637c} {ev} {gate}: {cap}')
                    m += 1
    say(f'   0x07200C / 0x072218: {m} cases match.  Event count >= 5 (255 while [637C] < 9.6): 0x09ED90(r4 = 31) / 0x09ED90(r4 = 32)')
    # ---- 0x072066 / 0x072272: [97B4] back inside -> 0x09EDEC(31 / 32)
    m = 0
    for fn, gate_a, gate2_a, c_a, c2_a, ev_a, word_a, idx, inside in (
            (0x072066, 0xFFFF97BB, 0xFFFF97BD, 0xFFFF97E0, 0xFFFF97E1, 0xFFFF97B8, 0xFFFF255C, 31, lambda x: c50ac > x),
            (0x072272, 0xFFFF97BC, 0xFFFF97BD, 0xFFFF97E2, 0xFFFF97E3, 0xFFFF97B9, 0xFFFF255E, 32, lambda x: not (c50b0 > x))):
        for x in (0.5, dn1(c50b0), c50b0, 1.0, dn1(c50ac), c50ac, 1.3, NAN):
            for gate in (0, 1):
                for gate2 in (0, 1):
                    for c in (0, 38, 39):
                        cap.clear()
                        x = F(x)
                        e = run(fn, [(A97B4, 'f32', x), (gate_a, 'u8', gate), (gate2_a, 'u8', gate2), (c_a, 'u8', c),
                                     (c2_a, 'u8', c), (ev_a, 'u8', 3), (word_a, 'u16', 0x00FF)], stubs=stubs)
                        calls = []
                        ev, w, ca, cb2 = 3, 0x00FF, c, c
                        if gate == 1 and inside(x):
                            if ca >= 39:
                                ev = 0
                                calls.append(('EDEC', idx))
                            ca = sat8(ca)
                            if gate2 == 1:
                                if cb2 >= 39:
                                    ev = 0
                                    w = 0x01FE
                                    calls.append(('EDEC', idx))
                                cb2 = sat8(cb2)
                            else:
                                cb2 = 0
                        else:
                            ca = cb2 = 0
                        check(cap == calls and e.read_u8(c_a) == ca and e.read_u8(c2_a) == cb2 and e.read_u8(ev_a) == ev
                              and e.read_u16(word_a) == w, f'E10 {fn:06X} {x} {gate} {gate2} {c}: {cap} vs {calls}')
                        m += 1
    say(f'   0x072066 / 0x072272: {m} cases match.  [97B4] < 1.15 (resp. >= 0.85): from the 40th consecutive pass on, 0x09EDEC(r4 = 31) (resp. 32) every pass, event count cleared')
    # ---- 0x09ED90 / 0x09EDEC index the byte table 0x09A770 with r4
    inner = {a: grab(f'{a:06X}') for a in (0x0A1CC0, 0x0A240C, 0x0A4FE4, 0x0A50A0, 0x0A58D6, 0x0A5ABC, 0x0A5AF0, 0x0A5D40)}
    for fn, first in ((0x09ED90, '0A1CC0'), (0x09EDEC, '0A58D6')):
        for idx in (31, 32):
            check(ROM[0x09A770 + idx] == 1, 'enable byte is 1 in this bin')
            cap.clear()
            run(fn, [(0xFFFFB71C, 'u8', 0), (0xFFFF36F4, 'u8', 0)], regs={4: idx}, stubs=inner)
            check(len(cap) == 2 and cap[0] == (first, idx) and cap[1][1] == idx, f'E10 {fn:06X}({idx}): {cap}')
            cap.clear()
            run(fn, [(0xFFFFB71C, 'u8', 1), (0xFFFF36F4, 'u8', 0)], regs={4: idx}, stubs=inner)
            check(cap == [], 'E10 byte [B71C] != 0 blocks the report')
        # an index whose table byte is not 1 does nothing
        z = next(i for i in range(256) if ROM[0x09A770 + i] != 1)
        cap.clear()
        run(fn, [(0xFFFFB71C, 'u8', 0), (0xFFFF36F4, 'u8', 0)], regs={4: z}, stubs=inner)
        check(cap == [], f'E10 {fn:06X}: table byte != 1 blocks')
    say('   0x09ED90 / 0x09EDEC act only when byte 0x09A770[r4] == 1 and byte [B71C] == 0: index 31 -> 0x09A78F, 32 -> 0x09A790')



def sec_E12():
    say('E12 0x0724C8  [97B4] outside [[97A8], [97A4]) for 40 passes (with five side conditions) loads word [97AC] = 703; else it counts down')
    c478b, c48da = cb(0xC478B), cw(0xC48DA)
    check((c478b, c48da) == (39, 703), 'E12 cal')
    check((cf(0xC50B8), cf(0xC50BC), cf(0xCC020), cf(0xC50C0), cf(0xC50C4)) == (-40.0, 200.0, 70.0, 0.0, 0.0), 'E12 cal floats')
    n = 0
    hi, lo = F(1.3), F(0.7)
    cases = []
    for x in (0.5, dn1(lo), lo, 1.0, dn1(hi), hi, 1.5, NAN):
        for ca in (0, 38, 39, 255):
            for w in (0, 1, 500, 0x8000, 0xFFFF):
                cases.append((x, ca, w, 80.0, 40.0, 1, 2000.0, 1.0))
    for ect, iat, d, rpm, load in ((-41.0, 40.0, 1, 2000.0, 1.0), (-40.0, 40.0, 1, 2000.0, 1.0), (200.0, 40.0, 1, 2000.0, 1.0),
                                   (80.0, 70.0, 1, 2000.0, 1.0), (80.0, 40.0, 0, 2000.0, 1.0), (80.0, 40.0, 2, 2000.0, 1.0),
                                   (80.0, 40.0, 1, -1.0, 1.0), (80.0, 40.0, 1, 2000.0, -0.5), (80.0, 40.0, 1, 0.0, 0.0)):
        for ca in (38, 39):
            cases.append((1.5, ca, 10, ect, iat, d, rpm, load))
    for x, ca, w, ect, iat, d, rpm, load in cases:
        x = F(x)
        e = run(0x0724C8, [(A97B4, 'f32', x), (0xFFFF97A4, 'f32', hi), (0xFFFF97A8, 'f32', lo), (0xFFFF97CA, 'u8', ca),
                           (0xFFFF97AC, 'u16', w), (0xFFFF6350, 'f32', ect), (A6364, 'f32', iat), (0xFFFFAE0B, 'u8', d),
                           (0xFFFF6624, 'f32', rpm), (0xFFFF63F8, 'f32', load)])
        outside_w = not ((hi > x) and not (lo > x))
        ok = (outside_w and not (-40.0 > ect) and (200.0 > ect) and (70.0 > iat) and d == 1 and not (0.0 > rpm)
              and not (0.0 > load))
        mca, mw, dec = ca, w, True
        if ok:
            if ca >= c478b:
                mw, dec = c48da, False
            else:
                mca = sat8(ca)
        else:
            mca = 0
        if dec and mw > 0:
            mw -= 1
        check(e.read_u8(0xFFFF97CA) == mca and e.read_u16(0xFFFF97AC) == mw,
              f'E12 {x} {ca} {w} {ect} {iat} {d} {rpm} {load}: {e.read_u8(0xFFFF97CA)} {e.read_u16(0xFFFF97AC)} vs {mca} {mw}')
        check(wr(e) <= {0xFFFF97CA} | span(0xFFFF97AC, 2), 'E12 write set')
        n += 1
    say(f'   {n} cases match.  Side conditions: -40 <= [6350] < 200, [6364] < 70, byte [AE0B] == 1, [6624] >= 0, [63F8] >= 0')


def sec_E13():
    say('E13 0x0268AE whole (every callee from ROM): two of its terms for bit 7 of byte [6A29]')
    base = [(0xFFFF65FC, 'f32', 50.0), (A6898, 'f32', 760.0), (A620C, 'f32', 400.0), (0xFFFF6350, 'f32', 80.0),
            (0xFFFF6354, 'f32', 80.0), (0xFFFF6624, 'f32', 2000.0), (0xFFFF63C4, 'f32', 10.0), (A6364, 'f32', 40.0),
            (0xFFFF64D8, 'f32', 10.0), (0xFFFF97AC, 'u16', 0), (0xFFFF7948, 'u16', 0), (0xFFFF67EA, 'u16', 100),
            (0xFFFF787E, 'u8', 0), (0xFFFF726C, 'u8', 0), (0xFFFF970B, 'u8', 0), (0xFFFF970A, 'u8', 0),
            (A9714, 'u8', 0), (0xFFFF9741, 'u8', 0), (A8F24, 'u8', 0), (A61F4, 'u8', 0), (A6254, 'u8', 0),
            (AA56A, 'u8', 0), (AACE6, 'u8', 0), (0xFFFFA56B, 'u8', 0), (0xFFFFACF0, 'u8', 0), (0xFFFF69E8, 'u8', 1),
            (A6A52, 'u8', 0x80), (0xFFFF6A51, 'u8', 1), (0xFFFF6A40, 'u16', 100), (0xFFFF6A42, 'u16', 100),
            (0xFFFF6A4B, 'u8', 0), (0xFFFF6A4C, 'u8', 1), (0xFFFF6A4D, 'u8', 1), (0xFFFF6A46, 'u8', 0),
            (A6A29, 'u8', 0x00), (0xFFFF6A50, 'u8', 0), (0xFFFF6A4F, 'u8', 0), (A6A18, 'f32', 0.0)]

    def go(over):
        d = {a: (k, v) for a, k, v in base}
        for a, k, v in over:
            d[a] = (k, v)
        e = run(0x0268AE, [(a, k, v) for a, (k, v) in d.items()])
        return e.read_u8(A6A29)

    check(cf(0xC4214) == 55.0, 'E13 cal')
    r = go([])
    check(r == 0x90, f'E13 base {r:02X}')
    say('   all-pass base state: [6A29] = 0x90 (bits 7 and 4 set)')
    rows = [('byte [787E] = 5, [6364] = 40 (< 55.0)', [(0xFFFF787E, 'u8', 5)], 0),
            ('byte [787E] = 5, [6364] = 54.99', [(0xFFFF787E, 'u8', 5), (A6364, 'f32', dn1(55.0))], 0),
            ('byte [787E] = 5, [6364] = 55.0', [(0xFFFF787E, 'u8', 5), (A6364, 'f32', 55.0)], 0x80),
            ('byte [787E] = 0x80, [6364] = 40', [(0xFFFF787E, 'u8', 0x80)], 0),
            ('word [97AC] = 1', [(0xFFFF97AC, 'u16', 1)], 0),
            ('word [97AC] = 703', [(0xFFFF97AC, 'u16', 703)], 0),
            ('word [7948] = 1', [(0xFFFF7948, 'u16', 1)], 0),
            ('[6A29] = 0x90 before, word [97AC] = 1', [(A6A29, 'u8', 0x90), (0xFFFF97AC, 'u16', 1)], 0)]
    for label, over, want in rows:
        r = go(over)
        check((r & 0x80) == want, f'E13 {label}: {r:02X}')
        say(f'   {label:42s} -> bit 7 of [6A29] = {1 if r & 0x80 else 0}')


def m_03D0B8(b7448, v7324, v7338, afl, v7ae4, l1, l2, l3):
    k1, k2, k3 = cf(0xCC53C), cf(0xCC540), cf(0xCC544)
    eps = cf(0x03D2B4)
    if s8(b7448) != 1:
        return 1.0, 1.0, 1.0, 1.0
    if 4.0 > v7338:
        x = 2.0
    else:
        x = clamp(fsub(fdiv(v7324, v7338), fadd(afl, v7ae4)), 0.0, 2.0)
    return x, lag(x, l1, k1, eps), lag(x, l2, k2, eps), lag(x, l3, k3, eps)


def sec_E11():
    say('E11 0x03D0B8 (context)   [7D58] = clamp([7324] / [7338] - ([7878] + [7AE4]), 0, 2); lags [7D5C] k 0.125, [7D60] / [7D64] k 1/64')
    n = 0
    for i in range(1500):
        b = RNG.choice((1, 1, 1, 0))
        v7324, v7338 = rf(300, 20000), RNG.choice((rf(300, 20000), 3.0, 4.0))
        afl, ae4 = rf(-0.25, 0.25), RNG.choice((0.0, rf(-0.1, 0.1)))
        l1, l2, l3 = rf(0.8, 1.2), rf(0.8, 1.2), rf(0.8, 1.2)
        e = run(0x03D0B8, [(A7448, 'u8', b), (0xFFFF7324, 'f32', v7324), (0xFFFF7338, 'f32', v7338),
                           (A7878, 'f32', afl), (0xFFFF7AE4, 'f32', ae4), (A7D58, 'f32', 0.0), (A7D5C, 'f32', l1),
                           (A7D60, 'f32', l2), (A7D64, 'f32', l3)])
        m = m_03D0B8(b, v7324, v7338, afl, ae4, l1, l2, l3)
        got = tuple(e.read_f32(a) for a in (A7D58, A7D5C, A7D60, A7D64))
        check(all(same(x, y) for x, y in zip(got, m)), f'E11 {got} vs {m}')
        n += 1
    say(f'   {n} random cases match.  With [7324] = C * X and [7338] = [7348] * X (same X), C = (AFC + AFL + [7AE4]) * [7348]:')
    for afc, afl in ((1.0, 0.0), (0.9, 0.05), (1.1, -0.05), (0.8, 0.25)):
        x = m_03D0B8(1, fmul(F(afc + afl), 5000.0), 5000.0, F(afl), 0.0, 1.0, 1.0, 1.0)[0]
        say(f'      AFC {afc:.2f}, AFL {afl:+.2f}  ->  [7D58] = {x:.5f}')
        check(abs(x - afc) < 1e-5, 'E11 ratio equals AFC when the two pulses share every other factor')


# ================================================================== F  sequences
def sec_F():
    say('F1 [7D68] learning run through 0x03CD4A whole (gates passing, [7D78] from 0, [7D74] = 0xFFFF as 0x03CD00 leaves it)')
    check(cw(0x03CD02) == 0xE2FF and cl(0x03CE84) == A7D74 and cw(0x03CD06) == 0x2521, '0x03CD00 writes word [7D74] = 0xFFFF')
    check(abs(cf(0xCC56C) - 0.000488) < 1e-9 and abs(cf(0xCC568) - 0.0002441) < 1e-9 and cw(0xCBC42) == 88, 'F1 cal')
    s = d_base()
    s.update(b7D78=0, w7D74=0xFFFF, g=0.0, w31DC=0x00FF, rec=0.0)
    first = None
    for i in range(1, 700):
        o = m_03CD4A(s)
        if i in (1, 2, 99, 100, 101, 150, 300, 612, 613, 699):
            e = run_03CD4A(s)
            check(same(e.read_f32(A7D68), o['g']) and e.read_u8(A7D78) == o['b7D78'] and e.read_u16(A7D74) == o['w7D74'],
                  f'F1 pass {i}')
        if first is None and o['b7D7B'] == 1:
            first = i
        s.update(b7D76=o['b7D76'], b7D77=o['b7D77'], w7D74=o['w7D74'], b7D78=o['b7D78'], g=o['g'], b7D7B=o['b7D7B'],
                 rec=o['rec'], w31DC=o['w31DC'], b7D79=o['b7D79'], b7D7C=o['b7D7C'])
        if i in (99, 100, 101, 150, 300, 611, 612, 613):
            say(f'   pass {i:3d}: [7D78] = {s["b7D78"]:3d}  [7D68] = {s["g"]:.7f}')
    check(first == 100, f'F1 first step on pass {first}')
    check(s['g'] == 0.25, 'F1 ceiling 0.25')
    say('   first step on the 100th consecutive pass with [7D76] == 1; +0.000488 per pass after; 0.25 reached 512 steps later')
    s['f7D5C'], s['f7D64'] = F(1.1), F(1.1)
    for i in range(1, 1100):
        o = m_03CD4A(s)
        if i in (1, 2, 500, 1024, 1025, 1026):
            e = run_03CD4A(s)
            check(same(e.read_f32(A7D68), o['g']), f'F1 down pass {i}')
        s.update(b7D76=o['b7D76'], w7D74=o['w7D74'], b7D78=o['b7D78'], g=o['g'], b7D7B=o['b7D7B'], rec=o['rec'],
                 w31DC=o['w31DC'], b7D79=o['b7D79'], b7D7C=o['b7D7C'])
        if i in (1, 500, 1024, 1025, 1026):
            say(f'   lags 1.1, pass {i:4d}: [7D68] = {s["g"]:.7f}')
    check(s['g'] == 0.0, 'F1 floor 0')
    say('   -0.000244 per pass with both lags >= 1.05; floor 0.0 (it cannot go negative: max(.., 0))')
    # the [7D74] reset blocks 201 passes
    s = d_base()
    s.update(b7C68=0, b7D79=1, b6254=1, w7D74=5000, g=F(0.1))
    blocked = 0
    again = None
    for i in range(1, 260):
        o = m_03CD4A(s)
        if i in (1, 2, 200, 201, 202):
            e = run_03CD4A(s)
            check(same(e.read_f32(A7D68), o['g']) and e.read_u16(A7D74) == o['w7D74'], f'F1 reset pass {i}')
        if o['b7D7B'] == 0:
            blocked += 1
        elif again is None:
            again = i
            say(f'   after a [7D74] reset (pass 1): first step again on pass {i} ([7D74] = {o["w7D74"]})')
        s.update(b7D76=o['b7D76'], w7D74=o['w7D74'], b7D78=o['b7D78'], g=o['g'], b7D7B=o['b7D7B'], b7D79=o['b7D79'])
    check(blocked == 201 and again == 202, f'F1 blocked {blocked} {again}')
    # [7D70] selection 0x03D21A
    for w, want in ((0, 0xCC56C), (87, 0xCC56C), (88, 0xCC568), (0x8000, 0xCC568)):
        e = run(0x03D21A, [(0xFFFF6A22, 'u16', w)])
        check(same(e.read_f32(A7D70), cf(want)) and wr(e) <= span(A7D70, 4), f'F1 0x03D21A {w}')
    say('   up-step [7D70] (0x03D21A): 0.000488 while word [6A22] < 88, 0.0002441 from 88')

    say('F2 [6A04] against [7D68] and AFL at [620C] = 416 ([6A30] = 0.349609), and the product it holds')
    say('   [7D68]    AFL -0.25   AFL 0.00    AFL +0.25      100 * [7D68] * [6A04] (AFL 0)   (1 + AFL) * [6A30]')
    t30 = T1(0x0AB140, 416.0)
    for g in (0.0, 0.01, 0.02, 0.027, 0.028, 0.03, 0.05, 0.1, 0.2, 0.25):
        row = []
        for afl in (-0.25, 0.0, 0.25):
            q = m_026FA8(416.0, 40.0, F(g), F(afl), 0x20, 0)[5]
            row.append(q)
            if q < 0.125 and g > 0:
                prod = 100.0 * F(g) * q
                check(abs(prod - (1 + afl) * t30) < 1e-5 * max(1.0, prod), f'F2 product {g} {afl}')
        say(f'   {g:<8g}  {row[0]:.6f}    {row[1]:.6f}    {row[2]:.6f}       {100.0 * F(g) * row[1]:.6f}                      {t30:.6f}')
    say('   so while [6A04] is below its 0.125 ceiling, 100 * [7D68] * [6A04] = (1 + AFL) * [6A30]: AFL scales the limit by (1 + AFL)')
    say('   at [620C] <= 192 [6A30] = 0, so [6A04] = 0 for any [7D68] above 2^-18')
    check(m_026FA8(192.0, 40.0, F(0.01), 0.25, 0x20, 0)[5] == 0.0, 'F2 zero at 192')

    say('F3 [7A44] over the reachable box: [7D68] in [0, 0.25] (0x03D23A floor / ceiling), [7A48] in [0, 0.125] (0x03726A clamp)')
    lo, hi = INF, -INF
    for i in range(41):
        for j in range(41):
            v = m_0371E6(F(0.25 * i / 40), F(0.2), 0, 0, 0, 0, 1, 80.0, F(0.125 * j / 40))
            lo, hi = min(lo, v), max(hi, v)
    check(lo == 0.0 and hi == 3.125, f'F3 {lo} {hi}')
    check(cf(0xCC030) == -2.0 and cf(0xCC034) == -1.0, 'F3 the [78AA] thresholds of afl_learning_trace.txt')
    say(f'   [7A44] spans {lo:g} .. {hi:g}: never <= -2.0, always > -1.0.  The [78AA] byte of the A/F-learning gate')
    say('   (afl_learning_trace.txt: 1 when [7A44] <= -2.0, 0 when > -1.0) is therefore 0 after its first pass')
    # 0x03726A's clamp of [7A4C] / [7A48]: bytes
    check(cl(0x0373F4) == 0x3E000000 and cw(0x037306) == 0x420B and cl(0x0373F0) == 0x000BE56C, 'F3 0x03726A clamp 0..0.125')


# ================================================================== G..S  added by the settling decode (2026-11-28)
EPS11G = 2.0 ** -11


def sec_G():
    """Review item R2: [7D68] -> [6A04] -> [69FC] -> the |[69FC]| <= 2^-11 term of the A/F-learning gate [7884]."""
    say('G  [7D68] -> [6A04] (0x02782C) -> [69FC] (0x027132) -> the |[69FC]| <= 2^-11 term of gate byte [7884] (0x034778)')
    say('   0x026FA8 then 0x027132 each pass (period [6A26] = 2, ratio lags 1.0 = +0.001938 per period, [6A08] = 0.0700073,')
    say('   bit 7 of [6A29] set, [69FC] starts at 0.05), 30 passes; then 0x034778 from ROM with every other term passing')
    say('   [620C]   [7D68]   AFL     [6A04]      [69FC]      |[69FC]| <= 2^-11   byte [7884]')
    cap08 = T1(0x0AB258, 760.0)
    res = {}
    for p, g, afl in [(p, g, 0.0) for p in (150.0, 192.0, 194.0, 196.0, 197.0, 200.0, 224.0, 320.0, 416.0)
                      for g in (0.0, 0.01, 0.05, 0.25)] + [(198.0, 0.25, -0.25), (196.0, 0.25, 0.25)]:
        g, afl = F(g), F(afl)
        e = new_emu()
        ram = [(A620C, 'f32', p), (A6364, 'f32', 40.0), (A7D68, 'f32', g), (A7878, 'f32', afl), (A6A52, 'u8', 0),
               (A6A53, 'u8', 0), (A6A48, 'u8', 0), (A6A26, 'u8', 2), (A6A29, 'u8', 0x80), (A69FC, 'f32', F(0.05)),
               (A7D5C, 'f32', 1.0), (A7D60, 'f32', 1.0), (A6A08, 'f32', cap08)]
        b52, b53, cnt, v = 0, 0, 0, F(0.05)
        for i in range(30):
            e = run(0x026FA8, ram if i == 0 else [], e=e)
            e = run(0x027132, [], e=e)
            t30, t34, b52, b53, v00, q = m_026FA8(p, 40.0, g, afl, b52, b53)
            cnt, v = m_027132(cnt, 2, 0x80, v, 1.0, 1.0, g, q, cap08)
            check(same(e.read_f32(A6A04), q) and same(e.read_f32(A69FC), v) and e.read_u8(A6A48) == cnt,
                  f'G {p} {g} pass {i}: {e.read_f32(A6A04)} {e.read_f32(A69FC)} vs {q} {v}')
        term = abs(v) <= EPS11G
        # the gate itself, from ROM: [7894] is the copy of [69FC] made at 034556-03455C (afl_learning_trace.txt)
        e2 = run(0x034778, [(0xFFFF7888, 'f32', 85.0), (0xFFFF7890, 'f32', 0.0), (0xFFFF7894, 'f32', v),
                            (0xFFFF7898, 'u16', 100), (0xFFFF78A5, 'u8', 1), (0xFFFF78A1, 'u8', 1), (0xFFFF789C, 'u8', 200),
                            (0xFFFF7AB4, 'f32', 0.0), (0xFFFF9709, 'u8', 0), (A7A44, 'f32', 0.0), (0xFFFF78AA, 'u8', 0),
                            (0xFFFF7883, 'u8', 1)])
        b84 = e2.read_u8(0xFFFF7884)
        check(b84 == (1 if term else 0) and e2.read_u8(0xFFFF78AA) == 0, f'G gate {p} {g}: {b84}')
        res[(p, g, afl)] = (q, v, term)
        say(f'   {p:6.1f}   {g:<6g}  {afl:+.2f}   {q:.6f}    {v:.6f}    {"TRUE " if term else "false"}               {b84}')
    for p in (150.0, 192.0):
        check(res[(p, 0.0, 0.0)][2] is False, 'G [7D68] = 0: [6A04] = 0.125, [69FC] climbs to [6A08], term false')
        for g in (0.01, 0.05, 0.25):
            check(res[(p, F(g), 0.0)][0] == 0.0 and res[(p, F(g), 0.0)][1] == 0.0 and res[(p, F(g), 0.0)][2] is True,
                  'G [620C] <= 192 with [7D68] > 2^-18: [6A04] = 0 forces [69FC] = 0, term TRUE')
    check(res[(196.0, 0.25, 0.0)][2] is True and res[(197.0, 0.25, 0.0)][2] is False and res[(196.0, F(0.05), 0.0)][2] is False,
          'G above 192 the cap is under 2^-11 only for a large [7D68] close to 192')
    check(res[(198.0, 0.25, F(-0.25))][2] is True and res[(196.0, 0.25, 0.25)][2] is False, 'G AFL moves the edge')
    # where the cap (1 + AFL) * [6A30] / (100 * [7D68]) crosses 2^-11, AFL = 0, [7D68] = 0.25 (model, bisection on [620C])
    lo, hi = 192.0, 224.0
    for _ in range(40):
        mid = F((lo + hi) / 2)
        if m_026FA8(mid, 40.0, 0.25, 0.0, 0, 0)[5] <= EPS11G:
            lo = mid
        else:
            hi = mid
    check(196.5 < lo < 197.0, f'G edge {lo}')
    say(f'   at [7D68] = 0.25 and AFL = 0 the cap [6A04] is <= 2^-11 up to [620C] = {lo:.2f}; at [620C] <= 192 it is 0 for any [7D68] > 2^-18')
    say('   so [7D68] != 0 FORCES the gate term true at low [620C], which [7D68] = 0 ([6A04] = 0.125) does not')


def sec_H():
    """Bit 6 of byte [6A29]: cleared on every pass of 0x0267D8, no setter."""
    say('H  bit 6 of byte [6A29]: 0x026E06 clears it on every pass of 0x0267D8')
    for v in range(256):
        e = run(0x026E06, [(A6A29, 'u8', v)])
        check(e.read_u8(A6A29) == (v & 0xBF) and wr(e) <= {A6A29}, f'H 0x026E06 {v:02X}')
    check(cw(0x026E0A) == 0xC9BF and cw(0x026E0E) == 0x2600 and cl(0x026EF8) == A6A29, 'H 0x026E06 bytes')
    # the unconditional call, between 0x026CF4 and 0x026E10, before 0x027132 (026810) and 0x0272E2 (026814)
    check(cw(0x0267F4) == 0xB307 and 0x0267F4 + 4 + 2 * 0x307 == 0x026E06, 'H bsr 0x026E06 at 0267F4')
    check(not any((cw(a) >> 8) in (0x89, 0x8B, 0x8D, 0x8F, 0xA0) for a in range(0x0267DC, 0x026818, 2)),
          'H no branch in the call run 0267DC-026816 of 0x0267D8')
    # every writer of the byte (section S asserts this is the complete resolved set): none can set bit 6
    ops = {0x026B22: 0xCDEF, 0x026C86: 0xCF80, 0x026C8A: 0xCF10, 0x026C8E: 0xCD7F, 0x026DE8: 0xCF20, 0x026DEC: 0xCDDF}
    for a, w in ops.items():
        check(cw(a) == w, f'H writer {a:06X}')
        if (w >> 8) == 0xCF:
            check((w & 0x40) == 0, f'H or.b at {a:06X} does not carry bit 6')
    say('   256 byte values: [6A29] &= 0xBF.  Called unconditionally at 0267F4.  The six other stores are and.b / or.b with')
    say('   0xEF, 0x80, 0x10, 0x7F, 0x20, 0xDF: no instruction found sets 0x40.  RAM 0xFFFF4000.. is zeroed at reset, so')
    say('   the getter 0x0278DE (bit 6) returns 0 on every call found; byte [7A5C] (its copy, 03719E) is 0')
    e = run(0x0278DE, [(A6A29, 'u8', 0xBF)])
    check(e.R[0] & 0xFF == 0, 'H getter')


def sec_J():
    """0x09ED90 / 0x09EDEC: which one sets and which one clears."""
    say('J  0x09ED90 -> 0x0A1CC0 SETS, 0x09EDEC -> 0x0A58D6 CLEARS the index bit in the kept pair array 0xFFFF3836')
    REC = 0x09A834

    def rec(i):
        a = REC + 20 * i
        return ROM[a + 2], ROM[a + 3], cw(a + 4)

    want_code = {24: 0x0458, 25: 0x0459, 31: 0x0171, 32: 0x0172, 157: 0x0441}
    for i, code in want_code.items():
        slot, mask, c = rec(i)
        check(c == code and mask and (mask & (mask - 1)) == 0, f'J record {i}')
        say(f'   record 0x09A834 + 20 * {i:3d}: slot {slot:2d}  mask 0x{mask:02X}  word at +4 = 0x{c:04X}   enable byte 0x{0x09A770 + i:06X} = {ROM[0x09A770 + i]}')
    check(cl(0x0A1FA4) == 0xFFFF3836 and cl(0x0A1F9C) == 0xFFFFADAC and cl(0x0A1FA0) == REC, 'J pools of 0x0A1CC0')
    check(cl(0x0A5AE4) == 0xFFFF3836 and cl(0x0A5AE0) == 0xFFFFADAC and cl(0x0A5AD4) == REC, 'J pools of 0x0A58D6')
    check(cw(0x0A1D1E) == 0x262B and cw(0x0A1D30) == 0x0A65, 'J 0A1D1E or r2,r6 / 0A1D30 mov.w r6,@(r0,r10)')
    check(cw(0x0A593C) == 0x2129 and cw(0x0A594E) == 0x0A65, 'J 0A593C and r2,r1 / 0A594E mov.w r6,@(r0,r10)')
    pair = lambda v: ((v & 0xFF) << 8) | (~v & 0xFF)   # noqa: E731

    def prep(e, slot, w0, v0):
        for s_ in range(0, 100):
            e.ram_u16(0xFFFF3836 + 2 * s_, 0x00FF)
            e.ram_u8(0xFFFFADAC + s_, 0x00)
        for a in list(range(0xFFFF9FE0, 0xFFFF9FF0)) + list(range(0xFFFFAD50, 0xFFFFADAC)):
            e.ram_u8(a, 0)
        e.ram_u16(0xFFFF3836 + 2 * slot, w0)
        e.ram_u8(0xFFFFADAC + slot, v0)
        e.writes = {}
        e.uninit_reads = set()

    n = 0
    for idx in (31, 32, 157):
        slot, mask, _ = rec(idx)
        for fn, op in ((0x0A1CC0, 'set'), (0x0A58D6, 'clr')):
            for hi0 in (0x00, 0xFF, 0x15, mask, 0xFF ^ mask):
                for v0 in (0xFF, 0x00, mask):
                    e = new_emu()
                    prep(e, slot, pair(hi0), v0)
                    e.call(fn, regs={4: idx})
                    hi1 = (hi0 | mask) if op == 'set' else (hi0 & ~mask & 0xFF)
                    check(e.read_u16(0xFFFF3836 + 2 * slot) == pair(hi1), f'J {fn:06X} idx {idx} {hi0:02X}')
                    check(e.read_u8(0xFFFFADAC + slot) == (v0 & ~mask & 0xFF), f'J {fn:06X} idx {idx} [ADAC]')
                    other = {a for a in wr(e) if 0xFFFF3836 <= a < 0xFFFF3900} - span(0xFFFF3836 + 2 * slot, 2)
                    check(not other, f'J {fn:06X} idx {idx}: other pair words written {sorted(hex(x) for x in other)}')
                    n += 1
        e = new_emu()
        prep(e, slot, 0x00FF, 0xFF)
        e.call(0x0A1CC0, regs={4: idx})
        w1 = e.read_u16(0xFFFF3836 + 2 * slot)
        e = new_emu()
        prep(e, slot, 0xFF00, 0xFF)
        e.call(0x0A58D6, regs={4: idx})
        w2 = e.read_u16(0xFFFF3836 + 2 * slot)
        say(f'   index {idx:3d}: 0x0A1CC0 word [0xFFFF3836 + {2 * slot}] 0x00FF -> 0x{w1:04X};  0x0A58D6 0xFF00 -> 0x{w2:04X};  both clear 0x{mask:02X} in byte [0xFFFFADAC + {slot}]')
    say(f'   {n} cases: 0x0A1CC0 ORs the mask into the high byte of the value:~value word, 0x0A58D6 ANDs it out')
    # the wrappers: the byte [36F4] dispatch
    cap = []

    def grab(tag):
        return dict(fn=lambda em: cap.append((tag, em.R[4] & 0xFF)))

    inner = {a: grab(f'{a:06X}') for a in (0x0A1CC0, 0x0A240C, 0x0A4FE4, 0x0A50A0, 0x0A58D6, 0x0A5ABC, 0x0A5AF0, 0x0A5D40)}
    for fn, by36 in ((0x09ED90, {0x00: ['0A1CC0', '0A240C'], 0xFF: ['0A4FE4'], 0xA5: ['0A50A0']}),
                     (0x09EDEC, {0x00: ['0A58D6', '0A5ABC'], 0xFF: ['0A5AF0'], 0xA5: ['0A5D40']})):
        for b36 in (0x00, 0xFF, 0xA5, 0x01, 0x5A, 0x80, 0xFE):
            cap.clear()
            run(fn, [(0xFFFFB71C, 'u8', 0), (0xFFFF36F4, 'u8', b36)], regs={4: 31}, stubs=inner)
            check([t for t, _ in cap] == by36.get(b36, []) and all(i == 31 for _, i in cap), f'J {fn:06X} [36F4] = {b36:02X}: {cap}')
    say('   byte [36F4]: 0x00 -> 0x0A1CC0 then 0x0A240C (resp. 0x0A58D6 then 0x0A5ABC); 0xFF -> 0x0A4FE4 (0x0A5AF0);')
    say('   0xA5 -> 0x0A50A0 (0x0A5D40); any other value: nothing is called')


def m_026FFC(x63fc, v63c4, old):
    k = T1(0x0AB190, x63fc)
    return k, lag(v63c4, old, k, cf(0x027240))


def m_037492(x, c51, c52, v54, v60):
    c51 = sat8(c51) if cf(0xCC298) > x else 0
    c52 = 0 if cf(0xCC29C) > x else sat8(c52)
    if v54 > v60:
        k = cf(0xCC2AC) if c52 > cb(0xCBBF7) else cf(0xCC2A8)
    else:
        k = cf(0xCC2A4) if c51 > cb(0xCBBF6) else cf(0xCC2A0)
    return c51, c52, k


def m_03735A(v60, v54, k58):
    return lag(v60, v54, k58, cf(0x0373E8))


def m_03726A(x, c50, v64, v60, v48, v54, v4c, v68, v63c4):
    """Returns (c50, [7A54], [7A4C], [7A48], [7A70] or None)."""
    if (v64 > 0.0) or not (v60 > 0.0) or (v48 > 0.0):
        c50 = sat8(c50)
    else:
        c50 = 0
    if not (c50 >= cb(0xCBBF5)):
        return c50, 0.0, 0.0, 0.0, None
    if (C4200 > v68) or not (v54 > 0.0):
        return c50, 0.0, 0.0, 0.0, None
    if cf(0x0373E8) > v63c4:
        v4c = cf(0x0373F4)
    else:
        v4c = clamp(sdiv(v54, v63c4), 0.0, cf(0x0373F4))
    k = T1(0x0AD104, x)
    return c50, v54, v4c, lag(v4c, v48, k, cf(0x037404)), k


def sec_K():
    """The [63FC] inputs: 0x026FFC ([69F8]) and the callees of 0x037186 that make [7A48]."""
    say('K  the [63FC] inputs of the block: 0x026FFC ([6A38], [69F8]); 0x037492 ([7A58]); 0x03735A ([7A54]); 0x03726A ([7A48])')
    c298, c29c = cf(0xCC298), cf(0xCC29C)
    xs = [-1.0, -0.1, -0.06, dn1(c29c), c29c, up1(c29c), -0.01, 0.0, 0.01, dn1(c298), c298, up1(c298), 0.3, NAN]
    for d in (0x0AB190, 0x0AD104):
        check(all(T1(d, F(x)) == 1.0 for x in xs if x == x), f'K table {d:06X} is 1.0 over its whole axis')
    check((cl(0xCC298), cl(0xCC29C), cf(0xCC2A0), cf(0xCC2A4), cf(0xCC2A8), cf(0xCC2AC)) ==
          (0x3D4CCCCC, 0xBD4CCCCC, 0.25, 0.25, 0.5, 0.25) and (cb(0xCBBF5), cb(0xCBBF6), cb(0xCBBF7)) == (23, 16, 16),
          'K cal: 0.04999999, -0.04999999, 0.25, 0.25, 0.5, 0.25; 23, 16, 16')
    n = 0
    A63C4, A63FC, A6A38 = 0xFFFF63C4, 0xFFFF63FC, 0xFFFF6A38
    for x in xs:
        for v in (0.0, 0.004, 3.0, 25.0, 150.0):
            for old in (0.0, 3.0, 24.9, 400.0, NAN):
                x, v, old = F(x), F(v), F(old)
                e = run(0x026FFC, [(A63FC, 'f32', x), (A63C4, 'f32', v), (A69F8, 'f32', old), (A6A38, 'f32', 7.0)])
                k, r = m_026FFC(x, v, old)
                check(same(e.read_f32(A6A38), k) and same(e.read_f32(A69F8), r), f'K 026FFC {x} {v} {old}')
                check(wr(e) <= span(A6A38, 4) | span(A69F8, 4), 'K 026FFC write set')
                if x == x and v == v:
                    check(same(r, v), 'K with k = 1.0 the lag returns its target: [69F8] = [63C4]')
                n += 1
    say(f'   0x026FFC: {n} cases match.  [6A38] = T(0x0AB190, [63FC]) = 1.0 for every [63FC], so [69F8] = lag([63C4], [69F8], 1.0) = [63C4]')
    n = 0
    A7A51, A7A52, A7A54, A7A58, A7A60, A7A64, A7A50, A7A4C, A7A70 = (0xFFFF7A51, 0xFFFF7A52, 0xFFFF7A54, 0xFFFF7A58,
                                                                     0xFFFF7A60, 0xFFFF7A64, 0xFFFF7A50, 0xFFFF7A4C,
                                                                     0xFFFF7A70)
    for x in xs:
        for c51 in (0, 15, 16, 17, 255):
            for c52 in (0, 15, 16, 17, 255):
                for v54, v60 in ((0.0, 0.0), (0.2, 0.3), (0.3, 0.2), (NAN, 0.2)):
                    x, v54, v60 = F(x), F(v54), F(v60)
                    e = run(0x037492, [(A63FC, 'f32', x), (A7A51, 'u8', c51), (A7A52, 'u8', c52), (A7A54, 'f32', v54),
                                       (A7A60, 'f32', v60), (A7A58, 'f32', 9.0)])
                    m51, m52, k = m_037492(x, c51, c52, v54, v60)
                    check(e.read_u8(A7A51) == m51 and e.read_u8(A7A52) == m52 and same(e.read_f32(A7A58), k),
                          f'K 037492 {x} {c51} {c52} {v54} {v60}')
                    check(wr(e) <= {A7A51, A7A52} | span(A7A58, 4), 'K 037492 write set')
                    n += 1
    say(f'   0x037492: {n} cases match.  byte [7A51] counts passes with [63FC] < 0.05, byte [7A52] passes with [63FC] >= -0.05;')
    say('   [7A58] = 0.5 only while [7A54] > [7A60] with [7A52] <= 16; 0.25 on the three other arms')
    n = 0
    for v60 in (0.0, 0.05, 0.3, 0.8):
        for v54 in (0.0, 0.05, 0.3, 0.8, NAN):
            for k in (0.25, 0.5):
                v60, v54 = F(v60), F(v54)
                e = run(0x03735A, [(A7A60, 'f32', v60), (A7A54, 'f32', v54), (A7A58, 'f32', k)])
                check(same(e.read_f32(A7A54), m_03735A(v60, v54, k)) and wr(e) <= span(A7A54, 4), f'K 03735A {v60} {v54} {k}')
                n += 1
    say(f'   0x03735A: {n} cases match.  [7A54] = lag(target [7A60] = [69F4], [7A54], k = [7A58], eps 0.00458)')
    n = 0
    lo48, hi48 = INF, -INF
    cases = []
    for c50 in (0, 21, 22, 23, 255):
        for v64, v60, v48 in ((0.0, 0.0, 0.0), (0.0, 0.3, 0.0), (0.2, 0.3, 0.0), (0.0, 0.3, 0.02), (0.0, -0.1, 0.0)):
            for v54 in (0.0, 0.3, NAN):
                for v68 in (80.0, dn1(-40.0), -40.0):
                    for v63c4 in (0.0, 0.004, 2.0, 10.0, 200.0):
                        cases.append((0.0, c50, v64, v60, v48, v54, 0.01, v68, v63c4))
    cases += [(RNG.choice(xs), RNG.choice((0, 22, 23, 100)), rf(0, 0.5), rf(0, 0.5), rf(0, 0.125), rf(0, 0.82), rf(0, 0.125),
               RNG.choice((80.0, -41.0)), rf(0.5, 150)) for _ in range(1500)]
    for x, c50, v64, v60, v48, v54, v4c, v68, v63c4 in cases:
        x, v64, v60, v48, v54, v4c, v63c4 = F(x), F(v64), F(v60), F(v48), F(v54), F(v4c), F(v63c4)
        e = run(0x03726A, [(A63FC, 'f32', x), (A7A50, 'u8', c50), (A7A64, 'f32', v64), (A7A60, 'f32', v60),
                           (A7A48, 'f32', v48), (A7A54, 'f32', v54), (A7A4C, 'f32', v4c), (A7A68, 'f32', v68),
                           (A63C4, 'f32', v63c4), (A7A70, 'f32', 9.0)])
        m50, m54, m4c, m48, k = m_03726A(x, c50, v64, v60, v48, v54, v4c, v68, v63c4)
        check(e.read_u8(A7A50) == m50 and same(e.read_f32(A7A54), m54) and same(e.read_f32(A7A4C), m4c)
              and same(e.read_f32(A7A48), m48), f'K 03726A {x} {c50} {v64} {v60} {v48} {v54} {v68} {v63c4}: '
              f'{e.read_u8(A7A50)} {e.read_f32(A7A54)} {e.read_f32(A7A4C)} {e.read_f32(A7A48)} vs {m50} {m54} {m4c} {m48}')
        check(same(e.read_f32(A7A70), k if k is not None else 9.0), 'K 03726A [7A70]')
        check(wr(e) <= {A7A50} | span(A7A54, 4) | span(A7A4C, 4) | span(A7A48, 4) | span(A7A70, 4), 'K 03726A write set')
        if m48 == m48:
            lo48, hi48 = min(lo48, m48), max(hi48, m48)
        if k is not None and k == 1.0 and m4c == m4c:
            check(same(m48, m4c), 'K with k = 1.0: [7A48] = [7A4C]')
        n += 1
    check(lo48 >= 0.0 and hi48 <= 0.125, f'K [7A48] range {lo48} {hi48}')
    say(f'   0x03726A: {n} cases match.  [7A48] = [7A4C] = clamp([7A54] / [63C4], 0, 0.125) (0.125 when [63C4] < 0.00458), since')
    say('   T(0x0AD104, [63FC]) = 1.0; all three are 0 until byte [7A50] >= 23, while [7A68] < -40.0, or while !([7A54] > 0)')
    say(f'   written [7A48] spans {lo48:g} .. {hi48:g}')


def m_033D1C(r6, x7a44, b984d, old77e4):
    """0x033D1C(r4 = 0x063A48, r5 = 0x063A2C, r6).  Returns ([77E8], [77EC], [77F0], [77E0], [77E4])."""
    if r6 & 0xFF:
        x, sel = 0.0, 0
    else:
        x, sel = x7a44, b984d
    if sel == 0:
        thr, gain, cap = cf(0xCBFB8), cf(0xCBFC0), cf(0xCBFC8)
    else:
        thr, gain, cap = cf(0xCBFBC), T1(0x0ACE6C, x), cf(0xCBFCC)
    v = 0.0 if thr > x else fmul(x, gain)
    return thr, gain, cap, v, fmin(lag(v, old77e4, cf(0xCBFC4), cf(0x033ED4)), cap)


def sec_L():
    """A second reader of [7A44]: 0x033D1C -> [77E0] -> [77E4], an addend of the closed-loop target sum of 0x033460."""
    say('L  0x033D1C(r4 = 0x063A48, r5 = 0x063A2C, r6 = 0): [77E0] and [77E4] from [7A44]')
    check(cl(0x063A48) == 0xFFFF77E0 and cl(0x063A2C + 12) == 0xFFFF77E4, 'L structs: @(0, 0x063A48) = 77E0, @(12, 0x063A2C) = 77E4')
    check(cl(0x033424) == 0x00063A2C and cl(0x033428) == 0x00063A48 and cw(0x03333A) == 0xEE00 and cw(0x03333E) == 0x66E3
          and cw(0x03333C) == 0xB4EE and 0x03333C + 4 + 2 * 0x4EE == 0x033D1C, 'L the call 03333C: r6 = r14 = 0')
    check((cl(0xCBFB8), cl(0xCBFBC), cl(0xCBFC0), cl(0xCBFC4), cl(0xCBFC8), cl(0xCBFCC)) ==
          (0x3D4CCCCC, 0x3D4CCCCC, 0x3CCCCCCC, 0x3E000000, 0x3C75C28F, 0x3C75C28F) and cf(0x033ED4) == 2.0 ** -13,
          'L cal: 0.04999999, 0.04999999, 0.02499999, 0.125, 0.015, 0.015; eps 2^-13')
    check(all(same(T1(0x0ACE6C, F(x)), T1(0x0ACE6C, 0.0)) for x in (0.0, 0.01, 0.1, 0.3, 3.2)), 'L table 0x0ACE6C flat')
    A77E0, A77E4, A77E8, A77EC, A77F0, A984D = 0xFFFF77E0, 0xFFFF77E4, 0xFFFF77E8, 0xFFFF77EC, 0xFFFF77F0, 0xFFFF984D
    n = 0
    hi = -INF
    thr = cf(0xCBFB8)
    xs = [0.0, 0.01, dn1(thr), thr, up1(thr), 0.1, 0.3, 0.5, 1.0, 3.125, -0.5, NAN]
    for x in xs:
        for sel in (0, 1, 0xFF):
            for old in (0.0, 0.004, 0.015, 0.05, NAN):
                for r6 in (0, 1, 0x100):
                    x, old = F(x), F(old)
                    e = run(0x033D1C, [(A7A44, 'f32', x), (A984D, 'u8', sel), (A77E4, 'f32', old), (A77E0, 'f32', 9.0),
                                       (A77E8, 'f32', 9.0), (A77EC, 'f32', 9.0), (A77F0, 'f32', 9.0)],
                            regs={4: 0x063A48, 5: 0x063A2C, 6: r6})
                    m = m_033D1C(r6, x, sel, old)
                    got = tuple(e.read_f32(a) for a in (A77E8, A77EC, A77F0, A77E0, A77E4))
                    check(all(same(a, b) for a, b in zip(got, m)), f'L {x} {sel} {old} {r6}: {got} vs {m}')
                    check(wr(e) <= span(A77E0, 4) | span(A77E4, 4) | span(A77E8, 12), 'L write set')
                    if got[4] == got[4]:
                        hi = max(hi, got[4])
                    n += 1
    check(hi <= cf(0xCBFC8), 'L [77E4] <= 0.015')
    say(f'   {n} cases match.  [77E0] = 0 while 0.05 > [7A44] (0x0CBFB8 / 0x0CBFBC), else gain * [7A44]: gain 0x0CBFC0 = 0.025')
    say('   when byte [984D] == 0, T(0x0ACE6C, [7A44]) = 0.00854492 (flat) when it is not')
    say('   [77E4] = min(lag([77E0], [77E4], k 0.125, eps 2^-13), 0.015)')
    say('   [7A44]    [77E0]       [77E4] after 1 / 8 / 60 calls from 0 (byte [984D] = 0)')
    for x in (0.03, 0.05, 0.1, 0.3, 0.6, 1.0, 3.125):
        x = F(x)
        old, out = 0.0, []
        e = new_emu()
        for i in range(1, 61):
            e = run(0x033D1C, [(A7A44, 'f32', x), (A984D, 'u8', 0), (A77E4, 'f32', old)] if i == 1 else [],
                    regs={4: 0x063A48, 5: 0x063A2C, 6: 0}, e=e, allow_uninit=set(range(A77E0, A77F0 + 4)))
            m = m_033D1C(0, x, 0, old)
            check(same(e.read_f32(A77E4), m[4]), 'L seq')
            old = m[4]
            if i in (1, 8, 60):
                out.append(old)
        say(f'   {x:<8g}  {m[3]:.6f}     {out[0]:.6f} / {out[1]:.6f} / {out[2]:.6f}')
    say('   hole9_identity_trace.txt (verified): the closed-loop target sum of 0x033460 is S = [7904] + [77CC] + ... - [77E4] + ...')
    say('   (0334D2-0334D4), so a [7A44] of 0.05 or more LOWERS that sum by up to 0.015')


def sec_M():
    """Two more direct readers of [76D4]: the byte export 0x0A86DC and the copy in 0x073164 (bytes)."""
    say('M  0x0A86DC: byte [AF75] = 0x0BE5A8(100 * [76D4] - 100, step 0.78125, offset -100)   (the AFC twin of 0x0A86FE)')
    check(cf(0x0A8848) == -100.0 and cf(0x0A8828) == 100.0 and cf(0x0A884C) == 0.78125 and cl(0x0A8850) == 0xFFFFAF75
          and cl(0x0A8844) == A76D4, 'M consts')
    n = 0
    for afc in (0.0, 0.5, 0.75, 0.996, 1.0, 1.004, 1.25, 1.5, 2.5, -1.0, NAN):
        afc = F(afc)
        e = run(0x0A86DC, [(A76D4, 'f32', afc)])
        e2 = E.Emu(ROM)
        e2.call(0x0BE5A8, fregs={4: fmac(afc, 100.0, -100.0), 5: 0.78125, 6: -100.0})
        check(e.read_u8(0xFFFFAF75) == (e2.R[0] & 0xFF) and wr(e) <= {0xFFFFAF75}, f'M {afc}')
        if 0.0 <= afc <= 1.99:
            check(e.read_u8(0xFFFFAF75) == int(128.0 * afc + 0.5), f'M 128 * AFC {afc}')
        n += 1
    say(f'   {n} cases match: byte [AF75] = round(128 * [76D4]) clamped to 0 .. 255 (1.0 -> 128)')
    check(cw(0x07317C) == 0xF828 and cl(0x073414) == A76D4 and cl(0x073418) == 0xFFFF98CC and cw(0x073180) == 0xF28A,
          'M 0x073164: 07317C fmov.s @r2,fr8 ([76D4]) / 073180 fmov.s fr8,@r2 ([98CC])')
    say('   0x073164 (caller 0x047C40): copies [76D4] to [98CC] (07317A-073180; bytes only, its other stores not decoded)')


def sec_S():
    """Resolved-access scan over every census function (CFG constant propagation, ROM pointer dereference, call-argument
    seeding).  A LOWER BOUND: a store whose base register comes from a stack slot or arithmetic on an unknown is not seen."""
    say('S  resolved-access scan (every census function): reader / writer sets of the cells this trace turns on')
    import collections
    import json
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as FC                      # noqa: E402  (read-only use of its CFG primitives)
    u16, u32, single, _k = FC.u16, FC.u32, FC.single, FC._k
    M = 0xFFFFFFFF

    def transfer(pc, w, R):
        op, n_, m_, d4 = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF
        ea = None
        if op == 0x5:
            b = single(R[m_])
            ea = None if b is None else (b + d4 * 4) & M
        elif op == 0x6 and d4 == 0x2:
            ea = single(R[m_])
        elif op == 0x0 and d4 == 0xE:
            b, i = single(R[m_]), single(R[0])
            ea = None if b is None or i is None else (b + i) & M
        else:
            return FC.transfer(ROM, pc, w, R)
        R2 = list(R)
        R2[n_] = _k(u32(ROM, ea)) if ea is not None and ea + 4 <= 0x100000 else None
        return R2

    def reg_states(entry, init, limit=40000):
        ins = {(entry, None): init}
        queue = collections.deque([(entry, None)])
        queued = {(entry, None)}
        while queue:
            node = queue.popleft()
            queued.discard(node)
            pc, role = node
            if pc < 0 or pc + 2 > len(ROM) or (pc & 1):
                continue
            st = ins[node]
            w = u16(ROM, pc)
            if role is None:
                kind, tgt, delay = FC.flow_of(w, pc)
                if kind == 'bad':
                    continue
                if delay:
                    if FC.flow_of(u16(ROM, pc + 2), pc + 2)[0] != 'seq':
                        continue
                    succ = [((pc + 2, pc), st)]
                elif kind == 'cond':
                    succ = [((tgt, None), st), ((pc + 2, None), st)]
                elif kind == 'seq':
                    succ = [((pc + 2, None), tuple(transfer(pc, w, st)))]
                else:
                    succ = []
            else:
                kind, tgt, _ = FC.flow_of(u16(ROM, role), role)
                out = transfer(pc, w, st)
                if kind in ('call', 'icall'):
                    out = [None] * 8 + list(out[8:])
                out = tuple(out)
                if kind == 'cond':
                    succ = [((tgt, None), out), ((role + 4, None), out)]
                elif kind == 'jump':
                    succ = [((tgt, None), out)]
                elif kind in ('call', 'icall'):
                    succ = [((role + 4, None), out)]
                else:
                    succ = []
            for nd, s_ in succ:
                old = ins.get(nd)
                if old is None:
                    new = s_
                else:
                    new = tuple(FC._join(a, b) for a, b in zip(old, s_))
                    if new == old:
                        continue
                ins[nd] = new
                if nd not in queued:
                    if len(ins) > limit:
                        return ins
                    queue.append(nd)
                    queued.add(nd)
        return ins

    def accesses(pc, w, R, gbr):
        op, n_, m_, d4, d8 = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF, w & 0xFF
        k = lambda r: single(R[r])   # noqa: E731
        out = []

        def add(kind, size, base, off=0):
            if base is not None and off is not None:
                out.append((kind, size, (base + off) & M))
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
                add('M', 1, gbr, k(0))            # and.b / xor.b / or.b #imm,@(r0,gbr): read-modify-write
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

    ent, callers = {}, {}
    for line in open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')):
        line = line.strip().rstrip(',')
        if line.startswith('{"entry"'):
            d = json.loads(line)
            ent[int(d['entry'], 16)] = int(d['end'], 16)
            callers[int(d['entry'], 16)] = [int(c, 16) for c in d['callers']]
    check(len(ent) > 5000, 'S census loaded')
    NONE = (None,) * 16
    seeds = {e: None for e in ent}
    hits = {}
    for rnd in range(5):
        newseed, hits, inherit, gbrs, dtc_calls = {}, {}, {}, {}, {}
        for e in ent:
            st = reg_states(e, seeds[e] if seeds[e] is not None else NONE)
            gl = sorted((pc, single(R[(u16(ROM, pc) >> 8) & 0xF])) for (pc, role), R in st.items()
                        if (u16(ROM, pc) & 0xF0FF) == 0x401E)
            gbrs[e] = gl
            for (pc, role), R in st.items():
                w = u16(ROM, pc)
                prev = [v for p_, v in gl if p_ < pc]
                g = prev[-1] if prev else None
                if not prev and (w >> 12) == 0xC and ((w >> 8) & 0xF) in (0, 1, 2, 0xD, 0xE, 0xF):
                    inherit.setdefault(e, set()).add(pc)        # a GBR-relative store under the CALLER's GBR
                for kind, size, ea in accesses(pc, w, R, g):
                    hits.setdefault(pc, set()).add((kind, size, ea))
                if role is None:
                    kind, tgt, delay = FC.flow_of(w, pc)
                    if kind in ('icall', 'ijump'):
                        tgt = single(R[(w >> 8) & 0xF])
                    if delay and kind in ('call', 'jump', 'icall', 'ijump') and tgt in ent and tgt != e:
                        s2 = st.get((pc + 2, pc))
                        if s2 is not None:
                            a = transfer(pc + 2, u16(ROM, pc + 2), s2)
                            if tgt in (0x09ED90, 0x09EDEC):
                                dtc_calls[pc] = (tgt, a[4])
                            keep = range(4, 8) if kind in ('call', 'icall') else range(4, 15)
                            arg = tuple(a[i] if i in keep else None for i in range(16))
                            newseed[tgt] = arg if tgt not in newseed else tuple(FC._join(x, y) for x, y in zip(newseed[tgt], arg))
        changed = 0
        for e in ent:
            ns = newseed.get(e)
            if ns is not None and all(x is None for x in ns):
                ns = None
            if ns != seeds[e]:
                changed += 1
            seeds[e] = ns
        if not changed:
            break
    say(f'   {len(ent)} functions, {len(hits)} instructions with a resolved access, {rnd + 1} seeding rounds')
    # functions that store GBR-relative without setting GBR: resolve them under their caller's GBR
    for e, pcs in sorted(inherit.items()):
        cg = set()
        for c in callers[e]:
            cg |= {v for _, v in gbrs.get(c, [])}
        check(len(cg) == 1 and None not in cg, f'S 0x{e:06X}: caller GBR not unique {cg}')
        g = next(iter(cg))
        for pc in pcs:
            w = u16(ROM, pc)
            check(((w >> 8) & 0xF) in (0, 1, 2), f'S 0x{e:06X} {pc:06X}: an indexed GBR store with an inherited GBR')
            for kind, size, ea in accesses(pc, w, NONE, g):
                hits.setdefault(pc, set()).add((kind, size, ea))
        say(f'   0x{e:06X} stores GBR-relative under the GBR of its caller {" ".join(f"0x{c:06X}" for c in callers[e])}'
            f' (0x{g:08X}): {len(pcs)} stores resolved')

    def acc(a, size=1):
        rd, wt = set(), set()
        for pc, hs in hits.items():
            for kind, sz, ea in hs:
                if ea < a + size and a < ea + sz:
                    if kind in ('R', 'M'):
                        rd.add(pc)
                    if kind in ('W', 'M'):
                        wt.add(pc)
        return rd, wt

    def lits(v):
        pat = struct.pack('>I', v)
        out, i = [], ROM.find(pat)
        while i >= 0:
            out.append(i)
            i = ROM.find(pat, i + 1)
        return out

    def show(name, a, size, want_r, want_w, want_l=None):
        rd, wt = acc(a, size)
        check(wt == set(want_w), f'S writers of {name}: {sorted(hex(x) for x in wt)}')
        check(rd == set(want_r), f'S readers of {name}: {sorted(hex(x) for x in rd)}')
        s_ = f'   {name:<12} writers ' + (' '.join(f'{x:06X}' for x in sorted(wt)) or 'none found')
        s_ += '\n' + ' ' * 16 + 'readers ' + ' '.join(f'{x:06X}' for x in sorted(rd))
        if want_l is not None:
            check(lits(a) == want_l, f'S literals of {name}: {[hex(x) for x in lits(a)]}')
            s_ += '\n' + ' ' * 16 + 'longs   ' + ' '.join(f'{x:06X}' for x in want_l)
        say(s_)

    show('byte [6A29]', A6A29, 1,
         [0x026B22, 0x026C86, 0x026C8A, 0x026C8E, 0x026D5E, 0x026DE8, 0x026DEC, 0x026E08, 0x027170, 0x027176, 0x027360,
          0x02738C, 0x02739C, 0x027650, 0x0276CA, 0x027718, 0x0278D4, 0x0278E0],
         [0x026B22, 0x026C86, 0x026C8A, 0x026C8E, 0x026DE8, 0x026DEC, 0x026E0E], [0x026EF8, 0x0277E8, 0x027914])
    show('[76D4]', A76D4, 4,
         [0x02450E, 0x030210, 0x0329C6, 0x032D76, 0x032E44, 0x05D2C4, 0x06986E, 0x0699C8, 0x071B12, 0x07317C, 0x07353A,
          0x080572, 0x080EB4, 0x0857BC, 0x0A86E0],
         [0x031CB4, 0x0325BE, 0x032648, 0x032700, 0x0327B8],
         [0x0246DC, 0x030350, 0x032A7C, 0x032F34, 0x05D57C, 0x0639E4, 0x0698C4, 0x069B70, 0x071C18, 0x073414, 0x0736EC,
          0x08077C, 0x080FF4, 0x085994, 0x0A8844])
    show('[7878]', A7878, 4,
         [0x02452A, 0x027842, 0x030214, 0x03498A, 0x034B3A, 0x034B54, 0x03D0D4, 0x05D2DE, 0x071B1A, 0x0A8702],
         [0x0344B0, 0x034B90], [0x0246E4, 0x0278F0, 0x030354, 0x03D190, 0x05D588, 0x063A84, 0x071C1C, 0x0A8854])
    show('[7A44]', A7A44, 4, [0x030084, 0x0300B8, 0x033D32, 0x034800, 0x0857C4], [0x03723E, 0x03725A, 0x03725E],
         [0x0301D4, 0x033EAC, 0x03492C, 0x085998])
    show('[7D68]', A7D68, 4,
         [0x02458C, 0x02714E, 0x027752, 0x02783C, 0x03457E, 0x0358C8, 0x037190, 0x03CF46, 0x03CF64, 0x03D002, 0x04FF04,
          0x06674A, 0x0684B2, 0x06945E, 0x071D44, 0x07351C, 0x07AB8A, 0x07D6B2, 0x08540A, 0x0857CC], [0x03CF54])
    show('[7874]', 0xFFFF7874, 4, [0x034C40, 0x034D06, 0x034D14], [0x034586])
    show('[6A04]', A6A04, 4, [0x0271C4], [0x0278C8])
    show('[6A00]', A6A00, 4, [0x0278AC], [0x027896])
    show('[63FC]', 0xFFFF63FC, 4,
         [0x027006, 0x034550, 0x03583C, 0x037272, 0x037498, 0x06667E, 0x068326, 0x071B74, 0x073C14, 0x07461C, 0x07D6AA,
          0x08B5D8], [0x020328])
    say('   byte [6A29]: seven stores, none of which can set bit 6 (section H).  [7A44]: the three stores of 0x0371E6 resolve')
    say('   only through the r4 = 0xFFFF7A6C - 40 argument of 0x037186; its four literal longs are all loaded by readers')
    # call sites of 0x09ED90 / 0x09EDEC and the index they pass
    by = {}
    unres = 0
    for pc, (tgt, v) in dtc_calls.items():
        if v is None:
            unres += 1
        else:
            for x in v:
                by.setdefault(x & 0xFF, set()).add((pc, tgt))
    want = {31: {(0x072050, 0x09ED90), (0x0720A2, 0x09EDEC), (0x0720DC, 0x09EDEC)},
            32: {(0x07225C, 0x09ED90), (0x0722AE, 0x09EDEC), (0x0722E8, 0x09EDEC)},
            157: {(0x0856D4, 0x09EDEC), (0x085B84, 0x09EDEC), (0x085C2E, 0x09ED90), (0x094C78, 0x09ED90)}}
    for idx, w_ in want.items():
        check(by.get(idx, set()) == w_, f'S call sites with index {idx}: {sorted((hex(a), hex(b)) for a, b in by.get(idx, set()))}')
        say(f'   index {idx:3d}: ' + '  '.join(f'{pc:06X} -> 0x{t:06X}' for pc, t in sorted(by[idx])))
    for idx in (24, 25):
        say(f'   index {idx:3d}: ' + '  '.join(f'{pc:06X} -> 0x{t:06X}' for pc, t in sorted(by.get(idx, set()))))
    say(f'   {len(dtc_calls)} call sites of 0x09ED90 / 0x09EDEC; {unres} pass an index the scan cannot resolve')


# ================================================================== Z  the three bins
def sec_Z():
    say('Z  stock vs 20.19c vs 20.19e')
    stock = open(STOCK_PATH, 'rb').read()
    r19e = open(R19E_PATH, 'rb').read()
    spans = [(0x026FA8, 0x026FFC), (0x02782C, 0x0278EA), (0x071AB2, 0x071AB6), (0x071AFA, 0x071B58),
             (0x03CCA4, 0x03D2FC), (0x027032, 0x0272B8), (0x0272B8, 0x0273D6), (0x027538, 0x0275E4),
             (0x027750, 0x027830), (0x00652E, 0x006584), (0x00ECC2, 0x00EE5C), (0x037156, 0x037570),
             (0x071ABA, 0x071AFA), (0x071B58, 0x072494), (0x072584, 0x072660), (0x09ED90, 0x09EF80),
             (0x0268AE, 0x026CF4), (0x06381C, 0x063828), (0x063DC8, 0x063DDC), (0x097B50, 0x097BC0),
             (0x0AB140, 0x0AB2A4), (0x0AB558, 0x0AB594), (0x0ACEF0, 0x0ACF04), (0x0AC524, 0x0AC538),
             (0x0C41D0, 0x0C4830), (0x0C5098, 0x0C50C8), (0x0C6088, 0x0C60E0), (0x0CBC0F, 0x0CBC11),
             (0x0CBD94, 0x0CBD96), (0x0CC294, 0x0CC2B4), (0x0CC53C, 0x0CC570), (0x0CE124, 0x0CE148),
             (0x0CCBD0, 0x0CCBEE), (0x09A78F, 0x09A791), (0x0D88FC, 0x0D8900),
             # added by the settling decode
             (0x0267D8, 0x0268AE), (0x026CF4, 0x026FA8), (0x026FFC, 0x027032), (0x033304, 0x033376),
             (0x033D1C, 0x033EE0), (0x063A2C, 0x063A5C), (0x0ACE6C, 0x0ACE80), (0x0AD104, 0x0AD118),
             (0x0CBFB8, 0x0CBFD0), (0x0CBBF5, 0x0CBBF8), (0x09ED90, 0x09EE48), (0x0A1CC0, 0x0A1D38),
             (0x0A1F98, 0x0A1FB0), (0x0A58D6, 0x0A5956), (0x0A5AD0, 0x0A5AEC), (0x0A86DC, 0x0A8858),
             (0x073164, 0x0731C4), (0x073414, 0x07341C), (0x085500, 0x085564), (0x0856D0, 0x0856D8)]
    spans += [(0x09A834 + 20 * i, 0x09A834 + 20 * i + 20) for i in (24, 25, 31, 32, 157)]
    for lo, hi in spans:
        check(stock[lo:hi] == ROM[lo:hi] and r19e[lo:hi] == ROM[lo:hi], f'Z span {lo:06X}..{hi:06X} differs')
    say(f'   {len(spans)} spans (every function, pool, struct, record and calibration block used above) are byte-identical in all three')
    # the three table bytes that differ: enable bytes of indexes 24, 25 and 157
    for a in (0x09A788, 0x09A789, 0x09A80D):
        check((stock[a], ROM[a], r19e[a]) == (1, 0, 0), f'Z enable byte {a:06X}')
    check((stock[0x09A78F], ROM[0x09A78F], r19e[0x09A78F]) == (1, 1, 1) and (stock[0x09A790], ROM[0x09A790], r19e[0x09A790]) == (1, 1, 1),
          'Z enable bytes 31 / 32')
    say('   table bytes 0x09A788 / 0x09A789 / 0x09A80D (indexes 24 / 25 / 157) are 1 in stock and 0 in 20.19c / 20.19e; 0x09A78F / 0x09A790 are 1 in all')


def main():
    import hashlib
    check(hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'reference bin md5')
    sec_A()
    sec_B()
    sec_C()
    sec_D()
    sec_E1()
    sec_E2()
    sec_E3()
    sec_E4()
    sec_E5()
    sec_E6()
    sec_E6b()
    sec_E7()
    sec_E8()
    sec_E9()
    sec_E10()
    sec_E11()
    sec_E12()
    sec_E13()
    sec_F()
    sec_G()
    sec_H()
    sec_J()
    sec_K()
    sec_L()
    sec_M()
    sec_S()
    sec_Z()
    say(f'OK  {NCHECK} checks')


if __name__ == '__main__':
    main()
