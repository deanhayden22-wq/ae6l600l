#!/usr/bin/env python3
"""Emulation check for the open-loop enrichment trace (function programme batch 5).

    python3 scripts/trace/emu_ol_enrichment.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Trace:         disassembly/analysis/ol_enrichment_trace.txt

Every function is run in scripts/sh2e_emu.py against a Python model written from the fn_dump
listings.  Per single-call case the EXACT set of non-stack RAM bytes written and their values
is asserted, the RAM read before written must be a subset of the declared inputs, r8-r14 /
r15 / GBR / fr12-fr15 must come back, and every instruction address reachable from the entry
(function_census.reg_states CFG) must have executed over the cases of that pass.

TASK A  the open-loop enrichment [0xFFFF798C]
  A0  calibration and table facts, stock vs 20.19c vs 20.19e
  A1  0x03606C, one call: shipped ROM plus two counterfactual ROM copies that open the
      calibration-dead branches (byte 0x0D299B != 0; byte 0x0CBBF2 != 90), all three [79C6] modes
  A2  0x03606C, many calls on one emulator: entry ramp, step up after catch-up, step up while
      ramping, drop, exit, re-entry, throttle floor, map switch on [3234], reset 0x03602A
  A3  0x03606C, random walks (mode 0): [798C] <= target on every call; the excess of [798C] over
      the selected map's cell value is bounded by the floors
  A4  [79C6] == 1 / 2: the override paths, and the search for a writer of [79C6] [79B8] [79BC]
  A5  0x03643A (writer of the delay word [79C4] and byte [79C7]), one call, three ROMs
  A6  coupled courses with the ROM's own 0x03643A, 0x036322 (+0x036978) and 0x03606C, 20.19c and stock
  A7  byte [65C5]: the one store, 0x022972 in 0x022760
TASK B  the flag byte [0xFFFF7BE1]
  B0  table / calibration facts, three revs
  B1  0x039B1E, one call, four ROM copies (byte 0x0CBC05 = 0 / 1 / 2 / 3)
  B2  0x0399FE (byte [7BE0]) one call; 0x0399E0 = 0x0399FE + 0x039B1E + tail 0x039D1C, one call
  B3  0x023434 (writer of [664C]) and a course: engine-speed steps -> [7BE1] -> [7BDC]
  B4  the two readers of [7BE1] the review disputed: 0x042F48 (one call, exact write sets) and the tail
      0140F2-0141B6 of 0x013D58 (run from the function's own state at 0140F2)
ADDED IN REVIEW (third decode, 2026-11-28)
  A2  (j) an entry through a LOW cell: the ramp ends where STEP x n meets the target, the later rise is direct
  A4  a second, independent access scan (own CFG walk, ROM pointer-table loads followed) for stores AND reads;
      the ROM pointer table 0x06394C..0x063B1F; "at or above 0xFFFF8378" for the multi-GBR functions
  A6  (7) the gate closing on a pass where the 0x036978 test is NOT met (falling edge after a zero-delay pass)
  A8  the fifth call chain 0x047C40 -> 0x036008 (and its order after 0x02272C -> 0x022760); the readers of
      [79C2] / [79C4] outside 0x03606C / 0x036322: 0x0343CE (-> [7820]) and 0x07D620
  B1  byte 0x0CBC05 = 0x80 / 0xFF copies: flag 0 with no compare
OPTIONAL (not byte evidence)
  L   log cross-check, only when logs/11-20 20.19c/1120 20.19c.csv is present (git-ignored): the mode-0
      model of A2 replayed over the logged load / engine speed and compared with the logged FFB.  Its numbers
      are asserted only when the file's md5 is the one this pass was written against; otherwise printed.

    python3 scripts/trace/emu_ol_enrichment.py A6 A8     runs only the named passes (debugging aid)

ROUNDING.  fadd / fsub / fmul are modelled as the exact result rounded TOWARD ZERO and fmac as
fused, as sh2e_emu does (corrections items 106, 110).  Table lookups in the models use the
verified runtime routines 0x0BE830 / 0x0BE8E4 run in the emulator (cached); 0x0BE554 0x0BE608
0x0BE960 0x0BE970 0x0BEAB0 are modelled from their verified CONTRACTs.  0x0BE81C / 0x0BE82C
(critical-section pair, `ldc sr`) are stubbed.  No claim depends on the last bit of a float.
Deterministic (seeded).  Exit 0.
"""
import hashlib
import json
import math
import os
import random
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
sys.path.insert(0, os.path.join(ROOT, 'scripts', 'mapping'))
import sh2e_emu as E            # noqa: E402
import desc_types as DT         # noqa: E402
import function_census as FC    # noqa: E402

BIN = os.path.join(ROOT, 'rom', 'AE5L600L 20g rev 20.19c.bin')
ROM = open(BIN, 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(ROOT, 'rom', 'ae5l600l.bin'), 'rb').read()
REV_E = open(os.path.join(ROOT, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88'
assert hashlib.md5(REV_E).hexdigest() == 'a249be081121f49f20ae0b32f079f114'
REVS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', REV_E))

FLT_MAX = struct.unpack('>f', b'\x7f\x7f\xff\xff')[0]
CHECKS = 0
EXECUTED = {}                  # id(rom-variant-name) -> set of pcs


def ok(n=1):
    global CHECKS
    CHECKS += n


def say(*a):
    print(*a)
    sys.stdout.flush()


def A(x):
    return 0xFFFF0000 | x


def f32(x):
    return E.b2f(E.f2b(x))


def bits(x):
    return E.f2b(x) if x == x else 0x7FBFFFFF


def same(a, b):
    if a != a and b != b:
        return True
    return bits(a) == bits(b)


def rd_f(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def rd_h(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


def rd_l(rom, a):
    return struct.unpack_from('>I', rom, a)[0]


def patched(rom, edits):
    b = bytearray(rom)
    for a, data in edits.items():
        b[a:a + len(data)] = data
    return bytes(b)


# ---------------------------------------------------------------- rounding toward zero
def rz32(q):
    s = -1 if q < 0 else 1
    a = -q if q < 0 else q
    e = a.numerator.bit_length() - a.denominator.bit_length()
    while Fraction(2) ** e > a:
        e -= 1
    while Fraction(2) ** (e + 1) <= a:
        e += 1
    if e > 127:
        return s * FLT_MAX
    if e < -126:
        return math.copysign(0.0, s)
    m = math.floor(a * Fraction(2) ** (23 - e))
    return s * math.ldexp(m, e - 23)


def sgn(x):
    return math.copysign(1.0, x)


def f_add(a, b):
    if a != a or b != b or math.isinf(a) or math.isinf(b):
        return f32(a + b)
    q = Fraction(a) + Fraction(b)
    if q == 0:
        return -0.0 if (sgn(a) < 0 and sgn(b) < 0) else 0.0
    return rz32(q)


def f_sub(a, b):               # fsub FRm,FRn : FRn = FRn - FRm  ->  f_sub(FRn, FRm)
    return f_add(a, -b)


def f_mul(a, b):
    if a != a or b != b or math.isinf(a) or math.isinf(b):
        return f32(a * b)
    q = Fraction(a) * Fraction(b)
    if q == 0:
        return math.copysign(0.0, sgn(a) * sgn(b))
    return rz32(q)


def f_fmac(f0, fm, fn):        # fmac FR0,FRm,FRn : FRn = FR0*FRm + FRn, one rounding
    if any(v != v or math.isinf(v) for v in (f0, fm, fn)):
        return f32(f0 * fm + fn)
    q = Fraction(f0) * Fraction(fm) + Fraction(fn)
    if q == 0:
        p_neg = sgn(f0) * sgn(fm) < 0
        if (f0 == 0 or fm == 0) and p_neg and sgn(fn) < 0:
            return -0.0
        return 0.0
    return rz32(q)


# ---------------------------------------------------------------- helper CONTRACTS (verified files)
def m_max(a, b):               # 0x0BE960: fr4 if fr4 > fr5 else fr5
    return a if a > b else b


def m_min(a, b):               # 0x0BE970: fr4 if fr5 > fr4 else fr5
    return a if b > a else b


def m_outside(x, c, w):        # 0x0BE608: 1 if x outside [c-w, c+w]
    lo = f_sub(c, w)
    if lo > x:
        return 1
    hi = f_add(c, w)
    if x > hi:
        return 1
    return 0


def m_absdiff(a, b):           # 0x0BEAB0
    return abs(f_sub(a, b))


def m_sat16(a, b):             # 0x0BE554
    return min((a & 0xFFFF) + (b & 0xFFFF), 0xFFFF)


# ---------------------------------------------------------------- emulator plumbing
def poke(emu, a, data):
    o = a - E.RAM_LO
    emu.ram[o:o + len(data)] = data


def put(emu, a, kind, v):
    if kind == 'f':
        poke(emu, a, struct.pack('>I', E.f2b(v)))
    elif kind == 'b':
        poke(emu, a, bytes([v & 0xFF]))
    elif kind == 'w':
        poke(emu, a, struct.pack('>H', v & 0xFFFF))
    else:
        raise ValueError(kind)


def peek(emu, a, kind):
    o = a - E.RAM_LO
    if kind == 'f':
        return E.b2f(int.from_bytes(emu.ram[o:o + 4], 'big'))
    if kind == 'b':
        return emu.ram[o]
    if kind == 'w':
        return int.from_bytes(emu.ram[o:o + 2], 'big')
    raise ValueError(kind)


_LK = {}


_ROMTAG = {}


def romtag(rom):
    if id(rom) not in _ROMTAG:
        _ROMTAG[id(rom)] = hashlib.md5(rom).digest()
    return _ROMTAG[id(rom)]


def _lk(kind, rec, x, y, rom):
    key = (kind, rec, bits(x), None if y is None else bits(y), romtag(rom))
    if key not in _LK:
        e = E.Emu(rom)
        if kind == 'f1':
            e.call(0x0BE830, regs={4: rec}, fregs={4: x})
        else:
            e.call(0x0BE8E4, regs={4: rec}, fregs={4: x, 5: y})
        _LK[key] = e.fr(0)
    return _LK[key]


_TABKEY = {}


def tabrom(rom):
    """the ROM whose TABLES a counterfactual copy shares (lookups are cached per table ROM)"""
    return _TABKEY.get(id(rom), rom)


def lk1(rec, x, rom=ROM):
    return _lk('f1', rec, x, None, tabrom(rom))


def lk2(rec, x4, x5, rom=ROM):
    return _lk('f2', rec, x4, x5, tabrom(rom))


SENT_R = {k: 0x1000 * k + 0x55 for k in range(8, 15)}
SENT_F = {12: 12.5, 13: -13.25, 14: 14.125, 15: -15.0625}


def crit_enter(em):            # 0x0BE81C stub: the old mask goes to the long r4 points at
    em.write(em.R[4], 4, 0)


def new_emu(rom, S=None):
    e = E.Emu(rom)
    e.stub(0x0BE81C, fn=crit_enter)
    e.stub(0x0BE82C, fn=lambda em: None)
    if S:
        norm(S)
        for a, (k, v) in S.items():
            put(e, a, k, v)
    return e


def norm(S):
    for a, (k, v) in list(S.items()):
        if k == 'f':
            S[a] = ('f', f32(float(v)))
    return S


def call(e, entry, tag):
    e.steps = 0
    e.writes = {}
    e.uninit_reads = set()
    e.gbr = 0xFFFF0ABC
    e.call(entry, regs=dict(SENT_R), fregs=dict(SENT_F))
    for k in range(8, 15):
        assert e.R[k] == SENT_R[k], f'r{k} not restored by {entry:#x}'
    assert e.R[15] == E.STACK_TOP, f'r15 unbalanced by {entry:#x}'
    assert e.gbr == 0xFFFF0ABC, f'GBR not restored by {entry:#x}'
    for k, v in SENT_F.items():
        assert same(e.fr(k), v), f'fr{k} not restored by {entry:#x}'
    EXECUTED.setdefault(tag, set()).update(e.executed)
    return e


def expect_bytes(W):
    out = {}
    for a, (k, v) in W.items():
        if k == 'f':
            b = struct.pack('>I', E.f2b(v))
        elif k == 'b':
            b = bytes([v & 0xFF])
        elif k == 'w':
            b = struct.pack('>H', v & 0xFFFF)
        else:
            raise ValueError(k)
        for i, x in enumerate(b):
            out[a + i] = x
    return out


def check_writes(e, W, ctx):
    want = expect_bytes(W)
    got = dict(e.writes)
    if set(got) != set(want):
        extra = sorted(set(got) - set(want))
        miss = sorted(set(want) - set(got))
        raise AssertionError(f'{ctx}: write set differs; emu-only {[hex(x) for x in extra[:12]]} '
                             f'model-only {[hex(x) for x in miss[:12]]}')
    for a in want:
        if got[a] != want[a]:
            base = a & ~3
            raise AssertionError(f'{ctx}: byte {a:#x} emu {got[a]:02x} model {want[a]:02x} '
                                 f'(cell {base:#x} emu {peek(e, base, "f")!r})')
    ok()


def check_reads(e, S, ctx):
    allowed = set()
    for a, (k, _) in S.items():
        n = {'f': 4, 'w': 2, 'b': 1}[k]
        allowed.update(range(a, a + n))
    bad = [a for a in e.uninit_reads if not (e.stack_low - 64 <= a < E.STACK_TOP) and a not in allowed]
    assert not bad, f'{ctx}: undeclared reads {[hex(a) for a in sorted(bad)[:8]]}'
    ok()


def assert_coverage(entry, tags, label, rom=ROM):
    need = {pc for (pc, role) in FC.reg_states(rom, entry)}
    seen = set()
    for t in tags:
        seen |= EXECUTED.get(t, set())
    miss = sorted(need - seen)
    assert not miss, f'{label}: not executed {[hex(x) for x in miss[:16]]}'
    ok()
    return len(need)


def snapshot(e, cells):
    return {a: (k, peek(e, a, k)) for a, k in cells.items()}


# ================================================================ TASK A: constants
C_D299B, C_CBBF2, C_CC16C, C_CC170 = 0x0D299B, 0x0CBBF2, 0x0CC16C, 0x0CC170
R_TC, R_FT, R_FA, R_RAMP = 0x0AC5A8, 0x0AC5D0, 0x0AC5E4, 0x0AD090
R_ALT, R_FSALT, R_Z, R_BLO, R_BHI, R_FS = 0x0AD674, 0x0AD690, 0x0AD6AC, 0x0AD6C8, 0x0AD6E4, 0x0AD700
R_ECT = 0x0AD0DC
EPS = rd_f(ROM, 0x0362EC)
assert EPS == 2.0 ** -15 and rd_l(ROM, 0x0362EC) == 0x38000000

RPM, LOAD, IAM, THR, PED, BLND, TCIN = A(0x6624), A(0x63F8), A(0x3234), A(0x62DC), A(0x64D8), A(0x8200), A(0x7F6C)
CNT, DLY, MODE, PREV = A(0x79C2), A(0x79C4), A(0x79C6), A(0x79F2)
OUT, TGT, MAPV, FLT, FLA, COMP, OV1, OV2, RATE, ZV = (A(0x798C), A(0x7990), A(0x7994), A(0x7998), A(0x799C),
                                                     A(0x79A0), A(0x79B8), A(0x79BC), A(0x79E0), A(0x79E4))
CELLS_A = {RPM: 'f', LOAD: 'f', IAM: 'f', THR: 'f', PED: 'f', BLND: 'f', TCIN: 'f', CNT: 'w', DLY: 'w',
           MODE: 'b', PREV: 'b', OUT: 'f', TGT: 'f', COMP: 'f', OV1: 'f', OV2: 'f'}


def m_03606C(S, rom=ROM):
    """model of 0x03606C written from the listing; returns (writes, info)"""
    g = lambda a: S[a][1]
    W = {}
    info = {}
    rpm, load, iam, thr, ped, blnd, tcin = g(RPM), g(LOAD), g(IAM), g(THR), g(PED), g(BLND), g(TCIN)
    gate = (g(CNT) & 0xFFFF) >= (g(DLY) & 0xFFFF)          # 0360AE / 0360E2 cmp/hs r0,r6
    if gate:
        ft = lk1(R_FT, thr, rom)                           # 0360BE-0360C8
        fa = lk1(R_FA, ped, rom)                           # 0360CA-0360D0
    else:
        ft = fa = 0.0                                      # 0360B2-0360B6
    W[FLT] = ('f', ft)
    W[FLA] = ('f', fa)
    cell = None                                            # the selected map's own cell value
    if not gate:
        mv = 0.0                                           # 0360E4 bf -> 0361BA
        path = 'gate-closed'
    else:
        if rom[C_D299B] != 0:                              # 0360E6-0360EC  path B
            c = lk1(R_TC, tcin, rom)
            if rd_f(rom, C_CC16C) > iam:                   # 036166 fcmp/gt fr13,fr8 ; bt
                v1 = lk2(R_FS, load, rpm, rom)
                r2 = R_BLO
                path = 'B-low'
            else:
                v1 = lk2(R_BLO, load, rpm, rom)
                r2 = R_BHI
                path = 'B-high'
            v2 = lk2(r2, load, rpm, rom)
            k = f_sub(1.0, blnd)                           # 03619C fldi1 ; 0361A2 fsub fr6,fr0
            mv = f_fmac(k, v1, c)                          # 0361AC
            mv = f_fmac(blnd, v2, mv)                      # 0361B0
        elif rom[C_CBBF2] == 90:                           # 0360EE-0360F4  path A2 (shipped)
            c = lk1(R_TC, tcin, rom)
            if rd_f(rom, C_CC16C) > iam:                   # 036138 fcmp/gt fr13,fr8 ; bt keeps 0x0AD690
                rec = R_FSALT
                path = 'A2-failsafe'
            else:
                rec = R_ALT
                path = 'A2-main'
            cell = lk2(rec, load, rpm, rom)
            mv = f_add(cell, c)                            # 036150
        else:                                              # path A1
            v = lk2(R_ALT, load, rpm, rom)
            z = lk2(R_Z, load, rpm, rom)
            W[ZV] = ('f', z)                               # 036114
            k = f_sub(1.0, iam)                            # 036116-03611A
            mv = f_fmac(k, z, v)                           # 036126
            path = 'A1'
        if rd_f(rom, C_CC170) > mv:                        # 0361B6 fcmp/gt fr5,fr8 ; bf skips the zero
            mv = 0.0
    W[MAPV] = ('f', mv)
    m = m_max(mv, ft)                                      # 0361C8
    m = m_max(m, fa)                                       # 0361D2
    act = m_outside(m, 0.0, EPS)                           # 0361E2
    ramping = m_outside(g(OUT), g(TGT), EPS)               # 0361FA (OLD target)
    rate = lk1(R_RAMP, rpm, rom)                           # 036208
    W[RATE] = ('f', rate)
    mode = g(MODE) & 0xFF
    if mode == 1:                                          # 036210-03621E
        W[OUT] = ('f', g(OV1))
        branch = 'mode1'
    elif mode == 2:                                        # 036220-036236
        W[OUT] = ('f', f_fmac(mv, g(COMP), g(OV2)))
        branch = 'mode2'
    else:
        tgt = f_mul(m, g(COMP))                            # 036254 / 0362FC
        W[TGT] = ('f', tgt)
        if (act and (g(PREV) & 0xFF) == 0) or ramping:     # 036238-03624E
            W[OUT] = ('f', m_min(f_add(g(OUT), rate), tgt))   # 03625A-036270
            branch = 'ramp'
        else:
            W[OUT] = ('f', tgt)                            # 0362F8-036306
            branch = 'direct'
        info['tgt'] = tgt
    W[PREV] = ('b', act)                                   # 03630C
    info.update(path=path, branch=branch, gate=gate, mv=mv, m=m, ft=ft, fa=fa, act=act, cell=cell, rate=rate)
    return W, info


def one_A(rom, tag, S, ctx):
    e = new_emu(rom, S)
    call(e, 0x03606C, tag)
    W, info = m_03606C(S, rom)
    check_writes(e, W, ctx)
    check_reads(e, S, ctx)
    return W, info


def rand_state_A(rng):
    axis_l = (0.27, 0.57, 0.73, 1.0, 1.17, 1.36, 1.51, 1.64, 1.78, 1.95, 2.12, 2.28, 2.44, 2.6, 2.9, 3.22, 4.0)
    axis_r = (800, 1200, 1600, 1900, 2200, 2600, 3000, 3300, 3700, 4000, 4400, 4800, 5200, 5500, 6000, 6300,
              6600, 7000)
    load = rng.choice([rng.uniform(0.0, 4.5), rng.choice(axis_l), rng.uniform(1.0, 3.3)])
    rpm = rng.choice([rng.uniform(0.0, 8500.0), float(rng.choice(axis_r)), rng.uniform(1800.0, 6800.0)])
    out = rng.choice([0.0, rng.uniform(0.0, 0.6), rng.uniform(0.0, 0.05)])
    tgt = rng.choice([out, out, rng.uniform(0.0, 0.6), f32(out) + rng.choice([-1, 1]) * rng.uniform(0, 6e-5)])
    cnt = rng.choice([0, 1, 100, 1249, 1250, 1251, 0x7FFF, 0x8000, 0xFFFF, rng.randrange(65536)])
    dly = rng.choice([0, 0, 1250, 1250, 750, 0x8000, 0xFFFF, rng.randrange(65536)])
    return {
        RPM: ('f', rpm), LOAD: ('f', load),
        IAM: ('f', rng.choice([1.0, 1.0, 0.5, 0.4999, 0.35, 0.3499, 0.0, rng.uniform(0.0, 1.0)])),
        THR: ('f', rng.choice([rng.uniform(0.0, 100.0), 70.0, 73.435, 72.0, 89.06, 100.0, 5.0])),
        PED: ('f', rng.uniform(0.0, 100.0)),
        BLND: ('f', rng.choice([0.0, 1.0, rng.uniform(0.0, 1.0)])),
        TCIN: ('f', rng.uniform(-12.0, 2.0)),
        CNT: ('w', cnt), DLY: ('w', dly),
        MODE: ('b', rng.choice([0, 0, 0, 0, 1, 2, 3, 0x81, 0xFF])),
        PREV: ('b', rng.choice([0, 1, 1, 0x80])),
        OUT: ('f', out), TGT: ('f', tgt),
        COMP: ('f', rng.choice([1.0, 1.0, 0.97, 0.5, 0.195, 0.0])),
        OV1: ('f', rng.uniform(-0.2, 0.8)), OV2: ('f', rng.uniform(-0.2, 0.3)),
    }


# ================================================================ A0
def tbl(rom, rec):
    return DT.read_table(rom, rec)


def passA0():
    say('==== A0  calibration and tables, stock / 20.19c / 20.19e ====')
    for a, nm in ((C_D299B, 'byte 0x0D299B (path B select)'), (C_CBBF2, 'byte 0x0CBBF2 (== 90 selects A2)')):
        v = [r[a] for _, r in REVS]
        say(f'  {nm:38s} {v}')
        assert v[0] == v[1] == v[2]
        ok()
    assert ROM[C_D299B] == 0 and ROM[C_CBBF2] == 90
    v = [rd_f(r, C_CC16C) for _, r in REVS]
    say(f'  f32 0x0CC16C map switch on [3234]       {v}')
    assert [round(x, 6) for x in v] == [0.35, 0.5, 0.5]
    v = [rd_f(r, C_CC170) for _, r in REVS]
    say(f'  f32 0x0CC170 minimum active enrichment  {v}')
    assert abs(v[0] - 0.05) < 1e-7 and abs(v[1] - 0.0636758) < 1e-6 and v[1] == v[2]
    v = [rd_f(r, 0x0CBE04) for _, r in REVS]
    assert abs(v[0] - 0.52) < 1e-6 and v[0] == v[1] == v[2]
    ok(3)
    recs = ((R_TC, 'timing-comp addend'), (R_FT, 'floor (throttle)'), (R_FA, 'floor (accelerator)'),
            (R_RAMP, 'ramp rate'), (R_ECT, '[79A0] factor'))
    for rec, nm in recs:
        t = [tbl(r, rec) for _, r in REVS]
        say(f'  record {rec:#08x} {nm}: axis {[round(x, 3) for x in t[1]["axes"]["x"]]}')
        for (rn, _), tt in zip(REVS, t):
            say(f'      {rn:7s} {[round(x, 6) for x in tt["values"]]}')
        assert t[1]['values'] == t[2]['values'] and t[0]['axes'] == t[1]['axes'] == t[2]['axes']
        ok()
    assert all(v == 0.0 for r in (STOCK, ROM, REV_E) for v in tbl(r, R_TC)['values'])      # addend is 0
    assert all(v == 0.0 for r in (STOCK, ROM, REV_E) for v in tbl(r, R_FA)['values'])      # accel floor is 0
    for r in (STOCK, ROM, REV_E):
        assert tbl(r, R_FT)['values'] == [0.0, 0.0, 0.0, 0.0, 0.109375, 0.109375]
        assert [round(x, 3) for x in tbl(r, R_FT)['axes']['x']] == [10.935, 26.56, 42.185, 70.0, 73.435, 89.06]
        assert tbl(r, R_RAMP)['values'] == tbl(ROM, R_RAMP)['values']
        assert max(tbl(r, R_ECT)['values']) == 1.0 and min(tbl(r, R_ECT)['values']) == 0.0
    assert tbl(ROM, R_RAMP)['values'][:5] == [100 / 32768.0] * 5
    assert tbl(ROM, R_RAMP)['values'][5:] == [50 / 32768.0, 50 / 32768.0, 37 / 32768.0, 37 / 32768.0]
    ok(6)
    for rec, nm, live in ((R_ALT, 'map, [3234] >= switch (LIVE)', True),
                          (R_FSALT, 'map, [3234] < switch (LIVE)', True),
                          (R_Z, 'path A1 second table (dead)', False),
                          (R_BLO, 'path B (dead)', False), (R_BHI, 'path B (dead)', False),
                          (R_FS, 'path B, [3234] < switch (dead)', False)):
        t = [tbl(r, rec) for _, r in REVS]
        mx = [max(max(row) for row in tt['values']) for tt in t]
        mn = [min(min(row) for row in tt['values']) for tt in t]
        eq = (t[0]['values'] == t[1]['values'], t[1]['values'] == t[2]['values'])
        say(f'  record {rec:#08x} {nm:32s} max {["%.6f" % x for x in mx]} min {mn[1]:.1f} '
            f'stock==c {eq[0]} c==e {eq[1]}')
        assert all(x == 0.0 for x in mn)
        ok()
    assert max(max(row) for row in tbl(ROM, R_ALT)['values']) == 0.3359375
    assert max(max(row) for row in tbl(REV_E, R_ALT)['values']) == 0.3359375
    assert max(max(row) for row in tbl(STOCK, R_ALT)['values']) == 0.46875
    assert max(max(row) for row in tbl(ROM, R_FSALT)['values']) == 0.546875
    assert max(max(row) for row in tbl(STOCK, R_FSALT)['values']) == 0.5234375
    assert all(v == 0.0 for r in (STOCK, ROM, REV_E) for row in tbl(r, R_Z)['values'] for v in row)
    ok(6)
    # cells of the live main map that 20.19e changed from 20.19c
    tc, te = tbl(ROM, R_ALT), tbl(REV_E, R_ALT)
    ch = [(tc['axes']['x'][i], tc['axes']['y'][j], tc['values'][i][j], te['values'][i][j])
          for i in range(len(tc['values'])) for j in range(len(tc['values'][0]))
          if tc['values'][i][j] != te['values'][i][j]]
    say(f'  0x0AD674 cells changed 20.19c -> 20.19e: {len(ch)}')
    for rpm, ld, a, b in ch[:40]:
        say(f'      rpm {rpm:6.0f} load {ld:4.2f}  {a:.6f} -> {b:.6f}')
    assert tc['axes'] == te['axes']
    ok()


# ================================================================ A1
def passA1():
    say('==== A1  0x03606C one call: shipped ROM + two counterfactual copies ====')
    romB = patched(ROM, {C_D299B: b'\x01'})
    romA1 = patched(ROM, {C_CBBF2: b'\x00'})
    _TABKEY[id(romB)] = ROM
    _TABKEY[id(romA1)] = ROM
    rng = random.Random(3606)
    seen = {}
    for name, rom, n in (('shipped', ROM, 900), ('D299B=1', romB, 500), ('CBBF2=0', romA1, 400)):
        for i in range(n):
            S = rand_state_A(rng)
            W, info = one_A(rom, 'A', S, f'A1 {name} #{i}')
            seen[(name, info['path'], info['branch'])] = seen.get((name, info['path'], info['branch']), 0) + 1
    for k in sorted(seen):
        say(f'  {k[0]:8s} path {k[1]:12s} branch {k[2]:6s} {seen[k]:4d} cases')
    for need in (('shipped', 'A2-main', 'ramp'), ('shipped', 'A2-main', 'direct'), ('shipped', 'A2-failsafe', 'ramp'),
                 ('shipped', 'gate-closed', 'direct'), ('shipped', 'A2-main', 'mode1'), ('shipped', 'A2-main', 'mode2'),
                 ('D299B=1', 'B-low', 'direct'), ('D299B=1', 'B-high', 'ramp'), ('CBBF2=0', 'A1', 'direct')):
        assert seen.get(need, 0) > 0, need
    # shipped ROM never takes path B or A1
    assert not any(k[0] == 'shipped' and k[1] in ('B-low', 'B-high', 'A1') for k in seen)
    n = assert_coverage(0x03606C, ['A'], '0x03606C')
    say(f'  all {n} CFG instruction addresses of 0x03606C executed; exact write sets asserted on 1,800 cases')
    # edge grid on the shipped ROM: the T-bit senses the contract relies on
    base = {RPM: ('f', 3300.0), LOAD: ('f', 2.44), IAM: ('f', 1.0), THR: ('f', 20.0), PED: ('f', 20.0),
            BLND: ('f', 0.0), TCIN: ('f', 0.0), CNT: ('w', 0xFFFF), DLY: ('w', 0), MODE: ('b', 0), PREV: ('b', 1),
            OUT: ('f', 0.25), TGT: ('f', 0.25), COMP: ('f', 1.0), OV1: ('f', 0.7), OV2: ('f', 0.05)}
    cell = lk2(R_ALT, 2.44, 3300.0)
    W, info = one_A(ROM, 'A', dict(base), 'edge base')
    assert info['path'] == 'A2-main' and info['branch'] == 'direct' and same(W[OUT][1], cell) and cell == 0.25
    # gate: [79C2] >= [79C4] unsigned 16-bit
    for cnt, dly, want in ((1249, 1250, False), (1250, 1250, True), (0x7FFF, 0x8000, False), (0x8000, 0x7FFF, True),
                           (0xFFFF, 0xFFFF, True), (0, 0, True), (0, 1, False)):
        S = dict(base)
        S[CNT] = ('w', cnt)
        S[DLY] = ('w', dly)
        W, info = one_A(ROM, 'A', S, f'gate {cnt} {dly}')
        assert info['gate'] is want
        assert (W[MAPV][1] != 0.0) is want
    # map switch: [0x0CC16C] > [3234] selects 0x0AD690; equality keeps 0x0AD674
    for iam, want in ((0.5, 'A2-main'), (0.49999997, 'A2-failsafe'), (0.50000006, 'A2-main'), (0.0, 'A2-failsafe')):
        S = dict(base)
        S[IAM] = ('f', iam)
        W, info = one_A(ROM, 'A', S, f'iam {iam}')
        assert info['path'] == want, (iam, info['path'])
    # minimum active: map value below 0x0CC170 is zeroed; equal or above is kept
    thr_min = rd_f(ROM, C_CC170)
    lo_cell = lk2(R_ALT, 1.17, 1900.0)         # 0.0546875 < 0.0636758
    hi_cell = lk2(R_ALT, 1.36, 1900.0)         # 0.078125  > 0.0636758
    assert lo_cell == 0.0546875 and lo_cell < thr_min and hi_cell == 0.078125 and hi_cell > thr_min
    S = dict(base)
    S[LOAD] = ('f', 1.17)
    S[RPM] = ('f', 1900.0)
    S[OUT] = S[TGT] = ('f', 0.0)
    W, info = one_A(ROM, 'A', S, 'min-active below')
    assert info['cell'] == lo_cell and W[MAPV][1] == 0.0 and W[OUT][1] == 0.0 and W[PREV][1] == 0
    S[LOAD] = ('f', 1.36)
    S[OUT] = S[TGT] = ('f', hi_cell)
    W, info = one_A(ROM, 'A', S, 'min-active above')
    assert info['cell'] == hi_cell and W[MAPV][1] == hi_cell and W[OUT][1] == hi_cell and W[PREV][1] == 1
    say(f'  minimum active {thr_min:.7f}: cell {lo_cell} -> [7994] = 0, [798C] = 0;  cell {hi_cell} kept')
    # floors: only with the gate open; the larger of map / throttle floor / accelerator floor
    S = dict(base)
    S[THR] = ('f', 80.0)
    S[LOAD] = ('f', 1.0)
    S[RPM] = ('f', 2200.0)
    S[OUT] = S[TGT] = ('f', 0.109375)
    W, info = one_A(ROM, 'A', S, 'floor')
    assert info['ft'] == 0.109375 and W[MAPV][1] == 0.0 and W[OUT][1] == 0.109375 and info['branch'] == 'direct'
    S[CNT] = ('w', 0)
    S[DLY] = ('w', 1250)
    W, info = one_A(ROM, 'A', S, 'floor gate closed')
    assert info['ft'] == 0.0 and W[OUT][1] == 0.0 and W[FLT][1] == 0.0
    # [79A0] multiplies the target
    for comp in (1.0, 0.97, 0.5, 0.0):
        S = dict(base)
        S[COMP] = ('f', comp)
        S[OUT] = S[TGT] = ('f', f_mul(0.25, f32(comp)))
        W, info = one_A(ROM, 'A', S, f'comp {comp}')
        assert same(W[TGT][1], f_mul(0.25, f32(comp))) and same(W[OUT][1], W[TGT][1])
    # ramp test uses the OLD target and a 2^-15 window, edges inside
    for d, want in ((0.0, 'direct'), (EPS, 'direct'), (-EPS, 'direct'), (2 * EPS, 'ramp'), (-2 * EPS, 'ramp')):
        S = dict(base)
        S[TGT] = ('f', 0.25)
        S[OUT] = ('f', f32(0.25 + d))
        W, info = one_A(ROM, 'A', S, f'ramp window {d}')
        assert info['branch'] == want, (d, info['branch'])
    # rising edge of the active byte forces the ramp branch even when [798C] == old [7990]
    S = dict(base)
    S[PREV] = ('b', 0)
    S[OUT] = S[TGT] = ('f', 0.0)
    W, info = one_A(ROM, 'A', S, 'rising edge')
    assert info['branch'] == 'ramp' and same(W[OUT][1], lk1(R_RAMP, 3300.0)) and W[PREV][1] == 1
    # a higher previous value falls to the target in ONE call (min), ramp branch or not
    for prev in (0, 1):
        S = dict(base)
        S[PREV] = ('b', prev)
        S[OUT] = ('f', 0.5)
        S[TGT] = ('f', 0.5)
        W, info = one_A(ROM, 'A', S, 'fall')
        assert same(W[OUT][1], 0.25)
        S[TGT] = ('f', 0.4)
        W, info = one_A(ROM, 'A', S, 'fall ramping')
        assert info['branch'] == 'ramp' and same(W[OUT][1], 0.25)
    ok(40)
    say('  edges asserted: gate unsigned >=, map switch strict <, minimum-active zeroing, floors gated, [79A0] '
        'scaling, ramp window, rising edge, one-call fall')


# ================================================================ A2
def course_emu():
    e = new_emu(ROM)
    for a, k in CELLS_A.items():
        put(e, a, k, 0)
    for a in (MAPV, FLT, FLA, RATE, ZV):
        put(e, a, 'f', 0.0)
    return e


def step_A(e, inputs, ctx, rom=ROM, tag='A'):
    for a, v in inputs.items():
        put(e, a, CELLS_A[a], v)
    S = snapshot(e, CELLS_A)
    call(e, 0x03606C, tag)
    W, info = m_03606C(S, rom)
    check_writes(e, W, ctx)
    out = peek(e, OUT, 'f')
    if info['branch'] in ('ramp', 'direct'):
        assert out <= peek(e, TGT, 'f'), ctx          # never above the CURRENT target
        ok()
    return out, info


def passA2():
    say('==== A2  0x03606C courses on one emulator (RAM persists; every call checked against the model) ====')
    e = course_emu()
    warm = {IAM: 1.0, THR: 30.0, PED: 30.0, COMP: 1.0, TCIN: 0.0, BLND: 0.0, MODE: 0}
    hi = {LOAD: 3.22, RPM: 3300.0}            # cell 0.3359375
    mid = {LOAD: 1.95, RPM: 3300.0}           # cell 0.21875
    c_hi, c_mid = lk2(R_ALT, 3.22, 3300.0), lk2(R_ALT, 1.95, 3300.0)
    assert c_hi == 0.3359375 and c_mid == 0.21875
    rate = lk1(R_RAMP, 3300.0)
    assert rate == 100 / 32768.0
    # (a) gate closed: 0
    out, info = step_A(e, {**warm, **hi, CNT: 0, DLY: 1250}, 'a0')
    assert out == 0.0 and info['path'] == 'gate-closed'
    # (b) gate opens: ramp from 0 at `rate` per call, below the target until call 111
    seq = []
    for i in range(1, 140):
        out, info = step_A(e, {CNT: 1250}, f'entry {i}')
        seq.append((out, info['branch']))
        if i == 1:
            assert info['branch'] == 'ramp' and same(out, rate)
    n_reach = next(i for i, (o, _) in enumerate(seq, 1) if o == c_hi)
    assert n_reach == 111 and all(b == 'ramp' for _, b in seq[:111]) and all(b == 'direct' for _, b in seq[111:])
    assert all(seq[i][0] > seq[i - 1][0] for i in range(1, 111)) and all(o == c_hi for o, _ in seq[110:])
    assert all(abs(seq[i][0] - (i + 1) * rate) < 1e-6 for i in range(110))
    say(f'  entry: ramp {rate:.10f} per call from 0, target {c_hi} reached on call {n_reach}, then direct; '
        f'[798C] below target for {n_reach - 1} calls')
    # (c) caught up: a step DOWN and a step UP of the target are both followed in one call
    out, info = step_A(e, mid, 'down')
    assert out == c_mid and info['branch'] == 'direct'
    out, info = step_A(e, hi, 'up')
    assert out == c_hi and info['branch'] == 'direct'
    say(f'  caught up: target {c_hi} -> {c_mid} -> {c_hi} followed in ONE call each (no ramp, no overshoot)')
    # (d) exit: gate closes -> 0 in one call; re-entry ramps from 0 again
    out, info = step_A(e, {CNT: 0}, 'exit')
    assert out == 0.0 and info['branch'] == 'direct' and peek(e, PREV, 'b') == 0
    out, info = step_A(e, {CNT: 1250}, 're-entry')
    assert same(out, rate) and info['branch'] == 'ramp'
    # (e) target moves while still ramping: stays on the ramp; a target below [798C] is taken at once
    for i in range(28):
        out, info = step_A(e, {}, f'ramp {i}')
    assert info['branch'] == 'ramp' and abs(out - 29 * rate) < 1e-6
    out, info = step_A(e, mid, 'ramp, target lower but above')
    assert info['branch'] == 'ramp' and abs(out - 30 * rate) < 1e-6 and out < c_mid
    low = {LOAD: 1.36, RPM: 1900.0}
    c_low = lk2(R_ALT, 1.36, 1900.0)
    assert c_low == 0.078125 and c_low > rd_f(ROM, C_CC170) and c_low < out
    out, info = step_A(e, low, 'ramp, target below [798C]+rate')
    assert out == c_low
    out, info = step_A(e, {}, 'next')
    assert info['branch'] == 'direct' and out == c_low
    say(f'  while ramping a moved target keeps the ramp; min([798C] + rate, target) takes a lower target at once')
    # (f) exit while ramping: 0 in one call
    out, info = step_A(e, {CNT: 0}, 'exit')
    out, info = step_A(e, {**hi, CNT: 1250}, 're-entry 2')
    out, info = step_A(e, {}, 're-entry 2b')
    assert info['branch'] == 'ramp'
    out, info = step_A(e, {CNT: 0}, 'exit while ramping')
    assert out == 0.0 and info['branch'] == 'ramp' and peek(e, TGT, 'f') == 0.0
    out, info = step_A(e, {}, 'after exit')
    assert out == 0.0 and info['branch'] == 'direct'
    say('  exit (gate closes): [798C] = 0 on that call, ramping or not')
    # (g) throttle floor above the map: [798C] ramps to the floor and sits ABOVE the map cell
    zero = {LOAD: 1.0, RPM: 1900.0}
    assert lk2(R_ALT, 1.0, 1900.0) == 0.0234375
    out, info = step_A(e, {**zero, CNT: 0xFFFF, DLY: 0, THR: 80.0}, 'floor 1')
    assert info['ft'] == 0.109375 and info['mv'] == 0.0 and info['branch'] == 'ramp' and same(out, rate)
    n = 1
    while out < 0.109375:
        out, info = step_A(e, {}, f'floor {n}')
        n += 1
    assert n == 36 and out == 0.109375
    out, info = step_A(e, {}, 'floor hold')
    assert out == 0.109375 and info['branch'] == 'direct'
    exc = out - info['cell']
    say(f'  throttle floor: [62DC] = 80 -> floor 0.109375 over map cell {info["cell"]} (zeroed, < minimum active): '
        f'[798C] reaches 0.109375 on call {n}; excess over the cell {exc:.7f}')
    for thr, want in ((73.0, None), (71.0, None), (73.435, 0.109375), (100.0, 0.109375), (70.0, 0.0), (69.9, 0.0)):
        out, info = step_A(e, {THR: thr}, f'floor thr {thr}')
        if want is not None:
            assert info['ft'] == want, (thr, info['ft'])
        else:
            assert 0.0 < info['ft'] < 0.109375
        assert out == info['ft'] and info['branch'] == 'direct'   # caught up and never through 0: follows directly
    f71 = lk1(R_FT, 71.0)
    assert abs(f71 - 0.109375 * (71.0 - 70.0) / (73.435 - 70.0)) < 1e-6
    out, info = step_A(e, {THR: 71.0}, 'floor from 0')
    assert info['branch'] == 'ramp' and same(out, rate) and out < f71    # leaving 0 is a rising edge: ramp again
    say(f'  floor interpolates 70 .. 73.435 (71 -> {f71:.6f}); a target that returns from 0 restarts the ramp')
    # map above the floor: the floor does nothing (run the ramp out first)
    n = 0
    while True:
        out, info = step_A(e, {**hi, THR: 100.0}, 'floor vs map')
        n += 1
        if info['branch'] == 'direct':
            break
    assert out == c_hi and info['ft'] == 0.109375 and n == 111
    # (h) map switch on [3234]: main -> failsafe -> main, each followed in one call when caught up
    c_fs = lk2(R_FSALT, 3.22, 3300.0)
    out, info = step_A(e, {IAM: 0.4}, 'failsafe')
    assert info['path'] == 'A2-failsafe' and out == c_fs and c_fs > c_hi
    out, info = step_A(e, {IAM: 1.0}, 'main')
    assert info['path'] == 'A2-main' and out == c_hi
    say(f'  [3234] < 0.5 selects 0x0AD690: {c_hi} -> {c_fs} -> {c_hi}, one call each')
    # (i) the reset 0x03602A (verified in ffb_residual_trace.txt) zeroes the block when byte [65F6] == 1
    put(e, A(0x65F6), 'b', 1)
    call(e, 0x03602A, 'A-reset')
    assert all(peek(e, a, 'f') == 0.0 for a in (OUT, TGT, MAPV, FLT, FLA)) and peek(e, PREV, 'b') == 0
    out, info = step_A(e, {}, 'after reset')
    assert info['branch'] == 'ramp' and same(out, rate)
    ok(30)
    say('  reset 0x03602A (byte [65F6] == 1): block zeroed, the next call restarts the ramp from 0')
    # ramp lengths by engine speed for a 0 -> 0.3359375 entry
    for rpm, ld in ((2600.0, 4.0), (4000.0, 4.0), (4400.0, 4.0), (5200.0, 4.0), (6000.0, 4.0), (6600.0, 4.0)):
        e2 = course_emu()
        tgt = lk2(R_ALT, ld, rpm)
        n = 0
        out = 0.0
        while True:
            out, info = step_A(e2, {**warm, LOAD: ld, RPM: rpm, CNT: 0xFFFF, DLY: 0, THR: 100.0}, 'len')
            n += 1
            if out == tgt:
                break
        say(f'  ramp length at {rpm:.0f} rpm, load {ld}: rate {info["rate"]:.7f}/call, target {tgt} on call {n}')
        assert n == math.ceil(tgt / info['rate'] - 1e-9)
        ok()
    # (j) REVIEW: the ramp ends where STEP x n meets the TARGET OF THAT CALL, not after (final cell) / STEP calls.
    #     An entry through a low cell finishes in a few calls; the later rise to the full cell is then DIRECT.
    e3 = course_emu()
    lowc = lk2(R_ALT, 0.73, 4400.0)
    st80 = lk1(R_RAMP, 4400.0)
    assert lowc == 0.0703125 and lowc > rd_f(ROM, C_CC170) and st80 == 80 / 32768.0
    n = 0
    while True:
        out, info = step_A(e3, {**warm, LOAD: 0.73, RPM: 4400.0, CNT: 0xFFFF, DLY: 0}, 'low entry')
        n += 1
        if out == lowc:
            break
        assert info['branch'] == 'ramp' and out < lowc
    assert n == 29 and info['branch'] == 'ramp'
    out, info = step_A(e3, {LOAD: 4.0}, 'low entry, then full load')
    assert info['branch'] == 'direct' and out == 0.3359375 and out - lowc > 100 * st80
    # the other order: the target runs away faster than STEP -- [798C] stays on the ramp, below the map
    e4 = course_emu()
    out, info = step_A(e4, {**warm, LOAD: 0.73, RPM: 4400.0, CNT: 0xFFFF, DLY: 0}, 'low entry 1')
    for i in range(2, 30):
        out, info = step_A(e4, {LOAD: 4.0}, f'runaway {i}')
        assert info['branch'] == 'ramp' and abs(out - i * st80) < 1e-6 and out < 0.3359375
    ok(4)
    say(f'  REVIEW (j): entry through a low cell (4400 rpm, load 0.73, cell {lowc}): ramp over on call {n}; the next '
        f'call at load 4.0 stores 0.3359375 at once (direct, a rise of {0.3359375 - lowc:.4f} in one call).')
    say('              With load 4.0 from the second call on instead, [798C] stays on the STEP line (29 calls checked).')


# ================================================================ A3
def passA3():
    say('==== A3  0x03606C random walks, mode 0: [798C] <= target; excess over the map cell <= the floor ====')
    rng = random.Random(798)
    worst = 0.0
    worst_at = None
    n_calls = 0
    n_above = 0
    for walk in range(30):
        e = course_emu()
        st = {IAM: 1.0, THR: 20.0, PED: 20.0, COMP: 1.0, TCIN: 0.0, BLND: 0.0, MODE: 0, LOAD: 1.0, RPM: 2500.0,
              CNT: 0, DLY: 0}
        for i in range(250):
            r = rng.random()
            if r < 0.5:
                st[LOAD] = min(4.4, max(0.1, st[LOAD] + rng.uniform(-0.35, 0.45)))
                st[RPM] = min(7600.0, max(700.0, st[RPM] + rng.uniform(-250.0, 300.0)))
            if rng.random() < 0.15:
                st[THR] = rng.choice([5.0, 20.0, 45.0, 69.0, 71.5, 73.435, 80.0, 100.0, rng.uniform(0, 100)])
            if rng.random() < 0.05:
                st[IAM] = rng.choice([1.0, 1.0, 0.3, 0.6])
            if rng.random() < 0.05:
                st[COMP] = rng.choice([1.0, 1.0, 0.97, 0.78])
            if rng.random() < 0.08:
                st[DLY] = rng.choice([0, 1250])
                st[CNT] = rng.choice([0, 600, 1250, 0xFFFF])
            out, info = step_A(e, dict(st), f'walk {walk}.{i}', tag='A3')
            n_calls += 1
            tgt = peek(e, TGT, 'f')
            comp = f32(st[COMP])
            assert same(tgt, f_mul(info['m'], comp))
            assert out <= tgt
            floor = max(info['ft'], info['fa'])
            if info['cell'] is not None:
                ref = info['cell'] * comp            # the selected map's own cell, scaled like the target
                ex = out - ref
                if ex > 1e-7:
                    n_above += 1
                    # only the floor can put [798C] above the map cell: the map was zeroed or is below the floor
                    assert floor > 0.0 and st[THR] > 70.0, (st, info)
                    assert out <= floor * comp + 1e-7
                    assert info['cell'] < floor
                if ex > worst:
                    worst, worst_at = ex, (st[LOAD], st[RPM], st[THR], info['cell'], out)
            else:
                assert out == 0.0                    # gate closed
    assert worst <= 0.109375 + 1e-9
    ok(n_calls)
    # the bound is reached: a zero map cell with the throttle floor at its top value and [79A0] = 1
    e = course_emu()
    assert lk2(R_ALT, 0.57, 2000.0) == 0.0 and lk2(R_FSALT, 0.57, 2000.0) == 0.0
    for i in range(40):
        out, info = step_A(e, {IAM: 1.0, THR: 100.0, PED: 100.0, COMP: 1.0, TCIN: 0.0, BLND: 0.0, MODE: 0,
                               LOAD: 0.57, RPM: 2000.0, CNT: 0xFFFF, DLY: 0}, f'max {i}', tag='A3')
    assert out == 0.109375 and info['cell'] == 0.0 and info['branch'] == 'direct'
    ok()
    say(f'  {n_calls} calls in 30 walks: [798C] <= [7990] = max(map, floors) * [79A0] on every call; above the '
        f'selected map cell on {n_above} calls, always with [62DC] > 70 and the cell below the floor')
    say(f'  largest excess over the map cell in the walks: {worst:.7f} at load {worst_at[0]:.2f} rpm '
        f'{worst_at[1]:.0f} throttle {worst_at[2]:.1f} (cell {worst_at[3]:.6f}, [798C] {worst_at[4]:.6f})')
    say('  the bound 0.109375 is reached with a zero cell (load 0.57, 2000 rpm), [62DC] = 100, [79A0] = 1: '
        '[798C] = 0.109375')


# ================================================================ A4
def census_store_scan(targets):
    """every store in every census function whose effective address resolves (literal-pool / propagated base,
    GBR set in the function); a LOWER BOUND.  Returns {address: [(pc, entry)]} for the target bytes."""
    funcs = json.load(open(os.path.join(ROOT, 'disassembly', 'maps', 'function_census.json')))['functions']
    M32 = 0xFFFFFFFF
    hits = {}
    inherit = set()            # functions with a GBR-relative store and no `ldc r0,gbr` of their own
    multi = {}                 # functions that load GBR with more than one value
    loose = set()              # indexed stores: constant base from 0x400 below the targets up to them, index unresolved
    lo_t, hi_t = min(targets), max(targets)
    for f in funcs:
        entry, end = int(f['entry'], 16), int(f['end'], 16)
        st = FC.reg_states(ROM, entry)
        gb = set()
        for (pc, role), R in st.items():
            if entry <= pc < end and FC.u16(ROM, pc) == 0x401E:
                v = R[0]
                gb.add(next(iter(v)) if v is not None and len(v) == 1 else None)
        gbr = next(iter(gb)) if len(gb) == 1 else None
        if len(gb) > 1:
            multi[entry] = gb
        for (pc, role), R in st.items():
            if not (entry <= pc < end):
                continue
            w = FC.u16(ROM, pc)
            op, n, m, d = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF
            cand = []

            def S1(reg, off=0):
                return None if R[reg] is None else [(x + off) & M32 for x in R[reg]]

            def S2(a, b):
                return None if R[a] is None or R[b] is None else [(x + y) & M32 for x in R[a] for y in R[b]]
            if op == 0x2 and d in (0, 1, 2):
                cand = [(S1(n), 1 << d)]
            elif op == 0x2 and d in (4, 5, 6):
                cand = [(S1(n, -(1 << (d - 4))), 1 << (d - 4))]
            elif op == 0x1:
                cand = [(S1(n, d * 4), 4)]
            elif op == 0x8 and n == 0x0:
                cand = [(S1(m, d), 1)]
            elif op == 0x8 and n == 0x1:
                cand = [(S1(m, d * 2), 2)]
            elif op == 0x0 and d in (4, 5, 6):
                cand = [(S2(0, n), 1 << (d - 4))]
                for b, i in ((R[n], R[0]), (R[0], R[n])):
                    if b is not None and i is None:
                        loose.update((pc, x) for x in b if lo_t - 0x400 <= x <= hi_t)
            elif op == 0xC and n in (0, 1, 2):
                if not gb:
                    inherit.add(entry)
                cand = [(None if gbr is None else [(gbr + (w & 0xFF) * (1 << n)) & M32], 1 << n)]
            elif op == 0xC and n in (0xD, 0xE, 0xF):
                if not gb:
                    inherit.add(entry)
                cand = [(None if gbr is None or R[0] is None else [(gbr + x) & M32 for x in R[0]], 1)]
            elif op == 0xF and d == 0xA:
                cand = [(S1(n), 4)]
            elif op == 0xF and d == 0xB:
                cand = [(S1(n, -4), 4)]
            elif op == 0xF and d == 0x7:
                cand = [(S2(0, n), 4)]
                for b, i in ((R[n], R[0]), (R[0], R[n])):
                    if b is not None and i is None:
                        loose.update((pc, x) for x in b if lo_t - 0x400 <= x <= hi_t)
            elif op == 0x4 and (w & 0xFF) == 0x1B:
                cand = [(S1(n), 1)]
            for addrs, width in cand:
                if addrs is None:
                    continue
                for a in addrs:
                    for t in targets:
                        if a <= t <= a + width - 1:
                            hits.setdefault(t, []).append((pc, entry))
    census_store_scan.inherit = inherit
    census_store_scan.multi = multi
    census_store_scan.loose = loose
    census_store_scan.callers = {int(f['entry'], 16): [int(c, 16) for c in f['callers']] for f in funcs}
    return hits, len(funcs)


# ---------------------------------------------------------------- second access scan (added in review)
def _s8(x):
    return x - 256 if x & 0x80 else x


def _s12(x):
    return x - 4096 if x & 0x800 else x


def _lin_step(pc, w, R, g, rom):
    """one instruction on the constant state (R: {reg: value}, g: GBR or None); returns (accesses, g).
    accesses: ('W' | 'R' | 'W?' | 'WG?', effective address or None, size).  Loads of longs FROM ROM -- literal
    pools and pointer tables alike -- are followed, so a pointer fetched from a ROM table is a known base."""
    M = 0xFFFFFFFF
    acc = []
    n, m, hi, lo = (w >> 8) & 15, (w >> 4) & 15, w >> 12, w & 15

    def l32(a):
        return int.from_bytes(rom[a:a + 4], 'big')

    def kill(r):
        R.pop(r, None)
    # ---- reads
    if hi == 0x6 and lo in (0, 1, 2) and m in R:
        acc.append(('R', R[m], 1 << lo))
    elif hi == 0x6 and lo in (4, 5, 6) and m in R:
        acc.append(('R', R[m], 1 << (lo - 4)))
    elif hi == 0x0 and lo in (0xC, 0xD, 0xE) and m in R and 0 in R:
        acc.append(('R', (R[m] + R[0]) & M, 1 << (lo - 0xC)))
    elif hi == 0x5 and m in R:
        acc.append(('R', (R[m] + lo * 4) & M, 4))
    elif (w & 0xFF00) == 0x8400 and m in R:
        acc.append(('R', (R[m] + lo) & M, 1))
    elif (w & 0xFF00) == 0x8500 and m in R:
        acc.append(('R', (R[m] + lo * 2) & M, 2))
    elif (w & 0xFF00) in (0xC400, 0xC500, 0xC600) and g is not None:
        sz = 1 << ((w >> 8) & 3)
        acc.append(('R', (g + (w & 0xFF) * sz) & M, sz))
    elif (w & 0xFF00) == 0xCC00 and g is not None and 0 in R:
        acc.append(('R', (g + R[0]) & M, 1))
    elif hi == 0xF and lo in (0x8, 0x9) and m in R:
        acc.append(('R', R[m], 4))
    elif hi == 0xF and lo == 0x6 and m in R and 0 in R:
        acc.append(('R', (R[m] + R[0]) & M, 4))
    # ---- register effects and writes
    if hi == 0xD:                                        # mov.l @(disp,pc),Rn
        R[n] = l32(((pc + 4) & ~3) + (w & 0xFF) * 4)
    elif hi == 0x9:                                      # mov.w @(disp,pc),Rn
        v = int.from_bytes(rom[pc + 4 + (w & 0xFF) * 2:pc + 6 + (w & 0xFF) * 2], 'big')
        R[n] = (v - 0x10000 if v & 0x8000 else v) & M
    elif hi == 0xE:                                      # mov #imm,Rn
        R[n] = _s8(w & 0xFF) & M
    elif hi == 0x7:                                      # add #imm,Rn
        if n in R:
            R[n] = (R[n] + _s8(w & 0xFF)) & M
    elif (w & 0xFF00) == 0xC700:                         # mova
        R[0] = ((pc + 4) & ~3) + (w & 0xFF) * 4
    elif (w & 0xF0FF) == 0x401E:                         # ldc Rn,gbr
        g = R.get(n)
    elif (w & 0xF0FF) == 0x4017:                         # ldc.l @Rn+,gbr
        g = None
    elif hi == 0x5 and m in R and R[m] < 0x100000 - 64:  # mov.l @(disp,Rm),Rn FROM ROM (pointer table)
        R[n] = l32(R[m] + lo * 4)
    elif hi == 0x6 and lo == 2 and m in R and R[m] < 0x100000 - 4:       # mov.l @Rm,Rn from ROM
        R[n] = l32(R[m])
    elif hi == 0x0 and lo == 0xE and m in R and 0 in R and ((R[m] + R[0]) & M) < 0x100000 - 4:
        R[n] = l32((R[m] + R[0]) & M)                    # mov.l @(r0,Rm),Rn from ROM
    elif hi == 0x6 and lo == 0xC and m in R:             # extu.b
        R[n] = R[m] & 0xFF
    elif hi == 0x6 and lo == 0xD and m in R:             # extu.w
        R[n] = R[m] & 0xFFFF
    elif hi == 0x6 and lo == 3:                          # mov Rm,Rn
        if m in R:
            R[n] = R[m]
        else:
            kill(n)
    elif hi == 0x3 and lo == 0xC:                        # add Rm,Rn
        if n in R and m in R:
            R[n] = (R[n] + R[m]) & M
        else:
            kill(n)
    elif hi == 0x2 and lo in (0, 1, 2):                  # mov.x Rm,@Rn
        if n in R:
            acc.append(('W', R[n], 1 << lo))
    elif hi == 0x2 and lo in (4, 5, 6):                  # mov.x Rm,@-Rn
        if n in R:
            R[n] = (R[n] - (1 << (lo - 4))) & M
            acc.append(('W', R[n], 1 << (lo - 4)))
    elif hi == 0x0 and lo in (4, 5, 6):                  # mov.x Rm,@(r0,Rn)
        if n in R and 0 in R:
            acc.append(('W', (R[n] + R[0]) & M, 1 << (lo - 4)))
        elif n in R or 0 in R:
            acc.append(('W?', R.get(n, R.get(0)), 1 << (lo - 4)))
    elif hi == 0x1:                                      # mov.l Rm,@(disp,Rn)
        if n in R:
            acc.append(('W', (R[n] + lo * 4) & M, 4))
    elif (w & 0xFF00) == 0x8000:                         # mov.b r0,@(disp,Rm)
        if m in R:
            acc.append(('W', (R[m] + lo) & M, 1))
    elif (w & 0xFF00) == 0x8100:                         # mov.w r0,@(disp,Rm)
        if m in R:
            acc.append(('W', (R[m] + lo * 2) & M, 2))
    elif (w & 0xFF00) in (0xC000, 0xC100, 0xC200):       # mov.x r0,@(disp,gbr)
        sz = 1 << ((w >> 8) & 3)
        acc.append(('W', (g + (w & 0xFF) * sz) & M, sz) if g is not None else ('WG?', None, sz))
    elif (w & 0xFF00) in (0xCD00, 0xCE00, 0xCF00):       # and.b / xor.b / or.b #imm,@(r0,gbr)
        if g is not None and 0 in R:
            acc.append(('W', (g + R[0]) & M, 1))
        elif g is not None:
            acc.append(('W?', g, 1))
        else:
            acc.append(('WG?', None, 1))
    elif hi == 0xF and lo == 0xA:                        # fmov.s FRm,@Rn
        if n in R:
            acc.append(('W', R[n], 4))
    elif hi == 0xF and lo == 0xB:                        # fmov.s FRm,@-Rn
        if n in R:
            R[n] = (R[n] - 4) & M
            acc.append(('W', R[n], 4))
    elif hi == 0xF and lo == 0x7:                        # fmov.s FRm,@(r0,Rn)
        if n in R and 0 in R:
            acc.append(('W', (R[n] + R[0]) & M, 4))
        elif n in R:
            acc.append(('W?', R[n], 4))
    elif (w & 0xF0FF) in (0x4002, 0x4012, 0x4022, 0x4003, 0x4013, 0x4023, 0x4033, 0x4043):   # sts.l / stc.l ..,@-Rn
        if n in R:
            R[n] = (R[n] - 4) & M
    elif hi == 0x4 and (w & 0xFF) == 0x1B:               # tas.b @Rn
        if n in R:
            acc.append(('W', R[n], 1))
    else:                                                # anything else that writes Rn drops its constant
        if hi == 0x6 and lo in (4, 5, 6):                # mov.x @Rm+,Rn
            if m in R and m != n:
                R[m] = (R[m] + (1 << (lo - 4))) & M
            kill(n)
        elif hi == 0xF and lo == 0x9:                    # fmov.s @Rm+,FRn
            if m in R:
                R[m] = (R[m] + 4) & M
        elif hi == 0x6 or hi == 0x5 or (hi == 0x0 and lo in (0xC, 0xD, 0xE)):
            kill(n)
        elif (w & 0xFF00) in (0x8400, 0x8500, 0xC400, 0xC500, 0xC600, 0xC900, 0xCA00, 0xCB00):
            kill(0)
        elif hi == 0x3 and lo in (0x4, 0x5, 0x7, 0x8, 0xA, 0xB, 0xD, 0xE, 0xF):
            kill(n)
        elif hi == 0x2 and lo in (0x7, 0x9, 0xA, 0xB, 0xD, 0xE, 0xF):
            kill(n)
        elif hi == 0x4 and (w & 0xFF) not in (0x0B, 0x2B, 0x0E, 0x1E, 0x2E, 0x07, 0x17, 0x27, 0x06, 0x16, 0x26,
                                              0x0A, 0x1A, 0x2A, 0x5A, 0x6A, 0x11, 0x15):
            kill(n)
        elif hi == 0x0 and (w & 0xFF) in (0x29, 0x02, 0x12, 0x22, 0x0A, 0x1A, 0x2A, 0x5A, 0x6A):
            kill(n)
    return acc, g


def _lin_flow(pc, w):
    """(successors, has delay slot, is call)"""
    hi = w >> 12
    if w in (0x000B, 0x002B) or (w & 0xF0FF) in (0x402B, 0x0023):      # rts / rte / jmp / braf
        return [], True, False
    if hi == 0xA:                                                      # bra
        return [pc + 4 + 2 * _s12(w & 0xFFF)], True, False
    if hi == 0xB or (w & 0xF0FF) in (0x400B, 0x0003):                  # bsr / jsr / bsrf
        return [pc + 4], True, True
    if (w & 0xFF00) in (0x8900, 0x8B00):                               # bt / bf
        return [pc + 2, pc + 4 + 2 * _s8(w & 0xFF)], False, False
    if (w & 0xFF00) in (0x8D00, 0x8F00):                               # bt/s / bf/s
        return [pc + 4, pc + 4 + 2 * _s8(w & 0xFF)], True, False
    return [pc + 2], False, False


_LIN = {}


def linear_access_scan(rom=ROM):
    """SECOND access scan, independent of census_store_scan (it is the adversarial reviewer's scanner, re-read
    and adopted in the third decode): its own branch decoder and a worklist of (pc, constants) over each census
    function's extent; a join keeps up to 12 distinct states per pc; a call drops r0-r7 and keeps GBR.  Every
    resolved STORE and READ of RAM is returned.  Still a LOWER BOUND: a base from a stack slot, an argument
    register or run-time arithmetic is not resolved."""
    if id(rom) in _LIN:
        return _LIN[id(rom)]
    funcs = json.load(open(os.path.join(ROOT, 'disassembly', 'maps', 'function_census.json')))['functions']
    stores, reads, inherit = {}, {}, set()
    for f in funcs:
        entry, end = int(f['entry'], 16), int(f['end'], 16)
        seen = {}
        work = [(entry, {}, None)]
        while work:
            pc, R, g = work.pop()
            if not (entry <= pc < end):
                continue
            key = (tuple(sorted(R.items())), g)
            if key in seen.get(pc, ()) or len(seen.get(pc, ())) >= 12:
                continue
            seen.setdefault(pc, set()).add(key)
            w = int.from_bytes(rom[pc:pc + 2], 'big')
            succ, delay, iscall = _lin_flow(pc, w)
            R2, g2 = dict(R), g
            if delay:                                    # the branch itself touches no memory; run its slot
                ws = int.from_bytes(rom[pc + 2:pc + 4], 'big')
                acc, g2 = _lin_step(pc + 2, ws, R2, g2, rom)
                at = pc + 2
                if iscall:
                    for r in range(8):
                        R2.pop(r, None)
            else:
                acc, g2 = _lin_step(pc, w, R2, g2, rom)
                at = pc
            for kind, ea, sz in acc:
                if kind == 'WG?':
                    inherit.add(entry)
                elif kind in ('W', 'R') and ea is not None and ea >= 0xFFFF0000:
                    d = stores if kind == 'W' else reads
                    for b in range(sz):
                        d.setdefault(ea + b, set()).add((at, entry))
            for t in succ:
                work.append((t, dict(R2), g2))
    _LIN[id(rom)] = (stores, reads, inherit, len(funcs))
    return _LIN[id(rom)]


def lin_sites(d, a, n=1):
    """instruction addresses in a linear_access_scan dict that touch any of the n bytes at a"""
    out = set()
    for b in range(n):
        out |= {pc for pc, _ in d.get(a + b, ())}
    return out


def gbr_of(entry):
    st = FC.reg_states(ROM, entry)
    return {next(iter(R[0])) if R[0] is not None and len(R[0]) == 1 else None
            for (pc, role), R in st.items() if FC.u16(ROM, pc) == 0x401E}


def passA4():
    say('==== A4  byte [79C6] == 1 / 2 (override paths) and the search for a writer ====')
    e = course_emu()
    base = {IAM: 1.0, THR: 30.0, PED: 30.0, COMP: 1.0, TCIN: 0.0, BLND: 0.0, LOAD: 3.22, RPM: 3300.0,
            CNT: 0xFFFF, DLY: 0}
    for i in range(115):
        out, info = step_A(e, {**base, MODE: 0} if i == 0 else {}, f'pre {i}')
    assert out == 0.3359375
    # mode 1: [798C] = [79B8], whatever the map; [7990] is NOT written
    out, info = step_A(e, {MODE: 1, OV1: 0.7}, 'mode1')
    assert out == f32(0.7) and info['branch'] == 'mode1' and peek(e, TGT, 'f') == 0.3359375
    out, info = step_A(e, {OV1: -0.25, CNT: 0, DLY: 1250}, 'mode1 gate closed')
    assert out == -0.25 and info['path'] == 'gate-closed'
    # mode 2: [798C] = [79BC] + [7994] * [79A0]
    out, info = step_A(e, {MODE: 2, OV2: 0.05, CNT: 0xFFFF, DLY: 0}, 'mode2')
    assert same(out, f_fmac(0.3359375, 1.0, f32(0.05))) and abs(out - 0.3859375) < 1e-6
    out, info = step_A(e, {COMP: 0.5}, 'mode2 comp')
    assert abs(out - (0.05 + 0.3359375 * 0.5)) < 1e-6
    # back to mode 0: [798C] != old [7990] -> ramp branch: min([798C] + rate, target)
    out, info = step_A(e, {MODE: 0, COMP: 1.0}, 'back to 0')
    assert info['branch'] == 'ramp' and out <= peek(e, TGT, 'f')
    ok(6)
    say('  mode 1: [798C] = [79B8] (0.7 and -0.25 stored as given, gate ignored); mode 2: [798C] = [79BC] + '
        '[7994]*[79A0]; neither is bounded by the map')
    # the search: no store resolves to the three cells, no pool / data word names them
    targets = [A(0x79C6)] + [A(0x79B8) + i for i in range(8)]
    hits, nfun = census_store_scan(targets + [A(0x79C4), A(0x79C7), A(0x798C), A(0x79A0)])
    for t in targets:
        assert t not in hits, (hex(t), hits.get(t))
    assert sorted({pc for pc, _ in hits[A(0x79C4)]}) == [0x03672E, 0x03682C]        # the scan does see neighbours
    assert sorted({pc for pc, _ in hits[A(0x79C7)]}) == [0x036830]
    assert sorted({pc for pc, _ in hits[A(0x798C)]}) == [0x03603E, 0x03621E, 0x036236, 0x036270, 0x036306]
    assert sorted({pc for pc, _ in hits[A(0x79A0)]}) == [0x036976]
    ok(len(targets) + 4)
    # the only two functions that store GBR-relative without loading GBR themselves run under their single
    # caller's GBR, which is nowhere near the block
    assert census_store_scan.inherit == {0x092E2C, 0x0942B4}, [hex(x) for x in census_store_scan.inherit]
    assert census_store_scan.callers[0x092E2C] == [0x091AA4] and gbr_of(0x091AA4) == {0xFFFFAC68}
    assert census_store_scan.callers[0x0942B4] == [0x092F1A] and gbr_of(0x092F1A) == {0xFFFF3480}
    # functions that load GBR with several values (their GBR stores are not resolved above): every value is above
    # the block, and a GBR displacement is never negative.  REVIEW: the lowest is 0xFFFF8378 ITSELF (ldc at
    # 04D90E in 0x04D3D2), so the wording is "at or above 0xFFFF8378".
    mg = census_store_scan.multi
    assert sorted(mg) == [0x04CF5E, 0x04D3D2, 0x04DC78, 0x05F316], [hex(x) for x in mg]
    assert all(v is not None and v > A(0x79C7) for vs in mg.values() for v in vs)
    assert min(v for vs in mg.values() for v in vs) == A(0x8378) and A(0x8378) in mg[0x04D3D2]
    # indexed stores with a constant base up to 0x400 below the block and an unresolved index: two clear loops,
    # 41 floats from 0xFFFF7630 (031CF2: mov #41,r4) and 29 floats from 0xFFFF7734 (032AE6: mov #29,r4)
    assert census_store_scan.loose == {(0x031CF8, A(0x7630)), (0x032AEC, A(0x7734))}, census_store_scan.loose
    assert rd_h(ROM, 0x031CF2) == 0xE429 and rd_h(ROM, 0x032AE6) == 0xE41D
    assert A(0x7630) + 4 * 41 <= A(0x79B8) and A(0x7734) + 4 * 29 <= A(0x79B8)
    ok(8)
    pat = 0
    for t in targets:
        lo16 = t & 0xFFFF
        p4 = bytes([0xFF, 0xFF, lo16 >> 8, lo16 & 0xFF])
        p3 = bytes([0xFF, lo16 >> 8, lo16 & 0xFF])
        for name, rom in REVS:
            assert rom.find(p4) < 0 and rom.find(p3) < 0, (name, hex(t))
            pat += 2
    ok(pat)
    # the three stores of find_writers' kind near 0x035D82 are literal-pool longs, not code
    assert [rd_l(ROM, a) for a in (0x035D80, 0x035D84)] == [0x000CC138, 0x000CC134]
    ok()
    say(f'  store scan of {nfun} census functions (bases propagated from each entry, GBR per function): no store '
        f'to byte [79C6] or to [79B8]..[79BF];')
    say('  no 4-byte (FFFF79xx) or 3-byte (FF79xx) pattern for them anywhere in the stock / 20.19c / 20.19e images.')
    say('  The two functions that store GBR-relative under an inherited GBR (0x092E2C, 0x0942B4) run with their only')
    say('  caller\'s GBR 0xFFFFAC68 / 0xFFFF3480; the four functions that load several GBR values use only values')
    say('  at or above 0xFFFF8378 (0x04D3D2 loads 0xFFFF8378 itself at 04D90E).')
    # ---- REVIEW: the second scan (own CFG walk; loads from ROM pointer tables followed), stores AND reads
    stores, reads, inh2, nfun2 = linear_access_scan()
    assert nfun2 == nfun and inh2 == {0x092E2C, 0x0942B4}
    for t in targets:
        assert t not in stores, (hex(t), stores.get(t))
    blk = {}
    for a in range(A(0x79B0), A(0x79C8)):
        for pc, _ in stores.get(a, ()):
            blk.setdefault(pc, set()).add(a)
    want_blk = {0x03633E: 0x79C2, 0x036356: 0x79C2, 0x036380: 0x79C0, 0x036392: 0x79C2, 0x0363C2: 0x79C2,
                0x0363CA: 0x79C0, 0x0363DE: 0x79C2, 0x03640A: 0x79C0, 0x03640E: 0x79C0,       # 0x036322
                0x03672E: 0x79C4, 0x03682C: 0x79C4, 0x036830: 0x79C7,                         # 0x03643A
                0x03687A: 0x79B4, 0x036912: 0x79B0}                                           # 0x036848
    assert {pc: min(v) for pc, v in blk.items()} == {pc: A(a) for pc, a in want_blk.items()}, blk
    assert lin_sites(reads, A(0x79C6)) == {0x0361EC}
    assert lin_sites(reads, A(0x79B8), 4) == {0x036218} and lin_sites(reads, A(0x79BC), 4) == {0x036226}
    ok(len(targets) + 5)
    # the ROM table of RAM pointers 0x06394C..0x063B1F (117 longs, loaded by the 0x0315xx..0x035Fxx functions):
    # a store through a pointer fetched from it is invisible to a literal-pool scan; the second scan follows them
    PT_LO, PT_HI = 0x06394C, 0x063B20
    ents = [rd_l(ROM, a) for a in range(PT_LO, PT_HI, 4)]
    assert len(ents) == 117 and all(x >> 16 == 0xFFFF for x in ents)
    assert rd_l(ROM, PT_LO - 4) >> 16 != 0xFFFF and rd_l(ROM, PT_HI) >> 16 != 0xFFFF
    assert all(r[PT_LO:PT_HI] == ROM[PT_LO:PT_HI] for _, r in REVS)
    assert max(ents) == A(0x7988) and rd_l(ROM, 0x063B10) == A(0x7988)      # highest pointer: 0x30 below [79B8]
    assert not any(A(0x79B8) <= x <= A(0x79C7) for x in ents)
    assert ents[-8:] == [A(x) for x in (0x318C, 0x7944, 0x794A, 0x794C, 0x7988, 0x7950, 0x794E, 0x794F)]
    # that highest pointer is fetched at 035AF6 (mov.l @(16,r13),r6, r13 = 0x063B00) and READ as a word at 035AF8
    assert rd_h(ROM, 0x035AF6) == 0x56D4 and rd_h(ROM, 0x035AF8) == 0x6661
    assert 0x035AF8 in lin_sites(reads, A(0x7988), 2)
    ok(6)
    say(f'  REVIEW, second scan ({nfun2} functions, own CFG walk, ROM pointer-table loads followed): the stores into')
    say('  0xFFFF79B0..0xFFFF79C7 are [79C0] / [79C2] (0x036322), [79C4] / [79C7] (0x03643A), [79B0] / [79B4] (0x036848)')
    say('  and nothing else; [79C6] is read at 0361EC only, [79B8] at 036218 only, [79BC] at 036226 only.  The ROM')
    say('  pointer table 0x06394C..0x063B1F (117 RAM pointers, identical in the three revs) tops out at 0xFFFF7988,')
    say('  which is fetched at 035AF6 and read as a word.  BOTH scans are LOWER BOUNDS: a base from a stack slot, an')
    say('  argument register or run-time arithmetic is not resolved.  "No writer FOUND", not "no writer".')


# ================================================================ A5  0x03643A
E_RPM, E_THR, E_ECT, E_SPD, E_6898, E_LOAD = A(0x6624), A(0x62DC), A(0x6350), A(0x65FC), A(0x6898), A(0x63F8)
B_65C5, B_5E94, B_6810, B_5E92, B_5E93, B_5DB5 = A(0x65C5), A(0x5E94), A(0x6810), A(0x5E92), A(0x5E93), A(0x5DB5)
H_7A00, H_7A01, H_7A02, H_7A03, H_7A04, H_7A05, H_7A06 = (A(0x7A00), A(0x7A01), A(0x7A02), A(0x7A03), A(0x7A04),
                                                          A(0x7A05), A(0x7A06))
H_79FC, H_79FD, W_79EE, W_79F0, F_79A4, F_79A8, B_79C7 = (A(0x79FC), A(0x79FD), A(0x79EE), A(0x79F0), A(0x79A4),
                                                          A(0x79A8), A(0x79C7))
CELLS_D = {E_RPM: 'f', E_THR: 'f', E_ECT: 'f', E_SPD: 'f', E_6898: 'f', E_LOAD: 'f', F_79A4: 'f', F_79A8: 'f',
           B_65C5: 'b', B_5E94: 'b', B_6810: 'b', B_5E92: 'b', B_5E93: 'b', B_5DB5: 'b',
           H_7A00: 'b', H_7A01: 'b', H_7A02: 'b', H_7A04: 'b', H_7A05: 'b', H_7A06: 'b', H_79FC: 'b', H_79FD: 'b',
           W_79EE: 'w', W_79F0: 'w'}


def m_03643A(S, rom=ROM):
    g = lambda a: S[a][1]
    W = {}
    rpm, thr, ect, spd, x98, load = g(E_RPM), g(E_THR), g(E_ECT), g(E_SPD), g(E_6898), g(E_LOAD)
    flag = 1 if (g(B_65C5) & 0xFF) == 1 else 0                 # 0x022CF4
    if flag == 1:                                              # 03648A cmp/eq #1 ; bf/s 0x0364DC
        sel = g(B_6810) & 0xFF
        pairs = {1: (0x0CC180, 0x0CC184), 2: (0x0CC188, 0x0CC18C), 3: (0x0CC190, 0x0CC194),
                 4: (0x0CC198, 0x0CC19C), 5: (0x0CC1A0, 0x0CC1A4)}
    else:
        a, b = g(B_5E92) & 0xFF, g(B_5E93) & 0xFF              # 0364DC-0364E4: the smaller of the two
        sel = b if a >= b else a
        pairs = {1: (0x0CC1B0, 0x0CC1B4), 2: (0x0CC1B8, 0x0CC1BC), 3: (0x0CC1C0, 0x0CC1C4),
                 4: (0x0CC1C8, 0x0CC1CC), 5: (0x0CC1D0, 0x0CC1D4)}
    lo_a, hi_a = pairs.get(sel, (0x0CC1A8, 0x0CC1AC))

    def hyst(cell, x, hi, lo):                                 # 1 if !(hi > x); 0 if lo > x; else unchanged
        if not (hi > x):
            W[cell] = ('b', 1)
        elif lo > x:
            W[cell] = ('b', 0)
    hyst(H_7A00, rpm, rd_f(rom, hi_a), rd_f(rom, lo_a))
    hyst(H_7A01, thr, rd_f(rom, 0x0CC1E8), rd_f(rom, 0x0CC1E4))
    hyst(H_7A02, thr, rd_f(rom, 0x0CC1F0), rd_f(rom, 0x0CC1EC))
    hyst(H_7A04, spd, rd_f(rom, 0x0CC1F8), rd_f(rom, 0x0CC1F4))
    hyst(H_7A05, x98, rd_f(rom, 0x0CC1E0), rd_f(rom, 0x0CC1DC))
    hyst(H_7A06, load, rd_f(rom, 0x0CC208), rd_f(rom, 0x0CC204))
    t = rd_f(rom, 0x0CC210) if rd_f(rom, 0x0CC20C) > rpm else rd_f(rom, 0x0CC214)
    hyst(H_79FC, g(F_79A4), t, f_sub(t, rd_f(rom, 0x0CC218)))
    hyst(H_79FD, g(F_79A8), rd_f(rom, 0x0CC220), rd_f(rom, 0x0CC21C))
    cur = lambda c: (W[c][1] if c in W else g(c)) & 0xFF
    ee = m_sat16(g(W_79EE), 1) if cur(H_7A06) == 1 else 0     # 0366D0-0366E2
    f0 = m_sat16(g(W_79F0), 1) if cur(H_79FC) == 1 else 0     # 0366E4-0366F6
    W[W_79EE] = ('w', ee)
    W[W_79F0] = ('w', f0)
    if flag == 0:                                              # 0366F8 tst r14,r14 ; bf/s 0x036718
        b = cur(H_7A01) if cur(H_7A05) == 0 else cur(H_7A02)
        r6 = 1 if b == 1 else 0
    else:
        r6 = 1 if thr > rd_f(rom, 0x0CC1D8) else 0             # 03671C fcmp/gt fr8,fr13
    W[H_7A03] = ('b', r6)
    if r6 == 1:
        W[DLY] = ('w', 0)
        W[B_79C7] = ('b', 1)
        why = '7A03'
    else:
        if rd_f(rom, 0x0CC17C) > ect:
            d, why = 0, 'cold'
        elif cur(H_7A00) == 1:
            d, why = 0, '7A00'
        elif cur(H_7A04) == 1:
            d, why = 0, '7A04'
        elif cur(H_7A06) == 1 and ee >= rd_h(rom, 0x0CBC5A):
            d, why = 0, '7A06+count'
        elif cur(H_79FC) == 1 and f0 >= rd_h(rom, 0x0CBC64):
            d, why = 0, '79FC+count'
        elif cur(H_79FD) == 1:
            d, why = 0, '79FD'
        elif (g(B_5DB5) & 0xFF) == 3 and rd_h(rom, 0x0CBC5C) != 0:
            d, why = rd_h(rom, 0x0CBC5C), 'CBC5C'
        elif flag == 1:
            d, why = rd_h(rom, 0x0CBC62), 'CBC62'
        elif (g(B_5E94) & 0xFF) == 0:
            d, why = rd_h(rom, 0x0CBC60), 'CBC60'
        else:
            d, why = rd_h(rom, 0x0CBC5E), 'CBC5E'
        W[DLY] = ('w', d)
        W[B_79C7] = ('b', 0)
    return W, why


def rand_state_D(rng):
    S = {
        E_RPM: ('f', rng.choice([rng.uniform(500, 7000), 3400.0, 3500.0, 3450.0, 6000.0, 6100.0, 4800.0])),
        E_THR: ('f', rng.choice([rng.uniform(0, 100), 42.0, 42.5, 90.0, 90.5, 91.0, 95.0])),
        E_ECT: ('f', rng.choice([rng.uniform(-40, 110), -12.0, -12.5, 90.0, 90.0])),
        E_SPD: ('f', rng.choice([rng.uniform(0, 200), 60.0, 60.0, 141.0, 143.0, 145.0])),
        E_6898: ('f', rng.choice([rng.uniform(600, 800), 691.0, 695.0, 700.0, 760.0])),
        E_LOAD: ('f', rng.choice([rng.uniform(0.2, 5.0), 1.15, 1.2, 1.25, 0.8, 0.8])),
        F_79A4: ('f', rng.choice([rng.uniform(300, 1200), 930.0, 929.0, 600.0, 600.0])),
        F_79A8: ('f', rng.choice([rng.uniform(300, 12000), 10000.0, 600.0, 600.0])),
        B_65C5: ('b', rng.choice([0, 1, 1, 2])),
        B_5E94: ('b', rng.choice([0, 0, 4, 1])),
        B_6810: ('b', rng.choice([0, 1, 2, 3, 4, 5, 6])),
        B_5E92: ('b', rng.choice([0, 1, 2, 3, 4, 5, 6])),
        B_5E93: ('b', rng.choice([0, 1, 2, 3, 4, 5, 6])),
        B_5DB5: ('b', rng.choice([0, 0, 3, 1])),
        W_79EE: ('w', rng.choice([0, 100, 199, 200, 312, 313, 0xFFFE, 0xFFFF])),
        W_79F0: ('w', rng.choice([0, 5, 0xFFFF])),
    }
    for c in (H_7A00, H_7A01, H_7A02, H_7A04, H_7A05, H_7A06, H_79FC, H_79FD):
        S[c] = ('b', rng.choice([0, 0, 0, 1]))
    return S


def passA5():
    say('==== A5  0x03643A (writer of word [79C4] and byte [79C7]): one call, shipped / stock / counterfactual ====')
    for a, nm in ((0x0CBC5A, 'u16 0x0CBC5A'), (0x0CBC5C, 'u16 0x0CBC5C'), (0x0CBC5E, 'u16 0x0CBC5E'),
                  (0x0CBC60, 'u16 0x0CBC60'), (0x0CBC62, 'u16 0x0CBC62'), (0x0CBC64, 'u16 0x0CBC64')):
        say(f'  {nm}: {[rd_h(r, a) for _, r in REVS]}')
    assert [rd_h(r, 0x0CBC62) for _, r in REVS] == [750, 0, 0]
    assert [rd_h(r, 0x0CBC5E) for _, r in REVS] == [1250] * 3 and [rd_h(r, 0x0CBC60) for _, r in REVS] == [1250] * 3
    assert [rd_h(r, 0x0CBC5C) for _, r in REVS] == [0] * 3 and [rd_h(r, 0x0CBC5A) for _, r in REVS] == [313, 200, 200]
    assert [round(rd_f(r, 0x0CC1D8), 3) for _, r in REVS] == [91.0, 42.0, 42.0]
    ok(5)
    romC = patched(ROM, {0x0CBC5C: struct.pack('>H', 500)})
    rng = random.Random(3643)
    why_seen = {}
    vals = {}
    for name, rom, n in (('20.19c', ROM, 1500), ('stock', STOCK, 700), ('CBC5C=500', romC, 500)):
        for i in range(n):
            S = rand_state_D(rng)
            e = new_emu(rom, S)
            call(e, 0x03643A, 'D')
            W, why = m_03643A(S, rom)
            check_writes(e, W, f'A5 {name} #{i}')
            check_reads(e, S, f'A5 {name} #{i}')
            why_seen[(name, why)] = why_seen.get((name, why), 0) + 1
            vals.setdefault(name, set()).add(W[DLY][1])
            if (S[B_65C5][1] & 0xFF) == 1:
                vals.setdefault(name + ' FLAG', set()).add(W[DLY][1])
    for k in sorted(why_seen):
        say(f'  {k[0]:10s} {k[1]:11s} {why_seen[k]:4d} cases')
    n = assert_coverage(0x03643A, ['D'], '0x03643A')
    say(f'  all {n} CFG instruction addresses of 0x03643A executed')
    say(f'  values of word [79C4] stored: 20.19c {sorted(vals["20.19c"])}  stock {sorted(vals["stock"])}  '
        f'CBC5C=500 copy {sorted(vals["CBC5C=500"])}')
    assert vals['20.19c'] == {0, 1250} and vals['stock'] == {0, 750, 1250} and vals['CBC5C=500'] == {0, 500, 1250}
    # with byte [65C5] == 1 (its value on this ROM, pass A7) 20.19c ALWAYS stores 0; stock stores 0 or 750
    assert vals['20.19c FLAG'] == {0} and vals['stock FLAG'] == {0, 750}
    say(f'  with byte [65C5] == 1: 20.19c stores {sorted(vals["20.19c FLAG"])} in every case, stock '
        f'{sorted(vals["stock FLAG"])}')
    ok(5)


# ================================================================ A6  coupled course
def passA6():
    say('==== A6  coupled course: ROM 0x03643A + 0x036322 (+0x036978) + 0x03606C, one of each per pass ====')
    say('  (the runners differ -- 0x049CF0, 0x04907C, 0x04AA58 -- and their rates are not established; one call of')
    say('   each per pass is an ILLUSTRATION of the sequence.  [79A0] = 1.0; the 0x036848 outputs [79A4] / [79A8] are')
    say('   held at 600 except where a course sets [79A4] -- 0x036848 itself is not decoded here)')

    def run(rom, flag65c5, seq, label, a4=None):
        e = new_emu(rom)
        for a, k in list(CELLS_A.items()) + list(CELLS_D.items()):
            put(e, a, k, 0)
        for a in (MAPV, FLT, FLA, RATE, ZV, A(0x79CC), A(0x79D0), A(0x7348), A(0x63C4)):
            put(e, a, 'f', 0.0)
        for a in (A(0x79C0), A(0x79E8), A(0x79EA), A(0x79EC)):
            put(e, a, 'w', 0)
        for a in (A(0x79F3), A(0x79F4), A(0x79FE), A(0x79FF), A(0x79C8), A(0x7C68), H_7A03, B_79C7):
            put(e, a, 'b', 0)
        fixed = {E_ECT: 90.0, E_SPD: 60.0, E_6898: 760.0, F_79A4: 600.0, F_79A8: 600.0, IAM: 1.0, PED: 50.0,
                 TCIN: 0.0, BLND: 0.0, COMP: 1.0}
        for a, v in fixed.items():
            put(e, a, 'f', v)
        put(e, B_65C5, 'b', flag65c5)
        put(e, B_6810, 'b', 3)
        put(e, B_5E92, 'b', 3)
        put(e, B_5E93, 'b', 3)
        put(e, A(0x63C4), 'f', 5.0)
        trace = []
        for i, (thr, load, rpm, bpw) in enumerate(seq):
            put(e, THR, 'f', thr)
            put(e, LOAD, 'f', load)
            put(e, RPM, 'f', rpm)
            put(e, A(0x7348), 'f', bpw)
            if a4 is not None:
                put(e, F_79A4, 'f', a4(i))
            for entry in (0x03605E, 0x03605A):                 # delay word (0x03643A), counter (0x036322)
                e.gbr = 0xFFFF0ABC
                e.call(entry, regs=dict(SENT_R), fregs=dict(SENT_F))
            out, info = step_A(e, {}, f'{label} {i}', rom=rom, tag='A6')
            trace.append((i, peek(e, DLY, 'w'), peek(e, CNT, 'w'), info['gate'], info['branch'], out,
                          peek(e, TGT, 'f'), peek(e, H_79FC, 'b'), peek(e, A(0x79F3), 'b'), peek(e, A(0x79C0), 'w')))
        return trace

    cruise = (20.0, 0.8, 3000.0, 2000.0)          # [62DC] and [7348] below the 0x036978 thresholds; map cell 0
    wot = (95.0, 3.22, 3300.0, 9000.0)
    part = (60.0, 1.1, 4400.0, 9000.0)            # [7348] above its threshold; load below 0x0CC204, throttle < 91
    c_part = lk2(R_ALT, 1.1, 4400.0)
    assert c_part > rd_f(ROM, C_CC170)
    # (1) 20.19c with byte [65C5] == 1 (the value on this ROM, pass A7): the delay word is 0 on every pass
    tr = run(ROM, 1, [cruise] * 5 + [wot] * 130 + [cruise] * 3, '20.19c flag1')
    assert all(t[1] == 0 and t[2] == 0xFFFF and t[3] for t in tr)
    assert tr[4][5] == 0.0 and tr[5][4] == 'ramp' and tr[5][5] > 0.0
    first_full = next(t[0] for t in tr if t[5] == 0.3359375)
    assert first_full == 5 + 110 and tr[135][5] == 0.0
    say(f'  20.19c, [65C5] == 1: [79C4] = 0 on every pass, [79C2] = 0xFFFF, gate open even at cruise (map cell 0 -> '
        f'[798C] 0); WOT at pass 5 -> ramp, target on pass {first_full} (111th call); back to cruise -> 0 at once')
    tr = run(ROM, 1, [cruise] * 5 + [part] * 80, '20.19c flag1 part')
    assert all(t[1] == 0 and t[3] for t in tr) and tr[5][4] == 'ramp'
    say('  20.19c, [65C5] == 1, throttle 60: no delay either -- the ramp starts on the pass the map cell is non-zero')
    # (2) stock with byte [65C5] == 1: delay word 0x0CBC62 = 750; the counter must reach it
    s_part = (60.0, 1.5, 3300.0, 9000.0)
    c_sp = lk2(R_ALT, 1.5, 3300.0, STOCK)
    assert c_sp > rd_f(STOCK, C_CC170)
    tr = run(STOCK, 1, [cruise] * 5 + [s_part] * 900, 'stock flag1 part')
    opens = next(t[0] for t in tr if t[3])
    assert tr[10][1] == 750 and not tr[10][3] and tr[10][5] == 0.0
    assert tr[opens][2] == 750 and tr[opens - 1][2] == 749 and opens == 5 + 750
    assert all(t[5] == 0.0 for t in tr[:opens])
    say(f'  stock, [65C5] == 1, throttle 60: [79C4] = 750; [79C2] restarts at 0 on pass 5 and counts 1 per pass; gate '
        f'opens on pass {opens}; [798C] = 0 until then, then the ramp to {c_sp:.6f}')
    # (3) stock: [79A4] reaching 930 (0x0CC210) sets byte [79FC]; with word 0x0CBC64 = 0 the delay word is zeroed on
    #     that pass and the gate opens -- the "930 trip" acts on the open-loop gate
    tr = run(STOCK, 1, [cruise] * 5 + [s_part] * 60, 'stock trip', a4=lambda i: 950.0 if i >= 30 else 600.0)
    assert tr[29][1] == 750 and not tr[29][3] and tr[29][7] == 0
    assert tr[30][7] == 1 and tr[30][1] == 0 and tr[30][3] and tr[30][4] == 'ramp' and tr[30][5] > 0.0
    say('  stock, [65C5] == 1: [79A4] = 950 on pass 30 -> byte [79FC] = 1 -> [79C4] = 0 -> gate open and ramp on that '
        'pass (the delay of 750 is cancelled)')
    # (4) stock WOT: [62DC] > 0x0CC1D8 (91) -> byte [7A03] -> delay 0
    tr = run(STOCK, 1, [cruise] * 5 + [wot] * 10, 'stock wot')
    assert tr[4][1] == 750 and tr[5][1] == 0 and tr[5][3] and tr[5][4] == 'ramp'
    say('  stock, [65C5] == 1, throttle 95: byte [7A03] = 1 -> [79C4] = 0 on that pass -> gate open, ramp starts')
    # (5) COUNTERFACTUAL byte [65C5] != 1 on 20.19c (not reached on this ROM): the 1250 words and the load counter
    tr = run(ROM, 0, [cruise] * 5 + [part] * 1400, 'flag0 part')
    opens = next(t[0] for t in tr if t[3])
    assert tr[10][1] == 1250 and not tr[10][3] and opens == 5 + 1250 and tr[opens][2] == 1250
    part2 = (60.0, 3.22, 3300.0, 9000.0)
    tr = run(ROM, 0, [cruise] * 5 + [part2] * 260, 'flag0 part2')
    opens2 = next(t[0] for t in tr if t[3])
    assert tr[opens2][1] == 0 and tr[opens2 - 1][1] == 1250 and opens2 == 5 + 199
    say(f'  counterfactual [65C5] != 1 (20.19c): [79C4] = 1250, gate after {opens - 5} counter passes; with load >= '
        f'0x0CC208 word [79EE] reaches 0x0CBC5A = 200 on pass {opens2} and zeroes the delay')
    # (6) one pass with the delay word at 0 leaves [79C2] = 0xFFFF: the gate then stays open with [79C4] back at its
    #     non-zero value, until the 0x036978 test is met again (which clears [79C2]).  Counterfactual flag, same code.
    blip = (95.0, 1.1, 4400.0, 9000.0)
    tr = run(ROM, 0, [cruise] * 5 + [part] * 20 + [blip] + [part] * 40 + [cruise] * 3, 'flag0 blip')
    assert not tr[24][3] and tr[25][1] == 0 and tr[25][3]
    assert all(t[1] == 1250 and t[2] == 0xFFFF and t[3] for t in tr[27:66])
    assert not tr[66][3] and tr[66][2] == 0 and tr[66][5] == 0.0
    assert all(t[8] == 0 for t in tr[5:66]) and tr[66][8] == 1      # the test is NOT met from pass 5 to 65, met on 66
    say('  one pass with [79C4] = 0 sets [79C2] = 0xFFFF; with [79C4] back at 1250 the gate STAYS open (40 passes '
        'checked) while the 0x036978 test stays NOT met; it closes when the test is met ([79C2] = 0)')
    # (7) REVIEW: the gate also closes on a pass where the test is NOT met -- when the test WAS met on the last
    #     zero-delay pass.  0x036322 then takes its falling-edge path (036382-036392: byte [79F4] == 1 -> word
    #     [79C2] = word [79C0]) and [79C0] is 0, because the TAIL of every zero-delay pass subtracts 65535
    #     (0x0AD0C4) or stores 0.  Stock bin, byte [65C5] == 1, byte [6810] = 3 (pair 4200 / 4300):
    for a in (0x0AD0B8, 0x0AD0C4, 0x0AD0D0):                        # step 1, subtrahends 65535, three revs
        d = [[rd_h(r, rd_l(r, a + 8) + 2 * i) for i in range(10)] for _, r in REVS]
        assert d[0] == d[1] == d[2] == [1 if a == 0x0AD0B8 else 65535] * 10
    assert (rd_f(STOCK, 0x0CC190), rd_f(STOCK, 0x0CC194)) == (4200.0, 4300.0)
    zc = (20.0, 0.8, 4400.0, 2000.0)       # [6624] >= 4300 -> byte [7A00] = 1 -> [79C4] = 0; [62DC], [7348] low: test MET
    tip = (60.0, 1.5, 4000.0, 9000.0)      # [6624] < 4200 -> byte [7A00] = 0 -> [79C4] = 750; [7348] high: test NOT met
    assert lk2(R_ALT, 1.5, 4000.0, STOCK) > rd_f(STOCK, C_CC170)
    tr = run(STOCK, 1, [zc] * 5 + [tip] * 760, 'stock falling edge')
    assert all(t[1] == 0 and t[2] == 0xFFFF and t[3] and t[8] == 1 and t[9] == 0 for t in tr[:5])
    assert tr[5][8] == 0 and tr[5][1] == 750 and tr[5][2] == 0 and not tr[5][3] and tr[5][5] == 0.0
    assert [t[2] for t in tr[6:10]] == [1, 2, 3, 4] and all(t[8] == 0 for t in tr[5:])
    opens = next(t[0] for t in tr[5:] if t[3])
    assert opens == 5 + 750 and tr[opens][4] == 'ramp' and tr[opens][5] > 0.0
    say(f'  REVIEW (7), stock: 5 zero-delay passes with the test MET ([79C2] = 0xFFFF, gate open), then delay 750 and '
        f'the test NOT met: [79C2] = [79C0] = 0 on that pass -> gate CLOSED, [798C] = 0; it reopens on pass {opens}')
    # the same start with the test still met when the delay returns: closed too, by the "test met" store
    tr = run(STOCK, 1, [zc] * 5 + [(20.0, 0.8, 4000.0, 2000.0)] * 3, 'stock test met')
    assert all(t[1] == 750 and t[2] == 0 and not t[3] and t[8] == 1 for t in tr[5:])
    # and with the test NOT met throughout the zero-delay passes, the gate stays open when the delay returns (as 6)
    tr = run(STOCK, 1, [(60.0, 1.5, 4400.0, 9000.0)] * 5 + [tip] * 20, 'stock held')
    assert all(t[8] == 0 for t in tr) and all(t[1] == 750 and t[2] == 0xFFFF and t[3] for t in tr[5:])
    say('             so after a zero-delay pass the gate survives a non-zero [79C4] only while the test is not met '
        'AND was not met on the pass before')
    ok(26)


# ================================================================ A7  byte [65C5]
def passA7():
    say('==== A7  byte [65C5] (the FLAG of 0x03643A / 0x039B1E / 0x0399FE): its only store, 0x022972 in 0x022760 ====')
    assert [r[0x0C303F] for _, r in REVS] == [0x55, 0x55, 0x55]
    seen = set()
    for name, rom in (('shipped', ROM), ('0x0C303F=0xAA', patched(ROM, {0x0C303F: b'\xAA'}))):
        for i in range(40):
            e = E.Emu(rom)
            for a in (0x00317C, 0x003190, 0x0BE81C, 0x0BE82C):       # critical-section helpers (ldc sr)
                e.stub(a, r0=0)
            rs = random.Random(22760 + i)
            for o in range(0x4000, 0xC000):
                e.ram[o] = rs.randrange(256)
            e.call(0x022760)
            assert A(0x65C5) in e.writes
            seen.add((name, e.ram[0x65C5]))
    assert seen == {('shipped', 1), ('0x0C303F=0xAA', 0)}, seen
    # every path from the entry of 0x022760 to its return passes the store at 0x022972
    st = FC.reg_states(ROM, 0x022760)
    succ = {}
    for (pc, role) in st:
        w = FC.u16(ROM, pc)
        out = set()
        if role is None:
            kind, tgt, delay = FC.flow_of(w, pc)
            if delay:
                out.add((pc + 2, pc))
            elif kind == 'cond':
                out.update({(tgt, None), (pc + 2, None)})
            elif kind == 'seq':
                out.add((pc + 2, None))
        else:
            kind, tgt, _ = FC.flow_of(FC.u16(ROM, role), role)
            if kind == 'cond':
                out.update({(tgt, None), (role + 4, None)})
            elif kind == 'jump':
                out.add((tgt, None))
            elif kind in ('call', 'icall'):
                out.add((role + 4, None))
            elif kind == 'ret':
                out.add(('RET', None))
        succ[(pc, role)] = out
    seen_n, q, ret = set(), [(0x022760, None)], False
    while q:
        n = q.pop()
        if n in seen_n:
            continue
        seen_n.add(n)
        if n[0] == 'RET':
            ret = True
            continue
        if n[0] == 0x022972:
            continue
        q.extend(succ.get(n, ()))
    assert not ret
    hits, _ = census_store_scan([A(0x65C5)])
    assert sorted({pc for pc, _ in hits[A(0x65C5)]}) == [0x022972]
    ok(4)
    say('  0x022760 stores byte [65C5] = (ROM byte 0x0C303F != 0xAA) on EVERY call (no return path avoids 0x022972;')
    say('  80 emulated calls on random RAM: 1 with the shipped 0x55, 0 with a 0xAA copy); 0x022972 is the only store')
    say('  to it in the census scan.  Byte 0x0C303F is 0x55 in stock / 20.19c / 20.19e, so [65C5] = 1 once 0x022760')
    say('  has run (it is 0 from the reset fill until then).')


# ================================================================ A8  (review) init chain, order, other readers
def resume(e, stop_at=()):
    """continue an emulator that `call(..., stop_at=...)` stopped (same loop as Emu.call, nothing re-initialised)"""
    while True:
        if e.pc == E.RETURN_MAGIC:
            return 'return'
        if e.pc in stop_at:
            return e.pc
        if e.pc in e.stubs:
            r0, fr0, fn = e.stubs[e.pc]
            if fn:
                fn(e)
            if r0 is not None:
                e.R[0] = r0 & 0xFFFFFFFF
            if fr0 is not None:
                e.set_fr(0, fr0)
            e.pc = e.pr
            continue
        e.step()


B_7872, F_7820 = A(0x7872), A(0x7820)


def m_0343CE(S, rom=ROM):
    """model of 0x0343CE written from the fn_dump listing (0343CE-034422)"""
    g = lambda a: S[a][1]
    W = {}
    ped = g(PED)
    hb = g(B_7872) & 0xFF
    if not (rd_f(rom, 0x0CC014) > ped):                    # 0343E6 fcmp/gt fr8,fr9: T = ([0x0CC014] > [64D8]); bt skips
        W[B_7872] = ('b', 1)                               # 0343EE
        hb = 1
    elif rd_f(rom, 0x0CC018) > ped:                        # 0343F4 same compare with [0x0CC018]; bf skips
        W[B_7872] = ('b', 0)                               # 0343FA
        hb = 0
    cnt, dly = g(CNT) & 0xFFFF, g(DLY) & 0xFFFF            # 0343FC / 034402 extu.w
    on = cnt > 0 and not (cnt >= dly) and hb == 1          # 0343FE cmp/pl; 034404 cmp/ge r2,r6; 03440E cmp/eq #1
    W[F_7820] = ('f', rd_f(rom, 0x0CC01C) if on else 0.0)  # 034412-03441C
    return W, on


def passA8():
    say('==== A8  (review) the init call 0x036008, its place in 0x047C40, and the readers 0x0343CE / 0x07D620 ====')
    funcs = {f['entry']: f for f in
             json.load(open(os.path.join(ROOT, 'disassembly', 'maps', 'function_census.json')))['functions']}
    # (i) 0x036008 from bytes: 036012 [79F4 - 80 = 79A4] = 360.0; 036018 (slot of the first bsr) [79F4 + 4 = 79F8] =
    #     0x000AD998; bsr 0x036962 / 0x03643A / 0x036978; 036028 (slot of rts) byte [79F4] = r0 of 0x036978
    assert [rd_h(ROM, a) for a in (0x036016, 0x03601A, 0x03601E)] == [0xB4A4, 0xB20E, 0xB4AB]
    assert [a + 4 + 2 * _s12(rd_h(ROM, a) & 0xFFF) for a in (0x036016, 0x03601A, 0x03601E)] == [0x036962, 0x03643A,
                                                                                               0x036978]
    assert rd_h(ROM, 0x036012) == 0xF587 and rd_h(ROM, 0x036018) == 0x1521 and rd_h(ROM, 0x036028) == 0x2500
    assert (rd_l(ROM, 0x036274), rd_l(ROM, 0x036278), rd_l(ROM, 0x03627C)) == (0x43B40000, A(0x79F4), 0x000AD998)
    assert funcs['0x036008']['callers'] == ['0x047C40']
    rng = random.Random(36008)
    seen_r0, seen_dly = set(), set()
    for i in range(300):
        S = rand_state_D(rng)
        S[A(0x7348)] = ('f', rng.choice([rng.uniform(0.0, 12000.0), 2000.0, 9000.0]))
        S[A(0x79FE)] = ('b', rng.choice([0, 1]))
        S[A(0x79FF)] = ('b', rng.choice([0, 1]))
        S[B_65C5] = ('b', rng.choice([1, 1, 1, 0]))
        norm(S)
        e = new_emu(ROM, S)
        call(e, 0x036008, 'A8')
        got = dict(e.writes)
        # reference: the two own stores, then the ROM's three callees one after another from the same state
        r = new_emu(ROM, S)
        put(r, F_79A4, 'f', 360.0)
        poke(r, A(0x79F8), struct.pack('>I', 0x000AD998))
        want = expect_bytes({F_79A4: ('f', 360.0)})
        want.update({A(0x79F8) + k: b for k, b in enumerate(struct.pack('>I', 0x000AD998))})
        for entry in (0x036962, 0x03643A, 0x036978):
            r.writes = {}
            r.gbr = 0xFFFF0ABC
            r.call(entry, regs=dict(SENT_R), fregs=dict(SENT_F))
            want.update(r.writes)
        want[A(0x79F4)] = r.R[0] & 0xFF
        assert got == want, f'A8 0x036008 #{i}'
        T = dict(S)
        T[F_79A4] = ('f', 360.0)                           # 0x03643A sees the 360.0 that 0x036008 has just stored
        W, _ = m_03643A(T, ROM)
        assert all(got[a] == b for a, b in expect_bytes(W).items()), f'A8 0x03643A model #{i}'
        assert got[H_79FC] == 0                            # 360 < 930: byte [79FC] = 0, no "930 trip" from the preset
        seen_r0.add(r.R[0] & 0xFF)
        if (S[B_65C5][1] & 0xFF) == 1:
            seen_dly.add(W[DLY][1])
        ok()
    assert seen_r0 == {0, 1} and seen_dly == {0}           # 20.19c with FLAG: the init call stores [79C4] = 0 too
    assert_coverage(0x036008, ['A8'], '0x036008')
    say('  0x036008 (300 states): write set = [79A4] := 360.0, [79F8] := 0x000AD998, then exactly what the ROM\'s')
    say('  0x036962, 0x03643A and 0x036978 write in that order, and byte [79F4] := the 0x036978 result (0 and 1 seen).')
    say('  The 360.0 keeps byte [79FC] at 0 in that 0x03643A call; with byte [65C5] == 1 it stores [79C4] = 0 (20.19c).')
    # (ii) where 0x036008 is called: the init routine 0x047C40, on its byte [8EDC] == 0 path, AFTER 0x02272C
    assert rd_l(ROM, 0x047D00) == A(0x8EDC) and [rd_h(ROM, a) for a in (0x047C66, 0x047C68, 0x047C6A, 0x047C6C,
                                                                      0x047C6E)] == [0xD226, 0x6620, 0x626C,
                                                                                     0x2228, 0x8967]
    assert 0x047C6E + 4 + 2 * _s8(0x67) == 0x047D40                # bt 0x047D40 when byte [8EDC] == 0
    assert rd_h(ROM, 0x047C9C) == 0xA520 and rd_h(ROM, 0x047CE8) == 0xA4FA     # the two other paths: bra 0x0486E0
    assert 0x047C9C + 4 + 2 * _s12(0x520) == 0x0486E0 and 0x047CE8 + 4 + 2 * _s12(0x4FA) == 0x0486E0
    assert rd_h(ROM, 0x047D4E) == 0x8B25 and rd_h(ROM, 0x047D66) == 0x8B19     # both bf 0x047D9C
    assert 0x047D4E + 4 + 2 * 0x25 == 0x047D9C and 0x047D66 + 4 + 2 * 0x19 == 0x047D9C
    assert rd_h(ROM, 0x047DA4) == 0x8B01 and rd_h(ROM, 0x047DA6) == 0xB4C4     # bf 0x047DAA over one bsr
    pc, reg, seq = 0x047DAA, {}, []
    while pc < 0x047F62:
        w = rd_h(ROM, pc)
        if w >> 12 == 0xD:
            reg[(w >> 8) & 15] = rd_l(ROM, ((pc + 4) & ~3) + (w & 0xFF) * 4)
        elif (w & 0xF0FF) == 0x400B:
            seq.append((pc, reg[(w >> 8) & 15]))
        elif w >> 12 == 0xA:                                # one bra over inline pool words (047EF0 -> 047EF8)
            assert rd_h(ROM, pc + 2) == 0x0009
            pc = pc + 4 + 2 * _s12(w & 0xFFF)
            continue
        else:                                               # no conditional branch, no return, no other call
            assert (w & 0xF900) != 0x8900 and w not in (0x000B, 0x002B) and w >> 12 != 0xB, hex(pc)
            assert (w & 0xF0FF) not in (0x402B, 0x0023, 0x0003), hex(pc)
        pc += 2
    tg = [t for _, t in seq]
    assert (0x047DD0, 0x02272C) in seq and (0x047F5E, 0x036008) in seq and tg.index(0x02272C) < tg.index(0x036008)
    assert rd_h(ROM, 0x02272E) == 0xB00A and rd_h(ROM, 0x022732) == 0xB015 and rd_h(ROM, 0x022736) == 0xA232
    assert 0x022732 + 4 + 2 * 0x015 == 0x022760
    assert funcs['0x022760']['callers'] == ['0x02272C'] and funcs['0x02272C']['callers'] == ['0x047C40']
    stores, reads, _, _ = linear_access_scan()
    assert lin_sites(stores, A(0x65C5)) == {0x022972}
    ok(8)
    say(f'  0x047C40, byte [8EDC] == 0 path (047C6E bt 0x047D40): {len(seq)} straight-line calls from 047DAA to 047F5E; '
        f'0x02272C is call {tg.index(0x02272C) + 1} (047DD0),')
    say(f'  0x036008 is call {tg.index(0x036008) + 1} (047F5E).  0x02272C = bsr 0x022746, bsr 0x022760, bra 0x022B9E, and it is the ONLY')
    say('  caller of 0x022760 (census): byte [65C5] is stored once per pass of that init path, before 0x036008 runs.')
    say('  The two byte-[8EDC] != 0 paths (047C78.., 047CA0..) call neither and end at 0x0486E0.')
    # (iii) the readers of [79C2] / [79C4] and of byte [79F4] in the second scan (a LOWER BOUND)
    assert lin_sites(reads, A(0x79C4), 2) == {0x0343E0, 0x0360AC, 0x0360E0, 0x036336, 0x0363A6, 0x03641C, 0x07D6CE}
    assert lin_sites(reads, A(0x79C2), 2) == {0x0343DC, 0x0360A8, 0x0360DC, 0x0363A0, 0x0363B2, 0x0363C4, 0x0363CE,
                                              0x036410, 0x036418, 0x07D6C6}
    assert lin_sites(stores, A(0x79F4)) == {0x036028, 0x03642C} and lin_sites(reads, A(0x79F4)) == {0x036382}
    assert lin_sites(stores, F_7820, 4) == {0x0332FA, 0x03441C} and lin_sites(reads, F_7820, 4) == {0x032368,
                                                                                                    0x033502}
    ok(4)
    # 0x0343CE: [7820] = [0x0CC01C] while 0 < [79C2] < [79C4] and the [64D8] hysteresis byte [7872] is 1, else 0.0
    cal = [[rd_f(r, a) for _, r in REVS] for a in (0x0CC014, 0x0CC018, 0x0CC01C)]
    assert cal == [[200.0] * 3, [190.0] * 3, [0.0] * 3]
    romX = patched(ROM, {0x0CC01C: struct.pack('>f', 0.25)})
    seen = set()
    for name, rom in (('shipped', ROM), ('0x0CC01C=0.25', romX)):
        for i in range(400):
            S = norm({PED: ('f', rng.choice([rng.uniform(0.0, 250.0), 190.0, 200.0, 189.9, 195.0, 210.0])),
                      CNT: ('w', rng.choice([0, 1, 5, 749, 750, 751, 0x7FFF, 0x8000, 0xFFFF, rng.randrange(65536)])),
                      DLY: ('w', rng.choice([0, 750, 750, 1250, 0x8000, 0xFFFF, rng.randrange(65536)])),
                      B_7872: ('b', rng.choice([0, 1, 1, 2, 0xFF]))})
            e = new_emu(rom, S)
            call(e, 0x0343CE, 'A8c')
            W, on = m_0343CE(S, rom)
            check_writes(e, W, f'A8 0x0343CE {name} #{i}')
            check_reads(e, S, f'A8 0x0343CE {name} #{i}')
            seen.add((name, on, bits(W[F_7820][1])))
    assert seen == {('shipped', False, 0), ('shipped', True, 0), ('0x0CC01C=0.25', False, 0),
                    ('0x0CC01C=0.25', True, E.f2b(0.25))}, seen
    n = assert_coverage(0x0343CE, ['A8c'], '0x0343CE')
    say(f'  0x0343CE (800 states, 2 ROM copies, all {n} CFG addresses): [7820] = [0x0CC01C] while 0 < [79C2] < [79C4] '
        f'and byte [7872] == 1, else 0.0;')
    say('  byte [7872] = 1 at [64D8] >= 200, 0 below 190.  [0x0CC01C] = 0.0 in stock / 20.19c / 20.19e, so [7820] = 0.0')
    say('  on every call in all three: zeroing the delay word changes nothing there.')
    # 0x07D620: frame copies of the two words (07D6C6 / 07D6CE -> frame+60 / +64), used once, at 07D964-07D976:
    # "0 < [79C2] and NOT ([79C2] >= [79C4])" sends the chain to 07D98C (r2 = 0); r2 is stored to byte [A290] (07D994)
    assert (rd_l(ROM, 0x07D7B0), rd_l(ROM, 0x07D7B4), rd_l(ROM, 0x07DA80)) == (A(0x79C2), A(0x79C4), A(0xA290))
    assert [rd_h(ROM, a) for a in range(0x07D6C4, 0x07D6D4, 2)] == [0xD63A, 0x6261, 0xE03C, 0x0F25, 0xD639, 0x6261,
                                                                    0xE040, 0x0F25]
    assert [rd_h(ROM, a) for a in range(0x07D964, 0x07D978, 2)] == [0xE03C, 0x02FD, 0x662D, 0x4615, 0x8B04, 0xE040,
                                                                    0x05FD, 0x625D, 0x3623, 0x8B09]
    assert 0x07D96C + 4 + 2 * 4 == 0x07D978 and 0x07D976 + 4 + 2 * 9 == 0x07D98C
    assert [rd_h(ROM, a) for a in (0x07D988, 0x07D98A, 0x07D98C, 0x07D994)] == [0xA001, 0xE201, 0xE200, 0x2520]
    slot = [(a, rd_h(ROM, a), rd_h(ROM, a + 2)) for a in range(0x07D620, 0x07D9F6, 2) if rd_h(ROM, a) in (0xE03C, 0xE040)]
    assert slot == [(0x07D6C8, 0xE03C, 0x0F25), (0x07D6D0, 0xE040, 0x0F25), (0x07D964, 0xE03C, 0x02FD),
                    (0x07D96E, 0xE040, 0x05FD)]            # each frame slot: one store, one load
    ok(5)
    say('  0x07D620 (bytes only): one condition of its byte [A290] = 1 chain is NOT (0 < [79C2] < [79C4]) (07D964-07D976).')


# ================================================================ TASK B
R_B = {(1, 1): 0x0AD280, (1, 2): 0x0AD294, (1, 3): 0x0AD2A8, (1, 4): 0x0AD2BC, (1, 5): 0x0AD2D0,
       (0, 1): 0x0AD2E4, (0, 2): 0x0AD2F8, (0, 3): 0x0AD30C, (0, 4): 0x0AD320, (0, 5): 0x0AD334}
C_CBC05, C_CBC04 = 0x0CBC05, 0x0CBC04
DRPM, IAT, S99B4, S99B8, THRV, FLG1 = A(0x664C), A(0x6364), A(0x99B4), A(0x99B8), A(0x7BD4), A(0x7BE1)
FLG0, FLG2, FLG3, D8, DC = A(0x7BE0), A(0x7BE2), A(0x7BE3), A(0x7BD8), A(0x7BDC)
X62F8, X64E0, B61F4, B7D18 = A(0x62F8), A(0x64E0), A(0x61F4), A(0x7D18)
CELLS_B1 = {DRPM: 'f', IAT: 'f', S99B4: 'f', S99B8: 'f', THRV: 'f', B_6810: 'b', B_65C5: 'b'}
CELLS_B0 = {X62F8: 'f', X64E0: 'f', E_RPM: 'f', E_LOAD: 'f', E_ECT: 'f', IAT: 'f', B_5E94: 'b', B_6810: 'b',
            B_65C5: 'b', B61F4: 'b', FLG3: 'b', OUT: 'f', B7D18: 'b'}
CELLS_B2 = dict(CELLS_B0)
CELLS_B2.update(CELLS_B1)
CELLS_B2.update({D8: 'f', DC: 'f', FLG0: 'b', FLG1: 'b', FLG2: 'b'})


def m_039B1E(S, rom=ROM):
    g = lambda a: S[a][1]
    W = {}
    flag = 1 if (g(B_65C5) & 0xFF) == 1 else 0                 # 0x022CF4, kept at @(4,r15)
    gear = g(B_6810) & 0xFF
    rec = R_B.get((flag, gear))
    thr = lk1(rec, g(IAT), rom) if rec is not None else g(THRV)   # no table for the byte: old [7BD4] kept
    W[THRV] = ('f', thr)                                       # 039CBC
    sel = rom[C_CBC05]
    if sel == 0:
        sig = g(DRPM)
    elif sel == 1:
        sig = g(S99B4)
    elif sel == 2:
        sig = g(S99B8)
    else:
        sig = None
    if sig is None:
        out = 0
    else:
        out = 0 if thr > m_absdiff(sig, 0.0) else 1            # fcmp/gt fr0,fr8: T = thr > |sig|
    W[FLG1] = ('b', out)                                       # 039D08
    return W, (flag, gear, thr, out)


def m_0399FE(S, rom=ROM):
    g = lambda a: S[a][1]
    W = {}
    flag = 1 if (g(B_65C5) & 0xFF) == 1 else 0
    bit7 = 1 if (g(B61F4) & 0x80) else 0                       # 0x01CF16
    a = m_absdiff(g(X64E0), 0.0)
    c424 = rd_f(rom, 0x0CC424)
    if c424 > a:                                               # 039A4C fcmp/gt fr0,fr8
        W[FLG3] = ('b', 1)
    elif not (f_add(c424, rd_f(rom, 0x0CC428)) > a):           # 039A60
        W[FLG3] = ('b', 0)
    be3 = (W[FLG3][1] if FLG3 in W else g(FLG3)) & 0xFF
    rpm, load, ect, x = g(E_RPM), g(E_LOAD), g(E_ECT), g(X62F8)
    gear = g(B_6810) & 0xFF

    def decide():
        if lk1(0x0AD26C, g(IAT), rom) > x:                     # 039A72 fcmp/gt fr12,fr0
            return 0, 'x62F8 low'
        if x > rd_f(rom, 0x0CC420):                            # 039A7A
            return 0, 'x62F8 high'
        if be3 != 1:
            return 0, '7BE3'
        if rd_f(rom, 0x0CC42C) > rpm or rpm > rd_f(rom, 0x0CC430):
            if rd_f(rom, 0x0CC434) > rpm or rpm > rd_f(rom, 0x0CC438):
                return 0, 'rpm'
        if rd_f(rom, 0x0CC43C) > load or load > rd_f(rom, 0x0CC440):
            return 0, 'load'
        if g(OUT) > rd_f(rom, 0x0CC444):                       # 039AC0: [798C] > 1.0
            return 0, '798C'
        if not (flag == 0 and (g(B_5E94) & 0xFF) == 4):
            if flag != 1:
                return 0, 'mode'
            if rom[C_CBC04] > gear or gear >= 6:               # 039AE0 cmp/gt r5,r6 ; 039AE6 cmp/ge r2,r5
                return 0, 'gear'
        if rd_f(rom, 0x0CC448) > ect:
            return 0, 'ect'
        if (g(B7D18) & 0xFF) != 0:
            return 0, '7D18'
        if bit7:
            return 0, '61F4'
        return 1, 'on'
    out, why = decide()
    W[FLG0] = ('b', out)
    return W, why


def m_039D1C(S, rom=ROM):
    """model from the verified CONTRACT / listing in hole9_identity_trace.txt"""
    g = lambda a: S[a][1]
    W = {}
    d8, dc = g(D8), g(DC)
    b0, b1, b2 = g(FLG0) & 0xFF, g(FLG1) & 0xFF, g(FLG2) & 0xFF
    c450, cf40 = rd_f(rom, 0x0CC450), rd_f(rom, 0x0CBF40)
    if b0 == 1 and b1 == 1 and b2 != 1:
        nd8, ndc = c450, m_min(c450, cf40)
        W[FLG2] = ('b', 1)
        path = 'A'
    elif not (rd_f(rom, 0x0CC44C) > d8):
        nd8, ndc = cf40, m_min(cf40, cf40)
        W[FLG2] = ('b', 0)
        path = 'B'
    elif b2 != 1:
        nd8, ndc, path = d8, dc, 'hold'
    elif b0 != 1:
        nd8 = f_add(d8, rd_f(rom, 0x0CC458))
        ndc, path = m_min(nd8, cf40), 'E'
    elif b1 != 1:
        nd8, ndc, path = d8, dc, 'hold'
    else:
        nd8 = m_max(f_sub(d8, rd_f(rom, 0x0CC454)), lk1(0x0AD348, g(IAT), rom))
        ndc, path = m_min(nd8, cf40), 'D'
    W[D8] = ('f', nd8)
    W[DC] = ('f', ndc)
    return W, path


def passB0():
    say('==== B0  0x039B1E tables and calibration, stock / 20.19c / 20.19e ====')
    v = [r[C_CBC05] for _, r in REVS]
    say(f'  byte 0x0CBC05 (signal select)  {v}')
    assert v == [0, 0, 0]
    assert [r[C_CBC04] for _, r in REVS] == [2, 2, 2]
    for (flag, gear), rec in sorted(R_B.items(), reverse=True):
        t = [tbl(r, rec) for _, r in REVS]
        vals = sorted(set(t[1]['values']))
        raw = sorted(set(ROM[rd_l(ROM, rec + 8) + 2 * i] * 256 + ROM[rd_l(ROM, rec + 8) + 2 * i + 1] for i in range(16)))
        say(f'  [65C5]==1: {flag}  byte [6810] = {gear}  record {rec:#08x}  axis {rd_l(ROM, rec + 4):#08x} '
            f'{t[1]["axes"]["x"][0]:.0f}..{t[1]["axes"]["x"][-1]:.0f}  values {vals} (raw {raw})')
        assert t[0]['values'] == t[1]['values'] == t[2]['values'] and len(vals) == 1 and len(t[1]['values']) == 16
        assert vals[0] == (19.921875 if flag == 1 else 26.953125)
        assert rd_f(ROM, rec + 12) == 0.1953125 and ROM[rec + 2] == 0x08          # scale, typecode u16
        ok()
    for a in (0x0CC420, 0x0CC424, 0x0CC428, 0x0CC42C, 0x0CC430, 0x0CC434, 0x0CC438, 0x0CC43C, 0x0CC440, 0x0CC444,
              0x0CC448):
        v = [rd_f(r, a) for _, r in REVS]
        assert v[0] == v[1] == v[2]
    say('  0x0399FE scalars 0x0CC420..0x0CC448: '
        + ' '.join('%g' % rd_f(ROM, a) for a in range(0x0CC420, 0x0CC44C, 4)) + '   (identical in the three revs)')
    t = [tbl(r, 0x0AD26C) for _, r in REVS]
    assert t[0]['values'] == t[1]['values'] == t[2]['values']
    say(f'  record 0x0AD26C (0x0399FE): {[round(x, 4) for x in t[1]["values"]]}')
    ok(4)


def passB1():
    say('==== B1  0x039B1E one call, byte 0x0CBC05 = 0 (shipped) / 1 / 2 / 3 (counterfactual copies) ====')
    rng = random.Random(3951)
    roms = [('sel0', ROM)] + [(f'sel{k}', patched(ROM, {C_CBC05: bytes([k])})) for k in (1, 2, 3)]
    seen = {}
    for name, rom in roms:
        _TABKEY[id(rom)] = ROM
        for i in range(500 if name == 'sel0' else 220):
            thr_pick = rng.choice([19.921875, 26.953125])
            S = {DRPM: ('f', rng.choice([rng.uniform(-60, 60), thr_pick, -thr_pick, f32(thr_pick) - 1e-5, 0.0, -0.0])),
                 IAT: ('f', rng.uniform(-50, 120)),
                 S99B4: ('f', rng.choice([rng.uniform(-60, 60), thr_pick, -thr_pick])),
                 S99B8: ('f', rng.choice([rng.uniform(-60, 60), thr_pick, -thr_pick])),
                 THRV: ('f', rng.choice([0.0, 19.921875, 26.953125, 5.0])),
                 B_6810: ('b', rng.choice([0, 1, 2, 3, 4, 5, 6, 0xFF])),
                 B_65C5: ('b', rng.choice([0, 1, 1, 2]))}
            e = new_emu(rom, S)
            call(e, 0x039B1E, 'B1')
            W, (flag, gear, thr, out) = m_039B1E(S, rom)
            check_writes(e, W, f'B1 {name} #{i}')
            check_reads(e, S, f'B1 {name} #{i}')
            seen[(name, flag, gear if 1 <= gear <= 5 else 'other', out)] = 1
    for name in ('sel0', 'sel1', 'sel2'):
        for flag in (0, 1):
            for gear in (1, 2, 3, 4, 5, 'other'):
                assert any((name, flag, gear, o) in seen for o in (0, 1)), (name, flag, gear)
    assert all(k[3] == 0 for k in seen if k[0] == 'sel3')
    n = assert_coverage(0x039B1E, ['B1'], '0x039B1E')
    say(f'  all {n} CFG instruction addresses of 0x039B1E executed; write set = [7BD4] (f32) + byte [7BE1] in every '
        f'case ({sum(1 for _ in seen)} distinct (copy, [65C5]==1, byte, flag) classes)')
    # edges, shipped ROM: flag = 1 exactly when NOT (threshold > |[664C]|)
    for flag, gear, d, want in ((1, 3, 19.921875, 1), (1, 3, 19.92187, 0), (1, 3, -19.921875, 1), (1, 3, -25.0, 1),
                                (0, 3, 19.921875, 0), (0, 3, 26.953125, 1), (0, 3, -26.953123, 0), (1, 5, 0.0, 0),
                                (0, 1, 1000.0, 1)):
        S = {DRPM: ('f', d), IAT: ('f', 25.0), S99B4: ('f', 500.0), S99B8: ('f', 500.0), THRV: ('f', 0.0),
             B_6810: ('b', gear), B_65C5: ('b', flag)}
        e = new_emu(ROM, S)
        call(e, 0x039B1E, 'B1')
        W, r = m_039B1E(S, ROM)
        check_writes(e, W, 'B1 edge')
        assert r[3] == want, (flag, gear, d, r)
    # byte [6810] outside 1..5: the previous threshold [7BD4] is kept and used
    for old, d, want in ((0.0, 0.0, 1), (5.0, 4.0, 0), (5.0, 5.0, 1), (100.0, 50.0, 0)):
        S = {DRPM: ('f', d), IAT: ('f', 25.0), S99B4: ('f', 0.0), S99B8: ('f', 0.0), THRV: ('f', old),
             B_6810: ('b', 0), B_65C5: ('b', 1)}
        e = new_emu(ROM, S)
        call(e, 0x039B1E, 'B1')
        W, r = m_039B1E(S, ROM)
        check_writes(e, W, 'B1 hold')
        assert r[2] == old and r[3] == want
    ok(13)
    say('  edges: [7BE1] = 1 iff NOT (threshold > |[664C]|) (equal -> 1); threshold 19.921875 with [65C5] == 1, '
        '26.953125 otherwise;')
    say('         byte [6810] outside 1..5 keeps the previous [7BD4] (0.0 after reset -> flag 1 for any [664C])')
    # REVIEW: a select byte outside 0..2 stores flag 0 with NO compare (039CD6 -> 039CEC -> 039CF0 bf 0x039D06);
    # it is not "SIG = 0" -- THR = 0.0 with SIG = 0.0 gives 1 for byte 0 / 1 / 2 and 0 for byte 3 / 0x80 / 0xFF
    assert [rd_h(ROM, a) for a in (0x039CC4, 0x039CDA, 0x039CF0)] == [0x8B07, 0x8B07, 0x8B09]
    assert 0x039CC4 + 4 + 2 * 7 == 0x039CD6 and 0x039CDA + 4 + 2 * 7 == 0x039CEC and 0x039CF0 + 4 + 2 * 9 == 0x039D06
    res = {}
    for k in (0, 1, 2, 3, 0x80, 0xFF):
        rom = patched(ROM, {C_CBC05: bytes([k])})
        _TABKEY[id(rom)] = ROM
        for thr, sig in ((0.0, 0.0), (0.0, 7.0), (5.0, 5.0), (5.0, 4.0), (5.0, float('nan'))):
            S = {DRPM: ('f', sig), IAT: ('f', 25.0), S99B4: ('f', sig), S99B8: ('f', sig), THRV: ('f', thr),
                 B_6810: ('b', 0), B_65C5: ('b', 1)}
            e = new_emu(rom, S)
            call(e, 0x039B1E, 'B1')
            W, r = m_039B1E(S, rom)
            check_writes(e, W, f'B1 select byte {k:#x}')
            res[(k, thr, sig if sig == sig else 'nan')] = r[3]
    for k in (0, 1, 2):
        assert [res[(k, 0.0, 0.0)], res[(k, 0.0, 7.0)], res[(k, 5.0, 5.0)], res[(k, 5.0, 4.0)], res[(k, 5.0, 'nan')]] \
            == [1, 1, 1, 0, 1]
    for k in (3, 0x80, 0xFF):
        assert all(res[(k, t, g)] == 0 for (kk, t, g) in res if kk == k)
    ok(6)
    say('  REVIEW: byte 0x0CBC05 = 3 / 0x80 / 0xFF: flag 0 in every case, also with THR = 0.0 and SIG = 0.0 (no compare '
        'is made);')
    say('          byte 0 / 1 / 2: equality, THR = 0.0 and a NaN signal all store 1.')


def rand_state_B0(rng):
    return {X62F8: ('f', rng.choice([rng.uniform(0, 110), 19.8005, 20.0, 50.0, 50.0, 100.0, 100.5, 11.0])),
            X64E0: ('f', rng.choice([rng.uniform(-1, 1), 0.0, 0.0, 0.25, 0.2499, 0.5, 0.4999, -0.3])),
            E_RPM: ('f', rng.choice([rng.uniform(0, 6000), 3000.0, 3000.0, 1700.0, 4400.0, 1699.0, 4401.0, 5.0, 10.0])),
            E_LOAD: ('f', rng.choice([rng.uniform(0.5, 3.5), 2.0, 2.0, 1.2, 2.8, 1.19, 2.81])),
            E_ECT: ('f', rng.choice([rng.uniform(40, 110), 90.0, 90.0, 78.0, 77.9])),
            IAT: ('f', rng.uniform(-40, 80)),
            B_5E94: ('b', rng.choice([0, 4, 4, 1])),
            B_6810: ('b', rng.choice([0, 1, 2, 3, 4, 5, 6, 7])),
            B_65C5: ('b', rng.choice([0, 1, 1, 2])),
            B61F4: ('b', rng.choice([0, 0, 0, 0x80, 0x7F, 0xFF])),
            FLG3: ('b', rng.choice([0, 1, 1])),
            OUT: ('f', rng.choice([0.0, 0.3, 0.3, 1.0, 1.01])),
            B7D18: ('b', rng.choice([0, 0, 0, 1]))}


def passB2():
    say('==== B2  0x0399FE (byte [7BE0]) one call; 0x0399E0 = 0x0399FE + 0x039B1E + tail 0x039D1C one call ====')
    rng = random.Random(3998)
    why_seen = {}
    for i in range(2500):
        S = rand_state_B0(rng)
        e = new_emu(ROM, S)
        call(e, 0x0399FE, 'B0')
        W, why = m_0399FE(S, ROM)
        check_writes(e, W, f'B2a #{i}')
        check_reads(e, S, f'B2a #{i}')
        why_seen[why] = why_seen.get(why, 0) + 1
    say('  0x0399FE first failing condition over 2,500 random states: '
        + ', '.join(f'{k} {v}' for k, v in sorted(why_seen.items())))
    for k in ('x62F8 low', 'x62F8 high', '7BE3', 'rpm', 'load', '798C', 'mode', 'gear', 'ect', '7D18', '61F4', 'on'):
        assert why_seen.get(k, 0) > 0, k
    n = assert_coverage(0x0399FE, ['B0'], '0x0399FE')
    say(f'  all {n} CFG instruction addresses of 0x0399FE executed')
    # a state with every condition met, then each condition broken in turn
    good = {X62F8: ('f', 50.0), X64E0: ('f', 0.0), E_RPM: ('f', 3000.0), E_LOAD: ('f', 2.0), E_ECT: ('f', 90.0),
            IAT: ('f', 25.0), B_5E94: ('b', 0), B_6810: ('b', 3), B_65C5: ('b', 1), B61F4: ('b', 0), FLG3: ('b', 1),
            OUT: ('f', 0.3), B7D18: ('b', 0)}
    W, why = m_0399FE(norm(dict(good)), ROM)
    assert why == 'on'
    for cell, kind, v, want in ((X62F8, 'f', 17.0, 'x62F8 low'), (X62F8, 'f', 100.01, 'x62F8 high'),
                                (X64E0, 'f', 0.6, '7BE3'), (E_RPM, 'f', 1699.0, 'rpm'), (E_RPM, 'f', 4401.0, 'rpm'),
                                (E_RPM, 'f', 5.0, 'on'), (E_LOAD, 'f', 1.19, 'load'), (E_LOAD, 'f', 2.81, 'load'),
                                (OUT, 'f', 1.01, '798C'), (B_6810, 'b', 1, 'gear'), (B_6810, 'b', 6, 'gear'),
                                (B_6810, 'b', 2, 'on'), (B_6810, 'b', 5, 'on'), (B_65C5, 'b', 0, 'mode'),
                                (E_ECT, 'f', 77.0, 'ect'), (B7D18, 'b', 1, '7D18'), (B61F4, 'b', 0x80, '61F4')):
        S = dict(good)
        S[cell] = (kind, v)
        e = new_emu(ROM, S)
        call(e, 0x0399FE, 'B0')
        W, why = m_0399FE(S, ROM)
        check_writes(e, W, 'B2 edge')
        assert why == want, (hex(cell), v, why)
    S = dict(good)
    S[B_65C5] = ('b', 0)
    S[B_5E94] = ('b', 4)
    S[B_6810] = ('b', 0)
    assert m_0399FE(norm(S), ROM)[1] == 'on'           # [65C5] != 1 with byte [5E94] == 4: no byte-[6810] test
    ok(19)
    # the whole of 0x0399E0
    paths = {}
    for i in range(2500):
        S = rand_state_B0(rng)
        if rng.random() < 0.5:                          # bias towards [7BE0] = 1
            S.update({k: v for k, v in good.items() if k not in (B_6810, B_65C5, IAT)})
        S.update({DRPM: ('f', rng.choice([rng.uniform(-60, 60), 0.0, 30.0, 30.0, 21.0])),
                  S99B4: ('f', 0.0), S99B8: ('f', 0.0),
                  THRV: ('f', rng.choice([0.0, 19.921875, 26.953125])),
                  D8: ('f', rng.choice([1.05, 0.95, 0.85, 0.9, 0.97, 0.98, 0.9795, 1.0])),
                  DC: ('f', rng.choice([1.05, 0.95, 0.85])),
                  FLG0: ('b', rng.choice([0, 1])), FLG1: ('b', rng.choice([0, 1])), FLG2: ('b', rng.choice([0, 1]))})
        e = new_emu(ROM, S)
        call(e, 0x0399E0, 'B2')
        T = dict(S)
        W = {}
        w1, _ = m_0399FE(T, ROM)
        T.update(w1)
        W.update(w1)
        w2, _ = m_039B1E(T, ROM)
        T.update(w2)
        W.update(w2)
        w3, path = m_039D1C(T, ROM)
        W.update(w3)
        check_writes(e, W, f'B2b #{i}')
        check_reads(e, S, f'B2b #{i}')
        paths[path] = paths.get(path, 0) + 1
    for k in ('A', 'B', 'D', 'E', 'hold'):
        assert paths.get(k, 0) > 0, k
    for entry in (0x0399E0, 0x0399FE, 0x039D1C):
        assert_coverage(entry, ['B2'], f'{entry:#x} via 0x0399E0')
    assert_coverage(0x039B1E, ['B1', 'B2'], '0x039B1E')      # its byte-0x0CBC05 != 0 branches only in the B1 copies
    say(f'  0x0399E0: 2,500 states, write set = 0x0399FE + 0x039B1E + 0x039D1C models composed in that order; '
        f'0x039D1C paths {dict(sorted(paths.items()))}')


def passB3():
    say('==== B3  [664C] = engine-speed change per 0x023434 call; course through 0x0399E0 ====')
    # 0x023434: [664C] = [6624] - [67C0]; [6650] = [6794] - [67C4]; [67C0] = [6624]; [67C4] = [6794]
    rng = random.Random(23434)
    for i in range(300):
        S = norm({E_RPM: ('f', rng.uniform(0, 8000)), A(0x67C0): ('f', rng.uniform(0, 8000)),
                  A(0x6794): ('f', rng.uniform(-50, 300)), A(0x67C4): ('f', rng.uniform(-50, 300))})
        e = new_emu(ROM, S)
        call(e, 0x023434, 'B3')
        W = {DRPM: ('f', f_sub(S[E_RPM][1], S[A(0x67C0)][1])),
             A(0x6650): ('f', f_sub(S[A(0x6794)][1], S[A(0x67C4)][1])),
             A(0x67C0): ('f', S[E_RPM][1]), A(0x67C4): ('f', S[A(0x6794)][1])}
        check_writes(e, W, f'B3 023434 #{i}')
        check_reads(e, S, f'B3 023434 #{i}')
    assert_coverage(0x023434, ['B3'], '0x023434')
    assert rd_h(ROM, 0x023282) == 0xA0D7                 # 0x023282: bra 0x023434 (called from 0x049CF0)
    ok()
    say('  0x023434: [664C] = [6624] - previous [6624] ([67C0]); 300 random states, exact write set, all 18 '
        'instructions executed')
    # course: one 0x023434 and one 0x0399E0 per pass (their runners differ -- 0x049CF0 and 0x04907C -- so one of
    # each per pass is an illustration)
    def course(iat, show):
        e = new_emu(ROM)
        for a, k in CELLS_B2.items():
            put(e, a, k, 0)
        for a in (A(0x67C0), A(0x6794), A(0x67C4), A(0x6650)):
            put(e, a, 'f', 0.0)
        init = {X62F8: 50.0, X64E0: 0.0, E_RPM: 2500.0, E_LOAD: 2.0, E_ECT: 90.0, IAT: iat, OUT: 0.3, D8: 1.05,
                DC: 1.05}
        for a, v in init.items():
            put(e, a, 'f', v)
        put(e, A(0x67C0), 'f', 2500.0)
        put(e, B_65C5, 'b', 1)
        put(e, B_6810, 'b', 3)
        put(e, FLG3, 'b', 1)
        rpm = 2500.0
        rows = []
        plan = [0.0] * 3 + [10.0] * 3 + [19.0] * 3 + [20.0] * 4 + [0.0] * 4 + [25.0] * 3 + [0.0] * 3
        plan += [(0.0, 'off')] * 4
        for i, d in enumerate(plan):
            if isinstance(d, tuple):                 # byte [7BE0] conditions dropped: load below 0x0CC43C
                d = d[0]
                put(e, E_LOAD, 'f', 1.0)
            rpm += d
            put(e, E_RPM, 'f', rpm)
            e.gbr = 0xFFFF0ABC
            e.call(0x023282, regs=dict(SENT_R), fregs=dict(SENT_F))
            S = snapshot(e, CELLS_B2)
            call(e, 0x0399E0, 'B3c')
            T = dict(S)
            W = {}
            for mfn in (m_0399FE, m_039B1E, m_039D1C):
                w, _ = mfn(T, ROM)
                T.update(w)
                W.update(w)
            check_writes(e, W, f'B3 course {i}')
            rows.append((i, d, peek(e, DRPM, 'f'), peek(e, FLG0, 'b'), peek(e, FLG1, 'b'), peek(e, FLG2, 'b'),
                         peek(e, D8, 'f'), peek(e, DC, 'f')))
        if show:
            say(f'   [6364] = {iat}')
            say('   pass  d(rpm)  [664C]  [7BE0] [7BE1] [7BE2]   [7BD8]     [7BDC]')
            for r in rows:
                say('   %3d   %5.1f  %6.2f     %d      %d      %d    %.7f  %.7f' % r)
        return {r[0]: r for r in rows}

    by = course(25.0, True)
    assert all(by[i][4] == 0 and by[i][7] == f32(1.05) for i in range(0, 9))        # |d| < 19.921875: nothing
    assert by[9][4] == 1 and by[9][5] == 1 and by[9][7] == f32(0.95)                  # first pass at 20: path A
    assert by[10][7] == 0.949951171875 and by[12][7] == by[10][7]                     # D: max(0.95 - 0.1, T)
    assert by[13][4] == 0 and by[13][7] == by[12][7]                                   # flag off, [7BE0] on: hold
    assert by[17][4] == 1 and by[17][7] == by[12][7]
    assert by[23][3] == 0 and abs(by[23][7] - (0.949951171875 + 0.0005)) < 1e-6       # [7BE0] off: +0.0005 per pass
    assert by[26][7] > by[23][7]
    cold = course(5.0, False)
    assert cold[9][7] == f32(0.95) and abs(cold[10][7] - 0.85) < 1e-6          # A, then D: 0.95 - 0.1
    assert cold[11][7] == 0.8499755859375 and cold[12][7] == cold[11][7]       # D again: the table floor
    ok(9)
    say('  |[664C]| below 19.921875: no effect.  First pass at 20 rpm/pass with byte [7BE0] = 1: 0x039D1C path A, '
        '[7BDC] = 0.95;')
    say('  next pass: path D, max([7BD8] - 0.1, 0x0AD348([6364])): 0.9499512 at [6364] = 25; at [6364] = 5 (second '
        'course) 0.85, then 0.8499756;')
    say('  flag off with [7BE0] still 1: held; [7BE0] off: +0.0005 per pass (path E) until 0.98, then back to 1.05.')


# ================================================================ B4  (review) two readers of byte [7BE1]
G_6364, G_3234, G_322C, G_81BA, G_80C0, G_80B8, G_80BC, G_8258, G_8260 = (A(0x6364), A(0x3234), A(0x322C), A(0x81BA),
                                                                          A(0x80C0), A(0x80B8), A(0x80BC), A(0x8258),
                                                                          A(0x8260))
CELLS_G = {G_6364: 'f', G_3234: 'f', G_322C: 'f', G_81BA: 'b', FLG2: 'b', FLG1: 'b', FLG0: 'b', G_80C0: 'b',
           G_80B8: 'f', G_8258: 'f', G_8260: 'f'}


def m_042F48(S, rom=ROM):
    """model of 0x042F48 written from the fn_dump listing (042F48-043020)"""
    g = lambda a: S[a][1]
    W = {}
    old = g(G_80B8)
    out, rec, path = 0.0, None, 'off'                          # 042F68 / 042F6E: fr5 = fr14 = 0.0
    if (g(FLG2) & 0xFF) == 1 and not (rd_f(rom, 0x0D2CF4) > g(G_3234)):     # 042F6A cmp/eq #1; 042F74 fcmp/gt fr8,fr6
        if (g(G_81BA) & 0xFF) != 0:                            # 042F78 tst r6,r6; bt 0x042F90 when the byte is 0
            out = m_max(f_sub(old, rd_f(rom, 0x0D2CE0)), 0.0)  # 042F7E-042F8A
            rec, path = out, '81BA'
        elif not ((g(G_80C0) & 0xFF) > rom[0x0D2986]):         # 042F96 cmp/hi r2,r6: T = byte [80C0] > byte 0x0D2986
            out, path = g(G_322C), 'copy'                      # 042F9C (slot): fr14 = fr9 = [322C]
        elif (g(FLG0) & 0xFF) != 1:                            # 042F9E-042FA2
            out, path = m_max(f_sub(old, rd_f(rom, 0x0D2CE4)), 0.0), 'decay'   # 042FA4-042FB4
        elif (g(FLG1) & 0xFF) != 1:                            # 042FB6-042FBA
            out, path = old, 'hold'                            # 043010-043012
        else:
            t = lk1(0x0ADFAC, g(G_6364), rom)                  # 042FBC-042FC0
            W[G_80BC] = ('f', t)                               # 042FC8
            a = m_min(f_sub(g(G_8258), g(G_8260)), rd_f(rom, 0x0D2CD8))     # 042FCA-042FDA
            a = f_add(a, t)                                    # 042FE2 fadd fr8,fr0
            out = m_min(f_add(old, rd_f(rom, 0x0D2CDC)), a)    # 042FE6-042FF2
            rec, path = out, 'rise'
    if rec is not None:                                        # 042FF4-04300A: clamp, then the guarded record write
        lo, hi = rd_f(rom, 0x0D2CE8), rd_f(rom, 0x0D2CEC)
        c = lo if not (rec > lo) else (rec if hi > rec else hi)     # 0x0BE56C CONTRACT
        b = E.f2b(c)
        ck = ~(E.sext(b >> 16, 16) + E.sext(b & 0xFFFF, 16)) & 0xFFFF      # 0x0BDBCC CONTRACT
        W[A(0x3230)] = ('w', ck)
        W[G_322C] = ('f', c)
        W[A(0x3232)] = ('w', ck)
    W[G_80B8] = ('f', out)                                     # 043018: on EVERY call
    return W, path


def passB4():
    say('==== B4  (review) readers of byte [7BE1] outside 0x0399E0: 0x042F48, and the tail of 0x013D58 ====')
    stores, reads, _, _ = linear_access_scan()
    assert lin_sites(reads, FLG1) == {0x013DE4, 0x024906, 0x039D36, 0x039D84, 0x042F62}
    assert lin_sites(stores, FLG1) == {0x039D08}
    assert lin_sites(reads, THRV, 4) == {0x039B5C, 0x039CD0, 0x039CE6, 0x039CFC} and lin_sites(stores, THRV, 4) == {
        0x039CBC}
    assert lin_sites(stores, A(0x5D04)) == {0x0141B0} and lin_sites(reads, A(0x5D04)) == {0x013DEE, 0x0140F2, 0x024916}
    ok(4)
    say('  second scan: byte [7BE1] is read at 013DE4 (0x013D58), 024906 (0x02487C), 039D36 / 039D84 (0x039D1C), 042F62')
    say('  (0x042F48) and nowhere else; [7BD4] is read only inside 0x039B1E; byte [5D04] is stored only at 0141B0.')
    # ---- 0x042F48, whole function
    cal = {a: [E.f2b(rd_f(r, a)) for _, r in REVS] for a in (0x0D2CD8, 0x0D2CDC, 0x0D2CE0, 0x0D2CE4, 0x0D2CE8,
                                                             0x0D2CEC, 0x0D2CF4)}
    assert cal[0x0D2CD8] == [E.f2b(3.0), E.f2b(1.0), E.f2b(1.0)] and cal[0x0D2CDC] == [E.f2b(1.0)] * 3
    assert cal[0x0D2CE0] == cal[0x0D2CE4] == [0x3DCCCCCC] * 3 and cal[0x0D2CE8] == [0] * 3
    assert cal[0x0D2CEC] == [E.f2b(3.0)] * 3 and cal[0x0D2CF4] == [0x3F199999, 0x3F19999A, 0x3F19999A]
    assert [r[0x0D2986] for _, r in REVS] == [38, 38, 38]
    assert [set(tbl(r, 0x0ADFAC)['values']) for _, r in REVS] == [{3.1640625}, {0.0}, {0.0}]   # stock flat 3.16
    assert rd_l(ROM, 0x0ADFAC + 8) == 0x000D38A0        # data pointer: the definitions' "Timing Compensation B (IAT)"
    rng = random.Random(42148)
    paths = {}
    for i in range(1500):
        S = norm({G_6364: ('f', rng.uniform(-40.0, 110.0)),
                  G_3234: ('f', rng.choice([1.0, 1.0, 0.7, rd_f(ROM, 0x0D2CF4), 0.59, 0.3])),
                  G_322C: ('f', rng.choice([0.0, 0.5, 1.0, 2.5, 3.0])),
                  G_81BA: ('b', rng.choice([0, 0, 0, 1, 0x80])),
                  FLG2: ('b', rng.choice([1, 1, 1, 0, 2])), FLG1: ('b', rng.choice([1, 1, 0, 2])),
                  FLG0: ('b', rng.choice([1, 1, 0, 2])),
                  G_80C0: ('b', rng.choice([0, 38, 39, 39, 100, 0x80, 0xFF])),
                  G_80B8: ('f', rng.choice([0.0, 0.05, 0.1, 0.5, 1.0, 2.5, 2.95, 3.5, rng.uniform(0.0, 4.0)])),
                  G_8258: ('f', rng.uniform(-5.0, 15.0)), G_8260: ('f', rng.uniform(-5.0, 15.0))})
        e = new_emu(ROM, S)
        e.stub(0x00317C, r0=0)                              # critical-section pair inside 0x0BDBCC (ldc sr)
        e.stub(0x003190, r0=0)
        call(e, 0x042F48, 'B4a')
        W, path = m_042F48(S, ROM)
        check_writes(e, W, f'B4 0x042F48 #{i} {path}')
        check_reads(e, S, f'B4 0x042F48 #{i} {path}')
        assert G_80B8 in e.writes                           # [80B8] is stored on every call
        paths[path] = paths.get(path, 0) + 1
    assert set(paths) == {'off', '81BA', 'copy', 'decay', 'hold', 'rise'}, paths
    n = assert_coverage(0x042F48, ['B4a'], '0x042F48')
    say(f'  0x042F48 (1,500 states, exact write sets, all {n} CFG addresses): [80B8] is stored on EVERY call; paths '
        f'{dict(sorted(paths.items()))}')
    say('    off    byte [7BE2] != 1 or [0x0D2CF4] > [3234]:            [80B8] = 0.0')
    say('    81BA   byte [81BA] != 0:   v = max([80B8] - [0x0D2CE0], 0.0); [80B8] = v; record [322C] = clamp(v, 0, 3)')
    say('    copy   byte [80C0] <= byte 0x0D2986 (38):                  [80B8] = [322C]')
    say('    decay  byte [7BE0] != 1:                                   [80B8] = max([80B8] - [0x0D2CE4], 0.0)')
    say('    hold   byte [7BE1] != 1:                                   [80B8] unchanged')
    say('    rise   v = min([80B8] + [0x0D2CDC], min([8258] - [8260], [0x0D2CD8]) + 0x0ADFAC([6364])); [80B8] = v; '
        'record [322C] = clamp(v, 0, 3)')
    # ---- the tail of 0x013D58 (0140F2-0141B6), run from the function's own state at 0140F2
    c0, c1, c2 = rd_f(ROM, 0x0C0BBC), rd_f(ROM, 0x0C0BB8), rd_f(ROM, 0x0C0BC0)
    assert all((rd_f(r, 0x0C0BBC), rd_f(r, 0x0C0BB8), rd_f(r, 0x0C0BC0)) == (0.0, 100.0, 0.0) for _, r in REVS)
    assert rd_l(ROM, 0x014244) == E.f2b(100.0) and rd_l(ROM, 0x014250) == E.f2b(1 / 256.0)
    assert rd_h(ROM, 0x013E52) == 0x8F03 and rd_h(ROM, 0x013E54) == 0x6BEC     # bf/s; slot extu.b r14,r11 (r14 = [7BE0])
    X, BC, CC, O98, B5D04, B5D16, B79C8 = A(0x5CB4), A(0x5CBC), A(0x5CC0), A(0x5C98), A(0x5D04), A(0x5D16), A(0x79C8)
    seen = {}
    tail_exec = set()
    diff_val = diff_latch = 0
    for i in range(1200):
        be0, be1 = rng.choice([1, 1, 0, 2]), rng.choice([1, 1, 0, 2])
        b04 = rng.choice([0, 0, 1, 1, 2])
        b79c8 = rng.choice([0, 1])
        x = f32(rng.choice([rng.uniform(0.0, 180.0), 100.0, 99.99, 100.004, 50.0, 150.0]))
        old = f32(rng.choice([rng.uniform(0.0, 180.0), 100.0, x, f32(x) + 0.002, 60.0]))
        e = E.Emu(ROM)                                      # RAM all zero, as after a reset
        for a in (0x0BE81C, 0x0BE82C, 0x00317C, 0x003190):
            e.stub(a, r0=0)
        for a, v in ((FLG0, be0), (FLG1, be1), (B5D04, b04), (B79C8, b79c8)):
            put(e, a, 'b', v)
        e.gbr = 0xFFFF0ABC
        assert e.call(0x013D58, regs=dict(SENT_R), fregs=dict(SENT_F), stop_at=(0x0140F2,)) == 0x0140F2
        assert e.gbr == A(0x5C98) and e.R[11] == be0 and e.ram[B5D04 - E.RAM_LO] == b04
        put(e, X, 'f', x)
        put(e, BC, 'f', old)
        e.writes = {}
        assert resume(e) == 'return' and e.gbr == 0xFFFF0ABC
        W = {}
        f76 = b04                                           # frame+76 = byte [5D04] as read at 013DEE
        if b04 == 1:                                        # 0140F2-0140F6 -> 014146
            W[CC] = ('f', old)
            bc = m_max(f_sub(old, c0), c1) if be0 == 1 else m_min(f_add(old, c2), x)
            cls = 'latched,[7BE0]' if be0 == 1 else 'latched'
        elif be0 == 1 and be1 == 1:                         # 0140F8-014104 -> 014106 (the [7BE1] branch)
            W[CC] = ('f', x)
            bc = m_max(f_sub(x, c0), c1)
            f76 = 1                                         # 014132-014138
            cls = 'gated'
        else:                                               # 01413A
            bc = 100.0
            cls = 'ungated'
        if not m_outside(bc, x, 1 / 256.0):                 # 01418E-0141AA
            f76 = 0
        W.update({BC: ('f', bc), O98: ('f', m_min(x, bc)), B5D04: ('b', f76), B5D16: ('b', b79c8)})
        check_writes(e, W, f'B4 0x013D58 tail #{i} {cls}')
        tail_exec |= {pc for pc in e.executed if 0x0140F2 <= pc < 0x0141D6}
        seen[cls] = seen.get(cls, 0) + 1
        if cls == 'gated':
            assert W[O98][1] == x                           # min(x, max(x - 0.0, 100.0)) = x
            assert f76 == (1 if x < 100.0 - 1 / 256.0 else 0)
            diff_val += m_min(x, 100.0) != x                # what the ungated path would have stored
            diff_latch += f76
    assert set(seen) == {'latched', 'latched,[7BE0]', 'gated', 'ungated'} and diff_val > 0 and diff_latch > 0
    need = {pc for (pc, role) in FC.reg_states(ROM, 0x013D58) if 0x0140F2 <= pc < 0x0141D6}
    assert need <= tail_exec, [hex(x) for x in sorted(need - tail_exec)]
    ok(5)
    say(f'  0x013D58 tail 0140F2-0141B6 (1,200 runs from the function\'s own state at 0140F2, [5CB4] / [5CBC] set there; '
        f'exact write sets; all {len(need)} tail addresses executed): {dict(sorted(seen.items()))}')
    say('    byte [5D04] != 1, bytes [7BE0] == [7BE1] == 1 ("gated"):  [5CC0] = [5CB4]; [5CBC] = max([5CB4] - 0.0, 100.0);')
    say('        [5C98] = min([5CB4], [5CBC]) = [5CB4]; byte [5D04] = 1 unless [5CBC] is within 1/256 of [5CB4]')
    say('    otherwise with byte [5D04] != 1 ("ungated"):              [5CBC] = 100.0; [5C98] = min([5CB4], 100.0)')
    say(f'    so the [7BE1] branch changes the VALUE of [5C98] only when [5CB4] > 100 ({diff_val} of the gated runs), '
        f'and it LATCHES byte [5D04] = 1')
    say(f'    whenever [5CB4] < 100 - 1/256 ({diff_latch} of the gated runs); [5D04] is bit 3 of the status byte [6892].')


# ================================================================ L  optional log cross-check
LOG = os.path.join(ROOT, 'logs', '11-20 20.19c', '1120 20.19c.csv')
LOG_MD5 = '2038a26ebff22c0e8cc9159b5271e46b'


def passL():
    say('==== L  OPTIONAL log cross-check (NOT byte evidence) ====')
    if not os.path.exists(LOG):
        say('  log file not present -- skipped')
        return
    import bisect
    import csv
    import statistics
    pinned = hashlib.md5(open(LOG, 'rb').read()).hexdigest() == LOG_MD5
    say(f'  {os.path.relpath(LOG, ROOT)}  md5 {"matches: numbers asserted" if pinned else "differs: numbers printed only"}')
    t = tbl(ROM, R_ALT)
    ax_l, ax_r, V = t['axes']['y'], t['axes']['x'], t['values']
    rt = tbl(ROM, R_RAMP)

    def ia(ax, x):
        if x <= ax[0]:
            return 0, 0, 0.0
        if x >= ax[-1]:
            return len(ax) - 1, len(ax) - 1, 0.0
        i = bisect.bisect_right(ax, x) - 1
        return i, i + 1, (x - ax[i]) / (ax[i + 1] - ax[i])

    def cellv(load, rpm):
        i0, i1, fi = ia(ax_r, rpm)
        j0, j1, fj = ia(ax_l, load)
        a = V[i0][j0] + (V[i0][j1] - V[i0][j0]) * fj
        b = V[i1][j0] + (V[i1][j1] - V[i1][j0]) * fj
        return a + (b - a) * fi

    def ratev(rpm):
        i0, i1, f = ia(rt['axes']['x'], rpm)
        return rt['values'][i0] + (rt['values'][i1] - rt['values'][i0]) * f
    for ld, rpm in ((1.37, 3048.0), (2.5, 4038.0), (0.9, 1953.0), (3.3, 5100.0)):      # the float model vs the ROM
        assert abs(cellv(ld, rpm) - lk2(R_ALT, ld, rpm)) < 2e-4, (ld, rpm)
        assert abs(ratev(rpm) - lk1(R_RAMP, rpm)) < 1e-6
    thr_min = rd_f(ROM, C_CC170)
    R = []
    for r in csv.DictReader(open(LOG)):
        ffb = float(r['FFB'])
        c = cellv(float(r['load']), float(r['RPM']))
        R.append((float(r['time']), 14.7 / ffb - 1.0 if ffb > 0 else 0.0, c if c >= thr_min else 0.0,
                  float(r['RPM']), float(r['Throttle']), r['src'], float(r['ECT'])))
    n70 = sum(1 for x in R if x[4] >= 70.0)
    n875 = sum(1 for x in R if x[4] >= 87.5)             # 70 x 1.25: the floor threshold if logged = 1.25 x ECU value
    n56 = sum(1 for x in R if x[4] >= 56.0)              # 70 / 1.25: the same if the factor went the other way
    say(f'  {len(R)} samples at 0.04 s; logged Throttle >= 70 on {n70} sample(s) (maximum {max(x[4] for x in R):.1f}); '
        f'>= 87.5 on {n875}; >= 56 on {n56}: the throttle floor is off in this log at any of the three scales')
    say('  assumptions (NOT established here): logged FFB = 14.7 / [730C]; logged load / RPM = [63F8] / [6624]; the scale')
    say('  of logged Throttle against [62DC] (docs/pedal-throttle.md:199-201 has logged Throttle = 1.25 x f32[0xFFFF62D4],')
    say('  a different cell and a factor; neither is decoded here -- hence the three thresholds above); the call rate of')
    say('  0x04AA58 (the replay is run at two rates below)')

    def sim(calls_per_s):
        """mode-0 model of 0x03606C (gate open, floors 0, [79A0] = 1) replayed at a given call rate"""
        out = []
        o, prev, tgt_old, acc = 0.0, 0, 0.0, 0.0
        for (_, _, c, rpm, _, _, _) in R:
            n = calls_per_s(rpm) * 0.04 + acc
            k = int(n)
            acc = n - k
            for _ in range(k):
                act = 1 if c > EPS else 0
                if (act and not prev) or abs(o - tgt_old) > EPS:
                    o = min(o + ratev(rpm), c)
                else:
                    o = c
                tgt_old, prev = c, act
            out.append(o)
        return out
    simA = sim(lambda rpm: rpm / 30.0)          # twice per engine revolution
    simB = sim(lambda rpm: 100.0)               # a fixed 100 calls / s, for contrast
    ev = []
    i = 30
    while i < len(R) - 80:
        if (all(R[k][2] == 0.0 for k in range(i - 8, i)) and R[i][2] > 0.0
                and min(R[k][2] for k in range(i + 3, i + 30)) > 0.10 and R[i][5] == R[i + 40][5] and R[i][6] > 160.0):
            ev.append(i)
            i += 100
        else:
            i += 1
    say(f'  entry events (map cell 0 for 8 samples, then > 0.10 for the next 1.2 s, coolant > 160 F): {len(ev)}')
    say('    t after   median     median     FFB - (1 + cell)       FFB - (1 + replayed [798C])')
    say('    entry     14.7/FFB-1 map cell   median                 median   (2 calls / rev)')
    med_c, med_x = {}, {}
    for d in range(-2, 31, 2):
        s1 = statistics.median(R[i + d][1] for i in ev)
        c1 = statistics.median(R[i + d][2] for i in ev)
        dc = statistics.median(R[i + d][1] - R[i + d][2] for i in ev)
        dx = statistics.median(R[i + d][1] - simA[i + d] for i in ev)
        med_c[d], med_x[d] = dc, dx
        say(f'    {d * 0.04:+.2f} s   {s1:6.3f}     {c1:6.3f}     {dc:+.3f}                 {dx:+.3f}')
    errA, errB = [], []
    say('    event t     rpm   cell    ramp end, 2/rev   ramp end, 100/s   peak of FFB - (1 + cell)')
    for i in ev:
        endA = next((d for d in range(2, 60) if simA[i + d] == R[i + d][2]), None)
        endB = next((d for d in range(2, 60) if simB[i + d] == R[i + d][2]), None)
        D = [R[i + d][1] - R[i + d][2] for d in range(4, 31)]
        pk = 4 + max(range(len(D)), key=lambda j: D[j])
        errA.append((pk - endA) * 0.04)
        errB.append((pk - endB) * 0.04)
        say(f'    {R[i][0]:9.2f}  {R[i + 8][3]:5.0f}  {R[i + 8][2]:.3f}   {endA * 0.04:5.2f} s           '
            f'{endB * 0.04:5.2f} s           {pk * 0.04:5.2f} s  ({max(D):+.3f})')
    sdA, sdB = statistics.pstdev(errA), statistics.pstdev(errB)
    say(f'  hump peak minus replayed ramp end: 2 calls/rev mean {statistics.mean(errA):+.3f} s sd {sdA:.3f} s;  '
        f'100 calls/s mean {statistics.mean(errB):+.3f} s sd {sdB:.3f} s')
    say('  reading (an INFERENCE under the assumptions above, not a result): FFB - (1 + cell) rises for about 0.6 s')
    say('  after entry and then falls; with the ramp of [798C] replayed the remainder falls from the first sample on.')
    say('  That fits "the hump is what the other addends still hold when [798C] reaches its map value"; it needs the')
    say('  0x04AA58 call rate and logged FFB = 14.7 / [730C], and neither is established.')
    if pinned:
        assert len(R) == 120652 and n70 == 1 and len(ev) == 16
        assert n875 == 1 and n56 == 3
        assert med_c[4] < med_c[8] < med_c[12] < med_c[16] and med_c[16] > med_c[24] > med_c[30]     # the hump
        assert 0.07 < med_c[16] < 0.09
        assert med_x[2] > med_x[4] > med_x[6] > med_x[8] > med_x[10] > med_x[12]                    # falls
        assert med_x[16] > med_x[20] > med_x[24] > med_x[30]
        assert sdA < sdB and abs(statistics.mean(errA)) < 0.16
        ok(6)


def main(argv=()):
    passes = [('A0', passA0), ('A1', passA1), ('A2', passA2), ('A3', passA3), ('A4', passA4), ('A5', passA5),
              ('A6', passA6), ('A7', passA7), ('A8', passA8), ('B0', passB0), ('B1', passB1), ('B2', passB2),
              ('B3', passB3), ('B4', passB4), ('L', passL)]
    want = [a.upper() for a in argv]
    assert all(w in dict(passes) for w in want), f'unknown pass in {want}'
    for name, fn in passes:
        if not want or name in want:
            fn()
    if want:
        say(f'PARTIAL RUN {want}: {CHECKS} asserted checks')
    else:
        say(f'ALL PASSED  {CHECKS} asserted checks')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
