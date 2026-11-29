#!/usr/bin/env python3
"""Emulation check for the requested-torque chain: ROM function 0x0BCEA4 (pedal -> requested torque),
the writer of its third limit 0x0BD514, the seven stages that carry its output to the cell the
definition tables are indexed by (0x0BCD46, 0x0BCBBA, 0x0BCB2A, 0x0BCAA0, 0x0BC728, 0x0BC87C, 0x0BC608,
0x0BC57C), the producer of the tip-in ramp parameters 0x04F6E8, the throttle-target stage 0x0BC468, the
two leaves 0x022CF4 / 0x0717B2, the three callers (0x04F2FC, 0x04F368, 0x04F574) and the consumers that
put the final cell on a definition-named axis (0x0139F0, 0x013D58, 0x0BC468).
Added by the settle pass (2026-11-28, REVIEW HISTORY of the trace): the chain stage 0x04F9D8 (writer of the
rate-factor latch byte [85D8]), the writers of the gate bytes 0x0BB52C / 0x0559D8 / 0x0559CE, the rise
ramp's threshold jump, the init path through 0x047C40, and 0x0BD68C on clipped and plateau values.

    python3 scripts/trace/emu_requested_torque.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Trace:         disassembly/analysis/requested_torque_trace.txt

What it does
------------
Every stage is run in scripts/sh2e_emu.py (real callees, from ROM) against a Python MODEL written from
the bytes, and per case the script asserts: every non-stack RAM byte the ROM wrote equals the model's
(the exact SET of written bytes too), and r8-r14, r15, GBR, fr12-fr15 are restored.
Four images, all IN MEMORY (nothing on disk is written):
    REAL   rom/AE5L600L 20g rev 20.19c.bin        STOCK  rom/ae5l600l.bin
    E      rom/AE5L600L 20g rev 20.19e.bin
    UNIQ   REAL with every table these functions read given data unique to that table and cell, the
           three blend tables given weights other than 1.0, the three all-zero tables given non-zero
           data, the option byte 0x0F8A87 raised to 3 (opens the branch the shipped byte 0 closes), the
           flat caps lowered and the rate constants made distinct -- so that naming the wrong record, the
           wrong argument order or the wrong constant FAILS here even where REAL holds equal values.
Table lookups in the model are made by running the ROM's own verified helpers 0x0BE8E4 / 0x0BE830
(batch 1, corrections item 107) on the same image; section `axes` checks them against
desc_types.read_table + bilinear interpolation, which is what proves the argument ORDER in physical
terms (fr4 = the +4 axis, fr5 = the +8 axis).

ROUNDING: fadd / fsub / fmul / fmac in the models are the exact result rounded TOWARD ZERO (only
sh2e_emu.rz_bits is shared with the emulator); fmac is taken as fused, as the emulator takes it. With the
shipped blend tables (all 1.0) every blend is T*1 + 0*other, exact under either assumption. No claim in
the trace depends on the last bit of a float.

Names here are neutral on purpose: nothing in this file establishes what a RAM cell physically is --
identities come from the definition axis a cell is fed to (section `axes`).

Stubs: only the critical-section pair 0x00317C / 0x003190 (the emulator raises on `ldc sr`); the caller
checks additionally replace callees by recorders to capture call order and arguments.

Sections (each prints what it established; any failed assertion exits non-zero)
    check_leaves      0x022CF4 and 0x0717B2 over all 256 byte values
    check_axes        definition joins (data and axis pointers) of the 11 named records; lookup helper vs
                      read_table + bilinear interpolation (argument order)
    check_0BCEA4      2,014 calls on four images + the self-test results per bin
    simple_grid       0x0BD514 0x0BCD46 0x0BCBBA 0x0BCB2A 0x0BCAA0 0x0BC728 0x0BC87C 0x0BC608 0x0BC57C 0x0BC468
    check_04F6E8      the ramp-parameter producer, and the example quoted in the trace
    check_ramp_bound  0x0BC728: the bound is max(prev + rate, threshold), so the output can jump to a
                      threshold in one pass whatever the rates are (the reviewer's counter-example)
    check_04F9D8      the latch stage: counter [85D6], latch [85D8], previous-pass byte [873C]
    check_gates       0x0BB52C (latch byte [6155]), 0x0559D8 ([8C54]), 0x0559CE ([8C50])
    check_callers     0x04F2FC (order, r4 = 0), 0x04F368 (27 self-test calls in critical sections), 0x04F574
    check_init_path   0x047C40 reaches 0x04F574 only on its byte [8EDC] == 0 path, after 0x02272C -> 0x022760
                      has stored byte [65C5]
    check_mode_bytes  0x015C14 / 0x015BFA store 0; 0x01436E calls both unconditionally; the task-9 body calls
                      0x01436E and then 0x04F2FC with no conditional branch between
    check_chain       whole passes of 0x04F2FC from the reset state: 60 steady states on three bins, a
                      70-pass transient (rise ramp, fall decay), the tip-ins that set the [85D8] latch and
                      the ones that do not, and what the gate bytes [6155] / [8C54] do to the steady state
    check_consumers   0x0139F0 ("Target Boost_") and 0x013D58 (both wastegate tables) index by [8558]; the
                      inverse lookup in 0x0BD68C, observed at 15 points and on clipped / plateau values
    show_calibration  stock / 20.19c / 20.19e: maps, limits, what is identical, the [85B8] grids
    check_audit       added by the independent audit (2026-11-28): [85B8] against read_table + bilinear
                      (not the ROM helper); a non-unit blend weight; inputs the cases above do not use; the
                      selector cannot move [85B8] in stock; the readers 0x02362C ([8564] / [8570] -> byte
                      [6790] -> how [679C] is formed), 0x014DEE ([8558] -> [5D8C]) and 0x0243B6 (byte [6880])
    check_coverage    every reachable instruction of the 16 modelled functions was executed
Runs in about 4 minutes. Deterministic (own LCG, no random module).
"""
import hashlib
import math
import os
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402
import desc_types as DT       # noqa: E402

BIN = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
REAL = open(BIN, 'rb').read()
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
REV_E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
assert hashlib.md5(REAL).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'

f2b, b2f = E.f2b, E.b2f
M32 = 0xFFFFFFFF
NAN = 0x7FC00000
ONE = f2b(1.0)
ZERO = 0


def U8(img, a): return img[a]
def U16(img, a): return struct.unpack_from('>H', img, a)[0]
def U32(img, a): return struct.unpack_from('>I', img, a)[0]
def FB(img, a): return U32(img, a)                    # float32 BITS of a ROM cell


# --------------------------------------------------------------------------------------------------
# arithmetic of the models: exact, rounded toward zero (independent of the emulator's instruction code)
# --------------------------------------------------------------------------------------------------
def _fin(*bits):
    return all(math.isfinite(b2f(b)) for b in bits)


def _rz(q, fallback):
    return f2b(fallback) if q == 0 else E.rz_bits(q)


def fadd(a, b):
    x, y = b2f(a), b2f(b)
    if not _fin(a, b):
        return f2b(x + y)
    return _rz(Fraction(x) + Fraction(y), x + y)


def fsub(a, b):
    x, y = b2f(a), b2f(b)
    if not _fin(a, b):
        return f2b(x - y)
    return _rz(Fraction(x) - Fraction(y), x - y)


def fmul(a, b):
    x, y = b2f(a), b2f(b)
    if not _fin(a, b):
        return f2b(x * y)
    return _rz(Fraction(x) * Fraction(y), x * y)


def fmac(f0, m, n):
    """FRn = FR0 * FRm + FRn, one rounding (fused)."""
    x, y, z = b2f(f0), b2f(m), b2f(n)
    if not _fin(f0, m, n):
        return f2b(x * y + z)
    return _rz(Fraction(x) * Fraction(y) + Fraction(z), x * y + z)


def gt(a, b):
    """a > b as fcmp/gt decides it (False if either is NaN)."""
    return b2f(a) > b2f(b)


def fmin(f4, f5):            # 0x0BE970: fr4 if fr5 > fr4 else fr5
    return f4 if gt(f5, f4) else f5


def fmax(f4, f5):            # 0x0BE960: fr4 if fr4 > fr5 else fr5
    return f4 if gt(f4, f5) else f5


def fclamp(x, lo, hi):       # 0x0BE56C
    if not gt(x, lo):
        return lo
    if gt(hi, x):
        return x
    return hi


def fdiv(a, b):              # 0x0BE628
    x, y = b2f(a), b2f(b)
    if y == 0.0:
        if x == 0.0:
            return 0
        return 0x7F7FFFFF if x > 0 else 0xFF7FFFFF if x < 0 else f2b(x)
    if not _fin(a, b):
        return f2b(x / y)
    return _rz(Fraction(x) / Fraction(y), x / y)


def isnan(b):
    return (b & 0x7F800000) == 0x7F800000 and (b & 0x007FFFFF) != 0


def ck(bits):                # REC8 check word (helpers_desc_read_trace.txt)
    return ~((bits >> 16) + (bits & 0xFFFF)) & 0xFFFF


# --------------------------------------------------------------------------------------------------
# machine
# --------------------------------------------------------------------------------------------------
def machine(img):
    e = E.Emu(img)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190)
    return e


_LK = {}


def lookup2(img, rec, x4, x8):
    """ROM 0x0BE8E4 on this image: r4 = record, fr4 -> +4 axis, fr5 -> +8 axis; returns fr0 bits."""
    k = (id(img), rec, x4, x8)
    if k not in _LK:
        e = machine(img)
        e.FR[4], e.FR[5] = x4, x8
        e.call(0x0BE8E4, regs={4: rec})
        _LK[k] = e.FR[0]
    return _LK[k]


def lookup1(img, rec, x):
    """ROM 0x0BE830 on this image: r4 = record, fr4 = x; returns fr0 bits."""
    k = (id(img), rec, x)
    if k not in _LK:
        e = machine(img)
        e.FR[4] = x
        e.call(0x0BE830, regs={4: rec})
        _LK[k] = e.FR[0]
    return _LK[k]


class Mem:
    """The model's view of RAM: reads fall through to the poked start state; writes are recorded."""

    def __init__(self, start):
        self.start = dict(start)          # byte address -> value
        self.w = {}                       # byte address -> value written by the model

    def rb(self, a):
        a &= M32
        return self.w.get(a, self.start.get(a, 0))

    def r(self, a, n):
        return int.from_bytes(bytes(self.rb(a + i) for i in range(n)), 'big')

    def wr(self, a, n, v):
        for i, b in enumerate((v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')):
            self.w[(a + i) & M32] = b

    # REC8 helpers
    def rec_validate(self, a):
        """0x0BDCB6: 0 = valid (both check words refreshed), 1 = invalid (untouched)."""
        c = ck(self.r(a, 4))
        if c == self.r(a + 4, 2) or c == self.r(a + 6, 2):
            self.wr(a + 4, 2, c)
            self.wr(a + 6, 2, c)
            return 0
        return 1

    def rec_write(self, a, bits):
        """0x0BDBCC: NaN is refused (nothing written)."""
        if isnan(bits):
            return 1
        self.wr(a + 4, 2, ck(bits))
        self.wr(a, 4, bits)
        self.wr(a + 6, 2, ck(bits))
        return 0

    def seq(self, k):
        """0x0717B2: byte [979D] = sat_u8([979D] + 1) if it equals k, else 0xFF."""
        v = self.rb(0xFFFF979D)
        self.wr(0xFFFF979D, 1, min(v + 1, 0xFF) if v == (k & 0xFF) else 0xFF)


def pokes_to_bytes(pokes):
    out = {}
    for a, (n, v) in pokes.items():
        for i, b in enumerate((v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')):
            out[(a + i) & M32] = b
    return out


SAVED = (8, 9, 10, 11, 12, 13, 14)
STATS = {}
COV = {}


def run_case(img, entry, arg, pokes, model, tag, regs=None):
    """Run entry(r4 = arg) on img with RAM = pokes ({addr: (size, value)}); compare with model(Mem)."""
    e = machine(img)
    start = pokes_to_bytes(pokes)
    for a, b in start.items():
        e.ram_u8(a, b)
    rg = {4: arg}
    for i, r in enumerate(SAVED):
        rg[r] = 0xA5A50000 + 0x1111 * (i + 1)
    rg.update(regs or {})
    e.gbr = 0xFFFF1234
    for n in (12, 13, 14, 15):
        e.FR[n] = 0x40000000 + n
    e.call(entry, regs=rg)
    for r in SAVED:
        assert e.R[r] == rg[r], f'{tag}: r{r} not restored'
    assert e.R[15] == E.STACK_TOP and e.gbr == 0xFFFF1234, f'{tag}: r15/GBR not restored'
    for n in (12, 13, 14, 15):
        assert e.FR[n] == 0x40000000 + n, f'{tag}: fr{n} not restored'
    m = Mem(start)
    model(m)
    got = dict(e.writes)
    if got != m.w:
        bad = sorted(set(got) | set(m.w))
        lines = [f'  {a:08X}: rom {got.get(a)!r} model {m.w.get(a)!r}' for a in bad if got.get(a) != m.w.get(a)]
        raise AssertionError(f'{tag}: RAM writes differ\n' + '\n'.join(lines[:40]))
    STATS[entry] = STATS.get(entry, 0) + 1
    COV.setdefault(entry, set()).update(e.executed)
    return e, m


# --------------------------------------------------------------------------------------------------
# 0x0BCEA4  pedal -> requested torque
# --------------------------------------------------------------------------------------------------
# slot (GBR 0xFFFF8680 + d): normal-mode record, test-mode record
SLOTS = {
    0xFFFF875C: (0x0AF29C, 0x0ABC84),   # +220 limit for candidate A      (x4 = engine speed, x8 = gear)
    0xFFFF8760: (0x0AF2B8, 0x0ABCA0),   # +224 limit for candidate C
    0xFFFF8764: (0x0AF328, 0x0ABC30),   # +228 map A, ALTERNATE set
    0xFFFF8768: (0x0AF2D4, 0x0ABC30),   # +232 map A                      (x4 = pedal, x8 = engine speed)
    0xFFFF876C: (0x0AF360, 0x0ABC4C),   # +236 map B, alternate
    0xFFFF8770: (0x0AF30C, 0x0ABC4C),   # +240 map B
    0xFFFF8774: (0x0AF344, 0x0ABC68),   # +244 map C, alternate
    0xFFFF8778: (0x0AF2F0, 0x0ABC68),   # +248 map C
    0xFFFF877C: (0x0AF1D8, 0x0ABBC8),   # +252 blend weight of candidate A (x4 = vehicle speed, x8 = pedal)
    0xFFFF8780: (0x0AF210, 0x0ABC00),   # +256 blend weight of candidate B
    0xFFFF8784: (0x0AF1F4, 0x0ABBE4),   # +260 blend weight of candidate C
}
# test-mode scalars by arg (1, 2, other): pedal, engine speed, vehicle speed, limit of B, previous A / B / C
TESTK = {
    1: (0x0C4C40, 0x0C4C4C, 0x0C4C58, 0x0C4C64, 0x0C4C68, 0x0C4C74, 0x0C4C80),
    2: (0x0C4C44, 0x0C4C50, 0x0C4C5C, 0x0C4C64, 0x0C4C6C, 0x0C4C78, 0x0C4C84),
    3: (0x0C4C48, 0x0C4C54, 0x0C4C60, 0x0C4C64, 0x0C4C70, 0x0C4C7C, 0x0C4C88),
}


def model_0BCEA4(img, arg, out=None):
    def model(m):
        a = arg & 0xFF
        gearf = f2b(float(m.rb(0xFFFF6810)))
        b5db8 = m.rb(0xFFFF5DB8)
        flag = 1 if m.rb(0xFFFF65C5) == 1 else 0                  # 0x022CF4
        st5e94 = m.rb(0xFFFF5E94)
        if a == 0:
            rpm, pedal, speed = m.r(0xFFFF679C, 4), m.r(0xFFFF64D8, 4), m.r(0xFFFF65FC, 4)
            mode = m.rb(0xFFFF5DB5)
            for s, (rn, _) in SLOTS.items():
                m.wr(s, 4, rn)
            lim_b = m.r(0xFFFF85C4, 4)
            inv = []
            for rec, fl in ((0xFFFF85EC, 0xFFFF8734), (0xFFFF85F4, 0xFFFF8735), (0xFFFF85FC, 0xFFFF8736)):
                v = m.rec_validate(rec)
                m.wr(fl, 1, v)
                inv.append(v)
            prev = [m.r(0xFFFF85EC, 4), m.r(0xFFFF85F4, 4), m.r(0xFFFF85FC, 4)]
            first = [m.rb(0xFFFF8738), m.rb(0xFFFF8739), m.rb(0xFFFF873A)]
            k = 0
        else:
            k = a if a in (1, 2) else 3
            mode = k
            kp, kr, ks, kl, ka, kb, kc = TESTK[k]
            pedal, rpm, speed, lim_b = FB(img, kp), FB(img, kr), FB(img, ks), FB(img, kl)
            prev = [FB(img, ka), FB(img, kb), FB(img, kc)]
            for s, (_, rt) in SLOTS.items():
                m.wr(s, 4, rt)
            inv = [0, 0, 0]
            first = [1, 1, 1]
        col = 1 if a else 0
        alt = (flag == 0) and (st5e94 < U8(img, 0x0F8A87))
        ra = SLOTS[0xFFFF8764 if alt else 0xFFFF8768][col]
        rb = SLOTS[0xFFFF876C if alt else 0xFFFF8770][col]
        rc = SLOTS[0xFFFF8774 if alt else 0xFFFF8778][col]
        va = lookup2(img, ra, pedal, rpm);  m.wr(0xFFFF8718, 4, va)
        vb = lookup2(img, rb, pedal, rpm);  m.wr(0xFFFF871C, 4, vb)
        vc = lookup2(img, rc, pedal, rpm);  m.wr(0xFFFF8720, 4, vc)
        la = lookup2(img, SLOTS[0xFFFF875C][col], rpm, gearf);  m.wr(0xFFFF8708, 4, la)
        t1 = fmin(la, va)
        t2 = fmin(lim_b, vb)
        lb = lookup2(img, SLOTS[0xFFFF8760][col], rpm, gearf);  m.wr(0xFFFF8714, 4, lb)
        t3 = fmin(lb, vc)
        w1r = lookup2(img, SLOTS[0xFFFF8784][col], speed, pedal);  m.wr(0xFFFF8724, 4, w1r)
        w1 = fclamp(w1r, ZERO, ONE)
        cand_c = fmac(fsub(ONE, w1), t1, fmul(t3, w1))             # w1*T3 + (1-w1)*T1
        w2r = lookup2(img, SLOTS[0xFFFF877C][col], speed, pedal);  m.wr(0xFFFF8728, 4, w2r)
        w2 = fclamp(w2r, ZERO, ONE)
        cand_a = fmac(fsub(ONE, w2), t3, fmul(t1, w2))             # w2*T1 + (1-w2)*T3
        w3r = lookup2(img, SLOTS[0xFFFF8780][col], speed, pedal);  m.wr(0xFFFF872C, 4, w3r)
        w3 = fclamp(w3r, ZERO, ONE)
        cand_b = fmac(fsub(ONE, w3), t3, fmul(t2, w3))             # w3*T2 + (1-w3)*T3
        cand = [cand_a, cand_b, cand_c]
        for i in range(3):
            if inv[i] == 1:
                prev[i] = cand[i]
        for i in range(3):
            if first[i] == 0:
                prev[i] = cand[i]
                first[i] = 1
        d = [fsub(cand[i], prev[i]) for i in range(3)]
        if mode == 1:
            pick = 0
        elif mode == 2:
            pick = 2
        elif mode == 3:
            pick = 1
        else:
            pick = 0 if b5db8 == 0 else 1
        sel, dsel = cand[pick], d[pick]
        if a == 0:
            m.wr(0xFFFF8598, 4, t1)
            m.wr(0xFFFF859C, 4, t2)
            m.wr(0xFFFF85A4, 4, t3)
            m.wr(0xFFFF85C8, 4, w2)
            m.wr(0xFFFF85CC, 4, w3)
            m.wr(0xFFFF85A8, 4, w1)
            m.wr(0xFFFF85AC, 4, d[0])
            m.wr(0xFFFF85B0, 4, d[1])
            m.wr(0xFFFF85B4, 4, d[2])
            m.wr(0xFFFF85A0, 4, rpm)
            if m.rb(0xFFFF873B) != 0:
                m.seq(7)
            for i, fl in enumerate((0xFFFF8738, 0xFFFF8739, 0xFFFF873A)):
                m.wr(fl, 1, first[i])
            m.wr(0xFFFF85B8, 4, sel)
            m.wr(0xFFFF8680, 4, ~sel)
            m.wr(0xFFFF85BC, 4, dsel)
            m.wr(0xFFFF8684, 4, ~dsel)
            for i, (rec, sh) in enumerate(((0xFFFF85EC, 0xFFFF8688), (0xFFFF85F4, 0xFFFF868C),
                                           (0xFFFF85FC, 0xFFFF8690))):
                m.rec_write(rec, cand[i])
                m.wr(sh, 4, ~cand[i])
        elif a == 1:
            m.wr(0xFFFF860C, 4, sel)
            m.wr(0xFFFF8610, 4, dsel)
        elif a == 2:
            m.wr(0xFFFF8614, 4, sel)
            m.wr(0xFFFF8618, 4, dsel)
        else:
            m.wr(0xFFFF861C, 4, sel)
            m.wr(0xFFFF8620, 4, dsel)
        if out is not None:
            out.update(t1=t1, t2=t2, t3=t3, w=(w1, w2, w3), cand=cand, d=d, sel=sel, dsel=dsel, pick=pick,
                       alt=alt, maps=(va, vb, vc), lims=(la, lim_b, lb))
    return model


def rec8(a, bits, good=True):
    """Pokes for a REC8 record."""
    c = ck(bits) if good else (ck(bits) ^ 0x5A5A)
    return {a: (4, bits), a + 4: (2, c), a + 6: (2, c)}


def base_state(pedal=30.0, rpm=3000.0, speed=60.0, gear=3, mode=0, b5db8=0, b65c5=1, st=0, lim_b=500.0,
               prev=(100.0, 110.0, 120.0), good=(True, True, True), first=(1, 1, 1), armed=1, seq=7):
    p = {0xFFFF64D8: (4, f2b(pedal) if not isinstance(pedal, int) else pedal),
         0xFFFF679C: (4, f2b(rpm) if not isinstance(rpm, int) else rpm),
         0xFFFF65FC: (4, f2b(speed) if not isinstance(speed, int) else speed),
         0xFFFF6810: (1, gear), 0xFFFF5DB5: (1, mode), 0xFFFF5DB8: (1, b5db8), 0xFFFF65C5: (1, b65c5),
         0xFFFF5E94: (1, st), 0xFFFF85C4: (4, f2b(lim_b)),
         0xFFFF8738: (1, first[0]), 0xFFFF8739: (1, first[1]), 0xFFFF873A: (1, first[2]),
         0xFFFF873B: (1, armed), 0xFFFF979D: (1, seq)}
    for a, v, g in zip((0xFFFF85EC, 0xFFFF85F4, 0xFFFF85FC), prev, good):
        p.update(rec8(a, f2b(v), g))
    return p


# --------------------------------------------------------------------------------------------------
# the other stages (each: normal call r4 = 0, self-test calls r4 = 1, 2 [, 3])
# --------------------------------------------------------------------------------------------------
def model_0BD514(img, arg):
    def model(m):
        a = arg & 0xFF
        rpm = m.r(0xFFFF679C, 4)                       # read in every mode (0BD532 is a delay slot)
        if a == 0:
            cnt = m.r(0xFFFF5E76, 2)
            st = m.rb(0xFFFF5E94)
            flag = 1 if m.rb(0xFFFF65C5) == 1 else 0
            prev = m.r(0xFFFF85C4, 4)
            lo_rec, hi_rec = 0x0AF16C, 0x0AF180
        else:
            flag = 0
            st = U8(img, 0x0C4739 if a == 1 else 0x0C473A)
            cnt = U16(img, 0x0C4836)
            prev = FB(img, 0x0C4DCC if a == 1 else 0x0C4DD0)
            lo_rec, hi_rec = 0x0AB73C, 0x0AB748
        m.wr(0xFFFF8754, 4, lo_rec)
        m.wr(0xFFFF8758, 4, hi_rec)
        lo = lookup1(img, lo_rec, rpm);  m.wr(0xFFFF870C, 4, lo)
        hi = lookup1(img, hi_rec, rpm);  m.wr(0xFFFF8710, 4, hi)
        if flag == 1:
            cand = lo
        elif st == 4:
            cand = fadd(prev, FB(img, 0x0F8ACC)) if cnt > U16(img, 0x0D6210) else lo
        else:
            cand = fsub(prev, FB(img, 0x0F8AD0)) if cnt > U16(img, 0x0D6212) else prev
        out = fclamp(cand, lo, hi)
        if a == 0:
            m.seq(6)
            m.wr(0xFFFF85C4, 4, out)
            m.wr(0xFFFF86BC, 4, ~out)
        else:
            m.wr(0xFFFF866C if a == 1 else 0xFFFF8670, 4, out)
    return model


def model_0BCD46(img, arg):
    def model(m):
        a = arg & 0xFF
        sel = m.rb(0xFFFF5DEF)
        if a == 0:
            tgt = m.r(0xFFFF85B8, 4)
            if m.rec_validate(0xFFFF85DC) != 0:
                m.rec_write(0xFFFF85DC, tgt)
            prev = m.r(0xFFFF85DC, 4)
            if m.rb(0xFFFF8737) == 0:
                prev = tgt
                m.wr(0xFFFF8737, 1, 1)
            delta = m.r(0xFFFF85BC, 4)
            up = FB(img, 0x0F8AC0 if sel == 0 else 0x0F8AC4)
            dn = FB(img, 0x0F8AC8)
        elif a == 1:
            tgt, prev, delta = FB(img, 0x0C4C18), FB(img, 0x0C4C20), FB(img, 0x0C4C28)
            up = dn = FB(img, 0x0C4C30)
        else:
            tgt, prev, delta = FB(img, 0x0C4C1C), FB(img, 0x0C4C24), FB(img, 0x0C4C2C)
            up = dn = FB(img, 0x0C4C34)
        diff = fsub(tgt, prev)
        x = fadd(prev, delta)
        if gt(ZERO, diff):                              # target below the previous output
            out = fmax(fsub(x, dn), tgt)
        else:
            out = fmin(fadd(x, up), tgt)
        if a == 0:
            if m.rb(0xFFFF873B) != 0:
                m.seq(8)
            m.rec_write(0xFFFF85DC, out)
            m.wr(0xFFFF8694, 4, ~out)
        else:
            m.wr(0xFFFF862C if a == 1 else 0xFFFF8630, 4, out)
    return model


def model_0BCBBA(img, arg):
    def model(m):
        a = arg & 0xFF
        if a == 0:
            x = m.r(0xFFFF5E60, 4)
            s1 = 2 if m.rb(0xFFFF971C) != 0 else 0      # 0x0299BC
            s2 = 2 if m.rb(0xFFFF9704) != 0 else 0      # 0x0297A0
            s3 = 1 if m.rb(0xFFFF65C5) == 1 else 0      # 0x022CF4
            gear = m.rb(0xFFFF6810)
            rec = 0x0AF1C0
        else:
            s1 = s2 = 0
            s3 = 0 if a == 1 else 1
            rec = 0x0AB724
            x = FB(img, 0x0C4D78 if a == 1 else 0x0C4D7C)
            gear = U8(img, 0x0C4736 if a == 1 else 0x0C4737)
        m.wr(0xFFFF874C, 4, rec)
        gf = f2b(float(gear))
        if s1 == 2:
            x = FB(img, 0x0F8ABC)
        if s3 == 0:
            out = fmax(x, FB(img, 0x0F8AB4))
        elif s2 == 0:
            out = lookup1(img, rec, gf)
        else:
            out = FB(img, 0x0F8AB8)
        if a == 0:
            m.seq(9)
            m.wr(0xFFFF8560, 4, x)
            m.wr(0xFFFF85C0, 4, out)
            m.wr(0xFFFF86B8, 4, ~out)
        else:
            m.wr(0xFFFF8648 if a == 1 else 0xFFFF864C, 4, out)
    return model


def model_0BCB2A(img, arg):
    def model(m):
        a = arg & 0xFF
        floor = m.r(0xFFFF60AC, 4)
        if a == 0:
            sw, x, cap = m.rb(0xFFFF6155), m.r(0xFFFF85DC, 4), m.r(0xFFFF85C0, 4)
        elif a == 1:
            sw, x, cap = 0, FB(img, 0x0C4C04), FB(img, 0x0C4C0C)
        else:
            sw, x, cap = 0, FB(img, 0x0C4C08), FB(img, 0x0C4C10)
        y = fmax(x, floor) if sw == 1 else x
        out = fmin(y, cap)
        if a == 0:
            m.seq(10)
            m.wr(0xFFFF8574, 4, out)
            m.wr(0xFFFF8698, 4, ~out)
        else:
            m.wr(0xFFFF8604 if a == 1 else 0xFFFF8608, 4, out)
    return model


def model_0BCAA0(img, arg):
    def model(m):
        a = arg & 0xFF
        if a == 0:
            u, rpm, x, rec = m.r(0xFFFF3234, 4), m.r(0xFFFF679C, 4), m.r(0xFFFF8574, 4), 0x0AF280
        else:
            x = f2b(200.0 if a == 1 else 400.0)
            u, rpm, rec = f2b(0.5), f2b(2000.0), 0x0ABD10
        m.wr(0xFFFF8794, 4, rec)
        out = fmin(x, lookup2(img, rec, u, rpm))
        if a == 0:
            m.seq(11)
            m.wr(0xFFFF8570, 4, out)
            m.wr(0xFFFF86C0, 4, ~out)
        else:
            m.wr(0xFFFF8674 if a == 1 else 0xFFFF8678, 4, out)
    return model


def model_04F6E8(img):
    def model(m):
        flag = 1 if m.rb(0xFFFF65C5) == 1 else 0
        cnt = m.r(0xFFFF5E74, 2)
        gear = m.rb(0xFFFF6810)
        mode = m.rb(0xFFFF5DB5)
        rpm, speed, eq = m.r(0xFFFF6624, 4), m.r(0xFFFF65FC, 4), m.r(0xFFFF8584, 4)
        i = {1: 0, 2: 1, 3: 2, 4: 3}.get(gear, 4)
        g_th, g_r1, g_r2 = FB(img, 0x0D63C4 + 4 * i), FB(img, 0x0D63D8 + 4 * i), FB(img, 0x0D63EC + 4 * i)
        m.wr(0xFFFF86E8, 4, g_th)
        m.wr(0xFFFF86EC, 4, g_r1)
        m.wr(0xFFFF86F0, 4, g_r2)
        if m.rb(0xFFFF85D8) == 1:
            k1, k2 = FB(img, 0x0D640C + 4 * i), FB(img, 0x0D6420 + 4 * i)
        else:
            k1 = k2 = ONE
        m.wr(0xFFFF86F4, 4, k1)
        m.wr(0xFFFF86F8, 4, k2)
        if flag == 0 and cnt >= U16(img, 0x0D620E):
            b1, b2 = lookup1(img, 0x0AEF54, rpm), lookup1(img, 0x0AEF78, rpm)
        else:
            b1, b2 = lookup1(img, 0x0AEF60, rpm), lookup1(img, 0x0AEF84, rpm)
        m.wr(0xFFFF86C8, 4, b1)
        m.wr(0xFFFF86CC, 4, b2)
        if mode == 2:
            m_th, m_r1, m_r2 = FB(img, 0x0D6400), FB(img, 0x0D6404), FB(img, 0x0D6408)
        else:
            m_th = m_r1 = m_r2 = ONE
        m.wr(0xFFFF86FC, 4, m_th)
        m.wr(0xFFFF8700, 4, m_r1)
        m.wr(0xFFFF8704, 4, m_r2)
        s1, s2 = lookup1(img, 0x0AE79C, speed), lookup1(img, 0x0AE7B0, speed)
        m.wr(0xFFFF86D0, 4, s1)
        m.wr(0xFFFF86D4, 4, s2)
        e1, e2 = lookup1(img, 0x0AEF6C, eq), lookup1(img, 0x0AEF90, eq)
        m.wr(0xFFFF86D8, 4, e1)
        m.wr(0xFFFF86DC, 4, e2)
        m.wr(0xFFFF8588, 4, fmul(fmul(s1, g_th), m_th))
        m.wr(0xFFFF858C, 4, fmul(fmul(s2, g_th), m_th))
        m.wr(0xFFFF8590, 4, fmul(fmul(fmul(fmul(b1, g_r1), k1), e1), m_r1))
        m.wr(0xFFFF8594, 4, fmul(fmul(fmul(fmul(b2, g_r2), k2), e2), m_r2))
    return model


def model_04F9D8(img):
    """Stage 10 of the chain. Runs AFTER 0x0BC87C, so record 85E4 is this pass's final value; the byte
    [85D8] it writes is read by 0x04F6E8 (04F7AC) on the NEXT pass."""
    def model(m):
        fin = m.r(0xFFFF85E4, 4)                         # the record's float, read WITHOUT its check
        req = m.r(0xFFFF8570, 4)                         # this pass's request before the ramp
        th1 = m.r(0xFFFF8588, 4)                         # this pass's lower ramp threshold
        tier = m.rb(0xFFFF7C9A)
        dist = fsub(req, fin) & 0x7FFFFFFF               # 0x0BEAB0: |fr4 - fr5|
        eps = FB(img, 0x04FA94)                          # pool constant 0.00625
        outside = gt(fsub(ZERO, eps), fin) or gt(fin, fadd(ZERO, eps))      # 0x0BE608(fin, 0.0, eps)
        cnt = m.rb(0xFFFF85D6)
        if not outside or tier >= U8(img, 0x0D617C):
            cnt = U8(img, 0x0D617B)
            m.wr(0xFFFF85D6, 1, cnt)
        elif cnt > 0:
            cnt = (cnt - 1) & 0xFF
            m.wr(0xFFFF85D6, 1, cnt)
        above = gt(req, th1)
        if above and m.rb(0xFFFF873C) == 1 and cnt == 0:
            m.wr(0xFFFF85D8, 1, 1)
        elif not gt(dist, FB(img, 0x0D6434)):
            m.wr(0xFFFF85D8, 1, 0)
        m.wr(0xFFFF873C, 1, 0 if above else 1)
    return model


def model_0BB52C(img, arg):
    """Writer of the gate byte [6155] that 0x0BCB2A reads (a latch)."""
    def model(m):
        a = arg & 0xFF
        en, s1, s2, cur = m.rb(0xFFFF6165), m.rb(0xFFFF6156), m.rb(0xFFFF6157), m.rb(0xFFFF6155)
        if a == 0:
            k1, k2 = m.rb(0xFFFF5FCD), m.rb(0xFFFF5FCE)
        elif a == 1:
            k1, k2 = 1, 0
        else:
            k1, k2 = 0, 1
        if en == 0 or k1 == 1 or k2 == 1:
            cur = 0
        elif s1 == 1 or s2 == 1:
            cur = 1
        if a == 0:
            m.seq(24)
            m.wr(0xFFFF6155, 1, cur)
            m.wr(0xFFFF6173, 1, ~cur)
        else:
            m.wr(0xFFFF6171 if a == 1 else 0xFFFF6172, 1, cur)
    return model


def model_0BC728(img, arg):
    def model(m):
        a = arg & 0xFF
        speed = m.r(0xFFFF65FC, 4)                      # live in every mode
        f1, f2 = m.rb(0xFFFF65C0), m.rb(0xFFFF65D0)     # live in every mode
        if a == 0:
            tin = m.r(0xFFFF8570, 4)
            r1, r2 = m.r(0xFFFF8590, 4), m.r(0xFFFF8594, 4)
            th1, th2 = m.r(0xFFFF8588, 4), m.r(0xFFFF858C, 4)
            prev = m.r(0xFFFF85E4, 4) if m.rec_validate(0xFFFF85E4) == 0 else ZERO
        else:
            o = 0 if a == 1 else 4
            tin, prev = FB(img, 0x0C4D1C + o), FB(img, 0x0C4D24 + o)
            r1, r2 = FB(img, 0x0C4D2C + o), FB(img, 0x0C4D34 + o)
            th1, th2 = FB(img, 0x0C4D3C + o), FB(img, 0x0C4D44 + o)
        slow = m.rb(0xFFFF8730)
        if gt(FB(img, 0x0D6438), speed):
            slow = 1
        elif not gt(FB(img, 0x0D643C), speed):
            slow = 0
        x = fadd(prev, r1)
        if gt(th1, tin) or slow == 1 or f1 == 1 or f2 == 1:
            ramp = tin
        elif gt(th2, x):
            ramp = fmax(x, th1)
        else:
            ramp = fmax(fadd(prev, r2), th2)
        out = fmin(ramp, tin)
        if a == 0:
            m.wr(0xFFFF8730, 1, slow)
            m.wr(0xFFFF8568, 4, ramp)
            m.seq(12)
            m.wr(0xFFFF8564, 4, out)
            m.wr(0xFFFF869C, 4, ~out)
        else:
            m.wr(0xFFFF8634 if a == 1 else 0xFFFF8638, 4, out)
    return model


def model_0BC87C(img, arg):
    def model(m):
        a = arg & 0xFF
        if a == 0:
            x = m.r(0xFFFF8564, 4)
            prev = m.r(0xFFFF85E4, 4) if m.rec_validate(0xFFFF85E4) == 0 else ZERO
            rpm = m.r(0xFFFF6624, 4)
            rt, rs = 0x0AF1A8, 0x0AF1B4
            fl = [m.rb(0xFFFF65C0), m.rb(0xFFFF65D0), m.rb(0xFFFF5FB6), m.rb(0xFFFF5FB7)]
        else:
            o = {1: 0, 2: 4}.get(a, 8)
            x, prev, rpm = FB(img, 0x0C4D50 + o), FB(img, 0x0C4D5C + o), FB(img, 0x0C4D68 + o)
            rt, rs = 0x0AB70C, 0x0AB718
            fl = [0, 0, 0, 0]
        m.wr(0xFFFF8744, 4, rt)
        m.wr(0xFFFF8748, 4, rs)
        thr = lookup1(img, rt, rpm);  m.wr(0xFFFF86E0, 4, thr)
        if gt(thr, x) and 1 not in fl:
            step = lookup1(img, rs, rpm);  m.wr(0xFFFF86E4, 4, step)
            cand = fmin(fsub(prev, step), thr)
        else:
            cand = x
        out = fmax(cand, x)
        if a == 0:
            m.seq(13)
            m.wr(0xFFFF856C, 4, cand)
            m.wr(0xFFFF86A0, 4, ~cand)
            m.rec_write(0xFFFF85E4, out)
            m.wr(0xFFFF86A4, 4, ~out)
        else:
            m.wr({1: 0xFFFF863C, 2: 0xFFFF8640}.get(a, 0xFFFF8644), 4, out)
    return model


def model_0BC608(img, arg):
    def model(m):
        a = arg & 0xFF
        if a == 0:
            sw, cap, x = m.rb(0xFFFF8C54), m.r(0xFFFF8C50, 4), m.r(0xFFFF85E4, 4)
        elif a == 1:
            sw, cap, x = 0, FB(img, 0x0C4D8C), FB(img, 0x0C4D84)
        else:
            sw, cap, x = 1, FB(img, 0x0C4D90), FB(img, 0x0C4D88)
        out = fmin(cap, x) if sw == 1 else x
        if a == 0:
            m.seq(14)
            m.wr(0xFFFF855C, 4, out)
            m.wr(0xFFFF86A8, 4, ~out)
        else:
            m.wr(0xFFFF8650 if a == 1 else 0xFFFF8654, 4, out)
    return model


def model_0BC57C(img, arg):
    def model(m):
        a = arg & 0xFF
        if a == 0:
            rpm, x, rec = m.r(0xFFFF679C, 4), m.r(0xFFFF855C, 4), 0x0AF158
        elif a == 1:
            rpm, x, rec = FB(img, 0x0C4DA0), FB(img, 0x0C4D98), 0x0AB730
        else:
            rpm, x, rec = FB(img, 0x0C4DA4), FB(img, 0x0C4D9C), 0x0AB730
        m.wr(0xFFFF8750, 4, rec)
        out = fmin(x, lookup1(img, rec, rpm))
        if a == 0:
            m.seq(15)
            m.wr(0xFFFF8558, 4, out)
            m.wr(0xFFFF86AC, 4, ~out)
        else:
            m.wr(0xFFFF8658 if a == 1 else 0xFFFF865C, 4, out)
    return model


def model_0BC468(img, arg, out=None):
    def model(m):
        a = arg & 0xFF
        blend = m.r(0xFFFF90A8, 4)                      # live in every mode
        if a == 0:
            req, rpm, add = m.r(0xFFFF8558, 4), m.r(0xFFFF679C, 4), m.r(0xFFFF8578, 4)
            rbase, rmax = 0x0AF144, 0x0AF264
        else:
            o = 0 if a == 1 else 4
            req, rpm, add = FB(img, 0x0C4C90 + o), FB(img, 0x0C4C98 + o), FB(img, 0x0C4CA0 + o)
            rbase, rmax = 0x0AB6E8, 0x0ABCBC
        m.wr(0xFFFF8740, 4, rbase)
        m.wr(0xFFFF8788, 4, rmax)
        base = lookup1(img, rbase, rpm);  m.wr(0xFFFF86C4, 4, base)
        ratio = fdiv(req, base)
        c = lookup2(img, 0x0AF22C, ratio, rpm)          # the LIVE tables in every mode
        n = lookup2(img, 0x0AF248, ratio, rpm)
        mx = lookup2(img, rmax, ratio, rpm)
        t = fmac(fsub(ONE, blend), c, add)
        t = fmac(blend, n, t)
        res = fclamp(t, ZERO, mx)
        if a == 0:
            m.seq(16)
            m.wr(0xFFFF8554, 4, ratio)
            m.wr(0xFFFF867C, 4, ~ratio)
            m.wr(0xFFFF8550, 4, res)
            m.wr(0xFFFF86B0, 4, ~res)
        else:
            m.wr(0xFFFF8624 if a == 1 else 0xFFFF8628, 4, res)
        if out is not None:
            out.update(base=base, ratio=ratio, cruise=c, noncruise=n, mx=mx, res=res)
    return model


# --------------------------------------------------------------------------------------------------
# the UNIQ image
# --------------------------------------------------------------------------------------------------
def _fill(b, rec, lo, hi, salt):
    two = b[rec + 3] != 0
    tc = b[rec + (16 if two else 2)]
    if two:
        n, dp = b[rec + 1] * b[rec + 3], struct.unpack_from('>I', b, rec + 12)[0]
        sc = struct.unpack_from('>f', b, rec + 20)[0]
    else:
        n, dp = struct.unpack_from('>H', b, rec)[0], struct.unpack_from('>I', b, rec + 8)[0]
        sc = struct.unpack_from('>f', b, rec + 12)[0]
    for i in range(n):
        phys = lo + (hi - lo) * ((i * 7919 + salt * 104729) % 9973) / 9973.0
        if tc == 0x00:
            struct.pack_into('>f', b, dp + 4 * i, phys)
        elif tc == 0x04:
            b[dp + i] = max(0, min(255, int(round(phys / sc))))
        elif tc == 0x08:
            struct.pack_into('>H', b, dp + 2 * i, max(0, min(65535, int(round(phys / sc)))))
        else:
            raise AssertionError('unexpected typecode')


def make_uniq():
    b = bytearray(REAL)
    plan = [(0x0AF2D4, 0, 380), (0x0AF30C, 0, 380), (0x0AF2F0, 0, 380), (0x0AF29C, 150, 400),
            (0x0AF2B8, 150, 400), (0x0AF328, 20, 120), (0x0AF360, 20, 120), (0x0AF344, 20, 120),
            (0x0AF1D8, 0, 1.6), (0x0AF210, 0, 1.6), (0x0AF1F4, 0, 1.6),
            (0x0ABC30, 0, 500), (0x0ABC4C, 0, 400), (0x0ABC68, 0, 400), (0x0ABC84, 100, 400),
            (0x0ABCA0, 100, 300), (0x0ABBC8, 0, 1.4), (0x0ABC00, 0, 1.4), (0x0ABBE4, 0, 1.4),
            (0x0AF16C, 100, 180), (0x0AF180, 300, 420), (0x0AF280, 200, 350), (0x0AF158, 220, 360),
            (0x0AF1C0, 250, 330), (0x0AF264, 20, 80), (0x0AF22C, 0, 90), (0x0AF248, 0, 90),
            (0x0AEF54, 0.2, 0.9), (0x0AEF78, 2, 6)]
    for salt, (rec, lo, hi) in enumerate(plan, 1):
        _fill(b, rec, lo, hi, salt)
    b[0x0F8A87] = 3
    for a, v in ((0x0F8AC0, 3.0), (0x0F8AC4, 7.0), (0x0F8AC8, 5.0), (0x0F8ACC, 2.0), (0x0F8AD0, 3.0),
                 (0x0F8AB4, 20.0), (0x0F8AB8, 321.0), (0x0F8ABC, 222.0),
                 (0x0D6400, 1.5), (0x0D6404, 2.5), (0x0D6408, 3.5)):
        struct.pack_into('>f', b, a, v)
    for i in range(5):
        struct.pack_into('>f', b, 0x0D63C4 + 4 * i, 0.10 + 0.03 * i)
        struct.pack_into('>f', b, 0x0D63D8 + 4 * i, 1.00 + 0.11 * i)
        struct.pack_into('>f', b, 0x0D63EC + 4 * i, 1.25 + 0.13 * i)
        struct.pack_into('>f', b, 0x0D640C + 4 * i, 1.00 + 0.50 * i)
        struct.pack_into('>f', b, 0x0D6420 + 4 * i, 1.20 + 0.40 * i)
    struct.pack_into('>H', b, 0x0D6210, 100)
    struct.pack_into('>H', b, 0x0D6212, 200)
    b[0x0D617B], b[0x0D617C] = 9, 3                     # 0x04F9D8: counter reload, tier limit
    struct.pack_into('>f', b, 0x0D6434, 0.5)            # 0x04F9D8: clear distance
    struct.pack_into('>f', b, 0x04FA94, 0.25)           # 0x04F9D8: its pool constant (zero band)
    return bytes(b)


UNIQ = make_uniq()
IMAGES = (('REAL', REAL), ('STOCK', STOCK), ('E', REV_E), ('UNIQ', UNIQ))
SHIPPED = (('20.19c', REAL), ('stock', STOCK), ('20.19e', REV_E))


class LCG:
    """Deterministic generator (no dependence on Python's random implementation)."""

    def __init__(self, seed):
        self.s = seed & M32

    def u(self):
        self.s = (self.s * 1664525 + 1013904223) & M32
        return self.s >> 8

    def pick(self, seq):
        return seq[self.u() % len(seq)]

    def f(self, lo, hi):
        return lo + (hi - lo) * (self.u() % 100003) / 100003.0


PEDALS = (-5.0, 0.0, 0.25, 0.5, 4.0, 8.0, 12.0, 16.5, 30.0, 50.0, 64.3, 75.0, 80.0, 90.0, 100.0, 130.0)
RPMS = (0.0, 500.0, 800.0, 1000.0, 2000.0, 3200.0, 4400.0, 6000.0, 6400.0, 6425.0, 6475.0, 6500.0, 6800.0, 7200.0)
SPEEDS = (0.0, 1.0, 2.5, 3.5, 7.0, 15.0, 30.0, 60.0, 100.0, 180.0)


# --------------------------------------------------------------------------------------------------
# checks
# --------------------------------------------------------------------------------------------------
def check_leaves():
    print('== 0x022CF4 and 0x0717B2 ==')
    for v in range(256):
        e = machine(REAL)
        e.ram_u8(0xFFFF65C5, v)
        e.call(0x022CF4)
        assert e.R[0] == (1 if v == 1 else 0) and not e.writes
        COV.setdefault(0x022CF4, set()).update(e.executed)
    for v in range(256):
        for k in (0, 6, 7, 8, 17, 255, 0x107):
            e = machine(REAL)
            e.ram_u8(0xFFFF979D, v)
            e.call(0x0717B2, regs={4: k})
            want = (min(v + 1, 255) if v == (k & 0xFF) else 0xFF)
            assert e.writes == {0xFFFF979D: want}, (v, k, e.writes)
            COV.setdefault(0x0717B2, set()).update(e.executed)
    print('  0x022CF4: r0 = 1 iff byte [0xFFFF65C5] == 1 (256 values, no write)')
    print('  0x0717B2(k): byte [0xFFFF979D] = sat_u8(old + 1) if old == (k & 0xFF) else 0xFF (256 x 7 cases)')


def check_axes():
    """Lookup helper vs desc_types.read_table + bilinear interpolation: proves fr4 = +4 axis, fr5 = +8 axis,
    and the definition names joined on the DATA pointer and on the axis pointers."""
    print('== axis order and definition identities ==')
    import defs
    d = defs.load()
    want = {
        0x0AF2D4: ('Requested Torque (Accelerator Pedal) SI-DRIVE Sport', 'Accelerator Pedal Angle', 'Engine Speed'),
        0x0AF30C: ('Requested Torque (Accelerator Pedal) SI-DRIVE Intelligent', 'Accelerator Pedal Angle', 'Engine Speed'),
        0x0AF2F0: ('Requested Torque (Accelerator Pedal) SI-DRIVE Sport Sharp', 'Accelerator Pedal Angle', 'Engine Speed'),
        0x0AF29C: ('Requested Torque Limit A (Per Gear/Engine Speed)', 'Engine Speed', 'Gear'),
        0x0AF2B8: ('Requested Torque Limit B (Per Gear/Engine Speed)', 'Engine Speed', 'Gear'),
        0x0AA9F0: ('Target Boost_', 'Requested Torque', 'Engine Speed'),
        0x0AA9D4: ('Initial Wastegate Duty_', 'Requested Torque', 'Engine Speed'),
        0x0AA9B8: ('Max Wastegate Duty_', 'Requested Torque', 'Engine Speed'),
        0x0AF22C: ('Target Throttle Plate Position Cruise (Requested Torque Ratio)', None, 'Engine Speed'),
        0x0AF248: ('Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)', None, 'Engine Speed'),
        0x0AF264: ('Target Throttle Plate Position Maximum (Requested Torque Ratio)', None, 'Engine Speed'),
    }
    for rec, (name, n4, n8) in want.items():
        a4, a8, dp = struct.unpack_from('>III', REAL, rec + 4)
        t = [x for x in d.at(dp) if x.name == name]
        assert len(t) == 1, (hex(rec), name, [x.name for x in d.at(dp)])
        ax = {x.address: x.name for x in t[0].axes}
        assert a4 in ax and a8 in ax, (hex(rec), ax)
        if n4:
            assert ax[a4] == n4, (hex(rec), ax[a4])
        assert ax[a8] == n8, (hex(rec), ax[a8])
        print(f'  record 0x{rec:06X}: data 0x{dp:06X} = "{name}"; +4 axis 0x{a4:06X} = "{ax[a4]}", '
              f'+8 axis 0x{a8:06X} = "{ax[a8]}"')
    unnamed = (0x0AF328, 0x0AF360, 0x0AF344, 0x0AF1D8, 0x0AF210, 0x0AF1F4, 0x0ABC30, 0x0ABC4C, 0x0ABC68,
               0x0ABC84, 0x0ABCA0, 0x0ABBC8, 0x0ABC00, 0x0ABBE4, 0x0AF16C, 0x0AF180, 0x0AF280, 0x0AF158,
               0x0AF1C0, 0x0AF1A8, 0x0AF1B4)
    for rec in unnamed:
        two = REAL[rec + 3] != 0
        dp = U32(REAL, rec + (12 if two else 8))
        assert not d.at(dp, include_axes=True), hex(rec)
    print(f'  {len(unnamed)} further records have no definition on their data pointer (listed in the trace)')

    def interp(axis, x):
        if x <= axis[0]:
            return 0, 0.0
        if x >= axis[-1]:
            return len(axis) - 2, 1.0
        for i in range(len(axis) - 1):
            if axis[i] <= x <= axis[i + 1]:
                return i, (x - axis[i]) / (axis[i + 1] - axis[i])
        raise AssertionError

    n = 0
    for nm, img in IMAGES:
        for rec in (0x0AF2D4, 0x0AF30C, 0x0AF2F0, 0x0AF29C, 0x0AF2B8, 0x0AF1D8, 0x0AF210, 0x0AF1F4, 0x0AA9F0):
            t = DT.read_table(img, rec)
            a4, a8 = t['axes']['y'], t['axes']['x']
            g = LCG(rec)
            for _ in range(60):
                x4 = g.f(a4[0] - 0.2 * (a4[-1] - a4[0]), a4[-1] + 0.2 * (a4[-1] - a4[0]))
                x8 = g.f(a8[0] - 0.2 * (a8[-1] - a8[0]), a8[-1] + 0.2 * (a8[-1] - a8[0]))
                x4, x8 = b2f(f2b(x4)), b2f(f2b(x8))
                i, fi = interp(a4, x4)
                j, fj = interp(a8, x8)
                v = t['values']
                ref = ((v[j][i] * (1 - fi) + v[j][i + 1] * fi) * (1 - fj)
                       + (v[j + 1][i] * (1 - fi) + v[j + 1][i + 1] * fi) * fj)
                got = b2f(lookup2(img, rec, f2b(x4), f2b(x8)))
                assert abs(got - ref) <= 1e-3 * max(1.0, abs(ref)), (nm, hex(rec), x4, x8, got, ref)
                n += 1
    print(f'  0x0BE8E4(record, fr4, fr5) = bilinear table value at (+4 axis = fr4, +8 axis = fr5), clamped at the '
          f'axis ends: {n} points on 9 records x 4 images, within 1e-3 relative')


def cases_0BCEA4(seed, n):
    g = LCG(seed)
    out = []
    for _ in range(n):
        st = dict(pedal=g.pick(PEDALS), rpm=g.pick(RPMS), speed=g.pick(SPEEDS), gear=g.pick((0, 1, 2, 3, 4, 5, 6, 7, 200)),
                  mode=g.pick((0, 0, 0, 1, 2, 3, 4, 255)), b5db8=g.pick((0, 0, 1, 0x80)),
                  b65c5=g.pick((1, 1, 0, 2)), st=g.pick((0, 1, 2, 3, 4, 255)),
                  lim_b=g.pick((0.0, 150.0, 500.0)),
                  prev=(g.f(0, 400), g.f(0, 400), g.f(0, 400)),
                  good=(g.pick((True, True, False)), g.pick((True, True, False)), g.pick((True, True, False))),
                  first=(g.pick((1, 1, 0, 2)), g.pick((1, 1, 0, 2)), g.pick((1, 1, 0, 2))),
                  armed=g.pick((1, 1, 0)), seq=g.pick((7, 7, 3)))
        out.append(st)
    return out


def check_0BCEA4():
    print('== 0x0BCEA4 ==')
    for nm, img in IMAGES:
        n = alt_n = 0
        for st in cases_0BCEA4(0xBCEA4, 700 if nm == 'UNIQ' else 350):
            o = {}
            run_case(img, 0x0BCEA4, 0, base_state(**st), model_0BCEA4(img, 0, o), f'0BCEA4 {nm} {st}')
            n += 1
            alt_n += o['alt']
            if nm != 'UNIQ':
                # shipped calibrations: the three blend tables are all 1.0, byte 0x0F8A87 is 0
                assert o['w'] == (ONE, ONE, ONE) and o['cand'] == [o['t1'], o['t2'], o['t3']] and not o['alt']
                want = 0 if st['mode'] == 1 else 2 if st['mode'] == 2 else 1 if st['mode'] == 3 else \
                    (0 if st['b5db8'] == 0 else 1)
                assert o['pick'] == want
        # special values of the float inputs
        for ped in (f2b(float('inf')), f2b(float('-inf')), NAN, f2b(-0.0)):
            for rpm in (f2b(3000.0), NAN, f2b(float('inf'))):
                st = dict(pedal=ped, rpm=rpm)
                run_case(img, 0x0BCEA4, 0, base_state(**st), model_0BCEA4(img, 0), f'0BCEA4 {nm} special')
                n += 1
        for arg in (1, 2, 3, 4, 0x7F, 0xFF, 0x100, 0x101, 0x203):
            for st in cases_0BCEA4(arg, 6):
                run_case(img, 0x0BCEA4, arg, base_state(**st), model_0BCEA4(img, arg), f'0BCEA4 {nm} arg {arg}')
                n += 1
        print(f'  {nm:5s}: {n} cases, RAM writes identical to the model'
              + (f' ({alt_n} through the alternate-map branch)' if nm == 'UNIQ' else ' (alternate-map branch never taken)'))
        if nm == 'UNIQ':
            assert alt_n > 20
    # self-test results are the same numbers in every shipped bin
    res = {}
    for nm, img in SHIPPED:
        for arg in (1, 2, 3):
            o = {}
            run_case(img, 0x0BCEA4, arg, base_state(), model_0BCEA4(img, arg, o), 'selftest')
            res.setdefault(arg, set()).add((o['sel'], o['dsel']))
    for arg, s in res.items():
        assert len(s) == 1
        sel, dsel = next(iter(s))
        print(f'  self-test call r4 = {arg}: result {b2f(sel)!r}, difference {b2f(dsel)!r} (same in stock, 20.19c, 20.19e)')


def simple_grid(entry, name, mk_model, mk_state, n_real=250, n_uniq=500, args=(1, 2, 3, 0x101), seed=None):
    print(f'== 0x{entry:06X} {name} ==')
    for nm, img in IMAGES:
        g = LCG(seed or entry)
        n = 0
        for _ in range(n_uniq if nm == 'UNIQ' else n_real):
            st = mk_state(g)
            run_case(img, entry, 0, st, mk_model(img, 0), f'{entry:06X} {nm} {st}')
            n += 1
        for arg in args:
            for _ in range(6):
                st = mk_state(g)
                run_case(img, entry, arg, st, mk_model(img, arg), f'{entry:06X} {nm} arg {arg}')
                n += 1
        print(f'  {nm:5s}: {n} cases, RAM writes identical to the model')


def fpoke(v):
    return (4, v if isinstance(v, int) else f2b(v))


def st_0BD514(g):
    p = {0xFFFF679C: fpoke(g.pick(RPMS)), 0xFFFF5E76: (2, g.pick((0, 99, 100, 101, 125, 126, 200, 201, 0x8000, 0xFFFF))),
         0xFFFF5E94: (1, g.pick((0, 1, 4, 4, 4, 5, 0x84))), 0xFFFF65C5: (1, g.pick((0, 0, 1, 2))),
         0xFFFF85C4: fpoke(g.pick((0.0, 99.0, 150.0, 250.0, 350.0, 500.0, 600.0))), 0xFFFF979D: (1, g.pick((6, 6, 2)))}
    return p


def st_0BCD46(g):
    tgt = g.pick((0.0, 50.0, 120.0, 250.0, 380.0))
    prev = g.pick((0.0, 50.0, 119.0, 120.0, 126.0, 250.0, 400.0))
    p = {0xFFFF5DEF: (1, g.pick((0, 0, 1, 0x80))), 0xFFFF85B8: fpoke(tgt),
         0xFFFF85BC: fpoke(g.pick((0.0, 0.0, 1.5, -2.0, 60.0, -80.0, 300.0))),
         0xFFFF8737: (1, g.pick((1, 1, 1, 0, 2))), 0xFFFF873B: (1, g.pick((1, 1, 0))), 0xFFFF979D: (1, g.pick((8, 8, 1)))}
    p.update(rec8(0xFFFF85DC, f2b(prev), g.pick((True, True, True, False))))
    return p


def st_0BCBBA(g):
    return {0xFFFF5E60: fpoke(g.pick((-10.0, 0.0, 30.0, 400.0))), 0xFFFF971C: (1, g.pick((0, 0, 1))),
            0xFFFF9704: (1, g.pick((0, 0, 1))), 0xFFFF65C5: (1, g.pick((1, 1, 0, 2))),
            0xFFFF6810: (1, g.pick((0, 1, 2, 3, 4, 5, 6, 7))), 0xFFFF979D: (1, g.pick((9, 9, 0)))}


def st_0BCB2A(g):
    return {0xFFFF60AC: fpoke(g.pick((0.0, 80.0, 300.0))), 0xFFFF6155: (1, g.pick((0, 0, 1, 2))),
            0xFFFF85DC: fpoke(g.pick((0.0, 50.0, 200.0, 380.0, 600.0))),
            0xFFFF85C0: fpoke(g.pick((0.0, 150.0, 500.0))), 0xFFFF979D: (1, g.pick((10, 10, 0)))}


def st_0BCAA0(g):
    return {0xFFFF3234: fpoke(g.pick((-1.0, 0.0, 0.3, 0.5, 0.75, 1.0, 2.0))), 0xFFFF679C: fpoke(g.pick(RPMS)),
            0xFFFF8574: fpoke(g.pick((0.0, 50.0, 240.0, 380.0, 600.0))), 0xFFFF979D: (1, g.pick((11, 11, 0)))}


def st_04F6E8(g):
    return {0xFFFF65C5: (1, g.pick((1, 1, 0))), 0xFFFF5E74: (2, g.pick((0, 62, 63, 64, 0x8000))),
            0xFFFF6810: (1, g.pick((0, 1, 2, 3, 4, 5, 6))), 0xFFFF5DB5: (1, g.pick((0, 0, 1, 2, 3))),
            0xFFFF6624: fpoke(g.pick(RPMS)), 0xFFFF65FC: fpoke(g.pick(SPEEDS)),
            0xFFFF8584: fpoke(g.pick((0.0, 15.0, 20.0, 40.0, 50.0, 70.0, 80.0, 100.0))),
            0xFFFF85D8: (1, g.pick((0, 0, 1, 2)))}


def st_0BC728(g):
    p = {0xFFFF65FC: fpoke(g.pick((0.0, 2.9, 3.0, 3.5, 4.0, 4.1, 60.0))), 0xFFFF65C0: (1, g.pick((0, 0, 0, 1, 2))),
         0xFFFF65D0: (1, g.pick((0, 0, 0, 1, 2))), 0xFFFF8570: fpoke(g.pick((0.0, 5.0, 20.0, 100.0, 300.0))),
         0xFFFF8590: fpoke(g.pick((0.5, 10.0, 15.0))), 0xFFFF8594: fpoke(g.pick((1.0, 12.5, 17.5))),
         0xFFFF8588: fpoke(g.pick((1.5, 10.0, 25.0))), 0xFFFF858C: fpoke(g.pick((4.5, 15.0, 27.5))),
         0xFFFF8730: (1, g.pick((0, 1))), 0xFFFF979D: (1, g.pick((12, 12, 0)))}
    p.update(rec8(0xFFFF85E4, f2b(g.pick((0.0, 3.0, 9.0, 14.0, 20.0, 99.0, 290.0, 400.0))), g.pick((True, True, True, False))))
    return p


def st_0BC87C(g):
    p = {0xFFFF8564: fpoke(g.pick((0.0, 5.0, 20.0, 100.0, 300.0))), 0xFFFF6624: fpoke(g.pick(RPMS)),
         0xFFFF65C0: (1, g.pick((0, 0, 0, 0, 1, 2))), 0xFFFF65D0: (1, g.pick((0, 0, 0, 0, 1))),
         0xFFFF5FB6: (1, g.pick((0, 0, 0, 0, 1))), 0xFFFF5FB7: (1, g.pick((0, 0, 0, 0, 1))),
         0xFFFF979D: (1, g.pick((13, 13, 0)))}
    p.update(rec8(0xFFFF85E4, f2b(g.pick((0.0, 3.0, 9.0, 30.0, 99.0, 290.0, 400.0))), g.pick((True, True, True, False))))
    return p


def st_0BC608(g):
    return {0xFFFF8C54: (1, g.pick((0, 0, 1, 2))), 0xFFFF8C50: fpoke(g.pick((0.0, 100.0, 400.0))),
            0xFFFF85E4: fpoke(g.pick((0.0, 50.0, 200.0, 380.0))), 0xFFFF979D: (1, g.pick((14, 14, 0)))}


def st_0BC57C(g):
    return {0xFFFF679C: fpoke(g.pick(RPMS)), 0xFFFF855C: fpoke(g.pick((0.0, 50.0, 240.0, 380.0, 600.0))),
            0xFFFF979D: (1, g.pick((15, 15, 0)))}


def st_0BC468(g):
    return {0xFFFF90A8: fpoke(g.pick((0.0, 0.25, 1.0))), 0xFFFF8558: fpoke(g.pick((0.0, 20.0, 150.0, 250.0, 330.0, 382.0))),
            0xFFFF679C: fpoke(g.pick(RPMS)), 0xFFFF8578: fpoke(g.pick((0.0, 0.0, 1.5, 4.0))),
            0xFFFF979D: (1, g.pick((16, 16, 0)))}


def check_04F6E8():
    print('== 0x04F6E8 ramp parameters ==')
    for nm, img in SHIPPED:                                  # the example quoted in the trace
        for eq, want in ((100.0, (10.0, 15.0, 45.0, 87.5)), (20.0, (10.0, 15.0, 15.0, 17.5))):
            st = {0xFFFF65C5: (1, 1), 0xFFFF6810: (1, 3), 0xFFFF6624: fpoke(3200.0), 0xFFFF65FC: fpoke(60.0),
                  0xFFFF8584: fpoke(eq)}
            e, _ = run_case(img, 0x04F6E8, 0, st, model_04F6E8(img), 'example')
            got = tuple(e.read_f32(a) for a in (0xFFFF8588, 0xFFFF858C, 0xFFFF8590, 0xFFFF8594))
            assert got == want, (nm, eq, got)
    print('  gear 3, 3200 rpm, 60 km/h: thresholds 10.0 / 15.0; rates 45.0 / 87.5 at [8584] = 100, 15.0 / 17.5 at 20 (3 bins)')
    for nm, img in IMAGES:
        g = LCG(0x4F6E8)
        for _ in range(500 if nm == 'UNIQ' else 250):
            st = st_04F6E8(g)
            run_case(img, 0x04F6E8, 0, st, model_04F6E8(img), f'04F6E8 {nm} {st}')
        print(f'  {nm:5s}: RAM writes identical to the model')


def exits_avoiding(start, block, lo, hi):
    """Addresses in lo..hi at which control leaves (rts, jmp, or a branch out of the range) on some path from
    `start` that never executes `block`. Empty list = every path from start to an exit runs `block`.
    Conditional branches are followed both ways; calls are taken to return."""
    def succ(pc):
        w = U16(REAL, pc)
        if w == 0x000B or (w & 0xF0FF) == 0x402B:
            return []
        if (w >> 12) == 0xA:
            return [pc + 4 + 2 * (((w & 0xFFF) ^ 0x800) - 0x800)]
        if (w >> 8) in (0x89, 0x8B, 0x8D, 0x8F):
            return [pc + 2, pc + 4 + 2 * (((w & 0xFF) ^ 0x80) - 0x80)]
        return [pc + 2]
    seen, stack, out = set(), [start], []
    while stack:
        pc = stack.pop()
        if pc in seen or pc == block:
            continue
        seen.add(pc)
        nxt = succ(pc)
        if not nxt or any(not lo <= t < hi for t in nxt):
            out.append(pc)
        stack += [t for t in nxt if lo <= t < hi]
    return out


def ramp_direct(img, tin, prev, th1, th2, r1, r2):
    """One live call of 0x0BC728 at 60 km/h, latch 0, bytes [65C0] [65D0] 0: returns ([8564], [8568])."""
    st = {0xFFFF65FC: fpoke(60.0), 0xFFFF8570: fpoke(tin), 0xFFFF8590: fpoke(r1), 0xFFFF8594: fpoke(r2),
          0xFFFF8588: fpoke(th1), 0xFFFF858C: fpoke(th2), 0xFFFF979D: (1, 12)}
    st.update(rec8(0xFFFF85E4, f2b(prev)))
    e, _ = run_case(img, 0x0BC728, 0, st, model_0BC728(img, 0), 'ramp bound')
    return e.read_f32(0xFFFF8564), e.read_f32(0xFFFF8568)


def check_ramp_bound():
    """Settles review item F11: the rise ramp is NOT 'previous + at most one rate'."""
    print('== 0x0BC728: the bound of the rise ramp ==')
    out, ramp = ramp_direct(REAL, 10.0, 0.0, 10.0, 15.0, 0.5, 1.25)
    assert (out, ramp) == (10.0, 10.0)
    print('  input 10, previous 0, thresholds 10 / 15, rates 0.5 / 1.25 -> [8564] = 10.0 in ONE pass (not 0.5 or 1.25)')
    n = act = jump = 0
    for tin in (0.0, 5.0, 10.0, 12.0, 20.0, 100.0, 300.0):
        for prev in (0.0, 3.0, 9.0, 14.0, 20.0, 99.0, 290.0):
            for th1 in (1.5, 10.0, 25.0):
                for th2 in (4.5, 15.0, 27.5):
                    for r1, r2 in ((0.5, 1.25), (10.0, 17.5), (45.0, 87.5), (0.5, 87.5), (45.0, 1.25)):
                        out, ramp = ramp_direct(REAL, tin, prev, th1, th2, r1, r2)
                        n += 1
                        if th1 > tin:                       # below the lower threshold: no ramp
                            assert out == ramp == tin
                            continue
                        act += 1
                        x = prev + r1                       # all of these sums are exact in float32
                        want = max(x, th1) if th2 > x else max(prev + r2, th2)
                        assert ramp == want and out == min(ramp, tin), (tin, prev, th1, th2, r1, r2, out, ramp)
                        assert out <= tin
                        if out - prev > max(r1, r2):
                            jump += 1
                            assert out in (th1, th2, tin)   # it stopped on a threshold (or on the input below one)
    assert jump > 0
    print(f'  {n} direct calls: ramp active in {act}; in {jump} of those the output exceeds the previous value by more')
    print('    than BOTH rates -- every time it is sitting on a threshold ([8588] or [858C]) or on the input')
    print('    bound = max(prev + [8590], [8588]) while [858C] > prev + [8590], else max(prev + [8594], [858C]); then min with the input')


def st_04F9D8(g):
    p = {0xFFFF8570: fpoke(g.pick((0.0, 5.0, 9.9, 10.0, 10.05, 10.1, 10.2, 10.6, 99.95, 100.0, 300.0))),
         0xFFFF8588: fpoke(g.pick((1.5, 10.0, 25.0))), 0xFFFF7C9A: (1, g.pick((0, 0, 1, 2, 3, 4, 5, 6, 0x80, 0xFF))),
         0xFFFF85D6: (1, g.pick((0, 0, 1, 2, 13, 0x7F, 0x80, 0xFF))), 0xFFFF873C: (1, g.pick((0, 1, 1, 2))),
         0xFFFF85D8: (1, g.pick((0, 1, 2)))}
    fin = g.pick((0.0, 0.006, 0.00625, 0.007, -0.006, -0.007, 0.2, 0.25, 0.3, 5.0, 9.95, 10.0, 10.05, 10.1, 10.2,
                  99.0, 300.0, float('nan')))
    p.update(rec8(0xFFFF85E4, NAN if fin != fin else f2b(fin), g.pick((True, True, False))))
    return p


def check_04F9D8():
    print('== 0x04F9D8 the latch stage (writer of byte [85D8]) ==')
    for nm, img in IMAGES:
        g = LCG(0x4F9D8)
        n = 2500 if nm == 'UNIQ' else 1500
        for _ in range(n):
            st = st_04F9D8(g)
            run_case(img, 0x04F9D8, 0, st, model_04F9D8(img), f'04F9D8 {nm} {st}')
        print(f'  {nm:5s}: {n} cases, RAM writes identical to the model')
    for nm, img in SHIPPED:
        assert not ({0xFFFF85D6, 0xFFFF85D8, 0xFFFF873C} & set(boot(img).writes))      # the init leaves them at 0
        assert (U8(img, 0x0D617B), U8(img, 0x0D617C)) == (13, 5)
        assert FB(img, 0x0D6434) == 0x3DCCCCCC and FB(img, 0x04FA94) == 0x3BCCCCCC
        assert [b2f(FB(img, 0x0D640C + 4 * i)) for i in range(5)] == [1.0, 2.0, 3.0, 3.0, 3.0]
        assert [b2f(FB(img, 0x0D6420 + 4 * i)) for i in range(5)] == [1.0, 2.0, 3.0, 3.0, 3.0]
    # the five stores to the tier byte [7C9A] (0x03AE6C, overrun_ladder_trace.txt) are immediates 3 2 1 4 0
    for pc, imm in ((0x03AF02, 3), (0x03AF1E, 2), (0x03AF38, 1), (0x03AF4A, 4), (0x03AF5C, 0)):
        assert U16(REAL, pc) == 0xE000 | imm and U16(REAL, pc + 2) == 0xC008, hex(pc)
    print('  3 bins: counter reload ROM 0x0D617B = 13, tier limit ROM 0x0D617C = 5 (the five stores to byte [7C9A]')
    print('    write 0..4, so the tier test never reloads), clear distance ROM 0x0D6434 = 0.1, zero band 0.00625;')
    print('    rate factors with the latch set, by gear selector 1 / 2 / 3 / 4 / other: 1 2 3 3 3 (both rates)')


def check_gates():
    print('== writers of the gate bytes ==')
    n = 0
    for nm, img in SHIPPED:
        g = LCG(0xBB52C)
        for arg in (0, 0, 0, 0, 1, 2, 3, 0x100):
            for _ in range(120):
                st = {0xFFFF6165: (1, g.pick((0, 1, 1, 2, 0x80))), 0xFFFF6156: (1, g.pick((0, 0, 1, 2))),
                      0xFFFF6157: (1, g.pick((0, 0, 1, 2))), 0xFFFF6155: (1, g.pick((0, 1, 2))),
                      0xFFFF5FCD: (1, g.pick((0, 0, 0, 1, 2))), 0xFFFF5FCE: (1, g.pick((0, 0, 0, 1, 2))),
                      0xFFFF979D: (1, g.pick((24, 24, 3)))}
                run_case(img, 0x0BB52C, arg, st, model_0BB52C(img, arg), f'0BB52C {nm} {arg} {st}')
                n += 1
        for v in range(256):
            e = machine(img)
            e.ram_u8(0xFFFF5FB5, v)
            e.ram_u8(0xFFFF8C54, 7)
            e.call(0x0559D8)
            assert e.writes == {0xFFFF8C54: 1 if v == 1 else 0}, (nm, v)
        for bits in (0, 0x43AF0000, NAN, 0x80000000, 0x12345678):
            e = machine(img)
            e.ram_u32(0xFFFF8C58, bits)
            e.ram_u32(0xFFFF8C50, 0x11111111)
            e.call(0x0559CE)
            assert e.read_u32(0xFFFF8C50) == bits and set(e.writes) == {0xFFFF8C50 + i for i in range(4)}
    print(f'  0x0BB52C: {n} calls = model. byte [6155] := 0 if byte [6165] == 0 or [5FCD] == 1 or [5FCE] == 1;')
    print('    else 1 if byte [6156] == 1 or [6157] == 1; else unchanged (a latch). Complement in [6173], sequence step 24')
    print('  0x0559D8: byte [8C54] = (byte [5FB5] == 1), all 256 values; 0x0559CE: f32 [8C50] = f32 [8C58] (bit copy)')
    # where they run: the task-9 body 0x0490E8 calls 0x0559C4 (= 0x0559CE then 0x0559D8) at 0495DE, the chain at
    # 0495EA, and 0x01A0E0 (which calls 0x0BB52C(0) at 01A110) at 0499C4 -- each on every run of the body
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as fc
    st = fc.reg_states(REAL, 0x0490E8)
    for pc, tgt in ((0x0495DE, 0x0559C4), (0x0495EA, 0x04F2FC), (0x0499C4, 0x01A0E0)):
        assert fc.single(st[(pc, None)][(U16(REAL, pc) >> 8) & 15]) == tgt, hex(pc)
    assert not exits_avoiding(0x0490E8, 0x0495DE, 0x04907C, 0x049A7A)
    assert not exits_avoiding(0x0495EC, 0x0499C4, 0x04907C, 0x049A7A)
    assert [U16(REAL, a) for a in (0x0559C6, 0x0559CA)] == [0xB002, 0xA005]            # bsr 0x0559CE; bra 0x0559D8
    assert U32(REAL, 0x01A260) == 0x0BB52C and [U16(REAL, a) for a in (0x01A10E, 0x01A110, 0x01A112)] == [0xD354, 0x430B, 0xE400]
    assert not exits_avoiding(0x01A0E0, 0x01A110, 0x01A0E0, 0x01A138)
    print('  task-9 body: 0x0559C4 (both 8C5x writers) at 0495DE, BEFORE the chain (0495EA); 0x01A0E0 -> 0x0BB52C(0) at')
    print('    0499C4, AFTER it -- so a pass of the chain reads the byte [6155] written on the previous pass')


# --------------------------------------------------------------------------------------------------
# callers, whole passes, consumers
# --------------------------------------------------------------------------------------------------
CHAIN = (0x0BD514, 0x0BCEA4, 0x0BCD46, 0x0BCBBA, 0x0BCB2A, 0x0BCAA0, 0x04F6E8, 0x0BC728, 0x0BC87C, 0x04F9D8,
         0x0BC608, 0x0BC57C, 0x04FB0A, 0x04FAC8, 0x04FAA8, 0x0BC468, 0x0BD68C, 0x04FBE0, 0x04FC54)
TAKES_ARG = (0x0BD514, 0x0BCEA4, 0x0BCD46, 0x0BCBBA, 0x0BCB2A, 0x0BCAA0, 0x0BC728, 0x0BC87C, 0x0BC608, 0x0BC57C,
             0x0BC468, 0x0BD68C)


def recorder(e, addrs, log):
    for a in addrs:
        e.stub(a, fn=(lambda em, a=a: log.append((a, em.R[4] & 0xFF))))


def boot(img):
    """A machine whose RAM reads 0 everywhere (0xFFFF4000..0xFFFFBF9F is zero-filled on every reset,
    corrections item 117), after the init routine 0x04F574 has run."""
    e = machine(img)
    e.init[:] = b'\x01' * len(e.init)
    e.call(0x04F574)
    return e


def set_inputs(e, pedal, rpm, speed, gear, b65c5=1):
    e.ram_f32(0xFFFF64D8, pedal)
    e.ram_f32(0xFFFF679C, rpm)
    e.ram_f32(0xFFFF6624, rpm)
    e.ram_f32(0xFFFF65FC, speed)
    e.ram_u8(0xFFFF6810, gear)
    e.ram_u8(0xFFFF65C5, b65c5)


def one_pass(e):
    e.ram_u8(0xFFFF979D, 6)
    e.call(0x04F2FC)


def check_callers():
    print('== callers ==')
    # 0x04F2FC: every stage once, r4 = 0, in this order; the last one is reached by a tail branch
    e = machine(REAL)
    log = []
    recorder(e, CHAIN, log)
    e.call(0x04F2FC)
    assert [a for a, _ in log] == list(CHAIN), [hex(a) for a, _ in log]
    assert all(r4 == 0 for a, r4 in log if a in TAKES_ARG)
    print('  0x04F2FC calls, in order, with r4 = 0 where the callee takes an argument:')
    print('    ' + ' '.join(f'{a:06X}' for a in CHAIN))
    # 0x04F368: the self-test sequence, each call inside its own 0x00317C(16) / 0x003190 window
    e = E.Emu(REAL)
    log = []
    e.stub(0x00317C, fn=lambda em: (log.append(('enter', em.R[4])), em.R.__setitem__(0, 0x77)))
    e.stub(0x003190, fn=lambda em: log.append(('leave', em.R[4])))
    recorder(e, TAKES_ARG, log)
    e.call(0x04F368)
    want = [(0x0BCB2A, 1), (0x0BCB2A, 2), (0x0BCD46, 1), (0x0BCD46, 2), (0x0BCEA4, 1), (0x0BCEA4, 2), (0x0BCEA4, 3),
            (0x0BC468, 1), (0x0BC468, 2), (0x0BC728, 1), (0x0BC728, 2), (0x0BC87C, 1), (0x0BC87C, 2), (0x0BC87C, 3),
            (0x0BCBBA, 1), (0x0BCBBA, 2), (0x0BC608, 1), (0x0BC608, 2), (0x0BC57C, 1), (0x0BC57C, 2),
            (0x0BD68C, 1), (0x0BD68C, 2), (0x0BD68C, 3), (0x0BD514, 1), (0x0BD514, 2), (0x0BCAA0, 1), (0x0BCAA0, 2)]
    exp = []
    for c in want:
        exp += [('enter', 16), c, ('leave', 0x77)]
    assert log == exp, log
    print(f'  0x04F368 makes {len(want)} self-test calls (r4 = 1, 2 and for three stages 3), never r4 = 0, each between')
    print('    0x00317C(16) and 0x003190(saved mask): ' + ' '.join(f'{a:06X}({k})' for a, k in want))
    # 0x04F574: init
    e = machine(REAL)
    log = []
    recorder(e, (0x0BCEA4, 0x0BCD46), log)
    e.stub(0x0BDBCC, fn=lambda em: log.append(('rec', em.R[4], em.FR[4])))
    e.init[:] = b'\x01' * len(e.init)
    e.call(0x04F574)
    assert log == [('rec', 0xFFFF85EC, 0), ('rec', 0xFFFF85F4, 0), ('rec', 0xFFFF85FC, 0), ('rec', 0xFFFF85DC, 0),
                   ('rec', 0xFFFF85E4, 0), (0x0BCEA4, 0), (0x0BCD46, 0)], log
    for nm, img in SHIPPED:
        e = boot(img)
        assert e.read_u8(0xFFFF873B) == 1 and e.read_u8(0xFFFF85D7) == 1
        assert [e.read_u8(0xFFFF8730 + i) for i in range(4)] == [1, 1, 1, 1]
        assert e.read_u16(0xFFFF85D4) == U16(img, 0x0C30B0) == 3
        assert 0xFFFF979D not in e.writes                       # [873B] is still 0 during the init calls
        assert e.read_u32(0xFFFF85B8) == 0 and e.read_u32(0xFFFF85DC) == 0
        for cell, shadow in ((0xFFFF85B8, 0xFFFF8680), (0xFFFF85BC, 0xFFFF8684), (0xFFFF85EC, 0xFFFF8688),
                             (0xFFFF85F4, 0xFFFF868C), (0xFFFF85FC, 0xFFFF8690), (0xFFFF85DC, 0xFFFF8694),
                             (0xFFFF8574, 0xFFFF8698), (0xFFFF8564, 0xFFFF869C), (0xFFFF856C, 0xFFFF86A0),
                             (0xFFFF85E4, 0xFFFF86A4), (0xFFFF855C, 0xFFFF86A8), (0xFFFF8558, 0xFFFF86AC),
                             (0xFFFF8550, 0xFFFF86B0), (0xFFFF8584, 0xFFFF86B4), (0xFFFF85C0, 0xFFFF86B8),
                             (0xFFFF85C4, 0xFFFF86BC), (0xFFFF8570, 0xFFFF86C0), (0xFFFF8554, 0xFFFF867C)):
            assert e.read_u32(shadow) == (~e.read_u32(cell)) & M32, (hex(cell), hex(shadow))
    print('  0x04F574 (zeroed RAM): writes 0.0 to the records 85EC 85F4 85FC 85DC 85E4, calls 0x0BCEA4(0) then')
    print('    0x0BCD46(0), THEN sets byte [873B] = 1 (so the sequence byte [979D] is not touched by those two calls);')
    print('    bytes [8730..8733] = 1, [85D7] = 1, word [85D4] = 3; 18 cells get their complement in 867C..86C0')


def check_mode_bytes():
    print('== the two selector bytes ==')
    e = machine(REAL)
    for a in (0xFFFF5DB5, 0xFFFF5DB6, 0xFFFF5DB7, 0xFFFF5D7D, 0xFFFF5DB8, 0xFFFF5DB9):
        e.ram_u8(a, 3)
    e.gbr = 0x1234
    e.call(0x015C14)
    assert e.writes == {0xFFFF5DB5: 0, 0xFFFF5DB6: 0, 0xFFFF5DB7: 0, 0xFFFF5D7D: 0} and e.gbr == 0x1234
    e.writes.clear()
    e.call(0x015BFA)
    assert e.writes == {0xFFFF5DB8: 0, 0xFFFF5DB9: 0}
    # 0x01436E is straight-line: no conditional or unconditional branch other than its calls and the tail jmp
    a, calls = 0x01436E, []
    while a < 0x014454:
        w = U16(REAL, a)
        op = w >> 12
        assert op not in (0x8, 0xA) and (w & 0xF0FF) not in (0x0003, 0x0023), hex(a)   # no bt/bf/bra/bsrf/braf
        if op == 0xB:
            calls.append(a + 4 + 2 * (((w & 0xFFF) ^ 0x800) - 0x800))
        a += 2
    e = machine(REAL)
    log = []
    for t in (0x015C14, 0x015BFA):
        e.stub(t, fn=(lambda em, t=t: log.append(t)))
    # every other callee is stubbed away: find the jsr targets from the literal pool
    a = 0x01436E
    targets = set(calls)
    while a < 0x014454:
        w = U16(REAL, a)
        if (w >> 12) == 0xD:
            targets.add(U32(REAL, ((a + 4) & ~3) + (w & 0xFF) * 4))
        a += 2
    for t in targets - {0x015C14, 0x015BFA}:
        e.stub(t)
    e.call(0x01436E)
    assert log == [0x015C14, 0x015BFA], log
    print('  0x015C14 writes 0 to bytes [5DB5] [5DB6] [5DB7] [5D7D]; 0x015BFA writes 0 to bytes [5DB8] [5DB9];')
    print(f'  0x01436E ({len(targets)} callees, no branch instruction) calls each of them exactly once, unconditionally')
    # all shipped bins: same code
    for lo, hi in ((0x01436E, 0x014454), (0x015BFA, 0x015C04), (0x015C14, 0x015C28), (0x04907C, 0x049A7A),
                   (0x049CF0, 0x04A03E)):
        assert REAL[lo:hi] == STOCK[lo:hi] == REV_E[lo:hi]
    # the task-9 body (0x0490E8, entered when byte [8EDC] == 0) reaches the call of 0x01436E at 0491AA and then
    # the call of 0x04F2FC at 0495EA with no conditional branch in between; same for event 7 and 0x04F368
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as fc
    for body, sites in ((0x0490E8, ((0x0491AA, 0x01436E), (0x0495EA, 0x04F2FC))),
                        (0x049E14, ((0x049F06, 0x04F368),))):
        reach = {pc for (pc, _r) in fc.reg_states(REAL, body)}
        last = sites[-1][0]
        for pc in sorted(reach):
            if body <= pc <= last:
                w = U16(REAL, pc)
                assert (w >> 8) not in (0x89, 0x8B, 0x8D, 0x8F), hex(pc)            # no bt / bf / bt/s / bf/s
        for pc, tgt in sites:
            assert pc in reach and (U16(REAL, pc) & 0xF0FF) == 0x400B
            st = fc.reg_states(REAL, body)[(pc, None)]
            assert fc.single(st[(U16(REAL, pc) >> 8) & 15]) == tgt, hex(pc)
    print('  task-9 body 0x0490E8: jsr 0x01436E at 0491AA, then jsr 0x04F2FC at 0495EA, no conditional branch between;')
    print('  event-7 body 0x049E14: jsr 0x04F368 at 049F06, no conditional branch before it')


def check_init_path():
    """The chain init 0x04F574 is reached only on the byte [8EDC] == 0 path of the init routine 0x047C40,
    and on that path 0x02272C -> 0x022760 has already stored byte [65C5]."""
    print('== the init path through 0x047C40 ==')
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as fc
    st = fc.reg_states(REAL, 0x047C40)

    def calls(lo, hi):
        out = []
        for (pc, _role), regs in st.items():
            w = U16(REAL, pc)
            if lo <= pc <= hi and (w & 0xF0FF) == 0x400B:
                out.append((pc, fc.single(regs[(w >> 8) & 15])))
            elif lo <= pc <= hi and (w >> 12) == 0xB:
                out.append((pc, pc + 4 + 2 * (((w & 0xFFF) ^ 0x800) - 0x800)))
        return sorted(out)

    # 047C66 r2 = &[8EDC]; 047C68 mov.b @r2,r6; 047C6A extu.b r6,r2; 047C6C tst r2,r2; 047C6E bt 0x047D40
    assert U32(REAL, 0x047D00) == 0xFFFF8EDC
    assert [U16(REAL, a) for a in (0x047C66, 0x047C68, 0x047C6A, 0x047C6C, 0x047C6E)] == [0xD226, 0x6620, 0x626C, 0x2228, 0x8967]
    assert [U16(REAL, a) for a in (0x047C70, 0x047C72, 0x047C74, 0x047C76)] == [0xE6FF, 0x666C, 0x3260, 0x8913]
    assert U16(REAL, 0x047C9C) == 0xA520 and U16(REAL, 0x047CE8) == 0xA4FA        # both short paths: bra 0x0486E0
    assert 0x047C9C + 4 + 2 * 0x520 == 0x0486E0 and 0x047CE8 + 4 + 2 * 0x4FA == 0x0486E0
    a, b, c = calls(0x047C78, 0x047C9C), calls(0x047CA0, 0x047CE8), calls(0x047D40, 0x0486DE)
    assert all(t is not None for _, t in a + b + c)
    assert 0x04F574 not in [t for _, t in a + b] and 0x02272C not in [t for _, t in a + b]
    assert (0x047DD0, 0x02272C) in c and (0x04819A, 0x04F574) in c
    reach = {pc for (pc, _r) in st}
    assert not [pc for pc in reach if 0x047DAA <= pc <= 0x04819A and (U16(REAL, pc) >> 8) in (0x89, 0x8B, 0x8D, 0x8F)]
    # 0x02272C: bsr 0x022746, bsr 0x022760, tail bra; in 0x022760 the store 022972 lies on every path to an exit
    assert U16(REAL, 0x022732) == 0xB015 and 0x022732 + 4 + 2 * 0x15 == 0x022760
    assert U16(REAL, 0x022972) == 0xC01B                                         # mov.b r0,@(27,gbr), GBR 0xFFFF65AA
    assert not exits_avoiding(0x022760, 0x022972, 0x022760, 0x022B9E)
    for nm, img in SHIPPED:
        assert img[0x047C40:0x0486EE] == REAL[0x047C40:0x0486EE] and img[0x02272C:0x022B9E] == REAL[0x02272C:0x022B9E]
        e = machine(img)
        e.init[:] = b'\x01' * len(e.init)
        e.call(0x022760)
        assert e.writes[0xFFFF65C5] == 1 and U8(img, 0x0C303F) == 0x55, nm
    print('  0x047C40: byte [8EDC] == 0 -> 047D40 (the long path: jsr 0x02272C at 047DD0, jsr 0x04F574 at 04819A, no')
    print('    conditional branch from 047DAA to 04819A); byte == 0xFF -> 047CA0..047CE8, any other value -> 047C78..047C9C;')
    print('    both short paths end in bra 0x0486E0 and call neither 0x02272C nor 0x04F574')
    print('  0x02272C -> 0x022760: the store of byte [65C5] at 022972 lies on every path to an exit; it stores 1')
    print('    (ROM byte 0x0C303F = 0x55, not 0xAA) in the three bins -- before the chain init runs')


def steady(img, pedal, rpm, speed, gear, max_passes=400):
    e = boot(img)
    set_inputs(e, pedal, rpm, speed, gear)
    last, same = None, 0
    for i in range(max_passes):
        one_pass(e)
        v = e.read_u32(0xFFFF8558)
        same = same + 1 if v == last else 0
        last = v
        if same >= 3:
            return e, i + 1
    raise AssertionError('no steady state')


def check_chain():
    print('== whole passes of 0x04F2FC from the reset state (selector bytes 0, byte [65C5] = 1) ==')
    n = 0
    for nm, img in SHIPPED:
        for gear in (1, 3, 4, 6):
            for rpm in (2000.0, 3200.0, 6000.0):
                for pedal in (8.0, 50.0, 100.0):
                    if nm != '20.19c' and (gear in (1, 6) or pedal == 8.0):
                        continue
                    e, _ = steady(img, pedal, rpm, 60.0, gear)
                    lim = lookup2(img, 0x0AF29C, f2b(rpm), f2b(float(gear)))
                    mp = lookup2(img, 0x0AF2D4, f2b(pedal), f2b(rpm))
                    want = fmin(lim, mp)
                    for cell in (0xFFFF85B8, 0xFFFF85DC, 0xFFFF8574, 0xFFFF8570, 0xFFFF8564, 0xFFFF85E4,
                                 0xFFFF855C, 0xFFFF8558):
                        assert e.read_u32(cell) == want, (nm, gear, rpm, pedal, hex(cell))
                    assert e.read_u32(0xFFFF85C4) == f2b(500.0) and e.read_u32(0xFFFF85C0) == f2b(500.0)
                    base = lookup1(img, 0x0AF144, f2b(rpm))
                    assert e.read_u32(0xFFFF8554) == fdiv(want, base)
                    n += 1
    print(f'  {n} steady states (3 bins): [85B8] = [85DC] = [8574] = [8570] = [8564] = [85E4] = [855C] = [8558]')
    print('     = min("Requested Torque Limit A"(engine speed, gear), "... SI-DRIVE Sport"(pedal, engine speed)),')
    print('     [85C4] = [85C0] = 500.0, [8554] = [8558] / record 0x0AF144(engine speed)')
    print('     PRECONDITION of these runs: every cell the chain does not write reads 0 -- in particular the gate')
    print('     bytes [6155] and [8C54] (writers 0x0BB52C / 0x0559D8 are not run here). With either at 1:')
    e = boot(REAL)
    set_inputs(e, 20.0, 3200.0, 60.0, 3)
    for _ in range(40):
        one_pass(e)
    assert e.read_f32(0xFFFF8558) == e.read_f32(0xFFFF85B8)
    e.ram_u8(0xFFFF6155, 1)
    e.ram_f32(0xFFFF60AC, 300.0)
    for _ in range(40):
        one_pass(e)
    assert e.read_f32(0xFFFF8574) == 300.0 and e.read_f32(0xFFFF8558) == 300.0 and e.read_f32(0xFFFF85B8) < 200.0
    print(f'       byte [6155] = 1, [60AC] = 300: [85B8] = {e.read_f32(0xFFFF85B8):.3f} but [8574] = [8558] = 300.0 (floor)')
    e.ram_u8(0xFFFF6155, 0)
    e.ram_u8(0xFFFF8C54, 1)
    e.ram_f32(0xFFFF8C50, 50.0)
    for _ in range(200):
        one_pass(e)
    assert e.read_f32(0xFFFF85E4) == e.read_f32(0xFFFF85B8) and e.read_f32(0xFFFF8558) == 50.0
    print(f'       byte [8C54] = 1, [8C50] = 50:  record 85E4 = [85B8] = {e.read_f32(0xFFFF85B8):.3f} but [855C] = [8558] = 50.0 (cap)')
    e = boot(REAL)
    set_inputs(e, 20.0, 3200.0, 60.0, 3)
    tr = []
    for i in range(70):
        if i == 30:
            set_inputs(e, 100.0, 3200.0, 60.0, 3)
        if i == 50:
            set_inputs(e, 0.0, 3200.0, 60.0, 3)
        one_pass(e)
        tr.append([e.read_f32(c) for c in (0xFFFF85B8, 0xFFFF85DC, 0xFFFF8564, 0xFFFF85E4, 0xFFFF8558, 0xFFFF8584,
                                           0xFFFF8590, 0xFFFF8594, 0xFFFF8550)] + [e.read_u8(0xFFFF85D8)])
    print('  transient, 20.19c, 3200 rpm, gear 3, 60 km/h: pedal 20 from reset, -> 100 at pass 30, -> 0 at pass 50')
    print('   pass    [85B8]    [85DC]    [8564]    [85E4]    [8558]    [8584]    [8590]    [8594]    [8550]')
    for i in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 29, 30, 31, 32, 33, 34, 49, 50, 51, 52, 53, 69):
        print(f'   {i:4d} ' + ' '.join(f'{v:9.3f}' for v in tr[i][:9]))
    first = next(i for i in range(0, 30) if tr[i][4] == tr[i][0])
    assert tr[29][0] == tr[29][4]
    assert all(t[0] == t[1] for t in tr)                               # 0x0BCD46 passes [85B8] through on every pass
    assert tr[30][0] == tr[30][1] and tr[30][4] < tr[30][0]            # the map steps at once, [8558] lags
    up = next(i for i in range(30, 50) if tr[i][4] == tr[i][0])
    assert first == 10 and up - 30 == 2
    assert tr[9][4] == 175.0 and all(tr[i][4] == 17.5 * (i + 1) for i in range(10))
    print(f'   from reset [8558] climbs 17.5 per call: 175.0 after the tenth call (index 9), and it equals the map value')
    print(f'   on call index {first} = the ELEVENTH call; at the step, [85B8] and [85DC] move in pass 30 and [8558] reaches')
    print(f'   them {up - 30} passes later (pass 32). In this step the latch byte [85D8] stays 0: it is the slow case.')
    assert all(t[9] == 0 for t in tr[:50])
    assert tr[50][0] == 0.0 and tr[50][4] == b2f(lookup1(REAL, 0x0AF1A8, f2b(3200.0)))
    step = b2f(lookup1(REAL, 0x0AF1B4, f2b(3200.0)))
    assert abs((tr[51][4] - tr[52][4]) - step) < 1e-4
    print(f'   fall: [85B8] = 0 in pass 50; [8558] drops to record 0x0AF1A8(3200 rpm) = {tr[50][4]} and then falls '
          f'{step:.4f} per pass (record 0x0AF1B4)')
    # --- the [85D8] latch (stage 0x04F9D8) in whole passes -------------------------------------------
    print('  the latch byte [85D8] in whole passes (3200 rpm; after the step to 100 % pedal, per pass:')
    print('    [8558], byte [85D8], counter [85D6], first rate [8590], second rate [8594]):')

    def tip(img, gear, speed, low, settle=40, n=8):
        e = boot(img)
        set_inputs(e, low, 3200.0, speed, gear)
        for _ in range(settle):
            one_pass(e)
        pre = (e.read_f32(0xFFFF8570), e.read_f32(0xFFFF8588), e.read_u8(0xFFFF85D6), e.read_u8(0xFFFF873C),
               e.read_u8(0xFFFF85D8))
        set_inputs(e, 100.0, 3200.0, speed, gear)
        seq = []
        for _ in range(n):
            one_pass(e)
            seq.append((e.read_f32(0xFFFF8558), e.read_u8(0xFFFF85D8), e.read_u8(0xFFFF85D6),
                        e.read_f32(0xFFFF8590), e.read_f32(0xFFFF8594)))
        tgt = e.read_f32(0xFFFF85B8)
        return pre, seq, next(i for i, q in enumerate(seq) if q[0] == tgt)

    for nm, img in SHIPPED:
        # light, non-zero request below the lower threshold, gear 3: the latch sets on the step pass
        pre, seq, k = tip(img, 3, 60.0, 0.6)
        assert 0.0 < pre[0] <= pre[1] == 10.0 and pre[2:] == (0, 1, 0)
        assert seq[0][1] == 1 and seq[1][3:] == (135.0, 262.5) and abs(seq[1][0] - seq[0][0] - 262.5) < 1e-3 and k == 2
        assert seq[2][1] == 0 and seq[3][3:] == (45.0, 87.5)
        if nm == '20.19c':
            print(f'    gear 3, 60 km/h, from 0.6 % pedal ([8570] = {pre[0]:.3f} <= [8588] = 10.0, counter 0, [873C] = 1):')
            for i in range(4):
                print('      pass +%d  %8.3f  %d  %2d  %6.1f  %6.1f' % ((i,) + seq[i]))
        # gear 4: second rate 300 with the latch
        pre, seq, k = tip(img, 4, 80.0, 0.6)
        assert seq[0][1] == 1 and seq[1][3:] == (135.0, 300.0) and k == 2
        # gear 2 at 40 km/h: the lower threshold is 3.0, the light request is already above it -> no latch
        pre, seq, k = tip(img, 2, 40.0, 0.6)
        assert abs(pre[1] - 3.0) < 1e-5 and pre[0] > 3.0 and pre[3] == 0 and all(q[1] == 0 for q in seq) and seq[1][3:] == (30.0, 62.5)
        # from exactly zero request: record 85E4 is 0, the counter is held at 13 -> no latch, five more passes
        pre, seq, k = tip(img, 3, 60.0, 0.0)
        assert pre == (0.0, 10.0, 13, 1, 0) and [q[2] for q in seq[:3]] == [12, 11, 10]
        assert all(q[1] == 0 for q in seq) and seq[1][3:] == (45.0, 87.5) and k == 5
        if nm == '20.19c':
            print('    gear 3, 60 km/h, from 0 % pedal (record 85E4 = 0, counter held at 13): no latch,')
            print('      rates 45.0 / 87.5, target reached at pass +5 (with the latch: pass +2)')
        # from 20 % pedal: already above the threshold on the pass before -> [873C] = 0 -> no latch
        pre, seq, k = tip(img, 3, 60.0, 20.0)
        assert pre[3] == 0 and all(q[1] == 0 for q in seq) and k == 2
    print('    gear 4, 80 km/h, from 0.6 %: rates 135.0 / 300.0 on the pass after the step; gear 2, 40 km/h, from 0.6 %:')
    print('      [8588] = 3.0 is already below the request, no latch (asserted on 3 bins)')
    # a second tip-in during the fall decay: the request has been 0 (<= threshold) while record 85E4 is still
    # non-zero and has been for more than 13 passes -> the latch sets
    e = boot(REAL)
    set_inputs(e, 100.0, 3200.0, 60.0, 3)
    t2 = []
    for i in range(48):
        if i == 30:
            set_inputs(e, 0.0, 3200.0, 60.0, 3)
        if i == 40:
            set_inputs(e, 100.0, 3200.0, 60.0, 3)
        one_pass(e)
        t2.append((e.read_f32(0xFFFF85B8), e.read_f32(0xFFFF8558), e.read_u8(0xFFFF85D8), e.read_f32(0xFFFF8594)))
    assert [q[2] for q in t2[:40]] == [0] * 40                       # from reset at 100 %: no latch, 5 passes of 87.5
    assert t2[5][1] == t2[5][0] and t2[4][1] < t2[4][0]
    assert t2[39][1] > 40.0 and t2[40][2] == 1 and t2[41][3] == 262.5 and t2[42][1] == t2[42][0] and t2[42][2] == 0
    print('    100 % from reset: no latch, [8558] reaches the map value on call index 5; lift at pass 30, 100 % again at')
    print(f'      pass 40 while [8558] is still decaying ({t2[39][1]:.1f}): latch set in pass 40, second rate 262.5 in pass 41,')
    print('      target reached in pass 42')


def check_consumers():
    print('== consumers of [0xFFFF8558] ==')
    n = 0
    for nm, img in SHIPPED:
        for x in (0.0, 50.0, 200.0, 330.0, 420.0):
            for rpm in (1500.0, 3000.0, 5200.0):
                e = machine(img)
                e.init[:] = b'\x01' * len(e.init)
                e.ram_f32(0xFFFF8558, x)
                e.ram_f32(0xFFFF6624, rpm)
                e.call(0x0139F0)
                assert e.read_u32(0xFFFF5CE8) == lookup2(img, 0x0AA9F0, f2b(x), f2b(rpm))
                e = machine(img)
                e.init[:] = b'\x01' * len(e.init)
                e.ram_f32(0xFFFF8558, x)
                e.ram_f32(0xFFFF6624, rpm)
                e.call(0x013D58)
                assert e.read_u32(0xFFFF5CB8) == lookup2(img, 0x0AA9D4, f2b(x), f2b(rpm))
                assert e.read_u32(0xFFFF5CC8) == lookup2(img, 0x0AA9B8, f2b(x), f2b(rpm))
                n += 1
    print(f'  {n} cases x 3 bins: 0x0139F0 stores record 0x0AA9F0 ("Target Boost_") at (+4 = [8558], +8 = [6624]) in [5CE8];')
    print('    0x013D58 stores 0x0AA9D4 ("Initial Wastegate Duty_") in [5CB8] and 0x0AA9B8 ("Max Wastegate Duty_") in')
    print('    [5CC8], both at (+4 = [8558], +8 = [6624]). 0x0BC468: see its grid (ratio [8558] / 0x0AF144 on the +4 axis).')
    # the inverse lookup in 0x0BD68C, observed (0x0BDD9C itself is not decoded)
    worst = 0.0
    for rpm in (2000.0, 3200.0, 4400.0):
        for ped in (10.0, 20.0, 40.0, 60.0, 90.0):
            t = lookup2(REAL, 0x0AF2D4, f2b(ped), f2b(rpm))
            e = machine(REAL)
            e.init[:] = b'\x01' * len(e.init)
            e.ram_u32(0xFFFF8574, t)
            e.ram_f32(0xFFFF85A0, rpm)
            e.ram_u8(0xFFFF65C5, 1)
            e.call(0x0BD68C, regs={4: 0})
            worst = max(worst, abs(e.read_f32(0xFFFF8584) - ped))
    assert worst < 0.0002, worst
    print(f'  0x0BD68C (observed, 15 points): [8584] = the pedal value at which record 0x0AF2D4 gives [8574] at engine')
    print(f'    speed [85A0] (largest error {worst:.6f} pedal units)')

    def inv(img, t, rpm):
        e = machine(img)
        e.init[:] = b'\x01' * len(e.init)
        e.ram_f32(0xFFFF8574, t)
        e.ram_f32(0xFFFF85A0, rpm)
        e.ram_u8(0xFFFF65C5, 1)
        e.call(0x0BD68C, regs={4: 0})
        return e.read_f32(0xFFFF8584)
    # clipped and plateau values on the tune (20.19c; 0x0BDD9C itself stays undecoded -- these are observations)
    assert inv(REAL, 350.0, 3200.0) == 80.0 and inv(REAL, 350.0, 4400.0) == 80.0     # the gear 4-6 limit
    assert inv(REAL, 160.0, 800.0) == 44.0                                           # plateau 160 from 44 to 80 %
    assert abs(inv(REAL, 70.0, 6400.0) - 16.9216) < 1e-3                             # the 100 % cell of the 6400 row
    assert abs(inv(REAL, 253.0, 6400.0) - 71.4) < 1e-4                               # plateau 253 from 71.4 to 80 %
    assert inv(REAL, 382.8, 3200.0) == 100.0
    for img in (REAL, STOCK, REV_E):                                                 # the rate records end at 80
        assert lookup1(img, 0x0AEF6C, f2b(80.0)) == lookup1(img, 0x0AEF6C, f2b(100.0)) == f2b(3.0)
        assert lookup1(img, 0x0AEF90, f2b(80.0)) == lookup1(img, 0x0AEF90, f2b(100.0)) == f2b(5.0)
    print('  0x0BD68C on 20.19c, clipped / plateau values (observed): [8574] = 350 (the gear 4-6 limit) at 3200 and')
    print('    4400 rpm -> [8584] = 80.0, not the real pedal; 160 at 800 rpm (plateau 44..80 %) -> 44.0; 253 at 6400 rpm')
    print(f'    (plateau 71.4..80 %) -> 71.4; 70 at 6400 rpm (the 100 % cell of that row) -> {inv(REAL, 70.0, 6400.0):.2f}.')
    print('    The rate records 0x0AEF6C / 0x0AEF90 end at 80 (3.0 / 5.0), so 80.0 instead of 100 does not change the ramp rates.')


# --------------------------------------------------------------------------------------------------
# AUDIT (independent pass, 2026-11-28): inputs and readers the settled checks did not use
# --------------------------------------------------------------------------------------------------
def _ram_put(e, a, v, n=4):
    bs = struct.pack('>f', v) if isinstance(v, float) else v.to_bytes(n, 'big')
    for i, b in enumerate(bs):
        e.ram_u8(a + i, b)


def _wf(e, a):
    return b2f(int.from_bytes(bytes(e.writes.get(a + i, 0) for i in range(4)), 'big'))


def _bil(img, rec, x4, x8):
    """Independent of the ROM helper: desc_types.read_table + double-precision bilinear, clamped axes."""
    t = DT.read_table(img, rec)
    a4, a8, v = t['axes']['y'], t['axes']['x'], t['values']        # 'y' = +4 axis; values[i8][i4]

    def seg(ax, x):
        if x <= ax[0]:
            return 0, 0, 0.0
        if x >= ax[-1]:
            return len(ax) - 1, len(ax) - 1, 0.0
        i = max(k for k in range(len(ax)) if ax[k] <= x)
        return i, i + 1, (x - ax[i]) / (ax[i + 1] - ax[i])
    i, j, fa = seg(a4, x4)
    k, l, fb = seg(a8, x8)
    lo = v[k][i] * (1 - fa) + v[k][j] * fa
    hi = v[l][i] * (1 - fa) + v[l][j] * fa
    return lo * (1 - fb) + hi * fb


def check_audit():
    print('== AUDIT: independent checks ==')
    # A1. [85B8] against read_table + bilinear (not the ROM helper), off-grid inputs, odd gear values
    n, worst = 0, 0.0
    for nm, img in SHIPPED:
        for gear in (0, 1, 3, 4, 6, 9):
            for rpm in (650.0, 2777.0, 5050.0, 6420.0, 6950.0):
                for ped in (0.1, 9.0, 47.5, 77.0, 83.0, 99.9):
                    e, _ = run_case(img, 0x0BCEA4, 0, base_state(pedal=ped, rpm=rpm, speed=33.0, gear=gear,
                                                                 prev=(1.0, 2.0, 3.0)),
                                    model_0BCEA4(img, 0), f'audit A1 {nm}')
                    want = min(_bil(img, 0x0AF29C, rpm, float(gear)), _bil(img, 0x0AF2D4, ped, rpm))
                    got = _wf(e, 0xFFFF85B8)
                    assert abs(got - want) < 2e-3 and abs(_wf(e, 0xFFFF85BC) - (got - 1.0)) < 2e-3, (nm, gear, rpm, ped)
                    worst = max(worst, abs(got - want))
                    n += 1
    print(f'  A1 [85B8] = min(Limit A, Sport map) against read_table + bilinear: {n} points, worst {worst:.2e}')
    # A2. non-unit weight of A with a distinct Sport Sharp map (REAL otherwise): A = 0.5*T1 + 0.5*T3
    b = bytearray(REAL)
    dp = U32(REAL, 0x0AF1D8 + 12)
    for i in range(64):
        b[dp + i] = 64
    dp2 = U32(REAL, 0x0AF2F0 + 12)
    for i in range(15 * 17):
        struct.pack_into('>H', b, dp2 + 2 * i, 12800)
    img = bytes(b)
    for ped, rpm, gear in ((100.0, 3200.0, 4), (50.0, 2000.0, 2), (10.0, 6000.0, 6), (100.0, 6400.0, 3)):
        e, _ = run_case(img, 0x0BCEA4, 0, base_state(pedal=ped, rpm=rpm, speed=40.0, gear=gear),
                        model_0BCEA4(img, 0), 'audit A2')
        t1 = min(_bil(img, 0x0AF29C, rpm, float(gear)), _bil(img, 0x0AF2D4, ped, rpm))
        t3 = min(_bil(img, 0x0AF2B8, rpm, float(gear)), 100.0)
        assert abs(_wf(e, 0xFFFF85B8) - (0.5 * t1 + 0.5 * t3)) < 2e-3
    print('  A2 weight of A = 0.5, Sport Sharp map = 100: [85B8] = 0.5*T1 + 0.5*T3 (4 points)')
    # A3. inputs the settled cases do not use
    c = 0
    for nm, img in IMAGES:
        for sp in (NAN, f2b(-20.0), f2b(float('inf'))):
            run_case(img, 0x0BCEA4, 0, base_state(speed=sp), model_0BCEA4(img, 0), 'audit A3 speed')
            c += 1
        for good in ((False, False, False), (True, False, True)):
            for first in ((0, 0, 0), (0, 1, 0), (3, 0, 1)):
                run_case(img, 0x0BCEA4, 0, base_state(good=good, first=first, prev=(float('nan'), 5.0, -7.0)),
                         model_0BCEA4(img, 0), 'audit A3 records')
                c += 1
        for mode in (4, 17, 128, 254):
            for b8 in (2, 0xFF, 0):
                run_case(img, 0x0BCEA4, 0, base_state(mode=mode, b5db8=b8), model_0BCEA4(img, 0), 'audit A3 sel')
                c += 1
    print(f'  A3 {c} more 0x0BCEA4 calls (vehicle speed NaN / -20 / inf, NaN previous value, invalid records with '
          f'first-pass bytes, selector 4..254 with [5DB8] = 2 / 0xFF): RAM writes identical to the model')
    # A4. the selector cannot move [85B8] in stock; in the tunes only selector 3 / [5DB8] != 0 differ, by the 350 clip
    for nm, img in SHIPPED:
        diff, tot, maxd = 0, 0, 0.0
        for gear in (1, 3, 4, 5, 6, 7):
            for rpm in (800.0, 2400.0, 3200.0, 4400.0, 6400.0):
                for ped in (0.5, 25.0, 64.3, 80.0, 90.0, 100.0):
                    v = {}
                    for mode, b8 in ((0, 0), (1, 0), (2, 0), (3, 0), (0, 1), (9, 1)):
                        e, _ = run_case(img, 0x0BCEA4, 0, base_state(pedal=ped, rpm=rpm, speed=40.0, gear=gear,
                                                                     mode=mode, b5db8=b8, lim_b=500.0),
                                        model_0BCEA4(img, 0), 'audit A4')
                        v[(mode, b8)] = _wf(e, 0xFFFF85B8)
                    a = v[(0, 0)]
                    assert v[(1, 0)] == a and v[(2, 0)] == a
                    bb = v[(3, 0)]
                    assert v[(0, 1)] == bb == v[(9, 1)]
                    tot += 1
                    if bb != a:
                        assert bb > a and a == 350.0 and gear >= 4
                        diff += 1
                        maxd = max(maxd, bb - a)
        if nm == 'stock':
            assert diff == 0
        else:
            assert diff > 0
        print(f'  A4 {nm:7s}: {tot} points x 6 selector states: A == C everywhere; B != A at {diff} points, all '
              f'with A = 350.0 in gear rows 4-6 (largest B - A {maxd:.3f})')
    # A5. 0x02362C: byte [6790] is 0 whenever [8570] > [8564]
    def r6790(img, s64, s70, rpm=3000.0, x63e0=1.5, x678c=10.0, spd=60.0, gear=3, c54=0, b8075=0):
        e = machine(img)
        for a, v in ((0xFFFF6624, rpm), (0xFFFF63E0, x63e0), (0xFFFF678C, x678c), (0xFFFF65FC, spd),
                     (0xFFFF8564, s64), (0xFFFF8570, s70)):
            _ram_put(e, a, v)
        for a, v in ((0xFFFF6810, gear), (0xFFFF8C54, c54), (0xFFFF8075, b8075), (0xFFFF65C5, 1)):
            _ram_put(e, a, v, 1)
        e.call(0x02362C, regs={})
        return e.writes.get(0xFFFF6790)
    for nm, img in SHIPPED:
        assert r6790(img, 200.0, 200.0) == 1 and r6790(img, 200.0, 150.0) == 1
        assert r6790(img, 200.0, 200.5) == 0 and r6790(img, 10.0, 382.8) == 0
        for kw in (dict(rpm=1400.0), dict(rpm=4600.0), dict(x63e0=0.9), dict(x63e0=3.1), dict(x678c=33.0),
                   dict(spd=19.0), dict(gear=1), dict(gear=6), dict(c54=1), dict(b8075=2)):
            assert r6790(img, 200.0, 200.0, **kw) == 0, (nm, kw)
    print('  A5 0x02362C: byte [6790] = 1 with [8570] <= [8564], 0 with [8570] > [8564] or any of ten other '
          'conditions broken (14 calls x 3 bins)')
    # A6. 0x014DEE: [5D8C] from [8558]
    for nm, img in SHIPPED:
        k = b2f(FB(img, 0x0C14B4))
        assert abs(k - 0.26) < 1e-6
        for mp, base, t58, te4, t90, b64 in ((120.0, 100.0, 191.5, 180.0, 5.0, 0), (90.0, 100.0, 300.0, 350.0, 0.0, 0),
                                             (150.0, 100.0, 350.0, 10.0, -3.0, 0), (150.0, 100.0, 350.0, 10.0, -3.0, 1)):
            e = machine(img)
            for a, v in ((0xFFFF620C, mp), (0xFFFF5CA8, base), (0xFFFF8558, t58), (0xFFFF85E4, te4), (0xFFFF5D90, t90)):
                _ram_put(e, a, v)
            _ram_put(e, 0xFFFF64F5, b64, 1)
            e.call(0x014DEE, regs={})
            d94 = max((mp - base) * k, 0.0)
            want = 0.0 if b64 == 1 else max(t58 + d94, te4) + t90
            assert abs(_wf(e, 0xFFFF5D8C) - want) < 1e-3 and abs(_wf(e, 0xFFFF5D94) - d94) < 1e-3
    print('  A6 0x014DEE: [5D8C] = byte [64F5] == 1 ? 0 : max([8558] + [5D94], [85E4]) + [5D90] (4 cases x 3 bins)')
    # A7. 0x0243B6: byte [6880] = round([8558] / 2), saturating
    for nm, img in SHIPPED:
        got = []
        for v in (0.0, 1.0, 3.0, 191.488, 350.0, 382.8, 509.0, 510.0, 600.0, -4.0):
            e = machine(img)
            _ram_put(e, 0xFFFF8558, v)
            e.call(0x0243B6, regs={})
            want = max(0, min(255, int(v / 2.0 + 0.5))) if v >= 0 else 0
            assert e.writes.get(0xFFFF6880) == want, (nm, v)
            got.append(e.writes.get(0xFFFF6880))
    print(f'  A7 0x0243B6: byte [6880] for [8558] = 0 1 3 191.488 350 382.8 509 510 600 -4 -> {got} (3 bins)')


def check_coverage():
    print('== branch coverage of the modelled functions (union over all images) ==')
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as fc
    ends = {0x0BCEA4: 0x0BD4EC, 0x0BD514: 0x0BD632, 0x0BCD46: 0x0BCE3E, 0x0BCBBA: 0x0BCD46, 0x0BCB2A: 0x0BCBBA,
            0x0BCAA0: 0x0BCB2A, 0x04F6E8: 0x04F91E, 0x0BC728: 0x0BC87C, 0x0BC87C: 0x0BCAA0, 0x0BC608: 0x0BC686,
            0x0BC57C: 0x0BC608, 0x0BC468: 0x0BC57C, 0x022CF4: 0x022CFE, 0x0717B2: 0x0717DA,
            0x04F9D8: 0x04FA80, 0x0BB52C: 0x0BB5B8}
    for entry, end in ends.items():
        reach = {pc for (pc, _role) in fc.reg_states(REAL, entry) if entry <= pc < end}
        miss = sorted(reach - COV.get(entry, set()))
        assert not miss, (hex(entry), [hex(x) for x in miss])
        print(f'  0x{entry:06X}: all {len(reach)} reachable instructions executed')


def show_calibration():
    print('== calibration, stock / 20.19c / 20.19e ==')
    recs = (0x0AF2D4, 0x0AF30C, 0x0AF2F0, 0x0AF29C, 0x0AF2B8)
    for nm, img in SHIPPED:
        t = [DT.read_table(img, r) for r in recs]
        assert t[0]['values'] == t[1]['values'] == t[2]['values'] and t[0]['axes'] == t[1]['axes'] == t[2]['axes']
        assert t[3]['values'] == t[4]['values'] and t[3]['axes'] == t[4]['axes']
        print(f'  {nm}: the three "Requested Torque (Accelerator Pedal)" maps are identical to each other; so are Limit A and B')
        print(f'    pedal axis  {[round(v, 1) for v in t[0]["axes"]["y"]]}')
        print(f'    rpm axis    {[round(v) for v in t[0]["axes"]["x"]]}')
        print(f'    100% column {[round(v, 1) for v in (row[-1] for row in t[0]["values"])]}')
        print(f'    limit by gear 1..6 (flat in rpm: {all(len(set(r)) == 1 for r in t[3]["values"])}): '
              f'{[r[0] for r in t[3]["values"]]}')
    same = [a for a, n in ((0x0F8A87, 1), (0x0C4C40, 76), (0x0F8AB4, 32), (0x0D6210, 4), (0x0D63C4, 120),
                           (0x0D6438, 8), (0x0D620E, 2), (0x0C4C04, 52))
            if REAL[a:a + n] == STOCK[a:a + n] == REV_E[a:a + n]]
    assert len(same) == 8
    for rec in (0x0AF1D8, 0x0AF210, 0x0AF1F4, 0x0AF328, 0x0AF360, 0x0AF344, 0x0AF16C, 0x0AF180, 0x0AF280,
                0x0AF158, 0x0AF1C0, 0x0AF1A8, 0x0AF1B4, 0x0AE79C, 0x0AE7B0, 0x0AEF60, 0x0AEF84, 0x0AEF6C, 0x0AEF90):
        a, b, c = (DT.read_table(i, rec) for i in (REAL, STOCK, REV_E))
        assert a['values'] == b['values'] == c['values'] and a['axes'] == b['axes'] == c['axes'], hex(rec)
    for lo, hi in ((0x0BC468, 0x0BD780), (0x04F2FC, 0x04F91E), (0x022CF4, 0x022CFE), (0x0717B2, 0x0717DA),
                   (0x0139F0, 0x013A74), (0x0BDD9C, 0x0BE4FA), (0x04F9D8, 0x04FAA8), (0x0D617B, 0x0D617D),
                   (0x0BB52C, 0x0BB5C8), (0x0559CE, 0x0559F8)):
        assert REAL[lo:hi] == STOCK[lo:hi] == REV_E[lo:hi]
    assert REAL[0x013D58:0x0141D6] == REV_E[0x013D58:0x0141D6]
    assert [a for a in range(0x013D58, 0x0141D6) if REAL[a] != STOCK[a]] == [0x014005]
    print('  every other table and scalar of the chain UP TO [8558], and all of its code, is byte-identical in the three bins')
    diff = {}
    for rec in (0x0AF144, 0x0AF22C, 0x0AF248, 0x0AF264, 0x0AA9F0, 0x0AA9D4, 0x0AA9B8):
        a, b, c = (DT.read_table(i, rec) for i in (REAL, STOCK, REV_E))
        diff[rec] = ((a['values'], a['axes']) == (b['values'], b['axes']), (a['values'], a['axes']) == (c['values'], c['axes']))
    assert all(diff[r] == (False, True) for r in (0x0AF144, 0x0AF22C, 0x0AF248, 0x0AF264))
    assert all(diff[r] == (False, False) for r in (0x0AA9F0, 0x0AA9D4, 0x0AA9B8))
    print('  downstream tables: "Requested Torque Base (RPM)" and the three throttle tables differ stock vs tune and are')
    print('    the same in 20.19c and 20.19e; "Target Boost_" and both wastegate tables differ in all three bins')
    for nm, img in SHIPPED:
        print(f'    {nm} base (800..6800 rpm): {[round(v) for v in DT.read_table(img, 0x0AF144)["values"]]}')
    print('  (the consumer 0x013D58 differs from stock in one pool constant, 0x014004: 90.0 in stock, 80.0 in both tune bins)')
    # requested torque over the grid, by bin (selector bytes 0, shipped byte [65C5] = 1)
    for nm, img in SHIPPED:
        print(f'  {nm}: [85B8] by pedal (rows) and engine speed (columns); gears 1-3 | gears 4, 5 and selector 6')
        cols = (800.0, 2000.0, 3200.0, 4400.0, 6000.0, 6400.0, 6475.0, 6800.0)
        print('     pedal ' + ' '.join(f'{int(c):7d}' for c in cols) + '  | ' + ' '.join(f'{int(c):7d}' for c in cols))
        for ped in (0.0, 8.0, 25.0, 50.0, 75.0, 80.0, 90.0, 100.0):
            row = []
            for gear in (3, 4):
                for rpm in cols:
                    o = {}
                    run_case(img, 0x0BCEA4, 0, base_state(pedal=ped, rpm=rpm, gear=gear),
                             model_0BCEA4(img, 0, o), 'grid')
                    row.append(b2f(o['sel']))
                    for g2 in ((1, 2) if gear == 3 else (5, 6)):
                        o2 = {}
                        run_case(img, 0x0BCEA4, 0, base_state(pedal=ped, rpm=rpm, gear=g2),
                                 model_0BCEA4(img, 0, o2), 'grid')
                        assert o2['sel'] == o['sel']
            print(f'     {ped:5.1f} ' + ' '.join(f'{v:7.1f}' for v in row[:8]) + '  | '
                  + ' '.join(f'{v:7.1f}' for v in row[8:]))


def main():
    check_leaves()
    check_axes()
    check_0BCEA4()
    simple_grid(0x0BD514, 'limit of candidate B', model_0BD514, st_0BD514)
    simple_grid(0x0BCD46, 'rate limiter', model_0BCD46, st_0BCD46)
    simple_grid(0x0BCBBA, 'cap producer', model_0BCBBA, st_0BCBBA)
    simple_grid(0x0BCB2A, 'floor and cap', model_0BCB2A, st_0BCB2A)
    simple_grid(0x0BCAA0, 'table cap', model_0BCAA0, st_0BCAA0)
    check_04F6E8()
    simple_grid(0x0BC728, 'rise ramp', model_0BC728, st_0BC728)
    check_ramp_bound()
    simple_grid(0x0BC87C, 'fall decay', model_0BC87C, st_0BC87C, args=(1, 2, 3, 4, 0x101))
    check_04F9D8()
    check_gates()
    simple_grid(0x0BC608, 'switchable cap', model_0BC608, st_0BC608)
    simple_grid(0x0BC57C, 'engine-speed cap', model_0BC57C, st_0BC57C)
    simple_grid(0x0BC468, 'throttle target', model_0BC468, st_0BC468)
    check_callers()
    check_mode_bytes()
    check_init_path()
    check_chain()
    check_consumers()
    show_calibration()
    check_audit()
    check_coverage()
    print('cases per function: ' + ', '.join(f'0x{a:06X}: {n}' for a, n in sorted(STATS.items())))
    print('ALL CHECKS PASSED')


if __name__ == '__main__':
    main()
