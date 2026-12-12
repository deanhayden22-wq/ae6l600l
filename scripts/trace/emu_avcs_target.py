#!/usr/bin/env python3
"""Emulation check for the intake-cam (AVCS) target chain and the path from the target to the solenoid
duty register.  Entries 0x06291E (runner) and 0x062C42 (target), with the functions the trace
disassembly/analysis/avcs_target_trace.txt decodes around them.

    python3 scripts/trace/emu_avcs_target.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449

Every check runs ROM code in scripts/sh2e_emu.py (real callees, from ROM) against a Python model written
from the bytes, and asserts the stated contract.  Images, all IN MEMORY (nothing on disk is written):
    REAL  the reference bin        STOCK  rom/ae5l600l.bin        E19  rom/AE5L600L 20g rev 20.19e.bin
    UNIQ  REAL with every table of the target function holding data unique to that table and cell and every
          scalar it reads a value unique to its address, thresholds moved so the branches the shipped
          calibration never takes are executed.  The models read every constant from the image they are
          given, so naming the wrong record or address fails on UNIQ even where REAL holds equal values.

check_target    0x062C42 (+ its tail 0x062BB8): all outputs bit for bit, the exact set of RAM bytes written,
                no read of a cell the case did not provide; load x rpm grid including the axis edges.
check_runner    0x06291E: the two "zero everything" gates, the two fixed-target modes, the map mode.
check_gates     0x06297E, 0x062A46, 0x062A8E (bytes [9258], [9259], [925A]).
check_enable    0x061522 (+ 0x0616F0, 0x061652): bytes [9124]..[9127] and the hysteresis bytes.
check_position  0x061850 (+ 0x0618A8, 0x061968, 0x0619E0, 0x061A90): the 15 per-bank cells.
check_feedback  0x0623FE (+ 0x06273A and the six lookup stubs): the gate chain and both banks' terms.
check_kick      0x0632A8 / 0x063312 and 0x063150 / 0x0631FC.
check_hold      0x062F08: the learned hold duty.
check_duty      0x061FEA (to its tail call) and the 0x0622A0 / 0x062310 pulse sequence.
check_current   0x063550, 0x0634F2, 0x0633F8.
check_output    0x062116 -> 0x00BE74 -> 0x00C51C: the store to the peripheral words 0xFFFFF510 / 0xFFFFF512.
check_getters   the four SSM-table getters of [9164] [9168] [91C4] [91C8].
check_maps      the two definition-named maps in the three bins, at physical operating points.
check_pass      one whole pass, target -> error -> term -> duty -> register word, on REAL.
check_baselearn the base-angle learning sequence 0x061DA0 / 0x061C20 / 0x061E70 / 0x061F02 (scenario, REAL).

Added by the settling decode (2026-11-29, see REVIEW HISTORY in the trace):
check_special_real   0x062C42 on the UNMODIFIED images: the special arm executes at rpm 8050 / 8000 with the
                     hysteresis byte [927C] already 1, and at 8200 from 0; every other condition at its edge.
check_event_arg      0x04AF50 compares a 32-bit LONG: 0x00010000 / 0x00010001 are not dispatched.
check_kick_sign      the sign-change pass of 0x0632A8 leaves [92BC] stale; 0x063150 then kicks against the error.
check_hold_sticky    byte [9294] is not rewritten on a steady pass without a learning step.
check_latch_6455     0x0207D4 / 0x0207FA: the one-way latch byte [6455], the zero offsets and f32 [643C] / [6448].
check_start_6368     0x01F97C / 0x01FA16: f32 [6368] is a copy of [6364] made only while byte [726C] == 1.
check_override       0x00BEB4 / 0x00C3DA / 0x00BF04: the driver's pulse-train override behind byte [43F8 + ch].
check_getter_table   the 848-entry getter table at 0x06423C: no entry reads a target cell.

Added by the independent audit (2026-11-29, AUDIT in REVIEW HISTORY of the trace):
check_audit_core     0x06291E -> 0x062C42 / 0x062B10 -> 0x062BB8 on the unmodified images against a SECOND model
                     (Python doubles, own bilinear interpolation, tolerance 2e-4) on random continuous inputs.
check_ext_weight     0x03FFD6: f32 [7F3C], the weight of the base-timing Reference cap, from the cam cells.
check_ext_snapshot   0x0243B6: bytes [6889] .. [688C] = trunc(position / lagged target + 40.5).
check_ext_dead_gates 0x04FB0A and 0x02F2D8: two position tests that cannot pass as calibrated.
check_period_word    0x00C33E: word [4434 + 2 ch] = ROM word [0C00D2] = the period also written to 0xFFFFF508 + 2 ch;
                     0x00C374: the driver's own conversion of the ADC words [4048] .. [404E].
check_ext_readers    STATIC: the 20 functions outside the block that load a cam-block literal only load through it.

ROUNDING: the models use exact arithmetic rounded TOWARD ZERO with fused fmac, as the emulator does; only
bit equality of model and emulator depends on that.  No stated fact depends on the last bit of a float.
Names are neutral: nothing here establishes what a RAM cell physically is beyond what the trace states.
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
import desc_types as DT       # noqa: E402

REAL = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
E19 = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
assert hashlib.md5(REAL).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'

f2b, b2f = E.f2b, E.b2f
U32 = lambda img, a: struct.unpack_from('>I', img, a)[0]          # noqa: E731
U16 = lambda img, a: struct.unpack_from('>H', img, a)[0]          # noqa: E731
ONE, ZERO = 0x3F800000, 0x00000000
NAN = 0x7FC00000
RNG = random.Random(20261129)
COUNT = {}


def tick(name, n=1):
    COUNT[name] = COUNT.get(name, 0) + n


# ------------------------------------------------------------------ exact round-toward-zero arithmetic
def _rz_store(exact, fallback):
    if not math.isfinite(fallback) or fallback == 0.0:
        q = exact() if math.isfinite(fallback) else None
        if q is None or q == 0:
            return f2b(fallback)
        return E.rz_bits(q)
    q = exact()
    return E.rz_bits(q) if q != 0 else f2b(fallback)


def rz(op, xb, yb):
    x, y = b2f(xb), b2f(yb)
    if op == '/':
        if y == 0.0:
            return f2b(math.nan if (x == 0 or x != x) else math.copysign(math.inf, x) * math.copysign(1, y))
        if not (math.isfinite(x) and math.isfinite(y)):
            return f2b(x / y)
        return _rz_store(lambda: Fraction(x) / Fraction(y), x / y)
    f = {'+': lambda a, b: a + b, '-': lambda a, b: a - b, '*': lambda a, b: a * b}[op]
    if not (math.isfinite(x) and math.isfinite(y)):
        return f2b(f(x, y))
    return _rz_store(lambda: f(Fraction(x), Fraction(y)), f(x, y))


def fmac(f0b, fmb, fnb):
    """fmac fr0,frm,frn: frn = fr0 * frm + frn, one rounding toward zero."""
    a, m, n = b2f(f0b), b2f(fmb), b2f(fnb)
    if not (math.isfinite(a) and math.isfinite(m) and math.isfinite(n)):
        return f2b(a * m + n)
    return _rz_store(lambda: Fraction(a) * Fraction(m) + Fraction(n), a * m + n)


def gt(ab, bb):
    """True when a > b (false when either is NaN).  fcmp/gt FRm,FRn sets T = gt(FRn, FRm)."""
    return b2f(ab) > b2f(bb)


def lag(Ab, Bb, kb, eb):
    """0x0BEA40 (helpers_wrap trace): A when B is non-finite; A when eps > |A - r|; else r = A + (1-k)(B-A)."""
    if (Bb & 0x7F800000) == 0x7F800000:
        return Ab
    r = fmac(rz('-', ONE, kb), rz('-', Bb, Ab), Ab)
    e = rz('-', Ab, r) & 0x7FFFFFFF
    return Ab if gt(eb, e) else r


def clamp(xb, lob, hib):
    """0x0BE56C: lo when not (x > lo); x when hi > x; else hi."""
    if not gt(xb, lob):
        return lob
    return xb if gt(hib, xb) else hib


def fmax(ab, bb):
    """0x0BE960(fr4 = a, fr5 = b)."""
    return ab if gt(ab, bb) else bb


def fmin(ab, bb):
    """0x0BE970(fr4 = a, fr5 = b)."""
    return ab if gt(bb, ab) else bb


def fabsdiff(ab, bb):
    """0x0BEAB0: |fr4 - fr5|."""
    return rz('-', ab, bb) & 0x7FFFFFFF


def outside(xb, cb, hb):
    """0x0BE608: 1 when x < c - h or x > c + h."""
    return 1 if (gt(rz('-', cb, hb), xb) or gt(xb, rz('+', cb, hb))) else 0


def sat8(v):
    return min(v + 1, 0xFF)


def sat16(v):
    return min(v + 1, 0xFFFF)


# ------------------------------------------------------------------ emulator plumbing
class Emu(E.Emu):
    """sh2e_emu with stores to the on-chip peripheral area recorded instead of refused."""
    def __init__(self, img):
        super().__init__(img)
        self.periph = []

    def write(self, a, n, v):
        a &= 0xFFFFFFFF
        if a >= 0xFFFFE000:
            self.periph.append((a, n, v & ((1 << (8 * n)) - 1)))
            return
        super().write(a, n, v)


def new_emu(img):
    e = Emu(img)
    e.stub(0x00317C, r0=0)          # critical-section enter (rtos_core trace): old mask in r0
    e.stub(0x003190)                # leave
    e.stub(0x0BE81C)                # same pair, mask saved through r4
    e.stub(0x0BE82C)
    return e


def poke(e, cells):
    for a, (k, v) in cells.items():
        if k == 'f':
            e.ram_u32(a, v)
        elif k == 'w':
            e.ram_u16(a, v)
        else:
            e.ram_u8(a, v)


def run(img, entry, cells, regs=None, stop_at=()):
    e = new_emu(img)
    poke(e, cells)
    e.uninit_reads.clear()
    r = e.call(entry, regs=regs or {}, stop_at=stop_at)
    return e, r


def written(e):
    return set(e.writes)


def expect(e, out, tag):
    """out: {addr: (kind, value)}.  Every modelled cell must match and nothing else may be written."""
    ws = set()
    for a, (k, v) in out.items():
        n = {'f': 4, 'w': 2, 'b': 1}[k]
        got = e.read(a, n)
        assert got == v, f'{tag}: [{a:08X}] emu {got:#x} model {v:#x}'
        ws.update(range(a, a + n))
    extra = written(e) - ws
    assert not extra, f'{tag}: unmodelled writes {sorted(hex(x) for x in extra)[:8]}'
    return ws


class Luts:
    """The ROM lookups as oracles (their contracts are verified: helpers_interp / helpers_wrap traces)."""
    def __init__(self, img):
        self.e = E.Emu(img)
        self.c = {}

    def _c(self, fn, d, xb, yb=None):
        k = (fn, d, xb, yb)
        if k not in self.c:
            self.e.steps = 0
            self.e.FR[4] = xb
            if yb is not None:
                self.e.FR[5] = yb
            assert self.e.call(fn, regs={4: d}) == 'return'
            self.c[k] = (self.e.FR[0], self.e.R[0])
        return self.c[k]

    def l1(self, d, xb):
        return self._c(0x0BE830, d, xb)[0]

    def l2(self, d, xb, yb):
        return self._c(0x0BE8E4, d, xb, yb)[0]

    def u16(self, d, xb):
        return self._c(0x0BE8AC, d, xb)[1] & 0xFFFF


_LUTS = {}


def luts(img):
    if id(img) not in _LUTS:
        _LUTS[id(img)] = Luts(img)
    return _LUTS[id(img)]


# ------------------------------------------------------------------ addresses (every one resolved from a pool)
A_T0, A_IAT, A_V, A_ECT, A_LOAD, A_N = 0xFFFF8E38, 0xFFFF6364, 0xFFFF65FC, 0xFFFF6350, 0xFFFF63F8, 0xFFFF6624
A_B, A_C, A_PED, A_G, A_TC = 0xFFFF90A8, 0xFFFF67EC, 0xFFFF85D7, 0xFFFF65C0, 0xFFFF912C
A_CODE1, A_CODE2, A_CRANK, A_MODE, A_DIAG = 0xFFFF9705, 0xFFFF9706, 0xFFFF726C, 0xFFFF65C5, 0xFFFF61F4
A_6354, A_62DC, A_682C, A_64D8 = 0xFFFF6354, 0xFFFF62DC, 0xFFFF682C, 0xFFFF64D8
REC_C, REC_NC, REC_ADD, REC_W, REC_M = 0x0AF8D8, 0x0AF8F4, 0x0AF910, 0x0AF750, 0x0AF764
TGT_SCALARS_F = [0x0D9EC8, 0x0D9ECC, 0x0D9ED0, 0x0D9ED4, 0x0D9ED8, 0x0D9EDC, 0x0D9EE0, 0x0D9EE4, 0x0D9EE8,
                 0x0D9EEC, 0x0D9EF0, 0x0D9EF4, 0x0D9EF8, 0x0D9EFC, 0x0D9F00, 0x0D9F04, 0x0D9F08]
EPS_TGT = 0x062E4C


def make_uniq():
    img = bytearray(REAL)
    for k, d in enumerate((REC_C, REC_NC, REC_ADD)):
        ny, nx, dp = img[d + 1], img[d + 3], U32(img, d + 12)
        assert img[d + 16] == 0x08
        for i in range(ny * nx):
            struct.pack_into('>H', img, dp + 2 * i, (977 * (k + 1) + 131 * i) % 6000 + 9000 * (k == 2))
    for k, d in enumerate((REC_W, REC_M)):
        n, dp = U16(img, d), U32(img, d + 8)
        assert img[d + 2] == 0x04
        for i in range(n):
            img[dp + i] = (37 + 61 * k + 7 * i) % 200 + 20
    vals = {0x0D9EC8: 7.25, 0x0D9ECC: 9.5, 0x0D9ED0: 0.875, 0x0D9ED4: 0.5, 0x0D9ED8: 1.125, 0x0D9EDC: -0.25,
            0x0D9EE0: 0.75, 0x0D9EE4: 0.625, 0x0D9EE8: 0.4375, 0x0D9EEC: 20.0, 0x0D9EF0: 4.0,
            0x0D9EF4: 3000.0, 0x0D9EF8: 3200.0, 0x0D9EFC: 30.0, 0x0D9F00: 3.75, 0x0D9F04: 6.5, 0x0D9F08: 1.5}
    for a, v in vals.items():
        struct.pack_into('>f', img, a, v)
    struct.pack_into('>H', img, 0x0D9E66, 300)
    return bytes(img)


UNIQ = make_uniq()
IMAGES = {'REAL': REAL, 'STOCK': STOCK, 'E19': E19, 'UNIQ': UNIQ}


# ================================================================== 0x062C42 + 0x062BB8
T_CELLS = dict(c925C=0xFFFF925C, c9260=0xFFFF9260, c9264=0xFFFF9264, c9268=0xFFFF9268, c926C=0xFFFF926C,
               c9270=0xFFFF9270, c9240=0xFFFF9240, c9244=0xFFFF9244, c9248=0xFFFF9248, c924C=0xFFFF924C,
               c9250=0xFFFF9250, c9254=0xFFFF9254, c9230=0xFFFF9230, c9234=0xFFFF9234, c9238=0xFFFF9238,
               c923C=0xFFFF923C)
A_927C, A_9258, A_9259, A_925A = 0xFFFF927C, 0xFFFF9258, 0xFFFF9259, 0xFFFF925A


def model_lagstage(img, s, out):
    """0x062BB8.  s: prior state bits of [9230] [9234] [9238] [923C]; out already holds [9244] [9248]."""
    cf = lambda a: U32(img, a)                                   # noqa: E731
    eps = cf(EPS_TGT)
    out[0xFFFF9250] = ('f', fmac(out[0xFFFF9244][1], cf(0x0D9ED0), cf(0x0D9ED4)))
    out[0xFFFF9254] = ('f', fmac(out[0xFFFF9248][1], cf(0x0D9ED8), cf(0x0D9EDC)))
    out[0xFFFF9230] = ('f', lag(out[0xFFFF9250][1], s[0xFFFF9230], cf(0x0D9EE0), eps))
    out[0xFFFF9234] = ('f', lag(out[0xFFFF9254][1], s[0xFFFF9234], cf(0x0D9EE4), eps))
    out[0xFFFF9238] = ('f', lag(out[0xFFFF9230][1], s[0xFFFF9238], cf(0x0D9EE8), eps))
    out[0xFFFF923C] = ('f', lag(out[0xFFFF9234][1], s[0xFFFF923C], cf(0x0D9EE8), eps))


def model_target(img, c):
    """c: inputs.  Returns (out, path)."""
    L = luts(img)
    cf = lambda a: U32(img, a)                                   # noqa: E731
    out = {}
    N, V = c['N'], c['V']
    out[0xFFFF925C] = ('f', fmin(c['T0'], c['IAT']))               # 062CB8..062CC4
    r12 = 1 if c['b925A'] == 1 else 0                              # 062CC6..062CCE
    out[0xFFFF9260] = ('f', L.l1(REC_M, c['TC']))                  # 062CD0..062CDA
    flag = c['b927C']
    if not gt(cf(0x0D9EF8), N):                                    # 062CDC..062CF4
        flag = 1
        out[A_927C] = ('b', 1)
    elif gt(cf(0x0D9EF4), N):
        flag = 0
        out[A_927C] = ('b', 0)
    ped = c['PED'] & 0xFF
    code1 = 2 if c['CODE1'] else 0                                 # 0x0297B0 / 0x0297C0
    code2 = 2 if c['CODE2'] else 0
    special = (ped == 1 and (c['G'] & 0xFF) == 1 and not gt(cf(0x0D9EEC), out[0xFFFF925C][1])
               and gt(cf(0x0D9EF0), V) and flag == 1 and c['C'] >= U16(img, 0x0D9E66) and r12 == 1
               and code1 == 0 and code2 == 0)
    if special:                                                    # 062D46..062D60
        v = cf(0x0D9F00)
        for a in (0xFFFF9248, 0xFFFF9244, 0xFFFF924C, 0xFFFF9240):
            out[a] = ('f', v)
        path = 'special'
    else:
        if ped == 1 and gt(cf(0x0D9EFC), V):                       # 062D62..062D70
            raw, path = ZERO, 'released'
        elif c['b9258'] == 1:                                      # 062D72..062D80
            raw, path = cf(0x0D9F04), 'f9258'
        elif c['b9259'] == 1:                                      # 062D82..062D86
            raw, path = ZERO, 'f9259'
        else:                                                      # 062D88..062DF0
            cr = L.l2(REC_C, c['LOAD'], N)
            nc = L.l2(REC_NC, c['LOAD'], N)
            ad = L.l2(REC_ADD, c['LOAD'], N)
            w = L.l1(REC_W, c['ECT'])
            out[0xFFFF9264], out[0xFFFF9268] = ('f', cr), ('f', nc)
            out[0xFFFF926C], out[0xFFFF9270] = ('f', ad), ('f', w)
            t = rz('*', c['B'], nc)
            t = fmac(rz('-', ONE, c['B']), cr, t)
            t = fmac(ad, w, t)
            raw, path = fmax(t, ZERO), 'map'
        out[0xFFFF9240] = ('f', raw)
        fin = fmac(raw, out[0xFFFF9260][1], cf(0x0D9F08))          # 062DF8..062E16
        for a in (0xFFFF924C, 0xFFFF9244, 0xFFFF9248):
            out[a] = ('f', fin)
    model_lagstage(img, c['state'], out)
    return out, path


def target_cells(c):
    cells = {A_T0: ('f', c['T0']), A_IAT: ('f', c['IAT']), A_V: ('f', c['V']), A_ECT: ('f', c['ECT']),
             A_6354: ('f', f2b(55.0)), A_LOAD: ('f', c['LOAD']), A_N: ('f', c['N']), A_B: ('f', c['B']),
             A_C: ('w', c['C']), A_PED: ('b', c['PED']), A_G: ('b', c['G']), A_TC: ('f', c['TC']),
             A_62DC: ('f', f2b(3.0)), A_682C: ('f', f2b(4.0)), A_CODE1: ('b', c['CODE1']),
             A_CODE2: ('b', c['CODE2']), A_925A: ('b', c['b925A']), A_927C: ('b', c['b927C']),
             A_9258: ('b', c['b9258']), A_9259: ('b', c['b9259'])}
    for a, v in c['state'].items():
        cells[a] = ('f', v)
    return cells


def default_case(**kw):
    c = dict(T0=f2b(20.0), IAT=f2b(25.0), V=f2b(40.0), ECT=f2b(85.0), LOAD=f2b(1.0), N=f2b(2500.0),
             B=f2b(0.0), C=5000, PED=0, G=0, TC=f2b(85.0), CODE1=0, CODE2=0, b925A=0, b927C=0, b9258=0,
             b9259=0, state={0xFFFF9230: ZERO, 0xFFFF9234: ZERO, 0xFFFF9238: ZERO, 0xFFFF923C: ZERO})
    c.update(kw)
    return c


def run_target(img, c):
    e, r = run(img, 0x062C42, target_cells(c))
    assert r == 'return'
    assert not e.uninit_reads, f'reads outside the case: {sorted(hex(x) for x in e.uninit_reads)}'
    return e


def interp2(img, rec, load, rpm):
    """Independent bilinear lookup from desc_types (physical values), clamped at the axis ends."""
    t = DT.read_table(img, rec)
    ay, ax, v = t['axes']['y'], t['axes']['x'], t['values']        # y = +4 axis, x = +8 axis; values[x][y]

    def pos(ax_, x):
        if x <= ax_[0]:
            return 0, 0.0
        if x >= ax_[-1]:
            return len(ax_) - 2, 1.0
        i = max(k for k in range(len(ax_) - 1) if ax_[k] <= x)
        return i, (x - ax_[i]) / (ax_[i + 1] - ax_[i])
    iy, fy = pos(ay, load)
    ix, fx = pos(ax, rpm)
    a = v[ix][iy] + (v[ix][iy + 1] - v[ix][iy]) * fy
    b = v[ix + 1][iy] + (v[ix + 1][iy + 1] - v[ix + 1][iy]) * fy
    return a + (b - a) * fx


LOADS = [0.0, 0.2, 0.25, 0.3, 0.45, 0.9, 1.0, 1.15, 1.3, 2.0, 2.6, 3.5, 4.0, 5.0]
RPMS = [0.0, 500.0, 800.0, 1000.0, 1050.0, 1600.0, 2500.0, 2900.0, 3800.0, 5500.0, 6800.0, 7000.0, 8100.0,
        8300.0]


def check_target():
    paths = {}
    for name, img in IMAGES.items():
        # (a) the grid, pedal applied and released, three blend weights
        for ld in LOADS:
            for n in RPMS:
                for b in (0.0, 0.3, 1.0):
                    for ped in (0, 1):
                        c = default_case(LOAD=f2b(ld), N=f2b(n), B=f2b(b), PED=ped)
                        e = run_target(img, c)
                        out, path = model_target(img, c)
                        expect(e, out, f'target {name} load {ld} rpm {n} b {b} ped {ped}')
                        paths[path] = paths.get(path, 0) + 1
                        tick('target')
                        if name != 'UNIQ' and ped == 0 and n < 8000.0:
                            want = (1 - b) * interp2(img, REC_C, ld, n) + b * interp2(img, REC_NC, ld, n)
                            got = b2f(out[0xFFFF9244][1])
                            assert abs(got - want) < 2e-3, (name, ld, n, b, got, want)
                            assert out[0xFFFF9248][1] == out[0xFFFF9244][1] == out[0xFFFF924C][1]
                        if name != 'UNIQ' and ped == 1:
                            assert out[0xFFFF9244][1] == ZERO and out[0xFFFF9248][1] == ZERO
        # (b) random flag / state cases
        for _ in range(700):
            c = default_case(
                T0=f2b(RNG.choice([-20.0, 10.0, 19.9, 20.0, 60.0, 118.0, 119.0, 130.0])),
                IAT=f2b(RNG.choice([-10.0, 19.0, 20.0, 25.0, 119.0, 125.0])),
                V=f2b(RNG.choice([0.0, 3.9, 4.0, 29.0, 30.0, 120.0, 299.0, 300.0, 310.0])),
                ECT=f2b(RNG.choice([-40.0, -5.0, 37.0, 85.0, 110.0, 130.0])),
                TC=f2b(RNG.choice([-40.0, 12.0, 85.0, 111.0])),
                LOAD=f2b(RNG.uniform(0.0, 4.5)), N=f2b(RNG.choice([700.0, 2999.0, 3000.0, 3100.0, 3200.0,
                                                                   3300.0, 7999.0, 8000.0, 8100.0, 8200.0])),
                B=f2b(RNG.choice([0.0, 0.004, 0.5, 0.996, 1.0])), C=RNG.choice([0, 299, 300, 1249, 1250, 9999]),
                PED=RNG.choice([0, 1, 1, 2, 0x80]), G=RNG.choice([0, 1, 1, 2]), CODE1=RNG.choice([0, 0, 0, 1]),
                CODE2=RNG.choice([0, 0, 0, 0x40]), b925A=RNG.choice([0, 1, 1, 2]), b927C=RNG.choice([0, 1]),
                b9258=RNG.choice([0, 0, 1, 2]), b9259=RNG.choice([0, 0, 1, 2]),
                state={0xFFFF9230: f2b(RNG.uniform(0, 40)), 0xFFFF9234: f2b(RNG.uniform(0, 40)),
                       0xFFFF9238: f2b(RNG.uniform(0, 40)), 0xFFFF923C: RNG.choice([f2b(12.5), NAN])})
            e = run_target(img, c)
            out, path = model_target(img, c)
            expect(e, out, f'target {name} random')
            paths[(name, path)] = paths.get((name, path), 0) + 1
            tick('target')
    for p in ('special', 'released', 'f9258', 'f9259', 'map'):
        assert paths.get(('UNIQ', p), 0) > 0, f'path {p} never ran on UNIQ'
    # The special arm did not occur among these random REAL cases, but that is a chance outcome of the draw
    # (expected count about 0.05 in 700), NOT a property of the calibration: check_special_real runs it on
    # the unmodified images.
    print('   random cases that took the special arm: REAL', paths.get(('REAL', 'special'), 0),
          'STOCK', paths.get(('STOCK', 'special'), 0), 'E19', paths.get(('E19', 'special'), 0))
    # (c) REAL: Cruise and Non-Cruise hold the same bytes in 20.19c and 20.19e, so the weight has no effect
    for img in (REAL, E19):
        tc, tn = DT.read_table(img, REC_C), DT.read_table(img, REC_NC)
        assert tc['values'] == tn['values'] and tc['axes'] == tn['axes']
    ts, tn = DT.read_table(STOCK, REC_C), DT.read_table(STOCK, REC_NC)
    assert ts['values'] != tn['values']
    print(f'check_target: {COUNT["target"]} cases, 4 images; paths on UNIQ:',
          {p: paths[("UNIQ", p)] for p in ('special', 'released', 'f9258', 'f9259', 'map')})
    print('   load x rpm -> target [9244] deg (20.19c, pedal applied, b = 0):')
    print('      load\\rpm ' + ''.join(f'{int(n):>7d}' for n in RPMS[:12]))
    for ld in LOADS:
        row = []
        for n in RPMS[:12]:
            c = default_case(LOAD=f2b(ld), N=f2b(n))
            row.append(b2f(model_target(REAL, c)[0][0xFFFF9244][1]))
        print(f'      {ld:8.2f} ' + ''.join(f'{v:7.2f}' for v in row))


# ================================================================== 0x06291E
def check_runner():
    zero_cells = [0xFFFF9230, 0xFFFF9234, 0xFFFF9238, 0xFFFF923C, 0xFFFF9240, 0xFFFF9244, 0xFFFF9248]
    for name, img in IMAGES.items():
        for crank, en in ((1, 1), (0, 0), (2, 0), (1, 0), (0, 2), (0, 0x80)):
            c = default_case()
            cells = target_cells(c)
            cells[A_CRANK] = ('b', crank)
            cells[0xFFFF9126] = ('b', en)
            for a in zero_cells:
                cells[a] = ('f', f2b(11.0))
            e, r = run(img, 0x06291E, cells)
            if crank == 1 or en == 0:
                expect(e, {a: ('f', ZERO) for a in zero_cells}, f'runner zero {name}')
            else:
                out, _ = model_target(img, dict(c, state={a: f2b(11.0) for a in c['state']}))
                expect(e, out, f'runner map {name}')
            tick('runner')
    # fixed-target modes, byte [0D9E5E] = 1 / 2 (0 as shipped in all three bins)
    for img0 in (REAL, UNIQ):
        for mode in (1, 2):
            img = bytearray(img0)
            img[0x0D9E5E] = mode
            img = bytes(img)
            c = default_case()
            cells = target_cells(c)
            cells[A_CRANK] = ('b', 0)
            cells[0xFFFF9126] = ('b', 1)
            e, r = run(img, 0x06291E, cells)
            a, b_ = U32(img, 0x0D9EC8), U32(img, 0x0D9ECC if mode == 1 else 0x0D9EC8)
            out = {0xFFFF9244: ('f', a), 0xFFFF9248: ('f', b_)}
            model_lagstage(img, {0xFFFF9230: a, 0xFFFF9234: b_, 0xFFFF9238: ZERO, 0xFFFF923C: ZERO}, out)
            expect(e, out, f'runner mode {mode}')
            tick('runner')
    for img in (REAL, STOCK, E19):
        assert img[0x0D9E5E] == 0
    print(f'check_runner: {COUNT["runner"]} cases')


# ================================================================== 0x06297E / 0x062A46 / 0x062A8E
def model_9258(img, c):
    cf = lambda a: U32(img, a)                                   # noqa: E731
    out = {}
    win = gt(cf(0x0D9F10), c['V']) and not gt(cf(0x0D9F14), c['A']) and not gt(cf(0x0D9F18), c['N'])
    cnt = sat8(c['cnt']) if win else 0
    out[0xFFFF927B] = ('b', cnt)
    mode = 1 if c['MODE'] == 1 else 0
    d = 1 if c['DIAG'] & 0x80 else 0
    if mode == 0 or (c['G'] & 0xFF) == 1 or (c['PED'] & 0xFF) == 1 or not gt(cf(0x0D9F0C), c['V']) or d == 1:
        out[A_9258] = ('b', 0)
    elif win and cnt >= img[0x0D9E5F]:
        out[A_9258] = ('b', 1)
    return out


def model_9259(img, c):
    d = 1 if c['DIAG'] & 0x80 else 0
    mode = 1 if c['MODE'] == 1 else 0
    if d != 0 or gt(c['V'], U32(img, 0x0D9F1C)):
        v = 0
    elif mode == 1 or (c['G'] & 0xFF) == 1:
        v = 1
    else:
        v = 0
    return {A_9259: ('b', v)}


def model_925A(img, c):
    L = luts(img)
    out = {0xFFFF9278: ('w', L.u16(0x0AF7C0, c['T0'])), 0xFFFF9274: ('f', L.l1(0x0AF7CC, c['T0']))}
    if c['prev'] == 0 and (c['S'] & 0xFF) == 1 and not gt(U32(img, 0x0D9F20), rz('-', c['T3654'], c['T0'])):
        out[A_925A] = ('b', 1)
    elif c['C'] >= out[0xFFFF9278][1]:
        out[A_925A] = ('b', 0)
    elif not gt(out[0xFFFF9274][1], c['T364C']):
        out[A_925A] = ('b', 0)
    out[0xFFFF927A] = ('b', c['S'] & 0xFF)
    return out


def check_gates():
    alt = bytearray(REAL)                       # thresholds moved so every arm runs
    for a, v in ((0x0D9F0C, 50.0), (0x0D9F10, 30.0), (0x0D9F14, 10.0), (0x0D9F18, 1500.0), (0x0D9F1C, 20.0),
                 (0x0D9F20, 15.0)):
        struct.pack_into('>f', alt, a, v)
    alt[0x0D9E5F] = 3
    for d, base in ((0x0AF7C0, 100), (0x0AF7CC, 20)):
        dp = U32(alt, d + 8)
        for i in range(16):
            struct.pack_into('>H', alt, dp + 2 * i, base + 3 * i)
    alt = bytes(alt)
    seen = set()
    for name, img in (('REAL', REAL), ('STOCK', STOCK), ('ALT', alt)):
        for _ in range(1500):
            c = dict(V=f2b(RNG.choice([0.0, 0.5, 19.0, 20.0, 29.0, 30.0, 49.0, 50.0, 120.0])),
                     A=f2b(RNG.choice([0.0, 9.0, 10.0, 60.0, 100.0])),
                     N=f2b(RNG.choice([700.0, 1499.0, 1500.0, 4000.0, 9999.0, 10000.0])),
                     MODE=RNG.choice([0, 1, 1, 1, 2]), G=RNG.choice([0, 0, 1, 2]), PED=RNG.choice([0, 0, 1]),
                     DIAG=RNG.choice([0, 0, 0x80, 0x7F]), cnt=RNG.choice([0, 1, 2, 3, 254, 255]),
                     prev58=RNG.choice([0, 1]))
            cells = {A_V: ('f', c['V']), A_64D8: ('f', c['A']), A_N: ('f', c['N']), A_MODE: ('b', c['MODE']),
                     A_G: ('b', c['G']), A_PED: ('b', c['PED']), A_DIAG: ('b', c['DIAG']),
                     0xFFFF927B: ('b', c['cnt']), A_9258: ('b', c['prev58'])}
            e, r = run(img, 0x06297E, cells)
            out = model_9258(img, c)
            expect(e, out, f'gate 9258 {name}')
            f58 = e.read_u8(A_9258)
            e2, r = run(img, 0x062A46, cells)
            out = model_9259(img, c)
            expect(e2, out, f'gate 9259 {name}')
            seen.add((name, f58, out[A_9259][1]))
            if name != 'ALT':                   # shipped: both bytes are 0 whenever speed >= 0
                assert e.read_u8(A_9258) == 0 or c['prev58'] == 1 and A_9258 not in written(e)
                assert A_9258 in written(e) and e.read_u8(A_9258) == 0, 'shipped: [9258] is stored 0 every call'
                assert out[A_9259][1] == 0
            tick('gates')
        for _ in range(600):
            c = dict(T0=f2b(RNG.choice([-45.0, -10.0, 15.0, 37.0, 80.0, 115.0])),
                     T364C=f2b(RNG.choice([-10.0, 20.0, 30.0, 44.0, 70.0])),
                     T3654=f2b(RNG.choice([0.0, 30.0, 52.0, 55.0, 95.0, 120.0])),
                     C=RNG.choice([0, 99, 100, 120, 145, 146, 5000]), S=RNG.choice([0, 1, 1, 2]),
                     prev=RNG.choice([0, 0, 1]), prev5A=RNG.choice([0, 1]))
            cells = {A_T0: ('f', c['T0']), 0xFFFF364C: ('f', c['T364C']), 0xFFFF3654: ('f', c['T3654']),
                     A_C: ('w', c['C']), 0xFFFF65C2: ('b', c['S']), 0xFFFF927A: ('b', c['prev']),
                     A_925A: ('b', c['prev5A'])}
            e, r = run(img, 0x06291A, cells)                    # the 2-instruction entry of the 32-tick task
            out = model_925A(img, c)
            expect(e, out, f'gate 925A {name}')
            seen.add((name, '5A', out.get(A_925A, ('b', 9))[1]))
            tick('gates')
    for want in (('ALT', 1, 0), ('ALT', 0, 1), ('ALT', '5A', 1), ('ALT', '5A', 0), ('ALT', '5A', 9),
                 ('REAL', '5A', 1), ('REAL', '5A', 0)):
        assert want in seen, want
    assert ('REAL', '5A', 9) not in seen, 'shipped tables are 0: [925A] is rewritten on every call'
    print(f'check_gates: {COUNT["gates"]} cases; shipped [9258] = [9259] = 0 for every speed >= 0')


# ================================================================== 0x061522 (+ 0x0616F0, 0x061652)
HYS = dict(h34=0xFFFF9134, h35=0xFFFF9135, h36=0xFFFF9136, h37=0xFFFF9137, h38=0xFFFF9138, h39=0xFFFF9139)


def model_hyst(img, N, T, s):
    cf = lambda a: U32(img, a)                                   # noqa: E731
    o = {}
    if gt(cf(0x0D9FA0), N):
        o['h35'] = 1
    elif not gt(cf(0x0D9FA4), N):
        o['h35'] = 0
    if not gt(cf(0x0D9F9C), N):
        o['h34'] = 1
    elif gt(cf(0x0D9F98), N):
        o['h34'] = 0
    if gt(cf(0x0D9E88), N):
        o['h38'] = 1
    elif not gt(cf(0x0D9E8C), N):
        o['h38'] = 0
    if not gt(cf(0x0D9E94), N):
        o['h39'] = 1
    elif gt(cf(0x0D9E90), N):
        o['h39'] = 0
    if gt(cf(0x0D9E78), T):
        o['h36'] = 1
    elif not gt(cf(0x0D9E7C), T):
        o['h36'] = 0
    if not gt(cf(0x0D9E84), T):
        o['h37'] = 1
    elif gt(cf(0x0D9E80), T):
        o['h37'] = 0
    return o


def model_enable(img, c):
    cf = lambda a: U32(img, a)                                   # noqa: E731
    out = {A_TC: ('f', c['ECT'])}
    h = dict(c['hys'])
    for k, v in model_hyst(img, c['N'], c['ECT'], h).items():
        h[k] = v
        out[HYS[k]] = ('b', v)
    # 0x061652: the out-of-window counter and its latch [9128]
    f28 = c['f9128']
    eps = U32(img, 0x061788)
    if (c['b9294'] == 1 and outside(c['h0'], ZERO, eps) == 1 and outside(c['h1'], ZERO, eps) == 1
            and (gt(c['d0'], cf(0x0D9F90)) or gt(cf(0x0D9F94), c['d0']) or gt(c['d1'], cf(0x0D9F90))
                 or gt(cf(0x0D9F94), c['d1'])) and c['b91D6'] == 0):
        cnt = sat16(c['cnt'])
        out[0xFFFF9132] = ('w', cnt)
        if cnt >= U16(img, 0x0D9E6A):
            f28 = 1
            out[0xFFFF9128] = ('b', 1)
    else:
        out[0xFFFF9132] = ('w', 0)
    if (c['E'] & 0xFF) == 0:
        f = (0, 1, 0, 0)
    elif f28 == 1:
        f = (0, 0, 0, 1)
    elif ((c['PED'] & 0xFF) == 1 and h['h34'] == 1 and h['h35'] == 1 and c['C'] >= U16(img, 0x0D9E6C)
          and gt(c['ECT'], cf(0x0D9FA8)) and not gt(c['ECT'], cf(0x0D9FAC))
          and c['w9130'] >= U16(img, 0x0D9E6E) and gt(cf(0x0D9FB0), c['V'])):
        f = (1, 0, 0, 0)
    elif (h['h36'] == 1 or h['h37'] == 1 or h['h38'] == 1 or h['h39'] == 1
          or not c['C'] >= U16(img, 0x0D9E64)):
        f = (0, 1, 0, 0)
    else:
        f = (0, 0, 1, 0)
    for i, v in enumerate(f):
        out[0xFFFF9124 + i] = ('b', v)
    return out, f


def check_enable():
    seen = {}
    for name, img in (('REAL', REAL), ('STOCK', STOCK)):
        for _ in range(4000):
            c = dict(N=f2b(RNG.choice([0.0, 150.0, 199.0, 200.0, 250.0, 300.0, 450.0, 500.0, 550.0, 600.0,
                                       800.0, 1099.0, 1100.0, 1150.0, 1200.0, 3000.0, 8499.0, 8500.0, 8550.0,
                                       8600.0, 9000.0])),
                     ECT=f2b(RNG.choice([-20.0, -0.5, 0.0, 3.0, 5.0, 49.0, 50.0, 50.5, 80.0, 100.0, 100.5,
                                         109.0, 110.0, 112.0, 115.0, 120.0])),
                     V=f2b(RNG.choice([0.0, 1.9, 2.0, 60.0])), C=RNG.choice([0, 124, 125, 1249, 1250, 60000]),
                     PED=RNG.choice([0, 1, 1, 2]), E=RNG.choice([0, 1, 1, 1, 0x80]),
                     f9128=RNG.choice([0, 0, 0, 1]), w9130=RNG.choice([0, 9, 10, 500]),
                     hys={k: RNG.choice([0, 1]) for k in HYS}, b9294=RNG.choice([0, 1, 1]),
                     h0=f2b(RNG.choice([0.0, 0.001, 40.0])), h1=f2b(RNG.choice([0.0, 40.0, 33.0])),
                     d0=f2b(RNG.choice([9.36, 17.9, 18.0, 40.0, 56.0, 56.1])),
                     d1=f2b(RNG.choice([18.0, 40.0, 56.0, 70.0])), b91D6=RNG.choice([0, 0, 1]),
                     cnt=RNG.choice([0, 100, 436, 437, 438, 0xFFFF]))
            cells = {A_N: ('f', c['N']), A_ECT: ('f', c['ECT']), A_V: ('f', c['V']), A_C: ('w', c['C']),
                     A_PED: ('b', c['PED']), 0xFFFF6455: ('b', c['E']), 0xFFFF9128: ('b', c['f9128']),
                     0xFFFF9130: ('w', c['w9130']), 0xFFFF9294: ('b', c['b9294']),
                     0xFFFF9288: ('f', c['h0']), 0xFFFF928C: ('f', c['h1']), 0xFFFF91C4: ('f', c['d0']),
                     0xFFFF91C8: ('f', c['d1']), 0xFFFF91D6: ('b', c['b91D6']), 0xFFFF9132: ('w', c['cnt'])}
            for k, a in HYS.items():
                cells[a] = ('b', c['hys'][k])
            e, r = run(img, 0x061522, cells)
            out, f = model_enable(img, c)
            expect(e, out, f'enable {name}')
            seen[f] = seen.get(f, 0) + 1
            tick('enable')
    assert set(seen) == {(0, 1, 0, 0), (0, 0, 0, 1), (1, 0, 0, 0), (0, 0, 1, 0)}, seen
    print(f'check_enable: {COUNT["enable"]} cases; ([9124],[9125],[9126],[9127]) outcomes: {seen}')


# ================================================================== 0x061850 (cam position, per bank)
PTAB = 0x066234


def model_position(img, bank, c):
    L = luts(img)
    cf = lambda a: U32(img, a)                                   # noqa: E731
    P = [U32(img, PTAB + 60 * bank + 4 * i) for i in range(15)]
    s = c['cells']                                                # prior bits of the 15 cells, by index
    out = {}
    if c['CRANK'] == 1:                                           # 0x061A90: cells 1..14; cell 0 is left alone
        for i in range(1, 15):
            out[P[i]] = ('f', ZERO)
        return out
    eps = cf(0x061AFC)
    N = c['N']
    old12 = s[3]
    off = L.l1(0x0AF78C if bank == 0 else 0x0AF7A0, c['ECT'])
    out[P[0]] = ('f', off)
    out[P[14]] = ('f', c['aux'])
    p4 = clamp(rz('+', c['raw'], off), ZERO, cf(0x0D9FB8))
    out[P[1]] = ('f', p4)
    p8 = lag(p4, s[2], cf(0x0D9FBC), eps)
    out[P[2]] = ('f', p8)
    k2 = cf(0x0D9FC0) if gt(cf(0x0D9FB4), N) else cf(0x0D9FC4)
    out[P[3]] = ('f', lag(p8, s[3], k2, eps))
    out[P[4]] = ('f', clamp(rz('-', p8, old12), cf(0x0D9FC8), cf(0x0D9FCC)))
    base = c['base']
    pos = fmax(rz('-', p8, base), ZERO)
    out[P[5]] = ('f', pos)
    out[P[6]] = ('f', lag(pos, s[6], cf(0x0D9FD0), eps))
    n60 = rz('/', N, f2b(60.0))
    rate = rz('*', rz('-', pos, s[5]), n60)
    out[P[7]] = ('f', rate)
    out[P[8]] = ('f', rz('*', rz('+', rate, s[7]), f2b(0.5)))
    err = rz('-', c['tgt_lag'], pos)
    out[P[9]] = ('f', err)
    out[P[10]] = ('f', lag(err, s[10], cf(0x0D9FD4), eps))
    erate = rz('*', rz('-', err, s[9]), n60)
    out[P[11]] = ('f', erate)
    out[P[12]] = ('f', rz('*', rz('+', erate, s[11]), f2b(0.5)))
    out[P[13]] = ('f', rz('-', c['tgt_raw'], pos))
    return out


def check_position():
    want = {0: [0xFFFF913C + 8 * i for i in range(15)], 1: [0xFFFF9140 + 8 * i for i in range(15)]}
    for b in (0, 1):
        assert [U32(REAL, PTAB + 60 * b + 4 * i) for i in range(15)] == want[b]
    assert [U32(REAL, 0x0662AC + 4 * i) for i in range(6)] == [0xFFFF36D8, 0xFFFF36E0, 0xFFFF9230, 0xFFFF9234,
                                                               0xFFFF9244, 0xFFFF9248]
    for name, img in (('REAL', REAL), ('STOCK', STOCK)):
        for _ in range(1200):
            bank = RNG.choice([0, 1])
            c = dict(CRANK=RNG.choice([0, 0, 0, 0, 1]), N=f2b(RNG.choice([650.0, 2500.0, 7999.0, 8000.0])),
                     ECT=f2b(RNG.choice([-10.0, 40.0, 90.0])), raw=f2b(RNG.uniform(-5.0, 170.0)),
                     aux=f2b(RNG.uniform(0.0, 180.0)), base=f2b(RNG.choice([0.0, 28.5, 30.0, 50.0])),
                     tgt_lag=f2b(RNG.uniform(0.0, 40.0)), tgt_raw=f2b(RNG.uniform(0.0, 40.0)),
                     cells=[f2b(RNG.uniform(-20.0, 60.0)) for _ in range(15)])
            P = want[bank]
            cells = {A_CRANK: ('b', c['CRANK']), A_N: ('f', c['N']), A_ECT: ('f', c['ECT']),
                     0xFFFF44D4 + 4 * bank: ('f', c['raw']), 0xFFFF44C4 + 4 * bank: ('f', c['aux']),
                     0xFFFF36D8 + 8 * bank: ('f', c['base']), 0xFFFF9230 + 4 * bank: ('f', c['tgt_lag']),
                     0xFFFF9244 + 4 * bank: ('f', c['tgt_raw'])}
            for i in range(15):
                cells[P[i]] = ('f', c['cells'][i])
            e, r = run(img, 0x061850, cells, regs={4: bank})
            assert not e.uninit_reads
            expect(e, model_position(img, bank, c), f'position {name} bank {bank}')
            tick('position')
    # r4 outside {0, 1}: nothing is written
    e, r = run(REAL, 0x061850, {A_CRANK: ('b', 0)}, regs={4: 2})
    assert not written(e)
    # the handler 0x04AF50: an event argument LONG 0 / 1 selects the bank, 2 and others do nothing, [8EDC] != 0
    # blocks (the width of the compare is settled in check_event_arg)
    for ev, blk in ((0, 0), (1, 0), (2, 0), (3, 0), (0, 1)):
        e = new_emu(REAL)
        e.ram_u32(0xFFFF8000, ev)
        e.ram_u8(0xFFFF8EDC, blk)
        e.stub(0x061850, fn=lambda em: em.notes.add(('bank', em.R[4])))
        assert e.call(0x04AF50, regs={4: 0xFFFF8000}) == 'return'
        got = [n for n in e.notes if isinstance(n, tuple)]
        assert got == ([('bank', ev)] if (ev in (0, 1) and not blk) else []), (ev, blk, got)
        tick('position')
    print(f'check_position: {COUNT["position"]} cases; error [9184+4b] = lagged target [9230+4b] - position')


# ================================================================== 0x0623FE (feedback terms)
FB = dict(P0=0xFFFF91E8, D0=0xFFFF91F0, O0=0xFFFF91E0, P1=0xFFFF91EC, D1=0xFFFF91F4, O1=0xFFFF91E4)


def model_feedback(img, c):
    L = luts(img)
    cf = lambda a: U32(img, a)                                   # noqa: E731
    out = {}
    N, TC = c['N'], c['TC']
    # 0x06273A: four hysteresis bytes
    f = dict(c['flags'])
    thr = L.l1(0x0AF6D8, c['T6368'])
    out[0xFFFF9218] = ('f', thr)
    if not gt(thr, TC):
        f['2C'] = 1
        out[0xFFFF922C] = ('b', 1)
    elif gt(rz('+', thr, U32(img, 0x0628BC)), TC):
        f['2C'] = 0
        out[0xFFFF922C] = ('b', 0)
    if gt(N, cf(0x0D9EA0)):
        f['2D'] = 1
        out[0xFFFF922D] = ('b', 1)
    elif not gt(N, rz('-', cf(0x0D9EA0), cf(0x0D9EA4))):
        f['2D'] = 0
        out[0xFFFF922D] = ('b', 0)
    if not gt(cf(0x0D9EB0), N):
        f['2E'] = 1
        out[0xFFFF922E] = ('b', 1)
    elif gt(rz('-', cf(0x0D9EB0), cf(0x0D9EB4)), N):
        f['2E'] = 0
        out[0xFFFF922E] = ('b', 0)
    if gt(c['TGT'], cf(0x0D9EAC)):
        f['2F'] = 1
        out[0xFFFF922F] = ('b', 1)
    elif not gt(c['TGT'], cf(0x0D9EA8)):
        f['2F'] = 0
        out[0xFFFF922F] = ('b', 0)
    cnt_thr = L.u16(0x0AF7B4, c['T6354'])
    cal5d = img[0x0D9E5D]
    act = c['EN'] == 1 and c['C'] >= cnt_thr and f['2C'] == 1
    if act:
        if c['LEARNED'] == 1 and cal5d == 1:
            pass
        elif c['b91B6'] != 1:
            act = False
        elif cal5d == 1:
            act = False
    if act and not gt(cf(0x0D9E9C), c['IAT']) and f['2D'] != 1:
        act = False
    if act and f['2F'] != 1 and f['2E'] != 1:
        act = False
    if not act:
        out[0xFFFF91F9] = ('b', 0)
        for a in FB.values():
            out[a] = ('f', ZERO)
        return out, False
    out[0xFFFF91F9] = ('b', 1)
    out[0xFFFF91F8] = ('b', sat8(c['cnt']))
    w_alt, w_nrm, w_d = L.l1(0x0AF700, TC), L.l1(0x0AF6EC, TC), L.l1(0x0AF714, TC)
    out[0xFFFF920C], out[0xFFFF9210], out[0xFFFF9214] = ('f', w_alt), ('f', w_nrm), ('f', w_d)
    low = (c['PED'] & 0xFF) == 1 and gt(cf(0x0D9EC0), c['V'])

    def bank(err, rate, rec_n, cell_n, rec_a, cell_a, rec_d, cell_d, rec_dw, cell_dw, kP, kD, kO):
        def pn():
            v = L.l2(rec_n, err, N)
            out[cell_n] = ('f', v)
            return rz('*', v, w_nrm)

        def pa():
            v = L.l2(rec_a, err, N)
            out[cell_a] = ('f', v)
            return rz('*', v, w_alt)

        def dd():
            v = L.l2(rec_d, rate, N)
            out[cell_d] = ('f', v)
            w = L.l1(rec_dw, err)
            out[cell_dw] = ('f', w)
            return rz('*', rz('*', v, w), w_d)
        big_e = gt(err & 0x7FFFFFFF, cf(0x0D9EB8))
        big_r = gt(rate & 0x7FFFFFFF, cf(0x0D9EBC))
        if not big_e:
            p = ZERO
            d = dd() if big_r else ZERO
        elif big_r:
            p = pn()
            d = dd()
        else:
            d = ZERO
            p = pa() if low else pn()
        out[FB[kP]], out[FB[kD]] = ('f', p), ('f', d)
        out[FB[kO]] = ('f', rz('*', rz('+', p, d), cf(0x0D9EC4)))
    bank(c['E0'], c['R0'], 0x0AF830, 0xFFFF91FC, 0x0AF84C, 0xFFFF9200, 0x0AF8A0, 0xFFFF921C, 0x0AF728,
         0xFFFF9220, 'P0', 'D0', 'O0')
    bank(c['E1'], c['R1'], 0x0AF868, 0xFFFF9204, 0x0AF884, 0xFFFF9208, 0x0AF8BC, 0xFFFF9224, 0x0AF73C,
         0xFFFF9228, 'P1', 'D1', 'O1')
    return out, True


def make_fb_uniq():
    img = bytearray(REAL)
    for k, d in enumerate((0x0AF830, 0x0AF84C, 0x0AF868, 0x0AF884, 0x0AF8A0, 0x0AF8BC)):
        ny, nx, dp = img[d + 1], img[d + 3], U32(img, d + 12)
        for i in range(ny * nx):
            struct.pack_into('>H', img, dp + 2 * i, 30000 + (811 * (k + 1) + 97 * i) % 5000)
    for k, d in enumerate((0x0AF6EC, 0x0AF700, 0x0AF714, 0x0AF728, 0x0AF73C)):
        n, dp = U16(img, d), U32(img, d + 8)
        for i in range(n):
            img[dp + i] = 60 + 13 * k + 5 * i
    struct.pack_into('>f', img, 0x0D9EC4, 0.75)
    return bytes(img)


def check_feedback():
    fbu = make_fb_uniq()
    n_act = 0
    for name, img in (('REAL', REAL), ('STOCK', STOCK), ('FBU', fbu)):
        for _ in range(2500):
            c = dict(N=f2b(RNG.choice([400.0, 450.0, 480.0, 500.0, 520.0, 1700.0, 2999.0, 3000.0, 3900.0,
                                       5200.0])),
                     TC=f2b(RNG.choice([20.0, 57.0, 57.5, 58.0, 60.0, 61.0, 90.0])),
                     T6368=f2b(RNG.choice([-20.0, 30.0, 90.0])), T6354=f2b(RNG.choice([-20.0, 30.0, 90.0])),
                     IAT=f2b(RNG.choice([20.0, 89.0, 90.0, 95.0])), V=f2b(RNG.choice([0.0, 3.9, 4.0, 80.0])),
                     TGT=f2b(RNG.choice([0.0, 1.9, 2.0, 2.5, 3.0, 3.1, 20.0])),
                     C=RNG.choice([0, 1249, 1250, 1250, 9000, 9000]), EN=RNG.choice([0, 1, 1, 1, 1, 2]),
                     LEARNED=RNG.choice([0, 1, 1, 1, 1]), b91B6=RNG.choice([0, 1]), PED=RNG.choice([0, 1]),
                     cnt=RNG.choice([0, 7, 254, 255]),
                     flags={k: RNG.choice([0, 1]) for k in ('2C', '2D', '2E', '2F')},
                     E0=f2b(RNG.choice([-15.0, -6.0, -0.6, -0.5, 0.0, 0.3, 0.5, 0.51, 2.0, 9.0, 14.0])),
                     E1=f2b(RNG.choice([-12.0, -3.0, -0.4, 0.5, 0.6, 4.0, 11.25])),
                     R0=f2b(RNG.choice([-30.0, -0.5, 0.0, 0.4, 0.5, 0.6, 25.0])),
                     R1=f2b(RNG.choice([-30.0, 0.0, 0.5, 0.7, 60.0])))
            cells = {0xFFFF6368: ('f', c['T6368']), A_6354: ('f', c['T6354']), A_TC: ('f', c['TC']),
                     A_IAT: ('f', c['IAT']), A_N: ('f', c['N']), A_C: ('w', c['C']),
                     0xFFFF9184: ('f', c['E0']), 0xFFFF9188: ('f', c['E1']), 0xFFFF919C: ('f', c['R0']),
                     0xFFFF91A0: ('f', c['R1']), A_PED: ('b', c['PED']), A_V: ('f', c['V']),
                     0xFFFF924C: ('f', c['TGT']), 0xFFFF9126: ('b', c['EN']),
                     0xFFFF36E8: ('b', c['LEARNED']), 0xFFFF91B6: ('b', c['b91B6']),
                     0xFFFF91F8: ('b', c['cnt']), 0xFFFF922C: ('b', c['flags']['2C']),
                     0xFFFF922D: ('b', c['flags']['2D']), 0xFFFF922E: ('b', c['flags']['2E']),
                     0xFFFF922F: ('b', c['flags']['2F'])}
            e, r = run(img, 0x0623FE, cells)
            assert not e.uninit_reads, sorted(hex(x) for x in e.uninit_reads)
            out, act = model_feedback(img, c)
            expect(e, out, f'feedback {name}')
            n_act += act
            tick('feedback')
    assert n_act > 500
    assert REAL[0x0D9E5D] == 1 and STOCK[0x0D9E5D] == 1 and E19[0x0D9E5D] == 1
    # REAL: the term of the normal surface, at its axis points
    t = DT.read_table(REAL, 0x0AF830)
    assert t['axes']['y'][0] == -11.25 and t['axes']['y'][-1] == 11.25 and t['axes']['x'] == [
        800.0, 1200.0, 1600.0, 2000.0, 2400.0, 2800.0, 3200.0, 3600.0, 4000.0]
    for rec in (0x0AF84C, 0x0AF868, 0x0AF884):
        assert DT.read_table(REAL, rec)['values'] == t['values']
    assert abs(min(min(r) for r in t['values']) + 10.55) < 0.01 and abs(max(max(r) for r in t['values']) - 4.69) < .01
    print(f'check_feedback: {COUNT["feedback"]} cases, {n_act} with the terms active')


# ================================================================== kick 0x0632A8 / 0x063312, 0x063150 / 0x0631FC
def model_hp(img, err, prev, st, kaddr):
    """Returns (new state, new hp or None when hp is left alone)."""
    cross = (gt(prev, ZERO) and not gt(err, ZERO)) or (gt(ZERO, prev) and not gt(ZERO, err))
    if cross:
        return ZERO, None
    r = lag(err, st, U32(img, kaddr), U32(img, 0x0633D8))
    cl = clamp(r, err, ZERO) if gt(ZERO, err) else clamp(r, ZERO, err)
    return cl, rz('-', err, cl)


def check_kick():
    for name, img in (('REAL', REAL), ('STOCK', STOCK)):
        cf = lambda a: U32(img, a)                               # noqa: E731
        L = luts(img)
        for _ in range(1500):
            err = f2b(RNG.choice([-12.0, -6.0, -5.0, -0.2, 0.0, 0.3, 5.0, 5.5, 9.0, 20.0]))
            prev = f2b(RNG.choice([-7.0, 0.0, 4.0, 9.0]))
            st = f2b(RNG.choice([-6.5, -1.0, 0.0, 2.0, 8.0, 30.0]))
            hp0 = f2b(RNG.choice([-7.0, -5.0, 0.0, 5.0, 6.0]))
            for fn, a_err, base, kaddr in ((0x0632A8, 0xFFFF9184, 0xFFFF92D8, 0x0D9F6C),
                                           (0x063312, 0xFFFF9188, 0xFFFF92DC, 0x0D9F70)):
                e, r = run(img, fn, {a_err: ('f', err), base: ('f', prev), base - 20: ('f', st),
                                     base - 28: ('f', hp0)})
                ns, nh = model_hp(img, err, prev, st, kaddr)
                out = {base - 20: ('f', ns), base: ('f', err)}
                if nh is not None:
                    out[base - 28] = ('f', nh)
                expect(e, out, f'hp {name} {fn:06X}')
                tick('kick')
            act = RNG.choice([0, 1, 1, 1])
            N, TC = f2b(RNG.choice([900.0, 3100.0])), f2b(RNG.choice([20.0, 88.0]))
            for fn, a_err, a_hp, a_flag, a_g, a_out, g_pos, g_neg, k_out in (
                    (0x063150, 0xFFFF9184, 0xFFFF92BC, 0xFFFF92CC, 0xFFFF92B4, 0xFFFF92AC, 0x0D9F54, 0x0D9F5C,
                     0x0D9F64),
                    (0x0631FC, 0xFFFF9188, 0xFFFF92C0, 0xFFFF92CD, 0xFFFF92B8, 0xFFFF92B0, 0x0D9F58, 0x0D9F60,
                     0x0D9F68)):
                e, r = run(img, fn, {A_N: ('f', N), A_TC: ('f', TC), a_err: ('f', err), a_hp: ('f', hp0),
                                     0xFFFF91F9: ('b', act)})
                on = (act == 1 and img[0x0D9E61] == 0
                      and (gt(cf(0x0D9F44), err) or gt(err, cf(0x0D9F48)))
                      and (gt(cf(0x0D9F4C), hp0) or gt(hp0, cf(0x0D9F50))))
                if on:
                    g = rz('*', hp0, cf(g_neg) if gt(ZERO, hp0) else cf(g_pos))
                    wn, wt = L.l1(0x0AF7E0, N), L.l1(0x0AF778, TC)
                    out = {a_flag: ('b', 1), a_g: ('f', g), 0xFFFF92D0: ('f', wn), 0xFFFF92D4: ('f', wt),
                           a_out: ('f', rz('*', rz('*', rz('*', g, wn), wt), cf(k_out)))}
                else:
                    out = {a_flag: ('b', 0), a_g: ('f', ZERO), a_out: ('f', ZERO)}
                expect(e, out, f'kick {name} {fn:06X}')
                tick('kick')
    print(f'check_kick: {COUNT["kick"]} cases')


# ================================================================== 0x062F08 (learned hold duty)
def model_hold(img, c):
    cf = lambda a: U32(img, a)                                   # noqa: E731
    eps = U32(img, 0x0630E4)
    out = {}
    k0, k1 = outside(c['kick0'], ZERO, eps), outside(c['kick1'], ZERO, eps)
    d0, d1 = fabsdiff(c['t0'], c['pt0']), fabsdiff(c['t1'], c['pt1'])
    steady = (c['act'] == 1 and gt(c['t0'], cf(0x0D9F24)) and gt(c['t1'], cf(0x0D9F24)) and k0 == 0 and k1 == 0
              and img[0x0D9E60] == 0 and gt(cf(0x0D9F28), d0) and gt(cf(0x0D9F28), d1))
    cnt = c['cnt']
    if steady:
        if cnt < 0xFFFF:
            cnt += 1
            out[0xFFFF92A8] = ('w', cnt)
    else:
        cnt = 0
        out[0xFFFF92A8] = ('w', 0)
    if steady and cnt > U16(img, 0x0D9E68):
        out[0xFFFF9290] = ('f', c['t1'])                           # stored twice; the bank-1 value stays
        for (pos, ppos, hold_a, copy_a, duty, term) in (
                (c['pos0'], c['pp0'], 0xFFFF9280, 0xFFFF9288, c['duty0'], c['term0']),
                (c['pos1'], c['pp1'], 0xFFFF9284, 0xFFFF928C, c['duty1'], c['term1'])):
            h = c['hold'][hold_a]
            cp = c['hold'][copy_a]
            if gt(cf(0x0D9F2C), fabsdiff(pos, ppos)) and gt(fabsdiff(cp, duty), cf(0x0D9F30)):
                out[0xFFFF9294] = ('b', 1)
                nh = clamp(lag(rz('+', h, term), h, cf(0x0D9F34), eps), cf(0x0D9F38), cf(0x0D9F3C))
                out[hold_a] = ('f', nh)
                out[copy_a] = ('f', nh)
    else:
        out[0xFFFF9294] = ('b', 0)
    out[0xFFFF9298], out[0xFFFF929C] = ('f', c['t2_0']), ('f', c['t2_1'])
    out[0xFFFF92A0], out[0xFFFF92A4] = ('f', c['pf0']), ('f', c['pf1'])
    return out


def check_hold():
    n_learn = 0
    for name, img in (('REAL', REAL), ('STOCK', STOCK)):
        for _ in range(3000):
            c = dict(act=RNG.choice([0, 1, 1, 1, 1]), t0=f2b(RNG.choice([2.9, 3.0, 3.1, 12.0, 25.0])),
                     t1=f2b(RNG.choice([3.1, 12.0, 25.0])), pt0=f2b(RNG.choice([10.5, 12.0, 13.9, 14.1, 25.0])),
                     pt1=f2b(RNG.choice([12.0, 13.0, 25.0])), kick0=f2b(RNG.choice([0.0, 0.0, 0.001, 0.5])),
                     kick1=f2b(RNG.choice([0.0, 0.0, -3.0])), cnt=RNG.choice([0, 62, 63, 64, 500, 0xFFFF]),
                     pos0=f2b(RNG.choice([11.0, 12.0, 14.5])), pp0=f2b(RNG.choice([10.0, 12.0, 12.5])),
                     pos1=f2b(RNG.choice([11.0, 12.0])), pp1=f2b(RNG.choice([12.0, 14.0])),
                     duty0=f2b(RNG.choice([24.4, 38.0, 40.05, 40.2, 60.0])),
                     duty1=f2b(RNG.choice([38.0, 40.0, 41.0])), term0=f2b(RNG.choice([-7.0, 0.0, 2.3, 4.7])),
                     term1=f2b(RNG.choice([-7.0, 0.0, 2.3])),
                     hold={0xFFFF9280: f2b(RNG.choice([24.4, 30.0, 40.0, 52.8])),
                           0xFFFF9284: f2b(RNG.choice([24.5, 40.0, 52.7])),
                           0xFFFF9288: f2b(RNG.choice([40.0, 40.1])), 0xFFFF928C: f2b(40.0)},
                     t2_0=f2b(RNG.uniform(0, 30)), t2_1=f2b(RNG.uniform(0, 30)), pf0=f2b(RNG.uniform(0, 30)),
                     pf1=f2b(RNG.uniform(0, 30)), b9294=RNG.choice([0, 1]))
            if RNG.random() < 0.5:                                 # bias half of the cases toward the learning arm
                c.update(act=1, t0=f2b(12.0), pt0=f2b(RNG.choice([10.5, 12.0, 13.9])), t1=f2b(12.0),
                         pt1=f2b(RNG.choice([12.0, 13.0])), kick0=ZERO, kick1=ZERO,
                         cnt=RNG.choice([62, 63, 64, 500, 0xFFFF]))
            cells = {A_N: ('f', f2b(2000.0)), 0xFFFF9230: ('f', c['t0']), 0xFFFF9234: ('f', c['t1']),
                     0xFFFF92AC: ('f', c['kick0']), 0xFFFF92B0: ('f', c['kick1']), 0xFFFF9298: ('f', c['pt0']),
                     0xFFFF929C: ('f', c['pt1']), 0xFFFF91F9: ('b', c['act']), 0xFFFF92A8: ('w', c['cnt']),
                     0xFFFF9164: ('f', c['pos0']), 0xFFFF9168: ('f', c['pos1']), 0xFFFF92A0: ('f', c['pp0']),
                     0xFFFF92A4: ('f', c['pp1']), 0xFFFF91C4: ('f', c['duty0']), 0xFFFF91C8: ('f', c['duty1']),
                     0xFFFF91E0: ('f', c['term0']), 0xFFFF91E4: ('f', c['term1']),
                     0xFFFF9238: ('f', c['t2_0']), 0xFFFF923C: ('f', c['t2_1']), 0xFFFF916C: ('f', c['pf0']),
                     0xFFFF9170: ('f', c['pf1']), 0xFFFF9294: ('b', c['b9294'])}
            for a, v in c['hold'].items():
                cells[a] = ('f', v)
            e, r = run(img, 0x062F08, cells)
            out = model_hold(img, c)
            expect(e, out, f'hold {name}')
            n_learn += 0xFFFF9280 in out or 0xFFFF9284 in out
            tick('hold')
    assert n_learn > 100
    # the init 0x062EEC: all four cells = cal 0x0D9F40 (40.0)
    e, r = run(REAL, 0x062EEC, {})
    expect(e, {a: ('f', U32(REAL, 0x0D9F40)) for a in (0xFFFF9280, 0xFFFF9284, 0xFFFF9288, 0xFFFF928C)}, 'hold init')
    assert b2f(U32(REAL, 0x0D9F40)) == 40.0
    print(f'check_hold: {COUNT["hold"]} cases, {n_learn} with a learning step')


# ================================================================== 0x061FEA (duty) and the 0x0622A0 sequence
def model_duty(img, c):
    cf = lambda a: U32(img, a)                                   # noqa: E731
    lo, hi = cf(0x0DA010), cf(0x0DA014)
    out = {0xFFFF91D8: ('b', c['mode_prev'])}
    code = 2 if c['b971B'] else 0
    d = None
    if img[0x0D9E5C] != 0:
        d, mode = (cf(0x0D9E98), cf(0x0D9E98)), 0
    else:
        f27 = c['f27'] == 1
        if ((f27 and not c['w91D4'] >= U16(img, 0x0D9E74)) or c['f24'] == 1 or c['f25'] == 1 or code == 2):
            v = clamp(cf(0x0D8B04), lo, hi)
            d, mode = (v, v), 1
        elif f27:
            mode = 4
        elif c['act'] == 1:
            d0 = clamp(rz('+', rz('+', c['hold0'], c['term0']), c['kick0']), lo, hi)
            d1 = clamp(rz('+', rz('+', c['hold1'], c['term1']), c['kick1']), lo, hi)
            d, mode = (d0, d1), 5
        else:
            d, mode = (lo, lo), 6
    if d is not None:
        out[0xFFFF91C4], out[0xFFFF91C8] = ('f', d[0]), ('f', d[1])
    out[0xFFFF91D7] = ('b', mode)
    return out, mode


def check_duty():
    modes = {}
    alt = bytearray(REAL)
    alt[0x0D9E5C] = 1
    struct.pack_into('>f', alt, 0x0D9E98, 33.25)
    alt = bytes(alt)
    for name, img in (('REAL', REAL), ('STOCK', STOCK), ('ALT', alt)):
        for _ in range(2500):
            c = dict(mode_prev=RNG.choice([0, 1, 4, 5, 6]), b971B=RNG.choice([0, 0, 0, 1]),
                     f27=RNG.choice([0, 0, 0, 1]), f24=RNG.choice([0, 0, 0, 1]), f25=RNG.choice([0, 0, 0, 1]),
                     w91D4=RNG.choice([0, 62, 63, 64]), act=RNG.choice([0, 1, 1, 1]),
                     hold0=f2b(RNG.choice([24.4, 40.0, 52.8])), hold1=f2b(RNG.choice([30.0, 40.0])),
                     term0=f2b(RNG.choice([-45.0, -10.55, 0.0, 4.69, 70.0])),
                     term1=f2b(RNG.choice([-7.0, 0.0, 3.5])), kick0=f2b(RNG.choice([0.0, 0.0, 9.0, -9.0])),
                     kick1=f2b(RNG.choice([0.0, 7.5])))
            cells = {0xFFFF971B: ('b', c['b971B']), 0xFFFF91D4: ('w', c['w91D4']), 0xFFFF9127: ('b', c['f27']),
                     0xFFFF91D7: ('b', c['mode_prev']), 0xFFFF9124: ('b', c['f24']), 0xFFFF9125: ('b', c['f25']),
                     0xFFFF91F9: ('b', c['act']), 0xFFFF9288: ('f', c['hold0']), 0xFFFF928C: ('f', c['hold1']),
                     0xFFFF91E0: ('f', c['term0']), 0xFFFF91E4: ('f', c['term1']),
                     0xFFFF92AC: ('f', c['kick0']), 0xFFFF92B0: ('f', c['kick1'])}
            e, r = run(img, 0x061FEA, cells, stop_at={0x0622A0})
            assert r == 0x0622A0
            out, mode = model_duty(img, c)
            expect(e, out, f'duty {name}')
            modes[(name, mode)] = modes.get((name, mode), 0) + 1
            tick('duty')
    for m in (1, 4, 5, 6):
        assert modes.get(('REAL', m), 0) > 0, m
    assert modes.get(('ALT', 0), 0) == 2500
    lo, hi = b2f(U32(REAL, 0x0DA010)), b2f(U32(REAL, 0x0DA014))
    assert abs(lo - 9.36) < 1e-5 and abs(hi - 99.998) < 1e-3 and abs(b2f(U32(REAL, 0x0D8B04)) - 9.36) < 1e-5
    # the pulse sequence: mode 4 held -> [91C4] = [91C8] alternate 95.0 / 9.36, three passes each, five cycles,
    # then byte [9128] (the latch of 0x061652) is cleared and byte [91D6] set
    e = new_emu(REAL)
    poke(e, {0xFFFF91D6: ('b', 0), 0xFFFF91D7: ('b', 4), 0xFFFF91D8: ('b', 1), 0xFFFF91D9: ('b', 0),
             0xFFFF91DA: ('b', 0), 0xFFFF91DB: ('b', 0), 0xFFFF91DC: ('b', 0), 0xFFFF9128: ('b', 1),
             0xFFFF91C4: ('f', f2b(9.36)), 0xFFFF91C8: ('f', f2b(9.36))})
    seq = []
    for i in range(40):
        assert e.call(0x0622A0) == 'return'
        seq.append(round(e.read_f32(0xFFFF91C4), 2))
        assert e.read_u32(0xFFFF91C4) == e.read_u32(0xFFFF91C8)
        e.ram_u8(0xFFFF91D8, 4)                                   # what 0x061FEA does next pass: prev := mode
        if e.read_u8(0xFFFF91DC) == 0:
            break
    assert seq == ([95.0] * 3 + [9.36] * 3) * 5 + [9.36], seq       # 30 passes of pulses, the 31st ends it
    assert e.read_u8(0xFFFF9128) == 0 and e.read_u8(0xFFFF91D6) == 1
    print(f'check_duty: {COUNT["duty"]} cases; pulse sequence {len(seq)} passes: {seq[:8]} ...')


# ================================================================== current loop 0x063550 / 0x0634F2 / 0x0633F8
def check_current():
    for name, img in (('REAL', REAL), ('STOCK', STOCK)):
        cf = lambda a: U32(img, a)                               # noqa: E731
        L = luts(img)
        for _ in range(1500):
            d0, d1 = f2b(RNG.uniform(0.0, 110.0)), f2b(RNG.uniform(0.0, 110.0))
            e, r = run(img, 0x063550, {0xFFFF91C4: ('f', d0), 0xFFFF91C8: ('f', d1)})
            t0, t1 = L.l1(0x0AF81C, d0), L.l1(0x0AF81C, d1)
            expect(e, {0xFFFF9310: ('f', d1), 0xFFFF9308: ('f', t0), 0xFFFF930C: ('f', t1),
                       0xFFFF9300: ('f', rz('+', t0, cf(0x0D9F8C))),
                       0xFFFF9304: ('f', rz('+', t1, cf(0x0D9F8C)))}, f'current target {name}')
            m0, m1 = f2b(RNG.uniform(0.0, 1.3)), f2b(RNG.uniform(0.0, 1.3))
            s0, s1 = f2b(RNG.uniform(0.0, 1.3)), f2b(RNG.uniform(0.0, 1.3))
            tg0, tg1 = f2b(RNG.uniform(0.0, 1.3)), f2b(RNG.uniform(0.0, 1.3))
            e, r = run(img, 0x0634F2, {0xFFFF643C: ('f', m0), 0xFFFF6448: ('f', m1), 0xFFFF92F0: ('f', s0),
                                       0xFFFF92F4: ('f', s1), 0xFFFF9300: ('f', tg0), 0xFFFF9304: ('f', tg1)})
            eps = U32(img, 0x0635E8)
            n0, n1 = lag(m0, s0, cf(0x0D9F88), eps), lag(m1, s1, cf(0x0D9F88), eps)
            expect(e, {0xFFFF92F0: ('f', n0), 0xFFFF92F4: ('f', n1), 0xFFFF92F8: ('f', rz('-', tg0, n0)),
                       0xFFFF92FC: ('f', rz('-', tg1, n1))}, f'current error {name}')
            c = dict(e0=f2b(RNG.choice([-0.4, -0.07, 0.0, 0.03, 0.2])), e1=f2b(RNG.choice([-0.2, 0.0, 0.31])),
                     g0=f2b(RNG.choice([0.0, 0.5, 1.0, 15.999, 16.0])), g1=f2b(RNG.choice([0.001, 1.0, 16.0])),
                     o0=f2b(RNG.choice([0.0, 0.001, 40.0])), o1=f2b(RNG.choice([0.0, 40.0])),
                     cnt=RNG.choice([0, 1, 200]))
            e, r = run(img, 0x0633F8, {0xFFFF92F8: ('f', c['e0']), 0xFFFF92FC: ('f', c['e1']),
                                       0xFFFF91F8: ('b', c['cnt']), 0xFFFF92E0: ('f', c['g0']),
                                       0xFFFF92E4: ('f', c['g1']), 0xFFFF91CC: ('f', c['o0']),
                                       0xFFFF91D0: ('f', c['o1'])})
            out = {}
            g0, g1 = c['g0'], c['g1']
            eps2 = U32(img, 0x0635AC)
            if img[0x0D9E62] != 0:
                g0 = g1 = ONE
            elif outside(c['o0'], ZERO, eps2) and outside(c['o1'], ZERO, eps2):
                st = L.l1(0x0AF808, c['e0'])
                if not c['cnt'] > 0:
                    st = rz('*', st, cf(0x0D9F84))
                out[0xFFFF92E8] = ('f', st)
                if gt(c['e0'], cf(0x0D9F74)):
                    g0 = rz('+', g0, st)
                elif gt(cf(0x0D9F78), c['e0']):
                    g0 = rz('-', g0, st)
                st = L.l1(0x0AF7F4, c['e1'])
                if not c['cnt'] > 0:
                    st = rz('*', st, cf(0x0D9F84))
                out[0xFFFF92EC] = ('f', st)
                if gt(c['e1'], cf(0x0D9F74)):
                    g1 = rz('+', g1, st)
                elif gt(cf(0x0D9F78), c['e1']):
                    g1 = rz('-', g1, st)
            out[0xFFFF92E0] = ('f', clamp(g0, cf(0x0D9F80), cf(0x0D9F7C)))
            out[0xFFFF92E4] = ('f', clamp(g1, cf(0x0D9F80), cf(0x0D9F7C)))
            expect(e, out, f'current gain {name}')
            tick('current', 3)
    e, r = run(REAL, 0x0633EC, {})
    expect(e, {0xFFFF92E0: ('f', ONE), 0xFFFF92E4: ('f', ONE)}, 'gain init')
    t = DT.read_table(REAL, 0x0AF81C)
    assert t['axes']['x'][0] == 0.0 and t['axes']['x'][-1] == 100.0 and abs(t['values'][-1] - 1.1934) < 1e-3
    print(f'check_current: {COUNT["current"]} cases')


# ================================================================== 0x062116 -> 0x00BE74 -> 0x00C51C
def check_output():
    regs_seen = set()
    for name, img in (('REAL', REAL), ('STOCK', STOCK)):
        for _ in range(1200):
            c = dict(crank=RNG.choice([0, 0, 0, 0, 0, 1]), s65C2=RNG.choice([0, 0, 0, 0, 0, 1]),
                     s65BD=RNG.choice([1, 1, 1, 1, 0]), c970F=RNG.choice([0, 0, 0, 0, 1]),
                     c9705=RNG.choice([0, 0, 0, 0, 1]), c972E=RNG.choice([0, 0, 0, 0, 1]),
                     en=RNG.choice([1, 1, 1, 1, 0]), d0=f2b(RNG.choice([9.36, 40.0, 62.5, 99.998])),
                     d1=f2b(RNG.choice([9.36, 37.0, 80.0])), g0=f2b(RNG.choice([0.0, 0.9, 1.0, 1.1, 16.0])),
                     g1=f2b(RNG.choice([1.0, 1.05])), per0=RNG.choice([0x0800, 0x4000, 0xFFFF]),
                     per1=RNG.choice([0x0800, 0x2710]), ovr0=RNG.choice([0, 0, 0, 1]), ovr1=0)
            cells = {A_CRANK: ('b', c['crank']), 0xFFFF65C2: ('b', c['s65C2']), 0xFFFF65BD: ('b', c['s65BD']),
                     0xFFFF970F: ('b', c['c970F']), A_CODE1: ('b', c['c9705']), 0xFFFF972E: ('b', c['c972E']),
                     0xFFFF6455: ('b', c['en']), 0xFFFF91C4: ('f', c['d0']), 0xFFFF91C8: ('f', c['d1']),
                     0xFFFF92E0: ('f', c['g0']), 0xFFFF92E4: ('f', c['g1']), 0xFFFF4434: ('w', c['per0']),
                     0xFFFF4436: ('w', c['per1']), 0xFFFF43F8: ('b', c['ovr0']), 0xFFFF43F9: ('b', c['ovr1'])}
            e, r = run(img, 0x062116, cells)
            on = (c['crank'] != 1 and c['s65C2'] != 1 and c['s65BD'] != 0 and not c['c970F'] and not c['c9705']
                  and not c['c972E'] and c['en'] != 0)
            hundred = f2b(100.0)
            o0 = clamp(rz('*', c['d0'], c['g0']), ZERO, hundred) if on else ZERO
            o1 = clamp(rz('*', c['d1'], c['g1']), ZERO, hundred) if on else ZERO
            fr0, fr1 = rz('/', o0, hundred), rz('/', o1, hundred)
            out = {0xFFFF91CC: ('f', o0), 0xFFFF91D0: ('f', o1), 0xFFFF43DC: ('f', fr0), 0xFFFF43E0: ('f', fr1)}
            want_p = []
            for ch, (fr, per, ovr) in enumerate(((fr0, c['per0'], c['ovr0']), (fr1, c['per1'], c['ovr1']))):
                if ovr == 0:
                    q = int(b2f(rz('*', fr, f2b(65536.0))))
                    want_p.append((0xFFFFF510 + 2 * ch, 2, ((q * per) >> 16) & 0xFFFF))
                    out[0xFFFF43BC + 4 * ch] = ('f', fr)
            expect(e, out, f'output {name}')
            assert e.periph == want_p, (e.periph, want_p)
            regs_seen.update(a for a, _, _ in e.periph)
            tick('output')
    assert regs_seen == {0xFFFFF510, 0xFFFFF512}
    print(f'check_output: {COUNT["output"]} cases; stores only to the words {sorted(hex(a) for a in regs_seen)}')


# ================================================================== SSM-table getters
def check_getters():
    base = 0x06425C - 4 * 8                                          # id 0x008 -> 0x05D204 (CLAUDE.md, item 107)
    assert U32(REAL, base + 4 * 8) == 0x05D204
    want = {0x3C: (0x05D6A2, 0xFFFF9164), 0x3D: (0x05D6B8, 0xFFFF9168), 0x3E: (0x05D6CE, 0xFFFF91C4),
            0x3F: (0x05D6E4, 0xFFFF91C8), 0x40: (0x05D6FA, 0xFFFF643C), 0x41: (0x05D710, 0xFFFF6448)}
    for i, (fn, cell) in want.items():
        assert U32(REAL, base + 4 * i) == fn
        for _ in range(60):
            v = RNG.uniform(-60.0, 260.0) if i < 0x40 else RNG.uniform(-0.1, 9.0)
            e, r = run(REAL, fn, {cell: ('f', f2b(v))})
            got = e.R[0] & 0xFFFFFFFF
            x = b2f(f2b(v))
            if i in (0x3C, 0x3D):
                w = int(b2f(rz('+', rz('/', rz('-', f2b(v), f2b(-50.0)), ONE), f2b(0.5))))
            elif i in (0x3E, 0x3F):
                w = int(b2f(rz('+', rz('/', f2b(v), U32(REAL, 0x05D864)), f2b(0.5))))
            else:
                w = int(b2f(rz('+', rz('/', f2b(v), U32(REAL, 0x05D870)), f2b(0.5))))
            assert got == max(0, min(255, w)), (hex(fn), x, got, w)
            assert not written(e)
            tick('getters')
    assert abs(b2f(U32(REAL, 0x05D864)) - 100.0 / 255.0) < 1e-6 and abs(b2f(U32(REAL, 0x05D870)) - 0.032) < 1e-6
    print(f'check_getters: {COUNT["getters"]} cases; table slots 0x3C..0x41 relative to slot 0x08 = 0x05D204')


# ================================================================== the maps in the three bins
def check_maps():
    for img in (REAL, STOCK, E19):
        for rec, dp in ((REC_C, 0x0DA96C), (REC_NC, 0x0DAC34)):
            assert U32(img, rec + 12) == dp and img[rec + 16] == 0x08 and img[rec + 1] == 18 and img[rec + 3] == 16
            assert abs(struct.unpack_from('>f', img, rec + 20)[0] - 0.0054931640625) < 1e-12
            assert struct.unpack_from('>f', img, rec + 24)[0] == 0.0
        assert img[0x0D9E5C:0x0DA8E4] == REAL[0x0D9E5C:0x0DA8E4]      # every scalar and small table: identical
    assert REAL[0x0DA8E4:0x0DA96C] == E19[0x0DA8E4:0x0DA96C] and REAL[0x0DABAC:0x0DAC34] == E19[0x0DABAC:0x0DAC34]
    assert REAL[0x0DA8E4:0x0DA96C] != STOCK[0x0DA8E4:0x0DA96C]         # the tune re-spaced both axes
    tc, te = DT.read_table(REAL, REC_C), DT.read_table(E19, REC_C)
    diffs = []
    for ix, n in enumerate(tc['axes']['x']):
        for iy, ld in enumerate(tc['axes']['y']):
            d = te['values'][ix][iy] - tc['values'][ix][iy]
            if abs(d) > 1e-6:
                diffs.append((n, ld, tc['values'][ix][iy], te['values'][ix][iy], d))
    assert len(diffs) == 34 and all(1600.0 <= n <= 3800.0 and 0.899 <= ld <= 1.301 for n, ld, *_ in diffs)
    assert max(d for *_, d in diffs) < 4.01 and min(d for *_, d in diffs) > -0.9
    print(f'check_maps: 20.19e vs 20.19c, {len(diffs)} cells differ (same cells in both maps), '
          f'{min(d for *_, d in diffs):+.2f} .. {max(d for *_, d in diffs):+.2f} deg')
    print('   rpm    load   20.19c  20.19e   diff')
    for n, ld, a, b_, d in diffs:
        print(f'   {int(n):5d}  {ld:4.2f}  {a:6.2f}  {b_:6.2f}  {d:+5.2f}')
    print('   physical points (pedal applied): stock Cruise / stock Non-Cruise / 20.19c / 20.19e')
    for ld in (0.3, 0.6, 1.0, 1.2, 1.5, 2.0, 2.5):
        for n in (1200.0, 2000.0, 2800.0, 3600.0, 4400.0, 5500.0, 6500.0):
            print(f'   load {ld:4.2f} rpm {int(n):5d}:  {interp2(STOCK, REC_C, ld, n):6.2f} '
                  f'{interp2(STOCK, REC_NC, ld, n):6.2f} {interp2(REAL, REC_C, ld, n):6.2f} '
                  f'{interp2(E19, REC_C, ld, n):6.2f}')


# ================================================================== one whole pass on REAL
def check_pass():
    for ld, n, pos, want_dir in ((1.2, 2800.0, 5.0, +1), (1.2, 2800.0, 20.0, -1), (0.6, 2000.0, 14.0, 0)):
        e = new_emu(REAL)
        e.call(0x062EEC)                                           # hold duty = 40
        e.call(0x0633EC)                                           # current gains = 1
        base = 30.0
        poke(e, {A_T0: ('f', f2b(20.0)), A_IAT: ('f', f2b(25.0)), A_V: ('f', f2b(60.0)), A_ECT: ('f', f2b(88.0)),
                 A_6354: ('f', f2b(20.0)), A_LOAD: ('f', f2b(ld)), A_N: ('f', f2b(n)), A_B: ('f', f2b(0.0)),
                 A_C: ('w', 6000), A_PED: ('b', 0), A_G: ('b', 0), A_62DC: ('f', ZERO), A_682C: ('f', ZERO),
                 A_CODE1: ('b', 0), A_CODE2: ('b', 0), A_CRANK: ('b', 0), A_MODE: ('b', 1), A_DIAG: ('b', 0),
                 A_64D8: ('f', f2b(30.0)), 0xFFFF6455: ('b', 1), 0xFFFF36D8: ('f', f2b(base)),
                 0xFFFF36E0: ('f', f2b(base)), 0xFFFF36E8: ('w', 0x01FE), 0xFFFF44D4: ('f', f2b(base + pos)),
                 0xFFFF44D8: ('f', f2b(base + pos)), 0xFFFF44C4: ('f', ZERO), 0xFFFF44C8: ('f', ZERO),
                 0xFFFF6368: ('f', f2b(88.0)), 0xFFFF971B: ('b', 0), 0xFFFF970F: ('b', 0),
                 0xFFFF972E: ('b', 0), 0xFFFF65C2: ('b', 0), 0xFFFF65BD: ('b', 1), 0xFFFF643C: ('f', f2b(0.45)),
                 0xFFFF6448: ('f', f2b(0.45)), 0xFFFF4434: ('w', 0x4000), 0xFFFF4436: ('w', 0x4000),
                 0xFFFF43F8: ('b', 0), 0xFFFF43F9: ('b', 0), 0xFFFF364C: ('f', ZERO), 0xFFFF3654: ('f', ZERO)})
        # every other cell of the block starts at zero, as after the reset zero-fill (item 117)
        for a in range(0xFFFF9120, 0xFFFF9320, 4):
            if not all(e.init[a - E.RAM_LO:a - E.RAM_LO + 4]):
                e.ram_u32(a, 0)
        e.ram_u32(0xFFFF9280, f2b(40.0)); e.ram_u32(0xFFFF9284, f2b(40.0))
        e.ram_u32(0xFFFF9288, f2b(40.0)); e.ram_u32(0xFFFF928C, f2b(40.0))
        e.ram_u32(0xFFFF92E0, ONE); e.ram_u32(0xFFFF92E4, ONE)
        order = [0x062104, 0x061522, 0x0621DA, 0x06290C, 0x061DA0, 0x061C20, 0x061E70, 0x061F02, 0x0623FE,
                 0x0632A8, 0x063150, 0x063312, 0x0631FC, 0x062F08, 0x061FEA, 0x063550, 0x0634F2, 0x0633F8,
                 0x062116]                                         # the order of 0x049BA4 (049C20..049C8E)
        for p in range(24):                                        # the 0.5 position filter needs ~20 passes
            for b in (0, 1):                                       # the event-driven position update
                e.steps = 0
                assert e.call(0x061850, regs={4: b}) == 'return'
            e.periph.clear()
            for fn in order:
                e.steps = 0
                assert e.call(fn) == 'return', hex(fn)
        tgt = e.read_f32(0xFFFF9244)
        want = interp2(REAL, REC_C, ld, n)
        assert abs(tgt - want) < 2e-3 and e.read_u32(0xFFFF9248) == e.read_u32(0xFFFF9244)
        assert abs(e.read_f32(0xFFFF9164) - pos) < 1e-3
        err = e.read_f32(0xFFFF9184)
        assert abs(err - (e.read_f32(0xFFFF9230) - pos)) < 1e-3
        assert e.read_u8(0xFFFF9126) == 1 and e.read_u8(0xFFFF91F9) == 1 and e.read_u8(0xFFFF91D7) == 5
        term, duty = e.read_f32(0xFFFF91E0), e.read_f32(0xFFFF91C4)
        hold, kick = e.read_f32(0xFFFF9288), e.read_f32(0xFFFF92AC)
        assert abs(duty - max(9.36, min(99.998, hold + term + kick))) < 1e-3
        if want_dir > 0:
            assert term > 0 and err > 0.5
        elif want_dir < 0:
            assert term < 0 and err < -0.5
        regs = dict((a, v) for a, _, v in e.periph)
        outd = e.read_f32(0xFFFF91CC)
        assert set(regs) == {0xFFFFF510, 0xFFFFF512}
        assert abs(regs[0xFFFFF510] - outd / 100.0 * 0x4000) <= 1.0
        print(f'check_pass: load {ld} rpm {int(n)} position {pos:5.2f}: target {tgt:6.2f} error {err:+6.2f} '
              f'term {term:+6.2f} kick {kick:+5.2f} hold {hold:5.2f} duty {duty:5.2f} -> out {outd:5.2f} % '
              f'-> [FFFFF510] = {regs[0xFFFFF510]:#06x} of period 0x4000')
        tick('pass')
    # pedal released: the target is 0 whatever the map holds; coolant below the 60 C flag: terms off, duty 9.36
    for kind in ('released', 'cold', 'unlearned'):
        e = new_emu(REAL)
        cells = target_cells(default_case(LOAD=f2b(1.2), N=f2b(2800.0), PED=1 if kind == 'released' else 0))
        poke(e, cells)
        poke(e, {A_CRANK: ('b', 0), 0xFFFF9126: ('b', 1), 0xFFFF6368: ('f', f2b(20.0)),
                 A_TC: ('f', f2b(40.0 if kind == 'cold' else 88.0)), 0xFFFF36E8: ('w', 0x00FF if kind == 'unlearned'
                                                                               else 0x01FE),
                 0xFFFF91B6: ('b', 0), 0xFFFF9184: ('f', f2b(8.0)), 0xFFFF9188: ('f', f2b(8.0)),
                 0xFFFF919C: ('f', ZERO), 0xFFFF91A0: ('f', ZERO), 0xFFFF91F8: ('b', 0),
                 0xFFFF922C: ('b', 0), 0xFFFF922D: ('b', 0), 0xFFFF922E: ('b', 0), 0xFFFF922F: ('b', 0),
                 0xFFFF971B: ('b', 0), 0xFFFF91D4: ('w', 0), 0xFFFF9127: ('b', 0), 0xFFFF91D7: ('b', 6),
                 0xFFFF9124: ('b', 0), 0xFFFF9125: ('b', 0), 0xFFFF9288: ('f', f2b(40.0)),
                 0xFFFF928C: ('f', f2b(40.0)), 0xFFFF92AC: ('f', ZERO), 0xFFFF92B0: ('f', ZERO)})
        assert e.call(0x06291E) == 'return'
        assert e.call(0x0623FE) == 'return'
        assert e.call(0x061FEA, stop_at={0x0622A0}) == 0x0622A0
        tgt, act, duty = e.read_f32(0xFFFF9244), e.read_u8(0xFFFF91F9), e.read_f32(0xFFFF91C4)
        if kind == 'released':
            assert tgt == 0.0
        else:
            assert tgt > 10.0 and act == 0 and abs(duty - 9.36) < 1e-5 and e.read_u8(0xFFFF91D7) == 6
        print(f'check_pass: {kind:9s}: target {tgt:5.2f}, terms active {act}, duty {duty:5.2f}')
        tick('pass')


# ================================================================== base-position learning (scenario, REAL)
def check_baselearn():
    def scenario(mode24, raw):
        e = new_emu(REAL)
        poke(e, {A_N: ('f', f2b(800.0)), 0xFFFF9154: ('f', f2b(raw)), 0xFFFF9158: ('f', f2b(raw)),
                 0xFFFF914C: ('f', f2b(raw)), 0xFFFF9150: ('f', f2b(raw)), 0xFFFF915C: ('f', ZERO),
                 0xFFFF9160: ('f', ZERO), 0xFFFF9124: ('b', mode24), 0xFFFF8E09: ('b', 0), 0xFFFF5BE2: ('b', 0),
                 0xFFFF65BF: ('b', 0), A_G: ('b', 0), 0xFFFF91B4: ('b', 0), 0xFFFF91B5: ('b', 0),
                 0xFFFF91B6: ('b', 0), 0xFFFF91B8: ('w', 0), 0xFFFF91BA: ('w', 0), 0xFFFF91BC: ('b', 0),
                 0xFFFF91BD: ('b', 0), 0xFFFF91BE: ('b', 0), 0xFFFF91BF: ('b', 0), 0xFFFF91C0: ('b', 0),
                 0xFFFF971B: ('b', 0)})
        assert e.call(0x061B3C) == 'return'                       # defaults: both records 30.0, pair = flag 0
        assert e.read_f32(0xFFFF36D8) == 30.0 and e.read_f32(0xFFFF36E0) == 30.0
        assert e.read_u16(0xFFFF36E8) == 0x00FF
        hist = []
        for p in range(400):
            for fn in (0x061DA0, 0x061C20, 0x061E70, 0x061F02):   # their order in 0x049BA4
                e.steps = 0
                assert e.call(fn) == 'return', hex(fn)
            hist.append((e.read_u8(0xFFFF91B5), round(e.read_f32(0xFFFF36D8), 3), e.read_u8(0xFFFF91B6),
                         e.read_u16(0xFFFF36E8)))
        return e, hist
    e, h = scenario(1, 33.0)
    first_b5 = next(i for i, x in enumerate(h) if x[0] == 1)
    first_b6 = next(i for i, x in enumerate(h) if x[2] == 1)
    assert first_b5 == 63, first_b5                               # the 64th pass: word [91B8] = 64 > 63
    assert h[first_b5][1] > 30.0 and all(x[1] == 30.0 for x in h[:first_b5])
    assert abs(h[-1][1] - 33.0) < 0.2 and abs(e.read_f32(0xFFFF36E0) - 33.0) < 0.2
    assert first_b6 > first_b5 + 63 and h[-1][3] == 0x01FE and h[first_b6][3] == 0x01FE
    assert e.read_u8(0xFFFF36E8) == 1                             # the byte 0x0623FE tests
    e, h0 = scenario(0, 33.0)
    assert all(x == (0, 30.0, 0, 0x00FF) for x in h0)
    e, h2 = scenario(1, 55.0)                                     # raw angle not below [0D9FE0] (50): no learning
    assert all(x[1] == 30.0 and x[2] == 0 and x[3] == 0x00FF for x in h2)
    tick('baselearn', 3)
    print(f'check_baselearn: [91B5] set on pass {first_b5 + 1}, [36D8] 30 -> {h[-1][1]}, [91B6] and word '
          f'[36E8] = 0x01FE on pass {first_b6 + 1}; nothing moves with [9124] = 0 or raw >= 50')


# ================================================================== settling decode, 2026-11-29 (review items)
def check_special_real():
    """C13.  The special arm 062D46..062D60 on the unmodified images.  The rpm condition is byte [927C] == 1,
    a hysteresis flag (set when NOT [0D9EF8] > rpm, cleared when [0D9EF4] > rpm, else kept)."""
    for name, img in (('REAL', REAL), ('STOCK', STOCK), ('E19', E19)):
        assert [b2f(U32(img, a)) for a in (0x0D9EEC, 0x0D9EF0, 0x0D9EF4, 0x0D9EF8)] == [119.0, 4.0, 8000.0, 8200.0]
        assert U16(img, 0x0D9E66) == 1250 and U32(img, 0x0D9F00) == ZERO
        base = dict(T0=f2b(119.0), IAT=f2b(130.0), V=f2b(3.99), C=1250, PED=1, G=1, b925A=1, LOAD=f2b(1.2),
                    N=f2b(8050.0), b927C=1,
                    state={0xFFFF9230: f2b(7.0), 0xFFFF9234: f2b(8.0), 0xFFFF9238: f2b(9.0), 0xFFFF923C: f2b(10.0)})
        cases = [                                                  # (overrides, arm taken, [927C] afterwards)
            (dict(), True, 1),                                     # 8050 rpm, flag already 1: the arm RUNS
            (dict(b927C=0), False, 0),                             # 8050 rpm, flag 0: kept 0
            (dict(N=f2b(8000.0)), True, 1),                        # NOT (8000 > 8000): flag kept
            (dict(N=f2b(7999.5)), False, 0),                       # below 8000: flag cleared this pass
            (dict(N=f2b(8200.0), b927C=0), True, 1),               # NOT (8200 > 8200): flag set this pass
            (dict(N=f2b(8199.5), b927C=0), False, 0),
            (dict(b927C=2), False, 2),                             # the test is == 1 on the kept byte
            (dict(T0=f2b(118.99)), False, 1),                      # min([8E38], [6364]) below 119
            (dict(T0=f2b(130.0), IAT=f2b(118.99)), False, 1),
            (dict(V=f2b(4.0)), False, 1),                          # NOT (4 > speed)
            (dict(C=1249), False, 1),
            (dict(C=0x8000), True, 1),                             # the count compare is unsigned (zero-extended)
            (dict(b925A=0), False, 1), (dict(b925A=2), False, 1),
            (dict(CODE1=1), False, 1), (dict(CODE2=1), False, 1),
            (dict(PED=0), False, 1), (dict(PED=2), False, 1),
            (dict(G=0), False, 1), (dict(G=2), False, 1),
        ]
        for kw, want, flag in cases:
            c = default_case(**dict(base, **kw))
            e = run_target(img, c)
            out, path = model_target(img, c)
            expect(e, out, f'special {name} {sorted(kw)}')
            assert (0x062D46 in e.executed) == want == (path == 'special'), (name, kw)
            assert (0x062DF8 in e.executed) == (not want), (name, kw)       # the final multiply is skipped
            assert e.read_u8(A_927C) == flag, (name, kw)
            if want:
                for a in (0xFFFF9240, 0xFFFF9244, 0xFFFF9248, 0xFFFF924C):
                    assert e.read_u32(a) == ZERO
                assert e.read_u32(0xFFFF9230) == ZERO                        # the tail 0x062BB8 still runs
            tick('special_real')
    print(f'check_special_real: {COUNT["special_real"]} cases on the unmodified REAL / STOCK / E19: the arm runs at '
          f'8050 and 8000 rpm with [927C] already 1, and at 8200 from 0; not at 8050 from 0')


def check_event_arg():
    """C23.  04AF58 / 04AF64 / 04AF70 are mov.l @r4: the argument is a 32-bit long."""
    for arg, blk, want in ((0, 0, 0), (1, 0, 1), (2, 0, None), (3, 0, None), (0x100, 0, None),
                           (0x00010000, 0, None), (0x00010001, 0, None), (0x01000000, 0, None),
                           (0xFFFFFFFF, 0, None), (0, 1, None), (1, 0x80, None)):
        e = new_emu(REAL)
        e.ram_u32(0xFFFF8000, arg)
        e.ram_u8(0xFFFF8EDC, blk)
        e.stub(0x061850, fn=lambda em: em.notes.add(('bank', em.R[4])))
        assert e.call(0x04AF50, regs={4: 0xFFFF8000}) == 'return'
        got = [n for n in e.notes if isinstance(n, tuple)]
        assert got == ([] if want is None else [('bank', want)]), (hex(arg), blk, got)
        assert not written(e)
        tick('event_arg')
    assert U32(REAL, 0x011C5C) == 0x0004AF50 and U16(REAL, 0x011C58) == 2 and U16(REAL, 0x011C5A) == 1
    assert [a for a in range(0, len(REAL) - 3, 2) if U32(REAL, a) == 0x0004AF50] == [0x011C5C]
    print(f'check_event_arg: {COUNT["event_arg"]} cases; longs 0x00010000 / 0x00010001 are NOT dispatched '
          f'(a 16-bit read would have taken them as 0 / 1)')


def check_kick_sign():
    """C31.  0x0632A8 then 0x063150 (channel 0) and 0x063312 then 0x0631FC (channel 1), as 0x049BA4 orders them."""
    chans = ((0x0632A8, 0x063150, 0xFFFF9184, 0xFFFF92D8, 0xFFFF92C4, 0xFFFF92BC, 0xFFFF92AC, 0xFFFF92B4, 0xFFFF92CC),
             (0x063312, 0x0631FC, 0xFFFF9188, 0xFFFF92DC, 0xFFFF92C8, 0xFFFF92C0, 0xFFFF92B0, 0xFFFF92B8, 0xFFFF92CD))
    for img in (REAL, STOCK):
        assert [b2f(U32(img, a)) for a in (0x0D9F44, 0x0D9F48, 0x0D9F4C, 0x0D9F50)] == [-5.0, 5.0, -5.0, 5.0]
        assert [b2f(U32(img, a)) for a in (0x0D9F54, 0x0D9F58, 0x0D9F5C, 0x0D9F60)] == [1.25, 1.25, 1.5, 1.5]
        assert img[0x0D9E61] == 0
        for f_hp, f_kick, a_e, a_p, a_l, a_h, a_k, a_g, a_on in chans:
            def go(err, prev, lagv, hp, act=1):
                e = new_emu(img)
                poke(e, {a_e: ('f', f2b(err)), a_p: ('f', f2b(prev)), a_l: ('f', f2b(lagv)), a_h: ('f', f2b(hp)),
                         A_N: ('f', f2b(2500.0)), A_TC: ('f', f2b(85.0)), 0xFFFF91F9: ('b', act)})
                assert e.call(f_hp) == 'return'
                w1 = set(a & ~3 for a in written(e))
                e.steps = 0
                assert e.call(f_kick) == 'return'
                return e, w1
            # steady error from rest: the fast part is 0.4 e, the kick 1.25 x (positive) or 1.5 x (negative)
            e, w1 = go(20.0, 20.0, 0.0, 0.0)
            assert w1 == {a_l, a_h, a_p}
            assert abs(e.read_f32(a_h) - 8.0) < 1e-5 and abs(e.read_f32(a_k) - 10.0) < 1e-5 and e.read_u8(a_on) == 1
            e, w1 = go(-20.0, -20.0, 0.0, 0.0)
            assert abs(e.read_f32(a_h) + 8.0) < 1e-5 and abs(e.read_f32(a_k) + 12.0) < 1e-5
            # SIGN CHANGE: previous +10 with a stored fast part +6, new error -10
            e, w1 = go(-10.0, 10.0, 4.0, 6.0)
            assert w1 == {a_l, a_p}, 'the fast-part cell is NOT rewritten on the sign-change exit'
            assert e.read_u32(a_l) == ZERO and e.read_f32(a_h) == 6.0 and e.read_f32(a_p) == -10.0
            assert e.read_f32(a_k) == 7.5 and e.read_u8(a_on) == 1, 'kick +7.5 against an error of -10'
            # the mirror case: the factor follows the sign of the STALE fast part (1.5 for negative)
            e, w1 = go(10.0, -10.0, -2.0, -8.0)
            assert w1 == {a_l, a_p} and e.read_f32(a_k) == -12.0
            # previous exactly 0: no sign-change exit (neither p > 0 nor 0 > p), the fast part is recomputed
            e, w1 = go(-10.0, 0.0, 4.0, 6.0)
            assert w1 == {a_l, a_h, a_p} and e.read_f32(a_k) < 0.0
            # sign change to an error inside +-5, or with the terms off: no kick
            e, w1 = go(-3.0, 10.0, 4.0, 6.0)
            assert e.read_u32(a_k) == ZERO and e.read_u8(a_on) == 0 and e.read_f32(a_h) == 6.0
            e, w1 = go(-10.0, 10.0, 4.0, 6.0, act=0)
            assert e.read_u32(a_k) == ZERO and e.read_u8(a_on) == 0
            # the pass AFTER the sign change (previous -10, lag 0): the fast part is rebuilt with the new sign
            e, w1 = go(-10.0, -10.0, 0.0, 6.0)
            assert w1 == {a_l, a_h, a_p} and abs(e.read_f32(a_h) + 4.0) < 1e-5 and e.read_u32(a_k) == ZERO
            tick('kick_sign', 8)
    print(f'check_kick_sign: {COUNT["kick_sign"]} cases; previous +10 / fast part +6 / new error -10 -> kick +7.5 '
          f'(one pass, opposite to the error)')


def check_hold_sticky():
    """[9294] in 0x062F08: set at 062FFA / 06305C, cleared at 063090, untouched on a steady pass without a step."""
    def go(prior, steady=True, cnt=100, duty0=40.0, pmove=0.0):
        cells = {A_N: ('f', f2b(2500.0)), 0xFFFF9230: ('f', f2b(10.0)), 0xFFFF9234: ('f', f2b(10.0)),
                 0xFFFF92AC: ('f', ZERO), 0xFFFF92B0: ('f', ZERO),
                 0xFFFF9298: ('f', f2b(10.0 if steady else 20.0)), 0xFFFF929C: ('f', f2b(10.0)),
                 0xFFFF9238: ('f', f2b(10.0)), 0xFFFF923C: ('f', f2b(10.0)),
                 0xFFFF9164: ('f', f2b(10.0 + pmove)), 0xFFFF9168: ('f', f2b(10.0)),
                 0xFFFF92A0: ('f', f2b(10.0)), 0xFFFF92A4: ('f', f2b(10.0)),
                 0xFFFF916C: ('f', f2b(10.0)), 0xFFFF9170: ('f', f2b(10.0)),
                 0xFFFF9280: ('f', f2b(40.0)), 0xFFFF9284: ('f', f2b(40.0)), 0xFFFF9288: ('f', f2b(40.0)),
                 0xFFFF928C: ('f', f2b(40.0)), 0xFFFF91C4: ('f', f2b(duty0)), 0xFFFF91C8: ('f', f2b(40.0)),
                 0xFFFF91E0: ('f', ONE), 0xFFFF91E4: ('f', ONE), 0xFFFF91F9: ('b', 1), 0xFFFF92A8: ('w', cnt),
                 0xFFFF9294: ('b', prior)}
        e, r = run(REAL, 0x062F08, cells)
        assert r == 'return'
        tick('hold_sticky')
        return e.read_u8(0xFFFF9294), 0xFFFF9294 in written(e), 0xFFFF9280 in written(e)
    assert go(1) == (1, False, False)                    # steady, count > 63, no step: KEPT at 1
    assert go(0) == (0, False, False)
    assert go(0, duty0=41.0) == (1, True, True)          # a step on channel 0 sets it
    assert go(1, duty0=41.0, pmove=3.0) == (1, False, False)   # position moving: no step, still kept
    assert go(1, cnt=62) == (0, True, False)             # count 63 is not > 63: cleared
    assert go(1, cnt=63) == (1, False, False)            # count 64: the learning arm, no step, kept
    assert go(1, steady=False) == (0, True, False)       # not steady: cleared
    print(f'check_hold_sticky: {COUNT["hold_sticky"]} cases; [9294] stays 1 across steady passes without a step')


LATCH = dict(b54=0xFFFF6454, b55=0xFFFF6455, b56=0xFFFF6456, b57=0xFFFF6457, raw0=0xFFFF6440, off0=0xFFFF6444,
             raw1=0xFFFF644C, off1=0xFFFF6450, out0=0xFFFF643C, out1=0xFFFF6448)
A_4130, A_ADC0, A_ADC1 = 0xFFFF4130, 0xFFFF4048, 0xFFFF404A


def model_0207FA(img, s, volt, w0, w1):
    """s: state by LATCH key (bytes as ints, floats as bits).  Returns (out, new state)."""
    cf = lambda a: U32(img, a)                                   # noqa: E731
    sx = lambda b: b | 0xFFFFFF00 if b & 0x80 else b             # noqa: E731  (mov.b loads sign-extend)
    K, LO, HI, HALF, DIV = cf(0x0209AC), cf(0x0209C0), cf(0x0209BC), cf(0x0209CC), cf(0x0209D4)
    n = dict(s)
    out = {}
    if not gt(cf(0x0C33C8), volt):                               # 020814: T = [0C33C8] > [4130]; bt skips the set
        n['b56'] = 1
        out[LATCH['b56']] = ('b', 1)
    elif gt(cf(0x0C33C4), volt):                                 # 020822: T = [0C33C4] > [4130]; bf keeps
        n['b56'] = 0
        out[LATCH['b56']] = ('b', 0)
    v0 = rz('*', f2b(float(w0)), K)                              # 0x0BE598: fr5 (0) + fr4 * raw; exact here
    v1 = rz('*', f2b(float(w1)), K)
    n['b54'] = 0 if n['b56'] == 0 else min(s['b54'] + 1, 0xFF)   # 020850..020862 (0x0BE53C)
    out[LATCH['b54']] = ('b', n['b54'])
    lim = sx(img[0x0C303C])
    if s['b55'] == 0 and not sx(n['b54']) > lim:                 # 020864..020872 (cmp/hi r2,r0: r0 > r2)
        n['raw0'], n['raw1'] = clamp(v0, LO, HI), clamp(v1, LO, HI)
        out[LATCH['raw0']], out[LATCH['raw1']] = ('f', n['raw0']), ('f', n['raw1'])
        o0, o1 = s['off0'], s['off1']
        if s['b57'] == 0:                                        # the first learning pass seeds the offsets
            o0, o1 = n['raw0'], n['raw1']
            n['b57'] = 1
            out[LATCH['b57']] = ('b', 1)
        n['off0'] = clamp(lag(n['raw0'], o0, HALF, K), LO, HI)
        n['off1'] = clamp(lag(n['raw1'], o1, HALF, K), LO, HI)
        out[LATCH['off0']], out[LATCH['off1']] = ('f', n['off0']), ('f', n['off1'])
    if sx(n['b54']) >= lim:                                      # 020906..020912 (cmp/hs r2,r0: r0 >= r2)
        n['b55'] = 1
        out[LATCH['b55']] = ('b', 1)
    if n['b55'] == 1:                                            # 020914..020970
        n['out0'] = fmax(rz('/', rz('-', v0, clamp(n['off0'], LO, HI)), DIV), ZERO)
        n['out1'] = fmax(rz('/', rz('-', v1, clamp(n['off1'], LO, HI)), DIV), ZERO)
    else:                                                        # 020972..02097C
        n['out0'] = n['out1'] = ZERO
    out[LATCH['out0']], out[LATCH['out1']] = ('f', n['out0']), ('f', n['out1'])
    return out, n


def check_latch_6455():
    rng = random.Random(6455)
    for img in (REAL, STOCK, E19):
        assert img[0x0C303C] == 10 and b2f(U32(img, 0x0C33C4)) == 8.5 and b2f(U32(img, 0x0C33C8)) == 9.0
    assert abs(b2f(U32(REAL, 0x0209AC)) * 65536.0 - 5.0) < 1e-9 and b2f(U32(REAL, 0x0209D4)) == 2.25
    assert U32(REAL, 0x049D48) == 0x000207D0                      # the third call of 0x049BA4 (049BC0 / 049BC2)

    def start(e, s):
        for k, a in LATCH.items():
            (e.ram_u8 if k[0] == 'b' else e.ram_u32)(a, s[k])

    # (a) random single passes from random states, bit for bit, exact write set
    for name, img in (('REAL', REAL), ('STOCK', STOCK)):
        for _ in range(1500):
            s = dict(b54=rng.choice([0, 1, 8, 9, 10, 11, 0x7F, 0x80, 0xFE, 0xFF]), b55=rng.choice([0, 0, 1, 2]),
                     b56=rng.choice([0, 1]), b57=rng.choice([0, 1]),
                     raw0=f2b(rng.uniform(0.0, 0.6)), off0=f2b(rng.choice([0.0, 0.05, 0.3, 0.55, 0.7])),
                     raw1=f2b(rng.uniform(0.0, 0.6)), off1=f2b(rng.choice([0.02, 0.25, 0.6])),
                     out0=f2b(3.0), out1=f2b(4.0))
            volt = f2b(rng.choice([0.0, 8.4, 8.5, 8.7, 8.99, 9.0, 12.0, 14.2]))
            w0, w1 = rng.choice([0, 400, 3932, 7000, 15000, 40000, 65535]), rng.randrange(0, 65536)
            e = new_emu(img)
            start(e, s)
            poke(e, {A_4130: ('f', volt), A_ADC0: ('w', w0), A_ADC1: ('w', w1)})
            e.uninit_reads.clear()
            assert e.call(0x0207FA) == 'return'
            assert not e.uninit_reads
            out, n = model_0207FA(img, s, volt, w0, w1)
            expect(e, out, f'latch {name}')
            if s['b55'] != 0:
                assert LATCH['b55'] not in written(e) or e.read_u8(LATCH['b55']) == 1   # never cleared here
            tick('latch')
    # (b) the sequence from the reset state (RAM 0xFFFF4000.. is zero-filled at every reset, item 117)
    def sequence(volts, adc):
        e = new_emu(REAL)
        s = {k: 0 for k in LATCH}
        start(e, s)
        hist = []
        for i, v in enumerate(volts):
            w0, w1 = adc(i + 1)
            poke(e, {A_4130: ('f', f2b(v)), A_ADC0: ('w', w0), A_ADC1: ('w', w1)})
            e.steps = 0
            e.writes.clear()
            assert e.call(0x0207FA) == 'return'
            out, s = model_0207FA(REAL, s, f2b(v), w0, w1)
            expect(e, out, 'latch sequence')
            hist.append(dict(s))
            tick('latch')
        return hist
    V2W = lambda v: int(v / 5.0 * 65536)                          # noqa: E731
    h = sequence([13.8] * 14, lambda i: (V2W(0.30), V2W(0.25)) if i < 12 else (V2W(1.20), V2W(0.70)))
    assert [x['b55'] for x in h] == [0] * 9 + [1] * 5, 'set on the pass the counter reaches [0C303C] = 10'
    assert [x['b54'] for x in h] == list(range(1, 15))
    assert all(x['out0'] == ZERO for x in h[:9]) and abs(b2f(h[11]['out0']) - 0.9 / 2.25) < 1e-4
    assert abs(b2f(h[11]['out1']) - 0.45 / 2.25) < 1e-4 and abs(b2f(h[-1]['off0']) - 0.30) < 1e-4
    assert h[11]['off0'] == h[9]['off0'], 'the offsets stop moving once the latch is set'
    h = sequence([5.0] * 300, lambda i: (V2W(0.30), V2W(0.25)))
    assert all(x['b55'] == 0 and x['b54'] == 0 and x['out0'] == ZERO for x in h)
    assert abs(b2f(h[-1]['off0']) - 0.30) < 1e-4, 'the offsets are learned even while the voltage flag is clear'
    h = sequence([13.8] * 5 + [8.4] * 3 + [8.7] * 2 + [9.0] * 12, lambda i: (V2W(0.30), V2W(0.25)))
    assert [x['b56'] for x in h] == [1] * 5 + [0] * 5 + [1] * 12
    assert [x['b54'] for x in h][:11] == [1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 1], 'the counter restarts from 0'
    assert [x['b55'] for x in h] == [0] * 19 + [1] * 3
    h = sequence([13.8] * 12 + [5.0] * 8, lambda i: (V2W(0.30), V2W(0.25)))
    assert [x['b55'] for x in h] == [0] * 9 + [1] * 11, 'ONE-WAY: a later low voltage does not clear it'
    # (c) the init 0x0207D4 (caller 0x047C40) applies the same hysteresis to [6456] and writes nothing else
    for v, prior, want in ((9.0, 0, 1), (8.99, 0, 0), (8.99, 1, 1), (8.5, 1, 1), (8.49, 1, 0)):
        e, r = run(REAL, 0x0207D4, {A_4130: ('f', f2b(v)), LATCH['b56']: ('b', prior)})
        assert e.read_u8(LATCH['b56']) == want and written(e) <= {LATCH['b56']}
        tick('latch')
    # (d) the only byte store to [6455] in the function is the constant 1 at 020912
    assert U16(REAL, 0x020910) == 0xE001 and U16(REAL, 0x020912) == 0xC019
    print(f'check_latch_6455: {COUNT["latch"]} cases; [6455] = 1 from the 10th pass with [4130] >= 9.0, never cleared; '
          f'[643C] = max((ADC * 5 / 65536 - offset) / 2.25, 0)')


def check_start_6368():
    """0x01F97C: [6364] = [4128] (or 20.0 when 0x0297C0() != 0); [6368] = [6364] only while byte [726C] == 1."""
    for crank, code, want64, wr in ((1, 0, 35.0, True), (1, 1, 20.0, True), (0, 0, 35.0, False), (0, 1, 20.0, False),
                                    (2, 0, 35.0, False)):
        e, r = run(REAL, 0x01F97C, {A_CRANK: ('b', crank), A_CODE2: ('b', code), 0xFFFF4128: ('f', f2b(35.0)),
                                    A_IAT: ('f', f2b(-1.0)), 0xFFFF6368: ('f', f2b(-2.0)),
                                    0xFFFF636C: ('f', ONE), 0xFFFF6370: ('f', ONE), 0xFFFF4060: ('w', 0x8000)})
        assert r == 'return' and not e.uninit_reads
        assert e.read_f32(A_IAT) == want64
        assert (0xFFFF6368 in written(e)) == wr
        assert e.read_f32(0xFFFF6368) == (want64 if wr else -2.0)
        tick('start6368')
    e, r = run(REAL, 0x01FA16, {0xFFFF4128: ('f', f2b(35.0)), 0xFFFF4060: ('w', 0x8000)})   # init
    assert e.read_f32(0xFFFF6368) == 35.0 and e.read_f32(A_IAT) == 35.0
    tick('start6368')
    print(f'check_start_6368: {COUNT["start6368"]} cases; [6368] is rewritten only while [726C] == 1')


def check_override():
    """The driver's override behind byte [43F8 + ch]: 0x00BEB4 starts it, 0x00C3DA steps it, 0x00BF04 ends it."""
    rows = [[U32(REAL, 0x011B04 + 20 * ch + 4 * i) for i in range(5)] for ch in range(4)]
    assert rows[0] == rows[1] == [0x0D8B00, 0x0D8B04, 0x0D8A36, 0x0D8A35, 0x0C00D0]
    assert rows[2] == rows[3] == [0x0C010C, 0x0C0108, 0x0D8A36, 0x0D8A35, 0x0C00D0]
    hi, lo = U32(REAL, 0x0D8B00), U32(REAL, 0x0D8B04)
    assert b2f(hi) == 95.0 and abs(b2f(lo) - 9.36) < 1e-5 and REAL[0x0D8A36] == 3 and REAL[0x0D8A35] == 3
    assert REAL[0x0C00D0] == 5
    PER = 0x4000
    word = lambda frac: ((int(b2f(rz('*', frac, f2b(65536.0)))) * PER) >> 16) & 0xFFFF   # noqa: E731
    f_hi, f_lo = rz('/', hi, f2b(100.0)), rz('/', lo, f2b(100.0))
    for ch in (0, 1):
        reg = 0xFFFFF510 + 2 * ch
        e = new_emu(REAL)
        for a in range(0xFFFF43BC, 0xFFFF43FC, 4):
            e.ram_u32(a, 0)
        for i in range(4):
            e.ram_u16(0xFFFF4434 + 2 * i, PER)
        req = f2b(0.40)
        e.ram_u32(0xFFFF43DC + 4 * ch, req)
        # not blocked: 0x00BF04 does nothing, 0x00C3DA does nothing
        for fn in (0x00BF04, 0x00C3DA):
            e.steps = 0
            assert e.call(fn, regs={4: ch}) == 'return' and not e.periph and not written(e)
        # 0x00BEB4(ch): block byte 1, three counters 0, the first fixed fraction sent
        e.steps = 0
        assert e.call(0x00BEB4, regs={4: ch}) == 'return'
        assert e.read_u8(0xFFFF43F8 + ch) == 1 and e.periph == [(reg, 2, word(f_hi))]
        assert e.read_u32(0xFFFF43BC + 4 * ch) == f_hi
        # while blocked 0x00BE74 records the request and sends nothing
        e.periph.clear()
        e.steps = 0
        e.FR[4] = f2b(0.5)
        assert e.call(0x00BE74, regs={4: ch}) == 'return'
        assert not e.periph and e.read_u32(0xFFFF43DC + 4 * ch) == f2b(0.5)
        # 0x00C3DA per call: 3 calls high, 3 calls low, five cycles, then the request and the release
        sent = []
        for k in range(1, 40):
            e.periph.clear()
            e.steps = 0
            assert e.call(0x00C3DA) == 'return'
            for a, n_, v in e.periph:
                assert (a, n_) == (reg, 2)
                sent.append((k, v))
            if e.read_u8(0xFFFF43F8 + ch) == 0:
                break
        want = []
        for cyc in range(5):
            want.append((4 + 6 * cyc, word(f_lo)))
            want.append((7 + 6 * cyc, word(f_hi) if cyc < 4 else word(f2b(0.5))))
        assert sent == want, (sent, want)
        assert k == 31 and e.read_u8(0xFFFF43F8 + ch) == 0
        # 0x00BF04(ch) ends an override at once: byte 0 and the stored request sent
        e.steps = 0
        assert e.call(0x00BEB4, regs={4: ch}) == 'return'
        e.periph.clear()
        e.steps = 0
        assert e.call(0x00BF04, regs={4: ch}) == 'return'
        assert e.read_u8(0xFFFF43F8 + ch) == 0 and e.periph == [(reg, 2, word(f2b(0.5)))]
        tick('override')
    # no reference to 0x00BEB4 exists: no aligned or unaligned long, and no bsr / bra that lands on it
    assert not [a for a in range(0, len(REAL) - 3, 2) if U32(REAL, a) == 0x0000BEB4]
    for pc in range(0x00BEB4 - 4100, 0x00BEB4 + 4100, 2):
        w = U16(REAL, pc)
        if (w >> 12) in (0xA, 0xB):
            d = (w & 0xFFF) - (0x1000 if w & 0x800 else 0)
            assert pc + 4 + 2 * d != 0x00BEB4
    assert U32(REAL, 0x00E668) == 0x0000C370 and U32(REAL, 0x00E664) == 0x00049BA4
    print(f'check_override: {COUNT["override"]} channels; 0x00BEB4 -> 95 % / 9.36 % x 5 cycles of 3 + 3 calls of '
          f'0x00C3DA, release on call 31; no reference to 0x00BEB4 in the image')


def check_getter_table():
    """C42.  The getter table at 0x06423C has 848 entries (bound word 0x0350 at 0x09A4DA), not 497."""
    T, N = 0x06423C, 848
    for img in (REAL, STOCK):
        assert U16(img, 0x09A4DA) == N and U32(img, 0x09A4E4) == T
    # 20.19c (patched handler): 09A414 mov.w @(0x09A4DA),r8; 09A45A cmp/hs r8,r1 (T when index >= 848);
    # 09A45C bt -> reject; 09A45E mov.l @(0x09A4E4),r5; 09A464 mov.l @(r0,r5),r6; 09A466 jsr @r6.
    assert [U16(REAL, a) for a in (0x09A414, 0x09A45A, 0x09A45C, 0x09A45E, 0x09A464, 0x09A466)] == \
        [0x9861, 0x3182, 0x890A, 0xD521, 0x065E, 0x460B]
    assert U16(STOCK, 0x09A41C) == 0x985D and U16(STOCK, 0x09A450) == 0x3182     # the same pair in stock
    ents = [U32(REAL, T + 4 * i) for i in range(N)]
    assert ents == [U32(STOCK, T + 4 * i) for i in range(N)]
    assert T + 4 * N == 0x064F7C and all(0x05D1CA <= v <= 0x05E75E and v % 2 == 0 for v in ents)
    assert len(set(ents)) == 191
    default = max(set(ents), key=ents.count)
    nd = [i for i, v in enumerate(ents) if v != default]
    assert default == 0x05D1D0 and len(nd) == 362 and sum(1 for i in nd if i >= 497) == 56 and max(nd) == 0x2C3
    target_cells_ = set(range(0xFFFF9230, 0xFFFF9258))             # [9230] .. [9254], every byte
    cam_readers = {}
    for fn in sorted(set(ents)):
        e = new_emu(REAL)
        assert e.call(fn, max_steps=200000) == 'return'
        rd = set(e.uninit_reads)
        assert not (rd & target_cells_), hex(fn)
        assert not [a for a in rd if 0xFFFF683C <= a < 0xFFFF688F], hex(fn)   # audit: nor the packed copies
        cam = sorted(set(a & ~3 for a in rd if 0xFFFF9124 <= a < 0xFFFF9320))
        if cam:
            cam_readers[fn] = cam
        tick('getter_table')
    assert cam_readers == {0x05D6A2: [0xFFFF9164], 0x05D6B8: [0xFFFF9168], 0x05D6CE: [0xFFFF91C4],
                           0x05D6E4: [0xFFFF91C8]}
    # the literals of the cam block inside the getters' pools
    lits = sorted(U32(REAL, a) for a in range(0x05D000, 0x05E900, 4) if 0xFFFF9124 <= U32(REAL, a) < 0xFFFF9320)
    assert lits == [0xFFFF9164, 0xFFFF9168, 0xFFFF91C4, 0xFFFF91C8]
    # the table that follows at 0x064F7C (848 more longs, referenced from 0x05F800 / 0x09A73C): 33 distinct
    # functions 0x05E764 .. 0x05E8D0; none reads a cam-block cell either
    T2 = 0x064F7C
    ents2 = [U32(REAL, T2 + 4 * i) for i in range(N)]
    assert len(set(ents2)) == 33 and min(ents2) == 0x05E764 and max(ents2) == 0x05E8D0
    assert U32(REAL, T2 + 4 * N) == 0x00010203
    for fn in sorted(set(ents2)):
        e = new_emu(REAL)
        assert e.call(fn, max_steps=200000) == 'return'
        assert not [a for a in e.uninit_reads if 0xFFFF9124 <= a < 0xFFFF9320], hex(fn)
        assert not [a for a in e.uninit_reads if 0xFFFF683C <= a < 0xFFFF688F], hex(fn)
        tick('getter_table')
    print(f'check_getter_table: {N} entries, {len(set(ents))} distinct getters run; the only cam-block cells any of '
          f'them reads are [9164] [9168] [91C4] [91C8]; {len(nd)} non-default entries, 56 at index >= 497; '
          f'the 33 functions of the second table at 0x064F7C read none')


# ================================================================== AUDIT (2026-11-29, fourth pass)
def _dbl_interp2(img, rec, a4, a8):
    """Bilinear interpolation in Python doubles from desc_types.read_table: a4 on the +4 axis, a8 on the +8 axis."""
    t = DT.read_table(img, rec)
    ay, ax, v = t['axes']['y'], t['axes']['x'], t['values']

    def frac(axis, x):
        if not x > axis[0]:
            return 0, 0.0
        if x >= axis[-1]:
            return len(axis) - 2, 1.0
        i = max(k for k in range(len(axis) - 1) if axis[k] <= x)
        return i, (x - axis[i]) / (axis[i + 1] - axis[i])
    iy, ty = frac(ay, a4)
    ix, tx = frac(ax, a8)
    lo = v[ix][iy] + ty * (v[ix][iy + 1] - v[ix][iy])
    hi = v[ix + 1][iy] + ty * (v[ix + 1][iy + 1] - v[ix + 1][iy])
    return lo + tx * (hi - lo)


def check_audit_core():
    """AUDIT.  0x06291E -> 0x062C42 / 0x062B10 -> 0x062BB8 on the UNMODIFIED images against a second model written
    in Python doubles from an independent reading of the listing (no shared code with model_target), on random
    CONTINUOUS load / rpm / weight inputs (check_target uses a grid).  Compared to 2e-4, never to the last bit."""
    F = lambda img, a: b2f(U32(img, a))                                   # noqa: E731
    eps = b2f(U32(REAL, 0x062E4C))
    cells_f = [0xFFFF9230, 0xFFFF9234, 0xFFFF9238, 0xFFFF923C, 0xFFFF9240, 0xFFFF9244, 0xFFFF9248, 0xFFFF924C,
               0xFFFF9250, 0xFFFF9254, 0xFFFF925C, 0xFFFF9260, 0xFFFF9264, 0xFFFF9268, 0xFFFF926C, 0xFFFF9270]

    def lag_(new, old, k):
        r = new + (1.0 - k) * (old - new)
        return new if eps > abs(new - r) else r

    def close(a, b):
        return abs(a - b) <= 2e-4 * max(1.0, abs(a), abs(b))

    rng = random.Random(77123)
    arms = {}
    for name, img in (('REAL', REAL), ('STOCK', STOCK), ('E19', E19)):
        assert img[0x0D9E5E] == 0
        for i in range(500):
            c = dict(t0=rng.uniform(-40, 130), iat=rng.uniform(-40, 130),
                     v=rng.choice([0.0, 0.0, 2.0, 3.99, 4.0, 50.0, 299.9, 300.0, 310.0]), ect=rng.uniform(-40, 120),
                     load=rng.uniform(0.0, 4.5), n=rng.choice([rng.uniform(0, 7000), rng.uniform(7900, 8300)]),
                     w=rng.choice([0.0, 1.0, rng.random(), rng.random()]), tc=rng.uniform(-40, 120),
                     rel=rng.choice([0, 1, 1, 2, 255]), g=rng.choice([0, 1, 1, 2]), c1=rng.choice([0, 0, 0, 5]),
                     c2=rng.choice([0, 0, 0, 1]), crank=rng.choice([0, 0, 0, 0, 1, 2]),
                     en=rng.choice([1, 1, 1, 1, 0, 2, 255]), b58=rng.choice([0, 0, 1, 2]), b59=rng.choice([0, 0, 1, 2]),
                     b5a=rng.choice([0, 1, 1, 2]), b7c=rng.choice([0, 1, 2]),
                     c67=rng.choice([0, 124, 1249, 1250, 40000, 65535]))
            if i % 5 == 0:
                c['t0'] = c['iat'] = rng.uniform(118, 125)
            if i % 25 == 3:                           # the special arm, at 8050 rpm with the byte already 1
                c.update(rel=1, g=1, t0=120.0, iat=121.0, v=2.0, n=8050.0, c67=1250, b5a=1, c1=0, c2=0, crank=0,
                         en=1, b7c=1)
            st = {a: rng.uniform(0, 40) for a in cells_f}
            cells = {A_T0: ('f', f2b(c['t0'])), A_IAT: ('f', f2b(c['iat'])), A_V: ('f', f2b(c['v'])),
                     A_ECT: ('f', f2b(c['ect'])), A_LOAD: ('f', f2b(c['load'])), A_N: ('f', f2b(c['n'])),
                     A_B: ('f', f2b(c['w'])), A_TC: ('f', f2b(c['tc'])), A_6354: ('f', ONE), A_62DC: ('f', ONE),
                     A_682C: ('f', ONE), A_C: ('w', c['c67']), A_PED: ('b', c['rel']), A_G: ('b', c['g']),
                     A_CODE1: ('b', c['c1']), A_CODE2: ('b', c['c2']), A_CRANK: ('b', c['crank']),
                     0xFFFF9126: ('b', c['en']), 0xFFFF9258: ('b', c['b58']), 0xFFFF9259: ('b', c['b59']),
                     0xFFFF925A: ('b', c['b5a']), 0xFFFF927C: ('b', c['b7c'])}
            cells.update({a: ('f', f2b(x)) for a, x in st.items()})
            e, r = run(img, 0x06291E, cells)
            assert r == 'return' and not e.uninit_reads
            # ---- the second model
            o = {a: b2f(f2b(x)) for a, x in st.items()}
            c = {k: (b2f(f2b(x)) if isinstance(x, float) else x) for k, x in c.items()}
            b7c = c['b7c']
            arm = None
            if c['crank'] == 1 or c['en'] == 0:
                for a in cells_f[:7]:
                    o[a] = 0.0
                arm = 'zeroed'
            else:
                tmin = min(c['t0'], c['iat'])
                o[0xFFFF925C] = tmin
                o[0xFFFF9260] = b2f(luts(img).l1(REC_M, f2b(c['tc'])))
                if not F(img, 0x0D9EF8) > c['n']:
                    b7c = 1
                elif F(img, 0x0D9EF4) > c['n']:
                    b7c = 0
                if (c['rel'] == 1 and c['g'] == 1 and not F(img, 0x0D9EEC) > tmin and F(img, 0x0D9EF0) > c['v']
                        and b7c == 1 and c['c67'] >= U16(img, 0x0D9E66) and c['b5a'] == 1 and c['c1'] == 0
                        and c['c2'] == 0):
                    for a in (0xFFFF9248, 0xFFFF9244, 0xFFFF924C, 0xFFFF9240):
                        o[a] = F(img, 0x0D9F00)
                    arm = 'special'
                else:
                    if c['rel'] == 1 and F(img, 0x0D9EFC) > c['v']:
                        raw, arm = 0.0, 'released'
                    elif c['b58'] == 1:
                        raw, arm = F(img, 0x0D9F04), 'f9258'
                    elif c['b59'] == 1:
                        raw, arm = 0.0, 'f9259'
                    else:
                        cr = _dbl_interp2(img, REC_C, c['load'], c['n'])
                        nc = _dbl_interp2(img, REC_NC, c['load'], c['n'])
                        ad = _dbl_interp2(img, REC_ADD, c['load'], c['n'])
                        wt = b2f(luts(img).l1(REC_W, f2b(c['ect'])))
                        o[0xFFFF9264], o[0xFFFF9268], o[0xFFFF926C], o[0xFFFF9270] = cr, nc, ad, wt
                        raw, arm = max(c['w'] * nc + (1.0 - c['w']) * cr + ad * wt, 0.0), 'map'
                    o[0xFFFF9240] = raw
                    o[0xFFFF924C] = o[0xFFFF9244] = o[0xFFFF9248] = raw * o[0xFFFF9260] + F(img, 0x0D9F08)
                o[0xFFFF9250] = o[0xFFFF9244] * F(img, 0x0D9ED0) + F(img, 0x0D9ED4)
                o[0xFFFF9254] = o[0xFFFF9248] * F(img, 0x0D9ED8) + F(img, 0x0D9EDC)
                o[0xFFFF9230] = lag_(o[0xFFFF9250], o[0xFFFF9230], F(img, 0x0D9EE0))
                o[0xFFFF9234] = lag_(o[0xFFFF9254], o[0xFFFF9234], F(img, 0x0D9EE4))
                o[0xFFFF9238] = lag_(o[0xFFFF9230], o[0xFFFF9238], F(img, 0x0D9EE8))
                o[0xFFFF923C] = lag_(o[0xFFFF9234], o[0xFFFF923C], F(img, 0x0D9EE8))
            for a in cells_f:
                assert close(e.read_f32(a), o[a]), (name, i, hex(a), e.read_f32(a), o[a], arm)
            assert e.read_u8(0xFFFF927C) == b7c
            allowed = set(x for a in cells_f for x in range(a, a + 4)) | {0xFFFF927C}
            assert written(e) <= allowed
            if arm == 'map':                          # the tuned maps are equal: the weight moves nothing but rounding
                if name != 'STOCK':
                    assert close(o[0xFFFF9264], o[0xFFFF9268]) and abs(e.read_f32(0xFFFF9244) - max(o[0xFFFF9264], 0.0)) < 1e-4
                # as shipped the first lag is an identity: [9230] == [9244] exactly
                assert e.read_u32(0xFFFF9230) == e.read_u32(0xFFFF9244) and e.read_u32(0xFFFF9234) == e.read_u32(0xFFFF9248)
            arms[arm] = arms.get(arm, 0) + 1
            tick('audit_core')
    assert set(arms) == {'zeroed', 'special', 'released', 'f9258', 'f9259', 'map'}, arms
    print(f'check_audit_core: {COUNT["audit_core"]} random cases on the unmodified REAL / STOCK / E19 against a second, '
          f'double-precision model; arms {arms}')


def check_ext_weight():
    """AUDIT.  0x03FFD6 (caller 0x04AA58): a reader of [9230] [9234] [9164] [9168] and byte [91F9] outside the block.
    f32 [7F3C] := 1.0 while byte [971B] != 0; else, when none of the four cells is below [0D2B18] and [91F9] == 1,
    := max([7F3C] - [0D2B1C], 0); else not written."""
    pat = bytearray(REAL)
    pat[0x0D2B18:0x0D2B1C] = struct.pack('>f', 5.0)
    pat[0x0D2B1C:0x0D2B20] = struct.pack('>f', 0.25)
    pat = bytes(pat)
    rng = random.Random(9090)
    for name, img in (('REAL', REAL), ('STOCK', STOCK), ('E19', E19), ('PATCHED', pat)):
        thr, step = U32(img, 0x0D2B18), U32(img, 0x0D2B1C)
        if name != 'PATCHED':
            assert (thr, step) == (ZERO, ONE)
        for i in range(400):
            v = [f2b(rng.choice([0.0, 0.0, 4.99, 5.0, 12.5, 30.0, -0.5, -0.0])) for _ in range(4)]
            code, act = rng.choice([0, 0, 0, 1, 0x80]), rng.choice([0, 1, 1, 1, 2])
            old = f2b(rng.choice([0.0, 0.1, 0.25, 0.6, 1.0]))
            cells = {0xFFFF9230: ('f', v[0]), 0xFFFF9234: ('f', v[1]), 0xFFFF9164: ('f', v[2]), 0xFFFF9168: ('f', v[3]),
                     0xFFFF91F9: ('b', act), 0xFFFF971B: ('b', code), 0xFFFF7F3C: ('f', old)}
            e, r = run(img, 0x03FFD6, cells)
            assert r == 'return' and not e.uninit_reads
            if code != 0:
                want, wr = ONE, True
            elif not any(gt(thr, x) for x in v) and act == 1:
                want, wr = fmax(rz('-', old, step), ZERO), True
            else:
                want, wr = old, False
            assert e.read_u32(0xFFFF7F3C) == want, (name, i)
            assert written(e) == (set(range(0xFFFF7F3C, 0xFFFF7F40)) if wr else set()), (name, i)
            tick('ext_weight')
    # as shipped: from 1.0 it is 0.0 after ONE call with the terms active and the cells >= 0, and stays there
    e = new_emu(REAL)
    poke(e, {0xFFFF9230: ('f', f2b(10.75)), 0xFFFF9234: ('f', f2b(10.75)), 0xFFFF9164: ('f', ZERO),
             0xFFFF9168: ('f', ZERO), 0xFFFF91F9: ('b', 0), 0xFFFF971B: ('b', 0), 0xFFFF7F3C: ('f', ONE)})
    seq = []
    for act in (0, 0, 1, 1, 0, 1):
        e.ram_u8(0xFFFF91F9, act)
        assert e.call(0x03FFD6) == 'return'
        seq.append(e.read_f32(0xFFFF7F3C))
    assert seq == [1.0, 1.0, 0.0, 0.0, 0.0, 0.0], seq
    # the consumer's two table pairs (timing_bound_040AF6_trace.txt: [7F40] = P - max(P - R, 0) * [7F3C]) hold
    # the same bytes in all three bins, so the weight changes nothing as calibrated
    for img in (REAL, STOCK, E19):
        for p, q in ((0x0AE31C, 0x0AE354), (0x0AE338, 0x0AE370)):
            tp, tq = DT.read_table(img, p), DT.read_table(img, q)
            assert tp['axes'] == tq['axes'] and tp['values'] == tq['values']
    assert U32(REAL, 0x0AE31C + 12) == 0x0D4714 and U32(REAL, 0x0AE354 + 12) == 0x0D4A94
    assert U32(REAL, 0x0AE338 + 12) == 0x0D48D4 and U32(REAL, 0x0AE370 + 12) == 0x0D4C54
    print(f'check_ext_weight: {COUNT["ext_weight"]} cases; [7F3C] 1.0 -> 0.0 on the first call with [91F9] == 1 and stays; '
          f'Primary == Reference base-timing tables in all three bins')


def check_ext_snapshot():
    """AUDIT.  0x0243B6 (caller 0x0243AC, in 0x04A03E): bytes [6889] [688A] [688B] [688C] =
    clamp(trunc(x + 40 + 0.5), 0, 255) of [9164] [9168] [9230] [9234] (0x0BE5A8 with scale 1.0, offset -40.0)."""
    rng = random.Random(4711)
    for i in range(300):
        v = [rng.choice([0.0, 0.49, 0.5, 10.75, 29.9982, 215.0, 216.0, -40.0, -41.0, rng.uniform(0, 50)]) for _ in range(4)]
        e = new_emu(REAL)
        e.init[:] = b'\x01' * len(e.init)
        for a, x in zip((0xFFFF9164, 0xFFFF9168, 0xFFFF9230, 0xFFFF9234), v):
            e.ram_f32(a, x)
        assert e.call(0x0243B6) == 'return'
        for a, x in zip((0xFFFF6889, 0xFFFF688A, 0xFFFF688B, 0xFFFF688C), v):
            want = min(max(int(b2f(rz('+', rz('+', f2b(x), f2b(40.0)), f2b(0.5)))), 0), 255)
            assert e.read_u8(a) == want, (i, hex(a), x, e.read_u8(a), want)
        w = written(e)
        assert min(w) == 0xFFFF683C and max(w) == 0xFFFF688E and not [a for a in w if 0xFFFF9124 <= a < 0xFFFF9320]
        tick('ext_snapshot')
    # no long in the image points into the packed block except the packers' own two pool words
    hits = [a for a in range(0, len(REAL) - 3, 2) if 0xFFFF683C <= U32(REAL, a) < 0xFFFF6890]
    assert hits == [0x02463C, 0x024B78], [hex(a) for a in hits]
    print(f'check_ext_snapshot: {COUNT["ext_snapshot"]} cases; byte [688B] / [688C] = trunc(lagged target + 40.5), '
          f'[6889] / [688A] the same of the position')


def check_ext_dead_gates():
    """AUDIT.  Two readers of the position [9164] / [9168] whose position tests cannot pass as calibrated.
    0x04FB0A: byte [8732 + ch] := 1 when [0F8AE4] > position, := 0 when NOT ([0F8AE4] + [0F8AE8] > position);
              f32 [8580] = 1.0 when both bytes are 1 and [0F8ADC] <= [6350] <= [0F8AE0], else 0.0.
              [0F8AE4] = -1.0: a position (>= 0 by construction, 061998) never sets the bytes.
    0x02F2D8: bytes [72CB] / [72CC] := 1 when NOT ([0CBDD0] / [0CBDD8] > position), := 0 when [0CBDCC] /
              [0CBDD4] > position; all four thresholds are 1000.0."""
    for img in (REAL, STOCK, E19):
        assert [b2f(U32(img, a)) for a in (0x0F8ADC, 0x0F8AE0, 0x0F8AE4, 0x0F8AE8)] == [0.0, 120.0, -1.0, 6.0]
        assert [b2f(U32(img, a)) for a in (0x0CBDCC, 0x0CBDD0, 0x0CBDD4, 0x0CBDD8)] == [1000.0] * 4
    pat = bytearray(REAL)
    pat[0x0F8AE4:0x0F8AE8] = struct.pack('>f', 12.0)
    pat = bytes(pat)
    rng = random.Random(31337)
    for name, img in (('REAL', REAL), ('PATCHED', pat)):
        t_lo, t_hi, a_, h_ = (U32(img, a) for a in (0x0F8ADC, 0x0F8AE0, 0x0F8AE4, 0x0F8AE8))
        for i in range(600):
            p0, p1 = f2b(rng.choice([0.0, 5.0, 11.99, 12.0, 17.99, 18.0, 40.0, -2.0])), f2b(rng.uniform(0, 30))
            ect = f2b(rng.choice([-0.01, 0.0, 60.0, 120.0, 120.01]))
            b0, b1 = rng.choice([0, 1]), rng.choice([0, 1])
            cells = {0xFFFF9164: ('f', p0), 0xFFFF9168: ('f', p1), A_ECT: ('f', ect), 0xFFFF8732: ('b', b0),
                     0xFFFF8733: ('b', b1), 0xFFFF8580: ('f', f2b(7.0))}
            e, r = run(img, 0x04FB0A, cells)
            assert r == 'return' and not e.uninit_reads
            nb = []
            for p, b in ((p0, b0), (p1, b1)):
                if gt(a_, p):
                    b = 1
                elif not gt(rz('+', a_, h_), p):
                    b = 0
                nb.append(b)
            on = nb[0] == 1 and nb[1] == 1 and not gt(t_lo, ect) and not gt(ect, t_hi)
            assert (e.read_u8(0xFFFF8732), e.read_u8(0xFFFF8733)) == tuple(nb), (name, i)
            assert e.read_u32(0xFFFF8580) == (ONE if on else ZERO), (name, i)
            assert not [a for a in written(e) if 0xFFFF9124 <= a < 0xFFFF9320]
            if name == 'REAL' and b2f(p0) >= 0.0 and b0 == 0:
                assert nb[0] == 0 and e.read_u32(0xFFFF8580) == ZERO            # from the reset state it never turns on
            tick('ext_dead')
    # 0x02F2D8: positions 0 .. 150 never set [72CB] / [72CC]; an already-set byte is cleared
    for i in range(200):
        p0, p1 = rng.uniform(0, 150), rng.uniform(0, 150)
        b = rng.choice([0, 1])
        e = new_emu(REAL)
        e.init[:] = b'\x01' * len(e.init)
        e.ram_f32(0xFFFF9164, p0); e.ram_f32(0xFFFF9168, p1)
        e.ram_f32(0xFFFF64D8, rng.uniform(0, 100)); e.ram_f32(0xFFFF6624, rng.uniform(500, 7000))
        e.ram_f32(0xFFFF63F8, rng.uniform(0.2, 3.0)); e.ram_f32(0xFFFF6350, rng.uniform(-20, 110))
        e.ram_f32(0xFFFF90A8, rng.random())
        e.ram_u8(0xFFFF72CB, b); e.ram_u8(0xFFFF72CC, b)
        assert e.call(0x02F2D8) == 'return'
        assert e.read_u8(0xFFFF72CB) == 0 and e.read_u8(0xFFFF72CC) == 0
        assert not [a for a in written(e) if 0xFFFF9124 <= a < 0xFFFF9320]
        tick('ext_dead')
    print(f'check_ext_dead_gates: {COUNT["ext_dead"]} cases; [8580] stays 0.0 and [72CB] / [72CC] stay 0 for any position >= 0')


def check_period_word():
    """AUDIT.  0x00C33E (called in the endless loop of task 0, 0x00E1B0 at 00E236): the ROM word [0C00D2] goes to the
    peripheral words 0xFFFFF508 / F50A / F50C / F50E and to RAM words [4434] [4436] [4438] [443A] -- the factor
    0x00C51C multiplies the duty fraction by.  0x00C374 (0x00C36C, first call of the 16-tick event 0x00E534):
    words [4048] [404A] [404C] [404E] -> [43B4..43BA]; f32 [43CC + 4i] = max(word * [0C00C8] * (5 / 65536) +
    [0C00CC], 0)."""
    for img in (REAL, STOCK, E19):
        assert U16(img, 0x0C00D2) == 0x1A0A
        e = new_emu(img)
        assert e.call(0x00C33E) == 'return'
        assert e.periph == [(0xFFFFF508, 2, 0x1A0A), (0xFFFFF50A, 2, 0x1A0A), (0xFFFFF50C, 2, 0x1A0A),
                            (0xFFFFF50E, 2, 0x1A0A)], e.periph
        assert [e.read_u16(0xFFFF4434 + 2 * i) for i in range(4)] == [0x1A0A] * 4
        assert written(e) == set(range(0xFFFF4434, 0xFFFF443C)) and not e.uninit_reads
        tick('period')
    assert U32(REAL, 0x00E2D0) == 0x0000C33E and U16(REAL, 0x00E236) == 0x420B and U16(REAL, 0x00E276) == 0xAFA3
    # whole chain with the real period: 50 % -> trunc(0.5 * 65536) * 6666 >> 16 = 3333; 100 % -> 6666
    for duty, want in ((50.0, 3333), (100.0, 6666), (9.36, (int(9.36 / 100 * 65536) * 6666) >> 16)):
        e = new_emu(REAL)
        assert e.call(0x00C33E) == 'return'
        e.periph.clear()
        poke(e, {A_CRANK: ('b', 0), 0xFFFF65C2: ('b', 0), 0xFFFF65BD: ('b', 1), 0xFFFF970F: ('b', 0),
                 A_CODE1: ('b', 0), 0xFFFF972E: ('b', 0), 0xFFFF6455: ('b', 1), 0xFFFF91C4: ('f', f2b(duty)),
                 0xFFFF91C8: ('f', f2b(duty)), 0xFFFF92E0: ('f', ONE), 0xFFFF92E4: ('f', ONE),
                 0xFFFF43F8: ('b', 0), 0xFFFF43F9: ('b', 0)})
        assert e.call(0x062116) == 'return'
        assert e.periph == [(0xFFFFF510, 2, want), (0xFFFFF512, 2, want)], (duty, e.periph, want)
        tick('period')
    rng = random.Random(606)
    k, off = U32(REAL, 0x0C00C8), U32(REAL, 0x0C00CC)
    for i in range(200):
        ws = [rng.choice([0, 1, 3276, 0x4000, 0x8000, 0xFFFF, rng.randrange(65536)]) for _ in range(4)]
        e, r = run(REAL, 0x00C374, {0xFFFF4048 + 2 * j: ('w', w) for j, w in enumerate(ws)})
        assert r == 'return' and not e.uninit_reads
        out = {0xFFFF43B4 + 2 * j: ('w', w) for j, w in enumerate(ws)}
        for j, w in enumerate(ws):
            x = fmac(U32(REAL, 0x00C474), rz('*', f2b(float(w)), k), off)
            out[0xFFFF43CC + 4 * j] = ('f', ZERO if gt(ZERO, x) else x)
        expect(e, out, 'driver measurement')
        tick('period')
    assert U32(REAL, 0x00C474) == f2b(5.0 / 65536.0)
    print(f'check_period_word: {COUNT["period"]} cases; word [4434 + 2 ch] = ROM word [0C00D2] = 0x1A0A (6666) in all '
          f'three bins, also written to 0xFFFFF508 + 2 ch; 50 % duty -> register word 3333')


EXT_READERS = [(0x0243B6, 0x024834), (0x02F2D8, 0x02F494), (0x03FFD6, 0x04004A), (0x0448F4, 0x044CEA),
               (0x04FB0A, 0x04FB92), (0x051400, 0x05149A), (0x06E876, 0x06E8E0), (0x06E8E0, 0x06EA58),
               (0x06EA58, 0x06EBAE), (0x06EC64, 0x06ED56), (0x07267E, 0x0727F0), (0x0727F0, 0x0729B4),
               (0x09068A, 0x0906B2), (0x0906B2, 0x0906EE), (0x090966, 0x090A2C), (0x090A2C, 0x090A9A),
               (0x090B38, 0x090BE0), (0x090BE0, 0x090DC8), (0x0910D4, 0x09111A), (0x091128, 0x091156)]


def check_ext_readers():
    """AUDIT.  STATIC, not an emulation.  (a) Every long of the image in 0xFFFF9124 .. 0xFFFF9313 is a pool word of
    the block (0x061514 .. 0x063607), an entry of its pointer tables 0x066234 .. 0x0662C3, the unloaded pattern at
    0x0019EE, or is loaded by a mov.l inside one of the 20 readers above or the four SSM getters.  (b) In each
    reader, a linear pass over its census extent: a register loaded with such a literal is only ever used as
    the base of a LOAD until it is overwritten."""
    import re
    import sh2e_disasm as D
    lo, hi = 0xFFFF9124, 0xFFFF9314
    ext = EXT_READERS + [(0x05D6A2, 0x05D6FA)]
    n_out = 0
    for a in range(0, len(REAL) - 3, 2):
        if not lo <= U32(REAL, a) < hi:
            continue
        if 0x061514 <= a < 0x063608 or 0x066234 <= a < 0x0662C4:
            continue
        users = [pc for pc in range(max(0, a - 1024), a, 2)
                 if U16(REAL, pc) & 0xF000 == 0xD000 and ((pc + 4) & ~3) + (U16(REAL, pc) & 0xFF) * 4 == a]
        if not users:
            assert a == 0x0019EE, hex(a)
            continue
        assert all(any(s <= pc < e for s, e in ext) for pc in users), (hex(a), [hex(p) for p in users])
        n_out += 1
    loads = 0
    for s, e in EXT_READERS:
        reg = {}
        for pc in range(s, e, 2):
            w = U16(REAL, pc)
            if w & 0xF000 == 0xD000:
                n, v = (w >> 8) & 0xF, U32(REAL, ((pc + 4) & ~3) + (w & 0xFF) * 4)
                if lo <= v < hi:
                    reg[n] = v
                else:
                    reg.pop(n, None)
                continue
            txt = D.decode(w, pc)[0]
            ops = txt.split(None, 1)[1] if ' ' in txt else ''
            parts, depth, cur = [], 0, ''
            for ch in ops:                              # split at top-level commas: "fr8,@(r0,r6)" -> 2 operands
                depth += (ch == '(') - (ch == ')')
                if ch == ',' and depth == 0:
                    parts.append(cur)
                    cur = ''
                else:
                    cur += ch
            parts.append(cur)
            dst = parts[-1] if len(parts) > 1 else ''
            for n in list(reg):
                uses = [p for p in parts if p.startswith('@') and re.search(r'\br%d\b' % n, p)]
                if uses:
                    assert not (dst.startswith('@') and re.search(r'\br%d\b' % n, dst)), (hex(pc), txt)   # a store
                    loads += 1
            m = re.fullmatch(r'r(\d+)', dst)
            if m and int(m.group(1)) in reg:
                reg.pop(int(m.group(1)))
        tick('ext_readers')
    assert loads == 59, loads
    print(f'check_ext_readers: {COUNT["ext_readers"]} functions outside the block, {loads} loads through a cam-block '
          f'literal and no store; {n_out} pool words outside the block, each loaded only by them or the four getters')


def main():
    check_target()
    check_runner()
    check_gates()
    check_enable()
    check_position()
    check_feedback()
    check_kick()
    check_hold()
    check_duty()
    check_current()
    check_output()
    check_getters()
    check_maps()
    check_pass()
    check_baselearn()
    check_special_real()
    check_event_arg()
    check_kick_sign()
    check_hold_sticky()
    check_latch_6455()
    check_start_6368()
    check_override()
    check_getter_table()
    check_audit_core()
    check_ext_weight()
    check_ext_snapshot()
    check_ext_dead_gates()
    check_period_word()
    check_ext_readers()
    print('ALL CHECKS PASSED:', ', '.join(f'{k} {v}' for k, v in COUNT.items()))
    return 0


if __name__ == '__main__':
    sys.exit(main())
