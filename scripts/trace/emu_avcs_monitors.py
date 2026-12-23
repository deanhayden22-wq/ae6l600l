#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/avcs_monitors_trace.txt -- the three AVCS monitor families.

    python3 scripts/trace/emu_avcs_monitors.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

The ROM code runs in scripts/sh2e_emu.py and is compared with a Python model written from the bytes: the exact SET
of non-stack RAM bytes written, every written byte, and the DTC reports in order.  The model's thresholds are typed in
below (K), not read from the ROM, so a changed calibration would fail.

Stubs, and why:
  0x00317C / 0x003190   interrupt mask save / restore: writes SR, no arithmetic
  0x09ED90 / 0x09EDEC   DTC report set / clear, in sections A .. E only: they write the DTC store, which is not part of
                        the monitors.  The stub records (set or clear, record number).  Section F runs both for real.
  0x002EDC              section F only: the RTOS event post reached from 0x0A240C (writes SR)

  I  identity: code, pointer tables, calibration, DTC records of the three bins; the constants K against the bytes
  A  0x090930 whole call against the model, random and edge state, three bins
  B  0x06E7D8 whole call, the same
  C  0x072674 whole call, the same
  D  every threshold: one float below, equal, one float above; every counter one below / at its limit
  E  sequences from cleared state up to the report: how many calls each needs
  F  after the report: 0x09ED90 -> status arrays -> 0x028210 -> 0x061FEA (cam parked or not); what [AD44] rests on, with
     its "keep the old value" case; the kept test results and what blanks them
  G  the duty-window latch 0x061652 alone
  H  the same latch through the real cam control chain (map -> target -> error -> term -> hold -> duty -> latch).  The CAM is
     an assumption typed in here, not ROM: either it stands still, or it moves at 2 deg/s per % of duty away from its own
     hold duty, up to a stop.  Left out: the four functions after the duty (0x063550, 0x0634F2, 0x0633F8, 0x062116), which
     only turn it into a register value.  Runs in parallel worker processes.
  J  knock learning: what 0x045E96 / 0x0467F4 do to IAM and the FLKC records when [971B] is set or goes away
  M  what the cam maps of the three bins demand against the limits, also at equal load and rpm
  N  negative control: a one-word change of a threshold in a ROM copy must make the comparison fail
"""
import contextlib
import hashlib
import io
import os
import random
import struct
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from fractions import Fraction as Q

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402

BINS = {
    '20.19c': ('rom/AE5L600L 20g rev 20.19c.bin', '92cae8275cd4f9b473a3a9e36efe6449'),
    'stock': ('rom/ae5l600l.bin', 'a8ea39d447f977e270e27ee670243c88'),
    '20.19e': ('rom/AE5L600L 20g rev 20.19e.bin', '8218227088515ae8565b136be6377e73'),
}
ROMS = {}
for _k, (_p, _md5) in BINS.items():
    with open(os.path.join(REPO, _p), 'rb') as _f:
        _b = _f.read()
    assert hashlib.md5(_b).hexdigest() == _md5, f'wrong bin for {_k}'
    ROMS[_k] = _b
ROM = ROMS['20.19c']
T0 = time.time()
RNG = random.Random(20261223)
LO = E.RAM_LO
FAILS = []


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    """nearest float32 of a decimal number, as an exact Python float (test inputs)"""
    return struct.unpack('>f', struct.pack('>f', x))[0]


def cal(s):
    """a decimal calibration constant as the ROM holds it: rounded toward zero (1.07 is 3F88F5C2, not ..C3)"""
    return E.b2f(E.rz_bits(Q(str(s)))) if float(s) else 0.0


def step(x, n):
    """the float32 n steps above (n < 0: below) x"""
    b = struct.unpack('>i', struct.pack('>f', x))[0]
    if x == 0:
        return f32(1.5e-38) * (1 if n > 0 else -1)          # smallest normal: denormals read as 0
    return struct.unpack('>f', struct.pack('>i', b + (n if x > 0 else -n)))[0]


def rz(q):
    """exact rational -> float32 rounded toward zero, as the chip does"""
    return E.b2f(E.rz_bits(q)) if q else 0.0


def add(a, b): return rz(Q(a) + Q(b))
def sub(a, b): return rz(Q(a) - Q(b))
def div(a, b): return rz(Q(a) / Q(b))
def mac(a, b, c): return rz(Q(a) * Q(b) + Q(c))


# ------------------------------------------------------------------ calibration, typed in: address, format, value
CAL = [
    # monitor A, 0x090930
    ('ECT_MIN', 0x0C54B8, 'f', 60.0), ('RPM_MIN', 0x0C54BC, 'f', 1300.0), ('DTGT', 0x0C54C0, 'f', 1.07),
    ('ARM', 0x0C54C4, 'f', 8000.0), ('POS_MIN', 0x0C54C8, 'f', 27.0), ('E_LO', 0x0C54CC, 'f', -100.0),
    ('E_HI', 0x0C54D0, 'f', 100.0), ('TGT0', 0x0C54D4, 'f', 0.0), ('SP0', 0x0C54D8, 'f', 5300.0),
    ('SN0', 0x0C54DC, 'f', -5300.0), ('SP1', 0x0C54E0, 'f', 5300.0), ('SN1', 0x0C54E4, 'f', -5300.0),
    ('SP0T', 0x0C54E8, 'f', 3000.0), ('SN0T', 0x0C54EC, 'f', -3000.0), ('SP1T', 0x0C54F0, 'f', 3000.0),
    ('SN1T', 0x0C54F4, 'f', -3000.0), ('RPM_D', 0x0C54F8, 'f', 500.0),
    ('N_STEADY', 0x0C49BC, 'H', 47), ('N_FA', 0x0C49BE, 'H', 313), ('N_PA', 0x0C49C0, 'H', 16),
    ('N_SUM', 0x0C49C2, 'H', 313), ('N_SUMT', 0x0C49C4, 'H', 469),
    # monitor B, 0x06E7D8
    ('B_LAG', 0x0C54FC, 'f', 0.5), ('B_RLO', 0x0C5500, 'f', 600.0), ('B_RHI', 0x0C5504, 'f', 1000.0),
    ('B_RATE', 0x0C5508, 'f', 1.0), ('B_T1', 0x0C550C, 'f', 60.0), ('B_T2', 0x0C5510, 'f', 70.0),
    ('B_DEV', 0x0C5514, 'f', 8.5), ('B_LO0', 0x0C5518, 'f', 17.0), ('B_HI0', 0x0C551C, 'f', 55.0),
    ('B_LO1', 0x0C5520, 'f', 17.0), ('B_HI1', 0x0C5524, 'f', 55.0), ('B_SPR', 0x0C5528, 'f', 2.0),
    ('B_RSPR', 0x0C552C, 'f', 100.0),
    ('B_N67', 0x0C49C6, 'H', 59), ('B_NSW', 0x0C49C8, 'H', 375), ('B_NST', 0x0C49CA, 'H', 375),
    ('B_NDEV', 0x0C49CC, 'H', 2500), ('B_NABS', 0x0C49CE, 'H', 2500), ('B_NOK', 0x0C49D0, 'H', 125),
    ('B_NLRN', 0x0C49D2, 'H', 625),
    # monitor C, 0x072674
    ('C_HI', 0x0D8B2C, 'f', 99.61), ('C_I1', 0x0D8B30, 'f', 0.306), ('C_TOL', 0x0D8B34, 'f', 0.08),
    ('C_EMIN', 0x0D8B38, 'f', 0.14), ('C_LO', 0x0D8B3C, 'f', 0.39), ('C_I2', 0x0D8B40, 'f', 0.306),
    ('C_NF', 0x0D8A55, 'B', 125), ('C_NP', 0x0D8A56, 'B', 125), ('C_OFF', 0x0D9E5C, 'B', 0),
    ('INH_ALL', 0x0C474A, 'B', 0),
    # the hold-duty window latch 0x061652
    ('L_HI', 0x0D9F90, 'f', 56.0), ('L_LO', 0x0D9F94, 'f', 18.0), ('L_N', 0x0D9E6A, 'H', 438),
]
H_LEN = 92                                                   # passes from a latch trip to its end: 62 + 30 (sec_H)
K = type('K', (), {n: (cal(v) if f == 'f' else v) for n, _, f, v in CAL})
LSB = cal(0.00274658203125)                                  # 0x3B340000, a 16-bit angle count in degrees
INH75 = [81, 80, 187, 186, 90, 89, 88, 87, 185, 184]        # DTC records that stop monitor A
# DTC record -> (status slot, mask, code word)
DTC = {20: (0x0C, 0x04, 0x0011), 21: (0x0C, 0x08, 0x0021), 87: (0x2F, 0x10, 0x2093), 88: (0x2F, 0x20, 0x2092),
       89: (0x2F, 0x40, 0x2089), 90: (0x2F, 0x80, 0x2088), 116: (0x39, 0x40, 0x0018), 117: (0x39, 0x80, 0x0016)}


# ------------------------------------------------------------------ emulator and model memory
class Rig(E.Emu):
    def __init__(self, rom, ram=None, stub_dtc=True):
        super().__init__(rom)
        self.ev = []
        if ram is not None:
            self.ram[:] = ram
        self.init[:] = b'\x01' * len(self.init)
        self.stub(0x00317C, r0=0)
        self.stub(0x003190, r0=0)
        if stub_dtc:
            self.stub(0x09ED90, fn=lambda e: e.ev.append(('set', e.R[4])))
            self.stub(0x09EDEC, fn=lambda e: e.ev.append(('clr', e.R[4])))

    def go(self, entry, **kw):
        self.steps = 0
        self.writes.clear()
        self.ev = []
        self.call(entry, **kw)


class Mem:
    def __init__(self, ram):
        self.ram, self.w, self.ev = bytearray(ram), {}, []

    def _r(self, a, n):
        o = (0xFFFF0000 | a) - LO
        return int.from_bytes(self.ram[o:o + n], 'big')

    def _w(self, a, n, v):
        a |= 0xFFFF0000
        d = (v & ((1 << 8 * n) - 1)).to_bytes(n, 'big')
        self.ram[a - LO:a - LO + n] = d
        for i in range(n):
            self.w[a + i] = d[i]

    def b(self, a): return self._r(a, 1)
    def h(self, a): return self._r(a, 2)
    def f(self, a): return E.b2f(self._r(a, 4))
    def wb(self, a, v): self._w(a, 1, v)
    def wh(self, a, v): self._w(a, 2, v)
    def wl(self, a, v): self._w(a, 4, v)
    def wf(self, a, v): self._w(a, 4, E.f2b(v))

    def tick(self, a, n=2):
        """saturating counter + 1"""
        top = (1 << 8 * n) - 1
        self._w(a, n, min(self._r(a, n) + 1, top))

    def go(self, fn, *a):
        self.w, self.ev = {}, []
        fn(self, *a)


def pack16(v): return ((v & 0xFFFF) << 16) | (~v & 0xFFFF)
def pack8(v): return ((v & 0xFF) << 8) | (~v & 0xFF)


# ------------------------------------------------------------------ model of the shared gate 0x0582D2
def allowed(m, lst):
    """1 when no DTC record of the list has its bit in the kept array [3836 + 2 * slot]"""
    if K.INH_ALL:
        return True
    for k in lst:
        slot, mask = ROM[0x09A834 + 20 * k + 2], ROM[0x09A834 + 20 * k + 3]
        if m.b(0x3836 + 2 * slot) & mask:
            return False
    return True


# ------------------------------------------------------------------ model A: 0x090930
class BankA:
    def __init__(s, err, pos, tgt, prev, d, nfa, npa, cnt, sp, sn, lp, ln, fz, flags, dtc):
        s.err, s.pos, s.tgt, s.prev, s.d, s.nfa, s.npa, s.cnt, s.sp, s.sn, s.lp, s.ln = \
            err, pos, tgt, prev, d, nfa, npa, cnt, sp, sn, lp, ln
        s.fz, s.flags, s.dtc = fz, flags, dtc


A0 = BankA(0x91A4, 0x9164, 0x9244, 0xAC48, 0xAC08, 0xAC4C, 0xAC4E, 0xAC18, 0xAC40, 0xAC44, 0xAC10, 0xAC14,
           ((0x30E4, 0x30F4, 0x3104), (0x30EC, 0x30FC, 0x3108)), (0xAC1E, 0xAC1F, 0xAC20, 0xAC21), 20)
A1 = BankA(0x91A8, 0x9168, 0x9248, 0xAC58, 0xAC24, 0xAC5C, 0xAC5E, 0xAC34, 0xAC50, 0xAC54, 0xAC2C, 0xAC30,
           ((0x3114, 0x3124, 0x3134), (0x311C, 0x312C, 0x3138)), (0xAC3A, 0xAC3B, 0xAC3C, 0xAC3D), 21)


def freeze(x):
    x = div(x, 0.5)
    return int(max(-32768.0, min(32767.0, x))) & 0xFFFF


def m_A(m):
    rpm = m.f(0x6624)
    for k in (A0, A1):                                       # 0x091128
        t = m.f(k.tgt)
        if rpm >= K.RPM_D:
            m.wf(k.d, sub(t, m.f(k.prev)))
        m.wf(k.prev, t)
    if m.b(0x65F6) == 1:                                     # 0x090A2C
        m.wb(0xAC07, 0)
        m.wf(0xAC0C, 0.0)
        m.wf(0xAC28, 0.0)
    elif m.b(0xAC07) != 1 and m.b(0x91F9) == 1:
        s0, s1 = add(m.f(0xAC0C), m.f(0x9244)), add(m.f(0xAC28), m.f(0x9248))
        m.wf(0xAC0C, s0)
        m.wf(0xAC28, s1)
        if s0 >= K.ARM and s1 >= K.ARM:
            m.wb(0xAC07, 1)
    en = (m.b(0xAE09) == 1 and allowed(m, INH75) and m.f(0x6350) > K.ECT_MIN and rpm >= K.RPM_MIN     # 0x090966
          and m.b(0x91F9) == 1 and m.b(0xAC07) == 1)
    m.wb(0xAC05, 1 if en else 0)
    if en and abs(m.f(0xAC08)) < K.DTGT and abs(m.f(0xAC24)) < K.DTGT:
        if m.h(0xAC60) >= K.N_STEADY:
            m.wb(0xAC06, 1)
        m.tick(0xAC60)
    else:
        m.wb(0xAC06, 0)
        m.wh(0xAC60, 0)
    short = m.b(0x36F4) == 0xA5                              # 0x090E2A
    m.wh(0xAC00, K.N_SUMT if short else K.N_SUM)
    for a, v in zip((0xAC10, 0xAC14, 0xAC2C, 0xAC30), (K.SP0T, K.SN0T, K.SP1T, K.SN1T) if short
                    else (K.SP0, K.SN0, K.SP1, K.SN1)):
        m.wf(a, v)
    for k in (A0, A1):
        m_A_bank(m, k)


def m_A_bank(m, k):
    fa, pa, fb, pb = k.flags
    err, pos, tgt = m.f(k.err), m.f(k.pos), m.f(k.tgt)
    if m.b(0xAC05) != 1:                                     # 0x090B38
        m.wh(k.nfa, 0)
        m.wh(k.npa, 0)
    elif K.E_LO <= err <= K.E_HI:
        m.wh(k.nfa, 0)
        if m.h(k.npa) >= K.N_PA:
            m.wb(pa, 1)
        m.tick(k.npa)
    else:
        m.wh(k.npa, 0)
        if pos >= K.POS_MIN:
            if m.h(k.nfa) >= K.N_FA:
                m.wb(fa, 1)
            m.tick(k.nfa)
        else:
            m.wh(k.nfa, 0)
    if m.b(0xAC06) == 1:                                     # 0x090BE0
        if m.h(k.cnt) >= m.h(0xAC00):
            bad = m.f(k.sp) > m.f(k.lp) or m.f(k.sn) < m.f(k.ln)
            m.wb(fb if bad else pb, 1)
            for (s, lim, valid), src, lm in zip(k.fz, (k.sp, k.sn), (k.lp, k.ln)):
                m.wl(s, pack16(freeze(m.f(src))))
                m.wl(lim, pack16(freeze(m.f(lm))))
                m.wh(valid, pack8(0))
            m.wh(k.cnt, 0)
            m.wf(k.sp, 0.0)
            m.wf(k.sn, 0.0)
        elif abs(tgt) > K.TGT0:
            c = k.sn if err < 0 else k.sp
            m.wf(c, add(m.f(c), err))
            m.tick(k.cnt)
    decide(m, (fa, fb), (pa, pb), k.dtc)                     # 0x090DC8


def decide(m, fault, good, idx):
    allf = fault + good
    if any(m.b(a) == 1 for a in fault):
        m.ev.append(('set', idx))
        for a in allf:
            m.wb(a, 0)
    if all(m.b(a) == 1 for a in good):
        m.ev.append(('clr', idx))
        for a in allf:
            m.wb(a, 0)


# ------------------------------------------------------------------ model B: 0x06E7D8
class BankB:
    def __init__(s, raw, ang, corr, lagc, ref, ndev, nok, nbad, fa, pa, live, fb, pb, tab_t, lo, hi, dtc):
        s.__dict__.update({k: v for k, v in locals().items() if k != 's'})


RPMTAB = [cal(v) for v in (-0.2, -0.1, 0.0, 0.1, 0.2, 0.3)]
B0 = BankB(0x91AC, 0x9154, 0x9658, 0x965C, 0x24E8, 0x9690, 0x9694, 0x9692, 0x967E, 0x967F, 0x9680, 0x9681, 0x9682,
           [cal(0.2), 0, 0, 0, 0, 0], K.B_LO0, K.B_HI0, 117)
B1 = BankB(0x91B0, 0x9158, 0x9668, 0x966C, 0x24EC, 0x9696, 0x969A, 0x9698, 0x9683, 0x9684, 0x9685, 0x9686, 0x9687,
           [cal(0.6), 0, 0, 0, 0, 0], K.B_LO1, K.B_HI1, 116)


def interp(axis, val, x):
    """0x0BE830 on a float table: ends held, every step rounded toward zero"""
    if x >= axis[-1]:
        return val[-1]
    if x <= axis[0]:
        return val[0]
    i = max(j for j in range(len(axis)) if axis[j] <= x)
    fr = div(sub(x, axis[i]), sub(axis[i + 1], axis[i]))
    return val[i] if fr == 0 else mac(sub(val[i + 1], val[i]), fr, val[i])


def lag(new, old, k):
    """0x0BEA40: new + (1 - k) * (old - new), snapped to new inside one angle count"""
    r = mac(sub(1.0, k), sub(old, new), new)
    return new if abs(sub(new, r)) < LSB else r


def m_B(m):
    ect, rpm = m.f(0x6350), m.f(0x6624)
    for k in (B0, B1):                                       # 0x06E876
        c = add(add(m.f(k.raw), interp([70., 80., 90., 100., 110., 120.], k.tab_t, ect)),
                interp([500., 600., 700., 800., 900., 1000.], RPMTAB, rpm))
        m.wf(k.corr, c)
        m.wf(k.lagc, lag(c, m.f(k.lagc), K.B_LAG))
    # 0x06E8E0
    sw = [(0x65BF, 0x969C, 0x9688), (0x65C0, 0x969D, 0x968A)]
    held = []
    for cur, prev, cnt in sw:
        same = m.b(cur) == m.b(prev)
        if same:
            m.tick(cnt)
        else:
            m.wh(cnt, 0)
        held.append(same and m.h(cnt) >= K.B_NSW)
    en = (m.b(0xAE09) == 1 and m.b(0x65BD) == 1 and m.b(0x9124) == 1 and K.B_RLO <= rpm < K.B_RHI
          and m.h(0x67EE) >= K.B_N67 and all(held))
    m.wb(0x967A, 1 if en else 0)
    for cur, prev, _ in sw:
        m.wb(prev, m.b(cur))
    # 0x06EA58 (inhibit list 76 is empty)
    if (en and m.f(0x9244) < cal(0.01) and m.f(0x9248) < cal(0.01) and abs(m.f(0x915C)) < K.B_RATE
            and abs(m.f(0x9160)) < K.B_RATE):
        if ect >= K.B_T1:
            if m.h(0x968C) >= K.B_NST:
                m.wb(0x967D, 1)
            m.tick(0x968C)
        else:
            m.wh(0x968C, 0)
            m.wb(0x967D, 0)
        if ect >= K.B_T2:
            ripe = m.h(0x968E) >= K.B_NST
            if ripe:
                m.wb(0x967B, 1)
            if m.b(0x24F0) != 1:
                m.wb(0x967C, 0)
            elif ripe:
                m.wb(0x967C, 1)
            m.tick(0x968E)
        else:
            m.wh(0x968E, 0)
            m.wb(0x967B, 0)
            m.wb(0x967C, 0)
    else:
        for a in (0x968C, 0x968E):
            m.wh(a, 0)
        for a in (0x967D, 0x967B, 0x967C):
            m.wb(a, 0)
    for k in (B0, B1):                                       # 0x06EBBE
        d = abs(sub(m.f(k.lagc), mac(m.h(k.ref), LSB, 0.0)))
        if m.b(0x967C) != 1:
            m.wh(k.ndev, 0)
        elif d > K.B_DEV:
            if m.h(k.ndev) >= K.B_NDEV:
                m.wb(k.fa, 1)
            m.tick(k.ndev)
        else:
            m.wh(k.ndev, 0)
            m.wb(k.pa, 1)
            m.wb(k.live, 1)
        if d > K.B_DEV:
            m.wb(k.live, 0)
    for k in (B0, B1):                                       # 0x06EC64
        a = m.f(k.ang)
        if m.b(0x967D) != 1:
            m.wh(k.nbad, 0)
            m.wh(k.nok, 0)
        elif a < k.lo or a > k.hi:
            if m.h(k.nbad) >= K.B_NABS:
                m.wb(k.fb, 1)
            m.tick(k.nbad)
            m.wh(k.nok, 0)
        else:
            if m.h(k.nok) >= K.B_NOK:
                m.wb(k.pb, 1)
            m.tick(k.nok)
            m.wh(k.nbad, 0)
    for k in (B0, B1):                                       # 0x06ED64
        decide(m, (k.fa, k.fb), (k.pa, k.pb), k.dtc)
    # 0x06EDC6
    if m.b(0x8F15) == 90:
        m.wh(0x24F0, pack8(0))
        return
    pair = ((0x965C, 0x9660, 0x9664, 0x24E8), (0x966C, 0x9670, 0x9674, 0x24EC))
    if m.b(0x967B) == 1 and ((m.b(0x9680) == 1 and m.b(0x9685) == 1) or m.b(0x24F0) == 0):
        if m.h(0x9678) < K.B_NLRN:
            m.tick(0x9678)
            for cur, hi, lo, _ in pair:
                m.wf(hi, max(m.f(hi), m.f(cur)))
                m.wf(lo, min(m.f(lo), m.f(cur)))
            m.wf(0x9650, max(m.f(0x9650), rpm))
            m.wf(0x9654, min(m.f(0x9654), rpm))
            return
        if (all(abs(sub(m.f(hi), m.f(lo))) < K.B_SPR for _, hi, lo, _ in pair)
                and abs(sub(m.f(0x9650), m.f(0x9654))) < K.B_RSPR):
            for _, hi, lo, ref in pair:
                mid = rz(Q(add(m.f(hi), m.f(lo))) / 2)
                m.wl(ref, pack16(max(0, min(65535, int(add(div(mid, LSB), 0.5))))))
            m.wh(0x24F0, pack8(1))
    m.wh(0x9678, 0)
    for _, hi, lo, _ in pair:
        m.wf(hi, 0.0)
        m.wf(lo, 100.0)
    m.wf(0x9650, 0.0)
    m.wf(0x9654, 10000.0)


# ------------------------------------------------------------------ model C: 0x072674
def m_C(m):
    on = m.b(0xAE09) == 1 and K.C_OFF == 0                   # inhibit list 74 is empty
    chans = [(0x91CC, 0x92F0, 0x9300), (0x91D0, 0x92F4, 0x9304)]
    for base, recs, low in ((0x97E8, (90, 88), False), (0x97EC, (89, 87), True)):
        for i, (cd, ci, cx) in enumerate(chans):
            nf, ng = base + 2 * i, base + 2 * i + 1
            if not on:
                m.wb(nf, 0)
                m.wb(ng, 0)
                continue
            duty, cur, want = m.f(cd), m.f(ci), m.f(cx)
            fault = (duty < K.C_LO and cur >= K.C_I2) if low else (duty >= K.C_HI and cur < K.C_I1)
            good = abs(sub(want, cur)) < K.C_TOL and (low or want >= K.C_EMIN)
            for hit, cnt, lim, kind in ((fault, nf, K.C_NF, 'set'), (good and not fault, ng, K.C_NP, 'clr')):
                if not hit:
                    m.wb(cnt, 0)
                elif m.b(cnt) >= lim:
                    m.ev.append((kind, recs[i]))
                else:
                    m.tick(cnt, 1)


# ------------------------------------------------------------------ comparison
def norm(e):
    return dict(e.writes)


def compare(rom, ram, entry, model):
    e, m = Rig(rom, ram), Mem(ram)
    e.go(entry)
    m.go(model)
    ok = norm(e) == m.w and e.ev == m.ev
    return ok, e, m


def show(e, m):
    bad = [f'{a & 0xFFFF:04X}: rom {e.writes.get(a)} model {m.w.get(a)}' for a in sorted(set(e.writes) | set(m.w))
           if e.writes.get(a) != m.w.get(a)]
    print('      ', bad[:8], e.ev, m.ev)


def near(v):
    return RNG.choice((step(v, -1), v, step(v, 1)))


def pick(*alts):
    return RNG.choice(alts)()


def u(a, b): return f32(RNG.uniform(a, b))


BLANK = bytes(E.RAM_HI - E.RAM_LO + 1)


def fill(floats, bytes_, words):
    m = Mem(BLANK)
    for a, v in floats.items():
        m.wf(a, v)
    for a, v in bytes_.items():
        m.wb(a, v)
    for a, v in words.items():
        m.wh(a, v)
    return m


def mostly(v, p=0.9, other=None):
    return v if RNG.random() < p else (RNG.randrange(256) if other is None else other)


def state_A():
    t0, t1 = u(0, 45), u(0, 45)
    if RNG.random() < .15:
        t0 = 0.0
    if RNG.random() < .1:
        t1 = 0.0
    fl = {0x9244: t0, 0x9248: t1,
          0x6624: pick(lambda: u(1300, 7000), lambda: u(1300, 7000), lambda: u(300, 1500), lambda: near(1300.),
                       lambda: near(500.)),
          0x6350: pick(lambda: u(61, 110), lambda: u(61, 110), lambda: near(60.), lambda: u(-20, 70))}
    for t, k in ((t0, A0), (t1, A1)):
        fl[k.prev] = pick(lambda: t, lambda: max(0.0, sub(t, u(-1.5, 1.5))), lambda: u(0, 40))
        fl[k.d] = pick(lambda: u(-1, 1), lambda: near(K.DTGT), lambda: -near(K.DTGT))
        fl[k.err] = pick(lambda: u(-40, 40), lambda: u(-160, 160), lambda: near(100.), lambda: near(-100.),
                         lambda: 0.0, lambda: near(0.0))
        fl[k.pos] = pick(lambda: u(0, 60), lambda: near(27.))
        fl[k.sp] = pick(lambda: u(0, 8000), lambda: near(5300.), lambda: near(3000.), lambda: u(16000, 20000))
        fl[k.sn] = -pick(lambda: u(0, 8000), lambda: near(5300.), lambda: near(3000.), lambda: u(16000, 20000))
    fl[0xAC0C] = pick(lambda: u(0, 8100), lambda: near(sub(8000., t0)))
    fl[0xAC28] = pick(lambda: u(7900, 8100), lambda: near(sub(8000., t1)))
    by = {0x65F6: mostly(0, .95, 1), 0xAC07: mostly(1), 0x91F9: mostly(1), 0xAE09: mostly(1), 0x36F4: RNG.choice(
        (0, 0, 0, 0xFF, 0xA5, 0xA5, 0x31)), 0xAC05: RNG.randrange(2), 0xAC06: RNG.randrange(2)}
    for k in (A0, A1):
        for a in k.flags:
            by[a] = RNG.choice((0, 0, 0, 1, 1, 2, 255))
    wd = {0xAC60: RNG.choice((0, 5, 46, 47, 48, 4000, 65534, 65535)), 0xAC00: RNG.randrange(65536)}
    for k in (A0, A1):
        wd[k.nfa] = RNG.choice((0, 312, 313, 314, 65535))
        wd[k.npa] = RNG.choice((0, 15, 16, 17, 65535))
        wd[k.cnt] = RNG.choice((0, 100, 312, 313, 314, 468, 469, 470))
    m = fill(fl, by, wd)
    if RNG.random() < .15:                                   # some DTC bit, in the inhibit list or not
        r = RNG.choice(INH75 + [20, 21, 117, 5, 60])
        m.wb(0x3836 + 2 * ROM[0x09A834 + 20 * r + 2], ROM[0x09A834 + 20 * r + 3])
    return bytes(m.ram)


def state_B():
    fl = {0x6350: pick(lambda: u(60, 130), lambda: u(40, 75), lambda: near(60.), lambda: near(70.)),
          0x6624: pick(lambda: u(600, 1000), lambda: u(600, 1000), lambda: u(400, 1200), lambda: near(600.),
                       lambda: near(1000.)),
          0x9244: RNG.choice((0.0, 0.0, 0.0, near(0.01), 5.0)), 0x9248: RNG.choice((0.0, 0.0, 0.0, near(0.01), 5.0))}
    m_ref = {}
    for k, r in ((B0, 0x915C), (B1, 0x9160)):
        ref = RNG.randrange(5000, 20000)
        m_ref[k.ref] = pack16(ref)
        base = ref * LSB
        fl[k.raw] = f32(base + RNG.uniform(-14, 14))
        fl[k.lagc] = f32(base + RNG.uniform(-14, 14))
        fl[k.ang] = pick(lambda: u(10, 65), lambda: near(17.), lambda: near(55.))
        fl[r] = pick(lambda: u(-.9, .9), lambda: u(-.9, .9), lambda: near(1.), lambda: -near(1.), lambda: u(-20, 20))
    for hi, lo in ((0x9660, 0x9664), (0x9670, 0x9674)):
        c = u(20, 50)
        fl[hi], fl[lo] = c, sub(c, pick(lambda: u(0, 1.9), lambda: u(0, 1.9), lambda: u(0, 3), lambda: 2.0))
    fl[0x9650] = u(650, 900)
    fl[0x9654] = sub(fl[0x9650], pick(lambda: u(0, 99), lambda: u(0, 150), lambda: 100.0))
    by = {0xAE09: mostly(1, .95), 0x65BD: mostly(1, .95), 0x9124: mostly(1, .95), 0x65BF: 0, 0x65C0: 1,
          0x969C: mostly(0, .95, 1), 0x969D: mostly(1, .95, 0), 0x8F15: mostly(0, .93, 90),
          0x967B: RNG.randrange(2), 0x967C: RNG.randrange(2), 0x967D: RNG.randrange(2)}
    for k in (B0, B1):
        for a in (k.fa, k.pa, k.live, k.fb, k.pb):
            by[a] = RNG.choice((0, 0, 1))
    wd = {0x67EE: RNG.choice((58, 59, 60, 5000, 65535)), 0x9688: RNG.choice((373, 374, 375, 9000, 65535)),
          0x968A: RNG.choice((373, 374, 375, 9000, 65535)), 0x968C: RNG.choice((0, 374, 375, 376, 65535)),
          0x968E: RNG.choice((0, 374, 375, 376, 65535)), 0x9678: RNG.choice((0, 100, 624, 625, 625, 626)),
          0x24F0: pack8(RNG.choice((0, 1, 1, 1, 7)))}
    for k in (B0, B1):
        wd[k.ndev] = RNG.choice((0, 2499, 2500, 2501, 65535))
        wd[k.nbad] = RNG.choice((0, 2499, 2500, 2501, 65535))
        wd[k.nok] = RNG.choice((0, 124, 125, 126, 65535))
    m = fill(fl, by, wd)
    for a, v in m_ref.items():
        m.wl(a, v)
    return bytes(m.ram)


def state_C():
    fl = {}
    for cd, ci, cx in ((0x91CC, 0x92F0, 0x9300), (0x91D0, 0x92F4, 0x9304)):
        fl[cd] = pick(lambda: u(9, 99), lambda: near(K.C_HI), lambda: 100.0, lambda: 0.0, lambda: near(K.C_LO))
        fl[ci] = pick(lambda: u(0, 1.2), lambda: near(K.C_I1), lambda: u(.05, .4))
        fl[cx] = pick(lambda: u(0, 1.2), lambda: max(0.0, sub(fl[ci], u(-.1, .1))), lambda: near(K.C_EMIN),
                      lambda: add(fl[ci], near(K.C_TOL)))
    by = {0xAE09: mostly(1, .95)}
    for a in range(0x97E8, 0x97F0):
        by[a] = RNG.choice((0, 50, 124, 125, 126, 127, 128, 255))
    return bytes(fill(fl, by, {}).ram)


def sec_random(sec, entry, model, state, n, name):
    bad, evs, seen = 0, {}, set()
    for i in range(n):
        ram = state()
        ok, e, m = compare(ROMS[('20.19c', '20.19c', 'stock', '20.19e')[i % 4]], ram, entry, model)
        seen |= e.executed
        for x in m.ev:
            evs[x] = evs.get(x, 0) + 1
        if not ok:
            bad += 1
            if bad <= 3:
                show(e, m)
    report(sec, bad == 0, f'{name}: {n} random / edge states, {bad} mismatches; reports seen '
           + ', '.join(f'{k}{r} x{c}' for (k, r), c in sorted(evs.items())))
    return seen


# ------------------------------------------------------------------ sections
def sec_I():
    rng = [(0x06E7D8, 0x06EFE4, 'code B'), (0x072674, 0x0729DC, 'code C'), (0x090930, 0x091238, 'code A'),
           (0x0582A0, 0x058588, 'gates'), (0x0A6728, 0x0A67CC, 'inhibit test'), (0x0BE53C, 0x0BEAE4, 'helpers'),
           (0x097918, 0x0979E4, 'pointers B'), (0x0982F4, 0x0983B4, 'pointers A'), (0x09A834, 0x09B770, 'DTC records'),
           (0x0C49BC, 0x0C49D4, 'counts'), (0x0C54B8, 0x0C5530, 'thresholds A, B'), (0x0D8A55, 0x0D8A57, 'counts C'),
           (0x0D8B2C, 0x0D8B44, 'thresholds C'), (0x0D9E5C, 0x0DA8E4, 'cam control calibration'),
           (0x0ABAE4, 0x0ABB14, 'records B'), (0x0C7738, 0x0C77F8, 'tables B'), (0x0AA3E4, 0x0AA664, 'inhibit list pointers'),
           (0x061522, 0x062310, 'cam enable / duty code'), (0x028210, 0x029750, 'DTC flags'), (0x0C474A, 0x0C474B, 'inhibit override')]
    diff = [f'{n} {k}' for a, b, n in rng for k in ('stock', '20.19e') if ROMS[k][a:b] != ROM[a:b]]
    report('I1', not diff, f'{len(rng)} ranges byte-identical in stock, 20.19c, 20.19e ' + str(diff or ''))
    bad = [(k, n) for k, r in ROMS.items() for n, a, f, v in CAL
           if struct.unpack_from('>' + f, r, a)[0] != (cal(v) if f == 'f' else v)]
    report('I2', not bad, f'{len(CAL)} calibration values x 3 bins equal the typed values {bad or ""}')
    bad = [k for k, (s, mk, c) in DTC.items() for r in ROMS.values()
           if r[0x09A834 + 20 * k + 2:0x09A834 + 20 * k + 6] != bytes((s, mk, c >> 8, c & 255))]
    bad += [k for k in list(DTC) + INH75 for r in ROMS.values() if r[0x09A770 + k] != (0 if k in (184, 185) else 1)]
    lists = {}
    for n in (74, 75, 76):
        p = struct.unpack_from('>I', ROM, 0x0AA3E4 + 8 * n)[0]
        lists[n] = list(ROM[p:ROM.index(b'\xC3', p)])
    report('I3', not bad and lists == {74: [], 75: INH75, 76: []},
           f'8 DTC records: slot, mask, code, enable byte 1 in 3 bins; list 75 enabled except 184 / 185; inhibit lists {lists}')


def sec_D():
    """thresholds: exact edges, one bank at a time, by the visible effect of one call"""
    n = bad = 0

    def chk(entry, model, m, what, expect):
        nonlocal n, bad
        n += 1
        ok, e, mm = compare(ROM, bytes(m.ram), entry, model)
        got = what(e)
        if not ok or got != expect:
            bad += 1
            print('      edge', n, 'expected', expect, 'got', got)
            show(e, mm)

    def rd(a, k='b'):
        return lambda e: {'b': e.read_u8, 'h': e.read_u16}[k](0xFFFF0000 | a)

    def okA(**o):
        fl = {0x9244: 20., 0x9248: 20., 0xAC48: 20., 0xAC58: 20., 0x6624: 3000., 0x6350: 90., 0x91A4: 10., 0x91A8: 10.,
              0x9164: 10., 0x9168: 10.}
        fl.update({k: v for k, v in o.get('fl', {}).items()})
        by = {0xAE09: 1, 0x91F9: 1, 0xAC07: 1}
        by.update(o.get('by', {}))
        return fill(fl, by, {0xAC60: 47, **o.get('wd', {})})

    for v, w in ((step(60., -1), 0), (60., 0), (step(60., 1), 1)):
        chk(0x090930, m_A, okA(fl={0x6350: v}), rd(0xAC05), w)
    for v, w in ((step(1300., -1), 0), (1300., 1), (step(1300., 1), 1)):
        chk(0x090930, m_A, okA(fl={0x6624: v}), rd(0xAC05), w)
    for s in (1, -1):                                        # target change per call: +-1.07 itself is NOT steady
        for v, w in ((step(K.DTGT, -1), 1), (K.DTGT, 0), (step(K.DTGT, 1), 0)):
            chk(0x090930, m_A, okA(fl={0x9244: v if s > 0 else 0.0, 0xAC48: 0.0 if s > 0 else v}), rd(0xAC06), w)
            chk(0x090930, m_A, okA(fl={0x9248: v if s > 0 else 0.0, 0xAC58: 0.0 if s > 0 else v}), rd(0xAC06), w)
    for v, w in ((46, 0), (47, 1)):
        chk(0x090930, m_A, okA(wd={0xAC60: v}), rd(0xAC06), w)
    for k in (A0, A1):
        rep = (lambda e, i=k.dtc: tuple(x for x in e.ev if x[1] == i))
        S, C = (('set', k.dtc),), (('clr', k.dtc),)
        for v, w in ((step(100., -1), 0), (100., 0), (step(100., 1), 200)):
            for s in (1, -1):
                chk(0x090930, m_A, okA(fl={k.err: s * v, k.pos: 27.}, wd={k.nfa: 199}), rd(k.nfa, 'h'), w)
        for v, w in ((step(27., -1), 0), (27., 200)):
            chk(0x090930, m_A, okA(fl={k.err: -101., k.pos: v}, wd={k.nfa: 199}), rd(k.nfa, 'h'), w)
        for v, w in ((312, ()), (313, S)):
            chk(0x090930, m_A, okA(fl={k.err: -101., k.pos: 130.}, wd={k.nfa: v}), rep, w)
        for v, w in ((15, ()), (16, C)):                     # the good count, with the other good flag already up
            chk(0x090930, m_A, okA(by={k.flags[3]: 1}, wd={k.npa: v}), rep, w)
        for md, lim, cnt in ((0, 5300., 313), (0xA5, 3000., 469)):
            for v, w in ((step(lim, -1), C), (lim, C), (step(lim, 1), S)):
                for fl in ({k.sp: v}, {k.sn: -v}):
                    chk(0x090930, m_A, okA(fl=fl, by={0x36F4: md, k.flags[1]: 1}, wd={k.cnt: cnt}), rep, w)
            chk(0x090930, m_A, okA(fl={k.sp: 9000.}, by={0x36F4: md}, wd={k.cnt: cnt - 1}), rep, ())
        for v, w in ((0.0, 10), (step(0.0, 1), 11)):         # target exactly 0 is not counted
            chk(0x090930, m_A, okA(fl={k.tgt: v, k.prev: v}, wd={k.cnt: 10}), rd(k.cnt, 'h'), w)
    for v, w in ((step(7980., -1), 0), (7980., 1)):
        chk(0x090930, m_A, okA(fl={0xAC0C: v, 0xAC28: 7990.}, by={0xAC07: 0}), rd(0xAC07), w)
        chk(0x090930, m_A, okA(fl={0xAC28: v, 0xAC0C: 7990.}, by={0xAC07: 0}), rd(0xAC07), w)
    nA = n

    def okB(**o):
        ref = 13107                                          # 36.0 degrees
        base = f32(ref * LSB)
        fl = {0x6350: 85., 0x6624: 700., 0x91AC: base, 0x91B0: base, 0x965C: base, 0x966C: base, 0x9154: 36., 0x9158: 36.}
        fl.update(o.get('fl', {}))
        by = {0xAE09: 1, 0x65BD: 1, 0x9124: 1}
        by.update(o.get('by', {}))
        m = fill(fl, by, {0x67EE: 100, 0x9688: 400, 0x968A: 400, 0x968C: 400, 0x968E: 400, 0x24F0: 0x01FE,
                          **o.get('wd', {})})
        for a in (0x24E8, 0x24EC):
            m.wl(a, pack16(ref))
        return m

    for a, hi, lo in ((0x6624, 600., None), (0x6624, None, 1000.)):
        edge = hi or lo
        for i in (-1, 0, 1):
            chk(0x06E7D8, m_B, okB(fl={a: step(edge, i) if i else edge}), rd(0x967A), int(i >= 0 if hi else i < 0))
    for w0, w1 in ((58, 0), (59, 1)):
        chk(0x06E7D8, m_B, okB(wd={0x67EE: w0}), rd(0x967A), w1)
    for c in (0x9688, 0x968A):
        for w0, w1 in ((373, 0), (374, 1)):                  # counted up before the test
            chk(0x06E7D8, m_B, okB(wd={c: w0}), rd(0x967A), w1)
    chk(0x06E7D8, m_B, okB(by={0x9124: 0}), rd(0x967A), 0)
    for t in (0x9244, 0x9248):
        for i, w in ((-1, 1), (0, 0), (1, 0)):
            chk(0x06E7D8, m_B, okB(fl={t: step(cal(.01), i) if i else cal(.01)}), rd(0x967D), w)
    for r in (0x915C, 0x9160):
        for i, w in ((-1, 1), (0, 0), (1, 0)):
            for s in (1, -1):
                chk(0x06E7D8, m_B, okB(fl={r: s * (step(1., i) if i else 1.)}), rd(0x967D), w)
    for t, f in ((60., 0x967D), (70., 0x967B)):
        for i, w in ((-1, 0), (0, 1)):
            chk(0x06E7D8, m_B, okB(fl={0x6350: step(t, i) if i else t}), rd(f), w)
    for k in (B0, B1):
        rep = (lambda e, i=k.dtc: tuple(x for x in e.ev if x[1] == i))
        S = (('set', k.dtc),)
        for v, w in ((step(17., -1), S), (17., ()), (55., ()), (step(55., 1), S)):
            chk(0x06E7D8, m_B, okB(fl={k.ang: v}, wd={k.nbad: 2500}), rep, w)
        chk(0x06E7D8, m_B, okB(fl={k.ang: 16.}, wd={k.nbad: 2499}), rep, ())
        chk(0x06E7D8, m_B, okB(wd={k.nok: 124}), rep, ())
        chk(0x06E7D8, m_B, okB(wd={k.nok: 125}), rep, (('clr', k.dtc),))
        # deviation: 8.4 no, 8.6 yes, and with 700 rpm / 85 degrees both corrections are 0
        ref = 13107 * LSB
        for dv, w in ((8.4, ()), (8.6, S), (-8.4, ()), (-8.6, S)):
            v = f32(ref + dv)
            chk(0x06E7D8, m_B, okB(fl={k.raw: v, k.lagc: v}, wd={k.ndev: 2500}), rep, w)
        v = f32(ref + 8.6)
        chk(0x06E7D8, m_B, okB(fl={k.raw: v, k.lagc: v}, wd={k.ndev: 2499}), rep, ())
    nB = n - nA

    def okC(cd, ci, cx, duty, cur, want, cnt, v):
        return fill({0x91CC: 50., 0x91D0: 50., 0x92F0: .5, 0x92F4: .5, 0x9300: .9, 0x9304: .9, cd: duty, ci: cur, cx: want},
                    {0xAE09: 1, cnt: v}, {})
    for i, (cd, ci, cx) in enumerate(((0x91CC, 0x92F0, 0x9300), (0x91D0, 0x92F4, 0x9304))):
        hi, lo = (90, 88)[i], (89, 87)[i]
        ev = lambda e: tuple(e.ev)                           # noqa: E731
        c1, c2 = 0x97E8 + 2 * i, 0x97EC + 2 * i
        for j, w in ((-1, ()), (0, (('set', hi),)), (1, (('set', hi),))):
            chk(0x072674, m_C, okC(cd, ci, cx, step(K.C_HI, j) if j else K.C_HI, .1, 1.1, c1, 125), ev, w)
            chk(0x072674, m_C, okC(cd, ci, cx, 100., step(K.C_I1, -j) if j else step(K.C_I1, -1), 1.1, c1, 125), ev, w if j else
                (('set', hi),))
            chk(0x072674, m_C, okC(cd, ci, cx, 5e-3, step(K.C_I2, j) if j else K.C_I2, .9, c2, 125), ev,
                () if j < 0 else (('set', lo),))
            chk(0x072674, m_C, okC(cd, ci, cx, step(K.C_LO, -j) if j else K.C_LO, .5, .9, c2, 125), ev,
                (('set', lo),) if j > 0 else ())
        chk(0x072674, m_C, okC(cd, ci, cx, 100., .1, 1.1, c1, 124), ev, ())
        chk(0x072674, m_C, okC(cd, ci, cx, 50., .5, .55, c1 + 1, 125), ev, (('clr', hi),))
        chk(0x072674, m_C, okC(cd, ci, cx, 50., .5, .55, c1 + 1, 124), ev, ())
        chk(0x072674, m_C, okC(cd, ci, cx, 50., .1, step(K.C_EMIN, -1), c1 + 1, 125), ev, ())
        chk(0x072674, m_C, okC(cd, ci, cx, 50., .1, K.C_EMIN, c1 + 1, 125), ev, (('clr', hi),))
    report('D', bad == 0, f'threshold and counter edges: A {nA}, B {nB}, C {n - nA - nB} cases, {bad} wrong')


def run_seq(entry, model, m, limit, drive=None, stop=None):
    """carry ROM and model state together; returns the call number of the first report (or None) and the events"""
    e = Rig(ROM, bytes(m.ram))
    m = Mem(m.ram)
    for i in range(1, limit + 1):
        if drive:
            for tgt in (m, None):
                for a, v in drive(i).items():
                    if tgt:
                        tgt.wf(a, v)
                    else:
                        e.ram_f32(0xFFFF0000 | a, v)
        e.go(entry)
        m.go(model)
        if norm(e) != m.w or e.ev != m.ev:
            show(e, m)
            return 'MISMATCH', i
        if e.ev and (stop is None or stop(e.ev)):
            return i, tuple(e.ev)
    return None, ()


def startA(t0, t1, e0, e1, armed=1, p0=10., p1=10.):
    return fill({0x9244: t0, 0x9248: t1, 0xAC48: t0, 0xAC58: t1, 0x6624: 3000., 0x6350: 90., 0x91A4: e0, 0x91A8: e1,
                 0x9164: p0, 0x9168: p1}, {0xAE09: 1, 0x91F9: 1, 0xAC07: armed}, {})


def sec_E():
    out, ok = [], True

    def want(name, got, exp):
        nonlocal ok
        good = got == exp
        ok &= good
        out.append(f'{name}: {got}' + ('' if good else f'  EXPECTED {exp}'))

    sets = lambda ev: any(k == 'set' for k, _ in ev)         # noqa: E731
    want('A steady shortfall 17.0 on bank 0', run_seq(0x090930, m_A, startA(30., 30., 17., 5.), 500, stop=sets),
         (361, (('set', 20), ('clr', 21))))
    want('A steady shortfall 16.93 on both', run_seq(0x090930, m_A, startA(30., 30., f32(16.93), f32(16.93)), 400),
         (361, (('clr', 20), ('clr', 21))))
    want('A cam 17.0 ahead of target, bank 1', run_seq(0x090930, m_A, startA(5., 5., 0., -17., p1=22.), 500, stop=sets),
         (361, (('clr', 20), ('set', 21))))
    want('A error -101 with position 130, bank 0 (no steady target needed)',
         run_seq(0x090930, m_A, startA(29., 29., -101., 0., p0=130.), 400, drive=lambda i: {0x9244: 29. + 2 * (i & 1)}, stop=sets),
         (314, (('set', 20),)))
    # 20 degrees short on alternate passes, 20 degrees over on the others: neither sum reaches its limit
    want('A error alternating +20 / -20', run_seq(0x090930, m_A, startA(30., 30., 0., 0.), 361,
         drive=lambda i: {0x91A4: 20. if i & 1 else -20.}), (361, (('clr', 20), ('clr', 21))))
    # +34 / -34: the mean error is about zero, but the positive parts alone pass 5300 (157 x 34 = 5338); 33 does not (5181)
    want('A error alternating +33 / -33', run_seq(0x090930, m_A, startA(30., 30., 0., 0.), 361,
         drive=lambda i: {0x91A4: -33. if i & 1 else 33.}), (361, (('clr', 20), ('clr', 21))))
    want('A error alternating +34 / -34 (mean error +0.11)', run_seq(0x090930, m_A, startA(30., 30., 0., 0.), 361,
         drive=lambda i: {0x91A4: -34. if i & 1 else 34.}), (361, (('set', 20), ('clr', 21))))
    # the target moves 2 degrees every 40th pass: never 48 steady passes in a row, never a verdict of the sums
    want('A target stepping every 40 passes, 25 short', run_seq(0x090930, m_A, startA(30., 30., 25., 25.), 500,
         drive=lambda i: {0x9244: 30. + 2 * (i // 40 % 2), 0x9248: 30. + 2 * (i // 40 % 2)}), (None, ()))
    # every 100th pass: passes 48 .. 99 of each plateau count (52); 6 x 52 + 1 = 313 at pass 648, verdict on 649
    want('A target stepping every 100 passes, 17 short', run_seq(0x090930, m_A, startA(30., 30., 17., 5.), 900,
         drive=lambda i: {0x9244: 30. + 2 * (i // 100 % 2), 0x9248: 30. + 2 * (i // 100 % 2)}, stop=sets),
         (649, (('set', 20), ('clr', 21))))
    # arming: 20 degrees x 400 passes = 8000; the arming pass is already the first steady one
    want('A from engine start at target 20, 17 short', run_seq(0x090930, m_A, startA(20., 20., 17., 17., armed=0), 900, stop=sets),
         (760, (('set', 20), ('set', 21))))
    report('E1', ok, 'monitor A sequences (call number of the report, reports)')
    for o in out:
        print('         ', o)
    out, ok = [], True
    ref = 13107
    base = f32(ref * LSB)

    def startB(raw, ang, learned=1):
        m = fill({0x6350: 85., 0x6624: 700., 0x91AC: raw, 0x91B0: base, 0x965C: raw, 0x966C: base, 0x9154: ang, 0x9158: 36.,
                  0x9664: 100., 0x9674: 100., 0x9654: 10000.}, {0xAE09: 1, 0x65BD: 1, 0x9124: 1},
                 {0x67EE: 100, 0x24F0: pack8(learned)})
        for a in (0x24E8, 0x24EC):
            m.wl(a, pack16(ref))
        return m
    # 375 (switches unchanged) + 375 (targets 0, cam still) + 2500; bank 1 is good and clears its record
    want('B bank 0 rest angle 9 from the learned one', run_seq(0x06E7D8, m_B, startB(f32(base + 9), 36.), 3400, stop=sets),
         (3250, (('set', 117), ('clr', 116))))
    m = startB(base, 16.)                                    # enable already up and 2400 bad calls already counted
    for a in (0x9688, 0x968A, 0x968C, 0x968E):
        m.wh(a, 375)
    m.wh(0x9692, 2400)
    want('B bank 0 rest angle 16 (below 17), from count 2400', run_seq(0x06E7D8, m_B, m, 200, stop=sets), (101, (('set', 117),)))
    e = Rig(ROM, bytes(startB(base, 36., learned=0).ram))
    m = Mem(e.ram)
    got = None
    for i in range(1, 1500):
        e.go(0x06E7D8)
        m.go(m_B)
        if norm(e) != m.w or e.ev != m.ev:
            got = ('MISMATCH', i)
            break
        if e.read_u8(0xFFFF24F0) == 1:
            got = (i, round(e.read_u16(0xFFFF24E8) * LSB, 2))
            break
    want('B learning a rest angle of 36.0 from nothing', got, (1375, 36.0))
    report('E2', ok, 'monitor B sequences')
    for o in out:
        print('         ', o)
    out, ok = [], True

    def startC(duty, cur, want_):
        return fill({0x91CC: duty, 0x92F0: cur, 0x9300: want_, 0x91D0: 50., 0x92F4: .9, 0x9304: .3}, {0xAE09: 1}, {})
    want('C bank 0 full duty, no current', run_seq(0x072674, m_C, startC(100., 0., 1.19), 200), (126, (('set', 90),)))
    want('C bank 0 zero duty, current 0.5', run_seq(0x072674, m_C, startC(0., .5, 0.), 200), (126, (('set', 89),)))
    want('C bank 0 as expected', run_seq(0x072674, m_C, startC(50., .5, .55), 200), (126, (('clr', 90), ('clr', 89))))
    report('E3', ok, 'monitor C sequences')
    for o in out:
        print('         ', o)


def sec_F():
    CNT = (0x3706, 0x3708, 0x370A, 0x370C, 0x370E, 0x3710, 0x3712, 0x3714)      # the 8 bytes 0x09DE3C reads

    def dtc_state(ad44):
        e = Rig(ROM, BLANK, stub_dtc=False)
        e.stub(0x002EDC, r0=0)
        for a in range(0x3836, 0x3836 + 0xC0, 2):
            e.ram_u16(0xFFFF0000 | a, 0x00FF)
        e.ram_u16(0xFFFF36F4, 0x00FF)
        for a in CNT:
            e.ram_u16(0xFFFF0000 | a, pack8(2 if ad44 and a == 0x3714 else 3))
        e.go(0x09DEAC)
        return e

    ok, rows = True, []
    for ad44 in (0, 1):
        for idx, (slot, mask, _) in DTC.items():
            e = dtc_state(ad44)
            ok &= e.read_u8(0xFFFFAD44) == ad44
            e.go(0x09ED90, regs={4: idx})
            ok &= e.read_u8(0xFFFF3836 + 2 * slot) == mask and e.read_u8(0xFFFFAD52 + slot) == mask
            e.go(0x09DEAC)
            ok &= e.read_u8(0xFFFFAD44) == ad44              # the report itself does not raise [AD44]
            e.go(0x028210)
            flag = e.read_u8(0xFFFF971B)
            ok &= flag == ad44
            # the duty selector, cam loop active, hold 40, term 4, kick 0
            for a, v in ((0x9288, 40.), (0x928C, 40.), (0x91E0, 4.), (0x91E4, 4.)):
                e.ram_f32(0xFFFF0000 | a, v)
            e.ram_u8(0xFFFF91F9, 1)
            e.go(0x061FEA, stop_at=())
            d = (e.read_f32(0xFFFF91C4), e.read_f32(0xFFFF91C8))
            ok &= d == ((cal(9.36),) * 2 if ad44 else (44.0, 44.0))
            rows.append((idx, ad44, flag, round(d[0], 2)))
    report('F1', ok, '0x09ED90 for each of 8 records puts its bit in [3836 + 2 slot] AND [AD52 + slot]; then [AD44] = 0 -> '
           '[971B] = 0, duty 44.0 %; [AD44] = 1 -> [971B] = 1, both duties 9.36 %')
    res = []
    for bad in (None,) + CNT:
        e = Rig(ROM, BLANK, stub_dtc=False)
        for a in CNT:
            e.ram_u16(0xFFFF0000 | a, pack8(2 if a == bad else 3))
        e.ram_u16(0xFFFF36F4, 0x00FF)
        e.go(0x09DEAC)
        res.append(e.read_u8(0xFFFFAD44))
    report('F2', res == [0] + [1] * 8, f'[AD44] with all 8 kept bytes at 3 = {res[0]}; with any one of them at 2 = {res[1:]}')
    # [A179] bit 0 (misfire monitor): with it set, "all counters at 3" does not clear [AD44], it keeps the old value
    res = []
    for hold in (0, 1):
        for old in (0, 1):
            for low in (2, 3):
                e = Rig(ROM, BLANK, stub_dtc=False)
                for a in CNT:
                    e.ram_u16(0xFFFF0000 | a, pack8(low if a == 0x370E else 3))
                e.ram_u16(0xFFFF36F4, 0x00FF)
                e.ram_u8(0xFFFFA179, hold)
                e.ram_u8(0xFFFFAD44, old)
                e.go(0x09DEAC)
                res.append(e.read_u8(0xFFFFAD44))
    report('F4', res == [1, 0, 1, 0, 1, 0, 1, 1], '[AD44] for [A179] bit 0 = 0, 1 x old value 0, 1 x lowest counter 2, 3: '
           f'{res} (kept at 1 only in the last case)')
    res = []
    for mode in (0x00, 0xFF, 0xA5, 0x31):
        e = dtc_state(0)
        e.ram_u16(0xFFFF36F4, pack8(mode))
        e.go(0x09ED90, regs={4: 20})
        res.append(e.read_u8(0xFFFF3836 + 2 * 0x0C) & 4)
    report('F5', res[3] == 0 and res[0] == 4, f'0x09ED90 stores the bit in the kept array for [36F4] = 00, FF, A5, 31: {res}')
    # kept results: written by a verdict, blanked by 0x0906B2 and by 0x090574.  [A59C] gates only the four longs at [30DC] ..
    # [3110] of 0x090574 (bf 0x09059E lands on the tail jump to 0x091156), so the blanking happens for both values
    res = []
    for entry, gate in ((0x0906B2, 1), (0x090574, 1), (0x090574, 0)):
        m = startA(30., 30., 12., 3.)
        e = Rig(ROM, bytes(m.ram))
        for _ in range(361):
            e.go(0x090930)
        e.ram_u16(0xFFFFAC18, 152)
        e.ram_f32(0xFFFFAC40, 1824.)
        e.ram_u8(0xFFFFA59C, gate)
        a = (e.read_u16(0xFFFF30E4), e.read_u8(0xFFFF3104))
        e.go(entry)
        res.append((a, (e.read_u16(0xFFFF30E4), e.read_u8(0xFFFF3104)), (e.read_u16(0xFFFFAC18), e.read_f32(0xFFFFAC40))))
    keep, gone, live = (2 * 313 * 12, 0), (0, 1), (152, 1824.)
    report('F6', res == [(keep, gone, live)] * 3,
           f'kept result (value, blank byte [3104]) {keep}: 0x0906B2 -> {res[0][1]}; 0x090574 with [A59C] = 1 -> {res[1][1]}, = 0 -> '
           f'{res[2][1]}; the running count and sum stay')
    ok = True
    for idx in INH75 + [20, 21, 116, 117]:
        e = Rig(ROM, BLANK)
        e.ram_u8(0xFFFF3836 + 2 * ROM[0x09A834 + 20 * idx + 2], ROM[0x09A834 + 20 * idx + 3])
        e.go(0x0582D2, regs={4: 75})
        ok &= e.R[0] == (0 if idx in INH75 else 1)
        for n in (74, 76):
            e.go(0x0582D2, regs={4: n})
            ok &= e.R[0] == 1
    report('F3', ok, 'a kept bit of any record of list 75 (cam sensor, valve circuit) stops monitor A; P0011 / P0021 / P0016 / P0018 '
           'do not; lists 74 and 76 never stop B or C')


def sec_G():
    bad = n = 0
    for _ in range(400):
        d = [pick(lambda: u(5, 99), lambda: near(56.), lambda: near(18.), lambda: u(20, 55)) for _ in range(2)]
        h = [RNG.choice((40., 40., 52.0, 0.0)) for _ in range(2)]
        c = RNG.choice((0, 436, 437, 438, 65534, 65535))
        s, p = mostly(1, .9, 0), mostly(0, .9, 1)
        m = fill({0x91C4: d[0], 0x91C8: d[1], 0x9288: h[0], 0x928C: h[1]}, {0x9294: s, 0x91D6: p, 0x9128: 0}, {0x9132: c})
        e = Rig(ROM, bytes(m.ram))
        e.go(0x061652)
        out = any(x > K.L_HI or x < K.L_LO for x in d)
        cnt = min(c + 1, 65535) if s == 1 and all(h) and out and p == 0 else 0
        want = {0xFFFF9132: cnt >> 8, 0xFFFF9133: cnt & 255}
        if cnt >= K.L_N:
            want[0xFFFF9128] = 1
        n += 1
        bad += want != e.writes
    report('G', bad == 0, f'0x061652: duty outside 18 .. 56 % for 438 calls in a row with byte [9294] == 1 sets latch [9128]; '
           f'{n} cases, {bad} wrong')


def table2d(rom, r):
    nx, ny, px, py, pd = struct.unpack_from('>HHIII', rom, r)
    assert rom[r + 16] == 8                                   # u16 cells
    sc, bi = struct.unpack_from('>ff', rom, r + 20)
    X, Y = struct.unpack_from(f'>{nx}f', rom, px), struct.unpack_from(f'>{ny}f', rom, py)
    v = struct.unpack_from(f'>{nx * ny}H', rom, pd)
    return X, Y, [[v[j * nx + i] * sc + bi for i in range(nx)] for j in range(ny)]


def sec_M():
    print('       cam maps, degrees (rows used: every rpm row that can act at or above 1300 rpm)')
    ok = True
    lim = 5300 / 313
    want = {('stock', 'Cruise'): (40.0, 40.0), ('stock', 'Non-Cruise'): (40.0, 40.0), ('20.19c', 'Cruise'): (30.0, 30.0),
            ('20.19c', 'Non-Cruise'): (30.0, 30.0), ('20.19e', 'Cruise'): (30.0, 30.0), ('20.19e', 'Non-Cruise'): (30.0, 30.0)}
    for k, rom in ROMS.items():
        for name, r in (('Cruise', 0x0AF8D8), ('Non-Cruise', 0x0AF8F4)):
            X, Y, g = table2d(rom, r)
            first = max(j for j in range(len(Y)) if Y[j] <= 1300)
            use = [(g[j][i], Y[j], X[i]) for j in range(first, len(Y)) for i in range(len(X))]
            mx, mr, ml = max(use, key=lambda t: t[0])
            dx = max((abs(g[j][i + 1] - g[j][i]), Y[j], X[i], X[i + 1]) for j in range(first, len(Y)) for i in range(len(X) - 1))
            dy = max((abs(g[j + 1][i] - g[j][i]), X[i], Y[j], Y[j + 1]) for j in range(first, len(Y) - 1) for i in range(len(X)))
            over = sum(v > lim for v, _, _ in use)
            allmax = max(max(row) for row in g)
            print(f'         {k:7s}{name:11s} max {allmax:5.2f}; from {Y[first]:.0f} rpm up max {mx:5.2f} at {mr:.0f} rpm load {ml:.2f}; '
                  f'{over} of {len(use)} cells above {lim:.2f}; needs average position >= {max(mx - lim, 0):.2f}')
            print(f'                            largest step along load {dx[0]:.2f} ({dx[1]:.0f} rpm, {dx[2]:.2f} -> {dx[3]:.2f}), along rpm '
                  f'{dy[0]:.2f} (load {dy[1]:.2f}, {dy[2]:.0f} -> {dy[3]:.0f})')
            ok &= (round(allmax, 1), round(mx, 1)) == want[k, name] and allmax < 100
    report('M', ok, 'highest target: 40.0 stock, 30.0 in 20.19c and 20.19e; no map reaches 100')


# ------------------------------------------------------------------ H: the latch through the real control chain
CHAIN = (0x062104, 0x061522, 0x0621DA, 0x06290C, 0x061DA0, 0x061C20, 0x061E70, 0x061F02, 0x0623FE, 0x0632A8, 0x063150,
         0x063312, 0x0631FC, 0x062F08, 0x061FEA)              # order of the calls in 0x049BA4 (049C22 .. 049C76)


def cam_still(where):
    return lambda duty, pos, target: where


def cam_short(by):
    """follows a moving target, but always `by` degrees short"""
    return lambda duty, pos, target: max(target - by, 0.)


def cam_moves(hold, stop=60.):
    """ASSUMPTION, not ROM: 2 deg/s for every % of duty above or below the cam's own hold duty, between 0 and a stop"""
    return lambda duty, pos, target: 0. if pos is None else min(max(pos + 2. * (duty - hold) * .016, 0.), stop)


def chain(job):
    """one warm drive on the ROM's own maps; returns (pass of each trip, pass each trip ended, target, duty, hold).
    load may be (low, high, passes for one sweep up or down): the target then moves all the time"""
    name, k, load, rpm, cam, hold0, passes, lift = job
    move = {'still': cam_still, 'short': cam_short, 'moves': cam_moves}[cam[0]](*cam[1:])
    sweep = load if isinstance(load, tuple) else None
    e = Rig(ROMS[k], bytes(len(BLANK)))
    H = 0xFFFF0000
    e.go(0x062EEC)
    for a in (0x9280, 0x9284, 0x9288, 0x928C):
        e.ram_f32(H | a, hold0)
    for a, v in {0x8E38: 20, 0x6364: 25, 0x65FC: 60, 0x6350: 88, 0x6354: 20, 0x63F8: sweep[0] if sweep else load, 0x6624: rpm, 0x64D8: 30,
                 0x36D8: 30, 0x36E0: 30, 0x6368: 88, 0x643C: .45, 0x6448: .45}.items():
        e.ram_f32(H | a, f32(v))
    for a, v in {0x67EC: 6000, 0x36E8: 0x01FE}.items():      # long since cranking; base angle (30) learned
        e.ram_u16(H | a, v)
    for a in (0x6455, 0x65BD, 0xAE09):
        e.ram_u8(H | a, 1)
    trips, ends, pos, duty, was = [], [], None, hold0, 0
    for p in range(1, passes + 1):
        if sweep:
            x = p / sweep[2] % 2
            e.ram_f32(H | 0x63F8, f32(sweep[0] + (sweep[1] - sweep[0]) * min(x, 2 - x)))
        pos = move(duty, pos, e.read_f32(H | 0x9244))
        for b in (0, 1):
            e.ram_f32(H | (0x44D4 + 4 * b), f32(30 + pos))
            e.go(0x061850, regs={4: b})
        e.ram_u8(H | 0x85D7, int(bool(lift) and lift[0] <= p < lift[1]))
        for a in CHAIN:
            e.go(a)
        duty = e.read_f32(H | 0x91C4)
        now = e.read_u8(H | 0x9128)
        if now > was:
            trips.append(p)
        if was > now:
            ends.append(p)
        was = now
    return name, tuple(trips), tuple(ends), round(e.read_f32(H | 0x9244), 1), round(duty, 1), round(e.read_f32(H | 0x9288), 1)


#        name, bin, load, rpm, cam, hold duty at the start, passes, pedal released from .. to
JOBS = [
    ('2500 rpm, target 30, 3.2 short, hold from 52', '20.19c', 2.25, 2500, ('still', 26.8), 52., 540, None),
    ('2500 rpm, target 30, 3.6 short, hold from 52', '20.19c', 2.25, 2500, ('still', 26.4), 52., 614, None),
    ('2500 rpm, target 30, 4 short, hold from 40', '20.19c', 2.25, 2500, ('still', 26.), 40., 900, None),
    ('2500 rpm, target 30, 20 short, hold from 48; pedal lifted at 700 .. 720', '20.19c', 2.25, 2500, ('still', 10.), 48., 1330,
     (700, 720)),
    ('1350 rpm, target 24.5, 4.3 short, hold from 52', '20.19c', 2.0, 1350, ('still', 20.2), 52., 540, None),
    ('1350 rpm, target 24.5, 4.8 short, hold from 52', '20.19c', 2.0, 1350, ('still', 19.7), 52., 614, None),
    ('4000 rpm, target 22.6, 2.4 short, hold from 52', '20.19c', 2.0, 4000, ('still', 20.17), 52., 540, None),
    ('4000 rpm, target 22.6, 2.8 short, hold from 52', '20.19c', 2.0, 4000, ('still', 19.77), 52., 614, None),
    ('2500 rpm, target 10, 4.7 ahead, hold from 25', '20.19c', 1.1, 2500, ('still', 14.7), 25., 540, None),
    ('2500 rpm, target 10, 5.1 ahead, hold from 25', '20.19c', 1.1, 2500, ('still', 15.1), 25., 614, None),
    ('1350 rpm, target 10, 7.3 ahead, hold from 25', '20.19c', .7, 1350, ('still', 17.3), 25., 614, None),
    ('moving cam, own hold duty 45, no stop', '20.19c', 2.25, 2500, ('moves', 45.), 45., 800, None),
    ('moving cam, own hold duty 45, stop at 26', '20.19c', 2.25, 2500, ('moves', 45., 26.), 45., 760, None),
    ('moving cam, own hold duty 55, no stop', '20.19c', 2.25, 2500, ('moves', 55.), 45., 800, None),
    ('moving cam, own hold duty 56.5, no stop', '20.19c', 2.25, 2500, ('moves', 56.5), 45., 760, None),
    ('2500 rpm, target sweeping 20 .. 28.3 at 10 deg/s, 4.5 short', '20.19c', (1.5, 1.75, 52), 2500, ('short', 4.5), 52., 614, None),
    ('the same at 40 deg/s', '20.19c', (1.5, 1.75, 13), 2500, ('short', 4.5), 52., 614, None),
    ('stock map, 2500 rpm, target 40, 4 short, hold from 52', 'stock', .5, 2500, ('still', 36.), 52., 614, None),
    ('20.19e map, 2500 rpm, target 30, 4 short, hold from 52', '20.19e', 2.25, 2500, ('still', 26.), 52., 614, None),
]
# passes on which the latch is expected to trip, per job
TRIPS = ((), (520,), (796,), (564, 1224), (), (521,), (), (516,), (), (508,), (509,), (), (656,), (), (618,), (507,), (514,), (511,), (513,))


def sec_H(rows):
    ok = True
    for r, want in zip(rows, TRIPS, strict=True):
        name, trips, ends, tgt, duty, hold = r
        good = trips == want
        # a trip: the counter [91D4] is 1 on the trip pass and reaches word [0D9E74] = 63 on the 62nd pass after it; then the
        # pulse sequence takes 5 x (3 + 3) passes
        good &= [b - a for a, b in zip(trips, ends)] == [H_LEN] * len(want) and len(ends) == len(trips)
        ok &= good
        txt = ', '.join(f'trip on pass {a} ({a * .016:.1f} s), over on {b}' for a, b in zip(trips, ends)) or 'no trip'
        print(f'          {name}: {txt}; end: target {tgt}, duty {duty}, hold {hold}' + ('' if good else '   UNEXPECTED'))
    # what the surface alone says: error at which 52.8 + term passes 56, and 24.4 + term falls below 18
    lim = []
    for rpm in (1300, 2000, 2500, 3000, 3600, 5500):
        for r in (0x0AF830, 0x0AF868):
            t = table2d(ROM, r)
            lim.append((next(i / 100 for i in range(1126) if look(t, i / 100, rpm) > 56 - 52.8),
                        next(i / 100 for i in range(1126) if look(t, -i / 100, rpm) < 18 - 24.4)))
    same = lim[0::2] == lim[1::2]
    want = [(4.64, 7.18), (3.85, 4.9), (3.37, 4.9), (2.79, 4.9), (2.56, 4.9), (2.56, 4.9)]
    print('          from the surface, degrees short / ahead at 1300, 2000, 2500, 3000, 3600, 5500 rpm:', lim[0::2])
    report('H', ok and same and lim[0::2] == want, f'duty-window latch through the control chain: {len(rows)} runs')


def sec_J():
    out, ok = [], True
    for k, init in (('20.19c', 1.0), ('20.19e', 1.0), ('stock', 0.5)):
        for prev, flag, b65, fires in ((0, 0, 1, 0), (0, 1, 1, 0), (2, 1, 1, 0), (2, 0, 1, 1), (2, 1, 0, 1), (0, 0, 0, 0)):
            e = Rig(ROMS[k], BLANK)
            for a, v in ((0x971B, flag), (0x65BD, b65), (0x8286, prev), (0x82AB, prev)):
                e.ram_u8(0xFFFF0000 | a, v)
            for a in range(0x3234, 0x3248 + 8 * 35, 4):
                e.ram_u32(0xFFFF0000 | a, 0x3E99999A)        # 0.3 everywhere
            e.go(0x045E96)
            e.go(0x0467F4)
            iam, stp = e.read_f32(0xFFFF3234), e.read_f32(0xFFFF323C)
            g = {e.read_f32(0xFFFF3248 + 8 * i) for i in range(35)}
            old = E.b2f(0x3E99999A)
            ok &= (iam, stp, g) == ((init, .25, {0.0}) if fires else (old, old, {old}))
            ok &= e.read_u8(0xFFFF8286) == e.read_u8(0xFFFF82AB) == 2 * flag
            if fires:
                out.append(f'{k} IAM {iam}')
    report('J', ok, 'cam code flag [971B] 1 -> 0, or 1 with [65BD] == 0: IAM to its initial value, step to 0.25, 35 FLKC records to 0; '
           'the other four cases write nothing: ' + ', '.join(out[::2]))


def look(t, x, y):
    """bilinear, clamped at the axis ends"""
    X, Y, g = t

    def cell(ax, v):
        if v <= ax[0]:
            return 0, 0.
        for i in range(len(ax) - 1):
            if v < ax[i + 1]:
                return i, (v - ax[i]) / (ax[i + 1] - ax[i])
        return len(ax) - 2, 1.
    (i, p), (j, q) = cell(X, x), cell(Y, y)
    return (1 - q) * ((1 - p) * g[j][i] + p * g[j][i + 1]) + q * ((1 - p) * g[j + 1][i] + p * g[j + 1][i + 1])


def sec_M2():
    """demand at EQUAL load and rpm: the bins use different axes, so cells cannot be compared by position"""
    T = {(k, n): table2d(r, a) for k, r in ROMS.items() for n, a in (('C', 0x0AF8D8), ('N', 0x0AF8F4))}
    ok = all(T[k, 'C'] == T[k, 'N'] for k in ('20.19c', '20.19e')) and T['20.19c', 'C'][:2] == T['20.19e', 'C'][:2]
    pts = [(.2 + .05 * i, 1300 + 50 * j) for i in range(77) for j in range(111)]
    want = {'20.19c': (6937, 3405, 20.0), '20.19e': (6990, 3438, 20.0)}
    sv = [(look(T['stock', 'C'], *p), look(T['stock', 'N'], *p)) for p in pts]
    print('          stock above 16.93 (Cruise / Non-Cruise):', *(sum(v[i] > 5300 / 313 for v in sv) for i in (0, 1)), 'of', len(pts))
    ok &= [sum(v[i] > 5300 / 313 for v in sv) for i in (0, 1)] == [1109, 1538]
    boost = max(max(v) for p, v in zip(pts, sv) if p[0] > 1.74)
    ok &= round(boost, 1) == 25.0
    for k in ('20.19c', '20.19e'):
        tv = [look(T[k, 'C'], *p) for p in pts]
        d = [(t - max(v), p) for t, v, p in zip(tv, sv, pts)]
        up, hi, top = sum(x > 1e-3 for x, _ in d), sum(t > 5300 / 313 for t in tv), max(d)
        full = [p for x, p in d if x > 19.9]
        print(f'          {k}: above both stock maps at {up} of {len(pts)} points (load 0.2 .. 4.0, 1300 .. 6800 rpm), above 16.93 at {hi}; '
              f'largest rise {top[0]:.1f}, at load {min(p[0] for p in full):.2f} .. {max(p[0] for p in full):.2f}, '
              f'{min(p[1] for p in full)} .. {max(p[1] for p in full)} rpm; largest cut {min(d)[0]:.1f} at load {min(d)[1][0]:.2f}, {min(d)[1][1]} rpm')
        ok &= (up, hi, round(top[0], 1)) == want[k]
    print('          load, rpm: stock Cruise / Non-Cruise -> 20.19c / 20.19e')
    for p, w in WANT_M.items():
        got = tuple(round(look(T[n], *p), 1) for n in (('stock', 'C'), ('stock', 'N'), ('20.19c', 'C'), ('20.19e', 'C')))
        ok &= got == w
        print(f'            {p[0]:.2f}, {p[1]}: {got[0]} / {got[1]} -> {got[2]} / {got[3]}' + ('' if got == w else f'  EXPECTED {w}'))
    a, b = T['20.19c', 'C'], T['20.19e', 'C']
    df = [(b[2][j][i] - a[2][j][i], a[0][i], a[1][j]) for j in range(16) for i in range(18) if a[2][j][i] != b[2][j][i]]
    print(f'          20.19e differs from 20.19c in {len(df)} cells per map, load {min(x[1] for x in df):.1f} .. {max(x[1] for x in df):.1f}, '
          f'{min(x[2] for x in df):.0f} .. {max(x[2] for x in df):.0f} rpm, by {min(df)[0]:+.1f} .. {max(df)[0]:+.1f} deg')
    ok &= (len(df), round(max(df)[0], 1)) == (34, 4.0)
    # Primary base timing against its Reference twin (records 0AE31C / 0AE338 against 0AE354 / 0AE370): the timing cap is inert
    t = {(k, r): table1(ROMS[k], r) for k in ROMS for r in (0x0AE31C, 0x0AE338, 0x0AE354, 0x0AE370)}
    ok &= all(t[k, 0x0AE31C] == t[k, 0x0AE354] and t[k, 0x0AE338] == t[k, 0x0AE370] for k in ROMS)
    report('M2', ok, 'demand at equal load and rpm; Primary base timing identical to its Reference twin in the three bins')


WANT_M = {(.5, 2000): (40.0, 40.0, 18.7, 18.7), (.8, 2500): (40.0, 27.5, 17.5, 17.5), (1.1, 2500): (11.9, 15.0, 10.0, 14.0),
          (1.5, 2500): (11.3, 15.0, 20.0, 20.0), (2.0, 2500): (12.5, 15.0, 29.5, 29.5), (2.5, 3000): (10.0, 10.0, 30.0, 30.0),
          (4.0, 3000): (10.0, 10.0, 30.0, 30.0), (2.0, 3800): (13.8, 13.8, 26.0, 26.0), (2.5, 4450): (0.0, 0.0, 12.2, 12.2)}


def table1(rom, r):
    """axes and data BYTES of a 2-D record, whatever the cell type"""
    nx, ny, px, py, pd = struct.unpack_from('>HHIII', rom, r)
    w = {0: 4, 4: 1, 8: 2}[rom[r + 16]]
    return rom[px:px + 4 * nx], rom[py:py + 4 * ny], rom[pd:pd + w * nx * ny], rom[r + 16:r + 28]


def sec_N():
    """states that sit between the true and the altered limit: equal on the real ROM, different on the altered copy"""
    a = startA(30., 30., 5., 5.)
    a.wf(A0.sp, 5250.)
    a.wh(A0.cnt, 313)
    a.wh(0xAC60, 100)
    c = fill({0x91CC: 100., 0x92F0: 0., 0x9300: 1.19, 0x91D0: 50., 0x92F4: .9, 0x9304: .3}, {0xAE09: 1, 0x97E8: 124}, {})
    b = fill({0x6350: 85., 0x6624: 700., 0x9154: 16., 0x9158: 36.}, {0xAE09: 1, 0x65BD: 1, 0x9124: 1},
             {0x67EE: 100, 0x9688: 400, 0x968A: 400, 0x968C: 400, 0x968E: 400, 0x9692: 2499, 0x24F0: 0x00FF})
    n = 0
    for addr, val, m, entry, model in ((0x0C54D8, struct.pack('>f', 5200.), a, 0x090930, m_A),
                                       (0x0D8A55, b'\x7C', c, 0x072674, m_C), (0x0C49CE, b'\x09\xC3', b, 0x06E7D8, m_B)):
        rom = bytearray(ROM)
        rom[addr:addr + len(val)] = val
        n += compare(ROM, bytes(m.ram), entry, model)[0] and not compare(bytes(rom), bytes(m.ram), entry, model)[0]
    report('N', n == 3, f'{n} of 3 altered thresholds (5300 -> 5200, 125 -> 124, 2500 -> 2499) are caught')


def coverage(seen, lo, hi, name):
    """instructions of [lo, hi) never executed in A .. C (pool words are not in the executed set)"""
    return f'{name} {len([a for a in seen if lo <= a < hi])}'


def aside(section):
    """run one section in a worker process: its printed lines and the checks that failed"""
    FAILS.clear()
    with contextlib.redirect_stdout(io.StringIO()) as out:
        globals()[section]()
    return out.getvalue(), list(FAILS)


def show_aside(fut):
    text, bad = fut.result()
    print(text, end='', flush=True)
    FAILS.extend(bad)


if __name__ == '__main__':
    pool = ProcessPoolExecutor(max_workers=max(1, (os.cpu_count() or 2) - 2))
    later = {n: pool.submit(aside, n) for n in ('sec_E', 'sec_D', 'sec_F', 'sec_M2')}
    runs = [pool.submit(chain, j) for j in sorted(JOBS, key=lambda j: -j[6])]      # longest first
    sec_I()
    seen = sec_random('A', 0x090930, m_A, state_A, 1000, '0x090930')
    seen |= sec_random('B', 0x06E7D8, m_B, state_B, 700, '0x06E7D8')
    seen |= sec_random('C', 0x072674, m_C, state_C, 1200, '0x072674')
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    print('       instructions executed in A .. C:', coverage(seen, 0x090930, 0x090942, '0x090930'),
          coverage(seen, 0x090966, 0x090E8A, '0x090966..0x090E89'), coverage(seen, 0x09111A, 0x091156, '0x09111A..0x091155'),
          coverage(seen, 0x06E7D8, 0x06EF94, '0x06E7D8..0x06EF93'), coverage(seen, 0x072674, 0x0729B4, '0x072674..0x0729B3'),
          coverage(seen, 0x058318, 0x05836C, '0x058318'), coverage(seen, 0x0A6728, 0x0A67BC, '0x0A6728..0x0A67BB'))
    for n in ('sec_D', 'sec_E', 'sec_F'):
        show_aside(later[n])
    sec_G()
    sec_J()
    sec_M()
    show_aside(later['sec_M2'])
    done = {r[0]: r for r in (f.result() for f in runs)}
    sec_H([done[j[0]] for j in JOBS])
    sec_N()
    print(f'{"ALL PASS" if not FAILS else "FAILED: " + " ".join(FAILS)}   {time.time() - T0:.1f} s')
    sys.exit(1 if FAILS else 0)
