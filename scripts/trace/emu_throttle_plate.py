#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/throttle_plate_trace.txt -- throttle plate target to the motor.

    python3 scripts/trace/emu_throttle_plate.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin (the code of every function below
               is asserted byte-identical in the three bins; the calibration that differs is printed).

What it does
------------
Each function is executed in scripts/sh2e_emu.py with its callees run from ROM (only the interrupt-mask pair
0x00317C / 0x003190 is stubbed) and compared with a Python model written from the bytes. Per case it asserts the
exact SET of non-stack RAM bytes written and every written byte, bit for bit.

  A  0x04F2E8, 0x0BC1E0, 0x04F2CC   plate target copy, sum with the idle-air plate, 51-cell delay line
                                    (shipped bytes AND patched copies of the ROM image in memory with the delay
                                    selector bytes 0x0F8A84 / 0x0F8A86 changed -- the delay path is closed as shipped)
  B  0x0BC328, 0x0BBF98             start adder [8440], final plate target [842C] (modes 0..3, selector [844C])
  C  0x0BD7C0                       idle-air plate [8798] from the airflow demand [87B0] (modes 0, 1, 2); the
                                    forward / inverse cancellation at K = 1 on a grid and on 4,002 further points
                                    (worst deviation PRINTED, not a bound); the jump to the ceiling at K > 1
  D  0x04FD8E, 0x04FDB8, 0x04FEF2, 0x04FE00, 0x04FD4C   limits, sums, the [87B0] writer, the task-9 thunk
  E  0x050222 (via thunk 0x0500E4)  base idle air by coolant [87E8]; the init seed chain 0x006584 -> 0x01F870 ->
                                    0x0500E8 (what the seed is when the ADC word [405E] is still zero)
  F  0x050720, 0x0508AA             the minimum idle air [88F4] / [88EC] ('Idle Airflow Min Target Decel ...');
                                    the sample clock: 0x050A5A then 0x050720 over 20 passes with a trigger pass
  G  0x0BD914, 0x0579B4, 0x0BBC5E   motor position target [8CE0], its count [8D5E], the monitor's input cells
                                    (all modes, byte [9739] 0 / non-zero); the WRITE SET of 0x0BBCF8
  H  0x0578CE tail: 0x007DA4 / 0x007F68   signed duty -> on-chip words 0xFFFFF590 / 0xFFFFF592
  I  0x01F4E0, 0x05D3E2             percent cell [62E0] and the SSM byte getter (index 0x15)
  J  0x055062, 0x054FD6, 0x0184FC, 0x0554EC, 0x0556A0, 0x053C2C, 0x0530E4, 0x054F36   small term writers, the
                                    reset stub of the learned-air record, the writer of byte [5FB6]
  K  the chain as task 9 runs it (0x04FD4C, 0x04F1E8, 0x0BD914, 0x0579B4) and the closed forms of the ANSWER
  L  calibration, stock vs 20.19c vs 20.19e (what was compared is printed; what differs OUTSIDE it is asserted)
  M  0x051EF4, 0x052084             the idle-speed feedback term [8998]: candidate, hold, the two limits and the
                                    final cap by record 0x0AEFA8(engine speed) (full models, added by the settle pass)
  N  modes 1..3 of 0x0BC328 / 0x0BBF98 / 0x0BD7C0 / 0x0BD914 under random live cells: side cells only, results
     constant
  O  static scan (no emulation): every PC-relative load of the kept-record addresses 0xFFFF20F4 / 20FC / 2138 /
     2150 / 345C in the functions of disassembly/maps/function_census.json, classified as a read, a validation
     (0x0BDCB6) or a write (0x0BDBCC with the record in r4) -- the store sites the trace lists, and no other

Float arithmetic in the models is exact and rounded TOWARD ZERO (the emulator's and the SH7058's only mode,
corrections items 106 / 110); fmac is fused, as in the emulator. No assertion depends on the difference between a
fused and an unfused fmac: in the fmac chain of 0x050720 every product is by 1.0 (cal 0x0D648C / 0x0D6490 /
0x0D6494), which is exact, so both forms round the same sum once. 0x051EF4 has a second fmac ([899C] += gain * step,
051FD2) whose product is not exact: the bit-for-bit comparison there is against the emulator's FUSED fmac only, and
nothing in the trace depends on the last bit of [899C].
The helper emulator (lookups run from ROM for the models) has its step counter reset before every call: the
emulator counts steps per object, not per call, and an unreset helper stops after 5,000,000 cumulative steps
(found by the settle pass when the random sweep of section C was added).
Names are neutral: nothing here establishes what a RAM cell physically is.
"""
import hashlib
import math
import os
import random
import struct
import sys
import time
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402
import desc_types as DT       # noqa: E402

BINS = {
    '20.19c': ('rom/AE5L600L 20g rev 20.19c.bin', '92cae8275cd4f9b473a3a9e36efe6449'),
    'stock': ('rom/ae5l600l.bin', 'a8ea39d447f977e270e27ee670243c88'),
    '20.19e': ('rom/AE5L600L 20g rev 20.19e.bin', 'a249be081121f49f20ae0b32f079f114'),
}
ROMS = {}
for _k, (_p, _md5) in BINS.items():
    _b = open(os.path.join(REPO, _p), 'rb').read()
    assert hashlib.md5(_b).hexdigest() == _md5, f'wrong bin for {_k}'
    ROMS[_k] = _b
ROM = ROMS['20.19c']
T0 = time.time()
RNG = random.Random(20261129)
RNG2 = random.Random(2026112903)      # settle-pass additions draw from their own stream: sections A..L keep their cases

f2b, b2f = E.f2b, E.b2f
RAM_LO = E.RAM_LO
M32 = 0xFFFFFFFF
F0 = 0
F1 = 0x3F800000


def u(a):
    return 0xFFFF0000 | a


def fb(x):
    return f2b(float(x))


# ------------------------------------------------------------------ float helpers on BITS (round toward zero)
def _rz(q, fallback):
    if q == 0:
        return f2b(fallback)
    return E.rz_bits(q)


def fadd(a, b):
    x, y = b2f(a), b2f(b)
    if not (math.isfinite(x) and math.isfinite(y)):
        return f2b(x + y)
    return _rz(Fraction(x) + Fraction(y), x + y)


def fsub(a, b):
    """fsub FRm,FRn with a = FRn, b = FRm: a - b"""
    x, y = b2f(a), b2f(b)
    if not (math.isfinite(x) and math.isfinite(y)):
        return f2b(x - y)
    return _rz(Fraction(x) - Fraction(y), x - y)


def fmul(a, b):
    x, y = b2f(a), b2f(b)
    if not (math.isfinite(x) and math.isfinite(y)):
        return f2b(x * y)
    return _rz(Fraction(x) * Fraction(y), x * y)


def fmac(f0, m, n):
    """fmac FR0,FRm,FRn: FRn = FR0 * FRm + FRn (fused in the emulator)"""
    x, y, z = b2f(f0), b2f(m), b2f(n)
    if not (math.isfinite(x) and math.isfinite(y) and math.isfinite(z)):
        return f2b(x * y + z)
    return _rz(Fraction(x) * Fraction(y) + Fraction(z), x * y + z)


def fgt(a, b):
    """fcmp/gt FRb,FRa: T = a > b (false when either is NaN)"""
    return b2f(a) > b2f(b)


def fmax(a, b):
    """0x0BE960(fr4 = a, fr5 = b): a if a > b else b"""
    return a if fgt(a, b) else b


def fmin(a, b):
    """0x0BE970(fr4 = a, fr5 = b): a if b > a else b"""
    return a if fgt(b, a) else b


def clamp(x, lo, hi):
    """0x0BE56C(fr4 = x, fr5 = lo, fr6 = hi)"""
    if not fgt(x, lo):
        return lo
    if fgt(hi, x):
        return x
    return hi


def safe_div(nb, db):
    """0x0BE628(fr4 = n, fr5 = d): n / d; d == 0 gives 0 for n == 0, else +-FLT_MAX"""
    n, d = b2f(nb), b2f(db)
    if d == 0.0:
        if n == 0.0:
            return F0
        return 0x7F7FFFFF if n > 0.0 else 0xFF7FFFFF
    if not (math.isfinite(n) and math.isfinite(d)):
        return f2b(n / d)
    return _rz(Fraction(n) / Fraction(d), n / d)


def i2f(n):
    """float FPUL,FRn of a signed 32-bit integer"""
    n = E.s32(n)
    return E.rz_bits(Fraction(n)) if n else 0


def ftrc(b):
    x = b2f(b)
    if x != x:
        return 0x80000000
    if x >= 2 ** 31:
        return 0x7FFFFFFF
    if x < -2 ** 31:
        return 0x80000000
    return int(x) & M32


def s8(v):
    v &= 0xFF
    return v - 256 if v & 0x80 else v


def s16(v):
    v &= 0xFFFF
    return v - 65536 if v & 0x8000 else v


def sat16(v):
    return min((v & 0xFFFF) + 1, 0xFFFF)


# ------------------------------------------------------------------ emulator plumbing
PERIPH = (0xFFFFF590, 0xFFFFF592)


class PEmu(E.Emu):
    """the stock emulator plus two write-only on-chip words (section H)"""

    def __init__(self, rom):
        super().__init__(rom)
        self.pw = {}

    def write(self, a, n, v):
        a &= M32
        if a in PERIPH and n == 2:
            self.pw[a] = v & 0xFFFF
            return
        super().write(a, n, v)


def new_emu(rom, ram):
    e = PEmu(rom)
    e.ram[:] = ram
    e.init[:] = b'\x01' * len(e.init)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190, r0=0)
    return e


_HELPER = {}
_LK = {}


def _helper(rom):
    k = id(rom)
    if k not in _HELPER:
        _HELPER[k] = E.Emu(rom)
        _HELPER[k].init[:] = b'\x01' * len(_HELPER[k].init)
    _HELPER[k].steps = 0          # E.Emu counts steps per OBJECT; without this the helper dies after 5,000,000
    return _HELPER[k]


def lk1(rom, desc, xb):
    """0x0BE830(r4 = record, fr4 = x) run from ROM -> fr0 bits"""
    k = (id(rom), 1, desc, xb)
    if k not in _LK:
        e = _helper(rom)
        e.FR[4] = xb
        assert e.call(0x0BE830, regs={4: desc}) == 'return'
        _LK[k] = e.FR[0]
    return _LK[k]


def lk2(rom, desc, xb, yb):
    """0x0BE8E4(r4 = record, fr4 = +4-axis coordinate, fr5 = +8-axis coordinate) -> fr0 bits"""
    k = (id(rom), 2, desc, xb, yb)
    if k not in _LK:
        e = _helper(rom)
        e.FR[4], e.FR[5] = xb, yb
        assert e.call(0x0BE8E4, regs={4: desc}) == 'return'
        _LK[k] = e.FR[0]
    return _LK[k]


def inv2(rom, desc, vb, yb):
    """0x0BDD9C(r4 = record, fr4 = target value, fr5 = +8-axis coordinate) -> +4-axis coordinate (base_timing_trace)"""
    k = (id(rom), 3, desc, vb, yb)
    if k not in _LK:
        e = _helper(rom)
        e.FR[4], e.FR[5] = vb, yb
        assert e.call(0x0BDD9C, regs={4: desc}) == 'return'
        _LK[k] = e.FR[0]
    return _LK[k]


def cnt16(rom, xb, stepb, offb=F0):
    """0x0BE5D8(fr4 = x, fr5 = step, fr6 = offset): clamp(trunc((x - offset) / step + 0.5), 0, 65535)"""
    k = (id(rom), 4, xb, stepb, offb)
    if k not in _LK:
        e = _helper(rom)
        e.FR[4], e.FR[5], e.FR[6] = xb, stepb, offb
        assert e.call(0x0BE5D8) == 'return'
        _LK[k] = e.R[0] & 0xFFFF
    return _LK[k]


def cnt8(rom, xb, stepb, offb=F0):
    """0x0BE5A8: the same with a ceiling of 255"""
    k = (id(rom), 5, xb, stepb, offb)
    if k not in _LK:
        e = _helper(rom)
        e.FR[4], e.FR[5], e.FR[6] = xb, stepb, offb
        assert e.call(0x0BE5A8) == 'return'
        _LK[k] = e.R[0] & 0xFF
    return _LK[k]


class Mem:
    """model view of RAM: the snapshot before the call plus the bytes the model writes"""

    def __init__(self, rom, ram):
        self.rom = rom
        self.ram = bytearray(ram)
        self.w = {}

    def _r(self, a, n):
        o = u(a) - RAM_LO
        return int.from_bytes(self.ram[o:o + n], 'big')

    def r8(self, a):
        return self._r(a, 1)

    def r16(self, a):
        return self._r(a, 2)

    def r32(self, a):
        return self._r(a, 4)

    def _w(self, a, n, v):
        a = u(a)
        b = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')
        o = a - RAM_LO
        self.ram[o:o + n] = b
        for i in range(n):
            self.w[a + i] = b[i]

    def w8(self, a, v):
        self._w(a, 1, v)

    def w16(self, a, v):
        self._w(a, 2, v)

    def w32(self, a, v):
        self._w(a, 4, v)

    def cf(self, a):
        return struct.unpack_from('>I', self.rom, a)[0]

    def cw(self, a):
        return struct.unpack_from('>H', self.rom, a)[0]

    def cb(self, a):
        return self.rom[a]


def blank():
    return bytearray(E.RAM_HI - RAM_LO + 1)


def put(ram, a, n, v):
    o = u(a) - RAM_LO
    ram[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')


def get(ram, a, n):
    o = u(a) - RAM_LO
    return int.from_bytes(ram[o:o + n], 'big')


COUNT = {}


def run_check(tag, rom, ram, entry, model, regs=None):
    """run entry in the emulator and the model on the same RAM; assert identical write sets; return (emu, mem)"""
    e = new_emu(rom, ram)
    assert e.call(entry, regs=regs or {}) == 'return', tag
    m = Mem(rom, ram)
    model(m)
    if e.writes != m.w:
        ks = sorted(set(e.writes) | set(m.w))
        bad = [(hex(k), e.writes.get(k), m.w.get(k)) for k in ks if e.writes.get(k) != m.w.get(k)]
        raise AssertionError(f'{tag}: emulator != model at {bad[:12]}')
    COUNT[tag] = COUNT.get(tag, 0) + 1
    return e, m


def seq(m, arg):
    """0x0717B2(r4 = arg): sequence byte [979D] -- +1 (saturating) when it equals arg, else 0xFF"""
    v = m.r8(0x979D)
    m.w8(0x979D, min(v + 1, 255) if v == (arg & 0xFF) else 0xFF)


# =================================================================== models
def model_04F2E8(m):
    m.w32(0x8434, m.r32(0x8550))


def model_04F2CC(m):
    m.w8(0x844E, 0 if fgt(m.r32(0x8434), m.cf(0x0D63C0)) else 1)


def delay_taken(m, target):
    a = s8(m.cb(0x0F8A86)) == 1
    b = s8(m.cb(0x0F8A84))
    if a and b != 0:
        return True
    if a:
        return False
    if s8(m.r8(0x65C0)) != 0:
        return False
    if fgt(m.cf(0x0F8AA0), target):
        return False
    if b == 1:
        return s8(m.r8(0x8910)) == 0
    return (b & M32) >= 2


def model_0BC1E0(m):
    target = m.r32(0x8550)
    per = fmul(i2f(m.r32(0x4158)), fb(0.25))
    s = fadd(m.r32(0x8434), m.r32(0x8798))
    take = delay_taken(m, target)           # reads [65C0] / [8910] before any store that could alias (none does)
    m.w32(0x8448, s)
    m.w32(0x8470, ~s)
    line = [m.r32(0x8478 + 4 * i) for i in range(51)]
    line = [s] + line[:50]
    for i in range(51):
        m.w32(0x8478 + 4 * i, line[i])
    if take:
        q = safe_div(fmul(per, m.cf(0x0F8AA4)), fb(8000.0))
        q = fsub(q, i2f(m.cb(0x0F8A85)))
        idx = ftrc(clamp(q, F0, fb(50.0))) & 0xFF
        m.w8(0x844D, idx)
        m.w32(0x8444, line[idx])
        m.w32(0x8474, ~line[idx])
        m.w8(0x844F, 1)
    else:
        m.w32(0x8444, s)
        m.w32(0x8474, ~s)
        m.w8(0x844F, 0)


def model_0BC328(mode):
    def f(m):
        r13 = s8(m.r8(0x854C))
        if mode == 0:
            x = m.r32(0x6624)
        elif mode == 1:
            x = m.cf(0x0C4CAC)
        else:
            x = m.cf(0x0C4CB0)
        if fgt(m.cf(0x0F8AA8), x):
            r13 = 1
        elif not fgt(m.cf(0x0F8AAC), x):
            r13 = 0
        cond = ((r13 & 0xFF) == 1 and m.r8(0x65BD) == 1 and m.r16(0x67EC) < m.cw(0x0F8A88)
                and fgt(m.cf(0x0F8AB0), m.r32(0x65FC)) and s8(m.r8(0x65F6)) != 1 and m.r8(0x65C0) == 1)
        v = clamp(lk1(m.rom, 0x0AF130, m.r32(0x6350)), F0, fb(84.0)) if cond else F0
        if mode == 0:
            seq(m, 18)
            m.w32(0x8440, v)
            m.w32(0x846C, ~v)
            m.w8(0x854C, r13)
        elif mode == 1:
            m.w32(0x845C, v)
        else:
            m.w32(0x8460, v)
    return f


def model_0BBF98(mode):
    def f(m):
        hi = m.cf(0x0F8A8C)
        if mode == 0:
            t, a, idle, prev = m.r32(0x8444), m.r32(0x8440), m.r32(0x8798), m.r32(0x842C)
            sel = m.r8(0x844C)
        else:
            k = {1: (0x0C4CBC, 0x0C4CD4, 0x0C4CC8), 2: (0x0C4CC0, 0x0C4CD8, 0x0C4CCC)}.get(mode, (0x0C4CC4, 0x0C4CDC, 0x0C4CD0))
            t, a, idle = m.cf(k[0]), m.cf(k[1]), m.cf(k[2])
            sel = 0
        c = clamp(fmax(t, fadd(a, idle)), F0, hi)
        if sel == 1:
            fin = clamp(m.r32(0x8430), F0, hi)
        elif sel == 2:
            fin = clamp(fadd(m.r32(0x8430), idle), F0, hi)
        elif sel == 3:
            fin = clamp(fadd(t, m.r32(0x843C)), F0, hi)
        else:
            fin = c
        if mode == 0:
            m.w32(0x8544, prev)
            m.w32(0x8548, c)
            seq(m, 19)
            m.w32(0x842C, fin)
            m.w32(0x8468, ~fin)
            m.w32(0x8438, c)
            m.w32(0x8464, ~c)
        else:
            m.w32({1: 0x8450, 2: 0x8454}.get(mode, 0x8458), fin)
    return f


def model_0BD7C0(mode):
    def f(m):
        if mode == 0:
            x, p, n = m.r32(0x87B0), m.r32(0x6898), m.r32(0x679C)
            ra, rb, r2, hi = 0x0AF1CC, 0x0AF194, 0x0AF398, m.cf(0x0F8AF0)
        else:
            x, p, n = fb(50.0), fb(600.0 if mode == 1 else 760.0), fb(1200.0)
            ra, rb, r2, hi = 0x0AB6F4, 0x0AB700, 0x0ABFC4, fb(20.0)
        a = lk1(m.rom, ra, x)
        k = lk1(m.rom, rb, p)
        v = fmul(lk2(m.rom, r2, a, n), k)
        inv = inv2(m.rom, r2, v, n)
        r = clamp(fmax(inv, m.r32(0x8C14)), m.cf(0x0F8AEC), hi)
        if mode == 0:
            m.w32(0x879C, a)
            m.w32(0x87B4, k)
            m.w32(0x87DC, v)
            m.w32(0x87B8, inv)
            seq(m, 5)
            m.w32(0x8798, r)
            m.w32(0x87D4, ~r)
        elif mode == 1:
            m.w32(0x87BC, r)
        else:
            m.w32(0x87C0, r)
    return f


def model_04FD8E(m):
    ect = m.r32(0x6350)
    m.w32(0x87C4, lk1(m.rom, 0x0AE88C, ect))
    m.w32(0x87C8, lk1(m.rom, 0x0AE8A0, ect))


def model_04FDB8(m):
    model_04FD8E(m)
    m.w32(0x87D0, fb(300.0))
    m.w32(0x87D4, ~m.r32(0x8798))


SUM_A = (0x87E8, 0x88EC, 0x8A14, 0x8A40, 0x8A50, 0x8AFC, 0x8B5C, 0x8B60, 0x345C, 0x8BF4, 0x8B14)
SUM_B = (0x87E8, 0x8998, 0x8A14, 0x8A40, 0x8A50, 0x8AE4, 0x8AFC, 0x8B5C, 0x8B60, 0x345C, 0x8BF4)


def model_04FEF2(m):
    spd, x7d68, rpm, ect, iat = m.r32(0x65FC), m.r32(0x7D68), m.r32(0x6624), m.r32(0x6350), m.r32(0x6364)
    b64f6 = m.r8(0x64F6)
    s = m.r32(SUM_A[0])
    for a in SUM_A[1:]:
        s = fadd(s, m.r32(a))
    s = fadd(s, F0)
    if not fgt(m.cf(0x0D6454), x7d68):
        m.w8(0x87E0, 1)
    if fgt(m.cf(0x0D6450), x7d68):
        m.w8(0x87E0, 0)
    m.w8(0x87E1, 0)
    r2 = 1 if s8(m.r8(0x87E0)) == 1 else 0
    if not fgt(m.cf(0x0D6460), rpm):
        m.w8(0x87E2, 1)
    if fgt(m.cf(0x0D645C), rpm):
        m.w8(0x87E2, 0)
    lim = (not fgt(m.cf(0x0D6448), spd) and not fgt(m.cf(0x0D644C), ect) and b64f6 == 0 and r2 == 1
           and not fgt(m.cf(0x0D6458), iat) and m.r8(0x87E2) == 1)
    if lim:
        m.w32(0x87CC, fmin(s, m.r32(0x87D0)))
    else:
        m.w32(0x87CC, s)
    m.w8(0x87D8, 1 if lim else 0)
    g = lk1(m.rom, 0x0AE8B4, m.r32(0x64D8))
    m.w32(0x87A8, g)
    if lim:
        cur = m.r32(0x87D0)
        if fgt(cur, g):
            m.w32(0x87D0, fmax(fsub(cur, m.cf(0x0D6464)), g))
        else:
            m.w32(0x87D0, fmin(fadd(cur, m.cf(0x0D6468)), g))


def model_04FE00(m):
    g = fmul(lk1(m.rom, 0x0AE7C4, m.r32(0x64D8)), m.r32(0x88EC))
    m.w32(0x87AC, g)
    sub, old = m.r32(0x8C20), m.r32(0x87A0)
    sel = s8(m.cb(0x0D617D))
    if sel == 0:
        v = fsub(fadd(fadd(m.r32(0x87CC), m.r32(0x8AE4)), m.r32(0x8998)), sub)
        new = clamp(v, m.r32(0x87C4), m.r32(0x87C8))
    elif sel == 1:
        s = m.r32(SUM_B[0])
        for a in SUM_B[1:]:
            s = fadd(s, m.r32(a))
        s = fadd(fadd(fsub(s, sub), m.r32(0x8B14)), F0)
        new = clamp(s, fmax(m.r32(0x87C4), g), m.r32(0x87C8))
    else:
        new = m.cf(0x0D626C)
    m.w32(0x87A0, new)
    m.w32(0x87B0, fadd(new, m.r32(0x8B30)))
    m.w32(0x87A4, fsub(new, old))


def model_04FD4C(m):
    model_04FEF2(m)
    model_04FE00(m)
    model_0BD7C0(0)(m)


TBL_A, TBL_B = 0x063FC4, 0x06403C
ALT_B = {8: 0x0AEA30, 3: 0x0AEA58, 9: 0x0AE9CC, 4: 0x0AEA08}
SEL = {  # (flag, [90BE] == 1) -> state -> cell (7 gives the pair: [69E4] != 1, [69E4] == 1)
    (1, 1): {1: 0x87F8, 2: 0x8804, 3: 0x880C, 4: 0x8814, 8: 0x881C, 7: (0x8814, 0x881C)},
    (1, 0): {1: 0x8848, 2: 0x8850, 3: 0x8858, 4: 0x8860, 8: 0x8868, 7: (0x8860, 0x8868)},
    (0, 1): {1: 0x8800, 2: 0x8808, 3: 0x8810, 4: 0x8818, 8: 0x8820, 7: (0x8818, 0x8820)},
    (0, 0): {1: 0x884C, 2: 0x8854, 3: 0x885C, 4: 0x8864, 8: 0x886C, 7: (0x8864, 0x886C)},
}


def table_rows(rom, base):
    return [struct.unpack_from('>III', rom, base + 12 * i) for i in range(10)]


def model_050222(m):
    ect, spd = m.r32(0x6350), m.r32(0x65FC)
    flag = 1 if s8(m.r8(0x65C5)) == 1 else 0
    b90be, b69e4, b65c0 = m.r8(0x90BE), s8(m.r8(0x69E4)), m.r8(0x65C0)
    crank = s8(m.r8(0x726C)) == 1
    st = m.r8(0x8970)
    alt = s8(m.r8(0x8A9D)) == 1
    rows = table_rows(m.rom, TBL_A if flag else TBL_B)
    rawbase = 0x8898 if flag else 0x88C0
    for i, (rec, p1, p2) in enumerate(rows):
        if not flag and alt and i in ALT_B:
            rec = ALT_B[i]
        m.w32(p2 & 0xFFFF, m.r32(p1 & 0xFFFF))
        raw = lk1(m.rom, rec, ect)
        m.w32(rawbase + 4 * i, raw)
        prev = m.r32(p2 & 0xFFFF)
        m.w32(p1 & 0xFFFF, raw if fgt(fadd(prev, m.cf(0x0D647C)), raw) else prev)
    cell = SEL[(flag, 1 if b90be == 1 else 0)].get(st)
    if isinstance(cell, tuple):
        cell = cell[1] if b69e4 == 1 else cell[0]
    if cell is not None:
        m.w32(0x87EC, m.r32(cell))
    if s8(b65c0) == s8(m.r8(0x88E8)) and st == 7:
        if m.r8(0x88E9) != 7:
            m.w8(0x87E4, 1)
    else:
        m.w8(0x87E4, 0)
    tgt, cur = m.r32(0x87EC), m.r32(0x87E8)
    if s8(m.r8(0x87E4)) == 1:
        d = fsub(tgt, cur) & 0x7FFFFFFF
        m.w32(0x87F0, fmul(safe_div(d, m.r32(0x8928)), fb(8.0)))
        step = m.r32(0x87F0)
    elif not fgt(cur, tgt):
        step = m.cf(0x0D646C)
    else:
        step = m.cf(0x0D6470) if fgt(m.cf(0x0D6478), spd) else m.cf(0x0D6474)
    m.w32(0x87F4, step)
    if crank:
        m.w32(0x87E8, tgt)
    elif fgt(cur, tgt):
        m.w32(0x87E8, fmax(fsub(cur, step), tgt))
    else:
        m.w32(0x87E8, fmin(fadd(cur, step), tgt))
    m.w8(0x88E8, b65c0)
    m.w8(0x88E9, st)


def model_0500E8(m):
    """init stub (kernel init 0x047C40 at 0481A6): seed the ten cells of the selected pointer table"""
    ect = m.r32(0x6350)
    flag = s8(m.r8(0x65C5)) == 1
    alt = s8(m.r8(0x8A9D)) == 1
    for i, (rec, p1, p2) in enumerate(table_rows(m.rom, TBL_A if flag else TBL_B)):
        if not flag and alt and i in ALT_B:
            rec = ALT_B[i]
        m.w32(p1 & 0xFFFF, lk1(m.rom, rec, ect))
    m.w8(0x88E8, m.r8(0x65C0))
    m.w8(0x88E9, 1)


def model_050720(m):
    rpm, spd, ect = m.r32(0x6624), m.r32(0x65FC), m.r32(0x6350)
    b6254, b85d7, b65c0 = m.r8(0x6254), m.r8(0x85D7), m.r8(0x65C0)
    code = m.r8(0x9714) != 0 or m.r8(0x9704) != 0
    c1 = sat16(m.r16(0x8906)) if b6254 == 1 else 0
    m.w16(0x8906, c1)
    c2 = sat16(m.r16(0x8908)) if b85d7 == 1 else 0
    m.w16(0x8908, c2)
    if m.r16(0x8912) != m.cw(0x0D6218):
        return
    tbl = lk2(m.rom, 0x0AF090, rpm, ect)
    m.w32(0x88FC, tbl)
    k = m.cf(0x0D6498) if s8(m.r8(0x3470)) == 1 else F1
    m.w32(0x8900, k)
    lim = s16(m.cw(0x0D6214)) & M32
    if s8(m.cb(0x0D617E)) == 90:
        apply = b6254 == 0 or (s16(c1) & M32) < lim
    else:
        apply = b85d7 == 0 or (s16(c2) & M32) < lim
    mn = fmax(m.cf(0x0D6484), F0) if apply else F0
    if not fgt(m.cf(0x0D6480), spd) and b65c0 == 0:
        a = fmul(fmax(m.r32(0x8A14), F0), k)
        acc = fmac(a, m.cf(0x0D648C), tbl)
        acc = fmac(m.r32(0x8A50), m.cf(0x0D6490), acc)
        acc = fmac(m.r32(0x345C), m.cf(0x0D6494), acc)
        mn = fmax(acc, mn)
    if code:
        mn = fmax(mn, m.cf(0x0D6488))
    if not fgt(ect, m.cf(0x0D649C)):
        mn = fmin(mn, m.cf(0x0D64A0))
    m.w32(0x88F8, mn)
    cur = m.r32(0x88F4)
    if fgt(cur, mn):
        m.w32(0x88F4, fmax(fsub(cur, m.cf(0x0D64A4)), mn))
    elif fgt(mn, cur):
        m.w32(0x88F4, fmin(fadd(cur, m.cf(0x0D64A8)), mn))


def model_0508AA(m):
    crank = s8(m.r8(0x726C)) == 1
    flag = s8(m.r8(0x65C5)) == 1
    b65c0, ect, spd = m.r8(0x65C0), m.r32(0x6350), m.r32(0x65FC)
    if not crank:
        if not fgt(m.cf(0x0D64B0), ect):
            m.w8(0x890A, 1)
    else:
        m.w8(0x890A, 0)
    clear = True
    if not flag and b65c0 != 0 and not fgt(m.cf(0x0D64AC), spd) and s8(m.r8(0x890A)) != 0:
        if m.r8(0x8904) == 1 and fgt(fb(0.09999999), m.r32(0x88F0)):
            clear = True
        else:
            clear = False
            if b65c0 == 1 and s8(m.r8(0x890B)) == 0 and not fgt(m.cf(0x0D64B4), spd):
                m.w8(0x8904, 1)
    if clear:
        m.w8(0x8904, 0)
    m.w8(0x890B, b65c0)
    if s8(m.r8(0x8904)) == 1:
        m.w32(0x88F0, lk1(m.rom, 0x0AEAD0, spd))
    else:
        m.w32(0x88F0, F0)
    m.w32(0x88EC, fmax(m.r32(0x88F4), m.r32(0x88F0)))


def model_0BD914(mode):
    def f(m):
        if mode == 0:
            rpm, off, lim, t = m.r32(0x6624), m.r32(0x20F4), m.r32(0x2138), m.r32(0x842C)
            b2, b3, b4, b5 = m.r8(0x8CA2), m.r8(0x8CA3), m.r8(0x8CA4), m.r8(0x8CA5)
        else:
            rpm = m.r32(0x6624)
            b2 = b3 = b4 = b5 = 0
            k = (0x0C4D00, 0x0C4D08, 0x0C4D10) if mode == 1 else (0x0C4D04, 0x0C4D0C, 0x0C4D14)
            off, lim, t = m.cf(k[0]), m.cf(k[1]), m.cf(k[2])
        lim2 = m.r32(0x2150)
        top = lim if fgt(m.cf(0x0F8A90), rpm) else fadd(off, fb(15.0))
        if b2 == 1:
            v, hi = fadd(m.r32(0x8C88), off), top
        elif b3 == 1:
            v, hi = m.r32(0x8C7C), top
        elif b4 == 1:
            v, hi = fadd(m.r32(0x8CF8), off), top
        elif b5 == 1:
            v, hi = m.r32(0x8CF0), lim2
        else:
            v, hi = fadd(t, off), lim
        r = clamp(v, F0, hi)
        if mode == 0:
            m.w32(0x8CDC, top)
            seq(m, 20)
            m.w32(0x8CE0, r)
            m.w32(0x8CE4, ~r)
        elif mode == 1:
            m.w32(0x8CE8, r)
        else:
            m.w32(0x8CEC, r)
    return f


STEP_CNT = 0x3CFA0000        # 0.030517578125 = 1 / 32.768


def model_0579B4(m):
    m.w16(0x8D58, m.r16(0x8D5E))
    m.w8(0x8D66, m.r8(0x8D65))
    new = cnt16(m.rom, m.r32(0x8CE0), STEP_CNT)
    m.w16(0x8D5E, new)
    m.w16(0x8D60, cnt16(m.rom, m.r32(0x2150), STEP_CNT))
    m.w8(0x8D65, m.r8(0x8CAF))
    m.w16(0x8D56, m.r16(0x8D2C))
    a = cnt16(m.rom, m.r32(0x20F4), STEP_CNT)
    d = max(a, new) - max(a, m.r16(0x8D58))
    m.w16(0x8D2C, max(-32768, min(32767, d)))
    m.w8(0x8D52, 0)
    m.w8(0x8D64, 0)
    m.w8(0x8D63, 0)


def model_0BBC5E(mode=0):
    def f(m):
        if mode == 0:
            if m.r8(0x9739) == 0:
                act, tgt = fsub(m.r32(0x44B4), m.r32(0x20F4)), fsub(m.r32(0x8CE0), m.r32(0x20F4))
            else:
                act, tgt = fsub(m.r32(0x44B8), m.r32(0x20FC)), fsub(m.r32(0x8CE0), m.r32(0x20FC))
            seq(m, 22)
            m.w32(0x9758, act)
            m.w32(0x6AA8, ~act)
            m.w32(0x975C, tgt)
            m.w32(0x6AAC, ~tgt)
        elif mode == 1:
            m.w32(0x6A9C, fsub(fb(18.0), fb(15.0)))      # constants: target 18 - stop 15
        else:
            m.w32(0x6AA0, fsub(fb(20.0), fb(14.0)))      # constants: target 20 - stop 14
    return f


def model_01F4E0(m):
    plate, idle = m.r32(0x62DC), m.r32(0x8798)
    m.w32(0x62E0, fmul(safe_div(plate, m.cf(0x0F8A8C)), fb(100.0)))
    t1 = fadd(idle, m.cf(0x0C32DC))
    if fgt(t1, plate):
        m.w8(0x634C, 1)
    elif not fgt(fadd(t1, m.cf(0x0C32E0)), plate):
        m.w8(0x634C, 0)
    if s8(m.r8(0x844E)) != 0 and m.r8(0x5E96) < 2:
        if m.r8(0x634C) == 1:
            m.w8(0x6311, 1)
    else:
        m.w8(0x6311, 0)
    if s8(m.r8(0x6311)) == 0:
        m.w32(0x62F8, fmax(fsub(plate, idle), F0))
    else:
        m.w32(0x62F8, F0)


def model_055062(m):
    edge, cur, avg, cnt, prev = s8(m.r8(0x8E98)), m.r32(0x345C), m.r32(0x3464), m.r16(0x346C), s8(m.r8(0x8BEC))
    if prev == 0 and edge != 0 and cnt > m.cw(0x0D61C0):
        go = True
        if s8(m.r8(0x3470)) == 0:
            cur = avg
            m.w16(0x3470, 0x01FE)
        elif not fgt(m.cf(0x0D62F8), avg):
            cur = fadd(cur, m.cf(0x0D6300))
        elif not fgt(avg, m.cf(0x0D62FC)):
            cur = fsub(cur, m.cf(0x0D6304))
        else:
            go = False
        if go:
            m.w32(0x346C, 0x0000FFFF)
    m.rec = clamp(cur, m.cf(0x0D6308), m.cf(0x0D630C))      # stored through 0x0BDBCC(r4 = 0xFFFF345C) on every call
    m.w8(0x8BEC, edge)


def model_0184FC(m):
    """byte [5FB6], the enable of the plate floor [8C14]"""
    ok = s8(m.r8(0x5DB4)) != 1 and m.r8(0x5F93) == 1 and fgt(m.r32(0x5F5C), F0) and m.r8(0x64F5) == 1
    m.w8(0x5FB6, 1 if ok else 0)


def model_0554EC(m):
    rpm, a, b = m.r32(0x6624), m.r32(0x5F5C), m.r32(0x5D90)
    x = a if s8(m.cb(0x0D614C)) == 90 else fsub(a, b)
    m.w32(0x8C18, x)
    if m.r8(0x5FB6) == 1:
        v = lk2(m.rom, 0x0AF100, rpm, x)
        m.w32(0x8C1C, v)
        m.w32(0x8C14, fmin(v, m.cf(0x0D6330)))
    else:
        m.w32(0x8C14, F0)


def model_0556A0(m):
    cur, tgt = m.r32(0x8C20), m.r32(0x8C24)
    if s8(m.r8(0x8C41)) == 1:
        if s8(m.r8(0x8C43)) == 0:
            m.w32(0x8C20, fmin(fadd(cur, m.cf(0x0D6768)), tgt))
        else:
            m.w32(0x8C20, tgt)
    else:
        m.w32(0x8C20, fmax(fsub(cur, m.cf(0x0D676C)), F0))


def model_053C2C(m):
    m.w32(0x8AE4, fmax(m.r32(0x8AE8), m.r32(0x8AEC)))


def model_0530E4(m):
    m.w32(0x8A50, fmax(fsub(m.r32(0x8A50), m.cf(0x0D6638)), m.r32(0x8A4C)))


def model_054F36(m):
    v = m.r32(0x8BBC)
    d = fsub(m.r32(0x8B9C), m.r32(0x8B90))
    if not fgt(m.cf(0x0D6750), d) and not fgt(v, m.cf(0x0D6754)):
        v = fmul(v, m.cf(0x0D6758))
    m.w32(0x8B60, v)


OTHERS_FB = (0x8A14, 0x8A40, 0x8A50, None, 0x8AFC, 0x8B5C, 0x8B60, 0x345C, 0x8BF4)      # None = [8AE4] read at entry
EPS_88EC = 0x3B960000        # 0.004577637, pool 0x0524EC


def model_052084(m):
    """the feedback term [8998] (GBR 0xFFFF8998); every cell is read at entry unless the listing reads it later"""
    rpm, spd, x6634, x6628 = m.r32(0x6624), m.r32(0x65FC), m.r32(0x6634), m.r32(0x6628)
    t8ae4, t87cc, t87ac, t8b14 = m.r32(0x8AE4), m.r32(0x87CC), m.r32(0x87AC), m.r32(0x8B14)
    w67ec = m.r16(0x67EC)
    b65bf, b8a74, b5be3, b5be2, b65c0 = m.r8(0x65BF), s8(m.r8(0x8A74)), m.r8(0x5BE3), m.r8(0x5BE2), m.r8(0x65C0)
    crank = s8(m.r8(0x726C)) == 1                   # 0x02F8EA
    b7c9d = m.r8(0x7C9D)
    flag = s8(m.r8(0x65C5)) == 1                    # 0x022CF4
    b5fb6, b5fb7, b6254, b85d7 = s8(m.r8(0x5FB6)), s8(m.r8(0x5FB7)), s8(m.r8(0x6254)), m.r8(0x85D7)
    x895c = m.r32(0x895C)
    # --- every pass: seven pass counters, three latches, the speed hysteresis byte
    m.w16(0x8A00, sat16(m.r16(0x8A00)) if b5be2 == 1 else 0)
    if crank:
        m.w8(0x8A10, 0)
    elif not fgt(x895c, rpm):
        m.w8(0x8A10, 1)
    if b65bf == 1:
        m.w16(0x8A02, sat16(m.r16(0x8A02)))
        m.w16(0x8A04, 0)
    else:
        m.w16(0x8A02, 0)
        m.w16(0x8A04, sat16(m.r16(0x8A04)))
    m.w16(0x8A06, sat16(m.r16(0x8A06)) if b5be3 == 0 else 0)
    m.w16(0x8A0C, sat16(m.r16(0x8A0C)) if b7c9d == 0 else 0)
    if crank:
        m.w8(0x8A11, 0)
        m.w8(0x8A12, 0)
    else:
        thr = fadd(x6628, m.cf(0x0D658C))
        if not fgt(thr, rpm):
            m.w8(0x8A11, 1)
        if s8(m.r8(0x8A11)) == 1 and fgt(thr, rpm):
            m.w8(0x8A12, 1)
    if b65c0 == 0:
        m.w16(0x8A08, sat16(m.r16(0x8A08)))
        m.w16(0x8A0A, 0)
    else:
        m.w16(0x8A08, 0)
        m.w16(0x8A0A, sat16(m.r16(0x8A0A)))
    if not fgt(m.cf(0x0D6598), spd):
        m.w8(0x8A13, 1)
    elif fgt(m.cf(0x0D6594), spd):
        m.w8(0x8A13, 0)
    # --- the sample clock and the enable
    if m.r16(0x8912) != m.cw(0x0D6218):
        return
    if s8(m.r8(0x8910)) != 1:
        m.w32(0x8998, F0)
        return
    if flag:
        cap, thr2 = lk1(m.rom, 0x0AEFA8, rpm), m.cf(0x0D659C)
    else:
        cap, thr2 = lk1(m.rom, 0x0AEFB4, rpm), m.cf(0x0D65A0)
    v = m.r32(0x89F8)
    f_lo = f_hi = f_cap = 0
    if b65bf == 0 and not fgt(m.cf(0x0D6590), v):
        v = m.cf(0x0D6590)
        f_hi = f_cap = 1
    # --- hold: any one of these keeps the candidate at max(candidate, 0)
    x88ec = m.r32(0x88EC)
    cw = m.cw
    hold = fgt(fsub(F0, EPS_88EC), x88ec) or fgt(x88ec, fadd(F0, EPS_88EC))          # 0x0BE608([88EC], 0, eps)
    hold = hold or (b5be3 == 1 and b5be2 == 0)
    hold = hold or (b5be2 == 1 and not m.r16(0x8A00) > cw(0x0D622E))
    hold = hold or (not crank and m.r8(0x8A10) == 0)
    hold = hold or (b65bf == 1 and not m.r16(0x8A02) > cw(0x0D6230) and (b8a74 == 1 or m.cb(0x0D6183) == 0))
    hold = hold or b7c9d == 1
    hold = hold or not m.r16(0x8A0C) > cw(0x0D6232)
    if not hold and not flag:
        hold = (b65c0 == 0 and not m.r16(0x8A08) > cw(0x0D6234)) \
            or (cw(0x0D6236) != 0 and b65c0 == 1 and not m.r16(0x8A0A) > cw(0x0D6236))
    hold = hold or (cw(0x0D6238) != 0 and b5be3 == 0 and not m.r16(0x8A06) > cw(0x0D6238))
    hold = hold or (cw(0x0D623A) != 0 and b65bf == 0 and not m.r16(0x8A04) > cw(0x0D623A))
    hold = hold or b5fb6 == 1 or b5fb7 == 1
    hold = hold or not (s16(w67ec) & M32) >= (s16(cw(0x0D623C)) & M32)                 # cmp/hs on sign-extended words
    hold = hold or not fgt(m.cf(0x0D6588), spd)
    hold = hold or (b6254 == 1 and b85d7 == 0)
    if hold:
        v = fmax(v, F0)
        m.w8(0x89EA, 1)
    else:
        if m.r8(0x8A12) == 1 and not fgt(fadd(x895c, m.cf(0x0D64B8)), rpm):
            v = fmax(v, t8ae4 ^ 0x80000000)
        m.w8(0x89EA, 0)
    # --- the two limits
    if m.cb(0x0D617D) == 0:
        s = fadd(t8ae4, t87cc)
        lo = fsub(m.r32(0x87C4), s)
    else:
        s = m.r32(0x87E8)
        for a in OTHERS_FB:
            s = fadd(s, t8ae4 if a is None else m.r32(a))
        s = fadd(s, t8b14)
        lo = fsub(fmax(m.r32(0x87C4), t87ac), s)
    hi = fsub(m.r32(0x87C8), s)
    m.w32(0x89E0, lo)
    m.w32(0x89E4, hi)
    if not fgt(v, lo):
        v = lo
        f_lo = 1
    if not fgt(hi, v):
        v = hi
        f_hi = 1
    # --- the final cap: applied AFTER the limits
    if s8(m.r8(0x8A13)) == 1 and b65c0 == 0 and not fgt(thr2, x6634) and not fgt(cap, v):
        v = cap
        f_cap = 1
    m.w8(0x89EB, f_lo)
    m.w8(0x89EC, f_hi)
    m.w8(0x89ED, f_cap)
    m.w32(0x8998, v)


def fdiv(a, b):
    """fdiv FRm,FRn with a = FRn, b = FRm (finite, b != 0)"""
    x, y = b2f(a), b2f(b)
    return E.rz_bits(Fraction(x) / Fraction(y)) if x != 0.0 else F0


def model_051EF4(m):
    """candidate [89F8], then 0x052084, then the tracking of [899C]"""
    rpm, x61fc = m.r32(0x6624), m.r32(0x61FC)
    clock = m.r16(0x8912) == m.cw(0x0D6218)
    on = m.r8(0x8910) == 1
    x = fmul(i2f(m.r16(0x89E8)), fb(8.0))
    if clock and on:
        err = fsub(m.r32(0x89B8), x61fc)
        q = safe_div(err, m.cf(0x0D6568))
        if m.cb(0x0D6182) == 0:
            m.w32(0x89F8, fadd(fadd(m.r32(0x899C), m.r32(0x89CC)), m.r32(0x89D0)))
        else:
            m.w32(0x89F8, fmac(q, fdiv(rpm, fb(60.0)), fmul(err, m.cf(0x0D6580))))
    model_052084(m)
    if clock:
        if on:
            i = m.r32(0x899C)
            d = clamp(fsub(m.r32(0x8998), i), m.cf(0x0D6584) ^ 0x80000000, m.cf(0x0D6584))
            m.w32(0x89DC, d)
            g = lk1(m.rom, 0x0AE7D8, x)
            m.w32(0x89D8, g)
            m.w32(0x899C, fmac(g, d, i))
        else:
            m.w32(0x899C, F0)


# =================================================================== checks
def patched(rom, **kw):
    b = bytearray(rom)
    for a, v in kw.items():
        b[int(a[1:], 16)] = v & 0xFF
    return bytes(b)


def check_code_identity():
    spans = [(0x04F1E8, 0x04F206), (0x04F2CC, 0x04F2F2), (0x0BC1E0, 0x0BC2E2), (0x0BC328, 0x0BC418),
             (0x0BBF98, 0x0BC172), (0x0BD7C0, 0x0BD8B8), (0x04FD4C, 0x04FDD6), (0x04FE00, 0x05003C),
             (0x0500E4, 0x0506F0), (0x050720, 0x050A24), (0x0BD914, 0x0BDA10), (0x0579B4, 0x057A4C),
             (0x0BBC5E, 0x0BBCF8), (0x0578CE, 0x057928), (0x007DA4, 0x007DDA), (0x007F68, 0x007F9A),
             (0x01F4E0, 0x01F588), (0x05D3E2, 0x05D3F8), (0x055062, 0x0550EE), (0x0554EC, 0x055540),
             (0x0556A0, 0x0556F0), (0x053C2C, 0x053C44), (0x0530E4, 0x053100), (0x054F36, 0x054F60),
             (0x063FC4, 0x0640B4), (0x0BDD9C, 0x0BE4FA),
             # settle pass
             (0x051EF4, 0x051FEE), (0x052084, 0x05260E), (0x054FD6, 0x055000), (0x0184FC, 0x018534),
             (0x050A5A, 0x050DAA), (0x04F206, 0x04F26C), (0x056AAA, 0x056ADA), (0x0BBCF8, 0x0BBF7E),
             (0x01DC28, 0x01DC4A), (0x01DC9E, 0x01DE14), (0x01E77C, 0x01E786), (0x01EACA, 0x01EB66),
             (0x01EC2A, 0x01EC58), (0x01F148, 0x01F20E), (0x01F870, 0x01F896), (0x006584, 0x0065CC)]
    for lo, hi in spans:
        assert ROMS['stock'][lo:hi] == ROM[lo:hi] == ROMS['20.19e'][lo:hi], hex(lo)
    print(f'code identity: {len(spans)} spans (functions + the two pointer tables) byte-identical in stock / 20.19c / 20.19e')


def check_A():
    print('\n== A  0x04F2E8 / 0x0BC1E0 / 0x04F2CC ==')
    ram = blank()
    put(ram, 0x8550, 4, fb(12.5))
    run_check('04F2E8', ROM, ram, 0x04F2E8, model_04F2E8)
    for v in (-1.0, 0.0, 0.26, 40.0):
        ram = blank()
        put(ram, 0x8434, 4, fb(v))
        e, _ = run_check('04F2CC', ROM, ram, 0x04F2CC, model_04F2CC)
        assert e.writes[u(0x844E)] == (0 if v > 0.0 else 1)
    variants = {'shipped': ROM, 'stock': ROMS['stock'], '20.19e': ROMS['20.19e'],
                'F8A84=1': patched(ROM, x0F8A84=1), 'F8A84=2': patched(ROM, x0F8A84=2),
                'F8A84=0x80': patched(ROM, x0F8A84=0x80),
                'F8A86=1,F8A84=0': patched(ROM, x0F8A86=1), 'F8A86=1,F8A84=1': patched(ROM, x0F8A86=1, x0F8A84=1),
                'F8A84=2,F8A85=0': patched(ROM, x0F8A84=2, x0F8A85=0)}
    n = 0
    taken = {k: 0 for k in variants}
    for name, rom in variants.items():
        for _ in range(260):
            ram = blank()
            put(ram, 0x8550, 4, fb(RNG.choice([0.0, 0.1, 0.25, 0.26, 0.2600001, 5.0, 40.0, 86.0, -3.0])))
            put(ram, 0x8434, 4, fb(RNG.uniform(-2, 90)))
            put(ram, 0x8798, 4, fb(RNG.choice([0.0, 0.1, 1.73, 7.28, 26.8])))
            put(ram, 0x65C0, 1, RNG.choice([0, 0, 1, 0x80]))
            put(ram, 0x8910, 1, RNG.choice([0, 1, 2]))
            put(ram, 0x4158, 4, RNG.choice([0x7FFFFFFF, 0, 1, 20000, 64000, 96000, 150000, 160000, 400000, 1664000, 1700000,
                                            2000000, 0x80000000, 0xFFFFFFFF, RNG.randrange(1 << 21)]))
            for i in range(51):
                put(ram, 0x8478 + 4 * i, 4, fb(100.0 + i))
            e, m = run_check('0BC1E0', rom, ram, 0x0BC1E0, model_0BC1E0)
            taken[name] += e.writes[u(0x844F)]
            n += 1
    assert taken['shipped'] == taken['stock'] == taken['20.19e'] == 0, 'delay path taken with shipped bytes'
    assert taken['F8A86=1,F8A84=0'] == 0 and taken['F8A86=1,F8A84=1'] == 260
    assert 0 < taken['F8A84=1'] < taken['F8A84=2'] < 260
    print(f'   0x0BC1E0: {n} cases over {len(variants)} images equal the model; delay path taken:', taken)
    print('   -> with the shipped bytes (0x0F8A84 = 0, 0x0F8A86 = 0) [8444] = [8434] + [8798] on every call, [844F] = 0')
    # the delay length when the path is open: index vs engine speed ([4158] = 1.2e8 / rpm, flags trace)
    rom = patched(ROM, x0F8A84=2)
    print('   delay index when opened (image with 0x0F8A84 = 2): rpm -> cells')
    last = None
    for rpm in (72, 300, 500, 600, 700, 750, 800, 900, 1000, 1250, 1500, 1874, 1875, 2500, 6000):
        ram = blank()
        put(ram, 0x8550, 4, fb(5.0))
        put(ram, 0x4158, 4, int(1.2e8 / rpm))
        for i in range(51):
            put(ram, 0x8478 + 4 * i, 4, fb(100.0 + i))
        e, m = run_check('0BC1E0', rom, ram, 0x0BC1E0, model_0BC1E0)
        idx = e.writes[u(0x844D)]
        want = int(max(0.0, min(50.0, 3750.0 / rpm - 2.0)))
        assert abs(idx - want) <= 1 and (last is None or idx <= last), (rpm, idx, want)
        last = idx
        # the output is cell idx of the line AFTER the shift: cell 0 = this call's sum ([8434] + [8798] = 0 here),
        # cell k = the value that was in cell k - 1 before the call
        assert get(m.ram, 0x8444, 4) == (F0 if idx == 0 else fb(100.0 + idx - 1)), (rpm, idx)
        print(f'      {rpm:5d} rpm  [4158] = {int(1.2e8 / rpm):8d}  index {idx:2d}   (3750 / rpm - 2 = {3750.0 / rpm - 2:.2f})')
    # a step through the line: the value written k passes ago comes out at index k
    ram = blank()
    put(ram, 0x4158, 4, int(1.2e8 / 750))      # index 3
    hist = []
    for k in range(12):
        put(ram, 0x8550, 4, fb(10.0 + k))
        put(ram, 0x8434, 4, fb(10.0 + k))
        e, m = run_check('0BC1E0', rom, ram, 0x0BC1E0, model_0BC1E0)
        ram = bytearray(e.ram)
        hist.append(b2f(get(ram, 0x8444, 4)))
    assert hist[3:] == [10.0 + k for k in range(9)], hist
    print('   step test at 750 rpm, index 3: output equals the sum of 3 calls earlier:', hist)


def check_B():
    print('\n== B  0x0BC328 / 0x0BBF98 ==')
    n = 0
    for mode in (0, 1, 2):
        for _ in range(200):
            ram = blank()
            put(ram, 0x6624, 4, fb(RNG.choice([0.0, 5.0, 9.99, 10.0, 400.0, 799.0, 800.0, 3000.0])))
            put(ram, 0x6350, 4, fb(RNG.uniform(-40, 110)))
            put(ram, 0x65FC, 4, fb(RNG.choice([0.0, 3.99, 4.0, 60.0])))
            put(ram, 0x67EC, 2, RNG.choice([0, 249, 250, 5000, 0xFFFF]))
            for a in (0x65BD, 0x65F6, 0x65C0, 0x854C):
                put(ram, a, 1, RNG.choice([0, 1, 1, 2]))
            put(ram, 0x979D, 1, RNG.choice([18, 0, 0xFF]))
            e, m = run_check('0BC328', ROM, ram, 0x0BC328, model_0BC328(mode), regs={4: mode})
            if mode == 0:
                assert get(m.ram, 0x8440, 4) == 0, 'record 0x0AF130 is all zero: [8440] must be +0.0'
            n += 1
    print(f'   0x0BC328: {n} cases; [8440] == 0.0 in every mode-0 case (record 0x0AF130 holds sixteen zeros in all bins)')
    assert DT.read_table(ROM, 0x0AF130)['values'] == [0.0] * 16
    n = 0
    for mode in (0, 1, 2, 3):
        for _ in range(300):
            ram = blank()
            for a in (0x8444, 0x8440, 0x8798, 0x842C, 0x8430, 0x843C, 0x8438, 0x8548, 0x8544, 0x5E68):
                put(ram, a, 4, fb(RNG.choice([0.0, -1.0, 0.1, 3.5, 20.0, 85.9, 86.0, 86.1, 200.0, RNG.uniform(-5, 100)])))
            put(ram, 0x8464, 4, RNG.choice([~get(ram, 0x8438, 4) & M32, 0]))
            put(ram, 0x844C, 1, RNG.choice([0, 0, 0, 1, 2, 3, 4, 0xFF]))
            put(ram, 0x979D, 1, RNG.choice([19, 0]))
            e, m = run_check('0BBF98', ROM, ram, 0x0BBF98, model_0BBF98(mode), regs={4: mode})
            n += 1
    print(f'   0x0BBF98: {n} cases (modes 0..3 x selector [844C] 0 / 1 / 2 / 3 / other) equal the model')
    # closed form of mode 0 with [844C] = 0 and [8440] = 0
    for t, idle in ((0.0, 1.73), (5.0, 7.28), (80.0, 7.28), (90.0, 0.1), (-2.0, 3.0)):
        ram = blank()
        put(ram, 0x8444, 4, fb(t))
        put(ram, 0x8798, 4, fb(idle))
        e, m = run_check('0BBF98', ROM, ram, 0x0BBF98, model_0BBF98(0), regs={4: 0})
        got = b2f(get(m.ram, 0x842C, 4))
        want = min(max(max(b2f(fb(t)), b2f(fb(idle))), 0.0), 86.0)
        assert got == want, (t, idle, got, want)


def check_C():
    print('\n== C  0x0BD7C0 ==')
    n = 0
    worst = 0.0
    flows = [0.0, 0.5, 1.2, 1.5, 2.64, 3.0, 5.0, 6.5, 8.0, 9.5, 10.25, 12.5, 14.5, 16.0, 18.0, 26.0, 35.0, 60.0, 80.0]
    rpms = [0.0, 500.0, 800.0, 1000.0, 1200.0, 2000.0, 2400.0, 3000.0, 3600.0, 4000.0, 5600.0, 7000.0]
    for baro in (760.0, 800.0, 700.0, 632.0, 504.0, 400.0):
        for x in flows:
            for rpm in rpms:
                ram = blank()
                put(ram, 0x87B0, 4, fb(x))
                put(ram, 0x6898, 4, fb(baro))
                put(ram, 0x679C, 4, fb(rpm))
                put(ram, 0x979D, 1, 5)
                e, m = run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
                n += 1
                if baro >= 760.0:
                    a = b2f(get(m.ram, 0x879C, 4))
                    r = b2f(get(m.ram, 0x8798, 4))
                    want = min(max(a, 0.1), 26.8)
                    worst = max(worst, abs(r - want))
    grid_worst = worst
    # K is exactly 1.0 from 760 up, and not below
    assert lk1(ROM, 0x0AF194, fb(760.0)) == F1 == lk1(ROM, 0x0AF194, fb(900.0))
    assert lk1(ROM, 0x0AF194, fb(759.9)) == 0x3F800418
    # the cancellation is NOT exact: random sweep, K = 1.  1,500 points over the whole range, 2,500 on the nearly
    # flat 800-rpm row (plate 20 .. 25: 191.8 -> 195.1), where one ulp of V is the most plate angle, and the two
    # worst points of the review passes (the reviewer's 49.3 / 65.7 and the settle pass's 57.59 / 806.4)
    where = None
    for i in range(4002):
        if i < 1500:
            x, rpm = RNG2.uniform(0, 70), RNG2.uniform(0, 7000)
        elif i < 4000:
            x, rpm = RNG2.uniform(40, 62), RNG2.choice([0.0, 400.0, 800.0, RNG2.uniform(0, 1250)])
        else:
            x, rpm = ((49.3, 65.7), (57.586807287827426, 806.4472233642957))[i - 4000]
        ram = blank()
        put(ram, 0x87B0, 4, fb(x))
        put(ram, 0x6898, 4, fb(760.0))
        put(ram, 0x679C, 4, fb(rpm))
        put(ram, 0x979D, 1, 5)
        e, m = run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
        n += 1
        a, r = b2f(get(m.ram, 0x879C, 4)), b2f(get(m.ram, 0x8798, 4))
        d = abs(r - min(max(a, 0.1), 26.8))
        if d > worst:
            worst, where = d, (x, rpm, a)
    assert grid_worst < 1e-5 < worst < 1e-4, (grid_worst, worst)
    t = DT.read_table(ROM, 0x0AF398)
    assert all(b > a for row in t['values'] for a, b in zip(row, row[1:])), 'a row of 0x0AF398 does not rise strictly'
    print(f'   mode 0: {n} cases equal the model; at [6898] >= 760 (K = 1.0 exactly; 759.9 gives 1.000125) the result is')
    print(f'           clamp(0x0AF1CC([87B0]), 0.1, 26.8) to float noise: worst {grid_worst:.2e} on the 456 grid points,')
    print(f'           worst {worst:.2e} on 4,002 further points (demand {where[0]:.2f}, [679C] {where[1]:.1f}, A {where[2]:.3f}:')
    print('           the nearly flat 800-rpm row between plate 20 and 25).  A worst FOUND, not a bound; asserted < 1e-4.')
    # K > 1: V can exceed the row maximum -> the inverse returns the last axis point (75) -> the 26.8 ceiling
    print('   K > 1 on the 800-rpm row (maximum 199.1 at plate 75): demand -> A, K, V, INV, [8798]')
    first = {}
    for baro in (696.0, 632.0, 568.0, 504.0):
        x = 0.0
        while x <= 60.0:
            ram = blank()
            put(ram, 0x87B0, 4, fb(x))
            put(ram, 0x6898, 4, fb(baro))
            put(ram, 0x679C, 4, fb(800.0))
            put(ram, 0x979D, 1, 5)
            e, m = run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
            if get(m.ram, 0x8798, 4) == fb(26.8):
                first[baro] = x
                break
            x += 0.25
    assert first == {696.0: 43.5, 632.0: 40.0, 568.0: 35.75, 504.0: 32.0}, first
    for baro, x, rpm in ((696.0, 60.0, 800.0), (696.0, 60.0, 1200.0), (696.0, 43.5, 800.0), (696.0, 43.25, 800.0),
                         (504.0, 32.0, 800.0), (504.0, 20.0, 800.0), (760.0, 20.0, 800.0), (504.0, 18.0, 800.0)):
        ram = blank()
        put(ram, 0x87B0, 4, fb(x))
        put(ram, 0x6898, 4, fb(baro))
        put(ram, 0x679C, 4, fb(rpm))
        put(ram, 0x979D, 1, 5)
        e, m = run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
        g = lambda a: b2f(get(m.ram, a, 4))
        print(f'      [6898] {baro:4.0f}  demand {x:5.2f}  [679C] {rpm:5.0f}:  A {g(0x879C):6.3f}  K {g(0x87B4):.3f}  V {g(0x87DC):7.2f}'
              f'  INV {g(0x87B8):6.3f}  [8798] {g(0x8798):6.3f}')
    print('      smallest demand (step 0.25) that gives 26.8 at [679C] = 800: ' + ', '.join(f'{f:.2f} at [6898] {b:.0f}' for b, f in first.items()))
    print('      (the clamp ceiling [87C8] of the demand is 18 warm .. 35 at -30 C and below; [8B30] is added after it)')
    for _ in range(120):
        ram = blank()
        put(ram, 0x87B0, 4, fb(RNG.uniform(0, 30)))
        put(ram, 0x6898, 4, fb(RNG.uniform(450, 800)))
        put(ram, 0x679C, 4, fb(RNG.uniform(0, 7000)))
        put(ram, 0x8C14, 4, fb(RNG.choice([0.0, 0.0, 3.0, 12.0, 40.0])))
        run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
    for mode in (1, 2):
        for c in (0.0, 5.0, 25.0):
            ram = blank()
            put(ram, 0x8C14, 4, fb(c))
            e, m = run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(mode), regs={4: mode})
            print(f'   mode {mode} (fixed inputs), [8C14] = {c:4.1f}: result {b2f(get(m.ram, 0x87BC if mode == 1 else 0x87C0, 4)):.4f}')
    print('   airflow demand -> idle-air plate at 760 (sea level), any engine speed; x 1.25 = SSM percent points:')
    for x in (2.64, 3.0, 5.0, 6.5, 8.0, 9.5, 10.25, 11.0, 12.5, 14.5, 16.0, 18.0):
        ram = blank()
        put(ram, 0x87B0, 4, fb(x))
        put(ram, 0x6898, 4, fb(760.0))
        put(ram, 0x679C, 4, fb(3000.0))
        e, m = run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
        r = b2f(get(m.ram, 0x8798, 4))
        print(f'      [87B0] = {x:5.2f}  ->  [8798] = {r:6.3f}   ({1.25 * r:5.2f} SSM %)')
    print('   barometric effect at 3000 rpm, [87B0] = 10.25:')
    for baro in (760.0, 696.0, 632.0, 568.0, 504.0):
        ram = blank()
        put(ram, 0x87B0, 4, fb(10.25))
        put(ram, 0x6898, 4, fb(baro))
        put(ram, 0x679C, 4, fb(3000.0))
        e, m = run_check('0BD7C0', ROM, ram, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
        print(f'      [6898] = {baro:5.0f}: factor {b2f(get(m.ram, 0x87B4, 4)):.3f}  [8798] = {b2f(get(m.ram, 0x8798, 4)):.3f}')


def rand_terms(ram, scale=1.0):
    for a in set(SUM_A) | set(SUM_B) | {0x8B14, 0x8B30, 0x8C20, 0x87CC}:
        put(ram, a, 4, fb(RNG.choice([0.0, 0.0, 0.25, 1.0, -0.5, 2.640625, RNG.uniform(-1, 4)]) * scale))


def check_D():
    print('\n== D  0x04FD8E / 0x04FDB8 / 0x04FEF2 / 0x04FE00 / 0x04FD4C ==')
    for ect in (-50.0, -40.0, -5.0, 20.0, 65.0, 70.0, 90.0, 110.0, 130.0):
        ram = blank()
        put(ram, 0x6350, 4, fb(ect))
        put(ram, 0x8798, 4, fb(3.25))
        run_check('04FD8E', ROM, ram, 0x04FD8E, model_04FD8E)
        e, m = run_check('04FDB8', ROM, ram, 0x04FDB8, model_04FDB8)
        assert b2f(get(m.ram, 0x87C4, 4)) == 0.0
    print('   0x04FD8E: [87C4] = 0x0AE88C(coolant) = 0.0 at every coolant (sixteen zeros), [87C8] = 0x0AE8A0(coolant) 35 .. 18')
    n = 0
    for _ in range(500):
        ram = blank()
        rand_terms(ram)
        put(ram, 0x65FC, 4, fb(RNG.choice([0.0, 100.0, 254.0, 255.0, 300.0])))
        put(ram, 0x7D68, 4, fb(RNG.choice([0.0, 99.0, 100.0, 109.0, 110.0, 200.0])))
        put(ram, 0x6624, 4, fb(RNG.choice([0.0, 9999.0, 10000.0, 10999.0, 11000.0, 12000.0])))
        put(ram, 0x6350, 4, fb(RNG.choice([20.0, 118.0, 119.0, 130.0])))
        put(ram, 0x6364, 4, fb(RNG.choice([20.0, 118.0, 119.0, 130.0])))
        put(ram, 0x64F6, 1, RNG.choice([0, 0, 1]))
        put(ram, 0x64D8, 4, fb(RNG.uniform(0, 100)))
        put(ram, 0x87D0, 4, fb(RNG.choice([300.0, 0.5, 2.0])))
        for a in (0x87E0, 0x87E2):
            put(ram, a, 1, RNG.choice([0, 1]))
        run_check('04FEF2', ROM, ram, 0x04FEF2, model_04FEF2)
        n += 1
    print(f'   0x04FEF2: {n} cases equal the model')
    n = 0
    for name, rom in (('shipped', ROM), ('D617D=0', patched(ROM, x0D617D=0)), ('D617D=2', patched(ROM, x0D617D=2))):
        for _ in range(300):
            ram = blank()
            rand_terms(ram)
            put(ram, 0x88EC, 4, fb(RNG.choice([0.0, 3.0, 6.5, 10.25, 16.0, 40.0])))
            put(ram, 0x87C4, 4, fb(RNG.choice([0.0, 0.0, 1.0])))
            put(ram, 0x87C8, 4, fb(RNG.choice([18.0, 35.0, 5.0])))
            put(ram, 0x87A0, 4, fb(RNG.uniform(0, 20)))
            put(ram, 0x64D8, 4, fb(RNG.uniform(0, 100)))
            e, m = run_check('04FE00', rom, ram, 0x04FE00, model_04FE00)
            n += 1
            if name == 'shipped':
                lo, hi = max(b2f(get(ram, 0x87C4, 4)), b2f(get(m.ram, 0x87AC, 4))), b2f(get(ram, 0x87C8, 4))
                v = b2f(get(m.ram, 0x87A0, 4))
                assert v == lo or v == hi or lo < v < hi
                assert get(m.ram, 0x87AC, 4) == get(ram, 0x88EC, 4), 'record 0x0AE7C4 is 1.0 flat: [87AC] == [88EC]'
    print(f'   0x04FE00: {n} cases (shipped byte 0x0D617D = 1, and images with 0 and 2) equal the model;')
    print('             shipped: [87AC] == [88EC] bit for bit (0x0AE7C4 = 1.0 flat) and [87A0] lies in [max([87C4],[88EC]), [87C8]]')
    n = 0
    for _ in range(200):
        ram = blank()
        rand_terms(ram)
        put(ram, 0x88EC, 4, fb(RNG.choice([0.0, 3.0, 6.5, 10.25, 16.0])))
        put(ram, 0x87C8, 4, fb(18.0))
        put(ram, 0x87D0, 4, fb(300.0))
        put(ram, 0x6898, 4, fb(RNG.choice([760.0, 700.0])))
        put(ram, 0x679C, 4, fb(RNG.uniform(600, 6500)))
        put(ram, 0x6624, 4, fb(RNG.uniform(600, 6500)))
        put(ram, 0x6350, 4, fb(90.0))
        put(ram, 0x979D, 1, 5)
        run_check('04FD4C', ROM, ram, 0x04FD4C, model_04FD4C)
        n += 1
    print(f'   0x04FD4C: {n} cases = 0x04FEF2, 0x04FE00, 0x0BD7C0(0) in that order')


def check_E():
    print('\n== E  0x050222 (through the thunk 0x0500E4) ==')
    n = 0
    for name, rom in (('20.19c', ROM), ('stock', ROMS['stock']), ('20.19e', ROMS['20.19e'])):
        for k in range(700 if name == '20.19c' else 120):
            ram = blank()
            put(ram, 0x6350, 4, fb(RNG.choice([-45.0, -40.0, 0.0, 20.0, 45.0, 60.0, 70.0, 85.0, 110.0, 120.0, RNG.uniform(-40, 110)])))
            put(ram, 0x65FC, 4, fb(RNG.choice([0.0, 3.99, 4.0, 50.0])))
            put(ram, 0x65C5, 1, RNG.choice([1, 1, 1, 0, 2]))
            put(ram, 0x90BE, 1, RNG.choice([0, 1, 2]))
            put(ram, 0x69E4, 1, RNG.choice([0, 1]))
            put(ram, 0x65C0, 1, RNG.choice([0, 1]))
            put(ram, 0x88E8, 1, RNG.choice([0, 1]))
            put(ram, 0x726C, 1, RNG.choice([0, 0, 0, 1]))
            put(ram, 0x8970, 1, RNG.choice([1, 2, 3, 4, 7, 7, 8, 0, 5]))
            put(ram, 0x88E9, 1, RNG.choice([1, 4, 7, 8]))
            put(ram, 0x8A9D, 1, RNG.choice([0, 1]))
            put(ram, 0x87E4, 1, RNG.choice([0, 1]))
            put(ram, 0x8928, 4, fb(RNG.choice([0.0, 2.5, 4.0, 40.0])))
            put(ram, 0x87E8, 4, fb(RNG.choice([0.0, 2.640625, 3.0, 9.5, 17.0])))
            put(ram, 0x87EC, 4, fb(RNG.choice([0.0, 2.640625, 5.0, 12.0])))
            for rec, p1, p2 in table_rows(rom, TBL_A) + table_rows(rom, TBL_B):
                put(ram, p1 & 0xFFFF, 4, fb(RNG.choice([0.0, 2.0, 2.5, 9.0, 16.9, 30.0])))
            run_check('050222', rom, ram, 0x0500E4, model_050222)
            n += 1
    print(f'   {n} cases over the three bins equal the model (flag [65C5] 1 / other, [90BE], state [8970], [69E4], cranking)')
    # shipped path: flag = 1 -> table at 0x063FC4; steady state follows the coolant record of the state
    names = {(1, 1): 'A 87F8 0AE940', (1, 2): 'A 8804 0AE954', (1, 4): 'A 8814 0AE968', (1, 8): 'A 881C 0AE9F4',
             (0, 1): 'A 8848 0AE8C8', (0, 2): 'A 8850 0AE8DC', (0, 4): 'A 8860 0AE8F0', (0, 8): 'A 8868 0AE9B8'}
    recs = {(1, 1): 0x0AE940, (1, 2): 0x0AE954, (1, 3): 0x0AEA80, (1, 4): 0x0AE968, (1, 8): 0x0AE9F4,
            (0, 1): 0x0AE8C8, (0, 2): 0x0AE8DC, (0, 3): 0x0AEAA8, (0, 4): 0x0AE8F0, (0, 8): 0x0AE9B8}
    for flagv in (1, 0):
        for altv in (0, 1):
            for ect in (-40.0, 33.0, 90.0):
                ram = blank()
                put(ram, 0x6350, 4, fb(ect))
                put(ram, 0x65C5, 1, flagv)
                put(ram, 0x8A9D, 1, altv)
                put(ram, 0x65C0, 1, 1)
                run_check('0500E8', ROM, ram, 0x0500E8, model_0500E8)
    for (b, st), rec in sorted(recs.items()):
        for ect in (-40.0, 20.0, 80.0, 95.0):
            ram = blank()
            put(ram, 0x6350, 4, fb(ect))
            put(ram, 0x65C5, 1, 1)
            put(ram, 0x90BE, 1, b)
            put(ram, 0x8970, 1, st)
            e, m = run_check('0500E8', ROM, ram, 0x0500E8, model_0500E8)       # the init stub seeds the cells
            ram = bytearray(e.ram)
            put(ram, 0x88E9, 1, st)
            for _ in range(60):
                e, m = run_check('050222', ROM, ram, 0x0500E4, model_050222)
                ram = bytearray(e.ram)
            assert get(ram, 0x87EC, 4) == lk1(ROM, rec, fb(ect)), (b, st, ect)
            assert get(ram, 0x87E8, 4) == get(ram, 0x87EC, 4)
    print('   shipped flag = 1: after the init stub 0x0500E8 and 60 passes [87E8] == [87EC] == record(coolant) for every ([90BE], state):')
    for (b, st), rec in sorted(recs.items()):
        t = DT.read_table(ROM, rec)
        print(f'      [90BE] {"== 1" if b else "!= 1"}  state {st}: record 0x{rec:06X}  ' + ' '.join(f'{v:.2f}' for v in t['values']))
    # ramp: up 100 per pass (immediate), down 0.01 per pass
    ram = blank()
    put(ram, 0x6350, 4, fb(90.0))
    put(ram, 0x65C5, 1, 1)
    put(ram, 0x8970, 1, 4)
    put(ram, 0x88E9, 1, 4)
    put(ram, 0x87E8, 4, fb(9.0))
    for rec, p1, p2 in table_rows(ROM, TBL_A):
        put(ram, p1 & 0xFFFF, 4, lk1(ROM, rec, fb(90.0)))
    e, m = run_check('050222', ROM, ram, 0x0500E4, model_050222)
    tgt = b2f(get(m.ram, 0x87EC, 4))
    got = b2f(get(m.ram, 0x87E8, 4))
    assert abs(got - (9.0 - 0.01)) < 1e-5 and b2f(get(m.ram, 0x87F4, 4)) == b2f(fb(0.01)), got
    print(f'   ramp: above the target {tgt:.3f} the cell falls 0.01 per pass (9.0 -> {got:.5f}); below it rises by up to 100 (one pass)')
    # the hold rule: a table value more than [0x0D647C] = 0.5 above the previous cell value is NOT taken
    ram = blank()
    put(ram, 0x6350, 4, fb(90.0))
    put(ram, 0x65C5, 1, 1)
    put(ram, 0x8970, 1, 4)
    e, m = run_check('0500E8', ROM, ram, 0x0500E8, model_0500E8)
    ram = bytearray(e.ram)
    put(ram, 0x88E9, 1, 4)
    warm = b2f(get(ram, 0x8860, 4))
    put(ram, 0x6350, 4, fb(-40.0))                                         # a jump of the coolant input
    for _ in range(40):
        e, m = run_check('050222', ROM, ram, 0x0500E4, model_050222)
        ram = bytearray(e.ram)
    held = b2f(get(ram, 0x8860, 4))
    raw = b2f(lk1(ROM, 0x0AE8F0, fb(-40.0)))
    assert held == warm and raw > warm + 0.5
    put(ram, 0x6350, 4, fb(89.0))
    e, m = run_check('050222', ROM, ram, 0x0500E4, model_050222)
    assert get(m.ram, 0x8860, 4) == lk1(ROM, 0x0AE8F0, fb(89.0))
    print(f'   hold rule: cell [8860] seeded {warm:.3f} at 90 C; coolant input jumps to -40 C (record 0x0AE8F0 = {raw:.2f}):'
          f' the cell stays {held:.3f} for 40 passes')
    print('              (a new value is taken only while previous + 0.5 > new); back at 89 C it follows the record again.')
    ram = blank()
    put(ram, 0x6350, 4, fb(-40.0))
    put(ram, 0x65C5, 1, 1)
    put(ram, 0x8970, 1, 4)
    e, m = run_check('050222', ROM, ram, 0x0500E4, model_050222)
    assert get(m.ram, 0x8860, 4) == 0
    print('              From ZERO cells (no init stub) a record value >= 0.5 is never taken: the init stub is what seeds them.')
    # the seed chain as the start-up runs it: task 10 call 22 0x006584 (falls into 0x00658C) writes [4144] from the
    # ADC word [405E]; the init routine 0x047C40 copies it to [6350] (0x01F870 at 047E12) and seeds the cells
    # (0x0500E8 at 0481A6).  What the word is at call 22 is not in these functions.
    print('   init seed chain 0x006584 -> 0x01F870 -> 0x0500E8 (flag = 1): ADC word [405E] -> [4144] = [6350] -> seeded cell [8860]')
    for word in (0x0000, 0x2000, 0x8000, 0xC000, 0xFFFF):
        ram = blank()
        put(ram, 0x405E, 2, word)
        put(ram, 0x65C5, 1, 1)
        e = new_emu(ROM, ram)
        for fn in (0x006584, 0x01F870):
            assert e.call(fn) == 'return'
        ect = e.read(u(0x4144), 4)
        assert e.read(u(0x6350), 4) == ect == lk1(ROM, 0x0AF474, fmul(fb(7.62939453125e-05), i2f(word)))
        ram = bytearray(e.ram)
        e, m = run_check('0500E8', ROM, ram, 0x0500E8, model_0500E8)
        assert get(m.ram, 0x8860, 4) == lk1(ROM, 0x0AE8F0, ect)
        print(f'      word 0x{word:04X}: [4144] = [6350] = {b2f(ect):7.2f}   cell [8860] = {b2f(get(m.ram, 0x8860, 4)):.3f}')
        if word == 0:
            assert ect == fb(120.0), 'a zero ADC word reads as the first axis point of record 0x0AF474: 120'
            ram = bytearray(e.ram)
            put(ram, 0x8970, 1, 4)
            put(ram, 0x88E9, 1, 4)
            put(ram, 0x6350, 4, fb(20.0))
            for _ in range(40):
                e, m = run_check('050222', ROM, ram, 0x0500E4, model_050222)
                ram = bytearray(e.ram)
            assert get(ram, 0x8860, 4) == lk1(ROM, 0x0AE8F0, fb(120.0))
            print(f'         (seeded from a zero word, then 40 passes at coolant 20 C: the cell stays {b2f(get(ram, 0x8860, 4)):.3f};'
                  f' record 0x0AE8F0(20) = {b2f(lk1(ROM, 0x0AE8F0, fb(20.0))):.2f})')


def check_F():
    print('\n== F  0x050720 / 0x0508AA ==')
    n = 0
    for name, rom in (('20.19c', ROM), ('stock', ROMS['stock']), ('D617E=0', patched(ROM, x0D617E=0))):
        for _ in range(500 if name == '20.19c' else 150):
            ram = blank()
            put(ram, 0x6624, 4, fb(RNG.choice([0.0, 700.0, 2000.0, 3000.0, 4000.0, 6500.0, RNG.uniform(0, 7000)])))
            put(ram, 0x65FC, 4, fb(RNG.choice([0.0, 3.99, 4.0, 60.0])))
            put(ram, 0x6350, 4, fb(RNG.choice([-45.0, -40.0, 20.0, 50.0, 55.0, 60.0, 90.0])))
            for a in (0x6254, 0x85D7, 0x65C0, 0x3470):
                put(ram, a, 1, RNG.choice([0, 1]))
            put(ram, 0x9714, 1, RNG.choice([0, 0, 0, 1]))
            put(ram, 0x9704, 1, RNG.choice([0, 0, 0, 1]))
            put(ram, 0x8906, 2, RNG.choice([0, 16, 17, 18, 0xFFFE, 0xFFFF]))
            put(ram, 0x8908, 2, RNG.choice([0, 16, 17, 18, 0xFFFE, 0xFFFF]))
            put(ram, 0x8912, 2, RNG.choice([8, 8, 8, 1, 0]))
            put(ram, 0x8A14, 4, fb(RNG.choice([0.0, -0.5, 0.5, 1.0])))
            put(ram, 0x8A50, 4, fb(RNG.choice([0.0, 0.25, 1.5])))
            put(ram, 0x345C, 4, fb(RNG.choice([0.0, 0.5, 2.0])))
            put(ram, 0x88F4, 4, fb(RNG.choice([0.0, 3.0, 6.5, 10.0, 16.0])))
            run_check('050720', rom, ram, 0x050720, model_050720)
            n += 1
    print(f'   0x050720: {n} cases equal the model')
    assert DT.is_2d(ROM, 0x0AF090) and struct.unpack_from('>I', ROM, 0x0AF090 + 12)[0] == 0x0D7E40
    # steady state while driving: speed >= 4, [65C0] == 0, warm, no learned terms -> the definition table at engine speed
    print("   steady [88F4] while driving (speed >= 4, [65C0] = 0, [6254] = 0, coolant 90, [8A14] = [8A50] = [345C] = 0):")
    print("   max('Idle Airflow Min Target Decel Adder (RPM x ECT)' (data 0x0D7E40) at engine speed, 3.0); then 0x0BD7C0 at 760")
    print("   -> plate, x 1.25 -> SSM %")
    for rpm in (800.0, 1200.0, 2000.0, 2400.0, 2800.0, 3000.0, 3200.0, 3600.0, 4000.0, 4400.0):
        row = []
        for name in ('stock', '20.19c', '20.19e'):
            rom = ROMS[name]
            ram = blank()
            put(ram, 0x6624, 4, fb(rpm))
            put(ram, 0x65FC, 4, fb(60.0))
            put(ram, 0x6350, 4, fb(90.0))
            put(ram, 0x65C5, 1, 1)
            put(ram, 0x8912, 2, 8)
            for _ in range(60):
                e, m = run_check('050720', rom, ram, 0x050720, model_050720)
                ram = bytearray(e.ram)
            e, m = run_check('0508AA', rom, ram, 0x0508AA, model_0508AA)
            ram = bytearray(e.ram)
            v = b2f(get(ram, 0x88EC, 4))
            assert get(ram, 0x88EC, 4) == fmax(lk2(rom, 0x0AF090, fb(rpm), fb(90.0)), fb(3.0))      # 3.0 = cal 0x0D6484, [6254] == 0
            r2 = blank()
            put(r2, 0x87B0, 4, get(ram, 0x88EC, 4))
            put(r2, 0x6898, 4, fb(760.0))
            put(r2, 0x679C, 4, fb(rpm))
            e2, m2 = run_check('0BD7C0', rom, r2, 0x0BD7C0, model_0BD7C0(0), regs={4: 0})
            row.append((v, b2f(get(m2.ram, 0x8798, 4))))
        print(f'      {rpm:6.0f} rpm   ' + '   '.join(f'{nm} {v:6.2f} -> plate {p:5.2f} ({1.25 * p:5.2f} %)' for nm, (v, p) in zip(('stock', '20.19c', '20.19e'), row)))
    # slew: +0.6 / -0.35 on a pass with word [8912] == 8 (a "sample pass"); none on any other pass
    ram = blank()
    put(ram, 0x6624, 4, fb(3000.0))
    put(ram, 0x65FC, 4, fb(60.0))
    put(ram, 0x6350, 4, fb(90.0))
    put(ram, 0x8912, 2, 8)
    e, m = run_check('050720', ROM, ram, 0x050720, model_050720)
    up = b2f(get(m.ram, 0x88F4, 4))
    put(ram, 0x88F4, 4, fb(16.0))
    e, m = run_check('050720', ROM, ram, 0x050720, model_050720)
    dn = b2f(get(m.ram, 0x88F4, 4))
    put(ram, 0x8912, 2, 3)
    e, m = run_check('050720', ROM, ram, 0x050720, model_050720)
    assert abs(up - 0.6) < 1e-6 and abs(dn - 15.65) < 1e-5 and u(0x88F4) not in e.writes
    print(f'   slew: 0 -> {up:.2f} and 16 -> {dn:.2f} on one pass with [8912] == 8; no store on a pass with [8912] != 8')
    # the clock is not a plain divide-by-8: 0x050A5A (task 9 at 04951E, before 0x050720 at 049554) reloads [8912]
    # to 8 on every trigger pass.  Here: init value 8, engine speed falls through [895C] + 700 at pass 3 (trigger c).
    ram = blank()
    put(ram, 0x8912, 2, 8)
    for a in (0x8916, 0x8918, 0x891A):
        put(ram, a, 2, 0xFFFF)
    put(ram, 0x895C, 4, fb(750.0))
    put(ram, 0x890C, 4, fb(3000.0))
    put(ram, 0x65FC, 4, fb(60.0))
    put(ram, 0x6350, 4, fb(90.0))
    put(ram, 0x65C5, 1, 1)
    put(ram, 0x7C9D, 1, 1)                  # keeps trigger (d) quiet
    steps, clocks = [], []
    for p in range(1, 21):
        put(ram, 0x6624, 4, fb(3000.0 if p < 3 else 1400.0))
        e = new_emu(ROM, ram)
        assert e.call(0x050A5A) == 'return'
        ram = bytearray(e.ram)
        clocks.append(get(ram, 0x8912, 2))
        assert (get(ram, 0x8914, 1) == 1) == (p == 3)
        before = get(ram, 0x88F4, 4)
        e, m = run_check('050720', ROM, ram, 0x050720, model_050720)
        ram = bytearray(e.ram)
        if get(ram, 0x88F4, 4) != before:
            steps.append(p)
    assert clocks == [7, 6, 8, 7, 6, 5, 4, 3, 2, 1, 8, 7, 6, 5, 4, 3, 2, 1, 8, 7], clocks
    assert steps == [3, 11, 19], steps
    print('   sample clock over 20 passes (0x050A5A then 0x050720; a trigger at pass 3): [8912] after 0x050A5A =', clocks)
    print(f'   -> [88F4] stepped on passes {steps}: on the trigger pass and then every 8th pass COUNTED FROM IT.')
    print('      "One pass in eight" is the slowest case; every trigger pass of 0x050A5A is a sample pass too.')
    # stationary / idle switch: only the 3.0 floor of the first 18 passes
    for spd, c0, cnt, want in ((0.0, 0, 5, 3.0), (60.0, 1, 5, 3.0), (0.0, 0, 18, 0.0), (60.0, 1, 0xFFFF, 0.0)):
        ram = blank()
        put(ram, 0x6624, 4, fb(3000.0))
        put(ram, 0x65FC, 4, fb(spd))
        put(ram, 0x6350, 4, fb(90.0))
        put(ram, 0x65C0, 1, c0)
        put(ram, 0x6254, 1, 1)
        put(ram, 0x8906, 2, cnt - 1 if cnt else 0)
        put(ram, 0x8912, 2, 8)
        e, m = run_check('050720', ROM, ram, 0x050720, model_050720)
        assert b2f(get(m.ram, 0x88F8, 4)) == want, (spd, c0, cnt)
    print('   target [88F8] with speed < 4 or [65C0] != 0: 3.0 while the [6254] == 1 count is below 18 (or [6254] == 0), else 0.0')
    n = 0
    for name, rom in (('20.19c', ROM), ('stock', ROMS['stock'])):
        for _ in range(400):
            ram = blank()
            put(ram, 0x726C, 1, RNG.choice([0, 0, 1]))
            put(ram, 0x65C5, 1, RNG.choice([1, 1, 0, 2]))
            put(ram, 0x65C0, 1, RNG.choice([0, 1, 2]))
            put(ram, 0x6350, 4, fb(RNG.choice([20.0, 59.0, 60.0, 90.0])))
            put(ram, 0x65FC, 4, fb(RNG.choice([0.0, 9.9, 10.0, 14.9, 15.0, 50.0, 90.0])))
            for a in (0x890A, 0x8904, 0x890B):
                put(ram, a, 1, RNG.choice([0, 1]))
            put(ram, 0x88F0, 4, fb(RNG.choice([0.0, 0.05, 0.1, 5.2])))
            put(ram, 0x88F4, 4, fb(RNG.choice([0.0, 3.0, 10.25])))
            e, m = run_check('0508AA', rom, ram, 0x0508AA, model_0508AA)
            if get(ram, 0x65C5, 1) == 1:
                assert get(m.ram, 0x8904, 1) == 0 and get(m.ram, 0x88F0, 4) == 0
                assert get(m.ram, 0x88EC, 4) == fmax(get(ram, 0x88F4, 4), F0)
            n += 1
    print(f'   0x0508AA: {n} cases equal the model; with flag [65C5] == 1 (shipped) [8904] = 0, [88F0] = 0 and')
    print('             [88EC] = max([88F4], 0): the speed record 0x0AEAD0 is never read')


def check_G():
    print('\n== G  0x0BD914 / 0x0579B4 / 0x0BBC5E ==')
    n = 0
    for mode in (0, 1, 2):
        for _ in range(300):
            ram = blank()
            put(ram, 0x6624, 4, fb(RNG.choice([0.0, 299.0, 300.0, 3000.0])))
            put(ram, 0x20F4, 4, fb(RNG.choice([0.0, 6.5, 9.0])))
            put(ram, 0x2138, 4, fb(RNG.choice([95.0, 20.0, 0.0])))
            put(ram, 0x2150, 4, fb(RNG.choice([12.0, 30.0])))
            put(ram, 0x842C, 4, fb(RNG.choice([0.0, 1.73, 12.5, 86.0, 120.0, -4.0])))
            for a in (0x8C88, 0x8C7C, 0x8CF8, 0x8CF0):
                put(ram, a, 4, fb(RNG.uniform(-5, 40)))
            for a in (0x8CA2, 0x8CA3, 0x8CA4, 0x8CA5):
                put(ram, a, 1, RNG.choice([0, 0, 0, 1, 2]))
            put(ram, 0x979D, 1, RNG.choice([20, 3]))
            run_check('0BD914', ROM, ram, 0x0BD914, model_0BD914(mode), regs={4: mode})
            n += 1
    print(f'   0x0BD914: {n} cases; with [8CA2..8CA5] != 1: [8CE0] = clamp([842C] + [20F4], 0, [2138])')
    n = 0
    for _ in range(300):
        ram = blank()
        put(ram, 0x8CE0, 4, fb(RNG.choice([0.0, 6.5, 8.23, 18.0, 92.5, 2000.0, 2500.0, -1.0])))
        put(ram, 0x2150, 4, fb(RNG.choice([12.0, 30.0])))
        put(ram, 0x20F4, 4, fb(RNG.choice([0.0, 6.5, 9.0])))
        put(ram, 0x8D5E, 2, RNG.choice([0, 213, 300, 3000, 0xFFFF]))
        put(ram, 0x8D2C, 2, RNG.randrange(65536))
        put(ram, 0x8D65, 1, RNG.randrange(256))
        put(ram, 0x8CAF, 1, RNG.randrange(256))
        e, m = run_check('0579B4', ROM, ram, 0x0579B4, model_0579B4)
        x = b2f(get(ram, 0x8CE0, 4))
        assert get(m.ram, 0x8D5E, 2) == max(0, min(65535, int(x * 32.768 + 0.5))) or x < 0
        n += 1
    print(f'   0x0579B4: {n} cases; word [8D5E] = clamp(trunc([8CE0] * 32.768 + 0.5), 0, 65535); [8D2C] = its change since the last call')
    n = 0
    for mode in (0, 0, 0, 1, 2, 3):
        for _ in range(100):
            ram = blank()
            put(ram, 0x9739, 1, RNG2.choice([0, 0, 1, 2, 0x80]))
            for a in (0x44B4, 0x44B8, 0x20F4, 0x20FC, 0x8CE0):
                put(ram, a, 4, fb(RNG2.choice([0.0, 6.5, 7.25, 10.384, 18.5, 19.0, 20.0, RNG2.uniform(0, 90)])))
            put(ram, 0x979D, 1, RNG2.choice([22, 0]))
            run_check('0BBC5E', ROM, ram, 0x0BBC5E, model_0BBC5E(mode), regs={4: mode})
            n += 1
    for sel, want in ((0, (12.0, 13.5)), (1, (11.75, 12.75)), (2, (11.75, 12.75))):
        ram = blank()
        put(ram, 0x9739, 1, sel)
        put(ram, 0x44B4, 4, fb(18.5))
        put(ram, 0x44B8, 4, fb(19.0))
        put(ram, 0x20F4, 4, fb(6.5))
        put(ram, 0x20FC, 4, fb(7.25))
        put(ram, 0x8CE0, 4, fb(20.0))
        put(ram, 0x979D, 1, 22)
        e, m = run_check('0BBC5E', ROM, ram, 0x0BBC5E, model_0BBC5E(0), regs={4: 0})
        assert (b2f(get(m.ram, 0x9758, 4)), b2f(get(m.ram, 0x975C, 4))) == want, sel
    print(f'   0x0BBC5E: {n + 3} cases.  Mode 0 with byte [9739] == 0: [9758] = [44B4] - [20F4], [975C] = [8CE0] - [20F4];')
    print('             with [9739] != 0 (1, 2, 0x80 tried): [44B8] - [20FC] and [8CE0] - [20FC].  Mode 1: [6A9C] = 3.0;')
    print('             any other mode: [6AA0] = 6.0 (constants).')
    # 0x0BBCF8, the function that follows it (same callers): its contract is NOT decoded; this is its WRITE SET
    block = set(range(u(0x9760), u(0x977C)))
    allowed = {0: block | {u(0x979D), u(0x2508), u(0x2509), u(0x6AB1)}, 1: block | {u(0x6AA4)}, 2: block | {u(0x6AA5)}}
    seen = {0: set(), 1: set(), 2: set()}
    for mode in (0, 1, 2):
        for _ in range(600):
            ram = blank()
            for a in (0x8CE0, 0x44B4, 0x9758, 0x975C, 0x976C):
                put(ram, a, 4, fb(RNG2.choice([0.0, 5.0, 9.0, 12.0, 20.0, 30.0, 45.0, RNG2.uniform(0, 90)])))
            put(ram, 0x6624, 4, fb(RNG2.choice([0.0, 300.0, 600.0, 3000.0])))
            for a in (0x9760, 0x9762, 0x9764, 0x9766, 0x9770, 0x9772):
                put(ram, a, 2, RNG2.choice([0, 1, 30, 31, 124, 125, 0xFFFF]))
            for a in (0x9768, 0x9769, 0x9774, 0x9775, 0x2508, 0x979D):
                put(ram, a, 1, RNG2.choice([0, 1, 23]))
            e = new_emu(ROM, ram)
            assert e.call(0x0BBCF8, regs={4: mode}) == 'return'
            seen[mode] |= set(e.writes)
            COUNT['0BBCF8 (write set)'] = COUNT.get('0BBCF8 (write set)', 0) + 1
    for mode in (0, 1, 2):
        assert seen[mode] <= allowed[mode], (mode, sorted(hex(k) for k in seen[mode] - allowed[mode]))
    print('   0x0BBCF8 write set, 1,800 random cases (not a contract): mode 0 writes only its own block 0xFFFF9760..977B,')
    print('             the sequence byte [979D], word [2508] and byte [6AB1]; modes 1 / 2 only [976C] [9770] [9772] [9778]')
    print('             and byte [6AA4] / [6AA5].  No duty cell, no target cell.')


def check_H():
    print('\n== H  0x007DA4 / 0x007F68 and the tail of 0x0578CE ==')
    for duty in (0.0, 0.25, 0.5, 0.999, 1.0, -0.25, -1.0):
        e = new_emu(ROM, blank())
        e.FR[4] = fb(duty)
        assert e.call(0x007DA4) == 'return'
        pos, neg = (abs(duty), 0.0) if duty >= 0 else (0.0, abs(duty))
        w0, w1 = int(b2f(fmul(fb(pos), 0x457A0800))), int(b2f(fmul(fb(neg), 0x457A0800)))
        assert e.pw == {0xFFFFF592: w0, 0xFFFFF590: w1}, (duty, e.pw)
        assert e.read(u(0x41D4), 2) == w0 and e.read(u(0x41D6), 2) == w1
        print(f'   duty {duty:+.3f}: word 0xFFFFF592 = {w0:4d}  word 0xFFFFF590 = {w1:4d}   (trunc(|duty| * 4000.5); the other side 0)')
    for mag, dirb in ((0, 0), (1024, 0), (2048, 0), (1024, 1), (300, 1)):
        e = new_emu(ROM, blank())
        e.stub(0x0577E6, r0=0)
        e.stub(0x05782C, r0=0)
        e.stub(0x05783C, r0=0)
        e.ram_u16(u(0x8D40), mag)
        e.ram_u8(u(0x8D53), dirb)
        assert e.call(0x0578CE) == 'return'
        d = mag / 2048.0
        want = int(d * 4000.5)
        assert e.pw == ({0xFFFFF592: want, 0xFFFFF590: 0} if dirb != 1 else {0xFFFFF592: 0, 0xFFFFF590: want}), (mag, dirb, e.pw)
    print('   0x0578CE (its three callees stubbed): duty = word [8D40] / 2048, negative when byte [8D53] == 1 -> 0x007DA4')


def check_I():
    print('\n== I  0x01F4E0 / 0x05D3E2 ==')
    n = 0
    for _ in range(300):
        ram = blank()
        put(ram, 0x62DC, 4, fb(RNG.choice([0.0, 1.5, 1.73, 2.0, 7.0, 43.0, 86.0, 90.0])))
        put(ram, 0x8798, 4, fb(RNG.choice([0.1, 1.73, 7.28])))
        put(ram, 0x844E, 1, RNG.choice([0, 1]))
        put(ram, 0x5E96, 1, RNG.choice([0, 1, 2, 3]))
        put(ram, 0x634C, 1, RNG.choice([0, 1]))
        put(ram, 0x6311, 1, RNG.choice([0, 1]))
        e, m = run_check('01F4E0', ROM, ram, 0x01F4E0, model_01F4E0)
        n += 1
    print(f'   0x01F4E0: {n} cases; [62E0] = [62DC] / 86 * 100, [62F8] = max([62DC] - [8798], 0) or 0')
    assert struct.unpack_from('>I', ROM, 0x06423C + 4 * 0x15)[0] == 0x0005D3E2
    for x in (0.0, 0.31, 1.73, 8.0, 16.0, 40.0, 68.8, 80.0, 86.0):
        e = new_emu(ROM, blank())
        e.ram_u32(u(0x62D4), fb(x))
        assert e.call(0x05D3E2) == 'return'
        b = e.R[0] & M32
        assert b == cnt8(ROM, fb(x), 0x3EA0A0A0) == min(255, int(x * 255.0 / 80.0 + 0.5)), (x, b)
        print(f'   getter 0x15: [62D4] = {x:5.2f} -> byte {b:3d} -> x 100 / 255 = {b * 100 / 255:6.2f} %   (ratio {b * 100 / 255 / x if x else 0:.3f})')
    assert abs(b2f(0x3EA0A0A0) * 255 - 80.0) < 1e-4


def check_J():
    print('\n== J  small term writers ==')
    n = 0
    for _ in range(400):
        ram = blank()
        put(ram, 0x8E98, 1, RNG.choice([0, 1, 1]))
        put(ram, 0x8BEC, 1, RNG.choice([0, 0, 1]))
        put(ram, 0x345C, 4, fb(RNG.choice([0.0, 1.0, 5.95, 6.0, 7.0, -1.0])))
        put(ram, 0x3464, 4, fb(RNG.choice([0.0, 0.09, 0.1, 0.5, -0.09, -0.1, -0.5])))
        put(ram, 0x346C, 2, RNG.choice([0, 100, 101, 5000]))
        put(ram, 0x3470, 1, RNG.choice([0, 1]))
        e = new_emu(ROM, ram)
        assert e.call(0x055062) == 'return'
        m = Mem(ROM, ram)
        model_055062(m)
        # the record store goes through 0x0BDBCC (helpers_desc_read_trace): compare the value cell and the rest
        assert e.read(u(0x345C), 4) == m.rec, (hex(e.read(u(0x345C), 4)), hex(m.rec))
        rest = {k: v for k, v in e.writes.items() if not (u(0x345C) <= k < u(0x3464))}
        assert rest == m.w, (rest, m.w)
        n += 1
    print(f'   0x055062: {n} cases; record [345C] = clamp(value, 0, 6): on a 0 -> non-0 step of byte [8E98] with word [346C] > 100')
    print('             it takes [3464] once (byte [3470] == 0), else +0.07 when [3464] >= 0.1, -0.04 when [3464] <= -0.1')
    # the SECOND writer of the record: the reset stub 0x054FD6 (0x048732 at 0489CC, the kept-block reinit)
    for _ in range(20):
        ram = blank()
        put(ram, 0x345C, 4, fb(RNG2.uniform(0, 6)))
        put(ram, 0x3460, 4, RNG2.getrandbits(32))
        put(ram, 0x3464, 4, fb(RNG2.uniform(-1, 1)))
        put(ram, 0x3468, 4, RNG2.getrandbits(32))
        put(ram, 0x346C, 4, RNG2.getrandbits(32))
        put(ram, 0x3470, 2, RNG2.getrandbits(16))
        e = new_emu(ROM, ram)
        assert e.call(0x054FD6) == 'return'
        assert set(e.writes) == set(range(u(0x345C), u(0x3472))), sorted(hex(k) for k in e.writes)
        assert e.read(u(0x345C), 4) == 0 and e.read(u(0x3464), 4) == 0
        assert e.read(u(0x346C), 4) == 0x0000FFFF and e.read(u(0x3470), 2) == 0x00FF
        assert e.call(0x055000) == 'return' and e.R[0] & 0xFF == 0, 'the validator 0x055000 must accept the reset block'
        COUNT['054FD6'] = COUNT.get('054FD6', 0) + 1
    print('   0x054FD6: 20 cases; records [345C] and [3464] = 0.0 through 0x0BDBCC, long [346C] = 0x0000FFFF (count 0),')
    print('             word [3470] = 0x00FF (flag 0); the validator 0x055000 then returns 0')
    for _ in range(400):
        ram = blank()
        put(ram, 0x5DB4, 1, RNG2.choice([0, 1, 2]))
        put(ram, 0x5F93, 1, RNG2.choice([0, 1, 1, 2]))
        put(ram, 0x64F5, 1, RNG2.choice([0, 1, 1, 2]))
        put(ram, 0x5F5C, 4, fb(RNG2.choice([0.0, -1.0, 0.001, 5.0])))
        put(ram, 0x5FB6, 1, RNG2.choice([0, 1, 7]))
        run_check('0184FC', ROM, ram, 0x0184FC, model_0184FC)
    print('   0x0184FC: 400 cases; byte [5FB6] = 1 iff s8 [5DB4] != 1 and u8 [5F93] == 1 and [5F5C] > 0.0 and u8 [64F5] == 1')
    for fn, model, cells in ((0x0554EC, model_0554EC, (0x6624, 0x5F5C, 0x5D90)), (0x0556A0, model_0556A0, (0x8C20, 0x8C24)),
                             (0x053C2C, model_053C2C, (0x8AE8, 0x8AEC)), (0x0530E4, model_0530E4, (0x8A50, 0x8A4C)),
                             (0x054F36, model_054F36, (0x8BBC, 0x8B9C, 0x8B90))):
        for _ in range(150):
            ram = blank()
            for a in cells:
                put(ram, a, 4, fb(RNG.choice([0.0, 0.5, 2.0, 150.0, 3000.0, RNG.uniform(-3, 300)])))
            for a in (0x5FB6, 0x8C41, 0x8C43):
                put(ram, a, 1, RNG.choice([0, 1]))
            run_check(f'{fn:06X}', ROM, ram, fn, model)
    ram = blank()
    put(ram, 0x8C20, 4, fb(0.0))
    e, m = run_check('0556A0', ROM, ram, 0x0556A0, model_0556A0)
    assert get(m.ram, 0x8C20, 4) == 0
    print('   0x0554EC, 0x0556A0, 0x053C2C, 0x0530E4, 0x054F36: 150 cases each; [8C20] stays 0.0 from 0.0 while byte [8C41] != 1')
    assert DT.read_table(ROM, 0x0AEF04)['values'] == [0.0, 0.0]


def chain(rom, pedal_plate, rpm, floor, base, baro=760.0, off=6.5, extra=None):
    """one task-9 pass of the chain, in task order: 0x04FD4C, (0x04F2FC not run: [8550] given), 0x04F1E8, 0x0BD914, 0x0579B4"""
    ram = blank()
    put(ram, 0x8550, 4, fb(pedal_plate))
    put(ram, 0x679C, 4, fb(rpm))
    put(ram, 0x6624, 4, fb(rpm))
    put(ram, 0x6898, 4, fb(baro))
    put(ram, 0x6350, 4, fb(90.0))
    put(ram, 0x88EC, 4, fb(floor))
    put(ram, 0x87E8, 4, fb(base))
    put(ram, 0x87C8, 4, fb(18.0))
    put(ram, 0x87D0, 4, fb(300.0))
    put(ram, 0x20F4, 4, fb(off))
    put(ram, 0x2138, 4, fb(95.0))
    put(ram, 0x4158, 4, int(1.2e8 / rpm))
    put(ram, 0x65C5, 1, 1)
    for a, n, v in (extra or ()):
        put(ram, a, n, v)
    e = new_emu(rom, ram)
    for fn in (0x04FD4C, 0x04F1E8, 0x056AA4, 0x0579B4):
        assert e.call(fn, regs={4: 0}) == 'return'
    return e


def check_K():
    print('\n== K  the chain as task 9 runs it ==')
    hi = b2f(struct.unpack_from('>I', ROM, 0x0F8A8C)[0])
    n = 0
    for name in ('stock', '20.19c', '20.19e'):
        rom = ROMS[name]
        for pp in (0.0, 0.2, 3.0, 12.5, 40.0, 84.0, 86.0):
            for rpm in (750.0, 2000.0, 3000.0, 4000.0, 6000.0):
                for floor, base in ((0.0, 2.640625), (6.5, 2.640625), (10.25, 2.640625), (16.0, 3.0)):
                    for c0 in (0, 1):
                        e = chain(rom, pp, rpm, floor, base, extra=((0x65C0, 1, c0),))
                        g = lambda a: e.read(u(a), 4)
                        dem = clamp(fadd(fb(base), F0), fmax(F0, fb(floor)), fb(18.0))
                        assert g(0x87A0) == dem and g(0x87B0) == dem
                        idle = g(0x8798)
                        assert idle == clamp(fmax(inv2(rom, 0x0AF398, fmul(lk2(rom, 0x0AF398, lk1(rom, 0x0AF1CC, dem), fb(rpm)), F1), fb(rpm)), F0), fb(0.1), fb(26.8))
                        s = fadd(fb(pp), idle)
                        assert g(0x8434) == fb(pp) and g(0x8448) == s and g(0x8444) == s and e.read(u(0x844F), 1) == 0
                        fin = clamp(fmax(s, fadd(F0, idle)), F0, fb(hi))
                        assert g(0x842C) == fin and g(0x8468) == (~fin & M32)
                        mot = clamp(fadd(fin, fb(6.5)), F0, fb(95.0))
                        assert g(0x8CE0) == mot and e.read(u(0x8D5E), 2) == cnt16(rom, mot, STEP_CNT)
                        n += 1
    print(f'   {n} chain runs (three bins): [842C] = clamp([8550] + [8798], 0, 86) bit for bit, no delay, [8CE0] = [842C] + [20F4],')
    print('   word [8D5E] = round(32.768 * [8CE0]);  [87B0] = clamp(sum of terms, max(0, [88EC]), 0x0AE8A0(coolant))')
    print('   example (20.19c, coolant 90, sea level, base air 2.64, pedal-table plate target 5.0 internal = 5.95 % in the editor;')
    print("   floor [88EC]: 0 at 800 rpm (idle, stationary), else 'Idle Airflow Min Target Decel Adder' at coolant 90 = its 60 C row):")
    for rpm in (800.0, 2000.0, 3000.0, 4000.0):
        floor = 0.0 if rpm == 800.0 else b2f(lk2(ROM, 0x0AF090, fb(rpm), fb(90.0)))
        assert rpm == 800.0 or abs(floor - {2000.0: 6.0, 3000.0: 9.0, 4000.0: 12.0}[rpm]) < 2e-3, (rpm, floor)
        e = chain(ROM, 5.0, rpm, floor, 2.640625)
        idle, fin = e.read_f32(u(0x8798)), e.read_f32(u(0x842C))
        print(f'      {rpm:5.0f} rpm, floor [88EC] {floor:5.2f}: idle-air plate {idle:5.2f}  final target {fin:6.2f}  '
              f'= {1.25 * fin:6.2f} % on SSM id 0x15 when the plate follows   count [8D5E] {e.read(u(0x8D5E), 2)}')
    # unit factors
    rec_scale = b2f(struct.unpack_from('>I', ROM, 0x0AF248 + 20)[0])
    print(f'   units: record 0x0AF248 (data 0x0F9284) scale {rec_scale!r} per count; the definition displays count * 0.002270655357')
    print(f'          -> editor value = internal * {0.002270655357 / rec_scale:.5f} (= 100 / 84);  SSM id 0x15 = internal * 1.25 (255 / 80 * 100 / 255)')
    assert abs(0.002270655357 / rec_scale - 100.0 / 84.0) < 2e-6


def check_L():
    print('\n== L  calibration, stock vs 20.19c vs 20.19e ==')
    recs = [0x0AF1CC, 0x0AF194, 0x0AF398, 0x0AB6F4, 0x0AB700, 0x0ABFC4, 0x0AE88C, 0x0AE8A0, 0x0AE8B4, 0x0AE7C4,
            0x0AF130, 0x0AF090, 0x0AEAD0, 0x0AF100, 0x0AEF04] + [r for r, _, _ in table_rows(ROM, TBL_A) + table_rows(ROM, TBL_B)] \
        + list(ALT_B.values()) + [0x0AEFA8, 0x0AEFB4, 0x0AE7D8, 0x0AF474, 0x0AC284, 0x0AC26C, 0x0AC278]
    assert len(table_rows(ROM, TBL_A) + table_rows(ROM, TBL_B)) + len(ALT_B) == 24      # the base-idle-air coolant records
    diff = [r for r in recs if not (repr(DT.read_table(ROMS['stock'], r)) == repr(DT.read_table(ROM, r)) == repr(DT.read_table(ROMS['20.19e'], r)))]
    print(f'   {len(recs)} records read; different between bins: ' + ', '.join(f'0x{r:06X}' for r in diff))
    assert diff == [0x0AF090]
    assert repr(DT.read_table(ROM, 0x0AF090)) == repr(DT.read_table(ROMS['20.19e'], 0x0AF090))
    for name in ('stock', '20.19c'):
        t = DT.read_table(ROMS[name], 0x0AF090)
        for j, row in enumerate(t['values']):
            print(f'      0x0AF090 {name:7s} coolant {t["axes"]["x"][j]:.0f}: ' + ' '.join(f'{v:.2f}' for v in row))
    print('      engine-speed axis: ' + ' '.join(f'{v:.0f}' for v in DT.read_table(ROM, 0x0AF090)['axes']['y']))
    floats = [0x0F8AA0, 0x0F8AA4, 0x0F8AEC, 0x0F8AF0, 0x0F8A8C, 0x0F8A90, 0x0F8AA8, 0x0F8AAC, 0x0F8AB0, 0x0D63C0, 0x0D626C,
              0x0D6330] + list(range(0x0D6448, 0x0D646C, 4)) + list(range(0x0D646C, 0x0D64B8, 4)) + [0x0C32DC, 0x0C32E0] \
        + list(range(0x0D62F8, 0x0D6310, 4)) + [0x0D6638, 0x0D6750, 0x0D6754, 0x0D6758, 0x0D6768, 0x0D676C] \
        + [0x0D6568, 0x0D6580, 0x0D6584, 0x0D6588, 0x0D658C, 0x0D6590, 0x0D6594, 0x0D6598, 0x0D659C, 0x0D65A0, 0x0D64B8] \
        + [0x0C333C, 0x0C3318, 0x0C331C, 0x0C3384, 0x0C3394, 0x0C3398]
    for a in floats:
        assert ROMS['stock'][a:a + 4] == ROM[a:a + 4] == ROMS['20.19e'][a:a + 4], hex(a)
    cbytes = [0x0F8A84, 0x0F8A85, 0x0F8A86, 0x0F8A88, 0x0F8A89, 0x0D617D, 0x0D617E, 0x0D614C, 0x0D6214, 0x0D6215, 0x0D6218,
              0x0D6219, 0x0D61C0, 0x0D61C1] + list(range(0x0D622E, 0x0D623E)) + [0x0D6182, 0x0D6183, 0x0D6216, 0x0D6217]
    for a in cbytes:
        assert ROMS['stock'][a] == ROM[a] == ROMS['20.19e'][a], hex(a)
    print(f'   {len(floats)} scalar floats and {len(cbytes)} bytes read by the functions of this file: identical in the three bins')
    print(f'   SCOPE: these {len(recs)} records, {len(floats)} floats and {len(cbytes)} bytes are what was compared.  Outside it, calibration that')
    print('   reaches the plate target through cells this file takes as inputs DOES differ between stock and 20.19c:')
    import defs                      # noqa: E402  (scripts/defs.py: the definition loader)
    d = defs.load()
    for name in ('Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)',
                 'Target Throttle Plate Position Cruise (Requested Torque Ratio)',
                 'Idle Speed Target A', 'Idle Speed Target B', 'Idle Speed Target C', 'Idle Speed Target D'):
        t = d.get(name)
        v = [repr(t.read(ROMS[k])) for k in ('stock', '20.19c', '20.19e')]
        assert v[0] != v[1] and v[1] == v[2], name
        print(f"      '{name}' (0x{t.address:06X}): stock != 20.19c, 20.19c == 20.19e")
    print('      (the first two are the source of [8550], requested_torque_trace.txt; the idle speed targets act on the')
    print('       feedback side, idle_speed_trace.txt)')
    print('   delay selector 0x0F8A84 = %d, 0x0F8A86 = %d, offset 0x0F8A85 = %d, threshold 0x0F8AA0 = %.2f, factor 0x0F8AA4 = %.1f' % (
        ROM[0x0F8A84], ROM[0x0F8A86], ROM[0x0F8A85], b2f(struct.unpack_from('>I', ROM, 0x0F8AA0)[0]), b2f(struct.unpack_from('>I', ROM, 0x0F8AA4)[0])))
    print('   plate ceiling 0x0F8A8C = %.1f, idle-air plate limits 0x0F8AEC = %.2f .. 0x0F8AF0 = %.1f' % tuple(
        b2f(struct.unpack_from('>I', ROM, a)[0]) for a in (0x0F8A8C, 0x0F8AEC, 0x0F8AF0)))
    for name in ('stock', '20.19c', '20.19e'):
        assert ROMS[name][0x0C303F] == 0x55
    print('   byte 0x0C303F = 0x55 in the three bins (idle_speed_trace: makes flag byte [65C5] = 1 on every pass)')


def fb_setup(ram, free=False):
    """inputs of 0x051EF4 / 0x052084.  free = start from a state in which no hold test fires, then spoil at most one"""
    R = RNG2
    put(ram, 0x6624, 4, fb(R.choice([0.0, 500.0, 650.0, 750.0, 850.0, 950.0, 1000.0, 1500.0, 3000.0, R.uniform(0, 4000)])))
    put(ram, 0x65FC, 4, fb(R.choice([0.0, 1.9, 2.0, 3.0, 3.99, 4.0, 60.0, 299.0, 300.0])))
    put(ram, 0x6634, 4, fb(R.choice([0.0, -49.0, -50.0, -51.0, -200.0, 30.0])))
    put(ram, 0x6628, 4, fb(R.choice([650.0, 700.0, 800.0, 1500.0])))
    put(ram, 0x895C, 4, fb(R.choice([650.0, 700.0, 800.0, 1500.0])))
    for a in (0x8AE4, 0x87CC, 0x8B14, 0x87E8, 0x8A14, 0x8A40, 0x8A50, 0x8AFC, 0x8B5C, 0x8B60, 0x345C, 0x8BF4):
        put(ram, a, 4, fb(R.choice([0.0, 0.0, 0.25, 1.0, 2.640625, -0.5, R.uniform(-1, 4)])))
    put(ram, 0x87AC, 4, fb(R.choice([0.0, 3.0, 6.0, 9.0])))
    put(ram, 0x88EC, 4, fb(R.choice([0.0, 0.0, 0.0, 0.004, 0.005, -0.004, -0.005, 3.0, 9.0])))
    put(ram, 0x87C4, 4, fb(R.choice([0.0, 0.0, 1.0])))
    put(ram, 0x87C8, 4, fb(R.choice([18.0, 35.0, 5.0])))
    put(ram, 0x89F8, 4, fb(R.choice([0.0, -3.0, -0.5, 0.5, 2.0, 7.0, 9.99, 10.0, 12.0, 40.0])))
    put(ram, 0x67EC, 2, R.choice([0, 124, 125, 5000, 0x8000, 0xFFFF]))
    for a in (0x65BF, 0x5BE3, 0x5BE2, 0x65C0, 0x7C9D):
        put(ram, a, 1, R.choice([0, 0, 0, 1, 2]))
    for a in (0x8A74, 0x5FB6, 0x5FB7, 0x85D7):
        put(ram, a, 1, R.choice([0, 0, 0, 0, 1]))
    put(ram, 0x6254, 1, R.choice([0, 1, 1]))
    put(ram, 0x726C, 1, R.choice([0, 0, 0, 0, 1]))
    put(ram, 0x65C5, 1, R.choice([1, 1, 1, 0, 2]))
    for a in (0x8A00, 0x8A02, 0x8A04, 0x8A06, 0x8A08, 0x8A0A, 0x8A0C):
        put(ram, a, 2, R.choice([0, 24, 25, 26, 123, 124, 125, 127, 128, 129, 5000, 0xFFFE, 0xFFFF]))
    for a in (0x8A10, 0x8A11, 0x8A12, 0x8A13):
        put(ram, a, 1, R.choice([0, 1]))
    put(ram, 0x8912, 2, R.choice([8, 8, 8, 8, 3, 1]))
    put(ram, 0x8910, 1, R.choice([1, 1, 1, 1, 0, 2]))
    put(ram, 0x8998, 4, fb(R.choice([0.0, 1.5, -1.0])))
    put(ram, 0x899C, 4, fb(R.choice([0.0, 1.0, -0.3, 2.0])))
    put(ram, 0x89CC, 4, fb(R.choice([0.0, 0.5, -0.5])))
    put(ram, 0x89D0, 4, fb(R.choice([0.0, 0.1, -0.2])))
    put(ram, 0x89B8, 4, fb(R.choice([700.0, 750.0, 800.0])))
    put(ram, 0x61FC, 4, fb(R.choice([650.0, 750.0, 900.0])))
    put(ram, 0x89E8, 2, R.choice([0, 100, 600, 900, 1245, 0xFFFF]))
    if not free:
        return
    put(ram, 0x8912, 2, 8)
    put(ram, 0x8910, 1, 1)
    put(ram, 0x88EC, 4, 0)
    put(ram, 0x5BE2, 1, 0)
    put(ram, 0x5BE3, 1, 0)
    put(ram, 0x726C, 1, 0)
    put(ram, 0x8A10, 1, 1)
    put(ram, 0x65BF, 1, R.choice([0, 1]))
    put(ram, 0x8A02, 2, 26)
    put(ram, 0x7C9D, 1, 0)
    put(ram, 0x8A0C, 2, R.choice([124, 125, 5000]))
    put(ram, 0x8A08, 2, R.choice([128, 129, 5000]))
    put(ram, 0x5FB6, 1, 0)
    put(ram, 0x5FB7, 1, 0)
    put(ram, 0x67EC, 2, R.choice([125, 5000]))
    put(ram, 0x65FC, 4, fb(R.choice([0.0, 3.0, 60.0])))
    put(ram, 0x85D7, 1, 1)
    spoil = R.choice([None, None, None, (0x88EC, 4, fb(0.005)), (0x5BE3, 1, 1), (0x5BE2, 1, 1), (0x8A10, 1, 0), (0x8A02, 2, 24),
                      (0x7C9D, 1, 1), (0x8A0C, 2, 123), (0x8A08, 2, 127), (0x5FB6, 1, 1), (0x5FB7, 1, 1), (0x67EC, 2, 124),
                      (0x65FC, 4, fb(300.0)), (0x85D7, 1, 0), (0x8A74, 1, 1)])
    if spoil:
        put(ram, *spoil)


def check_M():
    print('\n== M  0x051EF4 / 0x052084: the feedback term [8998] ==')
    paths = {}
    n = 0
    images = (('20.19c', ROM, 1400), ('stock', ROMS['stock'], 300), ('20.19e', ROMS['20.19e'], 300),
              ('D617D=0', patched(ROM, x0D617D=0), 300), ('D6183=0', patched(ROM, x0D6183=0), 300),
              ('D6237=5', patched(ROM, x0D6237=5), 300), ('D6239=5,D623B=5', patched(ROM, x0D6239=5, x0D623B=5), 300),
              ('D6182=1', patched(ROM, x0D6182=1), 300))
    for name, rom, cnt in images:
        for i in range(cnt):
            ram = blank()
            fb_setup(ram, free=(i % 2 == 1))
            e, m = run_check('052084', rom, ram, 0x052084, model_052084)
            if u(0x8998) not in e.writes:
                k = 'no store ([8912] != 8)'
            elif get(ram, 0x8910, 1) != 1:
                k = 'zeroed ([8910] != 1)'
                assert get(m.ram, 0x8998, 4) == 0
            else:
                k = 'hold' if get(m.ram, 0x89EA, 1) else 'free'
                k += ''.join(t for t, a in ((' +lower', 0x89EB), (' +upper', 0x89EC), (' +cap', 0x89ED)) if get(m.ram, a, 1))
            paths[k] = paths.get(k, 0) + 1
            ram = blank()
            fb_setup(ram, free=(i % 2 == 1))
            run_check('051EF4', rom, ram, 0x051EF4, model_051EF4)
            n += 1
    print(f'   0x052084 and 0x051EF4: {n} cases each over {len(images)} images (the three bins and five with one calibration byte')
    print('   changed in memory: 0x0D617D, 0x0D6183, 0x0D6237, 0x0D6239 + 0x0D623B, 0x0D6182) equal the models, bit for bit.')
    print('   paths of 0x052084 exercised:')
    for k in sorted(paths):
        print(f'      {k:38s} {paths[k]:5d}')
    assert paths.get('free', 0) > 50 and sum(v for k, v in paths.items() if '+cap' in k) > 100
    # the final cap, worked: candidate 7.0, OTHERS = 2.64 -> limits 6.36 .. 15.36, no hold test firing except the floor
    cap_t = DT.read_table(ROM, 0x0AEFA8)
    assert cap_t['axes']['x'] == [0.0, 200.0, 400.0, 600.0, 700.0, 800.0, 900.0, 1000.0, 1200.0, 1400.0]
    assert cap_t['values'] == [2.0, 2.0, 2.0, 2.0, 1.5, 1.25, 1.0, 0.0, 0.0, 0.0]

    def fbrun(rpm, spd, c0=0, x6634=0.0, b8a13=None, cand=7.0):
        ram = blank()
        put(ram, 0x8912, 2, 8)
        put(ram, 0x8910, 1, 1)
        put(ram, 0x65C5, 1, 1)
        put(ram, 0x6624, 4, fb(rpm))
        put(ram, 0x65FC, 4, fb(spd))
        put(ram, 0x65C0, 1, c0)
        put(ram, 0x6634, 4, fb(x6634))
        put(ram, 0x89F8, 4, fb(cand))
        put(ram, 0x87E8, 4, fb(2.640625))
        put(ram, 0x87AC, 4, fb(9.0))
        put(ram, 0x88EC, 4, fb(9.0))
        put(ram, 0x87C8, 4, fb(18.0))
        if b8a13 is not None:
            put(ram, 0x8A13, 1, b8a13)
        e, m = run_check('052084', ROM, ram, 0x052084, model_052084)
        return b2f(get(m.ram, 0x8998, 4)), b2f(get(m.ram, 0x89E0, 4)), b2f(get(m.ram, 0x89E4, 4)), get(m.ram, 0x89ED, 1)

    print('   the final cap, candidate 7.0, FLOOR 9.0, base air 2.64 (limits [89E0] = 6.36, [89E4] = 15.36):')
    for label, kw, want in (('3000 rpm, 60 km/h, [65C0] = 0, [6634] = 0', dict(rpm=3000.0, spd=60.0), 0.0),
                            ('1000 rpm, 60 km/h', dict(rpm=1000.0, spd=60.0), 0.0),
                            (' 950 rpm, 60 km/h', dict(rpm=950.0, spd=60.0), 0.5),
                            (' 500 rpm, 60 km/h', dict(rpm=500.0, spd=60.0), 2.0),
                            ('3000 rpm, 60 km/h, [65C0] = 1', dict(rpm=3000.0, spd=60.0, c0=1), 7.0),
                            ('3000 rpm, 60 km/h, [6634] = -60', dict(rpm=3000.0, spd=60.0, x6634=-60.0), 7.0),
                            ('3000 rpm, 60 km/h, [6634] = -50', dict(rpm=3000.0, spd=60.0, x6634=-50.0), 0.0),
                            ('3000 rpm,  3 km/h, [8A13] was 0', dict(rpm=3000.0, spd=3.0, b8a13=0), 7.0),
                            ('3000 rpm,  3 km/h, [8A13] was 1', dict(rpm=3000.0, spd=3.0, b8a13=1), 0.0),
                            ('3000 rpm, 1.9 km/h, [8A13] was 1', dict(rpm=3000.0, spd=1.9, b8a13=1), 7.0),
                            ('3000 rpm, 60 km/h, candidate -2 (floor != 0: hold)', dict(rpm=3000.0, spd=60.0, cand=-2.0), 0.0)):
        v, lo, hi, f = fbrun(**kw)
        assert abs(v - want) < 1e-6 and abs(lo - 6.359375) < 1e-6 and abs(hi - 15.359375) < 1e-6, (label, v, lo, hi)
        print(f'      {label:52s} [8998] = {v:5.2f}   cap flag [89ED] = {f}')
    print('   -> the cap is applied AFTER the limits and can leave [8998] below the lower limit [89E0]:')
    print('      vehicle moving ([8A13] = 1: set at speed >= 4.0, cleared below 2.0), [65C0] == 0, [6634] >= -50:')
    print('      [8998] <= record 0x0AEFA8(engine speed) = 2.0 up to 600 rpm, 1.5 / 1.25 / 1.0 at 700 / 800 / 900, 0.0 from 1000.')


def check_N():
    print('\n== N  the mode 1..3 calls under random live cells ==')
    cases = ((0x0BC328, 1, (0x845C,)), (0x0BC328, 2, (0x8460,)), (0x0BBF98, 1, (0x8450,)), (0x0BBF98, 2, (0x8454,)),
             (0x0BBF98, 3, (0x8458,)), (0x0BD7C0, 1, (0x87BC,)), (0x0BD7C0, 2, (0x87C0,)), (0x0BD914, 1, (0x8CE8,)),
             (0x0BD914, 2, (0x8CEC,)))
    live_f = (0x6624, 0x6350, 0x65FC, 0x8C14, 0x87B0, 0x6898, 0x679C, 0x2150, 0x20F4, 0x2138, 0x842C, 0x8444, 0x8440, 0x8798,
              0x8430, 0x843C, 0x8C88, 0x8C7C, 0x8CF8, 0x8CF0)
    live_b = (0x65BD, 0x65F6, 0x65C0, 0x854C, 0x844C, 0x8CA2, 0x8CA3, 0x8CA4, 0x8CA5)
    for fn, mode, cells in cases:
        vals = set()
        for i in range(120):
            ram = blank()
            if i:
                for a in live_f:
                    put(ram, a, 4, fb(RNG2.choice([0.0, 5.0, 9.99, 25.0, 300.0, 3000.0, 12000.0, -40.0, RNG2.uniform(-50, 900)])))
                for a in live_b:
                    put(ram, a, 1, RNG2.choice([0, 1, 2]))
                put(ram, 0x67EC, 2, RNG2.choice([0, 249, 250, 0xFFFF]))
            e = new_emu(ROM, ram)
            assert e.call(fn, regs={4: mode}) == 'return'
            want = set()
            for c in cells:
                want |= set(range(u(c), u(c) + 4))
            assert set(e.writes) == want, (hex(fn), mode, sorted(hex(k) for k in e.writes))
            vals.add(tuple(e.read(u(c), 4) for c in cells))
            COUNT[f'{fn:06X} mode {mode}'] = COUNT.get(f'{fn:06X} mode {mode}', 0) + 1
        assert len(vals) == 1, (hex(fn), mode, vals)
        print(f'   0x{fn:06X}({mode}): 120 cases, writes only [{cells[0]:04X}]; result {b2f(next(iter(vals))[0]):g} whatever the live cells hold')
    print('   The live cells these modes still READ ([8C14]; [6350] [65FC] [67EC] [65BD] [65F6] [65C0] [854C]; [6624] [2150])')
    print('   do not reach the stored value: 0x0BC328 gets engine speed 10000 / 8000, which forces its latch to 0;')
    print('   0x0BD7C0 clamps max(30, [8C14]) to 20; 0x0BD914 computes TOP from [6624] and uses it only in the override arms.')


def check_O():
    print('\n== O  the kept records: every literal reference classified (static scan) ==')
    import json
    cen = json.load(open(os.path.join(REPO, 'disassembly/maps/function_census.json')))
    fns = cen['functions'] if isinstance(cen, dict) else cen

    def num(v):
        return int(v, 16) if isinstance(v, str) else v
    spans = sorted((num(f['entry']), num(f['end'])) for f in fns)
    w16 = lambda a: struct.unpack_from('>H', ROM, a)[0]
    w32 = lambda a: struct.unpack_from('>I', ROM, a)[0]

    def use(w, reg):
        """how instruction word w uses reg as an address: 'store', 'load' or None"""
        hi, n, m, lo = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF
        if hi == 0xF and lo in (0xA, 0x7) and n == reg:       # fmov.s FRm,@Rn / fmov.s FRm,@(r0,Rn)
            return 'store'
        if hi == 0x2 and lo in (0, 1, 2) and n == reg:        # mov.b/w/l Rm,@Rn
            return 'store'
        if hi == 0xF and lo in (0x8, 0x6) and m == reg:       # fmov.s @Rm,FRn / fmov.s @(r0,Rm),FRn
            return 'load'
        if hi == 0x6 and lo in (0, 1, 2) and m == reg:        # mov.b/w/l @Rm,Rn
            return 'load'
        return None

    want_writes = {0x20F4: {0x01DC30, 0x01DDEC}, 0x20FC: {0x01DC46, 0x01DDFC}, 0x2138: {0x01E782, 0x01EB4E},
                   0x2150: {0x01EC3C, 0x01F162, 0x01F1F0}, 0x345C: {0x054FDC, 0x0550DE}}
    want_counts = {0x20F4: (17, 2, 1), 0x20FC: (9, 2, 1), 0x2138: (5, 2, 1), 0x2150: (12, 3, 1), 0x345C: (8, 2, 1)}
    for cell in (0x20F4, 0x20FC, 0x2138, 0x2150, 0x345C):
        found = {'read': [], 'write': [], 'validate': []}
        for e, n in spans:
            for a in range(e, n, 2):
                w = w16(a)
                if w >> 12 != 0xD:
                    continue
                lit = (a & ~3) + 4 + (w & 0xFF) * 4
                if lit + 4 > len(ROM) or w32(lit) != u(cell):
                    continue
                reg = (w >> 8) & 0xF
                known = {}
                kind = None
                b = a + 2
                for _ in range(10):
                    ww = w16(b)
                    if ww >> 12 == 0xD:
                        known[(ww >> 8) & 0xF] = w32((b & ~3) + 4 + (ww & 0xFF) * 4)
                    k = use(ww, reg)
                    assert k != 'store', f'direct store through the literal at {b:06X}'
                    if k == 'load':
                        kind = ('read', b)
                        break
                    if (ww & 0xF0FF) in (0x400B, 0x402B):                 # jsr / jmp @Rn
                        tgt = known.get((ww >> 8) & 0xF)
                        if reg == 4 and tgt == 0x0BDBCC:
                            kind = ('write', b)
                        elif reg == 4 and tgt == 0x0BDCB6:
                            kind = ('validate', b)
                        else:
                            assert use(w16(b + 2), reg) == 'load', f'{b:06X}: call with the literal in r{reg}, not classified'
                            kind = ('read', b + 2)
                        break
                    b += 2
                assert kind, f'{a:06X}: literal 0x{u(cell):08X} in r{reg} not classified'
                found[kind[0]].append(kind[1])
        total = sum(len(v) for v in found.values())
        assert set(found['write']) == want_writes[cell] and len(found['write']) == len(want_writes[cell]), (hex(cell), found['write'])
        assert (total, len(found['write']), len(found['validate'])) == want_counts[cell], (hex(cell), total, found)
        print(f'   0xFFFF{cell:04X}: {total:2d} literal loads = {len(found["read"]):2d} reads, {len(found["validate"])} validation (0x0BDCB6), '
              f'{len(found["write"])} writes through 0x0BDBCC at ' + ' '.join(f'{x:06X}' for x in sorted(found['write'])))
    print('   No direct store through any of these literals.  A lower bound all the same: a store that reaches a record')
    print('   without a literal of its own address (pointer argument, neighbouring base) is not seen by this scan.')


def main():
    check_code_identity()
    check_A()
    check_B()
    check_C()
    check_D()
    check_E()
    check_F()
    check_G()
    check_H()
    check_I()
    check_J()
    check_K()
    check_L()
    check_M()
    check_N()
    check_O()
    print('\ncases per function:', ', '.join(f'{k} {v}' for k, v in sorted(COUNT.items())))
    print(f'ALL CHECKS PASSED in {time.time() - T0:.1f} s')


if __name__ == '__main__':
    main()
