#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/throttle_servo_trace.txt -- throttle servo 0x057018.

    python scripts/trace/emu_throttle_servo.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

Every function runs in scripts/sh2e_emu.py with its callees run from ROM (only the interrupt-mask pair 0x00317C /
0x003190 is stubbed) and is compared with a Python model written from the bytes: the exact SET of non-stack RAM
bytes written, every written byte, and the two on-chip duty words.  Table lookups inside the model are done by a
second interpolation written here (section T checks it against the ROM helpers), not by calling the ROM.

  I  identity: code, calibration, records of the three bins
  T  the helpers and the five table records, against the ROM, over their whole input range
  A  each servo function alone, random and edge state, three bins
  B  the whole call 0x057018 (enabled and disabled), random and edge state, three bins
  C  sequences: 0x0579B4 every 4th servo pass, state carried, 0x057018 against the model
  D  the numbers quoted in the ANSWER (disabled output, bumpless start, gain schedule, kick, anti-windup,
     filter gain, dead band and full-duty jump, output against supply)
  E  the selectors around it: 0x01D8F4 / 0x01D968 (feedback source), 0x06FF7C (state byte), 0x007F44 (every 2nd run)
  F  a TOY plant (not the car): shows the sign convention closes the loop; it proves nothing about the real plate
  G  points settled after review, on the BYTES with the state carried: steady filter, ramp lead, kick after reversals,
     integrator at the limit, enable away from the target
  H  around the servo: the logged Throttle byte (which RAM it depends on), 0x0BD914, 0x056430, the motor-off and start-up
     paths of the duty words, 0x056DB8, 0x04B1C4, 0x01D2FC as a whole, the tick chain
"""
import hashlib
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
RNG = random.Random(20261222)
RAM_LO, M32 = E.RAM_LO, 0xFFFFFFFF
PERIPH = (0xFFFFF590, 0xFFFFF592)


def u(a):
    return 0xFFFF0000 | a


def s8(v):
    v &= 0xFF
    return v - 256 if v & 0x80 else v


def s16(v):
    v &= 0xFFFF
    return v - 65536 if v & 0x8000 else v


def sat16(v):
    return max(-32768, min(32767, v))


def tdiv(n, d):
    """division truncating toward zero (d > 0)"""
    return n // d if n >= 0 else -((-n) // d)


# ------------------------------------------------------------------ emulator / memory plumbing
class PEmu(E.Emu):
    def __init__(self, rom, ram):
        super().__init__(rom)
        self.pw = {}
        self.ram[:] = ram
        self.init[:] = b'\x01' * len(self.init)
        self.stub(0x00317C, r0=0)
        self.stub(0x003190, r0=0)

    def write(self, a, n, v):
        a &= M32
        if a in PERIPH and n == 2:
            self.pw[a] = v & 0xFFFF
            return
        super().write(a, n, v)


class Mem:
    """model view: RAM snapshot plus the bytes the model writes; c16/c8 read the ROM image"""

    def __init__(self, rom, ram):
        self.rom, self.ram, self.w, self.pw = rom, bytearray(ram), {}, {}

    def _r(self, a, n):
        o = u(a) - RAM_LO
        return int.from_bytes(self.ram[o:o + n], 'big')

    def b(self, a): return self._r(a, 1)
    def uw(self, a): return self._r(a, 2)
    def sw(self, a): return s16(self._r(a, 2))
    def l(self, a): return self._r(a, 4)
    def f(self, a): return E.b2f(self._r(a, 4))

    def _w(self, a, n, v):
        a = u(a)
        d = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')
        o = a - RAM_LO
        self.ram[o:o + n] = d
        for i in range(n):
            self.w[a + i] = d[i]

    def wb(self, a, v): self._w(a, 1, v)
    def ww(self, a, v): self._w(a, 2, v)
    def wl(self, a, v): self._w(a, 4, v)
    def wf(self, a, v): self._w(a, 4, E.f2b(v))
    def c16(self, a): return struct.unpack_from('>h', self.rom, a)[0]
    def cu16(self, a): return struct.unpack_from('>H', self.rom, a)[0]
    def c8(self, a): return self.rom[a]


NBASE = E.RAM_HI - RAM_LO + 1


# ------------------------------------------------------------------ helpers of the model
def pack(v):                       # 0x0BE9B0
    v &= 0xFFFF
    return (v << 16) | (~v & 0xFFFF)


def valid(x):                      # 0x0BE990 returns 0
    return (x >> 16) == (~x & 0xFFFF)


def lag(tgt, cur, w):              # 0x0BDD1C(r4, r5, r6)
    tgt, cur, w = tgt & 0xFFFF, cur & 0xFFFF, w & 0xFFFF
    if w == 0:
        return cur
    k = (0x10000 - w) & 0xFFFF
    if cur >= tgt:
        return tgt + ((k * (cur - tgt)) >> 16)
    return tgt - ((k * (tgt - cur)) >> 16)


def satdiv16(a, b):                # 0x0BE654 as used: saturating trunc((a << 16) / b)
    if a == 0:
        return 0
    if b == 0:
        return 0x7FFFFFFF if a > 0 else -0x80000000
    n = a << 16
    q = abs(n) // abs(b)
    q = q if (n < 0) == (b < 0) else -q
    return max(-0x80000000, min(0x7FFFFFFF, q))


def rz24(q):
    """a Fraction rounded toward zero to float32"""
    return Fraction(E.b2f(E.rz_bits(q))) if q else Fraction(0)


def rec(rom, a):
    n = struct.unpack_from('>H', rom, a)[0]
    ax, da = struct.unpack_from('>II', rom, a + 4)
    return n, ax, da


def lookup(rom, r, x, isfloat):
    """1-D u16 record lookup: ends held, linear between, truncated"""
    n, ax, da = rec(rom, r)
    fmt = '>%df' % n if isfloat else '>%di' % n
    axis = [Fraction(v) for v in struct.unpack_from(fmt, rom, ax)]
    val = struct.unpack_from('>%dH' % n, rom, da)
    x = Fraction(x)
    if x <= axis[0]:
        return val[0]
    if x >= axis[-1]:
        return val[-1]
    i = max(j for j in range(n) if axis[j] <= x)
    if not isfloat:
        return None if n < 2 else ('int', i, axis, val, x)
    fr = rz24(rz24(x - axis[i]) / rz24(axis[i + 1] - axis[i]))
    return int(rz24(fr * (val[i + 1] - val[i]) + val[i]))


def tbl_i(rom, r, x):
    v = lookup(rom, r, x, False)
    if isinstance(v, tuple):
        _, i, axis, val, x = v
        frac = int((x - axis[i]) * 2 ** 32 / (axis[i + 1] - axis[i]))      # 32 division steps in 0x0BECDC, truncated
        d = val[i + 1] - val[i]
        v = val[i] + ((frac * d) >> 32 if d > 0 else -((frac * -d) >> 32))   # 0x0BEB90: |step| truncated either way
    return v


def tbl_f(rom, r, x):
    return lookup(rom, r, x, True)


# ------------------------------------------------------------------ the servo, function by function
def m_56EB4(m):
    m.wb(0x8D54, 1 if m.b(0x8CA9) == 1 and m.b(0x973A) == 0 else 0)


def m_56ED4(m):
    r = m.c16(0xD618A) * m.uw(0x624A)
    r = max(-0x0F80007F, min(0x10000000, r))
    x = E.s32(((m.uw(0x8D5E) << 7) - r) << 3)
    m.ww(0x8D18, sat16(satdiv16(x, m.c16(0xD618C) << 16)))
    m.wl(0x8D48, pack(m.c16(0xD618E)))
    m.ww(0x8D32, m.c16(0xD618E))


def m_56F40(m):
    t = m.uw(0x8D5E)
    if m.b(0x624C) != 1:
        t = min(t + 2, 0xFFFF) & ~3
    m.ww(0x8D3C, t)
    e = sat16(t - m.uw(0x624A))
    m.ww(0x8D14, e)
    m.wb(0x8D62, 0 if abs(e) > m.cu16(0xD61FA) else min(m.b(0x8D62) + 1, 255))


def m_5703C(m):
    old = m.sw(0x8D18)
    m.ww(0x8D1A, old)
    m.wl(0x8D08, tdiv(old * m.c16(0xD6190), 4096))
    m.ww(0x8D18, sat16(8 * m.uw(0x624A) + E.s32(m.l(0x8D08))))
    m.wl(0x8D0C, tdiv(m.sw(0x8D18) * m.c16(0xD618A), 128))
    m.wl(0x8D10, tdiv(old * m.c16(0xD6192), 128))


def m_570C0(m):
    s = E.s32(m.l(0x8D0C) + m.l(0x8D10))          # 32-bit add; cannot wrap on values 0x05703C stores
    return tdiv(s + 4 if s >= 0 else s - 4, 8)


def m_570E4(m, r):
    if m.b(0x624C) == 1:
        m.ww(0x8D16, sat16(r))
    else:
        m.ww(0x8D16, sat16(r + 2 if r >= 0 else r - 2) & ~3)


def m_57194(m):
    m_5703C(m)
    m_570E4(m, m_570C0(m))


def m_571A4(m):
    m.ww(0x8D26, lag(m.c16(0xD6194) + 0x8000, m.sw(0x8D26) + 0x8000, 0x1000) - 0x8000)
    if valid(m.l(0x8D44)):
        m.wl(0x8D44, pack(lag(m.c16(0xD6196) + 0x8000, m.sw(0x8D44) + 0x8000, 0x1000) - 0x8000))
    else:
        m.wl(0x8D44, pack(m.c16(0xD619A)))
    m.ww(0x8D22, m.c16(0xD6198))
    m.ww(0x8D24, m.c16(0xD619A))


def m_5721E(m):
    a = abs(m.sw(0x8D14))
    m.ww(0x8D5A, a)
    a &= 0xFFFF
    p, i = tbl_i(m.rom, 0xAE850, a) - 0x8000, tbl_i(m.rom, 0xAE85C, a) - 0x8000
    m.ww(0x8D1E, p)
    m.ww(0x8D20, i)
    if p > m.sw(0x8D22):
        m.ww(0x8D22, p)
    if i < m.sw(0x8D24):
        m.ww(0x8D24, i)
    m.ww(0x8D26, max(min(tdiv(m.sw(0x8D22) * m.c16(0xD619C), 256), 32767), p))
    m.wl(0x8D44, pack(min(max(tdiv(m.sw(0x8D24) * m.c16(0xD619E), 256), -32768), i)))


def m_572FE(m):
    e = m.sw(0x8D1C)
    m.ww(0x8D28, sat16(tdiv(e * m.sw(0x8D26), 256)))
    o = m.sw(0x8D3A)
    stop = (o >= m.c16(0xD61A0) and e > 0) or (o <= m.c16(0xD61A2) and e < 0)
    m.ww(0x8D2A, 0 if stop else e)


def m_5735A(m):
    d, p = m.sw(0x8D2C), m.sw(0x8D56)
    if (m.b(0x8D64) == 0 and d > 0 and p < 0) or (d < 0 and p > 0):
        m.wb(0x8D51, 1)
    m.wb(0x8D64, 1)
    m.ww(0x8D2E, tbl_i(m.rom, 0xAE868, m.uw(0x8D5C)) - 0x8000)


def m_573A2(m):
    k = m.sw(0x8D2E)
    m.ww(0x8D30, k if m.sw(0x8D2C) > 0 else sat16(-k))
    m.wb(0x8D51, 0)


def m_57430(m):
    k = m.sw(0x8D2E)
    m.ww(0x8D30, tdiv((k if m.sw(0x8D2C) > 0 else -k) * m.uw(0x8D3E), 65536))


def m_57492(m):
    """acts only when the target moved by MORE than 10 counts (0574AA cmp/hi, 0574AC bf exits)"""
    if m.b(0x2172) != 1 or not (m.sw(0x8D5C) & M32) > (m.c16(0xD61FE) & M32) or m.b(0x8D52) != 0:
        return
    if not valid(m.l(0x8D48)):
        m.wl(0x8D48, pack(m.c16(0xD618E)))
    i, t, z = m.sw(0x8D48), m.uw(0x8D3C), m.uw(0x8D60)
    if i < 0:
        if t > z + m.cu16(0xD6200):
            m.wl(0x8D48, pack(m.c16(0xD61A4)))
        elif t >= z:
            m.wl(0x8D48, pack(0))
    elif i > 0:
        if t < z - m.cu16(0xD6202):
            m.wl(0x8D48, pack(m.c16(0xD61A6)))
        elif t <= z:
            m.wl(0x8D48, pack(0))


def m_5755A(m):
    if m.b(0x8D63) == 0 and m.c8(0xD617A) == 0 and m.b(0x8D66) == 1 and m.b(0x8D65) == 0:
        m.ww(0x8D32, m.c16(0xD61A8))
    else:
        if not valid(m.l(0x8D48)):
            m.wl(0x8D48, pack(m.c16(0xD618E)))
        m.ww(0x8D32, sat16(m.sw(0x8D48) + m.sw(0x8D30)))
    if not valid(m.l(0x8D48)):
        n = m.c16(0xD618E)
    else:
        if not valid(m.l(0x8D44)):
            m.wl(0x8D44, pack(m.c16(0xD619A)))
        n = sat16(tdiv(m.sw(0x8D44) * m.sw(0x8D2A) + m.sw(0x8D32) * 256, 256))
    m.wl(0x8D48, pack(n))


def m_5763E(m):
    if not valid(m.l(0x8D48)):
        m.wl(0x8D48, pack(m.c16(0xD618E)))
    i, k, a, b = m.sw(0x8D48), m.sw(0x8D32), m.c16(0xD61AA), m.c16(0xD61AC)
    if i == k == a == b == -32768:
        m.ww(0x8D34, 0x7FFF)
    else:
        m.ww(0x8D34, sat16(tdiv(i * a + k * b, 4096)))
    m.wb(0x8D63, 1)


def m_57738(m):
    e = m.sw(0x8D1C)
    if e == 0 or (m.b(0x8D52) == 0 and m.sw(0x8D2C) != 0):
        m.ww(0x8D36, 0)
    else:
        m.ww(0x8D36, m.c16(0xD61AE) if e > 0 else m.c16(0xD61B0))


def m_5776A(m):
    (m_571A4 if m.b(0x8D50) == 0 else m_5721E)(m)
    m.ww(0x8D5C, abs(m.sw(0x8D2C)))
    m_572FE(m)
    m_5735A(m)
    if m.b(0x8D52) == 1 or m.sw(0x8D2C) == 0:
        m.ww(0x8D30, 0)
        c = min(m.uw(0x8D3E) + m.cu16(0xD61FC), 0xFFFF)
    else:
        (m_573A2 if m.b(0x8D51) == 1 else m_57430)(m)
        c = 0
    m.ww(0x8D3E, c)
    m_57492(m)
    m_5755A(m)
    m_5763E(m)
    m_57738(m)
    m.wb(0x8D52, 1)


def m_56FB0(m):
    m_57194(m)
    m.ww(0x8D1C, sat16(m.uw(0x8D3C) - m.sw(0x8D16)))
    settled = abs(m.sw(0x8D14)) <= m.cu16(0xD61FA) and m.b(0x8D62) > m.c8(0xD6179)
    m.wb(0x8D50, 0 if settled else 1)
    m_5776A(m)
    m.ww(0x8D38, sat16(m.sw(0x8D28) + m.sw(0x8D34) + m.sw(0x8D36)))


def m_577E6(m):
    lim = m.cu16(0xD6204)
    m.ww(0x8D3A, max(-lim, min(lim, tdiv(m.sw(0x8D38) * tbl_f(m.rom, 0xAE874, m.f(0x6598)), 256))))


def m_5782C(m):
    m.wb(0x8D53, 1 if m.sw(0x8D3A) < 0 else 0)


def m_5783C(m):
    lim, a = tbl_f(m.rom, 0xAE880, m.f(0x6598)), abs(m.sw(0x8D3A))
    if a > lim and m.b(0x8D65) == 1:
        m.ww(0x8D40, lim)
        m.wb(0x8D55, 1)
        return
    if a > m.cu16(0xD6206):
        a = m.c16(0xD620A)
    elif a < m.cu16(0xD6208):
        a = m.c16(0xD620C)
    m.ww(0x8D40, a)
    m.wb(0x8D55, 0)


def m_578CE(m):
    if m.b(0x8D54) == 1:
        m_577E6(m)
    else:
        m.ww(0x8D3A, 0)
    m_5782C(m)
    m_5783C(m)
    n = int(rz24(Fraction(m.uw(0x8D40), 2048) * Fraction(8001, 2)))
    neg = m.b(0x8D53) == 1 and m.uw(0x8D40) != 0
    w0, w1 = (0, n) if neg else (n, 0)
    m.ww(0x41D4, w0)
    m.ww(0x41D6, w1)
    m.pw[0xFFFFF592], m.pw[0xFFFFF590] = w0, w1


def m_57018(m):
    m_56EB4(m)
    if m.b(0x8D54) == 0:
        m_56ED4(m)
    else:
        m_56F40(m)
        m_56FB0(m)
    m_578CE(m)


def m_579A0(m):
    m.wf(0x8D4C, m.sw(0x8D3A) * 0.048828125)


def m_56E78(m):
    m.ww(0x8D22, m.c16(0xD6198))
    m.ww(0x8D24, m.c16(0xD619A))
    m.ww(0x8D26, m.c16(0xD6198))
    m.wl(0x8D44, pack(m.c16(0xD619A)))
    m.wl(0x8D48, pack(m.c16(0xD618E)))
    m.wb(0x8D64, 1)
    m.wb(0x8D63, 1)


def cnt(x):                        # 0x0BE5D8 with offset 0 and step 0.030517578125: exact for the inputs used here
    return max(0, min(65535, int(rz24(rz24(Fraction(x) * 32768 / 1000) + Fraction(1, 2)))))


def m_579B4(m):
    m.ww(0x8D58, m.uw(0x8D5E))
    m.wb(0x8D66, m.b(0x8D65))
    m.ww(0x8D5E, cnt(m.f(0x8CE0)))
    m.ww(0x8D60, cnt(m.f(0x2150)))
    m.wb(0x8D65, m.b(0x8CAF))
    m.ww(0x8D56, m.uw(0x8D2C))
    fl = cnt(m.f(0x20F4))
    m.ww(0x8D2C, sat16(max(fl, m.uw(0x8D5E)) - max(fl, m.uw(0x8D58))))
    for a in (0x8D52, 0x8D64, 0x8D63):
        m.wb(a, 0)


# ------------------------------------------------------------------ comparison
COUNT = {}


def compare(tag, rom, entry, model, ram, regs=None):
    e = PEmu(rom, ram)
    e.call(entry, regs=regs)
    m = Mem(rom, ram)
    model(m)
    if m.w != e.writes or m.pw != e.pw:
        d = sorted(set(m.w.items()) ^ set(e.writes.items()))
        raise AssertionError(f'{tag} {entry:06X}: ' + ' '.join(f'{a:08X}={v:02X}' for a, v in d[:16]) + f' {m.pw} {e.pw}')
    COUNT[tag] = COUNT.get(tag, 0) + 1
    return e, m


EDGE16 = [0, 1, 2, 3, 4, 5, 10, 11, 15, 16, 17, 32, 33, 34, 66, 197, 198, 720, 2703, 0x7FFE, 0x7FFF, 0x8000, 0x8001,
          0xFFF0, 0xFFFC, 0xFFFD, 0xFFFE, 0xFFFF]


def put(ram, a, n, v):
    o = u(a) - RAM_LO
    ram[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')


def rnd_state(kind):
    """kind 0: anything; 1: plausible running state; 2: edge words"""
    ram = bytearray(NBASE)
    for o in range(0x8D08, 0x8D68):
        ram[u(o) - RAM_LO] = RNG.randrange(256)
    r16 = (lambda: RNG.randrange(65536)) if kind == 0 else (lambda: RNG.choice(EDGE16))
    if kind != 1:
        for a in range(0x8D14, 0x8D44, 2):
            put(ram, a, 2, r16())
        for a in (0x8D56, 0x8D58, 0x8D5A, 0x8D5C, 0x8D5E, 0x8D60, 0x624A):
            put(ram, a, 2, r16())
    else:
        t = RNG.randrange(300, 3300)
        pos = max(0, t + RNG.choice([0, 1, -1, 5, -9, 16, -16, 17, -17, 40, 70, -140, 250, -400, 1500]))
        put(ram, 0x8D5E, 2, t)
        put(ram, 0x624A, 2, pos)
        put(ram, 0x8D18, 2, int(8 * pos / 1.54175) + RNG.randrange(-60, 61))
        put(ram, 0x8D60, 2, RNG.choice([721, t, t + 5, t - 5, t + 6, t - 6, t + 3, t - 3]))
        put(ram, 0x8D2C, 2, RNG.choice([0, 0, 1, -1, 9, 10, 11, -10, -11, 40, -66, 300]))
        put(ram, 0x8D56, 2, RNG.choice([0, 1, -1, 30, -30]))
        put(ram, 0x8D22, 2, RNG.choice([704, 730, 768]))
        put(ram, 0x8D24, 2, RNG.choice([960, 1000, 1024, 1280]))
        put(ram, 0x8D26, 2, RNG.randrange(690, 800))
        put(ram, 0x8D3A, 2, RNG.choice([0, 100, -100, 2047, 2048, -2047, -2048]))
        put(ram, 0x8D3E, 2, RNG.choice([0, 1311, 30000, 65535, 64300]))
    for a in (0x8D50, 0x8D51, 0x8D52, 0x8D54, 0x8D63, 0x8D64, 0x8D65, 0x8D66, 0x624C, 0x2172, 0x8CA9):
        put(ram, a, 1, RNG.choice([0, 1, 1, 0, 2, 0xFF] if kind != 1 else [0, 1]))
    put(ram, 0x8D62, 1, RNG.choice([0, 10, 11, 12, 127, 128, 254, 255]))
    put(ram, 0x973A, 1, RNG.choice([0, 0, 0, 1, 0x80] if kind != 1 else [0]))
    hi44 = RNG.randrange(900, 1300) if kind == 1 else r16()
    hi48 = RNG.choice([0, 1, -1, RNG.randrange(-3900, 3900)]) if kind == 1 else r16()
    put(ram, 0x8D44, 4, pack(hi44) ^ (RNG.randrange(20) == 0))
    put(ram, 0x8D48, 4, pack(hi48) ^ (RNG.randrange(20) == 0))
    put(ram, 0x6598, 4, E.f2b(RNG.choice([0.0, 5.0, 6.0, 6.5, 8.0, 9.99, 11.3, 12.0, 13.7, 14.0, 14.4, 16.0, 18.0])))
    return ram


# ------------------------------------------------------------------ sections
def check_I():
    spans = [(0x04AFC4, 0x04AFEA), (0x056E78, 0x057A90), (0x01D2FC, 0x01D31C), (0x01D6D0, 0x01DAA8), (0x056220, 0x056E78),
             (0x007DA4, 0x007DDA), (0x007F44, 0x007FDC), (0x06FF7C, 0x06FFC8), (0x0BDD1C, 0x0BDD9A), (0x0BE53C, 0x0BE568),
             (0x0BE5D8, 0x0BE608), (0x0BE654, 0x0BE8E2), (0x0BE990, 0x0BE9C0), (0x0BEB6C, 0x0BED20), (0x00E2FC, 0x00E430),
             (0x011BD4, 0x011CB8), (0x00D658, 0x00D718), (0x0D6148, 0x0D6210), (0x0D6368, 0x0D6394), (0x0AE850, 0x0AE88C),
             (0x0D6A80, 0x0D6AF8), (0x0C3040, 0x0C30A0), (0x0C00D4, 0x0C00E6),
             (0x00D592, 0x00D78C), (0x01F478, 0x01F4E0), (0x05D3E2, 0x05D3F8), (0x0BD914, 0x0BDA74), (0x00FBA4, 0x00FBBA),
             (0x007DA4, 0x007FDC), (0x04B1C4, 0x04B288), (0x00DF14, 0x00E1B0), (0x02260C, 0x022680), (0x0040D4, 0x0043C8),
             (0x0F8A90, 0x0F8A94), (0x010D10, 0x010D58)]
    for k in ('stock', '20.19e'):
        for a, b in spans:
            assert ROMS[k][a:b] == ROM[a:b], (k, hex(a))
    print(f'I  {len(spans)} spans (code, records, axes, data, constants) byte-identical in stock, 20.19c, 20.19e')
    w = [struct.unpack_from('>H', ROM, a)[0] for a in range(0x573C8, 0x57430, 2)]
    refs = {}
    for pc in range(0x56E78, 0x57A90, 2):
        op = struct.unpack_from('>H', ROM, pc)[0]
        if op >> 12 == 0xD:
            refs[((pc + 4) & ~3) + (op & 255) * 4] = 4
        elif op >> 12 == 9:
            refs[pc + 4 + (op & 255) * 2] = 2
    cover = {a + i for a, n in refs.items() for i in range(n)}
    miss = [a for a in range(0x573CC, 0x57430) if a not in cover]
    assert not miss and 0x573C8 in cover and w[0] == 0x7FFF and w[1] == 0, [hex(x) for x in miss]
    print('I  0x0573C8..0x05742F: word 0x7FFF, word 0x0000 (padding), then 25 longs, each the target of a pool load: no code')


def check_T():
    n = 0
    e = PEmu(ROM, bytearray(NBASE))

    def run(entry, **regs):
        e.steps = 0
        e.call(entry, regs={int(k[1:]): v for k, v in regs.items()})
        return e.R[0]
    for r in (0xAE850, 0xAE85C, 0xAE868):
        top = rec(ROM, r)
        last = struct.unpack_from('>i', ROM, top[1] + 4 * (top[0] - 1))[0]
        for x in list(range(0, last + 4)) + [1000, 32767, 32768, 65535]:
            assert run(0x0BE8C4, r4=r, r5=x) & 0xFFFF == tbl_i(ROM, r, x), (hex(r), x)
            n += 1
    for r in (0xAE874, 0xAE880):
        for i in range(0, 401):
            x = E.b2f(E.f2b(i * 0.05))
            e.steps = 0
            e.call(0x0BE8AC, regs={4: r}, fregs={4: x})
            assert e.R[0] & 0xFFFF == tbl_f(ROM, r, x), (hex(r), x, e.R[0], tbl_f(ROM, r, x))
            n += 1
    vals = EDGE16 + [RNG.randrange(65536) for _ in range(12)]
    for a in vals:
        assert run(0x0BE9B0, r4=a) == pack(a)
        for b in vals:
            assert run(0x0BDD1C, r4=a, r5=b, r6=0x1000) & 0xFFFF == lag(a, b, 0x1000) & 0xFFFF
            assert E.s32(run(0x0BDD88, r4=s16(a), r5=s16(b))) == abs(s16(a) - s16(b))
            assert run(0x0BE554, r4=a, r5=b) == min(a + b, 65535)
            assert run(0x0BE53C, r4=a, r5=1) & 0xFF == min((a & 255) + 1, 255)
            assert E.s32(run(0x0BDD5A, r4=E.s32(a * b), r5=32767, r6=-32768)) == sat16(E.s32(a * b))
            n += 5
    for x in [0, 1, -1, 7, -7, 32767, -32768, 0x7FFFFFFF, -0x80000000] + [RNG.randrange(-2 ** 31, 2 ** 31) for _ in range(150)]:
        for d in (-4248 << 16, -1, 1, 0, 4248 << 16):
            assert E.s32(run(0x0BE654, r4=x, r5=d)) == satdiv16(x, d), (x, d)
            n += 1
    print(f'T  helpers and five records against the ROM: {n} cases equal')


FUNCS = [(0x056E78, m_56E78), (0x056EB4, m_56EB4), (0x056ED4, m_56ED4), (0x056F40, m_56F40), (0x056FB0, m_56FB0),
         (0x05703C, m_5703C), (0x057194, m_57194), (0x0571A4, m_571A4), (0x05721E, m_5721E), (0x0572FE, m_572FE),
         (0x05735A, m_5735A), (0x0573A2, m_573A2), (0x057430, m_57430), (0x057492, m_57492), (0x05755A, m_5755A),
         (0x05763E, m_5763E), (0x057738, m_57738), (0x05776A, m_5776A), (0x0577E6, m_577E6), (0x05782C, m_5782C),
         (0x05783C, m_5783C), (0x0578CE, m_578CE), (0x0579A0, m_579A0)]


def check_A():
    for name, rom in ROMS.items():
        n = 90 if name == '20.19c' else 18
        for entry, model in FUNCS:
            for i in range(n):
                compare('A', rom, entry, model, rnd_state(i % 3))
        for i in range(n):
            ram = rnd_state(i % 3)
            e = PEmu(rom, ram)
            e.call(0x0570C0)
            assert E.s32(e.R[0]) == m_570C0(Mem(rom, ram)) and not e.writes
            r = RNG.choice([0, 1, 2, -1, -2, 32765, 32766, 32767, 40000, -32768, -40000, RNG.randrange(-9000, 9000)])
            compare('A', rom, 0x0570E4, lambda m: m_570E4(m, r), ram, regs={4: r})
            COUNT['A'] += 1
    # the arm of 0x05763E that needs all four = -32768 cannot run with cal 240: patched image in memory only
    p = bytearray(ROM)
    p[0xD61AA:0xD61AE] = b'\x80\x00\x80\x00'
    ram = rnd_state(1)
    put(ram, 0x8D48, 4, pack(0x8000))
    put(ram, 0x8D32, 2, 0x8000)
    _, m = compare('A', bytes(p), 0x05763E, m_5763E, ram)
    assert m.sw(0x8D34) == 32767
    print(f"A  {len(FUNCS) + 2} functions alone: {COUNT['A']} cases, write set and bytes equal")


def check_B():
    seen = {}
    for name, rom in ROMS.items():
        for i in range(1500 if name == '20.19c' else 250):
            _, m = compare('B', rom, 0x057018, m_57018, rnd_state(i % 3))
            k = (m.b(0x8D54), m.b(0x8D50) if m.b(0x8D54) else '-', m.b(0x624C) == 1)
            seen[k] = seen.get(k, 0) + 1
    assert all(seen.get((1, g, f), 0) > 20 for g in (0, 1) for f in (True, False)) and seen.get((0, '-', True), 0) > 20
    print(f"B  whole call 0x057018: {COUNT['B']} cases equal; arms (enabled, [8D50], fine) -> cases {seen}")


class Run:
    """model state carried from pass to pass; the emulator is compared on every pass when asked"""

    def __init__(self, rom=ROM, tgt=30.0, pos=None, volts=14.0, fine=1, enable=1, emu=False):
        self.rom, self.emu = rom, emu
        ram = bytearray(NBASE)
        put(ram, 0x20F4, 4, E.f2b(10.384))
        put(ram, 0x2150, 4, E.f2b(22.0))
        put(ram, 0x2172, 2, 0x01FE)
        put(ram, 0x6598, 4, E.f2b(volts))
        put(ram, 0x624C, 1, fine)
        m = Mem(rom, ram)
        m_56E78(m)
        self.m = m
        self.target(tgt)
        self.m_target()
        put(self.m.ram, 0x624A, 2, cnt(tgt) if pos is None else pos)
        self.servo()                                   # one disabled pass presets the position filter, as on the ECU
        put(self.m.ram, 0x8CA9, 1, enable)

    def target(self, x):
        put(self.m.ram, 0x8CE0, 4, E.f2b(x))

    def m_target(self):
        self._do(0x0579B4, m_579B4)

    def _do(self, entry, model):
        if self.emu:
            _, m = compare('C', self.rom, entry, model, self.m.ram)
            self.m = Mem(self.rom, m.ram)
        else:
            model(self.m)
        self.m.w = {}

    def servo(self):
        self._do(0x057018, m_57018)
        return self.m.sw(0x8D3A)


def check_C():
    for name, rom in ROMS.items():
        for s in range(6 if name == '20.19c' else 2):
            r = Run(rom, tgt=RNG.uniform(11, 60), volts=RNG.choice([9.0, 12.5, 14.1]), fine=s & 1, emu=True)
            pos = float(r.m.uw(0x624A))
            for p in range(100):
                if p % 4 == 0:
                    if RNG.random() < 0.3:
                        r.target(E.b2f(E.f2b(RNG.uniform(9, 100))))
                    put(r.m.ram, 0x8CA9, 1, 0 if 40 <= p < 48 else 1)
                    r.m_target()
                r.servo()
                pos += (r.m.uw(0x8D5E) - pos) * 0.12
                put(r.m.ram, 0x624A, 2, int(pos))
    print(f"C  sequences with 0x0579B4 on every 4th pass: {COUNT['C']} calls equal, state carried")


def check_D():
    # disabled: zero duty, whatever the state
    for i in range(300):
        ram = rnd_state(i % 3)
        put(ram, *(RNG.choice([(0x8CA9, 1, 0), (0x973A, 1, 1)])))
        e, m = compare('D', ROM, 0x057018, m_57018, ram)
        assert m.b(0x8D54) == 0 and m.sw(0x8D3A) == 0 and m.uw(0x8D40) == 0 and m.l(0x8D48) == 0x0000FFFF
        assert e.pw == {0xFFFFF592: 0, 0xFFFFF590: 0}
    print('D1 disabled ([8CA9] != 1 or [973A] != 0), 300 states: [8D3A] = 0, both duty words 0, integrator 0')
    # bumpless start
    worst = 0
    for pos in range(300, 3300, 37):
        for d in (-900, -200, -30, 0, 30, 200, 900):
            t = pos + d
            if not 100 <= t <= 3400:
                continue
            r = Run(tgt=t * 0.030517578125, pos=pos, enable=0)
            r.servo()
            sat = abs(r.m.sw(0x8D18)) >= 32767
            put(r.m.ram, 0x8CA9, 1, 1)
            r.servo()
            if not sat:
                worst = max(worst, abs(r.m.sw(0x8D1C)))
    assert worst <= 8, worst            # one unit of the filter word is 4248/1024 + 2883/1024 = 7 counts of output, plus rounding
    print(f'D2 first enabled pass after a disabled one: |[8D1C]| <= {worst} counts for steps up to 900 counts (filter word not clipped)')
    # gain schedule
    out = []
    for e0 in (0, 16, 17, 33, 50, 66, 132, 165, 198, 1000):
        r = Run(tgt=60.0, pos=cnt(60.0) - e0)
        r.servo()
        out.append((e0, r.m.sw(0x8D26) / 256, r.m.sw(0x8D44) / 256))
    print('D3 |raw error| counts -> P gain, I gain (first pass after init): ' + '; '.join('%d: %.3f, %.3f' % o for o in out))
    assert out[2][1:] == (3.0, 5.0) and out[-1][1:] == (2.75, 3.75)
    r = Run(tgt=60.0, pos=cnt(60.0) - 1000)
    r.servo()
    put(r.m.ram, 0x624A, 2, cnt(60.0) - 5)
    g = []
    for _ in range(80):
        r.servo()
        g.append((r.m.b(0x8D50), r.m.sw(0x8D44)))
    n1 = next(i for i, x in enumerate(g) if x[0] == 0)
    assert n1 == 11 and g[n1 - 1][1] == 1057
    print(f'D4 after a large error the I gain is held at {g[n1 - 1][1] / 256:.2f} until {n1 + 1} consecutive passes within 16 counts, '
          f'then moves 1/16 of the way to 5.00 per pass (value 40 passes later {g[n1 + 40][1] / 256:.2f})')
    # one-count terms
    r = Run(tgt=60.0, pos=cnt(60.0))
    # settle the filter on a constant position and report its DC error
    dc = []
    for pos in (340, 721, 1000, 1500, 2000, 2700, 3400):
        r = Run(tgt=pos * 0.030517578125, pos=pos)
        for _ in range(200):
            m_57194(r.m)
        dc.append((pos, r.m.sw(0x8D16) - pos))
    print('D5 constant position -> filter output minus position, ONE pass (counts; the steady range is in G1): ' + ', '.join('%d: %+d' % x for x in dc))
    assert all(-0.004 * p - 3 <= d <= 2 for p, d in dc), dc
    r = Run(tgt=30.0, pos=1000)
    for _ in range(200):
        m_57194(r.m)
    base = r.m.sw(0x8D16)
    seq = []
    for k in range(1, 121):
        put(r.m.ram, 0x624A, 2, 1000 + 4 * k)
        m_57194(r.m)
        seq.append(r.m.sw(0x8D16) - (1000 + 4 * k))
    lead = sum(seq[60:]) / 60 / 4
    assert 12.5 < lead < 14.5, lead
    print(f'D6 position ramp of 4 counts/pass: output leads the position by {lead:.2f} passes (base offset {base - 1000:+d} counts)')
    # kick
    def kick(delta, passes, rev=False):
        r = Run(tgt=40.0)
        r.m_target()
        if rev:
            r.target(40.0 + (3 if delta < 0 else -3))
            r.m_target()
        for _ in range(passes):
            r.servo()
        r.target(b2(cnt(r.m.f(0x8CE0)) + delta))
        r.m_target()
        r.servo()
        return r.m.sw(0x8D30)

    def b2(c):
        return c * 0.030517578125
    tab = [(d, kick(d, 4), kick(d, 60)) for d in (8, 16, 66, 197, 400, -66)]
    print('D7 target step (counts) -> kick into the integrator 4 passes / 60 passes after the last one: '
          + '; '.join('%+d: %d / %d' % x for x in tab))
    assert dict((d, b) for d, _, b in tab)[66] in (2293, 2294) and tab[2][1] < 200
    rv = kick(-66, 4, True)
    assert rv == -2294
    print(f'D8 same -66 step when the previous target change was upward: full kick {rv} at once')
    # anti-windup
    r = Run(tgt=80.0, pos=1000)
    o = [r.servo() for _ in range(60)]
    i1 = r.m.sw(0x8D48)
    for _ in range(200):
        r.servo()
    assert o[-1] == 2048 and r.m.sw(0x8D48) == i1 and r.m.sw(0x8D2A) == 0
    print(f'D9 plate held {cnt(80.0) - 1000} counts below target: output at +2048, target steady: integrator stays at {i1} (260 passes; a target change still adds its kick, G7)')
    # output stage
    st = {}
    for a in (0, 19, 20, 21, 1000, 1827, 1828, 1829, 2048):
        for sg in (1, -1):
            ram = rnd_state(1)
            put(ram, 0x8D54, 1, 1)
            put(ram, 0x8D65, 1, 0)
            put(ram, 0x6598, 4, E.f2b(14.0))
            put(ram, 0x8D38, 2, sg * a)
            e, m = compare('D', ROM, 0x0578CE, m_578CE, ram)
            st[sg * a] = (m.sw(0x8D3A), m.uw(0x8D40), e.pw[0xFFFFF592], e.pw[0xFFFFF590])
    print('D10 [8D38] at 14.0 V -> [8D3A], [8D40], word F592, word F590: ' + '; '.join(f'{k}: {v}' for k, v in st.items() if k > 0 or k == -1000))
    assert st[19][1] == 0 and st[20][1] == 20 and st[1828][1] == 1828 and st[1829][1] == 2048 and st[2048][2] == 4000
    assert st[-1000][2] == 0 and st[-1000][3] > 0
    v = [(x, tbl_f(ROM, 0xAE874, x) / 256) for x in (6.0, 8.0, 10.0, 12.0, 14.0, 16.0)]
    assert all(abs(g * x - 14) < 0.02 for x, g in v)
    print('D11 output factor by [6598]: ' + ', '.join('%g: %.3f' % x for x in v) + '  (= 14 / x at every breakpoint)')


def check_E():
    n = 0
    for st in range(256):
        ram = bytearray(NBASE)
        put(ram, 0x972B, 1, st)
        e = PEmu(ROM, ram)
        e.call(0x06FF7C)
        got = tuple(e.read_u8(u(a)) for a in (0x9738, 0x9739, 0x973A, 0x973B, 0x973C))
        want = {0: (0, 0, 0, 0, 0), 1: (1, 0, 0, 0, 0), 2: (1, 1, 0, 0, 0), 3: (0, 0, 1, 0, 0)}.get(st, (0, 0, 1, 1, 1))
        assert got == want, (st, got)
        n += 1
    print(f'E1 0x06FF7C: state byte [972B] 0..255 -> [9738], [9739], [973A] = 000 / 100 / 110 / 001 for 0 / 1 / 2 / >= 3 ({n} cases)')
    for i in range(600):
        ram = bytearray(NBASE)
        for a in (0x6242, 0x6244, 0x6248):
            put(ram, a, 2, RNG.choice(EDGE16 + [RNG.randrange(65536)]))
        off = RNG.choice([0x8000, 0x7F80, 0x8100, RNG.randrange(65536)])
        put(ram, 0x6238, 2, off)
        f8, f9, z = RNG.choice([0, 1]), RNG.choice([0, 1]), RNG.choice([0, 1])
        put(ram, 0x9738, 1, f8)
        put(ram, 0x9739, 1, f9)
        e = PEmu(ROM, ram)
        e.stub(0x01DA36, fn=lambda em, z=z: em.ram_u8(u(0x624F), z))      # the range hysteresis: forced both ways
        e.call(0x01D8F4)
        m = Mem(ROM, ram)
        if z != 1 and f8 != 1:
            p, fine = max(0, min(65535, m.uw(0x6244) - off + 0x8000)), 1
        else:
            p, fine = min(m.uw(0x6242) + 2, 65535) & ~3, 0
        assert (e.read_u16(u(0x6246)), e.read_u8(u(0x624C))) == (p, fine)
        assert e.read_f32(u(0x6228)) == E.b2f(E.rz_bits(Fraction(p) * Fraction(E.b2f(0x3CFA0000)))) if p else True
        e.steps = 0
        e.call(0x01D968)
        assert e.read_u16(u(0x624A)) == (m.uw(0x6248) if f9 == 1 else p)
    print('E2 0x01D8F4 / 0x01D968: feedback [624A] = [6246] (fine, or coarse rounded to 4), or [6248] when [9739] == 1 (600 cases)')
    ram = bytearray(NBASE)
    e = PEmu(ROM, ram)
    posted = []
    e.stub(0x00FDB4, fn=lambda em: posted.append((em.R[4], em.R[5])))
    pat = []
    for _ in range(10):
        k = len(posted)
        e.steps = 0
        e.call(0x007F44)
        pat.append(len(posted) - k)
    assert pat == [0, 1] * 5 and set(posted) == {(27, 0)}, (pat, posted)
    assert struct.unpack_from('>I', ROM, 0x011C70)[0] >> 16 == 0xFFFF and struct.unpack_from('>I', ROM, 0x011C74)[0] == 0x04AFC4
    print('E3 0x007F44 posts event 27 on every 2nd run; row 12 of the table at 0x011C10 holds 0x04AFC4')


def check_F():
    """second-order toy plant, constants invented"""
    r = Run(tgt=20.0, pos=cnt(20.0))
    x, v = float(cnt(20.0)), 0.0
    r.target(40.0)
    for p in range(1500):
        if p % 4 == 0:
            r.m_target()
        o = r.servo()
        v += 0.02 * (o - 100) * 0.3 - 0.12 * v
        x = max(0.0, x + v)
        put(r.m.ram, 0x624A, 2, int(x))
    end = r.m.uw(0x8D5E) - int(x)
    assert abs(end) <= 12, end
    print(f'F  toy plant: target 20 -> 40, constant load: final target minus position {end:+d} counts, output {o} (sign closes the loop)')


# ------------------------------------------------------------------ settled points (third decode: bytes only, no model)
class SEmu(PEmu):
    """logs every RAM read and every on-chip access; on-chip reads give self.io (default 0)"""

    def __init__(self, rom=ROM, ram=None):
        super().__init__(rom, ram if ram is not None else bytearray(NBASE))
        self.io, self.plog, self.reads, self.log = {}, [], set(), False

    def read(self, a, n):
        a &= M32
        if a > E.RAM_HI:
            return self.io.get(a, 0) & ((1 << (8 * n)) - 1)
        if self.log and a >= RAM_LO and a < E.STACK_TOP - 0x400:
            self.reads.add(a)
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if a > E.RAM_HI:
            self.io[a] = v & ((1 << (8 * n)) - 1)
            self.plog.append((a & 0xFFFF, n, self.io[a]))
            return
        super().write(a, n, v)

    def _exec(self, w, pc, slot, R, n, m, d4, d8, op):
        if w & 0xF0FF == 0x400E:                      # ldc Rn,sr: the interrupt mask only, no effect on data here
            self.srw = R[n]
            return 'ldc'
        return super()._exec(w, pc, slot, R, n, m, d4, d8, op)

    def run(self, entry, **regs):
        self.steps = 0
        self.call(entry, regs={int(k[1:]): v for k, v in regs.items()})
        return self.R[0]

    def s(self, a): return s16(self.read_u16(u(a)))
    def rec(self, a): return E.s32(self.read_u32(u(a))) >> 16


class Bytes:
    """the servo and 0x0579B4 run from the ROM with the state carried; targets in counts"""

    def __init__(self, tgt, pos, fine=1, enable=1, cap=1, stop=10.384):
        self.e = e = SEmu()
        for a, v in ((0x20F4, stop), (0x2150, 22.0), (0x6598, 14.0)):
            e.ram_f32(u(a), v)
        e.ram_u16(u(0x2172), 0x01FE if cap else 0x00FF)
        e.ram_u8(u(0x624C), fine)
        e.run(0x056E78)
        self.pos = pos
        self.target(tgt)
        self.target(tgt)
        self.servo(0)
        self.en = enable

    def target(self, c):
        self.e.ram_f32(u(0x8CE0), c / 32.768)
        self.e.run(0x0579B4)
        assert self.e.read_u16(u(0x8D5E)) == c

    def servo(self, en=None):
        e = self.e
        e.ram_u8(u(0x8CA9), self.en if en is None else en)
        e.ram_u16(u(0x624A), self.pos)
        e.run(0x057018)
        return e.s(0x8D3A)


def filter_tail(p, fine, s1=None, n=60, keep=16):
    s1 = int(8 * p / 1.54175) if s1 is None else s1
    out = []
    for k in range(n):
        s0 = sat16(8 * p + tdiv(s1 * -2219, 4096))
        x = tdiv(s0 * 2883, 128) + tdiv(s1 * -2686, 128)
        y = tdiv(x + 4 if x >= 0 else x - 4, 8)
        y = sat16(y) if fine else sat16(y + 2 if y >= 0 else y - 2) & ~3
        s1 = s0
        if k >= n - keep:
            out.append(y - p)
    return out


def check_G():
    # G1 steady filter.  The formula above is the one section A checks; the bytes are run on a sample of positions
    e = SEmu()
    for fine, ps in ((1, [340, 720, 951, 952, 1000] + RNG.sample(range(330, 1017), 10)), (0, [904, 1000, 2000, 3400] + [4 * RNG.randrange(230, 850) for _ in range(6)])):
        for p in ps:
            e.ram_u16(u(0x8D18), int(8 * p / 1.54175))
            e.ram_u16(u(0x624A), p)
            e.ram_u8(u(0x624C), fine)
            got = []
            for _ in range(60):
                e.run(0x057194)
                got.append(e.s(0x8D16) - p)
            assert got[-16:] == filter_tail(p, fine), (p, fine, got[-16:])
    f = {p: filter_tail(p, 1) for p in range(330, 1017)}
    c = {p: filter_tail(p, 0) for p in range(904, 3401, 4)}
    rng = lambda d: (min(min(v) for v in d.values()), max(max(v) for v in d.values()))
    mean = lambda d: (min(sum(v) / len(v) for v in d.values()), max(sum(v) / len(v) for v in d.values()))
    dith = lambda d: (sum(len(set(v)) > 1 for v in d.values()), len(d))
    print(f'G1 fixed position, output - position (counts): fine 330..1016 single passes {rng(f)}, 16-pass mean '
          f'{mean(f)[0]:.2f}..{mean(f)[1]:.2f}, still alternating {dith(f)}; coarse 904..3400 single {rng(c)}, mean '
          f'{mean(c)[0]:.2f}..{mean(c)[1]:.2f}, alternating {dith(c)}; 951 -> {f[951][-4:]}')
    # positions at which the error against the command is 0 in some steady pass, measured from the unrounded target
    for fine, d, span in ((1, f, range(360, 980)), (0, c, range(940, 3360))):
        by = {}
        for p, v in d.items():
            for y in set(v):
                by.setdefault(p + y, []).append(p)
        off = [p - t for t in span for p in by.get(t if fine else (t + 2) & ~3, [])]
        print(f'G2 {"fine" if fine else "coarse"}: positions with zero error lie {min(off):+d}..{max(off):+d} counts '
              f'({min(off) / 32.768:+.2f}..{max(off) / 32.768:+.2f} unit) from the target')
        G2[fine] = (min(off), max(off))
    assert G2 == {1: (-5, 7), 0: (-5, 14)} and rng(f) == (-7, 5) and rng(c) == (-12, 4) and dith(f) == (277, 687) and dith(c) == (253, 625) and f[951][-4:] in ([4, -7] * 2, [-7, 4] * 2)
    # G3 ramp lead
    lead = {}
    for sl, p0 in ((1, 400), (2, 400), (4, 1000), (5, 400), (5, 2000), (-2, 900), (-5, 3000), (20, 600)):
        e.ram_u16(u(0x8D18), int(8 * p0 / 1.54175))
        e.ram_u8(u(0x624C), 1)
        t = []
        for i in range(100):
            e.ram_u16(u(0x624A), p0 + sl * i)
            e.run(0x057194)
            if i >= 40:
                t.append((e.s(0x8D16) - p0 - sl * i) / sl)
        lead[(sl, p0)] = sum(t) / len(t)
    print('G3 ramp lead in passes, (counts per pass, start): ' + ', '.join('%s: %.1f' % x for x in lead.items()))
    assert all(13.0 < v < 15.0 for v in lead.values()), lead
    # G4 kick after a sequence of target changes, 4 passes per update
    kicks = {}
    for seq in ((40, -40, -40, -40), (-40, 40, 40, 40), (40, 0, -40), (40, 40)):
        r = Bytes(1500, 1500)
        for i in range(60):
            r.servo()
        t, k = 1500, []
        for d in seq:
            t += d
            r.target(t)
            k.append((r.servo(), r.e.s(0x8D30))[1])
            for _ in range(3):
                r.servo()
        kicks[seq] = k
    print(f'G4 target changes (counts, 4 passes apart) -> kick: {kicks}')
    assert kicks == {(40, -40, -40, -40): [1951, -1952, -1952, -117], (-40, 40, 40, 40): [-1951, 1952, 117, 117],
                     (40, 0, -40): [1951, 0, -273], (40, 40): [1951, 117]}
    # G5 movement below the learned stop gives no change and no kick
    r = Bytes(300, 300)
    for i in range(60):
        r.servo()
    r.target(200)
    r.servo()
    a = (r.e.s(0x8D2C), r.e.s(0x8D30))
    r.target(360)
    r.servo()
    b = r.e.s(0x8D2C)
    assert a == (0, 0) and b == 360 - 340
    print(f'G5 stop 10.384 unit = 340 counts: target 300 -> 200 gives change, kick {a}; 200 -> 360 gives change {b}')
    # G6 0x057492 does nothing unless byte [2172] == 1
    res = []
    for cap in (1, 0):
        r = Bytes(600, 600, cap=cap)
        r.e.ram_u32(u(0x8D48), pack(-1000))
        r.e.ram_u16(u(0x8D3C), 900)
        r.e.ram_u16(u(0x8D5C), 11)
        r.e.ram_u8(u(0x8D52), 0)
        r.e.run(0x057492)
        res.append(r.e.rec(0x8D48))
    assert res == [0, -1000], res
    print(f'G6 0x057492, integrator -1000, command above the rest band, no crossing: [2172] = 1 -> {res[0]}, [2172] = 0 -> {res[1]}')
    # G7 at the limit the error input is cut, the kick is not
    r = Bytes(1000, 1000)
    r.target(2000)
    for i in range(260):
        r.servo()
    o, i0, inp = r.e.s(0x8D3A), r.e.rec(0x8D48), r.e.s(0x8D2A)
    r.target(2066)
    r.servo()
    i1 = r.e.rec(0x8D48)
    assert o == 2048 and inp == 0 and 2290 <= i1 - i0 <= 2294, (o, inp, i0, i1)
    r = Bytes(1000, 1000)
    r.target(1040)
    z = []
    for i in range(300):
        z.append((r.servo(), r.e.read_u16(u(0x8D40)), r.e.rec(0x8D48)))
    full = next(x for x in z if x[1] == 2048)
    lim = next(x for x in z if x[0] == 2048)
    assert full[0] < 2048 and lim[2] > full[2]
    print(f'G7 held at the limit: integrator {i0}, one +66 step -> {i1}; 40 counts of error: duty is full from output {full[0]} '
          f'(integrator {full[2]}), integration goes on to output 2048 (integrator {lim[2]})')
    # G8 enable with the plate away from the target
    r = Bytes(900, 600, enable=0)
    for i in range(40):
        r.servo()
    r.en = 1
    z = [(r.servo(), r.e.s(0x8D1C), r.e.read_u16(u(0x8D40))) for _ in range(3)]
    assert z[0][2] == 0 and z[1][2] > 1000, z
    print(f'G8 position 600, target 900, disabled 40 passes then enabled: (output, filtered error, |duty|) {z}')


G2 = {}


def check_H():
    # H1 logged Throttle %: getter, its cell, the sensor cell, the converter word
    assert struct.unpack_from('>I', ROM, 0x06423C + 4 * 0x15)[0] == 0x05D3E2

    def chain(noise, **kw):
        ram = bytearray(RNG.randbytes(NBASE)) if noise else bytearray(NBASE)
        e = SEmu(ROM, ram)
        for a, v in ((0x4024, kw['w']), (0x4028, 30000), (0x8DB8, 64000), (0x8DBA, 64000), (0x8DBC, 3000), (0x8DBE, 3000)):
            e.ram_u16(u(a), v)
        for a in (0x44C0, 0x44C1):
            e.ram_u8(u(a), 0)
        e.ram_f32(u(0x44B8), 0.0)
        e.ram_f32(u(0x20F4), 10.384)
        for a, v in kw.get('f', {}).items():
            e.ram_f32(u(a), v)
        for a, v in kw.get('b', {}).items():
            e.ram_u8(u(a), v)
        e.log = True
        e.run(0x00D658)
        e.run(0x01F478)
        r = e.run(0x05D3E2)
        return r, {a & 0xFFFF for a in e.reads}, e
    seen, want = set(), {}
    for w in (5000, 8800, 12000, 20000, 30000, 45000, 60000):
        b, rd, _ = chain(False, w=w)
        want[w] = b
        seen |= rd
        x = max(w * 25.0 * 7.62939453125e-5 - 10.384, 0)
        assert abs(b - min(255, x * 255 / 80)) <= 0.51, (w, b, x)
        for _ in range(12):
            assert chain(True, w=w)[0] == b                      # everything else in RAM random
    b0 = want[20000]
    for kw in (dict(f={0x8CE0: 90.0, 0x842C: 80.0}), dict(b={0x9739: 1}), dict(b={0x972C: 1, 0x972D: 1}), dict(b={0x8D54: 0})):
        assert chain(False, w=20000, **kw)[0] == b0
    allowed = {0x4024, 0x4028, 0x8DB8, 0x8DBA, 0x8DBC, 0x8DBE, 0x44BC, 0x44BE, 0x44C0, 0x44C1, 0x44B4, 0x20F4, 0x62D4}
    assert seen <= allowed, [hex(a) for a in seen - allowed]
    print(f'H1 logged Throttle byte from converter word [4024]: {want}; RAM read by the whole chain: '
          + ' '.join('%04X' % a for a in sorted(seen)) + '; no target cell, unchanged with all other RAM random')
    e = SEmu()                                                   # register F800 -> [4064] -> [4024], the running path
    e.io.update({0xFFFFF800 + 2 * i: 0x1111 * (i + 1) & 0xFFC0 for i in range(12)})
    e.ram_u8(u(0x40AB), 12)
    e.ram_u8(u(0x40AC), 12)
    e.run(0x00432A)
    e.run(0x004306)
    assert [e.read_u16(u(0x4024 + 2 * i)) for i in range(12)] == [0x1111 * (i + 1) & 0xFFC0 for i in range(12)]
    # hold for an out-of-range word
    _, _, e = chain(False, w=20000)
    e.ram_u16(u(0x4024), 65000)
    h = []
    for _ in range(4):
        e.run(0x00D658)
        e.run(0x01F478)
        h.append(e.run(0x05D3E2))
    assert h == [b0, b0, 255, 255] and ROM[0xC00E4] == 3
    print(f'H1 out-of-range word 65000 after 20000: byte {h} (held for 2 passes, then passed through)')
    # H2 0x0BD914 mode 0
    n = 0
    for _ in range(600):
        e = SEmu()
        v = {a: RNG.choice([-5.0, 0.0, 8.0, 12.5, 24.0, 60.0, 120.0]) for a in (0x842C, 0x8C88, 0x8C7C, 0x8CF8, 0x8CF0)}
        v.update({0x20F4: 10.0, 0x2138: 105.5, 0x2150: 22.0, 0x6624: RNG.choice([0.0, 299.0, 300.0, 800.0])})
        for a, x in v.items():
            e.ram_f32(u(a), x)
        fl = [RNG.choice([0, 0, 1, 2]) for _ in range(4)]
        for a, x in zip((0x8CA2, 0x8CA3, 0x8CA4, 0x8CA5), fl):
            e.ram_u8(u(a), x)
        e.stub(0x0717B2, r0=0)
        e.run(0x0BD914, r4=0)
        top = 105.5 if v[0x6624] < 300 else 25.0
        x, lim = ((v[0x8C88] + 10, top) if fl[0] == 1 else (v[0x8C7C], top) if fl[1] == 1 else (v[0x8CF8] + 10, top)
                  if fl[2] == 1 else (v[0x8CF0], 22.0) if fl[3] == 1 else (v[0x842C] + 10, 105.5))
        assert e.read_f32(u(0x8CE0)) == max(0.0, min(lim, x)), (fl, v)
        n += 1
    e = SEmu(ROM, bytearray(b'\x55' * NBASE))
    e.run(0x056A8C)
    assert e.read_f32(u(0x8CE0)) == 0.0 and e.read_u32(u(0x8CE4)) == M32
    print(f'H2 0x0BD914(0): {n} cases: priority [8CA2], [8CA3], [8CA4], [8CA5], else [842C] + [20F4]; overrides are limited to '
          'stop + 15 from 300 rpm up ([2138] below), the last one to [2150].  0x056A8C: [8CE0] = 0.0')
    # H3 0x056430
    for n in list(range(0, 470)) + [1000, 65535]:
        for x5, x6, c8, va, vb in ((0, 0, 1, 14, 14), (1, 0, 1, 14, 14), (0, 1, 1, 14, 14), (1, 1, 1, 14, 14), (1, 1, 0, 14, 14),
                                   (1, 1, 1, 5.9, 14), (1, 1, 1, 14, 5.9)):
            e = E3
            for a, x in ((0x8CA8, c8), (0xA5DF, x5), (0x6AD5, x6), (0x8CCD, 0), (0x8CCE, 0)):
                e.ram_u8(u(a), x)
            e.ram_u16(u(0x8C9C), n)
            e.ram_f32(u(0x63B0), va)
            e.ram_f32(u(0x6598), vb)
            e.run(0x056430)
            win = n < 38 or 50 <= n < 225 or (225 <= n < 425 and x5) or (425 <= n < 446 and x6)
            assert e.read_u8(u(0x8CA9)) == int(bool(win and c8 == 1 and va > 6 and vb > 6)), (n, x5, x6, c8, va, vb)
    print('H3 0x056430: counter 0..37 and 50..224 always allowed, 225..424 with [A5DF] == 1, 425..445 with [6AD5] == 1, '
          '38..49 and 446 up never; [8CA8] == 1 and both supplies above 6 needed')
    # H4 motor-off and start-up paths of the duty words
    e = SEmu()
    assert e.call(0x00FBA4, stop_at=(0x00FBB6,)) == 0x00FBB6
    assert e.plog == [(0xF592, 2, 0), (0xF590, 2, 0)] and w16(0x00FBB6) == 0xAFFE

    class Poll(SEmu):
        def read(self, a, n):
            v = super().read(a, n)
            return v | 1 if (a & M32) == 0xFFFFF5A2 else v       # the loop at 007E5E waits for bit 0
    e = Poll(ROM, bytearray(b'\x33' * NBASE))
    e.run(0x007DDA)
    assert e.io[0xFFFFF590] == e.io[0xFFFFF592] == 0 and e.read_u32(u(0x41D4)) == 0 and e.read_u8(u(0x41D8)) == 0
    e.plog.clear()
    e.run(0x007E98)
    assert e.io[0xFFFFF590] == e.io[0xFFFFF592] == 0 and e.read_u8(u(0x41D8)) == 1
    first = list(e.plog)
    e.plog.clear()
    e.run(0x007E98)
    assert not e.plog and (0xF592, 2, 4000) in first
    seq, pc = [], 0x00DF14                                       # the straight call list of task 10
    while pc < 0x00E15E:
        if 0x00E02A <= pc < 0x00E0D8:
            pc = 0x00E0D8
        op = w16(pc)
        assert op >> 8 not in (0x89, 0x8B, 0x8D, 0x8F), hex(pc)
        if op >> 12 == 0xD:
            lit = struct.unpack_from('>I', ROM, ((pc + 4) & ~3) + (op & 255) * 4)[0]
            reg = op >> 8 & 15
        if op & 0xF0FF == 0x400B:
            assert op >> 8 & 15 == reg
            seq.append(lit)
        elif op >> 12 == 0xB:
            seq.append(pc + 4 + ((op & 0xFFF ^ 0x800) - 0x800) * 2)
        pc += 2
    order = [seq.index(a) + 1 for a in (0x00E51C, 0x007DDA, 0x047C40)]
    assert order == sorted(order) and len(seq) == 64
    for g in (0x01, 0xA5, 0xFF):
        e = SEmu(ROM, bytearray(b'\x22' * NBASE))
        e.ram_u8(u(0x8EDC), g)
        e.run(0x04AFC4)
        assert not e.writes and not e.plog
    print(f'H4 0x00FBA4: both duty words 0, then loops.  Start-up: calls {order} of 64 in task 10 are the event-16 step that may set '
          '[8EDC], 0x007DDA (both words and shadows 0), 0x047C40; 0x007E98 reloads the shadows once.  [8EDC] != 0: 0x04AFC4 writes nothing')
    # H5 0x056DB8: bit 0x02 of the port word
    n = 0
    for cnt_ in (0, 38, 424, 425, 426, 427, 445, 446, 1000):
        for ca1 in (0, 1, 2):
            for en in (0, 1):
                for old in (0, 1):
                    for x in (0, 1):
                        e = SEmu()
                        e.ram_u16(u(0x8C9C), cnt_)
                        for a, v in ((0x8CA1, ca1), (0x8D54, en), (0x8D04, old), (0x65A1, x)):
                            e.ram_u8(u(a), v)
                        e.io[0xFFFFF754] = 0x8000
                        e.run(0x056DB8)
                        if ca1 == 1 or en == 0 or 425 <= cnt_ < 427:
                            off = 1
                        elif old == 1 or 427 <= cnt_ < 446:
                            off = 0
                        else:
                            off = int(x == 1)
                        assert e.read_u8(u(0x8D04)) == off and e.io[0xFFFFF754] == 0x8000 | (0 if off else 2), (cnt_, ca1, en, old, x)
                        n += 1
    print(f'H5 0x056DB8: {n} cases: bit 0x02 of 0xFFFFF754 = NOT [8D04]; always 0 while the servo is disabled')
    # H6 the other cells
    e = SEmu(ROM, bytearray(b'\x77' * NBASE))
    e.ram_u16(u(0x659C), 20000)
    e.run(0x01D6D0)
    w = sorted({a & 0xFFFF for a in e.writes})
    print('H6 0x01D6D0 writes ' + ' '.join('%04X' % a for a in w)
          + f'; [6238] {e.rec(0x6238) & 0xFFFF:04X}, [6246] = [624A] = [6242]: {e.read_u16(u(0x6246)):04X} {e.read_u16(u(0x624A)):04X}')
    assert e.read_u16(u(0x6246)) == e.read_u16(u(0x624A)) == 0x7777 and e.rec(0x6238) & 0xFFFF == 0x8000
    for w, k in ((0, 0.0), (40000, 40000 * 0.00030517578125), (65535, 65535 * 0.00030517578125)):
        e = SEmu()
        e.ram_u16(u(0x4034), w)
        e.run(0x02262C)
        e.run(0x02260C)
        assert abs(e.read_f32(u(0x6598)) - k) < 1e-5 and e.read_u16(u(0x659C)) == w
    print('H6 [6598] = converter word [4034] * 20 / 65536 (then lagged by 0x022636)')
    # H7 the tail 0x04B1C4: timer words against 0.8 * [F71A], duty words not read
    for d0, d1, bad in ((0, 0, 0), (60, -60, 0), (61, 0, 1), (0, -61, 1), (0, 200, 1)):
        e = SEmu()
        e.ram_u8(u(0x8CA0), 1)
        e.ram_u8(u(0x832D), 0)
        base = int(1500 * E.b2f(0x3F4CCCCC))
        e.io.update({0xFFFFF71A: 1500, 0xFFFFF580: 2000 + base + d0, 0xFFFFF582: 2000 + base + d1})
        e.run(0x04B1C4)
        assert e.read_u8(u(0x832D)) == bad and not e.plog, (d0, d1)
    print('H7 0x04B1C4: words F580 / F582 - 2000 against 0.8 * [F71A], limit 60 counts; a miss sets [832D] and counts in [33A8]')
    # H8 tick chain: event posts of 0x010D10, and what event 0 and 3 activate
    e = SEmu()
    p = []
    e.stub(0x00FDB4, fn=lambda em: p.append(em.R[4]))
    ticks = []
    for _ in range(64):
        k = len(p)
        e.run(0x010D10)
        ticks.append(p[k:])
    assert all(t[0] == 0 for t in ticks) and [i for i, t in enumerate(ticks, 1) if 3 in t] == list(range(5, 65, 8))
    act = {}
    for ev, h in ((0, 0x00FE5C), (3, 0x00FF1E)):
        assert struct.unpack_from('>I', ROM, 0x011BD4 + 4 * ev)[0] == h
        e = SEmu()
        got = []
        e.stub(0x002EDC, r0=0, fn=lambda em: got.append(em.R[4] & 0xFF))
        e.run(h)
        act[ev] = got
    assert act == {0: [7], 3: [9]}, act
    e = SEmu()
    hit = []
    e.stub(0x04AFC4, fn=lambda em: hit.append(1))
    e.run(0x00FDB4, r4=27, r5=0)
    assert hit == [1]

    class Body(SEmu):
        """one task body: every call out of [lo, hi) is noted and returns at once"""
        def step(self):
            if self.lo <= self.pc < self.hi:
                return super().step()
            self.out.append(self.pc)
            self.pc = self.pr
    lists = {}
    for lo, hi in ((0x00E2FC, 0x00E3B2), (0x00E448, 0x00E486), (0x04907C, 0x049A7A)):
        for g in (0, 1):
            e = Body()
            e.lo, e.hi, e.out = lo, hi, []
            e.ram_u8(u(0x8EDC), g)
            e.run(lo)
            lists[lo, g] = e.out
    assert 0x007F44 in lists[0x00E2FC, 0] and 0x04907C in lists[0x00E448, 0]
    o = lists[0x04907C, 0]
    chain8 = (0x01D31C, 0x04F1E8, 0x05604E, 0x056430, 0x056AA4, 0x056DB8, 0x0579A0, 0x0579B4)
    at = [o.index(a) for a in chain8]
    assert at == sorted(at) and lists[0x00E448, 0].index(0x00D658) < lists[0x00E448, 0].index(0x04907C)
    assert 0x0579B4 not in lists[0x04907C, 1]
    print('H8 0x010D10: event 0 on every tick -> task 7 -> 0x007F44; event 27 -> 0x04AFC4; event 3 on ticks 5, 13, 21 .. -> task 9: '
          '0x00D658, then 0x04907C in the order ' + ' '.join('%06X' % a for a in chain8))

    # H9 the position chain 0x01D2FC as a whole
    e, n, seen = SEmu(), 0, {}
    cu = lambda a: struct.unpack_from('>H', ROM, a)[0]
    for _ in range(700):
        w0 = RNG.choice([RNG.randrange(65536), RNG.randrange(12000, 18000), RNG.randrange(5000, 17000)])
        w1 = min(65535, w0 * 4 + RNG.randrange(-600, 600)) if RNG.random() < 0.8 and w0 > 150 else RNG.randrange(65536)
        w2, t9 = RNG.randrange(65536), RNG.randrange(20000, 30000)
        off, ok = RNG.choice([0x8000, 0x8000 + 27, 0x8000 - 27, RNG.randrange(0x7F00, 0x8100)]), RNG.random() < 0.9
        b = {a: RNG.choice([0, 0, 1]) for a in (0x9734, 0x9738, 0x9739, 0x624E, 0x624D, 0x624F, 0x62AB)}
        for a, v in ((0x4024, w0), (0x4026, w1), (0x4028, w2), (0x659C, t9)):
            e.ram_u16(u(a), v)
        e.ram_u32(u(0x6238), pack(off) ^ (not ok))
        for a, v in b.items():
            e.ram_u8(u(a), v)
        e.run(0x01D2FC)
        co, fi = (w0 & 0xFFC0) >> 4, (w1 & 0xFFC0) >> 6
        se = max(0, tdiv((((w2 & 0xFFC0) >> 4) - 819) * 5120, 4096))
        hi = 1 if co >= cu(0xC3080) else 0 if co < cu(0xC307E) else b[0x624E]
        lo = 0 if co <= cu(0xC3082) else 1 if co > cu(0xC3084) else b[0x624D]
        if b[0x9734] == 1 or not ok:
            o = 0x8000
        elif hi == 1 and lo == 0 and b[0x62AB] == 1:
            o = min(max(lag(fi - co + 0x8000, off, cu(0xC3088)), 0x8000 - 27), 0x8000 + 27)
            seen['learn'] = seen.get('learn', 0) + 1
        else:
            o = off
        th = tbl_i(ROM, 0xAAF3C, t9)
        r = 1 if co >= th else 0 if co < th - 98 else b[0x624F]
        fine = int(r != 1 and b[0x9738] != 1)
        m = max(0, min(65535, fi - o + 0x8000)) if fine else min(co + 2, 65535) & ~3
        want = {0x6242: co, 0x6244: fi, 0x6248: se, 0x6238: o, 0x6246: m, 0x624A: se if b[0x9739] == 1 else m}
        assert {a: e.read_u16(u(a)) for a in want} == want and e.read_u8(u(0x624C)) == fine, (w0, w1, b)
        assert abs(e.read_f32(u(0x6228)) - m / 32.768) < 1e-3 and abs(e.read_f32(u(0x622C)) - se / 32.768) < 1e-3
        seen[fine] = seen.get(fine, 0) + 1
        n += 1
    assert min(seen.get(k, 0) for k in (0, 1, 'learn')) > 20, seen
    print(f'H9 0x01D2FC: {n} cases, coarse / fine / second sensor / learned offset; cases by arm {seen}; byte [9738] == 1 forces coarse mode')


E3 = SEmu()


def w16(a): return struct.unpack_from('>H', ROM, a)[0]


def main():
    for f in (check_I, check_T, check_A, check_B, check_C, check_D, check_E, check_F, check_G, check_H):
        f()
    print(f'ALL PASS  ({time.time() - T0:.0f} s)')


if __name__ == '__main__':
    main()
