#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/misfire_signal_writer_trace.txt -- the misfire monitor's signal writer
0x0764EE and the five readers of its 400-pass count word [9FA8] (0x073A74, 0x074568, 0x08054A, 0x080E92, 0x081240),
with the writers that bound that count (0x079108, 0x0792A2, 0x079D00).

    python3 scripts/trace/emu_misfire_signal_writer.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

The ROM code runs in scripts/sh2e_emu.py.  Floats are compared within 1 ulp against a model that rounds every step
toward zero, as the chip does; bytes, words and branch choices exactly.  Inputs nobody here decodes (the DTC-list
helpers 0x0582D2 / 0x0584BE / 0x0584C8 / 0x0584D2 / 0x0582AC / 0x022F92 / 0x022CEA) are stubbed with random 0/1
results per trial; table lookups run as ROM code.

  I   identity: the functions are byte-identical in the three bins; the constants the trace quotes, per bin
  A   each reader of [9FA8]: every RAM write is the same for any count 0..65534 as for 0; at 65535 the output is 0;
      random states, the output is 1 in some of them (so the test is not vacuous); three bins
  B   the bound: 0x079108 / 0x0792A2 change [9FA8] by 0 or +1 only; 0x079D00 zeroes it whenever [9FA4] == 400 and
      leaves it alone otherwise; 0x077A24 keeps [9FA4] in 0..400
  C   0x0764EE: C1 the tail (the shift registers, [996C] and the history [998C] [9990] [9994]) against the model;
      C2 the learned-correction choice (cells of the kept table [25CC]) against the model; C3 the load >= 5.0 exit
  N   negative control: in a ROM copy with the 65535 limit 0x0C486C set to 300, A must fail for 0x073A74
"""
import hashlib
import math
import os
import random
import struct
import sys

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
RNG = random.Random(20261224)
FAILS = []
CALLS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def rz(x):
    """x rounded to f32 toward zero, as the SH7058 FPU does (item 106)."""
    f = f32(x)
    if abs(f) > abs(x):
        b = struct.unpack('>I', struct.pack('>f', f))[0] - 1
        f = struct.unpack('>f', struct.pack('>I', b))[0]
    return f


def close(a, b, ulps=1):
    if a == b:
        return True
    if math.isnan(a) or math.isnan(b):
        return False
    return abs(a - b) <= ulps * max(abs(a), abs(b), 1e-30) * 2 ** -23 + 1e-38


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def kw(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def kl(rom, a):
    return struct.unpack('>I', rom[a:a + 4])[0]


class Emu(E.Emu):
    """Records every RAM read (address, size, float?) so a random state can be built for exactly what is read."""

    def __init__(self, rom):
        super().__init__(rom)
        self.reads = []
        self.cur_w = 0

    def execute(self, w, pc, slot):
        self.cur_w = w
        return super().execute(w, pc, slot)

    def read(self, a, n):
        a &= 0xFFFFFFFF
        if a >= 0xFFFF0000:
            self.reads.append((a, n, (self.cur_w >> 12) == 0xF))
        return super().read(a, n)


def stub_rand(e, addrs, vals):
    for a in addrs:
        e.stub(a, r0=vals[a])


# ------------------------------------------------------------------------------------------------ I identity
FUNCS = [(0x073A74, 0x073BEE), (0x074568, 0x0745FE), (0x08054A, 0x0806AC), (0x0806BC, 0x08070E),
         (0x080E92, 0x080FC8), (0x081240, 0x08138A), (0x0764EE, 0x0772BE), (0x079108, 0x0792A2),
         (0x0792A2, 0x079558), (0x079D00, 0x079E88), (0x077A24, 0x077A54), (0x0758DE, 0x075A48),
         (0x00BC8C, 0x00BE1C)]
same = all(ROMS[k][a:b] == ROM[a:b] for k in ROMS for a, b in FUNCS)
report('I1', same, f'{len(FUNCS)} function bodies byte-identical in stock / 20.19c / 20.19e')

K = {
    'count limit 0x0C486C (073A74, 074568)': (lambda r: kw(r, 0x0C486C), 65535),
    'count limit 0x0C4944 (08054A, and slot 52 of 0x097F64 for 080E92 / 081240)': (lambda r: kw(r, 0x0C4944), 65535),
    'slot 52 of table 0x097F64': (lambda r: kl(r, 0x097F64 + 52), 0x0C4944),
    'load-exit curve 0x0AB97C: 13 cells, all 5.0': (
        lambda r: tuple(kf(r, kl(r, 0x0AB97C + 8) + 4 * i) for i in range(13)), (5.0,) * 13),
    'rpm threshold 0x0C4F84': (lambda r: kf(r, 0x0C4F84), 8000.0),
    'cell byte 0x0C4752': (lambda r: r[0x0C4752], 12),
    'rpm axis 0x0C6F1C (13)': (lambda r: tuple(kf(r, 0x0C6F1C + 4 * i) for i in range(13)),
                               (700.0, 1000.0, 1500.0, 2000.0, 2500.0, 3000.0, 3500.0, 4000.0, 4500.0, 5000.0,
                                5500.0, 6000.0, 6500.0)),
    'mid-point axis 0x0C5960 (entries 0..12; the code reads 1..12)': (
        lambda r: tuple(kf(r, 0x0C5960 + 4 * i) for i in range(13)),
        (0.0, 850.0, 1250.0, 1750.0, 2250.0, 2750.0, 3250.0, 3750.0, 4250.0, 4750.0, 5250.0, 5750.0, 6250.0)),
    'pass-count words 0x0C4898 / 9A / 9C / 9E': (lambda r: tuple(kw(r, 0x0C4898 + 2 * i) for i in range(4)),
                                                 (50, 50, 50, 50)),
}
okk = True
for name, (fn, want) in K.items():
    for k in ROMS:
        if fn(ROMS[k]) != want:
            okk = False
            print(f'      {k}: {name} = {fn(ROMS[k])}, trace says {want}')
report('I2', okk, f'{len(K)} constants of the trace equal the bytes in all three bins')


def rec(r, n):
    q = r[0x09A834 + 20 * n:0x09A834 + 20 * n + 20]
    return f'P{q[4]:02X}{q[5]:02X}', r[0x09A770 + n]


RECS = {29: 'P0420', 70: 'P2096', 77: 'P2097', 44: 'P0138', 41: 'P0137', 114: 'P0140'}
line = []
for n in RECS:
    code, _ = rec(ROM, n)
    line.append(f'{n}={code} en ' + '/'.join(str(rec(ROMS[k], n)[1]) for k in ('stock', '20.19c', '20.19e')))
report('I3', all(rec(ROMS[k], n) == (c, 1 if k == 'stock' else 0) for k in ROMS for n, c in RECS.items()),
       'DTC records (code, enable byte stock/20.19c/20.19e): ' + '; '.join(line))

# ------------------------------------------------------------------------------------------------ A readers
HELPERS = (0x0582D2, 0x0584BE, 0x0584C8, 0x0584D2, 0x0582AC, 0x022F92, 0x022CEA)
FLOATS = {0xFFFF6350: (0.0, 110.0), 0xFFFF65FC: (0.0, 130.0), 0xFFFF6624: (500.0, 7000.0),
          0xFFFF63F8: (0.1, 2.5), 0xFFFF63D0: (0.0, 20000.0), 0xFFFFA484: (0.0, 1000.0)}
READERS = [
    # name, entry, regs, output byte, output mask
    ('0x073A74', 0x073A74, {4: 0x097D3C, 5: 70, 6: 77}, 0xFFFF984C, 0xFF),
    ('0x074568', 0x074568, {}, 0xFFFF984C, 0xFF),
    ('0x08054A', 0x08054A, {}, 0xFFFFA3AE, 0x80),
    ('0x080E92', 0x080E92, {}, 0xFFFFA3FA, 0xFF),
    ('0x081240', 0x081240, {}, 0xFFFFA3FB, 0xFF),
]


READ_SETS = {}


def read_set(rom, entry, regs):
    """Every RAM cell the function reads, from dry runs (RAM zero, then all ones) with the helpers at 0 and 1."""
    key = (id(rom), entry)
    if key not in READ_SETS:
        cells = {}
        for fill, h in ((0, 1), (1, 1), (0, 0), (1, 0)):
            e = Emu(rom)
            if fill:
                for a in range(0xFFFF2000, 0xFFFFBB00, 4):
                    e.ram_u32(a, 0x01010101)
            for a in HELPERS:
                e.stub(a, r0=h)
            try:
                e.call(entry, dict(regs))
            except E.EmuError:               # all-ones RAM can reach code the emulator does not run (SR writes)
                if not fill:
                    raise
            for a, n, isf in e.reads:
                if 0xFFFFBB00 <= a:          # the stack
                    continue
                cells.setdefault(a, (n, isf))
        READ_SETS[key] = cells
    return READ_SETS[key]


def reader_state(rom, entry, regs):
    """A random value of the right kind for every RAM cell the function reads."""
    st = {}
    for a, (n, isf) in read_set(rom, entry, regs).items():
        if isf and n == 4:
            lo, hi = FLOATS.get(a, (-50.0, 150.0))
            if a not in FLOATS and RNG.random() < 0.5:   # counts, sums and ratios of other units
                lo, hi = RNG.choice(((0.0, 20000.0), (-2.0, 3.0), (0.0, 1000.0)))
            st[a] = (4, E.f2b(RNG.uniform(lo, hi)))
        elif n == 2:
            st[a] = (2, RNG.choice((0, 1, RNG.randint(0, 400), RNG.randint(0, 6000), 65535)))
        elif n == 1:
            st[a] = (1, RNG.choice((0, 0, 1, 1, 0xFF, RNG.randint(0, 255))))
        else:
            st[a] = (n, RNG.getrandbits(8 * n))
    return st


def reader_run(rom, entry, regs, st, helpers, count):
    e = Emu(rom)
    for a, (n, v) in st.items():
        e.write(a, n, v)
    e.writes.clear()
    e.ram_u16(0xFFFF9FA8, count)
    stub_rand(e, HELPERS, helpers)
    e.call(entry, dict(regs))
    CALLS[0] += 1
    cells = READ_SETS.get((id(rom), entry))
    if cells is not None:                     # cells read only on paths the dry runs did not take
        for a, n, isf in e.reads:
            if a < 0xFFFFBB00 and a != 0xFFFF9FA8:
                cells.setdefault(a, (n, isf))
    return e


def check_reader(sec, rom, name, entry, regs, out, mask, trials):
    """trials random states, plus up to 40 states with the output set found by random search."""
    bad = hits = 0
    found = []
    for _ in range(40000):
        st = reader_state(rom, entry, regs)
        st.pop(0xFFFF9FA8, None)
        helpers = {a: RNG.choice((0, 1, 1, 1)) for a in HELPERS}
        if reader_run(rom, entry, regs, st, helpers, 0).read_u8(out) & mask:
            found.append((st, helpers))
            if len(found) >= 40:
                break
    cases = found + [None] * trials
    for case in cases:
        if case is None:
            st = reader_state(rom, entry, regs)
            st.pop(0xFFFF9FA8, None)
            helpers = {a: RNG.choice((0, 1, 1, 1)) for a in HELPERS}
        else:
            st, helpers = case
        base = reader_run(rom, entry, regs, st, helpers, 0)
        bw = dict(base.writes)
        for v in (1, RNG.randint(2, 400), RNG.randint(401, 65534), 65534):
            e = reader_run(rom, entry, regs, st, helpers, v)
            if e.writes != bw:
                bad += 1
        e = reader_run(rom, entry, regs, st, helpers, 65535)
        if e.read_u8(out) & mask:
            bad += 1
        if base.read_u8(out) & mask:
            hits += 1
    return bad, hits


for k in ROMS:
    for name, entry, regs, out, mask in READERS:
        n = 600 if k == '20.19c' else 150
        bad, hits = check_reader('A', ROMS[k], name, entry, regs, out, mask, n)
        report('A' + str(1 + [r[0] for r in READERS].index(name)), bad == 0 and hits > 0,
               f'{k} {name}: all RAM writes equal for counts 1..65534 as for 0, output 0 at 65535, in '
               f'{n + min(hits, 40)} states (output set in {hits} of them)')

# ------------------------------------------------------------------------------------------------ B the bound
for k in ROMS:
    rom = ROMS[k]
    bad = 0
    n = 0
    for entry in (0x079108, 0x0792A2):
        for _ in range(400):
            st = reader_state(rom, entry, {})
            c0 = RNG.choice((0, 1, 399, 400, 800, 65534, 65535, RNG.randint(0, 65535)))
            e = Emu(rom)
            for a, (sz, v) in st.items():
                e.write(a, sz, v)
            e.ram_u16(0xFFFF9FA8, c0)                 # after the random cells, which may overlap it
            e.ram_u8(0xFFFF9FC6, RNG.randint(0, 4))
            stub_rand(e, HELPERS, {a: RNG.randint(0, 1) for a in HELPERS})
            e.stub(0x0583D2)
            e.stub(0x076032)
            e.call(entry, {})
            CALLS[0] += 1
            n += 1
            if e.read_u16(0xFFFF9FA8) - c0 not in (0, 1) and not (c0 == 65535 and e.read_u16(0xFFFF9FA8) == 65535):
                bad += 1
    report('B1', bad == 0, f'{k} 0x079108 / 0x0792A2: [9FA8] changes by 0 or +1 (saturating) in {n} random calls')

    bad = zeroed = 0
    for _ in range(600):
        st = reader_state(rom, 0x079D00, {})
        at400 = RNG.random() < 0.6
        c0 = RNG.randint(0, 65535)
        e = Emu(rom)
        for a, (sz, v) in st.items():
            e.write(a, sz, v)
        e.ram_u16(0xFFFF9FA4, 400 if at400 else RNG.choice((0, 1, 399, 401, RNG.randint(0, 2000))))
        e.ram_u16(0xFFFF9FA8, c0)
        stub_rand(e, HELPERS, {a: RNG.randint(0, 1) for a in HELPERS})
        for a in (0x058530, 0x09ED90, 0x09EE48):
            e.stub(a, r0=RNG.randint(0, 1))
        e.call(0x079D00, {})
        CALLS[0] += 1
        got = e.read_u16(0xFFFF9FA8)
        if at400:
            zeroed += got == 0
            bad += got != 0
        else:
            bad += got != c0
    report('B2', bad == 0, f'{k} 0x079D00: [9FA8] = 0 after every call with [9FA4] == 400 ({zeroed}), untouched '
                           f'otherwise (600 random states)')

    bad = 0
    for c in list(range(0, 402)) + [500, 65535]:
        for bit in (0, 1):
            e = Emu(rom)
            e.ram_u16(0xFFFF9FA4, c)
            a176 = kl(rom, 0x077C2C)
            e.ram_u8(a176, bit)
            e.call(0x077A24, {})
            CALLS[0] += 1
            want = (0 if c >= 400 else c) + bit
            bad += e.read_u16(0xFFFF9FA4) != want
    report('B3', bad == 0 and kl(rom, 0x077C2C) == 0xFFFFA176,
           f'{k} 0x077A24: [9FA4] -> 0 when >= 400, then +1 while bit 0 of [A176] is set (808 cases)')

# ------------------------------------------------------------------------------------------------ C 0x0764EE
CH = {1: 0x097D84, 2: 0x097DC0}


def t_ptrs(rom, ch):
    b = CH[ch]
    return [kl(rom, b + 4 * i) for i in range(15)]


def run_764(rom, ch, N, load, cyl, cell, xs, hist, a20, fa0, a65b1, s20, s24, table):
    e = Emu(rom)
    for a in range(0xFFFF98F0, 0xFFFF99C0, 4):
        e.ram_u32(a, 0)
    for a, v in hist.items():
        e.ram_f32(a, v)
    e.ram_f32(0xFFFFA198, N)
    e.ram_f32(0xFFFF63F8, load)
    e.ram_u8(0xFFFF9FC6, cyl)
    e.ram_u8(0xFFFFA01B, cell)
    base = 0xFFFFA1C0 if ch == 1 else 0xFFFFA1D8
    for i, x in enumerate(xs):
        e.ram_f32(base + 4 * i, x)
    e.ram_f32(0xFFFF9944, s20)
    e.ram_f32(0xFFFF9948, s24)
    e.ram_u8(kl(rom, CH[ch] + 56), a20)
    e.ram_u16(0xFFFF9FA0, fa0)
    e.stub(0x022CEA, r0=a65b1)
    for i, w in enumerate(table):
        e.ram_u16(0xFFFF25CC + 2 * i, w)
    e.call(0x0764EE, {4: CH[ch], 5: ch})
    CALLS[0] += 1
    return e


def dec(w):
    """0x0BE598 with scale 0x3C7A0000 (= 125 / 8192 exactly) and offset -500: one fused multiply-add."""
    return rz(w * 0.0152587890625 - 500.0)


def lerp(x0, x1, y0, y1, x):
    return y0 + (y1 - y0) * (x - x0) / (x1 - x0)


def model_corr(rom, ch, N, cyl, cell, table, load):
    """The per-cylinder correction 0x0764EE stores for cylinder index cyl, before the tail (None: no store)."""
    ax = [kf(rom, 0x0C6F1C + 4 * i) for i in range(13)]
    if not (kf(rom, kl(rom, 0x0AB97C + 8)) > load):
        return 0.0
    base = cyl * 156                         # 312 bytes per cylinder index, 4 bytes per cell

    def w(c):
        i = base + 2 * c
        return dec(table[i] if 0 <= i < len(table) else 0)
    c4752 = rom[0x0C4752]
    if ch == 1 and not (kf(rom, 0x0C4F84) > N):
        return 'A'
    if ch == 2 and kf(rom, 0x0C4F84) > N:
        top = [c4752 + 13 * g for g in range(6)]
        for t in top[:-1]:
            if not (cell > t):
                return w(t)
        return w(top[-1])
    # ch 1 below 8000 (and ch 2 at or above 8000)
    if not (ax[0] <= N < ax[12]):
        return w(cell)
    if ax[c4752 - 1] <= N < ax[c4752] if c4752 else False:
        return w(cell)
    mids = [kf(rom, 0x0C5960 + 4 * i) for i in range(14)]
    for j in range(12):
        if ax[j] <= N < mids[j + 1]:
            return ('lerp', ax[j], ax[j + 1], w(cell), w(cell + 1))
        if mids[j + 1] <= N < ax[j + 1]:
            return ('lerp', ax[j], ax[j + 1], w(cell - 1), w(cell))
    return w(cell)


for k in ('20.19c', 'stock', '20.19e'):
    rom = ROMS[k]
    bad = n = 0
    worst = 0
    for _ in range(1500 if k == '20.19c' else 300):
        ch = RNG.choice((1, 2))
        T = t_ptrs(rom, ch)
        xs = [RNG.uniform(500, 7000) for _ in range(6)]
        if RNG.random() < 0.5:
            b0 = RNG.uniform(600, 6500)
            xs = [b0 + RNG.uniform(-80, 80) for _ in range(6)]
        hist = {T[i]: f32(RNG.uniform(-100, 100)) for i in range(2, 14)}
        for i in range(4):
            hist[T[1] + 4 * i] = 0.0
        hist[0xFFFF998C] = f32(RNG.uniform(-100, 0))
        hist[0xFFFF9990] = f32(RNG.uniform(-100, 0))
        hist[0xFFFF9994] = f32(RNG.uniform(-100, 0))
        N = RNG.uniform(500, 7000)
        cyl = RNG.randint(0, 3)
        cell = 13 * RNG.randint(0, 5) + RNG.randint(1, 11)
        a20 = RNG.choice((0, 1))
        fa0 = RNG.choice((0, 49, 50, 51, RNG.randint(0, 2000)))
        a65 = RNG.choice((0, 1))
        s20 = RNG.uniform(0, 40)
        s24 = RNG.uniform(0, 40)
        table = [RNG.randint(30000, 35000) for _ in range(4 * 156)]
        e = run_764(rom, ch, N, 1.0, cyl, cell, xs, hist, a20, fa0, a65, s20, s24, table)
        n += 1
        g = lambda a: e.read_f32(a)
        T0 = g(T[0])
        T1c = g(T[1] + 4 * cyl)
        x = [f32(v) for v in xs]
        fr15 = rz(x[1] - x[0])
        d = rz(fr15 - rz(rz(x[5] - x[1]) / 4.0))
        if a20 == 1:
            want3, want2 = d, d
        else:
            want3, want2 = d, hist[T[3]]
        want5 = rz(rz(want2 - T0) - rz(want3 - T1c))
        ws = {T[2]: want2, T[3]: want3, T[4]: hist[T[5]], T[5]: want5, T[6]: hist[T[7]], T[7]: hist[T[9]],
              T[10]: hist[T[11]], T[11]: hist[T[13]]}
        lim1, k1, lim2, k2 = ((50, kf(rom, 0x0C4F94), 50, kf(rom, 0x0C4F9C)) if a65 == 1 else
                              (50, kf(rom, 0x0C4F90), 50, kf(rom, 0x0C4F98)))
        t8 = rz(rz(x[2] + fr15) - x[3]) if (fa0 > lim1 or k1 > f32(s20)) else fr15
        t12 = rz(rz(x[4] + fr15) - x[5]) if (fa0 > lim2 or k2 > f32(s24)) else fr15
        ws[T[8]] = t8
        ws[T[9]] = max(t8, 0.0)
        ws[T[12]] = t12
        ws[T[13]] = max(t12, 0.0)
        if ch == 1:
            ws[0xFFFF998C] = min(t12, 0.0)
            ws[0xFFFF9990] = hist[0xFFFF998C]
            ws[0xFFFF9994] = hist[0xFFFF9990]
        else:
            for a in (0xFFFF998C, 0xFFFF9990, 0xFFFF9994):
                ws[a] = hist[a]
        okc = all(close(g(a), v) for a, v in ws.items()) and e.read_u8(kl(rom, CH[ch] + 56)) == 0
        if not okc:
            bad += 1
            if bad <= 3:
                for a, v in ws.items():
                    if not close(g(a), v):
                        print(f'      {k} ch{ch} {a:#x}: rom {g(a)} model {v}')
    report('C1', bad == 0, f'{k} 0x0764EE tail: 12 shift-register / signal cells, [998C] = min([996C], 0) and the '
                           f'history shift, against the model in {n} random calls')

    bad = n = 0
    for _ in range(1500 if k == '20.19c' else 300):
        ch = RNG.choice((1, 1, 2))
        T = t_ptrs(rom, ch)
        N = RNG.choice((RNG.uniform(300, 7400), RNG.choice((700.0, 850.0, 1000.0, 6000.0, 6250.0, 6500.0))))
        cyl = RNG.randint(0, 3)
        ax = [kf(rom, 0x0C6F1C + 4 * i) for i in range(13)]
        j = min(range(13), key=lambda i: abs(ax[i] - N))
        g0 = RNG.randint(0, 5)
        cell = 13 * g0 + (j if ch == 1 else RNG.randint(0, 12))
        if ch == 1 and (cell % 13 == 0 or cell % 13 == 12) and ax[0] <= N < ax[12]:
            pass
        table = [RNG.randint(25000, 40000) for _ in range(4 * 156)]
        a20 = RNG.choice((0, 1))
        xs = [1000.0] * 6
        e = run_764(rom, ch, N, 1.0, cyl, cell, xs, {}, a20, 0, 1, 0.0, 0.0, table)
        n += 1
        want = model_corr(rom, ch, f32(N), cyl, cell, table, 1.0)
        got = e.read_f32(T[1] + 4 * cyl)
        if isinstance(want, tuple):
            _, xa, xb, ya, yb = want
            okc = abs(got - lerp(xa, xb, ya, yb, f32(N))) <= 2e-3 and min(ya, yb) - 1e-3 <= got <= max(ya, yb) + 1e-3
        else:
            okc = close(got, want, 2)
        prev = (cyl - 1) % 4
        want0 = got if a20 == 1 else e.read_f32(T[1] + 4 * prev)
        okc = okc and close(e.read_f32(T[0]), want0)
        if not okc:
            bad += 1
            if bad <= 3:
                print(f'      {k} ch{ch} N {N:.1f} cell {cell} cyl {cyl}: rom {got} model {want}')
    report('C2', bad == 0, f'{k} 0x0764EE correction: cell choice and interpolation of the kept table [25CC] over '
                           f'0x0C6F1C, and the current-correction copy, against the model in {n} random calls')

    bad = 0
    for _ in range(200):
        ch = RNG.choice((1, 2))
        T = t_ptrs(rom, ch)
        load = RNG.choice((5.0, RNG.uniform(5.0, 9.0)))
        table = [RNG.randint(25000, 40000) for _ in range(4 * 156)]
        cyl = RNG.randint(0, 3)
        e = run_764(rom, ch, RNG.uniform(600, 7000), load, cyl, RNG.randint(0, 77), [1000.0] * 6, {}, 0, 0, 1,
                    0.0, 0.0, table)
        bad += not (e.read_f32(T[0]) == 0.0 and e.read_f32(T[1] + 4 * cyl) == 0.0
                    and e.read_u8(kl(rom, CH[ch] + 56)) == 1)
        e = run_764(rom, ch, RNG.uniform(600, 7000), RNG.uniform(0.1, 4.99), cyl, 13 * RNG.randint(0, 5) + 5,
                    [1000.0] * 6, {}, 0, 0, 1, 0.0, 0.0, table)
        bad += e.read_u8(kl(rom, CH[ch] + 56)) != 0
    report('C3', bad == 0, f'{k} 0x0764EE: load >= 5.0 zeroes both corrections and sets the flag byte; below 5.0 '
                           f'the flag byte is 0 (400 calls)')

# ------------------------------------------------------------------------------------------------ N negative control
mut = bytearray(ROM)
mut[0x0C486C:0x0C486E] = (300).to_bytes(2, 'big')
mut = bytes(mut)
name, entry, regs, out, mask = READERS[0]
bad, hits = check_reader('N', mut, name, entry, regs, out, mask, 50)
report('N1', bad > 0, f'the same test on a ROM copy with 0x0C486C = 300 fails as it should: {bad} (state, count) '
                      f'cases in {50 + min(hits, 40)} states write differently for a count below 65535')

print(f'\n{CALLS[0]} emulated calls; {len(FAILS)} failing section(s): {" ".join(FAILS) if FAILS else "none"}')
sys.exit(1 if FAILS else 0)
