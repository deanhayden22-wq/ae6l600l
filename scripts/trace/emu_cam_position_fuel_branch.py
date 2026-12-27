#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cam_position_fuel_branch_trace.txt -- what [7278] and the blended table
value of 0x02F2D8 feed, and whether a cam-map or cruise-weight change moves anything through them.

    python3 scripts/trace/emu_cam_position_fuel_branch.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   identity of the code, pools, constants and tables in the three bins
  A   0x02F2D8 against its model: the four gate bytes [72C9]..[72CC], [72CD] = [72CE] = 0, and
      [7278] = [727C] if byte [72A3] == 90; else max([90A8] x T(0x0AD508) + (1 - [90A8]) x T(0x0AD4EC), 0x0AC324(ECT))
      if [72C9] or [72CA] is 1, or [72CB] and [72CC] both are; else 0.0
  S   shipped: [7278] = 180.0 in every state with [72A3] != 90, whatever the cruise weight [90A8], rpm and load
  B   0x02F22A against its model: [72B0] = 0x0AD4D0(MAP, rpm); [7280] = [72B0] + [72AC] + [7278]; [7284] = [7280] - 170;
      [72B4 + 4i] = (24 - byte [72D6 + i]) x 30
  E   0x02F2C2 (and 0x02F85E's store): [72AC] = 0x0AC2BC(ECT) = 0.0
  P   positive control: on a copy with 0x0AD508 = 200 and 0x0AD4EC = 150 the cruise weight moves [7278] 150..200
  N   negative control: A on a copy with 0x0AD4EC = 135 against the shipped tables must fail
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
import desc_types as D        # noqa: E402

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
RNG = random.Random(20261227)
FAILS = []
CALLS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def rz(x):
    f = f32(x)
    if abs(f) > abs(x):
        b = struct.unpack('>I', struct.pack('>f', f))[0] - 1
        f = struct.unpack('>f', struct.pack('>I', b))[0]
    return f


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def R(a):
    return 0xFFFF0000 | a


def fmac(c, a, b):
    from fractions import Fraction as F
    q = F(c) + F(a) * F(b)
    return 0.0 if q == 0 else E.b2f(E.rz_bits(q))


def lut(rom, rec, x):
    e = E.Emu(rom)
    e.call(0x0BE830, regs={4: rec}, fregs={4: x})
    CALLS[0] += 1
    return e.fr(0)


def lut2(rom, rec, x, y):
    e = E.Emu(rom)
    e.call(0x0BE8E4, regs={4: rec}, fregs={4: x, 5: y})
    CALLS[0] += 1
    return e.fr(0)


def fmax(a, b):
    """0x0BE960 float_MAX: fr5 on a tie or NaN (helpers_arith_trace.txt)."""
    return a if a > b else b


def flat(rom, rec):
    v = D.read_table(rom, rec)['values']
    out = []
    for x in v:
        out += x if isinstance(x, list) else [x]
    return sorted(set(out))


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x02F22A, 0x02F494), (0x02F398, 0x02F3FC), (0x02F640, 0x02F664), (0x02F85E, 0x02F8A6),
         (0x02F920, 0x02F968), (0x0CBDBC, 0x0CBDDC)]
TABLES = [0x0AD4D0, 0x0AD4EC, 0x0AD508, 0x0AC324, 0x0AC2BC]
report('I1', all(ROMS[k][a:c] == ROM[a:c] for k in ROMS for a, c in SPANS)
       and all(repr(D.read_table(ROMS[k], t)) == repr(D.read_table(ROM, t)) for k in ROMS for t in TABLES),
       'code 0x02F22A..0x02F493 (0x02F22A, 0x02F2C2, 0x02F2D8), 0x02F85E, their pools, the constants 0x0CBDBC..0x0CBDDB '
       'and the tables 0x0AD4D0 0x0AD4EC 0x0AD508 0x0AC324 0x0AC2BC are identical in stock / 20.19c / 20.19e')
gates = [kf(ROM, a) for a in range(0x0CBDBC, 0x0CBDDC, 4)]
report('I2', gates == [0.0, 0.0, 0.0, 0.0, 1000.0, 1000.0, 1000.0, 1000.0]
       and [flat(ROM, t) for t in TABLES] == [[0.0], [180.0], [180.0], [0.0], [0.0]],
       f'gate constants 0x0CBDBC..0x0CBDD8 = {gates} (pedal and [62F8] gates at 0.0, cam-position gates at 1000); '
       f'tables: 0x0AD4D0 = 0, 0x0AD4EC = 180, 0x0AD508 = 180 (every cell), 0x0AC324 = 0, 0x0AC2BC = 0')


# ------------------------------------------------------------------------------------------------ A 0x02F2D8
def state():
    s = {'f64D8': RNG.choice([RNG.uniform(0, 100), 0.0, -1.0]),
         'f62F8': RNG.choice([RNG.uniform(0, 2), 0.0, -0.5]),
         'f9168': RNG.choice([RNG.uniform(0, 60), 999.0, 1000.0, 1200.0]),
         'f9164': RNG.choice([RNG.uniform(0, 60), 1000.0, 1500.0]),
         'f6624': RNG.uniform(500, 7000), 'f63F8': RNG.uniform(0.1, 3.2), 'f6350': RNG.uniform(-40, 120),
         'f90A8': RNG.choice([0.0, 1.0, RNG.random()]), 'f727C': RNG.uniform(-50, 400),
         'f620C': RNG.uniform(-800, 1600),
         'b72A3': RNG.choice([0, 90, 89, 1]), 'f72AC': RNG.uniform(-5, 5)}
    for k in list(s):
        if k[0] == 'f':
            s[k] = f32(s[k])
    for a in ('b72C9', 'b72CA', 'b72CB', 'b72CC', 'b72CD', 'b72CE'):
        s[a] = RNG.choice([0, 1])
    for i in range(4):
        s[f'b72D{6 + i:X}'] = RNG.randrange(0, 40)
    return s


def load(rom, s):
    e = E.Emu(rom)
    for k, v in s.items():
        a = R(int(k[1:], 16))
        if k[0] == 'f':
            e.ram_f32(a, v)
        else:
            e.ram_u8(a, v)
    for a in (0x7278, 0x7280, 0x7284, 0x72B0, 0x72B4, 0x72B8, 0x72BC, 0x72C0):
        e.ram_f32(R(a), -7.0)
    return e


def out(e):
    o = {f'f{a:04X}': e.read_f32(R(a)) for a in (0x7278, 0x7280, 0x7284, 0x72B0, 0x72B4, 0x72B8, 0x72BC, 0x72C0)}
    o.update({f'b{a:04X}': e.read_u8(R(a)) for a in range(0x72C9, 0x72CF)})
    return o


def hyst(b, x, on, off):
    """byte := 1 when NOT (on > x); := 0 when off > x; else kept."""
    if not (on > x):
        return 1
    if off > x:
        return 0
    return b


def m_2F2D8(rom, s):
    o = {}
    o['b72C9'] = hyst(s['b72C9'], s['f64D8'], kf(rom, 0x0CBDC0), kf(rom, 0x0CBDBC))
    o['b72CA'] = hyst(s['b72CA'], s['f62F8'], kf(rom, 0x0CBDC8), kf(rom, 0x0CBDC4))
    o['b72CB'] = hyst(s['b72CB'], s['f9168'], kf(rom, 0x0CBDD0), kf(rom, 0x0CBDCC))
    o['b72CC'] = hyst(s['b72CC'], s['f9164'], kf(rom, 0x0CBDD8), kf(rom, 0x0CBDD4))
    o['b72CD'] = o['b72CE'] = 0
    if s['b72A3'] == 90:
        v = s['f727C']
    elif o['b72C9'] == 1 or o['b72CA'] == 1 or (o['b72CB'] == 1 and o['b72CC'] == 1):
        a = lut2(rom, 0x0AD508, s['f63F8'], s['f6624'])
        b = lut2(rom, 0x0AD4EC, s['f63F8'], s['f6624'])
        t = lut(rom, 0x0AC324, s['f6350'])
        v = fmax(fmac(rz(s['f90A8'] * a), rz(1.0 - s['f90A8']), b), t)
    else:
        v = 0.0
    o['f7278'] = v
    return o


def run_2F2D8(rom, s):
    e = load(rom, s)
    e.call(0x02F2D8)
    CALLS[0] += 1
    return out(e)


bad, n180, n_other = [], 0, 0
for k in ROMS:
    for _ in range(400):
        s = state()
        o, m = run_2F2D8(ROMS[k], s), m_2F2D8(ROMS[k], s)
        if any(o[x] != m[x] for x in m):
            bad.append((k, s, {x: (o[x], m[x]) for x in m if o[x] != m[x]}))
        if s['b72A3'] != 90:
            if abs(o['f7278'] - 180.0) <= 2e-5:
                n180 += 1
            else:
                n_other += 1
report('A1', not bad, f'0x02F2D8 matches its model in {1200 - len(bad)} of 1200 random states (three bins), gate '
       'bytes and [7278]' + (f'; first mismatch {bad[0]}' if bad else ''))
ok_s = True
detail = []
for k in ROMS:
    for w in (0.0, 0.25, 0.5, 0.75, 1.0):
        for rpm in (800.0, 2400.0, 4000.0, 6500.0):
            for ld in (0.3, 1.2, 2.9):
                s = state()
                s.update({'f64D8': f32(20.0), 'f62F8': f32(0.5), 'f90A8': f32(w), 'f6624': rpm, 'f63F8': f32(ld),
                          'b72A3': 0})
                v = run_2F2D8(ROMS[k], s)['f7278']
                ok_s &= v == 180.0
    s = state()
    s.update({'f64D8': f32(-1.0), 'f62F8': f32(-1.0), 'f9168': 10.0, 'f9164': 10.0, 'b72A3': 0})
    off = run_2F2D8(ROMS[k], s)['f7278']
    detail.append(off)
report('S1', ok_s and all(v == 0.0 for v in detail),
       f'shipped, three bins: [7278] = 180.0 for every cruise weight 0..1 x rpm 800..6500 x load 0.3..2.9 with pedal >= 0 '
       f'(the pedal gate 0x0CBDC0 = 0 is always met); only with pedal and [62F8] below 0 and both cam positions below '
       f'1000 is it 0.0 ({detail}); random states: 180.0 (to one rounding step, 179.99998, at weights that are not exact binary fractions) in {n180}, other in {n_other} (pedal / [62F8] < 0 cases)')


# ------------------------------------------------------------------------------------------------ B 0x02F22A
def m_2F22A(rom, s):
    o = m_2F2D8(rom, s)
    o['f72B0'] = lut2(rom, 0x0AD4D0, s['f620C'], s['f6624'])
    o['f7280'] = rz(rz(o['f72B0'] + s['f72AC']) + o['f7278'])
    o['f7284'] = rz(o['f7280'] + -170.0)
    for i, a in enumerate((0x72B4, 0x72B8, 0x72BC, 0x72C0)):
        o[f'f{a:04X}'] = rz((24.0 - s[f'b72D{6 + i:X}']) * 30.0)
    return o


bad = []
for k in ROMS:
    for _ in range(300):
        s = state()
        e = load(ROMS[k], s)
        e.call(0x02F22A)
        CALLS[0] += 1
        o, m = out(e), m_2F22A(ROMS[k], s)
        if any(o[x] != m[x] for x in m):
            bad.append((k, s, {x: (o[x], m[x]) for x in m if o[x] != m[x]}))
report('B1', not bad, f'0x02F22A (calls 0x02F2D8) matches its model in {900 - len(bad)} of 900 states: [72B0] = '
       '0x0AD4D0(MAP, rpm), [7280] = [72B0] + [72AC] + [7278], [7284] = [7280] - 170, [72B4..72C0] = (24 - byte) x 30'
       + (f'; first mismatch {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ E [72AC]
oke = True
for k in ROMS:
    for x in (-40.0, 0.0, 25.0, 90.0, 120.0):
        e = E.Emu(ROMS[k])
        e.ram_f32(R(0x6350), x)
        e.ram_f32(R(0x72AC), -7.0)
        e.call(0x02F2C2)
        CALLS[0] += 1
        oke &= e.read_f32(R(0x72AC)) == 0.0
oke &= lut(ROM, 0x0AC2BC, 80.0) == 0.0
s = state()
s.update({'f64D8': f32(20.0), 'b72A3': 0, 'f620C': f32(300.0)})
e = load(ROM, s)
e.ram_f32(R(0x72AC), 0.0)
e.call(0x02F22A)
CALLS[0] += 1
v7280, v7284 = e.read_f32(R(0x7280)), e.read_f32(R(0x7284))
report('E1', oke and v7280 == 180.0 and v7284 == 10.0,
       f'0x02F2C2 (and 0x02F85E, the same record 0x0AC2BC) store [72AC] = 0.0 at every coolant; so as shipped [7280] = '
       f'0 + 0 + 180 = {v7280} and [7284] = {v7284}; 0x03D50E arms a channel at (180 + [7280]) = 360 degrees (cited)')

# ------------------------------------------------------------------------------------------------ P positive control
def with_table(rom, rec, raw):
    b = bytearray(rom)
    dp = struct.unpack('>I', rom[rec + 12:rec + 16])[0]
    for i in range(16 * 9):
        b[dp + i] = raw
    return bytes(b)


mod = with_table(with_table(ROM, 0x0AD508, 160), 0x0AD4EC, 96)   # raw; 1.40625 per count (180 = raw 128)
vals = []
for w in (0.0, 0.5, 1.0):
    s = state()
    s.update({'f64D8': f32(20.0), 'f90A8': f32(w), 'b72A3': 0})
    vals.append(run_2F2D8(mod, s)['f7278'])
okp = vals == [135.0, 180.0, 225.0] and flat(mod, 0x0AD508) == [225.0] and flat(mod, 0x0AD4EC) == [135.0]
report('P1', okp, f'on a copy with 0x0AD508 = 225 and 0x0AD4EC = 135 (raw 160 / 96; 1.40625 per count) the cruise weight [90A8] = 0 / 0.5 / 1 gives [7278] '
       f'= {vals}: the blend is real; [90A8] = 1 selects 0x0AD508')

# ------------------------------------------------------------------------------------------------ N negative control
neg = with_table(ROM, 0x0AD4EC, 96)
diff = 0
for _ in range(200):
    s = state()
    s.update({'b72A3': 0})
    o, m = run_2F2D8(neg, s), m_2F2D8(ROM, s)
    diff += o['f7278'] != m['f7278']
report('N1', diff > 50, f'negative control: 0x02F2D8 on a copy with 0x0AD4EC = 135 against the shipped model: {diff} of '
       f'200 states differ')

print(f'{CALLS[0]} emulated calls; ' + ('all checks PASS' if not FAILS else f'FAILED: {FAILS}'))
sys.exit(1 if FAILS else 0)
