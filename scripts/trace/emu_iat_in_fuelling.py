#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/iat_in_fuelling_trace.txt -- whether any warm fuel term moves with intake
air temperature [6364]: the two unread readers 0x037ABA / 0x037C52 (an IAT / coolant soak filter and its blend
0x037F00 -> [7AB8]), the consumer chain [7AB8] -> 0x037D74 -> [7ABC], and the IAT tables the traced readers use.

    python3 scripts/trace/emu_iat_in_fuelling.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   identity of the code, pools, constants and tables in the three bins
  F   0x037ABA (start-up list) against its model: soak values [31A4] (IAT) / [31AC] (coolant) through 0x0BEA40 with
      k = 0x0CC304 / 0x0CC310, the re-seed byte [7AE2], the window 0x0CC308 / 0x0CC30C; [7AB8]; [7AB4] = 1.0; bytes
  G   0x037C52 (task, through 0x037B6C) against its model
  B   the blend 0x037F00: [7AB8] = safe_div([31A4] x 0x0CC2F4 + [31AC] x 0x0CC2FC, 0x0CC300) = 0.0 as shipped
  C   the consumer 0x037D74: [7ABC] = 0.0 whatever [7AB8] and [7320] are (table 0x0AD71C all 0.0)
  P   positive control: on a copy with non-zero weights and k the soak values move and [7AB8] follows the blend
  W   the IAT tables of the traced readers, warm (20..110 C): which are flat
  N   negative control: F on a copy with 0x0CC304 = 0.25 against the shipped model must fail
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


def new(rom):
    """An emulator with the interrupt-mask enter / leave pair 0x00317C / 0x003190 (used by 0x0BDBCC) stubbed."""
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    return e


def fmac(c, a, b):
    from fractions import Fraction as F
    q = F(c) + F(a) * F(b)
    return 0.0 if q == 0 else E.b2f(E.rz_bits(q))


def lag(a, b, k, eps):
    """0x0BEA40: b not finite -> a; r = a + (1 - k)(b - a) (one fmac); |a - r| < eps -> a; else r."""
    if math.isinf(b) or math.isnan(b):
        return a
    r = fmac(a, rz(1.0 - k), rz(b - a))
    if eps > abs(rz(a - r)):
        return a
    return r


def safe_div(x, y):
    """0x0BE628: y != 0 -> x / y; y == 0 -> 0 if x == 0, else +-FLT_MAX by the sign of x."""
    if y != 0.0:
        return rz(x / y)
    if x == 0.0:
        return 0.0
    m = struct.unpack('>f', bytes.fromhex('7F7FFFFF'))[0]
    return m if x > 0.0 else -m


EPS = struct.unpack('>f', bytes.fromhex('3B200000'))[0]     # pool 0x037D04 = 0.00244140625


def blend(rom, a4, ac):
    return safe_div(fmac(rz(ac * kf(rom, 0x0CC2FC)), a4, kf(rom, 0x0CC2F4)), kf(rom, 0x0CC300))


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x037ABA, 0x037B4C), (0x037B6C, 0x037B70), (0x037C52, 0x037CA0), (0x037CD8, 0x037D10),
         (0x037D74, 0x037DD2), (0x037F00, 0x037F26), (0x037F30, 0x037F34), (0x037F80, 0x037F94),
         (0x0BDBCC, 0x0BDC40), (0x00317C, 0x0031B0), (0x0BE628, 0x0BE654), (0x0BEA40, 0x0BEA6C), (0x0CC2F4, 0x0CC320)]
TABLES = [0x0AD71C, 0x0AD348, 0x0AD26C, 0x0AC374, 0x0AAEE0]


def tb(rom, rec):
    return repr(D.read_table(rom, rec))


report('I1', all(ROMS[k][a:c] == ROM[a:c] for k in ROMS for a, c in SPANS)
       and all(tb(ROMS[k], t) == tb(ROM, t) for k in ROMS for t in TABLES),
       'code 0x037ABA, 0x037B6C, 0x037C52, 0x037D74, 0x037F00, their pools, the helpers 0x0BDBCC / 0x0BE628 / '
       '0x0BEA40, the constants 0x0CC2F4..0x0CC31F and the tables 0x0AD71C 0x0AD348 0x0AD26C 0x0AC374 0x0AAEE0 are '
       'identical in stock / 20.19c / 20.19e')
cst = {a: kf(ROM, a) for a in range(0x0CC2F4, 0x0CC314, 4)}
report('I2', cst == {0x0CC2F4: 0.0, 0x0CC2F8: 0.0, 0x0CC2FC: 0.0, 0x0CC300: 0.0, 0x0CC304: 0.0, 0x0CC308: 200.0,
                     0x0CC30C: -200.0, 0x0CC310: 0.0},
       'constants: weights 0x0CC2F4 (IAT) = 0x0CC2FC (coolant) = 0, divisor 0x0CC300 = 0, filter shares 0x0CC304 = '
       '0x0CC310 = 0, window IAT < 0x0CC308 = 200 and coolant >= 0x0CC30C = -200')


# ------------------------------------------------------------------------------------------------ F / G
def state():
    s = {'iat': RNG.choice([RNG.uniform(-40, 130), RNG.uniform(15, 60), 250.0, -250.0]),
         'ect': RNG.choice([RNG.uniform(-40, 120), RNG.uniform(70, 100), -300.0]),
         'a4': RNG.choice([RNG.uniform(-40, 130), 0.0, 25.0]),
         'ac': RNG.choice([RNG.uniform(-40, 120), 0.0, 90.0]),
         'b7AE2': RNG.choice([0, 1, 1, 2])}
    if RNG.random() < 0.15:
        s['a4'] = s['iat'] + RNG.uniform(-0.002, 0.002)
    for k in ('iat', 'ect', 'a4', 'ac'):
        s[k] = f32(s[k])
    return s


def run(rom, entry, s):
    e = new(rom)
    e.ram_f32(R(0x6364), s['iat'])
    e.ram_f32(R(0x6350), s['ect'])
    e.ram_f32(R(0x31A4), s['a4'])
    e.ram_f32(R(0x31AC), s['ac'])
    e.ram_u8(R(0x7AE2), s['b7AE2'])
    for a in (0x7AD1, 0x7ADF, 0x7AE1):
        e.ram_u8(R(a), 0)
    e.ram_f32(R(0x7AB4), -7.0)
    e.ram_f32(R(0x7AB8), -7.0)
    e.call(entry)
    CALLS[0] += 1
    return {'a4': e.read_f32(R(0x31A4)), 'ac': e.read_f32(R(0x31AC)), 'f7AB8': e.read_f32(R(0x7AB8)),
            'f7AB4': e.read_f32(R(0x7AB4)), 'b7AE2': e.read_u8(R(0x7AE2)),
            'bytes': tuple(e.read_u8(R(a)) for a in (0x7AD1, 0x7ADF, 0x7AE1))}


def m_37ABA(rom, s):
    a4, ac, b = s['a4'], s['ac'], s['b7AE2']
    if b == 1:
        a4, ac, b = s['iat'], s['ect'], 0
    if kf(rom, 0x0CC308) > s['iat'] and not (kf(rom, 0x0CC30C) > s['ect']):
        n4 = lag(s['iat'], a4, kf(rom, 0x0CC304), EPS)
        nc = lag(s['ect'], ac, kf(rom, 0x0CC310), EPS)
    else:
        n4, nc = s['iat'], s['ect']
    return {'a4': n4, 'ac': nc, 'f7AB8': blend(rom, n4, nc), 'f7AB4': 1.0, 'b7AE2': b, 'bytes': (1, 1, 1)}


def m_37C52(rom, s):
    n4 = lag(s['iat'], s['a4'], kf(rom, 0x0CC304), EPS)
    nc = lag(s['ect'], s['ac'], kf(rom, 0x0CC310), EPS)
    return {'a4': n4, 'ac': nc, 'f7AB8': blend(rom, n4, nc), 'f7AB4': -7.0, 'b7AE2': s['b7AE2'], 'bytes': (0, 0, 0)}


def same(a, b):
    return all((a[k] == b[k]) or (isinstance(a[k], float) and math.isnan(a[k]) and math.isnan(b[k])) for k in a)


for tag, entry, model in (('F1', 0x037ABA, m_37ABA), ('G1', 0x037B6C, m_37C52)):
    bad = []
    frozen = moved = 0
    for k in ROMS:
        for _ in range(400):
            s = state()
            o, m = run(ROMS[k], entry, s), model(ROMS[k], s)
            if not same(o, m):
                bad.append((k, s, o, m))
            if o['f7AB8'] != 0.0:
                bad.append(('7AB8', s, o))
            if entry == 0x037B6C:
                if o['a4'] == s['iat'] and abs(s['iat'] - s['a4']) > 1e-4:
                    moved += 1
                elif abs(o['a4'] - s['a4']) <= 1e-4 * max(1.0, abs(s['a4'])):
                    frozen += 1
                else:
                    bad.append(('drift', s, o))
    extra = ''
    if entry == 0x037B6C:
        extra = (f'; [31A4] stayed at its old value (to rounding: the fused a + (b - a) truncates toward a by an '
                 f'ulp) in {frozen} calls and snapped to IAT only when already within 0.00244 of it ({moved})')
    report(tag, not bad, f'0x{entry:06X} matches its model in {1200 - len(bad)} of 1200 random states (three bins); '
           f'[7AB8] = 0.0 in every call{extra}' + (f'; first mismatch {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ B blend
okb = True
for _ in range(200):
    a4, ac = RNG.uniform(-40, 130), RNG.uniform(-40, 120)
    e = new(ROM)
    e.ram_f32(R(0x31A4), a4)
    e.ram_f32(R(0x31AC), ac)
    e.ram_f32(R(0x7AB8), -7.0)
    e.call(0x037F00)
    CALLS[0] += 1
    okb &= e.read_f32(R(0x7AB8)) == 0.0 == blend(ROM, a4, ac)
report('B1', okb, '0x037F00 alone, 200 random soak values: [7AB8] = 0 x IAT + 0 x coolant over 0 = 0.0 (0x0BE628 '
       'returns 0 for 0 / 0)')


# ------------------------------------------------------------------------------------------------ C consumer
def run_37D74(rom, f7AB8, f7320):
    e = E.Emu(rom)
    for a, v in ((0x7AD0, 0), (0x7AD2, 0), (0x7ADD, 2), (0x7ADE, 5)):
        e.ram_u8(R(a), v)
    e.ram_f32(R(0x7AB8), f7AB8)
    e.ram_f32(R(0x7320), f7320)
    e.ram_f32(R(0x7ABC), -7.0)
    e.call(0x037D74)
    CALLS[0] += 1
    return e.read_f32(R(0x7ABC))


okc = all(run_37D74(ROMS[k], RNG.uniform(-50, 150), RNG.uniform(-2, 20)) == 0.0 for k in ROMS for _ in range(100))
v71c = D.read_table(ROM, 0x0AD71C)['values']
flat0 = all(v == 0.0 for row in (v71c if isinstance(v71c[0], list) else [v71c]) for v in row)
report('C1', okc and flat0, '0x037D74 with its four gates open, 300 random ([7AB8], [7320]): [7ABC] = 0.0 every time; '
       'table 0x0AD71C is 0.0 in every cell (so S4 = [7AB4] stays 1.0, injector_path_trace.txt)')

# ------------------------------------------------------------------------------------------------ P positive control
mod = bytearray(ROM)
for a, v in ((0x0CC2F4, 0.5), (0x0CC2FC, 0.5), (0x0CC300, 1.0), (0x0CC304, 0.25), (0x0CC310, 0.25)):
    mod[a:a + 4] = struct.pack('>f', v)
mod = bytes(mod)
okp, nz = True, 0
for _ in range(300):
    s = state()
    s['b7AE2'] = 0
    o, m = run(mod, 0x037B6C, s), m_37C52(mod, s)
    okp &= same(o, m)
    nz += o['f7AB8'] != 0.0
s = {'iat': 50.0, 'ect': 90.0, 'a4': 20.0, 'ac': 90.0, 'b7AE2': 0}
o = run(mod, 0x037B6C, s)
report('P1', okp and nz > 250 and o['a4'] == 27.5,
       f'on a copy with weights 0.5 / 0.5, divisor 1, shares 0.25 the same code matches the model in 300 states, '
       f'[7AB8] is non-zero in {nz}, and one call moves [31A4] from 20 toward IAT 50 by a quarter: {o["a4"]}')

# ------------------------------------------------------------------------------------------------ W warm tables
def lut(rom, rec, x):
    e = E.Emu(rom)
    e.call(0x0BE830, regs={4: rec}, fregs={4: x})
    CALLS[0] += 1
    return e.fr(0)


warm = [20.0 + 2.5 * i for i in range(37)]
rows = []
okw = True
for rec, what, lo in ((0x0AC374, '[72E8] factor (0x02F974)', 20.0), (0x0AD348, 'CL-target cap floor (0x039D1C)', 20.0),
                      (0x0AD26C, '[7BE0] window low edge (0x0399FE)', 40.0)):
    vals = sorted({round(lut(ROM, rec, x), 5) for x in warm if x >= lo})
    okw &= len(vals) == 1
    rows.append(f'{what} 0x{rec:06X} = {vals} from {lo:.0f} C up')
cold = (lut(ROM, 0x0AD348, 10.0), lut(ROM, 0x0AD26C, 0.0))
iat_fuel_like = [round(lut(ROM, 0x0AAEE0, x), 4) for x in (20.0, 50.0, 80.0, 110.0)]
report('W1', okw and kf(ROM, 0x0CC020) == 70.0 and kf(ROM, 0x0CC240) == 0.0,
       '; '.join(rows) + f'; cold: 0x0AD348(10) = {cold[0]:.4f}, 0x0AD26C(0) = {cold[1]:.4f}; thresholds: AFL learns '
       f'only below 0x0CC020 = 70 C, the FFB-side gate needs IAT >= 0x0CC240 = 0.0.  Outside the row (0x02528A, not '
       f'decoded): 0x0AAEE0(20 / 50 / 80 / 110 C) = {iat_fuel_like}')

# ------------------------------------------------------------------------------------------------ N negative control
neg = bytearray(ROM)
neg[0x0CC304:0x0CC308] = struct.pack('>f', 0.25)
neg = bytes(neg)
diff = 0
for _ in range(300):
    s = state()
    s['b7AE2'] = 0
    if not same(run(neg, 0x037ABA, s), m_37ABA(ROM, s)):
        diff += 1
report('N1', diff > 100, f'negative control: 0x037ABA on a copy with 0x0CC304 = 0.25 against the shipped model: '
       f'{diff} of 300 states differ')

print(f'{CALLS[0]} emulated calls; ' + ('all checks PASS' if not FAILS else f'FAILED: {FAILS}'))
sys.exit(1 if FAILS else 0)
