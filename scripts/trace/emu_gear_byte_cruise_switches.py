#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/gear_byte_cruise_switches_trace.txt -- the gear byte [5FC0] and where the
hold controller's main / set / resume / cancel bytes come from (item 145's open points).

    python3 scripts/trace/emu_gear_byte_cruise_switches.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   identity of 0x0186C4..0x018DBC and the constants 0x0C21C2..0x0C21D9; the gear thresholds 0x0C3474.. per bin
  G   0x018CB6: [5FC0] = bucket of [680C] against [6814]..[6824] (1..6), or byte [5E93] when [65C5] != 1, kept on fault
  R   0x023EB8 sets [680C] = speed / (rpm / 1000) and [6814]..[6824] = "Gear Determination Thresholds" (20.19c and stock)
  B   0x01871E / 0x0186C4: the switch bits of u16 [4484] and u16 [447C] / byte [4482] into bytes
  D   0x01895A, 0x018BD2, 0x0187B0, 0x0188A8: debounce counters, the set / resume / cancel bytes and the main toggle
  N   negative control: 0x018CB6 on a copy whose code reads [6818] where it read [6814] must disagree with the model
"""
import hashlib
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
RNG = random.Random(20261227)
FAILS = []
CALLS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def kw(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def R(a):
    return 0xFFFF0000 | a


def new(rom):
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    return e


def put(e, s):
    for k, v in s.items():
        a = R(int(k[1:], 16))
        if k[0] == 'f':
            e.ram_f32(a, v)
        elif k[0] == 'b':
            e.ram_u8(a, v)
        else:
            e.ram_u16(a, v)


def get(e, keys):
    return {k: (e.read_f32(R(int(k[1:], 16))) if k[0] == 'f' else e.read_u8(R(int(k[1:], 16))) if k[0] == 'b'
                else e.read_u16(R(int(k[1:], 16)))) for k in keys}


def inc16(v):
    return min(v + 1, 0xFFFF)


# ------------------------------------------------------------------------------------------------ I identity
okI = all(ROMS[k][0x0186C4:0x018DC0] == ROM[0x0186C4:0x018DC0] and ROMS[k][0x0C21C2:0x0C21DA] == ROM[0x0C21C2:0x0C21DA]
          for k in ROMS)
TH = {k: [round(kf(ROMS[k], a), 3) for a in range(0x0C3474, 0x0C3488, 4)] for k in ROMS}
report('I1', okI and TH['20.19c'] == TH['20.19e'] and TH['stock'] != TH['20.19c'],
       f'code 0x0186C4..0x018DBF and constants 0x0C21C2..0x0C21D9 identical in the three bins; set A of the gear '
       f'thresholds 0x0C3474..: stock {TH["stock"]}, 20.19c {TH["20.19c"]}, 20.19e {TH["20.19e"]}; debounce counts '
       f'{[kw(ROM, a) for a in range(0x0C21C2, 0x0C21DA, 2)]}')


# ------------------------------------------------------------------------------------------------ G the gear byte
def m_gear(s):
    if s['b65C5'] != 1:
        g = s['b5E93']
        if g > 7:
            return s['b5FC0']
        return 0 if g in (6, 7) else g
    if s['b9704'] != 0:                    # 0x0297A0 returns 2
        return s['b5FC0']
    x = s['f680C']
    for i, t in enumerate(('f6814', 'f6818', 'f681C', 'f6820', 'f6824')):
        if not (x > s[t]):
            return i + 1
    return 6


def st_gear(rom):
    th = [f32(kf(rom, a)) for a in range(0x0C3474, 0x0C3488, 4)]
    s = {'b65C5': RNG.choice([1, 1, 1, 0]), 'b5E93': RNG.choice([0, 1, 3, 5, 6, 7, 8, 200]),
         'b9704': RNG.choice([0, 0, 0, 1]), 'b5FC0': RNG.randrange(0, 9),
         'f680C': f32(RNG.choice([RNG.uniform(0, 60), RNG.choice(th), 250.0]))}
    for t, v in zip(('f6814', 'f6818', 'f681C', 'f6820', 'f6824'), th):
        s[t] = v
    return s


def run_gear(rom, s):
    e = new(rom)
    put(e, s)
    e.call(0x018CB6)
    CALLS[0] += 1
    return e.read_u8(R(0x5FC0))


bad = 0
for k in ROMS:
    for _ in range(400):
        s = st_gear(ROMS[k])
        bad += run_gear(ROMS[k], s) != m_gear(s)
report('G1', bad == 0, f'0x018CB6: with [65C5] = 1 (the car, item 120) [5FC0] = 1..5 for [680C] <= [6814], [6818], '
       f'[681C], [6820], [6824], 6 above; kept while fault byte [9704] != 0; with [65C5] != 1 it is byte [5E93] '
       f'(6 / 7 -> 0, above 7 kept): {1200 - bad} of 1200 states')


# ------------------------------------------------------------------------------------------------ R the ratio and thresholds
def run_ratio(rom, rpm, spd, sel=(0, 0)):
    e = new(rom)
    e.ram_u8(R(0x65C5), 1)
    e.ram_u8(R(0x65C0), 0)
    e.ram_u8(R(0x5F03), sel[0])
    e.ram_u8(R(0x5FB8), sel[1])
    e.ram_f32(R(0x6624), rpm)
    e.ram_f32(R(0x65FC), spd)
    e.call(0x023EB8)
    CALLS[0] += 1
    e.call(0x018CB6)
    CALLS[0] += 1
    return (e.read_f32(R(0x680C)), [round(e.read_f32(R(a)), 3) for a in (0x6814, 0x6818, 0x681C, 0x6820, 0x6824)],
            e.read_u8(R(0x6810)), e.read_u8(R(0x5FC0)))


rows = []
okR = True
for rpm, spd in ((3000.0, 30.0), (3000.0, 50.0), (3000.0, 65.0), (3000.0, 90.0), (3000.0, 110.0), (2000.0, 0.0)):
    x, th, g6810, g5fc0 = run_ratio(ROM, rpm, spd)
    okR &= abs(x - spd / (rpm / 1000)) < 1e-4 and th == TH['20.19c']
    okR &= g5fc0 == g6810 or (g6810 == 5 and g5fc0 in (5, 6))
    rows.append(f'{spd:.0f} km/h @ {rpm:.0f} -> ratio {x:.2f}, [6810] {g6810}, [5FC0] {g5fc0}')
_, ths, _, gs = run_ratio(ROMS['stock'], 3000.0, 65.0)
report('R1', okR, '0x023EB8 then 0x018CB6 (20.19c): ' + '; '.join(rows)
       + f'; thresholds {TH["20.19c"]} (all three selector sets equal); stock at 65 km/h @ 3000 gives [5FC0] {gs}')


# ------------------------------------------------------------------------------------------------ B switch bits
okB = True
for _ in range(300):
    w4484, w447c, b4482, b65b1 = RNG.randrange(0, 0x10000), RNG.randrange(0, 0x10000), RNG.randrange(0, 256), RNG.choice([0, 1])
    e = new(ROM)
    put(e, {'w4484': w4484, 'w5FEC': RNG.choice([0, 2, 3, 100])})
    c0 = e.read_u16(R(0x5FEC))
    e.call(0x01871E)
    CALLS[0] += 1
    o = get(e, ['b5FC2', 'b5FC3', 'b5FD6', 'b5FD5', 'b5FD3', 'b5FD2', 'w5FEC'])
    m = {'b5FC2': (w4484 >> 1) & 1, 'b5FC3': (w4484 >> 3) & 1, 'b5FD6': w4484 & 1, 'b5FD5': (w4484 >> 2) & 1,
         'b5FD3': (w4484 >> 4) & 1}
    m['b5FD2'] = 1 if m['b5FD3'] == 1 and c0 >= kw(ROM, 0x0C21C2) else 0
    m['w5FEC'] = inc16(c0) if m['b5FD3'] == 1 else 0
    okB &= o == m
    e = new(ROM)
    put(e, {'w447C': w447c, 'b4482': b4482, 'b65B1': b65b1})
    e.call(0x0186C4)
    CALLS[0] += 1
    o = get(e, ['b5FC1', 'b5FC4', 'b5FC5', 'b5FC6'])
    m = {'b5FC1': 1 - ((w447c >> 2) & 1), 'b5FC4': 1 - ((w447c >> 1) & 1), 'b5FC5': b4482 & 1,
         'b5FC6': (1 - ((w447c >> 3) & 1)) if b65b1 == 1 else 0}
    okB &= o == m
report('B1', okB, '0x01871E: bytes [5FC2] [5FC3] [5FD6] [5FD5] [5FD3] = bits 1, 3, 0, 2, 4 of u16 [4484] (set = 1), '
       '[5FD2] = [5FD3] held >= 3 passes; 0x0186C4: [5FC1] [5FC4] [5FC6] = bits 2, 1, 3 of u16 [447C] CLEAR, [5FC5] = '
       'bit 0 of byte [4482], [5FC6] forced 0 unless byte [65B1] = 1: 600 random words match')


# ------------------------------------------------------------------------------------------------ D debounce and toggle
def press(seq_key, n, permit=True, extra=None):
    """Run 0x01895A n passes with input byte seq_key held at 1; return the output bytes."""
    e = new(ROM)
    base = {'b5FF5': 1 if permit else 0, 'b5FF6': 1, 'b5FD0': 1, 'b65C0': 0}
    base.update(extra or {})
    put(e, base)
    e.ram_u8(R(int(seq_key[1:], 16)), 1)
    out = []
    for _ in range(n):
        e.call(0x01895A)
        CALLS[0] += 1
        out.append(get(e, ['b5FCB', 'b5FCC', 'b5FCD', 'b5FCE', 'b5FD1', 'b5FD7', 'b5FD4']))
    return out


def first_on(out, key):
    for i, o in enumerate(out):
        if o[key] == 1:
            return i + 1
    return None


tests = [('b5FC2', 'b5FCB', 0x0C21D2), ('b5FC3', 'b5FCC', 0x0C21D4), ('b5FC4', 'b5FCD', 0x0C21CA),
         ('b5FC5', 'b5FCE', 0x0C21CC), ('b5FC6', 'b5FD1', 0x0C21CE), ('b5FD5', 'b5FD7', 0x0C21D6), ('b65C0', 'b5FD4', 0x0C21D0)]
okD = True
rows = []
for inp, outk, cal in tests:
    on = first_on(press(inp, 12), outk)
    off = first_on(press(inp, 12, permit=False), outk)
    okD &= on == kw(ROM, cal) and off is None
    rows.append(f'{inp[1:]}->{outk[1:]} on pass {on}')
# main switch: 0x0187B0 debounce then 0x0188A8 toggles [5FCA] on the rising edge of [5FC9]
e = new(ROM)
put(e, {'b5FD2': 1, 'b5FF5': 1, 'b5FF6': 1, 'b5FC1': 1})
seq = []
for p in range(30):
    e.ram_u8(R(0x5FC1), 1 if (p < 10 or 20 <= p < 30) else 0)
    e.call(0x0187B0)
    e.call(0x0188A8)
    CALLS[0] += 2
    seq.append((e.read_u8(R(0x5FC9)), e.read_u8(R(0x5FCA))))
main_on = [i for i, x in enumerate(seq) if x[1] == 1]
okD &= main_on[0] + 1 == 6 and seq[9][1] == 1 and seq[29][1] == 0
report('D1', okD, '0x01895A: each output byte is set on the pass its input has been 1 for (count) passes (the counter steps before the test) while [5FF5] and '
       '[5FF6] are 1 (and [5FD0] for set / resume / [5FD7]), and never without them: ' + ', '.join(rows)
       + f'; main: 0x0187B0 sets [5FC9] once [5FC1] has been 1 for 6 passes and 0x0188A8 toggles [5FCA] on its '
       f'rising edge (on at pass {main_on[0] + 1 if main_on else None}, off again at the second press: {seq[29]})')

# ------------------------------------------------------------------------------------------------ N negative control
neg = bytearray(ROM)
neg[0x018D60:0x018D64] = struct.pack('>I', 0xFFFF6818)
neg = bytes(neg)
diff = 0
for _ in range(300):
    s = st_gear(ROM)
    s['b65C5'], s['b9704'] = 1, 0
    diff += run_gear(neg, s) != m_gear(s)
report('N1', diff > 10, f'negative control: 0x018CB6 reading [6818] for its first threshold disagrees with the model in '
       f'{diff} of 300 states')

print(f'{CALLS[0]} emulated calls; ' + ('all checks PASS' if not FAILS else f'FAILED: {FAILS}'))
sys.exit(1 if FAILS else 0)
