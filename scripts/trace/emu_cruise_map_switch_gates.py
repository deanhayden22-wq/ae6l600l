#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/cruise_map_switch_gates_trace.txt -- exactly when the Cruise maps are used:
the cruise decision chain of 0x060568 (0x060E50 edge timer, 0x060ECC condition and dwell, 0x0610E6 arm, 0x061120 lockout,
0x06114E the ratio [90A8], 0x0611EC the start permission [90C3]) and an end-to-end run of the parent on a highway profile.

    python3 scripts/trace/emu_cruise_map_switch_gates.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   identity of the chain's code, pools, the calibration 0x0D9AC4..0x0D9B53 and the tables in the three bins
  C   each function of the chain against its model, random states, three bins
  M   0x06114E with the mode byte 0x0D9AC4 = 1..4 on copies (shipped is 0)
  H   the parent 0x060568 run pass after pass on steady highway states: where the ratio reaches 0 (Cruise) and where not
  N   negative control: 0x060ECC on a copy with the SET curve 0x0AF630 raised by 100 against the shipped model must fail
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


def kw(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def R(a):
    return 0xFFFF0000 | a


def sx16(v):
    v &= 0xFFFF
    return (v - 0x10000 if v & 0x8000 else v) & 0xFFFFFFFF


def inc16(v):
    return min(v + 1, 0xFFFF)


def new(rom):
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    return e


def lut(rom, rec, x):
    e = E.Emu(rom)
    e.call(0x0BE830, regs={4: rec}, fregs={4: x})
    CALLS[0] += 1
    return e.fr(0)


def clamp(x, lo, hi):
    if lo > x:
        return lo
    if x > hi:
        return hi
    return x


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x060568, 0x060608), (0x060790, 0x0607D0), (0x060E50, 0x0611EC), (0x0611EC, 0x061244),
         (0x060FB4, 0x061034), (0x061244, 0x061294), (0x0D9AC4, 0x0D9B54), (0x022F92, 0x022F9C),
         (0x02F8EA, 0x02F8F4), (0x0297A0, 0x0297C0), (0x029AA0, 0x029AB0)]
TABLES = [0x0AF630, 0x0AF644, 0x0AF658, 0x0AF66C, 0x0AF680, 0x0AF694, 0x0AF6A8]
report('I1', all(ROMS[k][a:c] == ROM[a:c] for k in ROMS for a, c in SPANS)
       and all(repr(D.read_table(ROMS[k], t)) == repr(D.read_table(ROM, t)) for k in ROMS for t in TABLES),
       'the parent 0x060568, the chain 0x060E50..0x061243 with its pools, the helpers it calls, the calibration '
       '0x0D9AC4..0x0D9B53 and the tables 0x0AF630..0x0AF6A8 are identical in stock / 20.19c / 20.19e')
sets = [D.read_table(ROM, t)['values'] for t in TABLES[:6]]
report('I2', sets[0] == sets[2] == sets[4] and sets[1] == sets[3] == sets[5]
       and ROM[0x0D9AC4] == 0 and kw(ROM, 0x0D9AD4) == 375 and kw(ROM, 0x0D9AD6) == 250 and kw(ROM, 0x0D9AD8) == 250
       and kw(ROM, 0x0D9ADA) == 375 and kf(ROM, 0x0D9B34) == 45.0 and kf(ROM, 0x0D9B38) == 50.0
       and kf(ROM, 0x0D9B2C) == 4.0 and kf(ROM, 0x0D9B30) == -40.0 and kf(ROM, 0x0D9B1C) == 6.25
       and abs(kf(ROM, 0x0D9B40) - 0.008) < 1e-9 and abs(kf(ROM, 0x0D9B44) - 0.008) < 1e-9
       and set(D.read_table(ROM, 0x0AF6A8)['values']) == {-40.0},
       f'the three SET curves are equal ({sets[0]}) and the three CLEAR curves are equal ({sets[1]}) on rpm '
       f'{D.read_table(ROM, 0x0AF630)["axes"]["x"]}; mode byte 0x0D9AC4 = 0; edge timers 375 / 250; dwell 250; lockout 375; '
       f'MAF 45 / 50; speed 4.0; ECT -40; [90A0] limit 6.25; ramp 0.008 / 0.008; IAT gate 0x0AF6A8 = -40 everywhere')


# ------------------------------------------------------------------------------------------------ C the chain
F = ['f85E4', 'f90E0', 'f90E4', 'f90E8', 'f90EC', 'f90F0', 'f90A8', 'f90A0']
B = ['b5E96', 'b5DB5', 'b5DB8', 'b65F6', 'b9116', 'b9117', 'b9118', 'b9115', 'b9121', 'b9114', 'b910D', 'b910E',
     'b90C3', 'b90C4', 'b911A', 'b9119', 'b9113', 'b65C5', 'b972E', 'b9705', 'b90C8', 'b90BE']
W = ['w90B2', 'w90B0', 'w90B4', 'w90AC', 'w90AE', 'w9104', 'w9106']


def state():
    s = {'f85E4': RNG.choice([RNG.uniform(-20, 400), 0.0, 60.0]), 'f90E0': RNG.choice([RNG.uniform(-50, 110), -41.0]),
         'f90E4': RNG.choice([RNG.uniform(-50, 60), -45.0]), 'f90E8': RNG.uniform(250, 6500),
         'f90EC': RNG.choice([0.0, 3.9, 4.0, RNG.uniform(0, 160)]), 'f90F0': RNG.choice([RNG.uniform(0, 80), 47.0]),
         'f90A8': RNG.choice([0.0, 1.0, RNG.random(), 0.004]), 'f90A0': RNG.choice([0.0, 6.0, 6.25, 7.0])}
    for k in F:
        s[k] = f32(s[k])
    for k in B:
        s[k] = RNG.choice([0, 1, 1, 2, 3]) if k in ('b5DB5', 'b910D', 'b910E') else RNG.choice([0, 1])
    s['b5E96'] = RNG.choice([0, 0, 0, 1])
    for k in W:
        s[k] = RNG.choice([0, 1, 24, 25, 249, 250, 374, 375, RNG.randrange(0, 600), 0xFFFF, 0x8000])
    return s


def load(rom, s):
    e = new(rom)
    for k, v in s.items():
        a = R(int(k[1:], 16))
        if k[0] == 'f':
            e.ram_f32(a, v)
        elif k[0] == 'b':
            e.ram_u8(a, v)
        else:
            e.ram_u16(a, v)
    e.ram_f32(R(0x36C8), 0.0)
    return e


def read(e, s):
    o = {}
    for k in s:
        a = R(int(k[1:], 16))
        o[k] = e.read_f32(a) if k[0] == 'f' else e.read_u8(a) if k[0] == 'b' else e.read_u16(a)
    for a in (0x90F4, 0x90F8, 0x90FC):
        o[f'f{a:04X}'] = e.read_f32(R(a))
    o['f36C8'] = e.read_f32(R(0x36C8))
    return o


def hyst(prev, on, off):
    """1 when on, else 0 when off, else kept."""
    return 1 if on else 0 if off else prev


def m_060ECC(rom, s):
    o = dict(s)
    b5 = s['b5DB5']
    if b5 == 1:
        pr = (0x0AF630, 0x0AF644)
    elif b5 == 2:
        pr = (0x0AF658, 0x0AF66C)
    elif b5 == 3:
        pr = (0x0AF680, 0x0AF694)
    elif s['b5DB8'] == 0:
        pr = (0x0AF630, 0x0AF644)
    else:
        pr = (0x0AF680, 0x0AF694)
    st, cl = lut(rom, pr[0], s['f90E8']), lut(rom, pr[1], s['f90E8'])
    o['f90F4'], o['f90F8'] = st, cl
    tq = s['f85E4']
    o['b9116'] = hyst(s['b9116'], st > tq, not (cl > tq))
    o['b9117'] = hyst(s['b9117'], kf(rom, 0x0D9B34) > s['f90F0'], not (kf(rom, 0x0D9B38) > s['f90F0']))
    v = lut(rom, 0x0AF6A8, s['f90EC'])
    o['f90FC'] = v
    o['b9118'] = hyst(s['b9118'], v > s['f90E4'], not (rz(v + kf(rom, 0x0D9B3C)) > s['f90E4']))
    if s['b65F6'] == 1:
        o['b9115'] = 0
    elif s['b9121'] == 0 and s['b9114'] == 0:
        o['b9115'] = 1
    r6 = 1 if o['b9118'] == 1 or ((s['b910D'] == 2 or s['b910E'] == 2) and o['b9115'] == 1) else 0
    if kf(rom, 0x0D9B30) > s['f90E0'] or o['b9116'] != 1 or o['b9117'] != 1 or s['b5E96'] != 0:
        o['w90B2'], o['b90C8'] = 0, 0
    elif r6 == 1:
        o['w90B2'], o['b90C8'] = 0, 1
    elif s['b90C3'] == 1 or s['w90B2'] != 0:
        o['w90B2'], o['b90C8'] = inc16(s['w90B2']), 0
    else:
        o['w90B2'], o['b90C8'] = 0, 1
    return o


def m_0610E6(rom, s):
    o = dict(s)
    c4 = 0
    if sx16(s['w90B2']) >= sx16(kw(rom, 0x0D9AD8)):
        if kf(rom, 0x0D9B2C) > s['f90EC'] or not (sx16(s['w90B0']) >= 1):
            c4 = 1 if sx16(s['w90B4']) >= sx16(kw(rom, 0x0D9ADA)) else 0
    o['b90C4'] = c4
    return o


def m_061120(rom, s):
    o = dict(s)
    if s['b90C4'] == 0 and s['b911A'] == 1:
        o['w90B4'] = 0
    else:
        o['w90B4'] = inc16(s['w90B4'])
    o['b911A'] = s['b90C4']
    return o


def m_060E50(rom, s):
    o = dict(s)
    if s['b90C4'] == 1:
        o['w90B0'] = 0
    elif s['b65C5'] == 1 and s['b9119'] == 0 and s['b9113'] == 1:     # 0x022CF4: byte [65C5] == 1
        o['w90B0'] = kw(rom, 0x0D9AD4)
    elif s['b65C5'] == 1 and s['b9119'] == 1 and s['b9113'] == 0:
        o['w90B0'] = kw(rom, 0x0D9AD6)
    elif s['w90B0'] != 0:
        o['w90B0'] = (s['w90B0'] - 1) & 0xFFFF
    o['b9119'] = s['b9113']
    return o


def m_06114E(rom, s):
    o = dict(s)
    m = rom[0x0D9AC4]
    if s['b972E'] != 0 or s['b9705'] != 0:
        be = 0
    elif m < 1 or m > 4:
        be = 1 if s['b90C4'] == 1 else 0
    elif m == 1:
        be = 1
    elif m == 3:
        be = 1 if s['b9113'] == 1 else 0
    elif m == 4:
        be = 1 if s['b9113'] == 0 else 0
    else:
        be = 0
    o['b90BE'] = be
    r = s['f90A8']
    r = rz(r + kf(rom, 0x0D9B40)) if be == 0 else rz(r - kf(rom, 0x0D9B44))
    o['f90A8'] = clamp(r, 0.0, 1.0)
    return o


def m_0611EC(rom, s):
    o = dict(s)
    o['b90C3'] = 1 if kf(rom, 0x0D9B1C) > s['f90A0'] else 0
    t = kw(rom, 0x0D9AD0)
    up = (sx16(s['w90AE']) >= t and not (sx16(s['w9106']) >= t)) or \
         (not (sx16(s['w90AE']) >= t) and sx16(s['w90AC']) >= t and not (sx16(s['w9104']) >= t)) or \
         (sx16(s['w90AE']) >= t and sx16(s['w9106']) >= t and sx16(s['w90AC']) >= t and not (sx16(s['w9104']) >= t))
    o['f36C8'] = 1.0 if up else 0.0
    o['w9106'], o['w9104'] = s['w90AE'], s['w90AC']
    return o


CHAIN = [('C1', 0x060ECC, m_060ECC, 'condition and dwell [90B2], bytes [9115]..[9118], [90C8], [90F4] [90F8] [90FC]'),
         ('C2', 0x0610E6, m_0610E6, 'arm [90C4] = dwell >= 250 and (speed < 4 or edge timer [90B0] == 0) and lockout >= 375'),
         ('C3', 0x061120, m_061120, 'lockout [90B4]: +1 every pass, 0 on the falling edge of [90C4]'),
         ('C4', 0x060E50, m_060E50, 'edge timer [90B0] (only while [65C5] == 1): 375 on a rising edge of [65C0], 250 on a falling one, -1 per pass, 0 while armed'),
         ('C5', 0x06114E, m_06114E, 'ratio [90A8] -0.008 per pass while [90BE] = [90C4] (no fault byte), else +0.008, in [0, 1]'),
         ('C6', 0x0611EC, m_0611EC, 'start permission [90C3] = ([90A0] < 6.25), the [36C8] crossing count')]
for tag, entry, model, text in CHAIN:
    bad = 0
    first = None
    for k in ROMS:
        for _ in range(300):
            s = state()
            e = load(ROMS[k], s)
            e.call(entry)
            CALLS[0] += 1
            o = read(e, s)
            m = model(ROMS[k], s)
            m.setdefault('f36C8', 0.0)
            keys = [x for x in m if x in o]
            if any(o[x] != m[x] for x in keys):
                bad += 1
                first = first or (k, s, {x: (o[x], m[x]) for x in keys if o[x] != m[x]})
    report(tag, bad == 0, f'0x{entry:06X} {text}: model matches in {900 - bad} of 900 random states'
           + (f'; first mismatch {first}' if first else ''))

# ------------------------------------------------------------------------------------------------ M mode byte
okm = True
for m in (1, 2, 3, 4, 7):
    b = bytearray(ROM)
    b[0x0D9AC4] = m
    b = bytes(b)
    for _ in range(100):
        s = state()
        e = load(b, s)
        e.call(0x06114E)
        CALLS[0] += 1
        o = read(e, s)
        mm = m_06114E(b, s)
        okm &= o['b90BE'] == mm['b90BE'] and o['f90A8'] == mm['f90A8']
report('M1', okm, '0x06114E on copies with the mode byte 0x0D9AC4 = 1 (always Cruise), 2 (never), 3 ([65C0] == 1), '
       '4 ([65C0] == 0), 7 (as 0: the arm [90C4]) matches the model; shipped is 0, so the arm decides')


# ------------------------------------------------------------------------------------------------ H highway runs
def highway(rom, rpm, tq, maf, spd, passes=700, edge_at=None, init=False, ratio=1.0):
    e = new(rom)
    for a, v in ((0x6350, 90.0), (0x6364, 30.0), (0x6624, rpm), (0x63C4, maf), (0x65FC, spd), (0x85E4, tq)):
        e.ram_f32(R(a), v)
    for a in (0x65BD, 0x85D7, 0x726C, 0x65F6, 0x5E96, 0x5DB5, 0x5DB8, 0x9704, 0x9705, 0x972E):
        e.ram_u8(R(a), 0)
    e.ram_u8(R(0x65C0), 1)
    e.ram_u8(R(0x65C5), 1 if edge_at is not None else 0)
    e.ram_f32(R(0x90A8), ratio)
    if init:
        e.call(0x06081C)                       # the power-on init (from 0x047C40)
        CALLS[0] += 1
    first0 = None
    trace = []
    for p in range(passes):
        if edge_at is not None and p == edge_at:
            e.ram_u8(R(0x65C0), 0)
        e.call(0x060568)
        CALLS[0] += 1
        if first0 is None and e.read_f32(R(0x90A8)) == 0.0:
            first0 = p + 1
        trace.append(e.read_f32(R(0x90A8)))
    highway.trace = trace
    return first0, e.read_f32(R(0x90A8)), e.read_u16(R(0x90B2)), e.read_u8(R(0x90C4))


rows = []
okh = True
for rpm, tq, maf, spd, want in ((2000.0, 60.0, 20.0, 80.0, True), (2800.0, 40.0, 30.0, 110.0, True),
                                (3000.0, 20.0, 30.0, 115.0, True), (3000.0, 30.0, 30.0, 115.0, False),
                                (3300.0, 0.0, 30.0, 125.0, False), (2800.0, 40.0, 47.0, 110.0, False),
                                (2800.0, 60.0, 30.0, 110.0, False)):
    r = highway(ROM, rpm, tq, maf, spd)
    okh &= (r[0] is not None) == want
    rows.append(f'{rpm:.0f} rpm / torque {tq:.0f} / MAF {maf:.0f} -> ratio 0 at pass {r[0]} (end {r[1]:.3f})')
r_edge = highway(ROM, 2800.0, 40.0, 30.0, 110.0, passes=900, edge_at=300)
report('H1', okh and r_edge[0] is not None and r_edge[0] > highway(ROM, 2800.0, 40.0, 30.0, 110.0)[0],
       'the parent 0x060568 pass after pass from ratio 1.0 (Non-Cruise), reset RAM: ' + '; '.join(rows)
       + f'; with [65C5] = 1, a falling edge of [65C0] at pass 300 (before the arm) delays it to pass {r_edge[0]} (edge timer 250 while moving)')

# power-on: RAM is zeroed by DMA (item 117), so the ratio starts at 0 = Cruise; the init 0x06081C sets the arm
e0 = new(ROM)
e0.call(0x06081C)
CALLS[0] += 1
ini = (e0.read_u16(R(0x90B2)), e0.read_u16(R(0x90B4)), e0.read_u8(R(0x90C4)), e0.read_u8(R(0x90C3)))
a = highway(ROM, 800.0, 60.0, 5.0, 0.0, passes=200, init=True, ratio=0.0)
ta = list(highway.trace)
b = highway(ROM, 3300.0, 60.0, 30.0, 0.0, passes=200, init=True, ratio=0.0)
tb = list(highway.trace)
report('H2', ini == (0xFFFF, 0xFFFF, 1, 1) and max(ta) == 0.0 and tb[0] > 0.0 and 1.0 in tb and tb.index(1.0) + 1 == 126,
       f'power-on: the init 0x06081C sets dwell [90B2] = lockout [90B4] = 0xFFFF and arm [90C4] = [90C3] = 1 ({ini}); '
       f'with the zeroed ratio, 800 rpm / torque 60 / MAF 5 / stopped stays Cruise (max ratio {max(ta)} over 200 passes); '
       f'3300 rpm drops the arm on the first pass and the ratio reaches 1.0 (Non-Cruise) at pass '
       f'{tb.index(1.0) + 1 if 1.0 in tb else None}')

# ------------------------------------------------------------------------------------------------ N negative control
neg = bytearray(ROM)
dp = struct.unpack('>I', ROM[0x0AF630 + 8:0x0AF630 + 12])[0]
t = D.read_table(ROM, 0x0AF630)
sc = t['scale'] or 1.0
for i in range(16):
    raw = struct.unpack('>H', ROM[dp + 2 * i:dp + 2 * i + 2])[0]
    neg[dp + 2 * i:dp + 2 * i + 2] = struct.pack('>H', min(0xFFFF, raw + int(round(100 / sc))))
neg = bytes(neg)
diff = 0
for _ in range(300):
    s = state()
    s['b5DB5'] = 1
    e = load(neg, s)
    e.call(0x060ECC)
    CALLS[0] += 1
    o, m = read(e, s), m_060ECC(ROM, s)
    diff += o['b9116'] != m['b9116'] or o['f90F4'] != m['f90F4']
report('N1', diff > 100, f'negative control: 0x060ECC on a copy with the SET curve 0x0AF630 raised by 100 against the '
       f'shipped model: {diff} of 300 states differ')

print(f'{CALLS[0]} emulated calls; ' + ('all checks PASS' if not FAILS else f'FAILED: {FAILS}'))
sys.exit(1 if FAILS else 0)
