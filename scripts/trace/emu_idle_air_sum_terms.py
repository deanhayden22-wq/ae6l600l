#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/idle_air_sum_terms_trace.txt -- the four idle-air SUM terms of item 130
that were never decoded: [8A14] (0x052644 + 0x052BCE), [8AFC] (0x053ED8), [8B30] (0x054640 + 0x05456E + 0x054260)
and [8B5C] (0x054852, reset 0x054A5A).

    python3 scripts/trace/emu_idle_air_sum_terms.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

The ROM code runs in scripts/sh2e_emu.py and is compared with a Python model written from the bytes.  Constants the
model uses are typed in (K) and checked against the bytes in section I.  Floats are compared within 4 ulp (the chip
rounds toward zero, the model in double); bytes, words and branch choices exactly.  The table lookups of the model
are the ROM wrappers 0x0BE830 / 0x0BE8E4 run on their own (their contract is item 107's) -- the model is about what
each function does around them.

Stubs: 0x00317C / 0x003190 (interrupt mask raise / restore: write SR only).

  I  identity: every function here is byte-identical in the three bins; K against the bytes
  A  0x053ED8 ([8AFC]) against the model, random state, three bins; A2 its bound from the tables
  B  0x054852 ([8B5C]) against the model; B2 a run: it builds only at <= 4 km/h and decays when faster; B3 0x054A5A
  C  0x054640 (the [8B28] sample, gate [8B1C]); D 0x05456E (the stored reference); E 0x054260 ([8B30])
  F  the three in task-9 order over long runs: the range of [8B30]; it holds while [8B1C] = 0
  G  0x052644 (the learning permit [8A20]); H 0x052BCE ([8A14]); H2 a run: the range of [8A14]
  N  negative control: a one-byte change of a threshold in a ROM copy must make a comparison fail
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
CHECKS = [0]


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


def pack(v):
    v &= 0xFF
    return (v << 8) | (~v & 0xFF)


# ------------------------------------------------------------------ constants, typed in from the bytes
K = {
    # 0x053ED8
    'K8B0C_A': (0x0D66F8, 'f', 1.0), 'K8B0C_B': (0x0D66FC, 'f', 1.0), 'K8B0C_C': (0x0D6700, 'f', 1.0),
    'K8B0C_D': (0x0D6704, 'f', 1.0), 'K8B0C_E': (0x0D6708, 'f', 1.0),
    'LAG_FAST': (0x0D66F0, 'f', 0.5), 'LAG_SLOW': (0x0D66F4, 'f', 0.0625), 'SUM_OPT': (0x0D6184, 'B', 0x5A),
    # 0x054852
    'DEC_HOLD': (0x0D670C, 'f', 0.005), 'DEC_SLOW': (0x0D6710, 'f', 0.01), 'DEC_FAST': (0x0D6714, 'f', 1.0),
    'GAIN_POS': (0x0D6718, 'f', 0.7), 'GAIN_NEG': (0x0D671C, 'f', 2.0),
    'SPD_ON': (0x0D6720, 'f', 4.0), 'SPD_OFF': (0x0D6724, 'f', 5.0), 'CNT_MIN': (0x0D6185, 'B', 8),
    # 0x054640
    'RUN_MIN': (0x0D61BC, 'H', 937), 'MAF_HI': (0x0D6284, 'f', 10.0), 'MAF_LO': (0x0D6288, 'f', 1.8),
    'ECT_MIN_S': (0x0D628C, 'f', -30.0), 'RPM_MAX': (0x0D6290, 'f', 3000.0), 'PLATE_MAX': (0x0D6294, 'f', 0.001),
    'DPLATE_MAX': (0x0D6298, 'f', 0.1), 'K_MAF': (0x0D629C, 'f', 0.25), 'K_COLD': (0x0D62A0, 'f', 1.0),
    'K_DEM': (0x0D62A4, 'f', 0.25), 'SAMPLE_N': (0x0D61BA, 'H', 60),
    # 0x05456E / 0x054260
    'FB_SPLIT': (0x0D62A8, 'f', 0.1), 'STABLE_N': (0x0D61BE, 'H', 125),
    'E_DN': (0x0D62AC, 'f', -0.5), 'E_UP': (0x0D62B0, 'f', 0.3), 'S_DN': (0x0D62B4, 'f', -1.25),
    'S_UP': (0x0D62B8, 'f', 0.7), 'STEP_UP': (0x0D62BC, 'f', 0.0008), 'DECAY_N': (0x0D62C0, 'f', 0.0002),
    'STEP_DN': (0x0D62C4, 'f', 0.0008), 'DECAY_P': (0x0D62C8, 'f', 0.0002), 'I_HI': (0x0D62CC, 'f', 1.8),
    'I_LO1': (0x0D62D0, 'f', 0.0), 'I_LO0': (0x0D62D4, 'f', -1.8), 'J_DN': (0x0D62D8, 'f', -0.5),
    'J_UP': (0x0D62DC, 'f', 0.5), 'J_GAIN': (0x0D62E0, 'f', 1.0), 'J_DECN': (0x0D62E4, 'f', 0.0002),
    'J_DECP': (0x0D62E8, 'f', 0.0002), 'J_LO1': (0x0D62EC, 'f', 0.0), 'J_LO0': (0x0D62F0, 'f', 0.0),
    'J_HI': (0x0D62F4, 'f', 0.5),
    # 0x052644
    'CLOCK_SAMPLE': (0x0D6218, 'H', 8), 'ECT_MIN_L': (0x0D65A4, 'f', 70.0), 'ERR_LO': (0x0D65A8, 'f', -35.2),
    'ERR_HI': (0x0D65AC, 'f', 35.2), 'X73_LO': (0x0D65B0, 'f', -0.05), 'X73_HI': (0x0D65B4, 'f', 0.05),
    'PLATE_L': (0x0D65B8, 'f', 0.001), 'DPLATE_L': (0x0D65BC, 'f', 0.1), 'DEM_MIN': (0x0D65C4, 'f', 0.0),
    'OPT_750': (0x0D64FC, 'f', 750.0), 'N_8A2E': (0x0D6240, 'H', 0), 'OPT_D6504': (0x0D6504, 'f', 0.0),
    'N_8A30_0': (0x0D6242, 'H', 0), 'N_8A30_1': (0x0D6244, 'H', 0), 'DD_MAX': (0x0D6644, 'f', 10000.0),
    'ARM_N': (0x0D623E, 'H', 125), 'FLOOR_N': (0x0D6246, 'H', 8192),
    # 0x052BCE
    'COLD': (0x0D65C0, 'f', -40.0), 'FB_HI': (0x0D65C8, 'f', 0.1), 'FB_LO': (0x0D65CC, 'f', -0.1),
    'STEP_P': (0x0D65D0, 'f', 0.08), 'STEP_M': (0x0D65D4, 'f', 0.08), 'VOTE_N': (0x0D6248, 'H', 250),
    'C2_LO1': (0x0D65D8, 'f', -0.6), 'C2_HI1': (0x0D65DC, 'f', 0.6), 'C2_LO0': (0x0D65E8, 'f', -0.6),
    'C2_HI0': (0x0D65EC, 'f', 6.0), 'C3_LO1': (0x0D65F8, 'f', -1.0), 'C3_HI1': (0x0D6604, 'f', 1.0),
    'C3_LO0': (0x0D6610, 'f', -1.0), 'C3_HI0': (0x0D6618, 'f', 6.0), 'C4_LO1': (0x0D65FC, 'f', -1.0),
    'C4_HI1': (0x0D6608, 'f', 1.0), 'C4_LO0': (0x0D6614, 'f', -1.0), 'C4_HI0': (0x0D661C, 'f', 6.0),
    'C1_LO': (0x0D6600, 'f', -1.0), 'C1_HI': (0x0D660C, 'f', 1.0),
}


def kv(name, rom=ROM):
    a, t, _ = K[name]
    n = {'f': 4, 'H': 2, 'B': 1}[t]
    return struct.unpack('>' + t, rom[a:a + n])[0]


def C(name):
    """The model uses the value in the bytes; I2 checks it against the typed value."""
    return kv(name)


EPS1 = struct.unpack('>f', bytes.fromhex('3B960000'))[0]      # 0.004577637, pools 0x052A9C 0x0547E4 0x054080
EPS2 = struct.unpack('>f', bytes.fromhex('39F00000'))[0]      # 0.000457763, pool 0x052AA8

FUNCS = [(0x01CF3A, 0x01CF46), (0x021016, 0x021026), (0x022CF4, 0x022CFE), (0x023E48, 0x023E52),
         (0x0297B0, 0x0297C0), (0x029824, 0x029828), (0x0298C8, 0x0298D8), (0x029B40, 0x029B50),
         (0x052644, 0x052BCE), (0x052BCE, 0x052E62), (0x053ED8, 0x05401C), (0x054260, 0x05456E),
         (0x05456E, 0x0545E8), (0x054640, 0x05478C), (0x054852, 0x0549D4), (0x054A5A, 0x054A96),
         (0x0BDBCC, 0x0BDC0E), (0x0BE554, 0x0BE568), (0x0BE56C, 0x0BE586), (0x0BE608, 0x0BE626),
         (0x0BE830, 0x0BE85E), (0x0BE8E4, 0x0BE914), (0x0BE960, 0x0BE980), (0x0BE980, 0x0BE98E),
         (0x0BE9A0, 0x0BE9B0), (0x0BEA40, 0x0BEA68), (0x0BEAB0, 0x0BEAB8)]
TABLES = [0x0AF0E4, 0x0AF020, 0x0AF03C, 0x0AF058, 0x0AF074, 0x0AEFE4, 0x0AEFF0, 0x0AEFFC]


class Rig(E.Emu):
    def __init__(self, rom):
        super().__init__(rom)
        self.init[:] = b'\x01' * len(self.init)
        self.stub(0x00317C, r0=0)
        self.stub(0x003190, r0=0)

    def go(self, entry, **kw):
        self.steps = 0
        self.writes.clear()
        r = self.call(entry, **kw)
        CHECKS[0] += 1
        return r

    def u8(self, a): return self.read(a, 1)
    def u16(self, a): return self.read(a, 2)
    def f(self, a): return self.read_f32(a)


LUTRIG = {}


def lut(rom_key, rec, x, y=None):
    """The ROM's own lookup wrapper (item 107 contract), run alone."""
    e = LUTRIG.get(rom_key)
    if e is None:
        e = LUTRIG[rom_key] = Rig(ROMS[rom_key])
    if y is None:
        e.call(0x0BE830, regs={4: rec}, fregs={4: x})
    else:
        e.call(0x0BE8E4, regs={4: rec}, fregs={4: x, 5: y})
    return e.fr(0)


def fmax(a, b): return a if a > b else b      # 0x0BE960: fr4 if fr4 > fr5 else fr5
def fmin(a, b): return a if b > a else b      # 0x0BE970: fr4 if fr5 > fr4 else fr5


def clamp_range(x, lo, hi):                   # 0x0BE56C
    if not (x > lo):
        return lo
    return x if hi > x else hi


def lag(a, b, k, eps):                        # 0x0BEA40
    d = rz(b - a)                              # 0BEA4C fsub fr4,fr5
    km = rz(1.0 - k)                           # 0BEA50
    r = rz(a + km * d)                         # 0BEA54 fmac: one rounding
    return a if eps > abs(rz(a - r)) else r


def outside(x, c, h):                         # 0x0BE608
    return 1 if (c - h) > x or x > (c + h) else 0


def sat16(x): return min(x + 1, 0xFFFF)
def sat8(x): return min(x + 1, 0xFF)


def rnd_f(lo, hi):
    return f32(RNG.uniform(lo, hi))


def pick(*vals):
    return RNG.choice(vals)


# ================================================================== I identity
def sec_I():
    same = all(ROMS[k][a:b] == ROM[a:b] for k in ROMS for a, b in FUNCS)
    report('I1', same, f'{len(FUNCS)} function bodies byte-identical in {", ".join(ROMS)}')
    bad = sorted(set(n for n in K for k in ROMS
                     if abs(kv(n, ROMS[k]) - K[n][2]) > abs(K[n][2]) * 2 ** -23))
    report('I2', not bad, f'{len(K)} typed constants equal the bytes (to the last bit of f32) in all three bins' + (f'; differ: {bad}' if bad else ''))
    tab = all(ROMS[k][t:t + 32] == ROM[t:t + 32] for k in ROMS for t in TABLES)
    sys.path.insert(0, os.path.join(REPO, 'scripts'))
    import desc_types as D
    sametab = True
    for t in TABLES:
        vals = [D.read_table(ROMS[k], t) for k in ROMS]
        sametab &= all(str(v) == str(vals[0]) for v in vals)
    report('I3', tab and sametab, f'the {len(TABLES)} table records and their data are the same in the three bins')


# ================================================================== A  0x053ED8 -> [8AFC]
def model_8AFC(rk, s):
    state, ect, cg, t_int, ramp = s['8970'], s['ect'], s['6354'], s['7FBC'], s['8000']
    s4 = 1 if s['65C5'] == 1 else 0
    s8 = 1 if s['67FC'] == 1 else 0
    s12 = 0 if s['647C'] == 1 else 2
    o = {}
    o['8B08'] = lut(rk, 0x0AF0E4, ect, cg)
    st = state in (4, 7, 8)
    if s4:
        if s['65C0'] == 1:
            k = C('K8B0C_A') if st else 1.0
        else:
            k = C('K8B0C_C') if st else C('K8B0C_B')
    else:
        k = C('K8B0C_E') if st else C('K8B0C_D')
    o['8B0C'] = k
    x = rz(t_int + ramp) if ROMS[rk][0x0D6184] == 0x5A else t_int
    o['8B10'] = x
    if s['8E7E'] == 1:
        rec = 0x0AF020 if s12 else 0x0AF058
    else:
        rec = 0x0AF03C if s12 else 0x0AF074
    o['rec'] = rec
    o['8B04'] = lut(rk, rec, x, s['895C'])
    o['8B00'] = rz(rz(o['8B04'] * o['8B08']) * k)
    prev = s['8AFC']
    if o['8B00'] > prev:
        o['8AFC'] = o['8B00']
    else:
        kk = C('LAG_SLOW') if s8 else C('LAG_FAST')
        o['8AFC'] = lag(o['8B00'], prev, kk, EPS1)
    return o


def rnd_8AFC_state():
    return {'8970': pick(1, 2, 4, 7, 8, 3), 'ect': rnd_f(-40, 110), '6354': rnd_f(-40, 110),
            '7FBC': pick(0.0, rnd_f(0, 8), rnd_f(0, 25)), '8000': pick(0.0, rnd_f(0, 6)),
            '895C': rnd_f(500, 2000), '65C5': pick(1, 1, 0), '67FC': pick(0, 1), '647C': pick(0, 1),
            '65C0': pick(0, 1), '8E7E': pick(0, 1), '8AFC': pick(0.0, rnd_f(0, 3), rnd_f(0, 8))}


def run_8AFC(e, s):
    e.ram_u8(0xFFFF8970, s['8970']); e.ram_f32(0xFFFF6350, s['ect']); e.ram_f32(0xFFFF6354, s['6354'])
    e.ram_f32(0xFFFF7FBC, s['7FBC']); e.ram_f32(0xFFFF8000, s['8000']); e.ram_f32(0xFFFF895C, s['895C'])
    e.ram_u8(0xFFFF65C5, s['65C5']); e.ram_u8(0xFFFF67FC, s['67FC']); e.ram_u8(0xFFFF647C, s['647C'])
    e.ram_u8(0xFFFF65C0, s['65C0']); e.ram_u8(0xFFFF8E7E, s['8E7E']); e.ram_f32(0xFFFF8AFC, s['8AFC'])
    e.go(0x053ED8)
    return {n: e.f(0xFFFF0000 | int(n, 16)) for n in ('8B08', '8B0C', '8B10', '8B04', '8B00', '8AFC')}


def sec_A():
    n = bad = 0
    for rk in ROMS:
        e = Rig(ROMS[rk])
        for _ in range(250):
            s = rnd_8AFC_state()
            m = model_8AFC(rk, s)
            r = run_8AFC(e, s)
            n += 1
            if not all(close(r[x], m[x]) for x in r):
                bad += 1
                if bad < 4:
                    print('   ', rk, s, {x: (r[x], m[x]) for x in r})
    report('A1', bad == 0, f'0x053ED8: [8B08] [8B0C] [8B10] [8B04] [8B00] [8AFC] equal the model in {n} random states')
    # A2 bound: tables
    e = Rig(ROM)
    worst = {}
    for rec in (0x0AF020, 0x0AF03C, 0x0AF058, 0x0AF074):
        worst[rec] = max(lut('20.19c', rec, f32(x / 4.0), f32(y)) for x in range(0, 120) for y in (500, 800, 1200, 2000))
    w8 = {ect: max(lut('20.19c', 0x0AF0E4, f32(ect), f32(c)) for c in range(-40, 121, 5)) for ect in (-40, 0, 40, 80, 110)}
    z = [run_8AFC(e, dict(rnd_8AFC_state(), **{'7FBC': 0.0, '8000': 0.0, '8AFC': 0.0}))['8AFC'] for _ in range(40)]
    warm = max(worst.values()) * w8[80]
    report('A2', all(v == 0.0 for v in z) and w8[80] < 1.001 and max(worst.values()) < 1.9,
           f'with [7FBC] + [8000] = 0 and [8AFC] = 0, [8AFC] stays 0 (40 states); table max '
           + ', '.join(f'{r:06X} {v:.3f}' for r, v in worst.items())
           + f'; coolant factor max {w8[-40]:.2f} at -40 C, {w8[80]:.4f} at 80 C -> warm bound {warm:.3f}')


# ================================================================== B  0x054852 -> [8B5C]
def model_8B5C(rk, s):
    o = dict(s)
    if not (s['spd'] > C('SPD_ON')):
        o['8BD0'] = 1
    elif s['spd'] > C('SPD_OFF'):
        o['8BD0'] = 0
    g = C('GAIN_NEG') if 0.0 > s['6644'] else C('GAIN_POS')
    if s['65C5'] != 1:
        o['8B50'] = 0.0
        o['8B5C'] = 0.0
    elif s['65C0'] == 1 or s['64F5'] == 1:
        o['8B50'] = 0.0
        o['8B5C'] = fmax(rz(s['8B5C'] - C('DEC_FAST')), 0.0)
    elif o['8BD0'] == 0 or s['8BCC'] < C('CNT_MIN'):
        o['8B50'] = 0.0
        o['8B5C'] = fmax(rz(s['8B5C'] - C('DEC_SLOW')), 0.0)
    else:
        t1 = lut(rk, 0x0AEFE4, s['rpm'])
        t2 = lut(rk, 0x0AEFF0, s['rpm'])
        o['8BAC'], o['8BB0'] = t1, t2
        o['8B54'] = rz(s['8B50'] - t1)
        x = rz(rz(s['8BA4'] - t2) + s['8BA8'] * g)      # 05491C fsub, 054922 fmac: one rounding
        o['8B50'] = fmax(x, o['8B54'])
        o['8B58'] = rz(s['6640'] - o['8B50'])
        o['8BB4'] = lut(rk, 0x0AEFFC, o['8B58'])
        o['8B5C'] = fmax(rz(s['8B5C'] - C('DEC_HOLD')), o['8BB4'])
    if s['65C0'] == 0 and s['64F5'] == 0 and o['8BD0'] == 1:
        o['8BCC'] = sat8(s['8BCC'])
    else:
        o['8BCC'] = 0
    o['8BA4'], o['8BA8'] = s['6640'], s['6644']
    return o


B_F = ('8B50', '8B5C', '8BA4', '8BA8')


def rnd_8B5C_state():
    r = rnd_f(600, 3000)
    return {'spd': pick(0.0, rnd_f(0, 4), f32(4.0), rnd_f(4, 5), f32(5.0), rnd_f(5, 80)), 'rpm': r,
            '6640': f32(r + RNG.uniform(-300, 50)), '6644': rnd_f(-200, 200), '65C5': pick(1, 1, 1, 0),
            '65C0': pick(0, 0, 0, 1), '64F5': pick(0, 0, 0, 1), '8BD0': pick(0, 1), '8BCC': pick(0, 7, 8, 9, 200, 255),
            '8B50': rnd_f(-50, 3000), '8B5C': pick(0.0, rnd_f(0, 10)), '8BA4': rnd_f(500, 3000), '8BA8': rnd_f(-200, 200)}


def load_8B5C(e, s):
    e.ram_f32(0xFFFF65FC, s['spd']); e.ram_f32(0xFFFF6624, s['rpm']); e.ram_f32(0xFFFF6640, s['6640'])
    e.ram_f32(0xFFFF6644, s['6644']); e.ram_u8(0xFFFF65C5, s['65C5']); e.ram_u8(0xFFFF65C0, s['65C0'])
    e.ram_u8(0xFFFF64F5, s['64F5']); e.ram_u8(0xFFFF8BD0, s['8BD0']); e.ram_u8(0xFFFF8BCC, s['8BCC'])
    for n in ('8B50', '8B5C', '8BA4', '8BA8'):
        e.ram_f32(0xFFFF0000 | int(n, 16), s[n])


def sec_B():
    n = bad = 0
    for rk in ROMS:
        e = Rig(ROMS[rk])
        for _ in range(300):
            s = rnd_8B5C_state()
            m = model_8B5C(rk, s)
            load_8B5C(e, s)
            e.go(0x054852)
            r = {x: e.f(0xFFFF0000 | int(x, 16)) for x in B_F}
            ok = all(close(r[x], m[x]) for x in B_F) and e.u8(0xFFFF8BD0) == m['8BD0'] and e.u8(0xFFFF8BCC) == m['8BCC']
            n += 1
            if not ok:
                bad += 1
                if bad < 4:
                    print('   ', rk, s, r, {x: m[x] for x in B_F}, e.u8(0xFFFF8BD0), m['8BD0'], e.u8(0xFFFF8BCC), m['8BCC'])
    report('B1', bad == 0, f'0x054852: [8B50] [8B5C] [8BA4] [8BA8] [8BD0] [8BCC] equal the model in {n} random states')
    # B2: a sag at standstill builds [8B5C]; moving off it decays
    e = Rig(ROM)
    s = dict(rnd_8B5C_state(), spd=0.0, **{'65C5': 1, '65C0': 0, '64F5': 0, '8BD0': 1, '8BCC': 0, '8B50': 0.0,
                                           '8B5C': 0.0})
    load_8B5C(e, s)
    peak = 0.0
    for i in range(400):
        rpm = 800.0 - (400.0 if 100 < i < 140 else 0.0)
        e.ram_f32(0xFFFF6624, f32(800.0)); e.ram_f32(0xFFFF6640, f32(rpm)); e.ram_f32(0xFFFF6644, 0.0)
        e.go(0x054852)
        peak = max(peak, e.f(0xFFFF8B5C))
    e.ram_f32(0xFFFF65FC, f32(30.0))
    calls = 0
    while e.f(0xFFFF8B5C) > 0.0 and calls < 5000:
        e.go(0x054852)
        calls += 1
    e2 = Rig(ROM)
    load_8B5C(e2, dict(s, spd=f32(30.0), **{'8B5C': 0.0}))
    mx = 0.0
    for i in range(300):
        e2.ram_f32(0xFFFF6640, f32(RNG.uniform(200, 900))); e2.ram_f32(0xFFFF6644, rnd_f(-300, 300))
        e2.go(0x054852)
        mx = max(mx, e2.f(0xFFFF8B5C))
    report('B2', 0.0 < peak <= 10.0 and calls <= 1001 and mx == 0.0,
           f'a 400-rpm sag at 0 km/h builds [8B5C] to {peak:.3f} (cap 10); at 30 km/h it reaches 0 in {calls} calls; '
           f'300 calls of wild sags at 30 km/h from 0 leave it at {mx}')
    # B3: 0x054A5A zeroes the block while [65F6] == 1
    e = Rig(ROM)
    addrs = [0xFFFF8B50, 0xFFFF8B5C, 0xFFFF8B80, 0xFFFF8B84, 0xFFFF8BC0, 0xFFFF8B88, 0xFFFF8BC4, 0xFFFF8BA4, 0xFFFF8BA8]
    for flag in (1, 0):
        for a in addrs:
            e.ram_f32(a, f32(3.5))
        e.ram_u8(0xFFFF65F6, flag)
        e.go(0x054A5A)
        vals = [e.f(a) for a in addrs]
        if flag == 1:
            z = all(v == 0.0 for v in vals)
        else:
            k = all(v == f32(3.5) for v in vals)
    report('B3', z and k, '0x054A5A: with [65F6] == 1 it zeroes [8B50] [8B5C] [8B80] [8B84] [8B88] [8BA4] [8BA8] '
           '[8BC0] [8BC4]; with [65F6] == 0 it writes nothing')


# ================================================================== C  0x054640, D 0x05456E, E 0x054260
def model_054640(s):
    o = dict(s)
    ok = (s['67EC'] >= C('RUN_MIN') and s['6254'] == 1 and s['9714'] == 0 and not (C('MAF_LO') > s['maf'])
          and not (s['maf'] > C('MAF_HI')) and not (C('ECT_MIN_S') > s['ect']) and not (s['rpm'] > C('RPM_MAX'))
          and C('PLATE_MAX') > s['8434'] and C('DPLATE_MAX') > abs(s['87A4']) and s['9741'] == 0
          and s['8B4E'] == s['5BE3'])
    if ok:
        o['8B4C'] = sat16(s['8B4C'])
        if o['8B4C'] >= C('SAMPLE_N'):
            o['8B1C'] = 1
            o['8B20'] = lag(s['maf'], s['8B20'], C('K_MAF'), EPS1)
            o['8B24'] = fmax(lag(rz(s['87A0'] - s['8A1C'] * C('K_COLD')), s['8B24'], C('K_DEM'), EPS1), 0.0)
            o['8B28'] = rz(o['8B20'] - o['8B24'])
        else:
            o['8B1C'] = 0
    else:
        o['8B1C'] = 0
        o['8B4C'] = 0
    o['8B4E'] = s['5BE3']
    return o


def rnd_C():
    return {'67EC': pick(0, 936, 937, 5000), '6254': pick(1, 1, 0), '9714': pick(0, 0, 0, 1),
            'maf': pick(f32(1.8), f32(10.0), rnd_f(0, 12), rnd_f(1.8, 10)), 'ect': pick(f32(-30.0), rnd_f(-40, 110)),
            'rpm': pick(f32(3000.0), rnd_f(500, 4000)), '8434': pick(0.0, f32(0.001), rnd_f(0, 0.01)),
            '87A4': pick(0.0, rnd_f(-0.2, 0.2)), '9741': pick(0, 0, 0, 1), '5BE3': pick(0, 1),
            '8B4E': pick(0, 1), '8B4C': pick(0, 58, 59, 60, 300, 65535), '8B20': rnd_f(0, 10), '8B24': rnd_f(0, 10),
            '87A0': rnd_f(-2, 10), '8A1C': pick(0.0, rnd_f(-1, 1)), '8B1C': pick(0, 1), '8B28': rnd_f(-5, 5)}


def load_C(e, s):
    e.ram_u16(0xFFFF67EC, s['67EC']); e.ram_u8(0xFFFF6254, s['6254']); e.ram_u8(0xFFFF9714, s['9714'])
    e.ram_f32(0xFFFF63C4, s['maf']); e.ram_f32(0xFFFF6350, s['ect']); e.ram_f32(0xFFFF6624, s['rpm'])
    e.ram_f32(0xFFFF8434, s['8434']); e.ram_f32(0xFFFF87A4, s['87A4']); e.ram_u8(0xFFFF9741, s['9741'])
    e.ram_u8(0xFFFF5BE3, s['5BE3']); e.ram_u8(0xFFFF8B4E, s['8B4E']); e.ram_u16(0xFFFF8B4C, s['8B4C'])
    e.ram_f32(0xFFFF8B20, s['8B20']); e.ram_f32(0xFFFF8B24, s['8B24']); e.ram_f32(0xFFFF87A0, s['87A0'])
    e.ram_f32(0xFFFF8A1C, s['8A1C']); e.ram_u8(0xFFFF8B1C, s['8B1C']); e.ram_f32(0xFFFF8B28, s['8B28'])


def sec_C():
    n = bad = 0
    for rk in ROMS:
        e = Rig(ROMS[rk])
        for _ in range(300):
            s = rnd_C()
            m = model_054640(s)
            load_C(e, s)
            e.go(0x054640)
            ok = (e.u8(0xFFFF8B1C) == m['8B1C'] and e.u16(0xFFFF8B4C) == m['8B4C'] and e.u8(0xFFFF8B4E) == m['8B4E']
                  and all(close(e.f(0xFFFF0000 | int(x, 16)), m[x]) for x in ('8B20', '8B24', '8B28')))
            n += 1
            if not ok:
                bad += 1
                if bad < 4:
                    print('   ', rk, s, e.u8(0xFFFF8B1C), m['8B1C'], e.u16(0xFFFF8B4C), m['8B4C'],
                          [e.f(0xFFFF0000 | int(x, 16)) for x in ('8B20', '8B24', '8B28')],
                          [m[x] for x in ('8B20', '8B24', '8B28')])
    report('C1', bad == 0, f'0x054640: [8B1C] [8B4C] [8B4E] [8B20] [8B24] [8B28] equal the model in {n} random states')


def model_05456E(s):
    o = dict(s)
    if s['8B1C'] == 1 and s['8A20'] == 1:
        if s['5BE3'] == 1:
            o['344C'] = s['8B28']
            o['w3448'] = pack(1)
        else:
            o['3454'] = s['8B28']
            o['w3446'] = pack(1)
        o['8B1D'] = 0
        o['w3444'] = pack(0 if C('FB_SPLIT') > s['8998'] else 1)
    return o


def sec_D():
    n = bad = 0
    for rk in ROMS:
        e = Rig(ROMS[rk])
        for _ in range(200):
            s = {'8B1C': pick(0, 1, 1), '8A20': pick(0, 1, 1), '5BE3': pick(0, 1, 2), '8B28': rnd_f(-5, 5),
                 '8998': pick(f32(0.1), rnd_f(-1, 1)), '344C': rnd_f(-5, 5), '3454': rnd_f(-5, 5),
                 'w3444': pack(pick(0, 1)), 'w3446': pack(pick(0, 1)), 'w3448': pack(pick(0, 1)), '8B1D': pick(0, 1)}
            m = model_05456E(s)
            e.ram_u8(0xFFFF8B1C, s['8B1C']); e.ram_u8(0xFFFF8A20, s['8A20']); e.ram_u8(0xFFFF5BE3, s['5BE3'])
            e.ram_f32(0xFFFF8B28, s['8B28']); e.ram_f32(0xFFFF8998, s['8998']); e.ram_f32(0xFFFF344C, s['344C'])
            e.ram_f32(0xFFFF3454, s['3454']); e.ram_u16(0xFFFF3444, s['w3444']); e.ram_u16(0xFFFF3446, s['w3446'])
            e.ram_u16(0xFFFF3448, s['w3448']); e.ram_u8(0xFFFF8B1D, s['8B1D'])
            e.go(0x05456E)
            ok = (e.f(0xFFFF344C) == m['344C'] and e.f(0xFFFF3454) == m['3454'] and e.u16(0xFFFF3444) == m['w3444']
                  and e.u16(0xFFFF3446) == m['w3446'] and e.u16(0xFFFF3448) == m['w3448']
                  and e.u8(0xFFFF8B1D) == m['8B1D'])
            n += 1
            bad += not ok
    report('D1', bad == 0, f'0x05456E: stored references [344C] / [3454], flags [3444] [3446] [3448], [8B1D] equal the '
           f'model in {n} random states')


def model_054260(s):
    o = dict(s)
    cur = (s['5BE3'], s['65BF'], s['65C6'], s['65C7'], s['65C8'], s['65C9'])
    o['8B4A'] = sat16(s['8B4A']) if cur == s['prev'] else 0
    if s['3444'] == 1:
        o['8B3C'], o['8B40'] = C('I_LO1'), C('J_LO1')
    else:
        o['8B3C'], o['8B40'] = C('I_LO0'), C('J_LO0')
    o['prev'] = cur
    if s['8B1C'] != 1 or o['8B4A'] == 0 or o['8B4A'] < C('STABLE_N'):
        return o
    r14 = s['5BE3']
    if r14 == 1 and s['3448'] == 1:
        o['8B38'] = rz(s['344C'] - s['8B28'])
    elif r14 == 0 and s['3446'] == 1:
        o['8B38'] = rz(s['3454'] - s['8B28'])
    else:
        return o
    e, sm, i, j = o['8B38'], s['8B30'], s['8B2C'], s['8B34']
    if not (C('E_UP') > e) and C('S_UP') > sm:
        i = rz(i + C('STEP_UP'))
    elif not (e > C('E_DN')) and sm > C('S_DN'):
        i = rz(i - C('STEP_DN'))
    elif 0.0 > s['8B2C']:
        i = fmin(rz(i + C('DECAY_N')), 0.0)
    else:
        i = fmax(rz(i - C('DECAY_P')), 0.0)
    o['8B2C'] = clamp_range(i, o['8B3C'], C('I_HI'))
    if s['8B1D'] == 0:
        if not (C('J_UP') > e):
            x = fmax(rz(rz(e - C('J_UP')) * C('J_GAIN')), j)
            o['8B1D'] = 1
        elif not (e > C('J_DN')):
            x = fmin(rz(rz(e - C('J_DN')) * C('J_GAIN')), j)
            o['8B1D'] = 1
        elif 0.0 > j:
            x = fmin(rz(j + C('J_DECN')), 0.0)
        else:
            x = fmax(rz(j - C('J_DECP')), 0.0)
        o['8B34'] = clamp_range(x, o['8B40'], C('J_HI'))
    o['8B30'] = rz(o['8B2C'] + o['8B34'])
    return o


LOADS = (0xFFFF5BE3, 0xFFFF65BF, 0xFFFF65C6, 0xFFFF65C7, 0xFFFF65C8, 0xFFFF65C9)
E_F = ('8B2C', '8B30', '8B34', '8B38', '8B3C', '8B40')


def rnd_E():
    cur = tuple(pick(0, 1) for _ in range(6))
    prev = cur if RNG.random() < 0.8 else tuple(pick(0, 1) for _ in range(6))
    return {'5BE3': cur[0], '65BF': cur[1], '65C6': cur[2], '65C7': cur[3], '65C8': cur[4], '65C9': cur[5],
            'prev': prev, '8B4A': pick(0, 123, 124, 125, 500, 65535), '3444': pick(0, 1), '3446': pick(0, 1, 1),
            '3448': pick(0, 1, 1), '8B1C': pick(1, 1, 0), '344C': rnd_f(-3, 3), '3454': rnd_f(-3, 3),
            '8B28': rnd_f(-3, 3), '8B2C': pick(0.0, rnd_f(-1.8, 1.8)), '8B34': pick(0.0, rnd_f(0, 0.5)),
            '8B30': pick(f32(0.7), f32(-1.25), rnd_f(-2, 2)), '8B1D': pick(0, 1), '8B38': rnd_f(-3, 3)}


def load_E(e, s):
    for a, v in zip(LOADS, (s['5BE3'], s['65BF'], s['65C6'], s['65C7'], s['65C8'], s['65C9'])):
        e.ram_u8(a, v)
    for i, v in enumerate(s['prev']):
        e.ram_u8(0xFFFF8B44 + i, v)
    e.ram_u16(0xFFFF8B4A, s['8B4A'])
    e.ram_u16(0xFFFF3444, pack(s['3444'])); e.ram_u16(0xFFFF3446, pack(s['3446'])); e.ram_u16(0xFFFF3448, pack(s['3448']))
    e.ram_u8(0xFFFF8B1C, s['8B1C']); e.ram_f32(0xFFFF344C, s['344C']); e.ram_f32(0xFFFF3454, s['3454'])
    e.ram_u8(0xFFFF8B1D, s['8B1D'])
    for n in ('8B28', '8B2C', '8B34', '8B30', '8B38'):
        e.ram_f32(0xFFFF0000 | int(n, 16), s[n])


def sec_E():
    n = bad = 0
    for rk in ROMS:
        e = Rig(ROMS[rk])
        for _ in range(400):
            s = rnd_E()
            m = model_054260(s)
            load_E(e, s)
            e.go(0x054260)
            ok = (all(close(e.f(0xFFFF0000 | int(x, 16)), m[x]) for x in E_F) and e.u16(0xFFFF8B4A) == m['8B4A']
                  and e.u8(0xFFFF8B1D) == m['8B1D'] and tuple(e.u8(0xFFFF8B44 + i) for i in range(6)) == m['prev'])
            n += 1
            if not ok:
                bad += 1
                if bad < 4:
                    print('   ', rk, s, [e.f(0xFFFF0000 | int(x, 16)) for x in E_F], [m[x] for x in E_F],
                          e.u16(0xFFFF8B4A), m['8B4A'], e.u8(0xFFFF8B1D), m['8B1D'])
    report('E1', bad == 0, f'0x054260: [8B2C] [8B30] [8B34] [8B38] [8B3C] [8B40] [8B4A] [8B1D] and the six copies equal '
           f'the model in {n} random states')


# ================================================================== F  the [8B30] chain over runs
def chain_pass(e, maf, dem, a20, fb=0.0):
    e.ram_f32(0xFFFF63C4, f32(maf)); e.ram_f32(0xFFFF87A0, f32(dem)); e.ram_u8(0xFFFF8A20, a20)
    e.ram_f32(0xFFFF8998, f32(fb))
    e.go(0x054640); e.go(0x05456E); e.go(0x054260)


def chain_rig(three444):
    e = Rig(ROM)
    e.ram_u16(0xFFFF67EC, 5000); e.ram_u8(0xFFFF6254, 1); e.ram_f32(0xFFFF6350, 85.0); e.ram_f32(0xFFFF6624, 800.0)
    e.ram_f32(0xFFFF8434, 0.0); e.ram_f32(0xFFFF87A4, 0.0); e.ram_f32(0xFFFF8A1C, 0.0)
    e.ram_u16(0xFFFF3444, pack(three444)); e.ram_u16(0xFFFF3446, pack(0)); e.ram_u16(0xFFFF3448, pack(0))
    return e


def sec_F():
    lo, hi = 9.0, -9.0
    for three444 in (0, 1):
        for drift in (-6.0, -1.0, 1.0, 6.0):
            e = chain_rig(three444)
            for _ in range(200):                      # learn a reference: measured 4.0, demand 2.0
                chain_pass(e, 4.0, 2.0, 1, fb=0.5 if three444 else -0.5)
            e.ram_u16(0xFFFF3444, pack(three444))
            for _ in range(3000):                     # the air changes, learning not allowed
                chain_pass(e, 4.0, 2.0 + drift, 0, fb=0.5 if three444 else -0.5)
            v = e.f(0xFFFF8B30)
            lo, hi = min(lo, v), max(hi, v)
    e = chain_rig(0)
    for _ in range(200):
        chain_pass(e, 4.0, 2.0, 1)
    for _ in range(3000):
        chain_pass(e, 4.0, 4.0, 0)
    held = e.f(0xFFFF8B30)
    e.ram_u8(0xFFFF6254, 0)                           # throttle open: [8B1C] = 0
    for _ in range(500):
        chain_pass(e, 60.0, 30.0, 0)
    e2 = chain_rig(0)
    for _ in range(200):
        chain_pass(e2, 4.0, 2.0, 1)
    for _ in range(3000):
        chain_pass(e2, 4.0, 2.0, 1)
    report('F1', -1.2512 <= lo and hi <= 1.2012 and e.f(0xFFFF8B30) == held and held != 0.0
           and abs(e2.f(0xFFFF8B30)) < 1e-6,
           f'[8B30] over 8 runs of 3000 passes with the air drifting -6..+6 after a learned reference: {lo:.4f} .. '
           f'{hi:.4f}; it holds {held:.4f} through 500 passes with the throttle open; with learning allowed it stays '
           f'{e2.f(0xFFFF8B30):.2g}')


# ================================================================== G  0x052644 -> [8A20]
def model_052644(s):
    o = dict(s)
    w = s['w8A24']
    if (0xFF - (w & 0xFF) - (w >> 8)) & 0xFF:
        o['w8A24'] = pack(s['8A35'])
    if s['8A36'] == 1:
        o['8A26'] = sat16(s['8A26'])
    if s['8A34'] == 1:
        o['8A32'] = sat16(s['8A32'])
    cur = (s['5BE3'], s['65BF'], s['65C6'], s['65C7'], s['65C8'], s['65C9'])
    o['8A2C'] = sat16(s['8A2C']) if cur == s['prev'] else 0
    if s['8A74'] != 0:
        o['8A2E'] = sat16(s['8A2E'])
    elif s['8A3E'] == 1:
        o['8A2E'] = 0
    else:
        o['8A2E'] = sat16(s['8A2E'])
    o['8A30'] = sat16(s['8A30']) if s['8A3F'] == s['65C0'] else 0
    if s['8912'] == C('CLOCK_SAMPLE'):
        err = rz(s['rpm'] - s['895C'])
        dd = rz(s['8964'] - s['8924'])
        res = 'pass'
        if s['8F24'] == 1:
            res = 'fail'
        elif s['61F4'] & 0x10:
            res = 'clear'
        elif (s['w3440'] >> 8) == 0 and s['3470'] == 1:
            res = 'clear'
        else:
            conds = [s['85D7'] == 1, not (C('ECT_MIN_L') > s['ect']), s['8910'] == 1, not (C('X73_LO') > s['73D8']),
                     C('X73_HI') > s['73D8'], not outside(s['88EC'], 0.0, EPS1), not outside(s['8AFC'], 0.0, EPS1),
                     not outside(s['8BF4'], 0.0, EPS2), s['65BF'] == 0, s['9705'] == 0, s['9741'] == 0,
                     not outside(s['spd'], 0.0, 1.0), o['8A2C'] >= C('STABLE_N'), C('PLATE_L') > s['8434'],
                     C('DPLATE_L') > abs(s['87A4'])]
            if all(conds) and 10000.0 > C('OPT_750') and not (o['8A2E'] >= C('N_8A2E')):
                conds.append(False)
            if all(conds) and s['65C5'] == 1 and outside(C('OPT_D6504'), 0.0, rz(0.1953125)):
                if s['65C0'] == 0 and o['8A30'] >= C('N_8A30_0'):
                    pass
                elif s['65C0'] == 1 and o['8A30'] >= C('N_8A30_1'):
                    pass
                else:
                    conds.append(False)
            if all(conds) and not (C('DD_MAX') > dd):
                conds.append(False)
            if not all(conds):
                res = 'fail'
        inband = not (C('ERR_LO') > err) and C('ERR_HI') > err
        if res == 'pass':
            if s['87A0'] > C('DEM_MIN'):
                o['8A34'] = 0
                if (o['w8A24'] >> 8) == 0:
                    o['8A21'], o['8A36'] = (0, 1) if inband else (1, 0)
                else:
                    o['8A21'], o['8A36'] = 0, 0
            else:
                o['8A21'], o['8A36'] = 0, 0
                o['8A34'] = 1 if inband else 0
        else:
            o['8A21'], o['8A36'], o['8A34'] = 0, 0, 0
            if res == 'clear':
                o['3428'] = o['3430'] = o['3438'] = 0.0
                o['8A1C'] = 0.0
        if o['8A34'] == 0:
            o['8A32'] = 0
        elif o['8A32'] >= C('FLOOR_N'):
            o['w8A24'] = pack(1)
        if o['8A36'] == 1:
            o['8A20'] = 1 if o['8A26'] >= C('ARM_N') else 0
        else:
            o['8A26'] = 0
            o['8A20'] = 0
        o['w3440'] = pack(s['3470'])
    o['prev'] = cur
    o['8A3E'] = s['8A74']
    o['8A3F'] = s['65C0']
    o['8A35'] = o['w8A24'] >> 8
    return o


G_B = ('8A20', '8A21', '8A34', '8A36', '8A35', '8A3E', '8A3F')
G_W = ('8A26', '8A2C', '8A2E', '8A30', '8A32')


def rnd_G():
    good = RNG.random() < 0.6
    cur = tuple(pick(0, 1) for _ in range(6))
    if good:
        cur = (cur[0], 0) + cur[2:]
    s = {'5BE3': cur[0], '65BF': cur[1], '65C6': cur[2], '65C7': cur[3], '65C8': cur[4], '65C9': cur[5],
         'prev': cur if RNG.random() < 0.85 else tuple(pick(0, 1) for _ in range(6)),
         'w8A24': pick(pack(0), pack(0), pack(1), 0x1234), '8A35': pick(0, 1), '8A36': pick(0, 1),
         '8A34': pick(0, 1), '8A26': pick(0, 124, 125, 65535), '8A32': pick(0, 8191, 8192), '8A2C': pick(0, 124, 125, 3000),
         '8A74': pick(0, 1), '8A3E': pick(0, 1), '8A2E': pick(0, 9), '8A3F': pick(0, 1), '65C0': pick(0, 1),
         '8912': pick(8, 8, 8, 3), 'rpm': rnd_f(500, 1500), '895C': rnd_f(700, 900), '8964': rnd_f(-100, 100),
         '8924': pick(0.0, f32(-20000.0)), '8F24': pick(0, 0, 0, 1), '61F4': pick(0, 0, 0, 0, 0x10, 0xEF),
         'w3440': pack(pick(0, 1)), '3470': pick(0, 1, 1), '85D7': pick(1, 1, 1, 0),
         'ect': pick(f32(70.0), rnd_f(60, 100)), '8910': pick(1, 1, 1, 0), '73D8': pick(f32(-0.05), f32(0.05), rnd_f(-0.06, 0.06)),
         '88EC': pick(0.0, 0.0, f32(EPS1), rnd_f(-0.01, 0.01)), '8AFC': pick(0.0, 0.0, rnd_f(0, 0.01)),
         '8BF4': pick(0.0, 0.0, rnd_f(-0.001, 0.001)), '9705': pick(0, 0, 0, 1), '9741': pick(0, 0, 0, 1),
         'spd': pick(0.0, 0.0, f32(1.0), rnd_f(0, 3)), '8434': pick(0.0, 0.0, rnd_f(0, 0.002)),
         '87A4': pick(0.0, rnd_f(-0.15, 0.15)), '87A0': pick(0.0, rnd_f(-1, 5), rnd_f(0, 5)), '65C5': 1,
         '8A20': pick(0, 1), '8A21': pick(0, 1), '3428': rnd_f(-1, 1), '3430': rnd_f(-1, 1), '3438': rnd_f(-1, 1),
         '8A1C': rnd_f(-1, 1)}
    if good:
        s.update({'8F24': 0, '61F4': 0, '85D7': 1, '8910': 1, '9705': 0, '9741': 0, 'w3440': pack(s['3470'])})
    return s


def load_G(e, s):
    for a, v in zip(LOADS, (s['5BE3'], s['65BF'], s['65C6'], s['65C7'], s['65C8'], s['65C9'])):
        e.ram_u8(a, v)
    for i, v in enumerate(s['prev']):
        e.ram_u8(0xFFFF8A37 + i, v)
    e.ram_u16(0xFFFF8A24, s['w8A24']); e.ram_u16(0xFFFF3440, s['w3440'])
    for n in ('8A35', '8A36', '8A34', '8A74', '8A3E', '8A3F', '65C0', '8F24', '61F4', '3470', '85D7', '8910', '9705',
              '9741', '65C5', '8A20', '8A21', '65BF'):
        e.ram_u8(0xFFFF0000 | int(n, 16), s[n])
    for n in ('8A26', '8A32', '8A2C', '8A2E', '8A30', '8912'):
        e.ram_u16(0xFFFF0000 | int(n, 16), s[n] if n != '8A30' else s.get('8A30', 0))
    for n in ('895C', '8964', '8924', '73D8', '88EC', '8AFC', '8BF4', '8434', '87A4', '87A0', '3428', '3430', '3438',
              '8A1C'):
        e.ram_f32(0xFFFF0000 | int(n, 16), s[n])
    e.ram_f32(0xFFFF6624, s['rpm']); e.ram_f32(0xFFFF6350, s['ect']); e.ram_f32(0xFFFF65FC, s['spd'])


def sec_G():
    n = bad = 0
    for rk in ROMS:
        e = Rig(ROMS[rk])
        for _ in range(500):
            s = rnd_G()
            s['8A30'] = pick(0, 5)
            m = model_052644(s)
            load_G(e, s)
            e.go(0x052644)
            got = {x: e.u8(0xFFFF0000 | int(x, 16)) for x in G_B}
            got.update({x: e.u16(0xFFFF0000 | int(x, 16)) for x in G_W})
            got['w8A24'] = e.u16(0xFFFF8A24)
            got['w3440'] = e.u16(0xFFFF3440)
            got.update({x: e.f(0xFFFF0000 | int(x, 16)) for x in ('3428', '3430', '3438', '8A1C')})
            got['prev'] = tuple(e.u8(0xFFFF8A37 + i) for i in range(6))
            diff = [x for x in got if got[x] != m[x]]
            n += 1
            if diff:
                bad += 1
                if bad < 4:
                    print('   ', rk, {x: (got[x], m[x]) for x in diff}, s)
    report('G1', bad == 0, f'0x052644: [8A20] [8A21] [8A34] [8A36] [8A24] [8A35] [3440], five counters, the clears of '
           f'[3428] [3430] [3438] [8A1C] equal the model in {n} random states')


# ================================================================== H  0x052BCE -> [8A14]
CELL = {2: 0xFFFF3428, 3: 0xFFFF3430, 4: 0xFFFF3438}


def model_052BCE(s):
    o = dict(s)
    fb = s['8998']
    if s['8A20'] == 1:
        if not (C('FB_HI') > fb):
            o['8A28'], o['8A2A'] = sat16(s['8A28']), 0
        elif C('FB_LO') > fb:
            o['8A28'], o['8A2A'] = 0, sat16(s['8A2A'])
        else:
            o['8A28'], o['8A2A'] = 0, 0
    else:
        o['8A28'], o['8A2A'] = 0, 0
    if C('COLD') > s['6354'] and s['3470'] == 1:
        c = 1
    elif s['5BE3'] == 1:
        c = 4 if s['65C3'] != 0 else 3
    else:
        c = 2
    o['cell'] = c
    if s['8912'] == C('CLOCK_SAMPLE'):
        k = s['3470'] == 1
        v, lo, hi = {1: (s['8A1C'], C('C1_LO'), C('C1_HI')),
                     2: (s['3428'],) + ((C('C2_LO1'), C('C2_HI1')) if k else (C('C2_LO0'), C('C2_HI0'))),
                     3: (s['3430'],) + ((C('C3_LO1'), C('C3_HI1')) if k else (C('C3_LO0'), C('C3_HI0'))),
                     4: (s['3438'],) + ((C('C4_LO1'), C('C4_HI1')) if k else (C('C4_LO0'), C('C4_HI0'))), }[c]
        if s['8A20'] == 1:
            if not (C('FB_HI') > fb):
                if o['8A28'] >= C('VOTE_N'):
                    v = rz(v + C('STEP_P'))
                    o['8A28'] = 0
            elif C('FB_LO') > fb and o['8A2A'] >= C('VOTE_N'):
                v = rz(v - C('STEP_M'))
                o['8A2A'] = 0
        if v > lo:
            if hi > v:
                o['8A22'] = 0
            else:
                v, o['8A22'] = hi, 1
        else:
            v, o['8A22'] = lo, 1
        if c == 1:
            o['8A1C'] = v
        else:
            o['8A1C'] = 0.0
            o[{2: '3428', 3: '3430', 4: '3438'}[c]] = v
    x = rz(o['8A1C'] + o['3428'])
    if s['5BE3'] == 1:
        x = rz(x + (o['3430'] if s['65C3'] == 0 else o['3438']))
    o['8A14'] = o['8A18'] = clamp_range(x, rz(-150.0), rz(150.0))
    return o


def rnd_H():
    return {'8998': pick(f32(0.1), f32(-0.1), rnd_f(-0.5, 0.5)), '8A20': pick(1, 1, 0), '8A28': pick(0, 248, 249, 250, 65535),
            '8A2A': pick(0, 248, 249, 250), '6354': pick(f32(-40.0), rnd_f(-45, 100)), '3470': pick(0, 1),
            '5BE3': pick(0, 1, 2), '65C3': pick(0, 1), '8912': pick(8, 8, 2), '8A1C': rnd_f(-1.5, 1.5),
            '3428': pick(rnd_f(-0.7, 0.7), rnd_f(-1, 7)), '3430': pick(rnd_f(-1.2, 1.2), rnd_f(-1, 7)),
            '3438': pick(rnd_f(-1.2, 1.2), rnd_f(-1, 7)), '8A22': pick(0, 1)}


def load_H(e, s):
    e.ram_f32(0xFFFF8998, s['8998']); e.ram_u8(0xFFFF8A20, s['8A20']); e.ram_u16(0xFFFF8A28, s['8A28'])
    e.ram_u16(0xFFFF8A2A, s['8A2A']); e.ram_f32(0xFFFF6354, s['6354']); e.ram_u8(0xFFFF3470, s['3470'])
    e.ram_u8(0xFFFF5BE3, s['5BE3']); e.ram_u8(0xFFFF65C3, s['65C3']); e.ram_u16(0xFFFF8912, s['8912'])
    e.ram_u8(0xFFFF8A22, s['8A22'])
    for n in ('8A1C', '3428', '3430', '3438'):
        e.ram_f32(0xFFFF0000 | int(n, 16), s[n])


H_F = ('8A14', '8A18', '8A1C', '3428', '3430', '3438')


def sec_H():
    n = bad = 0
    for rk in ROMS:
        e = Rig(ROMS[rk])
        for _ in range(400):
            s = rnd_H()
            m = model_052BCE(s)
            load_H(e, s)
            e.go(0x052BCE)
            ok = (all(close(e.f(0xFFFF0000 | int(x, 16)), m[x]) for x in H_F) and e.u16(0xFFFF8A28) == m['8A28']
                  and e.u16(0xFFFF8A2A) == m['8A2A'] and e.u8(0xFFFF8A22) == m['8A22'])
            n += 1
            if not ok:
                bad += 1
                if bad < 4:
                    print('   ', rk, s, [e.f(0xFFFF0000 | int(x, 16)) for x in H_F], [m[x] for x in H_F],
                          e.u16(0xFFFF8A28), m['8A28'], e.u16(0xFFFF8A2A), m['8A2A'], e.u8(0xFFFF8A22), m['8A22'])
    report('H1', bad == 0, f'0x052BCE: [8A14] [8A18] [8A1C] [3428] [3430] [3438] [8A22] and the vote counters equal the '
           f'model in {n} random states')
    # H2: each cell driven past its limits (started 0.5 inside them), then [8A14] read in every load state
    rng = []
    states = [(b, c) for b in (0, 1, 2) for c in (0, 1)]
    for three470 in (1, 0):
        lims = {2: (C('C2_LO1'), C('C2_HI1')) if three470 else (C('C2_LO0'), C('C2_HI0')),
                3: (C('C3_LO1'), C('C3_HI1')) if three470 else (C('C3_LO0'), C('C3_HI0')),
                4: (C('C4_LO1'), C('C4_HI1')) if three470 else (C('C4_LO0'), C('C4_HI0'))}
        lo, hi = 99.0, -99.0
        for sign in (1.0, -1.0):
            e = Rig(ROM)
            e.ram_u8(0xFFFF3470, three470); e.ram_f32(0xFFFF6354, 85.0); e.ram_u16(0xFFFF8912, 8)
            e.ram_f32(0xFFFF8A1C, 0.0)
            for c, (cl, ch) in lims.items():
                e.ram_f32(CELL[c], f32((ch - 0.5) if sign > 0 else (cl + 0.5)))
            e.ram_u8(0xFFFF8A20, 1); e.ram_f32(0xFFFF8998, f32(0.3 * sign))
            for b5, c3 in ((0, 0), (1, 0), (1, 1)):             # cells 2, 3, 4
                e.ram_u8(0xFFFF5BE3, b5); e.ram_u8(0xFFFF65C3, c3)
                for _ in range(2600):                             # 10 steps of 0.08
                    e.go(0x052BCE)
            e.ram_u8(0xFFFF8A20, 0)
            for b5, c3 in states:
                e.ram_u8(0xFFFF5BE3, b5); e.ram_u8(0xFFFF65C3, c3)
                e.go(0x052BCE)
                v = e.f(0xFFFF8A14)
                lo, hi = min(lo, v), max(hi, v)
        rng.append((three470, lo, hi))
    ok = (abs(rng[0][1] + 1.6) < 1e-5 and abs(rng[0][2] - 1.6) < 1e-5 and abs(rng[1][1] + 1.6) < 1e-5
          and abs(rng[1][2] - 12.0) < 1e-5)
    report('H2', ok, '[8A14] after each cell is driven past its limits (2,600 learning passes per cell, feedback +0.3 '
           'then -0.3), read in all six load states: '
           + '; '.join(f'[3470]={a}: {b:.4f} .. {c:.4f}' for a, b, c in rng))


# ================================================================== N negative control
def sec_N():
    rom = bytearray(ROM)
    struct.pack_into('>f', rom, 0x0D62B8, 0.9)              # S_UP 0.7 -> 0.9 in a copy
    ROMS['neg'] = bytes(rom)
    e = Rig(ROMS['neg'])
    bad = 0
    for _ in range(300):
        s = rnd_E()
        s.update({'8B1C': 1, '8B4A': 500, 'prev': (s['5BE3'], s['65BF'], s['65C6'], s['65C7'], s['65C8'], s['65C9']),
                  '3446': 1, '3448': 1, '5BE3': 1, '8B30': f32(0.8)})
        s['prev'] = (1,) + s['prev'][1:]
        s['344C'] = f32(s['8B28'] + 1.0)
        m = model_054260(s)
        load_E(e, s)
        e.go(0x054260)
        bad += not close(e.f(0xFFFF8B2C), m['8B2C'])
    del ROMS['neg']
    report('N1', bad > 0, f'0x054260 on a copy with 0x0D62B8 = 0.9: the model (0.7) disagrees in {bad} of 300 states')


def main():
    sec_I()
    sec_A()
    sec_B()
    sec_C()
    sec_D()
    sec_E()
    sec_F()
    sec_G()
    sec_H()
    sec_N()
    print(f'{len(FAILS)} failed: {FAILS}' if FAILS else f'all sections PASS ({CHECKS[0]} emulated calls)')
    return 1 if FAILS else 0


if __name__ == '__main__':
    sys.exit(main())
