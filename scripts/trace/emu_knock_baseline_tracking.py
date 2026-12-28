#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/knock_baseline_tracking_trace.txt -- how fast the per-cylinder knock
baseline and spread follow the engine: the gain setter 0x043D68 ([80FC] [8100] [8104]), the rpm-change sampler
0x043F78 ([8108] [810C]), the reset 0x043FE0, and the parts of the detector 0x043782 that use the three gains.

    python3 scripts/trace/emu_knock_baseline_tracking.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

0x00317C / 0x003190 (interrupt mask enter / leave) are stubbed; everything else runs in scripts/sh2e_emu.py.
Table lookups in the models are taken from 0x0BE830 run on its own (sh2e_emu --selftest covers it).

  I   identity of the code, pools, constants and the tables read here in the three bins
  T   the tables: 0x0AE284 is 32 x log2(x / 2^-7.68) to within one count; the flat ones are flat
  G   0x043D68 against its model, random states: the (A, B) pair, the spread gain [8100], [8124] [8128] -> [4318]
      [4314], the per-cylinder knock-edge counter
  R   0x043F78 against its model: [8108] = |rpm - previous|, [810C] = |rpm - 5 samples ago|, the history shift
  Z   0x043FE0: writes the start state when byte [65F6] == 1, nothing else otherwise
  D   0x043782 (one call = one cylinder event): [813C] moves by [8104] x (S - [813C]); the increment [8144] =
      max(1, min(|S - base| x [80FC], |[8140]|)); the spread moves by [8100] x [8144] (down twice as fast inside the band)
      and is clamped to [0x0AE290(rpm), lookup4 + 8]; the effective spread [8150] folds above lookup4
  S   steady and changing rpm: what (A, [8100], B) the shipped bins give
  N   negative control: G on a ROM copy with 0x0D2D74 = 0.03 against the reference model must fail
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


def kl(rom, a):
    return struct.unpack('>I', rom[a:a + 4])[0]


def R(a):
    return 0xFFFF0000 | a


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


def lut2(rom, rec, x, y):
    e = E.Emu(rom)
    e.call(0x0BE8E4, regs={4: rec}, fregs={4: x, 5: y})
    CALLS[0] += 1
    return e.fr(0)


def clamp(x, lo, hi):
    """0x0BE56C as decoded in helpers_arith_trace.txt."""
    if lo > x:
        return lo
    if x > hi:
        return hi
    return x


def fmac(c, a, b):
    """fmac as sh2e_emu does it: c + a*b rounded once, toward zero (fused; item 106)."""
    from fractions import Fraction as F
    q = F(c) + F(a) * F(b)
    return 0.0 if q == 0 else E.b2f(E.rz_bits(q))


def lag(a, b, k):
    """0x0BEA40 with eps = 0: a + (1 - k)(b - a), one fmac (helpers_arith_trace.txt; listing 0x0BEA54)."""
    return fmac(a, rz(1.0 - k), rz(b - a))


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x043750, 0x043B7C), (0x0439A0, 0x0439E8), (0x043C70, 0x043C84), (0x043D68, 0x043EEC),
         (0x043F00, 0x043F78), (0x043F78, 0x044132), (0x04413C, 0x044184), (0x00A638, 0x00A660),
         (0x00A774, 0x00A794), (0x0BE500, 0x0BEC00), (0x0D2D4C, 0x0D2D98), (0x063E48, 0x063E88)]
TABLES = [0x0AE284, 0x0AE290, 0x0AE29C, 0x0AE2A8, 0x0AE2B4, 0x0AE2C0, 0x0AE0F8, 0x0AE00C, 0x0AE020, 0x0AE10C,
          0x0AE26C, 0x0AE278, 0x0AE6D4, 0x0AE6E8, 0x0AE6FC, 0x0AE710]


def table_bytes(rom, rec):
    import desc_types as D
    return repr(D.read_table(rom, rec))


report('I1', all(ROMS[k][a:c] == ROM[a:c] for k in ROMS for a, c in SPANS)
       and all(table_bytes(ROMS[k], t) == table_bytes(ROM, t) for k in ROMS for t in TABLES),
       'the detector 0x043750..0x043B7B, 0x043D68, 0x043F78, 0x043FE0, 0x00A638, their pools, the helpers, the '
       'constants 0x0D2D4C..0x0D2D94, the pointer tables 0x063E48..0x063E87 and the 16 tables read are identical '
       'in stock / 20.19c / 20.19e')

# ------------------------------------------------------------------------------------------------ T tables
import desc_types as D   # noqa: E402
t284 = D.read_table(ROM, 0x0AE284)
x0 = 2 ** -7.678
okt = all(abs(v - 32 * math.log2(x / 0.0048828125)) <= 1.0 for x, v in zip(t284['axes']['x'], t284['values'])
          if x >= 0.0048828125)
report('T1', okt and t284['values'][:2] == [0.0, 0.0] and t284['values'][-1] == 304.0,
       '0x0AE284 (65 points, raw knock signal 0..3.5): every value from x = 2^-7.68 on is 32 x log2(x / 0.0048828) to '
       'within one count -- 32 counts per doubling of the signal; 0 below 0.0049; 304 at 3.5')
flat = {0x0AE0F8: 0.0500031, 0x0AE00C: 1.0, 0x0AE020: 1.0, 0x0AE26C: 20.0}
okf = all(all(abs(v - c) < 1e-6 for v in D.read_table(ROM, r)['values']) for r, c in flat.items())
t10c = D.read_table(ROM, 0x0AE10C)['values']
t278 = D.read_table(ROM, 0x0AE278)['values']
t290 = D.read_table(ROM, 0x0AE290)['values']
l4 = [D.read_table(ROM, r)['values'] for r in (0x0AE29C, 0x0AE2A8, 0x0AE2B4, 0x0AE2C0)]
report('T2', okf and all(set(v) == {16.0} for v in l4) and min(t290) == 8.0 and max(t290) == 13.0,
       f'flat: 0x0AE0F8 = 0.05, 0x0AE00C = 0x0AE020 = 1, 0x0AE26C = 20, lookup 4 (0x0AE29C..0x0AE2C0) = 16; '
       f'0x0AE10C = {[round(v, 4) for v in t10c]}; 0x0AE278 = {sorted(set(t278))}; 0x0AE290 = {t290}')


# ------------------------------------------------------------------------------------------------ G 0x043D68
def m_043D68(rom, s):
    o = {}
    if kf(rom, 0x0D2D60) > s['f8108'] and kf(rom, 0x0D2D64) > s['f810C']:
        A, B = kf(rom, 0x0D2D6C), kf(rom, 0x0D2D74)
    else:
        A, B = kf(rom, 0x0D2D68), kf(rom, 0x0D2D70)
    c0 = lut(rom, 0x0AE0F8, s['f6624'])
    c8 = lut(rom, 0x0AE00C, s['f81F4'])
    cc = lut(rom, 0x0AE020, s['f81F8'])
    o.update({'f81C0': c0, 'f81C8': c8, 'f81CC': cc})
    if kf(rom, 0x0D2D78) > s['f810C']:
        g = clamp(rz(rz(c0 * c8) * cc), 0.0, 1.0)
    else:
        c4 = lut(rom, 0x0AE10C, s['f6624'])
        o['f81C4'] = c4
        q = rz(rz(c4 * s['f810C']) / kf(rom, 0x0D2D80))
        g = clamp(q, c0, 1.0)
        g = rz(rz(g * c8) * cc)
        g = min(g, kf(rom, 0x0D2D7C))
    o.update({'f80FC': A, 'f8100': g, 'f8104': B})
    o['f8124'] = lut(rom, 0x0AE26C, s['f6624'])
    o['f8128'] = lut(rom, 0x0AE278, s['f6624'])
    o['f4318'], o['f4314'] = o['f8124'], o['f8128']
    cyl = s['b81AC']
    if cyl < 4:
        ptr = kl(rom, 0x063E78 + 4 * cyl)
        v = s['cnt'][ptr]
        if s['b81D9'] == 0 and s['b81BA'] == 1:
            v = min(v + 1, 255)
        o['cnt'] = (ptr, 0 if v >= 255 else v)
        o['b81D9'] = s['b81BA']
    else:
        o['cnt'] = None
        o['b81D9'] = s['b81D9']
    return o


def g_state(rom):
    cnt = {kl(rom, 0x063E78 + 4 * c): RNG.choice((0, 1, 7, 253, 254, 255, RNG.randrange(256))) for c in range(4)}
    return {'f6624': f32(RNG.choice((RNG.uniform(500, 8000), RNG.choice((1000.0, 2000.0, 4000.0, 7000.0))))),
            'f81F4': f32(RNG.uniform(-0.2, 1.4)), 'f81F8': f32(RNG.uniform(-1.5, 1.5)),
            'f8108': f32(RNG.choice((RNG.uniform(0, 160), 80.0, 79.99))),
            'f810C': f32(RNG.choice((RNG.uniform(0, 1500), 100.0, 99.99, 150.0, 400.0))),
            'b81BA': RNG.choice((0, 1, 1, 2)), 'b81D9': RNG.choice((0, 1, 0, 3)),
            'b81AC': RNG.choice((0, 1, 2, 3, 3, 4, 0xFF)), 'cnt': cnt}


def run_043D68(rom, s):
    e = new(rom)
    for k, v in s.items():
        if k == 'cnt':
            for a, c in v.items():
                e.ram_u8(a, c)
        elif k[0] == 'f':
            e.ram_f32(R(int(k[1:], 16)), v)
        else:
            e.ram_u8(R(int(k[1:], 16)), v)
    e.call(0x043D68)
    CALLS[0] += 1
    return e


def check_G(images, n):
    bad = []
    for name, rom in images.items():
        for _ in range(n):
            s = g_state(rom)
            e = run_043D68(rom, s)
            want = m_043D68(rom, s)
            for k, v in want.items():
                if k == 'cnt':
                    if v is not None and e.read_u8(v[0]) != v[1]:
                        bad.append((name, k, e.read_u8(v[0]), v))
                    continue
                a = R(int(k[1:], 16))
                got = e.read_f32(a) if k[0] == 'f' else e.read_u8(a)
                if got != v:
                    bad.append((name, k, got, v))
    return bad


bad = check_G(ROMS, 600)
report('G1', not bad, f'0x043D68 equals its model on 600 random states per bin: [80FC] [8100] [8104], [81C0] [81C4] '
       f'[81C8] [81CC], [8124] [8128] and their copies [4318] [4314], the knock-edge counters and [81D9] '
       f'({bad[:2] if bad else "all cells"})')

# ------------------------------------------------------------------------------------------------ R 0x043F78
okr = True
for name, rom in ROMS.items():
    for _ in range(500):
        h = [f32(RNG.uniform(0, 8000)) for _ in range(5)]
        rpm = f32(RNG.uniform(0, 8000))
        e = new(rom)
        e.ram_f32(R(0x6624), rpm)
        for i, v in enumerate(h):
            e.ram_f32(R(0x8110 + 4 * i), v)
        e.call(0x043F78)
        CALLS[0] += 1
        want = {0x8108: abs(rz(rpm - h[0])), 0x810C: abs(rz(rpm - h[4])), 0x8110: rpm, 0x8114: h[0],
                0x8118: h[1], 0x811C: h[2], 0x8120: h[3]}
        if any(e.read_f32(R(a)) != v for a, v in want.items()):
            okr = False
report('R1', okr, '0x043F78 (every 64 ticks, caller 0x04A03E): [8108] = |rpm - [8110]|, [810C] = |rpm - [8120]|, '
       'then [8120..8114] <- [811C..8110], [8110] <- rpm: rpm change over 1 and over 5 samples (500 states per bin)')

# ------------------------------------------------------------------------------------------------ Z 0x043FE0
okz = True
for name, rom in ROMS.items():
    for flag in (1, 0, 2):
        e = new(rom)
        e.ram_u8(R(0x65F6), flag)
        for i in range(4):
            e.ram_u8(R(0x8DB0 + i), 10 + i)
        e.writes.clear()
        e.call(0x043FE0)
        CALLS[0] += 1
        if flag != 1:
            okz = okz and not e.writes
            continue
        want = {0x80FC: 0.0, 0x8100: 0.0, 0x8104: 0.0, 0x8108: 0.0, 0x810C: 0.0, 0x8124: 20.0, 0x8128: 35.0,
                0x812C: kf(rom, 0x0D2D5C), 0x8130: 1000.0, 0x8134: 0.0, 0x813C: 0.0, 0x8140: 0.0, 0x8144: 1.0,
                0x8148: 0.0, 0x8150: 10.0, 0x8154: 50.0, 0x8158: 50.0}
        for c in range(4):
            want[0x816C + 4 * c] = 10.0
            want[0x817C + 4 * c] = 0.0
            want[0x818C + 4 * c] = 50.0
            want[0x819C + 4 * c] = 0.0
        ok = all(e.read_f32(R(a)) == v for a, v in want.items())
        ok = ok and all(e.read_u8(R(0x81D0 + c)) == 7 and e.read_u8(R(0x81B6 + c)) == 0 and
                        e.read_u8(R(0x81B2 + c)) == 10 + c and e.read_u8(R(0x81D4 + c)) == 10 + c for c in range(4))
        ok = ok and e.read_u8(R(0x81BA)) == 0 and e.read_u8(R(0x81AC)) == 0xFF and e.read_f32(R(0x4318)) == 20.0
        okz = okz and ok
report('Z1', okz, '0x043FE0 with byte [65F6] == 1 (0x022F92, engine stopped): gains [80FC] [8100] [8104] = 0, rpm '
       'changes 0, filter [813C] = 0, per-cylinder baseline 0, spread 10, thresholds 50, gain-step bytes [81D0..] = 7, '
       'window [4318] = 20 / [4314] = 35; with [65F6] = 0 or 2 it writes nothing (three bins)')


# ------------------------------------------------------------------------------------------------ D 0x043782
def d_state(rom):
    cyl = RNG.randrange(4)
    s = {'cyl': cyl, 'rpm': f32(RNG.uniform(600, 8000)), 'load': f32(RNG.uniform(0.2, 3.0)),
         'w67EC': RNG.choice((0, 249, 250, 4000)), 'raw': f32(RNG.choice((RNG.uniform(0, 3.6), 0.0, 0.004))),
         'g80FC': f32(RNG.choice((0.0625, 0.25, RNG.uniform(0, 0.5)))),
         'g8100': f32(RNG.choice((0.05, 0.125, RNG.uniform(0, 0.2)))),
         'g8104': f32(RNG.choice((0.02, 0.0625, RNG.uniform(0, 0.3)))),
         'f813C': f32(RNG.uniform(0, 300)), 'f8140': f32(RNG.uniform(-40, 40)),
         'base': [f32(RNG.uniform(0, 300)) for _ in range(4)], 'acc': [f32(RNG.uniform(-40, 40)) for _ in range(4)],
         'dev': [f32(RNG.uniform(6, 26)) for _ in range(4)],
         'b81D0': [RNG.choice((0, 1, 2, 3, 7)) for _ in range(4)], 'b81B6': [RNG.choice((0, 0, 3)) for _ in range(4)],
         'b81B2': [RNG.randrange(3) for _ in range(4)], 'b81D4': [RNG.randrange(3) for _ in range(4)]}
    return s


def run_043782(rom, s):
    e = new(rom)
    e.ram_u8(R(0x81AC), s['cyl'])
    e.ram_f32(R(0x6624), s['rpm'])
    e.ram_f32(R(0x63F8), s['load'])
    e.ram_u16(R(0x67EC), s['w67EC'])
    e.ram_f32(R(0x4304), s['raw'])
    e.ram_f32(R(0x80FC), s['g80FC'])
    e.ram_f32(R(0x8100), s['g8100'])
    e.ram_f32(R(0x8104), s['g8104'])
    e.ram_f32(R(0x813C), s['f813C'])
    e.ram_f32(R(0x8140), s['f8140'])
    for c in range(4):
        e.ram_f32(R(0x817C + 4 * c), s['base'][c])
        e.ram_f32(R(0x819C + 4 * c), s['acc'][c])
        e.ram_f32(R(0x816C + 4 * c), s['dev'][c])
        for k, a in (('b81D0', 0x81D0), ('b81B6', 0x81B6), ('b81B2', 0x81B2), ('b81D4', 0x81D4)):
            e.ram_u8(R(a + c), s[k][c])
    for a in range(0x8148, 0x815C, 4):
        e.ram_f32(R(a), 0.0)
    for a in (0x812C, 0x8130, 0x8134, 0x8138, 0x8144):
        e.ram_f32(R(a), 0.0)
    for c in range(4):
        e.ram_f32(R(0x815C + 4 * c), 16.0)
        e.ram_f32(R(0x818C + 4 * c), 0.0)
    e.ram_u8(R(0x81BA), 0)
    e.ram_u8(R(0x81BB), 0)
    e.ram_u8(R(0x81BC), 0)
    e.call(0x043782)          # entered by bsr from 0x043750 (which copies [4308] to [81AC]); called directly
    CALLS[0] += 1
    return e


okd = {'S': True, 'flt': True, 'inc': True, 'acc': True, 'dev': True, 'fold': True, 'base': True, 'r8140': True}
devseen = []
for name, rom in ROMS.items():
    for _ in range(700):
        s = d_state(rom)
        e = run_043782(rom, s)
        c = s['cyl']
        S = e.read_f32(R(0x8138))
        S_m = rz(rz(lut(rom, 0x0AE284, max(s['raw'], 0.0)) - 32 * s['b81D0'][c]) + s['b81B6'][c])
        S_m = 0.0 if 0.0 > S_m else S_m
        if S != S_m:
            okd['S'] = False
        b0 = s['base'][c]
        inc = min(rz(abs(rz(S - b0)) * s['g80FC']), abs(s['f8140']))
        inc = 1.0 if 1.0 > inc else inc          # 0x0438A8: T = (1 > x) -> x := 1, a FLOOR (not min)
        if e.read_f32(R(0x8144)) != inc:
            okd['inc'] = False
        acc = s['acc'][c]
        if S > b0:
            acc = rz(acc + inc)
        elif b0 > S:
            acc = rz(acc - inc)
        if e.read_f32(R(0x819C + 4 * c)) != acc:
            okd['acc'] = False
        flt = lag(S, s['f813C'], s['g8104'])
        if e.read_f32(R(0x813C)) != flt:
            okd['flt'] = False
        base = rz(acc + flt)
        base = 0.0 if 0.0 > base else base
        if e.read_f32(R(0x817C + 4 * c)) != base:
            okd['base'] = False
        lo = lut(rom, 0x0AE290, s['rpm'])
        hi = rz(16.0 + 8.0)
        d0 = s['dev'][c]
        if rz(b0 - d0) < S and not (S > b0):
            dn = fmac(d0, -rz(inc * s['g8100']), 2.0)      # 0x04398E..0x0439FC: dev + (-inc*[8100]) * 2
        else:
            dn = fmac(d0, inc, s['g8100'])                 # 0x0439E8..0x0439FC: dev + inc * [8100]
        dn = clamp(dn, lo, hi)
        if e.read_f32(R(0x816C + 4 * c)) != dn:
            okd['dev'] = False
        off = 0.0 if 0.0 > rz(dn - 16.0) else rz(rz(dn - 16.0) * 2.0)
        eff = rz(dn - off)
        eff = 0.0 if 0.0 > eff else eff
        if e.read_f32(R(0x8150)) != eff or e.read_f32(R(0x814C)) != off:
            okd['fold'] = False
        devseen.append(eff)
        if e.read_f32(R(0x8140)) != lag(rz(S - flt), s['f8140'], 0.0625):
            okd['r8140'] = False
report('D1', okd['S'], 'detector input S = [8138] = max(0, 0x0AE284(raw [4304]) - 32 x [81D0+c] + [81B6+c]) (700 '
       'events per bin): each step of the gain byte [81D0+c] is 32 counts = a factor 2 of the raw signal')
report('D2', okd['inc'] and okd['acc'], 'increment [8144] = max(1, min(|S - base| x [80FC], |[8140]|)); per-cylinder '
       'offset [819C+c] moves by +[8144] above the baseline, -[8144] below (one event per call)')
report('D3', okd['flt'] and okd['base'], 'common filter [813C] = [813C] + [8104] x (S - [813C]) (0x0BEA40 with k = '
       '[8104]); baseline[c] = max(0, [819C+c] + [813C])')
report('D4', okd['dev'], 'spread [816C+c] += [8100] x [8144] when S is above the baseline or below baseline - spread; '
       '-= 2 x [8100] x [8144] inside that band; then clamp to [0x0AE290(rpm), lookup4 + 8 = 24]')
report('D5', okd['fold'] and okd['r8140'] and max(devseen) <= 16.0,
       f'effective spread [8150] = spread if <= 16, else 32 - spread (offset [814C] = 2 x (spread - 16)); max seen '
       f'{max(devseen):.3f} -- never above 16; [8140] = [8140] + 0.0625 x ((S - [813C]) - [8140])')

# ------------------------------------------------------------------------------------------------ S shipped gains
rows = []
for rpm, d1, d5 in ((2000.0, 10.0, 30.0), (3000.0, 79.0, 99.0), (3000.0, 80.0, 99.0), (3000.0, 50.0, 100.0),
                    (3000.0, 50.0, 200.0), (3000.0, 120.0, 400.0), (6000.0, 200.0, 1000.0), (1000.0, 200.0, 1000.0)):
    s = g_state(ROM)
    s.update({'f6624': rpm, 'f8108': d1, 'f810C': d5, 'f81F4': 0.5, 'f81F8': 0.0, 'b81AC': 4})
    e = run_043D68(ROM, s)
    rows.append((rpm, d1, d5, e.read_f32(R(0x80FC)), e.read_f32(R(0x8100)), e.read_f32(R(0x8104))))
steady = rows[0][3:] == (0.0625, f32(0.0500031), 0.02) or (rows[0][3] == 0.0625 and rows[0][5] == f32(0.02))
okS = (rows[0][3] == 0.0625 and rows[0][5] == f32(0.02) and abs(rows[0][4] - 0.05) < 1e-4 and
       rows[2][3] == 0.25 and rows[2][5] == 0.0625 and rows[3][3] == 0.25 and
       abs(rows[6][4] - 0.125) < 1e-6 and all(0.05 - 1e-4 <= r[4] <= 0.125 for r in rows))
report('S1', okS, 'shipped (20.19c): ' + '; '.join(f'rpm {r[0]:.0f} d1 {r[1]:.0f} d5 {r[2]:.0f} -> [80FC] {r[3]:.4f} '
                                                   f'[8100] {r[4]:.4f} [8104] {r[5]:.4f}' for r in rows))

# ------------------------------------------------------------------------------------------------ N negative
mut = bytearray(ROM)
mut[0x0D2D74:0x0D2D78] = struct.pack('>f', 0.03)
mut = bytes(mut)
nbad = 0
for _ in range(300):
    s = g_state(ROM)
    e = run_043D68(mut, s)
    want = m_043D68(ROM, s)
    if e.read_f32(R(0x8104)) != want['f8104']:
        nbad += 1
report('N1', nbad > 0, f'negative control: 0x043D68 on a copy with 0x0D2D74 = 0.03 against the reference model: '
       f'{nbad} of 300 states differ in [8104]')

print(f'{CALLS[0]} emulated calls; {"FAIL " + ",".join(FAILS) if FAILS else "all checks PASS"}')
sys.exit(1 if FAILS else 0)
