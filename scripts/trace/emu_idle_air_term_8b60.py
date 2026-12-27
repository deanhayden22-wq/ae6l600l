#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/idle_air_term_8b60_trace.txt -- the last unread term [8B60] of the idle-air SUM.

    python3 scripts/trace/emu_idle_air_term_8b60.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   code 0x0549D4..0x054FC3, constants 0x0D6186/7, 0x0D6260/2, 0x0D6720..0x0D675F and the five records identical
  A   0x0549D4 / 0x054F18 / 0x054F36: [8B60] = [8BBC] except x 0.0 after a 100 V battery jump (cannot happen)
  P   0x054B18: the enable [8BA1] (speed <= 4 / > 5 km/h, ECT >= 60 / < 55, [65D0], [65C5], bit 7 of [61F4] clear)
  T   0x054BF2: [8B8C] follows the idle target [895C], down at once, up at +1 rpm per pass after 125 passes
  R   0x0549FA / 0x054BB8: [8B7C] lag of rpm; [8B84] / [8B88] smoothed per-crank-step change of rpm
  C   0x054CA2: one pass against a model over random states (both branches)
  B   bound: 0 <= [8B60] <= 3.0 over long random runs; with the vehicle moving (> 5 km/h) it is 0 within 8 passes
  N   negative control: a copy whose first table record is swapped must disagree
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
import desc_types as DT       # noqa: E402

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


def getf(e, a):
    return e.read_f32(R(a))


def run(e, entry):
    e.call(entry)
    CALLS[0] += 1


def close(a, b, tol=1e-5):
    return abs(a - b) <= tol * max(1.0, abs(b))


# ------------------------------------------------------------------------------------------------ I identity
RECS = (0x0AEE1C, 0x0AEE30, 0x0AEE44, 0x0AEE58, 0x0AEE6C)
same = all(ROMS[k][0x0549D4:0x054FC4] == ROM[0x0549D4:0x054FC4] and ROMS[k][0x0D6720:0x0D6760] == ROM[0x0D6720:0x0D6760]
           and ROMS[k][0x0D6186:0x0D6188] == ROM[0x0D6186:0x0D6188] and ROMS[k][0x0D6260:0x0D6264] == ROM[0x0D6260:0x0D6264]
           and all(DT.read_table(ROMS[k], r) == DT.read_table(ROM, r) for r in RECS) for k in ROMS)
TAB = {r: DT.read_table(ROM, r) for r in RECS}
report('I1', same, 'code 0x0549D4..0x054FC3, the constants and the five records 0x0AEE1C..0x0AEE6C are identical in stock, '
       '20.19c and 20.19e; constants ' + ', '.join(f'{a:#07x}={kf(ROM, a):g}' for a in range(0x0D6720, 0x0D6760, 4)))


def tab(rec, x):
    """1-D linear lookup, clamped at the ends, as 0x0BE830 (checked against the emulator below)."""
    t = TAB[rec]
    ax, d = t['axes']['x'], t['values']
    if x <= ax[0]:
        return d[0]
    if x >= ax[-1]:
        return d[-1]
    for i in range(len(ax) - 1):
        if ax[i] <= x <= ax[i + 1]:
            return d[i] + (d[i + 1] - d[i]) * (x - ax[i]) / (ax[i + 1] - ax[i])


# ------------------------------------------------------------------------------------------------ A the store
okA = True
for _ in range(300):
    e = new(ROM)
    bb = f32(RNG.choice([RNG.uniform(0, 3.0), 2.0, 2.5]))
    s = {'f8BBC': bb, 'f8B9C': f32(RNG.choice([RNG.uniform(10, 16), RNG.uniform(100, 130)])), 'f8B90': f32(RNG.uniform(10, 16))}
    put(e, s)
    run(e, 0x054F36)
    diff = s['f8B9C'] - s['f8B90']
    m = bb * 0.0 if (not (100.0 > f32(diff)) and not (bb > 2.0)) else bb
    okA &= close(getf(e, 0x8B60), m)
# the battery side: [8B9C] = max of the last two readings, [8B90] a lag of the battery voltage
e = new(ROM)
vals = [12.0, 14.4, 13.9, 14.1]
out = []
for v in vals:
    e.ram_f32(R(0x4130), v)
    run(e, 0x0549D4)
    run(e, 0x054F18)
    out.append((round(getf(e, 0x8B9C), 3), round(getf(e, 0x8B90), 3)))
okA &= [o[0] for o in out][1:] == [14.4, 14.4, 14.1]
report('A1', okA, '0x054F36: [8B60] := [8BBC], or [8BBC] x 0.0 when [8B9C] - [8B90] >= 100 and [8BBC] <= 2.0 (300 states); '
       f'[8B9C] = max of the last two battery readings and [8B90] its lag (0x0549D4 / 0x054F18: {out}), so the x 0.0 '
       'branch needs a 100 V battery step and never fires')


# ------------------------------------------------------------------------------------------------ P enable
def m_enable(s, prev):
    b1 = 1 if not (s['f65FC'] > 4.0) else (0 if s['f65FC'] > 5.0 else prev[0])
    b2 = 1 if not (60.0 > s['f6350']) else (0 if 55.0 > s['f6350'] else prev[1])
    en = int(ROM[0x0D6186] == 1 and s['b65C5'] == 1 and s['b65D0'] == 1 and b1 == 1 and b2 == 1 and not (s['b61F4'] & 0x80))
    return b1, b2, en


okP = True
for _ in range(400):
    prev = (RNG.choice([0, 1]), RNG.choice([0, 1]))
    s = {'f65FC': f32(RNG.choice([0.0, 3.0, 4.5, 6.0, 50.0])), 'f6350': f32(RNG.choice([20.0, 57.0, 60.0, 90.0])),
         'b65C5': RNG.choice([1, 1, 0]), 'b65D0': RNG.choice([1, 1, 0]), 'b61F4': RNG.choice([0x80, 0x80, 0, 0xFF])}
    e = new(ROM)
    put(e, s)
    put(e, {'b8BD1': prev[0], 'b8BD2': prev[1]})
    run(e, 0x054B18)
    b1, b2, en = m_enable(s, prev)
    okP &= (e.read_u8(R(0x8BD1)), e.read_u8(R(0x8BD2)), e.read_u8(R(0x8BA1))) == (b1, b2, en)
report('P1', okP, '0x054B18: [8BA1] = 1 only with speed <= 4 km/h (off above 5), coolant >= 60 C (off below 55), bytes '
       '[65D0] = 1 and [65C5] = 1, bit 7 of [61F4] clear (0x01CF16 returns the bit) and 0x0D6186 = 1: 400 states')


# ------------------------------------------------------------------------------------------------ T ramped target
e = new(ROM)
put(e, {'b726C': 0, 'f8BC8': 800.0, 'f8B8C': 800.0, 'b8BA0': 0})
seq = []
for p in range(400):
    e.ram_f32(R(0x895C), 1000.0 if p < 300 else 850.0)
    run(e, 0x054BF2)
    seq.append(getf(e, 0x8B8C))
first_up = next(i for i, v in enumerate(seq) if v > 800.0)
okT = first_up + 1 == 127 and close(seq[first_up], 801.0) and seq[299] == min(1000.0, 800.0 + (300 - first_up)) and seq[300] == 850.0
e2 = new(ROM)
put(e2, {'b726C': 1, 'f8BC8': 800.0, 'f8B8C': 800.0, 'f895C': 1000.0})
run(e2, 0x054BF2)
okT &= getf(e2, 0x8B8C) == 1000.0
report('T1', okT, f'0x054BF2: idle target 800 -> 1000: [8B8C] holds 800 for 126 passes (count [8BA0] > 125), then +1 '
       f'rpm per pass ({seq[first_up]:g} at pass {first_up + 1}, {seq[299]:g} at pass 300); a fall to 850 is taken at once '
       f'({seq[300]:g}); while cranking ([726C] = 1) it is the target itself')


# ------------------------------------------------------------------------------------------------ R rpm change
e = new(ROM)
put(e, {'b65F6': 0})
okR = True
st = {'8B80': 0.0, '8B84': 0.0, '8B88': 0.0, '8BC4': 0.0, '8B7C': 0.0, '8BC0': 0.0}
for p in range(60):
    rpm = f32(900.0 - 8.0 * p)
    e.ram_f32(R(0x6624), rpm)
    run(e, 0x054BB8)
    run(e, 0x0549FA)
    st['8B7C'] = st['8B7C'] + 0.25 * (rpm - st['8B7C']) if p else 0.25 * rpm
    old80 = st['8B80']
    st['8BC0'] = st['8B88']
    st['8B80'] = rpm + 0.5 * (old80 - rpm)
    st['8B88'] = 0.5 * (st['8B80'] - old80 + st['8B88'])
    st['8B84'] = 0.5 * (st['8B7C'] - st['8BC4'] + st['8B84'])
    st['8BC4'] = st['8B7C']
for k in ('8B7C', '8B84', '8B88', '8BC0'):
    okR &= abs(getf(e, int(k, 16)) - st[k]) < 0.05
report('R1', okR, '0x054BB8 / 0x0549FA (rpm falling 8 per call): [8B7C] = lag 0.25 of rpm; [8B88] = half-smoothed change '
       f'of a 0.5 lag of rpm ({getf(e, 0x8B88):.2f}), [8BC0] its previous value, [8B84] the same for [8B7C] '
       f'({getf(e, 0x8B84):.2f}); all within 0.05 of a real-number model')


# ------------------------------------------------------------------------------------------------ C one pass
def m_pass(s):
    o = {}
    rpm, tgt = s['f6624'], s['f8B8C']
    b3 = s['b8BD3']
    if not (rpm > f32(tgt - 100.0)):
        b3 = 1
    elif rpm > f32(tgt + 100.0):
        b3 = 0
    o['b8BD3'] = b3
    cnt = min(s['w8BCE'] + 1, 0xFFFF) if s['b85D7'] == 1 else 0
    o['w8BCE'] = cnt
    f13, f12 = s['f8B6C'], s['f8B68']
    if (s['b8BA1'] == 1 and b3 == 1 and s['b65C0'] == 0 and s['w67EC'] >= 625 and s['b85D7'] == 1 and cnt >= 250
            and s['b5FCE'] == 0):
        dfc = tgt - s['f8B7C']
        o['f8B64'] = dfc
        y68 = tab(0x0AEE1C if s['f8B84'] > 0.0 else 0x0AEE30, dfc)
        o['f8B68'] = y68
        r = y68 + (1 - 0.003) * (f13 - y68)
        y6c = y68 if 0.004577637 > abs(y68 - r) else r
        o['f8B6C'] = y6c
        if f13 > f12 and s['b8BD4'] == 1:
            y70 = max(y6c, s['f8B70'])
        else:
            y70 = max(s['f8B70'] - tab(0x0AEE44, dfc), 0.0)
        o['f8B70'] = y70
        o['f8B74'] = max(y70, y68)
        o['f8B78'] = tab(0x0AEE58 if s['f8B88'] > s['f8BC0'] else 0x0AEE6C, s['f8B88'])
        o['f8BBC'] = max(o['f8B74'], o['f8B78'])
    else:
        step = 1.0 if s['b8BA1'] == 1 else 0.4
        o['f8BBC'] = max(s['f8B60'] - step, 0.0)
        for k in ('f8B74', 'f8B78', 'f8B68', 'f8B6C', 'f8B70'):
            o[k] = 0.0
    o['b8BD4'] = 0 if f13 > f12 else 1
    return o


def st_pass():
    tgt = f32(RNG.choice([800.0, 1000.0, 1200.0]))
    return {'f6624': f32(tgt + RNG.choice([-400.0, -150.0, -100.0, -50.0, 0.0, 150.0])), 'f8B8C': tgt,
            'f8B7C': f32(tgt + RNG.uniform(-350.0, 120.0)), 'f8B84': f32(RNG.uniform(-20, 20)),
            'f8B88': f32(RNG.uniform(-70, 10)), 'f8BC0': f32(RNG.uniform(-70, 10)), 'f8B60': f32(RNG.uniform(0, 3)),
            'f8B68': f32(RNG.uniform(0, 3)), 'f8B6C': f32(RNG.uniform(0, 3)), 'f8B70': f32(RNG.uniform(0, 3)),
            'b8BD3': RNG.choice([0, 1]), 'b8BD4': RNG.choice([0, 1]), 'b8BA1': RNG.choice([1, 1, 1, 0]),
            'b65C0': RNG.choice([0, 0, 0, 1]), 'w67EC': RNG.choice([624, 625, 5000]), 'b85D7': RNG.choice([1, 1, 1, 0]),
            'w8BCE': RNG.choice([0, 248, 249, 300]), 'b5FCE': RNG.choice([0, 0, 0, 1])}


bad, act = 0, 0
for k in ROMS:
    for _ in range(500):
        s = st_pass()
        e = new(ROMS[k])
        put(e, s)
        run(e, 0x054CA2)
        m = m_pass(s)
        act += 'f8B64' in m
        for key, v in m.items():
            a = R(int(key[1:], 16))
            got = e.read_f32(a) if key[0] == 'f' else e.read_u8(a) if key[0] == 'b' else e.read_u16(a)
            if not (close(got, v, 1e-4) if key[0] == 'f' else got == v):
                bad += 1
                break
report('C1', bad == 0, f'0x054CA2: 1500 random states ({act} on the active path) match the model: active only with '
       '[8BA1], rpm <= ramped target [8B8C] - 100 (latched to + 100), [65C0] = 0, [67EC] >= 625, accelerator released '
       '[85D7] for >= 250 passes and [5FCE] = 0; then [8BBC] = max(peak-held lag of table(deficit), table(deficit), '
       'table(rpm fall rate)); otherwise [8BBC] = max([8B60] - 1.0 (0.4 with [8BA1] = 0), 0) and the state is zeroed')


# ------------------------------------------------------------------------------------------------ B bounds
mx, mn = 0.0, 9.0
e = new(ROM)
put(e, {'b65C5': 1, 'b65D0': 1, 'b61F4': 0x00, 'f6350': 85.0, 'w67EC': 5000, 'b85D7': 1, 'b726C': 0, 'f895C': 1000.0,
        'f8B8C': 1000.0, 'f8BC8': 1000.0, 'f4130': 14.0, 'f8B90': 14.0})
for p in range(4000):
    rpm = f32(max(0.0, 1000.0 + RNG.uniform(-700, 200)))
    e.ram_f32(R(0x6624), rpm)
    e.ram_f32(R(0x65FC), f32(RNG.choice([0.0, 0.0, 2.0])))
    e.ram_u8(R(0x5FCE), 1 if RNG.random() < 0.02 else 0)
    for fn in (0x054BB8, 0x0549FA, 0x054B18, 0x054BF2, 0x054CA2, 0x0549D4, 0x054F18, 0x054F36):
        run(e, fn)
    v = getf(e, 0x8B60)
    mx, mn = max(mx, v), min(mn, v)
peak = getf(e, 0x8B60)
e.ram_f32(R(0x8B60), 3.0)
e.ram_f32(R(0x65FC), 40.0)
dec = []
for p in range(10):
    for fn in (0x054BB8, 0x0549FA, 0x054B18, 0x054BF2, 0x054CA2, 0x0549D4, 0x054F18, 0x054F36):
        run(e, fn)
    dec.append(round(getf(e, 0x8B60), 2))
okB = 0.0 <= mn and mx <= 3.0 + 1e-6 and mx > 1.0 and dec[7] == 0.0
report('B1', okB, f'4000 passes of the whole chain at a standstill idle with random sags: [8B60] stays in '
       f'{mn:.2f}..{mx:.2f} (tables cap it at 3.0). From 3.0 with the car moving at 40 km/h it decays {dec[:8]}: '
       '0 within 8 passes')

# ------------------------------------------------------------------------------------------------ N negative control
neg = bytearray(ROM)
neg[0x054F74:0x054F78] = struct.pack('>I', 0x0AEE30)
neg = bytes(neg)
diff = 0
for _ in range(300):
    s = st_pass()
    s.update({'b8BA1': 1, 'b65C0': 0, 'w67EC': 5000, 'b85D7': 1, 'w8BCE': 300, 'b5FCE': 0, 'f8B84': 5.0,
              'f6624': f32(s['f8B8C'] - 200.0), 'f8B7C': f32(s['f8B8C'] - RNG.uniform(60, 250))})
    e = new(neg)
    put(e, s)
    run(e, 0x054CA2)
    diff += not close(getf(e, 0x8B68), m_pass(s)['f8B68'], 1e-4)
report('N1', diff > 50, f'negative control: with record 0x0AEE30 in place of 0x0AEE1C the rising-rpm table disagrees in '
       f'{diff} of 300 active states')

print(f'{CALLS[0]} emulated calls; ' + ('all checks PASS' if not FAILS else f'FAILED: {FAILS}'))
sys.exit(1 if FAILS else 0)
