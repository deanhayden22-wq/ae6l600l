#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/iat_factor_68f4_trace.txt -- the IAT factor [68F4] and the
secondary-air pressure / flow group 0x02527A..0x025836 (Batch 7 row 17, corrections item 155).

    python3 scripts/trace/emu_iat_factor_68f4.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   code 0x02527A..0x025837 and 0x059FB4..0x05A067, the constants and the five records identical in all three bins
  F   0x02528A: [68F0] = 0x0AAECC(battery [4130]), [68F4] = 0x0AAEE0(IAT [6364]), [68F8] = 0x0AAEF4([2200])
  P   0x0AAEF4 is [2200] / 760 at every breakpoint; 0x0AB088 is 1.2048 at 760 / 20 (air density, kg/m^3)
  G   0x0252D4: the countdown [6906], the hysteresis bytes [6909] / [690A] and the sticky byte [68EF]
  L   0x02538C: [224C] = clamp(mean of 16 samples of ([6568] - [2200]) / ([68F0] [68F4] [68F8]), 0, 240), taken
      after a settling count; flags [68EC] / [68ED]; reset whenever [8E7E] != 0, [8E46] != 1 or [8E68] != 1
  O   0x025660: pump-on flow model [68D0] [68E0] [68D4] [68FC] [68D8] [68DC] [2254] and the expected rise [68E4];
      with the sequencer byte [8E7E] != 1 (or a secondary-air code) [68D0] = [68D4] = [68D8] = 0
  E   0x025818: [68EE] cleared when [225C] = 1 and [224C] > 140
  A   0x059FB4: [8E78] (battery 10.9 / 8.9), [8E7D] ([68E4] <= 60 with [8E46] = 1), [8E76], [8E64]
  S   static: every function that loads a literal base within 0x40 of [68F0]..[68FB] reaches only its own cell;
      the three factors are read only by 0x02538C and 0x025660 (a lower bound, like every reader scan)
  N   negative control: a copy whose IAT table 0x0AAEE0 has one cell changed must disagree with the model
"""
import bisect
import hashlib
import json
import math
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402
import sh2e_disasm as D       # noqa: E402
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
RNG = random.Random(20261228)
FAILS = []
CALLS = [0]

REC_BATT, REC_IAT, REC_P, REC_FLOW, REC_RHO = 0x0AAECC, 0x0AAEE0, 0x0AAEF4, 0x0AAF08, 0x0AB088
RECS = (REC_BATT, REC_IAT, REC_P, REC_FLOW, REC_RHO)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def ku16(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def R(a):
    return 0xFFFF0000 | a


def close(a, b, tol=2e-5):
    if math.isnan(a) or math.isnan(b):
        return math.isnan(a) and math.isnan(b)
    return abs(a - b) <= tol * max(1.0, abs(b))


def new(rom):
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    return e


def run(e, entry):
    e.call(entry)
    CALLS[0] += 1


def f(e, a):
    return e.read_f32(R(a))


def b(e, a):
    return e.read_u8(R(a))


def w(e, a):
    return e.read_u16(R(a))


def setf(e, a, v):
    e.ram_f32(R(a), v)


def setb(e, a, v):
    e.ram_u8(R(a), v)


def setw(e, a, v):
    e.ram_u16(R(a), v)


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x02527A, 0x025838), (0x059FB4, 0x05A068), (0x0C3034, 0x0C3036), (0x0C3068, 0x0C3074),
         (0x0C3268, 0x0C3290), (0x0D93B0, 0x0D93B1), (0x0D93EC, 0x0D93F8)]
same = all(all(ROMS[k][a:z] == ROM[a:z] for a, z in SPANS) and
           all(DT.read_table(ROMS[k], r) == DT.read_table(ROM, r) for r in RECS) for k in ROMS)
report('I1', same, 'code 0x02527A..0x025837 / 0x059FB4..0x05A067, constants 0x0C3034/5, 0x0C3068..0x0C3073, '
       '0x0C3268..0x0C328F, 0x0D93B0, 0x0D93EC..0x0D93F7 and the records 0x0AAECC 0x0AAEE0 0x0AAEF4 0x0AAF08 '
       '0x0AB088 are identical in stock, 20.19c and 20.19e')
C = dict(mode=ROM[0x0C3034], alt=ROM[0x0C3035], n1=ku16(ROM, 0x0C3068), n2=ku16(ROM, 0x0C306A),
         n3=ku16(ROM, 0x0C306C), nsamp=ku16(ROM, 0x0C306E), age=ku16(ROM, 0x0C3070), cd=ku16(ROM, 0x0C3072),
         k=kf(ROM, 0x0C3268), div=kf(ROM, 0x0C326C), lo=kf(ROM, 0x0C3270), hi=kf(ROM, 0x0C3274),
         rpm_on=kf(ROM, 0x0C327C), rpm_off=kf(ROM, 0x0C3280), maf_off=kf(ROM, 0x0C3284), maf_on=kf(ROM, 0x0C3288),
         bmax=kf(ROM, 0x0C328C), bat_on=kf(ROM, 0x0D93EC), bat_hys=kf(ROM, 0x0D93F0), dp_max=kf(ROM, 0x0D93F4),
         cnt=ROM[0x0D93B0])
report('I2', (C['mode'], C['alt'], C['n1'], C['n2'], C['n3'], C['nsamp'], C['cd']) == (0, 1, 62, 62, 15, 15, 32)
       and (C['lo'], C['hi'], C['bmax'], C['dp_max'], C['cnt']) == (0.0, 240.0, 140.0, 60.0, 10),
       'constants: ' + ', '.join(f'{k}={v:g}' for k, v in C.items()))

TAB = {r: DT.read_table(ROM, r) for r in RECS}


def tab1(rec, x, tabs=None):
    t = (tabs or TAB)[rec]
    ax, d = t['axes']['x'], t['values']
    if x <= ax[0]:
        return d[0]
    if x >= ax[-1]:
        return d[-1]
    for i in range(len(ax) - 1):
        if ax[i] <= x <= ax[i + 1]:
            return d[i] + (d[i + 1] - d[i]) * (x - ax[i]) / (ax[i + 1] - ax[i])


def seg(ax, x):
    if x <= ax[0]:
        return 0, 0.0
    if x >= ax[-1]:
        return len(ax) - 2, 1.0
    for i in range(len(ax) - 1):
        if ax[i] <= x <= ax[i + 1]:
            return i, (x - ax[i]) / (ax[i + 1] - ax[i])


def tab2(p, t):
    """0x0BE8E4 with axis A = pressure (y, 4 points), axis B = IAT (x, 5 points); values[iB][iA]."""
    tb = TAB[REC_RHO]
    i, u = seg(tb['axes']['y'], p)
    j, v = seg(tb['axes']['x'], t)
    V = tb['values']
    return ((1 - u) * (1 - v) * V[j][i] + u * (1 - v) * V[j][i + 1] + (1 - u) * v * V[j + 1][i] + u * v * V[j + 1][i + 1])


# ------------------------------------------------------------------------------------------------ P table shapes
tp = TAB[REC_P]
okP = all(abs(vv - xx / 760.0) < 1e-4 for xx, vv in zip(tp['axes']['x'], tp['values']))
report('P1', okP, '0x0AAEF4 = axis / 760 at all 8 breakpoints (410..760): the pressure factor is [2200] / 760')
ti = TAB[REC_IAT]
report('P2', abs(tab1(REC_IAT, 20.0) - 1.0) < 1e-3 and ti['values'][0] > 1.11 and ti['values'][-1] < 0.83,
       f'0x0AAEE0 (IAT) {ti["values"][0]:.4f} at -40 .. {tab1(REC_IAT, 20.0):.4f} at 20 .. {ti["values"][-1]:.4f} at 110')
tbt = TAB[REC_BATT]
report('P3', abs(tab1(REC_BATT, 13.5) - 1.0) < 1e-4, f'0x0AAECC (battery) 1.0 at 13.5 V, {tbt["values"][0]:.4f} at '
       f'8.5 V, {tbt["values"][-1]:.4f} at 16.5 V')
report('P4', abs(tab2(760.0, 20.0) - 1.2048) < 1e-3, f'0x0AB088(760, 20) = {tab2(760.0, 20.0):.4f} (dry air at '
       '760 mmHg and 20 C is 1.204 kg/m^3)')

# ------------------------------------------------------------------------------------------------ F the factors
CALLEES = (0x0252D4, 0x02538C, 0x025660, 0x025818)


def factors_run(rom, n, tabs=None):
    e = new(rom)
    for a in CALLEES:
        e.stub(a)
    ok = True
    for _ in range(n):
        vb, vt, vp = RNG.uniform(6, 18), RNG.uniform(-50, 130), RNG.uniform(380, 800)
        setf(e, 0x4130, vb)
        setf(e, 0x6364, vt)
        setf(e, 0x2200, vp)
        run(e, 0x02528A)
        ok &= close(f(e, 0x68F0), tab1(REC_BATT, vb, tabs)) and close(f(e, 0x68F4), tab1(REC_IAT, vt, tabs)) \
            and close(f(e, 0x68F8), tab1(REC_P, vp, tabs))
    return ok


for k in ROMS:
    report('F1' if k == '20.19c' else f'F1/{k}', factors_run(ROMS[k], 400),
           f'{k}: 400 random states; [68F0] / [68F4] / [68F8] = the three tables of [4130] / [6364] / [2200]')

# ------------------------------------------------------------------------------------------------ G 0x0252D4


def g_model(s, cut, rpm, maf):
    if cut:
        s['6906'] = C['cd']
    elif s['6906'] > 0:
        s['6906'] -= 1
    if not (C['rpm_on'] > rpm):
        s['6909'] = 1
    elif C['rpm_off'] > rpm:
        pass
    else:
        pass
    if C['rpm_on'] > rpm and not (C['rpm_off'] > rpm):
        pass
    if C['rpm_on'] > rpm and C['rpm_off'] > rpm:
        s['6909'] = 0
    if not (C['maf_off'] > maf):
        s['690A'] = 0
    elif C['maf_on'] > maf:
        s['690A'] = 1
    if s['8E68'] == 1:
        if C['alt'] == 1 and (cut or s['6906'] > 0):
            s['68EF'] = 1
        elif s['6909'] == 1 and s['690A'] == 1:
            s['68EF'] = 1


okG, sets = True, 0
for trial in range(60):
    e = new(ROM)
    s = {'6906': 0, '6909': 0, '690A': 0, '68EF': 0, '8E68': RNG.choice((0, 1, 1))}
    for a, v in (('6906', 0),):
        setw(e, 0x6906, v)
    for a in (0x6909, 0x690A, 0x68EF, 0x7C68):
        setb(e, a, 0)
    setb(e, 0x8E68, s['8E68'])
    for p in range(80):
        cut = RNG.random() < 0.05
        rpm = RNG.choice((RNG.uniform(0, 7000), RNG.uniform(9500, 12000)))
        maf = RNG.choice((RNG.uniform(-2, 300), RNG.uniform(-0.5, 1.5)))
        setb(e, 0x7C68, 1 if cut else 0)
        setf(e, 0x6624, rpm)
        setf(e, 0x63C4, maf)
        run(e, 0x0252D4)
        g_model(s, cut, rpm, maf)
        got = {'6906': w(e, 0x6906), '6909': b(e, 0x6909), '690A': b(e, 0x690A), '68EF': b(e, 0x68EF)}
        okG &= all(got[k] == s[k] for k in got)
    sets += s['68EF']
report('G1', okG, f'0x0252D4 over 60 x 80 random passes: [6906] reload {C["cd"]} on a cut ([7C68] = 1) else count down; '
       f'[6909] = 1 at rpm >= {C["rpm_on"]:g} / 0 below {C["rpm_off"]:g}; [690A] = 0 at MAF >= {C["maf_off"]:g} / 1 '
       f'below {C["maf_on"]:g}; [68EF] set (sticky) with [8E68] = 1 and a cut now or in the last {C["cd"]} passes '
       f'({sets} runs set it)')

# ------------------------------------------------------------------------------------------------ L 0x02538C


def pack(v):
    return ((v & 0xFF) << 8) | (~v & 0xFF)


def l_init(e, r13=0):
    for a in (0x68CC, 0x68C8, 0x224C):
        setf(e, a, 0.0)
    for a in (0x68E8, 0x68EA, 0x6900, 0x6902, 0x6904, 0x365C):
        setw(e, a, 0)
    setw(e, 0x225C, pack(r13))
    for a in (0x224C + 4, 0x224C + 6):
        setw(e, a, 0)
    for a in (0x68EC, 0x68ED, 0x68EF, 0x8E69):
        setb(e, a, 0)


def l_model(s, inp):
    """One call of 0x02538C (C3034 != 90), state s, inputs inp. Returns nothing; updates s."""
    r13 = s['225C']
    if inp['8E7E'] != 0 or inp['8E46'] != 1 or inp['8E68'] != 1:
        s.update(sum=0.0, n=0, m=0, c1=0, c2=0, c3=0)
        return
    if s['n'] > C['nsamp']:
        r14 = 0
        if r13 == 0:
            r14 = 1
            s['68EC'] = 1
        elif s['68EF'] == 0:
            s['68ED' if inp['8E69'] == 1 else '68EC'] = 1
            r14 = 1
        else:
            s['68ED' if inp['8E69'] == 1 else '68EC'] = 1
        if r14:
            s['224C'] = min(max(s['sum'] / s['m'], C['lo']), C['hi'])
            s['wrote'] += 1
        s.update(c1=0, c2=0, c3=0, **{'225C': 1})
        return
    if r13 == 0:
        s['c1'] = min(s['c1'] + 1, 65535)
        s['c2'] = s['c3'] = 0
        ph = 1
    elif inp['8E69'] == 1:
        s['c3'] = min(s['c3'] + 1, 65535)
        s['c2'] = 0
        s['c1'] = 0
        ph = 3
    else:
        s['c2'] = min(s['c2'] + 1, 65535)
        s['c3'] = 0
        s['c1'] = 0
        ph = 2
    if (ph == 1 and s['c1'] >= C['n1']) or (ph == 2 and s['c2'] >= C['n2']) or (ph == 3 and s['c3'] >= C['n3']):
        x = (inp['6568'] - inp['2200']) / inp['F0'] / inp['F4'] / inp['F8']
        s['x'] = x
        s['sum'] += x
        s['n'] = min(s['n'] + 1, 65535)
        s['m'] = min(s['m'] + 1, 65535)
    else:
        s['sum'], s['n'], s['m'] = 0.0, 0, 0


def l_set(e, inp):
    for a, k in ((0x8E7E, '8E7E'), (0x8E46, '8E46'), (0x8E68, '8E68'), (0x8E69, '8E69')):
        setb(e, a, inp[k])
    setf(e, 0x6568, inp['6568'])
    setf(e, 0x2200, inp['2200'])
    setf(e, 0x68F0, inp['F0'])
    setf(e, 0x68F4, inp['F4'])
    setf(e, 0x68F8, inp['F8'])


def l_cmp(e, s):
    got = dict(sum=f(e, 0x68CC), n=w(e, 0x68E8), m=w(e, 0x68EA), c1=w(e, 0x6900), c2=w(e, 0x6902), c3=w(e, 0x6904),
               **{'225C': b(e, 0x225C), '68EC': b(e, 0x68EC), '68ED': b(e, 0x68ED), '224C': f(e, 0x224C)})
    return all((close(got[k], s[k], 1e-4) if isinstance(s[k], float) else got[k] == s[k]) for k in got), got


def l_inputs(steady=None):
    vb, vt, vp = RNG.uniform(9, 16), RNG.uniform(-20, 110), RNG.uniform(450, 790)
    dp = steady if steady is not None else RNG.uniform(-20, 300)
    return {'8E7E': 0, '8E46': 1, '8E68': 1, '8E69': 0, '6568': vp + dp, '2200': vp,
            'F0': tab1(REC_BATT, vb), 'F4': tab1(REC_IAT, vt), 'F8': tab1(REC_P, vp)}


# L1: a first learn from [225C] = 0 with steady inputs: finish on pass n1 + nsamp + 1, [224C] = normalised rise
okL1, detail = True, ''
for trial in range(12):
    e = new(ROM)
    l_init(e)
    dp = RNG.uniform(5, 200)
    inp = l_inputs(steady=dp)
    s = dict(sum=0.0, n=0, m=0, c1=0, c2=0, c3=0, wrote=0, x=0.0, **{'225C': 0, '68EC': 0, '68ED': 0, '68EF': 0,
                                                                      '224C': 0.0})
    l_set(e, inp)
    first = None
    for p in range(1, 120):
        run(e, 0x02538C)
        l_model(s, inp)
        ok, got = l_cmp(e, s)
        okL1 &= ok
        if first is None and b(e, 0x68EC) == 1:
            first = p
    want = min(max(dp / inp['F0'] / inp['F4'] / inp['F8'], 0.0), 240.0)
    okL1 &= first == C['n1'] + C['nsamp'] + 1 and close(f(e, 0x224C), want, 1e-4) and b(e, 0x225C) == 1
    detail = f'e.g. rise {dp:.1f} mmHg -> [224C] {f(e, 0x224C):.3f}, finished on pass {first}'
report('L1', okL1, f'first learn ([225C] = 0, steady inputs, 12 runs): [68EC] = 1 and [225C] = 1 on pass '
       f'{C["n1"]} + {C["nsamp"] + 1}; [224C] = rise / ([68F0] [68F4] [68F8]), clamped 0..240; {detail}')

# L2: random sequences against the model (all three phases, resets, clamp, [68EF])
okL2, finishes = True, 0
for trial in range(150):
    e = new(ROM)
    r13 = RNG.choice((0, 1))
    l_init(e, r13)
    ef = RNG.choice((0, 0, 1))
    setb(e, 0x68EF, ef)
    s = dict(sum=0.0, n=0, m=0, c1=0, c2=0, c3=0, wrote=0, x=0.0, **{'225C': r13, '68EC': 0, '68ED': 0, '68EF': ef,
                                                                      '224C': 0.0})
    inp = l_inputs()
    inp['8E69'] = RNG.choice((0, 1))
    for p in range(160):
        if RNG.random() < 0.3:
            inp.update({k: v for k, v in l_inputs().items() if k in ('6568', '2200', 'F0', 'F4', 'F8')})
        if RNG.random() < 0.01:
            inp['8E7E'] = 1 - inp['8E7E']
        if RNG.random() < 0.005:
            inp['8E69'] = 1 - inp['8E69']
        l_set(e, inp)
        run(e, 0x02538C)
        l_model(s, inp)
        ok, got = l_cmp(e, s)
        okL2 &= ok
    finishes += s['wrote'] > 0
report('L2', okL2, f'150 random runs x 160 passes (phase 1 / 2 / 3, input changes, sequencer byte toggled): model holds '
       f'on every pass ({finishes} runs wrote [224C]); with [68EF] = 1 a re-learn sets the flag but keeps [224C]')

# L3: clamp
e = new(ROM)
l_init(e)
inp = l_inputs(steady=600.0)
inp.update(F0=0.5, F4=1.0, F8=1.0)
l_set(e, inp)
for p in range(90):
    run(e, 0x02538C)
report('L3', f(e, 0x224C) == 240.0, f'a normalised rise of 1200 is stored as {f(e, 0x224C):g} (upper clamp 0x0C3274)')

# ------------------------------------------------------------------------------------------------ O 0x025660


def lag(A, B, k, eps):
    if math.isnan(B) or math.isinf(B):
        return A
    r = A + (1 - k) * (B - A)
    return A if eps > abs(A - r) else r


def o_model(s, inp):
    on = inp['8E7E'] == 1 and inp['9720'] == 0
    prod = inp['224C'] * inp['F0'] * inp['F4'] * inp['F8']
    acc = s['2254']
    if on:
        s['68D0'] = prod - inp['6574']
        s['68E0'] = tab1(REC_FLOW, s['68D0'])
        s['68D4'] = lag(s['68E0'], s['68D4'], C['k'], 0.0152587890625)
        s['68FC'] = tab2(inp['2200'], inp['6364'])
        s['68D8'] = s['68D4'] * s['68FC'] / 60.0
        s['68DC'] = inp['224C'] / C['div']
        acc = min(max(acc + s['68D8'], 0.0), 76800.0)
    else:
        s['68D0'] = s['68D4'] = s['68D8'] = 0.0
    if s['6908'] == 0 and inp['8E49'] == 1:
        acc = 0.0
    s['2254'] = acc
    s['6908'] = inp['8E49']
    s['68E4'] = prod - inp['6574'] if (inp['9720'] == 0 and inp['225C'] == 1) else 412.0


okO, ons, zeroed = True, 0, True
for trial in range(80):
    e = new(ROM)
    s = {'68D0': 0.0, '68D4': 0.0, '68D8': 0.0, '68E0': 0.0, '68FC': 0.0, '68DC': 0.0, '2254': 0.0, '6908': 0,
         '68E4': 0.0}
    for a in (0x68D0, 0x68D4, 0x68D8, 0x68E0, 0x68FC, 0x68DC, 0x2254, 0x68E4):
        setf(e, a, 0.0)
    setw(e, 0x2254 + 4, 0)
    setw(e, 0x2254 + 6, 0)
    setb(e, 0x6908, 0)
    inp = {'8E7E': 0, '9720': 0, '8E49': 0, '225C': 1}
    for p in range(100):
        vb, vt, vp = RNG.uniform(9, 16), RNG.uniform(-30, 100), RNG.uniform(480, 790)
        inp.update({'224C': RNG.uniform(0, 240), 'F0': tab1(REC_BATT, vb), 'F4': tab1(REC_IAT, vt),
                    'F8': tab1(REC_P, vp), '6574': RNG.uniform(0, 120), '2200': vp, '6364': vt})
        if RNG.random() < 0.08:
            inp['8E7E'] = 1 - inp['8E7E']
        if RNG.random() < 0.03:
            inp['9720'] = 1 - inp['9720']
        if RNG.random() < 0.05:
            inp['8E49'] = 1 - inp['8E49']
        if RNG.random() < 0.05:
            inp['225C'] = RNG.choice((0, 1, 2))
        setb(e, 0x8E7E, inp['8E7E'])
        setb(e, 0x9720, inp['9720'])
        setb(e, 0x8E49, inp['8E49'])
        setw(e, 0x225C, pack(inp['225C']))
        setf(e, 0x224C, inp['224C'])
        for a, k in ((0x68F0, 'F0'), (0x68F4, 'F4'), (0x68F8, 'F8'), (0x6574, '6574'), (0x2200, '2200'),
                     (0x6364, '6364')):
            setf(e, a, inp[k])
        run(e, 0x025660)
        o_model(s, inp)
        for k in ('68D0', '68D4', '68D8', '2254', '68E4'):
            okO &= close(f(e, int(k, 16)), s[k], 1e-4)
        okO &= b(e, 0x6908) == s['6908']
        if inp['8E7E'] == 1 and inp['9720'] == 0:
            ons += 1
            for k in ('68E0', '68FC', '68DC'):
                okO &= close(f(e, int(k, 16)), s[k], 1e-4)
        else:
            zeroed &= f(e, 0x68D0) == 0.0 and f(e, 0x68D4) == 0.0 and f(e, 0x68D8) == 0.0
report('O1', okO, f'0x025660 over 80 x 100 random passes ({ons} with the sequencer byte on): [68D0] = [224C] [68F0] '
       '[68F4] [68F8] - [6574]; [68E0] = 0x0AAF08([68D0]); [68D4] = half-step lag of it; [68FC] = 0x0AB088([2200], '
       'IAT); [68D8] = [68D4] [68FC] / 60; [68DC] = [224C] / 188.16; [2254] += [68D8] (0..76800, 0 on a rising edge '
       'of [8E49]); [68E4] = the same product - [6574] when [225C] = 1, else 412')
report('O2', zeroed, 'whenever [8E7E] != 1 or [9720] != 0, [68D0] = [68D4] = [68D8] = 0.0 -- the only route of the three '
       'factors into the closed-loop target (([63C4] + [68D8]) / [63C4], 0x033186) is then 1')

# ------------------------------------------------------------------------------------------------ E 0x025818
okE = True
for trial in range(300):
    e = new(ROM)
    r13, v = RNG.choice((0, 1, 2)), RNG.uniform(0, 240)
    setb(e, 0x68EE, 1)
    setw(e, 0x225C, pack(r13))
    setf(e, 0x224C, v)
    run(e, 0x025818)
    okE &= b(e, 0x68EE) == (0 if (r13 == 1 and v > C['bmax']) else 1)
report('E1', okE, f'0x025818: [68EE] (1 from 0x02527A at start-up) := 0 when [225C] = 1 and [224C] > {C["bmax"]:g}')

# ------------------------------------------------------------------------------------------------ A 0x059FB4
okA, hits = True, 0
for trial in range(60):
    e = new(ROM)
    s = {'8E78': 0, '8E7D': 0, '8E76': 0}
    for a in (0x8E78, 0x8E7D, 0x8E76, 0x8E64):
        setb(e, a, 0)
    for p in range(120):
        batt, dpx = RNG.uniform(7, 15), RNG.uniform(0, 120)
        on, flt = RNG.random() < 0.6, RNG.random() < 0.05
        setf(e, 0x4130, batt)
        setf(e, 0x68E4, dpx)
        setb(e, 0x8E46, 1 if on else 0)
        setb(e, 0x9720, 1 if flt else 0)
        run(e, 0x059FB4)
        if not (C['bat_on'] > batt):
            s['8E78'] = 1
        elif C['bat_on'] - C['bat_hys'] > batt:
            s['8E78'] = 0
        if on:
            if not (dpx > C['dp_max']):
                s['8E7D'] = 1
        else:
            s['8E7D'] = 0
        s['8E76'] = min(s['8E76'] + 1, 255) if on else 0
        r = 1 if (s['8E78'] == 1 and not flt and (s['8E7D'] == 1 or (on and s['8E76'] >= C['cnt']))) else 0
        hits += r
        okA &= (b(e, 0x8E78), b(e, 0x8E7D), b(e, 0x8E76), b(e, 0x8E64)) == (s['8E78'], s['8E7D'], s['8E76'], r)
report('A1', okA, f'0x059FB4 over 60 x 120 passes: [8E78] = 1 at battery >= {C["bat_on"]:g} V, 0 below '
       f'{C["bat_on"] - C["bat_hys"]:g}; with [8E46] = 1, [8E7D] := 1 once [68E4] <= {C["dp_max"]:g} (sticky), '
       f'[8E76] counts passes; [8E64] = [8E78] and no secondary-air code and ([8E7D] or [8E76] >= {C["cnt"]}) '
       f'({hits} passes set it)')

# ------------------------------------------------------------------------------------------------ S static scan
FS = json.load(open(os.path.join(REPO, 'disassembly/maps/function_census.json')))['functions']
ENT = sorted((int(x['entry'], 16), int(x['end'], 16)) for x in FS)
STARTS = [a for a, _ in ENT]
GROUP = {0x02527A, 0x02528A, 0x0252D4, 0x02538C, 0x025660, 0x025818}
TARGET = set(range(0xFFFF68F0, 0xFFFF68FC))


def fn_of(pc):
    i = bisect.bisect_right(STARTS, pc) - 1
    return ENT[i] if i >= 0 and pc < ENT[i][1] else None


def reach(e0, e1, pc_load, reg):
    """Cells reached through `reg` after the load at pc_load, until reg is reassigned (linear, 40 insns)."""
    cells, r0 = set(), None
    for pc, wd, txt, _ in D.disasm(ROM, pc_load + 2, min(e1, pc_load + 82)):
        t = txt.replace(' ', '')
        if t.startswith('mov#') and t.endswith(',r0'):
            v = int(t[4:-3], 0)
            r0 = v - 256 if v > 127 else v
        if f'@(r0,r{reg})' in t:
            cells.add(('r0', r0))
        elif f',r{reg})' in t and '@(' in t:
            d = t.split('@(')[1].split(',')[0]          # sh2e_disasm prints the displacement already in bytes
            cells.add(('disp', int(d, 0)))
        elif f'@r{reg}' in t:
            cells.add(('direct', 0))
        if t.endswith(f',r{reg}') and not t.startswith(('cmp', 'tst', 'fcmp')):
            break
    return cells


okS, bad, seen = True, [], set()
for pc in range(0, len(ROM) - 2, 2):
    wd = struct.unpack('>H', ROM[pc:pc + 2])[0]
    if wd >> 12 != 0xD:
        continue
    a = ((pc + 4) & ~3) + (wd & 0xFF) * 4
    lit = struct.unpack('>I', ROM[a:a + 4])[0]
    if not (0xFFFF68B0 <= lit <= 0xFFFF693C):
        continue
    fe = fn_of(pc)
    if not fe or fe[0] in GROUP:
        continue
    seen.add(fe[0])
    for kind, v in reach(fe[0], fe[1], pc, (wd >> 8) & 0xF):
        if kind == 'r0':
            hit = v is None or (lit + v) in TARGET
        elif kind == 'disp':
            hit = (lit + v) in TARGET
        else:
            hit = lit in TARGET
        if hit:
            bad.append((hex(fe[0]), hex(lit), kind, v))
okS = not bad
report('S1', okS, f'{len(seen)} functions outside the group load a base in 0xFFFF68B0..0xFFFF693C; none reaches '
       f'[68F0]..[68FB] directly or by a resolved index (unresolved: {bad[:4]})')

# ------------------------------------------------------------------------------------------------ N negative control
rec = ROM[REC_IAT:REC_IAT + 12]
dptr = struct.unpack('>I', rec[8:12])[0]
mut = bytearray(ROM)
old = struct.unpack('>H', ROM[dptr + 6:dptr + 8])[0]
mut[dptr + 6:dptr + 8] = struct.pack('>H', old ^ 0x2000)
report('N1', not factors_run(bytes(mut), 200), f'a copy with cell 3 of 0x0AAEE0 (data at {dptr:#08x}) changed disagrees')

print(f'{CALLS[0]} emulated calls')
if FAILS:
    print('FAILED:', ' '.join(FAILS))
    sys.exit(1)
print('ALL PASS')
