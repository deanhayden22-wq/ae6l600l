#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/knock_task_leftovers_trace.txt -- the rest of the knock task 0x04AA58:
0x044E04's mode decision, 0x04530A, and the writers of [8226] [8238] [821C] [8218] [8254] (Batch 9 row 19,
corrections item 157).

    python3 scripts/trace/emu_knock_task_leftovers.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   the code and the constants are identical in all three bins (the FLKC-band breakpoints 0x0D2F0C.. are not, and
      are read)
  M   0x044E04: the hysteresis bytes [824E] (coolant) / [8251] (atmospheric pressure) and the mode byte [822D]: 0 on every
      call as shipped; with 0x0D299B != 0 it can only be 0 or 95 (0x0D299D = 0); a copy with 0x0D299D raised reaches
      10 and 98 (positive control)
  P   0x04530A: [8226] / [820C] from the pedal figure [8584] against 85
  T   0x045572: [8252] (IAT >= 38, cleared below 35), [8238] = [8252], [8218] ramp with step 0x0D2E98 = 0.0
  R   0x045670: [8232] / [8220] by mode, [821C] = min([821C] + [8220], 1) if [822C] >= [8232] else 0
  C   a chain of the five writers from an engine stop over 2,000 random passes: [822D] = 0, [821C] = 1.0, [8218] = 0.0
  D   differential: the FBKC routine 0x04438C, the FBKC step enable 0x0448F4, the knock-advance blend 0x045970 and the
      probe functions 0x0450AE / 0x045354 / 0x044834 write the same bytes whatever [8226] [8238] [821C] [8218] [8254]
      [824E] [8251] [8252] [820C] hold, with [822D] in {0, 95}; with [822D] = 10 and 0x0D299B = 1 they do not
      (positive control)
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
RNG = random.Random(20261229)
FAILS = []
CALLS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def R(a):
    return 0xFFFF0000 | a


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def new(rom, stubs=None):
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    for a, v in (stubs or {}).items():
        e.stub(a, r0=v)
    return e


def run(e, entry):
    e.call(entry)
    CALLS[0] += 1


def b(e, a):
    return e.read_u8(R(a))


def fl(e, a):
    return e.read_f32(R(a))


def setb(e, a, v):
    e.ram_u8(R(a), v)


def setf(e, a, v):
    e.ram_f32(R(a), v)


def setw(e, a, v):
    e.ram_u16(R(a), v)


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x044E04, 0x045098), (0x044F64, 0x044FB4), (0x0451E4, 0x045210), (0x04530A, 0x045354), (0x045460, 0x045474),
         (0x045572, 0x0455E6), (0x045670, 0x0456E0), (0x045718, 0x045780), (0x0D299B, 0x0D29A7), (0x0D29E4, 0x0D29E6),
         (0x0D2E1C, 0x0D2E4C), (0x0D2E60, 0x0D2E64), (0x0D2E78, 0x0D2E7C), (0x0D2E94, 0x0D2E9C), (0x0D2EB4, 0x0D2EBC),
         (0x063E88, 0x063EB0)]
same = all(ROMS[k][a:z] == ROM[a:z] for k in ROMS for a, z in SPANS)
report('I1', same, 'code 0x044E04..0x045097, 0x04530A..0x045353, 0x045572..0x0455E5, 0x045670..0x0456DF with pools, the '
       'bytes 0x0D299B..A6, 0x0D29E4, the floats 0x0D2E1C..4B, 0x0D2E60, 0x0D2E78, 0x0D2E94..9B, 0x0D2EB4..BB and the '
       'pointer lists 0x063E88 / 0x063E98 are identical in stock, 20.19c and 20.19e')
C = dict(master=ROM[0x0D299B], n35=ROM[0x0D299C], m22f=ROM[0x0D299D], m230=ROM[0x0D299E], n255=ROM[0x0D299F],
         m22e=ROM[0x0D29A0], s10=ROM[0x0D29A3], s98=ROM[0x0D29A4], ect_on=kf(ROM, 0x0D2E1C), ect_off=kf(ROM, 0x0D2E20),
         iat_lo=kf(ROM, 0x0D2E24), iat_hi=kf(ROM, 0x0D2E28), atm=kf(ROM, 0x0D2E2C), iam=kf(ROM, 0x0D2E30),
         neg=kf(ROM, 0x0D2E34), deep=kf(ROM, 0x0D2E38), pedal=kf(ROM, 0x0D2E78), iat38=kf(ROM, 0x0D2E60),
         iat_h=kf(ROM, 0x0D2E94), ramp=kf(ROM, 0x0D2E98), st10=kf(ROM, 0x0D2EB4), st98=kf(ROM, 0x0D2EB8))
report('I2', (C['master'], C['m22f'], C['ramp'], C['st10'], C['st98'], C['pedal']) == (0, 0, 0.0, 0.0, 0.0, 85.0),
       'constants: ' + ', '.join(f'{k}={v:g}' for k, v in C.items()))
BP = {k: ([kf(ROMS[k], struct.unpack('>I', ROMS[k][0x063E98 + 4 * i:0x063E9C + 4 * i])[0]) for i in range(6)],
          [kf(ROMS[k], struct.unpack('>I', ROMS[k][0x063E88 + 4 * i:0x063E8C + 4 * i])[0]) for i in range(4)])
      for k in ROMS}
report('I3', BP['stock'] != BP['20.19c'], 'the band breakpoints 0x044E04 counts against differ by bin (rpm / load): '
       + '; '.join(f'{k} {v[0]} / {[round(x, 3) for x in v[1]]}' for k, v in BP.items()))


# ------------------------------------------------------------------------------------------------ M mode byte
def mode_model(rom, s):
    c = lambda a: kf(rom, a)                                  # noqa: E731
    by = lambda a: rom[a]                                     # noqa: E731
    e824e = 1 if c(0x0D2E1C) > s['ect'] else (s['e824e'] if c(0x0D2E20) > s['ect'] else 0)
    a = c(0x0D2E2C)
    e8251 = 1 if a > s['atm'] else (s['e8251'] if f32(a + 2.0) > s['atm'] else 0)
    cells = s['cells']
    cnt = sum(1 for i in range(35) if c(0x0D2E34) > cells[5 * (i // 5) + i % 5])
    flag12 = 1 if cnt < by(0x0D299C) else 0
    rp = [kf(rom, struct.unpack('>I', rom[0x063E98 + 4 * i:0x063E9C + 4 * i])[0]) for i in range(6)]
    ld = [kf(rom, struct.unpack('>I', rom[0x063E88 + 4 * i:0x063E8C + 4 * i])[0]) for i in range(4)]
    r10 = sum(1 for x in rp if not x > c(0x0D2E3C))
    r8 = sum(1 for x in rp if not x > c(0x0D2E40))
    r9 = sum(1 for x in ld if not x > c(0x0D2E44))
    r11 = sum(1 for x in ld if not x > c(0x0D2E48))
    cnt2 = 0
    for row in range(r10, r8 + 1):
        for col in range(r9, r11 + 1):
            if c(0x0D2E38) > cells[5 * row + col]:
                cnt2 = min(cnt2 + 1, 255)
    flag16 = 1 if cnt2 < by(0x0D299F) else 0
    m = 0
    if (by(0x0D299B) != 0 and s['r_2f8fe'] != 1 and s['b3244'] & 1 and e824e != 1 and s['r_58524'] != 1
            and not c(0x0D2E24) > s['iat_min'] and c(0x0D2E28) > s['iat_min'] and e8251 != 1):
        if c(0x0D2E30) > s['iam'] or not flag12 or s['b822f'] >= by(0x0D299D) or s['b8230'] >= by(0x0D299E) \
                or not flag16:
            m = 95
        else:
            m = 98 if s['b822e'] >= by(0x0D29A0) else 10
    return m, e824e, e8251


def m_state(near=False):
    s = dict(ect=RNG.choice([RNG.uniform(-45, 120), -40.5, -39.5, -39.0]), atm=RNG.choice([RNG.uniform(850, 960), 901.0]),
             iat_min=RNG.choice([RNG.uniform(-30, 130), 119.5]) if not near else 119.5, iam=RNG.uniform(-0.2, 1.0),
             b3244=RNG.randrange(256), r_2f8fe=RNG.choice([0, 1, 2]), r_58524=RNG.choice([0, 1, 2]),
             e824e=RNG.choice([0, 1]), e8251=RNG.choice([0, 1]), b822e=RNG.randrange(256), b822f=RNG.randrange(256),
             b8230=RNG.randrange(256),
             cells=[RNG.choice([0.0, RNG.uniform(-25, 0), RNG.uniform(0, 2)]) for _ in range(35)])
    if near:
        s.update(ect=30.0, atm=950.0, r_2f8fe=0, r_58524=0, b3244=1, iam=1.0, e824e=0, e8251=0)
    return s


def m_run(rom, s):
    e = new(rom, {0x02F8FE: s['r_2f8fe'], 0x058524: s['r_58524']})
    setf(e, 0x6350, s['ect'])
    setf(e, 0x6898, s['atm'])
    setf(e, 0x3234, s['iam'])
    setb(e, 0x3244, s['b3244'])
    setf(e, 0x8210, s['iat_min'])
    for a, k in ((0x824E, 'e824e'), (0x8251, 'e8251'), (0x822E, 'b822e'), (0x822F, 'b822f'), (0x8230, 'b8230')):
        setb(e, a, s[k])
    for i, v in enumerate(s['cells']):
        setf(e, 0x3248 + 8 * i, v)
    run(e, 0x044E04)
    return b(e, 0x822D), b(e, 0x824E), b(e, 0x8251)


okM1, seen1 = True, set()
for rom in ROMS.values():
    for i in range(500):
        s = m_state(near=i % 3 == 0)
        got = m_run(rom, s)
        okM1 &= got == mode_model(rom, s) and got[0] == 0
        seen1.add(got[0])
report('M1', okM1, f'0x044E04 x 1,500 (x3 bins): [822D] = {sorted(seen1)} on every call; [824E] = 1 below -40 C coolant, '
       '0 from -39 C; [8251] = 1 below 900 atmospheric pressure, 0 from 902 (the model holds for both bytes)')

okM2, seen2 = True, set()
mut = bytearray(ROM)
mut[0x0D299B] = 1
for i in range(1500):
    s = m_state(near=i % 2 == 0)
    got = m_run(bytes(mut), s)
    okM2 &= got == mode_model(bytes(mut), s)
    seen2.add(got[0])
okM2 &= seen2 <= {0, 95}
report('M2', okM2, f'a copy with 0x0D299B = 1 (switched on), 1,500 calls: [822D] in {sorted(seen2)}; never 10 or 98, '
       'because [822F] >= 0x0D299D = 0 always holds')
mut2 = bytearray(mut)
mut2[0x0D299D] = 255
mut2[0x0D299E] = 255
mut2[0x0D29A0] = 128
seen3, okM3 = set(), True
for i in range(1500):
    s = m_state(near=True)
    s['b822f'], s['b8230'] = RNG.randrange(255), RNG.randrange(255)
    got = m_run(bytes(mut2), s)
    okM3 &= got == mode_model(bytes(mut2), s)
    seen3.add(got[0])
okM3 &= {10, 98} <= seen3
report('M3', okM3, f'positive control: 0x0D299B = 1, 0x0D299D / 0x0D299E = 255 and 0x0D29A0 = 128 reach modes {sorted(seen3)}; the '
       'model holds there too')

# ------------------------------------------------------------------------------------------------ P 0x04530A
okP = True
for rom in ROMS.values():
    for i in range(400):
        e = new(rom)
        ped = RNG.choice([RNG.uniform(0, 120), 85.0, 84.99])
        cnt = RNG.choice([0xFFFF, 0xFFFE, 0xFFFD, 0, RNG.randrange(0x10000)])
        rpm = RNG.uniform(600, 7000)
        setf(e, 0x8584, ped)
        setf(e, 0x6624, rpm)
        setw(e, 0x8226, cnt)
        setf(e, 0x820C, -1.0)
        run(e, 0x04530A)
        if not 85.0 > f32(ped):
            want, w20c = 0xFFFF, f32(rpm)
        else:
            want = 0 if cnt == 0xFFFF else (cnt + 1 if cnt < 0xFFFE else cnt)
            w20c = -1.0
        okP &= e.read_u16(R(0x8226)) == want and fl(e, 0x820C) == w20c
report('P1', okP, '0x04530A x 1,200: pedal figure [8584] >= 85 -> u16 [8226] := 0xFFFF and [820C] := rpm; below it the '
       'count restarts at 0 and climbs by 1 to 0xFFFE (0x044326 sets 0xFFFE at a stop)')

# ------------------------------------------------------------------------------------------------ T 0x045572
okT = True
for rom in ROMS.values():
    for i in range(400):
        stopped = RNG.choice([0, 0, 0, 1])
        e = new(rom, {0x022F92: stopped})
        iat = RNG.choice([RNG.uniform(10, 60), 38.0, 35.0, 34.9])
        h0, r0 = RNG.choice([0, 1]), RNG.choice([0.0, 0.5, 1.0])
        setf(e, 0x6364, iat)
        setb(e, 0x8252, h0)
        setf(e, 0x8218, r0)
        setb(e, 0x8238, 7)
        run(e, 0x045572)
        iat = f32(iat)
        h = 1 if not 38.0 > iat else (0 if 35.0 > iat else h0)
        if stopped:
            okT &= b(e, 0x8238) == 7 and fl(e, 0x8218) == r0 and b(e, 0x8252) == h
        else:
            okT &= b(e, 0x8252) == h and b(e, 0x8238) == h and fl(e, 0x8218) == r0
mut = bytearray(ROM)
mut[0x0D2E98:0x0D2E9C] = struct.pack('>f', 0.25)
e = new(bytes(mut), {0x022F92: 0})
setf(e, 0x6364, 20.0)
setb(e, 0x8252, 0)
setf(e, 0x8218, 0.0)
run(e, 0x045572)
okT &= fl(e, 0x8218) == 0.25
report('T1', okT, '0x045572 (task 0x04907C) x 1,200: [8252] = 1 from IAT 38 C, 0 below 35; while running [8238] := '
       '[8252] and [8218] := clamp([8218] -/+ 0x0D2E98, 0, 1) -- the step is 0.0, so [8218] never moves (a copy with '
       'step 0.25 moves it)')

# ------------------------------------------------------------------------------------------------ R 0x045670
okR = True
for rom in ROMS.values():
    for i in range(400):
        e = new(rom)
        m = RNG.choice([0, 0, 95, 10, 98])
        c0, s0, st0, r0 = RNG.randrange(256), RNG.randrange(256), RNG.choice([0.0, 0.125]), RNG.choice([0.0, 0.375, 1.0])
        setb(e, 0x822D, m)
        setb(e, 0x822C, c0)
        setb(e, 0x8232, s0)
        setf(e, 0x8220, st0)
        setf(e, 0x821C, r0)
        run(e, 0x045670)
        if m == 10:
            s0, st0 = rom[0x0D29A3], kf(rom, 0x0D2EB4)
        elif m == 98:
            s0, st0 = rom[0x0D29A4], kf(rom, 0x0D2EB8)
        want = min(f32(r0 + st0), 1.0) if c0 >= s0 else 0.0
        okR &= b(e, 0x8232) == s0 and fl(e, 0x8220) == st0 and fl(e, 0x821C) == want
report('R1', okR, '0x045670 x 1,200: mode 10 / 98 load [8232] / [8220] from 0x0D29A3 / 0x0D2EB4 or 0x0D29A4 / 0x0D2EB8 '
       '(255 / 0.0); then [821C] = min([821C] + [8220], 1) if [822C] >= [8232], else 0.0')

# ------------------------------------------------------------------------------------------------ C chain
okC = True
for rom in ROMS.values():
    e = new(rom, {0x022F92: 1, 0x02F8FE: 0, 0x058524: 0, 0x0456E0: 0, 0x04578C: 0, 0x0457D2: 0, 0x0457F4: 0})
    setf(e, 0x63F8, 0.3)
    run(e, 0x044326)                                         # key-on: engine stopped
    hot = []
    for i in range(2000):
        e.stubs[0x022F92] = (0, None, None)
        setf(e, 0x6364, RNG.uniform(10, 60))
        setf(e, 0x6624, RNG.uniform(700, 7000))
        setf(e, 0x8584, RNG.uniform(0, 100))
        setf(e, 0x6350, RNG.uniform(-10, 100))
        setf(e, 0x6898, RNG.uniform(880, 1000))
        setf(e, 0x3234, RNG.uniform(0, 1))
        setb(e, 0x3244, RNG.randrange(256))
        setf(e, 0x8210, RNG.uniform(0, 60))
        setb(e, 0x822C, RNG.randrange(256))
        for a in (0x045670, 0x045572, 0x04530A, 0x044E04):
            run(e, a)
        okC &= b(e, 0x822D) == 0 and fl(e, 0x821C) == 1.0 and fl(e, 0x8218) == 0.0
        hot.append(b(e, 0x8238))
    okC &= set(hot) == {0, 1}
report('C1', okC, '2,000 passes of 0x045670 / 0x045572 / 0x04530A / 0x044E04 after an engine stop (x3 bins), random '
       'sensors: [822D] = 0, [821C] = 1.0 and [8218] = 0.0 on every pass; [8238] follows IAT (0 and 1 both seen)')

# ------------------------------------------------------------------------------------------------ D differential
CELLS = [(0x8226, 2), (0x8238, 1), (0x821C, 4), (0x8218, 4), (0x8254, 1), (0x824E, 1), (0x8251, 1), (0x8252, 1),
         (0x820C, 4)]
TARGETS = (0x04438C, 0x0448F4, 0x045970, 0x0450AE, 0x045354, 0x044834)
FLT_SPOTS = list(range(0x80FC, 0x8300, 4))


def base_state(rng):
    st = {}
    for a in FLT_SPOTS:
        st[a] = struct.unpack('>I', struct.pack('>f', rng.choice([0.0, 1.0, rng.uniform(-4, 4), rng.uniform(0, 300)])))[0]
    by = {a: rng.choice([0, 1, 1, 2, rng.randrange(256)]) for a in range(0x8200, 0x8300)}
    sens = dict(rpm=rng.uniform(600, 7000), load=rng.uniform(0.2, 2.8), iat=rng.uniform(0, 60),
                iam=rng.uniform(0, 1), map=rng.uniform(300, 1500))
    return st, by, sens


def d_run(rom, entry, st, by, sens, mode, var, stubs=None):
    e = new(rom, stubs)
    for a, v in st.items():
        e.ram_u32(R(a), v)
    for a, v in by.items():
        e.ram_u8(R(a), v)
    for a, v in ((0x6624, sens['rpm']), (0x63F8, sens['load']), (0x6364, sens['iat']), (0x3234, sens['iam']),
                 (0x620C, sens['map']), (0x81F0, -1.0), (0x81F8, 0.05)):
        setf(e, a, v)
    setb(e, 0x822D, mode)
    for (a, n), v in zip(CELLS, var):
        e.write(R(a), n, v)
        for i in range(n):
            e.writes.pop(R(a) + i, None)
    e.writes.clear()
    try:
        run(e, entry)
    except E.EmuError as x:
        return ('err', str(x)[:60])
    return tuple(sorted(e.writes.items()))


def var_vals(rng):
    return [rng.choice([0, 0xFFFF, rng.randrange(0x10000)]), rng.choice([0, 1]),
            struct.unpack('>I', struct.pack('>f', rng.choice([0.0, 1.0, rng.random()])))[0],
            struct.unpack('>I', struct.pack('>f', rng.choice([0.0, 1.0, rng.random()])))[0],
            rng.choice([0, 1]), rng.choice([0, 1]), rng.choice([0, 1]), rng.choice([0, 1]),
            struct.unpack('>I', struct.pack('>f', rng.uniform(0, 8000)))[0]]


okD, nd, errs = True, 0, set()
for k, rom in ROMS.items():
    for i in range(120):
        st, by, sens = base_state(RNG)
        mode = RNG.choice([0, 0, 95])
        for entry in TARGETS:
            outs = {d_run(rom, entry, st, by, sens, mode, var_vals(RNG)) for _ in range(4)}
            nd += 4
            errs |= {o[1] for o in outs if o and o[0] == 'err'}
            okD &= len(outs) == 1
report('D1', okD and not errs, f'{nd} differential runs (x3 bins, 120 random knock-workspace states, [822D] 0 or 95): '
       '0x04438C (FBKC), 0x0448F4 ([8234]), 0x045970 (knock-advance term [8258]), 0x0450AE, 0x045354 and 0x044834 '
       'write exactly the same bytes whatever [8226] [8238] [821C] [8218] [8254] [824E] [8251] [8252] [820C] hold'
       + (f' (errors: {sorted(errs)[:2]})' if errs else ''))

mut = bytearray(ROM)
mut[0x0D299B] = 1
diff = {}
for i in range(150):
    st, by, sens = base_state(RNG)
    # reach FBKC's mode-10 branch (0x0445E2): first pass of [8248], [7F10] = 1, no knock byte, enables set
    for a in (0x8234, 0x824B, 0x824C, 0x8235):
        by[a] = 1
    by[0x8248], by[0x822C], by[0x824A] = 0, 255, 0
    st[0x81B8] = 0x00010000                              # [81BA] = 0 (no knock), [81BB] = 1
    st[0x7F10] = struct.unpack('>I', struct.pack('>f', 1.0))[0]
    st[0x7BE0] = 0x00000100                              # byte [7BE2] = 1
    stubs = {0x01CF22: 0, 0x02F8FE: 0, 0x029858: 0, 0x02997C: 0}
    for entry in (0x04438C, 0x045970):
        outs = set()
        for _ in range(4):
            e_var = var_vals(RNG)
            outs.add(d_run(bytes(mut), entry, st, by, sens, 10, e_var, stubs))
        diff[entry] = diff.get(entry, 0) + (len(outs) > 1)
report('D2', all(v > 0 for v in diff.values()), 'positive control: with 0x0D299B = 1 and [822D] = 10 the same test finds '
       f'dependence (states where the outputs differ: 0x04438C {diff[0x04438C]}, 0x045970 {diff[0x045970]} of 150)')

print(f'{CALLS[0]} emulated calls')
if FAILS:
    print('FAILED:', ' '.join(FAILS))
    sys.exit(1)
print('ALL PASS')
