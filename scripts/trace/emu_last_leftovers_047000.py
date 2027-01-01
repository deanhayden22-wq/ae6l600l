#!/usr/bin/env python3
"""Corrections item 319: last small functions of 0x047000..0x06FFFF and three open cells.

  I1  same code in stock, 20.19c and 20.19e
  A1  [5C10] and [5C14] are written by the front-sensor heater code through the pointer table 0x063608
  A2  [24A8] is written by the air-pump defaults and restore code
  B1  0x04FC54: [85D0] = pedal opening that belongs to the torque request [8574], from the map of the SI-DRIVE mode
  B2  0x0161EC: [85D0] -> byte [5DD5] of message 0x601, 0.392 % per bit, top 100 %
  C1  0x055FB8: [3474] needs four conditions
  D1  0x0582E0 .. 0x058458: store a test value and "failed" / "passed" with inverse copies
  D2  0x0556F0 sum limited to 0..[8C3C]
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import desc_types as D
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
f32 = lambda b: struct.unpack('>f', struct.pack('>I', b & 0xFFFFFFFF))[0]


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh():
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4):
        e.stub(s, r0=0)
    return e


def getf(e, a):
    return f32(e.read(A(a), 4))


def putf(e, a, v):
    e.write(A(a), 4, T.f2b(float(v)))


def main():
    rng = ((0x486EE, 0x48732), (0x4AFFC, 0x4B04E), (0x4FC54, 0x4FCF6), (0x55FB8, 0x5604E), (0x582E0, 0x584BE), (0x59348, 0x593EA), (0x161EC, 0x16240), (0x12B16, 0x12EBE), (0xAF328, 0xAF37C))
    bad = [k for k, b in BINS.items() if any(b[lo:hi] != C[lo:hi] for lo, hi in rng)]
    report('I1', not bad, f'same code {bad}')
    tab = [int.from_bytes(C[0x63608 + 4 * i:0x6360C + 4 * i], 'big') & 0xFFFF for i in range(4)]
    v = {}
    for ohm in (30., 60., 200., 1000.):
        e = fresh()
        for w in range(0x4000, 0xBF00, 4):
            putf(e, w, 1.)
        putf(e, 0x5C10, 77.)
        putf(e, 0x5C14, 77.)
        e.call(0x12B16, regs={4: 0x63608, 5: 0}, fregs={4: 14., 5: ohm})
        v[ohm] = round(getf(e, 0x5C10), 1), round(getf(e, 0x5C14), 1)
    report('A1', tab[:2] == [0x5C10, 0x5C14] and any(x[0] != 77. for x in v.values()) and any(x[1] != 77. for x in v.values()), f'table 0x063608 starts {[hex(x) for x in tab]}; ohm -> (wanted duty [5C10], smoothed [5C14]): {v}')
    e = fresh()
    e.write(A(0x24A8), 2, 0x1234)
    call(e, 0x6D8A2)
    report('A2', e.read(A(0x24A8), 2) != 0x1234, f'0x06D8A2 writes [24A8] = {e.read(A(0x24A8), 2):04X}')
    r = {}
    tb = D.read_table(C, 0xAF2D4)
    for mode in (0, 1, 2, 3):
        for q in (60., 100., 200.):
            e = fresh()
            e.write(A(0x65C5), 1, 1)
            e.write(A(0x5DB5), 1, mode)
            putf(e, 0x8574, q)
            putf(e, 0x85A0, 3200.)
            call(e, 0x4FC54)
            r[mode, q] = round(getf(e, 0x85D0), 2)
    row = tb['values'][tb['axes']['x'].index(3200.)]
    ped = tb['axes']['y']

    def back(q):
        i = next(i for i in range(1, len(row)) if row[i] >= q)
        return ped[i - 1] + (q - row[i - 1]) / (row[i] - row[i - 1]) * (ped[i] - ped[i - 1])
    report('B1', all(abs(r[m, q] - back(q)) < .05 for m, q in r), f'[85D0] = pedal % at which the map gives the torque request [8574], (mode, request) at 3200 rpm: {r}')
    s = {}
    for q in (0., 50., 100., 300.):
        e = fresh()
        putf(e, 0x85D0, q)
        putf(e, 0x65FC, 80.)
        call(e, 0x161EC)
        s[q] = e.read(A(0x5DD5), 1)
    report('B2', s[0.] == 0 and s[50.] in (127, 128) and s[100.] == s[300.] == 255, f'[85D0] -> [5DD5]: {s}')
    good = {}
    for name, off in (('all four', None), ('spring', 0xA5DF), ('cut-off', 0x6ACE), ('ten steps', 0x6ACF), ('last', 0xA38F)):
        e = fresh()
        for a in (0xA5DF, 0x6ACE, 0x6ACF, 0xA38F):
            e.write(A(a), 1, int(a != off))
        call(e, 0x55FB8)
        good[name] = e.read(A(0x3474), 1)
    report('C1', good == {'all four': 1, 'spring': 0, 'cut-off': 0, 'ten steps': 0, 'last': 0}, f'[3474] with one missing: {good}')
    out = {}
    for f, args in ((0x582E0, 1), (0x583D2, 0), (0x5836C, 3), (0x58458, 3), (0x58404, 2)):
        e = fresh()
        e.R[4], e.R[5], e.R[6], e.R[7] = A(0x9000), A(0x9010), 0x1234, A(0x9020)
        sp0 = {4: A(0x9000), 5: A(0x9010), 6: 0x1234, 7: A(0x9020)}
        from sh2e_emu import STACK_TOP
        for i, v in enumerate((0x5678, A(0x9030), 0x9ABC)):
            e.write(STACK_TOP + 4 * i, 4, v)
        e.call(f, regs=sp0)
        out[hex(f)] = (e.read(A(0x9000), 1), f'{e.read(A(0x9010), 4):08X}')
    report('D1', [v[0] for v in out.values()] == [0, 0, 0, 1, 1] and out['0x582e0'][1] == '1234EDCB', f'(result byte, value) per helper: {out}')
    e = fresh()
    for a, v in ((0x8C28, 30.), (0x8C2C, 40.), (0x8C30, 50.), (0x8C3C, 100.)):
        putf(e, a, v)
    call(e, 0x556F0)
    x = getf(e, 0x8C24)
    report('D2', x == 100., f'30 + 40 + 50 limited to [8C3C] = 100 -> [8C24] = {x}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
