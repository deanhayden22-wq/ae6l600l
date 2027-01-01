#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/torque_request_cap_trace.txt -- the torque limit another control unit can put on the
engine: the cap [8C58] / [8C54] on the driver's request, and the cylinder cut [7D10] (Batch 10 row 26, corrections item 221).

    python3 scripts/trace/emu_torque_request_cap.py          (about 45 s)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.  The mailbox read 0x005EA4 is stubbed: it returns 0 ("new
frame") for the frame under test and the test puts the eight data bytes in the buffer the message table 0x063690 names.

  I1  code, tables and constants are the same in the three bins
  F1  0x017F1C: frame 0x501 -> [5F5C] = 1.6 * b2, [5F60] = 1.6 * b3, [5F92] [5F93] [5F94] = bits 2, 1, 0 of b4, [5F78] = b5
  G1  0x018448: [5FB5] = 1 only when [5F94] == 1 and [5DDF] != 1 (all 65,536 pairs of values sampled)
  P1  0x055A02 against a model: [8C58] = max(target - loss + table(error) + integral, 0)
  E1  end to end: the frame caps logged [8558] while the pedal asks for more; bit 0 clear or [5DDF] = 1: no cap; pedal below: no effect
  X1  frame lost: 0x018348's defaults -- target 408, bits clear
  C1  0x03C396: cut index [7D10] is 8 (none) for every target above 0 and 2 for a target of exactly 0
  C2  0x03C516: with index 2, two firings of eight keep fuel
"""
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import desc_types as D                    # noqa: E402
import emu_requested_torque as T          # noqa: E402

RNG = random.Random(221)
FAILS = []
BINS = {'20.19c': T.REAL, 'stock': T.STOCK, '20.19e': T.REV_E}
C = T.REAL
f2b = T.f2b
b2f = lambda b: struct.unpack('>f', struct.pack('>I', b))[0]
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def run(e, a, **k):
    e.steps = 0
    e.call(a, **k)


rf = lambda e, a: b2f(e.read(A(a), 4))
rb = lambda e, a: e.read(A(a), 1)
wf = lambda e, a, x: e.write(A(a), 4, f2b(x))
wb = lambda e, a, x: e.write(A(a), 1, x)

R = ((0x17F1C, 0x181F2), (0x18240, 0x1846A), (0x55A02, 0x55B6C), (0x559C4, 0x559E6), (0x3C396, 0x3C5BE), (0x3C784, 0x3C7AA), (0x63690, 0x637C0),
     (0xAE828, 0xAE850), (0xAD440, 0xAD44C), (0xAC298, 0xAC2A4), (0xD6334, 0xD6350), (0xCC5B0, 0xCC5C0))
same = all(img[a:b] == C[a:b] for img in BINS.values() for a, b in R)
same &= all(D.read_table(img, x)['values'] == D.read_table(C, x)['values'] for img in BINS.values() for x in (0xAE828, 0xAE83C, 0xAD440, 0xAC298))
report('I1', same, 'code, message table, tables and constants identical in 20.19c, stock, 20.19e')


def frame(e, data, new=True):
    """one pass of the receive decoder with frame 0x501 new or absent"""
    rec = 0x63690 + 16
    assert struct.unpack('>I', C[rec:rec + 4])[0] == 0x501 and struct.unpack('>I', C[rec + 8:rec + 12])[0] == A(0x5F79)
    for i, b in enumerate(data):
        e.write(A(0x5F79 + i), 1, b)
    e.stub(0x5EA4, fn=lambda m: m.R.__setitem__(0, 0 if new and m.R[4] == rec else 1))
    for s in (0x317C, 0x3190):
        e.stub(s, r0=0)
    wf(e, 0x4130, 14.0)
    run(e, 0x17F1C)


bad = 0
for img in BINS.values():
    e = T.machine(img)
    e.init[:] = b'\x01' * len(e.init)
    for _ in range(60):
        d = [RNG.randrange(256) for _ in range(8)]
        frame(e, d)
        got = (round(rf(e, 0x5F5C), 2), round(rf(e, 0x5F60), 2), rb(e, 0x5F92), rb(e, 0x5F93), rb(e, 0x5F94), rb(e, 0x5F78))
        bad += got != (round(1.6 * d[2], 2), round(1.6 * d[3], 2), d[4] >> 2 & 1, d[4] >> 1 & 1, d[4] & 1, d[5])
report('F1', bad == 0, f'180 random frames 0x501: two torques at 1.6 per count, three request bits, one counter byte ({bad} wrong)')

e = T.machine(C)
bad = 0
for a in list(range(4)) + [128, 255]:
    for b in range(256):
        for x, y in ((a, b), (b, a)):
            wb(e, 0x5F94, x)
            wb(e, 0x5DDF, y)
            run(e, 0x18448)
            bad += rb(e, 0x5FB5) != int(x == 1 and y != 1)
report('G1', bad == 0, 'cap switch [5FB5] = 1 exactly when request bit [5F94] = 1 and the "not able" byte [5DDF] is not 1')

# ---- P1
TAB = D.read_table(C, 0xAE83C)


def tab(x):
    X, Y = TAB['axes']['x'], TAB['values']
    if x <= X[0]:
        return Y[0]
    for i in range(1, len(X)):
        if x <= X[i]:
            return Y[i - 1] + (Y[i] - Y[i - 1]) * (x - X[i - 1]) / (X[i] - X[i - 1])
    return Y[-1]


worst = n = 0
for img in BINS.values():
    e = T.machine(img)
    e.init[:] = b'\x01' * len(e.init)
    prev = None
    hold = pbit = 0
    integ = 0.0
    tgt = 200.0
    for k in range(400):
        if RNG.random() < 0.1:
            tgt = 1.6 * RNG.randrange(256)
        bit = int(RNG.random() < 0.9)
        loss, act = RNG.uniform(28, 54), RNG.uniform(0, 400)
        wf(e, 0x5F60, tgt)
        wf(e, 0x5D90, loss)
        wf(e, 0x5D98, act)
        wb(e, 0x5F94, bit)
        run(e, 0x55A02)
        drop = 0.0 if prev is None else prev - tgt
        prev = tgt
        hold = 0 if drop < 0 else 1 if drop > 10.4 else hold
        err = max(tgt - act, -204.8)
        if hold == 0 and not (bit == 1 and pbit == 0):
            p = tab(err)
            integ = min(max(integ + (-0.6 if err < 0 else 0.6 if err >= 3 else 0.0), -150), 150)
        else:
            p = integ = 0.0
        pbit = bit
        worst = max(worst, abs(rf(e, 0x8C58) - max(tgt - loss + p + integ, 0.0)))
        n += 1
report('P1', worst < 0.02, f'cap value: {n} random passes, model within {worst:.4f}')


# ---- E1
def drive(img, pedal, b3, bits, able=0, passes=60, lost=0):
    e = T.boot(img)
    for s in (0x317C, 0x3190):
        e.stub(s, r0=0)
    for k in range(passes):
        T.set_inputs(e, pedal, 3000.0, 80.0, 4)
        if k >= 40:
            frame(e, [0, 0, 0, b3, bits, k & 255, 0, 0])
        wb(e, 0x5DDF, able)
        wf(e, 0x5D90, 39.0)
        wf(e, 0x5D98, 1.6 * b3 - 1.0)      # own torque 1 under target: table +1.4, integral still
        run(e, 0x18448)
        run(e, 0x55A02)
        run(e, 0x559C4)
        T.one_pass(e)
    return rf(e, 0x8558), rf(e, 0x85E4)


res = {nm: [drive(img, 60.0, 100, 1), drive(img, 60.0, 100, 0), drive(img, 60.0, 100, 1, 1), drive(img, 6.0, 100, 1), drive(img, 6.0, 100, 0)]
       for nm, img in BINS.items()}
ok = all(abs(v[0][0] - (121.0 + tab(1.0))) < 0.1 and v[0][1] > 250 and v[1][0] == v[1][1] > 250 and v[2] == v[1] and v[3] == v[4] for v in res.values())
report('E1', ok, 'pedal 60 %, frame asks for 160: ' + '; '.join(f'{k}: [8558] {v[0][0]:.1f} (request before the cap {v[0][1]:.1f})' for k, v in res.items())
       + '; no cap with bit 0 clear or [5DDF] = 1; a request under the cap is unchanged')

e = T.machine(C)
e.init[:] = b'\x01' * len(e.init)
frame(e, [0, 0, 50, 50, 7, 1, 0, 0])
run(e, 0x18348, regs={4: 1, 5: 0})
report('X1', (rf(e, 0x5F5C), rf(e, 0x5F60), rb(e, 0x5F94)) == (0.0, 408.0, 0), 'defaults 0x018348: [5F5C] = 0, [5F60] = 408, bits 0')

# ---- C1, C2
bad = 0
for img in BINS.values():
    e = T.machine(img)
    e.init[:] = b'\x01' * len(e.init)
    for t in range(256):
        for act in (20.0, 150.0, 400.0):
            wf(e, 0x5F60, 1.6 * t)
            wf(e, 0x5D98, act)
            wb(e, 0x5F94, 1)
            wb(e, 0x5DE0, 0)
            wb(e, 0x7D19, 0)
            wb(e, 0x7D1A, 0)
            wb(e, 0x7D1B, 0)
            run(e, 0x3C396)
            bad += (rb(e, 0x7D10), rb(e, 0x7D11)) != ((2, 1) if t == 0 else (8, 0))
report('C1', bad == 0, 'cut index: none for every target from 1.6 up; index 2 (cut byte [7D11] = 1) only for a target of 0')
keep = [bin(int(v)).count('1') for v in D.read_table(C, 0xAD440)['values']]
report('C2', keep == list(range(9)), f'firings of eight that keep fuel, index 0..8: {keep}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
