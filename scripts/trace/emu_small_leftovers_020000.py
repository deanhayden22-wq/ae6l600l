#!/usr/bin/env python3
"""Corrections item 307: the last small functions of 0x020000..0x02DFFF.

  I1  same code in stock, 20.19c and 20.19e
  A1  0x0204BA (every 1024 ms): total air since start, only with the engine running and no fuel cut
  A2  0x020468 (every 32 ms): two smoothed copies of airflow
  B1  0x0226B6 (every 8 ms): the pin behind [65A2] must hold for two passes
  B2  0x022636 (every 8 ms): supply volts [6598] is a half-and-half running mean
  C1  0x027586: purge valve step 5 opens slowly to a limit
  C2  0x027478 / 0x027498 / 0x0274B8: the tests set the purge valve opening [69F0] themselves; the flow [69F4] is looked up
  D1  the nine kept-value checks answer 1 when a copy is broken
  E1  0x024C6C: crank passes below 2000 rpm are counted
  F1  0x02C0BC: with the key on it does nothing; after key-off it waits until every "stay awake" is released
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def wf(e, a, v):
    e.write(A(a), 4, T.f2b(v))


def rf(e, a):
    return T.b2f(e.read(A(a), 4))


def main():
    spans = ((0x20468, 0x204F8), (0x21DC8, 0x21F66), (0x2260C, 0x2270C), (0x24C6C, 0x24CDC), (0x272B8, 0x275E4), (0x27918, 0x2796C), (0x2C0BC, 0x2C116))
    cal = ((0xC3108, 0xC310C), (0xC315C, 0xC3160), (0xC30B4, 0xC30B6), (0xC41D0, 0xC41D1), (0xC41F0, 0xC41FC))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans + cal), 'same code and constants in the three bins')
    got = {}
    for run in (0, 1):
        for cut in (0, 1):
            e = mk(C)
            e.stub(0x3AB20, r0=cut)
            e.write(A(0x726C), 1, 1 - run)          # read by 0x02F8EA: 1 = cranking or stalled
            wf(e, 0x63D0, 100.)
            wf(e, 0x63CC, 50.)
            call(e, 0x204BA)
            got[run, cut] = rf(e, 0x63D0) - 100.
    report('A1', abs(got[1, 0] - 51.2) < .01 and got[1, 1] == got[0, 0] == got[0, 1] == 0, f'50 g/s adds {got[1, 0]:.1f} g per pass when running, 0 in a fuel cut or stopped')
    e = mk(C)
    wf(e, 0x63C4, 100.)
    s = []
    for _ in range(3):
        call(e, 0x20468)
        s.append((round(rf(e, 0x63CC), 1), round(rf(e, 0x63D8), 1)))
    report('A2', abs(s[0][0] - 50) < .1 and abs(s[0][1] - 100) < .1, f'step 0 to 100 g/s: [63CC], [63D8] = {s}')
    e = mk(C)
    for a in range(0x65A2, 0x65A5):
        e.write(A(a), 1, 0)
    seq = []
    for pin in (1, 0, 1, 1, 0, 1, 0, 0):
        e.mmio(0xFFFFF754, pin)
        call(e, 0x226B6)
        seq.append(e.read(A(0x65A2), 1))
    report('B1', len(set(seq)) == 2, f'pin 1 0 1 1 0 1 0 0 -> [65A2] {" ".join(map(str, seq))}')
    e = mk(C)
    e.write(A(0x659C), 2, 0)
    e.write(A(0x659E), 2, 40000)
    v = []
    for _ in range(4):
        call(e, 0x22636)
        v.append(round(rf(e, 0x6598), 2))
    report('B2', abs(v[0] / (40000 * 0.00030517578) - .5) < .01 and v == sorted(v), f'[6598] after a step to {40000 * 0.00030517578:.2f} V: {v}')
    e = mk(C)
    e.write(A(0x6A45), 1, 5)
    wf(e, 0x69F0, 0.)
    n = None
    for i in range(1, 2000):
        call(e, 0x27586)
        if n is None and rf(e, 0x69F0) >= .4999:
            n = i
    report('C1', n and abs(rf(e, 0x69F0) - .5) < 1e-4, f'opens from 0 to {rf(e, 0x69F0):.2f} in {n} passes and stops there')
    e = mk(C)
    rows = []
    for flow in (0., .3, 1.):
        for f, cell in ((0x27498, 0xA53C), (0x274B8, 0xACB8)):
            wf(e, cell, flow)
            wf(e, 0x6A18, 300.)
            call(e, f)
            rows.append((flow, round(rf(e, 0x69F0), 3), round(rf(e, 0x69F4), 3)))
    call(e, 0x27478)
    r0 = rf(e, 0x69F4), rf(e, 0x69F0)
    report('C2', rows[0][1:] == rows[1][1:] and rows[2][1:] == rows[3][1:] and [r[1] for r in rows[::2]] == [0., .3, 1.] and r0[1] == 0, f'opening asked 0, 0.3, 1 -> [69F0] the same; flow [69F4] at 300 on the other axis: {rows[0][2]}, {rows[2][2]}, {rows[4][2]}; step 2 always uses 0')
    checks = ((0x21DC8, [(0x2200, 8), (0x2208, 8), (0x2210, 8), (0x2218, 4), (0x221C, 2)]), (0x23104, [(0x2220, 4)]), (0x24302, [(0x2224, 8), (0x222C, 8), (0x2234, 8)]),
              (0x24CC0, [(0x223C, 4)]), (0x24D96, [(0x2240, 8), (0x2248, 2)]), (0x25210, [(0x224C, 8), (0x2254, 8), (0x225C, 2)]), (0x25888, [(0x2260, 8), (0x2268, 8), (0x2270, 8)]),
              (0x27D28, [(0x2338, 2), (0x233A, 2), (0x233C, 2)]), (0x29C0E, [(0x2560, 2)]), (0x2BEDA, [(0x307C, 2)]))
    bad = []
    n = 0
    for f, cells in checks:
        e = mk(C)
        for a, size in cells:
            if size == 8:
                e.R[4] = A(a)
                e.steps = 0
                e.set_fr(4, T.f2b(1.5))
                e.call(0xBDBCC, regs={4: A(a)})
            elif size == 4:
                e.write(A(a), 4, 0x1234EDCB)
            else:
                e.write(A(a), 2, 0x05FA)
        if call(e, f):
            bad.append(('good', hex(f)))
        for a, size in cells:
            old = e.read(A(a), 1)
            e.write(A(a), 1, old ^ 1)
            n += 1
            if not call(e, f):
                bad.append((hex(a), hex(f)))
            e.write(A(a), 1, old)
    report('D1', not bad, f'{len(checks)} checks, {n} values broken one at a time, missed: {bad or "none"}')
    cnt = []
    for rpm, sync in ((1500., 1), (1500., 0), (2500., 1)):
        e = mk(C)
        e.write(A(0x223C), 4, 0x0005FFFA)
        wf(e, 0x6624, rpm)
        e.write(A(0x4166), 1, sync)
        call(e, 0x24C6C)
        cnt.append(e.read(A(0x223C), 2) - 5)
    report('E1', cnt == [1, 0, 0], f'counts per pass: 1500 rpm with position known {cnt[0]}, not known {cnt[1]}, 2500 rpm {cnt[2]}')
    out = []
    for off, a, b in ((0, 3, 3), (1, 3, 2), (1, 3, 3)):
        e = mk(C)
        hits = []
        e.stub(0x2C116, fn=lambda m: hits.append(1))
        e.write(A(0x8E98), 1, off)
        e.write(A(0x8E9A), 1, a)
        e.write(A(0x8E9B), 1, b)
        for k in range(0x6C4C, 0x6C58):
            e.write(A(k), 1, 0)
        e.write(A(0x6C4F), 1, 0xA5)
        e.write(A(0x6C54), 1, off)
        call(e, 0x2C0BC)
        out.append(len(hits))
    report('F1', out == [0, 0, 1], f'write step run: key on {out[0]}, something still awake {out[1]}, all released {out[2]}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
