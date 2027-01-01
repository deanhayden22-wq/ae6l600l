#!/usr/bin/env python3
"""Corrections item 308: who sets [5C4B], bit 5 of [6A29], the kept bit in [399E] and [7829]; the heater rule 0x013108.

  I1  same code in stock, 20.19c and 20.19e
  A1  [5C4B] (heater test allowed, P0030) from the heater mode flag [5C4A] and the duty [5C2C]
  B1  bit 5 of [6A29] (slow opening of the vapour valve): every condition switched off in turn
  C1  the kept bit P2610 looks at in [399E] is P2610's own bit (record 143)
  D1  0x013108: heater switched off once when the pedal is stamped on soon after a jump in sensor resistance
"""
import os, struct, sys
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


def bit5(**k):
    v = dict(ect=80., enr=0.2, mapp=755., atm=760., old=0, stall=0, fs=0, revlim=0, code=0, near=1, wide=1, warm=1, latch=1, ect0=80.)
    v.update(k)
    e = mk(C)
    wf(e, 0x6350, v['ect'])
    wf(e, 0x6354, v['ect0'])
    wf(e, 0x798C, v['enr'])
    wf(e, 0x620C, v['mapp'])
    wf(e, 0x6898, v['atm'])
    for a, x in ((0x6A29, v['old']), (0x726C, v['stall']), (0x7C9D, v['fs']), (0x7CB8, v['revlim']), (0x6A4D, v['near']), (0x6A4E, v['wide']), (0x69E8, v['warm']), (0x6A51, v['latch'])):
        e.write(A(a), 1, x)
    e.write(A(0x67EA), 2, 100)
    e.stub(0x29828, r0=v['code'])
    call(e, 0x26CF4)
    return e.read(A(0x6A29), 1) >> 5 & 1


def heater(jump, wait, step, pedal, secs=60, again=False):
    """16 ms passes of 0x013108. Returns how many times the heater was switched off."""
    e = mk(C)
    off = []
    e.stub(0x4AB2, fn=lambda m: off.append(1))
    for a in (0x5C71, 0x5C72, 0x5C47, 0x5C46, 0x5C48):
        e.write(A(a), 1, 0)
    e.write(A(0x5C66), 2, 0)
    e.write(A(0x67EE), 2, secs)
    wf(e, 0x5C30, jump)
    call(e, 0x13108)
    wf(e, 0x5C30, 0. if jump < 20 else jump)
    e.write(A(0x5C72), 1, 0)
    call(e, 0x13108)
    for _ in range(wait):
        call(e, 0x13108)
    wf(e, 0x5C60, pedal - step)                    # pedal at the last pass
    wf(e, 0x64D8, pedal)
    call(e, 0x13108)
    n = len(off)
    return n


def main():
    spans = ((0x13040, 0x1306E), (0x13108, 0x1328E), (0x26CF4, 0x26E06), (0x96F5C, 0x96FD6), (0xC03B4, 0xC03C0), (0xC035C, 0xC0362), (0xC4200, 0xC4208), (0xC41E0, 0xC41E4), (0x63608, 0x63668), (0x9B362, 0x9B364))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'same code and constants in the three bins')
    res = {}
    for full in (0, 1):
        for duty in (0., 5.5, 60., 100.):
            e = mk(C)
            e.write(A(0x5C4A), 1, full)
            wf(e, 0x5C2C, duty)
            call(e, 0x13236)
            res[full, duty] = e.read(A(0x5C4B), 1)
    report('A1', [res[1, d] for d in (0., 5.5, 60., 100.)] == [0, 0, 0, 1] and not any(res[0, d] for d in (0., 5.5, 60., 100.)),
           f'with [5C4A] = 1 and duty 0, 5.5, 60, 100 %: {[res[1, d] for d in (0., 5.5, 60., 100.)]}; with [5C4A] = 0 never')
    base = bit5()
    alt = {'cranking': dict(stall=1), 'normal valve bit set': dict(old=0x80), 'no open-loop enrichment': dict(enr=0.), '[6A4D] = 0': dict(near=0), '[6A4E] = 0': dict(wide=0), '[7C9D] set': dict(fs=1),
           'rev limiter': dict(revlim=1), 'trouble code': dict(code=1), 'manifold 400 mmHg': dict(mapp=400.), 'not warmed up': dict(warm=0), '[6A51] = 0': dict(latch=0)}
    left = [k for k, v in alt.items() if bit5(**v)]
    report('B1', base == 1 and left == ['manifold 400 mmHg'], f'bit set with all conditions met; cleared by each of: {", ".join(k for k in alt if k not in left)}; manifold pressure does not matter (limit table 0x0AB1B8 is all 0)')
    rec = 0xB2E // 20
    t = 0x9A834
    code = struct.unpack('>H', C[t + 20 * rec + 4:t + 20 * rec + 6])[0]
    report('C1', code == 0x2610 and 0xB2E % 20 == 2, f'0x096F60 takes offset 0xB2E of the code table: record {rec}, code {code:04X}, word {C[t + 0xB2E]}, mask {C[t + 0xB2F]}')
    rows = [('jump 25, stamp after 2 s', heater(25., 125, 5., 50.)), ('no jump', heater(5., 125, 5., 50.)), ('stamp after 0.5 s', heater(25., 30, 5., 50.)), ('stamp after 20 s', heater(25., 1250, 5., 50.)),
            ('slow pedal', heater(25., 125, .3, 50.)), ('pedal 30', heater(25., 125, 5., 30.)), ('200 s after the start', heater(25., 125, 5., 50., secs=200))]
    report('D1', [n for _, n in rows] == [1, 0, 0, 0, 0, 0, 0], '; '.join(f'{k}: {n}' for k, n in rows))
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
