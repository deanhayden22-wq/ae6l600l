#!/usr/bin/env python3
"""Row 244: the timing and knock tables of the definition file against the code.  --write refreshes docs/definition-names-checked.md."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import definition_tables as T
from emu_torque_self_tests import mk
import emu_requested_torque as Q
PAT, TAG = 'Ignition', 'timing tables'
SHUT, OPEN = 'while both tumble valves are shut', 'tumble valves open, normal driving'
N = {
 0xD31A6: ('', 'yes', SHUT), 0xD31B6: ('', 'yes', OPEN), 0xD31C6: ('', 'yes', SHUT), 0xD31D6: ('', 'yes', OPEN),
 0xD3226: ('', 'yes', 'throttle closed'), 0xD3236: ('', 'yes', 'throttle open'), 0xD3206: ('', 'yes', 'throttle closed'), 0xD3216: ('', 'yes', 'throttle open'),
 0xD54B0: ('', 'yes', 'first firing slot, not cylinder A'), 0xD5544: ('', 'yes', 'second slot'), 0xD55D8: ('', 'yes', 'third slot'), 0xD5670: ('', 'yes', 'fourth slot'),
 0xD4A94: ('', 'yes', 'keep equal to Primary'), 0xD4C54: ('', 'yes', 'keep equal to Primary'),
 0xD2ADC: ('`[65FC]` speed', 'yes', ''), 0xD2CF4: ('`[3234]` IAM', 'yes', ''), 0xD2CD8: ('limits `[8258]` minus `[8260]`', 'yes', ''),
 0xD2D9C: ('`[63F8]` load', 'yes', ''), 0xD2D98: ('`[6624]` engine speed', 'yes', ''), 0xD2DA0: ('`[6350]` coolant', 'yes', ''),
 0xD2DAC: ('`[6624]` engine speed', 'yes', ''), 0xD2DA4: ('`[63F8]` load', 'yes', ''),
 0xD2DCC: ('taken from `[81F0]`', 'yes', ''), 0xD2DC8: ('limits `[81F0]`', 'yes', ''), 0xD2DD0: ('added to `[81F0]`', 'yes', ''), 0xD29DE: ('`[8224]` passes', 'yes', ''), 0xD2DD8: ('multiplies `[81FC]`', 'yes', '1.0 in stock and tune'),
 0xD2F6C: ('`[6624]` engine speed', 'yes', ''), 0xD2F7C: ('`[63F8]` load', 'yes', ''), 0xD2F0C: ('`[6624]` engine speed', 'yes', ''), 0xD2F28: ('`[63F8]` load', 'yes', ''),
 0xD2F50: ('taken from the learned cell', 'yes', ''), 0xD2F4C: ('limits the learned cell', 'yes', ''), 0xD2F48: ('added to the learned cell', 'yes', ''), 0xD2F44: ('limits the learned cell', 'yes', ''), 0xD29EE: ('`[8294]` passes', 'yes', ''),
 0xD2EBC: ('`[6624]` engine speed', 'yes', ''), 0xD2ECC: ('`[63F8]` load', 'yes', ''), 0xD2EDC: ('`[8258]` knock advance', 'yes', ''), 0xD2EE0: ('sets `[3234]` IAM', 'yes', ''), 0xD2EE4: ('sets `[323C]`', 'yes', ''),
 0xD2D38: ('`[6624]` engine speed', 'yes', ''), 0xD2D40: ('`[63F8]` load', 'yes', ''),
}

if __name__ == '__main__':
    ok = []
    def report(n, good, s):
        ok.append(bool(good)); print(n, 'PASS' if good else 'FAIL', s)
    rows, bad, n = T.build(PAT, N)
    if '--write' in sys.argv:
        T.write(TAG, rows)
    report('T1', not bad, f'{n}: axes and compared cells agree with the code; problems: {bad}')
    sc = T.scales(PAT)
    odd = {hex(a): s for a, s in sc.items() if s not in (None, (1.0, 0.0), (100.0, -100.0), (.004, 0.0))}
    report('T2', set(odd) == {'0xd5454'}, f'numbers shown = numbers used, apart from {odd} (5th gear timing, multiplied by 0 in the code)')
    geo = [hex(t.address) for t in T.tables(PAT) if t.address in T.records() and not T.geometry(t, T.records()[t.address][0][0])]
    report('T3', not geo, f'axis addresses and sizes: {geo}')
    doc = open(os.path.join(T.R, 'docs/definition-names-checked.md')).read()
    report('T4', all(r in doc for r in rows), 'the document holds exactly these rows')
    dat = {T.L4(r + 8): r for r in (0xADB4C, 0xADB60, 0xADB74, 0xADB88, 0xADBC4, 0xADBD8, 0xADBEC, 0xADC00)}
    nm = {r: next(t.name for t in T.tables(PAT) if t.address == a) for a, r in dat.items()}
    for path in ('rom/ae5l600l.bin', 'rom/AE5L600L 20g rev 20.19c.bin', 'rom/AE5L600L 20g rev 20.19e.bin'):
        img = open(os.path.join(T.R, path), 'rb').read()
        def pick(fn, **b):
            e = mk(img); hit = []
            e.stub(0xBE830, fn=lambda q: (hit.append(nm[q.R[4]]), q.set_fr(0, 1.0))[0])
            for k, v in b.items():
                e.write(0xFFFF0000 + int(k[1:], 16), 1, v)
            e.write(0xFFFF6350, 4, Q.f2b(80.)); e.call(fn)
            return hit[0].replace('Base Timing Idle ', '').replace('Timing Compensation Imm. ', '')
        g = [pick(0x40314, x65C0=n_, x647C=s) for n_ in (0, 1) for s in (1, 0)]
        report('T5', g == ['A (In-Gear)', 'B (In-Gear)', 'A (Neutral)', 'B (Neutral)'], f'{path[4:]}: gear, then valves shut / open: {g}')
        g = [pick(0x403C4, x90BE=c, x6254=s) for c in (1, 0) for s in (1, 0)]
        report('T6', g == ['Cruise A (ECT)', 'Cruise B (ECT)', 'Non-Cruise A (ECT)', 'Non-Cruise B (ECT)'], f'{path[4:]}: cruise, then throttle closed / open: {g}')
    print('ALL PASS %d' % len(ok) if all(ok) else 'FAIL')
    sys.exit(not all(ok))
