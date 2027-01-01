#!/usr/bin/env python3
"""Row 243: the fuel and airflow tables of the definition file against the code.  --write refreshes docs/definition-names-checked.md."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import definition_tables as T
from emu_torque_self_tests import mk
import emu_requested_torque as Q
PAT, TAG = 'Fuel|Enrich|Tau|OverRun|Low PW|Mass Air|Load Limit', 'fuel tables'
FALL = 'coolant factor of the fuel taken back when load falls; not a switch-on limit. '
N = {
 0xCD6E6: ('`[6350]` coolant only', 'no', 'three separate coolant tables for a load rise, not a load axis. Row 1: never used. Row 2: tumble valves open, normal driving. Row 3: tumble valves shut'),
 0xCD746: ('', 'no', FALL + 'Tumble valves open, first part'), 0xCD766: ('', 'no', FALL + 'Tumble valves shut, first part'),
 0xCD848: ('', 'no', FALL + 'Tumble valves open, second part'), 0xCD868: ('', 'no', FALL + 'Tumble valves shut, second part'),
 0xCE5A4: ('', 'yes', 'step at which open loop enrichment comes in; not fuel learning. "AFL Ramp Rate" until 2027-01-01'),
 0xCFA38: ('', 'yes', 'dead time of the closed loop fuel model. "Intake Duty Correction A" until 2027-01-01'), 0xD121C: ('', 'yes', 'time constant of the same model. "Exhaust Duty Correction A" until 2027-01-01'),
 0xCC830: ('', 'no', 'factor on the after-start fuel while the test-mode connector is joined; ECUFlash shows half the real number'),
 0xD39A8: ('`[6624]` engine speed', 'no', 'nothing to do with injectors; map switching for a pulse of timing'),
 0xD2D28: ('`[6624]` engine speed', 'no', 'lower speed limit for the table above'), 0xD2D2C: ('`[6624]` engine speed', 'no', 'upper speed limit, not a pulse width'),
 0xCCD30: ('', 'no', 'only the intake air part of timing is looked up; all cells are 0'),
 0xD0244: ('never looked up', 'yes', ''), 0xD0404: ('never looked up', 'yes', ''), 0xD05C4: ('never looked up', 'yes', ''),
 0xCD14C: ('worked out: larger of target boost `[5CA8]` and outside pressure, minus manifold pressure', 'yes', ''),
 0xCC4A4: ('`[7C30]` tip-in amount', 'yes', '0.250 ms in the tune, 0.330 in stock; shown four times too high (1.00 and 1.32) until 2027-01-01'),
 0xCC4A0: ('`[62E4]` plate change', 'yes', 'throttle plate, not pedal'), 0xCC4A8: ('`[62E4]` plate change', 'yes', ''),
 0xCBC08: ('`[7C64]` passes', 'yes', ''), 0xCBC09: ('`[7C64]` passes', 'yes', ''),
 0xCC16C: ('`[3234]` IAM', 'yes', ''), 0xCC170: ('enrichment wanted', 'yes', 'less enrichment than this counts as none'),
 0xCBF9C: ('`[6354]` coolant', 'yes', ''), 0xCBC62: ('sets `[79C4]`', 'yes', '0 in the tune: open loop at once'), 0xCBC5C: ('sets `[79C4]`', 'yes', ''),
 0xCC178: ('`[62DC]` throttle plate', 'yes', ''), 0xCC174: ('`[7348]` base pulse', 'yes', ''), 0xCC1D8: ('`[62DC]` throttle plate', 'yes', ''),
 0xCC1F4: ('`[65FC]` speed', 'yes', ''), 0xCC17C: ('`[6350]` coolant', 'yes', ''), 0xCC204: ('`[63F8]` load', 'yes', ''), 0xCBC5A: ('`[79EE]` passes', 'yes', ''),
 0xCC180: ('`[6624]` engine speed', 'yes', ''), 0xCC1A8: ('`[6624]` engine speed', 'yes', ''),
 0xCBE0C: ('multiplies `[63F8]` load', 'yes', ''), 0xCC064: ('limits `[7878]`', 'yes', ''), 0xCC074: ('`[63C4]` airflow', 'yes', ''),
 0xC3100: ('limits `[63C4]` airflow', 'yes', 'above the end of the MAF curve (440.6), so it clips nothing'),
 0xC1598: ('multiplies `[5F64]` fuel use', 'yes', 'display only'),
 0xCC498: ('`[6634]` rpm change', 'yes', ''), 0xCC49C: ('sets `[7C28]`', 'yes', ''), 0xCC4EC: ('`[6624]` engine speed', 'yes', ''),
 0xCBCA0: ('passes with the pedal released', 'yes', 'count to the first step, which cuts one injector'), 0xCBCA8: ('same', 'yes', 'same'), 0xCBCB0: ('same', 'yes', 'same'), 0xCBCB8: ('same', 'yes', 'same'),
 0x35FFC: ('a number in the code', 'yes', 'limits the rear sensor trim; 0 in the tune, 0.5 in stock'), 0x21CAC: ('a number in the code', 'yes', ''),
 0x20384: ('a number in the code', 'yes', ''), 0xAAE20: ('a number in the lookup record', 'yes', ''), 0x4BBAC: ('numbers in the code', 'yes', 'the 100 % step is not in this list'),
}
WRONG_NUMBER = {0xCC830, 0xD39A8}                         # shown scale is not the scale of the code
GOOD = {(1.0, 0.0), (.001, 0.0), (.00025, 0.0), (100.0, -100.0), (14.7, 0.0), (-14.7, 0.0), (1.19048, 0.0)}

if __name__ == '__main__':
    ok = []
    def report(n, good, s):
        ok.append(bool(good)); print(n, 'PASS' if good else 'FAIL', s)
    rows, bad, n = T.build(PAT, {a: v for a, v in N.items()})
    if '--write' in sys.argv:
        T.write(TAG, rows)
    report('F1', not bad and n == dict(record=77, list=38), f'{n}: axes and compared cells agree with the code; problems: {bad}')
    bl = {a: s for a, s in T.scales(PAT).items() if s and (round(s[0], 2), s[1]) not in {(round(x, 2), y) for x, y in GOOD}}
    report('F2', set(bl) == {0xD0244, 0xD0404, 0xD05C4, 0xCFD30, 0xCFEF0, 0xCCDA0}, f'numbers shown = numbers used, apart from the 6 shown as an air/fuel ratio: {[hex(a) for a in bl]}')
    t = {x.address: x for x in T.tables(PAT)}
    report('F3', T.D.read_table(T.C, 0xAC338)['values'][0] == 1.0 and t[0xCC830].read(T.C)[0] == .5, '0x0CC830 is 1.0 in the code, 0.5 in ECUFlash')
    doc = open(os.path.join(T.R, 'docs/definition-names-checked.md')).read()
    report('F4', all(r in doc for r in rows), 'the document holds exactly these rows')
    # the load rise table: which of the three rows is taken
    names = {0xACB40: 1, 0xACB54: 2, 0xACB68: 3, 0xACB7C: 'open', 0xACB90: 'shut'}
    for path in ('rom/ae5l600l.bin', 'rom/AE5L600L 20g rev 20.19c.bin', 'rom/AE5L600L 20g rev 20.19e.bin'):
        img = open(os.path.join(T.R, path), 'rb').read()
        def taken(shut, delay, rate, load=1.):
            e = mk(img); hit = []
            real = lambda e_: (hit.append(e_.R[4]), 1.0)[1]
            e.stub(0xBE830, fn=lambda q: (hit.append(q.R[4]), q.set_fr(0, 1.0))[0])
            e.stub(0xBE8E4, fr0=1.0)
            for a in (0x312BC, 0x312DE, 0x30F02, 0x3110C, 0x23E48, 0x1CF5E):
                e.stub(a, r0=0)
            e.write(0xFFFF647C, 1, shut); e.write(0xFFFF844F, 1, delay); e.write(0xFFFF67EC, 2, 5000); e.write(0xFFFF726C, 1, 0)
            e.write(0xFFFF6254, 1, 0); e.write(0xFFFF65C0, 1, 0)
            for a, v in ((0x6350, 80.), (0x6624, 2000.), (0x73EC, rate), (0x73D8, rate), (0x73B0, load)):
                e.write(0xFFFF0000 + a, 4, Q.f2b(v))
            e.call(0x30C38, max_steps=20000)
            return [names[h] for h in hit if h in names]
        got = [taken(0, 0, .5), taken(1, 0, .5), taken(0, 1, .5), taken(0, 0, -.5), taken(1, 0, -.5)] + [taken(0, 0, .5, x) for x in (.5, 3., 8.)]
        report('F5', got == [[2], [3], [1], ['open'], ['shut'], [2], [2], [2]], f'{path[4:]}: row by tumble valve, not by load: {got}')
    print('ALL PASS %d' % len(ok) if all(ok) else 'FAIL')
    sys.exit(not all(ok))
