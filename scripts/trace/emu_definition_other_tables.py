#!/usr/bin/env python3
"""Row 245: boost, throttle, idle, cam, limit and sensor tables of the definition file against the code.  --write refreshes the document."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import definition_tables as T
from emu_torque_self_tests import mk
import emu_requested_torque as Q
PAT, TAG = '^(?!.*(Fuel|Enrich|Tau|OverRun|Low PW|Mass Air|Load Limit|Ignition))', 'other tables'
SAME = 'passes of a fault test'
N = {
 0xCFA38: ('', 'no', 'dead time of the closed loop fuel model; nothing to do with cams'), 0xD121C: ('', 'no', 'time constant of the same model; the number shown is wrong too'),
 0xC0C0C: ('limits `[5CFC]`', 'yes', ''), 0xC0C08: ('`[65FC]` speed', 'yes', '0, so only at standstill'), 0xC0BFC: ('`[3234]` IAM', 'yes', ''), 0xC0BF8: ('learned knock correction', 'yes', ''), 0xC0BAD: ('`[5D02]` passes', 'yes', ''),
 0x14004: ('a number in the code', 'yes', 'caps every wastegate duty'), 0xC0BE8: ('`[6624]` engine speed', 'yes', ''), 0xC0BD4: ('`[5CA4]` target boost', 'yes', 'target minus outside pressure'), 0xC0BF0: ('limits `[5CB0]` integral', 'yes', ''),
 0xC0BDC: ('`[5CA0]` boost error', 'yes', ''), 0xC0BE0: ('`[5CA0]` boost error', 'yes', ''), 0xC0BE4: ('`[5C98]` wastegate duty', 'yes', ''),
 0xD8AD8: ('`[4300]` MAP voltage', 'yes', ''), 0xD8A88: ('`[4300]` MAP voltage', 'yes', ''), 0xD8A39: (SAME, 'yes', ''),
 0xCC500: ('engine speed', 'yes', ''), 0xCC518: ('`[620C]` manifold pressure', 'yes', 'fuel returns after a rev cut only under this pressure, 9.67 psi boost'), 0xCC520: ('`[65FC]` speed', 'yes', ''), 0xCC528: ('`[65FC]` speed', 'yes', ''),
 0xF8948: ('vehicle speed', 'yes', ''), 0xF8960: ('vehicle speed', 'yes', ''), 0xF8954: ('vehicle speed', 'yes', ''),
 0xD932C: ('sets `[8DF0]`', 'yes', ''), 0xD933C: ('sets `[8DF0]`', 'yes', 'steady cruising: fans start later'), 0xD934C: ('`[65FC]` speed', 'yes', ''),
 0xC3474: ('sets `[6814]`', 'yes', 'A, B and C must stay equal'), 0xC3488: ('sets `[6814]`', 'yes', 'same'), 0xC349C: ('sets `[6814]`', 'yes', 'same'),
 0xC1800: ('', 'yes', 'Cruise'), 0xC1A80: ('', 'yes', 'Non-Cruise'), 0xC1D00: ('', 'yes', 'Cruise, used as IAM falls'), 0xC1F80: ('', 'yes', 'Non-Cruise, used as IAM falls'),
 0xD6F34: ('', 'yes', 'just started, engine warming up or stopped'), 0xD6FB4: ('', 'yes', 'driven, warm'), 0xD7054: ('', 'yes', 'driven, not yet warm'),
 0xD8084: ('', 'yes', ''), 0xD7EE8: ('', 'yes', ''),
}

if __name__ == '__main__':
    ok = []
    def report(n, good, s):
        ok.append(bool(good)); print(n, 'PASS' if good else 'FAIL', s)
    rows, bad, n = T.build(PAT, {k: v for k, v in N.items()})
    if '--write' in sys.argv:
        T.write(TAG, rows)
    report('O1', not bad, f'{n}: axes and compared cells agree with the code; problems: {bad}')
    sc = T.scales(PAT)
    odd = {hex(a): s for a, s in sc.items() if s not in (None, (1.0, 0.0), (100.0, -100.0), (1.8, 32.0), (1.19048, 0.0), (.01934, 0.0), (.01934, -14.696))}
    report('O2', set(odd) == {'0xd121c'}, f'numbers shown = numbers used, apart from {odd}')
    geo = [hex(t.address) for t in T.tables(PAT) if t.address in T.records() and not T.geometry(t, T.records()[t.address][0][0])]
    report('O3', not geo, f'axis addresses and sizes: {geo}')
    doc = open(os.path.join(T.R, 'docs/definition-names-checked.md')).read()
    report('O4', all(r in doc for r in rows), 'the document holds exactly these rows')
    rec = {0xAAA64: 'A', 0xAAA80: 'B', 0xAAA9C: 'C', 0xAAAB8: 'D'}
    for path in ('rom/ae5l600l.bin', 'rom/AE5L600L 20g rev 20.19c.bin', 'rom/AE5L600L 20g rev 20.19e.bin'):
        img = open(os.path.join(T.R, path), 'rb').read()
        def share(w):
            out = {}
            for k in 'ABCD':
                e = mk(img)
                e.stub(0xBE8E4, fn=lambda q: q.set_fr(0, 1.0 if rec[q.R[4]] == k else 0.0))
                for c, v in ((0x90A8, w), (0x63F8, 1.), (0x6624, 3000.)):
                    e.write(0xFFFF0000 + c, 4, Q.f2b(v))
                e.call(0x14EF0)
                out[k] = (round(Q.b2f(e.read(0xFFFF5D50, 4)), 3), round(Q.b2f(e.read(0xFFFF5D54, 4)), 3))
            return out
        a, b = share(1.), share(0.)
        report('O5', a == dict(A=(1, 0), B=(0, 0), C=(0, 1), D=(0, 0)) and b == dict(A=(0, 0), B=(1, 0), C=(0, 0), D=(0, 1)), f'{path[4:]}: engine torque A / C count when cruising, B / D when not: {a} {b}')
        def limit(p):                                      # fuel returns after the rev limit only under this manifold pressure
            e = mk(img); e.stub(0x3D2FC)
            for c, v in ((0x6624, 3000.), (0x620C, p), (0x65FC, 60.)):
                e.write(0xFFFF0000 + c, 4, Q.f2b(v))
            e.write(0xFFFF7CB8, 1, 1); e.write(0xFFFF7CB9, 1, 0); e.write(0xFFFF7CBA, 1, 0)
            e.write(0xFFFF8EDC, 1, 0)
            e.call(0x3B668)
            return e.read(0xFFFF7CB8, 1)
        g = limit(1250.), limit(1270.)
        report('O6', g == (0, 1), f'{path[4:]}: fuel comes back at 1250 mmHg and stays off at 1270 (limit 1260 = 9.67 psi boost): {g}')
    print('ALL PASS %d' % len(ok) if all(ok) else 'FAIL')
    sys.exit(not all(ok))
