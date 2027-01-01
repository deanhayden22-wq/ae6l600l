#!/usr/bin/env python3
"""Row 178: the undefined tables read by 0x02E000..0x046FFF: which RAM cells they are read at and what they move.  --write refreshes docs/undefined-tables.md."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import table_probe as P
NOTES = {0x0ADAFC: 'never: only from 12000 rpm (item 118)', 0x0AD998: '`[79A4]`, `[79A8]` thermal model'}
NOTES.update({0x0ACE20: 'returned: e to the minus x', 0x0ADDE0: 'step of the timing ramp `[8000]` in state 2', 0x0AE488: 'step of the timing ramp `[8000]` in state 2'})
IDLE = 'idle timing `[7F74]`; not reached by the random runs, live by hand trace (`timing_040528_trace.txt`)'
NOTES.update({a: IDLE for a in (0x0AE3A8, 0x0AE3C4, 0x0AE3E0, 0x0AE3FC)})
KNOWN = [(0x0AC760, 0x0397AC, '7344', '7BC4'), (0x0AE260, 0x043368, '6650', '80DC'), (0x0AC4C0, 0x032B5E, '7720', '7710'), (0x0AE300, 0x03FCA2, '63F8', '7F18'), (0x0ACB54, 0x030C38, '6350', '73B4')]

if __name__ == '__main__':
    U, R = P.catalogue(0x2E000, 0x47000, 9000)
    ok = []
    def report(n, good, s):
        ok.append(bool(good)); print(n, 'PASS' if good else 'FAIL', s)
    full = [x for x in U if not x['flat']]
    report('U1', len(U) == 343 and len(full) == 141, f'{len(U)} undefined tables with a reader here, {len(U) - len(full)} flat, {len(full)} with content')
    bad = [hex(a) for a, f, ax, mv in KNOWN if ax not in R[a, f]['ax'][0] or mv not in R[a, f]['moves']]
    report('U2', not bad, f'five tables traced by hand before give the same input and output cell; wrong: {bad}')
    no = {x['a'] for x in full if not any(R[x['a'], f]['hit'] for f in x['use'])}
    report('U3', no == {0x0ADAFC, 0x0AE3A8, 0x0AE3C4, 0x0AE3E0, 0x0AE3FC}, 'never reached: ' + ', '.join('0x%06X' % a for a in sorted(no)))
    ch = [x['a'] for x in U if x['changed']]
    report('U4', ch == [0x0AC5F8, 0x0ACB54, 0x0ACB68], 'different from stock in 20.19c: ' + ', '.join('0x%06X' % a for a in ch))
    if '--write' in sys.argv:
        P.write_doc('fuel and ignition', '\n'.join(P.rows(U, R, NOTES)))
    print('ALL PASS %d' % len(ok) if all(ok) else 'FAIL')
    sys.exit(not all(ok))
