#!/usr/bin/env python3
"""Row 179: the undefined tables read by 0x011000..0x02DFFF and 0x047000..0x06FFFF.  --write refreshes docs/undefined-tables.md."""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import table_probe as P
HAND = 'not reached by the random runs; '
NOTES = {a: 'never: mode byte `0x0C21AE` = 2 (item 332)' for a in (0x0AAC04, 0x0AAC10, 0x0AAD94)}
NOTES[0x0AA89C] = '`[5CD4]`, which only an unused branch reads (item 126): no effect on boost'
NOTES.update({0x0AEEE4: 'never: switched off by byte `0x0D6188` = 1', 0x0AEE30: HAND + 'twin of `0x0AEE1C` while rpm falls', 0x0AEE58: HAND + 'gear or neutral twin of `0x0AEE6C`',
              0x0AF5E0: HAND + 'tumble valve motor duty `[9094]`', 0x0AA79C: HAND + 'front sensor heater duty, one phase of its warm-up'})
KNOWN = [(0x0AB058, 0x01F5F2, '6624', '62F4'), (0x0AF100, 0x0554EC, '6624', '8C14'), (0x0AACEC, 0x01962C, '620C', '60D0'), (0x0AE774, 0x04B970, '4130', '8360')]
REG = (('sensors, cruise, vapour, catalyst model', 0x11000, 0x2E000), ('throttle, idle, cams, map switching', 0x47000, 0x70000))

if __name__ == '__main__':
    ok = []
    def report(n, good, s):
        ok.append(bool(good)); print(n, 'PASS' if good else 'FAIL', s)
    out, never, bad, cnt, ch = [], [], [], [], []
    for name, lo, hi in REG:
        U, R = P.catalogue(lo, hi, 4000)
        full = [x for x in U if not x['flat']]
        cnt.append((len(U), len(full)))
        never += [x['a'] for x in full if not any(R[x['a'], f]['hit'] for f in x['use'])]
        bad += [hex(a) for a, f, ax, mv in KNOWN if lo <= f < hi and (not any(ax in q or ax in d for q, d in zip(R[a, f]['ax'], R[a, f].get('dep') or [[], []])) or mv not in R[a, f]['moves'])]
        ch += [x['a'] for x in U if x['changed']]
        if '--write' in sys.argv:
            P.write_doc(name, '\n'.join(P.rows(U, R, NOTES)))
    report('R1', cnt == [(114, 68), (178, 119)], f'undefined tables with a reader / with content: {cnt}')
    report('R2', not bad, f'four tables traced by hand before give the same cells; wrong: {bad}')
    report('R3', set(never) == {0x0AA79C, 0x0AAC04, 0x0AAC10, 0x0AAD94, 0x0AEE30, 0x0AEE58, 0x0AEEE4, 0x0AF5E0}, 'never reached: ' + ', '.join('0x%06X' % a for a in sorted(never)))
    report('R4', ch == [0x0AA89C], 'different from stock in 20.19c: ' + ', '.join('0x%06X' % a for a in ch))
    report('R5', P.C[0xC21AE] == 2 and P.C[0xD6188] == 1 and P.T.STOCK[0xC21AE] == 2 and P.T.STOCK[0xD6188] == 1, 'the two switch bytes, tune and stock alike')
    print('ALL PASS %d' % len(ok) if all(ok) else 'FAIL')
    sys.exit(not all(ok))
