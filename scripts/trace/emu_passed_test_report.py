#!/usr/bin/env python3
"""Row 183: what a passed test wipes, and what the two service modes (test connector, SSM setting 0x0E8) do to codes and to a scan tool."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_code_storing import *
import emu_scan_tool_codes as ST
OK.clear()
def key_on_mode(c, connector=0, setting=0, step=True):
    """The real key-on step 0x09EB62 (it calls the mode decision 0x09F2A8 itself), then one 256 ms step 0x09EE90 with the engine running."""
    c.e.write(A(0x65AD), 1, connector); c.e.write(A(0x36B8), 1, setting); c.start(); m = c.e.read(A(0x36F4), 1)
    for a, v in ((0x6624, 800.), (0x4130, 14.)): c.e.write(A(a), 4, T.f2b(v))
    c.e.write(A(0x67EC), 2, 200)
    if step: call(c.e, 0x9EE90)
    return m, c.e.read(A(0x36F4), 1)
def b(c, code):
    r = C[0x9A834 + 20 * IDX[code]:][:20]; s, k = r[2], r[3]
    return ''.join(n for n, a in (('N', 0xAD52 + s), ('f', 0x3836 + 2 * s), ('p', 0x399E + 2 * s), ('S', 0x3B06 + 2 * s)) if c.e.read(A(a), 1) & k) or '-'
def fresh(m=0, code=None, drives=0):
    c = Car()
    for _ in range(drives): c.drive(code, 'b')
    key_on_mode(c, connector=m == 0xFF, setting=0xA5 if m == 0xA5 else 0); return c
if __name__ == '__main__':
    c = Car(); w = [key_on_mode(c), key_on_mode(c, 1), key_on_mode(c, 0, 0xA5), key_on_mode(c, 1, 0xA5)]
    report('P1', w == [(0, 0), (0xFF, 0xFF), (0, 0xA5), (0, 0xA5)], f'mode byte [36F4] (at key-on, after the first 256 ms step): plain, connector [65AD] = 1, setting [36B8] = 0xA5, both {w}')
    c = fresh(); c.test('P0101', True); x = b(c, 'P0101'); c.test('P0101', False); y = b(c, 'P0101'), ST.served(c); c.end(); z = b(c, 'P0101')
    d = Car(); d.drive('P0101', 'b'); d.start(); q = b(d, 'P0101'); d.test('P0101', False); q = q, b(d, 'P0101'), ST.served(d); d.end(); q += (b(d, 'P0101'), ST.served(d))
    n = Car(); n.drive('P0101', 'b'); k = [n.drive('P0101', '-')[1] for _ in range(5)]
    report('P2', x == 'Nf' and y[0] == 'N' and q[1] == 'p' and q[2][1] == ['P0101'] and q[3] == '-' and q[4] == [[], []] and all('p' in i for i in k), f'normal mode: fail then pass in one drive {x} -> {y}, after key-off {z}; pending from the drive before, then pass: {q}; test never runs again: {k}')
    MARK = {0xFF: ['P0851', 'P0852', 'P2195', 'P2196'], 0xA5: ['P0512', 'P0616', 'P0617', 'P0851', 'P0852', 'P2195', 'P2196']}
    good = True; r = {}
    for m in (0xFF, 0xA5):
        c = fresh(m); r[hex(m)] = sorted(ST.served(c)[0]); good &= r[hex(m)] == MARK[m]
        for code in ('P0101', 'P0171', 'P0851', 'P2195', 'P0512'):
            c = fresh(m); c.test(code, True); f = b(c, code), code in ST.served(c)[0]; c.test(code, False); g = b(c, code), code in ST.served(c)[0]
            good &= f == ('Nf', True) and g == (('-', False) if code in MARK[m] else ('N', True)); r[hex(m), code] = f, g
    report('P3', good, f'service modes: service 03 right after key-on, before any test; then (marks, in service 03) after a failure and after a pass: {r}')
    r = {}
    for m in (0xFF, 0xA5):
        c = fresh(m, 'P0101', 2); v = [b(c, 'P0101'), ST.served(c), c.lamp()]; c.end(); key_on_mode(c); r[hex(m)] = v + [b(c, 'P0101'), ST.served(c), c.lamp()]
    report('P4', all('S' in v[0] and 'P0101' not in v[1][0] and 'P0101' in v[1][1] and v[3] == 'fpS' and v[4] == [['P0101'], ['P0101']] and v[5] == 1 for v in r.values()), f'code stored before, then key-on in a service mode: (marks, services 03 and 07, lamp), then key-on in normal mode again: {r}')
    r = []
    for m in (0, 0xFF, 0xA5):
        c = fresh(m); c.e.write(A(0x9FE2), 1, 5); c.e.call(0x9ED90, regs={4: 40}); a = [b(c, k) for k in MIS[1:]]; c.e.call(0x9EDEC, regs={4: 40}); p = [b(c, k) for k in MIS[1:]]; c.e.call(0x9EDEC, regs={4: 39}); r.append((a, p, [b(c, k) for k in MIS[1:]]))
    report('P5', all(x[0] == x[1] == ['Nf', '-', 'Nf', '-'] and x[2] == ['N', '-', 'N', '-'] for x in r), f'misfire cylinders 1 and 3 in all three modes: after the failure, after record 40 passes, after record 39 passes {r[0]}')
    r = {}
    for m, bad in ((0, 0), (0xFF, 0), (0xFF, 1), (0xA5, 0), (0xA5, 1)):
        for ok in (0, 1):
            c = fresh(m)
            for x in range(0xAD52, 0xADAC): c.e.write(A(x), 1, 0)
            if bad: c.test('P0101', True)
            c.e.write(A(0xAE0F), 1, ok); w = []
            for x in range(0xAD44, 0xAD50): c.e.write(A(x), 1, 0)
            for _ in range(70): call(c.e, 0x9DE16); w.append(c.e.read(A(0xAD4A), 1))
            w = ''.join(map(str, w)); r[hex(m), bad, ok] = 'off' if '1' not in w else 'on' if '0' not in w else [len(x) for x in w.replace('01', '0 1').replace('10', '1 0').split()[1:3]]
    report('P6', r == {('0x0', 0, 0): 'off', ('0x0', 0, 1): 'off', ('0xff', 0, 0): r['0xa5', 0, 0], ('0xff', 0, 1): r['0xa5', 0, 0], ('0xff', 1, 0): 'on', ('0xff', 1, 1): r['0xff', 1, 1], **{('0xa5', x, y): r['0xa5', 0, 0] for x in (0, 1) for y in (0, 1)}} and sum(r['0xff', 1, 1]) == 30 and sum(r['0xa5', 0, 0]) == 5, f'lamp with the engine running (mode, a failure in this drive, [AE0F]) -> steady or [passes of 64 ms]: {r}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
