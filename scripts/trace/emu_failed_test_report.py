#!/usr/bin/env python3
"""Row 182: everything one failed test changes in memory, what the trip count does, and what switching a code off does to a stored one."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_code_storing import *
OK.clear()
NAMES = {0x3714: 'good drives', 0x3716: 'warm-ups', 0x3706: 'good drives lean', 0x36F6: 'other good drives'}
def image(e): return {a: e.read(A(a), 1) for r in (range(0x3600, 0x3E00, 2), range(0xAD40, 0xAFA0)) for a in r}
def moved(a, b): return {k: (a[k], b[k]) for k in a if a[k] != b[k]}
def patch(*w):
    b = bytearray(C)
    for a, v in w: b[a] = v
    return bytes(b)
def rec(code): return 0x9A834 + 20 * IDX[code]
def kinds(code, m):
    r = C[rec(code):][:20]; s = r[2]; o = {}
    for k, v in m.items():
        n = {0xAD52 + s: 'this drive', 0xADAC + s: 'still to test', 0x3836 + 2 * s: 'failed at last test', 0x399E + 2 * s: 'failed last drive', 0x3B06 + 2 * s: 'stored', 0x39C2: 'failed last drive'}.get(k) or NAMES.get(k) or ('step' if 0xAE12 <= k < 0xAED5 else 'snapshot' if 0x3718 <= k <= 0x3774 else '%04X' % k)
        o.setdefault(n, v)
    return o
def go(code, plan, rom=C):
    c = Car(rom); out = []
    for w in plan:
        c.start(); a = image(c.e); c.test(code, w == 'b'); out.append((sorted(kinds(code, moved(a, image(c.e)))), c.lamp())); c.end()
    return c, out
if __name__ == '__main__':
    base = {'this drive', 'still to test', 'failed at last test', 'step'}
    a = go('P0103', 'b')[1]; b = go('P0101', 'bb')[1]
    report('F1', set(a[0][0]) == base | {'stored', 'good drives', 'warm-ups', 'snapshot'} and a[0][1], f'one-drive code P0103, first failure: {a[0]}')
    report('F2', set(b[0][0]) == base and not b[0][1] and 'stored' in b[1][0] and b[1][1], f'two-drive code P0101: {b}')
    m = go('P0171', 'bb')[1]
    report('F3', set(m[0][0]) - {'AF2F'} == base | {'failed last drive', 'other good drives'} and set(m[1][0]) >= {'stored', 'good drives lean', 'snapshot'} and [x[1] for x in m] == [0, 1], f'P0171: {m}')
    r = {k: [x[1] for x in go(c, 'bb', patch((rec(c) + 7, t)))[1]] for k, c, t in (('P0101 set to 1', 'P0101', 1), ('P0103 set to 2', 'P0103', 2), ('P0171 set to 1', 'P0171', 1), ('P219A set to 1', 'P219A', 1))}
    report('F4', r == {'P0101 set to 1': [1, 1], 'P0103 set to 2': [0, 1], 'P0171 set to 1': [0, 1], 'P219A set to 1': [0, 1]}, f'lamp after the first and second failing drive with the trip byte (record +7) changed: {r}')
    r = {}
    for code in ('P0103', 'P0101'):
        c, _ = go(code, 'b'); before = c.bits(code)
        off = Car(patch((0x9A770 + IDX[code], 0)))
        for k in range(0x3600, 0x3E00): off.e.write(A(k), 1, c.e.read(A(k), 1))
        x = off.bits(code); call(off.e, 0x9EF14); y = off.bits(code); n = [off.lamp()]
        for _ in range(4): off.start(); call(off.e, 0x9EF14); n.append(off.lamp()); off.end()
        r[code] = (before, x, y, n)
    report('F5', all(v[1] != '-' and v[2] == '-' for v in r.values()) and r['P0103'][3] == [1, 1, 1, 1, 0] and not any(r['P0101'][3]), f'code switched off in the enable table: (before, after the flash, after one 1.024 s pass of 0x09EF14, lamp then and in the next four drives) {r}')
    c = Car(); c.start(counts=0); c.e.write(A(0x67EC), 2, 124); call(c.e, 0x9F074); x = c.e.read(A(0xAF3B), 1); c.e.write(A(0x67EC), 2, 125); call(c.e, 0x9F074); y = c.e.read(A(0xAF3B), 1)
    c.start(warm=0); w = []
    for cold, now in ((50., 90.), (49., 70.), (49., 71.)):
        c.e.write(A(0xAF3C), 1, 0); c.e.write(A(0x6358), 4, T.f2b(cold)); c.e.write(A(0x6350), 4, T.f2b(now)); call(c.e, 0x9F092); w.append(c.e.read(A(0xAF3C), 1))
    report('F6', (x, y) == (0, 1) and w == [0, 0, 1], f'a drive counts after 125 passes of 8 ms (1 s) of running {x, y}; a warm-up: start at 49 C or colder and 71 C reached {w}')
    def full(run, fast, idle):
        """passes of 1.024 s: run = driving slowly, fast = above 40.23 km/h, idle = standing with the pedal released."""
        e = mk(C); e.stub(0x582D2, r0=1)
        for a in range(0xAF3E, 0xAF54): e.write(A(a), 1, 0)
        for a in (0x249C, 0x249E, 0x24A0, 0x24A2, 0x65F6): e.write(A(a), 1, 0)
        for n, v, rpm, ped in ((run, 20., 2500., 0), (fast, 60., 2500., 0), (idle, 0., 750., 1)):
            e.write(A(0x65FC), 4, T.f2b(v)); e.write(A(0x6624), 4, T.f2b(rpm)); e.write(A(0x64F5), 1, ped)
            for _ in range(n): call(e, 0x9F0BC)
        return e.read(A(0xAF3E), 1)
    w = [full(*x) for x in ((263, 294, 31), (262, 294, 30), (300, 293, 31), (200, 294, 31))]
    report('F7', w == [1, 0, 0, 0], f'complete-drive flag [AF3E]: 587 passes running, 294 above 40 km/h and 31 in one idle needed {w}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
