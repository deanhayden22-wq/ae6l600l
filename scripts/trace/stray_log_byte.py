#!/usr/bin/env python3
"""Row 905: a log request for 25 four-byte values writes one byte to an address made from the 25th value.  Which register, what then?

    python3 scripts/trace/stray_log_byte.py"""
import collections, os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_log_request_limit as M, emu_requested_torque as T, emu_chip_register_recheck as K, sh2e_emu as E   # noqa: E402
import ram_writers as RW                                           # noqa: E402
M.T = T
C = M.C


def stray(v):
    """every byte the real handler stores in the register area when the 25th four-byte value is v"""
    w, O, R = [], E.Emu.write, E.Emu.read

    def W(s, a, n, x):
        if (a & 0xFFFFFFFF) >= 0xFFFFF000:
            w.append((a & 0xFFFF, n, x & ((1 << 8 * n) - 1)))
        else:
            O(s, a, n, x)
    E.Emu.write, E.Emu.read = W, lambda s, a, n: 0 if (a & 0xFFFFFFFF) >= 0xFFFFF000 else R(s, a, n)
    try:
        M.req(C, [(0xF4, 0x60, i * 4) for i in range(25)], vals={0x6060: T.f2b(v)})
    except Exception as x:
        return str(x)
    finally:
        E.Emu.write, E.Emu.read = O, R
    return w


def regs():
    """register byte -> (class, who)"""
    L = {int(r['address'], 16): r['name'] for r in __import__('json').load(open('disassembly/maps/decoded_labels.json'))['records']}
    RW.LO, RW.HI = 0xF000, 0x10000
    wr, rd = collections.defaultdict(set), collections.defaultdict(set)
    with RW.Pool(6) as p:
        for e, out, _ in p.map(RW.static, RW.ENTRY, chunksize=40):
            for a, z, k, _ in out:
                for i in range(z):
                    (wr if k == 'W' else rd)[a + i].add(e)
    D = {}
    START = {0x00C54, 0x01EC8, 0x0B4E2, 0x0B588, 0x0B4A0, 0x59348, 0x00AD8, 0x0AE70, 0x0B0E4, 0x0AD98}     # start-up only
    for a in set(wr) | set(rd):
        run = [L.get(e, '%05X' % e) for e in sorted(wr[a] - START)]
        D[a] = ('rewritten while running', ', '.join(run[:3])) if run else ('only set at start', ', '.join(L.get(e, '?') for e in sorted(wr[a])[:2])) if wr[a] else ('read only', ', '.join(L.get(e, '?') for e in sorted(rd[a])[:2]))
    for i in range(4):
        for j, n in ((0, 'width'), (4, 'compare')):
            a = int.from_bytes(C[0x11A7E + 12 * i + j:0x11A80 + 12 * i + j], 'big')
            D[a] = D[a + 1] = ('INJECTOR', 'injector %d %s' % (i, n))
        for j, n in ((0, 'guard time'), (4, 'coil off'), (8, 'coil on')):
            a = int.from_bytes(C[0x119EA + 24 * i + j:0x119EC + 24 * i + j], 'big')
            D[a] = D[a + 1] = ('COIL', 'coil %d %s' % (i, n))
    for a in (0xF726, 0xF72C, 0xF730, 0xF738, 0xF73E, 0xF746, 0xF74E, 0xF754, 0xF75E, 0xF764, 0xF76C, 0xF778):
        D[a] = D[a + 1] = ('OUTPUT PINS', 'port level word ' + '%04X' % a)
    back, left, told = K.flips()
    for a in back:
        a &= 0xFFFF
        for i in (0, 1) if a % 2 == 0 and a + 1 not in {x & 0xFFFF for x in back} else (0,):
            D[a + i] = ('put back by the check', D.get(a, ('', ''))[1])
    for i in range(8):
        a = int.from_bytes(C[0x11AC4 + 8 * i:0x11AC8 + 8 * i], 'big') & 0xFFFF
        D[a] = D[a + 1] = ('STOPS THE PROGRAM', 'timer that must stay in step')
    for a in range(0xF430, 0xF434):
        D[a] = ('STOPS THE PROGRAM', 'main timer, also the time base of crank and injectors')
    return D


def val(a): return struct.unpack('>f', (((a - 0xB45A) & 0xFFFF) << 16).to_bytes(4, 'big'))[0]


if __name__ == '__main__':
    ok = []
    for v in (1.0, 1.3, 14.7, 29.0, 31.0, 90.0, 300.0, 900.0, 3000.0):
        w = stray(v); want = (0xB45A + (T.f2b(v) >> 16)) & 0xFFFF; ok.append(w == [(want, 1, 0xE8)])
    print('S1', 'PASS' if all(ok) else 'FAIL', 'nine values: each time one single byte, always 0xE8 (the reply id), at 0xFFFFB45A + top half of the value')
    for v in (0.0, 0.5, -5.0): print('   value %5.1f -> %s' % (v, stray(v)))
    D = regs(); rows = []
    for a in range(0xF3DA, 0xFA40):
        k = D.get(a, ('no known register', ''))
        if rows and rows[-1][2] == k and rows[-1][1] == a - 1: rows[-1][1] = a
        else: rows.append([a, a, k])
    print('S2 which value hits what (register, value range of the 25th item):')
    for a, b, k in rows:
        if k[0] not in ('no known register', 'read only'): print('   %04X-%04X  %9.3f to %9.3f  %-24s %s' % (a, b, val(a), val(b + 1), *k))
    print('S3 channels one would log as four-byte values:')
    for n, lo, hi in (('load g/rev', .2, 3.), ('lambda', .7, 1.3), ('coolant C', 80, 105), ('intake air C', 5, 50), ('battery V', 12, 14.6), ('timing deg', 1, 45), ('airflow g/s', 3, 440), ('pressure mmHg', 250, 1900), ('rpm', 700, 6700)):
        c = collections.Counter(); t = lambda x: T.f2b(x) >> 16
        for h in range(t(lo), t(hi) + 1): c[D.get((0xB45A + h) & 0xFFFF, ('no known register', ''))[0] if 0xB45A + h >= 0xF3DA else 'no known register'] += 1
        print('   %-14s %6.1f to %6.1f: %s' % (n, lo, hi, ', '.join('%s %d %%' % (k, round(100 * x / sum(c.values()))) for k, x in c.most_common())))
    sys.exit(not all(ok))
