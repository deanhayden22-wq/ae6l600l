#!/usr/bin/env python3
"""Row 177: which codes a scan tool gets from services 03 and 07, whether reading changes anything, and how the code memory is checked and restored.  Item 368."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_code_storing import A, C, IDX, Car, call
OK = []


def report(n, ok, s):
    OK.append(bool(ok))
    print(n, 'PASS' if ok else 'FAIL', s)


def served(c):
    """The two lists as the handlers build them."""
    out = []
    for f in (0x98F28, 0x99590):
        n = c.e.call(f, regs={4: A(0xBF00)}, max_steps=10**9)
        n = c.e.R[0] & 255
        out.append(['P%04X' % c.e.read(A(0xBF00 + 2 * i), 2) for i in range(n)])
    return out


def kept(c):
    return bytes(c.e.read(A(a), 1) for a in range(0x3400, 0x3C70))


SVC = {C[a]: int.from_bytes(C[a + 4:a + 8], 'big') for a in range(0x9B778, 0x9B880, 12)}

if __name__ == '__main__':
    report('T1', SVC[3] == 0x98E68 and SVC[7] == 0x994D8 and SVC[4] == 0x98FE4, 'services 03, 07, 04 -> ' + ', '.join('0x%06X' % SVC[k] for k in (3, 7, 4)))
    c = Car(); c.start(); c.test('P0103', True); a = served(c)
    report('T2', a == [['P0103'], ['P0103']], f'one-drive code after one failure: 03 {a[0]}, 07 {a[1]}')
    c = Car(); c.start(); c.test('P0101', True); a = served(c); c.end(); c.start(); b = served(c); c.test('P0101', True); d = served(c)
    report('T3', a == [[], ['P0101']] and b == [[], ['P0101']] and d == [['P0101'], ['P0101']], f'two-drive code: first drive {a}, next key-on {b}, second failure {d}')
    off = next(i for i in range(195) if C[0x9A770 + i] == 0 and C[0x9A834 + 20 * i + 4:][:2] == b'\x04\x20')
    c = Car(); c.start(); IDX['off'] = off; c.test('off', True); a = served(c)
    report('T4', a == [[], []], f'P0420, switched off in the tune, reported as failed: {a}')
    c = Car(); c.start(); c.test('P0103', True); k = kept(c); served(c)
    report('T5', kept(c) == k, 'reading codes changes no kept byte')

    def check(c):
        c.e.call(0x9E218, max_steps=10**9)
        return c.e.R[0] & 255
    c = Car(); call(c.e, 0x9E754); c.start(); c.test('P0103', True); good = check(c); c.e.write(A(0x3B06 + 2), 1, 0x55); bad = check(c)
    report('T6', (good, bad) == (0, 1), f'key-on check of the code memory: good {good}, one damaged byte {bad}')

    def restart(proper):
        c = Car(); c.start(); c.test('P0103', True); c.end()                     # a normal key-off saves the copies
        c.start(); c.test('P0108', True); x = served(c)[0]
        if proper:
            c.end()
        c.start()
        return x, served(c)[0]
    p, q = restart(1), restart(0)
    print('   key-off as usual', p, '; restart without key-off', q)
    report('T7', p[1] == ['P0103', 'P0108'] and q[1] == ['P0103'], 'a restart without a proper key-off goes back to the codes of the last key-off')
    print('ALL PASS %d' % len(OK) if all(OK) else 'FAIL')
    sys.exit(not all(OK))
