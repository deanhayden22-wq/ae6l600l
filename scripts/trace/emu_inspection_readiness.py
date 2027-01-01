"""Emulate the readiness byte a scan tool reads (service 01 PID 01), plan row 162, item 355.

R1 right after "clear codes": which tests the byte calls unfinished, stock against the tune
R2 which passed tests finish each group
R3 a failed test: when does its group count as finished
R4 the same byte for this drive only (PID 41)
R5 the "fitted" byte and the number of continuous tests
"""
import os
import sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from emu_code_storing import Car, IDX
from emu_torque_self_tests import A, BINS, C, call

GROUP = {0: 'catalyst', 1: 'heated catalyst', 2: 'vapour system', 3: 'air pump', 4: 'air conditioning', 5: 'O2 sensors', 6: 'O2 heaters', 7: 'EGR/VVT'}
NAME = [('P%04X' % int.from_bytes(C[0x9A834 + 20 * i + 4:0x9A834 + 20 * i + 6], 'big')) for i in range(195)]


def names(v):
    return [GROUP[b] for b in range(8) if v >> b & 1]


def fresh(rom=C):
    c = Car(rom)
    call(c.e, 0xA6C68)                    # the other half of "clear codes"
    call(c.e, 0xA6B90)                    # key-on
    c.start()
    return c


def since_clear(c):
    for _ in range(2):
        c.e.call(0xA7118, max_steps=10**9)
    return c.e.read(A(0x3C98), 1)


def this_drive(c):
    for f in (0xA8D30, 0xA8F22, 0xA8FAA):
        c.e.call(f, max_steps=10**9)
    return c.e.read(A(0xAFC5), 1)


def ok(c, i):
    IDX['r'] = i
    c.test('r', False)


def alone(key):
    """All enabled tests pass except one: which groups stay unfinished?"""
    rom, i = key
    c = fresh(BINS[rom])
    for j in range(195):
        if BINS[rom][0x9A770 + j] == 1 and j != i:
            ok(c, j)
    return rom, i, since_clear(c), this_drive(c)


def failing(key):
    """One enabled test fails in two drives, all others pass."""
    rom, i = key
    c, out = fresh(BINS[rom]), []
    for d in range(2):
        for j in range(195):
            if j != i and BINS[rom][0x9A770 + j] == 1:
                ok(c, j)
        IDX['r'] = i
        c.test('r', True)
        out.append(names(since_clear(c)))
        c.end()
        if d == 0:
            c.start()
    return NAME[i], out


WANT = {'EGR/VVT': {'P0011', 'P0021'}, 'O2 heaters': {'P0030', 'P0031', 'P0032'},
        'O2 sensors': {'P013A', 'P013B', 'P013E', 'P013F', 'P014C', 'P014D', 'P015A', 'P015B', 'P2195', 'P2196'}}

if __name__ == '__main__':
    good = []

    def check(n, okay, text):
        print(n, 'PASS' if okay else 'FAIL', text)
        good.append(okay)
    r = {}
    for n, R in BINS.items():
        c = fresh(R)
        r[n] = (names(since_clear(c)), names(this_drive(c)))
        print('  ', n, 'unfinished after clear:', r[n][0])
    left = ['O2 sensors', 'O2 heaters', 'EGR/VVT']
    check('R1', r['20.19c'] == r['20.19e'] == (left, left) and len(r['stock'][0]) == 6,
          'stock: six groups unfinished; the tune: three, the switched-off groups count as finished at once')
    with ProcessPoolExecutor(6) as ex:
        res = list(ex.map(alone, [(q, i) for q in ('stock', '20.19c') for i in range(195) if BINS[q][0x9A770 + i] == 1], chunksize=8))
        fail = dict(ex.map(failing, [('20.19c', i) for i in (20, 62, 173)]))
    need, day = {}, {}
    for q, i, d, t in res:
        for g in names(d):
            need.setdefault((q, g), set()).add(NAME[i])
        for g in names(t):
            day.setdefault((q, g), set()).add(NAME[i])
    for k, v in need.items():
        print('  ', k, sorted(v))
    check('R2', all(need.get(('20.19c', g)) == v for g, v in WANT.items()) and {g for q, g in need if q == '20.19c'} == set(WANT),
          'in the tune each group waits for exactly these tests')
    print('  ', fail)
    check('R3', all(len(v[0]) == 1 and v[1] == [] or v == [[], []] for v in fail.values()), 'a failing test: unfinished until the code is stored, then finished')
    print('  ', {k: sorted(v) for k, v in day.items() if k[0] == '20.19c'})
    check('R4', day[('20.19c', 'EGR/VVT')] == WANT['EGR/VVT'] and day[('20.19c', 'O2 sensors')] < WANT['O2 sensors'],
          'the byte for this drive needs a part of the same tests')
    check('R5', all(R[0xD88AE] == 0xED for R in BINS.values()), 'the fitted byte is 0xED in all: catalyst, vapour, air pump, O2 sensors, heaters, EGR/VVT, also in the tune')
    print('ALL PASS %d' % len(good) if all(good) else 'FAIL')
    sys.exit(not all(good))
