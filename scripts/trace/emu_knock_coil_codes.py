#!/usr/bin/env python3
"""Corrections item 327: the knock sensor line codes P0327 / P0328 and the coil driver codes P0351..P0354.

  I1  code and settings equal in stock, 20.19c and 20.19e
  K1  sensor voltage limits
  K2  how long; one good sample restarts the count
  C1  coil codes: which chip channel makes which code, and after how long
  C2  conditions for the coil test, one at a time
  C3  a single bad reading, or bad readings with a good pass between them, set nothing
"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T

ok = True
F = T.f2b


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:4s} {"PASS" if good else "FAIL"}  {text}')


def new():
    e = mk(C); e.out = []
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C):
        e.stub(s, r0=0)
    for g in (0x584BE, 0x584C8, 0x582D2):
        e.stub(g, r0=1)
    e.stub(0x9ED90, fn=lambda m: m.out.append(('set', m.R[4]))); e.stub(0x9EDEC, fn=lambda m: m.out.append(('clear', m.R[4])))
    return e


NAME = {i: 'P%04X' % int.from_bytes(C[0x9A834 + 20 * i + 4:0x9A834 + 20 * i + 6], 'big') for i in (6, 7, 166, 167, 168, 169)}
eq = all(b[a:z] == C[a:z] for b in BINS.values() for a, z in ((0xA844, 0xA878), (0x7F584, 0x7F64E), (0x7CE48, 0x7D0CE), (0xD8A9C, 0xD8AA0), (0xD8A46, 0xD8A48), (0xC47CC, 0xC47CD)))
report('I1', eq and all(b[0x9A770 + i] == 1 for b in BINS.values() for i in NAME), 'equal in all three bins; all six codes are on')
hi, lo = (int.from_bytes(C[a:a + 2], 'big') for a in (0xD8A9C, 0xD8A9E))


def state(v):
    e = new(); e.write(A(0x4062), 2, v); call(e, 0xA844); return e.read(A(0x4311), 1)


s = {v: state(v) for v in (0, lo - 1, lo, 32768, hi, hi + 1, 65535)}
report('K1', s == {0: 2, lo - 1: 2, lo: 0, 32768: 0, hi: 0, hi + 1: 1, 65535: 1}, f'raw reading -> state (1 = too high, 2 = too low): {s}; limits {lo * 5 / 65536:.2f} V and {hi * 5 / 65536:.2f} V if 65536 = 5 V')


def knock(raw, n=400):
    """8 ms passes; the reading is taken every second one"""
    e = new()
    for i in range(n):
        if i % 2 == 0:
            e.write(A(0x4062), 2, raw(i)); call(e, 0xA844)
        e.out.clear(); call(e, 0x7F584)
        x = [NAME[r] for k, r in e.out if k == 'set']
        if x:
            return i, x
    return None


k = knock(lambda i: 65535), knock(lambda i: 0), knock(lambda i: 32768), knock(lambda i: 32768 if i % 100 == 0 else 65535)
report('K2', k[0][1] == ['P0328'] and k[1][1] == ['P0327'] and 120 < k[0][0] < 130 and k[2] is k[3] is None, f'8 ms pass of the code: always high {k[0]}, always low {k[1]}, normal {k[2]}, high with one good reading every 0.8 s {k[3]}')
RUN = {(0x6624, 4): F(900.0), (0x67EC, 2): 1000, (0x4220, 2): 1000, (0x82B8, 2): 0}


def coil(ch, bad=lambda i: 3, n=80, **over):
    """i = 128 ms pass; the judging runs every second one"""
    e = new(); call(e, 0x7CE48)
    d = dict(RUN); d.update({(int(k[1:], 16), 4 if isinstance(v, float) else 2): F(v) if isinstance(v, float) else v for k, v in over.items()})
    for (a, sz), v in d.items():
        e.write(A(a), sz, v)
    for i in range(n):
        for j in range(4):
            e.write(A(0x97FE) + j, 1, bad(i) if j == ch else 0)
        call(e, 0x7CE6E)
        if i % 2:
            e.out.clear(); call(e, 0x7CE72)
            x = [NAME[r] for k, r in e.out if k == 'set']
            if x:
                return round(i * .128, 1), x
    return None


c = [coil(j) for j in range(4)]
report('C1', [x[1] for x in c] == [['P0351'], ['P0352'], ['P0353'], ['P0354']] and all(2 < x[0] < 4 for x in c), f'bad status in [97FE + j], j = 0..3 -> (seconds, code): {c}')
g = {'as is': coil(0), 'rpm 480': coil(0, _6624=480.0), '0.9 s since cranking': coil(0, _67EC=120), 'dwell 1.99 ms': coil(0, _4220=498), 'a coil cut on purpose': coil(0, _82B8=1), 'rpm 6700': coil(0, _6624=6700.0)}
report('C2', g['as is'] and g['rpm 6700'] and not any(v for k, v in g.items() if k not in ('as is', 'rpm 6700')), f'{g}')
r = coil(0, lambda i: 3 if i == 6 else 0), coil(0, lambda i: 0 if i % 16 in (0, 1) else 3)
q = {v: coil(0, lambda i, v=v: v) for v in (1, 2, 3, 4)}
report('C3', r == (None, None), f'one bad reading {r[0]}; bad for 1.8 s, then one good pass, repeated {r[1]}')
report('C4', q[1] and q[2] and q[3] and not q[4], f'status value -> result: {q}')
print('ALL PASS' if ok else 'FAILURES')
sys.exit(0 if ok else 1)
