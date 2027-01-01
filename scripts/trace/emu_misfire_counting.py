#!/usr/bin/env python3
"""Corrections item 322: the misfire monitor's counts, its two windows (400 and 2000 firings) and the codes P0300..P0304.

  I1  same code and constants in stock, 20.19c and 20.19e
  K1  0x079108: window index 0,1,2,3 = cylinder 2,4,1,3; one misfire adds 1 to that cylinder and to both totals
  K2  0x0783C2: the 400-window limit is the LOWEST table value met during the window
  V1  400 window (0x079AFA / 0x079A30): fails when count >= limit AND count >= rough passes [9FC9]
  V2  400 window report (0x079D00): one failed window is enough above 1000 mmHg or 3600 rpm ([A16C]); otherwise three failed windows
  V3  0x078396: what sets [A16C]
  V4  2000 window (0x079F8E): fails at 17 misfires (0.85 %), again only when count >= rough passes [9FCA]
  C1  more than 90 % on one cylinder = that cylinder's code; else P0300 (0x40), both windows
  C2  with the real code routine: records 40 and 39 end up as P0301..P0304 / P0300
  D1  0x0798B0: after a stumbling start the first window is thrown away, once, unless it holds 90 or more misfires
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T

ok = True
F = T.f2b


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh(log=None):
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4):
        e.stub(s, r0=0)
    if log is not None:
        for f, w in ((0x9ED90, 'set'), (0x9EDEC, 'ok'), (0x9EE48, 'unpend')):
            e.stub(f, fn=lambda m, w=w: log.append((w, m.R[4] & 0xFF)))
    return e


r8 = lambda e, a: e.read(A(a), 1)
r16 = lambda e, a: e.read(A(a), 2)

import glob
same = all(b[0x74A00:0x7C600] == C[0x74A00:0x7C600] and b[0xC4750:0xC4778] == C[0xC4750:0xC4778] and b[0xC48A0:0xC48C4] == C[0xC48A0:0xC48C4]
           and b[0xC4F40:0xC5034] == C[0xC4F40:0xC5034] for b in (BINS.values() if isinstance(BINS, dict) else BINS))
report('I1', same, 'monitor code 0x074A00..0x07C5FF and its single constants are the same in every bin compared')

got = {}
for i in range(4):
    e = fresh()
    e.write(A(0x9FC6), 1, i); e.write(A(0xA16F), 1, 0xFF); e.write(A(0xA188), 1, 0)
    e.stub(0x76032, r0=0)
    call(e, 0x79108)
    got[i] = ([r8(e, 0x9FD1 + k) for k in range(4)], [r16(e, 0x9FD6 + 2 * k) for k in range(4)], r16(e, 0x9FA8), r16(e, 0x9FAA), r8(e, 0xA177) & 1)
order = [g[0].index(1) + 1 for g in got.values()]
report('K1', order == [2, 4, 1, 3] and all(sum(g[0]) == 1 and g[0] == g[1] and g[2:] == (1, 1, 1) for g in got.values()), f'cylinder counted for index 0..3: {order}')

p = struct.unpack('>HH', C[0xABC1C:0xABC20]); q = struct.unpack('>III', C[0xABC20:0xABC2C])
tab = lambda i, j: C[q[2] + j * p[0] + i]
xs = struct.unpack('>10f', C[q[0]:q[0] + 40]); ys = struct.unpack('>14f', C[q[1]:q[1] + 56])
e = fresh(); e.write(A(0x9FCB), 1, 0xFF); seen = []
for i, j in ((1, 4), (6, 6), (0, 0), (2, 3)):
    e.write(A(0x63F8), 4, F(xs[i])); e.write(A(0xA198), 4, F(ys[j])); e.write(A(0xA176), 1, 1)
    call(e, 0x783C2); seen.append((tab(i, j), r8(e, 0x9FCB)))
report('K2', [s[1] for s in seen] == [min(t[0] for t in seen[:k + 1]) for k in range(4)], f'(table value, running limit): {seen}')


def win400(n, lim, rough, fn=0x79AFA):
    e = fresh([]); e.write(A(0x9FA4), 2, 400); e.write(A(0x9FA8), 2, n); e.write(A(0x9FCE), 1, lim); e.write(A(0x9FC9), 1, rough); e.write(A(0xA178), 1, fn == 0x79A30)
    call(e, fn); return e


res = {}
for lim, rough in ((20, 0), (100, 0), (20, 60), (45, 45)):
    first = min(n for n in (0, 19, 20, 44, 45, 59, 60, 99, 100, 199) if r8(win400(n, lim, rough), 0xA178) & 1)
    below = max(n for n in (0, 19, 20, 44, 45, 59, 60, 99, 100, 199) if not r8(win400(n, lim, rough, 0x79A30), 0xA178) & 1)
    res[lim, rough] = (first, below)
report('V1', all(v == (max(k), max(k) - 1) for k, v in res.items()), f'(limit, rough passes) -> (first failing count, last passing count): {res}')


def rep400(a16c, windows, fails=1, counts=(30, 0, 0, 0)):
    log = []; e = fresh(log)
    e.write(A(0x9FA4), 2, 400); e.write(A(0xA178), 1, fails); e.write(A(0xA16C), 1, a16c); e.write(A(0x9FE1), 1, windows)
    for k, v in enumerate(counts):
        e.write(A(0x9FD1 + k), 1, v); e.write(A(0x9F80 + 4 * k), 4, F(v / max(sum(counts), 1)))
    call(e, 0x79D00); return log, r8(e, 0x9FE2), r8(e, 0x9FE3), e


t = {(h, w): rep400(h, w)[0][0][0] for h in (0, 1) for w in (1, 2, 3)}
report('V2', t == {(0, 1): 'unpend', (0, 2): 'unpend', (0, 3): 'set', (1, 1): 'set', (1, 2): 'set', (1, 3): 'set'} and rep400(1, 3, 0)[0][0][0] == 'unpend',
       f'([A16C], failed windows) -> action on record 40: {t}')

v3 = {}
for mm in (999.0, 1001.0):
    for rpm in (3500.0, 3700.0):
        for m in (0, 1):
            e = fresh(); e.write(A(0x620C), 4, F(mm)); e.write(A(0xA198), 4, F(rpm)); e.write(A(0xA177), 1, m); call(e, 0x78396)
            v3[mm, rpm, m] = r8(e, 0xA16C) & 1
report('V3', all(v == (m and (mm > 1000 or rpm > 3600)) for (mm, rpm, m), v in v3.items()), '[A16C] set by a counted misfire above 1000 mmHg OR above 3600 rpm')


def win2000(n, rough, counts=None):
    log = []; e = fresh(log); e.write(A(0x9FA6), 2, 2000); call(e, 0x79F70)
    e.write(A(0x9FAA), 2, n); e.write(A(0x9FCA), 1, rough)
    for k, v in enumerate(counts or (n, 0, 0, 0)):
        e.write(A(0x9FD6 + 2 * k), 2, v)
    call(e, 0x79F8E); return log[0], r8(e, 0x9FE4), r16(e, 0x9FAA)


f = {r: min(n for n in (0, 16, 17, 39, 40, 299) if win2000(n, r)[0] == ('set', 39)) for r in (0, 17, 40)}
report('V4', f == {0: 17, 17: 17, 40: 40} and win2000(16, 0)[0] == ('ok', 39), f'rough passes -> first count that sets record 39: {f}')

share = {}
for c in ((30, 0, 0, 0), (0, 30, 0, 0), (0, 0, 30, 0), (0, 0, 0, 30), (28, 2, 0, 0), (27, 3, 0, 0), (10, 10, 5, 5)):
    share[c] = (rep400(1, 1, 1, c)[1], win2000(30, 0, c)[1])
want = [(1, 1), (2, 2), (4, 4), (8, 8), (1, 1), (64, 64), (64, 64)]
report('C1', list(share.values()) == want, f'counts per cylinder -> masks (400, 2000): {share}')

codes = {}
for rec, cell in ((40, 0x9FE2), (39, 0x9FE4)):
    for m in (1, 2, 4, 8, 64):
        e = fresh(); e.write(A(cell), 1, m)
        for a in range(0x3836, 0x3A00, 2):
            e.write(A(a), 2, 0x00FF)
        e.R[4] = rec
        e.call(0xA1CC0, regs={4: rec})
        s = set()
        for r in (33, 34, 35, 36, 188):
            b = C[0x9A834 + 20 * r:0x9A834 + 20 * r + 6]
            if e.read(A(0x3836 + 2 * b[2]), 1) & b[3]:
                s.add(f'P{b[4]:02X}{b[5]:02X}')
        codes[rec, m] = sorted(s)
report('C2', all(v == [{1: 'P0301', 2: 'P0302', 4: 'P0303', 8: 'P0304', 64: 'P0300'}[m]] for (r, m), v in codes.items()), f'{codes}')

d = {}
for stumble, n, left in ((1, 89, 1), (1, 90, 1), (1, 90, 0), (0, 90, 1)):
    e = fresh(); e.write(A(0x67FC), 1, stumble); call(e, 0x78404)
    e.write(A(0x9FA4), 2, 400); e.write(A(0x9FA8), 2, n); e.write(A(0x9FCD), 1, left); call(e, 0x798B0)
    d[stumble, n, left] = (r16(e, 0x9FA8), r8(e, 0x9FCD))
report('D1', d == {(1, 89, 1): (0, 0), (1, 90, 1): (90, 0), (1, 90, 0): (90, 0), (0, 90, 1): (90, 0)}, f'(stumble, count, windows left) -> (count, left): {d}; [9FCD] starts at {C[0xC4762]}')

print('ALL PASS' if ok else 'FAILURES')
sys.exit(0 if ok else 1)
