#!/usr/bin/env python3
"""Misfire monitor: what must be learned before the first test counts, and how learning is started and shared (plan row 147, item 341)."""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
ok = True; F = T.f2b
UF = lambda x: struct.unpack('>f', struct.pack('>I', x))[0]
def report(k, good, text):
    global ok; ok &= bool(good); print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')
def fresh():
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4): e.stub(s, r0=0)
    return e
def wf(e, a, v): e.write(A(a), 4, F(float(v)))
def wb(e, a, v): e.write(A(a), 1, v)
rb = lambda e, a: e.read(A(a), 1)
STATE = 0x2AB4                              # one byte per cell: cylinder window * 78 + cell; bit 0 = learned

report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in ((0x78446, 0x78692), (0x7A210, 0x7C9A0), (0xC4750, 0xC4780), (0xC5000, 0xC5040), (0xAB970, 0xAB988), (0xAB9DC, 0xAB9E8))), 'same code, records and constants in every bin compared')

# G1: 0x07A324 -> [A164] bit 0, "this cell and the next speed column on the side of the present rpm are learned"
def gate(rpm, load, cell, learned, second=255, win=0):
    e = fresh(); wf(e, 0xA164 + 52, rpm); wf(e, 0x63F8, load); wb(e, 0x9FC6, win); wb(e, 0xA01B, cell); wb(e, 0xA01C, second)
    for c in learned: wb(e, STATE + 78*win + c, 1)
    call(e, 0x7A324); return rb(e, 0xA164) & 1
g = {'nothing learned': gate(3100, 1.0, 18, []), '3100 rpm, 3000 cell only': gate(3100, 1.0, 18, [18]), '3100 rpm, 3000 and 3500 cells': gate(3100, 1.0, 18, [18, 19]), '3100 rpm, 3000 and 2500 cells': gate(3100, 1.0, 18, [18, 17]),
     '2900 rpm, 3000 and 2500 cells': gate(2900, 1.0, 18, [18, 17]), '3100 rpm, other load row': gate(3100, 1.0, 18, [5, 6]), 'other cylinder': gate(3100, 1.0, 18, [78+18, 78+19]), 'second cell named, that one learned': gate(3100, 1.0, 18, [19], second=19)}
report('G1', list(g.values()) == [0, 0, 1, 0, 1, 0, 0, 1], f'first misfire test allowed: {g}')

# G2: the first test 0x078446 looks at the bit now and one firing ago
e = fresh(); hist = []
wf(e, 0xA198, 3100); wf(e, 0x63F8, 1.0); wb(e, 0xA01B, 18); wb(e, 0xA01C, 255); wb(e, STATE + 19, 1)
for lr in (0, 1, 1):
    wb(e, STATE + 18, lr); call(e, 0x7A324); hist.append((rb(e, 0xA164) & 1, rb(e, 0xA165) & 1))
report('G2', hist == [(0, 0), (1, 0), (1, 1)], f'[A164], [A165] bit 0 per firing: {hist}')

# S1: 0x07B2D2 copies the light load row for 700, 1000, 1500 rpm into the next two load rows
e = fresh()
def cellw(c, v): e.write(A(0x25CC + 4*c), 4, (v << 16) | (v ^ 0xFFFF))
rd = lambda c: e.read(A(0x25CC + 4*c), 2)
for c in range(78): cellw(c, 32768)
for c in range(5): cellw(c, 33000 + c); wb(e, STATE + c, 1)
call(e, 0x7B2D2)
r = [[rd(13*row + c) - 32768 for c in range(5)] for row in range(4)]; st = [[rb(e, STATE + 13*row + c) & 1 for c in range(5)] for row in range(4)]
report('S1', r[1] == r[2] == [232, 233, 234, 0, 0] and r[3] == [0]*5 and st[1] == st[2] == [1, 1, 1, 0, 0], f'mask 0x0C4770 = {C[0xC4770]}: rows by load {r}, learned {st}')

# W1: passes since starter, fuel cut, purge change
e = fresh(); wb(e, 0xA210, 0); wb(e, 0xA217, 0)
cut = {'v': 0}; e.stub(0x3AB20, fn=lambda m: m.R.__setitem__(0, cut['v']))
log = []
for i, (c, p) in enumerate([(0, 0)]*3 + [(1, 0)] + [(0, 0)]*3 + [(0, .4)] + [(0, .4)]*2 + [(0, 0)]*2):
    cut['v'] = c; wf(e, 0x69F0, p); call(e, 0x7ADD8); log.append((rb(e, 0xA1F7), rb(e, 0xA1F8)))
report('W1', log[3][0] == 0 and log[4][0] == 0 and log[6][0] == 2 and log[7][1] == 0 and log[9][1] == 2 and log[10][1] == 0, f'(passes since fuel cut, since purge valve opened or closed): {log}; needed {C[0xC476B]}, {C[0xC476C]}; since starter {C[0xC476A]}')

# A1: 0x07AF32 sample
def samp(rpm, load, prev=2000.0, n=1, wait=0):
    e = fresh(); wf(e, 0xA198, rpm); wf(e, 0x63F8, load); wb(e, 0x9FC6, 0); wf(e, 0x9A8C, prev); wb(e, 0xA01D, wait); e.write(A(0x9FAC), 2, 5); wb(e, 0xA01B, 3); wb(e, 0xA01E + 3, n)
    wf(e, 0x9908, 10.0); wf(e, 0x9A94 + 12, 0.0); call(e, 0x7AF32); return rb(e, 0xA01E + 3), round(UF(e.read(A(0x9A94 + 12), 4)), 3)
s = {'first sample': samp(2000, 1, n=0), 'later sample': samp(2000, 1), '90 rpm off': samp(2090, 1), '110 rpm off': samp(2110, 1), 'waiting': samp(2000, 1, wait=1)}
report('A1', s == {'first sample': (1, 10.0), 'later sample': (2, 1.0), '90 rpm off': (2, 1.0), '110 rpm off': (1, 0.0), 'waiting': (1, 0.0)}, f'(samples, running average) with a new value of 10: {s}')

# L1: lean flag 0x07A724
def lean(l, cuts=0, n=3):
    e = fresh(); e.stub(0x3AB20, r0=cuts); wf(e, 0x6540, l); wf(e, 0x798C, 0.0); wb(e, 0xA1F5, 0); o = []
    for _ in range(n): call(e, 0x7A724); o.append(rb(e, 0xA16B) & 1)
    return o
l = {'lambda 1.20': lean(1.20), '1.30': lean(1.30), '1.30 in a fuel cut': lean(1.30, 1)}
report('L1', l['lambda 1.20'] == [0]*3 and l['1.30'] == [0, 1, 1] and l['1.30 in a fuel cut'] == [0]*3, f'lean flag [A16B] over 3 passes: {l}')
print('ALL PASS' if ok else 'FAILURES'); sys.exit(0 if ok else 1)
