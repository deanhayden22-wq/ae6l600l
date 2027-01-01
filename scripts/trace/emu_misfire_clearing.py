#!/usr/bin/env python3
"""Misfire codes: what is kept with a code and how it goes away by itself (plan row 148, item 342)."""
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
wf = lambda e, a, v: e.write(A(a), 4, F(float(v)))
wb = lambda e, a, v: e.write(A(a), 1, v)
ww = lambda e, a, v: e.write(A(a), 2, v)
rb = lambda e, a: e.read(A(a), 1)
rw = lambda e, a: e.read(A(a), 2)
rf = lambda e, a: round(UF(e.read(A(a), 4)), 2)
g8 = lambda v: (v << 8) | (v ^ 0xFF)
def rec(i): return C[0x9A834 + 20*i + 2], C[0x9A834 + 20*i + 3]
def bit(e, base, i, on, wide=True):
    s, m = rec(i); ww(e, base + 2*s, g8(m if on else 0)) if wide else wb(e, base + s, m if on else 0)
def isset(e, base, i): s, m = rec(i); return bool(rb(e, base + 2*s) & m)
R40, R39 = 40, 39
report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in ((0x79A30, 0x7A1D4), (0x7B6CA, 0x7BEDE), (0xA0DF0, 0xA0FD0), (0xC4890, 0xC48BA), (0xC5040, 0xC5054), (0x9A834, 0x9A834 + 20*41))), 'same code and constants in every bin compared')

# F1: snapshot at a misfire
def snap(rpm, load, ect, have=0, mis=1):
    e = fresh(); wf(e, 0xA174 + 36, rpm); wb(e, 0xAF73, round(load/0.3921568)); wf(e, 0x6350, ect); wb(e, 0xA177, mis); wb(e, 0xA17B, have); call(e, 0x7B6CA); call(e, 0x7B70E)
    return rf(e, 0x9F74), rf(e, 0x9F78), rf(e, 0x9F7C), rb(e, 0xA17B) & 1
s = [snap(3000, 60, 90), snap(1500, 20, 90), snap(1500, 20, 60), snap(1500, 30, 90), snap(4000, 60, 90, 1)]
report('F1', [x[3] for x in s] == [0, 1, 0, 0, 1] and s[0][0] == 3000 and s[4][0] == 0, f'(rpm, load %, coolant, "easy" snapshot held): {s}')

# F2: stored with the code, removed with it
def store(pend, stored):
    e = fresh(); bit(e, 0x399E, R40, pend); bit(e, 0x3B06, R40, stored); wf(e, 0x9F74, 3000); wf(e, 0x9F78, 60); wf(e, 0x9F7C, 90)
    for a, v in ((0x259C, 0.), (0x25A4, 0.), (0x25AC, -40.)): e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    call(e, 0x7B7A8); r1 = (rf(e, 0x259C), rf(e, 0x25A4), rf(e, 0x25AC)); bit(e, 0x399E, R40, 0); bit(e, 0x3B06, R40, 0); call(e, 0x7B7A8); return r1, (rf(e, 0x259C), rf(e, 0x25A4), rf(e, 0x25AC))
a, b = store(1, 0), store(0, 0)
report('F2', a == ((3000, 60, 90), (0, 0, -40)) and b[0] == (0, 0, -40), f'kept with a first or stored code: {a[0]}, cleared when both are gone: {a[1]}; without a code: {b[0]}')

# C1: similar conditions
def sim(rpm, load, ect, code=1):
    e = fresh(); bit(e, 0x399E, R40, code); wf(e, 0xA17A + 30, rpm); wb(e, 0xAF73, round(load/0.3921568)); wf(e, 0x6350, ect); wf(e, 0x259C, 3000); wf(e, 0x25A4, 60); wf(e, 0x25AC, 90); call(e, 0x7BA3C); return rb(e, 0xA17A) & 1
c = {'same': sim(3000, 60, 90), '+350 rpm': sim(3350, 60, 90), '+400 rpm': sim(3400, 60, 90), '+18 % load': sim(3000, 78, 90), '+22 % load': sim(3000, 82, 90), 'coolant 72': sim(3000, 60, 72), 'coolant 70': sim(3000, 60, 70), 'no code': sim(3000, 60, 90, 0)}
report('C1', list(c.values()) == [1, 1, 0, 1, 0, 1, 0, 0], f'snapshot 3000 rpm, 60 %, 90 C; similar? {c}')

# C2: passed after 400 firings in similar conditions
def passed(mis, fail=0, stored=1):
    e = fresh(); e.stub(0x5853A, r0=0); wb(e, 0xA176, 1); wb(e, 0xA17A, 1); ww(e, 0x9FB4, 0); ww(e, 0x9FB6, 0); ww(e, 0x2BF0, g8(0)); ww(e, 0x2BF6, g8(0)); ww(e, 0x2BEC, g8(0)); bit(e, 0x3B06, R40, stored); bit(e, 0xAD52, R40, fail, False); n = 0
    while n < 450:
        wb(e, 0xA177, 1 if n < mis else 0); call(e, 0x7BB2A); call(e, 0x7BB68)
        call(e, 0x7BBAE); call(e, 0x7BBE4); n += 1
        if rb(e, 0x2BF0): break
    return n, rb(e, 0x2BEC), rb(e, 0x2BF6)
p = {'clean': passed(0), '19 misfires': passed(19), '20 misfires': passed(20)}
print('    ', p)
report('C2', all(v[0] == 401 for v in p.values()) and p['clean'][1:] == (1, 1) and p['19 misfires'][1:] == (1, 1) and p['20 misfires'][1:] == (0, 0), f'(firings to a verdict, [2BEC], [2BF6]): {p}')

# K1: drives without failure
def drive(simcond, fail, stored, n0):
    e = fresh(); wb(e, 0x36F4, 0); ww(e, 0x2BF0, g8(simcond)); ww(e, 0x3702, g8(n0)); wb(e, 0xAF3B, 1); bit(e, 0xAD52, R40, fail, False); bit(e, 0x3B06, R40, stored); call(e, 0xA0DF0); return rb(e, 0x3702)
k = {'clean drive': drive(0, 0, 0, 5), 'similar conditions met': drive(1, 0, 0, 5), 'failed': drive(0, 1, 0, 5), 'lamp code stored': drive(0, 0, 1, 5), 'at 80': drive(0, 0, 0, 80)}
report('K1', k == {'clean drive': 6, 'similar conditions met': 0, 'failed': 5, 'lamp code stored': 5, 'at 80': 80}, f'drive counter [3702] from 5: {k}')
def lamp(p39, p40, n0, f=0):
    e = fresh(); wb(e, 0x36F4, 0); ww(e, 0x2BF4, g8(p39)); ww(e, 0x2BF6, g8(p40)); ww(e, 0x3712, g8(n0)); wb(e, 0xAF3B, 1)
    for i in (39, 40): bit(e, 0xAD52, i, f, False)
    bit(e, 0x3B06, 39, 0); bit(e, 0x3B06, 40, 1); call(e, 0xA0F1C); return rb(e, 0x3712)
l = {'both passed': lamp(1, 1, 0), '200-turn test not passed': lamp(1, 0, 0), 'failed': lamp(1, 1, 0, 1), 'at 3': lamp(1, 1, 3)}
report('K2', l == {'both passed': 1, '200-turn test not passed': 0, 'failed': 0, 'at 3': 3}, f'good drives [3712] with a stored code: {l}')
print('ALL PASS' if ok else 'FAILURES'); sys.exit(0 if ok else 1)
