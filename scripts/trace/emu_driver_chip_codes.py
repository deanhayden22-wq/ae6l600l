#!/usr/bin/env python3
"""Row 153: output chip link code [2EB0], rear heater codes, valve line codes P1400 / P1420."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, ' PASS ' if ok else ' FAIL ', s)
fw = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
code = lambda i: 'P%04X' % int.from_bytes(C[0x9A834+20*i+4:0x9A834+20*i+6], 'big')
def fresh():
    e = mk(C); e.log = []
    e.stub(0x9ED90, fn=lambda m: m.log.append('set ' + code(m.R[4] & 255))); e.stub(0x9EDEC, fn=lambda m: m.log.append('clear ' + code(m.R[4] & 255)))
    for s in (0x584C8, 0x584FA, 0x582D2, 0x584BE): e.stub(s, r0=1)
    e.stub(0x582E0, r0=0); e.stub(0xCA72, r0=0); e.write(A(0x67EC), 2, 1000)
    for a, b in ((0xA430, 0xA444), (0xA538, 0xA53C), (0x9700, 0x9800)):
        for x in range(a, b): e.write(A(x), 1, 0)
    for x in range(0x2EB0, 0x2EF4, 2): e.write(A(x), 2, 0xFF)
    e.write(A(0x8E98), 1, 0); e.write(A(0xAF3B), 1, 0); fw(e, 0x6624, 2000.); return e

def groups(x):
    e = fresh()
    for a in (0x30BC, 0x30B0, 0x30B4, 0x30B6, 0x30B8, 0x30BA, 0x2570, 0x233C): e.write(A(a), 1, 0)
    e.write(A(0x2EB0), 1, x); call(e, 0x707A8); return set(e.log)
report('G1', len([x for x in groups(1)-groups(0) if x[0] == 's']) == 1, f'[2EB0] = 1 is reported as {sorted(groups(1)-groups(0))}')
def link(reg, reply, n=40):
    e = fresh(); e.write(A(0x97F0), 1, reg)
    e.stub(0xCAC4, r0=reply)
    for i in range(n):
        call(e, 0x825E8)
        if e.read(A(0x2EB0), 1): return i+1
report('G2', link(1, 2) == link(0, 1) == 21 and link(0, 2) is None and link(0, 0) is None, f'[97F0] = 1 or chip answer 1 (bad) sets it after {link(1, 2)} calls of 128 ms ({link(1,2)*.128:.1f} s); a good answer (0) or none yet (2) does not')

CHIP0, CHIP1 = (0x97F1, 0x97F2, 0x97F6, 0x97FA, 0x97FC, 0x97FE, 0x9800), (0x97F3, 0x97F4, 0x97F5, 0x97F7, 0x97F8, 0x97F9, 0x97FB, 0x97FD, 0x97FF, 0x9801)
def silent(cells):
    e = fresh()
    for a in range(0x97F1, 0x9802): e.write(A(a), 1, 0xFF if a in cells else 0)
    call(e, 0x73006); return e.read(A(0x97F0), 1)
g3 = [silent(()), silent(CHIP0), silent(CHIP1), silent(CHIP0[1:]), silent(CHIP1[1:]), silent(CHIP0+CHIP1)]
report('G3', g3 == [0, 1, 1, 0, 0, 1], f'[97F0] = 1 when all 7 lines of output chip 0, or all 10 of chip 1, give no status: {g3}')
def valve(status, pin, n=60, f=0x84E6C):
    e = fresh(); e.write(A(0x97F1), 1, status); e.mmio(0xFFFFF74E, 0x8000 if pin else 0)
    for i in range(n): 
        call(e, f)
        if [x for x in e.log if x[0] == 's']: return i+1, sorted(set(e.log))
    return None, sorted(set(e.log))
v = {(s, p): valve(s, p) for s in (0, 1, 2, 3) for p in (0, 1)}
report('V1', v[2, 0][1] == v[3, 0][1] == ['set P1400'] and v[1, 1][1] == ['set P1420'] and all(v[k][0] is None for k in ((0, 0), (0, 1), (1, 0), (2, 1), (3, 1))), f'chip status by pin bit 15: {v}')

def heater(duty, bit, n=3000):
    e = fresh(); fw(e, 0x8D7C, duty); e.write(A(0x444C), 1, 2 if not bit else 0)
    for a in range(0xA430, 0xA444): e.write(A(a), 1, 0)
    for i in range(n):
        call(e, 0x822D0)
        if any(x[0] == 's' for x in e.log): return i+1, [x for x in e.log if x[0] == 's'][0]
    return None, e.log[-1] if e.log else None
hh = {(d, b): heater(d, b, 1400) for d in (50., 90., 10.) for b in (0, 1)}
report('H1', len({x[1] for x in hh.values() if x[1] and x[1][0] == 's'}) == 2, f'rear heater, duty and chip bit: {hh}')
CODE = [(0x82200, 0x82800), (0x84DF0, 0x85230), (0x73006, 0x73148), (0xC4858, 0xC485A), (0xD8A37, 0xD8A39), (0xC53F4, 0xC53FC), (0xC499C, 0xC49A0)]
report('I1', all(b[x:y] == BINS['stock'][x:y] for b in BINS.values() for x, y in CODE), 'same code and constants in every bin compared')
print('ALL PASS' if all(OK) else 'SOME FAIL'); sys.exit(not all(OK))
