#!/usr/bin/env python3
"""Fuel level codes, throttle motor drive and supply checks, "all tests finished" byte (plan row 150, item 344)."""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
ok = True; F = T.f2b
UF = lambda x: struct.unpack('>f', struct.pack('>I', x))[0]
def report(k, good, text):
    global ok; ok &= bool(good); print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')
g8 = lambda v: (v << 8) | (v ^ 0xFF)
wf = lambda e, a, v: e.write(A(a), 4, F(float(v)))
wb = lambda e, a, v: e.write(A(a), 1, v)
ww = lambda e, a, v: e.write(A(a), 2, v)
rb = lambda e, a: e.read(A(a), 1)
rf = lambda e, a: UF(e.read(A(a), 4))
def kf(e, a, v): e.call(0xBDBCC, regs={4: A(a)}, fregs={4: float(v)})
CODE = lambda i: 'P' + C[0x9A834+20*i+4:0x9A834+20*i+6].hex()
def fresh(sm=0):
    e = mk(C); e.log = []
    e.stub(0x9ED90, r0=0, fn=lambda m: e.log.append(('set', CODE(m.R[4])))); e.stub(0x9EDEC, r0=0, fn=lambda m: e.log.append(('clear', CODE(m.R[4]))))
    e.stub(0x584C8, r0=1); e.stub(0x582D2, r0=1); e.stub(0x582AC, r0=sm); return e
report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in ((0x710C8, 0x716BA), (0x7F70C, 0x7F826), (0x7F8C8, 0x7FAAA), (0x7FB3C, 0x7FC34), (0x7FC80, 0x7FF40), (0xC47D0, 0xC47EE), (0xC4B0C, 0xC4B40), (0xC4E68, 0xC4E88), (0xD8B1C, 0xD8B24), (0x9A834, 0x9A834+20*195))), 'same code, constants and code list in every bin compared')
off = [CODE(i) for i in range(195) if BINS['stock'][0x9A770+i] and not C[0x9A770+i]]
report('I2', len(off) == 34 and BINS['20.19c'][0x9A770:0x9A770+195] == BINS['20.19e'][0x9A770:0x9A770+195] and not {'P0461','P0462','P0463','P2101','P2102','P2103','P2109','P2119'} & set(off), f'{len(off)} codes on in stock and off in the tune: {" ".join(off)}')

def wire(v, n, pas=1000):
    e = fresh(); wf(e, 0x6390, v); ww(e, 0x67EC, pas); r = {}
    for i in range(1, n+1):
        e.log.clear(); call(e, 0x710D2); call(e, 0x71152)
        for x in e.log:
            if x[0] == 'set': r.setdefault(x[1], i)
    return r
w = {v: wire(v, 40) for v in (7.3, 7.1, .2, .1)}
report('W1', w == {7.3: {'P0463': 9}, 7.1: {}, .2: {}, .1: {'P0462': 21}} and wire(7.3, 40, 374) == {}, f'sender signal volts: first call that sets a code {w}; nothing in the first 375 passes after cranking')
def lit(v):
    e = fresh(); T_ = e.call(0xBE830, regs={4: 0xAF450}, fregs={4: v}); return round(e.fr(0), 1)
print('     table litres at volts', {v: lit(v) for v in (.2, 1., 3., 5., 6., 7.)})

def stuck(air, lo, hi, sm=0, dist=0):
    e = fresh(sm); kf(e, 0x2520, lo); kf(e, 0x2528, hi); kf(e, 0x2530, air); wf(e, 0x9788, dist); wf(e, 0x6624, 2500); call(e, 0x7132C); return e.log, round(rf(e, 0x2530)), round(rf(e, 0x2520)), round(rf(e, 0x2528))
s = {'not enough air': stuck(165000, 30, 31), 'moved 2.5 l': stuck(165400, 30, 32.5), 'moved 2.7 l': stuck(165400, 30, 32.7)}
report('S1', s['not enough air'][0] == [] and s['moved 2.5 l'] == ([('set', 'P0461')], 0, 70, 0) and s['moved 2.7 l'][0] == [('clear', 'P0461')], f'level stuck: {s}; 165375 g of air is about {165375/14.7/750:.1f} l of petrol at 14.7')
def add(q, cut=0, crank=0):
    e = fresh(); e.stub(0x2F8EA, r0=crank); e.stub(0x3AB20, r0=cut); kf(e, 0x2530, 100); wf(e, 0x63C4, q); call(e, 0x71502); return round(rf(e, 0x2530), 2)
report('S2', [add(10), add(10, cut=1), add(10, crank=1)] == [110.24, 100, 100], f'air counted per 1.024 s at 10 g/s: {[add(10), add(10, cut=1), add(10, crank=1)]} (running, fuel cut, cranking)')

def duty(d, rpm, n):
    e = fresh(); ww(e, 0x2E38, g8(0)); wb(e, 0x8CAB, 1); wf(e, 0x8D4C, d); wf(e, 0x6624, rpm)
    for i in range(1, n+1):
        e.steps = 0; call(e, 0x7FB3C)
        if rb(e, 0x2E38): return i
    return None
d = {(95, 3000): duty(95, 3000, 400), (-96, 3000): duty(-96, 3000, 400), (94, 3000): duty(94, 3000, 400), (96, 400): duty(96, 400, 400)}
report('D1', d == {(95, 3000): 126, (-96, 3000): 126, (94, 3000): None, (96, 400): 314}, f'(motor duty %, rpm): 16 ms pass that sets [2E38]: {d}')
def supply(v, relay, batt=13, n=60):
    e = fresh(); ww(e, 0x2E3C, g8(0)); ww(e, 0x2E3E, g8(0)); wf(e, 0x6598, v); wf(e, 0x63B0, batt); wb(e, 0x8CA8, relay); wb(e, 0x233C, 0); wb(e, 0xAF3D, 0); r = {}
    for i in range(1, n+1):
        e.steps = 0; call(e, 0x7FD08)
        for a in (0x2E3C, 0x2E3E):
            if rb(e, a): r.setdefault('%04X' % a, i)
    return r
q = {'relay on, 4.9 V': supply(4.9, 1), 'relay on, 12 V': supply(12, 1), 'relay off, 5.1 V': supply(5.1, 0), 'relay off, 1 V': supply(1, 0), 'relay on, 4.9 V, battery 10.9': supply(4.9, 1, 10.9)}
report('D2', q == {'relay on, 4.9 V': {'2E3C': 22}, 'relay on, 12 V': {}, 'relay off, 5.1 V': {'2E3E': 38}, 'relay off, 1 V': {}, 'relay on, 4.9 V, battery 10.9': {}}, f'throttle motor supply: {q}')
def codes(a):
    e = fresh()
    for x in (0x2508, 0x2E38, 0x2560, 0x2E3C, 0x2E3E, 0x2F48, 0x2EB8, 0x2E2C): ww(e, x, g8(0))
    base = {}; e.steps = 0; call(e, 0x707A8); b0 = [x for x in e.log if x[0] == 'set']; e.log.clear(); ww(e, a, g8(1)); e.steps = 0; call(e, 0x707A8); return [x[1] for x in e.log if x[0] == 'set' and x not in b0]
c = {'%04X' % a: codes(a) for a in (0x2E38, 0x2E3C, 0x2E3E, 0x2E2C)}
report('D3', all(len(v) == 1 for v in c.values()), f'code reported for each kept fault byte: {c}')
def stop(on, off, n=40, forced=0):
    e = fresh(); ww(e, 0x2E2C, g8(0)); wb(e, 0xA36C, 1); wf(e, 0x210C, on); wf(e, 0x211C, off); wb(e, 0x212E, 1); wb(e, 0x2130, 1); wb(e, 0x627E, forced)
    for i in range(1, n+1):
        call(e, 0x7F71A)
        if rb(e, 0x2E2C): return i
LO, HI = (UF(int.from_bytes(C[a:a+4], 'big')) for a in (0xC4B38, 0xC4B3C)); mid = (LO+HI)/2
n = int.from_bytes(C[0xC47EA:0xC47EC], 'big')
p = [stop(mid, mid), stop(LO-.1, mid), stop(mid, HI+.1), stop(mid, mid, forced=1)]
report('D4', p[0] is None and p[1] == p[2] == max(n, 1) and p[3] == 1, f'learned closed throttle outside {LO:.3f}..{HI:.3f}: set on pass {p} (count {n}); byte [627E] = 1 sets it at once')

def ready(pending, off=0, before=0):
    e = fresh()
    for a in (0x2E30, 0x2E32, 0x2E34): ww(e, a, g8(1))
    for i in range(0xAD00, 0xAE00): pass
    for i in range(128): wb(e, 0xADAC+i, 0)
    for i in pending: s, m = C[0x9A834+20*i+2], C[0x9A834+20*i+3]; wb(e, 0xADAC+s, rb(e, 0xADAC+s) | m)
    wb(e, 0xA374, 1); wb(e, 0x8E98, off); wb(e, 0xA375, before); e.steps = 0; call(e, 0x7F962); e.steps = 0; call(e, 0x7FA08); return rb(e, 0xA374), [rb(e, a) for a in (0x2E30, 0x2E32, 0x2E34)]
r = {'nothing left': ready(()), 'P0420-type test left': ready((13,)), 'P2109 left': ready((63,)), 'P1160 left': ready((66,)), 'P2103 left': ready((68,))}
report('R1', r == {'nothing left': (0, [0, 0, 0]), 'P0420-type test left': (1, [0, 0, 0]), 'P2109 left': (1, [1, 0, 0]), 'P1160 left': (1, [0, 1, 0]), 'P2103 left': (1, [0, 0, 1])}, f'([A374], [2E30] [2E32] [2E34]): {r}')
print('ALL PASS' if ok else 'FAILURES'); sys.exit(0 if ok else 1)
