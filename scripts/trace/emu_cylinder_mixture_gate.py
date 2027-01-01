#!/usr/bin/env python3
"""P219A (cylinder mixture imbalance): when the test may run (plan row 149, item 343)."""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
ok = True; F = T.f2b
UF = lambda x: struct.unpack('>f', struct.pack('>I', x))[0]
def report(k, good, text):
    global ok; ok &= bool(good); print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')
g8 = lambda v: (v << 8) | (v ^ 0xFF)
FL = {0x73A4: 0, 0x7354: 0, 0x7374: 0, 0x7A14: 0, 0x7A20: 0, 0x7328: 2000, 0x732C: 2000, 0x7330: 2000, 0x7334: 2000, 0x733C: 500, 0x77D8: 0,
      0x6624: 2500, 0x6350: 90, 0x6364: 30, 0x63F8: .5, 0x63FC: 0, 0x69F0: 0, 0x7D68: 1}
W = {0x67EC: 15000, 0x6A22: 100, 0x79C2: 0, 0x79C4: 100, 0xA296: 0, 0xA298: 0}
B = {0x7448: 1, 0x7453: 1, 0xAE0A: 1, 0x7BE2: 0, 0x7D18: 0, 0x5BE3: 0, 0x65AB: 0, 0x8E09: 0, 0xA29B: 0, 0xA29A: 0, 0xA29C: 0, 0xA56A: 0, 0xACE6: 0, 0xA161: 1, 0xA162: 1}
def gate(cut=0, runs=1, **ch):
    e = mk(C); e.stub(0x3AB20, r0=cut)
    for d, s in ((FL, 4), (W, 2), (B, 1)):
        for a, v in d.items():
            v = ch.get('x%04X' % a, v); e.write(A(a), s, F(float(v)) if s == 4 else v)
    for _ in range(runs): call(e, 0x7D620)
    return e.read(A(0xA290), 1), e.read(A(0xA296), 2), e.read(A(0xA298), 2)
report('I1', all(b[a:z] == C[a:z] for b in BINS.values() for a, z in ((0x7D4B0, 0x7E268), (0xC48BC, 0xC48C4), (0xC506C, 0xC5080), (0x97EF0, 0x97F10), (0x9A834+20*159, 0x9A834+20*160))), 'same code and constants in every bin compared')
base = gate()[0]
tests = {'under 120 s since start': dict(x67EC=14999), 'open loop': dict(x7448=0), 'second loop condition': dict(x7453=0), 'warm-up enrichment': dict(x73A4=.05), 'after-start enrichment A': dict(x7354=.05), 'after-start enrichment B': dict(x7374=.05),
  '[7A14]': dict(x7A14=.05), 'hot coolant enrichment': dict(x7A20=.05), 'throttle/lean flag [7BE2]': dict(x7BE2=1), 'one pulse at the minimum': dict(x7330=500), 'target step': dict(x77D8=.01), 'rpm 550': dict(x6624=550), 'coolant 70': dict(x6350=70), 'intake air 70': dict(x6364=70),
  'load 0.22 at 2500': dict(x63F8=.22), 'load change .03': dict(x63FC=.03), 'load change -.03': dict(x63FC=-.03), '[A56A]': dict(xA56A=1), '[ACE6]': dict(xACE6=1), 'after a cut': dict(x7D18=1), 'load not steady': dict(xA161=0), 'throttle not steady': dict(xA162=0), 'fuel cut': dict(cut=1), 'test gate': dict(xAE0A=0),
  'open-loop delay running': dict(x79C2=5), 'A/C just changed': dict(x5BE3=1), 'fan just changed': dict(x8E09=1), 'steering switch just changed': dict(x65AB=1)}
r = {k: gate(**v)[0] for k, v in tests.items()}
report('G1', base == 1 and not any(r.values()), f'all good: {base}; each of {len(r)} single changes blocks it; still running with: {[k for k, v in r.items() if v]}')
report('G2', gate(x79C2=100)[0] == 1 and gate(x63F8=.24)[0] == 1 and gate(x67EC=15000)[0] == 1, 'open-loop delay finished, load 0.24, 120 s: allowed')
def after_switch():
    e = mk(C); e.stub(0x3AB20, r0=0)
    for d, s in ((FL, 4), (W, 2), (B, 1)):
        for a, v in d.items(): e.write(A(a), s, F(float(v)) if s == 4 else v)
    e.write(A(0x5BE3), 1, 1); n = 0
    while n < 100:
        call(e, 0x7D620); n += 1
        if e.read(A(0xA290), 1): break
    return n
n = after_switch()
report('G3', 31 <= n <= 33, f'after an A/C, fan or steering switch change: allowed on pass {n} ({n*.032:.2f} s)')
p = [gate(x69F0=.2, xA296=a, x6A22=b, x7D68=c)[0] for a, b, c in ((125, 20, .19), (124, 20, .19), (125, 19, .19), (125, 20, .2))]
report('G4', p == [1, 0, 0, 0], f'purge valve open: needs 125 passes (4 s), [6A22] >= 20 and [7D68] below 0.2: {p}')
def keep(pend, now):
    e = mk(C); s, m = C[0x9A834+20*159+2], C[0x9A834+20*159+3]
    for a, v in ((0x2E08, 0.), (0x2E10, 0.), (0x2E18, -40.)): e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    e.write(A(0x6624), 4, F(2500.)); e.write(A(0x6350), 4, F(90.)); e.write(A(0xAF73), 1, 128); e.write(A(0xAD52+s), 1, m if now else 0); e.write(A(0x399E+2*s), 2, g8(m if pend else 0)); e.write(A(0x3B06+2*s), 2, g8(0)); call(e, 0x7E014)
    one = [round(UF(e.read(A(a), 4)), 1) for a in (0x2E08, 0x2E10, 0x2E18)]
    e.write(A(0xAD52+s), 1, 0); e.write(A(0x399E+2*s), 2, g8(0)); call(e, 0x7E014)
    return one, [round(UF(e.read(A(a), 4)), 1) for a in (0x2E08, 0x2E10, 0x2E18)]
k = keep(1, 1), keep(0, 0)
report('K1', k[0] == ([2500., 50.2, 90.], [0., 0., -40.]) and k[1][0] == [0., 0., -40.], f'kept rpm, load %, coolant with a failure: {k[0][0]}; wiped when the code is gone: {k[0][1]}')
def sim(rpm, code=1):
    e = mk(C); s, m = C[0x9A834+20*159+2], C[0x9A834+20*159+3]
    for a, v in ((0x2E08, 2500.), (0x2E10, 50.), (0x2E18, 90.), (0x6624, rpm), (0x6350, 90.)): e.write(A(a), 4, F(float(v)))
    e.write(A(0xAF73), 1, 128); e.write(A(0x399E+2*s), 2, g8(m if code else 0)); e.write(A(0x3B06+2*s), 2, g8(0)); call(e, 0x7E13C); return e.read(A(0xA295), 1)
report('K2', [sim(2500), sim(2870), sim(2880), sim(2500, 0)] == [1, 1, 0, 0], f'similar conditions [A295] at 2500, 2870, 2880 rpm, no code: {[sim(2500), sim(2870), sim(2880), sim(2500, 0)]}')
print('ALL PASS' if ok else 'FAILURES'); sys.exit(0 if ok else 1)
