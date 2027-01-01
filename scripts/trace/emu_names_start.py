#!/usr/bin/env python3
"""Row 224: small-pulse numbers an injector swap must scale; what the start and injection cells with guessed names hold."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
K = 550.669 / 1000
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def G(e, a): return round(T.b2f(e.read(A(a), 4)), 3)
def F(e, a, v): e.write(A(a), 4, T.f2b(v))
def fac(pulse, rpm=900., rom=C):
    e = mk(rom); F(e, 0x6624, rpm); F(e, 0x7344, pulse); e.call(0x397AC, max_steps=3000); return G(e, 0x7BC4)
def scaled():
    r = bytearray(C)
    for a in [0xCC400] + list(range(0xCD058, 0xCD078, 4)): r[a:a+4] = T.f2b(T.b2f(int.from_bytes(C[a:a+4], 'big')) * K).to_bytes(4, 'big')
    return bytes(r)
if __name__ == '__main__':
    P = (300., 350., 400., 500., 600., 800., 1000.)
    t = {n: [fac(p, rom=R) for p in P] for n, R in BINS.items()}
    report('V1', all(v == t['20.19c'] for v in t.values()) and t['20.19c'][-1] == 1., f'factor for base pulse {P} us: {t["20.19c"]}, same in the three bins')
    report('V2', fac(350., 3999.) > 1 and fac(350., 4000.) == 1., f'350 us at 3999 / 4000 rpm: {fac(350., 3999.)} {fac(350., 4000.)}')
    a = [fac(p * K) for p in P]; b = [fac(p * K, rom=scaled()) for p in P]
    report('V3', max(abs(x - y) for x, y in zip(b, t['20.19c'])) < .002 and a[5] > 1.05, f'1000 cc, same fuel: numbers left alone {a}; gate and axis x {K:.3f} {b}')
    e = mk(C); o = []
    for lift in (0, 1): e.write(A(0x641C), 1, lift); e.steps = 0; e.call(0x2FF8E, max_steps=500); o.append(G(e, 0x733C))
    report('V4', o == [300., 0.], f'smallest pulse, normal / lift latch set: {o}')
    e = mk(C); e.stub(0x317C, r0=0); e.stub(0x3190, r0=0); e.stub(0x9E4A, r0=0); L = []
    for v in (9., 11.5, 14.):
        F(e, 0x4130, v); F(e, 0x6210, 0.); e.steps = 0; e.call(0x303C0, max_steps=3000); L.append((v, e.read(A(0x7350), 2), G(e, 0x734C)))
    report('V5', L[2][1] in (3224, 3225), f'(battery, dead time count, us): {L}')
    w = []
    for ect in (-20., 0., 20., 50., 90.):
        e = mk(C); e.stub(0x23E48, r0=1); F(e, 0x6350, ect); F(e, 0x63F8, .4); F(e, 0x90A8, 0.); e.call(0x30ACC, max_steps=5000); w.append((ect, G(e, 0x73AC), G(e, 0x73A4)))
    report('V6', all(x[1] == 0. for x in w) and w[0][2] > w[-1][2], f'(coolant, [73AC], [73A4] cold enrichment) at load 0.4: {w}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
