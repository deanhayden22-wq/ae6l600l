#!/usr/bin/env python3
"""Row 152: throttle sensor converter check 0x08F864, coolant sensor check P0116 (0x08FDA4), cam signal codes P0340/P0345 and P0341/P0346."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, ' PASS ' if ok else ' FAIL ', s)
fw = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
code = lambda i: 'P%04X' % int.from_bytes(C[0x9A834+20*i+4:0x9A834+20*i+6], 'big')
def dtc(e):
    e.log = []
    e.stub(0x9ED90, fn=lambda m: m.log.append('set ' + code(m.R[4] & 255))); e.stub(0x9EDEC, fn=lambda m: m.log.append('clear ' + code(m.R[4] & 255)))

# --- throttle sensor: normal reading against magnified reading
def thr(main, fine, volts=5.0, n=1):
    e = mk(C)
    for a in range(0xABA4, 0xABB0): e.write(A(a), 1, 0)
    for a in (0x30BC,): e.write(A(a), 2, 0x00FF)
    e.write(A(0x6242), 2, main); e.write(A(0x6244), 2, fine); fw(e, 0x6598, volts); e.write(A(0x8CAA), 1, 1); e.write(A(0x233C), 1, 0)
    for i in range(n): call(e, 0x8F864)
    return e.read(A(0x30BC), 1), e.read(A(0xABA4+8), 2)
P = [thr(400, 400, n=9)[0], thr(400, 497, n=9)[0], thr(400, 498, n=5)[0], thr(400, 498, n=6)[0], thr(1000, 900, n=9)[0], thr(1000, 781, n=9)[0]]
report('F1', P == [0, 0, 0, 1, 0, 1], f'throttle sensor readings apart by 98 counts of 1023 for 6 passes of 4 ms set [30BC]: {P}; top of range near {thr(400,400)[1]} counts at 5 V')
def groups(x):
    e = mk(C); dtc(e)
    for a in range(0x9700, 0x97A0): e.write(A(a), 1, 0)
    for a in (0x30BC, 0x30B0, 0x30B4, 0x30B6, 0x30B8, 0x30BA, 0x2570, 0x233C): e.write(A(a), 1, 0)
    e.write(A(0x30BC), 1, x); e.stub(0x582D2, r0=1); e.stub(0x584BE, r0=1); call(e, 0x707A8); return set(e.log)
d = groups(1) - groups(0)
report('F2', len([x for x in d if x.startswith('set')]) == 1, f'reported as {sorted(d)}')

# --- coolant sensor still warm after a long stop
def cool(ect, iat, keyoff=85., off=30000., n=40, coldest=20.):
    e = mk(C); dtc(e)
    for a in range(0xABC8, 0xABE4): e.write(A(a), 1, 0)
    for a, v in ((0x30C0, keyoff), (0x30C8, 0.), (0x30D0, 0.)): e.call(0xBDBCC, regs={4: A(a)}, fregs={4: v})
    e.write(A(0x30D8), 2, 0x00FF); e.write(A(0x8E98), 1, 0); e.write(A(0xAF3B), 1, 1); e.write(A(0x2334), 2, 100); e.stub(0x584C8, r0=1)
    for a, v in ((0x6350, ect), (0x6364, iat), (0x682C, coldest), (0x8EAC, off), (0x4144, ect)): fw(e, a, v)
    t = None
    for i in range(n):
        call(e, 0x8FDA4)
        if e.log: t = i+1; break
    return (e.log or [None])[0], t
r = {k: cool(*v) for k, v in dict(cold=(20., 18.), stuck=(80., 18.), blockheater=(50., 0.), blockheater_mild=(40., 0.), short_stop=(80., 18., 85., 20000.), not_warm=(50., 0., 50.)).items()}
report('T1', r['cold'][0] == 'clear P0116' and r['stuck'][0] == 'set P0116' == r['blockheater'][0] and r['blockheater_mild'][0] == 'clear P0116' and r['short_stop'][0] is None and r['not_warm'][0] is None, f'P0116: {r}')

# --- cam signals
def cam(start, step0, step1, n, volts=14., passes=1000):
    e = mk(C); dtc(e)
    for a in range(0xABE0, 0xAC00): e.write(A(a), 1, 0)
    e.stub(0x584BE, r0=1); e.stub(0x582D2, r0=1); fw(e, 0x4130, volts); e.write(A(0x67EC), 2, passes); e.write(A(0x65C2), 1, 1)
    e.write(A(0x44E8), 1, 0); e.write(A(0x44E9), 1, 0); c = [0, 0]
    for i in range(n):
        c[0] += step0; c[1] += step1; e.write(A(0x44E8), 1, c[0] & 255); e.write(A(0x44E9), 1, c[1] & 255)
        if start: call(e, 0x900AA)
        else: call(e, 0x900B4); call(e, 0x900AA)
        if any(x.startswith('set') for x in e.log): return i+1, [x for x in e.log if x[0] == 's']
    return None, sorted(set(e.log))
r1, r2 = cam(1, 0, 1, 300), cam(1, 1, 1, 300)
report('K1', r1[0] and r1[1] and r2[0] is None, f'cranking without pulses from cam 0: {r1[1]} after {r1[0]} passes of 32 ms ({r1[0]*.032:.1f} s); with pulses {r2}')
r3, r4 = cam(0, 1, 0, 300), cam(0, 1, 1, 300)
report('K2', r3[0] and r3[1] != r1[1] and r4[0] is None, f'running without pulses from cam 1: {r3[1]} after {r3[0]} crank tests; with pulses {r4}')
def cnt(seq, passes=1000):
    e = mk(C); dtc(e)
    for a in range(0xABFC, 0xABFF): e.write(A(a), 1, 0)
    e.stub(0x584BE, r0=1); e.stub(0x582D2, r0=1); fw(e, 0x4130, 14.); e.write(A(0x67EC), 2, passes); e.write(A(0x44E5), 1, 0); out = []
    for s in [0]+seq:
        e.write(A(0x44E4), 1, s); e.log = []; call(e, 0x90408); out.append([x for x in e.log if '0341' in x or 'P0346' in x])
    return [[x for x in o] for o in out], [e.read(A(0xABFC), 1), e.read(A(0xABFD), 1)]
one, many, mix = cnt([1]*3), cnt([1]*6), cnt([1, 0]*6)
sets = lambda q: sorted({x for o in q[0] for x in o if x[0] == 's'})
report('K3', not sets(one) and len(sets(many)) == 1 and not sets(mix), f'wrong pulse count: 3 in a row {one}, 6 in a row {sets(many)}, every second one wrong {sets(mix)}')
CODE = [(0x8F800, 0x90560), (0xC4826, 0xC4832), (0xC4749, 0xC474A), (0xC4860, 0xC486A), (0xC4E60, 0xC4E68), (0xD8A4E, 0xD8A5C), (0xAAF3C, 0xAAF48), (0xAB760, 0xAB778)]
report('I1', all(b[x:y] == BINS['stock'][x:y] for b in BINS.values() for x, y in CODE), 'same code and constants in every bin compared')
print('ALL PASS' if all(OK) else 'SOME FAIL'); sys.exit(not all(OK))
