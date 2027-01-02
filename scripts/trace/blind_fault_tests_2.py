#!/usr/bin/env python3
"""Plan row 968, item 1612: the points the second blind reading of the fault tests called wrong, run again here.

    python3 scripts/trace/blind_fault_tests_2.py          (under a minute)"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                                                              # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def mk(b={}, w={}, f={}):
    e = E.Emu(IMG); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x2000, 0xB800, 4): e.write(A(a), 4, 0)
    e.stub(0x317C, r0=0); e.stub(0x3190, r0=0); e.rep = []
    e.stub(0x9ED90, fn=lambda m: e.rep.append(('failed', m.R[4] & 255))); e.stub(0x9EDEC, fn=lambda m: e.rep.append(('passed', m.R[4] & 255)))
    return put(e, b, w, f)


def put(e, b={}, w={}, f={}):
    for a, v in b.items(): e.ram_u8(A(a), v)
    for a, v in w.items(): e.ram_u16(A(a), v)
    for a, v in f.items(): e.ram_f32(A(a), v)
    return e


def go(e, a, n=1, **k):
    for _ in range(n): e.steps = 0; e.call(a, **k)
    return e


F = lambda e, a: round(e.read_f32(A(a)), 4)
B = lambda e, a: e.read_u8(A(a))
W = lambda e, a: e.read_u16(A(a))
# W1 middle of the fuel swing = last AFC, not 1.0; then 0x032204 swings round it
def mid(afc, **b): return go(mk({0x7449: 1, **{int(k[1:], 16): v for k, v in b.items()}}, {0x67EC: 7500}, {0x76D4: afc, 0x77C8: .98, 0x93E4: 1., 0x93E8: 1.}), 0x67B12)
r = {x: F(mid(x), 0x93E4) for x in (.85, .95, 1.05, 1.15)}; e = mid(1.05); put(e, {0x94B1: 1, 0x94B3: 0, 0x7701: 1, 0x7448: 1}, {}, {0x7710: 1.3, 0x7714: .7, 0x653C: 1., 0x63C4: 15., 0x6624: 2000.})
go(e, 0x32204, regs={4: 0x639C4, 5: 0x639B0, 6: 0x63984, 7: 0}); s = (F(e, 0x76D8), F(e, 0x76DC), F(e, 0x76D4))
tell('W1', r == {.85: .9, .95: .95, 1.05: 1.05, 1.15: 1.1} and abs(s[0] - 1.05) < 2e-4 and abs(s[2] - 1.08) < 2e-4, f'0x069856 [93E4] by last AFC: {r}; the swing then runs round it (middle, step, AFC): {s}')
# W2 flag of a crossing
def cross(t, l, tp, lp, old): return B(go(mk({0x94AA: 1, 0x94AE: old}, {}, {0x94F8: t, 0x93D0: l, 0x94FC: tp, 0x9500: lp, 0x93D8: 1.}), 0x68D92), 0x94AE)
r = {'target moves 0.1, no crossing': cross(1.1, 1., 1., .95, 0), 'lambda crosses': cross(1., 1.01, 1., .99, 0), 'target moves 1.0': cross(2., 1.5, 1., .99, 1)}
tell('W2', list(r.values()) == [0, 1, 0], f'0x068D92 flag [94AE]: {r}')
# W3 extremes over a full swing
e = mk({0x94B1: 1, 0x953E: 0}); prev = 0
for _ in range(2):
    for side, x in ((1, .99), (1, .97), (1, .98), (0, 1.), (0, 1.03), (0, 1.02)): put(e, {0x94B4: side, 0x953E: prev}, {}, {0x9504: x}); go(e, 0x69B9C); prev = side
r = sorted((F(e, 0x93F4), F(e, 0x93F8))); tell('W3', r == [.97, 1.03], f'0x069B9C first pair after lambda .99 .97 .98 | 1.00 1.03 1.02: {r} (a half swing would give .97 and .99)')
# W4 swing sum of the front sensor data, not air flow
def col(sw=.05, flow=20., flag=1): e = go(mk({0x94AD: flag}, {0x945E: 9}, {0x937C: sw, 0x9380: 1., 0x9388: 100., 0x63C8: -3., 0x63C4: flow}), 0x685C0); return W(e, 0x945E), F(e, 0x9380), F(e, 0x9384)
r = {'swing .05': col(), 'flow 200': col(flow=200.), 'swing .15': col(.15), 'flag [94AD] 0': col(flag=0)[:2]}
tell('W4', r['swing .05'] == r['flow 200'] == (10, 1.05, .105) and r['swing .15'] == (10, 1.15, .115) and r['flag [94AD] 0'][0] == 9, f'0x0685C0 (count, sum [9380], mean [9384]): {r}; [94AD] of 0x06847E lets it count')
# W5 P2444 test only in the service mode with the engine running
def p2444(mode, rpm, ign, n=200):
    e = mk({0x36F4: mode, 0x65BD: ign}, {0x67EC: 5000 if rpm else 0, 0x9620: 1000}, {0x6624: rpm, 0x4130: 13.5, 0x6570: 900.})
    for i in range(1, n + 1):
        go(e, 0x8B400); go(e, 0x6D7CE)
        if ('failed', 107) in e.rep: return i
r = {(hex(m), rpm): p2444(m, rpm, 1) for m in (0xA5, 0, 0xFF) for rpm in (800., 0.)}
tell('W5', [k for k, v in r.items() if v] == [('0xa5', 800.)], f'0x06E0D4 first report of record 107 by (mode [36F4], rpm): {r}')
# W6 throttle fault groups
def grp(c): e = go(mk({c: 1}), 0x6FC8A); return [B(e, a) for a in range(0x9730, 0x9735)]
r = {'%04X' % c: grp(c) for c in (0xAB8A, 0xAB78, 0xABAB)}
tell('W6', r['AB8A'][0] == 1 and r['AB8A'][2:4] == [0, 1] and r['AB78'][:4] == [0, 0, 1, 1] and r['ABAB'][:4] == [0, 0, 0, 1], f'0x06FC8A [9730]..[9734] with one live fault byte set: {r}')
# W7 63 bad calls, 250 good ones
def calls(wrong, other):
    e = mk({0x9795: wrong, 0xAF3D: other}, {0x2540: 0xFF}); o = [None, None]
    for i in range(1, 301):
        go(e, 0x717EC)
        if B(e, 0x2540) == 1 and not o[0]: o[0] = i
        if B(e, 0x9796) == 1 and not o[1]: o[1] = i
    return o
r = {k: calls(*k) for k in ((1, 0), (0, 0), (1, 1), (0, 1))}
tell('W7', list(r.values()) == [[63, None], [None, 250], [None, None], [None, None]], f'0x0717EC (count wrong, [AF3D]) -> [fault set at call, passed at call]: {r}')
# W8 catalyst ratio
def ratio(n, front, g):
    e = mk({}, {0x983C: n, 0x9894: 313}, {0x9888: .325, 0x988C: .879, 0x980C: front, 0x9814: 5., 0x9834: g}); go(e, 0x74208, regs={4: A(0x9820), 5: 0x97D14, 6: 0x97D3C})
    return 'done' if B(e, 0x984B) == 1 else 'start over' if B(e, 0x989A) == 1 else 'goes on'
r = {k: ratio(*k) for k in ((10, 1., 20.), (400, .5, 20.), (60000, .5, 20.), (400, .2, 20.), (10, 1., 50.))}
tell('W8', list(r.values()) == ['done', 'goes on', 'goes on', 'start over', 'start over'], f'0x074208 (passes, front swing sum, g/s): {r}')
# W9 misfire counts kept at key-off only if the engine ran
def keep(ran, off, latch, before): return W(go(mk({0xAF3B: ran, 0x8E98: off, 0xA215: latch, 0xA218: before}, {0x9FBE: 7}), 0x79558), 0x2DA0)
r = {k: keep(*k) for k in ((1, 0, 0, 0), (0, 1, 0, 0), (1, 1, 0, 0), (0, 1, 1, 0), (1, 1, 0, 1))}
tell('W9', list(r.values()) == [0, 0, 7, 7, 0], f'0x079558 (engine ran, key off, latch, key off before) -> kept count: {r}')
# W10 which waiting tests [A374] looks at
REC = lambda i: IMG[0x9A834 + 20 * i:0x9A834 + 20 * i + 20]; CODE = lambda i: 'P%04X' % int.from_bytes(REC(i)[4:6], 'big')
def still(i): e = mk({0xA374: 1, 0xADAC + REC(i)[2]: REC(i)[3]}); go(e, 0x7FA08); return B(e, 0xA374)   # only this record still waits
def text(i): return CODE(i) if CODE(i) != 'P0000' else f'record {i}'
on = [i for i in range(195) if IMG[0x9A770 + i] == 1]; r = {i: still(i) for i in on if REC(i)[6] in (0, 1)}
skip = [text(i) for i in r if not r[i]]; odd = [text(i) for i in r if (REC(i)[6] == 0) != (r[i] == 0)]
tell('W10', not odd and len(r) > 100 and {'P0171', 'P0172', 'P0300'} <= set(skip), f'0x07FA08: {len(on)} enabled records, {len(skip)} of them may still wait while [A374] goes to 0: {" ".join(skip)}; not as read: {odd}')
# W11 three "still to be tested" bytes
r = {v: [B(go(mk({0x8E98: 1, 0xA375: 0, **{a: v for a in range(0xADAC, 0xADE0)}}), 0x7F962), a) for a in (0x2E30, 0x2E32, 0x2E34)] for v in (0, 255)}
tell('W11', r == {0: [0, 0, 0], 255: [1, 1, 1]}, f'0x07F962 at key-off, [2E30] [2E32] [2E34] with every test done / none done: {r}')
# W12 the flag that lets the sums of W4 count
def perm(valve, opened, vapour, width): return B(go(mk({0x94AB: 1}, {0x6A22: opened, 0x94D2: 1, 0x94D4: 125, 0x94D6: 375, 0x9526: 1}, {0x69F0: valve, 0x6624: 2500., 0x9358: 20., 0x7D68: vapour, 0x7484: width}), 0x68304), 0x94AD)
r = {k: perm(*k) for k in ((0., 0, 0., 5.), (.3, 19, .1, 5.), (.3, 20, .1, 5.), (.3, 20, .3, 5.), (0., 0, 0., 4.5))}
tell('W12', list(r.values()) == [1, 0, 1, 0, 0], f'0x06847E [94AD] by (vapour valve, passes open, vapour strength, [7484]): {r}')
# T3 other cells; what a key-on does to the waiting bits
e1 = mid(1.05); e2 = go(mk({0x94AE: 1}), 0x68E7E); e3 = go(mk(), 0x9EB62); n = sum(1 for i in range(195) if IMG[0x9A770 + i] == 1 and B(e3, 0xADAC + REC(i)[2]) & REC(i)[3]); e4 = go(mk(), 0x7F8C8)
tell('T3', F(e1, 0x93F0) == .98 and W(e2, 0x9478) == 1 and n == 138 and B(e4, 0xA374) == 1, f'[93F0] = target {F(e1, 0x93F0)}; 0x068E7E counts [9478] up: {W(e2, 0x9478)}; 0x09EB62 marks {n} of 138 enabled records as waiting, 0x07F8C8 sets [A374] = {B(e4, 0xA374)}')
# T1 a thrown-away misfire window counts as passed
e = mk({0xA16D: 1, 0x9FCD: 1, 0x9FC9: 10, 0x9FCB: 20, 0x9FD1: 50}, {0x9FA4: 400, 0x9FA8: 50}); e.stub(0x9EE48, r0=0)
for a in (0x798B0, 0x79A18, 0x79A30, 0x79D00): go(e, a)
tell('T1', e.rep == [('passed', 40)], f'0x0798B0 then 0x079A30: first window after a stumbling start with 50 misfires: {e.rep}')
# T2 scattered pedal faults add up
e = mk({0x8CAA: 1}); t = None
for i in range(1, 60):
    e.stub(0x5900, r0=1 if i % 4 == 1 else 0); go(e, 0x6C790)
    if B(e, 0x959A): t = i; break
tell('T2', t and t > 4, f'0x06C790 pedal sensor high, one bad pass in four: fault at pass {t}')
print('ALL PASS' if all(RES) else 'FAILED', len(RES)); sys.exit(not all(RES))
