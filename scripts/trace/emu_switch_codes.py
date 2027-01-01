#!/usr/bin/env python3
"""Neutral, clutch-interlock and starter switch codes (item 330): what sets them and what a wrong neutral signal changes."""
import sys, os
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
F = T.f2b
ok = True
def chk(tag, cond, text):
    global ok
    ok &= bool(cond); print(('PASS ' if cond else 'FAIL ') + tag + '  ' + text)

def new(b=C, status=0):
    e = mk(b); e.out = []
    for g in (0x584BE, 0x584C8, 0x582D2): e.stub(g, r0=1)
    e.stub(0x582AC, r0=0); e.stub(0x58504, r0=0); e.stub(0x9EE48, fn=lambda m: 0)
    e.stub(0xCA72, r0=0); e.stub(0xC9E8, r0=status)
    e.stub(0x9ED90, fn=lambda m: e.out.append(('set', m.R[4])))
    e.stub(0x9EDEC, fn=lambda m: e.out.append(('clear', m.R[4])))
    e.crank = 0; e.stub(0x2F8EA, fn=lambda m: m.R.__setitem__(0, e.crank))
    for a in (0x65C5, 0x65AE, 0x69AA): e.write(A(a), 1, 1)
    e.write(A(0x69A9), 1, 0); e.write(A(0x4130), 4, F(14.0)); e.write(A(0x67EC), 2, 5000)
    return e
def neutral(e, n, sec, rpm, kmh):
    e.write(A(0x65AC), 1, n); e.write(A(0x65FC), 4, F(kmh)); e.write(A(0x6624), 4, F(rpm))
    for _ in range(int(sec / 0.064)):
        for k in range(8): call(e, 0x7FF90)
        call(e, 0x7FF94)
def drives(b, n_stop, n_go, times, rpm=2000., kmh=80.):
    e = new(b); call(e, 0x7FF40); call(e, 0x7FF94); e.write(A(0x65AE), 1, 0)
    neutral(e, n_stop, 3, 750., 0.)
    for i in range(times):
        neutral(e, n_stop, .4, 750., 0.); neutral(e, n_go, .4, rpm, kmh)
        if any(k == 'set' for k, _ in e.out): return i + 1, dict(e.out)['set']
    return None
def starter(b, crank_s, run_s, speed=0., bit69A9=0, **cells):
    e = new(b); e.write(A(0x65FC), 4, F(speed)); e.write(A(0x69A9), 1, bit69A9)
    for a, v in cells.items(): e.write(A(int(a[1:], 16)), 1, v)
    call(e, 0x8CD40); call(e, 0x8D1D4); call(e, 0x8D094)
    n = int(crank_s / 0.064)
    for i in range(n + int(run_s / 0.064)):
        e.crank = int(i < n)
        if i == n and 'x65CF' in cells and crank_s: e.write(A(0x65CF), 1, 0)
        for f in (0x8CD4E, 0x8CF48, 0x8CF62, 0x8D09E, 0x8D1DE, 0x7C9E8): call(e, f)
        s = [c & 255 for k, c in e.out if k == 'set']
        if s: return round(i * .064, 1), s[0]
    return None

if __name__ == '__main__':
    r = {n: {b: drives(BINS[b], *v) for b in BINS} for n, v in {
        'stuck neutral': (1, 1, 6), 'stuck in gear': (0, 0, 6), 'working': (1, 0, 6),
        'stuck, 50 km/h': (1, 1, 6, 2000., 50.), 'stuck, 3000 rpm': (1, 1, 6, 3000., 80.)}.items()}
    same = all(len(set(map(str, v.values()))) == 1 for v in r.values()); g = {k: v['20.19c'] for k, v in r.items()}
    chk('N1', same and g['stuck neutral'] == (3, 16) and g['stuck in gear'] == (3, 17), 'three trips from idle to 80 km/h without a change of the switch: ' + str(g))
    chk('N2', g['working'] is None and g['stuck, 50 km/h'] is None and g['stuck, 3000 rpm'] is None, 'a working switch, 50 km/h or 3000 rpm never sets one')
    s = {}
    for b in BINS:
        B = BINS[b]
        s[b] = {'1 s of cranking, start signal never seen': starter(B, 1., 2.), 'same but rolling at 5 km/h': starter(B, 1., 2., 5.),
                'half a second of cranking': starter(B, .5, 2.), '1 s of cranking with the signal': starter(B, 1., 40., x65CF=1),
                'signal held with the engine running': starter(B, 0, 40., x65CF=1), 'nothing wrong': starter(B, 0, 40.)}
    c = s['20.19c']; v = list(c.values())
    chk('S1', all(x == c for x in s.values()) and v[0] and v[0][1] == 171 and v[1] is None and v[2] is None and v[3] is None and v[4] and v[4][1] == 172 and v[5] is None, 'time (s) and record: ' + str(c))
    # what a wrong neutral signal does
    def two(fn, cells, bytes_, outs, n=12):
        o = []
        for neu in (0, 1):
            e = mk(C)
            for g in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(g, r0=0)
            for a, v in cells.items(): e.write(A(a), 4, F(v))
            for a, v in bytes_.items(): e.write(A(a), 1, v)
            for a in (0x65C5, 0x65B1, 0x69AA): e.write(A(a), 1, 1)
            e.write(A(0x67EC), 2, 5000); e.write(A(0x65C0), 1, neu)
            for _ in range(n): call(e, fn)
            o.append(tuple(e.read(A(a), z) if z < 4 else round(T.b2f(e.read(A(a), 4)), 2) for a, z in outs))
        return o
    lim = [two(0x3B668, {0x6624: rpm, 0x65FC: v, 0x620C: 760.}, {0x65D0: cl}, [(0x7CB8, 1), (0x7CB9, 1), (0x7CBA, 1)], 2) for rpm in range(3000, 7400, 100) for v in (0., 5., 30.) for cl in (0, 1)]
    chk('L1', all(a == b for a, b in lim), 'the rev and launch limiter gives the same answer for both in %d cases' % len(lim))
    idle = [two(0x50E0C, {0x6624: 800., 0x65FC: v, 0x6350: t, 0x6354: t}, {0x85D7: p}, [(0x892C, 4), (0x8924, 4), (0x8928, 4), (0x895C, 4)]) for v in (0., 20.) for t in (0., 40., 85.) for p in (0, 1)]
    chk('L2', all(a == b for a, b in idle), 'the idle speed target is the same for both')
    lad = two(0x3AF88, {0x6624: 2500., 0x65FC: 50., 0x6350: 85.}, {0x7C9E: 0}, [(0x7C92, 2), (0x7C94, 2), (0x7C96, 2), (0x7C98, 2)])
    chk('L3', lad[1] == (13, 13, 13, 13), 'in neutral all four steps of the overrun cut have one fixed delay: %s passes (in gear the tables decide)' % (lad[1],))
    print('ALL PASS' if ok else 'SOME FAIL'); sys.exit(not ok)
