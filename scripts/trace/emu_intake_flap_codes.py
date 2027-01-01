#!/usr/bin/env python3
"""Row 154: tumble (intake flap) valve codes P2004-P2012, P2016-P2022, and P0068."""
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
    for s in (0x584C8, 0x582D2, 0x584BE): e.stub(s, r0=1)
    for s in (0x317C, 0x3190): e.stub(s, r0=0)
    for a, b in ((0x5C74, 0x5C98), (0xA574, 0xA584), (0xA884, 0xA8A0)):
        for x in range(a, b): e.write(A(x), 1, 0)
    fw(e, 0x6350, 80.); fw(e, 0x682C, 10.); fw(e, 0x6460, 88.6); fw(e, 0x6464, 88.6)
    e.write(A(0x90BD), 1, 1); e.write(A(0x90AC), 2, 0); e.write(A(0x90AE), 2, 0); return e
sets = lambda e: sorted({x[4:] for x in e.log if x[0] == 's'})
def run(e, f, n=400):
    for i in range(n):
        call(e, f)
        if sets(e): return i+1, sets(e)
    return None, []
def pos(p1, p2, opening, closing):
    e = fresh(); fw(e, 0x6460, p1); fw(e, 0x6464, p2); e.write(A(0x90AC), 2, opening); e.write(A(0x90AE), 2, closing); return run(e, 0x8DE2E)
p = [pos(40., 88., 575, 0), pos(88., 40., 575, 0), pos(88., 40., 0, 400), pos(40., 88., 0, 400), pos(40., 40., 574, 0), pos(88., 88., 0, 399)]
report('P1', p == [(95, ['P2006']), (95, ['P2007']), (95, ['P2004']), (95, ['P2005']), (None, []), (None, [])], f'valve 1 / 2 still closed after 4.6 s of opening, still open after 3.2 s of closing, then the two times one pass short: {p}')
e = fresh(); fw(e, 0x682C, -31.); fw(e, 0x6460, 40.); e.write(A(0x90AC), 2, 600)
report('P2', run(e, 0x8DE2E) == (None, []), 'no position code when this start was colder than -30 C')

def volts(r1, r2):
    e = fresh(); e.stub(0xD5E0, fn=lambda m: m.R.__setitem__(0, r1 if m.R[4] & 255 == 0 else r2)); return run(e, 0x8E2A0)
v = [volts(1, 0), volts(0, 1), volts(2, 0), volts(0, 2), volts(0, 0)]
report('S1', [x[1] for x in v] == [['P2017'], ['P2022'], ['P2016'], ['P2021'], []] and v[0][0] == 126, f'position line too high (valve 1, 2), too low (1, 2), fine: {v}')

def motor(a, w):
    e = fresh(); e.write(A(a), 2, w); return run(e, 0x8DC2C, 1), run(call_on(e, 0x8DC2C), 0x8DC30, 3)
def call_on(e, f): call(e, f); return e
m = {(hex(a), w): motor(a, w)[1][1] for a, k in ((0x5C7C, 10), (0x5C7E, 10), (0x5C80, 20), (0x5C82, 20)) for w in (k-1, k)}
report('M1', [m[k] for k in m] == [[], ['P2009'], [], ['P2012'], [], ['P2008'], [], ['P2011']], f'motor line counters against 10 and 20: {m}')

def p68(rpm, thr, load, w, cruise, n=2000):
    e = fresh(); e.write(A(0x212C), 1, 1); fw(e, 0x6624, rpm); fw(e, 0x62DC, thr); fw(e, 0x63F8, load); e.write(A(0x4024+28), 2, w); e.write(A(0x90BE), 1, cruise)
    return run(e, 0x85D88, n)
q = [p68(1500., 40., 1.5, 13106, 0), p68(750., 1., 0.3, 30933, 1), p68(1500., 40., 1.5, 13107, 0), p68(750., 1., 0.3, 30932, 1), p68(1500., 40., 1.3, 13106, 0)]
report('Q1', [x[1] for x in q] == [['P0068'], ['P0068'], [], [], []], f'P0068: pressure line under 1.00 V with open throttle and load 1.5; at or over 2.36 V at idle; the two one count inside; load only 1.3: {q}')
CODE = [(0x8DC2C, 0x8DD8C), (0x8DDCA, 0x8E3B0), (0x85D88, 0x85F22), (0x13330, 0x13820), (0xD8AA8, 0xD8AB0), (0xD8A4B, 0xD8A4E), (0xD8B28, 0xD8B2C), (0xC4DFC, 0xC4E1C), (0xC485A, 0xC4862), (0x9A7CE, 0x9A7DB)]
report('I1', all(b[x:y] == BINS['stock'][x:y] for b in BINS.values() for x, y in CODE), 'same code, limits and enable bytes in every bin compared')
print('ALL PASS' if all(OK) else 'SOME FAIL'); sys.exit(not all(OK))
