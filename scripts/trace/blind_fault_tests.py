#!/usr/bin/env python3
"""Plan row 969, item 1708: the fault tests and the fault memory (0x080000 to 0x09FFFF) read blind, the points that differed.

    python3 scripts/trace/blind_fault_tests.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


class Ecu(E.Emu):
    """all RAM 0 at the start; `reports` lists what the tests report: (code record, 'fail' or 'pass')"""
    def __init__(s):
        super().__init__(IMG); s.init[:] = b'\x01' * len(s.init); s.reports = []
        for a in range(0x2000, 0xB800, 4): s.write(A(a), 4, 0)
        for f in (0x317C, 0x3190, 0xBE81C, 0xBE82C): s.stub(f, r0=0)
        s.stub(0x9ED90, fn=lambda m: s.reports.append((m.R[4] & 0xFFFF, 'fail'))); s.stub(0x9EDEC, fn=lambda m: s.reports.append((m.R[4] & 0xFFFF, 'pass')))
        s.stub(0x582D2, r0=1)                          # "this test is allowed"

    def set(s, **k):
        """b_A4DD=1 byte, w_ 16 bit, f_ float"""
        for n, v in k.items(): {'b': s.ram_u8, 'w': s.ram_u16, 'f': s.ram_f32}[n[0]](A(int(n[2:], 16)), v)
        return s

    def go(s, a, n=1, **k):
        for _ in range(n): s.steps = 0; s.call(a, **k)
        return s.R[0]
    def b(s, a): return s.read_u8(A(a))
    def w(s, a): return s.read(A(a), 2)
    def f(s, a): return s.read_f32(A(a))


# Q1 0x08340C: which of the two cells is the last fall time, which the smallest
e = Ecu().set(w_A48A=65535); r = []
for n in (20, 9, 30):
    e.set(b_A4BA=0xC0, b_A4BB=0x80, b_A4BC=0xC0, b_A4BD=0x80, w_A4B4=0); e.go(0x8340C, n); e.set(b_A4BA=0x40); e.go(0x8340C); r.append((e.w(0xA488), e.w(0xA48A)))
tell('Q1', r == [(20, 20), (9, 9), (30, 9)], f'three falls of 20, 9 and 30 passes, ([A488], [A48A]) after each: {r}')
# Q2 0x08B11E: P0411 over or under its limit
def q2(flow1, flow2):
    e = Ecu().set(b_A738=0, b_A735=1, b_A756=1, b_A75D=1, b_A73E=1, f_A6CC=flow1, f_A6D0=flow2, f_A6DC=400., f_A6E0=400.); e.go(0x8B11E); return e.reports
r = {x: q2(*x) for x in ((300., 300.), (500., 300.), (300., 500.))}
tell('Q2', list(r.values()) == [[(108, 'pass')], [(108, 'fail')], [(108, 'fail')]], f'flow with valve 1 and valve 2 shut, limit 400 each: {r}; ROM switch of record 108 = {IMG[0x9A770 + 108]}')
# Q3 0x083F8E with 0x083F48: what byte [A4D5] = 1 means
def q3(lam, load, n=200):
    e = Ecu().set(b_A4DD=1, f_6540=lam, f_77C8=1., f_63F8=load, f_6624=2000.)
    for i in range(1, n + 1):
        e.go(0x83F8E)
        if e.b(0xA4D5): return i
    return None
r = {'on target, load 0.5': q3(1., .5), 'on target, load 0.15': q3(1., .15), 'lambda 0.15 off, load 0.5': q3(1.15, .5)}
e = Ecu().set(b_A4D6=1, b_A500=1, b_A4D5=0); e.go(0x83F48); a = e.b(0xA4DD); e.set(b_A4D5=1); e.go(0x83F48); r['[A4DD] with [A4D5] 0, then 1'] = (a, e.b(0xA4DD))
tell('Q3', r['on target, load 0.5'] is None and r['on target, load 0.15'] == r['lambda 0.15 off, load 0.5'] == 78 and (a, e.b(0xA4DD)) == (1, 0), f'passes until [A4D5] = 1: {r}')
# Q4 0x09A2E4 (service 0x85): a refused request still stops the storing of codes
def q4(session, byte=2, length=1):
    e = Ecu().set(b_B018=session); said = []; e.stub(0x9D052, fn=lambda m: m.write(m.R[5], 1, byte)); e.stub(0x9CFEE); e.stub(0x9CABE)
    e.stub(0x98686, fn=lambda m: said.append(hex(m.R[5] & 0xFF))); e.go(0x9A2E4, regs={4: length}); return said, e.b(0xB01C)
r = {'session 3': q4(3), 'session 1': q4(1), 'session 1, wrong byte': q4(1, 1)}
tell('Q4', list(r.values()) == [([], 1), (['0x22'], 1), (['0x12'], 0)], f'(refusal, [B01C]): {r}')
# Q5 0x08477C: the mark is for a voltage that comes back up by over 1 V
def q5(volts):
    e = Ecu().set(b_A50C=1, w_A508=20, f_A504=5.)
    for v in volts: e.set(f_A51C=v); e.go(0x8477C)
    return e.b(0xA50E), round(e.f(0xA504), 2)
r = {v: q5(v) for v in ((.8, .1), (.1, .9), (.1, 1.2))}; tell('Q5', [x[0] for x in r.values()] == [0, 0, 1], f'rear volts one after the other -> (mark [A50E], lowest [A504]): {r}')
# Q6 0x084870: a fall that came but took too long fails as well
def q6(v, t, back=0, n=157):
    e = Ecu().set(b_A50C=1, b_A51A=1, w_A508=n, f_A51C=v, w_A50A=t, b_A50E=back); e.go(0x84870); return {(1, 0): 'fail', (0, 1): 'pass', (0, 0): 'nothing'}[(e.b(0xA511), e.b(0xA512))]
r = {'still 0.6 V': q6(.6, 10), 'fell in 125': q6(.1, 125), 'fell in 126': q6(.1, 126), 'fell in 126, came back': q6(.1, 126, 1), 'cut of 156 passes': q6(.6, 10, 0, 156)}
tell('Q6', list(r.values()) == ['fail', 'pass', 'fail', 'nothing', 'nothing'], f'{r}')
# Q7 0x08C578 / 0x08C84C: one event for every 5 passes in a row
def q7(f, cell, v, n, gap=0):
    e = Ecu().set(b_A822=1, f_A828=v)
    for i in range(n):
        e.set(f_A828=0. if gap and i % gap == gap - 1 else v); e.go(f)
    return e.b(cell)
r = {'P2097, 0.028, 20 passes': q7(0x8C578, 0xA820, .0281, 20), 'every 5th pass good': q7(0x8C578, 0xA820, .0281, 20, 5), 'P2096, -0.0241, 20 passes': q7(0x8C84C, 0xA821, -.0241, 20), '-0.0239': q7(0x8C84C, 0xA821, -.0239, 20)}
tell('Q7', list(r.values()) == [4, 0, 4, 0], f'event count: {r}')
# Q8 0x08804A: the three passes add up, no row needed
def q8(falls):
    e = Ecu().set(b_A5DE=1, f_A5D8=20., w_8C9C=100)
    for d in falls: e.set(f_6228=20. - d); e.go(0x8804A)
    return e.b(0xA5DF)
r = {x: q8(x) for x in ((2., 2., 0.), (2., 0., 2., 0., 2.), (1.9,) * 5)}; tell('Q8', list(r.values()) == [0, 1, 0], f'plate fall per pass -> spring fault byte [A5DF]: {r}')
# Q9 0x08F0E2: the 53 bad passes and the 6 need no row either: only 6 good ones in a row start them again
def q9(bad, good, rounds, sw=1):
    e = Ecu().set(b_AB76=1, b_212C=sw); first = {}
    for i in range(rounds * (bad + good)):
        x = i % (bad + good) < bad; e.set(f_AB64=20., f_AB68=40. if x else 20.); e.go(0x8F0E2)
        for n, a in (('motor off', 0xAB78), ('P2135', 0xAB79)):
            if e.b(a) and n not in first: first[n] = i + 1
    return first
r = {'always bad': q9(100, 0, 1), '5 bad, 5 good': q9(5, 5, 30), '5 bad, 6 good': q9(5, 6, 30), 'always bad, [212C] = 0': q9(100, 0, 1, 0)}
tell('Q9', r['5 bad, 5 good'] == {'motor off': 11, 'P2135': 103} and not r['5 bad, 6 good'] and not r['always bad, [212C] = 0'] and len(r['always bad']) == 2, f'readings 20 apart, call at which it comes: {r}')
# Q10 0x081626: in the service check a swing of 0.1 V is enough, whatever the level
def q10(hi, lo):
    e = Ecu().set(b_AE08=1, f_A3E4=hi, f_A3E8=lo); e.go(0x81608); return e.reports or (e.b(0xA401), e.b(0xA403))
r = {x: q10(*x) for x in ((.40, .31), (.40, .29), (.6, .55), (.14, .1))}; tell('Q10', list(r.values()) == [(0, 0), [(114, 'pass')], (1, 0), (0, 1)], f'(highest, lowest volts) -> (high half good, low half good), or the report: {r}')
# Q11 0x09CA18: the reply codes of the reject path never go out
def q11(kind, answer, length=5, mode=None):
    e = Ecu(); sent = []; end = []; e.stub(0x9CFEE, fn=lambda m: sent.append(1)); e.stub(0x9D084)
    e.stub(0x9CABE, fn=lambda m: end.append([m.read(m.R[4] + 4 * i, 4) for i in range(4)])); e.stub(0x9CD50); e.stub(0x9CAEA, r0=answer); e.stub(0x9D052)
    if mode: e.go(0x9CB88, regs={4: 0x22, 5: 0x12, 6: mode})
    else: [e.ram_u32(A(0x9000 + 4 * i), v) for i, v in enumerate((0x22, length, kind))]; e.go(0x9CA18, regs={4: A(0x9000)})
    return len(sent), end
r = {'kind 0, answer 1': q11(0, 1), 'kind 0, answer 2': q11(0, 2), 'kind 1, answer 1': q11(1, 1), 'no bytes': q11(0, 0, 0), '0x09CB88 mode 2 itself': q11(0, 0, mode=2)}
tell('Q11', [v[0] for v in r.values()] == [0, 0, 0, 0, 3] and all(v[1] for v in r.values()), f'(calls that put bytes in the reply, closing record): {r}')
# Q12 0x09F0BC: what counts as the one idle of 30 s
def q12(rpm, speed, pedal_off=1):
    e = Ecu().set(f_6624=rpm, f_65FC=speed, b_64F5=pedal_off); e.stub(0x22F92, r0=0)
    for i in range(1, 60):
        e.go(0x9F0BC)
        if e.b(0xAF52): return i
    return None
r = {'750 rpm, standing': q12(750., 0.), '1500 rpm, standing': q12(1500., 0.), '850 rpm, 20 km/h': q12(850., 20.), '1500 rpm, 20 km/h': q12(1500., 20.), '750 rpm, pedal down': q12(750., 0., 0)}
tell('Q12', list(r.values()) == [31, 31, 31, None, None], f'pass at which the idle mark [AF52] is set: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
