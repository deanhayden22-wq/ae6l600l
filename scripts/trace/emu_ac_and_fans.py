#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/ac_and_fans_trace.txt -- air-conditioning compressor permission [5BE3] and radiator fan level
[8E06] (Batch 12 row 41, corrections item 236).

    python3 scripts/trace/emu_ac_and_fans.py          (under a minute)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  A1  [5BE3] on at warm idle, and one condition broken at a time
  A2  full pedal: how long the compressor stays off
  A3  pedal between the table and 75 % while driving
  A4  engine speed and coolant limits, on and off
  F1  fan level by coolant, rising and falling, air conditioning off
  F2  fan level table: speed band, air conditioning, pressure switch
  F3  calm cruise raises the fan temperatures; what cancels it
  F4  coasting with hot coolant
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
AC = (0x12198, 0x12232, 0x1227A, 0x1229E, 0x12432, 0x126A4, 0x124F0, 0x12472, 0x12728, 0x126D8, 0x1278C, 0x127DA, 0x1200A)
FAN = (0x59080, 0x58E28, 0x58CA4, 0x58AC2)


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    F = dict(rpm=0x6624, v=0x65FC, ect=0x6350, iat=0x6364, load=0x63F8, ped=0x64D8, atm=0x6898, drpm=0x6634, map=0x6210, amb=0x2270, x5EC4=0x5EC4)

    def __init__(s, **kw):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for lo, hi in ((0x5BD8, 0x5C18), (0x8DF0, 0x8E38), (0x65A8, 0x65D4)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        for x in (0x297A0, 0x297B0, 0x281DC, 0x5EA66, 0x5EA72, 0x58524): s.e.stub(x, r0=0)
        for a in (0x8E98, 0x5DB5, 0x7A28, 0x366E, 0x5E92, 0x5DB5): s.b(a, 0)
        s.w(0x67EC, 9000); s.w(0x20AC, 0); s.b(0x65C5, 1); s.b(0x65C4, 1); s.b(0x65BD, 1); s.b(0x85D7, 0)
        s.set(dict(rpm=1000., v=0., ect=85., iat=25., load=.3, ped=0., atm=750., drpm=0., map=-300., amb=20., x5EC4=50.))
        s.set(kw)

    def set(s, d):
        for k, v in d.items():
            if k in s.F: s.e.write(A(s.F[k]), 4, T.f2b(v))
            else: (s.w if k[0] == 'w' else s.b)(int(k[1:], 16), v)
        return s

    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def g(s, a): return s.e.read(A(a), 1)

    def run(s, fns, n=1):
        for _ in range(n):
            for x in fns:
                s.e.steps = 0; s.e.call(x)
        return s


R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x11E6C, 0x128BE), (0x58AA8, 0x5933E), (0xC0208, 0xC0294), (0xD9310, 0xD93B0), (0x640F8, 0x64218), (0xAA760, 0xAA788))
report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')


def ac(n=100, **kw): return M(**kw).run(AC, n).g(0x5BE3)


t = {'idle': ac(), 'switch off': ac(b65C4=0), '[65BD] 0': ac(b65BD=0), '[65C2]': ac(b65C2=1), '1.6 s after start': ac(w67EC=200), 'coolant 113': ac(ect=113.), '5900 rpm': ac(rpm=5900.), 'cruise': ac(v=80., rpm=2500., ped=15.), '80 % pedal': ac(v=80., rpm=2500., ped=80.)}
report('A1', [k for k, v in t.items() if v] == ['idle', 'cruise'], f'{t}')


def off_time(p0, p1, hold=1000, v=80., after=None):
    m = M(v=v, rpm=2500., ped=p0).run(AC, 100); assert m.g(0x5BE3) == 1
    m.set(dict(ped=p1)); n = 0; k = 0; seen = False
    while k < 1000:
        if after and k == after: m.set(dict(ped=p0))
        m.run(AC); k += 1
        if m.g(0x5BE3) == 0: n += 1; seen = True
        elif seen: break
    return round(n * .064, 1)


a2 = {'pedal held at 90': off_time(15., 90.), 'lifted after 3 s': off_time(15., 90., after=47)}
report('A2', 17 < a2['pedal held at 90'] < 19 and a2['lifted after 3 s'] < 5, f'seconds off {a2}')
a3 = {(v, p): off_time(5., p, v=v) for v, p in ((20., 25.), (20., 40.), (80., 40.), (80., 70.), (80., 76.))}
report('A3', a3[(20., 40.)] > 0 and a3[(80., 70.)] == 0 and a3[(80., 76.)] > 0, f'(km/h, pedal) -> seconds off {a3}')


def hyst(name, vals, **kw):
    m = M(**kw).run(AC, 100); out = {}
    for v in vals: m.set({name: v}).run(AC, 40); out[f'{v:.1f}' + ('' if f'{v:.1f}' not in out else ' again')] = m.g(0x5BE3)
    return out


a4 = [hyst('rpm', (5700., 5800., 5600., 5400.), v=80.), hyst('ect', (111.5, 112., 111.5, 110.))]
report('A4', all(list(x.values()) == [1, 0, 0, 1] for x in a4), f'rpm {a4[0]}  coolant {a4[1]}')


def fan(n=8, **kw): return M(**kw).run(FAN, n).g(0x8E06)


def sweep(**kw):
    m = M(**kw).run(FAN, 8); last = m.g(0x8E06); ev = []
    for x in [85 + i * .5 for i in range(41)] + [105 - i * .5 for i in range(41)]:
        m.set(dict(ect=float(x))).run(FAN, 3); y = m.g(0x8E06)
        if y != last: ev.append((x, y)); last = y
    return ev


f1 = {'standing': sweep(b65C4=0), '80 km/h, load 0.3': sweep(b65C4=0, v=80., rpm=2500.), '120 km/h': sweep(b65C4=0, v=120., rpm=2900.)}
report('F1', f1['standing'] == [(95, 1), (97, 2), (93.5, 1), (90.5, 0)] and f1['80 km/h, load 0.3'][0] == (100, 1), f'(coolant, new level) {f1}')
tab = {(v, a, p): [fan(v=v, b65C4=a, b65C3=p, ect=e, rpm=2500., ped=20.) for e in (85., 96., 103.)] for v in (0., 40., 80., 120.) for a, p in ((0, 0), (1, 0), (1, 1))}
report('F2', tab[(0., 1, 0)][0] == 1 and tab[(0., 1, 1)][0] == 2, f'(km/h, A/C, pressure) -> level at 85, 96, 103 C {tab}')
base = dict(b65C4=0, v=80., rpm=2500., ect=96.)
f3 = {n: fan(n=400, **dict(base, **kw)) for n, kw in (('calm cruise', {}), ('30 km/h', dict(v=30.)), ('110 km/h', dict(v=110.)), ('A/C running', dict(b5BE3=1)), ('3100 rpm', dict(rpm=3100.)), ('load 1.3', dict(load=1.3)), ('load 1.1', dict(load=1.1)), ('air 41 C', dict(iat=41.)), ('[2270] 36', dict(amb=36.)))}
report('F3', f3['calm cruise'] == 0 and all(v for k, v in f3.items() if k != 'calm cruise'), f'level at 96 C {f3}')
f4 = {n: fan(n=200, **kw) for n, kw in (('coasting 91 C', dict(b65C4=0, v=80., rpm=2500., ect=91., b85D7=1)), ('coasting 88 C', dict(b65C4=0, v=80., rpm=2500., ect=88., b85D7=1)), ('coasting 1000 rpm', dict(b65C4=0, v=80., rpm=1000., ect=91., b85D7=1)))}
report('F4', list(f4.values()) == [2, 0, 0], f'{f4}')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
