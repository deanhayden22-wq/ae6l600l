#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/secondary_air_pump_trace.txt -- byte [8E46], the secondary-air pump output, and the two valve outputs
[8E7F] / [8E80] over a cold start (Batch 12 row 43, corrections item 238).

    python3 scripts/trace/emu_secondary_air_pump.py          (under a minute)

  I1  code and constants are the same in 20.19c, stock and 20.19e
  P1  a whole start at 20 C: when the pump and the two valves are on
  P2  coolant at the start: range and run time
  P3  what keeps it off
  P4  what ends it early
  P5  the first start with no learned pump pressure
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


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class M:
    F = dict(ect=0x6350, start=0x4144, iat=0x6364, cold=0x682C, vb=0x4130, v=0x65FC, maf=0x63CC, maf2=0x63C4, exp=0x68E4, tint=0x7FBC, press=0x68D0)

    def __init__(s, sensor=1, kept=90., **kw):
        s.e = T.machine(C); s.e.init[:] = b'\x01' * len(s.e.init)
        for lo, hi in ((0x8E2C, 0x8EA0), (0x65A8, 0x65D4), (0x68B0, 0x6910), (0x364C, 0x3674)):
            for a in range(lo, hi, 4): s.e.write(A(a), 4, 0)
        for x in (0x297A0, 0x297B0, 0x297C0, 0x297D0, 0x298C8, 0x299F0, 0x281DC, 0x582AC, 0x2F8F4, 0x22F92, 0xDCE4, 0x5EADE, 0x5EAEA, 0x317C, 0x3190, 0xBE81C, 0xBE82C): s.e.stub(x, r0=0)
        s.port = {}

        def out(e, *a):
            s.port[(e.R[4] & 0xFFFF, e.R[5] & 0xFF)] = e.R[6] & 1
        s.e.stub(0xE6E4, fn=out)
        for a in (0x8E98, 0x726C, 0x4166, 0xA733, 0xA734, 0xA75F, 0x9720, 0x7C68, 0x225C): s.b(a, 0)
        s.b(0x225C, sensor); s.b(0x65BD, 1); s.b(0x4166, 1); s.b(0x85D7, 1); s.w(0x67EC, 0)
        s.set(dict(ect=20., start=20., iat=20., cold=20., vb=13.8, v=0., maf=8., maf2=8., exp=50., tint=0., press=50.)); s.set(kw)
        s.call(0x594A0); s.e.call(0xBDBCC, regs={4: A(0x3654)}, fregs={4: kept}); s.call(0x594F8)

    def call(s, x): s.e.steps = 0; s.e.call(x)
    def b(s, a, v): s.e.write(A(a), 1, v)
    def w(s, a, v): s.e.write(A(a), 2, v)
    def g(s, a): return s.e.read(A(a), 1)

    def set(s, d):
        for k, v in d.items():
            if k in s.F: s.e.write(A(s.F[k]), 4, T.f2b(v))
            else: (s.w if k[0] == 'w' else s.b)(int(k[1:], 16), v)
        return s

    def go(s, secs, ev=None):
        """events (s, pump, valve1, valve2)"""
        ev = [] if ev is None else ev
        for i in range(int(secs / .032)):
            s.b(0x65C2, 1 if s.t < 15 else 0); s.b(0x726C, 1 if s.t < 31 else 0); s.w(0x67EC, max(0, s.t - 31) * 4); s.e.stub(0x2F8EA, r0=1 if s.t < 31 else 0); s.e.stub(0x2F8F4, r0=0)
            s.call(0x5951C); s.call(0x59F94)
            y = (s.g(0x8E46), s.g(0x8E7F), s.g(0x8E80))
            if y != s.last: ev.append((round((s.t - 31) * .032, 1),) + y); s.last = y
            s.t += 1
        return ev
    t = 0; last = (0, 0, 0)


def job(k):
    k = dict(k); n = k.pop('secs', 26); at = k.pop('at', None)
    m = M(**k)
    if at:
        ev = m.go(at[0] + 1); m.set(at[1]); ev = m.go(n - at[0], ev)
    else:
        ev = m.go(n)
    off = lambda j: next((round(e[0], 1) for e in ev if e[j] == 0 and any(x[j] for x in ev[:ev.index(e)])), None)
    return ev, (off(2), off(1))          # (valves close, pump stops), seconds after cranking; None = never ran / still on


if __name__ == '__main__':
    from multiprocessing import Pool
    R = [T.REAL, T.STOCK, T.REV_E]
    spans = ((0x59400, 0x5A8B8), (0xD93B0, 0xD9440), (0xAF4F0, 0xAF564))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    tests = {'normal': {}, 'sensor not learned': dict(sensor=0)}
    tests.update({('C', c): dict(ect=float(c), start=float(c), iat=float(c), cold=float(max(c, 5))) for c in (-20, 0, 45, 50, 61)})
    tests.update({'warm restart': dict(kept=85., ect=70., start=70.), 'soak under 25 C': dict(kept=40.), 'battery 8.5': dict(vb=8.5), 'coldest 2 C': dict(cold=2.),
                  'drive off at 5 s': dict(at=(5, dict(v=10.))), '250 g/s from 5 s': dict(at=(5, dict(maf=250.))), '[7FBC] under 0 at 5 s': dict(at=(5, dict(tint=-1.)))})
    with Pool(8) as P:
        r = dict(zip(tests, P.map(job, tests.values(), chunksize=1)))
    report('P1', r['normal'][0] == [(-0.5, 1, 1, 1), (20.0, 1, 0, 0), (22.6, 0, 0, 0)], f'(s after cranking, pump, valve, valve) {r["normal"][0]}')
    report('P2', r[('C', 61)][1][0] is None and r[('C', -20)][1][0] is None and all(r[('C', c)][1][0] for c in (0, 45, 50)), f'coolant at start -> (valves close, pump stops) { {k[1]: v[1] for k, v in r.items() if k[0] == "C"} }')
    none = ('warm restart', 'soak under 25 C', 'battery 8.5', 'coldest 2 C')
    report('P3', all(not r[k][0] for k in none), f'never starts: {none}')
    report('P4', all(r[k][1][0] and r[k][1][0] < 19 for k in ('drive off at 5 s', '250 g/s from 5 s', '[7FBC] under 0 at 5 s')), f'ends early { {k: r[k][1] for k in ("drive off at 5 s", "250 g/s from 5 s", "[7FBC] under 0 at 5 s")} }')
    report('P5', r['sensor not learned'][0][0][1:] == (1, 0, 0) and not any(e[2] for e in r['sensor not learned'][0]), f'pump pressure not learned: pump alone {r["sensor not learned"][0]}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
