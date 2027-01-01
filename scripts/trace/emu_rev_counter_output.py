#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/rev_counter_output_trace.txt -- the smoothed engine speed signal [4494]
(Batch 18 row 90, corrections item 285).

    python3 scripts/trace/emu_rev_counter_output.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  filter strength [9080] by situation (1 = no smoothing)
  B1  the output period follows a half turn of the crank
  B2  an rpm dip 1000 -> 700 -> 1000: lowest value on the output, by situation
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


class Car:
    def __init__(s, kmh, released, target=1000., crank=0, passes=2000, clutch_passes=5000):
        e = s.e = T.machine(C); f = lambda a, v: e.write(A(a), 4, T.f2b(v))
        for a in range(0x9070, 0x9098, 4): e.write(A(a), 4, 0)
        for a in range(0x4494, 0x44A8, 4): e.write(A(a), 4, 0)
        e.write(A(0x4494), 2, 0xFFFF); f(0x44A0, 65535.); f(0x4498, 1.); f(0x65FC, kmh); f(0x895C, target); f(0x7FBC, 0.); f(0x6354, 40.)
        e.write(A(0x85D7), 1, released); e.write(A(0x67EC), 2, passes); e.write(A(0x9090), 2, clutch_passes); e.write(A(0x8E98), 1, 0)
        e.stub(0x2F8EA, r0=crank); e.stub(0x317C, r0=0); e.stub(0x3190, r0=0)

    def step(s, rpm):                                      # one 30 degree crank step
        e = s.e; e.write(A(0x6624), 4, T.f2b(rpm)); e.write(A(0x4158), 4, int(1.2e8 / rpm))
        for x in (0x602DC, 0xD3DC): e.steps = 0; e.call(x)
        s.gain = round(T.b2f(e.read(A(0x9080), 4)), 4); s.shown = 3e7 / (4. * max(e.read(A(0x4494), 2), 1)); return s.shown


def dip(car, low=700.):
    seq = [1000.] * 300 + [1000. - (1000. - low) * i / 60 for i in range(60)] + [low] * 60 + [low + (1000. - low) * i / 60 for i in range(60)]
    return round(min(car.step(r) for r in seq))


if __name__ == '__main__':
    spans = ((0x602DC, 0x60308), (0x6035A, 0x604B4), (0xD118, 0xD140), (0xD3DC, 0xD4B0), (0xD9A3C, 0xD9A64))
    report('I1', all(x[a:b] == C[a:b] for x in (T.STOCK, T.REV_E) for a, b in spans), f'{len(spans)} spans identical in the three bins')
    def g(rpm, **k): c = Car(**k); [c.step(rpm) for _ in range(5)]; return c.gain
    q = {'pedal down': g(3000., kmh=80., released=0), 'cranking': g(200., kmh=0., released=0, crank=1), 'coasting above target': g(2500., kmh=60., released=1),
         'rolling, pedal up, below target': g(900., kmh=10., released=1), 'standing, pedal up, below 1000': g(800., kmh=0., released=1), 'standing, pedal up, above 1000': g(1100., kmh=0., released=1)}
    report('A1', list(q.values()) == [1., 1., 1., .005, .125, 1.], f'share of each new value taken: {q}')
    q = {r: round(Car(80., 0).step(float(r))) for r in (800, 3000, 6500)}
    report('B1', all(abs(v - k) < k * 0.003 for k, v in q.items()), f'rpm in -> rpm on the output (30e6 / period in us): {q}')
    q = {'pedal down': dip(Car(10., 0)), 'standing, pedal up': dip(Car(0., 1)), 'rolling, pedal up': dip(Car(10., 1))}
    report('B2', q['pedal down'] < 705 and q['rolling, pedal up'] > 750, f'real dip to 700 rpm; lowest rpm on the output: {q}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
