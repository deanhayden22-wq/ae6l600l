#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/spark_output_trace.txt -- from the logged timing to the coil (Batch 11 row 38, corrections
item 233).

    python3 scripts/trace/emu_spark_output.py          (about 20 s)

The ROM code runs unchanged, tooth by tooth.  The timer registers are not in the emulator, so in the memory copy only the pointer table
0x0119E8 is moved to spare RAM (0xFFFFF6xx -> 0xFFFFA6xx), and hw() below plays the timer: one-shot output i goes on at A614, off at A604.

  I1  code and constants are the same in 20.19c, stock and 20.19e
  A1  fired angle against the asked timing, steady speed
  A2  the dwell delivered against the "Ignition Dwell" table
  A3  fired angle with the engine gaining 3000 rpm per second
  A4  firing order of the four timing cells
  B1  cranking mode: the maps do not matter
  C1  cut mask bits
  D1  byte [65F8]: two coils fire together
"""
import itertools
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def reloc(img):
    x = bytearray(img)
    for a in range(0x119E8, 0x11A48, 24):
        for k in range(5):
            assert x[a + 4 * k:a + 4 * k + 3] == b'\xff\xff\xf6'
            x[a + 4 * k + 2] = 0xA6
    return bytes(x)


IMG = reloc(T.REAL)


def sim(tim, rpm, volts=14.0, mode=2, mask=0, wasted=0, turns=2, ramp=0.0):
    """-> (dwell asked in ms, [(tooth, coil, crank angle at spark, dwell in ms)])"""
    e = T.machine(IMG); e.init[:] = b'\x01' * len(e.init)
    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C):
        e.stub(x, r0=0)
    f = lambda a, v: e.write(A(a), 4, T.f2b(v))
    b = lambda a, v: e.write(A(a), 1, v)
    w = lambda a, v: e.write(A(a), 2, v)
    rd = lambda a: e.read(A(a), 2)

    def call(fn, r4=0):
        e.steps = 0
        e.call(fn, regs={4: r4})

    for i in range(4):
        f(0x7E90 + 4 * i, tim[i])
        for a in (0x41F0 + 8 * i, 0x41F4 + 8 * i, 0x4210 + 4 * i):
            e.write(A(a), 4, 0)
        for a in (0xA650, 0xA614, 0xA604):
            w(a + 2 * i, 0)
    w(0xA666, 0)
    b(0x7E88, mode); b(0x7E75, 0); w(0x82B8, mask); b(0x65F8, wasted)
    for a in range(0x82C0, 0x8320):
        b(a, 0)
    call(0x47018)
    f(0x4130, volts); f(0x4150, rpm); call(0x8948); dw = rd(0x4220)
    n, base = 24 * turns, 6
    t, r, times = 1000000.0, rpm, []
    for k in range(n + base + 1):                       # tooth times in 0.25 us
        times.append(t); p = 5 / r * 4e6; t += p; r += ramp * p / 4e6
    on, out = [None] * 4, []

    def hw(k, c, t0, t1):
        for i in range(4):
            rel = lambda a: ((rd(a + 2 * i) - t0) & 0xFFFF) + t0
            if rd(0xA666) & (0x100 << i):               # direct start
                on[i] = t0; w(0xA666, rd(0xA666) & ~(0x100 << i))
            end = None
            if on[i] is not None and not rd(0xA650 + 2 * i):
                end = t0                                # stopped by software
            elif rd(0xA650 + 2 * i):
                if on[i] is None and rel(0xA614) <= t1:
                    on[i] = rel(0xA614)
                if on[i] is not None and rel(0xA604) <= t1:
                    end = rel(0xA604)
            if end is not None:
                ang = 30 * c - 10 + 30 * (end * 16 - times[k]) / (times[k + 1] - times[k])
                out.append((k - base, i, ang % 720, (end - on[i]) * .004)); on[i] = None; w(0xA650 + 2 * i, 0)

    for k in range(base, n + base):
        c = (k - base) % 24; now = int(times[k]); q = now >> 4
        e.write(A(0x416C), 4, now); f(0x4168, (30 * c - 10) % 720); e.write(A(0x4158), 4, int(times[k] - times[k - 6]))
        w(0xA602, q & 0xFFFF); call(0x8528); hw(k, c, q, q + 15)
        w(0xA602, (q + 15) & 0xFFFF); b(0x4167, c); call(0x46C68, c); call(0x471E8, c); hw(k, c, q + 15, int(times[k + 1]) >> 4)
    return dw * .004, [x for x in out if x[0] >= 24]


TDC = (0.0, 360.0, 180.0, 540.0)
btdc = lambda x: (TDC[x[1]] - x[2] + 360) % 720 - 360

R = [T.REAL, T.STOCK, T.REV_E]
spans = ((0x8260, 0x8388), (0x83A4, 0x8990), (0x46B54, 0x47930), (0x63EB0, 0x63F0C), (0x119E8, 0x11A48), (0xAF4B0, 0xAF4C0), (0xD918C, 0xD9280), (0xD8A6C, 0xD8A6E))
report('I1', all(x[a:b] == T.REAL[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')

err, dev, cnt = [], [], 0
for rpm, tm in itertools.product((800., 2000., 3500., 5000., 6500., 7000.), (-10., 0., 7.3, 20., 33., 45.)):
    d, o = sim((tm,) * 4, rpm); cnt += len(o)
    err += [btdc(x) - tm for x in o]; dev += [x[3] - d for x in o]
    if {x[1] for x in o} != {0, 1, 2, 3}:
        FAILS.append('A1 missing coil')
report('A1', -0.01 < min(err) and max(err) < 0.35, f'{cnt} sparks, 800-7000 rpm, -10..45 deg: fired minus asked {min(err):+.3f} .. {max(err):+.3f} deg')
report('A2', max(map(abs, dev)) < 0.013, f'dwell delivered minus table {min(dev):+.4f} .. {max(dev):+.4f} ms')
d, o = sim((20.,) * 4, 3000., ramp=3000.)
z = [btdc(x) - 20 for x in o]
report('A3', min(z) > -0.2 and max(z) < 0.1, f'gaining 3000 rpm per second: {min(z):+.3f} .. {max(z):+.3f} deg')
d, o = sim((20., 21., 22., 23.), 3000.)
report('A4', [x[1] for x in o] == [2, 1, 3, 0] and all(abs(btdc(x) - 20 - x[1]) < 0.15 for x in o), f'coil, angle: {[(x[1], round(btdc(x), 2)) for x in o]}')

res = {}
for tm in (0., 20., 40.):
    d, o = sim((tm,) * 4, 250., volts=10.0, mode=1); res[tm] = sorted({(round(btdc(x), 1), round(x[3], 1)) for x in o}), len(o)
report('B1', len(set(map(str, res.values()))) == 1 and all(v[1] == 4 and abs(v[0][0][0] - 10) < 0.3 for v in res.values()), f'asked -> (fired, dwell ms), sparks at 250 rpm: {res}')

m = {hex(k): sorted({x[1] for x in sim((20.,) * 4, 3000., mask=k)[1]}) for k in (0, 0x41, 0x82, 0x104, 0x208, 0xFFFF)}
report('C1', list(m.values()) == [[0, 1, 2, 3], [1, 2, 3], [0, 2, 3], [0, 1, 3], [0, 1, 2], []], f'mask -> coils that fire {m}')
d, o = sim((20.,) * 4, 3000., wasted=1)
pair = {}
for x in o:
    pair.setdefault(round(x[2]), []).append(x[1])
report('D1', sorted(pair.values()) == [[0, 1], [0, 1], [2, 3], [2, 3]], f'[65F8] = 1: angle -> coils {pair}')

print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
