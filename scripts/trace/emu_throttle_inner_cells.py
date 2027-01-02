#!/usr/bin/env python3
"""Item 819 (plan row 619): cells written by 0x04F000..0x057FFF: torque request limits, idle air, idle target, learning, drift, anti-stall, throttle at key-off, throttle motor.
   python3 scripts/trace/emu_throttle_inner_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(819); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); trial = only(M.trial)
ri = random.randint; u = random.uniform; ch = random.choice; F = M.F; W = M.W
f32 = lambda v: T.b2f(T.f2b(v))
puts = lambda e, *v: [K.put(e, a, k, x) for a, k, x in v]
g = lambda e, k, *a: [K.get(e, x, k) for x in a]
up = lambda v, hi, lo, old: 1 if v >= hi else 0 if v < lo else old            # on at hi, off under lo
low = lambda v, lo, hi, old: 1 if v < lo else 0 if v >= hi else old           # on under lo, off at hi
sat = lambda n, top=65535: min(n + 1, top)
run = lambda on, n: ('h', sat(n) if on else 0)                                # a pass counter
inv = lambda v: v ^ 0xFFFFFFFF
pair = lambda v: (v & 65535) << 16 | (~v & 65535)                             # value + its inverse in one long
near = lambda a, b, t=1e-3: abs(a - b) <= t + 1e-5 * abs(b)
_E = []
def rom(fn, regs=None, *fr):
    """the ROM's own helper: float result"""
    if not _E: _E.append(K.machine())
    _E[0].steps = 0; _E[0].call(fn, regs=regs or {}, fregs={4 + i: v for i, v in enumerate(fr)}); return _E[0]
tab = lambda rec, x: rom(0xBE830, {4: rec}, x).fr(0)
tab2 = lambda rec, x, y: rom(0xBE8E4, {4: rec}, x, y).fr(0)
word = lambda rec, x: rom(0xBE8AC, {4: rec}, x).R[0] & 65535
count = lambda rec, n: rom(0xBE8C4, {4: rec, 5: n}).R[0] & 65535
lag = lambda x, old, k, tol=F(0x0547E4): rom(0xBEA40, None, x, old, k, tol).fr(0)
U32 = ('w', (0, 0xFFFFFFFF))
WARM = (-30., 110.)
MAN = {0x65C5: ('b', [1])}                                                     # manual car, as this one
SAMPLE = {0x8912: ('h', [8]), 0x8910: ('b', [1])}                              # an idle sample pass with idle control on


if __name__ == '__main__':
    random.seed(819)
    # --- A: torque request
    C1 = {0x8464: 0x8438, 0x8468: 0x842C, 0x846C: 0x8440, 0x8470: 0x8448, 0x8474: 0x8444}
    K.fuzz('A1', 0x4F26C, {a: U32 for a in C1.values()}, lambda x: {**{c: ('w', inv(x[a])) for c, a in C1.items()}, 0x844E: 1, 0x854C: 1}, 60, text='key-on: check words [8464] [846C] [8470] [8474] = the plate targets [8438] [8440] [8448] [8444] with every bit turned; [844E], [854C] := 1')
    C2 = {0x867C: 0x8554, 0x8680: 0x85B8, 0x8684: 0x85BC, 0x8688: 0x85EC, 0x868C: 0x85F4, 0x8690: 0x85FC, 0x8694: 0x85DC, 0x8698: 0x8574, 0x869C: 0x8564, 0x86A0: 0x856C, 0x86A4: 0x85E4, 0x86A8: 0x855C, 0x86AC: 0x8558, 0x86B0: 0x8550, 0x86B4: 0x8584, 0x86B8: 0x85C0, 0x86BC: 0x85C4, 0x86C0: 0x8570}
    def init():
        e = K.machine(); [K.put(e, a, 'f', u(0, 300)) for a in C2.values()]; b = ri(0, 1); puts(e, (0x64D8, 'f', 30. * b), (0x6624, 'f', 2000.)); e.call(0x4F574)
        return all(K.get(e, c, 'w') == inv(K.get(e, a, 'w')) for c, a in C2.items()) and g(e, 'b', 0x8730, 0x8733) == [1, 1], b
    trial('A2', 'key-on: check words [867C]..[86C0] = the eighteen request values with every bit turned; [8730], [8733] := 1', 60, init)
    def gears(x):
        i = x[0x6810] - 1 if 1 <= x[0x6810] <= 4 else 4; c = lambda a: F(a + 4 * i); q = x[0x5DB5] == 2; two = x[0x85D8] == 1; hot = x[0x65C5] != 1 and x[0x5E74] >= 63
        a, b, s = c(0xD63C4), c(0xD63D8), c(0xD63EC); r, v, p = x[0x6624], x[0x65FC], x[0x8584]; m = F(0xD6400) if q else 1, F(0xD6404) if q else 1, F(0xD6408) if q else 1
        return {0x86E8: ('f', a), 0x86EC: ('f', b), 0x86F0: ('f', s), 0x8588: ('f', tab(0xAE79C, v) * a * m[0]), 0x858C: ('f', tab(0xAE7B0, v) * a * m[0]),
                0x8590: ('f', tab(0xAEF54 if hot else 0xAEF60, r) * b * (c(0xD640C) if two else 1) * tab(0xAEF6C, p) * m[1]), 0x8594: ('f', tab(0xAEF78 if hot else 0xAEF84, r) * s * (c(0xD6420) if two else 1) * tab(0xAEF90, p) * m[2])}
    K.fuzz('A3', 0x4F6E8, {0x6810: ('b', (0, 7)), 0x85D8: ('b', B), 0x5DB5: ('b', [0, 1, 2]), 0x65FC: ('f', (0., 200.)), 0x6624: ('f', (700., 7000.)), 0x8584: ('f', (0., 100.)), 0x65C5: ('b', B), 0x5E74: ('h', [0, 62, 63, 80])}, gears, 500, text='rise limits of the request = table x gear number [86E8] [86EC] [86F0] x second-press number: thresholds [8588] [858C] by speed, steps [8590] [8594] by rpm and pedal')
    def second(x):
        q, r, t = x[0x8570], x[0x85E4], x[0x8588]; n = 13 if abs(r) <= F(0x4FA94) or x[0x7C9A] >= 5 else max(x[0x85D6] - 1, 0); hi = q > t
        return {0x85D6: n, 0x85D8: 1 if hi and x[0x873C] == 1 and n == 0 else None if abs(q - r) > F(0xD6434) else 0, 0x873C: int(not hi)}
    K.fuzz('A4', 0x4F9D8, {0x8570: ('f', [0., 50., 100., 200.]), 0x85E4: ('f', [0., .005, 50., 100.]), 0x8588: ('f', [60., 150.]), 0x7C9A: ('b', (0, 7)), 0x85D6: ('b', [0, 1, 2, 13]), 0x85D8: ('b', B), 0x873C: ('b', B)}, second, 600, text='[85D8] := 1 when the wanted torque passes [8588] and torque was asked for over 13 passes already; back to 0 once the request has caught up; [873C] = was under [8588] one pass ago')
    K.fuzz('A5', 0x4FAA8, {0x8554: ('f', (0., 1.5)), 0x679C: ('f', (700., 7000.)), 0x857C: ('f', (-5., 5.)), 0x8578: ('f', [9.])}, lambda x: {0x8578: ('f', tab2(0xAF37C, x[0x8554], x[0x679C]) * x[0x857C])}, 60, text='[8578] = plate angle part by low cam, table 0x0AF37C, 0 in every cell')
    K.fuzz('A6', 0xBC728, {0x65FC: ('f', (0., 6.)), 0x8730: ('b', B), 0x65C0: ('b', B), 0x65D0: ('b', B), 0x8570: ('f', [100.])}, lambda x: {0x8730: low(x[0x65FC], 3, 4, x[0x8730])}, 200, {0x717B2: 0}, regs={4: 0}, text='[8730] = under 3 km/h (off from 4): the rise limit of the request is skipped')
    K.fuzz('A7', 0x4F2CC, {0x8434: ('f', [-1., 0., .01, 20.]), 0x844E: ('b', B)}, lambda x: {0x844E: int(x[0x8434] <= 0)}, 30, text='[844E] = the plate target holds no part from the pedal')
    K.fuzz('A8', 0xBC328, {0x6624: ('f', (0., 1500.)), 0x854C: ('b', B)}, lambda x: {0x854C: 1 if x[0x6624] < K.cal('f', 0xF8AA8) else 0 if x[0x6624] >= K.cal('f', 0xF8AAC) else None}, 200, {0x717B2: 0}, regs={4: 0}, text='[854C] = rpm still low enough for the plate adder at the start, which is 0 in every cell')
    def ramp():
        e = K.machine({0xBDCB6: 0}); lo, hi, s1, s2, was = u(2, 15), u(10, 20), u(5, 50), u(5, 90), u(0, 200); want = was + u(-20, 150); free = ri(0, 4); puts(e, (0x8588, 'f', lo), (0x858C, 'f', hi), (0x8590, 'f', s1), (0x8594, 'f', s2), (0x85E4, 'f', was), (0x8570, 'f', want), (0x65FC, 'f', 2. if free == 1 else 50.), (0x65C0, 'b', int(free == 2)), (0x65D0, 'b', int(free == 3))); e.call(0xBC728, regs={4: 0}); skip = free in (1, 2, 3) or want < lo
        top = want if skip else max(was + s1, lo) if was + s1 < hi else max(was + s2, hi); v = K.get(e, 0x8564, 'f')
        return near(v, min(want, top), .01), (skip, was + s1 < hi)
    trial('A9', 'use of the limits in 0x0BC728: a request under [8588] is free; the rise is [8590] a pass up to [858C] and [8594] a pass over it; skipped under 3 km/h, in neutral or with the clutch pressed', 500, ramp)
    # --- B: idle air sum
    K.fuzz('B1', 0x4FDB8, {0x8798: U32, 0x6350: ('f', WARM)}, lambda x: {0x87D0: ('f', 300), 0x87D4: ('w', inv(x[0x8798]))}, 40, text='key-on: [87D0] := 300; [87D4] = check word of the idle plate angle [8798]')
    ALL = (0x87E8, 0x8998, 0x8A14, 0x8A40, 0x8A50, 0x8AE4, 0x8AFC, 0x8B5C, 0x8B60, 0x345C, 0x8BF4, 0x8B14)
    def dem(x):
        v = min(max(sum(x[t] for t in ALL) - x[0x8C20], x[0x87C4], x[0x88EC]), x[0x87C8]); return {0x87A0: ('f', v), 0x87A4: ('f', v - x[0x87A0])}
    K.fuzz('B2', 0x4FE00, {0x64D8: ('f', (0., 90.)), 0x88EC: ('f', (0., 9.)), 0x87CC: ('f', (0., 30.)), **{t: ('f', (-1., 5.)) for t in ALL}, 0x8C20: ('f', [0., 1.]), 0x87C4: ('f', [0.]), 0x87C8: ('f', [18., 35.]), 0x87A0: ('f', (0., 30.))}, dem, 200, text='[87A4] = change of the wanted idle air [87A0] since the last pass; [87A0] is summed from the twelve terms and does not read [87CC] (0x0D617D = 1)')
    TERMS = (0x87E8, 0x88EC, 0x8A14, 0x8A40, 0x8A50, 0x8AFC, 0x8B5C, 0x8B60, 0x345C, 0x8BF4, 0x8B14)
    def summ(x):
        s = sum(x[t] for t in TERMS); a = up(x[0x7D68], 110, 100, x[0x87E0]); r = up(x[0x6624], 11000, 10000, x[0x87E2]); on = x[0x65FC] >= 255 and x[0x6350] >= 119 and x[0x64F6] == 0 and a and x[0x6364] >= 119 and r
        return {0x87E0: a, 0x87E1: 0, 0x87E2: r, 0x87D8: int(bool(on)), 0x87CC: ('f', min(s, x[0x87D0]) if on else s), 0x87D0: ('f', x[0x87D0])}
    K.fuzz('B3', 0x4FEF2, {**{t: ('f', (-1., 6.)) for t in TERMS}, 0x7D68: ('f', [90., 105., 115.]), 0x6624: ('f', [3000., 10500., 11500.]), 0x65FC: ('f', [100., 260.]), 0x6350: ('f', [80., 125.]), 0x6364: ('f', [30., 125.]), 0x64F6: ('b', [0, 0, 1]), 0x64D8: ('f', (0., 90.)), 0x87D0: ('f', [5., 300.]), 0x87D8: ('b', B), 0x87E0: ('b', B), 0x87E1: ('b', B), 0x87E2: ('b', B)}, summ, 900, text='[87CC] = sum of eleven idle air terms, held under [87D0] while [87D8] = 1, which needs 255 km/h, 119 C and 11,000 rpm at once: never')
    def base():
        e = K.machine(); nt, st, ol, os_, fl, cr, v, ms = ri(0, 1), ch([1, 2, 4, 7, 8]), ri(0, 1), ch([1, 7]), ri(0, 1), ri(0, 1), u(0, 20), u(50, 900); puts(e, (0x65C5, 'b', 1), (0x65C0, 'b', nt), (0x8970, 'b', st), (0x88E8, 'b', ol), (0x88E9, 'b', os_), (0x87E4, 'b', fl), (0x726C, 'b', cr), (0x87E8, 'f', v), (0x8928, 'f', ms), (0x6350, 'f', u(-20, 100)), (0x65FC, 'f', u(0, 60)), (0x90BE, 'b', ri(0, 1)), (0x87F0, 'f', 7.))
        v = f32(v); e.call(0x500E4); t = K.get(e, 0x87EC, 'f'); f = 0 if nt != ol or st != 7 else 1 if os_ != 7 else fl; r = abs(t - v) * 8 / f32(ms) if f else 7.; s = r if f else .01 if v > t else 100.
        return K.get(e, 0x87E4, 'b') == f and near(K.get(e, 0x87F0, 'f'), r) and near(K.get(e, 0x87F4, 'f'), s) and near(K.get(e, 0x87E8, 'f'), t if cr else max(v - s, t) if v > t else min(v + s, t)), (f, v > t)
    trial('B4', 'base idle air walks by [87F4] a pass: up at once, down 0.01; when the idle state changes to 7, [87F0] = even steps over the time [8928]', 400, base)
    K.fuzz('B5', 0x50720, {0x6254: ('b', B), 0x85D7: ('b', B), 0x8906: ('h', [0, 7, 65535]), 0x8908: ('h', [0, 7, 65535]), 0x8912: ('h', [3, 8]), 0x3470: ('b', B), 0x8900: ('f', [9.]), 0x6350: ('f', [80.]), 0x6624: ('f', [1500.])}, lambda x: {0x8906: run(x[0x6254], x[0x8906]), 0x8908: run(x[0x85D7], x[0x8908]), 0x8900: ('f', None if x[0x8912] != 8 else .5 if x[0x3470] else 1)}, 200, text='[8906] = passes with the plate shut, [8908] = passes with the pedal released; [8900] = share of the learned air in the minimum, 0.5 once learned, else 1')
    K.fuzz('B6', 0x508AA, {**MAN, 0x726C: ('b', B), 0x6350: ('f', (40., 80.)), 0x890A: ('b', B), 0x88F0: ('f', [5.]), 0x88F4: ('f', (0., 5.)), 0x65C0: ('b', B), 0x65FC: ('f', (0., 30.)), 0x88EC: ('f', [9.])}, lambda x: {0x890A: 0 if x[0x726C] == 1 else 1 if x[0x6350] >= 60 else None, 0x88F0: ('f', 0), 0x88EC: ('f', x[0x88F4])}, 200, text='[890A] = coolant has reached 60 C since the start; [88F0] = minimum air of an automatic in neutral, 0 on a manual car')
    def enab():
        e = K.machine(); r, t, cr, st, sh, n, lr = u(600, 1100), u(700, 1000), ri(0, 1), ri(0, 1), ri(0, 1), ch([100, 256, 257, 900]), u(600, 1100); o = [ri(0, 1) for _ in range(5)]; k = ch([1, 2, 8]); puts(e, (0x6624, 'f', r), (0x895C, 'f', t), (0x726C, 'b', cr), (0x65F6, 'b', st), (0x6254, 'b', sh), (0x67EC, 'h', n), (0x890C, 'f', lr), (0x8912, 'h', k), *[(a, 'b', v) for a, v in zip((0x8911, 0x891C, 0x891D, 0x891E, 0x891F), o)]); r, t = f32(r), f32(t); e.call(0x50A5A)
        a, c, d, h, j = o; c = 0 if cr else 1 if r >= t else c; smp = K.get(e, 0x8912, 'h') == 8
        if smp: a = 0 if st else 1 if n > 256 and not c else a
        if st: d = h = 0
        else: d = 1 if r >= t + 1 else d; h = 1 if d and r < t else h
        j = 0 if cr else 1 if not sh else j
        return g(e, 'b', 0x8911, 0x891C, 0x891D, 0x891E, 0x891F) == [a, c, d, h, j], (cr, st, smp)
    trial('B7', '[891C] = rpm has reached the idle target since the start; [8911] = it had not, 2 s after the start; [891D] = went over it, [891E] = and came back under; [891F] = the plate has been opened since the start', 800, enab)
    # --- C: idle target
    K.fuzz('C1', 0x50DCC, {0x8971: ('b', [5])}, lambda x: {0x8971: 1}, 3, text='key-on: [8971] := 1')
    def state():
        e = K.machine(); x = {a: ri(0, 1) for a in (0x65F6, 0x726C, 0x65C0, 0x5BE3, 0x8E0A, 0x8E0B, 0x8A74, 0x65C3, 0x69E4, 0x85D7, 0x8976, 0x8996, 0x8C44, 0x8995)}; x[0x65F6] = int(random.random() < .15); ans = ch([0, 1, 2]); e.stub(0x299AC, r0=ans); s = ch([1, 2, 4, 7, 8]); n = ch([300, 624, 625, 5000]); sp, c = ch([0., 3.9, 4., 50.]), u(60, 80); n8, n9 = ch([0, 9, 65535]), ch([0, 9, 65535]); tt = ch([0., 700., 800.])
        puts(e, (0x65C5, 'b', 1), *[(a, 'b', v) for a, v in x.items()], (0x8971, 'b', s), (0x67EC, 'h', n), (0x65FC, 'f', sp), (0x6350, 'f', c), (0x6354, 'f', 20.), (0x898E, 'h', n8), (0x8980, 'h', n9), (0x8924, 'f', tt)); e.call(0x50E0C)
        stop, cold, rel = x[0x65F6], x[0x69E4], x[0x85D7]; drv = 0 if stop else 1 if not rel and sp >= 4 else x[0x8976]; w = 1 if f32(c) >= 70 else x[0x8996]; at = int(abs(K.get(e, 0x892C, 'f') - tt) > .1953)
        at = None if near(abs(K.get(e, 0x892C, 'f') - tt), .1953, .01) else 1 - at
        four = 8 if cold else 4
        if stop or n < 625 or (not drv and (cold or not w)): ns = 1
        elif cold and s == 8: ns = 8
        elif not rel: ns = four
        elif s == 7 and (x[0x8977] if 0x8977 in x else 0): ns = four
        else: ns = 7 if s in (1, 2, 8) else s
        if s == 7 and ns == 7 and not x[0x8C44] and x[0x8995] == 1: ns = four
        q = g(e, 'b', 0x8971, 0x8970, 0x8976, 0x8996, 0x8995, 0x8972); z = [ns, ns, drv, w, x[0x8C44], x[0x8E0A]]
        return q == z and (at is None or K.get(e, 0x8977, 'b') == at) and g(e, 'h', 0x898E, 0x8980) == [sat(n8) if x[0x8E0A] else 0, sat(n9) if x[0x5BE3] and x[0x65C3] else 0], (ns, drv)
    trial('C2', 'idle target state [8971] before the gearbox override: 1 start, 4 or 8 (cold) pedal pressed, 7 coming down; [8976] = the car has been driven since the start; [8996] = coolant has reached 70 C; [8977] = the target had reached its table value; [8972] = radiator fan on; [898E] passes with the fan on; [8980] passes with A/C and its pressure switch on', 1500, state)
    def cams(x):
        on = (x[0x9124] == 1 or x[0x9125] == 1) and x[0x85D7] == 1 and x[0x36E8] == 1; n = sat(x[0x898C]) if on else 0; ok = on and n >= 375
        return {0x8993: int(on), 0x898C: ('h', n), 0x896C: ('f', max(x[0x9164], x[0x9168]) if ok else None), 0x8968: ('f', tab(0xAEBFC, max(x[0x9164], x[0x9168])) if ok else 0)}
    K.fuzz('C3', 0x51400, {0x9164: ('f', (-5., 40.)), 0x9168: ('f', (-5., 40.)), 0x85D7: ('b', [1, 1, 0]), 0x9124: ('b', B), 0x9125: ('b', B), 0x36E8: ('b', [1, 1, 0]), 0x898C: ('h', [0, 373, 374, 900]), 0x896C: ('f', [99.])}, cams, 400, text='[8993] = a cam is off its rest with the pedal released, [898C] passes of it; after 375 passes, 3 s, [896C] = the larger cam angle and the idle target floor [8968] follows it')
    def volts(x):
        n, v = x[0x67EC] >= 1250, x[0x4130]; a, b = n and v < 12, n and v < 11.5
        return {0x894C: ('f', 12), 0x8982: run(a, x[0x8982]), 0x8973: (1 if x[0x8982] >= 1250 else None) if a else 0, 0x8984: run(b, x[0x8984]), 0x8974: 1 if b and x[0x8984] >= 1250 else None, 0x8990: 0 if x[0x726C] == 1 else 1 if x[0x6624] >= 650 else None}
    K.fuzz('C4', 0x51558, {0x4130: ('f', (11., 12.5)), 0x67EC: ('h', [100, 1249, 1250, 9000]), 0x8982: ('h', [0, 1249, 1250]), 0x8984: ('h', [0, 1249, 1250]), 0x8973: ('b', B), 0x8974: ('b', B), 0x8990: ('b', B), 0x726C: ('b', B), 0x6624: ('f', (300., 900.)), 0x6350: ('f', [20.])}, volts, 800, text='low battery: [894C] = 12 V line, [8982] passes under it, [8973] = 10 s long; [8984] passes under 11.5 V; [8990] = rpm has passed 650 since cranking')
    K.fuzz('C5', 0x518FC, {**{a: ('b', B) for a in (0x65C6, 0x65C7, 0x65C8, 0x65C5, 0x65C0, 0x5BE7, 0x5BE3, 0x65C3, 0x65CE)}}, lambda x: {0x8975: int(x[0x65C6] or x[0x65C7] or x[0x65C8])}, 100, text='[8975] = lights, blower or rear defogger on')
    def weak(x):
        on = x[0x4130] < 12.8 - F(0xD64E4) and x[0x5BE3] == 1; full = on and x[0x898A] >= 5; f = 1 if full else x[0x8991] if on else 0
        return {0x898A: ('h', (x[0x898A] if full else x[0x898A] + 1) if on else 0), 0x8991: f, 0x8992: f}
    K.fuzz('C6', 0x50E08, {0x4130: ('f', (12., 13.)), 0x5BE3: ('b', B), 0x898A: ('h', (0, 6)), 0x8991: ('b', B), 0x8992: ('b', B)}, weak, 300, text='[898A] = passes with the battery under 12.51 V and the A/C on, up to 5; [8992] = last value of the flag [8991]')
    # --- D: idle feedback
    K.fuzz('D1', 0x51AF4, {a: ('h', [5]) for a in (0x8A02, 0x8A06, 0x8A08, 0x8A0C)}, lambda x: {a: ('h', 65535) for a in x}, 3, text='key-on: [8A02] [8A06] [8A08] [8A0C] := 65535')
    K.fuzz('D2', 0x51B06, {0x42FC: ('f', (200., 800.)), 0x89A0: ('f', (200., 760.)), 0x6624: ('f', [800.]), 0x8910: ('b', B)}, lambda x: {0x89A8: ('f', .125 if abs(min(x[0x42FC], 760.) - x[0x89A0]) < 20 else 1)}, 200, text='[89A8] = filter weight of the manifold pressure: 0.125, or 1 when it is 20 mmHg or more away')
    K.fuzz('D3', 0x51BCE, {**SAMPLE, 0x89AC: ('f', (500., 1600.)), 0x895C: ('f', (600., 1000.)), 0x89F0: ('f', [0.])}, lambda x: (lambda d: {0x89F0: ('f', d), 0x89B4: ('f', tab(0xAEF9C, d) if d >= 0 else F(0xD655C) if d < -30 else F(0xD6558))})(f32(x[0x89AC] - x[0x895C])), 300, text='[89F0] = idle speed error, rpm less target; [89B4] = share of it still wanted one pass later, 0.875 to 1')
    def steady(x):
        w = tab(0xAEC60, x[0x89E8] * 8.); smp = x[0x8912] == 8; idle = smp and x[0x8910] == 1; f = int(abs(x[0x895C] - x[0x6624]) >= w) if idle else 0 if smp else x[0x8A0F]; f = 1 - f if idle else f
        return {0x89F4: ('f', w if idle else None), 0x8A0F: f, 0x89E8: run(f == 1, x[0x89E8])}
    K.fuzz('D4', 0x51C6A, {0x89E8: ('h', (0, 2000)), 0x8912: ('h', [3, 8, 8]), 0x8910: ('b', [0, 1, 1]), 0x6624: ('f', (500., 1300.)), 0x895C: ('f', (700., 900.)), 0x8A0F: ('b', B), 0x89F4: ('f', [7.])}, steady, 400, text='[89F4] = rpm window that counts as steady, 400 shrinking to 40 with time; [8A0F] = rpm is inside it')
    K.fuzz('D5', 0x51D70, {**MAN, **SAMPLE, 0x6634: ('f', (-50., 50.)), 0x6624: ('f', (400., 1500.)), 0x895C: ('f', [800.]), 0x89AC: ('f', (500., 1500.)), 0x89B0: ('f', (500., 1500.)), 0x8A50: ('f', (0., 3.)), 0x87EC: ('f', (0., 9.)), 0x89C0: ('f', [0.])}, lambda x: {0x89C0: ('f', (tab(0xAEC4C, x[0x89B0]) + x[0x8A50] + x[0x87EC]) * 60 / x[0x6624])}, 200, text='[89C0] = idle air wanted per engine turn: (table by wanted speed + [8A50] + [87EC]) x 60 / rpm')
    def counters(x):
        cr = x[0x726C] == 1; a = 0 if cr else 1 if x[0x6624] >= x[0x895C] else x[0x8A10]; b = 0 if cr else 1 if x[0x6624] >= x[0x6628] + 10 else x[0x8A11]; c = 0 if cr else 1 if b and x[0x6624] < x[0x6628] + 10 else x[0x8A12]
        return {0x8A02: run(x[0x65BF] == 1, x[0x8A02]), 0x8A06: run(not x[0x5BE3], x[0x8A06]), 0x8A08: run(not x[0x65C0], x[0x8A08]), 0x8A0C: run(not x[0x7C9D], x[0x8A0C]), 0x8A10: a, 0x8A11: b, 0x8A12: c, 0x89E4: ('f', x[0x87C8] - sum(x[t] for t in ALL if t != 0x8998))}
    K.fuzz('D6', 0x52084, {**MAN, **SAMPLE, **{c: ('h', [0, 5, 65535]) for c in (0x8A02, 0x8A06, 0x8A08, 0x8A0C)}, **{c: ('b', B) for c in (0x65BF, 0x5BE3, 0x65C0, 0x7C9D, 0x726C, 0x8A10, 0x8A11, 0x8A12)}, 0x6624: ('f', (600., 1000.)), 0x895C: ('f', (700., 900.)), 0x6628: ('f', (600., 1000.)), 0x87C8: ('f', [18., 35.]), **{t: ('f', (0., 2.)) for t in ALL}, 0x89E4: ('f', [0.])}, counters, 600,
           text='pass counters: [8A02] steering switch on, [8A06] A/C off, [8A08] in gear, [8A0C] since the overrun cut; since the start [8A10] = rpm reached the target, [8A11] = rpm jumped 10 over its slow mean [6628], [8A12] = and fell back; [89E4] = room left for the feedback upward')
    # --- E: learned idle air
    SW = {0x8A37: 0x5BE3, 0x8A38: 0x65BF, 0x8A39: 0x65C6, 0x8A3A: 0x65C7, 0x8A3B: 0x65C8, 0x8A3C: 0x65C9}
    def permit():
        e = K.machine(); brk = ch([None] * 6 + list(range(12))); ch1 = random.random() < .2; r = ch([800., 790., 850., 740.]); dem = ch([0., 5.]); n = ch([0, 123, 124, 900]); nt, nl, lrn = ri(0, 1), ri(0, 1), ri(0, 1); last = ri(0, 1); n30 = ri(0, 9); long_ = ri(0, 1)
        cur = {c: ri(0, 1) for c in SW}; cur[0x8A38] = 0; puts(e, *[(SW[c], 'b', v) for c, v in cur.items()], *[(c, 'b', v) for c, v in cur.items()], (0x65C5, 'b', 1), (0x85D7, 'b', 1), (0x6350, 'f', 80.), (0x8912, 'h', 8), (0x8910, 'b', 1), (0x6624, 'f', r), (0x895C, 'f', 800.), (0x8964, 'f', 800.), (0x8924, 'f', 800.), (0x87A0, 'f', dem), (0x8A2C, 'h', n), (0x65C0, 'b', nt), (0x8A3F, 'b', nl), (0x8A30, 'h', n30), (0x3470, 'h', P(lrn)), (0x3440, 'h', P(last)), (0x8A24, 'h', P(long_)), (0x8A35, 'b', long_), (0x8A34, 'b', ri(0, 1)), (0x8A36, 'b', ri(0, 1)))
        if ch1: K.put(e, 0x8A39, 'b', 1 - cur[0x8A39])
        bad = [(0x85D7, 'b', 0), (0x6350, 'f', 60.), (0x8910, 'b', 0), (0x73D8, 'f', .2), (0x88EC, 'f', 1.), (0x8AFC, 'f', 1.), (0x8BF4, 'f', 1.), (0x65FC, 'f', 5.), (0x8434, 'f', 1.), (0x87A4, 'f', .5), (0x8F24, 'b', 1), (0x73D8, 'f', -.2)]
        if brk is not None: puts(e, bad[brk])
        e.call(0x52644); m = 0 if ch1 else n + 1; ok = brk is None and m >= 125 and not (last == 0 and lrn); inside = abs(r - 800) <= 35.2
        return K.get(e, 0x8A2C, 'h') == m and K.get(e, 0x8A30, 'h') == (n30 + 1 if nt == nl else 0) and K.get(e, 0x3440, 'b') == lrn and g(e, 'b', 0x8A34, 0x8A36) == ([int(inside and dem <= 0), int(inside and dem > 0 and not long_)] if ok else [0, 0]), (ok, inside, dem > 0, long_)
    trial('E1', '[8A2C] = passes with no load switched, [8A30] = passes with the neutral switch unchanged; [8A36] = steady warm idle with air asked for: learning may run; [8A34] = the same with no air asked for; kept [3440] = last value of "learned once" [3470]', 1500, permit)
    def cells(x):
        p = x[0x8A20] == 1; v = x[0x8998]; a = sat(x[0x8A28]) if p and v >= F(0xD65C8) else 0; b = sat(x[0x8A2A]) if p and v <= F(0xD65CC) else 0
        return {0x8A28: ('h', 0 if a >= 250 else a), 0x8A2A: ('h', 0 if b >= 250 else b)}
    K.fuzz('E2', 0x52BCE, {**SAMPLE, 0x8A20: ('b', [0, 1, 1]), 0x8998: ('f', (-.3, .3)), 0x8A28: ('h', [0, 7, 248, 249]), 0x8A2A: ('h', [0, 7, 248, 249]), 0x6354: ('f', [20.])}, cells, 400, text='[8A28] = passes the feedback has added more than 0.1, [8A2A] = taken off more than 0.1; at 250, 2 s, the learned air moves by 0.08 and the count starts again')
    K.fuzz('E3', 0x53124, {**MAN, 0x8964: ('f', (600., 900.)), 0x8924: ('f', (600., 900.)), 0x65FC: ('f', [0., 299., 301.]), 0x6254: ('b', B), 0x726C: ('b', B), 0x8A58: ('f', [0.])}, lambda x: {0x8A58: ('f', x[0x8964] - x[0x8924] if x[0x726C] != 1 and x[0x65FC] < 300 and x[0x6254] == 1 else None)}, 200, text='[8A58] = idle target asked now less its table value, plate shut')
    K.fuzz('E4', 0x53248, {**MAN, 0x6624: ('f', (1300., 1700.)), 0x65BF: ('b', B), 0x6634: ('f', (-300., 300.)), 0x65FC: ('f', (0., 50.)), 0x6350: ('f', [80.]), 0x8A76: ('h', [0, 9]), 0x8A7E: ('b', B)}, lambda x: {0x8A7E: up(x[0x6624], 1550, 1500, x[0x8A7E]), 0x8A76: ('h', 0)}, 300, text='[8A7E] = 1550 rpm or more (off under 1500); [8A76] = passes of a fast rpm drop with the steering on: its rpm window is empty, so 0')
    K.fuzz('E5', 0x5336A, {0x6624: ('f', (300., 900.)), 0x6898: ('f', [300., 740.]), 0x8A74: ('b', B), 0x8A70: ('f', [0.])}, lambda x: {0x8A70: ('f', F(0xD667C))}, 40, text='[8A70] = air for the steering pump, 0.8')
    K.fuzz('E6', 0x53498, {0x6350: ('f', (117., 120.)), 0x8A7F: ('b', B), 0x65BF: ('b', B), 0x6254: ('b', B)}, lambda x: {0x8A7F: up(x[0x6350], 119, 118, x[0x8A7F])}, 100, text='[8A7F] = coolant 119 C or more (off under 118)')
    def auto():
        e = K.machine(); man, cr, nt, r, s, c = ri(0, 1), ri(0, 1), ri(0, 1), u(600, 3000), u(0, 2500), u(-20, 100); o = [ri(0, 1) for _ in range(3)]; puts(e, (0x65C5, 'b', man), (0x726C, 'b', cr), (0x65C0, 'b', nt), (0x6624, 'f', r), (0x5E5C, 'f', s), (0x6350, 'f', c), (0x65FC, 'f', 5.), (0x67EC, 'h', 900), (0x8A90, 'f', 77.), (0x8AA2, 'h', 777), *[(0x8ABC + i, 'b', v) for i, v in enumerate(o)]); e.call(0x535A0)
        sl, c = K.get(e, 0x8A84, 'f'), f32(c); a, b = tab(0xAEFC0, c), tab(0xAEFCC, c); q = K.get(e, 0x8AA2, 'h')
        return g(e, 'b', 0x8ABC, 0x8ABD, 0x8ABE) == [0 if cr else 1 if not nt else o[0], int(sl > a), int(sl < b)] and near(K.get(e, 0x8A90, 'f'), 77. if man else tab(0xAECB0, c) - K.get(e, 0x8A98, 'f')) and (q == 777 if man else q in (777, word(0xAECEC, c))) and (sl == 0 or not man), (man, sl > a, sl < b)
    trial('E7', 'automatic gearbox in gear: [8ABC] = in gear since the start; slip [8A84] over its low line [8ABD], under its high line [8ABE]; [8A90] = air for the gear, [8AA2] = passes it waits. A manual car has slip 0 and never writes the last two', 500, auto)
    K.fuzz('E8', 0x5363A, {0x8A84: ('f', [100., 12750., 12900.]), 0x8A88: ('f', [0., 90.]), 0x65C0: ('b', B), 0x8AA4: ('b', B), 0x5E5C: ('f', [0.])}, lambda x: {0x8AA4: up(x[0x8A84] - x[0x8A88], 12800, 12700, x[0x8AA4])}, 100, text='[8AA4] = slip 12,800 rpm or more over its lowest: never')
    K.fuzz('E9', 0x539B0, {0x65C6: ('b', B), 0x65C7: ('b', B), 0x65C8: ('b', B), 0x6624: ('f', [800., 9999., 10020., 10051.]), 0x8AE0: ('b', B), **{c: ('f', [9.]) for c in (0x8AC8, 0x8ACC, 0x8AD0)}}, lambda x: (lambda f: {0x8AE0: f, **{c: ('f', None if f else F(k) * x[s]) for c, k, s in ((0x8AC8, 0xD66D0, 0x65C6), (0x8ACC, 0xD66D4, 0x65C7), (0x8AD0, 0xD66D8, 0x65C8))}})(up(x[0x6624], 10050, 10000, x[0x8AE0])), 300, text='idle air for lights [8AC8] 0.17, blower [8ACC] 0.18, rear defogger [8AD0] 0.25; [8AE0] = 10,050 rpm or more: never')
    K.fuzz('E10', 0x53A76, {0x8E46: ('b', B), 0x8AE1: ('b', B), 0x6350: ('f', WARM), 0x8AD4: ('f', [9.]), 0x8AD8: ('f', [0., 150.])}, lambda x: {0x8AD4: ('f', tab(0xAECF8, x[0x6350]) if x[0x8E46] else None), 0x8AD8: ('f', None if not x[0x8E46] else tab(0xAED0C, x[0x6350]) if not x[0x8AE1] else max(x[0x8AD8] - 100, 0))}, 200, text='secondary air pump: [8AD4] = air for its load by coolant; [8AD8] = extra at its start, 0 in every cell')
    K.fuzz('E11', 0x53BFC, {0x8AF4: ('h', [3]), 0x8AF6: ('h', [3])}, lambda x: {0x8AF4: ('h', 65535), 0x8AF6: ('h', 65535)}, 3, text='key-on: [8AF4], [8AF6] := 65535')
    FD = {0x726C: ('b', B), 0x6350: ('f', [60.]), 0x6354: ('f', [20.]), 0x90BE: ('b', B), 0x67EC: ('h', [900])}
    n4 = lambda n: ('h', 1 if n >= 4 else n + 1)
    K.fuzz('E12', 0x53D78, {**FD, **MAN, 0x6624: ('f', (600., 1000.)), 0x895C: ('f', [800.]), 0x8AF6: ('h', [0, 1, 3, 4, 65535]), 0x8AF8: ('b', B)}, lambda x: {0x8AF6: n4(x[0x8AF6]), 0x8AF8: 0 if x[0x726C] else 1 if x[0x6624] >= 800 else None}, 200, text='[8AF6] = passes to the next fade step of the after-start air, 1 to 4; [8AF8] = rpm has reached the idle target since the start: the fade may run')
    K.fuzz('E13', 0x53C7E, {**FD, 0x8AF4: ('h', [0, 1, 3, 4, 65535])}, lambda x: {0x8AF4: n4(x[0x8AF4])}, 60, text='[8AF4] = the same 1 to 4 counter of the warm part [8AE8]')
    def timing():
        e = K.machine(); a, b, t = u(-5, 15), u(0, 10), ch([800., 1000.]); puts(e, (0x7FBC, 'f', a), (0x8000, 'f', b), (0x895C, 'f', t), (0x6350, 'f', u(-20, 100)), (0x6354, 'f', u(-20, 100)), (0x8970, 'b', ch([1, 4, 7, 8])), (0x8E7E, 'b', ri(0, 1)), (0x65C0, 'b', ri(0, 1)), (0x65C5, 'b', ri(0, 1))); e.call(0x53ED8); v = g(e, 'f', 0x8B00, 0x8B04, 0x8B08, 0x8B0C, 0x8B10)
        return near(v[4], f32(a) + f32(b)) and v[3] == 1 and near(v[0], v[1] * v[2] * v[3]), v[1] > 0
    trial('E14', '[8B10] = cold start retard [7FBC] + [8000]; [8B0C] = factor by idle state, 1 in every case; [8B00] = air for the retard = table [8B04] x coolant factor [8B08] x [8B0C]', 300, timing)
    K.fuzz('E15', 0x5408C, {0x895C: ('f', [700., 900.]), 0x6624: ('f', (1000., 1900.)), 0x8B18: ('b', B), 0x6350: ('f', [80.])}, lambda x: {0x8B18: int(x[0x6624] >= x[0x895C] + 600)}, 100, text='[8B18] = rpm 600 or more over the idle target, one pass ago')
    # --- F: drift of the air meter against the plate
    KEEP = {0x8B44: 0x5BE3, 0x8B45: 0x65BF, 0x8B46: 0x65C6, 0x8B47: 0x65C7, 0x8B48: 0x65C8, 0x8B49: 0x65C9}
    def drift():
        e = K.machine(); ac = ri(0, 1); sw = {c: ri(0, 1) for c in KEEP}; sw[0x8B44] = ac; puts(e, *[(s, 'b', sw[c]) for c, s in KEEP.items()], *[(c, 'b', v) for c, v in sw.items()]); moved = random.random() < .15
        if moved: K.put(e, 0x8B47, 'b', 1 - sw[0x8B47])
        gate, n, on, done, have = int(random.random() < .9), ch([0, 123, 124, 900]), ri(0, 1), ri(0, 1), int(random.random() < .9); ref, mea, a, b = u(0, 2), u(0, 2), ch([-1.5, -.2, .0001, .5, 1.5]), ch([-.1, 0., .0001, .3]); tot = a + b
        puts(e, (0x8B1C, 'b', gate), (0x8B4A, 'h', n), (0x3444, 'h', P(on)), (0x3448, 'h', P(have)), (0x3446, 'h', P(have)), (0x344C, 'f', ref), (0x3454, 'f', ref), (0x8B28, 'f', mea), (0x8B2C, 'f', a), (0x8B34, 'f', b), (0x8B30, 'f', tot), (0x8B1D, 'b', done), (0x8B38, 'f', 0.)); e.call(0x54260)
        m = 0 if moved else sat(n); lo = 0. if on else F(0xD62D4); ok = gate and m >= 125 and have; err = f32(ref) - f32(mea) if have and gate and m >= 125 else 0.; r = K.get(e, 0x8B4A, 'h') == m and near(K.get(e, 0x8B3C, 'f'), lo) and near(K.get(e, 0x8B38, 'f'), err)
        if ok:
            if err >= .3 and tot < .7: a += .0008
            elif err <= -.5 and tot > -1.25: a -= .0008
            else: a = min(a + .0002, 0) if a < 0 else max(a - .0002, 0)
            a = min(max(a, lo), 1.8)
            if not done:
                if err >= .5: b = max(err - .5, b); done = 1
                elif err <= -.5: b = min(err + .5, b); done = 1
                else: b = min(b + .0002, 0) if b < 0 else max(b - .0002, 0)
                b = min(max(b, 0.), .5)
        return r and near(K.get(e, 0x8B2C, 'f'), a, 2e-5) and near(K.get(e, 0x8B34, 'f'), b, 2e-5) and K.get(e, 0x8B1D, 'b') == done, (bool(ok), err >= .3, err <= -.5)
    trial('F1', 'drift correction at idle: [8B38] = reference less measured difference; [8B2C] = slow part, 0.0008 a pass from -1.8 (0 in state 1, [8B3C]) to 1.8; [8B34] = quick part, set once, 0 to 0.5, [8B1D] = done; [8B4A] = passes with no load switched, 125 needed', 1200, drift)
    def sample():
        e = K.machine(); brk = ch([None] * 5 + list(range(7))); n = ch([0, 58, 59, 300]); air, d, off, a, b = u(2, 9.9), u(0, 15), u(-2, 2), u(0, 9), u(0, 9); puts(e, (0x67EC, 'h', 937), (0x6254, 'b', 1), (0x63C4, 'f', air), (0x6350, 'f', 80.), (0x6624, 'f', 800.), (0x8B4C, 'h', n), (0x8B20, 'f', a), (0x8B24, 'f', b), (0x87A0, 'f', d), (0x8A1C, 'f', off))
        bad = [(0x67EC, 'h', 936), (0x6254, 'b', 0), (0x63C4, 'f', 1.), (0x6350, 'f', -40.), (0x6624, 'f', 3100.), (0x8434, 'f', .5), (0x87A4, 'f', .2)]
        if brk is not None: puts(e, bad[brk])
        e.call(0x54640); m = n + 1 if brk is None else 0; ok = m >= 60
        return K.get(e, 0x8B4C, 'h') == m and K.get(e, 0x8B1C, 'b') == int(ok) and near(K.get(e, 0x8B20, 'f'), lag(f32(air), f32(a), .25) if ok else a, 5e-3) and near(K.get(e, 0x8B24, 'f'), max(lag(f32(d) - f32(off), f32(b), .25), 0) if ok else b, 5e-3), ok
    trial('F2', '[8B4C] = passes of steady idle, 60 needed; [8B20] = steadied air meter reading, [8B24] = steadied air asked for', 500, sample)
    # --- G: anti-stall, average learning
    K.fuzz('G1', 0x54822, {0x4130: ('f', [14.]), 0x8BA0: ('b', [3]), 0x8BD1: ('b', [3])}, lambda x: {0x8BA0: 255, 0x8BD1: 1}, 3, text='key-on: [8BA0] := 255, [8BD1] := 1')
    K.fuzz('G2', 0x54B18, {**MAN, 0x65FC: ('f', (3., 6.)), 0x6350: ('f', (50., 65.)), 0x8BD1: ('b', B), 0x8BD2: ('b', B), 0x65D0: ('b', B)}, lambda x: {0x8BD1: 1 if x[0x65FC] <= 4 else 0 if x[0x65FC] > 5 else None, 0x8BD2: up(x[0x6350], 60, 55, x[0x8BD2])}, 200, text='[8BD1] = 4 km/h or less (off over 5); [8BD2] = coolant 60 C or more (off under 55)')
    def stall(x):
        r, t = x[0x6624], x[0x8B8C]; lowr = low(r, t - 100, t + 100, None); lowr = 1 if r <= t - 100 else 0 if r > t + 100 else x[0x8BD3]; n = sat(x[0x8BCE]) if x[0x85D7] else 0; on = x[0x8BA1] and lowr and not x[0x65C0] and x[0x67EC] >= 625 and x[0x85D7] and n >= 250 and not x[0x5FCE]; d = f32(t - x[0x8B7C]); fall = x[0x8B6C] > x[0x8B68]
        return {0x8BD3: lowr, 0x8B64: ('f', d if on else None), 0x8BB8: ('f', tab(0xAEE44, d) if on and not (fall and x[0x8BD4] == 1) else None), 0x8BD4: int(not fall)}
    K.fuzz('G3', 0x54CA2, {0x6624: ('f', (400., 1000.)), 0x8B8C: ('f', [800.]), 0x8B7C: ('f', (400., 1000.)), 0x8B6C: ('f', [0., 1.]), 0x8B68: ('f', [0., .5]), 0x8BD4: ('b', B), 0x8BD3: ('b', B), 0x8BA1: ('b', [1, 1, 0]), 0x65C0: ('b', [0]), 0x67EC: ('h', [624, 625, 900]), 0x85D7: ('b', [1, 1, 0]), 0x8BCE: ('h', [248, 249, 900]), 0x5FCE: ('b', [0]), 0x8B64: ('f', [7.]), 0x8BB8: ('f', [7.])}, stall, 600, text='[8B64] = rpm short of the ramped idle target; [8BB8] = how fast the anti-stall air is let go, by that shortfall; [8BD4] = the air of the last pass was not falling behind')
    K.fuzz('G4', 0x54FC4, {0x8BDC: ('f', [3.]), 0x3470: ('b', B)}, lambda x: {0x8BDC: ('f', 100), 0x8BED: x[0x3470]}, 10, text='key-on: [8BDC] := 100')
    K.fuzz('G5', 0x54FD6, {0x346C: U32}, lambda x: {0x346C: ('w', pair(0))}, 10, text='memory lost: kept count [346C] := 0')
    def avg():
        e = K.machine(); brk = ch([None] * 5 + list(range(6))); n = ch([0, 248, 249]); cnt, lrn = ri(0, 90), ri(0, 1); a, b, av = u(-2, 2), u(-.2, .2), u(0, 5); man, nt = ri(0, 1), ri(0, 1); puts(e, (0x6354, 'f', 20.), (0x6350, 'f', 90.), (0x67EC, 'h', 7500), (0x8A20, 'b', 1), (0x65C5, 'b', man), (0x65C0, 'b', nt), (0x8BEE, 'h', n), (0x346C, 'w', pair(cnt)), (0x3470, 'h', P(lrn)), (0x8BED, 'b', lrn), (0x8A14, 'f', a), (0x8BD8, 'f', b), (0x3464, 'f', av), (0x8BE0, 'f', 7.))
        bad = [(0x6350, 'f', 70.), (0x8998, 'f', .2), (0x8998, 'f', -.2), (0x8A20, 'b', 0), (0x67EC, 'h', 7499), (0x8BEE, 'h', 100)]
        if brk is not None: puts(e, bad[brk]); n = 100 if brk == 5 else n
        e.call(0x550EE); ok = brk in (None, 5); full = ok and n + 1 >= 250; p = F(0xD6320) if man else F(0xD6318) if nt else F(0xD631C)
        return near(K.get(e, 0x8BE4, 'f'), p) and K.get(e, 0x8BEE, 'h') == (0 if full or not ok else n + 1) and K.get(e, 0x346C, 'w') == pair(cnt + full) and near(K.get(e, 0x8BE0, 'f'), f32(a) + f32(b) + p if full else 7.), (bool(ok), full, man)
    trial('G6', 'average of the learned idle air: [8BEE] = passes of good idle, every 250 one reading [8BE0] = [8A14] + [8BD8] + [8BE4] goes in and the kept count [346C] steps up; [8BE4] = 0.2 for an automatic in neutral, else 0', 800, avg)
    # --- H: hand-over air, subtraction
    K.fuzz('H1', 0x553C4, {0x62F8: ('f', (0., 30.)), 0x6634: ('f', (-50., 50.)), 0x8998: ('f', (-1., 1.)), 0x8910: ('b', B), 0x8BF8: ('f', [-.8, 0., 2.5]), 0x8BFC: ('f', [7.]), 0x8C00: ('f', [-7.])}, lambda x: {0x8BFC: ('f', x[0x8BF8] * tab(0xAE800, x[0x62F8]) if x[0x8BF8] > 0 else None), 0x8C00: ('f', x[0x8BF8] * tab(0xAE814, x[0x62F8]) if x[0x8BF8] < 0 else None)}, 300, text='hand-over air [8BF4] when idle control lets go: it may not go over [8BFC] (positive) or under [8C00] (negative), the first value x table by plate opening')
    K.fuzz('H2', 0x55588, {0x8C4D: ('b', [3]), 0x8C4E: ('b', [3])}, lambda x: {0x8C4D: 1, 0x8C4E: 1}, 3, text='key-on: [8C4D], [8C4E] := 1')
    def cond(x):
        a = low(x[0x65FC], 2, 15, x[0x8C4D]); a = 1 if x[0x65FC] <= 2 else a; b = 0 if x[0x6350] >= 60 else 1 if x[0x6350] <= 55 else x[0x8C4E]; go = x[0x65C5] != 1 and not x[0x65C0] and x[0x85D7] and x[0x65FC] >= 4 and a and b
        return {0x8C4D: a, 0x8C4E: b, 0x8C48: ('f', tab(0xAEEA8, x[0x6350]) if go else None)}
    K.fuzz('H3', 0x555A0, {0x65C5: ('b', B), 0x65C0: ('b', [0, 0, 1]), 0x85D7: ('b', [1, 1, 0]), 0x65FC: ('f', (0., 18.)), 0x6350: ('f', (40., 70.)), 0x6624: ('f', [800.]), 0x8C4D: ('b', B), 0x8C4E: ('b', B), 0x8C48: ('f', [5.])}, cond, 800, text='automatic in gear, air taken off: [8C4D] = 2 km/h or less (off at 15), [8C4E] = coolant 55 C or less (off at 60), [8C48] = rpm over which it may begin, 1000. Not written on a manual car')
    K.fuzz('H4', 0x55716, {0x6350: ('f', [80.]), 0x65C0: ('b', B), 0x8C4F: ('b', B), 0x8970: ('b', [1, 4, 7]), 0x8C4C: ('b', [1, 7]), 0x8C45: ('b', B), 0x8928: ('f', [100.]), 0x8C3C: ('f', [3.])}, lambda x: {0x8C45: 0 if x[0x8C4F] != x[0x65C0] or x[0x8970] != 7 else 1 if x[0x8C4C] != 7 else None}, 200, text='[8C45] = the idle state has just gone to 7 in the same gear position: the limit [8C3C] walks there')
    K.fuzz('H5', 0x558AC, {0x8C41: ('b', B), 0x6624: ('f', (600., 1200.)), 0x895C: ('f', [800.]), 0x6350: ('f', [60.]), 0x8C34: ('f', [7.])}, lambda x: {0x8C34: ('f', x[0x6624] - x[0x895C] if x[0x8C41] else 0)}, 100, text='[8C34] = rpm over the idle target while air is taken off, else 0: 0 on a manual car')
    # --- I: throttle at key-off
    def press():
        e = K.machine(); z, p, ph, was, far = 10., u(18, 24), ri(0, 1), ri(0, 1), ri(0, 1); n, m = ri(0, 2), ri(0, 2); puts(e, (0x20F4, 'f', z), (0x6228, 'f', p), (0x8CA3, 'b', ph), (0x8C84, 'b', was), (0x8C85, 'b', far), (0x8C80, 'h', n), (0x8C82, 'h', m), (0x8C7C, 'f', 5.), (0x842C, 'f', 1.)); p = f32(p); e.call(0x55BD8); lim = 10 + F(0xD6354); far = 1 if p >= lim else 0 if p <= f32(lim - F(0xD6358)) else far
        if not ph: c = [0, 0]
        elif not was: c = [n, m]
        elif far: c = [1 if n >= 1 else n + 1, 0]
        else: c = [0, 1 if m >= 1 else m + 1]
        return g(e, 'b', 0x8C84, 0x8C85) == [ph, far] and g(e, 'h', 0x8C80, 0x8C82) == c, (ph, was, far)
    trial('I1', 'pressing the plate shut: [8C84] = phase [8CA3] one pass ago, [8C85] = plate 10.8 or more above the zero; [8C80] / [8C82] = passes to the next step far off / near (target held, then 0.4 a pass)', 500, press)
    K.fuzz('I2', 0x55D10, {**MAN, 0x6624: ('f', [500.]), 0x6228: ('f', (8., 20.)), 0x20F4: ('f', [10.]), 0x6350: ('f', [10., 80.]), 0x8CA2: ('b', B), 0x8C95: ('b', B), 0x8C90: ('h', [0, 1]), 0x8C92: ('h', [0, 1])}, lambda x: {0x8C90: ('h', 0), 0x8C92: ('h', 0), 0x8C95: x[0x8CA2]}, 100, text='run-down: [8C95] = phase [8CA2] one pass ago; [8C90], [8C92] = step counters of a rundown by rpm that is switched off (0x0D6188), 0')
    K.fuzz('I3', 0x55E5E, {0x6624: ('f', (400., 700.)), 0x8CA2: ('b', B), 0x8C8C: ('h', [0, 9, 65535]), 0x6350: ('f', [60.])}, lambda x: {0x8C8C: run(x[0x8CA2] and x[0x6624] <= 550, x[0x8C8C])}, 100, text='[8C8C] = passes at 550 rpm or less during the run-down')
    def phases():
        e = K.machine({0x29B20: ch([0, 0, 2])}); v, o, on = u(5.5, 6.5), [ri(0, 1) for _ in range(2)], ri(0, 1); puts(e, (0x6624, 'f', ch([0., 150., 800.])), (0x63B0, 'f', v), (0x8CCA, 'b', o[0]), (0x8CCB, 'b', o[1]), (0x65A9, 'b', on), (0x8C9A, 'h', 0 if on else ch([10, 400, 1000, 1900])), (0x8C98, 'h', ch([5, 700]) if on else 0), (0x8CA9, 'b', ri(0, 1)), (0x2130, 'h', P(ri(0, 1))), (0x212E, 'h', P(ri(0, 1))), (0x8CA0, 'b', ri(0, 1)), (0x8C9C, 'h', ch([0, 2000])), (0x8CA4, 'b', ri(0, 1)), (0x65F6, 'b', ri(0, 1)), (0x212C, 'b', ri(0, 1)), (0x366E, 'b', 1), (0x62A8, 'b', ch([0, 1, 1, 1, 1, 1]))); v = f32(v)
        e.call(0x5604E); ph = g(e, 'b', *range(0x8CA1, 0x8CA7)); return g(e, 'b', 0x8CCA, 0x8CCB) == [1 if v >= F(0xD6378) else 0 if v < F(0xD6378) - F(0xD637C) else o[0], up(v, F(0xD6384), 6, o[1])] and ph[5] == int(not any(ph[:5])), ph[5]
    trial('I4', '[8CA6] = none of the five special phases runs: the plate follows the normal target; [8CCA] = battery enough to learn the stop, [8CCB] = to run the spring test (6.2 V, off under 6.0)', 900, phases)
    def spring(x):
        still = abs(x[0x6228] - x[0x8CB0]) <= F(0xD6388); forty = abs(x[0x8CF8] - 40) <= .0019; ok = x[0xA5DF] == 1
        return {0x8CD2: run(still and forty, x[0x8CD2]), 0x8CD4: run(still and ok, x[0x8CD4]), 0x8CD6: ('h', int(still and forty)), 0x8CD8: ('h', int(still and ok))}
    K.fuzz('I5', 0x56220, {0x8CF8: ('f', [7., 40.]), 0x6228: ('f', (39., 39.4)), 0x8CB0: ('f', [39.2]), 0xA5DF: ('b', B), 0x8CD2: ('h', [0, 9]), 0x8CD4: ('h', [0, 9]), 0x8CA4: ('b', B), 0x65A9: ('b', B), 0x8C9C: ('h', [5, 230])}, spring, 300, text='spring test, plate still: [8CD2] passes at the 40 opening, [8CD6] = now; [8CD4] passes since the spring was found good, [8CD8] = now')
    K.fuzz('I6', 0x56430, {0x63B0: ('f', (5.5, 6.5)), 0x6598: ('f', (5.5, 6.5)), 0x8CCD: ('b', B), 0x8CCE: ('b', B), 0x8CA8: ('b', B), 0x8C9C: ('h', [0])}, lambda x: {0x8CCD: up(x[0x63B0], F(0xD6384), 6, x[0x8CCD]), 0x8CCE: up(x[0x6598], F(0xD6384), 6, x[0x8CCE])}, 200, text='[8CCD] = battery, [8CCE] = motor supply 6.2 V or more (off under 6.0)')
    K.fuzz('I7', 0x565A2, {0x65A9: ('b', B), 0x8C9A: ('h', [5, 2000]), 0x8C9C: ('h', [5, 1225]), 0x8CAD: ('b', B), 0x8CCF: ('b', B)}, lambda x: (lambda v: {0x8CAD: v, 0x8CCF: v})(1 if x[0x65A9] == 1 else 0 if x[0x8C9A] == 2000 or x[0x8C9C] == 1225 else x[0x8CAD]), 80, {0xDCE4: 0}, text='[8CCF] = last value of [8CAD]')
    K.fuzz('I8', 0x5668E, {0x8D4C: ('f', [-100., -94., 50., 96.]), 0x212C: ('b', B), 0x8CA3: ('b', [1, 1, 0]), 0x6228: ('f', (9., 11.)), 0x8CBC: ('f', [10.]), 0x8CC0: ('f', [99.]), 0x8CC8: ('h', [0, 8, 9, 20]), 0x8CAE: ('b', B)}, lambda x: (lambda n: {0x8CC8: ('h', n), 0x8CAE: int(n >= 10)})(sat(x[0x8CC8]) if x[0x8CA3] == 1 and abs(x[0x8D4C]) >= 95 and abs(x[0x6228] - x[0x8CBC]) < (.8 if not x[0x212C] else F(0xC32FC)) else 0), 400, text='[8CC8] = passes the plate has stood still over four passes with the motor pushing 95 % or more; 10 = on the stop')
    K.fuzz('I9', 0x56762, {0x8D4C: ('f', [-100., -94., 50., 96.]), 0x8CA2: ('b', B), 0x8C9E: ('h', [0, 4, 5, 65535])}, lambda x: {0x8C9E: run(x[0x8CA2] and abs(x[0x8D4C]) >= 95, x[0x8C9E])}, 100, text='[8C9E] = passes with the motor pushing 95 % or more during the run-down')
    K.fuzz('I10', 0x56B02, {0x973D: ('b', B), 0x8CF6: ('b', [5]), 0x8798: ('f', [3.]), 0x2150: ('f', [20.]), 0x972A: ('b', [0, 3])}, lambda x: {0x8CF6: 2 if x[0x973D] else 0}, 40, text='[8CF6] = last answer of "pedal fault", 2 or 0')
    LASTS = {0x8CFE: 0x2570, 0x8CFF: 0x65A2, 0x8D00: 0x6ACC, 0x8D01: 0x6AD4}
    K.fuzz('I11', 0x56CDE, {**{s: ('b', B) for s in LASTS.values()}, **{c: ('b', B) for c in LASTS}, 0x8C9C: ('h', [5])}, lambda x: {c: x[s] for c, s in LASTS.items()}, 100, {0x6BF0: 0}, text='[8CFE] [8CFF] [8D00] [8D01] = last values of the P060A fault [2570], the cut-off cause [65A2] and the key-off windows [6ACC] [6AD4]')
    # --- J: throttle motor, rear sensor heater
    K.fuzz('J1', 0x56E78, {0x8D24: ('h', [3]), 0x8D44: U32, 0x8D48: U32, 0x8D64: ('b', [3])}, lambda x: {0x8D24: ('h', 1280), 0x8D44: ('w', pair(1280)), 0x8D48: ('w', pair(0)), 0x8D64: 1}, 5, text='motor control reset: [8D24] and [8D44] := 1280, [8D48] := 0, [8D64] := 1')
    K.fuzz('J2', 0x5703C, {0x8D18: ('h', (0, 65535)), 0x624A: ('h', (0, 65535))}, lambda x: {0x8D08: ('w', int((lambda v: v - 65536 if v > 32767 else v)(x[0x8D18]) * -2219 / 4096) & 0xFFFFFFFF)}, 200, text='[8D08] = part of the plate speed estimate taken from its own last value, x -0.542')
    def gains(x):
        n = x[0x8D14] if x[0x8D14] < 32768 else 65536 - x[0x8D14]; p, i = count(0xAE850, n) - 32768, count(0xAE85C, n) - 32768; h = min(x[0x8D24], i); return {0x8D1E: ('h', p), 0x8D20: ('h', i), 0x8D24: ('h', h), 0x8D44: ('w', pair(min(h * 282 // 256, i)))}
    K.fuzz('J3', 0x5721E, {0x8D14: ('h', [0, 5, 40, 90, 200, 900, 65500, 65000]), 0x8D24: ('h', [900, 1000, 1280]), 0x8D22: ('h', [768]), 0x8D1E: ('h', [0]), 0x8D20: ('h', [0]), 0x8D44: U32}, gains, 300, text='gains by plate error: [8D1E] = P 704 to 768, [8D20] = I 960 to 1280; [8D24] = lowest I since the last large error, [8D44] = I gain in use')
    K.fuzz('J4', 0x5783C, {0x6598: ('f', (6., 15.)), 0x8D3A: ('h', [0, 1500, 2048, 2100, 30000, 63000, 60000]), 0x8D65: ('b', B), 0x8D55: ('b', B)}, lambda x: {0x8D55: int(min(x[0x8D3A], 65536 - x[0x8D3A]) > 2048 and x[0x8D65] == 1)}, 200, text='[8D55] = the motor command is held at the voltage limit')
    K.fuzz('J5', 0x57FCC, {0x6354: ('f', WARM), 0x6624: ('f', [800.]), 0x6350: ('f', [60.]), 0x4130: ('f', [14.]), 0x67EE: ('h', [50]), 0x67EA: ('h', [50]), 0x8D9C: ('h', [999])}, lambda x: {0x8D9C: ('h', word(0xAF3D4, x[0x6354]))}, 100, {0xC70C: 0}, text='[8D9C] = seconds the rear sensor heater waits after the start, by start coolant, 0 to 61')
    K.done()
