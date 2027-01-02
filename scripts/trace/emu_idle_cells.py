#!/usr/bin/env python3
"""Item 804 (plan row 604): cells written by 0x050000..0x056FFF: idle target, idle air, torque cap, key-off throttle tests, throttle motor error.
   python3 scripts/trace/emu_idle_cells.py"""
from cell_meaning import Kit, A, T
import desc_types as D
K = Kit(804); c = K.cal; B = [0, 1]
s16 = lambda v: (v & 0xFFFF) - ((v & 0x8000) << 1)
u = lambda v: v & 0xFFFF
clip = lambda v: max(-32768, min(32767, v))
up = lambda v: min(v + 1, 65535)
P = lambda v: (v << 8) | (v ^ 0xFF)                       # kept byte with its inverse
IRQ = (0xE6E4,)


def tab(a):
    t = D.read_table(K.rom, a); ax, v = list(t['axes'].values())[0], t['values']
    def f(x):
        if x <= ax[0]: return v[0]
        for i in range(1, len(ax)):
            if x <= ax[i]: return v[i - 1] + (v[i] - v[i - 1]) * (x - ax[i - 1]) / (ax[i] - ax[i - 1])
        return v[-1]
    return f


def after(sec, entry, inputs, rule, n, text, stubs=()):
    """rule(x, g) -> True when the cells read after the run, g(address, kind), agree with the meaning"""
    bad, first, seen = 0, None, {}
    e = K.machine(stubs); ram0, init0 = bytes(e.ram), bytes(e.init)
    for _ in range(n):
        e.ram[:], e.init[:] = ram0, init0; x = {}
        for a, (k, v) in inputs.items():
            v = K.pick(v); v = T.b2f(T.f2b(v)) if k == 'f' else v
            x[a] = v; K.put(e, a, k, v)
        e.steps = 0; e.call(entry); r = rule(x, lambda a, k='b': K.get(e, a, k))
        for i, q in enumerate(r[1:]): seen.setdefault(i, set()).add(q)
        if not r[0]: bad += 1; first = first or ({f'{a:04X}': q for a, q in x.items()}, r[1:])
    K.trials += n
    K.report(sec, bad == 0, f'{text}: {n} trials, {bad} differ.  Seen: {[sorted(s) if len(s) < 7 else len(s) for s in seen.values()]}' + (f'  first {first}' if first else ''))


if __name__ == '__main__':
    # --- A: idle target
    def neutral_air(x):
        if x[0x65C5]: return {0x8904: 0}
        warm = 0 if x[0x726C] else 1 if x[0x6350] >= 60 else x[0x890A]
        if not x[0x65C0] or x[0x65FC] < 10 or not warm or (x[0x8904] and x[0x88F0] < 0.1): return {0x8904: 0}
        return {0x8904: 1 if not x[0x890B] and x[0x65FC] >= 15 else None}
    K.fuzz('A1', 0x508AA, {0x65C5: ('b', B), 0x65C0: ('b', B), 0x890B: ('b', B), 0x726C: ('b', [0, 0, 1]), 0x6350: ('f', (40., 90.)), 0x65FC: ('f', (5., 25.)), 0x88F0: ('f', [0.0, 1.0]), 0x890A: ('b', B), 0x8904: ('b', B)},
           neutral_air, 800, text='[8904] = 0 always on a manual car; automatic: just out of gear while rolling')
    def trig(x):
        t = x[0x895C] + 700; n = up(x[0x8916]) if x[0x6254] else 0; m = 0 if x[0x7C9D] else up(x[0x891A])
        return {0x8914: int((x[0x6254] == 1 and n == 18) or (x[0x890C] >= t > x[0x6624]) or (x[0x7C9D] == 0 and m == 8))}
    K.fuzz('A2', 0x50A5A, {0x6254: ('b', B), 0x85D7: ('b', B), 0x7C9D: ('b', B), 0x8916: ('h', [0, 16, 17, 18]), 0x8918: ('h', [0, 17]), 0x891A: ('h', [0, 6, 7, 8]), 0x895C: ('f', [750., 1000.]), 0x890C: ('f', (1300., 1900.)), 0x6624: ('f', (1300., 1900.))},
           trig, 800, text='[8914] = idle control may begin: plate shut for 18 passes, rpm just fell under target + 700, or overrun cut ended 8 passes ago')
    FL = {0x67EC: ('h', [0, 700]), 0x6350: ('f', (-30., 100.)), 0x6354: ('f', (-30., 90.)), 0x65FC: ('f', [0., 20.]), 0x5BE3: ('b', B), 0x65C3: ('b', B), 0x65C5: ('b', [1]), 0x85D7: ('b', B), 0x8A74: ('b', B), 0x897C: ('h', [0, 22, 23, 24, 25]), 0x897E: ('h', [0, 3515, 3516, 3517, 65535]),
          **{a: ('b', [0, 0, 0, 1]) for a in (0x65C6, 0x65C7, 0x65C8, 0x8E0A, 0x8E0B)}, 0x8938: ('f', [0., 750., 1000.]), 0x8924: ('f', (600., 1700.))}
    K.fuzz('A3', 0x50E0C, FL, lambda x: {0x8930: ('f', 750. if 1 in (x[0x65C6], x[0x65C7], x[0x65C8], x[0x8E0A]) else 0.),
           0x8938: 750. if x[0x8A74] or x[0x897C] + 1 <= 24 else max(x[0x8938] - 750, 0.), 0x8940: ('f', 800. if x[0x897E] <= 3516 else 0. if not x[0x5BE3] else 800. if x[0x65C3] else 750.)}, 600,
           text='idle floors: [8930] electrical load, [8938] steering pump, [8940] weak battery / A/C')
    after('A4', 0x50E0C, FL, lambda x, g: (lambda s, w: (abs(g(0x8928, 'f') - 8 * abs(g(0x892C, 'f') - x[0x8924]) / s) < .05, round(s, 3), round(w)))(g(0x8978, 'f'), g(0x8928, 'f')), 400, '[8928] = 8 ms x passes left until the idle target table value is reached')
    K.fuzz('A5', 0x5149A, {0x65C5: ('b', B), 0x971D: ('b', B), 0x65C0: ('b', B), 0x8954: ('f', [0., 800., 1000.])},
           lambda x: {0x8954: 0. if x[0x65C5] and not x[0x971D] and not x[0x65C0] else max(x[0x8954] - 800, 0.)}, text='[8954] = floor in gear, number 0')
    def crank(x):
        v, seen, n = x[0x8950], x[0x8990], x[0x8988]
        if x[0x726C]: v, seen, n = 650., 0, 0
        elif x[0x6624] >= 650: seen = 1
        n = up(n) if seen else n
        if seen and n >= 94: v = max(v - 0.976562, 0.)
        return {0x8950: v, 0x8974: 1 if x[0x67EC] >= 1250 and x[0x4130] < 11.5 and x[0x8984] >= 1250 else None}
    K.fuzz('A6', 0x51558, {0x726C: ('b', B), 0x6624: ('f', (400., 900.)), 0x8950: ('f', (0., 650.)), 0x8990: ('b', B), 0x8988: ('h', [0, 92, 93, 94]), 0x67EC: ('h', [0, 1249, 1250, 3000]), 0x4130: ('f', (10., 14.)), 0x8984: ('h', [0, 1249, 1250, 2000]), 0x8974: ('b', B)},
           crank, 600, text='[8950] = 650 while cranking, runs off after the start; [8974] = battery was under 11.5 V for 10 s')
    K.fuzz('A7', 0x516B0, {a: ('b', B) for a in (0x65C5, 0x65C0, 0x5BE7, 0x5BE3, 0x65C3)} | {0x8958: ('f', [12800.])}, lambda x: {0x8958: 12800.}, 200, text='[8958] = idle target ceiling, 12800 in every case')
    # --- B: idle air feedback and learning
    FB = {0x8912: ('h', [8]), 0x8910: ('b', [1]), 0x6624: ('f', (600., 1400.)), 0x6634: ('f', (-80., 20.)), 0x65FC: ('f', (0., 8.)), 0x65C5: ('b', B), 0x65C0: ('b', B), 0x65BF: ('b', B), 0x89F8: ('f', (-15., 15.)), 0x87C4: ('f', (0., 4.)), 0x87C8: ('f', (4., 20.)),
          0x895C: ('f', [750.]), 0x87E8: ('f', (0., 3.)), 0x8A14: ('f', (-1., 1.)), 0x8AE4: ('f', [0., 1.]), 0x8A06: ('h', [0, 200]), 0x5BE3: ('b', B), 0x5BE2: ('b', B), 0x8A0C: ('h', [0, 200]), 0x8A08: ('h', [0, 200]), 0x67EC: ('h', [0, 300]), 0x8A13: ('b', B)}
    def lims(x, g):
        v = x[0x89F8]; lo, hi, hold = g(0x89E0, 'f'), g(0x89E4, 'f'), g(0x89EA); pre = x[0x65BF] == 0 and v >= 10
        if pre: v = 10.
        if hold: v = max(v, 0.)
        else: v = v if not g(0x8A12) else None
        if v is None: return (True, -1, -1, -1)
        eb, ec, ed = int(v <= lo), int(pre), int(pre)
        if eb: v = lo
        if v >= hi: v, ec = hi, 1
        cap = CAP[x[0x65C5]](x[0x6624])
        if g(0x8A13) == 1 and x[0x65C0] == 0 and x[0x6634] >= -50 and v >= cap: v, ed = cap, 1
        q = (g(0x89EB), g(0x89EC), g(0x89ED)); return ((eb, ec, ed) == q and abs(g(0x8998, 'f') - v) < 1e-3, *q)
    CAP = [tab(0xAEFB4), tab(0xAEFA8)]           # automatic, manual
    after('B1', 0x52084, FB, lims, 900, 'feedback air [8998]: [89EB] = held at its lower limit, [89EC] = at its upper limit, [89ED] = at a cap')
    def learn(x):
        ok = x[0x85D7] and not x[0x65BF] and x[0x8A2C] + 1 >= 125 and x[0x6350] >= 70 and x[0x8910] and x[0x65FC] < 0.05
        return {0x8A21: int(bool(ok and x[0x87A0] > 0 and x[0x8A24] == P(0) and abs(x[0x6624] - 750) >= 35.2))}
    K.fuzz('B2', 0x52644, {0x8912: ('h', [8]), 0x85D7: ('b', [0, 1, 1, 1]), 0x65BF: ('b', [0, 0, 0, 1]), 0x8A2C: ('h', [100, 123, 124, 200]), 0x6350: ('f', (60., 95.)), 0x8910: ('b', [0, 1, 1, 1]), 0x65FC: ('f', [0., 0., 0., 5.]), 0x87A0: ('f', [-1., 3., 3.]), 0x8A24: ('h', [P(0), P(0), P(1)]),
           0x895C: ('f', [750.]), 0x6624: ('f', (650., 850.)), 0x3440: ('h', [P(0)]), 0x3470: ('h', [P(0)]), 0x61F4: ('b', [0]), 0x8A3F: ('b', [0]), 0x65C5: ('b', [1]), 0x8A21: ('b', B)}, learn, 800, stubs=(0xBDBCC,),
           text='[8A21] = steady warm idle, all else ready to learn, but rpm 35 or more off target')
    def bound(x):
        k, one = (4 if x[0x65C3] else 3) if x[0x5BE3] else 2, x[0x3470] == P(1)
        if x[0x6354] < c('f', 0xD65C0) and one: k = 1
        v = {1: x[0x8A1C], 2: x[0x3428], 3: x[0x3430], 4: x[0x3438]}[k]
        lo, hi = {1: (-1, 1), 2: (-.6, .6) if one else (-.6, 6), 3: (-1, 1) if one else (-1, 6), 4: (-1, 1) if one else (-1, 6)}[k]
        return {0x8A22: int(not lo < v < hi)}
    K.fuzz('B3', 0x52BCE, {0x8912: ('h', [8]), 0x6354: ('f', (-60., 60.)), 0x5BE3: ('b', B), 0x65C3: ('b', B), 0x3470: ('h', [P(0), P(1)]), 0x8A20: ('b', [0]), **{a: ('f', (-2., 8.)) for a in (0x8A1C, 0x3428, 0x3430, 0x3438)}}, bound, 800, stubs=(0xBDBCC,),
           text='[8A22] = the learned idle air in use is on its limit')
    V = ('f', (-2., 3.))
    K.fuzz('B4', 0x530C2, {a: V for a in (0x8A54, 0x8A5C, 0x8A68, 0x8A8C, 0x8AC4)}, lambda x: {0x8A4C: ('f', sum(x.values()))}, 100, text='[8A4C] = sum of the five load parts')
    t54 = tab(0xAEC74)
    K.fuzz('B5', 0x53124, {0x8964: ('f', (600., 1400.)), 0x8924: ('f', (600., 1400.)), 0x65FC: ('f', (0., 320.)), 0x6254: ('b', [0, 1, 1]), 0x726C: ('b', [0, 0, 1]), 0x65C5: ('b', B)},
           lambda x: {0x8A54: ('f', t54(x[0x8964] - x[0x8924]) if x[0x6254] and not x[0x726C] and x[0x65FC] < 300 else 0.)}, 400, text='[8A54] = air for a raised idle target, by rpm over the table value')
    K.fuzz('B6', 0x53248, {0x65BF: ('b', B), 0x6634: ('f', (-300., 200.)), 0x6624: ('f', (0., 3000.)), 0x65FC: ('f', (0., 200.)), 0x6350: ('f', (0., 90.)), 0x65C5: ('b', B), 0x8A75: ('b', [0])}, lambda x: {0x8A75: 0}, 400, text='[8A75] = rpm-drop request for steering air: never set')
    K.fuzz('B7', 0x5336A, {0x8A74: ('b', B), 0x6624: ('f', (300., 700.)), 0x8A7A: ('h', [0, 4, 5, 6]), 0x6898: ('f', (300., 800.))},
           lambda x: {0x8A60: ('f', 0. if not x[0x8A74] else 1.8 if x[0x6624] < 500 and x[0x8A7A] + 1 >= 6 else 0.8)}, 300, text='[8A60] = steering pump air, 0.8 or 1.8 when rpm has been under 500')
    G = {0x65C5: ('b', B), 0x971C: ('b', B), 0x65C0: ('b', B), 0x726C: ('b', [0, 0, 1]), 0x6350: ('f', (-20., 90.)), 0x65FC: ('f', (0., 320.)), 0x67EC: ('h', [0, 250, 251]), 0x8A84: ('f', (0., 500.)), 0x8ABC: ('b', B), 0x8ABE: ('b', B), 0x8A9C: ('b', B), 0x8AA0: ('h', (0, 100))}
    K.fuzz('B8', 0x536BC, {**G, 0x65C5: ('b', [1]), 0x8A9D: ('b', [0])}, lambda x: {0x8A9D: 1, 0x8A8C: ('f', 0.)}, 300, text='manual car: [8A9D] = 1 and the in-gear air [8A8C] = 0')
    K.fuzz('B9', 0x5363A, {0x65C0: ('b', B), 0x8AA5: ('b', B), 0x8A9E: ('h', [0, 5, 65535]), 0x5E5C: ('f', [0., 499., 501.]), 0x8A84: ('f', (0., 2000.)), 0x8A88: ('f', (0., 2000.))},
           lambda x: {0x8A9C: 0 if x[0x65C0] == 0 and x[0x8AA5] == 1 and x[0x5E5C] >= 500 else 1}, 300, text='[8A9C] = 1 except on the pass the neutral switch opens with [5E5C] 500 or more')
    K.fuzz('B10', 0x53610, {0x65C0: ('b', B), 0x8A88: ('f', (0., 6400.)), 0x8A84: ('f', (0., 2000.))}, lambda x: {0x8A88: 6400. if x[0x65C0] else min(x[0x8A88], x[0x8A84])}, 200, text='[8A88] = lowest [8A84] since leaving neutral')
    K.fuzz('B11', 0x539C8, {0x6624: ('f', (600., 11000.)), 0x65C6: ('b', B), 0x65C7: ('b', B), 0x65C8: ('b', B), 0x8AC0: ('f', [0., .06, .3]), 0x8ADC: ('f', (0., .5)), 0x8AE0: ('b', [0])},
           lambda x: {0x8AC4: ('f', min(.17 * x[0x65C6] + .18 * x[0x65C7] + .25 * x[0x65C8] + x[0x8AC0], .6) + x[0x8ADC] if x[0x6624] < 10050 else 0.)} if not 10000 <= x[0x6624] < 10050 else {}, 300, text='[8AC4] = air for lights, blower, defogger and fans, at most 0.6, plus the air pump part')
    tp = tab(0xAECF8)
    K.fuzz('B12', 0x53A76, {0x8E46: ('b', B), 0x8AE1: ('b', B), 0x6350: ('f', (-30., 100.)), 0x8AD8: ('f', [0.])}, lambda x: {0x8ADC: ('f', tp(x[0x6350]) if x[0x8E46] else 0.)}, 300, text='[8ADC] = air while the secondary air pump runs, by coolant')
    K.fuzz('B13', 0x5456E, {0x8B1C: ('b', B), 0x8A20: ('b', B), 0x5BE3: ('b', B), 0x3446: ('h', [P(0)]), 0x3448: ('h', [P(0)])},
           lambda x: {0x3448: P(1) if x[0x8B1C] and x[0x8A20] and x[0x5BE3] else None, 0x3446: P(1) if x[0x8B1C] and x[0x8A20] and not x[0x5BE3] else None}, 200, stubs=(0xBDBCC,), text='[3448] / [3446] = drift reference taken, with A/C on / off')
    K.fuzz('B14', 0x55062, {0x8E98: ('b', [0, 1, 2]), 0x8BEC: ('b', B), 0x346C: ('w', [(n << 16) | (n ^ 0xFFFF) for n in (0, 99, 100, 101, 5000)]), 0x3470: ('h', [P(0), P(1)]), 0x3464: ('f', (-1., 1.)), 0x345C: ('f', (0., 2.))},
           lambda x: {0x3470: P(1) if x[0x8E98] and not x[0x8BEC] and x[0x346C] >> 16 > 100 else None}, 300, stubs=(0xBDBCC,), text='[3470] = minimum idle air learned at least once, set at key-off')
    def warm(x):
        if x[0x8BF0] + 1 < 250: return {0x8BD8: ('f', x[0x8BD8])}
        v = tab(0xAEF3C)(x[0x65FC]); b = 100. if x[0x6350] < 80 else v + (max(x[0x8BDC], 100.) if x[0x65FC] >= 50 else x[0x8BDC])
        return {0x8BD8: ('f', tab(0xAEF48)(min(max(b, 0.), 170.)))}
    K.fuzz('B15', 0x552CE, {0x8BF0: ('h', [100, 249, 300]), 0x65FC: ('f', (0., 130.)), 0x6350: ('f', (60., 100.)), 0x8BDC: ('f', (0., 170.)), 0x8BD8: ('f', [0., .1])}, warm, 400, text='[8BD8] = small air correction by the speed history [8BDC]')
    # --- C: air taken off on an automatic, torque cap
    K.fuzz('C1', 0x55896, {0x8C41: ('b', B), 0x8C42: ('b', B)}, lambda x: {0x8C44: int(x[0x8C41] == 1 or x[0x8C42] == 0)}, 40, text='[8C44] = air is being taken off, or not yet given back')
    def there(x):
        same = abs(x[0x8C20] - x[0x8C24]) < 0.00458
        return {0x8C42: 0 if x[0x8C41] else 1 if same else None, 0x8C43: 0 if not x[0x8C41] else 1 if same else None}
    K.fuzz('C2', 0x55856, {0x8C41: ('b', B), 0x8C42: ('b', B), 0x8C43: ('b', B), 0x8C20: ('f', [0., 1., 1.5]), 0x8C24: ('f', [0., 1., 1.5])}, there, 200, text='[8C42] = all given back, [8C43] = fully taken off')
    t8 = tab(0xAF014)
    def parts(x):
        if not x[0x8C41]: return {a: ('f', 0.) for a in (0x8C28, 0x8C2C, 0x8C30)}
        d = x[0x6624] - x[0x895C]; i = x[0x8C30]
        if abs(x[0x8C24] - x[0x8C20]) <= 1 and abs(d) > .2: i += .002 if d > 0 else -.002
        return {0x8C28: ('f', t8(x[0x6350])), 0x8C30: i}
    K.fuzz('C3', 0x558AC, {0x8C41: ('b', B), 0x6624: ('f', (600., 1200.)), 0x895C: ('f', [750., 900.]), 0x6350: ('f', (-20., 100.)), 0x8C30: ('f', (-1., 1.)), 0x8C24: ('f', [0., 2.]), 0x8C20: ('f', [0., .5])}, parts, 400, text='[8C28] base by coolant, [8C30] integral of rpm over target')
    t2 = D.read_table(K.rom, 0xAF11C); ax = t2['axes']; gx, gy = list(ax.values()); flat = t2['values']
    def grid(x, g):
        i, j = gx.index(x[0x6350]), gy.index(x[0x6624] - 1000.); return (abs(g(0x8C2C, 'f') - flat[j][i]) < 1e-4, round(g(0x8C2C, 'f'), 3))
    after('C4', 0x558AC, {0x8C41: ('b', [1]), 0x895C: ('f', [1000.]), 0x6350: ('f', list(gx)), 0x6624: ('f', [1000. + v for v in gy])}, grid, 200, '[8C2C] = table by coolant and rpm over target')
    K.fuzz('C5', 0x559D8, {0x5FB5: ('b', B)}, lambda x: {0x8C54: int(x[0x5FB5] == 1)}, 20, text='[8C54] = [5FB5]')
    K.fuzz('C6', 0x55A3C, {0x5F60: ('f', (0., 408.)), 0x5D90: ('f', (28., 54.)), 0x6364: ('f', (-20., 80.))}, lambda x: {0x8C5C: ('f', x[0x5F60] - x[0x5D90])}, 200, text='[8C5C] = asked torque less [5D90]')
    def pi(x):
        if x[0x8C78] or (x[0x5F94] == 1 and x[0x8C79] == 0): return {0x8C64: 0., 0x8C60: ('f', 0.)}
        e, i = x[0x8C6C], x[0x8C64]
        return {0x8C64: max(-150., min(150., i + (-.6 if e < 0 else .6))) if e < 0 or e >= 3 else i}
    K.fuzz('C7', 0x55A74, {0x8C78: ('b', [0, 0, 1]), 0x5F94: ('b', B), 0x8C79: ('b', B), 0x8C6C: ('f', (-20., 20.)), 0x8C64: ('f', (-151., 151.))}, pi, 400, text='[8C64] = integral part of the torque cap')
    K.fuzz('C8', 0x55B24, {0x8C78: ('b', B), 0x8C70: ('f', (-20., 30.))}, lambda x: {0x8C78: 0 if x[0x8C70] < 0 else 1 if x[0x8C70] > 10.4 else None}, 200, text='[8C78] = asked torque is dropping fast')
    K.fuzz('C9', 0x55B48, {0x5F60: ('f', (0., 408.)), 0x8C74: ('f', (0., 408.)), 0x8C7A: ('b', B)}, lambda x: {0x8C70: ('f', x[0x8C74] - x[0x5F60] if x[0x8C7A] else 0.), 0x8C74: x[0x5F60]}, 200, text='[8C70] = fall of the asked torque in one pass')
    # --- D: throttle at key-on and key-off
    K.fuzz('D1', 0x563D8, {0x8CA1: ('b', B), 0x8C9C: ('h', [0, 445, 446, 500])}, lambda x: {0x8CA8: int(x[0x8CA1] == 0 and x[0x8C9C] < 446)}, 60, stubs=IRQ, text='[8CA8] = throttle motor supply asked on')
    K.fuzz('D2', 0x55F18, {0x8CA8: ('b', B)}, lambda x: {0x8CA8: 0}, 10, stubs=IRQ, text='[8CA8] = 0 at start')
    def phase(x):
        k, off, on, ok, rpm, v = x[0x65A9], x[0x8C9A], x[0x8C98], x[0x8CA9], x[0x6624], x[0x63B0]
        turn = 1 if rpm >= 300 else 0 if rpm < 200 else x[0x8CCC]
        va = 1 if v >= 6.2 else 0 if v < 6.0 else x[0x8CCA]; vb = 1 if v >= 6.2 else 0 if v < 6.0 else x[0x8CCB]
        r = [0, 0, 0, 0]; how = None; stopped = x[0x65F6] == 1
        if (not k and off > 1875) or x[0x973C] or not (x[0x62A8] or x[0x62A9] or x[0x2170]): r[0] = 1
        elif not k and off < 375 and (not stopped if rpm < 100 else True if rpm < 8100 else not stopped) and ok and not x[0x2130]: r[1] = 1
        elif not turn and va and ok and not k and off < 625 and x[0x8CA0] and not x[0x2130]: r[2], how = 1, 0
        elif not turn and va and ok and k and on < 625 and not x[0x212C]: r[2], how = 1, 1
        elif vb and ((k and not x[0x3474] and (x[0x212E] or on >= 625) and not turn and on <= 1850) or (not k and ((x[0x2130] and x[0x8CA0]) or off >= 625))): r[3] = 1
        return {0x8CA1: r[0], 0x8CA2: r[1], 0x8CA3: r[2], 0x8CA4: r[3], 0x8CCC: turn, 0x8CA7: how}
    K.fuzz('D3', 0x5604E, {0x65A9: ('b', B), 0x8C9A: ('h', [0, 300, 400, 620, 700, 1900]), 0x8C98: ('h', [0, 600, 700, 1900]), 0x8CA9: ('b', [0, 1, 1]), 0x2130: ('b', B), 0x212E: ('b', B), 0x212C: ('b', B), 0x366E: ('b', B), 0x65C2: ('b', B), 0x8CA0: ('b', B), 0x3474: ('b', B),
           0x973C: ('b', [0, 0, 0, 1]), 0x62A8: ('b', [0, 1, 1]), 0x62A9: ('b', B), 0x2170: ('b', B), 0x65F6: ('b', B), 0x6624: ('f', (0., 500.)), 0x63B0: ('f', (5.5, 7.)), 0x8CCA: ('b', B), 0x8CCB: ('b', B), 0x8CCC: ('b', B), 0x8CA7: ('b', B)}, phase, 2500,
           text='[8CA2] plate held while the engine stops, [8CA3] closed stop being learned, [8CA4] spring test, [8CCC] engine turning, [8CA7] which learning')
    H = [30., 30.1, 30.3, 30.7, 31.]
    def steady(x):
        d = abs(x[0x6228] - x[0x8CBC]); ok = x[0x8CA3] and abs(x[0x8D4C]) >= 95 and ((d <= .8 and not x[0x212C]) or (d <= .2441 and x[0x212C]))
        return {0x8CAE: int((x[0x8CC8] + 1 if ok else 0) >= 10)}
    K.fuzz('D4', 0x5668E, {0x8CA3: ('b', [0, 1, 1]), 0x8D4C: ('f', (-110., 110.)), 0x6228: ('f', H), 0x8CBC: ('f', H), 0x212C: ('b', B), 0x8CC8: ('h', [0, 8, 9, 20])}, steady, 500, text='[8CAE] = motor pushing at 95 % or more and plate still for 10 passes: it is on the closed stop')
    def spring(x):
        n, o = x[0x8C9C], x[0x8CF8]; st = 1. if o > 18.111 else .25
        return {0x8CF8: 7. if n < 50 else x[0x6228] - x[0x20F4] if n == 50 else min(o + st, 40.) if n <= 225 else (max(o - .6, x[0x2150] - x[0x20F4]) if x[0xA5DF] else 10.) if n < 425 else 45. if x[0x6AD5] else o}
    K.fuzz('D5', 0x56BB8, {0x8C9C: ('h', [0, 49, 50, 51, 225, 226, 424, 425, 440]), 0x8CF8: ('f', (5., 45.)), 0x6228: ('f', (10., 30.)), 0x20F4: ('f', [10.38]), 0x2150: ('f', [22.]), 0xA5DF: ('b', B), 0x6AD5: ('b', B)}, spring, 500, text='[8CF8] = opening asked by the key-off spring test')
    # --- E: throttle motor error
    w = [u(v) for v in range(-3200, 3200, 37)]; pair = [(u(v) << 16) | u(~v) for v in range(-9000, 9000, 211)]
    K.fuzz('E1', 0x5755A, {0x8D63: ('b', B), 0x8D66: ('b', B), 0x8D65: ('b', B), 0x8D48: ('w', pair), 0x8D30: ('h', w)}, lambda x: {0x8D32: ('h', 0 if (x[0x8D63], x[0x8D66], x[0x8D65]) == (0, 1, 0) else u(clip(s16(x[0x8D48] >> 16) + s16(x[0x8D30]))))}, text='[8D32] = integral plus kick')
    K.fuzz('E2', 0x579B4, {0x8D63: ('b', B)}, lambda x: {0x8D63: 0}, 20, stubs=(0x317C, 0x3190), text='[8D63] = 0 with each new target sample')
    K.fuzz('E3', 0x5763E, {0x8D63: ('b', B), 0x8D48: ('w', pair)}, lambda x: {0x8D63: 1}, 20, text='[8D63] = 1 once the integral has used it')
    K.fuzz('E4', 0x56F40, {0x624C: ('b', B), 0x8D5E: ('h', (500, 3000)), 0x624A: ('h', (500, 3000)), 0x8D62: ('b', [0, 11, 254, 255])}, lambda x: (lambda t: {0x8D3C: ('h', t), 0x8D62: 0 if abs(t - x[0x624A]) > 16 else min(x[0x8D62] + 1, 255)})(x[0x8D5E] if x[0x624C] else (x[0x8D5E] + 2) & ~3), 300, text='[8D62] = passes within 16 counts of the target')
    near = [1000, 1004, 1008, 1016, 1020, 1200]
    K.fuzz('E5', 0x56F40, {0x624C: ('b', [1]), 0x8D5E: ('h', near), 0x624A: ('h', near), 0x8D62: ('b', [0, 11, 254, 255])}, lambda x: {0x8D62: 0 if abs(x[0x8D5E] - x[0x624A]) > 16 else min(x[0x8D62] + 1, 255)}, 200, text='[8D62], close to the target')
    after('E6', 0x56FB0, {0x8D3C: ('h', (500, 3000)), 0x624A: ('h', (500, 3000)), 0x8D14: ('h', [0, 10, 16, 17, u(-16), u(-17), 900]), 0x8D62: ('b', [0, 11, 12, 255]), 0x8D18: ('h', [0]), 0x8D48: ('w', pair), 0x8D2C: ('h', [0, 50])},
          lambda x, g: (s16(g(0x8D1C, 'h')) == clip(x[0x8D3C] - s16(g(0x8D16, 'h'))) and g(0x8D50) == int(not (abs(s16(x[0x8D14])) <= 16 and x[0x8D62] > 11)) and s16(g(0x8D38, 'h')) == clip(sum(s16(g(a, 'h')) for a in (0x8D28, 0x8D34, 0x8D36))), g(0x8D50), s16(g(0x8D38, 'h'))), 400,
          '[8D1C] = target less looked-ahead position, [8D50] = plate still moving, [8D38] = sum of the parts')
    K.same('F1', [(0x508AA, 0x50A24), (0x50A5A, 0x50DAA), (0x50E0C, 0x513BA), (0x51558, 0x51722), (0x52084, 0x5260E), (0x52644, 0x52E62), (0x530B8, 0x53B00), (0x55562, 0x55958), (0x55A02, 0x55B6C), (0x5604E, 0x56220), (0x5668E, 0x57018)])
    K.done()
