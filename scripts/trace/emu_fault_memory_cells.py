#!/usr/bin/env python3
"""Item 808 (plan row 608): cells written by 0x024100..0x02DFFF: outside pressure estimate, air pump, purge, self-tests, cold start checks, memory chip saving.
   python3 scripts/trace/emu_fault_memory_cells.py [section letters]   no letters = all sections"""
import sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P, tab
import emu_idle_cells as M
K = Kit(808); M.K = K; c = K.cal; B = [0, 1]; U8 = ('b', (0, 255))
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz, after = only(K.fuzz), only(M.after)
up = lambda v: min(v + 1, 65535)
up8 = lambda v: min(v + 1, 255)
hyst = lambda on, off, old: 1 if on else 0 if off else old
ok = lambda w: (w >> 8) ^ (w & 255) == 255
def odds(p): return [0] * (p - 1) + [1]
def near(a, b): return abs(a - b) <= 1e-3 + 1e-5 * abs(b)
KEPT = ('h', [P(0), P(0), P(1)])


if __name__ == '__main__':
    # --- A: outside pressure and its backup estimate
    K.fuzz('A1', 0x24CF8, {0x61F4: U8, 0x2210: ('f', (400., 800.)), 0x2208: ('f', (400., 800.))}, lambda x: {0x689C: ('f', 0 if x[0x61F4] & 1 else x[0x2208]), 0x6898: ('f', 0 if x[0x61F4] & 1 else x[0x2210])}, 200, text='[689C] = kept value [2208], as [6898] = [2210]')
    def still(x):
        n = up(x[0x68BC]) if x[0x65F6] == 1 else 0
        return {0x68B4: int(x[0x2248] >> 8 == 1 or n >= 625 and x[0x65F6] == 1), 0x2248: P(0)}
    K.fuzz('A2', 0x24E7C, {0x65F6: ('b', B), 0x68BC: ('h', [0, 623, 624, 625, 65535]), 0x2248: KEPT}, still, 200, text='[68B4] = engine stopped for 625 passes, or the first pass after [2248] was set')
    def wot(x, g):
        drop, need = g(0x68A4, 'f'), g(0x68AC, 'f')
        on = x[0x6350] > -30 and 1000 < x[0x6624] < 6500 and x[0x62DC] > need and not x[0x972E] and x[0x2240] - (x[0x620C] + drop) <= 50
        n = up(x[0x68C2]) if on else 0
        return g(0x68B5) == int(on and n >= 63), g(0x68B5)
    after('A3', 0x24EE8, {0x6350: ('f', [-40., 20., 80., 80.]), 0x6624: ('f', (800., 6800.)), 0x62DC: ('f', (10., 85.)), 0x972E: ('b', odds(8)), 0x2240: ('f', (600., 760.)), 0x620C: ('f', (500., 760.)), 0x68C2: ('h', [0, 61, 62, 63, 200])}, wot, 900, '[68B5] = plate wide open for 63 passes, 1000 to 6500 rpm')
    K.fuzz('A4', 0x24F9C, {0x68B0: ('f', (150., 250.)), 0x972E: ('b', B)}, lambda x: {0x68B6: int(x[0x68B0] >= 200 and not x[0x972E])}, 200, text='[68B6] = 200 m driven this way')
    K.fuzz('A5', 0x2505C, {0x68B0: ('f', (0., 220.)), 0x65F6: ('b', odds(6)), 0x68B5: ('b', odds(6)), 0x68B7: ('b', B), 0x68B8: ('b', B), 0x65FC: ('f', (0., 150.))},
           lambda x: {0x68B0: 0 if x[0x68B0] >= 200 or x[0x65F6] or x[0x68B5] else x[0x68B0] + x[0x65FC] / 225 * (x[0x68B7] or x[0x68B8])}, 400, text='[68B0] = metres: speed / 3.6 x 0.016 s per pass')
    K.fuzz('A6', 0x250AA, {0x7CB7: ('b', B), 0x68BE: ('h', [0, 623, 624, 65535]), 0x2240: ('f', (700., 760.))}, lambda x: {0x68B7: int(x[0x7CB7] and up(x[0x68BE]) >= 625 and x[0x2240] <= 733)}, 200, text='[68B7] = overrun cut for 625 passes, estimate not over 733')
    def coast(x):
        v = int(x[0x65FC] + .5); n = up(x[0x68C0]) if x[0x68C4] else 0
        now = 5 <= x[0x65FC] <= 80 and x[0x6254] == 1 and 2 <= x[0x6810] <= 5 and v >= x[0x68BA]
        return {0x68C4: int(now), 0x68B8: int(x[0x2240] <= 733 and now and n >= 188), 0x68BA: v}
    K.fuzz('A7', 0x250FC, {0x65FC: ('f', (0., 90.)), 0x65BE: ('b', B), 0x6810: ('b', (1, 6)), 0x68C4: ('b', [1, 1, 0]), 0x68C0: ('h', [0, 186, 187, 300]), 0x6254: ('b', [1, 1, 1, 0]), 0x68BA: ('h', (0, 60)), 0x2240: ('f', (700., 750.))}, coast, 900,
           text='[68B8] = throttle closed in gear 2 to 5 at 5 to 80 km/h and the speed does not fall, 188 passes: downhill')
    # --- B: secondary air pump
    K.fuzz('B1', 0x2527A, {0x68EE: ('b', [0])}, lambda x: {0x68EE: 1}, 5, text='[68EE] = 1 at start')
    K.fuzz('B2', 0x25818, {0x68EE: ('b', B), 0x225C: KEPT, 0x224C: ('f', (100., 180.))}, lambda x: {0x68EE: 0 if x[0x225C] >> 8 == 1 and x[0x224C] > 140 else None}, 200, text='[68EE] = 0 once the learned pressure rise is over 140')
    def rise(x):
        run = not x[0x8E7E] and x[0x8E46] == 1 and x[0x8E68] == 1 and x[0x68E8] > 15
        second = x[0x225C] >> 8 and x[0x8E69] == 1
        return {0x68ED: 1 if run and second else None, 0x68EC: 1 if run and not second else None}
    K.fuzz('B3', 0x2538C, {0x8E7E: ('b', odds(5)), 0x8E46: ('b', [1, 1, 1, 0]), 0x8E68: ('b', [1, 1, 1, 0]), 0x8E69: ('b', B), 0x68E8: ('h', [0, 15, 16, 20]), 0x68EA: ('h', [16]), 0x68CC: ('f', [3000.]), 0x225C: KEPT, 0x68EF: ('b', B), 0x68EC: ('b', [0]), 0x68ED: ('b', [0]), 0x68F0: ('f', [1.]), 0x68F4: ('f', [1.]), 0x68F8: ('f', [1.])}, rise, 600,
           text='[68EC] / [68ED] = pump pressure test finished: normal start / start with [8E69] = 1')
    def warm(x, g):
        n = x[0x691C]
        if x[0x726C] == 1: n = 0
        elif x[0x6254] == 1 or x[0x65FC] < 10: n = min(n + 1, 1024)
        else: n = max(n - g(0x6924, 'h'), 0)
        return g(0x691C, 'h') == n and g(0x691E) == int(n == 0 and x[0x67EC] > 7500), g(0x691E)
    after('B4', 0x258DE, {0x65FC: ('f', (0., 150.)), 0x67EC: ('h', [0, 7500, 7501, 30000]), 0x6254: ('b', [0, 0, 1]), 0x726C: ('b', odds(6)), 0x691C: ('h', [0, 1, 2, 3, 500, 1023, 1024])}, warm, 600, '[691E] = heat from standing is blown away: counter at 0 and 7500 passes since the start')
    # --- C: the unused starter block and warm-up flags
    def pin(x):
        r = x[0x69D2] == 1 or x[0x69E0] > 0; run = not x[0x8E98] and x[0x726C] == 1
        return {0x69D3: 0 if not run else 1 if x[0x69D1] == 1 and r else None, 0x69D4: int(r)}
    K.fuzz('C1', 0x264A0, {0x69D1: ('b', B), 0x69D2: ('b', B), 0x69E0: ('h', [0, 0, 1, 250]), 0x69D3: ('b', B), 0x8E98: ('b', odds(4)), 0x726C: ('b', [1, 1, 0])}, pin, 400, text='[69D3], [69D4] follow [69D2] and its hold time')
    K.fuzz('C2', 0x264A0, {0x69D1: ('b', B), 0x69D2: ('b', [0]), 0x69E0: ('h', [0]), 0x69D3: ('b', [0]), 0x8E98: ('b', B), 0x726C: ('b', B)}, lambda x: {0x69D3: 0, 0x69D4: 0}, 50, text='as shipped ([69D2] is only ever 0): both stay 0')
    K.fuzz('C3', 0x26512, {0x63C4: ('f', (0., 400.)), 0x69CC: ('f', [0.]), 0x69D7: ('b', B)}, lambda x: {0x69CC: ('f', 0.)}, 100, text='[69CC] stays 0: both step tables are 0')
    K.fuzz('C4', 0x26634, {a: ('b', [0]) for a in range(0x69E4, 0x69E8)}, lambda x: {a: 1 for a in x}, 3, text='[69E4]..[69E7] = 1 at start')
    for s, e_, t, q in (('C5', 0x26650, 0xAAF48, (0x69E4, 0x69E5)), ('C6', 0x26698, 0xAAF5C, (0x69E6, 0x69E7))):
        f = tab(t) if not WANT or 'C' in WANT else None
        K.fuzz(s, e_, {0x6354: ('f', (-45., 110.)), 0x6350: ('f', (40., 90.)), 0x63D4: ('f', (0., 1400.)), q[0]: ('b', B), q[1]: ('b', B)},
               lambda x, f=f, q=q: {a: 0 if x[0x6350] > lim or f(x[0x6354]) <= x[0x63D4] else None for a, lim in zip(q, (70, 60))}, 400, text=f'[{q[0]:04X}] until 70 C, [{q[1]:04X}] until 60 C, or enough air since the start')
    # --- D: fuel tank vapour (purge)
    K.fuzz('D1', 0x26842, {0x6898: ('f', [760.]), 0x620C: ('f', (280., 780.)), 0x6624: ('f', (700., 6000.)), 0x7912: ('b', B), 0x6A4D: ('b', B), 0x6A4E: ('b', B), 0x6A51: ('b', B)},
           lambda x: (lambda v: {0x6A4D: hyst(v >= 20, v < 10, x[0x6A4D]), 0x6A4E: hyst(v <= 440, v > 450, x[0x6A4E]), 0x6A51: 1 if x[0x7912] else None})(x[0x6898] - x[0x620C]), 500, text='[6A4D] vacuum 20 or more (off under 10), [6A4E] vacuum 440 or less (off over 450), [6A51] latch of [7912]')
    K.fuzz('D2', 0x26FA8, {0x6A52: U8, 0x6364: ('f', (-60., 0.)), 0x620C: ('f', [500.])}, lambda x: {0x6A52: x[0x6A52] & 0xDF | (0x20 if x[0x6364] >= -40 else 0)}, 200, stubs={0x2782C: 0}, text='[6A52] bit 5 = intake air -40 C or more')
    def b7(x):
        both = x[0x7448] == 1 and x[0x7453] == 1; n = 0 if both else up8(x[0x6A47])
        return {0x6A52: x[0x6A52] & 0x7F | (0x80 if both or x[0x6A29] & 16 and n <= 7 else 0)}
    K.fuzz('D3', 0x2760C, {0x6A52: U8, 0x7448: ('b', B), 0x7453: ('b', B), 0x6A29: ('b', [0, 16, 0x90]), 0x6A47: ('b', [0, 6, 7, 255])}, b7, 400, text='[6A52] bit 7 = closed loop [7448] and [7453], or lost for 7 passes or less')
    K.fuzz('D4', 0x268AE, {0x6A52: U8, 0x6624: ('f', (0., 12000.))}, lambda x: {0x6A52: x[0x6A52] & 0xF3 | 8 | (4 if x[0x6624] < 10000 else x[0x6A52] & 4 if x[0x6624] < 11000 else 0)}, 300, text='[6A52] bit 3 always, bit 2 = rpm under 11000')
    def share(x, g):
        top, want = g(0x6A10, 'f'), g(0x6A0C, 'f')
        v = 0 if abs(want) < .004578 else top if abs(x[0x69F8]) < .004578 else max(0., min(top, want / x[0x69F8]))
        return near(g(0x6A08, 'f'), v), round(v, 2)
    after('D5', 0x27032, {0x6898: ('f', (600., 760.)), 0x6624: ('f', (700., 6000.)), 0x62F8: ('f', (0., 40.)), 0x6254: ('b', B), 0x5BE2: ('b', B), 0x69F8: ('f', [0., 2., 4., 20., 100.]), 0x6A18: ('f', [0., 20., 100., 400.]), 0x6A53: ('b', [0, 128]), 0x6A52: ('b', [0, 32])}, share, 400,
          '[6A08] = vapour share of the air: table(vacuum) / airflow, limited to [6A10]')
    K.fuzz('D6', 0x2767E, {0xA56A: ('b', B), 0xACE6: ('b', B), 0x6A40: ('h', (0, 65535)), 0x6A42: ('h', (0, 65535))}, lambda x: {0x6A40: 0 if x[0xA56A] else up(x[0x6A40]), 0x6A42: 0 if x[0xACE6] else up(x[0x6A42])}, 200, text='[6A40], [6A42] = passes since the two vapour tests')
    K.fuzz('D7', 0x276FC, {0x7952: ('b', B), 0x6A28: ('b', odds(4)), 0x6A29: ('b', [0, 128]), 0x69F0: ('f', [0., .1]), 0x6A24: ('h', (0, 200))}, lambda x: {0x6A24: 0 if x[0x6A28] == 1 else up(x[0x6A24]) if x[0x6A29] & 128 and x[0x69F0] and x[0x7952] else None}, 300, text='[6A24] counts only while [7952] = 1, which cannot happen (item 800)')
    K.fuzz('D8', 0x27750, {0x6A24: ('h', [0, 93, 94, 200]), 0x7D68: ('f', (-1., 1.))}, lambda x: {0x6A28: int(x[0x6A24] >= 94 and x[0x7D68] < 0)}, 200, text='[6A28] = 94 such passes and learned fuel negative')
    def valve(req, base, force):
        def f(x):
            t = 1 if x[0x96A8] == 1 else 2 if x[0x96A9] == 1 else 0
            out, done, st = x[base], x[base + 1] if t == 2 else 0, x[base + 2]
            if not x[0x8E98] and t == 1 and req(x):
                if st == 1 and x[base + 3] + 1 < 12: return {base: out}
                return {base: 0 if st == 1 and out == 1 else 1}
            if not x[0x8E98] and t == 2 and not done:
                if st == 2 and x[base + 4] + 1 < 23: return {base: out}
                return {base: 1 if st != 2 else 0 if out == 1 else out}
            return {base: int(not x[0x8E98] and force(x))}
        return f
    V = lambda b_: {0x96A8: ('b', [0, 0, 1]), 0x96A9: ('b', B), 0x8E98: ('b', odds(5)), b_: ('b', B), b_ + 1: ('b', odds(3)), b_ + 2: ('b', [0, 1, 2, 3]), b_ + 3: ('b', [0, 10, 11]), b_ + 4: ('b', [0, 21, 22])}
    K.fuzz('D9', 0x2796C, {**V(0x6A54), 0x8F1D: U8, 0xA56C: ('b', B), 0xACE0: ('b', B)}, valve(lambda x: x[0x8F1D] & 2, 0x6A54, lambda x: x[0xA56C] == 1 or x[0xACE0] == 1), 600, stubs=M.IRQ, text='[6A54] = vent valve output: a leak test asks for it, or a scan tool test pulses it')
    K.fuzz('D10', 0x27AB8, {**V(0x6A5C), 0x8F21: U8, 0x6898: ('f', [760.]), 0x620C: ('f', (700., 900.))}, valve(lambda x: x[0x8F21] & 32, 0x6A5C, lambda x: x[0x620C] - 760 >= 50), 600, stubs=M.IRQ, text='[6A5C] = output on at 50 mmHg of boost, or a scan tool test pulses it')
    # --- E: self-test of the A/D converter
    K.fuzz('E1', 0x27C20, {0x366C: ('b', B), 0x2338: KEPT, 0x233A: KEPT, 0x233C: KEPT, 0x8DE8: ('f', [2.6])}, lambda x: (lambda z: {0x2338: P(z(0x2338)), 0x233A: P(z(0x233A)), 0x6A96: z(0x2338), 0x6A97: z(0x233A), 0x6A98: z(0x233C)})(lambda a: 0 if x[0x366C] == 1 else x[a] >> 8), 100,
           text='start: faults cleared after a completed key-off, copies [6A96] [6A97] [6A98] loaded')
    K.fuzz('E2', 0x27CCE, {0x6A96: ('b', B), 0x6A97: ('b', B), 0x6A98: ('b', B)}, lambda x: {0x2338: ('h', P(x[0x6A96])), 0x233A: ('h', P(x[0x6A97])), 0x233C: ('h', P(x[0x6A98]))}, 40, text='the copies are written back')
    BADK = ('h', [P(0), P(0), P(1), 0x1234])
    def level(x):
        w = x[0x2338] if ok(x[0x2338]) else P(x[0x6A96]); off = abs(x[0x8DE8] - 2.6247) > .078125; on = x[0x6A84] == 1
        if on and off and x[0x6A8C] >= 25: w = P(1)
        return {0x2338: w, 0x6A96: w >> 8, 0x6A85: 1 if on and not off and x[0x6A8E] >= 250 else None}
    K.fuzz('E3', 0x27D86, {0x2338: BADK, 0x6A96: ('b', B), 0x6A84: ('b', [1, 1, 0]), 0x8DE8: ('f', (2.4, 2.8)), 0x6A8C: ('h', [0, 24, 25]), 0x6A8E: ('h', [0, 249, 250]), 0x6A85: ('b', B)}, level, 600, text='[2338] = reference not at 2.625 V for 26 looks; [6A85] = good for 251 looks')
    def steady(x, g):
        w = x[0x233A] if ok(x[0x233A]) else P(x[0x6A97]); good = x[0x6A86]
        if x[0x6A84] == 1:
            run = g(0x6A88, 'f')
            if run < 0: w = P(1) if x[0x6A92] >= 25 else w
            elif abs(g(0x6A64, 'f') - run) > .0292969: w = P(1) if x[0x6A90] >= 25 else w
            elif x[0x6A94] >= 25: good = 1
        return g(0x233A, 'h') == w and g(0x6A97) == w >> 8 and g(0x6A86) == good, w >> 8, good
    V4 = ('f', [2.6, 2.61, 2.62, 2.62, 2.7])
    after('E4', 0x27E34, {0x233A: BADK, 0x6A97: ('b', B), 0x6A84: ('b', [1, 1, 1, 0]), 0x8DE8: V4, 0x6A64: V4, 0x6A68: V4, 0x6A6C: V4, 0x6A70: V4, 0x6A74: ('f', [-1., 2.62]), 0x6A90: ('h', [0, 24, 25]), 0x6A92: ('h', [0, 24, 25]), 0x6A94: ('h', [0, 24, 25]), 0x6A86: ('b', B)}, steady, 900,
          '[233A] = reference jumps for 26 looks; [6A86] = steady for 26 looks')
    def sumup(x):
        w = x[0x233C] if ok(x[0x233C]) else P(x[0x6A98]); f = x[0x2338] >> 8 == 1 or x[0x233A] >> 8 == 1
        return {0x6A98: 1 if f else w >> 8, 0x6A87: 1 if not f and x[0x6A85] and x[0x6A86] else None}
    K.fuzz('E5', 0x280CC, {0x2338: KEPT, 0x233A: KEPT, 0x233C: BADK, 0x6A98: ('b', B), 0x6A85: ('b', B), 0x6A86: ('b', B), 0x6A87: ('b', B)}, sumup, 300, text='[6A98] = copy of fault P060B; [6A87] = both parts passed')
    # --- F: throttle and second-chip tests
    step = ('h', [0, 424, 425, 426, 427, 445, 446, 1210, 1211])
    K.fuzz('F1', 0x29C5A, {0x8CAB: ('b', [1, 1, 0]), 0x8D54: ('b', [1, 1, 0]), 0x6ABA: ('h', [0, 2, 3, 9]), 0x8C9C: step}, lambda x: {0x6AB4: int(x[0x8CAB] and x[0x8D54] and x[0x6ABA] >= 3 and not 425 <= x[0x8C9C] < 446)}, 400, text='[6AB4] = motor feedback test may run')
    K5 = (0x2564, 0x2566, 0x2568, 0x256A, 0x256C, 0x256E)
    K.fuzz('F2', 0x29D68, {0x366C: ('b', B), **{a: KEPT for a in K5}}, lambda x: {a: P(0) if x[0x366C] == 1 and a in (0x2564, 0x256A, 0x256E) else None for a in K5}, 150, text='start: [2564] [256A] [256E] cleared after a completed key-off, the other three kept')
    K.fuzz('F3', 0x29DD6, {0x6B17 + i: ('b', B) for i in range(6)}, lambda x: {a: ('h', P(x[0x6B17 + i])) for i, a in enumerate(K5)}, 60, text='the six copies are written back')
    K.fuzz('F4', 0x29EF0, {0x8CAC: ('b', [0, 1, 2])}, lambda x: {0x6AD3: int(x[0x8CAC] == 1)}, 20, text='[6AD3] = [8CAC] is 1')
    def alive(x):
        w = x[0x2564] if ok(x[0x2564]) else P(x[0x6B17]); same = x[0x8342] == x[0x6B0C]
        return {0x2564: P(1) if x[0x6AD3] == 1 and same and up(x[0x6AC4]) >= 25 else w}
    K.fuzz('F5', 0x29EFE, {0x2564: BADK, 0x6B17: ('b', B), 0x6AD3: ('b', [1, 1, 0]), 0x8342: ('b', [3, 4]), 0x6B0C: ('b', [3, 4]), 0x6AC4: ('h', [0, 23, 24, 25])}, alive, 400, text='[2564] = the counter of the second chip stands still for 25 looks')
    K.fuzz('F6', 0x2A000, {0x8CAC: ('b', [1, 1, 0]), 0x9734: ('b', odds(5)), 0x233C: KEPT, 0x8C9C: step, 0x65A2: ('b', [1, 1, 0])}, lambda x: {0x6AD4: int(x[0x8CAC] and not x[0x9734] and not x[0x233C] >> 8 and 427 <= x[0x8C9C] < 446 and x[0x65A2])}, 500, text='[6AD4] = key-off steps 427 to 445')
    def cut(x):
        w = x[0x2566] if ok(x[0x2566]) else P(x[0x6B18]); on = x[0x6AD5] == 1 and not x[0x8D04]; moved = x[0x6228] - x[0x6AC0] >= 2
        good = on and not moved and x[0x6ADE] >= 10
        return {0x2566: P(1) if on and moved and x[0x6ADC] >= 3 else P(0) if good else w, 0x6ACE: 1 if good else None}
    K.fuzz('F7', 0x2A0C0, {0x2566: BADK, 0x6B18: ('b', B), 0x6AD5: ('b', [1, 1, 0]), 0x8D04: ('b', odds(4)), 0x6228: ('f', (10., 15.)), 0x6AC0: ('f', [10.]), 0x6ADC: ('h', [0, 2, 3]), 0x6ADE: ('h', [0, 9, 10]), 0x6ACE: ('b', B)}, cut, 500, text='[2566] = plate moved 2 or more with the motor cut; [6ACE] = passed')
    K.fuzz('F8', 0x2A182, {0x8CAC: ('b', [1, 1, 0]), 0x8C9C: step, 0x8D04: ('b', [1, 1, 0])}, lambda x: {0x6ACC: int(x[0x8CAC] and 446 <= x[0x8C9C] < 1211 and x[0x8D04])}, 300, text='[6ACC] = key-off steps 446 to 1210 with the driver off')
    def ten(x):
        if not x[0x6ACC]: return {0x6ACA: 0, 0x6ACB: 0, 0x6AD7: 0}
        st, n, t, cur, w, done = x[0x6ACA], x[0x6ACB], x[0x6AC8], x[0x6AE1], x[0x2568], None
        if not x[0x65A2] and st == 0: st, n, t = 1, 0, 0
        mark = 0
        if cur < 10 and st == cur + 1:
            if t >= 38:
                n += 1
                if n >= 2: mark, n, st = 1, 0, cur + 2
            elif t >= 22 and not x[0x6B1E] and x[0x65A2] == 1: n, st = 0, cur + 2
        if mark: w = P(1)
        elif st == 11: w, done = P(0), 1
        return {0x6ACA: st, 0x6ACB: n, 0x6AD7: int(n != x[0x6AE3]), 0x2568: w, 0x6ACF: done}
    K.fuzz('F9', 0x2A1BC, {0x6ACC: ('b', [1] * 5 + [0]), 0x65A2: ('b', B), 0x2568: KEPT, 0x6ACA: ('b', (0, 11)), 0x6ACB: ('b', B), 0x6AC8: ('h', [0, 21, 22, 37, 38]), 0x6AE1: ('b', (0, 10)), 0x6AE2: ('b', (0, 11)), 0x6AE3: ('b', B), 0x6B1E: ('b', B), 0x6ACF: ('b', B)}, ten, 3000,
           text='[6ACA] step 1..11, [6ACB] tries in this step, [6AD7] try count changed, [2568] a step failed twice, [6ACF] all ten passed')
    K.fuzz('F10', 0x2A3D2, {0x256A: BADK, 0x256C: BADK, 0x6B1A: ('b', B), 0x6B1B: ('b', B)}, lambda x: {a: x[a] if ok(x[a]) else P(x[b_]) for a, b_ in ((0x256A, 0x6B1A), (0x256C, 0x6B1B))}, 200, text='[256A], [256C] repaired from their copies')
    K.fuzz('F11', 0x2A428, {0x414C: ('b', [0, 1, 2, 3]), 0x256A: ('h', [P(0)]), 0x256C: ('h', [P(0)]), 0x6AD0: ('b', B)}, lambda x: {0x256A: P(int(x[0x414C] == 1)), 0x256C: P(int(x[0x414C] == 2)), 0x6AD0: 1 if x[0x414C] not in (1, 2) else None}, 80, text='[256A] = result 1, [256C] = result 2, [6AD0] = neither: no fault')
    for i, (p, q) in enumerate(((5, 5), (5, 6))):
        if not WANT or 'F' in WANT:
            e = K.machine(); e.write(A(0x6AE4 + 3), 1, 2); e.write(A(0x6AF7 + 3), 1, 2); e.call(0x2A5E6, regs={4: p, 5: q, 6: 3})
            g = [e.read(A(a), 1) for a in (0x6AE7, 0x6AFA, 0x6AD6)]; K.trials += 1
            K.report(f'F12{"ab"[i]}', g == ([0, 3, 0], [3, 0, 1])[i], f'answer {q} to {p}: wrong count, right count, [6AD6] = {g}')
    def answers(x):
        w = x[0x256E] if ok(x[0x256E]) else P(x[0x6B1C])
        run = x[0x8CAC] == 1 and not x[0x8CFC]
        return {0x256E: P(1) if run and x[0x6AE4 + 5] >= 4 else w}
    K.fuzz('F13', 0x2A46C, {0x256E: BADK, 0x6B1C: ('b', B), 0x8336: ('b', [1, 2, 3]), 0x8CAC: ('b', [1, 1, 0]), 0x8CFC: ('b', odds(4)), 0x8343: ('b', [1]), 0x6AE4 + 5: ('b', [0, 2, 3, 4, 9]), 0x8330: ('b', [7]), 0x8333: ('b', [7]), 0x6AD6: ('b', B)},
           lambda x: {**answers(x)} if x[0x8336] != 3 else {}, 400, text='[256E] = one answer of the second chip wrong too often')
    K.fuzz('F14', 0x2A46C, {0x8336: ('b', [1, 2]), 0x8CAC: ('b', [0]), 0x256E: ('h', [P(0)]), 0x6AD6: ('b', B)}, lambda x: {0x6AD6: 0 if x[0x8336] == 1 else None}, 50, text='[6AD6] = 0 at pair 1, the start of a round')
    def total(x):
        f = any(x[a] >> 8 == 1 for a in (0x2564, 0x2566, 0x2568, 0x256A, 0x256E)); g = all(x[a] == 1 for a in (0x6ACD, 0x6ACE, 0x6AD0, 0x6AD1, 0x6ACF))
        return {0x6AD2: 1 if g and not f else None, 0x2570: P(1) if f else P(0) if g else x[0x2570]}
    K.fuzz('F15', 0x2A6A0, {**{a: ('h', [P(0)] * 6 + [P(1)]) for a in K5}, 0x2570: KEPT, 0x6AD2: ('b', B), **{a: ('b', [1] * 7 + [0]) for a in (0x6ACD, 0x6ACE, 0x6AD0, 0x6AD1, 0x6ACF)}}, total, 600, text='[6AD2] = all five tests passed; [256C] is not one of the causes')
    # --- G: converter heat and the cold start checks
    def hot(x, g):
        h = int(x[0x6B30] > 450 and (x[0x6B30] >= 460 or x[0x6B61])); cut, rel, hn = (x[a] + 1 if on else 0 for a, on in ((0x6BAC, x[0x7C68]), (0x6BA8, x[0x85D7]), (0x6BA4, h)))
        off = 1 if cut > 49 or rel > 234 else 0 if hn > 176 else x[0x6B60]
        return g(0x6B61) == h and g(0x6B60) == off and g(0x6B62) == int(h and not off), g(0x6B62)
    after('G1', 0x2B0D0, {0x6B30: ('f', (440., 470.)), 0x7C68: ('b', B), 0x85D7: ('b', B), 0x6B61: ('b', B), 0x6B60: ('b', B), 0x6BAC: ('f', [0., 20., 48., 49., 60.]), 0x6BA8: ('f', [0., 100., 233., 234.]), 0x6BA4: ('f', [0., 100., 175., 176., 300.])}, hot, 1200,
          '[6B62] = over 460 (off at 450), and no cut of 50 passes or closed pedal of 235 passes since it was last hot for 177 passes')
    heat = tab(0xAB674) if not WANT or 'G' in WANT else None
    def score(x, g):
        want = g(0x6BC0, 'f') + heat(g(0x6BBC, 'f') if 63 < x[0x67EC] < 1875 else 0) + (150 if x[0x8E46] else 0)
        return near(g(0x6BC4, 'f'), x[0x6BC4] + .1 * (want - x[0x6BC4])), round(g(0x6BC4, 'f'))
    after('G2', 0x2B68E, {**{a: ('f', (0., 30.)) for a in (0x7E90, 0x7E94, 0x7E98, 0x7E9C, 0x7F0C)}, 0x6624: ('f', (800., 2000.)), 0x895C: ('f', [1000.]), 0x67EC: ('h', [0, 63, 64, 1000, 1874, 1875]), 0x8E46: ('b', B), 0x61FC: ('f', (200., 700.)), 0x6BC0: ('f', (0., 300.)), 0x6BC4: ('f', (0., 400.))}, score, 500,
          '[6BC4] = exhaust heat score: manifold pressure lag + up to 50 for late timing + 150 for the air pump')
    def exh(x, g):
        ran = x[0x6BE7] and x[0x67EC] >= 1750 and not x[0x6C28] and g(0x6BC8, 'f') > 125 * 32; free = not x[0xB71C]
        bad = free and (ran and g(0x6BCC, 'f') > x[0x6BC4] or x[0x6C27]); done = free and (ran or x[0x6C26])
        return g(0x6BE9) == int(bool(bad)) and g(0x6BE8) == int(bool(done)), g(0x6BE8), g(0x6BE9)
    after('G3', 0x2B7C0, {0x6354: ('f', (-10., 40.)), 0x6898: ('f', [760.]), 0xB71C: ('b', odds(5)), 0x6BE7: ('b', [1, 1, 0]), 0x6BC4: ('f', (50., 300.)), 0x8E46: ('b', B), 0x67EC: ('h', [1749, 1750, 2000]), 0x6C28: ('b', odds(4)), 0x7FBC: ('f', [0., 8.]), 0x6C08: ('f', (0., 900.)), 0x6BBC: ('f', (0., 20.)), 0x6C04: ('f', (0., 10000.)), 0x6C0C: ('f', (100., 160.)), 0x6C27: ('b', odds(4)), 0x6C26: ('b', odds(4))}, exh, 1500,
          '[6BE8] = exhaust check done; [6BE9] = too little heat')
    def idle(x, g):
        low = g(0x6BD8, 'f') > 156 * 32 or g(0x6BD4, 'f') > 156 * 32; en, free = x[0x6BE6], not x[0xB71C]
        return g(0x6BEA) == int(free and (low or g(0x6BD0, 'f') > 156 * 32 or x[0x6C2A] == 1)) and g(0x6BEB) == int(free and (low or x[0x6C2B] == 1)), g(0x6BEA), g(0x6BEB)
    after('G4', 0x2B940, {0xB71C: ('b', odds(5)), 0x6BE6: ('b', [1, 1, 0]), 0x8970: ('b', [1, 2, 4]), 0x7FBC: ('f', [0., 0., 5.]), 0x6624: ('f', (500., 1500.)), 0x895C: ('f', [1200.]), 0x6350: ('f', (-10., 40.)), 0x8A9D: ('b', [1]), 0x6C18: ('f', (140., 170.)), 0x6C14: ('f', (140., 170.)), 0x6C10: ('f', (140., 170.)), 0x6C29: ('b', B), 0x6C2A: ('b', odds(4)), 0x6C2B: ('b', odds(4))}, idle, 1200,
          '[6BEA] = cold idle check done; [6BEB] = idle speed too low')
    # --- H: P0606
    K.fuzz('H1', 0x2BE78, {0x366C: ('b', B), 0x307C: KEPT}, lambda x: {0x307C: P(0) if x[0x366C] == 1 else None}, 30, text='[307C] cleared after a completed key-off')
    def may(x):
        n = 3 if x[0x8CFC] == 1 else max(x[0x6C44] - 1, 0)
        return {0x6C45: int(x[0x8CAB] == 1 and n == 0 and not 425 <= x[0x8C9C] < 446)}
    K.fuzz('H2', 0x2BF00, {0x8CFC: ('b', odds(4)), 0x6C44: ('b', (0, 3)), 0x8CAB: ('b', [1, 1, 0]), 0x8C9C: step}, may, 400, text='[6C45] = counting for P0606 allowed')
    def chip(x):
        w = x[0x307C] if ok(x[0x307C]) else P(x[0x6C47]); on = x[0x6C45] == 1 and not x[0x6ACA]
        return {0x307C: P(1) if on and x[0x65A2] == 1 and x[0x6C40] >= 6 else w, 0x6C46: 1 if on and x[0x65A2] != 1 and x[0x6C42] >= 250 else None}
    K.fuzz('H3', 0x2BF54, {0x307C: BADK, 0x6C47: ('b', B), 0x6C45: ('b', [1, 1, 0]), 0x6ACA: ('b', odds(4)), 0x65A2: ('b', B), 0x6C40: ('h', [0, 5, 6]), 0x6C42: ('h', [0, 249, 250]), 0x6C46: ('b', B)}, chip, 500, text='[307C] = second chip holds its fault pin for 7 looks; [6C46] = quiet for 251 looks')
    # --- I: general memory chip writer
    for j, r6 in enumerate((0, 1, 2)):
        K.fuzz(f'I1{"abc"[j]}', 0x2C0A2, {0x6C4F: ('b', [90])}, lambda x, r6=r6: {0x6C4F: 0xA5 if r6 == 1 else 90}, 3, regs={4: 1, 5: 2, 6: r6}, text=f'store request with r6 = {r6}')
    K.fuzz('I2', 0x2C078, {0x6C4F: ('b', [0xA5])}, lambda x: {0x6C4F: 90}, 3, stubs={0x6B5A: 0, 0x67A6: 0x1234}, text='[6C4F] = 0x5A at start: nothing to store')
    def keyoff(x):
        v = x[0x6C4E] if not x[0x8E98] or x[0x6C54] else 0
        return {0x6C4E: v if not x[0x8E98] or x[0x8E9A] != x[0x8E9B] or x[0x6C4F] == 0xA5 and not v else 1}
    K.fuzz('I3', 0x2C0BC, {0x8E98: ('b', B), 0x6C54: ('b', B), 0x6C4E: ('b', B), 0x8E9A: ('b', [1, 1, 2]), 0x8E9B: ('b', [1]), 0x6C4F: ('b', [90, 0xA5])}, keyoff, 300, stubs={0x2C116: 0}, text='[6C4E] = 1: key-off saving finished, or nothing to save')
    K.fuzz('I4', 0x2C116, {0x6C48: ('b', [0, 0xBB, 1]), 0x6C4F: ('b', [90, 0xA5]), 0x6C50: ('b', [90]), 0x6C51: ('b', [0]), 0x6C4E: ('b', [0])}, lambda x: {0x6C4F: 90 if x[0x6C48] != 1 else None, 0x6C4E: int(x[0x6C48] != 1)}, 60, stubs={0x6884: 0, 0x6B5A: 0, 0x67DC: 0, 0x6828: 0}, text='last step: [6C4F] = 0x5A, [6C4E] = 1')
    # --- J: misfire tables into the memory chip
    K.fuzz('J1', 0x2C270, {0x8E98: ('b', B), 0x6C59: ('b', B), 0x36F4: ('b', [0, 255, 0xA5]), 0x36BE: ('h', [0xAA55, 0x4055, 0]), 0x71EE: ('b', B), 0x313C: ('h', [P(0)])}, lambda x: {0x71EE: None if not x[0x8E98] or x[0x6C59] else int(x[0x36F4] == 255 and x[0x36BE] != 0xAA55)}, 200,
           stubs={0x2D31E: 0, 0x2D33C: 0, 0xDCE4: 0, 0x7C756: 1}, text='[71EE] = at key-off: [36F4] is 0xFF and no clear-all: start the tables again')
    LOW = {0x6C48: ('b', [0]), 0x71EA: ('b', [0, 5, 6, 9]), 0x71F2: ('b', [90]), 0x4130: ('f', [5., 12.])}
    for s, e_, q in (('J2', 0x2C47C, (0x71F8, 0x6C5A, 0x6C5B, 0x6C5C)), ('J3', 0x2C7C0, (0x6C5A, 0x6C5B, 0x6C5C)), ('J4', 0x2CDCA, (0x6C5B, 0x6C5C)), ('J5', 0x2CFAC, (0x6C5C,))):
        K.fuzz(s, e_, {**LOW, **{a: ('b', [0]) for a in q}, 0x71F6: ('b', [0]), 0x71F9: ('b', [0])}, lambda x, q=q: {0x71F9: 1, 0x71F6: int(x[0x71EA] >= 6 and x[0x4130] < 6), **{a: int(x[0x71EA] >= 6) for a in q}}, 60, stubs={0x6884: 1, 0x6B5A: 0, 0x67DC: 0}, text='chip busy 7 times: this and the later steps are given up; [71F6] only under 6 V')
    K.fuzz('J6', 0x2C47C, {0x6C48: ('b', [0]), 0x71F2: ('b', [90]), 0x71F3: ('b', [78]), 0x71F4: ('b', B), 0x4130: ('f', [12.])}, lambda x: {0x71F8: 1, 0x6C5A: int(not x[0x71F4]), 0x71F0: 0 if x[0x71F4] else 2, 0x71F9: 0}, 30, stubs={0x6884: 0}, text='compare finished: no change -> [6C5A] = 1 and [71F0] = 2')
    W = {0x6C48: ('b', [0]), 0x71F2: ('b', [90]), 0x4130: ('f', [12.]), 0x71F5: ('b', [1]), 0x6C58: ('b', [0, 1, 2, 3])}
    res = lambda good, n, s: 2 if good else 3 if s == 1 and n + 1 >= 3 else 1
    CH = {0x6884: 0, 0x6B5A: 0, 0x67DC: 0, 0x6828: 0, 0x67A6: 0x1234, 0x7C8BE: 0, 0x7C912: 0}
    K.fuzz('J7', 0x2C7C0, {**W, 0x71F0: ('b', B), 0x71E0: ('h', [0x1234, 1]), 0x6C5D: ('b', [1]), 0x6C5E: ('b', [1])}, lambda x: {0x71F0: res(x[0x71E0] == 0x1234, x[0x6C58], x[0x71F0])}, 80, stubs=CH, text='[71F0] = 1 written again, 2 last cell reads back right, 3 wrong three times')
    K.fuzz('J8', 0x2C7C0, {**W, 0x71F0: ('b', [2, 3])}, lambda x: {0x6C5A: 1, 0x6C5B: int(x[0x71F0] == 3), 0x6C5C: int(x[0x71F0] == 3)}, 20, stubs=CH, text='end of writing: [6C5A] = 1; after a failure the rest is skipped')
    K.fuzz('J9', 0x2CFAC, {**W, 0x71F1: ('b', B), 0x71E2: ('h', [0x1234, 1])}, lambda x: {0x71F1: res(x[0x71E2] == 0x1234, x[0x6C58], x[0x71F1])}, 80, stubs=CH, text='[71F1] = the same for the check word')
    K.fuzz('J10', 0x2CFAC, {**W, 0x71F1: ('b', [2, 3])}, lambda x: {0x6C5C: 1}, 20, stubs=CH, text='check word finished: [6C5C] = 1')
    for s, v in (('J11a', 0xAA55 - 78 * 257), ('J11b', 1)):
        K.fuzz(s, 0x2CDCA, {0x6C48: ('b', [0]), 0x4130: ('f', [12.])}, lambda x, v=v: {0x6C5B: 1, 0x6C5C: int(v != 1), 0x71F1: 2 if v != 1 else 0}, 3, stubs={0x6884: 0, 0x6B5A: 0, 0x67A6: v}, text='empty tables, check word ' + ('right: nothing to write' if v != 1 else 'wrong: must be written'))
    # --- L: permanent codes
    C4 = {a: ('h', (0, 65535)) for a in range(0x7204, 0x721C, 2)}
    for s in range(4):
        def put(x, s=s):
            one = [0x0301 if i == s else x[0x7204 + 2 * i] for i in range(4)]; two = [0x0301 if i == s else x[0x7210 + 2 * i] for i in range(4)]
            a, b_ = sum(one) & 65535, sum(two) & 65535
            return {0x720C: a, 0x720E: a ^ 65535, 0x7218: b_, 0x721A: b_ ^ 65535}
        K.fuzz(f'L1{"abcd"[s]}', 0x2D92C, C4, put, 60, stubs={0x317C: 0, 0x3190: 0}, regs={4: s, 5: 0x0301}, text=f'code put in place {s}: sum and inverted sum of both copies')
    K.fuzz('L2', 0x2DA5E, {0x36B8: ('b', [0, 0xA5, 0x5A]), **C4}, lambda x: {0x7229: x[0x36B8], 0x722B: 1, 0x722C: int(x[0x36B8] == 0xA5), **{a: ('h', 0 if x[0x36B8] == 0xA5 and a not in (0x720E, 0x721A) else 65535 if x[0x36B8] == 0xA5 else x[a]) for a in C4}}, 60,
           stubs={0x317C: 0, 0x3190: 0, 0x9F28C: 0}, text='[7229] = copy of [36B8]; 0xA5 empties all; [722B] = this step done')
    Q = {0x6C48: ('b', [0]), 0x7224: ('b', [0, 5, 6, 9]), 0x7226: ('b', [90]), 0x4130: ('f', [5., 12.])}
    K.fuzz('L3', 0x2DAF4, Q, lambda x: {0x7233: 1, 0x7224: x[0x7224] + 1, 0x722C: int(x[0x7224] >= 6), 0x722D: int(x[0x7224] >= 6), 0x722E: int(x[0x7224] >= 6 and x[0x4130] < 6)}, 60, stubs={0x6884: 1}, text='[7224] = looks with the chip busy; the 7th gives up')
    WD = {a: ('h', [0x1234]) for a in C4}
    WD[0x7206] = WD[0x7212] = ('h', [0x1234, 7])
    K.fuzz('L4', 0x2DAF4, {0x6C48: ('b', [0]), 0x4130: ('f', [12.]), **WD}, lambda x: (lambda s: {0x722C: 1, 0x722D: int(s), 0x722A: 2 * s, 0x722E: 0})(x[0x7206] == x[0x7212] == 0x1234), 60,
           stubs={0x6884: 0, 0x6B5A: 0, 0x67A6: 0x1234, 0x317C: 0, 0x3190: 0, 0x2D7E8: 0, 0x2DFE6: 0, 0x9F28C: 0}, text='compare with the chip: same -> [722D] = 1 and [722A] = 2, else write')
    K.fuzz('L5', 0x2DAF4, {0x6C48: ('b', [0]), 0x4130: ('f', [12.])}, lambda x: {0x722C: 1, 0x722D: 1, 0x722E: 1}, 3, stubs={0x6884: 0, 0x317C: 0, 0x3190: 0, 0x2D7E8: 1}, text='both copies damaged: saving is ended')
    K.fuzz('L6', 0x2DC7E, {0x6C48: ('b', [0]), 0x7226: ('b', [90]), 0x4130: ('f', [12.]), 0x7230: ('b', [1]), 0x7227: ('b', [4]), 0x721C: ('b', [0, 1, 2, 3]), 0x722A: ('b', B), 0x7220: ('h', [0x1234, 1])}, lambda x: {0x722A: res(x[0x7220] == 0x1234, x[0x721C], x[0x722A])}, 80, stubs=CH, text='[722A] = 1 written again, 2 all right, 3 wrong three times')
    K.fuzz('L7', 0x2DC7E, {0x6C48: ('b', [0]), 0x7226: ('b', [90]), 0x4130: ('f', [5., 12.]), 0x722A: ('b', [2, 3])}, lambda x: {0x722D: 1, 0x722E: int(x[0x4130] < 6)}, 20, stubs=CH, text='writing finished: [722D] = 1')
    K.fuzz('L8', 0x2DF98, {0x7233: ('b', B), 0x7224: ('b', [0, 6, 7]), 0x722A: ('b', [0, 1, 2, 3]), 0x3150: KEPT}, lambda x: {0x3150: P(1) if x[0x7233] and x[0x7224] > 6 or x[0x722A] == 3 else P(0) if x[0x722A] == 2 else None, 0x722E: 1}, 200, text='[3150] = the save failed; [722E] = the save has ended')
    K.fuzz('L9', 0x2D790, {0x3150: KEPT}, lambda x: {0x3150: P(0)}, 5, text='[3150] = 0 after lost memory')
    same = [f'{a:06X}' for a in range(0x24100, 0x2E000) if not K.rom[a] == K.stock[a] == K.e19[a]]
    if not WANT or 'K' in WANT: K.report('K1', True, f'bytes of code 0x024100..0x02DFFF that differ between stock, 20.19c and 20.19e: {len(same)} {same[:12]}')
    print(f'{K.trials} trials.', 'ALL PASS' if not K.bad else f'FAILED: {K.bad}')
