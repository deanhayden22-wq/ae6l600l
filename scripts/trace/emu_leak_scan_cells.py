#!/usr/bin/env python3
"""Item 816 (plan row 616): cells written by 0x094000..0x096FFF and 0x0A6000..0x0A6FFF: tank leak test results, scan-tool leak test, line checks, wake timer test P2610, monitor gates, scan-tool values.
   python3 scripts/trace/emu_leak_scan_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(816); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W, F, put32, get32, trial, copies = M.W, M.F, M.put32, M.get32, M.trial, M.copies
DTC = {0x9ED90: 0, 0x9EDEC: 0, 0x9EE48: 0}
near = lambda a, b, t=1e-3: abs(a - b) <= t * max(1, abs(b))
puts = lambda e, *v: [K.put(e, a, k, x) for a, k, x in v]
g8 = lambda e, *a: [K.get(e, x, 'b') for x in a]
L = lambda a: int.from_bytes(K.rom[a:a + 4], 'big')
quarter = lambda mmhg: int(max(-32768, min(32767, F(0x91D8C) * mmhg / .25))) & 0xFFFF        # pressure in steps of 0.25 Pa
# the ten tests: kept words of the parked run -> (value, lowest, highest) for the scan tool, mark
TEN = [((0x3480, 0x3484), (0x34EC, None, 0x34F4)), ((0x3488, 0x348C), (0x34FC, 0x3504, None)), ((0x3490, 0x3494), (0x350C, None, 0x3514)), ((0x3498, 0x349C, 0x34A0), (0x351C, 0x3524, 0x352C)),
       ((0x34A4, 0x34A8), (0x3534, 0x353C, None)), ((0x34AC, 0x34B0), (0x3544, 0x354C, None)), ((0x34B4, 0x34B8), (0x3554, None, 0x355C)), ((0x34BC, 0x34C0, 0x34C4), (0x3564, 0x356C, 0x3574)),
       ((0x34C8, 0x34CC), (0x357C, None, 0x3584)), ((0x34D0, 0x34D4), (0x358C, None, 0x3594))]


if __name__ == '__main__':
    random.seed(816)
    # --- A: kept results of the parked test
    V, Q = list(range(0x34EC, 0x3598, 8)), list(range(0x359C, 0x35C4, 4))
    def moved():
        e = K.machine({**DTC, 0x2F8EA: 0}); k = ri(1, 10); puts(e, (0x4130, 'f', 12.5), (0x637C, 'f', 40.), (0x67EC, 'h', 2000), (0xB005, 'b', 1), (0xAD07, 'b', 0), (0xACE2, 'b', 0), (0xACDC, 'b', 0), (0xACE3, 'b', 0), (0xACE4, 'b', 0), *((a, 'h', P(0)) for a in (0x34E0, 0x34E2, 0x34E4, 0x34E6)), (0x34E8, 'h', P(1)))
        x = [[ri(1, 65535) if i < k else 0 for _ in s] for i, (s, d) in enumerate(TEN)]
        for (s, d), v in zip(TEN, x):
            for a, y in zip(s, v): put32(e, a, y)
        for a in V: put32(e, a, 77)
        for a in Q: K.put(e, a, 'h', P(9))
        e.call(0x92F1A); ok = all([get32(e, a) for a in d if a] == v for (s, d), v in zip(TEN, x)) and [K.get(e, a, 'h') for a in Q] == [P(int(i >= k)) for i in range(10)]
        return ok and all(get32(e, a) == 0 for s, d in TEN for a in s), k
    if on('A'):
        want = {d[j]: (0xC1 + i, r) for i, (s, d) in enumerate(TEN) for j, r in enumerate(('value', 'lowest', 'highest')) if d[j]}; got = {}
        for i in range(10):
            r = 0x9C45C + 24 * i
            for j, role in enumerate(('value', 'lowest', 'highest')):
                if L(r + 8 + 4 * j) >= 0xFFFF0000: got[L(r + 8 + 4 * j) & 0xFFFF] = (K.rom[r], role)
        units = [K.rom[0x9C45C + 24 * i + 2] for i in range(10)]; K.trials += 1
        K.report('A1', got == want and units == [0xFE] * 5 + [0x35] + [0xFE] * 4, 'the scan table (bytes at 0x09C45C) shows tests C1..CA with these values and limits; unit FE = 0.25 Pa, C6 unit 35 = 10 ms')
        trial('A2', 'at the key-on report the ten kept groups of the parked run go to these cells, marks [359C]..[35C0] := 0 for the tests that ran, 1 for the rest; the source cells are zeroed', 200, moved)
        copies('A3', 0x958F2, 0x957DC, 0x953B4, V, Q, 'parked leak test')
    # --- B: what the steps of the parked test put there
    def step(s, prev, now, want_, text):
        def one():
            e = K.machine(); x = {a: u(-40, 5) for a in (0xAC6C, 0xAC84, 0xAC88, 0xAC8C, 0xAC90)}; lim = u(-30, 5); puts(e, (0x34D8, 'h', P(s)), (0xAD02, 'b', prev), (0xACE1, 'b', 1), (0xACC6, 'h', now), (0xACF8, 'h', 0), (0xACA0, 'f', lim), (0xAC7C, 'f', 740.), (0xAC80, 'f', 740.), (0x7E68, 'f', 740.), *((a, 'f', y) for a, y in x.items())); t = [a for a, _ in want_]; [put32(e, a, 7) for a in t]; e.call(0x91AA4)
            w = [f(x, lim, e) for _, f in want_]; g = [get32(e, a) for a in t]; return all(min((a - b) % 65536, (b - a) % 65536) <= 1 for a, b in zip(g, w)), (s, len(set(w)) > 0, x[0xAC84] > -20)
        return one
    tb = lambda rec: (lambda x, l, e: quarter(tab(rec, 740.)))
    _E = []
    def tab(rec, x):
        if not _E: _E.append(K.machine())
        _E[0].steps = 0; _E[0].call(0xBE830, regs={4: rec}, fregs={4: x}); return _E[0].fr(0)
    if on('B'):
        trial('B1', 'step 7: [3498] = mean pressure at the own hole, [349C] / [34A0] = its range, in 0.25 Pa', 100, step(7, 7, 0, [(0x3498, lambda x, l, e: quarter(x[0xAC84])), (0x349C, tb(0xABB80)), (0x34A0, tb(0xABB8C))], ''))
        trial('B2', 'step 8 at its end: [34A4] = change after the changeover valve, [34A8] = its limit', 100, step(8, 8, 60000, [(0x34A4, lambda x, l, e: quarter(x[0xAC6C] - x[0xAC84])), (0x34A8, lambda x, l, e: quarter(F(0xC56F4)))], ''))
        trial('B3', 'step 15: [34BC] = second mean at the own hole, [34C0] / [34C4] range, [34C8] = difference from the first, [34CC] limit', 100, step(15, 15, 0, [(0x34BC, lambda x, l, e: quarter(x[0xAC88])), (0x34C0, tb(0xABBA4)), (0x34C4, tb(0xABBB0)), (0x34C8, lambda x, l, e: quarter(abs(x[0xAC84] - x[0xAC88]))), (0x34CC, lambda x, l, e: quarter(F(0xC5720)))], ''))
        trial('B4', 'step 16: [34D0] = tank pressure reached, [34D4] = the leak line [ACA0]', 100, step(16, 16, 0, [(0x34D0, lambda x, l, e: quarter(x[0xAC8C])), (0x34D4, lambda x, l, e: quarter(l))], ''))
    K.fuzz('B5', 0x9438E, {0xACDB: ('b', [1]), 0x34D8: ('b', [5, 12, 13, 16]), 0xAC84: ('f', (-40., 0.)), 0xAC88: ('f', (-40., 0.))}, lambda x: {0xACA4: ('f', (x[0xAC84] if x[0x34D8] < 13 else x[0xAC88]) * .377 + .341)}, 100, text='[ACA4] = 0.377 x pressure at the own hole + 0.341: the line between small and large leak')
    K.fuzz('B6', 0x943C8, {0x34D8: ('h', [P(i) for i in range(21)]), 0x34DC: ('h', [P(0)]), **{a: ('b', [7]) for a in (0xACDD, 0xACDE, 0xACDF, 0xACE0)}}, lambda x: dict(zip((0xACDD, 0xACDE, 0xACDF, 0xACE0), (0, 1, 0, 1) if (s := x[0x34D8] >> 8) in (4, 5, 6, 7, 12, 13, 14, 15) else (1, 1, 0, 1) if 8 <= s <= 11 else (0, 0, 0, 0))), 150, text='[ACDD] changeover valve on in steps 8..11, [ACDE] pump on in 4..15, [ACDF] vapour valve 0 in this tune')
    # --- C: the scan-tool version
    def allow():
        e = K.machine(); z, f, n, v, p, ok, rpm, atm, man, sp, c, old, got = ri(0, 4) > 0, ch([15., 25.]), ch([4, 5]), ch([10., 12.]), ri(0, 4) > 0, ri(0, 1), ch([1900., 2100.]), 740., ch([300., 600.]), ch([90., 110.]), ch([7, 8]), ri(0, 1), ri(0, 1)
        [K.put(e, a, 'b', 255 * z) for a in range(0xADAC, 0xADAC + 90)]; puts(e, (0x637C, 'f', f), (0x67EE, 'h', n), (0x4130, 'f', v), (0x7E59, 'b', p), (0x6624, 'f', rpm), (0x6898, 'f', atm), (0x61FC, 'f', man), (0x65FC, 'f', sp), (0xAD00, 'h', c), (0xAD0E, 'b', old), (0xACEB, 'b', got), (0xACE6, 'b', 0), (0xACE5, 'b', 7)); e.call(0x94542)
        a = int(z and f < 20 and n >= 5 and v >= 10.9 and p); d = rpm >= 2000 and atm - man >= 200 and sp >= 100; b = int(got and (old or (d and c >= 8))); return g8(e, 0xACE5, 0xACE6) == [a, b], (a, b)
    def start():
        e = K.machine(); s, n, t, x = u(5000, 60000), ri(60, 80), ch([77, 78]), u(700, 760); puts(e, (0xAD09, 'b', 1), (0xACCC, 'h', n), (0xACCE, 'h', t), (0xAC68, 'f', s), (0x7E68, 'f', x), (0xACE7, 'b', 0), (0xAC7C, 'f', 0.)); e.call(0x9480A); return g8(e, 0xACE7) == [int(t >= 78)] and near(K.get(e, 0xAC7C, 'f'), s / n if t >= 78 else x), t
    def refer():
        e = K.machine(); s, n, t, z = u(50000, 60000), 78, ch([155, 156]), 740.; puts(e, (0xAD0A, 'b', 1), (0xACCC, 'h', n), (0xACCE, 'h', t), (0xAC68, 'f', s), (0x7E68, 'f', 720.), (0xAC7C, 'f', z), (0xACA8, 'f', 7.), (0xACEA, 'b', 0)); e.call(0x94914); return g8(e, 0xACEA) == [int(t >= 156)] and near(K.get(e, 0xACA8, 'f'), s / n - z if t >= 156 else 7.), t
    if on('C'):
        trial('C1', '[ACE5] = 1: all three codes still to be judged, under 20 litres, 10.9 V, the output pattern is done; [ACE6] = 1: own hole good and driven 8 passes at 2000 rpm, 100 km/h and 200 mmHg of vacuum: the tank part may run', 600, allow)
        trial('C2', '[ACE7] = 1: the start pressure is averaged', 60, start); trial('C3', '[ACEA] = 1: the pressure at the own hole is averaged', 60, refer)
    K.fuzz('C4', 0x948A0, {0xAC7C: ('f', [500., 563., 740., 900.]), 0xACE8: ('b', [0]), 0xACE9: ('b', [0])}, lambda x: {0xACE8: int(not 563 <= x[0xAC7C] <= 825), 0xACE9: int(563 <= x[0xAC7C] <= 825)}, 30, text='[ACE9] = 1 start pressure in range (563..825 mmHg), else [ACE8] = 1: the pump side is bad')
    K.fuzz('C5', 0x949BE, {0xACA8: ('f', [-40., -32., -20., -9.5, -5.]), 0xACE8: ('b', [0]), 0xACEB: ('b', [0])}, lambda x: {0xACE8: int(not -32.19 <= x[0xACA8] <= -9.465), 0xACEB: int(-32.19 <= x[0xACA8] <= -9.465)}, 40, text='[ACEB] = 1 pressure at the own hole in range (-32.2..-9.5 mmHg), else [ACE8] = 1')
    K.fuzz('C6', 0x949EC, {0xAD0C: ('b', [1]), 0xACE6: ('b', [1]), 0xAC6C: ('f', [-40., -20.]), 0xAD0D: ('b', [1]), 0xAC74: ('f', [-20.]), 0xAC78: ('f', [-19., -15.]), 0xACCE: ('h', [46, 47]), **{a: ('b', [0]) for a in (0xACEC, 0xACED, 0xACE8)}},
           lambda x: dict(zip((0xACEC, 0xACED, 0xACE8), (1, 0, 0) if x[0xAC6C] < -37.298 else (0, 1, 0) if abs(x[0xAC74] - x[0xAC78]) > 2.355 else (0, 0, int(x[0xACCE] >= 47))))  , 100, text='[ACED] = 1 the pressure moved 2.4 mmHg with the changeover valve; [ACEC] = 1 deep vacuum under -37.3 mmHg; [ACE8] = 1 no move in 47 passes')
    K.fuzz('C7', 0x94A80, {0xAC6C: ('f', [-40., -20., -3.]), 0xACCE: ('h', [93, 94]), 0xACEC: ('b', [0]), 0xACEE: ('b', [0])}, lambda x: {0xACEC: int(x[0xAC6C] < -37.298 or (x[0xACCE] >= 94 and x[0xAC6C] <= -5)), 0xACEE: int(x[0xAC6C] > -5)}, 60, text='[ACEE] = 1 the pressure came back above -5 mmHg (tank joined); [ACEC] = 1 it did not in 94 passes, or deep vacuum')
    def purge():
        e = K.machine(); p0, p, t, r = -4., ch([-20., -5.]), ch([155, 156]), ch([0., .5]); puts(e, (0xAD0B, 'b', 1), (0xAC6C, 'f', p), (0xACB4, 'f', p0), (0xACCE, 'h', t), (0x6898, 'f', 740.), (0x61FC, 'f', 400.), (0x637C, 'f', 15.), (0xACAC, 'f', r), (0xACB8, 'f', 9.), (0xACF0, 'b', 0), (0xACEF, 'b', 0)); e.call(0x94AC4)
        ok = p - p0 < -5; late = not ok and t >= 156; v = K.get(e, 0xACB8, 'f'); return g8(e, 0xACF0, 0xACEF) == [int(ok), int(late)] and (v == 9. if ok and 0 else v == 9. if late else True) and (ok or late or near(v, min(1., K.get(e, 0xACB0, 'f') * K.get(e, 0xACAC, 'f')))), (ok, late)
    if on('C'): trial('C8', '[ACF0] = 1 engine vacuum pulled the tank 5 mmHg lower; [ACEF] = 1 it did not in 156 passes; [ACB8] = vapour valve opening asked for, 1 at most', 100, purge)
    K.fuzz('C9', 0x94BDC, {0xACB8: ('f', [1.]), 0xACCE: ('h', [0, 1, 5]), 0xACF1: ('b', [0])}, lambda x: {0xACB8: 0., 0xACF1: int(x[0xACCE] >= 1)}, 20, text='[ACF1] = 1: vapour valve shut again and waited')
    K.fuzz('CA', 0x94BFC, {0xACCE: ('h', [0, 1]), 0xAC6C: ('f', (-60., 5.)), 0xACB4: ('f', (-20., 5.)), **{a: ('b', [0]) for a in (0xACF2, 0xACF3, 0xACF4)}}, lambda x: {0xACF2: int(x[0xACCE] >= 1), 0xACF3: 0, 0xACF4: int(x[0xACCE] >= 1)}, 60, text='[ACF2] = 1 the large leak check is done, [ACF4] = 1 passed; [ACF3] = 1 failed never comes, its limit is 1500 mmHg')
    def rep():
        fl = (0xACE8, 0xACEC, 0xACEF, 0xACF3, 0xACF4); x = [ri(0, 2) == 0 for _ in fl]; r = {}; e = K.machine()
        for c in (160, 157, 155): r[c] = 0
        hit = []
        e = K.machine({0x9ED90: 0, 0x9EDEC: 0}); puts(e, *((a, 'b', v) for a, v in zip(fl, x))); e.call(0x94C52); w = 160 if x[0] else 157 if x[1] else 155 if x[2] or x[3] else 155 + 3 if x[4] else None
        return w is None or e.R[4] & 0xFF == w or x[4] and w == 158, (w,)
    if on('C'): trial('CB', 'report: [ACE8] sets P2404, [ACEC] P0441, [ACEF] or [ACF3] P0455, [ACF4] clears all three (last code number handed over)', 100, rep)
    def steps():
        fl = {0xACE7: 0x948A0, 0xACE9: 0x94914, 0xACEA: 0x949BE, 0xACEB: 0x949EC, 0xACED: 0x94A80, 0xACEE: 0x94AC4, 0xACF0: 0x94BDC, 0xACF1: 0x94BFC}; k = ri(0, 7); six = ri(0, 1); e = K.machine({f: 0 for f in fl.values()} | {0x9480A: 0, 0x94C52: 0, 0x94CC2: 0})
        puts(e, (0xACE5, 'b', 1), (0xACE6, 'b', six), (0xAD0C, 'b', 7), (0xACCE, 'h', 5), *((a, 'b', 0) for a in (0xACE8, 0xACEC, 0xACEF, 0xACF2)), *((a, 'b', i < k) for i, a in enumerate(fl))); e.call(0x946BC); return g8(e, 0xAD0C) == [six], six
    if on('C'): trial('CC', '[AD0C] = [ACE6] of the last pass', 60, steps)
    # --- D: line checks
    def line(f, st, c0, bad, good, statuses, per):
        def one():
            e = K.machine({0x584FA: 1}); s, a, b = ri(0, 3), ch([19, 20]), ch([19, 20]); puts(e, (st, 'b', s), (c0, 'h', b), (c0 + 2, 'h', a), (bad, 'h', P(0)), (good, 'h', P(0))); reg, v = per; e.mmio(reg, v); e.call(f); isbad = s in statuses; return [K.get(e, bad, 'b'), K.get(e, good, 'b')] == [int(isbad and a >= 20), int(not isbad and b >= 20)], (isbad, a, b)
        return one
    if on('D'):
        trial('D1', '[35C8] = 1 after 21 passes with status 2 or 3, [35CA] = 1 after 21 good passes (P2419, key off)', 300, line(0x95B7E, 0x97F7, 0xAD14, 0x35C8, 0x35CA, (2, 3), (0xFFFFF74E, 0)))
        trial('D2', '[35C4] = 1 after 21 passes with status 1, [35C6] good (P2420, key off)', 300, line(0x95D28, 0x97F7, 0xAD18, 0x35C4, 0x35C6, (1,), (0xFFFFF74E, 0x4000)))
        trial('D3', '[35D0] = 1, [35D2] good: the same for the pump line (P2401, key off)', 300, line(0x95F42, 0x97F6, 0xAD1C, 0x35D0, 0x35D2, (2, 3), (0xFFFFF75E, 0)))
        trial('D4', '[35CC] = 1, [35CE] good: the same (P2402, key off)', 300, line(0x960EA, 0x97F6, 0xAD20, 0x35CC, 0x35CE, (1,), (0xFFFFF75E, 2)))
    # --- E: wake timer P2610
    Z = list(range(0x35E4, 0x3614, 4))
    def p26copy():
        e = K.machine(); x = {a: ri(0, 255) for a in Z}; k = ri(0, 1); puts(e, *((a, 'h', P(v)) for a, v in x.items()), (0x3648, 'b', k)); e.call(0x96AB0); ok = all(K.get(e, a + 2, 'h') == P(v) for a, v in x.items()) and g8(e, 0x3649) == [k]
        puts(e, *((a, 'h', 0) for a in Z), (0x3648, 'b', 5)); e.steps = 0; e.call(0x96A38); ok &= all(K.get(e, a, 'h') == P(v) for a, v in x.items()) and g8(e, 0x3648) == [k]; f = ch([0x96718, 0x967D2]); e.steps = 0; e.call(f); return ok and all(K.get(e, a + i, 'h') == P(0) for a in Z for i in (0, 2)) and g8(e, 0x3648, 0x3649) == [0, 0], (f,)
    def judge():
        e = K.machine({0x5CC9A: 0, 0x584BE: 1, 0x973B0: 0}); n = ri(10000, 900000); t = n * .064; l, s = t * ch([1.01, .9, 1.5, .5]), ch([F(0x970EC), 2.5]); rl, rs, hl, hs = ch([1, 3]), ch([1, 3]), ri(0, 4) > 0, ri(0, 4) > 0; c1, c2 = ri(0, 5), ri(0, 5)
        puts(e, (0x3680, 'h', P(1)), (0x8ECF, 'b', 0), (0x8ED0, 'b', 0), (0x8EB4, 'f', l), (0x8EB8, 'f', s), (0x4130, 'f', 12.), (0x8ED2, 'b', hl), (0x8ED3, 'b', hs), (0x8E98, 'b', 1), (0xAF3B, 'b', 0), (0xAD40, 'b', 0), (0x8EC9, 'b', rl), (0x8ECA, 'b', rs), (0x8EC7, 'b', 1), *((a, 'h', P(0)) for a in Z), (0x3604, 'h', P(c1)), (0x3608, 'h', P(c2)), *((a, 'b', 0) for a in (0xAD35, 0xAD36, 0xAD37, 0xAD38, 0xAD39, 0xAD3F))); K.put(e, 0x8EC0, 'h', n >> 16); K.put(e, 0x8EC2, 'h', n & 65535); e.call(0x96B64)
        bl = hl and abs(l - t) / t > .24; bs = hs and s != F(0x970EC); fl, fs = bl and rl >= 3, bs and rs >= 3; gl, gs = hl and not bl, hs and not bs
        w = [int(x) for x in (1, gl, fl, gs, fs, (not (fl or fs)) and gl and gs, fl or fs, bl, bs)]; g = g8(e, 0xAD34, 0x35E4, 0x35E8, 0x35EC, 0x35F0, 0xAD35, 0xAD36, 0xAD38, 0xAD39); c = [K.get(e, a, 'b') for a in (0x3604, 0x3608)]; return g == w and c == [0 if gl else c1 + 1 if fl else c1, 0 if gs else c2 + 1 if fs else c2], tuple(w)
    def late():
        e = K.machine({0x5CC9A: 0, 0x584BE: 0, 0x973B0: 0}); n = ch([5000, 9375, 20000]); puts(e, (0x3680, 'h', P(1)), (0x8ECF, 'b', 0), (0x8ED0, 'b', 0), (0x8EC7, 'b', 1), (0x4130, 'f', 12.), (0x8ED2, 'b', 0), (0x8ED3, 'b', 0), (0x8E98, 'b', 1), (0xAF3B, 'b', 0), (0xAD40, 'b', 0), (0xAD3F, 'b', 0), *((a, 'h', P(0)) for a in Z)); K.put(e, 0x8EC0, 'h', 0); K.put(e, 0x8EC2, 'h', n); e.call(0x96B64); return g8(e, 0xAD3F) == [int(n <= 9375)], n
    def cleared():
        e = K.machine({0x5CC9A: 0, 0x584BE: 0, 0x973B0: 0}); r, o = ri(0, 1), ri(0, 1); puts(e, (0xAF3B, 'b', r), (0x8E98, 'b', o), (0x3680, 'h', P(0)), (0xAD40, 'b', o), (0xAD34, 'b', 1), (0xAD37, 'b', 0), *((a, 'h', P(1)) for a in Z)); e.call(0x96B64); d = r and not o; return g8(e, 0xAD34, 0xAD37) == [0, int(d)] and [K.get(e, a, 'b') for a in Z] == [int(not d)] * 8 + [1] * 4, (r, o)
    if on('E'):
        trial('E1', 'the cell 2 bytes on is the copy of each P2610 cell ([3649] of [3648]); clearing sets all to 0', 100, p26copy)
        trial('E2', 'judging at key-off ([AD34] = 1): [35E4] long test right within 24 %, [35E8] wrong at the third reading, [35EC] / [35F0] short test 2.046 s, [3604] / [3608] failures in a row, [AD35] both right, [AD36] one wrong, [AD38] / [AD39] = wrong, read again', 600, judge)
        trial('E3', '[AD3F] = 1: the engine ran 600 s or less, so the long test does not count', 60, late); trial('E4', '[AD37] = 1: engine has run with the key on, the eight results are taken and set to 0; the failure counts stay', 60, cleared)
    def evid():
        e = K.machine({0x973B0: 0}); c = ri(0, 9); wait, slept, k, wk = 1000., ch([500., 2000.]), ch([0, 1, 2]), ch([0, 1, 2]); puts(e, (0x3674, 'f', wait), (0x8EB0, 'f', slept), (0x8E98, 'b', 0), (0x36A0, 'h', P(0)), (0x369E, 'h', P(k)), (0x3694, 'h', P(wk)), (0x35F4, 'h', P(0)), (0x35F8, 'h', P(0)), (0x360C, 'h', P(c))); e.call(0x9710C); g = [K.get(e, a, 'b') for a in (0x35F4, 0x35F8, 0x360C)]; return g in ([1, 0, 0], [0, 1, c + 1], [0, 0, c]), tuple(g[:2])
    def chip():
        e = K.machine({0x5CC9A: 0, 0x973B0: 0, 0x5CC48: 0}); c, r, a, b, st = ri(0, 9), ch([102, 614, 50]), ri(0, 1), ri(0, 1), ri(0, 1); puts(e, (0x4130, 'f', 12.), (0x8EC4, 'h', r), (0x8EC7, 'b', 4), (0x3610, 'h', P(c)), (0x3600, 'h', P(0)), (0x35FC, 'h', P(0)), (0xAD3A, 'b', 1), (0xAD3B, 'b', a), (0xAD3C, 'b', 0), (0xAD3D, 'b', b), (0xAD3E, 'b', st), (0xAD41, 'b', 1)); e.call(0x971A6); g = [K.get(e, x, 'b') for x in (0x35FC, 0x3600, 0x3610)]; return g in ([1, 0, 0], [0, 1, c + 1], [0, 0, c]), tuple(g[:2])
    if on('E'):
        trial('E5', '[35F4] = 1 the wake-up record fits, [35F8] = 1 it does not, [360C] = failures in a row', 200, evid); trial('E6', '[35FC] = 1 the chip counted right at the fixed moments, [3600] = 1 it did not, [3610] = failures in a row', 200, chip)
    # --- G: monitor gates
    K.fuzz('G1', 0xA603A, {0x8E98: ('b', B), 0xAE10: ('b', [0, 1, 9]), 0x8F24: ('b', B)}, lambda x: {0xAE08: (g := int(not x[0x8E98] and not x[0xAE10] and x[0x8F24] != 1)), 0xAF55: g}, 60, text='[AF55] = [AE08]: key on, no code clear in the last 2 s, no test mode')
    for s, f, src, cell, lim, own, out, t in (('G2', 0xA6070, 0xAF55, 0x4130, T.b2f(T.f2b(10.9)), 0xAF56, 0xAE09, 'battery 10.9 V'), ('G3', 0xA6096, 0xAF56, 0x6898, F(0xD88F8), 0xAF57, 0xAE0A, 'and outside pressure 563 mmHg (2500 m)'), ('G4', 0xA60BA, 0xAF57, 0x637C, F(0xD88FC), 0xAF58, 0xAE0B, 'and 9.6 litres of fuel'), ('G5', 0xA60DE, 0xAF56, 0x682C, F(0xD8900), 0xAF59, 0xAE0C, 'as [AE09], and coldest temperature -7 C')):
        K.fuzz(s, f, {src: ('b', B), cell: ('f', [lim - 1, lim, lim + 1])}, lambda x, src=src, cell=cell, lim=lim, own=own, out=out: {own: (g := int(x[src] == 1 and x[cell] >= lim)), out: g}, 60, text=f'[{own:04X}] = [{out:04X}]: {t}')
    K.fuzz('G6', 0xA6102, {0xAF55: ('b', B), 0x7D18: ('b', B)}, lambda x: {0xAE0D: (g := int(x[0xAF55] and not x[0x7D18])), 0xAF5A: g}, 20, text='[AE0D] = [AE08] and [7D18] = 0')
    K.fuzz('G7', 0xA6122, {0x4130: ('f', [10., 10.8, 11.])}, lambda x: {0xAE0E: int(x[0x4130] > 10.9)}, 20, text='[AE0E] = battery 10.9 V or more, nothing else asked')
    # --- H: scan values
    V8, V16 = (0x3C98, 0x3C9C, 0x3CA0, 0x3CA4, 0x3CAA), (0x3C90, 0x3CC0, 0x3CD8, 0x3CF0)
    def kept():
        e = K.machine(); a8, a16 = {a: ri(0, 255) for a in V8}, {a: ri(0, 65535) for a in V16}; e.call(0xA6908); puts(e, *((a, 'h', P(v)) for a, v in a8.items())); [put32(e, a, v) for a, v in a16.items()]; e.steps = 0; e.call(0xA6F3C); ok = all(K.get(e, a + 2, 'h') == P(v) for a, v in a8.items()) and all(get32(e, a + 4) == v for a, v in a16.items())
        puts(e, *((a, 'h', 0) for a in V8)); [put32(e, a, 0) for a in V16]; e.steps = 0; e.call(0xA6EAC); ok &= all(K.get(e, a, 'h') == P(v) for a, v in a8.items()) and all(get32(e, a) == v for a, v in a16.items())
        e.steps = 0; e.call(0xA6908); return ok and [K.get(e, a, 'b') for a in V8] == [255, 7, 0, 0, 0] and all(get32(e, a) == 0 for a in V16), ri(0, 1)
    START = {0xAF71: (1, 'b'), 0xAF72: (1, 'b'), 0xAF73: (0, 'b'), 0xAF74: (40, 'b'), 0xAF75: (128, 'b'), 0xAF76: (128, 'b'), 0xAF77: (0, 'b'), 0xAF78: (0, 'h'), 0xAF7A: (0, 'b'), 0xAF7B: (128, 'b'), 0xAF7C: (40, 'b'), 0xAF7E: (0, 'h'), 0xAF81: (4, 'b'), 0xAF82: (0, 'b'), 0xAF83: (128, 'b'), 0xAF84: (0, 'h'), 0xAF8C: (0, 'b'), 0xAF90: (0, 'b'), 0xAF98: (0, 'h'), 0xAF9A: (0, 'h'), 0xAF9C: (0, 'h'), 0xAF9E: (0, 'b'), 0xAF9F: (40, 'b'), 0xAFA0: (0, 'b'), 0xAFA1: (0, 'b'), 0xAFA2: (0, 'b'), 0xAFA3: (0, 'b'), 0xAFC0: (0, 'b')}
    def first():
        e = K.machine({0xA8A88: 0, 0xA95BA: 0}); [K.put(e, a, k, 99) for a, (v, k) in START.items()]; e.call(0xA6B90); return all(K.get(e, a, k) == v for a, (v, k) in START.items()), ri(0, 1)
    def km():
        e = K.machine(); n, d = ri(0, 2 * 10**8), ri(0, 1); [K.put(e, a, 'h', v) for a, v in ((0x36EC, 0), (0x3CB0, n >> 16), (0x3CB2, n & 65535))]; K.put(e, 0x65FC, 'f', u(0, 200)); e.call(0xA8C34); v = get32(e, 0x3CC0); return abs(v - n * 64. / 3.6e6) <= 1 and K.get(e, 0xAF8E, 'h') == v, n > 10**8
    def mins():
        e = K.machine(); n = ri(0, 3 * 10**6); [K.put(e, a, 'h', v) for a, v in ((0x3CE0, n >> 16), (0x3CE2, n & 65535))]; e.call(0xA94B0); v = get32(e, 0x3CF0); return v == (n + 1) // 60 and K.get(e, 0xAFA6, 'h') == v, n > 10**6
    if on('H'):
        trial('H1', 'the kept scan values have copies 2 (bytes) or 4 (words) further on; memory lost: readiness 255, [3C9C] = 7, the rest 0', 60, kept); trial('H2', 'start values of the scan cells [AF71]..[AFA3] and [AFC0] at key-on', 10, first)
        trial('H3', '[3CC0] = km since the codes were cleared (id 31), [AF8E] the same', 60, km); trial('H4', '[3CF0] = minutes since the codes were cleared (id 4E)', 60, mins)
        K.trials += 1; K.report('H5', (L(0x9B9A4), L(0x9BB58)) == (0xFFFF3C9C, 0xFFFF3CAA) and K.rom[0x9BB54] == 0x30, 'table bytes: id 01 byte B is [3C9C], id 30 is [3CAA]')
    K.fuzz('H6', 0xA84F6, {0x6898: ('f', [500., 740.]), 0x682C: ('f', [0., 10.]), 0xAFC0: ('b', [0])}, lambda x: {0xAFC0: int(x[0x6898] >= 563 and x[0x682C] >= 4.4)}, 30, text='[AFC0] = 1: this drive has been under 2500 m and above 4.4 C')
    # --- I: which cell is which scan-tool value
    IDS = {0xAF71: (3, 0), 0xAF72: (3, 1), 0xAF74: (5, 0), 0xAF75: (6, 0), 0xAF76: (7, 0), 0xAF77: (0xB, 0), 0xAF78: (0xC, 0), 0xAF7A: (0xD, 0), 0xAF7B: (0xE, 0), 0xAF7C: (0xF, 0), 0xAF7E: (0x10, 0), 0xAF81: (0x12, 0), 0xAF82: (0x15, 0), 0xAF83: (0x15, 1), 0xAF84: (0x1F, 0), 0xAF8C: (0x2E, 0), 0xAF8D: (0x2F, 0), 0x3CAA: (0x30, 0), 0xAF8E: (0x31, 0), 0xAF90: (0x33, 0), 0xAF98: (0x42, 0), 0xAF9A: (0x43, 0), 0xAF9C: (0x44, 0), 0xAF9E: (0x45, 0), 0xAF9F: (0x46, 0), 0xAFA0: (0x47, 0), 0xAFA1: (0x49, 0), 0xAFA2: (0x4A, 0), 0xAFA3: (0x4C, 0), 0xAFA4: (0x4D, 0), 0xAFA6: (0x4E, 0)}
    def pids():
        t, p = {}, 0x9B99C
        while K.rom[p + 1:p + 4] == bytes(3):
            for j in range(4):
                if L(p + 4 + 4 * j) >= 0xFFFF0000: t.setdefault(L(p + 4 + 4 * j) & 0xFFFF, (K.rom[p], j))
            p += 20
        return t
    if on('I'):
        t = pids(); K.trials += 1; w = {f'{a:04X}': (v, t.get(a)) for a, v in IDS.items() if t.get(a) != v}; K.report('I1', not w, f'table of scan ids at 0x09B99C (20 bytes each: id, four byte pointers): each cell sits under the id given in its name; {w or "all agree"}')
    def val(sec, f, out, k, src, rule, text, more=()):
        def one():
            e = K.machine(); x = [(ri(v[0], v[1]) if kk == 'h' else u(*v)) for a, kk, v in src]; puts(e, *((a, kk, y) for (a, kk, _), y in zip(src, x)), *more); e.call(f); w = max(0, min(255 if k == 'b' else 65535, rule(*x))); return abs(K.get(e, out, k) - w) <= 1, round(w)
        if on('I'): trial(sec, f'[{out:04X}] = {text}', 60, one)
    val('I2', 0xA86C4, 0xAF74, 'b', [(0x4144, 'f', (-40., 150.))], lambda x: x + 40, 'coolant C + 40')
    val('I3', 0xA86DC, 0xAF75, 'b', [(0x76D4, 'f', (.5, 1.5))], lambda x: x * 128, 'fuel correction AFC x 128')
    val('I4', 0xA86FE, 0xAF76, 'b', [(0x7878, 'f', (-.9, .5))], lambda x: 128 + x * 128, 'learned fuel AFL, 128 = none')
    val('I5', 0xA871E, 0xAF77, 'b', [(0x42FC, 'f', (0., 2500.))], lambda x: x * .1333, 'manifold pressure in kPa, 255 at most')
    val('I6', 0xA873A, 0xAF78, 'h', [(0x6624, 'f', (0., 8000.))], lambda x: x * 4, 'rpm x 4')
    val('I7', 0xA8752, 0xAF7A, 'b', [(0x6600, 'f', (0., 300.))], lambda x: x, 'speed in km/h')
    val('I8', 0xA8768, 0xAF7B, 'b', [(0x7E90, 'f', (-60., 60.))], lambda x: x * 2 + 128, 'timing in half degrees, 128 = 0')
    val('I9', 0xA8782, 0xAF7C, 'b', [(0x4128, 'f', (-40., 150.))], lambda x: x + 40, 'intake air C + 40')
    val('IA', 0xA879A, 0xAF7E, 'h', [(0x63B4, 'f', (0., 400.))], lambda x: x * 100, 'airflow in 0.01 g/s')
    val('IB', 0xA8916, 0xAF82, 'b', [(0x43FC, 'f', (0., 1.2))], lambda x: x * 200, 'rear sensor in 5 mV')
    val('IC', 0xA892E, 0xAF83, 'b', [(0x7904, 'f', (-.9, .5))], lambda x: 128 + x * 128, 'rear sensor fuel trim, 128 = none')
    val('ID', 0xA894E, 0xAF84, 'h', [(0x67EA, 'h', (0, 65535))], lambda x: x * 1.024, 'seconds since start')
    val('IE', 0xA8A6A, 0xAF8C, 'b', [(0x69F0, 'f', (0., 1.))], lambda x: x * 255, 'vapour valve opening')
    val('IF', 0xA8CAC, 0xAF90, 'b', [(0x689C, 'f', (400., 800.))], lambda x: x * .1333, 'outside pressure in kPa')
    val('IG', 0xA9224, 0xAF98, 'h', [(0x4130, 'f', (0., 16.))], lambda x: x * 1000, 'battery in mV')
    val('IH', 0xA9364, 0xAF9F, 'b', [(0x682C, 'f', (-40., 150.))], lambda x: x + 40, 'coldest temperature since start + 40, shown as outside air')
    val('IJ', 0xA930E, 0xAF9E, 'b', [(0x4024, 'h', (0, 65535)), (0x20F4, 'f', (0., 20.))], lambda v, r: (v * 5 / 65536 - .04 * r) * 51, 'throttle opening from the learned rest [20F4]')
    val('IK', 0xA92B8, 0xAF9C, 'h', [(0x73A4, 'f', (0., .2)), (0x798C, 'f', (0., .4)), (0x7A20, 'f', (0., .1))], lambda a, b, c: 32768 / (1 + a + b + c), 'commanded lambda x 32768, open loop', [(0x7452, 'b', 0)])
    val('IL', 0xA92B8, 0xAF9C, 'h', [(0x77C8, 'f', (.7, 1.2))], lambda a: 32768 * a, 'the same in closed loop, from [77C8]', [(0x7452, 'b', 1)])
    val('IM', 0xA923C, 0xAF9A, 'h', [(0x63C4, 'f', (1., 300.)), (0x6624, 'f', (700., 7000.))], lambda q, n: min(F(0xD8910), 100 * (q * 60 / n * 2 / F(0xD8908)) / (F(0xD890C) / F(0xD8908) * 1.184)) / .392157, 'absolute load: air per revolution against a full cylinder')
    for s_, c, src in (('IN', 0xAFA0, 0x4028), ('IO', 0xAFA1, 0x4036), ('IP', 0xAFA2, 0x4038)): val(s_, 0xA8898, c, 'b', [(src, 'h', (0, 65535))], lambda x: x >> 8, f'raw sensor word [{src:04X}] / 256')
    val('IQ', 0xA8898, 0xAFA3, 'b', [(0x8550, 'f', (0., 90.))], lambda x: x / F(0xF8A8C) * 255, 'wanted throttle plate angle, full scale 86 or so')
    K.fuzz('IR', 0xA88F6, {0x8E46: ('b', B), 0x8E7E: ('b', B)}, lambda x: {0xAF81: 1 if x[0x8E46] == x[0x8E7E] == 1 else 4}, 20, text='[AF81] = air pump: 1 on, 4 off')
    K.fuzz('IS', 0xA85FC, {0xAF72: ('b', [1, 7])}, lambda x: {0xAF72: 0}, 4, text='[AF72] = fuel state of a second bank: always 0')
    def loop():
        flt, cl, stop, old = ri(0, 1), ri(0, 1), ri(0, 1), ch([1, 2, 4]); e = K.machine({0x29808: flt, 0x22F92: stop}); puts(e, (0x7449, 'b', cl), (0xAF71, 'b', old)); e.call(0xA85B2); w = 1 if stop else 2 if cl else 1 if old == 1 else 8 if flt else 4; return g8(e, 0xAF71) == [w], w
    if on('I'): trial('IT', '[AF71] = fuel state: 1 not in closed loop yet, 2 closed loop, 4 open loop, 8 open loop by a fault', 80, loop)
    K.fuzz('IU', 0xA8518, {0x3CA4: ('h', [P(0), P(3), P(255)]), 0xAF3B: ('b', B), 0xAFC0: ('b', B)}, lambda x: {0x3CA4: P(0) if x[0xAFC0] else P(min(255, (x[0x3CA4] >> 8) + x[0xAF3B]))}, 40, text='[3CA4] = calls with [AF3B] = 1 in a row that never saw [AFC0] = 1')
    sys.exit(K.done())
