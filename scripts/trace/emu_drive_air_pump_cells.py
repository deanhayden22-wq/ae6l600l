#!/usr/bin/env python3
"""Item 814 (plan row 614): cells written by 0x082000..0x089FFF: kept self-test results and their limits, drive conditions, in-use ratios, air pump tests.
   python3 scripts/trace/emu_drive_air_pump_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
from emu_misfire_cells import table
import emu_misfire_cells as MM
K = Kit(814); M.K = K; MM.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W, F, put32, get32, trial, copies = M.W, M.F, M.put32, M.get32, M.trial, M.copies
L = lambda a: int.from_bytes(K.rom[a:a + 4], 'big')
DTC = {0x9ED90: 0, 0x9EDEC: 0, 0x9EE48: 0}
near = lambda a, b, t=2: abs(a - b) <= t
tab = lambda rec, x, y=None: table(rec, x, y).fr(0)
RES = [0x2F84 + 8 * i for i in range(22)]; MARKS = [0x3034 + 4 * i for i in range(11)]
SCAN = {}                                                     # kept value -> (group record, test, mode mask, unit, role)
for r in range(0x9C414, 0x9C770, 24):
    for role, off in (('value', 8), ('lowest', 12), ('highest', 16)): SCAN.setdefault(L(r + off) & 0xFFFF, (K.rom[r], K.rom[r + 1], K.rom[r + 2], role))


def setk(e, **_): [put32(e, a, 7) for a in RES]; [K.put(e, a, 'h', P(1)) for a in MARKS]


def kept(e, i): return [get32(e, RES[2 * i]), get32(e, RES[2 * i + 1]), K.get(e, MARKS[i], 'h')]


NO = [7, 7, P(1)]
kpa = lambda x: x * .1333 * 100


if __name__ == '__main__':
    random.seed(814)
    # --- A: copies
    if on('A'):
        for s, sv, bk, rs, V, Q, t in (('A1', 0x82298, 0x82260, 0x8250C, [0x2E98, 0x2EA0], [0x2EA8, 0x2EAC], 'P0037 and P0038'), ('A2', 0x82B20, 0x82B00, 0x8396E, [0x2EBC], [0x2EC4], 'P013A'), ('A3', 0x83A98, 0x83A78, 0x84326, [0x2EC8], [0x2ED0], 'P013B'),
                                       ('A4', 0x84418, 0x843F8, 0x84978, [0x2ED4], [0x2EDC], 'P013E'), ('A5', 0x84A92, 0x84A72, 0x84D8C, [0x2EE0], [0x2EE8], 'P013F'), ('A6', 0x8536E, 0x85326, 0x85D14, [0x2EF4, 0x2EFC, 0x2F04, 0x2F0C], [0x2F14, 0x2F18], 'P0441'),
                                       ('A7', 0x88238, 0x88200, 0x884A4, [0x2F4C, 0x2F54], [0x2F5C, 0x2F60], 'P2432 and P2433'), ('A8', 0x88F72, 0x88E54, 0x8C0F8, RES, MARKS, 'air pump tests')): copies(s, sv, bk, rs, V, Q, t)
        want = {0x2F84: (0xB0, 3, 'value'), 0x2F8C: (0xB0, 3, 'lowest'), 0x2F94: (0xB3, 3, 'value'), 0x2F9C: (0xB3, 3, 'lowest'), 0x2FB4: (0xB4, 3, 'value'), 0x2FBC: (0xB4, 3, 'lowest'), 0x2FA4: (0xB5, 3, 'value'), 0x2FAC: (0xB5, 3, 'lowest'), 0x2FC4: (0xB6, 3, 'value'), 0x2FCC: (0xB6, 3, 'lowest'),
                0x2FD4: (0xB8, 3, 'value'), 0x2FDC: (0xB8, 3, 'highest'), 0x2FE4: (0xB9, 3, 'value'), 0x2FEC: (0xB9, 3, 'highest'), 0x2FF4: (0xBA, 3, 'value'), 0x2FFC: (0xBA, 3, 'highest'), 0x3004: (0xB0, 4, 'value'), 0x300C: (0xB0, 4, 'lowest'), 0x3014: (0xBB, 4, 'value'), 0x301C: (0xBB, 4, 'lowest'),
                0x3024: (0xBC, 4, 'value'), 0x302C: (0xBC, 4, 'lowest'), 0x2EF4: (0xCB, 3, 'value'), 0x2EFC: (0xCB, 3, 'lowest'), 0x2F04: (0xCC, 3, 'value'), 0x2F0C: (0xCC, 3, 'lowest')}
        bad = [hex(a) for a, (t, m, r) in want.items() if (SCAN[a][0], SCAN[a][1], SCAN[a][3]) != (t, m, r)]
        K.report('A9', not bad, f'service 06 records at 0x09C568 and 0x09C658: which kept cell is value, lowest or highest of which test; differ {bad}')
    # --- B: rear heater codes and output chip
    def heater():
        e = K.machine({**DTC, 0xCA72: 0}); al, c1, c2, line = ri(0, 4) > 0, ch([0, 3, 1250, 1251]), ch([0, 3, 320, 321]), ri(0, 1)
        for a, k, v in ((0xA430, 'b', al), (0xA42C, 'h', c1), (0xA42E, 'h', c2), (0x444C, 'b', 2 * line), (0x2EA8, 'h', P(1)), (0x2EAC, 'h', P(1))): K.put(e, a, k, v)
        put32(e, 0x2E98, 7); put32(e, 0x2EA0, 7); e.call(0x823C4); g = [get32(e, 0x2E98), K.get(e, 0x2EA8, 'h'), get32(e, 0x2EA0), K.get(e, 0x2EAC, 'h')]
        d1, d2 = al and (c1 > 1250 or not line), al and (c2 > 320 or line); return g == ([c1, P(0)] if d1 else [7, P(1)]) + ([c2, P(0)] if d2 else [7, P(1)]), (bool(d1), bool(d2))
    if on('B'): trial('B1', f'[2E98] / [2EA0] = 8 ms passes with the heater line wrong at the last P0037 / P0038 judgement (limits {W(0xC499C)}, {W(0xC499E)}), marks [2EA8] / [2EAC] := 0 then', 300, heater)
    def chip():
        x = {'silent': ri(0, 1), 'off': ri(0, 1), 'sf': ri(0, 1), 'sg': ri(0, 1), 'bad': ri(0, 1)}; e = K.machine({0x584C8: 1, 0xCAC4: x['bad']}); c1, c2 = ri(18, 22), ri(18, 22)
        for a, k, v in ((0x97F0, 'b', x['silent']), (0x8E98, 'b', x['off']), (0xA43C, 'b', 0), (0xA43E, 'h', c1), (0xA440, 'h', c2), (0x2EB0, 'h', P(0)), (0x2EB2, 'h', P(x['sf'])), (0x2EB4, 'h', P(x['sg']))): K.put(e, a, k, v)
        e.call(0x825E8); f = x['silent'] and c1 >= 20 or x['bad'] and c2 >= 20; good = not x['silent'] and not x['bad']
        serv = not x['off'] and (x['sf'] or x['sg']); done = good or (not x['off'] and not x['sf'] and x['sg'])
        kept_f = 1 if f else 0 if good else int(not x['off'] and x['sf'])
        return (K.get(e, 0xA43C, 'b'), K.get(e, 0x2EB0, 'b'), K.get(e, 0x2EB2, 'b')) == (done, kept_f, 0 if serv else x['sf']), (bool(done), kept_f, bool(serv))
    if on('B'): trial('B2', '[A43C] = 1 once the output chips were found good; [2EB2] = 1 (found bad in the service mode) is taken over into [2EB0] and cleared', 600, chip)
    # --- C: throttle spring tests
    keyoff = {0x8CAC: ('b', [1]), 0x212C: ('b', [1]), **{a: ('b', [0]) for a in (0x30B4, 0x30B6, 0x30B8, 0x30BA, 0x30B0)}, 0x233C: ('b', [0, 0, 1])}
    s1, e1, s2, e2 = W(0xD61D4) - 1, W(0xD61D6) - 1, W(0xD61D8) - 1, W(0xD61DA) - 1
    K.fuzz('C1', 0x8294A, {0x6228: ('f', (0.0, 80.0)), 0x8C9C: ('h', [s1 - 1, s1, s1 + 1]), 0xA444: ('f', [9.0])}, lambda x: {0xA444: x[0x6228] if x[0x8C9C] == s1 else None}, 60, text=f'[A444] = plate position at key-off pass {s1}')
    K.fuzz('C2', 0x87F7A, {**keyoff, 0x6228: ('f', (10.0, 20.0)), 0x8CE0: ('f', [15.0]), 0x8C9C: ('h', [s2 - 1, s2, s2, s2, e2 - 1, e2 + 1]), 0xA5DE: ('b', B), 0xA5D8: ('f', [9.0])},
           lambda x: (lambda go, t: {0xA5DE: 0 if not go else 1 if t else x[0xA5DE], 0xA5D8: x[0x6228] if t else None})(s2 <= x[0x8C9C] < e2 + 1 and not x[0x233C], s2 <= x[0x8C9C] < e2 + 1 and not x[0x233C] and x[0x8C9C] == s2 and abs(x[0x6228] - 15) < 2), 300,
           text=f'[A5DE] = return spring test running, from pass {s2} when the plate is within 2 of its target; [A5D8] = plate position then')
    K.fuzz('C3', 0x82882, {**keyoff, 0x6228: ('f', (0.0, 30.0)), 0x8CE0: ('f', [15.0]), 0x8C9C: ('h', [s1 - 1, s1, s1, s1, e1 - 1, e1 + 1]), 0xA44A: ('b', B)},
           lambda x: {0xA44A: 0 if not (s1 <= x[0x8C9C] < e1 + 1 and not x[0x233C]) else 1 if x[0x8C9C] == s1 and abs(x[0x6228] - 15) < F(0xC4B30) else x[0xA44A]}, 300, text=f'[A44A] = opening spring test running, from pass {s1} when the plate is within {F(0xC4B30):g} of its target')
    def spring():
        e = K.machine(); n, run, p, c = ch([e1 - 1, e1]), ri(0, 1), u(0, 20), ri(0, 3)
        for a, k, v in ((0x6228, 'f', p), (0x8C9C, 'h', n), (0xA44A, 'b', run), (0xA444, 'f', 10.), (0xA448, 'h', c), (0xA44B, 'b', 0), (0x2EB8, 'h', P(1))): K.put(e, a, k, v)
        e.call(0x82974); d = run and n == e1; return (K.get(e, 0xA44B, 'b'), K.get(e, 0x2EB8, 'h')) == ((1, P(0)) if d else (0, P(1))), bool(d)
    def ret():
        e = K.machine(); n, run, p, c = ch([e2 - 1, e2]), ri(0, 1), u(5, 12), ri(0, 4)
        for a, k, v in ((0x6228, 'f', p), (0x8C9C, 'h', n), (0xA5DE, 'b', run), (0xA5D8, 'f', 10.), (0xA5DC, 'h', c), (0x65A9, 'b', 0), (0xA5E1, 'b', 0), (0x2F48, 'h', P(7))): K.put(e, a, k, v)
        e.call(0x8804A); c2 = c + (10 - p >= 2); w = P(7) if not run else P(0) if c2 >= 3 else P(1) if n == e2 else P(7); return K.get(e, 0x2F48, 'h') == w, w
    if on('C'):
        trial('C4', f'at pass {e1} of a running opening spring test [A44B] := 1 and [2EB8] := 0, whatever the plate did (limits 0)', 200, spring)
        trial('C5', f'[2F48] := 0 once the plate fell 2 or more in 3 passes, := 1 when not by pass {e2}', 300, ret)
    # --- D: exhaust temperature estimate
    def fuel():
        e = K.machine({0x22F92: (stop := int(ri(0, 4) == 0))}); duty, seen, inj, rpm = ch([0., 50.]), ri(0, 1), u(500, 12000), u(500, 7000); t = [u(0, .5) for _ in range(4)]
        for a, k, v in ((0x7D94, 'f', inj), (0x7DA4, 'f', 1.), (0x6624, 'f', rpm), (0x8D7C, 'f', duty), (0xA49C, 'b', seen), (0x798C, 'f', t[0]), (0x7A20, 'f', t[1]), (0x7C1C, 'f', t[2]), (0x7BDC, 'f', t[3]), (0xA45C, 'f', 9.)): K.put(e, a, k, v)
        e.call(0x82D76); s = 0 if stop else 1 if duty > 0 else seen; q = inj * rpm / 60000
        w = tab(0xAB9F4, q) - tab(0xABA00, t[0]) - tab(0xABA0C, t[1]) - tab(0xABA24, t[2]) - tab(0xABA18, t[3]) if s else 0.
        return K.get(e, 0xA49C, 'b') == s and abs(K.get(e, 0xA45C, 'f') - w) < .05, (s, stop)
    if on('D'): trial('D1', '[A49C] = 1 once the rear heater was on with the engine running; [A45C] = table 0x0AB9F4 (injector time x rpm) less four enrichment tables, 0 before', 200, fuel)
    K.fuzz('D2', 0x82E68, {0x8D7C: ('f', (0.0, 100.0)), 0x4130: ('f', (8.0, 15.0))}, lambda x: {0xA460: ('f', x[0x8D7C] / tab(0xAF3AC, x[0x4130]))}, 60, text='[A460] = rear heater duty / table 0x0AF3AC (battery volts)')
    for cut in B: K.fuzz(f'D3{cut}', 0x82E96, {0xA492: ('h', [0, 5, 65535])}, lambda x, cut=cut: {0xA492: ('h', min(x[0xA492] + 1, 65535) if cut else 0)}, 6, stubs={0x3AB20: cut}, text=f'[A492] counts passes of a fuel cut (cut = {cut}), not of low heater power')
    K.fuzz('D4', 0x82EC2, {0x6350: ('f', (60.0, 100.0)), 0x682C: ('f', (0.0, 50.0)), 0x218C: ('f', (60.0, 110.0)), 0x8EAC: ('f', [100.0, 900.0, 5000.0]), 0xA49D: ('b', [0]), 0xA464: ('f', [1.0])},
           lambda x: {0xA464: ('f', 175.0 if x[0x6350] >= 75 and x[0x218C] - x[0x6350] <= 5 and x[0x8EAC] <= 900 and x[0x682C] >= 20 else x[0x682C])}, 300, stubs={0x2F8EA: 1}, text='[A464] = start of the exhaust temperature estimate: 175 C after a stop of 15 min or less with a hot engine, else the coldest temperature')
    K.fuzz('D5', 0x84AC2, {0xA52E: ('b', B), 0xADAC: ('b', [0])}, lambda x: {0xA52F: 1, 0xA52E: 1}, 4, stubs={0x3AB20: 1, 0x582D2: 1, 0x21D9A: 0, 0x84B1A: 0}, text='[A52E] = fuel cut now; [A52F] := the same at the end of the pass, so it is last pass in the next')
    def cutedge():
        e = K.machine({0x3AB20: (c := ri(0, 1)), 0x582D2: 1, 0x21D9A: 0}); old = ri(0, 1); K.put(e, 0xA52F, 'b', old); K.put(e, 0xA52E, 'b', 1 - c); e.call(0x84AC2); return (K.get(e, 0xA52E, 'b'), K.get(e, 0xA52F, 'b')) == (c, c), (old, c)
    if on('D'): trial('D6', 'the same with the real 0x084B1A', 20, cutedge)
    # --- E: vapour flow
    def passive():
        e = K.machine(DTC); n, al, w = ri(40, 90), ri(0, 5) > 0, ch([93, 94]); lim = W(0xC4A88)
        for a, k, v in ((0xA569, 'b', al), (0x69F4, 'f', 1.), (0x69F0, 'f', .5), (0x6898, 'f', 760.), (0x620C, 'f', 400.), (0xA558, 'h', w), (0xA55A, 'h', n), (0xA554, 'h', 5), (0xA56E, 'h', 0), (0xA570, 'h', 0), (0xA55E, 'h', 9), (0xA560, 'h', 9), (0xA568, 'b', 0), (0x2F14, 'h', P(1))): K.put(e, a, k, v)
        put32(e, 0x2EF4, 7); put32(e, 0x2EFC, 7); e.call(0x85500); d = al and w >= 94; g = (K.get(e, 0xA55E, 'h'), K.get(e, 0xA560, 'h'), K.get(e, 0xA568, 'b'), get32(e, 0x2EF4), get32(e, 0x2EFC), K.get(e, 0x2F14, 'h'))
        if not d: return g == (9, 9, 0, 7, 7, P(1)), 'none'
        if n < lim: return g == (n, lim, 1, 7, 7, P(1)), 'ask'
        return g[:3] == (9, 9, 0) and near(g[3], n * 3.2) and near(g[4], lim * 3.2) and g[5] == P(0), 'pass'
    def active():
        e = K.machine(DTC); pa = 133.3219 / .25; fall, t = u(0, 10), W(0xC4A92) + W(0xC4A94) + W(0xC4A96) + ch([-3, 3])
        for a, k, v in ((0xA56A, 'b', 1), (0xA564, 'h', t), (0xA566, 'h', 1), (0xA54C, 'f', 20. + fall), (0x7E68, 'f', 20.), (0x6898, 'f', 760.), (0x61FC, 'f', 400.), (0x637C, 'f', 30.), (0xA55E, 'h', 11), (0xA560, 'h', 63), (0x2F14, 'h', P(1)), (0x2F18, 'h', P(1))): K.put(e, a, k, v)
        for a in (0x2EF4, 0x2EFC, 0x2F04, 0x2F0C): put32(e, a, 7)
        e.call(0x85A10); g = [get32(e, a) for a in (0x2EF4, 0x2EFC, 0x2F04, 0x2F0C)] + [K.get(e, a, 'h') for a in (0x2F14, 0x2F18)]
        if fall >= 5: return g[:2] == [0, 0] and near(g[2], fall * pa, 3) and near(g[3], 5 * pa) and g[4:] == [P(1), P(0)], 'pass'
        if t > W(0xC4A92) + W(0xC4A94) + W(0xC4A96): return near(g[0], 35) and near(g[1], 63 * 3.2) and near(g[2], fall * pa, 3) and near(g[3], 5 * pa) and g[4:] == [P(0)] * 2, 'fail'
        return g == [7, 7, 7, 7, P(1), P(1)], 'wait'
    if on('E'):
        trial('E1', 'passive test: a good result goes to [2EF4] and its limit 63 to [2EFC] (both x 3.2), [2F14] := 0; a poor one to [A55E] and [A560] and asks for the active test', 300, passive)
        trial('E2', 'active test: [2F04] = pressure fall, [2F0C] = limit 5 mmHg, both in 0.25 Pa, [2F18] := 0; on a fail also the passive result from [A55E] / [A560]', 300, active)
    # --- F: drive conditions
    def cond():
        e = K.machine({0x22F92: (stop := int(ri(0, 7) == 0))}); al, pa, t, v, idle = ri(0, 5) > 0, ch([560., 600., 600., 600.]), ch([-7., 0., 20., 36.]), ch([1., 20., 41.]), ri(0, 1); n = [ch([585, 586]), ch([292, 293]), ch([28, 29]), ch([585, 586])]
        for a, k, x in ((0x6898, 'f', pa), (0x682C, 'f', t), (0x65FC, 'f', v), (0x64F5, 'b', idle), (0xA5AF, 'b', al), *((0xA5A6 + 2 * i, 'h', n[i]) for i in range(4)), *((0xA59F + i, 'b', 0) for i in range(4)), (0xA5A3, 'b', 9)): K.put(e, a, k, x)
        e.call(0x876DC); go = al and not stop; base = go and pa >= 562.999 and t >= -6.67
        w = [int(bool(c)) for c in (base and n[0] >= 586, base and v >= 40.23 and n[1] >= 293, base and idle and v <= 1.61 and n[2] >= 29, go and 4.44 <= t <= 35 and n[3] >= 586)] + [0 if al else 1]
        return [K.get(e, 0xA59F + i, 'b') for i in range(5)] == w, tuple(w)
    if on('F'): trial('F1', '[A59F] 600 s run, [A5A0] 300 s at 40 km/h or more, [A5A1] 30 s of idle standing, all at -6.67 C and 563 mmHg or more; [A5A2] 600 s run with the coldest temperature at 4.4..35 C; [A5A3] = 1 counting stopped by a sensor code', 800, cond)
    def sens():
        e = K.machine({0x582AC: 1}); bits = [ri(0, 4) == 0 for _ in range(2)]
        for i, b in enumerate(bits): r = 0x9A836 + 20 * i; idx, bit = K.rom[r], K.rom[r + 1]; a = 0x399E + 2 * idx; K.put(e, a, 'b', K.get(e, a, 'b') | (bit if b else 0))
        e.call(0x870F4); return K.get(e, 0xA5B0, 'b') == (not any(bits)), any(bits)
    if on('F'): trial('F2', '[A5B0] = 1 while neither P0335 nor P0336 is stored: starts may be counted', 100, sens)
    # --- G: in-use ratios
    def cams():
        e = K.machine(); r = [ri(0, 3) * 1000 for _ in range(2)]; d = [ri(1, 5) * 10 for _ in range(2)]; c = [ri(0, 9) for _ in range(2)]
        for i, (ra, n, p) in enumerate(((0xAC1A, 0x30DC, 0x30E0), (0xAC36, 0x310C, 0x3110))): K.put(e, ra, 'h', r[i]); put32(e, n, c[i]); put32(e, p, d[i])
        e.call(0x878E2); i = 1 if r[1] < r[0] or (r[1] == r[0] and d[1] > d[0]) else 0; return (get32(e, 0x2F28), get32(e, 0x2F2C)) == (c[i], d[i]), i
    def rear():
        e = K.machine(); r = [ri(0, 3) * 1000 for _ in range(2)]; d = [ri(1, 5) * 10 for _ in range(2)]; c = [ri(0, 9) for _ in range(2)]
        for i, (ra, n, p) in enumerate(((0xA3F0, 0x2E40, 0x2E44), (0xA424, 0x2E84, 0x2E88))): K.put(e, ra, 'h', r[i]); put32(e, n, c[i]); put32(e, p, d[i])
        e.call(0x87AD0); g = get32(e, 0x2F38), get32(e, 0x2F3C); i = 1 if r[1] < r[0] else 0 if r[0] < r[1] else 0 if d[0] >= d[1] else 1; return g == (c[i], d[i]), (i, r[0] == r[1])
    def front():
        e = K.machine(); r = [ri(0, 3) * 1000 for _ in range(3)]; d = [ri(1, 9) * 10 for _ in range(3)]; c = [ri(0, 9) for _ in range(3)]
        K.put(e, 0x931C, 'h', r[0]); K.put(e, 0x931E, 'h', r[1]); put32(e, 0x2394, r[2])
        for i, (n, p) in enumerate(((0x2358, 0x2360), (0x235C, 0x2364), (0x238C, 0x2390))): put32(e, n, c[i]); put32(e, p, d[i])
        e.call(0x87A02); g = get32(e, 0x2F30), get32(e, 0x2F34); return g in [(c[i], d[i]) for i in range(3) if r[i] == min(r)], r.index(min(r))
    if on('G'):
        trial('G1', '[2F28] / [2F2C] = tests done / drives of the cam with the lower ratio', 200, cams)
        trial('G2', '[2F38] / [2F3C] = the same for the two rear sensor tests (P0140 group, response group)', 200, rear)
        trial('G3', '[2F30] / [2F34] = the same for the three front sensor tests (P2196, P2195, slow sensor)', 300, front)
        e = K.machine({0x317C: 0, 0x3190: 0}); src = [0x2F30, 0x2F34, None, None, 0x2F28, 0x2F2C, 0x2F74, 0x2F78]; [put32(e, a, 1000 + i) for i, a in enumerate(src) if a]; put32(e, 0x2F38, 2001); put32(e, 0x2F3C, 2002)
        e.call(0xA9BA0, regs={4: A(0x8000)}); w = [K.get(e, 0x8001 + 2 * i, 'b') << 8 | K.get(e, 0x8002 + 2 * i, 'b') for i in range(20)]
        K.report('G4', w[6:8] == [1000, 1001] and w[10:14] == [1004, 1005, 1006, 1007] and w[16:18] == [2001, 2002], f'service 09 tracking list: numbers 7, 8 = front sensor, 11, 12 = cams, 13, 14 = air pump, 17, 18 = rear sensor: {w}')
    def drives():
        e = K.machine({0x582D2: (ok := int(ri(0, 4) > 0)), 0x9ED90: 0}); n, c, t, cnt, blk, done, cntd = ri(5, 9), ri(1, 4), ch([312, 313]), ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 1); put32(e, 0x2F74, c); put32(e, 0x2F78, n)
        for a in range(0xADAC, 0xADAC + 90): K.put(e, a, 'b', 0 if done else 255)
        for a in range(0xAD52, 0xAD52 + 90): K.put(e, a, 'b', 0)
        for a, k, v in ((0xA59D, 'b', cnt), (0xA714, 'h', t), (0xA5A3, 'b', blk), (0xA731, 'b', 0), (0xA732, 'b', cntd)): K.put(e, a, k, v)
        e.call(0x8BDB8); w = c + (ok and done and not blk), n + (ok and cnt and t >= 313 and not cntd); g = get32(e, 0x2F74), get32(e, 0x2F78); return g == w, (w[0] > c, w[1] > n)
    def ratio():
        e = K.machine(); c, n = ri(0, 50), ri(0, 50); put32(e, 0x2F74, c); put32(e, 0x2F78, n); e.call(0x8C034); g = get32(e, 0x2F7C); return near(g, min(c / n * 8192, 65535)) if n else g == 65535, n == 0
    if on('G'):
        trial('G5', '[2F74] = drives with all pump tests done, [2F78] = drives with the pump on 10 s and [A59D] = 1', 400, drives)
        trial('G6', '[2F7C] = [2F74] / [2F78] in steps of 1/8192: so [2F74] is the tested count, not the possible one', 300, ratio)
    # --- H: memory checks
    K.fuzz('H1', 0x86394, {0x5B88: ('b', B), 0x5B89: ('b', B), 0xA590: ('b', [0])}, lambda x: {0xA590: int(not x[0x5B88] and not x[0x5B89])}, 20, text='[A590] = 1: the power-on RAM test was good')
    for a, f, c, t in (('H2', 0x86362, (0x8345, 0xA594), 'double value'), ('H3', 0x87C64, (0x8344, 0xA5B8), 'ROM')):
        K.fuzz(a, f, {c[0]: ('b', [0, 1, 2]), c[1]: ('b', [1])}, lambda x, c=c: {c[1]: int(x[c[0]] != 1)}, 10, text=f'[{c[1]:04X}] := 0 when the {t} check answer was sent')
    def rom(entry):
        e = K.machine({0x1002A: 0, 0x100CE: (b := ri(0, 1)), 0x87E78: b}); K.put(e, 0xA5B4, 'b', 0); K.put(e, 0xA5B5, 'b', 0); K.put(e, 0xA5B8, 'b', 0); K.put(e, 0x2F44, 'h', P(0)); K.put(e, 0x2F46, 'h', P(0)); K.put(e, 0xA5D4, 'h', n := ri(W(0xC4824) - 2, W(0xC4824))); K.put(e, 0xA5D2, 'h', 1); K.put(e, 0xAF3D, 'b', 0); e.call(entry)
        good = not b and (entry == 0x87C9E or n + 1 >= W(0xC4824)); return (K.get(e, 0xA5B4 if entry == 0x87C9E else 0xA5B5, 'b'), K.get(e, 0xA5B8, 'b')) == (good, 1), bool(good)
    if on('H'):
        trial('H4', '[A5B4] = 1: the checksum of the whole ROM was good at key-on; [A5B8] := 1 answer ready', 30, lambda: rom(0x87C9E)); trial('H5', f'[A5B5] = 1: {W(0xC4824)} ROM regions in a row were good while running; [A5B8] := 1', 60, lambda: rom(0x87D28))
    def dbl():
        e = K.machine(); K.put(e, 0xA594, 'b', 0); e.max_steps = 400000; e.call(0x8641C); return K.get(e, 0xA594, 'b') == 1
    if on('H'): K.report('H6', dbl(), '[A594] := 1 after the sums of the double values were made (0x08641C)')
    # --- I: air pump, timing and pressure
    def times():
        e = K.machine(); off, pump, seen = ri(0, 3) == 0, ri(0, 3) > 0, ri(0, 1); air, bat = ch([10., 30., 50.]), ch([14., 15.5]); n = [ri(0, 900) for _ in range(4)]
        for a, k, v in ((0x8E48, 'b', off), (0x8E46, 'b', pump), (0x63CC, 'f', air), (0x63B0, 'f', bat), (0xA81B, 'b', seen)): K.put(e, a, k, v)
        for i in range(4): put32(e, 0x2F64 + 4 * i, n[i])
        e.call(0x89124); w = [0] * 4 if off and not seen else [n[i] + int(bool(pump and c)) for i, c in enumerate((1, air > 25, air > 40, bat > 15))]; return [get32(e, 0x2F64 + 4 * i) for i in range(4)] == w, (bool(off and not seen), pump)
    def rise():
        e = K.machine(); al, got, pump, was, off, p = ri(0, 4) > 0, ri(0, 1), ri(0, 1), ri(0, 1), ch([94, 95]), u(700, 900)
        for a, k, v in ((0x6570, 'f', p), (0x8E46, 'b', pump), (0xA736, 'b', al), (0xA737, 'b', got), (0xA5F4, 'f', 740.), (0xA5F8, 'f', 3.), (0xA81E, 'b', was)): K.put(e, a, k, v)
        put32(e, 0x2F80, off); e.call(0x89340); t = al and not got and off > 94 and pump and not was; g = K.get(e, 0xA5F4, 'f'), K.get(e, 0xA5F8, 'f'), K.get(e, 0xA737, 'b')
        w = (740., 0., 0) if not al else (740., p - 740, 1) if got else (p, 3., 1) if t else (740., 3., 0); return all(abs(a - b) < 1e-3 for a, b in zip(g, w)), (al, got, bool(t))
    if on('I'):
        trial('I1', '[2F64] pump on, [2F68] of these over 25 g/s, [2F6C] over 40 g/s, [2F70] [63B0] over 15; zeroed when [8E48] becomes 1', 300, times)
        trial('I2', '[A5F4] = line pressure when the pump came on after 3 s or more off, [A737] = 1 it is taken; [A5F8] = pressure less it', 400, rise)
    K.fuzz('I3', 0x8922C, {0xA7D8: ('h', (0, 65535)), 0xA7D6: ('h', (0, 65535)), 0x402E: ('h', (0, 65535))}, lambda x: {0xA5EC: ('f', x[0xA7D8] * 5 / 65536), 0xA7D8: x[0xA7D6], 0xA7C2: ('h', x[0x402E])}, 40, text='[A5EC] = air line sensor volts 12 samples of 4 ms ago')
    def condit(entry, flag, cnt, cut, lim, extra, good, text):
        def one():
            e = K.machine({0x3AB20: (c := int(ri(0, 7) == 0))}); n, nc, cap, al = lim + ri(-1, 1), 40, ri(0, 7) > 0, ri(0, 7) > 0; x = {a: ch(v) for a, v in extra.items()}
            for a, v in x.items(): K.put(e, a, 'f', v)
            for a in range(0x2F64, 0x2F74, 4): put32(e, a, 0)
            hot = entry == 0x89678 and ri(0, 5) == 0
            if hot: put32(e, 0x2F68, 126)
            for a, k, v in ((0xA735, 'b', al), (0xA737, 'b', cap), (cut, 'h', nc), (cnt, 'h', n), (flag, 'b', 0)): K.put(e, a, k, v)
            e.call(entry); w = al and cap and not c and not hot and good(x) and n >= lim; return K.get(e, flag, 'b') == bool(w), bool(w)
        return one
    if on('I'):
        trial('I4', '[A73A] = 1: 31 passes at 2..25 g/s under 4000 rpm, no fuel cut, pump time within its limits', 400, condit(0x89678, 0xA73A, 0xA7E4, 0xA7E2, 31, {0x63C4: [1., 10., 10., 30.], 0x6624: [1400., 1400., 4100.]}, lambda x: 2 < x[0x63C4] <= 25 and x[0x6624] <= 4000, ''))
        trial('I5', '[A73C] = 1: 31 passes at load 0.2 or more without a fuel cut', 300, condit(0x89830, 0xA73C, 0xA7EC, 0xA7EA, 31, {0x63F8: [.1, .3, .3], 0x62DC: [0., 10.]}, lambda x: x[0x63F8] >= .2, ''))
    K.fuzz('I6', 0x89770, {0x63C4: ('f', (0.0, 100.0)), 0x6624: ('f', (500.0, 6000.0)), 0xA735: ('b', [1]), 0xA737: ('b', [1]), 0xA7E6: ('h', [100]), 0xA7E8: ('h', [100]), 0x365C: ('h', (0, 9)), 0xA73B: ('b', [1])}, lambda x: {0xA73B: 0}, 60, stubs={0x3AB20: 0}, text='[A73B] is always 0: its table 0x0AC208 holds only zeros')
    def steps():
        e = K.machine(); al = ri(0, 1); K.put(e, 0xA72A, 'b', 4); K.put(e, 0xA72B, 'b', 4); K.put(e, 0xA7C0, 'h', t := ch([W(0xC4A06) - 1, W(0xC4A06), W(0xC4A08)])); [K.put(e, a, 'b', v) for a, v in ((0xA755, al), (0xA746, 1), (0xA73E, 0))]; e.call(0x89948)
        d = t >= W(0xC4A08) or (t >= W(0xC4A06) and al); return (K.get(e, 0xA73E, 'b'), K.get(e, 0xA72B, 'b')) == ((1, 1) if d else (0, 4)), d
    if on('I'): trial('I7', '[A73E] := 1 when the fourth valve step is over: the results may be judged', 100, steps)
    # --- J: pulse tests
    for s, entry, base, step, (act, good, don, win), (val, lim, pul, tb) in (('J1', 0x89AB6, 0xA716, 2, (0xA73F, 0xA741, 0xA742, 0xA72C), (0xA608, 0xA60C, 0xA614, 0xA61C)), ('J2', 0x89D28, 0xA71A, 4, (0xA743, 0xA745, 0xA746, 0xA72D), (0xA620, 0xA624, 0xA62C, 0xA634))):
        def judge(entry=entry, step=step, act=act, good=good, don=don, win=win, val=val, lim=lim, pul=pul, tb=tb, s=s):
            e = K.machine(); st, b, n, d, w, p, m, rise_, ect = ch([step, step, step, 1]), ri(0, 5) > 0, ch([3, 4]), ri(0, 4) == 0, ri(0, 2), u(0, 9), u(0, 9), u(10, 300), u(0, 90); held = ri(0, 4) > 0
            for a, k, v in ((0xA72A, 'b', st), (0xA72B, 'b', st), (0xA73B, 'b', b), (0xA7F0 if step == 2 else 0xA7F2, 'h', n - 1), (0xA7F4, 'h', 99 * held), (0x63C4, 'f', 10.), (don, 'b', d), (good, 'b', 0), (win, 'b', w), (pul, 'f', p), (tb, 'f', m), (0xA5F4, 'f', rise_), (0x6354, 'f', ect), (0x365C, 'h', 5), (val, 'f', 99.), (lim, 'f', 99.)): K.put(e, a, k, v)
            e.call(entry); run = st == step and b and n >= 4 and not d and (held or step == 2); l = m * tab(0xABB14, rise_) * tab(0xABB20, ect); ok = run and w >= 1 and p >= l; fin = run and w >= K.rom[0xC47B8]
            g = [K.get(e, a, 'b') for a in (act, good, don)] + [K.get(e, val, 'f'), K.get(e, lim, 'f')]; x = (p, l) if ok or fin else (99., 99.)
            return g[:3] == [bool(run), bool(ok), bool(fin or d)] and all(abs(a - b) < 1e-3 for a, b in zip(g[3:], x)), (bool(run), bool(ok), bool(fin))
        if on('J'): trial(s, f'step {step}: [{act:04X}] judged now, [{good:04X}] = 1 strong enough, [{don:04X}] = 1 measured; [{val:04X}] = pulses, [{lim:04X}] = limit = [{tb:04X}] x two tables', 500, judge)
    for s, entry, act, end, mv, n_, sm, lsum, cnt, pul, tb, win in (('J3', 0x89C18, 0xA73F, 0xA740, 0xA610, 0xA716, 0xA618, 0xA618, 0xA718, 0xA614, 0xA61C, 0xA72C), ('J4', 0x89F12, 0xA743, 0xA744, 0xA628, 0xA71A, 0xA630, 0xA630, 0xA71C, 0xA62C, 0xA634, 0xA72D)):
        def summ(entry=entry, act=act, end=end, mv=mv, n_=n_, lsum=lsum, cnt=cnt, pul=pul, tb=tb, win=win):
            e = K.machine(); a_, f_, s_, d_, l_, c_, w_ = ri(0, 3) > 0, ri(0, 1), u(0, 9), u(0, .5), u(0, 50), ri(1, 200), ri(0, 3)
            for a, k, v in ((act, 'b', a_), (end, 'b', f_), (mv, 'f', s_), (0x95EC, 'f', d_), (lsum, 'f', l_), (cnt, 'h', c_), (n_, 'h', c_), (win, 'b', w_), (pul, 'f', 7.), (tb, 'f', 8.)): K.put(e, a, k, v)
            e.call(entry); g = K.get(e, pul, 'f'), K.get(e, tb, 'f'), K.get(e, win, 'b'); w = (0., 0., 0) if not a_ else (s_ + d_, l_ / (c_ + 1), w_ + 1) if f_ else (7., 8., w_)
            return all(abs(x - y) < 1e-2 for x, y in zip(g, w)), (a_, f_)
        if on('J'): trial(s, f'[{pul:04X}] = sum of the pressure sensor movements of the finished window, [{tb:04X}] = mean of a limit table that holds only 0, [{win:04X}] = finished windows', 300, summ)
    def both():
        e = K.machine(); a_, f_, s_, d_, lo, w_ = ri(0, 3) > 0, ri(0, 1), u(0, 9), u(0, .5), u(0, 9), ri(0, 3)
        for a, k, v in ((0xA750, 'b', a_), (0xA751, 'b', f_), (0xA67C, 'f', s_), (0xA680, 'f', lo), (0x95EC, 'f', d_), (0xA71E, 'h', 3), (0xA730, 'b', w_)): K.put(e, a, k, v)
        e.call(0x8A9F2); w = 327680. if not a_ else min(lo, s_ + d_) if f_ else lo; return abs(K.get(e, 0xA680, 'f') - w) < 1e-2, (a_, f_)
    if on('J'): trial('J5', '[A680] = smallest movement sum of the windows with both valves shut; 327680 = none yet', 300, both)
    # --- L: what goes into the kept results
    def p0410():
        e = K.machine(DTC); n, r, good, dn, al = ch([87, 88]), u(0, 20), ri(0, 1), ri(0, 1), ri(0, 3) > 0; setk(e)
        for a, k, v in ((0x63C4, 'f', 10.), (0x67EE, 'h', 5), (0x8E46, 'b', 1), (0x8E7E, 'b', 1), (0xA735, 'b', al), (0xA737, 'b', 1), (0xA7DA, 'h', 99), (0xA7DC, 'h', 99), (0xA7DE, 'h', n), (0xA7E0, 'h', n), (0xA5F8, 'f', r), (0xA5FC, 'f', 12.), (0xA600, 'f', 7.), (0xA73E, 'b', dn), (0xA739, 'b', good), (0xA75D, 'b', 1), (0xA738, 'b', 0)): K.put(e, a, k, v)
        e.call(0x8942E); g = kept(e, 0); bad = al and r < 7 and n >= 88; g7 = al and r >= 7 and n >= 88; ok = dn and (good or g7) and not bad
        w = None if not (bad or ok) else r if bad or g7 else 12.; return g == NO if w is None else near(g[0], kpa(w)) and near(g[1], kpa(7)) and g[2] == P(0), (bool(bad), bool(ok))
    def pulses(entry, i, p, l, don, other, done2, rng):
        def one():
            e = K.machine(DTC); setk(e); a_, b_, c_, d_, al = ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 3) > 0; x = [u(0, 5) for _ in range(4)]
            for a, k, v in ((0xA738, 'b', 0), (0xA75D, 'b', al), (0xA73E, 'b', 1), (don, 'b', a_), (0xA75C, 'b', b_), (done2, 'b', c_), (0xA759, 'b', d_), (p, 'f', x[0]), (l, 'f', x[1]), (rng, 'f', x[2]), (rng + 4, 'f', x[3])): K.put(e, a, k, v)
            e.call(entry); g1, g2 = kept(e, i), kept(e, i + 1 if i < 4 else i)
            z = [0, 0, P(1)]; w = lambda q, v, l_: NO if not al else [v * 1000, l_ * 1000, P(0)] if q else z
            return all(near(a, b) for g, q in ((g1, w(a_ and b_, *x[:2])), (g2, w(c_ and d_, *x[2:]))) for a, b in zip(g, q)), (al, bool(a_ and b_), bool(c_ and d_))
        return one
    if on('L'):
        trial('L1', '[2F84] = pressure rise, [2F8C] = its lowest allowed 7 mmHg, in 0.01 kPa; [3034] := 0', 400, p0410)
        trial('L2', 'P2441: [2F94] / [2F9C] = [A620] / [A624] pulses and limit in mV, mark [3038]; [2FA4] / [2FAC] = swing and limit [A65C] / [A660], mark [303C]', 300, pulses(0x8A4BC, 1, 0xA620, 0xA624, 0xA746, None, 0xA74D, 0xA65C))
        trial('L3', 'P2443: [2FB4] / [2FBC] = [A608] / [A60C], mark [3040]; [2FC4] / [2FCC] = [A640] / [A644], mark [3044]', 300, pulses(0x8A682, 3, 0xA608, 0xA60C, 0xA742, None, 0xA74A, 0xA640))
    def open_():
        e = K.machine(DTC); setk(e); al = ri(0, 3) > 0; p, l, r = u(0, 20), u(0, 20), ch([1., 500.])
        for a, k, v in ((0xA738, 'b', 0), (0xA756, 'b', 0), (0xA752, 'b', 1), (0xA75D, 'b', al), (0xA73E, 'b', 1), (0xA670, 'f', p), (0xA674, 'f', l), (0xA6E4, 'f', r)): K.put(e, a, k, v)
        e.call(0x8B00E); g = kept(e, 5); return g == NO if not al else near(g[0], p * 1000) and near(g[1], min(l * tab(0xABB74, r) * 1000, 65535)) and g[2] == P(0), al
    def flow():
        e = K.machine(DTC); setk(e); al = ri(0, 3) > 0; x = [u(0, 900) for _ in range(4)]
        for a, k, v in ((0xA738, 'b', 0), (0xA735, 'b', 1), (0xA756, 'b', 1), (0xA75D, 'b', al), (0xA73E, 'b', 1), (0xA6A8, 'f', 800.), (0xA698, 'f', 798.), (0xA6C0, 'f', 799.), (0xA6CC, 'f', x[0]), (0xA6DC, 'f', x[1]), (0xA6D0, 'f', x[2]), (0xA6E0, 'f', x[3])): K.put(e, a, k, v)
        e.call(0x8B11E); g1, g2 = kept(e, 7), kept(e, 6); q = lambda v: v / 60 * 1000
        return (g1, g2) == (NO, NO) if not al else all(near(a, b) for a, b in zip(g1 + g2, (q(x[0]), q(x[1]), P(0), q(x[2]), q(x[3]), P(0)))), al
    def service():
        e = K.machine(DTC); setk(e); al = ri(0, 1); x = [u(0, 300) for _ in range(6)]; cells = (0xA6F8, 0xA6FC, 0xA700, 0xA704, 0xA70C, 0xA710)
        for a, v in zip(cells, x): K.put(e, a, 'f', v)
        for a in (0xA764, 0xA76A, 0xA767, 0xA76D, 0xA763, 0xA769): K.put(e, a, 'b', 1)
        K.put(e, 0xA764, 'b', al); e.call(0x8BA7C); g = kept(e, 8) + kept(e, 9) + kept(e, 10); return g == NO * 3 if not al else all(near(a, b, 3) for a, b in zip(g, (kpa(x[0]), kpa(x[1]), P(0), kpa(x[2]), kpa(x[3]), P(0), kpa(x[4]), kpa(x[5]), P(0)))), al
    if on('L'):
        trial('L4', '[2FD4] = pulses with both valves shut [A670], [2FDC] = highest allowed, in mV; mark [3048]', 200, open_)
        trial('L5', '[2FF4] = air flow [A6CC], [2FFC] = highest allowed [A6DC], mark [3050]; [2FE4] / [2FEC] = [A6D0] / [A6E0], mark [304C]; all / 60 x 1000', 200, flow)
        trial('L6', '[3004] / [300C], [3014] / [301C], [3024] / [302C] = pressure and limit of the three service steps in 0.01 kPa, marks [3054] [3058] [305C]', 100, service)
    def volt(entry, val, mark, state, cnt, lim):
        def one():
            e = K.machine({**DTC, 0x584BE: 1, 0x582D2: (ok := int(ri(0, 4) > 0)), 0x5736: (s := ri(0, 2))}); put32(e, val, 7); K.put(e, mark, 'h', P(1)); v = ri(0, 65535); e.mmio(A(0x402E), v) if False else K.put(e, 0x402E, 'h', v); n = ch([K.rom[lim] - 1, K.rom[lim]]); K.put(e, cnt, 'b', n)
            e.call(entry); d = ok and (s != state or n >= K.rom[lim]); g = get32(e, val), K.get(e, mark, 'h'); return near(g[0], v * 5000 / 65536) and g[1] == P(0) if d else g == (7, P(1)), (bool(d), s == state)
        return one
    if on('L'): trial('L7', '[2F4C] = pump pressure sensor in mV at the last P2432 judgement, [2F5C] := 0', 300, volt(0x8827A, 0x2F4C, 0x2F5C, 2, 0xA5E8, 0xD8A5F))
    sys.exit(K.done())
