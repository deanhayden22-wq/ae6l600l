#!/usr/bin/env python3
"""Item 823 (plan row 623): cells written by 0x024000..0x02DFFF: the ready-made log block, outside pressure, air pump, intake heat, hard-stop record, purge, ECU self tests, catalyst heat, cold start checks, memory chip.
   python3 scripts/trace/emu_snapshot_saves_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(823); M.K = K; B = [0, 1]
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
    random.seed(823)
    lng = lambda a: T.b2f(int.from_bytes(K.rom[a:a + 4], 'big'))
    c = lambda a, k='h': K.cal(k, a)
    R = lambda e, *v: puts(e, *v)
    sat8 = lambda n: min(n + 1, 255)
    s8 = lambda v: v - 256 if v > 127 else v
    u8 = lambda x, step, off=0.: rom(0xBE5A8, None, x, step, off).R[0] & 255
    u16 = lambda x, step, off=0.: rom(0xBE5D8, None, x, step, off).R[0] & 65535
    N0 = {0x2F8EA: 0}
    # --- A: gear estimate and outside pressure
    K.fuzz('A1', 0x24024, {0x6811: ('b', [2, 3]), 0x6812: ('b', [1, 2, 3]), 0x682A: ('b', [2, 3]), 0x65C0: ('b', B), 0x6828: ('h', [0, 29, 30, 31, 65535])}, lambda x: (lambda n: {0x6828: n, 0x6812: x[0x6811] if x[0x65C0] != 1 and x[0x682A] == x[0x6811] and n >= c(0xC30BE) else x[0x6812]})(sat(x[0x6828]) if x[0x682A] == x[0x6811] else 0), 400, text='[6828] = passes the gear estimate [6811] has not changed; 31 in gear make it the steady gear [6812]')
    def stood(x):
        n = sat(x[0x68BC]) if x[0x65F6] == 1 else 0; k = x[0x2248] >> 8
        return {0x68BC: n, 0x2248: P(0), 0x68B4: int(k == 1 or (x[0x65F6] == 1 and n >= c(0xC30C4)))}
    K.fuzz('A2', 0x24E7C, {0x65F6: ('b', B), 0x2248: ('h', [P(0), P(1)]), 0x68BC: ('h', [0, 5, 623, 624, 625, 65535])}, stood, 300, text='[68BC] = passes the engine has stood still, 625 let the manifold sensor give the outside pressure; kept [2248] = 1 does it once, then it is 0')
    def set2248():
        e = K.machine(); w = ch(B); e.call(0x24ED8 if w else 0x24D7C); return K.get(e, 0x2248, 'h') == P(w), w
    trial('A3', 'kept [2248]: 0 after the kept memory was lost, 1 from 0x024ED8', 20, set2248)
    def wide():
        fault, n = ch([0, 0, 0, 1]), ch([0, 61, 62, 63, 65535]); r, pl, est, m, t = u(800, 6800), u(0, 80), u(400, 780), u(400, 780), ch([-40., 20., 20., 90.]); pl = tab(0xAAF84, r) + u(-3, 9)
        e = K.machine({0x29AA0: fault}); R(e, (0x6624, 'f', r), (0x62DC, 'f', pl), (0x2240, 'f', est), (0x620C, 'f', m), (0x6350, 'f', t), (0x68C2, 'h', n)); e.call(0x24EE8)
        over = f32(est) - (f32(m) + tab2(0xAB03C, r, pl))
        if abs(over - F(0xC34FC)) < .01: return True, None
        on = t > F(0xC34F0) and F(0xC34F4) < r < F(0xC34F8) and f32(pl) > tab(0xAAF84, r) and not fault and over <= F(0xC34FC); k = sat(n) if on else 0
        return K.get(e, 0x68C2, 'h') == k and (on or K.get(e, 0x68B5, 'b') == 0) and (not on or K.get(e, 0x68B5, 'b') == int(k >= c(0xC30C6))), (on, k >= c(0xC30C6))
    trial('A4', '[68C2] = passes the throttle plate has been wide open with everything else right; 63 (1 s) set [68B5]', 400, wide)
    K.fuzz('A5', 0x250AA, {0x7CB7: ('b', B), 0x68BE: ('h', [0, 5, 623, 624, 65535]), 0x2240: ('f', [700., 733., 740.])}, lambda x: (lambda n: {0x68BE: n, 0x68B7: int(x[0x2240] <= F(0xC3504) and x[0x7CB7] == 1 and n >= c(0xC30C8))})(sat(x[0x68BE]) if x[0x7CB7] == 1 else 0), 300, text='[68BE] = passes of full overrun fuel cut; 625 (10 s) set [68B7]')
    def coast(x):
        n = sat(x[0x68C0]) if x[0x68C4] == 1 else 0; s = u16(x[0x65FC], 1.)
        on = F(0xC3508) <= x[0x65FC] <= F(0xC350C) and x[0x6254] == 1 and 2 <= x[0x6810] <= 5 and s >= x[0x68BA]
        return {0x68C0: n, 0x68BA: s, 0x68C4: int(on), 0x68B8: int(x[0x2240] <= F(0xC3504) and on and n >= c(0xC30CA))}
    K.fuzz('A6', 0x250FC, {0x68C4: ('b', [1, 1, 0]), 0x68C0: ('h', [0, 5, 186, 187, 188, 65535]), 0x65FC: ('f', (0., 90.)), 0x6254: ('b', [1, 1, 1, 0]), 0x6810: ('b', [1, 2, 3, 5, 6]), 0x68BA: ('h', [0, 20, 40, 60]), 0x2240: ('f', [700., 740.])}, coast, 500, text='[68BA] = speed of the last pass, whole km/h; [68C0] = passes of coasting downhill, 188 (3 s) set [68B8]')
    # --- B: air pump
    for w, cut in (('B1', 0), ('B2', 1)):
        K.fuzz(w, 0x252D4, {0x6906: ('h', [0, 1, 2, 32]), 0x6624: ('f', [500., 9999., 10000., 10500., 11000., 12000.]), 0x63C4: ('f', [-1., 0., .5, 1., 50.]), 0x6909: ('b', B), 0x690A: ('b', B)}, lambda x, cut=cut: {0x6906: c(0xC3072) if cut else max(x[0x6906] - 1, 0), 0x6909: up(x[0x6624], F(0xC327C), F(0xC3280), x[0x6909]), 0x690A: 0 if x[0x63C4] >= F(0xC3284) else 1 if x[0x63C4] < F(0xC3288) else x[0x690A]}, 200, stubs={0x3AB20: cut}, text=f'fuel cut = {cut}: [6909] = rpm was over 11000, [690A] = air flow under 0: neither happens on an engine that runs')
    PS = {0x68E8: ('h', [0, 1, 14, 15, 16]), 0x68EA: ('h', [0, 1, 15]), **{a: ('h', [0, 13, 14, 15, 60, 61, 62, 65535]) for a in (0x6900, 0x6902, 0x6904)}}
    def pump(x):
        z = {a: 0 for a in (0x6900, 0x6902, 0x6904)}; learned = x[0x225C] >> 8
        if x[0x8E7E] or x[0x8E46] != 1 or x[0x8E68] != 1: return {**z, 0x68E8: 0, 0x68EA: 0}
        if x[0x68E8] > c(0xC306E): return z
        who = 0x6900 if not learned else 0x6904 if x[0x8E69] == 1 else 0x6902; n = sat(x[who]); z[who] = n
        ok = n >= c({0x6900: 0xC3068, 0x6902: 0xC306A, 0x6904: 0xC306C}[who])
        return {**z, 0x68E8: sat(x[0x68E8]) if ok else 0, 0x68EA: sat(x[0x68EA]) if ok else 0}
    K.fuzz('B3', 0x2538C, {**PS, 0x225C: ('h', [P(0), P(1)]), 0x8E7E: ('b', [0, 0, 0, 1]), 0x8E46: ('b', [1, 1, 1, 0]), 0x8E68: ('b', [1, 1, 1, 0]), 0x8E69: ('b', B), 0x365C: ('h', [0, 1]), 0x6568: ('f', (700., 900.)), 0x2200: ('f', (700., 760.))}, pump, 700, text='air pump pressure test: passes waited [6900] never learned yet (62), [6902] normal start (62), [6904] start with [8E69] (15); then [68E8] and [68EA] = samples taken, 16')
    def flow():
        code = ch([0, 0, 0, 1]); e = K.machine({0x299F0: code}); on = ch([1, 1, 1, 0]); old = u(0, 700)
        R(e, (0x8E7E, 'b', on), (0x6364, 'f', u(0, 50)), (0x224C, 'f', u(0, 200)), (0x6574, 'f', u(0, 20)), (0x68D4, 'f', u(0, 200)), (0x2200, 'f', u(600, 760)), (0x68E0, 'f', old), (0x68F0, 'f', 1.), (0x68F4, 'f', 1.), (0x68F8, 'f', 1.)); e.call(0x25660)
        use = on == 1 and not code; return near(K.get(e, 0x68E0, 'f'), tab(0xAAF08, K.get(e, 0x68D0, 'f')) if use else f32(old), 1e-2), use
    trial('B4', '[68E0] = pump air flow by table 0x0AAF08 from the pressure difference [68D0]; held while the pump is off', 200, flow)
    # --- C: heat in the intake
    K.fuzz('C1', 0x25848, {0x691C: ('h', [0]), 0x6926: ('b', [0])}, lambda x: {0x691C: c(0xC3074), 0x6926: 1}, 3, text='start: [691C] = 1024, [6926] = 1')
    def soak(x, crank=0):
        n = x[0x691C]; w = None
        if crank: n = 0
        elif x[0x6254] == 1 or x[0x65FC] < F(0xC3290): n = min(sat(n), c(0xC3074))
        else: w = word(0xAAF1C, x[0x65FC]); n = max(n - w, 0)
        return {0x691C: n, **({0x6924: w} if w is not None else {}), 0x691E: int(n == 0 and x[0x67EC] > c(0xC3076))}
    SK = {0x691C: ('h', [0, 1, 2, 500, 1022, 1023, 1024]), 0x6254: ('b', B), 0x65FC: ('f', (0., 140.)), 0x67EC: ('h', [0, 7499, 7500, 7501]), 0x6924: ('h', [7])}
    K.fuzz('C2', 0x258DE, SK, soak, 400, stubs={0x2F8EA: 0}, text='[691C] = heat-soak count, up to 1024 with the throttle closed or under 10 km/h, down by [6924] (table 0x0AAF1C by speed) while driving')
    K.fuzz('C3', 0x258DE, SK, lambda x: soak(x, 1), 60, stubs={0x2F8EA: 1}, text='[691C] is 0 while cranking')
    K.fuzz('C4', 0x259E0, {0x65FC: ('f', (0., 100.)), 0x6364: ('f', (-20., 60.)), 0x690C: ('f', (-20., 60.)), 0x2260: ('f', (0., 20.)), 0x6254: ('b', B), 0x6350: ('f', (20., 110.)), 0x682C: ('f', (-20., 40.))}, lambda x: {0x6910: ('f', lag(x[0x6364], x[0x690C], F(0xC329C), lng(0x25ABC)) - x[0x690C]), 0x6918: ('f', (x[0x6364] - x[0x682C]) * F(0xC32B8))}, 300, text='[6910] = change of the smoothed intake temperature in this pass; [6918] = most heat that may be booked, intake minus the coldest reading of this drive')
    def outair():
        code = ch([0, 0, 0, 1]); go = ch(B); e = K.machine({0x297C0: code}); t, h, m, old = u(-10, 60), u(0, 20), u(0, 200), u(0, 1); R(e, (0x6364, 'f', t), (0x2260, 'f', h), (0x63C4, 'f', m), (0x6920, 'f', old), (0x691E, 'b', go), (0x2270, 'f', 20.), (0x6350, 'f', 80.), (0x682C, 'f', 0.)); e.call(0x25B28)
        rise = tab(0xAAF28, m) if go and not code else f32(old); return near(K.get(e, 0x6914, 'f'), f32(t) - f32(h)) and near(K.get(e, 0x6920, 'f'), rise, 1e-6), (code, go)
    trial('C5', '[6914] = intake temperature less the heat [2260]; [6920] = how much the outside estimate may rise in a pass, table 0x0AAF28 by air flow', 200, outair)
    for w, v in (('C6', 0), ('C7', 1)): K.fuzz(w, 0x25978, {0x6926: ('b', B)}, lambda x, v=v: {0x6926: v}, 20, stubs={0x2F8EA: v}, text=f'[6926] = cranking in the last pass, here {v}')
    # --- D: hard-stop record
    K.fuzz('D1', 0x25C24, {0x69A2: ('b', [0, 7])}, lambda x: {0x69A2: 255}, 4, text='start: [69A2] = 255')
    def clr():
        e = K.machine(); v = ch([0, 1]); e.write(0xFFFF2278, 4, ri(1, 9 ** 9)); e.call(0x25C2C); return e.read(0xFFFF2278, 4) == pair(0), v
    trial('D2', 'kept [2278] = 0 after the kept memory was lost', 10, clr)
    def hard():
        code, flag, now, last, run_, n = ch([0, 0, 0, 1]), ch([1, 1, 1, 0]), ch([1, 1, 0]), ch(B), ch(B), ch([0, 2, 3, 4, 5, 255]); km, ped, pl, sp = ri(0, 65535), u(0, 100), u(0, 100), u(0, 200)
        e = K.machine({0x299BC: code}); hist = [ri(0, 255) for _ in range(90)]
        for i, v in enumerate(hist): K.put(e, 0x6948 + i, 'b', v)
        R(e, (0x5F95, 'b', flag), (0x2330, 'b', now), (0x69A3, 'b', last), (0x69A4, 'b', run_), (0x69A2, 'b', n), (0x3140, 'h', km), (0x64D8, 'f', ped), (0x62DC, 'f', pl), (0x65FC, 'f', sp), (0x6624, 'f', 3000.)); e.write(0xFFFF2278, 4, 5); e.call(0x25D4A)
        ok = code == 0 and flag == 1; new = ok and now == 1 and last == 0; go = 1 if new else run_
        want = {0x6957: u8(ped, 1.), 0x6975: u8(pl, 1.), 0x6984: u8(sp, 1.), 0x69A4: go, 0x69A2: sat8(0 if new else n) if ok else n}
        move = all(K.get(e, a + i, 'b') == hist[a - 0x6948 + i - 1] for a in (0x6957, 0x6975, 0x6984) for i in range(1, 15))
        return move and all(K.get(e, a, 'b') == v for a, v in want.items()) and e.read(0xFFFF2278, 4) == (pair(km) if new else 5), (ok, new)
    trial('D3', 'every pass: [6957] pedal, [6975] plate, [6984] speed, newest of 15 each; a hard stop sets [69A4] = 1, keeps the distance count [3140] in [2278] and starts [69A2] = passes since then', 300, hard)
    # --- E: unused block, purge, two valves
    K.fuzz('E1', 0x263FA, {0x69D5: ('b', [0]), 0x69D6: ('b', [0])}, lambda x: {0x69D5: 1, 0x69D6: 1}, 2, text='start: [69D5], [69D6] = 1')
    def unused(x):
        bad = x[0x6350] < F(0xC3514) or x[0x69CC] > F(0xC3518) or x[0x6350] > F(0xC351C)
        return {0x69D5: int(bad), 0x69D6: int(bad or x[0x65FC] > F(0xC3510))}
    K.fuzz('E2', 0x26410, {0x6350: ('f', (-40., 250.)), 0x65FC: ('f', (0., 100.)), 0x69CC: ('f', [0.])}, unused, 100, stubs={0x58524: 0, 0x2B220: 0}, text='[69D5], [69D6] stay 1: they clear only with the coolant at 200 C and over, and under -100 C: never')
    K.fuzz('E3', 0x26512, {0x63C4: ('f', (-50., 300.)), 0x69D7: ('b', B)}, lambda x: {0x69D7: 1 if x[0x63C4] >= F(0xC3528) else 0 if x[0x63C4] < F(0xC3524) else x[0x69D7]}, 200, text='[69D7] = air flow 0 or more: counting up in the unused block')
    SUB = (0x275E4, 0x2760C, 0x2767E, 0x26842, 0x268AE, 0x26CF4, 0x26E06, 0x26E10, 0x26E30, 0x26E4C, 0x26FA8, 0x26FFC, 0x27032, 0x27132, 0x272E2, 0x276FC, 0x27750)
    K.fuzz('E4', 0x267D8, {0x6A44: ('b', [0, 1, 2, 254, 255])}, lambda x: {0x6A44: sat8(0 if x[0x6A44] >= c(0xCBBEF, 'b') else x[0x6A44])}, 50, stubs={a: 0 for a in SUB}, text='[6A44] = passes since the slow part of the purge work ran; the limit is 1, so it runs every pass')
    K.fuzz('E5', 0x27778, {0x6A44: ('b', [1]), 0x6A4F: ('b', [0]), 0x63C4: ('f', [5.])}, lambda x: {0x6A44: 255, 0x6A4F: 1}, 2, text='start: [6A44] = 255, [6A4F] = 1')
    K.fuzz('E6', 0x268AE, {0xACF0: ('b', B), 0x6A4C: ('b', B), 0x6A4F: ('b', B), 0x6A50: ('b', B), 0x64D8: ('f', [0., 100., 104., 106., 111.]), 0x65FC: ('f', (0., 200.)), 0x6624: ('f', [2000.])}, lambda x: {0x6A4C: x[0xACF0], 0x6A4F: low(x[0x64D8], F(0xC4230), F(0xC4234), x[0x6A4F]), 0x6A50: 1 if x[0x65FC] >= F(0xC4240) else 0 if x[0x65FC] < F(0xC4240) - F(0xC423C) else x[0x6A50]}, 200, stubs={a: 0 for a in (0x2F8EA, 0x29BA4, 0x29828, 0x29808, 0x29818, 0x298C8, 0x29B40, 0x1CF52)}, text='[6A4C] = last value of [ACF0]; [6A4F] = pedal under 105 and [6A50] = speed 0 or more: both always 1 on a car')
    def valve(x, b, scan, tick, want):
        o = {b: x[b], b + 1: x[b + 1], b + 3: x[b + 3], b + 4: x[b + 4]}
        if scan != 2: o[b + 1] = 0
        m, off = x[b + 2], x[0x8E98]
        if not off and scan == 1 and tick == 1:
            o[b + 3] = sat8(x[b + 3]); new = 1
            if m != 1 or o[b + 3] >= 12: o[b + 3] = 0; o[b] = 0 if m == 1 and x[b] == 1 else 1
        elif not off and scan == 2 and not x[b + 1]:
            o[b + 4] = sat8(x[b + 4]); new = 2
            if m != 2 or o[b + 4] >= 23:
                o[b + 4] = 0
                if m != 2: o[b] = 1
                elif x[b] == 1: o[b] = 0
                else: o[b + 1] = 1
        elif not off and want: o[b], new = 1, 3
        else: o[b], new = 0, 0
        o[b + 2] = new; return o
    for w, scan, tick in (('1', 1, 1), ('2', 2, 1), ('3', 0, 0), ('4', 1, 0)):
        V = lambda b: {b: ('b', B), b + 1: ('b', B), b + 2: ('b', [0, 1, 2, 3]), b + 3: ('b', [0, 10, 11, 12, 255]), b + 4: ('b', [0, 21, 22, 23, 255]), 0x8E98: ('b', [0, 0, 0, 1])}
        K.fuzz('F' + w, 0x2796C, {**V(0x6A54), 0xA56C: ('b', B), 0xACE0: ('b', B)}, lambda x, s=scan, t=tick: valve(x, 0x6A54, s, t, x[0xA56C] == 1 or x[0xACE0] == 1), 300, stubs={0x281DC: scan, 0x5EA7E: tick, 0x0E6E4: 0}, text=f'tank vent valve, scan test {scan}, test wanted {tick}: [6A56] why it is driven (1 blinking test, 2 single pulse, 3 normal use, 0 off), [6A57] passes in the blink (12), [6A58] in the pulse (23), [6A55] = pulse finished')
        def side(x, s=scan, t=tick):
            d = f32(x[0x6898]) - f32(x[0x620C]); p_ = 0 if d > F(0xC4290) else 1; return {**valve(x, 0x6A5C, s, t, p_), 0x6A61: p_}
        K.fuzz('G' + w, 0x27AB8, {**V(0x6A5C), 0x6A61: ('b', B), 0x6898: ('f', (700., 760.)), 0x620C: ('f', (650., 900.))}, side, 300, stubs={0x281DC: scan, 0x5EAEA: tick, 0x0E6E4: 0}, text=f'the same for the boost output, scan test {scan}, test wanted {tick}: [6A5E] why, [6A5D] pulse finished; [6A61] = boost 50 mmHg or more')
    K.fuzz('F5', 0x27918, {0xACE0: ('b', B), 0x6A56: ('b', [1])}, lambda x: {0x6A56: 3 if x[0xACE0] == 1 else 0}, 20, stubs={0x0E6E4: 0}, text='start: [6A56] = 3 when a leak test asks for the valve')
    # --- H: the ECU tests itself
    K.fuzz('H1', 0x27C20, {0x233E: ('b', [255, 0, 5]), 0x366C: ('b', B)}, lambda x: {0x233E: 255}, 20, text='[233E] = 255: the kept averages of the reference test are valid; anything else clears them first')
    def level(x):
        if x[0x6A84] != 1: return {0x6A8C: 0, 0x6A8E: 0}
        off = abs(x[0x8DE8] - F(0xC4DE4)) > F(0xC4DE8); return {0x6A8C: sat(x[0x6A8C]), 0x6A8E: 0, 0x2338: P(1) if x[0x6A8C] >= c(0xC4848) else x[0x2338]} if off else {0x6A8C: 0, 0x6A8E: sat(x[0x6A8E]), 0x2338: x[0x2338]}
    K.fuzz('H2', 0x27D86, {0x6A84: ('b', [1, 1, 0]), 0x8DE8: ('f', (2.4, 2.85)), 0x6A8C: ('h', [0, 24, 25, 65535]), 0x6A8E: ('h', [0, 24, 249, 250, 65535]), 0x2338: ('h', [P(0), P(1)])}, level, 300, text='reference voltage of the sensor reader: [6A8C] = looks it was off by over 0.078 V (26 are a fault), [6A8E] = looks it was right (250 pass)')
    def steady():
        e = K.machine(); on, mean = ch([1, 1, 1, 0]), ch([-1., 2.62, 2.62, 2.62]); v = 2.62 + ch([0, 0, .05, -.05]); n = [ch([0, 24, 25, 249, 250, 65535]) for _ in range(3)]
        R(e, (0x6A84, 'b', on), (0x8DE8, 'f', v), (0x233A, 'h', P(0)), *[(a, 'h', k) for a, k in zip((0x6A90, 0x6A92, 0x6A94), n)])
        for a in (0x6A64, 0x6A68, 0x6A6C, 0x6A70): K.put(e, a, 'f', 2.62)
        e.stub(0xBDCB6, r0=0); e.stub(0xBDBCC, fn=lambda m: m.write(m.R[4], 4, T.f2b(m.fr(4)))); K.put(e, 0x6A74, 'f', mean); K.put(e, 0x6A88, 'f', mean); e.call(0x27E34)
        base = K.get(e, 0x6A88, 'f'); got = [K.get(e, a, 'h') for a in (0x6A90, 0x6A92, 0x6A94)]
        if on != 1: return got == [0, 0, 0], 'off'
        if base < 0: return got == [0, sat(n[1]), 0], 'no mean'
        jump = abs(f32(v) - base) > F(0xC4DF4); return got == ([sat(n[0]), 0, 0] if jump else [0, 0, sat(n[2])]), jump
    trial('H3', 'the same voltage against its own average: [6A90] = looks it jumped over 0.029 V (26 are a fault), [6A94] = looks it was steady (250 pass), [6A92] = looks without an average', 300, steady)
    K.fuzz('H4', 0x29C5A, {0x8D54: ('b', B), 0x8CAB: ('b', B), 0x6ABA: ('h', [0, 1, 2, 3, 65535]), 0x8C9C: ('h', [0, 500])}, lambda x: {0x6ABA: sat(x[0x6ABA]) if x[0x8D54] == 1 else 0}, 100, text='[6ABA] = passes the throttle servo is on; 3 allow the motor test P2101')
    K.fuzz('H5', 0x29CBA, {0x6AB4: ('b', [1, 1, 0]), 0x65A1: ('b', B), 0x6AB6: ('h', [0, 3]), 0x6AB8: ('h', [0, 5, 124, 125, 65535])}, lambda x: {0x6AB8: sat(x[0x6AB8]) if x[0x6AB4] == 1 and x[0x65A1] != 1 else 0}, 200, text='[6AB8] = passes the throttle motor answered right; 125 pass the test')
    K.fuzz('H6', 0x29EFE, {0x6AD3: ('b', [1, 1, 0]), 0x8342: ('b', [1, 2]), 0x6B0C: ('b', [1, 2]), 0x6AC4: ('h', [0, 5]), 0x6AC6: ('h', [0, 5, 249, 250, 65535])}, lambda x: {0x6B0C: x[0x8342], 0x6AC6: sat(x[0x6AC6]) if x[0x6AD3] == 1 and x[0x8342] != x[0x6B0C] else 0}, 200, text='[6B0C] = last count of the second chip, [6AC6] = looks that it moved; 250 pass')
    def cutstart():
        e = K.machine(); run1, run2, n = ch([1, 1, 1, 0]), ch([0, 0, 0, 1]), ch([0, 1, 3, 4, 5, 255]); v, o = 50., 50. + ch([0, 1, -1, 3]); R(e, (0x6AD4, 'b', run1), (0x6AD5, 'b', run2), (0x6AE0, 'b', n), (0x6228, 'f', v), (0x6AD8, 'f', o)); e.call(0x2A04A)
        on = run1 and not run2 and abs(v - o) < F(0xC4DE0); return K.get(e, 0x6AE0, 'b') == (sat8(n) if on else 0) and K.get(e, 0x6AD5, 'b') == int(run1 and (run2 or (on and n >= c(0xC473D, 'b')))), bool(on)
    trial('H7', '[6AE0] = passes the plate has stood still before the cut-off test; once it was 4 the test starts', 200, cutstart)
    def cut(x):
        if x[0x6AD5] != 1 or x[0x8D04]: return {0x6ADC: 0, 0x6ADE: 0}
        bad = x[0x6228] - x[0x6AC0] >= F(0xC4DDC); return {0x6ADC: sat(x[0x6ADC]) if bad else 0, 0x6ADE: 0 if bad else sat(x[0x6ADE])}
    K.fuzz('H8', 0x2A0C0, {0x6AD5: ('b', [1, 1, 0]), 0x8D04: ('b', [0, 0, 0, 1]), 0x6228: ('f', (48., 54.)), 0x6AC0: ('f', [49.]), 0x6ADC: ('h', [0, 2, 3, 65535]), 0x6ADE: ('h', [0, 9, 10, 65535]), 0x2566: ('h', [P(0)])}, cut, 300, text='cut-off test: [6ADC] = passes the plate moved although it was cut off (a fault at 3 before), [6ADE] = passes it stayed (10 pass)')
    def ten():
        e = K.machine(); act = ch([1, 1, 1, 0]); st, tr = ri(0, 11), ri(0, 1); old = (ri(0, 11), ch([st, ri(0, 11)]), ri(0, 1)); R(e, (0x6ACC, 'b', act), (0x6ACA, 'b', st), (0x6ACB, 'b', tr), (0x6AC8, 'h', ch([0, 5, 40])), (0x65A2, 'b', ch(B)), (0x6B1E, 'b', ch(B)), *zip((0x6AE1, 0x6AE2, 0x6AE3), 'bbb', old)); e.call(0x2A1BC)
        now = g(e, 'b', 0x6ACA, 0x6ACB); got = g(e, 'b', 0x6AE1, 0x6AE2, 0x6AE3)
        want = [0, *now] if not act else [old[1] if old[1] != now[0] else old[0], *now]; return got == want, (act, old[1] != now[0])
    trial('H9', 'key-off test in ten steps: [6AE2] = step at the last look, [6AE1] = the step before that, [6AE3] = tries at the last look', 400, ten)
    def second(x):
        if x[0x6C45] != 1 or x[0x6ACA]: return {0x6C40: 0, 0x6C42: 0}
        on = x[0x65A2] == 1; return {0x6C40: sat(x[0x6C40]) if on else 0, 0x6C42: 0 if on else sat(x[0x6C42])}
    K.fuzz('HA', 0x2BF54, {0x6C45: ('b', [1, 1, 0]), 0x6ACA: ('b', [0, 0, 0, 1]), 0x65A2: ('b', B), 0x6C40: ('h', [0, 5, 6, 65535]), 0x6C42: ('h', [0, 249, 250, 65535])}, second, 300, text='fault line of the second chip: [6C40] = looks it was on (7 are P0606), [6C42] = looks it was quiet (251 pass)')
    # --- J: catalyst heat
    FL = [0x6B7C, 0x6B94, 0x6B98, 0x6B9C, 0x6BA0]; LINE = [0x6B8C, 0x6B74, 0x6B70, 0x6B6C, 0x6B68, 0x6B64, 0x6B88, 0x6B84, 0x6B80, 0x6B78]
    def heat():
        e = K.machine(); o = {}; sec_ = ch([0, 50, 185, 186, 187, 400]); r, m = ch([0., 800., 2500.]), u(200, 1900)
        for a in LINE + [0x6B4C]: o[a] = f32(ch([u(30, 120), u(200, 800), u(330, 560)]))
        for a in FL: o[a] = float(ch([0, 1, 30, 48, 49, 116, 117, 175, 233, 234, 300]))
        o[0x6B7C] = float(ri(0, 15)); o[0x6B50], o[0x6B90], o[0x6B30] = f32(u(30, 800)), f32(u(30, 800)), 0.; fl = {a: ch([0, 0, 1]) for a in range(0x6BB0, 0x6BB5)}
        R(e, (0x67EE, 'h', sec_), (0x6624, 'f', r), (0x61FC, 'f', m), *[(a, 'f', v) for a, v in o.items()], *[(a, 'b', v) for a, v in fl.items()]); e.call(0x2ACD4)
        C = lambda a: F(a); w, b = {}, {}; w[0x6B34] = f32(m) if r >= C(0xC4F48) else 0.; x = w[0x6B4C] = o[0x6B4C] + min(C(0xC4F10), 1.) * (w[0x6B34] - o[0x6B4C]); cold = sec_ <= c(0xC4884)
        if any(abs(x - C(a)) < .01 for a in range(0xC4F1C, 0xC4F34, 4)): return True, None
        cnt = lambda on, a: o[a] + 1 if on else 0.
        w[0x6BA0] = cnt(x <= C(0xC4F2C), 0x6BA0); w[0x6B9C] = cnt(x <= C(0xC4F30), 0x6B9C); w[0x6B98] = cnt(x >= C(0xC4F28), 0x6B98)
        for a, q in ((0x6B2C, 0x6BA0), (0x6B28, 0x6B9C), (0x6B24, 0x6B98)): w[a] = 512 * w[q]
        long_low, low2 = w[0x6BA0] >= c(0xC488A), w[0x6B9C] >= c(0xC488C); hot = o[0x6B90] >= C(0xC4F20)
        if cold and (x >= C(0xC4F24) or hot): b[0x6BB3] = 1
        else: b[0x6BB3] = int(w[0x6B98] < c(0xC4886) and fl[0x6BB3])
        b[0x6BB2] = int(x >= C(0xC4F24) or fl[0x6BB2]); b[0x6BB1] = int(hot or fl[0x6BB1]); b[0x6BB0] = int(x >= C(0xC4F1C) or fl[0x6BB0])
        w[0x6B38] = tab(0xAB4E0, x) if b[0x6BB2] or b[0x6BB1] else C(0xC4F18)
        w[0x6B3C] = x - o[0x6B78]
        if abs(w[0x6B3C] - C(0xC4F34)) < .01: return True, None
        w[0x6B94] = cnt(w[0x6B3C] >= C(0xC4F34), 0x6B94); b[0x6BB4] = int(w[0x6B94] >= c(0xC4888)); w[0x6B7C] = w[0x6B44] = o[0x6B7C] + (b[0x6BB4] and not fl[0x6BB4])
        w[0x6B48] = w[0x6B44] * C(0xC4F3C) + (C(0xC4F40) if not long_low and w[0x6B44] >= C(0xC4F38) else 0.)
        add = C(0xC4F44) if low2 else w[0x6B38] if b[0x6BB0] else w[0x6B48]; w[0x6B40] = x + add
        return 1, (e, o, w, b, add, x, sec_)
    def heat1():
        ok, v = heat()
        if v is None: return True, None
        e, o, w, b, add, x, sec_ = v
        w[0x6B50] = o[0x6B50] + min(F(0xC4F14), 1.) * (w[0x6B40] - o[0x6B50]); w[0x6B30] = w[0x6B90] = w[0x6B50] * (tab(0xAB4F4, sec_ * lng(0x2B1EC)) if b[0x6BB3] else 1.)
        for i in range(1, 10): w[LINE[i]] = o[LINE[i - 1]]
        w[0x6B8C] = x; w[0x6B20] = 512 * w[0x6B94]; bad = {f'{a:04X}': (K.get(e, a, 'f'), q) for a, q in w.items() if not near(K.get(e, a, 'f'), q, .02)}; bad.update({f'{a:04X}': (K.get(e, a, 'b'), q) for a, q in b.items() if K.get(e, a, 'b') != q})
        if bad and len(BAD) < 3: BAD.append(bad)
        return ok and not bad, tuple(b.values())
    BAD = []
    trial('J1', 'catalyst heat estimate: all 32 cells worked out from manifold pressure, rpm and time', 800, heat1)
    if BAD: print(BAD)
    def hotflag():
        cutf = ch([0, 0, 0, 1]); e = K.machine({0x3AB20: cutf}); ped = ch([0, 0, 0, 1]); t = ch([300., 451., 455., 461., 600.]); n = [float(ch([0, 48, 49, 233, 234, 175, 176, 300])) for _ in range(3)]; blk, h = ch(B), ch(B)
        R(e, (0x6B30, 'f', t), (0x85D7, 'b', ped), (0x6BAC, 'f', n[0]), (0x6BA8, 'f', n[1]), (0x6BA4, 'f', n[2]), (0x6B60, 'b', blk), (0x6B61, 'b', h)); e.call(0x2B0D0)
        h2 = 0 if t <= F(0xC4F4C) else 1 if t >= F(0xC4F50) else h; m = [n[0] + 1 if cutf else 0., n[1] + 1 if ped else 0., n[2] + 1 if h2 else 0.]
        b2 = 1 if m[0] > c(0xC488E) or m[1] > c(0xC4890) else 0 if m[2] > c(0xC4892) else blk
        return g(e, 'f', 0x6BAC, 0x6BA8, 0x6BA4, 0x6B5C, 0x6B58, 0x6B54) == m + [512 * v for v in m] and g(e, 'b', 0x6B60, 0x6B61, 0x6B62) == [b2, h2, int(not b2 and h2)], (b2, h2)
    trial('J2', 'catalyst hot and steady: [6B61] = estimate over 460 (off at 450); [6BAC] [6BA8] [6BA4] = passes of fuel cut, pedal released, hot, and [6B5C] [6B58] [6B54] the same in ms; [6B60] = blocked by a long cut or release', 400, hotflag)
    # --- L: cold start checks
    def coldc(x):
        if x[0x67EC] >= c(0xC4A56): v = x[0x6C24]
        else: v = int(F(0xC561C) <= x[0x6350] < F(0xC5620) and abs(x[0x6350] - x[0x6364]) <= F(0xC5624) and x[0x8EAC] >= F(0xC562C))
        return {0x6BE4: v, 0x6C24: v}
    K.fuzz('L1', 0x2B2D0, {0x67EC: ('h', [0, 1874, 1875, 1876, 65535]), 0x6C24: ('b', B), 0x6350: ('f', (-5., 45.)), 0x6364: ('f', (0., 40.)), 0x8EAC: ('f', [-1., 0., 5.])}, coldc, 500, text='[6C24] = the cold start answer [6BE4] of the last pass, held from 30 s on')
    def enab():
        e = K.machine({0x584D2: 0, 0x582D2: 0, 0x2F8EA: 0, 0x03DAC: 0}); pl, idle, nt, last = ch([0., .3, .36, .38, 5.]), ch(B), ch(B), ch(B); n = [float(ri(0, 200)) for _ in range(3)]
        R(e, (0x62F8, 'f', pl), (0x8910, 'b', idle), (0x65C0, 'b', nt), (0x6C25, 'b', last), (0x6BF8, 'f', n[0]), (0x6BFC, 'f', n[1]), (0x6C00, 'f', n[2])); e.call(0x2B334)
        want = [n[0] + 1 if pl < F(0xC5634) else 0., n[1] + 1 if nt == last else 0., n[2] + 1 if idle else 0.]; return g(e, 'f', 0x6BF8, 0x6BFC, 0x6C00) == want, tuple(v > 0 for v in want)
    trial('L2', 'waits before the cold start checks: [6BF8] passes with the plate under 0.37, [6BFC] neutral switch unchanged, [6C00] idle control on', 200, enab)
    def filt():
        e = K.machine(); m, n, o = u(200, 800), ch([0, 63, 64, 500, 1874, 1875, 3000]), u(0, 600); R(e, (0x61FC, 'f', m), (0x67EC, 'h', n), (0x6BC0, 'f', o), (0x6BC4, 'f', 100.), (0x6624, 'f', 1500.), (0x895C, 'f', 1400.), *[(0x7E90 + 4 * i, 'f', 5.) for i in range(4)], (0x7F0C, 'f', 15.)); e.call(0x2B68E)
        on = c(0xC4A62) < n < c(0xC4A64); return near(K.get(e, 0x6BC0, 'f'), f32(o) + F(0xC563C) * ((f32(m) if on else 0.) - f32(o))), on
    trial('L3', '[6BC0] = very slow average of manifold pressure from 1 to 30 s after the start', 200, filt)
    def p050e():
        block, en, done = ch([0, 0, 0, 1]), ch([1, 1, 0]), ch([0, 0, 1]); n, pump = ch([1700, 1749, 1750, 1751]), ch(B); baro, t, late, ret, score = u(600, 760), u(0, 40), u(0, 15), ch([0., 4., 6., 12.]), u(0, 400); s = [u(0, 5000), ch([0., u(1, 5000)]), float(ch([0, 124, 125, 126, 200]))]; f26, f27 = ch(B), ch([0, 0, 1])
        e = K.machine(); R(e, (0xB71C, 'b', block), (0x6BE7, 'b', en), (0x6C28, 'b', done), (0x67EC, 'h', n), (0x8E46, 'b', pump), (0x6898, 'f', baro), (0x6354, 'f', t), (0x6BBC, 'f', late), (0x7FBC, 'f', ret), (0x6BC4, 'f', score), (0x6C04, 'f', s[0]), (0x6C08, 'f', s[1]), (0x6C0C, 'f', s[2]), (0x6C26, 'b', f26), (0x6C27, 'b', f27)); e.call(0x2B7C0)
        lim = (tab(0xAB688, t) + (F(0xC5638) if pump else 0.)) * tab(0xAB444, baro); a, b_ = f32(s[0]) + f32(late), f32(s[1]) + f32(ret); ok = ret >= F(0xC564C) and a / (b_ or 1e-30) >= F(0xC5648); k = s[2] + 1 if ok else 0.; end = int(n >= c(0xC4A66)); now = en and end and not done and k > c(0xC4A68)
        if abs(lim - f32(score)) < .01: return True, None
        bad = int(not block and ((now and lim > f32(score)) or f27)); dn = int(not block and (now or f26))
        return near(K.get(e, 0x6BCC, 'f'), lim, .01) and near(K.get(e, 0x6C04, 'f'), a, .01) and near(K.get(e, 0x6C08, 'f'), b_, .01) and g(e, 'f', 0x6C0C, 0x6BC8) == [k, 32 * k] and g(e, 'b', 0x6C26, 0x6C27, 0x6C28, 0x6BE8, 0x6BE9) == [dn, bad, end, dn, bad], (now, bad)
    trial('L4', 'exhaust heat check P050E: [6BCC] = least heat score wanted, [6C04] = sum of the timing really taken out, [6C08] = of the timing asked out, [6C0C] = passes it was asked 5 or more, [6BC8] the same in ms, [6C28] = 28 s are over, [6C27] = failed', 600, p050e)
    def p050a():
        e = K.machine(); block, en, ret, seen, last = ch([0, 0, 0, 1]), ch([1, 1, 0]), ch([0., 5.]), ch(B), ch(B); r, tgt, t = u(500, 1800), u(1100, 1500), u(0, 40); n = [float(ch([0, 5, 155, 156, 300])) for _ in range(2)]; sel = ch(B); fast = ch(B)
        R(e, (0xB71C, 'b', block), (0x6BE6, 'b', en), (0x8970, 'b', fast), (0x7FBC, 'f', ret), (0x6624, 'f', r), (0x895C, 'f', tgt), (0x6350, 'f', t), (0x8A9D, 'b', sel), (0x6C10, 'f', n[0]), (0x6C18, 'f', n[1]), (0x6C29, 'b', seen), (0x6C2A, 'b', last)); e.call(0x2B940)
        edge = tab2(0xABF70 if sel else 0xABF54, t, float(fast)) + f32(tgt)
        if abs(edge - f32(r)) < .01: return True, None
        lo = edge > f32(r); a, b_ = n[0] + 1 if en and not lo else 0., n[1] + 1 if en and lo else 0.
        return g(e, 'f', 0x6C10, 0x6BD0, 0x6C18, 0x6BD8) == [a, 32 * a, b_, 32 * b_] and K.get(e, 0x6C29, 'b') == int(ret > 0 or seen) and K.get(e, 0x6C2A, 'b') == K.get(e, 0x6BEA, 'b'), (en, lo)
    trial('L5', 'cold idle check P050A: [6C18] = passes the idle was too far under its target, [6BD8] in ms; [6C10] = passes it was right; [6C29] = timing was taken out in this start; [6C2A] = last [6BEA]', 500, p050a)
    def p050b():
        e = K.machine(); en, over = ch([1, 1, 0]), ch(B); n = float(ch([0, 5, 155, 156, 300])); ref = [u(0, 20) for _ in range(4)]; i = ri(0, 3); act = [v + (ch([6.5, 9.]) if over and k == i else u(-5, 5.5)) for k, v in enumerate(ref)]
        R(e, (0xB71C, 'b', 0), (0x6BE5, 'b', en), (0x6350, 'f', u(-20, 90)), (0x6C20, 'f', n), (0x6C2C, 'b', ch(B)), *[(0x7E90 + 4 * k, 'f', v) for k, v in enumerate(act)], *[(0x7EA0 + 4 * k, 'f', v) for k, v in enumerate(ref)]); e.call(0x2BB10)
        k = n + 1 if en and over else 0.; return g(e, 'f', 0x6C20, 0x6BE0) == [k, 32 * k] and K.get(e, 0x6C2C, 'b') == K.get(e, 0x6BED, 'b'), (en, over)
    trial('L6', 'cold timing check P050B: [6BE0] = ms the timing was 6 degrees or more over its reference; [6C2C] = last [6BED]', 300, p050b)
    for w, fn, done, bad, good_, bad_, st, old in (('L7', 0x2BC6E, 0x6BED, 0x6BEC, 0x6BEF, 0x6BEE, 0x6BF0, 0x6C2E), ('L8', 0x2BCD0, 0x6BE8, 0x6BE9, 0x6BF1, 0x6BF2, 0x6BF3, 0x6C2F), ('L9', 0x2BD32, 0x6BEA, 0x6BEB, 0x6BF4, 0x6BF5, 0x6BF6, 0x6C30)):
        def judge(x, done=done, bad=bad, good_=good_, bad_=bad_, st=st, old=old):
            ok, no = int(x[done] != 0 and not x[bad]), int(x[done] != 0 and x[bad] != 0); s = 0 if x[0xB71C] else 2 if no else 1 if ok else x[old]; return {good_: ok, bad_: no, st: s, old: s}
        K.fuzz(w, fn, {done: ('b', B), bad: ('b', B), 0xB71C: ('b', [0, 0, 0, 1]), old: ('b', [0, 1, 2])}, judge, 200, stubs={0x7D0E4: 0, 0x7D102: 0, 0x7D11C: 0}, text=f'judge: [{good_:04X}] = done and good, [{bad_:04X}] = done and bad, [{st:04X}] = 0 nothing yet, 1 good, 2 bad, [{old:04X}] its last value')
    # --- M: the memory chip
    def chip(own=0, busy=0, word_=0, extra=()):
        e = K.machine({0x06B5A: 0, 0x067A6: word_, 0x06828: 0, 0x067DC: 0, 0x06884: busy, 0x0DCE4: 0, **dict(extra)}); K.put(e, 0x6C48, 'b', own); K.put(e, 0x4130, 'f', 12.); return e
    def m1():
        e = chip(word_=0x1234); w = ch(B); e.call(0x2C078); return g(e, 'b', 0x6C50, 0x6C55) == [90, 90] and g(e, 'h', 0x6C4C) == [0x1234], w
    trial('M1', 'start: [6C50], [6C55] = 0x5A', 10, m1)
    def m2():
        own, busy, req, zero, n, v = ch([0, 0xBB, 5]), ch([0, 0, 1]), ch([0xA5, 0xA5, 0x5A]), ch([0xA5, 0x5A]), ch([0, 1, 31, 32, 33]), ri(1, 65535); e = chip(own, busy); R(e, (0x6C50, 'b', req), (0x6C55, 'b', zero), (0x6C51, 'b', n), (0x6C52, 'h', 7), (0x6C4C, 'h', v), (0x6C4E, 'b', 0)); e.call(0x2C116)
        o = [own, req, n, zero, 7, 0]
        if own != 5:
            if req == 0xA5 and n < 32: o = [own, req, n + 1, zero, 7, 0] if busy else [0xBB, 90, 0, zero, 0 if zero == 0xA5 else v, 0]
            elif busy and n <= 32: o[2] = n + 1
            else: o = [0, req, 0, 90, 7, 1]
        return g(e, 'b', 0x6C48, 0x6C50, 0x6C51, 0x6C55) + g(e, 'h', 0x6C52) + g(e, 'b', 0x6C4E) == o, (own == 5, req, busy)
    trial('M2', 'self-test fault numbers to the chip: [6C50] = 0xA5 still to be written, [6C51] = looks the chip was busy (32), [6C52] = the word written, [6C55] = 0xA5 write 0 instead (clear)', 500, m2)
    STEP = {a: 0 for a in (0x2D31E, 0x2D33C, 0x2C47C, 0x2C7C0, 0x2CDCA, 0x2CFAC, 0x2D128)}
    def m3():
        off, noth, st = ch([0, 1, 1]), ch([0, 0, 1]), [ch([1, 1, 1, 0]) for _ in range(5)]; e = chip(extra={0x582AC: 0, 0x7C756: noth, **STEP}.items()); R(e, (0x8E98, 'b', off), (0x6C59, 'b', ch(B)), (0x71EF, 'b', 0), (0x313C, 'h', P(0)), *zip((0x71F8, 0x6C5A, 0x6C5B, 0x6C5C, 0x71F6), 'bbbbb', st)); e.call(0x2C270)
        fin = int(off and (noth or all(st))); return g(e, 'b', 0x6C59, 0x71EF) == [off, fin], fin
    trial('M3', 'misfire counts at key-off: [71EF] = the whole save is over; [6C59] = last [8E98], key off', 300, m3)
    def m4():
        kick = []; e = chip(word_=7); e.stub(0x118AC, fn=lambda m: kick.append(1)); k = ch([0, 50]); K.put(e, 0x71EB, 'b', k); e.call(0x2C37C); return len(kick) == (703 + k) // 100 and K.get(e, 0x71EB, 'b') == (703 + k) % 100, k
    trial('M4', '[71EB] = words read from the chip since 0x0118AC last ran; every 100 words it runs', 4, m4)
    def m5():
        own, busy, mk, i, d = ch([0, 0, 0, 5]), ch([0, 0, 0, 1]), ch([90, 90, 0]), ri(0, 79), ch(B); flip = ch([0, 1, 2]); e = chip(own, busy, 0x0101, {0x7C81A: 0, 0x7C8BE: 0, 0x7C86C: 0, 0x7C912: 0}.items())
        for a in range(0x25CC, 0x2AAC + 624, 2): K.put(e, a, 'h', 0x0101)
        for a in range(0x2AB4, 0x2BF4): K.put(e, a, 'b', 1)
        now = i if mk == 90 else 0
        if now < 78 and flip: K.put(e, 0x25CC + 312 * ri(0, 3) + 4 * now if flip == 1 else 0x2AB4 + 78 * ri(0, 3) + (now & ~1), 'h', 0)
        R(e, (0x71F2, 'b', mk), (0x71F3, 'b', i), (0x71F4, 'b', d), (0x71EA, 'b', 0)); calls = []; e.stub(0x7C81A, fn=lambda m: calls.append(m.R[4])); e.call(0x2C47C)
        seen = g(e, 'b', 0x71F2, 0x71F3, 0x71F4); base = [90, now, d if mk == 90 else 0]
        if own or busy: return seen == base, 'busy'
        if now >= 78: return seen == [0, now, base[2]], 'end'
        if not flip: R4.update(calls)
        return seen == [90 if now + 1 <= 78 else 0, now + 1, 1 if flip or calls else base[2]] and (not flip or bool(calls) or flip == 2), (flip, bool(calls))
    R4 = set()
    trial('M5', 'step 1 compares the chip with the tables: [71F2] = 0x5A while it runs, [71F3] = cell 0 to 77, [71F4] = a difference was found', 400, m5)
    print('      rows that differ with no change made:', sorted(R4))
    def m6():
        mk, w1, chk, nback, st = ch([90, 90, 90, 0]), ch(B), ch(B), ch([0, 1, 2, 3]), ch([0, 1]); val, back = 0x1111, ch([0x1111, 0x2222]); d1, d2 = ch([0, 0, 1]), ch([0, 0, 1]); e = chip(ch([0, 119]), 0, back, {0x7C8BE: 0, 0x7C912: 0}.items()); wr = []; e.stub(0x06828, fn=lambda m: wr.append(1))
        m1_, m2_ = [0] * 78, [0] * 78
        for k in range(ch([0, 1, 4])): m1_[ri(0, 77)] = ri(1, 15)
        for k in range(ch([0, 1, 4])): m2_[ri(0, 77)] = ri(1, 15)
        for i in range(78): K.put(e, 0x2C00 + 2 * i, 'b', m1_[i]); K.put(e, 0x2C9C + 2 * i, 'b', m2_[i])
        R(e, (0x71F2, 'b', mk), (0x71F5, 'b', chk), (0x71F0, 'b', st), (0x6C58, 'b', nback), (0x6C5D, 'b', d1), (0x6C5E, 'b', d2), (0x6C5F, 'b', w1), (0x6C60, 'h', 999), (0x71E0, 'h', val), (0x71E4, 'h', 3), (0x71E9, 'b', 5), (0x71E7, 'b', 9), (0x71E8, 'b', 99)); e.call(0x2C7C0)
        if mk != 90: chk, st, nback = 0, 0, 0
        w0 = w1 if d1 and d2 else 0
        row, cell, addr = 9, 99, None; bit = lambda v: (v & -v).bit_length() - 1
        if not d1:
            i = next((i for i in range(78) if m1_[i]), None)
            if i is None: d1 = 1
            else: cell, row = i, bit(m1_[i]); addr = row * 39 + (i if i < 39 else i - 39 + 361) + 128
        if d1 and not d2:
            i = next((i for i in range(39) if m2_[2 * i] or m2_[2 * i + 1]), None)
            if i is None: d2 = 1
            else: cell, row = i, bit(m2_[2 * i] | m2_[2 * i + 1]); addr = (row * 20 + i + 234 if i < 20 else row * 19 + i - 20 + 595) + 128
        got = dict(rb=K.get(e, 0x71E4, 'h'), n=K.get(e, 0x6C58, 'b'), d=g(e, 'b', 0x6C5D, 0x6C5E), at=g(e, 'b', 0x71E7, 0x71E8), w=K.get(e, 0x6C5F, 'b'), ad=K.get(e, 0x6C60, 'h'), chk=K.get(e, 0x71F5, 'b'), tot=K.get(e, 0x71E9, 'b'))
        want = dict(rb=back if chk else 3, d=[d1, d2], at=[row, cell], tot=6); wrong = chk and back != val
        if wrong: want.update(n=nback + 1, w=w0, ad=999, chk=1)
        elif d1 and d2: want.update(n=0 if chk else nback, w=w0, ad=999, chk=chk)
        else: want.update(n=0 if chk else nback, w=1, ad=addr, chk=1)
        if got != want and len(BAD) < 3: BAD.append((got, want))
        if got == want and bool(wr) != bool((wrong and not (st == 1 and nback + 1 >= 3)) or (not wrong and not (d1 and d2))) and len(BAD) < 4: BAD.append((wr, st, nback, mk, chk, back, got))
        return got == want and bool(wr) == bool((wrong and not (st == 1 and nback + 1 >= 3)) or (not wrong and not (d1 and d2))), (bool(wrong), d1, d2)
    BAD.clear()
    trial('M6', 'step 2 writes the marked cells: [71E8] cell, [71E7] row, [6C60] chip address, [6C5D] and [6C5E] = counts and flags all written, [71F5] = a write is to be read back, [71E4] = the word read back, [6C58] = wrong read-backs in a row (3), [71E9] = looks, [6C5F] = the mark is still to be cleared', 500, m6)
    if BAD: print(BAD)
    def m7():
        w = [ch([5, 6, 7]) for _ in range(3)]; e = chip(); q = list(w); e.stub(0x067A6, fn=lambda m: m.R.__setitem__(0, q.pop(0))); e.call(0x2D398); a, b_, d = w
        want = [0, 0, 0] if len({*w}) == 3 else [max(w, key=w.count)] * 3; return g(e, 'h', 0x3140, 0x3144, 0x3148) == want, len({*w})
    trial('M7', 'distance count: [3140], [3144], [3148] = three copies from the chip, two equal ones win, three different ones give 0', 60, m7)
    def m8():
        off, last, st, n, fin, look, busy, own, v = ch([0, 1, 1, 1]), ch(B), ch(B), ch([0, 1, 2, 3]), ch([0, 0, 1]), ch([0, 5, 253, 254]), ch([0, 0, 1]), ch([0, 51, 5]), ch([5., 12., 12.]); e = chip(own, busy); wr = []; e.stub(0x06828, fn=lambda m: wr.append(1))
        R(e, (0x4130, 'f', v), (0x8E98, 'b', off), (0x71FC, 'b', last), (0x71FD, 'b', st), (0x71FE, 'b', n), (0x71FF, 'b', fin), (0x7200, 'b', 1), (0x7201, 'b', look), (0x7202, 'b', 0)); e.call(0x2D554)
        if off and not last: st = 1
        if off and st and v >= 6 and own in (0, 51):
            if n < 3 and look < 254:
                if busy: look += 1
                else: n += 1; look = 0
            elif not fin:
                if busy and look <= 254: look += 1
                else: fin = 1
        return g(e, 'b', 0x71FD, 0x71FE, 0x71FF, 0x7201) == [st, n, fin, look], (off, st, n, fin)
    trial('M8', 'distance count at key-off: [71FD] = the save has begun, [71FE] = copies written (3), [71FF] = done, [7201] = looks the chip was busy (254 give up)', 500, m8)
    def m9():
        off, ok, a, last = ch([0, 1, 1, 1]), ch([1, 1, 1, 0]), ch([2, 2, 2, 3]), ch(B); st = [1, 1, 1, ch([1, 1, 0]), ch(B)]; e = chip(extra={0x5AE18: ok, 0x2DA5E: 0, 0x2DAF4: 0, 0x2DC7E: 0, 0x2DF98: 0}.items()); R(e, (0x8E98, 'b', off), (0x8E9A, 'b', a), (0x8E9B, 'b', 0), (0x3150, 'h', P(0)), *[(0x722B + i, 'b', v) for i, v in enumerate(st)], (0x7232, 'b', last)); e.call(0x2D7BC)
        v = 1 if off and ok == 1 and a == 2 and st[3] else st[4]; return g(e, 'b', 0x722F, 0x7232) == [v, off], v
    trial('M9', 'permanent codes at key-off: [722F] = every step is over and key-off was told', 200, m9)
    def ma():
        mk, chk, blk, i, n, back, clear = ch([90, 90, 90, 0]), ch(B), ri(0, 4), ri(0, 5), ch([0, 1, 2]), ch([0x1111, 0x2222]), ch([0xA5, 0x5A]); st = ch(B); L_ = 2 if blk in (0, 2) else 6; i = min(i, L_ - 1); e = chip(ch([0, 0xDD]), 0, back); d = [[ri(1, 65535) for _ in range(6)] for _ in range(2)]
        for q in range(2):
            for k in range(6): K.put(e, 0x7204 + 12 * q + 2 * k, 'h', d[q][k])
        R(e, (0x7226, 'b', mk), (0x7230, 'b', chk), (0x7227, 'b', blk), (0x7228, 'b', i), (0x721C, 'b', n), (0x722A, 'b', st), (0x7229, 'b', clear), (0x721E, 'h', 77), (0x7220, 'h', 0x1111), (0x7222, 'h', 3), (0x7225, 'b', 8)); e.call(0x2DC7E)
        if mk != 90: blk = i = chk = n = st = 0; L_ = 2
        got = g(e, 'h', 0x721E, 0x7220, 0x7222) + g(e, 'b', 0x7225, 0x7226, 0x7227, 0x7228, 0x7230); rb = back if chk else 3
        if (chk and back != 0x1111) or blk >= 4: return got == [77, 0x1111, rb, 9, 90, blk, i, chk], ('again', blk >= 4)
        q = int(blk in (2, 3)); w = (0 if i != 5 else 0xFFFF) if clear == 0xA5 else d[q][i]; w = 0 if L_ == 2 else w; ad = 54 + 6 * q + (4 if L_ == 2 else 0) + i
        i += 1
        if i >= L_: i = 0; blk += 1
        want = [ad, w, rb, 9, 90, blk, i, 1]
        if got != want and len(BAD) < 3: BAD.append((got, want))
        return got == want, ('next', L_)
    BAD.clear()
    trial('MA', 'permanent codes to the chip: two copies of six words from word 54 and 60, the two check words of a copy cleared first. [7227] = part 0 to 3, [7228] = word in it, [721E] = chip address, [7220] = word written, [7222] = word read back, [7230] = a write is to be read back, [7225] = looks, [7226] = 0x5A while the step runs', 600, ma)
    if BAD: print(BAD)
    # --- N: the ready-made log block
    import re
    MAP = [l for l in open(__import__('pathlib').Path(__file__).resolve().parents[2] / 'disassembly/analysis/value_snapshot_trace.txt', encoding='utf-8')] if __import__('pathlib').Path(__file__).resolve().parents[1].name == 'scripts' else open('disassembly/analysis/value_snapshot_trace.txt', encoding='utf-8').readlines()
    NUM = [(int(m[1], 16), m[2], int(m[3], 16), float(m[4]), float(m[5])) for l in MAP if (m := re.match(r'\s+(68\w\w) (u16|u8 ) = \(\[(\w{4})\] - (\S+)\) / (\S+)', l))]
    FLG = [(int(m[1], 16), int(m[2]), m[3], int(m[4])) for l in MAP if (m := re.match(r'\s+(68\w\w) bit (\d)  (\w{4,6})(?:\(\))?=(\d)', l))]
    def block():
        e = K.machine(); src = {s: f32(off + step * u(0, 250)) for _, _, s, off, step in NUM}
        for s, v in src.items(): K.put(e, s, 'f', v)
        e.call(0x243B6); bad = [f'{a:04X}' for a, k, s, off, step in NUM if abs(K.get(e, a, 'h' if k == 'u16' else 'b') - (src[s] - off) / step) > .51 + .002 * abs((src[s] - off) / step)]
        if bad and len(BAD) < 2: BAD.append(bad)
        return not bad, src[0x6624] > 20
    BAD.clear()
    trial('N1', f'{len(NUM)} numbers of the log block = (source - offset) / step, as in the map of item 263', 60, block)
    if BAD: print(BAD)
    def flags():
        fn = {s: ch([0, 1, 2]) for s in ('0278D2', '029858')}; e = K.machine({int(s, 16): v for s, v in fn.items()}); src = {s: ch([0, 1]) for _, _, s, _ in FLG if len(s) == 4}; src['3244'] = ch([0, 1, 4, 5])
        for s, v in src.items(): K.put(e, int(s, 16), 'b', v)
        want = {a: 0 for a in range(0x688F, 0x6896)}
        for a, b_, s, v in FLG: want[a] |= (int((fn.get(s, src.get(s))) == v) if s != '3244' else (src[s] >> (0 if v == 1 else 2)) & 1) << b_
        e.call(0x2487C); bad = {f'{a:04X}': (K.get(e, a, 'b'), v) for a, v in want.items() if K.get(e, a, 'b') != v}
        if bad and len(BAD) < 3: BAD.append((bad, src['3244'], fn))
        return not bad, want[0x688F] & 1
    BAD.clear()
    trial('N2', f'{len(FLG)} flags of the log block, as in the map of item 263', 300, flags)
    if BAD: print(BAD)
    K.done()
