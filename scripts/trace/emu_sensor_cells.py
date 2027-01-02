#!/usr/bin/env python3
"""Item 806 (plan row 606): cells written by 0x01C000..0x024100: pressure, throttle and pedal sensors, learned stops, lambda, switches, start inputs.
   python3 scripts/trace/emu_sensor_cells.py"""
from cell_meaning import Kit, A, T
import emu_idle_cells as M
K = Kit(806); M.K = K; after, tab, P = M.after, M.tab, M.P; c = K.cal; B = [0, 1]
up = lambda v, m=65535: min(v + 1, m)
bits = lambda v: T.f2b(v)
inv = lambda v: ('w', bits(v) ^ 0xFFFFFFFF)
clamp = lambda v, lo, hi: max(lo, min(hi, v))
cdiv = lambda a, b: int(a / b)                            # whole number, toward zero
W = ('h', (0, 65535))

if __name__ == '__main__':
    # --- A: equipment bytes, pressure
    K.fuzz('A1', 0x1CB68, {0x61E4: ('b', (0, 255)), 0x61E6: ('b', (0, 255))}, lambda x: {0x61E4: c('b', 0xC3037), 0x61E5: c('b', 0xC3038), 0x61E6: c('b', 0xC3039)}, 20, text='[61E4]..[61E6] = three equipment numbers')
    K.fuzz('A2', 0x17722, {0x61E4: ('b', [2, 3]), 0x5F05: ('b', B), 0x5F06: ('b', B)}, lambda x: {0x5F07: x[0x61E4] & 1 and x[0x5F05] and x[0x5F06]}, 40, text='bit 0 of [61E4] permits the starter request by message')
    def mp(x):
        m = (x[0x63F8] + c('f', 0xC30D0)) / c('f', 0xC30D4) if x[0x9705] else x[0x42FC] if x[0x726C] == 1 else (x[0x6214] + x[0x6218]) / 2
        return {0x61FC: ('f', m), 0x6200: ('f', m - x[0x61FC])}
    K.fuzz('A3', 0x1CF80, {0x63F8: ('f', (0.1, 3.0)), 0x42FC: ('f', (200.0, 1500.0)), 0x6214: ('f', (200.0, 1500.0)), 0x6218: ('f', (200.0, 1500.0)), 0x61FC: ('f', (200.0, 1500.0)), 0x726C: ('b', B), 0x9705: ('b', [0]), 0x6624: ('f', (0.0, 7000.0))}, mp, 200,
           stubs=(0x317C, 0x3190), text='[6200] = change of the mean manifold pressure since the last pass')
    # --- B: throttle sensors
    K.fuzz('B1', 0x1D700, {0x4024: W, 0x4026: W, 0x4028: W}, lambda x: {0x623C: ('h', x[0x4024]), 0x623E: ('h', x[0x4026]), 0x6240: ('h', x[0x4028])}, 60, text='[623E], [6240] = raw readings: magnified and second sensor')
    def counts(x):
        main = (x[0x623C] >> 6 << 2) - c('h', 0xC307A); second = (x[0x6240] >> 6 << 2) - c('h', 0xC307C)
        return {0x6242: clamp(main * c('h', 0xC3048) // 4096, 0, 65535), 0x6244: (x[0x623E] >> 6) - c('h', 0xC307A), 0x6248: clamp(cdiv(second * c('h', 0xC304A), 4096), 0, 65535)}
    K.fuzz('B2', 0x1D742, {0x623C: W, 0x623E: W, 0x6240: W, 0x6242: W, 0x6244: W, 0x6248: W}, counts, 300, text='[6242] main sensor in steps of 4, [6244] magnified in steps of 1, [6248] second sensor')
    def choose(x):
        fine = x[0x624F] != 1 and x[0x9738] != 1
        return {0x624C: int(fine), 0x6246: clamp(x[0x6244] - x[0x6238] + 0x8000, 0, 65535) if fine else up(up(x[0x6242])) & 0xFFFC}
    K.fuzz('B3', 0x1D8F4, {0x6242: W, 0x6244: W, 0x6238: ('h', [0x8000, 0x7FF0, 0x8010]), 0x624F: ('b', B), 0x9738: ('b', B), 0x6246: W, 0x624C: ('b', B)}, choose, 300, stubs=(0x1DA36,), text='[6246] = throttle counts used: magnified reading when [624C] = 1, else main')
    K.fuzz('B4', 0x1D9F0, {0x6242: ('h', [0, 537, 538, 541, 542, 899, 900, 901, 904, 905, 4000]), 0x624D: ('b', B), 0x624E: ('b', B)},
           lambda x: {0x624E: 1 if x[0x6242] >= 542 else 0 if x[0x6242] < 538 else None, 0x624D: 0 if x[0x6242] <= 900 else 1 if x[0x6242] > 904 else None}, 200, text='[624E] = 1 from 542 counts, [624D] = 1 over 904')
    PLATE = ('f', (5.0, 25.0))
    K.fuzz('B5', 0x1DC14, {0x20F4: PLATE}, lambda x: {0x6264: inv(x[0x20F4])}, 20, text='[6264] = [20F4] with every bit turned over')
    def zero(x):
        main = None
        if x[0xA36E] == 1:
            add = x[0x2104] + x[0x20EC] + x[0x2140]
            if x[0x212C] == 0: main = c('f', 0xC333C)
            elif x[0x212E] == 1: main = x[0x210C] + add
            elif x[0x2130] == 1: main = x[0x211C] + add
        return {0x20F4: ('f', clamp(x[0x20F4] if main is None else main, c('f', 0xC3394), c('f', 0xC3398)))}
    K.fuzz('B6', 0x1DC9E, {0x20F4: ('f', (9.5, 20.0)), 0xA36E: ('b', B), 0x366E: ('b', [0]), 0x212C: ('b', B), 0x212E: ('b', B), 0x2130: ('b', B), 0x210C: PLATE, 0x211C: PLATE, 0x20EC: ('f', (-0.5, 0.5)), 0x2104: ('f', (-0.5, 0.5)), 0x2140: ('f', (0.0, 2.5))},
           zero, 400, stubs=(0x1DC4A,), text='closed stop used = key-on value when [212E] = 1, else key-off value when [2130] = 1')
    K.fuzz('B7', 0x1E0CC, {0x366C: ('b', B), 0x212E: ('h', [P(0), P(1)]), 0x6278: W}, lambda x: {0x212E: P(0) if x[0x366C] == 1 else None, 0x6278: 65535}, 40, text='a finished key-off drops the key-on value at the next start')
    # --- C: learning the closed stop
    def at_stop(sec, flag, by_keyon):
        K.fuzz(sec, 0x1E236, {flag: ('b', B), 0x8CAE: ('b', B), 0x6282: ('b', B), 0x6278: ('h', [0, 1, 9, 10, 65534, 65535])},
               lambda x: {0x6278: 65535 if x[flag] or x[0x8CAE] != 1 else up(x[0x6278]) if x[0x6282] else 0, 0x6282: x[0x8CAE]}, 200, regs={4: by_keyon}, text='[6278] = passes the plate has stood on its stop; 65535 = not there or done')
    at_stop('C1', 0x212E, 0x637C0); at_stop('C2', 0x2130, 0x637D0)
    for sec, flag, t, r5 in (('C3', 0x212E, 0x637C0, 1), ('C4', 0x2130, 0x637D0, 0)):
        def learn(x, flag=flag, r5=r5):
            go = x[0x8CAE] == 1 and x[0x6278] >= c('h', 0xC3096); moved = abs(x[0x2150] - x[0x6270]) >= c('f', 0xC332C)
            return {flag: ('h', None if not go else P(int(moved))) if go else ('h', x[flag]), 0x627E: (0 if moved else 1) if go else None, 0x627D: 1 if go and moved and r5 == 0 else None}
        K.fuzz(sec, 0x1E360, {flag: ('h', [P(0), P(1)]), 0x8CAE: ('b', B), 0x6278: ('h', [0, 9, 10, 65535]), 0x2150: ('f', [22.0]), 0x6270: ('f', (9.0, 24.0)), 0x6274: ('f', (9.0, 24.0)), 0x627D: ('b', B), 0x627E: ('b', B)}, learn, 200,
               stubs=(0x29B10, 0x1E14C), regs={4: t, 5: r5}, text=f'[{flag:04X}] = 1 after 10 passes on the stop, [627E] = 1 when the motor did not move the plate')
    K.fuzz('C5', 0x1E6C4, {0x627D: ('b', B), 0x8C9A: ('h', [0, 624, 625, 626, 65535]), 0x627C: ('b', B)}, lambda x: {0x627C: int(x[0x627D] == 1 or x[0x8C9A] >= c('h', 0xD61CE))}, 100, text='[627C] = key-off learning done or given up after 625 passes')
    K.fuzz('C6', 0x1E6E4, {0x627C: ('b', B), 0x65A9: ('b', B), 0x627A: ('h', [0, 5, 65535])}, lambda x: {0x627A: up(x[0x627A]) if x[0x627C] and not x[0x65A9] else 0}, 100, text='[627A] = passes with the key off since then')
    ST = {0x8D4C: ('f', [-96.0, -95.0, -99.0, 0.0]), 0x2E3C: ('b', [0, 0, 1]), 0x8CA9: ('b', [0, 1, 1]), 0x8CA3: ('b', [0, 0, 1]), 0x842C: ('f', [0.0, 9.0, 9.3]), 0x44B4: ('f', [10.0, 19.5, 19.7]), 0x6300: ('f', [5.0]), 0x6304: ('f', [5.0]), 0x628C: ('f', [5.0, 5.1, 5.3]), 0x6290: ('f', [5.0, 5.1]), 0x6288: ('h', [0, 7, 65535])}
    K.fuzz('C7', 0x1E816, ST, lambda x: {0x6288: up(x[0x6288]) if x[0x8D4C] < -95 and not x[0x2E3C] and x[0x8CA9] == 1 and not x[0x8CA3] and x[0x842C] < c('f', 0xC3348) and x[0x44B4] < c('f', 0xC334C) and abs(x[0x6300] - x[0x628C]) < c('f', 0xC3344) else 0},
           500, stubs=(0x29AB0, 0x29AC0), text='[6288] = passes the motor has pushed fully closed while the plate stands still')
    K.fuzz('C8', 0x1EECC, {0x62AA: ('b', B), 0x62CC: ('h', [0, 1, 4, 5, 65535])}, lambda x: {0x62AB: int(x[0x62AA] == 1 and x[0x62CC] <= 4), 0x62CC: up(x[0x62CC]) if x[0x62AA] == 1 else 0}, 60, text='[62AB] = first 5 passes of the key-on measurement')
    mean = lambda x, prev, old: ((x[0x622C] if not x[prev] else x[old]) + x[0x622C]) / 2
    K.fuzz('C9', 0x1EFAA, {0x622C: PLATE, 0x6228: PLATE, 0x62AA: ('b', B), 0x62CF: ('b', B), 0x629C: PLATE}, lambda x: {0x629C: mean(x, 0x62CF, 0x629C) if x[0x62AA] else None}, 100, text='[629C] = halving mean of sensor 2 with the plate on its springs, key-on')
    K.fuzz('C10', 0x1F08A, {0x622C: PLATE, 0x6228: PLATE, 0x62AF: ('b', B), 0x62D0: ('b', B), 0x62A4: PLATE}, lambda x: {0x62A4: mean(x, 0x62D0, 0x62A4) if x[0x62AF] else None}, 100, text='[62A4] = the same at key-off')
    K.fuzz('C11', 0x1F6C0, {0x62D4: ('f', [0.0, 69.9, 70.0, 84.0]), 0x6310: ('b', B)}, lambda x: {0x6310: 0 if x[0x62D4] >= 70 else None}, 40, text='[6310] = 0 once the throttle passed 70')
    K.fuzz('C12', 0x1F3D0, {0x6310: ('b', B)}, lambda x: {0x6310: 1}, 4, text='[6310] = 1 at the start')
    K.fuzz('C13', 0x1F4E0, {0x62DC: ('f', (0.0, 86.0)), 0x8798: ('f', (0.0, 10.0)), 0x62E0: ('f', [0.0])}, lambda x: {0x62E0: x[0x62DC] / 86 * 100}, 100, text='[62E0] = throttle plate, 86 = 100 %')
    K.fuzz('C14', 0x1F5D0, {a: ('f', (0.0, 86.0)) for a in (0x62F8, 0x6338, 0x633C, 0x6340, 0x62F0)}, lambda x: {0x62F0: x[0x62F8] - x[0x633C], 0x633C: x[0x6338], 0x6338: x[0x62F8]}, 60, text='[62F0] = change of the throttle opening over two passes')
    # --- D: intake air, fuel level, air flow, cam valve current, tumble valves
    K.fuzz('D1', 0x1F97C, {0x4128: ('f', (-20.0, 90.0)), 0x726C: ('b', B), 0x6368: ('f', (-20.0, 90.0)), 0x9706: ('b', B), 0x4060: W}, lambda x: {0x6364: ('f', 20 if x[0x9706] else x[0x4128]), 0x6368: (20 if x[0x9706] else x[0x4128]) if x[0x726C] == 1 else None}, 150,
           text='[6368] = intake air temperature at the start: follows [6364] only while cranking')
    lv = tab(0xAF450)
    def level(x, g):
        return (abs(g(0x6374, 'f') - lv(g(0x6390, 'f'))) < 1e-3, int(g(0x6374, 'f')) // 10, abs(g(0x6388, 'f') - x[0x5EC0] / (x[0x5EC0] + 96) * 14) < 1e-3)
    after('D3', 0x1FA9C, {0x5EC0: ('f', (0.0, 120.0)), 0x638C: ('f', (0.0, 14.0))}, level, 100, '[6388] = sender voltage [5EC0]/([5EC0]+96) x 14')
    K.fuzz('D4', 0x20426, {0x63C4: ('f', (0.0, 300.0)), 0x6434: ('f', (0.0, 300.0)), 0x6438: ('b', [0, 6, 7, 8, 255]), 0x63C8: ('f', (-9.0, 9.0))}, lambda x: {0x63C8: x[0x63C4] - x[0x6434] if x[0x6438] >= 7 else None, 0x6434: x[0x63C4] if x[0x6438] >= 7 else None}, 100, text='[63C8] = change of air flow over 8 passes')
    K.fuzz('D5', 0x207FA, {0x4048: W, 0x404A: W, 0x6455: ('b', [1]), 0x6444: ('f', (0.0, 0.7)), 0x6450: ('f', (0.0, 0.7)), 0x4130: ('f', [12.0]), 0x6454: ('b', [20])},
           lambda x: {0x643C: ('f', max(0, x[0x4048] * 5 / 65536 - clamp(x[0x6444], .05, .55)) / 2.25), 0x6448: ('f', max(0, x[0x404A] * 5 / 65536 - clamp(x[0x6450], .05, .55)) / 2.25)}, 200, text='[6448] = (voltage - zero voltage) / 2.25: cam oil valve current, second valve')
    V = ('f', (30.0, 100.0))
    TV = {0x44A8: V, 0x44AC: V, 0x21AC: ('f', [39.9]), 0x21B4: ('f', [39.9]), 0x21BC: ('f', [88.6]), 0x21C4: ('f', [88.6]), 0x4130: ('f', [12.0]), 0x6624: ('f', [2000.0]), 0x90BC: ('b', [0]), 0x90BB: ('b', [0]), 0x6458: ('f', [0.0]), 0x645C: ('f', [0.0])}
    near = lambda v, lim: abs(v - lim) < 0.2
    def tv(x, g):
        p, q = g(0x6458, 'f'), g(0x645C, 'f')
        return (g(0x6460, 'f') == x[0x44A8] and g(0x6464, 'f') == x[0x44AC] and g(0x647E) == (p < 20) and g(0x6480) == (q < 20), g(0x647E), g(0x6480))
    after('D6', 0x209DC, TV, tv, 300, '[6460], [6464] = raw sensor readings; [647E], [6480] = valve 1 / 2 under 20 % open')
    K.fuzz('D7', 0x20E4E, {0x4046: W, 0x403A: W, 0x8DD0: ('f', [1.0, 20.0]), 0x8DD4: ('f', [1.0, 20.0]), 0x8DD8: ('f', [0.0, -1.0]), 0x8DDC: ('f', [0.0, -1.0])},
           lambda x: {0x6468: ('f', max(0, x[0x403A] * 5 / 65536 * x[0x8DD0] + x[0x8DD8])), 0x646C: ('f', max(0, x[0x4046] * 5 / 65536 * x[0x8DD4] + x[0x8DDC]))}, 60, text='[6468], [646C] = valve sensors 1 and 2 read fresh, before the filter')
    seen = []
    for closed, n in ((1, 171), (1, 172), (0, 172)):
        e = K.machine()
        for a, (k, v) in TV.items(): K.put(e, a, k, v[0] if isinstance(v, list) else 60.0)
        K.put(e, 0x21CC, 'h', P(0)); K.put(e, 0x90BC, 'b', closed); K.put(e, 0x6470, 'h', n - 1)
        e.call(0x209DC); seen.append((closed, n, K.get(e, 0x21CC, 'b')))
    K.trials += 3; K.report('D8', [s[2] for s in seen] == [0, 1, 0], f'[21CC] = 1 after 172 passes of holding the valves closed: {seen}')
    # --- E: pedal
    K.fuzz('E1', 0x21150, {0x21FC: W, 0x21FE: W, 0x6514: ('w', [0])}, lambda x: {0x21FC: P(0), 0x21FE: P(0), 0x6514: inv(c('f', 0xC340C))}, 10, text='start values of the kept pedal numbers')
    DUP = {0x6510: 0x64C0, 0x6514: 0x21D4, 0x6518: 0x64A8, 0x651C: 0x64B0, 0x6520: 0x64B8, 0x6524: 0x64D8, 0x6528: 0x64DC}
    def dup(x, g):
        return (all(g(a, 'w') == g(s, 'w') ^ 0xFFFFFFFF for a, s in DUP.items()) and g(0x64F3) == 1, g(0x64F3))
    after('E2', 0x2121C, {0x4118: ('f', (4.0, 30.0)), 0x411C: ('f', (4.0, 30.0)), 0x21D4: ('f', (4.0, 7.0)), 0x64A8: ('f', (0.0, 9.0)), 0x64B0: ('f', (0.0, 9.0)), 0x64D8: ('f', (0.0, 9.0)), 0x64F3: ('b', B)}, dup, 60, '[6510]..[6528] = seven pedal numbers with every bit turned over')
    lag = lambda new, old, k: old + k * (new - old)
    def sm(x, g):
        d = g(0x6490, 'f') - x[0x4118]
        return (abs(g(0x6498, 'f') - d) < 1e-5 and g(0x6536) == int(-.002 <= g(0x6498, 'f') < .002), g(0x6536), abs(g(0x6490, 'f') - lag(x[0x4118], x[0x6490], .25)) < 5e-3)
    after('E3', 0x21338, {0x4118: ('f', [6.0, 6.001, 6.02, 7.0]), 0x6490: ('f', [6.0, 6.002, 6.5]), 0x411C: ('f', [6.5]), 0x6494: ('f', [6.5])}, sm, 200, '[6498] = smoothed minus present pedal reading, [6536] = 1 when they agree within 0.002', stubs=(0x717B2,))
    K.fuzz('E4', 0x218C4, {a: ('f', (0.0, 100.0)) for a in (0x64D8, 0x652C, 0x64EC, 0x64E8, 0x64E0)}, lambda x: {0x64E0: x[0x64D8] - x[0x64EC], 0x652C: x[0x64D8], 0x64EC: x[0x652C]}, 60, text='[64E0] = pedal change over two passes')
    K.fuzz('E5', 0x219B2, {0x64D8: ('f', [0.0, 89.9, 90.0, 100.0]), 0x64F3: ('b', B)}, lambda x: {0x64F3: 0 if x[0x64D8] >= 90 else None}, 40, text='[64F3] = 0 once the pedal reached 90 %')
    PED = {0x64C0 - 0: ('f', [5.5]), 0x6490: ('f', [5.5]), 0x6494: ('f', [6.3]), 0x64C4: ('f', [6.3]), 0x6530: ('f', [5.5]), 0x6534: ('h', [3, 12, 40]), 0x21D4: ('f', [5.795]), 0x21DC: ('f', [6.535]), 0x21E4: ('f', [6.535]), 0x21EC: ('f', [6.535]), 0x21F4: ('f', [0.0]),
           0x21FC: ('h', [P(0), P(3)]), 0x21FE: ('h', [P(0), P(1)]), 0x6536: ('b', B), 0x6537: ('b', B), 0x64F4: ('b', B), 0x6539: ('b', [1]), 0x65FC: ('f', [0.0, 50.0]), 0x4130: ('f', [12.0]), 0x67EC: ('h', [10]), 0x9735: ('b', [0]), 0x9736: ('b', [0]), 0x9704: ('b', [0])}
    def zero_learn(x, g):
        pass_ = x[0x653A] if 0x653A in x else 0
        a, b_ = g(0x21FC), g(0x21FE); moved = (a, b_) != (x[0x21FC] >> 8, x[0x21FE] >> 8)
        ok = x[0x6536] and not x[0x6537] and x[0x64F4] and x[0x65FC] < 28 and x[0x6534] >= 12
        return ((not moved or ok) and b_ >= x[0x21FE] >> 8 and a - (x[0x21FC] >> 8) in (0, 1), a, b_, moved)
    after('E6', 0x21416, PED, zero_learn, 600, '[21FE] = 1 after the first learning of the pedal rest position, [21FC] counts later ones; only when standing, steady and released')
    K.fuzz('E7', 0x21416, {0x9735: ('b', [1]), 0x21FC: ('h', [P(3)]), 0x21FE: ('h', [P(1)])}, lambda x: {0x21FC: P(0), 0x21FE: P(0)}, 3, text='a pedal sensor code clears both')
    # --- F: front lambda, pressures, supply
    pc = tab(0xAAE8C)
    def lam(x):
        full = clamp(1 + (x[0x8DE4] - 1) * pc(x[0x6898]), .75, 2); raw = clamp(x[0x8DE4], .75, 2)
        if c('b', 0xC0354) != 255 and (x[0x65F6] == 1 or x[0x5C44] == 0): return {0x6544: 1, 0x6548: 1, 0x654C: 1}
        if c('b', 0xC0354) != 255 and (x[0x6555] == 1 or x[0x726C] == 1): return {0x6544: full, 0x6548: full, 0x654C: raw}
        return {0x6544: lag(full, x[0x6544], .25), 0x6548: lag(full, x[0x6548], .25), 0x654C: raw}
    L = ('f', (0.8, 1.3))
    K.fuzz('F1', 0x21A3C, {0x8DE4: ('f', (0.6, 2.4)), 0x6898: ('f', (500.0, 800.0)), 0x5C44: ('b', B), 0x65F6: ('b', B), 0x6555: ('b', B), 0x726C: ('b', B), 0x6544: L, 0x6548: L, 0x654C: L}, lam, 400, text='[6544], [6548] = smoothed front lambda, [654C] = front lambda before the outside-pressure correction')
    def q(x, g):
        v = g(0x2218, 'h'); return (abs(300 + v * 0.012588501 - x[0x4108]) < 0.02 and g(0x221A, 'h') == v ^ 0xFFFF, v > 0)
    after('F2', 0x21E22, {0x4108: ('f', (301.0, 1000.0)), 0x8E30: ('b', B)}, q, 60, '[2218] = the kept air pump pressure as a whole number, 300 mmHg and up')
    K.fuzz('F3', 0x21F70, {0x221C: ('h', [P(0), P(1)]), 0x6586: ('b', B)}, lambda x: {0x6586: int(x[0x221C] >> 8 == 1), 0x221C: P(0)}, 20, text='[6586] = the last key-off left a good pressure reading')
    K.fuzz('F4', 0x22230, {0x4130: ('f', [6.9, 7.0, 12.0]), 0x8E98: ('b', B), 0x9705: ('b', [0]), 0x6586: ('b', B), 0x6588: ('b', B), 0x6578: ('f', [760.0]), 0x657C: ('f', [700.0, 703.0, 760.0, 819.0]), 0x6587: ('b', B)},
           lambda x: {0x6587: None if x[0x6588] else int(not x[0x8E98] and x[0x4130] >= 7 and abs(x[0x6578] - x[0x657C]) < 58 and x[0x6586])}, 200, text='[6587] = at key-on the two pressure sensors agree within 58 mmHg and the key-off reading was good')
    K.fuzz('F5', 0x2262C, {0x4034: W, 0x659E: W}, lambda x: {0x659E: x[0x4034]}, 10, text='[659E] = raw throttle motor supply voltage')
    K.fuzz('F6', 0x2260C, {0x659E: W, 0x659C: W}, lambda x: {0x659C: x[0x659E], 0x6598: ('f', x[0x659E] * 20 / 65536)}, 20, text='[659C] first value')
    def half(x, g): return (abs(g(0x659C, 'h') - (x[0x659E] + x[0x659C]) / 2) <= 1, abs(g(0x6598, 'f') - g(0x659C, 'h') * 20 / 65536) < 1e-3)
    after('F7', 0x22636, {0x659E: W, 0x659C: W}, half, 60, '[659C] = halving mean of [659E]; [6598] is the same in volts')
    got = []
    for v in (0, 0x80, 0xFF7F, 0xFFFF):
        e = K.machine(); e.mmio(0xFFFFF746, v); e.call(0x22688); got.append(K.get(e, 0x65A0, 'b')); K.put(e, 0x65A1, 'b', 9); e.call(0x2269A); got.append(K.get(e, 0x65A1, 'b'))
    K.trials += 4; K.report('F8', got == [1, 1, 0, 0, 1, 1, 0, 0], f'[65A0] = 1 while chip pin bit 7 of 0xFFFFF746 is low, [65A1] is its copy: {got}')
    # --- G: switches, starter
    SW = {0x447C: W, 0x447E: W, 0x4480: W, 0x4482: ('b', (0, 255)), 0x69A9: ('b', B), 0x69AA: ('b', B), 0x65D5: ('b', B), 0x65BA: ('b', B), 0x65CE: ('b', B), 0x65D4: ('b', B), 0x65B5: ('b', B), 0x65E5: ('b', B)}
    def sw(x):
        crank = int(x[0x4480] >> 13 & 1 and x[0x69A9] == 1)
        return {0x65B1: int(c('b', 0xC303F) != 0xAA), 0x65B5: int(not x[0x447E] >> 9 & 1), 0x65B6: 1, 0x65B7: 1, 0x65BA: 0, 0x65CE: 0, 0x65D4: 0, 0x65D1: x[0x447C] & 1, 0x65D6: crank}
    K.fuzz('G1', 0x22760, SW, sw, 400, stubs=(0x317C, 0x3190, 0x22CB6), text='switch bytes: [65D1] starter switch, [65D6] crank request, [65B5] hose contact, the rest fixed')
    K.fuzz('G2', 0x22746, {0x3670: ('b', B), 0x65E5: ('b', B)}, lambda x: {0x65E5: None if x[0x3670] == 1 else 1}, 20, text='[65E5] = 1: this start is a restart of the unit with the key on')
    K.fuzz('G3', 0x22D2C, {0x6624: ('f', [0.0, 199.0, 200.0, 999.0, 1000.0]), 0x65AE: ('b', B), 0x65EB: ('b', B), 0x65E8: ('b', [0, 1, 5]), 0x6350: ('f', [20.0])},
           lambda x: (lambda n: {0x65E9: int(x[0x6624] < 1000 and n > 0), 0x65E8: n if x[0x6624] < 1000 else None, 0x65EB: x[0x65AE]})(13 if x[0x65AE] and not x[0x65EB] and x[0x6624] < 200 else max(0, x[0x65E8] - 1)), 300, text='[65E9] = 13 passes after the crank request came, under 1000 rpm')
    bad = 0
    for v in range(24):
        e = K.machine((0x317C, 0x3190)); e.call(0x22DB0, regs={4: v}); bad += (K.get(e, 0x65F0, 'b'), K.get(e, 0x65F1, 'b'), K.get(e, 0x65F2, 'b')) != (v, v % 6, [2, 1, 0, 3][v // 6])
    cyl = []
    for v in range(4):
        e = K.machine((0x317C, 0x3190)); e.call(0x22E36, regs={4: v}); cyl.append(K.get(e, 0x65F3, 'b'))
    K.trials += 28; K.report('G4', not bad, '[65F0] = 30-degree crank step 0..23 of two turns; [65F1] is the step inside the half turn')
    K.report('G5', cyl == [1, 3, 2, 4], f'[65F3] = cylinder number in firing order: {cyl}')
    KE = {0x2220: ('h', [0, 1, 25]), 0x212C: ('b', B), 0x2504: ('b', B), 0x3474: ('b', B), 0x3670: ('b', B)}
    K.fuzz('G6', 0x231C2, KE, lambda x: {0x6620: int(not x[0x212C] or x[0x2504] == 1 or not x[0x3474]), 0x2220: 25 if x[0x3670] == 1 else None}, 100, text='[2220] = 25 after a true key-on: crank signal not used until it has counted down')
    K.fuzz('G7', 0x23120, {0x2220: ('h', [0, 1, 25])}, lambda x: {0x2220: max(0, x[0x2220] - 1)}, 20, text='[2220] counts down')
    K.fuzz('G8', 0x230F4, {0x2220: W}, lambda x: {0x2220: 0}, 4, text='[2220] = 0 at a plain start')
    # --- H: engine speed, gear
    def spd(x, g):
        return (abs(g(0x6638, 'f') - (g(0x662C, 'f') - x[0x67D4] + x[0x6638]) / 2) < 1e-2 and abs(g(0x6644, 'f') - (g(0x6640, 'f') - x[0x67DC])) < 1e-2 and g(0x67B0, 'w') == g(0x6794, 'w') ^ 0xFFFFFFFF, g(0x67DC, 'f') == g(0x6640, 'f'))
    N = ('f', (600.0, 7000.0))
    after('H1', 0x232A6, {0x4150: N, 0x4158: ('w', (5000, 200000)), 0x67D4: N, 0x67DC: N, 0x6638: ('f', (-50.0, 50.0)), 0x6644: ('f', [0.0]), 0x662C: N, 0x6624: N}, spd, 200, '[6638] = halving mean of the change of slow rpm, [6644] = change of the one-turn rpm, [67B0] = bits of [6794] turned over')
    def o2(x, g): return (g(0x67B8, 'w') == g(0x67A4, 'w') ^ 0xFFFFFFFF, g(0x67A4, 'f') != 0)
    after('H2', 0x23762, {0x6790: ('b', B), 0x6624: N, 0x6794: N, 0x679C: N}, o2, 60, '[67B8] = bits of [67A4] turned over')
    K.fuzz('H3', 0x23D60, {0x6624: ('f', (0.0, 7000.0)), 0x65FC: ('f', [0.0, 1.9, 30.0]), 0x6354: ('f', [119.5, 20.0]), 0x67EC: ('h', [0, 5, 1300]), 0x85D7: ('b', B), 0x65C5: ('b', B), 0x65C0: ('b', B), 0x67F2: ('h', [0, 9]), 0x67F4: ('f', (0.0, 9000.0))}, lambda x: {0x67FE: 0}, 400, text='[67FE] second stumble detector: never set')
    sets = [[c('f', s + 4 * i) for i in range(5)] for s in (0xC3474, 0xC3488, 0xC349C)]
    K.fuzz('H4', 0x23EB8, {0x5F03: ('b', B), 0x5FB8: ('b', B), 0x65C5: ('b', [1]), 0x6624: ('f', (500.0, 6000.0)), 0x65FC: ('f', (0.0, 200.0))}, lambda x: {0x6814 + 4 * i: ('f', v) for i, v in enumerate(sets[0 if x[0x5F03] == 1 else 1 if x[0x5FB8] == 1 else 2])}, 60, text='[6814]..[6824] = upper limits of gears 1..5, km/h per 1000 rpm')
    K.done()
