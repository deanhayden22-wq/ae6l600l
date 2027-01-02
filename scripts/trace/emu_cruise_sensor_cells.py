#!/usr/bin/env python3
"""Item 822 (plan row 622): cells written by 0x018000..0x023FFF: cruise control, throttle and pedal sensors, tumble valves, fuel level, air pump pressure, switches, crank.
   python3 scripts/trace/emu_cruise_sensor_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(822); M.K = K; B = [0, 1]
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
    random.seed(822)
    lng = lambda a: T.b2f(int.from_bytes(K.rom[a:a + 4], 'big'))
    c = lambda a, k='h': K.cal(k, a)
    R = lambda e, *v: puts(e, *v)
    # --- A: cruise control, inputs
    K.fuzz('A1', 0x1841C, {0x5F9B: ('b', [9])}, lambda x: {0x5F9B: 1, 0x5F9C: 0, 0x5F9E: 1, 0x5F9D: 0}, 2, regs={4: 0xA0}, text='frame 0x512 byte 2: bit 7 to [5F9B], 6 to [5F9C], 5 to [5F9E], 4 to [5F9D]')
    def gearset(x):
        v, hi, lo = x[0x5FB4], 128 + c(0xC1497, 'b'), 128 - c(0xC1497, 'b')
        if x[0x5F9E] == 1 and v < hi: v = max(v - 1, lo) if v > lo else lo
        elif x[0x5F9D] == 1 and v > lo: v = min(v + 1, hi)
        return {0x5FB4: v, **({0x5FB8: 1} if v >= hi else {0x5FB8: 0} if v <= lo else {})}
    K.fuzz('A2', 0x1856A, {0x5FB4: ('b', [64, 65, 66, 67, 100, 128, 189, 190, 191, 192]), 0x5F9D: ('b', B), 0x5F9E: ('b', B), 0x5FB8: ('b', B)}, gearset, 400, text='[5FB4] = gear set count from 128: up with [5F9D], down with [5F9E]; at 191 [5FB8] = 1, at 65 [5FB8] = 0, and there it stays')
    KEYS = {0x5FE2: (0x5FC3, 0xC21D4, 0x5FCC), 0x5FE4: (0x5FC4, 0xC21CA, 0x5FCD), 0x5FE6: (0x5FC5, 0xC21CC, 0x5FCE), 0x5FE8: (0x5FC6, 0xC21CE, 0x5FD1), 0x5FEE: (0x65C0, 0xC21D0, 0x5FD4)}
    def keys(x):
        o = {}; ok = x[0x5FF5] == 1 and x[0x5FF6] == 1
        for n, (raw, lim, out) in KEYS.items():
            v = sat(x[n]) if x[raw] == 1 else 0; o[n] = v
            if ok and x[raw] == 1 and v >= c(lim) and (n != 0x5FE2 or x[0x5FD0] == 1): o[out] = 1
            elif x[raw] == 0: o[out] = 0
        return o
    K.fuzz('A3', 0x1895A, {**{n: ('h', [0, 1, 2, 4, 5, 6, 65535]) for n in KEYS}, **{r: ('b', B) for r, _, _ in KEYS.values()}, **{o: ('b', B) for _, _, o in KEYS.values()}, 0x5FF5: ('b', [1, 1, 0]), 0x5FF6: ('b', [1, 1, 0]), 0x5FD0: ('b', [1, 1, 0])}, keys, 800, text='passes held: [5FE2] resume, [5FE4] brake, [5FE6] second brake contact, [5FE8] clutch, [5FEE] neutral; each sets its checked flag at its limit')
    def free(x):
        on = not any(x[a] for a in (0x5FD6, 0x5FC2, 0x5FD5, 0x5FC3)) and x[0x5FD3] == 1; n = sat(x[0x5FF0]) if on else 0
        return {0x5FF0: n, 0x5FF2: int(on), **({0x5FD0: 1} if on and n >= c(0xC21D8) else {})}
    K.fuzz('A4', 0x18BD2, {**{a: ('b', [0, 0, 0, 0, 1]) for a in (0x5FD6, 0x5FC2, 0x5FD5, 0x5FC3)}, 0x5FD3: ('b', [1, 1, 1, 0]), 0x5FF0: ('h', [0, 1, 2, 3, 65535]), 0x5FD0: ('b', [0])}, free, 300, text='[5FF2] = no cruise button pressed and the button line good; [5FF0] = passes of it, 3 allow a new press')
    K.fuzz('A5', 0x190B0, {0x61B0: ('f', (0., 180.))}, lambda x: {0x6100: ('f', x[0x61B0]), 0x6104: ('f', x[0x61B0])}, 20, text='[6100], [6104] := target speed at start-up')
    def still(x):
        on = f32(c(0xC22D0, 'f')) > abs(f32(x[0x61B0]) - f32(x[0x6100])); return {0x6124: sat(x[0x6124]) if on else 0, 0x6127: int(on and x[0x6124] >= c(0xC21E4)), 0x6100: ('f', x[0x61B0])}
    K.fuzz('A6', 0x1912E, {0x61B0: ('f', (99., 101.)), 0x6100: ('f', (99., 101.)), 0x6124: ('h', [0, 5, 374, 375, 376, 65535]), 0x6114: ('h', [3]), 0x6116: ('h', [3]), 0x6064: ('f', [2000.])}, still, 300, text='[6124] = passes the target speed moved less than 0.5 km/h (375 set [6127]); [6100] = last target')
    K.fuzz('A7', 0x18DC0, {0x606A: ('h', [3]), 0x5F58: ('b', B), 0x5F96: ('b', B), 0x5FA4: ('f', (0., 200.)), 0x5FA8: ('f', (0., 200.)), 0x6624: ('f', [2000.]), 0x6064: ('f', [2000.])}, lambda x: {0x6058: ('f', (f32(x[0x5FA4]) + f32(x[0x5FA8])) / 2 if not x[0x5F58] and x[0x5F96] == 1 else 0.)}, 200, stubs={0x297A0: 0}, text='[6058] = mean of the two wheel speeds of the brake unit, 0 when they cannot be used')
    # --- B: cruise control, the power sums
    def climb():
        e = K.machine(); on, over, n = ch([1, 1, 1, 0]), ch([0, 0, 0, 1]), ch([0, 15, 16, 500, 900]); v, t, s, er = u(20, 180), 0., u(-3, 3), u(-12, 12); t = v + u(-15, 15)
        R(e, (0x6155, 'b', on), (0x6154, 'b', over), (0x611A, 'h', n), (0x5FFC, 'f', v), (0x61B0, 'f', t), (0x6054, 'f', s), (0x6060, 'f', er), (0x65C5, 'b', 1)); e.write(0xFFFF6074, 4, 0xFFFFFFFF); e.call(0x19460)
        d, s = f32(f32(v) - f32(t)), f32(s); use = on == 1 and over != 1 and n >= c(0xC21DC) and ((d >= F(0xC2270) and s >= F(0xC2274)) or (-d >= F(0xC2278) and F(0xC227C) > s))
        return near(K.get(e, 0x60A0, 'f'), tab2(0xAACD0, s, er) if use else 1., 1e-4), use
    trial('B1', '[60A0] = climb factor wanted, before smoothing: table 0x0AACD0 while the car runs away from the target, else 1', 500, climb)
    gear = lambda g: min(max(g, 1), 6) - 1
    K.fuzz('B2', 0x19566, {0x5FC0: ('b', [0, 1, 2, 3, 4, 5, 6, 7]), 0x60C0: ('f', [1.])}, lambda x: {0x60C8: ('f', c(0xC264C + 4 * gear(x[0x5FC0]), 'f'))}, 40, text='[60C8] = factor of this gear from 0x0C264C, 1.0 in every gear')
    K.fuzz('B3', 0x19720, {0x5FC0: ('b', [0, 1, 2, 3, 4, 5, 6, 7]), 0x5FFC: ('f', (20., 150.)), 0x6054: ('f', (-3., 3.))}, lambda x: {0x60D4: ('f', c(0xC267C + 4 * gear(x[0x5FC0]), 'f'))}, 40, text='[60D4] = factor of this gear from 0x0C267C, 1.0 in every gear')
    def gain():
        e = K.machine(); on, over, n = ch([1, 1, 1, 0]), ch([0, 0, 0, 1]), ch([0, c(0xC21E0) - 1, c(0xC21E0), 900]); v, s, er = u(20, 180), u(-3, 3), u(-12, 12); t = v + u(-15, 15)
        R(e, (0x6155, 'b', on), (0x6154, 'b', over), (0x611C, 'h', n), (0x5FFC, 'f', v), (0x61B0, 'f', t), (0x6054, 'f', s), (0x6060, 'f', er), (0x65C5, 'b', 1), (0x5FC0, 'b', 4), (0x6104, 'f', t)); e.call(0x1991A)
        d, s = f32(f32(t) - f32(v)), f32(s); first = F(0xC22B8) <= -d and F(0xC22BC) <= s; second = F(0xC22C0) <= d and F(0xC22C4) > s
        use = on == 1 and over != 1 and n >= max(c(0xC21E0), 0) and (first or second)
        return near(K.get(e, 0x60A4, 'f'), tab2(0xAAD78, s, er) if use else 1., 1e-4) and near(K.get(e, 0x6104, 'f'), t), use
    trial('B4', '[60A4] = gain wanted, before smoothing: table 0x0AAD78 while the car runs away from the target, else 1; [6104] = last target', 500, gain)
    K.fuzz('B5', 0x19F8E, {0x6088: ('f', (0., 120.)), 0x6064: ('f', (800., 6000.))}, lambda x: {0x610C: ('f', f32(x[0x6088]) * lng(0x1A078) / f32(x[0x6064])), 0x60AC: ('f', min(max(f32(x[0x6088]) * lng(0x1A078) / f32(x[0x6064]), 0.), c(0xC2330, 'f')))}, 200, text='[610C] = torque cruise control wants, from power and rpm; [60AC] = the same after its limit')
    K.fuzz('B6', 0x1A60E, {0x5F38: ('f', [0., 0.01, 0.019, 0.03, -0.03, 1.]), 0x6196: ('h', [0, 4, 65535]), 0x5F00: ('b', B)}, lambda x: {0x6196: 0 if abs(x[0x5F38]) > 0.02 else sat(x[0x6196])}, 200, text='[6196] = passes the cruise unit asks no braking')
    K.fuzz('B7', 0x1A6B8, {0x5F30: ('f', [-5., -0.1, 0., 50.]), 0x6198: ('h', [0, 61, 62, 63, 65535]), 0x5F00: ('b', [1, 1, 0]), 0x5F46: ('b', [1, 1, 0]), 0x6155: ('b', [1, 1, 0])}, lambda x: {0x6198: (n := sat(x[0x6198]) if x[0x5F30] < 0 else 0), 0x616D: int(n >= 63 and all(x[a] == 1 for a in (0x5F00, 0x5F46, 0x6155)))}, 400, text='[6198] = passes the asked speed is under 0; 63 set [616D]')
    def jump(x):
        d = abs(f32(x[0x5FFC]) - f32(x[0x612C])); n = 0 if x[0x6165] != 1 or F(0xC234C) > d else min(x[0x6152] + 1, 255); return {0x6152: n, **({0x6167: 1} if n > c(0xC21B1, 'b') else {})}
    K.fuzz('B8', 0x1A50C, {0x6188: ('h', [3]), 0x5FFC: ('f', (98., 102.)), 0x612C: ('f', (98., 102.)), 0x6165: ('b', [1, 1, 0]), 0x6152: ('b', [0, 9, 10, 11, 255]), 0x6167: ('b', [0])}, jump, 300, stubs={0x297A0: 0}, text='[6152] = looks running the speed jumped 1 km/h or more; over 10 set [6167]')
    # --- C: cruise control, buttons and set speed
    HELD = {0x617E: 0x5FCB, 0x6180: 0x5FCC, 0x6182: 0x5FCF, 0x6184: 0x5FD7, 0x6186: 0x5FC1}
    def stuck(x):
        n = sat(x[0x617C]) if x[0x65AE] == 0 else 0; run1 = int(x[0x8C98] > c(0xC21F6) and x[0x65AE] == 0 and n > c(0xC21F8)); w = (0 if x[0x61AC] == 0 else sat(x[0x6150])) if run1 else 65535
        o = {0x617C: n, 0x61AB: run1, 0x61AC: run1, 0x6150: w}; lim = c(0xC21FA)
        for a, k in HELD.items(): o[a] = sat(x[a]) if w < lim and x[k] == 1 else 0
        return {**o, **({0x6168: 1} if any(o[a] >= lim for a in HELD) else {})}
    K.fuzz('C1', 0x1A32E, {0x65AE: ('b', [0, 0, 0, 1]), 0x8C98: ('h', [0, 8, 9, 50]), 0x617C: ('h', [0, 19, 20, 21, 65535]), 0x61AC: ('b', B), 0x6150: ('h', [0, 5, 17, 18, 19, 65535]), 0x6168: ('b', [0]), **{a: ('h', [0, 3, 17, 18, 19]) for a in HELD}, **{k: ('b', B) for k in HELD.values()}}, stuck, 1500, text='[617C] = passes without a crank request, [61AB] = key on and not cranking; in the first 19 passes of it [617E] set, [6180] resume, [6182] cancel, [6184] distance, [6186] main count how long a button is held; 19 set [6168]')
    REP = {0x618E: (0x6158, 0x61A9, 0xC2202), 0x6190: (0x6169, 0x61AA, 0xC2202), 0x618A: (0x615F, 0x61A7, 0xC2204), 0x618C: (0x6161, 0x61A8, 0xC2206)}
    def repeat():
        e = K.machine(); a = ch(list(REP)); flag, last, lim = REP[a]; on, was = ch([1, 1, 1, 0]), ch([1, 1, 1, 0]); n = ch([0, 1, 7, c(lim) - 1, c(lim), c(lim) + 1]); v = u(50, 120)
        R(e, (0x6155, 'b', 1), (flag, 'b', on), (last, 'b', was), (a, 'h', n), (0x5FFC, 'f', v)); K.machine; e.call(0xBDBCC, regs={4: 0xFFFF20C4}, fregs={4: 90.}); e.steps = 0; e.call(0x1AF24)
        want = 0 if not on or not was or n >= c(lim) else n + 1
        return K.get(e, a, 'h') == want and (a != 0x618C or not (on and was and n >= c(lim)) or near(K.get(e, 0x6174, 'f'), tab(0xAAC34, v), 1e-4)), (a, want > 0)
    trial('C2', 'passes until the set speed is moved again, 15 each: [618E] a button held to lower it, [6190] resume coming down, [618A] set held, [618C] resume held; [6174] = km/h added each time for resume held', 800, repeat)
    def lower():
        e = K.machine(); unit, far, on = ch(B), ch([1, 1, 0]), ch([1, 1, 0]); a, b = ch([0, 1, 2]), ch([0, 1, 2])
        R(e, (0x6155, 'b', on), (0x6164, 'b', far), (0x5F00, 'b', unit), (0x6194, 'h', a), (0x6192, 'h', b), (0x5FFC, 'f', 90.)); e.call(0x1AF24); lim = c(0xC2208); want = (0, 0) if not (on and far) else (sat(a) if a < lim else 0, 0) if unit else (0, sat(b) if b < lim else 0)
        return (K.get(e, 0x6194, 'h'), K.get(e, 0x6192, 'h')) == want, want
    trial('C3', 'passes [6164] is on before the set speed is taken again: [6194] on a car with the distance unit, [6192] without', 300, lower)
    def mode():
        e = K.machine(); v = u(60, 120); k = v + ch([0., 0.3, 1., 3., 12., 30., -0.3, -1., -3., -12., -30.]) + u(-.2, .2); t = k + ch([0., 0.1, 1., 5., 12., -0.1, -1., -5., -12.]); on, m, n, unit, x64, h1, h2, ask = ch([1, 1, 1, 1, 0]), ch([0, 5, 7, 8]), ch([0, 1, 9]), ch([0, 0, 1]), ch([0, 0, 0, 0, 1]), ch(B), ch(B), ch([0, 0, 0, 1])
        R(e, (0x20C4, 'f', k), (0x5FFC, 'f', v), (0x61B0, 'f', t), (0x6155, 'b', on), (0x61B6, 'b', m), (0x61B4, 'h', n), (0x5F00, 'b', unit), (0x6164, 'b', x64), (0x615F, 'b', h1), (0x6161, 'b', h2), (0x5F46, 'b', ask), (0x20CC, 'f', 180.)); e.call(0x1B828)
        k, v, t = f32(k), f32(v), f32(t); up1, dn1 = f32(k - t), f32(t - k)
        if not on or (ask and unit and not h1) or F(0xC23B4) > abs(k - v): w = 0
        elif f32(k - v) > F(0xC23B8) and unit: w = 5
        elif (F(0xC23AC) > up1 and F(0xC23B0) > dn1) or x64: w = 0
        else: w = 7 if not F(0xC23AC) > up1 else 8
        got, cnt = K.get(e, 0x61B6, 'b'), K.get(e, 0x61B4, 'h'); return got == w and (cnt == n if w == 0 else cnt in (1, n + 1) and (m == w or cnt == 1)), w
    trial('C4', '[61B6] = how the target moves to the set speed: 0 at once, 5 the car is far too slow (distance unit cars), 7 up in steps, 8 down in steps; [61B4] = passes since the last step', 1500, mode)
    K.fuzz('C5', 0x1BAB0, {0x8E98: ('b', [0, 0, 1]), 0x5FC7: ('b', B), 0x65A9: ('b', B), 0x61BC: ('b', B)}, lambda x: {} if x[0x8E98] else {0x61BC: int(x[0x5FC7] == 1 and x[0x65A9] == 1)}, 100, text='[61BC] = the CRUISE lamp is blinking')
    def unit(x):
        on = x[0x5F95] == 0 or x[0x5EE3] == 1 or x[0x5E97] == 2 or x[0x5EE2] == 1 or (x[0x5F00] == 1 and x[0x5F45] == 1); return {0x61C8: int(on), 0x61C6: sat(x[0x61C6]) if on else 0}
    K.fuzz('C6', 0x1BC4C, {0x5F95: ('b', [1, 1, 1, 1, 0]), 0x5EE3: ('b', [0, 0, 0, 1]), 0x5E97: ('b', [0, 0, 0, 2]), 0x5EE2: ('b', [0, 0, 0, 1]), 0x5F00: ('b', B), 0x5F45: ('b', B), 0x61C6: ('h', [0, 5, 124, 125, 65535])}, unit, 300, text='[61C8] = a cruise fault of another unit is being counted')
    LAST = dict(zip(range(0x61D1, 0x61D6), range(0x61CC, 0x61D1)))
    K.fuzz('C7', 0x1BD34, {**{a: ('b', [9]) for a in LAST}, **{b: ('b', (0, 255)) for b in LAST.values()}}, lambda x: {a: x[b] for a, b in LAST.items()}, 60, text='[61D1]..[61D5] = the five cruise-off reasons of the last pass')
    BITS = {0x20DE: 0x80, 0x20E0: 0x40, 0x20E2: 0x20, 0x20E4: 0x10, 0x20E6: 8, 0x20E8: 4}
    def kept():
        e = K.machine(); v = {a: ch([0, 1, 'bad']) for a in BITS}; [K.put(e, a, 'h', 0x1234 if x == 'bad' else P(x)) for a, x in v.items()]; e.call(0x1BD34)
        want = sum(b for a, b in BITS.items() if v[a] == 1); return K.get(e, 0x20DA, 'h') == P(want) and all(K.get(e, a, 'h') == P(0 if x == 'bad' else x) for a, x in v.items()), want
    trial('C8', 'kept causes, each a bit of the kept reason [20DA]: [20DE] 0x80, [20E0] 0x40, [20E2] 0x20, [20E4] 0x10, [20E6] 0x08, [20E8] 0x04; a damaged one is set to 0', 300, kept)
    WHY = [(0x20E8, {0x24E4: 1}, {}), (0x20E6, {}, {0x58524: 1}), (0x20E6, {}, {0x29B40: 2}), (0x20E4, {0x6167: 1}, {}), (0x20E2, {0x6168: 1}, {}), (0x20E0, {}, {0x299AC: 2}), (0x20DE, {0x24A4: 1}, {}), (None, {}, {})]
    def why():
        a, cells, st = ch(WHY); e = K.machine({0x58524: 0, 0x29B40: 0, 0x299AC: 0, 0x58504: 0, **st}); [K.put(e, k, 'b', v) for k, v in cells.items()]; e.call(0x1C13E); return all(K.get(e, k, 'h') == (P(1) if k == a else 0) for k in BITS), (a, str(st))
    trial('C9', 'who sets them: [20E8] a stuck button, [20E6] check-engine lamp on or throttle motor cut, [20E4] speed jumps, [20E2] a button held at key-on, [20E0] neutral switch code, [20DE] the two brake contacts disagree', 120, why)
    K.fuzz('CA', 0x1CB68, {0x61E4: ('b', [9])}, lambda x: {0x61E4: 3, 0x61E5: 2, 0x61E6: 2, 0x61E8: 64, **{a: 0 for a in range(0x61E7, 0x61F1) if a != 0x61E8}}, 2, text='equipment bytes from ROM 0x0C3037..0x0C3039: [61E5] = 2; of the flag bytes [61E7]..[61F0] only [61E8] is not 0: 64')
    # --- D: pressures, throttle
    K.fuzz('D1', 0x1CF80, {0x6624: ('f', [800., 9999., 10001., 10999., 11001.]), 0x621C: ('b', B), 0x42FC: ('f', [500.])}, lambda x: {0x621C: (int(not x[0x6624] > c(0xC30EC, 'f')) if x[0x621C] == 1 else int(not x[0x6624] > c(0xC30E8, 'f')))}, 100, stubs={0x297D0: 0, 0x2F8EA: 0}, text='[621C] = 1 up to 10000 rpm, 0 over 11000: which change limit the manifold pressure mean uses')
    def heat():
        e = K.machine({0x1D524: 0}); w, t, i, a, n, tm = ch([20., 69., 71., 90.]), ch([-2., -.5, .5, 2.]), u(-2, 2), ch([0., .2, 1.]), ch([0, 5, 373, 374, 375, 376]), ch([0, 5, 373, 374, 375, 376]); perm, closed, old = ch([1, 1, 0]), ch([1, 1, 0]), u(-2, 2); lrn = ch([0] * 9 + [1])
        R(e, (0x6350, 'f', w), (0x8B30, 'f', t), (0x8998, 'f', i), (0x8A14, 'f', a), (0x6224, 'h', n), (0x6226, 'h', tm), (0x8A20, 'b', perm), (0x6254, 'b', closed), (0x6220, 'f', old), (0x8CA3, 'b', lrn)); s = f32(f32(f32(i) + f32(t)) + f32(a)); e.call(0x1D540)
        if lrn: return True, 'learning'
        on = closed == 1 and perm == 1 and not F(0xC33B0) > w and not F(0xC33B4) > abs(t) and not F(0xC33B8) > abs(s); m = sat(n) if on else 0; go = on and m >= c(0xC30A0)
        if go and ((not 0 > s and f32(old) < 0) or (not s < 0 and f32(old) < 0) or (s < 0 and not f32(old) < 0)): tm = 0
        want = (0 if tm >= c(0xC30A0) else tm) + 1 if go else 0
        return K.get(e, 0x6226, 'h') == want and near(K.get(e, 0x6220, 'f'), s, 1e-4), (go, want == 1)
    trial('D2', '[6220] = idle air in use for the plate heat correction, last pass; [6226] = passes since its last step, a new one after 375', 900, heat)
    K.fuzz('D3', 0x1D700, {0x4024: ('h', (0, 65535)), 0x4028: ('h', (0, 65535))}, lambda x: {0x6230: ('f', x[0x4024] * 5 / 65536), 0x6234: ('f', x[0x4028] * 5 / 65536)}, 50, text='[6230], [6234] = volts of throttle sensor 1 and 2')
    K.fuzz('D4', 0x1DA98, {a: ('b', [9]) for a in (0x6252, 0x6253, 0x6255, 0x6259)}, lambda x: {**dict.fromkeys(x, 1), 0x6254: 1, 0x6250: ('h', c(0xC3078))}, 3, text='start-up: throttle counts as closed, [6250] at its limit')
    def closed():
        e = K.machine(); f1, f2 = ch([0, 0, 0, 1]), ch([0, 0, 0, 1]); e.stub(0x29AB0, r0=f1); e.stub(0x29AC0, r0=f2); idle = u(.5, 6); p = idle + ch([0., .9, 1., 1.08, 1.1, 4.]) + u(-.03, .03)
        v = {a: ch(B) for a in (0x62A8, 0x62A9, 0x2170, 0x844E, 0x6252, 0x6253, 0x6256, 0x6257, 0x6258, 0x6259)}; n = ch([0, 1, 2, 3, 65535]); [K.put(e, a, 'b', x) for a, x in v.items()]; R(e, (0x62DC, 'f', p), (0x8798, 'f', idle), (0x6250, 'h', n)); e.call(0x1DAAE)
        lo = f32(f32(idle) + F(0xC32D4)); hi = f32(lo + F(0xC32D8)); p = f32(p); x = dict(v)
        x[0x6256] = 0 if not p > lo else 1 if p > hi else v[0x6256]
        if v[0x844E] == 0: x[0x6258] = 1
        if not (v[0x62A8] or v[0x62A9] or v[0x2170]): x[0x6252] = 1
        elif (x[0x6256] == 0 and v[0x6257] == 1) or x[0x6258] == 1: x[0x6252] = 0
        if x[0x6252] == 1 or (v[0x844E] == 1 and lo > p): x[0x6253] = 1
        elif v[0x844E] == 0 and not hi > p: x[0x6253] = 0
        x[0x6255] = int(x[0x6252] == 1 or (x[0x6253] == 1 and v[0x6259] == 1 and not f1 and not f2)); m = sat(n) if x[0x6255] else 0; x[0x6257], x[0x6259] = x[0x6256], x[0x6253]
        return K.get(e, 0x6250, 'h') == m and K.get(e, 0x6254, 'b') == int(m >= c(0xC3078) and not f1 and not f2) and all(K.get(e, a, 'b') == x[a] for a in range(0x6252, 0x625A) if a != 0x6254), (x[0x6255], x[0x6253], x[0x6256])
    trial('D5', 'throttle closed [6254]: [6256] plate 0.97 to 1.09 over the idle plate, [6257] = its last value; [6253] = plate back at the idle plate, [6259] = its last value; [6255] = closed wanted, [6250] = passes of it', 3000, closed)
    def offset():
        e = K.machine({0x1DC4A: 0}); a, b, x, y = u(20, 24), u(20, 24), u(20, 24), u(20, 24)
        R(e, (0x2150, 'f', a), (0x2158, 'f', b), (0x2160, 'f', x), (0x2168, 'f', y), (0x211C, 'f', 10.), (0x2124, 'f', 10.), (0xA36E, 'b', 1), (0x212C, 'b', 1), (0x2130, 'b', 1), (0x366E, 'b', 1), (0x62A8, 'b', 1), (0x2174, 'b', 1), (0x2176, 'b', 1)); e.call(0x1DC9E); k = F(0xC3390); w = lambda p, q: min(max(f32(f32(p) - f32(q)) * k, F(0xC3388)), F(0xC338C))
        return near(K.get(e, 0x625C, 'f'), w(a, b), 1e-4) and near(K.get(e, 0x6260, 'f'), w(x, y), 1e-4) and near(K.get(e, 0x20F4, 'f'), min(max(10 + w(a, b), F(0xC3394)), F(0xC3398)), 1e-3), (abs(a - b) > .5)
    trial('D6', '[625C], [6260] = move of the plate rest position between key-off and key-on, sensor 1 and 2, limit 0.5: added to the learned closed stop', 200, offset)
    def trim():
        e = K.machine({0x1DEC0: 0}); hi, lo, perm = ch(B), ch(B), ch([1, 1, 1, 0]); a, b, t = ch([0, 5, 373, 374]), ch([0, 5, 373, 374]), ch([373, 374, 375, 376, 500])
        R(e, (0x89EC, 'b', hi), (0x89EB, 'b', lo), (0x8A21, 'b', perm), (0x8D4C, 'f', 20.), (0x8CA9, 'b', 1), (0x6268, 'h', a), (0x626A, 'h', b), (0x626C, 'h', t)); e.call(0x1DF06); on = perm == 1 and t >= c(0xC309E)
        return K.get(e, 0x6268, 'h') == (sat(a) if on and hi else 0) and K.get(e, 0x626A, 'h') == (sat(b) if on and lo else 0), (on, hi, lo)
    trial('D7', 'passes the idle feedback air sits at a limit: [6268] upper, [626A] lower; 375 move the kept throttle zero', 600, trim)
    K.fuzz('D8', 0x1E0FA, {0x2132: ('h', [9]), 0x2134: ('h', [9])}, lambda x: dict.fromkeys(x, P(0)), 2, text='[2132], [2134] := 0 with the throttle learning defaults')
    def steady():
        e = K.machine(); R(e, (0x8CAE, 'b', now := ch(B)), (0x6282, 'b', was := ch(B)), (0x6278, 'h', n := ch([0, 4, 65535]))); e.write(0xFFFF9000, 4, 0xFFFF9010); e.call(0x1E236, regs={4: 0xFFFF9000}); return K.get(e, 0x6282, 'b') == now and K.get(e, 0x6278, 'h') == (65535 if not now else sat(n) if was else 0), (now, was)
    trial('D9', '[6282] = last value of plate on its stop [8CAE]', 60, steady)
    K.fuzz('DA', 0x1E738, {a: ('f', (0., 100.)) for a in (0x6300, 0x6304, 0x628C, 0x6290)}, lambda x: {0x628C: ('f', x[0x6300]), 0x6290: ('f', x[0x6304])}, 20, text='[628C], [6290] = last readings of throttle sensor 1 and 2')
    def full():
        e = K.machine({0x29AB0: 0, 0x29AC0: 0}); d, mv, ok, far = ch([90., 96., 99.]), ch([0., .1, .3]), ch([1, 1, 1, 0]), ch([1, 1, 0]); n = ch([0, 7, 65535]); want_pos = 50. + u(0, 5)
        R(e, (0x8D4C, 'f', d), (0x6300, 'f', 50.), (0x628C, 'f', 50. + mv), (0x6304, 'f', 50.), (0x6290, 'f', 50. + mv), (0x8CA9, 'b', ok), (0x842C, 'f', 90. if far else 1.), (0x44B4, 'f', 200.), (0x8CE0, 'f', 90. if far else 1.), (0x628A, 'h', n)); e.call(0x1E816)
        return True if False else K.get(e, 0x628A, 'h') == (sat(n) if d >= F(0xC3340) and mv < F(0xC3344) and ok and far else 0), (d >= 95, mv < .18, far)
    trial('DB', '[628A] = passes the motor pushes open at 95 % or more and the plate does not move', 400, full)
    K.fuzz('DC', 0x1EECC, {0x62AA: ('b', B), 0x62CC: ('h', [0, 4, 5, 6, 65535])}, lambda x: {0x62CC: sat(x[0x62CC]) if x[0x62AA] == 1 else 0, 0x62AB: int(x[0x62AA] == 1 and x[0x62CC] <= c(0xC3094))}, 60, text='[62CC] = passes of the key-on measurement')
    K.fuzz('DD', 0x1F08A, {0x62AF: ('b', B), 0x62D0: ('b', B), 0x6228: ('f', [22.]), 0x622C: ('f', [22.])}, lambda x: {0x62D0: x[0x62AF]}, 20, text='[62D0] = last value of the key-off measurement flag [62AF]')
    # --- E: plate, coolant, fuel level, tumble valves
    def over():
        e = K.machine(); idle = u(.5, 6); p = idle + ch([0., .2, .3, 5.]) + u(-.1, .1); a, b, old, held = ch([0, 1, 2]), ch([0, 1, 2, 3]), ch(B), ch(B); R(e, (0x62DC, 'f', p), (0x8798, 'f', idle), (0x844E, 'b', a), (0x5E96, 'b', b), (0x634C, 'b', old), (0x6311, 'b', held)); e.call(0x1F4E0)
        t = f32(f32(idle) + F(0xC32DC)); n = 1 if t > f32(p) else 0 if not f32(t + F(0xC32E0)) > f32(p) else old; h = 0 if a == 0 or b >= 2 else 1 if n else held
        return (K.get(e, 0x634C, 'b'), K.get(e, 0x6311, 'b')) == (n, h) and near(K.get(e, 0x62F8, 'f'), 0. if h else max(f32(p) - f32(idle), 0), 1e-4), (n, h)
    trial('E1', '[634C] = plate within 0.24 of the idle plate (0 again from 0.37 over it); [6311] = the same held with the pedal released: then plate over idle [62F8] is 0', 800, over)
    def change():
        e = K.machine(); old = [u(0, 80) for _ in range(9)]; p = u(0, 80); [K.put(e, 0x6314 + 4 * i, 'f', x) for i, x in enumerate(old)]; K.put(e, 0x62DC, 'f', p); e.call(0x1F588); return all(near(K.get(e, a, 'f'), p - old[i], 1e-3) for a, i in ((0x62E4, 1), (0x62E8, 3), (0x62EC, 7))), ri(0, 1)
    trial('E2', 'plate change: [62E4] over 2 passes, [62E8] over 4, [62EC] over 8', 60, change)
    K.fuzz('E3', 0x1F6E0, {0x65F6: ('b', B), 0x4144: ('f', [60., 69., 70., 71.]), 0x6361: ('b', B)}, lambda x: {0x6361: 0 if x[0x65F6] else x[0x6361] if 70. > x[0x4144] else 1}, 100, stubs={0x297B0: 0}, text='[6361] = coolant was at 70 C or more with the engine running')
    def fuel():
        e = K.machine(); R(e, (0x6374, 'f', v := u(5, 60)), (0x65BD, 'b', on := ch([1, 1, 1, 0])), (0x6398, 'b', was := ch([1, 1, 1, 0])), (0x67EC, 'h', r := ch([0, 624, 625, 9999])), (0x6394, 'h', n := ch([0, 10, 11])), (0x6396, 'h', k := ch([0, 30, 62, 63])), (0x6384, 'f', s := 20. * k)); e.call(0x1FAFC)
        g3 = (K.get(e, 0x6394, 'h'), K.get(e, 0x6396, 'h')); sm = K.get(e, 0x6384, 'f')
        if r < c(0xC304C) or (on and not was): return g3 == (0, 0) and sm == 0, 'start'
        if n + 1 < c(0xC304E): return g3 == (n + 1, k) and near(sm, s), 'wait'
        return (g3 == (0, 0) and sm == 0, 'full') if k + 1 >= c(0xC3050) else (g3 == (0, k + 1) and near(sm, s + f32(v), 1e-2), 'sample')
    trial('E4', 'fuel level mean: [6394] = passes to the next sample (12), [6396] = samples taken (64), [6384] = their sum; all from 0 at a start', 600, fuel)
    def tumble():
        e = K.machine({0x2996C: 0, 0x2995C: 0, 0x298E8: 0}); cl = ch(B); op = 1 - cl; K.put(e, 0x90BC, 'b', cl); K.put(e, 0x90BB, 'b', op); rpm = u(500, 6000); big = lambda: ch([0, 9, 10, 11, 86, 87, 88, 170, 171, 172])
        v = {a: big() for a in (0x6470, 0x6476, 0x647A)}; old = {a: ch([0]) for a in (0x21CC, 0x21CE, 0x21D0)}; x, y = ch([5., 15., 19.9, 20.1, 50., 79.9, 80.1, 95.]), ch([5., 15., 19.9, 20.1, 50., 79.9, 80.1, 95.]); volt = ch([14., 14., 14., 5.])
        for rec, val in ((0x21AC, 25.), (0x21B4, 25.), (0x21BC, 95.), (0x21C4, 95.)): e.call(0xBDBCC, regs={4: 0xFFFF0000 | rec}, fregs={4: val}); e.steps = 0
        [K.put(e, a, 'h', n) for a, n in v.items()]; [K.put(e, a, 'h', P(0)) for a in old]; R(e, (0x6624, 'f', rpm), (0x44A8, 'f', x), (0x44AC, 'f', y), (0x4130, 'f', volt)); e.call(0x209DC); return e, cl, op, rpm, v, volt
    def t1():
        e, cl, op, rpm, v, volt = tumble(); ok = volt >= F(0xC33CC); want = {0x6470: None, 0x6476: None}; got = {a: K.get(e, a, 'h') for a in v}; k = {a: K.get(e, a, 'h') for a in (0x21CC, 0x21CE, 0x21D0)}
        shut = ok and not op; wide = ok and op; n, m = got[0x6470], got[0x6476]
        if shut: r = n == sat(v[0x6470]) and m == v[0x6476] and k[0x21CC] == P(int(n >= c(0xC30A2))) and k[0x21CE] == P(int(n >= c(0xC30A4))) and near(K.get(e, 0x6484, 'f'), tab(0xAAFB8, rpm), 1e-4)
        elif wide: r = m == sat(v[0x6476]) and n == v[0x6470] and k[0x21D0] == P(int(m >= c(0xC30A8))) and near(K.get(e, 0x6488, 'f'), tab(0xAAFC4, rpm), 1e-4)
        else: r = n == v[0x6470] and m == v[0x6476]
        return r, (shut, wide)
    trial('E5', 'tumble valves held shut: [6470] = passes of this drive, 11 set kept [21CE], 172 set [21CC]; not held shut: [6476] = passes, 88 set [21D0]; [6484], [6488] = largest step of a learned end, by rpm', 500, t1)
    def flags80():
        e, cl, op, rpm, v, volt = tumble(); return K.get(e, 0x647F, 'b') == int(K.get(e, 0x6458, 'f') >= F(0xC3164)) and K.get(e, 0x6481, 'b') == int(K.get(e, 0x645C, 'f') >= F(0xC3164)), (K.get(e, 0x647F, 'b'), K.get(e, 0x6481, 'b'))
    trial('E6', '[647F], [6481] = tumble valve 1, 2 open 80 % or more', 300, flags80)
    K.fuzz('E7', 0x20E6A, {0x21CE: ('h', [P(0), P(1)]), 0x21D0: ('h', [P(0), P(1)]), 0x21AC: ('f', [20.]), 0x21B4: ('f', [21.]), 0x21BC: ('f', [95.]), 0x21C4: ('f', [96.])}, lambda x: {0x21CE: P(0), 0x21D0: P(0), 0x21AC: ('f', 20. + c(0xC33D8, 'f') * (x[0x21CE] == P(1))), 0x21BC: ('f', max(95. - c(0xC33E0, 'f'), c(0xC33DC, 'f')) if x[0x21D0] == P(1) else 95.)}, 20, text='key-on: [21CE] = 1 moves the learned closed ends up 1.7, [21D0] = 1 the open ends down 9.2; then both 0')
    # --- F: pedal
    K.fuzz('F1', 0x219C8, {0x64A0: ('f', (0.55, 0.58)), 0x64F7: ('b', B)}, lambda x: {0x64F7: (x[0x64F7] if F(0xC3458) <= x[0x64A0] else 1) if F(0xC345C) > x[0x64A0] else 0}, 200, text='[64F7] = pedal travel under 0.56 (0 again from 0.568): resting')
    K.fuzz('F2', 0x218C4, {a: ('f', (0., 100.)) for a in (0x64D8, 0x64EC, 0x652C)}, lambda x: {0x64E8: ('f', x[0x64EC]), 0x64EC: ('f', x[0x652C]), 0x652C: ('f', x[0x64D8]), 0x64E0: ('f', f32(x[0x64D8]) - f32(x[0x64EC])), 0x64E4: ('f', f32(x[0x64D8]) - f32(x[0x652C]))}, 60, text='pedal two passes back [64E8] and one pass back [64EC]; change over two [64E0] and over one [64E4]')
    K.fuzz('F3', 0x2198C, {0x64D8: ('f', [0., 64.9, 65.1, 74.9, 75.1, 100.]), 0x6538: ('b', B)}, lambda x: {0x6538: 1 if not F(0xC025C) > x[0x64D8] else 0 if F(0xC0258) > x[0x64D8] else x[0x6538]}, 80, text='[6538] = pedal at or over 75 % (0 again under 65 %)')
    K.fuzz('F4', 0x2121C, {**{a: ('f', [9.]) for a in (0x64CC, 0x64D0)}, 0x6539: ('b', [0]), 0x653A: ('b', [0]), 0x64F7: ('b', [0])}, lambda x: {0x64CC: ('f', F(0xC3440)), 0x64D0: ('f', F(0xC3440)), 0x6539: 1, 0x653A: 1, 0x64F7: 1}, 3, text='start-up: dead travel [64CC], [64D0] = 0.84; [6539], [653A], [64F7] = 1')
    def smooth(x):
        r1 = lag(x[0x4118], x[0x6490], F(0xC33E4), lng(0x21558)); r2 = lag(x[0x411C], x[0x6494], F(0xC33E8), lng(0x21558)); d = f32(r1 - f32(x[0x4118])); n = min(x[0x64F2] + 1, 255) if F(0xC33F4) > d else 0
        return {0x649C: ('f', r2 - f32(x[0x411C])), 0x64F2: n, 0x6537: 1 if not F(0xC33F8) > d else 0 if n >= c(0xC303D, 'b') else x[0x6537]}
    K.fuzz('F5', 0x21338, {0x4118: ('f', (5., 9.)), 0x6490: ('f', (5., 9.)), 0x411C: ('f', (5., 9.)), 0x6494: ('f', (5., 9.)), 0x64F2: ('b', [0, 2, 3, 4, 255]), 0x6537: ('b', B)}, smooth, 400, text='[649C] = smoothed pedal sensor 2 less the reading; [6537] = pedal fell fast: no zero learning until it was pressed for 4 passes')
    def learn():
        e = K.machine({0x29AE0: 0, 0x29AF0: 0, 0x297A0: 0}); fl = ch([0, 0, 0, 1]); e.stub(0x29AE0, r0=2 * fl); v, x, n, y, same = ch([0., 27., 29., 31.]), ch(B), ch([0, 11, 12, 13, 65535]), ch(B), ch([1, 1, 0]); ok = ch([1, 1, 1, 0]); rel = u(5.0, 5.7)
        for rec, val in ((0x21D4, 5.795), (0x21DC, 6.535), (0x21E4, 6.), (0x21EC, 6.5), (0x21F4, 0.)): e.call(0xBDBCC, regs={4: 0xFFFF0000 | rec}, fregs={4: val}); e.steps = 0
        R(e, (0x65FC, 'f', v), (0x67EC, 'h', ch([0, 124])), (0x4130, 'f', 14.), (0x64C0, 'f', rel), (0x6530, 'f', rel + (0. if same else .1)), (0x653A, 'b', x), (0x6534, 'h', n), (0x6539, 'b', y), (0x6536, 'b', ok), (0x6537, 'b', 0), (0x64F4, 'b', 1), (0x6490, 'f', rel), (0x6494, 'f', rel)); K.put(e, 0x21FC, 'h', P(3)); K.put(e, 0x21FE, 'h', P(k := ch(B))); e.call(0x21416)
        sta = 1 if v < F(0xC3400) else 0 if not F(0xC3404) > v else x; m = sat(n) if same else 0; go = m >= c(0xC30AE) and ok and sta and K.get(e, 0x21FE, 'h') == P(1)
        return K.get(e, 0x653A, 'b') == sta and K.get(e, 0x6534, 'h') == m and K.get(e, 0x6539, 'b') == (1 if fl else 0 if go else y), (sta, bool(go), fl)
    trial('F6', '[653A] = under 28 km/h (0 again from 30); [6534] = passes the pedal reading is steady, 13 wanted; [6539] = 1 until the pedal rest position is learned, 1 again with a pedal sensor fault', 900, learn)
    def raised():
        e = K.machine({0x29AE0: 0, 0x29AF0: 0, 0x297A0: 0}); 
        for rec, val in ((0x21D4, 5.), (0x21DC, 5.), (0x21E4, 6.), (0x21EC, 6.), (0x21F4, 0.)): e.call(0xBDBCC, regs={4: 0xFFFF0000 | rec}, fregs={4: val}); e.steps = 0
        R(e, (0x65FC, 'f', 50.), (0x67EC, 'h', r := ch([0, 124, 125, 900])), (0x4130, 'f', 14.), (0x64C0, 'f', 9.), (0x6490, 'f', 9.), (0x6539, 'b', y := ch(B))); K.put(e, 0x21FC, 'h', P(0)); K.put(e, 0x21FE, 'h', P(k := ch(B))); e.call(0x21416); go = r >= 125 and not y and k
        return K.get(e, 0x6539, 'b') == int(y or go) and near(K.get(e, 0x21D4, 'f'), 5. + F(0xC3418) * bool(go)), bool(go)
    trial('F7', 'over 28 km/h a learned rest position goes up 0.03 once, and [6539] is 1 again: one learning step per stop', 100, raised)
    # --- G: front lambda, air pump pressure
    K.fuzz('G1', 0x21A3C, {0x6555: ('b', B), 0x8DE4: ('f', [1.]), 0x6898: ('f', [760.]), 0x5C44: ('b', [1])}, lambda x: {0x6555: 1}, 6, stubs={0x2F8EA: 1}, text='[6555] = cranking on the last pass (1)')
    K.fuzz('G2', 0x21A3C, {0x6555: ('b', B), 0x8DE4: ('f', [1.]), 0x6898: ('f', [760.]), 0x5C44: ('b', [1])}, lambda x: {0x6555: 0}, 6, stubs={0x2F8EA: 0}, text='[6555] = cranking on the last pass (0)')
    K.fuzz('G3', 0x21C68, {0x6540: ('f', (1.05, 1.22)), 0x6559: ('b', B), 0x6552: ('b', [0])}, lambda x: {0x6559: 1 if not F(0xC31B4) > f32(x[0x6540]) else 0 if F(0xC31B0) > f32(x[0x6540]) else x[0x6559]}, 200, text='[6559] = smoothed front lambda at or over 1.18 (0 again under 1.10)')
    K.fuzz('G4', 0x21E22, {0x221C: ('h', [9]), 0x4108: ('f', (500., 800.)), 0x6580: ('f', [9.]), 0x8E30: ('b', [0])}, lambda x: {0x221C: P(0), 0x6580: ('f', 300 + int((f32(x[0x4108]) - 300) / lng(0x22090) + .5) * lng(0x22090))}, 20, text='memory loss: [221C] := 0, [6580] = the pressure sensor in whole steps')
    def good():
        e = K.machine(); K.put(e, 0x221C, 'h', P(k := ch(B))); e.call(0x2259C); a = K.get(e, 0x221C, 'h') == P(1); e.steps = 0; K.put(e, 0x221C, 'h', P(k)); K.put(e, 0x6586, 'b', 9); e.call(0x21F70); return a and K.get(e, 0x6586, 'b') == k and K.get(e, 0x221C, 'h') == P(0), k
    trial('G5', 'kept [221C]: 1 = the last key-off left a good pressure reading; read once into [6586] and cleared', 12, good)
    K.fuzz('G6', 0x21E96, {0x4108: ('f', (500., 800.)), 0x42FC: ('f', [700.]), 0x6580: ('f', [9.]), 0x2218: ('w', [pair(n) for n in (0, 20000, 36000)])}, lambda x: {0x6580: ('f', 300 + (x[0x2218] >> 16) * lng(0x22090))}, 20, text='start-up: [6580] = kept pump pressure of the last key-off, mmHg')
    def rise():
        e = K.machine({0x2F8EA: 0}); fl = ch([0, 0, 1]); e.stub(0x299F0, r0=fl); p, q, rest, rpm, old = u(600, 900), u(600, 900), u(700, 780), ch([800., 9999., 10001.]), ch(B)
        for rec, val in ((0x2200, rest), (0x2208, rest)): e.call(0xBDBCC, regs={4: 0xFFFF0000 | rec}, fregs={4: val}); e.steps = 0
        R(e, (0x4108, 'f', p), (0x6590, 'f', q), (0x658C, 'f', q), (0x655C, 'f', p), (0x6568, 'f', p), (0x6624, 'f', rpm), (0x8E46, 'b', 1), (0x6594, 'b', old)); e.call(0x21FE0); k = K.get(e, 0x6568, 'f')
        return K.get(e, 0x6594, 'b') == (1 if not rpm > F(0xC31BC) else 0) and near(K.get(e, 0x656C, 'f'), k - f32(p), 1e-2), (rpm > 1e4, fl)
    trial('G7', '[656C] = change of the averaged pump pressure since the last pass; [6594] = up to 10000 rpm: which change limit is used', 80, rise)
    def raw():
        e = K.machine({0x2F8EA: 0, 0x29A00: 0}); x, off = ri(0, 65535), ch([0, 312, 313, 900]); v, on = ch([14., 14., 6.]), ch([0, 0, 1]); R(e, (0x402E, 'h', x), (0x6584, 'h', 9), (0x6588, 'b', 0), (0x2F80, 'h', off), (0x8E46, 'b', on), (0x4130, 'f', v), (0x4108, 'f', 750.), (0x6580, 'f', 750.)); K.put(e, 0x2218, 'w', pair(36000)); e.call(0x22292)
        go = off >= 313 and not on and v > 7; return K.get(e, 0x6584, 'h') == (x if go else 9), go
    trial('G8', '[6584] = raw air pump pressure reading taken into the kept value: pump off for 313 passes, over 7 V', 80, raw)
    # --- H: switches
    def pin():
        e = K.machine(); lv, n1, n0, old = ch(B), ch([0, 1, 255]), ch([0, 1, 255]), ch(B); e.mmio(0xFFFFF754, lv | ri(0, 127) << 1); R(e, (0x65A3, 'b', n1), (0x65A4, 'b', n0), (0x65A2, 'b', old)); e.call(0x226B6)
        a, b = (min(n1 + 1, 255), 0) if lv else (0, min(n0 + 1, 255)); return (K.get(e, 0x65A3, 'b'), K.get(e, 0x65A4, 'b'), K.get(e, 0x65A2, 'b')) == (a, b, 1 if a >= 2 else 0 if b >= 2 else old), lv
    trial('H1', 'passes pin 0xFFFFF754 bit 0 is 1 [65A3] or 0 [65A4]: two set [65A2]', 60, pin)
    K.fuzz('H2', 0x22C84, {0x65C9: ('b', B), 0x65DE: ('h', [0, 1, 5, 2500])}, lambda x: {0x65D7: 1, 0x65DE: c(0xC30B8)} if x[0x65C9] == 1 else {0x65D7: int(x[0x65DE] > 0), **({0x65DE: x[0x65DE] - 1} if x[0x65DE] else {})}, 60, text='[65D7] = wiper on, held for 2500 more passes')
    PINS = (0x65AF, 0x65B0, 0x65B2, 0x65B8, 0x65B9, 0x65BB, 0x65CB, 0x65CC, 0x65CD, 0x65D3, 0x65D5, 0x65E4)
    def raws():
        e = K.machine(); w = {a: ri(0, 65535) for a in (0x447C, 0x447E, 0x4480)}; b4 = ri(0, 255); st = ch(B); old = ch(B); [K.put(e, a, 'h', x) for a, x in w.items()]; [K.put(e, a, 'b', 7) for a in PINS]; R(e, (0x4482, 'b', b4), (0x69A9, 'b', st), (0x65AF, 'b', old)); e.call(0x22760)
        ac = int(not b4 >> 3 & 1); want = {0x65AF: ac, 0x65B0: b4 >> 4 & 1, 0x65B2: 0, 0x65B8: 0, 0x65BB: 0, 0x65D3: 0, 0x65CC: 1, 0x65CD: 1, 0x65B9: int(not w[0x447E] >> 8 & 1), 0x65CB: int(not w[0x447E] >> 9 & 1), 0x65D5: int(w[0x4480] >> 13 & 1 and st)}
        bad = [hex(a) for a, x in want.items() if K.get(e, a, 'b') != x]; return not bad and K.get(e, 0x65E4, 'b') in (ac, old), (ac, want[0x65D5], str(bad))
    trial('H3', 'pins before their delay: [65AF], [65B0] air conditioning pressure and switch, [65B9] fuel pump unit fault, [65CB], [65D5] crank request; [65B2] [65B8] [65BB] [65D3] always 0, [65CC] [65CD] always 1', 300, raws)
    def pressure():
        e = K.machine(); o = []
        for lv in (1, 1, 0, 0, 1): K.put(e, 0x4482, 'b', 0 if lv else 8); e.steps = 0; was = K.get(e, 0x65AF, 'b'); e.call(0x22760); o.append(K.get(e, 0x65E4, 'b') == K.get(e, 0x65AF, 'b') == lv)
        return all(o), ri(0, 1)
    trial('H4', '[65E4] = [65AF] at the end of the pass: its last value on the next one', 4, pressure)
    def side():
        e = K.machine(); n = ch([122, 123, 124, 128, 131, 132, 133, 134]); p1 = ch(B); K.put(e, 0x65D8, 'h', P(n)); R(e, (0x65B3, 'b', p1), (0x65CA, 'b', 7)); e.call(0x22BB0)
        m = (n if n >= 133 else max(n - 1, 123)) if not p1 else n if n <= 123 else min(n + 1, 133) if n < 133 else 133
        return K.get(e, 0x65D8, 'h') == P(m) and K.get(e, 0x65CA, 'b') == (1 if m >= 133 else 0 if m <= 123 else 7), (p1, n)
    trial('H5', '[65D8] = vote on pin [65B3]: 128 at the start, up to 133 sets [65CA] = 1, down to 123 sets 0; then it stays', 200, side)
    def begin():
        e = K.machine(); K.put(e, 0x65D8, 'h', 9); e.call(0x22B9E); return K.get(e, 0x65D8, 'h') == P(128), ri(0, 1)
    trial('H6', '[65D8] = 128 at start-up', 4, begin)
    # --- I: crank, rpm
    def step():
        e = K.machine(); n, t = ri(0, 23), ri(0, 1 << 24); K.put(e, 0x4154, 'w', t); e.call(0x22DB0, regs={4: n}); cyl = 2 if n < 6 else 1 if n < 12 else 0 if n < 18 else 3
        return K.get(e, 0x65F2, 'b') == cyl and K.get(e, 0x65F1, 'b') == n % 6 and near(K.get(e, 0x65EC, 'f'), t >> 2, 1), cyl
    trial('I1', '[65F2] = half turn of the crank as a cylinder index (2, 1, 0, 3); [65EC] = time of the last 30-degree step / 4', 100, step)
    K.fuzz('I2', 0x22E8A, {0x65E9: ('b', [0, 0, 1]), 0x6620: ('b', [0, 0, 1]), 0x2220: ('h', [0, 0, 1, 500])}, lambda x: {0x65F5: int(x[0x65E9] == 1 or x[0x6620] == 1 or x[0x2220] >= 1)}, 60, stubs={0x6FFC: 0}, text='[65F5] = start hold on: the engine-stopped flag is kept')
    K.fuzz('I3', 0x23016, {a: ('f', (0., 6000.)) for a in (0x6624, 0x6604, 0x6614, 0x6618)}, lambda x: {0x660C: ('f', x[0x6614]), 0x6610: ('f', x[0x6618]), 0x661C: ('f', x[0x6604]), 0x6618: ('f', x[0x6624]), 0x6614: ('f', x[0x6624])}, 30, text='older rpm values: [660C] := [6614], [6610] := [6618], [661C] := [6604]')
    def turn():
        e = K.machine(); t, p = (ri(100000, 20000000), u(30000, 5000000)) if ri(0, 1) else (ri(4000, 9000), u(500, 2000)); K.put(e, 0x4158, 'w', t); R(e, (0x67CC, 'f', p), (0x4150, 'f', 900.)); e.call(0x232A6); q = f32(t) * .25; s = q + f32(p)
        return near(K.get(e, 0x67CC, 'f'), q, 1) and near(K.get(e, 0x6648, 'f'), s, 1) and near(K.get(e, 0x6640, 'f'), min(6e7 / s, 12800), .1), 6e7 / s > 12800
    trial('I4', '[67CC] = time of the last half turn / 4, [6648] = last two half turns: one turn in microseconds, rpm [6640] = 60000000 / [6648]', 100, turn)
    TWO = {0x67E0: (0x6624, 0xC3200, 0xC31FC, 1), 0x67E1: (0x6624, 0xC3208, 0xC3204, 0), 0x67E2: (0x63E0, 0xC3210, 0xC320C, 1), 0x67E3: (0x63E0, 0xC3218, 0xC3214, 0), 0x67E4: (0x678C, 0xC3224, 0xC3220, 0)}
    K.fuzz('I5', 0x2362C, {0x6624: ('f', (1300., 4700.)), 0x63E0: ('f', [.5, .96, .99, 1.1, 2., 2.96, 2.99, 3.1]), 0x678C: ('f', (10., 40.)), **{a: ('b', B) for a in TWO}}, lambda x: {a: hi if not F(up_) > f32(x[s]) else 1 - hi if F(lo) > f32(x[s]) else x[a] for a, (s, up_, lo, hi) in TWO.items()}, 400, text='steady-driving conditions: [67E1] under 4400 rpm, [67E2] air per turn at or over 1.0, [67E3] under 2.95, [67E4] rpm change value [678C] under 17.8')
    def stumble():
        e = K.machine(); crank = ch([0, 0, 0, 1]); e.stub(0x2F8EA, r0=crank); rpm, t, rel, run_, good_, w = u(300, 1600), 1000., ch([1, 1, 0]), ch([62, 63, 64, 500, 1249, 1250, 1251]), ch(B), ch([-5., 20., 80.]); base = u(900, 1100); R(e, (0x895C, 'f', t), (0x85D7, 'b', rel), (0x6624, 'f', rpm), (0x67EC, 'h', run_), (0x6354, 'f', w), (0x6350, 'f', w), (0x6808, 'b', good_), (0x67F8, 'f', base), (0x65FC, 'f', 0.), (0x65C5, 'b', 1), (0x65C0, 'b', 1), (0x620C, 'f', 500.), (0x6800, 'f', -1.), (0x6804, 'h', 9), (0x6806, 'h', 9)); e.call(0x23BA4)
        g8 = 0 if crank else 1 if not t + F(0xC3234) > rpm else good_; b0 = t if rel and not crank else f32(base); hit = 63 <= run_ < 1250 and rel and not crank and g8 and not F(0xC3238) > w and f32(b0 - F(0xC3240)) > f32(rpm)
        return K.get(e, 0x6808, 'b') == g8 and K.get(e, 0x6804, 'h') == word(0xAAEA0, w) == 1000 and near(K.get(e, 0x6800, 'f'), t - rpm if hit else -1.) and (K.get(e, 0x6806, 'h') != 9 or not hit), (bool(hit), g8)
    trial('I6', 'stumble after a start: [6808] = rpm has reached the idle target + 100; [6800] = rpm short of the target, [6806] = what it adds, [6804] = sum wanted (1000)', 900, stumble)
    # --- J: stand-in values
    def warm():
        e = K.machine(); fl = ch([0, 0, 0, 2]); e.stub(0x297B0, r0=fl); t, neu, stop, w, d = ch([-10., 40., 69., 70., 71., 95.]), ch([0, 0, 1]), ch([0, 0, 0, 1]), ch(B), ch([0, 0, 0x80, 0x7F])
        R(e, (0x4144, 'f', t), (0x65C0, 'b', neu), (0x65F6, 'b', stop), (0x6361, 'b', w), (0x61F4, 'b', d), (0x6350, 'f', 1.)); e.call(0x1F6E0); w2 = 0 if stop else w if 70 > t else 1
        want = 70. if fl or (not neu and not stop and w2 and 70 > t and not d & 0x80) else t; return near(K.get(e, 0x6350, 'f'), want), (want != t, bool(fl))
    trial('J1', 'coolant in use [6350] = 70 C with a coolant sensor code, and also, with [6361] = 1, whenever the reading is under 70 C in gear with the engine running (not while bit 7 of [61F4] is 1); else the reading', 900, warm)
    def guess():
        e = K.machine({0x2F8EA: 0}); fl = ch([0, 2]); e.stub(0x297D0, r0=fl); ld = u(.2, 3.); R(e, (0x63F8, 'f', ld), (0x42FC, 'f', 500.), (0x6214, 'f', 500.), (0x6218, 'f', 500.), (0x6624, 'f', 2000.), (0x61FC, 'f', 500.)); e.call(0x1CF80); x = K.get(e, 0x61FC, 'f')
        return near(x, (f32(ld) + F(0xC30D0)) / F(0xC30D4) if fl else 500., .05), fl
    trial('J2', 'manifold pressure [61FC] with a pressure sensor code = (load + 0.13) / 0.0017, worked out from engine load', 80, guess)
    K.done()
