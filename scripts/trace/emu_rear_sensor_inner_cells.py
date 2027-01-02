#!/usr/bin/env python3
"""Item 826 (plan row 626): cells written by 0x080000..0x084FFF: rear exhaust sensor tests, exhaust temperature estimate, test counts, output chip and key-off spring test.
   python3 scripts/trace/emu_rear_sensor_inner_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(826); M.K = K; B = [0, 1]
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
    random.seed(826)
    lng = lambda a: T.b2f(int.from_bytes(K.rom[a:a + 4], 'big'))
    c = lambda a, k='h': K.cal(k, a)
    R = lambda e, *v: puts(e, *v)
    sat8 = lambda n: min(n + 1, 255)
    s8 = lambda v: v - 256 if v > 127 else v
    u8 = lambda x, step, off=0.: rom(0xBE5A8, None, x, step, off).R[0] & 255
    u16 = lambda x, step, off=0.: rom(0xBE5D8, None, x, step, off).R[0] & 65535
    N0 = {0x2F8EA: 0}
    OFF = {0x9ED90: 0, 0x9EDEC: 0, 0x582E0: 0, 0x58318: 0}
    KB = ('b', [0, 1, 1, 1])
    C = lambda a: F(a)
    n16 = lambda *a: ('h', sorted({0, 1, 65535} | {max(v + d, 0) for v in a for d in (-1, 0, 1)}))
    n8 = lambda *a: ('b', sorted({0, 1, 255} | {min(max(v + d, 0), 255) for v in a for d in (-1, 0, 1)}))
    around = lambda *a: ('f', sorted({v + d * max(abs(v) * .02, .01) for v in a for d in (-1, 0, 1)}))
    bit = lambda idx, t: (t + K.rom[0x9A834 + idx] * (2 if t in (0x3836, 0x3B06) else 1), K.rom[0x9A835 + idx])     # one code state bit: address, mask
    Pk = lambda v: ('h', P(v))
    kept = lambda *v: ('h', [P(i) for i in (v or B)])
    Z = lambda *a: {x_: 0 for x_ in a}
    LAM = ('f', [0.5, 0.7, 0.76, 0.8, 0.9, 0.97, 1.0, 1.1])
    OHM = ('f', (0., 400.))
    VOLT = ('f', [0., .1, .14, .15, .16, .19, .2, .21, .24, .25, .26, .29, .3, .31, .45, .5, .51, .54, .55, .56, .8])
    window = lambda x: int(x[0x76D4] > max(tab(0xAC4D4, x[0x40C8]), F(0xCBF28)) and x[0x7710] > x[0x76D4])
    stored = lambda idx, t: bit(idx, t)
    ms32 = lambda n: min(n * 32, 65535)
    def nocode(sec, entry, idx, dst, stubs, text, pre={}):
        def one():
            a, m = bit(idx, 0xADAC); v = ch([0, m, 255 ^ m, 255]); e = K.machine({**OFF, **stubs}); R(e, (a, 'b', v), (dst, 'b', 9)); puts(e, *[(p_, k_, q_) for p_, (k_, q_) in pre.items()]); e.call(entry)
            want = int(v & m != 0); return g(e, 'b', dst)[0] == want, want
        trial(sec, text, 40, one)
    # --- A: rear sensor low and high voltage tests
    for s in B:
        K.fuzz('A1', 0x8054A, {0x7449: KB, 0x7912: KB, 0x40C8: OHM, 0x76D4: LAM, 0x7710: LAM}, lambda x: {0xA3D0: x[0x7449], 0xA3D1: x[0x7912], 0xA3D3: window(x)}, 150, stubs={0x582D2: s, 0x584C8: 1, 0x582AC: 0}, text='inputs of the rear sensor low and high tests')
    for v in (0, 1, 2): K.fuzz('A2', 0x806AC, {}, lambda x, v=v: {0xA3D4: v}, 3, stubs={0xC612: v}, text=f'rear sensor voltage class {v}')
    K.fuzz('A3', 0x807F0, {0xA3B4: n16(203, 300), 0xA3B6: ('b', B), 0xA3B7: ('b', B)}, lambda x: {0xA3B4: 0 if x[0xA3B6] == 1 and x[0xA3B7] == 0 else sat(x[0xA3B4]), 0xA3B7: x[0xA3B6]}, 150, text='passes since a fuel cut began')
    for cut in B:
        K.fuzz('A4', 0x8070E, {0x782B: KB, 0xA48E: ('h', (0, 65535))}, lambda x: {0xA3D2: x[0x782B], 0xA3C2: ('h', x[0xA48E])}, 40, stubs={**OFF, 0x3AB20: cut}, text='copies taken by the low test')
    K.fuzz('A5', 0x808C2, {0xA3AC: ('h', (0, 65535)), 0xA3AE: ('b', [0, 128, 192, 224]), 0xA3D4: ('b', [0, 1, 2]), 0x63C4: ('f', (0., 40.))}, lambda x: {0xA3A8: ('f', x[0xA3AC] * 64.), 0xA3B0: ('h', word(0xAB5BC, x[0xA3AC] * 64.)), 0xA3B2: ('h', word(0xAB5C8, x[0xA3AC] * 64.))}, 80, stubs=OFF, regs={4: 0x97F10, 5: 0x97F2C, 6: A(0xA3AE), 7: 41}, text='time outside fuel cuts in ms and the two limits it picks')
    # --- B: rear sensor activity test
    K.fuzz('B1', 0x80ACC, {0xA3E8: ('f', (0., 1.))}, lambda x: {0xA3E8: 5.0}, 5, stubs={0x582AC: 1}, text='lowest voltage starts at 5')
    K.fuzz('B2', 0x80AEC, {0xA3EC: ('h', [5]), 0xA3EE: ('h', [6]), 0xA3F2: ('b', [7]), 0xA3F3: ('b', [8])}, lambda x: Z(0xA3EC, 0xA3EE, 0xA3F2, 0xA3F3), 3, text='counts wiped')
    for s, stop, ok in ((1, 0, 1), (1, 1, 1), (0, 0, 1), (1, 0, 0)):
        WIN = {0x7449: KB, 0x7912: KB, 0x78B8: ('f', [.5, .59, .61, .7, .7]), 0x40C8: OHM, 0x76D4: LAM, 0x7710: ('f', [0.8, 1.2, 1.2]), 0x63C4: ('f', [5., 9.9, 10.1, 30.]), 0x6350: ('f', [60., 71., 90.]), 0x9FA8: ('h', [0, 400, 400, 65535]), 0x72A2: ('b', [0, 2, 3, 4])}
        def cnt(x, s=s, ok=ok, stop=stop, wd=None):
            t = window(x) if wd is None else wd
            if stop == 1 and x[0x72A2] < 3: return 1, False
            good = x[0x7449] == 1 and x[0x7912] == 1 and not f32(F(0xC52B0) + F(0xC52B4)) > x[0x78B8] and x[0x63C4] >= F(0xC52B8) and x[0x6350] >= F(0xC52BC) and x[0x9FA8] < 65535 and t and s == 1 and ok == 1
            return None, bool(good)
        K.fuzz('B3', 0x80E92, {**WIN, 0xA3EC: n16(3125)}, lambda x, cnt=cnt: {0xA415: x[0x7449], 0xA416: x[0x7912], 0xA410: ('f', x[0x78B8]), 0xA417: window(x), 0xA3EC: ('h', 0 if cnt(x)[0] else sat(x[0xA3EC]) if cnt(x)[1] else x[0xA3EC])}, 400, stubs={0x582D2: s, 0x22F92: stop, 0x584BE: ok}, text='passes with good conditions for the high half')
        B4 = {0xA415: KB, 0xA416: KB, 0xA410: ('f', [.5, .59, .61, .7, .7]), 0xA417: KB, 0x63C4: ('f', [5., 9.9, 10.1, 30.]), 0x6350: ('f', [60., 71., 90.]), 0x9FA8: ('h', [0, 400, 65535]), 0x72A2: ('b', [0, 2, 3, 4]), 0xA3EE: n16(3125)}
        def low_(x, cnt=cnt): z_, on = cnt({**x, 0x7449: x[0xA415], 0x7912: x[0xA416], 0x78B8: x[0xA410]}, wd=x[0xA417]); return {0xA3EE: 0 if z_ else sat(x[0xA3EE]) if on else x[0xA3EE]}
        K.fuzz('B4', 0x81240, B4, low_, 300, stubs={0x582D2: s, 0x22F92: stop, 0x584BE: ok}, text='the same for the low half')
    for s, st, ok, stop in ((1, 2, 1, 0), (1, 2, 1, 1), (0, 2, 1, 0), (1, 1, 1, 0), (1, 2, 0, 0)):
        for ent, n_, fl in ((0x81038, 0xA3F2, 0xA3FE), (0x8138A, 0xA3F3, 0xA3FF)):
            def arm(x, s=s, st=st, ok=ok, stop=stop, n_=n_, fl=fl):
                o = {0xA418: st} if n_ == 0xA3F2 else {}
                if (stop == 1 and x[0x72A2] < 3) or ok != 1 or s != 1 or st != 2: return {**o, n_: 0, fl: 0}
                if x[fl] == 1: return {**o, n_: x[n_], fl: int(x[0x7C9D] != 0 and x[0x6554] != 0)}
                if x[0xA3E0] >= c(0xC4946) and x[0xA3D8] > F(0xC52C0): return {**o, n_: sat8(x[n_]), fl: 1}
                return {**o, n_: x[n_], fl: x[fl]}
            K.fuzz('B5', ent, {0x72A2: ('b', [0, 2, 3, 4]), 0x7C9D: KB, 0x6554: KB, n_: n8(1), fl: ('b', B), 0xA3E0: n16(78), 0xA3D8: ('f', [1000., 1599., 1601., 3000.]), 0xA418: ('b', [st])}, arm, 200, stubs={0x582D2: s, 0x22F92: stop, 0x584BE: ok, 0x1FD7C: st}, text=f'lean cuts counted in [{n_:04X}]')
    K.fuzz('B6', 0x81120, {0xA404: ('h', [0])}, lambda x: {0xA404: round(F(0xC52B0) * 1000)}, 3, stubs=OFF, text='wanted highest voltage, mV')
    nocode('B6', 0x81120, 0x8EA, 0xA414, {}, 'bit of the code in [ADAC..]')
    K.fuzz('B7', 0x81468, {0xA406: ('h', [0])}, lambda x: {0xA406: round(F(0xC52C4) * 1000)}, 3, stubs=OFF, text='wanted lowest voltage, mV')
    K.fuzz('B8', 0x81608, {0xA3E4: VOLT, 0xA3E8: VOLT, 0xA408: ('h', [0]), 0xA40A: ('h', [0]), 0xA40C: ('h', [0])}, lambda x: {0xA408: round(F(0xC52CC) * 1000), 0xA40A: round(F(0xC52D0) * 1000), 0xA40C: round(F(0xC52C8) * 1000)}, 20, stubs={**OFF, 0x9EE48: 0, 0x58504: 1, 0x584BE: 1}, text='service mode limits, mV')
    def cutlean(x):
        on = x[0x7C9D] == 1 and x[0x6554] == 1; new = on and not (x[0xA40E] and x[0xA40F])
        return {0xA40E: x[0x7C9D], 0xA40F: x[0x6554], 0xA3D8: ('f', x[0x6624] if new else x[0xA3D8]), 0xA3DC: ('f', x[0xA484] if new else x[0xA3DC])}
    K.fuzz('B9', 0x8179A, {0x6624: ('f', (600., 6000.)), 0x7C9D: ('b', B), 0x6554: ('b', B), 0xA40E: ('b', B), 0xA40F: ('b', B), 0xA3D8: ('f', (600., 6000.)), 0xA484: ('f', (100., 900.)), 0xA3DC: ('f', (100., 900.))}, cutlean, 200, stubs={0x317C: 0, 0x3190: 0}, text='start of a lean fuel cut')
    # --- C: kept counts of the response tests
    def counts():
        s = ch([1, 1, 1, 0]); v = [ch([0, 1, 7, 65534, 65535]) for _ in range(4)]; fl = [ch([0, 0, 1]) for _ in range(4)]; d_, bl = ch([0, 1, 1]), ch([0, 0, 1]); p1, p2, q1, q2 = (ch(B) for _ in range(4)); e = K.machine({0x582D2: s})
        for i in range(4): K.put(e, 0x2E74 + 4 * i, 'w', pair(v[i])); K.put(e, 0xA41C + i, 'b', fl[i])
        R(e, (0xA59D, 'b', d_), (0xA5A3, 'b', bl), (0xA49A, 'b', p1), (0xA49B, 'b', p2), (0xA50F, 'b', q1), (0xA510, 'b', q2)); e.call(0x81C84)
        if s == 1:
            for i, on in ((0, (p1 or p2) and not bl), (1, d_), (2, (q1 or q2) and not bl), (3, d_)):
                if on and not fl[i]: v[i] = sat(v[i]); fl[i] = 1
        got = [K.get(e, 0x2E74 + 4 * i, 'w') for i in range(4)] + g(e, 'b', *range(0xA41C, 0xA420)); return got == [pair(i) for i in v] + fl, (s, d_, bl)
    trial('C1', '[2E74] [2E78] fall and rise test done / possible, [2E7C] [2E80] cut tests, each once per drive', 400, counts)
    def pick():
        n1, d1, n2, d2 = (ch([0, 1, 5, 9]) for _ in range(4)); r1, r2 = ch([0, 4096, 8192, 65535]), ch([0, 4096, 8192, 65535]); e = K.machine()
        for i, v in enumerate((n1, d1, n2, d2)): K.put(e, 0x2E74 + 4 * i, 'w', pair(v))
        R(e, (0xA422, 'h', r1), (0xA420, 'h', r2)); e.call(0x81EB2); first = r1 < r2 or (r1 == r2 and d1 >= d2); w = (n1, d1, r1) if first else (n2, d2, r2)
        return [K.get(e, 0x2E84, 'w'), K.get(e, 0x2E88, 'w'), *g(e, 'h', 0xA424)] == [pair(w[0]), pair(w[1]), w[2]], first
    trial('C2', 'the pair with the lower share is reported', 200, pick)
    def save():
        v, m, back = ri(0, 65535), ri(0, 1), ch(B); e = K.machine(); s_, d_ = (0x2E90, 0x2E8C) if back else (0x2E8C, 0x2E90); s2, d2 = (0x2E96, 0x2E94) if back else (0x2E94, 0x2E96)
        K.put(e, s_, 'w', pair(v)); K.put(e, d_, 'w', 1); R(e, (s2, 'h', P(m)), (d2, 'h', 1)); e.call(0x81FD8 if back else 0x81FF8); return [K.get(e, d_, 'w'), *g(e, 'h', d2)] == [pair(v), P(m)], (back, m)
    trial('C3', 'P0141 result and its copy', 60, save)
    # --- D: heater, output chips, spring test
    for s in B:
        K.fuzz('D1', 0x822DE, {0x67EC: n16(125), 0x6624: ('f', [0., 7999., 8001.])}, lambda x, s=s: {0xA438: s, 0xA430: int(s == 1 and x[0x67EC] >= 125 and x[0x6624] <= 8000)}, 60, stubs={0x584C8: 1, 0x582D2: s}, text='rear heater tests allowed')
    K.fuzz('D2', 0x8232E, {0x8D7C: ('f', (0., 100.)), 0x444C: ('b', [0, 2])}, lambda x: {0xA434: ('f', x[0x8D7C])}, 20, stubs={0xCA72: 1}, text='rear heater duty copy')
    def chip_(serv):
        def one():
            ok, sil, ans = ch([1, 1, 1, 0]), ch(B), ch(B); a_, b_ = (ch([0, 3, 19, 20, 65535]) for _ in range(2)); k2, k4 = ch([1, 1, 1, 0]), ch([0, 0, 1]); e = K.machine({**OFF, 0x584C8: ok, 0x584FA: ok, 0xCAC4: ans})
            R(e, (0x97F0, 'b', sil), (0x8E98, 'b', 1), (0xA43E, 'h', a_), (0xA440, 'h', b_), (0x2EB2, 'h', P(0)), (0x2EB4, 'h', P(0))); e.call(0x82702 if serv else 0x825E8)
            bad = ok == 1 and ((sil == 1 and a_ >= 20) or (ans == 1 and b_ >= 20))
            w = [sat(a_) if ok == 1 and sil == 1 else 0, sat(b_) if ok == 1 and ans == 1 else 0]
            got = g(e, 'h', 0xA43E, 0xA440); good = got == w
            if serv: good &= g(e, 'h', 0x2EB4)[0] == P(int(ok == 1 and not bad and not sil and not ans)) and g(e, 'h', 0x2EB2)[0] == P(int(bad))
            return good, (ok, sil, ans, bad)
        return one
    trial('D3', 'output chip silent [A43E] / bad answer [A440], normal', 200, chip_(0)); trial('D3', 'the same in service mode, good result in [2EB4]', 200, chip_(1))
    def spring(x):
        if x[0xA44A] != 1: return {0xA448: 0, 0xA44C: x[0xA44C]}
        n = x[0xA448] if 0. > f32(x[0x6228] - x[0xA444]) else sat(x[0xA448])
        return {0xA448: n, 0xA44C: 0 if x[0x8C9C] == 49 else x[0xA44C]}
    K.fuzz('D4', 0x82974, {0xA44A: KB, 0xA448: n16(5), 0xA444: ('f', (0., 30.)), 0x6228: ('f', (0., 30.)), 0x8C9C: ('h', [40, 48, 49, 50]), 0xA44C: ('b', B)}, spring, 200, text='key-off spring test')
    # --- E: rear voltage fall test P013A
    K.fuzz('E1', 0x82AA4, {**{a_: ('b', [7]) for a_ in (0xA494, 0xA4B8, 0xA4B9, 0xA4BA, 0xA4BB, 0xA4BC, 0xA4BD)}, 0xA4B4: ('h', [9])}, lambda x: Z(0xA494, 0xA4B4, 0xA4B8, 0xA4B9, 0xA4BA, 0xA4BB, 0xA4BC, 0xA4BD), 3, stubs={0x8396E: 0}, text='wiped after clear codes')
    def fallzone(x):
        v = x[0x43FC]
        if v >= F(0xC5350): a_, b_ = 192, 192
        elif v >= F(0xC5354): a_, b_ = x[0xA4BA], 192
        elif v >= F(0xC535C): a_, b_ = x[0xA4BA], 128
        elif v >= F(0xC5358): a_, b_ = x[0xA4BA], 64
        else: a_, b_ = 64, 0
        return {0xA4A4: ('f', v), 0xA4BA: a_, 0xA4BB: b_}
    K.fuzz('E2', 0x833A4, {0x43FC: VOLT, 0xA4BA: ('b', [0, 64, 192]), 0xA4BB: ('b', [0])}, fallzone, 200, text='rear voltage zones of the fall test')
    def falltime(x):
        up_, z, pu, pz, n = x[0xA4BA], x[0xA4BB], x[0xA4BC], x[0xA4BD], x[0xA4B4]
        if up_ == 0: n = 0
        elif up_ == 192:
            if pu != 192: n = 0
            elif (z == 128 and pz == 64) or (z == 192 and pz in (128, 64)): n = 0; up_ = 0
            elif z == 192: n = 0
            elif z == 128: n = sat(n)
        elif up_ == 64: n = 0
        return {0xA4B4: n, 0xA4BA: up_, 0xA4BC: up_, 0xA4BD: z}
    ZB = [0, 64, 128, 192]
    K.fuzz('E3', 0x8340C, {0xA4BA: ('b', [0, 64, 192, 192]), 0xA4BB: ('b', ZB), 0xA4BC: ('b', [0, 64, 192, 192]), 0xA4BD: ('b', ZB), 0xA4B4: n16(26), 0xA488: n16(20), 0xA48A: n16(20)}, lambda x: {**falltime(x), **({0xA488: x[0xA4B4], 0xA48A: min(x[0xA4B4], x[0xA48A]), 0xA496: 1} if x[0xA4BA] == 64 and x[0xA4BC] == 192 else {0xA488: None, 0xA48A: None})}, 500, text='passes from 0.5 down to 0.2 V')
    K.fuzz('E4', 0x82B4A, {0x8D7C: ('f', (0., 100.)), 0x43FC: VOLT, 0x639C: VOLT}, lambda x: {0xA4AC: ('f', x[0x8D7C]), 0xA4A4: ('f', x[0x43FC]), 0xA4A8: ('f', x[0x639C])}, 30, stubs={**OFF, 0x582D2: 1, 0x21D9A: 2, 0x584C8: 1, 0x22F92: 0, 0x582AC: 0}, text='copies')
    for s in B:
        for st in (0, 1, 2): K.fuzz('E5', 0x82CF4, {}, lambda x, s=s, st=st: {0xA4BF: s, 0xA4C0: st}, 3, stubs={0x582D2: s, 0x21D9A: st, 0x584C8: 1}, text='allowed and sensor state')
    nocode('E6', 0x83688, 0xCE6, 0xA4BE, {0x582AC: 0, 0x584C8: 1}, 'the same for the fall test')
    def fall(serv):
        lim = c(0xC4966 if serv else 0xC4964)
        def o(x):
            r = {0xA4A0: ('h', ms32(lim))}; a_, b_ = x[0xA4B8], x[0xA4B9]; cut = x[0x7C9D] != 0 and x[0x6554] != 0
            if x[0xA494] < c(0xC47A1, 'b'): return {**r, 0xA4B8: 0, 0xA4B9: 0}
            n_ = sat8(a_) if not cut or a_ else a_
            if not cut or b_: b_ = 0 if f32(F(0xC5358)) > x[0xA4A4] else sat8(b_)
            return {**r, 0xA4B8: n_, 0xA4B9: b_}
        return o
    for sv in B:
        K.fuzz('E7', 0x83688, {0xA494: ('b', [0, 1, 1, 2]), 0x7C9D: ('b', B), 0x6554: ('b', B), 0xA4B8: n8(1, 20), 0xA4B9: n8(1, 20), 0x43FC: VOLT, 0xA4A4: VOLT, 0xA48A: n16(26), 0xA496: ('b', B),}, lambda x, f_=fall(sv): f_({**x, 0xA4A4: x[0x43FC]}), 300, stubs={**OFF, 0x582AC: 2 * sv, 0x584C8: 1}, text=f'passes after the lean cut (service {sv})')
    # --- F: exhaust temperature estimate
    K.fuzz('F1', 0x82D76, {0x7D94: ('f', (200., 20000.)), 0x7DA4: ('f', [1., 2.]), 0x6624: ('f', (600., 7000.)), 0xA49C: ('b', B), 0x8D7C: ('f', [0., 0., 50.]), 0xA454: ('f', (0., 1.))}, lambda x: {0xA454: ('f', 1. if x[0xA49C] or x[0x8D7C] > 0 else 0.)}, 60, stubs={0x22F92: 0}, text='1 while the estimate runs')
    K.fuzz('F2', 0x82E68, {0x8D7C: ('f', (0., 100.)), 0x4130: ('f', (8., 16.))}, lambda x: {0xA4B0: ('f', tab(0xAF3AC, x[0x4130])), 0xA460: ('f', rom(0xBE628, None, x[0x8D7C], tab(0xAF3AC, x[0x4130])).fr(0))}, 40, text='full heater share at this voltage')
    def start(x, cr):
        if x[0xA49D] or cr != 1: return {0xA49D: x[0xA49D], 0xA464: ('f', x[0xA464])}
        warm = not F(0xC52DC) > x[0x6350] and not f32(x[0x218C] - x[0x6350]) > F(0xC52E0) and not x[0x8EAC] > F(0xC52E4) and not F(0xC52E8) > x[0x682C]
        return {0xA49D: 1, 0xA464: ('f', F(0xC52EC) if warm else x[0x682C])}
    for cr in (1, 1, 0): K.fuzz('F3', 0x82EC2, {0xA49D: ('b', [0, 0, 1]), 0x6350: ('f', [60., 74., 76., 90., 90.]), 0x682C: ('f', [10., 19., 21., 30., 30.]), 0x218C: ('f', [80., 90., 96.]), 0x8EAC: ('f', [10., 800., 1000.]), 0xA464: ('f', (0., 100.))}, lambda x, cr=cr: start(x, cr), 200, stubs={0x2F8EA: cr}, text='start value chosen once')
    TOL = lng(0x83290)
    def step1(x):
        t, old, hin = x[0x63C4], x[0xA46C], x[0xA45C]; cutn = x[0xA492]
        ok = x[0x67EE] >= c(0xC4954) and not F(0xC52F0) > x[0x682C] and not F(0xC52F4) > x[0xA458]
        n6 = sat(x[0xA4B6]) if ok else 0; cool = old > hin
        if cutn >= c(0xC4956) and not F(0xC52FC) > t: k_ = F(0xC5300)
        elif not x[0xA450] > F(0xC5304) and x[0xA474] >= F(0xC5308) and cool: k_ = F(0xC530C)
        elif cool: k_ = F(0xC5310)
        else: k_ = F(0xC5314)                                                 # the five numbers below this one are all the same
        n2 = 0 if cool else sat(x[0xA4C2])
        o = {0xA49E: 1, 0xA4B6: n6, 0xA4C2: n2}
        if k_ is not None: o[0xA468] = ('f', k_)
        if x[0xA49C] == 0: o[0xA46C] = ('f', x[0xA464]); o[0xA458] = ('f', 0.)
        elif k_ is not None:
            nw = lag(hin, old, k_, TOL); o[0xA46C] = ('f', nw); o[0xA458] = ('f', f32(hin - nw))
        return o
    K.fuzz('F4', 0x82FF0, {0x63C4: ('f', (2., 40.)), 0x682C: ('f', WARM), 0x67EE: n16(313), 0xA458: ('f', [-1100., -900., 0., 200.]), 0xA450: ('f', (10., 60.)), 0xA474: ('f', (100., 600.)), 0xA46C: ('f', (50., 800.)), 0xA45C: ('f', (50., 800.)), 0xA464: ('f', (0., 200.)), 0xA492: n16(78), 0xA49C: KB, 0xA4B6: n16(5), 0xA4C2: n16(5), 0xA49E: ('b', [0])}, step1, 500, text='exhaust temperature, first step')
    def step2(x):
        if x[0xA49C] == 0: return {0xA470: ('f', x[0xA464]), 0xA474: ('f', x[0xA464])}
        b6, p6, old = x[0xA46C], x[0xA460], x[0xA474]; aim = f32(tab2(0xAC154, p6, b6) + b6); o = {0xA470: ('f', aim)}
        if not p6 > F(0xC5330) and not old > b6: return {**o, 0xA474: ('f', b6)}
        k_ = F(0xC533C) if old > aim else F(0xC5338)
        return {**o, 0xA474: ('f', max(b6, lag(aim, old, k_, lng(0x8350C))))}
    K.fuzz('F5', 0x831AC, {0x67EE: n16(300), 0xA49C: KB, 0xA464: ('f', (0., 200.)), 0xA46C: ('f', (50., 800.)), 0xA460: ('f', [0., 5., 13., 15., 50., 100.]), 0xA474: ('f', (50., 900.)), 0xA450: ('f', (5., 60.)), 0xA470: ('f', [0.])}, step2, 400, text='exhaust temperature with the heater')
    def step3(x):
        v, old, t = x[0x65FC], x[0xA478], f32(x[0x67EE] * lng(0x83528)); nw = lag(v, old, F(0xC534C) if old > v else F(0xC5348), lng(0x83538)); sh = tab2(0xAC168, t, x[0x682C])
        return {0xA478: ('f', nw), 0xA480: ('f', sh), 0xA47C: ('f', f32(x[0xA474] * sh))}
    K.fuzz('F6', 0x832F8, {0x65FC: ('f', (0., 200.)), 0x682C: ('f', WARM), 0x67EE: ('h', (0, 2000)), 0xA478: ('f', (0., 200.)), 0xA474: ('f', (50., 900.))}, step3, 300, text='speed and time corrections')
    # --- G: rear voltage rise test P013B
    K.fuzz('G1', 0x839F8, {0x43FC: VOLT, **{a_: ('b', [3]) for a_ in range(0xA4F9, 0xA4FE)}}, lambda x: {0xA4C8: ('f', -0.625), 0xA4CC: ('f', 0.625), 0xA4E4: ('f', x[0x43FC]), **Z(*range(0xA4F9, 0xA4FE))}, 10, text='start values of the rise test')
    K.fuzz('G2', 0x83A18, {0xA4F0: ('h', [5]), 0xA4F4: ('h', [5]), 0xA4F6: ('h', [5]), 0xA4F8: ('b', [5])}, lambda x: Z(0xA4F0, 0xA4F4, 0xA4F6, 0xA4F8), 3, stubs={0x84326: 0}, text='wiped after clear codes')
    for s in B:
        for st in (0, 1, 2): K.fuzz('G3', 0x83ADC, {0xA48C: ('h', (0, 65535)), 0xA48E: ('h', (0, 65535))}, lambda x, s=s, st=st: {0xA502: s, 0xA503: st, 0xA4EC: ('h', x[0xA48C]), 0xA4EE: ('h', x[0xA48E])}, 5, stubs={0x582D2: s, 0x21D9A: st, 0x584C8: 1}, text='allowed, sensor state and heater copies')
    def risezone(x):
        v, f9 = x[0x43FC], x[0xA4F9]
        if x[0xA4DC]: a_ = (0, 0, 0)
        elif v <= F(0xC537C): a_ = (64, 64, 64)
        elif v <= F(0xC5380): a_ = (f9, 64, 192)
        elif v <= F(0xC5378): a_ = (f9, 128, 192)
        elif v <= F(0xC5374): a_ = (f9, 192, 192)
        else: a_ = (192, 0, 192)
        return {0xA4E0: ('f', v), **dict(zip((0xA4F9, 0xA4FA, 0xA4FB), a_))}
    K.fuzz('G4', 0x83B6C, {0x43FC: VOLT, 0xA4DC: ('b', [0, 0, 0, 1]), 0xA4F9: ('b', [0, 64, 192])}, risezone, 300, text='rear voltage zones of the rise test')
    def risetime(x):
        f9, fa, fb, pc, pd, n = (x[a_] for a_ in (0xA4F9, 0xA4FA, 0xA4FB, 0xA4FC, 0xA4FD, 0xA4F0)); o = {}
        if x[0xA4DC] == 1: n = 0
        elif f9 == 0: n = 0
        elif f9 == 64:
            if pc != 64: n = 0
            elif (fa == 128 and pd == 192) or (fa == 64 and pd in (128, 192)): n = 0; f9 = 0
            elif fa == 64: n = 0
            elif fa == 128: n = sat(n)
        elif f9 == 192:
            if pc == 64: o = {0xA4D0: ('h', n), 0xA4D2: ('h', min(n, x[0xA4D2]))}
            n = 0
        return {**o, 0xA4F0: n, 0xA4F9: f9, 0xA4FC: f9, 0xA4FD: fa}
    K.fuzz('G5', 0x83C70, {0xA4F9: ('b', [0, 64, 64, 192]), 0xA4FA: ('b', ZB), 0xA4FB: ('b', [64, 192]), 0xA4FC: ('b', [0, 64, 64, 192]), 0xA4FD: ('b', ZB), 0xA4F0: n16(125), 0xA4D2: n16(20), 0xA4DC: ('b', [0, 0, 0, 1]), 0xA4D6: ('b', B), 0xA4DD: ('b', B)}, risetime, 600, text='passes from 0.3 up to 0.5 V')
    def jump(x):
        st = f32(x[0xA4E0] - x[0xA4E4]); o = {0xA4C4: ('f', st), 0xA4E4: ('f', x[0xA4E0]), 0xA4E8: ('f', st)}
        return {**o, 0xA4C8: ('f', max(st, x[0xA4C8])), 0xA4CC: ('f', min(st, x[0xA4CC]))} if x[0xA4DB] == 1 else {**o, 0xA4C8: ('f', -.625), 0xA4CC: ('f', .625)}
    K.fuzz('G6', 0x83DF0, {0xA4E0: VOLT, 0xA4E4: VOLT, 0xA4E8: ('f', (-.3, .3)), 0xA4C8: ('f', (-.3, .3)), 0xA4CC: ('f', (-.3, .3)), 0xA4DB: ('b', B)}, jump, 200, text='largest and smallest voltage step of the rise')
    nocode('G7', 0x84028, 0xCD2, 0xA4FE, {0x582AC: 0, 0x584C8: 1}, 'the same for the rise test')
    for sv in B:
        def rise(x, sv=sv):
            lim = c(0xC4970 if sv else 0xC4974); a_, b_, d_ = x[0xA4F8], x[0xA4F4], x[0xA4F6]; cut = x[0x7C9D] != 0 and x[0x6554] != 0; o = {0xA4DE: ('h', ms32(lim))}
            if x[0xA4D4] < c(0xC47A3, 'b'): return {**o, 0xA4F8: 0, 0xA4F4: 0, 0xA4F6: 0}
            if not cut or a_: a_ = sat8(a_)
            if not cut or b_: b_ = sat(b_) if F(0xC5374) > x[0x43FC] and x[0xA4DD] == 1 else 0
            if not cut or d_: d_ = sat(d_) if x[0xA4DD] == 1 else 0
            return {**o, 0xA4F8: a_, 0xA4F4: b_, 0xA4F6: d_}
        K.fuzz('G8', 0x84028, {0xA4D4: ('b', [0, 1, 1, 2]), 0x7C9D: ('b', B), 0x6554: ('b', B), 0xA4F8: n8(1, 20), 0xA4F4: n16(1875), 0xA4F6: n16(1875), 0x43FC: VOLT, 0xA4DD: KB, 0xA4D2: n16(125), 0xA4D7: ('b', B)}, rise, 400, stubs={**OFF, 0x582AC: 2 * sv, 0x584C8: 1}, text=f'passes after the lean cut (service {sv})')
    # --- H: rear sensor in a long fuel cut P013E, and after it P013F
    K.fuzz('H1', 0x843AC, {0x7C9D: ('b', B)}, lambda x: {0xA504: ('f', 100.), 0xA51A: x[0x7C9D]}, 6, text='start values')
    K.fuzz('H2', 0x843BE, {0xA516: ('h', [5]), 0xA523: ('b', [5])}, lambda x: Z(0xA516, 0xA523), 3, stubs={0x84978: 0}, text='wiped after clear codes')
    HS = {0x317C: 0, 0x3190: 0, 0x582D2: 1, 0x21D9A: 2, 0x584C8: 1, 0x582AC: 0, **OFF}
    K.fuzz('H3', 0x84438, {0x7C9D: ('b', B), 0x7C9A: ('b', [0, 1, 2, 4]), 0x43FC: VOLT, 0xA51A: ('b', B)}, lambda x: {0xA519: x[0x7C9D], 0xA51A: x[0x7C9D], 0xA51B: x[0x7C9A], 0xA51C: ('f', x[0x43FC])}, 60, stubs=HS, text='inputs of the cut tests')
    for s in B:
        for st in (0, 1, 2):
            def arm2(x, s=s, st=st):
                on = not abs(x[0x798C]) > lng(0x845A0) and not abs(x[0x7A20]) > lng(0x845A4); return {0xA516: sat(x[0xA516]) if on else 0, 0xA518: int(on and x[0xA516] >= c(0xC4976)), 0xA521: s, 0xA522: st}
            K.fuzz('H4', 0x8447A, {0x798C: ('f', [0., 0., 0., .1]), 0x7A20: ('f', [0., 0., 0., .1]), 0xA516: n16(156)}, arm2, 60, stubs={**HS, 0x582D2: s, 0x21D9A: st}, text='passes without enrichment')
    nocode('H5', 0x8447A, 0xCBE, 0xA520, HS, 'the same for the cut test')
    for sv in B:
        lim = f32(F(0xC53B4 if sv else 0xC53B0))
        K.fuzz('H6', 0x846BE, {0xA519: ('b', B), 0xA51A: ('b', B), 0xA523: ('b', B), 0xA51C: VOLT, 0xA50C: ('b', B), 0xA51B: ('b', [0, 2, 4])}, lambda x, lim=lim: {0xA523: 1 if not x[0xA51C] > lim else 0 if x[0xA519] == 1 and x[0xA51A] == 0 else x[0xA523]}, 150, stubs={0x582AC: 2 * sv}, text='rear voltage fell to 0.5 V in this cut')
        K.fuzz('H7', 0x8477C, {0xA50C: KB, 0xA508: n16(16), 0xA51C: VOLT, 0xA504: ('f', (0., 1.))}, lambda x: {0xA504: ('f', min(x[0xA51C], x[0xA504]) if x[0xA50C] == 1 and x[0xA508] > c(0xC4978) else 5.)}, 150, stubs={0x582AC: 2 * sv}, text='lowest rear voltage of the cut')
        K.fuzz('H8', 0x84870, {0xA50C: ('b', B), 0xA508: n16(125), 0xA514: ('h', [0])}, lambda x, sv=sv: {0xA514: ms32(c(0xC4982 if sv else 0xC4980))}, 30, stubs={**OFF, 0x582AC: 2 * sv}, text='time limit, ms')
        K.fuzz('H9', 0x84CD4, {0xA526: ('b', B), 0xA530: VOLT, 0xA524: n16(3750)}, lambda x, sv=sv: {0xA52A: ('h', c(0xC498A if sv else 0xC4988))}, 30, stubs={**OFF, 0x582AC: 2 * sv}, text='pass limit after the cut')
    for cut in B:
        K.fuzz('H10', 0x84AB2, {0x43FC: VOLT, 0x7C9D: ('b', B)}, lambda x: {0xA530: ('f', x[0x43FC]), 0xA52C: x[0x7C9D], 0xA52D: x[0x7C9D]}, 20, stubs={**HS, 0x3AB20: cut}, text='inputs of the test after the cut')
    for s in B:
        for st in (0, 1, 2): K.fuzz('H11', 0x84AC2, {}, lambda x, s=s, st=st: {0xA535: s, 0xA536: st}, 3, stubs={**HS, 0x3AB20: 0, 0x582D2: s, 0x21D9A: st}, text='allowed and sensor state')
    nocode('H12', 0x84AC2, 0xCAA, 0xA534, {**HS, 0x3AB20: 0}, 'the same for the test after the cut')
    # --- I: P1400 and P1420 in service mode
    def serv(fn, good, bad, rg, rb, lim, wantbit, isbad):
        def one():
            on, st, pt = ch([1, 1, 1, 0]), ch([0, 1, 2, 3]), ch([0, 0x8000]); a_, b_ = ch([0, 3, 19, 20, 255]), ch([0, 3, 19, 20, 255]); e = K.machine({**OFF, 0x584FA: on}); e.mmio(0xFFFFF74E, pt)
            R(e, (0x97F1, 'b', st), (good, 'b', a_), (bad, 'b', b_), (rg, 'h', P(0)), (rb, 'h', P(0))); e.call(fn); run_ = on == 1 and bool(pt) == wantbit; f_ = st in isbad; L_ = c(lim, 'b')
            w = [sat8(a_) if run_ and not f_ else 0, sat8(b_) if run_ and f_ else 0, P(int(run_ and not f_ and a_ >= L_)), P(int(run_ and f_ and b_ >= L_))]
            return [*g(e, 'b', good, bad), *g(e, 'h', rg, rb)] == w, (run_, f_)
        return one
    trial('I1', 'P1400 in service mode: good / bad passes and the kept good result', 300, serv(0x84F86, 0xA538, 0xA539, 0x2EEE, 0x2EEC, 0xD8A37, False, (2, 3)))
    trial('I2', 'P1420 in service mode: the same', 300, serv(0x85164, 0xA53A, 0xA53B, 0x2EF2, 0x2EF0, 0xD8A38, True, (1,)))
    K.done()
