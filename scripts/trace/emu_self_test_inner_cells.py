#!/usr/bin/env python3
"""Item 824 (plan row 624): cells written by 0x066000..0x07AFFF: front sensor tests, MAF, pedal, brake, bus, air pump, cam rest, tank pressure, throttle motor, mixture, catalyst and misfire self tests.
   python3 scripts/trace/emu_self_test_inner_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(824); M.K = K; B = [0, 1]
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
    random.seed(824)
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
    # --- A: front sensor stuck, limits
    K.fuzz('A1', 0x6665E, {0x67EC: n16(c(0xC48DC)), 0x6350: around(C(0xC50DC)), 0x65FC: around(C(0xC50E0)), 0x63C4: around(C(0xC50E4)), 0x63FC: around(C(0xC50E8), -C(0xC50E8), 0.)}, lambda x: {0x9356: int(x[0x67EC] >= c(0xC48DC) and x[0x6350] >= C(0xC50DC) and x[0x65FC] >= C(0xC50E0) and x[0x63C4] >= C(0xC50E4) and abs(x[0x63FC]) < C(0xC50E8))}, 1500, stubs={0x584D2: 1, 0x582D2: 0}, text='[9356] = 1: running 2 minutes, warm, moving, enough air flow, load steady: the stuck check may judge')
    K.fuzz('A2', 0x6665E, {0x6350: ('f', (80., 110.))}, lambda x: {0x9356: 0}, 20, stubs={0x584D2: 0, 0x582D2: 0}, text='[9356] = 0 while a code blocks it')
    def lims():
        fn, ad, k = ch([(0x66A0C, 0x9334, 0xC5100), (0x66ABC, 0x9336, 0xC5104), (0x66BB0, 0x9338, 0xC5108)]); e = K.machine(OFF); e.call(fn, regs={4: 0, 5: 0xFFFF9000, 6: 1, 7: 0xFFFF9010}, fregs={4: 1.})
        w = u16(C(k), lng(0x66C98)); return K.get(e, ad, 'h') == w, fn
    trial('A3', '[9334] [9336] [9338] = the limits 0.85, 1.15 and 0.002 as the scan tool shows them', 40, lims)
    def heat():
        e = K.machine(OFF); [e.write(0xFFFF9000 + 4 * i, 4, 0xFFFF9100 + i) for i in range(4)]; e.call(0x6B5CC, regs={4: ch(B), 5: 0xFFFF9000, 6: 1, 7: 0xFFFF9010}, fregs={4: u(0, 90)}); return K.get(e, 0x9542, 'h') == int(C(0xC52AC)), 1
    trial('A4', '[9542] = heater limit as the scan tool shows it, 50 ohm', 20, lambda: (heat()[0], ri(0, 1)))
    # --- B: front sensor sharpness
    X2 = {0x582AC: 0}
    def b1(x):
        n, s, q = x[0x945E], x[0x9380], x[0x9388]
        if q >= C(0xC5180): n, s, q = 0, 0., 0.
        elif n < c(0xC48FC) and x[0x94AD] == 1: n, s, q = sat(n), f32(s + x[0x937C]), f32(q + abs(x[0x63C8]))
        return {0x945E: n, 0x9380: s, 0x9388: q, 0x9384: rom(0xBE628, None, s, float(n)).fr(0) if n else 0.}
    K.fuzz('B1', 0x685C0, {0x945E: n16(c(0xC48FC), 500), 0x9380: ('f', (0., 5e4)), 0x937C: ('f', (0., 90.)), 0x9388: ('f', [0., 77., C(0xC5180) - 5, C(0xC5180), C(0xC5180) + 5]), 0x9384: ('f', [0.]), 0x63C8: ('f', (-9., 9.)), 0x94AD: KB}, b1, 600, stubs=X2, text='[945E] = calls collected for the sharpness test, [9380] = sum of the air flow over them, [9388] = sum of its changes; 10000 of changes throws all away; [9384] = mean air flow')
    K.fuzz('B2', 0x687BE, {0x9460: n16(500), 0x94D8: ('h', [0, 500, 65535]), 0x94AA: KB}, lambda x: {0x9460: sat(x[0x9460]) if x[0x9460] < x[0x94D8] and x[0x94AA] == 1 else x[0x9460]}, 200, text='[9460] = calls used for the two sums, up to the limit [94D8]')
    def lev():
        la, o, a, b_, c_, on = ch([1., 0.9, 1.1, u(.7, 1.4), u(.95, 1.05)]), 0, ri(0, 65535), ri(0, 65535), ri(0, 65535), ch(B); e = K.machine()
        o = ch([32768, ri(32500, 33000)]); R(e, (0x93A4, 'f', la), (0x9462, 'h', o), (0x9464, 'h', a), (0x9466, 'h', b_), (0x9468, 'h', c_), (0x94AA, 'b', on)); e.call(0x688A6); n, *h = g(e, 'h', 0x9462, 0x9464, 0x9466, 0x9468)
        ok = abs(n - 32768 - (la - 1) / .001) <= 1.01; w = [n if on else 65535, a, b_] if n != o else [a if on else 65535, b_, c_]; return ok and h == w, (n != o, on)
    trial('B3', '[9462] = lambda as a level in steps of 0.001 (32768 = 1.000); [9464] the newest level, [9466] [9468] the two before it; 65535 = not collecting', 500, lev)
    def turn(x):
        m = dict(x); a, b_, d = x[0x9464], x[0x9466], x[0x9468]
        if not (x[0x946E] >= c(0xC4904) and x[0x9470] >= c(0xC4904)):
            skip = False
            if 65535 in (a, b_, d): m[0x946A] = m[0x946C] = 0
            else:
                m[0x946C] = sat(x[0x946C])
                if x[0x9528] != a:
                    if (a < b_ < d) or (a > b_ > d): m[0x946A] = sat(x[0x946A])
                    else:
                        if x[0x946A] >= c(0xC4908):
                            ms = m[0x946C] * 8.
                            if b_ < a and b_ < d: m[0x93A8] = f32(x[0x93A8] + ms); m[0x946E] = sat(x[0x946E])
                            elif b_ > a and b_ > d: m[0x93AC] = f32(x[0x93AC] + ms); m[0x9470] = sat(x[0x9470])
                        m[0x946A] = 0
                    m[0x946C] = 0
            if m[0x946E] and m[0x9470]:
                p_, q_ = f32(m[0x93A8] / m[0x946E]), f32(m[0x93AC] / m[0x9470]); m[0x93B8], m[0x93BC] = p_, q_; m[0x93B0], m[0x93B4] = max(f32(p_ - q_), 0.), max(f32(q_ - p_), 0.)
        m[0x9528] = a; return {k: m[k] for k in (0x946E, 0x9470, 0x946A, 0x946C, 0x93A8, 0x93AC, 0x93B0, 0x93B4, 0x93B8, 0x93BC, 0x9528)}
    LV = ('h', [32700, 32701, 32702, 32703, 32700, 32701, 32702, 65535])
    K.fuzz('B4', 0x68972, {0x9464: LV, 0x9466: LV, 0x9468: LV, 0x9528: LV, 0x946E: n16(c(0xC4904)), 0x9470: n16(c(0xC4904)), 0x946A: n16(c(0xC4908)), 0x946C: n16(20), 0x93A8: ('f', [0., 800., 4000.]), 0x93AC: ('f', [0., 900., 3000.]), **{a: ('f', [0.]) for a in (0x93B0, 0x93B4, 0x93B8, 0x93BC)}}, turn, 3000, stubs=X2, text='[946E] [9470] = rich and lean turns found, [93B8] [93BC] = mean ms the sensor stands still at each, [93B0] = how much longer at the rich turn, [93B4] = how much longer at the lean turn; [9528] = level of the last call')
    def sides(x):
        m = dict(x); bad = False
        if x[0x93C0] + x[0x93DC] < C(0xC51A0) and x[0x953C] == 1 and x[0x94AE] == 0 and c(0xC490C) <= x[0x947E] <= c(0xC490E):
            m[0x93C0] = f32(x[0x93C0] + 8. * x[0x9476]); m[0x93DC] = f32(x[0x93DC] + 8. * x[0x9482]); t = f32(m[0x93C0] + m[0x93DC]); m[0x93C4] = f32(m[0x93C0] / t) if t > 1 else 0.
        return {0x93C0: m[0x93C0], 0x93DC: m[0x93DC], 0x93C4: m[0x93C4], 0x953C: x[0x94AE]}
    K.fuzz('B5', 0x68F62, {0x93C0: ('f', [0., 1000., 44000., 60000.]), 0x93DC: ('f', [0., 2000., 45999., 46000.]), 0x93C4: ('f', [0.]), 0x953C: ('b', B), 0x94AE: ('b', B), 0x947E: n16(c(0xC490C), c(0xC490E)), 0x9476: ('h', (0, 3000)), 0x9482: ('h', (0, 3000)), **{a: ('h', [5]) for a in (0x9478, 0x9480, 0x9484, 0x947A, 0x947C)}}, sides, 1500, stubs=X2, text='[93C0] = ms of counted swings on one side, [93DC] = on the other, [93C4] = share of the first; [953C] = [94AE] of the last call')
    # --- C: front sensor swing test
    def cond(x):
        o = {}; o[0x94E7] = s1 = up(x[0x65FC], C(0xC51B0), f32(C(0xC51B0) - C(0xC51B4)), x[0x94E7]); o[0x94E8] = s2 = up(x[0x6B30], C(0xC51C8), f32(C(0xC51C8) - C(0xC51CC)), x[0x94E8])
        cn = lambda on, a: o.__setitem__(a, ('h', sat(x[a]) if on else 0))
        cn(s1 == 1, 0x94DA); cn(C(0xC51B8) <= x[0x6624] < C(0xC51BC) and C(0xC51C0) <= x[0x63C4] < C(0xC51C4), 0x94DC); cn(s2 == 1, 0x94DE); load = x[0x935C] < C(0xC51D0); cn(load, 0x94E0)
        v, w, ov, ow = x[0x69F0], x[0x69F4], x[0x94BC], x[0x94C0]; vap = abs(v - ov) < C(0xC51D8) and abs(w - ow) < C(0xC51DC) and (c(0xC4791, 'b') == 0 or (v != 0) == (ov != 0)); cn(vap, 0x94E2)
        cl = x[0x7449] == 1 and x[0x7824] == 0; cn(cl, 0x952C)
        o[0x94B2] = 0 if load and x[0x94E0] >= c(0xC491A) and cl and x[0x952C] >= c(0xC491C) and vap and x[0x94E2] >= c(0xC491E) else 1; return o
    good = lambda a, k: ('h', [0, max(c(k) - 1, 0), c(k), c(k), c(k) + 1, c(k) + 9])
    K.fuzz('C1', 0x69158, {0x65FC: around(C(0xC51B0), C(0xC51B0) - C(0xC51B4)), 0x94E7: ('b', B), 0x6B30: around(C(0xC51C8), C(0xC51C8) - C(0xC51CC)), 0x94E8: ('b', B), 0x6624: ('f', [C(0xC51B8) - 1, C(0xC51B8), 2000., C(0xC51BC) - 1, C(0xC51BC)]), 0x63C4: ('f', [C(0xC51C0) * .99, C(0xC51C0), C(0xC51C4) * .99, C(0xC51C4)]), 0x935C: ('f', [C(0xC51D0) * .5, C(0xC51D0) * .9, C(0xC51D0)]),
        0x69F0: ('f', [0., 5., 5.]), 0x94BC: ('f', [0., 5., 5.01, 9.]), 0x69F4: ('f', [1.]), 0x94C0: ('f', [1., 1., 1., 9.]), 0x7449: KB, 0x7824: ('h', [0, 0, 0, 1]), 0x6898: ('f', [760.]), 0x6350: ('f', [85.]), 0x67EC: ('h', [9000]), 0x40C8: ('f', [13.]), 0x7D68: ('f', [0.]), 0x653C: ('f', [1.]), 0x983C: ('h', [0]), 0x94B1: ('b', [0]),
        0x94DA: good(0x94DA, 0xC4912), 0x94DC: good(0x94DC, 0xC4914), 0x94DE: good(0x94DE, 0xC4916), 0x94E0: good(0x94E0, 0xC491A), 0x94E2: good(0x94E2, 0xC491E), 0x952C: good(0x952C, 0xC491C)}, cond, 2500, stubs={0x582AC: 0, 0x584C8: 1, 0x582D2: 1}, text='[94E7] = fast enough, [94E8] = catalyst hot enough; [94DC] [94DE] [94E0] [94E2] [952C] = passes rpm and air flow, catalyst, load, vapour valve and closed loop have been right; [94B2] = 0: load, closed loop and valve all long enough')
    def slow(x):
        o = {0x953D: x[0x94B1], 0x93F0: lag(x[0x77C8], x[0x93F0], C(0xC5204), lng(0x69B44))}
        if (x[0x953D] == 1 and x[0x94B1] == 0) or x[0x94B2] == 1 or x[0x7449] == 0: o.update({0x93E4: 1., 0x94A2: 0})
        elif x[0x94B1] == 0 and x[0x67EC] >= c(0xC4928):
            o[0x93E4] = min(max(lag(x[0x76D4], x[0x93E4], C(0xC51F8), lng(0x69B44)), C(0xC51F4)), C(0xC51F0)); o[0x93E8] = lag(x[0x77C8], x[0x93E8], C(0xC51FC), lng(0x69B44)); o[0x93EC] = f32(o[0x93E8] + C(0xC5200)); o[0x94A2], o[0x94A3] = sat8(x[0x94A2]), sat8(x[0x94A3])
        return o
    K.fuzz('C2', 0x69856, {0x953D: ('b', B), 0x94B1: ('b', [0, 0, 1]), 0x94B2: ('b', [0, 0, 0, 1]), 0x7449: KB, 0x67EC: n16(c(0xC4928)), 0x76D4: ('f', (.7, 1.3)), 0x77C8: ('f', (.9, 1.1)), **{a: ('f', (.8, 1.2)) for a in (0x93E4, 0x93E8, 0x93EC, 0x93F0)}, 0x94A2: n8(50), 0x94A3: n8(50)}, slow, 1500, text='[93EC] = lambda the test swings about (slow mean of the target), [93F0] = slow mean of the target kept during the test too; [94A2] [94A3] = passes of averaging, since the last restart and in all')
    def wave(x):
        if x[0x94B1] != 1: return {0x9488: 0, 0x94B3: 0, 0x94A4: 0, 0x94A5: x[0x94A5]}
        n = sat(x[0x9488]); z = x[0x9488] == 0; return {0x94B3: int(n > c(0xC492E) // 2), 0x9488: 0 if n >= c(0xC492E) else n, 0x94A4: sat8(x[0x94A4]) if z else x[0x94A4], 0x94A5: sat8(x[0x94A5]) if z else x[0x94A5]}
    K.fuzz('C3', 0x69A56, {0x94B1: KB, 0x9488: n16(c(0xC492E), c(0xC492E) // 2), 0x94B3: ('b', B), 0x94A4: n8(5), 0x94A5: n8(5)}, wave, 500, text='[94A5] = whole waves of the swing test since the start of the drive')
    def mid(x):
        o = {}; md = x[0x9414]
        if x[0x94A4] <= c(0xC4797, 'b'): o[0x940C] = o[0x9410] = C(0xC5218)
        elif x[0x953F] != x[0x94B3]:
            a, b_, t = (0x93F8, 0x93F4, 0x940C) if x[0x94B3] == 1 else (0x9408, 0x9400, 0x9410); o[t] = f32(f32(x[a] - x[b_]) * C(0xC521C)); md = f32(f32(x[a] + x[b_]) * .5)
        o[0x9414] = x[0x93EC] if x[0x94B1] == 0 or x[0x94B9] == 1 else md; return o
    K.fuzz('C4', 0x69C80, {0x94A4: n8(c(0xC4797, 'b')), 0x953F: ('b', B), 0x94B3: ('b', B), 0x94B1: KB, 0x94B9: ('b', [0, 0, 1]), 0x93EC: ('f', [1.02]), 0x9414: ('f', [1.5]), 0x940C: ('f', [.5]), 0x9410: ('f', [.6]), **{a: ('f', (.8, 1.2)) for a in (0x93F4, 0x93F8, 0x9400, 0x9408)}}, mid, 800, text='[9414] = middle of the last half swing of the sensor')
    def half(x, s):
        on = x[0x94B1] == 1; n = sat(x[0x9424 if not s else 0x948A]) if on else 0
        return n
    def sideA():
        """the two flags of one direction: found the turn / waiting for the next swing"""
        s = ch(B); v = {a: u(.9, 1.1) for a in (0x93F4, 0x9408, 0x9508, 0x9504)}; on = ch([0, 1, 1, 1, 1]); t = ch([.02, .05]); r5, r4, w0, w1, oth, pr, cn = ch(B), ch(B), ch(B), ch(B), ch(B), ch(B), ch([0, c(0xC4932) - 2, c(0xC4932) - 1, c(0xC4932), 60]); old = u(.9, 1.1)
        fn, f5, f4, mk, ol, cnt = (0x69EDE, 0x94B5, 0x94B6, 0x940C, 0x9514, 0x948A) if not s else (0x6A0B0, 0x94B7, 0x94B8, 0x9410, 0x9518, 0x948E); e = K.machine(); R(e, *[(a, 'f', x) for a, x in v.items()], (0x94B1, 'b', on), (mk, 'f', t), (f5, 'b', r5), (f4, 'b', r4), (0x953F, 'b', w0), (0x94B3, 'b', w1), (0x94B4, 'b', oth), (0x953E, 'b', pr), (ol, 'f', old), (cnt, 'h', cn)); v = {a: f32(x) for a, x in v.items()}; old = f32(old)
        e.call(fn); k5, k4, n = r5, r4, sat(cn) if on else 0
        if not on: pass
        elif not s:
            if (r4 == 0 and f32(v[0x9508] - old) <= f32(t) and f32(v[0x9504] - v[0x93F4]) > f32(t)) or (r5 == 0 and w0 == 0 and w1 == 1): k5 = k4 = 1
        elif (r4 == 0 and f32(old - v[0x9508]) <= f32(t) and f32(v[0x9408] - v[0x9504]) > f32(t)) or (r5 == 0 and w0 == 1 and w1 == 0): k5 = k4 = 1
        if (pr, oth) == ((0, 1) if not s else (1, 0)): k5 = k4 = 0
        if (old > v[0x9504] if not s else v[0x9504] > old) and n < c(0xC4932): k4 = 0
        r = (K.get(e, f5, 'b'), K.get(e, f4, 'b')); return r == (k5, k4) and K.get(e, ol, 'f') == v[0x93F4 if not s else 0x9408], (s, k5, k4)
    trial('C5', '[94B5] [94B7] = the turn of this half swing has been found, lean and rich going; [94B6] [94B8] = the same, cleared again if the sensor moves back early; [9514] [9518] = end value of the last call', 1200, sideA)
    def delay():
        s = ch(B); fa = ch([0, 1, 1, 1, 1]); sw = ch([0, 1, 1, 1, 1]); fl, rp, d, ex_s, n = ch([C(0xC5240) * .9, 20., 40.]), ch([1500., 2500., 3000.]), ri(0, 60), ri(0, 300), ch([0, 1, 2, 3, 254, 255]); full = ch([0, 1, 1, 1]); steady = ch([0, 1, 1, 1]); na = ch([0, c(0xC4797, 'b') + 1, c(0xC4797, 'b') + 2, 9]); e = K.machine()
        ids = (0x93F4, 0x93F8, 0x93FC, 0x9424, 0x9428, 0x9434, 0x9438, 0x948C, 0x9492, 0x9494, 0x9496, 0x94A6, 0x9498) if not s else None
        if s: ids = (0x9400, 0x9408, 0x9404, 0x9444, 0x9448, 0x9454, 0x9458, 0x9490, 0x949A, 0x949C, 0x949E, 0x94A7, 0x94A0)
        lo, hi, mi_, mx, mn, fw, rr, cn, e1, e2, e3, nn, me = ids
        R(e, (0x94B1, 'b', sw), (0x94A4, 'b', na), (0x953F, 'b', (0 if not s else 1) ^ (1 - fa)), (0x94B3, 'b', 1 if not s else 0), (lo, 'f', .9), (hi, 'f', 1.1), (mn, 'f', 20.), (mx, 'f', 20. + (.01 if steady else 50.)), (fw, 'f', fl), (rr, 'f', rp), (cn, 'h', d), (e3, 'h', ex_s), (nn, 'b', n), (e1, 'h', 7), (e2, 'h', 8), (me, 'h', 9))
        q = .2 * C(0xC5244 if not s else 0xC524C); off = q * (.5 if full else 1.5); R(e, (mi_, 'f', (1.1 + off) if not s else (.9 - off)) if False else (mi_, 'f', 1.1 + off if not s else 1.1 + off))
        if s: R(e, (0x9404, "f", .9 - off), (0x9400, "f", .9))
        e.call(0x6A2E0); r = [K.get(e, e1, 'h'), K.get(e, e2, 'h'), K.get(e, e3, 'h'), K.get(e, nn, 'b'), K.get(e, me, 'h')]; go = sw and na > c(0xC4797, 'b') + 1 and fa and fl > C(0xC5240) and full and steady
        if not go: return r == [7, 8, ex_s, n, 9], 0
        x = rom(0xBE944, {4: 0xABED0}, fl, rp).R[0] & 65535; y = min(d + x, 65535); t = min(ex_s + y, 65535); k = min(n + 1, 255); return r == [x, y, t, k, t // k], 1 + s
    trial('C6', '[9492] [949A] = delay a good sensor would show at this air flow and rpm, [9494] [949C] = measured delay plus that, [9496] [949E] = its sums, [94A6] [94A7] = swings counted', 600, delay)
    def lastrun():
        a, b_ = ch(B), ch(B); ST = (0x6A0B0, 0x6A2E0, 0x6A568, 0x68096, 0x67B38, 0x680C0, 0x6819E, 0x68304, 0x685C0, 0x6867A, 0x68844, 0x688A6, 0x68972, 0x68C62, 0x68CAC, 0x68D92, 0x68E7E, 0x68F62, 0x6A61C, 0x69A56, 0x69C80, 0x69EDE, 0x69856, 0x6973E)
        e = K.machine({x: 0 for x in ST}); R(e, (0x94B3, 'b', a), (0x94B4, 'b', b_), (0x953F, 'b', 7), (0x953E, 'b', 7)); e.call(0x67A00); a, b_ = g(e, 'b', 0x94B3, 0x94B4); return g(e, 'b', 0x953F, 0x953E) == [a, b_], (a, b_)
    trial('C7', '[953F] = [94B3] of the last call, [953E] = [94B4] of the last call', 40, lastrun)
    # --- D: when sensor readings are taken
    K.fuzz('D1', 0x68304, {0x94D2: n16(c(0xC48F6)), 0x94D4: n16(c(0xC48F8)), 0x69F0: ('f', [0., 0., 3.]), 0x63FC: around(C(0xC5168), -C(0xC5168))}, lambda x: {0x94D2: sat(x[0x94D2]) if x[0x69F0] == 0 else 0, 0x94D4: sat(x[0x94D4]) if abs(x[0x63FC]) < C(0xC5168) else 0}, 300, stubs={0x3AB20: 0, 0x582AC: 0, 0x6847E: 0}, text='[94D2] = passes the vapour valve has been closed, [94D4] = passes the load has been steady')
    # --- E: air flow meter, pins, pedals, lines
    mi, mm = bit(642, 0x3836), bit(642, 0xAD52)
    def maf(x):
        on, r, pl, m, v = x[0x9554] == 1, x[0x6624], x[0x62DC], x[0x620C], x[0x4042]; o = {0x955A: 0, 0x955C: 0, 0x955E: 0}
        if on and r >= C(0xC5470) and pl >= C(0xC5474) and m >= C(0xC5478):
            if v >= c(0xC49AC): o[0x9556] = 1
            elif x[0x955A] >= c(0xC49AA): o[0x9555] = 1; o[0x955A] = x[0x955A]
            else: o[0x955A] = sat(x[0x955A])
        if on and C(0xC547C) <= r < C(0xC5480) and pl < C(0xC5484) and m < C(0xC5488):
            if x[mi[0]] & mi[1] and x[mm[0]] & mm[1]:
                if v >= c(0xC49B2): o[0x955E] = x[0x955E] if x[0x955E] >= c(0xC49AE) else sat(x[0x955E]); o.update({0x9557: 1} if x[0x955E] >= c(0xC49AE) else {})
            elif v >= c(0xC49B0): o[0x955C] = x[0x955C] if x[0x955C] >= c(0xC49AE) else sat(x[0x955C]); o.update({0x9557: 1} if x[0x955C] >= c(0xC49AE) else {})
            else: o[0x9558] = 1
        return {**{a: x[a] for a in (0x9555, 0x9556, 0x9557, 0x9558)}, **o}
    MF = {0x9554: KB, **{a: ('b', [0]) for a in (0x9555, 0x9556, 0x9557, 0x9558)}}
    for w, rr in (('E1', (0xC5470, 0xC5474, 0xC5478)), ('E2', (0xC547C, 0xC5484, 0xC5488))):
        lo = w == 'E1'; near_ = lambda k: ('f', [C(k) * .9, C(k) * 1.05, C(k) * 1.1] if lo else [C(k) * .8, C(k) * .9, C(k) * 1.1])
        K.fuzz(w, 0x6BC5C, {**MF, 0x6624: ('f', [C(rr[0]) * .95, C(rr[0]), C(rr[0]) * 1.01]), 0x62DC: near_(rr[1]), 0x620C: near_(rr[2]), 0x4042: n16(c(0xC49AC), c(0xC49B0), c(0xC49B2)), 0x955A: n16(c(0xC49AA)), 0x955C: n16(c(0xC49AE)), 0x955E: n16(c(0xC49AE)), mi[0]: ('b', [0, 255]), mm[0]: ('b', [0, 255])}, maf, 1200, text='[955A] = passes the meter read too low under load, [955C] too high at idle, [955E] the same with the looser limit used while the code is stored; [9556], [9558] = that side was seen good')
    def maf2(x):
        on, r, pl, m, v = x[0x9554] == 1, x[0x6624], x[0x62DC], x[0x620C], x[0x4042]; o = {0x9560: 0, 0x9562: 0}
        if on and r >= C(0xC548C) and pl >= C(0xC5490) and m >= C(0xC5494):
            if v >= c(0xC49B6): o[0x9556] = 1
            else: o[0x9560] = x[0x9560] if x[0x9560] >= c(0xC49B4) else sat(x[0x9560]); o.update({0x9555: 1} if x[0x9560] >= c(0xC49B4) else {})
        if on and C(0xC5498) <= r < C(0xC549C) and pl < C(0xC54A0) and m < C(0xC54A4):
            if v >= c(0xC49BA): o[0x9562] = x[0x9562] if x[0x9562] >= c(0xC49B8) else sat(x[0x9562]); o.update({0x9557: 1} if x[0x9562] >= c(0xC49B8) else {})
            else: o[0x9558] = 1
        return {**{a: x[a] for a in (0x9555, 0x9556, 0x9557, 0x9558)}, **o}
    for w, rr in (('E3', (0xC548C, 0xC5490, 0xC5494)), ('E4', (0xC5498, 0xC54A0, 0xC54A4))):
        lo = w == 'E3'; near_ = lambda k: ('f', [C(k) * .9, C(k) * 1.05, C(k) * 1.1] if lo else [C(k) * .8, C(k) * .9, C(k) * 1.1])
        K.fuzz(w, 0x6BE98, {**MF, 0x6624: ('f', [C(rr[0]) * .95, C(rr[0]), C(rr[0]) * 1.01]), 0x62DC: near_(rr[1]), 0x620C: near_(rr[2]), 0x4042: n16(c(0xC49B6), c(0xC49BA)), 0x9560: n16(c(0xC49B4)), 0x9562: n16(c(0xC49B8))}, maf2, 800, text='[9560] [9562] = the same two counts in service test mode')
    K.fuzz('E5', 0x6C00A, {0x4056: ('h', (0, 65535)), 0x403E: ('h', (0, 65535)), 0x40D0: ('f', (0., 20.))}, lambda x: {0x9578: ('h', x[0x4056]), 0x957A: ('h', x[0x403E]), 0x9568: ('f', x[0x40D0])}, 60, stubs={0x582D2: 0, 0x584C8: 0}, text='[9578] [957A] = the two front sensor pins, raw; [9568] = copy of [40D0]')
    def ped(x):
        v = x[0x957C]; lim = C(next((b for a, b in ((0xC4B68, 0xC4B78), (0xC4B6C, 0xC4B7C), (0xC4B70, 0xC4B80), (0xC4B74, 0xC4B84)) if v < C(a)), 0xC4B88))
        k = x[0x21FE] == 1 and x[0x21FC] >= c(0xC472F, 'b'); d1 = abs(x[0x64A0] - x[0x64A4]); d2 = abs(f32(f32(x[0x64C0] - x[0x21E4]) - f32(x[0x64C4] - x[0x21EC])))
        bad = d2 >= lim if k else d1 >= C(0xC4B8C); return {0x9588: ('f', lim), 0x9580: sat(x[0x9580]) if x[0x9584] == 1 and not bad else 0}
    K.fuzz('E6', 0x6C4A2, {0x957C: around(C(0xC4B68), C(0xC4B6C), C(0xC4B70), C(0xC4B74)), 0x9584: KB, 0x9580: n16(c(0xC481A)), 0x21FE: ('b', B), 0x21FC: n8(c(0xC472F, 'b')), 0x64A0: ('f', [20.]), 0x64A4: ('f', (10., 30.)), 0x64C0: ('f', [20.]), 0x64C4: ('f', (16., 24.)), 0x21E4: ('f', [1.]), 0x21EC: ('f', [1.5])}, ped, 1000, stubs={}, text='[9588] = most the two pedal sensors may differ, by opening; [9580] = passes in a row they agreed')
    for w, fn, ad, s, t in (('E7', 0x6C790, 0x9590, 1, 'pedal sensor 1 was not too high'), ('E8', 0x6C80A, 0x9594, 2, 'pedal sensor 1 was not too low'), ('E9', 0x6C9B8, 0x959C, 1, 'pedal sensor 2 was not too high'), ('EA', 0x6CA32, 0x95A0, 2, 'pedal sensor 2 was not too low')):
        for st in (0, 1, 2):
            K.fuzz(w, fn, {0x8CAA: KB, 0x233C: ('b', [0, 0, 0, 1]), ad: n16(4, 13)}, lambda x, ad=ad, st=st, s=s: {ad: sat(x[ad]) if x[0x8CAA] == 1 and x[0x233C] == 0 and st != s else 0}, 60, stubs={0x5900: st}, text=f'voltage state {st}: [{ad:04X}] = passes in a row {t}')
    for w, fn, ad, mir, st in (('EB', 0x6C736, 0x249C, 0x959A, {0x6C790: 0, 0x6C80A: 0}), ('EC', 0x6C736, 0x249E, 0x959B, {0x6C790: 0, 0x6C80A: 0}), ('ED', 0x6C95E, 0x24A2, 0x95A7, {0x6C9B8: 0, 0x6CA32: 0})):
        def mirr(fn=fn, ad=ad, mir=mir, st=st):
            good, v, m = ch(B), ch(B), ch(B); e = K.machine(st); R(e, (0x249C, 'h', P(0)), (0x249E, 'h', P(0)), (0x24A0, 'h', P(0)), (0x24A2, 'h', P(0))); R(e, (ad, 'h', P(v) if good else 0x0155), (mir, 'b', m)); e.call(fn)
            return (K.get(e, mir, 'b') == v if good else K.get(e, ad, 'h') == P(m)), good
        trial(w, f'[{mir:04X}] = spare copy of kept flag [{ad:04X}]: it repairs the flag when the kept pair is damaged', 40, mirr)
    def port(sec, fn, pa, mask, ad, k, rule, st, extra, n, txt):
        def one():
            p = ch([0, mask]); v = {a: ch(l) for a, (kk, l) in extra.items()}; old = ch([0, 1, 5, 20, 254]); e = K.machine({**OFF, **st}); e.mmio(0xFFFF0000 | pa, p if ri(0, 1) else p | 0x0001)
            R(e, (ad, k, old), *[(a, extra[a][0], x) for a, x in v.items()]); e.call(fn); w = rule(bool(p), v); r = min(old + 1, 255 if k == 'b' else 65535) if w else 0
            return K.get(e, ad, k) == r, w
        trial(sec, txt, n, one)
    OK1 = {0x584C8: 1, 0x582D2: 1, 0x584BE: 1}
    port('EE', 0x6CAFE, 0xF754, 16, 0x95A8, 'b', lambda p, v: not p and v[0x97F5] in (2, 3), OK1, {0x97F5: ('b', [0, 1, 2, 3])}, 60, '[95A8] = bad passes for P2257')
    port('EF', 0x6CB98, 0xF754, 16, 0x95A9, 'b', lambda p, v: p and v[0x97F5] == 1, OK1, {0x97F5: ('b', [0, 1, 1, 2])}, 60, '[95A9] = bad passes for P2258')
    port('EG', 0x6E486, 0xF75E, 8, 0x9644, 'h', lambda p, v: not p and v[0x97F2] in (2, 3) and v[0x67EC] >= 125, OK1, {0x97F2: ('b', [0, 1, 2, 3]), 0x67EC: ('h', [124, 125, 126, 9999])}, 80, '[9644] = bad passes for P04AC')
    port('EH', 0x6E50E, 0xF75E, 8, 0x9646, 'h', lambda p, v: p and v[0x97F2] == 1 and v[0x67EC] >= 125, OK1, {0x97F2: ('b', [0, 1, 1, 2]), 0x67EC: ('h', [124, 125, 126, 9999])}, 80, '[9646] = bad passes for P04AD')
    K.fuzz('EI', 0x6CC48, {0x95AC: n8(40), 0x65B5: ('b', B), 0x4130: around(C(0xC5538))}, lambda x: {0x95AC: sat8(x[0x95AC]) if x[0x65B5] == 0 and x[0x4130] >= C(0xC5538) else 0}, 200, stubs={**OFF, **OK1, 0x2F8EA: 0}, text='[95AC] = bad passes for P04DB')
    for s in (0, 4, 0xFB, 0xFF):
        K.fuzz('EJ', 0x6CD00, {0x95B0: n8(c(0xD8A48, 'b'))}, lambda x, s=s: {0x95B0: (x[0x95B0] if x[0x95B0] >= c(0xD8A48, 'b') else sat8(x[0x95B0])) if s & 4 else 0}, 20, stubs={**OFF, **OK1, 0x2F8EA: 0, 0x6BC4: s}, text=f'driver chip answer {s:02X}: [95B0] = bad passes for P0560')
    def p0230():
        p = ch([0, 0x100]); ba, t, n67, a1, a2, old = ch([7.9, 8.1, 13.]), ch([20., 20., -40.]), ch([c(0xC49D4) - 1, c(0xC49D4), 9999]), ch(B), ch(B), ch([0, 5, 78, 79, 80]); lim = C(0xC5530)
        e = K.machine({**OFF, **OK1, 0x582AC: 0}); e.mmio(0xFFFFF74E, p); R(e, (0x4130, 'f', ba), (0x637C, 'f', t), (0x67EC, 'h', n67), (0x8368, 'b', a1), (0x8369, 'b', a2), (0x97A0, 'b', old)); e.call(0x718C8)
        w = not p and ba >= 8 and t >= lim and n67 >= c(0xC49D4) and (a1 or a2); return K.get(e, 0x97A0, 'b') == ((old if old >= c(0xC47AD, 'b') else old + 1) if w else 0), bool(w)
    trial('EK', '[97A0] = bad passes for P0230, fuel pump relay', 300, p0230)
    # --- F: brake contacts
    LIM = {}
    def cmp_(m, tbl, r5, v):
        q = [int.from_bytes(K.rom[tbl + 4 * i:tbl + 4 * i + 4], 'big') for i in range(14)]; d = [a & 65535 if a >> 16 == 0xFFFF else a for a in q]
        want, other = (3, 1) if r5 else (4, 2); th = C(q[13]); spd = v < th if r5 else v >= th; t = lambda i: m[d[i]]
        L3, L4, L5 = c(q[3]), c(q[4]), c(q[5]); ed = m[0x95C9]
        if t(8) == 1 and t(9) == 1: m[d[2]] = sat(t(2)); m[d[0]] = m[d[1]] = 0
        elif t(9) == 1 and ed == want and t(12) == 1 and spd: m[d[0]] = sat(t(0)); m[d[1]] = m[d[2]] = 0
        elif t(8) == 1 and ed == other and t(12) == 1 and spd: m[d[1]] = sat(t(1)); m[d[0]] = m[d[2]] = 0
        else: m[d[0]] = m[d[1]] = m[d[2]] = 0
        if t(10) == 1 or t(11) == 1:
            if t(10) == 1: m[d[6]] = 0
            if t(11) == 1: m[d[7]] = 0
        elif t(2) == L5: m[0x95C4] = sat8(m[0x95C4])
        elif t(0) == L3: m[d[6]] = sat8(t(6)); m[0x95C4] = 0; m[d[12]] = 0
        elif t(1) == L4: m[d[7]] = sat8(t(7)); m[0x95C4] = 0; m[d[12]] = 0
    def brk(x):
        m = dict(x); v = x[0x65FC]
        if v >= C(0xC23F8): m[0x95C7] = 1
        if v < C(0xC23FC): m[0x95C8] = 1
        for a, last, on, sOn, off, sOff in ((0x5FC4, 0x95CB, 0x95CF, 0x95CD, 0x95D3, 0x95D1), (0x5FC5, 0x95CC, 0x95D0, 0x95CE, 0x95D4, 0x95D2)):
            if m[a] == 1:
                if m[last] == 0: m[on] = 1
                elif m[on] == 1: m[on] = 0; m[sOn] = 1
                m[sOff] = 0
            else:
                if m[last] == 1: m[off] = 1
                elif m[off] == 1: m[off] = 0; m[sOff] = 1
                m[sOn] = 0
        for a, k in ((0x95CF, 1), (0x95D3, 2), (0x95D0, 3), (0x95D4, 4)):
            if m[a] == 1: m[0x95C9] = k; break
        if m[0x95C5] == 1:
            cmp_(m, 0x978A8, 1, v); cmp_(m, 0x978E0, 0, v)
            if any(m[0x95C0 + i] >= c(0xC21BC + i, 'b') for i in range(4)): m[0x24A4] = P(1); m[0x95CA] = 1
            elif m[0x95C4] >= c(0xC21BB, 'b'): m[0x95C6] = 1
        else:
            for a in range(0x95B4, 0x95C0, 2): m[a] = 0
            for a in range(0x95C0, 0x95C5): m[a] = 0
        m[0x95CB], m[0x95CC] = m[0x5FC4], m[0x5FC5]; [m.pop(a) for a in (0x5FC4, 0x5FC5, 0x65FC)]; return m
    BK = {0x5FC4: ('b', B), 0x5FC5: ('b', B), 0x65FC: ('f', [0., C(0xC23FC) - .1, C(0xC23FC), 20., C(0xC23F8), 60.]), 0x95C5: ('b', [1, 1, 1, 0]), 0x24A4: ('h', [P(0)]), 0x95CA: ('b', [0]), 0x95C6: ('b', [0]), 0x95C9: ('b', [0, 1, 2, 3, 4]), **{a: ('b', B) for a in (0x95C7, 0x95C8, 0x95CB, 0x95CC, 0x95CD, 0x95CE, 0x95D1, 0x95D2)}, **{a: ('b', [0, 0, 0, 1]) for a in (0x95CF, 0x95D0, 0x95D3, 0x95D4)}, **{a: n16(c(0xC2230), c(0xC2234), c(0xC2238), c(0xC2232), c(0xC2236), c(0xC223A)) for a in range(0x95B4, 0x95C0, 2)}, **{a: ('b', [0, 1, 6, 7, 8]) for a in range(0x95C0, 0x95C5)}}
    K.fuzz('F1', 0x6CE8A, BK, brk, 3000, text='the whole brake contact check: who is on, edges, how long they agree or differ, how often')
    # --- G: bus, outside pressure, air pump, buttons
    for i, (fn, ad, fl) in enumerate(((0x6D27A, 0x95DA, 0x5E40), (0x6D2DE, 0x95DC, 0x5F58), (0x6D2DE, 0x95DE, 0x5F5A), (0x6D3A8, 0x95E0, 0x5EAE), (0x6D3A8, 0x95E2, 0x5EB0), (0x6D4C0, 0x95E4, 0x5EBC), (0x6D4C0, 0x95E6, 0x5EBE))):
        K.fuzz('G1', fn, {ad: n16(c(0xC4856)), fl: ('b', B), 0x95D9: KB, 0x95D8: ('b', B)}, lambda x, ad=ad, fl=fl: {ad: sat(x[ad]) if x[fl] != 1 and x[0x95D9] == 1 else 0}, 80, stubs={**OFF, 0x582D2: 1}, text=f'[{ad:04X}] = passes without fault [{fl:04X}]')
    K.fuzz('G2', 0x6DA60, {0x960B: ('b', B), 0x9608: n16(63)}, lambda x: {0x9608: sat(x[0x9608]) if x[0x960B] == 1 else 0}, 60, text='[9608] = passes in the present look at the pressure line')
    K.fuzz('G3', 0x6DB80, {0x960B: ('b', B), 0x9610: ('f', (0., 5.)), 0x95F4: ('f', (0., 5.)), 0x95F8: ('f', (0., 5.))}, lambda x: {0x95F4: max(x[0x9610], x[0x95F4]), 0x95F8: min(x[0x9610], x[0x95F8])} if x[0x960B] == 1 else {0x95F4: x[0x9610], 0x95F8: x[0x9610]}, 100, text='[95F4] = highest, [95F8] = lowest voltage of that look')
    def moved(x):
        if x[0x960B] != 1: return {0x960C: 0, 0x9626: 0}
        n = sat(x[0x9626]); hi, lo = max(x[0x6898], x[0x9618]), min(x[0x6898], x[0x961C])
        if n < c(0xC4A48): return {0x960C: x[0x960C], 0x9626: n}
        return {0x960C: 1 if f32(hi - lo) >= C(0xC5604) else x[0x960C], 0x9626: 0}
    K.fuzz('G4', 0x6DBC6, {0x960B: KB, 0x960C: ('b', [0]), 0x9626: n16(c(0xC4A48)), 0x6898: ('f', (600., 800.)), 0x9618: ('f', (600., 900.)), 0x961C: ('f', (500., 800.))}, moved, 300, text='[960C] = 1: outside pressure moved 200 mmHg in one look of [9626] passes')
    K.fuzz('G5', 0x6DE82, {0x960E: KB, 0x9632: ('b', B), 0x8E46: ('b', B), 0x6570: ('f', (700., 900.)), 0x95FC: ('f', [1.]), 0x960F: ('b', [0])}, lambda x: {0x9632: x[0x8E46], **({0x95FC: x[0x6570], 0x960F: 1} if x[0x960E] == 1 and not x[0x9632] and x[0x8E46] == 1 else {0x95FC: 1., 0x960F: 0})}, 100, text='[960F] = 1: the line pressure at the pump start was taken')
    pb = bit(0x85E, 0x3836)
    def runon(x):
        m = dict(x); thr = f32(x[0x95FC] + C(0xC5614)); p = x[0x6570]; b_ = x[pb[0]] & pb[1]
        if x[0x8E46] == 0:
            if m[0x9631] == 1: m[0x9628] = 0; m[0x9633] = 1
            n = m[0x9628] = sat(m[0x9628])
            if n >= c(0xC4A4E): m[0x962E] = 0
            elif n >= c(0xC4A4C):
                if m[0x960E] == 1 and m[0x960F] == 1: m[0x962E] = m[0x962E] or 1
                else: m[0x962E] = 2
        else: m[0x9628] = 65535; m[0x9633] = 0; m[0x962E] = 0
        if m[0x962E] != 2 and m[0x9633] == 1:
            if m[0x962F] == 1 and m[0x962E] == 0 and m[0x960E] == 1 and m[0x960F] == 1:
                if p <= thr and not b_: m[0x960F] = 0
            elif m[0x962E] == 1 and p <= thr and not b_: m[0x962E] = 2; m[0x960F] = 0
        if m[0x960E] == 0: m[0x960F] = 0
        m[0x9631] = x[0x8E46]; m[0x962F] = m[0x962E]; return {a: m[a] for a in (0x9628, 0x962E, 0x962F, 0x9633, 0x960F, 0x9631)}
    K.fuzz('G6', 0x6DEB2, {0x8E46: ('b', [0, 0, 0, 1]), 0x9631: ('b', B), 0x9628: n16(c(0xC4A4C), c(0xC4A4E)), 0x9633: KB, 0x962E: ('b', [0, 1, 2]), 0x962F: ('b', [0, 1, 2]), 0x960E: KB, 0x960F: KB, 0x95FC: ('f', [750.]), 0x6570: ('f', [760., 799., 801., 850.]), pb[0]: ('b', [0, 255])}, runon, 1500, stubs=OFF, text='[9628] = passes since the air pump stopped, [9633] = it ran and stopped, [962E] = 0 wait, 1 judge, 2 over; [962F] = its last value')
    K.fuzz('G7', 0x6E0D4, {0xA75E: KB, 0x8E46: ('b', [0, 0, 0, 1]), 0x8E7E: ('b', [0, 0, 0, 1]), 0x6570: around(C(0xC5618)), 0x9620: n16(c(0xC4A52)), 0x962A: n16(c(0xC4A50)), 0x962C: n16(c(0xC4A50))}, lambda x: (lambda on, hi: {0x962A: sat(x[0x962A]) if on and hi else 0, 0x962C: sat(x[0x962C]) if on and not hi else 0})(x[0xA75E] == 1 and x[0x8E46] == 0 and x[0x8E7E] == 0 and x[0x9620] >= c(0xC4A52), x[0x6570] > C(0xC5618)), 400, stubs=OFF, text='[962A] [962C] = passes after key-off with the pump line over and under 850 mmHg')
    BT = ((0x5FC2, 0x9636), (0x5FC3, 0x9638), (0x5FC1, 0x963A), (0x5FD6, 0x963C), (0x5FD5, 0x963E))
    def butt(x):
        o = {a: 0 for _, a in BT}; o[0x9640] = 0; o[0x9635] = 0; o[0x9642] = 0; o[0x24E4] = P(0)
        if x[0x9634] != 1: return o
        if not any(x[s] == 1 for s, _ in BT):
            if x[0x9640] >= c(0xC222C): o[0x9635] = 1; o[0x9640] = x[0x9640]
            else: o[0x9640] = sat(x[0x9640])
            return o
        for s, a in BT:
            if x[s] == 1:
                if x[a] >= c(0xC222E): o[a] = x[a]; o[0x9642] = 1; o[0x24E4] = P(1)
                else: o[a] = sat(x[a])
        return o
    K.fuzz('G8', 0x6E2C6, {0x9634: KB, 0x9635: ('b', [0]), 0x9642: ('b', [0]), 0x24E4: ('h', [P(0)]), 0x9640: n16(c(0xC222C)), **{s: ('b', [0, 0, 0, 1]) for s, _ in BT}, **{a: n16(c(0xC222E)) for _, a in BT}}, butt, 800, text='[9636] to [963E] = passes each cruise button has been held, [9640] = passes with none held, [9635] = 1: that was long enough to call them good')
    # --- H: cam rest position, crank, air valve lines, tank pressure
    def begin():
        a, b_ = ri(0, 1), ri(0, 1); e = K.machine(); R(e, (0x65BF, 'b', a), (0x65C0, 'b', b_)); e.call(0x6E79C); return g(e, 'f', 0x9654, 0x9664, 0x9674) == [10000., 100., 100.] and g(e, 'b', 0x969C, 0x969D) == [a, b_], (a, b_)
    trial('H1', '[9654] = lowest rpm (starts at 10000), [9664] [9674] = lowest cam angle of each side (start at 100)', 20, begin)
    def learn(x):
        if x[0x8F15] == 90: return {}
        go = x[0x967B] == 1 and ((x[0x9680] == 1 and x[0x9685] == 1) or x[0x24F0] >> 8 == 0) and x[0x9678] < c(0xC49D2)
        return {0x9654: min(x[0x9654], x[0x6624]), 0x9664: min(x[0x9664], x[0x965C]), 0x9674: min(x[0x9674], x[0x966C])} if go else {0x9654: 10000., 0x9664: 100., 0x9674: 100.}
    K.fuzz('H2', 0x6EDC6, {0x8F15: ('b', [0, 0, 0, 90]), 0x967B: KB, 0x9680: KB, 0x9685: KB, 0x24F0: ('h', [P(0), P(1)]), 0x9678: n16(c(0xC49D2), 5), 0x6624: ('f', (600., 1000.)), 0x965C: ('f', (0., 60.)), 0x966C: ('f', (0., 60.)), 0x9654: ('f', (600., 1000.)), 0x9664: ('f', (0., 60.)), 0x9674: ('f', (0., 60.)), 0x9660: ('f', [30.]), 0x9670: ('f', [30.]), 0x9650: ('f', [700.])}, learn, 800, text='[9654] [9664] [9674] = lowest rpm and lowest cam angles while the rest position is learned')
    K.fuzz('H3', 0x6E8E0, {0x9688: n16(50), 0x968A: n16(50), 0x65BF: ('b', B), 0x65C0: ('b', B), 0x969C: ('b', B), 0x969D: ('b', B)}, lambda x: {0x9688: sat(x[0x9688]) if x[0x65BF] == x[0x969C] else 0, 0x968A: sat(x[0x968A]) if x[0x65C0] == x[0x969D] else 0, 0x969C: x[0x65BF], 0x969D: x[0x65C0]}, 200, stubs={0x584C8: 0}, text='[9688] [968A] = passes since switch [65BF] and the neutral switch last changed')
    for w, tb, (ln, lag_, far, ok_, cn) in (('H4', 0x97918, (0x24E8, 0x965C, 0x967E, 0x967F, 0x9690)), ('H5', 0x97954, (0x24EC, 0x966C, 0x9683, 0x9684, 0x9696))):
        def learned(x, ln=ln, lag_=lag_, far=far, ok_=ok_, cn=cn):
            d = abs((x[ln] >> 16) * lng(0x6ECCC) - x[lag_]); o = {far: x[far], ok_: x[ok_]}
            if x[0x967C] == 1:
                if d > C(0xC5514):
                    if x[cn] >= c(0xC49CC): o[far] = 1
                else: o[ok_] = 1
            return o
        K.fuzz(w, 0x6EBBE, {ln: ('w', [pair(int(20 / lng(0x6ECCC)))]), lag_: ('f', [20., 11.4, 11.6, 28.4, 28.6, 50.]), 0x967C: KB, cn: n16(c(0xC49CC)), far: ('b', [0, 0, 1]), ok_: ('b', [0, 0, 1])}, learned, 500, regs={4: tb, 5: 0x97990}, text=f'[{far:04X}] = 1: this cam has rested over 8.5 degrees from its learned place too long; [{ok_:04X}] = 1: it was seen in place')
    for w, tb, s7, (ang, lo, hi, n1, n2, bad_, ok_) in (('H6', 0x97918, 0, (0x9154, 0xC5518, 0xC551C, 0x9692, 0x9694, 0x9681, 0x9682)), ('H7', 0x97954, 1, (0x9158, 0xC5520, 0xC5524, 0x9698, 0x969A, 0x9686, 0x9687))):
        def window(x, ang=ang, lo=lo, hi=hi, n1=n1, n2=n2, bad_=bad_, ok_=ok_):
            o = {bad_: x[bad_], ok_: x[ok_]}
            if x[0x967D] == 1:
                out = x[ang] < C(lo) or x[ang] > C(hi)
                if out and x[n1] >= c(0xC49CE): o[bad_] = 1
                if not out and x[n2] >= c(0xC49D0): o[ok_] = 1
            return o
        K.fuzz(w, 0x6EC64, {ang: around(C(lo), C(hi)), 0x967D: KB, n1: n16(c(0xC49CE)), n2: n16(c(0xC49D0)), bad_: ('b', [0, 0, 1]), ok_: ('b', [0, 0, 1])}, window, 600, regs={4: tb, 5: 0x97990, 6: 0, 7: s7}, text=f'[{bad_:04X}] = 1: cam angle outside its allowed window too long, [{ok_:04X}] = 1: inside it long enough')
    def verdict():
        tb, q = ch([(0x97918, (0x967E, 0x9681, 0x967F, 0x9682)), (0x97954, (0x9683, 0x9686, 0x9684, 0x9687))]); v = [ch(B) for _ in q]; e = K.machine(OFF); R(e, *[(a, 'b', x) for a, x in zip(q, v)]); e.call(0x6ED64, regs={4: tb, 5: 117}); bad = v[0] or v[1]; w = [0] * 4 if bad or (v[2] and v[3]) else v
        return g(e, 'b', *q) == w, (bool(bad), v[2] and v[3])
    trial('H8', 'the verdict of each cam clears its four answers', 100, verdict)
    for st in B:
        K.fuzz('H9', 0x6EFE4, {0x65C2: KB, 0x4130: around(C(0xD8B14)), 0x96A2: KB, 0x96A1: n8(c(0xD8A3F, 'b'))}, lambda x, st=st: {0x96A2: 1, 0x96A1: x[0x96A1] if x[0x96A2] == 0 else 0 if x[0x4130] < C(0xD8B14) or st or x[0x65C2] != 1 else x[0x96A1] if x[0x96A1] >= c(0xD8A3F, 'b') else sat8(x[0x96A1])}, 200, stubs={**OFF, 0x584BE: 1, 0x582D2: 1, 0x7CDC: st}, text=f'crank pulse seen = {st}: [96A1] = passes the starter was asked for with no crank pulse (P0335)')
    K.fuzz('HA', 0x6F114, {0x96A4: KB, 0x96A5: KB, 0x96A7: KB, 0x41D0: ('b', [0, 1, 2, 2]), 0x96A6: n8(c(0xD8A40, 'b'))}, lambda x: {0x96A6: 0, 0x96A7: 0} if x[0x96A4] != 1 or x[0x96A5] != 1 else {0x96A7: 1, 0x96A6: x[0x96A6]} if x[0x96A7] == 0 else {0x96A7: 1, 0x96A6: 0 if x[0x41D0] != 2 else x[0x96A6] if x[0x96A6] >= c(0xD8A40, 'b') else sat8(x[0x96A6])}, 400, stubs=OFF, text='[96A6] = wrong crank revolutions in a row (P0336), [96A7] = first revolution passed over')
    def line():
        p, cm, old = ch([0, 64]), ch([0, 1, 1, 2]), ch([0, 3, 30]); e = K.machine({**OFF, **OK1}); e.mmio(0xFFFFF754, p); R(e, (0x97F4, 'b', cm), (0x97F3, 'b', 0), (0x96AF, 'b', old)); e.call(0x6F322); r = K.get(e, 0x96AF, 'b'); w = p and cm == 1; return r in ((old + 1, old) if w else (0,)), bool(w)
    trial('HB', '[96AF] = bad passes for the second air valve line high (record 123)', 80, line)
    def hist():
        e = K.machine(); R(e, (0x7E68, 'f', 4.), (0x96EC, 'h', 5)); e.call(0x6F504); return K.get(e, 0x96E8, 'w') == 0x7FFFFFFF and K.get(e, 0x96EC, 'h') == 65535, ri(0, 1)
    trial('HC', 'at the start [96E8] and [96EC] count as long enough', 10, hist)
    K.fuzz('HD', 0x6F5C2, {0x7E58: ('b', [0, 0, 0, 1]), 0x7E60: ('b', [0, 0, 0, 1]), 0x7E68: ('f', [5., 5.01, 9.]), 0x96BC: ('f', [5.]), 0x96EC: n16(50), 0x96E8: ('w', [0, 5, 0x7FFFFFFF])}, lambda x: {0x96EC: ('h', sat(x[0x96EC]) if x[0x7E58] == 0 and x[0x7E60] == 0 else 0), 0x96E8: ('w', min(x[0x96E8] + 1, 0x7FFFFFFF) if abs(x[0x7E68] - x[0x96BC]) <= C(0xC577C) else 0), 0x96BC: ('f', x[0x7E68])}, 300, stubs={0x584C8: 0}, text='[96E8] = passes since the tank pressure last jumped, [96EC] = passes since a tank valve was last worked')
    jb = bit(3082, 0x3B06)
    def jump(x):
        n = x[0x24F4] >> 8; k = 0
        if x[0x96B9] == 1: k = sat8(x[0x96B8]) if abs(x[0x96B4] - x[0x7E68]) > tab(0xABBBC, x[0x65FC]) else 0
        if x[0x96B9] == 1 and k >= c(0xC47C9, 'b'): n = sat8(n)
        return {0x96B8: ('b', k), 0x24F4: ('h', P(n))}
    K.fuzz('HE', 0x6F6E2, {0x96B9: KB, 0x96B8: n8(c(0xC47C9, 'b')), 0x96B4: ('f', [20.]), 0x7E68: ('f', [20., 13., 10., 7., 30.]), 0x65FC: ('f', (0., 120.)), 0x24F4: ('h', [P(0), P(1), P(5), P(255)]), 0x24F6: ('h', [P(0)]), jb[0]: ('b', [0, 255])}, jump, 500, stubs=OFF, text='[96B8] = bad passes in a row for P1449, [24F4] = kept: bad answers so far')
    def p451(x):
        o = {0x96FC: x[0x96FC], 0x96FE: x[0x96FE], 0x9700: x[0x9700], 0x9701: x[0x9701]}
        if x[0x96F4] != 1: o[0x96FC] = o[0x96FE] = 0; return o
        if abs(x[0x7E64] - x[0x96F0]) < C(0xC5778):
            if x[0x96FE] >= c(0xC4AFA): o[0x9701] = 1
            o[0x96FE], o[0x96FC] = sat(x[0x96FE]), 0
        else:
            if x[0x96FC] >= c(0xC4AFA): o[0x9700] = 1
            o[0x96FC], o[0x96FE] = sat(x[0x96FC]), 0
        return o
    K.fuzz('HF', 0x6FA10, {0x96F4: KB, 0x7E64: around(C(0xC5778), 2 * C(0xC5778)), 0x96F0: ('f', [C(0xC5778)]), 0x96FC: n16(c(0xC4AFA)), 0x96FE: n16(c(0xC4AFA)), 0x9700: ('b', [0, 0, 1]), 0x9701: ('b', [0, 0, 1])}, p451, 500, text='[96FC] [96FE] = passes the tank pressure reading was far from / near its key-on mean (P0451); [9700] = 1 far long enough, [9701] = 1 near long enough')
    def mean20(x):
        n, done = x[0x2500] >> 8, x[0x2502] >> 8
        if x[0x8E98]: return {0x2500: P(0)}
        return {0x2500: P(sat8(n)) if x[0x65AE] == 0 and n < c(0xC47C8, 'b') and not done else P(n)}
    K.fuzz('HG', 0x6F968, {0x2500: ('h', [P(0), P(1), P(19), P(20), P(21)]), 0x2502: ('h', [P(0), P(0), P(1)]), 0x8E98: ('b', [0, 0, 0, 1]), 0x65AE: ('b', B), 0x42FC: ('f', [30.]), 0x24F8: ('f', [60.])}, mean20, 200, text='[2500] = kept: readings in the key-on tank pressure mean, 20 wanted')
    # --- I: throttle motor supply, fault map, fuel level, vapour, mixture, cam valves
    sel = lambda *a: ('b', [0, 0, 0, 1])
    K.fuzz('I1', 0x6FC8A, {a: sel() for a in (0x30B0, 0x30B4, 0x30B6, 0x30B8, 0x30BA, 0xAB8A, 0xAB8B, 0xAB9E, 0xAB9F, 0xAB78)}, lambda x: (lambda m1, m2, p1, p2: {0x9730: int(p1), 0x9731: int(p2), 0x9732: int((m1 or p1) and (m2 or p2) or x[0xAB78] == 1)})(x[0x30B4] or x[0x30B6] or x[0x30B0], x[0x30B8] or x[0x30BA] or x[0x30B0], x[0xAB8A] or x[0xAB8B], x[0xAB9E] or x[0xAB9F]), 600, text='[9730] [9731] = the first and second position sensor has a second-computer fault, [9732] = 1: both position sensors are bad')
    def supply(x):
        s = up(x[0x6598], C(0xD6384), C(0xD6380), x[0x9750]); return {0x9750: ('b', s), 0x974C: ('h', sat(x[0x974C]) if x[0x65A9] == 1 and x[0x8CA8] == 1 and s == 0 else 0), 0x974E: ('h', sat(x[0x974E]) if x[0x65A9] == 0 and x[0x8CA8] == 0 and s == 1 else 0)}
    K.fuzz('I2', 0x70188, {0x6598: around(C(0xD6384), C(0xD6380)), 0x9750: ('b', B), 0x65A9: KB, 0x8CA8: KB, 0x974C: n16(c(0xD61F6)), 0x974E: n16(c(0xD61F8))}, supply, 400, text='[9750] = throttle motor supply present; [974C] = passes it was missing while it should be on')
    K.fuzz('I2b', 0x70188, {0x6598: around(C(0xD6384), C(0xD6380)), 0x9750: ('b', B), 0x65A9: ('b', [0, 0, 1]), 0x8CA8: ('b', [0, 0, 1]), 0x974C: n16(c(0xD61F6)), 0x974E: n16(c(0xD61F8))}, supply, 400, text='[974E] = passes the supply was still there while it should be off')
    mp = [[K.cal('w', 0x63848 + 4 * (8 * i + j)) & 65535 for j in range(8)] for i in range(8)]; wd = [K.cal('w', 0x63828 + 4 * i) & 65535 for i in range(8)]; allp = sorted({a for r in mp for a in r} - {0x251C})
    def fmap():
        e = K.machine({0x2C0A2: 0}); on = set(random.sample(allp, ch([0, 1, 2, 4]))); old = [ri(0, 255) & ri(0, 255) if ri(0, 1) else 0 for _ in wd]; R(e, *[(a, 'b', 0) for a in allp], *[(a, 'b', 1) for a in on], *[(a, 'h', P(v)) for a, v in zip(wd, old)], (0x6C4C, 'b', 0), (0x6C4D, 'b', 0), (0x977D, 'b', 7)); e.call(0x70F9C)
        w = [P(o | sum(0x80 >> j for j in range(8) if mp[i][j] in on)) for i, o in enumerate(old)]; last = [0x80 | i * 8 | (7 - j) for i in range(3, 7) for j in range(8) if mp[i][j] in on]
        return g(e, 'h', *wd) == w and K.get(e, 0x977D, 'b') == (last[-1] if last else 7), (len(on), bool(last))
    trial('I3', '[250C] to [251A] = one bit for each self-test fault ever seen; [977D] = number of the last one in groups 3 to 6 (128 + 8 x group + bit)', 150, fmap)
    def wipe(fn, kind, val, *cells):
        def one(): e = K.machine(); R(e, *[(a, kind, 77) for a in cells]); e.call(fn); return g(e, kind, *cells) == [val] * len(cells), ri(0, 1)
        return one
    trial('I4', '0x07069C empties the kept fault map', 5, wipe(0x7069C, 'h', P(0), *wd))
    K.fuzz('I5', 0x7153E, {0x65FC: ('f', (0., 200.)), 0x9788: ('f', (0., 5e4))}, lambda x: {0x9784: ('f', f32(f32(f32(x[0x65FC] * 1000) / 3600) * lng(0x71700)))}, 100, text='[9784] = metres driven in the last 10.24 s')
    cb = [bit(302, 0xADAC)]
    def drives(x):
        n, d = x[0x2538] >> 16, x[0x253C] >> 16; o = {0x978E: x[0x978E], 0x978F: x[0x978F]}
        if not x[cb[0][0]] & cb[0][1] and x[0xA5A3] == 0 and x[0x978E] == 0: o[0x978E] = 1; n = sat(n)
        if x[0xA59D] == 1 and x[0x2530] >= C(0xC4E74) and x[0x978F] == 0: o[0x978F] = 1; d = sat(d)
        return {**{k: ('b', v) for k, v in o.items()}, 0x2538: ('w', pair(n)), 0x253C: ('w', pair(d))}
    K.fuzz('I6', 0x71564, {0x2538: ('w', [pair(0), pair(7), pair(65535)]), 0x253C: ('w', [pair(0), pair(9)]), 0xA5A3: ('b', B), 0xA59D: KB, 0x2530: around(C(0xC4E74)), 0x978E: ('b', [0, 0, 1]), 0x978F: ('b', [0, 0, 1]), cb[0][0]: ('b', [0, 255])}, drives, 300, stubs={0x582D2: 1}, text='[978E] = this drive counted in the first P0461 count, [978F] = counted in the second')
    def ratio():
        n, d = ch([0, 3, 50, 900]), ch([0, 1, 9, 60, 1000]); e = K.machine(); R(e, (0x2538, 'w', pair(n)), (0x253C, 'w', pair(d))); e.call(0x71624); return abs(K.get(e, 0x978C, 'h') - (min(n / d * 8192, 65535) if d else 65535)) <= 1, (bool(d), n)
    trial('I7', '[978C] = the two P0461 drive counts as a ratio for the scan tool, 8192 = 1.00', 60, ratio)
    def calls(x):
        b_, a = x[0xAF3D], x[0x9795]; return {0x9798: ('h', 0 if a == 1 or b_ == 0 and False else sat(x[0x9798]) if b_ == 0 else 0), 0x979A: ('h', 0 if a != 1 else sat(x[0x979A]) if b_ == 0 else 0)}
    K.fuzz('I8', 0x717EC, {0xAF3D: ('b', B), 0x9795: ('b', B), 0x9798: n16(c(0xC483A)), 0x979A: n16(c(0xC4838)), 0x2540: ('h', [P(0), P(1)])}, calls, 300, text='[9798] [979A] = calls with the program step count right / wrong (P0607)')
    for st in (0, 7, 24):
        K.fuzz('I9', 0x717B2, {0x979D: ('b', [0, 6, 7, 24, 25, 255])}, lambda x, st=st: {0x979D: sat8(x[0x979D]) if x[0x979D] == st else 255}, 30, regs={4: st}, text=f'step {st}: [979D] = program steps done in the right order')
    K.fuzz('IA', 0x717DA, {0x979D: ('b', [0, 24, 25, 26, 255])}, lambda x: {0x9795: int(x[0x979D] != 25), 0x979D: 0}, 30, text='[979D] must be 25 at the end of the round')
    def pause(x):
        on = x[0x97B4] >= x[0x97A4] or x[0x97A8] > x[0x97B4]
        on = on and C(0xC50B8) <= x[0x6350] < C(0xC50BC) and x[0x6364] < C(0xCC020) and x[0x6624] >= C(0xC50C0) and x[0x63F8] >= C(0xC50C4); return {0x97CA: 0 if not on else x[0x97CA] if x[0x97CA] >= c(0xC478B, 'b') else sat8(x[0x97CA])}
    K.fuzz('IB', 0x724C8, {0x97A4: ('f', [1.2]), 0x97A8: ('f', [.8]), 0x97B4: ('f', [.7, .8, 1., 1.19, 1.2, 1.3]), 0x6350: ('f', [C(0xC50B8) - 1, 85., 85., 85., C(0xC50BC) + 1]), 0x6364: ('f', [20., 20., C(0xCC020)]), 0x6624: ('f', [C(0xC50C0) - 1, 2000., 2000.]), 0x63F8: ('f', [C(0xC50C4) * .9, 1., 1.]), 0x97CA: n8(c(0xC478B, 'b')), 0x97AC: ('h', [0, 5])}, pause, 600, stubs={0x584DC: 1}, text='[97CA] = passes the fuel correction has been outside its limits with the vapour valve free to work; 40 passes close the valve')
    K.fuzz('IC', 0x71D14, {0x69F0: ('f', [0., 0., 3.]), 0x97C9: n8(5), 0x97BA: KB, 0x7D68: ('f', [0.]), 0x6A22: ('h', [0, 9999])}, lambda x: {0x97CB: int(x[0x69F0] != 0), 0x97C9: sat8(x[0x97C9]) if x[0x69F0] else 0}, 100, text='[97CB] = vapour valve on, [97C9] its passes')
    for md in (0, 1, 2):
        K.fuzz('ID', 0x71B58, {0x6350: around(C(0xC5098)), 0x63FC: around(C(0xC509C), -C(0xC509C)), 0x6254: ('b', B), 0x63F8: ('f', (.1, .5)), 0x6624: ('f', (600., 6000.)), 0x97C8: n8(c(0xCBBE6, 'b')), 0x7884: ('b', B), 0x7883: ('b', B)}, lambda x, md=md: {0x97E4: int(md in (1, 2) or (x[0x6350] >= C(0xC5098) and abs(x[0x63FC]) < C(0xC509C) and ((x[0x6254] == 0 and x[0x63F8] > tab(0xAB558, x[0x6624])) or (x[0x6254] == 1 and x[0x97C8] >= c(0xCBBE6, 'b')))))}, 300, stubs={0x582AC: md, 0x582D2: 0, 0x584BE: 0}, text=f'mode {md}: [97E4] = 1: warm, load steady and high enough (or idling long enough) for the mixture codes')
    trial('IE', '0x0719E8 empties the mixture counts', 5, wipe(0x719E8, 'b', 0, *range(0x97E0, 0x97E7), 0x97DC, 0x97DD, *range(0x97C8, 0x97CC)))
    def mix(al, lim, cn, fn):
        def f(x):
            bad = x[0x97B4] >= x[lim] if fn == 0x71F48 else x[lim] > x[0x97B4]; q = c(0xC4783 if fn == 0x71F48 else 0xC4787, 'b')
            if x[0x97CC]: return {cn: 0}
            return {cn: 0 if x[al] != 1 or not bad else 1 if x[cn] >= q else sat8(x[cn])}
        return f
    for w, fn, al, lim, cn, tot, t in (('IF', 0x71F48, 0x97BB, 0x97A4, 0x97DC, 0x97B8, 'lean'), ('IG', 0x72108, 0x97BC, 0x97A8, 0x97DD, 0x97B9, 'rich')):
        K.fuzz(w, fn, {al: KB, lim: ('f', [1.]), 0x97B4: ('f', [.9, .999, 1., 1.001, 1.1]), 0x97CC: ('b', [0, 0, 0, 1]), cn: n8(39), tot: n8(5), 0x97DE: n8(39), 0x97DF: n8(39)}, mix(al, lim, cn, fn), 300, text=f'[{cn:04X}] = passes the fuel correction has been past its {t} limit; every 39 of them make one {t} count')
    for w, fn, al, n1, n2, lev_, k, t in (('IH', 0x72066, 0x97BB, 0x97E0, 0x97E1, 0xC50AC, 0xC4786, 'lean'), ('II', 0x72272, 0x97BC, 0x97E2, 0x97E3, 0xC50B0, 0xC478A, 'rich')):
        K.fuzz(w, fn, {al: KB, 0x97BD: KB, 0x97B4: around(C(lev_)), n1: n8(c(k, 'b')), n2: n8(c(k, 'b')), 0x97B8: ('b', [3]), 0x97B9: ('b', [3])}, lambda x, al=al, n1=n1, n2=n2, lev_=lev_, t=t: (lambda on: {n1: sat8(x[n1]) if on else 0, n2: sat8(x[n2]) if on and x[0x97BD] == 1 else 0})(x[al] == 1 and (x[0x97B4] < C(lev_) if t == 'lean' else x[0x97B4] >= C(lev_))), 300, stubs=OFF, text=f'[{n1:04X}] = passes the correction has been back inside its {t} limit, [{n2:04X}] = the same under the conditions kept with the code')
    for w, fn, al, tot, k, o_, t in (('IJ', 0x7200C, 0x97BB, 0x97B8, (0xC4784, 0xC4785), 0x97E5, 'P0171'), ('IK', 0x72218, 0x97BC, 0x97B9, (0xC4788, 0xC4789), 0x97E6, 'P0172')):
        K.fuzz(w, fn, {al: KB, tot: n8(5), 0x637C: around(C(0xD88FC))}, lambda x, al=al, tot=tot, k=k, o_=o_: {o_: int(x[al] == 1 and x[tot] >= (c(k[x[0x637C] < C(0xD88FC)], 'b') if k else 5))}, 300, stubs=OFF, text=f'[{o_:04X}] = 1 on a pass that reports {t}')
    def duty(a, b_, n1, n2):
        def f(x):
            d = abs(x[b_[1]] - x[b_[0]])
            if x[a] >= C(0xD8B2C) and x[b_[0]] < C(0xD8B30): return {n1: x[n1] if x[n1] >= c(0xD8A55, 'b') else sat8(x[n1]), n2: 0}
            if d < C(0xD8B34) and x[b_[1]] >= C(0xD8B38): return {n1: 0, n2: x[n2] if x[n2] >= c(0xD8A56, 'b') else sat8(x[n2])}
            return {n1: 0, n2: 0}
        return f
    for w, a, b_, n1, n2 in (('IL', 0x91CC, (0x92F0, 0x9300), 0x97E8, 0x97E9), ('IM', 0x91D0, (0x92F4, 0x9304), 0x97EA, 0x97EB)):
        K.fuzz(w, 0x7267E, {a: around(C(0xD8B2C)), b_[0]: ('f', [C(0xD8B30) * .9, C(0xD8B30), C(0xD8B38), C(0xD8B38) + .02]), b_[1]: ('f', [C(0xD8B38) * .98, C(0xD8B38), C(0xD8B38) + .03, 1.5]), n1: n8(c(0xD8A55, 'b')), n2: n8(c(0xD8A56, 'b'))}, duty(a, b_, n1, n2), 500, stubs={**OFF, **OK1}, text=f'[{n1:04X}] = passes this cam valve took almost no current at full duty, [{n2:04X}] = passes its current matched what was asked')
    def duty2(a, b_, n1, n2):
        def f(x):
            d = abs(x[b_[1]] - x[b_[0]])
            if x[a] < C(0xD8B3C) and x[b_[0]] >= C(0xD8B40): return {n1: x[n1] if x[n1] >= c(0xD8A55, 'b') else sat8(x[n1]), n2: 0}
            if d < C(0xD8B34): return {n1: 0, n2: x[n2] if x[n2] >= c(0xD8A56, 'b') else sat8(x[n2])}
            return {n1: 0, n2: 0}
        return f
    for w, a, b_, n1, n2 in (('IN', 0x91CC, (0x92F0, 0x9300), 0x97EC, 0x97ED), ('IO', 0x91D0, (0x92F4, 0x9304), 0x97EE, 0x97EF)):
        K.fuzz(w, 0x727F0, {a: around(C(0xD8B3C)), b_[0]: around(C(0xD8B40)), b_[1]: around(C(0xD8B40)), n1: n8(c(0xD8A55, 'b')), n2: n8(c(0xD8A56, 'b'))}, duty2(a, b_, n1, n2), 500, stubs={**OFF, **OK1}, text=f'[{n1:04X}] = passes this cam valve took current at almost no duty, [{n2:04X}] = passes its current matched what was asked')
    # --- J: catalyst test P0420
    def task():
        e = K.machine({0x582AC: 0, 0x734E6: 0}); v, w, m, n = ch(B), ch(B), ch(B), ch([0, 5, 65535]); K.get(e, 0x7913, 'b'); e.stub(0x7396E, fn=lambda q: None); R(e, (0x7913, 'b', v), (0x984D, 'b', m), (0x98DC, 'h', n), (0x98EE, 'b', w), (0x98F1, 'b', 1 - m)); e.call(0x733DE)
        return g(e, 'b', 0x98ED, 0x98EE, 0x98F1) == [v, v, m] and K.get(e, 0x98DC, 'h') == (sat(n) if m else 0), (v, m)
    trial('J1', '[98ED] = rear sensor trim allowed now ([7913]), [98EE] = the same last pass, [98F1] = [984D] last pass, [98DC] = passes in a row the catalyst test has been measuring', 100, task)
    def pick(x):
        o = {0x98F2: x[0x98F2], 0x9824: x[0x9824], 0x989A: 0, 0x989B: 0}
        if x[0xA48A] < c(0xC487A): o[0x98F2] = 1
        if x[0x984B] == 1 and x[0x94B0] == 1 and (o[0x98F2] == 1 or x[0x984E] == 1):
            v = f32(f32(x[0x9820] * tab(0xAB484, x[0x9834])) * x[0x93E0]); w = v
            if o[0x98F2] != 1: n = f32(x[0x9846] * 32.); w = f32(v + rom(0xBE628, None, f32(v * f32(C(0xC4EE4) * n)), tab(0xAB4C0, n)).fr(0))
            o[0x9824] = v; o[0x9828] = w; o[0x2598] = ('h', P(0))
        else: o[0x9828] = x[0x9828]; o[0x2598] = ('h', x[0x2598])
        return o
    HK = {a: 0 for a in (0x73A74, 0x73BF0, 0x73EE8, 0x73F26, 0x73FC4, 0x74054, 0x7411E, 0x742C4, 0x74208, 0x744B2)}
    def num():
        x = {0x98F2: 0, 0xA48A: ch([20, 37, 38, 39, 65535]), 0x984B: ch([0, 1, 1]), 0x94B0: ch([0, 1, 1]), 0x984E: ch(B), 0x9820: u(0, 3), 0x9834: u(5, 60), 0x93E0: u(.5, 1.5), 0x9846: ri(0, 200), 0x9824: 7., 0x9828: 8., 0x2598: P(ch(B))}; kd = {0xA48A: 'h', 0x9846: 'h', 0x2598: 'h', 0x98F2: 'b', 0x984B: 'b', 0x94B0: 'b', 0x984E: 'b'}; x = {a: f32(v) if a not in kd else v for a, v in x.items()}
        e = K.machine({**HK, 0xBEA40: 0}); R(e, *[(a, kd.get(a, 'f'), v) for a, v in x.items()]); e.call(0x734E6); w = pick(x)
        ok = all(near(K.get(e, a, 'f'), w[a], .003) for a in (0x9824, 0x9828)) and K.get(e, 0x2598, 'h') == w[0x2598][1] and g(e, 'b', 0x98F2, 0x989A, 0x989B) == [w[0x98F2], 0, 0]; return ok, (w[0x98F2], w[0x9824] != 7)
    trial('J2', '[98F2] = 1: the rear sensor falls fast enough, no correction; [9824] = catalyst number, [9828] = the number with the slow-sensor correction; [2598] = kept: 1 = no number yet', 400, num)
    def again():
        e = K.machine(HK); r = ch(B); e.stub(0x74208, fn=lambda q: K.put(q, 0x989A, 'b', r)); CL = (0x983C, 0x983E, 0x9840, 0x9842); R(e, *[(a, 'h', 44) for a in CL], (0xA48A, 'h', 99)); e.call(0x734E6); return g(e, 'h', *CL) == [0 if r else 44] * 4, r
    trial('J3', '[989A] = 1 throws the sums and the counts [983E] [9840] [9842] away', 20, again)
    def ready(x):
        fl = C(0xC4EDC) <= x[0x9834] < C(0xC4EE0); o = {0x989A: x[0x989A], 0x989B: 0}
        if x[0x989A] == 0:
            if x[0x983C] >= x[0x9894] and (x[0x980C] < x[0x9888] or not fl): o = {0x989A: 1, 0x989B: 1}
            elif x[0x980C] >= x[0x988C] and x[0x984B] == 0: o = {0x989A: 0 if fl else 1, 0x989B: 1}
        return o
    K.fuzz('J4', 0x74208, {0x989A: ('b', [0, 0, 0, 1]), 0x989B: ('b', [0]), 0x983C: n16(313), 0x9894: ('h', [313]), 0x980C: ('f', [.1, .3, .33, .5, .9]), 0x9888: ('f', [.325]), 0x988C: ('f', [.5]), 0x9834: around(C(0xC4EDC), C(0xC4EE0)), 0x984B: ('b', [0, 0, 1]), 0x9814: ('f', [.3]), 0x9820: ('f', [0.])}, ready, 800, stubs={0x582AC: 0, 0x74770: 0}, regs={4: 0xFFFF9820, 5: 0x97D14, 6: 0x97D3C}, text='[989A] = 1: front swing too small or air flow wrong, start over; [989B] = 1: this pass ended the measurement')
    K.fuzz('J5', 0x73A74, {0x6350: ('f', [85.]), 0x682C: ('f', (-30., 110.)), 0xA484: around(C(0xC4E8C), C(0xC4E8C) - C(0xC4E90)), 0x989D: ('b', B)}, lambda x: {0x9898: ('h', word(0xAB464, x[0x682C])), 0x989D: up(x[0xA484], C(0xC4E8C), f32(C(0xC4E8C) - C(0xC4E90)), x[0x989D])}, 200, stubs={0x582D2: 0, 0x584D2: 0}, regs={4: 0x97D3C, 5: 70, 6: 77}, text='[9898] = time since the start before the catalyst test may begin, by coolant at start; [989D] = 1: exhaust hot enough')
    K.fuzz('J6', 0x745FE, {0x6540: ('f', [1., 1.05, 1.1, 1.11, .9, .89, .7]), 0x77C8: ('f', [1.]), 0x98E5: n8(31)}, lambda x: {0x98E5: sat8(x[0x98E5]) if abs(f32(x[0x6540] - x[0x77C8])) < C(0xC4F08) else 0}, 200, text='[98E5] = passes in a row lambda has been near its target')
    db = bit(582, 0xADAC)
    def cnts(x):
        n, d = x[0x2590] >> 16, x[0x2594] >> 16; a, b_ = x[0x9885], x[0x9886]
        if not x[db[0]] & db[1] and x[0xA5A3] == 0 and a == 0: a = 1; n = sat(n)
        if x[0xA59D] == 1 and b_ == 0: b_ = 1; d = sat(d)
        return {0x9885: a, 0x9886: b_, 0x2590: ('w', pair(n)), 0x2594: ('w', pair(d))}
    K.fuzz('J7', 0x74850, {0xA59D: KB, 0xA5A3: ('b', B), 0x9885: ('b', [0, 0, 1]), 0x9886: ('b', [0, 0, 1]), 0x2590: ('w', [pair(0), pair(8), pair(65535)]), 0x2594: ('w', [pair(0), pair(9)]), db[0]: ('b', [0, 255])}, cnts, 300, stubs={0x582D2: 1}, text='[9885] = this drive counted as tested, [9886] = counted as a drive the test could have run')
    def swept():
        e = K.machine(OFF); r = ch(B); CL = (0x983C, 0x983E, 0x9840, 0x9842); R(e, *[(a, 'h', 44) for a in CL], (0x9824, 'f', 3.), (0x9828, 'f', 4.), (0x9884, 'b', r), (0x9850, 'f', 7.94)); e.call(0x744B2); return g(e, 'h', *CL) == [0 if r else 44] * 4 and g(e, 'f', 0x9824, 0x9828) == [3., 4.], r
    trial('J8', 'after the verdict the counts go back to 0; [9824] [9828] keep their last value', 20, swept)
    trial('J9', '[98E7] to [98EA] start at 0', 5, wipe(0x73244, 'b', 0, 0x98E7, 0x98E8, 0x98E9, 0x98EA))
    def bands(x):
        v, a, b_ = x[0x98D4], x[0x98E7], 0
        if x[0x7C9D] == 0 or x[0x984E] != 0 or x[0x98D0] < C(0xC5350): return {0x98E7: 0, 0x98E8: 0}
        if v >= C(0xC5350): a = b_ = 0xC0
        elif v >= C(0xC5354): b_ = 0xC0
        elif v >= C(0xC535C): b_ = 0x80
        elif v >= C(0xC5358): b_ = 0x40
        else: a = 0x40
        if a == 192 and x[0x98E9] == 192 and b_ > x[0x98EA] and x[0x98EA]: a = 0             # the voltage rose again
        return {0x98E7: a, 0x98E8: b_}
    BV = sorted({C(k) + d for k in (0xC5350, 0xC5354, 0xC5358, 0xC535C) for d in (-.01, 0, .01)})
    K.fuzz('JA', 0x742C4, {0x7C9D: KB, 0x984E: ('b', [0, 0, 0, 1]), 0x98D0: ('f', [C(0xC5350) - .01, C(0xC5350), .8]), 0x98D4: ('f', BV), 0x98E7: ('b', [0, 64, 192]), 0x98E9: ('b', [0, 64, 192]), 0x98EA: ('b', [0, 64, 128, 192]), 0x98E0: ('h', [0, 5])}, bands, 800, regs={4: 0x97D58}, text='in a fuel cut: [98E7] = 192 rear sensor over the start level, 64 under the end level; [98E8] = the band it is in')
    # --- K: misfire windows and gates
    def good200():
        e = K.machine(OFF); n, old = ri(0, 200), ch([0, 40, 65500]); SH = (0x9F80, 0x9F84, 0x9F88, 0x9F8C); R(e, (0x9FA4, 'h', 400), (0x9FA8, 'h', n), (0x9FCE, 'b', 255), (0x2AAC, 'w', pair(50)), (0x2AB0, 'w', pair(old)), *[(a, 'f', .5) for a in SH]); e.call(0x79A30)
        return K.get(e, 0x2AB0, 'w') == pair(min(old + n, 65535)) and g(e, 'f', *SH) == [0.] * 4, n > 50
    trial('K1', '[2AB0] = kept: all misfires of the 200-turn windows judged so far; a good window empties the shares', 60, good200)
    def bad200():
        e = K.machine(OFF); v = [ri(0, 30) for _ in range(4)]; n = sum(v) + ri(1, 9); old = ch([0, 40, 65500]); SH = (0x9F80, 0x9F84, 0x9F88, 0x9F8C); R(e, (0x9FA4, 'h', 400), (0x9FA8, 'h', n), (0x9FCE, 'b', 1), (0x9FC9, 'b', 0), (0x2AAC, 'w', pair(50)), (0x2AB0, 'w', pair(old)), *[(0x9FD1 + i, 'b', x) for i, x in enumerate(v)]); e.call(0x79AFA)
        return K.get(e, 0x2AB0, 'w') == pair(min(old + n, 65535)) and all(near(a, b / n, 1e-5) for a, b in zip(g(e, 'f', *SH), v)), n > 50
    trial('K2', '[9F84] [9F88] [9F8C] = share of the misfires of the last bad 200-turn window that one cylinder made', 60, bad200)
    K.fuzz('K3', 0x79F70, {0x9FA6: ('h', [0, 400, 1999, 2000, 2001]), 0x9FD0: ('b', [9])}, lambda x: {0x9FD0: c(0xC4751, 'b') if x[0x9FA6] == 2000 else 9}, 40, text='[9FD0] = a limit loaded at the end of 1000 turns')
    def end1000():
        e = K.machine(OFF); v = [ri(0, 40) for _ in range(4)]; n = sum(v) + 1; at = ch([1999, 2000, 2000]); SH = (0x9F90, 0x9F94, 0x9F98, 0x9F9C); R(e, (0x9FA6, 'h', at), (0x9FAA, 'h', n), (0x9FCF, 'b', 0), (0x9FCA, 'b', 0), (0xA18D, 'b', 1), (0x9FE4, 'b', 0), *[(a, 'f', .7) for a in SH], *[(0x9FD6 + 2 * i, 'h', x) for i, x in enumerate(v)]); e.call(0x79F8E)
        w = next((1 << i for i, x in enumerate((v[0], v[1], v[2], v[3])) if x / n > C(0xC4F80)), 64); r = K.get(e, 0x9FE4, 'b'); return (r == w and g(e, 'f', *SH) == [0.] * 4 and K.get(e, 0xA18D, 'b') == 0) if at == 2000 else (r == 0 and K.get(e, 0xA18D, 'b') == 1), (at, w)
    trial('K4', '[9F94] [9F98] [9F9C] = the same shares at the end of 1000 turns, used for the verdict and emptied in the same pass: a log always shows 0; [A18D] = 1 until the first 1000 turns are judged', 200, end1000)
    K.fuzz('K5', 0x798B0, {0x9FA4: ('h', [0, 399, 400, 400, 400]), 0xA16D: ('b', B), 0x9FCD: ('b', [0, 1, 2]), 0x9FA8: n16(c(0xC48AC)), 0x9FAA: ('h', [5]), 0x9FBC: ('h', [5])}, lambda x: {0x9FCD: max(x[0x9FCD] - 1, 0) if x[0x9FA4] == 400 else x[0x9FCD]}, 200, stubs={0x22CEA: 0}, text='[9FCD] = 200-turn windows after the start that may still be thrown away')
    for st in B:
        def steady(x, st=st):
            v, r = abs(x[0x6200]), x[0xA198]; idle = not x[0xA174] & 1 and not (st == 1 and abs(x[0x65FC]) <= 1)
            if idle: return {0xA1F2: 255, 0xA1F3: 255}
            if x[0x67EC] < c(0xC48A4): return {0xA1F3: 255, 0xA1F2: sat8(x[0xA1F2]) if v < tab(0xAB408, r) else 0}
            return {0xA1F2: 255, 0xA1F3: sat8(x[0xA1F3]) if v < tab(0xAB9D0, r) else 0}
        K.fuzz('K6', 0x7737E, {0x6200: ('f', (-260., 260.)), 0x65FC: ('f', [0., .9, 1.1, 50.]), 0x67EC: n16(c(0xC48A4)), 0xA174: ('b', B), 0xA198: ('f', (600., 6000.)), 0xA1F2: n8(5), 0xA1F3: n8(5), 0xA1F1: n8(5)}, steady, 400, stubs={0x22CEA: st}, text=f'gearbox answer {st}: [A1F2] [A1F3] = passes the manifold pressure has been steady, early in the run / later; 255 = not used')
    def chain():
        v = ch([1, 2]); e = K.machine({0x0BAC0: 0}); e.stub(0x0BA84, fn=lambda q: q.write(q.R[15] + 4, 1, v)); R(e, (0x43B1, 'b', 0), (0xA207, 'b', 2), (0xA21D, 'b', 0), (0xA226, 'b', 0)); e.call(0x758DE); return g(e, 'b', 0xA206, 0xA207) == [v, v], v
    trial('K7', '[A207] = state of the crank window at the last pass ([A206] now)', 20, chain)
    SW = ((0x5BE3, 0xA20C, 0xA212), (0x8E0A, 0xA20E, 0xA213), (0x8E0B, 0xA20F, 0xA213), (0x65AB, 0xA20D, 0xA214))
    def sw(x):
        o = {a: x[a] for a in (0xA212, 0xA213, 0xA214)}
        for a, b_, f in SW:
            if x[a] != x[b_]: o[f] = 1
        return {**o, 0xA208: ('h', 0 if 1 in o.values() else x[0xA208]), **{b_: x[a] for a, b_, _ in SW}}
    K.fuzz('K8', 0x7AB36, {**{a: ('b', B) for a, _, _ in SW}, **{b_: ('b', B) for _, b_, _ in SW}, **{a: ('b', [0, 0, 0, 1]) for a in (0xA212, 0xA213, 0xA214)}, 0xA208: n16(50), 0x67EC: ('h', [0])}, sw, 300, stubs={0x3AB20: 0, 0x21D9A: 0, 0x21DAE: 0, 0x22CEA: 0}, text='[A212] = A/C clutch changed, [A213] = a fan changed, [A214] = power steering switch changed')
    K.fuzz('K9', 0x7AEEC, {**{a: ('b', [0, 0, 1]) for a in (0xA212, 0xA213, 0xA214)}, 0xA208: n16(50)}, lambda x: {0xA208: ('h', 0 if x[0xA212] or x[0xA213] or x[0xA214] else sat(x[0xA208])), 0xA212: 0, 0xA213: 0, 0xA214: 0}, 200, stubs={0x317C: 0, 0x3190: 0}, text='[A208] = passes since one of them last changed')
    K.fuzz('KA', 0x77868, {0xA198: around(C(0xC4FB8)), 0xA211: ('b', B), 0xA175: ('b', B), 0x9FC7: n8(5)}, lambda x: {0xA211: 0 if x[0xA198] >= C(0xC4FB8) else x[0xA211]}, 100, text='[A211] = 1: the engine has not yet reached this rpm since the start')
    for cut in B:
        K.fuzz('KB', 0x7ADD8, {0x65AE: ('b', B), 0x69F0: ('f', [0., 0., 3.]), 0xA1B8: ('f', [0., 0., 3.]), 0xA217: ('b', B)}, lambda x, cut=cut: {0xA217: cut, 0xA1FE: int(x[0xA1B8] != 0), 0xA1FF: int(x[0x69F0] != 0), 0xA1B8: ('f', x[0x69F0])}, 60, stubs={0x3AB20: cut}, text=f'cut = {cut}: [A217] = fuel cut at the last pass, [A1FE] [A1FF] = vapour valve on at the last pass and now')
    def blend(x):
        i, r = x[0x9FC6], x[0xA198]; lo, hi = tab(0xAB3F4, r), tab(0xAB3E0, r); p_ = x[0x7E90 + {0: 0, 1: 8, 2: 4, 3: 12}[i]]; return {0x9A58: ('f', min(max(rom(0xBE628, None, f32(p_ - lo), f32(hi - lo)).fr(0), 0.), 1.))}
    K.fuzz('KC', 0x7760E, {0x65FC: ('f', [C(0xC4FAC) * .5]), 0xA198: ('f', (700., 6500.)), 0x6898: ('f', (500., 760.)), 0x9FC6: ('b', (0, 3)), 0xA219: ('b', [0]), **{a: ('f', (0., 60.)) for a in (0x7E90, 0x7E94, 0x7E98, 0x7E9C)}}, blend, 200, text='[9A58] = weight between the two least-pressure maps, by cam position of this cylinder')
    # --- L: misfire limits, patterns, learning
    K.fuzz('L1', 0x783C2, {0x63F8: ('f', (0., 2.5)), 0xA198: ('f', (600., 6800.)), 0xA176: KB, 0x9FCB: ('b', [5, 60, 255]), 0xA201: ('b', [3])}, lambda x: (lambda v: {0xA201: v, 0x9FCB: min(x[0x9FCB], v)} if x[0xA176] & 1 else {0xA201: 3})(rom(0xBE928, {4: 0xABC1C}, x[0x63F8], x[0xA198]).R[0] & 255), 100, text='[A201] = misfires per 200 turns that would hurt the catalyst, for this load and rpm')
    for st in B:
        K.fuzz('L2', 0x78446, {0xA198: ('f', (600., 6800.)), 0x65FC: ('f', [0., 60.])}, lambda x, st=st: {0xA1AC: ('f', C(0xC4FE8 if st else 0xC4FE4)), 0xA1B4: ('f', tab(0xAB964 if st else 0xAB958, x[0xA198]))}, 60, stubs={0x22CEA: st}, text=f'gearbox answer {st}: [A1AC] [A1B4] = limits of candidate test A in use')
    K.fuzz('L3', 0x7879C, {0xA203: ('b', [0, 1, 2, 3, 4]), 0xA187: ('b', [0, 1, 2, 8]), 0xA202: ('b', [0, 1, 2, 8]), 0xA176: ('b', B), 0x9FCC: n8(5)}, lambda x: {0xA202: x[0xA187] if x[0xA203] >= 3 else x[0xA202]}, 200, text='[A202] = which cylinder misfired when last looked at, every fourth window')
    def keepref():
        i, half, al = ri(0, 3), ch(B), ch([0, 255]); e = K.machine(); m = {0: (8, 0x99A4), 1: (1, 0x9998), 2: (2, 0x99A0), 3: (4, 0x999C)}[i]; o = 4 * half; f9, f7, f6 = u(.5, 2), u(.5, 2), u(.5, 2); ks = [u(.3, 2) for _ in range(4)]; tg = (0x99A4, 0x9998, 0x99A0, 0x999C); A3, A2, A0 = al, ch([0, 255]), ch([0, 255])
        R(e, (0x9FC6, 'b', i), (0xA163, 'b', half), (0x9984 + o, 'f', f9), (0x997C + o, 'f', f7), (0x9974 + o, 'f', f6), *[(a, 'f', k) for a, k in zip((0x9A68, 0x9A6C, 0x9A78, 0x9A7C), ks)], *[(a, 'f', 33.) for a in tg], (0xA170, 'b', A0), (0xA172, 'b', A2), (0xA171, 'b', 0)); f9, f7, f6 = map(f32, (f9, f7, f6)); ks = [f32(k) for k in ks]; e.call(0x78DEC)
        r5 = not f9 > f32(f7 * ks[0]) and not f6 > f32(f7 * ks[1]); r4 = not f9 > f32(f7 * ks[2]) and not f6 > f32(f7 * ks[3]); hit = not (A0 and r5) and A2 and r4; return g(e, 'f', *tg) == [f7 if a == m[1] and hit else 33. for a in tg], (i, bool(hit))
    trial('L4', '[9998] [999C] [99A0] = signal of cylinder 1, 3, 2 kept when it nearly looked like a misfire, to judge the next firings by', 400, keepref)
    K.fuzz('L5', 0x79558, {0xAF3B: ('b', B), 0x8E98: ('b', B), 0xA215: ('b', B), 0xA218: ('b', [0, 0, 1])}, lambda x: (lambda v: {0xA215: v, 0xA218: x[0x8E98]})(1 if x[0xAF3B] == 1 else x[0xA215]), 60, stubs={0x582E0: 0}, text='[A215] = 1: this drive has been counted as a drive ([AF3B]), so the counts may be kept at key-off')
    K.fuzz('L6', 0x7A210, {0x63F8: ('f', (0., 3.)), 0xA198: ('f', (500., 7000.)), 0xA166: ('b', B), 0xA167: ('b', B)}, lambda x: {0xA1F4: rom(0xBE4FA, {4: 0xAB328}, x[0xA198]).R[0] & 255}, 60, text='[A1F4] = rpm column of the learning grid')
    K.fuzz('L7', 0x7A324, {0xA01B: ('b', (0, 77)), 0xA01C: ('b', [255]), 0x63F8: ('f', (.2, 2.)), 0xA198: ('f', [3000.]), 0xA222: ('b', B), 0xA223: ('b', B), 0xA164: ('b', B), 0x9FC6: ('b', [0])}, lambda x: {0x9A90: ('f', float(x[0xA01B] % 13)), 0xA223: x[0xA222]}, 150, stubs={0x7C4D4: 0}, text='[9A90] = the rpm column as a number, [A223] = 1: this cell has been learned')
    def limits(x, n, st):
        load, r = x[0x63F8], x[0xA198]; d = x[0x9A4C]; idle = x[0xA174] & 1; tb = 0x97DFC if n == 1 else 0x97E74; rec = lambda k: K.cal('w', tb + k); hot = not idle and (x[0x7C9F] == 1 or x[0x7C9C] == 1); o = {}
        for k, (o1, o2, o3, o4), sg, fac, lo, hi in ((0, (88, 56, 92, 60), 1, 0x9A38, -4000., 4000.), (16, (96, 64, 100, 68), -1, 0x9A38, -4000., 4000.), (32, (104, 72, 108, 76), 1, 0x9A3C, 0., 8000.), (44, (112, 80, 116, 84), 1, 0x9A40, 0., 8000.)):
            t = tab(rec((o1 if st else o2)), r) if idle else tab2(rec(o3 if st else o4), load, r); v = f32(f32(t + sg * d) * x[fac])
            if hot: v = f32(v * C(0xC4FD0))
            v = f32(f32(v * x[0x9A44]) * x[0x9A48]); o[rec(k) & 65535] = ('f', min(max(v, lo), hi))
        return o
    for n, tb in ((1, 0x97DFC), (2, 0x97E74)):
        for st in B:
            K.fuzz('L8', 0x77BC4, {0x63F8: ('f', (.1, 2.5)), 0xA198: ('f', (600., 6800.)), 0x6350: ('f', [85.]), 0xA174: ('b', B), 0x7C9F: ('b', B), 0x7C9C: ('b', B), 0x6254: ('b', B), 0x9A4C: ('f', [0., 20.]), **{a: ('f', (.5, 1.5)) for a in (0x9A38, 0x9A3C, 0x9A40, 0x9A44, 0x9A48)}}, lambda x, n=n, st=st: limits(x, n, st), 60, stubs={0x22CEA: st}, regs={4: tb, 5: n}, text=f'set {n}, gearbox answer {st}: [{K.cal("w", tb) & 65535:04X}] [{K.cal("w", tb + 16) & 65535:04X}] [{K.cal("w", tb + 32) & 65535:04X}] [{K.cal("w", tb + 44) & 65535:04X}] = newest upper, lower, second and third misfire limits')
    def under():
        n, load, r = ch([1, 2]), ch([u(.2, 2), 4.9, 5., 6.]), u(700, 6000); ad = 0xA20A + n - 1; e = K.machine(); R(e, (0x63F8, 'f', load), (0xA1EC - 84, 'f', r), (0x9FC6, 'b', 1), (ad, 'b', 7)); e.call(0x764EE, regs={4: 0x97D84 if n == 1 else 0x97DC0, 5: n}); v = K.get(e, ad, 'b'); return v == int(load >= tab(0xAB97C, r)), (n, v)
    trial('L9', '[A20A] [A20B] = 1: load over the line of the misfire test at the last firing', 80, under)
    K.done()
