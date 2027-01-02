#!/usr/bin/env python3
"""Item 827 (plan row 627): cells written by 0x085000..0x08AFFF: tank vapour flow test, pressure sensor P0068, pump sensor, memory checks, drive counts, air pump tests.
   python3 scripts/trace/emu_vapour_air_pump_inner_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(827); M.K = K; B = [0, 1]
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
    random.seed(827)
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
    # --- A: tank vapour flow P0441 (switched off in the tune) and pressure sensor P0068
    sat32 = lambda a, b_: min(a + b_, 0xFFFFFFFF)
    div = lambda a, b_: rom(0xBE628, None, a, b_).fr(0)
    wd = lambda v, step: rom(0xBE598, {4: v}, step, 0.).fr(0)
    def passive(x):
        on = x[0xA569] == 1; r13, n0, n1, lowc, t_, mean, a0 = x[0xA550], x[0xA556], x[0xA558], x[0xA55A], x[0xA554], x[0xA55C], x[0x4032]; o = {}
        if on and not x[0x69F4] > F(0xC5668) and not x[0x69F0] > F(0xC566C) and not F(0xC5678) > f32(x[0x6898] - x[0x620C]):
            if x[0xA56E] >= c(0xC4A7C): n0 = sat(n0); r13 = sat32(r13, a0)
            a_ = sat(x[0xA56E])
        else: a_ = n0 = r13 = 0
        if n0 >= c(0xC4A80): mean = min(r13 // n0, 65535) if n0 else 65535; r13 = n0 = t_ = 0
        if on and not F(0xC5670) > x[0x69F4] and not F(0xC5674) > x[0x69F0]:
            if x[0xA570] >= c(0xC4A7E):
                n1 = sat(n1); d_ = mean - c(0xC4A82) if mean > c(0xC4A82) else 0
                if a0 < d_: lowc = sat(lowc)
            b_ = sat(x[0xA570])
        else: b_ = n1 = lowc = 0
        if n1 >= c(0xC4A84) and (t_ > c(0xC4A86) + c(0xC4A84) or on): n1 = lowc = 0
        return {0xA550: ('w', r13), 0xA554: sat(t_), 0xA556: n0, 0xA558: n1, 0xA55A: lowc, 0xA55C: mean, 0xA56E: a_, 0xA570: b_}
    PAS = {0xA569: KB, 0x69F4: ('f', [0., 0., .3, .61, 1.]), 0x69F0: ('f', [0., 0., .3, .36, .9]), 0x6898: ('f', [760.]), 0x620C: ('f', [300., 659., 661., 700.]), 0x4032: ('h', (20000, 40000)), 0xA550: ('w', (3000000, 6000000)), 0xA556: n16(156, 100), 0xA558: n16(94), 0xA55A: ('h', [0, 3, 62, 63, 64]), 0xA554: n16(875), 0xA55C: ('h', (20000, 40000)), 0xA56E: n16(31), 0xA570: n16(31)}
    K.fuzz('A1', 0x85500, PAS, passive, 600, stubs={**OFF, 0x58404: 0}, text='passive test: sum and count without purge, their mean, readings with purge and how many are lower')
    for stop in B:
        K.fuzz('A2', 0x8578C, {0x67EE: n16(23), 0x65FC: around(72.), 0xA572: ('b', B)}, lambda x, stop=stop: {0xA572: 0 if stop else 1 if x[0x67EE] >= c(0xC4A90) and not F(0xC5690) > x[0x65FC] else x[0xA572]}, 80, stubs={0x584D2: 0, 0x22F92: stop, 0x21D9A: 0, 0x21DAE: 0}, text='72 km/h reached since the start')
    def active(x):
        if x[0xA56A] != 1: return {0xA564: 0, 0xA566: 0, 0xA544: ('f', 0.), 0xA54C: ('f', 0.), 0xA548: ('f', 1000.), **({0xA53C: ('f', 0.)} if x[0xA573] == 1 else {})}
        t_ = sat(x[0xA564]); w0 = c(0xC4A92); w1 = w0 + c(0xC4A94); w2 = w1 + c(0xC4A96); tank = x[0x7E68]; o = {0xA564: t_}
        if t_ < w1:
            o[0xA53C] = ('f', 0.)
            if t_ >= w0: o[0xA54C] = ('f', f32(x[0xA54C] + tank)); o[0xA566] = sat(x[0xA566])
            else: o[0xA54C] = ('f', x[0xA54C]); o[0xA566] = x[0xA566]
            return o
        top = tab2(0xABF8C, f32(x[0x6898] - x[0x61FC]), x[0x637C]); r_ = min(f32(x[0xA544] + F(0xC56B0)), 1.); m_ = div(x[0xA54C], float(x[0xA566]))
        end = not F(0xC56AC) > f32(m_ - tank) or t_ >= w2
        return {**o, 0xA540: ('f', top), 0xA544: ('f', r_), 0xA548: ('f', m_), 0xA53C: ('f', 0. if end else min(f32(top * r_), 1.)), 0xA566: x[0xA566], 0xA54C: ('f', x[0xA54C])}
    K.fuzz('A3', 0x85A10, {0xA56A: ('b', [0, 1, 1, 1]), 0xA573: ('b', B), 0xA53C: ('f', [.3]), 0xA564: n16(23, 46, 280), 0xA566: ('h', (1, 30)), 0xA544: ('f', (0., 1.1)), 0xA54C: ('f', (7000., 24000.)), 0xA548: ('f', [9.]), 0xA540: ('f', [9.]), 0x7E68: ('f', (700., 800.)), 0x6898: ('f', (650., 780.)), 0x61FC: ('f', (200., 700.)), 0x637C: ('f', (5., 60.)), 0xA55E: ('h', [5]), 0xA560: ('h', [63])}, active, 500, stubs={**OFF, 0x58404: 0}, text='active test: passes, mean tank pressure with the valve shut, valve ceiling and ramp')
    K.fuzz('A4', 0x853D6, {0xA56A: ('b', B), 0xA573: ('b', [5])}, lambda x: {0xA573: x[0xA56A]}, 6, stubs={0x582AC: 3}, text='active test allowed at the last pass')
    def plow(x):
        if x[0xA574] == 1 and F(0xC4E00) > x[0x6624] and not F(0xC4E04) > x[0x62DC] and x[0x63F8] > F(0xC4E08):
            if x[0x4040] >= c(0xC4860): return {0xA57A: 0, 0xA575: x[0xA575], 0xA576: 1}
            return {0xA57A: x[0xA57A], 0xA575: 1, 0xA576: x[0xA576]} if x[0xA57A] >= c(0xC485A) else {0xA57A: sat(x[0xA57A]), 0xA575: x[0xA575], 0xA576: x[0xA576]}
        return {0xA57A: 0, 0xA575: x[0xA575], 0xA576: x[0xA576]}
    K.fuzz('A5', 0x85DE8, {0xA574: KB, 0x6624: ('f', [1000., 2490., 2510.]), 0x62DC: ('f', [9., 11., 40.]), 0x63F8: ('f', [1.3, 1.4, 2.]), 0x4040: n16(13107), 0xA57A: n16(78), 0xA575: ('b', B), 0xA576: ('b', B)}, plow, 400, text='manifold pressure line too low')
    def phigh(x):
        k_ = {a: x[a] for a in (0xA577, 0xA578)}
        if x[0xA574] == 1 and not F(0xC4E0C) > x[0x6624] and F(0xC4E10) > x[0x6624] and F(0xC4E14) > x[0x62DC] and F(0xC4E18) > x[0x63F8] and x[0x90BE] == 1:
            if x[0x4040] < c(0xC485E): return {0xA57C: 0, **k_, 0xA578: 1}
            return {0xA57C: x[0xA57C], **k_, 0xA577: 1} if x[0xA57C] >= c(0xC485C) else {0xA57C: sat(x[0xA57C]), **k_}
        return {0xA57C: 0, **k_}
    K.fuzz('A6', 0x85E5C, {0xA574: KB, 0x6624: ('f', [590., 610., 700., 890., 910.]), 0x62DC: ('f', [1., 2.7, 2.8]), 0x63F8: ('f', [.2, .3, .41]), 0x90BE: KB, 0x4040: n16(30933), 0xA57C: n16(78), 0xA577: ('b', B), 0xA578: ('b', B)}, phigh, 500, text='manifold pressure line too high')
    K.fuzz('A7', 0x85EE2, {a: ('b', B) for a in (0xA575, 0xA576, 0xA577, 0xA578)}, lambda x: Z(0xA575, 0xA576, 0xA577, 0xA578) if x[0xA575] or x[0xA577] or (x[0xA576] and x[0xA578]) else {a: x[a] for a in (0xA575, 0xA576, 0xA577, 0xA578)}, 60, stubs=OFF, text='the four answers and when they are used up')
    # --- B: pump pressure sensor P2431 (off), P2432, P2433
    K.fuzz('B1', 0x8611A, {0x8E98: ('b', [0, 0, 1]), 0xA58B: ('b', B), 0xA584: ('f', (600., 800.)), 0x42FC: ('f', (600., 800.))}, lambda x: {0xA58B: 1, 0xA584: ('f', f32(f32(x[0xA584] + x[0x42FC]) / 2))} if not x[0x8E98] and not x[0xA58B] else {0xA58B: x[0xA58B], 0xA584: ('f', x[0xA584])}, 60, text='key-on pressure taken')
    def p2431(x):
        gap, mv = abs(f32(x[0x655C] - x[0x42FC])), abs(f32(x[0xA584] - x[0x42FC])); on = x[0xA588] == 1; a_, b_, bad, ok = x[0xA589], x[0xA58A], x[0xA58C], x[0xA58D]; big = not F(0xC5574) > gap
        if on and big and F(0xC5578) > mv: a_, bad = (a_, 1) if a_ >= c(0xC47B5, 'b') else (sat8(a_), bad)
        else: a_ = 0
        if on and not big: b_, ok = (b_, 1) if b_ >= c(0xC47B6, 'b') else (sat8(b_), ok)
        else: b_ = 0
        return {0xA589: a_, 0xA58A: b_, 0xA58C: bad, 0xA58D: ok}
    K.fuzz('B2', 0x8614E, {0xA588: KB, 0x655C: ('f', [300., 500., 561., 700., 950., 1000.]), 0x42FC: ('f', [750., 760.]), 0xA584: ('f', [745., 760., 790.]), 0xA589: n8(10), 0xA58A: n8(8), 0xA58C: ('b', B), 0xA58D: ('b', B)}, p2431, 400, stubs=OFF, text='pump sensor against manifold pressure')
    for st in (0, 1, 2):
        for al in ((1, 1), (1, 1), (0, 1), (1, 0)):
            for ent, want, mv, lim, n_ in ((0x8827A, 2, 0xA5E4, 0xD8ACA, 0xA5E8), (0x88350, 1, 0xA5E6, 0xD8ACC, 0xA5E9)):
                K.fuzz('B3', ent, {n_: n8(4), mv: ('h', [0])}, lambda x, al=al, st=st, want=want, mv=mv, lim=lim, n_=n_: {mv: u16(wd(c(lim), 5 / 65536), .001), n_: sat8(x[n_]) if al == (1, 1) and st == want else 0}, 20, stubs={**OFF, 0x584BE: al[0], 0x582D2: al[1], 0x5736: st}, text=f'limit in mV and bad passes of [{n_:04X}]')
    # --- C: memory checks
    def two():
        e = K.machine(); e.max_steps = 400000; a_, b_, ga, gb_, ka, kb_ = ch(B), ch(B), ch(B), ch(B), ch(B), ch(B); bad_ = lambda v: P(v) ^ 0x10
        R(e, (0x2F1C, 'h', P(a_) if ga else bad_(a_)), (0x2F1E, 'h', P(b_) if gb_ else bad_(b_)), (0xA592, 'b', ka), (0xA593, 'b', kb_), (0xAF3D, 'b', 1)); e.call(0x8641C)
        w_ = (a_ if ga else ka, b_ if gb_ else kb_); return (*g(e, 'b', 0xA592, 0xA593), *g(e, 'h', 0x2F1C, 0x2F1E)) == (*w_, P(w_[0]), P(w_[1])), (ga, gb_)
    trial('C1', 'repair copies of the two kept P0604 results: a bad pair is made new from the copy', 24, two)
    def regsum():
        n_ = ri(0, 11); e = K.machine(); e.max_steps = 4000000; L = lambda a: int.from_bytes(K.rom[a:a + 4], 'big'); p_, q_, k_ = (L(0xFFB80 + 12 * n_ + i) for i in (0, 4, 8)); s_ = k_
        if p_ & 3 or p_ > q_ or (q_ & 3 != 3 and p_ != q_) or q_ - p_ > 200000: return True, 'skip'
        while p_ < q_: s_ = s_ + L(p_) & 0xFFFFFFFF; p_ += 4
        r_ = e.call(0x87E78, regs={4: n_}) or 0; return K.get(e, 0xA5BC, 'w') == s_, 'sum'
    trial('C2', 'sum of the ROM region under test, with its correction word', 10, regsum)
    for bad in B:
        def regs_(x, bad=bad):
            n_ = x[0xA5D2] if 0 < x[0xA5D2] <= 11 else 1; o = {0xA5D4: 0 if bad else sat(x[0xA5D4]), 0xA5D6: sat(x[0xA5D6]) if bad else 0, 0xA5D2: n_ if bad else n_ + 1 if n_ < 11 else 1}; return {**o, 0xA5B7: 1 if bad and o[0xA5D6] >= c(0xC4822) and not x[0xAF3D] else x[0xA5B7]}
        K.fuzz('C3', 0x87D28, {0xA5D2: ('h', list(range(14))), 0xA5D4: n16(125), 0xA5D6: n16(32), 0xA5B7: ('b', B), 0xAF3D: ('b', B)}, regs_, 120, stubs={0x317C: 0, 0x3190: 0, 0x87E78: bad}, text='region number, good and bad checks in a row')
    K.fuzz('C4', 0x87D08, {0x366C: ('b', B), 0x2F46: kept()}, lambda x: {0xA5B7: 0 if x[0x366C] == 1 else x[0x2F46] >> 8}, 12, text='repair copy of [2F46]')
    # --- D: what makes a drive count
    lv = {k_: lng(k_) for k_ in (0x87944, 0x87948, 0x87954, 0x87958, 0x8795C, 0x87960)}
    for stop in B:
        def drive(x, stop=stop):
            a_, b_, i_, m_ = x[0xA5A6], x[0xA5A8], x[0xA5AA], x[0xA5AC]; co = x[0x682C]; v = x[0x65FC]
            if x[0xA5AF] != 1 or stop: return {0xA5AA: 0, 0xA5A6: a_, 0xA5A8: b_, 0xA5AC: m_}
            if not lv[0x87944] > x[0x6898] and not lv[0x87948] > co:
                a_ = sat(a_); b_ = b_ if lv[0x87954] > v else sat(b_); i_ = sat(i_) if x[0x64F5] == 1 and not v > lv[0x87958] else 0
            else: i_ = 0
            if not lv[0x8795C] > co and not co > lv[0x87960]: m_ = sat(m_)
            return {0xA5A6: a_, 0xA5A8: b_, 0xA5AA: i_, 0xA5AC: m_}
        K.fuzz('D1', 0x876DC, {0xA5AF: KB, 0x6898: ('f', [500., 562., 564., 760.]), 0x682C: ('f', [-10., -6.6, 4.3, 4.5, 20., 34., 36.]), 0x65FC: ('f', [0., 1.5, 1.7, 39., 41., 90.]), 0x64F5: KB, 0xA5A6: n16(586), 0xA5A8: n16(293), 0xA5AA: n16(29), 0xA5AC: n16(586)}, drive, 400, stubs={0x22F92: stop}, text='seconds of running, over 40 km/h, idling, mild start')
        K.fuzz('D2', 0x877CE, {**{a: KB for a in (0xA59F, 0xA5A0, 0xA5A1)}, 0xA5A3: ('b', B), 0x2F40: kept(0), 0x682C: ('f', [20.]), 0x6354: ('f', [20.])}, lambda x, stop=stop: {0x2F40: ('h', P(int(x[0xA59F] and x[0xA5A0] and x[0xA5A1] and not stop)))}, 60, stubs={0x22F92: stop}, text='all three times reached in this drive')
    K.fuzz('D3', 0x8785A, {0xA5B0: KB, 0xA5AE: ('b', B), 0xAF3B: ('b', B), 0x2F20: ('h', (0, 9000))}, lambda x: {0xA5AE: x[0xAF3B], 0x2F20: ('h', x[0x2F20] + int(x[0xA5B0] == 1 and not x[0xA5AE] and x[0xAF3B] == 1))}, 60, text='engine has run at the last pass; the change 0 to 1 counts a start')
    K.fuzz('D4', 0x87898, {0xA5B1: ('b', B), 0xA5B2: ('b', B), 0xA59D: ('b', B), 0x2F24: ('h', (0, 9000))}, lambda x: {0xA5B1: 1 if not x[0xA5B1] and not x[0xA5B2] and x[0xA59D] == 1 else x[0xA5B1], 0xA5B2: x[0xA59D]}, 60, text='this drive is counted')
    def spring(x):
        s_ = x[0x65A9]; n_, ok, rb = x[0xA5DC], x[0xA5DF], x[0xA5E0]
        if s_ == 0 and x[0xA5E1] == 1: return {0xA5DF: 0, 0xA5E1: s_, 0xA5DC: n_, 0xA5E0: rb}
        if x[0xA5DE] == 1:
            if not F(0xC4B2C) > f32(x[0xA5D8] - x[0x6228]): n_ = sat(n_)
            if n_ >= c(0xC47E6): ok, rb = 1, 0
            elif x[0x8C9C] == c(0xD61DA) - 1: rb = 1
        else: n_ = 0
        return {0xA5DC: n_, 0xA5DF: ok, 0xA5E0: rb, 0xA5E1: s_}
    K.fuzz('D5', 0x8804A, {0x65A9: ('b', B), 0xA5E1: ('b', B), 0xA5DE: KB, 0xA5D8: ('f', [15.]), 0x6228: ('f', [10., 12.9, 13.1, 15.]), 0xA5DC: ('h', [0, 1, 2, 3, 9]), 0xA5DF: ('b', B), 0xA5E0: ('b', B), 0x8C9C: ('h', [300, 424, 424, 425])}, spring, 300, text='return spring test at key-off')
    # --- E: air pump: time counts, pressure rise, conditions
    K.fuzz('E1', 0x88584, {a: ('h', [5]) for a in (0xA806, 0xA808, 0xA80A, 0xA80C, 0xA810, 0xA812, 0xA814, 0xA816)}, lambda x: Z(*x), 3, stubs={0x582AC: 3, 0x8C0F8: 0}, text='service counts wiped after clear codes')
    K.fuzz('E2', 0x89124, {0x8E48: ('b', B), 0x8E46: ('b', B), 0xA81B: ('b', B), **{a: ('w', [pair(5)]) for a in (0x2F64, 0x2F68, 0x2F6C, 0x2F70)}}, lambda x: {0xA81B: x[0x8E48], 0x2F64: ('w', pair(0) if x[0x8E48] == 1 and not x[0xA81B] else pair(5 + x[0x8E46]))}, 30, text='cold start at the last pass: its first pass wipes the kept pump times')
    K.fuzz('E3', 0x891F2, {0x8E46: ('b', B), 0xA81C: ('b', B), 0x2F80: ('w', [pair(9)])}, lambda x: {0xA81C: x[0x8E46], 0x2F80: ('w', pair(0 if x[0xA81C] == 1 and not x[0x8E46] else 10))}, 20, text='pump at the last pass for the off time')
    K.fuzz('E4', 0x8922C, {0xA7C2 + 2 * i: ('h', (0, 65535)) for i in range(12)} | {0x402E: ('h', (0, 65535))}, lambda x: {0xA7C2: ('h', x[0x402E]), 0xA7C4: ('h', x[0xA7C2]), 0xA7D8: ('h', x[0xA7D6])}, 30, text='newest of 12 samples')
    K.fuzz('E5', 0x89268, {0xA5EC: ('f', (0., 5.)), 0xA5F0: ('f', (0., 5.))}, lambda x: {0xA5F0: ('f', lag(x[0xA5EC], x[0xA5F0], F(0xC5588), lng(0x893A0)))}, 40, text='smoothed sensor volts')
    K.fuzz('E6', 0x89286, {0x8E46: ('b', B), 0xA81D: ('b', B), 0xA818: n8(3)}, lambda x: {0xA818: 0 if not x[0xA81D] and x[0x8E46] == 1 else sat8(x[0xA818]), 0xA81D: x[0x8E46]}, 40, stubs={0x584BE: 1, 0x22F92: 0, 0x582D2: 1}, text='passes since the pump came on')
    K.fuzz('E7', 0x89340, {0x8E46: ('b', B), 0xA81E: ('b', B), 0xA736: ('b', B), 0xA737: ('b', B)}, lambda x: {0xA81E: x[0x8E46]}, 20, text='pump at the last pass for the pressure rise')
    def rise10(x):
        on = x[0x8E46] == 1 and x[0x8E7E] == 1; p_ = sat(x[0xA7DA]) if on else 0; q_ = 0 if F(0xC559C) > x[0x63C4] else sat(x[0xA7DC]); o = {0xA7DA: p_, 0xA7DC: q_}
        if not (x[0xA737] == 1 and x[0xA735] == 1 and x[0x67EE] <= c(0xC49DC) and on and p_ >= c(0xC49DE) and not F(0xC559C) > x[0x63C4] and q_ >= c(0xC49E0)): return {**o, 0xA7DE: 0, 0xA7E0: 0, 0xA5FC: ('f', x[0xA5FC]), 0xA600: ('f', x[0xA600])}
        poor = F(0xC55A0) > x[0xA5F8]; a_, b_ = (0xA7DE, 0xA7E0) if poor else (0xA7E0, 0xA7DE); d_ = x[a_] >= c(0xC49DA)
        return {**o, a_: sat(x[a_]), b_: 0, 0xA5FC: ('f', x[0xA5F8] if d_ else x[0xA5FC]), 0xA600: ('f', F(0xC55A0) if d_ else x[0xA600])}
    K.fuzz('E8', 0x8942E, {0x8E46: KB, 0x8E7E: KB, 0x63C4: ('f', [1.9, 2.1, 9., 9.]), 0x67EE: ('h', [3, 19, 20, 21]), 0xA735: KB, 0xA737: KB, 0xA5F8: ('f', [3., 6.9, 7.1, 20.]), 0xA7DA: ('h', [0, 61, 62, 63, 65535]), 0xA7DC: ('h', [0, 61, 62, 63, 65535]), 0xA7DE: n16(88), 0xA7E0: n16(88), 0xA5FC: ('f', [1.]), 0xA600: ('f', [2.])}, rise10, 700, stubs=OFF, text='P0410: passes, poor and good passes, kept rise and limit')
    for cut in B:
        def conda(x, cut=cut):
            n_ = 0 if cut else sat(x[0xA7E2]); q_ = x[0x63C4]
            ok = x[0xA735] == 1 and q_ > F(0xC55A4) and F(0xC55A8) > q_ and F(0xC55AC) > x[0x6624] and x[0x2F64] >> 16 <= c(0xC49E4) and x[0x2F68] >> 16 <= c(0xC49E6) and x[0x2F6C] >> 16 <= c(0xC49E8) and x[0x2F70] >> 16 <= c(0xC49EA) and not cut and n_ >= c(0xC49EC) and x[0xA737] == 1
            return {0xA7E2: n_, 0xA7E4: sat(x[0xA7E4]) if ok else 0}
        K.fuzz('E9', 0x89678, {0xA735: KB, 0x63C4: ('f', [1.9, 2.1, 9., 24., 26.]), 0x6624: ('f', [900., 3900., 4100.]), 0x2F64: ('w', [pair(5), pair(625), pair(626)]), 0x2F68: ('w', [pair(5), pair(125), pair(126)]), 0x2F6C: ('w', [pair(5)]), 0x2F70: ('w', [pair(5)]), 0xA737: KB, 0xA7E2: ('h', [0, 29, 30, 31, 65535]), 0xA7E4: n16(31)}, conda, 400, stubs={0x3AB20: cut}, text='passes without a fuel cut, passes with the airflow right')
        K.fuzz('E10', 0x89770, {0xA735: ('b', [1]), 0xA737: ('b', [1]), 0x63C4: ('f', (0., 200.)), 0x6624: ('f', (500., 7000.)), 0x365C: ('h', [0, 5]), 0xA7E6: n16(31), 0xA7E8: n16(16)}, lambda x, cut=cut: {0xA7E6: 0 if cut else sat(x[0xA7E6]), 0xA7E8: 0}, 60, stubs={0x3AB20: cut}, text='the second condition never counts: its table is zero')
        K.fuzz('E11', 0x89830, {0xA735: KB, 0xA737: KB, 0x63F8: ('f', [.1, .19, .21, 1.]), 0x62DC: ('f', [0., 5.]), 0xA7EA: ('h', [0, 29, 30, 31, 65535]), 0xA7EC: n16(31)}, lambda x, cut=cut: {0xA7EA: 0 if cut else sat(x[0xA7EA]), 0xA7EC: sat(x[0xA7EC]) if not cut and x[0xA735] == 1 and x[0xA737] == 1 and not F(0xC55B0) > x[0x63F8] and sat(x[0xA7EA]) >= c(0xC49F6) else 0}, 200, stubs={0x3AB20: cut}, text='the same for the test with both valves shut')
    def steps(x):
        ok = x[0xA73A] == 1; n_ = sat(x[0xA7EE]) if ok else 0
        if x[0xA72B] != x[0xA72A] and x[0xA7B8] >= c(0xC49F8): d_ = x[0xA73D]
        else: d_ = 1 if x[0xA72A] == 1 and x[0xA7BA] >= c(0xC49FA) and not x[0xA73D] and ((ok and n_ >= c(0xC49FC)) or x[0xA73B] == 1) else x[0xA73D]
        return {0xA7EE: n_, 0xA73D: d_}
    K.fuzz('E12', 0x89948, {0xA73A: KB, 0xA7EE: n16(5), 0xA72A: ('b', [0, 1, 1, 1, 2, 3, 4]), 0xA72B: ('b', [1, 1, 2, 3, 4]), 0xA7B8: n16(2), 0xA7BA: n16(125), 0xA73D: ('b', B), 0xA73B: ('b', B)}, steps, 400, text='the four steps were begun in this drive')
    # --- F: air pump: pulses and swings
    ms = lambda x: wd(x[0x365C], lng(0x89DFC)); ST = {0xA72A: ('b', [0, 2, 2, 3, 3, 4, 4]), 0xA72B: ('b', [1, 2, 2, 3, 3, 4, 4])}; TE = {0xA5F4: ('f', (600., 800.)), 0x6354: ('f', (-20., 90.)), 0x365C: ('h', (0, 900))}
    three = lambda x, a_: {a_: ('f', tab(0xABB14, x[0xA5F4])), a_ + 4: ('f', tab(0xABB20, x[0x6354])), a_ + 8: ('f', tab(0xABB2C, ms(x)))}
    at = lambda x, n_: x[0xA72A] == n_ and x[0xA72B] == n_
    NM = {0x317C: 0, 0x3190: 0}
    K.fuzz('F1', 0x89AB6, {**ST, **TE, 0xA7F0: n16(4), 0xA716: n16(208), 0xA740: ('b', B), 0xA73B: ('b', [0])}, lambda x: {**three(x, 0xA770), 0xA7F0: sat(x[0xA7F0]) if at(x, 2) else 0, 0xA740: 1 if x[0xA716] >= c(0xC4A0C) else x[0xA740]}, 200, stubs=NM, text='valve 1 pulses: passes, window full, three factors of the limit')
    def j2(x):
        big = x[0x63C4] > F(0xC55B8); q_ = 0 if big else sat(x[0xA7F4]); o = {**three(x, 0xA770), 0xA7F4: q_, 0xA744: 1 if x[0xA71A] >= c(0xC4A0C) else x[0xA744]}
        if not at(x, 4): return {**o, 0xA7F2: 0, 0xA747: 0}
        return {**o, 0xA7F2: sat(x[0xA7F2]), 0xA747: 1 if not big and q_ >= c(0xC4A0E) else x[0xA747]}
    K.fuzz('F2', 0x89D28, {**ST, **TE, 0x63C4: ('f', [5., 29., 31.]), 0xA7F2: n16(4), 0xA7F4: n16(16), 0xA747: ('b', B), 0xA71A: n16(208), 0xA744: ('b', B), 0xA73B: ('b', [0])}, j2, 300, stubs=NM, text='valve 2 pulses: the same, and airflow 30 g/s or less for 16 passes')
    for ent, go, full, s_, n_, m_, tb, rec, k4, k5 in ((0x89C18, 0xA73F, 0xA740, 0xA610, 0xA716, 0xA718, 0xA77C, 0xAC21C, 0x89E28, 0x89E30), (0x89F12, 0xA743, 0xA744, 0xA628, 0xA71A, 0xA71C, 0xA780, 0xAC230, 0x8A124, 0x8A12C)):
        def win(x, go=go, full=full, s_=s_, n_=n_, m_=m_, tb=tb, rec=rec, k4=k4, k5=k5):
            a_, b_, l_, j_ = x[s_], x[s_ + 8], x[n_], x[m_]; t_ = tab2(rec, x[0x63CC], x[0x6624]); f_ = x[full]
            if x[go] == 1: a_ = min(f32(a_ + x[0x95EC]), lng(k4)); b_ = min(f32(b_ + t_), lng(k5)); l_ = sat(l_); j_ = sat(j_)
            if f_ == 1: a_ = b_ = 0.; l_ = j_ = f_ = 0
            if x[go] != 1: a_ = b_ = 0.; l_ = j_ = 0
            return {s_: ('f', a_), s_ + 8: ('f', b_), n_: l_, m_: j_, full: f_, tb: ('f', t_)}
        K.fuzz('F3', ent, {go: KB, full: ('b', B), s_: ('f', (0., 30.)), s_ + 8: ('f', [0., 4.]), n_: ('h', [0, 5, 207, 65535]), m_: ('h', [0, 5, 207, 65535]), 0x95EC: ('f', (0., .5)), 0x63CC: ('f', (0., 50.)), 0x6624: ('f', (500., 4000.)), tb: ('f', [3.])}, win, 200, text=f'running sums of the window in [{s_:04X}] [{s_ + 8:04X}]')
    for ent, st, n_, hi, tb, rec, last in ((0x8A028, 2, 0xA7F6, 0xA638, 0xA784, 0xAC244, 0xA819), (0x8A27C, 3, 0xA7F8, 0xA654, 0xA794, 0xAC258, 0xA81A)):
        def sw(x, st=st, n_=n_, hi=hi, tb=tb, rec=rec, last=last):
            h_, l_ = (max(x[0x63CC], x[hi]), min(x[0x63B0], x[hi + 4])) if at(x, st) else (x[hi], x[hi + 4])
            return {n_: sat(x[n_]) if x[0xA73A] == 1 else 0, hi: ('f', h_), hi + 4: ('f', l_), last: x[0xA72A], tb: ('f', tab2(rec, h_, l_)), tb + 4: ('f', tab(0xABB38, x[0xA5F4])), tb + 8: ('f', tab(0xABB44, x[0x6354])), tb + 12: ('f', tab(0xABB50, ms(x)))}
        K.fuzz('F4', ent, {**ST, **TE, 0xA73A: KB, n_: n16(5), 0x63CC: ('f', (0., 40.)), 0x63B0: ('f', (11., 15.)), hi: ('f', (0., 40.)), hi + 4: ('f', (11., 15.)), last: ('b', [7]), 0xA7B8: ('h', [0])}, sw, 250, text=f'highest airflow and lowest battery volts [{hi:04X}] [{hi + 4:04X}], the four factors of the limit')
    for ent, go, hi, lo, d_, n_ in ((0x8A20C, 0xA748, 0xA648, 0xA64C, 0xA650, 0xA72E), (0x8A44C, 0xA74B, 0xA664, 0xA668, 0xA66C, 0xA72F)):
        def rng(x, go=go, hi=hi, lo=lo, d_=d_, n_=n_):
            v = x[0xA5F0]; h_, l_ = (max(v, x[hi]), min(v, x[lo])) if x[go] == 1 else (v, v); return {hi: ('f', h_), lo: ('f', l_), d_: ('f', f32(h_ - l_)), n_: sat8(x[n_]) if x[go] == 1 else 0}
        K.fuzz('F5', ent, {go: ('b', B), 0xA5F0: ('f', (1., 4.)), hi: ('f', (1., 4.)), lo: ('f', (1., 4.)), n_: n8(50)}, rng, 80, text=f'highest [{hi:04X}] and lowest [{lo:04X}] sensor volts')
    def both(x):
        p_ = sat(x[0xA7FA]) if at(x, 3) else 0; l_ = tab(0xABB68, x[0x63F8]); on = at(x, 3) and p_ >= c(0xC4A12) and x[0xA73C] == 1 and not x[0xA752]
        return {0xA7FA: p_, 0xA7A4: ('f', l_), 0xA7A8: ('f', tab(0xABB5C, x[0xA5F4])), 0xA678: ('f', max(l_, x[0xA678]) if on else 0.), 0xA751: 1 if x[0xA71E] >= c(0xC4A14) else x[0xA751]}
    K.fuzz('F6', 0x8A8AC, {**ST, 0xA5F4: TE[0xA5F4], 0x63F8: ('f', (0., 2.)), 0xA7FA: n16(4), 0xA73C: KB, 0xA752: ('b', [0, 0, 1]), 0xA678: ('f', (0., 20.)), 0xA71E: n16(208), 0xA751: ('b', B), 0xA730: ('b', [0])}, both, 300, stubs=NM, text='both valves shut: passes, limit by load, highest limit, window full')
    def bsum(x):
        s_, k_, m_, w_, n_ = x[0xA67C], x[0xA71E], x[0xA680], x[0xA730], x[0xA751]
        if x[0xA750] == 1: s_ = min(f32(s_ + x[0x95EC]), lng(0x8AC24)); k_ = sat(k_)
        if n_ == 1: m_ = min(m_, s_); w_ = sat8(w_); s_, k_, n_ = 0., 0, 0
        if x[0xA750] != 1: s_, k_, w_, m_ = 0., 0, 0, lng(0x8AC30)
        return {0xA67C: ('f', s_), 0xA71E: k_, 0xA680: ('f', m_), 0xA730: w_, 0xA751: n_}
    K.fuzz('F7', 0x8A9F2, {0xA750: KB, 0xA751: ('b', B), 0xA67C: ('f', (0., 30.)), 0xA680: ('f', (0., 30.)), 0x95EC: ('f', (0., .5)), 0xA71E: ('h', [0, 9, 207]), 0xA730: n8(3)}, bsum, 150, text='[A67C] is the running sum of sensor movements, not a highest pressure')
    # --- G: air pump: means, air flow, service counts, ratio
    def mean(ent, lab, nc, lim, sums, pas, extra):
        def orc(x):
            n_ = x[nc]
            if n_ < c(lim) and pas(x): return {**extra(x), nc: sat(n_), **{s_: ('f', f32(x[s_] + x[src])) for s_, src in sums}}
            return {**extra(x), nc: 0, **{s_: ('f', 0.) for s_, _ in sums}}
        K.fuzz(lab, ent, {**ST, 0x8E46: KB, nc: n16(c(lim)), **{s_: ('f', (0., 9000.)) for s_, _ in sums}, 0x6570: ('f', (700., 900.)), 0x63CC: ('f', (0., 40.)), 0x63B0: ('f', (11., 15.)), 0xA7FC: n16(c(0xC4A18)), 0xA7FE: n16(c(0xC4A16)), 0xA7BE: n16(c(0xC4A1C)), 0xA7C0: n16(c(0xC4A20))}, orc, 250, text=f'sums of the step and their count [{nc:04X}]')
    a7fc = lambda x: sat(x[0xA7FC]) if x[0x8E46] == 1 else 0
    a7fe = lambda x: sat(x[0xA7FE]) if x[0x8E46] == 1 and a7fc(x) >= c(0xC4A18) and x[0xA72A] == 2 else 0
    mean(0x8AA8A, 'G1', 0xA720, 0xC4A1A, ((0xA684, 0x6570), (0xA688, 0x63CC), (0xA68C, 0x63B0)), lambda x: x[0xA72B] == 2 and a7fe(x) >= c(0xC4A16) and a7fe(x) > 0, lambda x: {0xA7FC: a7fc(x), 0xA7FE: a7fe(x)})
    mean(0x8ABC4, 'G2', 0xA722, 0xC4A1E, ((0xA69C, 0x6570), (0xA6A0, 0x63B0)), lambda x: at(x, 3) and x[0xA7BE] >= c(0xC4A1C), lambda x: {})
    mean(0x8AD02, 'G3', 0xA724, 0xC4A22, ((0xA6AC, 0x6570), (0xA6B0, 0x63CC), (0xA6B4, 0x63B0)), lambda x: at(x, 4) and x[0xA7C0] >= c(0xC4A20), lambda x: {})
    def flow(x):
        b0 = F(0xC55BC); V = x[0xA6A8]
        def adj(v): return f32(x[0xA5F4] + f32(x[0xA6A4] - x[0xA5F4]) * div(f32(v - b0), f32(V - b0))) if V > v else x[0xA6A4]
        return {0xA6C4: ('f', x[0xA6B8]), 0xA6C8: ('f', x[0xA6A4]), 0xA7AC: ('f', tab2(0xABF00, adj(x[0xA698]), x[0xA690])), 0xA7B0: ('f', tab2(0xABF00, adj(x[0xA6C0]), x[0xA6B8]))}
    K.fuzz('G4', 0x8ADF6, {0xA735: ('b', [1]), 0xA756: ('b', [0]), 0xA755: ('b', [1]), 0xA737: ('b', [1]), 0xA690: ('f', (760., 860.)), 0xA6A4: ('f', (780., 900.)), 0xA6B8: ('f', (760., 860.)), 0xA5F4: ('f', (740., 765.)), 0xA698: ('f', (11., 15.)), 0xA6A8: ('f', (11., 15.)), 0xA6C0: ('f', (11., 15.)), 0xA6BC: ('f', (2., 30.)), 0xA694: ('f', (2., 30.))}, flow, 150, text='[A7AC] and [A7B0] = table 0x0ABF00 of the step pressure and the both-shut pressure at the same battery volts')
    def serv1(x):
        q_ = x[0x63C4]; on = x[0x8E46] == 1 and x[0x8E7F] == 1; a_ = sat(x[0xA800]) if on and x[0x8E80] == 1 else 0; b_ = sat(x[0xA802]) if on and x[0x8E80] != 1 else 0
        st = not F(0xC55D8) > q_ and F(0xC55DC) > q_ and F(0xC55E0) > abs(x[0x63FC]); d_ = sat(x[0xA804]) if st else 0; o = Z(0xA806, 0xA808, 0xA80A, 0xA80C); r_ = x[0xA6E8]
        if not (st and d_ >= c(0xC4A34) and not x[0x65FC] > F(0xC55E4) and x[0x85D7] == 1 and on): return o
        if x[0x8E80] == 1:
            if a_ >= c(0xC4A32): k_ = 0xA808 if tab(0xAB638, x[0x6354]) > r_ else 0xA806; o[k_] = sat(x[k_])
        elif b_ >= c(0xC4A32): k_ = 0xA80C if f32(x[0xA6F0] + F(0xC55E8)) > r_ else 0xA80A; o[k_] = sat(x[k_])
        return o
    K.fuzz('G5', 0x8B5AA, {0x63C4: ('f', [.9, 3., 3., 3., 26.]), 0x63FC: ('f', [0., .05, -.05, .2]), 0x65FC: ('f', [0., 0., 3.]), 0x85D7: KB, 0x8E46: KB, 0x8E7F: KB, 0x8E80: ('b', B), 0x6354: ('f', (0., 90.)), 0xA800: n16(16), 0xA802: n16(16), 0xA804: n16(31), 0xA806: n16(63), 0xA808: n16(63), 0xA80A: n16(63), 0xA80C: n16(63), 0xA6E8: ('f', [2., 9., 11., 30.]), 0xA6F0: ('f', [4., 20.])}, serv1, 700, text='service steps 1 and 2: good and poor passes')
    def serv2(x):
        on = x[0x8E46] == 1 and not x[0x8E7F] and not x[0x8E80]; r_ = x[0xA6E8]; o = Z(0xA810, 0xA812, 0xA814, 0xA816)
        if on and sat(x[0xA80E]) >= c(0xC4A3E):
            k_ = 0xA812 if tab(0xAB64C, x[0x6354]) > r_ else 0xA810; j_ = 0xA816 if f32(x[0xA6F4] + F(0xC55EC)) > r_ else 0xA814; o[k_] = sat(x[k_]); o[j_] = sat(x[j_])
        return o
    K.fuzz('G6', 0x8B8BE, {0x8E46: KB, 0x8E7F: ('b', [0, 0, 0, 1]), 0x8E80: ('b', [0, 0, 0, 1]), 0x6354: ('f', (0., 90.)), 0xA80E: n16(16), **{a: n16(63) for a in (0xA810, 0xA812, 0xA814, 0xA816)}, 0xA6E8: ('f', [20., 89., 91., 120.]), 0xA6F4: ('f', [10., 84., 100.])}, serv2, 300, text='service step 3: good and poor passes against the table and against step 2')
    K.fuzz('G7', 0x8C034, {0x2F74: ('w', [pair(v) for v in (0, 1, 3, 9)]), 0x2F78: ('w', [pair(v) for v in (0, 1, 3, 9, 20)])}, lambda x: {0x2F7C: ('w', pair(u16(div(float(x[0x2F74] >> 16), float(x[0x2F78] >> 16)), 1 / 8192) if x[0x2F78] >> 16 else 65535))}, 40, text='kept air pump ratio, steps of 1/8192')
    K.done()
