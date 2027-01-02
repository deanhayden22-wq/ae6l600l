#!/usr/bin/env python3
"""Item 833 (plan row 633): table results, copies, limits and counts of 0x09E000..0x0BFFFF: scan tool values, torque request, throttle target.
   python3 scripts/trace/emu_scan_torque_request_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(833); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); trial = only(M.trial)
on = lambda s: not WANT or s in WANT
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
    random.seed(833)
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
    sat32 = lambda a, b_: min(a + b_, 0xFFFFFFFF)
    div = lambda a, b_: rom(0xBE628, None, a, b_).fr(0)
    byte8 = lambda rec, x: rom(0xBE874, {4: rec}, x).R[0] & 255
    def counter(x, n, top, on): return 0 if not on else x[n] if x[n] >= top else sat8(x[n])
    # the chip's own registers (0xFFFFE400 up) as plain memory; PRE = values to read, HOLD = values that stay whatever is written
    PRE, HOLD = {}, {}; _m = K.machine
    def machine(*a, **k_):
        e = _m(*a, **k_); reg = {}; r0, w0 = e.read, e.write
        for src in (PRE, HOLD):
            for (a_, n_), v in src.items():
                for i in range(n_): reg[a_ + i] = (v() if callable(v) else v) >> 8 * (n_ - 1 - i) & 255
        keep = {a_ + i for (a_, n_) in HOLD for i in range(n_)}
        def rd(a_, n_):
            a_ &= 0xFFFFFFFF
            return sum(reg.get(a_ + i, 0) << 8 * (n_ - 1 - i) for i in range(n_)) if a_ >= 0xFFFFE400 else r0(a_, n_)
        def wr(a_, n_, v):
            a_ &= 0xFFFFFFFF
            if a_ < 0xFFFFE400: return w0(a_, n_, v)
            for i in range(n_):
                if a_ + i not in keep: reg[a_ + i] = v >> 8 * (n_ - 1 - i) & 255
        e.read, e.write, e.reg = rd, wr, rd
        for s_ in (0xE6E4, 0xE6C4, 0xE6A4): e.stub(s_, r0=0)                         # set bits of a chip register with interrupts off
        return e
    K.machine = machine
    rb = lambda a_: K.rom[a_]
    rl = lambda a_: int.from_bytes(K.rom[a_:a_ + 4], 'big')
    inc = lambda v: (v + 1) & 255
    flt = lambda v: float(f32(float(v)))
    W32 = ('w', (0, 0xFFFFFFFF))
    N1 = {0x717B2: 0}
    # --- A: last-pass copies and scan tool values
    K.fuzz('A1', 0x9ECD0, {0x8E98: ('b', [0, 1, 2]), 0xAF5F: ('b', [0, 1, 2])}, lambda x: {0xAF5F: x[0x8E98]}, 40, stubs={0xDCE4: 0, 0x5AE18: 0}, text='[AF5F] = [8E98] of the last pass: 0 there and not 0 now = key-off begins')
    FAILS = (0x35C8, 0x35C4, 0x35D0, 0x35CC, 0x35D8, 0x35D4, 0x34E0, 0x34E2, 0x34E4, 0x34E6, 0x2EEC, 0x2EF0, 0x2EB2)
    def last(): e = K.machine({0x5CC9A: 0}); v = [ch(B) for _ in FAILS]; [(K.put(e, a_, 'h', P(q_)), K.put(e, 0xAF61 + i, 'b', ch(B))) for i, (a_, q_) in enumerate(zip(FAILS, v))]; e.call(0xA3BEC); return g(e, 'b', *range(0xAF61, 0xAF6E)) == v, v[0]
    trial('A2', '[AF61]..[AF6D] = the 13 kept engine-off failures of the last pass', 60, last)
    K.fuzz('A3', 0xA61C4, {0x36F4: kept(0, 255, 0xA5), 0xAE11: ('b', [0, 255]), 0xAF5C: ('b', [1])}, lambda x: {0xAF54: x[0x36F4] >> 8, 0x36F4: ('h', P(x[0xAE11]))}, 40, stubs={0x22F92: 0}, text='[AF54] = code mode [36F4] before this pass')
    def slow(): el, q = ch(B), ch([0, 155, 156, 65535]); e = K.machine(); K.put(e, 0x5C4A, 'b', el); K.put(e, 0xAF4E, 'h', q); e.call(0xA62E0); return K.get(e, 0xAF4E, 'h') == (sat(q) if el else 0), el
    trial('A4', '[AF4E] passes since the front sensor heater has a duty [5C4A]', 60, slow)
    def rdy(): m = ch([0, 255, 0xA5, 7]); e = K.machine({0xA718C: 0, 0xA78E0: 0, 0xA7B32: 0}); K.put(e, 0x36F4, 'h', P(m)); K.put(e, 0x3C98, 'h', P(5)); K.put(e, 0xAFC1, 'b', 9); e.call(0xA7118); return K.get(e, 0xAFC1, 'b') == m, m
    trial('A5', '[AFC1] = code mode of the last pass of the readiness routine', 30, rdy)
    def cold(): w, f_, l_, s_, n = ch(B), ch(B), ch(B), ch([0, 0, 1]), ch([0, 7, 255]); e = K.machine({0x5CC9A: w}); [K.put(e, *x_) for x_ in ((0x34DC, 'h', P(f_)), (0xAFBF, 'b', l_), (0xAFBE, 'b', s_), (0x3CA0, 'h', P(n)))]; e.call(0xA84A4); return K.get(e, 0xAFBF, 'b') == f_ and K.get(e, 0x3CA0, 'h') == P(0 if s_ else sat8(n) if w and f_ and not l_ else n), (w, f_, l_)
    trial('A6', '[AFBF] = [34DC] of the last pass', 100, cold)
    def load(x):
        a_ = div(lng(0xA8804), f32(x[0x6364] + lng(0xA87FC))); a_ = min(max(a_, lng(0xA8810)), lng(0xA880C)); q_ = tab(0xAF438, a_); m = tab(0xAF444, x[0x6624]); t_ = f32(f32(f32(x[0x6898] / lng(0xA8818)) * m) * q_)
        return {0xAFAC: ('f', a_), 0xAFB0: ('f', q_), 0xAFB8: ('f', m), 0xAF73: u8(f32(min(x[0x63B4] / t_, 1.) * 100), lng(0xA8830))}
    K.fuzz('A7', 0xA8604, {0x63B4: ('f', (2., 400.)), 0x6898: ('f', (500., 770.)), 0x6624: ('f', (700., 6700.)), 0x6364: ('f', (-30., 80.))}, load, 150, text='[AFAC] = 298 / intake air in K; [AFB0] its correction; [AFB8] full-throttle air by rpm; load = air / (the three together with outside pressure)')
    KM = lambda m: min(int(m / 1000 / 3600 * 64), 65535)
    def km():
        on_, l_, sp, tot, wu = ch(B), ch(B), ch([0., 60., 120.9]), ch([0, 57599999, 2000000000, 0xFFFFFFF0]), ch([0, 39, 40]); e = K.machine({0xBDB92: 0}); [K.put(e, *x_) for x_ in ((0x65FC, 'f', sp), (0x3716, 'h', P(wu)), (0x36EC, 'h', P(on_)), (0xAFBC, 'b', l_))]; e.write(A(0x3C80), 4, tot); e.call(0xA8972); return K.get(e, 0xAFBC, 'b') == on_ and K.get(e, 0xAF86, 'h') == K.get(e, 0x3C90, 'h'), (on_, l_)
    trial('A8', '[AFBC] = [36EC] of the last pass (a new lamp-on starts the km at 0); [AF86] = km driven with the lamp on, scan-tool id 21', 80, km)
    def kmc(): e = K.machine({0xBDB92: 0}); K.put(e, 0x65FC, 'f', ch([0., 90.])); e.write(A(0x3CB0), 4, ri(0, 0xFFFFFFFF)); e.call(0xA8C34); return K.get(e, 0xAF8E, 'h') == K.get(e, 0x3CC0, 'h'), ri(0, 1)
    trial('A9', '[AF8E] = km since the codes were cleared, scan-tool id 31', 40, kmc)
    def mins(): on_, l_, wu, n = ch(B), ch(B), ch([0, 40]), ch([0, 59, 60, 7200, 0x3BFFC3]); e = K.machine({0xBDB92: 0}); [K.put(e, *x_) for x_ in ((0x36EC, 'h', P(on_)), (0xAFBD, 'b', l_), (0x3716, 'h', P(wu)))]; e.write(A(0x3CC8), 4, n); e.call(0xA937C); w = 0 if on_ and not l_ or wu >= 40 else (n + 1) // 60 if on_ else n // 60; return K.get(e, 0xAFBD, 'b') == on_ and K.get(e, 0xAFA4, 'h') == w, (on_, l_)
    trial('A10', '[AFBD] = [36EC] of the last pass; [AFA4] minutes with the lamp on, scan-tool id 4D', 80, mins)
    def minc(): n = ch([0, 59, 60, 7200, 0x3BFFC3]); e = K.machine({0xBDB92: 0}); e.write(A(0x3CE0), 4, n); e.call(0xA94B0); return K.get(e, 0xAFA6, 'h') == (n + 1) // 60, n
    trial('A11', '[AFA6] minutes since the codes were cleared, scan-tool id 4E', 40, minc)
    K.fuzz('A12', 0xA8A88, {0x8E98: ('b', [0, 1, 2]), 0xAFEA: ('b', B)}, lambda x: {0xAFEA: x[0x8E98]}, 30, text='[AFEA] = [8E98] of the last pass')
    # --- B: torque request, in the order of the code
    man = {**N1, 0x22CF4: 1}
    def pedal(x):
        ped, rpm, sp, gr = x[0x64D8], x[0x679C], x[0x65FC], float(x[0x6810]); o = {}; cl = lambda v: min(max(v, 0.), 1.)
        o[0x8718], o[0x871C], o[0x8720] = (tab2(r_, ped, rpm) for r_ in (0xAF2D4, 0xAF30C, 0xAF2F0)); o[0x8708], o[0x8714] = tab2(0xAF29C, rpm, gr), tab2(0xAF2B8, rpm, gr); o[0x8724], o[0x8728], o[0x872C] = tab2(0xAF1F4, sp, ped), tab2(0xAF1D8, sp, ped), tab2(0xAF210, sp, ped)
        o[0x8598], o[0x859C], o[0x85A4] = min(o[0x8718], o[0x8708]), min(x[0x85C4], o[0x871C]), min(o[0x8720], o[0x8714]); o[0x85A8], o[0x85C8], o[0x85CC] = cl(o[0x8724]), cl(o[0x8728]), cl(o[0x872C])
        o[0x85B8] = o[0x85C8] * o[0x8598] + (1 - o[0x85C8]) * o[0x85A4]; return {**{k_: ('f', v) for k_, v in o.items()}, 0x8738: 1, 0x8739: 1, 0x873A: 1}
    K.fuzz('B1', 0xBCEA4, {0x64D8: ('f', (0., 100.)), 0x679C: ('f', (700., 7000.)), 0x65FC: ('f', (0., 200.)), 0x6810: ('b', [1, 2, 3, 4, 5, 6]), 0x85C4: ('f', [100., 500.])}, pedal, 150, stubs=man, regs={4: 0}, text='the three SI-DRIVE maps [8718] Sport, [871C] Intelligent, [8720] Sport Sharp at pedal and rpm; limits [8708] [8714] at rpm and gear; shares [8728] [872C] [8724] at speed and pedal; [85B8] the request = share x Sport + the rest x Sport Sharp')
    if on('B'): print('share of Sport in the table:', sorted({round(tab2(0xAF1D8, s_, p_), 3) for s_ in (0., 20., 60., 150.) for p_ in (0., 20., 60., 100.)}), ' limits:', [tab2(0xAF29C, r_, g_) for r_ in (2000., 5000.) for g_ in (1., 5.)])
    K.fuzz('B2', 0xBD514, {0x679C: ('f', (700., 7000.)), 0x85C4: ('f', [100., 500.])}, lambda x: {0x870C: ('f', tab(0xAF16C, x[0x679C])), 0x8710: ('f', tab(0xAF180, x[0x679C])), 0x85C4: ('f', tab(0xAF16C, x[0x679C]))}, 60, stubs=man, regs={4: 0}, text='[85C4] limit of the Intelligent request between [870C] and [8710]: 500 in every cell')
    K.fuzz('B3', 0xBCD46, {0x8737: ('b', B), 0x85B8: ('f', [50.])}, lambda x: {0x8737: 1}, 20, stubs=N1, regs={4: 0}, text='[8737] 1 = the follower [85DC] has started')
    for hand in B: K.fuzz(f'B{4 + hand}', 0xBCBBA, {0x5E60: ('f', [-5., 0., 120., 510.]), 0x6810: ('b', [1, 3, 6])}, lambda x, hand=hand: {0x8560: ('f', x[0x5E60]), 0x85C0: ('f', tab(0xAF1C0, float(x[0x6810])) if hand else max(x[0x5E60], 0.))}, 40, stubs={**N1, 0x22CF4: hand, 0x299BC: 0, 0x297A0: 0}, regs={4: 0}, text=f'[8560] gearbox torque limit as it came in; [85C0] the cap in force on {"a manual car: 500 in every gear, that limit is not used" if hand else "an automatic: the limit, at least 0"}')
    K.fuzz('B6', 0xBCAA0, {0x8574: ('f', [20., 300., 499., 501., 600.]), 0x3234: ('f', [0., .5, 1.]), 0x679C: ('f', (700., 7000.))}, lambda x: {0x8570: ('f', min(x[0x8574], tab2(0xAF280, x[0x3234], x[0x679C])))}, 60, stubs=N1, regs={4: 0}, text='[8570] = [8574], at most 500')
    def rise():
        t_, old, sp, fl, neu, clu, lo, hi_, s1, s2, dmg = f32(u(0, 400)), f32(u(0, 300)), ch([0., 3., 8., 30.]), ch(B), ch([0, 0, 0, 1]), ch([0, 0, 0, 1]), 15., 120., 4., 9., ch([0, 0, 0, 1]); e = K.machine(N1); e.call(0xBDBCC, regs={4: A(0x85E4)}, fregs={4: old}); e.steps = 0
        if dmg: e.write(A(0x85E8), 4, e.read(A(0x85E8), 4) ^ 0x10001)
        [K.put(e, *x_) for x_ in ((0x8570, 'f', t_), (0x65FC, 'f', sp), (0x8730, 'b', fl), (0x65C0, 'b', neu), (0x65D0, 'b', clu), (0x8588, 'f', lo), (0x858C, 'f', hi_), (0x8590, 'f', s1), (0x8594, 'f', s2))]; e.call(0xBC728, regs={4: 0}); f_ = 1 if sp < C(0xD6438) else fl if sp < C(0xD643C) else 0; o_ = 0. if dmg else old
        r_ = t_ if t_ < lo or f_ or neu or clu else max(o_ + s1, lo) if o_ + s1 < hi_ else max(o_ + s2, hi_); return near(K.get(e, 0x8568, 'f'), r_) and near(K.get(e, 0x8564, 'f'), min(r_, t_)), (r_ < t_, r_ == t_)
    trial('B7', '[8568] the highest the request may be in this pass: last request + a step; [8564] = the request, not above it', 300, rise)
    def fall():
        t_, old, rpm = f32(u(0, 300)), f32(u(0, 300)), ch([800., 2000., 4000., 6000.]); fl = [ch([0, 0, 0, 1]) for _ in range(4)]; e = K.machine(N1); e.call(0xBDBCC, regs={4: A(0x85E4)}, fregs={4: old}); e.steps = 0; K.put(e, 0x8564, 'f', t_); K.put(e, 0x6624, 'f', rpm); [K.put(e, a_, 'b', v) for a_, v in zip((0x65C0, 0x65D0, 0x5FB6, 0x5FB7), fl)]; K.put(e, 0x86E4, 'f', -1.); e.call(0xBC87C, regs={4: 0})
        fo, st = tab(0xAF1A8, rpm), tab(0xAF1B4, rpm); sl = t_ < fo and not any(fl); w = min(old - st, fo) if sl else t_; return near(K.get(e, 0x86E0, 'f'), fo) and near(K.get(e, 0x86E4, 'f'), st if sl else -1.) and near(K.get(e, 0x856C, 'f'), w) and near(K.get(e, 0x85E4, 'f'), max(w, t_)), sl
    trial('B8', '[86E0] the slow fall works only under this request, by rpm; [86E4] most it may fall in a pass; [856C] the floor that gives; the result [85E4] is the larger of it and [8564]', 300, fall)
    K.fuzz('B9', 0xBC608, {0x8C54: ('b', B), 0x8C50: ('f', (0., 300.)), 0x85E4: ('f', (0., 300.))}, lambda x: {0x855C: ('f', min(x[0x85E4], x[0x8C50]) if x[0x8C54] else x[0x85E4])}, 60, stubs=N1, regs={4: 0}, text='[855C] the request after the cap of another control unit')
    K.fuzz('B10', 0xBC57C, {0x855C: ('f', [20., 300., 499., 501., 600.]), 0x679C: ('f', (700., 7000.))}, lambda x: {0x8558: ('f', min(x[0x855C], tab(0xAF158, x[0x679C])))}, 60, stubs=N1, regs={4: 0}, text='[8558] the final torque request (logged RQTQ) = [855C], at most 500')
    K.fuzz('B11', 0xBC468, {0x679C: ('f', (700., 7000.)), 0x8558: ('f', (0., 300.)), 0x90A8: ('f', [0., .5, 1.])}, lambda x: {0x86C4: ('f', tab(0xAF144, x[0x679C])), 0x8554: ('f', div(x[0x8558], tab(0xAF144, x[0x679C])))}, 60, stubs=N1, regs={4: 0}, text='[86C4] base torque at this rpm')
    # --- C: throttle target and its test
    def final():
        bits = lambda v: T.f2b(v); e = K.machine(N1); v = {0x8444: f32(u(0, 90)), 0x8440: 0., 0x8798: f32(u(0, 20)), 0x842C: f32(u(0, 86)), 0x8438: f32(u(0, 86)), 0x8548: f32(u(0, 86))}; [K.put(e, a_, 'f', q_) for a_, q_ in v.items()]; e.call(0xBBF98, regs={4: 0}); w = min(max(v[0x8444], v[0x8798]), 86.); return near(K.get(e, 0x842C, 'f'), w) and K.get(e, 0x8544, 'f') == v[0x842C] and K.get(e, 0x8548, 'f') == K.get(e, 0x8438, 'f'), w > 40
    trial('C1', '[8544] = plate target of the last pass, [8548] = second copy of [8438]', 60, final)
    def idle(): e = K.machine(N1); a_, r_, p_ = f32(u(0, 200)), ch([800., 2000., 5000.]), ch([500., 700., 760.]); [K.put(e, k_, 'f', v) for k_, v in ((0x87B0, a_), (0x679C, r_), (0x6898, p_))]; e.call(0xBD7C0, regs={4: 0}); x_ = tab(0xAF1CC, a_); return near(K.get(e, 0x879C, 'f'), x_) and near(K.get(e, 0x87B4, 'f'), tab(0xAF194, p_)) and near(K.get(e, 0x87B8, 'f'), rom(0xBDD9C, {4: 0xAF398}, K.get(e, 0x87DC, 'f'), r_).fr(0)), p_
    trial('C2', '[879C] plate angle for the idle air wanted at sea level; [87B4] correction for outside pressure; [87B8] the angle after it', 60, idle)
    K.fuzz('C3', 0xBB400, {0x7C78: ('f', [1800., 7999., 8001., 9000.]), 0x6624: ('f', [800.])}, lambda x: {0x5E28: ('f', max(x[0x7C78], C(0xF8900)))}, 30, stubs={**N1, 0x58524: 0, 0x2B220: 0}, regs={4: 0}, text='[5E28] rpm above which a gearbox request is ignored: never under 8000')
    def follow():
        al, hi_, fl, ft = ch([0, 1, 1]), ch([200., 400., 600.]), ch(B), ch(B); a_ = f32(u(30, 40)); b_ = f32(a_ + ch([-30., -11.3, 0., 3.1, 11.3, 30.])); x0, x1 = ch([0., 5., 20., 60.]), ch([0., 5., 20., 60.]); n = [ch([0, 30, 124, 249, 624]) for _ in range(4)]; old9 = ch(B); e = K.machine(N1); [K.put(e, *x_) for x_ in ((0x9768, 'b', al), (0x6624, 'f', hi_), (0x9774, 'b', fl), (0x8CE0, 'f', a_), (0x44B4, 'f', b_), (0x9758, 'f', x0), (0x975C, 'f', x1), (0x2508, 'h', P(ft)), (0x9775, 'b', old9), (0x9769, 'b', 0))]; [K.put(e, 0x9760 + 2 * i, 'h', v) for i, v in enumerate(n)]; e.call(0xBBCF8, regs={4: 0})
        f_ = 1 if hi_ >= 500 else 0 if hi_ < 300 else fl; lim = tab(0xAC284, x1); w = [0] * 4
        if al: i = 3 if abs(a_ - b_) < lim else 2 if not f_ else 0 if b_ >= a_ else 1; w[i] = sat(n[i])
        bad = w[0] >= word(0xAC26C, x0) and w[0] or w[1] >= word(0xAC278, x0) or w[2] >= 625; return near(K.get(e, 0x976C, 'f'), lim) and K.get(e, 0x9774, 'b') == f_ and g(e, 'h', 0x9760, 0x9762, 0x9764, 0x9766) == w and g(e, 'b', 0x9775, 0x2508) == ([1, 1] if bad else [old9, ft]), (al, f_, w.index(max(w)), bool(bad))
    trial('C4', '[976C] error allowed, degrees, by target; [9774] engine running (on at 500 rpm, off under 300); counts of 8 ms: [9762] plate too far CLOSED, [9764] either way with the engine off (limit 625), [9766] within the allowed error; a limit reached: [9775] = 1, and [2508] = 1 kept', 400, follow)
    TEST = ((0xBB9EA, (0x6508, 0x650C)), (0xBBF98, (0x8450, 0x8454, 0x8458)), (0xBC328, (0x845C, 0x8460)), (0xBC87C, (0x863C, 0x8640, 0x8644)), (0xBD7C0, (0x87BC, 0x87C0)), (0xBD914, (0x8CE8, 0x8CEC)))
    for i, (fn, cells_) in enumerate(TEST, 5):
        def self_(fn=fn, cells_=cells_):
            m = ri(0, len(cells_)); e = K.machine({**man, 0x297A0: 0, 0x299BC: 0}); [K.put(e, a_, 'f', u(0, 90)) for a_ in (0x842C, 0x8444, 0x8798, 0x6624, 0x6350, 0x20F4, 0x2138, 0x87B0, 0x8564, 0x65FC)]; [K.put(e, a_, 'f', -77.) for a_ in cells_]; e.call(fn, regs={4: m}); v = [K.get(e, a_, 'f') for a_ in cells_]; VAL.setdefault(fn, {}).setdefault(m, set()).add(round(v[m - 1], 4) if m else None); return all((v[j] != -77.) == (j == m - 1) for j in range(len(cells_))) and len(VAL[fn][m]) == 1, m
        VAL = {} if i == 5 else VAL
        trial(f'C{i}', ' '.join(f'[{a_:04X}]' for a_ in cells_) + f' = results of 0x{fn:06X} on fixed test numbers, one per test; always the same', 60, self_)
    if on('C'): print('test results:', {hex(k_): {m: list(q_)[0] for m, q_ in sorted(v.items()) if m} for k_, v in VAL.items()})
    K.done()
