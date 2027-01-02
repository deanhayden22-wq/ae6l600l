#!/usr/bin/env python3
"""Item 847 (plan row 647): sensor driver, heater and sensor test cells.
   python3 scripts/trace/emu_sensor_heater_test_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(847); M.K = K; B = [0, 1]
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
    random.seed(847)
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
    cl = lambda v, a_, b_: min(max(v, a_), b_)
    W = lambda a_: int.from_bytes(K.rom[a_:a_ + 2], 'big')
    def copies(sec, fn, pairs, text, kind='b', vals=None, **kw): K.fuzz(sec, fn, {s_: (kind, vals or B) for _, s_ in pairs}, lambda x: {d_: (kind, x[s_]) for d_, s_ in pairs}, 40, text=text, **kw)
    def el(): a_ = ri(0, 65535); e = K.machine(); R(e, (0x403C, 'h', a_), (0x4101, 'b', 1)); e.call(0x5376, regs={4: 0}); return near(g(e, 'f', 0x40D0)[0], a_ * 5 / 65536, .001), int(a_ > 30000)
    trial('A1', '[40D0] = front sensor signal on converter input 12, volts, before the step limit', 40, el)
    def gap(): n_, d_, b_ = ri(0, 5), ri(0, 1), ri(0, 1); e = K.machine({0x6BF0: 0, 0x4CF8: 0}); R(e, (0x40F5, 'b', n_), (0x40F4, 'b', d_), (0x40F3, 'b', b_)); e.call(0x4F5E, regs={4: 0}); go = d_ == 1 and b_ == 0; return g(e, 'b', 0x40F5)[0] == (2 if go else max(n_ - 1, 0)), (go, n_ > 0)
    trial('A2', '[40F5] = 2 when a resistance reading starts, then one less each ms', 60, gap)
    def w5(): v_ = ri(0, 255); k_ = [5, 13][ri(0, 1)]; e = K.machine(); e.call(0xCEE6, regs={4: k_, 5: v_}); return g(e, 'b', (0x444C if k_ == 5 else 0x444D))[0] == v_ and g(e, 'b', (0x444D if k_ == 5 else 0x444C))[0] == 0, k_
    trial('A3', '[444C] = answer 5 of the driver chips, stored whole; answer 13 goes to [444D]', 20, w5)
    def tv():
        e = K.machine(); w_ = [ri(0, 65535), ri(0, 65535)]; s_, o_ = [u(10, 40), u(10, 40)], [u(-20, 20), u(-20, 20)]; R(e, (0x403A, 'h', w_[0]), (0x4046, 'h', w_[1]), *[(0x8DD0 + 4 * i_, 'f', s_[i_]) for i_ in B], *[(0x8DD8 + 4 * i_, 'f', o_[i_]) for i_ in B]); e.call(0xD4FC); c_ = g(e, 'h', 0x44B0, 0x44B2); q_ = [max(c_[i_] * 5 / 65536 * s_[i_] + o_[i_], 0.) for i_ in B]
        return all(near(x_, y_, .01) for x_, y_ in zip(g(e, 'f', 0x44A8, 0x44AC), q_)), int(q_[0] > 0)
    trial('B1', '[44A8] [44AC] = opening of tumble valve 1 and 2, % : smoothed volts x scale + offset, never negative', 60, tv)
    def tp():
        e = K.machine(); w_ = [ri(4000, 60000), ri(4000, 60000)]; lo = 3539; bad = ri(0, 1); w_[0] = 100 if bad else w_[0]; old = ri(4000, 60000); R(e, (0x4024, 'h', w_[0]), (0x4028, 'h', w_[1]), *[(0x8DB8 + 2 * i_, 'h', 63675) for i_ in B], *[(0x8DBC + 2 * i_, 'h', lo) for i_ in B], (0x44BC, 'h', old), (0x44BE, 'h', old)); e.call(0xD658); c_ = [old if bad else w_[0], w_[1]]
        return all(near(x_, c_[i_] * 5 / 65536 * F(0xC00D4 + 4 * i_) + F(0xC00DC + 4 * i_), .02) for i_, x_ in enumerate(g(e, 'f', 0x44B4, 0x44B8))), bad
    trial('B2', '[44B4] [44B8] = throttle plate from sensor 1 and 2; one reading outside the range is skipped', 60, tp)
    K.fuzz('C1', 0x13108, {0x5C30: ('f', (0, 40)), 0x5C71: ('b', B), 0x64D8: ('f', (0, 10)), 0x5C60: ('f', (0, 10)), 0x67EE: ('h', [5000])}, lambda x: {0x5C71: 1 if x[0x5C30] >= 20 else x[0x5C71]}, 60, stubs={0x22F92: 0}, text='[5C71] = 1 once the heater duty is 20 % or more')
    K.fuzz('C2', 0x13108, {0x5C30: ('f', (0, 40)), 0x5C71: ('b', B), 0x67EE: ('h', [5000])}, lambda x: {0x5C71: 0}, 20, stubs={0x22F92: 1}, text='[5C71] = 0 with the engine stopped')
    def ht():
        us, m_, oh = [0, 1, 1, 1][ri(0, 3)], ri(0, 12), u(10, 200); e = K.machine({0xBE56C: 0}); o_ = ri(0, 1); R(e, (0x5C44, 'b', us), (0x5C6B, 'b', m_), (0x5C4A, 'b', o_), (0x5C6C, 'b', 0), (0x5C6D, 'b', 0), (0x5C49, 'b', 0)); e.call(0x12B16, regs={4: 0x63608}, fregs={4: oh, 5: u(0, 900)}); warm = g(e, 'b', 0x5C6C)[0]; w_ = 0 if not us else 1 if warm != 1 or m_ in (2, 4, 6, 8) else 0 if m_ < 8 else o_
        n_ = g(e, 'b', 0x5C4A)[0]; return n_ == w_, (us, warm, w_)
    trial('C3', '[5C4A] = 0 while the front sensor is not in use, 1 in the second step of each warm-up (modes 2, 4, 6, 8) and whenever the sensor is hot, 0 in the first step', 120, ht)
    def stp(c_, a_, lim_): n_ = ri(0, 2 * lim_); i_ = ri(0, 1); e = K.machine(); R(e, (0xA884, 'b', 1), (c_ + 2 * i_, 'h', n_)); e.call(a_, regs={4: i_, 5: 100 + i_}, stop_at=(0x9ED90,)); hit = e.pc == 0x9ED90; return hit == (n_ >= lim_), (i_, hit)
    trial('D1', '[5C7E] = P2012 count (valve 2, 10), twin of [5C7C]', 60, lambda: stp(0x5C7C, 0x8DCF2, 10)); trial('D2', '[5C82] = P2011 count (valve 2, 20), twin of [5C80]', 60, lambda: stp(0x5C80, 0x8DD28, 20))
    def cs(): a_, b_ = u(0, 150), u(0, 150); e = K.machine({0x297A0: 0}); t_ = ri(0, 1); R(e, (0x606A, 'h', c(0xC21C0) - 1 if t_ else c(0xC21C0) - 2), (0x5FFC, 'f', a_), (0x6000, 'f', b_), (0x6624, 'f', 2000.)); e.call(0x18DC0); return near(g(e, 'f', 0x6000)[0], a_ if t_ else b_, .001), t_
    trial('E1', '[6000] = cruise speed of the update before', 40, cs)
    K.fuzz('F1', 0x1EDD4, {0x62D1: ('b', [0]), 0x627A: ('h', (430, 470)), 0x2178: ('b', B), 0xA44B: ('b', B), 0xA5DF: ('b', B), 0x62AF: ('b', B)}, lambda x: {0x62AF: int(x[0x627A] >= c(0xC3090) + c(0xD61E4) and x[0x2178] == 0 and x[0xA44B] == 1 and x[0xA5DF] == 1)}, 200, stubs={0x1EF06: 0, 0x1F08A: 0, 0x1F20E: 0}, text='[62AF] = 1: key off 449 passes or more, both spring tests good, not measured yet in this key-off')
    def pl(): v_ = [u(0, 80) for _ in range(9)]; n_ = u(0, 80); e = K.machine(); R(e, *[(0x6314 + 4 * i_, 'f', x_) for i_, x_ in enumerate(v_)], (0x62DC, 'f', n_)); e.call(0x1F588); h_ = [n_] + v_[:8]; return all(near(g(e, 'f', 0x6314 + 4 * i_)[0], h_[i_], .001) for i_ in range(9)) and all(near(g(e, 'f', d_)[0], n_ - h_[k_], .002) for d_, k_ in ((0x62E4, 2), (0x62E8, 4), (0x62EC, 8))), int(n_ > h_[2])
    trial('F2', 'plate history: [631C] is 2 passes old, [6324] 4, [6334] 8; the plate changes [62E4] [62E8] [62EC] are taken from them', 40, pl)
    def hot(x):
        o = {0x6557: 1 if abs(x[0x6540] - x[0x77C8]) > .0146 else x[0x6557], 0x6558: 1 if x[0x40C8] <= 35 else 0 if x[0x40C8] > 40 else x[0x6558]}; o[0x6552] = int(o[0x6558] == 1 and x[0x67EC] > 0)
        o[0x6553] = x[0x6553] if o[0x6552] else 0 if not (x[0x40C8] < 50 and x[0x67EC] > 0 and .99 <= x[0x77C8] < 1.01) else 1 if o[0x6557] else x[0x6553]; return o
    K.fuzz('G1', 0x21B64, {0x6540: ('f', (.95, 1.05)), 0x77C8: ('f', (.97, 1.03)), 0x40C8: ('f', (30, 55)), 0x67EC: ('h', [0, 5, 900, 2000]), 0x6552: ('b', B), 0x6553: ('b', B), 0x6556: ('b', [0]), 0x6557: ('b', B), 0x6558: ('b', B)}, hot, 400, stubs={0x297E0: 0, 0x297F0: 0}, text='[6553] = 1: sensor at 35 to 50 ohm, target within 1 % of 1.0 and the signal has moved')
    def rp(): a_ = u(0, 7000); e = K.machine(); R(e, (0x6604, 'f', a_), (0x6624, 'f', 3000.)); e.call(0x23016); return near(g(e, 'f', 0x661C)[0], a_, .01) and g(e, 'f', 0x6604)[0] == f32(a_), int(a_ > 3000)
    trial('H1', '[6604] is only copied to [661C]', 20, rp)
    K.fuzz('H2', 0x23ACE, {0x67EE: ('h', [0, 5, 65534, 65535]), 0x67EA: ('h', [0, 5, 65535])}, lambda x: {0x67EE: min(x[0x67EE] + 1, 65535)}, 20, stubs={0x2F8EA: 0}, text='[67EE] one up per call'); K.fuzz('H3', 0x23ACE, {0x67EE: ('h', [0, 5, 65534, 65535])}, lambda x: {0x67EE: 0}, 10, stubs={0x2F8EA: 1}, text='[67EE] = 0 while cranking')
    def rt(fn, ab, dst):
        a_, b_ = ri(0, 60), [0, ri(1, 60)][ri(0, 1)]; a_ = min(a_, b_); e = K.machine(); R(e, (ab[0], 'h', a_), (ab[1], 'h', b_)); e.call(fn); w_ = 0xFFFF if not b_ else int(a_ / b_ * 8192); return abs(g(e, 'h', dst)[0] - w_) <= 2, int(b_ > 0)
    for i_, (fn, ab, d_) in enumerate(((0x66EBC, (0x2358, 0x2360), 0x931C), (0x66EBC, (0x235C, 0x2364), 0x931E), (0x80DEC, (0x2E40, 0x2E44), 0xA3F0), (0x81E14, (0x2E7C, 0x2E80), 0xA420), (0x81E14, (0x2E74, 0x2E78), 0xA422))): trial(f'J{i_ + 1}', f'[{d_:04X}] = [{ab[0]:04X}] / [{ab[1]:04X}], 8192 = 1, 65535 when nothing was counted', 30, lambda fn=fn, ab=ab, d_=d_: rt(fn, ab, d_))
    PV, PM = rl(0x97848) & 0xFFFF, rl(0x9784C) & 0xFFFF
    K.fuzz('K1', 0x69B10, {0x94B1: ('b', B), PV: ('f', (.9, 1.1)), PM: ('f', (.9, 1.1)), 0x94B4: ('b', B)}, lambda x: {0x94B4: int(x[0x94B1] == 1 and x[PV] <= x[PM])}, 60, text='[94B4] = 1 while the sensor value is at or under its mean')
    K.fuzz('L1', 0x82C54, {0xA4AC: ('f', [0., 20., 80.]), 0xA48E: ('h', [0, 7, 65535])}, lambda x: {0xA48E: min(x[0xA48E] + 1, 65535) if x[0xA4AC] else 0}, 30, text='[A48E] = passes with the rear heater on, 0 when off')
    def fv():
        e = K.machine({**OFF, 0x582AC: 0, 0x584C8: 1, 0x582E0: 0}); R(e, (0xA494, 'b', ri(0, 1)), (0x7C9D, 'b', 1), (0x6554, 'b', 1), (0xA4B8, 'b', ri(1, 20)), (0xA4B9, 'b', ri(1, 20)), (0x43FC, 'f', u(0, 1)), (0xA48A, 'h', ri(0, 60)), (0xA496, 'b', ri(0, 1)), (0xA495, 'b', ri(0, 1)), (0xA4BE, 'b', 1), (0xA4BF, 'b', 1), *[(a_, 'b', 0) for a_ in (0xA498, 0xA499, 0xA49A, 0xA49B)]); e.call(0x83688); p_, f_, x_, y_ = g(e, 'b', 0xA498, 0xA499, 0xA49A, 0xA49B); return x_ == f_ and (not y_ or (not f_ and g(e, 'h', 0xA48A)[0] == 0xFFFF)), (f_, y_)
    trial('M1', '[A49A] = 1 with a fail of P013A, [A49B] = 1 when a lean cut ended with no fail; both mean: test done', 400, fv)
    def cv():
        e = K.machine({0x582AC: 0, 0x582E0: 0}); R(e, (rl(0x981AC + 24) & 0xFFFF, 'b', 1), (0xA51A, 'b', 1), (0xA519, 'b', 0), (0xA508, 'h', ri(0, 400)), (0xA51C, 'f', u(0, 1)), (rl(0x981C8) & 0xFFFF, 'h', ri(0, 400)), (rl(0x981D8) & 0xFFFF, 'b', ri(0, 1)), *[(a_, 'b', 0) for a_ in (0xA50F, 0xA510, 0xA511, 0xA512)]); e.call(0x84870); a_, b_, f_, p_ = g(e, 'b', 0xA50F, 0xA510, 0xA511, 0xA512); return a_ == f_ and b_ == p_, (f_, p_)
    trial('M2', '[A50F] = 1 with a fail of P013E, [A510] = 1 with a pass', 400, cv)
    def al(): v_ = [ri(0, 65535) for _ in range(12)]; n_ = ri(0, 65535); e = K.machine(); R(e, *[(0xA7C2 + 2 * i_, 'h', x_) for i_, x_ in enumerate(v_)], (0x402E, 'h', n_)); e.call(0x8922C); return list(g(e, 'h', *[0xA7C2 + 2 * i_ for i_ in range(12)])) == [n_] + v_[:11] and near(g(e, 'f', 0xA5EC)[0], v_[11] * 5 / 65536, .001), int(v_[11] > 30000)
    trial('N1', '[A7D8] = oldest of 12 samples; the volts [A5EC] come from it', 20, al)
    K.done()
