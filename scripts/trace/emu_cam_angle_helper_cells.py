#!/usr/bin/env python3
"""Item 846 (plan row 646): cam angle cells and cam tests.
   python3 scripts/trace/emu_cam_angle_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(846); M.K = K; B = [0, 1]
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
    random.seed(846)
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
    PT = 0x66234; pc = lambda c_, i_: rl(PT + 60 * c_ + 4 * i_) & 0xFFFF; lim = lambda v_, a_, b_: min(max(v_, a_), b_)
    trial('A1', 'the cell list 0x066234 gives cam 1 and cam 2 (60 bytes on) the same fifteen cells', 6, lambda: ([pc(0, i_) for i_ in (2, 4, 6, 9, 12)] == [0x914C, 0x915C, 0x916C, 0x9184, 0x919C] and [pc(1, i_) for i_ in (2, 4, 6, 9, 12)] == [0x9150, 0x9160, 0x9170, 0x9188, 0x91A0], ri(0, 1)))
    def ang():
        c_ = ri(0, 1); a_, r_, o2, o3 = u(0, 160), u(0, 160), u(0, 150), u(0, 150); e = K.machine(); R(e, (0x6624, 'f', u(600, 7900)), (0x6350, 'f', 80.), (0x44D4 + 4 * c_, 'f', a_), (0x44C4 + 4 * c_, 'f', r_), (pc(c_, 2), 'f', o2), (pc(c_, 3), 'f', o3)); e.call(0x618A8, regs={4: PT + 60 * c_, 5: c_})
        n2 = (min(a_, 150.) + o2) / 2; n3 = o3 + .9375 * (n2 - o3)
        return near(g(e, 'f', pc(c_, 2))[0], n2, .01) and near(g(e, 'f', pc(c_, 3))[0], n3, .01) and near(g(e, 'f', pc(c_, 4))[0], lim(n2 - o3, -20., 20.), .02) and near(g(e, 'f', pc(c_, 14))[0], r_, .001), (c_, int(abs(n2 - o3) > 20))
    trial('A2', '[914C] [9150] = mean of the cam angle [44D4] [44D8] (150 at most) and its own last value; [915C] [9160] = its change since the last pass, 20 degrees at most; the raw angle [44C4] [44C8] is only copied to [91AC] [91B0]', 120, ang)
    def pos():
        c_ = ri(0, 1); a_, z_, o_ = u(0, 120), u(10, 50), u(0, 60); e = K.machine(); R(e, (0x6624, 'f', 3000.), (pc(c_, 2), 'f', a_), (0x36D8 + 8 * c_, 'f', z_), (pc(c_, 6), 'f', o_), (pc(c_, 5), 'f', 0.), (pc(c_, 7), 'f', 0.)); e.call(0x61968, regs={4: PT + 60 * c_, 5: c_}); p_ = max(a_ - z_, 0.)
        return near(g(e, 'f', pc(c_, 5))[0], p_, .01) and near(g(e, 'f', pc(c_, 6))[0], o_ + .9375 * (p_ - o_), .01), (c_, int(p_ > 0))
    trial('A3', 'cam position [9164] [9168] = that angle less the learned zero [36D8] [36E0], never negative; [916C] [9170] = the position smoothed (15/16 new)', 100, pos)
    def err():
        c_ = ri(0, 1); t_, p_, o_, r_, rpm = u(0, 30), u(0, 30), u(-20, 20), u(-100, 100), u(600, 7000); e = K.machine(); R(e, (0x6624, 'f', rpm), (0x9230 + 4 * c_, 'f', t_), (pc(c_, 5), 'f', p_), (pc(c_, 9), 'f', o_), (pc(c_, 11), 'f', r_)); e.call(0x619E0, regs={4: PT + 60 * c_, 5: c_}); n_ = t_ - p_
        return near(g(e, 'f', pc(c_, 9))[0], n_, .01) and near(g(e, 'f', pc(c_, 12))[0], ((n_ - o_) * rpm / 60 + r_) / 2, .3), (c_, int(n_ > 0))
    trial('A4', 'cam error [9184] [9188] = target less position, positive = cam behind; [919C] [91A0] = its change a pass times rpm / 60, mean of two passes', 100, err)
    def clr(): c_ = ri(0, 1); e = K.machine(); [R(e, (pc(k_, i_), 'f', 7.)) for k_ in (0, 1) for i_ in range(15)]; e.call(0x61A90, regs={4: PT + 60 * c_}); return all(g(e, 'f', pc(c_, i_))[0] == 0. for i_ in range(1, 15)) and all(g(e, 'f', pc(1 - c_, i_))[0] == 7. for i_ in range(15)), c_
    trial('A5', 'at a restart or sensor fault the cells of one cam go to 0', 10, clr)
    def drv(): e = K.machine(); [R(e, (0x44C4 + 4 * i_, 'f', 9.), (0x44D4 + 4 * i_, 'f', 9.), (0x44E4 + i_, 'b', 0)) for i_ in range(4)]; e.call(0xD8D0); return all(g(e, 'f', 0x44C4 + 4 * i_)[0] == 0. and g(e, 'f', 0x44D4 + 4 * i_)[0] == 0. and g(e, 'b', 0x44E4 + i_)[0] == 3 for i_ in range(4)), ri(0, 1)
    trial('B1', 'the driver starts with angle 0 and count result 3 (not known) for all four cams', 6, drv)
    def duty(): c_ = ri(0, 3); x_ = u(0, 1); s_ = [0, 1][ri(0, 1)]; sent = []; e = K.machine({0xC51C: lambda q_: sent.append(1) or 0} if False else {0xC51C: 0}); R(e, *[(0x43F8 + i_, 'b', s_) for i_ in range(4)], *[(0x43DC + 4 * i_, 'f', .5) for i_ in range(4)]); e.call(0xBE74, regs={4: c_}, fregs={4: x_}); w_ = [.5] * 4; w_[c_] = x_; return all(near(p_, q_, 1e-6) for p_, q_ in zip(g(e, 'f', 0x43DC, 0x43E0, 0x43E4, 0x43E8), w_)), c_
    trial('B2', '[43DC + 4 x] = duty asked for cam oil valve output x, 0 to 1', 40, duty)
    LS = (0x982F4, 0x98354); lc = lambda c_, i_: rl(LS[c_] + 4 * i_) & 0xFFFF
    def chg(): c_ = ri(0, 1); t_, o_, rpm = u(0, 30), u(0, 30), [u(300, 499), u(501, 6000)][ri(0, 1)]; e = K.machine(); R(e, (0x6624, 'f', rpm), (0x9244 + 4 * c_, 'f', t_), (lc(c_, 10), 'f', o_), (lc(c_, 11), 'f', 99.)); e.call(0x91128, regs={4: LS[c_], 5: c_}); return lc(c_, 11) == (0xAC08, 0xAC24)[c_] and near(g(e, 'f', lc(c_, 11))[0], t_ - o_ if rpm >= 500 else 99., .01) and near(g(e, 'f', lc(c_, 10))[0], t_, .001), (c_, int(rpm >= 500))
    trial('C1', '[AC08] [AC24] = change of the cam target since the last pass, kept still under 500 rpm', 60, chg)
    def rat(): c_ = ri(0, 1); a_, b_ = ri(0, 60), [0, ri(1, 60)][ri(0, 1)]; a_ = min(a_, b_); e = K.machine(); R(e, (lc(c_, 8), 'h', a_), (lc(c_, 9), 'h', b_)); e.call(0x90F9E, regs={4: LS[c_]}); w_ = 0xFFFF if not b_ else int(a_ / b_ * 8192); return lc(c_, 3) == (0xAC1A, 0xAC36)[c_] and abs(g(e, 'h', lc(c_, 3))[0] - w_) <= 2, (c_, int(b_ > 0))
    trial('C2', '[AC1A] [AC36] = drives with the cam test finished / drives counted, 8192 = 1, 65535 = no drive counted yet', 60, rat)
    K.done()
