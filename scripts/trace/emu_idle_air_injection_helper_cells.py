#!/usr/bin/env python3
"""Item 845 (plan row 645): idle air cells by coolant, injector times, rough firing counts, rear trim flags.
   python3 scripts/trace/emu_idle_air_injection_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(845); M.K = K; B = [0, 1]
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
    random.seed(845)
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
    MAN = [(rl(0x63FC4 + 12 * i_), rl(0x63FC8 + 12 * i_) & 0xFFFF, rl(0x63FCC + 12 * i_) & 0xFFFF) for i_ in range(10)]; AUT = [(rl(0x6403C + 12 * i_), rl(0x64040 + 12 * i_) & 0xFFFF, rl(0x64044 + 12 * i_) & 0xFFFF) for i_ in range(10)]; ALT = {3: 0xAEA58, 4: 0xAEA08, 8: 0xAEA30, 9: 0xAE9CC}
    BASE = ((0x6254, 'b', 0), (0x65C0, 'b', 0), (0x88E8, 'b', 0), (0x88E9, 'b', 7), (0x65FC, 'f', 50.), (0x8928, 'f', 100.), (0x87E4, 'b', 0), (0x87E8, 'f', 5.))
    for s_, man_, T_, t_ in (('A1', 1, MAN, 'manual car: at the start each of ten cells gets its own table at the coolant temperature'), ('A2', 0, AUT, 'automatic: the other ten cells, the same way')):
        def seed():
            x_ = u(-45, 115); k_ = ri(0, 1); e = K.machine({0x22CF4: man_, 0x2F8EA: 0}); R(e, *BASE, (0x6350, 'f', x_), (0x8A9D, 'b', k_)); e.call(0x500E8)
            return all(near(g(e, 'f', d_)[0], tab(ALT[i_] if (not man_ and k_ and i_ in ALT) else q_, f32(x_)), .01) for i_, (q_, d_, o_) in enumerate(T_)), int(x_ > 60)
        trial(s_, t_, 40, seed)
        def run():
            i_ = ri(0, 9); q_, d_, o_ = T_[i_]; x_ = u(-45, 115); old = tab(q_, f32(x_)) + u(-1.2, .8) if ri(0, 1) else u(2, 15); e = K.machine({0x22CF4: man_, 0x2F8EA: 0}); R(e, *BASE, (0x6350, 'f', x_), (0x8970, 'b', 1), (0x90BE, 'b', 0), (0x69E4, 'b', 0), (0x8A9D, 'b', 0), *[(b_, 'f', 5.) for _, b_, _ in T_], (d_, 'f', old)); e.call(0x50222); new = tab(q_, f32(x_)); up = f32(f32(old) + .5) > new
            return near(g(e, 'f', d_)[0], new if up else old, .01), int(up)
        trial(s_.replace('A', 'B'), t_.split(':')[0] + ': each pass a cell takes the table value, unless that is 0.5 or more above the cell; then the cell stays', 60, run)
    SEL = {(1, 1): 0, (1, 2): 1, (1, 3): 2, (1, 4): 3, (1, 7): 3, (1, 8): 4, (0, 1): 5, (0, 2): 6, (0, 3): 7, (0, 4): 8, (0, 7): 8, (0, 8): 9}
    for s_, man_, T_ in (('C1', 1, MAN), ('C2', 0, AUT)):
        def sel():
            z_, c_ = ri(0, 1), [1, 2, 3, 4, 7, 8][ri(0, 5)]; cold = ri(0, 1); e = K.machine({0x22CF4: man_, 0x2F8EA: 0}); R(e, *BASE, (0x6350, 'f', 85.), (0x8970, 'b', c_), (0x90BE, 'b', z_), (0x69E4, 'b', cold), (0x8A9D, 'b', 0)); [R(e, (d_, 'f', -5. - i_)) for i_, (_, d_, _) in enumerate(T_)]; want = SEL[z_, c_] + (1 if c_ == 7 and cold else 0); e.call(0x50222); got = g(e, 'f', 0x87EC)[0]
            return near(got, -5. - want, .01), (z_, c_)
        trial(s_, ('manual' if man_ else 'automatic') + ': [87EC] takes the cell chosen by the idle state [8970] and by [90BE] (1 = tumble valves closed); state 7 uses the state 4 cell, or the state 8 cell while the engine is cold ([69E4] = 1)', 150, sel)
    def inj():
        w_ = [ri(0, 40000) for _ in range(4)]; off = [ri(0, 1) for _ in range(4)]; dt = u(200, 1500); e = K.machine(); R(e, (0x734C, 'f', dt), *[(0x7DA8 + 40 * i_ + 20, 'w', q_) for i_, q_ in enumerate(w_)], *[(0x7DA9 + 40 * i_, 'b', q_) for i_, q_ in enumerate(off)]); e.call(0x3D648)
        return all(near(g(e, 'f', 0x7D94 + 4 * i_)[0], 0 if off[i_] else w_[i_] / 4, .1) and near(g(e, 'f', 0x7D84 + 4 * i_)[0], 0 if off[i_] else w_[i_] / 4 + dt, .1) for i_ in range(4)), sum(off)
    trial('D1', 'injector time of each cylinder, us: [7D94 + 4 x] without and [7D84 + 4 x] with dead time; both 0 when the injector is off', 80, inj)
    def rough():
        c_ = ri(0, 3); s0 = [ri(0, 3) for _ in range(8)]; x_ = u(0, 20000); rpm = u(700, 6500); q_ = u(.1, 1.); e = K.machine({0x22CF4: 1, 0x21D9A: 0}); R(e, (0x99B4, 'f', x_), (0x6624, 'f', rpm), (0x6540, 'f', q_), (0x7AA0, 'b', 1), (0x7C18, 'b', 1), *[(0x7A98 + i_, 'b', v_) for i_, v_ in enumerate(s0)]); e.call(0x37710, regs={4: c_}); lim = g(e, 'f', 0x7AA4)[0] * g(e, 'f', 0x7AA8)[0]; w_ = list(s0)
        if x_ > lim: w_[c_] += 1; w_[4 + c_] = 0
        else:
            if w_[4 + c_] > 1: w_[c_] = 0
            w_[4 + c_] += 1
        return g(e, 'b', *range(0x7A98, 0x7AA0)) == w_, int(x_ > lim)
    trial('E1', 'rough and smooth firing counts per cylinder: a firing rougher than the limit adds 1 to [7A98 + cyl] and clears [7A9C + cyl]; a smooth one adds 1 to [7A9C + cyl], and the third in a row clears the rough count', 150, rough)
    def side(): a_, b_ = (u(0, .9), 0); b_ = a_ + [u(-.02, .02), u(-.5, .5)][ri(0, 1)]; o_ = ri(0, 1); e = K.machine(); R(e, (0x78B8, 'f', a_), (0x78B4, 'f', b_), (0x7913, 'b', o_)); e.call(0x352DE, regs={5: 0}); a_, b_ = f32(a_), f32(b_); w_ = 1 if a_ <= b_ else 0 if f32(a_ - C(0xCC0E8)) > b_ else o_; return g(e, 'b', 0x7913) == [w_], w_
    trial('F1', '[7913] = 1 when the smoothed rear sensor volts [78B4] are at or above the target [78B8], 0 when 0.0048 V below it', 100, side)
    def snap(): a_, b_ = ri(0, 1), ri(0, 1); e = K.machine({0x358A0: 0, 0x359A4: 0, 0x35DE4: 0, 0x35E2C: 0, 0x35E64: 0}); R(e, (0x7986, 'b', 1), (0x6254, 'b', a_), (0x8F24, 'b', b_)); e.call(0x3580C); return g(e, 'b', 0x798A, 0x798B) == [a_, b_], (a_, b_)
    trial('F2', '[798A] = [6254] and [798B] = [8F24], copied once per pass of the rear trim learning', 30, snap)
    def cap(): x_ = [0., u(1e-7, 1e-3), 0.][ri(0, 2)]; o_ = ri(0, 1) * 128; e = K.machine(); R(e, (0x7D68, 'f', x_), (0x7878, 'f', 0.), (0x6A30, 'f', 1.), (0x6A34, 'f', .5), (0x6A52, 'b', 32), (0x6A53, 'b', o_)); e.call(0x2782C, regs={4: 0x63818 + 4, 5: 0}); w_ = 128 if f32(x_) >= C(0xC4280) else 0; return g(e, 'b', 0x6A53) == [w_ if f32(x_) >= C(0xC4280) else o_ if f32(x_) >= C(0xC427C) else 0], w_
    trial('G1', '[6A53] bit 7 = 1 while fuel is injected ([7D68] at or above 0x0C4280), 0 when it is cut', 60, cap)
    def tm(x_, m_): e = K.machine({0x5EB32: 0}); R(e, (0x8F16, 'b', m_), (0x7EE0, 'f', x_), (0x7EC0, 'f', 69.), (0x7EC4, 'f', 69.), (0x6624, 'f', 2000.), (0x62F8, 'f', 20.), (0x6350, 'f', 80.)); e.call(0x3F368); return g(e, 'f', 0x7E90)[0]
    def two(): x_ = u(0, 25); m_ = [0, 2][ri(0, 1)]; return near(tm(x_, m_) - tm(0., m_), x_ if m_ == 2 else 0., .01), m_
    trial('G2', '[7EE0] is added to the timing only in scan tool timing mode 2 ([8F16] = 2)', 12, two)
    K.done()
