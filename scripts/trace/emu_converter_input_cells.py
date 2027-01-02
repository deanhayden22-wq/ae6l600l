#!/usr/bin/env python3
"""Item 843 (plan row 643): which sensor is on which input of the analog converter.
   python3 scripts/trace/emu_converter_input_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(843); M.K = K; B = [0, 1]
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
    random.seed(843)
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
    CH = {i_: 0x4024 + 2 * i_ for i_ in range(32)}; V = 5 / 65536.; rw = lambda: ri(0, 65535)
    # --- A: the converter and what reads each input
    def one(fn_, chs, dst, conv, kind='f', setup=(), stubs={}, tol=.01, regs={}):
        def t():
            v_ = {c_: rw() for c_ in chs}; e = K.machine(stubs); R(e, *[(CH[c_], 'h', q_) for c_, q_ in v_.items()], *setup); e.call(fn_, regs=regs); got = g(e, kind, *dst); w = conv(v_); return all(near(p_, q_, tol) for p_, q_ in zip(got, w)), ri(0, 1)
        return t
    trial('A1', 'inputs 0 and 2: the two throttle sensors, in volts [6230] [6234]; [4026] input 1 is copied beside them to [623E] and not used further', 60, one(0x1D700, (0, 2), (0x6230, 0x6234), lambda v_: (v_[0] * V, v_[2] * V)))
    trial('A2', 'input 1 [4026] -> [623E]', 30, one(0x1D700, (1,), (0x623E,), lambda v_: (v_[1],), 'h'))
    trial('A3', 'input 3 [402A]: reference of the converter check, in volts [8DE8]', 30, one(0x58992, (3,), (0x8DE8,), lambda v_: (v_[3] * V,)))
    trial('A4', 'input 5 [402E]: air pump pressure sensor [4108] = 300 + 165 x volts, mmHg', 60, one(0x56EC, (5,), (0x4108,), lambda v_: (300 + 165 * v_[5] * V,)))
    trial('A5', 'input 8 [4034]: supply of the throttle motor control, copied to [659E]', 30, one(0x2262C, (8,), (0x659E,), lambda v_: (v_[8],), 'h'))
    trial('A6', 'inputs 9 and 10 [4036] [4038]: the two pedal sensors, first words [4120] [4122]', 40, one(0x5834, (9, 10), (0x4120, 0x4122), lambda v_: (v_[9], v_[10]), 'h', setup=((0x8DA8, 'h', 32767), (0x8DAA, 'h', 32767), (0x8DAC, 'h', 0), (0x8DAE, 'h', 0))))
    def tum(): v_ = (rw(), rw()); e = K.machine(); R(e, (CH[11], 'h', v_[0]), (CH[17], 'h', v_[1]), (0x8DD0, 'f', 20.), (0x8DD4, 'f', 21.), (0x8DD8, 'f', 1.), (0x8DDC, 'f', 2.)); e.call(0xD4EC); return near(g(e, 'f', 0x44A8)[0], v_[0] * V * 20 + 1, .05) and near(g(e, 'f', 0x44AC)[0], v_[1] * V * 21 + 2, .05), ri(0, 1)
    trial('A7', 'inputs 11 and 17 [403A] [4046]: tumble valve positions 1 and 2', 40, tum)
    def frt(): x_ = rw(); e = K.machine(); R(e, (0x4101, 'b', 1), (CH[12], 'h', x_), (0x40D8, 'b', 0), (0x2050, 'f', 2.2)); e.call(0x5376, regs={4: 0}); return near(g(e, 'f', 0x40D0)[0], x_ * V, .001), ri(0, 1)
    trial('A8', 'input 12 [403C]: front oxygen sensor current signal, in volts [40D0]', 30, frt)
    def pin(): v_ = (rw(), rw()); e = K.machine({0x582D2: 0, 0x584C8: 0}); R(e, (CH[25], 'h', v_[0]), (CH[13], 'h', v_[1])); e.call(0x6C00A); return g(e, 'h', 0x9578, 0x957A) == list(v_), ri(0, 1)
    trial('A9', 'inputs 25 and 13 [4056] [403E]: two front oxygen sensor pins checked for a broken wire, [9578] [957A]', 30, pin)
    def ohm(): x_ = rw(); e = K.machine(); R(e, (0x40F6, 'b', 1), (0x40F7, 'b', 0), (CH[16], 'h', x_), (0x40C4, 'f', 80.), (0x40C8, 'f', 80.)); e.call(0x5004, regs={4: 0}); return near(g(e, 'f', 0x40B8)[0], max(x_ * V, .1), .001), ri(0, 1)
    trial('A10', 'input 16 [4044]: front oxygen sensor resistance pulse, volts [40B8]', 30, ohm)
    trial('A11', 'inputs 18 to 21 [4048] to [404E]: current of the four cam valve outputs, [43CC] to [43D8]', 60, one(0xC374, (18, 19, 20, 21), (0x43CC, 0x43D0, 0x43D4, 0x43D8), lambda v_: [max(v_[c_] * V * F(0xC00C8) + F(0xC00CC), 0.) for c_ in (18, 19, 20, 21)], tol=.02))
    trial('A12', 'input 22 [4050]: rear oxygen sensor, volts [43FC]', 30, one(0xC5FC, (22,), (0x43FC,), lambda v_: (v_[22] * V,), tol=.0001))
    for s_, fn_, c_, d_, tb, t_ in (('A13', 0x81C0, 26, 0x41E8, 0xAF48C, 'input 26 [4058]: fuel temperature [41E8], which nothing reads'), ('A14', 0x6584, 29, 0x4144, 0xAF474, 'input 29 [405E]: coolant temperature [4144]'), ('A15', 0x5978, 30, 0x4128, 0xAF480, 'input 30 [4060]: intake air temperature [4128]')):
        trial(s_, t_, 50, one(fn_, (c_,), (d_,), lambda v_, c_=c_, tb=tb: (tab(tb, f32(v_[c_] * V)),), tol=.1))
    trial('A16', 'input 28 [405C]: [4110] = -150 + 250 x volts, which nothing reads', 30, one(0x5790, (28,), (0x4110,), lambda v_: (-150 + 250 * v_[28] * V,), tol=.1))
    def bat(): x_ = rw(); e = K.machine(); R(e, (0x402C, 'h', x_)); e.call(0x5A18); return near(g(e, 'f', 0x4130)[0], x_ * 20 / 65536., .01), ri(0, 1)
    trial('D1', 'input 4 [402C]: battery voltage [4130] = value x 20 / 65536', 30, bat)
    lw = {rl(a_) for a_ in range(0, 0x100000, 4)}; lw2 = {rl(a_) for a_ in range(2, 0xFFFFC, 4)}
    def nobody(): a_ = (0x4030, 0x4052, 0x4054)[ri(0, 2)]; q_ = 0xFFFF0000 | a_; return q_ not in lw and q_ not in lw2 and 0xFFFF4024 in lw, a_
    trial('D2', 'no full address of [4030] [4052] [4054] (inputs 6, 23, 24) is stored anywhere in the ROM', 12, nobody)
    K.done()
