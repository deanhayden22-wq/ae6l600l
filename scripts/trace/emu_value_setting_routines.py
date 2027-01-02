#!/usr/bin/env python3
"""Item 859 (plan row 659): small routines that set, clear or copy a value.
   python3 scripts/trace/emu_value_setting_routines.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(859); M.K = K; B = [0, 1]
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
    random.seed(859)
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
    TT = [(22416, 'Cw', 16476, 16660), (22904, 'Cw', 16480, 16684), (23064, 'Cw', 16428, 16692), (25988, 'Cw', 16478, 16712), (33060, 'Cw', 16434, 16868), (33216, 'Cw', 16472, 16876), (73450, 'L0', 8364, 0), (78802, 'PB', 23668, 0), (97756, 'B0', 24400, [1, 2, 4]), (122552, 'F0', 8452, 8452), (124806, 'F0', 8512, 8520), (129656, 'F0', 8604, 8604), (130326, 'Cf', 17404, 25504), (130546, 'Cf', 16688, 25520), (130576, 'F0', 8612, 8612), (143604, 'L0', 8736, 0), (150688, 'L0', 8764, 0), (150704, 'L0', 8764, 0), (151256, 'P', 8776, 1), (156678, 'Cb', 26102, 27089), (157524, 'L0', 9012, 0), (170964, 'P', 9568, 0), (180752, 'P', 12604, 29175), (186234, 'P', 12624, 29233), (186256, 'P', 12624, 0), (189274, 'B0', 29236, [2]), (190472, 'P', 12628, 29288), (219112, 'F0', 12684, 12684), (225560, 'F0', 12692, 12700), (269700, 'F0', 12804, 12804), (307848, 'P', 13224, 0), (324328, 'Cf', 34128, 33844), (340542, 'Cb', 26047, 35456), (342462, 'Cb', 36422, 35553), (350670, 'Cf', 35928, 35920), (350712, 'Cb', 24468, 35961), (352088, 'Cb', 26025, 36048), (352290, 'P', 13428, 0), (379426, 'P', 13970, 0), (380480, 'P', 14004, 0), (386916, 'PB', 36619, 0), (386996, 'PB', 36638, 0), (387034, 'PP', 36620, 0), (387050, 'P', 36620, 0), (387106, 'PB', 36622, 0), (387112, 'PB', 36623, 0), (387118, 'PB', 36624, 0), (387124, 'PP', 14008, 0), (387180, 'PB', 36639, 0), (387192, 'PB', 36626, 0), (387198, 'PB', 36641, 0), (387204, 'PB', 36640, 0), (387210, 'PB', 36643, 0), (387216, 'PB', 36616, 0), (387222, 'PB', 36617, 0), (387228, 'PB', 36627, 0), (387268, 'PB', 36628, 0), (387274, 'PB', 36629, 0), (387280, 'PB', 36630, 0), (395358, 'F0', 14024, 14032), (443350, 'P', 9368, 0), (444120, 'P', 9372, 0), (444136, 'P', 9374, 0), (444672, 'P', 9376, 0), (444688, 'P', 9378, 0), (445872, 'P', 9380, 0), (452692, 'PP', 9456, 0), (457732, 'P', 9476, 0), (465510, 'P', 9564, 0), (481222, 'P', 11244, 0), (481238, 'P', 11246, 0), (481254, 'P', 11248, 0), (481270, 'P', 11250, 0), (481286, 'P', 11252, 0), (481302, 'P', 11254, 0), (513004, 'P', 11808, 0), (516756, 'P', 11812, 41792), (521882, 'P', 11820, 0), (523006, 'P', 11832, 0), (523434, 'P', 11836, 0), (523450, 'P', 11838, 0), (534544, 'P', 11960, 0), (543086, 'B0', 42257, [1]), (549004, 'Cf', 17148, 42372), (549014, 'B0', 42377, [1, 3, 4]), (553092, 'P', 12096, 0), (556812, 'P', 12104, 0), (574376, 'P', 12410, 0), (574396, 'P', 12408, 0), (576832, 'B0', 43068, [1, 4, 5]), (577684, 'B0', 43084, [1]), (578004, 'B0', 43092, [1]), (585698, 'P', 12464, 0), (587814, 'P', 12476, 0), (589092, 'B0', 43986, [1]), (590812, 'B0', 44028, [1]), (616392, 'B0', 44340, [12]), (624970, 'PB', 45130, 0), (646648, 'P', 14060, 0), (681932, 'Cb', 13532, 44991), (684296, 'P', 15516, 7), (381048, 'PB', 36626, 0), (381084, 'PB', 36616, 0), (381120, 'PB', 36617, 0), (381156, 'PB', 36627, 0), (381192, 'PB', 36628, 0), (379442, 'P', 13970, 1), (452676, 'PP', 9452, 0)]
    e = K.machine(); hi = 0xFFFF0000
    pick = lambda *k: [t for t in TT if t[1] in k]
    def each(sec, text, kinds, one, n=3):
        L = pick(*kinds); it = iter([(t, i) for t in L for i in range(n)]); trial(sec, text, len(L) * n, lambda: (one(*next(it)), ri(0, 1)))
    w4 = lambda a_: e.read(hi + a_, 4) & 0xFFFFFFFF; w2 = lambda a_: e.read(hi + a_, 2) & 65535; w1 = lambda a_: e.read(hi + a_, 1) & 255
    fill = lambda a_, n_: [e.write(hi + a_ + i, 1, ri(1, 255)) for i in range(n_)]
    def go(fn, **k): e.steps = 0; e.call(fn, **k)
    def l0(t, i): fill(t[2], 4); go(t[0]); return w4(t[2]) == 0xFFFF
    each('A1', 'each kept count is set to 0 with its inverse', ['L0'], l0)
    def f0(t, i): [fill(a_, 8) for a_ in (t[2], t[3])]; go(t[0]); return all(w4(a_) == 0 and w4(a_ + 4) == 0xFFFFFFFF for a_ in (t[2], t[3]))
    each('A2', 'each kept float is set to 0.0', ['F0'], f0)
    def pv(t, i): v_ = t[3] if t[3] < 9 else 0; fill(t[2], 2); (fill(t[3], 1) if t[3] > 9 else 0); go(t[0]); return w2(t[2]) == (v_ << 8 | v_ ^ 255) and (t[3] < 9 or w1(t[3]) == 0)
    each('A3', 'each kept mark is set to the value in its comment, with its inverse, and its copy to 0', ['P'], pv)
    def b0(t, i): cs = [t[2]] + [t[2] + d_ for d_ in t[3]]; [fill(a_, 1) for a_ in cs]; go(t[0]); return all(w1(a_) == 0 for a_ in cs)
    each('A4', 'each group clear sets exactly the named bytes to 0', ['B0'], b0)
    def pb(t, i): v_ = [0, 1, 200][i]; fill(t[2], 2); go(t[0], regs={4: v_}); return w1(t[2]) == v_
    each('B1', 'each store writes the value it is given', ['PB'], pb)
    def pp(t, i): v_ = [0, 1, 200][i]; go(t[0], regs={4: v_}); return w4(t[2]) == (v_ << 16 | v_ ^ 65535) if t[0] == 0x6E844 else w2(t[2]) == (v_ << 8 | v_ ^ 255)
    each('B2', 'the kept stores add the inverse', ['PP'], pp)
    def cp(t, i): n_ = {'b': 1, 'w': 2, 'f': 4}[t[1][1]]; fill(t[2], n_); fill(t[3], n_); v_ = e.read(hi + t[2], n_); go(t[0]); return e.read(hi + t[3], n_) == v_
    each('C1', 'each copy makes the second cell equal to the first', ['Cb', 'Cw', 'Cf'], cp)
    def lk():
        fn, a_ = ch([(0x5D078, 0x8F12), (0x5D09C, 0x8F08), (0x5D0C0, 0x8F09), (0x5D0E4, 0x8F13), (0x5D108, 0x8F14)]); v_ = ri(0, 255); e.stubs[0xBE81C] = (0, None, None); e.stubs[0xBE82C] = (0, None, None); go(fn, regs={4: v_}); return w1(a_) == v_, fn
    trial('D1', 'the locked stores write the value they are given', 40, lk)
    def dv(): [fill(a_, 2) for a_ in (0x36B8, 0x36BA, 0x36BC)]; go(0x5CFC8); return (w2(0x36B8), w2(0x36BA), w2(0x36BC)) == (0xFF, 0x807F, 0x807F), ri(0, 1)
    trial('D2', 'the idle offsets start at 128', 8, dv)
    def misc():
        i = ri(0, 5)
        if i == 0: [fill(a_, 1) for a_ in (0x5B88, 0x5B8B, 0x5B8C, 0x5B8D)]; go(0x100E4); ok = not any(w1(a_) for a_ in (0x5B88, 0x5B8B, 0x5B8C, 0x5B8D))
        if i == 1: [fill(a_, 4) for a_ in (0x7B7C, 0x7B80, 0x7B84, 0x7B88)]; go(0x392FC); ok = not any(w4(a_) for a_ in (0x7B7C, 0x7B80, 0x7B84, 0x7B88))
        if i == 2: v_ = ri(0, 255); e.write(hi + 0x6A29, 1, v_); go(0x26E06); ok = w1(0x6A29) == v_ & 0xBF
        if i == 3: v_ = ri(0, 2); e.write(hi + 0x67FC, 1, v_); go(0x30744); ok = w1(0x73A2) == (v_ == 1)
        if i == 4: v_ = ri(0, 1); e.write(hi + 0x726C, 1, v_); go(0x30430); ok = w1(0x7370) == v_
        if i == 5: [fill(a_, 1) for a_ in (0x5D87, 0x5D88, 0x5D89)]; go(0x161A4); ok = not any(w1(a_) for a_ in (0x5D87, 0x5D88, 0x5D89))
        return ok, i
    trial('D3', 'six of the other short ones do what their comment says', 90, misc)
    K.done()
