#!/usr/bin/env python3
"""Item 860 (plan row 660): small routines that do nothing or always answer the same.
   python3 scripts/trace/emu_routines_without_work.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(860); M.K = K; B = [0, 1]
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
    random.seed(860)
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
    CON = [(79916, 0), (82548, 0), (130444, 0), (170160, 0), (170516, 0), (170540, 0), (170580, 0), (170584, 0), (170588, 0), (170592, 0), (170596, 0), (254640, 0), (290250, 0), (363164, 0), (381948, 0), (382010, 0), (382568, 0), (382586, 0), (382824, 0), (384050, 0), (384060, 0), (384070, 0), (384298, 0), (384706, 0), (385000, 0), (385376, 0), (385546, 40), (385566, 0), (385586, 0), (385606, 0), (385626, 0), (385646, 50), (385666, 50), (385686, 0), (385706, 0), (385726, 0), (385746, 0), (386174, 0), (386256, 0), (386850, 0), (386854, 128), (386878, 40), (391138, 0), (398564, 0), (398568, 0), (398572, 0), (398576, 0), (624744, 0), (645420, 0), (651024, 1), (694360, 2), (138670, 0), (164296, 0), (164348, 0), (169968, 0), (169988, 0), (170008, 0), (170020, 0), (170136, 0), (170156, 0), (170180, 0), (170476, 0), (170512, 0), (170536, 0), (170576, 0), (170916, 0), (179768, 0), (382006, 0), (384170, 0), (384702, 0), (384996, 0), (385766, 0), (386252, 0), (386616, 0), (386846, 0), (386874, 0), (381944, 0)]
    EMP = [14196, 14200, 14228, 14232, 16912, 17132, 17154, 20202, 26148, 27874, 39932, 42640, 45170, 45730, 45734, 45798, 45802, 45924, 46192, 46196, 46302, 51660, 51664, 58618, 58666, 58852, 58856, 63596, 65112, 75966, 127932, 127936, 127940, 127944, 127948, 204164, 224324, 351188, 359126, 360392, 362492, 362776, 387002, 387006, 392820, 392824, 393254, 399084, 465546, 465582, 513000, 513020, 516712, 574392, 574412, 574448, 624740, 643050, 647220, 647224, 780860, 19658, 37126, 52206, 465526]
    GI = [(23, 381948), (27, 382010), (57, 382568), (58, 382586), (69, 382824), (107, 384050), (108, 384060), (109, 384070), (212, 384298), (222, 384706), (248, 385000), (260, 385376), (275, 385546), (276, 385566), (277, 385586), (278, 385606), (279, 385626), (280, 385646), (281, 385666), (282, 385686), (283, 385706), (284, 385726), (285, 385746), (290, 386174), (379, 386256), (616, 386850), (625, 386854), (627, 386878), (26, 382006), (140, 384170), (221, 384702), (239, 384996), (286, 385766), (372, 386252), (448, 386616), (611, 386846), (626, 386874), (22, 381944)]; SI = [(221, 387002), (222, 387006)]
    e = K.machine(); it = iter(EMP)
    trial('A1', 'each empty routine is exactly "return, do nothing"', len(EMP), lambda: ((lambda a_: (e.read(a_, 2), e.read(a_ + 2, 2)) == (0xB, 9))(next(it)), ri(0, 1)))
    itc = iter([(a_, v_) for a_, v_ in CON for _ in range(4)])
    def con():
        a_, v_ = next(itc); [e.write(0xFFFF4000 + ri(0, 0x7000), 1, ri(0, 255)) for _ in range(60)]; e.steps = 0; e.call(a_, regs={4: ri(0, 65535), 5: ri(0, 65535)}, fregs={4: u(-50, 50)}); return e.R[0] & 0xFFFFFFFF == v_, v_ > 0
    trial('B1', 'each fixed answer stays the same whatever the memory and the inputs hold', 4 * len(CON), con)
    itg = iter(GI + [(-i, a_) for i, a_ in SI])
    def tb(): i, a_ = next(itg); return e.read((0x6423C + 4 * i) if i >= 0 else 0x64F7C - 4 * i, 4) == a_, i >= 0
    trial('C1', 'each scan tool number in the comments is the place in its table', len(GI) + len(SI), tb)
    K.done()
