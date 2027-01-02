#!/usr/bin/env python3
"""Item 858 (plan row 658): small routines that hand out one value.
   python3 scripts/trace/emu_value_handing_routines.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(858); M.K = K; B = [0, 1]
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
    random.seed(858)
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
    PK = [(381846, 16680, 1.0, -40.0, 255), (381900, 25540, 0.01, 0.0, 65535), (381922, 25300, 0.31373, 0.0, 255), (381984, 17404, 0.005, 0.0, 65535), (382014, 16688, 0.08, 0.0, 255), (382072, 32132, 256.0, 0.0, 255), (382118, 26780, 7.5006, 0.0, 255), (382200, 25816, 0.39216, 0.0, 255), (382242, 25480, 0.02, 0.0, 255), (382282, 23704, 0.392, 0.0, 255), (382604, 33620, 0.39139, 0.0, 255), (382626, 37220, 1.0, -50.0, 255), (382648, 37224, 1.0, -50.0, 255), (382670, 37316, 0.39216, 0.0, 255), (382692, 37320, 0.39216, 0.0, 255), (382714, 25660, 0.032, 0.0, 255), (382736, 25672, 0.032, 0.0, 255), (382758, 16608, 0.125, -16.0, 255), (382842, 25916, 0.0078125, 0.0, 255), (384250, 30980, 0.00078125, -0.05, 255), (385004, 12852, 0.0625, 0.0, 255), (385026, 36172, 0.78125, -100.0, 255), (385050, 26008, 0.08, 0.0, 255), (385396, 16648, 7.5006, 0.0, 255), (385418, 8396, 1.0, 0.0, 255), (385482, 24256, 0.8, 0.0, 255), (386292, 26840, 0.01, 0.0, 65535), (386336, 23920, 0.1, -12.8, 255), (386548, 33420, 0.25, -32.0, 255), (690074, 25524, 0.01, 0.0, 65535), (690730, 25916, 3.0518e-05, 0.0, 65535), (691400, 25916, 3.0518e-05, 0.0, 65535), (692772, 16688, 0.001, 0.0, 65535)]
    RAWB = [(170920, 38814), (290232, 32373), (292356, 33560), (361770, 44357), (384130, 14010), (384136, 14012), (384142, 36625), (384156, 36638), (384164, 33660), (384200, 33661), (384232, 13326), (384238, 40913), (384244, 40914), (384672, 40915), (384678, 40916), (384954, 36622), (384960, 36623), (384966, 36624), (384972, 33656), (384978, 33657), (384984, 33658), (384990, 14008), (385528, 9484), (385534, 9486), (385540, 9488), (386184, 25036), (386192, 25037), (386200, 25038), (386208, 25039), (386216, 8404), (386222, 8406), (386228, 8408), (386234, 8410), (386240, 45080), (386246, 23990), (386314, 36639), (386322, 36642), (386330, 36626), (386360, 36641), (386368, 36640), (386376, 36643), (386384, 36616), (386390, 36617), (386426, 36627), (386542, 36500), (386594, 33805), (386602, 25040), (386610, 8412), (386898, 36628), (386904, 36629), (386910, 36630), (459822, 9480), (459828, 11832), (459834, 9568), (459840, 11838), (459846, 11836), (459852, 12104), (459858, 11960), (459864, 11820), (459870, 38726), (459876, 38727), (459882, 38728), (459888, 38729), (459894, 38730), (459900, 38731), (459906, 38723), (459912, 38724), (459918, 38725), (459924, 12476), (459930, 9020), (459936, 9584), (459942, 12412), (459948, 38707)]
    DTC = [(169888, 38660), (169904, 38661), (169920, 38662), (169936, 38663), (169952, 38664), (169972, 38665), (169992, 38666), (170024, 38667), (170040, 38668), (170056, 38669), (170072, 38670), (170088, 38671), (170104, 38672), (170120, 38673), (170140, 38674), (170164, 38675), (170184, 38676), (170200, 38677), (170216, 38678), (170332, 38679), (170364, 38680), (170348, 38681), (170380, 38682), (170396, 38683), (170428, 38684), (170412, 38685), (170444, 38686), (170460, 38687), (170480, 38688), (170496, 38689), (170520, 38690), (170544, 38691), (170560, 38692), (170720, 38709), (170736, 38710), (170752, 38715), (170768, 38716), (170800, 38718), (170832, 38703)]
    e = K.machine()
    def pk():
        a_, c_, s_, o_, t_ = ch(PK); x = f32(o_ + s_ * u(-20, t_ * 1.2)); R(e, (0xFFFF0000 + c_, 'f', x)); e.call(a_); want = max(0, min(t_, int((x - o_) / s_ + .5) if x > o_ else 0)); got = e.R[0] & 65535; return abs(got - want) <= (1 if t_ == 65535 else abs(((x - o_) / s_ + .5) % 1 - .5) > .49), (0 < want < t_, a_)
    R = lambda e_, *v: [K.put(e_, a_, k_, x_) for a_, k_, x_ in v]
    trial('A1', 'each packed answer = the value in the step of its label comment, rounded and limited', 900, pk)
    itb = iter([(a_, c_, v_) for a_, c_ in RAWB for v_ in (0, 1, 0x7F, 0x80, 0xFF)])
    def rb():
        a_, c_, v_ = next(itb); e.write(0xFFFF0000 + c_, 1, v_); e.call(a_); return e.R[0] & 255 == v_ and e.read(0xFFFF0000 + c_, 1) & 255 == v_, v_
    trial('B1', 'each plain one hands out its byte unchanged', 5 * len(RAWB), rb)
    itd = iter([(a_, c_, v_) for a_, c_ in DTC for v_ in (0, 1, 2, 0x80, 0xFF)])
    def dt():
        a_, c_, v_ = next(itd); e.write(0xFFFF0000 + c_, 1, v_); e.call(a_); return e.R[0] == (2 if v_ else 0), v_ > 0
    trial('C1', 'each two_if routine gives 2 when its mark is not 0, else 0', 5 * len(DTC), dt)
    def eq():
        a_, c_ = ch([(0x22CEA, 0x65B1), (0x22F92, 0x65F6), (0x2F8FE, 0x726E)]); v_ = ri(0, 3); e.write(0xFFFF0000 + c_, 1, v_); e.call(a_); return e.R[0] == (v_ == 1), (a_, v_ == 1)
    trial('D1', 'the three yes or no routines give 1 only for 1', 60, eq)
    def b0():
        v_ = ri(0, 255); e.write(0xFFFFA179, 1, v_); e.call(0x2B220); return e.R[0] == v_ & 1, v_ & 1
    trial('D2', 'the misfire one gives bit 0 of [A179]', 40, b0)
    def rp():
        x = u(0, 9000); R(e, (0xFFFF6624, 'f', x)); e.call(0x5D334); h_ = e.R[0] & 255; e.call(0x5D354); w_ = e.R[0] & 65535; return abs(w_ - x * 4) <= .51 and h_ == w_ >> 8, h_
    trial('D3', 'rpm goes out in steps of 0.25, high byte and whole', 60, rp)
    def tk():
        i_ = ri(0, 3); v_ = ri(0, 1); e.write(0xFFFF98F4 + i_, 1, v_); e.call(0x74A54, regs={4: i_}); return e.R[0] == v_ and e.read(0xFFFF98F4 + i_, 1) == 0, v_
    trial('D4', 'the cylinder flag is handed out and then cleared', 40, tk)
    def fx():
        a_, c_, v_, k_ = ch([(0x3D4F0, 0x7D80, ri(0, 65535), 'h'), (0x5E718, 0x69B0, ri(0, 0x7FFFFFFF), 'w')]); n_ = 2 if k_ == 'h' else 4; e.write(0xFFFF0000 + c_, n_, v_); e.call(a_); return e.R[0] & (0xFFFF if n_ == 2 else 0xFFFFFFFF) == v_, a_
    trial('D5', 'the word and the long are handed out unchanged', 30, fx)
    def fl():
        a_, c_ = ch([(0x2FB1C, 0x72EC), (0x2FCBA, 0x72FC)]); x = f32(u(-5, 5)); R(e, (0xFFFF0000 + c_, 'f', x)); e.call(a_); return e.fr(0) == x, a_
    trial('D6', 'the two float ones hand out the float', 30, fl)
    def wk():
        v_ = ri(0, 1); ok = ri(0, 1); e.write(0xFFFF8ECC, 2, (v_ << 8 | (v_ ^ 255)) if ok else 0x0101); e.write(0xFFFF8EF6, 1, 7); e.call(0x5CC9A); return e.R[0] & 255 == (v_ if ok else 7), ok
    trial('D7', '[8ECC] is handed out when it fits its inverse, else the copy [8EF6]', 40, wk)
    def sid():
        t_ = lambda n_: e.read(0x6423C + 4 * n_, 4); n_ = ch([0xD, 0x15, 0x1C, 0x29, 0x30, 0x3E]); return t_(n_) == {0xD: 0x5D31E, 0x15: 0x5D3E2, 0x1C: 0x5D43E, 0x29: 0x5D4F8, 0x30: 0x5D54A, 0x3E: 0x5D6CE}[n_], n_
    trial('E1', 'the scan tool numbers in the comments are the places in the table 0x06423C', 24, sid)
    K.done()
