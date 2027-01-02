#!/usr/bin/env python3
"""Item 861 (plan row 661): small routines that test one state.
   python3 scripts/trace/emu_small_question_routines.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(861); M.K = K; B = [0, 1]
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
    random.seed(861)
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
    BT = [(118562, 25076, 64), (118574, 25076, 32), (118586, 25076, 16), (118598, 25076, 8), (118610, 25076, 4), (118622, 25076, 2), (118634, 25076, 1), (162014, 27177, 64), (176684, 41342, 1), (176696, 41343, 1), (176708, 41344, 1), (176720, 41345, 1), (176780, 41334, 1), (176792, 41324, 1), (179756, 41902, 16), (240164, 31838, 128), (274056, 32920, 32), (321582, 33708, 128), (321594, 33708, 64), (321606, 33708, 32), (321618, 33708, 16), (321630, 33708, 2), (321642, 33708, 1), (387662, 36637, 128), (387674, 36637, 64), (387686, 36637, 32), (387698, 36637, 16), (387710, 36637, 2), (387722, 36637, 1), (387734, 36638, 8), (387746, 36638, 4), (387758, 36638, 1), (387770, 36639, 1), (387782, 36640, 128), (387794, 36641, 128), (387806, 36641, 64), (387818, 36641, 32), (387830, 36641, 8), (387842, 36641, 4), (387854, 36641, 2), (387866, 36642, 128), (387878, 36642, 64), (387890, 36642, 32), (387902, 36642, 16), (387914, 36643, 128), (387926, 36643, 64), (387938, 36643, 32), (387950, 36643, 16), (387962, 36643, 8), (387974, 36643, 4), (176732, 41346, 1), (176744, 41347, 1), (176756, 41348, 1), (176768, 41349, 1)]
    EQ = [(142580, 26053), (243276, 31901), (243566, 31928), (244948, 31968), (244958, 31973), (245182, 31976), (248674, 32046), (361682, 44554), (361692, 44555), (361702, 44556), (361712, 44557), (361722, 44558), (361732, 44559), (361776, 44852), (361786, 44851), (398486, 37051), (194804, 29293), (179728, 41886), (179738, 41885), (179776, 12100), (179786, 42420), (179796, 12102), (179806, 42421)]
    DM = [138696, 143620, 148226, 150720, 150934, 152080, 153736, 163112, 171022, 179930, 180820, 186272]
    e = K.machine(); hi = 0xFFFF0000
    def go(fn): e.steps = 0; e.call(fn); return e.R[0] & 0xFFFFFFFF
    itb = iter([(a_, c_, m_, v_) for a_, c_, m_ in BT for v_ in (0, 255, m_, 255 ^ m_)])
    def bt(): a_, c_, m_, v_ = next(itb); e.write(hi + c_, 1, v_); return go(a_) == (v_ & m_ > 0), v_ & m_ > 0
    trial('A1', 'each bit question answers 1 exactly when its bit is set', 4 * len(BT), bt)
    itq = iter([(a_, c_, v_) for a_, c_ in EQ for v_ in (0, 1, 2, 255)])
    def eq(): a_, c_, v_ = next(itq); e.write(hi + c_, 1, v_); return go(a_) == (v_ == 1), v_ == 1
    trial('A2', 'each "is" question answers 1 only when its cell is 1', 4 * len(EQ), eq)
    trial('B1', 'the option byte 0x0C303A is 0 and its loader copies it', 4, lambda: (e.write(hi + 0x61F4, 1, 255), go(0x1CF0C), e.read(0xC303A, 1) == 0 and e.read(hi + 0x61F4, 1) == 0, ri(0, 1))[2:])
    m0 = K.machine()
    LOCKS = [0xBE81C, 0xBE82C]; SUBS = [12668, 12688, 19402, 73450, 78452, 90688, 94048, 106874, 114742, 119292, 129174, 129656, 130576, 134962, 135504, 138786, 143604, 148190, 150704, 150908, 152142, 153702, 154668, 157524, 163022, 170964, 171478, 179868, 186256, 192120, 195824, 214202, 219112, 225560, 227956, 229268, 232614, 248996, 255572, 256708, 269700, 273848, 274506, 284788, 286900, 307848, 307864, 339648, 344468, 348118, 352290, 365728, 371378, 373274, 380480, 380872, 391294, 395358, 400188, 418516, 423008, 439376, 440228, 443350, 444120, 444136, 444672, 444688, 445872, 447978, 451108, 452448, 456042, 456786, 457732, 460152, 460444, 463404, 464708, 465458, 471660, 478334, 512348, 513244, 516756, 519916, 521882, 522488, 523006, 523434, 523450, 527098, 531072, 532388, 533008, 533884, 534544, 535144, 539076, 541560, 543220, 544240, 545362, 549648, 553108, 555964, 556812, 557412, 559128, 574324, 578340, 581004, 582796, 585698, 586412, 587060, 587814, 589102, 591220, 594842, 612884, 613852, 614812, 615756, 616402, 646648, 649044, 682248, 694432]
    KEPT = [0x21DC8, 0x23104, 0x24302, 0x24CC0, 0x24D96, 0x25210, 0x25888, 0x27D28, 0x29C0E, 0x2BEDA, 0x2C254, 0x2D7A0, 0x41D8C, 0x43054, 0x3CCC2, 0x1FE18, 0x1625A, 0x9DDDC, 0x0FBD8, 0x6B420, 0x6B758]
    if on('C'):
        [m0.stub(f_, r0=0) for f_ in LOCKS]; bad = []
        for f_ in SUBS:
            try: m0.steps = 0; m0.call(f_)
            except Exception as x: bad.append((hex(f_), str(x)[:60]))
        print('defaults routines run:', len(SUBS), 'not run:', bad)
        OK = [fn for fn in KEPT if (m0.call(fn), m0.R[0])[1] == 0]; print(len(OK), 'of', len(KEPT), 'checks pass right after the defaults:', [hex(x) for x in KEPT if x not in OK])
        ito = iter(OK * 2); n_ = [0]
        def dm():
            fn = next(ito); n_[0] += 1
            if n_[0] <= len(OK): m0.call(fn); return m0.R[0] == 0, 0
            blank = K.machine(); blank.call(fn); return blank.R[0] == 1, 1
        trial('C1', 'each kept-value check answers 0 after the defaults are written and 1 on blank memory', 2 * len(OK), dm)
    K.done()
