#!/usr/bin/env python3
"""Item 841 (plan row 641): crank speed windows, misfire signals and limits of earlier firings, and the kept misfire values.
   python3 scripts/trace/emu_misfire_signal_kept_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(841); M.K = K; B = [0, 1]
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
    random.seed(841)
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
    SG = lambda: f32(u(-300, 300)); z = lambda *a: {x_: 0 for x_ in a}
    # --- A: crank windows, signals, limits
    for set_ in B:
        def win(set_=set_):
            b_ = 0x4330 + 64 * set_; v_ = [f32(u(500, 7000)) for _ in range(6)]; sl = ri(0, 3); ed = ch(B); ln = 9; el = ri(6000, 90000); md = ch([0, 1, 2]); e = K.machine({0xFDB4: 0}); R(e, *[(b_ + 4 * i_, 'f', q_) for i_, q_ in enumerate(v_)], (b_ + 58, 'b', 0), (b_ + 59, 'b', ln), (0x4166, 'b', 1), (0x4165, 'b', ln + 18 * sl if ed else 1), (0x43B2, 'b', md), (b_ + 54 + sl, 'b', 1), (b_ + 60, 'b', 9), (b_ + 61, 'b', 9)); e.write(0xFFFF0000 | (b_ + 32 + 4 * sl), 4, 1000); e.write(0xFFFFF434, 4, 1000 + el); e.call(0xBC8C, regs={4: set_})
            got = g(e, 'f', *[b_ + 4 * i_ for i_ in range(6)]); w = [f32(f32(ln * F(0xBE44)) / el)] + v_[:5] if ed else v_; return all(near(p_, q_, .05) for p_, q_ in zip(got, w)) and g(e, 'b', b_ + 60, b_ + 61) == ([sl, md] if ed else [9, 9]), (ed, sl if ed else 0)
        trial('A1' + 'ab'[set_], '[%04X]..[%04X] crank speed of the window 1 to 5 back, [%04X] which of the four windows ended last, [%04X] state [43B2] at that moment' % tuple(0x4330 + 64 * set_ + q_ for q_ in (4, 20, 60, 61)), 120, win)
    SETS = ((0x97D84, 0x97DFC, ((0x9900, 0x98F8), (0x995C, 0x9954), (0x9964, 0x995C), (0x997C, 0x9974), (0x9984, 0x997C)), ((0x99C4, 0x99BC), (0x99CC, 0x99C4), (0x99E4, 0x99DC), (0x99EC, 0x99E4), (0x9A04, 0x99FC), (0x9A1C, 0x9A14))), (0x97DC0, 0x97E74, ((0x9904, 0x98FC), (0x9960, 0x9958), (0x9968, 0x9960), (0x9980, 0x9978), (0x9988, 0x9980)), ((0x99C8, 0x99C0), (0x99D0, 0x99C8), (0x99E8, 0x99E0), (0x99F0, 0x99E8), (0x9A08, 0x9A00), (0x9A20, 0x9A18))))
    for i_, (ts, tl, sg, lm) in enumerate(SETS):
        def sig(i_=i_, ts=ts, sg=sg): old = {s_: SG() for _, s_ in sg}; hi_ = ch(B); e = K.machine(); R(e, (0xA198, 'f', 3000.), (0x63F8, 'f', 1.5 if hi_ else .3), *[(s_, 'f', v_) for s_, v_ in old.items()]); e.call(0x764EE, regs={4: ts, 5: i_ + 1}); return all(near(g(e, 'f', d_)[0], old[s_]) for d_, s_ in sg), hi_
        trial('A2' + 'ab'[i_], 'misfire signals of set %d: [%04X] E one firing ago, [%04X] S1 and [%04X] S2 two firings ago' % (i_ + 1, sg[0][0], sg[2][0], sg[4][0]), 60, sig)
        def lim(i_=i_, tl=tl, lm=lm): old = {s_: SG() for _, s_ in lm}; md = ch(B); e = K.machine({0x22CEA: 1}); R(e, (0xA198, 'f', 3000.), (0x63F8, 'f', .8), (0x6350, 'f', 85.), (0xA174, 'b', md), *[(s_, 'f', v_) for s_, v_ in old.items()]); e.call(0x77BC4, regs={4: tl, 5: i_ + 1}); return all(near(g(e, 'f', d_)[0], old[s_]) for d_, s_ in lm), md
        trial('A3' + 'ab'[i_], 'misfire limits of set %d: [%04X] upper and [%04X] lower two firings ago, [%04X] second and [%04X] third one firing ago' % (i_ + 1, lm[1][0], lm[3][0], lm[4][0], lm[5][0]), 60, lim)
    # --- B: kept values
    KEP = (0x2D38, 0x2D48, 0x2D58, 0x2D68, 0x2D78)
    def good(e, a): e.steps = 0; e.call(0xBDCB6, regs={4: 0xFFFF0000 | a}); return e.R[0] & 0xFF == 0
    for i_, (fn_, so, do_) in enumerate(((0x752D4, 0, 8), (0x7515E, 8, 0))):
        def cop(fn_=fn_, so=so, do_=do_): v_ = [SG() for _ in KEP]; e = K.machine(); R(e, *[(a_ + so, 'f', q_) for a_, q_ in zip(KEP, v_)]); e.call(fn_); return all(near(g(e, 'f', a_ + do_)[0], q_) for a_, q_ in zip(KEP, v_)) and all(good(e, a_ + do_) for a_ in KEP), ri(0, 1)
        trial('B1' + 'ab'[i_], ('store: [2D50] [2D60] [2D70] [2D80] := [2D48] [2D58] [2D68] [2D78]', 'damaged memory: the same back from the copies')[i_], 20, cop)
    def clr(): e = K.machine(); R(e, *[(a_ + d_, 'f', 5.) for a_ in KEP for d_ in (0, 8)]); e.call(0x74E30); return g(e, 'f', *[a_ + d_ for a_ in KEP for d_ in (0, 8)]) == [0.] * 10, ri(0, 1)
    trial('B2', 'clearing: all ten values 0. Nothing else writes the last eight, so they stay 0', 8, clr)
    def snap():
        code, emp = ch(B), ch(B); v_ = [f32(u(700, 6000)), f32(u(5, 90)), f32(u(-20, 100))]; o_ = [0., 0., -40.] if emp else [2000., 40., 80.]; e = K.machine(); [e.write(a_, 1, 255 if code else 0) for a_ in range(0xFFFF3B06, 0xFFFF3B90)]; R(e, *[(a_, 'f', q_) for a_, q_ in zip((0x9F74, 0x9F78, 0x9F7C), v_)], *[(a_, 'f', q_) for a_, q_ in zip((0x25B4, 0x25BC, 0x25C4), o_)]); e.call(0x7B8C2)
        w = (v_ if emp else o_) if code else [0., 0., -40.]; return all(near(p_, q_) for p_, q_ in zip(g(e, 'f', 0x25B4, 0x25BC, 0x25C4), w)), (code, emp)
    trial('B3', 'kept with the 1000-turn misfire code: [25B4] rpm, [25BC] load %, [25C4] coolant at the last misfire; stored once when the code comes, emptied when it goes', 60, snap)
    def step():
        n_, m_ = ch([0, 1, 50, 200, 65535]), ch([0, 50, 200, 65535]); e = K.machine(); R(e, (0xA157, 'b', 3), (0xA17C, 'b', 0), (0x2BFA, 'b', 5), (0x2BFE, 'h', m_), (0x9FAE, 'h', n_), (0xA156, 'b', 1)); e.call(0x7BF3C, regs={4: 3}); nx = n_ >= m_ and m_ != 65535; return g(e, 'b', 0xA157) == [2 if nx else 3] and g(e, 'b', 0xA17C) == [int(nx)], nx
    trial('B4', '[2BFE] firings the coil test stays with one cylinder, 65535 = stay', 80, step)
    K.done()
