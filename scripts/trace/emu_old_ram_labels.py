#!/usr/bin/env python3
"""Item 849 (plan row 649): the old RAM labels from before the function programme.
   python3 scripts/trace/emu_old_ram_labels.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(849); M.K = K; B = [0, 1]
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
    random.seed(849)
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
    _m2 = K.machine
    def machine2(*a, **k_):                                                     # interrupt level writes do nothing here
        e = _m2(*a, **k_); x0 = e._exec; e._exec = lambda w, *r_: 'ldc' if w & 0xF0FF == 0x400E else x0(w, *r_); return e
    K.machine = machine2
    import json, os
    REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..') if os.path.isdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'disassembly')) else os.getcwd()
    L_ = json.load(open(os.path.join(REPO, 'disassembly/maps/decoded_labels.json')))['records']; NM = {int(r_['address'], 16): r_['name'] for r_ in L_}
    FN = json.load(open(os.path.join(REPO, 'disassembly/maps/function_census.json')))['functions']
    longs = lambda v: [a_ for a_ in range(0, 0xFFFFD, 2) if K.rom[a_:a_ + 4] == v.to_bytes(4, 'big')]
    def act():
        t_ = ri(0, 12); free = ri(0, 3); e = K.machine({0x3206: 0, 0x317C: 0, 0x3190: 0, 0x300E: 0, 0x3440: 0}); R(e, (0x11C8 + 8 * t_ + 3, 'b', free), (0x1298, 'w', 0), (0x1290, 'w', 1), (0x12A0, 'w', 0x3F84)); e.call(0x2EDC, regs={4: t_})
        return g(e, 'b', 0x11C8 + 8 * t_ + 3)[0] == max(free - 1, 0) and rl(0x3F88 + 16 * t_) == 0xFFFF11C8 + 8 * t_, free > 0
    trial('A1', 'task n has its 8 byte record at [11C8 + 8n]: a request takes one from byte +3, and is refused at 0', 80, act)
    def sp():
        v_ = 0xFFFF0000 + 4 * ri(0x800, 0x2F00); k_ = ri(0, 1); e = K.machine()
        if k_: R(e, (0x12B0, 'w', v_)); e.call(0x3354, stop_at=(0x3358,)); return e.R[15] == v_, k_
        e.R[15] = v_; e.call(0x3324, regs={4: 0, 15: v_}, stop_at=(0x36C4,)); return g(e, 'w', 0x12B0)[0] == (v_ - 8) & 0xFFFFFFFF, k_
    trial('B1', '[12B0] = stack pointer at the start of the kernel (return address and SR pushed first), put back by 0x003354', 40, sp)
    def stk():
        i_ = ri(0, 2); e = K.machine(); R(e, (0x6001, 'b', i_)); e.call(0x330C, regs={4: 0xFFFF6000}); return g(e, 'w', 0x12C8)[0] == rl(0x3F40 + 4 * i_), i_
    trial('B2', '[12C8] = long from table 0x003F40, by byte +1 of a record', 20, stk)
    def zero():
        k_ = ri(0, 1); a_ = 0x12B4 + k_; e = K.machine(); R(e, (a_, 'b', ri(1, 255))); e.call(0x377C if k_ else 0x3788); return g(e, 'b', a_)[0] == 0, k_
    trial('B3', '[12B4] and [12B5] are only ever set to 0', 10, zero)
    def refs():
        a_, want = ch([(0x0020, [0x2DD0, 0x2EC8]), (0x12B0, [0x336C]), (0x12B4, [0x3790]), (0x12B5, [0x3784]), (0x12C8, [0x2DD4, 0x3320])]); return [x_ for x_ in longs(0xFFFF0000 + a_) if x_ < 0x10000] == want, a_
    trial('B4', 'literals: [0020] only in the two kernel routines nothing calls; each of the others only where named in this file', 15, refs)
    def own(a_): return [int(f_['entry'], 16) for f_ in FN if any(int(str(x_), 16) & 0xFFFF == a_ for x_ in f_['ram'])]
    LOCK = [0x33F4, 0x341A, 0x341C, 0x3420, 0x4254, 0x425F, 0x69AC, 0x8378, 0x837B, 0x837C, 0x837E, 0x8387, 0x8389, 0x8391, 0x83A5, 0x83AA, 0x83AB, 0x83AC, 0x83CC, 0x83E3, 0x8408, 0x840C]; seq = iter(LOCK * 2)
    def lock():
        a_ = next(seq); us = own(a_); inside = lambda f_: 0x8990 <= f_ < 0x9A00 or 0x26104 <= f_ < 0x263C0 or 0x4B000 <= f_ < 0x4F400 or f_ in (0x3BDF8, 0x46B54) or 0x5DC00 <= f_ < 0x5E100
        return bool(us) and all(inside(f_) for f_ in us), a_
    trial('C1', 'the 22 cells of the anti-theft code: every routine naming one lies in that code, or is its fuel cut, its spark stop or a scan tool reader', 44, lock)
    def cyl():
        w_ = ri(0, 3); s_, lim = u(0, 200), u(0, 200); tr = [u(.5, 1.1) for _ in range(4)]; p_, q_ = u(.8, 1.2), u(.8, 1.2); n0 = [ch([0, 5, 65535]) for _ in range(4)]; e = K.machine({0x2B28C: 1})
        R(e, (0x99B4, 'f', s_), (0x9FC6, 'b', w_), (0x7C0C, 'f', lim), (0x7BE4, 'f', p_), (0x7A14, 'f', q_), *[(0x7A78 + 4 * i_, 'f', tr[i_]) for i_ in range(4)], *[(0x7C10 + 2 * i_, 'h', n0[i_]) for i_ in range(4)]); e.call(0x3A350)
        on_ = s_ > lim and (p_ > 1 or q_ > 1 or max(tr) > 1); w2 = list(n0)
        if on_: w2[rb(0x63B6C + w_)] = sat(w2[rb(0x63B6C + w_)])
        return list(g(e, 'h', *range(0x7C10, 0x7C18, 2))) == w2, on_
    trial('D1', '[7C10] to [7C16] = rough firings of cylinder 1 to 4 while fuel is added (pump or after-start fuel over 1.0, or any cylinder term over 1.0)', 300, cyl)
    def clr():
        k_ = ri(0, 1); e = K.machine({0x22F92: k_}); n0 = [ri(1, 9) for _ in range(4)]; R(e, *[(0x7C10 + 2 * i_, 'h', n0[i_]) for i_ in range(4)]); e.call(0x3A3E6); return list(g(e, 'h', *range(0x7C10, 0x7C18, 2))) == ([0] * 4 if k_ else n0), k_
    trial('D2', '[7C10] to [7C16] back to 0 with the engine stopped', 20, clr)
    def dead():
        n0 = [ch([0, 1, 1000, 32767, 32768, 65535]) for _ in range(4)]; r_ = []
        for v_ in (n0, [0] * 4):
            e = K.machine({0x22F92: 0}); R(e, (0x9FAA, 'h', x9), (0x9FA6, 'h', 10), (0x7448, 'b', 0), (0x7C19, 'b', 0), (0x7C18, 'b', 0), (0x318C, 'f', -.1), *[(0x316C + 8 * i_, 'f', -.2) for i_ in range(4)], *[(0x7C10 + 2 * i_, 'h', v_[i_]) for i_ in range(4)]); e.call(0x3A230); r_.append(g(e, 'b', 0x7C18)[0])
        return r_[0] == r_[1] == int(x9 >= W(0xCBDAA)), int(x9 >= 18)
    def dead1():
        global x9; x9 = ri(0, 40); return dead()
    trial('D3', 'those counts change nothing: their limit 0x0CBDAC is 65535, so [7C18] goes by the misfire count [9FAA] alone', 120, dead1)
    K.done()
