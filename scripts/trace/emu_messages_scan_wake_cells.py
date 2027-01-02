#!/usr/bin/env python3
"""Item 848 (plan row 648): message queues, scan buffers, VIN copy, wake-up timer and tank pressure cells.
   python3 scripts/trace/emu_messages_scan_wake_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(848); M.K = K; B = [0, 1]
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
    random.seed(848)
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
    def vin():
        a_ = [ri(48, 90) for _ in range(18)]; bad = ri(0, 3); cp = [list(a_) for _ in range(3)]
        if bad < 3: cp[bad][ri(0, 17)] ^= 1
        if bad == 3: cp[0][3] ^= 1; cp[1][4] ^= 2; cp[2][5] ^= 4
        e = K.machine(); R(e, *[(0x2004 + 18 * k_ + i_, 'b', cp[k_][i_]) for k_ in range(3) for i_ in range(18)]); e.call(0x2E394); return list(g(e, 'b', *range(0x203A, 0x204C))) == ([255] * 18 if bad == 3 else a_), bad
    trial('A1', '[203A] to [204B] = the copy on which two of three agree, else 255', 30, vin)
    def ans():
        a_ = [ri(48, 90) for _ in range(18)]; e = K.machine(); R(e, *[(0x2004 + 18 * k_ + i_, 'b', a_[i_]) for k_ in range(3) for i_ in range(18)]); e.call(0xA9A02, regs={4: 0xFFFFB2A1}); return list(g(e, 'b', *range(0xB2A1, 0xB2B3))) == [1] + a_[:17] and e.R[0] == 18, ri(0, 1)
    trial('A2', 'a scan tool that asks for the VIN gets 1 and the characters [203A] to [204A]; no other reader', 10, ans)
    def que():
        q_, n_ = ri(0, 3), ri(0, 5); mx = rb(0x11BA4 + 8 * q_ + 6); e = K.machine({0x2EDC: 0, 0x107B6: 0, 0x107F4: 0, 0x317C: 0, 0x3190: 0}); R(e, (0x4570 + 3 * q_, 'b', 0), (0x4571 + 3 * q_, 'b', 0), (0x4572 + 3 * q_, 'b', n_)); put = ri(0, 1)
        e.call(0xF870 if put else 0xF97C, regs={4: q_, 5: 0xFFFF4520}); return g(e, 'b', 0x4572 + 3 * q_)[0] == (min(n_ + 1, mx) if put else max(n_ - 1, 0)), (q_, put)
    trial('B1', '[4572] [4575] [4578] [457B] = messages waiting in queue 1 to 4: one up when put, one down when taken', 120, que)
    def sch():
        v_, i_ = ri(0, 255), ri(0, 1); e = K.machine({0x6C9A: 0, 0x6BC4: 0}); R(e, (0x8344, 'b', 1), (0x8349, 'b', i_), (0x8343, 'b', 0), (0x8336, 'b', 1), (0x834F, 'b', v_)); e.call(0x4B5EC); return g(e, 'b', 0x8334)[0] == v_ and g(e, 'b', 0x8339)[0] == (v_ ^ 255 if i_ else v_), i_
    trial('C1', '[834F] = second byte as the second chip sent it: copied to [8334]; the answer store [8339] gets it turned over when [8349] = 1', 40, sch)
    def wt():
        n_, k_ = ri(0, 1023), ri(0, 1); e = K.machine({0xC8E8: 0}); R(e, (0x8EE0, 'h', n_), (0x8EE2, 'b', k_)); e.call(0x5CBF6); return near(g(e, 'f', 0x8EA8)[0], n_ * (.002 if k_ else 60), .02), k_
    trial('D1', '[8EE0] = wake-up time set in the chip: minutes, or 2 ms steps when [8EE2] = 1', 40, wt)
    def kl(): v_ = ri(0, 65535); e = K.machine(); R(e, (0x904A, 'h', v_)); e.call(0x5F7D2); return e.R[0] == v_ >> 8 & 1, v_ >> 8 & 1
    trial('D2', 'of [904A] only bit 8 is read, by a routine for which no caller was found', 20, kl)
    def ko():
        s_, l_, d_, t_ = ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 1); a_ = ri(2, 6); e = K.machine({0xDCE4: 0, 0x6F480: 0, 0x5AE18: t_}); near_ = ri(0, 1); R(e, (0x8E98, 'b', s_), (0x96B3, 'b', l_), (0x96B2, 'b', d_), (0x8E9A, 'b', a_), (0x8E9B, 'b', a_ - 1 if near_ else a_)); e.call(0x6F40C); return g(e, 'b', 0x96B3)[0] == s_ and g(e, 'b', 0x96B2)[0] == (1 if s_ and t_ and near_ else d_), (s_, t_ and near_)
    trial('E1', '[96B3] = key-off state [8E98] of the last pass; [96B2] = 1 once the last key-off save was asked for', 60, ko)
    def tk(): v_ = [u(-20, 20) for _ in range(10)]; n_ = u(-20, 20); e = K.machine(); R(e, (0x7E68, 'f', n_), *[(0x96C0 + 4 * i_, 'f', x_) for i_, x_ in enumerate(v_)]); e.call(0x6F6B4); return near(g(e, 'f', 0x96B4)[0], v_[9], .001) and all(near(g(e, 'f', 0x96C0 + 4 * i_)[0], x_, .001) for i_, x_ in enumerate([n_] + v_[:9])), int(n_ > 0)
    trial('E2', '[96C0] = tank pressure now, [96E4] 9 passes old, [96B4] 10 passes old (5.1 s); P1449 compares now with [96B4]', 30, tk)
    def kp(): f_, n_, o_ = ri(0, 1), u(500, 800), u(500, 800); e = K.machine(); R(e, (0x42FC, 'f', n_), (0x96F8, 'f', o_), (0x9702, 'b', f_), (0x2502, 'b', 0), (0x2500, 'b', 0), (0x65AE, 'b', 1)); e.call(0x6F968); w_ = o_ if f_ else n_; return near(g(e, 'f', 0x96F8)[0], w_, .01) and g(e, 'b', 0x9702)[0] == 1 and near(g(e, 'f', 0x96F0)[0], w_, .01), f_
    trial('E3', '[96F8] = first pressure reading after the start ([9702] = 1 once taken); it stands in for the mean [96F0] when no readings were averaged', 30, kp)
    def rg_(): d_ = [0xB202, 0xB292, 0xB29A][ri(0, 2)]; v_ = [ri(0, 255) for _ in range(3)]; e = K.machine(); R(e, (0xB456, 'h', 0), (0xB458, 'h', 3), *[(0xB45A + i_, 'b', x_) for i_, x_ in enumerate(v_)]); e.call(0x9CD50, regs={4: 0, 5: 0xFFFF0000 | d_, 6: 1}); return g(e, 'b', d_)[0] == v_[0] and g(e, 'h', 0xB456)[0] == 1, d_
    trial('F1', '[B202] [B292] [B29A] = the number a scan tool asked for in service 06, 08 and 09, taken from the received message', 30, rg_)
    O3 = {0x9D2F0: 0, 0x9DB9A: 0, 0x9CCF8: 0, 0x9DCEA: 0, 0x9DD78: 0, 0x9D75E: 0}
    def fr():
        k_ = ri(0, 2); a_, b_ = ri(0, 255), ri(0, 255); e = K.machine(O3); R(e, (0xB6B4, 'b', (ri(1, 7), 0x11, 0x30)[k_]), (0xB6B5, 'b', a_), (0xB6B6, 'b', b_)); e.call((0x9D5A6, 0x9D5FA, 0x9D6EC)[k_])
        return (g(e, 'b', 0xB6D6)[0] == a_ if k_ == 0 else g(e, 'b', 0xB6D6)[0] == b_ and g(e, 'h', 0xB6D2)[0] == 256 + a_ if k_ == 1 else g(e, 'b', 0xB6DD)[0] == a_), k_
    trial('F2', '[B6B5] = service number of a short message, low byte of the length of a long one, block size of a go-on frame; [B6B6] = service number of a long message', 60, fr)
    K.done()
