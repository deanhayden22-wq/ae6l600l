#!/usr/bin/env python3
"""Item 832 (plan row 632): cells written by 0x09C000..0x0BFFFF: scan tool messages, engine lamp, drive counts, code counts, stored values, scan tool answers, torque request and throttle helpers.
   python3 scripts/trace/emu_late_driver_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(832); M.K = K; B = [0, 1]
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
    random.seed(832)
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
    # --- A: scan tool message layer
    CNT = {}                                                                       # what the stubbed routines were asked for
    def layer(**k_):
        e = K.machine({0x9DD78: 0, 0x9CACC: 0, 0x9CAD2: 0, 0x9CAD8: 0, 0x9CADE: 0, 0x9DC84: 0, 0x9DCA4: 0, 0xDCE4: 0, 0x9CC6E: 0, 0x9CC1C: 0, 0x5FD8: 0, 0x9DC60: 0}); CNT.clear()
        def note(name): return lambda m: (CNT.__setitem__(name, tuple(m.R[4:7])), m.R.__setitem__(0, 0))[1]
        for a_, n_ in ((0x9DCEA, 'timer'), (0x9CCF8, 'store'), (0x9CD50, 'take')): e.stub(a_, fn=note(n_))
        return e
    SEND, RECV = range(0xB6C8, 0xB6D2), range(0xB6D2, 0xB6DC)
    def clr():
        e = layer(); [K.put(e, a_, 'b', ri(1, 254)) for a_ in range(0xB6B4, 0xB6E6)]; e.call(0x9D2D4); e.steps = 0; z1 = g(e, 'b', *SEND) == [0, 0, 0, 0, 255, 0, 0, 0, 0, 0]; e.call(0x9D2F0)
        return z1 and g(e, 'b', *RECV) == [0, 0, 0, 0, 255, 0, 0, 0, 0, 0] and K.get(e, 0xB6E4, 'b') == 0, ri(0, 1)
    trial('A1', 'send block [B6C8]..[B6D1] and receive block [B6D2]..[B6DB], [B6E4]: all 0 when idle, the service bytes [B6CC] and [B6D6] 255; [B6D1] gets nothing but this 0', 30, clr)
    def boot(): e = layer(); [K.put(e, a_, 'b', ri(1, 254)) for a_ in range(0xB6B4, 0xB6E6)]; e.call(0x9CDE0); return g(e, 'b', 0xB6E2, 0xB6E3, 0xB6E5, 0xB6DF, 0xB6E0, 0xB6C6, 0xB6E1) == [0, 0, 255, 255, 0, 255, 0], ri(0, 1)
    trial('A2', 'start values: nothing waits, service bytes [B6E5] [B6DF] [B6C6] = 255', 20, boot)
    def first():
        n = ch([0, 7, 8, 9, 300, 4095]); sid = ri(0, 254); busy = ch([0, 0, 4]); e = layer(); [K.put(e, a_, 'b', v) for a_, v in ((0xB6B4, 16 | n >> 8), (0xB6B5, n & 255), (0xB6B6, sid), (0xB6E0, busy), (0xB6DF, 99), (0xB6D6, 255))]; e.call(0x9D5FA); ok_ = n > 7
        return g(e, 'h', 0xB6D2, 0xB6D4) == ([n, 6] if ok_ else [0, 0]) and g(e, 'b', 0xB6D6, 0xB6D7, 0xB6D8, 0xB6D9) == ([sid, 2, 0, 1] if ok_ else [255, 0, 0, 0]) and (not ok_ or g(e, 'b', 0xB6DF, 0xB6E0) == [sid, 4] and CNT['timer'][:2] == (8, 5)), ok_
    trial('A3', 'first frame: [B6D4] bytes received so far, [B6D6] service asked for, [B6D7] 2 = a go-on message is due in 5 ms, [B6D8] buffer, [B6D9] number the next frame must have; [B6DF] service that owns the buffer, [B6E0] its state, 4 = taken', 100, first)
    def single():
        n = ch([0, 1, 4, 7, 9]); sid = ri(0, 254); e = layer(); [K.put(e, a_, 'b', v) for a_, v in ((0xB6B4, n), (0xB6B5, sid))]; e.call(0x9D5A6); ok_ = 1 <= n <= 7; return K.get(e, 0xB6D2, 'h') == (n if ok_ else 0) and g(e, 'b', 0xB6D6, 0xB6D8) == ([sid, 0] if ok_ else [0, 0]), ok_
    trial('A4', 'single frame: the same [B6D6] and [B6D8]', 60, single)
    def more():
        want_, got = ri(0, 15), 0; got = ch([want_, want_, ri(0, 15)]); n, m = ch([6, 13, 4090]), ch([0, 3, 255]); e = layer(); [K.put(e, *x_) for x_ in ((0xB6B4, 'b', 32 | got), (0xB6D9, 'b', want_), (0xB6D4, 'h', n), (0xB6DA, 'b', m), (0xB6D7, 'b', 9))]; e.call(0x9D68C); ok_ = got == want_
        return g(e, 'b', 0xB6D9, 0xB6DA, 0xB6D7) == ([(want_ + 1) & 15, sat8(m), 4] if ok_ else [want_, m, 9]) and K.get(e, 0xB6D4, 'h') == n + 7 * ok_, ok_
    trial('A5', 'next frame: number must be [B6D9], 0 to 15; [B6D4] + 7; [B6DA] next frames received; [B6D7] 4 = waits for the next one', 100, more)
    def flow():
        st, bs, ps = ch([0, 0, 1, 2, 3, 9]), ri(0, 255), ch([0, 1, 20, 127, 128, 0xF1, 0xF9, 0xFA]); e = layer(); [K.put(e, a_, 'b', v) for a_, v in ((0xB6B4, 48 | st), (0xB6B5, bs), (0xB6B6, ps), (0xB6D0, 5), (0xB6CD, 77))]; e.call(0x9D6EC); return g(e, 'b', 0xB6DC, 0xB6D0, 0xB6CD) == [st, 5 if st else 0, {0: 9, 1: 7}.get(st, 77)], st
    trial('A6', "the tool's flow message: [B6DC] 0 go on, 1 wait, 2 stop; [B6CD] 9 = next frame after the pause, 7 = waits for the tool; [B6D0] back to 0", 80, flow)
    def more_sent():
        n, tot, k_, bs = ch([6, 13]), ch([10, 20, 40]), ri(0, 5), ch([0, 2, 4]); e = layer(); e.stub(0x9D930, r0=0); [K.put(e, *x_) for x_ in ((0xB6CA, 'h', n), (0xB6C8, 'h', tot), (0xB6D0, 'b', k_), (0xB6DD, 'b', bs), (0xB6CD, 'b', 10))]; e.call(0x9D9FA); fin = n + 7 >= tot; stop_ = bs and k_ + 1 >= bs
        return K.get(e, 0xB6CA, 'h') == n + 7 and g(e, 'b', 0xB6D0, 0xB6CD) == ([k_ + 1, 10] if fin else [0, 7] if stop_ else [k_ + 1, 9]), (fin, bool(stop_))
    trial('A7', '[B6CA] bytes sent so far, [B6D0] next frames sent since the last go-on', 100, more_sent)
    def build():
        kind = ch([0, 1, 2, 3]); n, buf, num = ri(8, 4095), ri(0, 1), ri(0, 15); e = layer(); [K.put(e, *x_) for x_ in ((0xB6C8, 'h', n if kind else n & 7), (0xB6CE, 'b', buf), (0xB6CF, 'b', num), (0xB6DB, 'b', 3), (0xB6E4, 'b', 9))]; [K.put(e, a_, 'b', 77) for a_ in range(0xB6BC, 0xB6C4)]
        e.call((0x9D804, 0x9D830, 0x9D878, 0x9D8C0)[kind], regs={4: 0}); fr = g(e, 'b', *range(0xB6BC, 0xB6C4)); q = CNT.get('take')
        if kind == 0: return fr[0] == n & 7 and q == (buf, A(0xB6BD), 7), 0
        if kind == 1: return fr[:2] == [16 | n >> 8, n & 255] and q == (buf, A(0xB6BE), 6) and g(e, 'b', 0xB6CF, 0xB6CD) == [1, 6], 1
        if kind == 2: return fr[0] == 32 | num and q == (buf, A(0xB6BD), 7) and g(e, 'b', 0xB6CF, 0xB6CD) == [(num + 1) & 15, 10], 2
        return fr == [48] + [0] * 7 and g(e, 'b', 0xB6D7, 0xB6E4) == [3, 0], 3
    trial('A8', '[B6BC]..[B6C3] = the 8 bytes of the frame to send; [B6CE] buffer the answer comes from, [B6CF] number of the next frame; [B6CD] 6 = first frame on its way, 10 = a next frame on its way; [B6D7] 3 = go-on message on its way', 120, build)
    def fsent(): n = ri(0, 3); e = layer(); K.put(e, 0xB6CA, 'h', 0); e.call(0x9D9D0); return K.get(e, 0xB6CA, 'h') == 6 and K.get(e, 0xB6CD, 'b') == 7 and CNT['timer'][:2] == (5, 75), n % 2
    trial('A9', 'first frame sent: [B6CA] = 6, [B6CD] 7 = waits up to 75 ms for the tool', 20, fsent)
    def flsent():
        w, n = ch(B), ch([0, 4, 255]); e = layer(); [K.put(e, *x_) for x_ in ((0xB6E4, 'b', w), (0xB6DB, 'b', n))]; e.call(0x9DA6E); return g(e, 'b', 0xB6DB, 0xB6D7) == ([sat8(n), 2] if w else [0, 4]) and CNT['timer'][:2] == ((8, 5) if w else (7, 150)), w
    trial('A10', '[B6E4] 1 = the message just sent said "wait"; [B6DB] how many of those in a row', 60, flsent)
    def waitmsg():
        seen = []
        for n in range(3): e = layer(); K.put(e, 0xB6DB, 'b', n * 90); e.call(0x9D8C0, regs={4: 0}); seen.append(K.get(e, 0xB6E4, 'b'))
        return seen == [0, 0, 0], ri(0, 1)
    trial('A11', 'the routine that decides on "wait" always says no, so [B6E4] and [B6DB] stay 0', 10, waitmsg)
    def send():
        sid = ri(0, 254); own = ch([sid, sid, sid, 255]); n = ch([1, 7, 8, 300, 4095, 5000]); pw, bz, more_ = ch(B), ch([0, 16]), ch([0, 0, 1]); e = layer(); e.stub(0x9D7B8, r0=0); p_ = 0xB800; [e.write(A(p_ + 4 * i), 4, v) for i, v in enumerate((sid, n, 8, more_))]
        [K.put(e, *x_) for x_ in ((0xB6DF, 'b', own), (0xB6E1, 'b', 64 | bz), (0xB6E2, 'b', pw), (0xB6E3, 'b', 0), (0xB6C4, 'h', 7), (0xB6C6, 'b', 9), (0xB6C8, 'h', 3), (0xB6CE, 'b', 5))]; e.call(0x9CE7E, regs={4: A(p_)}); o = (g(e, 'h', 0xB6C4, 0xB6C8), g(e, 'b', 0xB6C6, 0xB6E3, 0xB6E2, 0xB6CE, 0xB6CC))
        if own != sid: return o == ([7, 3], [9, 0, pw, 5, 0]), 0
        if bz: return o == (([n, 3], [sid, 1, pw, 5, 0]) if pw else ([7, 3], [9, 0, pw, 5, 0])), 1 + pw
        if more_: return o[0] == [7, 3], 3
        return o == ([7, min(n, 4095)], [9, 0, 0, 0, sid]), 4
    trial('A12', 'an answer that comes while "please wait" is on its way is put aside: [B6E3] = 1, its length in [B6C4], its service in [B6C6]; [B6E2] 1 = "please wait" is on its way', 200, send)
    def please():
        sid, go = ri(0, 254), ch([0, 64]); e = layer(); K.put(e, 0xB6E1, 'b', go); K.put(e, 0xB6E5, 'b', sid); e.call(0x9D0B8); return (g(e, 'b', *range(0xB6BC, 0xB6C4)) == [3, 127, sid, 120, 0, 0, 0, 0] and K.get(e, 0xB6E2, 'b') == 1) if go else K.get(e, 0xB6E2, 'b') == 0, go
    trial('A13', '"please wait" is 7F, [B6E5] = the service being worked on, 78', 40, please)
    def whole():
        sid = ri(0, 254); e = layer(); K.put(e, 0xB6D6, 'b', sid); K.put(e, 0xB6D2, 'h', 3); K.put(e, 0xB6D7, 'b', 4); e.call(0x9D390, regs={4: 0x7E0}); return K.get(e, 0xB6E5, 'b') == sid and K.get(e, 0xB6D7, 'b') == 0, sid % 2
    trial('A14', 'a complete request: [B6E5] := its service', 30, whole)
    # --- B: engine lamp
    L = {}
    def lamp():
        st, stop_, mode, slow_, mis_, old, any_, three = ch([0, 0, 0, 1, 2]), ch(B), ch([0, 0, 0xA5, 255, 7]), ch(B), ch(B), ch(B), ch(B), ch(B); e = K.machine({0x22F92: stop_, 0x2B220: mis_, 0x9DE3C: three, 0x9E134: any_}); [K.put(e, *x_) for x_ in ((0x8E98, 'b', st), (0x36F4, 'b', mode), (0xAE0F, 'b', slow_), (0xAD44, 'b', old), (0xAD45, 'b', 9), (0xAD46, 'b', 9), (0xAD4B, 'b', 9), (0x36EC, 'h', 7))]; e.call(0x9DEAC)
        if st: on_, pat, why = 0, 0, 0
        elif mode == 0xA5: on_, pat, why = old, 3, 1
        elif mode == 255: on_, pat, why = (old, 1 if stop_ else 3, 0) if not any_ else (None, 1, 1) if stop_ else (old, 4, 1) if slow_ else (1, 1, 1)
        elif mis_: on_, pat, why = old if three else 1, 2, 1
        elif not three: on_, pat, why = 1, 1, 1
        else: on_, pat, why = 0, int(stop_), 0
        a44, a45, a46, pn = g(e, 'b', 0xAD44, 0xAD45, 0xAD46, 0xAD4B); return (on_ is None or a44 == on_) and a46 == a44 and [a45, pn] == [why, pat] and K.get(e, 0x36EC, 'h') == (7 if st else P(a44)), (pat, a45)
    trial('B1', '[AD46] = [AD44] at the end of the pass; [36EC] = the same, kept; [AD45] 1 = the lamp pattern has a reason: a stored code, a misfire or a service mode; 0 = off or only the bulb check', 400, lamp)
    FL = c(0xD88EA), c(0xD88EC)
    def blink(x):
        p_, l_, n, pin = x[0xAD4B], x[0xAD4C], x[0xAD48], x[0xAD4A]
        if p_ in (0, 1): n, pin = 0, p_
        elif p_ in (2, 3, 4):
            a_, b_ = {2: (7, 7), 3: FL, 4: (15, 15)}[p_]
            if l_ != p_: n, pin = b_, 0
            if n == 0: pin = int(pin == 0); n = a_ if pin else b_
        return {0xAD48: ('h', max(n - 1, 0)), 0xAD4A: pin, 0xAD4C: p_}
    K.fuzz('B2', 0x9DE16, {0xAD4B: ('b', [0, 1, 2, 2, 3, 3, 4, 4, 5]), 0xAD4C: ('b', [0, 1, 2, 3, 4, 2, 3, 4]), 0xAD48: ('h', [0, 0, 1, 2, 7, 15]), 0xAD4A: ('b', B)}, blink, 400, stubs={0x9DEAC: 0, 0xE6E4: 0}, text='[AD48] passes of 64 ms left in this on or off part, [AD4A] 1 = lamp lit now, [AD4C] pattern of the last pass')
    # --- C: what this drive has done
    K.fuzz('C1', 0x9F092, {0x8E98: ('b', [0, 0, 1]), 0x6350: ('f', [20., 70.9, 71., 71.1, 95.]), 0x6358: ('f', [-5., 20., 48.9, 49., 49.1, 80.]), 0xAF3C: ('b', B)}, lambda x: {0xAF3C: 1 if not x[0x8E98] and x[0x6358] <= 49 and x[0x6350] >= 71 else x[0xAF3C]}, 300, text='[AF3C] 1 = a real warm-up: coolant 49 C or less at the start and 71 C reached')
    def drive():
        bad, off_, sp, rpm, idle = ch([0, 0, 0, 1]), ch([0, 0, 0, 0, 1]), ch([0., 1., 1.7, 40., 41., 90.]), ch([600., 800., 1000., 2500.]), ch(B); n = [ch([0, 5, 585, 586, 65535]), ch([0, 5, 292, 293, 65535]), ch([0, 5, 29, 30, 65535])]; f_ = [ch(B) for _ in n]; e = K.machine({0x582D2: 1 - bad, 0x22F92: off_}); [K.put(e, *x_) for x_ in ((0x65FC, 'f', sp), (0x6624, 'f', rpm), (0x64F5, 'b', idle))]
        [(K.put(e, 0xAF48 + 2 * i, 'h', n[i]), K.put(e, 0xAF50 + i, 'b', f_[i])) for i in range(3)]; e.call(0x9F0BC); w, q = n[:], f_[:]
        if bad: w[2] = 0
        else:
            q[0] |= not off_ and n[0] >= 586; w[0] = n[0] if off_ else sat(n[0])
            if sp >= lng(0x9F274): q[1] |= n[1] >= 293; w[1] = sat(n[1])
            if idle and (rpm <= tab(0xAEBE8, lng(0x9F280)) + lng(0x9F284) or sp <= lng(0x9F288)): q[2] |= n[2] >= 30; w[2] = sat(n[2])
            else: w[2] = 0
        return g(e, 'h', 0xAF48, 0xAF4A, 0xAF4C) == w and g(e, 'b', 0xAF50, 0xAF51, 0xAF52) == q and K.get(e, 0xAF3E, 'b') == int(all(q)), (bad, off_, bool(q[2]), idle)
    if on('C'): print('speeds and idle limit:', lng(0x9F274), lng(0x9F288), tab(0xAEBE8, lng(0x9F280)) + lng(0x9F284))
    trial('C2', '[AF48] passes with the engine running, 586 = enough [AF50]; [AF4A] above 40.2 km/h, 293 = enough [AF51]; [AF4C] idling in one go, 30 = enough [AF52]', 500, drive)
    # --- D: counts of good drives, and first failures
    def wb(t, idx): return t + 2 * K.rom[0x9A834 + idx], K.rom[0x9A835 + idx]
    REC = lambda n: 20 * n + 2
    def setbit(e, t, n, v, wide):
        a_, m = (wb if wide else lambda t_, i_: (t_ + K.rom[0x9A834 + i_], K.rom[0x9A835 + i_]))(t, REC(n))
        if v: old = K.get(e, a_, 'b') | m; K.put(e, a_, *(('h', P(old)) if wide else ('b', old)))
    def getbit(e, t, n, wide=1): a_, m = wb(t, REC(n)); return int(K.get(e, a_, 'b') & m != 0)
    def other(cell, recs, fn):
        def one():
            e = K.machine(); mode, ran, n = ch([0, 0, 0, 0xA5]), ch([0, 1, 1]), ch([0, 5, 79, 80, 81]); st, bad, open_ = ([int(random.random() < .2) for _ in recs] for _ in range(3)); K.put(e, 0x36F4, 'h', P(mode)); K.put(e, 0xAF3B, 'b', ran); K.put(e, cell, 'h', P(n))
            for r_, s_, b_, o_ in zip(recs, st, bad, open_): setbit(e, 0x3B06, r_, s_, 1); setbit(e, 0xAD52, r_, b_, 0); setbit(e, 0xADAC, r_, o_, 0)
            e.call(fn); w = n if mode else 0 if any(st) else min(n + 1, 80) if ran and not any(bad) and not any(open_) else n; return K.get(e, cell, 'h') == P(w), (w > n, w < n, w == n)
        return one
    for sec, cell, recs, fn, txt in (('D1', 0x36F8, (27, 28), 0xA0566, 'P0174 / P0175'), ('D2', 0x36FC, (91, 92), 0xA08AE, 'P2098 / P2099'), ('D3', 0x3700, (158,), 0xA0BEE, 'P219B')): trial(sec, f'[{cell:04X}] at key-off: drives in which {txt} was tested and passed, up to 80; 0 while the code is stored', 300, other(cell, recs, fn))
    def good(cell, recs, sims, fn):
        def one():
            e = K.machine(); mode, ran, n = ch([0, 0, 0, 0xA5]), ch([0, 1, 1, 1]), ch([0, 1, 2, 3]); st = [ch(B) for _ in recs]; bad = [int(random.random() < .2) for _ in recs]; si = [ch([0, 1, 1, 1]) for _ in sims]; K.put(e, 0x36F4, 'h', P(mode)); K.put(e, 0xAF3B, 'b', ran); K.put(e, cell, 'h', P(n)); [K.put(e, a_, 'h', P(v)) for a_, v in zip(sims, si)]
            for r_, s_, b_ in zip(recs, st, bad): setbit(e, 0x3B06, r_, s_, 1); setbit(e, 0xAD52, r_, b_, 0)
            e.call(fn); w = min(n + 1, 3) if not mode and ran and any(st) and not any(bad) and all(si) else n; return K.get(e, cell, 'h') == P(w), w > n
        return one
    trial('D4', '[370A] good drives with P2096 / P2097 stored, in conditions like the failure, up to 3', 300, good(0x370A, (70, 77), (0x307A, 0x3078), 0xA0ABA))
    trial('D5', '[370E] the same with P219A stored', 300, good(0x370E, (159,), (0x2E20,), 0xA0D42))
    def never():
        e = K.machine(); [K.put(e, a_, 'h', P(1)) for a_ in (0x307A, 0x3078, 0x2E20, 0x255C, 0x255E)]; K.put(e, 0xAF3B, 'b', 1); n = ri(0, 2); K.put(e, 0x370C, 'h', P(n)); K.put(e, 0x3710, 'h', P(n))
        for r_ in (70, 77, 91, 92, 158, 159): setbit(e, 0x3B06, r_, ch(B), 1)
        e.call(0xA0ABA); e.steps = 0; e.call(0xA0D42); return g(e, 'h', 0x370C, 0x3710) == [P(n)] * 2, n
    trial('D6', '[370C] (P2098 / P2099) and [3710] (P219B) are never counted up: those are second bank codes', 60, never)
    def again(cell, recs, fn):
        def one():
            e = K.machine(); mode = ch([0, 0, 0, 255]); st, bad = [ch(B) for _ in recs], [ch(B) for _ in recs]; K.put(e, 0x36F4, 'h', P(mode)); K.put(e, cell, 'h', P(2))
            for r_, s_, b_ in zip(recs, st, bad): setbit(e, 0x3B06, r_, s_, 1); setbit(e, 0xAD52, r_, b_, 0)
            e.call(fn); w = 0 if not mode and any(s_ and b_ for s_, b_ in zip(st, bad)) else 2; return K.get(e, cell, 'h') == P(w), w
        return one
    for sec, cell, recs, fn in (('D7', 0x3708, (27, 28), 0xA2B66), ('D8', 0x370A, (70, 77), 0xA342E), ('D9', 0x370C, (91, 92), 0xA342E), ('D10', 0x370E, (159,), 0xA37B0), ('D11', 0x3710, (158,), 0xA37B0)): trial(sec, f'[{cell:04X}] := 0 when the stored code fails again', 100, again(cell, recs, fn))
    def note(fn, n, flag, stubs):
        def one():
            e = K.machine(stubs); ran, now, mem, fl, pend = ch([0, 1, 1, 1]), ch(B), ch(B), ch(B), ch(B); K.put(e, 0xAF3B, 'b', ran); K.put(e, flag, 'b', fl); setbit(e, 0xAD52, n, now, 0); setbit(e, 0x3836, n, pend, 1); setbit(e, 0x399E, n, mem, 1); e.call(fn, regs={4: n}); f2, m2, s2 = fl, mem, 0
            if ran:
                if pend and not mem: f2 = m2 = 1
                s2 = int(now and m2 and not f2)
            return [K.get(e, flag, 'b'), getbit(e, 0x399E, n), getbit(e, 0x3B06, n)] == [f2, m2, s2], (f2, s2)
        return one
    for i, (n, flag, fn, tl, code) in enumerate(((31, 0xAF2F, 0xA267C, (0xA2AD4, 0xA2B66), 'P0171'), (32, 0xAF30, 0xA267C, (0xA2AD4, 0xA2B66), 'P0172'), (27, 0xAF31, 0xA267C, (0xA2AD4, 0xA2B66), 'P0174'), (28, 0xAF32, 0xA267C, (0xA2AD4, 0xA2B66), 'P0175'), (70, 0xAF35, 0xA2F42, (0xA339C, 0xA342E), 'P2096'), (77, 0xAF36, 0xA2F42, (0xA339C, 0xA342E), 'P2097'), (92, 0xAF37, 0xA2F42, (0xA339C, 0xA342E), 'P2098'), (91, 0xAF38, 0xA2F42, (0xA339C, 0xA342E), 'P2099'), (159, 0xAF39, 0xA3528, (0xA3756, 0xA37B0), 'P219A'), (158, 0xAF3A, 0xA3528, (0xA3756, 0xA37B0), 'P219B')), 12):
        trial(f'D{i}', f'[{flag:04X}] 1 = the first failure of {code} was noted in this drive, so the code is not stored before another drive', 200, note(fn, n, flag, {s_: 0 for s_ in tl}))
    def mis(big):
        n, oth, flag, fn, tl = (39, 40, 0xAF34, 0xA2DFC, (0xA1474, 0xA18C2, 0xA1A5E, 0xA1838)) if big else (40, 39, 0xAF33, 0xA2C68, (0xA1474, 0xA1630, 0xA17E6, 0xA1838))
        def one():
            e = K.machine({s_: 0 for s_ in tl}); now, mem, mo, f34, ran, cyl = ch(B), ch(B), ch(B), ch(B), ch(B), ri(0, 127); K.put(e, 0xAF34, 'b', 0 if big else f34); K.put(e, 0xAF3B, 'b', ran); K.put(e, 0xAD51, 'b', cyl); setbit(e, 0xAD52, n, now, 0); setbit(e, 0x399E, n, mem, 1); setbit(e, 0x399E, oth, mo, 1); e.call(fn)
            w = int(now and not mem and (big or not mo or f34)); return K.get(e, flag, 'b') == w and (not big or K.get(e, 0x36F2, 'h') == (P(cyl) if ran else 0)), w
        return one
    trial('D22', '[AF34] 1 = the first emission misfire failure was noted in this drive; [36F2] = [AD51], kept', 200, mis(1)); trial('D23', '[AF33] 1 = the same for the misfire that harms the catalyst', 200, mis(0))
    def forget():
        e = K.machine(); n, ran, now, sim = ch([0, 79, 80, 90]), ch(B), ch(B), ch(B); K.put(e, 0x3704, 'h', P(n)); K.put(e, 0x36F2, 'h', P(5)); K.put(e, 0x36F0, 'h', P(1)); K.put(e, 0xAF3B, 'b', ran); K.put(e, 0x2BEE, 'h', P(sim)); setbit(e, 0xAD52, 39, now, 0); K.put(e, 0xAD51, 'b', 3); e.call(0xA0344); w = 0 if n >= 80 or ran and not now and sim else 5; return K.get(e, 0x36F2, 'h') == P(w) and K.get(e, 0xAD51, 'b') == 0, w
    trial('D24', '[36F2] := 0 after 80 clean drives or a pass in similar conditions; [AD51] := 0', 200, forget)
    def cyls():
        e = K.machine(); m, old = ri(0, 127), ri(0, 127); K.put(e, 0x9FE4, 'b', m); K.put(e, 0xAD51, 'b', old); e.call(0xA1CC0, regs={4: 39}); L['cyl'] = L.get('cyl', set()) | {(K.get(e, 0xAD51, 'b') == m, K.get(e, 0xAD51, 'b') == old | m, K.get(e, 0xAD51, 'b') == old)}; return K.get(e, 0xAD51, 'b') == m, m % 2
    trial('D25', '[AD51] = cylinder bits [9FE4] of the last emission misfire failure', 60, cyls)
    if on('D'): print('cylinder bits: (= new, = old or new, = old)', L.get('cyl'))
    def event():
        i = ch([39, 40]); new, old, st, ran = ri(0, 3), ri(0, 3), ch([0, 32, 32, 48]), ch(B); e = K.machine({0xDCE4: 0}); K.put(e, 0xAD50 + (i == 39), 'b', new); K.put(e, 0xAF5D + (i == 39), 'b', old); K.put(e, 0xAE12 + i, 'b', st); K.put(e, 0xAF3B, 'b', ran); e.call(0xA240C, regs={4: i}); return K.get(e, 0xAF5D + (i == 39), 'b') == new, new != old
    trial('D26', '[AF5D] / [AF5E] = cylinder bits [AD50] / [AD51] already passed on; a change makes the code count as new', 100, event)
    def perm(): m = ch([0, 0, 255, 0xA5]); e = K.machine({0x2D7E8: 0, 0x2D92C: 0}); K.put(e, 0x36F4, 'h', P(m)); e.call(0xA1200); return K.get(e, 0xAF53, 'b') == int(m == 0), m == 0
    trial('D27', '[AF53] 1 = the permanent codes were brought up to date at this key-off', 40, perm)
    # --- E: values kept when an engine-off test fails
    FAILS = (0x35C8, 0x35C4, 0x35D0, 0x35CC, 0x35D8, 0x35D4, 0x34E0, 0x34E2, 0x34E4, 0x34E6, 0x2EEC, 0x2EF0, 0x2EB2)
    def parked():
        now, old, woke = [int(random.random() < .25) for _ in FAILS], [int(random.random() < .25) for _ in FAILS], ch([0, 1, 1]); e = K.machine({0x5CC9A: woke}); v = {0x4144: u(-30, 110), 0x42FC: u(100, 1500), 0x4128: u(-30, 80), 0x69F0: u(0, 1), 0x689C: u(500, 780), 0x4130: u(9, 15)}; v = {k_: f32(q_) for k_, q_ in v.items()}; [K.put(e, k_, 'f', q_) for k_, q_ in v.items()]
        [(K.put(e, a_, 'h', P(n_)), K.put(e, 0xAF61 + i, 'b', o_)) for i, (a_, n_, o_) in enumerate(zip(FAILS, now, old))]; cells_ = (0x3828, 0x382A, 0x382C, 0x382E, 0x3830, 0x3832); [K.put(e, a_, 'h', 7) for a_ in cells_]; e.write(A(0x3820), 4, 7); e.write(A(0x3824), 4, 7); e.call(0xA3BEC)
        go = woke and any(n_ and not o_ for n_, o_ in zip(now, old)); kp = lng(0xA3EB0); w = [P(u8(v[0x4144], 1., -40.)), P(u8(v[0x42FC] * kp, 1.)), P(u8(v[0x4128], 1., -40.)), P(u8(v[0x69F0] * 100, lng(0xA3EC0))), P(u8(v[0x689C] * kp, 1.)), P(u8(min(v[0x4144], v[0x4128]), 1., -40.))]
        return g(e, 'h', *cells_) == (w if go else [7] * 6) and e.read(A(0x3820), 4) == (pair(u16(v[0x4130], lng(0xA3ED0))) if go else 7) and e.read(A(0x3824), 4) == (pair(0) if go else 7), go
    trial('E1', 'when one of 13 engine-off tests first fails on a wake-up: [3820] battery, mV; [3828] coolant + 40; [382A] manifold, kPa; [382C] intake air + 40; [382E] vapour valve, 255 = open; [3830] outside pressure, kPa; [3832] colder of coolant and intake air + 40; [3824] always 0', 300, parked)
    def used():
        e = K.machine(); v = {a_: ri(0, 255) for a_ in (0x3828, 0x382A, 0x382C, 0x382E, 0x3830, 0x3832)}; [K.put(e, a_, 'h', P(q_)) for a_, q_ in v.items()]; mv = ri(0, 65535); e.write(A(0x3820), 4, pair(mv)); e.write(A(0x3824), 4, pair(0)); e.call(0xA40C0, regs={4: 5})
        return g(e, 'h', 0x371E, 0x3728, 0x372E, 0x3740, 0x3750, 0x3746) == [P(q_) for q_ in v.values()] and e.read(A(0x376C), 4) == pair(mv) and e.read(A(0x3768), 4) == pair(0) and K.get(e, 0x3718, 'h') == P(1), mv % 2
    trial('E2', 'they go to the same slots of the values stored with a code', 40, used)
    # --- F: the values stored with a code
    BYTES = {0x3718: (0xAF71, 0x9FE6), 0x371A: (0xAF72, 0x9FE7), 0x371C: (0xAF73, 0x9FE8), 0x371E: (0xAF74, 0x9FE9), 0x3720: (0xAF75, 0x9FEA), 0x3722: (0xAF76, 0x9FEB), 0x3724: (None, 0x9FEC), 0x3726: (None, 0x9FED), 0x3728: (0xAF77, 0x9FEE), 0x372A: (0xAF7A, 0x9FEF), 0x372C: (0xAF7B, 0x9FF0), 0x372E: (0xAF7C, 0x9FF1), 0x3730: (0xAF80, 0x9FF4), 0x3732: (0xAF81, 0x9FF5), 0x3734: (0xAF82, 0x9FF6), 0x3736: (0xAF83, 0x9FF8), 0x3738: (0, 0x9FF7), 0x373A: (None, 0x9FF9), 0x373C: (0, 0x9FFC), 0x373E: (None, 0x9FFD), 0x3740: (0xAF8C, 0x9FFE), 0x3742: (0xAF8D, 0x9FFF), 0x3750: (0xAF90, 0xA002), 0x3744: (0xAF9E, 0xA012), 0x3746: (0xAF9F, 0xA013), 0x3748: (0xAFA0, 0xA014), 0x374A: (0xAFA1, 0xA015), 0x374C: (0xAFA2, 0xA016), 0x374E: (0xAFA3, 0xA017), 0x3752: (0xAFB4, 0xA018), 0x3754: (0xAFB5, 0xA019)}
    WORDS = {0x375C: (0xAF78, 0x9FB0), 0x3760: (0xAF7E, 0x9FF2), 0x3764: (0xAF84, 0x9FFA), 0x3768: (0, 0xA000), 0x376C: (0xAF98, 0xA004), 0x3770: (0xAF9A, 0xA006), 0x3774: (0xAF9C, 0xA008)}
    for sec, k_, fn, txt in (('F1', 0, 0xA4576, 'an ordinary code: from the scan tool cells'), ('F2', 1, 0xA47A8, 'a misfire code: from its own copies')):
        def snap(k_=k_, fn=fn):
            e = K.machine(); [K.put(e, a_, 'b', ri(0, 255)) for a_ in range(0xAF70, 0xAFC0)]; [K.put(e, a_, 'b', ri(0, 255)) for a_ in range(0x9FB0, 0xA01A)]; want = {a_: P(128 if q_[k_] is None else K.get(e, q_[k_], 'b') if q_[k_] else 0) for a_, q_ in BYTES.items()}; w2 = {a_: pair(K.get(e, q_[k_], 'h') if q_[k_] else 0) for a_, q_ in WORDS.items()}; e.call(fn, regs={4: 31})
            bad_ = [hex(a_) for a_, v in want.items() if K.get(e, a_, 'h') != v] + [hex(a_) for a_, v in w2.items() if e.read(A(a_), 4) != v]
            if bad_ and not L.get(sec): L[sec] = print('   differ:', bad_)or 1
            return not bad_, ri(0, 1)
        trial(sec, f'the 38 values stored with {txt}', 20, snap)
    # --- G: permission and mode bytes
    K.fuzz('G1', 0xA60BA, {0xAF57: ('b', B), 0x637C: around(C(0xD88FC))}, lambda x: {0xAF58: int(x[0xAF57] == 1 and x[0x637C] >= C(0xD88FC)), 0xAE0B: int(x[0xAF57] == 1 and x[0x637C] >= C(0xD88FC))}, 60, text='[AF58] working copy of [AE0B]: fuel enough')
    K.fuzz('G2', 0xA60DE, {0xAF56: ('b', B), 0x682C: around(C(0xD8900))}, lambda x: {0xAF59: int(x[0xAF56] == 1 and x[0x682C] >= C(0xD8900)), 0xAE0C: int(x[0xAF56] == 1 and x[0x682C] >= C(0xD8900))}, 60, text='[AF59] working copy of [AE0C]: not too cold')
    K.fuzz('G3', 0xA6102, {0xAF55: ('b', B), 0x7D18: ('b', B)}, lambda x: {0xAF5A: int(x[0xAF55] == 1 and x[0x7D18] == 0), 0xAE0D: int(x[0xAF55] == 1 and x[0x7D18] == 0)}, 40, text='[AF5A] working copy of [AE0D]: no outside cylinder cut')
    def smode(x):
        d = 0 if S_[0] else x[0xAF5C]; n = x[0xAE11]
        if x[0x36B8] == 0xA5: n = 0xA5
        elif d == 0 and x[0x6624] >= 400 and x[0x4130] >= 8 and x[0x67EC] > 62: d = 1; n = n if n == 0xA5 else 255 if x[0x65AD] == 1 else 0
        return {0xAF5C: d, 0xAE11: n}
    for S_ in ([0], [1]): K.fuzz(f'G{4 + S_[0]}', 0xA61C4, {0x36B8: ('b', [0, 0, 0xA5]), 0x65AD: ('b', B), 0x6624: ('f', [0., 399., 400., 900.]), 0x4130: ('f', [7.9, 8., 13.]), 0x67EC: ('h', [0, 62, 63, 900]), 0xAF5C: ('b', B), 0xAE11: ('b', [0, 0xA5, 255])}, smode, 200, stubs={0x22F92: S_[0]}, text=f'[AF5C] 1 = the code mode was chosen for this run of the engine (engine {"stopped" if S_[0] else "running"})')
    def slow():
        mode, el, n, q, f_ = ch([0, 255, 255, 0xA5]), ch(B), ch([0, 155, 156, 157]), ch([0, 155, 156, 157]), ch([0, 0, 1]); e = K.machine(); K.put(e, 0x36F4, 'h', P(mode)); K.put(e, 0x5C4A, 'b', el); K.put(e, 0xAE06, 'h', n); K.put(e, 0xAF4E, 'h', q); K.put(e, 0xAD52 + ri(0, 89), 'b', f_); e.call(0xA62E0)
        a_, b_ = c(0xD88E6), c(0xD88E8); w = int(bool(f_) and (n <= a_ or not el or q < a_)) if mode == 255 else int(n <= b_ and mode == 0xA5); L.setdefault('slow', set()).add((mode, w)); return g(e, 'b', 0xAF5B, 0xAE0F) == [w, w], (mode, w)
    trial('G6', '[AF5B] working copy of [AE0F]: slow blink of the lamp in a service mode', 300, slow)
    def ncodes():
        e = K.machine(); lampon = ch(B); K.put(e, 0xAD44, 'b', lampon); rec = random.sample([i for i in range(190) if i not in (39, 40)], ri(0, 12)); [setbit(e, 0x3B06, i, 1, 1) for i in rec]; own = {}
        for i in range(195):
            if i not in (39, 40): a_, m = wb(0x3B06, REC(i)); own[i] = int(K.get(e, a_, 'b') & m != 0)
        e.call(0xA6FD2); w = min(sum(own.values()), 127) | 128 * lampon; return g(e, 'b', 0xAF70, 0xAF91) == [w, w], lampon
    trial('G7', '[AF91] = [AF70]: lamp in bit 7, number of stored codes', 60, ncodes)
    # --- H: scan tool answers
    SC = lambda a_: lng(a_)
    K.fuzz('H1', 0xA8A2A, {0x653C: ('f', (.5, 2.1))}, lambda x: {0xAF88: ('h', u16(x[0x653C], SC(0xA8B80)))}, 40, text='[AF88] front lambda, 32768 = 1.0')
    K.fuzz('H2', 0xA8CC8, {0x653C: ('f', (.5, 2.1))}, lambda x: {0xAF92: ('h', u16(x[0x653C], SC(0xA8E24)))}, 40, text='[AF92] the same')
    K.fuzz('H3', 0xA8A42, {0x40E0: ('f', (-1.5, 2.))}, lambda x: {0xAFE0: ('f', C(0xD88F0) * x[0x40E0] + C(0xD88F4)), 0xAF8A: ('h', u16(C(0xD88F0) * x[0x40E0] + C(0xD88F4), SC(0xA8B98)))}, 60, text='[AFE0] = 1.38 x pump current + 2.2, V; [AF8A] the same, 8192 = 1 V')
    K.fuzz('H4', 0xA8CE0, {0x40E0: ('f', (-1.5, 2.))}, lambda x: {0xAF94: ('h', u16(x[0x40E0], SC(0xA8E34), SC(0xA8E30)))}, 40, text='[AF94] pump current, mA x 256 + 32768')
    K.fuzz('H5', 0xA8CFA, {0x6B30: ('f', (0., 900.))}, lambda x: {0xAF96: ('h', u16(x[0x6B30], SC(0xA8E44), SC(0xA8E40)))}, 40, text='[AF96] catalyst heat estimate, 0.1 C, from -40')
    K.fuzz('H6', 0xA94FE, {0x7E68: ('f', (0., 800.))}, lambda x: {0xAFA8: ('h', u16(f32(x[0x7E68] * SC(0xA9644)), SC(0xA964C)))}, 40, text='[AFA8] tank pressure, 0.005 kPa')
    K.fuzz('H7', 0xA951C, {0x318C: ('f', (-.2, .2))}, lambda x: {0xAFAA: u8(f32(x[0x318C] * 100), SC(0xA9664), SC(0xA9660))}, 40, text='[AFAA] learned rear sensor trim, 128 = none')
    def level(x):
        st, n = x[0x8E98], x[0xAFE8]; kpt = x[0x3CA8] >> 8; d = x[0xAF8D]
        if st:
            if x[0xAFEA] == 0: kpt = d
            return {0x3CA8: ('h', P(kpt)), 0xAF8D: kpt, 0xAFE8: ('h', 0)}
        return {0x3CA8: ('h', x[0x3CA8]), 0xAF8D: u8(f32(min(div(x[0x637C], C(0xD8904)), 1.) * 100), SC(0xA8B0C)) if n >= c(0xD88EE) else kpt, 0xAFE8: ('h', sat(n))}
    K.fuzz('H8', 0xA8A88, {0x8E98: ('b', [0, 0, 1]), 0xAFEA: ('b', B), 0xAFE8: n16(55), 0x3CA8: kept(0, 90, 200), 0xAF8D: ('b', [10, 250]), 0x637C: ('f', [0., 20., 50., 64., 70.])}, level, 300, text='[3CA8] fuel level at the last key-off, kept; it is what the tool gets for the first 55 passes [AFE8] after key-on')
    K.fuzz('H9', 0xA8BFE, {0xAF3C: ('b', B), 0xAFC6: ('b', B), 0x3CAA: kept(0, 5, 255)}, lambda x: {0xAFC6: 1 if x[0xAF3C] else x[0xAFC6], 0x3CAA: ('h', P(sat8(x[0x3CAA] >> 8)) if x[0xAF3C] and not x[0xAFC6] else x[0x3CAA])}, 80, text='[AFC6] 1 = the warm-up of this drive is counted')
    def ready():
        e = K.machine(); v = [ch([500., 563., 700.]), ch([-20., 20.]), ch([2., 30.]), ch([20., 30., 90.])]; lim = [C(0xD88F8), C(0xC54B4), C(0xD88FC), C(0xC4E1C)]; [K.put(e, a_, 'f', q_) for a_, q_ in zip((0x6898, 0x682C, 0x637C, 0x6358), v)]; comp = ch(B); K.put(e, 0xA374, 'b', comp); K.put(e, 0xAFC3, 'b', ri(0, 255)); mf, fu = ch(B), ch(B); setbit(e, 0xADAC, ch([39, 40]), mf, 0); setbit(e, 0xADAC, ch([31, 32, 70, 77, 159]), fu, 0); e.call(0xA8D30)
        w = 3 | 4 * int(all(q_ >= l_ for q_, l_ in zip(v[:3], lim)) and v[3] <= lim[3]) | 16 * mf | 32 * fu | 64 * comp; return K.get(e, 0xAFC3, 'b') == w, w
    if on('H'): print('fuel system test allowed from', C(0xD88F8), C(0xC54B4), C(0xD88FC), 'start coolant up to', C(0xC4E1C))
    trial('H10', '[AFC3] tests of this drive: bits 0 1 2 misfire / fuel / parts possible, bits 4 5 6 the same not finished yet', 300, ready)
    def absl(x):
        if x[0x6624] <= 0: return {0xAF9A: ('h', 0)}
        a_ = div(div(x[0x63C4], f32(x[0x6624] / 60)), f32(C(0xD8908) / 2)); b_ = f32(div(a_, f32(div(C(0xD890C), C(0xD8908)) * SC(0xA93EC))) * 100); return {0xAFC8: ('f', a_), 0xAFCC: ('f', b_), 0xAF9A: ('h', u16(min(b_, C(0xD8910)), SC(0xA93FC)))}
    K.fuzz('H11', 0xA923C, {0x63C4: ('f', (2., 400.)), 0x6624: ('f', [0., 800., 3000., 6500.])}, absl, 100, text='[AFC8] grams of air per cylinder filling; [AFCC] the same in % of a full cylinder, 2.457 litres at 1.184 g/l')
    K.fuzz('H12', 0xA92B8, {0x7452: ('b', B), 0x77C8: ('f', (.8, 1.1)), 0x73A4: ('f', (0., .3)), 0x798C: ('f', (0., .5)), 0x7A20: ('f', [0., .1])}, lambda x: {0xAFD0: ('f', div(1., 1 + x[0x73A4] + x[0x798C] + x[0x7A20])), 0xAF9C: ('h', u16(x[0x77C8] if x[0x7452] else div(1., 1 + x[0x73A4] + x[0x798C] + x[0x7A20]), SC(0xA941C)))}, 80, text='[AFD0] wanted lambda from the enrichment; the tool gets it in open loop')
    K.fuzz('H13', 0xA930E, {0x20F4: ('f', (5., 25.)), 0x4024: ('h', (0, 65535))}, lambda x: {0xAFD4: ('f', x[0x20F4] * SC(0xA9430)), 0xAF9E: u8(f32(max(div(x[0x4024] * 5 / 65536 - x[0x20F4] * SC(0xA9430), 5.), 0.) * 100), SC(0xA93FC))}, 80, text='[AFD4] learned plate rest position, V')
    K.fuzz('H14', 0xA953C, {0x21D4: ('f', (0., 8.)), 0x21DC: ('f', (0., 8.)), 0x4036: ('h', (0, 65535)), 0x4038: ('h', (0, 65535))}, lambda x: {0xAFD8: ('f', div(x[0x21D4], C(0xD8AE8))), 0xAFDC: ('f', div(x[0x21DC], C(0xD8AEC))), 0xAFAB: u8(f32((x[0x4036] * 5 / 65536 - div(x[0x21D4], C(0xD8AE8)) + x[0x4038] * 5 / 65536 - div(x[0x21DC], C(0xD8AEC))) * 10), SC(0xA9694))}, 120, text='[AFD8] [AFDC] learned rest position of pedal sensor 1 and 2, V; [AFAB] pedal from there, 255 = 100 %')
    for man in B: K.fuzz(f'H{15 + man}', 0xA95BA, {0x65C0: ('b', B), 0x65D0: ('b', B)}, lambda x, man=man: {0xAFB4: 4 if man else 2, 0xAFB5: (4 if not x[0x65C0] and not x[0x65D0] else 0) if man else (0 if x[0x65C0] else 2)}, 30, stubs={0x22CF4: man}, text=f'{"manual" if man else "automatic"} car: [AFB4] which of the bits means something, [AFB5] in gear')
    K.fuzz('H17', 0xA96FA, {0xAFFC: ('b', B), 0xB000: ('b', [0])}, lambda x: {0xB000: int(x[0xAFFC] == 1)}, 20, stubs={0x9EB42: 0}, regs={4: 4}, text='[B000] 1 = clearing with a fault present was let through')
    def sums():
        which = ch(B); e = K.machine({0x9985A: 0}); K.put(e, 0xB014, 'b', 0); e.write(A(0xB008), 4, 0xC0040 if not which else 0xFC004); e.write(A(0xB00C), 4, 0x2040 if which == 0 else ch([0x2040, 0xBF604])); last = e.read(A(0xB00C), 4) >= 0xBF604; e.call(0xA9914, max_steps=400000); return K.get(e, 0xB015, 'b') == (128 if not which else 0 if last else 255), (which, last)
    trial('H18', '[B015] 128 = adding up the tables, 255 = adding up the program, 0 = done', 30, sums)
    # --- I: torque request and throttle helpers: addresses of the table in use
    PTR = ((0xBC468, {0x8740: (0xAF144, 0xAB6E8), 0x8788: (0xAF264, 0xABCBC)}), (0xBC57C, {0x8750: (0xAF158, 0xAB730)}), (0xBC87C, {0x8744: (0xAF1A8, 0xAB70C), 0x8748: (0xAF1B4, 0xAB718)}), (0xBCAA0, {0x8794: (0xAF280, 0xABD10)}), (0xBCBBA, {0x874C: (0xAF1C0, 0xAB724)}), (0xBD514, {0x8754: (0xAF16C, 0xAB73C), 0x8758: (0xAF180, 0xAB748)}), (0xBD68C, {0x878C: (0xAF2D4, 0xABCD8), 0x8790: (0xAF328, 0xABCF4)}), (0xBBCF8, {0x9778: (0xAC26C, 0xAB458)}),
           (0xBCEA4, {0x8764: (0xAF328, 0xABC30), 0x8768: (0xAF2D4, 0xABC30), 0x876C: (0xAF360, 0xABC4C), 0x8770: (0xAF30C, 0xABC4C), 0x8774: (0xAF344, 0xABC68), 0x8778: (0xAF2F0, 0xABC68), 0x875C: (0xAF29C, 0xABC84), 0x8760: (0xAF2B8, 0xABCA0), 0x877C: (0xAF1D8, 0xABBC8), 0x8780: (0xAF210, 0xABC00), 0x8784: (0xAF1F4, 0xABBE4)}))
    for i, (fn, cells_) in enumerate(PTR, 1):
        def ptr(fn=fn, cells_=cells_): m = ch(B); e = K.machine({0x717B2: 0, 0x22CF4: 1}); K.put(e, 0x6624, 'f', 2000.); K.put(e, 0x679C, 'f', 2000.); e.call(fn, regs={4: m}); return [e.read(A(a_), 4) for a_ in cells_] == [q_[m] for q_ in cells_.values()], m
        trial(f'I{i}', ' '.join(f'[{a_:04X}]' for a_ in cells_) + ' = address of the table in use: the real one, or a fixed test table in the self-test', 20, ptr)
    def change():
        e = K.machine({0x717B2: 0, 0x22CF4: 1}); K.put(e, 0x679C, 'f', ch([1500., 3000., 5000.])); K.put(e, 0x64D8, 'f', u(0, 100)); K.put(e, 0x65FC, 'f', u(0, 120)); K.put(e, 0x6810, 'b', ri(1, 6)); K.put(e, 0x85C4, 'f', 500.); old, bad, went = [f32(u(0, 300)) for _ in B + [0]], [ch([0, 0, 1]) for _ in range(3)], [ch([0, 1, 1]) for _ in range(3)]
        for i in range(3): e.steps = 0; e.call(0xBDBCC, regs={4: A(0x85EC + 8 * i)}, fregs={4: old[i]}); (e.write(A(0x85F0 + 8 * i), 4, e.read(A(0x85F0 + 8 * i), 4) ^ 0x10001) if bad[i] else 0); K.put(e, 0x8738 + i, 'b', went[i])
        e.steps = 0; e.call(0xBCEA4, regs={4: 0}); new = [K.get(e, 0x85EC + 8 * i, 'f') for i in range(3)]; return g(e, 'b', 0x8734, 0x8735, 0x8736) == bad and all(near(K.get(e, 0x85AC + 4 * i, 'f'), new[i] - old[i] if went[i] and not bad[i] else 0., 1e-2) for i in range(3)), (sum(bad), sum(went))
    trial('I10', '[8734] [8735] [8736] 1 = the kept request was damaged in memory; [85AC] [85B0] [85B4] change of the three requests in this pass', 150, change)
    def plate():
        e = K.machine({0x717B2: 0}); a_, r_, p_ = u(0, 200), ch([800., 2000., 5000.]), ch([500., 700., 760.]); [K.put(e, k_, 'f', v) for k_, v in ((0x87B0, a_), (0x679C, r_), (0x6898, p_))]; e.call(0xBD7C0, regs={4: 0}); return near(K.get(e, 0x87DC, 'f'), tab2(0xAF398, tab(0xAF1CC, f32(a_)), r_) * tab(0xAF194, p_), .05), p_
    trial('I11', '[87DC] = idle air target corrected for outside pressure, in the unit of table 0x0AF398', 60, plate)
    K.fuzz('I12', 0xBD914, {0x6624: ('f', [0., 299., 300., 800., 5000.]), 0x20F4: ('f', (5., 20.)), 0x2138: ('f', (80., 90.)), 0x842C: ('f', (0., 86.))}, lambda x: {0x8CDC: ('f', x[0x2138] if x[0x6624] < 300 else x[0x20F4] + 15)}, 80, stubs={0x717B2: 0}, regs={4: 0}, text='[8CDC] most the plate may open for the rundown, closed-stop, and spring tests: 15 degrees above rest with the engine running')
    def follow():
        al, hi_, fl = ch([0, 1, 1]), ch([200., 400., 600.]), ch(B); a_, b_ = f32(u(5, 40)), 0; b_ = f32(a_ + ch([-30., -11.3, 0., 3.1, 11.3, 30.])); x0, x1 = ch([0., 5., 20., 60.]), ch([0., 5., 20., 60.]); n = ch([0, 30, 124, 65535]); e = K.machine({0x717B2: 0}); [K.put(e, *x_) for x_ in ((0x9768, 'b', al), (0x6624, 'f', hi_), (0x9774, 'b', fl), (0x8CE0, 'f', a_), (0x44B4, 'f', b_), (0x9758, 'f', x0), (0x975C, 'f', x1), (0x9760, 'h', n))]; e.call(0xBBCF8, regs={4: 0}); f_ = 1 if hi_ >= 500 else 0 if hi_ < 300 else fl
        open_ = al and f_ and abs(a_ - b_) >= tab(0xAC284, x1) and b_ >= a_; return g(e, 'h', 0x9760, 0x9770, 0x9772) == [sat(n) if open_ else 0, word(0xAC26C, x0), word(0xAC278, x0)], bool(open_)
    trial('I13', '[9760] calls of 8 ms with the plate too far OPEN, engine running; [9770] its limit, [9772] the limit for too far closed (125 = 1 s): then P2119', 300, follow)
    def delay():
        rom_ = bytearray(K.rom); rom_[0xF8A84] = ch([0, 2, 2]); e = K.machine({}, bytes(rom_)); n = ri(0, 500000); e.write(A(0x4158), 4, n); K.put(e, 0x8550, 'f', 10.); K.put(e, 0x844D, 'b', 99); e.call(0xBC1E0); q = div(f32(n * lng(0xBC2F8) * C(0xF8AA4)), lng(0xBC318)) - rb(0xF8A85); return K.get(e, 0x844D, 'b') == (int(max(0., min(50., q))) if rom_[0xF8A84] >= 2 else 99), rom_[0xF8A84]
    trial('I14', '[844D] how many passes old the plate target is that is used, 0 to 50. Never written in this tune: byte 0x0F8A84 is 0', 60, delay)
    K.done()
