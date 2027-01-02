#!/usr/bin/env python3
"""Item 838 (plan row 638): last values, table results, flags and counts of 0x056000..0x05FFFF and the starter: throttle motor control, rear sensor heater, fans, secondary air, key-off, wake-up timer, starter.
   python3 scripts/trace/emu_fan_key_off_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(838); M.K = K; B = [0, 1]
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
    random.seed(838)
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
    SP = ('f', (0., 200.)); RPM = ('f', (0., 7000.)); CNT = ('h', [0, 1, 9, 65535]); CN8 = ('b', [0, 1, 9, 255]); TC = ('f', (-35., 110.)); LD = ('f', (0., 3.)); BAT = ('f', (8., 15.))
    INT = {0x317C: 0, 0x3190: 0}; GW = {0xBDBCC: 0}; POS = ('f', (0., 84.)); ANYH = ('h', (0, 65535)); cp = copies
    upf = lambda v, hi, lo, old: 1 if v >= hi else 0 if v < lo else old
    # --- A: throttle motor, heater of the rear sensor, fans
    cp('A1', 0x565A2, ((0x8CD0, 0x65A9),), '[8CD0] ignition of the last pass', stubs={0xDCE4: 0})
    K.fuzz('A2', 0x5668E, {0x6228: POS, **{a_: POS for a_ in range(0x8CB0, 0x8CC5, 4)}}, lambda x: {0x8CB0: ('f', x[0x6228]), **{a_: ('f', x[a_ - 4]) for a_ in range(0x8CB4, 0x8CC5, 4)}}, 25, text='[8CB0] plate now, [8CB4] to [8CC4] one to five passes ago')
    for f_ in (0, 2): K.fuzz('A3' + 'ab'[f_ // 2], 0x56B02, {0x972A: ('b', [0, 2, 3, 4]), 0x8CF6: ('b', [0, 0, 2]), 0x8CF4: n16(W(0xD61F2)), 0x8798: POS}, lambda x, f_=f_: {0x8CF4: ('h', 0 if x[0x972A] >= 3 and not x[0x8CF6] and f_ == 2 else x[0x8CF4] if x[0x8CF4] > W(0xD61F2) else sat(x[0x8CF4]))}, 60, stubs={0x29B20: f_}, text='[8CF4] passes since a pedal fault came' + (': fault' if f_ else ''))
    K.fuzz('A4', 0x56CDE, {0x8CFD: ('b', B), 0x8CFE: ('b', B)}, lambda x: {0x8CFD: 0}, 10, stubs={0x6BF0: 0}, text='[8CFD] 1 only before the first pass')
    K.fuzz('A5', 0x5703C, {0x8D18: ANYH, 0x624A: ANYH}, lambda x: {0x8D1A: ('h', x[0x8D18])}, 20, text='[8D1A] plate speed of the last pass')
    K.fuzz('A6', 0x5721E, {0x8D14: ANYH}, lambda x: {0x8D5A: ('h', abs(x[0x8D14] - 65536 if x[0x8D14] > 32767 else x[0x8D14]))}, 40, text='[8D5A] size of the plate error, for the gain tables')
    PARTS = {a_: 0 for a_ in (0x571A4, 0x5721E, 0x572FE, 0x5735A, 0x573A2, 0x57430, 0x57492, 0x5755A, 0x5763E, 0x57738)}
    K.fuzz('A7', 0x5776A, {0x8D52: ('b', B), 0x8D2C: ('h', [0, 5]), 0x8D30: ('h', [9]), 0x8D50: ('b', B), 0x8D51: ('b', B)}, lambda x: {0x8D30: ('h', 0 if x[0x8D52] == 1 or not x[0x8D2C] else 9)}, 30, stubs=PARTS, text='[8D30] help for a target that moves: only on the first step after a new target, else 0')
    K.fuzz('A8', 0x579B4, {0x8D5E: ANYH, 0x8D65: ('b', B), 0x8CAF: ('b', B), 0x8D2C: ANYH, 0x8CE0: POS, 0x2150: POS, 0x20F4: POS}, lambda x: {0x8D58: ('h', x[0x8D5E]), 0x8D66: x[0x8D65], 0x8D65: x[0x8CAF], 0x8D56: ('h', x[0x8D2C])}, 30, stubs=INT, text='[8D58] target and [8D56] target change of the last pass, [8D65] [8D66] run-down push now and last pass')
    K.fuzz('A9', 0x57FCC, {0x6624: RPM, 0x6354: TC, 0x6350: TC, 0x63E8: LD, 0x63F8: LD, 0x4130: BAT, 0x8D80: ('f', [0., 900., 25590.]), 0x67EA: ('h', [0, 40, 200, 900]), 0x67EE: ('h', [0, 40, 900]), 0x218C: TC}, lambda x: {0x8D84: ('f', tab(0xAF3C0, x[0x6624])), 0x8D88: ('f', tab(0xAF3E0, x[0x6354])), 0x8D8C: ('f', tab(0xAF3F4, x[0x6354])), 0x8D90: ('f', tab(0xAF408, x[0x6354])), 0x8D94: ('f', tab2(0xAF41C, x[0x6624], x[0x63E8])), 0x8D98: ('f', tab(0xAF3AC, x[0x4130]))}, 40, stubs={**INT, 0x2F8EA: 0, 0x297B0: 0, 0xC70C: 0}, text='rear sensor heater: [8D84] load limit, [8D88] [8D8C] [8D90] duty of the three times after the start, [8D94] duty after that, [8D98] factor by battery')
    def heat(): o_ = ch([0., 900., 25550.]); e = K.machine({**INT, 0x2F8EA: 0, 0x297B0: 0, 0xC70C: 0}); R(e, (0x6624, 'f', f32(u(600, 6000))), (0x6354, 'f', 20.), (0x6350, 'f', 80.), (0x63E8, 'f', .5), (0x63F8, 'f', f32(u(0, 1.2))), (0x4130, 'f', 13.5), (0x8D80, 'f', o_), (0x67EA, 'h', ch([0, 300])), (0x67EE, 'h', 300), (0x218C, 'f', 20.)); e.call(0x57FCC); d_, s_ = g(e, 'f', 0x8D7C, 0x8D80); return near(s_, min(o_ + d_, 25600), 1e-2), d_ > 0
    trial('A10', '[8D80] heater duty summed since the key came on, at most 25600', 60, heat)
    def edge(): a_, b_ = ch(B), ch(B); e = K.machine(); e.stub(0xD78C, fn=lambda e_: e_.R.__setitem__(0, b_ if e_.R[4] else a_)); e.call(0x5892A); return g(e, 'b', 0x8DEC, 0x8DED) == [a_, b_], (a_, b_)
    trial('A11', '[8DEC] an edge of cam signal 0 came since the last pass', 20, edge)
    K.fuzz('A12', 0x58944, {0x63CC: ('f', (0., 200.)), 0x63F8: LD}, lambda x: {0x8DE0: ('f', tab2(0xAF4C4, x[0x63CC], x[0x63F8])), 0x40E4: ('f', tab2(0xAF4C4, x[0x63CC], x[0x63F8]))}, 30, text='[8DE0] how fast the front sensor current is followed, by airflow and load')
    K.fuzz('A13', 0x58964, {0x414E: ('b', (0, 255))}, lambda x: {0x414E: x[0x414E] | 1}, 15, stubs={**INT, 0x6BF0: 0}, text='[414E] word sent to register 1 of the driver chip')
    K.fuzz('A14', 0x58CA4, {0x6624: ('f', [700., 850., 1000., 1150.]), 0x6350: ('f', [85., 89.5, 95.]), 0x8E15: ('b', B), 0x8E16: ('b', B)}, lambda x: {0x8E15: upf(x[0x6624], C(0xD93A4), C(0xD93A0), x[0x8E15]), 0x8E16: upf(x[0x6350], C(0xD93AC), C(0xD93A8), x[0x8E16])}, 60, text='[8E15] rpm and [8E16] coolant high enough for the coasting fan level')
    def calm():
        ld = f32(ch([.5, .8, .95, 1.1, 1.5])); v = {0x5BE3: ch(B), 0x8E2C: ch(B), 0x8E1D: ch(B), 0x8E1E: ch(B), 0x8E1B: ch(B), 0x8E17: ch(B)}; n_ = {a_: ch([0, 1, 5]) for a_ in (0x8E24, 0x8E26, 0x8E28)}; a0, b0 = ch([0, 9, 65535]), ch([0, c(0xD931A) - 1, c(0xD931A), 65535]); e = K.machine({0x58524: 0}); puts(e, *[(a_, 'b', q_) for a_, q_ in v.items()], *[(a_, 'h', q_) for a_, q_ in n_.items()], (0x8E22, 'h', a0), (0x8E2A, 'h', b0), (0x63F8, 'f', ld), (0x65FC, 'f', f32(ch([30., 42., 60.]))), (0x6624, 'f', 2000.), (0x6364, 'f', 25.)); e.call(0x59080)
        slow, hi = g(e, 'b', 0x8E17, 0x8E1B); ov = ld >= C(0xD938C); long_ = ov and b0 >= c(0xD931A); dec = lambda t_: max(t_ - 1, 0)
        want = [sat(a0) if slow == 1 else 0, dec(c(0xD9316) if not v[0x5BE3] and v[0x8E2C] == 1 else n_[0x8E24]), dec(c(0xD9318) if not hi and v[0x8E1D] == 1 else n_[0x8E26]), dec(c(0xD9318) if not long_ and v[0x8E1E] == 1 else n_[0x8E28]), sat(b0) if ov else 0]
        return g(e, 'h', 0x8E22, 0x8E24, 0x8E26, 0x8E28, 0x8E2A) == want and g(e, 'b', 0x8E2C)[0] == v[0x5BE3], (slow, hi, long_)
    trial('A15', 'calm cruise of the fans: [8E22] passes under 45 km/h, [8E24] passes left after the A/C went off, [8E26] after high load, [8E28] after long load, [8E2A] passes of load over 1.0, [8E2C] compressor state of the last pass', 300, calm)
    # --- B: secondary air, key-off, wake-up timer, starter
    cp('B1', 0x5951C, ((0x8E5B, 0x65C2), (0x8E5C, 0x65C2)), '[8E5B] start request now, [8E5C] the same for the next pass', stubs={a_: 0 for a_ in (0x5979C, 0x597D4, 0x59564, 0x596F8, 0x59862, 0x599FE, 0x59AE2, 0x59B42, 0x59C3A, 0x59DB4)})
    cp('B2', 0x59564, ((0x8E59, 0x8E46),), '[8E59] air pump state of the last pass')
    K.fuzz('B3', 0x599FE, {0x8E38: TC, 0x2254: ('f', (0., 60.))}, lambda x: {0x8E4C: ('f', tab2(0xAF550, x[0x8E38], x[0x2254]))}, 25, stubs={**GW, 0x2F8EA: 0}, text='[8E4C] engine air that ends the secondary air of a start')
    K.fuzz('B4', 0x59AE2, {0x6350: TC}, lambda x: {0x8E50: ('f', 0.)}, 15, text='[8E50] cold-start retard needed for secondary air: 0 in every cell')
    cp('B5', 0x59F94, ((0x8E7B, 0x8E65),), '[8E7B] air pump block of the last pass', stubs={a_: 0 for a_ in (0x5A3F6, 0x59FB4, 0x5A218, 0x5A066, 0x5A26E, 0x5A498)})
    K.fuzz('B6', 0x5A066, {0x6624: RPM}, lambda x: {0x8E6C: ('f', tab(0xAF51C, x[0x6624])), 0x8E70: ('f', tab(0xAF530, x[0x6624]))}, 25, stubs={0x3AB20: 0}, text='[8E6C] airflow and [8E70] vacuum limits of secondary air, by rpm')
    def seq():
        v = {a_: ch(B) for a_ in (0x8E90, 0x8E91, 0x8E7F, 0x8E80, 0x8E7E, 0x8E92, 0x8E93, 0x8E8D, 0x65A9, 0x8E46, 0x8E45, 0x8E64, 0xA760, 0xA761)}; n_ = {a_: ch([0, 7, 65535]) for a_ in (0x8E82, 0x8E84, 0x8E86)}; e = K.machine({**INT, 0x281DC: 0, 0x5EAAE: 0, 0x5EAD2: 0, 0x582AC: ch([0, 1, 2]), 0xE6E4: 0, 0x5A8B8: 0}); puts(e, *[(a_, 'b', q_) for a_, q_ in v.items()], *[(a_, 'h', q_) for a_, q_ in n_.items()]); e.call(0x5A498)
        e1, e2 = v[0x8E7F] and not v[0x8E90], v[0x8E80] and not v[0x8E91]; o1, o2 = g(e, 'b', 0x8E7F, 0x8E80)
        return g(e, 'h', 0x8E82, 0x8E84, 0x8E86) == [0 if e1 else sat(n_[0x8E82]), 0 if e2 else sat(n_[0x8E84]), 0 if e1 or e2 else sat(n_[0x8E86])] and g(e, 'b', 0x8E90, 0x8E91, 0x8E77, 0x8E92, 0x8E93) == [v[0x8E7F], v[0x8E80], v[0x8E7E], 1 if o1 == 1 else v[0x8E92], 1 if o2 == 1 else v[0x8E93]], (bool(e1), bool(e2))
    trial('B7', 'air valves: [8E82] [8E84] passes since valve 1 / 2 was last opened, [8E86] since either; [8E90] [8E91] [8E77] states of the last pass; [8E92] [8E93] 1 = the valve has been open', 300, seq)
    def off():
        v = {0x65A9: ch([0, 0, 1]), 0x8E98: ch([0, 1, 1, 1]), 0x8CA0: ch(B), 0x8CAD: ch(B), 0x6C4E: ch([1, 1, 1, 0]), 0x8E9A: 3, 0x8E9B: ch([3, 3, 2]), 0x8E99: 1}; n_, m_ = ch([0, 5, 6, 400, 65535]), ch([0, 400, 18748, 18749, 65535]); rd, st = ch([1, 1, 0]), ch([1, 1, 0])
        e = K.machine({**INT, 0x22F92: st, 0x5CC9A: 0, 0x5AE18: rd, 0x5AE60: 0, 0x5CA42: 0, 0x5CA32: 0, 0xFACA: 0, 0x4AE6A: 0, 0xFBA4: 0, 0x9ED44: 0, 0xDCE4: 0}); puts(e, *[(a_, 'b', q_) for a_, q_ in v.items()], (0x8E9C, 'h', n_), (0x8E9E, 'h', m_), (0x65BC, 'b', 0), (0xB000, 'b', 0)); e.call(0x5AB44, regs={4: 0}); s_ = v[0x8E98]; on_ = v[0x65A9] == 1
        if on_: w_ = [0, m_, 0]
        elif not s_: w_ = [sat(n_), 0 if n_ >= c(0xD97E4) else m_, int(n_ >= c(0xD97E4))]
        else: q_ = sat(m_); go = q_ >= 18750 or (rd and v[0x8E9B] == 3 and n_ >= c(0xD97E8) and st and v[0x6C4E] == 1); w_ = [sat(n_), q_, 2 if go else 1]
        return g(e, 'h', 0x8E9C, 0x8E9E) == w_[:2] and (on_ or g(e, 'b', 0x8E98)[0] == w_[2]) and g(e, 'b', 0x8EA4, 0x8EA5, 0x8EA6) == [v[0x8CA0], v[0x8CAD], 0], (on_, s_, w_[2])
    trial('B8', 'key-off: [8E9C] passes with the key off, [8E9E] passes of shutting down; the ECU switches itself off when [8E9A] = [8E9B], [6C4E] = 1, engine stopped, or after 18750 passes; [8EA4] [8EA5] [8EA6] states of the last pass', 600, off)
    for w_ in B:
        K.fuzz('B9' + 'ab'[w_], 0x5C788, {0x8EEF: ('b', B), 0x8E98: ('b', [0, 1, 2]), 0x8ECE: ('b', B), 0x34DC: ('b', B), 0xACF7: ('b', B), 0x8ECF: ('b', B)}, lambda x, w_=w_: {0x8EEF: 1 if w_ else x[0x8EEF], 0x8EF4: x[0x8E98]}, 30, stubs={0x5CC9A: w_, 0xDCE4: 0}, text='[8EEF] 1 = this timer wake-up has asked to stay powered, [8EF4] key state of the last pass')
        K.fuzz('B10' + 'ab'[w_], 0x5C874, {0x8EF5: ('b', B)}, lambda x, w_=w_: {0x8EF5: w_}, 8, stubs={0x5CC9A: w_, 0xDCE4: 0}, text='[8EF5] woken by the timer, of the last pass')
        K.fuzz('B11' + 'ab'[w_], 0x5D12C, {0x8F18: CN8}, lambda x, w_=w_: {0x8F18: 0 if w_ else sat8(x[0x8F18])}, 8, stubs={0x281CC: w_}, text='[8F18] passes without crank pulses')
    cp('B12', 0x5CAFE, ((0x8EF2, 0xAF3B),), '[8EF2] engine has run, of the last pass')
    K.fuzz('B13', 0x5CC9A, {0x8ECC: ('h', [P(0), P(1), 0x0101]), 0x8EF6: ('b', B)}, lambda x: {0x8EF6: x[0x8EF6] if x[0x8ECC] == 0x0101 else int(x[0x8ECC] == P(1))}, 25, text='[8EF6] woken by the timer, last good value')
    cp('B14', 0x5CE9C, ((0x8F00, 0x65A9),), '[8F00] ignition of the last pass', stubs={0x4E86A: 0, 0xDCE4: 0})
    K.fuzz('B15', 0x5D16E, {0x8DEC: ('b', B), 0x8DED: ('b', B), 0x8F1A: CN8}, lambda x: {0x8F1A: 0 if x[0x8DEC] else sat8(x[0x8F1A])}, 20, text='[8F1A] passes without an edge of cam signal 0')
    K.fuzz('B16', 0x5F954, {0x5E99: ('b', B), 0x905A: ('b', B), 0x9070: ('b', B), 0x905E: CN8, 0x9062: CNT, 0x906E: CNT, 0x6350: TC}, lambda x: {0x905E: sat8(x[0x905E]) if x[0x5E99] == 1 else 0, 0x9062: ('h', sat(x[0x9062]) if x[0x905A] == 1 else 0), 0x906E: ('h', 0 if x[0x9070] == 1 else sat(x[0x906E]))}, 60, stubs={**INT, 0x22CF4: 1, 0x29A18: 0, 0x6BC4: 0, 0x6BF0: 0, 0x5FD78: 0, 0x5FDAC: 0}, text='[905E] passes with the automatic in the range [5E99], [9062] passes the starter output is on, [906E] passes since the second starter output went off')
    K.fuzz('B17', 0x5FE7C, {0x6624: ('f', [0., 300., 640., 660., 990., 1010., 3000.]), 0x6350: TC, 0x4130: BAT, 0x9066: CNT, 0x9068: CNT, 0x906A: CNT, 0x905C: ('b', B)}, lambda x: {a_: ('h', sat(x[a_]) if x[0x6624] >= l_ else 0) for a_, l_ in ((0x9066, tab(0xAF56C, x[0x6350])), (0x9068, tab(0xAF58C, x[0x6350])), (0x906A, tab(0xAF5B8, x[0x4130])))}, 60, stubs={0x22F92: 0}, text='passes at 650 rpm or more ([9066], [9068] with the starter switch held), [906A] at 1000 rpm or more')
    K.fuzz('B18', 0x60044, {0x905A: ('b', B), 0x9072: ('b', B), 0x905B: ('b', B), 0x9074: CNT, 0x9078: CNT}, lambda x: {0x9072: x[0x905A], 0x9078: ('h', sat(x[0x9078]) if x[0x905B] == 1 else 0), 0x9074: ('h', 0 if x[0x9072] == 1 and not x[0x905A] else sat(x[0x9074]))}, 50, stubs={**INT, 0x22CF4: 1, 0xE6E4: 0}, text='[9072] starter output of the last pass, [9074] passes since it went off, [9078] passes the engine runs')
    K.fuzz('B19', 0x601F8, {0x9074: CNT}, lambda x: {0x9074: ('h', 65535)}, 4, text='[9074] 65535 at the start')
    K.done()
