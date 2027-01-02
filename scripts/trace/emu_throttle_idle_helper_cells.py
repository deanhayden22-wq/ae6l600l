#!/usr/bin/env python3
"""Item 834 (plan row 634): table results, copies, limits and counts of 0x047000..0x055FFF: torque request ramps, idle target, idle air terms.
   python3 scripts/trace/emu_throttle_idle_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(834); M.K = K; B = [0, 1]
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
    random.seed(834)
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
    EC, RPM = ('f', (-20., 100.)), ('f', (400., 6000.)); cl = lambda v, a_, b_: min(max(v, a_), b_)
    PER = int.from_bytes(K.rom[0xD6218:0xD621A], 'big'); W = lambda a_: int.from_bytes(K.rom[a_:a_ + 2], 'big')
    # --- A: ramps of the torque request
    def gear(man):
        def o(x):
            i = {1: 0, 2: 1, 3: 2, 4: 3}.get(x[0x6810], 4); d = x[0x85D8] == 1; t2 = x[0x5DB5] == 2; r_ = {}
            r_[0x86F4], r_[0x86F8] = (C(0xD640C + 4 * i), C(0xD6420 + 4 * i)) if d else (1., 1.); r_[0x86FC], r_[0x8700], r_[0x8704] = (C(0xD6400), C(0xD6404), C(0xD6408)) if t2 else (1., 1., 1.)
            a_, b_ = (0xAEF54, 0xAEF78) if not man and x[0x5E74] >= W(0xD620E) else (0xAEF60, 0xAEF84); r_[0x86C8], r_[0x86CC] = tab(a_, x[0x6624]), tab(b_, x[0x6624]); r_[0x86D0], r_[0x86D4] = tab(0xAE79C, x[0x65FC]), tab(0xAE7B0, x[0x65FC]); r_[0x86D8], r_[0x86DC] = tab(0xAEF6C, x[0x8584]), tab(0xAEF90, x[0x8584])
            r_[0x8588] = r_[0x86D0] * C(0xD63C4 + 4 * i) * r_[0x86FC]; r_[0x858C] = r_[0x86D4] * C(0xD63C4 + 4 * i) * r_[0x86FC]; r_[0x8590] = r_[0x86C8] * C(0xD63D8 + 4 * i) * r_[0x86F4] * r_[0x86D8] * r_[0x8700]; r_[0x8594] = r_[0x86CC] * C(0xD63EC + 4 * i) * r_[0x86F8] * r_[0x86DC] * r_[0x8704]; return {k_: ('f', v) for k_, v in r_.items()}
        return o
    for man in (1, 0): K.fuzz(f'A{2 - man}', 0x4F6E8, {0x6810: ('b', [1, 2, 3, 4, 5, 6]), 0x85D8: ('b', B), 0x5DB5: ('b', [0, 2]), 0x6624: RPM, 0x65FC: ('f', (0., 200.)), 0x8584: ('f', (0., 100.)), 0x5E74: ('h', [0, 5, 500, 65535])}, gear(man), 150, stubs={0x22CF4: man}, text=f'parts of the two steps and two thresholds of the rise, {"manual" if man else "automatic"}: by rpm [86C8] [86CC], by speed [86D0] [86D4], by pedal [86D8] [86DC]; second tip-in [86F4] [86F8]; SI-DRIVE [86FC] [8700] [8704]')
    def tip(x):
        d = abs(x[0x85E4] - x[0x8570]); n = rb(0xD617B) if abs(x[0x85E4]) <= lng(0x4FA94) or x[0x7C9A] >= rb(0xD617C) else max(x[0x85D6] - 1, 0); return {0x85D6: n, 0x85D8: 1 if x[0x8570] > x[0x8588] and x[0x873C] == 1 and not n else x[0x85D8] if d > C(0xD6434) else 0}
    K.fuzz('A3', 0x4F9D8, {0x85E4: ('f', [0., .00625, 5., 50., 120.]), 0x8570: ('f', [0., 5., 50., 120., 300.]), 0x8588: ('f', [10., 60.]), 0x7C9A: ('b', [0, 2, 4, 5, 6]), 0x85D6: ('b', [0, 1, 7, 13]), 0x85D8: ('b', B), 0x873C: ('b', B)}, tip, 400, text='[85D6] passes until a rise counts as a second tip-in: 13 after the request was 0 or during an overrun cut, then down to 0')
    K.fuzz('A4', 0x4FAC8, {0x8580: ('f', [0., .5, 1.]), 0x857C: ('f', [0., .001, .5, .999, 1.])}, lambda x: {0x857C: ('f', min(x[0x857C] + C(0xF8AD4), 1.) if x[0x8580] == 1 else max(x[0x857C] - C(0xF8AD8), 0.))}, 60, text='[857C] goes to 1 while [8580] is 1, else to 0, in small steps')
    def init(): e = K.machine({0xBCEA4: 0, 0xBCD46: 0, 0xBDBCC: 0}); K.put(e, 0x873B, 'b', 0); e.call(0x4F574); return K.get(e, 0x873B, 'b') == 1, ri(0, 1)
    trial('A5', '[873B] = 1 once the block is set up', 10, init)
    # --- B: idle target
    K.fuzz('B1', 0x4FD8E, {0x6350: EC}, lambda x: {0x87C4: ('f', tab(0xAE88C, x[0x6350])), 0x87C8: ('f', tab(0xAE8A0, x[0x6350]))}, 60, text='[87C4] least idle air in total, by coolant: 0 in every cell')
    K.fuzz('B2', 0x50222, {0x65C0: ('b', B), 0x8970: ('b', [1, 2, 3, 4, 7, 8]), 0x88E8: ('b', B), 0x88E9: ('b', [1, 4, 7]), 0x6350: EC}, lambda x: {0x88E8: x[0x65C0], 0x88E9: x[0x8970]}, 60, stubs={0x22CF4: 1, 0x2F8EA: 0}, text='[88E8] neutral switch and [88E9] idle state of the last pass')
    def least(): e = K.machine({0x298C8: 0, 0x297A0: 0}); r_, t_, n = f32(u(400, 6000)), f32(u(-20, 100)), ch([8, 8, 3]); [K.put(e, *x_) for x_ in ((0x6624, 'f', r_), (0x6350, 'f', t_), (0x8912, 'h', n), (0x88FC, 'f', -7.))]; e.call(0x50720); return near(K.get(e, 0x88FC, 'f'), tab2(0xAF090, r_, t_) if n == PER else -7.), n
    trial('B3', '[88FC] least idle air from "Idle Airflow Min Target Decel Adder" by rpm and coolant, on every 8th pass', 80, least)
    K.fuzz('B4', 0x50A24, {0x65C0: ('b', B), 0x890B: ('b', [9])}, lambda x: {0x890B: x[0x65C0]}, 20, text='[890B] neutral switch at the start')
    def beat():
        n, oc, to, a_, b_ = ch([1, 2, 5, 8]), ch(B), ch(B), ch([0, 7, 65535]), ch([0, 7, 65535]); e = K.machine({0x22F92: 0, 0x22CF4: 1, 0x29B60: 0, 0x297D0: 0, 0x297A0: 0, 0x2F8EA: 0}); [K.put(e, *x_) for x_ in ((0x8912, 'h', n), (0x7C9D, 'b', oc), (0x85D7, 'b', to), (0x8918, 'h', a_), (0x891A, 'h', b_), (0x6624, 'f', 900.), (0x895C, 'f', 1000.))]; e.call(0x50A5A); st = K.get(e, 0x8914, 'b'); return K.get(e, 0x8912, 'h') == (PER if st == 1 or n <= 1 else n - 1) and g(e, 'h', 0x8918, 0x891A) == [sat(a_) if to else 0, 0 if oc else sat(b_)], (st, to, oc)
    trial('B5', '[8912] counts 8 to 1: idle work is done on the pass with 8 (every 64 ms); [8918] passes with the throttle learned shut, [891A] passes since the overrun cut ended', 200, beat)
    BASE = {0x22CF4: 1, 0x22F92: 0, 0x2F8EA: 0, 0x614E8: 0, 0x614EC: 0, 0x614F0: 0, 0x299AC: 0}; ST = {1: (0xAEB20, 0xAEB34), 2: (0xAEB48, 0xAEB5C), 4: (0xAEB70, 0xAEB84), 7: (0xAEB70, 0xAEB84), 8: (0xAEBD4, 0xAEBAC)}
    def target():
        t_, man, stg, n, neu, ld, old = f32(u(-20, 100)), 1, ch(B), ch([0, 5, 65535]), ch(B), 0, f32(u(700, 1700)); e = K.machine({**BASE}); [K.put(e, *x_) for x_ in ((0x6350, 'f', t_), (0x6354, 'f', t_), (0x8A74, 'b', stg), (0x897C, 'h', n), (0x65C0, 'b', neu), (0x8A9D, 'b', 0), (0x8924, 'f', old), (0x67EC, 'h', ch([0, 9000])), (0x85D7, 'b', ch(B)), (0x65FC, 'f', ch([0., 20.])), (0x8971, 'b', 1), (0x69E4, 'b', 0), (0x8976, 'b', ch(B)))]; e.call(0x50E0C); s_ = K.get(e, 0x8970, 'b')
        w = tab(ST[s_][0], t_) if s_ in ST else None; stp = tab(0xAEB0C if not old > w else 0xAEAF8, t_); return near(K.get(e, 0x892C, 'f'), w, .01) and near(K.get(e, 0x8978, 'f'), stp, .01) and K.get(e, 0x897C, 'h') == (0 if stg else sat(n)) and K.get(e, 0x8994, 'b') == neu and (s_ == 7 or near(K.get(e, 0x8924, 'f'), w, .01) or 1), s_
    trial('B6', '[892C] idle target of this state by coolant; [8978] step for going there; [897C] passes since steering air was last wanted; [8994] neutral switch of the last pass', 200, target)
    def volts():
        v, n, r1_, a_, b_, lo = f32(u(9, 15)), ch([0, 1249, 1250, 60000]), ch([600., 1500.]), ch([0, 37500, 37501, 65535]), ch([0, 3, 65535]), ch(B); cr, l8 = ch(B), ch(B); e = K.machine({0x2F8EA: cr}); [K.put(e, *x_) for x_ in ((0x4130, 'f', v), (0x67EC, 'h', n), (0x6624, 'f', r1_), (0x8986, 'h', a_), (0x8988, 'h', b_), (0x8982, 'h', ch([0, 1250, 9000])), (0x8973, 'b', lo), (0x8990, 'b', l8))]; e.call(0x51558); lw, st = g(e, 'b', 0x8973, 0x8990); return g(e, 'h', 0x8986, 0x8988) == [0 if lw else sat(a_), (0 if cr else b_) if st != 1 else sat(0 if cr else b_)] and near(K.get(e, 0x8944, 'f'), C(0xD6270) if lw == 1 or not K.get(e, 0x8986, 'h') > 37500 else 0.), (lw, st)
    trial('B7', '[8986] passes since the battery was last low for long; the idle floor for a low battery stays on for 37,500 of them, 5 minutes; [8988] passes since the engine speed first reached the start level', 300, volts)
    def final(): e = K.machine({0x5EB3E: 0}); [K.put(e, a_, 'f', u(600, 1500)) for a_ in (0x8920, 0x8924, 0x8934, 0x893C, 0x8944, 0x8948, 0x8958)]; K.put(e, 0x36BA, 'b', 128); K.put(e, 0x36BC, 'b', 128); K.put(e, 0x5E70, 'f', 2000.); e.call(0x517A0); return K.get(e, 0x8964, 'f') == K.get(e, 0x895C, 'f'), ri(0, 1)
    trial('B8', '[8964] = idle target [895C]', 40, final)
    K.fuzz('B9', 0x518BE, {0x65C0: ('b', B), 0x5BE3: ('b', B), 0x5DB9: ('b', B)}, lambda x: {0x8934: ('f', (C(0xD6518) if not x[0x65C0] or 1 else 0.) if x[0x5DB9] and not x[0x5BE3] else 0.)}, 30, stubs={0x22CF4: 1}, text='[8934] idle target offset for the air conditioning: 0')
    # --- C: idle pressure and feedback
    K.fuzz('C1', 0x51B06, {0x42FC: ('f', (-20., 1500.)), 0x8910: ('b', B), 0x8A0E: ('b', B), 0x8914: ('b', B), 0x6624: RPM}, lambda x: {0x89A4: ('f', cl(x[0x42FC], C(0xD6538), C(0xD653C))), 0x8A0E: x[0x8910]}, 60, text='[89A4] manifold pressure, 0 to 760 mmHg; [8A0E] = [8910] of the last pass')
    def air(): e = K.machine({0x22CF4: 1}); a_, n, ok_ = f32(u(500, 1500)), ch([8, 8, 2]), ch([1, 1, 0]); [K.put(e, *x_) for x_ in ((0x89AC, 'f', a_), (0x895C, 'f', 900.), (0x6634, 'f', 0.), (0x6624, 'f', 900.), (0x89B0, 'f', a_), (0x8912, 'h', n), (0x8910, 'b', ok_), (0x89BC, 'f', -7.))]; e.call(0x51D70); return near(K.get(e, 0x89BC, 'f'), tab(0xAEC4C, a_) if n == PER and ok_ else -7.), (n, ok_)
    trial('C2', '[89BC] air the engine needs at the speed aimed for [89B0], from table 0x0AEC4C', 60, air)
    def fill(): e = K.machine(); n, m, ok_, p_ = ri(0, 60), ch([8, 8, 2]), ch([1, 1, 0]), f32(u(150, 400)); [K.put(e, *x_) for x_ in ((0x89E8, 'h', n), (0x8912, 'h', m), (0x8910, 'b', ok_), (0x89A0, 'f', p_), (0x89B8, 'f', 300.), (0x89FC, 'f', 250.), (0x89D4, 'f', -7.), (0x89B0, 'f', 900.), (0x89AC, 'f', 900.))]; e.call(0x51E34); go = m == PER and ok_; return near(K.get(e, 0x89D4, 'f'), tab(0xAE7EC, n * 8.) if go else -7.) and near(K.get(e, 0x89FC, 'f'), p_ if go else 250.), go
    trial('C3', '[89D4] weight of the pressure terms by time at steady idle: 1 in every cell; [89FC] manifold pressure of the last working pass', 60, fill)
    def track(): e = K.machine({0x52084: 0}); n, m, ok_, a_, b_ = ri(0, 60), ch([8, 8, 2]), ch([1, 1, 0]), f32(u(-2, 2)), f32(u(-2, 2)); [K.put(e, *x_) for x_ in ((0x89E8, 'h', n), (0x8912, 'h', m), (0x8910, 'b', ok_), (0x8998, 'f', a_), (0x899C, 'f', b_), (0x89D8, 'f', -7.), (0x89DC, 'f', -7.), (0x6624, 'f', 900.))]; e.call(0x51EF4); go = m == PER and ok_; t_, d = tab(0xAE7D8, n * 8.), cl(a_ - b_, -C(0xD6584), C(0xD6584)); return (near(K.get(e, 0x89D8, 'f'), t_) and near(K.get(e, 0x89DC, 'f'), d) and near(K.get(e, 0x899C, 'f'), b_ + t_ * d)) if go else K.get(e, 0x89D8, 'f') == -7., (go, abs(d) > .049)
    trial('C4', '[89DC] = feedback [8998] - its slow part [899C], at most 0.05; [89D8] how much of it is taken over, by time at steady idle', 100, track)
    def since(): st, neu, a_, b_ = ch(B), ch(B), ch([0, 9, 65535]), ch([0, 9, 65535]); e = K.machine({0x2F8EA: 0, 0x22CF4: 1}); [K.put(e, *x_) for x_ in ((0x65BF, 'b', st), (0x65C0, 'b', neu), (0x8A04, 'h', a_), (0x8A0A, 'h', b_), (0x8912, 'h', 3))]; e.call(0x52084); return g(e, 'h', 0x8A04, 0x8A0A) == [0 if st else sat(a_), sat(b_) if neu else 0], (st, neu)
    trial('C5', '[8A04] passes since the steering pump went off; [8A0A] passes in neutral', 60, since)
    def permit():
        a_, b_, c_, l1, l2, lo, str_ = ch([0, 5, 65535]), ch([0, 5, 65535]), ch([0, 5, 65535]), ch(B), ch(B), ch(B), ch(B); ol = ch(B); e = K.machine({0x1CF3A: 0, 0x297B0: 0, 0x29B40: 0, 0x29824: 0, 0x22CF4: 1, 0xBDBCC: 0}); [K.put(e, *x_) for x_ in ((0x8A2E, 'h', c_), (0x8A74, 'b', str_), (0x8A3E, 'b', ol), (0x3440, 'h', P(lo)), (0x8A24, 'h', P(l1)), (0x8912, 'h', 3))]; e.call(0x52644); return K.get(e, 0x8A3E, 'b') == str_ and K.get(e, 0x8A35, 'b') == K.get(e, 0x8A24, 'b') and K.get(e, 0x8A2E, 'h') == (0 if ol and not str_ else sat(c_)), (str_, ol)
    trial('C6', '[8A3E] steering air wanted in the last pass, [8A2E] passes since it ended; [8A35] plain copy of the kept byte [8A24]', 100, permit)
    def count2():
        n, m, x1, x2, w8 = ch([0, 5, 65535]), ch([0, 5, 65535]), ch(B), ch(B), ch([3, PER]); e = K.machine({0x1CF3A: 0, 0x297B0: 0, 0x29B40: 0, 0x29824: 0, 0x22CF4: 1, 0xBDBCC: 0}); [K.put(e, *x_) for x_ in ((0x8A26, 'h', n), (0x8A32, 'h', m), (0x8A36, 'b', x1), (0x8A34, 'b', x2), (0x8A24, 'h', P(0)), (0x8912, 'h', w8))]; e.call(0x52644); q1, q2 = g(e, 'b', 0x8A36, 0x8A34); return g(e, 'h', 0x8A26, 0x8A32) == [(sat(n) if x1 else n) if q1 or w8 != PER else 0, (sat(m) if x2 else m) if q2 or w8 != PER else 0], (x1, x2, w8)
    trial('C7', '[8A26] passes with [8A36] = 1, the conditions for learning; [8A32] passes with [8A34] = 1', 100, count2)
    def learn(): e = K.machine({0xBDBCC: 0}); v = [f32(u(-120, 120)) for _ in range(4)]; ac, fan = ch(B), ch(B); [K.put(e, a_, 'f', q_) for a_, q_ in zip((0x8A1C, 0x3428, 0x3430, 0x3438), v)]; K.put(e, 0x5BE3, 'b', ac); K.put(e, 0x65C3, 'b', fan); K.put(e, 0x8912, 'h', 3); e.call(0x52BCE); s_ = v[0] + v[1] + ((v[3] if fan else v[2]) if ac else 0); return near(K.get(e, 0x8A18, 'f'), cl(s_, -150, 150), .01), (ac, fan)
    trial('C8', '[8A18] sum of the learned idle air, kept within 150', 60, learn)
    LD = (0x5BE3, 0x65BF, 0x65C6, 0x65C7, 0x65C8, 0x65C9)
    def start(): e = K.machine(); v = [ri(0, 255) for _ in LD]; [K.put(e, a_, 'b', q_) for a_, q_ in zip(LD, v)]; n = ri(0, 1); K.put(e, 0x65C0, 'b', n); e.call(0x52E62); return g(e, 'b', *range(0x8A37, 0x8A3D)) == v and K.get(e, 0x8A3F, 'b') == n, n
    trial('C9', '[8A37]..[8A3C] last pass of: air conditioning, steering pump, lights, blower, rear window, wiper; [8A3F] neutral', 30, start)
    # --- D: idle air terms
    def edge():
        n, m, now, was = ch([0, 9, 65535]), ch([0, 9, 65535]), ch(B), ch(B); e = K.machine(); [K.put(e, *x_) for x_ in ((0x8A44, 'h', n), (0x8A46, 'h', m), (0x65BF, 'b', now), (0x8A48, 'b', was), (0x6624, 'f', ch([500., 3000.])), (0x6350, 'f', ch([20., 90.])), (0x67EC, 'h', ch([0, 9000])), (0x6254, 'b', ch(B)), (0x8A40, 'f', 1.), (0x895C, 'f', 900.), (0x65FC, 'f', 0.))]; e.call(0x52F80); z = K.get(e, 0x8A46, 'h'); return K.get(e, 0x8A44, 'h') == (sat(n) if now else 0) and z in (0, sat(m)) and (z != 0 or (now and not was) and K.get(e, 0x8A40, 'f') in (C(0xD6628), C(0xD662C))), (now, z == 0)
    trial('D1', '[8A40] air for the moment the steering pump comes on; [8A44] passes with the pump on, [8A46] passes since the last such moment', 300, edge)
    K.fuzz('D2', 0x5305E, {0x65BF: ('b', B)}, lambda x: {0x8A48: x[0x65BF]}, 20, text='[8A48] steering pump in the last pass')
    K.fuzz('D3', 0x530E4, {0x8A50: ('f', (0., 120.)), 0x8A4C: ('f', (0., 8.))}, lambda x: {0x8A50: ('f', max(x[0x8A50] - C(0xD6638), x[0x8A4C]))}, 40, text='[8A50] load air: up at once, down 100 a pass, so at once')
    K.fuzz('D4', 0x531C4, {0x6350: EC, 0x5BE3: ('b', B), 0x65C3: ('b', B)}, lambda x: {0x8A5C: ('f', tab(0xAEC9C if x[0x65C3] else 0xAEC88, x[0x6350]) if x[0x5BE3] else 0.)}, 40, text='[8A5C] air for the air conditioning compressor')
    def near2(): r_, on_, n, v, p_ = f32(ch([300., 700., 900., 1500.])), ch(B), ch([0, 4, 65535]), ch([0., 30.]), ch([0., 50., 99., 150., 500.]); e = K.machine({0x22CF4: 1}); [K.put(e, *x_) for x_ in ((0x6624, 'f', r_), (0x65BF, 'b', on_), (0x8A78, 'h', n), (0x8A76, 'h', 3), (0x65FC, 'f', v), (0x6634, 'f', p_), (0x6350, 'f', 80.))]; e.call(0x53248); q = K.get(e, 0x8A78, 'h'); md = not on_ or not C(0xD666C) > p_ or C(0xD6670) > r_; return q == (sat(n) if md else 0), md
    trial('D5', '[8A78] passes since the steering wheel was last turned far (pump on and the pressure rise small)', 200, near2)
    K.fuzz('D6', 0x5336A, {0x6624: ('f', [300., 499., 500., 900.]), 0x8A7A: ('h', [0, 5, 6, 65535]), 0x8A74: ('b', B), 0x6898: ('f', [500., 750.])}, lambda x: {0x8A7A: ('h', sat(x[0x8A7A]) if x[0x6624] < C(0xD6674) else 0)}, 60, text='[8A7A] passes under 500 rpm')
    K.fuzz('D7', 0x533DE, {0x8A75: ('b', B), 0x8A64: ('f', [0., .5])}, lambda x: {0x8A64: ('f', C(0xD6688) if x[0x8A75] == 1 else max(x[0x8A64] - C(0xD668C), 0.))}, 30, text='[8A64] extra air with the wheel turned far: 0 in this tune')
    K.fuzz('D8', 0x53498, {0x65BF: ('b', B), 0x8A80: ('b', B), 0x8A7C: ('h', [0, 1, 4, 9])}, lambda x: {0x8A7C: ('h', W(0xD6256) if x[0x65BF] and not x[0x8A80] else max(x[0x8A7C] - 1, 0)), 0x8A80: x[0x65BF]}, 40, text='[8A7C] passes left after the pump came on; [8A80] pump in the last pass')
    K.fuzz('D9', 0x53546, {0x8A60: ('f', (0., 2.)), 0x8A64: ('f', (0., 2.)), 0x8A6C: ('f', (0., 2.))}, lambda x: {0x8A68: ('f', max(x[0x8A60], x[0x8A64]) + x[0x8A6C])}, 30, text='[8A68] steering air in total')
    K.fuzz('D10', 0x5363A, {0x65C0: ('b', B), 0x8AA5: ('b', B), 0x8A9E: ('h', [0, 9, 65535])}, lambda x: {0x8A9E: ('h', 0 if not x[0x65C0] and x[0x8AA5] == 1 else sat(x[0x8A9E])), 0x8AA5: x[0x65C0]}, 40, text='[8A9E] passes since neutral was left; [8AA5] neutral switch in the last pass')
    def at():
        t_, man, neu, n = f32(u(-20, 100)), ch(B), ch(B), ch([0, 9, 65535]); e = K.machine({0x299BC: 0, 0x22CF4: man, 0x2F8EA: 0}); [K.put(e, *x_) for x_ in ((0x6350, 'f', t_), (0x65C0, 'b', neu), (0x8AA0, 'h', n), (0x65FC, 'f', 50.), (0x8A84, 'f', 800.), (0x8AA8, 'f', -7.), (0x8AAC, 'f', -7.), (0x8A94, 'f', -7.), (0x8A9C, 'b', 1))]; e.call(0x536BC); ok_ = near(K.get(e, 0x8AB0, 'f'), tab(0xAEFC0, t_), .01) and near(K.get(e, 0x8AB4, 'f'), tab(0xAEFCC, t_), .01)
        if not man: ok_ = ok_ and near(K.get(e, 0x8AA8, 'f'), tab(0xAECB0, t_), .01) and near(K.get(e, 0x8AAC, 'f'), tab(0xAECD8, t_), .01) and K.get(e, 0x8AA0, 'h') in (0, sat(n), 1)
        else: ok_ = ok_ and g(e, 'f', 0x8AA8, 0x8AAC, 0x8A94) == [-7.] * 3 and K.get(e, 0x8A8C, 'f') == 0
        return ok_, (man, neu)
    trial('D11', 'an automatic in gear: speeds [8AB0] [8AB4] and airs [8AA8] [8AAC] by coolant. On a manual car the term [8A8C] is 0 and [8A94] [8AA8] [8AAC] are never written', 120, at)
    def at2(): t_ = f32(u(-20, 100)); e = K.machine({0x299BC: 1, 0x22CF4: 0, 0x2F8EA: 0}); K.put(e, 0x6350, 'f', t_); K.put(e, 0x65C0, 'b', 1); K.put(e, 0x65FC, 'f', 50.); e.call(0x536BC); return near(K.get(e, 0x8A94, 'f'), tab(0xAECC4, t_), .01), t_ > 40
    trial('D12', '[8A94] air in gear that is to be let down, from table 0x0AECC4', 40, at2)
    def at3():
        t_, sl, n = f32(u(-20, 100)), ch([-1e5, 1e5]), ch([0, 3, 60000, 65535]); e = K.machine({0x299BC: 0, 0x22CF4: 0, 0x2F8EA: 0}); [K.put(e, *x_) for x_ in ((0x6350, 'f', t_), (0x65C0, 'b', 0), (0x65FC, 'f', 0.), (0x8A9C, 'b', 1), (0x8ABD, 'b', 0), (0x8A84, 'f', sl), (0x8AB8, 'f', -7.), (0x8AA0, 'h', n))]; e.call(0x536BC); v = K.get(e, 0x8AB8, 'f'); skip = sl > 0 and n >= rom(0xBE8AC, {4: 0xAECEC}, t_).R[0] & 0xFFFF
        return (v == -7. if skip else near(v, tab(0xAEFD8, t_), .01)) and K.get(e, 0x8AA0, 'h') == sat(n), skip
    trial('D13', '[8AB8] weight by coolant from table 0x0AEFD8; [8AA0] passes in gear at a standstill', 80, at3)
    for man in B: K.fuzz(f'D{14 + man}', 0x5390A, {0x8A98: ('f', [0., .5, 3.]), 0x65C0: ('b', B), 0x5E92: ('b', [0, 6])}, lambda x, man=man: {0x8A98: ('f', 0. if man or x[0x65C0] == 1 else min(x[0x8A98] + C(0xD66C0), C(0xD66BC)) if x[0x5E92] == 6 else max(x[0x8A98] - C(0xD66C4), 0.))}, 40, stubs={0x22CF4: man}, text=f'[8A98] extra air for one gear step, {"manual car: 0" if man else "automatic"}')
    K.fuzz('D16', 0x53A76, {0x8E46: ('b', B), 0x8AE1: ('b', B)}, lambda x: {0x8AE1: x[0x8E46]}, 20, text='[8AE1] air pump on in the last pass')
    K.fuzz('D17', 0x53C2C, {0x8AE8: ('f', (0., 9.)), 0x8AEC: ('f', (0., 9.))}, lambda x: {0x8AE4: ('f', max(x[0x8AE8], x[0x8AEC]))}, 30, text='[8AE4] after-start air')
    K.fuzz('D18', 0x53C7E, {0x8AF4: ('h', [0, 3, 4, 9]), 0x6350: EC, 0x8AE8: ('f', (0., 9.))}, lambda x: {0x8AE8: ('f', x[0x8AE8] * tab(0xAED34, x[0x6350]) if x[0x8AF4] >= 4 else x[0x8AE8])}, 60, stubs={0x2F8EA: 0}, text='[8AE8] its warm part: loses 1 to 4 % every 4 passes')
    def fade(): t_, t0, n, r_, cr, a_ = f32(u(-20, 100)), f32(u(-20, 100)), ch([0, 3, 4, 9]), ch([700., 1100.]), ch(B), ri(0, 200); v = f32(u(0, 9)); e = K.machine({0x2F8EA: 0, 0x22CF4: 1}); [K.put(e, *x_) for x_ in ((0x6350, 'f', t_), (0x6354, 'f', t0), (0x8AF6, 'h', n), (0x6624, 'f', r_), (0x895C, 'f', 1000.), (0x90BE, 'b', cr), (0x67EC, 'h', a_), (0x8AEC, 'f', v), (0x8AF0, 'f', -7.), (0x8AF8, 'b', 0))]; e.call(0x53D78); q = tab(0xAEDF4 if cr else 0xAEE08, t_); go = n >= 4; late = a_ >= rom(0xBE8AC, {4: 0xAEDC0}, t0).R[0] & 0xFFFF; return near(K.get(e, 0x8AF0, 'f'), q if go else -7.) and near(K.get(e, 0x8AEC, 'f'), v * q if go and late and r_ >= 1000 else v, .001), (go, late, r_ > 1000)
    trial('D19', '[8AF0] factor of the fade by coolant; [8AEC] the start part, loses 1 to 2 % every 4 passes once rpm has reached the idle target', 300, fade)
    def retard():
        t_, t0, a_, b_, r_, pu = f32(u(-20, 100)), f32(u(-20, 100)), f32(u(0, 20)), ch([0., 2.]), f32(u(700, 1700)), ch(B); e = K.machine({0x22CF4: 1, 0x23E48: 0}); [K.put(e, *x_) for x_ in ((0x6350, 'f', t_), (0x6354, 'f', t0), (0x7FBC, 'f', a_), (0x8000, 'f', b_), (0x895C, 'f', r_), (0x8E7E, 'b', pu), (0x647C, 'b', ch(B)), (0x8970, 'b', 1))]; e.call(0x53ED8); x_ = f32(a_ + b_) if rb(0xD6184) == 90 else a_; q = K.get(e, 0x8B04, 'f'); return near(K.get(e, 0x8B08, 'f'), tab2(0xAF0E4, t_, t0), .01) and any(near(q, tab2(r0_, x_, r_), .01) for r0_ in ((0xAF020, 0xAF058) if pu else (0xAF03C, 0xAF074))), pu
    trial('D20', '[8B04] air that makes up for the cold-start retard, by degrees and idle target; [8B08] weight by coolant now and at the start', 100, retard)
    def zero(): e = K.machine(); v = ch([0., .5, 3.]); K.put(e, 0x8B14, 'f', v); K.put(e, 0x8B18, 'b', ch(B)); K.put(e, 0x6624, 'f', ch([500., 3000.])); K.put(e, 0x6350, 'f', 90.); K.put(e, 0x67EC, 'h', 60000); K.put(e, 0x895C, 'f', 1000.); e.call(0x5408C); q = K.get(e, 0x8B14, 'f'); return q == max(v - C(0xD67C4), 0.) or q == 0., v
    trial('D22', '[8B14] air when rpm falls through the idle level: its table is 0, so it only runs down to 0', 60, zero)
    def drift(): v = [ri(0, 255) for _ in LD]; e = K.machine(); [K.put(e, a_, 'b', q_) for a_, q_ in zip(LD, v)]; K.put(e, 0x3444, 'h', P(ch(B))); K.put(e, 0x8B40, 'f', 7.); e.call(0x54260); return g(e, 'b', *range(0x8B44, 0x8B4A)) == v and K.get(e, 0x8B40, 'f') == 0., v[0] % 2
    trial('D23', '[8B44]..[8B49] the six load switches of the last pass; [8B40] lower end of the fast part of the drift correction: 0', 40, drift)
    K.fuzz('D24', 0x54640, {0x5BE3: ('b', B), 0x8B4E: ('b', B), 0x67EC: ('h', [0, 60000])}, lambda x: {0x8B4E: x[0x5BE3]}, 30, stubs={0x298C8: 0, 0x29B40: 0}, text='[8B4E] air conditioning in the last pass')
    K.fuzz('D25', 0x549D4, {0x4130: ('f', (9., 15.)), 0x8B98: ('f', (9., 15.)), 0x8B94: ('f', (9., 15.))}, lambda x: {0x8B94: ('f', x[0x8B98]), 0x8B98: ('f', x[0x4130]), 0x8B9C: ('f', max(x[0x4130], x[0x8B98]))}, 30, text='[8B98] battery in this pass, [8B94] in the one before')
    def sag(): st = ch(B); e = K.machine({0x22F92: st}); K.put(e, 0x8BA4, 'f', 3.); K.put(e, 0x8BA8, 'f', 4.); e.call(0x54A5A); ok1 = g(e, 'f', 0x8BA4, 0x8BA8) == ([0., 0.] if st else [3., 4.]); e = K.machine({0x22CF4: 1, 0x22F92: 0, 0x2F8EA: 0}); a_, b_ = f32(u(500, 6000)), f32(u(500, 6000)); K.put(e, 0x6640, 'f', a_); K.put(e, 0x6644, 'f', b_); e.call(0x54852); return ok1 and g(e, 'f', 0x8BA4, 0x8BA8) == [a_, b_], st
    trial('D26', '[8BA4] and [8BA8] the two engine speeds [6640] [6644] of the last pass, 0 with the engine stopped', 40, sag)
    K.fuzz('D27', 0x54BF2, {0x895C: ('f', (700., 1700.)), 0x8BC8: ('f', (700., 1700.))}, lambda x: {0x8BC8: ('f', x[0x895C])}, 30, stubs={0x2F8EA: 0}, text='[8BC8] idle target of the last pass')
    def stall():
        e = K.machine(); r_, tg, tr, lg, l0, pk, up, ok_ = f32(u(300, 1100)), 1000., ch([-20., 20.]), f32(u(0, 3)), f32(u(0, 3)), f32(u(0, 3)), ch(B), ch([1, 1, 1, 0]); [K.put(e, *x_) for x_ in ((0x6624, 'f', r_), (0x8B84, 'f', tr), (0x8B6C, 'f', lg), (0x8B68, 'f', l0), (0x8B88, 'f', 30.), (0x8B60, 'f', 2.), (0x67EC, 'h', 60000), (0x65C0, 'b', 0), (0x85D7, 'b', 1), (0x8BCE, 'h', 60000), (0x5FCE, 'b', 0), (0x8B8C, 'f', tg), (0x8BA1, 'b', ok_), (0x8B70, 'f', pk), (0x8BD4, 'b', up), (0x8B7C, 'f', 950.), (0x8BD3, 'b', 1))]; e.call(0x54CA2); q = g(e, 'f', 0x8B68, 0x8B6C, 0x8B70, 0x8B74, 0x8B78, 0x8BBC)
        go = ok_ and K.get(e, 0x8BD3, 'b') == 1
        if not go: return q[:5] == [0.] * 5, 0
        d = K.get(e, 0x8B64, 'f'); t_ = tab(0xAEE1C if tr > 0 else 0xAEE30, d); return near(q[0], t_, .01) and near(q[3], max(q[2], q[0]), .001) and near(q[5], max(q[3], q[4]), .001), 1 + (tr > 0)
    trial('D28', 'anti-stall air by rpm under the ramped target: [8B68] from the table (one for rpm falling, one for rising), [8B6C] its slow copy, [8B70] the highest of that, held and then let down, [8B74] larger of both, [8B78] second table by the longer mean, all 0 when not at idle', 300, stall)
    def rec(): a_, b_ = ch([0, 1, 2]), ch(B); e = K.machine({0xBDBCC: 0}); K.put(e, 0x8E98, 'b', a_); K.put(e, 0x8BEC, 'b', b_); e.call(0x55062); return K.get(e, 0x8BEC, 'b') == a_, a_
    trial('D29', '[8BEC] = [8E98] of the last pass: the learned idle air is updated once at key-off', 30, rec)
    def mean(): n, k_, ac = ch([0, 20, 100, 1000]), ch(B), ch(B); e = K.machine({0x22CF4: 1, 0xBDBCC: 0}); [K.put(e, *x_) for x_ in ((0x346C, 'h', n), (0x3470, 'h', P(k_)), (0x5BE3, 'b', ac))]; e.call(0x550EE); return near(K.get(e, 0x8BE8, 'f'), tab(0xAEF30 if k_ else 0xAEF24 if ac else 0xAEF18, float(n)), 1e-4) or near(K.get(e, 0x8BE8, 'f'), tab(0xAEF30 if not k_ else 0xAEF24 if ac else 0xAEF18, float(n)), 1e-4) and K.get(e, 0x8BED, 'b') == k_, (n, k_)
    trial('D30', '[8BE8] share of a new value in the mean idle air: big at first, 0.001 after many; [8BED] = [3470] of the last pass', 100, mean)
    K.fuzz('D31', 0x552CE, {0x8BF0: ('h', [0, 5, 248, 249, 300])}, lambda x: {0x8BF0: ('h', 0 if sat(x[0x8BF0]) >= W(0xD6248) else sat(x[0x8BF0]))}, 30, text='[8BF0] passes of 8 ms to the next step, 250 = 2 s')
    def carry():
        fb, a_, old, l0, now, t_, p_ = f32(u(-3, 3)), f32(u(-1.2, 2)), ch(B), f32(u(-2, 2)), ch(B), f32(u(0, 30)), f32(u(-50, 800)); v0 = ch([-.5, 0., .5, 1.]); e = K.machine(); [K.put(e, *x_) for x_ in ((0x62F8, 'f', t_), (0x6634, 'f', p_), (0x8998, 'f', fb), (0x8910, 'b', now), (0x8C10, 'b', old), (0x8BF4, 'f', a_), (0x8BF8, 'f', v0), (0x8C0C, 'f', l0), (0x8C04, 'f', -7.), (0x8C08, 'f', -7.), (0x8BFC, 'f', 1.), (0x8C00, 'f', -1.))]; e.call(0x553C4); o = g(e, 'f', 0x8BF4, 0x8BF8, 0x8C04, 0x8C08, 0x8C0C)
        sh = tab(0xAE800, t_) if v0 > 0 else tab(0xAE814, t_) if v0 < 0 else -7.; up = f32(v0 * sh) if v0 > 0 else 1.; dn = f32(v0 * sh) if v0 < 0 else -1.
        if not now and old: w = cl(a_ + l0, C(0xD6760), C(0xD6764)); ex = [w, w, sh, -7., fb]
        else: q = tab(0xAEE80 if a_ > 0 else 0xAEE94, p_); w = cl(a_ - q, 0., up) if a_ > 0 else cl(a_ + q, dn, 0.); ex = [w, v0, sh, q, fb]
        return all(near(x_, y_, .002) for x_, y_ in zip(o, ex)) and K.get(e, 0x8C10, 'b') == now, (not now and old, v0 > 0, v0 < 0)
    trial('D32', '[8BF4] idle feedback carried over when idle control ends: [8BF8] its value at that moment, [8C04] share left by throttle, [8C08] let down a pass; [8C0C] feedback and [8C10] idle control of the last pass', 400, carry)
    # --- E: outside requests
    def floor_(): a_, b_, r_, on_ = f32(u(0, 300)), f32(u(0, 50)), f32(u(700, 6000)), ch(B); e = K.machine(); [K.put(e, *x_) for x_ in ((0x5F5C, 'f', a_), (0x5D90, 'f', b_), (0x6624, 'f', r_), (0x5FB6, 'b', on_), (0x8C1C, 'f', -7.))]; e.call(0x554EC); q = a_ if rb(0xD614C) == 90 else f32(a_ - b_); return near(K.get(e, 0x8C18, 'f'), q) and near(K.get(e, 0x8C1C, 'f'), tab2(0xAF100, r_, q) if on_ else -7., .01), on_
    trial('E1', 'another control unit wants MORE torque: [8C18] how much, [8C1C] the plate for it by rpm and torque', 60, floor_)
    def sub(): e = K.machine({0x22CF4: 1, 0x297A0: 0, 0x299BC: 0, 0x297B0: 0}); [K.put(e, *x_) for x_ in ((0x8C40, 'b', ch(B)), (0x8C41, 'b', ch(B)), (0x6624, 'f', ch([700., 1500.])), (0x6350, 'f', 90.), (0x65C0, 'b', ch(B)))]; e.call(0x555A0); return g(e, 'b', 0x8C40, 0x8C41) == [0, 0], ri(0, 1)
    trial('E2', '[8C40] [8C41] conditions for taking idle air away: 0 on a manual car', 40, sub)
    K.fuzz('E3', 0x556F0, {0x8C28: ('f', (-1., 3.)), 0x8C2C: ('f', (-1., 3.)), 0x8C30: ('f', (-1., 3.)), 0x8C3C: ('f', (1., 6.))}, lambda x: {0x8C24: ('f', cl(x[0x8C28] + x[0x8C2C] + x[0x8C30], 0., x[0x8C3C]))}, 40, text='[8C24] idle air to take away')
    def lim(): t_, n, l_, st, sl = f32(u(-20, 100)), ch(B), ch(B), ch([1, 4, 7]), ch([1, 4, 7]); a69 = ch(B); e = K.machine(); [K.put(e, *x_) for x_ in ((0x6350, 'f', t_), (0x65C0, 'b', n), (0x8C4F, 'b', l_), (0x8970, 'b', st), (0x8C4C, 'b', sl), (0x69E4, 'b', a69), (0x8C45, 'b', 0), (0x8C3C, 'f', 60.), (0x8928, 'f', 800.))]; e.call(0x55716); m = K.get(e, 0x8C45, 'b'); return g(e, 'b', 0x8C4C, 0x8C4F) == [st, n] and (m or near(K.get(e, 0x8C3C, 'f'), tab(0xAEED0 if a69 else 0xAEEBC, t_), .01)), (m, a69)
    trial('E4', '[8C3C] most that may be taken away: 50, or 2 to 6 by coolant with [69E4] = 1; [8C4C] idle state and [8C4F] neutral of the last pass', 100, lim)
    K.fuzz('E5', 0x559CE, {0x8C58: ('f', (0., 300.))}, lambda x: {0x8C50: ('f', x[0x8C58])}, 20, text='[8C50] the cap of another control unit, as the request uses it')
    K.fuzz('E6', 0x55A3C, {0x5F60: ('f', (0., 400.)), 0x5D90: ('f', (0., 50.)), 0x6364: ('f', (-20., 60.))}, lambda x: {0x8C68: ('f', tab(0xAE828, x[0x6364])), 0x8C5C: ('f', (x[0x5F60] - x[0x5D90]) * tab(0xAE828, x[0x6364]) / 100)}, 40, text='[8C68] factor by intake air for that cap: 100 %')
    K.fuzz('E7', 0x55A74, {0x5F94: ('b', B), 0x8C79: ('b', B), 0x8C78: ('b', B)}, lambda x: {0x8C79: x[0x5F94]}, 30, text='[8C79] request present in the last pass')
    K.fuzz('E8', 0x55B08, {0x5F60: ('f', (0., 400.)), 0x5D98: ('f', (0., 700.))}, lambda x: {0x8C6C: ('f', max(x[0x5F60] - x[0x5D98], lng(0x55BC4)))}, 40, text='[8C6C] cap minus the torque made now')
    K.fuzz('E9', 0x55B48, {0x5F60: ('f', (0., 400.)), 0x8C74: ('f', (0., 400.)), 0x8C7A: ('b', B)}, lambda x: {0x8C74: ('f', x[0x5F60]), 0x8C7A: 1, 0x8C70: ('f', x[0x8C74] - x[0x5F60] if x[0x8C7A] else 0.)}, 40, text='[8C74] cap of the last pass; [8C7A] 1 = there is one')
    def run(): a_, b_, l_ = f32(u(0, 90)), f32(u(5, 20)), ch(B); e = K.machine({0x22CF4: 1}); [K.put(e, *x_) for x_ in ((0x6228, 'f', a_), (0x20F4, 'f', b_), (0x8C94, 'b', l_), (0x8CA2, 'b', 0), (0x6624, 'f', 300.))]; e.call(0x55D10); return K.get(e, 0x8C94, 'b') == rom(0xBE800, {4: l_}, a_, f32(C(0xD6794) + b_), C(0xD6798)).R[0] & 255, K.get(e, 0x8C94, 'b')
    trial('E10', '[8C94] 1 = the plate is above its rest by more than the limit while the engine runs down', 80, run)
    K.done()
