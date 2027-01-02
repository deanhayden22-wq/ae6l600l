#!/usr/bin/env python3
"""Item 840 (plan row 640): last values, table results, flags and counts of 0x070000..0x07FFFF: first look at the self tests, lean and rich codes, driver chip status, catalyst test, misfire monitor and coil test.
   python3 scripts/trace/emu_misfire_catalyst_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(840); M.K = K; B = [0, 1]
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
    random.seed(840)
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
    CNT = ('h', [0, 1, 9, 65535]); CN8 = ('b', [0, 1, 9, 255]); TC = ('f', (-35., 110.)); LA = ('f', (.76, 1.9)); SG = ('f', (-900., 900.)); RP = ('f', (500., 9000.)); BY = ('b', [0, 1, 2, 77, 255]); INT = {0x317C: 0, 0x3190: 0}; cp = copies; z = lambda *a: {x_: 0 for x_ in a}
    MIS = z(0x76374, 0x763A4, 0x763BE, 0x764EE, 0x0BA84, 0x772BE, 0x772DE, 0x77336, 0x7737E, 0x775C2, 0x7760E, 0x77774, 0x77868, 0x778E4, 0x77A24, 0x77A54, 0x77A82, 0x77ADE, 0x77BBA, 0x77BC4, 0x77FA0, 0x78142, 0x782B4, 0x78396, 0x783C2, 0x78404, 0x78446, 0x78692, 0x7879C, 0x78800, 0x789C0, 0x78AC2, 0x78DEC, 0x79108, 0x792A2, 0x797BE, 0x798B0, 0x79A18, 0x79A30, 0x79AFA, 0x79D00, 0x79E8A, 0x79F70, 0x79F8E, 0x7A192, 0x7A210, 0x7A324, 0x7A708, 0x7A7E8, 0x7AB36, 0x7AF32, 0x7B6CA, 0x7B70E, 0x7B7A8, 0x7B8C2, 0x7BA3C, 0x7BB2A, 0x7BB68, 0x7BBAE, 0x7BBE4, 0x7BCC0, 0x7BDAE, 0x7BDEA, 0x7BE30, 0x7BE64)
    # --- A: self-test list, lean and rich code, output chips, catalyst
    K.fuzz('A1', 0x70006, {0x973F: ('b', B), 0x2504: ('b', B), 0x9728: ('h', [0, 5, 1248, 1249, 1250])}, lambda x: {0x9728: ('h', (x[0x9728] + 1) * x[0x973F]), 0x973F: 0 if x[0x2504] == 1 or (x[0x9728] + 1) * x[0x973F] >= c(0xD61F4) else x[0x973F]}, 60, text='[9728] passes of the first look at the self tests, 1250 end it; [973F] 1 = it still runs')
    for w_ in (0, 1, 2): K.fuzz('A2' + str(w_), 0x712CC, {0x9790: ('b', [0, 5, 9, 10, 11])}, lambda x, w_=w_: {0x9790: x[0x9790] if not w_ else 1 if x[0x9790] >= 10 else x[0x9790] + 1}, 20, stubs={0x582AC: w_, 0x71502: 0, 0x7153E: 0}, text='[9790] passes between two distance sums, 10; counts in a service mode only')
    K.fuzz('A3', 0x717A8, {0x2540: ('h', [P(0), P(1)]), 0x979C: ('b', [7]), 0xAF3D: ('b', [1]), 0x979D: ('b', [25])}, lambda x: {0x979C: x[0x2540] >> 8}, 10, text='[979C] spare copy of the kept flag [2540]')
    def les(x):
        if x[0x65F6] == 1 or not x[0x7449]: return {0x97B0: ('f', 1.), 0x97B4: ('f', 1.)}
        v_ = max(f32(x[0x653C] - x[0x77C8] + x[0x76D4] + x[0x7878]), 0.); return {0x97B0: ('f', v_), 0x97B4: ('f', lag(v_, x[0x97B4], C(0xC50B4), F(0x71C28)))}
    K.fuzz('A4', 0x71AFA, {0x65F6: ('b', [0, 0, 1]), 0x7449: ('b', [0, 1, 1]), 0x653C: LA, 0x77C8: LA, 0x76D4: LA, 0x7878: ('f', (-.2, .2)), 0x97B4: LA}, les, 60, text='[97B4] total fuel correction smoothed by an eighth: what P0171 and P0172 judge; 1.0 with the engine stopped or open loop')
    K.fuzz('A5', 0x71B58, {0x6624: ('f', (500., 7000.)), 0x6350: TC}, lambda x: {0x97C4: ('f', tab(0xAB558, x[0x6624]))}, 30, stubs=z(0x582AC, 0x582D2, 0x584BE), text='[97C4] load from which the lean and rich codes may judge, by rpm')
    K.fuzz('A6', 0x71D14, {0x69F0: ('f', [0., 0., 3.]), 0x97C9: CN8}, lambda x: {0x97C9: sat8(x[0x97C9]) if x[0x69F0] else 0, 0x97CB: int(x[0x69F0] != 0)}, 40, text='[97C9] passes with the vapour valve on')
    cp('A7', 0x71D92, ((0x97D0, 0x2544), (0x97D4, 0x254C), (0x97D8, 0x2554)), 'conditions of the kept lean / rich fail, to compare: [97D0] rpm, [97D4] load %, [97D8] coolant', kind='f', vals=(1., 900.))
    def pause():
        le, ri_ = 1.3, .7; v_ = ch([1., 1.4, .6]); n_ = ch([0, 38, 39, 255]); t_ = ch([0, 1, 50]); ia = ch([20., 90.]); al = ch([0, 1, 1]); e = K.machine({0x584DC: al}); R(e, (0x97A4, 'f', le), (0x97A8, 'f', ri_), (0x97B4, 'f', v_), (0x6350, 'f', 80.), (0x6364, 'f', ia), (0x6624, 'f', 2000.), (0x63F8, 'f', .5), (0x97CA, 'b', n_), (0x97AC, 'h', t_)); e.call(0x724C8)
        out = v_ != 1. and ia < 70 and al; hit = out and n_ >= rb(0xC478B); return g(e, 'h', 0x97AC) == [c(0xC48DA) if hit else max(t_ - 1, 0)], bool(hit)
    trial('A8', '[97AC] passes left with the vapour valve held shut because the fuel correction is outside its limits: 703', 150, pause)
    K.fuzz('A9', 0x72584, {0x63CC: ('f', (0., 200.))}, lambda x: {0x97A8: ('f', tab(0xAB580, x[0x63CC]))}, 30, text='[97A8] fuel correction under which P0172 counts, by smoothed airflow')
    GR = [(rl(0x97C90 + 4 * i_) + 8 * k_) for i_ in range(7) for k_ in range(4)]; LN = [(rl(p_) & 0xFFFF, rb(p_ + 4)) for p_ in GR if rl(p_) & 0xFFFF != 0x9804]
    def chips():
        dead = ch([(), (0,), (1,), (0, 1)]); e = K.machine(); st = {a_: (255 if f_ in dead else ch([0, 1, 2, 3, 255])) for a_, f_ in LN}
        for f_ in B:
            if f_ not in dead: st[ch([a_ for a_, q_ in LN if q_ == f_])] = 2
        R(e, *[(a_, 'b', v_) for a_, v_ in st.items()]); e.call(0x73006); w_ = [int(0 in dead), int(1 in dead)]; return g(e, 'b', 0x9802, 0x9803, 0x9805, 0x9806, 0x97F0) == w_ + [0, 0, int(any(w_))], dead
    trial('A10', '[9802] / [9803] 1 = no line of driver chip 0 / 1 gives a status; [9805] / [9806] 1 = no line of that chip is on the list', 80, chips)
    K.fuzz('A11', 0x73164, {0x76D4: LA}, lambda x: {0x98CC: ('f', x[0x76D4]), 0x98E6: 255}, 10, stubs=z(0x582AC, 0x73244, 0x74900), text='start of the catalyst test: [98CC] correction factor, [98E6] 255')
    K.fuzz('A12', 0x73244, {0x63A0: LA}, lambda x: {0x98A4: ('f', x[0x63A0])}, 10, text='[98A4] rear sensor volts at the last swing sample')
    CAT = {**OFF, **z(0x73A74, 0x73BF0, 0x73EE8, 0x73F26, 0x73FC4, 0x74054, 0x7411E, 0x74208, 0x742C4, 0x744B2, 0x74568, 0x745FE)}
    cp('A13', 0x734E6, ((0x98B0, 0x77C8), (0x98B8, 0x6540), (0x98BC, 0x63A0), (0x98C0, 0x7D68), (0x98B4, 0x6548), (0x98C4, 0x77DC), (0x98C8, 0x76D4), (0x98D4, 0x43FC), (0x98D0, 0x639C), (0x98A8, 0x93E0)), 'inputs of the catalyst test', kind='f', vals=(.1, 2.), stubs=CAT)
    cp('A14', 0x734E6, ((0x98EB, 0x7912),), '[98EB] rear sensor trim on, for the catalyst test', stubs=CAT)
    K.fuzz('A15', 0x734E6, {0x9834: ('f', (0., 60.)), 0x93E0: LA}, lambda x: {0x98AC: ('f', tab(0xAB484, x[0x9834]))}, 25, stubs=CAT, text='[98AC] factor of the catalyst number by mean airflow')
    K.fuzz('A16', 0x737F4, {0x9834: ('f', (0., 60.))}, lambda x: {0x98AC: ('f', tab(0xAB4AC, x[0x9834]))}, 25, stubs=CAT, text='[98AC] the same in the service mode, other table')
    K.fuzz('A17', 0x73A74, {0x682C: TC}, lambda x: {0x9890: ('f', tab(0xAB470, x[0x682C]))}, 25, stubs=z(0x582D2, 0x584D2), regs={4: 0x97D3C, 5: 70, 6: 77}, text='[9890] engine air needed before the catalyst test, by the start temperature')
    def sums():
        on_, m_ = ch(B), ch(B); n_, a_, q_ = ri(1, 300), f32(u(10, 900)), f32(u(5, 60)); e = K.machine({k_: v_ for k_, v_ in CAT.items() if k_ != 0x73FC4}); R(e, (0x984C, 'b', on_), (0x984D, 'b', m_), (0x9842, 'h', n_), (0x9830, 'f', a_), (0x63C4, 'f', q_), (0x983E, 'h', 60000)); e.call(0x737F4); w = a_ + q_ if on_ and m_ else a_ if on_ else 0.
        return near(g(e, 'f', 0x9830)[0], w, .01) and (not (on_ and m_) or near(g(e, 'f', 0x9834)[0], w / (n_ + 1), .01)), (on_, m_)
    trial('A18', '[9830] sum of airflow over the measured passes', 60, sums)
    def verdict():
        r_ = ch(B); e = K.machine({**OFF}); A_ = (0x9818, 0x981C, 0x982C, 0x9830); R(e, (0x9884, 'b', r_), (0x2574, 'f', u(0, 20)), (0x9850, 'f', 7.9), *[(a_, 'f', 5.) for a_ in A_]); e.call(0x744B2); w = 0. if r_ else 5.; return g(e, 'f', *A_) == [w] * 4 and g(e, 'b', 0x9884) == [0], r_
    trial('A19', '[9884] 1 = a catalyst number waits for the verdict; after it the sums and their kept copies are 0', 20, verdict)
    def keep2():
        fl = ch(B); ms = ch(B); v_ = [f32(u(1, 900)) for _ in range(3)]; e = K.machine(); e.write(0xFFFF0000 | (rl(0x97D4C + 8) & 0xFFFF), 1, fl); R(e, (0x984D, 'b', ms), (0x980C, 'f', v_[0]), (0x9814, 'f', v_[1]), (0x9830, 'f', v_[2]), *[(a_, 'f', 5.) for a_ in (0x9818, 0x981C, 0x982C)]); e.call(0x73EE8, regs={4: 0x97D00, 5: 0x97D14, 6: 0x97D3C, 7: 0x97D4C}); go = ms == 1 and not fl
        return all(near(p_, q_) for p_, q_ in zip(g(e, 'f', 0x9818, 0x981C, 0x982C), v_ if go else [5.] * 3)), go
    trial('A20', '[9818] front swing, [981C] rear swing, [982C] airflow sum kept while the measuring pauses', 60, keep2)
    cp('A21', 0x74770, ((0x9866, 0xAF80),), '[9866] plate sensor volts of the scan tool, kept with the catalyst test')
    # --- B: misfire
    for i_, (fn_, d_, s_, w_, n_, t_) in enumerate(((0x758DE, 0xA1C0, 0x4330, 0x43B1, 1, 0xA226), (0x75C4A, 0xA1D8, 0x4370, 0x43B0, 2, 0xA227))):
        cp('B1' + 'ab'[i_], fn_, ((d_, s_),), '[%04X] newest crank speed of window set %d' % (d_, n_), kind='f', vals=(500., 7000.), stubs={**MIS, 0x0BAC0: 0})
        def first(fn_=fn_, w_=w_, n_=n_, t_=t_): o_ = ch([0, 1, 2]); e = K.machine({**MIS, 0x0BAC0: 0}); R(e, (w_, 'b', 0), (0x436D, 'b', 1), (0x43AD, 'b', 1), (0xA207, 'b', o_), (t_, 'b', 0)); e.call(fn_); home = 0 if n_ == 1 else 2; return g(e, 'b', t_) == [int(o_ == home)], o_ == home
        trial('B2' + 'ab'[i_], '[%04X] bit 0: the change to half windows just began; take over the other window index at the next window' % t_, 40, first)
        def skip(fn_=fn_, w_=w_): o_ = ch(B); e = K.machine({**MIS, 0x0BAC0: 0}); R(e, (w_, 'b', 0), (0x436D, 'b', 1), (0x43AD, 'b', 1), (0xA207, 'b', 1), (0xA21D, 'b', o_)); e.call(fn_); return g(e, 'b', 0xA21D) == [1 - o_], o_
        trial('B3' + 'ab'[i_], '[A21D] bit 0: this window was only stored, the next one is judged; changes every window during a change of sets', 20, skip)
    S0 = (0x995C, 0x9960, 0x997C, 0x9980); S4 = (0x99C4, 0x99C8); S5 = (0x99E4, 0x99E8)
    K.fuzz('B4', 0x76164, {a_: ('f', [7.]) for a_ in S0 + S4 + S5}, lambda x: {**{a_: ('f', 0.) for a_ in S0}, **{a_: ('f', 4000.) for a_ in S4}, **{a_: ('f', -4000.) for a_ in S5}}, 4, stubs={0x22F92: 1, 0x0BA84: 0}, text='start values: signals 0, limits out of reach')
    for i_, (t_, prs) in enumerate(((0x97D84, ((0x995C, 0x9954), (0x997C, 0x9974), (0x9990, 0x998C), (0x9994, 0x9990))), (0x97DC0, ((0x9960, 0x9958), (0x9980, 0x9978))))):
        def hist(i_=i_, t_=t_, prs=prs): old = {s_: f32(u(-300, 300)) for _, s_ in prs}; e = K.machine(); R(e, (0xA198, 'f', 3000.), (0x63F8, 'f', ch([.5, 1.5])), *[(s_, 'f', v_) for s_, v_ in old.items()]); e.call(0x764EE, regs={4: t_, 5: i_ + 1}); return all(near(g(e, 'f', d_)[0], old[s_]) for d_, s_ in prs), ri(0, 1)
        trial('B5' + 'ab'[i_], 'misfire signals of set %d one firing ago%s' % (i_ + 1, '; [9990] [9994] the negative part one and two firings ago' if not i_ else ''), 40, hist)
    def drop(x): w_ = (0xA1E8, 0xA1EC) if x[0xA160] & 1 else (0xA1D0, 0xA1D4); return {0x9948: ('f', max(f32(x[w_[0]] - x[w_[1]]), 0.)), 0x9FA0: ('h', sat(x[0x9FA0]))}
    K.fuzz('B6', 0x763BE, {**{a_: ('f', (500., 7000.)) for a_ in (0xA1D0, 0xA1D4, 0xA1E8, 0xA1EC)}, 0xA160: ('b', B), 0x9FA0: CNT}, drop, 60, text='[9948] window speed 4 back less 5 back, never under 0; [9FA0] windows since the start')
    K.fuzz('B7', 0x772BE, {0xA198: RP, 0x990C: SG, 0x9910: SG}, lambda x: {0x9908: ('f', x[0x990C] if x[0xA198] < 8000 else x[0x9910])}, 60, text='[9908] signal D in use: set 1 under 8000 rpm, set 2 above')
    for w_ in B:
        K.fuzz('B8' + 'ab'[w_], 0x7737E, {0xA198: RP, 0x6200: ('f', (-300., 300.)), 0x65FC: ('f', [0., 0., 50.]), 0xA174: ('b', B), 0xA1F1: CN8, 0x67EC: CNT}, lambda x, w_=w_: {0xA1A0: ('f', tab(0xAB784 if w_ else 0xAB778, x[0xA198])), 0xA1A4: ('f', tab(0xAB9D0, x[0xA198])), 0xA1A8: ('f', tab(0xAB408, x[0xA198])), 0xA1F1: 255 if x[0xA174] & 1 or (w_ and not x[0x65FC]) else sat8(x[0xA1F1]) if abs(x[0x6200]) < tab(0xAB784 if w_ else 0xAB778, x[0xA198]) else 0}, 80, stubs={0x22CEA: w_}, text='pressure change allowed in the misfire test: [A1A0] in gear, [A1A4] later in the run, [A1A8] early in the run; [A1F1] passes steady in gear')
    K.fuzz('B9', 0x77538, {0xA1F0: ('b', [0, 1, 2]), 0x6624: RP, 0xA19C: RP}, lambda x: {0xA1F0: 1 if x[0xA1F0] >= rb(0xC475A) else x[0xA1F0] + 1}, 20, text='[A1F0] passes since rpm was last compared: every pass')
    K.fuzz('B10', 0x775C2, {0xA169: ('b', B), 0x9FC8: CN8, 0xA162: ('b', B)}, lambda x: {0xA169: 0, 0x9FC8: 0 if x[0xA169] else sat8(x[0x9FC8])}, 25, text='[A169] bit 0: a throttle jump since the last firing')
    K.fuzz('B11', 0x7760E, {0x65FC: ('f', [100., 253., 254.5, 255., 260.]), 0xA219: ('b', B), 0xA198: RP, 0x6898: ('f', (600., 800.)), 0x9FC6: ('b', [0, 1, 2, 3])}, lambda x: {0xA219: 1 if x[0x65FC] >= 255 else 0 if x[0x65FC] < 254 else x[0xA219]}, 50, text='[A219] bit 0: car speed 255 km/h or more, other pressure table')
    K.fuzz('B12', 0x77A82, {0x6350: TC, 0xA174: ('b', B)}, lambda x: {a_: ('f', tab(p_ if x[0xA174] & 1 else q_, x[0x6350])) for a_, p_, q_ in ((0x9A38, 0xAB7F0, 0xAB7CC), (0x9A3C, 0xAB7FC, 0xAB7D8), (0x9A40, 0xAB808, 0xAB7E4))}, 50, text='coolant factors of the misfire limits: [9A38] upper and lower, [9A3C] third, [9A40] fourth')
    K.fuzz('B13', 0x77ADE, {a_: ('f', (-60., 60.)) for a_ in (0x7FBC, 0x7F0C, 0x80C4, 0x805C, 0x803C, 0x7EC8, 0x7E90)} | {0x65FC: ('f', (0., 300.)), 0x9A4C: ('f', [3.])}, lambda x: {0x9A4C: ('f', 0.)}, 60, text='[9A4C] shift of the misfire limits for retarded timing: 0 on every path')
    def lim():
        A_ = ((0x99C4, 0x99BC), (0x99E4, 0x99DC), (0x9A28, 0x9A24)); B_ = ((0x99C8, 0x99C0), (0x99E8, 0x99E0)); two = ch(B); o_ = {s_: f32(u(-300, 300)) for _, s_ in (B_ if two else A_)}; e = K.machine({0x22CEA: 1}); R(e, (0xA198, 'f', 3000.), (0x63F8, 'f', .8), (0x6350, 'f', 85.), *[(a_, 'f', 1.) for a_ in (0x9A38, 0x9A3C, 0x9A40, 0x9A44, 0x9A48)], *[(s_, 'f', v_) for s_, v_ in o_.items()]); e.call(0x77BC4, regs={4: 0x97E74 if two else 0x97DFC, 5: 1 + two}); return all(near(g(e, 'f', d_)[0], o_[s_]) for d_, s_ in (B_ if two else A_)), two
    trial('B14', 'misfire limits one firing ago: [99C4] [99C8] upper, [99E4] [99E8] lower, [9A28] second S2 test', 40, lim)
    def lim2():
        ld, rp, k_ = f32(u(.2, 2.)), f32(u(700, 6500)), f32(u(.3, 1.)); st = ch(B); ect = f32(u(0, 90)); e = K.machine({0x22CEA: 1}); R(e, (0xA198, 'f', rp), (0x63F8, 'f', ld), (0x6350, 'f', ect), (0x6254, 'b', st), (0x9A48, 'f', k_)); e.call(0x77BC4, regs={4: 0x97DFC, 5: 1}); w = tab2(0xABDD4 if st else 0xABE28, ld, rp) * tab(0xAB9A0 if st else 0xAB9B8, ect) * k_; return near(g(e, 'f', 0x9A24)[0], cl(w, 0., 8000.), .05), st
    trial('B15', '[9A24] limit of the second S2 test by load, rpm and coolant; own map in a start', 60, lim2)
    for w_ in B:
        K.fuzz('B16' + 'ab'[w_], 0x77FA0, {0xA198: RP, 0x63F8: ('f', (0., 2.)), 0x6350: TC, 0xA174: ('b', B), 0x6254: ('b', B)}, lambda x, w_=w_: {0x9A60: ('f', tab(((0xAB2B0, 0xAB91C), (0xAB8EC, 0xAB8F8))[x[0xA174] & 1][w_], x[0xA198])), 0x9A64: ('f', tab(((0xAB2C4, 0xAB928), (0xAB904, 0xAB910))[x[0xA174] & 1][w_], x[0xA198])), 0x9A68: ('f', tab((0xAB300, 0xAB2D8)[x[0xA174] & 1], x[0xA198])), 0x9A6C: ('f', tab((0xAB314, 0xAB2EC)[x[0xA174] & 1], x[0xA198]))}, 60, stubs={0x22CEA: w_}, text='share of a firing a neighbour may have lost: [9A60] [9A64] for test B, [9A68] [9A6C] for test C, by rpm')
    K.fuzz('B17', 0x782B4, {0xA177: ('b', B), 0xA200: CN8}, lambda x: {0xA200: 0 if x[0xA177] & 1 else sat8(x[0xA200])}, 25, stubs=z(0x22CEA, 0x22CF4), text='[A200] firings since the last counted misfire')
    BA, BB = (8, 1, 2, 4), (1, 2, 4, 8)
    setb = lambda o, m, h_: o | m if h_ else o & ~m & 255
    def candA():
        set2 = ch(B); hit = ch(B); ix = ri(0, 3); o_ = ri(0, 15); e = K.machine({0x22CEA: 0}); R(e, (0xA160, 'b', set2), (0x9FC6, 'b', ix), (0xA16F, 'b', o_), (0xA176, 'b', 1), (0xA164, 'b', 1), (0xA165, 'b', 1), (0x65FC, 'f', 50.), (0x620C, 'f', -5.), (0x98F8, 'f', 100. * hit), (0x98FC, 'f', 100. * hit), (0x9900, 'f', 0.), (0x9904, 'f', 0.), *[(a_, 'f', 50.) for a_ in (0x99CC, 0x99D0, 0x99EC, 0x99F0)]); e.call(0x78446); got = g(e, 'b', 0xA21E)[0]; return g(e, 'b', 0xA16F)[0] == setb(o_, BA[ix], got) and (hit or not got), got
    trial('B18', '[A21E] bit 0: this firing is a candidate of test A; it goes into [A16F]', 200, candA)
    def candB():
        set2, on_, ix = ch(B), ch(B), ri(0, 3); s_, l_ = f32(u(0, 100)), f32(u(0, 60)); o1, o2 = ri(0, 15), ri(0, 15); e = K.machine(); R(e, (0xA160, 'b', set2), (0xA176, 'b', on_), (0x9FC6, 'b', ix), (0x9958 if set2 else 0x9954, 'f', s_), (0x9A08 if set2 else 0x9A04, 'f', l_), (0xA186, 'b', o1), (0xA187, 'b', o2)); e.call(0x78692); h_ = int(on_ and s_ > l_); m_ = BB[ix]
        return g(e, 'b', 0xA21F, 0xA220, 0xA186, 0xA187) == [h_, h_, setb(o1, m_, h_), setb(o2, m_, h_)], h_
    trial('B19', '[A21F] and [A220] bit 0: this firing is a candidate of test B; [A187] the candidates of test B by cylinder, not thinned out later', 120, candB)
    K.fuzz('B20', 0x7879C, {0xA203: ('b', [0, 1, 2, 3, 4])}, lambda x: {0xA203: 0 if x[0xA203] + 1 >= 4 else x[0xA203] + 1}, 15, text='[A203] firings since the pattern was last compared, 4')
    def candC():
        set2, on_, ix, r1, r2 = ch(B), ch([1, 1, 0]), ri(0, 3), ch(B), ch(B); y_, l1, l2, neg, ng = (f32(u(0, 100)), f32(u(0, 90)), f32(u(0, 90)), f32(u(-50, 0)), f32(u(-50, 0))); o_ = [ri(0, 15), ri(0, 255), ri(0, 15)]; e = K.machine(); R(e, (0xA160, 'b', set2), (0xA176, 'b', on_), (0x9FC6, 'b', ix), (0xA189, 'b', r1), (0xA18A, 'b', r2), (0x9978 if set2 else 0x9974, 'f', y_), (0x9A20 if set2 else 0x9A1C, 'f', l1), (0x9A28, 'f', l2), (0x9A80, 'f', neg), (0x998C, 'f', ng), (0xA170, 'b', o_[0]), (0xA171, 'b', o_[1]), (0xA172, 'b', o_[2])); e.call(0x78800); m_ = BB[ix]
        a_, b_ = int(on_ and r1 and y_ > l1), int(on_ and r2 and y_ > l2); h_ = int(bool(on_ and r2 and neg > ng and o_[1] & m_)); return g(e, 'b', 0xA221, 0xA170, 0xA172, 0xA171) == [a_, setb(o_[0], m_, a_), setb(o_[2], m_, b_), setb(o_[1], m_ << 4, h_)], (a_, b_, h_)
    trial('B21', '[A221] bit 0: candidate of test C now; [A172] candidates of the second C test; [A171] high half: a cylinder marked in the low half sped up again enough', 300, candC)
    def confB():
        ix, al, cn = ri(0, 3), ch(B), ri(0, 255); e = K.machine({0x22CEA: 0}); R(e, (0x9FC6, 'b', ix), (0xA186, 'b', 15 * al), (0x9FCC, 'b', 255), (0xA173, 'b', cn)); e.call(0x78AC2); m_ = BA[ix]; return g(e, 'b', 0xA173)[0] == setb(setb(cn, m_ << 4, cn & m_), m_, al), (al, bool(cn & m_))
    trial('B22', '[A173] low half: firing confirmed by test B, by cylinder; high half: the same one turn of the cylinder before', 100, confB)
    def cnt_():
        ix, al, o_ = ri(0, 3), ch(B), ri(0, 15); v_ = [ri(0, 90) for _ in range(4)]; W_ = (0x9FD6, 0x9FD8, 0x9FDA, 0x9FDC); e = K.machine({0x583D2: 0}); R(e, (0x9FC6, 'b', ix), (0xA186, 'b', 15 * al), (0xA170, 'b', 0), (0xA188, 'b', o_), *[(a_, 'h', q_) for a_, q_ in zip(W_, v_)]); e.call(0x792A2); cy = (3, 0, 2, 1)[ix]; return g(e, 'b', 0xA188)[0] == setb(o_, BA[ix], al) and g(e, 'h', *W_) == [q_ + (al and i_ == cy) for i_, q_ in enumerate(v_)], (al, ix)
    trial('B23', '[A188] last firing of this cylinder was counted as a misfire; [9FD6] [9FD8] [9FDA] [9FDC] misfires of cylinder 1 to 4', 160, cnt_)
    cp('B24', 0x79558, ((0xA218, 0x8E98),), '[A218] key-off state of the last pass', vals=[0, 1, 2], stubs=OFF)
    cp('B25', 0x7963C, ((0xA216, 0x65BD),), '[A216] ignition of the last pass', stubs=OFF)
    K.fuzz('B26', 0x797BE, {0xA177: ('b', B), 0xA01B: BY, 0xA01A: ('b', [5])}, lambda x: {0xA01A: x[0xA01B] if x[0xA177] & 1 else 5}, 20, text='[A01A] learning cell in which the last misfire was counted')
    def thrown():
        at, al, lf, m_ = ch([400, 400, 399]), ch([0, 1, 1]), ch([0, 2, 2]), ch([10, 89, 90, 120]); W_ = (0x9FD6, 0x9FD8, 0x9FDA, 0x9FDC); e = K.machine({0x22CEA: 1}); R(e, (0x9FA4, 'h', at), (0xA16D, 'b', al), (0x9FCD, 'b', lf), (0x9FA8, 'h', m_), *[(a_, 'h', 7) for a_ in W_]); e.call(0x798B0); go = at == 400 and al and lf and m_ < 90
        return g(e, 'h', *W_) == [0 if go else 7] * 4 and g(e, 'b', 0xA16D) == [al if at != 400 or go else 0], bool(go)
    trial('B27', '[A16D] bit 0: the start stumbled, the first 200 turns may be thrown away; the cylinder counts are then 0', 120, thrown)
    K.fuzz('B28', 0x7A192, {0xA198: RP, 0xA160: ('b', B)}, lambda x: {0xA167: int(x[0xA198] >= 8000 and not x[0xA160] & 1), 0xA166: int(x[0xA198] < 8000 and x[0xA160] & 1)}, 60, text='[A167] bit 0: window set 1 in use at 8000 rpm or more')
    for w_ in B: K.fuzz('B29' + 'ab'[w_], 0x7A724, {0x6540: LA, 0x798C: ('f', (0., .5)), 0xA1F5: CN8}, lambda x, w_=w_: {0xA1BC: ('f', tab(0xAB9DC, x[0x798C])), 0xA1F5: sat8(x[0xA1F5]) if x[0x6540] >= tab(0xAB9DC, x[0x798C]) and not w_ else 0}, 40, stubs={0x3AB20: w_, **INT}, text='[A1BC] lambda that is too lean to learn: 1.25; [A1F5] passes leaner than that without fuel cut')
    cp('B30', 0x7AB36, ((0xA20C, 0x5BE3), (0xA20D, 0x65AB), (0xA20E, 0x8E0A), (0xA20F, 0x8E0B)), 'loads of the last pass: A/C, power steering, fan 1, fan 2', stubs=z(0x3AB20, 0x21D9A, 0x21DAE, 0x22CEA))
    cp('B31', 0x7ADD8, ((0xA210, 0x65AE),), '[A210] starter request of the last pass', stubs=z(0x3AB20))
    def coil():
        sel, fr_, o_ = ch([0, 1, 2, 4, 8]), ri(0, 3), ch(B); e = K.machine(); R(e, (0xA157, 'b', sel), (0xA17C, 'b', o_), (0x2BFA, 'b', 5), (0x2BFE, 'h', 200), (0x9FAE, 'h', 3), (0xA156, 'b', 1)); e.call(0x7BF3C, regs={4: fr_}); tgt = {1: 0, 2: 2, 4: 1, 8: 3}.get(sel); return g(e, 'b', 0xA17C) == [1 if not sel else int(o_ and fr_ != tgt)], (bool(sel), o_)
    trial('B32', '[A17C] bit 0: the coil test waits for the next firing of its cylinder', 150, coil)
    cp('B33', 0x7DAE8, ((0xA24C, 0xA248), (0xA250, 0xA24C)), '[A24C] [A250] roughness one and two samples ago (P219A)', kind='f', vals=(0., 90.))
    K.fuzz('B34', 0x7EFC6, {0x2E28: ('h', [P(0), P(1), 0x1234]), 0x6C3C: ('b', B)}, lambda x: {0x6C3C: x[0x2E28] >> 8 if x[0x2E28] in (P(0), P(1)) else x[0x6C3C], 0x2E28: x[0x2E28] if x[0x2E28] in (P(0), P(1)) else P(x[0x6C3C])}, 30, text='[6C3C] spare copy of the kept flag [2E28]')
    cp('B35', 0x7F962, ((0xA375, 0x8E98),), '[A375] key-off state of the last pass', vals=[0, 1, 2])
    K.done()
