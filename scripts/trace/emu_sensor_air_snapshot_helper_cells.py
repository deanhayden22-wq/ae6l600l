#!/usr/bin/env python3
"""Item 837 (plan row 637): last values, table results, flags and counts of 0x020000..0x02DFFF: airflow and load steps, cam valve currents, tumble valves, pedal, switches, start checks, vapour valve, processor self test, saving at key-off.
   python3 scripts/trace/emu_sensor_air_snapshot_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(837); M.K = K; B = [0, 1]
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
    random.seed(837)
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
    RPM = ('f', (0., 7000.)); CNT = ('h', [0, 1, 9, 65535]); CN8 = ('b', [0, 1, 9, 255]); TC = ('f', (-35., 110.)); MM = ('f', (200., 1900.)); MF = ('f', (0., 440.)); ANY = ('f', (-9., 9.))
    INT = {0x317C: 0, 0x3190: 0}; GW = {0xBDBCC: 0}
    def cp(sec, fn, pairs, text, kind='b', vals=None, **kw): copies(sec, fn, pairs, text, kind=kind, vals=vals, **kw)
    # --- A: 0x020000..0x025FFF
    K.fuzz('A1', 0x20678, {0x6350: TC, 0x65F6: ('b', B)}, lambda x: {0x6434: ('f', tab(0xAAE00, x[0x6350])), 0x6438: 255, 0x6439: x[0x65F6]}, 30, text='start values: [6434] last airflow, [6438] 255 so the first look runs, [6439] engine state')
    K.fuzz('A2', 0x20726, {0x65F6: ('b', B), 0x6350: TC, **{a_: ('f', [7.]) for a_ in (0x63E4, 0x63E8, 0x6408, 0x640C)}}, lambda x: {a_: ('f', tab(0xAAE50, x[0x6350]) if x[0x65F6] == 1 else 7.) for a_ in (0x63E4, 0x63E8, 0x6408, 0x640C)}, 40, text='engine stopped: the four steps of engine load start from a table by coolant')
    K.fuzz('A3', 0x20426, {0x6438: n8(K.rom[0xC302D] - 1), 0x63C4: MF, 0x6434: MF, 0x63C8: ('f', [7.])}, lambda x: (lambda n: {0x6438: 0 if n >= rb(0xC302D) else n, 0x6434: ('f', x[0x63C4] if n >= rb(0xC302D) else x[0x6434]), 0x63C8: ('f', f32(x[0x63C4] - x[0x6434]) if n >= rb(0xC302D) else 7.)})(sat8(x[0x6438])), 60, text='[6438] calls since the airflow change [63C8] was last taken, [6434] airflow at that look')
    def load():
        e = K.machine({**INT, 0x614E4: 0}); v = dict(rpm=f32(u(700, 6500)), map_=f32(u(250, 1900)), air=f32(u(3, 420))); run_ = ch(B)
        R(e, (0x6624, 'f', v['rpm']), (0x679C, 'f', v['rpm']), (0x620C, 'f', v['map_']), (0x6898, 'f', 760.), (0x6350, 'f', 85.), (0x6364, 'f', 25.), (0x6414, 'f', 1.), (0x6420, 'f', v['air']), (0x6424, 'f', v['air']), (0x62DC, 'f', 30.), (0x62E4, 'f', 30.), (0x65FC, 'f', 60.), (0x63E4, 'f', 1.), (0x63F8, 'f', 1.), (0x65C5, 'b', 1), (0x6254, 'b', run_), (0x6419, 'b', 5), (0x640C, 'f', 7.)); e.call(0x1FE46)
        dc, e4, e8, lo, ps, cap, f4, f14 = g(e, 'f', 0x63DC, 0x63E4, 0x63E8, 0x6408, 0x640C, 0x63EC, 0x63F4, 0x6414)
        return near(e4, min(dc, cap), 1e-3) and near(lo, f32(e4 * f4), 1e-3) and near(e8, f32(lo * f14), 1e-3) and near(ps, v['map_'] * C(0xC3110) - C(0xC3114) if run_ else 7., 1e-3), (dc > cap, run_)
    trial('A4', 'airflow to load: [63E4] = load from the air meter under its limit, [6408] = x [63F4], [63E8] = x [6414]; [640C] = load from manifold pressure, only in the first passes of a start', 200, load)
    def valve():
        v_, w_ = ri(0, 9000), ri(0, 9000); bt, on_, n_, done, sd = f32(ch([8., 8.6, 8.9, 9.1, 13.])), ch(B), ch([0, 1, 8, 9, 10, 11, 255]), ch([0, 0, 1]), ch(B); p0, q0 = f32(u(.05, .55)), f32(u(.05, .55))
        e = K.machine(); R(e, (0x4130, 'f', bt), (0x4048, 'h', v_), (0x404A, 'h', w_), (0x6456, 'b', on_), (0x6454, 'b', n_), (0x6455, 'b', done), (0x6457, 'b', sd), (0x6440, 'f', 7.), (0x644C, 'f', 7.), (0x6444, 'f', p0), (0x6450, 'f', q0)); e.call(0x207FA)
        on_ = 1 if bt >= 9 else 0 if bt < 8.5 else on_; n2 = sat8(n_) if on_ else 0; a_, b_ = v_ * 5 / 65536, w_ * 5 / 65536; p, q, x1, x2 = p0, q0, 7., 7.
        lrn = not done and n2 <= rb(0xC303C)
        if lrn: x1, x2 = cl(a_, .05, .55), cl(b_, .05, .55); p, q = (x1, x2) if not sd else ((p0 + x1) / 2, (q0 + x2) / 2); sd = 1
        done = 1 if n2 >= rb(0xC303C) else done; G = lambda k, *a: g(e, k, *a)
        return G('b', 0x6454, 0x6455, 0x6457) == [n2, done, sd] and all(near(i, j, 1e-2 * .02) for i, j in zip(G('f', 0x6440, 0x644C, 0x6444, 0x6450), (x1, x2, p, q))) and near(G('f', 0x643C)[0], max((a_ - cl(p, .05, .55)) / 2.25, 0) if done else 0., 1e-3), (lrn, done)
    trial('A5', 'cam valve currents: zero volts of both learned over the first 10 passes with 9 V ([6440] [644C] reading, [6444] [6450] mean), [6454] passes, [6455] learned, [6457] first taken', 400, valve)
    def tgv():
        v1, v2, c1, c2, o1, o2 = [f32(u(*r_)) for r_ in ((10, 40), (10, 40), (10, 40), (10, 40), (80, 99), (80, 99))]; v1, v2 = ch([(v1, v2), (f32(u(75, 100)), f32(u(75, 100)))]); cmd, f1, V_ = ch(B), ch([0, 0, 0, 1]), ch([13., 13., 7.]); ns = {a_: ch([0, 3, 4, 5, 58, 59, 60, 65535]) for a_ in (0x6472, 0x6474, 0x6478, 0x647A)}; ls, lo, c7, o7 = ch(B), ch(B), ch(B), ch(B)
        e = K.machine({0x2996C: f1, 0x2995C: 0, 0x298E8: 0, 0x61486: cmd, 0x61496: 0, **GW}); R(e, (0x44A8, 'f', v1), (0x44AC, 'f', v2), (0x21AC, 'f', c1), (0x21B4, 'f', c2), (0x21BC, 'f', o1), (0x21C4, 'f', o2), (0x4130, 'f', V_), (0x6624, 'f', 2000.), (0x648C, 'b', ls), (0x648D, 'b', lo), (0x647C, 'b', c7), (0x647D, 'b', o7)); puts(e, *[(a_, 'h', n_) for a_, n_ in ns.items()]); e.call(0x209DC)
        run_ = not f1 and V_ >= C(0xC33CC); shut, op = run_ and not cmd, run_ and cmd
        def cn(a_, act, past, lim, flag, last): n_ = sat(ns[a_]) if act else ns[a_]; return 0 if not (act and past) and n_ >= lim and not last and flag else n_
        want = [cn(0x6472, shut, v1 <= c1, c(0xC30A6), o7, ls), cn(0x6474, shut, v2 <= c2, c(0xC30A6), o7, ls), cn(0x6478, op, v1 >= o1, c(0xC30AA), c7, lo)]
        return g(e, 'h', 0x6472, 0x6474, 0x6478) == want and g(e, 'b', 0x648C, 0x648D) == [o7, c7], (bool(shut), bool(op), 0 in want)
    trial('A6', 'tumble valves: [6472] [6474] passes held shut since the learned shut end was last eased, [6478] the same for open, [648C] [648D] open and shut state of the last pass', 600, tgv)
    K.fuzz('A7', 0x21338, {0x4118: ('f', (.5, 4.)), 0x411C: ('f', (.5, 4.)), 0x6490: ('f', (.5, 4.)), 0x6494: ('f', (.5, 4.)), 0x64F2: n8(3)}, lambda x: (lambda s_: {0x64C0: ('f', x[0x4118]), 0x64C4: ('f', x[0x411C]), 0x6494: ('f', lag(x[0x411C], x[0x6494], C(0xC33E8), lng(0x21558))), 0x64F2: sat8(x[0x64F2]) if C(0xC33F4) > f32(s_ - x[0x4118]) else 0})(lag(x[0x4118], x[0x6490], C(0xC33E4), lng(0x21558))), 80, stubs={0x717B2: 0}, text='[64C0] [64C4] both pedal sensors as read, [6494] sensor 2 smoothed, [64F2] passes the pedal is not being let go quickly')
    cp('A8', 0x21416, ((0x6530, 0x64C0),), '[6530] pedal sensor 1 as used by the last zero learning pass', kind='f', vals=(.5, 4.), stubs={**GW, 0xBDCB6: 0, 0x717B2: 0})
    K.fuzz('A9', 0x217E6, {0x64A0: ('f', (0., 3.)), 0x64C8: ('f', (0., 3.)), 0x64D4: ('f', (0., .84))}, lambda x: (lambda l_: {0x64C8: ('f', l_)})(lag(x[0x64A0], x[0x64C8], C(0xC3438), lng(0x21870))), 40, text='[64C8] pedal travel after the learned zero, smoothed')
    def dead():
        a_, l0, d0 = f32(u(0, 3)), f32(u(0, 3)), f32(u(0, .84)); e = K.machine(); R(e, (0x64A0, 'f', a_), (0x64C8, 'f', l0), (0x64D4, 'f', d0)); e.call(0x217E6); l_, d_ = g(e, 'f', 0x64C8, 0x64D4); lo = C(0xF8914); w_ = cl(min(d0 + C(0xC343C) * lng(0x218B4), l_ + lo), lo, C(0xC3440)); return near(d_, w_, 1e-4), w_ <= lo + 1e-6
    trial('A10', '[64D4] dead travel of the pedal: may only grow by a tiny step each pass', 100, dead)
    cp('A11', 0x218C4, ((0x652C, 0x64D8),), '[652C] pedal percent of the last pass', kind='f', vals=(0., 100.))
    cp('A12', 0x21D7C, ((0x655A, 0x6554),), '[655A] lean episode flag of the last pass')
    K.fuzz('A13', 0x21F90, {0x4108: MM, 0x42FC: MM, 0x6578: MM, 0x657C: MM, 0x8E98: ('b', [0, 0, 1]), 0x6597: ('b', B), 0x6595: ('b', B)}, lambda x: (lambda t_: {0x657C: ('f', f32((x[0x657C] + x[0x42FC]) / 2) if t_ else x[0x657C]), 0x6595: 1 if t_ else x[0x6595], 0x6597: x[0x8E98]})(x[0x6597] and not x[0x8E98] and not x[0x6595]), 80, text='[657C] mean manifold pressure, one sample when the key comes back; [6595] that sample is taken; [6597] key state of the last pass')
    K.fuzz('A14', 0x21FE0, {0x655C: MM, 0x658C: MM, 0x6590: MM, 0x4108: MM, 0x6624: RPM, 0x8E46: ('b', B), 0x2F80: ('h', [0, 200])}, lambda x: {0x6560: ('f', x[0x658C]), 0x6564: ('f', x[0x6590]), 0x658C: ('f', x[0x655C]), 0x6590: ('f', x[0x655C])}, 40, stubs={**INT, **GW, 0x299F0: 0, 0x2F8EA: 0}, text='[658C] [6590] slow air pump pressure now, [6560] [6564] those of the last pass')
    K.fuzz('A15', 0x22230, {0x6588: ('b', B), 0x4130: ('f', (6., 14.)), 0x8E98: ('b', B)}, lambda x: {0x6588: 1}, 15, stubs={0x297D0: 0}, text='[6588] 1 = the key-on comparison of both pressures has been made')
    cp('A16', 0x22292, ((0x6596, 0x6588),), '[6596] that flag of the last pass', stubs={**GW, 0x29A00: 2})
    def sw():
        o_ = {a_: ch([0, 1, 249, 749, 65535]) for a_ in (0x65DA, 0x65DC, 0x65E2)}; n_, l_ = ch([0, 24, 255]), ch(B); e = K.machine(INT); R(e, (0x447C, 'h', ri(0, 65535)), (0x4482, 'b', ri(0, 255)), (0x447E, 'h', ri(0, 65535)), (0x4480, 'h', ri(0, 65535)), (0x69A9, 'b', ch(B)), (0x69AA, 'b', ch(B)), (0x65E0, 'b', n_), (0x65E4, 'b', l_)); puts(e, *[(a_, 'h', v_) for a_, v_ in o_.items()]); e.call(0x22760); st, ac = g(e, 'b', 0x65AE, 0x65AF)
        return g(e, 'b', 0x65E0)[0] == (0 if st == 1 else sat8(n_)) and g(e, 'h', 0x65DA, 0x65DC, 0x65E2) == [0 if st == 1 else sat(o_[0x65DA]), sat(o_[0x65DC]), sat(o_[0x65E2]) if ac == l_ else 0], (st, ac == l_)
    trial('A17', 'switches: [65E0] and [65DA] passes without a crank request, [65DC] passes counted, [65E2] passes the A/C pressure pin has been steady', 200, sw)
    K.fuzz('A18', 0x22C84, {0x65C9: ('b', B), 0x65DE: ('h', [0, 1, 2, 2500])}, lambda x: {0x65DE: ('h', c(0xC30B8) if x[0x65C9] == 1 else max(x[0x65DE] - 1, 0))}, 25, text='[65DE] passes left of the wiper hold')
    K.fuzz('A19', 0x22D2C, {0x6624: ('f', [0., 150., 250., 900., 1100.]), 0x65AE: ('b', B), 0x65EB: ('b', B), 0x65E8: ('b', [0, 1, 7]), 0x6350: TC}, lambda x: {0x65EB: x[0x65AE], 0x65E8: x[0x65E8] if x[0x6624] >= 1000 else 13 if x[0x65AE] == 1 and not x[0x65EB] and x[0x6624] < 200 else max(x[0x65E8] - 1, 0)}, 80, text='[65E8] passes left of the starter hold, 13 from a new crank request; [65EB] crank request of the last pass')
    K.fuzz('A20', 0x22EB4, {0x6624: ('f', [0., 900., 1100.]), 0x65FA: n16(63), 0x4166: ('b', B), 0x6350: TC, 0x65AE: ('b', B), 0x65F7: ('b', B)}, lambda x: {0x65FA: ('h', 0 if x[0x6624] < 1000 else sat(x[0x65FA]))}, 40, stubs={0x6FF6: 0}, text='[65FA] passes at 1000 rpm or more')
    cp('A21', 0x22F8A, ((0x65F4, 0x65F0),), '[65F4] crank step over two turns as last taken', vals=list(range(24)))
    cp('A22', 0x23008, ((0x6600, 0x5FA0),), '[6600] road speed message value taken with the rpm', kind='f', vals=(0., 200.))
    K.fuzz('A23', 0x23016, {0x6624: RPM, 0x6614: RPM, 0x6618: RPM}, lambda x: {0x6614: ('f', x[0x6624]), 0x6618: ('f', x[0x6624]), 0x660C: ('f', x[0x6614]), 0x6610: ('f', x[0x6618])}, 20, text='[6614] [6618] rpm of the newest step; the older pair goes to [660C] [6610]')
    def spd():
        e = K.machine(); R(e, (0x4150, 'f', f32(u(600, 7000))), (0x662C, 'f', f32(u(600, 7000))), (0x6630, 'f', f32(u(600, 7000))), (0x4158, 'w', ri(40000, 900000))); R(e, *[(a_, 'f', f32(u(600, 7000))) for a_ in (0x67BC, 0x67D4, 0x67D8, 0x67DC)]); e.call(0x232A6); a_ = g(e, 'f', 0x6624, 0x662C, 0x6630, 0x6640); return g(e, 'f', 0x67BC, 0x67D4, 0x67D8, 0x67DC) == a_, a_[1] > a_[0]
    K.fuzz('A24', 0x232A6, {0x4150: RPM, 0x4158: ('w', (20000, 900000))}, lambda x: {0x67BC: ('f', x[0x4150])}, 20, text='[67BC] rpm of the last half turn')
    trial('A25', '[67D4] [67D8] both smoothed rpm values, [67DC] rpm from the last pulse times: all of the last pass', 40, spd)
    K.fuzz('A26', 0x23434, {0x6624: RPM, 0x6794: RPM}, lambda x: {0x67C0: ('f', x[0x6624]), 0x67C4: ('f', x[0x6794])}, 15, text='[67C0] [67C4] rpm and map rpm of the last pass')
    for s_, fn, a_, t_ in (('A27', 0x23A94, 0x67E8, '[67E8] task 9 passes since power-on, without cranking'), ('A28', 0x23ACE, 0x67EA, '[67EA] 1.024 s steps since power-on, without cranking')):
        for cr in B: K.fuzz(s_ + 'ab'[cr], fn, {a_: CNT, a_ + 4: CNT}, lambda x, a_=a_, cr=cr: {a_: ('h', x[a_] if cr else sat(x[a_])), a_ + 4: ('h', 0 if cr else sat(x[a_ + 4]))}, 15, stubs={0x2F8EA: cr}, text=t_ + (': cranking' if cr else ''))
    for cr in B: K.fuzz('A29' + 'ab'[cr], 0x23BA4, {0x895C: ('f', (600., 1500.)), 0x67F8: ('f', [7.]), 0x85D7: ('b', B), 0x6624: ('f', (500., 5900.)), 0x67EC: ('h', [0, 50]), 0x6354: TC}, lambda x, cr=cr: {0x67F8: ('f', x[0x895C] if x[0x85D7] == 1 and not cr else 7.)}, 40, stubs={0x2F8EA: cr}, text='[67F8] idle target of the start, taken while the pedal is up' + (': not while cranking' if cr else ''))
    K.fuzz('A30', 0x23E26, {0x65F6: ('b', B), 0x67F2: ('h', [5]), 0x67F4: ('f', [7.])}, lambda x: {0x67F2: ('h', 0 if x[0x65F6] == 1 else 5), 0x67F4: ('f', 0. if x[0x65F6] == 1 else 7.)}, 15, text='[67F2] [67F4] passes and rpm sum of the start check: 0 with the engine stopped')
    def gear(): e = K.machine({0x297A0: 0}); R(e, (0x65C5, 'b', 1), (0x65C0, 'b', ch([0, 0, 1])), (0x6624, 'f', f32(u(900, 6000))), (0x65FC, 'f', f32(u(0, 200)))); e.call(0x240C8); a_, b_ = g(e, 'b', 0x6811, 0x682A); return a_ == b_, a_
    trial('A31', '[682A] gear estimate [6811] of the last pass', 60, gear)
    def cold():
        v = {0x6834: ('h', ch([0, 936, 937, 938, 65535])), 0x6838: ('b', ch(B)), 0x8E98: ('b', ch(B)), 0x65F6: ('b', ch(B)), 0x6837: ('b', ch(B)), 0x65FC: ('f', ch([40., 49., 51., 90.]))}; r_ = ch(B); e = K.machine({0x2F8F4: r_, **GW}); puts(e, *[(a_, k_, q_) for a_, (k_, q_) in v.items()]); e.call(0x2423E); V = {a_: q_ for a_, (k_, q_) in v.items()}
        n_ = sat(V[0x6834]) if V[0x65FC] >= C(0xC3264) else 0; fl = 1 if n_ >= c(0xC3066) else V[0x6838]; sv = fl and ((not r_ and V[0x8E98]) or (V[0x65F6] == 1 and not V[0x6837])); return g(e, 'h', 0x6834) == [n_] and g(e, 'b', 0x6838, 0x6837) == [0 if sv else fl, V[0x65F6]], (bool(sv), fl)
    trial('A32', '[6834] passes at 50 km/h or more, [6838] 1 = after 938 of them (30 s) the coldest temperature is to be kept at the stop, [6837] engine state of the last pass', 200, cold)
    K.fuzz('A33', 0x242C2, {0x65BD: ('b', B), 0x65F6: ('b', B)}, lambda x: {0x6830: ('f', 120.), 0x682C: ('f', 120.), 0x6836: x[0x65BD], 0x6837: x[0x65F6]}, 12, text='[6830] coldest temperature starts at 120 C, [6836] ignition and [6837] engine state of the last pass')
    K.fuzz('A34', 0x24DE8, {0x68A4: ('f', (0., 200.)), 0x68A8: ('f', [7.]), 0x68B4: ('b', B), 0x68B5: ('b', B), 0x2240: ('f', [750.]), 0x620C: ('f', [700.])}, lambda x: {0x68A8: ('f', tab(0xAAF98, x[0x68A4]) if x[0x68B4] != 1 and x[0x68B5] == 1 else 7.)}, 40, stubs={0x297D0: 0, **GW}, text='[68A8] how far the outside air estimate follows at wide open plate, by pressure drop over the plate')
    K.fuzz('A35', 0x24EE8, {0x6624: RPM, 0x62DC: ('f', (0., 84.))}, lambda x: {0x68AC: ('f', tab(0xAAF84, x[0x6624]))}, 25, stubs={0x29AA0: 0}, text='[68AC] plate opening that counts as wide open, by rpm')
    K.fuzz('A36', 0x250FC, {0x65FC: ('f', [3., 6., 40., 79., 81.]), 0x6254: ('b', [1, 1, 0]), 0x65BE: ('b', B), 0x6810: ('b', [1, 2, 3, 5, 6]), 0x68BA: ('h', [0, 40, 41, 90]), 0x68C4: ('b', B)}, lambda x: {0x68C4: int(5 <= x[0x65FC] <= 80 and x[0x6254] == 1 and 2 <= x[0x6810] <= 5 and x[0x65FC] >= x[0x68BA])}, 150, text='[68C4] 1 = coasting in gear 2 to 5 without losing speed')
    for q_ in B: K.fuzz('A37' + 'ab'[q_], 0x252D4, {0x6906: ('h', [0, 1, 5, 32])}, lambda x, q_=q_: {0x6906: ('h', c(0xC3072) if q_ else max(x[0x6906] - 1, 0))}, 12, stubs={0x3AB20: q_}, text='[6906] passes left after a fuel cut' + (': cut on' if q_ else ''))
    cp('A38', 0x25660, ((0x6908, 0x8E49),), '[6908] cooled-down flag of the last pass', stubs={**GW, 0x299F0: 0})
    K.fuzz('A39', 0x259E0, {0x6364: TC, 0x690C: TC, 0x6350: TC}, lambda x: {0x690C: ('f', lag(x[0x6364], x[0x690C], C(0xC329C), lng(0x25ABC)))}, 25, stubs=GW, text='[690C] intake air temperature, smoothed')
    cp('A40', 0x25BA8, ((0x6927, 0x65BD),), '[6927] ignition of the last pass', stubs=GW)
    cp('A41', 0x25D4A, ((0x6966, 0x5FCE), (0x6993, 0x6810), (0x69A3, 0x2330)), 'hard stop record: [6966] newest brake sample, [6993] newest gear, [69A3] hard stop flag of the last pass', stubs={0x299BC: 0})
    cp('A42', 0x25F76, ((0x6928, 0x5FA8), (0x692C, 0x5FA4), (0x6930, 0x5FB0), (0x6934, 0x5FAC)), 'wheel speeds: the smoothing factor is 1.0, so they are copies', kind='f', vals=(0., 200.))
    cp('A43', 0x25FEC, ((0x6938, 0x6928), (0x693C, 0x692C), (0x6940, 0x6930), (0x6944, 0x6934)), 'the same four of the last 256 ms look', kind='f', vals=(0., 200.))
    # --- B: 0x026000..0x02DFFF
    cp('B1', 0x26406, ((0x69D1, 0x65F6),), '[69D1] engine state of the last pass')
    K.fuzz('B2', 0x26512, {0x63C4: MF, 0x69D8: ANY, 0x69DC: ANY}, lambda x: {0x69D8: ('f', 0.), 0x69DC: ('f', 0.)}, 15, text='[69D8] [69DC] steps of an unused airflow sum: both tables are 0')
    K.fuzz('B3', 0x26780, {0x8E98: ('b', B), 0x69EC: CNT, 0x2334: ('w', [pair(0), pair(9)])}, lambda x: {0x69EC: ('h', x[0x69EC] if x[0x8E98] else sat(x[0x69EC]))}, 20, text='[69EC] task 9 passes with the key on')
    cp('B4', 0x268AE, ((0x6A4B, 0xA56B),), '[6A4B] vapour test flag [A56B] of the last pass', stubs={a_: 0 for a_ in (0x2F8EA, 0x29BA4, 0x29828, 0x29808, 0x29818, 0x298C8, 0x29B40, 0x1CF52)})
    K.fuzz('B5', 0x26FA8, {0x620C: MM, 0x6364: TC}, lambda x: {0x6A30: ('f', tab(0xAB140, x[0x620C])), 0x6A34: ('f', tab(0xAB154, x[0x6364]))}, 25, stubs={0x2782C: 0}, text='[6A30] vapour share allowed by manifold pressure, [6A34] its factor by intake air')
    K.fuzz('B6', 0x26FFC, {0x63FC: ('f', (-2., 2.))}, lambda x: {0x6A38: ('f', tab(0xAB190, x[0x63FC]))}, 15, text='[6A38] smoothing factor of the vapour airflow by load change: 1.0')
    K.fuzz('B7', 0x27032, {0x6254: ('b', B), 0x5BE2: ('b', B), 0x6898: ('f', (500., 780.)), 0x6624: RPM, 0x62F8: ('f', (0., 84.)), 0x6A52: ('b', [0, 32]), 0x6A53: ('b', [0, 128]), 0x6A18: ('f', (0., 600.)), 0x69F8: MF}, lambda x: (lambda t_: {0x6A2C: ('f', t_), 0x6A10: ('f', t_), 0x6A0C: ('f', tab(0xAB21C, x[0x6A18]))})(tab(0xAB258 if x[0x6254] != 1 else 0xAB230 if x[0x5BE2] == 1 else 0xAB244, x[0x6898])), 60, text='[6A2C] highest vapour share by outside pressure, [6A10] the same after two factors that are 1.0, [6A0C] flow the open valve would give by vacuum')
    K.fuzz('B8', 0x27132, {0x6A48: n8(5), 0x6A26: ('b', [0, 5, 6])}, lambda x: {0x6A48: 0 if sat8(x[0x6A48]) >= x[0x6A26] else sat8(x[0x6A48])}, 40, text='[6A48] calls since the vapour share was last stepped')
    K.fuzz('B9', 0x27408, {0x6A49: n8(45), 0x6A45: ('b', [0, 1, 1])}, lambda x: {0x6A49: sat8(x[0x6A49]) if x[0x6A45] == 1 and sat8(x[0x6A49]) < 46 else 0}, 40, text='[6A49] passes of the vapour valve click test')
    K.fuzz('B10', 0x27538, {0x6898: ('f', (400., 800.)), 0x620C: MM}, lambda x: {0x6A3C: ('f', max(x[0x6898], C(0xC41FC)))}, 15, text='[6A3C] outside pressure as the vapour valve uses it')
    K.fuzz('B11', 0x27586, {0x6A4A: n8(3), 0x6A45: ('b', [0, 5, 5])}, lambda x: {0x6A4A: sat8(x[0x6A4A]) if x[0x6A45] == 5 and sat8(x[0x6A4A]) < rb(0xC41D0) else 0}, 40, text='[6A4A] passes to the next slow opening step')
    K.fuzz('B12', 0x276C0, {0x6A22: CNT, 0x6A29: ('b', [0, 128]), 0x69F0: ('f', [0., .2, 1.])}, lambda x: {0x6A22: ('h', sat(x[0x6A22]) if x[0x6A29] & 128 and x[0x69F0] else x[0x6A22])}, 30, text='[6A22] passes the vapour valve has been open in this drive')
    K.fuzz('B13', 0x27778, {0x63C4: MF}, lambda x: {0x6A46: 255, 0x6A47: 255}, 8, text='[6A46] [6A47] 255 at the start')
    def side():
        md, blink, key, fl = ch([0, 1, 2]), ch(B), ch([0, 0, 1]), ch(B); n_, m_, why, dn = ch([0, 10, 11, 255]), ch([0, 21, 22, 255]), ch([0, 1, 2, 3]), ch([0, 0, 1])
        e = K.machine({0xE6E4: 0, 0x5EAEA: blink, 0x281DC: md}); R(e, (0x8E98, 'b', key), (0x6A5C, 'b', fl), (0x6A5D, 'b', dn), (0x6A5E, 'b', why), (0x6A5F, 'b', n_), (0x6A60, 'b', m_), (0x6898, 'f', 760.), (0x620C, 'f', 500.)); e.call(0x27AB8)
        a_ = not key and md == 1 and blink == 1; b_ = not key and md == 2 and not dn
        return g(e, 'b', 0x6A5F, 0x6A60) == [n_ if not a_ else sat8(n_) if why == 1 and sat8(n_) < 12 else 0, m_ if not b_ else sat8(m_) if why == 2 and sat8(m_) < 23 else 0], (a_, b_)
    trial('B14', '[6A5F] passes since the blinking test output last changed (12), [6A60] passes of the single test pulse (23)', 250, side)
    def adc():
        h_ = [f32(2.62 + u(-.05, .05)) for _ in range(4)]; en = ch([0, 1, 1]); e = K.machine({0xBDCB6: 0}); R(e, (0x8DE8, 'f', h_[0]), (0x6A84, 'b', en), (0x6A74, 'f', 2.6), (0x6A7C, 'f', 7.), (0x6A80, 'f', 7.)); puts(e, *[(0x6A64 + 4 * i, 'f', v_) for i, v_ in enumerate(h_[1:])]); e.call(0x27E34)
        a_, b_, m_, k_ = g(e, 'f', 0x6A7C, 0x6A80, 0x6A88, 0x6A74); return (a_, b_) == ((max(h_), min(h_)) if en else (7., 7.)) and m_ == k_, en
    trial('B15', 'converter reference test: [6A7C] highest and [6A80] lowest of the newest four readings, [6A88] the mean in use', 80, adc)
    K.fuzz('B16', 0x280CC, {0x2338: kept(0, 1), 0x233A: kept(0, 0, 1), 0x233C: kept(0, 0, 1), 0x6A74: ('f', (2., 3.)), 0x63B0: ('f', (9., 14.)), 0x2350: ('f', [7.]), 0x2354: ('f', [7.])}, lambda x: (lambda s_: {0x2350: ('f', x[0x6A74] if s_ else 7.), 0x2354: ('f', x[0x63B0] if s_ else 7.)})((Pk(1)[1] in (x[0x2338], x[0x233A])) and x[0x233C] == P(0)), 60, text='[2350] reference mean and [2354] battery voltage saved when P060B is first set')
    K.fuzz('B17', 0x29CBA, {0x6AB4: ('b', [1, 1, 0]), 0x65A1: ('b', B), 0x6AB6: n16(31), 0x6AB8: n16(125), 0x6ABC: ('b', B)}, lambda x: (lambda n: {0x6AB6: ('h', x[0x6AB6] if x[0x6AB4] != 1 else n if x[0x65A1] == 1 else 0 if x[0x6AB8] >= c(0xC47DC) else x[0x6AB6]), 0x6ABC: 1 if x[0x6AB4] == 1 and x[0x65A1] == 1 and n >= c(0xC47DA) else x[0x6ABC]})(sat(x[0x6AB6])), 150, text='[6AB6] passes the throttle motor pin shows a fault, 32 set P2101; [6ABC] that fault in working memory')
    K.fuzz('B18', 0x29EFE, {0x2564: kept(0, 1), 0x6AD3: ('b', [1, 1, 0]), 0x8342: ('b', [5, 6]), 0x6B0C: ('b', [5]), 0x6AC4: n16(24), 0x6AC6: ('h', [0])}, lambda x: {0x6B17: 1 if x[0x6AD3] == 1 and x[0x8342] == 5 and sat(x[0x6AC4]) >= c(0xC483C) else int(x[0x2564] == P(1))}, 80, text='[6B17] fault: the counter of the second chip stands still')
    K.fuzz('B19', 0x2A0C0, {0x2566: kept(0, 1), 0x6AD5: ('b', [1, 1, 0]), 0x8D04: ('b', [0, 0, 1]), 0x6228: ('f', [10., 11.9, 12.1, 20.]), 0x6AC0: ('f', [10.]), 0x6ADC: n16(3), 0x6ADE: n16(10)}, lambda x: (lambda r_, mv: {0x6B18: 1 if r_ and mv and x[0x6ADC] >= c(0xC4840) else 0 if r_ and not mv and x[0x6ADE] >= c(0xC4842) else int(x[0x2566] == P(1))})(x[0x6AD5] == 1 and not x[0x8D04], x[0x6228] - x[0x6AC0] >= C(0xC4DDC)), 150, text='[6B18] fault: the plate still moves with the throttle motor cut off')
    def ten():
        kp, run_, pin, pos = ch(B), ch(B), ch(B), ch([11, 20]); fl = [int(random.random() < .08) for _ in range(10)]; e = K.machine(); R(e, (0x2568, 'h', P(kp)), (0x6ACC, 'b', run_), (0x65A2, 'b', pin), (0x6ACA, 'b', pos), (0x6AE1, 'b', 99), (0x6AE2, 'b', pos), (0x6AC8, 'h', 5)); puts(e, *[(0x6B0D + i, 'b', v_) for i, v_ in enumerate(fl)]); e.call(0x2A1BC)
        w_ = kp if not run_ else 1 if any(fl) else 0 if pos == 11 else kp; return (g(e, 'b', 0x6B19)[0], g(e, 'b', 0x6B1E)[0]) == (w_, pin), (run_, w_)
    trial('B20', '[6B19] fault: a step of the ten-step test failed, [6B1E] pin [65A2] of the last pass', 200, ten)
    K.fuzz('B21', 0x2A428, {0x414C: ('b', [0, 1, 2, 3]), 0x6B1A: ('b', [0]), 0x6B1B: ('b', [0])}, lambda x: {0x6B1A: int(x[0x414C] == 1), 0x6B1B: int(x[0x414C] == 2)}, 20, text='[6B1A] [6B1B] fault: the last reset was of kind 1 or 2')
    def ans():
        kp, n_, go = ch(B), ch([0, 0, 1, 3]), ch([0, 1, 1]); e = K.machine({0x2A5E6: 0}); e.stub(0x2A63A, fn=lambda e_: e_.write(0xFFFF6B0A, 1, n_)); R(e, (0x256E, 'h', P(kp)), (0x8CAC, 'b', go), (0x8CFC, 'b', 0), (0x8343, 'b', 1), (0x8336, 'b', 3)); e.call(0x2A46C); w_ = 1 if go and n_ else kp; return g(e, 'b', 0x6B1C)[0] == w_, (go, n_ > 0)
    trial('B22', '[6B1C] fault: a wrong answer of the second chip', 80, ans)
    def wrong():
        a_, b_ = sorted((ri(0, 18), ri(0, 18))); w1, w2 = ri(1, 5), ri(1, 5); p_ = [ri(0, 6) for _ in range(19)]; q_ = [ri(0, 6) for _ in range(19)]; n_, m_ = ch([0, 3, 254]), ch([0, 3, 254]); e = K.machine(); puts(e, *[(0x6AE4 + i, 'b', v_) for i, v_ in enumerate(p_)], *[(0x6AF7 + i, 'b', v_) for i, v_ in enumerate(q_)], (0x6B0A, 'b', n_), (0x6B0B, 'b', m_)); e.call(0x2A63A, regs={4: a_, 5: b_, 6: w1, 7: w2}); i1, i2 = sum(p_[i] >= w2 for i in range(a_, b_ + 1)), sum(q_[i] >= w1 for i in range(a_, b_ + 1)); return g(e, 'b', 0x6B0A, 0x6B0B) == [min(n_ + i1, 255), min(m_ + i2, 255)], i1 > 0
    trial('B23', '[6B0A] questions answered wrong too often, [6B0B] questions answered right often enough (19 pass)', 60, wrong)
    OKS = (0x6ACD, 0x6ACE, 0x6AD0, 0x6AD1, 0x6ACF); BADS = (0x2564, 0x2566, 0x256A, 0x256E, 0x2568)
    K.fuzz('B24', 0x2A6A0, {0x2570: kept(0, 1), **{a_: ('h', [P(0)] * 5 + [P(1)]) for a_ in BADS}, **{a_: ('b', [1] * 6 + [0]) for a_ in OKS}}, lambda x: {0x6B1D: 1 if P(1) in [x[a_] for a_ in BADS] else 0 if all(x[a_] == 1 for a_ in OKS) else int(x[0x2570] == P(1))}, 150, text='[6B1D] P060A in working memory: 1 = one of the five tests failed')
    def cat():
        o_ = f32(u(50, 900)); e = K.machine(); R(e, (0x67EE, 'h', ch([0, 200])), (0x6624, 'f', f32(u(500, 5000))), (0x61FC, 'f', f32(u(0, 300))), (0x6B4C, 'f', f32(u(0, 200))), (0x6B64, 'f', o_), (0x6BB1, 'b', ch([0, 0, 1])), (0x6BB2, 'b', ch([0, 0, 1])), (0x6B90, 'f', f32(u(0, 900)))); e.call(0x2ACD4); a_, b_ = g(e, 'b', 0x6BB1, 0x6BB2); cst = not a_ and not b_; x_, sm, old = g(e, 'f', 0x6B38, 0x6B4C, 0x6B88); return near(x_, C(0xC4F18) if cst else tab(0xAB4E0, sm), 1e-3) and old == o_, cst
    trial('B25', '[6B38] what the catalyst estimate adds to the smoothed value [6B4C]: a fixed number at low flow, else a table; [6B88] the smoothed value seven passes ago', 200, cat)
    N1 = {0x584D2: 0, 0x582D2: 0, 0x2F8EA: 1}
    cp('B26', 0x2B334, ((0x6C25, 0x65C0),), '[6C25] neutral switch of the last pass', stubs=N1)
    def same(fn, a_, b_, pre): 
        def one(): e = K.machine(); R(e, *[(p_, k_, ch(q_)) for p_, k_, q_ in pre]); e.call(fn); x_, y_ = g(e, 'b', a_, b_); return x_ == y_, y_
        return one
    trial('B27', '[6C26] exhaust heat check done [6BE8], of the last pass', 80, same(0x2B7C0, 0x6C26, 0x6BE8, ((0x6C26, 'b', B), (0xB71C, 'b', B), (0x6BE7, 'b', B), (0x67EC, 'h', [0, 3000]), (0x6898, 'f', [760.]), (0x6354, 'f', [20.]))))
    K.fuzz('B28', 0x2B940, {0x6BE6: ('b', [0, 1, 1]), 0x7FBC: ('f', [0., 0., 5.]), 0x6C29: ('b', [0, 0, 1]), 0x6624: ('f', (600., 2200.)), 0x895C: ('f', [900., 1400.]), 0x6C14: ('f', [0., 3., 200.]), 0x6350: ('f', [20.])}, lambda x: (lambda n: {0x6C14: ('f', float(n)), 0x6BD4: ('f', n * 32.)})(x[0x6C14] + 1 if x[0x6BE6] and x[0x7FBC] <= 0 and not x[0x6C29] and x[0x6624] < f32(x[0x895C] + C(0xD2B60) + C(0xC5650)) else 0), 200, text='[6C14] passes of the cold idle check with no cold-start retard and low rpm, [6BD4] the same in ms')
    trial('B29', '[6C2B] cold idle check failed [6BEB], of the last pass', 80, same(0x2B940, 0x6C2B, 0x6BEB, ((0x6C2B, 'b', B), (0xB71C, 'b', B), (0x6BE6, 'b', B), (0x6350, 'f', [20.]))))
    trial('B30', '[6C2D] cold-start timing check failed [6BEC], of the last pass', 80, same(0x2BB10, 0x6C2D, 0x6BEC, ((0x6C2D, 'b', B), (0xB71C, 'b', B), (0x6BE5, 'b', B), (0x6350, 'f', [20.]))))
    K.fuzz('B31', 0x2BF00, {0x8CFC: ('b', B), 0x6C44: ('b', [0, 1, 2, 3]), 0x8CAB: ('b', B), 0x8C9C: ('h', [0, 430])}, lambda x: {0x6C44: 3 if x[0x8CFC] == 1 else max(x[0x6C44] - 1, 0)}, 30, text='[6C44] calls left after a restart command of the second chip')
    K.fuzz('B32', 0x2BF54, {0x307C: kept(0, 0, 1), 0x6C45: ('b', [1, 1, 0]), 0x6ACA: ('b', [0, 0, 1]), 0x65A2: ('b', [1, 1, 0]), 0x6C40: n16(c(0xC4852))}, lambda x: {0x6C47: 1 if x[0x6C45] == 1 and not x[0x6ACA] and x[0x65A2] == 1 and x[0x6C40] >= c(0xC4852) else int(x[0x307C] == P(1))}, 100, text='[6C47] P0606 in working memory')
    cp('B33', 0x2C0BC, ((0x6C54, 0x8E98),), '[6C54] key state of the last pass', stubs={0x2C116: 0})
    K.fuzz('B34', 0x2D128, {0x71F9: ('b', B), 0x71EA: ('b', [5, 6, 7]), 0x71F0: ('b', [0, 2, 2, 3]), 0x71F1: ('b', [0, 2, 2, 3]), 0x71F7: ('b', [0, 1])}, lambda x: {0x71F7: 1 if (x[0x71F9] == 1 and x[0x71EA] > 6) or 3 in (x[0x71F0], x[0x71F1]) else 0 if x[0x71F0] == x[0x71F1] == 2 else x[0x71F7]}, 100, text='[71F7] 1 = the last save of the misfire learning failed')
    K.fuzz('B35', 0x2D31E, {0x71ED: ('b', B), 0x7234: ('b', B)}, lambda x: {0x71ED: int(x[0x71ED] == 1 or x[0x7234] == 1)}, 15, stubs={0x7C6A4: 0}, text='[71ED] 1 = the misfire learning was set back because a new VIN came')
    K.fuzz('B36', 0x2D33C, {0x71EC: ('b', B), 0x71ED: ('b', B), 0x71EE: ('b', B)}, lambda x: {0x71EC: 1}, 15, stubs={0x7C6A4: 0}, text='[71EC] 1 = the saved misfire learning has been checked in this power-on')
    def odo():
        v = {0x8E98: ch([0, 1, 1]), 0x71FC: ch(B), 0x71FD: ch([0, 1, 1]), 0x71FE: ch([0, 1, 2, 3]), 0x71FF: ch([0, 0, 1]), 0x7200: ch(B), 0x7201: ch([0, 253, 254]), 0x7202: ch([0, 7, 255]), 0x6C48: ch([0, 51, 50])}; bt = ch([5., 12., 12.]); e = K.machine({0xDCE4: 0, 0x6884: ch(B), 0x6B5A: 0, 0x67DC: 0, 0x6828: 0}); puts(e, *[(a_, 'b', q_) for a_, q_ in v.items()], (0x4130, 'f', bt)); e.call(0x2D554)
        bg = v[0x71FD] == 1 or (v[0x8E98] and not v[0x71FC]); go = v[0x8E98] and bg and bt >= 6 and v[0x6C48] in (0, 51) and v[0x71FE] < 3 and v[0x7201] < 254; dn = g(e, 'b', 0x71FF)[0]
        return g(e, 'b', 0x71FC, 0x7200, 0x7202) == [v[0x8E98], 1 if dn == 1 else v[0x7200], (v[0x7202] + 1) & 255 if go else v[0x7202]], (bool(go), dn)
    trial('B37', 'distance save: [71FC] key state of the last pass, [7200] key-off was told it is over, [7202] looks at the memory chip', 300, odo)
    cp('B38', 0x2D9B8, ((0x7232, 0x8E98),), '[7232] key state of the last pass', stubs={0xDCE4: 0, 0x5AE18: 0})
    K.fuzz('B39', 0x2DF98, {0x7233: ('b', B), 0x7224: ('b', [5, 6, 7]), 0x722A: ('b', [0, 2, 3]), 0x7231: ('b', B)}, lambda x: {0x7231: 1 if (x[0x7233] == 1 and x[0x7224] > 6) or x[0x722A] == 3 else 0 if x[0x722A] == 2 else x[0x7231]}, 60, text='[7231] 1 = the last save of the permanent codes failed')
    K.fuzz('B40', 0x275E4, {0x6254: ('b', B), 0x6A46: CN8}, lambda x: {0x6A46: sat8(x[0x6A46]) if x[0x6254] else 0}, 20, text='[6A46] passes with the plate closed')
    K.fuzz('B41', 0x2760C, {0x7448: ('b', B), 0x7453: ('b', B), 0x6A47: CN8}, lambda x: {0x6A47: 0 if x[0x7448] == 1 and x[0x7453] == 1 else sat8(x[0x6A47])}, 30, text='[6A47] passes since closed loop was last active')
    K.done()
