#!/usr/bin/env python3
"""Item 836 (plan row 636): table results, copies, flags and counts of 0x018000..0x01FFFF: cruise control, throttle sensors, coolant, intake air, fuel level, load limit.
   python3 scripts/trace/emu_cruise_sensor_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(836); M.K = K; B = [0, 1]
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
    random.seed(836)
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
    SPD, ERR = ('f', (0., 200.)), ('f', (-20., 20.)); cl = lambda v, a_, b_: min(max(v, a_), b_)
    W = lambda a_: int.from_bytes(K.rom[a_:a_ + 2], 'big')
    def copies(sec, fn, pairs, text, kind='b', vals=None, **kw): K.fuzz(sec, fn, {s_: (kind, vals or B) for _, s_ in pairs}, lambda x: {d_: (kind, x[s_]) for d_, s_ in pairs}, 40, text=text, **kw)
    # --- A: cruise control: speed, buttons, lamps, faults
    K.fuzz('A1', 0x18348, {a_: ('f', (1., 9.)) for a_ in range(0x5F64, 0x5F78, 4)}, lambda x: {a_: ('f', 0.) for a_ in x}, 10, regs={4: 0, 5: 0}, text='[5F64] to [5F74] the five speeds of the brake unit: 0 when its message is lost')
    K.fuzz('A2', 0x1846A, {0x5F64: SPD, 0x5F70: SPD, 0x5F74: SPD, 0x5F03: ('b', B)}, lambda x: {d_: ('f', x[s_] * C(0xC1598 if x[0x5F03] == 1 else 0xC159C)) for d_, s_ in ((0x5FA0, 0x5F64), (0x5FAC, 0x5F70), (0x5FB0, 0x5F74))}, 40, text='[5FA0] [5FAC] [5FB0] the same speeds, x 1.039 with [5F03] = 1')
    K.fuzz('A3', 0x1871E, {0x4484: ('h', (0, 31)), 0x5FEC: ('h', [0, 9, 65535])}, lambda x: {0x5FEC: ('h', sat(x[0x5FEC]) if x[0x4484] & 16 else 0)}, 60, stubs={0x317C: 0, 0x3190: 0}, text='[5FEC] passes the button line reads a valid value')
    K.fuzz('A4', 0x187B0, {0x5FC1: ('b', B), 0x5FDA: ('h', [0, 5, 65535])}, lambda x: {0x5FDA: ('h', sat(x[0x5FDA]) if x[0x5FC1] == 1 else 0)}, 30, text='[5FDA] passes the main switch is pressed')
    K.fuzz('A5', 0x187F0, {0x6155: ('b', B), 0x6157: ('b', B), 0x5FF7: ('b', B), 0x5FF8: ('b', B), 0x5FDE: ('h', [0, 9, 65535])}, lambda x: {0x5FF7: x[0x6155], 0x5FF8: x[0x6157], 0x5FDE: ('h', 0 if x[0x6157] == 1 and not x[0x5FF8] else sat(x[0x5FDE]))}, 80, text='[5FDE] passes since a resume request; [5FF7] [5FF8] cruise active and resume request in the last pass')
    copies('A6', 0x188A8, ((0x5FF3, 0x5FC9), (0x5FF4, 0x61C0)), '[5FF3] main switch and [5FF4] refused for a code, in the last pass')
    K.fuzz('A7', 0x1895A, {0x5FC2: ('b', B), 0x5FD5: ('b', B), 0x5FE0: ('h', [0, 9, 65535]), 0x5FEA: ('h', [0, 9, 65535])}, lambda x: {0x5FE0: ('h', sat(x[0x5FE0]) if x[0x5FC2] == 1 else 0), 0x5FEA: ('h', sat(x[0x5FEA]) if x[0x5FD5] == 1 else 0)}, 60, text='[5FE0] passes the set button and [5FEA] the distance button is pressed')
    copies('A8', 0x18C5E, ((0x5FF9, 0x5FD7),), '[5FF9] distance button of the last pass')
    def speed():
        n = ch([3, 65535, 3, 0, 1]); ok_, lost, unit, scl = ch([1, 1, 0]), ch([0, 0, 1]), ch(B), ch(B); base = u(30, 150); hist = [f32(base + u(-2, 2)) for _ in range(20)]; raw, rpm, o64, o54 = f32(base + u(-2, 2)), f32(u(800, 9000)), f32(u(1500, 8000)), f32(u(-3, 3)); e = K.machine({0x297A0: 0}); [K.put(e, 0x5FFC + 4 * i, 'f', hist[i]) for i in range(20)]
        [K.put(e, *x_) for x_ in ((0x606A, 'h', n), (0x5F58, 'b', lost), (0x5F96, 'b', ok_), (0x5F00, 'b', unit), (0x5F03, 'b', scl), (0x5FA0, 'f', raw), (0x5FA4, 'f', raw), (0x5FA8, 'f', raw), (0x6624, 'f', rpm), (0x6064, 'f', o64), (0x6054, 'f', o54), (0x6050, 'f', -7.), (0x605C, 'f', -7.), (0x6155, 'b', 0))]; e.call(0x18DC0); k_ = sat(n); k_ = 0 if k_ >= 4 else k_; q = K.get(e, 0x606A, 'h'); r_ = g(e, 'f', 0x605C, 0x6064, 0x6050, 0x6054)
        if k_: return q == k_ and r_ == [-7., o64, -7., o54], 'skip'
        good = ok_ and not lost; v = (raw * (C(0xC2240) if not scl else C(0xC2244)) if unit else raw) if good else 0.; now = K.get(e, 0x5FFC, 'f'); d = now - hist[7]; d = 0. if now < C(0xC2248) or now >= C(0xC224C) or C(0xC2250) <= d < C(0xC2254) else d
        return q == 0 and near(r_[0], v, .01) and near(r_[1], cl(lag(rpm, o64, C(0xC2260), lng(0x19054)), C(0xC2264), C(0xC2268)), .1) and near(r_[2], cl(d, -128., 128.), .01) and near(r_[3], lag(r_[2], o54, C(0xC2258), lng(0x19074)), .001), good
    trial('A9', 'every 4th pass: [605C] road speed before smoothing, 0 without the brake unit; [6064] rpm smoothed, 1500 to 8000; [6050] speed change over 8 of these, [6054] the same smoothed; [606A] passes 0 to 3', 400, speed)
    K.fuzz('A35', 0x18DC0, {0x606A: ('h', [3]), 0x5F58: ('h', [P(0), P(0), P(1)]), 0x5F96: ('b', [1, 1, 0]), 0x5FA0: ('f', [50., 59., 61., 39.]), 0x5FA4: ('f', [48.]), 0x5FA8: ('f', [52.]), 0x606C: ('b', [0, 5, 28, 29, 255])}, lambda x: {0x606C: 0 if x[0x5F58] == P(0) and x[0x5F96] and abs(x[0x5FA0] - 50) < C(0xC225C) else min(x[0x606C] + 1, 255)}, 150, text='[606C] looks in a row with the road speed 10 km/h or more away from the mean of two wheel speeds, or not to be had')
    K.fuzz('A10', 0x18FFE, {0x606A: ('h', [0, 3])}, lambda x: {0x606A: ('h', 65535)}, 5, text='[606A] 65535 at the start, so the first pass runs')
    SUB = {a_: 0 for a_ in (0x19566, 0x19460, 0x196E6, 0x19720, 0x1991A, 0x19D28, 0x1962C, 0x19D3E)}
    def sched(x):
        on, was = x[0x6155], x[0x6129]; go = on == 1 and not was; f_ = lambda n, t_: max((t_ if go or not n else n) - 1, 0)
        return {0x6114: ('h', f_(x[0x6114], W(0xC21DA))), 0x6116: ('h', f_(x[0x6116], W(0xC21DE))), 0x6129: on, 0x6122: ('h', sat(x[0x6122]) if tab(0xAAB40, x[0x6624]) > x[0x6898] - x[0x620C] else 0)}
    K.fuzz('A11', 0x1912E, {0x6155: ('b', B), 0x6129: ('b', B), 0x6114: ('h', [0, 1, 9]), 0x6116: ('h', [0, 1, 9]), 0x6122: ('h', [0, 9, 65535]), 0x6624: ('f', (800., 6000.)), 0x6898: ('f', [760.]), 0x620C: ('f', [300., 700., 720., 900.])}, sched, 150, stubs=SUB, text='[6114] [6116] passes to the next run of the two halves, 16; [6122] passes with manifold pressure within 50 mmHg of outside; [6129] cruise active in the last pass')
    K.fuzz('A12', 0x193F0, {0x6155: ('b', B), 0x64F5: ('b', B), 0x612B: ('b', B), 0x6120: ('h', [0, 9, 65535]), 0x6118: ('h', [5])}, lambda x: {0x612A: x[0x6155], 0x612B: x[0x64F5], 0x6120: ('h', 0 if not x[0x64F5] and x[0x612B] == 1 else sat(x[0x6120]))}, 60, stubs={0x19D7A: 0, 0x19F12: 0, 0x19F8E: 0}, text='[6120] passes since the pedal was pressed; [612A] [612B] cruise active and pedal released in the last pass')
    K.fuzz('A13', 0x19460, {0x6054: ('f', (-3., 3.)), 0x6060: ERR, 0x6155: ('b', [0])}, lambda x: {0x60F0: ('f', tab2(0xAACD0, x[0x6054], x[0x6060]))}, 40, stubs={0xBDCB6: 0, 0xBDBCC: 0}, text='[60F0] climbing factor from its table')
    K.fuzz('A14', 0x1962C, {0x6060: ERR, 0x5FFC: SPD, 0x6155: ('b', B), 0x61B0: SPD}, lambda x: {0x60C4: ('f', tab(0xAAB18, x[0x6060])), 0x60F8: ('f', tab(0xAAAF0, x[0x5FFC])), 0x60FC: ('f', tab(0xAAB04, x[0x5FFC])), 0x60CC: ('f', tab(0xAAB2C, x[0x5FFC]))}, 60, text='[60C4] base of the direct part by speed error, [60CC] its factor by speed, [60F8] [60FC] errors between which it is 0')
    def jump():
        sp, tg, ac, was, on, gr = f32(u(40, 130)), 0., f32(ch([-2., -.5, 0., .5, 2.])), ch(B), ch([1, 1, 0]), ri(0, 7); tg = f32(sp + ch([-12., -5., -1., 0., 1., 5., 12.])); t_, a_, b_ = f32(ch([0., 50., 90.])), f32(ch([0., 50., 90.])), f32(ch([0., 50., 90.])); e = K.machine(); [K.put(e, *x_) for x_ in ((0x5FFC, 'f', sp), (0x61B0, 'f', tg), (0x6054, 'f', ac), (0x6129, 'b', was), (0x6155, 'b', on), (0x5FC0, 'b', gr), (0x6094, 'f', t_), (0x60BC, 'f', a_), (0x6080, 'f', b_), (0x6098, 'f', -777.))]; e.call(0x19720)
        gf, dn, up = C(0xC267C + 4 * (cl(gr, 1, 6) - 1)), tab2(0xAAD40, sp, ac), tab2(0xAAD5C, sp, ac); r_ = g(e, 'f', 0x60D8, 0x60DC, 0x6098); d = tg - sp; q = 0.
        if on and t_ - b_ > C(0xC22A0): q = up * gf if d > C(0xC2298) else C(0xC22B0) * gf if -d > C(0xC229C) else 0.
        if on and not was and t_ - a_ > C(0xC2294): q = dn * gf if d >= C(0xC22A4) else C(0xC22AC) * gf if -d >= C(0xC22A8) else q
        return near(r_[0], dn, .01) and near(r_[1], up, .01) and near(r_[2], q, .01), q > 0
    trial('A15', '[60D8] [60DC] power steps by speed and speed change; [6098] the step in use: [60DC] x gear factor when the target is over 1 km/h higher and the torque base rose by more than 8, else 0', 500, jump)
    K.fuzz('A16', 0x1991A, {0x6054: ('f', (-3., 3.)), 0x6060: ERR, 0x5FFC: SPD, 0x620C: ('f', (200., 1500.)), 0x6155: ('b', [0])}, lambda x: {0x60F4: ('f', tab2(0xAAD78, x[0x6054], x[0x6060])), 0x6110: ('f', tab(0xAAB68, x[0x5FFC])), 0x60E0: ('f', tab(0xAAB7C, x[0x6060])), 0x60E8: ('f', tab(0xAAB90, x[0x5FFC])), 0x60EC: ('f', tab(0xAABA4, x[0x620C]))}, 40, stubs={0xBDCB6: 0, 0xBDBCC: 0}, text='the sum part: [60F4] gain by change and error, [60E0] by error, [60E8] by speed, [60EC] by manifold pressure, [6110] band by speed')
    K.fuzz('A17', 0x19D28, {0x6898: ('f', (450., 780.))}, lambda x: {0x60B4: ('f', tab(0xAABB8, x[0x6898]))}, 15, text='[60B4] factor by outside pressure: 1.0 everywhere')
    K.fuzz('A18', 0x19F12, {0x60A8: ('f', (1., 90.)), 0x6624: ('f', (800., 6000.))}, lambda x: {0x60A8: ('f', 0.)}, 10, text='[60A8] old pedal output: 0')
    K.fuzz('A19', 0x1A50C, {0x6188: ('h', [0, 1, 2, 3, 65535]), 0x5FFC: SPD}, lambda x: {0x6188: ('h', 0 if sat(x[0x6188]) >= 4 else sat(x[0x6188]))}, 20, stubs={0x297A0: 0}, text='[6188] passes 0 to 3 to the next speed check')
    copies('A20', 0x1A96E, ((0x619A, 0x5FCB),), '[619A] set button of the last pass'); copies('A21', 0x1AA7E, ((0x619B, 0x5FCC),), '[619B] resume button of the last pass')
    copies('A22', 0x1AB1A, ((0x61A4, 0x5FCB), (0x61A5, 0x5FCC)), '[61A4] [61A5] both buttons of the last pass, for the hold'); copies('A23', 0x1AC90, ((0x619C, 0x5FC3), (0x619D, 0x5FC2)), '[619C] [619D] both raw inputs of the last pass')
    copies('A24', 0x1ACCE, ((0x619E, 0x5FCB),), '[619E] set button of the last pass, for a tap'); copies('A25', 0x1AD2C, ((0x619F, 0x5FCC),), '[619F] resume button, for a tap'); copies('A26', 0x1AD7E, ((0x61A0, 0x5FCB),), '[61A0] set button, for a hold')
    copies('A27', 0x1ADDC, ((0x61A1, 0x5FCC), (0x61A2, 0x6154), (0x61A3, 0x5F46)), '[61A1] resume button, [61A2] pedal over cruise, [61A3] distance unit in use, in the last pass')
    copies('A28', 0x1AF24, ((0x61A6, 0x6154), (0x61A7, 0x615F), (0x61A8, 0x6161), (0x61A9, 0x6158), (0x61AA, 0x6169), (0x61AD, 0x5F46)), '[61A6] to [61AA] [61AD] states of the last pass for the set speed')
    def rep(): n, sp = ch([0, 5, 14, 15, 16, 40]), f32(u(40, 140)); e = K.machine(); [K.put(e, *x_) for x_ in ((0x6155, 'b', 1), (0x6158, 'b', 1), (0x61A9, 'b', 1), (0x618E, 'h', n), (0x5FFC, 'f', sp), (0x6178, 'f', -7.))]; e.call(0xBDBCC, regs={4: 0xFFFF20CC}, fregs={4: 90.}); e.steps = 0; e.call(0xBDBCC, regs={4: 0xFFFF20C4}, fregs={4: 90.}); e.steps = 0; e.call(0x1AF24); return near(K.get(e, 0x6178, 'f'), tab(0xAAC40, sp) if n >= W(0xC2202) else -7.), n >= W(0xC2202)
    trial('A29', '[6178] how much the set speed goes up each 15 passes while resume is held, by speed', 60, rep)
    def ramp(): w_, o_, st = f32(u(40, 140)), f32(u(40, 140)), f32(u(.01, 20)); e = K.machine(); K.put(e, 0x61B0, 'f', -7.); e.call(0x1BA18, fregs={4: w_, 5: o_, 6: st}); return near(K.get(e, 0x61B0, 'f'), max(o_ - st, w_), .01), o_ - st > w_
    trial('A30', '[61B0] target speed: goes to the set speed in steps', 40, ramp)
    K.fuzz('A31', 0x1BAB0, {0x65A9: ('b', B), 0x61BE: ('h', [0, 9, 65535]), 0x5FC7: ('b', B), 0x61BC: ('b', B), 0x61BA: ('h', [0, 9, 123, 124, 200]), 0x61B9: ('b', B)}, lambda x: {0x61BE: ('h', sat(x[0x61BE]) if x[0x65A9] == 1 else 0), 0x61BA: ('h', x[0x61BA] if x[0x5FC7] != 1 or x[0x65A9] != 1 else 0 if x[0x61BC] != 1 or sat(x[0x61BA]) >= W(0xC2212) else sat(x[0x61BA]))}, 120, stubs={0x2F8EA: 0}, text='[61BE] passes with [65A9] on; [61BA] passes since the CRUISE lamp last changed while it blinks')
    def unit(x): bad = not x[0x5F95] or x[0x5EE3] == 1 or x[0x5E97] == 2 or x[0x5EE2] == 1 or (x[0x5F00] == 1 and x[0x5F45] == 1); return {0x61C6: ('h', sat(x[0x61C6]) if bad else 0), 0x61C4: int(bad and sat(x[0x61C6]) >= W(0xC2216))}
    K.fuzz('A32', 0x1BC4C, {0x5F95: ('b', [0, 1, 1, 1]), 0x5EE3: ('b', [0, 0, 1]), 0x5E97: ('b', [0, 0, 2]), 0x5EE2: ('b', [0, 0, 1]), 0x5F00: ('b', B), 0x5F45: ('b', B), 0x61C6: ('h', [0, 9, 123, 124, 65535]), 0x8C98: ('h', [1000])}, unit, 200, text='[61C6] passes another control unit cruise control needs is missing or reports a fault; 125 = [61C4]')
    LAST = ((0x61D6, 0x5FC9), (0x61D7, 0x6155), (0x61D8, 0x5FC9), (0x61D9, 0x5FC7), (0x61DA, 0x615D), (0x61DB, 0x615E), (0x61DC, 0x61C4), (0x61DE, 0x8E98)); copies('A33', 0x1C006, LAST, '[61D6] to [61DE] start values of the states the cruise-off reason looks at')
    copies('A34', 0x1BD34, LAST[:1] + LAST[1:2] + LAST[3:] + ((0x61DD, 0x5FCA),), 'the same cells every pass: states of the last pass; [61DD] main state')
    # --- B: pressure, throttle sensors, coolant, intake air, fuel level, load
    K.fuzz('B1', 0x1D0E0, {0x42FC: ('f', (200., 1900.))}, lambda x: {a_: ('f', x[0x42FC]) for a_ in (0x61F8, 0x6204, 0x6208)}, 10, text='[61F8] manifold pressure of the last 4 ms pass, [6204] highest and [6208] lowest: start values')
    K.fuzz('B2', 0x1D114, {0x65F6: ('b', B), 0x42FC: ('f', (200., 1900.)), 0x6204: ('f', [7.]), 0x6208: ('f', [7.])}, lambda x: {a_: ('f', x[0x42FC] if x[0x65F6] == 1 else 7.) for a_ in (0x6204, 0x6208)}, 30, text='engine stopped: [6204] [6208] follow the sensor')
    K.fuzz('B3', 0x1D700, {0x4024: ('h', (0, 65535)), 0x4026: ('h', (0, 65535)), 0x4028: ('h', (0, 65535))}, lambda x: {0x623C: ('h', x[0x4024])}, 15, text='[623C] main throttle sensor word')
    K.fuzz('B4', 0x1DF06, {0x89EB: ('b', [0]), 0x89EC: ('b', [0]), 0x8CA3: ('b', B), 0x626C: ('h', [0, 9, 65535])}, lambda x: {0x626C: ('h', sat(x[0x626C]))}, 20, stubs={0x1DEC0: 0}, text='[626C] passes since the throttle zero was last trimmed by the idle air')
    def stop(): a_, b_, n, was, o_, o2 = f32(u(5, 30)), f32(u(5, 30)), ch([0, 3, 9, 10, 65535]), ch([0, 4]), f32(u(5, 30)), f32(u(5, 30)); e = K.machine(); [K.put(e, *x_) for x_ in ((0x6228, 'f', a_), (0x622C, 'f', b_), (0x6278, 'h', n), (0x6280, 'h', was), (0x6270, 'f', o_), (0x6274, 'f', o2))]; e.call(0x1E27A); tl = lng(0x1E358); q = (a_, b_) if not n and was else (o_, o2) if n >= 10 else (lag(a_, o_, C(0xC3320), tl), lag(b_, o2, C(0xC3320), tl)); return near(K.get(e, 0x6274, 'f'), q[1]) and near(K.get(e, 0x6270, 'f'), q[0]) and K.get(e, 0x6280, 'h') == n, (n, bool(was))
    trial('B5', '[6274] second throttle sensor averaged over 10 passes on the stop; [6280] count [6278] of the last pass', 80, stop)
    def store(): v, o_ = ch(B), ch(B); e = K.machine({0x29B10: 2}); [K.put(e, *x_) for x_ in ((0x8CA0, 'b', v), (0x6283, 'b', o_), (0x6284, 'b', 7))]; e.call(0x1E360, regs={4: PTR(e), 5: 0}); return g(e, 'b', 0x6283, 0x6284) == [v, v], v
    def PTR(e): [e.write(0xFFFFBE00 + 4 * i, 4, 0xFFFFBE40 + 16 * i) for i in range(4)]; return 0xFFFFBE00
    trial('B6', '[6283] key state [8CA0] taken over at the start of the pass, [6284] that of the last pass', 20, store)
    copies('B7', 0x1EACA, ((0x6294, 0x212E), (0x6295, 0x2130)), '[6294] [6295] upper-stop learning flags of the last pass', stubs={0x1E79A: 0, 0xBDBCC: 0})
    K.fuzz('B8', 0x1EDD4, {0x627A: ('h', (0, 900))}, lambda x: {0x62CA: ('h', x[0x627A])}, 10, stubs={0x1EF06: 0, 0x1EF78: 0, 0x1F08A: 0, 0x1F20E: 0}, text='[62CA] key-off passes [627A] as this pass uses them')
    K.fuzz('B9', 0x1EFAA, {0x6228: ('f', (0., 80.)), 0x62AA: ('b', B)}, lambda x: {0x62B0: ('f', x[0x6228]), 0x62CF: x[0x62AA]}, 20, text='[62B0] newest of six throttle samples, [62CF] sample window open in the last pass')
    K.fuzz('B10', 0x1F20E, {0x8CA0: ('b', B), 0x62D1: ('b', B)}, lambda x: {0x62CE: x[0x8CA0]}, 15, stubs={0xBDBCC: 0}, regs={4: 0}, text='[62CE] key state of the last pass')
    K.fuzz('B11', 0x1F3D8, {0x44B4: ('f', (0., 5.)), 0x6308: ('f', (0., 5.))}, lambda x: {0x6308: ('f', lag(x[0x44B4], x[0x6308], C(0xC32CC), lng(0x1F648)))}, 20, text='[6308] main throttle sensor, smoothed'); K.fuzz('B12', 0x1F3F6, {0x44B8: ('f', (0., 5.)), 0x630C: ('f', (0., 5.))}, lambda x: {0x630C: ('f', lag(x[0x44B8], x[0x630C], C(0xC32E8), lng(0x1F648)))}, 20, text='[630C] second throttle sensor, smoothed')
    def thr(): a_, b_, c_, d_, p_, q_ = f32(u(0, 80)), f32(u(0, 80)), f32(u(0, 80)), f32(u(0, 80)), ch([0, 0, 1]), ch([0, 0, 1]); e = K.machine({0x29AB0: p_, 0x29AC0: q_}); [K.put(e, *x_) for x_ in ((0x6228, 'f', a_), (0x622C, 'f', b_), (0x6300, 'f', c_), (0x6304, 'f', d_))]; e.call(0x1F416); ok_ = not p_ and not q_; tl = lng(0x1F65C); return near(K.get(e, 0x6300, 'f'), lag(a_, c_, C(0xC32EC), tl) if ok_ else c_) and near(K.get(e, 0x6304, 'f'), lag(b_, d_, C(0xC32F0), tl) if ok_ else d_), ok_
    trial('B13', '[6300] [6304] both throttle sensors, smoothed; held while one has a code', 60, thr)
    K.fuzz('B14', 0x1F492, {0x44B8: ('f', (0., 5.)), 0x20FC: ('f', (0., 3.))}, lambda x: {0x62D8: ('f', max(x[0x44B8] - x[0x20FC], 0.))}, 20, text='[62D8] second throttle sensor above its zero')
    K.fuzz('B15', 0x1F588, {0x62DC: ('f', (0., 84.))}, lambda x: {0x6314: ('f', x[0x62DC])}, 10, text='[6314] newest of nine plate openings')
    K.fuzz('B16', 0x1F5D0, {0x62F8: ('f', (0., 84.)), 0x6338: ('f', (0., 84.)), 0x633C: ('f', (0., 84.))}, lambda x: {0x6338: ('f', x[0x62F8]), 0x633C: ('f', x[0x6338]), 0x6340: ('f', x[0x633C])}, 15, text='[6338] [633C] [6340] plate above idle now, one and two calls ago')
    K.fuzz('B17', 0x1F5F2, {0x62FC: ('f', (0., 84.)), 0x6344: ('f', (0., 84.)), 0x62DC: ('f', (0., 84.)), 0x6624: ('f', (600., 6500.))}, lambda x: {0x6344: ('f', x[0x62FC]), 0x6348: ('f', x[0x6344])}, 15, text='[6344] [6348] plate air flow value one and two calls ago')
    K.fuzz('B18', 0x1F6E0, {0x65C2: ('b', B), 0x6360: ('b', B), 0x65BD: ('b', B), 0x72A1: ('b', [0, 1, 2, 3]), 0x4144: ('f', (-20., 100.)), 0x635C: ('f', [7.]), 0x6358: ('f', [7.])}, lambda x: (lambda go: {0x6360: x[0x65C2], 0x6362: x[0x65BD], 0x635C: ('f', x[0x4144] if go else 7.), 0x6358: ('f', x[0x4144] if go else 7.)})(x[0x65C2] == 1 and not x[0x6360] and x[0x72A1] != 3), 120, stubs={0x297B0: 0, 0xBDBCC: 0}, text='[6358] [635C] coolant when the starter was last asked for; [6360] [6362] start request and ignition of the last pass')
    def bad(): t_ = f32(u(-20, 100)); e = K.machine({0x297B0: 1, 0xBDBCC: 0}); [K.put(e, *x_) for x_ in ((0x65C2, 'b', 1), (0x6360, 'b', 0), (0x72A1, 'b', 0), (0x4144, 'f', t_))]; e.call(0x1F6E0); return near(K.get(e, 0x6358, 'f'), 70.) and near(K.get(e, 0x635C, 'f'), t_), t_ > 40
    trial('B19', 'with a coolant sensor code: [6358] = 70 C, [635C] still the reading', 15, bad)
    K.fuzz('B20', 0x1F870, {0x4144: ('f', (-20., 100.)), 0x65F6: ('b', B)}, lambda x: {0x6358: ('f', x[0x4144]), 0x635C: ('f', x[0x4144]), 0x6363: x[0x65F6]}, 10, text='their start values; [6363] engine stopped in the last pass')
    K.fuzz('B21', 0x1FA16, {0x4060: ('h', (0, 65535)), 0x4128: ('f', (-20., 60.))}, lambda x: {a_: ('f', x[0x4060] * 5 / 65536) for a_ in (0x636C, 0x6370)}, 15, text='[6370] volts of converter channel 30, [636C] the same smoothed: start values')
    def fuel(): o_, l_ = f32(u(5, 400)), f32(u(0, 14)); e = K.machine(); K.put(e, 0x5EC0, 'f', o_); K.put(e, 0x638C, 'f', l_); e.call(0x1FA9C); q = lag(f32(14. * o_ / (o_ + C(0xD8AD4))), l_, W(0xD8A64) / 256., lng(0x1FC58)); return near(K.get(e, 0x638C, 'f'), q, .002) and near(K.get(e, 0x6374, 'f'), tab(0xAF450, q), .05), o_ > 100
    trial('B22', '[638C] fuel sender on a 14 V scale, smoothed', 40, fuel)
    def tank(): now, s_, n, m_, o_ = f32(u(0, 60)), f32(u(0, 3000)), ch([0, 5, 11]), ch([0, 62, 63]), f32(u(0, 60)); e = K.machine({0xBDBCC: 0}); [K.put(e, *x_) for x_ in ((0x6374, 'f', now), (0x67EC, 'h', 60000), (0x65BD, 'b', 1), (0x6398, 'b', 1), (0x6394, 'h', n), (0x6396, 'h', m_), (0x6384, 'f', s_), (0x6380, 'f', o_), (0x6378, 'f', -7.), (0x637C, 'f', -7.))]; e.call(0x1FAFC); sm = n == 11; full = sm and m_ == 63; av = (s_ + now) / 64; return near(K.get(e, 0x6378, 'f'), now if sm else -7.) and near(K.get(e, 0x6380, 'f'), lag(f32(av), o_, C(0xC30F4), lng(0x1FC84)) if full else o_, .02) and K.get(e, 0x6398, 'b') == 1, (sm, full)
    trial('B23', '[6378] last fuel level sample (every 12 passes), [6380] slow mean of the 64-sample means, [6398] ignition of the last pass', 80, tank)
    K.fuzz('B24', 0x1FBFA, {0x6374: ('f', (0., 60.))}, lambda x: {0x6378: ('f', x[0x6374]), 0x6380: ('f', x[0x6374])}, 10, text='both start from the level now')
    K.fuzz('B25', 0x1FD16, {0x43FC: ('f', (0., 1.))}, lambda x: {0x63A0: ('f', x[0x43FC])}, 10, text='[63A0] rear sensor volts'); K.fuzz('B26', 0x1FD20, {0x65F6: ('b', B), 0x7C9D: ('b', B), 0x63AC: ('b', [7])}, lambda x: {0x63AC: x[0x7C9D] if x[0x65F6] == 1 else 7}, 20, text='[63AC] overrun cut on, in the last pass')
    def load():
        r_, t_, p_, m_, st, lo, o_ = f32(u(900, 6500)), f32(u(-20, 60)), f32(u(450, 780)), f32(u(250, 1900)), ch(B), ch([0, 2, 200]), f32(ch([1., 1.2, 1.9])); e = K.machine({0x298C8: 0, 0x2F8EA: 0, 0x614E4: 0, 0x317C: 0, 0x3190: 0}); [K.put(e, *x_) for x_ in ((0x6624, 'f', r_), (0x679C, 'f', r_), (0x6364, 'f', t_), (0x6898, 'f', p_), (0x620C, 'f', m_), (0x6254, 'b', st), (0x6419, 'b', lo), (0x6414, 'f', o_), (0x69F4, 'f', 50.), (0x63E4, 'f', 1.), (0x6420, 'f', 40.), (0x6424, 'f', 41.), (0x67EC, 'h', 60000), (0x6410, 'f', -7.))]; e.call(0x1FE46)
        a_, b_, c_ = tab(0xAAE14, r_), tab(0xAAE28, t_), tab(0xAAE3C, p_); first = lo < rb(0xC302E) and st == 1; v = cl(div(K.get(e, 0x640C, 'f'), K.get(e, 0x6408, 'f')), 1., C(0xC3118)) if first else cl(o_ - C(0xC311C), 1., C(0xC3118))
        return near(K.get(e, 0x6428, 'f'), a_, .002) and near(K.get(e, 0x642C, 'f'), b_, .002) and near(K.get(e, 0x63EC, 'f'), a_ * b_ * c_, .01) and near(K.get(e, 0x63F0, 'f'), tab2(0xAAFE8, t_, K.get(e, 0x63C0, 'f')), .002) and near(K.get(e, 0x6414, 'f'), v, .002) and near(K.get(e, 0x6410, 'f'), v if first else -7., .002), first
    trial('B27', 'engine load: [6428] limit by rpm, [642C] its factor by intake air, [63EC] the limit in use; [63F0] air meter factor by intake air and air flow; [6410] start load over air meter load, [6414] the same running down to 1', 300, load)
    K.done()
