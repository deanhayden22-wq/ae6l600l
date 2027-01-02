#!/usr/bin/env python3
"""Item 839 (plan row 639): last values, table results, flags and counts of 0x060200..0x06EFFF: cruise map decision, tumble valves, cam control, and self-test of the front sensor, air flow meter, pedal, brake contacts, air pump, vapour valve and crank sensor.
   python3 scripts/trace/emu_cruise_cam_self_test_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(839); M.K = K; B = [0, 1]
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
    random.seed(839)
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
    SP = ('f', (0., 200.)); RPM = ('f', (0., 7000.)); CNT = ('h', [0, 1, 9, 65535]); CN8 = ('b', [0, 1, 9, 255]); TC = ('f', (-35., 110.)); LD = ('f', (0., 3.)); BAT = ('f', (8., 15.)); MF = ('f', (0., 440.)); DEG = ('f', (-12., 32.)); LA = ('f', (.76, 1.9)); ANY = ('f', (-9., 9.))
    INT = {0x317C: 0, 0x3190: 0}; cp = copies; z = lambda *a: {x_: 0 for x_ in a}; CAM = F(0x62E4C)
    # --- A: cruise map decision, tumble valves, cams
    K.fuzz('A1', 0x6032A, {0x9092: ('b', B), 0x65C0: ('b', B), 0x9090: CNT}, lambda x: {0x9092: x[0x65C0], 0x9090: ('h', sat(x[0x9090]) if x[0x9092] == x[0x65C0] else 0)}, 25, text='[9092] neutral switch of the last pass')
    K.fuzz('A2', 0x6048E, {0x9088: ANY, 0x9080: ('f', [-1., 0., .5, 2.])}, lambda x: {0x908C: ('f', x[0x9088])}, 15, stubs=z(0xD118), text='[908C] cruise output: the value handed to the driver')
    SUB = z(0x298D8, 0x298E8, 0x2995C, 0x297C0, 0x297A0, 0x2F8EA, 0x608EE, 0x60912, 0x609DA, 0x60AC4, 0x611EC, 0x60E50, 0x60ECC, 0x610E6, 0x61120, 0x6114E, 0x60C04, 0x613C0, 0x61294, 0x6089C)
    cp('A3a', 0x60568, ((0x90E4, 0x6364), (0x90E8, 0x6624), (0x90EC, 0x65FC), (0x90F0, 0x63C4)), 'inputs of the cruise map decision: [90E4] intake air, [90E8] rpm, [90EC] speed, [90F0] airflow', kind='f', vals=(0., 900.), stubs=SUB)
    cp('A3b', 0x60568, ((0x9112, 0x65BD), (0x9113, 0x65C0), (0x9114, 0x85D7)), 'inputs of the decision: [9112] ignition, [9113] neutral, [9114] pedal released', stubs=SUB)
    K.fuzz('A4', 0x606A6, {0x65BD: ('b', B), 0x9122: CN8, 0x9108: ('h', [0, 1, 22, 23, 24]), 0x90BD: ('b', [0])}, lambda x: {0x9122: 0 if x[0x65BD] else sat8(x[0x9122]), 0x9108: ('h', 0 if x[0x9108] + 1 >= c(0xD8A66) else x[0x9108] + 1)}, 50, stubs=z(0x298D8, 0x298E8, 0x2995C), text='[9122] passes with the ignition off, [9108] divider: every 24th pass runs the slow timers')
    K.fuzz('A5', 0x6081C, {0x6350: TC, 0x65C0: ('b', B)}, lambda x: {0x9108: ('h', 65535), 0x9119: x[0x65C0]}, 10, stubs=z(0x61468, 0x61428), text='[9108] 65535 at the start, [9119] neutral at the start')
    K.fuzz('A6', 0x6089C, {0x90E0: TC, 0x4130: BAT, 0x90BA: ('b', B), 0x9098: ('f', [7.]), 0x9094: ('f', (0., 75.)), 0x90BB: ('b', B)}, lambda x: {0x9098: ('f', 7. if x[0x90BA] else tab2(0xAF6BC, x[0x90E0], x[0x4130]))}, 40, stubs=z(0x133D8), text='[9098] factor of the tumble valve motor duty by coolant and battery')
    K.fuzz('A7', 0x60C04, {0x6458: ('f', (-5., 90.)), 0x645C: ('f', (-5., 90.)), 0x90BE: ('b', B), 0x90BD: ('b', [1]), 0x9112: ('b', [1]), 0x90AC: ('h', [3, 600]), 0x90AE: ('h', [3, 600]), 0x90B6: ('h', [0]), **{a_: ('b', [0]) for a_ in (0x910A, 0x910B, 0x910C, 0x90C5, 0x90C6, 0x90C7)}, 0x90E8: RPM}, lambda x: {0x90CC: ('f', tab(0xAF61C, min(x[0x6458], x[0x645C]))), 0x90D0: ('f', tab(0xAF608, max(x[0x6458], x[0x645C]))), 0x90AC: ('h', 0 if x[0x90BE] else x[0x90AC]), 0x90AE: ('h', x[0x90AE] if x[0x90BE] else 0)}, 60, text='[90CC] duty that holds the valves open, [90D0] closed, by valve position; [90AC] passes of the opening travel, [90AE] of the closing travel: each 0 while the other way is wanted')
    K.fuzz('A8', 0x60E50, {0x9119: ('b', B), 0x9113: ('b', B), 0x90C4: ('b', B), 0x90B0: CNT}, lambda x: {0x9119: x[0x9113]}, 20, stubs={0x22CF4: 1}, text='[9119] neutral switch of the last pass')
    TAB = lambda x: (0xAF658, 0xAF66C) if x[0x5DB5] == 2 else (0xAF680, 0xAF694) if x[0x5DB5] == 3 or (x[0x5DB5] != 1 and x[0x5DB8]) else (0xAF630, 0xAF644)
    def dec(x): s_, c_ = (tab(r_, x[0x90E8]) for r_ in TAB(x)); return {0x90F4: ('f', s_), 0x90F8: ('f', c_), 0x90FC: ('f', tab(0xAF6A8, x[0x90EC])), 0x9116: 1 if x[0x85E4] < s_ else 0 if x[0x85E4] >= c_ else x[0x9116], 0x9117: 1 if x[0x90F0] < C(0xD9B34) else 0 if x[0x90F0] >= C(0xD9B38) else x[0x9117]}
    K.fuzz('A9', 0x60ECC, {0x5DB5: ('b', [0, 1, 2, 3]), 0x5DB8: ('b', B), 0x90E8: RPM, 0x90EC: SP, 0x90F0: ('f', [20., 46., 60.]), 0x85E4: ('f', (0., 400.)), 0x9116: ('b', B), 0x9117: ('b', B), 0x90E4: TC, 0x90E0: TC}, dec, 200, stubs=z(0x22F92), text='torque request under [90F4] (by rpm) allows the Cruise maps, [90F8] or more ends them, airflow under 45 and from 50 g/s the same; [90FC] intake air limit, -40 C at every speed')
    def dwell():
        v = dict(t=ch([0, 1, 1]), a=ch([0, 1, 1]), m=ch([0, 1, 1])); n_ = ch([0, 5]); e = K.machine({0x22F92: 0}); rp = f32(u(1000, 2500)); s_ = tab(0xAF630, rp); R(e, (0x5DB5, 'b', 1), (0x90E8, 'f', rp), (0x85E4, 'f', s_ * (.5 if v['t'] else 2.) + (0 if v['t'] else 50)), (0x90F0, 'f', 20. if v['a'] else 90.), (0x90E4, 'f', 20.), (0x90E0, 'f', 90. if v['m'] else -45.), (0x90C3, 'b', 1), (0x90B2, 'h', n_), (0x90EC, 'f', 80.), (0x9118, 'b', 0), (0x5E96, 'b', 0)); e.call(0x60ECC)
        ok_ = s_ > 0 and all(v.values()); return g(e, 'h', 0x90B2) == [n_ + 1 if ok_ else 0], ok_
    trial('A10', 'the wait [90B2] counts only while torque, airflow and coolant all allow the Cruise maps', 120, dwell)
    cp('A11', 0x61120, ((0x911A, 0x90C4),), '[911A] cruise flag of the last pass')
    K.fuzz('A12', 0x61428, {0x90C1: ('b', B), 0x9104: ('h', [7]), 0x9106: ('h', [7]), 0x90AC: ('h', [8]), 0x90AE: ('h', [8])}, lambda x: {0x9104: ('h', 0 if x[0x90C1] else 7), 0x9106: ('h', 7 if x[0x90C1] else 0), 0x90AC: ('h', 0 if x[0x90C1] else 8), 0x90AE: ('h', 8 if x[0x90C1] else 0)}, 12, text='start: the travel count of the first direction and its copy [9104] / [9106] are 0')
    K.fuzz('A13', 0x61522, {0x6350: TC}, lambda x: {0x912C: ('f', x[0x6350])}, 20, stubs=z(0x616F0, 0x61652), text='[912C] coolant as the cam control uses it')
    K.fuzz('A14', 0x61626, {0x6350: around(50.), 0x913A: ('b', B), 0x9130: CNT}, lambda x: {0x9130: ('h', sat(x[0x9130]) if x[0x913A] or x[0x6350] >= C(0xD9FA8) else x[0x9130])}, 40, text='[9130] passes since the coolant reached 50 C')
    cp('A15', 0x61DA0, ((0x91BC, 0x8E09), (0x91BD, 0x5BE2), (0x91BE, 0x65BF), (0x91BF, 0x65C0)), 'switches of the last pass: [91BC] fan, [91BD] A/C, [91BE] steering, [91BF] neutral', stubs=INT)
    cp('A16', 0x61FEA, ((0x91D8, 0x91D7),), '[91D8] source of the cam valve duty, last pass', vals=[1, 4, 5, 6], stubs=z(0x2999C, 0x622A0))
    K.fuzz('A17', 0x62116, {0x91C4: ('f', (0., 95.)), 0x91C8: ('f', (0., 95.)), 0x92E0: ('f', (.5, 2.)), 0x92E4: ('f', (.5, 2.)), 0x65C2: ('b', [0, 0, 0, 1]), 0x65BD: ('b', [0, 1, 1, 1]), 0x6455: ('b', [0, 1, 1, 1])}, lambda x: {o_: ('f', cl(x[d_] * x[k_], 0, 100) if x[0x65BD] and x[0x6455] and not x[0x65C2] else 0.) for o_, d_, k_ in ((0x91CC, 0x91C4, 0x92E0), (0x91D0, 0x91C8, 0x92E4))}, 80, stubs={**INT, **z(0x2F8EA, 0x29868, 0x297B0, 0x29AA0, 0xBE74)}, text='[91CC] [91D0] duty sent to cam valve 1 / 2: duty x gain, 0 to 100; 0 without ignition, in a start or without cam signal')
    K.fuzz('A18', 0x621DA, {0x9127: ('b', B), 0x91D4: CNT}, lambda x: {0x91D4: ('h', sat(x[0x91D4]) if x[0x9127] else 0)}, 15, text='[91D4] passes since the cams were dropped')
    def clean(x):
        on_, half, n_, s_ = x[0x91DC], x[0x91DA], x[0x91D9], x[0x91DB]
        end = on_ == 1 and half and n_ >= rb(0xD8A35) and s_ + 1 >= 5; return {0x91DC: 0 if end else on_}
    K.fuzz('A19', 0x62310, {0x91DC: ('b', B), 0x91DA: ('b', B), 0x91D9: ('b', [0, 2, 3, 4]), 0x91DB: ('b', [0, 3, 4, 5])}, clean, 80, stubs=z(0x616E4), text='[91DC] 1 = the cleaning strokes of the cam valves run; 0 after the fifth')
    def fb():
        on_ = ch([0, 1, 1]); er = [f32(u(-15, 15)), f32(ch([.2, u(-15, 15)]))]; rt = [f32(ch([.1, u(-9, 9)])), f32(ch([.1, u(-9, 9)]))]; rp, sp, rel = f32(u(600, 6000)), f32(ch([1., 60.])), ch(B); e = K.machine()
        R(e, (0x6368, 'f', 80.), (0x6354, 'f', 20.), (0x912C, 'f', 85.), (0x6364, 'f', 20.), (0x6624, 'f', rp), (0x67EC, 'h', 60000), (0x9184, 'f', er[0]), (0x9188, 'f', er[1]), (0x919C, 'f', rt[0]), (0x91A0, 'f', rt[1]), (0x85D7, 'b', rel), (0x65FC, 'f', sp), (0x924C, 'f', 15.), (0x9126, 'b', on_), (0x36E8, 'b', 1), (0x91B6, 'b', 1)); e.call(0x623FE)
        act = g(e, 'b', 0x91F9)[0]; co = rel == 1 and sp < C(0xD9EC0)
        w_ = [tab2((r2 if co and abs(q_) <= C(0xD9EBC) else r1), x_, rp) if act and abs(x_) > C(0xD9EB8) else 0. for x_, q_, r1, r2 in ((er[0], rt[0], 0xAF830, 0xAF84C), (er[1], rt[1], 0xAF868, 0xAF884))]
        got = g(e, 'f', 0x91E8, 0x91EC, 0x91F0, 0x91F4, 0x91E0, 0x91E4); return act == on_ and all(near(a_, b_, 1e-3) for a_, b_ in zip(got, w_ + [0., 0.] + w_)), (act, co)
    trial('A20', 'duty from the cam error: [91E8] cam 1, [91EC] cam 2 by error and rpm, 0 within half a degree; speed-of-error parts [91F0] [91F4] always 0; [91E4] sum for cam 2', 300, fb)
    for i_, (fn_, d_, r_, k_) in enumerate(((0x627D8, 0x91FC, 0xAF830, 0x9210), (0x627F2, 0x9200, 0xAF84C, 0x920C), (0x62840, 0x9204, 0xAF868, 0x9210), (0x6285A, 0x9208, 0xAF884, 0x920C))):
        def part(fn_=fn_, d_=d_, r_=r_, k_=k_): x_, y_ = f32(u(-15, 15)), f32(u(0, 7000)); e = K.machine(); R(e, (k_, 'f', 1.)); e.call(fn_, fregs={4: x_, 5: y_}); w_ = tab2(r_, x_, y_); return near(g(e, 'f', d_)[0], w_) and near(e.fr(0), w_), w_ > 0
        trial('A21' + 'abcd'[i_], '[%04X] cam %d: duty from the error table%s, before the coolant factor' % (d_, 1 + i_ // 2, ', pedal released and slow' if i_ % 2 else ''), 40, part)
    for i_, (fn_, d_) in enumerate(((0x6280C, 0x921C), (0x62874, 0x9224))): K.fuzz('A22' + 'ab'[i_], fn_, {0x9214: ('f', [1.])}, lambda x, d_=d_: {d_: ('f', 0.)}, 20, fregs={4: ('f', (-9., 9.)), 5: ('f', (-9., 9.)), 6: ('f', (0., 7000.))}, text='[%04X] cam %d: speed-of-error part, 0 in every cell' % (d_, i_ + 1))
    K.fuzz('A23', 0x62A8E, {0x8E38: TC, 0x65C2: ('b', B)}, lambda x: {0x9274: ('f', 0.), 0x927A: x[0x65C2]}, 20, text='[9274] engine air that ends the cam hold after a hot stop: 0, [927A] start request of the last pass')
    def lagx(x): a_, b_ = x[0x9244], x[0x9248]; p_, q_ = lag(a_, x[0x9230], C(0xD9EE0), CAM), lag(b_, x[0x9234], C(0xD9EE4), CAM); return {0x9250: ('f', a_), 0x9254: ('f', b_), 0x9234: ('f', q_), 0x9238: ('f', lag(p_, x[0x9238], C(0xD9EE8), CAM)), 0x923C: ('f', lag(q_, x[0x923C], C(0xD9EE8), CAM))}
    K.fuzz('A24', 0x62BB8, {a_: DEG for a_ in (0x9244, 0x9248, 0x9230, 0x9234, 0x9238, 0x923C)}, lagx, 60, text='[9250] [9254] cam target after the scale 1.0, [9234] the one of cam 2 in use, [9238] [923C] smoothed by 0.97')
    K.fuzz('A25', 0x62B10, {a_: DEG for a_ in (0x9234, 0x9238, 0x923C)}, lambda x: {a_: ('f', 0.) for a_ in (0x9234, 0x9238, 0x923C)}, 6, text='cam targets 0 at the start')
    def maps(x):
        o_ = {0x925C: ('f', min(x[0x8E38], x[0x6364])), 0x9260: ('f', 1.)}
        if x[0x9258] == 1 or x[0x9259] == 1: return {**o_, 0x924C: ('f', 0.)}
        a_, b_, w_ = tab2(0xAF8D8, x[0x63F8], x[0x6624]), tab2(0xAF8F4, x[0x63F8], x[0x6624]), x[0x90A8]; return {**o_, 0x9264: ('f', a_), 0x9268: ('f', b_), 0x926C: ('f', 0.), 0x9270: ('f', 0.), 0x924C: ('f', max((1 - w_) * a_ + w_ * b_, 0.))}
    K.fuzz('A26', 0x62C42, {0x8E38: TC, 0x6364: TC, 0x63F8: LD, 0x6624: RPM, 0x90A8: ('f', [0., .3, 1.]), 0x9258: ('b', [0, 0, 0, 1]), 0x9259: ('b', [0, 0, 0, 1]), 0x85D7: ('b', [0]), 0x912C: TC, 0x6350: TC}, maps, 120, stubs=z(0x297B0, 0x297C0, 0x62BB8), text='cam target: [9264] Cruise map and [9268] Non-Cruise map mixed by [90A8], [9260] coolant factor 1.0, [926C] x [9270] extra part 0; [924C] the target; [925C] the colder of coolant at start and intake air')
    K.fuzz('A27', 0x62F08, {0x9238: DEG, 0x923C: DEG, 0x91F9: ('b', [0])}, lambda x: {0x9298: ('f', x[0x9238]), 0x929C: ('f', x[0x923C])}, 20, text='[9298] [929C] smoothed cam target of the last pass')
    def pt(x):
        hit = x[0x91F9] == 1 and abs(x[0x9188]) > 5 and abs(x[0x92C0]) > 5; return {0x92D0: ('f', 1. if hit else 9.), 0x92D4: ('f', 1. if hit else 9.)}
    K.fuzz('A28', 0x631FC, {0x9188: DEG, 0x92C0: DEG, 0x91F9: ('b', B), 0x92D0: ('f', [9.]), 0x92D4: ('f', [9.]), 0x6624: RPM, 0x912C: TC}, pt, 80, text='[92D0] rpm factor and [92D4] coolant factor of the quick duty of cam 2: 1.0 in every cell')
    def split(x):
        n_, o_ = x[0x9188], x[0x92DC]; turn = (o_ > 0 and n_ <= 0) or (o_ < 0 and n_ >= 0)
        if turn: return {0x92C8: ('f', 0.)}
        v_ = lag(n_, x[0x92C8], C(0xD9F70), F(0x633D8)); v_ = cl(v_, n_, 0.) if n_ < 0 else cl(v_, 0., n_); return {0x92C8: ('f', v_), 0x92C0: ('f', f32(n_ - v_))}
    K.fuzz('A29', 0x63312, {0x9188: DEG, 0x92DC: DEG, 0x92C8: DEG}, split, 100, text='[92C8] slow part of the error of cam 2: smoothed, between 0 and the error, 0 when the error changes sign')
    def gain(x):
        q_ = [x[0x92E0], x[0x92E4]]; o_ = {}
        if x[0x91CC] and x[0x91D0]:
            for i_, (r_, e_, d_) in enumerate(((0xAF808, 0x92F8, 0x92E8), (0xAF7F4, 0x92FC, 0x92EC))): s_ = tab(r_, x[e_]); o_[d_] = ('f', s_); q_[i_] += s_ if x[e_] > 0 else -s_ if x[e_] < 0 else 0
        return {**o_, 0x92E0: ('f', cl(q_[0], 0., 16.)), 0x92E4: ('f', cl(q_[1], 0., 16.))}
    K.fuzz('A30', 0x633F8, {0x92F8: ('f', (-.8, .8)), 0x92FC: ('f', (-.8, .8)), 0x91F8: CN8, 0x92E0: ('f', (.5, 2.)), 0x92E4: ('f', (.5, 2.)), 0x91CC: ('f', [0., 40.]), 0x91D0: ('f', [0., 40.])}, gain, 100, text='[92E0] [92E4] gain of cam valve 1 / 2: each pass a step [92E8] / [92EC] up with too little current, down with too much; 0 to 16')
    K.fuzz('A31', 0x634F2, {a_: ('f', (0., 1.5)) for a_ in (0x643C, 0x6448, 0x92F0, 0x92F4, 0x9300, 0x9304)}, lambda x: {d_: ('f', lag(x[s_], x[d_], C(0xD9F88), F(0x635E8))) for d_, s_ in ((0x92F0, 0x643C), (0x92F4, 0x6448))}, 40, text='[92F0] [92F4] smoothed measured current of cam valve 1 / 2')
    K.fuzz('A32', 0x63550, {0x91C4: ('f', (0., 100.)), 0x91C8: ('f', (0., 100.))}, lambda x: {**{a_: ('f', tab(0xAF81C, x[0x91C4])) for a_ in (0x9308, 0x9300)}, **{a_: ('f', tab(0xAF81C, x[0x91C8])) for a_ in (0x930C, 0x9304)}, 0x9310: ('f', x[0x91C8])}, 40, text='[9300] [9304] current expected at this duty, [9308] [930C] the same before an offset of 0, [9310] the duty looked up last')
    # --- B: self test
    F1 = ((0x933C, 0x43FC), (0x9340, 0x7904), (0x9344, 0x40C8), (0x9348, 0x7D68), (0x934C, 0x78B8), (0x9350, 0x77DC))
    cp('B1a', 0x6665E, F1, 'stuck front sensor test, inputs: [9340] fuel trim of the target, [9344] sensor resistance, [9348] purge part, [934C] rear target, [9350] target part', kind='f', vals=(0., 9.), stubs=z(0x584D2, 0x582D2))
    cp('B1b', 0x6665E, ((0x9354, 0x7449), (0x9355, 0x7464)), '[9354] closed loop state, [9355] firings after a fuel cut', stubs=z(0x584D2, 0x582D2))
    ONE = (0x9360, 0x9364, 0x9368, 0x936C, 0x9370, 0x9374, 0x9378, 0x938C, 0x93A4, 0x93C8, 0x93CC, 0x93D0, 0x93D8, 0x94EC, 0x94F0, 0x94F4, 0x9500)
    K.fuzz('B2', 0x67034, {0x77C8: LA, 0x6544: LA, 0x69F0: ANY, 0x69F4: ANY, 0x63F8: LD, 0x6350: TC}, lambda x: {**{a_: ('f', 1.) for a_ in ONE}, 0x94FC: ('f', x[0x77C8]), 0x9466: ('h', 65535), 0x9468: ('h', 65535), 0x94C0: ('f', x[0x69F4]), 0x94E4: 255, 0x94E5: 255, 0x94E6: 255, 0x9508: ('f', x[0x6544])}, 15, text='start values of the front sensor test: lambdas 1.0, levels and sample counters "none yet"')
    K.fuzz('B3', 0x67136, {a_: ('f', [7.]) for a_ in (0x93A8, 0x93AC)}, lambda x: {**{a_: ('f', 0.) for a_ in (0x93A8, 0x93AC)}, 0x9486: ('h', 0)}, 4, stubs=z(0x6B258), text='reset of the test: [93A8] [93AC] sums and [9486] timer 0')
    RUN = z(0x699AC, 0x69A56, 0x69B10, 0x69B9C, 0x69C80, 0x69D38, 0x69EDE, 0x6A0B0, 0x6A2E0, 0x6A568, 0x68096, 0x67B38, 0x680C0, 0x6819E, 0x68304, 0x685C0, 0x6867A, 0x68844, 0x688A6, 0x68972, 0x68C62, 0x68CAC, 0x68D92, 0x68E7E, 0x68F62, 0x6A61C, 0x582AC)
    cp('B4a', 0x67A00, ((0x94F8, 0x77C8), (0x94FC, 0x77C8), (0x9500, 0x93D0), (0x9504, 0x6544), (0x9508, 0x6544), (0x950C, 0x76DC), (0x9510, 0x76D8)), 'inputs of the front sensor test: [94F8] lambda target, [94FC] last pass, [9500] fast lambda of the last pass, [9504] front lambda, [9508] last pass, [950C] [9510] the two values of the closed loop model', kind='f', vals=(.5, 2.), stubs={**INT, **RUN})
    cp('B4b', 0x67A00, ((0x953E, 0x94B4), (0x953F, 0x94B3)), '[953E] side of the sensor in the last pass', stubs={**INT, **RUN})
    for w_ in B:
        K.fuzz('B5' + 'ab'[w_], 0x67B38, {0x94D0: CNT, 0x6350: TC, 0x6624: RPM}, lambda x, w_=w_: {0x94D0: ('h', 0 if w_ else sat(x[0x94D0]))}, 15, stubs={0x3AB20: w_, 0x582AC: 0, 0x67D18: 0}, text='[94D0] passes without fuel cut, for the front sensor delay test; 375 are needed')
        K.fuzz('B6' + 'ab'[w_], 0x68304, {0x94D6: CNT, 0x69F0: ANY, 0x6624: RPM}, lambda x, w_=w_: {0x94D6: ('h', 0 if w_ else sat(x[0x94D6]))}, 15, stubs={0x3AB20: w_, 0x582AC: 0, 0x6847E: 0}, text='[94D6] passes without fuel cut, for the slow sensor test; 375 are needed')
    K.fuzz('B7', 0x686A0, {0x94E4: n8(64)}, lambda x: {0x94E4: 1 if x[0x94E4] >= 64 else x[0x94E4] + 1}, 20, stubs=z(0x686CA), text='[94E4] calls since the last sample of slow movement, 64')
    K.fuzz('B8', 0x68722, {0x94E5: n8(16)}, lambda x: {0x94E5: 1 if x[0x94E5] >= 16 else x[0x94E5] + 1}, 20, stubs=z(0x6874C), text='[94E5] calls since the last sharpness sample, 16')
    K.fuzz('B9', 0x686CA, {0x94EC: LA, 0x9364: LA}, lambda x: {0x94EC: ('f', x[0x9364])}, 15, regs={4: 0x97590}, text='[94EC] slow lambda at the last sample')
    K.fuzz('B10', 0x6874C, {0x94F0: LA, 0x94F4: LA, 0x9368: LA}, lambda x: {0x94F0: ('f', x[0x9368]), 0x94F4: ('f', x[0x94F0])}, 15, regs={4: 0x97590}, text='[94F0] [94F4] lambda one and two samples ago')
    def avg(x):
        L_ = x[0x653C]; t_ = F(0x68268); q_ = lambda v_: ('f', cl(v_, .75, 2.)); m_ = cl(lag(L_, x[0x938C], .5, t_), .75, 2.); n_ = x[0x945C] + 1; s_ = x[0x9390] + m_
        return {0x938C: ('f', m_), 0x9364: ('f', lag(L_, x[0x9364], C(0xC5158), t_)), 0x9368: ('f', lag(L_, x[0x9368], 1., t_)), 0x9360: q_(s_ / n_) if n_ >= 15 else q_(x[0x9360])}
    K.fuzz('B11', 0x680C0, {0x653C: LA, 0x938C: LA, 0x9364: LA, 0x9368: LA, 0x9360: LA, 0x9390: ('f', (14., 15.5)), 0x945C: ('h', [3, 13, 14])}, avg, 80, text='[938C] front lambda smoothed by half, [9360] its mean over 15 calls, [9364] smoothed by a tenth, [9368] not smoothed')
    def ext(x, m, s_, lo, hi, step, extra):
        v_, side = x[m], x[s_]; new = (1 if v_ - x[lo] > step else 0) if not side else (0 if x[hi] - v_ > step else 1); o_ = {lo: x[lo], hi: x[hi], **{a_: x[a_] for a_ in extra}}
        if not new: o_[lo] = v_ if side else min(v_, x[lo])
        else: o_[hi] = max(v_, x[hi]) if side else v_
        if extra and new != side: o_[extra[0] if new else extra[1]] = v_
        return {**{a_: ('f', q_) for a_, q_ in o_.items()}, s_: new}
    K.fuzz('B12', 0x6819E, {a_: LA for a_ in (0x9360, 0x936C, 0x9370, 0x9374, 0x9378)} | {0x94AC: ('b', B)}, lambda x: ext(x, 0x9360, 0x94AC, 0x936C, 0x9374, C(0xC5160), (0x9370, 0x9378)), 120, text='mean lambda: [936C] lowest while it falls, [9374] highest while it rises, [9370] where it last began to rise, [9378] to fall')
    K.fuzz('B13', 0x68CAC, {a_: LA for a_ in (0x93C8, 0x93CC, 0x93D0)} | {0x94AF: ('b', B)}, lambda x: ext(x, 0x93D0, 0x94AF, 0x93C8, 0x93CC, C(0xC5198), ()), 120, text='fast lambda: [93C8] lowest while it falls, [93CC] highest while it rises')
    K.fuzz('B14', 0x68844, {0x654C: LA, 0x93A4: LA}, lambda x: {0x93A4: ('f', x[0x654C])}, 20, text='[93A4] front lambda for the level test, not smoothed')
    K.fuzz('B15', 0x68C62, {0x654C: LA, 0x93D0: LA}, lambda x: {0x93D0: ('f', x[0x654C])}, 20, text='[93D0] front lambda for the swing test, not smoothed')
    def levels():
        la = f32(u(.8, 1.5)); o_ = [ri(30000, 34000) for _ in range(3)]; on_ = ch(B); same = ch(B); e = K.machine(); R(e, (0x93A4, 'f', la), (0x9462, 'h', 0), (0x94AA, 'b', on_)); e.call(0x688A6); now = g(e, 'h', 0x9462)[0]
        old = now if same else now - 9; R(e, (0x9462, 'h', old), *[(a_, 'h', q_) for a_, q_ in zip((0x9464, 0x9466, 0x9468), o_)]); e.steps = 0; e.call(0x688A6)
        return g(e, 'h', 0x9466, 0x9468) == (o_[1:] if same else o_[:2]), same
    trial('B16', '[9466] [9468] the two stored lambda levels before the newest [9464]; they move on when the level changes', 60, levels)
    def dwl():
        n_ = [32800, 32760, 32800] if ch(B) else [32760, 32800, 32760]; a_, b_ = ch([0., 40.]), ch([0., 90.]); t_ = ri(3, 30); e = K.machine({0x582AC: 0}); R(e, *[(q_, 'h', v_) for q_, v_ in zip((0x9464, 0x9466, 0x9468), n_)], (0x952A - 2, 'h', n_[1]), (0x946C, 'h', 200), (0x946A, 'h', 200), (0x946C, 'h', t_), (0x93A8, 'f', a_), (0x93AC, 'f', b_), (0x946E, 'h', 1), (0x9470, 'h', 1)); e.call(0x68972); rich = n_[1] < n_[0]; c1, c2 = g(e, 'h', 0x946E, 0x9470); d1, d2 = (round(v_ - o_, 2) for v_, o_ in zip(g(e, 'f', 0x93A8, 0x93AC), (a_, b_)))
        return (c1, c2) == ((2, 1) if rich else (1, 2)) and (d1, d2) == (((t_ + 1) * 8., 0.) if rich else (0., (t_ + 1) * 8.)), rich
    trial('B17', '[93A8] ms the sensor stood still at all rich turns, [93AC] at all lean turns', 40, dwl)
    def tgt():
        a_, b_ = f32(u(.8, 1.2)), f32(u(.8, 1.2)); on_ = ch(B); fl = ch(B); e = K.machine(); R(e, (0x94F8, 'f', a_), (0x93D8, 'f', b_), (0x94AA, 'b', on_), (0x94AE, 'b', fl), (0x93D0, 'f', 1.), (0x94FC, 'f', a_), (0x9500, 'f', 1.)); e.call(0x68D92); mk = g(e, 'b', 0x94AE)[0]; return near(g(e, 'f', 0x93D8)[0], b_ if mk == 1 else a_), 'x' if near(a_, b_) else on_
    trial('B18', '[93D8] lambda target before its last move', 40, tgt)
    for w_ in B:
        def half(w_=w_):
            l_ = f32(u(.8, 1.3)); o_ = [f32(u(.8, 1.3)) for _ in range(6)]; s0, s1 = ch(B), ch(B); A_ = (0x93F4, 0x93F8, 0x93FC, 0x9400, 0x9404, 0x9408); e = K.machine(); R(e, (0x94B1, 'b', w_), (0x9504, 'f', l_), (0x953E, 'b', s0), (0x94B4, 'b', s1), *[(a_, 'f', q_) for a_, q_ in zip(A_, o_)]); e.call(0x69B9C); mn, mx, pm, mn2, pn, mx2 = o_
            if not w_: w = [l_, l_, pm, l_, pn, l_]
            elif s0 == s1: w = [min(mn, l_), max(mx, l_), pm, min(mn2, l_), pn, max(mx2, l_)]
            elif s1: w = [l_, l_, mx, mn2, pn, mx2]
            else: w = [mn, mx, pm, l_, mn2, l_]
            return all(near(p_, q_) for p_, q_ in zip(g(e, 'f', *A_), w)), (s0, s1)
        trial('B19' + 'ab'[w_], 'swing test ' + ('on' if w_ else 'off') + ': [93F4] lowest and [93F8] highest lambda since the sensor last turned lean-to-target, [93FC] highest of the swing before; [9400] [9408] [9404] the same from the other turn', 80, half)
    def last():
        v_ = f32(u(.8, 1.3)); e = K.machine(); R(e, (0x9408, 'f', v_), (0x94B1, 'b', ch(B))); e.call(0x6A0B0); return near(g(e, 'f', 0x9518)[0], v_), v_ > 1
    trial('B20', '[9518] highest lambda [9408] of the last pass', 20, last)
    K.fuzz('B21', 0x699AC, {0x9486: ('h', [0, 1, 50]), 0x94B1: ('b', [1])}, lambda x: {0x9486: ('h', max(x[0x9486] - 1, 0))}, 15, text='[9486] passes left of the wait after a step of the closed loop; both waits are 0')
    K.fuzz('B22', 0x69158, {0x69F4: ANY, 0x94C0: ANY, 0x65FC: ('f', [10., 35., 60.]), 0x94E7: ('b', B), 0x94DA: CNT, 0x935C: ('f', [.5, 99., 101.]), 0x94E0: CNT}, lambda x: {0x94C0: ('f', x[0x69F4]), 0x94DA: ('h', sat(x[0x94DA]) if x[0x65FC] >= 40 or (x[0x65FC] >= 30 and x[0x94E7]) else 0), 0x94E0: ('h', sat(x[0x94E0]) if x[0x935C] < 100 else 0)}, 60, stubs=z(0x693EC), text='[94C0] vapour flow of the last pass, [94DA] passes fast enough for the swing test (40 km/h), [94E0] passes with a steady load (limit 100: always)')
    K.fuzz('B23', 0x69812, {0x94E6: n8(4)}, lambda x: {0x94E6: 1 if x[0x94E6] >= 4 else x[0x94E6] + 1}, 20, text='[94E6] passes since load was last compared, 4')
    def mafc():
        hi = ch(B); rp = f32(u(2600, 5000) if hi else u(700, 1400)); ok_ = ch(B); ad = ri(20000, 50000) if hi == ok_ or (hi and ok_) else ri(1000, 19000); ad = (ri(19661, 50000) if ok_ else ri(1000, 19660)) if hi else (ri(1000, 32767) if ok_ else ri(32768, 60000)); n_ = ch([0, 77, 78, 300]); e = K.machine(); R(e, (0x6624, 'f', rp), (0x62DC, 'f', 30. if hi else 2.), (0x620C, 'f', 900. if hi else 250.), (0x4042, 'h', ad), (0x9554, 'b', 1), (0x9555, 'b', 0), (0x9557, 'b', 0), (0x9560, 'h', n_), (0x9562, 'h', n_)); e.call(0x6BE98); bad = not ok_ and n_ >= 78
        return g(e, 'b', 0x9555, 0x9557) == [int(hi and bad), int(not hi and bad)], (hi, bad)
    trial('B24', '[9555] air flow meter read too little at 2500 rpm with an open plate for 78 passes, [9557] too much near idle (P0101)', 200, mafc)
    K.fuzz('B25', 0x6C2A8, {0x5C14: ('f', (0., 100.))}, lambda x: {0x9564: ('f', x[0x5C14])}, 15, stubs=z(0x582D2, 0x584C8), text='[9564] front heater duty, for P0134')
    K.fuzz('B26', 0x6C488, {0x64C4: ('f', (0., 80.)), 0x21F4: ('f', (0., 20.))}, lambda x: {0x957C: ('f', max(x[0x64C4] - x[0x21F4], 0.))}, 20, text='[957C] pedal opening of the second sensor, never under 0')
    def ped():
        d_, n_ = ch([0., 1., 12.]), ch([0, 13, 14, 300]); e = K.machine(); op = ch([0., 20., 60.]); R(e, (0x64A0, 'f', 30. + d_), (0x64A4, 'f', 30.), (0x64C0, 'f', 30. + d_), (0x64C4, 'f', 30.), (0x21E4, 'f', 0.), (0x21EC, 'f', 0.), (0x21FC, 'b', 0), (0x21FE, 'b', 0), (0x957C, 'f', op), (0x9584, 'b', 1), (0x9582, 'h', n_), (0x958C, 'b', 0)); e.call(0x6C4A2); bad = d_ > 5
        return (not bad or g(e, 'h', 0x9582) == [sat(n_)]) and g(e, 'b', 0x958C) == [int(bad and n_ + 1 >= 15)], (bad, n_ + 1 >= 15)
    trial('B27', '[9582] passes the two pedal sensors disagree, 15 store P2138; [958C] spare copy of that flag', 100, ped)
    for i_, (fn_, r_, d_, lim, sp) in enumerate(((0x6C790, 1, 0x9592, 0xC480C, 0), (0x6C80A, 2, 0x9596, 0xC4810, 0), (0x6C9B8, 1, 0x959E, 0xC4814, 0x95A6), (0x6CA32, 2, 0x95A2, 0xC4818, 0))):
        for w_ in (r_, 0):
            K.fuzz('B28' + 'abcd'[i_] + str(w_), fn_, {0x8CAA: ('b', [1]), 0x233C: ('b', [0]), d_: n16(c(lim)), d_ - 2: ('h', [0]), **({sp: ('b', [0])} if sp else {})}, lambda x, d_=d_, w_=w_, lim=lim, sp=sp: {d_: ('h', sat(x[d_]) if w_ else x[d_]), **({sp: int(bool(w_) and sat(x[d_]) >= c(lim))} if sp else {})}, 15, stubs={0x5900: w_}, text='[%04X] passes pedal sensor %d is too %s, %d store the code%s' % (d_, 1 + i_ // 2, 'low' if i_ % 2 else 'high', c(lim), '; [95A6] spare copy of the flag' if sp else ''))
    def brk():
        a0, b0, a1, b1 = (ch(B) for _ in range(4)); f_ = {a_: ch(B) for a_ in (0x95CF, 0x95D0, 0x95D3, 0x95D4)}; e = K.machine(z(0x6D07E)); R(e, (0x5FC4, 'b', a1), (0x5FC5, 'b', b1), (0x95CB, 'b', a0), (0x95CC, 'b', b0), (0x95C5, 'b', ch(B)), *[(a_, 'b', v_) for a_, v_ in f_.items()]); e.call(0x6CE8A); up_ = lambda o, n, old: (1 if not o else 0) if n else old; dn_ = lambda o, n, old: (1 if o else 0) if not n else old
        return g(e, 'b', 0x95CF, 0x95D0, 0x95D3, 0x95D4, 0x95CB, 0x95CC) == [up_(a0, a1, f_[0x95CF]), up_(b0, b1, f_[0x95D0]), dn_(a0, a1, f_[0x95D3]), dn_(b0, b1, f_[0x95D4]), a1, b1], (a0, a1)
    trial('B29', 'brake contacts: [95CF] [95D0] just switched on, [95D3] [95D4] just switched off, [95CB] [95CC] state of the last pass', 300, brk)
    def brs():
        bad = ch([0, 1]); n_ = ch([7, 0]); e = K.machine(z(0x6D07E)); R(e, (0x95C5, 'b', 1), (0x95C0, 'b', 8 if bad else n_), (0x95CA, 'b', 0), (0x65FC, 'f', 20.)); e.call(0x6CE8A); return g(e, 'b', 0x95CA) == [bad], bad
    trial('B30', '[95CA] spare copy of the kept brake contact flag [24A4]', 20, brs)
    cp('B31', 0x6D27A, ((0x95E8, 0x5E40),), '[95E8] network fault state of this pass (U0073)', stubs={0x582D2: 0, **OFF})
    for w_ in B: K.fuzz('B32' + 'ab'[w_], 0x6D95C, {0x6624: RPM, 0x63C4: ('f', [1., 3., 300., 410.]), 0x63F8: LD, 0x9622: CNT, 0x9624: CNT}, lambda x, w_=w_: {0x9622: ('h', sat(x[0x9622]) if 2 <= x[0x63C4] <= 400 else 0), 0x9624: ('h', 0 if w_ else sat(x[0x9624]))}, 30, stubs={0x584C8: 1, 0x3AB20: w_, 0x582D2: 1}, text='[9622] passes with air flow from 2 to 400 g/s, [9624] passes without fuel cut, for the air valve test')
    K.fuzz('B33', 0x6DA9E, {0x9610: VOLT, 0x9614: VOLT, 0x9630: ('b', B)}, lambda x: {0x9614: ('f', x[0x9610]), 0x9630: 1}, 15, text='[9614] pressure sensor volts of the last sample, [9630] 1 = a first sample was taken')
    def win():
        ok_, n_ = ch([0, 1, 1]), ch([0, 20, 61, 62, 63]); p_, lo, hi = (f32(u(500, 1100)) for _ in range(3)); e = K.machine(); R(e, (0x6898, 'f', p_), (0x960B, 'b', ok_), (0x9626, 'h', n_), (0x9618, 'f', hi), (0x961C, 'f', lo)); e.call(0x6DBC6); return near(g(e, 'f', 0x961C)[0], min(p_, lo) if ok_ and n_ + 1 < c(0xC4A48) else p_), (ok_, n_ + 1 >= 63)
    trial('B34', '[961C] lowest pump line pressure of this window; starts again every 63 passes', 100, win)
    K.fuzz('B35', 0x6DD20, {0x960D: ('b', B), 0x960B: ('b', [0]), 0x960A: ('b', [0])}, lambda x: {0x960D: 0}, 8, stubs=OFF, text='[960D] 1 = a good air valve result waits (clears P1410); the routine takes it')
    cp('B36', 0x6DE82, ((0x9632, 0x8E46),), '[9632] air pump state of the last pass, for the start pressure')
    cp('B37', 0x6DEB2, ((0x9631, 0x8E46),), '[9631] air pump state of the last pass, for the stop test', stubs=OFF)
    def stuck():
        w_ = ri(0, 4); n_ = ch([5, c(0xC222E) - 1, c(0xC222E), 65535]); e = K.machine(); src = (0x5FC2, 0x5FC3, 0x5FC1, 0x5FD6, 0x5FD5); R(e, (0x9634, 'b', 1), (0x9642, 'b', 0), *[(a_, 'b', int(i_ == w_)) for i_, a_ in enumerate(src)], (0x9636 + 2 * w_, 'h', n_)); e.call(0x6E2C6); hit = n_ >= c(0xC222E); return g(e, 'b', 0x9642) == [int(hit)] and (not hit or g(e, 'h', 0x24E4) == [P(1)]), hit
    trial('B38', '[9642] spare copy of the kept flag [24E4]: a cruise button stuck', 60, stuck)
    cp('B39', 0x6E5CC, ((0x964D, 0x97F8), (0x964E, 0x97F8)), '[964D] driver chip state of the vapour valve line now, [964E] last pass', stubs=z(0x6E5F2, 0x6E632, 0x6E67E, 0x6E6AC, 0x6E6EE))
    cp('B40', 0x6E8E0, ((0x969C, 0x65BF), (0x969D, 0x65C0)), '[969C] power steering and [969D] neutral switch of the last pass', stubs=z(0x584C8))
    for w_ in B: K.fuzz('B41' + 'ab'[w_], 0x6EFE4, {0x96A2: ('b', B)}, lambda x, w_=w_: {0x96A2: 1, **({0x96A0: w_} if x[0x96A2] else {})}, 8, stubs={0x584BE: 0, 0x582D2: 0, 0x7CDC: w_, **OFF}, text='[96A2] 1 = the first look for crank pulses is over')
    K.done()
