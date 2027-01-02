#!/usr/bin/env python3
"""Item 842 (plan row 642): learned values that survive a stop: throttle, pedal, tumble valves, temperatures, pressures, idle air, scan-tool sums.
   python3 scripts/trace/emu_learned_kept_value_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(842); M.K = K; B = [0, 1]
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
    random.seed(842)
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
    D1 = {0x1DC4A: 0, 0x1E7B6: 0, 0x1D524: 0}; fl = lambda a_, b_: f32(u(a_, b_))
    # --- A: throttle, pedal, tumble valves
    def heat():
        hot = ch(B); s_ = ch([-3., 3.]); o_ = fl(-.8, .8); e = K.machine(D1); R(e, (0x20EC, 'f', o_), (0x5BE3, 'b', 0), (0x8B30, 'f', 0.), (0x8A20, 'b', 1), (0x8998, 'f', s_), (0x8A14, 'f', 0.), (0x8CA3, 'b', 0), (0x6254, 'b', 1), (0x6350, 'f', 201. if hot else fl(-20, 199)), (0x6224, 'h', 400), (0x6226, 'h', 400), (0x6220, 'f', s_)); e.call(0x1D540); return near(g(e, 'f', 0x20EC)[0], o_ + (.01 if s_ > 0 else -.01) if hot else o_), hot
    trial('A1', '[20EC] plate correction from idle air, 0.01 a step: needs coolant of 200 C or more, so it never learns and stays 0', 60, heat)
    def rec():
        c_ = {a_: fl(8, 16) for a_ in (0x210C, 0x2114, 0x211C, 0x2124)}; t_ = {a_: fl(0, 2) for a_ in (0x2104, 0x20EC, 0x2140, 0x2148)}; on, off, unf = ch(B), ch(B), ch(B); o_ = (12., 13.); e = K.machine(D1); R(e, *[(a_, 'f', v_) for a_, v_ in {**c_, **t_}.items()], (0x20F4, 'f', o_[0]), (0x20FC, 'f', o_[1]), (0xA36E, 'b', 1), (0x212C, 'b', 1), (0x212E, 'b', on), (0x2130, 'b', off), (0x366E, 'b', unf), (0x62A8, 'b', 0)); e.call(0x1DC9E); q_ = t_[0x2104] + t_[0x20EC]
        w = (c_[0x210C] + q_ + t_[0x2140], c_[0x2114] + q_ + t_[0x2148]) if on else (c_[0x211C] + q_ + t_[0x2140], c_[0x2124] + q_ + t_[0x2148]) if off and not unf else o_; return all(near(p_, cl(r_, 9.355, 20.645)) for p_, r_ in zip(g(e, 'f', 0x20F4, 0x20FC), w)), (on, off and not unf)
    trial('A2', '[20FC] zero of plate sensor 2 = closed stop [2114] (key-on) or [2124] (key-off) + [2104] + [20EC] + stuck trim [2148]; [20F4] the same for sensor 1 with [2140]', 120, rec)
    def dflt(fn_, w_):
        e = K.machine(); R(e, *[(a_, 'f', 3.) for a_ in w_]); e.call(fn_); return all(near(g(e, 'f', a_)[0], v_) for a_, v_ in w_.items()), ri(0, 1)
    for n_, (fn_, w_, t_) in enumerate(((0x1E0FA, {0x210C: 10.384, 0x2114: 10.384, 0x211C: 10.384, 0x2124: 10.384}, 'closed stops 10.384'), (0x20F32, {0x21AC: 39.9, 0x21B4: 39.9, 0x21BC: 88.6, 0x21C4: 88.6}, 'tumble valve ends 39.9 / 88.6'), (0x21150, {0x21D4: 5.795, 0x21DC: 6.535, 0x21E4: 6.535, 0x21EC: 6.535, 0x21F4: 0.}, 'pedal rest values'), (0x242DE, {0x2224: 40., 0x222C: 40., 0x2234: 50.}, 'coldest temperatures'), (0x25866, {0x2260: 0., 0x2268: -40., 0x2270: 50.}, 'intake air'), (0x6F852, {0x24F8: 0.}, 'key-on pressure sum'), (0x54194, {0x344C: 0., 0x3454: 0.}, 'idle air references'), (0x594A0, {0x364C: 76800., 0x3654: -40.}, 'air pump group'), (0x21E22, {0x2208: 700.}, 'air pump pressure = the sensor now'))):
        def one(fn_=fn_, w_=w_): e = K.machine(); R(e, (0x8E30, 'b', 0), (0x4108, 'f', 700.), *[(a_, 'f', 3.) for a_ in w_]); e.call(fn_); return all(near(g(e, 'f', a_)[0], v_) for a_, v_ in w_.items()), ri(0, 1)
        trial('A3' + 'abcdefghi'[n_], 'after lost memory: ' + t_, 10, one)
    def stuck():
        z1, z2, t1, t2 = fl(9, 12), fl(9, 12), fl(0, 2), fl(0, 2); m_ = fl(-1, 3); p1, p2 = f32(z1 + fl(-1, 3)), f32(z2 + fl(-1, 3)); ok_ = ch(B); e = K.machine(D1); R(e, (0x20F4, 'f', z1), (0x20FC, 'f', z2), (0x2140, 'f', t1), (0x2148, 'f', t2), (0x842C, 'f', m_), (0x6300, 'f', p1), (0x6304, 'f', p2), (0x8CA3, 'b', 0), (0x6288, 'h', 20 if ok_ else 3)); e.call(0x1E9F0)
        w1 = cl(p1 - z1 + .061 + t1, 0., 2.5) if ok_ and p1 + .381 > m_ + z1 else t1; w2 = cl(p2 - z2 + .061 + t2, 0., 2.5) if ok_ and p2 + .381 > m_ + z2 else t2; return near(g(e, 'f', 0x2140)[0], w1) and near(g(e, 'f', 0x2148)[0], w2), (ok_, w1 != t1, w2 != t2)
    trial('A4', '[2140] [2148] stuck trim of plate sensor 1 and 2: added when the motor pushed shut for 12 passes and the plate stopped early; 0 to 2.5', 150, stuck)
    def relax():
        c_, o_ = ch(B), ch(B); v_ = [fl(20, 39), fl(20, 39), fl(89, 120), fl(89, 120)]; e = K.machine(); R(e, *[(a_, 'f', q_) for a_, q_ in zip((0x21AC, 0x21B4, 0x21BC, 0x21C4), v_)], (0x21CE, 'b', c_), (0x21D0, 'b', o_)); e.call(0x20E6A); w = [min(q_ + 1.7, 39.9) if c_ else q_ for q_ in v_[:2]] + [max(q_ - 9.2, 88.6) if o_ else q_ for q_ in v_[2:]]; return all(near(p_, q_) for p_, q_ in zip(g(e, 'f', 0x21AC, 0x21B4, 0x21BC, 0x21C4), w)), (c_, o_)
    trial('A5', '[21B4] [21C4] closed and open end of tumble valve 2: moved 1.7 and 9.2 towards each other at key-on', 60, relax)
    PS = {0x29AE0: 0, 0x29AF0: 0, 0x297A0: 0}
    def ped():
        v_ = [fl(5, 5.79), fl(5.7, 6.5), fl(4, 6.5), fl(4, 6.5), fl(4, 6.5)]; e = K.machine(PS); nw = ch(B); s1, s2 = fl(4, 5), fl(4, 6.5); R(e, *[(a_, 'f', q_) for a_, q_ in zip((0x21D4, 0x21DC, 0x21E4, 0x21EC, 0x21F4), v_)], (0x21FC, 'b', 3), (0x21FE, 'b', 1), (0x65FC, 'f', 60. if nw else 0.), (0x67EC, 'h', 500), (0x4130, 'f', 13.5), (0x6539, 'b', 1 - nw), (0x653A, 'b', 1 - nw), (0x64C0, 'f', s1), (0x6530, 'f', s1), (0x6534, 'h', 20), (0x6490, 'f', s1), (0x6494, 'f', s2), (0x6536, 'b', 1), (0x6537, 'b', 0), (0x64F4, 'b', 1)); e.call(0x21416); got = g(e, 'f', 0x21E4, 0x21EC, 0x21F4)
        m2 = min(s2, v_[3]); w = [v_[2] + .0322, v_[3] + .0322, v_[4]] if nw else [min(s1, v_[2]), m2, min(f32(lag(m2, v_[4], .25, 1 / 256.)), m2)]; w = [min(q_, 6.535) for q_ in w]; return all(near(p_, q_, .002) for p_, q_ in zip(got, w)), nw
    trial('A6', 'pedal: [21E4] [21EC] lowest released reading of sensor 1 and 2, let up 0.0322 once per drive over 30 km/h; [21F4] slow average of it for sensor 2', 120, ped)
    # --- B: temperatures, pressures, air
    def prs():
        pump, n_ = ch(B), ch([10, 90, 91, 500]); x_, o_ = fl(600, 800), fl(600, 800); e = K.machine({0x299F0: 0, 0x2F8EA: 0, 0x317C: 0, 0x3190: 0}); R(e, (0x4108, 'f', x_), (0x2208, 'f', o_), (0x2200, 'f', 750.), (0x8E46, 'b', pump), (0x2F80, 'h', n_), (0x6624, 'f', 900.)); e.call(0x21FE0); on = not pump and n_ >= 91; return near(g(e, 'f', 0x2208)[0], lag(x_, o_, .35, F(0x22090)) if on else o_, .02), on
    trial('B1', '[2208] air pump pressure sensor smoothed with the pump off for 91 passes', 80, prs)
    K.fuzz('B2', 0x22210, {0x4108: ('f', (600., 800.)), 0x2208: ('f', (600., 800.))}, lambda x: {0x2208: ('f', lag(x[0x4108], x[0x2208], .35, F(0x22330)))}, 30, text='[2208] the same once at the start of a run')
    def cold():
        n_, t_, i_ = ch([10, 249, 250, 900]), fl(-20, 90), 0; i_ = f32(t_ + ch([-20, -3, 3, 20])); ig, old = ch(B), ch(B); a_, b_ = fl(-20, 30), fl(-20, 30); k_ = (fl(-20, 30), fl(-20, 30)); e = K.machine(); R(e, (0x67EC, 'h', n_), (0x6350, 'f', t_), (0x6364, 'f', i_), (0x65BD, 'b', ig), (0x6836, 'b', old), (0x682C, 'f', a_), (0x6830, 'f', b_), (0x2224, 'f', k_[0]), (0x222C, 'f', k_[1])); e.call(0x24150)
        soak = n_ < 250 and t_ < 40 and abs(t_ - i_) <= 5; st = soak or (not ig and old == 1); ks = soak or not ig and old == 1; return [near(p_, q_) for p_, q_ in zip(g(e, 'f', 0x2224, 0x222C), (a_, b_) if st else k_)][0], (soak, st)
    trial('B3', '[2224] kept [682C], stored at key-off and while a soaked cold start runs its first 8 s', 200, cold)
    def cold2():
        a_ = fl(-20, 30); e = K.machine(); ig = ch(B); k_ = fl(-20, 30); R(e, (0x67EC, 'h', 900), (0x6350, 'f', 80.), (0x6364, 'f', 30.), (0x65BD, 'b', ig), (0x6836, 'b', 1), (0x682C, 'f', 5.), (0x6830, 'f', a_), (0x2224, 'f', 7.), (0x222C, 'f', k_)); e.call(0x24150); return near(g(e, 'f', 0x222C)[0], k_ if ig else a_), ig
    trial('B4', '[222C] kept [6830], stored at key-off', 30, cold2)
    def keep():
        fl_, es, le = ch(B), ch(B), ch(B); e = K.machine({0x2F8F4: 1}); R(e, (0x8E98, 'b', 0), (0x65F6, 'b', es), (0x6837, 'b', le), (0x65FC, 'f', 0.), (0x6834, 'h', 0), (0x6838, 'b', fl_), (0x682C, 'f', -7.), (0x2234, 'f', 22.)); e.call(0x2423E); st = fl_ and es and not le; return near(g(e, 'f', 0x2234)[0], -7. if st else 22.), bool(st)
    trial('B5', '[2234] coldest temperature of the last real drive: [682C] when the engine stops after 938 passes over 50 km/h', 40, keep)
    K.fuzz('B6', 0x25BA8, {0x65BD: ('b', B), 0x6927: ('b', B), 0x6364: ('f', (-20., 60.)), 0x2268: ('f', (-20., 60.))}, lambda x: {0x2268: ('f', x[0x6364] if not x[0x65BD] and x[0x6927] else x[0x2268])}, 40, text='[2268] intake air at key-off')
    K.fuzz('B7', 0x6F968, {0x42FC: ('f', (600., 800.)), 0x24F8: ('f', (0., 9000.)), 0x2500: ('b', [0, 5, 19, 20]), 0x2502: ('b', B), 0x65AE: ('b', B), 0x8E98: ('b', B), 0x9702: ('b', [1])}, lambda x: {0x24F8: ('f', 0. if x[0x8E98] else x[0x24F8] + x[0x42FC] if not x[0x65AE] and x[0x2500] < 20 and not x[0x2502] else x[0x24F8])}, 120, text='[24F8] sum of up to 20 manifold pressure readings at key-on, before the starter')
    K.fuzz('B8', 0x41DA8, {0x8F04: ('f', (-3., 9.)), 0x85D7: ('b', B), 0x3204: ('f', [1.])}, lambda x: {0x3204: ('f', cl(x[0x8F04], 0., 5.)), 0x8038: ('f', 0. if x[0x85D7] else cl(x[0x8F04], 0., 5.))}, 60, text='[3204] timing retard set by the scan tool, 0 to 5 degrees; not applied with the pedal released')
    def drift():
        ac, on, lo, v_ = ch(B), ch(B), ch(B), fl(-3, 3); e = K.machine(); R(e, (0x5BE3, 'b', ac), (0x8B1C, 'b', on), (0x8A20, 'b', lo), (0x8B28, 'f', v_), (0x344C, 'f', 9.), (0x3454, 'f', 8.), (0x8998, 'f', 0.)); e.call(0x5456E); st = on and lo; return g(e, 'f', 0x344C, 0x3454) == [v_ if st and ac else 9., v_ if st and not ac else 8.], (ac, bool(st))
    trial('B9', '[344C] [3454] idle air found right after learning, with the A/C compressor on and off: the reference of the drift correction', 60, drift)
    def sai():
        ck, a_, b_, x_, o_ = ch(B), ch(B), ch(B), fl(0, 90), fl(0, 76790); e = K.machine({0x2F8EA: ck}); R(e, (0x63CC, 'f', x_), (0x364C, 'f', o_), (0x8E5E, 'b', a_), (0x8E49, 'b', b_), (0x2254, 'f', 20.), (0x8E38, 'f', 20.), (0x67EC, 'h', 10)); e.call(0x599FE); z_ = not a_ and b_; return near(g(e, 'f', 0x364C)[0], 0. if z_ else o_ if ck else cl(o_ + x_, 0., 76800.), .1), (bool(z_), ck)
    trial('B10', '[364C] airflow added up since the coolant last fell 25 C: 0 at such a start, held while cranking, 76800 at most', 80, sai)
    def air():
        t_, off, es, le = ch(B), ch(B), ch(B), ch(B); e = K.machine({0x2F8F4: t_}); R(e, (0x8E98, 'b', off), (0x65F6, 'b', es), (0x6439, 'b', le), (0x63D0, 'f', 500.), (0x21A4, 'f', 3.)); e.call(0x2053E); st = (not t_ and off) or (es and not le); return g(e, 'f', 0x21A4) == [500. if st else 3.], bool(st)
    trial('B11', '[21A4] air used in the last run, grams, stored when the engine stops', 60, air)
    # --- C: scan tool sums, torque request
    def km(): v_, o_ = fl(0, 200), ri(0, 4 * 10 ** 7); e = K.machine(); R(e, (0x65FC, 'f', v_)); e.write(0xFFFF3CB0, 4, o_); e.call(0xA8C34); n_ = o_ + int(v_); return e.read(0xFFFF3CB0, 4) == n_ and abs(g(e, 'h', 0xAF8E)[0] - n_ * .064 / 3600) <= 1, ri(0, 1)
    trial('C1', '[3CB0] whole km/h added up each 64 ms since the codes were cleared; / 56250 = km', 60, km)
    def lamp(): on, la, w_ = ch(B), ch(B), ch([0, 39, 40]); o_ = ri(0, 3900000); e = K.machine(); R(e, (0x36EC, 'b', on), (0xAFBD, 'b', la), (0x3716, 'b', w_)); e.write(0xFFFF3CC8, 4, o_); e.call(0xA937C); n_ = 0 if (on and not la) or w_ >= 40 else o_ + on; return (e.read(0xFFFF3CC8, 4) == n_ and g(e, 'h', 0xAFA4)[0] == n_ // 60) or n_ >= 0x3BFFC4, (n_ == 0, on)
    trial('C2', '[3CC8] seconds with the engine lamp on, from 0 each time it comes on', 80, lamp)
    def cle(): o_ = ri(0, 3900000); e = K.machine(); e.write(0xFFFF3CE0, 4, o_); e.call(0xA94B0); return e.read(0xFFFF3CE0, 4) == o_ + 1 and g(e, 'h', 0xAFA6)[0] == (o_ + 1) // 60, ri(0, 1)
    trial('C3', '[3CE0] seconds with the engine running since the codes were cleared', 40, cle)
    for i_, (fn_, sg) in enumerate(((0xA6F3C, 1), (0xA6EAC, -1))):
        def cp(fn_=fn_, sg=sg): v_ = [ri(1, 10 ** 6) for _ in range(3)]; e = K.machine(); [e.write(0xFFFF0000 | (a_ + (0 if sg > 0 else 8)), 4, q_) for a_, q_ in zip((0x3CB0, 0x3CC8, 0x3CE0), v_)]; e.call(fn_); return [e.read(0xFFFF0000 | (a_ + (8 if sg > 0 else 0)), 4) for a_ in (0x3CB0, 0x3CC8, 0x3CE0)] == v_, ri(0, 1)
        trial('C4' + 'ab'[i_], ('copies [3CB8] [3CD0] [3CE8]', 'and back when the originals are damaged')[i_], 20, cp)
    def req():
        rp, pd = fl(1000, 6500), fl(0, 84); e = K.machine({0x22CF4: 1}); R(e, (0x679C, 'f', rp), (0x64D8, 'f', pd), (0x65FC, 'f', 50.), (0x6810, 'b', 3), (0x5E94, 'b', 0), (0x85C4, 'f', 400.), (0x8738, 'b', 1), (0x8739, 'b', 1), (0x873A, 'b', 1)); [(setattr(e, 'steps', 0), e.call(0xBDBCC, regs={4: 0xFFFF0000 | a_}, fregs={4: 5.})) for a_ in (0x85EC, 0x85F4, 0x85FC)]; e.steps = 0; e.call(0xBCEA4, regs={4: 0}); q_ = g(e, 'f', 0x85EC, 0x85F4, 0x85FC, 0x85B8, 0x85BC); req.last = q_; return near(q_[0], q_[3], .01) and near(q_[4], q_[3] - 5., .02) and near(q_[1], q_[0], .5) and near(q_[2], q_[0], .5), pd > 30
    trial('C5', '[85EC] [85F4] [85FC] torque request of the pedal for the three drive modes, kept for the next call; [85BC] = the change of [85EC]. All three are equal here', 60, req)
    print('     C5 last: ', req.last)
    K.done()
