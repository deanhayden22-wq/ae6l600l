#!/usr/bin/env python3
"""Item 831 (plan row 631): cells written by 0x008000..0x00FFFF: cam edges, crank windows, coil steps, switch words, rev counter output, heater output, cam valve outputs, stop for power-off.
   python3 scripts/trace/emu_crank_injector_network_driver_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(831); M.K = K; B = [0, 1]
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
    random.seed(831)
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
    ilag = lambda new, old, wt: int(new + int(f32((1 - wt / 256) * (old - new)))) & 65535
    # --- A: slow inputs
    for sec, fn, src, cell, wt, out, f_, name in (('A1', 0x812C, 0x4032, 0x41E4, 0xC0104, 0x41E0, lambda w: C(0xC00B4) + C(0xC00B0) * w * 5 / 65536, 'tank pressure, second scale'), ('A2', 0x81C8, 0x4058, 0x41EC, 0xAF932, 0x41E8, lambda w: tab(0xAF48C, w * 5 / 65536), 'fuel temperature')):
        def one(src=src, cell=cell, wt=wt, out=out, f_=f_, fn=fn): e = K.machine(); n, o_ = ri(3000, 60000), ri(3000, 60000); K.put(e, src, 'h', n); K.put(e, cell, 'h', o_); e.call(fn); r_ = K.get(e, cell, 'h'); return abs(r_ - ilag(n, o_, c(wt))) <= 1 and near(K.get(e, out, 'f'), f_(r_), .05), n > o_
        trial(sec, f'{name}: [{cell:04X}] smoothed count, [{out:04X}] value', 60, one)
    def tank(x):
        out_ = x[0x4032] >= c(0xC4A74) or x[0x4032] < c(0xC4A76); n = min(x[0x432E] + 1, 255) if out_ else 0; w = x[0x4032] if not out_ or n >= K.rom[0xC007C] else x[0x432C]; return {0x432E: n, 0x432C: w, 0x4328: ('f', C(0xD8AF4) + C(0xD8AF0) * w * 5 / 65536)}
    K.fuzz('A3', 0xACFC, {0x4032: ('h', [0, 12752, 12753, 30000, 53673, 53674, 65535]), 0x432E: ('b', [0, 1, 2, 3, 254, 255]), 0x432C: ('h', (13000, 53000))}, tank, 200, text='[432E] readings in a row outside the range; the third is used anyway; [4328] tank pressure, mmHg')
    def tumb(): e = K.machine(); a_, b_ = ri(0, 65535), ri(0, 65535); K.put(e, 0x403A, 'h', a_); K.put(e, 0x4046, 'h', b_); e.call(0xD4EC, stop_at=(0xD4FC,)); z = g(e, 'h', 0x44B0, 0x44B2) == [a_, b_]; n = [ri(0, 65535) for _ in range(2)]; K.put(e, 0x403A, 'h', n[0]); K.put(e, 0x4046, 'h', n[1]); e.steps = 0; e.call(0xD4FC); return z and all(abs(x_ - ilag(p_, q_, c(0xD8A68))) <= 1 for x_, p_, q_ in zip(g(e, 'h', 0x44B0, 0x44B2), n, (a_, b_))), a_ % 2
    trial('A4', '[44B0], [44B2] = smoothed counts of the two tumble valve positions', 40, tumb)
    def plate():
        e = K.machine(); hi, lo = [63675, 63000], [3539, 4000]; raw = [ch([0, 3538, 3539, 4000, 30000, 62999, 63000, 63675, 65535]) for _ in 'ab']; old = [ri(5000, 60000) for _ in 'ab']; n = [ch([0, 1, 2, 3, 255]) for _ in 'ab']; w = []
        for i in range(2): K.put(e, 0x4024 + 4 * i, 'h', raw[i]); K.put(e, 0x8DB8 + 2 * i, 'h', hi[i]); K.put(e, 0x8DBC + 2 * i, 'h', lo[i]); K.put(e, 0x44BC + 2 * i, 'h', old[i]); K.put(e, 0x44C0 + i, 'b', n[i])
        e.call(0xD658)
        for i in range(2): bad = raw[i] >= hi[i] or raw[i] < lo[i]; m = min(n[i] + 1, 255) if bad else 0; w.append((raw[i] if not bad or m >= K.rom[0xC00E4] else old[i], m))
        return [(K.get(e, 0x44BC + 2 * i, 'h'), K.get(e, 0x44C0 + i, 'b')) for i in range(2)] == w, w[1][1] > 0
    trial('A5', '[44BE] = count of throttle sensor 2 in use: one outside its range is used only after 3 in a row', 200, plate)
    def seed(): e = K.machine(); a_, b_ = ri(0, 65535), ri(0, 65535); K.put(e, 0x4024, 'h', a_); K.put(e, 0x4028, 'h', b_); e.call(0xD64C, stop_at=(0xD658,)); return g(e, 'h', 0x44BC, 0x44BE) == [a_, b_], a_ % 2
    trial('A6', 'first value of [44BE]', 20, seed)
    # --- B: switch words
    mix = lambda new, last, out_: ((last | new) & out_) | (last & new)
    def sw():
        q_ = {p_: ri(0, 65535) for p_ in (0xF746, 0xF74E, 0xF72C)}; b25, b17, lad = ri(0, 255), ri(0, 255), ch([1, 2, 4, 8, 16]); PRE.clear(); PRE.update({(0xFFFF0000 + k_, 2): v for k_, v in q_.items()}); e = K.machine({0xD0C0: lad}); PRE.clear(); e.stub(0x6BC4, fn=lambda m: m.R.__setitem__(0, b25 if m.R[4] & 255 == 25 else b17)); w = []
        for o_, l_, k_, v in ((0x447C, 0x4488, 'h', q_[0xF746]), (0x447E, 0x448A, 'h', q_[0xF74E]), (0x4480, 0x448C, 'h', q_[0xF72C]), (0x4482, 0x448E, 'b', b25), (0x4483, 0x448F, 'b', b17)):
            m_ = 65535 if k_ == 'h' else 255; a_, b_ = ri(0, m_), ri(0, m_); K.put(e, o_, k_, a_); K.put(e, l_, k_, b_); w += [(o_, k_, mix(v, b_, a_)), (l_, k_, v)]
        n, m = ri(0, 3), ri(0, 3); a_, b_ = ri(0, 31), ri(0, 31); [K.put(e, *x_) for x_ in ((0x40A8, 'b', n), (0x4490, 'b', m), (0x4484, 'h', a_), (0x4486, 'h', b_))]; go = n != m; w += [(0x4484, 'h', mix(lad, b_, a_) if go else a_), (0x4486, 'h', lad if go else b_), (0x4490, 'b', n)]
        e.call(0xCFB0); return all(K.get(e, a_, k_) == v for a_, k_, v in w), go
    trial('B1', 'a switch bit changes after two equal readings: [4488] [448A] [448C] [448E] [448F] [4486] = the reading before; [4490] = converter round of the last stalk reading', 200, sw)
    # --- C: coils and injectors
    def coil(): e = K.machine({0x8696: 0, 0x85B0: 0}); a_, t_, s_ = 30. * ri(0, 23), ri(0, 2**31), ri(6000, 2000000); K.put(e, 0x4168, 'f', a_); e.write(A(0x416C), 4, t_); e.write(A(0x4158), 4, s_); e.call(0x8528); return K.get(e, 0x4228, 'f') == a_ and K.get(e, 0x4230, 'h') == (t_ >> 4) & 65535 and abs(e.read(A(0x422C), 4) - s_ / 6) <= 1, a_ > 300
    trial('C1', '[4228] crank angle of this 30 degree step, [4230] its time in 4 us', 40, coil)
    def left():
        cy, pos, want_ = ri(0, 3), 30. * ri(0, 23), float(ri(-100, 720)); e = K.machine({0x88F8: 0, 0x87BA: 0, 0x11848: 0}); K.put(e, 0x4228, 'f', pos); K.put(e, 0x41F0 + 8 * cy, 'f', want_); K.put(e, 0x41F5 + 8 * cy, 'b', 0); e.write(A(0x4210 + 4 * cy), 4, 1000); K.put(e, 0x4220, 'h', 500); e.write(A(0x422C), 4, 20000); e.call(0x8696, regs={4: cy}); d_ = want_ - pos; d_ = d_ + 720 if d_ < -90 else d_ - 720 if d_ > 630 else d_
        return near(K.get(e, 0x4224, 'f'), d_), (want_ - pos < -90, want_ - pos > 630)
    trial('C2', '[4224] = crank degrees left until the spark of the coil being worked on, -90 to 630', 300, left)
    def refill(): n = ri(0, 255); s_ = []; e = K.machine(); e.stub(0xA470, fn=lambda m: s_.append(1)); K.put(e, 0x42F8, 'b', n); e.call(0x9A58); return K.get(e, 0x42F8, 'b') == (n + 1) & 255 and len(s_) == int((n + 1) & 15 == 0), len(s_)
    trial('C3', '[42F8] passes of 8 ms; every 16th tops up the injector end times', 120, refill)
    # --- D: crank windows
    def wset():
        st, rpm, n0, n1, a_, b_ = ch([0, 1, 1, 1, 2]), ch([3000., 7999., 8001., 9000.]), ch([0, 9, 10, 11]), ch([0, 9, 10, 11]), ri(0, 1), ri(0, 1); e = K.machine({0xBE1C: 0, 0xBC8C: 0}); [K.put(e, *x_) for x_ in ((0x43B2, 'b', st), (0x4150, 'f', rpm), (0x4364, 'h', n0), (0x43A4, 'h', n1), (0x436C, 'b', a_), (0x43AC, 'b', b_))]; e.call(0xBB6C); o = [st, n0, n1, 0, 0]
        if st == 2 and rpm <= 8000 or st == 0 and rpm > 8000: o[0] = 1
        elif st == 1 and a_ == b_:
            if rpm > 8000 and n0 >= 10: o = [2, 0, 0, 1, 0]
            elif rpm <= 8000 and n1 >= 10: o = [0, 0, 0, 0, 1]
        return [K.get(e, 0x43B2, 'b'), K.get(e, 0x4364, 'h'), K.get(e, 0x43A4, 'h'), K.get(e, 0x43B0, 'b'), K.get(e, 0x43B1, 'b')] == o, (st, o[0])
    trial('D1', '[4364] / [43A4] = windows measured with the one / other set while changing over at 8000 rpm; 10 are needed', 300, wset)
    def wend():
        set_, st, n, s0, ln = ri(0, 1), ch([0, 1, 1, 2]), ch([0, 5, 65534, 65535]), ri(0, 20), ri(3, 15); b_ = 0x4330 + 64 * set_; slot = ch([s0 + ln, s0 + ln, s0 + ln + 1]); PRE.clear(); PRE[(0xFFFFF434, 4)] = 900000; e = K.machine({0xFDB4: 0}); PRE.clear(); [K.put(e, *x_) for x_ in ((0x4166, 'b', 1), (0x4165, 'b', slot), (0x4167, 'b', 0), (0x43B2, 'b', st), (b_ + 52, 'h', n), (b_ + 58, 'b', s0), (b_ + 59, 'b', ln), (b_ + 54, 'b', 1))]; e.write(A(b_ + 32), 4, 100000); e.call(0xBC8C, regs={4: set_})
        hit = slot == s0 + ln; return K.get(e, b_ + 52, 'h') == (min(n + 1, 65535) if hit and st == 1 else n) and (not hit or near(K.get(e, b_, 'f'), 6666666.7 * ln / 800000, .05)), (hit, st == 1)
    trial('D2', 'the same two counts go up by one at each window end, only while changing over', 200, wend)
    # --- E: cam oil valves and their currents
    def cvalve():
        HOLD[(0xFFFFF522, 2)] = 65535; PRE[(0xFFFFF522, 2)] = 65535; e = K.machine(); HOLD.clear(); PRE.clear(); d_ = [f32(u(0, 1)) for _ in range(4)]; [K.put(e, 0x43DC + 4 * i, 'f', v) for i, v in enumerate(d_)]; e.call(0xC148); p_ = c(0xC00D2); z = [K.get(e, 0x43BC + 4 * i, 'f') for i in range(4)] == d_ and g(e, 'h', 0x4434, 0x4436, 0x4438, 0x443A) == [p_] * 4; i, v = ri(0, 3), f32(u(0, 1)); e.steps = 0; e.call(0xC51C, regs={4: i}, fregs={4: v})
        return z and K.get(e, 0x43BC + 4 * i, 'f') == v and e.reg(0xFFFFF510 + 2 * i, 2) == int(v * 65536) * p_ >> 16, i
    trial('E1', '[43BC] [43C0] [43C4] [43C8] = duty the four cam oil valve outputs have now; [4436] [4438] [443A] = period of valves 2 to 4, 6666 counts', 60, cvalve)
    def refr(): e = K.machine(); [K.put(e, a_, 'h', ri(0, 9)) for a_ in (0x4434, 0x4436, 0x4438, 0x443A, 0x443C)]; e.call(0xC33E); e.steps = 0; e.call(0x80B6); return g(e, 'h', 0x4434, 0x4436, 0x4438, 0x443A, 0x443C) == [c(0xC00D2)] * 4 + [c(0xC00AC)], ri(0, 1)
    trial('E2', 'the periods are written again all the time; [443C] = period of the fuel pump output, 3074 counts', 20, refr)
    def amps(): e = K.machine(); w = [ri(0, 65535) for _ in range(4)]; [K.put(e, 0x4048 + 2 * i, 'h', v) for i, v in enumerate(w)]; e.call(0xC374); return g(e, 'h', 0x43B4, 0x43B6, 0x43B8, 0x43BA) == w and all(near(K.get(e, 0x43CC + 4 * i, 'f'), max(v * 5 / 65536 * C(0xC00C8) + C(0xC00CC), 0.)) for i, v in enumerate(w)), w[0] % 2
    trial('E3', '[43B6] [43B8] [43BA] = counts of the cam oil valve currents 2 to 4', 40, amps)
    # --- F: slow pulsed output (period 262 ms)
    def heat(x):
        o = {k_: x[k_] for k_ in x}; n = (x[0x443E] + 1) & 65535; on_ = None
        if n >= x[0x4440]:
            n = 0; o[0x4444] = x[0x4446]; o[0x4440] = x[0x4442]
        o[0x443E] = n; return o
    T1 = [a_ for a_ in (0x10A46, 0x109B8, 0x42CA, 0x4A2C, 0xA59C, 0x4CCE, 0x8E30, 0x910A, 0x48DB8, 0x7F44, 0x4B4DE, 0x35A4)]
    K.fuzz('F1', 0xE2FC, {0x443E: ('h', [0, 5, 260, 261, 262, 300]), 0x4440: ('h', [262, 6, 1]), 0x4442: ('h', [262]), 0x4444: ('h', [0, 5, 100]), 0x4446: ('h', [0, 7, 262]), 0x4448: ('b', B)}, heat, 200, stubs={a_: 0 for a_ in T1}, text='[443E] ms in this period; at its end [4440] := [4442] period, [4444] := [4446] on-time')
    def hline():
        n, on_, new, off_ = ch([0, 99, 100, 150, 261]), ch([0, 100, 200]), ch([0, 50]), ch(B); s_ = []; e = K.machine({a_: 0 for a_ in T1}); e.stub(0xE6E4, fn=lambda m: s_.append(m.R[6])); [K.put(e, *x_) for x_ in ((0x443E, 'h', n), (0x4440, 'h', 262), (0x4442, 'h', 262), (0x4444, 'h', on_), (0x4446, 'h', new), (0x4448, 'b', off_))]; e.call(0xE2FC); w = ([1] if new and not off_ else []) if n == 261 else [0] if n + 1 >= on_ else []
        return s_ == w, (n == 261, bool(s_))
    trial('F2', 'the line goes on at the start of a period unless [4448] = 1, and off when [443E] reaches [4444]', 200, hline)
    def hset(): d_, ok_ = f32(ch([0., 1., u(0, 1)])), ch(B); e = K.machine(); K.put(e, 0x4442, 'h', 262); K.put(e, 0x4446, 'h', 999); e.call(0xC70C, regs={4: ok_}, fregs={4: d_}); w = int(d_ * 65536); return (e.read(A(0x4400), 4), K.get(e, 0x4446, 'h')) == ((0, 999) if ok_ else (w, w * 262 >> 16)), ok_
    trial('F3', '[4400] = duty x 65536, [4446] = on-time in ms for the next period', 60, hset)
    def hstart(): w = ch([0, 30000, 65536]); e = K.machine(); e.write(A(0x4400), 4, w); [K.put(e, a_, 'h', 77) for a_ in (0x443E, 0x4440, 0x4442, 0x4444, 0x4446)]; K.put(e, 0x4448, 'b', 1); e.call(0xC694); o = w * 262 >> 16; z = g(e, 'h', 0x443E, 0x4440, 0x4442, 0x4444, 0x4446) == [0, 262, 262, o, o] and K.get(e, 0x4448, 'b') == 0; K.put(e, 0x4442, 'h', 5); e.steps = 0; e.call(0xC702); z = z and K.get(e, 0x4442, 'h') == 262; e.steps = 0; e.call(0xC664); z = z and e.read(A(0x4400), 4) == 0 and K.get(e, 0x4448, 'b') == 1; K.put(e, 0x443E, 'h', 9); K.put(e, 0x4448, 'b', 0); e.steps = 0; e.call(0xC76C); return z and K.get(e, 0x443E, 'h') == 0 and K.get(e, 0x4448, 'b') == 1, w
    trial('F4', 'start, period again, off ([4448] = 1)', 40, hstart)
    def chip(): e = K.machine({0xCC80: 0, 0xCB88: 0}); [K.put(e, a_, 'h', 7) for a_ in (0x444E, 0x4450)]; e.call(0xCB08); return g(e, 'h', 0x444E, 0x4450) == [0, 0] and g(e, 'b', 0x447A, 0x447B) == [3, 2], ri(0, 1)
    trial('F5', '[444E], [4450] := 0 at the start; only code that nothing calls changes them', 20, chip)
    # --- G: rev counter output
    def store(): a_, b_ = f32(u(0, 1)), f32(u(10, 90000)); e = K.machine(); e.stub(0x317C, r0=0); e.stub(0x3190, r0=0); e.call(0xD118, fregs={4: b_, 5: a_}); r_ = (K.get(e, 0x4498, 'f'), K.get(e, 0x449C, 'f')); K.order = r_ == (a_, b_); return r_ in ((a_, b_), (b_, a_)), ri(0, 1)
    trial('G1', '[4498] = smoothing, [449C] = time of half a turn, us', 20, store)
    def revp(x):
        n = min(x[0x44A4] + 1, 255); w = min(int(f32(x[0x449C] / 4)), 65535); v = f32(lag(float(w), x[0x44A0], x[0x4498], 0.)) if n > 2 else float(w); o = {0x44A4: n, 0x44A0: ('f', v)}; return o
    K.fuzz('G2', 0xD3DC, {0x44A4: ('b', [0, 1, 2, 3, 254, 255]), 0x449C: ('f', (4000., 300000.)), 0x44A0: ('f', (1000., 65000.)), 0x4498: ('f', [.1, .5, 1.]), 0x44A5: ('b', B)}, revp, 200, text='[44A4] half turns since the start, [44A0] smoothed half-turn time in 4 us')
    def revl(): on_ = ch(B); e = K.machine(); K.put(e, 0x44A5, 'b', on_); K.put(e, 0x449C, 'f', f32(u(4000, 200000))); K.put(e, 0x4428, 'h', 7); K.put(e, 0x442C, 'h', 8); e.call(0xD3DC); p_ = K.get(e, 0x4494, 'h'); return g(e, 'h', 0x4428, 0x442C) == ([p_, p_ >> 1] if on_ else [7, 8]) and p_ == int(K.get(e, 0x44A0, 'f')), on_
    trial('G3', '[4428] = period, [442C] = on-time (half of it), both only while [44A5] = 1', 60, revl)
    def revs():
        ig, n, r_, ok_ = ch([0, 2, 2, 255]), ch([0, 1, 2, 200]), ch(B), ch(B); HOLD[(0xFFFFF480, 2)] = 65535; e = K.machine(); HOLD.clear(); e.stub(0xFBC0, r0=ok_); K.put(e, 0x4483, 'b', ig); K.put(e, 0x44A4, 'b', n); K.put(e, 0x44A5, 'b', r_); K.put(e, 0x4494, 'h', 5001); [K.put(e, a_, 'b', 9) for a_ in (0x4430, 0x4431, 0x4432, 0x4433)]; e.call(0xD268); go = ig & 2 and n >= 2; o = g(e, 'b', 0x44A5, 0x4430, 0x4431, 0x4432, 0x4433)
        w = ([1, 0, 1, 0, 90] if not r_ else [1, 9, 9, 9, 9]) if go else ([0, 9, 9, 0, 165] if r_ else [0, 9, 9, 9, 9]); return o == w and (not (go and not r_) or g(e, 'h', 0x4428, 0x442C) == [5001, 2500]), (bool(go), r_)
    trial('G4', '[44A5] = the rev counter signal runs: ignition on and two half turns; [4433] = 90 running, 165 off', 200, revs)
    def revi(): e = K.machine(); [K.put(e, a_, 'b', 9) for a_ in (0x44A5, 0x4432, 0x4433)]; e.call(0xD140); return K.get(e, 0x4498, 'f') == 1. and g(e, 'b', 0x44A5, 0x4432, 0x4433) == [0, 0, 165], ri(0, 1)
    trial('G5', 'start values of the rev counter signal', 20, revi)
    def edge(b_=0x4428, ed=0xEB42, cmp_=0xF4A6, cnt_=0xF4A0):
        p_ = ch([5000, 20000]); w = ch([0, 100, 125, 126, p_ // 2, p_ - 126, p_ - 125, p_]); old = ri(0, p_); nine, eight = ch(B), ch(B); PRE.clear(); t_ = ri(0, 60000); late = ch([0, 3, 400]); PRE[(0xFFFF0000 + cmp_, 2)] = t_; PRE[(0xFFFF0000 + cnt_, 2)] = (t_ + late) & 65535; PRE[(0xFFFFF480, 2)] = 65535; e = K.machine(); PRE.clear()
        o2, o6 = old, p_ - old; [K.put(e, b_ + j, 'h', v) for j, v in ((0, p_), (2, o2), (4, w), (6, o6))]; [K.put(e, b_ + j, 'b', v) for j, v in ((8, eight), (9, nine), (10, 9))]; e.call(ed)
        if nine: o2, o6 = (0, p_) if w < 126 else (p_, 0) if p_ - w < 126 else (w, p_ - w)
        if eight: on_, e8, e9, r_ = 1, (0 if o6 else 1), (0 if o6 else nine), o2
        else: on_, e8, e9, r_ = 0, (1 if o2 else 0), 1, (0 if o2 and nine else o6)
        r_ = max(r_, late + 1); return g(e, 'b', b_ + 8, b_ + 9, b_ + 10) == [e8, e9, on_] and g(e, 'h', b_ + 2, b_ + 6) == [o2, o6] and e.reg(0xFFFF0000 + cmp_, 2) == (t_ + r_) & 65535, (eight, nine, bool(o2), bool(o6))
    trial('G6', 'rev counter edge: [4432] line on now, [4430] the next edge switches it on, [4431] load new times at the next edge; [442A] on-time, [442E] off-time in use', 300, edge)
    for i, (b_, ed, cmp_, nm) in enumerate(((0x4404, 0xEE5C, 0xF4E2, 'wastegate'), (0x4410, 0xEFA4, 0xF4E4, 'spare output'), (0x441C, 0xECC2, 0xF4C4, 'vapour valve')), 7):
        trial(f'G{i}', f'{nm}: [{b_ + 2:04X}] on-time, [{b_ + 6:04X}] off-time in use', 300, lambda b_=b_, ed=ed, cmp_=cmp_: edge(b_, ed, cmp_, cmp_ & 0xFFF0))
    # --- H: cam edges
    for i, (fn, reg_, sz, tm, new, seen, cnt, run) in enumerate(((0xDBF4, 0xF43C, 4, 0x4506, 0x450D, 0x4515, 0x4519, 0x44E9), (0xDC28, 0xF4A2, 2, 0x4508, 0x450E, 0x4516, 0x451A, 0x44EA), (0xDC58, 0xF4A4, 2, 0x450A, 0x450F, 0x4517, 0x451B, 0x44EB)), 1):
        def cam(fn=fn, reg_=reg_, sz=sz, tm=tm, new=new, seen=seen, cnt=cnt, run=run): v = ri(0, 256**sz - 1); PRE.clear(); PRE[(0xFFFF0000 + reg_, sz)] = v; e = K.machine(); PRE.clear(); n, r_ = ch([0, 7, 254, 255]), ch([0, 7, 255]); K.put(e, cnt, 'b', n); K.put(e, run, 'b', r_); e.call(fn); return g(e, 'b', new, seen, cnt, run) == [1, 1, min(n + 1, 255), (r_ + 1) & 255] and K.get(e, tm, 'h') == ((v >> 4) & 65535 if sz == 4 else v), n == 255
        trial(f'H{i}', f'cam {i} edge: [{tm:04X}] time, [{new:04X}] new edge, [{seen:04X}] seen, [{cnt:04X}] pulses since the last check, [{run:04X}] running count', 60, cam)
    def judge():
        e = K.machine(); i = ri(1, 3); n, w_, wait, known = ri(0, 4), ri(1, 3), ch([0, 0, 0, 2]), ch([0, 1, 1]); [K.put(e, 0x8DC0 + j, 'b', 99) for j in range(8)]; [K.put(e, 0x8DC8 + j, 'b', 3) for j in range(4)]; K.put(e, 0x8DCC + i, 'b', w_); K.put(e, 0x4518 + i, 'b', n); K.put(e, 0x451C + i, 'b', wait); K.put(e, 0x4510 + i, 'b', known); K.put(e, 0x44E4 + i, 'b', 3)
        e.call(0xD940, regs={4: 3}); return (K.get(e, 0x44E4 + i, 'b'), K.get(e, 0x4518 + i, 'b')) == ((3, n) if wait else ((0 if n == w_ else 2 if n > w_ else 1) if known else 3, 0)), (wait > 0, known, n == w_)
    trial('H4', 'who uses [4519] [451A] [451B]: once in two turns compared with the right number: [44E5] [44E6] [44E7] = 0 right, 1 too few, 2 too many', 300, judge)
    # --- I: the stop routines
    class Enough(Exception): pass
    def power():
        k_ = ri(1, 30); clk = [ri(0, 2**32 - 1)]; st = ch([1000, 5000, 9000]); rom_ = bytearray(K.rom)
        for q_ in (0xFAD6, 0xFAFA): assert rom_[q_:q_ + 2] == b'\x40\x0e'; rom_[q_:q_ + 2] = b'\x00\x09'       # ldc r0,sr: the emulator has no interrupt mask
        e = K.machine({a_: 0 for a_ in (0xFBBA, 0xAE1C, 0xAE50, 0x108DA, 0x10942, 0xFDB4, 0x10950, 0x6BC4, 0x6BF0, 0xBEAB8)}, bytes(rom_)); r0 = e.read; t0 = clk[0]; n = [0]; e.read = lambda a_, s_: clk[0] & 0xFFFFFFFF if a_ & 0xFFFFFFFF == 0xFFFFF430 else r0(a_, s_)
        def tick_(m):
            if n[0] == k_: raise Enough
            n[0] += 1; clk[0] += st
        e.stub(0x11880, fn=tick_); exp, t_ = 0, t0
        for j in range(k_):
            if (t0 + st * (j + 1) - t_) >= 16000: exp += 1; t_ += 16000
        try: e.call(0xFACA)
        except Enough: pass
        return e.read(A(0x5B68), 4) == t_ & 0xFFFFFFFF and e.read(A(0x205C), 4) == pair(exp), exp > 0
    trial('I1', '[5B68] = time of the last count while waiting for the power to go; [205C] + 1 every 16000 counts (4 ms)', 60, power)
    def reprog(): e = K.machine({0xFD34: 0xFFFFFFFF, 0xFD6A: 0xFFFFFFFF}); e.write(A(0x5B64), 4, 0); e.call(0xFC04); return e.read(A(0x5B64), 4) == 0xFB0, ri(0, 1)
    trial('I2', '[5B64] = address of the list of stop routines, 0x000FB0', 10, reprog)
    K.done()
