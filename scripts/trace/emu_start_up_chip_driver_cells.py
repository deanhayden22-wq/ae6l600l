#!/usr/bin/env python3
"""Item 830 (plan row 630): cells written by 0x000000..0x007FFF: converter results, front sensor driver, pulsed outputs, sensor filters, crank tooth decoder, chip test.
   python3 scripts/trace/emu_start_up_chip_driver_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(830); M.K = K; B = [0, 1]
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
    random.seed(830)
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
    # --- A: the converter
    def tick(x):
        k_ = x[0x40AA]; n = {2: 3, 1: 2, 0: 1}.get(k_, 0); t_ = inc(x[0x40A4]); nk = 2 if t_ & 15 == 0 else 1 if t_ & 3 == 0 else 0
        o = {0x40AC: x[0x40AB], 0x40AE: x[0x40AD], 0x40B0: x[0x40AF], 0x40A8: inc(x[0x40A8]) if n > 2 else x[0x40A8], 0x40A7: inc(x[0x40A7]) if n > 1 else x[0x40A7], 0x40A6: inc(x[0x40A6]) if n else x[0x40A6]}
        o.update({0x40A4: t_, 0x40A5: 0, 0x40AA: nk, 0x40AB: rb(0x11900 + nk), 0x40AD: rb(0x11903 + nk), 0x40AF: rb(0x11906 + nk), 0x40A9: 0 if rb(0x11903 + nk) else x[0x40A9]}); return o
    if on('A'): print('inputs read on an ordinary tick, every 4th, every 16th:', [[rb(b_ + k_) for k_ in range(3)] for b_ in (0x11900, 0x11903, 0x11906)])
    K.fuzz('A1', 0x4218, {0x40A4: ('b', [0, 2, 3, 7, 14, 15, 63, 254, 255]), 0x40A5: ('b', B), 0x40A6: n8(7), 0x40A7: n8(7), 0x40A8: n8(7), 0x40A9: ('b', B), 0x40AA: ('b', [0, 1, 2, 255]), 0x40AB: ('b', [4, 12]), 0x40AC: ('b', [7]), 0x40AD: ('b', [4, 12]), 0x40AE: ('b', [7]), 0x40AF: ('b', [0, 8]), 0x40B0: ('b', [7])}, tick, 300, stubs={a_: 0 for a_ in (0x432A, 0x43EE, 0x447A, 0x44C8, 0x45A6, 0x477C)}, text='[40A4] ticks; [40AC] [40AE] [40B0] how many inputs of each group are ready; [40A6] readings done, [40A7] of them long ones, [40A5] := 0')
    PRE.update({(0xFFFFF800 + 2 * i, 2): (lambda: ri(0, 65535)) for i in range(44)})
    for sec, fn, nn, base, dst, cnt, sizes in (('A2', 0x432A, 12, 0xFFFFF800, 0x4064, 0x40AB, (12, 8, 4, 1, 0)), ('A3', 0x43EE, 12, 0xFFFFF820, 0x407C, 0x40AD, (12, 8, 4, 1, 0)), ('A4', 0x447A, 8, 0xFFFFF840, 0x4094, 0x40AF, (8, 4, 1, 0))):
        def one():
            n = ch(sizes); e = K.machine(); [K.put(e, dst + 2 * i, 'h', 7) for i in range(nn)]; K.put(e, cnt, 'b', n); e.call(fn); return [K.get(e, dst + 2 * i, 'h') for i in range(nn)] == [e.reg(base + 2 * i, 2) if i < n else 7 for i in range(nn)], n
        trial(sec, f'[{dst:04X}]..[{dst + 2 * nn - 2:04X}] = converter registers 0x{base:08X}.., the first [{cnt:04X}] of them', 60, one)
    for sec, fn, nn, base, dst, cnt in (('A5', 0x4306, 12, 0x4064, 0x4024, 0x40AC), ('A6', 0x43C8, 12, 0x407C, 0x403C, 0x40AE), ('A7', 0x4454, 8, 0x4094, 0x4054, 0x40B0)):
        def one():
            n = ch([0, 4, nn]); e = K.machine(); v = [ri(0, 65535) for _ in range(nn)]; [(K.put(e, base + 2 * i, 'h', v[i]), K.put(e, dst + 2 * i, 'h', 7)) for i in range(nn)]; K.put(e, cnt, 'b', n); e.call(fn); return [K.get(e, dst + 2 * i, 'h') for i in range(nn)] == [v[i] if i < n else 7 for i in range(nn)], n
        trial(sec, f'the 1 ms task copies [{base:04X}].. to [{dst:04X}].., [{cnt:04X}] words', 40, one)
    PRE.clear()
    # --- B: front oxygen sensor driver
    def start():
        e = K.machine(); z = ri(1, 9); cells_ = (0x40F2, 0x40F4, 0x40F6, 0x40F8, 0x4101, 0x40D8); [K.put(e, a_, 'b', z) for a_ in cells_]; e.call(0x4C68); return g(e, 'b', *cells_) == [0] * 6 and g(e, 'h', 0x40F0, 0x40EA) == [200, c(0xC0038) - 1] and all(near(K.get(e, a_, 'f'), C(0xC0044)) for a_ in (0x40C0, 0x40C4, 0x40C8)) and all(near(K.get(e, a_, 'f'), C(0xC0064)) for a_ in (0x40CC, 0x40D4)), z % 2
    trial('B1', 'start values: 200 ms wait [40F0], 760.7 ohms (cold) in [40C0] [40C4], 2.2 V in [40CC], all marks 0', 30, start)
    def heat(x):
        o = {k_: x[k_] for k_ in x}; o.pop(0x40EE)
        if x[0x40F0]: o[0x40F0] -= 1
        else:
            p_ = x[0x40EA] + 1; o[0x40F3] = max(x[0x40F3] - 1, 0) if x[0x40F3] else 0; st = 0
            if p_ >= c(0xC0038): p_ = 0; o[0x40EC] = x[0x40EE]; st = 1; o[0x40E8] = int(o[0x40EC] > 0 and x[0x40F2] == 0)
            elif p_ >= x[0x40EC] and x[0x40E8] == 1: o[0x40E8] = 0
            o[0x40EA] = p_; d_ = o[0x40EC]
            if p_ == 0: o[0x40F3] = {2: 4, 1: 3}.get(d_, 2)
            elif d_ > 2 and p_ == d_ - 2: o[0x40F3] = 4
            if st: o[0x40F4] = 1
        return {k_: (v if k_ in (0x40F2, 0x40F3, 0x40F4, 0x40E8) else ('h', v)) for k_, v in o.items()}
    K.fuzz('B2', 0x4DAC, {0x40F0: ('h', [0, 0, 0, 0, 1, 200]), 0x40EA: ('h', [0, 1, 5, 62, 63, 64, 126, 127, 127, 127]), 0x40EC: ('h', [0, 1, 2, 3, 7, 64, 65, 66, 128]), 0x40EE: ('h', [0, 1, 2, 3, 64, 128]), 0x40E8: ('b', B), 0x40F2: ('b', [0, 0, 1, 2, 3]), 0x40F3: n8(4), 0x40F4: ('b', [0])}, heat, 500, regs={4: 0}, text='[40F0] wait after the start, [40EA] place in the 128 ms heater period, [40F3] ms to the resistance reading, [40F4] := 1 at each new period')
    def nxt(x): go = x[0x40F4] == 1 and x[0x40F3] == 0; return {0x40F5: 2 if go else max(x[0x40F5] - 1, 0), 0x40F4: 0 if go else x[0x40F4], 0x40F6: int(go), 0x40F7: 8 if go else 0, 0x4101: int(go and 0)}
    K.fuzz('B3', 0x4F5E, {0x40F4: ('b', B), 0x40F3: ('b', [0, 0, 1, 4]), 0x40F5: ('b', [0, 1, 2]), 0x40F6: ('b', [0]), 0x40F7: ('b', [0]), 0x4101: ('b', [0])}, nxt, 120, regs={4: 0}, stubs={0x6BF0: 0, 0x515C: 0}, text='[40F4] = a resistance reading is due; then [40F6] := 1, answer in 8 ms')
    def ohm(x):
        o = {a_: ('f', x[a_]) for a_ in (0x40C0, 0x40C4, 0x40C8)}; o[0x40F8] = x[0x40F8]; go = x[0x40F6] == 1 and x[0x40F7] == 0; o[0x40F6] = 0 if go else x[0x40F6]
        if go:
            r_ = max(C(0xC0040), min(C(0xC0044), C(0xC003C) * .4 / max(x[0x4044] * 5 / 65536, .1))); o[0x40C0] = ('f', r_); o[0x40F8] = 1
            if not x[0x40F8]: o[0x40C4] = o[0x40C8] = ('f', r_)
            else: st = C(0xC004C) if x[0x40C4] > C(0xC0048) else C(0xC0050); o[0x40C4] = ('f', x[0x40C4] + max(-st, min(st, r_ - x[0x40C4]))); o[0x40C8] = ('f', lag(r_, x[0x40C8], C(0xC0054), 0.))
        o[0x40F7] = max(x[0x40F7] - 1, 0) if x[0x40F7] else 0; return o
    K.fuzz('B4', 0x5004, {0x40F6: KB, 0x40F7: ('b', [0, 0, 0, 1, 8]), 0x40F8: KB, 0x4044: ('h', (0, 65535)), 0x40C0: ('f', (17.6, 760.)), 0x40C4: ('f', (17.6, 760.)), 0x40C8: ('f', (17.6, 760.))}, ohm, 250, regs={4: 0}, text='[40F6] reading wanted; [40C0] resistance of this reading, ohms; [40C4] the same after a step limit of 800 ohms, which never limits; [40F8] first reading done')
    def amp(x):
        v = x[0x403C] * C(0x53A8) if 0 else x[0x403C] * 5 / 65536; go = x[0x4101] == 1; st = C(0xC0074)
        return {0x40D8: 1 if go else x[0x40D8], 0x40D4: ('f', x[0x40D4] if not go else v if not x[0x40D8] else x[0x40D4] + max(-st, min(st, v - x[0x40D4])))}
    K.fuzz('B5', 0x5376, {0x4101: KB, 0x40D8: B and ('b', B), 0x403C: ('h', (20000, 40000)), 0x40D4: ('f', (1.9, 2.6)), 0x40E0: ('f', [0.]), 0x40E4: ('f', [1.])}, amp, 150, regs={4: 0}, stubs={0xBDB30: 0}, text='[4101] = the sensor voltage is read at all, [40D8] = a first voltage is stored')
    def zero():
        n = ch([0, 5, 18, 19, 25]); e = K.machine(); z = ch([8000, 11000, 12000]); cnt = ch([28400, 28800, 29000, 29300]); b_ = z * 20 / 65536; v = cnt * 5 / 65536; sm = n * 2.2; K.put(e, 0x402C, 'h', z * 4); K.put(e, 0x4056, 'h', cnt); K.put(e, 0x40FC, 'f', sm); K.put(e, 0x4100, 'b', n); K.put(e, 0x40CC, 'f', 9.); K.put(e, 0x4101, 'b', 0); e.stub(0xBDA70, r0=0); e.stub(0xBDBCC, r0=0); e.stub(0xBDB6E, r0=0); b_ = z * 4 * 20 / 65536
        e.call(0x515C, regs={4: 0}); ok_ = C(0xC0058) <= b_ <= C(0xC005C) and C(0xC0068) <= v <= C(0xC006C); done = ok_ and n + 1 >= 20; return near(K.get(e, 0x40CC, 'f'), (sm + v) / (n + 1) if done else 9., 2e-3) and K.get(e, 0x4101, 'b') == 1, (ok_, done)
    trial('B6', '[40CC] = mean of 20 zero readings, V; [4101] := 1', 150, zero)
    # --- C: three pulsed outputs, one block of 12 bytes each
    OUT = ((0x4404, 0x4138, 0x5A80, 0x5B0A, 0x5BF8, 0xC009E, 0xEE5C, 0xF4E2, 'wastegate'), (0x4410, 0x4104, 0x54E4, 0x5598, 0x5650, 0xC0082, 0xEFA4, 0xF4E4, 'third'), (0x441C, 0x4140, 0x637C, 0x640A, 0x64F8, 0xC00A0, 0xECC2, 0xF4C4, 'vapour'))
    for i, (b_, lg, off_, st_, rl_, per, ed, cmp_, name) in enumerate(OUT, 1):
        def begin():
            HOLD.clear(); HOLD[(0xFFFFF480, 2)] = 65535; go = ch(B); e = K.machine(); d_ = ri(0, 65536); e.write(A(lg), 4, d_); [K.put(e, b_ + j, 'b', 7) for j in (8, 9, 10, 11)]; ff = []; e.stub(0xFBC0, fn=lambda m: m.R.__setitem__(0, 1))
            e.call(st_ if go else off_); HOLD.clear()
            if go: return g(e, 'b', *(b_ + j for j in (8, 9, 10, 11))) == [0, 1, 0, 90] and K.get(e, b_ + 4, 'h') == (d_ * c(per) >> 16) & 65535 and K.get(e, b_, 'h') == c(per), go
            return K.get(e, b_ + 11, 'b') == 0xA5 and K.get(e, b_ + 10, 'b') == 0 and e.read(A(lg), 4) == 0, go
        trial(f'C{i}', f'{name} output: [{b_ + 11:04X}] = 90 running, 165 off; start puts [{b_ + 8:04X}] 0, [{b_ + 9:04X}] 1; [{b_ + 4:04X}] on-time in counts from the duty long [{lg:04X}]', 60, begin)
        def edge(b_=b_, ed=ed, cmp_=cmp_, per=per):
            p_ = c(per); w = ch([0, 100, 125, 126, p_ // 2, p_ - 126, p_ - 125, p_]); old = ri(0, p_); nine, eight = ch(B), ch(B); PRE.clear(); t_ = ri(0, 60000); late = ch([0, 3, 400]); PRE[(0xFFFF0000 + cmp_, 2)] = t_; PRE[(0xFFFF0000 + (cmp_ & 0xFFF0), 2)] = (t_ + late) & 65535; PRE[(0xFFFFF480, 2)] = 65535; e = K.machine(); PRE.clear()
            o2, o6 = old, p_ - old; [K.put(e, b_ + j, 'h', v) for j, v in ((0, p_), (2, o2), (4, w), (6, o6))]; [K.put(e, b_ + j, 'b', v) for j, v in ((8, eight), (9, nine), (10, 9))]; e.call(ed)
            if nine: o2, o6 = (0, p_) if w < 126 else (p_, 0) if p_ - w < 126 else (w, p_ - w)
            if eight: on_, e8, e9, r_ = 1, (0 if o6 else 1), (0 if o6 else nine), o2
            else: on_, e8, e9, r_ = 0, (1 if o2 else 0), 1, (0 if o2 and nine else o6)
            r_ = max(r_, late + 1); return g(e, 'b', b_ + 8, b_ + 9, b_ + 10) == [e8, e9, on_] and g(e, 'h', b_ + 2, b_ + 6) == [o2, o6] and e.reg(0xFFFF0000 + cmp_, 2) == (t_ + r_) & 65535, (eight, nine, bool(o2), bool(o6))
        trial(f'C{i + 3}', f'{name} output at each edge: [{b_ + 10:04X}] line on now, [{b_ + 8:04X}] the next edge switches it on, [{b_ + 9:04X}] load a new duty at the next edge; [{b_ + 2:04X}] on-time, [{b_ + 6:04X}] off-time in use', 300, edge)
    for i, (fn, b_, lg, per) in enumerate(((0x5686, 0x4410, 0x4104, 0xC0082), (0x652E, 0x441C, 0x4140, 0xC00A0)), 7):
        def duty(): d_ = f32(ch([0., .25, 1., u(0, 1)])); e = K.machine(); K.put(e, b_, 'h', c(per)); e.call(fn, fregs={4: d_}); w = int(d_ * 65536); return e.read(A(lg), 4) == w and K.get(e, b_ + 4, 'h') == w * c(per) >> 16, d_ > .5
        trial(f'C{i}', f'[{lg:04X}] = duty x 65536, [{b_ + 4:04X}] = on-time in counts', 40, duty)
    # --- D: slow sensors: the filtered count, then the value
    ilag = lambda new, old, wt: int(new + int(f32((1 - wt / 256) * (old - new)))) & 65535
    for sec, fn, src, cell, wt, out, f_, name in (('D1', 0x56F4, 0x402E, 0x410C, 0xC00BA, 0x4108, None, 'outside pressure'), ('D2', 0x5798, 0x405C, 0x4114, 0xAF92C, 0x4110, lambda w: -150. + 250. * w * 5 / 65536, 'input 28, which nothing reads'), ('D3', 0x5980, 0x4060, 0x412C, 0xAF930, 0x4128, lambda w: tab(0xAF480, w * 5 / 65536), 'intake air'), ('D4', 0x5A20, 0x402C, 0x4134, 0xC009C, 0x4130, lambda w: w * 20 / 65536, 'battery'), ('D5', 0x658C, 0x405E, 0x4148, 0xAF92E, 0x4144, None, 'coolant')):
        def one(src=src, cell=cell, wt=wt, out=out, f_=f_, fn=fn):
            e = K.machine(); n, o_ = ri(3000, 60000), ri(3000, 60000); K.put(e, src, 'h', n); K.put(e, cell, 'h', o_); K.put(e, out, 'f', 0.); e.call(fn); w = ilag(n, o_, c(wt)); r_ = K.get(e, cell, 'h'); v = K.get(e, out, 'f'); return abs(r_ - w) <= 1 and (f_ is None or near(v, f_(r_), .05)), n > o_
        trial(sec, f'{name}: [{cell:04X}] = filtered converter count, new reading weighs {c(wt)}/256', 60, one)
    def ped(): e = K.machine(); a_, b_ = ri(0, 65535), ri(0, 65535); K.put(e, 0x4036, 'h', a_); K.put(e, 0x4038, 'h', b_); e.call(0x5834); return g(e, 'h', 0x4120, 0x4122) == [a_, b_], a_ % 2
    trial('D6', '[4122] = second pedal sensor count at the start', 20, ped)
    # --- E: crank tooth decoder
    def gap(x):
        """one tooth: 0x0073F2"""
        o = dict(x); s = x[0x4165]; miss = x[0x4190]
        if s > 36: o.update(restart(o)); s = 36
        s = rb(0x11968 + 2 * s); o[0x4165] = s; o[0x4192] = min(x[0x4192] + miss + 1, 255) if x[0x4165] <= 36 else min(miss + 1, 255)
        o[0x4188] = o[0x4188] + 10. * (miss + 1); o[0x418E] = min(o[0x418E] + 1, 255); st = o[0x418D]; t_, tp = x[0x417C], x[0x4180]
        ratio = lambda k_: int(t_ >= min(int(f32(tp * k_)), 0xFFFFFFFF))
        def longer(k_):
            r_ = ratio(k_); o[0x4188] += 20. * r_; return r_
        if st == 3:
            if s in (28, 10): o[0x418D] = 2; o[0x418E] = 0
        elif st == 2:
            r_ = longer(C(0xD8AF8)); o[0x418D] = o[0x418D]
            if r_: o[0x418D] = 1; o[0x4165] = (s + rb(0x119B2 + o[0x418E])) & 255
            elif o[0x418E] >= 5: o.update(restart(o)); o[0x4193] = 1
        elif st == 1:
            if x[0x4171] == 1 and x[0x418F] >= 1 and x[0x418C]: pass
            else:
                n_ = 18 if longer(C(0xD8AFC)) else 34
                if n_ != s: o[0x418F] = 0
                else: o[0x418F] = min(x[0x418F] + 1, 255)
                o[0x4165] = n_
            o[0x418D] = 3
        elif st == 0:
            if t_ >= rl(0xA2C28) & ~7: o[0x418E] = 1
            if o[0x418E] >= 3 and longer(C(0xD8AF8)): o[0x418D] = 1; o[0x4165] = 33; o[0x4178] = x[0x4184]
        else: o.update(restart(o))
        return o
    def restart(o): return {0x4165: 36, 0x418D: 0, 0x418E: 0, 0x4192: 0, 0x4188: 0., 0x417C: 0xFFFFFFFF, 0x418C: 0, 0x4190: 0}
    KIND = {0x4188: 'f', 0x417C: 'w', 0x4180: 'w', 0x4178: 'w', 0x4184: 'w'}
    def teeth():
        tp = ri(3000, 60000); x = {0x4165: ch(list(range(37)) + [9, 27, 36, 36]), 0x418D: ch([0, 1, 2, 3]), 0x418E: ch([0, 1, 2, 3, 4, 5, 255]), 0x4192: ch([0, 20, 254, 255]), 0x4190: ch([0, 0, 0, 2]), 0x4188: 10. * ri(0, 70), 0x4180: tp, 0x417C: int(tp * ch([.3, .6, .9, 1.1, 1.6, 1.8, 3.])), 0x4171: ch(B), 0x418F: ch([0, 1, 254, 255]), 0x418C: ch(B), 0x4193: 0, 0x4178: 5, 0x4184: 77, 0x4170: 2}
        if ch([0, 0, 0, 1]): x[0x417C] = rl(0xA2C28) + ri(-1, 1)
        e = K.machine({0x7716: 0, 0x76C2: 0}); [K.put(e, a_, KIND.get(a_, 'b'), v) for a_, v in x.items()]; e.call(0x73F2); w = gap(x); bad = {hex(a_): (K.get(e, a_, KIND.get(a_, 'b')), v) for a_, v in w.items() if (abs(K.get(e, a_, 'f') - v) > .01 if a_ == 0x4188 else K.get(e, a_, KIND.get(a_, 'b')) != v)}
        if bad and not getattr(K, 'told', 0): K.told = 1; print('  tooth', {hex(a_): v for a_, v in x.items()}, bad)
        return not bad, (x[0x418D], w[0x4193])
    trial('E1', 'one crank tooth: [4192] teeth since the search began, at most 255; [4193] := 1 when the gap did not come within 5 teeth; [4190] teeth the timer counted as missed, always 0 here; [4171] = engine cranking cold; [4178] := [4184] at the first gap', 1200, teeth)
    def slot():
        t_, pd, last_, s, en, ign = ri(0, 2**32 - 1), ri(1000, 90000), ri(0, 2**32 - 1), ri(0, 36), ch([1, 1, 1, 0]), ch([0, 2, 2]); PRE.clear(); PRE.update({(0xFFFFF434, 4): t_, (0xFFFFF6D0, 4): pd}); e = K.machine({0x73F2: 0, 0x75DE: 0, 0x773A: 0}); PRE.clear()
        [e.write(A(a_), 4, v) for a_, v in ((0x417C, 555), (0x4178, last_), (0x4174, 3))]; [K.put(e, a_, 'b', v) for a_, v in ((0x4165, s), (0x418C, en), (0x4170, ign))]; e.call(0x7368); go = en == 1 and rb(0x11969 + 2 * s) & 128 != 0
        return [e.read(A(a_), 4) for a_ in (0x4184, 0x4180, 0x417C, 0x4178, 0x4174)] == [t_, 555, pd, t_ if go else last_, (t_ - last_) % 2**32 if go else 3], go
    trial('E2', '[4184] = time of this tooth, 4 MHz counts; at every third tooth [4174] = time of the last 30 degrees, [4178] = time of that tooth', 250, slot)
    def spd():
        s = ri(0, 23); pd = ri(2000, 90000); e = K.machine(); ring = [ri(2000, 90000) for _ in range(6)]; i_ = ri(0, 5); n = ch([0, 3, 4, 5, 6, 255]); t_ = ri(0, 2**32 - 1); [e.write(A(0x41A0 + 4 * j), 4, v) for j, v in enumerate(ring)]; [e.write(A(a_), 4, v) for a_, v in ((0x4174, pd), (0x4184, t_), (0x4158, 1), (0x4154, 0), (0x416C, 0))]; K.put(e, 0x41B9, 'b', i_); K.put(e, 0x41B8, 'b', n); K.put(e, 0x4150, 'f', 9.); e.call(0x7B14, regs={4: s})
        j = (i_ + 1) % 6; ring[j] = pd; m = min(n + 1, 255); full = m >= 6; return [e.read(A(a_), 4) for a_ in (0x4154, 0x416C)] == [pd, t_] and g(e, 'b', 0x41B9, 0x41B8) == [j, m] and e.read(A(0x4158), 4) == (sum(ring) if full else 1) and near(K.get(e, 0x4150, 'f'), C(0x7C04) / sum(ring) if full else 9., .5), full
    trial('E3', '[4154] = time of the last 30 degrees, [416C] = when that was, [41B9] place in the ring of six, [41B8] how many since the start: rpm comes from six', 200, spd)
    def clr(): e = K.machine(); [K.put(e, a_, 'b', 7) for a_ in (0x41B8, 0x4164)]; K.put(e, 0x4160, 'f', 3.); e.call(0x7A98); z = (g(e, 'b', 0x41B8, 0x4164), K.get(e, 0x4160, 'f'), e.read(A(0x4154), 4)); d_, n = 10. * ri(0, 90), ri(0, 255); K.put(e, 0x4188, 'f', d_); K.put(e, 0x4192, 'b', n); K.put(e, 0x41B8, 'b', 5); e.steps = 0; e.call(0x7AB8); return z == ([0, 0], 0., 0x7FFFFFFF) and near(K.get(e, 0x4160, 'f'), d_) and g(e, 'b', 0x4164, 0x41B8) == [(n - 1) & 255, 0], n % 2
    trial('E4', 'position found: [4160] degrees and [4164] teeth it took; speed starts anew', 30, clr)
    def extr():
        e = K.machine(); e.call(0x7BB2); z = [K.get(e, a_, 'f') for a_ in (0x41BC, 0x41C0, 0x41C4, 0x41C8, 0x41CC)]; e.steps = 0; s = ch([33, 15, 34, 18, 5, 36]); tp, t_ = ri(3000, 90000), ri(3000, 90000); K.put(e, 0x4165, 'b', s); e.write(A(0x4180), 4, tp); e.write(A(0x417C), 4, t_); e.call(0x7C24); r_ = t_ / tp; w = [1., 10., 10., 0., 0.]
        if s != 36: w[0] = r_; k_ = {33: 1, 15: 1, 34: 4, 18: 2}.get(s, 3); w[k_] = min(w[k_], r_) if k_ in (1, 2) else max(w[k_], r_)
        return z == [1., 10., 10., 0., 0.] and all(near(a_, b_, .01) for a_, b_ in zip([K.get(e, q_, 'f') for q_ in (0x41BC, 0x41C0, 0x41C4, 0x41C8, 0x41CC)], w)), s
    trial('E5', 'tooth time ratios, switched off by 0x0C00AA = 0: [41BC] now, [41C0] smallest at the gap, [41C4] smallest at the second gap of slot 18, [41C8] largest elsewhere, [41CC] largest at slot 34', 150, extr)
    def arm(): a_ = ch(B); e = K.machine({0xE6E4: 0}); K.put(e, 0x4191, 'b', a_); K.put(e, 0x4190, 'b', 5); e.call(0x7338); return g(e, 'b', 0x4191, 0x4190) == [1, 5 if a_ else 0], a_
    trial('E6', '[4191] = the timer for a missing tooth is running; [4190] := 0', 20, arm)
    def rst(): e = K.machine({0xE6E4: 0, 0x71CC: 0}); [K.put(e, a_, 'b', 7) for a_ in (0x4171, 0x4191, 0x4193, 0x4192, 0x4190, 0x41B8, 0x418C, 0x4170, 0x4166)]; e.call(0x7034); return g(e, 'b', 0x4171, 0x4191, 0x4193, 0x4192, 0x4190, 0x41B8) == [0] * 6 and g(e, 'b', 0x419C, 0x419D) == [1, 1] and K.get(e, 0x419A, 'h') == 65535, ri(0, 1)
    trial('E7', 'start values of the crank decoder', 20, rst)
    def en(): a_ = ch(B); e = K.machine({0x7886: 0}); [K.put(e, q_, 'b', v) for q_, v in ((0x418C, a_), (0x4193, 7), (0x418F, 7), (0x4170, 2))]; e.call(0x75DE, regs={4: 0}); return g(e, 'b', 0x418C, 0x4193, 0x418F) == ([1, 7, 7] if a_ else [1, 0, 0]), a_
    trial('E8', '[4193] goes back to 0 when the position is found again', 20, en)
    def stop_():
        bit_, n, ig, t_ = ch(B), ch([0, 5, 65535]), ch([0, 1, 2]), ch(B); PRE.clear(); PRE[(0xFFFFF6E8, 2)] = bit_; e = K.machine({0x7160: 0}); PRE.clear(); R(e, (0x419C, 'b', 0), (0x419D, 'b', 0), (0x419A, 'h', n), (0x4170, 'b', ig), (0x415C, 'b', t_)); e.call(0x79F4)
        return K.get(e, 0x419C, 'b') == bit_ and K.get(e, 0x419D, 'b') == 1 and K.get(e, 0x419A, 'h') == n and K.get(e, 0x415C, 'b') == int(t_ or (1 if ig == 2 else bit_)), (bit_, ig == 2)
    trial('E9', 'engine stopped: [419C] = no crank tooth in time, [419D] = no cam pulse in time, which is always 1 here; [419A] passes since a cam pulse', 120, stop_)
    def tooth(): e = K.machine(); R(e, (0x419C, 'b', 1), (0x419D, 'b', 1), (0x4170, 'b', 0), (0x415C, 'b', 1), (0x419A, 'h', 9)); e.call(0x7A4C); z = K.get(e, 0x419C, 'b'); e.steps = 0; e.call(0x7A6E); return z == 0 and K.get(e, 0x419A, 'h') == 0 and K.get(e, 0x419D, 'b') == 1, ri(0, 1)
    trial('E10', 'a crank tooth puts [419C] to 0, a cam pulse [419A]', 20, tooth)
    def puls():
        n, s, ok_, mk, st = ch([10, 28, 29, 30, 35]), ch([0, 0, 0, 5]), ch([1, 1, 0]), ch([1, 1, 0]), ch([0, 1, 2]); e = K.machine(); R(e, (0x41D2, 'b', n), (0x41D1, 'b', mk), (0x41D0, 'b', st), (0x4165, 'b', s), (0x4166, 'b', ok_), (0x41D3, 'b', 0)); e.call(0x7D26); go = ok_ == 1 and s == 0
        return g(e, 'b', 0x41D1, 0x41D0, 0x41D2) == ([1, (1 if n + 1 == 30 else 2) if mk else st, 0] if go else [mk, st, n + 1]), (go, mk)
    trial('E11', '[41D1] = slot 0 was passed once, so the next turn can be counted', 200, puls)
    def off_(): v = ch(B); e = K.machine(); K.put(e, 0x41D1, 'b', 1); K.put(e, 0x41D0, 'b', 1); e.call(0x7D12, regs={4: v}); return K.get(e, 0x41D1, 'b') == v, v
    trial('E12', '[41D1] := 0 when the test is stopped', 20, off_)
    # --- F: throttle motor counters, chip test, loader answer, rounding
    def mot(): HOLD[(0xFFFFF5A2, 2)] = 15; e = K.machine(); HOLD.clear(); [K.put(e, a_, 'h', 9) for a_ in (0x41D4, 0x41D6)]; K.put(e, 0x41D8, 'b', 5); e.call(0x7DDA); z = g(e, 'h', 0x41D4, 0x41D6) + g(e, 'b', 0x41D8); e.steps = 0; a_, b_ = ri(0, 4000), ri(0, 4000); K.put(e, 0x41D4, 'h', a_); K.put(e, 0x41D6, 'h', b_); e.call(0x7E98); return z == [0, 0, 0] and K.get(e, 0x41D8, 'b') == 1 and (e.reg(0xFFFFF592, 2), e.reg(0xFFFFF590, 2)) == (a_, b_), a_ % 2
    trial('F1', 'throttle motor bridge: [41D4], [41D6] = on-time of the two sides, of 4000; [41D8] = both counters run together', 30, mot)
    def chipt(): q_ = [ch(B) for _ in range(4)]; it = iter(q_); e = K.machine({0x6BF0: 0}); e.stub(0x6E68, fn=lambda m: m.R.__setitem__(0, next(it))); e.call(0x6CD0); b_ = q_[:]; f1 = b_.pop(0) or b_.pop(0); w = 0 if not f1 else 1 if (b_.pop(0) or b_.pop(0)) else 2; return K.get(e, 0x414C, 'b') == w, w
    trial('F2', '[414C] = register test of the driver chip at power-on: 0 good, 1 failed twice, 2 good at the second try', 80, chipt)
    def kind(): v = ch([0, 1, 2]); e = K.machine({0xBE9A0: 0x1FE}); [K.put(e, a_, 'b', 0) for a_ in (0x6AD0, 0x6B1A, 0x6B1B)]; K.put(e, 0x414C, 'b', v); e.call(0x2A428); return g(e, 'b', 0x6AD0, 0x6B1A, 0x6B1B) == [int(v == 0), int(v == 1), int(v == 2)], v
    trial('F3', 'who reads [414C]: 1 sets [6B1A], 2 sets [6B1B]', 30, kind)
    def load():
        m = ch([2, 0x42, 3, 1]); n = ch([1, 1, 2]); e = K.machine({0x11F6: 0}); e.write(A(0x809C), 4, 1); e.write(A(0x80AC), 4, 1); buf = 0xFFFFBE00; [e.write(buf + i, 1, v) for i, v in enumerate((0x10, n, 0, 0, m))]; [K.put(e, a_, 'b', 9) for a_ in (0x80B0, 0x80B1, 0x80B2, 0x80B3)]; e.call(0x1A0A, regs={4: buf}); w = [127, 2, 16, 18] if m not in (2, 0x42) else [127, 2, 16, 19] if n != 1 else [80, 1, m, 9]; return g(e, 'b', 0x80B0, 0x80B1, 0x80B2, 0x80B3) == w, (m in (2, 0x42), n)
    trial('F4', 'boot loader answer: [80B0] service + 64, or 127 = refused; [80B1] data bytes; [80B2], [80B3] the data (service refused, reason)', 60, load)
    def flo():
        k_ = ch([0, 1, 2]); v = [T.f2b(f32(u(-900, 900))), 0x7F800000, 0x7FC00000][k_]; e = K.machine(); e.write(A(0xB718), 4, 0); e.call(0x3DAC, fregs={4: T.b2f(v)}) if k_ == 0 else None
        if k_: e.stub(0x3EB4, fn=lambda m: m.FR.__setitem__(0, v)); e.call(0x3DAC)
        return e.read(A(0xB718), 4) == (0, 1100, 1101)[k_], k_
    trial('F5', '[B718] = 1100 when infinity was rounded, 1101 for not-a-number, else left alone', 60, flo)
    K.done()
