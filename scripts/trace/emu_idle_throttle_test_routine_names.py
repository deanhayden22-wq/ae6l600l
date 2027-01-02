#!/usr/bin/env python3
"""Item 864 (plan row 664): idle, throttle, air pump and self-test routines named after their job.
   python3 scripts/trace/emu_idle_throttle_test_routine_names.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(864); M.K = K; B = [0, 1]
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
    random.seed(864)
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
    TG = [(328226, [34796]), (329898, [35052, 35056, 35076]), (340162, [35404]), (340196, [35408]), (344204, [35604]), (349420, [35860, 35864]), (352098, [35992, 35994, 36000]), (353240, [36008]), (353698, [36013, 36047, 36048]), (358836, [36140, 36190]), (366492, [36408]), (368742, [36464]), (369654, [36458]), (369816, [36478]), (371378, [13932, 13934, 13936]), (387186, [36642]), (403838, [37464]), (404038, [37465]), (404110, [37466, 37492, 37496, 37498]), (465658, [38832, 38836]), (490068, [40870]), (499338, [41337]), (595086, [44278]), (769118, [27292, 27296, 38744, 38748]), (769944, [33836]), (770856, [33856, 34124]), (776128, [34712]), (776468, [36060, 36064]), (525642, [41902]), (528018, [41978]), (528960, [41979]), (397542, [37060]), (397600, [37044]), (397804, [14024, 37059]), (347122, [35724]), (346904, [35745]), (347064, [35708]), (346580, [35740]), (347928, [35728]), (368564, [36452]), (350722, [35928]), (458522, [38699]), (458696, [38698]), (459144, [38720]), (459330, [38721]), (342646, [35548]), (443528, [38268]), (393666, [36977]), (341430, [35484, 35486, 35493]), (500114, [41318]), (689560, [15524]), (459748, [38722]), (773446, [34348]), (773050, [34376]), (512708, [41536]), (464818, [38813]), (490382, [39492]), (355768, [36100]), (333144, [35140]), (334014, [35124]), (342282, [35480]), (351012, [35960]), (386926, [14014]), (386932, [36612]), (466196, [38844]), (330276, [35080, 35083]), (330312, [35090]), (334580, [35330]), (358444, [36179]), (406508, [37604]), (465372, [38836]), (491842, [39476]), (510704, [41517]), (525616, [41908]), (534532, [42060]), (588336, [43952]), (624960, [45128, 45129]), (624976, [45133, 45134]), (625026, [45135, 45136]), (680226, [44558])]
    import struct
    R = random.Random(864); hi = 0xFFFF0000
    def reach(fn, want, tries=60):
        """run fn on random memory; return the wanted cells it wrote"""
        e = K.machine(); got, rd_ = set(), {}; r0, w0 = e.read, e.write; live = [0]
        def rd(a_, n_, *k_):
            a_ &= 0xFFFFFFFF
            if live[0] and 0xFFFF2000 <= a_ < 0xFFFFBF00: rd_.setdefault(a_, n_)
            return r0(a_, n_, *k_)
        def wr(a_, n_, v_, *k_):
            if live[0]: got.add(a_ & 0xFFFF)
            return w0(a_, n_, v_, *k_)
        e.read, e.write = rd, wr
        for _ in range(tries):
            for c_, n_ in list(rd_.items()):
                v_ = struct.unpack('>I', struct.pack('>f', R.choice([0., 1., -1., R.uniform(-50, 120), R.uniform(0, 7000), R.uniform(0, 1.5)])))[0] if n_ == 4 else R.choice([0, 1, 65535, R.randint(0, 5000)]) if n_ == 2 else R.choice([0, 0, 1, 1, 1, 2, 255, R.randint(0, 255)])
                try: w0(c_, n_, v_)
                except Exception: pass
            live[0] = 1; e.steps = 0
            try: e.call(fn, regs={4: R.choice([0, 0, 1, 2, 3]), 5: R.choice([0, 1])}, fregs={4: R.uniform(0, 100)}, max_steps=60000)
            except Exception: pass
            live[0] = 0
            if want <= got: break
        return got & want
    itg = iter(TG)
    def a1(): fn, ws = next(itg); return reach(fn, set(ws)) == set(ws), len(ws) > 1
    trial('A1', 'each routine writes the cells its text says it writes', len(TG), a1)
    INF = [0, 1, 2, 9374, 9375, 9376, 65534, 65535]
    def sat(v): return min(v + 1, 65535)
    K.fuzz('B1', 0x6C488, {0x64C4: ('f', (0.0, 90.0)), 0x21F4: ('f', (0.0, 30.0))}, lambda x: {0x957C: ('f', max(x[0x64C4] - x[0x21F4], 0))}, 150, text='pedal opening by sensor 2 over its rest value')
    K.fuzz('B2', 0x703E4, {0x972B: ('b', [0, 2, 3, 4]), 0x972A: ('b', [0, 1, 2, 3])}, lambda x: {0x9742: int(x[0x972B] >= 3 or x[0x972A] >= 2)}, 120, text='fault level flag: throttle from 3 or pedal from 2')
    K.fuzz('B3', 0x70242, {0x9756: ('b', [0, 1, 7])}, lambda x: {0x9741: int(x[0x9756] != 0)}, 40, text='fuel cut from 3000 rpm is asked when the fault byte is not 0')
    K.fuzz('B4', 0xA6122, {0x4130: ('f', (9.0, 13.0))}, lambda x: {0xAE0E: int(not x[0x4130] < 10.9)}, 120, text='battery gate: from 10.9 V')
    K.fuzz('B5', 0x5782C, {0x8D3A: ('h', [0, 1, 300, 32767, 32768, 65535])}, lambda x: {0x8D53: int(x[0x8D3A] >= 32768)}, 60, text='motor drives closed when its output is negative')
    K.fuzz('B6', 0x55B24, {0x8C70: ('f', (-5.0, 16.0)), 0x8C78: ('b', [0, 1])}, lambda x: {0x8C78: 0 if x[0x8C70] < 0 else 1 if x[0x8C70] > 10.4 else x[0x8C78]}, 200, text='torque cap falls fast: on over 10.4, off under 0')
    def ask(): v_ = R.choice([0xFF, 0xA5, 0, 1, 0x5A]); e = K.machine(); e.write(hi + 0x36F4, 1, v_); e.call(0x582AC); return e.R[0] == {0xFF: 1, 0xA5: 2}.get(v_, 0), v_
    trial('B7', 'code storing mode: FF = 1, A5 = 2, else 0', 60, ask)
    def prog(): a_ = ri(0, 9); b_ = R.choice([a_, ri(0, 9)]); e = K.machine(); e.write(hi + 0x979D, 1, a_); e.call(0x717B2, regs={4: b_}); return e.read(hi + 0x979D, 1) & 255 == (a_ + 1 if a_ == b_ else 255), a_ == b_
    trial('B8', 'program step counter goes on only in the right order, else FF', 80, prog)
    def rom(): i_ = ri(0, 3); e = K.machine(); e.call((0x5D1E0, 0x5D1E6, 0x5D1EC, 0x5D1F2)[i_]); return e.R[0] & 255 == K.rom[0xD97F0 + i_], i_
    trial('B9', 'four scan tool answers are fixed ROM bytes', 40, rom)
    def ones(): fn, c_ = R.choice([(0x633EC, 0x92E0), (0x633EC, 0x92E4), (0x719DC, 0x97B0), (0x719DC, 0x97B4)]); e = K.machine(); e.call(fn); return K.get(e, c_, 'f') == 1.0, c_
    trial('B10', 'cam valve gains and the judged fuel correction start at 1.0', 40, ones)
    K.done()
