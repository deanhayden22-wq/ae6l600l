#!/usr/bin/env python3
"""Item 862 (plan row 662): routines below 0x030000 named after their job.
   python3 scripts/trace/emu_routines_below_030000.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(862); M.K = K; B = [0, 1]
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
    random.seed(862)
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
    TG = [(25996, [16708, 16712]), (50684, [17404]), (80640, [23792]), (80666, [23796]), (85486, [23948, 23956]), (85592, [23952, 24092]), (87498, [23916]), (91912, [24148]), (99580, [24502]), (103782, [24752, 24776]), (103980, [24720, 24772, 24780, 24824, 24828]), (105768, [24756]), (105790, [24732]), (106382, [24748, 24844]), (106936, [24916]), (107040, [24943]), (107184, [24906]), (107292, [24944]), (107788, [24876, 24938]), (110372, [24880, 24980, 25002, 25005]), (121518, [25170, 25171, 25172, 25174]), (122014, [8444, 25188]), (127884, [25352]), (128120, [25300]), (132480, [25624]), (142518, [26024, 26025, 26044, 26045]), (144436, [26188, 26192, 26560, 26564]), (144888, [26504, 26508]), (144940, [26512]), (145586, [26196, 26252]), (145642, [26516, 26524, 26532, 26556, 26580, 26584, 26588]), (146068, [26604]), (159656, [27184, 27188]), (192342, [29292, 29293, 29352, 29384]), (176848, [27620]), (138344, [25940]), (100126, [24530, 24531]), (100036, [24517, 24518]), (142468, [26071, 26078]), (99400, [24501]), (137152, [25844]), (195676, [29436]), (195284, [29424]), (146126, [26602, 26606]), (91046, [24099]), (118540, [25076]), (96882, [24282]), (96892, [24322]), (99434, [24496]), (87544, [24033]), (108046, [24940]), (108216, [24941]), (113740, [25028]), (169808, [38675, 38691]), (85280, [23996]), (85902, [23928]), (87666, [24025]), (85642, [24023]), (87758, [24028]), (88552, [24022]), (89092, [23994]), (89820, [24035]), (90232, [23927]), (90268, [23998]), (161532, [27172]), (93642, [24212]), (93916, [24219]), (93944, [24215]), (96034, [24327]), (99636, [24503]), (91480, [24133]), (196222, [12644]), (196514, [29504]), (195238, [29420]), (137650, [25843]), (139824, [25991]), (151722, [26807]), (157264, [27108]), (17136, [16553]), (28668, [16754]), (51052, [17470, 17480]), (65564, [23437]), (85686, [24024]), (87790, [23920]), (89838, [23846]), (93830, [24231]), (93906, [24214]), (142902, [26099]), (143242, [26100]), (148162, [26668]), (159794, [27144]), (162156, [27220]), (189262, [29236, 29238])]
    import struct
    R = random.Random(862); hi = 0xFFFF0000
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
    K.fuzz('B1', 0x16558, {0x4130: ('f', (8.0, 10.5)), 0x5E45: ('b', [0, 1])}, lambda x: {0x5E45: 1 if x[0x4130] < 9.0 else 0 if x[0x4130] >= 9.5 else x[0x5E45]}, 200, text='battery low: on under 9.0 V, off from 9.5 V')
    K.fuzz('B2', 0x164DC, {0x5D9F: ('b', [0, 1])}, lambda x: {0x5D9F: 1 if x['fr4'] < 1350 else 0 if x['fr4'] >= 1375 else x[0x5D9F]}, 200, fregs={4: ('f', (1300.0, 1420.0))}, text='rpm too low: on under 1350, off from 1375')
    K.fuzz('B3', 0x164FE, {0x5DA1: ('b', [0, 1])}, lambda x: {0x5DA1: 1 if x['fr4'] < -5 else 0 if x['fr4'] >= 0 else x[0x5DA1]}, 200, fregs={4: ('f', (-12.0, 8.0))}, text='coolant cold: on under -5 C, off from 0')
    K.fuzz('B4', 0x23A94, {0x726C: ('b', [0, 1, 2]), 0x67EC: ('h', INF)}, lambda x: {0x67EC: 0 if x[0x726C] == 1 else sat(x[0x67EC])}, 200, text='passes since cranking: 0 while cranking, else one more')
    for s_, fn, src, dst in (('B5', 0x1A31C, 0x614A, 0x6170), ('B6', 0x1A220, 0x6148, 0x616F)): K.fuzz(s_, fn, {src: ('h', INF)}, lambda x, s=src, d=dst: {d: int(x[s] >= 9375)}, 120, text='cruise check: 1 from 9375 passes')
    K.fuzz('B7', 0x155CA, {0x20CC: ('f', (0.0, 200.0))}, lambda x: {0x5D6C: ('f', x[0x20CC])}, 60, text='cruise set speed copied for the network')
    K.fuzz('B8', 0x1F38C, {0x44B4: ('f', (0.0, 90.0))}, lambda x: {0x6308: ('f', x[0x44B4])}, 60, text='throttle sensor 1 copied')
    K.fuzz('B9', 0xC5FC, {0x4050: ('h', (0, 65535))}, lambda x: {0x43FC: ('f', x[0x4050] * 5 / 65536)}, 120, text='rear oxygen sensor volts = reading * 5 / 65536')
    def zero(): fn, c_ = R.choice([(0x156CE, 0x5DDC), (0x159E8, 0x5DD6), (0x15C04, 0x5DBA), (0x15EDC, 0x5DE3), (0x15EEE, 0x5D26), (0x16ED2, 0x5E96)]); e = K.machine(); v_ = ri(1, 255); e.write(hi + c_, 1, v_); e.call(fn); return e.read(hi + c_, 1) == 0, v_ > 127
    trial('B10', 'six message bytes are always set to 0', 60, zero)
    def quarter(): i_ = ri(0, 3); e = K.machine(); e.call(0x22E36, regs={4: i_}); return e.read(hi + 0x65F3, 1) == (1, 3, 2, 4)[i_], i_
    trial('B11', 'cylinder now = 1, 3, 2, 4 in the order of firing', 40, quarter)
    trial('B12', 'option number is 2 and the option byte is 0', 4, lambda: (K.cal('b', 0xC21B9) == 2 and K.cal('b', 0xC303A) == 0, ri(0, 1)))
    K.done()
