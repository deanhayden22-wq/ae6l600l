#!/usr/bin/env python3
"""Item 857 (plan row 657): routines that only go on to another one.
   python3 scripts/trace/emu_jump_routines.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(857); M.K = K; B = [0, 1]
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
    random.seed(857)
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
    J = [(39508, 41382), (39936, 41600), (58626, 293180), (58670, 301690), (58768, 304756), (58774, 304838), (58780, 304890), (59474, 59252), (63004, 36028), (63124, 25366), (63346, 25366), (67948, 67920), (78798, 78882), (102698, 103408), (113716, 113648), (127924, 128120), (127928, 128146), (130626, 132282), (133072, 133114), (141084, 142518), (141088, 142518), (141092, 142518), (141096, 142518), (141114, 141152), (141118, 142256), (141122, 142468), (143984, 145642), (143988, 145642), (144002, 144436), (144034, 144472), (151012, 151256), (153808, 153822), (155904, 155908), (156658, 156946), (156662, 157060), (157652, 160440), (164352, 169808), (164358, 169808), (164364, 164368), (192264, 194654), (192304, 193684), (192308, 193872), (192312, 193218), (195176, 195220), (195432, 195464), (195460, 195478), (195898, 195980), (195902, 196222), (202250, 202270), (203366, 203784), (207706, 209038), (214418, 216486), (214432, 216534), (221274, 221986), (223914, 223922), (223918, 224072), (224312, 224324), (224320, 224532), (226668, 226686), (226682, 226744), (228200, 228212), (228204, 228434), (228208, 228512), (229752, 230082), (233056, 234148), (234788, 234796), (235616, 235662), (235620, 235858), (238110, 238566), (240528, 241242), (246644, 246692), (246648, 247536), (246674, 247062), (247786, 247808), (249158, 250394), (254644, 254652), (254648, 254802), (255164, 255172), (255168, 255308), (291298, 290254), (307068, 371476), (307074, 371500), (308446, 371068), (308452, 371236), (308458, 371242), (327908, 328226), (331272, 334416), (343080, 343274), (354980, 776468), (362746, 362852), (362750, 362852), (362780, 362898), (363148, 623588), (371236, 388214), (371242, 388354), (372370, 374032), (372376, 374132), (391290, 392712), (403738, 404110), (419260, 421780), (424754, 438744), (439376, 440086), (440148, 440938), (440228, 440938), (447978, 448674), (460648, 460712), (463656, 464498), (465586, 465658), (465590, 466144), (472288, 477518), (481470, 503256), (510742, 511438), (511598, 512112), (512460, 512786), (513286, 513364), (513290, 513568), (522586, 522594), (522590, 522760), (524176, 524184), (524180, 524230), (527440, 530590), (527444, 530608), (527448, 527940), (527480, 527772), (531234, 531274), (531270, 531846), (532336, 532766), (532388, 532766), (532928, 533772), (533008, 533772), (533984, 533992), (533988, 534274), (535144, 538990), (539076, 541478), (541560, 543096), (543220, 544140), (543294, 544140), (545362, 548116), (554500, 555822), (557408, 558244), (557412, 558244), (578456, 579316), (578514, 579768), (580652, 580670), (581264, 582134), (583048, 585570), (588368, 588680), (589990, 590008), (590822, 590830), (590826, 590856), (592226, 593916), (615868, 616080), (641740, 624960), (641746, 624970), (641752, 624976), (641758, 624986), (641764, 625026), (647626, 680226), (647632, 670700), (681942, 689316), (681948, 689282), (695672, 694488), (696156, 694976)]
    I = [(8412, 59656), (8436, 59668), (8460, 59680), (8484, 59692), (8604, 59760), (10212, 62198), (10260, 62226), (10500, 62838)]
    hi = 0xFFFF0000
    it = iter(J)
    def jump():
        a_, t_ = next(it); e = K.machine(); e.writes.clear(); g = {i_: 0x1230 + i_ for i_ in range(4, 8)}; e.call(a_, regs=dict(g), stop_at=(t_,))
        r_ = [i_ for i_ in range(4, 8) if e.R[i_] != g[i_]]
        ok = e.pc == t_ and e.steps <= 4 and len(e.writes) == (4 if a_ == 0xA9F5C else 0) and (r_ == [4] and e.R[4] == {0x56AA4: 0, 0xE852: 0x10000}[a_] if a_ in (0x56AA4, 0xE852) else r_ == [])
        return ok, e.steps
    trial('A1', 'each jump reaches its routine within four instructions, writes nothing (0x0A9F5C: one cell) and hands over the same values (0x056AA4 sets r4 = 0, 0x00E852 an error number)', len(J), jump)
    ii = iter(I)
    def irq(): a_, t_ = next(ii); e = K.machine(); e.stub(0x2B8C); e.call(a_, stop_at=(t_,)); return e.pc == t_, a_
    trial('A2', 'each interrupt entry reaches its routine', len(I), irq)
    def half():
        fn, ts = R.choice([(0x2FA84, (0x2FAA6,)), (0x2FD42, (0x2FD5A, 0x2FDE0))]); v_ = R.choice([0, 1, 2]); e = K.machine(); e.write(hi + 0x65F1, 1, v_); n_ = []
        for t_ in ts: e.stub(t_, fn=lambda m_, t_=t_: n_.append(t_))
        e.call(fn); return n_ == (list(ts) if v_ == 0 else []), v_
    R = random.Random(857)
    trial('B1', 'two run their part only while [65F1] = 0', 60, half)
    K.fuzz('B2', 0x44DE0, {0x81BA: ('b', [0, 1]), 0x8224: ('h', [0, 5, 65534, 65535])}, lambda x: {0x8224: 0 if x[0x81BA] else min(x[0x8224] + 1, 65535)}, 120, text='calls since the last knock')
    K.done()
