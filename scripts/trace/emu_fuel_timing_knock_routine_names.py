#!/usr/bin/env python3
"""Item 863 (plan row 663): fuel, timing and knock routines named after their job.
   python3 scripts/trace/emu_fuel_timing_knock_routine_names.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(863); M.K = K; B = [0, 1]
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
    random.seed(863)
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
    TG = [(197716, [29528]), (197822, [29524, 29552]), (198702, [29556, 29584, 29588, 29592]), (209038, [30640, 30644]), (214436, [30851, 30883]), (214904, [30852, 30884]), (216402, [30847, 30885]), (221986, [31168, 31170, 31176, 31219, 31220]), (223586, [31136]), (226820, [31392, 31404, 31409]), (227052, [31408]), (229720, [31549, 31550, 31551]), (230082, [31476]), (236318, [31700, 31713]), (238128, [31768, 31769]), (240292, [31848]), (249162, [12764, 32104, 32119]), (257366, [32460, 32464]), (257880, [32493, 32510]), (261282, [32532, 32536, 32540, 32544, 32548, 32552, 32556, 32560, 32564]), (262810, [32608]), (263288, [32652, 32676, 32678, 32680]), (263354, [32628, 32640, 32641, 32642, 32652]), (263446, [32642]), (263456, [32642]), (266288, [32704]), (267704, [32788, 32796, 32798, 32799]), (268628, [32813]), (268748, [32814, 32816]), (268802, [32812]), (268872, [32813, 32823]), (268926, [32804, 32821]), (269284, [32800, 32808]), (274136, [32948]), (274810, [32968, 32986]), (280820, [33332]), (284626, [33357]), (284660, [33363]), (324300, [33870]), (326312, [34168]), (326624, [34260, 34263, 34609]), (327168, [34720, 34724, 34732, 34736]), (327410, [34728, 34764]), (229120, [31416]), (284272, [33308]), (235662, [31692]), (246772, [32004]), (246848, [32016]), (243728, [31955]), (270062, [32885]), (256524, [12802]), (224902, [31264]), (225142, [31272]), (225898, [31304]), (226138, [31316]), (226450, [31320]), (212942, [30720]), (238846, [31776]), (228818, [31452]), (229306, [12728]), (271500, [32872]), (229268, [12724, 12728]), (238096, [31752, 31756]), (270052, [32890, 32892]), (273960, [32940]), (282776, [33296]), (289188, [33441]), (324204, [33870, 34124]), (211428, [30672, 30676]), (212894, [30712]), (216088, [30846]), (216264, [30848]), (216302, [30844]), (217880, [30896]), (223922, [31244]), (224072, [31240]), (224328, [31252]), (228212, [31412]), (228976, [31424]), (219296, [31056]), (220962, [31044]), (234796, [31656]), (235112, [31664]), (247660, [32032]), (288686, [33438]), (268460, [32776]), (275698, [33000]), (272946, [32900]), (285174, [33376]), (248494, [32046]), (251532, [32164]), (273242, [32940])]
    import struct
    R = random.Random(863); hi = 0xFFFF0000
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
    K.fuzz('B1', 0x45098, {0x6364: ('f', (-20.0, 60.0)), 0x8210: ('f', (-20.0, 60.0))}, lambda x: {0x8210: min(x[0x6364], x[0x8210])}, 150, text='lowest intake air temperature is kept')
    for s_, fn, flag, cnt in (('B2', 0x30C10, 0x7C9D, 0x7442), ('B3', 0x39E4A, 0x7C04, 0x7C02)): K.fuzz(s_, fn, {flag: ('b', [0, 1, 2]), cnt: ('h', INF)}, lambda x, f=flag, c=cnt: {c: sat(x[c]) if x[f] == 1 else 0}, 150, text='count of passes while the flag is 1, else 0')
    K.fuzz('B4', 0x457D2, {0x824D: ('b', [0, 1])}, lambda x: {0x824D: 1 if x['fr4'] < 1500 else 0 if x['fr4'] >= 1600 else x[0x824D]}, 200, fregs={4: ('f', (1400.0, 1700.0))}, text='low rpm flag for fine learning: on under 1500, off from 1600')
    K.fuzz('B5', 0x4F2CC, {0x8434: ('f', [-1.0, 0.0, 0.5, 30.0])}, lambda x: {0x844E: int(not x[0x8434] > 0)}, 60, text='plate target without pedal: 1 when the target is not over 0')
    K.fuzz('B6', 0x35318, {0x63CC: ('f', (0.0, 300.0)), 0x726C: ('b', [0, 1]), 0x78B0: ('f', [0.0, 1000.0, 76700.0, 76799.0])}, lambda x: {0x78B0: x[0x78B0] if x[0x726C] else min(x[0x63CC] + x[0x78B0], 76800.0)}, 200, text='air since the start is summed up to 76800, not while cranking')
    K.fuzz('B7', 0x37FBA, {0x65FC: ('f', (30.0, 70.0)), 0x7AEE: ('b', [0, 1]), 0x7AEC: ('h', [0, 321, 322, 900]), 0x31B8: ('b', [0, 7, 254, 255])}, lambda x: {0x31B8: min(x[0x31B8] + 1, 255) if x[0x65FC] >= 50 and not x[0x7AEE] and x[0x7AEC] >= 322 else x[0x31B8]}, 200, text='trips count one more once per start, at 50 km/h and 322 counts (330 s) after cranking')
    def start(): fn, c_, k_, w_ = R.choice([(0x3A210, 0x7C08, 'f', 8000.0), (0x3A210, 0x7C0C, 'f', 8000.0), (0x42E28, 0x80AC, 'h', 65535), (0x3D68C, 0x7DA4, 'f', 1.0)]); e = K.machine(); e.call(fn); return K.get(e, c_, k_) == w_, c_
    trial('B8', 'start values: rpm limits 8000, boot counter all ones, injector time scale 1.0', 60, start)
    CUTS = [0x7C9D, 0x7CB8, 0x7CBC, 0x7CD5, 0x7CE5, 0x7CE8, 0x7CF4, 0x7CF9, 0x7D11, 0x7D2E, 0x7D48]
    K.fuzz('B9', 0x3AAA4, {c_: ('b', [0] * 14 + [1]) for c_ in CUTS}, lambda x: {0x7C68: int(any(x[c_] == 1 for c_ in CUTS))}, 200, text='any cut: 1 when one of eleven cuts is on')
    K.fuzz('B10', 0x40520, {0x7F82: ('b', (0, 255))}, lambda x: {0x7F82: 0}, 20, text='unused idle byte is cleared')
    K.done()
