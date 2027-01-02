#!/usr/bin/env python3
"""Item 855 (plan row 655): the small routines named by their shape.
   python3 scripts/trace/emu_shape_named_routines.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(855); M.K = K; B = [0, 1]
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
    random.seed(855)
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
    import json, os
    HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.join(HERE, '..', '..') if os.path.isdir(os.path.join(HERE, '..', '..', 'disassembly')) else os.getcwd()
    CH = {0x0C36C: [0x0C374], 0x0C370: [0x0C3DA], 0x1774A: [0x17A46, 0x17A72, 0x17A7C], 0x17D32: [0x17DEA, 0x17DF4], 0x1FE34: [0x20468, 0x204F8, 0x2053E], 0x21F34: [0x21F70, 0x21F90, 0x21FE0, 0x22230, 0x22292], 0x21F66: [0x22210, 0x224DA], 0x2272C: [0x22746, 0x22760, 0x22B9E], 0x23278: [0x235F8, 0x238B2], 0x240C8: [0x23EB8, 0x24024], 0x243AC: [0x243B6, 0x2487C], 0x258C6: [0x25BA8, 0x25978], 0x258D4: [0x259E0, 0x25B28], 0x261A8: [0x261B2, 0x2627E], 0x263DC: [0x26406, 0x265AE, 0x26410, 0x26470, 0x264A0], 0x26642: [0x26650, 0x26698, 0x266E0], 0x27D66: [0x27D78, 0x27D86, 0x27E34, 0x280CC], 0x2BEF6: [0x2BF00, 0x2BF54], 0x2EF26: [0x2F718, 0x2F768], 0x2EF4C: [0x2F22A, 0x2EFD2], 0x2FF7C: [0x2FF8E, 0x2FFA2, 0x2FFE0, 0x301E4], 0x33376: [0x3388C, 0x338E2], 0x333E6: [0x339E4, 0x33F9E], 0x34596: [0x34C54, 0x34D2E], 0x36062: [0x36962, 0x36848], 0x37570: [0x3757E, 0x376EC], 0x38928: [0x38D34, 0x38940], 0x38932: [0x389C4, 0x38BD2, 0x38C50], 0x399E0: [0x399FE, 0x39B1E, 0x39D1C], 0x39E0C: [0x39E20, 0x39E4A], 0x39E16: [0x39E6E, 0x39F42], 0x3A226: [0x3A32E, 0x3A350], 0x3C396: [0x3C3F4, 0x3C440, 0x3C6E0], 0x3E6CC: [0x3E766, 0x3E77E], 0x3E6D6: [0x3E766, 0x3E7C0], 0x4B4D8: [0x5A928], 0x530B8: [0x530C2, 0x530E4], 0x53228: [0x53248, 0x5336A, 0x533DE, 0x53498, 0x53546], 0x535A0: [0x5390A, 0x535CA, 0x53610, 0x5363A, 0x536BC], 0x539B0: [0x53AF8, 0x53A76, 0x539C8], 0x53C16: [0x53D78, 0x53C44, 0x53C7E, 0x53C2C], 0x55568: [0x555A0, 0x55896], 0x55572: [0x558AC, 0x55716, 0x556F0, 0x556A0, 0x55856], 0x559C4: [0x559CE, 0x559D8], 0x588F0: [0x58944, 0x58992], 0x58920: [0x5892A, 0x58944], 0x5E994: [0x5E99E, 0x5E9F0], 0x6290C: [0x6297E, 0x62A46, 0x6291E], 0x6B4C4: [0x6B4CE, 0x6B5AE], 0x6B864: [0x6B872, 0x6B8B6, 0x6B93C], 0x6BAD8: [0x6BAE2, 0x6BB52], 0x6C000: [0x6C00A, 0x6C2A8], 0x6CAF4: [0x6CAFE, 0x6CB98], 0x6D20C: [0x6D222, 0x6D27A, 0x6D2DE, 0x6D3A8, 0x6D4C0], 0x6D890: [0x6DA84, 0x6DA9E, 0x6DB50, 0x6DB80], 0x6E47C: [0x6E486, 0x6E50E], 0x6FC14: [0x6FC70, 0x6FC56], 0x710C8: [0x710D2, 0x71152], 0x712C2: [0x714A4, 0x7132C], 0x717A8: [0x717DA, 0x717EC], 0x72F54: [0x72F5E, 0x73006], 0x7C9E8: [0x7C9F2, 0x7CA4C], 0x7CB1A: [0x7CB30, 0x7CC30, 0x7CCD0], 0x7CE72: [0x7CE80, 0x7CEF4, 0x7CF94], 0x7F584: [0x7F58E, 0x7F5EE], 0x80538: [0x8054A, 0x806AC, 0x806BC, 0x8070E], 0x822D0: [0x822DE, 0x8232E, 0x823C4], 0x83AC6: [0x83ADC, 0x83EC0, 0x83F48, 0x83F8E, 0x84028], 0x84E6C: [0x84E80, 0x85068], 0x84E76: [0x84F86, 0x85164], 0x85D88: [0x85D9A, 0x85DE8, 0x85E5C, 0x85EE2], 0x85F8C: [0x85F96, 0x85FFC], 0x860A4: [0x860B2, 0x8611A, 0x8614E], 0x88270: [0x8827A, 0x88350], 0x8D908: [0x8D912, 0x8D982], 0x8DC30: [0x8DC80, 0x8DCE4, 0x8DD1A], 0x8E1F6: [0x8E202, 0x8E202], 0x8E2A0: [0x8E2AE, 0x8E2DE, 0x8E346], 0x8FA3A: [0x8FA54, 0x8FA78, 0x8FAA4, 0x8FAEC, 0x8FB58], 0x8FC10: [0x8FC1A, 0x8FC8A], 0x900AA: [0x9021A, 0x90334], 0x90F92: [0x90F9E, 0x90F9E], 0x90FFC: [0x91008, 0x91008], 0x9123C: [0x91246, 0x91292], 0x95A90: [0x95AA4, 0x95C10], 0x95A9A: [0x95B7E, 0x95D28], 0x95E58: [0x95E6C, 0x95FD0], 0x95E62: [0x95F42, 0x960EA]}
    ST = {0x03788: {0x12B4: 0}, 0x08FB8: {0x4272: 0}, 0x10C1E: {0x5BAA: 1}, 0x1CB1C: {0x61E0: 1}, 0x1F3D0: {0x6310: 1}, 0x26634: {0x69E4: 1, 0x69E5: 1, 0x69E6: 1, 0x69E7: 1}, 0x2E364: {0x7235: 1}, 0x3BCCC: {0x7CE6: 255}, 0x3DBF4: {0x7E55: 1}, 0x3DD46: {0x7E50: 1}, 0x3EA5A: {0x7E75: 0}, 0x432B0: {0x80C8: 255}, 0x44132: {0x81AC: 255}, 0x469C6: {0x829C: 0}, 0x46A3A: {0x829D: 0}, 0x46A42: {0x82A0: 0}, 0x475A8: {0x831D: 1}, 0x57B90: {0x8D75: 0}, 0x58A84: {0xB018: 1}, 0x58AA0: {0x8E17: 1}, 0x5940A: {0x8E30: 1}, 0x616E4: {0x9128: 0}, 0x662C4: {0x61E0: 0}, 0x6B410: {0x9544: 255}, 0x6C3CE: {0x9584: 0}, 0x6E5BC: {0x964E: 255}, 0x6E5C4: {0x964E: 255}, 0x7CB28: {0xA232: 1}, 0x7F678: {0xA36C: 0}, 0x7F8C8: {0xA374: 1}, 0x7FADC: {0xA37E: 0}, 0x7FC80: {0xA38C: 0}, 0x7FC88: {0xA38D: 0}, 0x827FC: {0xA44A: 0}, 0x87074: {0xA59C: 1}, 0x8707C: {0xA59C: 0}, 0x87EF0: {0xA5DE: 0}, 0x8C31E: {0xA827: 2}, 0x8CEC2: {0xA83C: 0}, 0x8CECA: {0xA83D: 0}, 0x8CED2: {0xA840: 0}, 0x8CEDA: {0xA841: 0}, 0x8CF38: {0xA84A: 0}, 0x8CF40: {0xA849: 255}, 0x8D186: {0xA84C: 0}, 0x8D18E: {0xA84D: 0}, 0x8D2D8: {0xA854: 0}, 0x8D2E0: {0xA855: 0}, 0x8DA1C: {0xA882: 255}, 0x8DA24: {0xA882: 255}, 0x97514: {0x8E30: 0}, 0x9CA10: {0xB450: 0}, 0xA85FC: {0xAF72: 0}}
    def chain(fn, **pre):
        log = []; e = K.machine(); [e.stub(c_, r0=1, fn=(lambda m_, c_=c_: log.append(c_))) for c_ in set(CH[fn])]; puts(e, *[(a_, 'b', v_) for a_, v_ in pre.items()]) if pre else None; e.call(fn); return log
    itc = iter(sorted(CH))
    def ch1(): f_ = next(itc); return chain(f_) == CH[f_], f_
    trial('A1', 'each list routine calls exactly the routines named in its label comment, in that order', len(CH), ch1)
    its = iter(sorted(ST))
    def st1():
        f_ = next(its); cells = ST[f_]; e = K.machine(); [e.write(0xFFFF0000 + a_, 1, v_ ^ 0x55) for a_, v_ in cells.items()]; e.call(f_); return all(e.read(0xFFFF0000 + a_, 1) == v_ for a_, v_ in cells.items()), f_
    trial('B1', 'each one-value routine writes the value named in its label comment', len(ST), st1)
    def cp():
        f_, s_, d_ = ch([(0x1EC20, 0x8CA0, 0x62CE), (0x5305E, 0x65BF, 0x8A48)]); v_ = ri(0, 255); e = K.machine(); R(e, (s_, 'b', v_), (d_, 'b', v_ ^ 1)); e.call(f_); return g(e, 'b', d_)[0] == v_, f_
    trial('B2', '[62CE] = [8CA0] and [8A48] = [65BF]', 40, cp)
    def eq():
        f_, s_, d_ = ch([(0x27D78, 0x8CAA, 0x6A84), (0x559D8, 0x5FB5, 0x8C54)]); v_ = ri(0, 3); e = K.machine(); R(e, (s_, 'b', v_), (d_, 'b', 9)); e.call(f_); return g(e, 'b', d_)[0] == (v_ == 1), (f_, v_ == 1)
    trial('B3', '[6A84] = 1 only when [8CAA] = 1, [8C54] = 1 only when [5FB5] = 1', 40, eq)
    def rd(): v_ = ri(0, 2); e = K.machine(); R(e, (0x96A0, 'b', v_)); e.call(0x281CC); return e.R[0] == (v_ == 1), v_ == 1
    trial('B4', '0x0281CC answers 1 when [96A0] = 1', 12, rd)
    def cond():
        f_, q_, ans, t_ = ch([(0x2FA6C, 0x22F92, 1, 0x2FA94), (0x2FB6C, 0x22F92, 1, 0x2FB88), (0x38D34, 0x22F92, 1, 0x38D4C), (0x3D552, 0x2F8EA, 1, 0x3D698), (0x3D56A, 0x2F8EA, 0, 0x3D698), (0x664CA, 0x582AC, 0, 0x66626)]); a_ = ri(0, 1); log = []; e = K.machine({q_: a_}); e.stub(t_, r0=0, fn=lambda m_: log.append(t_)); e.call(f_); return bool(log) == (a_ == ans), (f_, a_)
    trial('C1', 'the "when stopped", "while cranking" and "while running" routines go on only with that answer', 120, cond)
    def awake():
        f_, t_ = ch([(0x4AFB2, 0x23016), (0x4AFEA, 0x1BFEC)]); v_ = ri(0, 2); log = []; e = K.machine(); e.stub(t_, r0=0, fn=lambda m_: log.append(1)); R(e, (0x8EDC, 'b', v_)); e.call(f_); return bool(log) == (v_ == 0), (f_, v_ == 0)
    trial('C2', '0x04AFB2 and 0x04AFEA go on only with [8EDC] = 0', 40, awake)
    def lk():
        m_, s_ = ri(0, 2), ch([0, 20, 5, 255]); e = K.machine({0x5CC9A: m_}); R(e, (0x34D8, 'b', s_), (0xACF6, 'b', 7)); e.call(0x9148E); return g(e, 'b', 0xACF6)[0] == (1 if m_ == 1 and s_ not in (0, 20) else 7), m_ == 1 and s_ not in (0, 20)
    trial('C3', '[ACF6] = 1 when [8ECC] holds 1 and the leak test step is not 0 or 20', 60, lk)
    def con(): f_, v_ = ch([(0x5D308, 128), (0x5D50E, 40), (0x5D73E, 128)]); e = K.machine(); e.call(f_); return e.R[0] & 255 == v_, f_
    trial('D1', 'the three constant answers: 128, 40 and 128 (the number for "nothing")', 15, con)
    def off(): f_, a_ = ch([(0x5E788, 0x36BA), (0x5E798, 0x36BC)]); v_ = ri(0, 255); e = K.machine(); e.call(f_, regs={4: v_}); return g(e, 'h', a_)[0] == (v_ << 8 | v_ ^ 255), f_
    trial('D2', '0x05E788 / 0x05E798 keep a byte and its inverse in [36BA] / [36BC]', 20, off)
    TS = {0x7E6D2: ([25848, 25852], [805780]), 0x7E714: ([25856, 25860], [805840]), 0x7E7D0: ([25864, 25868], [805860]), 0x7E82A: ([34308, 34312], [805888]), 0x7E864: ([34348, 34352], [805908]), 0x7E890: ([34316, 34324, 34332], [805944]), 0x7E8C0: ([34320, 34328, 34336], [805948]), 0x7E8F2: ([34340, 34344], [806028]), 0x7E91E: ([33884, 33888], [806056]), 0x7E94A: ([34748, 34752], [806068]), 0x7E976: ([33872, 33876, 33880], [806072]), 0x7E9B4: ([36072, 36076], [806136, 806140]), 0x7EADC: ([34356, 34360], [806168]), 0x7EB08: ([34364, 34368, 34372], [806220]), 0x7EB38: ([34376, 34380], [806260]), 0x7EB7A: ([34384, 34388], [806272]), 0x7EBA6: ([34392, 34396], [806292]), 0x7EBD2: ([34400, 34404, 34408], [806312]), 0x7EC42: ([34412, 34416], [806344]), 0x7ECD0: ([27292, 27296], [806356]), 0x7EE00: ([34420, 34424], [806360])}
    itt = iter([(f_, k_) for f_ in sorted(TS) for k_ in B] * 2)
    def tst():
        f_, k_ = next(itt); cells, cals = TS[f_]; ans = set()
        for c_ in cals:
            t_ = C(c_); val = t_ if k_ else t_ + max(abs(t_) * .1, 1.); e = K.machine(); R(e, (0x6624, 'f', 3000.), *[(a_, 'f', val if i_ == 0 else 0.) for i_, a_ in enumerate(cells)]); e.call(f_); ans.add(e.R[0])
        return (0 in ans) if k_ else ans == {1}, k_
    trial('E1', 'each processor test answers 0 when its results add up to the fixed answer in ROM and 1 when they do not (the motor target only from 500 rpm)', 2 * 2 * len(TS), tst)
    K.done()
