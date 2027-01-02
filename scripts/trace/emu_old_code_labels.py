#!/usr/bin/env python3
"""Item 854 (plan row 654): the old labels in the code and on the last tables.
   python3 scripts/trace/emu_old_code_labels.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(854); M.K = K; B = [0, 1]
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
    random.seed(854)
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
    import definition_tables as X, sh2e_disasm as Z, json
    LIT = {0x0E5EC: 0x10A46, 0x0E5F0: 0x0FC04, 0x0E5F4: 0x05840, 0x0E5F8: 0x0D658, 0x0E5FC: 0x0CBAC, 0x0E600: 0x4907C, 0x0E604: 0x09A58, 0x0E608: 0x0D268, 0x0E60C: 0x0CBEE, 0x0E610: 0x035A4, 0x0E614: 0x0FE22, 0x0E618: 0x0A878, 0x0E61C: 0x0D940, 0x0E620: 0x09A14, 0x0E624: 0x08528, 0x0E628: 0x4A94C, 0x0E62C: 0x4AA58, 0x0E630: 0x09A34, 0x0E634: 0x085AC, 0x0E638: 0x0D3DC, 0x0E63C: 0x10D58, 0x0E640: 0x4793C, 0x0E644: 0x48732, 0x0E648: 0x1076A, 0x0E64C: 0x04BCA, 0x0E650: 0x10124, 0x0E654: 0x47B66, 0x0E658: 0x49A7A, 0x0E65C: 0x0C36C, 0x0E660: 0x0A844, 0x0E664: 0x49BA4, 0x0E668: 0x0C370, 0x0E66C: 0x05798, 0x0E670: 0x49CF0, 0x0E674: 0x0D4FC, 0x0E678: 0x0812C, 0x0E67C: 0x0ACFC, 0x0E680: 0x4A03E, 0x0E684: 0x0658C, 0x0E688: 0x05980, 0x0E68C: 0x081C8, 0x0E690: 0x4A420, 0x0E694: 0x4A674, 0x0E698: 0x4A6C6, 0x0E69C: 0x4A6FA, 0x0E6A0: 0x0D8D0, 0x0E6A4: 0x4AE7C, 0x0E6A8: 0x099E4, 0x0E6AC: 0x0D1F4, 0x0E6B0: 0x084D8, 0x0E6B4: 0x0A694, 0x0E6B8: 0x0BB32, 0x0E6BC: 0x07D12, 0x0E6C0: 0x4AE82}    # address in the code -> routine or cell it holds
    VAL = {0x21CAC: 11.025, 0xC3708: 2.0, 0xCBC5A: 200.0, 0xCBC5C: 0.0, 0xCBC62: 0.0, 0xCBF9C: 246.2, 0xCC074: 6.0, 0xCC170: 13.82, 0xCC17C: 10.4, 0xCC180: 3400.0, 0xCC1A8: 6000.0, 0xCC1D8: 50.0, 0xCC1F4: 88.0, 0xCC204: 1.15, 0xCC498: -17.0, 0xCC49C: 1.4, 0xCC4EC: 2250.0, 0xCD6E6: 2.8999, 0xCD746: 1.4248, 0xCE5A4: 0.0031, 0xCEED0: 1000.0, 0xCFA38: 11.6, 0xD05C4: 14.7, 0xD121C: 0.35, 0xD14D0: -0.441, 0xD39A8: -100.0, 0xD8DA8: 11.1514, 0xDA96C: 0.0, 0xDAC34: 0.0}    # address -> first value shown by the definition
    AXS = {0xCC624: [0xCC830, 0xCD155, 0xCD165, 0xCD175, 0xCD2E6, 0xCD306, 0xCD326, 0xCD346, 0xCD366, 0xCD386, 0xCD3A6, 0xCD3C6, 0xCD3E6, 0xCD406, 0xCD426, 0xCD446, 0xCD4A6, 0xCD4E6, 0xCD546, 0xCD5A6, 0xCD5E6, 0xCD666, 0xCD6E6, 0xCD746, 0xCD766, 0xCD848, 0xCD868, 0xCE6CC, 0xCEDE0, 0xCEE00, 0xCEE60, 0xCEE80, 0xCEED0, 0xCF8B8, 0xCF95C, 0xD13B0, 0xD141C], 0xCC664: [0xCD586, 0xCEE40], 0xCCDCC: [0xCD6E6], 0xCE580: [0xCE5A4], 0xD104C: [0xD106C], 0xD1060: [0xD106C], 0xD3988: [], 0xD8D74: [0xD8DA8], 0xDA8E4: [0xDA96C], 0xDA92C: [0xDA96C], 0xDABAC: [0xDAC34], 0xDABF4: [0xDAC34]}    # scale -> table numbers
    DB, H2 = X.C, lambda a_: int.from_bytes(X.C[a_:a_ + 2], 'big')
    FN = json.load(open('disassembly/maps/function_census.json'))['functions']; ENT = {int(f_['entry'], 16) for f_ in FN}
    T_ = {t_.address: t_ for t_ in X.defs.load().tables if t_.address}; rec = X.records(); flat = lambda v_: [x_ for y_ in v_ for x_ in (flat(y_) if isinstance(y_, list) else [y_])]
    loads = lambda lo_, hi_, op_: {((p_ + 4) & ~3) + (H2(p_) & 255) * 4: p_ for p_ in range(lo_, hi_, 2) if H2(p_) >> (12 if op_ == 13 else 8) == op_}
    LD = loads(0xE000, 0xE5EC, 13); itl = iter(sorted(LIT))
    def lit(): a_ = next(itl); return a_ in LD and X.L4(a_) == LIT[a_] and LIT[a_] in ENT, a_
    trial('A1', 'each of the 54 longs 0x00E5EC to 0x00E6C0 is loaded by the task code and holds the entry of the routine in its name', len(LIT), lit)
    itt = iter(range(13)); ttt = lambda i_: X.L4(0x3F80 + 16 * i_ + 12)
    def tsk(): i_ = next(itt); return ttt(i_) in ENT and ttt(9) == 0xE448 and 0xFFFF11C8 + 8 * i_ == X.L4(0x3F80 + 16 * i_ + 8), i_
    trial('A2', '0x003F80 holds 13 task records; the last long is the entry, the one before it the control block', 13, tsk)
    itq = iter(range(4))
    def irq():
        i_ = next(itq); a_ = 0x207C + 24 * i_; v_ = loads(a_, a_ + 14, 13); return 0xE8D8 + 12 * i_ in {X.L4(x_) for x_ in v_} | {H2(x_ + 2) for x_ in v_} | {H2(p_ + 4 + 2 * (H2(p_) & 255)) for p_ in range(a_, a_ + 14, 2) if H2(p_) >> 12 == 9} and a_ in {X.L4(0xFFC50 + 4 * k_) for k_ in range(256)}, i_
    trial('A3', 'each interrupt line entry stands in the vector table 0x0FFC50 and goes to its own report routine', 4, irq)
    itv = iter(sorted(VAL))
    def val(): a_ = next(itv); return abs(float(flat([T_[a_].read(X.C)])[0]) - VAL[a_]) < 1e-3, a_
    trial('A4', 'each table or number of the definition starts at the labelled address', len(VAL), val)
    itx = iter([(a_, t_) for a_, d_ in AXS.items() for t_ in d_])
    def axs(): a_, t_ = next(itx); return (a_ == 0xCCDCC) != any(a_ in [X.L4(r_ + 4 + 4 * i_) for i_ in range(1 + X.D.is_2d(X.C, r_))] for r_, _ in rec[t_]), a_
    trial('A5', 'the scales stand in the records of the tables in their labels; 0x0CCDCC stands in no record at all', sum(len(d_) for d_ in AXS.values()), axs)
    itr = iter([(0xAD090, 8, 0xCE5A4), (0xAD620, 12, 0xCFA38), (0xAD848, 12, 0xD121C), (0xAD928, 12, 0xD1A68)])
    def rcd(): r_, o_, d_ = next(itr); return X.L4(r_ + o_) == d_ and (r_ != 0xAD928 or not any(flat(X.D.read_table(X.C, r_)['values']))), r_
    trial('A6', 'the four records point at the numbers named in the label; those of 0x0AD928 are all 0', 4, rcd)
    itd = iter(range(195))
    def dtc(): i_ = next(itd); w_ = X.L4(0x9A834 + 20 * i_ + 12); return w_ == {16: 0x2BE10, 17: 0x2BE1A}.get(i_, 0x9EF10) and X.L4(0x9A834 + 20 * 195) == 0 and X.L4(0x9A834 + 20 * 195 + 12) == 0x989A4, i_
    trial('A7', '195 records of 20 bytes, each with a permission routine at +12: always yes, except P0851 and P0852, which ask [A39E] and [A39D]', 195, dtc)
    itm = iter([(0x3076, 0xF0), (0x3080, 0xF00)])
    def msk(): p_, v_ = next(itm); return H2(p_) >> 12 == 9 and H2(p_ + 4 + 2 * (H2(p_) & 255)) == v_ and 0x3090 not in loads(0x2C90, 0x3090, 13), v_
    trial('A8', '0x003090 is read as two words, 0x00F0 and 0x0F00, and never as one long: there is no address 0xF00F00', 2, msk)
    ith = iter([0x45C9A, 0x45CE2])
    def hlf(): p_ = next(ith); return ((p_ + 4) & ~3) + (H2(p_) & 255) * 4 == 0x45DD8 and H2(p_) >> 8 == 0xC7 and C(0x45DD8) == .5, p_
    trial('A9', '0x045DD8 = 0.5, addressed at two places in the knock code', 2, hlf)
    def two():
        v_, a_, n_ = ri(0, 65535), 0xFFFFB000 + 2 * ri(0, 9), []; e = K.machine({0xBE81C: 0, 0xBE82C: 0}); w0 = e.write; e.write = lambda x_, s_, d_: (n_.append(d_ & 65535) if x_ == a_ else None, w0(x_, s_, d_))[1]
        e.call(0x11848, regs={4: a_, 5: v_}); return n_ == [v_, v_], a_
    trial('B1', '0x011848 writes one u16 twice to the same address', 40, two)
    def ret(): e = K.machine(); e.R[0] = 5; n_ = ri(0, 9); e.call(0x5D3F8, regs={4: n_}); return e.R[0] == 0, n_
    trial('B2', '0x05D3F8 returns 0', 20, ret)
    def slo():
        n_ = ri(0, 255); got = []; e = K.machine({0xFDB4: 0}); e.stubs[0xFDB4] = (0, None, lambda e_: got.append(e_.R[4])); R(e, (0x5BBF, 'b', n_)); e.call(0x10D58); m_ = n_ + 1 & 255; k_ = next((i_ for i_ in range(7) if m_ >> i_ & 1), None)
        if got != ([5] if k_ is None else [5, 15, 6 + k_]): print('   ', n_, got, k_)
        return got == ([5] if k_ is None else [5, 15, 6 + k_]), k_
    trial('B3', 'the slow list picker sends message 5, then 15 and one of 6 to 12: the lowest bit set in the pass count chooses', 120, slo)
    K.done()
