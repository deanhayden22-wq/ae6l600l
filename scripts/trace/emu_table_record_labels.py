#!/usr/bin/env python3
"""Item 853 (plan row 653): the labels of the table records.
   python3 scripts/trace/emu_table_record_labels.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(853); M.K = K; B = [0, 1]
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
    random.seed(853)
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
    import definition_tables as X
    from multiprocessing import Pool
    DEF = {0xAA888: 0xC0C94, 0xAA8B0: 0xC0CB4, 0xAA8C4: 0xC0CC4, 0xAA8D8: 0xC0CD4, 0xAA8EC: 0xC0CE4, 0xAA900: 0xC0CF4, 0xAA914: 0xC0D28, 0xAA928: 0xC0D60, 0xAA93C: 0xC0D98, 0xAA980: 0xC0E7C, 0xAA99C: 0xC0EC4, 0xAA9B8: 0xC0F58, 0xAA9D4: 0xC1150, 0xAA9F0: 0xC1340, 0xAAE8C: 0xC3708, 0xAB004: 0xC3C3C, 0xAB020: 0xC3D3C, 0xAC338: 0xCC830, 0xAC5A8: 0xCCD30, 0xAC5BC: 0xCCD78, 0xAC5D0: 0xCCDA0, 0xAC5E4: 0xCCDC0, 0xAC7B0: 0xCD118, 0xAC7C4: 0xCD14C, 0xAC7D8: 0xCD155, 0xAC7EC: 0xCD165, 0xAC8D0: 0xCD2E6, 0xAC8E4: 0xCD306, 0xAC8F8: 0xCD326, 0xAC90C: 0xCD346, 0xAC920: 0xCD366, 0xAC934: 0xCD386, 0xAD0A4: 0xCE5F8, 0xAD0B8: 0xCE640, 0xAD37C: 0xCEDBC, 0xAD390: 0xCEDE0, 0xAD3A4: 0xCEE00, 0xAD3D8: 0xCEE60, 0xAD3EC: 0xCEE80, 0xAD55C: 0xCF6B0, 0xAD578: 0xCF704, 0xAD5E8: 0xCF8B8, 0xAD604: 0xCF95C, 0xAD674: 0xCFD30, 0xAD690: 0xCFEF0, 0xAD6C8: 0xD0244, 0xAD6E4: 0xD0404, 0xAD700: 0xD05C4, 0xAD738: 0xD07E8, 0xAD754: 0xD0994, 0xAD770: 0xD0B40, 0xAD78C: 0xD0CEC, 0xAD7E0: 0xD106C, 0xADA24: 0xD2560, 0xADB38: 0xD319D, 0xADC14: 0xD3288, 0xADFAC: 0xD38A0, 0xAE000: 0xD39A8, 0xAE134: 0xD3C2C, 0xAE31C: 0xD4714, 0xAE338: 0xD48D4, 0xAE354: 0xD4A94, 0xAE370: 0xD4C54, 0xAE38C: 0xD4DC8, 0xAE54C: 0xD5394, 0xAE568: 0xD53C4, 0xAE584: 0xD53F4, 0xAE5A0: 0xD5424, 0xAE5BC: 0xD5454, 0xAE680: 0xD5904, 0xAE69C: 0xD5AC4, 0xAEB20: 0xD6F34, 0xAEB48: 0xD6F74, 0xAEB70: 0xD6FB4, 0xAEBD4: 0xD7054, 0xAF0AC: 0xD7EE8, 0xAF0C8: 0xD8084, 0xAF144: 0xF8B54, 0xAF22C: 0xF9004, 0xAF248: 0xF9284, 0xAF264: 0xF9504, 0xAF29C: 0xF9788, 0xAF2B8: 0xF98A0, 0xAF2D4: 0xF99E0, 0xAF2F0: 0xF9C60, 0xAF30C: 0xF9EE0, 0xAF45C: 0xD8C9C, 0xAF468: 0xD8DA8, 0xAF480: 0xD8F34, 0xAF4B0: 0xD91E0, 0xAF8D8: 0xDA96C, 0xAF8F4: 0xDAC34}    # record -> numbers of the defined table
    INP = {0xAA888: ('6364',), 0xAA8B0: ('6350',), 0xAA8C4: ('6364',), 0xAA8D8: ('6364',), 0xAA8EC: ('6364',), 0xAA900: ('6350',), 0xAA914: ('5CA0',), 0xAA928: ('5CA0',), 0xAA93C: ('5CA0',), 0xAA980: ('6898', '6624'), 0xAA99C: ('6898', '6624'), 0xAA9B8: ('8558', '6624'), 0xAA9D4: ('8558', '6624'), 0xAA9F0: ('8558', '6624'), 0xAAE8C: ('6898',), 0xAB004: ('620C', '6624'), 0xAB020: ('620C', '6624'), 0xAC338: ('6350',), 0xAC45C: ('6350',), 0xAC484: ('6350',), 0xAC498: (None,), 0xAC4AC: ('6624',), 0xAC4E8: ('62F8',), 0xAC5A8: ('7F6C',), 0xAC5BC: ('6624',), 0xAC5D0: ('62DC',), 0xAC5E4: ('64D8',), 0xAC7B0: ('6624',), 0xAC7C4: ('620C',), 0xAC7D8: ('6350',), 0xAC7EC: ('6350',), 0xAC8D0: ('6350',), 0xAC8E4: ('6350',), 0xAC8F8: ('6350',), 0xAC90C: ('6350',), 0xAC920: ('6350',), 0xAC934: ('6350',), 0xACE0C: (None,), 0xACE6C: ('7A44',), 0xACF64: ('63CC',), 0xACF78: ('63CC',), 0xAD0A4: ('6624',), 0xAD0B8: ('63C4',), 0xAD37C: ('62E4',), 0xAD390: ('6350',), 0xAD3A4: ('6350',), 0xAD3D8: ('6350',), 0xAD3EC: ('6350',), 0xAD470: ('6350',), 0xAD55C: ('6624', '6350'), 0xAD578: ('6624', '6350'), 0xAD5E8: ('6350', '63F8'), 0xAD604: ('6350', '63F8'), 0xAD63C: (None, '6354'), 0xAD658: ('63F8', '6624'), 0xAD674: ('63F8', '6624'), 0xAD690: ('63F8', '6624'), 0xAD6AC: (None,), 0xAD738: ('7324', '6624'), 0xAD754: ('7324', '6624'), 0xAD770: ('7324', '6624'), 0xAD78C: ('7324', '6624'), 0xAD7E0: ('4130', '6210'), 0xAD864: ('63C4', '6624'), 0xADA24: ('6898', '6624'), 0xADAFC: (None,), 0xADB10: ('620C',), 0xADB38: ('6624',), 0xADB9C: ('6350',), 0xADBB0: ('6350',), 0xADC14: ('6364',), 0xADDE0: ('6624',), 0xADFAC: ('6364',), 0xADFC0: ('6624',), 0xADFD4: ('6624',), 0xADFF4: (None,), 0xAE00C: ('81F4',), 0xAE020: ('81F8',), 0xAE134: ('6624',), 0xAE164: ('800C',), 0xAE26C: ('6624',), 0xAE278: ('6624',), 0xAE31C: ('63F8', '679C'), 0xAE338: ('63F8', '679C'), 0xAE354: ('63F8', '679C'), 0xAE370: ('63F8', '679C'), 0xAE38C: ('6624', '63F8'), 0xAE450: ('6350', '63F8'), 0xAE46C: ('6350', '63F8'), 0xAE530: ('6350', '6364'), 0xAE54C: ('63F8', '6624'), 0xAE568: ('63F8', '6624'), 0xAE584: ('63F8', '6624'), 0xAE5A0: ('63F8', '6624'), 0xAE5BC: ('63F8', '6624'), 0xAE648: ('6364', '6898'), 0xAE664: ('63F8', '7F4C'), 0xAE680: ('63F8', '7F4C'), 0xAE69C: ('63F8', '7F4C'), 0xAEB20: ('6350',), 0xAEB48: ('6350',), 0xAEB70: ('6350',), 0xAEBD4: ('6350',), 0xAF0AC: (None, '6634'), 0xAF0C8: (None, '6634'), 0xAF144: ('679C',), 0xAF22C: ('8558', '679C'), 0xAF248: ('8558', '679C'), 0xAF264: ('8558', '679C'), 0xAF29C: ('679C', None), 0xAF2B8: ('679C', None), 0xAF2D4: ('64D8', '679C'), 0xAF2F0: ('64D8', '679C'), 0xAF30C: ('64D8', '679C'), 0xAF468: ('40E0',), 0xAF4B0: ('4150', '4130'), 0xAF5CC: ('6354',), 0xAF830: (None,), 0xAF84C: (None,), 0xAF868: (None,), 0xAF884: (None,), 0xAF8D8: ('63F8', '6624'), 0xAF8F4: ('63F8', '6624')}    # record -> cells that arrive (None: worked out, or not a float)
    PTR = {0xAF238: 0xAF22C, 0xAF254: 0xAF248, 0xAF270: 0xAF264, 0xAF2A8: 0xAF29C, 0xAF2C4: 0xAF2B8, 0xAF2E0: 0xAF2D4, 0xAF2FC: 0xAF2F0, 0xAF318: 0xAF30C}    # address -> record it lies in
    FLAT = [0xAC45C, 0xAC484, 0xAC498, 0xAC4AC, 0xACE0C, 0xACE6C, 0xAD470, 0xAD6AC, 0xADB9C, 0xADFC0, 0xADFD4, 0xADFF4, 0xAE00C, 0xAE020, 0xAE164, 0xAE26C, 0xAE530, 0xAE648, 0xAE664, 0xAF5CC]
    fl = lambda v_: [x_ for y_ in v_ for x_ in (fl(y_) if isinstance(y_, list) else [y_])]
    use = {r_: fs_ for v_ in X.records().values() for r_, fs_ in v_}; data = lambda r_: X.L4(r_ + (12 if X.D.is_2d(X.C, r_) else 8))
    T_ = {t_.address: t_ for t_ in X.defs.load().tables if t_.address}
    itd = iter(sorted(DEF))
    def rec1(): r_ = next(itd); return data(r_) == DEF[r_] and DEF[r_] in T_, r_
    trial('A1', 'the record points at the numbers of the table named in the label', len(DEF), rec1)
    ita = iter(sorted(DEF))
    def rec2():
        r_ = next(ita); t_ = T_[DEF[r_]]; own = [X.L4(r_ + 4 + 4 * i_) for i_ in range(1 + X.D.is_2d(X.C, r_))]; return all(x_.address in own for x_ in t_.axes if x_.address), r_
    trial('A2', 'the record holds the scales of that table', len(DEF), rec2)
    itp = iter(sorted(PTR))
    def pt(): a_ = next(itp); r_ = PTR[a_]; return a_ == r_ + 12 and X.D.is_2d(X.C, r_) and a_ not in use and r_ in use and X.L4(a_) in T_, a_
    trial('A3', 'eight labels sit on the data pointer inside a record; no routine uses that address as a record', len(PTR), pt)
    itf = iter(FLAT)
    def flat(): r_ = next(itf); v_ = fl(X.D.read_table(X.C, r_)['values']); return max(v_) == min(v_), r_
    trial('A4', 'the 20 records called flat hold one value in every cell', len(FLAT), flat)
    itn = iter(sorted(set(INP) - set(FLAT) - set(DEF)))
    def nflat(): r_ = next(itn); v_ = fl(X.D.read_table(X.C, r_)['values']); return max(v_) > min(v_), r_
    trial('A5', 'the other records without a definition are not flat', len(set(INP) - set(FLAT) - set(DEF)), nflat)
    J = {}
    for r_ in INP: [J.setdefault(f_, []).append(r_) for f_ in use[r_]]
    with Pool(4) as p_: res = dict(zip(sorted(J), p_.starmap(X.P.probe, [(f_, J[f_], 2500, 8) for f_ in sorted(J)], chunksize=1)))
    itm = iter(sorted((r_, i_) for r_, v_ in INP.items() for i_, c_ in enumerate(v_) if c_))
    def meas():
        r_, i_ = next(itm); seen = set()
        for f_ in use[r_]: v_ = res[f_][r_]; seen |= set(v_['ax'][i_]) | set((v_.get('dep') or [[], []])[i_])
        ok_ = INP[r_][i_] in seen
        if not ok_: print('   ', hex(r_), i_, INP[r_], seen)
        return ok_, INP[r_][i_]
    trial('B1', 'the cell named in the label arrives at that scale of the record', sum(1 for v_ in INP.values() for c_ in v_ if c_), meas)
    K.done()
