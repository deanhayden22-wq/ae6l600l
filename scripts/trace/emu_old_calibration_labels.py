#!/usr/bin/env python3
"""Item 852 (plan row 652): the old labels on calibration numbers.
   python3 scripts/trace/emu_old_calibration_labels.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(852); M.K = K; B = [0, 1]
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
    random.seed(852)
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
    import definition_tables as X, table_probe as Q
    from multiprocessing import Pool
    VAL = {0x14004: 80.0, 0x4BBAC: 66.7, 0xC0BAD: 2.0, 0xC0BC8: 24.3643, 0xC0BCC: 1.7, 0xC0BD0: 12800.0, 0xC0BD4: 12.0, 0xC0BDC: 0.1, 0xC0BE0: 0.0967, 0xC0BE4: 5.0, 0xC0BE8: 1900.0, 0xC0BF0: -90.0, 0xC0BF8: -2.0, 0xC0BFC: 0.5, 0xC0C94: -70.3125, 0xC0CB4: -100.0, 0xC0CC4: -35.1562, 0xC0CD4: -35.1562, 0xC0CE4: -35.1562, 0xC0D28: -15.0703, 0xC0D60: -1.0, 0xC0D98: 0.0, 0xC0E7C: 25.0, 0xC1598: 1.039, 0xCBC09: 22.0, 0xCC4A8: 1.0, 0xCC508: 6700.0, 0xCC50C: 6680.0, 0xCC510: 6700.0, 0xCC514: 6680.0, 0xCC518: 9.6684, 0xCC528: 313.605, 0xCC830: 0.5, 0xCC868: -75.7812, 0xCC89C: 0.0, 0xCC8BC: 0.0, 0xCCD30: 0.0, 0xCCDA0: 14.7, 0xCCDC0: 14.7, 0xCE6CC: -100.0, 0xCF6B0: 0.0, 0xCF704: 0.0, 0xCF8B8: 0.4492, 0xCF95C: 0.4492, 0xCFEF0: 14.7, 0xD07E8: -2.3438, 0xD0994: -2.3438, 0xD0B40: -2.3438, 0xD0CEC: -2.3438, 0xD29AE: 38.0, 0xD29B0: 100.0, 0xD29B2: 38.0, 0xD29DE: 70.0, 0xD29EE: 90.0, 0xD2A34: 0.0, 0xD2A40: -39.0, 0xD2A44: -20.0, 0xD2A50: 120.0, 0xD2A54: 60.0, 0xD2A58: 0.0, 0xD2A5C: 13.0, 0xD2A68: 60.0, 0xD2A6C: 0.0, 0xD2A70: 5.0, 0xD2A78: 4000.0, 0xD2A7C: 4000.0, 0xD2A80: 4000.0, 0xD2A84: 4000.0, 0xD2A88: 4000.0, 0xD2A8C: 2800.0, 0xD2A90: 10.0, 0xD2A94: 10.0, 0xD2A98: 69.7, 0xD2A9C: 12000.0, 0xD2AA0: 5.0, 0xD2AA4: 10.0, 0xD2AA8: 7900.0, 0xD2AAC: 8000.0, 0xD2AB0: 0.0, 0xD2AB4: 20.0, 0xD2ABC: 100.0, 0xD2AEC: 700.0, 0xD2AF8: 69.65, 0xD2B00: 10000.0, 0xD2B04: 0.35, 0xD2B10: 0.0, 0xD2D9C: 0.0, 0xD2DA0: 140.0, 0xD2DAC: 1100.0, 0xD2DD8: 1.0, 0xD2EBC: 1700.0, 0xD2ECC: 0.95, 0xD2F6C: 1500.0, 0xD2F7C: 1.25, 0xD31B6: 16.9141, 0xD31D6: 16.9141, 0xD3206: 8.0859, 0xD3216: 8.0859, 0xD3226: 8.0859, 0xD3236: 8.0859, 0xD3288: 0.0, 0xD38A0: 0.0, 0xD3C2C: 16.0, 0xD4A94: 17.6172, 0xD4C54: 17.6172, 0xD4DC8: -100.0, 0xD5904: 0.0, 0xD5AC4: 0.0, 0xD6214: 18.0, 0xD6480: 2.484, 0xD6484: 3.0, 0xD64A4: -0.35, 0xD64A8: 0.6, 0xD6F34: 1700.0, 0xD6F74: 1700.0, 0xD6FB4: 1700.0, 0xD7054: 1700.0, 0xD7E40: 2.5009, 0xD7EE8: 18.3047, 0xD8084: 18.3047, 0xD8E4C: 248.0, 0xD8F34: 248.0, 0xD9024: 248.0, 0xD91E0: 10.944, 0xD932C: 195.8, 0xD933C: 204.8, 0xD934C: 6.21, 0xF104C: 5.0, 0xF1050: 2700.0, 0xF1054: 0.0, 0xF8948: 141.588, 0xF8954: 141.588, 0xF8960: 141.588, 0xF8B54: 168.0, 0xF9788: 500.0, 0xF98A0: 500.0}    # address -> first stored value
    AXP = {(0xC0E7C, 0xC0E54): '6898', (0xC0EC4, 0xC0E94): '6898', (0xC0F58, 0xC0EE8): '8558', (0xC1150, 0xC10E0): '8558', (0xC1340, 0xC12D8): '8558', (0xC3708, 0xC36F8): '6898', (0xCCD30, 0xCCD18): '7F6C', (0xD07E8, 0xD0760): '7324', (0xD0994, 0xD090C): '7324', (0xD0B40, 0xD0AB8): '7324', (0xD0CEC, 0xD0C64): '7324', (0xD2560, 0xD2530): '6898', (0xD7E40, 0xD7E38): '6350'}    # (table numbers, scale) -> cell
    WATCH = {0x3F00C: {0xD2A40: '6354', 0xD2A50: '62FC', 0xD2A54: '62F8', 0xD2A58: '73E8', 0xD2A5C: '65FC', 0xD2A9C: '6624'}, 0x3EBD8: {0xD2A68: '6364'}, 0x3EEB2: {0xD2AA4: '6634', 0xD2AA8: '6624', 0xD2AB0: '6350', 0xD2AB4: '65FC'}, 0x3FCA2: {0xD2AEC: '6624', 0xD2B00: '6624'}, 0x3ED56: {0xD2A90: '>7ED0', 0xD2A94: '>7ED0', 0xD2A98: '>7ED0'}, 0x4004A: {0xD2B10: '6624'}, 0x44188: {0xD2D9C: '63F8', 0xD2DA0: '6350'}, 0x50720: {0xD6480: '65FC', 0xD6484: '88F4'}, 0x3BB6C: {0xCC528: '65FC'}, 0x58E28: {0xD932C: '6350', 0xD933C: '6350', 0xD934C: '65FC'}, 0x139B0: {0xC0BFC: '3234'}, 0x141D6: {0xC0BC8: '620C', 0xC0BCC: '63F8', 0xC0BD0: '6624'}, 0x13B98: {0xC0BD4: '5CA4', 0xC0BDC: '5CA0', 0xC0BE0: '5CA0', 0xC0BE4: '5C98', 0xC0BE8: '6624'}}
    import sh2e_disasm as Z
    T_ = {t_.address: t_ for t_ in X.defs.load().tables if t_.address}; rec = X.records(); flat = lambda v_: [x_ for y_ in v_ for x_ in (flat(y_) if isinstance(y_, list) else [y_])]
    itv = iter(sorted(VAL))
    def val(): a_ = next(itv); return a_ in T_ and abs(float(flat([T_[a_].read(X.C)])[0]) - VAL[a_]) < 1e-3, a_
    trial('A1', 'each number or table in the definition starts at the labelled address; first value as shown by the definition', len(VAL), val)
    itc = iter([(0x4BBA0, 100.), (0x4BBB0, 33.3), (0x4BBF0, 8.0)])
    def code(): a_, v_ = next(itc); return abs(C(a_) - v_) < 1e-4 and any(hex(a_)[2:].upper().zfill(6) in Z.decode(int.from_bytes(X.C[p_:p_ + 2], 'big'), p_)[0].upper() for p_ in range(0x4B900, 0x4BC40, 2)), a_
    trial('A2', 'three numbers of the fuel pump routine stand in the code and are addressed there', 3, code)
    def zero(): i_ = ri(0, 31); return X.C[0xD0740 + i_] == 128 and X.L4(0xAD71C + 12) == 0xD0740 and len(flat(X.D.read_table(X.C, 0xAD71C)['values'])) == 32, i_
    trial('A3', 'record 0x0AD71C has 32 cells at 0x0D0740, all 0.0', 40, zero)
    ita = iter(sorted(AXP))
    def rec1(): t_, a_ = next(ita); return any(a_ in [X.L4(r_ + 4 + 4 * i_) for i_ in range(1 + X.D.is_2d(X.C, r_))] for r_, _ in rec[t_]), a_
    trial('A4', 'the 13 scales stand in the record of the table named in the label', len(AXP), rec1)
    J = {}
    for t_, _ in AXP:
        for r_, fs_ in rec[t_]: [J.setdefault(f_, set()).add(r_) for f_ in fs_]
    with Pool(4) as p_: res = dict(zip(sorted(J), p_.starmap(Q.probe, [(f_, sorted(J[f_]), 2500, 8) for f_ in sorted(J)], chunksize=1)))
    itm = iter(sorted(AXP))
    def meas():
        t_, a_ = next(itm); seen = set()
        for r_, fs_ in rec[t_]:
            for i_ in range(1 + X.D.is_2d(X.C, r_)):
                if X.L4(r_ + 4 + 4 * i_) == a_:
                    for f_ in fs_: seen |= set(res[f_][r_]['ax'][i_]) | set((res[f_][r_].get('dep') or [[], []])[i_])
        return AXP[t_, a_] in seen, AXP[t_, a_]
    trial('B1', 'the cell named in the label arrives at that scale', len(AXP), meas)
    IDS, LOG = {}, {}
    class W(Q.P):    # every watched number carries its own mark in the last bits, so a comparison or a store shows which number it was
        def read(s, a_, n_): return IDS[a_] if n_ == 4 and a_ in IDS else super().read(a_, n_)
        def _exec(s, w_, pc_, *k_):
            if w_ >> 12 == 15 and w_ & 15 in (4, 5):
                x_, y_ = s.FR[w_ >> 8 & 15], s.FR[w_ >> 4 & 15]
                for c_, o_ in ((x_, y_), (y_, x_)):
                    if c_ in LOG: q_ = Q.untag(o_); LOG[c_]['%04X' % q_ if q_ else '*'] = 1
            return super()._exec(w_, pc_, *k_)
        def write(s, a_, n_, v_):
            if n_ == 4 and v_ in LOG and a_ < Q.STACK: LOG[v_]['>%04X' % (a_ & 0xFFFF)] = 1
            super().write(a_, n_, v_)
    keep, Q.P, got = Q.P, W, {}
    for f_, d_ in WATCH.items():
        IDS.clear(); LOG.clear()
        for i_, a_ in enumerate(d_): v_ = X.L4(a_); IDS[a_] = (v_ & ~0x1FF) | i_ + 1 if v_ & 0x7F800000 else 0x3A800001 + i_; LOG[IDS[a_]] = {}
        for z_ in range(400): Q.run(f_, z_)
        for a_ in d_: got[a_] = dict(LOG[IDS[a_]])
    Q.P = keep
    itw = iter([(a_, c_) for d_ in WATCH.values() for a_, c_ in d_.items()])
    def cmpd():
        a_, c_ = next(itw)
        if c_ not in got[a_]: print('   ', hex(a_), c_, got[a_])
        return c_ in got[a_], c_
    trial('C1', 'the routine compares the number with the cell named in the label, or stores it there (timing of the cap)', sum(len(d_) for d_ in WATCH.values()), cmpd)
    K.done()
