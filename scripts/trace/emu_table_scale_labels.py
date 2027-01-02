#!/usr/bin/env python3
"""Item 851 (plan row 651): the labels of the table scales.
   python3 scripts/trace/emu_table_scale_labels.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(851); M.K = K; B = [0, 1]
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
    random.seed(851)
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
    from functools import partial
    from multiprocessing import Pool
    PAIR = {(0xC0C94, 0xC0C54): '6364', (0xC0CB4, 0xC0C14): '6350', (0xC0CC4, 0xC0C54): '6364', (0xC0CD4, 0xC0C54): '6364', (0xC0CE4, 0xC0C54): '6364', (0xC0CF4, 0xC0C14): '6350', (0xC0D28, 0xC0D04): '5CA0', (0xC0D60, 0xC0D3C): '5CA0', (0xC0D98, 0xC0D74): '5CA0', (0xC0E3C, 0xC0E24): '6364', (0xC0E7C, 0xC0E6C): '6624', (0xC0EC4, 0xC0EAC): '6624', (0xC0F58, 0xC0F24): '6624', (0xC1150, 0xC111C): '6624', (0xC1340, 0xC1304): '6624', (0xC1800, 0xC1780): '63F8', (0xC1800, 0xC17C0): '6624', (0xC1A80, 0xC1A00): '63F8', (0xC1A80, 0xC1A40): '6624', (0xC1D00, 0xC1C80): '63F8', (0xC1D00, 0xC1CC0): '6624', (0xC1F80, 0xC1F00): '63F8', (0xC1F80, 0xC1F40): '6624', (0xC3608, 0xC3600): '6624', (0xC3BB0, 0xC3B7C): '6364', (0xC3BB0, 0xC3B90): '6420', (0xC3C3C, 0xC3BD8): '620C', (0xC3C3C, 0xC3C04): '6624', (0xC3D3C, 0xC3CD8): '620C', (0xC3D3C, 0xC3D04): '6624', (0xCC868, 0xCC840): '620C', (0xCC89C, 0xCC874): '64D8', (0xCC8BC, 0xCC8A8): '6364', (0xCCD78, 0xCCD38): '6624', (0xCCDA0, 0xCCD88): '62DC', (0xCCDC0, 0xCCDA8): '64D8', (0xCD14C, 0xCD128): 'calc', (0xCE5F8, 0xCE5B8): '6624', (0xCE640, 0xCE618): '63C4', (0xCEDBC, 0xCED74): '62E4', (0xCF6B0, 0xCF680): '6624', (0xCF6B0, 0xCF694): '6350', (0xCF704, 0xCF6D4): '6624', (0xCF704, 0xCF6E8): '6350', (0xCF8B8, 0xCF898): '63F8', (0xCF95C, 0xCF938): '63F8', (0xCFD30, 0xCFCA4): '63F8', (0xCFD30, 0xCFCE8): '6624', (0xCFEF0, 0xCFE64): '63F8', (0xCFEF0, 0xCFEA8): '6624', (0xD0244, 0xD01B8): None, (0xD0244, 0xD01FC): None, (0xD0404, 0xD0378): None, (0xD0404, 0xD03BC): None, (0xD05C4, 0xD0538): None, (0xD05C4, 0xD057C): None, (0xD07E8, 0xD07A4): '6624', (0xD0994, 0xD0950): '6624', (0xD0B40, 0xD0AFC): '6624', (0xD0CEC, 0xD0CA8): '6624', (0xD13B0, 0xD13A4): '63F8', (0xD141C, 0xD1410): '63F8', (0xD14D0, 0xD147C): '63F8', (0xD14D0, 0xD14A8): '6624', (0xD1740, 0xD16DC): '63F8', (0xD1740, 0xD1710): '6624', (0xD2560, 0xD2548): '6624', (0xD319D, 0xD300C): '6624', (0xD31A6, 0xD2F8C): '6350', (0xD31B6, 0xD2F8C): '6350', (0xD31C6, 0xD2F8C): '6350', (0xD31D6, 0xD2F8C): '6350', (0xD3206, 0xD2F8C): '6350', (0xD3216, 0xD2F8C): '6350', (0xD3226, 0xD2F8C): '6350', (0xD3236, 0xD2F8C): '6350', (0xD3288, 0xD3248): '6364', (0xD38A0, 0xD3860): '6364', (0xD3C2C, 0xD3C04): '6624', (0xD4714, 0xD4688): '63F8', (0xD4714, 0xD46CC): '679C', (0xD48D4, 0xD4848): '63F8', (0xD48D4, 0xD488C): '679C', (0xD4A94, 0xD4A08): '63F8', (0xD4A94, 0xD4A4C): '679C', (0xD4C54, 0xD4BC8): '63F8', (0xD4C54, 0xD4C0C): '679C', (0xD4DC8, 0xD4D88): '6624', (0xD4DC8, 0xD4DA8): '63F8', (0xD5394, 0xD5374): '63F8', (0xD5394, 0xD5388): '6624', (0xD53C4, 0xD53A4): '63F8', (0xD53C4, 0xD53B8): '6624', (0xD53F4, 0xD53D4): '63F8', (0xD53F4, 0xD53E8): '6624', (0xD5424, 0xD5404): '63F8', (0xD5424, 0xD5418): '6624', (0xD5454, 0xD5434): '63F8', (0xD5454, 0xD5448): '6624', (0xD54B0, 0xD5464): '6624', (0xD54B0, 0xD549C): '63F8', (0xD5544, 0xD54F8): '6624', (0xD5544, 0xD5530): '63F8', (0xD55D8, 0xD558C): '6624', (0xD55D8, 0xD55C4): '63F8', (0xD5670, 0xD5620): '6624', (0xD5670, 0xD5658): '63F8', (0xD5904, 0xD5878): '63F8', (0xD5904, 0xD58BC): '7F4C', (0xD5AC4, 0xD5A38): '63F8', (0xD5AC4, 0xD5A7C): '7F4C', (0xD6F34, 0xD67C8): '6350', (0xD6F74, 0xD67C8): '6350', (0xD6FB4, 0xD67C8): '6350', (0xD7054, 0xD67C8): '6350', (0xD7E40, 0xD7DF8): '6624', (0xD7EE8, 0xD7EC4): '6634', (0xD8084, 0xD8060): '6634', (0xD8C9C, 0xD8BC4): '4000', (0xD91E0, 0xD918C): '4150', (0xD91E0, 0xD91CC): '4130', (0xF8B54, 0xF8B14): '679C', (0xF9004, 0xF8F84): '8558', (0xF9004, 0xF8FC4): '679C', (0xF9284, 0xF9204): '8558', (0xF9284, 0xF9244): '679C', (0xF9504, 0xF9484): '8558', (0xF9504, 0xF94C4): '679C', (0xF9788, 0xF9730): '679C', (0xF9788, 0xF9770): '5FC0', (0xF98A0, 0xF9848): '679C', (0xF98A0, 0xF9888): '5FC0', (0xF99E0, 0xF9960): '64D8', (0xF99E0, 0xF999C): '679C', (0xF9C60, 0xF9BE0): '64D8', (0xF9C60, 0xF9C1C): '679C', (0xF9EE0, 0xF9E60): '64D8', (0xF9EE0, 0xF9E9C): '679C'}    # (table numbers, scale) -> the cell that arrives there
    DATA = [0xAAE20, 0xC0C08, 0xC0C0C, 0xC0CF4, 0xC0E3C, 0xC0EC4, 0xC3474, 0xC3488, 0xC349C, 0xC3BB0, 0xC3C3C, 0xC3D3C, 0xD8A39, 0xD8A88, 0xD8C9C, 0xF9004, 0xF9284, 0xF9504, 0xF99E0, 0xF9C60, 0xF9EE0]
    defs_ = {t_.address: t_ for t_ in X.defs.load().tables if t_.address}; rec = X.records()
    L4 = X.L4; U2 = X.U2; f4 = lambda a_: C(a_)
    itp = iter(sorted(PAIR))
    def rec1():
        t_, a_ = next(itp); ax_ = [x_ for x_ in defs_[t_].axes if x_.address == a_]; n_ = len(ax_[0].read(X.C)); ok_ = any(a_ in [L4(r_ + 4 + 4 * i_) for i_ in range(1 + X.D.is_2d(X.C, r_)) if U2(r_ + 2 * i_) == n_] for r_, _ in rec[t_]); return ok_, (t_, a_)
    trial('A1', 'the scale and its length stand in the record of the table named in the label', len(PAIR), rec1)
    itr = iter(sorted({a_ for _, a_ in PAIR}))
    def rise(): a_ = next(itr); n_ = next(len(x_.read(X.C)) for (t_, q_) in PAIR if q_ == a_ for x_ in defs_[t_].axes if x_.address == a_); v_ = [f4(a_ + 4 * i_) for i_ in range(n_)]; return all(p_ < q_ for p_, q_ in zip(v_, v_[1:])), a_
    trial('A2', 'each scale rises from end to end', len({a_ for _, a_ in PAIR}), rise)
    itd = iter(DATA)
    def dat(): a_ = next(itd); return a_ in defs_ and not any(a_ == q_ for _, q_ in PAIR), a_
    trial('A3', 'the 21 others are the numbers of a defined table, not a scale', len(DATA), dat)
    J = {}
    for t_ in {t_ for t_, _ in PAIR}:
        for r_, fs_ in rec[t_]: [J.setdefault(f_, []).append(r_) for f_ in fs_]
    with Pool(4) as p_: res = dict(zip(sorted(J), p_.map(partial(X.P.probe, seeds=2500, want=8), sorted(J), [J[f_] for f_ in sorted(J)]) if 0 else p_.starmap(X.P.probe, [(f_, J[f_], 2500, 8) for f_ in sorted(J)], chunksize=1)))
    itm = iter(sorted(PAIR))
    def meas():
        t_, a_ = next(itm); want_ = PAIR[t_, a_]; seen = {}; hit = 0
        for r_, fs_ in rec[t_]:
            for i_ in range(1 + X.D.is_2d(X.C, r_)):
                if L4(r_ + 4 + 4 * i_) != a_: continue
                for f_ in fs_:
                    v_ = res[f_][r_]; hit += v_['hit']
                    for k_, n_ in v_['ax'][i_].items(): seen[k_] = seen.get(k_, 0) + n_
                    for k_ in (v_.get('dep') or [[], []])[i_]: seen[k_] = seen.get(k_, 0) + 1
        ok_ = hit == 0 if want_ is None else hit > 0 and ('620C' in seen if want_ == 'calc' else want_ in ('5FC0', '4000') or want_ in seen)
        if not ok_: print('   ', hex(t_), hex(a_), want_, hit, seen)
        return ok_, 'never reached' if want_ is None else 'not a float, only reached' if want_ in ('5FC0', '4000') else want_
    trial('B1', 'the cell named in the label is the one that arrives at the scale (gear and MAF volts: only that the table is reached); the three tables called never read are not reached', len(PAIR), meas)
    K.done()
