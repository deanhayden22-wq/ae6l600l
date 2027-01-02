#!/usr/bin/env python3
"""Item 844 (plan row 644): bytes of the ten received network frames and what each becomes.
   python3 scripts/trace/emu_network_frame_byte_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(844); M.K = K; B = [0, 1]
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
    random.seed(844)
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
    def rd(fn_, stubs, raw, want, **kw):
        def one():
            v_ = {a_: ri(0, 255) for a_ in raw}; e = K.machine({0x5EA4: 0, 0x16558: 0, 0x317C: 0, 0x3190: 0, 0x22CF4: 0, 0x9A0C0: 0, 0x9A0E6: 0, **stubs}); [e.write(0xFFFF0000 | a_, 1, q_) for a_, q_ in v_.items()]; R(e, (0x5E42, 'b', 0), (0x4130, 'f', 13.5)); e.write(0xFFFF5E40, 2, P(0)); e.call(fn_); bad = [f'{a_:04X}' for a_, (k_, f_) in want.items() if not near(g(e, k_, a_)[0], f_(v_), .02)]; one.bad = bad; return not bad, ri(0, 1)
        return one
    bt = lambda a_, b_: ('b', lambda v_: v_[a_] >> b_ & 1); by = lambda a_: ('b', lambda v_: v_[a_]); nu = lambda a_, k_, o_=0.: ('f', lambda v_: f32(v_[a_] * k_ + o_)); wo = lambda lo_, hi_, k_: ('f', lambda v_: f32((v_[hi_] * 256 + v_[lo_]) * k_))
    T_ = (('A1', 0x167F0, range(0x5E78, 0x5E90), {0x5E9D: by(0x5E78), 0x5E9E: by(0x5E79), 0x5E9F: by(0x5E7A), 0x5E5C: nu(0x5E7C, 8.), 0x5E58: ('f', lambda v_: f32((v_[0x5E7E] - 256 * (v_[0x5E7E] > 127)) * .3))}, 'frame 0x420 (automatic gearbox only)'),
          ('A2', 0x167F0, range(0x5E78, 0x5E90), {0x5E60: nu(0x5E80, 2.), 0x5E64: nu(0x5E81, 100 / 255.), 0x5E90: by(0x5E83), 0x5EA1: by(0x5E85), 0x5E68: wo(0x5E86, 0x5E87, 1.)}, 'frame 0x421 (automatic gearbox only)'),
          ('A3', 0x167F0, range(0x5E78, 0x5E90), {0x5EA2: by(0x5E88), 0x5EA3: by(0x5E89), 0x5EA0: by(0x5E8A), 0x5E6C: nu(0x5E8D, 1., -50.), 0x5E70: nu(0x5E8F, 4.)}, 'frame 0x422 (automatic gearbox only)'),
          ('B1', 0x16FAA, range(0x5EC9, 0x5ED9), {0x5EDC: bt(0x5EC9, 7), 0x5EDD: bt(0x5EC9, 3), 0x5EDE: bt(0x5EC9, 1), 0x5EDF: bt(0x5ECA, 6), 0x5EE0: bt(0x5ECA, 5), 0x5EE1: bt(0x5ECA, 3), 0x5EE2: bt(0x5ECA, 1), 0x5EE3: bt(0x5ECA, 0), 0x5EC4: nu(0x5ECB, .5, -40.)}, 'frame 0x514 bytes 0, 1, 2'),
          ('B2', 0x16FAA, range(0x5EC9, 0x5ED9), {0x5EE4: bt(0x5ECC, 6), 0x5EE5: bt(0x5ECC, 2), 0x5EE6: bt(0x5ECC, 1), 0x5EE7: bt(0x5ECC, 0), 0x5EE8: bt(0x5ECD, 5), 0x5EE9: bt(0x5ECD, 3), 0x5EC0: ('f', lambda v_: f32(((v_[0x5ECE] * 256 + (v_[0x5ECD] & 0xC0)) >> 6) * .1))}, 'frame 0x514 bytes 3, 4, 5: fuel sender'),
          ('B3', 0x16FAA, range(0x5EC9, 0x5ED9), {0x5EEF: bt(0x5ECF, 7), 0x5EF0: bt(0x5ECF, 6), 0x5EF1: bt(0x5ECF, 5), 0x5EF2: bt(0x5ECF, 4), 0x5EC8: ('b', lambda v_: v_[0x5ECF] & 15), 0x5EEC: bt(0x5ED1, 3), 0x5EED: bt(0x5ED1, 2), 0x5EEE: bt(0x5ED1, 1), 0x5EF3: bt(0x5ED1, 0)}, 'frame 0x514 byte 6, frame 0x620 byte 0'),
          ('B4', 0x16FAA, range(0x5EC9, 0x5ED9), {0x5EDB: ('b', lambda v_: int(v_[0x5ED0] & 32 != 0))}, 'frame 0x514 byte 7 bit 5'),
          ('C1', 0x17AB8, range(0x5F1C, 0x5F2C), {0x5F2C: nu(0x5F1C, .02), 0x5F30: wo(0x5F1D, 0x5F1E, .1), 0x5F3D: bt(0x5F21, 0), 0x5F3E: bt(0x5F21, 1), 0x5F3F: bt(0x5F21, 2), 0x5F40: bt(0x5F21, 3)}, 'frame 0x515 (distance-keeping cruise unit only)'),
          ('C2', 0x17AB8, range(0x5F1C, 0x5F2C), {0x5F45: bt(0x5F24, 0), 0x5F3C: ('b', lambda v_: v_[0x5F24] >> 4), 0x5F34: wo(0x5F25, 0x5F26, .1), 0x5F41: bt(0x5F28, 0), 0x5F42: bt(0x5F28, 1), 0x5F43: bt(0x5F28, 2), 0x5F44: bt(0x5F28, 3)}, 'frame 0x520 (distance-keeping cruise unit only)'),
          ('D1', 0x17F1C, range(0x5F79, 0x5F91), {0x5F5C: nu(0x5F7B, 1.6), 0x5F60: nu(0x5F7C, 1.6), 0x5F92: bt(0x5F7D, 2), 0x5F93: bt(0x5F7D, 1), 0x5F94: bt(0x5F7D, 0), 0x5F78: by(0x5F7E)}, 'frame 0x501: torque requests of the brake unit'),
          ('D2', 0x17F1C, range(0x5F79, 0x5F91), {0x5F95: bt(0x5F82, 7), 0x5F96: bt(0x5F82, 6), 0x5F97: bt(0x5F82, 3), 0x5F98: bt(0x5F82, 2), 0x5F99: bt(0x5F82, 1), 0x5F9A: bt(0x5F82, 0), 0x5F64: wo(0x5F83, 0x5F84, .05625), 0x5F9B: bt(0x5F85, 7), 0x5F9C: bt(0x5F85, 6), 0x5F9E: bt(0x5F85, 5), 0x5F9D: bt(0x5F85, 4)}, 'frame 0x512: state bits and one speed'),
          ('D3', 0x17F1C, range(0x5F79, 0x5F91), {0x5F68: wo(0x5F89, 0x5F8A, .05625), 0x5F6C: wo(0x5F8B, 0x5F8C, .05625), 0x5F70: wo(0x5F8D, 0x5F8E, .05625), 0x5F74: wo(0x5F8F, 0x5F90, .05625)}, 'frame 0x513: four speeds, 0.05625 km/h each'))
    for s_, fn_, raw, want, t_ in T_:
        o_ = rd(fn_, {}, raw, want); trial(s_, t_, 80, o_)
        if o_.bad: print('     bad', o_.bad)
    def man(): v_ = ri(1, 255); e = K.machine({0x5EA4: 0, 0x16558: 0, 0x22CF4: 1, 0x317C: 0, 0x3190: 0}); [e.write(0xFFFF0000 | a_, 1, v_) for a_ in range(0x5E78, 0x5E90)]; R(e, (0x5E9D, 'b', 0), (0x5EB7, 'b', 0)); e.write(0xFFFF5E40, 2, P(0)); e.call(0x167F0); return g(e, 'b', 0x5EB7) == [0] and g(e, 'f', 0x5E60) == [510.], ri(0, 1)
    trial('A4', 'a manual car does not read the three gearbox frames', 10, man)
    REC = {0x420: 0x5E78, 0x421: 0x5E80, 0x422: 0x5E88, 0x514: 0x5EC9, 0x620: 0x5ED1, 0x515: 0x5F1C, 0x520: 0x5F24, 0x501: 0x5F79, 0x512: 0x5F81, 0x513: 0x5F89}; got = {rl(0x63690 + 16 * i_): rl(0x63698 + 16 * i_) & 0xFFFF for i_ in range(19)}
    trial('E1', 'the message list 0x063690 puts frame 0x420 at [5E78], 421 at [5E80], 422 at [5E88], 514 at [5EC9], 620 at [5ED1], 515 at [5F1C], 520 at [5F24], 501 at [5F79], 512 at [5F81], 513 at [5F89]', 10, lambda: (all(got[i_] == a_ for i_, a_ in REC.items()), ri(0, 1)))
    K.done()
