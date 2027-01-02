#!/usr/bin/env python3
"""Item 828 (plan row 628): cells written by 0x08B000..0x090FFF: last air pump results, rear trim codes, starter, intake air, tumble valves, thermostat, throttle sensors, coolant sensor, cam pulses.
   python3 scripts/trace/emu_starter_thermostat_sensor_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(828); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); trial = only(M.trial)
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
    random.seed(828)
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
    # --- A: last air pump results, drive counts, rear trim codes P2096 and P2097 (switched off in the tune)
    PUMP = {**OFF, 0x58404: 0}
    def stays(x):
        o = {k: x[k] for k in (0xA758, 0xA759)}; lim = x[0xA6E4]
        if x[0xA738] == 1: return o
        if x[0xA756] == 1 and x[0xA752] == 1: lim = min(x[0xA6D8], x[0xA6D4])
        if x[0xA75D] != 1 or x[0xA73E] != 1: return o
        t_ = tab(0xABB74, lim); o[0xA7B4] = ('f', t_)
        if x[0xA752] == 1:
            if x[0xA670] > f32(x[0xA674] * t_):
                if x[0xA756] == 1: o[0xA758] = 1
            else: o[0xA759] = 1
        return o
    K.fuzz('A1', 0x8B00E, {0xA738: ('b', [0, 0, 0, 1]), 0xA756: KB, 0xA752: KB, 0xA75D: KB, 0xA73E: KB, 0xA758: ('b', [0]), 0xA759: ('b', [0]), 0xA6D8: ('f', (0., 60.)), 0xA6D4: ('f', (0., 60.)), 0xA6E4: ('f', (0., 60.)), 0xA670: ('f', (0., 30.)), 0xA674: ('f', (1., 10.)), 0xA7B4: ('f', [7.])}, stays, 400, stubs=PUMP, text='a valve stays open: bad flag and the limit factor by air flow')
    def flow(x):
        o = {k: x[k] for k in (0xA75B, 0xA75C)}
        if x[0xA738] == 1 or x[0xA735] != 1 or x[0xA756] != 1: return o
        if f32(x[0xA6A8] - x[0xA698]) > F(0xC55C8) or f32(x[0xA6A8] - x[0xA6C0]) > F(0xC55C8) or x[0xA75D] != 1 or x[0xA73E] != 1: return o
        return {**o, **({0xA75B: 1} if x[0xA6CC] > x[0xA6DC] or x[0xA6D0] > x[0xA6E0] else {0xA75C: 1})}
    K.fuzz('A2', 0x8B11E, {0xA738: ('b', [0, 0, 0, 1]), 0xA735: KB, 0xA756: KB, 0xA75D: KB, 0xA73E: KB, 0xA75B: ('b', [0]), 0xA75C: ('b', [0]), 0xA6A8: ('f', (0., 20.)), 0xA698: ('f', (0., 20.)), 0xA6C0: ('f', (0., 20.)), **{a: ('f', (0., 40.)) for a in (0xA6CC, 0xA6D0, 0xA6DC, 0xA6E0)}}, flow, 500, stubs=PUMP, text='P0411: bad flag when one air flow is over its limit')
    K.fuzz('A3', 0x8B2FC, {0xA758: ('b', [1]), 0xA75B: ('b', [1])}, lambda x: Z(*x), 3, text='both flags wiped after clear codes')
    K.fuzz('A4', 0x8B366, {0xA72A: ('b', [0, 1, 2, 3, 4]), 0xA72B: ('b', [0, 1, 2, 3, 4]), 0xA7B8: n16(5)}, lambda x: {0xA7B8: sat(x[0xA7B8]) if x[0xA72A] != x[0xA72B] else 0}, 100, text='passes with the wanted valve state not yet taken over')
    def serv(x):
        on = x[0x8E46] == 1 and x[0x8E7F] == 1; v2 = x[0x8E80] == 1; n0 = sat(x[0xA800]) if on and v2 else 0; n1 = sat(x[0xA802]) if on and not v2 else 0
        ok = not F(0xC55D8) > x[0x63C4] and F(0xC55DC) > x[0x63C4] and F(0xC55E0) > abs(x[0x63FC]); n2 = sat(x[0xA804]) if ok else 0
        o = {0xA800: n0, 0xA802: n1, 0xA804: n2, 0xA6EC: ('f', x[0xA6EC]), 0xA6F0: ('f', x[0xA6F0])}
        if ok and n2 >= c(0xC4A34) and not x[0x65FC] > F(0xC55E4) and x[0x85D7] == 1 and on and v2 and n0 >= c(0xC4A32):
            l_ = tab(0xAB638, x[0x6354]); o[0xA6EC] = ('f', l_)
            if x[0xA808 if l_ > x[0xA6E8] else 0xA806] >= 63: o[0xA6F0] = ('f', x[0xA6E8])
        return o
    K.fuzz('A5', 0x8B5AA, {0x63C4: ('f', [.9, 3., 3., 3., 26.]), 0x63FC: ('f', [0., .05, -.05, .2]), 0x65FC: ('f', [0., 0., 3.]), 0x85D7: KB, 0x8E46: KB, 0x8E7F: KB, 0x8E80: KB, 0x6354: ('f', (0., 90.)), 0xA800: n16(16), 0xA802: n16(16), 0xA804: n16(31), 0xA806: n16(63), 0xA808: n16(63), 0xA80A: ('h', [0]), 0xA80C: ('h', [0]), 0xA6E8: ('f', [2., 9., 11., 30.]), 0xA6F0: ('f', [4., 20.]), 0xA6EC: ('f', [5.])}, serv, 700, text='workshop test: passes of step 1, step 2 and steady idle, the limit, the rise of step 1')
    def shut(x):
        n_ = sat(x[0xA80E]) if x[0x8E46] == 1 and not x[0x8E7F] and not x[0x8E80] else 0
        return {0xA80E: n_, 0xA708: ('f', tab(0xAB64C, x[0x6354]) if n_ >= c(0xC4A3E) else x[0xA708])}
    K.fuzz('A6', 0x8B8BE, {0x8E46: KB, 0x8E7F: ('b', [0, 0, 0, 1]), 0x8E80: ('b', [0, 0, 0, 1]), 0x6354: ('f', (0., 90.)), 0xA80E: n16(16), 0xA708: ('f', [3.]), 0xA6E8: ('f', [20.]), 0xA6F4: ('f', [10.])}, shut, 200, text='workshop test: passes with both valves shut, and the limit')
    PC = (0x886, 0x872, 0x98A, 0x976, 0x962, 0x94E)
    def drives():
        e = K.machine({0x582D2: (al := ch([0, 1, 1, 1]))}); wait = ch([0, 0, 1 << ri(0, 5), 63]); bad = ch([0, 0, 1 << ri(0, 5)]); cells_ = {}
        for i, ix in enumerate(PC):
            a, m = bit(ix, 0xADAC); cells_[a] = cells_.get(a, 0) | (m if wait >> i & 1 else 0); a, m = bit(ix, 0xAD52); cells_[a] = cells_.get(a, 0) | (m if bad >> i & 1 else 0)
        for a, v in cells_.items(): K.put(e, a, 'b', v)
        st, blk, ok, t_, d_, n_ = ch([0, 312, 313, 900]), ch([0, 0, 1]), ch(B), ch(B), ch(B), ri(0, 900)
        R(e, (0xA714, 'h', st), (0xA5A3, 'b', blk), (0xA59D, 'b', ok), (0xA731, 'b', t_), (0xA732, 'b', d_), (0x2F74, 'w', pair(n_)), (0x2F78, 'w', pair(n_))); e.call(0x8BDB8)
        new = al and (not wait or bad) and not blk and not t_; drv = al and ok and st >= 313 and not d_
        return g(e, 'b', 0xA731, 0xA732) + g(e, 'w', 0x2F74, 0x2F78) == [int(t_ or new), int(d_ or drv), pair(n_ + int(bool(new))), pair(n_ + int(bool(drv)))], (bool(new), bool(drv))
    trial('A7', 'the pump tests of this drive are counted, this drive is counted', 400, drives)
    K.fuzz('A8', 0x8C326, {a: ('b', [9]) for a in (0xA821, *range(0xA82C, 0xA839))}, lambda x: Z(*x), 2, text='all counts wiped after clear codes')
    SUB = {a: 0 for a in (0x8C442, 0x8C4B2, 0x8C578, 0x8C634, 0x8C64E, 0x8C7A4, 0x8C84C, 0x8C908, 0x8C922, 0x8CAB4, 0x8CBDA)}
    K.fuzz('A9', 0x8C3F4, {0x8E98: ('b', [0, 1, 2]), 0x318C: ('f', (-.1, .1)), 0x7950: ('b', B), 0xA826: ('b', [5]), 0xA827: ('b', [7])}, lambda x: {0xA826: x[0x8E98], 0xA827: x[0x8E98], 0xA828: ('f', x[0x318C]), 0xA839: x[0x7950]}, 20, stubs=SUB, text='copies used by the two rear trim codes')
    for ok in B:
        K.fuzz('A10', 0x8C442, {0xA839: KB, 0xA82C: n8(4), 0xA822: ('b', B)}, lambda x, ok=ok: {0xA82C: sat8(x[0xA82C]) if ok and x[0xA839] == 1 else 0, 0xA822: int(bool(ok and x[0xA839] == 1 and x[0xA82C] >= 4))}, 40, stubs={0x582D2: ok, 0x584BE: 1}, text='passes before the two codes may be judged')
    for entry, hits, n1, n2, was, t1, t2, sign, nm_ in ((0x8C578, 0xA820, 0xA82D, 0xA833, 0xA824, 0xC5054, 0xC5058, 1, 'P2097'), (0x8C84C, 0xA821, 0xA82E, 0xA834, 0xA825, 0xC5060, 0xC5064, -1, 'P2096')):
        def rear(x, hits=hits, n1=n1, n2=n2, was=was, t1=t1, t2=t2, sign=sign):
            o = {hits: x[hits], n1: 0, n2: 0}
            if x[0xA822] != 1: return o
            n_, t_ = (n2, t2) if x[was] == 1 else (n1, t1)
            if (F(t_) > x[0xA828]) if sign > 0 else not F(t_) > x[0xA828]: return o
            if x[n_] >= 4: o[hits] = sat8(x[hits])
            else: o[n_] = sat8(x[n_])
            return o
        K.fuzz('A11', entry, {0xA822: KB, was: ('b', B), 0xA828: ('f', [-.05, -.029, -.025, 0., .027, .03, .05]), hits: n8(1), n1: n8(4), n2: n8(4)}, rear, 300, text=f'{nm_}: passes over the limit, over the wider limit when it failed before, and times reached')
    for entry, hits, kept_, a1, a2, b1, b2, was, t1, t2, dt, sign, nm_ in ((0x8C64E, 0xA820, 0x3078, 0xA82F, 0xA831, 0xA835, 0xA837, 0xA824, 0xC5054, 0xC5058, 0xC505C, 1, 'P2097'), (0x8C922, 0xA821, 0x307A, 0xA830, 0xA832, 0xA836, 0xA838, 0xA825, 0xC5060, 0xC5064, 0xC5068, -1, 'P2096')):
        def good(x, hits=hits, a1=a1, a2=a2, b1=b1, b2=b2, was=was, t1=t1, t2=t2, dt=dt, sign=sign):
            o = {hits: x[hits], a1: 0, a2: 0, b1: 0, b2: 0}
            if x[0xA822] != 1: return o
            (n_, m_), t_ = ((b1, b2), t2) if x[was] == 1 else ((a1, a2), t1); lim = f32(F(t_) + F(dt))
            if (not lim > x[0xA828]) if sign > 0 else lim > x[0xA828]: return o
            if x[n_] >= 4: o[hits] = 0
            o[n_] = sat8(x[n_])
            if x[0xA823] == 1:
                if x[m_] >= 4: o[hits] = 0
                o[m_] = sat8(x[m_])
            return o
        K.fuzz('A12', entry, {0xA822: KB, 0xA823: ('b', B), was: ('b', B), 0xA828: ('f', [-.05, -.027, -.025, -.021, -.019, 0., .017, .019, .03, .034, .05]), hits: ('b', [0, 3]), **{a: n8(4) for a in (a1, a2, b1, b2)}}, good, 400, stubs=OFF, text=f'{nm_}: good passes, good passes in the same running state, each for a fresh and an earlier failure')
    # --- B: starter relay, starter signal P0616 P0617, clutch interlock
    for ok, kr in ((1, 0), (1, 1), (0, 0)):
        def relay(x, ok=ok, kr=kr):
            go = ok and not F(0xD8B14) > x[0x4130]
            if not go: return {0xA842: 0, 0xA83C: 0, 0xA83D: 0}
            if x[0x65D6] != 1: return {0xA842: 0, 0xA83C: 0, 0xA83D: 1}
            if x[0x905A] or kr or x[0x72A1] == 3: return {0xA842: 0, 0xA83C: 0, 0xA83D: 0}
            return {0xA842: x[0xA842], 0xA83C: 1, 0xA83D: 0} if x[0xA842] >= 31 else {0xA842: x[0xA842] + 1, 0xA83C: 0, 0xA83D: 0}
        K.fuzz('B1', 0x8CD78, {0x65D6: KB, 0x4130: ('f', [7.9, 8.1, 12., 14.]), 0x905A: ('b', [0, 0, 0, 1]), 0x72A1: ('b', [0, 1, 2, 3]), 0xA842: n16(31), 0xA83C: ('b', [0]), 0xA83D: ('b', [0])}, relay, 120, stubs={0x584BE: 1, 0x582D2: ok, 0x2F8EA: kr}, text='passes with the relay line on without a crank')
    for kr in B:
        K.fuzz('B2', 0x8CE14, {0x65D6: ('b', B), 0x4130: ('f', [12.]), 0x65FC: ('f', [0.]), 0xA83E: ('b', B), 0xA83F: ('b', B), 0xA844: n8(13), 0xA845: ('b', B)}, lambda x, kr=kr: (lambda long_: {0xA83E: long_, 0xA83F: 1 if x[0x65D6] == 1 else x[0xA83F], 0xA844: 0 if not kr else x[0xA844] if x[0xA844] >= 13 else x[0xA844] + 1, 0xA845: long_})(0 if not kr else 1 if x[0xA844] >= 13 else x[0xA83E]), 80, stubs={0x584BE: 1, 0x582D2: 1, 0x2F8EA: kr}, text='passes of this crank, relay line seen on, crank long enough at the last pass')
    def chip_(st, busy):
        def one():
            a8 = ch(B); e = K.machine({0x0CA72: 0, 0x0C9E8: st}); e.mmio(0xFFFFF74E, 0x2000 if busy else 0); R(e, (0xA848, 'b', a8), (0xA849, 'b', 7)); e.call(0x8CF84)
            return g(e, 'b', 0xA848, 0xA849) == ([a8, 7] if busy else [a8 if st else 1, st]), (busy, a8)
        return one
    for st in (0, 1, 255): trial('B3', f'status byte {st} of the interlock output; only 0 sets [A848]', 20, lambda st=st: chip_(st, ch(B))())
    K.fuzz('B4', 0x8CFBA, {0x4130: ('f', [7.9, 12.]), 0x65FC: ('f', [0., .5, 1.5]), 0xA83E: ('b', B), 0xA84B: ('b', B), 0xA848: ('b', B), 0xA84A: ('b', [0, 90, 165])}, lambda x: {0xA84A: (90 if x[0xA848] else 165) if not F(0xD8B14) > x[0x4130] and F(0xC4B08) > x[0x65FC] and not x[0xA83E] and x[0xA84B] == 1 else x[0xA84A], 0xA84B: x[0xA83E]}, 200, stubs={**OFF, 0x584BE: 1, 0x582D2: 1}, text='verdict after a crank: 165 fault, 90 good; [A848] = 1 is the good one')
    for kr in B:
        K.fuzz('B6', 0x8D1DE, {0x69AA: ('b', [1]), 0x69A9: ('b', [1]), 0x65CF: KB, 0x4130: ('f', [7.9, 12., 14.]), 0xA856: n16(469), 0xA854: ('b', [0]), 0xA855: ('b', [0])}, lambda x, kr=kr: {0xA856: 0 if F(0xD8B14) > x[0x4130] or kr or x[0x65CF] != 1 else x[0xA856] if x[0xA856] >= 469 else x[0xA856] + 1}, 80, stubs={**OFF, 0x584BE: 1, 0x582D2: 1, 0x2F8EA: kr, 0x582AC: 0}, text='passes with the start signal on while not cranking')
    def sigc():
        kr, s, n_, lg, sn = ch(B), ch(B), ch([0, 12, 13, 14]), ch(B), ch(B); e = K.machine({0x584BE: 1, 0x582D2: 1, 0x2F8EA: kr, 0x582AC: 0}); R(e, (0x69AA, 'b', 1), (0x69A9, 'b', 0), (0x65CF, 'b', s), (0x4130, 'f', 12.), (0x65FC, 'f', 0.), (0xA850, 'b', n_), (0xA84E, 'b', lg), (0xA84F, 'b', sn)); e.call(0x8D09E)
        n2, l2 = (0, 0) if not kr else (n_, 1) if n_ >= 13 else (n_ + 1, lg); return g(e, 'b', 0xA850, 0xA84E, 0xA84F, 0xA851) == [n2, l2, 1 if s else sn, l2], (kr, l2)
    trial('B5', 'start signal: passes of this crank, crank long enough, signal seen, long enough at the last pass', 120, sigc)
    # --- C: intake air sensor P0111, P0112, P0113
    for md in (0, 2):
        K.fuzz('C1', 0x8D3D6, {0x6354: ('f', WARM), 0xA866: KB, 0xA867: KB, 0xA862: ('b', (0, 255)), 0xA863: ('b', (0, 9))}, lambda x, md=md: (lambda t_: {0xA874: t_, 0xA863: sat8(x[0xA863]) if x[0xA866] == 1 and x[0xA867] == 1 and x[0xA862] >= t_ else x[0xA863]})(c(0xC4746, 'b') if md else byte8(0xAB2A4, x[0x6354])), 80, stubs={0x582AC: md}, text='standing time wanted for a counted stop, by start coolant')
        K.fuzz('C2', 0x8D43A, {0x6350: ('f', [60., 69., 71., 96.]), 0x63D0: ('f', (0., 90000.)), 0x6354: ('f', WARM), 0xA866: ('b', B)}, lambda x, md=md: (lambda t_: {0xA86C: ('f', t_), 0xA866: 1 if not F(0xC4E34 if md else 0xC4E30) > x[0x6350] and not t_ > x[0x63D0] else x[0xA866]})(F(0xC4E38) if md else tab(0xAB754, x[0x6354])), 80, stubs={0x582AC: md}, text='air wanted since the start, by start coolant')
    def drove(x):
        n_ = 0 if F(0xC4E44) > x[0x65FC] else sat8(x[0xA873]); m_ = x[0xA864] if x[0xA866] else 0; d_ = x[0xA867]
        if x[0xA866] and not F(0xC4E3C) > x[0x63C4] and not F(0xC4E40) > x[0x65FC]: m_ = sat8(m_)
        if x[0xA863] != x[0xA872]: m_ = d_ = 0
        elif not F(0xC4E44) > x[0x65FC] and n_ >= 15 and m_ >= 15: d_ = 1
        return {0xA873: n_, 0xA864: m_, 0xA867: d_, 0xA872: x[0xA863]}
    K.fuzz('C3', 0x8D498, {0x63C4: around(15.), 0x65FC: ('f', [3.9, 4.1, 39., 41., 90.]), 0xA866: KB, 0xA863: ('b', [1, 2]), 0xA872: ('b', [1, 2]), 0xA864: n8(15), 0xA873: n8(15), 0xA867: ('b', B)}, drove, 300, text='seconds over 40 km/h, seconds with airflow, stops at the last pass')
    for md in (0, 2):
        K.fuzz('C4', 0x8D5EE, {0x6354: ('f', [20.]), 0x65FC: ('f', [0., 100., 199., 201.]), 0x2184: ('f', [80.]), 0xA863: ('b', [0, 3]), 0xA870: n16(1)}, lambda x: {0xA870: sat(x[0xA870]) if 200. > x[0x65FC] else 0}, 30, stubs={0x584C8: 1, 0x582D2: 1, 0x582AC: md}, text='passes under 200 km/h')
    K.fuzz('C5', 0x8D6F4, {0x636C: ('f', WARM), 0xA858: ('f', WARM), 0xA85C: ('f', WARM)}, lambda x: {0xA858: ('f', max(x[0x636C], x[0xA858])), 0xA85C: ('f', min(x[0x636C], x[0xA85C]))}, 60, text='highest and lowest intake air reading')
    def twice(entry, idx, tested, std, c1, c2, extra=None, top=None):
        def one():
            al = ch([0, 1, 1, 1]); e = K.machine({0x582D2: al}); a, m = bit(idx, 0xADAC); w_ = ch(B); blk, ok, f1, f2 = ch([0, 0, 1]), ch(B), ch(B), ch(B); n_ = ri(0, 900); ex = 1
            R(e, (a, 'b', m if w_ else 255 ^ m), (0xA5A3, 'b', blk), (0xA59D, 'b', ok), (tested, 'b', f1), (std, 'b', f2), (c1, 'w', pair(n_)), (c2, 'w', pair(n_)))
            if extra: ex = extra(e)
            e.call(entry); t_ = al and not w_ and not blk and not f1; d_ = al and ok and ex and not f2
            return g(e, 'b', tested, std) + g(e, 'w', c1, c2) == [int(f1 or bool(t_)), int(f2 or bool(d_)), pair(n_ + int(bool(t_))), pair(n_ + int(bool(d_)))], (bool(t_), bool(d_))
        return one
    trial('C6', 'P0111: test counted, drive counted in this drive', 200, twice(0x8D720, 0x3AE, 0xA868, 0xA869, 0x3080, 0x3084))
    for entry, n_, want in ((0x8D912, 0xA878, 1), (0x8D982, 0xA879, 2)):
        for st in (0, 1, 2):
            K.fuzz('C7', entry, {n_: n8(8)}, lambda x, n_=n_, hit=st == want: {n_: 0 if not hit else x[n_] if x[n_] >= 8 else x[n_] + 1}, 10, stubs={**OFF, 0x584BE: 1, 0x582D2: 1, 0x59C0: st}, text=f'passes before P01{13 if want == 1 else 12}')
    # --- D: tumble valves
    KT = (0x3088, 0x308C, 0x3090, 0x3094, 0x3098, 0x309C)
    K.fuzz('D1', 0x8DD8C, {0xA59C: ('b', B), **{a: ('w', [pair(7)]) for a in KT}}, lambda x: {a: ('w', x[a] if x[0xA59C] else pair(0)) for a in KT}, 8, text='six kept counters start at 0 after lost memory')
    def moved(e):
        n1, n2 = ch([0, 9, 10, 11, 200]), ch([0, 1, 2]); R(e, (0xA889, 'b', n1), (0xA88B, 'b', n2)); return n1 > 10 or n2 >= 2
    def tum():
        al = ch([0, 1, 1, 1]); e = K.machine({0x582D2: al}); w_ = [ch(B), ch(B)]; cells_ = {}
        for i, ix in enumerate((0x75A, 0x782)):
            a, m = bit(ix, 0xADAC); cells_[a] = cells_.get(a, 0) | (m if w_[i] else 0)
        for a, v in cells_.items(): K.put(e, a, 'b', v)
        blk, ok, fl, n_ = ch([0, 0, 1]), ch(B), [ch(B) for _ in range(4)], ri(0, 500); ex = moved(e)
        R(e, (0xA5A3, 'b', blk), (0xA59D, 'b', ok), *[(0xA88C + i, 'b', v) for i, v in enumerate(fl)], *[(a, 'w', pair(n_)) for a in (0x3088, 0x308C, 0x3094, 0x3098)]); e.call(0x8E020); want = []
        for i in B: want += [pair(n_ + int(bool(al and not w_[i] and not blk and not fl[2 * i]))), pair(n_ + int(bool(al and ok and ex and not fl[2 * i + 1])))]
        return g(e, 'w', 0x3088, 0x308C, 0x3094, 0x3098) == want, tuple(v > pair(n_ + 1) - 1 for v in want)
    trial('D2', 'kept counts per valve: drives with the test done, drives in which the motor worked', 300, tum)
    K.fuzz('D3', 0x8E13C, {a: ('w', [pair(v) for v in (0, 1, 3, 9)]) for a in (0x3088, 0x308C, 0x3094, 0x3098)}, lambda x: {r_: ('w', pair(u16(div(float(x[a] >> 16), float(x[b_] >> 16)), 1 / 8192) if x[b_] >> 16 else 65535)) for r_, a, b_ in ((0x3090, 0x3088, 0x308C), (0x309C, 0x3094, 0x3098))}, 40, text='kept shares of the two valves, steps of 1/8192')
    K.fuzz('D4', 0x8E1A4, {0x90A4: ('f', [0., .2, -.2, .38, .4, -.5, 60.]), 0xA889: n8(10), 0xA88A: n8(1, 2), 0xA88B: n8(2)}, lambda x: (lambda on: {0xA889: sat8(x[0xA889]) if on else x[0xA889], 0xA88A: (r_ := sat8(x[0xA88A]) if on else 0), 0xA88B: sat8(x[0xA88B]) if r_ == 2 else x[0xA88B]})(abs(x[0x90A4]) > .390625), 120, text='passes with the valve motor driven, passes on end, times driven')
    K.fuzz('D5', 0x8DE2E, {0xA888: KB, 0x90AC: ('h', [0]), 0x90AE: n16(400), 0x6460: ('f', [50.]), 0x6464: around(64.3), 0xA893: n8(94), 0xA890: ('b', [0]), 0xA891: ('b', [0]), 0xA892: ('b', [0])}, lambda x: {0xA893: 0 if x[0xA888] != 1 or x[0x90AE] < 400 or F(0xD8B28) > x[0x6464] else x[0xA893] if x[0xA893] >= 94 else x[0xA893] + 1}, 120, stubs={**OFF, 0x8DE94: 0}, text='passes with valve 2 still open')
    for entry, n_, want in ((0x8E2DE, 0xA897, 1), (0x8E346, 0xA898, 2)):
        for st in (0, 1, 2):
            K.fuzz('D6', entry, {0xA894: KB, n_: n8(125)}, lambda x, n_=n_, hit=st == want: {n_: sat8(x[n_]) if hit and x[0xA894] == 1 else 0}, 12, stubs={**OFF, 0xD5E0: st}, text=f'passes with the valve 2 sensor too {"high" if want == 1 else "low"}')
    # --- E: thermostat P0128
    P128 = {a: 0 for a in (0x8E58C, 0x8E5D0, 0x8E694, 0x8E774, 0x8E84E, 0x8E964, 0x8EA4C, 0x8EA56, 0x8EB70, 0x8EC3C, 0x8ED54)}
    K.fuzz('E1', 0x8E4F4, {0xAB5D: n8(2), 0xAB5E: n8(2)}, lambda x: {a: 0 if x[a] >= 2 else x[a] + 1 for a in x}, 20, stubs=P128, text='dividers by three')
    K.fuzz('E2', 0x8E58C, {0x682C: ('f', WARM), 0x8EAC: ('f', [0., 30000.]), 0x2234: ('f', WARM), 0xAB63: ('b', B)}, lambda x: (lambda s_: {0xAB63: s_, 0x30A0: ('f', min(x[0x682C], x[0x2234]) if s_ == 1 or F(0xC5430) > x[0x8EAC] else x[0x682C])})(1 if f32(x[0x682C] - x[0x2234]) > F(0xC5450) else x[0xAB63]), 100, text='start reading 5 C over the kept one: the lower is used')
    for cut in B:
        def heat(x, cut=cut):
            opening = tab(0xAB5D4, x[0x30A0]) > x[0xA8AC]; r1, r2_ = (0xABA48, 0xAC1A4) if opening else (0xABA54, 0xAC1B8); run_ = x[0x67EC] >= x[0xA8C8]
            h_ = 0. if not run_ or cut else tab2(0xAC1CC if F(0xC5454) > x[0x65FC] and x[0x6254] == 1 else r2_, x[0x63F8], x[0x6624])
            return {0xA89C: ('f', tab(r1, x[0x65FC]) if run_ else 0.), 0xA8A0: ('f', h_), 0xA8A4: ('f', lag(h_, x[0xA8A4], F(0xC5444), lng(0x8E90C)))}
        K.fuzz('E3', 0x8E694, {0x30A0: ('f', (-30., 50.)), 0x65FC: ('f', [0., 1., 3., 60., 120.]), 0x6624: ('f', (600., 7000.)), 0x63F8: ('f', (.1, 2.5)), 0x67EC: n16(5), 0xA8C8: ('h', [0, 5]), 0x6254: ('b', B), 0xA8AC: ('f', (0., 90.)), 0xA8A4: ('f', (0., .1)), 0xA89C: ('f', [9.]), 0xA8A0: ('f', [9.])}, heat, 250, stubs={0x3AB20: cut}, text='heat into the model, and its slow copy')
    K.fuzz('E4', 0x8E774, {0x65C2: ('b', B), 0xAB60: ('b', B), 0x6624: ('f', [0., 900.]), 0x6354: ('f', [20.]), 0x30A0: ('f', [20.]), 0x21A4: ('f', [20.]), 0x4144: ('f', [33.]), 0xA8AC: ('f', [50.]), 0xA8A8: ('f', [7.])}, lambda x: {0xAB60: x[0x65C2], **({0xA8A8: ('f', x[0x4144])} if x[0x65C2] and not x[0xAB60] else {})}, 24, text='crank request at the last pass; its start puts the model on the real coolant')
    for stop in B:
        K.fuzz('E5', 0x8E84E, {0x6624: ('f', [0., 900.]), 0x6354: ('f', [20., 60.]), 0xA8A8: around(84.), 0xAB62: ('b', B)}, lambda x, stop=stop: {0xAB62: 1 if x[0xA8A8] > 84. else 0 if stop else x[0xAB62]}, 40, stubs={0x22F92: stop}, text='the model has passed 84 C since the start')
    def sums():
        i_, n_ = ch([0, 1, 155, 156, 159, 160, 255]), ch([0., 900.]); v = {a: f32(u(-20., 20.)) for a in (0xA8B4, 0xA8B8, 0xA8BC, 0xA8D8, 0xA8C4)}; t_ = ch([0., 192., 29760., 29952., 30144.]); m_, r_ = f32(u(60., 90.)), f32(u(20., 90.)); j = i_ if i_ < 156 else 0; old = f32(u(-20., 20.))
        e = K.machine(); R(e, (0xAB5C, 'b', i_), (0x6624, 'f', n_), (0x4144, 'f', r_), (0xA8AC, 'f', m_), (0xA8C0, 'f', t_), (0xA8DC + 4 * j, 'f', old), *[(a, 'f', w_) for a, w_ in v.items()]); e.call(0x8E964)
        if n_ > F(0xC5434): d = f32(m_ - r_); s_ = f32(f32(v[0xA8D8] - old) + d); want = [d, 0. if t_ > 29952. else t_ + 192., s_]; o3 = s_
        else: d = v[0xA8B4]; want = [d, t_, f32(f32(v[0xA8D8] - old) + d)]
        got = g(e, 'f', 0xA8B4, 0xA8C0, 0xA8D8); return all(near(a, b_, 2e-3) for a, b_ in zip(got, want)) and g(e, 'b', 0xAB5C)[0] == j + 1 and near(g(e, 'f', 0xA8DC + 4 * j)[0], d), (n_ > 0, t_ > 29952., i_ > 155)
    trial('E6', 'model less real coolant: last difference, time of the sum, running sum of 156 samples, place in the list', 300, sums)
    def warm_(e):
        n_, f_, t_ = ch([0, 9, 10, 255]), ch(B), ch([20., 90., 210.]); R(e, (0x6350, 'f', t_), (0xAB5F, 'b', n_), (0xAB61, 'b', f_)); return f_ or (n_ >= 10 and t_ < 200.)
    trial('E7', 'P0128: test counted, drive counted in this drive', 250, twice(0x8EDAA, 0x43A, 0xA8CC, 0xA8CD, 0x30A8, 0x30AC, warm_))
    K.fuzz('E8', 0x8EDAA, {0x6350: ('f', [20., 90., 199., 201.]), 0xAB5F: n8(10), 0xAB61: ('b', B)}, lambda x: {0xAB5F: sat8(x[0xAB5F]) if 200. > x[0x6350] else 0, 0xAB61: 1 if 200. > x[0x6350] and x[0xAB5F] >= 10 else x[0xAB61]}, 40, stubs={0x582D2: 0}, text='passes under 200 C; ten make the drive count')
    # --- F: throttle sensors P2135, P0122, P0123, P0222, P0223, P060B
    K.fuzz('F1', 0x8F094, {0x20F4: ('f', (9., 20.)), 0x622C: ('f', (0., 120.)), 0x20FC: ('f', (5., 20.)), 0x6242: ('h', (0, 65535))}, lambda x: {0xAB68: ('f', max(f32(x[0x622C] - x[0x20FC]), 0.))}, 40, text='opening by plate sensor 2')
    def differ(x):
        if not x[0xAB76]: return {0xAB70: 0, 0xAB72: 0, 0xAB74: 0, 0xAB78: 0}
        a, b_ = x[0xAB64], x[0xAB68]; lim = F(next((l_ for t_, l_ in ((0xC4B40, 0xC4B54), (0xC4B44, 0xC4B58), (0xC4B48, 0xC4B5C), (0xC4B4C, 0xC4B60)) if F(t_) > a), 0xC4B64)); lim = lim if x[0x212C] else f32(lim + F(0xC4B50)); o = {0xAB6C: ('f', lim), 0xAB79: x[0xAB79], 0xAB78: x[0xAB78]}
        if lim > abs(a - b_): n_ = sat(x[0xAB74]); return {**o, 0xAB74: n_, 0xAB72: 0 if n_ >= 6 else x[0xAB72], 0xAB78: 0 if n_ >= 6 else x[0xAB78], 0xAB70: 0 if n_ >= 6 else x[0xAB70]}
        n_, m_ = sat(x[0xAB72]), sat(x[0xAB70]); return {**o, 0xAB72: n_, 0xAB70: m_, 0xAB74: 0, 0xAB78: 1 if n_ >= 6 else x[0xAB78], 0xAB79: 1 if m_ >= 53 else x[0xAB79]}
    K.fuzz('F2', 0x8F0E2, {0xAB76: KB, 0x212C: KB, 0xAB64: ('f', (0., 60.)), 0xAB68: ('f', (0., 60.)), 0xAB70: n16(53), 0xAB72: n16(6), 0xAB74: n16(6), 0xAB78: ('b', B), 0xAB79: ('b', B)}, differ, 400, text='P2135: limit, bad calls in a row to the cut and to the kept fault, good calls')
    for entry, good_, kf, n_, bad_, cp, kp, want, sens, nm_ in ((0x8F328, 0xAB7C, 0xAB7E, 0xAB80, 0xAB8A, 0xAB8C, 0x30B4, 1, 0, 'P0123'), (0x8F41C, 0xAB82, 0xAB84, 0xAB86, 0xAB8B, 0xAB8D, 0x30B6, 2, 0, 'P0122'), (0x8F5B0, 0xAB90, 0xAB92, 0xAB94, 0xAB9E, 0xABA0, 0x30B8, 1, 1, 'P0223'), (0x8F6C2, 0xAB96, 0xAB98, 0xAB9A, 0xAB9F, 0xABA1, 0x30BA, 2, 1, 'P0222')):
        for st in (0, want):
            def line(x, good_=good_, kf=kf, n_=n_, bad_=bad_, cp=cp, kp=kp, hit=st == want, sens=sens):
                k_ = x[kp] >> 8; o = {good_: x[good_], kf: x[kf], n_: x[n_], bad_: x[bad_], cp: k_, kp: ('h', x[kp])}
                if x[0x8CAA] != 1 or x[0x233C]: return {**o, good_: 0, kf: 0, n_: 0, bad_: 0}
                if sens and x[0x4024] > c(0xC47F6): return o
                if hit: a, b_ = sat(x[n_]), sat(x[kf]); return {**o, n_: a, kf: b_, good_: 0, bad_: 1 if a >= 6 else x[bad_], cp: 1 if b_ >= 6 else k_, kp: ('h', P(1) if b_ >= 6 else x[kp])}
                a = sat(x[good_]); return {**o, good_: a, **({n_: 0, kf: 0, bad_: 0} if a >= 6 else {})}
            K.fuzz('F3', entry, {0x8CAA: KB, 0x233C: ('b', [0, 0, 0, 1]), 0x4024: ('h', [0, 30000, 65523, 65524]), good_: n16(6), kf: n16(6), n_: n16(6), bad_: ('b', B), cp: ('b', [5]), kp: kept()}, line, 150, stubs={0xD718: st}, text=f'{nm_}: calls out of range to the cut and to the kept fault, calls in range, repair copy')
    def finepair(x):
        top = count(0xAAF3C, u16(x[0x6598], lng(0x8F9EC))); a, b_ = x[0x6242], x[0x6244]; hi = 1 if a >= top else 0 if not a >= top - c(0xC308A) else x[0xABAF]; k_ = x[0x30BC] >> 8
        o = {0xABAC: ('h', top), 0xABAF: hi, 0xABAE: k_, 0xABA4: x[0xABA4], 0xABA6: x[0xABA6], 0xABA8: x[0xABA8], 0xABAB: x[0xABAB]}
        if x[0x8CAA] != 1 or x[0x233C]: return {**o, 0xABA4: 0, 0xABA6: 0, 0xABA8: 0, 0xABAB: 0}
        if (hi == 0 and abs(a - b_) >= c(0xC4826)) or (hi == 1 and not b_ > c(0xC4828)): n_, m_ = sat(x[0xABA6]), sat(x[0xABA4]); return {**o, 0xABA6: n_, 0xABA4: m_, 0xABA8: 0, 0xABAB: 1 if n_ >= 6 else x[0xABAB], 0xABAE: 1 if m_ >= 6 else k_}
        n_ = sat(x[0xABA8]); return {**o, 0xABA8: n_, **({0xABA6: 0, 0xABAB: 0, 0xABA4: 0} if n_ >= 6 else {})}
    K.fuzz('F4', 0x8F864, {0x8CAA: KB, 0x233C: ('b', [0, 0, 0, 1]), 0x6598: ('f', (4., 6.)), 0x6242: ('h', (600, 1100)), 0x6244: ('h', (600, 1100)), 0x30BC: kept(), 0xABA4: n16(6), 0xABA6: n16(6), 0xABA8: n16(6), 0xABAB: ('b', B), 0xABAF: ('b', B), 0xABAE: ('b', [5])}, finepair, 500, stubs={0x317C: 0, 0x3190: 0}, text='P060B: end of the magnified reading, past it, calls apart to the cut and to the kept fault, calls in order')
    # --- G: coolant sensor P0125, P0116, cam pulses, cam tracking
    K.fuzz('G1', 0x8FA54, {0xABB0: ('f', WARM)}, lambda x: {0xABB8: ('f', max(f32(F(0xC4E4C) - x[0xABB0] * F(0xC4E50)), F(0xC4E54)))}, 40, text='time allowed until the coolant must be warm, ms')
    K.fuzz('G2', 0x8FA78, {0x6254: ('b', B), 0x65FC: ('f', (0., 200.)), 0xABB0: ('f', WARM)}, lambda x: {0xABB4: ('f', 0. if x[0x6254] == 1 else tab2(0xABFD8, x[0x65FC], x[0xABB0]))}, 60, text='time counted per pass by speed; 0 while the cranking flag is set')
    K.fuzz('G3', 0x8FB88, {0x4144: ('f', WARM), 0xABB0: ('f', WARM)}, lambda x: {0xABB0: ('f', min(x[0x4144], x[0xABB0]))}, 40, text='coldest coolant since the start')
    K.fuzz('G4', 0x8FDBA, {0x8E98: ('b', [0, 1, 2]), 0xABE1: ('b', B), 0xAF3B: ('b', B), 0x4144: ('f', WARM), 0x30C0: ('f', [3.])}, lambda x: {0xABE1: x[0x8E98], 0x30C0: ('f', x[0x4144] if x[0x8E98] and not x[0xABE1] and x[0xAF3B] == 1 else x[0x30C0])}, 60, text='key-off sequence at the last pass; its start keeps the coolant temperature')
    def means(x):
        n_ = x[0x30D8] >> 8; s1, s2 = x[0x30D0], x[0x30C8]; o = {0xABE0: 1, 0xABD4: ('f', x[0xABD4] if x[0xABE0] else x[0x6350]), 0xABD8: ('f', x[0xABD8] if x[0xABE0] else x[0x6364]), 0xABC8: ('f', x[0xABC8])}
        if x[0x8E98]: return {**o, 0x30D0: ('f', 0.), 0x30D8: ('h', P(0))}
        if n_ < 10: return {**o, 0x30D0: ('f', f32(s1 + x[0x6350])), 0x30C8: ('f', f32(s2 + x[0x6364])), 0x30D8: ('h', P(n_ + 1))}
        return {**o, 0xABC8: ('f', div(s2, float(n_))), 0xABCC: ('f', div(s1, float(n_)))}
    K.fuzz('G5', 0x8FDEE, {0x6350: ('f', WARM), 0x6364: ('f', WARM), 0x8E98: ('b', [0, 0, 0, 1]), 0x30D0: ('f', (-200., 900.)), 0x30C8: ('f', (-200., 500.)), 0x30D8: ('h', [P(v) for v in (0, 3, 9, 10, 10, 10)]), 0xABE0: ('b', B), 0xABD4: ('f', [5.]), 0xABD8: ('f', [6.]), 0xABC8: ('f', [7.]), 0xABCC: ('f', [8.])}, means, 200, text='first readings after key-on, mean air temperature')
    def plaus(x):
        if x[0xABD1] != 1: return {0xABDC: 0, 0xABDE: 0}
        if f32(x[0xABCC] - x[0xABC8]) > tab(0xAB76C, x[0x6364]) and x[0xABCC] > F(0xC4E64): return {0xABDC: sat(x[0xABDC]), 0xABDE: 0, 0xABD2: 1 if x[0xABDC] >= 4 else x[0xABD2]}
        return {0xABDE: sat(x[0xABDE]), 0xABDC: 0, 0xABD3: 1 if x[0xABDE] >= 4 else x[0xABD3]}
    K.fuzz('G6', 0x8FF28, {0xABD1: KB, 0xABCC: ('f', (20., 90.)), 0xABC8: ('f', (0., 60.)), 0x6364: ('f', WARM), 0xABDC: n16(4), 0xABDE: n16(4), 0xABD2: ('b', B), 0xABD3: ('b', B)}, plaus, 200, text='passes with the coolant too warm, passes plausible')
    K.fuzz('G7', 0x90090, {0x44E8: ('b', (0, 255)), 0x44E9: ('b', (0, 255))}, lambda x: {0xABF7: x[0x44E8], 0xABF9: x[0x44E8], 0xABF8: x[0x44E9], 0xABFA: x[0x44E9]}, 20, text='last pulse counts of both cams at key-on')
    CAM = ((0xABF7, 0xABF9, 0xABE6, 0xABE9, 0xABEA, 0xABEB, 0xABEC, 0xABE4, 0xABF5, 0x44E8), (0xABF8, 0xABFA, 0xABED, 0xABF0, 0xABF1, 0xABF2, 0xABF3, 0xABE5, 0xABF6, 0x44E9))
    def crank_():
        ok, req = ch([0, 1, 1, 1]), ch(B); e = K.machine({0x584BE: 1, 0x582D2: ok}); R(e, (0x4130, 'f', 12.), (0x65C2, 'b', req)); rows = []
        for l1, l2, s0, f1, f0, c1, c0, n_, n2, src in CAM:
            a, b_, n0, p1, p0 = ri(0, 3), ri(0, 3), ch([0, 93, 94, 95, 255]), ch(B), ch(B); R(e, (src, 'b', a), (l2, 'b', b_), (n2, 'b', n0), (c1, 'b', p1), (c0, 'b', p0))
            if not ok: w_ = [a, 0, p1, p0]
            elif a != b_: w_ = [a, 0, 0, 1]
            elif req != 1: w_ = [a, 0, p1, p0]
            else: w_ = [a, sat8(n0), *((1, 0) if n0 >= 94 else (p1, p0))]
            rows.append(((l2, n2, c1, c0), w_))
        e.call(0x9021A); return all(g(e, 'b', *k_) == w_ for k_, w_ in rows), (ok, req)
    trial('G8', 'cranking: last pulse count, passes without a pulse, missing and good, both cams', 300, crank_)
    def running():
        t_ = [int.from_bytes(K.rom[r_ + 4 * i:r_ + 4 * i + 4], 'big') for r_ in (ch([0x982A4, 0x982CC]),) for i in range(10)]; base = 0x982A4 if t_[0] & 0xFFFF == 0xABF7 else 0x982CC; A_ = [a & 0xFFFF for a in t_]
        ok, now, last, s_, n_, p1, p0 = ch([0, 1, 1]), ri(0, 1), ri(0, 1), [ch([0, 0, 1]) for _ in range(3)], ch([0, 1, 5, 12, 13, 14]), ch(B), ch(B)
        e = K.machine(); R(e, (A_[0], 'b', last), *[(A_[2 + i], 'b', v) for i, v in enumerate(s_)], (A_[5], 'b', p1), (A_[6], 'b', p0), (A_[9], 'b', n_)); e.call(0x90156, regs={4: base, 5: ok, 6: now})
        seen = [int(now != last), s_[0], s_[1]]; n1 = n_ if not ok else min(n_ + 1, 14) if not any(seen) else max(n_ - 1, 0); q = (p1, p0) if not ok else (1, 0) if n1 >= 14 else (0, 1) if n1 == 0 else (p1, p0)
        return g(e, 'b', A_[0], A_[5], A_[6], A_[9]) == [now, *q, n1], (base, ok, q)
    trial('G9', 'running: last pulse count, missing and good, both cams', 500, running)
    def report_():
        fl = [ch([0, 0, 1]) for _ in range(8)]; calls = []; e = K.machine({0x317C: 0, 0x3190: 0}); e.stub(0x9ED90, fn=lambda m: calls.append(('bad', m.R[4]))); e.stub(0x9EDEC, fn=lambda m: calls.append(('good', m.R[4]))); CE = (0xABE9, 0xABEA, 0xABEB, 0xABEC, 0xABF0, 0xABF1, 0xABF2, 0xABF3); R(e, *[(a, 'b', v) for a, v in zip(CE, fl)]); e.call(0x90334); want = []
        for i, ix in ((0, 81), (4, 80)):
            if fl[i] or fl[i + 2]: want.append(('bad', ix))
            elif fl[i + 1] or fl[i + 3]: want.append(('good', ix))
        return calls == want and not any(g(e, 'b', *CE)), tuple(w_[0] for w_ in want)
    trial('G10', 'the flags lead to P0340 (cam 0) and P0345 (cam 1), then go to 0', 100, report_)
    for stop in B: K.fuzz('G11', 0x903EE, {0xABFE: ('b', [0, 1])}, lambda x, stop=stop: {0xABFE: 0 if stop else x[0xABFE]}, 6, stubs={0x22F92: stop}, text='first pass done, wiped with the engine stopped')
    K.fuzz('G12', 0x90408, {0x4130: ('f', [7., 12., 14.]), 0x67EC: n16(25), 0xABFE: ('b', B)}, lambda x: {0xABFE: int(not 8. > x[0x4130] and x[0x67EC] >= 25)}, 40, stubs={0x584BE: 1, 0x582D2: 1, 0x90484: 0}, text='cam count check: conditions met at the last pass')
    def prev():
        a, b_ = f32(u(0., 40.)), f32(u(0., 40.)); e = K.machine(); R(e, (0x9244, 'f', a), (0x9248, 'f', b_), (0xAC48, 'f', 99.), (0xAC58, 'f', 99.)); e.call(0x906B2); return g(e, 'f', 0xAC48, 0xAC58) == [a, b_], a > b_
    trial('G13', 'cam targets of the last pass, set after clear codes', 30, prev)
    for stop in B:
        def arm(x, stop=stop):
            if stop: return {0xAC0C: ('f', 0.), 0xAC28: ('f', 0.), 0xAC07: 0}
            if x[0xAC07] == 1 or x[0x91F9] != 1: return {0xAC0C: ('f', x[0xAC0C]), 0xAC28: ('f', x[0xAC28]), 0xAC07: x[0xAC07]}
            a, b_ = f32(x[0xAC0C] + x[0x9244]), f32(x[0xAC28] + x[0x9248]); return {0xAC0C: ('f', a), 0xAC28: ('f', b_), 0xAC07: int(a >= 8000. and b_ >= 8000.)}
        K.fuzz('G14', 0x90A2C, {0x9244: ('f', (0., 40.)), 0x9248: ('f', (0., 40.)), 0x91F9: KB, 0xAC07: ('b', [0, 0, 1]), 0xAC0C: ('f', [0., 7970., 7990., 8001.]), 0xAC28: ('f', [0., 7970., 7990., 8001.])}, arm, 100, stubs={0x22F92: stop}, text='sum of cam targets since the start, both cams')
    for md in (0, 2): K.fuzz('G15', 0x90E2A, {0xAC10: ('f', [1.])}, lambda x, md=md: {0xAC00: ('h', 469 if md else 313), **{a: ('f', v * (3000. if md else 5300.)) for a, v in ((0xAC10, 1), (0xAC14, -1), (0xAC2C, 1), (0xAC30, -1))}}, 2, stubs={0x582AC: 2 if md else 0}, text='limits of the cam error sums')
    K.done()
