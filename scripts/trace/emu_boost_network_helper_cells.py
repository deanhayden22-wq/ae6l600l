#!/usr/bin/env python3
"""Item 835 (plan row 635): table results, copies, flags and counts of 0x004000..0x017FFF: air conditioning, front sensor heater, boost control, car network.
   python3 scripts/trace/emu_boost_network_helper_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(835); M.K = K; B = [0, 1]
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
    random.seed(835)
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
    EC, RPM, SPD = ('f', (-30., 115.)), ('f', (400., 6800.)), ('f', (0., 200.)); cl = lambda v, a_, b_: min(max(v, a_), b_)
    W = lambda a_: int.from_bytes(K.rom[a_:a_ + 2], 'big')
    def hy(old, x, hi, lo): return int(rom(0xBE800, {4: old}, x, hi, lo).R[0] & 255 == 1)
    # --- A: converter, air conditioning, front sensor
    def conv(fn, cnt, reg, dst, ns, cells):
        def one():
            n = ch(ns); e = K.machine(); v = [ri(0, 65535) for _ in range(12)]; [e.write(reg + 2 * i, 2, v[i]) for i in range(12)]; [K.put(e, dst + 2 * i, 'h', 7) for i in range(12)]; K.put(e, cnt, 'b', n); e.call(fn); return all(K.get(e, a_, 'h') == (v[(a_ - dst) // 2] if (a_ - dst) // 2 < n else 7) for a_ in cells), n
        return one
    trial('A1', '[4068] [406A] [4074] converter channels 2, 3 and 8, as read', 40, conv(0x432A, 0x40AB, 0xFFFFF800, 0x4064, [0, 1, 4, 8, 12], (0x4068, 0x406A, 0x4074)))
    trial('A2', '[4088] converter channel 22', 40, conv(0x43EE, 0x40AD, 0xFFFFF820, 0x407C, [0, 4, 8, 12], (0x4088,)))
    trial('A3', '[4094] [40A0] converter channels 32 and 38, as read', 40, conv(0x447A, 0x40AF, 0xFFFFF840, 0x4094, [0, 1, 4, 8], (0x4094, 0x40A0)))
    def cyc(): n, m, o_ = ch([0, 29, 30, 31, 200]), ch([0, 1]), ch(B); e = K.machine({0x281DC: 1, 0x5EA72: 1, 0xE6E4: 0}); [K.put(e, *x_) for x_ in ((0x5BFE, 'b', n), (0x5BFD, 'b', m), (0x5BE2, 'b', o_), (0x5BE3, 'b', 0))]; e.call(0x11F16); k_ = sat8(n); sw = m != 1 or k_ >= 31; return K.get(e, 0x5BFE, 'b') == (0 if sw else k_) and K.get(e, 0x5BE2, 'b') == ((0 if m == 1 and o_ else 1) if sw else o_), sw
    trial('A4', '[5BFE] passes in this half while a scan tool cycles the compressor: 31 on, 31 off', 60, cyc)
    K.fuzz('A5', 0x1200A, {0x6624: ('f', [500., 2999., 3000., 5000.]), 0x6634: ('f', [-100., -28., 50.]), 0x5BFB: ('b', [0, 5, 255])}, lambda x: {0x5BFB: 0 if C(0xC0238) > x[0x6624] and not x[0x6634] > C(0xC023C) else sat8(x[0x5BFB])}, 60, text='[5BFB] passes with rpm at 3000 or more, or the pressure above the limit')
    K.fuzz('A6', 0x12198, {0x65FC: SPD, 0x64D8: ('f', (0., 100.)), 0x5C02: ('b', B), 0x5BE4: ('b', B)}, lambda x: {0x5BEC: ('f', tab(0xAA760, x[0x65FC])), 0x5C03: x[0x5C02], 0x5C04: x[0x5BE4]}, 60, text='[5BEC] pedal at which the compressor goes off, by speed; [5C03] [5C04] over it, and its edge, in the last pass')
    def off_(): p, sp, o_, n, hot, on_, ed = f32(ch([10., 64., 70., 75., 90.])), f32(u(0, 200)), ch(B), ch([0, 9, 65535]), ch(B), ch(B), ch(B); d = ch([0, 7, 65535]); e = K.machine({0x297A0: 0}); [K.put(e, *x_) for x_ in ((0x64D8, 'f', p), (0x65FC, 'f', sp), (0x5C05, 'b', o_), (0x5BF4, 'h', n), (0x5BE5, 'b', hot), (0x5BE3, 'b', on_), (0x5BE4, 'b', ed), (0x5C04, 'b', 0), (0x5BFA, 'b', 250), (0x67EC, 'h', 60000), (0x5BDA, 'h', d), (0x5BF0, 'f', -7.))]; e.call(0x1229E); h_ = 1 if p >= C(0xC025C) else 0 if C(0xC0258) > p else o_; z = K.get(e, 0x5BDA, 'h'); return K.get(e, 0x5C05, 'b') == h_ and K.get(e, 0x5C08, 'b') == o_ and K.get(e, 0x5BF4, 'h') == (sat(n) if hot else 0) and z in (0, sat(d)) and (z or on_ and (ed or (h_ and not o_))) and near(K.get(e, 0x5BF0, 'f'), -7. if h_ else tab(0xAA774, sp)), (h_, z == 0)
    trial('A7', '[5C05] pedal far down (on at 75 %, off under 65), [5C08] that in the last pass; [5BF4] passes with the coolant too hot; [5BDA] passes since the last pedal cut; [5BF0] pedal limit by speed for the off time', 400, off_)
    K.fuzz('A8', 0x12432, {0x65C4: ('b', B), 0x5BE2: ('b', B), 0x6624: ('f', [300., 499., 800.]), 0x5BDE: ('b', [0, 7, 255])}, lambda x: {0x5BDE: 255 if not x[0x65C4] else 0 if x[0x5BE2] == 1 and C(0xC0260) > x[0x6624] else sat8(x[0x5BDE])}, 60, text='[5BDE] passes the compressor may already be wanted; 255 with the A/C switch off, 0 again when rpm falls under 500 with it on')
    K.fuzz('A9', 0x12472, {0x5BDF: ('b', [0, 1, 2, 3]), 0x5BE0: ('b', [0, 1, 2, 3]), 0x5BFF: ('b', [0, 1, 2, 3]), 0x5C00: ('b', [0, 1, 2, 3]), 0x5BF6: ('h', [0, 9, 65535]), 0x5BF8: ('h', [0, 9, 65535])}, lambda x: {0x5BF6: ('h', sat(0 if x[0x5BDF] >= rb(0xC020D) > x[0x5BFF] else x[0x5BF6])), 0x5BF8: ('h', sat(0 if x[0x5BE0] >= rb(0xC020E) > x[0x5C00] else x[0x5BF8])), 0x5BFF: x[0x5BDF], 0x5C00: x[0x5BE0]}, 100, text='[5BF6] [5BF8] passes since the second brake press of each count; [5BFF] [5C00] the counts of the last pass')
    K.fuzz('A10', 0x124F0, {0x65BE: ('b', B), 0x5BE7: ('b', B), 0x5BE8: ('b', B)}, lambda x: {0x5C01: x[0x65BE], 0x5C09: x[0x5BE7], 0x5C0A: x[0x5BE8]}, 30, stubs={0x22CF4: 1}, text='[5C01] stop light, [5C09] [5C0A] the two brake-press states of the last pass')
    K.fuzz('A11', 0x12728, {0x65BD: ('b', B), 0x366E: ('b', B)}, lambda x: {0x5C0C: x[0x65BD]}, 20, stubs={0x281DC: 0}, text='[5C0C] ignition switch of the last pass')
    K.fuzz('A12', 0x127DA, {0x5BE2: ('b', B), 0x5BEA: ('b', B)}, lambda x: {0x5C0E: x[0x5BE2]}, 20, text='[5C0E] compressor output of the last pass')
    K.fuzz('A13', 0x12928, {0x8E98: ('b', B), 0x4130: ('f', (8., 17.))}, lambda x: {0x5C6F: x[0x8E98]}, 20, stubs={0x2F8EA: 0, 0x2F8F4: 1, 0x297E0: 0, 0x297F0: 0}, text='[5C6F] key state of the last pass')
    def heat(): r_, l_, v_, w_, n = f32(u(600, 6500)), f32(u(0, 3)), f32(u(8, 16)), f32(ch([0., 100., 900.])), ch([0, 9, 65535]); g_ = f32(ch([0., 100., 500., 2000.])); e = K.machine({0x582AC: 0, 0x12B16: 0, 0x12EBE: 0}); [K.put(e, *x_) for x_ in ((0x6624, 'f', r_), (0x63E8, 'f', l_), (0x4130, 'f', v_), (0x5C3C, 'f', w_), (0x63D0, 'f', g_), (0x5C68, 'h', n))]; e.call(0x129E6); return near(K.get(e, 0x5C50, 'f'), tab2(0xAA86C, r_, l_), .01) and near(K.get(e, 0x5C54, 'f'), tab(0xAA788, v_)) and near(K.get(e, 0x5C58, 'f'), tab(0xAA7B0, w_)) and K.get(e, 0x5C68, 'h') == (0 if w_ > g_ else sat(n)), w_ > g_
    trial('A14', 'front sensor heater: [5C50] duty by rpm and load, [5C54] factor by battery, [5C58] duty before the sensor is dry (5.5 %), [5C68] passes since it is dry', 80, heat)
    def dry(): a_, b_, k_ = f32(u(-20, 90)), f32(u(-20, 50)), f32(u(0, 300)); e = K.machine({0x297B0: 0, 0x297C0: 0}); [K.put(e, *x_) for x_ in ((0x6354, 'f', a_), (0x6368, 'f', b_), (0x20B0, 'f', k_))]; e.call(0x12F84); q = tab2(0xAA834, a_, b_) + k_; return near(K.get(e, 0x5C38, 'f'), q, .05) and near(K.get(e, 0x5C3C, 'f'), min(q, tab(0xAA80C, b_)), .05), q > tab(0xAA80C, b_)
    trial('A15', '[5C38] grams of air before the front sensor counts as dry: table by start coolant and start air, plus the kept rest [20B0]', 80, dry)
    K.fuzz('A16', 0x12FF4, {0x8E98: ('b', B)}, lambda x: {0x5C70: x[0x8E98]}, 20, stubs={0x2F8F4: 1, 0xBDBCC: 0}, text='[5C70] key state of the last pass')
    K.fuzz('A17', 0x1328E, {0x40C8: ('f', (0., 500.)), 0x64D8: ('f', (0., 100.)), 0x5C10: ('f', (0., 100.))}, lambda x: {0x5C4C: ('f', x[0x40C8]), 0x5C60: ('f', x[0x64D8]), 0x5C5C: ('f', x[0x5C10]), 0x5C66: ('h', 65535)}, 20, text='start values: [5C4C] sensor ohms, [5C60] pedal, [5C5C] duty wanted, [5C66] 65535')
    def tum(): n = ch([0, 5, 22, 23, 24, 65535]); e = K.machine({0xE6E4: 0, 0x13534: 0, 0x317C: 0, 0x3190: 0}); K.put(e, 0x5C84, 'h', n); K.put(e, 0x5C88, 'h', 65000); e.call(0x13422); return K.get(e, 0x5C84, 'h') == (0 if sat(n) >= W(0xD8A66) else sat(n)), sat(n) >= 24
    trial('A18', '[5C84] calls 0 to 23 for the check of the tumble valve motor lines', 40, tum)
    # --- B: boost
    def scan(): a_, n, p_ = ch(B), ch([0, 20, 21, 22, 23]), ch(B); e = K.machine({0x582AC: 0, 0x281DC: 1, 0x5EAA2: 1, 0x2F8FE: 0, 0x5C2E: 0}); [K.put(e, *x_) for x_ in ((0x5D17, 'b', a_), (0x5D14, 'h', n), (0x5D18, 'b', p_), (0x5D00, 'b', 0))]; e.call(0x1383C); q = (p_ ^ 1 if sat(n) >= 23 else p_) if a_ else 0; return K.get(e, 0x5D18, 'b') == q and K.get(e, 0x5C98, 'f') == (100. if q else 0.), q
    trial('B1', '[5D18] half of the scan-tool test of the wastegate valve: 1 = 100 % duty, 0 = 0 %, 23 passes each', 60, scan)
    K.fuzz('B2', 0x139B0, {0x3234: ('f', [0., .3, .499, .5, .6, .65, .8, 1.]), 0x5D05: ('b', B), 0x5D06: ('b', B)}, lambda x: (lambda s_: {0x5D06: s_, 0x5D07: s_})(1 if C(0xC0BFC) > x[0x3234] and x[0x5D05] == 1 else 1 if x[0x5D06] and C(0xC0C00) > x[0x3234] else 0), 80, text='[5D06] hold of the boost-off for low IAM: on under 0.5 with the knock table at its limit, off at 0.65')
    K.fuzz('B3', 0x139F0, {0x8558: ('f', (0., 400.)), 0x6624: RPM, 0x6350: EC, 0x6364: ('f', (-30., 60.)), 0x5CF0: ('f', (.7, 1.)), 0x5CF4: ('f', [1.]), 0x5D03: ('b', [0])}, lambda x: {0x5CE8: ('f', tab2(0xAA9F0, x[0x8558], x[0x6624])), 0x5CEC: ('f', tab(0xAA900, x[0x6350])), 0x5CF8: ('f', tab(0xAA974, x[0x6364])), 0x5CA8: ('f', tab2(0xAA9F0, x[0x8558], x[0x6624]) * x[0x5CF0] * tab(0xAA900, x[0x6350]) * tab(0xAA974, x[0x6364]))}, 80, text='target boost: [5CE8] from the map, [5CEC] factor by coolant (1.0), [5CF8] factor by intake air')
    K.fuzz('B4', 0x13B1A, {0x6810: ('b', [1, 2]), 0x65FC: ('f', [0., 20.]), 0x5CFC: ('f', [0., .5, 1.])}, lambda x: {0x5CFC: ('f', max(x[0x5CFC] - C(0xC0C10), C(0xC0C0C)) if x[0x6810] == 1 and not x[0x65FC] > C(0xC0C08) else min(x[0x5CFC] + C(0xC0C10), 1.))}, 30, text='[5CFC] factor for first gear, kept at 1.0') 
    WG = {0x22F92: 0, 0x2997C: 0, 0x2998C: 0, 0x297D0: 0, 0x29A00: 0, 0x298B4: 0, 0x22CF4: 1}
    def duty():
        p_, r_, q_, t_, w_ = f32(u(450, 770)), f32(u(1000, 6800)), f32(u(0, 360)), f32(u(-30, 60)), f32(ch([-10., 5., 12., 15., 19., 25., 90.])); a_, b_, old, cap, pre = ch(B), ch(B), ch(B), f32(u(0, 100)), f32(u(0, 90)); gt = ch(B); e = K.machine({**WG}); [K.put(e, *x_) for x_ in ((0x6898, 'f', p_), (0x6624, 'f', r_), (0x8558, 'f', q_), (0x6364, 'f', t_), (0x6350, 'f', w_), (0x7BE0, 'b', a_), (0x7BE1, 'b', b_), (0x5D04, 'b', old), (0x5CBC, 'f', cap), (0x5CC0, 'f', -7.), (0x5CAC, 'f', 5.), (0x5CB0, 'f', 3.), (0x79C8, 'b', gt), (0x5E94, 'b', 0), (0x85D7, 'b', 0), (0x5D07, 'b', 0), (0x5D08, 'b', 0))]; e.call(0x13D58)
        g_ = g(e, 'f', 0x5CCC, 0x5CD0, 0x5CD4, 0x5CD8, 0x5CE4); ex = [tab2(0xAA980, p_, r_), tab(0xAA888, t_), tab(0xAA89C, t_), tab(0xAA8B0, w_), 0.]; lim = cl(tab2(0xAA9B8, q_, r_) * ex[0] * ex[1] * ex[3], 0., 80.)
        return all(near(x_, y_, .002) for x_, y_ in zip(g_, ex)) and near(K.get(e, 0x5CC4, 'f'), lim, .05) and K.get(e, 0x5D16, 'b') == gt and near(K.get(e, 0x5CC0, 'f'), cap if old else K.get(e, 0x5CB4, 'f') if a_ and b_ else -7.) and (w_ > 10 or K.get(e, 0x5CB4, 'f') == 0), (w_ <= 10, old)
    trial('B5', 'wastegate duty: [5CCC] factor by outside pressure and rpm, [5CD0] by intake air, [5CD8] by coolant (0 up to 10 C: no duty); [5CD4] and [5CE4] for the second ceiling only; [5CC0] cap of the last pass; [5D16] gate [79C8] of the last pass', 400, duty)
    # --- C: car network, sent
    def grp(): a_, b_ = ch([0, 5, 8, 9]), ch([0, 48, 49, 200]); e = K.machine({0x166BA: 0, 0xBF66E: 0, 0x14540: 0, 0x1469A: 0, 0x1497C: 0, 0x14BEE: 0, 0x14A18: 0}); K.put(e, 0x5DF3, 'b', a_); K.put(e, 0x5DF4, 'b', b_); e.call(0x1430A); return K.get(e, 0x5DF4, 'b') == (0 if b_ + 1 >= 50 else b_ + 1), b_ + 1 >= 50
    trial('C1', '[5DF4] calls 0 to 49 to the next frame 0x600', 40, grp)
    def bits(fn, cell, src, st, extra=lambda e: None, mask=255):
        def one():
            e = K.machine({0x5FD8: 0, 0x16708: 1, **st}); w = 0
            for bit_, a_, inv in src: v = ch(B); K.put(e, a_, 'b', v); w |= bit_ * (v ^ inv)
            extra(e); e.call(fn); return K.get(e, cell, 'b') & mask == w, w & 1
        return one
    trial('C2', '[5DF6] flag byte of frame 0x410: 80 start not over, 40 accelerator released, 20 cold start, 10 [5D7A], 8 [65AB], 4 air conditioning, 1 [5DD7]', 80, bits(0x14540, 0x5DF6, ((128, 0x6254, 0), (64, 0x85D7, 0), (32, 0x5D79, 0), (16, 0x5D7A, 0), (8, 0x65AB, 0), (4, 0x5BE3, 0), (1, 0x5DD7, 0)), {0x29B40: 0}))
    trial('C3', '[5DF8] second flag byte of frame 0x411: cruise control', 80, bits(0x1469A, 0x5DF8, ((128, 0x61B8, 0), (64, 0x61B9, 0), (32, 0x6154, 0), (16, 0x5FCD, 0), (8, 0x5FD9, 0), (4, 0x5FD8, 0), (2, 0x6155, 0), (1, 0x5FCA, 0)), {}))
    trial('C4', '[5DF9] third flag byte of frame 0x411', 80, bits(0x1469A, 0x5DF9, ((128, 0x5DDC, 0), (64, 0x5DD6, 0), (32, 0x5D83, 0), (16, 0x5D7F, 0), (8, 0x5D7E, 0), (4, 0x5DD9, 0), (2, 0x5DBC, 0), (1, 0x5DE1, 0)), {}))
    trial('C5', '[5DFC] flag byte of frame 0x601, low half', 60, bits(0x14BEE, 0x5DFC, ((8, 0x5D85, 0), (4, 0x5D87, 0), (2, 0x5D88, 0), (1, 0x5D89, 0)), {0x161A4: 0, 0x161B0: 0, 0x161D2: 0}, mask=15))
    K.fuzz('C6', 0x1497C, {0x20BC: ('b', (0, 255)), 0x20BE: ('b', (0, 255))}, lambda x: {0x5D3D: x[0x20BC], 0x5D3E: x[0x20BE]}, 20, stubs={0x16708: 1, 0x5FD8: 0}, text='[5D3D] engine runs and [5D3E] warm-ups, as sent in frame 0x412')
    K.fuzz('C7', 0x14BEE, {0x5DD5: ('b', (0, 255))}, lambda x: {0x5D4B: x[0x5DD5]}, 20, stubs={0x16708: 1, 0x5FD8: 0, 0x161A4: 0, 0x161B0: 0, 0x161D2: 0}, text='[5D4B] request as pedal, as sent in frame 0x601')
    def roll(): n, f_ = ri(0, 255), ch(B); e = K.machine({0x15C28: 0, 0x16390: 0, 0x15AA4: 0, 0x15A06: 0, 0x15AD2: 0, 0x15EEE: 0, 0x16708: f_, 0x5FD8: 0}); K.put(e, 0x5D22, 'b', n); K.put(e, 0x7D94, 'f', 1000.); e.call(0x14A18); return K.get(e, 0x5D22, 'b') == ((n + 1) & 255 if not f_ else n), f_
    trial('C8', '[5D22] running number 0 to 255 of frame 0x600, +1 each time it is sent', 40, roll)
    K.fuzz('C9', 0x14E58, {0x6624: RPM}, lambda x: {0x5E1C: ('f', tab(0xAAA34, x[0x6624]))}, 20, text='[5E1C] torque lost in the engine by rpm')
    K.fuzz('C10', 0x14E74, {0x64D8: ('f', (0., 120.))}, lambda x: {0x5DAC: ('f', min(x[0x64D8], 100.))}, 20, text='[5DAC] pedal percent, at most 100')
    def own(x):
        w_, l_, r_ = x[0x90A8], x[0x63F8], x[0x6624]; a_, b_, c_, d_ = (tab2(t_, l_, r_) for t_ in (0xAAA64, 0xAAA9C, 0xAAA80, 0xAAAB8)); hi, lo = w_ * a_ + (1 - w_) * c_, w_ * b_ + (1 - w_) * d_
        return {k_: ('f', v) for k_, v in ((0x5E08, a_), (0x5E0C, b_), (0x5E00, c_), (0x5E04, d_), (0x5D50, hi), (0x5D54, lo), (0x5D58, x[0x3234] * hi + (1 - x[0x3234]) * lo))}
    K.fuzz('C11', 0x14EF0, {0x63F8: ('f', (0., 4.)), 0x6624: RPM, 0x90A8: ('f', (0., 1.)), 0x3234: ('f', (0., 1.))}, own, 60, text='torque the engine makes now: four maps by load and rpm, two for IAM 1 [5E00] [5E08] and two for IAM 0 [5E04] [5E0C]; [5D54] the IAM 0 value')
    def cold(): man, t0, t_, s_, n = ch(B), f32(ch([-10., 20., 34., 36., 80.])), f32(u(-10, 90)), ch(B), ch([0, 5, 65535]); e = K.machine({0x22CF4: man}); [K.put(e, *x_) for x_ in ((0x6354, 'f', t0), (0x6350, 'f', t_), (0x5D78, 'b', s_), (0x5D74, 'h', n))]; e.call(0x14F8E); q = 1 if not man and not s_ and 35. > t0 else s_; return K.get(e, 0x5D78, 'b') == q and K.get(e, 0x5D74, 'h') == (sat(n) if q else n), (man, q)
    trial('C12', '[5D78] cold start seen (automatic only), [5D74] passes since', 80, cold)
    def able(): a_, b_, o_ = ch(B), ch(B), ch(B); e = K.machine({0x2F8EA: 0, 0x299BC: 0, 0x22CF4: 1, 0x163A6: 0, 0x164BA: 0}); [K.put(e, *x_) for x_ in ((0x5DA4, 'b', a_), (0x7448, 'b', b_), (0x5E25, 'b', o_))]; e.call(0x1511C); return K.get(e, 0x5E25, 'b') == (1 if o_ or not (a_ and not b_) else 0), o_
    trial('C13', '[5E25] 1 for the rest of the drive once [5DA4] is 0 or [7448] is not 0', 40, able)
    K.fuzz('C14', 0x1539C, {0x62F8: ('f', (0., 90.))}, lambda x: {0x5D68: ('f', cl(x[0x62F8] / (84. - C(0xC1594)) * 100, 0., 100.))}, 30, text='[5D68] plate opening in percent, for frame 0x411')
    def turn(): n = ri(0, 3); e = K.machine({0x582AC: 0, 0x5852A: 0, 0x58504: 0}); K.put(e, 0x5DF5, 'b', n); e.call(0x153D0); return K.get(e, 0x5DF5, 'b') == (n + 1) % 4, n
    trial('C15', '[5DF5] which of up to four stored codes is sent: 0 to 3 in turn', 20, turn)
    K.fuzz('C16', 0x155CA, {0x20CC: ('f', (0., 200.))}, lambda x: {0x5D6C: ('f', x[0x20CC])}, 10, text='[5D6C] cruise set speed, for frame 0x411')
    K.fuzz('C17', 0x15672, {0x6638: ('f', (-3000., 3000.)), 0x6624: RPM}, lambda x: {0x5E10: ('f', tab(0xAAA40, x[0x6638]))}, 30, text='[5E10] band above the overrun resume speed, by how fast rpm changes')
    K.fuzz('C18', 0x156EE, {0x5D70: ('f', (0., 9.))}, lambda x: {0x5D70: ('f', 0.)}, 5, text='[5D70] always 0')
    K.fuzz('C19', 0x156F6, {0x5DD1: ('b', [0, 1, 2]), 0x5E30: ('b', [0, 1, 2]), 0x5DC0: ('h', [0, 9, 65535])}, lambda x: {0x5E30: x[0x5DD1], 0x5DC0: ('h', 65535 if x[0x5DD1] != 2 else 0 if x[0x5E30] != 2 else sat(x[0x5DC0]))}, 40, text='[5E30] state of the shift hint in the last pass')
    K.fuzz('C20', 0x15736, {0x6811: ('b', [1, 2, 6])}, lambda x: {0x5E31: x[0x6811]}, 10, text='[5E31] gear of the last pass, for the steady time')
    def hint(): l_, gr, md, old = f32(u(0, 3)), ch([1, 2, 3, 4, 5, 6]), ch([0, 1, 2]), f32(u(1400, 3100)); e = K.machine(); [K.put(e, *x_) for x_ in ((0x63F8, 'f', l_), (0x6812, 'b', gr), (0x5DD1, 'b', md), (0x5DC4, 'f', old), (0x5E34, 'f', -7.), (0x5E38, 'f', -7.))]; e.call(0x15820); q = tab(0xAAA4C, l_ * C(0xC1570 + 4 * (gr - 1))); w = q if md == 0 else max(old - C(0xC1588), q) if md == 1 else old; return near(K.get(e, 0x5E34, 'f'), q if md < 2 else -7., .05) and near(K.get(e, 0x5DC4, 'f'), w, .05) and near(K.get(e, 0x5E38, 'f'), tab(0xAAA58, w) if md < 2 else -7., .05), md
    trial('C21', '[5E34] shift-up speed by load, [5DC4] the same but falling at most 1 rpm a pass while the hint is on, [5E38] drop for going off', 100, hint)
    K.fuzz('C22', 0x158EC, {0x6812: ('b', [1, 2, 6])}, lambda x: {0x5E32: x[0x6812]}, 10, text='[5E32] gear of the last pass, for the end of the hint')
    def lamp(): sp, r_, l_, cr = f32(u(0, 150)), f32(u(600, 6500)), f32(u(0, 3)), ch(B); e = K.machine({0x22CF4: 1, 0x3AB20: cr, 0x22F92: 0}); [K.put(e, *x_) for x_ in ((0x65FC, 'f', sp), (0x6624, 'f', r_), (0x63F8, 'f', l_))]; e.call(0x15AD2); return near(K.get(e, 0x5DB0, 'f'), 0. if cr else tab2(0xAAAD4, l_, r_), .1) and near(K.get(e, 0x5E14, 'f'), tab(0xAAA0C, sp), .1) and near(K.get(e, 0x5E18, 'f'), tab(0xAAA20, r_)), cr
    trial('C23', 'light-driving lamp: [5E14] rpm limit by speed, [5E18] load limit by rpm, [5DB0] map by load and rpm (0 in an overrun cut)', 60, lamp)
    K.fuzz('C24', 0x15EAC, {0x65FC: SPD, 0x5DE4: SPD}, lambda x: {0x5DE4: ('f', lag(x[0x65FC], x[0x5DE4], C(0xC14F0), lng(0x15FB0)))}, 40, text='[5DE4] road speed of the last pass (the filter has factor 1)')
    def noa(x): return {0x5DA0: hy(x[0x5DA0], x[0x6350], C(0xC1554), f32(C(0xC1554) - C(0xC1550))), 0x5DA2: hy(x[0x5DA2], x[0x620C], C(0xC1564), f32(C(0xC1564) - C(0xC1560))), 0x5DA3: hy(x[0x5DA3], x[0x7D04], C(0xC156C), f32(C(0xC156C) - C(0xC1568)))}
    K.fuzz('C25', 0x1628A, {0x6350: around(C(0xC1554)), 0x620C: around(C(0xC1564)), 0x7D04: around(C(0xC156C)), 0x5DA0: ('b', B), 0x5DA2: ('b', B), 0x5DA3: ('b', B), 0x6624: RPM}, noa, 80, text='reasons the injector cut may not be used: [5DA0] coolant, [5DA2] manifold pressure, [5DA3] torque cap')
    K.fuzz('C26', 0x16352, {0xAF3B: ('b', B), 0xAF3C: ('b', B)}, lambda x: {0x5DDA: x[0xAF3B]}, 10, stubs={0x16078: 0}, text='[5DDA] engine has run, in the last pass')
    K.fuzz('C27', 0x163A6, {0x5E24: ('b', [7])}, lambda x: {0x5E24: 1}, 5, regs={4: 1}, text='[5E24] start request of the last pass'); K.fuzz('C28', 0x163A6, {0x5E24: ('b', [7])}, lambda x: {0x5E24: 0}, 5, regs={4: 0}, text='the same without a request')
    # --- D: messages received
    K.fuzz('D1', 0x16C1E, {0x5E5C: ('f', (1., 9.)), 0x5E6C: ('f', (1., 9.)), 0x5E70: ('f', (1., 9.))}, lambda x: {0x5E5C: ('f', 0.), 0x5E6C: ('f', 0.), 0x5E70: ('f', 0.)}, 5, stubs={0x317C: 0, 0x3190: 0}, text='values of an automatic gearbox: 0 without its messages')
    def req(x): v = x[0x5E9F]; q = 0 if v & 1 else 2 if v & 2 else 4 if v & 4 else 0; return {0x5E94: q, 0x5E74: ('h', 0 if q else sat(x[0x5E74]))}
    K.fuzz('D2', 0x16DCA, {0x5E9F: ('b', [0, 1, 2, 3, 4, 6]), 0x5E74: ('h', [0, 9, 65535])}, req, 40, stubs={0x317C: 0, 0x3190: 0}, text='[5E74] passes since the gearbox last asked for a torque change')
    K.fuzz('D3', 0x16E24, {0x5E94: ('b', [0, 2, 4])}, lambda x: {0x5EB8: x[0x5E94]}, 10, text='[5EB8] gearbox request of the last pass')
    K.fuzz('D4', 0x17758, {0x5EF5: ('b', [3])}, lambda x: {0x5EF5: rb(0xC149B)}, 3, stubs={0x17798: 0}, text='[5EF5] = 250 passes at the start, in which lost messages do not count')
    K.fuzz('D5', 0x17DBE, {0x5F2C: ('f', (1., 9.)), 0x5F34: ('f', (1., 9.))}, lambda x: {0x5F2C: ('f', 0.), 0x5F34: ('f', 0.)}, 5, text='[5F2C] [5F34] strength and speed from the distance unit: 0 when it is silent')
    K.fuzz('D6', 0x17DEA, {0x5F2C: ('f', (0., 9.))}, lambda x: {0x5F38: ('f', x[0x5F2C])}, 10, text='[5F38] = [5F2C]')
    def agree(x): same = x[0x5F3D] == 1 and x[0x5F41] == 1 and abs(x[0x5F30] - x[0x5F34]) < .05 and x[0x5F40] == x[0x5F44]; return {0x5F4E: ('h', sat(x[0x5F4E]) if not same and (x[0x5F3D] == 1 or x[0x5F41] == 1) else 0)}
    K.fuzz('D7', 0x17DF4, {0x5F3D: ('b', B), 0x5F41: ('b', B), 0x5F30: ('f', [10., 20.]), 0x5F34: ('f', [10., 20.]), 0x5F40: ('b', B), 0x5F44: ('b', B), 0x5F4E: ('h', [0, 9, 70, 65535])}, agree, 200, text='[5F4E] passes in which the two messages of the distance unit do not agree; at 63 cruise by it is given up')
    K.done()
