#!/usr/bin/env python3
"""Item 813 (plan row 613): cells of the misfire monitor and of the P0420 snapshot, written by 0x074000..0x079FFF and 0x07BB68..0x07BE64.
   python3 scripts/trace/emu_misfire_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(813); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W, F, put32, get32, trial, copies = M.W, M.F, M.put32, M.get32, M.trial, M.copies
DTC = {0x9ED90: 0, 0x9EDEC: 0, 0x9EE48: 0, 0x58530: 0, 0x5853A: 0}
near = lambda a, b, t=.01: abs(a - b) <= t + 1e-5 * abs(b)
# window index [9FC6] -> cylinder; cylinder 0 = all.  Live count, kept count, its mark, kept average as a whole number, its mark, average as a float
CYL = {1: 1, 2: 3, 3: 2, 0: 4}
LIVE, KEPT, MARK, AVG, AMARK, FAVG = ([b + s * i for i in range(5)] for b, s in ((0x9FBC, 2), (0x2D90, 16), (0x2DDC, 8), (0x2D88, 16), (0x2DD8, 8), (0x2D38, 16)))
# scan tool value -> (P0420 snapshot, misfire snapshot)
B8 = {0xAF71: (0x9854, 0x9FE6), 0xAF72: (0x9855, 0x9FE7), 0xAF73: (0x9856, 0x9FE8), 0xAF74: (0x9857, 0x9FE9), 0xAF75: (0x9858, 0x9FEA), 0xAF76: (0x9859, 0x9FEB), 0xAF77: (0x985C, 0x9FEE), 0xAF7A: (0x9860, 0x9FEF),
      0xAF7B: (0x9861, 0x9FF0), 0xAF7C: (0x9862, 0x9FF1), 0xAF81: (0x9867, 0x9FF5), 0xAF82: (0x9868, 0x9FF6), 0xAF83: (0x986A, 0x9FF8), 0xAF8C: (0x9870, 0x9FFE), 0xAF8D: (0x9871, 0x9FFF), 0xAF90: (0x9874, 0xA002),
      0xAF9E: (0x987C, 0xA012), 0xAF9F: (0x987D, 0xA013), 0xAFA0: (0x987E, 0xA014), 0xAFA1: (0x987F, 0xA015), 0xAFA2: (0x9880, 0xA016), 0xAFA3: (0x9881, 0xA017), 0xAFB4: (0x9882, 0xA018), 0xAFB5: (0x9883, 0xA019)}
B16 = {0xAF78: (0x985E, 0x9FB0), 0xAF7E: (0x9864, 0x9FF2), 0xAF84: (0x986C, 0x9FFA), 0xAF98: (0x9876, 0xA004), 0xAF9A: (0x9878, 0xA006), 0xAF9C: (0x987A, 0xA008)}
FIX = ({0x985A: 128, 0x985B: 128, 0x9869: 0, 0x986B: 128, 0x986E: 0, 0x986F: 128, 0x9872: ('h', 0)}, {0x9FEC: 128, 0x9FED: 128, 0x9FF7: 0, 0x9FF9: 128, 0x9FFC: 0, 0x9FFD: 128, 0xA000: ('h', 0)})


def table(rec, x, y=None, entry=None):
    """the ROM's own table routine on this record; result float register 0"""
    e = K.machine(); e.call(entry or (0xBE830 if y is None else 0xBE8E4), regs={4: rec}, fregs={4: x} if y is None else {4: x, 5: y}); return e


if __name__ == '__main__':
    random.seed(813)
    # --- A: counts per cylinder
    def count(entry):
        e = K.machine(DTC); i, go = ri(0, 3), ri(0, 3) > 0; old = [ri(0, 500) for _ in range(5)]
        K.put(e, 0x9FC6, 'b', i); K.put(e, 0xA186, 'b', 255 * go); K.put(e, 0xA187, 'b', 255 * go); K.put(e, 0xA177, 'b', 0)
        for j in range(5): K.put(e, LIVE[j], 'h', old[j]); K.put(e, MARK[j], 'h', P(1))
        e.call(entry); c = CYL[i]; ok = True
        for j in range(5):
            hit = go and j in (0, c); ok &= K.get(e, LIVE[j], 'h') == old[j] + hit and K.get(e, MARK[j], 'h') == P(0 if hit else 1)
        return ok and (K.get(e, 0xA177, 'b') & 1) == go and K.get(e, 0x9FD0 + c, 'b') == go, (c, go)
    if on('A'):
        trial('A1', '[9FBE] [9FC0] [9FC2] [9FC4] = misfires of cylinder 1, 2, 3, 4 in this drive, [9FBC] of all; mark [2DDC + 8 j] := 0 at the first one; [A177] bit 0 = counted now (0x0792A2)', 300, lambda: count(0x792A2))
        copies('A2', 0x752D4, 0x7515E, 0x74E30, KEPT + AVG, MARK + AMARK, 'misfire counts and averages')
        e = K.machine(); [K.put(e, a, 'h', 9) for a in LIVE]; e.call(0x74C4C); K.report('A3', all(K.get(e, a, 'h') == 0 for a in LIVE), 'the clear routine 0x074C4C sets the five live counts to 0')
    K.fuzz('A6', 0x79108, {0xA177: ('b', B), 0xA186: ('b', [0]), 0x9FC6: ('b', (0, 3))}, lambda x: {0xA177: 0}, 20, text='[A177] bit 0 is cleared first in every pass')
    def keep():
        e = K.machine(); off = ri(0, 3) > 0; n = [ri(0, 3000) for _ in range(5)]; K.put(e, 0x8E98, 'b', 1); K.put(e, 0xAF3B, 'b', 1); K.put(e, 0xA218, 'b', not off)
        for j in range(5): K.put(e, LIVE[j], 'h', n[j]); put32(e, KEPT[j], 7); K.put(e, MARK[j], 'h', P(1))
        e.call(0x79558); return all(get32(e, KEPT[j]) == (n[j] if off else 7) and K.get(e, MARK[j], 'h') == P(0 if off else 1) for j in range(5)) and (K.get(e, 0x2BF8, 'h') == P(1)) == off, off
    if on('A'): trial('A5', 'at key-off, once: [2D90 + 16 j] = the live counts, marks [2DDC + 8 j] := 0, [2BF8] := 1', 60, keep)
    def avg():
        e = K.machine(); new = ri(0, 3) > 0; n = [ri(0, 3000) for _ in range(5)]; old = [u(0, 3000) for _ in range(5)]; K.put(e, 0x65BD, 'b', 1); K.put(e, 0x2BF8, 'h', P(new))
        for j in range(5):
            put32(e, KEPT[j], n[j]); put32(e, AVG[j], 7); K.put(e, AMARK[j], 'h', P(1)); e.call(0xBDBCC, regs={4: A(FAVG[j])}, fregs={4: old[j]})
        e.steps = 0; e.call(0x7963C); w = [.9 * o + .1 * m for o, m in zip(old, n)]
        return all((near(K.get(e, FAVG[j], 'f'), w[j], .05) and abs(get32(e, AVG[j]) - w[j]) <= 1 and K.get(e, AMARK[j], 'h') == P(0)) if new else (get32(e, AVG[j]) == 7 and K.get(e, AMARK[j], 'h') == P(1)) for j in range(5)), new
    if on('A'): trial('A4', 'at key-on with [2BF8] = 1: average = 0.9 old + 0.1 new; [2D88 + 16 j] = it as a whole number, mark [2DD8 + 8 j] := 0', 100, avg)
    # --- B: snapshots
    for n, (entry, pre, text) in enumerate(((0x74770, {}, 'P0420'), (0x797BE, {0xA177: ('b', [1])}, 'misfire'))):
        K.fuzz(f'B{n + 1}', entry, {**pre, **{s: ('b', (0, 255)) for s in B8}, **{s: ('h', (0, 65535)) for s in B16}}, lambda x, n=n: {**{c[n]: x[s] for s, c in B8.items()}, **{c[n]: ('h', x[s]) for s, c in B16.items()}, **FIX[n]}, 60, text=f'{text} snapshot = the scan tool values')
    K.fuzz('B3', 0x797BE, {0xA177: ('b', [0, 2]), **{s: ('b', (1, 255)) for s in B8}}, lambda x: {c[1]: 0 for c in B8.values()}, 20, text='no misfire snapshot while [A177] bit 0 = 0')
    # --- C: what the scan tool values are
    sat = lambda v, k, top=255: max(0, min(top, int(v / k + .5)))
    K.fuzz('C1', 0xA85FC, {0xAF72: ('b', (0, 255))}, lambda x: {0xAF72: 0}, 5, text='[AF72] always 0')
    K.fuzz('C2', 0xA871E, {0x42FC: ('f', (0.0, 2000.0))}, lambda x: {0xAF77: sat(x[0x42FC] * .1333, 1)}, 60, text='[AF77] = manifold pressure, kPa')
    K.fuzz('C3', 0xA873A, {0x6624: ('f', (0.0, 9000.0))}, lambda x: {0xAF78: ('h', sat(x[0x6624], .25, 65535))}, 60, text='[AF78] = rpm x 4')
    K.fuzz('C4', 0xA8752, {0x6600: ('f', (0.0, 300.0))}, lambda x: {0xAF7A: sat(x[0x6600], 1)}, 60, text='[AF7A] = km/h')
    K.fuzz('C5', 0xA879A, {0x63B4: ('f', (0.0, 500.0))}, lambda x: {0xAF7E: ('h', sat(x[0x63B4], F(0xA8890), 65535))}, 60, text='[AF7E] = airflow, 0.01 g/s')
    K.fuzz('C6', 0xA88F6, {0x8E46: ('b', B), 0x8E7E: ('b', B)}, lambda x: {0xAF81: 1 if x[0x8E46] == 1 and x[0x8E7E] == 1 else 4}, 20, text='[AF81] = 1 air pump on, 4 off')
    K.fuzz('C7', 0xA8916, {0x43FC: ('f', (0.0, 1.4))}, lambda x: {0xAF82: sat(x[0x43FC], F(0xA8B20))}, 60, text='[AF82] = rear sensor, 0.005 V')
    K.fuzz('C8', 0xA894E, {0x67EA: ('h', (0, 65535))}, lambda x: {0xAF84: ('h', sat(x[0x67EA] * F(0xA8B40), 1, 65535))}, 60, text='[AF84] = seconds since start')
    K.fuzz('C9', 0xA8A6A, {0x69F0: ('f', (0.0, 1.2))}, lambda x: {0xAF8C: sat(x[0x69F0] * 100, F(0xA8B0C))}, 60, text='[AF8C] = vapour purge, 255 = 100 %')
    K.fuzz('D1', 0xA8CAC, {0x689C: ('f', (0.0, 2000.0))}, lambda x: {0xAF90: sat(x[0x689C] * .1333, 1)}, 60, text='[AF90] = outside pressure, kPa')
    K.fuzz('D2', 0xA9224, {0x4130: ('f', (0.0, 20.0))}, lambda x: {0xAF98: ('h', sat(x[0x4130], .001, 65535))}, 60, text='[AF98] = battery, mV')
    K.fuzz('D3', 0xA8898, {0x4024: ('h', (0, 65535)), 0x4028: ('h', (0, 65535)), 0x4036: ('h', (0, 65535)), 0x4038: ('h', (0, 65535)), 0x8550: ('f', (0.0, 90.0))},
           lambda x: {0xAF80: x[0x4024] >> 8, 0xAFA0: x[0x4028] >> 8, 0xAFA1: x[0x4036] >> 8, 0xAFA2: x[0x4038] >> 8, 0xAFA3: sat(x[0x8550] / F(0xF8A8C) * 100, F(0xA8B0C))}, 100,
           text=f'throttle and pedal sensor volts, 255 = 5 V; [AFA3] = wanted plate / {F(0xF8A8C):g}')
    K.fuzz('D4', 0xA930E, {0x4024: ('h', (0, 65535)), 0x20F4: ('f', (0.0, 20.0))}, lambda x: {0xAF9E: sat(max((x[0x4024] * F(0xA942C) - x[0x20F4] * F(0xA9430)) / 5, 0) * 100, F(0xA93FC))}, 100, text='[AF9E] = throttle from its learned rest, 255 = 100 %')
    # --- E: window speeds
    def win(entry, src, dst, idx, out):
        e = K.machine(DTC); v = [T.b2f(T.f2b(u(500, 7000))) for _ in range(6)]; i = ri(0, 3); K.put(e, 0x6624, 'f', 3000.); K.put(e, 0x63F8, 'f', 1.)
        for j, x in enumerate(v): K.put(e, src + 4 * j, 'f', x)
        K.put(e, src + 60, 'b', i); K.put(e, src + 61, 'b', 3); e.max_steps = 400000; e.call(entry); return [K.get(e, dst + 4 * j, 'f') for j in range(6)] == v and K.get(e, out, 'b') == i, i
    if on('E'):
        trial('E1', '[A1C0]..[A1D4] = the six newest window speeds of set 1, newest first, and [A204] its window index', 15, lambda: win(0x758DE, 0x4330, 0xA1C0, 0x436C, 0xA204))
        trial('E2', '[A1D8]..[A1EC] and [A205] = the same for set 2', 15, lambda: win(0x75C4A, 0x4370, 0xA1D8, 0x43AC, 0xA205))
    V = lambda b: {b + 4 * j: ('f', (900.0, 1100.0)) for j in range(6)}
    K.fuzz('E3', 0x763A4, {0xA160: ('b', B), 0xA204: ('b', (0, 3)), 0xA205: ('b', (0, 3))}, lambda x: {0x9FC6: x[0xA205] if x[0xA160] else x[0xA204]}, 30, text='[9FC6] = window index of the set in use')
    def d9944(x):
        b = 0xA1D8 if x[0xA160] else 0xA1C0; return {0x9944: ('f', max(x[b + 8] - x[b + 12], 0)), 0x9948: ('f', max(x[b + 16] - x[b + 20], 0))}
    K.fuzz('E4', 0x763BE, {0xA160: ('b', B), **V(0xA1C0), **V(0xA1D8)}, d9944, 60, text='[9944] = window speed 2 minus 3 back, [9948] = 4 minus 5 back, never under 0')
    ZC = {0x25CC + 4 * i: ('h', [0x8000]) for i in range(312)}   # learned corrections all 0
    def sig(x):
        x0, x1, x2, x3, x4, x5 = (x[0xA1D8 + 4 * j] for j in range(6)); D = (x1 - x0) - (x5 - x1) / 4; s1 = x1 - x0 + x2 - x3; s2 = x1 - x0 + x4 - x5
        return {0x9910: ('f', D), 0x98FC: ('f', x[0x9910] - D), 0x9950: ('f', s1), 0x9958: ('f', max(s1, 0)), 0x9970: ('f', s2), 0x9978: ('f', max(s2, 0))}
    K.fuzz('E5', 0x764EE, {**ZC, **V(0xA1D8), 0x9910: ('f', (-50.0, 50.0)), 0x9FA0: ('h', [200]), 0x63F8: ('f', [1.0]), 0x9FC6: ('b', (0, 3)), 0xA198: ('f', [1000.0])}, sig, 60, regs={4: 0x97DC0, 5: 2}, text='set 2 signals: [9910] D, [98FC] old D - D, [9950] S1, [9970] S2, [9958] and [9978] the same but never under 0')
    def sig1(x):
        x0, x1, x2, x3, x4, x5 = (x[0xA1C0 + 4 * j] for j in range(6)); s1 = x1 - x0 + x2 - x3; s2 = x1 - x0 + x4 - x5
        return {0x994C: ('f', s1), 0x9954: ('f', max(s1, 0)), 0x996C: ('f', s2), 0x9974: ('f', max(s2, 0))}
    K.fuzz('E6', 0x764EE, {**V(0xA1C0), 0x9FA0: ('h', [200]), 0x63F8: ('f', [1.0]), 0x9FC6: ('b', (0, 3)), 0xA198: ('f', [1000.0])}, sig1, 60, regs={4: 0x97D84, 5: 1}, text='set 1: [9954] = S1 and [9974] = S2, never under 0')
    def out(x):
        b, s = (0xA1D8, (0x9950, 0x9970)) if x[0xA160] else (0xA1C0, (0x994C, 0x996C)); return {0x99AC: ('f', x[b + 4]), 0x99B0: ('f', x[b + 16]), 0x99B4: ('f', x[s[0]]), 0x99B8: ('f', x[s[1]])}
    K.fuzz('E7', 0x772DE, {0xA160: ('b', B), **V(0xA1C0), **V(0xA1D8), **{a: ('f', (-50.0, 50.0)) for a in (0x994C, 0x996C, 0x9950, 0x9970)}}, out, 60, text='[99AC] [99B0] = window speeds 1 and 4 back, [99B4] = S1, [99B8] = S2 of the set in use')
    # --- G: permission and limits
    lo, hi, l1, l2 = F(0xC4F5C), F(0xC4F60), F(0xC4F64), F(0xC4F68)
    K.fuzz('G1', 0x778E4, {0x4130: ('f', [14.0]), 0x6254: ('b', B), 0xA160: ('b', B), 0xA198: ('f', (300.0, 3500.0)), 0x63F8: ('f', (0.05, 1.0)), 0xA189: ('b', [0]), 0xA18A: ('b', [0, 1])},
           lambda x: {0xA189: 1, 0xA18A: int(x[0xA160] == 0 and (x[0x6254] == 1 or (lo < x[0xA198] < hi and l1 < x[0x63F8] < l2)))}, 300, text=f'[A189] = 1 (switch byte 0xC4776 = {K.rom[0xC4776]}); [A18A] = 1 with set 1 while starting or at {lo:g} to {hi:g} rpm and load {l1:.2g} to {l2:.2g}')
    def tab(rec, x, y=None): return table(rec, x, y).fr(0)
    def ratios():
        e = K.machine(); n, s = u(600, 6900), ri(0, 1); K.put(e, 0xA198, 'f', n); K.put(e, 0x6254, 'b', s); e.call(0x77FA0)
        return all(near(K.get(e, c, 'f'), tab(r, n), 1e-4) for c, r in zip((0x9A70, 0x9A74, 0x9A78, 0x9A7C), (0xAB368, 0xAB37C, 0xAB340, 0xAB354) if s else (0xAB3B8, 0xAB3CC, 0xAB390, 0xAB3A4))), s
    def level():
        m, c, a, b = ri(0, 1), ri(0, 1), ri(0, 1), None; e = K.machine({0x22CEA: m}); n, l = u(600, 6900), u(.1, 2.5)
        for p, k, v in ((0xA198, 'f', n), (0x63F8, 'f', l), (0xA174, 'b', c), (0xA160, 'b', a)): K.put(e, p, k, v)
        e.call(0x78142); r = {(1, 0, 1): 0xAB940, (1, 0, 0): 0xAB544, (1, 1, 1): 0xAB94C, (1, 1, 0): 0xAB934, (0, 0, 1): 0xAC0DC, (0, 0, 0): 0xABD9C, (0, 1, 1): 0xAC0F0, (0, 1, 0): 0xABDB8}[(c, a, m)]
        return near(K.get(e, 0x9A34, 'f'), tab(r, n) if c else tab(r, l, n), .01), (c, a, m)
    def low():
        e = K.machine(); al, old, n, l = ri(0, 1), ri(0, 255), u(700, 6500), u(.1, 2.); K.put(e, 0xA176, 'b', al); K.put(e, 0x9FCB, 'b', old); K.put(e, 0xA198, 'f', n); K.put(e, 0x63F8, 'f', l); e.call(0x783C2)
        t = table(0xABC1C, l, n, 0xBE928); w = t.R[0] & 255; return K.get(e, 0x9FCB, 'b') == (min(old, w) if al else old), (al, old < w)
    if on('G'):
        trial('G2', '[9A70]..[9A7C] = four tables over rpm, one set while starting, one running', 60, ratios)
        trial('G3', '[9A34] = one of eight tables over rpm, or load and rpm', 100, level)
        trial('G4', '[9FCB] = lowest value of table 0x0ABC1C (load, rpm) while counting', 100, low)
    K.fuzz('G5', 0x79A18, {0x9FA4: ('h', [399, 400]), 0x9FCB: ('b', (20, 100)), 0x9FCE: ('b', [1])}, lambda x: {0x9FCE: x[0x9FCB] if x[0x9FA4] == 400 else 1}, 30, text='at firing 400 it becomes the limit [9FCE]')
    K.fuzz('G6', 0x77B8E, {0x6624: ('f', (700.0, 6500.0)), 0x63F8: ('f', (0.1, 2.0)), 0x90C8: ('b', B)}, lambda x: {0x9A44: ('f', 1.0)}, 60, text='[9A44] = 1.0 always (the table holds only 1)')
    # --- H: worst cylinder
    def worst(entry, cnt, size, res, pre):
        e = K.machine(DTC); v = [ri(0, 90) for _ in range(4)]
        for a, k, x in pre: K.put(e, a, k, x)
        for j, x in enumerate(v): K.put(e, cnt + size * j, 'bh'[size - 1], x)
        e.call(entry); return K.get(e, res, 'b') == 1 << v.index(max(v)), v.index(max(v))
    if on('H'):
        trial('H1', '[9FE3] = bit of the cylinder with most misfires in the 200-turn window (1, 2, 4, 8 = cylinder 1, 2, 3, 4)', 60, lambda: worst(0x79D00, 0x9FD1, 1, 0x9FE3, ((0x9FA4, 'h', 400), (0xA178, 'b', 1), (0xA16C, 'b', 1))))
        trial('H2', '[9FE5] = the same for 1000 turns', 60, lambda: worst(0x79F8E, 0x9FD6, 2, 0x9FE5, ((0x9FA6, 'h', 2000), (0x9FAA, 'h', 200))))
    # --- J: passed flags
    pair = lambda c, on_: {c: ('h', P(1) if on_ else None)}
    K.fuzz('J1', 0x7BBAE, {0x9FB4: ('h', [399, 400]), 0x9FB6: ('h', (17, 22)), 0x2BEC: ('h', [P(0)])}, lambda x: pair(0x2BEC, x[0x9FB4] == 400 and x[0x9FB6] < W(0xC48B6)), 60, stubs={0x5853A: 0}, text='[2BEC] := 1, fewer than 20 misfires in 400 firings')
    K.fuzz('J2', 0x7BE30, {0x9FB8: ('h', [1999, 2000]), 0x9FBA: ('h', (14, 19)), 0x2BEE: ('h', [P(0)])}, lambda x: pair(0x2BEE, x[0x9FB8] == 2000 and x[0x9FBA] < W(0xC4894)), 60, stubs={0x58530: 0}, text='[2BEE] := 1, fewer than 17 in 2000')
    K.fuzz('J3', 0x7BB68, {0x9FB4: ('h', (398, 401)), 0x2BF0: ('h', [P(0)])}, lambda x: pair(0x2BF0, x[0x9FB4] >= 400), 30, text='[2BF0] := 1 at 400 firings in similar conditions')
    K.fuzz('J4', 0x7BDEA, {0x9FB8: ('h', (1998, 2001)), 0x2BF2: ('h', [P(0)])}, lambda x: pair(0x2BF2, x[0x9FB8] >= 2000), 30, text='[2BF2] := 1 at 2000')
    def lamp(entry, c, n, m, full, lim):
        e = K.machine(); g, f, a, b = ri(0, 1), ri(0, 1), ch([full - 1, full]), ri(lim - 3, lim + 2)
        for p in range(0xAD52, 0xAD92): K.put(e, p, 'b', 255 * f)
        for p in range(0x3B06, 0x3B86): K.put(e, p, 'b', 255 * g)
        K.put(e, c, 'h', P(7)); K.put(e, n, 'h', a); K.put(e, m, 'h', b); e.call(entry); return K.get(e, c, 'h') == P(0 if f else 1 if not g or a == full and b < lim else 7), (f, g, a, b < lim)
    if on('J'):
        trial('J5', '[2BF6] := 0 while the 200-turn fault is there now, 1 with no stored fault or after 400 similar firings with fewer than 20 misfires', 60, lambda: lamp(0x7BBE4, 0x2BF6, 0x9FB4, 0x9FB6, 400, W(0xC48B6)))
        trial('J6', '[2BF4] = the same for 1000 turns', 60, lambda: lamp(0x7BE64, 0x2BF4, 0x9FB8, 0x9FBA, 2000, W(0xC4894)))
        bad = 0
        for f, c in zip(range(0x757C6, 0x75826, 16), range(0x2BEC, 0x2BF8, 2)): e = K.machine(); e.call(f); bad += K.get(e, c, 'h') != P(0)
        K.report('J7', bad == 0, 'the clear routines set [2BEC]..[2BF6] to 0')
    K.same('Z1', [(0x74770, 0x748C0), (0x758DE, 0x7601A), (0x764EE, 0x77100), (0x79108, 0x79880), (0xAB280, 0xAC200), (0xC4740, 0xC5000)])
    K.done()
