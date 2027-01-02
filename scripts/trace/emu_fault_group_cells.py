#!/usr/bin/env python3
"""Item 809 (plan row 609): cells written by 0x06F000..0x071FFF: crank, tank pressure and memory chip tests, throttle and pedal fault groups, answers to the second chip, lean / rich code.
   python3 scripts/trace/emu_fault_group_cells.py [section letters]   no letters = all sections"""
import sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_idle_cells as M
K = Kit(809); M.K = K; c = K.cal; B = [0, 1]; U8 = ('b', (0, 255))
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz, after = only(K.fuzz), only(M.after)
up = lambda v: min(v + 1, 65535)
def odds(p): return ('b', [0] * (p - 1) + [1])
rom = lambda a, n=1: int.from_bytes(K.rom[a:a + n], 'big')
ROWS = [0x2508, 0x2E38, 0x2560, 0x2E3E, 0x2E3C, 0x2F48, 0x2EB8, 0x2E2C, 0x9746, 0x9747, 0x9748, 0x9749, 0x974A, 0x974B, 0x9743, 0x9744, 0x9745, 0x30BC, 0x233C, 0x2570, 0x307C, 0x9733]
OWN = (5, 19)      # return spring P1160 and P060A

if __name__ == '__main__':
    # --- A: crank count, memory chip saves
    for r in (0, 1, 2):
        K.fuzz(f'A1{r}', 0x6F0C2, {0x96A5: ('b', B)}, lambda x, r=r: {0x96A5: int(r == 1)}, 4, regs={4: r}, text=f'[96A5] = crank state {r} is 1 (in step)')
    def told(r4):
        e = K.machine()
        for s in (0x303C0, 0x46C88, 0x475A8, 0x3DBF4, 0x44132, 0x475B0, 0x3DBFC): e.stub(s, r0=0)
        K.put(e, 0x96A5, 'b', 1 - r4); e.call(0x4AE82, regs={4: r4}); return K.get(e, 0x96A5, 'b')
    if not WANT or 'A' in WANT: K.report('A2', (told(0), told(1)) == (0, 1), f'crank state change 0x04AE82 passes its state on: {told(0)}, {told(1)}')
    def saves(x):
        if not (x[0x63B0] > 6 and not x[0x65AE]): return {0x96B0: None, 0x96B1: None}
        bad = int(1 in (x[0x313C], x[0x3154], x[0x3150])); return {0x96B0: bad, 0x96B1: 1 - bad}
    K.fuzz('A3', 0x6F480, {0x63B0: ('f', (4., 14.)), 0x65AE: odds(5), 0x313C: odds(5), 0x3154: odds(5), 0x3150: odds(5), 0x96B0: ('b', B), 0x96B1: ('b', B)}, saves, 400, text='[96B0] a save at key-off failed, [96B1] all three worked')
    # --- B: tank pressure
    K.fuzz('B1', 0x6F56A, {0x24F4: ('h', [P(3)]), 0x24F6: ('h', [P(1)])}, lambda x: {0x24F4: P(0), 0x24F6: P(0)}, 2, text='clear')
    BIT = 3082; byte, mask = 0x3B06 + 2 * rom(0x9A834 + BIT), rom(0x9A834 + BIT + 1)
    LIM = rom(0xC47CA)
    def jump(x): return {0x24F6: P(1) if x[0x24F4] >> 8 >= LIM and x[byte] & mask else None}
    K.fuzz('B2', 0x6F6E2, {0x24F4: ('h', [P(0), P(LIM - 1), P(LIM), P(LIM + 3)]), 0x24F6: ('h', [P(0)]), byte: ('b', [0, mask, 255 - mask]), 0x96B9: ('b', [0])}, jump, 200, text=f'[24F6] = P1449 is stored (bit of record 154) and the jump was counted {LIM} times')
    OUT = ('b', B)
    def cmp_(x):
        d = abs(x[0x7E64] - x[0x96F0]); far = x[0x96F4] == 1 and not d < 49; near = x[0x96F4] == 1 and d < 49
        f = 1 if far and x[0x96FC] >= 10 else x[0x9700]; n = 1 if near and x[0x96FE] >= 10 else x[0x9701]
        return {0x96F5: 1 if f else 0 if n else None, 0x96F6: 0 if f else 1 if n else None}
    K.fuzz('B3', 0x6FA10, {0x7E64: ('f', (700., 820.)), 0x96F0: ('f', [760.]), 0x96F4: ('b', [1, 1, 0]), 0x96FC: ('h', [0, 9, 10, 20]), 0x96FE: ('h', [0, 9, 10, 20]), 0x9700: odds(5), 0x9701: odds(5), 0x96F5: OUT, 0x96F6: OUT}, cmp_, 800,
           text='[96F5] tank pressure is 49 mmHg or more from the key-on air pressure for 10 passes, [96F6] is nearer')
    def gate(x):
        s = x[0x8EAC]
        return {0x96F4: int(not (x[0x96F5] or x[0x96F6] or x[0x7E60] or x[0x7E58]) and (s < 18000 or s > 19500) and s >= 60 and abs(x[0x69F0]) < 1e-4 and x[0x2502] == P(1) and 63 <= x[0x69EC] < 7500)}
    G = {0x96F5: odds(9), 0x96F6: odds(9), 0x7E60: odds(9), 0x7E58: odds(9), 0x8EAC: ('f', [30., 61., 5000., 17999., 18500., 19501., 40000.]), 0x69F0: ('f', [0., 0., 0., .2]), 0x2502: ('h', [P(1), P(1), P(1), P(0)]), 0x69EC: ('h', [62, 63, 200, 7499, 7500])}
    K.fuzz('B4', 0x6F8C4, G, gate, 1500, stubs={0x584BE: 1}, text='[96F4] = the compare may be made')
    K.fuzz('B5', 0x6F8C4, G, lambda x: {0x96F4: 0}, 100, stubs={0x584BE: 0}, text='never with [AE08] not 1')
    def keyon(x):
        n, s = x[0x2500] >> 8, x[0x42FC]
        if x[0x8E98]: return {0x2502: P(0)}
        if not x[0x65AE] and n < 20 and x[0x2502] == P(0): return {0x2502: P(0)}
        return {0x2502: P(1)}
    K.fuzz('B6', 0x6F968, {0x8E98: odds(4), 0x65AE: odds(4), 0x2500: ('h', [P(0), P(5), P(19), P(20)]), 0x2502: ('h', [P(0), P(0), P(1)]), 0x42FC: ('f', [750.])}, keyon, 300, text='[2502] = the mean [96F0] is finished: 20 readings, or cranking has begun; 0 again at key-off')
    # --- C: throttle and pedal groups
    I = {a: odds(5) for a in (0x30B0, 0x30B4, 0x30B6, 0x30B8, 0x30BA, 0x30BC, 0xABAB, 0xAB8A, 0xAB8B, 0xAB9E, 0xAB9F, 0xAB78)}
    def thr(x):
        o = lambda *a: int(any(x[i] for i in a))
        dis = x[0x30B0]; m, s = o(0x30B4, 0x30B6), o(0x30B8, 0x30BA); nm, ns = o(0xAB8A, 0xAB8B), o(0xAB9E, 0xAB9F); both = (m or dis or nm) and (s or dis or ns)
        live = int(bool(nm or ns or both or x[0xAB78] or x[0xABAB]))
        return {0x9743: m, 0x9744: s, 0x9745: int(m and s or dis), 0x972F: dis, 0x9733: live, 0x9734: int(bool(live or m or s or dis or x[0x30BC]))}
    K.fuzz('C1', 0x6FC8A, I, thr, 1500, text='throttle sensors: [9743] main, [9744] second, [9745] both or unequal, [972F] unequal, [9733] any doubt right now, [9734] any doubt now or stored')
    def ped(x):
        a, b, d = x[0x249C] | x[0x249E], x[0x24A0] | x[0x24A2], x[0x2498]
        return {0x9746: a, 0x9747: b, 0x9748: a & b | d, 0x9736: b | d, 0x9737: a | b | d}
    K.fuzz('C2', 0x6FE28, {a: odds(3) for a in (0x249C, 0x249E, 0x24A0, 0x24A2, 0x2498)}, ped, 400, text='pedal sensors: [9746] first, [9747] second, [9748] both or unequal, [9736] second not trusted, [9737] any')
    K.fuzz('C3', 0x6FEB8, {a: odds(3) for a in (0x2F1C, 0x2F1E, 0x2F44, 0x2F46, 0x2540, 0x2E28, 0x2E24)},
           lambda x: {0x9749: x[0x2F1C] | x[0x2F1E], 0x974A: x[0x2F44] | x[0x2F46], 0x974B: x[0x2540] | x[0x2E28] | x[0x2E24]}, 400, text='[9749] memory P0604, [974A] program P0605, [974B] processor P0606')
    # --- D: table 0x0979F0
    def walk(x):
        on = [i for i, a in enumerate(ROWS) if x[a] == 1]; t = lambda i, o: rom(0x979F0 + 16 * i + o); lev = lambda i, o: rom(rom(0x979F0 + 16 * i + o, 4))
        return {0x9751: int(any(i not in OWN for i in on)), 0x9752: int(any(i in OWN for i in on)), 0x9753: max([lev(i, 4) for i in on], default=0), 0x9754: max([lev(i, 8) for i in on], default=0), 0x9755: int(bool(on))}
    R = {a: odds(14) for a in ROWS}
    K.fuzz('D1', 0x7034A, R, walk, 600, text='[9751] a fault other than P1160 / P060A, [9752] P1160 or P060A, [9753] throttle level, [9754] pedal level, [9755] any fault')
    K.fuzz('D2', 0x70252, R, lambda x: {0x9756: int(any(x[a] for a in ROWS if a != 0x2E3E))}, 400, text='[9756] any fault but P2103')
    for i, a in enumerate(ROWS):
        K.fuzz(f'D3{i:02d}', 0x7034A, {a: ('b', [1])}, lambda x, i=i: {0x9753: rom(rom(0x979F4 + 16 * i, 4)), 0x9754: rom(rom(0x979F8 + 16 * i, 4))}, 1, text=f'[{a:04X}] alone')
    def level(x):
        if x[0x65A9] == 0 and x[0x65F6] == 1 and not x[0x9751] and x[0x9752] == 1: return {0x972B: 0}
        return {0x972B: x[0x9753]}
    K.fuzz('D4', 0x6FF1A, {0x65A9: ('b', B), 0x65F6: ('b', B), 0x9751: ('b', B), 0x9752: ('b', B), 0x9753: ('b', [0, 3, 4]), 0x9755: ('b', B), 0x2504: ('h', [P(0)])}, level, 300, text='[972B] = [9753], but 0 with the key off, engine stopped and only P1160 or P060A')
    K.fuzz('D5', 0x6FFC8, {0x972B: ('b', [0, 3, 4]), 0x9754: ('b', [0, 1, 2, 3])}, lambda x: {0x972A: 3 if x[0x972B] >= 4 else x[0x9754]}, 60, text='[972A] = [9754], 3 at throttle level 4')
    K.fuzz('D6', 0x6FF7C, {0x972B: ('b', [0, 1, 2, 3, 4, 5])}, lambda x: (lambda v: {0x9738: int(v in (1, 2)), 0x9739: int(v == 2), 0x973A: int(v >= 3), 0x973B: int(v >= 4), 0x973C: int(v >= 4)})(x[0x972B]), 60, text='actions by throttle level')
    K.fuzz('D7', 0x6FF7C, {0x972B: ('b', [0, 3, 4])}, lambda x: {0x9738: 0}, 20, text='levels 1 and 2 are not in the table: [9738] stays 0')
    K.fuzz('D8', 0x6FFDC, {0x972A: ('b', [0, 1, 2, 3])}, lambda x: {0x973D: int(x[0x972A] >= 2), 0x973E: int(x[0x972A] == 1)}, 40, text='[973D] pedal not usable, [973E] one sensor left')
    # --- E: inverted copies and the kept map
    def inv(x, g):
        q = lambda a: g(a, 'h') << 16 | g(a + 2, 'h')
        return all(q(a) ^ q(b) == 0xFFFFFFFF for a, b in ((0x6AA8, 0x9758), (0x6AAC, 0x975C))) and g(0x6AB0) ^ g(0x9768) == 255 and g(0x6AB1) ^ x[0x2508] == 255, g(0x6AB1)
    after('E1', 0x7052C, {0x9758: ('f', (-2., 90.)), 0x975C: ('f', (-2., 90.)), 0x9768: ('b', B), 0x2508: ('b', B)}, inv, 60, '[6AA8] [6AAC] [6AB0] [6AB1] = all bits of [9758] [975C] [9768] [2508] inverted')
    K.fuzz('E2', 0x7069C, {0x2508 + 4 + 2 * i: ('h', [P(0x55)]) for i in range(8)}, lambda x: {a: P(0) for a in x}, 1, text='the kept map is emptied')
    def bit(a, cell):
        e = K.machine()
        for s in (0x3190, 0x317C, 0xE6E4, 0x9ED90, 0x9EDEC): e.stub(s, r0=0)
        for q in range(0x250C, 0x251C, 2): K.put(e, q, 'h', P(0))
        K.put(e, a, 'h', P(1)); e.call(0x70F9C); return [K.get(e, q, 'b') for q in range(0x250C, 0x251C, 2)]
    if not WANT or 'E' in WANT:
        for cell, L in ((0x250E, (0x2E2C, 0x30B4, 0x30B6, 0x30B8, 0x30BA, 0x30B0)), (0x2510, (0x249C, 0x249E, 0x24A0, 0x24A2, 0x2498))):
            got = [bit(a, cell)[(cell - 0x250C) // 2] for a in L]
            K.report(f'E3{"ab"[cell == 0x2510]}', got == [0x80 >> i for i in range(len(L))], f'[{cell:04X}] bits from the top: {[f"{a:04X}" for a in L]} -> {got}')
    # --- F: second chip, pair 4
    def count(x, g):
        bad = x[0x979D] != 25; n = up(x[0x979A]) if bad and not x[0xAF3D] else 0; m = up(x[0x9798]) if not bad and not x[0xAF3D] else 0
        v = P(1) if bad and n >= 63 else x[0x2540]
        good = g(0x9795) == int(bad) and g(0x9794) == (7 if bad else 8) and g(0x979E) == 1 and g(0x2540, 'h') == v and g(0x9796) == int(m >= 250 or x[0x9796]) and g(0x979D) == 0
        return good, g(0x9795), g(0x9796), g(0x2540, 'h')
    after('F1', 0x717A8, {0x979D: ('b', [24, 25, 25, 26, 255]), 0xAF3D: odds(5), 0x979A: ('h', [0, 61, 62, 63]), 0x9798: ('h', [0, 248, 249, 250]), 0x2540: ('h', [P(0), P(0), P(1)]), 0x9796: odds(4)}, count, 800, 'step count wrong: [9795] now, [9794] answer 8 good / 7 bad, [979E] answer ready, [2540] bad 63 times, [9796] good 250 times')
    # --- G: lean / rich code
    L = (0x72584, 0x724C8, 0x71B58, 0x71D08, 0x71D14, 0x71D92, 0x71F48, 0x7200C, 0x72066, 0x72108, 0x72218, 0x72272, 0x72314, 0x723AC)
    K.fuzz('G1', 0x71ABA, {0x7C9F: ('b', B)}, lambda x: {0x97CC: x[0x7C9F]}, 20, stubs={a: 0 for a in L}, text='[97CC] = [7C9F]')
    K.fuzz('G2', 0x71D92, {0xAF73: U8, 0x6624: ('f', [2000.]), 0x6350: ('f', [85.])}, lambda x: {0x97C0: ('f', x[0xAF73] * 100 / 255)}, 100, text='[97C0] = calculated load of the scan tool, percent')
    K.same('K1', ((0x6F000, 0x72000), (0x979F0, 0x97B50), (0xD6156, 0xD6177)))
    K.done()
