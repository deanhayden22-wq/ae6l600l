#!/usr/bin/env python3
"""Item 807 (plan row 607): cells written by 0x015000..0x01BFFF: torque answers, frames sent and received, gearbox messages, cruise control.
   python3 scripts/trace/emu_torque_cruise_cells.py [section letters]   no letters = all sections"""
import sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_idle_cells as M
K = Kit(807); M.K = K; c = K.cal; B = [0, 1]; U8 = ('b', (0, 255))
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz, after = only(K.fuzz), only(M.after)
up = lambda v: min(v + 1, 65535)
up8 = lambda v: min(v + 1, 255)
bit = lambda v, n: v >> n & 1
hyst = lambda on, off, old: 1 if on else 0 if off else old
NEW, NONE = {0x5EA4: 0}, {0x5EA4: 1}                      # the frame copy routine: 0 = a new frame was copied, 1 = nothing new
OK = {0x4130: ('f', [12.]), 0x5E40: ('h', [P(0)])}        # battery good, network hardware good
pack = lambda v, s, o=0.: max(0, min(255, int((v - o) / s + .5)))


def odds(p): return [0] * (p - 1) + [1]


if __name__ == '__main__':
    # --- A: answers to a torque request
    TQ = {0x6350: ('f', (-45., 145.)), 0x4130: ('f', (6., 14.)), 0x726C: ('b', odds(8)), 0x7E76: ('b', odds(8)), 0x65C2: ('b', odds(8)), 0x971C: ('b', odds(8)), 0x5F95: ('b', B), 0x5DE1: ('b', B), 0x65C5: ('b', [1, 1, 1, 0]),
          0x5E20: ('h', [0, 376, 377, 378]), 0x5E22: ('b', odds(3)), 0x5E24: ('b', odds(5)), 0x5DA4: ('b', B), 0x7448: ('b', B), 0x5E25: ('b', B), 0x5D9E: ('b', B)}
    def hold(x, sw):
        on = 1 if x[0x5E24] == 1 and not sw else 0 if sw else x[0x5E22]
        n = up(x[0x5E20]) if on else 0
        return on, n, int(on == 1 and n <= 377)
    K.fuzz('A1', 0x1511C, TQ, lambda x: {0x5DB4: int(bool(x[0x726C] or x[0x7E76] or x[0x65C2] or hold(x, x[0x65C2])[2] or x[0x4130] < 8 or x[0x971C] or not x[0x65C5])), 0x5E23: hold(x, x[0x65C2])[2],
           0x5DA4: hyst(x[0x6350] < -40, x[0x6350] >= -39, x[0x5DA4])}, 900, text='[5DB4] = idle-air request cannot be met: cranking, not started, start request, 3 s after it, battery under 8 V, network fault (or automatic)')
    K.fuzz('A2', 0x164FE, {0x5DA1: ('b', B)}, lambda x: {0x5DA1: hyst(x['fr4'] < -5, x['fr4'] >= 0, x[0x5DA1])}, 200, fregs={4: ('f', (-10., 10.))}, text='[5DA1] = coolant under -5 C, until 0 C')
    # --- B: what goes out in frames 0x411, 0x412, 0x600 and 0x601
    K.fuzz('B1', 0x154FA, {0x62E0: ('f', (0., 100.))}, lambda x: {0x5D7C: int(x[0x62E0] >= 50)}, 200, text='[5D7C] = throttle 50 % or more')
    K.fuzz('B2', 0x155A0, {0x972C: U8, 0x972D: ('b', B)}, lambda x: {0x5D7B: int(x[0x972C] != 0 or x[0x972D] != 0)}, 60, text='[5D7B] = fault flag [972C] or [972D]')
    K.fuzz('B3', 0x155D4, {0x6810: ('b', (0, 6)), 0x65C5: ('b', B)}, lambda x: {0x5D76: x[0x6810] if x[0x65C5] else 0}, 60, text='[5D76] = gear [6810] on a manual car')
    ones = lambda v: bin(v).count('1')
    K.fuzz('B4', 0x15624, {0x7D80: ('h', list(range(16)) + [0xFFFF])}, lambda x: {0x5DDD: int(ones(x[0x7D80]) >= 4), 0x5DDE: int(2 <= ones(x[0x7D80]) < 4)}, 100, text='[5DDD] = all injectors cut, [5DDE] = two or three cut')
    after('B5', 0x15672, {0x6638: ('f', (-3000., 3000.)), 0x6624: ('f', (1500., 2500.)), 0x7C78: ('f', [1800.]), 0x7C6C: ('f', [0., 100., 300.]), 0x7C9D: ('b', B)},
          lambda x, g: (g(0x5DD9) == int(x[0x7C78] + x[0x7C6C] > x[0x6624] and (x[0x7C78] + g(0x5E10, 'f') > x[0x6624] or not x[0x7C9D])), g(0x5DD9)), 500, f'[5DD9] = rpm is under the overrun resume speed plus its band, and under a second band while the overrun cut is on (0x0C148C = {c("b", 0xC148C)})')
    Z = {**{a: U8 for a in (0x65C5, 0x65BD, 0x6155, 0x5DDC, 0x5DD6, 0x5DE3, 0x5D26, 0x5D87, 0x5D88, 0x5D89, 0x5DB6, 0x5DB7, 0x5DB8, 0x5DB9, 0x9735, 0x9736)}, 0x64D8: ('f', (0., 100.))}
    for i, (e_, cells) in enumerate(((0x156CE, [0x5DDC]), (0x159E8, [0x5DD6]), (0x15EDC, [0x5DE3]), (0x15EEE, [0x5D26]), (0x161A4, [0x5D87, 0x5D88, 0x5D89]), (0x15BFA, [0x5DB8, 0x5DB9]), (0x15C14, [0x5DB6, 0x5DB7]))):
        K.fuzz(f'B6{"abcdefg"[i]}', e_, Z, lambda x, q=cells: {a: 0 for a in q}, 40, text='always 0: ' + ' '.join(f'[{a:04X}]' for a in cells))
    K.fuzz('B7', 0x15A06, {0x65C5: ('b', B)}, lambda x: {0x5D23: 42}, 20, text='[5D23] = 42 always')
    K.fuzz('B8', 0x15C3A, {0x5DB6: ('b', [0, 1, 2, 3])}, lambda x: {0x5D7F: x[0x5DB6] & 1}, 30, text='[5D7F] = low bit of the SI-DRIVE number [5DB6]')
    K.fuzz('B9', 0x15C6E, {0x5DB7: ('b', [0, 1, 2, 3])}, lambda x: {0x5D81: x[0x5DB7] & 1}, 30, text='[5D81] = low bit of the SI-DRIVE number [5DB7]')
    K.fuzz('B10', 0x15D30, {0x6350: ('f', (40., 70.)), 0x64D8: ('f', (0., 3.)), 0x5D83: ('b', B)}, lambda x: {0x5D83: 1 if x[0x6350] >= 56 else None}, 200, text='[5D83] = coolant has been at 56 C; never cleared here')
    ECO = {0x65FC: ('f', (0., 130.)), 0x6624: ('f', (700., 5500.)), 0x63F8: ('f', (.05, 1.2)), 0x65BD: ('b', [1, 1, 0]), 0x5FCA: ('b', odds(4)), 0x5EDE: ('b', [1, 1, 1, 0]), 0x5ED9: ('b', [0]), 0x7C68: ('b', odds(6)), 0x65F6: ('b', odds(6)), 0x5D24: ('b', [0, 0, 1, 20]), 0x65C5: ('b', [1])}
    def eco(x, g):
        light = x[0x65FC] < 107 and g(0x5E14, 'f') > x[0x6624] and g(0x5E18, 'f') > x[0x63F8]
        on = x[0x5EDE] and (x[0x65F6] or (light and not x[0x5D24]))
        return (g(0x5D84) == int(bool(on and x[0x65BD] and not x[0x5FCA])), g(0x5D84), int(light))
    after('B11', 0x15AD2, ECO, eco, 900, '[5D84] = light driving for 20 passes or engine stopped, ignition on, cruise main off, 0x514 bit 0.1 on')
    K.fuzz('B12', 0x15D58, {0x85D7: ('b', B), 0x5ED9: ('b', [0]), 0x5E3C: ('h', [0, 5, 65535]), 0x5DEC: ('h', [0, 19, 20, 65535]), 0x5DEF: ('b', B)}, lambda x: {0x5DEF: 0}, 200, text='[5DEF] = 0 always while [5ED9] = 0')
    K.fuzz('B13', 0x15F00, {0x5D5C: ('f', (-50., 500.)), 0x5E64: ('f', [0., 0., 20., 50.])}, lambda x: {0x5D60: ('f', x[0x5D5C] * (100 - x[0x5E64]) / 100)}, 200, text='[5D60] = [5D5C] less [5E64] percent')
    K.fuzz('B14', 0x16022, {0xAF3C: ('b', B), 0x5DDB: ('b', B), 0x36F4: ('b', [0, 0, 255, 0xA5]), 0x971C: ('b', odds(3)), 0x20BE: ('h', [P(0), P(7), P(255)])},
           lambda x: {0x20BE: ('h', P((x[0x20BE] >> 8) + 1 & 255) if x[0xAF3C] and not x[0x5DDB] and not x[0x36F4] and not x[0x971C] else x[0x20BE])}, 300, text='[20BE] = warm-ups counted: +1 when [AF3C] turns 1')
    K.fuzz('B15', 0x16240, {0x20BE: ('h', (0, 65535))}, lambda x: {0x20BE: P(0)}, 10, text='[20BE] = 0 after lost memory')
    K.fuzz('B16', 0x16078, {0x8584: ('f', (-10., 130.))}, lambda x: {0x5D77: pack(max(0., min(100., x[0x8584])), 100 / 255)}, 200, text='[5D77] = [8584] percent, 255 = 100 %')
    K.fuzz('B17', 0x16102, {0xAD44: ('b', B), 0xA179: ('b', [0, 0, 1, 2]), 0x6624: ('f', (5500., 7500.)), 0x6155: ('b', odds(3))}, lambda x: {0x5D85: int(not x[0xAD44] and not x[0xA179] & 1 and x[0x6624] < 6680 and not x[0x6155])}, 300,
           text='[5D85] = no fault lamp, no misfire, rpm under 6680, cruise not pulling')
    for s, e_, a, b in (('B18', 0x161B0, 0x6898, 0x5DD2), ('B19', 0x161D2, 0x620C, 0x5DD4)):
        K.fuzz(s, e_, {a: ('f', (80., 900.))}, lambda x, a=a, b=b: {b: pack(x[a], 3, 100.)}, 150, text=f'[{b:04X}] = ([{a:04X}] - 100) / 3')
    after('B20', 0x15820, {0x63F8: ('f', (.1, 2.5)), 0x6812: ('b', (0, 7)), 0x5DD1: ('b', [0]), 0x5DC4: ('f', [0.])}, lambda x, g: (abs(g(0x5DC8, 'f') - g(0x5DC4, 'f') + g(0x5E38, 'f')) < .1 and 1500 <= g(0x5DC4, 'f') <= 3000, round(g(0x5DC8, 'f'))), 100,
          '[5DC8] = rpm where the shift hint would go off, under the rpm where it comes on')
    K.fuzz('B21', 0x16580, {0x4130: ('f', [12.]), 0x5E40: ('h', [P(0)]), 0x5E4C: ('b', B)}, lambda x: {0x5E4C: 1}, 10, stubs={0x615C: 0, 0x613C: 1}, text='[5E4C] = status bit 0 of the network hardware (1)')
    K.fuzz('B22', 0x16580, {0x4130: ('f', [12.]), 0x5E40: ('h', [P(0)]), 0x5E4C: ('b', B)}, lambda x: {0x5E4C: 0}, 10, stubs={0x615C: 1, 0x613C: 0}, text='[5E4C] = status bit 0 (0), not bit 1')
    # --- C: automatic gearbox frames 0x420, 0x421, 0x422
    GF = {a: U8 for a in range(0x5E78, 0x5E90)}
    GP = {0x5EAE: ('h', [P(0)]), 0x5EB0: ('h', [P(0)])}
    DEF = {0x5E60: ('f', 510.), 0x5E9D: 0, 0x5E9E: 0, 0x5E9F: 0, 0x5EA0: 8, 0x5EA1: 0, 0x5EA2: 0, 0x5EA3: 0, 0x5E92: 0, 0x5E93: 0, 0x5E95: 8, 0x5E96: 0, 0x5E98: 0, 0x5E99: 0, 0x5E9A: 0}
    K.fuzz('C1', 0x167F0, {**OK, **GF, **GP, 0x65C5: ('b', [1]), 0x5E42: ('b', B), 0x5E9C: ('b', [0]), **{a: U8 for a in DEF if a != 0x5E60}}, lambda x: {**DEF, 0x5E9C: 0, 0x5EAE: ('h', P(0)), 0x5EB0: ('h', P(0))}, 150, stubs=NEW, text='manual car: every gearbox cell keeps its fixed value')
    K.fuzz('C2', 0x167F0, {**GF, **GP, 0x4130: ('f', [12.]), 0x5E40: ('h', [P(1)]), 0x65C5: ('b', B)}, lambda x: {**DEF, 0x5EAE: ('h', P(1)), 0x5EB0: ('h', P(1))}, 60, stubs=NEW, text='network fault: [5EAE] = [5EB0] = 1, fixed values')
    K.fuzz('C3', 0x167F0, {**OK, **GF, **GP, 0x65C5: ('b', [0]), 0x5E42: ('b', [0])}, lambda x: {0x5E9D: x[0x5E78], 0x5E9E: x[0x5E79], 0x5E9F: x[0x5E7A], 0x5E60: ('f', 2. * x[0x5E80]), 0x5EA1: x[0x5E85], 0x5EA2: x[0x5E88], 0x5EA3: x[0x5E89], 0x5EA0: x[0x5E8A], 0x5E9C: 1}, 200,
           stubs=NEW, text='automatic: which frame byte fills which cell')
    K.fuzz('C4', 0x167F0, {**OK, **GP, 0x65C5: ('b', [0]), 0x5E42: ('b', [1]), 0x5EB2: ('b', [0, 61, 62, 63]), 0x5EB3: ('b', [0, 62]), 0x5EB4: ('b', [0, 62])}, lambda x: {0x5EAE: ('h', P(int(max(x[a] for a in (0x5EB2, 0x5EB3, 0x5EB4)) >= 62)))}, 100, stubs=NONE,
           text='automatic: [5EAE] = one of the three frames missing for 63 passes')
    K.fuzz('C5', 0x167F0, {**OK, **GP, 0x65C5: ('b', [0]), 0x5E42: ('b', [1]), 0x5EB7: ('b', B), 0x5EB5: ('b', [0, 248, 249, 250]), 0x5E90: ('b', [3]), 0x5EB6: ('b', [3, 4])}, lambda x: {0x5EB0: ('h', P(int(x[0x5EB7] and x[0x5EB6] == 3 and x[0x5EB5] >= 249)))}, 150, stubs=NONE,
           text='automatic: [5EB0] = the counter in frame 0x421 stood still for 250 passes')
    nib = lambda v, old: 0 if v == 8 else old if v & 8 else v
    K.fuzz('C6', 0x16BAE, {0x5E9D: U8, 0x5E9E: U8, 0x5EA0: U8, 0x5EA2: U8, 0x5E92: ('b', (0, 7)), 0x5E93: ('b', (0, 7)), 0x5E96: ('b', B), 0x85D7: ('b', B), 0x65C5: ('b', B)},
           lambda x: {0x5E92: nib(x[0x5E9E] >> 4, x[0x5E92]), 0x5E93: nib(x[0x5E9E] & 15, x[0x5E93]), 0x5E95: min(x[0x5EA0] & 15, 8), 0x5E99: int(x[0x5EA0] & 15 == 5), 0x5E9A: int(x[0x5EA0] & 15 == 7), 0x5E96: 0,
                      0x5E97: x[0x5EA2] >> 2 & 3, 0x5E98: int(not x[0x65C5] and bit(x[0x5E9D], 7) and x[0x85D7])}, 600, text='gear, range and bits taken apart')
    # --- D: body unit, frames 0x514 and 0x620
    BF = {**OK, 0x5EBC: ('h', [P(0)]), 0x5EBE: ('h', [P(0)]), 0x5E42: ('b', [0]), **{a: U8 for a in range(0x5EC9, 0x5ED2)}, 0x5EF5: ('b', [0, 5]), 0x5F05: ('b', B), 0x5F06: ('b', B), 0x5F17: ('b', B), 0x5F18: ('b', B),
          0x5F00: ('b', B), 0x5F01: ('b', B), 0x5F0C: ('b', [0, 8, 9]), 0x5F0D: ('b', [0, 8, 9]), 0x5F03: ('b', B), 0x5F04: ('b', B), 0x5F10: ('b', [0, 8, 9]), 0x5F11: ('b', [0, 8, 9]), 0x5EF8: ('b', (0, 7)), 0x5EFB: ('b', B),
          0x20C0: ('h', [P(0)]), 0x20C2: ('h', [P(0), P(0xA5), P(0x5A)]), 0x5F0A: ('b', [0, 28, 29]), 0x5F0B: ('b', [0, 28, 29])}
    deb = lambda first, b_, old, n1, n0: b_ if not first else (1 if up8(n1) >= 10 else old) if b_ else (0 if up8(n0) >= 10 else old)
    def learn(x):
        k, both = x[0x20C2] >> 8, x[0x5ECD] & 40 == 40
        return x[0x20C2] if k else P(0xA5) if both and x[0x5F0A] >= 29 else P(0x5A) if not both and x[0x5F0B] >= 29 else P(0)
    req = lambda b_, n, t, old: (1 if n + 1 >= 2 else old) if b_ and t else old if b_ else 0
    def body(x):
        q, s = x[0x5ECD] & 3, x[0x5ED1] >> 1 & 7
        return {0x5EDC: bit(x[0x5EC9], 7), 0x5EDE: bit(x[0x5EC9], 1), 0x5EE2: bit(x[0x5ECA], 1), 0x5EE3: bit(x[0x5ECA], 0), 0x5EF1: bit(x[0x5ECF], 5), 0x5EF2: bit(x[0x5ECF], 4), 0x5EF3: bit(x[0x5ED1], 0), 0x5ED9: 0, 0x5EF4: 1,
                0x5EF7: s, 0x5EFA: int(s > 0), 0x5EF8: (0, 1, 3, x[0x5EF8])[q], 0x5EFB: (0, 1, 1, x[0x5EFB])[q], 0x20C2: ('h', learn(x)),
                0x5F00: deb(x[0x5F01], bit(x[0x5EC9], 7), x[0x5F00], x[0x5F0C], x[0x5F0D]), 0x5F03: deb(x[0x5F04], bit(x[0x5ECF], 4), x[0x5F03], x[0x5F10], x[0x5F11]),
                0x5F05: req(bit(x[0x5ECF], 5), x[0x5F17], x[0x5EF5], x[0x5F05]), 0x5F06: req(bit(x[0x5ED1], 0), x[0x5F18], x[0x5EF5], x[0x5F06])}
    K.fuzz('D1', 0x16FAA, BF, body, 1200, stubs=NEW, text='every cell of frames 0x514 and 0x620')
    K.fuzz('D2', 0x17758, {a: U8 for a in (0x5ED9, 0x5EF7, 0x5EF8, 0x5EFA, 0x5EFB, 0x5F00, 0x5F03, 0x5F05, 0x5F06)}, lambda x: {a: 0 for a in x if isinstance(a, int)}, 30, text='start values: all 0')
    K.fuzz('D3', 0x17A72, {0x5EDA: U8}, lambda x: {0x5EDA: c('b', 0xC21B9)}, 10, text=f'[5EDA] = {c("b", 0xC21B9)}, the number at 0x0C21B9 (stock {K.cal("b", 0xC21B9, K.stock)}, 20.19e {K.cal("b", 0xC21B9, K.e19)})')
    K.fuzz('D5', 0x17A7C, {0x5EDA: ('b', [c('b', 0xC21B9)])}, lambda x: {0x5F02: 1}, 5, text='[5F02] = 1 always, because [5EDA] = 2')
    K.fuzz('D4', 0x16F60, {0x20C2: ('h', (0, 65535))}, lambda x: {0x20C2: P(0)}, 10, text='[20C2] = 0 after lost memory')
    # --- E: cruise unit, frames 0x515 and 0x520
    CF = {**OK, 0x5F4A: ('h', [P(0)]), 0x5F4C: ('h', [P(0)]), 0x5E42: ('b', [0]), **{a: U8 for a in range(0x5F1C, 0x5F2C)}}
    K.fuzz('E1', 0x17AB8, CF, lambda x: {0x5F48: 1, 0x5F3D: bit(x[0x5F21], 0), 0x5F40: bit(x[0x5F21], 3), 0x5F41: bit(x[0x5F28], 0), 0x5F44: bit(x[0x5F28], 3), 0x5F45: bit(x[0x5F24], 0)}, 300, stubs=NEW, text='bits of frames 0x515 and 0x520')
    # --- F: brake unit, frames 0x501 and 0x512
    SF = {**OK, 0x5F58: ('h', [P(0)]), 0x5F5A: ('h', [P(0)]), **{a: U8 for a in range(0x5F79, 0x5F91)}}
    K.fuzz('F1', 0x17F1C, {**SF, 0x5E42: ('b', [0])}, lambda x: {0x5F92: bit(x[0x5F7D], 2), 0x5F93: bit(x[0x5F7D], 1), 0x5F9A: bit(x[0x5F82], 0), 0x5F9C: bit(x[0x5F85], 6), 0x5F9D: bit(x[0x5F85], 4), 0x5F9E: bit(x[0x5F85], 5), 0x5F9F: 1}, 300, stubs=NEW,
           text='bits of 0x501 byte 4, 0x512 bytes 1 and 4')
    K.fuzz('F2', 0x17F1C, {**OK, 0x5F58: ('h', [P(0)]), 0x5F5A: ('h', [P(0)]), 0x5E42: ('b', [1]), 0x5F91: ('b', B), 0x5FBC: ('b', [0, 248, 249, 250]), 0x5F78: ('b', [3]), 0x5FBD: ('b', [3, 4])}, lambda x: {0x5F5A: ('h', P(int(x[0x5F91] and x[0x5FBD] == 3 and x[0x5FBC] >= 249)))}, 150,
           stubs=NONE, text='[5F5A] = the counter in frame 0x501 stood still for 250 passes')
    K.fuzz('F3', 0x184FC, {0x5DB4: ('b', B), 0x5F93: ('b', B), 0x5F5C: ('f', [0., 50.]), 0x64F5: ('b', B)}, lambda x: {0x5FB6: int(not x[0x5DB4] and x[0x5F93] and x[0x5F5C] > 0 and x[0x64F5])}, 100, text='[5F93] asks for more idle air (with the number in byte 2)')
    K.fuzz('F4', 0x18534, {0x5DB4: ('b', B), 0x5F92: ('b', B), 0x5F9A: ('b', B), 0x64F5: ('b', B)}, lambda x: {0x5FB7: int(not x[0x5DB4] and x[0x5F92] and x[0x5F9A] and x[0x64F5])}, 100, text='[5F92] and [5F9A] together ask for no overrun cut')
    # --- G: cruise switches
    K.fuzz('G1', 0x186C4, {0x447C: ('h', (0, 65535)), 0x4482: U8, 0x65B1: ('b', B)}, lambda x: {0x5FC5: x[0x4482] & 1, 0x5FC6: int(not x[0x447C] & 8 and x[0x65B1])}, 200, text='[5FC5] and [5FC6], raw cancel inputs')
    K.fuzz('G2', 0x1871E, {0x4484: ('h', (0, 65535)), 0x5FEC: ('h', [0, 2, 3, 4])}, lambda x: {0x5FD3: bit(x[0x4484], 4), 0x5FD5: bit(x[0x4484], 2), 0x5FD6: x[0x4484] & 1, 0x5FD2: int(bit(x[0x4484], 4) and x[0x5FEC] >= 3)}, 200, text='[5FD2] [5FD3] [5FD5] [5FD6], stalk inputs')
    K.fuzz('G3', 0x187B0, {0x5FC1: ('b', B), 0x5FDA: ('h', [0, 4, 5, 6]), 0x5FC8: ('b', B)}, lambda x: {0x5FC8: 1 if x[0x5FC1] and x[0x5FDA] >= 5 else None}, 100, text='[5FC8] = main switch has been pressed for 6 passes once; never cleared here')
    def deb2(x):
        arm = x[0x5FF5] and x[0x5FF6]; a = lambda raw, n, lim, g, old: 0 if not x[raw] else 1 if arm and g and x[n] + 1 >= lim else old
        return {0x5FD4: a(0x65C0, 0x5FEE, 6, 1, x[0x5FD4]), 0x5FD7: a(0x5FD5, 0x5FEA, 3, x[0x5FD0], x[0x5FD7])}
    K.fuzz('G4', 0x1895A, {0x65C0: ('b', B), 0x5FD5: ('b', B), 0x5FD0: ('b', B), 0x5FF5: ('b', [1, 1, 0]), 0x5FF6: ('b', [1, 1, 0]), 0x5FEE: ('h', [0, 4, 5]), 0x5FEA: ('h', [0, 1, 2]), 0x5FD4: ('b', B), 0x5FD7: ('b', B)}, deb2, 500, text='[5FD4] neutral held 6, [5FD7] distance button held 3')
    K.fuzz('G5', 0x18BC6, {0x5FD6: ('b', B)}, lambda x: {0x5FCF: x[0x5FD6]}, 10, text='[5FCF] = [5FD6]')
    def dist(x):
        s = (x[0x5FD8], x[0x5FD9])
        if not x[0x5FCA]: s = (0, 0)
        elif x[0x5FD7] and not x[0x5FF9]: s = {(0, 0): (1, 0), (1, 0): (0, 1), (0, 1): (0, 0)}.get(s, s)
        return {0x5FD8: s[0], 0x5FD9: s[1]}
    K.fuzz('G6', 0x18C5E, {0x5FCA: ('b', B), 0x5FD7: ('b', B), 0x5FF9: ('b', B), 0x5FD8: ('b', B), 0x5FD9: ('b', B)}, dist, 200, text='[5FD8] [5FD9]: three steps, one per press of [5FD7]')
    K.fuzz('G7', 0x18DC0, {0x606A: ('h', [3]), 0x5F58: ('h', [P(0), P(0), P(1)]), 0x5F96: ('b', [1, 1, 0]), 0x5FA0: ('f', [50., 59., 61., 39.]), 0x5FA4: ('f', [48.]), 0x5FA8: ('f', [52.]), 0x606C: ('b', [0, 28, 29, 30]), 0x6068: ('b', B)},
           lambda x: {0x6068: 0 if x[0x5F58] == P(0) and x[0x5F96] and abs(x[0x5FA0] - 50) < 10 else int(x[0x606C] + 1 >= 30)}, 300, text='[6068] = speed of the brake unit 10 km/h away from its wheel speeds, 30 looks')
    # --- H: cruise controller counters
    HC = {0x6155: ('b', B), 0x6129: ('b', B), 0x6114: ('h', [5]), 0x6116: ('h', [5]), 0x61B0: ('f', [100., 100.04, 100.1, 99.]), 0x6100: ('f', [100.]), 0x611A: ('h', [0, 7, 65535]), 0x611C: ('h', [0, 9]), 0x611E: ('h', [0, 9]), 0x6080: ('f', [320.]), 0x6088: ('f', [0.]), 0x60C0: ('f', [0.0076]),
          0x5FFC: ('f', [90., 110.]), 0x20CC: ('f', [100.]), 0x7C9D: ('b', B), 0x6624: ('f', [3000.]), 0x6064: ('f', [500.])}
    HC[0x6129] = ('b', [1])
    K.fuzz('H1', 0x1912E, HC, lambda x: {0x611A: up(x[0x611A]) if abs(x[0x61B0] - x[0x6100]) < .05 else 0, 0x611C: up(x[0x611C]) if abs(x[0x61B0] - x[0x6100]) < .05 else 0, 0x611E: 0}, 300, text='[611A] [611C] = passes the target speed stands still; [611E] = 0')
    K.fuzz('H2', 0x1991A, {0x5FC0: ('b', (0, 8)), 0x6155: ('b', B), 0x5FFC: ('f', (30., 150.)), 0x61B0: ('f', (30., 150.))}, lambda x: {0x60E4: ('f', 1.)}, 60, text='[60E4] = 1.0 in every gear')
    K.fuzz('H3', 0x1A090, {0x6155: ('b', B)}, lambda x: {0x6173: x[0x6155] ^ 255}, 10, text='[6173] = [6155] inverted, at start')
    K.fuzz('H4', 0xBB52C, {0x6155: ('b', B), 0x6156: ('b', B), 0x6157: ('b', B), 0x6165: ('b', B), 0x5FCD: ('b', B), 0x5FCE: ('b', B)}, lambda x: {0x6173: (int(bool(x[0x6165] and not x[0x5FCD] and not x[0x5FCE] and (x[0x6156] or x[0x6157] or x[0x6155])))) ^ 255}, 200, regs={4: 0}, text='[6173] = [6155] inverted, every pass')
    K.fuzz('H5', 0x1A1B8, {0x6155: ('b', B), 0x85DC: ('f', [50., 150.]), 0x60AC: ('f', [100.]), 0x64A8: ('f', [0., 10.]), 0x60A8: ('f', [0.]), 0x6148: ('h', [0, 7, 65535])}, lambda x: {0x6148: up(x[0x6148]) if x[0x6155] and x[0x85DC] > x[0x60AC] else 0}, 100, text='[6148] = passes the driver asks for more torque than cruise')
    K.fuzz('H6', 0x1A6B8, {0x5F00: ('b', [1]), 0x5F46: ('b', [1]), 0x6155: ('b', [1]), 0x5F30: ('f', [-1., 0., 50.]), 0x6198: ('h', [0, 61, 62, 63])}, lambda x: {0x616D: int(x[0x5F30] < 0 and x[0x6198] >= 62)}, 100, text='[616D] = asked speed under 0 for 63 passes; a frame cannot do that')
    K.fuzz('H7', 0x1A8F4, {0x5FFC: ('f', [50.]), 0x5FCA: ('b', [1, 1, 1, 0]), **{a: ('b', odds(6)) for a in (0x6167, 0x5FB5, 0x5F97, 0x5F98, 0x5F99)}}, lambda x: {0x6166: int(not x[0x5FCA] or any(x[a] for a in (0x6167, 0x5FB5, 0x5F97, 0x5F98, 0x5F99)))}, 200, text='[6166] = wipe the stored set speed')
    K.fuzz('H8', 0x1A946, {0x5F00: ('b', B)}, lambda x: {0x6140: ('f', 1.6), 0x6144: ('f', 1.6)}, 10, text='[6140] = [6144] = 1.6 km/h')
    # --- I: cruise buttons
    HB = {0x5FFC: ('f', [90., 98., 102., 110.]), 0x20CC: ('f', [100.]), 0x613C: ('f', [6.8]), 0x614C: ('h', [0, 20, 37, 38, 60]), 0x614E: ('h', [0, 20, 37, 38, 60]), 0x5FCB: ('b', B), 0x5FCC: ('b', B), 0x5F00: ('b', [0]), 0x61A4: ('b', B), 0x61A5: ('b', B), 0x6157: ('b', odds(3)),
          0x6155: ('b', [1, 1, 0]), 0x6159: ('b', B), 0x6158: ('b', B), 0x6169: ('b', B), 0x616B: ('b', B)}
    def resume(x):
        s, v = x[0x20CC], x[0x5FFC]; d = s - v
        tap = (x[0x61A4] != 1 or x[0x5FCB] or x[0x614C] >= 38)
        tapped = (x[0x61A4] and not x[0x5FCB] and x[0x614C] < 38) or (x[0x61A5] and not x[0x5FCC] and x[0x614E] < 38 and not abs(d) > 6.8)
        up_, dn, rel = x[0x6158], x[0x6169], x[0x616B]
        if x[0x6157]: return {0x6158: 1 if s > v else None, 0x6169: None if s > v else 1, 0x616B: 0}
        if not x[0x6155] or (x[0x6159] and tapped) or (up_ and d < 2.5) or (dn and -d < 2.5): up_ = dn = rel = 0
        if x[0x6159] and (x[0x614C] >= 38 or x[0x614E] >= 38): up_ = dn = 0; rel = 1
        return {0x6158: up_, 0x6169: dn, 0x616B: rel}
    K.fuzz('I1', 0x1AB1A, HB, resume, 1500, text='[6158] resuming upward, [6169] resuming downward, [616B] = a held button ended the resume')
    K.fuzz('I2', 0x1ACCE, {0x6159: ('b', [1, 1, 0]), 0x619E: ('b', B), 0x5FCB: ('b', B), 0x614C: ('h', [5, 37, 38]), 0x5FFC: ('f', [90., 98., 102., 110.]), 0x20CC: ('f', [100.]), 0x20C4: ('f', [100.]), 0x613C: ('f', [6.8])},
           lambda x: {0x615B: int(x[0x6159] and x[0x619E] and not x[0x5FCB] and x[0x614C] < 38 and abs(x[0x5FFC] - 100) > 6.8)}, 300, text='[615B] = set button tapped more than 6.8 km/h away from the set speed')
    def holddn(x):
        rel = x[0x6159] and x[0x614C] >= 38 and x[0x61A0] and not x[0x5FCB]; hi = x[0x5FFC] > x[0x6138]
        return {0x6160: int(bool(rel and not hi)), 0x616E: int(bool(rel and hi))}
    K.fuzz('I3', 0x1AD7E, {0x6159: ('b', [1, 1, 0]), 0x614C: ('h', [37, 38, 60]), 0x61A0: ('b', B), 0x5FCB: ('b', B), 0x5FFC: ('f', [100., 143., 145.]), 0x6138: ('f', [144.])}, holddn, 300, text='[6160] / [616E] = set button let go after a hold, at or under / over 144 km/h')
    def holdup(x):
        v, hi, lo = x[0x5FFC], x[0x6138], x[0x6134]; z = {0x6162: 0, 0x6163: 0, 0x6164: 0}; wait = {**z, 0x6164: 1}
        if not x[0x6159]: return z
        if x[0x614E] >= 38:
            if v > hi: return {**wait, 0x6163: int(x[0x5F46] and not (x[0x61A1] and not x[0x5FCC]))}
            if x[0x61A1] and not x[0x5FCC]: return z if v < lo else {**z, 0x6162: 1}
            return {**z, 0x6162: 1} if x[0x61A3] != x[0x5F46] or (x[0x61A2] and not x[0x6154]) else z
        if not x[0x6164]: return z
        return wait if v > hi else z if x[0x5FCB] else {**z, 0x6163: 1}
    K.fuzz('I4', 0x1ADDC, {0x6159: ('b', [1, 1, 1, 0]), 0x614E: ('h', [0, 37, 38, 60]), 0x61A1: ('b', B), 0x61A2: ('b', B), 0x61A3: ('b', B), 0x5FCC: ('b', B), 0x5FCB: ('b', B), 0x6154: ('b', B), 0x5F00: ('b', [0]), 0x5F46: ('b', B), 0x6164: ('b', B), 0x5FFC: ('f', [30., 100., 143., 145.]), 0x6138: ('f', [144.]), 0x6134: ('f', [37.])},
           holdup, 1200, text='[6162] take the speed now, [6164] over 144 km/h: wait, [6163] back under 144: set speed = 144')
    K.fuzz('I5', 0x1B6EC, {0x5FCB: ('b', B), 0x5FCC: ('b', B), 0x6165: ('b', [1, 1, 0]), 0x614C: ('h', [0, 9, 65535]), 0x614E: ('h', [0, 9, 65535])}, lambda x: {0x614C: up(x[0x614C]) if x[0x6165] and x[0x5FCB] else 0, 0x614E: up(x[0x614E]) if x[0x6165] and x[0x5FCC] else 0}, 200, text='[614C] / [614E] = passes the set / resume button is down')
    # --- J: cruise faults and reasons
    FA = {0x5F95: ('b', [1, 1, 1, 0]), **{a: ('b', odds(6)) for a in (0x5EE2, 0x5EE3, 0x5F45, 0x5F47, 0x6068)}, 0x5F00: ('b', B), 0x5E97: ('b', [0, 0, 1, 2]), 0x8C98: ('h', [125, 126, 9000]), 0x61C6: ('h', [0, 123, 124, 125])}
    bad = lambda x: not x[0x5F95] or x[0x5EE3] or x[0x5E97] == 2 or x[0x5EE2] or (x[0x5F00] and x[0x5F45])
    K.fuzz('J1', 0x1BC4C, FA, lambda x: {0x61C4: int(bool(x[0x8C98] > 125 and ((x[0x5F00] and x[0x5F47]) or x[0x6068] or (bad(x) and x[0x61C6] + 1 >= 125))))}, 800, text='[61C4] = cruise fault')
    def main_refused(x):
        v = 4 if x[0x24E4] >> 8 == 1 else 8 if x[0xAD44] == 1 or x[0x9741] else 16 if x[0x6167] else 32 if x[0x6168] else 0
        return {0x61CF: v or (64 if x[0x971D] else 128 if x[0x24A4] >> 8 == 1 else 0)}
    MR = {0x24E4: ('h', [P(0), P(0), P(0), P(1)]), 0x24A4: ('h', [P(0), P(1)]), 0x61CF: ('b', [0]), **{a: ('b', odds(5)) for a in (0xAD44, 0x9741, 0x6167, 0x6168, 0x971D)}}
    K.fuzz('J2', 0x1C13E, MR, main_refused, 500, stubs={0x58504: 0}, text='[61CF] = why the main switch was refused')
    K.fuzz('J3', 0x1C2A0, {**{k: v for k, v in FA.items() if k not in (0x8C98, 0x61C6)}, 0x8E98: ('b', B), 0x61CC: ('b', [0]), 0x61CE: ('b', [0]), 0x61D0: ('b', [0])},
           lambda x: {0x61D0: 2 if x[0x5E97] == 2 else 0, 0x61CE: 0 if x[0x5E97] == 2 else 4 if x[0x5F45] or x[0x5F47] else 8 if x[0x5EE2] else 16 if x[0x5EE3] else 32 if x[0x6068] or not x[0x5F95] else 0}, 500, text='[61CE] and [61D0], main switched off by a fault')
    K.fuzz('J4', 0x1C32C, {0x5FB5: ('b', odds(3)), 0x5F98: ('b', odds(5)), 0x616D: ('b', odds(4)), 0x5FC0: ('b', [4]), 0x6624: ('f', [3000.]), 0x65C5: ('b', [1]), 0x5FFC: ('f', [100.]), 0x6134: ('f', [37.]), 0x6138: ('f', [144.]), 0x5F00: ('b', B), 0x5F40: ('b', B)},
           lambda x: {0x61CE: 128 if x[0x5FB5] or x[0x5F98] else 1 if x[0x616D] else 2 if x[0x5F00] and x[0x5F40] else 0}, 300, text='[61CE], set request refused')
    R6 = {0x20D4 + i: ('h', [P(0), P(1)]) for i in range(10, 22, 2)}
    after('J5', 0x1BD34, {**R6, 0x20D6: ('h', [P(5)]), 0x20D8: ('h', [P(5)]), 0x20DC: ('h', [P(5)])}, lambda x, g: (all(g(a, 'h') == P(0) for a in (0x20D6, 0x20D8, 0x20DC)) and g(0x20DA) == sum(x[0x20DE + 2 * i] >> 8 << 7 - i for i in range(6)), g(0x20D6, 'h')), 150, '[20D6] [20D8] [20DC] are set to 0 every pass; only [20DA] gets reasons')
    K.fuzz('J6', 0x1C036, {a: ('h', (0, 65535)) for a in (0x20D6, 0x20D8, 0x20DC)}, lambda x: {a: P(0) for a in (0x20D6, 0x20D8, 0x20DC)}, 10, text='the same three after lost memory: 0')
    same = [f'{a:06X}' for a in list(range(0xC1490, 0xC1594)) + list(range(0xC21AC, 0xC26C4)) + list(range(0x15000, 0x1C000)) if not K.rom[a] == K.stock[a] == K.e19[a]]
    if not WANT or 'K' in WANT: K.report('K1', True, f'bytes of code 0x015000..0x01BFFF and its constants that differ between stock, 20.19c and 20.19e: {len(same)} {same[:12]}')
    print(f'{K.trials} trials.', 'ALL PASS' if not K.bad else f'FAILED: {K.bad}')
