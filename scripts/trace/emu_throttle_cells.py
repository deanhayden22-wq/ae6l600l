#!/usr/bin/env python3
"""Item 803 (plan row 603): cells written by 0x057000..0x05DFFF: throttle motor control, radiator fans, cold-start air pump, key-off wake-up timer,
scan-tool settings.     python3 scripts/trace/emu_throttle_cells.py"""
from cell_meaning import Kit
import desc_types as D
K = Kit(803); c = K.cal; B = [0, 1]
s16 = lambda v: (v & 0xFFFF) - ((v & 0x8000) << 1)
clip = lambda v: max(-32768, min(32767, v))
tr = lambda v, d: abs(v) // d * (1 if v >= 0 else -1)
up = lambda v, n=255: min(v + 1, n)
u = lambda v: v & 0xFFFF
IRQ = (0x317C, 0x3190)

if __name__ == '__main__':
    # --- A: throttle motor control
    w = [u(v) for v in range(-3200, 3200, 37)]
    def lead(x):
        old = s16(x[0x8D18]); new = clip(8 * x[0x624A] + tr(old * -2219, 4096))
        b, d = tr(new * 2883, 128), tr(old * -2686, 128); y = tr(b + d + (4 if b + d >= 0 else -4), 8)
        y = clip(y) if x[0x624C] == 1 else clip(y + (2 if y >= 0 else -2)) & ~3
        return {0x8D18: u(new), 0x8D0C: ('w', b & 0xFFFFFFFF), 0x8D10: ('w', d & 0xFFFFFFFF), 0x8D16: ('h', u(y))}
    K.fuzz('A1', 0x57194, {0x624A: ('h', (0, 3500)), 0x8D18: ('h', w), 0x624C: ('b', B)}, lead, 400, text='[8D16] = plate position looked ahead; [8D0C], [8D10] its two parts')
    K.fuzz('A2', 0x572FE, {0x8D1C: ('h', w), 0x8D26: ('h', (700, 770)), 0x8D3A: ('h', [0, 2048, u(-2048)])}, lambda x: {0x8D28: ('h', u(clip(tr(s16(x[0x8D1C]) * x[0x8D26], 256))))}, text='[8D28] = error x gain / 256')
    knots = {0: 0, 16: 1638, 66: 2294, 197: 819, 600: 819}
    K.fuzz('A3', 0x5735A, {0x8D5C: ('h', list(knots)), 0x8D2C: ('h', [0, 50, u(-50)]), 0x8D56: ('h', [0, 50, u(-50)]), 0x8D64: ('b', B), 0x8D51: ('b', [0])},
           lambda x: {0x8D2E: ('h', knots[x[0x8D5C]]), 0x8D51: int((x[0x8D64] == 0 and s16(x[0x8D2C]) > 0 > s16(x[0x8D56])) or (s16(x[0x8D2C]) < 0 < s16(x[0x8D56])))}, text='[8D2E] = kick size by target step; [8D51] = target turned round')
    pair = [(u(v) << 16) | u(~v) for v in range(-9000, 9000, 211)]
    K.fuzz('A4', 0x5763E, {0x8D48: ('w', pair), 0x8D32: ('h', w)}, lambda x: {0x8D34: ('h', u(clip(tr(240 * s16(x[0x8D48] >> 16) + 240 * s16(x[0x8D32]), 4096))))}, text='[8D34] = integral part')
    K.fuzz('A5', 0x57738, {0x8D1C: ('h', w), 0x8D52: ('b', B), 0x8D2C: ('h', w), 0x8D36: ('h', [7])}, lambda x: {0x8D36: 0}, text='[8D36] = friction offset, both numbers 0')
    K.fuzz('A6', 0x5776A, {0x8D2C: ('h', [0, 50, u(-50)]), 0x8D52: ('b', B), 0x8D3E: ('h', (0, 65535))},
           lambda x: {0x8D3E: min(x[0x8D3E] + 1311, 65535) if x[0x8D52] == 1 or x[0x8D2C] == 0 else 0, 0x8D52: 1, 0x8D5C: ('h', abs(s16(x[0x8D2C])))}, text='[8D3E] = time since the last kick; [8D52] = sample used; [8D5C] = size of the step')
    K.fuzz('A7', 0x5782C, {0x8D3A: ('h', w)}, lambda x: {0x8D53: int(s16(x[0x8D3A]) < 0)}, text='[8D53] = drive towards closed')
    K.fuzz('A8', 0x579B4, {0x2150: ('f', (0.0, 30.0)), 0x8D52: ('b', B)}, lambda x: {0x8D60: ('h', int(x[0x2150] * 32.768 + 0.5)), 0x8D52: 0}, stubs=IRQ, text='[8D60] = [2150] in counts')
    # --- B: fans
    T = [[c('f', 0xD932C + 16 * k + 4 * i) for i in range(4)] for k in B]
    def steps(x):
        lo1, hi1, lo2, hi2 = T[1 if x[0x8E0E] else 0]; t, v = x[0x6350], x[0x65FC]; o = x[0x8E12]
        n = 0 if t < hi1 else 1 if t < hi2 else 2
        lim = lo1 if n == 0 else lo2
        if not (t >= lo2 and n == 0) and n < o and t >= lim: n += 1
        elif t >= lo2 and n == 0: n = o
        S = [(10., 20.), (64., 70.), (100., 106.)]; m = next((i for i, (_, h) in enumerate(S) if v < h), 3)
        if m < x[0x8E13] and v >= S[m][0]: m += 1
        return {0x8E12: n, 0x8E13: m}
    K.fuzz('B1', 0x58E28, {0x8E0E: ('b', B), 0x6350: ('f', (85.0, 105.0)), 0x65FC: ('f', (0.0, 130.0)), 0x8E12: ('b', [0, 1, 2]), 0x8E13: ('b', [0, 1, 2, 3])}, steps, 800, text='[8E12] coolant step, [8E13] speed step')
    hy = lambda on, v, lo, hi: int(v >= lo) if on else int(v >= hi)
    def coast(x):
        f = [hy(x[0x8E14], x[0x65FC], 16, 20), hy(x[0x8E15], x[0x6624], 800, 1100), hy(x[0x8E16], x[0x6350], 89, 90)]
        ok = x[0x85D7] and all(f); g = x[0x8E0D]; n = x[0x8E20]
        if not ok: g = n = 0
        elif n >= 1: g = 1
        else: n += 1
        a = 0 if x[0x8E2D] and not g else up(x[0x8E02], 65535); b = 0 if not x[0x8E2D] and g else up(x[0x8E04], 65535)
        return {0x8E0D: g, 0x8E20: n, 0x8E02: a, 0x8E04: b, 0x8E2D: g, 0x8E08: 2 if g and a >= 63 else 0 if not g else None, 0x8E14: f[0]}
    K.fuzz('B2', 0x58CA4, {0x85D7: ('b', [0, 1, 1]), 0x65FC: ('f', (14.0, 60.0)), 0x6624: ('f', (700.0, 3000.0)), 0x6350: ('f', (88.0, 95.0)), **{a: ('b', B) for a in (0x8E14, 0x8E15, 0x8E16, 0x8E0D, 0x8E2D)}, 0x8E20: ('h', B),
           0x8E02: ('h', (50, 70)), 0x8E04: ('h', (0, 5)), 0x8E08: ('b', [0, 2])}, coast, 800, text='[8E0D] = coasting in gear, warm; [8E08] = fan level for it')
    for s in (0, 1, 2):
        def out(x, s=s):
            l, n = x[0x8E06], x[0x8E00]
            if s == 1 or (s == 2 and x[0x8E0C] == 0) or l == 0: return {0x8E09: l, 0x8E00: 0}
            return {0x8E09: 1 if l == 1 or n < 95 else 2, 0x8E00: n + 1}
        K.fuzz(f'B3.{s}', 0x58F08, {0x8E06: ('b', [0, 1, 2]), 0x8E0C: ('b', B), 0x8E00: ('h', (80, 110))}, out, stubs={0x281DC: s}, text=f'[8E09] = fan level sent, test state {s}')
    def test(x): return {0x8E0C: 1 if x[0x8E0F] == 2 and x[0x8E11] + 1 > 184 and x[0x8E0C] == 0 else None}
    K.fuzz('B4', 0x58AC2, {0x8E0C: ('b', B), 0x8E0F: ('b', [2]), 0x8E11: ('b', (150, 200))}, test, stubs={0x281DC: 2, 0x297B0: 0, 0x297A0: 0, 0x5EA66: 0}, text='[8E0C] = fan test has run through')
    K.fuzz('B5', 0x58AC2, {0x8E0C: ('b', B)}, lambda x: {0x8E0C: 0}, 20, stubs={0x281DC: 0, 0x297B0: 0, 0x297A0: 0, 0x5EA66: 0}, text='[8E0C] = 0 outside that test')
    # --- C: air pump
    K.fuzz('C1', 0x5892A, {0x4514: ('b', B), 0x4515: ('b', B)}, lambda x: {0x8DEC: x[0x4514], 0x8DED: x[0x4515], 0x4514: 0, 0x4515: 0}, 40, text='[8DED] = [4515], taken and cleared')
    t = D.read_table(K.rom, 0xAF510); ax, val = t['axes']['x'], t['values']
    P16 = lambda vs: [(v << 16) | u(~v) for v in vs]
    def lim(x):
        o = {0x8E3E: ('h', None) if x[0x8E46] else ('h', round(val[ax.index(max(x[0x6350], x[0x6364]))]))}
        if x[0x8E46]: o[0x8E3E] = ('h', x[0x8E3E])
        q = x[0x3660] >> 16; n = 0 if x[0x8E48] == 1 and x[0x8E5D] == 0 else min(q + 1, 65535) if x[0x8E46] and x[0x68D0] <= 5 else q
        return {**o, 0x3660: ('h', n)}
    K.fuzz('C2', 0x596F8, {0x8E46: ('b', B), 0x8E48: ('b', B), 0x8E5D: ('b', B), 0x68D0: ('f', [0.0, 4.9, 5.0, 9.0]), 0x6350: ('f', ax), 0x6364: ('f', ax), 0x3660: ('w', P16(range(0, 400, 7))), 0x365C: ('w', P16([5])), 0x8E3E: ('h', [77])}, lim, 500,
           text='[3660] = pump time with an expected pressure rise of 5 or less, [8E3E] = its limit by temperature')
    def used(x):
        p, q, v, n = x[0x365C], x[0x3660], x[0x3666], x[0x3664]; h = x[0x8E6A] == 1
        if (h and x[0x8E5A] == 0) or p > x[0x8E3C]: v = 1
        if not x[0x8E46] and x[0x8E59]:
            g = max(62, 15)
            if p >= 3125 or n >= 1 or h or x[0x8E3C] - p <= g or x[0x8E3E] - q <= g or not x[0x8E45] or x[0x8E66] == 1: v = 1
            n = up(n)
        elif x[0x8E48] == 1 and x[0x8E5D] == 0: v = n = 0
        return {0x3666: v, 0x3664: n}
    b = {a: ('b', B) for a in (0x8E5A, 0x8E46, 0x8E59, 0x8E48, 0x8E5D, 0x3666)}
    K.fuzz('C3', 0x59564, {**b, 0x8E6A: ('b', [0, 0, 1]), 0x8E66: ('b', [0, 0, 1]), 0x8E45: ('b', [0, 1, 1]), 0x3664: ('b', [0, 0, 1]), 0x365C: ('h', (0, 720)), 0x3660: ('h', (0, 300)), 0x8E3C: ('h', [719]), 0x8E3E: ('h', [313])}, used, 1500,
           text='[3666] = pump done for this cold start, [3664] = pump runs')
    K.fuzz('C4', 0x599FE, {0x366A: ('b', B), 0x8E49: ('b', B), 0x8E5E: ('b', B), 0x67EC: ('h', [0, 20, 2600]), 0x364C: ('f', [0.0, 76790.0]), 0x65FC: ('f', [0.0, 3.9, 10.0]), 0x8E38: ('f', [20.0]), 0x8E5F: ('b', [0]), 0x63CC: ('f', [3.0])},
           lambda x: {0x366A: 1 if x[0x8E49] and not x[0x8E5E] else 0 if x[0x67EC] > 2500 or x[0x364C] > 1e4 or x[0x65FC] >= 4 else None}, 500, stubs={0x2F8EA: 0}, text='[366A] = valve time left at 20 C')
    K.fuzz('C5', 0x59AE2, {0x8E38: ('f', (-20.0, 80.0)), 0x366A: ('b', B), 0x85D7: ('b', B), 0x7FBC: ('f', [-3.0, 0.0, 5.0])},
           lambda x: {0x8E45: int(0 <= x[0x8E38] < 60 and x[0x366A] == 1 and (not x[0x85D7] or x[0x7FBC] >= 0))}, 500, text='[8E45] = valves may be open')
    for a in B:
        for s in B:
            K.fuzz(f'C6.{a}{s}', 0x59B42, {0x3668: ('b', B), 0x8E40: ('h', [0, 200, 312, 313, 400])}, lambda x: {0x8E47: int(a == s == 1 and x[0x3668] == 0 and x[0x8E40] < 313)}, 60, stubs={0x281DC: s, 0x5EADE: a}, text=f'[8E47] = pump test run, request {a}, test state {s}')
    K.fuzz('C7', 0x5A3F6, {a: ('b', B) for a in (0x68ED, 0x8E45, 0x68EC, 0x3666, 0x225C)}, lambda x: {0x8E6A: int((x[0x68ED] == 1 and not x[0x8E45]) or x[0x68EC] == 1 or (x[0x3666] == 1 and x[0x225C] == 1))}, text='[8E6A] = no more pump this start')
    V = {a: ('b', [0, 1, 1]) for a in (0x8E46, 0x8E64, 0x8E45)}
    K.fuzz('C8', 0x5A498, {**V, 0x8E65: ('b', [0, 0, 1]), 0x8E68: ('b', [0, 0, 1]), 0x8E7F: ('b', [0]), 0x8E80: ('b', [0])},
           lambda x: dict.fromkeys((0x8E7F, 0x8E80, 0x8E7E), int(x[0x8E46] == x[0x8E64] == x[0x8E45] == 1 and not x[0x8E65] and not x[0x8E68])), 400, stubs=(*IRQ, 0x281DC, 0x5EAAE, 0x5EAD2, 0x582AC, 0xE6E4, 0xDCE4), text='[8E7F], [8E80] = valves asked open')
    subs = (0x5979C, 0x597D4, 0x59564, 0x596F8, 0x59862, 0x599FE, 0x59AE2, 0x59B42, 0x59C3A, 0x59DB4)
    K.fuzz('C9', 0x5951C, {0x8E48: ('b', B), 0x8E49: ('b', B)}, lambda x: {0x8E5D: x[0x8E48], 0x8E5E: x[0x8E49]}, 30, stubs=subs, text='[8E5D], [8E5E] = [8E48], [8E49] of the last pass')
    # --- D: wake-up timer, the three places that set it
    TIM = dict.fromkeys((*IRQ, 0xC77C, 0x5CD04, 0xC8E8, 0x973B0, 0xDCE4), 0)
    def setter(asked, stop, wanted, ready, state, ok, badk, fails, l_ok=None, l_bad=None, extra=None):
        def f(x):
            q = asked(x) and not x[0x8ECF] and not x[0x8ED0]; res = 0 if not q else 1 if x[0x8EF8] == 0 else 255
            o = {a: x[a] for a in (0x8ECF, 0x8ED0, ok, badk, fails, 0x369E, 0x8EC8) + tuple(a for a in (l_ok, l_bad) if a)}
            if q and stop(x): o[0x8ED0] = 1
            if x[0x8EC7] == state and not ready(x) and res: o[0x8ED0] = 1
            elif x[0x8EC7] == state and ready(x) and o[0x8ECF] == 0:
                if res == 255:
                    o[0x8EC8] = min(x[0x8EC8] + 1, 3)
                    if o[0x8EC8] >= 3 and x[badk] == 0:
                        o[0x8ED0] = o[badk] = 1; o[fails] = up(x[fails])
                        if l_bad: o[l_bad] = 1
                elif res == 1:
                    o[0x8ECF] = o[ok] = 1; o[fails] = 0; o[0x369E] = up(x[0x369E])
                    if l_ok: o[l_ok] = 1
                    if extra: o.update(extra(x))
            return o
        return f
    com = {0x8ECF: ('b', [0, 0, 0, 1]), 0x8ED0: ('b', [0, 0, 0, 1]), 0x8EF8: ('b', B), 0x369E: ('b', [0, 4, 255]), 0x8EC8: ('b', [0, 1, 2, 3])}
    K.fuzz('D1', 0x5B82E, {**com, 0x3680: ('b', [0, 1, 1, 1]), 0x8E98: ('b', [0, 1, 1]), 0xAD34: ('b', [0, 1, 1]), 0xAD35: ('b', [0, 1, 1]), 0xAD36: ('b', [0, 0, 1]), 0x8EC7: ('b', [0, 3, 3, 3]), 0x3682: ('b', [0]), 0x3686: ('b', [0, 0, 1]), 0x3696: ('b', [0, 3])},
           setter(lambda x: x[0x3680] and x[0x8E98] and (x[0xAD35] or x[0xAD36]), lambda x: x[0xAD36], None, lambda x: x[0xAD34], 3, 0x3682, 0x3686, 0x3696), 3000, TIM, text='first setting: [3682] ok, [3686] failed, [3696] failures, [369E] settings')
    K.fuzz('D2', 0x5BB38, {**com, 0xAD3A: ('b', [0, 1, 1]), 0xAD3B: ('b', [0, 1, 1]), 0xAD3D: ('b', [0, 1, 1]), 0xAD3C: ('b', [0, 0, 1]), 0xAD3E: ('b', [0, 0, 1]), 0x8EC7: ('b', [0, 5, 5, 5]), 0x368A: ('b', [0]), 0x368E: ('b', [0, 0, 1]), 0x369A: ('b', [0, 3]), 0x8ED5: ('b', [0]), 0x8ED6: ('b', [0])},
           setter(lambda x: (x[0xAD3B] and x[0xAD3D]) or x[0xAD3C] or x[0xAD3E], lambda x: x[0xAD3C] or x[0xAD3E], None, lambda x: x[0xAD3A], 5, 0x368A, 0x368E, 0x369A, 0x8ED5, 0x8ED6), 3000, TIM, text='setting after a wake-up: [368A] ok, [368E] failed, [369A] failures, [8ED5], [8ED6] this time')
    K.fuzz('D3', 0x5BE18, {**com, 0xACF7: ('b', [0, 1, 1]), 0x8ED7: ('b', [0, 1, 1]), 0x8EC7: ('b', [0, 6, 6, 6]), 0x3694: ('b', [4, 5, 6, 7, 9]), 0x36A8: ('b', [0]), 0x36AC: ('b', [0, 0, 1]), 0x36B0: ('b', [0, 3]), 0x8ED8: ('b', [0]), 0x8ED9: ('b', [0]), 0x36A2: ('b', [0]), 0x36A6: ('b', [0])},
           setter(lambda x: x[0xACF7], lambda x: 0, None, lambda x: x[0x8ED7], 6, 0x36A8, 0x36AC, 0x36B0, 0x8ED8, 0x8ED9, lambda x: {0x36A2: int(x[0x3694] == 5), 0x36A6: int(x[0x3694] == 7)}), 3000, TIM, text='setting after a leak test: [36A8] ok, [36AC] failed, [36B0] failures, [36A2], [36A6] next test')
    K.fuzz('D4', 0x5BB38, {0xAD3C: ('b', B), 0x8EE4: ('h', (50, 70))}, lambda x: {0x8EE4: x[0x8EE4] + x[0xAD3C], 0x8ED0: int(x[0xAD3C] and x[0x8EE4] >= 60)}, 100, {**TIM, 0xC77C: 1}, text='[8EE4] = passes the timer chip was busy; gives up at 60')
    # --- E: its self-test
    base = {0xAF3B: ('b', [1]), 0x8ED1: ('b', [1]), 0x8EEA: ('b', [1]), 0x8EEB: ('b', B), 0xAD34: ('b', B), 0x8ECE: ('b', [0, 1, 1]), 0x8ED4: ('b', B)}
    stop = lambda x: 1 if not x[0xAD34] and x[0x8ECE] == 1 else None
    def long(x):
        f = 0 if x[0xAD38] and x[0x8EC9] < 3 else x[0x8ED2]; n = x[0x8EC9]; o = {0x8EC0: ('w', x[0x8EC0] + (x[0x8E98] == 0))}
        if x[0x8E98]:
            if not f: f, n = 1, up(n)
            o[0x8ED4] = stop(x)
        return {**o, 0x8ED2: f, 0x8EC9: n}
    K.fuzz('E1', 0x5C0C0, {**base, 0x8E98: ('b', B), 0xAD38: ('b', B), 0x8EC0: ('w', (0, 99999)), 0x8EC9: ('b', [0, 2, 3]), 0x8ED2: ('b', B)}, long, 800, TIM, text='long test: [8EC0] passes, [8ED2] reading taken, [8EC9] readings, [8ED4] timer stopped')
    def short(x):
        f = 0 if x[0xAD39] and x[0x8ECA] < 3 else x[0x8ED3]; n = x[0x8ECA]; k = up(x[0x8EC6])
        if not f and k > 63: f, n = 1, up(n)
        return {0x8EC6: k, 0x8ED3: f, 0x8ECA: n, 0x8ED4: stop(x)}
    K.fuzz('E2', 0x5C0C0, {**base, 0x8EEA: ('b', [2]), 0x35E4: ('b', [1]), 0x8EC7: ('b', [2]), 0xAD39: ('b', B), 0x8EC6: ('b', (55, 70)), 0x8ECA: ('b', [0, 2, 3]), 0x8ED3: ('b', B)}, short, 800, TIM, text='short test: [8EC6] passes, [8ED3] reading taken, [8ECA] readings')
    for busy in B:
        def start(x):
            if x[0x8EEB] and busy:
                go = x[0x8EE6] >= 60
                return {0x8EEB: None if not go or x[0x8EF8] is None else 1, 0x8EE6: 0 if go else x[0x8EE6] + 1, 0x8ED1: int(go and not (x[0x8EF8] == 1 and x[0x8EEC] < 2))}
            retry = x[0x8EF8] == 1 and x[0x8EEC] < 2
            return {0x8ED1: int(not retry), 0x8EEC: x[0x8EEC] + retry, 0x8EE6: 0, 0x8EEB: 1}
        K.fuzz(f'E3.{busy}', 0x5C0C0, {0xAF3B: ('b', [1]), 0x8EEA: ('b', [1]), 0x8EEB: ('b', B), 0x8EE6: ('h', (50, 70)), 0x8EF8: ('b', B), 0x8EEC: ('b', [0, 1, 2])}, start, 300, {**TIM, 0xC77C: busy}, text=f'start of a test, chip busy {busy}: [8EE6] passes waited, [8ED1] started, [8EEC] failed starts')
    def awake(x):
        fin = x[0x8ECF] or x[0x8ED0]; o = None
        if not x[0x8EF6]:
            if (fin or x[0x8ED4]) and not x[0x8EF0]: o = 0
            elif x[0x3680] and x[0x8E98] and not x[0x8EF4] and x[0x8EC7] == 1: o = 1
        elif x[0x8ECE] and x[0x8EEF] and (x[0x34DC] or (x[0xACF7] and fin)): o = 0
        elif not x[0x8EEF]: o = 1
        return {0x8ECE: o, 0x8EF0: int(bool(fin or x[0x8ED4] or x[0x8EF0]))}
    K.fuzz('E4', 0x5C788, {**{a: ('b', B) for a in (0x8ECF, 0x8ED0, 0x8ED4, 0x8EF0, 0x8EF6, 0x3680, 0x8E98, 0x8EF4, 0x8ECE, 0x8EEF, 0x34DC, 0xACF7)}, 0x8EC7: ('b', B)}, awake, 2000, TIM, text='[8ECE] = staying awake for the timer; [8EF0] = timer job over')
    K.fuzz('E5', 0x5C732, {0x4130: ('f', [9.0, 10.8, 11.0, 13.0]), 0xACF7: ('b', B), 0x8ED8: ('b', B), 0x8ED9: ('b', B), 0x8EEA: ('b', [0, 6]), 0x8ED7: ('b', B)},
           lambda x: {0x8ED7: 0 if x[0x4130] < 10.9 else 1 if x[0x8EEA] != 6 and x[0xACF7] and not x[0x8ED8] and not x[0x8ED9] else None}, 500, text='[8ED7] = battery good when the next wake-up was asked')
    # --- F: why the ECU woke up
    near = lambda a, b: abs(a - b) < 60
    K.fuzz('F1', 0x5B5D8, {0x3692: ('b', [1]), 0x8EDE: ('h', [60, 60, 90, 90, 50]), 0x8EE0: ('h', [60, 60, 90, 90, 50]), 0x3674: ('f', [3600.0, 3620.0, 5400.0, 5400.0, 3000.0]), 0x3694: ('b', [0, 7, 8, 12])},
           lambda x: {0x8EDA: int(near(x[0x8EE0] * 60, x[0x3674]) and near(x[0x8EDE] * 60, x[0x3674]) and near(x[0x3674], 3600 if x[0x3694] < 8 else 5400))}, 1500, TIM, text='[8EDA] = the time slept is the time asked')
    for pin in B:
        K.fuzz(f'F2.{pin}', 0x5B690, {0x8EDA: ('b', B)}, lambda x: {0x8EE8: 1 if pin else 2 if x[0x8EDA] else 0}, 20, {0x6BC4: 2 * pin}, text=f'[8EE8] = reason for waking, input bit {pin}')
    K.fuzz('F3', 0x5B73C, {0x36A2: ('b', B), 0x36A6: ('b', B), 0x8EE8: ('b', [0, 1, 2])}, lambda x: {0x8EEE: 9 if x[0x36A6] else 7 if x[0x36A2] else 5}, 100, text='[8EEE] = wake-ups before the leak test')
    K.fuzz('F4', 0x5CAFE, {0xAF3B: ('b', B), 0x8EF2: ('b', B)}, lambda x: {0x8EF3: int(x[0xAF3B] and not x[0x8EF2]), 0x8EF2: x[0xAF3B]}, 40, text='[8EF3] = first pass after the engine has run')
    twins = {0x3682: 0x3684, 0x3686: 0x3688, 0x368A: 0x368C, 0x368E: 0x3690, 0x3696: 0x3698, 0x369A: 0x369C, 0x36A2: 0x36A4, 0x36A8: 0x36AA, 0x36AC: 0x36AE, 0x36B0: 0x36B2}
    K.fuzz('F5', 0x5B574, {a: ('b', (0, 255)) for a in twins}, lambda x: {t: x[a] for a, t in twins.items()}, 40, text='ten saved copies')
    K.fuzz('F6', 0x5B510, {t: ('b', (0, 255)) for t in twins.values()}, lambda x: {a: x[t] for a, t in twins.items()}, 40, text='and back')
    K.fuzz('F7', 0x5CC72, {0x36A0: ('b', B), 0x3674: ('f', [3600.0])}, lambda x: {0x36A0: 1, 0x3674: 0.0}, 10, {**TIM, 0xC938: 0, 0xC7D6: 0, 0xC966: 0}, text='[36A0] = timer set back to 0')
    zero = []
    for fn in (0x5B82E, 0x5BB38, 0x5BE18, 0x5C0C0, 0x5B21A):
        e = K.machine(TIM); [K.put(e, a, 'b', 1) for a in (0x3680, 0x8E98, 0xAD35, 0xAD3C, 0xACF7, 0xAF3B)]; K.put(e, 0x367E, 'h', 0x5555); e.call(fn); zero.append(K.get(e, 0x367E, 'h'))
    K.report('F8', zero == [0xFF] * 5, f'[367E] after five of its writers: {[hex(z) for z in zero]} = value 0 with its inverse')
    # --- G: key-off and scan-tool bytes
    K.fuzz('G1', 0x5AB44, {0x65A9: ('b', B), 0x8E9C: ('h', (0, 10)), 0x3670: ('b', [0, 1])}, lambda x: {0x3670: 0 if x[0x65A9] == 1 else 1 if x[0x8E9C] >= 6 else None}, 200, (*IRQ, 0x22F92, 0x4AE6A, 0xDCE4), {4: 0}, text='[3670] = the key has been off')
    K.fuzz('G2', 0x5E99E, {0x8F12: ('b', [0, 89, 90]), 0x8F1C: ('b', (0, 9)), 0x8F24: ('b', B)}, lambda x: {0x8F12: 0, 0x8F24: 1 if x[0x8F12] == 90 else 0 if x[0x8F1C] >= 6 else None}, 200, text='[8F12] = unlock byte of test mode, used up each pass')
    K.fuzz('G3', 0x5E9F0, {0x895C: ('f', [750.0, 1000.0, 1200.0]), 0x8F24: ('b', B), 0x8F22: ('b', [0, 16]), 0x8F13: ('b', [99]), 0x8F09: ('b', [5]), 0x8F14: ('b', [5])},
           lambda x: {0x8F13: int(x[0x895C] / 25) if not (x[0x8F24] and x[0x8F22]) else 99, 0x8F09: 5 * x[0x8F24], 0x8F14: 5 * x[0x8F24]}, 100, text='[8F13] = idle target / 25, [8F09], [8F14] = 0 without test mode')
    e = K.machine((0x8707C, 0x97514, 0x662C4)); K.put(e, 0x3204, 'f', 2.0); e.call(0x5D032)
    K.report('G4', K.get(e, 0x8F04, 'f') == 2.0 and K.get(e, 0x8F0B, 'b') == c('b', 0xD97EC), f'start: [8F04] = kept [3204]; [8F0B] = {K.get(e, 0x8F0B, "b"):#x}; in stock {K.stock[0xD97EC]:#x}, 20.19e {K.e19[0xD97EC]:#x}')
    for v in (0x00, 0xA5):
        K.fuzz(f'G5.{v:02X}', 0x5E834, {0x36B8: ('h', [0])}, lambda x: {0x36B8: (v << 8) | (v ^ 255)}, 2, regs={4: v}, text='[36B8] = setting 0x0E8 with its inverse')
    K.same('H1', [(0x57000, 0x57A4C), (0x58AC2, 0x59100), (0x5941C, 0x5A908), (0x5AA30, 0x5AE24), (0x5B158, 0x5CD4A), (0x5CFC8, 0x5D12C), (0xD6160, 0xD6280), (0xD9310, 0xD9400), (0xC47BD, 0xC47C2)])
    K.done()
