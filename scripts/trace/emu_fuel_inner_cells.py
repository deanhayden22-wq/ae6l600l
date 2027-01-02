#!/usr/bin/env python3
"""Item 817 (plan row 617): cells written by 0x02E000..0x03BFFF: memory chip writes, start fuel, closed-loop target, open-loop delay, vapour fuel, cylinder balance, fuel cuts.
   python3 scripts/trace/emu_fuel_inner_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(817); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W, F, trial = M.W, M.F, M.trial
puts = lambda e, *v: [K.put(e, a, k, x) for a, k, x in v]
g = lambda e, k, *a: [K.get(e, x, k) for x in a]
hyst = lambda v, hi, lo, old: 1 if v >= hi else 0 if v < lo else old          # on at hi, off under lo
_E = []
def tab(rec, x, fn=0xBE830):
    """the ROM's own 1-D lookup: 0xBE830 typed, 0xBE874 byte, 0xBE8AC u16"""
    if not _E: _E.append(K.machine())
    _E[0].steps = 0; _E[0].call(fn, regs={4: rec}, fregs={4: x}); return _E[0].fr(0) if fn == 0xBE830 else _E[0].R[0] & 0xFFFF
CHIP = {0x6884: 0, 0x6B5A: 0, 0x67DC: 0, 0x6828: 0, 0x67A6: 0}


if __name__ == '__main__':
    random.seed(817)
    # --- A: memory chip
    K.fuzz('A1', 0x2E34E, {0x7234: ('b', B), 0x7236: ('b', [0, 9])}, lambda x: {0x7234: 1, 0x7236: 0xAA}, 20, text='request a new number: [7234] := 1, [7236] := AA')
    K.fuzz('A2', 0x2E364, {0x7235: ('b', B)}, lambda x: {0x7235: 1}, 20, text='[7235] := 1, the go signal')
    def write(new):
        def one():
            e = K.machine(CHIP); s = [ri(0, 255) for _ in range(54)]; log = []; busy = ri(0, 3)
            [K.put(e, 0x2004 + i, 'b', v) for i, v in enumerate(s)]
            if new: puts(e, (0x7234, 'b', 1), (0x7235, 'b', 1), (0x7236, 'b', 0xAA)); s = s[:18] * 3
            else: K.put(e, 0x723E, 'b', 0x55)
            e.stub(0x6B5A, fn=lambda m: (log.append((m.R[4] & 255, m.R[5] & 0xFFFF, m.R[6] & 0xFFFF)), 0)[1])
            ok = True; tries = 0x7239; n = 0x723C if new else 0x723D
            e.stub(0x6884, r0=1)
            for i in range(busy): e.steps = 0; e.call(0x2E36C); ok &= g(e, 'b', 0x7237, 0x7238, tries, n) == [24, 255, i + 1, i + 1]
            e.stub(0x6884, r0=0)
            for i in range(27):
                e.steps = 0; e.call(0x2E36C); c, p = divmod(2 * (i + 1), 18); w = s[2 * i] << 8 | s[2 * i + 1]
                ok &= g(e, 'b', 0x7237, tries, 0x723A, 0x723B, n) == [25 + i, 0, c, p, busy + i + 1] and K.get(e, 0x7240, 'h') == w and (2, 24 + i, w) in log[-2:]
            e.steps = 0; e.call(0x2E36C); return ok and g(e, 'b', 0x7238, tries) == [0, 0] and (new or K.get(e, 0x723E, 'b') == 0), busy
        return one
    if on('A'):
        trial('A3', 'new number: [7237] word address 24..50, [7238] FF = running, [7239] passes the chip was busy, [723A] copy 0..2, [723B] byte place, [723C] passes, [7240] word written', 24, write(1))
        trial('A4', 'repair ([723E] = 55): the same cells, but [723D] counts the passes; [723E] := 0 at the end', 24, write(0))
        def load():
            e = K.machine(CHIP); a = [ri(0, 65535) for _ in range(9)]; c = [list(a) for _ in range(3)]; bad = ri(0, 3)
            if bad: c[bad - 1][ri(0, 8)] ^= ri(1, 65535)
            last = []; e.stub(0x6B5A, fn=lambda m: last.append(m.R[5] & 0xFFFF)); e.stub(0x67A6, fn=lambda m: m.R.__setitem__(0, c[(last[-1] - 24) // 9][(last[-1] - 24) % 9]))
            e.call(0x2E050); got = [K.get(e, 0x2004 + 18 * i + 2 * j, 'h') for i in range(3) for j in range(9)]
            return K.get(e, 0x723E, 'b') == (0x55 if bad else 0) and got == a * 3, bad
        trial('A5', 'key-on: three copies read; if one differs the other two win and [723E] := 55 asks for a repair', 60, load)
    K.fuzz('A6', 0x2EA98, {0x24E8: ('h', (0, 65535)), 0x24EC: ('h', (0, 65535)), 0x24F0: ('b', B), 0x317C: ('b', [0])}, lambda x: {0x7246: ('h', x[0x24E8]), 0x7248: ('h', x[0x24EC]), 0x724A: ('h', 0), 0x724C: ('h', 0), 0x724E: ('h', x[0x24F0] << 8), 0x7250: ('h', (0xAA55 - x[0x24E8] - x[0x24EC] - (x[0x24F0] << 8)) & 0xFFFF)},
           200, {0x317C: 0, 0x3190: 0, 0x6E7F6: 0}, text='learned cam angles packed as six words: two angles, 0, 0, learned mark, check word AA55 - sum')
    def back():
        e = K.machine(CHIP); w = [ri(0, 65535) for _ in range(6)]; i = ri(0, 6); wait = ri(0, 1) if i else 0; rd = ch([w[i - 1] if i else 0, ri(0, 65535)]); n = ri(0, 200); err = ri(0, 1)
        [K.put(e, 0x7246 + 2 * j, 'h', v) for j, v in enumerate(w)]; puts(e, (0x4130, 'f', 12.), (0x725A, 'b', 90), (0x725B, 'b', i), (0x7267, 'b', wait), (0x7259, 'b', n), (0x7244, 'b', err)); [K.put(e, 0x725D + j, 'b', 1) for j in range(7)]
        if i: puts(e, (0x7252, 'h', 482 + i), (0x7254, 'h', w[i - 1]))
        e.stub(0x67A6, r0=rd); e.call(0x2EB02); r = g(e, 'h', 0x7252, 0x7254, 0x7256); ok = K.get(e, 0x7259, 'b') == n + 1
        good = not wait or rd == w[i - 1]; nxt = good and i < 6
        ok &= r == [483 + i if nxt else 482 + i, w[i] if nxt else w[i - 1], rd if wait else 0] and K.get(e, 0x7267, 'b') == (1 if nxt else wait) and K.get(e, 0x7244, 'b') == (err if not wait else 0 if good else err + 1)
        return ok, (wait, good, i == 6)
    if on('A'): trial('A7', 'cam angles to the chip: [7252] word address 483..488, [7254] word, [7256] word read back, [7267] 1 = a word waits for its check, [7259] passes', 300, back)
    K.fuzz('A8', 0x2E8C0, {0x8E98: ('b', [0, 1, 2]), 0x7269: ('b', [0, 1]), 0x3154: ('h', [P(0), P(1)]), **{a: ('b', B) for a in (0x7263, 0x7264, 0x7265, 0x7266)}}, lambda x: {0x7269: x[0x8E98]}, 100, {0xDCE4: 0, 0x2E968: 0, 0x2EB02: 0, 0x2ED88: 0}, text='[7269] = last value of the shutdown step [8E98]')
    # --- B: start fuel
    K.fuzz('B1', 0x2F57E, {0x6624: ('f', [500., 801.]), 0x6350: ('f', [20.]), 0x65C2: ('b', B), 0x7E50: ('b', B), 0x223C: ('h', [0, 100]), 0x72C6: ('h', [0, 498, 499, 600]), 0x3158: ('h', [P(0)]), 0x315A: ('h', [P(0), P(1)]), 0x315C: ('h', [P(0), P(1)]), 0x72CF: ('b', B)},
           lambda x: {0x315A: ('h', P(1) if x[0x7E50] else x[0x315A]), 0x315C: ('h', P(1) if x[0x6624] > 800 or (x[0x65C2] and x[0x72C6] + 1 >= 500) else x[0x315C])}, 300, text='[315A] := 1 once [7E50] is 1; [315C] := 1 over 800 rpm or after 500 cranking passes')
    def mark():
        e = K.machine(); a, b, c = ri(0, 1), ri(0, 1), ri(0, 1); puts(e, (0x65C2, 'b', 1), (0x72CF, 'b', 0), (0x315A, 'h', P(a)), (0x315C, 'h', P(b)), (0x3158, 'h', P(c)), (0x6624, 'f', 100.), (0x6350, 'f', 20.)); e.call(0x2F57E)
        return K.get(e, 0x3158, 'h') == P(a & b), a & b
    if on('B'): trial('B2', 'when cranking begins: restart mark [3158] = [315A] and [315C]', 40, mark)
    REC = {(0, 0, 1): 0xAC840, (0, 0, 0): 0xAC890, (0, 1, 1): 0xAC854, (0, 1, 0): 0xAC8A4, (1, 0, 1): 0xAC818, (1, 0, 0): 0xAC868, (1, 1, 1): 0xAC82C, (1, 1, 0): 0xAC87C}
    K.fuzz('B3', 0x2EFD2, {0x726C: ('b', [0]), 0x726F: ('b', [1]), 0x6354: ('f', (-30., 100.)), 0x3158: ('b', B), 0x90C1: ('b', B), 0x72D1: ('b', B), 0x7306: ('b', B), 0x728C: ('f', (0., 9000.))},
           lambda x: {0x7274: ('f', tab(REC[x[0x90C1], x[0x3158], x[0x72D1] | x[0x7306]], x[0x6354])), 0x72D1: 1 if x[0x7306] else None}, 300, text='[7274] = factor by start coolant that lowers the after-start floor each pass (8 tables); [72D1] := 1 once a test pulse was on')
    K.fuzz('B4', 0x2F85E, {0x6350: ('f', (-30., 100.)), 0x72A4: ('b', [0, 5])}, lambda x: {0x72A4: tab(0xAC2A4, float(x[0x6350]), 0xBE874)}, 40, {0x2F494: 0, 0x2F83E: 0}, text='[72A4] = byte table 0x0AC2A4, 0 in every cell')
    def clear():
        e = K.machine({0x317C: 0, 0x3190: 0, 0xDCE4: 0, 0x24CA0: 0}); ign, n, v, old = ri(0, 1), ch([0, 60, 61, 62, 63, 100]), ch([10., 12.]), ri(0, 1); puts(e, (0x65BD, 'b', ign), (0x6350, 'f', 90.), (0x4130, 'f', v), (0x72C4, 'h', n), (0x72D2, 'b', old), (0x72D0, 'b', ign), (0x315A, 'h', P(1))); e.call(0x2F768)
        m = 0 if ign else n + 1; done = m >= tab(0xAC8B8, 90., 0xBE8AC) or (m >= 63 and v < F(0xCC5F0)); return K.get(e, 0x72D2, 'b') == (1 if done else old) and (K.get(e, 0x315A, 'h') == P(0)) == done, (done, ign)
    if on('B'): trial('B5', '[72D2] := 1 when the start history is cleared, 63 passes or more after the key goes off', 200, clear)
    def longc():
        e = K.machine({0x317C: 0, 0x3190: 0}); t, c, tm, s = u(-30, 100), ri(0, 200), ri(0, 1), ri(0, 1); puts(e, (0x6350, 'f', t), (0x726C, 'b', s), (0x65C1, 'b', tm), (0x72F8, 'b', c), (0x72F4, 'f', 1.)); e.call(0x2FB96)
        lim = tab(0xAC394 if tm else 0xAC388, t, 0xBE874); got = K.get(e, 0x72F9, 'b'); less = K.get(e, 0x72F4, 'f') < .9999
        return (got == lim and less == (c + 1 >= lim)) if s else (got == 0 and not less), (s, less)
    if on('B'): trial('B7', '[72F9] = cranking passes (38..116 by coolant) after which the fuel is cut back', 200, longc)
    K.fuzz('B8', 0x30744, {0x67FC: ('b', [0, 1, 2]), 0x73A2: ('b', B)}, lambda x: {0x73A2: int(x[0x67FC] == 1)}, 30, text='[73A2] = last ([67FC] == 1)')
    K.fuzz('B9', 0x2F2D8, {0x64D8: ('f', (0., 100.)), 0x62F8: ('f', (0., 80.)), 0x6624: ('f', (500., 7000.)), 0x63F8: ('f', (.1, 3.)), 0x6350: ('f', (-20., 100.)), 0x90A8: ('f', (0., 1.)), 0x9168: ('f', (900., 1100.)), 0x9164: ('f', (900., 1100.)), 0x72CC: ('b', B), 0x72CD: ('b', [3]), 0x72CE: ('b', [3])},
           lambda x: {0x72CC: int(x[0x9164] >= 1000), 0x72CD: 0, 0x72CE: 0}, 200, text='[72CC] = cam position of channel 0 at 1000 or more (never on a car); [72CD], [72CE] := 0')
    # --- C: closed loop
    K.fuzz('C1', 0x31A6A, {0x65F0: ('b', [0, 6, 12, 18, 3]), 0x6624: ('f', (500., 7000.)), 0x7467: ('b', [7]), 0x653C: ('f', [1.]), 0x62F8: ('f', [0.])}, lambda x: {0x7467: tab(0xAC450, x[0x6624], 0xBE874) if x[0x65F0] != 3 else None}, 200, text='[7467] = firings taken off the hold when the throttle opens, by rpm')
    def opened():
        e = K.machine(); r, n, pl, was = u(800, 6000), ri(50, 144), ch([0., 5.]), ri(0, 1); puts(e, (0x65F0, 'b', 6), (0x6624, 'f', r), (0x653C, 'f', 1.3), (0x746C, 'f', 1.3), (0x62F8, 'f', pl), (0x7464, 'b', n), (0x7465, 'b', 0), (0x7471, 'b', was), (0x7466, 'b', 0)); e.call(0x31A6A)
        t = tab(0xAC450, r, 0xBE874); return K.get(e, 0x7464, 'b') == (max(n - t, 0) if pl and not was else n - 1), (pl > 0, was)
    if on('C'): trial('C2', 'after a cut: the first time the plate is open [7464] drops by [7467], else by 1', 200, opened)
    K.fuzz('C3', 0x32D52, {0x6624: ('f', (8000., 14000.)), 0x77B9: ('b', B), 0x77BA: ('b', B), 0x77BB: ('b', B), 0x6A29: ('b', [0, 0x80])}, lambda x: {0x77B9: hyst(x[0x6624], 11000, 10000, x[0x77B9]), 0x77BA: 0 if x[0x6624] >= 13000 else 1 if x[0x6624] < 12000 else x[0x77BA], 0x77BB: x[0x6A29] >> 7}, 300, text='[77B9] rpm 11,000 or more, [77BA] rpm under 12,000, [77BB] last vapour valve permission')
    def g2():
        e = K.machine(); r, s, t, a = ch([5000., 11500.]), ch([0., 0.5]), ch([100., 120.]), ch([-1., 1.]); puts(e, (0x6624, 'f', r), (0x77BA, 'b', 0), (0x65FC, 'f', s), (0x6364, 'f', t), (0x76D4, 'f', a), (0x77B2, 'h', w := ri(0, 1))); e.call(0x32D52); return (e.R[0] & 1) == int(w and r > 11000 and s == 0 and t >= 119 and a <= 0), e.R[0] & 1
    if on('C'): trial('C4', 'its answer is 1 only with [77B2] over 0 (its start value is 0), over 11,000 rpm, standing still, with 119 C intake air', 600, g2)
    K.fuzz('C5', 0x332A2, {0x65F6: ('b', B), 0x8E7E: ('b', [0, 1, 3]), 0x7864: ('b', [5]), 0x7871: ('b', [5]), 0x7872: ('b', [5])}, lambda x: {0x7864: 0, 0x7871: x[0x8E7E], 0x7872: 0} if x[0x65F6] == 1 else {0x7864: None, 0x7871: None, 0x7872: None}, 60, text='engine stopped: [7871] = air pump step [8E7E], [7864] and [7872] := 0')
    K.fuzz('C6', 0x33DBE, {0x6624: ('f', (8000., 12000.)), 0x62F8: ('f', [0., 20.]), 0x6354: ('f', (-20., 90.)), 0x63C4: ('f', [20.]), 0x65C2: ('b', B), 0x786F: ('b', B), 0x786C: ('b', B), 0x786D: ('b', B), 0x786E: ('b', [3]), 0x7862: ('h', [9]), 0x7826: ('h', [4]), 0x65F6: ('b', B)},
           lambda x: {0x786C: int(x[0x6624] >= 10000), 0x786D: int(x[0x6624] < 10000), 0x786E: 0, 0x7862: ('h', 0), 0x786F: x[0x65C2], 0x7826: ('h', 0) if x[0x65F6] == 1 else None}, 300, text='start part of the target, off as shipped: [786C] rpm 10,000 or more, [786D] under it, [786E] plate, [7862] passes allowed = 0, [7826] passes used, [786F] last crank mark')
    K.fuzz('C7', 0x34488, {0x6254: ('b', B), 0x787F: ('b', [0, 1, 2, 3]), 0x78AA: ('b', [0, 1])}, lambda x: {0x78AA: 1}, 20, text='[78AA] := 1 when the learned fuel is loaded')
    def quiet():
        e = K.machine({0x29BA4: 0}); t = u(40, 90); z = {0x73A4: 2**-8, 0x7354: 2**-12, 0x7374: 2**-12, 0x7A14: 2**-10, 0x7A20: 2**-8}; k = ch([None, None, *z]); b = ch([None, None, None, 0x7D18, 0x8F24, 0x7BE2])
        v = {a: ch([-1, 1]) * l * (ch([1.5, 4]) if a == k else u(0, .9)) for a, l in z.items()}; puts(e, (0x788C, 'f', t), *[(a, 'f', x) for a, x in v.items()], *([(b, 'b', 1)] if b else [])); e.call(0x345A4)
        w = int(t < 70 and k is None and b is None); return K.get(e, 0x78A3, 'b') == w, w
    if on('C'): trial('C8', '[78A3] = 1 (learning may run): intake air under 70 C, no start, tip-in, enrichment or air pump fuel, no outside cut, no test', 400, quiet)
    # --- D: open-loop delay
    K.fuzz('D1', 0x36978, {0x6624: ('f', (800., 6500.)), 0x62DC: ('f', (0., 90.)), 0x7348: ('f', (0., 9000.)), 0x79FE: ('b', B), 0x79FF: ('b', B)},
           lambda x: {0x79FE: (0 if x[0x62DC] > (a := tab(0xAC5BC, x[0x6624])) else 1 if x[0x62DC] <= a - F(0xCC178) else x[0x79FE]), 0x79FF: (0 if x[0x7348] > (b := tab(0xAD0A4, x[0x6624])) else 1 if x[0x7348] <= b - 756 else x[0x79FF])}, 500, text='[79FE] = plate under its full-load line, [79FF] = fuel pulse under its full-load line')
    def both():
        e = K.machine(); a, b, old = ri(0, 1), ri(0, 1), ri(0, 1); puts(e, (0x6624, 'f', 3000.), (0x62DC, 'f', 0. if a else 89.), (0x7348, 'f', 0. if b else 90000.), (0x79F4, 'b', old), (0x79C4, 'h', 5)); e.call(0x3605A); return g(e, 'b', 0x79F3, 0x79F4) == [a & b] * 2, a & b
    if on('D'):
        trial('D2', '[79F3] = both under their lines (light load now); [79F4] = the value of the last pass', 60, both)
        def first():
            e = K.machine(); a = ri(0, 1); puts(e, (0x6624, 'f', 3000.), (0x62DC, 'f', 0. if a else 89.)); e.call(0x36008); return K.get(e, 0x79F4, 'b') == a, a
        trial('D3', 'key-on: [79F4] starts with the same answer', 20, first)
    K.fuzz('D4', 0x3643A, {0x6624: ('f', [3000.]), 0x62DC: ('f', (30., 95.)), 0x6350: ('f', [90.]), 0x65FC: ('f', [50.]), 0x6898: ('f', (680., 710.)), 0x63F8: ('f', (1., 1.4)), 0x65C5: ('b', B), 0x79A8: ('f', (0., 12000.)), 0x79FD: ('b', B), 0x7A06: ('b', B), 0x7A01: ('b', B), 0x7A02: ('b', B), 0x7A05: ('b', B), 0x7A03: ('b', [3])},
           lambda x: {0x79FD: hyst(x[0x79A8], 10000, 10000, 0), 0x7A06: hyst(x[0x63F8], F(0xCC208), F(0xCC204), x[0x7A06]),
                      0x7A03: (hyst(x[0x62DC], F(0xCC1E8), F(0xCC1E4), x[0x7A01]) if not hyst(x[0x6898], F(0xCC1E0), F(0xCC1DC), x[0x7A05]) else hyst(x[0x62DC], F(0xCC1F0), F(0xCC1EC), x[0x7A02])) if x[0x65C5] != 1 else int(x[0x62DC] > 42)}, 600, text='[79FD] slow exhaust estimate 10,000 or more, [7A06] load 1.25 or more (off under 1.15), [7A03] plate wide open (over 42 deg on a manual car)')
    K.fuzz('D5', 0x36AB2, {0x65C0: ('b', B), 0x7A0E: ('h', [0, 5, 65535]), 0x67EC: ('h', [9]), 0x6624: ('f', [900.]), 0x65C5: ('b', B)}, lambda x: {0x7A0E: ('h', min(x[0x7A0E] + 1, 65535) if not x[0x65C0] else 0)}, 60, text='[7A0E] = passes in gear')
    # --- E: vapour, soak, idle
    K.fuzz('E1', 0x37186, {0x7D68: ('f', [1.]), 0x7D6C: ('f', [1.]), 0x69F4: ('f', [0., 1.]), 0x6350: ('f', [80.]), 0x7A6C: ('b', [4])}, lambda x: {0x7A6C: 0}, 20, {a: 0 for a in (0x37492, 0x3735A, 0x3740C, 0x37450, 0x3726A, 0x371E6)}, text='[7A6C] := 0 every pass')
    K.fuzz('E2', 0x37156, {0x65F6: ('b', B), 0x69F4: ('f', [0., 1.]), 0x7A75: ('b', [5])}, lambda x: {0x7A75: int(x[0x65F6] == 1)}, 20, text='[7A75] = engine stopped, last pass')
    K.fuzz('E3', 0x37D74, {0x7320: ('f', (.5, 2.)), 0x7AD0: ('b', B), 0x7AD2: ('b', B), 0x7ADD: ('b', [1, 2, 3]), 0x7ADE: ('b', [1, 2]), 0x7ACC: ('f', [9.]), 0x7AB8: ('f', [0.])}, lambda x: {0x7ACC: ('f', x[0x7320] if not x[0x7AD0] and not x[0x7AD2] and x[0x7ADD] > 1 and x[0x7ADE] > 1 else None)}, 100, text='[7ACC] = fuel factor [7320] as table input')
    K.fuzz('E4', 0x37B74, {0x6624: ('f', (0., 7000.)), 0x6350: ('f', (0., 90.)), 0x7AD4: ('f', [1.])}, lambda x: {0x7AD4: ('f', x[0x6624])}, 40, {0x37DD2: 0, 0x37E70: 0, 0x37D74: 0}, text='[7AD4] = rpm, working copy')
    K.fuzz('E5', 0x37DD2, {0x63C4: ('f', [0., 5.]), 0x65FC: ('f', [0., 5.]), 0x7AD8: ('f', (110., 125.)), 0x7ADF: ('b', B), 0x7AE0: ('b', B), 0x7AE1: ('b', B)}, lambda x: {0x7ADF: int(x[0x63C4] <= 0), 0x7AE0: 0 if x[0x7AD8] < 118 else 1 if x[0x7AD8] >= 119 else x[0x7AE0], 0x7AE1: int(x[0x65FC] <= 0)}, 200, text='[7ADF] no airflow, [7AE0] coolant 119 C or more (off under 118), [7AE1] no speed')
    K.fuzz('E6', 0x37FBA, {0x65FC: ('f', [40., 51.]), 0x7AEF: ('b', B), 0x7AEE: ('b', B), 0x7AEC: ('h', [321, 322, 400]), 0x31B8: ('b', (0, 255))}, lambda x: (lambda go: {0x7AEE: 1 if go else None, 0x31B8: min(x[0x31B8] + 1, 255) if go else None})(not x[0x7AEE] and x[0x7AEC] >= 322 and (x[0x7AEF] or x[0x65FC] >= 50)), 200, text='[7AEE] := 1 once this drive has been counted in [31B8]')
    K.fuzz('E7', 0x38158, {0x65C0: ('b', B), 0x7B3D: ('b', [4])}, lambda x: {0x7B3D: x[0x65C0]}, 20, text='[7B3D] = last neutral switch')
    K.fuzz('E8', 0x3816E, {0x726C: ('b', B), 0x7B41: ('b', [4]), 0x6624: ('f', [900.]), 0x895C: ('f', [800.]), 0x67EC: ('h', [100])}, lambda x: {0x7B41: x[0x726C]}, 20, text='[7B41] = crank mark [726C], working copy')
    def roll():
        e = K.machine(); a, b, c, n, on_ = u(700, 900), u(700, 900), u(700, 900), ri(0, 5), ri(0, 1); puts(e, (0x99A8, 'f', a), (0x99AC, 'f', b), (0x99B0, 'f', c), (0x7B38, 'b', on_), (0x7B3C, 'b', n), (0x726C, 'b', 0), (0x6624, 'f', 800.), (0x6350, 'f', 80.)); e.call(0x38178)
        x = g(e, 'f', 0x7B28, 0x7B2C, 0x7B30); w = [(c - a) / 4, b - a, (c - a) / 4 - (b - a)] if on_ and n + 1 >= K.rom[0xCBBFE] else [0, 0, 0]; return all(abs(p - q) < 1e-2 for p, q in zip(x, w)), on_
    if on('E'): trial('E9', 'idle part that is never on: [7B28] = a quarter of the speed change over four windows, [7B2C] = change over one, [7B30] = difference', 100, roll)
    def rough():
        e = K.machine(); en = ri(0, 1); sp = ch([.15, .7, 5.]); v = [100 + i * sp + u(0, .1) for i in range(4)]; random.shuffle(v); ok = ri(0, 3) > 0; puts(e, (0x7B62, 'b', en), (0x7B63, 'b', 7))
        for i in range(4): puts(e, (0x6764 + 4 * i, 'f', 100.), (0x6774 + 4 * i, 'f', v[i]), (0x6784 + i, 'b', 1 if ok or i else 0))
        e.call(0x389C4); v = [T.b2f(T.f2b(x)) for x in v]; w = int(any(T.b2f(T.f2b(abs(a - b))) <= F(0xCC3B8) for i, a in enumerate(v) for b in v[:i])) if en else 0
        return K.get(e, 0x7B63, 'b') == (7 if en and not ok else w), (en, w)
    if on('E'): trial('E10', '[7B63] = 1: two cylinders are within 0.2 of each other in roughness, so they cannot be ranked', 300, rough)
    # --- F: target, switches
    def target():
        e = K.machine(); puts(e, (0x782C, 'b', 1), (0x7800, 'f', u(.9, 1.1)), (0x798C, 'f', ch([0., .01, .5])), (0x6354, 'f', 80.), (0x7448, 'b', ri(0, 1))); o = K.get(e, 0x798C, 'f'); e.call(0x3952C); a, b, c = g(e, 'f', 0x7BA4, 0x7BA8, 0x7BAC)
        return a == b == (c if c >= o else 0) or (c < o and b == 0 and a == 0), (round(c, 1), c >= o)
    if on('F'): trial('F2', '[7BA4] follows [7BA8], the part in use', 100, target)
    K.fuzz('F3', 0x39668, {0x43FC: ('f', (0., 1.)), 0x7BB4: ('f', [3.])}, lambda x: {0x7BB4: ('f', x[0x43FC])}, 40, text='[7BB4] = rear sensor voltage [43FC], working copy')
    K.fuzz('F4', 0x399FE, {0x64E0: ('f', (-1., 1.)), 0x7BE3: ('b', B), 0x62F8: ('f', [5.]), 0x6624: ('f', [3000.]), 0x6364: ('f', [20.])}, lambda x: {0x7BE3: 1 if abs(x[0x64E0]) < .25 else 0 if abs(x[0x64E0]) >= .5 else x[0x7BE3]}, 200, text='[7BE3] = pedal steady: moves less than 0.25 % in two passes (off from 0.5)')
    K.fuzz('F5', 0x39E6E, {0x6354: ('f', (-20., 100.)), 0x653C: ('f', [1.]), 0x7C05: ('b', B), 0x7C06: ('b', [5]), 0x7C00: ('h', [9])}, lambda x: {0x7C00: ('h', tab(0xAD35C, x[0x6354], 0xBE8AC)), 0x7C06: 0, 0x7C05: 0}, 60, text='[7C00] = passes needed after the start by coolant; with the air pump off [7C05], [7C06] := 0')
    K.fuzz('F6', 0x39E20, {0x65F6: ('b', B), 0x7C05: ('b', [5]), 0x7C06: ('b', [5])}, lambda x: {0x7C05: 0, 0x7C06: 0} if x[0x65F6] == 1 else {0x7C05: None, 0x7C06: None}, 20, text='engine stopped: [7C05], [7C06] := 0')
    def limit():
        e = K.machine(); lam, af, p, cl, s = ch([-.1, .9]), ch([90., 101.]), ri(0, 1), ri(0, 1), ri(0, 1); puts(e, (0x8E7E, 'b', p), (0x7BE4, 'f', af), (0x6354, 'f', 20.), (0x653C, 'f', lam), (0x7448, 'b', cl), (0x67EC, 'h', 65535 * s), (0x63C4, 'f', ch([-1., 9.]))); mf = K.get(e, 0x63C4, 'f'); e.call(0x39E6E)
        w = int(p == 1 and af >= 100 and lam < 0 and cl and 65535 * s >= K.get(e, 0x7C00, 'h') and mf < 0); G = g(e, 'b', 0x7C05, 0x7C06); return G == [w, w], w
    if on('F'): trial('F7', '[7C05] = limit mark (needs front lambda under 0, so never), [7C06] = its last value', 3000, limit)
    def high():
        e = K.machine(); l, v, a, b = ch([1., 4.95, 6.]), ch([100., 300.5, 302.]), ch([0, 7, 65535]), ch([0, 7, 65535]); puts(e, (0x63F8, 'f', l), (0x65FC, 'f', v), (0x7C22, 'h', a), (0x7C24, 'h', b)); e.call(0x3A4FE)
        c = F(0xCC614) <= l < F(0xCC618) and F(0xCC61C) <= v < F(0xCC620); return g(e, 'h', 0x7C22, 0x7C24) == ([min(a + 1, 65535), 0] if c else [0, min(b + 1, 65535)]), c
    if on('F'): trial('F8', '[7C22] = passes with load 4.9 to 5.0 AND 300 to 301 km/h, [7C24] = passes outside that window', 300, high)
    # --- G: fuel cuts
    K.fuzz('G1', 0x3AB60, {0x65C0: ('b', B), 0x7CA0: ('b', [0]), 0x7CAC: ('h', [0])}, lambda x: {0x7CA0: 1, 0x7CAC: ('h', 65535)}, 10, text='key-on: [7CA0] := 1, [7CAC] := FFFF (waiting time long over)')
    K.fuzz('G2', 0x3AF88, {0x6624: ('f', (800., 6000.)), 0x65FC: ('f', [50.]), 0x6350: ('f', [90.]), 0x6155: ('b', B), 0x615F: ('b', B), 0x6810: ('b', [1, 3, 5]), 0x7C86: ('h', [7]), 0x7C9B: ('b', [5])}, lambda x: (lambda c: {a: ('h', 625 * c) for a in (0x7C84, 0x7C86, 0x7C88, 0x7C8A)} | {0x7C9B: c})(int(x[0x6155] == 1 and not x[0x615F])), 100, text='cruise control pulling: 625 calls more before the overrun cut, step 2 in [7C86]')
    K.fuzz('G3', 0x3B7C4, {0x65BD: ('b', B), 0x7CBE: ('h', [0, 1, 2, 65535]), 0x7CBC: ('b', [5])}, lambda x: {0x7CBE: ('h', 0 if x[0x65BD] else min(x[0x7CBE] + 1, 65535)), 0x7CBC: int(not x[0x65BD] and x[0x7CBE] >= 1)}, 60, {0x3D2FC: 0}, text='[7CBE] = passes with the ignition off; cut from 2')
    K.fuzz('G4', 0x3B8E6, {0x6350: ('f', [50., 80.]), 0x65FC: ('f', [0., 20.]), 0x6624: ('f', (1000., 6000.)), 0x85D7: ('b', B), 0x36F4: ('b', [0]), 0x65C0: ('b', B), 0x7CCA: ('h', [3]), 0x7CCC: ('h', [0, 500, 1093, 1094]), 0x7CD4: ('b', B), **{a: ('b', B) for a in range(0x7CD8, 0x7CDD)}},
           lambda x: (lambda f, c: {0x7CD8: f[0], 0x7CD9: f[1], 0x7CDA: f[2], 0x7CDB: f[3], 0x7CDC: hyst(x[0x6624], F(0xCC5AC), F(0xCC5A8), x[0x7CDC]), 0x7CCC: ('h', x[0x7CCC] + 1 if c and f[1] else 0), 0x7CD4: (1 if x[0x7CCC] + 1 >= 1094 and f[1] else None) if c else 0})(
               [hyst(x[0x6624], F(0xCC588 + 8 * i), F(0xCC58C + 8 * i), x[0x7CD8 + i]) for i in range(4)], x[0x6350] >= 60 and x[0x65FC] < 6 and not x[0x85D7]), 600, {0x3D2FC: 0, 0x29AA0: 0, 0x582AC: 0}, text='parked rev limit: [7CD8]..[7CDB] rpm over 5600, 4000, 2600, 2600; [7CCC] passes over 4000; [7CD4] time used up; [7CDC] rpm still over 1500')
    K.fuzz('G5', 0x3B810, {0x65FC: ('f', [0., 20.]), 0x6624: ('f', [3000.]), 0x7CD6: ('h', [0, 60, 123, 124, 125])}, lambda x: {0x7CD6: ('h', x[0x7CD6] + 1 if x[0x7CD6] + 1 < 125 else 0)}, 60, text='[7CD6] = passes since the last speed and rpm sample, 125 = 1 s')
    def speed():
        e = K.machine({0x3D2FC: 0}); v, on_, n = ch([400., 507., 520.]), ri(0, 1), ri(1, 9); puts(e, (0x65FC, 'f', v), (0x6624, 'f', 6000.), (0x620C, 'f', 2000.), (0x7CE0, 'b', on_), (0x7CE7, 'b', n)); e.call(0x3BB6C); now = K.get(e, 0x7CE0, 'b'); c = K.get(e, 0x7CE7, 'b')
        return c == (n + 1 if on_ and now else 0 if on_ or not now else c), (on_, now)
    if on('G'): trial('G6', '[7CE7] = passes in the speed limiter (set to 510 km/h)', 200, speed)
    K.fuzz('G7', 0x3BE70, {0x6624: ('f', (500., 4000.)), 0x62DC: ('f', (0., 40.)), 0x7CFF: ('b', B), 0x7D00: ('b', B)}, lambda x: {0x7CFF: hyst(x[0x6624], 3000, 2500, x[0x7CFF]), 0x7D00: hyst(x[0x6624], 1000, 800, x[0x7D00])}, 200, {0x3D2FC: 0, 0x3BFA6: 0}, text='throttle fault cut: [7CFF] rpm 3000 or more (off under 2500), [7D00] rpm 1000 or more (off under 800)')
    K.done()
