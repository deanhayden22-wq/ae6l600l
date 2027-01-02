#!/usr/bin/env python3
"""Item 820 (plan row 620): cells written by 0x058000..0x05FFFF: fans, cold-start air pump, key-off, wake-up timer, old serial line, starter.
   python3 scripts/trace/emu_fan_key_off_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(820); M.K = K; B = [0, 1]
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
    random.seed(820)
    def chip(e):
        """let writes to the chip's own registers pass"""
        ram = e.write; e.write = lambda a, n, v: None if a & 0xFFFFFFFF >= 0xFFFFC000 else ram(a, n, v); [e.mmio(0xFFFFF000 + i, 0) for i in range(8)]; return e
    # --- A: start-up
    def self_test():
        e = K.machine(); [e.write(0xFFFF0000 + a, 4, ri(0, 1 << 31)) for a in (0x6C34, 0x6C38)]; e.call(0x58594); a, b = g(e, 'w', 0x6C34, 0x6C38); return a == b == 0x41CCCCCA
    if only is not None and (not WANT or 'A' in WANT): ok = all(self_test() for _ in range(4)); K.report('A1', ok, 'processor self-test: one float is stored in [6C34] and [6C38] and read back from both')
    COPY = {0x8DB1: 0xD298D, 0x8DB2: 0xD298E, 0x8DB3: 0xD298F, 0x8DB5: 0xD2991, 0x8DB6: 0xD2992, 0x8DB7: 0xD2993, 0x8DC0: 0xD8A30, 0x8DC1: 0xD8A32, 0x8DC2: 0xD8A31, 0x8DC3: 0xD8A33, 0x8DC4: 0xC0112, 0x8DC5: 0xC0114, 0x8DC6: 0xC0113, 0x8DC7: 0xC0115, 0x8DC8: 0xD8A50, 0x8DC9: 0xD8A50, 0x8DCA: 0xC0111, 0x8DCB: 0xC0111, 0x8DCC: 0xD8A4F, 0x8DCD: 0xD8A4F, 0x8DCE: 0xC0110, 0x8DCF: 0xC0110}
    K.fuzz('A2', 0x58800, {c: ('b', [99, 200]) for c in COPY}, lambda x: {c: K.cal('b', a) for c, a in COPY.items()}, 4, text='key-on: [8DB1]..[8DB7] and [8DC0]..[8DCF] = copies of calibration bytes')
    def cam():
        e = K.machine(); i = ri(0, 3); step = ri(0, 23); e.stub(0xFDB4, r0=0); n = ri(0, 5); 
        want = {0: 1, 1: 1, 2: 3, 3: 3}[i]; puts(e, *[(0x8DC8 + j, 'b', (1, 1, 3, 3)[j]) for j in range(4)], *[(0x8DCC + j, 'b', (3, 3, 2, 2)[j]) for j in range(4)], *[(0x8DC0 + j, 'b', 99) for j in range(8)], (0x4518 + i, 'b', n), *[(0x4510 + j, 'b', 1) for j in range(4)]); e.call(0xD940, regs={4: step}); due = step % 6 == want; res = 3 if not n else 0
        return K.get(e, 0x4518 + i, 'b') == (0 if due else n) and (not due or K.get(e, 0x44E4 + i, 'b') == (0 if n == (3, 3, 2, 2)[i] else 1 if n < (3, 3, 2, 2)[i] else 2)), due
    trial('A3', 'use in 0x00D940: four times a turn, at crank step [8DC8 + cam] of every six, the cam pulse count [4518 + cam] is compared with [8DCC + cam] and set back to 0', 400, cam)
    # --- B: fans
    K.fuzz('B1', 0x58E28, {0x8E0E: ('b', B), 0x6350: ('f', (85., 105.)), 0x65FC: ('f', (0., 120.)), 0x8E12: ('b', [0, 1, 2]), 0x8E13: ('b', [0, 1, 2, 3])}, lambda x: {c: ('f', v + 5 * (x[0x8E0E] != 0)) for c, v in ((0x8DF4, 94), (0x8DF8, 95), (0x8DFC, 97))}, 60, text='fan temperatures: step 1 on at [8DF8] 95 C; step 2 off under [8DF4] 94 C, on at [8DFC] 97 C; all 5 C higher in a calm cruise [8E0E]')
    def fan():
        x = {a: ri(0, 1) for a in (0x65C4, 0x65C3)}; off, scan, ask, hot, spd = int(random.random() < .1), ch([0, 0, 1, 2]), ri(0, 1), ch([0, 0, 2]), ch([0, 0, 2]); e = K.machine({0x281DC: scan, 0x5EA66: ask, 0x297B0: hot, 0x297A0: spd}); t, c, s = ch([20., 119.5, 121.]), ri(0, 2), ri(0, 3); m, n1, n2, ran, tw, floor = ch([0, 1, 2, 3, 4]), ch([0, 45, 46, 91, 92, 137, 138, 200]), ch([0, 91, 92, 183, 184]), ri(0, 1), ri(0, 1), ri(0, 2)
        puts(e, *[(a, 'b', v) for a, v in x.items()], (0x8E98, 'b', off), (0x5EC4, 'f', t), (0x8E12, 'b', c), (0x8E13, 'b', s), (0x8E0F, 'b', m), (0x8E10, 'b', n1), (0x8E11, 'b', n2), (0x8E0C, 'b', ran), (0x8E2E, 'b', tw), (0x8E08, 'b', floor), (0x8E07, 'b', 9), (0x8E06, 'b', 7)); e.call(0x58AC2)
        tw = 1 if t >= 120 else 0 if t < 119 else tw; ran = ran if scan == 2 else 0; one, two = scan == 1 and ask == 1, scan == 2; a = (n1 + 1 if m == 1 else 0) if one else 0; b = (n2 + 1 if m == 2 else 0) if two else 0; lv = 7; base = 9
        if off: md, lv = 0, 0
        elif one: md = 1; lv = 0 if a <= 46 else 1 if a <= 92 else 2 if a <= 138 else 0; a = a if a <= 138 else 0
        elif two and not ran:
            md = 2; lv = 1 if b <= 92 else 0 if b <= 184 else 7; ran = int(b > 184)
        elif hot or spd: md, lv = 3, 2
        else:
            md = 4; i = 9 * s + c + 3 * x[0x65C4] * (1 + x[0x65C3]); p = T.rd32(0x64188 + 4 * i) if hasattr(T, 'rd32') else int.from_bytes(K.rom[0x64188 + 4 * i:0x64188 + 4 * i + 4], 'big'); base = K.rom[p]; lv = max(base, floor)
        return g(e, 'b', 0x8E2E, 0x8E0F, 0x8E10, 0x8E11, 0x8E0C, 0x8E07, 0x8E06) == [tw, md, a, b, ran, base, lv], (md, lv)
    trial('B2', 'fan level: [8E0F] = which rule gives it: 0 ECU shutting down (off), 1 and 2 the two scan-tool tests, 3 coolant or speed sensor fault (full), 4 normal; [8E10], [8E11] = passes of the tests; [8E07] = level by speed, coolant and A/C; [8E2E] = [5EC4] 120 C or more', 1500, fan)
    K.fuzz('B3', 0x58AA0, {0x8E17: ('b', [0, 5])}, lambda x: {0x8E17: 1}, 4, text='key-on: [8E17] := 1')
    def calm(x):
        hl = lambda v, hi, lo, c: up(v, hi, lo, x[c]); load = x[0x63F8]; r14 = int(load >= 1 and x[0x8E2A] >= 219)
        b = {0x8E17: low(x[0x65FC], 40, 45, x[0x8E17]), 0x8E18: hl(x[0x65FC], 105, 90, 0x8E18), 0x8E19: hl(x[0x2270], 35, 32, 0x8E19), 0x8E1A: hl(x[0x6624], 3000, 2500, 0x8E1A), 0x8E1B: hl(load, F(0xD9388), 1, 0x8E1B), 0x8E1C: hl(x[0x6364], 40, 35, 0x8E1C)}
        return {**b, 0x8E1D: b[0x8E1B], 0x8E1E: r14}
    K.fuzz('B4', 0x59080, {0x65FC: ('f', (30., 115.)), 0x2270: ('f', (28., 38.)), 0x6624: ('f', (2000., 3500.)), 0x63F8: ('f', (.8, 1.4)), 0x6364: ('f', (30., 45.)), 0x8E2A: ('h', [0, 218, 219, 400]), **{0x8E17 + i: ('b', B) for i in range(8)}}, calm, 800, text='calm-cruise conditions, each 1 = not calm: [8E17] under 40 km/h, [8E18] 105 km/h, [8E19] outside air 35 C, [8E1A] 3000 rpm, [8E1B] load 1.2, [8E1C] intake air 40 C; [8E1D] and [8E1E] = last values of [8E1B] and of "load 1.0 for 219 passes"')
    # --- C: cold-start air pump
    K.fuzz('C1', 0x594F8, {0x65F6: ('b', B), 0x4144: ('f', [20.]), 0x8E61: ('b', [7])}, lambda x: {0x8E61: x[0x65F6]}, 10, text='key-on: [8E61] = engine stopped')
    K.fuzz('C2', 0x59564, {0x8E6A: ('b', B), 0x8E5A: ('b', B), 0x3664: ('h', [P(0)]), 0x3666: ('h', [P(0)])}, lambda x: {0x8E5A: x[0x8E6A]}, 20, text='[8E5A] = last value of [8E6A], "no more pump in this start"')
    K.fuzz('C3', 0x59862, {0x4130: ('f', (8., 12.)), 0x8E58: ('b', B)}, lambda x: {0x8E58: up(x[0x4130], F(0xD93C0), F(0xD93C0) - F(0xD93C4), x[0x8E58])}, 100, text='[8E58] = battery 10.9 V or more (off under 8.9): the pump may run')
    def valve():
        e = K.machine(); t, m, v, o = u(-20, 90), u(0, 70000), u(0, 8), ri(0, 1); puts(e, (0x8E38, 'f', t), (0x2254, 'f', m), (0x65FC, 'f', v), (0x8E5F, 'b', o), (0x8E5E, 'b', 1)); t, m, v = map(f32, (t, m, v)); e.call(0x599FE)
        return K.get(e, 0x8E54, 'h') == rom(0xBE944, {4: 0xAF53C}, t, m).R[0] & 65535 and K.get(e, 0x8E5F, 'b') == (1 if v >= 4 else o), (v >= 4, o)
    trial('C4', '[8E54] = time the air valves may stay open after the start, by coolant at the start and air pumped so far; [8E5F] = the car has done 4 km/h', 200, valve)
    def pump():
        sent = []; e = K.machine({0x582AC: 0, 0xE6E4: 0}); e.stub(0x281DC, r0=0); e.stub(0xDCE4, fn=lambda m: sent.append(m.R[5])); key, was, want, n, on = ri(0, 1), ri(0, 1), ri(0, 1), ch([0, 29, 30, 65535]), ri(0, 1); puts(e, (0x65A9, 'b', key), (0x8E46, 'b', on), (0x8E44, 'b', want), (0x8E56, 'h', n), (0x8E60, 'b', was), (0x8E6A, 'b', 1)); e.call(0x59C3A); now = K.get(e, 0x8E46, 'b'); m = sat(n) if on else 0
        if key: s, ev = 0, []
        elif now: s, ev = 1, [] if was else [5]
        else: s, ev = 0, [6] if was else []
        return K.get(e, 0x8E56, 'h') == m and K.get(e, 0x8E60, 'b') == s and sent == ev, (key, now, was)
    trial('C5', '[8E56] = passes the pump is on; [8E60] = 1 while it still runs with the key off: "stay awake" was sent, "done" follows when it stops', 400, pump)
    BITS = {0x8E42: (0x8E44, 0x3666, 0x8E45, 0x8E65, 0x8E68, 0x8E6A, 0x8E46, 0x8E7F), 0x8E43: (0x225C, 0x8E69, 0x68EC, 0x68ED, 0x8E66, 0x8E80, 0xA733, 0xA734)}
    K.fuzz('C6', 0x59DB4, {a: ('b', B) for v in BITS.values() for a in v}, lambda x: {c: sum(x[a] << 7 - i for i, a in enumerate(v)) for c, v in BITS.items()}, 300, text='[8E42], [8E43] = sixteen flags of the air pump packed for a scan tool')
    K.fuzz('C7', 0x59FB4, {0x4130: ('f', (8., 12.)), 0x68E4: ('f', (40., 80.)), 0x8E46: ('b', B), 0x8E76: ('b', [0, 9, 254, 255]), 0x8E78: ('b', B), 0x8E7D: ('b', B)}, lambda x: {0x8E76: sat(x[0x8E76], 255) if x[0x8E46] else 0, 0x8E78: up(x[0x4130], F(0xD93EC), F(0xD93EC) - F(0xD93F0), x[0x8E78]), 0x8E7D: 0 if not x[0x8E46] else 1 if x[0x68E4] <= 60 else None}, 300, text='air valves: [8E76] = passes the pump has run, [8E78] = battery 10.9 V or more (off under 8.9), [8E7D] = the pressure rise is 60 or less')
    K.fuzz('C8', 0x5A066, {0x7C68: ('b', B), 0x8E74: ('h', [0, 5, 65535]), 0x6624: ('f', [1000.])}, lambda x: {0x8E74: run(x[0x7C68] == 1, x[0x8E74])}, 40, text='[8E74] = passes with a fuel cut: at 313 the air valves close')
    def vtest():
        scan, a, b = ch([0, 1, 1, 1]), ri(0, 1), ri(0, 1); e = K.machine({0x281DC: scan, 0x5EAAE: a, 0x5EAD2: b, 0x582AC: 0, 0xE6E4: 0, 0x5A8B8: 0}); old, was, n, v1, v2 = ri(0, 3), ri(0, 1), ch([0, 7, 44, 45, 46]), ri(0, 1), ri(0, 1); puts(e, (0x8E89, 'b', 9), (0x8E8A, 'b', old), (0x8E8D, 'b', was), (0x8E88, 'b', n), (0x8E8E, 'b', v1), (0x8E8F, 'b', v2)); e.call(0x5A498); t = scan == 1 and (a or b); w = a + 2 * b if t else 0
        if t and was and old == w:
            n += 1
            if n >= 46: n = 0; v1 = (1 - v1) * (w & 1); v2 = (1 - v2) * (w >> 1)
        elif t: n = v1 = v2 = 0
        return g(e, 'b', 0x8E88, 0x8E89, 0x8E8A, 0x8E8D, 0x8E8E, 0x8E8F) == [n, w, w, int(bool(t)), v1, v2], (bool(t), was, old == w)
    trial('C9', 'scan-tool test of the air valves: [8E89] = valves asked for (1, 2 or both), [8E8A] = last value, [8E8D] = test was on, [8E88] = passes to the next switch-over (46), [8E8E] / [8E8F] = valve 1 / 2 open in the test', 600, vtest)
    # --- D: key-off
    K.fuzz('D1', 0x5AA74, {0x8ECC: ('h', [P(0), P(1)]), 0x8E99: ('b', [7])}, lambda x: {0x8E98: x[0x8ECC] >> 8, 0x8E99: 1 - (x[0x8ECC] >> 8)}, 10, text='[8E99] = 1 after a start with the key, 0 when the timer woke the ECU')
    SUBS = {a: 0 for a in (0x9ED44, 0x5CA42, 0xDCE4, 0x5CA32, 0xFACA, 0xFBA4, 0x4AE6A, 0x5AE60)}
    def off():
        woke, key, n, t = ri(0, 1), ri(0, 1), ch([0, 4, 5]), ch([0, 3, 0xFFFFFFFF]); e = K.machine(SUBS); puts(e, (0x8ECC, 'h', P(woke)), (0x65A9, 'b', key), (0x8EA0, 'w', t), (0x8E9C, 'h', n), (0x8E98, 'b', 0), (0x8E99, 'b', 1), (0x65BC, 'b', 0)); e.call(0x5AB44, regs={4: 0}); return K.get(e, 0x8EA0, 'w') == (sat(t, 0xFFFFFFFF) if woke else 0) and (woke or K.get(e, 0x8E99, 'b') == (1 if key or n < 6 and K.get(e, 0x8E98, 'b') == 0 else 0)), (woke, key)
    trial('D2', '[8EA0] = passes awake after a timer wake-up, else 0; [8E99] back to 0 when the key has been off for six passes', 300, off)
    K.fuzz('D3', 0x5B1F6, {0x8EC7: ('b', [0, 3]), 0x8EEA: ('b', [3]), 0x8EEB: ('b', [3])}, lambda x: {0x8EEA: 0, 0x8EEB: 1}, 4, text='key-on: [8EEA] := 0, [8EEB] := 1')
    K.fuzz('D4', 0x5C732, {0xACF7: ('b', B), 0x8ED8: ('b', B), 0x8ED9: ('b', B), 0x8EC7: ('b', [0, 6]), 0x8EEA: ('b', [0, 6]), 0x4130: ('f', [10., 12.])}, lambda x: {0x8EEA: 6 if x[0xACF7] == 1 and not x[0x8ED8] and not x[0x8ED9] else 0}, 60, text='[8EEA] = last state of the wake-up timer [8EC7]')
    def slept():
        e = K.machine({0xC8E8: 0}); s, w, c, fast = 3600., ch([58, 60, 61, 62]), ch([58, 60, 61, 62]), 0; puts(e, (0x3674, 'f', s), (0x8EDE, 'h', w), (0x8EE0, 'h', c), (0x3692, 'b', 1), (0x3694, 'b', ri(0, 9)), (0x8EF1, 'b', 7)); e.call(0x5B5D8); a, b = g(e, 'f', 0x8EA8, 0x8EB0); ok = abs(a - s) <= 60 and abs(b - s) <= 60
        return K.get(e, 0x8EF1, 'b') == int(ok), ok
    trial('D5', '[8EF1] = the wait and the count read from the timer chip both agree with the kept wait [3674] within 60 s', 200, slept)
    K.fuzz('D6', 0x5CE6C, {0x65A9: ('b', B), 0x36B4: ('h', [P(0), P(1)]), 0x8EFC: ('b', [7]), 0x8F01: ('b', [7])}, lambda x: {0x8EFC: 1, 0x8F01: 1}, 6, text='key-on: [8EFC], [8F01] := 1')
    def igni():
        sent = []; e = K.machine(); e.stub(0xDCE4, fn=lambda m: sent.append(m.R[5])); key, busy, n, was, kw = ri(0, 1), ri(0, 1), ch([0, 4, 5, 1873, 1874, 65535]), ri(0, 1), ri(0, 1); puts(e, (0x65A9, 'b', key), (0x83AC, 'b', busy), (0x8EFE, 'h', n), (0x8EFC, 'b', was), (0x8F01, 'b', was), (0x8F00, 'b', kw), (0x36B4, 'h', P(1))); e.call(0x5CE9C)
        m = 0 if key else sat(n); hold = int(key or m < 6 or busy and m < 1875); ev = ([5] if not key and kw else []) + ([6] if not hold and was else [])
        return K.get(e, 0x8EFE, 'h') == m and g(e, 'b', 0x8EFC, 0x8F01) == [hold, hold] and sent == ev, (key, busy, hold)
    trial('D7', '[8EFE] = passes with the key off (32 ms); [8EFC] = key on, or off for less than six passes, or up to 1875 passes, 60 s, while bit 0 of [83AC] is set; "stay awake" goes out at key-off, "done" when [8EFC] falls; [8F01] = last value', 800, igni)
    K.fuzz('D8', 0x5D16E, {0x8DED: ('b', B), 0x8DEC: ('b', B), 0x8F1A: ('b', [0, 6]), 0x8F1B: ('b', [0, 5, 254, 255]), 0x8F17: ('b', [0, 255])}, lambda x: {0x8F1B: sat(x[0x8F1B], 255) if not x[0x8DED] else 0}, 100, text='[8F1B] = passes without an edge of cam signal 1')
    # --- E: old serial line, starter
    def baud():
        e = chip(K.machine({0x5EBE4: 0})); idle = ri(0, 1); e.mmio(0xFFFFF004, 4 * idle); c, l, p = ch([0, 90]), ch([0, 90]), ri(0, 1); puts(e, (0x8E94, 'b', c), (0x8E95, 'b', l), (0x8E96, 'b', p)); e.call(0x5A97C)
        return g(e, 'b', 0x8E95, 0x8E96) == [c, int((c != l or p) and not idle)], (c == 90, idle)
    trial('E1', '[8E95] = last speed choice of the old serial line; [8E96] = 1 while a change of speed waits for the line to be idle', 200, baud)
    def reply():
        e = chip(K.machine()); w, n = ch([0, 0x2000, 0xDFFF]), ch([0, 1, 2, 4, 255]); puts(e, (0x9048, 'h', w), (0x8F35, 'b', n)); e.call(0x5EBE4); return K.get(e, 0x8F35, 'b') == (sat(n, 255) if w & 0x2000 else 0), w & 0x2000
    trial('E2', '[8F35] = passes since a reply is ready; at 3 it is sent', 60, reply)
    def byte_in():
        e = chip(K.machine({0x5ED02: 0, 0x57B02: 0, 0x5EE9C: 0, 0x5ED62: 0})); st = ri(0, 255); e.mmio(0xFFFFF004, st); e.mmio(0xFFFFF005, ri(0, 255)); e.call(0x5EC76); return K.get(e, 0x8F2D, 'b') == st & 0x38, st & 0x38 != 0
    trial('E3', '[8F2D] = error bits 5, 4, 3 of the serial status at the byte just received', 100, byte_in)
    def start():
        e = chip(K.machine({0x29A18: 0, 0x5FFEE: 0, 0x5FE7C: 0, 0xE6E4: 0, 0x6BF0: 0, 0xDCE4: 0})); [e.mmio(0xFFFFF700 + i, 0) for i in range(0, 128, 2)]; a, b, on, pin, sw = (ri(0, 1) for _ in range(5)); w, n, c, d = ch([0, 1, 5, 9999]), ch([0, 1, 2, 500]), ch([0, 7, 255]), ch([0, 7, 65535]); top, need = K.cal('h', 0xD9860), K.cal('h', 0xD9862); puts(e, (0x5E99, 'b', a), (0x5E9A, 'b', b), (0x905A, 'b', on), (0x65D6, 'b', pin), (0x9070, 'b', sw), (0x36C2, 'h', w), (0x906E, 'h', n), (0x905F, 'b', c), (0x9060, 'h', d), (0x6350, 'f', 20.)); e.call(0x5F860)
        v = min(max(w - 1, 0), top) if sw else top if n >= need else w
        return [K.get(e, 0x36C2, 'h'), K.get(e, 0x905F, 'b'), K.get(e, 0x9060, 'h')] == [v, sat(c, 255) if b else 0, sat(d) if on and not pin else 0], (sw, b, on and not pin)
    trial('E4', 'starter: kept [36C2] = passes still allowed for the second output, counted down while it is on; [905F] = passes with the automatic in range 7; [9060] = passes the starter output stays on with no crank request', 500, start)
    K.fuzz('E5', 0x5F87A, {0x65C2: ('b', B), 0x96A0: ('b', B), 0x8DEC: ('b', [0, 0, 1]), 0x8DED: ('b', [0, 0, 1]), 0x9064: ('h', [0, 5, 62, 63, 65535])}, lambda x: {0x9064: run(x[0x65C2] == 1 and x[0x96A0] != 1 and not x[0x8DEC] and not x[0x8DED], x[0x9064])}, 200, text='[9064] = passes (32 ms) of a crank request without cam pulses; 63 = no pulse')
    K.fuzz('E6', 0x5FFEE, {0x9071: ('b', B), 0x906C: ('h', [0, 62, 63, 65535])}, lambda x: {0x906C: run(x[0x9071] == 1, x[0x906C])}, 40, text='[906C] = passes (8 ms) with the starter switch held; 63 = held')
    K.done()
