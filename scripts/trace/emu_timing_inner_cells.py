#!/usr/bin/env python3
"""Item 818 (plan row 618): cells written by 0x03C000..0x04EFFF and 0x060000..0x065FFF: cylinder cuts, leak outputs, spark, timing helpers, knock, throttle events, second chip, fuel pump, starter, tumble valves, cams.
   python3 scripts/trace/emu_timing_inner_cells.py [section letters]   no letters = all sections"""
import json, os, random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(818); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W, F = M.W, M.F
trial = only(M.trial)
puts = lambda e, *v: [K.put(e, a, k, x) for a, k, x in v]
g = lambda e, k, *a: [K.get(e, x, k) for x in a]
hyst = lambda v, hi, lo, old: 1 if v >= hi else 0 if v < lo else old          # on at hi, off under lo
sat = lambda n, top=65535: min(n + 1, top)
_E = []
def tab(rec, x, fn=0xBE830, y=None):
    """the ROM's own lookup: 0xBE830 1-D typed, 0xBE874 byte, 0xBE8AC u16, 0xBE8E4 2-D"""
    if not _E: _E.append(K.machine())
    _E[0].steps = 0; _E[0].call(fn, regs={4: rec}, fregs={4: x, 5: y or 0.}); return _E[0].fr(0) if fn in (0xBE830, 0xBE8E4) else _E[0].R[0] & 0xFFFF
CUT = {0x3D2FC: 0}; PORT = {0xDCE4: 0, 0xE6E4: 0, 0x317C: 0, 0x3190: 0}
FN = {f['entry'].lower(): f for f in json.load(open(os.path.join(os.path.dirname(os.path.abspath(M.__file__)), '../../disassembly/maps/function_census.json')))['functions']}
def callees(entry):
    c = next(f for k, f in FN.items() if int(k, 16) == entry)['callees']
    return {int(x, 16) if isinstance(x, str) else x: 0 for x in c}


if __name__ == '__main__':
    random.seed(818)
    # --- A: cylinder cuts, vapour step
    K.fuzz('A1', 0x3C3A4, {0x65F6: ('b', B), 0x7D0A: ('h', [3]), 0x7D19: ('b', [7]), 0x7D1A: ('b', [7]), 0x7D1B: ('b', [7])}, lambda x: {0x7D0A: ('h', 255), 0x7D19: 0, 0x7D1A: 0, 0x7D1B: 0} if x[0x65F6] == 1 else {}, 40, CUT, text='engine stopped: [7D0A] := 255 (no pattern), [7D19]..[7D1B] := 0')
    K.fuzz('A2', 0x3C440, {0x5DE0: ('b', B), 0x5F94: ('b', B), 0x7D04: ('f', (-3., 8.)), 0x7D19: ('b', B), 0x7D1A: ('b', B), 0x7D1B: ('b', B), 0x7D10: ('b', [0])},
           lambda x: (lambda f: {0x7D19: f[0], 0x7D1A: f[1], 0x7D1B: f[2], 0x7D10: 2 if f[2] else 4 if f[1] else 6 if f[0] else 8})([0 if x[0x7D04] > 5 else 1 if x[0x7D04] <= 0 else x[c] for c in (0x7D19, 0x7D1A, 0x7D1B)] if x[0x5DE0] != 1 and x[0x5F94] else [0, 0, 0]), 400, text='[7D19] [7D1A] [7D1B] = allowed torque at or under 0 % (off over 5): keep 6, 4 or 2 firings of eight')
    def rot(v, n):
        for _ in range(n): v = (v >> 1) | (0x80 if v & 1 else 0)
        return v
    def start():
        e = K.machine(CUT); s, i, new, old = ri(0, 23), ri(0, 8), ri(0, 1), ri(0, 7); puts(e, (0x65F0, 'b', s), (0x65F1, 'b', 0), (0x7D10, 'b', i), (0x7D0A, 'h', 255 if new else 9), (0x7D20, 'b', 1), (0x7D1F, 'b', old)); e.call(0x3C516); p = [0, 1, 3, 19, 51, 55, 63, 127, 255][i]; r = s // 6 * 2 if new else old
        return K.get(e, 0x7D1F, 'b') == r and K.get(e, 0x7D0A, 'h') == rot(p, r), (new, r)
    trial('A3', '[7D1F] = places to turn the pattern, 0 2 4 6 by the crank step at which the cut began; [7D0A] = pattern [7D08] turned by that', 200, start)
    def gear():
        e = K.machine({0x3D2FC: 0, 0x3CABE: 0}); c, k, now, was = ri(1, 4), ri(0, 8), ri(0, 1), ri(0, 1); puts(e, (0x65F3, 'b', c), (0x7D2C, 'b', k), (0x7D2D, 'b', now), (0x7D44, 'b', was), (0x7D40, 'b', 9), (0x7D45, 'b', 5)); e.call(0x3C972); nxt = {1: 3, 3: 2, 2: 4, 4: 1}[c]; st = now and not was
        return g(e, 'b', 0x7D40, 0x7D45) == ([nxt, 0] if st else [9, 5]) and K.get(e, 0x7D3E, 'h') == (~K.get(e, 0x7D2A, 'h') & 65535) and K.get(e, 0x7D42, 'h') == K.get(e, 0x7D3E, 'h'), (bool(st), c)
    trial('A4', 'gearbox cut: at its start [7D40] = next cylinder to fire and [7D45] := 0; [7D3E] = the pattern [7D2A] turned over, copied to [7D42]', 300, gear)
    def half():
        e = K.machine(CUT); h, same, pat = ri(0, 1), ri(0, 1), ri(0, 255); puts(e, (0x7D2A, 'h', pat), (0x7D3C, 'h', pat if same else pat ^ 1), (0x7D42, 'h', m := ri(0, 255)), (0x7D45, 'b', h)); e.call(0x3CABE); second = h and same
        return K.get(e, 0x7D45, 'b') == (0 if second else 1) and g(e, 'b', 0x7D2F, 0x7D31, 0x7D30, 0x7D32) == [(m >> b) & 1 for b in ((6, 4, 2, 0) if second else (7, 5, 3, 1))], bool(second)
    trial('A5', '[7D45]: 0 = next turn uses the first four firings of the pattern, 1 = the second four', 200, half)
    K.fuzz('A6', 0x3CD00, {0x65F6: ('b', B), 0x7D7D: ('b', [5])}, lambda x: {0x7D7D: int(x[0x65F6] == 1)}, 20, text='key-on: [7D7D] = engine stopped')
    K.fuzz('A7', 0x3CD4A, {0xAF3B: ('b', B), 0x7D7C: ('b', B), 0x31DC: ('h', [P(0)])}, lambda x: {0x7D7C: x[0xAF3B]}, 40, text='[7D7C] = last value of "engine has run" [AF3B]')
    # --- B: leak test outputs
    lowp = lambda x, c: 1 if x[0xAC6C] <= F(c) else 0 if x[0xAC6C] > F(c + 4) else None
    K.fuzz('B1', 0x3E2BC, {0xAC6C: ('f', (-40., -35.)), 0x7E5C: ('b', B)}, lambda x: {0x7E5C: lowp(x, 0xC56B4)}, 100, PORT, text='[7E5C] = tank pressure -38.3 or lower (off over -37): output 1 held off')
    K.fuzz('B2', 0x3E4C4, {0xAC6C: ('f', (-40., -35.)), 0x7E62: ('b', B)}, lambda x: {0x7E62: lowp(x, 0xC56BC)}, 100, PORT, text='[7E62] = the same for output 2')
    INB = {0x9723: ('b', [0]), 0xAC6C: ('f', [0.]), 0x96A8: ('b', B), 0x96A9: ('b', B), 0x8F21: ('b', [0, 2, 4, 6])}
    def pat1(x):
        st = 1 if x[0x96A8] == 1 else 2 if x[0x96A9] == 1 else 0; a, b = x[0x7E5A], x[0x7E5B]; done = int(st == 2 and (x[0x7E59] or a >= 55))
        if st == 2 and not done: return {0x7E59: 0, 0x7E5A: a + 1, 0x7E58: int(a < 16)}
        if st == 1 and x[0x8F21] & 4: b = 0 if b >= 46 else b; return {0x7E5B: b + 1, 0x7E58: int(b < 23), 0x7E5A: 0}
        return {0x7E59: done, 0x7E58: 0}
    K.fuzz('B3', 0x3E352, {**INB, 0x7E59: ('b', B), 0x7E5A: ('b', [0, 15, 16, 54, 55]), 0x7E5B: ('b', [0, 22, 23, 45, 46]), 0x7E58: ('b', B)}, pat1, 600, PORT, text='scan-tool tests of output 1: [7E5A] passes of the single pulse, 16 on then off, 55 in all; [7E5B] passes of the blinking test, 23 on, 23 off')
    K.fuzz('B4', 0x3E54C, {**INB, 0x7E61: ('b', [0, 22, 23, 45, 46]), 0x7E60: ('b', B)}, lambda x: (lambda b: {0x7E61: b + 1, 0x7E60: int(b < 23)})(0 if x[0x7E61] >= 46 else x[0x7E61]) if x[0x96A8] == 1 and x[0x8F21] & 2 else {0x7E61: 0, 0x7E60: 0}, 300, PORT, text='[7E61] = passes of the blinking test of output 2')
    # --- C: spark
    K.fuzz('C1', 0x3E8DC, {0x65F1: ('b', [0]), 0x72A0: ('b', (0, 40)), 0x6624: ('f', (200., 700.)), 0x6350: ('f', [20.]), 0x7E78: ('f', [1.])}, lambda x: {0x7E78: ('f', tab(0xAE140, float(x[0x72A0])) - tab(0xAE14C, float(x[0x72A0])))}, 100, text='[7E78] = rpm under which the engine counts as not started again')
    def coils():
        e = K.machine({**PORT, 0x46DCE: 0}); e.call(0x47018); r = g(e, 'b', 0x831D, 0x831C) + g(e, 'h', 0x831A); ok = r == [1, 0, 0]
        for a in (0x47468, 0x4763C, 0x47650, 0x4789C, 0x4767C, 0x47754, 0x46CEA): e.stub(a, r0=0)
        m, s = ri(0, 255), ri(0, 22); puts(e, (0x7E88, 'b', 2), (0x82B8, 'h', m), (0x831D, 'b', 0), (0x831C, 'b', s), (0x8318, 'b', 2)); d = ri(1, 2); e.steps = 0; e.call(0x471E8, regs={4: (s + d) % 24})
        return ok and K.get(e, 0x831C, 'b') == (s + d) % 24 and (d != 1 or K.get(e, 0x831A, 'h') == m), d
    trial('C2', 'spark driver: [831D] = 1 until the first step; [831C] = last crank step 0..23; [831A] = coil mask in use, 0 at start', 60, coils)
    # --- D: timing helpers
    def cap():
        e = K.machine(); t = ch([80., 250.]); old = ri(0, 1); puts(e, (0x6364, 'f', 20.), (0x6350, 'f', t), (0x65FC, 'f', ch([5., 300.])), (0x6624, 'f', ch([500., 9000.])), (0x6810, 'b', 3), (0x7F08, 'b', 1), (0x7F0A, 'b', old), (0x7EFC, 'h', 5)); e.call(0x3EBD8); n = K.get(e, 0x7EEA, 'b')
        return K.get(e, 0x7F0A, 'b') == n and (t > 200 or not n) and K.get(e, 0x7EFC, 'h') == (0 if n and not old else 6), n
    trial('D1', '[7F0A] = last value of the press cap trigger [7EEA]; on a rise the count [7EFC] goes to 0 (only with 250 C coolant here)', 200, cap)
    K.fuzz('D2', 0x3F00C, {0x85D7: ('b', B), 0x7C68: ('b', B), 0x7F05: ('b', [5]), 0x7F06: ('b', [5]), 0x7F0B: ('b', [5]), 0x7EED: ('b', B), 0x6624: ('f', [2000.]), 0x6350: ('f', [80.]), 0x6354: ('f', [20.])}, lambda x: {0x7F05: x[0x85D7], 0x7F06: int(x[0x7C68] == 1), 0x7F0B: x[0x7EED]}, 40, text='[7F05] = last "pedal released"; [7F06] = last "fuel is cut"; [7F0B] = last value of the clutch-lift flag [7EED]')
    K.fuzz('D3', 0x3F368, {0x65BF: ('b', B), 0x7F04: ('b', B), 0x7F02: ('b', [0, 1, 9]), 0x6624: ('f', [2000.]), 0x6350: ('f', [80.])}, lambda x: {0x7F04: x[0x65BF], 0x7F02: 0 if x[0x65BF] or x[0x7F04] else max(x[0x7F02] - 1, 0)}, 80, text='[7F04] = last power steering switch; [7F02] = passes left after it goes off, set to 0 (0x0D2975), so never runs')
    K.fuzz('D4', 0x3FCA2, {0x8910: ('b', B), 0x7F65: ('b', B), 0x6624: ('f', [900.]), 0x6350: ('f', [80.]), 0x6354: ('f', [20.])}, lambda x: {0x7F65: 1 if x[0x8910] else None}, 40, text='[7F65] := 1 once idle control has run')
    K.fuzz('D5', 0x4004A, {0x7F62: ('b', B), 0x6624: ('f', (800., 6000.)), 0x63F8: ('f', (.2, 2.)), 0x679C: ('f', (800., 6000.))}, lambda x: {0x7F62: 1}, 30, text='[7F62] := 1 after the first base timing lookup')
    K.fuzz('D6', 0x4029A, {0x8075: ('b', (0, 3)), 0x7F63: ('b', B), 0x7F60: ('h', [5])}, lambda x: {0x7F63: x[0x8075] >> 1 & 1, 0x7F60: ('h', 0 if x[0x8075] & 2 and not x[0x7F63] else 6)}, 60, text='[7F63] = last value of bit 1 of [8075]')
    SRC = {0x7FA8: 0x8E09, 0x7FA9: 0x65C0, 0x7FAA: 0x5BE2}
    K.fuzz('D7', 0x40478, {**{s: ('b', (0, 2)) for s in SRC.values()}, **{c: ('b', [9]) for c in SRC}}, lambda x: {c: x[s] for c, s in SRC.items()}, 60, text='[7FA8] [7FA9] [7FAA] = last fan level, neutral switch, air conditioning output')
    K.fuzz('D8', 0x42368, {0x8075: ('b', (0, 3)), 0x8078: ('h', [0, 5, 65535]), 0x65C5: ('b', B)}, lambda x: {0x8078: ('h', sat(x[0x8078]) if x[0x8075] & 2 else 0)}, 80, text='[8078] = passes with bit 1 of [8075] on')
    K.fuzz('D9', 0x4248C, {0x6254: ('b', B), 0x807E: ('b', [0, 7, 255]), 0x65C5: ('b', B)}, lambda x: {0x807E: 0 if x[0x6254] else sat(x[0x807E], 255)}, 60, text='[807E] = passes since tip-in fuel was let go')
    # --- E: cold start retard [7FBC] and [8000]
    K.fuzz('E1', 0x4092A, {0x65C0: ('b', B), 0x85D7: ('b', B), 0x7FF2: ('b', [5]), 0x7FF3: ('b', [5])}, lambda x: {0x7FF2: x[0x65C0], 0x7FF3: x[0x85D7]}, 20, text='key-on: [7FF2] = neutral switch, [7FF3] = pedal released')
    K.fuzz('E2', 0x409C0, {0x8970: ('b', [1, 2, 4, 7, 8]), 0x7FF0: ('b', [1, 2, 4, 7, 8]), 0x65C0: ('b', B), 0x85D7: ('b', B), 0x726C: ('b', B), 0x65C5: ('b', B), 0x7FED: ('b', B), 0x7FF2: ('b', B), 0x7FF3: ('b', B)}, lambda x: {0x7FF2: x[0x65C0], 0x7FF3: x[0x85D7], 0x7FED: 1 if x[0x8970] in (4, 7, 8) and x[0x7FF0] not in (4, 7, 8) else None}, 200, text='every pass: [7FF2], [7FF3] again; [7FED] := 1 when the idle target state changes to 4, 7 or 8')
    K.fuzz('E3', 0x40970, {0x65F6: ('b', B), 0x7FEC: ('b', [3]), 0x7FF6: ('b', [3]), 0x7FF1: ('b', [3])}, lambda x: {0x7FEC: 0, 0x7FF6: 0, 0x7FF1: 0} if x[0x65F6] == 1 else {0x7FEC: None, 0x7FF6: None, 0x7FF1: None}, 20, text='engine stopped: [7FEC] [7FF6] [7FF1] := 0')
    K.fuzz('E4', 0x40AF6, {0x67EC: ('h', [100, 65534, 65535]), 0x65FC: ('f', [50., 1001.]), 0x7FEC: ('b', B), 0x7FF6: ('b', B), 0x6354: ('f', [20.]), 0x6624: ('f', [1500.]), 0x6898: ('f', [740.]), 0x3158: ('h', [P(0), P(1)])}, lambda x: {0x7FEC: int(x[0x67EC] == 65535), 0x7FF6: 1 if x[0x65FC] >= 1000 else None}, 100, text='[7FEC] = 65,535 passes since the start, about 9 minutes; [7FF6] := 1 from 1000 km/h, never')
    SL = (0x7E90, 0x7E94, 0x7E98, 0x7E9C)
    K.fuzz('E5', 0x410D4, {**{s: ('f', [-20., -19., 10.]) for s in SL}, 0x7EE4: ('f', [-20.]), 0x7FF5: ('b', [5]), 0x7FF1: ('b', B), 0x726C: ('b', B), 0x85D7: ('b', B), 0x6354: ('f', [20.]), 0x6624: ('f', [1500.]), 0x895C: ('f', [800.])}, lambda x: {0x7FF5: int(any(x[s] <= x[0x7EE4] for s in SL)), 0x7FF1: 1 if x[0x726C] != 1 and not x[0x85D7] else None}, 300, text='[7FF5] = a cylinder is at the timing floor [7EE4]: the cold start retard stops growing; [7FF1] := 1 once the pedal was pressed after the start')
    K.fuzz('E6', 0x410D4, {0x67FC: ('b', B), 0x85D7: ('b', [1]), 0x69E6: ('b', [1]), 0x65C0: ('b', [1]), 0x6624: ('f', [700.]), 0x895C: ('f', [900.]), 0x6354: ('f', (-30., 100.)), 0x7FDA: ('h', [5])}, lambda x: {0x7FDA: ('h', 63750 if x[0x67FC] == 1 else None)}, 60, text='[7FDA] = passes allowed by start coolant in start state 1, 63750 in every cell')
    K.fuzz('E7', 0x415B8, {0x6354: ('f', (-40., 110.)), 0x801C: ('h', [9]), 0x6624: ('f', [1500.]), 0x67EE: ('h', (0, 200))}, lambda x: {0x801C: ('h', tab(0xAE0EC, x[0x6354], 0xBE8AC))}, 200, text='[801C] = seconds after the start that the second cold start retard [8000] may run, by start coolant')
    def ramp():
        e = K.machine(); t, s = ch([-20., 20., 50., 75.]), ri(0, 200); puts(e, (0x6354, 'f', t), (0x67EE, 'h', s), (0x6350, 'f', t), (0x6624, 'f', 1500.), (0x63F8, 'f', .8), (0x65FC, 'f', 30.), (0x62DC, 'f', 10.), (0x8004, 'f', 1.), (0x78B0, 'f', 0.))
        e.call(0x415B8); lim = K.get(e, 0x801C, 'h'); st = K.get(e, 0x801E, 'b'); return (st in (1, 2, 4)) == (s < lim), s < lim
    trial('E8', 'the retard state [801E] is 1, 2 or 4 (running) only under [801C] seconds', 300, ramp)
    K.fuzz('E9', 0x41954, {0x65F6: ('b', B), 0x8035: ('b', [5]), 0x8037: ('b', [5])}, lambda x: {0x8035: 0, 0x8037: 0} if x[0x65F6] == 1 else {0x8035: None, 0x8037: None}, 20, text='engine stopped: [8035], [8037] := 0')
    K.fuzz('E10', 0x41A48, {0x7C9D: ('b', B), 0x8037: ('b', [5]), 0x85D7: ('b', B)}, lambda x: {0x8037: x[0x7C9D]}, 20, text='[8037] = last value of the overrun cut [7C9D]')
    # --- F: knock
    K.fuzz('F1', 0x42F48, {0x7BE2: ('b', B), 0x7BE1: ('b', B), 0x7BE0: ('b', B), 0x3234: ('f', [.5, 1.]), 0x80C0: ('b', [10, 60]), 0x6364: ('f', (-20., 80.)), 0x80BC: ('f', [5.])}, lambda x: {0x80BC: ('f', 0 if x[0x7BE2] and x[0x7BE1] and x[0x7BE0] and x[0x3234] >= .6 and x[0x80C0] > 38 else None)}, 200, text='[80BC] = part by intake air of the learned advance [80B8], table 0x0ADFAC, 0 in every cell')
    K.fuzz('F2', 0x431B0, {0x80C8: ('b', [0, 1, 5]), 0x80CA: ('b', [0]), 0x6350: ('f', [80.]), 0x6364: ('f', [20.])}, lambda x: {0x80CA: int(x[0x80C8] == 0)}, 40, text='[80CA] := 1 when the one-call term [80C4] was given')
    def count():
        e = K.machine(); a, q, l, st, n = ri(0, 1), ch([0., 3.]), ch([0., .8]), ri(0, 1), ri(0, 9); puts(e, (0x80CA, 'b', a), (0x80C4, 'f', q), (0x63F8, 'f', l), (0x6254, 'b', st), (0x80D8, 'h', n), (0x6624, 'f', 2000.), (0x80CC, 'f', 4.)); e.call(0x4322A); c = a and q == 0
        return K.get(e, 0x80D8, 'h') == (n + 1 if c else 0) and K.get(e, 0x80CC, 'f') == 0 and K.get(e, 0x80CA, 'b') == (0 if st or (c and l <= 0) else a), (bool(c), st)
    trial('F3', '[80D8] = passes since the one-call term ended; [80CC] = load limit 0 by rpm; [80CA] clears at the start or at load 0', 200, count)
    K.fuzz('F4', 0x4343C, {0x65F6: ('b', B), 0x5BE3: ('b', B), 0x80ED: ('b', [5])}, lambda x: {0x80ED: x[0x5BE3] if x[0x65F6] == 1 else None}, 30, text='[80ED] = last air conditioning request [5BE3]')
    K.fuzz('F5', 0x43B7C, {0x81AC: ('b', [0, 1, 2, 3]), **{0x818C + 4 * i: ('f', (0., 260.)) for i in range(4)}, 0x81B1: ('b', [9]), 0x81D8: ('b', B), 0x6624: ('f', [3000., 12799., 12801.])},
           lambda x: (lambda h: {0x81B1: 0 if h > 224 else 2 if h > 160 else 4 if h > 128 else 5 if h > 96 else 6 if h > 64 else 7, 0x81D8: int(x[0x6624] >= 12800)})(x[0x818C + 4 * x[0x81AC]]), 400, text='[81B1] = gain step picked for the cylinder just done, 0 to 7; [81D8] = over 12,800 rpm, never')
    K.fuzz('F6', 0x43782, {0x6624: ('f', [3000.]), 0x63F8: ('f', [1.]), 0x81AC: ('b', [0, 1, 2, 3]), 0x81BC: ('b', [5]), **{0x81B2 + i: ('b', [1, 2]) for i in range(4)}}, lambda x: {0x81BC: 0}, 40, text='[81BC] = restart the spread after a change of microphone range: switched off (0x0D298B = 255), 0')
    K.fuzz('F7', 0x450AE, {0x822D: ('b', [0]), 0x8242: ('h', [5]), 0x8244: ('h', [5]), 0x81BA: ('b', B)}, lambda x: {0x8242: ('h', 0), 0x8244: ('h', 0)}, 20, text='probe off (mode 0): [8242], [8244] := 0')
    K.fuzz('F8', 0x45354, {0x822D: ('b', [0]), 0x8228: ('h', [5]), 0x8246: ('h', [5]), 0x81BA: ('b', B), 0x8236: ('b', B)}, lambda x: {0x8228: ('h', 0), 0x8246: ('h', 0)}, 20, text='probe off: [8228], [8246] := 0')
    K.fuzz('F9', 0x45BBC, {0x3234: ('f', [.5, 1.]), 0x822A: ('b', (0, 255)), 0x827D: ('b', [0]), 0x827E: ('b', B)}, lambda x: {0x827E: None, 0x827D: 0}, 60, text='[827E] stays as it was: the probe trigger is switched off (0x0D29A5)')
    # --- G: learned knock values
    def iam():
        e = K.machine(); r, n, kn, m, s = u(500, 4500), ri(0, 45), ri(0, 1), ri(0, 1), ri(0, 1); v, st = .5, .0625; puts(e, (0x6624, 'f', r), (0x8274, 'h', n), (0x81BA, 'b', kn), (0x8278, 'b', m), (0x3234, 'f', v), (0x323C, 'f', st), (0x8280, 'f', 7.), (0x82A0, 'b', s), (0x8290, 'f', .35), (0x8298, 'b', ri(0, 34)))
        e.stub(0xBDBCC, fn=lambda q: 0); e.call(0x45BFE); need = tab(0xAE134, r, 0xBE8AC); step = m and (kn or n >= need)
        return K.get(e, 0x8284, 'h') == need and K.get(e, 0x8274, 'h') == ((0 if step else n + 1) if m else n) and K.get(e, 0x827A, 'b') == int(bool(step)) and g(e, 'f', 0x8280, 0x8270) == ([0, 0] if not m and s else [7, 0]), (m, kn, bool(step), s)
    trial('G1', 'IAM learning: [8274] = firings without knock since the last step, [8284] = how many a step up needs, 16 to 40 by rpm; [8280] = share of a fine knock step given to IAM, 0 in every cell, [8270] = the amount, 0', 500, iam)
    K.fuzz('G2', 0x4592E, {0x65F6: ('b', B), 0x8274: ('h', [9]), 0x6624: ('f', [0.])}, lambda x: {0x8274: ('h', 0 if x[0x65F6] == 1 else None)}, 20, text='engine stopped: [8274] := 0')
    def grid():
        e = K.machine(); i, n, full, md, seen, v, q = ri(0, 36), ri(0, 9), ri(0, 9), ri(0, 1), ri(0, 1), u(-3, 4), u(0, 1); i = min(i, 35); puts(e, (0x3244, 'b', md), (0x829B, 'b', i), (0x829A, 'b', n), (0x8299, 'b', full), (0x3234, 'f', q)); i < 35 and puts(e, (0x3360 + 2 * i, 'b', seen), (0x3248 + 8 * i, 'f', v)); e.call(0x4687A)
        if not md: return g(e, 'b', 0x8299, 0x829A, 0x829B) == [0, 0, 0], 'off'
        if i == 35: return g(e, 'b', 0x8299, 0x829A, 0x829B) == [n, 0, 0], 'end'
        lim = tab(0xAE2D8, q); up = seen and v >= lim; return g(e, 'b', 0x8299, 0x829A, 0x829B) == [full, n + bool(up), i + 1] and abs(K.get(e, 0x82A4, 'f') - lim) < 1e-3, bool(up)
    trial('G3', '[829B] = knock grid cell looked at in this pass; [829A] = cells over the limit so far; [8299] = count of the last full round of 35; [82A4] = limit, 3.75 degrees at IAM 0 to 0.25 at IAM 1', 600, grid)
    # --- H: lists of calls, throttle driver
    def key():
        half = ri(0, 1); e = K.machine({**callees(0x47C40), 0x6B5A: 0, 0x67DC: 0}); e.stub(0x5AA74, r0=ri(0, 1)); puts(e, (0x8EDC, 'b', 0xA5), (0x8324, 'b', 7)); e.call(0x47C40, stop_at=(0x47C66,) if half else ()); return g(e, 'b', 0x8323, 0x8324) == [half, half], half
    trial('H1', '[8324] = 1 while the key-on list runs, 0 after it, the twin of [8323]', 20, key)
    def tick():
        e = K.machine(callees(0x4907C)); n, m = ri(0, 255), ri(0, 255); puts(e, (0x8320, 'b', n), (0x8321, 'b', m)); e.call(0x4907C); return K.get(e, 0x8321, 'b') == ((m + 1) & 255) and K.get(e, 0x8320, 'b') == (n + 1) & 255, n & 15 == 0
    trial('H2', '[8321] = second pass counter of the 8 ms list', 120, tick)
    def timer():
        e = K.machine({0xBE81C: 0, 0xBE82C: 0}); on_, trip = ri(0, 1), ri(0, 1); a, d = ri(5000, 60000), [ch([0, 50, 70, -70]) for _ in range(2)]; b = [int(a * .8) + 2000 + x for x in d]; b = [x & 65535 for x in b]; puts(e, (0x8CA0, 'b', on_), (0x832D, 'b', trip), (0x33A8, 'h', P(3)))
        for p, v in zip((0xFFFFF71A, 0xFFFFF580, 0xFFFFF582), (a, *b)): e.mmio(p, v)
        e.call(0x4B1C4); run = int(on_ and not trip); w = [a, *b] if run else [0, 0, 0]; return K.get(e, 0x832C, 'b') == run and g(e, 'h', 0x8326, 0x8328, 0x832A) == w, (run, K.get(e, 0x832D, 'b'))
    trial('H3', 'timer check at key-off: [832C] = running now; [8326] = tick timer, [8328] and [832A] = the two pulse counters it is compared with', 400, timer)
    LATE = (0x33B8, 0x33C0, 0x33C8, 0x33D0, 0x33D8, 0x33E0, 0x33E8); P2 = tuple(a + 4 for a in LATE)
    def event():
        e = K.machine(); v = [u(1, 80) for _ in range(6)]; cnt = ri(0, 4) * 256; n = ch([0, 3, 9, 10]); c2, off, cr, done, bad = ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 1)
        cnt = ri(0, 2600); puts(e, (0x6242, 'h', cnt), (0x20F4, 'f', v[0]), (0x622C, 'f', v[1]), (0x20FC, 'f', v[2]), (0x8CE0, 'f', v[3]), (0x2150, 'f', v[4]), (0x8D4C, 'f', v[5]), (0x65A2, 'b', c2), (0x8D04, 'b', off), (0x8E98, 'b', 0), (0x726C, 'b', cr), (0x33F0, 'b', done), (0x2508, 'b', bad), (0x33B5, 'b', n)); e.call(0x4B358)
        w = [cnt * F(0x4B4AC)] + v; z = [0] * 7; cause = c2 or off; lat = cause and not cr and n < 10; p2 = bad and not done; same = lambda A_, w_: all(abs(x - y) < 1e-3 for x, y in zip(g(e, 'f', *A_), w_))
        return same(LATE, w if lat else z) and same(P2, w if p2 else z) and K.get(e, 0x33B5, 'b') == n + bool(lat), (bool(lat), bool(p2))
    trial('H4', 'kept throttle readings: [33B8].. = at the last throttle motor event, [33BC].. = when P2119 set: sensor 1, its zero, sensor 2, its zero, target, spring rest, duty', 400, event)
    # --- I: second chip
    CH = {0x6BC4: 0x5F, 0x6BF0: 0, 0x6C6E: 0, 0x6C1E: 0, 0x6C9A: 0}
    def report():
        e = K.machine({**CH, 0x4B6BC: 0, 0x4B880: 0}); a, b, pa, pb, first, st = ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 1), ri(0, 1), ch([0, 430, 500, 1300]); puts(e, (0x8C9C, 'h', st), (0x6ACC, 'b', a), (0x6AD4, 'b', b), (0x8351, 'b', pa), (0x8352, 'b', pb), (0x8350, 'b', 0 if first else 255), (0x834A, 'b', 4), (0x8353, 'b', 3), (0x8CFC, 'b', 0), *[(0x8343 + i, 'b', 1) for i in range(6)]); e.call(0x4B50C)
        over = not first and ((pa and not a) or (pb and not b)); return g(e, 'b', *range(0x8343, 0x8349)) == [0] * 6 and g(e, 'b', 0x8350, 0x8351, 0x8352, 0x8353, 0x834A) == [255, a, b, 0, 0 if over else 4], (first, bool(over))
    trial('I1', 'second chip, each pass: [8343]..[8348] := 0, [8350] = 255 after the first pass, [8351] [8352] = last key-off windows [6ACC] [6AD4]; when one ends the pair number [834A] goes back to 0; [8353] always 0', 400, report)
    def pair():
        e = K.machine(CH); n, inv, wr = ri(0, 5), ri(0, 1), ri(0, 1); d = [ri(0, 255) for _ in range(6)]; puts(e, (0x834A, 'b', n), (0x8349, 'b', inv), (0x6AD6, 'b', wr), (0xA5B8, 'b', 1), (0xA5B9, 'b', d[0]), (0xA594, 'b', 1), (0xA596, 'b', d[1]), (0xA595, 'b', d[2]), (0x979E, 'b', 1), (0x9794, 'b', d[3]), (0xA2A7, 'b', 1), (0xA2A5, 'b', d[4]), (0xA2A4, 'b', d[5])); e.call(0x4B6BC)
        m = 1 if n >= 5 else n + 1; i2 = inv if m > 1 or wr else 1 - inv; p = [(1, 0), (K.rom[0xD600D], d[0]), (d[1], d[2]), (K.rom[0xC473C], d[3]), (d[4], d[5])][m - 1]; p = tuple(255 - x for x in p) if i2 and m > 1 else p
        return K.get(e, 0x834A, 'b') == m and g(e, 'b', *range(0x8343, 0x8348)) == [int(i == m - 1) for i in range(5)] and tuple(g(e, 'b', 0x8330, 0x8331)) == p, (m, i2)
    trial('I2', '[834A] = pair in turn 1..5, [8343]..[8347] = pair 1..5 was sent in this pass, [8330] [8331] = the two bytes sent', 300, pair)
    def back():
        e = K.machine(CH); r13, r14, a, b, inv, m, s = [ri(0, 255) for _ in range(4)] + [ri(0, 1), ri(1, 5), ri(0, 5)]; e.stub(0x6BC4, fn=lambda q: q.R.__setitem__(0, r13 if q.R[4] & 255 == 13 else r14)); e.stub(0x6C9A, fn=lambda q: (q.write(q.R[5], 1, a), q.write(q.R[6], 1, b), 0)[2])
        puts(e, (0x8343 + s, 'b', 1), (0x8336, 'b', m), (0x8349, 'b', inv)); e.call(0x4B5EC); t = inv and s; x, y = (255 - a, 255 - b) if t else (a, b); w = [0] * 10; w[2 * m - 2:2 * m] = [x, y]
        return g(e, 'b', 0x8333, 0x8334, 0x8335, 0x8337, 0x8342) == [a, b, r13, r13, r14] and g(e, 'b', *range(0x8338, 0x8342)) == w, (m, bool(t))
    trial('I3', 'answer: [8333] [8334] raw bytes, [8335] = [8337] = register 13, [8342] = register 14, [8338]..[8341] = answers 1..5, two bytes each, turned back if sent inverted', 400, back)
    def wrong():
        e = K.machine(CH); c, t, oc, ot, n = ri(0, 9), ri(0, 1), ri(0, 9), ri(0, 1), ri(1, 5); oc = ch([c, oc]); puts(e, (0x6ACB, 'b', t), (0x834C, 'b', oc), (0x834D, 'b', ot), (0x834B, 'b', n)); e.call(0x4B880, regs={4: c}); go = oc == c and ot >= t; m = (n + 1 if n < 5 else 1) if go else K.rom[0x63FB1 + c]; q = K.rom[0x63F0C + 15 * c + 3 * (m - 1):][:3]
        return g(e, 'b', 0x834B, 0x834D) == [m, ot if go else t] and K.get(e, 0x8348, 'b') == int(not q[2]) and (q[2] or g(e, 'b', 0x8330, 0x8331) == list(q[:2])), (go, bool(q[2]))
    trial('I4', 'key-off test with a wrong pair on purpose: [834B] = pair 1..5, [834D] = try number it began with, [8348] = a pair was sent', 400, wrong)
    # --- J: fuel pump, starter
    K.fuzz('J1', 0x4B970, {0x4130: ('f', [12.]), 0x8364: ('h', [3]), 0x836E: ('h', [3])}, lambda x: {0x8364: ('h', 65535), 0x836E: ('h', 65535)}, 10, {0x80C6: 0}, text='key-on: [8364], [836E] := FFFF')
    K.fuzz('J2', 0x4BC28, {0x65D2: ('b', B), 0x65A9: ('b', B), 0x726C: ('b', B), 0x8364: ('h', [0, 9, 10, 65535]), 0x8367: ('b', [0, 4, 5]), 0x836B: ('b', B), 0x836E: ('h', [0, 7, 65535]), 0x8376: ('b', [5])},
           lambda x: (lambda c: {0x8376: x[0x836B], 0x836B: c, 0x8364: ('h', 0 if c else sat(x[0x8364])), 0x836E: ('h', 0 if c and not x[0x836B] else sat(x[0x836E]))})(int(x[0x65D2] == 1 and x[0x8364] >= 10 and x[0x8367] < 5 and x[0x65A9] == 1 and x[0x726C] != 1)), 500, text='fuel pump retry: [836B] = a try starts now, [8376] = its last value, [8364] = passes since the last try (10 needed), [836E] = passes since the pump was stopped for it')
    def ptest():
        e = K.machine(PORT); on_, n, k = ri(0, 3) > 0, ch([0, 46, 47, 93, 94, 140, 141, 200]), ch([0, 62, 255]); puts(e, (0x8F1D, 'b', 128 * on_), (0x96A8, 'b', 1), (0x8372, 'b', n), (0x8366, 'b', k), (0x4130, 'f', 13.)); e.call(0x4BA1A); q = 0 if n >= 141 else n
        return K.get(e, 0x8366, 'b') == sat(k, 255) and K.get(e, 0x8372, 'b') == (q + 1 if on_ else 0) and (not on_ or g(e, 'b', 0x8368, 0x8369) == [int(q >= 47), int(q >= 94)]), (bool(on_), q)
    trial('J3', '[8366] = 32 ms passes since power-on; [8372] = passes of the scan-tool pump test: off, 33 %, 100 %, 1.5 s each', 300, ptest)
    K.fuzz('J4', 0x4BCEC, {0x8E98: ('b', B), 0x65FC: ('f', [0., 5.]), 0x8377: ('b', B), 0x6354: ('f', [20.])}, lambda x: {0x8377: 0 if x[0x8E98] else 1 if x[0x65FC] >= 4 else None}, 60, text='[8377] = the car has driven (4 km/h) since key-on')
    K.fuzz('J5', 0x4BD7A, {0x8377: ('b', B), 0x65FC: ('f', [0., 5.]), 0x8370: ('h', [0, 9, 65535])}, lambda x: {0x8370: ('h', sat(x[0x8370]) if x[0x8377] and x[0x65FC] <= 4 else 0)}, 60, text='[8370] = seconds standing after a drive')
    def flow():
        e = K.machine(); r, t, v, p, en = u(600, 7000), u(500, 20000), u(9, 14), u(-500, 1000), ch([0., .1]); puts(e, (0x6624, 'f', r), (0x7D94, 'f', t), (0x4130, 'f', v), (0x6210, 'f', p), (0x7A14, 'f', en), (0x8360, 'f', o := u(-60, 60)), (0x8374, 'b', a := ri(0, 1)), (0x8375, 'b', b := ri(0, 1))); e.call(0x4BDAA); now = K.get(e, 0x8360, 'f')
        w = [T.b2f(T.f2b(t * F(0xD6028) * r * 1.2e-7)), 90. if en else 0.]; ok = abs(K.get(e, 0x835C, 'f') - w[0]) < .01 * w[0] and K.get(e, 0x8358, 'f') == w[1]; l1, l2 = tab(0xAE774, v, 0xBE8E4, p), tab(0xAE788, v, 0xBE8E4, p); a = hyst(now, l1, l1 - 1, a); b = hyst(now, l2, l2 - 1, b)
        return ok and g(e, 'b', 0x8374, 0x8375) == [a, b] and g(e, 'b', 0x8368, 0x8369) == ([1, 1] if a else [0, 1] if b else [1, 0]), (a, b, en > 0)
    trial('J6', 'fuel pump step: [835C] = fuel flow now, l/h; [8358] = 90 l/h added while after-start fuel runs; [8374] = flow over the 100 % line, [8375] = over the 67 % line', 400, flow)
    def second():
        e = K.machine(PORT); s, n = [ri(0, 1) for _ in range(6)], ch([0, 5, 374, 375]); puts(e, (0x8E98, 'b', 0), (0x69A9, 'b', s[0]), (0x69AA, 'b', s[1]), (0x905B, 'b', s[2]), (0x905A, 'b', s[3]), (0x9059, 'b', s[4]), (0x9058, 'b', s[5]), (0x65C0, 'b', 1), (0x65C5, 'b', ri(0, 1)), (0x9070, 'b', ri(0, 1)), (0x9071, 'b', ri(0, 1)), (0x9074, 'h', 9), (0x36C4, 'b', ch([0, 170])), (0x9076, 'h', n)); e.call(0x60044); o = K.get(e, 0x9070, 'b')
        return K.get(e, 0x9076, 'h') == (n + 1 if o == 1 and not s[3] else 0), (o, s[3])
    trial('J7', '[9076] = passes the second starter output is on while the starter itself is off', 600, second)
    K.fuzz('J8', 0x601C2, {0x65D1: ('b', B), 0x9073: ('b', [0, 1, 2, 255])}, lambda x: {0x9073: sat(x[0x9073], 255) if x[0x65D1] == 1 else 0}, 60, text='[9073] = passes with the starter switch on')
    K.fuzz('J9', 0x6035A, {0x8E98: ('b', B), 0x4494: ('h', (300, 60000)), 0x9084: ('f', [5.])}, lambda x: {0x9084: ('f', 0 if x[0x8E98] else 30e6 / (4 * x[0x4494]))}, 200, text='[9084] = rpm shown by the rev counter output, from its own period')
    K.fuzz('J10', 0x60308, {0x65F6: ('b', B), 0x9084: ('f', [5.])}, lambda x: {0x9084: ('f', 0 if x[0x65F6] == 1 else None)}, 20, text='engine stopped: [9084] := 0')
    # --- L: tumble valves and Cruise choice
    K.fuzz('L1', 0x60608, {0x65FC: ('f', (0., 200.)), 0x9100: ('f', (0., 12000.)), 0x909C: ('f', [5.]), 0x36D0: ('f', [200.])}, lambda x: {0x909C: ('f', 0 if (d := (x[0x9100] + x[0x65FC]) / 1000 / 3600 * 64) >= .2 else d)}, 300, text='[909C] = km driven but not yet added to [36D0], 0 to 0.2')
    K.fuzz('L2', 0x606A6, {0x9108: ('h', [22, 23]), 0x90BD: ('b', [1]), 0x65BD: ('b', [1]), 0x9094: ('f', [30.]), 0x90C2: ('b', B), 0x90BA: ('b', B), 0x90B8: ('h', [0, 1]), 0x90B6: ('h', [7])}, lambda x: {0x90B8: ('h', None if x[0x9108] == 22 else x[0x90B8] + 1 if x[0x90C2] and x[0x90BA] else 0), 0x90B6: ('h', None if x[0x9108] == 22 else 8 if x[0x90C2] and not x[0x90BA] else 0)}, 100, text='[90B8] = steps of 24 passes the relief pulse has lasted; at 1 the hold time [90B6] goes back to 0')
    K.fuzz('L3', 0x6081C, {0x910F: ('b', [5])}, lambda x: {0x910F: 1}, 5, {0x61468: 0, 0x61428: 0}, text='key-on: [910F] := 1')
    K.fuzz('L4', 0x60AC4, {0x65F6: ('b', B), 0x910F: ('b', B), 0x90BD: ('b', [1])}, lambda x: {0x910F: int(x[0x65F6] == 1)}, 40, {0x61468: 0, 0x61428: 0}, text='[910F] = engine stopped, last pass')
    ST = {0x6468: ('f', (0., 200.)), 0x646C: ('f', (0., 200.)), 0x21BC: ('f', [160.]), 0x21C4: ('f', [150.]), 0x21AC: ('f', [50.]), 0x21B4: ('f', [60.])}
    ends = lambda x: [(x[0x6468], x[0x21BC], x[0x21AC]), (x[0x646C], x[0x21C4], x[0x21B4])]
    top = lambda v, h, o: 1 if v > h - 35 else o if v > h - 36 else 0
    low = lambda v, l, o, a, b: 1 if l + a > v else o if l + b > v else 0
    def stops(x):
        (v, h, l), (w, i, m) = ends(x); q = [top(v, h, x[0x911B]), top(w, i, x[0x911C]), low(v, l, x[0x911D], -10, -5), low(w, m, x[0x911E], -10, -5)]; return {0x911B: q[0], 0x911C: q[1], 0x911D: q[2], 0x911E: q[3], 0x90C5: q[0] | q[1], 0x90C6: q[2] | q[3]}
    K.fuzz('L5', 0x60912, {**ST, **{a: ('b', B) for a in range(0x911B, 0x911F)}}, stops, 1500, text='[911B] [911C] = valve 1, 2 within 35 of its learned open end; [911D] [911E] = valve 1, 2 more than 10 BELOW its learned closed end; [90C5], [90C6] = either')
    K.fuzz('L6', 0x609DA, {**ST, 0x911F: ('b', B), 0x9120: ('b', B)}, lambda x: (lambda q: {0x911F: q[0], 0x9120: q[1], 0x90C7: q[0] | q[1]})([low(v, l, x[o], 1, 2) for (v, h, l), o in zip(ends(x), (0x911F, 0x9120))]), 1500, text='[911F] [9120] = valve 1, 2 within 1 of its learned closed end (off from 2)')
    K.fuzz('L7', 0x60C04, {0x6458: ('f', (0., 100.)), 0x645C: ('f', (0., 100.)), 0x90E8: ('f', (2500., 3500.)), 0x9111: ('b', B), 0x90D4: ('f', [5.]), 0x90D8: ('f', [5.])}, lambda x: {0x90D4: ('f', min(x[0x6458], x[0x645C])), 0x90D8: ('f', max(x[0x6458], x[0x645C])), 0x9111: hyst(x[0x90E8], 3000, 2900, x[0x9111])}, 300, text='[90D4] = less open valve, [90D8] = more open valve, %; [9111] = 3000 rpm or more (off under 2900): firmer holding duty')
    K.fuzz('L8', 0x60ECC, {0x65F6: ('b', B), 0x9121: ('b', B), 0x9114: ('b', B), 0x9115: ('b', B), 0x90E4: ('f', (-43., -36.)), 0x9118: ('b', B), 0x90E8: ('f', [2000.]), 0x85E4: ('f', [50.])}, lambda x: {0x9115: 0 if x[0x65F6] == 1 else 1 if not x[0x9121] and not x[0x9114] else None, 0x9118: 1 if x[0x90E4] < -40 else 0 if x[0x90E4] >= -39 else x[0x9118]}, 400, text='[9115] = the pedal was pressed since the start; [9118] = intake air under -40 C')
    def keyoff():
        e = K.machine(PORT); q = dict(v=ri(0, 4) > 0, i=ri(0, 4) == 0, n=ch([5, 50, 51]), d=ri(0, 1), f=ch([0, 0, 2]), c=ri(0, 1), t=ch([-45., 20.]), o=ch([0, 24, 25]), l=ch([0, 48, 49, 399, 400])); puts(e, (0x90BD, 'b', q['v']), (0x9112, 'b', q['i']), (0x9122, 'b', q['n']), (0x90BF, 'b', q['d']), (0x910A, 'b', q['f']), (0x90BC, 'b', q['c']), (0x217C, 'f', q['t']), (0x90AC, 'h', q['o']), (0x90AE, 'h', q['l']), (0x9110, 'b', 5)); e.call(0x61294)
        act = q['v'] and not q['i'] and q['n'] > 50; fin = act and (q['d'] or q['f'] == 2 or (q['c'] and (q['t'] < -40 or q['o'] >= 25))); run = int(act and not fin); return g(e, 'b', 0x90BF, 0x90C0, 0x9110) == [int(bool(fin)), run, run], (bool(act), bool(fin))
    trial('L9', 'after key-off: [90C0] = the closing and opening move is running, [90BF] = it is done, [9110] = last value of [90C0]', 600, keyoff)
    # --- M: cams
    K.fuzz('M1', 0x61626, {0x6350: ('f', [49., 51.]), 0x913A: ('b', B), 0x9130: ('h', [5, 65535])}, lambda x: (lambda m: {0x913A: m, 0x9130: ('h', sat(x[0x9130]) if m else x[0x9130])})(int(x[0x913A] or x[0x6350] >= 50)), 60, text='[913A] := 1 once coolant has reached 50 C')
    K.fuzz('M2', 0x61C04, {0x65F6: ('b', B), 0x91B8: ('h', [5]), 0x91BA: ('h', [5])}, lambda x: {0x91B8: ('h', 0 if x[0x65F6] == 1 else None), 0x91BA: ('h', 0 if x[0x65F6] == 1 else None)}, 20, text='engine stopped: [91B8], [91BA] := 0')
    LS = {0x91BC: 0x8E09, 0x91BD: 0x5BE2, 0x91BE: 0x65BF, 0x91BF: 0x65C0}
    K.fuzz('M3', 0x61DA0, {0x9124: ('b', B), 0x915C: ('f', [0., .9, -1.1]), 0x9160: ('f', [0., .9, -1.1]), 0x91B8: ('h', [0, 9, 65535]), **{a: ('b', [0, 0, 0, 1]) for p in LS.items() for a in p}}, lambda x: {0x91B8: ('h', sat(x[0x91B8]) if x[0x9124] and abs(x[0x915C]) <= 1 and abs(x[0x9160]) <= 1 and all(x[a] == x[b] for a, b in LS.items()) else 0)}, 1500, {0x317C: 0, 0x3190: 0}, text='[91B8] = passes with both cams still and no switch of fan, A/C, steering or neutral')
    K.fuzz('M4', 0x61E70, {0x971B: ('b', B), 0x91B6: ('b', B), 0x91B4: ('b', B), 0x36D8: ('f', [20.]), 0x36E0: ('f', [22.]), 0x9154: ('f', [20., 20.4, 19.6, 21.]), 0x9158: ('f', [22., 22.4, 21.6, 21.]), 0x91BA: ('h', [0, 9, 65535])}, lambda x: {0x91BA: ('h', sat(x[0x91BA]) if not x[0x971B] and not x[0x91B6] and x[0x91B4] and abs(x[0x9154] - 20) < .5 and abs(x[0x9158] - 22) < .5 else 0)}, 1500, {0x317C: 0, 0x3190: 0}, text='[91BA] = passes with both rest angles within 0.5 degrees of the learned ones')
    K.fuzz('M5', 0x61FEA, {0x91D7: ('b', [1, 4, 5, 6]), 0x91D8: ('b', [9])}, lambda x: {0x91D8: x[0x91D7]}, 40, {0x622A0: 0}, text='[91D8] = last value of the duty source [91D7]')
    def stroke(x):
        if x[0x91DC] != 1: return {0x91D9: None, 0x91DA: None, 0x91DB: None}
        n, h, c, r = x[0x91D9], x[0x91DA], x[0x91DB], 1
        if n >= 3: n = 0; (h, c) = (1, c) if not h else (0, c + 1); r = int(c < 5)
        return {0x91D9: n + 1, 0x91DA: h, 0x91DB: c, 0x91DC: r}
    K.fuzz('M6', 0x62310, {0x91DC: ('b', B), 0x91D9: ('b', [0, 1, 2, 3, 9]), 0x91DA: ('b', B), 0x91DB: ('b', [0, 2, 3, 4])}, stroke, 300, {0x616E4: 0}, text='cleaning strokes: [91D9] = passes in this half, 3 each; [91DA] = 0 at 95 % duty, 1 at 9.36 %; [91DB] = strokes done, 5 in all')
    K.fuzz('M7', 0x62A8E, {0x8E38: ('f', (-30., 100.)), 0x9278: ('h', [5]), 0x67EC: ('h', [9])}, lambda x: {0x9278: ('h', 0)}, 30, text='[9278] = passes the cams are held at 0 after a hot stop: table 0 in every cell')
    K.fuzz('M8', 0x6297E, {0x927B: ('b', [0, 9]), 0x65FC: ('f', (0., 200.)), 0x64D8: ('f', (0., 100.)), 0x6624: ('f', (500., 7000.))}, lambda x: {0x927B: 0}, 100, text='[927B] = passes with the speed under 0: stays 0')
    K.fuzz('M9', 0x62EEC, {0x9284: ('f', [5.]), 0x9280: ('f', [5.])}, lambda x: {0x9284: ('f', 40), 0x9280: ('f', 40)}, 5, text='key-on: [9284] := 40 %')
    def hold():
        e = K.machine(); t, c, n, ok, er, d = [u(5, 30), u(5, 30)], [u(900, 950), u(900, 950)], ch([5, 62, 63, 64, 65535]), ri(0, 1), ch([.5, 3.]), ch([0., 5.]); still = ri(0, 1)
        puts(e, (0x6624, 'f', 2000.), (0x9230, 'f', t[0]), (0x9234, 'f', t[1]), (0x9298, 'f', t[0] + er), (0x929C, 'f', t[1]), (0x9238, 'f', 3.), (0x91F9, 'b', ok), (0x92A8, 'h', n), (0x9164, 'f', c[0]), (0x9168, 'f', c[1]), (0x916C, 'f', c[0] + 1), (0x9170, 'f', c[1] + 1), (0x92A0, 'f', c[0] + (0 if still else 9)), (0x92A4, 'f', c[1] + (0 if still else 9)),
             (0x91C4, 'f', 45.), (0x91C8, 'f', 45.), (0x9280, 'f', 40.), (0x9284, 'f', 40.), (0x9288, 'f', 40.), (0x928C, 'f', 40.), (0x91E0, 'f', d), (0x91E4, 'f', d), (0x9290, 'f', 1.)); e.call(0x62F08)
        st = ok and er < 2; m = (sat(n) if st else 0); q = g(e, 'f', 0x92A0, 0x92A4, 0x9284, 0x928C); go = st and m > 63
        return K.get(e, 0x92A8, 'h') == m and abs(q[0] - c[0] - 1) < 1e-3 and abs(q[1] - c[1] - 1) < 1e-3 and q[2] == q[3] and (q[2] > 40) == bool(go and still and d) and abs(K.get(e, 0x9290, 'f') - (t[1] if go else 1.)) < 1e-3, (bool(go), still, d > 0)
    trial('M10', 'learning of the hold duty: [92A8] = passes with a steady target (64 needed); [92A0] [92A4] = cam angles one pass ago; [9284] = learned hold duty of cam 2 before it is copied to [928C]; [9290] = cam target when it was last learned', 800, hold)
    for s, en, er_, f_, fl, pt, o in (('M11', 0x63150, 0x9184, 0x92BC, 0x92CC, 0x92B4, 0x92AC), ('M12', 0x631FC, 0x9188, 0x92C0, 0x92CD, 0x92B8, 0x92B0)):
        K.fuzz(s, en, {0x91F9: ('b', B), er_: ('f', (-12., 12.)), f_: ('f', (-12., 12.)), 0x6624: ('f', [2500.]), 0x912C: ('f', [90.]), fl: ('b', [5]), pt: ('f', [5.]), o: ('f', [5.])}, lambda x, a=er_, b=f_, c=fl, d=pt, o=o: (lambda go: {c: int(go), d: ('f', x[b] * (1.5 if x[b] < 0 else 1.25) if go else 0), o: ('f', x[b] * (1.5 if x[b] < 0 else 1.25) if go else 0)})(x[0x91F9] == 1 and abs(x[a]) > 5 and abs(x[b]) > 5), 400, text=f'[{fl:04X}] = quick duty part on: error and its fast part both over 5 degrees; [{pt:04X}] = that part before rpm and oil temperature')
    for s, en, er_, l in (('M13', 0x632A8, 0x9184, 0x92D8), ('M14', 0x63312, 0x9188, 0x92DC)): K.fuzz(s, en, {er_: ('f', (-12., 12.)), l: ('f', (-12., 12.))}, lambda x, a=er_, b=l: {b: ('f', x[a])}, 60, text=f'[{l:04X}] = cam error one pass ago')
    K.fuzz('M15', 0x62C42, {0x6624: ('f', (7800., 8400.)), 0x927C: ('b', B), 0x63F8: ('f', [1.])}, lambda x: {0x927C: hyst(x[0x6624], 8200, 8000, x[0x927C])}, 200, text='[927C] = 8200 rpm or more, off under 8000: never with the rev limit')
    K.done()
