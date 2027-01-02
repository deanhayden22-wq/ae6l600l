#!/usr/bin/env python3
"""Item 811 (plan row 611): cells written by 0x06B000..0x06EFFF: front heater, pedal and brake contact checks, air pump and valve tests, stuck cruise button, vapour valve line, crank signal.
   python3 scripts/trace/emu_small_check_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_idle_cells as M
K = Kit(811); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W = lambda a: int.from_bytes(K.rom[a:a + 2], 'big')
F = lambda a: T.b2f(int.from_bytes(K.rom[a:a + 4], 'big'))
DTC = {0x9ED90: 0, 0x9EDEC: 0, 0x9EE48: 0}


def put32(e, a, v): K.put(e, a, 'h', v); K.put(e, a + 2, 'h', v ^ 0xFFFF)
def get32(e, a):
    v, i = K.get(e, a, 'h'), K.get(e, a + 2, 'h'); return v if v ^ i == 0xFFFF else -1


def trial(sec, text, n, one):
    """one() -> (ok, class): every trial must be ok and more than one class must be seen"""
    bad, seen = 0, set()
    for _ in range(n):
        ok, c = one(); bad += not ok; seen.add(c)
    K.trials += n; K.report(sec, bad == 0 and len(seen) > 1, f'{text}: {n} trials, {bad} differ, {len(seen)} cases seen')


def copies(sec, save, back, reset, V, M_, text):
    bad = 0
    for _ in range(20):
        e = K.machine(); v = {a: ri(0, 65535) for a in V}; m = {a: ri(0, 1) for a in M_}
        for a, x in v.items(): put32(e, a, x)
        for a, x in m.items(): K.put(e, a, 'h', P(x))
        e.call(save); bad += any(get32(e, a + 4) != x for a, x in v.items()) + any(K.get(e, a + 2, 'h') != P(x) for a, x in m.items())
        for a in V: put32(e, a, 0)
        for a in M_: K.put(e, a, 'h', P(9))
        e.steps = 0; e.call(back); bad += any(get32(e, a) != x for a, x in v.items()) + any(K.get(e, a, 'h') != P(x) for a, x in m.items())
    e = K.machine(); e.call(reset); bad += any(get32(e, a + i) for a in V for i in (0, 4)) + any(K.get(e, a + i, 'h') != P(1) for a in M_ for i in (0, 2))
    K.trials += 21; K.report(sec, bad == 0, f'{text}: copies 4 and 2 bytes on, saved and brought back; reset gives values 0 and marks 1; {bad} differ')


if __name__ == '__main__':
    random.seed(811)
    # --- A: front heater
    LIM, CNT = F(0xC52AC), K.rom[0xC479D]
    def heat():
        e = K.machine(DTC); r, al, b, g = u(0, 2 * LIM), ri(0, 3) > 0, ri(CNT - 2, CNT + 1), ri(CNT - 2, CNT + 1); put32(e, 0x2474, 7); K.put(e, 0x247C, 'h', P(1))
        for a, k, v in ((0x40C8, 'f', r), (0x9540, 'b', al), (0x9546, 'b', b), (0x9547, 'b', g)): K.put(e, a, k, v)
        e.call(0x6B5AE); done = al and (b if r > LIM else g) >= CNT; v, m = get32(e, 0x2474), K.get(e, 0x247C, 'h')
        return (abs(v - r) <= 1 and m == P(0)) if done else (v == 7 and m == P(1)), (done, r > LIM)
    if on('A'):
        trial('A1', f'[2474] = front sensor resistance in ohms at the end of the P0030 test (limit {LIM:g}), [247C] = 0 then', 200, heat)
        copies('A2', 0x6B4A4, 0x6B484, 0x6B716, [0x2474], [0x247C], 'P0030 result')
        copies('A3', 0x6B82C, 0x6B7F4, 0x6BA6A, [0x2480, 0x2488], [0x2490, 0x2494], 'P0031 and P0032 results')
    K.fuzz('A4', 0x6B872, {0x5C44: ('b', B), 0x954C: ('b', [5])}, lambda x: {0x954C: x[0x5C44]}, 10, stubs={0x584C8: 1, 0x582D2: 1}, text='[954C] = checks allowed, [5C44] = 1, no stored fault that forbids it')
    K.fuzz('A5', 0x6B872, {0x5C44: ('b', B), 0x954C: ('b', [5])}, lambda x: {0x954C: 0}, 5, stubs={0x584C8: 0, 0x582D2: 1}, text='[954C] = 0 under 10.9 V')
    def line():
        e = K.machine(DTC); al, bit, duty, c1, c2 = ri(0, 4) > 0, ri(0, 1), u(0, 100), ch([0, 5, 249, 250, 251]), ch([0, 5, 499, 500, 501])
        for a, k, v in ((0x954C, 'b', al), (0x5C14, 'f', duty), (0x9548, 'h', c1), (0x954A, 'h', c2), (0x2490, 'h', P(1)), (0x2494, 'h', P(1))): K.put(e, a, k, v)
        put32(e, 0x2480, 777); put32(e, 0x2488, 777); e.mmio(A(0xF76C), 0x400 * bit); e.call(0x6B8B6)
        w1 = c1 + 1 if al and bit and duty < 87.5 else 0; w2 = c2 + 1 if al and not bit and duty >= 12.5 else 0
        ok = (K.get(e, 0x9548, 'h'), K.get(e, 0x954A, 'h')) == (w1, w2); e.steps = 0; e.call(0x6B93C)
        r1 = w1 if al and (w1 > 250 or not bit) else None; r2 = w2 if al and (w2 > 500 or bit) else None
        ok &= (get32(e, 0x2480), K.get(e, 0x2490, 'h')) == ((777, P(1)) if r1 is None else (r1, P(0))) and (get32(e, 0x2488), K.get(e, 0x2494, 'h')) == ((777, P(1)) if r2 is None else (r2, P(0)))
        return ok, (r1 is None, r2 is None, w1 > 250, w2 > 500)
    if on('B'): trial('B1', '[9548], [954A] count 4 ms passes with the heater line wrong for P0031 / P0032; the kept values [2480], [2488] are those counts at the last judgement, [2490], [2494] = 0 then', 500, line)
    # --- C: pedal and brake contacts
    K.fuzz('C1', 0x6C448, {0x8CAA: ('b', B), 0x249C: ('h', [P(0)] * 5 + [P(1)]), 0x249E: ('h', [P(0)] * 5 + [P(1)]), 0x24A0: ('h', [P(0)] * 5 + [P(1)]), 0x24A2: ('h', [P(0)] * 5 + [P(1)]), 0x233C: ('h', [P(0)] * 5 + [P(1)])},
           lambda x: {0x9584: int(x[0x8CAA] == 1 and all(x[a] >> 8 == 0 for a in (0x249C, 0x249E, 0x24A0, 0x24A2, 0x233C)))}, 200, text='[9584] = pedal sensors may be compared')
    K.fuzz('C2', 0x6C3CE, {0x9584: ('b', [1, 5])}, lambda x: {0x9584: 0}, 3, text='[9584] = 0 at start')
    def p2138():
        e = K.machine(); al, c, far = ri(0, 1), ri(12, 17), ri(0, 1); K.put(e, 0x9584, 'b', al); K.put(e, 0x9580, 'h', c)
        for a in (0x21FC, 0x21FE): K.put(e, a, 'h', P(0))
        K.put(e, 0x64A0, 'f', 60. if far else 30.); K.put(e, 0x64A4, 'f', 30.); e.call(0x6C4A2); return K.get(e, 0x9585, 'b') == (al and not far and c >= 15), (al, far, c >= 15)
    if on('C'): trial('C3', '[9585] = 1 once the two pedal sensors agreed in 15 passes', 200, p2138)
    for s, f, low, cnt, n in (('C4', 0x6C790, 0x9598, 0x9590, 4), ('C5', 0x6C80A, 0x9599, 0x9594, 13), ('C6', 0x6C9B8, 0x95A4, 0x959C, 4), ('C7', 0x6CA32, 0x95A5, 0x95A0, 13)):
        if s in ('C6',): n = W(0xC480A + 8)
        if s in ('C7',): n = W(0xC480A + 12)
        for state in (0, 1, 2):
            bad = state == (1 if s in ('C4', 'C6') else 2)
            K.fuzz(f'{s}{state}', f, {0x8CAA: ('b', B), 0x233C: ('h', [P(0), P(0), P(1)]), cnt: ('h', [n - 2, n - 1, n, n + 1])}, lambda x, low=low, cnt=cnt, n=n, bad=bad: {low: int(x[0x8CAA] == 1 and x[0x233C] >> 8 == 0 and not bad and x[cnt] >= n)}, 60,
                   stubs={0x5900: state}, text=f'[{low:04X}] = 1 after {n} good passes, signal state {state}')
    K.fuzz('C8', 0x6CE5E, {0x24A4: ('h', [P(0), P(1)])}, lambda x: {0x95C5: int(x[0x24A4] >> 8 == 0)}, 10, stubs={0x584C8: 1}, text='[95C5] = brake contacts may be compared')
    K.fuzz('C9', 0x6CE5E, {0x24A4: ('h', [P(0), P(1)])}, lambda x: {0x95C5: 0}, 5, stubs={0x584C8: 0}, text='[95C5] = 0 under 10.9 V')
    def edge():
        e = K.machine(); h = {a: ri(0, 1) for a in (0x5FC4, 0x5FC5, 0x95CB, 0x95CC)}; K.put(e, 0x95C9, 'b', 0)
        for a, v in h.items(): K.put(e, a, 'b', v)
        e.call(0x6CE8A); a, b, pa, pb = h.values(); w = 1 if a and not pa else 2 if pa and not a else 3 if b and not pb else 4 if pb and not b else 0
        return K.get(e, 0x95C9, 'b') == w, w
    if on('C'): trial('CA', '[95C9] = brake contact that changed last: 1 / 2 [5FC4] on / off, 3 / 4 [5FC5] on / off', 100, edge)
    K.fuzz('CB', 0x6CDDC, {0x95C9: ('b', [1, 2, 3])}, lambda x: {0x95C9: 0}, 4, text='[95C9] = 0 at start')
    # --- D: air pump and valve
    V = [0x24A8, 0x24B0, 0x24B8, 0x24C0, 0x24C8, 0x24D0]; MK = [0x24D8, 0x24DC, 0x24E0]; kpa = lambda x: int(x * .133300 * 100)
    near = lambda a, b: abs(a - b) <= 2
    if on('D'): copies('D1', 0x6D770, 0x6D712, 0x6D8A2, V, MK, 'pump and valve test results')
    def keyoff():
        e = K.machine(DTC); p, n1, n2, t, off, pump = u(700, 1000), ri(154, 158), ri(154, 158), ri(154, 158), ri(0, 4) > 0, ri(0, 4) == 0
        for a, k, v in ((0xA75E, 'b', off), (0x8E46, 'b', pump), (0x6570, 'f', p), (0x9620, 'h', t), (0x962A, 'h', n1), (0x962C, 'h', n2), (0x24D8, 'h', P(1))): K.put(e, a, k, v)
        put32(e, 0x24A8, 1); put32(e, 0x24B0, 1); e.call(0x6E0D4); done = off and not pump and t >= 156 and (n1 if p > 850 else n2) >= 156
        v, l, m = get32(e, 0x24A8), get32(e, 0x24B0), K.get(e, 0x24D8, 'h'); return (near(v, kpa(p)) and near(l, kpa(850)) and m == P(0)) if done else (v, l, m) == (1, 1, P(1)), (done, p > 850)
    def after():
        e = K.machine(DTC); p0, p = u(700, 800), u(700, 900); t = ri(91, 249); bad = p > p0 + 50; done_now = t + 1 >= 250 and bad
        t = ch([249, 249, 120, 90]); prev = 1 if t > 94 else 0
        for a, k, v in ((0x8E46, 'b', 0), (0x6570, 'f', p), (0x95FC, 'f', p0), (0x9628, 'h', t), (0x960E, 'b', 1), (0x960F, 'b', 1), (0x962E, 'b', prev), (0x962F, 'b', prev), (0x9633, 'b', 1), (0x24D8, 'h', P(1))): K.put(e, a, k, v)
        put32(e, 0x24A8, 1); put32(e, 0x24B0, 1); e.call(0x6DEB2); done = t + 1 >= 250 if bad else t + 1 >= 94 and prev
        v, l, m = get32(e, 0x24A8), get32(e, 0x24B0), K.get(e, 0x24D8, 'h'); return (near(v, kpa(p)) and near(l, kpa(p0 + 50)) and m == P(0)) if done else (v, l, m) == (1, 1, P(1)), (bool(done), bad)
    def p1410():
        e = K.machine(DTC); span, mv, n, seen, ok1 = u(0, 1), u(0, 30), ri(18, 22), ri(0, 1), ri(0, 1)
        for a, k, v in ((0x9600, 'f', span), (0x9604, 'f', mv), (0x960A, 'b', n), (0x960B, 'b', seen), (0x960D, 'b', ok1)): K.put(e, a, k, v)
        for a in V: put32(e, a, 1)
        for a in MK: K.put(e, a, 'h', P(1))
        e.call(0x6DD20); done = (seen and n >= 20) or ok1; g = [get32(e, a) for a in V[2:]] + [K.get(e, a, 'h') for a in MK[1:]]
        return (all(near(a, b) for a, b in zip(g, (mv * 1000, 5000, span * 1000, 50))) and g[4:] == [P(0)] * 2) if done else g == [1] * 4 + [P(1)] * 2, (bool(done), n >= 20)
    def window():
        e = K.machine(); hi, lo, sm, ln, mv, n = (v := u(1, 2)) + ch([0, .03, .3]), v, ch([2., 4.9, 5.1, 20.]), ch([W(0xC4A4A) - 1, W(0xC4A4A)]), ri(0, 3) == 0, ri(0, 19)
        for a, k, x in ((0x95F4, 'f', hi), (0x95F8, 'f', lo), (0x95F0, 'f', sm), (0x9608, 'h', ln), (0x960C, 'b', mv), (0x960A, 'b', n), (0x9600, 'f', 9.), (0x9604, 'f', 99.)): K.put(e, a, k, x)
        e.call(0x6DC40); full = ln >= W(0xC4A4A); quiet = hi - lo <= .05 and sm <= 5; bad = hi - lo > .05 and sm > 5 and not mv
        g = K.get(e, 0x9600, 'f'), K.get(e, 0x9604, 'f'), K.get(e, 0x960A, 'b'); up = (hi - lo, sm) if quiet or bad else (9., 99.); w = (*up, 0 if quiet else n + bad)
        return (all(abs(a - b) < 1e-3 for a, b in zip(g, w)) if full else g == (9., 99., n)), (full, quiet, bad)
    if on('D'):
        trial('D2', '[24A8] = line pressure and [24B0] = limit (850 mmHg) in 0.01 kPa at the key-off P2444 test, [24D8] = 0 then', 300, keyoff)
        trial('D3', 'the same cells after the pump stopped: limit = pressure at the start + 50 mmHg', 300, after)
        trial('D4', '[24B8] = sum of movements, [24C8] = span of the last judged window in mV, limits 5000 in [24C0] and 50 in [24D0]; [24DC], [24E0] = 0 then', 300, p1410)
        trial('D5', f'window of {W(0xC4A4A)} samples: [9600] = span, [9604] = movement sum of the last window judged; [960A] = bad windows, 0 after a quiet one', 400, window)
    K.fuzz('D6', 0x6D92C, {0x8E46: ('b', [0, 0, 1]), 0x8E7E: ('b', [0, 0, 1]), 0x9620: ('h', [0, 7, 65534, 65535])}, lambda x: {0x9620: 0 if x[0x8E46] or x[0x8E7E] else min(x[0x9620] + 1, 65535)}, 60, text='[9620] = passes with pump and valves off')
    K.fuzz('D7', 0x6DA84, {0x402E: ('h', (0, 65535)), 0x9610: ('f', [9.])}, lambda x: {0x9610: x[0x402E] * 5 / 65536}, 60, text='[9610] = pressure sensor volts from [402E]')
    K.fuzz('D8', 0x6DA9E, {0x9610: ('f', (0., 5.)), 0x9614: ('f', (0., 5.)), 0x9630: ('b', B), 0x95EC: ('f', [9.])}, lambda x: {0x95EC: abs(x[0x9610] - x[0x9614]) if x[0x9630] else 0., 0x9614: x[0x9610]}, 100, text='[95EC] = volts moved since the last sample')
    for ok in B:
        K.fuzz(f'D9{ok}', 0x6DE44, {0x4130: ('f', [6.9, 7.1, 12.]), 0x65F6: ('b', B)}, lambda x, ok=ok: {0x960E: int(ok and x[0x4130] >= 7 and x[0x65F6] != 1)}, 40, stubs={0x584BE: ok}, text=f'[960E] = pump test may run (checks allowed = {ok}): 7 V or more, engine not stopped')
    def valve():
        e = K.machine({0x584C8: 1, 0x3AB20: (cut := int(ri(0, 6) == 0)), 0x582D2: 1}); s = lambda: int(ri(0, 9) == 0)
        rpm, air, load, crk, p, v, t, t2, t3 = ch([400., 900., 3000., 3000., 3000.]), ch([1., 50., 50., 50., 450.]), 1. - s(), ch([1124, 1125, 2000]), s(), s(), ch([279, 281, 400, 400]), ch([107, 108, 200, 200]), ch([29, 30, 90])
        for a, k, x in ((0x6624, 'f', rpm), (0x63C4, 'f', air), (0x63F8, 'f', load), (0x67EC, 'h', crk), (0x8E46, 'b', p), (0x8E7E, 'b', v), (0x9620, 'h', t), (0x9622, 'h', t2), (0x9624, 'h', t3)): K.put(e, a, k, x)
        e.call(0x6D95C); w = rpm >= 500 and 2 <= air <= 400 and t2 + 1 >= 109 and load > 0 and crk >= 1125 and not p and not v and t >= 281 and not cut and K.get(e, 0x9624, 'h') >= 31
        return K.get(e, 0x960B, 'b') == w, bool(w)
    if on('D'): trial('DA', '[960B] = valve test may run: engine on 500 rpm or more, air 2..400 g/s, no fuel cut, pump and valves off long enough', 600, valve)
    # --- E: cruise button
    K.fuzz('E1', 0x6E224, {0x24E4: ('h', [P(1)])}, lambda x: {0x24E4: P(0)}, 2, text='[24E4] = 0 when the kept memory is set to defaults')
    K.fuzz('E2', 0x6E250, {0x24E4: ('h', [P(1)]), 0x366C: ('b', B)}, lambda x: {0x24E4: P(0) if x[0x366C] == 1 else P(1)}, 6, text='[24E4] = 0 at a start after a completed key-off')
    K.fuzz('E3', 0x6E29A, {0x24E4: ('h', [P(0), P(1)])}, lambda x: {0x9634: int(x[0x24E4] >> 8 == 0)}, 6, stubs={0x584C8: 1}, text='[9634] = buttons may be checked')
    BT = {0x5FC2: 0x9636, 0x5FC3: 0x9638, 0x5FC1: 0x963A, 0x5FD6: 0x963C, 0x5FD5: 0x963E}
    def button():
        e = K.machine(); al = ri(0, 4) > 0; b = {a: ri(0, 2) == 0 for a in BT}; c = {a: ch([5, 16249, 16250, 16251]) for a in BT}; K.put(e, 0x9634, 'b', al); K.put(e, 0x24E4, 'h', P(0))
        for a in BT: K.put(e, a, 'b', b[a]); K.put(e, BT[a], 'h', c[a])
        e.call(0x6E2C6); w = al and any(b[a] and c[a] >= 16250 for a in BT); return K.get(e, 0x24E4, 'h') == P(w), w
    if on('E'): trial('E4', '[24E4] = 1 when main, set, resume, cancel or distance button is held 16250 passes of 8 ms (130 s)', 400, button)
    # --- F: vapour valve line, crank signal
    for ok in B:
        K.fuzz(f'F1{ok}', 0x6E5F2, {0x67EC: ('h', [0, 124, 125, 900])}, lambda x, ok=ok: {0x964C: int(ok and x[0x67EC] >= 125)}, 20, stubs={0x584C8: ok, 0x582D2: 1}, text=f'[964C] = line check may run (checks allowed = {ok}): 125 passes after cranking')
    ST = {0x964C: ('b', [0, 1, 1]), 0x69F0: ('f', [.1, .24, .26, .5, .74, .76, 1.]), 0x964D: ('b', [0, 1, 2, 3, 4]), 0x964E: ('b', [0, 255])}
    K.fuzz('F2', 0x6E632, {**ST, 0x9648: ('h', [3, 65535])}, lambda x: {0x9648: 0 if not x[0x964C] or x[0x69F0] >= .75 or (x[0x964D] == 0 and x[0x964E] == 0) else min(x[0x9648] + 1, 65535) if x[0x964D] in (2, 3) else None}, 300, text='[9648] = passes with the line low (P0458)')
    K.fuzz('F3', 0x6E6AC, {**ST, 0x964A: ('h', [3, 65535])}, lambda x: {0x964A: 0 if not x[0x964C] or x[0x69F0] < .25 or (x[0x964D] == 0 and x[0x964E] == 0) else min(x[0x964A] + 1, 65535) if x[0x964D] == 1 else None}, 300, text='[964A] = passes with the line high (P0459)')
    for pulse in B:
        K.fuzz(f'F4{pulse}', 0x6EFE4, {0x96A2: ('b', B), 0x96A0: ('b', [0, 1]), 0x65C2: ('b', B), 0x4130: ('f', [6., 12.])}, lambda x, pulse=pulse: {0x96A0: pulse if x[0x96A2] else None}, 30, stubs={0x584BE: 1, 0x582D2: 1, 0x7CDC: pulse, **DTC}, text=f'[96A0] = a crank pulse came since the last look ({pulse})')
    if on('K'): K.same('K1', ((0x6B410, 0x6B800), (0x6C3C0, 0x6D1E2), (0x6D5D8, 0x6E43C), (0x6E5F2, 0x6E6EE), (0x6EFE4, 0x6F08A), (0xC4A40, 0xC4A54), (0xC55F0, 0xC5620)))
    K.done()
