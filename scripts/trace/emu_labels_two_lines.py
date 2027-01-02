#!/usr/bin/env python3
"""Item 897: labels that two lines of the overnight work describe differently, settled by running the routine.
   V1 plate filter 0x05703C: a still plate gives 5.19 x position, so [8D18] is a position, not a speed; V2 0x03A4FE counts only inside a window of load
   and speed; V3 0x039668 holds closed loop off at a rear voltage of 1.0 V or LESS; V4 0x05149A writes [8954], never [8968]; V5 [6568] is the middle
   of the highest and lowest slow pump pressure of the last pass; V6 [6598] has a full scale of 20 V; V7 [412C], [4148] are copied once, then followed
   slowly; V8 [94B4] = 1 while [950C] <= [9510]"""
import os, random, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, H)
from cell_meaning import Kit
K = Kit(897); ok = []
def say(n, good, t): ok.append(bool(good)); print('PASS ' if good else 'FAIL ', n, t)
def put(e, *v): [K.put(e, a, k, x) for a, k, x in v]
def s16(e, a): v = K.get(e, a, 'h') & 65535; return v - 65536 if v > 32767 else v
def call(e, fn, **k): e.steps = 0; e.call(fn, **k)

if __name__ == '__main__':
    random.seed(897); u = random.uniform
    r = []
    for p in (200, 800, 1500, 3000):
        e = K.machine(); put(e, (0x624A, 'h', p), (0x8D18, 'h', 0), (0x8D1A, 'h', 0))
        for _ in range(40): call(e, 0x5703C)
        call(e, 0x570C0); v = e.R[0] & 0xFFFFFFFF; r.append((p, s16(e, 0x8D18), v - (v >> 31 << 32)))
    say('V1', all(abs(s / p - 8 / (1 + 2219 / 4096)) < .02 and abs(o - p) <= max(3, .005 * p) for p, s, o in r), f'plate still at (counts, [8D18], rounded sum): {r}')
    w = {}
    for load in (4.8, 4.95, 5.1):
        for v in (299., 300.5, 302.):
            e = K.machine({0x22F92: 0}); put(e, (0x63F8, 'f', load), (0x65FC, 'f', v), (0x7C22, 'h', 7), (0x7C24, 'h', 7)); call(e, 0x3A4FE); w[load, v] = K.get(e, 0x7C22, 'h')
    say('V2', all((n == 8) == (k == (4.95, 300.5)) and n in (0, 8) for k, n in w.items()), f'count from 7, by (load, km/h): {w}')
    h = {}
    for v in (0.1, 0.5, 0.99, 1.01, 1.2):
        e = K.machine({0x29888: 0, 0x1FD7C: 2, 0x21D9A: 2}); put(e, (0x43FC, 'f', v), (0x7448, 'b', 1), (0x7453, 'b', 0), (0x7BB0, 'b', 0), (0x7BB2, 'h', 0), (0x7BA8, 'f', 0.)); call(e, 0x39668); h[v] = K.get(e, 0x7BB0, 'b')
    say('V3', h == {0.1: 1, 0.5: 1, 0.99: 1, 1.01: 0, 1.2: 0}, f'[7BB0] after one call, by rear volts: {h}')
    q = []
    for man in (0, 1):
        for neutral in (0, 1):
            e = K.machine({0x22CF4: man, 0x299AC: 0}); put(e, (0x65C0, 'b', neutral), (0x8954, 'f', 5000.), (0x8968, 'f', 1234.)); call(e, 0x5149A); q.append((man, neutral, K.get(e, 0x8954, 'f'), K.get(e, 0x8968, 'f')))
    say('V4', all(c == 1234. for *_, c in q) and all(b != 5000. for _, _, b, _ in q), f'(manual, neutral, [8954], [8968]): {q}')
    bad = 0
    for _ in range(20):
        e = K.machine({0x299F0: 0, 0x2F8EA: 0}); put(e, (0x4108, 'f', u(740, 800)), (0x6624, 'f', 2000.), (0x8E46, 'b', 1), (0x2200, 'f', 760.), (0x2208, 'f', 760.)); call(e, 0x21E96); seen = [K.get(e, 0x655C, 'f')]
        for _ in range(12): put(e, (0x4108, 'f', u(740, 1000))); call(e, 0x21EF6); seen.append(K.get(e, 0x655C, 'f'))
        hi, lo = K.get(e, 0x658C, 'f'), K.get(e, 0x6590, 'f'); call(e, 0x21FE0); m = K.get(e, 0x6568, 'f'); bad += not (abs(hi - max(seen)) < .01 and abs(lo - min(seen)) < .01 and abs(m - (max(seen) + min(seen)) / 2) < .01)
    say('V5', not bad, f'20 runs of 12 slow pressures, {bad} where [6568] is not the middle of highest and lowest')
    e = K.machine(); put(e, (0x659E, 'h', 65535)); call(e, 0x2260C); v = K.get(e, 0x6598, 'f'); say('V6', abs(v - 20) < .01, f'[6598] at full scale of the converter: {v:.3f} V')
    z = []
    for raw, cell, first, each in ((0x4060, 0x412C, 0x5978, 0x5980), (0x405E, 0x4148, 0x6584, 0x658C)):
        e = K.machine(); put(e, (raw, 'h', 20000), (cell, 'h', 5)); call(e, first); a = K.get(e, cell, 'h'); put(e, (raw, 'h', 30000)); call(e, each); z.append((a, K.get(e, cell, 'h')))
    say('V7', all(a == 20000 and 20000 < b < 30000 for a, b in z), f'after the first call at 20000, then one pass at 30000: {z}')
    t = []
    for a, b in ((.9, 1.), (1., 1.), (1.1, 1.)):
        e = K.machine(); put(e, (0x94B1, 'b', 1), (0x950C, 'f', a), (0x9510, 'f', b), (0x94B4, 'b', 9)); call(e, 0x69B10); t.append(K.get(e, 0x94B4, 'b'))
    say('V8', t == [1, 1, 0], f'[94B4] for [950C] under, at and over [9510]: {t}')
    print('\n8 groups.', 'ALL PASS' if all(ok) and len(ok) == 8 else 'FAILED'); sys.exit(not all(ok))
