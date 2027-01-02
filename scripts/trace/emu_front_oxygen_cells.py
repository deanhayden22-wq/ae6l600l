#!/usr/bin/env python3
"""Item 810 (plan row 610): cells written by 0x066000..0x069FFF: kept results of the front oxygen sensor tests, their copies, and a few test cells.
   python3 scripts/trace/emu_front_oxygen_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_idle_cells as M
import emu_front_sensor_memory as Q
K = Kit(810); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz)
on = lambda s: not WANT or s in WANT
rom = lambda a, n=1: int.from_bytes(K.rom[a:a + n], 'big')
KEPT32 = lambda v: (v, v ^ 0xFFFF)
bit = lambda rec: (0xADAC + rom(0x9A834 + 20 * rec + 2), rom(0x9A834 + 20 * rec + 3))
near = lambda a, b: abs(a - b) <= 1
# result number -> value cell, limit cell, kind of limit, done mark
RES = {0xCD: (0x2398, 0x23A0, 'min', 0x2448), 0xCF: (0x23A8, 0x23B0, 'max', 0x244C), 0x91: (0x23B8, 0x23C0, 'min', 0x2450), 0x92: (0x23C8, 0x23D0, 'max', 0x2454), 0xA3: (0x23D8, 0x23E0, 'max', 0x2458), 0xA4: (0x23E8, 0x23F0, 'max', 0x245C),
       0xAC: (0x23F8, 0x2400, 'max', 0x2460), 0xAD: (0x2408, 0x2410, 'max', 0x2464), 0xAE: (0x2418, 0x2420, 'max', 0x2468), 0xAF: (0x2428, 0x2430, 'max', 0x246C), 0xDF: (0x2438, 0x2440, 'max', 0x2470)}
sat = lambda v: min(v + 1, 65535)


def pair_inputs(cells, lo=0, hi=65535):
    """one random number per 32-bit cell, with its inverted half"""
    return {a: random.randint(lo, hi) for a in cells}


def put32(e, d):
    for a, v in d.items():
        for i, h in enumerate(KEPT32(v)): K.put(e, a + 2 * i, 'h', h)


def get32(e, a): return K.get(e, a, 'h'), K.get(e, a + 2, 'h')


if __name__ == '__main__':
    random.seed(810)
    # --- A: results of the front sensor test
    if on('A'):
        recs = {r[0] >> 24: r for r in Q.RECS}; cell = lambda p: p & 0xFFFF if p > 0xFFFF0000 else None; good = []
        for t, (v, lim, kind, mark) in RES.items():
            r = recs[t]; good.append(cell(r[1]) == mark and cell(r[2]) == v and cell(r[3] if kind == 'min' else r[4]) == lim)
        K.report('A1', all(good) and len(recs) == len(RES), f'ROM list 0x09C18C: {len(RES)} results, each with value, limit and done mark as in this item')
        bad = 0
        for _ in range(60):
            u = random.uniform; f = {0x9398: u(4.1, 6), 0x93A0: u(2, 5), 0x93B0: u(0, 9), 0x93B4: u(0, 9), 0x93B8: u(0, 190), 0x93BC: u(0, 140), 0x93C4: u(.41, .61), 0x9384: u(0, .09)}; w = {0x94A0: random.randint(10, 50), 0x9498: random.randint(10, 50)}
            g = Q.judge(**{f'x{a:04X}': v for a, v in {**f, **w}.items()})
            want = {0xCD: (f[0x9398] * 256, min(f[0x93A0], 4) * 256), 0xCF: (f[0x9384] * 256, 25.6), 0x91: (f[0x93C4] * 256, 100), 0xA3: (f[0x93C4] * 256, 161), 0x92: (f[0x93B0], 10), 0xA4: (f[0x93B4], 10),
                    0xAC: (f[0x93B8], 200), 0xAD: (f[0x93B0], 150), 0xAE: (f[0x93BC], 150), 0xAF: (f[0x93B4], 100), 0xDF: (min(w.values()) * 8, 424)}
            for t, (v, l) in want.items():
                d, val, lo, hi = g[t]; bad += not (d == 0 and near(val, v) and near(lo if RES[t][2] == 'min' else hi, l))
        K.trials += 60; K.report('A2', bad == 0, f'60 random tests: every value and limit equals its source, {bad} differ')
    # --- B: copies
    if on('B'):
        V = [0x2398 + 8 * i for i in range(22)]; F = [0x2448 + 4 * i for i in range(11)]; SV, SF = [0x2368, 0x2370, 0x2378], [0x2380, 0x2384, 0x2388]
        for name, save, back, v32, f16 in (('front test', 0x678D6, 0x677B8, V, F), ('stuck test', 0x6645C, 0x66416, SV, SF)):
            bad = 0
            for _ in range(20):
                e = K.machine(); d = pair_inputs(v32); q = {a: random.randint(0, 1) for a in f16}
                put32(e, d); [K.put(e, a, 'h', P(v)) for a, v in q.items()]; e.steps = 0; e.call(save)
                bad += any(get32(e, a + 4) != KEPT32(v) for a, v in d.items()) + any(K.get(e, a + 2, 'h') != P(v) for a, v in q.items())
                for a in v32: put32(e, {a: 0})
                for a in f16: K.put(e, a, 'h', P(7))
                e.steps = 0; e.call(back)
                bad += any(get32(e, a) != KEPT32(v) for a, v in d.items()) + any(K.get(e, a, 'h') != P(v) for a, v in q.items())
            K.trials += 20; K.report('B1' if v32 is V else 'B2', bad == 0, f'{name}: {len(v32)} values have their copy 4 bytes on, {len(f16)} marks 2 bytes on; saved and brought back, {bad} differ')
        for s, f, v32, f16 in (('B3', 0x6B258, V, F), ('B4', 0x665C0, SV, SF)):
            e = K.machine(); e.call(f); K.report(s, all(get32(e, a + i) == KEPT32(0) for a in v32 for i in (0, 4)) and all(K.get(e, a + i, 'h') == P(1) for a in f16 for i in (0, 2)), 'reset: values 0, marks 1 = not done')
    # --- C: stuck test results
    ST = {0x9ED90: 0, 0x9EDEC: 0, 0x9EE48: 0}; u16 = lambda v: int(v / 3.05e-5 + .5)
    if on('C'):
        for s, entry, flag, cnt, lam, val, mark in (('C1', 0x66954, 0x932D, 0x9321, (.86, 1.4), 0x2368, 0x2380), ('C2', 0x66A9C, 0x932E, 0x9322, (.6, 1.14), 0x2370, 0x2384)):
            bad = 0
            for i in range(60):
                e = K.machine(ST); x = random.uniform(*lam); al = random.randint(0, 3) > 0; put32(e, {val: 0}); K.put(e, mark, 'h', P(1))
                K.put(e, flag, 'b', al); K.put(e, 0x6540, 'f', x); e.call(entry); v, m = get32(e, val)[0], K.get(e, mark, 'h')
                bad += not ((abs(v - x / 3.05e-5) < 2 and m == P(0)) if al else (v == 0 and m == P(1)))
            K.trials += 60; K.report(s, bad == 0, f'[{val:04X}] = front lambda [6540] when the test is made, in steps of 0.0000305; [{mark:04X}] = 0 then; {bad} differ')
            e = K.machine(ST); x = .7 if s == 'C1' else 1.3; K.put(e, flag, 'b', 1); K.put(e, 0x6540, 'f', x); K.put(e, mark, 'h', P(1)); n = 0
            while K.get(e, mark, 'h') == P(1) and n < 200: e.steps = 0; e.call(entry); n += 1
            K.report(s + 'b', n == 79 and abs(get32(e, val)[0] - x / 3.05e-5) < 2, f'outside the limit: stored with the code, after {n} passes')
        bad = 0
        for i in range(60):
            e = K.machine(ST); lo = random.uniform(.9, 1.); d = random.choice([.0005, .0015, .003, .05]); put32(e, {0x2378: 0}); K.put(e, 0x2388, 'h', P(1)); K.put(e, 0x932C, 'b', 1); K.put(e, 0x9324, 'f', lo + d); K.put(e, 0x9328, 'f', lo); e.call(0x66B8A)
            v, m = get32(e, 0x2378)[0], K.get(e, 0x2388, 'h'); bad += not ((abs(v - d / 3.05e-5) < 3 and m == P(0)) if d >= .002 else (v == 0 and m == P(1)))
        K.trials += 60; K.report('C3', bad == 0, f'[2378] = largest minus smallest front lambda once it is 0.002 or more; [2388] = 0 then; {bad} differ')
    # --- D: drive counters
    CNT = lambda: random.choice([0, 1, 500, 65534, 65535])
    if on('D'):
        for s, entry, recs_, n, d, fl in (('D1', 0x66D20, (174,), 0x2358, 0x2360, (0x932F, 0x9330)), ('D2', 0x66DEC, (173,), 0x235C, 0x2364, (0x9331, 0x9332)), ('D3', 0x6AFD4, (149, 150, 151, 152), 0x238C, 0x2390, (0x94A8, 0x94A9))):
            bad, seen = 0, set()
            for _ in range(200):
                e = K.machine({0x582D2: (ok := random.randint(0, 4) > 0) * 1}); o = {n: CNT(), d: CNT()}; put32(e, o); z = lambda p=5: int(random.randrange(p) == 0)
                open_ = [z(7) for _ in recs_]
                for r, v in zip(recs_, open_):
                    a, m = bit(r); K.put(e, a, 'b', K.get(e, a, 'b') | (m if v else 0))
                held, meets, f0, f1 = z(), random.randint(0, 1), z(), z()
                for a, v in ((0xA5A3, held), (0xA59D, meets), (fl[0], f0), (fl[1], f1)): K.put(e, a, 'b', v)
                e.call(entry)
                c1, c2 = ok and not any(open_) and not held and not f0, ok and meets and not f1; seen.add((c1, c2))
                bad += not (get32(e, n) == KEPT32(sat(o[n]) if c1 else o[n]) and get32(e, d) == KEPT32(sat(o[d]) if c2 else o[d]) and K.get(e, fl[0], 'b') == (1 if c1 else f0) and K.get(e, fl[1], 'b') == (1 if c2 else f1))
            K.trials += 200; K.report(s, bad == 0 and len(seen) == 4, f'[{n:04X}] + 1 when the test of records {recs_} is finished, [{d:04X}] + 1 when [A59D] = 1, once per drive each; {bad} differ')
        bad = 0
        for _ in range(100):
            e = K.machine(); a, b = random.randint(0, 900), random.choice([0, 1, 3, 200, 900]); put32(e, {0x238C: a, 0x2390: b}); e.call(0x6B17A); v = get32(e, 0x2394)[0]; bad += not near(v, min(a / b * 8192, 65535) if b else 65535)
        K.trials += 100; K.report('D4', bad == 0, f'[2394] = [238C] / [2390] in steps of 1/8192, 65535 with no chance yet; {bad} differ')
        for s, f, L in (('D5', 0x662D4, (0x2358, 0x235C, 0x2360, 0x2364)), ('D6', 0x67460, (0x238C, 0x2390, 0x2394))):
            r = []
            for keep in B:
                e = K.machine(); put32(e, {a: 77 for a in L}); K.put(e, 0xA59C, 'b', keep); e.call(f); r.append({get32(e, a)[0] for a in L})
            K.report(s, r == [{0}, {77}], f'memory set to defaults: {[f"{a:04X}" for a in L]} cleared, but kept with [A59C] = 1')
        bad = 0
        for _ in range(60):
            e = K.machine(); v = [random.randint(0, 500) for _ in range(4)]; put32(e, dict(zip((0x2358, 0x235C, 0x2360, 0x2364), v))); e.call(0x66EBC)
            bad += not all(near(K.get(e, c, 'h'), min(p / q * 8192, 65535) if q else 65535) for c, p, q in ((0x931C, v[0], v[2]), (0x931E, v[1], v[3])))
        K.trials += 60; K.report('D7', bad == 0, f'[931C] = [2358] / [2360], [931E] = [235C] / [2364]; {bad} differ')
    # --- E: test cells
    K.fuzz('E1', 0x67034, {0x93E4: ('f', (0., 3.))}, lambda x: {0x93E4: 1.}, 5, text='[93E4] = 1.0 at start')
    K.fuzz('E2', 0x67136, {0x93E4: ('f', (0., 3.)), 0x94B0: ('b', B)}, lambda x: {0x93E4: 1., 0x94B0: 0}, 5, text='[93E4] = 1.0, [94B0] = 0 at reset')
    for m in (0, 1, 2):
        K.fuzz(f'E3{m}', 0x6867A, {0x94D8: ('h', [7])}, lambda x, m=m: {0x94D8: 750 if m == 2 else 11250}, 3, stubs={0x582AC: m, 0x686A0: 0, 0x68722: 0, 0x687BE: 0}, text=f'[94D8] in mode {m}')
        SUB = (0x699AC, 0x69A56, 0x69B10, 0x69B9C, 0x69C80, 0x69D38, 0x69EDE, 0x6A0B0, 0x6A2E0, 0x6A568, 0x68096, 0x67B38, 0x680C0, 0x6819E, 0x68304, 0x685C0, 0x6867A, 0x68844, 0x688A6, 0x68972, 0x68C62, 0x68CAC, 0x68D92, 0x68E7E, 0x68F62, 0x6A61C)
        K.fuzz(f'E4{m}', 0x67A00, {0x94E9: ('b', [9])}, lambda x, m=m: {0x94E9: m}, 2, stubs={**{a: 0 for a in SUB}, 0x582AC: m}, text=f'[94E9] = kept mode {m}')
    K.fuzz('E5', 0x69812, {0x63F8: ('f', (0., 3.)), 0x94C4: ('f', (0., 3.)), 0x94E6: ('b', [0, 3, 4, 5]), 0x935C: ('f', [9.])}, lambda x: {0x935C: abs(x[0x63F8] - x[0x94C4]) if x[0x94E6] >= 4 else None, 0x94C4: x[0x63F8] if x[0x94E6] >= 4 else None}, 200, text='[935C] = load change since the last look, every 5th call')
    if on('E'):
        import emu_front_sensor_limits as L
        bad, seen = 0, set()
        for i in range(60):
            e = T.machine(L.C); e.init[:] = b'\x01' * len(e.init); m = random.choice([0, 1, 2]); lim = 750 if m == 2 else 11250; n = lim + random.choice([-300, -1, 0, 1, 900])
            for a in range(0x9340, 0x9560, 4): e.write(A(a), 4, 0)
            for a, v in L.F.items(): e.write(A(a), 4, T.f2b(v))
            for a, v in {**L.W, 0x9460: n}.items(): e.write(A(a), 2, v)
            e.write(A(0x94B9), 1, random.randint(0, 1)); e.write(A(0x93E4), 4, T.f2b(1.)); e.write(A(0x93E0), 4, T.f2b(7.)); e.stub(0x582AC, r0=m)
            for a in (0x58318, 0x58404, 0x9ED90, 0x9EDEC): e.stub(a, r0=0)
            e.steps = 0; e.call(0x6A61C); r = e.read(A(0x94B0), 1); seen.add(r)
            bad += r != (n >= lim) or (K.get(e, 0x93E0, 'f') != 7.) != (n >= lim) or K.get(e, 0x93E4, 'f') != 1.
        K.trials += 60; K.report('E6', bad == 0 and seen == {0, 1}, f'[94B0] = 1 from the pass where [9460] has 11250 samples (750 in kept mode 2) and [93E0] is worked out; [93E4] stays 1.0; {bad} differ')
        bad = n = 0
        for f in (0x699AC, 0x69A56, 0x69B10, 0x69B9C, 0x69C80, 0x69D38, 0x69EDE, 0x6A0B0, 0x6A2E0, 0x6A568, 0x68096, 0x67B38, 0x680C0, 0x6819E, 0x68304, 0x685C0, 0x6867A, 0x68844, 0x688A6, 0x68972, 0x68C62, 0x68CAC, 0x68D92, 0x68E7E, 0x68F62, 0x69158, 0x69812):
            for _ in range(10):
                e = K.machine({0x582AC: 0, 0x9ED90: 0, 0x9EDEC: 0, 0x9EE48: 0})
                for a in range(0x9340, 0x9540, 4): K.put(e, a, 'f', random.choice([0., 1., random.uniform(-2, 2), random.uniform(0, 400)]))
                for a in range(0x9440, 0x9530): K.put(e, a, 'b', random.choice([0, 1, 1, 2, 5, 255]))
                b = K.get(e, 0x93E4, 'f'), K.get(e, 0x94B0, 'b'); e.steps = 0; e.call(f); n += 1; bad += (K.get(e, 0x93E4, 'f'), K.get(e, 0x94B0, 'b')) != b
        K.trials += n; K.report('E7', bad == 0, f'27 other routines of the test, {n} runs: none writes [93E4] or [94B0]')
    if on('K'):
        K.same('K1', ((0x66200, 0x6B260), (0x97520, 0x97860), (0x9C140, 0x9C294)))
    K.done()
