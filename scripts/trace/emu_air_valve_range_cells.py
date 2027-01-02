#!/usr/bin/env python3
"""Item 815 (plan row 615): cells written by 0x08A000..0x090FFF: air valve tests, service air test, starter, coolant and air temperature checks, throttle sensor codes, cam following.
   python3 scripts/trace/emu_air_valve_range_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(815); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W, F, put32, get32, trial, copies = M.W, M.F, M.put32, M.get32, M.trial, M.copies
R8 = lambda a: K.rom[a]
DTC = {0x9ED90: 0, 0x9EDEC: 0, 0x9EE48: 0}
near = lambda a, b, t=2e-3: abs(a - b) <= t * max(1, abs(b))
_E = []                                                       # one machine for all table reads


def tab(rec, x, y=None):
    """the ROM's own table routine on this record"""
    if not _E: _E.append(K.machine())
    _E[0].steps = 0; _E[0].call(0xBE830 if y is None else 0xBE8E4, regs={4: rec}, fregs={4: x} if y is None else {4: x, 5: y}); return _E[0].fr(0)


puts = lambda e, *v: [K.put(e, a, k, x) for a, k, x in v]
g8 = lambda e, *a: [K.get(e, x, 'b') for x in a]


if __name__ == '__main__':
    random.seed(815)
    # --- A: swing tests
    def swing(entry, now, ok_, done, res, lim, rng, cnt, to, last, air, bat, pas):
        def one():
            e = K.machine(); s = ch([to, to, to, to - 1, 1]); prev = ch([to - 1, to - 1, to]); q, d, m, n = ri(0, 5) > 0, ri(0, 4) == 0, ri(0, 1), ch([49, 50, 60]); r, a_, b_, t_, k_ = u(0, 40), u(5, 30), u(11, 14), u(0, 90), ri(0, 900)
            puts(e, (0x63CC, 'f', a_), (0x63B0, 'f', b_), (0x6354, 'f', t_), (0x365C, 'h', k_), (0xA73A, 'b', q), (0xA72A, 'b', s), (0xA72B, 'b', s), (0xA7B8, 'h', 0), (last, 'b', prev), (done, 'b', d), (now, 'b', m), (ok_, 'b', 0), (cnt, 'b', n), (rng, 'f', r), (air, 'f', a_), (bat, 'f', b_), (res, 'f', 99.), (lim, 'f', 99.), (pas, 'h', 9)); e.call(entry)
            m2 = 1 if q and s == to and prev == to - 1 and not d else 0 if not q or s != to or d else m
            j = m2 and n >= 50; l = tab(0xAC244 if to == 3 else 0xAC258, a_, b_) * tab(0xABB38, a_) * tab(0xABB44, t_) * tab(0xABB50, k_ * 32.) if j else 99.
            g = g8(e, now, ok_, done); return g == [m2, int(bool(j and r >= l)), int(bool(j or d))] and near(K.get(e, res, 'f'), r if j else 99.) and near(K.get(e, lim, 'f'), l, 3e-3), (m2, bool(j), g[1])
        return one
    if on('A'):
        trial('A1', '[A748] = 1 from the change valve 1 shut -> both shut; after 50 passes [A640] = swing, [A644] = limit, [A749] = 1 enough, [A74A] = 1 done', 500, swing(0x8A028, 0xA748, 0xA749, 0xA74A, 0xA640, 0xA644, 0xA650, 0xA72E, 3, 0xA819, 0xA638, 0xA63C, 0xA7F6))
        trial('A2', '[A74B], [A65C], [A660], [A74C], [A74D]: the same from the change both shut -> valve 2 shut', 500, swing(0x8A27C, 0xA74B, 0xA74C, 0xA74D, 0xA65C, 0xA660, 0xA66C, 0xA72F, 4, 0xA81A, 0xA654, 0xA658, 0xA7F8))
    def rng():
        e = K.machine(); m, hi, lo, p, n = ri(0, 1), u(5, 20), u(-20, 5), u(-30, 30), ri(0, 90); puts(e, (0xA74B, 'b', m), (0xA664, 'f', hi), (0xA668, 'f', lo), (0xA5F0, 'f', p), (0xA72F, 'b', n)); e.call(0x8A44C)
        return near(K.get(e, 0xA66C, 'f'), max(hi, p) - min(lo, p) if m else 0.) and g8(e, 0xA72F) == [n + 1 if m else 0], m
    if on('A'): trial('A3', '[A66C] = highest less lowest pressure of this measurement so far, [A72F] = its passes', 200, rng)
    K.fuzz('A4', 0x89090, {0x8E46: ('b', B), 0x8E7F: ('b', B), 0x8E80: ('b', B)}, lambda x: {0xA72A: 0 if not x[0x8E46] else {(1, 1): 1, (0, 1): 2, (0, 0): 3, (1, 0): 4}[x[0x8E7F], x[0x8E80]]}, 60, text='[A72A] = 0 pump off, 1 both valves open, 2 valve 1 shut, 3 BOTH shut, 4 valve 2 shut')
    # --- B: pulses with both valves shut
    def both():
        e = K.machine({0x317C: 0, 0x3190: 0}); s, c, d, n, w, t = ch([3, 3, 3, 4]), ri(0, 5) > 0, ri(0, 4) == 0, ch([2, 3, 9]), ri(0, 1), ch([207, 208]); load, top, low = u(.2, 1.), u(0, 1), u(0, 9)
        puts(e, (0x63F8, 'f', load), (0xA72A, 'b', s), (0xA72B, 'b', s), (0xA73C, 'b', c), (0xA752, 'b', d), (0xA7FA, 'h', n), (0xA678, 'f', top), (0xA71E, 'h', t), (0xA751, 'b', 0), (0xA730, 'b', w), (0xA680, 'f', low), (0xA670, 'f', 99.), (0xA674, 'f', 99.)); e.call(0x8A8AC)
        m = s == 3 and n + 1 >= 4 and c and not d; j = m and w >= 1; mx = max(top, tab(0xABB68, load)) if m else 0.; l = mx * tab(0xABB5C, 0.) if False else None
        g = g8(e, 0xA750, 0xA751, 0xA752); lim = K.get(e, 0xA674, 'f'); f = K.get(e, 0xA7A8, 'f')
        return g == [int(bool(m)), int(t >= 208), int(bool(j or d))] and near(K.get(e, 0xA670, 'f'), low if j else 99.) and near(lim, K.get(e, 0xA678, 'f') * f if j else 99.), (bool(m), bool(j))
    def bsum():
        e = K.machine(); m, z, t, w = ri(0, 1), ri(0, 1), ri(0, 200), ri(0, 3); puts(e, (0xA750, 'b', m), (0xA751, 'b', z), (0xA71E, 'h', t), (0xA730, 'b', w), (0xA67C, 'f', 1.), (0xA680, 'f', 5.), (0x95EC, 'f', .1)); e.call(0x8A9F2)
        return (K.get(e, 0xA71E, 'h'), K.get(e, 0xA730, 'b')) == ((0, 0) if not m else (0, w + 1) if z else (t + 1, w)), (m, z)
    if on('B'):
        trial('B1', '[A750] = 1 measuring (state 3 for 4 passes, load good, not done); [A752] = 1 and [A670], [A674] = result and limit after one full window', 500, both)
        trial('B2', '[A71E] = passes of this window (208 full), [A730] = finished windows', 200, bsum)
    # --- C: means per valve state
    def mean(entry, st, n_, sums, outs, flag, tc, src):
        def one():
            e = K.machine(); n, s = ch([0, 5, 12, 13]), ch([st, st, 1]); v = [u(10, 900) for _ in sums]; x = [u(1, 20) for _ in sums]
            puts(e, (0x8E46, 'b', 1), (0xA7FC, 'h', 50), (0xA72A, 'b', s), (0xA72B, 'b', s), (tc, 'h', 30), (n_, 'h', n), (flag, 'b', 0), *((a, 'f', y) for a, y in zip(sums, v)), *((a, 'f', 77.) for a in outs), *((a, 'f', y) for a, y in zip(src, x))); e.call(entry)
            d = n >= 13; g = [K.get(e, a, 'f') for a in outs]; s2 = [K.get(e, a, 'f') for a in sums]
            return g8(e, flag) == [int(d)] and all(near(a, b / n if d else 77.) for a, b in zip(g, v)) and (d or all(near(a, (b + c) if s == st else 0.) for a, b, c in zip(s2, v, x))), (d, s == st)
        return one
    if on('C'):
        trial('C1', 'state 2 (valve 1 shut): [A690], [A694], [A698] = mean of line pressure [6570], airflow [63CC], battery [63B0] over 13 passes; [A753] := 1', 200, mean(0x8AA8A, 2, 0xA720, (0xA684, 0xA688, 0xA68C), (0xA690, 0xA694, 0xA698), 0xA753, 0xA7FE, (0x6570, 0x63CC, 0x63B0)))
        trial('C2', 'state 3 (both shut): [A6A4], [A6A8] = mean of pressure and battery; [A754] := 1', 200, mean(0x8ABC4, 3, 0xA722, (0xA69C, 0xA6A0), (0xA6A4, 0xA6A8), 0xA754, 0xA7BE, (0x6570, 0x63B0)))
        trial('C3', 'state 4 (valve 2 shut): [A6B8], [A6BC], [A6C0] = mean of pressure, airflow, battery; [A755] := 1', 200, mean(0x8AD02, 4, 0xA724, (0xA6AC, 0xA6B0, 0xA6B4), (0xA6B8, 0xA6BC, 0xA6C0), 0xA755, 0xA7C0, (0x6570, 0x63CC, 0x63B0)))
    # --- D: flow estimate
    def flow():
        e = K.machine(); al, dn, got, old = ri(0, 7) > 0, ri(0, 7) > 0, ri(0, 7) > 0, ri(0, 7) == 0; p0, p2, p3, p4 = 740., u(742, 780), u(780, 850), u(742, 780); b2, b3, b4 = (u(11, 14.5) for _ in range(3)); a2, a4 = u(2, 25), u(2, 25); O = (0xA6CC, 0xA6D0, 0xA6D4, 0xA6D8, 0xA6DC, 0xA6E0)
        puts(e, (0xA735, 'b', al), (0xA756, 'b', old), (0xA755, 'b', dn), (0xA737, 'b', got), (0xA5F4, 'f', p0), (0xA690, 'f', p2), (0xA694, 'f', a2), (0xA698, 'f', b2), (0xA6A4, 'f', p3), (0xA6A8, 'f', b3), (0xA6B8, 'f', p4), (0xA6BC, 'f', a4), (0xA6C0, 'f', b4), *((a, 'f', 5.) for a in O)); e.call(0x8ADF6)
        go = al and not old and dn and got; fl = g8(e, 0xA756)[0]; g = [K.get(e, a, 'f') for a in O]
        if not go: return g == [5.] * 6 and fl == int(al and old), 'none'
        c = lambda b: p0 + (p3 - p0) * (b - 5.5) / (b3 - 5.5) if b3 > b else p3
        cl = lambda v: min(max(v, 4.), 999.); w = [cl(tab(0xABF00, c(b2), p2)), cl(tab(0xABF00, c(b4), p4)), tab(0xABF00, p3, p2), tab(0xABF00, p3, p4), tab(0xABF1C, a2, b2), tab(0xABF38, a4, b4)]
        return fl == 1 and all(near(a, b, 5e-3) for a, b in zip(g, w)), (b3 > b2, b3 > b4)
    if on('D'): trial('D1', '[A6CC] / [A6D0] = flow with valve 1 / valve 2 shut, from table 0x0ABF00 by the both-shut pressure (its rise scaled by battery volts over 5.5) and the pressure of that state; [A6D4] / [A6D8] the same without the volts; [A6DC] / [A6E0] = tables 0x0ABF1C / 0x0ABF38 by airflow and volts; [A756] := 1', 400, flow)
    # --- E: result flags
    F18 = [0xA738, 0xA739, 0xA742, 0xA741, 0xA740, 0xA752, 0xA751, 0xA746, 0xA745, 0xA744, 0xA753, 0xA754, 0xA755, 0xA756, 0xA749, 0xA74A, 0xA74C, 0xA74D, 0xA73E, 0xA73D, 0xA74E, 0xA74F, 0xA757, 0xA75A, 0xA758, 0xA759, 0xA75B, 0xA75C]
    K.fuzz('E1', 0x8B2FC, {a: ('b', [0, 1]) for a in F18}, lambda x: {**{a: 0 for a in F18}, 0xA72B: 1}, 20, text='0x08B2FC sets all 28 result flags to 0')
    K.fuzz('E2', 0x8B2CC, {a: ('b', [0, 1, 1, 1, 1]) for a in (0xA739, 0xA74E, 0xA74F, 0xA757, 0xA75A)}, lambda x: {0xA75D: int(all(x.values()))}, 100, text='[A75D] = 1 when [A739], [A74E], [A74F], [A757], [A75A] are all 1')
    for s, f, a, b, o, t in (('E3', 0x8A4BC, 0xA746, 0xA74D, 0xA74E, 'P2441'), ('E4', 0x8A682, 0xA742, 0xA74A, 0xA74F, 'P2443')):
        K.fuzz(s, f, {a: ('b', B), b: ('b', B), 0xA738: ('b', [0]), 0xA75D: ('b', [0]), o: ('b', [0])}, lambda x, a=a, b=b, o=o: {o: int(x[a] or x[b])}, 20, stubs=DTC, text=f'[{o:04X}] = 1: one of the two {t} measurements is done')
    def stuck():
        e = K.machine(DTC); a, b, al, r, p, l = ri(0, 4) > 0, ri(0, 4) > 0, ri(0, 4) > 0, ch([1., 500.]), u(0, 20), u(0, 20)
        puts(e, (0xA738, 'b', 0), (0xA756, 'b', a), (0xA752, 'b', b), (0xA757, 'b', 0), (0xA758, 'b', 0), (0xA759, 'b', 0), (0xA75D, 'b', al), (0xA73E, 'b', 1), (0xA670, 'f', p), (0xA674, 'f', l), (0xA6E4, 'f', r), (0xA6D4, 'f', 50.), (0xA6D8, 'f', 50.)); [put32(e, 0x2FD4 + i, 0) for i in (0, 8)]; e.call(0x8B00E)
        over = p > l * tab(0xABB74, K.get(e, 0xA6E4, 'f')); g = g8(e, 0xA757, 0xA758, 0xA759); return g == [int(a and b), int(al and b and over and a), int(al and b and not over)], tuple(g)
    def p0411():
        e = K.machine(DTC); x = [u(5, 40) for _ in range(4)]; a = ri(0, 4) > 0; puts(e, (0xA738, 'b', 0), (0xA735, 'b', 1), (0xA756, 'b', a), (0xA75D, 'b', 1), (0xA73E, 'b', 1), (0xA75A, 'b', 0), (0xA75B, 'b', 0), (0xA75C, 'b', 0), (0xA6A8, 'f', 12.), (0xA698, 'f', 12.), (0xA6C0, 'f', 12.), (0xA6CC, 'f', x[0]), (0xA6DC, 'f', x[1]), (0xA6D0, 'f', x[2]), (0xA6E0, 'f', x[3])); e.call(0x8B11E)
        bad = x[0] < x[1] or x[2] < x[3]; w = [0, 0, 0] if not a else [1, int(bad), int(not bad)]; w2 = [0, 0, 0] if not a else [1, int(x[0] > x[1] or x[2] > x[3]), int(not (x[0] > x[1] or x[2] > x[3]))]; g = g8(e, 0xA75A, 0xA75B, 0xA75C); return g in (w, w2) and (g == w) == (w == g) and p0411.fix(g, w, w2), (a, g[1])
    seen = {}
    def fix(g, w, w2): seen['lo'] = seen.get('lo', True) and g == w; seen['hi'] = seen.get('hi', True) and g == w2; return seen['lo'] or seen['hi']
    p0411.fix = fix
    if on('E'):
        trial('E5', '[A757] = 1: flow estimate and both-shut pulses are there, P2440 / P2442 can be judged; [A758] bad, [A759] good', 400, stuck)
        trial('E6', '[A75A] = 1: P0411 can be judged; [A75B] bad, [A75C] good', 300, p0411); print('   P0411 is bad when a flow is', 'BELOW' if seen.get('lo') else 'ABOVE', 'its limit')
    def rise():
        e = K.machine(DTC); n, v, al = ch([86, 88]), ch([3., 9.]), ri(0, 5) > 0; puts(e, (0x63C4, 'f', 10.), (0x67EE, 'h', 5), (0x8E46, 'b', 1), (0x8E7E, 'b', 1), (0xA735, 'b', al), (0xA737, 'b', 1), (0xA7DA, 'h', 99), (0xA7DC, 'h', 99), (0xA7DE, 'h', n), (0xA7E0, 'h', n), (0xA5F8, 'f', v), (0xA73E, 'b', 0), (0xA739, 'b', 0), (0xA75D, 'b', 0), (0xA738, 'b', 0)); e.call(0x8942E)
        d = al and n == 88; return g8(e, 0xA738, 0xA739) == [int(d and v < 7), int(d and v >= 7)], (d, v)
    if on('E'): trial('E7', '[A739] = 1 when the pressure rise was big enough (7 mmHg), [A738] = 1 when it was too small', 200, rise)
    # --- G: times and the service test
    TS = (0xA7BA, 0xA7BC, 0xA7BE, 0xA7C0)
    K.fuzz('G1', 0x8B366, {0xA72A: ('b', [0, 1, 2, 3, 4]), 0xA72B: ('b', [1]), **{a: ('h', [0, 7, 65535]) for a in TS}}, lambda x: {a: min(x[a] + 1, 65535) if x[0xA72A] == i + 1 else 0 for i, a in enumerate(TS)}, 100, text='[A7BA], [A7BC], [A7BE], [A7C0] = passes in valve state 1, 2, 3, 4')
    for stop in B: K.fuzz(f'G2{stop}', 0x8B400, {0x4130: ('f', [4., 12.]), 0x6624: ('f', [400., 800.]), 0x67EC: ('h', [40, 41]), 0x65BD: ('b', B)}, lambda x, stop=stop: {0xA75E: int(x[0x4130] >= 5 and x[0x6624] >= 500 and x[0x67EC] >= 41 and not stop and x[0x65BD] == 1)}, 100, stubs={0x22F92: stop}, text=f'[A75E] = engine running at 500 rpm or more, 5 V, ignition on (stopped = {stop})')
    K.fuzz('G3', 0x8B4CC, {0xA75E: ('b', [0, 1, 1]), 0xA726: ('h', [0, 938, 939]), 0xA764: ('b', B), 0xA767: ('b', B), 0xA728: ('h', [313, 314]), 0xA76A: ('b', B), 0xA76D: ('b', B)},
           lambda x: dict(zip((0xA75F, 0xA760, 0xA761), (0, 0, 0) if not x[0xA75E] or x[0xA726] > 938 else (1, 1, 1) if not x[0xA764] else (1, 1, 0) if not x[0xA767] else (int(x[0xA728] <= 313 and not (x[0xA76A] and x[0xA76D])), 0, 0))), 300, text='[A75F] pump, [A760] valve 1, [A761] valve 2 asked on by the service test: all, then valve 1 only, then both shut')
    K.fuzz('G4', 0x8B55C, {0x8E46: ('b', B), 0x8E7F: ('b', B), 0x8E80: ('b', B), 0xA728: ('h', [5, 65535])}, lambda x: {0xA728: min(x[0xA728] + 1, 65535) if (x[0x8E46], x[0x8E7F], x[0x8E80]) == (1, 0, 0) else None}, 60, text='[A728] = passes with the pump on and both valves shut in the service test')
    def steps():
        e = K.machine(); two, p, p1, n = ri(0, 1), u(-5, 40), u(0, 20), ch([62, 63]); F6 = (0xA762, 0xA763, 0xA764, 0xA765, 0xA766, 0xA767)
        puts(e, (0x8E46, 'b', 1), (0x8E7F, 'b', 1), (0x8E80, 'b', not two), (0x63C4, 'f', 10.), (0x63FC, 'f', 0.), (0x65FC, 'f', 0.), (0x85D7, 'b', 1), (0x6354, 'f', 40.), (0xA6E8, 'f', p), (0xA800, 'h', 20), (0xA802, 'h', 20), (0xA804, 'h', 40), *((a, 'h', n) for a in (0xA806, 0xA808, 0xA80A, 0xA80C)), *((a, 'b', 0) for a in F6), (0xA6F0, 'f', p1), *((a, 'f', 99.) for a in (0xA6F4, 0xA6F8, 0xA6FC, 0xA700, 0xA704))); e.call(0x8B5AA)
        l = p1 + 6 if two else tab(0xAB638, 40.); d, ok = n >= 63, p >= l; f = [int(d and ok), int(d and not ok), int(d)]; g = g8(e, *F6), [K.get(e, a, 'f') for a in (0xA6F4, 0xA6F8, 0xA6FC, 0xA700, 0xA704)]; z = [0, 0, 0]
        w = [99., p, l, 99., 99.] if not two else [p, 99., 99., p, l]; return g[0] == (z + f if two else f + z) and all(near(a, b) for a, b in zip(g[1], w if d else [99.] * 5)), (two, d, ok)
    def judge():
        e = K.machine(); p, p2, n = u(0, 200), u(0, 100), ch([62, 63]); F6 = (0xA768, 0xA769, 0xA76A, 0xA76B, 0xA76C, 0xA76D); puts(e, (0x8E46, 'b', 1), (0x8E7F, 'b', 0), (0x8E80, 'b', 0), (0x6354, 'f', 40.), (0xA6E8, 'f', p), (0xA6F4, 'f', p2), (0xA80E, 'h', 20), *((a, 'h', n) for a in (0xA810, 0xA812, 0xA814, 0xA816)), *((a, 'b', 0) for a in F6), (0xA70C, 'f', 999.), (0xA710, 'f', 999.)); e.call(0x8B8BE)
        d = n >= 63; a_, b_ = p >= tab(0xAB64C, 40.), p >= p2 + 6; w = [int(d and a_), int(d and not a_), int(d), int(d and b_), int(d and not b_), int(d)]; return g8(e, *F6) == w and near(K.get(e, 0xA70C, 'f'), p if d else 999.) and near(K.get(e, 0xA710, 'f'), p2 + 6 if d else 999.), (d, a_, b_)
    if on('G'):
        trial('G5', 'service steps 1 and 2: [A762] / [A765] good, [A763] / [A766] bad, [A764] / [A767] done; [A6F8] / [A6FC] = pressure rise and limit of step 1, [A6F4] = [A700] / [A704] of step 2 (limit = step 1 + 6 mmHg)', 400, steps)
        trial('G6', 'service step 3, both shut: [A768] good, [A769] bad, [A76A] done against table 0x0AB64C; [A76B] good, [A76C] bad, [A76D] done against step 2 + 6 mmHg; [A70C] / [A710] = rise and limit', 300, judge)
    # --- H: rear trim codes
    for s, f, c, o in (('H1', 0x8C4B2, 77, 0xA824), ('H2', 0x8C7A4, 70, 0xA825)):
        r = 0x9A836 + 20 * c; i, b = R8(r), R8(r + 1)
        K.fuzz(s, f, {0xA827: ('b', B), 0xA826: ('b', B), 0x399E + 2 * i: ('b', [0, b]), 0x3B06 + 2 * i: ('b', [0, b]), o: ('b', [0])}, lambda x, i=i, o=o: {o: int(bool(x[0xA827] and not x[0xA826] and (x[0x399E + 2 * i] or x[0x3B06 + 2 * i])))}, 60, text=f'[{o:04X}] = 1: P{W(0x9A838 + 20 * c):04X} failed in the last drive or is stored; the stored limits are used')
    def passed(f, kept, cnt, n_, o):
        def one():
            e = K.machine(DTC); same, n, t = ri(0, 1), ch([R8(n_) - 1, R8(n_)]), ch([-.2, 0., .2]); puts(e, (0xA822, 'b', 1), (0xA824, 'b', 0), (0xA825, 'b', 0), (0xA823, 'b', same), (0xA828, 'f', t), (kept, 'h', P(0)), (cnt, 'b', n)); e.call(f); good = t <= 0 if kept == 0x3078 else t >= 0
            return K.get(e, kept, 'h') == P(int(same and good and n >= R8(n_))), (same, good, n >= R8(n_))
        return one
    if on('H'):
        trial('H3', '[3078] := 1 when the P2097 test passed in the running state of the stored fault', 200, passed(0x8C64E, 0x3078, 0xA831, 0xC477B, 0)); trial('H4', '[307A] := 1, the same for P2096', 200, passed(0x8C922, 0x307A, 0xA832, 0xC4780, 0))
    # --- I: starter
    K.fuzz('I1', 0x8CD4E, {0x69A9: ('b', [0]), 0x69AA: ('b', [1]), 0xA83D: ('b', [0]), 0xA841: ('b', [0])}, lambda x: {0xA83D: 1, 0xA841: 1}, 10, text='without the starter control both relay tests count as passed: [A83D] = [A841] = 1')
    def crank():
        e = K.machine({0x584BE: (v := int(ri(0, 5) > 0)), 0x2F8EA: (c := ri(0, 1)), 0x582D2: 1}); n, pin, was, hot, bat, sp = ch([12, 13]), ri(0, 1), ri(0, 1), ri(0, 1), ch([7., 12.]), ch([0., 5.]); puts(e, (0x65D6, 'b', pin), (0x4130, 'f', bat), (0x65FC, 'f', sp), (0xA83E, 'b', was), (0xA844, 'b', n), (0xA83F, 'b', hot), (0xA845, 'b', was), (0xA840, 'b', 0), (0xA841, 'b', 0)); e.call(0x8CE14)
        cc = None; z = (1 if n >= 13 else was) if c else 0; h = hot or pin; end = v and bat >= 8 and sp < 1 and not z and was; g = g8(e, 0xA83E, 0xA840, 0xA841); return g == [z, int(bool(end and not h)), int(bool(end and h))], tuple(g)
    def sig():
        e = K.machine({0x584BE: 1, 0x2F8EA: 0, 0x582AC: 0, 0x582D2: 1}); hot, was, bat = ri(0, 1), ri(0, 1), ch([7., 12.]); puts(e, (0x69A9, 'b', 0), (0x69AA, 'b', 1), (0x65CF, 'b', 0), (0x4130, 'f', bat), (0x65FC, 'f', 0.), (0xA84C, 'b', 0), (0xA84D, 'b', 0), (0xA84E, 'b', 0), (0xA84F, 'b', hot), (0xA851, 'b', was)); e.call(0x8D09E); ok = bat >= 8; return g8(e, 0xA84C, 0xA84D) == [int(ok and was and not hot), int(ok and hot)], (ok, hot, was)
    def sighi():
        e = K.machine({0x584BE: 1, 0x2F8EA: 0, 0x582AC: 0, 0x582D2: 1, **DTC}); s, n = ri(0, 1), ch([468, 469]); puts(e, (0x69A9, 'b', 0), (0x69AA, 'b', 1), (0x65CF, 'b', s), (0x4130, 'f', 12.), (0xA854, 'b', 0), (0xA855, 'b', 0), (0xA856, 'h', n)); e.call(0x8D1DE); return g8(e, 0xA854, 0xA855) == [int(s and n >= 469), int(not s)], (s, n)
    if on('I'):
        trial('I2', '[A83E] = 1: cranking has lasted 13 passes; at its end [A840] = 1 when the crank request was never seen, else [A841] = 1', 600, crank)
        trial('I3', '[A84D] = 1: the start signal was seen in a crank, P0616 passed', 100, sig); trial('I4', '[A855] = 1: the start signal is off with the engine running, P0617 passed', 100, sighi)
    # --- J: P0111
    def warm():
        m = ri(0, 1); e = K.machine({0x582AC: m}); c, a_, s, old = ch([60., 70.1, 96.]), u(0, 9000), u(-20, 90), ri(0, 1); puts(e, (0x6350, 'f', c), (0x63D0, 'f', a_), (0x6354, 'f', s), (0xA866, 'b', old)); e.call(0x8D43A); ok = c >= (95 if m else 70) and a_ >= (0 if m else tab(0xAB754, s)); return g8(e, 0xA866) == [int(ok or old)], (ok, m)
    def drive():
        e = K.machine(); w, n, c, new, v, air = ri(0, 4) > 0, ch([13, 15]), ch([13, 15]), ri(0, 4) == 0, ch([0., 30., 50.]), ch([10., 20.]); puts(e, (0x63C4, 'f', air), (0x65FC, 'f', v), (0xA866, 'b', w), (0xA863, 'b', 3), (0xA872, 'b', 3 - new), (0xA864, 'b', n), (0xA873, 'b', c), (0xA867, 'b', 0)); e.call(0x8D498)
        c2 = c + 1 if v >= 40 else 0; n2 = 0 if not w else n + (v >= 4 and air >= 15); return g8(e, 0xA867) == [int(not new and v >= 40 and c2 >= 15 and n2 >= 15)], (new, v >= 40, n2 >= 15, c2 >= 15)
    def allowed():
        m = ri(0, 1); e = K.machine({0x582AC: m, 0x584C8: (a_ := int(ri(0, 5) > 0)), 0x582D2: (b_ := int(ri(0, 5) > 0))}); n, v, t = ch([0, 1, 2, 3, 4]), ch([20., 250.]), ch([0, 1]); puts(e, (0x6354, 'f', 40.), (0x65FC, 'f', v), (0x2184, 'f', 80.), (0xA863, 'b', n), (0xA870, 'h', t)); e.call(0x8D5EE); return g8(e, 0xA865) == [int(a_ and b_ and v < 200 and n >= (1 if m else 3))], (n >= 3, m, a_, b_)
    if on('J'):
        trial('J2', '[A866] := 1 once coolant is 70 C and the air mass since start passed table 0x0AB754 (95 C alone in the service mode)', 400, warm)
        trial('J3', '[A867] := 1 after 15 s on end at 40 km/h or more and 15 s in all at 15 g/s or more since the last counted stop', 400, drive); trial('J4', '[A865] = 1: 3 such stops counted (1 in the service mode), P0111 may be judged', 400, allowed)
    # --- L: P0128
    K.fuzz('L1', 0x8EA4C, {0xA8B0: ('f', [1.])}, lambda x: {0xA8B0: F(0xC545C)}, 3, text=f'[A8B0] = coolant that passes the thermostat test: {F(0xC545C):g} C')
    def sums():
        e = K.machine(); run, t, i, mt, ct = ri(0, 1), ch([0., 1e9]), ri(0, 155), u(20, 90), u(20, 90); a, b, r, o = (u(-500, 500) for _ in range(4)); puts(e, (0x6624, 'f', 900. if run else 100.), (0x4144, 'f', ct), (0xA8AC, 'f', mt), (0xAB5C, 'b', i), (0xA8B4, 'f', 0.), (0xA8B8, 'f', a), (0xA8BC, 'f', b), (0xA8C0, 'f', t), (0xA8C4, 'f', 7.), (0xA8D8, 'f', r), (0xA8DC + 4 * i, 'f', o)); e.call(0x8E964); d = mt - ct; g = [K.get(e, x, 'f') for x in (0xA8B8, 0xA8BC, 0xA8C4)]
        return all(near(x, y, 2e-3) for x, y in zip(g, (a + d, 0. if t else b + d, r - o + d) if run else (a, b, 7.))), (run, bool(t))
    def early():
        e = K.machine({0x584C8: (a_ := int(ri(0, 7) > 0)), 0x582D2: 1}); t0, tc, s, v, ct = u(-10, 40), u(-10, 60), u(20, 90), ch([20., 50.]), u(0, 90); m, d, w, q = u(0, 90), u(-9000, 9000), u(-9000, 9000), ri(0, 900); need = 86.1; puts(e, (0x6354, 'f', tc), (0x4144, 'f', ct), (0x65FC, 'f', v), (0x30A0, 'f', t0), (0x67EE, 'h', q), (0xA8AC, 'f', m), (0xA8B8, 'f', d), (0xA8C4, 'f', w), (0xA8B0, 'f', need), (0xA8CE, 'b', 0), (0xA8CF, 'b', 0)); e.call(0x8EA56)
        g = g8(e, 0xA8CE, 0xA8CF); gate = a_ and t0 >= -7 and m >= tab(0xAB5E8, tc) and v >= 30 and tc < 57
        if not gate: return g == [0, 0], 'gate'
        big = m - ct > tab(0xAB5FC, tc); l1, l2 = tab(0xABA84, tc), tab(0xABA90, q * 1.024); fail = big and (d > l2 or w > l1); ok = not big and ct > need - tab(0xABA78, t0) and not d > l2 and not w > l1; return g == [int(fail), int(ok)], (fail, ok)
    def warmv():
        e = K.machine(); tc, t0, ct, al = u(-10, 60), u(-10, 40), u(50, 95), ri(0, 5) > 0; m, b, w = u(60, 90), u(-9000, 9000), u(-9000, 9000); FL = (0xA8D1, 0xA8D2, 0xA8D3, 0xA8D4); puts(e, (0x6354, 'f', tc), (0x4144, 'f', ct), (0x30A0, 'f', t0), (0xA8AC, 'f', m), (0xA8B0, 'f', 86.1), (0xA8BC, 'f', b), (0xA8C4, 'f', w), (0xA8D0, 'b', al), *((a, 'b', 0) for a in FL)); e.call(0x8EC3C); g = g8(e, *FL)
        if not (al and tc < 57): return g == [0] * 4, 'gate'
        x = {r: tab(r, t0 if r < 0xABAB4 else tc) for r in (0xAB610, 0xAB624, 0xABA9C, 0xABAA8, 0xABAB4, 0xABAC0, 0xABACC, 0xABAD8)}; f1 = m > x[0xABA9C]; f2 = m > x[0xABAA8]; n1, n2 = 86.1 - x[0xAB610], x[0xAB624]
        h1 = b > x[0xABAC0] or w > x[0xABAB4]; h2 = b > x[0xABAD8] or w > x[0xABACC]; w_ = [int(f1 and h1 and n1 > ct), int(f1 and not h1 and not n1 > ct), int(f2 and h2 and n2 > ct), int(f2 and not h2 and not n2 > ct)]; return g == w_, tuple(g)
    def gate():
        e = K.machine({0x584C8: (a_ := ri(0, 1)), 0x582D2: (b_ := int(ri(0, 4) > 0))}); t, v = ch([-9., 0., 20.]), ch([20., 40.]); puts(e, (0x65FC, 'f', v), (0x30A0, 'f', t)); e.call(0x8EB70); return g8(e, 0xA8D0) == [int(a_ and b_ and t >= -7 and v >= 30)], (t >= -7, v >= 30, a_, b_)
    if on('L'):
        trial('L2', '[A8B8] = sum of modelled less real coolant since the start, [A8BC] = the same since the last restart, [A8C4] = over the last 156 samples (30 s)', 300, sums)
        trial('L3', '[A8CE] = 1 early verdict bad: the real coolant lags the model; [A8CF] = 1 early verdict good', 400, early)
        trial('L4', '[A8D1] bad / [A8D2] good at the first model temperature, [A8D3] bad / [A8D4] good at the second', 300, warmv); trial('L5', '[A8D0] = 1: start at -7 C or more, 30 km/h or more, no code in the way', 200, gate)
    # --- M: throttle sensor codes
    def volt(f, kept, good, early_, keep, c, lim, state):
        def one():
            e = K.machine({0xD718: (s := ri(0, 2))}); al = ri(0, 5) > 0; n = [ch([4, 5]) for _ in range(3)]; ek = ri(0, 1); puts(e, (0x8CAA, 'b', al), (0x233C, 'b', 0), (0x4024, 'h', 30000), (kept, 'h', P(0)), (keep, 'b', 0), (good, 'b', 0), (early_, 'b', ek), (c, 'h', n[0]), (c + 2, 'h', n[1]), (c + 4, 'h', n[2])); e.call(f)
            bad = al and s == state; w = [int(bad and n[1] >= 5), int(al and not bad and n[0] >= 5), (1 if n[2] >= 5 else ek) if bad else (0 if not al or n[0] >= 5 else ek)]; return [K.get(e, kept, 'b'), *g8(e, good, early_)] == w, (bad, al, n[0] >= 5)
        return one
    if on('M'):
        for s, t, z in (('M1', 'P0123: kept [30B4], [AB88] good, [AB8A]', (0x8F328, 0x30B4, 0xAB88, 0xAB8A, 0xAB8C, 0xAB7C, 6, 1)), ('M2', 'P0122: kept [30B6], [AB89] good, [AB8B]', (0x8F41C, 0x30B6, 0xAB89, 0xAB8B, 0xAB8D, 0xAB82, 6, 2)), ('M3', 'P0223: kept [30B8], [AB9C] good, [AB9E]', (0x8F5B0, 0x30B8, 0xAB9C, 0xAB9E, 0xABA0, 0xAB90, 6, 1)), ('M4', 'P0222: kept [30BA], [AB9D] good, [AB9F]', (0x8F6C2, 0x30BA, 0xAB9D, 0xAB9F, 0xABA1, 0xAB96, 6, 2))): trial(s, t + ' now: each after 6 calls', 400, volt(*z))
    def dis():
        e = K.machine(); a = [ch([(20., 21.), (20., 60.)]), 0][0]; al = ri(0, 5) > 0; bad = a[1] == 60.; n = [ch([3, 5]), ch([40, 52]), ch([3, 5])]; puts(e, (0x212C, 'b', 1), (0xAB76, 'b', al), (0xAB64, 'f', a[0]), (0xAB68, 'f', a[1]), (0xAB74, 'h', n[0]), (0xAB70, 'h', n[1]), (0xAB72, 'h', n[2]), (0xAB77, 'b', 0), (0xAB78, 'b', 0), (0x30B0, 'h', P(0)), (0xAB79, 'b', 0)); e.call(0x8F0E2)
        return [K.get(e, 0x30B0, 'b'), *g8(e, 0xAB77, 0xAB78)] == [int(al and bad and n[1] >= 52), int(al and not bad and n[0] >= 5), int(al and bad and n[2] >= 5)], (al, bad, n[2] >= 5, n[1] >= 52)
    if on('M'): trial('M5', 'P2135: kept [30B0] after 53 calls apart, [AB78] = 1 after 6, [AB77] = 1 after 6 calls in agreement', 400, dis)
    def pair():
        e = K.machine({0xBE8C4: 20000, 0x317C: 0, 0x3190: 0}); al = ri(0, 5) > 0; raw = ri(0, 65535); n = [ch([4, 5]) for _ in range(3)]; puts(e, (0x30BC, 'h', P(0)), (0xABAE, 'b', 0), (0x6598, 'f', 1.), (0x6242, 'h', raw), (0x6244, 'h', 20000), (0x8CAA, 'b', al), (0x233C, 'b', 0), (0xABAF, 'b', 0), (0xABAA, 'b', 0), (0xABAB, 'b', 0), *((0xABA4 + 2 * i, 'h', n[i]) for i in range(3))); e.call(0x8F864); g = [K.get(e, 0x30BC, 'b'), *g8(e, 0xABAA, 0xABAB)]
        bad = K.get(e, 0xABA8, 'h') == 0 and al; w = [int(bad and n[0] >= 5), int(al and not bad and n[2] >= 5), int(bad and n[1] >= 5)]; return g == w, (al, bad)
    if on('M'): trial('M6', 'P060B: [ABAA] = 1 after 6 calls with the two readings together, [ABAB] = 1 after 6 apart', 300, pair)
    # --- N: P0125, P0116
    def p0125():
        e = K.machine({0x584C8: (a_ := int(ri(0, 4) > 0)), 0x2F8EA: (c := int(ri(0, 4) == 0)), 0x582D2: 1}); t, z = ch([10., 30.]), ri(0, 1); [K.put(e, a, 'b', 255 * z) for a in range(0xADAC, 0xADAC + 90)]; K.put(e, 0x635C, 'f', t); e.call(0x8FAEC); return g8(e, 0xABC0) == [int(a_ and not c and t < 20 and z)], (a_, c, t < 20, z)
    def mean10():
        e = K.machine({0xBDBCC: 0}); off, n, first = ri(0, 2) == 0, ch([0, 4, 10]), ri(0, 1); s, q = n * 50., n * 20.; puts(e, (0x6350, 'f', 50.), (0x6364, 'f', 20.), (0x30D0, 'f', s), (0x30C8, 'f', q), (0x30D8, 'h', P(n)), (0x8E98, 'b', off), (0xABE0, 'b', 1), (0xABD4, 'f', 61.), (0xABD8, 'f', 31.), (0xABCC, 'f', 9.), (0xABC8, 'f', 9.), (0xABD0, 'b', 0)); e.call(0x8FDEE)
        g = K.get(e, 0xABCC, 'f'), K.get(e, 0xABC8, 'f'), K.get(e, 0xABD0, 'b'); return g == ((9., 9., 0) if off or n < 10 else (50., 20., 1)), (off, n)
    def p0116():
        e = K.machine({0x584C8: 1}); off, age, hot, rdy, k = ch([1e4, 3e4]), ch([7499, 7500]), ch([10., 200.]), ri(0, 1), ri(0, 1); puts(e, (0x30C0, 'f', hot), (0x682C, 'f', 20.), (0x8EAC, 'f', off), (0x2334, 'h', age), (0xABD0, 'b', rdy), (0xABD2, 'b', k), (0xABD3, 'b', 0)); e.call(0x8FEB6); return g8(e, 0xABD1) == [int(off >= 21600 and age < 7500 and hot >= tab(0xAB760, 20.) and rdy and not k)], (off, age, hot, rdy)
    if on('N'):
        trial('N1', '[ABC0] = 1: P0125 may be judged: start coolant under 20 C, running, 10.9 V, not judged yet in this drive', 200, p0125); trial('N2', '[ABCC] / [ABC8] = mean of 10 coolant / intake air readings after key-on, [ABD0] = 1 ready', 200, mean10)
        trial('N3', '[ABD1] = 1: P0116 may be judged: engine off 6 h or more, under 7500 passes since key-on, hot at key-off, means ready, no verdict yet', 300, p0116)
    # --- O: cam following
    V = [0x30E4, 0x30EC, 0x30F4, 0x30FC, 0x3114, 0x311C, 0x3124, 0x312C]; Q = [0x3104, 0x3108, 0x3134, 0x3138]
    if on('O'):
        copies('O1', 0x908B6, 0x9083C, 0x91156, V, Q, 'cam following, both cams')
        def window(f=None):
            e = K.machine(DTC); c = ri(0, 1); b = 0x98354 if c else 0x982F4; x = 0x98344 + 0x60 * c; pos, neg = u(0, 8000), u(-8000, 0); L = lambda a: int.from_bytes(K.rom[a:a + 4], 'big') & 0xFFFF; n = ch([312, 313])
            puts(e, (0xAC06, 'b', 1), (0xAC00, 'h', 313), (L(b + 8), 'h', n), (L(b + 16), 'f', pos), (L(b + 20), 'f', neg), (L(b + 24), 'f', 5300.), (L(b + 28), 'f', -5300.), (0x9244, 'f', 0.), (0x9248, 'f', 0.), (0x91A4, 'f', 0.), (0x91A8, 'f', 0.)); v = (0x3114, 0x311C, 0x3124, 0x312C, 0x3134, 0x3138) if c else (0x30E4, 0x30EC, 0x30F4, 0x30FC, 0x3104, 0x3108); [put32(e, a, 7) for a in v[:4]]; [K.put(e, a, 'h', P(1)) for a in v[4:]]
            e.call(0x90BE0, regs={4: b, 5: x, 6: c}); g = [get32(e, a) for a in v[:4]] + [K.get(e, a, 'h') for a in v[4:]]; s16 = lambda q: int(q * 2) & 0xFFFF; w = [s16(pos), s16(neg), 10600, s16(-5300.), P(0), P(0)] if n == 313 else [7] * 4 + [P(1)] * 2; return g == w, (c, n)
        trial('O2', 'after 313 passes [30F4] / [30FC] = limits of [30E4] / [30EC] (x 2), marks [3104] / [3108] := 0; second cam [3124] / [312C], [3134] / [3138]', 200, window)
        for k, lim in ((0, 313), (2, 469)): K.fuzz(f'O3{k}', 0x90E2A, {0xAC00: ('h', [0])}, lambda x, lim=lim: {0xAC00: lim}, 3, stubs={0x582AC: k}, text=f'[AC00] = passes of one window: {lim}')
        def count():
            e = K.machine({0x582D2: 1}); c = ri(0, 1); b = 0x98354 if c else 0x982F4; x = 0x9833C + 0x60 * c; L = lambda a: int.from_bytes(K.rom[a:a + 4], 'big') & 0xFFFF; n, d, rdy, blk, dr, act, h1, h2 = ri(0, 9), ri(0, 9), ri(0, 1), ri(0, 1), ri(0, 1), ch([10, 11]), ri(0, 1), ri(0, 1); N, D = (0x310C, 0x3110) if c else (0x30DC, 0x30E0); put32(e, N, n); put32(e, D, d); puts(e, (0xA59D, 'b', dr), (0xA5A3, 'b', blk), (0xAC02, 'b', act), (0xAC04, 'b', 0), (L(x), 'b', h1), (L(x + 4), 'b', h2)); e.call(0x90EF2, regs={4: b, 5: 1, 6: 1 - rdy, 7: x})
            return (get32(e, N), get32(e, D)) == (n + (rdy and not blk and not h1), d + (dr and act > 10 and not h2)), (rdy and not blk and not h1, dr and act > 10 and not h2)
        trial('O4', '[30DC] / [30E0] = drives with the first cam judged / drives that counted; [310C] / [3110] the second cam', 300, count)
    sys.exit(K.done())
