#!/usr/bin/env python3
"""Row 706, second reading of items 115, 121, 123, 220, 538, 556: which fuel terms are in a full pull and in a pedal press.  F1, F2: the whole program is stopped in a
driving state 36 s after the start, every byte of memory is set to 0 / 1 / 2 / 90 and every number moved by 0.1, and the mixture sum 0x02FFE0 and the tip-in routine 0x03A684 are run again.
L1..L5: full pedal in the car's logs.  Logs are not in the repo (~/personal/ae6l600l/logs).  About a minute."""
import collections, csv, glob, math, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_editor_limits as M
from second_read_injector_pulse import grid, fl
LOGS = os.environ.get('ROM_LOGS', os.path.expanduser('~/personal/ae6l600l/logs')) + '/'; OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
TERMS = {0x7340: 'factor', 0x73A4: 'cold start', 0x7BE4: 'air pump', 0x7354: 'cold start', 0x7374: 'cold start', 0x73B4: 'rising load', 0x7A08: 'leaving neutral', 0x7A14: 'after start', 0x7AF4: 'meaning not known, 0 here', 0x7B8C: 'small transient, 0.047 at most', 0x798C: 'open loop map', 0x7BA8: 'closed-loop target', 0x7A20: 'coolant over 101 C', 0x7A44: 'tank vapour, taken off', 0x7BCC: 'after a cut'}


def blind(k):
    import whole_car as W
    from emu_cold_engine_pull import st as state
    name, rpm, load, ped = k; c = W.Car(name, state(name, rpm, load, ped, 90), force={0x6354: 90.}); c.drive(36000); e = c.e; keep = bytes(e.c.ram[0:65536]); val = lambda a: struct.unpack('>f', keep[a:a + 4])[0]
    def back(*r):
        for a, b in r: e.c.ram[a:b] = list(keep[a:b])
    def search(run):
        base = run(); B = {}; F = {}; far = lambda d: abs(d - base) > 1e-3 * max(1, abs(base))
        for a in range(0x2000, 0xBF00):
            for v in (0, 1, 2, 90):
                if v == keep[a]: continue
                e.put(a, 1, v); d = run()
                if far(d): B.setdefault(a, {})[v] = d
                e.put(a, 1, keep[a])
        for a in range(0x2000, 0xBF00, 4):
            x = val(a)
            if not math.isfinite(x) or abs(x) > 1e5: continue
            for y in (x - .1, x + .1):
                e.put(a, 4, struct.unpack('>I', struct.pack('>f', y))[0]); d = run()
                if far(d): F.setdefault(a, []).append(round(d - base, 3))
            e.put(a, 4, int.from_bytes(keep[a:a + 4], 'big'))
        return base, B, F
    def fuel(): e.call(0x2FFE0); v = e.f(0x730C); back((0x7300, 0x7350)); return v
    def tip():
        e.put(0x62E4, 4, 0x40400000); e.put(0x7C5C, 1, 0); e.put(0x7C48, 4, 0); e.put(0x7C30, 4, 0); e.call(0x3A684); v = e.f(0x7C30) if e.b(0x7C5E) & 128 else 0.; back((0x7C20, 0x7C70), (0x62E4, 0x62E8)); return v
    return k, {a: round(val(a), 4) for a in TERMS}, search(fuel), search(tip)


def replay(f):
    """rows in open loop under load: commanded AFR beside the map, load change over 1.2 s, AFC, AFL"""
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; om, comp = grid(r, 0xAD674), grid(r, 0xAB004); K = ('time', 'RPM', 'MAF', 'MAP', 'FFB', 'AFC', 'AFL', 'Accelerator', 'CL/OL', 'ECT'); R = []; out = []; ld = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v); ld.append(60 * v[2] / max(v[1], 300) * comp(v[3] / .01933677, v[1]))
    for i in range(40, len(R)):
        t, rpm, _, _, ffb, afc, afl, ped, cl, ect = R[i]
        if ped < 15 or ld[i] < 1.0 or cl == 8 or ect < 165 or t < 60 or not 2000 < rpm < 6500: continue
        j = i
        while j and t - R[j][0] < 1.2: j -= 1
        out.append((rpm, ld[i], ffb, 14.7 / (1 + om(sum(ld[i - 1:i + 1]) / 2, rpm)), max(ld[j:i + 1]) - min(ld[j:i + 1]), afc, afl, ped, all(x[7] > 15 and x[8] == cl for x in R[j:i + 1])))
    return out


if __name__ == '__main__':
    fs = sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv'))
    with Pool(12) as p: b = p.map_async(blind, [('20.19e', 4000, 2.2, 4.4), ('20.19e', 2500, .6, 1.6), ('20.19c', 5500, 2.4, 4.4), ('20.19g', 4000, 2.2, 4.4), ('stock', 2500, .6, 1.6)], 1); L = [x for o in p.map(replay, fs, 1) for x in o]; B = b.get()
    for k, v, (s, sb, sf), (t, tb, tf) in B:
        print('  ', k, 'sum %.4f' % s, {f'{a:04X}': x for a, x in v.items() if x}, 'moved by', {f'{a:04X}': d for a, d in sf.items()}, 'other bytes', sorted(f'{a:04X}' for a in sb if a & ~3 not in sf))
        print('      tip-in %.0f' % t, 'stopped by', sorted(f'{a:04X}' for a, d in tb.items() if 0. in d.values()), 'changed by', sorted({f'{a & ~3:04X}' for a in tb} | {f'{a:04X}' for a in tf}))
    say('F1', all({a & ~3 for a in sb} | set(sf) == set(TERMS) for _, _, (_, sb, sf), _ in B), f'the same {len(TERMS)} cells move the mixture sum in every state, and nothing else: ' + ', '.join(f'[{a:04X}] {t}' for a, t in TERMS.items()))
    pull = [(k, v) for k, v, *_ in B if k[2] > 1]; say('F2', all({a for a, x in v.items() if x} == {0x7340, 0x798C} for _, v in pull), 'steady full pedal, warm: only the open loop map is not 0; ' + ', '.join(f'{k[0]} {k[1]} rpm {v[0x798C]}' for k, v in pull))
    gate = {0x6254, 0x726C, 0x7D18}; real = {0x5CA8, 0x620C, 0x6350, 0x6624, 0x6898, 0x7C38}
    say('F3', all(({a & ~3 for a in tb} | set(tf)) <= gate | real and (not t or gate <= {a for a, d in tb.items() if 0. in d.values()}) for *_, (t, tb, tf) in B), 'tip-in pulse: stopped by [6254] idle, [726C] cranking, [7D18] fuel cut; sized by rpm, coolant, and boost target or outside pressure minus manifold pressure; nothing else')
    d = lambda X: sorted(x[2] - x[3] for x in X); w = lambda q, t=.15: 100 * sum(abs(v) < t for v in q) / len(q)
    calm = d(x for x in L if x[4] < .06 and x[8]); up = d(x for x in L if x[4] > .5 and x[2] > 8)
    say('L1', w(calm) > 95 and abs(st.median(calm)) < .05, f'open loop, load over 1.0 and steady for 1.2 s: {len(calm)} rows, commanded AFR minus the map, middle {st.median(calm):+.2f}, within 0.15 {w(calm):.1f} %')
    say('L2', st.median(up) < -.3, f'load rising or falling by more than 0.5 in 1.2 s: {len(up)} rows, middle {st.median(up):+.2f}, 90 % between {up[len(up) // 20]:+.2f} and {up[-len(up) // 20 - 1]:+.2f}')
    say('L3', sum(x[5] == 0 for x in L) > .99 * len(L), f'AFC is 0 in {100 * sum(x[5] == 0 for x in L) / len(L):.1f} % of {len(L)} open loop rows'); F = [x for x in L if x[7] > 75]
    say('L4', F and st.median(x[6] for x in F) == 0, f'AFL with the pedal over 75 %: {len(F)} rows, {sorted(collections.Counter(round(x[6], 1) for x in F).items())}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
