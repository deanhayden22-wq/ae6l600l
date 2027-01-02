#!/usr/bin/env python3
"""Row 705, second reading of items 126, 436, 511, 530: wastegate duty and its limits.  B1, B2: blind search in the running program, every byte set to 0 / 1 / 2 / 90 and
every 4-byte number moved, which change the duty.  M1..M3: models written from the bytes beside the ROM code in five bins.  L1..L5: the same law on the car's logs.
Logs are not in the repo (~/personal/ae6l600l/logs).  About a minute."""
import collections, csv, glob, math, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as T, desc_types as DT, emu_editor_limits as M
from second_read_injector_pulse import grid, interp, fl, clip
LOGS = os.environ.get('ROM_LOGS', os.path.expanduser('~/personal/ae6l600l/logs')) + '/'
BINS = ('stock', '20.11', '20.19c', '20.19e', '20.19g'); A = lambda a: 0xFFFF0000 | a; OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def one(r, a): d = DT.read_table(r, a); return lambda v: interp(v, d['axes']['x'], d['values'])
class Tab:
    def __init__(s, r):
        s.target, s.init, s.top, s.atm = (grid(r, a) for a in (0xAA9F0, 0xAA9D4, 0xAA9B8, 0xAA980)); s.iat, s.ect, s.p, s.pi, s.neg, s.negi, s.pos, s.posi = (one(r, a) for a in (0xAA888, 0xAA8B0, 0xAA914, 0xAA8C4, 0xAA928, 0xAA8D8, 0xAA93C, 0xAA8EC)); s.r = r; s.cap = fl(r, 0x14004)
    def limit(s, tq, rpm, atm, iat, ect): return clip(s.top(tq, rpm) * s.atm(atm, rpm) * s.iat(iat) * s.ect(ect), 0, s.cap)
    def start(s, tq, rpm, atm, iat, ect): return s.init(tq, rpm) * s.atm(atm, rpm) * s.iat(iat) * s.ect(ect)


def blind(k):
    import whole_car as W
    from emu_cold_engine_pull import st as state
    name, rpm, load = k; c = W.Car(name, state(name, rpm, load, 4.4, 90), force={0x6354: 90.}); c.drive(12000); e = c.e; keep = bytes(e.c.ram[0:65536]); num = lambda a: int.from_bytes(keep[a:a + 4], 'big')
    def back(): e.c.ram[0x5C80:0x5D20] = list(keep[0x5C80:0x5D20]); e.c.ram[0x4400:0x4410] = list(keep[0x4400:0x4410])
    def run(): e.call(0x1383C); v = e.f(0x5C98); back(); return v
    base = run(); B = {}; F = {}
    for a in range(0x2000, 0xBF00):
        for v in (0, 1, 2, 90):
            if v == keep[a]: continue
            e.put(a, 1, v); d = run()
            if abs(d - base) > .02: B.setdefault(a, {})[v] = round(d, 1)
            e.put(a, 1, keep[a])
    for a in range(0x2000, 0xBF00, 4):
        x = struct.unpack('>f', keep[a:a + 4])[0]
        if not math.isfinite(x) or abs(x) > 1e5: continue
        for y in (x * .8 - 1, x * 1.2 + 1):
            e.put(a, 4, struct.unpack('>I', struct.pack('>f', y))[0]); d = run()
            if abs(d - base) > .02: F.setdefault(a, []).append(round(d - base, 2))
        e.put(a, 4, num(a))
    return k, round(base, 2), B, F


def fuzz(name):
    r = M.ROMS[name]; rnd = random.Random(705); e = T.Emu(r); t = Tab(r); bad = collections.Counter(); U = rnd.uniform; n = 1200; c = lambda a: fl(r, a)
    f = lambda a: struct.unpack('>f', struct.pack('>I', e.read_u32(A(a))))[0]; w = lambda a, v: e.ram_f32(A(a), v); b = lambda a, v: e.ram_u8(A(a), v)
    for _ in range(n):
        tq, rpm, atm, iat, ect = U(50, 420), rnd.choice((1850., 1950., 2500., 3500., 5200., 6600.)), U(600, 770), U(-20, 80), U(-10, 110); mapp, over = U(700, 2000), U(150, 1100); p0, i0, d0, l0 = U(-15, 15), U(-20, 15), U(0, 90), U(40, 90); g1, g2 = rnd.randint(0, 1), rnd.randint(0, 1)
        for a, v in {0x8558: tq, 0x6624: rpm, 0x6898: atm, 0x6364: iat, 0x6350: ect, 0x620C: mapp, 0x5CA4: over, 0x5CA0: U(-300, 400), 0x5CAC: p0, 0x5CB0: i0, 0x5C98: d0, 0x5CC4: l0}.items(): w(a, v)
        b(0x5D19, g1); b(0x5D1A, g2); err = f(0x5CA0); e.call(0x13B98)
        g1 = 1 if over < c(0xC0BD4) else 0 if over >= c(0xC0BD8) else g1; g2 = 1 if rpm < c(0xC0BE8) else 0 if rpm >= c(0xC0BEC) else g2
        if g1 or g2: want = 0., 0.
        else:
            want = [t.p(err) * t.pi(iat), i0]
            if err < c(0xC0BDC) and d0 >= c(0xC0BE4): want[1] = max(i0 + t.neg(err) * t.negi(iat), c(0xC0BF0))
            elif err >= c(0xC0BE0) and d0 < l0: want[1] = min(i0 + t.pos(err) * t.posi(iat), c(0xC0BF4))
        bad['P and I'] += not (abs(f(0x5CAC) - want[0]) < 2e-3 and abs(f(0x5CB0) - want[1]) < 2e-3)
        off = rnd.choice((0,) * 9 + (0x85D7, 0x65F6, 0x5D07, 0x9718, 0x9707, 0x9721, 0x5D08, 0x971A, 0x9713)); cells = (0x85D7, 0x65F6, 0x5D07, 0x9718, 0x9707, 0x9721, 0x5D08, 0x971A, 0x9713)
        for a in cells: b(a, int(a == off))
        w(0x5CAC, p0); w(0x5CB0, i0); b(0x5D04, 0); b(0x7BE0, 0); b(0x7BE1, 0); b(0x79C8, 0); b(0x79C7, 0); e.call(0x13D58); L = t.limit(tq, rpm, atm, iat, ect)
        want = (0., 0., 0.) if off and off != 0x9713 else (clip(t.start(tq, rpm, atm, iat, ect) + p0 + i0, 0, L), p0, i0)
        bad['duty'] += not (abs(f(0x5CC4) - L) < 2e-3 and all(abs(f(a) - v) < 2e-3 for a, v in zip((0x5CB4, 0x5CAC, 0x5CB0), want)))
        I, was, latch = rnd.choice((.1, .3, .49, .51, .64, .66, 1.)), rnd.randint(0, 1), rnd.randint(0, 1); w(0x3234, I); b(0x5D05, was); b(0x5D06, latch); e.call(0x139B0)
        L = 1 if I < c(0xC0BFC) and was else 0 if not latch or I >= c(0xC0C00) else 1; bad['IAM latch'] += e.read_u8(A(0x5D07)) != L
    return name, n, dict(bad), (round(c(0xC0BFC), 2), round(c(0xC0C00), 2), round(c(0xC0BF8), 1), r[0xC0BAD], t.cap)


def replay(f):
    t = Tab(M.ROMS['20.19e' if '20.19e' in f else '20.19c']); K = ('time', 'RPM', 'RQTQ', 'ATM(psi)', 'MAP', 'IAT', 'ECT', 'wgdc', 'tdi', 'Tdp', 'Accelerator', 'Trgt_Boost'); R = []; out = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(4, len(R) - 2):
        _, rpm, tq, atm, mp, iat, ect, dc, ti, tp, ped, tb = R[i]; W = R[i - 4:i + 2]
        if ped < 5 or max(x[1] for x in W) - min(x[1] for x in W) > 120 or max(x[2] for x in W) - min(x[2] for x in W) > 6 or max(x[9] for x in W) - min(x[9] for x in W) > 1 or min(x[10] for x in W) < 5: continue
        a = atm / .01933677; c = (iat - 32) / 1.8, (ect - 32) / 1.8; L = t.limit(tq, rpm, a, *c); s = t.start(tq, rpm, a, *c); out.append((dc, s, ti, tp, L, rpm, tb, ped, mp, iat, t.top(tq, rpm)))
    return out, max((x[7] for x in R), default=0), [(f[len(LOGS):], x[0], round(x[1]), x[10], round(clip(t.start(x[2], x[1], x[3] / .01933677, (x[5] - 32) / 1.8, (x[6] - 32) / 1.8) + x[8] + x[9], 0, 80), 1)) for x in R if x[10] > 50 and x[7] == 0 and x[1] > 2500 and x[4] > 5]


if __name__ == '__main__':
    fs = sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv'))
    with Pool(12) as p: b = p.map_async(blind, [('20.19e', 4000, 2.2), ('20.19e', 3000, 1.9), ('20.19c', 4000, 2.2), ('stock', 4000, 2.)], 1); z = p.map_async(fuzz, BINS, 1); Q = p.map(replay, fs, 1); Z = z.get(); B = b.get()
    ZERO = {0x85D7: 'pedal released', 0x65F6: 'engine stopped', 0x5D07: 'IAM latch', 0x5D08: 'boost disable during fuel cut (never set)', 0x9707: 'fault group', 0x9718: 'fault group', 0x971A: 'fault group', 0x9721: 'fault group'}; TEST = {0x5D00, 0x726E, 0x96A8}
    REAL = {0x5CA4, 0x5CA8, 0x5CB0, 0x620C, 0x6350, 0x6364, 0x6624, 0x6898, 0x8558}
    for k, base, by, nu in B: print('  ', k, 'duty', base, 'zeroed by', sorted(f'{a:04X}' for a, v in by.items() if a & ~3 not in REAL), 'moved by numbers', sorted(f'{a:04X}' for a in nu))
    say('B1', all({a for a in by if a & ~3 not in REAL} == set(ZERO) | TEST for _, _, by, _ in B), 'bytes that change the duty: ' + ', '.join(f'[{a:04X}] {t}' for a, t in ZERO.items()) + '; three more in test modes: ' + ', '.join(f'[{a:04X}]' for a in sorted(TEST)))
    say('B2', all(set(nu) | {a & ~3 for a in by if a & ~3 in REAL} <= REAL | {0x9718, 0x9720} for _, _, by, nu in B), 'numbers that change it: pressure, target, target over outside, I, coolant, intake air, rpm, outside pressure, requested torque; nothing else')
    for j, k in enumerate(('P and I', 'duty', 'IAM latch')): say(f'M{j + 1}', all(z[2][k] == 0 for z in Z), f'{k}: ' + ', '.join(f'{z[0]} {z[2][k]} of {z[1]} differ' for z in Z))
    print('   IAM under / back at / learned cell under / number of cells / duty cap:', {z[0]: z[3] for z in Z})
    L = [x for o, *_ in Q for x in o]; e = [x[0] - clip(x[1] + x[2] + x[3], 0, x[4]) for x in L]; w = lambda q, t: sum(abs(v) < t for v in q) / len(q)
    say('L1', w(e, 1.5) > .99, f'{len(L)} steady rows: logged duty minus the law, middle {st.median(e):+.2f}, within 1.5 points {100 * w(e, 1.5):.1f} %')
    top = max(m for _, m, _ in Q); over = [x for x in L if x[1] + x[2] + x[3] > 80.5]; say('L2', top < 80.5, f'highest duty in {len(Q)} logs {top}; the law without limits asked for more in {len(over)} rows')
    lo = [x for x in L if x[6] < 11.5]; hi = [x for x in L if x[6] > 13.3 and x[5] > 2100]; act = lambda x: abs(x[2]) > .3 or abs(x[3]) > .3; say('L3', not any(map(act, lo)) and all(map(act, hi)), f'correction at work: {sum(map(act, lo))} of {len(lo)} rows with a target under 11.5 psi, {sum(map(act, hi))} of {len(hi)} rows over 13.3 psi')
    cold = [(x, v) for x, v in zip(L, e) if x[9] < 50]; say('L4', w([v for _, v in cold], 1.5) > .99, f'{len(cold)} rows with intake air under 50 F: within 1.5 points {100 * w([v for _, v in cold], 1.5):.1f} %')
    no = [x for *_, o in Q for x in o]; say('L5', all(x[4] < 8 for x in no), f'duty 0 with the pedal past half, over 2500 rpm and 5 psi absolute: {len(no)} rows; (file, second, rpm, pedal, what the law gives) {no}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
