#!/usr/bin/env python3
"""Row 702, second reading of items 115, 414, 493, 514: the injector pulse.  C1..C3: models written from the bytes beside the ROM code (five bins); C4, C5: the
logged cell in the whole program; L1..L4: the same formula on the car's own logs, each small factor switched on and off.  Logs are not in the repo
(~/personal/ae6l600l/logs).  About a minute."""
import csv, glob, os, random, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'analysis')]
import sh2e_emu as T, desc_types as DT, emu_editor_limits as M
L_DIR = os.environ.get('ROM_LOGS', os.path.expanduser('~/personal/ae6l600l/logs')) + '/'
BINS = ('stock', '20.11', '20.19c', '20.19e', '20.19g'); A = lambda a: 0xFFFF0000 | a
OK = []; TAB = (0xAD738, 0xAD754, 0xAD770, 0xAD78C)
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
fl = lambda r, a: struct.unpack_from('>f', r, a)[0]
clip = lambda v, lo, hi: min(max(v, lo), hi)
near = lambda a, b: abs(a - b) <= 2e-5 * max(1, abs(a), abs(b))


def interp(x, X, Y):
    x = clip(x, X[0], X[-1]); i = max(i for i in range(len(X) - 1) if X[i] <= x); return Y[i] + (Y[i + 1] - Y[i]) * (x - X[i]) / (X[i + 1] - X[i])


def fuzz(name):
    r = M.ROMS[name]; rnd = random.Random(702); e = T.Emu(r); bad = dict(sum=0, pulse=0, small=0); n = 1500
    U = rnd.uniform; f = lambda a: struct.unpack('>f', struct.pack('>I', e.read_u32(A(a))))[0]
    X = [fl(r, 0xCD058 + 4 * i) for i in range(8)]
    for _ in range(n):
        v = {a: U(-.1, .4) for a in (0x7A20, 0x798C, 0x7B8C, 0x7BE4, 0x7A78, 0x7A7C, 0x7A80, 0x7A84, 0x7B44, 0x7B48, 0x7B4C, 0x7B50, 0x73B4, 0x7A08, 0x7A14,
                                     0x7AF4, 0x73A4, 0x7354, 0x7374, 0x7BA8, 0x7A44, 0x7BCC)}; v[0x7340] = U(.5, 1.5)
        for a, x in v.items(): e.ram_f32(A(a), x)
        e.call(0x2FFE0); g = v.get
        m = min(g(0x73A4) + g(0x7BE4), fl(r, 0xCBE00)) + g(0x7354) + g(0x7374); s = 1 + sum(g(a) for a in (0x73B4, 0x7A08, 0x7A14, 0x7AF4, 0x7B8C))
        if r[0xCBBD2] == 0x5A: s += m + max(g(0x798C), g(0x7BA8)) + g(0x7A20) - g(0x7A44) + g(0x7BCC)
        else: s += max(min(g(0x798C) + g(0x7A20), fl(r, 0xCBE04)), m) + g(0x7BCC) + g(0x7BA8) - g(0x7A44)
        want = [clip(s * g(0x7340), 0, 32)] + [clip((s + g(0x7B44 + 4 * i) + g(0x7A78 + 4 * i)) * g(0x7340), 0, 32) for i in range(4)]
        bad['sum'] += not all(near(w, f(0x730C + 4 * i)) for i, w in enumerate(want))

        load, rpm, base = U(0, 4), rnd.choice((800., 2500., 3999., 4000., 6000.)), U(200, 900)
        v = {0x63F8: load, 0x6624: rpm, 0x7344: base, 0x7AB4: U(.9, 1.1), 0x73A4: U(0, .2), 0x7A08: U(0, .2), 0x76D4: U(.8, 1.2), 0x7878: U(-.2, .2), 0x7AE4: U(-.1, .1), 0x733C: rnd.choice((0., 300.)),
             **{0x730C + 4 * i: U(0, 2) for i in range(5)}, **{0x7B6C + 4 * i: U(.9, 1.1) for i in range(4)}}; g = v.get
        for a, x in v.items(): e.ram_f32(A(a), x)
        e.call(0x397AC); k = f(0x7BC4)
        if rpm < fl(r, 0xCC3FC) and base < fl(r, 0xCC400):
            y = [DT.read_table(r, 0xAC760)['values'][i] for i in range(8)]; w = clip(interp(base, X, y), .5, 1.5)
        else: w = 1.
        bad['small'] += not near(k, w)
        e.call(0x30378); sc = clip(load * fl(r, 0xCBE0C), 0, 131072); e.call(0x301E4); c = (g(0x76D4) + g(0x7878) + g(0x7AE4)) * sc; lim = lambda x: clip(x, g(0x733C), 262136.)
        want = {0x7348: sc, 0x7344: lim(c * g(0x730C)), 0x7320: lim(c * g(0x730C) * k), 0x7324: lim(c * g(0x730C) * g(0x7AB4) * k),
                **{0x7328 + 4 * i: lim(c * g(0x7310 + 4 * i) * g(0x7AB4) * g(0x7B6C + 4 * i) * k) for i in range(4)}}
        bad['pulse'] += not all(near(w, f(a)) for a, w in want.items())
    return name, bad, n, r[0xCBBD2], fl(r, 0xCBE04)


def whole(k):
    """whole program: the logged cells [7D84 + 4j] against pulse + dead time, and each channel against its table"""
    import whole_car as W
    from emu_cold_engine_pull import st as state
    rpm, load = k; c = W.Car('20.19e', state('20.19e', rpm, load, 4.4 if load > 1 else 1.6, rpm / 50), gear=3, force={0x6354: 90., 0x971C: 0, 0x9704: 0}); [c.e.put(a, 1, 0) for a in (0x971C, 0x9704)]; c.drive(20000)
    r = M.ROMS['20.19e']; per = [grid(r, a) for a in TAB]; dead = c.e.raw(0x7350, 2) / 4; pw = [c.f(0x7290 + 4 * j) for j in range(4)]
    return k, dead, [c.f(0x7D84 + 4 * j) for j in range(4)], pw, [per[j](c.f(0x7324), c.f(0x6624)) for j in range(4)], c.f(0x7324)


def grid(r, rec):
    d = DT.read_table(r, rec); X, Y, V = d['axes']['x'], d['axes']['y'], d['values']
    def at(a, v):
        v = clip(v, a[0], a[-1]); i = max(i for i in range(len(a) - 1) if a[i] <= v); return i, (v - a[i]) / (a[i + 1] - a[i])
    def look(y, x):
        """y = the +4 axis input, x = the +8 axis input"""
        i, f = at(Y, y); j, g = at(X, x); return (V[j][i] * (1 - f) + V[j][i + 1] * f) * (1 - g) + (V[j + 1][i] * (1 - f) + V[j + 1][i + 1] * f) * g
    return look


def replay(f):
    """steady rows of one log: (rpm, base pulse ms, pedal, logged pulse, pulse without dead time and small factors, small-pulse factor, tables A..D)"""
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; comp = grid(r, 0xAB004); per = [grid(r, a) for a in TAB]; X = [fl(r, 0xCD058 + 4 * i) for i in range(8)]; Y = DT.read_table(r, 0xAC760)['values']
    K = ('time', 'RPM', 'MAF', 'MAP', 'FFB', 'AFC', 'AFL', 'IPW', 'Accelerator', 'ECT'); R = []; out = []; short = rows = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(8, len(R)):
        t, rpm, maf, mp, ffb, afc, afl, ipw, ped, ect = R[i]
        if rpm < 700 or ipw < .4 or ffb < 5 or ect < 165: continue
        load = 60 * maf / rpm * comp(mp / .01933677, rpm); base = load * fl(r, 0xCBE0C) / 1000 * 14.7 / ffb * (1 + (afc + afl) / 100); short += ped > 0 and rpm < 4000 and base < .6; rows += 1
        fast = rpm > 5000; W = R[i - (2 if fast else 6):i + 1]; Q = [60 * x[2] / x[1] for x in W]
        if t - W[0][0] > .5 or max(x[1] for x in W) - min(x[1] for x in W) > (600 if fast else 60) or max(Q) > 1.04 * min(Q) or max(x[8] for x in W) - min(x[8] for x in W) > (5 if fast else 1.5) or min(x[7] for x in W) < .4 or max(x[4] for x in W) - min(x[4] for x in W) > (.5 if fast else .2): continue
        small = interp(1000 * base, X, Y) if rpm < 4000 and base < .6 else 1.
        out.append((rpm, base, ped, ipw, small, *[g(1000 * base, rpm) for g in per]))
    return out, short, rows


if __name__ == '__main__':
    fs = sorted(glob.glob(L_DIR + '*20.19[ce]*/log*.csv'))
    with Pool(10) as p:
        y = p.map_async(whole, [(1000, .5), (2500, .4), (3000, 1.5), (5600, 3.0), (6300, 3.0)], 1); z = p.map_async(fuzz, BINS, 1); V = p.map(replay, fs, 1); Z, Y = z.get(), y.get()
    for i, (k, t) in enumerate((('sum', '0x02FFE0, mixture sum of each cylinder'), ('small', '0x0397AC, small-pulse factor (under 4000 rpm and 0.6 ms)'), ('pulse', '0x030378 + 0x0301E4, the pulses'))):
        say(f'C{i + 1}', not any(b[k] for _, b, *_ in Z), t + ': ' + ', '.join(f'{n} {b[k]} of {m} differ' for n, b, m, *_ in Z))
    say('C4', all(abs(g - w - d) < 1 for _, d, G, W_, *_ in Y for g, w in zip(G, W_)), 'whole program: logged cell [7D84 + 4j] = pulse j + dead time; ' + '; '.join(f'{k[0]} rpm {[round(g) for g in G]} us' for k, _, G, *_ in Y))
    R = [(w[0] / w[j], t[0] / t[j]) for k, _, _, w, t, b in Y for j in range(1, 4)]; say('C5', max(abs(a - b) for a, b in R) < .006, 'ratios between the channels are those of tables A B C D')
    z = [x for o in V for x in o[0]]; med = lambda q, i=None: st.median(x[3] - x[1] * (x[i] if i else 1) for x in q)
    print('logs', len(fs), 'rows with fuel, warm', sum(o[2] for o in V), 'steady', len(z)); rows = []
    for lo in range(1, 15):
        q = [x for x in z if lo <= x[1] < lo + 1 and 2000 <= x[0] < 4000]
        if len(q) >= 20: rows.append((lo, len(q), med(q), med(q, 5))); print('   2000 to 4000 rpm, base pulse %2d ms: %6d rows, logged minus formula %.2f ms without, %.2f with table A' % rows[-1])
    say('L1', all(.76 <= x[3] <= .93 for x in rows), f'left over with table A: {min(x[3] for x in rows):.2f} to {max(x[3] for x in rows):.2f} ms over the whole range = the dead time (0.81 ms at 14 V); without it {min(x[2] for x in rows):.2f} to {max(x[2] for x in rows):.2f}')
    q = [x for x in z if x[0] >= 5500 and x[2] > 60]; m = [med(q)] + [med(q, i) for i in (5, 6, 7, 8)]
    say('L2', len(q) > 15 and .7 < m[1] < .95 and max(m[0], *m[2:]) < .3, f'full pedal from 5500 rpm, {len(q)} rows: left over none {m[0]:.2f}, A {m[1]:.2f}, B {m[2]:.2f}, C {m[3]:.2f}, D {m[4]:.2f} ms: only table A leaves the dead time')
    d = [100 * (x[3]) * x[0] / 120000 for x in q]; w = [100 * (x[3] + x[1] * (max(x[6:9]) - x[5])) * x[0] / 120000 for x in q]
    say('L3', max(w) > 100, f'same rows: logged channel {min(d):.0f} to {max(d):.0f} % open, widest of the other three {min(w):.0f} to {max(w):.0f} %; rows at 100 or more {sum(a >= 100 for a in d)} and {sum(a >= 100 for a in w)}')
    n = sum(o[1] for o in V); say('L4', n < 100, f'rows with pedal down, under 4000 rpm and a base pulse under 0.6 ms: {n} of {sum(o[2] for o in V)}: the small-pulse factor is not in use on the warm car')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
