#!/usr/bin/env python3
"""Row 704, second reading of items 127, 128, 481, 486, 524: what is in logged timing.  Blind: the whole program is stopped in a driving state, then EVERY 4-byte
cell of RAM is raised by 1.0, one at a time, and the sum 0x03F368 is run again.  What moves the result is an input, with its sign and size (T1..T3).
Then the same terms in the car's logs (L1..L4).  Logs are not in the repo (~/personal/ae6l600l/logs).  About a minute."""
import collections, csv, glob, math, os, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import desc_types as DT, emu_editor_limits as M
from second_read_injector_pulse import grid, interp, fl
LOGS = os.environ.get('ROM_LOGS', os.path.expanduser('~/personal/ae6l600l/logs')) + '/'
OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
SUM = {0x7F0C: 1, 0x7F68: 1, 0x7F6C: 1, 0x7F74: 1, 0x7FBC: -1, 0x8000: -1, 0x81EC: 1, 0x8028: 1, 0x8038: -1, 0x803C: 1, 0x805C: 1, 0x8084: -1, 0x80B4: 1, 0x80C4: 1, 0x80E8: -1, 0x80F0: 1,
       0x8088: 1, 0x81DC: 1, 0x80B8: 1, 0x80DC: 1}                                                              # the published list (item 128)
STATES = {'part load': (2500, .6, 60), 'full pedal': (4000, 2.2, 90), 'full pedal 6000': (6000, 2.6, 130)}


def nudge(k):
    import whole_car as W
    from emu_cold_engine_pull import st as state
    name, where = k; rpm, load, spd = STATES[where]; c = W.Car(name, state(name, rpm, load, 4.4 if load > 1 else 1.6, spd), force={0x6354: 90., 0x971C: 0, 0x9704: 0}); [c.e.put(a, 1, 0) for a in (0x971C, 0x9704)]; c.drive(12000)
    e = c.e; keep = bytes(e.c.ram[0:65536]); out = {}; run = lambda: (e.call(0x3F368), [e.f(0x7E90 + 4 * i) for i in range(4)])[1]
    def back(): e.c.ram[0:65536] = list(keep)
    base = run(); back()
    for a in range(0x2000, 0xBF00, 4):
        v = struct.unpack('>f', keep[a:a + 4])[0]
        if 0x7E90 <= a < 0x7EA0 or not math.isfinite(v) or abs(v) > 1e5: continue
        e.put(a, 4, struct.unpack('>I', struct.pack('>f', v + 1.))[0]); r = run(); d = [round(x - y, 3) for x, y in zip(r, base)]
        if any(d): out[a] = (v, d)
        e.put(a, 4, int.from_bytes(keep[a:a + 4], 'big'))
        for i in range(0x7E80, 0x8100, 4): e.put(i, 4, int.from_bytes(keep[i:i + 4], 'big'))
    return k, base, out, e.c.ram and [round(struct.unpack('>f', keep[a:a + 4])[0], 2) for a in SUM]


def replay(f):
    r = M.ROMS['20.19e' if '20.19e' in f else '20.19c']; T = {k: grid(r, a) for k, a in (('base', 0xAE31C), ('act', 0xAE38C), ('ka', 0xAE680), ('comp', 0xAB004))}
    one = lambda a: (lambda d: (lambda v: interp(v, d['axes']['x'], d['values'])))(DT.read_table(r, a)); ect, iat = one(0xADBD8), one(0xADC14)
    K = ('time', 'RPM', 'MAF', 'MAP', 'Timing', 'FBKC', 'FLKC', 'IAM', 'IAT', 'ECT', 'Accelerator', 'MPH'); R = []; out = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(12, len(R) - 2):
        t, rpm, maf, mp, tim, fb, fk, im, ia, ec, ped, mph = R[i]
        if not (1500 < rpm < 6500 and ec > 170 and ped > 8 and mph > 15 and im == 1.): continue
        W = R[i - 8:i + 2]; q = [60 * x[2] / x[1] for x in W]
        if max(x[1] for x in W) - min(x[1] for x in W) > 90 or max(q) - min(q) > .05 or max(x[10] for x in W) - min(x[10] for x in W) > 2 or any(x[5] != fb or x[6] != fk for x in W): continue
        load = 60 * maf / rpm * T['comp'](mp / .01933677, rpm); out.append((tim, T['base'](load, rpm), ect((ec - 32) / 1.8), iat((ia - 32) / 1.8) * T['act'](rpm, load), T['ka'](load, rpm), fb, fk))
    return out


if __name__ == '__main__':
    fs = sorted(glob.glob(LOGS + '*20.19[ce]*/log*.csv')); jobs = [(n, w) for n in ('stock', '20.19c', '20.19e', '20.19g') for w in STATES]
    with Pool(12) as p: n = p.map_async(nudge, jobs, 1); L = [x for o in p.map(replay, fs, 1) for x in o]; N = n.get()
    EXTRA = {0x7EC8: [-1.] * 4, **{b + 4 * i: [float(i == j) for j in range(4)] for b in (0x8088, 0x81DC) for i in range(1, 4)}}          # taken off all four; the other three cylinders' own cells
    for k, base, out, v in N: print('  ', k, 'timing %.2f' % base[0], 'inputs', len(out), 'not zero:', {f'{a:04X}': x for a, x in zip(SUM, v) if x})
    say('T1', all(set(o) == set(SUM) | set(EXTRA) for _, _, o, _ in N), f'every 4-byte cell of 0x2000..0xBEFF raised by 1.0 in turn: the same {len(SUM) + len(EXTRA)} cells move the sum in all {len(N)} runs, none besides the published list')
    say('T2', all(abs(o[a][1][0] - g) < .01 for _, _, o, _ in N for a, g in SUM.items()) and all(o[a][1] == g for _, _, o, _ in N for a, g in EXTRA.items()), 'each of them counts exactly once, with the published sign')
    say('T3', all(fl(M.ROMS[n], 0xD2D48) == 0 for n in ('stock', '20.11', '20.19c', '20.19e', '20.19g')), 'the factor of the per-gear tables 0x0D2D48 is 0.0 in five bins')
    full = lambda x: x[0] - sum(x[1:])
    def log(n, t, X, f=full, near=True):
        d = sorted(map(f, X)); w = sum(abs(v) <= 1 for v in d) / len(d); say(n, (w > .99 and abs(st.median(d)) < .15) if near else w < .5, f'{t}: {len(d)} rows, middle {st.median(d):+.2f}, 90 % between {d[len(d) // 20]:+.2f} and {d[-len(d) // 20 - 1]:+.2f}, within 1 degree {100 * w:.1f} %')
    log('L1', 'logged minus the sum, steady rows', L); ka = [x for x in L if x[4] >= 5]; log('L2', 'only where the knock-advance table gives 5 or more', ka); log('L3', 'the same without that table', ka, lambda x: full(x) + x[4], False)
    hot = [x for x in L if x[3] < -1]; log('L4', 'intake air takes more than 1 degree', hot); log('L5', 'the same without the intake air term', hot, lambda x: full(x) + x[3], False)
    log('L6', 'FBKC under -1', [x for x in L if x[5] < -1]); log('L7', 'FLKC -1', [x for x in L if x[6] < -.9])
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
