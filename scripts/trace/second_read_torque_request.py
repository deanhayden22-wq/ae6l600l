#!/usr/bin/env python3
"""Plan row 711, item 911: second reading of the torque request [8558] and of what can hold it under, or over, the pedal map.

  W1..W3  whole program at a steady pedal: each of the known switches set by hand
  L1..L3  every log whose folder names a bin in rom/: logged RQTQ against min(pedal map, limit by gear) with the pedal still
Logs are only read.
"""
import collections, csv, glob, os, re, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from second_read_injector_pulse import grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []
KEYS = ('time', 'RPM', 'RQTQ', 'Accelerator', 'MPH')
CASES = {'nothing': {}, 'cap 50 by [8C54]': {0x8C54: 1, 0x8C50: 50.}, 'floor 330 by [6155]': {0x6155: 1, 0x60AC: 330.},
         'speed code [9704]': {0x9704: 1}, 'MAP code [9707]': {0x9707: 1}, 'MAF code [9714]': {0x9714: 1}}


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def car(n):
    import whole_car as W
    from emu_cold_engine_pull import st as state
    c = W.Car('20.19e', state('20.19e', 3000, 1.2, 2.2, 80), force={0x6354: 90.}); pins = {0x971C: 0, 0x9704: 0, **CASES[n]}
    for a, v in pins.items():
        k = 4 if isinstance(v, float) else 1; x = struct.unpack('>I', struct.pack('>f', v))[0] if k == 4 else v; c.e.c.flen[a] = k; c.e.c.fval[a] = x; c.e.put(a, k, x)
    c.drive(9000); return n, c.f(0x85B8), c.f(0x8558), c.f(0x62DC)


def rom(f):
    d = os.path.dirname(f[len(LOGS):]); k = [n for n in M.ROMS if n != 'stock' and re.search(r'(?<![\d.])' + re.escape(n.split()[0]) + r'(?![\w])', d)]; return max(k, key=len) if k else None


def log(f):
    b = rom(f)
    if not b: return None
    r = M.ROMS[b]; P = grid(r, 0xAF2D4); L = grid(r, 0xAF29C); R = []; o = []; rows = 0
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in KEYS]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    for i in range(12, len(R) - 2):
        t, rpm, tq, ped, mph = R[i]; W = R[i - 12:i + 2]
        if rpm < 1000 or t - W[0][0] > 1 or max(x[3] for x in W) - min(x[3] for x in W) > .9 or max(x[1] for x in W) - min(x[1] for x in W) > 150: continue
        c = [P(w[3], w[1]) for w in W[-6:]]; m = [L(rpm, g) for g in range(1, 7)]; lo, hi = min(min(c), min(m)), min(max(c), max(m)); rows += 1
        d = 0. if lo - .6 <= tq <= hi + .6 else tq - hi if tq > hi else tq - lo; o.append((d, ped > .5, t, tq))
    return b, f[len(LOGS):], o


if __name__ == '__main__':
    with Pool(8) as p: w = p.map_async(car, CASES, 1); Z = [x for x in p.imap(log, sorted(glob.glob(LOGS + '**/log*.csv', recursive=True))) if x]; w = {n: x for n, *x in w.get()}
    for n, x in w.items(): print(f'   {n:28} pedal map {x[0]:.1f}, request {x[1]:.1f}, plate {x[2]:.1f}')
    b = w['nothing']; say('W1', abs(b[0] - b[1]) < .01, 'steady pedal: request = pedal map')
    say('W2', w['cap 50 by [8C54]'][1] <= 50.01, 'the cap of another control unit ([8C54], [8C50]) holds it down')
    say('W3', w['floor 330 by [6155]'][1] > b[1] + 5 and all(abs(w[n][1] - b[1]) < .01 for n in w if 'code' in n), 'cruise control lifts it; a speed, MAP or MAF code does not touch it')
    X = [(q, f, v) for v, f, o in Z for q in o]; on = [q for q, *_ in X if q[1]]; off = [(q, f) for q, f, _ in X if not q[1]]
    print(f'   {len(Z)} logs of', ', '.join(f'{k} ({n})' for k, n in collections.Counter(v for v, *_ in Z).items()))
    low = collections.Counter(f for q, f, _ in X if q[0] < -8); say('L1', sum(abs(q[0]) < 5 for q in on) / len(on) > .99, f'{len(on)} rows with a still pedal: {sum(abs(q[0]) < .5 for q in on) / len(on):.1%} within 0.5 of the map, {sum(abs(q[0]) < 5 for q in on) / len(on):.2%} within 5')
    say('L2', sum(low.values()) < 10, f'rows over 8 under the map: {sum(low.values())} {low.most_common(4)}: no cap by another control unit')
    hold = []
    for v, f, o in Z:
        run = None
        for d, ped, t, tq in o + [(0, True, 0, 0)]:
            if not ped and d > 20: run = run or [f, t, t, []]; run[2] = t; run[3].append(tq)
            else: hold += [run] if run and run[2] - run[1] > 2 else []; run = None
    for f, a, e, T in hold: print(f'   pedal released, request held: {f} from {a:.0f} s for {e - a:.0f} s, request {min(T):.0f} to {max(T):.0f}')
    say('L3', len(hold) > 0 and {f for f, *_ in hold} == {'7-12 20.18/log0008.csv'}, f'cruise control in {len({f for f, *_ in hold})} of {len(Z)} logs, {sum(e - a for _, a, e, _ in hold):.0f} s in all')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
