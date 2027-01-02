#!/usr/bin/env python3
"""Row 707, second reading of items 138, 300, 487, 646: what a fault and hot coolant change.  G1..G5: in the whole running program each of the 33 fault bytes 0x9704..0x9724 is set,
one at a time, at cruise and at full pedal (20.19e, stock).  H1, H2: coolant 85 to 125 C.  L1, L2: does any log show a fault mode?  About a minute."""
import collections, csv, glob, json, os, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
LOGS = os.environ.get('ROM_LOGS', os.path.expanduser('~/personal/ae6l600l/logs')) + '/'; OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
SEE = {'pedal': 0x64D8, 'plate': 0x62DC, 'load': 0x63F8, 'airflow': 0x63C4, 'pressure': 0x620C, 'outside': 0x6898, 'coolant': 0x6350, 'intake air': 0x6364, 'speed': 0x65FC, 'timing': 0x7E90, 'FBKC': 0x81F0, 'knock sum': 0x81EC, 'duty': 0x5C98,
       'boost target': 0x5CA8, 'torque': 0x8558, 'pulse': 0x7D84, 'mixture': 0x730C, 'cam duty L': 0x91C4, 'cam target': 0x9268, 'AFC': 0x76D4, 'hot fuel': 0x7A20}


def group(k):
    """one engine state: warmed up once, then a copy of the process for every fault byte or coolant temperature"""
    import whole_car as W
    from emu_cold_engine_pull import st as state
    name, full, faults, hot = k; c = W.Car(name, state(name, 3500, 2.0, 4.4, 110) if full else state(name, 2800, .6, 1.6, 90), force={0x6354: 90.}); C = c.e.c
    def pin(x, n, v): C.flen[x] = n; C.fval[x] = v; c.e.put(x, n, v)
    def num(v): return struct.unpack('>I', struct.pack('>f', v))[0]
    for x in range(0x9704, 0x9725): pin(x, 1, 0)
    pin(0x36E8, 2, 0x01FE); c.drive(36000); out = {}; todo = [(0, 0), *((a, 0) for a in faults), *((0, e) for e in hot)]; live = []
    def take():
        r, pid, key = live.pop(0)
        with os.fdopen(r) as f: out[(name, full, *key)] = json.loads(f.read())
        os.waitpid(pid, 0)
    for key in todo:
        if len(live) == 3: take()
        r, w = os.pipe(); pid = os.fork()
        if not pid:
            os.close(r)
            if key[0]: pin(key[0], 1, 1)
            if key[1]: pin(0x6350, 4, num(key[1])); pin(0x4144, 4, num(key[1]))
            c.drive(5000 if key[1] else 2000)
            with os.fdopen(w, 'w') as f: f.write(json.dumps(({n: round(c.f(x), 3) for n, x in SEE.items()}, c.b(0x7D80), c.b(0x973A))))
            os._exit(0)
        os.close(w); live.append((r, pid, key))
    while live: take()
    return out


def runs(f):
    """a sensor that falls back shows as a jump between two log rows onto the substitute, FBKC and duty as a value that stays"""
    K = ('time', 'RPM', 'FBKC', 'ECT', 'IAT', 'MPH', 'wgdc', 'ATM(psi)', 'MAP', 'Accelerator'); n = 0; top = -99.; out = []; old = None; t5 = t0 = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        n += 1; top = max(top, v[3])
        if old and v[0] > 2 and 0 < v[0] - old[0] < .5 and v[1] > 500:
            for i, to, by in ((3, 158, 5), (4, 68, 5), (5, 6.21, 4)):
                if abs(v[i] - to) < .3 and abs(v[i] - old[i]) > by: out.append((K[i], f[len(LOGS):], v[0], old[i], v[i]))
        t5 = (t5 or v[0]) if abs(v[2] + 5) < .02 else None; t0 = (t0 or v[0]) if v[6] == 0 and v[8] > v[7] + 5 and v[9] > 5 else None
        for w, t in (('FBKC -5.0', t5), ('duty 0', t0)):
            if t and v[0] - t > 1: out.append((w, f[len(LOGS):], t, 0, 0)); t5 = t0 = None; break
        old = v
    return n, top, out


if __name__ == '__main__':
    J = [(n, s, range(0x9704, 0x9725), (85., 100., 102., 105., 112., 125.) if n == '20.19e' else ()) for n in ('20.19e', 'stock') for s in (0, 1)]; Z = {}
    with Pool(5) as p: z = p.map_async(group, J, 1); L = p.map(runs, sorted(glob.glob(LOGS + '*/log*.csv')), 1); [Z.update(o) for o in z.get()]
    D = {}
    for (n, s, a, e), (v, cut, off) in Z.items():
        b = Z[(n, s, 0, 0)]; d = {x: (b[0][x], y) for x, y in v.items() if abs(y - b[0][x]) > max(.03, .01 * abs(b[0][x]))}
        if cut != b[1]: d['cut'] = (b[1], cut)
        if off != b[2]: d['motor off'] = (b[2], off)
        D[n, s, a, e] = d
    for s in (0, 1): print('healthy', 'full pedal' if s else 'cruise', Z['20.19e', s, 0, 0][0])
    for (n, s, a, e), d in D.items():
        if d: print(f'{n:7}{"full pedal" if s else "cruise":11}{f"[{a:04X}]" if a else f"{e} C":9}', d)
    act = lambda n: {a for (m, s, a, e), d in D.items() if m == n and a and d}; E = lambda s, a, n='20.19e': D[n, s, a, 0]; both = ('20.19e', 'stock')
    NAME = {0x9705: 'coolant', 0x9706: 'intake air', 0x9707: 'MAP', 0x9708: 'front oxygen sensor', 0x970E: 'knock', 0x9714: 'airflow', 0x9718: 'tumble valves', 0x971A: 'wastegate', 0x971B: 'cams', 0x9721: 'air pump'}
    say('G1', all(act(n) == set(NAME) for n in both), 'of the 33 fault bytes these change something at a steady cruise or full pedal: ' + ', '.join(f'[{a:04X}] {t}' for a, t in NAME.items()))
    say('G2', all(E(s, a, n)['duty'][1] == 0 for n in both for s in (0, 1) for a in (0x9707, 0x9718, 0x971A, 0x9721)) and all('duty' not in E(s, a) for s in (0, 1) for a in NAME if a not in (0x9707, 0x9718, 0x971A, 0x9721)), 'wastegate duty 0 with [9707] [9718] [971A] [9721], with no other')
    k = E(1, 0x970E); say('G3', not E(0, 0x970E) and abs(k['timing'][1] - k['timing'][0] + 10.27) < .05 and k['FBKC'][1] == -5, f"knock sensor code: nothing at cruise (load 0.6); at full pedal timing {k['timing'][0]:.1f} to {k['timing'][1]:.1f}: 5.0 taken off and the 5.27 of the knock-advance table lost as well")
    say('G4', all(abs(E(s, 0x9705, n)[q][1] - E(s, 0x9705, n)[q][0] - .1) < .002 for n in both for s in (0, 1) for q in ('hot fuel', 'mixture')) and E(0, 0x9705)['AFC'][1] == 1, 'coolant sensor code: 70 C and +0.10 fuel (the hot engine enrichment [7A20]) at cruise and at full pedal; closed loop ends at cruise')
    say('G5', all(set(E(s, a)) == {'cam duty L'} for s in (0, 1) for a in (0x971B,)) and set(E(0, 0x9708)) == {'pulse', 'AFC'} and not E(1, 0x9708), 'cam code: cams parked; front oxygen sensor code: only the closed loop correction goes')
    hot = lambda s, e: D['20.19e', s, 0, e]; fell = lambda s, e: round(hot(s, e)['timing'][0] - hot(s, e)['timing'][1], 1)
    say('H1', all(fell(s, 100.) == 2.1 and fell(s, 112.) == 3.9 and fell(s, 125.) == 3.9 for s in (0, 1)) and all(abs(hot(s, e)['hot fuel'][1] - v) < .001 for s in (0, 1) for e, v in ((102., .1), (105., .2), (125., .2))), 'coolant 100 C: timing -2.1, from 112 C -3.9; fuel +0.10 at 102 C, +0.20 from 105 C')
    say('H2', all(not {'duty', 'boost target', 'torque', 'plate', 'cut'} & set(hot(s, e)) for s in (0, 1) for e in (100., 102., 105., 112., 125.)) and all(('cam duty L' in hot(s, e)) == (e == 125.) for s in (0, 1) for e in (100., 112., 125.)), 'boost target, duty, torque request, throttle and fuel cut do not change up to 125 C; cams parked at 125 C, not at 112 C')
    ev = [o for x in L for o in x[2]]; say('L1', not ev, f'{len(L)} logs, {sum(x[0] for x in L)} rows: coolant, intake air or speed jumping onto its substitute, FBKC at -5.0 or duty 0 in boost for over a second: {len(ev)} times')
    say('L2', max(x[1] for x in L) < 212, f'highest coolant in all logs {max(x[1] for x in L):.0f} F')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
