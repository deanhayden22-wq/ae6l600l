#!/usr/bin/env python3
"""Plan row 1715: the second and third tip-in timing pull in a row (item 224).  PASS/FAIL.

    python3 scripts/trace/second_tip_in_pull.py            the ROM's own chain (about 20 s)
    python3 scripts/trace/second_tip_in_pull.py logs       car logs, 20.19c to f: presses after a long and after a short lift (about 60 s, 4 processes)

Chain: 0x0218F6 (released flag), 0x041EEE, 0x04209A, 0x042368, 0x04248C, 0x042506, 0x0429D2; one call = 8 ms.  [8074] = number of the pull."""
import csv, glob, os, statistics as st, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_requested_torque as T                                                                  # noqa: E402
CHAIN = (0x41EEE, 0x4209A, 0x42368, 0x4248C, 0x42506, 0x429D2); A = lambda a: 0xFFFF0000 | a; RES = []
ROM = lambda r: open(os.path.join(H, '..', '..', 'rom', f'AE5L600L 20g rev {r}.bin'), 'rb').read()


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


class M:
    def __init__(s, img=T.REAL, gear=3, rpm=2500., speed=60.):
        s.e = T.machine(img); s.e.init[:] = b'\x01' * len(s.e.init)
        for x in (0x317C, 0x3190): s.e.stub(x, r0=0)
        for a, v in ((0x65C5, 1), (0x6254, 0), (0x65C0, 0), (0x64F4, 1), (0x6810, gear)): s.e.write(A(a), 1, v)
        for a, v in ((0x73E8, 1.), (0x6350, 88.), (0x65FC, speed), (0x62F4, 0.), (0x6624, rpm)): s.e.write(A(a), 4, T.f2b(v))

    def go(s, released, rpm, step):
        s.e.write(A(0x64F5), 1, released); s.e.write(A(0x64F4), 1, 1)
        s.e.write(A(0x6624), 4, T.f2b(float(rpm))); s.e.write(A(0x62F4), 4, T.f2b(float(step)))
        for x in CHAIN: s.e.steps = 0; s.e.call(x)
        return struct.unpack('>f', struct.pack('>I', s.e.read(A(0x805C), 4)))[0]


def pulls(v):
    """[start ms, length ms, deepest] of every separate pull"""
    o, on = [], False
    for i, x in enumerate(v):
        if x < -1:
            if not on: o.append([i * 8, 0, 0.])
            o[-1][1] += 8; o[-1][2] = round(min(o[-1][2], x), 1)
        on = x < -1
    return o


def jolt(i, n=12, up=8):                       # one driveline swing: 64 ms up by 96 rpm, 32 ms down
    k = i % n; return 2500. + (k * 12 if k < up else 96 - (k - up) * 96 / (n - up))


def press(m, calls, shape, step=1.6): return [m.go(0, shape(i), step) for i in range(calls)]
def lift(m, calls): return [m.go(1, 2500., 0.) for _ in range(calls)]


def emu():
    m = M(); lift(m, 20); a = pulls(press(m, 88, jolt))
    tell('S1', [p[2] for p in a] == [-23.7, -11.9], f'3rd gear, one press, short swings: pulls [ms, length, degrees] {a}: whole, half, then none')
    d = {}
    for k in (0, 1, 2, 5, 12, 40): m = M(); lift(m, 20); press(m, 50, jolt); lift(m, k); d[k * 8] = [p[2] for p in pulls(press(m, 88, jolt))]
    tell('S2', all(v == [-23.7, -11.9] for k, v in d.items() if k) and d[0] == [], f'second press after the released flag was up for so many ms: {d}: one pass is enough for a whole new pull')
    steady = lambda i: 2500. + i * 24
    m = M(); lift(m, 20); b = pulls(press(m, 88, steady))
    tell('S3', len(b) >= 3 and all(p[2] <= -23.7 for p in b) and all(p[1] <= 208 for p in b), f'engine speed running away for the whole window (3000 rpm/s): {b}: each pull ends by itself after about 0.2 s and the next is whole again')
    m = M(); lift(m, 20); c = pulls(press(m, 88, steady, 0.) )
    m = M(); lift(m, 20); c2 = pulls(press(m, 10, steady) + press(m, 78, lambda i: steady(i + 10), 0.))
    tell('S4', c == [] and len(c2) == 1, f'plate standing still from the start: {c}; plate moves only in the first 80 ms: {c2}: a new start needs the plate to move again')
    g = {}
    for r in ('20.19c', '20.19f', '20.19g'): m = M(ROM(r)); lift(m, 20); g[r] = [p[2] for p in pulls(press(m, 88, jolt))]
    tell('S5', g['20.19f'] == g['20.19c'] and g['20.19g'] == [-11.9, -5.9], f'by tune: {g}')
    e = {}
    for gear in (1, 2, 3, 4, 5): m = M(gear=gear); lift(m, 20); e[gear] = [p[2] for p in pulls(press(m, 88, jolt))]
    tell('S6', [len(e[k]) for k in e] == [3, 2, 2, 2, 2], f'by gear: {e}')
    print('ALL PASS' if all(RES) else 'FAILED', len(RES)); return not all(RES)


K = ('time', 'RPM', 'Timing', 'Accelerator', 'MPH', 'FBKC')
def load(f):
    D = []
    for r in csv.DictReader(open(f, errors='replace')):
        try: D.append(tuple(float(r[k]) for k in K))
        except (TypeError, ValueError, KeyError): pass
    return D


def one(f):
    """every press: (rest before it in s or None, degrees of each drop of 5 or more within 0.75 s, rpm)"""
    D = load(f); o = []; up = None
    for i in range(1, len(D) - 20):
        p, q = D[i - 1], D[i]
        if q[0] - p[0] > .2: up = None; continue
        if q[3] <= .3 < p[3]: up = q[0]
        if p[3] <= .3 < q[3] and up is not None and q[4] > 8 and q[1] > 1000:
            W = [d for d in D[i - 1:i + 24] if d[0] - q[0] <= .75]
            if len(W) > 12 and all(d[3] > .3 for d in W[1:13]) and all(d[5] == 0 for d in W):
                drops = []; j = 1
                while j < len(W):
                    dv = W[j - 1][2] - min(x[2] for x in W[j:j + 2])
                    if dv >= 5: drops.append((round(W[j][0] - q[0], 2), dv)); j += 2
                    j += 1
                o.append((q[0] - up, drops, q[1], os.path.basename(os.path.dirname(f))))
    return o


def logs():
    from multiprocessing import Pool
    L = os.path.expanduser('~/personal/ae6l600l/logs'); fs = [f for d in glob.glob(L + '/*20.19[cef]*') for f in glob.glob(d + '/log0*.csv')]
    with Pool(4) as p: R = sum(p.map(one, fs), [])
    print(len(fs), 'logs,', len(R), 'presses from closed pedal, rolling, held 0.5 s, FBKC 0')
    B = {}
    for lo, hi in ((0, .15), (.15, .5), (.5, 1), (1, 2), (2, 5), (5, 1e9)):
        S = [r for r in R if lo <= r[0] < hi]; d = [r for r in S if r[1]]
        if S: B[lo] = (len(S), len(d) / len(S)); print(f'  pedal closed {lo} to {hi} s before: {len(S):5d} presses, a drop of 5 or more in {100 * len(d) / len(S):3.0f} %, first drop median {st.median(x[1][0][1] for x in d) if d else 0:4.1f}, 1 / 2 / 3 drops {[sum(len(x[1]) == n for x in d) for n in (1, 2, 3)]}')
    two = [r[1] for r in R if len(r[1]) >= 2]
    if two: print(f'  {len(two)} presses with two drops: first {st.median(x[0][1] for x in two):.1f}, second {st.median(x[1][1] for x in two):.1f} (medians), second / first {st.median(x[1][1] / x[0][1] for x in two):.2f}, start {st.median(x[0][0] for x in two):.2f} and {st.median(x[1][0] for x in two):.2f} s')


if __name__ == '__main__': sys.exit(logs() if sys.argv[1:] == ['logs'] else emu())
