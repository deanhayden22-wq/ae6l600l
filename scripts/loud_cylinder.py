#!/usr/bin/env python3
"""Is one cylinder loud all the time under load?  Steady knock in one cylinder is flagged once or twice, then the ECU takes it for normal (item 1735), so FBKC and the knock counters do not show it.

    python3 scripts/loud_cylinder.py "logs/<folder>" ["logs/<another>" ...]                 logs made with logs/logcfg.txt as it is (KnkSig, KnkThr, KnkCyl)
    python3 scripts/loud_cylinder.py "logs/<new>" --against "logs/<old>"                    also: each cylinder against itself in older logs; the only way to see all four louder together
    python3 scripts/loud_cylinder.py --test                                                 the ECU's own detector on made-up signals; each case must be told right (about a minute, 6 workers)

  For each cylinder: its signal against the middle of the other three, at the same rpm (400 wide), once at load 1.0 and more and once at light load (0.3 to 0.8).  Cylinders differ by nature (place of the sensor);
  what counts is the CHANGE from light load to load.  32 counts = twice as loud.  15 counts and more in two rpm boxes, or over all = loud.
  Spells: 0.8 s and more in which one cylinder is 24 counts over its own usual value at that rpm and load while FBKC takes nothing out."""
import collections, csv, glob, os, random, statistics as st, sys
NEED = ('time', 'RPM', 'MAF', 'KnkSig', 'KnkThr', 'KnkCyl', 'FBKC'); NAME = (1, 3, 2, 4); md = st.median; LOUD, SPELL, FEW = 15, 24, 12


def rows(f):
    o = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, s, h, c, k = (float(q[x]) for x in NEED)
        except Exception: continue
        if n > 1200 and s > 0 and c in (0, 1, 2, 3): o.append((t, n, a * 60 / n, s, h, int(c), k))
    return o


def boxes(L):
    """{(rpm box, heavy): [signals of slot 0..3]}, the same for the threshold"""
    S, H = (collections.defaultdict(lambda: [[], [], [], []]) for _ in 'ab')
    for R in L:
        for t, n, g, s, h, c, k in R:
            w = 1 if g >= 1 else 0 if .3 <= g < .8 else None
            if w is not None: S[int(n // 400), w][c].append(s); H[int(n // 400), w][c].append(h)
    return S, H


def apart(B, c):
    """cylinder against the middle of the other three, or None"""
    if any(len(x) < FEW for x in B): return None
    m = [md(x) for x in B]; return m[c] - md(m[:c] + m[c + 1:])


def judge(L, old=None):
    S, H = boxes(L); T = []; loud = []; n = {w: [sum(len(S[k][c]) for k in S if k[1] == w) for c in range(4)] for w in (0, 1)}
    T.append('rows by cylinder 1, 2, 3, 4: ' + '; '.join(f'{"load 1.0 and more" if w else "light load"} ' + ' '.join(str(n[w][NAME.index(z)]) for z in (1, 2, 3, 4)) for w in (1, 0)))
    used = sorted(k[0] for k in S if k[1] and apart(S[k], 0) is not None and (k[0], 0) in S and apart(S[k[0], 0], 0) is not None)
    if len(used) < 2: return T, 'too few rows: needs two rpm boxes of 400 with %d rows of every cylinder, at light load and at load 1.0' % FEW
    for z in (1, 2, 3, 4):
        c = NAME.index(z); d = [(k, apart(S[k, 1], c) - apart(S[k, 0], c), apart(H[k, 1], c) - apart(H[k, 0], c), apart(S[k, 0], c)) for k in used]; m = md(x[1] for x in d); hi = [x for x in d if x[1] >= LOUD]
        T.append(f'cylinder {z}: by nature {md(x[3] for x in d):+.0f} counts against the others; under load {m:+.0f} more, threshold {md(x[2] for x in d):+.0f}' + (f'; most at {hi[0][0] * 400} to {hi[-1][0] * 400 + 400} rpm: {max(x[1] for x in hi):+.0f}' if hi else ''))
        if m >= LOUD or len(hi) >= 2: loud.append((z, max(m, md(x[1] for x in hi)))) if hi else None
    if old:
        O = boxes(old)[0]; d = [md(S[k][c]) - md(O[k][c]) for k in S if k[1] and k in O for c in range(4) if min(len(S[k][c]), len(O[k][c])) >= FEW]
        T.append(f'against the older logs, all cylinders at load 1.0 and more: {md(d):+.0f} counts ({len(d)} boxes)' + (': LOUDER, look' if md(d) >= LOUD else '') if d else 'against the older logs: no box in common')
    use = {(k, c): md(S[k][c]) for k in S for c in range(4) if len(S[k][c]) >= FEW}; W = []
    for R in L:
        run = {}
        for t, n, g, s, h, c, k in R:
            b = (int(n // 400), 1 if g >= 1 else 0), c
            if g < 1 or b not in use or k < -.1: run.pop(c, None) if g < 1 or k < -.1 else None; continue
            a = run.get(c)
            if s - use[b] < SPELL:
                if a:
                    a[3] += 1
                    if a[3] * 4 > a[2]: run.pop(c)
                continue
            if a is None or t - a[1] > .5: run[c] = a = [t, t, 0, 0]
            a[1] = t; a[2] += 1
            if a[1] - a[0] >= .8 and a[2] >= 5: W = [x for x in W if x[:2] != (NAME[c], a[0])] + [(NAME[c], a[0], a[1])]
    T.append(f'spells of a loud cylinder without an answer: {len(W)}' + ''.join(f'; cylinder {z} at {a:.1f} to {b:.1f} s' for z, a, b in W[:6]))
    v = '; '.join(f'cylinder {z} loud under load, {x:+.0f} counts = {2 ** (x / 32):.1f} times' for z, x in loud)
    return T, v or (f'{len(W)} loud spells, look at them' if W else 'no cylinder is loud all the time')


def detector(seed, noise, rpm):
    """emu_baseline_in_a_cut.Det on the compiled emulator: the same calls, about a thousand times faster"""
    H_ = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [os.path.join(H_, 'trace'), H_]
    import emu_baseline_in_a_cut as B, fast_emu as Q

    class E:
        steps = 0
        def __init__(s, rom): s.q = Q.Fast(rom, start=False); s.stub = lambda a, r0=0: s.q.c.stub.__setitem__(a >> 1, 1)
        def ram_u8(s, a, v): s.q.put(a & 0xFFFF, 1, int(v))
        def ram_u16(s, a, v): s.q.put(a & 0xFFFF, 2, int(v))
        def ram_f32(s, a, v): s.q.put(a & 0xFFFF, 4, Q.T.f2b(v))
        def read_u8(s, a): return s.q.b(a & 0xFFFF)
        def read_f32(s, a): return s.q.f(a & 0xFFFF)
        def call(s, a): assert not s.q.call(a), hex(a)
    slow = B.E
    class M: Emu = E
    def new(fast): B.E = M if fast else slow; d = B.Det(seed, noise, rpm); B.E = slow; return d
    return new


def made(k):
    """a made-up drive of 150 s through the ECU's own detector, one row every 40 ms as in a log"""
    case, seed = k; new = detector(seed, 14 if case == 'noisy' else 11, 2400.)
    if case == 'same':
        a, b = new(True), new(False); return case, all(a.fire(.01 if i % 9 else .08, 2.) == b.fire(.01 if i % 9 else .08, 2.) for i in range(60))
    d = new(True); r = random.Random(seed + 9); nat = (0, 12, -8, 20); o = []; t = 0.; nx = 0.; heavy = False; sw = 4.; slope = 60.
    while t < 150:
        if t > sw: heavy = not heavy; sw = t + (r.uniform(4, 7) if heavy else r.uniform(3, 6)); slope = (r.uniform(200, 450) if heavy else -r.uniform(200, 500))
        if not 1900 < d.rpm < 4600: slope = abs(slope) if d.rpm < 3000 else -abs(slope)
        c = (d.c + 1) % 4; x = nat[c] + (d.rpm - 2400) / 60 + (20 if heavy else 0)
        if heavy and c == 2: x += {'steady x1.5': 19, 'steady x2': 32, 'steady x4': 64}.get(case, 0) + (64 if case == 'one spell' and 60 < t < 75 else 0)
        if heavy and case == 'all x2': x += 32
        f, b, h, s, dt = d.fire(.006 * 2 ** (x / 32), slope * 30 / d.rpm); t += dt / 1000
        if t >= nx: nx += .04; g = 1.4 if heavy else .5; o.append((t, d.rpm, g, s, h, c, 0.))
    return case, o


def test():
    from multiprocessing import Pool
    C = ('none', 'noisy', 'steady x1.5', 'steady x2', 'steady x4', 'one spell', 'all x2')
    with Pool(6) as p: R = dict(p.map(made, [('same', 1)] + [(c, 3 + i) for i, c in enumerate(C)], 1))
    ok = [R['same']]; print('PASS' if ok[0] else 'FAIL', 'compiled and slow emulator give the same signal, level, threshold and flag for 60 firings')
    for c, want in zip(C, ('no cylinder', 'no cylinder', 'cylinder 2 loud', 'cylinder 2 loud', 'cylinder 2 loud', '', 'no cylinder')):
        T, v = judge([R[c]], [R['none']]); good = v.startswith(want) and (c != 'one spell' or any('cylinder 2 at' in x for x in T)) and any('LOUDER' in x for x in T) == (c == 'all x2'); ok.append(good)
        print('PASS' if good else 'FAIL', f'made up: {c} -> {v}'); [print('      ', x) for x in T]
    T, v = judge([R['none'][:200]]); ok.append(v.startswith('too few')); print('PASS' if ok[-1] else 'FAIL', '8 s only ->', v)
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); return not all(ok)


def main(a):
    if a == ['--test']: return test()
    i = a.index('--against') if '--against' in a else len(a); G = []
    for part in (a[:i], a[i + 1:]):
        o = []
        for f in (f for x in part for f in (sorted(glob.glob(os.path.join(glob.escape(x), 'log[0-9]*.csv'))) if os.path.isdir(x) else [x])):
            miss = [c for c in NEED if c not in next(csv.reader(open(f, errors='replace')), [])]
            print(f'{f}: left out, channels missing: {", ".join(miss)}') if miss else o.append(rows(f))
        G.append(o)
    if not G[0]: print('no log with the knock channels; use logs/logcfg.txt as it is'); return 2
    T, v = judge(*G); [print(x) for x in T]; print('VERDICT:', v); return 0


if __name__ == '__main__': sys.exit(main(sys.argv[1:]) if len(sys.argv) > 1 else print(__doc__))
