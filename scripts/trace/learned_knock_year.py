#!/usr/bin/env python3
"""Plan row 739, item 939: what fine knock learning (FLKC) held over the year, cell by cell, and how each value went away.

  The log shows the value of the cell the engine is in (items 41, 577).  Cell = rpm band x load band of the bin's own limits 0x0D2F0C / 0x0D2F28 with 50 rpm / 0.02 load of hysteresis, ECU load of the bin.
  A visit counts when it has more than six rows; its value is the one of its last rows but two, so a border row does not count.
  E1  ROM routine 0x046296 in three bins: the logged value [828C] glides to the stored value of the cell, 2 % per call, jumps the last 0.35; at once with a knock, or while byte [6790] is not 1
  L1  rows that are not 0, and positive ones      L2  steps of -0.25 and of -1.0 inside a cell, and how long after entering it they come      L3  the chain of visits of every cell over all logs, in the order driven: how long a value under 0 stayed, and what ended it (driving, or a new tune)
  L4  the cell that stayed longest: how often it was visited and for how long      L5  after each flash: any value carried over?
Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
from emu_requested_torque import b2f, f2b
from emu_torque_self_tests import A as AD, BINS, call, mk
from second_read_injector_pulse import grid
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; RE = re.compile(r'20\.\d+[a-g]?')
DAYS = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def day(f): m, d = map(int, re.match(r'(\d+)-(\d+)', f).groups()); return DAYS[m - 1] + d
def order(f): return day(f), ' 2 ' in f, f


def lim(r): g = lambda a, n: struct.unpack(f'>{n}f', r[a:a + 4 * n]); return g(0xD2F0C, 6), g(0xD2F28, 4)


def band(v, b, p, h):
    k = sum(x <= v for x in b)
    return min(k + 1, p) if p is not None and k < p and not v < b[k] - h else k


def log(f):
    r = M.ROMS[RE.search(f).group()]; RB, LB = lim(r); CO = grid(r, 0xAB004); rb = lb = c0 = last = None; q, out, step = [], [], []; n = collections.Counter()
    def close():
        if len(q) > 6: out.append((c0, q[-3][1], len(q), q[-1][0] - q[0][0])); step.extend((c0, round(y[1] - x[1], 2), y[0] - q[0][0]) for x, y in zip(q[2:], q[3:-2]) if y[1] != x[1])
    for w in csv.DictReader(open(f, errors='replace')):
        try: t, rpm, maf, mp, fl = (float(w[k]) for k in ('time', 'RPM', 'MAF', 'MAP', 'FLKC'))
        except Exception: continue
        if (rpm, maf, mp, fl) == last or rpm < 400: continue
        last = (rpm, maf, mp, fl); l = 60 * maf / rpm * CO(mp / .01933677, rpm); rb, lb = band(rpm, RB, rb, 50), band(l, LB, lb, .02); n[(fl > 0) - (fl < 0)] += 1
        if (rb, lb) != c0: close(); q.clear(); c0 = (rb, lb)
        q.append((t, fl))
    close(); return f[len(LOGS):], n, out, step


def name(r, c): RB, LB = lim(r); f = lambda b, i: f'under {b[0]:g}' if i == 0 else f'over {b[-1]:g}' if i == len(b) else f'{b[i - 1]:g} to {b[i]:g}'; return f'{f(RB, c[0])} rpm, load {f(LB, c[1])}'


def rom(img, knock=0, mode=1, n=400):
    e = mk(img); e.write(AD(0x8298), 1, 7); e.write(AD(0x3248 + 56), 4, f2b(-1.)); e.write(AD(0x828C), 4, f2b(0.)); e.write(AD(0x3234), 4, f2b(1.)); e.write(AD(0x6790), 1, mode); e.write(AD(0x81BA), 1, knock); o = []
    for _ in range(n): call(e, 0x046296); o.append(b2f(e.read(AD(0x828C), 4)))
    return o


if __name__ == '__main__':
    for k, im in BINS.items():
        a, b, c = rom(im), rom(im, 1, 1, 1), rom(im, 0, 0, 1); h = next(i for i, x in enumerate(a) if x <= -.5) + 1; w = next(i for i, x in enumerate(a) if x <= -.999) + 1; say('E1', 30 < h < 40 and h < w < 70 and b[0] == c[0] == -1., f'{k}: cell at -1.0, from 0: -0.5 after {h} calls, -1.0 after {w}; with a knock or in the other mode at once')
    fs = [f for f in glob.glob(LOGS + '[0-9]*20.*/log*.csv') if RE.search(f) and RE.search(f).group() in M.ROMS]
    with Pool(8) as p: Z = sorted(p.map(log, fs, 1), key=lambda z: order(z[0]))
    n = sum((z[1] for z in Z), collections.Counter()); t = sum(n.values()); say('L1', n[1] == 0, f'{len(Z)} logs, {t} rows: under 0 in {n[-1] / t:.2%}, over 0 in {n[1]}')
    s = collections.Counter(d for z in Z for _, d, _ in z[3]); a, b = [x[2] for z in Z for x in z[3] if x[1] == -.25], [x[2] for z in Z for x in z[3] if x[1] == -1.]; wi = lambda q: sum(x < 1.5 for x in q) / len(q)
    say('L2', wi(a) > .85, f'-0.25: {len(a)} steps, {wi(a):.0%} within 1.5 s of entering the cell (middle {st.median(a):.2f} s); -1.0: {len(b)} steps, {wi(b):.0%}; all steps {dict(sorted(s.items()))}')
    cur, E, V, tune = {}, [], collections.defaultdict(list), None; over, lost, F, seen = [], [], {}, set()
    for f, _, out, _ in Z:
        u = RE.search(f).group()
        if u != tune:
            lost += [(c, x, tune) for c, x in F.items() if c not in seen]; F = {c: x for c, x in cur.items()}; old, tune = tune, u; cur = {}; seen = set()
        for c, v, k, d in out:
            if c in F and c not in seen and lim(M.ROMS[old]) == lim(M.ROMS[u]): over.append((c, F[c][2], v, old, u)); E.append((F[c][0], F[c][1], f, c, F[c][2], f'flash of {u}', F[c][3], old))
            elif c in F and c not in seen: E.append((F[c][0], F[c][1], f, c, F[c][2], f'flash of {u} (other limits)', F[c][3], old))
            seen.add(c); V[c, u].append((f, v, d))
            if v < 0: a = cur.get(c, (f, f, v, 0)); cur[c] = (a[0], f, v, a[3] + 1)
            elif c in cur: a = cur.pop(c); E.append((a[0], a[1], f, c, a[2], 'driving', a[3], u))
    for c, a in cur.items(): E.append((a[0], a[1], '-', c, a[2], 'still there at the end', a[3], tune))
    par = [e for e in E if e[0] != e[2] or e[5] != 'driving']; same = [e for e in E if e not in par]
    print(f'   {len(same)} values under 0 were back at 0 within the same log; the others, in the order driven:')
    for a, b, z, c, v, how, k, u in par: print(f'     {name(M.ROMS[u], c)} (bands {c[0]},{c[1]}): first {a}, last seen {v:+.2f} in {b}, {k} visits; then 0 in {z} by {how}' if z != '-' else f'     {c} {a} {v}: {how}')
    for c, x, u in lost + [(c, x, old) for c, x in F.items() if c not in seen]: print(f'     {c}: first {x[0]}, last seen {x[2]:+.2f} in {x[1]}; not read again before or after the next flash')
    L = max(par, key=lambda e: day(e[1]) - day(e[0])); g = day(L[1]) - day(L[0]); say('L3', g < 15, f'longest: {name(M.ROMS[L[7]], L[3])}, {g} days from {L[0]} to {L[1]}, last {L[4]:+.2f}, ended by {L[5]}')
    q = V[L[3], L[7]]; i = [x for x in q if x[1] < 0]; w = sorted(x[2] for x in q); say('L4', st.median(w) < .9 and len(i) > 5, f'that cell in {L[7]}: {len(q)} visits, half of them under {st.median(w):.2f} s, longest {w[-1]:.1f} s; one step back takes 0.72 s without a break'); print('     its visits:', ', '.join(f'{x[0].split(" ")[0]}/{x[0][-5]} {x[1]:+.2f} ({x[2]:.1f} s)' for x in q))
    say('L5', all(v == 0 for _, _, v, _, _ in over), f'after a flash {len(over)} cells that were under 0 were read again with the same limits: ' + ', '.join(f'{a:+.2f} to {b:+.2f} ({o} to {u})' for c, a, b, o, u in over))
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
