#!/usr/bin/env python3
"""Item 1600 (plan row 1600): which pairs of neighbouring limits are on/off pairs (on at one, off at the other, memory between), and what happens
when only one of the two is edited so that they cross?

Pairs: two numbers next to each other in the ROM that one routine compares with the same RAM cell (constant_uses.py reads that from the bytes).
Every routine is then run in the emulator, pass after pass on one RAM, with the cell held below both, between, and above both limits:
   on/off pair   a byte the routine writes stays at its "below" value between the limits when it came from below, and at its "above" value when it came from above
Then the lower number is raised over the upper one, and the upper one lowered under the lower one, and the same is run again:
   one point     no memory left: the flag switches at one value both ways (which of the two limits is said)
   flutter       with the cell held still between the two limits the flag changes at every pass
   stuck         the flag is the same below, between and above
   P1 pairs found and on/off pairs among them     P2 the kinds on hand-made routines of the three forms, so that the test is known to see each
   P3 no flag flutters after either edit     P5 the rev limiter, both stages      P4 the helper 0x0BE800 (limit, gap): gap below 0 leaves one point
"""
import collections, json, os, random, re, struct, sys
from multiprocessing import get_context
Pool = get_context('fork').Pool       # the workers need constant_uses' caller table
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path[:0] = [H, os.path.join(R, 'scripts'), os.path.join(R, 'scripts', 'mapping')]
import constant_uses as CU, table_probe as TP
import sh2e_emu as EM
SIZE = {'f': 4, '1': 1, '2': 2, '4': 4}


def pairs():
    o = CU.collect(0x1000, 0xA9000); G = collections.defaultdict(set)
    for a, us in o.items():
        for (fn, pc, k), x in us.items():
            m = k == 'compare' and re.fullmatch(rf'<{a:06X}(\w)> (?:>=|>) \[(\w{{4}})\]|\[(\w{{4}})\] (?:>=|>) <{a:06X}(\w)>', x)
            if m: G[fn, m[2] or m[3], m[1] or m[4]].add(a)
    return sorted((fn, int(c, 16), ty, x, y) for (fn, c, ty), A in G.items() for x, y in zip(sorted(A), sorted(A)[1:]) if y - x == SIZE[ty])


def val(a, ty): return CU.F32(a) if ty == 'f' else CU.U(a, SIZE[ty])
def raw(v, ty): return struct.pack('>f', v) if ty == 'f' else int(max(0, min(v, 256 ** SIZE[ty] - 1))).to_bytes(SIZE[ty], 'big')


def args(e, q, x, ram):
    if q[0] == 'f': e.FR[int(q[2:])] = e.read(0xFFFF0000 + x, 4) if ram else x
    else: e.R[int(q[1:])] = e.read(0xFFFF0000 + x, 1) if ram else x


def sim(img, fn, seed, cell, ty, seq):
    """the bytes the routine has written, after each pass; None if it did not return"""
    e = TP.P(img); e.init[:] = b'\x01' * len(e.init); e.out = {}; e.setup(seed, fn); r = random.Random(seed); A = 0xFFFF0000 + cell; n = SIZE[ty]; got = []
    a4 = [TP.BLOCK if seed % 3 == 0 and i == 4 else r.choice((0, 0, 1, 1, 2, 3)) for i in range(4, 8)]; f4 = [EM.f2b(2.0 ** r.randint(-3, 11) * 1.0001) for _ in range(4)]
    G = [(q, t.n if t.n is not None else int(t.t[1:5], 16), t.n is None) for q, t in CU.SEED.get(fn, {}).items() if t.n is not None or re.fullmatch(r'\[\w{4}\]', t.t)]      # arguments all callers fill alike
    for v in seq:
        e.write(A, n, int.from_bytes(raw(v, ty), 'big')); e.R[4:8] = a4; e.FR[4:8] = f4; [args(e, *g) for g in G]; e.R[8:15] = [0] * 7; e.R[15], e.pr, e.pc = EM.STACK_TOP, EM.RETURN_MAGIC, fn; k = 0
        try:
            while e.pc != EM.RETURN_MAGIC:
                k += 1
                if k > 4000: return None
                if e.pc in TP.OKCHK or e.pc in TP.STUB0: e.R[0] = 0; e.pc = e.pr; continue
                e.step()
        except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): return None
        got.append({a: v[1] & 255 for a, v in e.out.items() if v[0] == 1 and a != A})
    return got


def places(a, b):
    lo, hi = min(a, b), max(a, b); g = (hi - lo) or abs(hi) * .1 or 1; return lo - g, (lo + hi) / 2, hi + g


def look(img, fn, seed, cell, ty, a, b):
    """per flag byte: (below, above, between from below, between from above), each the list of the last passes"""
    lo, mid, hi = places(a, b); mid = mid if ty == 'f' else int(mid)
    u, d = sim(img, fn, seed, cell, ty, [lo] * 3 + [mid] * 4), sim(img, fn, seed, cell, ty, [hi] * 3 + [mid] * 4)
    if not u or not d: return {}
    f = set.intersection(*(set(x) for x in u + d)) if all(u + d) else set()
    return {c: tuple([x[c] for x in s] for s in (u[1:3], d[1:3], u[3:], d[3:])) for c in f}


def onoff(t): b, a, ub, db = t; return len(set(b + ub)) == 1 and len(set(a + db)) == 1 and b[0] != a[0]
def verdict(t):
    b, a, ub, db = t
    if len(set(b)) > 1 or len(set(a)) > 1: return 'flutter outside'
    if len(set(ub)) > 1 and len(set(ub[1:])) > 1 or len(set(db[1:])) > 1: return 'flutter'
    if b[0] == a[0] == ub[-1] == db[-1]: return f'stuck at {b[0]}'
    if ub[-1] != db[-1]: return 'still a gap'
    return 'one point, upper' if ub[-1] == b[0] else 'one point, lower' if ub[-1] == a[0] else 'other'


def edits(ty, x, y):
    a, b = val(x, ty), val(y, ty); g = abs(a - b); lo, hi = (x, y) if a < b else (y, x)
    for what, at, v in (('lower number raised', lo, max(a, b) + g), ('upper number lowered', hi, min(a, b) - g)):
        if ty != 'f' and not 0 <= v < 256 ** SIZE[ty]: continue
        img = bytearray(TP.C); img[at:at + SIZE[ty]] = raw(v, ty); yield what, bytes(img), (v, b) if at == x else (a, v)


def job(p, seeds=36):
    fn, cell, ty, x, y = p; a, b = val(x, ty), val(y, ty); flags = collections.defaultdict(collections.Counter); flut = []
    if a == b or ty == 'f' and not (abs(a) < 1e9 and abs(b) < 1e9): return p, {}, []
    used = collections.Counter(); CU.seeds()
    for s in range(seeds):
        if flags and min(used.values()) >= 4: break
        L = look(TP.C, fn, s, cell, ty, a, b); ok = [c for c, t in L.items() if onoff(t)]
        flut += [(c, s) for c, t in L.items() if c in flags and 'flutter' in verdict(t)]
        if not ok: continue
        E = [(w, look(img, fn, s, cell, ty, *ab)) for w, img, ab in edits(ty, x, y)]
        for c in ok:
            used[c] += 1
            for w, M in E: flags[c][w, verdict(M[c]) if c in M else 'not written'] += 1
    return p, {c: dict(k) for c, k in flags.items()}, flut


WHO = {('lower number raised', 'one point, lower'): 'upper', ('upper number lowered', 'one point, lower'): 'upper', ('lower number raised', 'one point, upper'): 'lower', ('upper number lowered', 'one point, upper'): 'lower'}
REV = [(0x3B668, 0x6624, 'f', 0xCC500, 0xCC504), (0x3B668, 0x6624, 'f', 0xCC510, 0xCC514)]       # behind the launch patch, so constant_uses.py does not see them


def made():
    """three routines by rule, in Python: does verdict() name them right?"""
    def form(kind, lo, hi):
        def step(f, x):
            if kind == 'low first': return 0 if x < lo else f if x < hi else 1
            if kind == 'high first': return 1 if x >= hi else 0 if x < lo else f
            return (0 if x < lo else 1) if f else (1 if x >= hi else 0)
        return step
    out = {}
    for kind in ('low first', 'high first', 'asks the flag'):
        for w, (lo, hi) in {'as is': (10, 20), 'lower number raised': (30, 20), 'upper number lowered': (10, 0)}.items():
            f = form(kind, lo, hi); q = places(lo, hi); t = []
            for first in (q[0], q[2]):
                s, h = 0, []
                for x in [first] * 3 + [q[1]] * 4: s = f(s, x); h.append(s)
                t.append(h)
            z = (t[0][1:3], t[1][1:3], t[0][3:], t[1][3:]); out[kind, w] = 'on/off' if onoff(z) else verdict(z)
    return out


def helper(x, lim, gap, old):
    e = EM.Emu(TP.C); e.call(0xBE800, {4: old}, {4: x, 5: lim, 6: gap}); return e.R[0]


if __name__ == '__main__':
    N = CU.names(); D = CU.defined(); P = sorted(pairs() + REV); OK = []
    def say(n, ok, t): OK.append(ok); print('PASS ' if ok else 'FAIL ', n, t, flush=True)
    with Pool(5) as q: Z = q.map(job, P, chunksize=3)
    on = [(p, f) for p, f, _ in Z if f]; flut = {(p, c) for p, _, x in Z for c, _ in x}; by = collections.defaultdict(list)
    for p, f in on:
        W = {}
        for c, k in f.items():
            v = {(w, t) for (w, t) in k}; W[c] = {WHO.get(x) for x in v} if v else {None}
        clean = [c for c, w in W.items() if len(w) == 1 and None not in w and (p, c) not in flut]; who = {next(iter(W[c])) for c in clean}
        by[next(iter(who)) if len(who) == 1 else 'rest'].append((p, clean or list(f)))
    for k, t in (('upper', 'THE UPPER NUMBER DECIDES once they cross: the flag then switches there both ways'), ('lower', 'THE LOWER NUMBER DECIDES once they cross'), ('rest', 'MORE THAN TWO LIMITS on the same cell, or a timer behind the flag: read the routine before an edit')):
        print(f'\n{len(by[k])} pairs: {t}')
        for (fn, c, ty, x, y), f in by[k]: print(f'  0x{x:06X} {CU.value(x, ty)} / 0x{y:06X} {CU.value(y, ty)}  {N.get(0xFFFF0000 + c, "")} [{c:04X}]  {N.get(fn, "")} 0x{fn:06X} -> ' + ', '.join(f'{N.get(a, "")} [{a & 0xFFFF:04X}]' for a in f) + (f'  ("{D[x]}")' if x in D else ''))
    n = len(by['upper']) + len(by['lower']); print(); say('P1', len(P) > 400 and n > 90, f'{len(P)} neighbouring pairs on one cell, {len(on)} seen to work as an on/off pair: upper decides {len(by["upper"])}, lower decides {len(by["lower"])}, more than two limits or a timer {len(by["rest"])}')
    m = made(); say('P2', all(m[k, 'as is'] == 'on/off' for k in ('low first', 'high first', 'asks the flag')) and m['asks the flag', 'lower number raised'] == 'flutter' and m['low first', 'lower number raised'].startswith('one point'), m)
    bad = [(hex(p[3]), hex(c), t) for p, f in on for c, k in f.items() if (p, c) not in flut for (w, t) in k if t.startswith('flutter')]; say('P3', not bad, f'no flag changes at every pass with the cell held still, after either edit: {bad[:5]}')
    rev = [x for x in by['upper'] if x[0][3] in (0xCC500, 0xCC510)]; say('P5', len(rev) == 2, f'the rev limiter: {[(hex(p[3]), CU.value(p[3], "f"), CU.value(p[4], "f"), [hex(c) for c in f]) for p, f in rev]}, cut number decides')
    h = {(g, x, o): helper(x, 100, g, o) for g in (10, -10) for x in (80, 95, 105, 120) for o in (0, 1)}
    say('P4', h[10, 95, 0] == 0 and h[10, 95, 1] == 1 and all(h[-10, x, 0] == h[-10, x, 1] == (x >= 100) for x in (80, 95, 105, 120)), 'helper 0x0BE800: gap 10 keeps the flag from 90 to 100; gap -10 switches at 100 both ways')
    print('ALL PASS' if all(OK) else 'FAILED'); sys.exit(not all(OK))
