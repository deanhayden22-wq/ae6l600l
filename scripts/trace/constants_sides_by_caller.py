#!/usr/bin/env python3
"""Plan row 971: the "over / under" statements of docs/constants/ that items 1146 and 1160 left: 13 never reached, 41 run only with the value put into a register by hand;
and the statements of the page self-tests.md, which was not there when those two items ran.

New here: a function that gets its cells through its caller is entered THROUGH its caller (up to three levels up), with the branches steered to the call and then to the
instruction that loads the number (constants_sides_steered.py).  What the top one is given in r4 to r7 is what the code of its own caller loads there (function_census.reg_states).
The cell is only ever read from its own address.  So both are proven: the direction, and that this cell is what arrives at the compare.

    python3 scripts/trace/constants_sides_by_caller.py              the 54 (under a minute on 5 processes)
    python3 scripts/trace/constants_sides_by_caller.py self-tests   the page self-tests.md, all three ways one after the other
    python3 scripts/trace/constants_sides_by_caller.py --control   the 54 with a cell that is not theirs, and with the relation turned round: nothing may hold
    options: --workers N, --part K/N (every N-th statement from K on), --out FILE (json)"""
import collections, functools, json, os, random, struct, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..', 'mapping')]
import constants_sides as C, constants_sides_steered as S, function_census as fc      # noqa: E402
IMG, E = C.IMG, C.E
SAID = {(r[1], r[3], r[5]) for r in C.rows()}
FN = {int(f['entry'], 16): f for f in json.load(open('disassembly/maps/function_census.json'))['functions']}


@functools.lru_cache(None)
def sites(fn):
    """[(caller, address of the call, {register: value known from the caller's code})]"""
    o = []
    for c in (int(x, 16) for x in FN.get(fn, {}).get('callers', ())):
        try: st = fc.reg_states(IMG, c)
        except Exception: continue
        for (pc, _), s in st.items():
            w = S.W(pc); t = fc.single(s[w >> 8 & 15]) if w & 0xF0FF in (0x400B, 0x402B) else pc + 4 + 2 * S.s12(w & 0xFFF) if w >> 12 in (0xA, 0xB) else None
            if t == fn and c != fn:
                g = {r: fc.single(s[r]) for r in (4, 5, 6, 7)}; d = S.W(pc + 2)                       # the delay slot can still set one
                if d >> 12 == 0xE and 4 <= (d >> 8 & 15) <= 7: g[d >> 8 & 15] = S.s8(d & 255) & 0xFFFFFFFF
                elif d >> 12 == 6 and d & 15 == 3 and 4 <= (d >> 8 & 15) <= 7: g[d >> 8 & 15] = fc.single(s[d >> 4 & 15])
                o.append((c, pc, {r: v for r, v in g.items() if v is not None}))
    return o


def ways(fn, up=3):
    """chains (top function, [calls on the way down], registers for the top one), the nearest first"""
    o, todo = [], [(fn, [])]
    for _ in range(up + 1):
        nxt = []
        for f, calls in todo:
            s = sites(f); regs = []
            for _, _, g in s:
                if g not in regs: regs.append(g)
            o += [(f, calls, g) for g in regs[:4] or [{}]]; nxt += [(c, [pc] + calls) for c, pc, _ in s]
        todo = nxt[:6]
    return o


class Down(S.Steer):
    """as Steer, with one goal after the other: each call on the way, then the number"""
    def execute(self, w, pc, slot):
        if self.legs and pc in self.goal and len(self.legs) > 1:
            r = super().execute(w, pc, slot); self.legs = self.legs[1:]; self.there = False; self.succ, self.d, self.goal = self.legs[0]; return r
        return super().execute(w, pc, slot)


def leg(f, goal):
    succ, lit = S.graph(f); return (succ, S.dist(succ, [goal]), (goal,))


def compares(succ, goal, most=8):
    """compare instructions after goal, the nearest first"""
    o, seen, todo = [], {goal}, [goal]
    while todo and len(o) < most:
        p = todo.pop(0); w = S.W(p)
        if w >> 12 == 3 and w & 15 in (2, 3, 6, 7) or w >> 12 == 15 and w & 15 == 5: o.append(p)
        for q in succ.get(p, ()):
            if q not in seen: seen.add(q); todo.append(q)
    return o


def listed(succ, lit, a):
    """the number's address stands in a pointer list in ROM: the instructions that could take it from there, mov.l @(offset,Rn)"""
    off = {j for v in lit.values() if v < 0xFFF00 for j in range(0, 64, 4) if int.from_bytes(IMG[v + j:v + j + 4], 'big') == a}
    return [p for p in sorted(succ) if S.W(p) >> 12 == 5 and 4 * (S.W(p) & 15) in off or 0 in off and S.W(p) & 0xF00F == 0x6002][:16]


def once(row, img):
    page, a, t, left, rel, cell, fns = row; X, K = C.near(a, t, img); rng = random.Random(a * 7 + cell); want = {'under': left == 'it', 'on': rel == '>=', 'over': left == 'cell'}; why = 'the number is not loaded by its own address'
    for fn in fns:
        succ, lit = S.graph(fn); goals = [p for p, v in lit.items() if v == a] or listed(succ, lit, a) or [p for p, v in lit.items() if 0 < a - v <= 64]
        for goal in goals:
            if why[0] != 'D': why = 'number loaded, no compare with that cell seen'
            for far in [None] + compares(succ, goal):          # first as far as the load; then, if another condition stands between, on to each compare after it
                for top, calls, regs in ways(fn) if far is None else ways(fn)[:2]:
                    chain = [top]; legs = []
                    for q in calls: f = chain[-1]; legs.append(leg(f, q)); chain.append(pc2fn(f, q))
                    legs.append(leg(fn, goal)); got = collections.defaultdict(lambda: collections.defaultdict(set))
                    if far is not None: legs.append(leg(fn, far))
                    for k in range(8 if far is None else 4):
                        for name, x in X:
                            e = Down(img); e.init[:] = b'\x01' * len(e.init); e.rng = rng; e.cell = 0xFFFF0000 | cell; e.raw = x; e.seen = []; e.legs = legs; e.succ, e.d, e.goal = legs[0]; e.loose = (0, 0, .15, .3)[k % 4]
                            for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4): e.stub(s, r0=0)
                            if k % 3 != 1:
                                for i in range(0x2000, 0xC000): e.ram[i] = 0
                                for i in range(0x4000, 0xB000, 4):
                                    if k % 3 == 2: e.ram[i:i + 4] = struct.pack('>f', rng.choice((0., 1., 50., 900., 3000.)))
                            try: e.call(top, regs=regs, max_steps=C.LIMIT * (1 + len(calls)))
                            except Exception: pass
                            for pc, op, p, q, T in e.seen:
                                if {p, q} == {x, K} or (x == K and p == q == K): got[pc][name].add(T)
                        res = {pc: {n: bool(min(s)) for n, s in v.items()} for pc, v in got.items() if len(v) == len(X) and all(len(s) == 1 for s in v.values())}
                        h = f'through {len(calls)} caller(s)' if calls else 'with the registers of its caller' if regs else 'directly'
                        if any(all(v[n] == want[n] for n in v) or all(v[n] != want[n] for n in v) for v in res.values()): return row, 'holds', h
                    if res: why = 'DIFFERENT ' + str({hex(p): v for p, v in res.items()})
    if why[0] == 'D' and (a, 'it' if left == 'cell' else 'cell', cell) in SAID: return row, 'not reached', 'the row names both sides, one for each function; only the other one was met'
    return row, 'DIFFERENT' if why[0] == 'D' else 'not reached', why


def pc2fn(f, q):
    """the function called at q inside f"""
    w = S.W(q)
    if w >> 12 in (0xA, 0xB): return q + 4 + 2 * S.s12(w & 0xFFF)
    for (pc, _), s in fc.reg_states(IMG, f).items():
        if pc == q: return fc.single(s[w >> 8 & 15])


def test(row):
    own = bytearray(IMG); own[row[1]:row[1] + len(C.OWN[row[2]])] = C.OWN[row[2]]; r = once(row, bytes(own))
    if r[1] == 'holds': return r
    s = once(row, IMG); real = C.near(row[1], row[2], IMG)
    return s if s[1] == 'holds' and len(real[0]) == 3 and real[1] else r


def three(row):
    r = C.test(row)
    if r[1].startswith('same'): return row, 'holds', 'branches at random'
    s = S.test(row)
    if s[1].startswith('same') and 'register' not in s[1]: return row, 'holds', 'branches steered'
    b = test(row)
    if b[1] == 'holds' or not s[1].startswith('same'): return b if b[1] == 'holds' or r[1] != 'DIFFERENT' else b
    return row, 'direction only', 'the value put into a register by hand'


if __name__ == '__main__':
    A = sys.argv[1:]; opt = {k: A.pop(A.index(k) + 1) for k in ('--workers', '--part', '--out') if k in A}; A = [x for x in A if not x.startswith('--')]
    if 'self-tests' in A: R = [r for r in C.rows() if r[0] == 'self-tests.md']; f = three; need = 800
    else:
        left = {tuple(l.split()) for l in open(S.LEFT)}; R = [r for r in C.rows() if (f'0x{r[1]:06X}', r[2], r[3], r[4], f'{r[5]:04X}') in left]; need = 50; f = test
    if f is test:
        with get_context('fork').Pool(int(opt.get('--workers', 5))) as p: o = p.map(S.test, R, chunksize=2)
        R = [x[0] for x in o if not x[1].startswith('same') or 'register' in x[1]]; print('left by items 1146 and 1160: %d not reached, %d only with the value in a register' % (sum(not x[1].startswith('same') for x in o), sum('register' in x[1] for x in o)))
    assert len(R) >= need, 'only %d statements found' % len(R)
    if '--control' in sys.argv:
        turn = {'>': '>=', '>=': '>'}; J = [(*r[:5], 0xBE10, r[6]) for r in R[::9]] + [(*r[:4], turn[r[4]], *r[5:]) for r in R[1::9]]
        with get_context('fork').Pool(int(opt.get('--workers', 5))) as p: o = p.map(test, J, chunksize=1)
        bad = [x for x in o if x[1] == 'holds']; print('control: %d wrong statements, %d hold' % (len(J), len(bad)), *[(hex(x[0][1]), x[0][4], hex(x[0][5])) for x in bad]); print('ALL PASS' if not bad else 'CHECK'); sys.exit(bool(bad))
    if '--part' in opt: k, n = map(int, opt['--part'].split('/')); R = R[k::n]
    with get_context('fork').Pool(int(opt.get('--workers', 5))) as p: o = p.map(f, R, chunksize=1)
    n = collections.Counter(x[1] for x in o); print(len(o), 'statements:', dict(n)); print('how reached:', dict(collections.Counter(x[2] for x in o if x[1] == 'holds')))
    for x in o:
        if x[1] != 'holds': print('   ', x[1], f'0x{x[0][1]:06X}', *x[0][2:5], '[%04X]' % x[0][5], [hex(g) for g in x[0][6]], x[2])
    if '--out' in opt: json.dump([[*x[0], x[1], x[2]] for x in o], open(opt['--out'], 'w'))
    print('ALL PASS' if not n['DIFFERENT'] else 'CHECK THE DIFFERENT ONES'); sys.exit(bool(n['DIFFERENT']))
