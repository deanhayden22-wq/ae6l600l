#!/usr/bin/env python3
"""Plan row 961, item 1160: the "over / under" statements of docs/constants/ that item 1146 could not reach, with the branches steered.

Same test as constants_sides.py.  The difference: every conditional branch on the way is set to the side that leads, over the shortest path, to the
instruction that loads the number.  From there on nothing is touched.
Where the function gets the cell from its caller in a register, the value goes into each argument register in turn.  So the compare under test and what follows it is the ROM's own.

    python3 scripts/trace/constants_sides_steered.py [LIST]       LIST as written by constants_sides.py since ...; without it the list of item 1146"""
import os, sys, random, struct, collections, time
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H]
import constants_sides as C                            # noqa: E402  (also moves to the repo root)
E, IMG = C.E, C.IMG
W = lambda p: IMG[p] << 8 | IMG[p + 1]
s8 = lambda x: x - 256 if x > 127 else x
s12 = lambda x: x - 4096 if x > 2047 else x


def graph(fn):
    """instructions reached from fn inside the function, their successors and the literal each one loads"""
    succ, lit, todo = {}, {}, [fn]
    while todo:
        p = todo.pop()
        if p in succ or not fn - 0x800 <= p <= fn + 0x2000: continue
        w = W(p); h = w >> 8
        if h in (0x89, 0x8B): n = [p + 4 + 2 * s8(w & 255), p + 2]
        elif h in (0x8D, 0x8F): n = [p + 4 + 2 * s8(w & 255), p + 4]; succ.setdefault(p + 2, [])
        elif w >> 12 == 0xA: n = [p + 4 + 2 * s12(w & 0xFFF)]
        elif w == 0x000B or w & 0xF0FF == 0x402B: n = []
        else: n = [p + 2]
        for q in ([p, p + 2] if h in (0x8D, 0x8F) or w >> 12 in (0xA, 0xB) or w in (0x000B,) or w & 0xF0FF in (0x402B, 0x400B) else [p]):
            x = W(q)
            if x >> 12 == 0xD: t = (q & ~3) + 4 + 4 * (x & 255); lit[p] = int.from_bytes(IMG[t:t + 4], 'big')
            elif x >> 8 == 0xC7: lit[p] = (q & ~3) + 4 + 4 * (x & 255)
        succ[p] = n; todo += n
    return succ, lit


def dist(succ, goals):
    back = collections.defaultdict(list)
    for p, n in succ.items():
        for q in n: back[q].append(p)
    d = {g: 0 for g in goals}; todo = collections.deque(goals)
    while todo:
        q = todo.popleft()
        for p in back[q]:
            if p not in d: d[p] = d[q] + 1; todo.append(p)
    return d


class Steer(C.Probe):
    d = {}; goal = (); there = False; loose = 0.0

    def execute(self, w, pc, slot):
        if pc in self.goal: self.there = True
        if not self.there and w >> 8 in (0x89, 0x8B, 0x8D, 0x8F) and pc in self.succ:
            a, b = (self.d.get(x, 9999) for x in self.succ[pc]); yes = w >> 8 in (0x89, 0x8D)
            if a != b and not (self.loose and self.rng.random() < self.loose): self.T = int((a < b) == yes)
        return super().execute(w, pc, slot)


def once(row, img):
    page, a, t, left, rel, cell, fns = row; X, K = C.near(a, t, img); rng = random.Random(a * 7 + cell)
    want = {'under': left == 'it', 'on': rel == '>=', 'over': left == 'cell'}; full = False; why = 'the number is not loaded by its own address'
    for fn in fns:
        succ, lit = graph(fn); goals = [p for p, v in lit.items() if v == a]; cells = [p for p, v in lit.items() if v & 0xFFFF == cell and v >> 16 == 0xFFFF]
        if not goals: continue
        if not full: why = 'number loaded, no compare with that cell seen'
        for goal in goals:
            d = dist(succ, [goal]); got = collections.defaultdict(lambda: collections.defaultdict(set))
            for k in range(22):
                for name, x in X:
                    e = Steer(img); e.init[:] = b'\x01' * len(e.init); e.rng = rng; e.cell = 0xFFFF0000 | cell; e.raw = x; e.seen = []; e.succ, e.d, e.goal = succ, d, (goal,); e.loose = (0, 0, .15, .3)[k % 4]
                    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4): e.stub(s, r0=0)
                    if k % 3 != 1:
                        for i in range(0x2000, 0xC000): e.ram[i] = 0
                        for i in range(0x4000, 0xB000, 4):
                            if k % 3 == 2: e.ram[i:i + 4] = struct.pack('>f', rng.choice((0., 1., 50., 900., 3000.)))
                    regs, fregs = {}, {}
                    if not cells and k > 9:                         # the caller hands the cell over in a register: try each one
                        if row[2] == 'f32': fregs = {4 + (k + j) % 4: E.b2f(x) if not j else 1000. for j in range(4)}
                        else: regs = {4 + (k + j) % 4: x if not j else 1 for j in range(4)}
                    try: e.call(fn, regs=regs, fregs=fregs, max_steps=C.LIMIT)
                    except Exception: pass
                    for pc, op, p, q, T in e.seen:
                        if {p, q} == {x, K} or (x == K and p == q == K): got[pc][name].add(T)
                res = {pc: {n: bool(min(s)) for n, s in v.items()} for pc, v in got.items() if len(v) == len(X) and all(len(s) == 1 for s in v.values())}
                full = full or bool(res)
                h = ' (only with the value in a register)' if k > 9 and not cells else ''
                if any(all(v[n] == want[n] for n in v) for v in res.values()): return row, 'same' + h, None
                if any(all(v[n] != want[n] for n in v) for v in res.values()): return row, 'same, asked the other way' + h, None
                last = res
            if last: why = 'DIFFERENT ' + str({hex(p): v for p, v in last.items()})
    return row, 'DIFFERENT' if why.startswith('DIFF') else 'not reached', why


def test(row):
    own = bytearray(IMG); own[row[1]:row[1] + len(C.OWN[row[2]])] = C.OWN[row[2]]; r = once(row, bytes(own))
    if r[1].startswith('same'): return r
    s = once(row, IMG); real = C.near(row[1], row[2], IMG)
    return s if s[1].startswith('same') and len(real[0]) == 3 and real[1] else r


LEFT = os.path.join(H, 'constants_sides_left.txt')       # the rows item 1146 left: number, type, side, relation, cell


if __name__ == '__main__':
    left = {tuple(l.split()) for l in open(sys.argv[1] if len(sys.argv) > 1 else LEFT)}; R = [r for r in C.rows() if (f'0x{r[1]:06X}', r[2], r[3], r[4], f'{r[5]:04X}') in left]
    assert len({r[1:6] for r in R}) >= len(left), 'statements of the list are not in the pages any more: has their form changed?'
    with get_context('fork').Pool(int(os.environ.get('WORKERS', 4))) as p: o = p.map(test, R, chunksize=2)
    n = collections.Counter(x[1] for x in o); print(f'{len(R)} statements left by item 1146, now with the branches steered: {dict(n)}')
    for x in o:
        if x[1] == 'DIFFERENT': print('   ', f'0x{x[0][1]:06X}', x[0][2:6], [hex(f) for f in x[0][6]], x[2])
    print('not reached, by reason:', dict(collections.Counter(x[2] for x in o if x[1] == 'not reached')))
    print('not reached: ' + ', '.join(f'0x{x[0][1]:06X} [{x[0][5]:04X}]' for x in o if x[1] == 'not reached'))
    if os.environ.get('OPEN'): open(os.environ['OPEN'], 'w').writelines(f'0x{x[0][1]:06X} {x[0][2]} {x[0][3]} {x[0][4]} {x[0][5]:04X}\n' for x in o if x[1] != 'same')     # not proven with the cell itself
    print('ALL PASS' if not n['DIFFERENT'] else 'CHECK THE DIFFERENT ONES'); sys.exit(bool(n['DIFFERENT']))
