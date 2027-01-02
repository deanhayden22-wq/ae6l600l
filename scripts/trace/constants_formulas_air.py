#!/usr/bin/env python3
"""Plan row 1941: does the cell get the value the formula in the notes says when the number is changed?  Throttle, idle, torque, boost, cams, pump.

Every entry "[cell] = ... it ..." of docs/constants/throttle-idle-torque.md and boost-cams-pump.md.  The function it names runs in the emulator on made-up memory, twice on the same memory: with two different values in place of
the number.  If what lands in the cell differs, the number matters there, and both results must be what the formula gives with that number and the values the function read.
To reach every branch, branches of the function (not of the arithmetic helpers) are flipped at random in most runs; after 60 tries every
second run is led to the place where the number is stored.

    holds        both results agree with the formula, in two different states of memory
    DIFFERENT    the number moves the cell but the formula never gives the result
    by the part marked ?    the number moves the cell, but on a path the note says could not be followed
    a comparison    "[cell] = it" asks whether they are equal; nothing is stored
    not moved    in no run did the number move the cell (not reached, or hidden by a limit)
    not a formula    the note has a part the notes tool could not follow ("?") or a helper result

  constants_formulas_air.py [every] [pages,comma separated]"""
import glob, itertools, math, os, random, re, struct, sys, time, collections
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.environ.get('ROMREPO') or os.path.join(H, '..', '..')); sys.path[:0] = ['scripts/trace', 'scripts', 'scripts/mapping']
import sh2e_emu as E
import constant_uses as U
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); SIZE = {'f32': 4, 'u8': 1, 's8': 1, 'u16': 2, 's16': 2, 'u32': 4, 's32': 4}; TRIES = 4000; BUDGET = float(os.environ.get('SECONDS_EACH', 25))


class Probe(E.Emu):
    """memory gets a made-up value at the first read, by the width of the read"""
    flip = 0.; hist = fill = None; way = {}

    def read(self, a, n):
        a &= 0xFFFFFFFF
        if a >= 0xFFFFC000: return self.rng2.getrandbits(8 * n)
        if 0xFFFF2000 <= a < 0xFFFFC000 and a not in self.hist and not any((a - k) in self.hist for k in range(1, 4)) and a < self.lo:
            r = self.fill(a, n); super().write(a, n, r); self.hist[a] = [(n, r)]
        v = super().read(a, n)
        if a in self.hist and self.hist[a][-1] != (n, v): self.hist[a].append((n, v))
        return v

    def write(self, a, n, v):
        a &= 0xFFFFFFFF
        if a < 0xFFFFC000:
            super().write(a, n, v)
            if 0xFFFF2000 <= a < self.lo: self.hist.setdefault(a, []).append((n, v & ((1 << 8 * n) - 1))); self.out.append((a, n, v & ((1 << 8 * n) - 1)))

    def execute(self, w, pc, slot):
        if pc in self.way: self.T = self.way[pc]
        elif self.flip and w >> 8 in (0x89, 0x8B, 0x8D, 0x8F) and not 0xBDC00 <= pc < 0xBF000 and self.rng2.random() < self.flip: self.T ^= 1
        return super().execute(w, pc, slot)


# ---- the formula: text -> tree -> set of values ----
TOK = re.compile(r'\s*(\*\*it\*\*|\[\w{4}\]|0x[0-9A-Fa-f]+\(\)|table (?:0x)?[0-9A-Fa-f]+|-?\d+(?:\.\d+)?(?:e[-+]?\d+)?|max|min|limit|smooth|\+-|\?|or|to|[()*/+\-,|])')
class No(Exception): pass


def parse(s):
    t = []; i = 0
    while i < len(s.rstrip()):
        m = TOK.match(s, i)
        if not m: raise No(s[i:i + 12])
        t.append(m[1]); i = m.end()
    p = [0]
    def peek(): return t[p[0]] if p[0] < len(t) else None
    def eat(x=None):
        v = peek()
        if v is None or (x and v != x): raise No(f'{v} for {x}')
        p[0] += 1; return v
    def alt():
        o = [sm()]
        while peek() == 'or': eat(); o.append(sm())
        return o[0] if len(o) == 1 else ('or', *o)
    def sm():
        a = pr()
        while peek() in ('+', '-') or (peek() and re.match(r'-\d', peek())):
            if peek() in '+-': k = eat(); a = (k, a, pr())
            else: a = ('+', a, pr())
        return a
    def pr():
        a = at()
        while peek() in ('*', '/'): k = eat(); a = (k, a, at())
        return a
    def at():
        v = eat()
        if v == '-': return ('neg', at())
        if v == '(': a = alt(); eat(')'); return a
        if v == '|': a = sm(); eat('|'); return ('abs', a)
        if v in ('max', 'min', 'smooth'):
            eat('('); o = [alt()]
            while peek() == ',': eat(); o.append(alt())
            eat(')'); return (v, *o)
        if v == 'limit': eat('('); a = alt(); eat(','); b = alt(); eat('to'); c = alt(); eat(')'); return ('limit', a, b, c)
        if v == '**it**': return ('it',)
        if v[0] == '[': return ('cell', 0xFFFF0000 | int(v[1:5], 16))
        if v == '?' or v.startswith('table') or v.endswith('()'): return ('other', v)        # not worked out: counts only where another part decides
        if re.match(r'-?\d', v): return ('num', float(v))
        raise No(v)
    a = alt()
    if p[0] != len(t): raise No(t[p[0]])
    return a


def has(x): return x == ('it',) or any(has(y) for y in x[1:] if isinstance(y, tuple))


def ev(x, it, hist, only):
    """all values x can have; only = from alternatives with the number in them"""
    k = x[0]
    if k == 'other': return set()
    if k == 'it': return {it}
    if k == 'num': return {x[1]}
    if k == 'cell':
        o = set()
        for n, v in hist.get(x[1], ()):
            o.add(float(v)); n < 4 and v >> 8 * n - 1 and o.add(float(v - (1 << 8 * n)))
            if n == 4: f = E.b2f(v); f == f and abs(f) < 1e30 and o.add(f)
        return o
    if k == 'or':
        return set().union(*(ev(y, it, hist, only) for y in x[1:] if not only or has(y)))
    if k in ('max', 'min', 'limit') and any(y[0] == 'other' for y in x[1:]):
        o = set().union(*(ev(y, it, hist, only) for y in x[1:] if has(y))); return o
    o = set(); L = [sorted(ev(y, it, hist, only and has(y)))[:9] for y in x[1:]]
    for c in itertools.islice(itertools.product(*L), 3000):
        try:
            if k == 'neg': v = -c[0]
            elif k == 'abs': v = abs(c[0])
            elif k == '+': v = c[0] + c[1]
            elif k == '-': v = c[0] - c[1]
            elif k == '*': v = c[0] * c[1]
            elif k == '/': v = c[0] / c[1]
            elif k == 'max': v = max(c)
            elif k == 'min': v = min(c)
            elif k == 'limit': v = min(max(c[0], c[1]), c[2])
            elif k == 'smooth': v = c[1] + (c[0] - c[1]) * c[2]
            o.add(v)
        except (ZeroDivisionError, OverflowError): pass
    return o


def agree(raw, n, S):
    h = 4 * n; m = (1 << h) - 1
    if n > 1 and raw >> h == ~raw & m: return agree(raw >> h, n // 2, S)          # stored with its inverse
    a = {float(raw)} | ({float(raw - (1 << 8 * n))} if raw >> 8 * n - 1 else set()) | ({E.b2f(raw)} if n == 4 else set())
    return any(v == s or abs(v - s) <= 2e-5 * max(abs(v), abs(s)) + 1e-9 or (n < 4 and abs(v - s) < 1.0001) or (n < 4 and math.isfinite(s) and float(int(s) & ((1 << 8 * n) - 1)) in a) for v in a for s in S if v == v)


def rows(pages):
    o = []
    for f in pages:
        for l in open(f'docs/constants/{f}.md', encoding='utf-8'):
            if not l.startswith('| `0x0'): continue
            p = l.rstrip('\n').split(' | '); a = int(p[0].strip('| `'), 16); fn = [int(x, 16) for x in re.findall(r'`(0x[0-9A-F]{6})`', p[-1])]
            for u in ' | '.join(p[5:-1]).split('<br>'):
                m = re.match(r'\[(\w{4})\] = (.*\*\*it\*\*.*)$', u.strip())
                if m and p[2] in SIZE: o.append((f, a, p[2], 0xFFFF0000 | int(m[1], 16), m[2], fn))
    return o


SPAN = dict(U.functions())


out_store = {}


def way(fn, a, cell):
    """branch -> the side it must take to reach the places where the function stores something made with the number"""
    hi = SPAN.get(fn); out = {}; U.seeds()
    if not hi: return {}
    U.walk(fn, hi, out); goal = {pc for (f, pc, k), t in out.get(a, {}).items() if k == 'store' and t.startswith(f'[{cell & 0xFFFF:04X}]')}; nxt = {}
    for pc in range(fn, hi, 2):
        op, _, arg = U.decode(U.U(pc, 2), pc)[0].partition(' '); s = op.endswith('/s')
        if op in ('bt', 'bf', 'bt/s', 'bf/s'): nxt[pc] = (int(arg, 16), pc + 4 if s else pc + 2)
        elif op == 'bra': nxt[pc] = (int(arg, 16),)
        elif op in ('rts', 'rte', 'jmp'): nxt[pc] = ()
        else: nxt[pc] = (pc + 2,)
    ok = goal | {g - 2 for g in goal}; n = 0
    while n != len(ok): n = len(ok); ok |= {pc for pc, q in nxt.items() if any(x in ok for x in q)}
    out_store[fn, a] = bool(goal)
    return {pc: int((q[0] in ok) == (U.decode(U.U(pc, 2), pc)[0][1] == 't')) for pc, q in nxt.items() if len(q) == 2 and (q[0] in ok) != (q[1] in ok)}


def near_numbers(img, fn):
    """numbers the function itself uses, as material for the made-up memory"""
    o = []
    for a in range(fn & ~3, min(fn + 1400, len(img) - 4), 4):
        v = int.from_bytes(img[a:a + 4], 'big')
        if 0xC0000 <= v < 0xE0000: f = E.b2f(int.from_bytes(img[v:v + 4], 'big')); (1e-4 < abs(f) < 1e6) and o.append(f)
    return o or [1.]


def test(row):
    page, a, t, cell, text, fns = row; n = SIZE[t]; rng = random.Random(a * 31 + cell)
    try: tree = parse(text)
    except No as x: return row, 'not a formula', str(x), 0, 0
    if not has(tree): return row, 'not a formula', 'no number', 0, 0
    if t == 'f32': v0 = E.b2f(int.from_bytes(IMG[a:a + 4], 'big')); pairs = [(v0 if v0 else .7, v0 * 1.25 if v0 else 1.3), (v0 * .6 if v0 else 2.1, v0 + 1.), (v0 * .05 if v0 else -.3, v0 * .055 if v0 else -.2)]; enc = lambda v: struct.pack('>f', v)
    else:
        v0 = int.from_bytes(IMG[a:a + n], 'big', signed=t[0] == 's'); top = (1 << 8 * n - (t[0] == 's')) - 1; pairs = [(v0, v0 + 1 if v0 < top else v0 - 1), (min(top, v0 // 2 + 3), min(top, v0 // 2 + 1))]; enc = lambda v: int(v).to_bytes(n, 'big', signed=t[0] == 's')
    WAY = {f: way(f, a, cell) for f in fns}; hit = []; miss = None
    if not any(out_store.get((f, a)) for f in fns): return row, 'a comparison', None, 0, 0
    moved = 0; t0 = time.process_time()
    for k in range(TRIES):
        if k > 8 and time.process_time() - t0 > BUDGET: break
        fn = fns[k % len(fns)]; num = near_numbers(IMG, fn) + ([v0, v0, -v0, v0 + 1] if t == 'f32' and v0 else []); seed = rng.random(); pr = pairs[k // len(fns) % len(pairs)]; R = []
        for it in pr:
            img = bytearray(IMG); img[a:a + n] = enc(it); e = Probe(bytes(img)); e.hist = {}; e.out = []; e.way = WAY[fn] if k >= 60 and k % 2 else {}; r = random.Random(seed); e.rng2 = random.Random(seed + 1); e.flip = (0, .08, .25, .45, .6)[k // (len(pairs) * len(fns)) % 5]; e.lo = 0xFFFFBFA0
            def fill(ad, w, seed=seed, num=num):
                q = random.Random(f'{seed}{ad}')
                if w == 4: return E.f2b(q.choice((0., q.choice(num) * q.choice((.5, .9, 1., 1.1, 2., -1.)), q.uniform(-3, 3), q.uniform(0, 100), q.uniform(0, 5000))))
                return q.choice((0, 1, 1, 0, int(abs(v0)) & ((1 << 8 * w) - 1), 2, q.randrange(8), q.getrandbits(8 * w), q.randrange(300) & ((1 << 8 * w) - 1)))
            e.fill = fill
            for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4): e.stub(s, r0=0)
            for i in range(4, 8): e.R[i] = r.choice((0, 1, 2, 3)); e.FR[i] = fill(i, 4)
            try: e.call(fn, max_steps=6000)
            except Exception: pass
            R.append((e.out, e.hist, img))
        o = [[(w, v) for ad, w, v in x[0] if ad == cell] for x in R]
        d = [(p, q) for p, q in zip(*o) if p != q]
        if not d: continue
        moved += 1; ratio = re.fullmatch(r'\(table \w+ \* \*\*it\*\*\)( or .*)?', text) and all(w == 4 and abs(E.b2f(q) * pr[0] - E.b2f(p) * pr[1]) < 1e-4 * abs(E.b2f(p) * pr[1]) for (w, p), (_, q) in d)
        good = ratio or any(all(agree(v, w, ev(tree, struct.unpack('>f', enc(it))[0] if t == 'f32' else it, x[1], True)) for (w, v), it, x in zip(pq, pr, R)) for pq in d)
        if good: hit.append(k)
        elif miss is None or e.flip == 0: miss = (k, e.flip, pr, [[E.b2f(v) if w == 4 else v for w, v in pq] for pq in d[:2]])
        if len(hit) >= 2: break
    return row, 'holds' if len(hit) >= 2 else 'holds once' if hit else 'by the part marked ?' if moved and text.endswith(' or ?') else 'DIFFERENT' if moved else 'not moved', miss, moved, len(hit)


if __name__ == '__main__':
    every = int(sys.argv[1]) if len(sys.argv) > 1 else 1; pages = sys.argv[2].split(',') if len(sys.argv) > 2 else ['throttle-idle-torque', 'boost-cams-pump']; R = rows(pages)[::every]; C = collections.Counter(); W = collections.Counter()
    U.seeds()
    with get_context('fork').Pool(int(os.environ.get('JOBS', 6))) as p:
        for row, v, miss, mv, h in p.imap(test, R, 2):
            C[v] += 1; W[row[0], v] += 1
            if not v.startswith('holds') or v == 'holds once': print(f'0x{row[1]:06X} {row[2]} [{row[3] & 0xFFFF:04X}] = {row[4][:110]} | {" ".join("0x%06X" % x for x in row[5])} | {v} moved {mv} | {str(miss)[:170]}', flush=True)
    print(len(R), 'entries:', dict(C)); [print('  ', *k, c) for k, c in sorted(W.items())]
    print('ALL PASS' if not C['DIFFERENT'] else 'FAIL', len(R)); sys.exit(bool(C['DIFFERENT']))
