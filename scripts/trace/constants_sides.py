#!/usr/bin/env python3
"""Plan row 945, item 1146: every "over / under" of docs/constants/ run just under, on and just over its number.

Each row "[cell] > it", "it >= [cell]" ... is put to the test in the function(s) it names: the cell is made to read a value just under, equal to and
just over the number, the function runs in the emulator, and the compare instruction that meets both values is watched.  To reach every branch, other
branches are flipped at random; the compare under test is not touched.  The number itself is first given a value of its own (123.456, 0x5B, 0x1234):
many numbers are 0 or equal to a neighbour, and then the wrong compare would be watched.  What is not reached that way runs again with the real value.

    python3 scripts/trace/constants_sides.py          (every row, about 25 minutes on 4 processes)
    python3 scripts/trace/constants_sides.py 20       (every 20th row, about a minute)
    python3 scripts/trace/constants_sides.py since a49add3c LEFT.txt      (only statements that were not in the pages at that commit; what was not reached goes to LEFT.txt,
                                                                          for constants_sides_steered.py LEFT.txt)"""
import os, sys, re, glob, subprocess, random, struct, collections, time
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read()
CMPI = {0: 'eq', 2: 'hs', 3: 'ge', 6: 'hi', 7: 'gt'}; CMPF = {4: 'eq', 5: 'gt'}
TRIES, LIMIT, BUDGET = 48, 2500, 1.5                     # tries per function, instructions per try, seconds of processor time per row


class Probe(E.Emu):
    cell = None; raw = 0; flip = 0.0; seen = None; rng = random

    def read(self, a, n):
        a &= 0xFFFFFFFF
        if a == self.cell: return self.raw & ((1 << 8 * n) - 1)
        if a >= 0xFFFFC000: return self.rng.getrandbits(8 * n)
        return super().read(a, n)

    def write(self, a, n, v):
        if (a & 0xFFFFFFFF) < 0xFFFFC000: super().write(a, n, v)

    def execute(self, w, pc, slot):
        h, lo = w >> 12, w & 15; n, m = w >> 8 & 15, w >> 4 & 15; obs = None
        if h == 3 and lo in CMPI: obs = (CMPI[lo], self.R[n], self.R[m])
        elif h == 15 and lo in CMPF: obs = (CMPF[lo], self.FR[n], self.FR[m])
        if self.flip and w >> 8 in (0x89, 0x8B, 0x8D, 0x8F) and self.rng.random() < self.flip: self.T ^= 1
        r = super().execute(w, pc, slot)
        if obs: self.seen.append((pc,) + obs + (self.T,))
        return r


def rows(at=None):
    out = []
    for f in sorted(glob.glob('docs/constants/*.md')):
        for l in (subprocess.run(['git', 'show', at + ':' + f], capture_output=True, text=True).stdout.splitlines() if at else open(f, encoding='utf-8')):
            if not l.startswith('| `0x0'): continue
            p = l.rstrip('\n').split(' | '); p[1:] = p[1:] if p[1] in OWN else p[2:]           # the pages got a name column (item 871); the type comes after it
            a = int(p[0].strip('| `'), 16); fn = [int(x, 16) for x in re.findall(r'`(0x[0-9A-F]{6})`', p[-1])]
            for u in ' | '.join(p[4:-1]).split('<br>'):
                m = re.fullmatch(r'\*\*it\*\* (>=|>) \[(\w{4})\]', u.strip()); k = re.fullmatch(r'\[(\w{4})\] (>=|>) \*\*it\*\*', u.strip())
                if m: out.append((os.path.basename(f), a, p[1], 'it', m[1], int(m[2], 16), fn))
                elif k: out.append((os.path.basename(f), a, p[1], 'cell', k[2], int(k[1], 16), fn))
    return out


OWN = {'f32': struct.pack('>f', 123.456), 'u8': b'\x5b', 's8': b'\x5b', 'u16': b'\x12\x34', 's16': b'\x12\x34', 'u32': b'\0\x12\x34\x56', 's32': b'\0\x12\x34\x56'}


def near(a, t, IMG):
    if t == 'f32':
        v = struct.unpack('>f', IMG[a:a + 4])[0]; d = max(abs(v) * 1e-3, 1e-4); return [('under', E.f2b(v - d)), ('on', E.f2b(v)), ('over', E.f2b(v + d))], E.f2b(v)
    n = {'u8': 1, 's8': 1, 'u16': 2, 's16': 2, 'u32': 4, 's32': 4}[t]; v = int.from_bytes(IMG[a:a + n], 'big'); return [(k, x) for k, x in (('under', v - 1), ('on', v), ('over', v + 1)) if 0 <= x < 1 << 8 * n], v


def test(row):
    own = bytearray(IMG); own[row[1]:row[1] + len(OWN[row[2]])] = OWN[row[2]]; r = once(row, bytes(own))
    if r[1].startswith('same'): return r
    s = once(row, IMG); real = near(row[1], row[2], IMG)
    if s[1] == 'same' and len(real[0]) == 3 and real[1]: return s           # a real value of 0 proves nothing
    return r


def once(row, IMG):
    page, a, t, left, rel, cell, fns = row; X, C = near(a, t, IMG); rng = random.Random(a * 7 + cell); got = collections.defaultdict(lambda: collections.defaultdict(set))
    want = {'under': left == 'it', 'on': rel == '>=', 'over': left == 'cell'}
    t0 = time.process_time(); ok = inv = (); res = {}; full = []
    for fn in fns:
        for k in range(TRIES):
            if k > 5 and time.process_time() - t0 > BUDGET * (1 + fns.index(fn)): break
            for name, x in X:
                e = Probe(IMG); e.init[:] = b'\x01' * len(e.init); e.rng = rng; e.cell = 0xFFFF0000 | cell; e.raw = x; e.flip = (0, .1, .3, .5)[k % 4]; e.seen = []
                for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4): e.stub(s, r0=0)
                if k % 3:
                    for i in range(0x2000, 0xC000): e.ram[i] = 0
                    for i in range(0x4000, 0xB000, 4):
                        if k % 3 == 2: e.ram[i:i + 4] = struct.pack('>f', rng.choice((0., 1., 50., 900., 3000.)))
                        elif rng.random() < .4: e.ram[i + rng.randrange(4)] = 1
                try: e.call(fn, max_steps=LIMIT)
                except Exception: pass
                for pc, op, p, q, T in e.seen:
                    if {p, q} == {x, C} or (x == C and p == q == C): got[pc][name].add((op, p == C, T))
            full = [pc for pc in got if len(got[pc]) == len(X)]; res = {}
            for pc in full:
                v = {n: {T for _, _, T in s} for n, s in got[pc].items()}
                if all(len(s) == 1 for s in v.values()): res[pc] = {n: bool(min(s)) for n, s in v.items()}
            ok = [pc for pc, v in res.items() if all(v[n] == want[n] for n in v)]; inv = [pc for pc, v in res.items() if all(v[n] != want[n] for n in v)]
            if ok or inv: break
        if ok or inv: break
    if not full: return row, 'not reached', None, None
    return row, 'same' if ok else 'same, asked the other way' if inv else 'DIFFERENT' if res else 'not reached', res, want


# ---- the hand-written notes at the top of the pages: what happens on each side ----
A = lambda a: 0xFFFF0000 | a


def steps(fn, cell, seq, out, reg=None, f=(), u8=()):
    """one machine, the cell moves through seq; returns the output byte after each step"""
    e = E.Emu(IMG); e.init[:] = b'\x01' * len(e.init); r = []
    for a in range(0x2000, 0xB000, 4): e.write(A(a), 4, 0)
    for a, v in dict(f).items(): e.ram_f32(A(a), v)
    for a, v in dict(u8).items(): e.ram_u8(A(a), v)
    for x in seq:
        k = {}
        if cell: e.ram_f32(A(cell), x)
        if reg is not None: k['fregs'] = {4: 3000., 5: 50., reg: x}
        e.steps = 0; e.call(fn, **k); r.append(e.read_u8(A(out)))
    return r


NOTES = [
    ('air conditioning off from 112 C, on again under 111 C', (0x12232, 0x6350, (110.9, 111.5, 112.1, 111.5, 110.9), 0x5C06), [0, 0, 1, 1, 0]),
    ('air conditioning off from 5800 rpm, on again under 5500', (0x1227A, 0x6624, (5400, 5700, 5810, 5600, 5490), 0x5BE6), [0, 0, 1, 1, 0]),
    ('pedal released under 0.001 %, ends at 0.252 %', (0x218F6, 0x64D8, (1., .1, .0005, .1, .26), 0x653B), [0, 0, 1, 1, 0]),
    ('learned fuel: cell by air flow 6 / 23 / 40 g/s', (0x34D52, 0x63C4, (5., 7., 24., 41., 90.), 0x787F), [0, 1, 2, 3, 3]),
    ('learned fuel: updated from 1.6 to under 80 g/s', (0x34D52, 0x63C4, (1.5, 1.7, 79., 80.5), 0x78A5), [0, 1, 1, 0]),
    ('anti-stall air: on from 60 C, off under 55 C', (0x54B18, 0x6350, (54., 57., 61., 57., 54.), 0x8BD2), [0, 0, 1, 1, 0]),
    ('cold-start air pump: starts from 10.9 V, stops under 8.9 V', (0x59862, 0x4130, (10.8, 11., 9., 8.8), 0x8E58), [0, 1, 1, 0]),
    ('cams parked under 0 C until 5 C', (0x616F0, None, (-1., 3., 6., 3., -1.), 0x9136, 5), [1, 1, 0, 0, 1]),
    ('cams parked from 115 C until under 110 C', (0x616F0, None, (109., 112., 116., 112., 109.), 0x9137, 5), [0, 0, 1, 1, 0]),
    ('cams parked under 200 rpm until 300 rpm', (0x616F0, None, (150., 250., 310., 250., 190.), 0x9138, 4), [1, 1, 0, 0, 1]),
    ('cams parked from 8600 rpm until under 8500 rpm', (0x616F0, None, (8400., 8550., 8610., 8550., 8490.), 0x9139, 4), [0, 0, 1, 1, 0]),
]


if __name__ == '__main__':
    bad = 0
    for text, a, want in NOTES:
        g = steps(*a); bad += g != want; print('note', 'PASS' if g == want else 'FAIL', text, '| values', a[2], '-> [%04X]' % a[3], g)
    R = [r for r in rows() if r[2] in ('f32', 'u8', 's8', 'u16', 's16', 'u32')]
    if os.environ.get('ONLY'): R = [r for r in R if '0x%06X' % r[1] in os.environ['ONLY'].split(',')]
    assert len(R) > 1000 or os.environ.get('ONLY'), f'only {len(R)} statements found: has the form of the pages changed?'
    if sys.argv[1:2] == ['since']: old = {(r[1], r[3], r[4], r[5]) for r in rows(sys.argv[2])}; R = [r for r in R if (r[1], r[3], r[4], r[5]) not in old]
    elif len(sys.argv) > 1: R = R[::int(sys.argv[1])]
    out = []
    with get_context('fork').Pool(int(os.environ.get('WORKERS', 4))) as p:
        for o in p.imap(test, R, chunksize=4):
            out.append(o)
            if len(out) % 100 == 0: print('  ...', len(out), 'of', len(R), file=sys.stderr, flush=True)
    said = {(r[1], r[5], r[3]) for r in R}                            # a row that says both: each side belongs to its own function
    out = [(o[0], 'not reached', None, None) if o[1] == 'DIFFERENT' and (o[0][1], o[0][5], 'it' if o[0][3] == 'cell' else 'cell') in said else o for o in out]
    c = collections.Counter(o[1] for o in out); pg = collections.defaultdict(collections.Counter)
    for o in out: pg[o[0][0]][o[1]] += 1
    print(len(R), 'statements of the form "cell over / under its number":', dict(c))
    for k, v in sorted(pg.items()): print('  ', k, dict(v))
    for o in out:
        if o[1] not in ('same', 'not reached'): print('  %s 0x%06X %s: %s %s [%04X] in %s: %s' % (o[1], o[0][1], o[0][2], o[0][3], o[0][4], o[0][5], [hex(x) for x in o[0][6]], {hex(k): v for k, v in o[2].items()}))
    if sys.argv[1:2] == ['since']: open(sys.argv[3], 'w').writelines(f'0x{o[0][1]:06X} {o[0][2]} {o[0][3]} {o[0][4]} {o[0][5]:04X}\n' for o in out if o[1] != 'same')
    sys.exit(c['DIFFERENT'] > 0 or bad > 0)
