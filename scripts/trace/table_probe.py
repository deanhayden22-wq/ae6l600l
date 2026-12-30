#!/usr/bin/env python3
"""Ask the real code what a lookup table does.  probe(function, tables) runs the function on many random states in which every RAM float
carries its own address in its mantissa, so the axis values arriving at the lookup name the cells they came from; then the lookup result
is changed and the RAM cells that move are the table's effect.  A table never reached in the runs is only a LEAD for 'dead'."""
import os, random, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T
from emu_torque_self_tests import C
import sh2e_emu as E

LOOK = {0xBE830: 'f', 0xBE8E4: 'f', 0xBE874: 'i', 0xBE8AC: 'i', 0xBE88C: 'i', 0xBE8C4: 'i', 0xBE928: 'i', 0xBE944: 'i', 0xBE4FA: 'i'}
OKCHK = (0xBE980, 0xBE990, 0xBDCB6, 0xBDC6A)
STUB0 = (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4, 0xDCE4, 0x10800, 0xE6C4, 0x80C6, 0xCA72)
STACK = 0xFFFFB800
BLOCK = 0xFFFFAFF0 & ~0xFF


# half of the runs hold the best-known sensors in the range they have on a car (tags alone rarely look like an idling engine)
REAL = {0x6624: (0, 7500), 0x679C: (0, 7500), 0x6630: (0, 7500), 0x895C: (700, 1400), 0x65FC: (0, 160), 0x6350: (-20, 110), 0x6354: (-20, 110), 0x6364: (-10, 60),
        0x63F8: (.1, 3), 0x620C: (250, 1900), 0x62DC: (0, 85), 0x64D8: (0, 100), 0x4130: (11, 15), 0x6898: (600, 770), 0x8E38: (-20, 110), 0x40C8: (0, 250), 0x663C: (-200, 200)}


def tag(a, rng):
    k = rng.choice((-6, -4, -2, -1, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12))
    v = 2.0 ** k * (1 + ((a & 0xFFFF) >> 2) / 16384)
    return T.f2b(-v if rng.random() < .15 else v)


def untag(bits):
    m = bits & 0x7FFFFF
    if m & 0x1FF or not bits & 0x7F800000:
        return None
    a = (m >> 9) << 2
    return a if 0x2000 <= a < 0xBF00 else None


CALS = {}


class P(E.Emu):
    def setup(s, seed, fn=0):
        if fn not in CALS:
            q = [int.from_bytes(C[a:a + 4], 'big') for a in range(fn & ~3, (fn & ~3) + 0xA00, 4)]
            CALS[fn] = [x for x in q if 0xC0000 <= x < 0xE0000]
        s.own_cal = CALS[fn]
        s.seed, s.cache, s.own, s.reads, s.force = seed, {}, {}, [], {}

    def read(s, a, n):
        a &= 0xFFFFFFFF
        if a >= STACK or a < 0xFFFF0000 or any(a + i in s.own for i in range(n)):
            return super().read(a, n)
        if BLOCK <= a < BLOCK + 0x100 and n == 4 and s.seed % 3 == 0:                       # an argument block full of pointers
            return BLOCK + 0x100 + (a - BLOCK) * 8
        if (a, n) not in s.cache:
            r = random.Random(s.seed * 1000003 + a * 7 + n)
            if n == 4:
                v = tag(a, r) if r.random() > .06 else 0
                if s.seed % 5 == 0 and s.own_cal and r.random() < .3:
                    f = T.b2f(int.from_bytes(C[(c := r.choice(s.own_cal) & ~3):c + 4], 'big'))
                    if 1e-4 < abs(f) < 1e6:
                        v = T.f2b(f * r.choice((.9, .99, 1.01, 1.1)))
                if s.seed & 1 and a & 0xFFFF in REAL:
                    lo, hi = REAL[a & 0xFFFF]
                    if s.seed & 2:                              # warm, slow running
                        lo, hi = {0x6624: (600, 1500), 0x679C: (600, 1500), 0x6630: (600, 1500), 0x65FC: (0, 4), 0x6350: (70, 95), 0x6354: (70, 95), 0x62DC: (0, 3)}.get(a & 0xFFFF, (lo, hi))
                    v = T.f2b(r.uniform(lo, hi))
                s.reads.append(a)
            elif n == 2:
                v = r.choice((0, 0, 1, 2, 5, 20, 100, 255, 400, 2000, 9000, 65535))
                if s.own_cal and r.random() < .4:               # a counter at, or just past, a limit this function loads
                    v = int.from_bytes(C[(c := r.choice(s.own_cal) & ~1):c + 2], 'big') + r.choice((0, 0, 1))
                    v &= 0xFFFF
            else:
                v = r.choice((0, 0, 0, 0, 1, 1, 1, 1, 2, 3, 4, 5, 8, 16, 0x80, 0xFF))
            s.cache[a, n] = v
        v = s.force.get(a, s.cache[a, n])
        return v

    def write(s, a, n, v):
        a &= 0xFFFFFFFF
        if a < STACK:
            for i in range(n):
                s.own[a + i] = 1
            s.out[a] = (n, v)
        super().write(a, n, v)


def run(fn, seed, target=None, bend=None, force=None, img=C, steps=30000):
    e = P(img)
    e.init[:] = b'\x01' * len(e.init)
    e.out = {}
    e.setup(seed, fn)
    e.force = force or {}
    r = random.Random(seed)
    for i in range(4, 8):
        e.R[i] = BLOCK if seed % 3 == 0 and i == 4 else r.choice((0, 0, 1, 1, 2, 3))
        e.FR[i] = T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
    for i in range(8, 15):
        e.R[i] = 0
    e.R[15], e.pr, e.pc = E.STACK_TOP, E.RETURN_MAGIC, fn
    hits, back, n = [], [], 0
    try:
        while e.pc != E.RETURN_MAGIC and n < steps:
            n += 1
            pc = e.pc
            if pc in OKCHK or pc in STUB0:
                e.R[0] = 0
                e.pc = e.pr
                continue
            if pc in LOOK:
                hits.append((e.R[4], e.FR[4], e.FR[5], e.R[5], e.pr))
                back.append((e.pr, e.R[4], LOOK[pc], e.R[15]))
            elif back and pc == back[-1][0] and e.R[15] == back[-1][3]:
                _, d, k, _ = back.pop()
                if d == target:
                    if k == 'f':
                        e.set_fr(0, bend(e.fr(0)))
                    else:
                        e.R[0] = int(bend(e.R[0])) & 0xFFFF
            e.step()
        end = e.pc == E.RETURN_MAGIC
    except (E.EmuError, ZeroDivisionError, OverflowError, ValueError):
        end = False
    out = {a: v for a, v in e.out.items() if a < STACK}
    return dict(end=end, hits=hits, out=out, ret=(e.R[0], e.FR[0]), reads=e.reads)


TWO = {a for a in range(0xAA000, 0xB0000, 4) if __import__('desc_types').is_2d(C, a)}


def probe(fn, tables, seeds=500, want=25):
    res = {d: dict(hit=0, ax=[{}, {}], moves={}, ret=0, tried=0) for d in tables}
    for seed in range(seeds):
        if all(v['tried'] >= want for v in res.values()):
            break
        a = run(fn, seed)
        for d, f4, f5, r5, _ in a['hits']:
            if d not in res:
                continue
            v = res[d]
            v['hit'] += 1
            for i, b in enumerate((f4, f5)):
                k = untag(b)
                k = '%04X' % k if k else '*'
                v['ax'][i][k] = v['ax'][i].get(k, 0) + 1
            if v['tried'] >= want or not a['end']:
                continue
            v['tried'] += 1
            if any('*' in q for q in v['ax'][:1 + (d in TWO)]) and 'dep' not in v:             # a computed axis: which cells does it depend on?
                dep = [set(), set()]
                for c in dict.fromkeys(a['reads']):
                    b = run(fn, seed, force={c: T.f2b(T.b2f(P_cache(fn, seed, c)) * 1.01)})
                    h = [x for x in b['hits'] if x[0] == d]
                    if h:
                        for i in (0, 1):
                            if h[0][1 + i] != (f4, f5)[i]:
                                dep[i].add('%04X' % (c & 0xFFFF))
                v['dep'] = [sorted(x) for x in dep]
            for bend in (lambda x: x * 1.37 + 3, lambda x: x * .5 - 7):
                b = run(fn, seed, d, bend)
                for c in set(a['out']) | set(b['out']):
                    if a['out'].get(c) != b['out'].get(c):
                        k = '%04X' % (c & 0xFFFF)
                        v['moves'][k] = v['moves'].get(k, 0) + 1
                v['ret'] += a['ret'] != b['ret']
    return res


def P_cache(fn, seed, a):
    e = P(C)
    e.init[:] = b'\x01' * len(e.init)
    e.out = {}
    e.setup(seed, fn)
    return e.read(a, 4)


# ---------------- the undefined tables of a code region ----------------
def undefined(lo, hi):
    """Descriptors no definition names (join on the DATA pointer) with a reader in lo..hi: list of dicts."""
    import json, subprocess, tempfile
    import desc_types as D
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
    with tempfile.TemporaryDirectory() as t:
        j = os.path.join(t, 't.json')
        subprocess.run([sys.executable, 'scripts/mapping/table_triage.py', '--json', j], cwd=root, check=True, stdout=subprocess.DEVNULL)
        T_ = json.load(open(j))
    T_ = T_ if isinstance(T_, list) else T_.get('tables') or T_.get('rows')
    c = json.load(open(os.path.join(root, 'disassembly/maps/function_census.json')))
    F = c.get('functions', c)
    use = {}
    for f in F if isinstance(F, list) else F.values():
        if lo <= int(f['entry'], 16) < hi:
            for d in f['descriptors']:
                use.setdefault(int(d if isinstance(d, str) else d['addr'], 16), []).append(int(f['entry'], 16))
    out = []
    for t in T_:
        a = int(t['desc'], 16)
        if a in use:
            out.append(dict(a=a, two=t['dim'] == '2D', shape=t['shape'], lo=t['lo'], hi=t['hi'], flat=t['flat'], use=use[a],
                            changed=str(D.read_table(C, a)) != str(D.read_table(bytes(T.STOCK), a))))
    return out


def _job(a):
    return a[0], probe(*a)


def catalogue(lo, hi, seeds):
    from multiprocessing import Pool
    U = undefined(lo, hi)
    J = {}
    for x in U:
        if not x['flat']:
            for f in x['use']:
                J.setdefault(f, []).append(x['a'])
    R = {}
    with Pool(6) as p:
        for f, r in p.imap_unordered(_job, [(f, t, seeds) for f, t in sorted(J.items(), key=lambda q: -len(q[1]))]):
            for d, v in r.items():
                R[d, f] = v
    return U, R


def names():
    import json, re
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
    L = {int(m[1], 16): m[2] for m in re.finditer(r'labelComment\(0x([0-9A-Fa-f]+)L?,\s*"([^"]+)"', open(os.path.join(root, 'disassembly/ghidra/ImportAE5L600L.java')).read())}
    for r in json.load(open(os.path.join(root, 'disassembly/maps/decoded_labels.json')))['records']:
        L[int(r['address'], 16)] = r['name']
    return L


def rows(U, R, notes):
    L = names()
    n = lambda c: '`[%s]`' % c + (' ' + L[0xFFFF0000 | int(c, 16)] if (0xFFFF0000 | int(c, 16)) in L else '')
    g = lambda x: '%.4g' % x
    out = ['| Record | Size | Values | Read at (cell) | Reader | Moves first |', '|---|---|---|---|---|---|']
    for x in U:
        if x['flat']:
            continue
        for f in x['use']:
            v = R[x['a'], f]
            ax = []
            for i in range(1 + x['two']):
                q = [k for k in sorted(v['ax'][i], key=lambda k: -v['ax'][i][k]) if k != '*' and int(k, 16) > 0x2000 and v['ax'][i][k] >= max(2, .25 * v['hit'])][:1]
                q = q or ((v.get('dep') or [[], []])[i][:2])
                ax.append(' and '.join(n(k) for k in q) if q else 'worked out in the code')
            mv = sorted((k for k in v['moves'] if k[0] != 'B'), key=lambda k: -v['moves'][k])[:2]
            m = notes.get(x['a']) or (', '.join(n(k) for k in mv) if mv else 'returned to the caller' if v['ret'] else 'a limit or count: compared, not added')
            out.append('| `0x%06X`%s | %s | %s to %s | %s | `0x%06X` %s | %s |' % (x['a'], ' (changed)' if x['changed'] else '', x['shape'], g(x['lo']), g(x['hi']), ' x '.join(ax), f, L.get(f, ''), m))
    return out


def write_doc(tag, text, path='docs/undefined-tables.md'):
    """Replace one managed block of the reference document."""
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', path)
    s = open(p).read()
    a, b = f'<!-- {tag} -->\n', f'<!-- end {tag} -->'
    i, j = s.index(a) + len(a), s.index(b)
    s2 = s[:i] + text + '\n' + s[j:]
    if s2 != s:
        open(p, 'w').write(s2)
