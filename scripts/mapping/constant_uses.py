#!/usr/bin/env python3
"""How the code uses each single number (constant) of the calibration area.

Walks every function of the census over its branches with symbolic registers.  A number loaded from 0x0C0000..0x0DFFFF is followed to its first
real use: a comparison, a multiplication or sum that is stored in RAM, or an argument of a call.  Static reading of the bytes: it says what
is compared with what, not whether the path is ever taken.  check(lo, hi) runs the functions in the emulator and tests the texts.

    python3 scripts/mapping/constant_uses.py 0x02E000 0x036000           # print
    python3 scripts/mapping/constant_uses.py --doc [PAGE]                # write docs/constants/PAGE.md
"""
import json, os, re, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(HERE, '..', '..')
sys.path[:0] = [os.path.join(HERE, '..'), os.path.join(HERE, '..', 'trace')]
from sh2e_disasm import decode
ROM = open(os.path.join(ROOT, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
STOCK = open(os.path.join(ROOT, 'rom', 'ae5l600l.bin'), 'rb').read()
CAL = (0xC0000, 0xE0000)
U = lambda a, n, d=ROM: int.from_bytes(d[a:a + n], 'big')
F32 = lambda a, d=ROM: struct.unpack('>f', d[a:a + 4])[0]
# helper: (text of the result from its arguments, register that holds the result)
HELP = {0xBE960: ('max({f4}, {f5})', 'f'), 0xBE970: ('min({f4}, {f5})', 'f'), 0xBE56C: ('limit({f4}, {f5} to {f6})', 'f'), 0xBEAB0: ('|{f4} - {f5}|', 'f'),
        0xBE628: ('({f4} / {f5})', 'f'), 0xBEA40: ('smooth({f4}, {f5}, {f6})', 'f'), 0xBE800: ('hysteresis({f4}, {f5}, {f6})', 'r'), 0xBE608: ('near({f4}, {f5}, +-{f6})', 'r'),
        0xBE53C: ('({r4} + {r5})', 'r'), 0xBE554: ('({r4} + {r5})', 'r'), 0xBE524: ('({r4} + {r5})', 'r'), 0xBE980: ('damaged({r4})', 'r'), 0xBE990: ('damaged({r4})', 'r'),
        0xBE9A0: ('{r4}', 'r'), 0xBE9B0: ('{r4}', 'r'), 0xBE598: ('({r4} * {f4} + {f5})', 'f'), 0xBE588: ('({r4} * {f4} + {f5})', 'f'), 0xBE5D8: ('word({f4})', 'r'), 0xBE5A8: ('byte({f4})', 'r'),
        0x22F92: ('stopped?', 'r'), 0x22CF4: ('manual?', 'r')}
STORE = {0xBDBCC: ('r4', 'f4'), 0xBDB92: ('r4', 'r5')}
LOOK = {0xBE830, 0xBE8E4, 0xBE874, 0xBE8AC, 0xBE88C, 0xBE8C4, 0xBE928, 0xBE944, 0xBE4FA}
CMP = {'cmp/eq': '=', 'cmp/hs': '>=', 'cmp/ge': '>=', 'cmp/hi': '>', 'cmp/gt': '>', 'fcmp/gt': '>', 'fcmp/eq': '='}


class V:
    """a symbolic value: text, the constants inside it, a known number, or an address on the stack"""
    __slots__ = ('t', 'k', 'n', 's')
    def __init__(v, t, k=frozenset(), n=None, s=None): v.t, v.k, v.n, v.s = t, k, n, s
    def key(v): return v.t, v.k, v.n, v.s
    def __eq__(v, o): return isinstance(o, V) and v.key() == o.key()
    def __hash__(v): return hash(v.key())


def num(n): return V(str(n), n=n & 0xFFFFFFFF)
def ram(a): return f'[{a & 0xFFFF:04X}]'
def cell(a, n, fl):
    """value at an address"""
    if a >= 0xFFFF0000: return V(ram(a))
    if CAL[0] <= a < CAL[1]: return V(f'<{a:06X}{"f" if fl else n}>', frozenset({a}))
    if a < 0x100000: return V(f'{F32(a):.6g}') if fl or (n == 4 and 0x3A000000 < U(a, 4) < 0x4C000000) else V(str(U(a, n)), n=U(a, n))
    return None


ARGS = {}       # callee -> register -> set of values its callers pass
SEED = {}       # callee -> register -> the one value all callers agree on, or 'argument rN'


def seeds():
    if SEED: return
    for a, b in functions(): walk(a, b, {})
    for t, rs in ARGS.items():
        SEED[t] = {r: next(iter(v)) if len(v) == 1 and '?' not in next(iter(v)).t and next(iter(v)).s is None and len(next(iter(v)).t) < 60 else V(f'argument {r}') for r, v in rs.items()}


def either(t):
    """the alternatives of a text, split at ' or ' outside brackets"""
    o, d, i = [''], 0, 0
    while i < len(t):
        if not d and t.startswith(' or ', i): o.append(''); i += 4; continue
        d += (t[i] in '([') - (t[i] in ')]'); o[-1] += t[i]; i += 1
    return o


def W(t): return f'({t})' if len(either(t)) > 1 else t          # a * (b or c), not a * b or c (item 1830)


def join(a, b):
    """two paths meet: the same value, or 'a or b' when a number of the calibration is involved"""
    if a == b: return a
    if not b or not (a.k or b.k) or a.s is not None or b.s is not None: return None
    p = either(a.t)
    if all(x in p for x in either(b.t)): return a if a.k >= b.k else None
    return V(' or '.join(p + [x for x in either(b.t) if x not in p]), a.k | b.k) if len(a.t) + len(b.t) < 100 else None


def walk(lo, hi, out):
    seen, work = {}, [(lo, {**SEED.get(lo, {}), 'r15': V('sp', s=0)}, {}, None)]
    steps = 0
    def rec(pc, kind, text, ks):
        for k in ks: out.setdefault(k, {})[(lo, pc, kind)] = text
    def lost(pc, ks=(), kind='store'):
        """a store or return met before with a number in it is met again with a value that could not be followed: both happen (item 1830)"""
        for k, d in out.items():
            t = d.get((lo, pc, kind))
            if t and k not in ks and not t.endswith(' or ?'): d[(lo, pc, kind)] = t + ' or ?'
    rec.lost = lost
    while work and steps < 40000:
        pc, R, M, G = work.pop()
        R, M = dict(R), dict(M)
        while lo <= pc < hi:
            steps += 1
            old = seen.get(pc)
            if old:
                oR, oM, oG = old
                nR = {k: j for k, v in oR.items() if (j := join(v, R.get(k)))}; nM = {k: j for k, v in oM.items() if (j := join(v, M.get(k)))}; nG = G if G == oG else None
                if nR == oR and nM == oM and nG == oG: break
                R, M, G = nR, nM, nG
            seen[pc] = (dict(R), dict(M), G)
            txt, delay = decode(U(pc, 2), pc)
            op, _, arg = txt.partition(' ')
            target = None
            if op in ('jsr', 'jmp'): target = R.get(arg[1:]) and R[arg[1:]].n
            G = one(pc, op, arg, R, M, G, rec) if op not in ('jsr', 'jmp', 'bsr', 'bra', 'rts', 'bt', 'bf', 'bt/s', 'bf/s', 'rte') else G
            if op in ('bt', 'bf'):
                work.append((int(arg, 16), dict(R), dict(M), G)); pc += 2; continue
            if delay or op in ('bt/s', 'bf/s'):
                t2, _ = decode(U(pc + 2, 2), pc + 2); o2, _, a2 = t2.partition(' ')
                G = one(pc + 2, o2, a2, R, M, G, rec)
            if op in ('bt/s', 'bf/s'):
                work.append((int(arg, 16), dict(R), dict(M), G)); pc += 4; continue
            if op == 'bra':
                t = int(arg, 16)
                if lo <= t < hi: pc = t; continue
                call(pc, t, R, M, rec); break
            if op in ('jsr', 'bsr'):
                call(pc, int(arg, 16) if op == 'bsr' else target, R, M, rec); pc += 4; continue
            if op in ('rts', 'rte', 'jmp', 'braf'):
                if op == 'jmp': call(pc, target, R, M, rec)
                if op == 'rts' and 'r0' in R and R['r0'].k: rec(pc, 'return', f'returns {R["r0"].t}', R['r0'].k)
                if op == 'rts' and 'fr0' in R and R['fr0'].k: rec(pc, 'return', f'returns {R["fr0"].t}', R['fr0'].k)
                if op == 'rts': lost(pc, frozenset().union(*(R[x].k for x in ('r0', 'fr0') if x in R)), 'return')
                break
            pc += 2


def call(pc, t, R, M, rec):
    g = lambda r: R.get(r) or V('?')
    res = {}
    A = {k: g(('fr' if k[0] == 'f' else 'r') + k[1]) for k in ('r4', 'r5', 'r6', 'r7', 'f4', 'f5', 'f6', 'f7')}
    if t:
        for r in ('r4', 'r5', 'r6', 'r7', 'fr4', 'fr5', 'fr6', 'fr7'): ARGS.setdefault(t, {}).setdefault(r, set()).add(g(r))
    if t in STORE:
        d, v = A[STORE[t][0]], A[STORE[t][1]]
        if v.k: rec(pc, 'store', f'{ram(d.n) if d.n else "a cell"} = {v.t}', v.k)
        rec.lost(pc, v.k)
    elif t in HELP:
        f, reg = HELP[t]
        used = [A[x] for x in re.findall(r'\{(\w\d)\}', f)]
        a = {k: (ram(v.n) if v.n and v.n >= 0xFFFF0000 else v.t) for k, v in A.items()}
        k = frozenset().union(*(v.k for v in used))
        if f[0] != '{' and f[0] in '(|': a = {k: W(t) for k, t in a.items()}
        v = V(f.format(**a), k)
        if k: rec(pc, 'part', v.t, k)
        if len(v.t) > 120: v = V('...', k)
        res['r0' if reg == 'r' else 'fr0'] = v
    elif t in LOOK:
        x = A['f4'].t + (', ' + A['f5'].t if t in (0xBE8E4, 0xBE928, 0xBE944) else '')
        k = A['f4'].k | (A['f5'].k if ',' in x else frozenset())
        if k: rec(pc, 'part', f'table {A["r4"].n or 0:06X}({x})', k)
        v = V(f'table {A["r4"].n or 0:06X}', k); res['r0'] = res['fr0'] = v
    else:
        for r, v in A.items():
            if v.k: rec(pc, 'call', f'argument {r} of 0x{t or 0:06X}: {v.t}', v.k)
        res['r0'] = V(f'0x{t:06X}()') if t else None; res['fr0'] = res['r0']
    for i in range(8): R.pop(f'r{i}', None)
    for i in range(12): R.pop(f'fr{i}', None)
    for k, v in res.items():
        if v: R[k] = v


def one(pc, op, arg, R, M, G, rec):
    a = re.findall(r'@\([^)]*\)|@-?\w+\+?|[^,\s]+', arg)
    g = lambda r: R.get(r)
    def put(r, v):
        if v is None: R.pop(r, None)
        else: R[r] = v
    def ea(x):
        """address operand -> known address, or ('s', offset)"""
        x = x[1:]
        if x[0] == '(':
            p, q = x[1:-1].split(',')
            if q == 'gbr': return G + int(p) if G and p != 'r0' else None
            b = g(q)
            if p == 'r0':
                o = g('r0')
                if not b or not o: return None
                if b.s is not None and o.n is not None: return 's', b.s + sx(o.n)
                if o.s is not None and b.n is not None: return 's', o.s + sx(b.n)
                return (b.n + o.n) & 0xFFFFFFFF if b.n is not None and o.n is not None else None
            if not b: return None
            return ('s', b.s + int(p)) if b.s is not None else (b.n + int(p)) & 0xFFFFFFFF if b.n is not None else None
        b = g(x.strip('+-'))
        if not b: return None
        return ('s', b.s) if b.s is not None else b.n
    sx = lambda n: n - (1 << 32) if n >> 31 else n
    if op.startswith('mov') and op != 'movt' or op == 'fmov.s' or op == 'fmov':
        sz = {'b': 1, 'w': 2, 'l': 4, 's': 4}.get(op[-1] if '.' in op else 'l'); fl = op == 'fmov.s'
        src, dst = a[0], a[1]
        if op == 'mova': put('r0', V('?', n=int(src[2:-1], 16))); return G
        if src.startswith('@(0x'): 
            v = U(int(src[2:-1], 16), sz); v = v - 65536 if sz == 2 and v >> 15 else v; put(dst, num(v)); return G
        if src[0] == '#': put(dst, num(int(src[1:]))); return G
        if src[0] == '@':
            e = ea(src)
            v = M.get(e[1]) if isinstance(e, tuple) else cell(e, sz, fl) if e is not None else None
            if src.endswith('+') and (b := g(src[1:-1])):
                put(src[1:-1], V('sp', s=b.s + sz) if b.s is not None else num(b.n + sz) if b.n is not None else None)
            put(dst, v); return G
        if dst[0] == '@':
            v = g(src)
            if dst[1] == '-':
                b = g(dst[2:]); put(dst[2:], V('sp', s=b.s - sz) if b and b.s is not None else num(b.n - sz) if b and b.n is not None else None)
                e = ea('@' + dst[2:])
            else: e = ea(dst)
            if isinstance(e, tuple):
                if v: M[e[1]] = v
                else: M.pop(e[1], None)
            else:
                if v and v.k: rec(pc, 'store', f'{ram(e) if e and e >= 0xFFFF0000 else "a cell"} = {v.t}', v.k)
                rec.lost(pc, v.k if v else ())
            return G
        put(dst, g(src)); return G
    if op in ('extu.b', 'extu.w', 'exts.b', 'exts.w'):
        v = g(a[0]); m = 0xFF if op[-1] == 'b' else 0xFFFF
        if op[:4] == 'extu' and v and v.n is not None and not v.k and -128 <= (v.n ^ 0x80000000) - 0x80000000 < 0: v = num(v.n & m)      # mov #-48; extu.b = 208
        put(a[1], v); return G
    if op in CMP:
        x, y = (V(a[0][1:], n=int(a[0][1:])) if a[0][0] == '#' else g(a[0])) or V('?'), g(a[1]) or V('?')
        if x.k or y.k: rec(pc, 'compare', f'{y.t} {CMP[op]} {x.t}', x.k | y.k)
        return G
    if op == 'ldc' and a[1] == 'gbr': v = g(a[0]); return v.n if v else None
    if op in ('ldc.l',) and 'gbr' in arg: return None
    if op in ('fadd', 'fsub', 'fmul', 'fdiv', 'add', 'sub', 'mulu.w', 'muls.w', 'mul.l'):
        if op == 'add' and a[0][0] == '#':
            b, i = g(a[1]), int(a[0][1:])
            put(a[1], None if not b else V('sp', s=b.s + i) if b.s is not None else num(b.n + i) if b.n is not None else V(f'({W(b.t)} + {i})', b.k)); return G
        x, y = g(a[0]) or V('?'), g(a[1]) or V('?')
        if op in ('add', 'sub') and x.n is not None and y.n is not None: put(a[1], num(y.n + (x.n if op == 'add' else -x.n))); return G
        t = f'({W(y.t)} {dict(fadd="+", fsub="-", fmul="*", fdiv="/", add="+", sub="-").get(op, "*")} {W(x.t)})'; k = x.k | y.k
        if k: rec(pc, 'part', t, k)
        v = V(t if len(t) < 120 else '...', k)
        if op.startswith('mul'): R['macl'] = v
        else: put(a[1], v)
        return G
    if op == 'fmac':
        x, y, z = g('fr0') or V('?'), g(a[1]) or V('?'), g(a[2]) or V('?'); k = x.k | y.k | z.k; t = f'({W(z.t)} + {W(x.t)} * {W(y.t)})'
        if k: rec(pc, 'part', t, k)
        put(a[2], V(t if len(t) < 120 else '...', k)); return G
    if op == 'fldi0': put(a[0], V('0', n=None)); return G
    if op == 'fldi1': put(a[0], V('1')); return G
    if op == 'fneg': v = g(a[0]); put(a[0], V('-' + W(v.t), v.k) if v else None); return G
    if op == 'fabs': v = g(a[0]); put(a[0], V('|' + v.t + '|', v.k) if v else None); return G
    if op == 'sts' and a[0] in ('macl', 'fpul') or op == 'fsts': put(a[1], R.get(a[0])); return G
    if op == 'lds' and a[1] == 'fpul' or op == 'flds': put('fpul', g(a[0])); return G
    if op == 'float': put(a[1], R.get('fpul')); return G
    if op == 'ftrc': put('fpul', g(a[0])); return G
    if op in ('tst', 'cmp/pl', 'cmp/pz'):
        v = [g(x) for x in a if x[0] == 'r']; k = frozenset().union(*(x.k for x in v if x))
        if k: rec(pc, 'compare', {'tst': '{} = 0' if a[0] == a[-1] else '{} has a bit of the other', 'cmp/pl': '{} > 0', 'cmp/pz': '{} >= 0'}[op].format(next(x.t for x in v if x and x.k)), k)
        return G
    if op in ('nop', 'sett', 'clrt', 'dt', 'clrmac', 'ldc', 'lds', 'lds.l', 'stc.l', 'sts.l', 'stc', 'sts', 'pref'):
        r = [x for x in re.findall(r'r\d+', arg)]
        if op in ('sts.l', 'stc.l'):
            b = g(r[-1]); put(r[-1], V('sp', s=b.s - 4) if b and b.s is not None else None)
        elif op == 'lds.l':
            b = g(r[0]); put(r[0], V('sp', s=b.s + 4) if b and b.s is not None else None)
        elif op in ('dt', 'stc', 'sts') and r: put(r[-1], None)
        return G
    r = re.findall(r'f?r\d+', arg)
    if r: 
        k = frozenset().union(*(R[x].k for x in r if x in R))
        if k: rec(pc, 'part', f'{op} of {R[next(x for x in r if x in R and R[x].k)].t}', k)
        put(r[-1], V('?', k) if k else None)
    return G


def functions():
    c = json.load(open(os.path.join(ROOT, 'disassembly', 'maps', 'function_census.json')))
    f = c['functions']; f = f if isinstance(f, list) else list(f.values())
    return [(int(x['entry'], 16), int(x['end'], 16)) for x in f]


def collect(lo, hi, skip=()):
    seeds(); out = {}
    for a, b in functions():
        if lo <= a < hi and not any(x <= a < y for x, y in skip): walk(a, b, out)
    return out


def value(a, kind, d=ROM):
    if kind == 'f': v = F32(a, d); return f'{v:.6g}'
    return str(U(a, int(kind), d))


def pick(uses):
    """best events of one constant: comparisons first, then stores, returns, calls, parts; the longest 'part' per function"""
    order = {'compare': 0, 'store': 1, 'return': 2, 'call': 3, 'part': 4}
    best, seen = [], set()
    done = {fn for (fn, pc, k) in uses if k in ('compare', 'store', 'return')}
    for (fn, pc, k), t in sorted(uses.items(), key=lambda x: (order[x[0][2]], x[0][1])):
        if k in ('part', 'call') and fn in done: continue
        if t in seen: continue
        seen.add(t); best.append((fn, pc, k, t))
    return best


PAGES = [  # file, title, area of the readers, left out
    ('fuel', 'Fuel, closed loop and learning', 0x2E000, 0x36000, ()),
    ('open-loop-and-cuts', 'Open loop, idle fuel, fuel cuts, torque cuts', 0x36000, 0x40000, ()),
    ('timing-and-knock', 'Timing and knock', 0x40000, 0x47000, ()),
    ('throttle-idle-torque', 'Throttle, idle speed, requested torque', 0x50000, 0x58000, ((0x57A88, 0x57FB0),)),
    ('boost-cams-pump', 'Boost, cams, fuel pump, fans, air pump', 0x47000, 0x66000, ((0x4B000, 0x4F400), (0x50000, 0x58000), (0x5CD7C, 0x5CDE0))),
    ('self-tests', 'Self-tests', 0x66000, 0xA9000, ()),
    ('sensors-and-network', 'Sensors and network', 0x11000, 0x2E000, ((0x11D64, 0x11E1F), (0x261B2, 0x2639B))),
]


def defined():
    import defs
    I = lambda x: int(x, 16) if isinstance(x, str) else x
    d, span = defs.load(), []
    for t in d.tables:
        a = getattr(t, 'address', None)
        for x in (t, *(getattr(t, 'axes', None) or [])):
            b = getattr(x, 'address', None)
            if b: span += [(q, t.name) for q in range(I(b), max(I(b) + 1, I(b) + (getattr(x, 'byte_length', None) or 0)))]
    return dict(span)


def names():
    r = json.load(open(os.path.join(ROOT, 'disassembly', 'maps', 'decoded_labels.json')))['records']
    return {int(x['address'], 16) & 0xFFFFFFFF: x['name'] for x in r}


def rows(lo, hi, skip=()):
    """(address, type, stock value, tune value, [(text, function)]) of every number without a definition"""
    D, out = defined(), []
    for a, uses in sorted(collect(lo, hi, skip).items()):
        if a in D: continue
        ks = sorted({m for t in uses.values() for m in re.findall(rf'<{a:06X}(\w)>', t)})
        if not ks: continue
        k = ks[-1]
        txt = []
        for fn, pc, kind, t in pick(uses)[:3]:
            t = re.sub(r'<(\w{6})(\w)>', lambda m: '**it**' if int(m[1], 16) == a else value(int(m[1], 16), m[2]), t)
            txt.append((t, fn))
        out.append((a, {'f': 'f32', '1': 'u8', '2': 'u16', '4': 'u32'}[k], value(a, k, STOCK), value(a, k), txt))
    return out


def page(p):
    f, title, lo, hi, skip = p
    N = names(); R = rows(lo, hi, skip)
    path = os.path.join(ROOT, 'docs', 'constants', f + '.md')
    old = open(path).read() if os.path.exists(path) else ''
    note = old.split('<!-- notes -->')[1] if old.count('<!-- notes -->') == 2 else '\n(no notes yet)\n'
    L = [f'# Numbers no definition names: {title}', '', f'{len(R)} single numbers read by the code at `0x{lo:06X}`..`0x{hi - 1:06X}`. Made by `scripts/mapping/constant_uses.py --doc`; only the notes are written by hand.', '',
         '* The use is read from the bytes. It says what is compared or multiplied with what, not whether that path is ever taken.',
         '* "it" is the number of the row. `[6624]` is the RAM cell `0xFFFF6624`. "?" is a value the tool could not follow; "or ?" at the end: on another path something else is stored there.',
         '* "[cell] = **it**" can be a store or the question "is it equal?"; both are written alike.',
         '* Nothing here is a recommendation to edit. No number in this list has been tried on the car.', '', '<!-- notes -->' + note + '<!-- notes -->', '', '| Address | Name | Type | Stock | 20.19c | Use | Function |', '|---|---|---|---|---|---|---|']
    cells = set()
    for a, ty, s, v, txt in R:
        for t, _ in txt: cells |= set(re.findall(r'\[(\w{4})\]', t))
        u = '<br>'.join(t.replace('|', '\\|') for t, _ in txt) or '?'
        fs = '<br>'.join(f'`0x{x:06X}` {N.get(x, "")}'.strip() for x in dict.fromkeys(x for _, x in txt))
        L.append(f'| `0x{a:06X}` | {N.get(a, "")} | {ty} | {s} | {"same" if s == v else "**" + v + "**"} | {u} | {fs} |')
    L += ['', '## Cells in the list', '', '| Cell | Project name |', '|---|---|'] + [f'| `[{c}]` | {N.get(0xFFFF0000 + int(c, 16), "")} |' for c in sorted(cells)]
    os.makedirs(os.path.dirname(path), exist_ok=True); open(path, 'w').write('\n'.join(L) + '\n'); print(path, len(R))


if __name__ == '__main__':
    if sys.argv[1] == '--doc':
        for p in PAGES:
            if len(sys.argv) < 3 or p[0] in sys.argv[2:]: page(p)
        sys.exit()
    lo, hi = int(sys.argv[1], 16), int(sys.argv[2], 16)
    o = collect(lo, hi)
    for a in sorted(o):
        ks = {m for t in o[a].values() for m in re.findall(rf'<{a:06X}(\w)>', t)}
        for fn, pc, k, t in pick(o[a])[:3]: print(f'{a:06X} {"/".join(value(a, x) for x in ks):>10} {fn:06X} {pc:06X} {k:8} {t}'[:200])
