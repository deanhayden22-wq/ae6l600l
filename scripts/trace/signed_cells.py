#!/usr/bin/env python3
"""Which byte and 16-bit RAM cells does the code treat as signed?  (row 1603)
mov.b and mov.w always extend the sign, so the load says nothing.  What the code does next does:
  U   extu, and #255, cmp/hs, cmp/hi, mulu, shlr                the value is taken as unsigned
  S   turned into a float as it is, cmp/ge, cmp/gt, cmp/pz, cmp/pl, muls, shar, exts, division     the value is taken as signed
  A   adding, subtracting                  no word on the sign alone; the sum is followed too, and a signed use of it counts as S
  P   handed to another routine as it is
  (nothing)  tst, cmp/eq, copies, stores                        the same either way
Every load with a known address is followed along all paths of its routine."""
import collections, json, os, random, sys
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_writers as RW
import function_census as fc
C, u16 = RW.C, lambda a: fc.u16(RW.C, a)


REG = set(range(16)) | {'fpul'}


def dest(w):
    o = w >> 12
    return 0 if o in (8, 12) else (w >> 8) & 15


CALLS = {}                                  # call instruction -> routine called, filled by uses()


NEUTRAL = ((0xBDA70, 0xBDBA0), (0xBE980, 0xBE9C0))          # helpers that pack, check and read values kept with their inverse: their extu says nothing


def follow(pc0, back=(), lim=6000):
    """{(kind, pc)} of every deciding use of the value loaded at pc0.  back: where the routine returns to, innermost last."""
    hit, todo, done = set(), [(pc0 + 2, frozenset([dest(u16(pc0))]), tuple(back))], set()
    def step(pc, T):
        """value set after the instruction at pc, uses noted"""
        w = u16(pc); o, n, m, l = w >> 12, (w >> 8) & 15, (w >> 4) & 15, w & 15
        def kind(T):
            if o == 6 and m in T: return 'U' if l in (12, 13) else 'S' if l in (14, 15) else None
            if o == 3 and (n in T or m in T): return {2: 'U', 6: 'U', 3: 'S', 7: 'S', 5: 'U', 13: 'S'}.get(l)
            if o == 2 and (n in T or m in T): return {14: 'U', 15: 'S', 7: 'S'}.get(l)
            if o == 0 and l == 7 and (n in T or m in T): return 'S'
            if o == 4 and n in T: return {0x11: 'S', 0x15: 'S', 0x21: 'S', 0x01: 'U', 0x09: 'U', 0x19: 'U', 0x29: 'U'}.get(w & 255)
            if o == 12 and n == 9 and 0 in T and w & 255 == 255: return 'U'
            if o == 8 and n == 8 and 0 in T and w & 128: return 'S'
            if w & 0xF0FF == 0xF02D and 'fpul' in T: return 'S'
        raw, der = {x for x in T if x in REG}, {x - 100 if x != 'fpul2' else 'fpul' for x in T if x not in REG}
        k = kind(raw)
        if k: hit.add((k, pc))
        elif kind(der) == 'S': hit.add(('S', pc))                       # a sum made without extu and then used as a 32-bit number
        ar = o == 3 and l in (8, 12, 10, 14) and (n in raw | der or m in raw | der) or o == 7 and n in raw | der or o == 6 and l in (10, 11) and m in raw | der
        if ar and (n in raw or m in raw): hit.add(('A', pc))
        def move(X):
            if w & 0xF0FF == 0x405A: return X - {'fpul'} | ({'fpul'} if n in X else set())
            if w & 0xF0FF in (0xF01D, 0xF03D): return X - {'fpul'}
            if o == 6 and l == 3: return X | {n} if m in X else X - {n}
            return X - set(fc.writes(w))
        raw, der = move(raw), move(der) | ({n} if ar else set())
        return raw | {x + 100 if x != 'fpul' else 'fpul2' for x in der}
    while todo and len(done) < lim:
        pc, T, B = todo.pop()
        if not T or (pc, T, B) in done: continue
        done.add((pc, T, B)); w = u16(pc); o = w >> 12
        b = lambda bits: (lambda d: pc + 4 + 2 * (d - (1 << bits) if d >> (bits - 1) else d))(w & ((1 << bits) - 1))
        if w in (0x000B, 0x002B):
            z = {x for x in step(pc + 2, T) if x in (0, 100)}
            if z and w == 0x0B:
                if B: todo.append((B[-1], frozenset(z), B[:-1]))
                elif 0 in z: hit.add(('R', pc))
            continue
        if o == 10: todo.append((b(12), frozenset(step(pc + 2, T)), B)); continue
        if o == 11 or w & 0xF0FF == 0x400B or w & 0xF0FF == 0x0003:
            T = step(pc + 2, T); arg, t = {x for x in T if x in (4, 5, 6, 7, 104, 105, 106, 107)}, CALLS.get(pc)
            if arg and t and len(B) < 4: todo.append((t, frozenset(arg), B + (pc + 4,)))
            elif arg: hit.add(('P', pc))
            todo.append((pc + 4, frozenset(x for x in T if x not in ('fpul', 'fpul2') and x % 100 > 7), B)); continue
        if w & 0xF0FF in (0x402B, 0x0023): continue
        if w >> 8 in (0x89, 0x8B): todo += [(b(8), T, B), (pc + 2, T, B)]; continue
        if w >> 8 in (0x8D, 0x8F): T = frozenset(step(pc + 2, T)); todo += [(b(8), T, B), (pc + 4, T, B)]; continue
        todo.append((pc + 2, frozenset(step(pc, T)), B))
    return {x for x in hit if not any(lo <= x[1] < hi for lo, hi in NEUTRAL)}


def calls(e):
    """{call instruction: routine} of routine e, and its loads with a known address"""
    out = {}
    for (pc, _), s in fc.reg_states(C, e).items():
        w = u16(pc)
        t = fc.single(s[(w >> 8) & 15]) if w & 0xF0FF == 0x400B else pc + 4 + ((w & 0xFFF) - (0x1000 if w & 0x800 else 0)) * 2 if w >> 12 == 11 else None
        if t and t < 0xC0000: out[pc] = t
    return out, [(a, z, pc, ()) for a, z, k, pc in RW.static(e)[1] if k == 'R' and z < 4]


def seen(job):
    """loads and stores of routine e on random states: {(cell, size, pc, return addresses)}, {cell: {pc of a store of a negative number}}"""
    e, regs, seeds = job
    rd, neg, st = set(), {}, []
    ok = lambda a: 0xFFFF0000 + RW.LO <= a < 0xFFFF0000 + RW.HI and a < RW.TP.STACK
    class W(RW.TP.P):
        def read(s, a, n):
            a &= 0xFFFFFFFF
            if n < 3 and ok(a) and s.pc < 0xC0000 and u16(s.pc) >> 12 in (0, 5, 6, 8, 12): rd.add((a & 0xFFFF, n, s.pc, tuple(st[-4:])))
            return super().read(a, n)
        def write(s, a, n, v):
            a &= 0xFFFFFFFF
            if n < 3 and ok(a):
                w = u16(s.pc); x = s.R[0 if w >> 12 in (8, 12) else (w >> 4) & 15] & 0xFFFFFFFF
                if w >> 12 in (0, 2, 8, 12) and x >= 2 ** 32 - (1 << 8 * n - 1): neg.setdefault(a & 0xFFFF, set()).add((s.pc, x - 2 ** 32))
            super().write(a, n, v)
    for seed in range(seeds):
        for rg in regs or [None]:
            m = W(C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(seed, e); r = random.Random(seed); st.clear()
            for i in range(4):
                p = rg[i] if rg else None
                m.R[4 + i] = p if p is not None else r.choice((0, 0, 1, 1, 2, 3, 7, 100)); m.FR[4 + i] = RW.TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
            m.R[15], m.pr, m.pc = RW.EM.STACK_TOP, RW.EM.RETURN_MAGIC, e; n = 0
            try:
                while m.pc != RW.EM.RETURN_MAGIC and n < 3000:
                    n += 1
                    if m.pc in RW.TP.OKCHK or m.pc in RW.TP.STUB0: m.R[0], m.pc = 0, m.pr
                    else:
                        w = u16(m.pc) if m.pc < 0xC0000 else 0
                        if w & 0xF0FF == 0x400B or w >> 12 == 11: st.append(m.pc + 4)
                        m.step()
                    if st and m.pc == st[-1]: st.pop()
            except (RW.EM.EmuError, ZeroDivisionError, OverflowError, ValueError, IndexError): pass
    return rd, neg


def init(c): CALLS.update(c)
def kinds(k): return k, follow(*k)


def uses(workers=10, seeds=6):
    """{cell: {size, loads, U, S, A, P, R: sets of pc}}, {cell: {(pc, value)} negative numbers stored}"""
    cells, neg, load, want = {}, collections.defaultdict(set), set(), collections.defaultdict(set)
    with Pool(workers) as p:
        for c, l in p.imap_unordered(calls, RW.ENTRY, chunksize=20): CALLS.update(c); load |= set(l)
        for e, out, args in p.imap_unordered(RW.static, RW.ENTRY, chunksize=20):
            for x in args:
                if x[0] == 'to' and any(q is not None and q >= 0xFFFF0000 for q in x[2]): want[x[1]].add(x[2])
        jobs = [(e, sorted(want.get(e, ()), key=str)[:60], 2 if want.get(e) else seeds) for e in RW.ENTRY]
        for rd, ng in p.imap_unordered(seen, jobs, chunksize=8):
            load |= rd
            for a, v in ng.items(): neg[a] |= v
    with Pool(workers, init, (CALLS,)) as p: F = dict(p.imap_unordered(kinds, {(pc, b) for _, _, pc, b in load}, chunksize=200))
    for a, z, pc, b in load:
        c = cells.setdefault(a, collections.defaultdict(set)); c['size'].add(z); c['loads'].add(pc)
        for k, q in F[pc, b]: c[k].add(q)
    return cells, neg


SIGNED = {0x8D14: 'target less measured plate', 0x8D16: 'plate looked ahead', 0x8D18: 'plate filter', 0x8D1A: 'plate filter, one pass before', 0x8D1C: 'motor error',
          0x8D28: 'P part', 0x8D2A: 'error for the integrator', 0x8D2C: 'target change', 0x8D30: 'extra duty for a new target', 0x8D32: 'integral plus kick',
          0x8D34: 'I part', 0x8D36: 'friction offset, always 0', 0x8D38: 'sum of the parts', 0x8D3A: 'motor command', 0x8D48: 'integrator', 0x8D56: 'target change, last pass',
          0x5E7E: 'byte 6 of received frame 0x420', 0x8F08: 'extra fuel asked by a scan tool, %'}
NOT = {0x8D1E: 'gain', 0x8D20: 'gain', 0x8D22: 'gain', 0x8D24: 'gain', 0x8D26: 'gain', 0x8D44: 'gain', 0x8D2E: 'size, sign is set later',
       0x4220: 'timer step: the 16-bit difference is cut to 16 bits again', 0x4230: 'timer step', 0x4324: 'timer count',
       0x5BD0: 'spare timer', 0x5BD2: 'spare timer', 0x5BD4: 'spare timer', 0x5BD6: 'spare timer', 0xB2F7: 'first address byte of a log request, tested for FF'}
KEPT = (0x30E4, 0x30E8, 0x30EC, 0x30F0, 0x30F4, 0x30F8, 0x30FC, 0x3100, 0x3114, 0x3118, 0x311C, 0x3120, 0x3124, 0x3128, 0x312C, 0x3130)      # kept cam sums and limits (item 140): only ever copied


def listed():
    """RAM addresses of every channel in logs/logcfg*.txt and in the car-log list"""
    import glob, re, car_log_groups as K
    o = {int(x, 16) for f in glob.glob(os.path.join(RW.R_, 'logs', 'logcfg*.txt')) for x in re.findall(r'(?m)^paramid\s*=\s*0xFF([0-9A-Fa-f]{4})\b', open(f).read())}
    return o | {r[0] for g in K.G for r in g[3]} | {r[1] for r in K.PARKED}


def kept_limits(total, limit):
    """what the cam monitor keeps for a negative error sum: 0x090CAE..0x090D16 with r13 on a made-up list of pointers"""
    import struct
    m = RW.TP.P(C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(1, 0x090CAE); S = 0xFFFF9A00; bit = lambda x: struct.unpack('>I', struct.pack('>f', x))[0]
    for off, to in ((20, 0xFFFF9B00), (28, 0xFFFF9B04), (52, 0xFFFF30EC), (60, 0xFFFF30FC), (68, 0xFFFF9B08)): m.write(S + off, 4, to)
    m.write(0xFFFF9B00, 4, bit(total)); m.write(0xFFFF9B04, 4, bit(limit)); m.R[13], m.R[15], m.pc = S, RW.EM.STACK_TOP - 64, 0x090CAE
    while m.pc != 0x090D16:
        if m.pc in (0x317C, 0x3190): m.pc = m.pr               # interrupt mask on and off
        else: m.step()
    return m.read(0xFFFF30EC, 2), m.read(0xFFFF30FC, 2)


if __name__ == '__main__':
    U, NEG = uses()
    if len(sys.argv) > 1:                       # look at single cells
        for x in sys.argv[1:]:
            a = int(x[-4:], 16); c = U.get(a, {}); print(f'{a:04X}', {k: [f'{q:06X}' for q in sorted(v)][:6] for k, v in c.items() if k != 'size'}, sorted(NEG.get(a, ()))[:4])
        sys.exit()
    OK = []
    def report(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)
    got = {a for a, c in U.items() if c['S']}; n = collections.Counter('unsigned' if c['U'] else 'signed' if c['S'] else 'no word on it' for c in U.values())
    report('S1', got == set(SIGNED) | set(NOT), f'{len(U)} byte and 16-bit cells with a load: {dict(n)}; {len(got)} with a signed use, as listed here; new or gone: {[f"{a:04X}" for a in got ^ (set(SIGNED) | set(NOT))]}')
    w = sorted(a for a in SIGNED if NEG.get(a))
    report('S2', len(w) >= 8, f'{len(w)} of the {len(SIGNED)} were seen taking a number below 0 on random states: {[f"{a:04X}" for a in w]}')
    k = kept_limits(-1000., -5300.)
    report('S3', k == (65536 - 2000, 65536 - 10600), f'kept cam sum and limit for -1000 and -5300 (item 140: kept doubled): {k}, signed {tuple(v - 65536 for v in k)}')
    bad = listed() & (set(SIGNED) | set(KEPT))
    report('S4', not bad, f'{len(listed())} RAM channels of the log lists, signed ones among them: {[f"{a:04X}" for a in bad]}')
    L = {int(r['address'], 16) & 0xFFFF: r for r in json.load(open(os.path.join(RW.R_, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'ram'}
    miss = [f'{a:04X}' for a in (*SIGNED, *KEPT) if L[a]['comment'][:2] not in ('s8', 's1')]
    report('S5', not miss, f'labels that say s8 or s16: {len(SIGNED) + len(KEPT) - len(miss)} of {len(SIGNED) + len(KEPT)}; missing {miss}')
    print('ALL PASS' if all(OK) else 'FAILED', len(OK)); sys.exit(not all(OK))
