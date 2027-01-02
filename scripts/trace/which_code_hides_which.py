#!/usr/bin/env python3
"""Row 571: stored code -> tests that wait.  Joins three things, all from ROM bytes:
  list m -> codes in it            code_hides_test.lists
  list m -> functions that ask     r4 at every call of 0x0582D2 / 0x0A6728 (function_census.reg_states)
  asker  -> codes it can report    r4 at every call of 0x09ED90, reached from the asker through calls or through a flag it writes
GBR of a function that does not load it is taken from its callers.   which_code_hides_which.py [--chains]
Gates that write their flag through a pointer are not followed by that pass.  For them (BYHAND) the flag is MEASURED: the gate is run
twice on the same 3000 random states, answer 0 and answer 1, and the named flag must differ; flag -> code is read from the item named.
Writes docs/which-code-hides-which.md (--check only compares it)."""
import collections, inspect, json, os, random, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); R0 = os.path.join(H, '..', '..')
sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import code_hides_test as CH, function_census as fc, ram_writers as RW
C = RW.C; ROM = CH.R['20.19e']
FN = {int(f['entry'], 16): f for f in RW.FUN}
NAME = {int(q['address'], 16): q.get('name') for q in json.load(open(os.path.join(R0, 'disassembly/maps/decoded_labels.json')))['records']}
ASK, SET = (0x582D2, 0xA6728), 0x9ED90
callee = {e: {int(x, 16) for x in f['callees']} for e, f in FN.items()}
caller = collections.defaultdict(set)
for e, s in callee.items():
    for x in s: caller[x].add(e)
GOWN = {e: int(f['gbr'][0], 16) for e, f in FN.items() if len(f['gbr']) == 1}


def gbr_of(e, seen=()):
    if e in GOWN: return GOWN[e]
    if FN[e]['gbr'] or e in seen or len(seen) > 4: return None
    s = {gbr_of(c, seen + (e,)) for c in caller[e]}
    return next(iter(s)) if len(s) == 1 else None


src = inspect.getsource(RW.static).replace('if len(gb) == 1 else None', 'if len(gb) == 1 else gbr_of(e)')
assert 'gbr_of(e)' in src
ns = dict(vars(RW), gbr_of=gbr_of); exec(src, ns); static = ns['static']


def one(e):
    st, asks, sets, lost = fc.reg_states(C, e), set(), set(), 0
    for (pc, _) in list(st):
        w = fc.u16(C, pc); t = ()
        if w & 0xF0FF in (0x400B, 0x402B): t = st[(pc, _)][(w >> 8) & 15] or ()
        elif w >> 12 in (0xA, 0xB): t = (pc + 4 + 2 * ((w & 0xFFF) - (0x1000 if w & 0x800 else 0)),)
        for x in t:
            if x not in ASK and x != SET: continue
            a = fc.call_args(C, st, pc); v = a[4] if a else None
            if v is None: lost += 1
            elif x == SET: sets |= set(v)
            else: asks |= set(v)
    out = static(e)[1]
    return e, asks, sets, lost, {c for c, z, k, p in out if k == 'R'}, {c for c, z, k, p in out if k == 'W'}


def scan():
    with Pool(8) as p: return {r[0]: r[1:] for r in p.map(one, sorted(FN), chunksize=20)}


READY = {0x0A7B32, 0x0A76A2}     # the readiness byte of the scan tool: no test


def chains(D, g, hops=3, wide=8):
    """{record: path} reachable from gate g: reporter called by g, caller of g that reports, or reader of a flag on the way"""
    rd = collections.defaultdict(set)
    for e, q in D.items():
        for c in q[3]: rd[c].add(e)
    got = {}; todo = [(g, ())]; seen = {g}
    for hop in range(hops + 1):
        nxt = []
        for e, path in todo:
            for x in D[e][1]: got.setdefault(x, path + (e,))
            for c in callee[e]:
                if c in D and c not in ASK:
                    for x in D[c][1]: got.setdefault(x, path + (e, c))
            for c in D[e][4]:
                if len(rd[c]) <= wide:
                    for q in rd[c]:
                        if q not in seen: seen.add(q); nxt.append((q, path + (e, '[%04X]' % c)))
        todo = nxt
    return got


# gate -> (flag that must move, or None when no state of the run got that far; codes behind it; item that traced flag -> code)
BYHAND = {
    0x073A74: (None, 'P0420', 345), 0x077774: (None, 'misfire', 323), 0x071B58: (0x97BA, 'P0171 P0172', 328), 0x08C442: (0xA822, 'P2096 P2097', 363),
    0x06665E: (None, 'P2195 P2196', 312), 0x067D18: (None, 'P014C P014D P015A P015B', 260), 0x0693EC: (None, 'P014C P014D P015A P015B', 254),
    0x06B4CE: (0x9540, 'P0030', 305), 0x081038: (0xA3F2, 'P0140', 1144), 0x08138A: (0xA3F3, 'P0140', 1144),
    0x082CF4: (0xA495, 'P013A', 329), 0x083ADC: (0xA4D6, 'P013B', 329), 0x08447A: (0xA50C, 'P013E', 329), 0x084AC2: (None, 'P013F', 329),
    0x090966: (0xAC05, 'P0011 P0021', 204), 0x08DE94: (0xA888, 'P2004 P2005 P2006 P2007', 348)}
# lists that guard one code of a function that asks for two.  The stored answer is tested right before that code's report: 06D30A / 06D31A,
# 06D35A / 06D36A and the same in 06D3A8 and 06D4C0; each list leaves out exactly its own code.
ONE = {92: 'PC073', 93: 'PC122', 94: 'PC416', 95: 'PC101', 96: 'PC402', 97: 'PC140', 98: 'PC422'}
AUTOMATIC = {59}     # 08006E..080084: list 60 with a manual gearbox, 59 with an automatic


def once(g, seed, ans):
    TP, EM = RW.TP, RW.EM; m = TP.P(C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(seed, g); r = random.Random(seed)
    for i in range(4): m.R[4 + i] = r.choice((0, 1, 2, 3)); m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
    b = gbr_of(g)
    if b: m.gbr = b | 0xFFFF0000
    m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, g; n = 0
    try:
        while m.pc != EM.RETURN_MAGIC and n < 4000:
            n += 1
            if m.pc in ASK: m.R[0], m.pc = ans, m.pr
            else: m.step()
    except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): return None
    return m.out


def moved(job):
    g, flag, lo, hi = job; n = 0
    for s in range(lo, hi):
        a, b = once(g, s, 0), once(g, s, 1)
        if a is not None and b is not None and a.get(0xFFFF0000 | flag) != b.get(0xFFFF0000 | flag): n += 1
    return g, n


def measure():
    got = collections.Counter()
    with Pool(8) as p:
        for g, n in p.imap_unordered(moved, [(g, f, i, i + 250) for g, (f, _, _) in BYHAND.items() if f for i in range(0, 3000, 250)]): got[g] += n
    return got


def page(tests, L):
    """tests: list -> codes that wait"""
    on = {x: ROM[0x9A770 + x] == 1 for x in range(195)}; off = {CH.code(ROM, x) for x in range(195) if not on[x]} - {CH.code(ROM, x) for x in range(195) if on[x]}
    hide = collections.defaultdict(set)
    for m, v in L.items():
        for x in v:
            if on[x] and CH.code(ROM, x) != 'P0000': hide[CH.code(ROM, x)] |= {t for t in tests.get(m, ()) if t not in off}
    U = lambda c: 'U' + c[2:].rjust(4, '0') if c.startswith('PC') else c
    g = collections.defaultdict(list)
    for c, t in hide.items(): g[tuple(sorted(map(U, t)))].append(U(c))
    alltests = {U(t) for m in tests for t in tests[m] if t not in off and L[m]}
    o = ['# Which stored code keeps which test quiet', '', 'Made by `scripts/trace/which_code_hides_which.py` from the ROM bytes (corrections item 1601). The lists and the on/off switches are the same in 20.19e, f and g.', '',
         'While a code of the left column is stored, the tests in the right column do not run, so their codes cannot come. Repair the stored code, clear, drive, then look again. Codes that the tune switches off are left out on both sides.', '',
         '| Stored code | Tests that wait |', '|---|---|']
    for t, c in sorted(g.items(), key=lambda q: -len(q[0])):
        if t: o.append('| %s | %s |' % (', '.join(sorted(c)), ', '.join(t)))
    o += ['', '**Silences nothing:** ' + ', '.join(sorted(c for t, v in g.items() if not t for c in v)) + '.', '', '## The other way round: why does a code not come?', '', '| Test | Waits while one of these is stored |', '|---|---|']
    for t in sorted(alltests): o.append('| %s | %s |' % (t, ', '.join(sorted(U(c) for c, h in hide.items() if t in set(map(U, h))))))
    every = {U(CH.code(ROM, x)) for x in range(195) if on[x]} - alltests - {'P0000'}
    o += ['', '**Waits for no stored code through these lists:** ' + ', '.join(sorted(every)) + '. A misfire code (P0300 to P0304) is the row "misfire".', '',
          'A test can also wait for other things (coolant, speed, a good sensor reading). This page is only about stored codes.', '']
    return '\n'.join(o)


if __name__ == '__main__':
    D = scan(); L = CH.lists(ROM); bad = 0
    print('calls with an unknown list or record number:', sum(q[2] for q in D.values()))
    asks = collections.defaultdict(set); tests = collections.defaultdict(set)
    for e, q in D.items():
        for m in q[0]: asks[m].add(e)
    n = measure()
    for g, (f, c, i) in BYHAND.items():
        ok = f is None or n[g] > 0; bad += not ok
        print('measured %06X %-28s %s -> %s (item %d)' % (g, NAME.get(g), 'flag not reached in the run, from the item' if f is None else '[%04X] differs in %d of 3000 states%s' % (f, n[g], '' if ok else '  FAIL'), c, i))
    left = []
    for m in sorted(asks):
        if not L[m] or m in AUTOMATIC: continue
        for e in sorted(asks[m] - READY):
            if m in ONE: got = [ONE[m]]; how = 'own code'; bad += ONE[m] in {CH.code(ROM, x) for x in L[m]}
            elif e in BYHAND: got = BYHAND[e][1].split(); how = 'by hand'
            else:
                for hops in range(3):
                    r = chains(D, e, hops)
                    if r: break
                got = list(dict.fromkeys(CH.code(ROM, x) for x in sorted(r))); how = 'hops %d' % hops
            tests[m] |= set(got)
            if not got: left.append((m, e))
            print('%3d %06X %-32s %s: %s' % (m, e, NAME.get(e), how, ' '.join(got) or '-'))
            if '--chains' in sys.argv and how.startswith('hops'):
                for x, p in sorted(r.items()): print('       ', CH.code(ROM, x), ' > '.join(i if isinstance(i, str) else '%06X' % i for i in p))
    print('askers that lead to no code (counters, drive flag):', ', '.join('%06X %s' % (e, NAME.get(e)) for m, e in left))
    print('lists with codes that only the readiness byte asks for:', *[m for m in asks if L[m] and not asks[m] - READY]); print('lists with codes that nothing asks for:', *[m for m in L if L[m] and not asks.get(m)])
    P = os.path.join(R0, 'docs', 'which-code-hides-which.md'); t = page(tests, L)
    if '--check' in sys.argv: same = open(P).read() == t; bad += not same; print('page as on disk:', same)
    else: open(P, 'w').write(t)
    print('FAIL' if bad else 'all checks passed'); sys.exit(bool(bad))
