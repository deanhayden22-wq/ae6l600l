#!/usr/bin/env python3
"""Plan row 574: which RAM cells can take several values in stock but only one in the tune, and what follows from them?

    python3 scripts/trace/flags_never_set.py                    the settled cases, PASS / FAIL (under a minute)
    python3 scripts/trace/flags_never_set.py find [--out F]     the random search, about 5 minutes on 6 processors

Every function that reads a byte of calibration or code the tune changed is run twice on the SAME random states, once as stock, once as the tune
(20.19g).  A cell that gets one value from all its writers in the tune and more than one in stock is held at that value, every function that
loads a held cell is run again, and so on until no new cell turns up.  A random search finds leads; what counts is settled by the cases below it."""
import collections, json, os, random, sys, time
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); R_ = os.path.dirname(os.path.dirname(H))
sys.path[:0] = [H, os.path.join(R_, 'scripts'), os.path.join(R_, 'scripts', 'mapping')]
import ram_writers as RW                                                          # noqa: E402
TP, EM = RW.TP, RW.EM
rd = lambda n: open(os.path.join(R_, 'rom', n), 'rb').read()
STOCK, TUNE = rd('ae5l600l.bin'), rd('AE5L600L 20g rev 20.19g.bin')
DIFF = {i for i in range(len(STOCK)) if STOCK[i] != TUNE[i]}
NAME = {int(r['address'], 16): r['name'] for r in json.load(open(os.path.join(R_, 'disassembly/maps/decoded_labels.json')))['records']}
CAL = {}


class P(TP.P):
    """one state; rom_ = calibration bytes read, val = every value stored per cell"""
    def setup(s, seed, fn=0):
        if fn not in CAL:                                                         # limits of both programs, so both sides of an edit are tried
            q = [int.from_bytes(STOCK[a:a + 4], 'big') for a in range(fn & ~3, (fn & ~3) + 0xA00, 4)]
            CAL[fn] = [x for x in q if 0xC0000 <= x < 0xE0000]
        TP.CALS[fn] = CAL[fn]
        super().setup(seed, fn)

    def read(s, a, n):
        b = a & 0xFFFFFFFF
        if b < 0x100000: s.rom_.update(range(b, b + n))
        elif b < TP.STACK: s.ram_.add(b & 0xFFFF)
        return super().read(a, n)

    def write(s, a, n, v):
        b = a & 0xFFFFFFFF
        if 0xFFFF2000 <= b < 0xFFFFBF00 and b < TP.STACK: s.val.setdefault((b & 0xFFFF, n), set()).add(v & ((1 << 8 * n) - 1))
        super().write(a, n, v)


def one(img, e, seed, rg, force, steps=3000):
    m = P(img); m.init[:] = b'\x01' * len(m.init); m.out, m.rom_, m.ram_, m.val = {}, set(), set(), {}
    m.setup(seed, e); m.force = force; r = random.Random(seed)
    for i in range(4):
        p = rg[i] if rg else None
        m.R[4 + i] = p if p is not None else r.choice((0, 0, 1, 1, 2, 3, 7, 100))
        m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
    m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, e
    n = 0
    try:
        while m.pc != EM.RETURN_MAGIC and n < steps:
            n += 1
            if m.pc in TP.OKCHK or m.pc in TP.STUB0: m.R[0], m.pc = 0, m.pr; continue
            m.step()
    except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return m


def touch(job):
    e, rgs, seeds = job; rom, ram = set(), set()
    for s in range(seeds):
        for rg in rgs or [None]:
            m = one(STOCK, e, s, rg, {}); rom |= m.rom_; ram |= m.ram_
    return e, sorted(rom & DIFF) if len(rom) < 5000 else [], sorted(ram)


def pair(job):
    """values per cell, [stock, tune], at most 6 kept"""
    e, rgs, seeds, held = job; v = [{}, {}]
    for s in range(seeds):
        for rg in rgs or [None]:
            for k, (img, f) in enumerate(((STOCK, {}), (TUNE, held))):
                for c, x in one(img, e, s, rg, f).val.items():
                    g = v[k].setdefault(c, set())
                    if len(g) < 6: g |= x
    return e, v


def find(out=None, n=6, seeds=240):
    t0 = time.time(); want = collections.defaultdict(set); wr = collections.defaultdict(set); rdr = collections.defaultdict(set)
    with Pool(n) as p:
        for e, o, args in p.imap_unordered(RW.static, RW.ENTRY, 20):
            for a, z, k, _ in o: (wr if k == 'W' else rdr)[a].add(e)
            for x in args:
                if x[0] == 'to' and any(q is not None and q >= 0xFFFF0000 for q in x[2]): want[x[1]].add(x[2])
        rgs = lambda e: sorted(want.get(e, ()), key=str)[:12]
        T = {}
        for e, c, ram in p.imap_unordered(touch, [(e, rgs(e), 4 if rgs(e) else 16) for e in RW.ENTRY], 8):
            T[e] = c
            for a in ram: rdr[a].add(e)
        todo = {e for e, c in T.items() if c}
        print('%d functions read a changed byte (%.0f s)' % (len(todo), time.time() - t0), flush=True)
        val = collections.defaultdict(dict); held, H_, rnd = {}, {}, 0      # val[cell][function] = [stock values, tune values]
        while todo and rnd < 8:
            # the other writers of every cell concerned are run as well, so "one value" is over all writers
            done = set()
            for lot in (0, 1):
                J = [(e, rgs(e), max(20, seeds // max(1, len(rgs(e)))), held) for e in sorted(todo - done)]
                for e, v in p.imap_unordered(pair, J, 1):
                    for c in {*v[0], *v[1]}: val[c][e] = [v[0].get(c, set()), v[1].get(c, set())]
                done |= todo
                if lot == 0:
                    sus = {c for c, d in val.items() if single(d)}
                    todo = todo | {e for c in sus for e in wr[c[0]] if e not in val[c]}
            new = {c: single(d) for c, d in val.items() if single(d) and c[0] not in H_}
            rnd += 1; print('round %d: %d functions, %d new cells (%.0f s)' % (rnd, len(done), len(new), time.time() - t0), flush=True)
            for c, (tv, sv, es) in sorted(new.items()):
                H_[c[0]] = dict(size=c[1], tune=tv, stock=sv, writers=['%06X' % e for e in es], round=rnd); held = {**held, 0xFFFF0000 | c[0]: tv}
                print('  r%d [%04X] %d B %-40s tune %X, stock %s | %s | read by %d' % (rnd, c[0], c[1], NAME.get(0xFFFF0000 | c[0], '-')[:40], tv, ','.join('%X' % x for x in sv[:4]),
                      ' '.join('%06X %s' % (e, NAME.get(e, '-')[:28]) for e in es[:2]), len(rdr[c[0]])), flush=True)
            todo = {e for c in new for e in rdr[c[0]]}
    if out: json.dump({'%04X' % a: v | {'readers': ['%06X' % e for e in sorted(rdr[a])]} for a, v in H_.items()}, open(out, 'w'), indent=1)


def single(d):
    s, t = set().union(*(x[0] for x in d.values())), set().union(*(x[1] for x in d.values()))
    return (next(iter(t)), sorted(s), sorted(d)) if len(t) == 1 and len(s - t) else None


def stuck(job):
    """item 312's run of the stuck front sensor test, rear target 0.70 V, trim edges -0.02 / +0.02"""
    import emu_front_sensor_stuck_test as F
    lam, trim, rear = job
    return job, (F.run(n=160, lam=lam, rear=rear, trim=trim) or ('-',))[0]


def moved(job):
    """does a fault byte at 1 change what this function stores?"""
    byte, e, seeds = job; n = collections.Counter(); k = 0
    for s in seeds:
        a, b = (one(TUNE, e, s, None, {0xFFFF0000 | byte: v}).out for v in (0, 1))
        d = {x & 0xFFFF for x in {*a, *b} if a.get(x) != b.get(x)}; k += bool(d); n.update(d)
    return (byte, e), k, n


def check(n=6):
    bad = []

    def say(k, good, text):
        print(k, 'PASS' if good else 'FAIL', text, flush=True)
        if not good: bad.append(k)
    REAR = (.1, .19, .21, .3, .4, .49, .51, .6, .69, .71)
    J = [(l, t, r) for l, t in ((.8, 0.), (.8, -.0205), (1.2, 0.), (1.2, .0205)) for r in REAR]
    M = [(b, e, range(i, i + 150)) for b, e in ((0x9723, 0x3E2BC), (0x9723, 0x3E352), (0x9723, 0x3E4C4), (0x9723, 0x3E54C), (0x9711, 0x39668), (0x9711, 0x34F94), (0x9720, 0x33460),
                                              (0x9720, 0x25660), (0x9720, 0x415B8), (0x9720, 0x59FB4), (0x9724, 0x272E2)) for i in range(0, 900, 150)]
    with Pool(n) as p:
        q, w = p.map_async(stuck, J, 1), p.map_async(moved, M, 1)
        R = dict(q.get()); W = {}
        for k, c, d in w.get(): x = W.setdefault(k, [0, collections.Counter()]); x[0] += c; x[1] += d
    hit = lambda l, t: [r for r in REAR if R[l, t, r] != '-']
    say('S1', hit(.8, 0.) == [.1, .19, .51, .6, .69] and hit(.8, -.0205) == [r for r in REAR if r < .7], f'front too rich: P2195 comes at rear volts {hit(.8, 0.)} with trim 0 (tune), {hit(.8, -.0205)} with the trim at its edge (stock)')
    say('S2', hit(1.2, 0.) == [.51, .6, .69, .71] and hit(1.2, .0205) == [r for r in REAR if r > .2], f'front too lean: P2196 comes at rear volts {hit(1.2, 0.)} with trim 0 (tune), {hit(1.2, .0205)} with the trim at its edge (stock)')
    F = TP.T; A = 0xFFFF0000; got = {}
    for nm, img in (('stock', STOCK), ('tune', TUNE)):
        for err in (10., 50., 150., 300.):
            f = {A | a: F.f2b(v) for a, v in ((0x6624, 3500.), (0x6364, 25.), (0x5C98, 40.), (0x5CA4, 775.), (0x5CA0, err), (0x5CC4, 80.), (0x5CB0, 0.))}
            m = one(img, 0x13B98, 1, None, f); got.setdefault(nm, []).append(round(F.b2f(m.out[A | 0x5D10][1]), 3))
    say('B1', all(x > 0 for x in got['tune'][:3]) and got['tune'][3] == 0 and min(got['stock']) > 0, f'boost correction step up [5D10] at 10 / 50 / 150 / 300 mmHg under target: {got} (not held)')
    for (b, e), (c, d) in sorted(W.items()):
        print('     [%04X] in %06X %-34s changes its result in %3d of 900 states: %s' % (b, e, NAME.get(e, '-')[:34], c, ' '.join('[%04X]' % x for x, _ in d.most_common(5))))
    say('F1', all(W[0x9720, e][0] for e in (0x33460, 0x25660, 0x415B8, 0x59FB4)) and W[0x9711, 0x39668][0], 'the air pump and rear sensor bytes do steer something')
    say('F2', all({x for x in W[0x9723, e][1]} <= {0x7E58, 0x7E5A, 0x7E5B, 0x7E60, 0x7E61} for e in (0x3E2BC, 0x3E352, 0x3E4C4, 0x3E54C)), 'the tank pressure byte reaches only the parked leak test: outputs [7E58], [7E60] and its own counters [7E5A], [7E5B], [7E61]')
    print('ALL PASS' if not bad else 'FAILED: %s' % bad); sys.exit(bool(bad))


if __name__ == '__main__':
    A = sys.argv[1:]
    if A[:1] == ['find']: find(A[A.index('--out') + 1] if '--out' in A else None)
    else: check()
