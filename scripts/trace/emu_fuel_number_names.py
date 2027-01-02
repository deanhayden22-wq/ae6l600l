#!/usr/bin/env python3
"""Checks the labels of the single numbers of the calibration area (corrections items 865 to 871), one area of the code at a time.

Two checks on the emulator, with random RAM:
  A  a plain comparison: at the compare instruction one register holds the number and the other one the cell the label names (emu_constants.py);
  B  any other use, and comparisons A did not reach: the same run is done twice, once with the number changed.  It acts when a RAM cell or the
     answer of the routine comes out different.  A number that made no difference is reported, not called dead: the runs may have missed its path.

    python3 scripts/trace/emu_fuel_number_names.py [AREA]        AREA: a name of AREAS, default fuel"""
import functools, json, os, random, re, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping'), 'scripts/trace', 'scripts', 'scripts/mapping']
import emu_constants as EC, table_probe as TP, constant_uses as CU, sh2e_emu as E, emu_requested_torque as T
AREAS = {p[0]: p[2:] for p in CU.PAGES}
AREAS.setdefault('self-tests', (0x66000, 0xA9000, ()))
COLLECT, ROWS, DEF = (functools.lru_cache(None)(f) for f in (CU.collect, CU.rows, CU.defined)); CU.collect, CU.rows, CU.defined = COLLECT, ROWS, DEF
MORE = [(0, 0x11000, ()), (0xA9000, 0xC0000, ())]             # drivers and the shared library


class Q(TP.P):
    swap = None
    def read(s, a, n):
        if 0xC0000 <= a < 0xE0000:
            s.used.add(a)
            if s.swap and a == s.swap[0]: return s.swap[1] & ((1 << 8 * n) - 1)
        return super().read(a, n)


CALF = {}
def FNS():
    c = json.load(open('disassembly/maps/function_census.json'))['functions']; return c if isinstance(c, list) else list(c.values())


def run(fn, sd, swap=None, force=None):
    e = Q(TP.C); e.init[:] = b'\x01' * len(e.init); e.out = {}; e.used = set(); e.setup(sd, fn); e.swap = swap; e.force = force or {}; CALF[fn] = e.own_cal; pcs = set()
    r = random.Random(sd)
    for i in range(4, 8): e.R[i] = r.choice((0, 0, 1, 1, 2, 3)); e.FR[i] = T.f2b(2.0 ** r.randint(-3, 11))
    for i in range(8, 15): e.R[i] = 0
    e.R[15], e.pr, e.pc = E.STACK_TOP, E.RETURN_MAGIC, fn; n = 0
    try:
        while e.pc != E.RETURN_MAGIC and n < 9000:
            n += 1; pcs.add(e.pc)
            if e.pc in TP.OKCHK or e.pc in TP.STUB0: e.R[0] = 0; e.pc = e.pr; continue
            e.step()
    except (E.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    run.n += n
    if not swap: run.pcs = pcs; run.cells[sd, tuple(sorted(e.force.items()))] = [(a, n_) for a, n_ in e.cache if a < 0xFFFFBE00]
    return e.used, {**{a: v for a, v in e.writes.items() if a < 0xFFFFBE00}, 'r0': e.R[0] if e.pc == E.RETURN_MAGIC else None, 'f0': e.FR[0] if e.pc == E.RETURN_MAGIC else None}


run.cells, run.n = {}, 0


def others(k, sz):
    if sz == 'f':
        v = CU.F32(k); return [T.f2b(x) for x in (1e7, -1e7, v * 1.2 + .01)]
    m = (1 << 8 * int(sz)) - 1; v = CU.U(k, int(sz)); return [x for x in dict.fromkeys((0, m, v ^ 1)) if x != v]


def act(a):
    """inputs that reach a number or an instruction not seen before are kept and varied further"""
    own, fn, ks, tries = a; got, pool, seen, r = {}, [(1, {}), (2, {}), (3, {}), (5, {})], set(), random.Random(fn); dry = 0
    sizes = dict(ks); run.cells.clear()
    for f in (own, fn): TP.P(TP.C).setup(1, f)
    keep = TP.CALS[fn]; run.n = 0
    if own != fn: TP.CALS[fn] = keep + 2 * TP.CALS[own]                  # so that inputs near the routine's own numbers come up
    for t in range(tries):
        if len(got) == len(ks) or dry > 160 or run.n > 700000: break
        sd, force = pool[t] if t < 4 else r.choice(pool[-6:] if r.random() < .6 else pool); force = dict(force)
        if t >= 4:
            cells = run.cells.get((sd, tuple(sorted(force.items()))))
            if not cells: continue
            for q, n in r.sample(cells, min(len(cells), r.choice((1, 1, 2, 3)))):
                c = r.choice(CALF.get(fn) or [0xC0000])
                if n == 4: force[q] = T.f2b(r.choice((0., 1., -1., 1e6, -1e6, 80., 2000., CU.F32(c & ~3) * .99 if abs(CU.F32(c & ~3)) < 1e8 else 0., CU.F32(c & ~3) * 1.01 + .001 if abs(CU.F32(c & ~3)) < 1e8 else 0.)))
                elif n == 2: force[q] = r.choice((0, 1, 65535, CU.U(c & ~1, 2), CU.U(c & ~1, 2) + 1 & 65535))
                else: force[q] = r.choice((0, 0, 1, 1, 1, 2, 255, CU.U(c, 1)))
        u, b = run(fn, sd, force=force); new = run.pcs - seen; dry += 1
        if new or t < 4: seen |= new; pool.append((sd, force)); dry = 0
        for k in u:
            if k in got or k not in sizes: continue
            for v in others(k, sizes[k]):
                c = run(fn, sd, (k, v), force)[1]
                d = sorted({x & ~1 if isinstance(x, int) else x for x in set(b) | set(c) if b.get(x) != c.get(x)}, key=str)
                if d: got[k] = [f'{x & 0xFFFF:04X}' if isinstance(x, int) else x for x in d][:6]; break
    TP.CALS[fn] = keep; return got


# the code picks one of two limits through a pointer; constant_uses.py lists only the first (0x0C4970, used when 0x0582AC returns 2)
OTHER = {0x8419A: 0xC4974, 0x842F0: 0xC4974}


def measure(areas, seeds=260, procs=5):
    """{number: 'compared' | [cells that changed]} and the count of wrong comparisons"""
    from multiprocessing import Pool
    res, wrong, todo = {}, {}, {}
    for lo, hi, skip in areas:
        p, g, b = EC.check(lo, hi, skip, 90)
        for pc in g: res[p[pc][1]] = 'compared'
        wrong.update({pc: (p[pc], b[pc]) for pc in b if pc not in g and not (pc in OTHER and int(b[pc][1], 16) == CU.U(OTHER[pc], 2))})
        D = CU.defined()
        for k, uses in CU.collect(lo, hi, skip).items():
            if k in res or k in D: continue
            for (fn, pc, kind), t in uses.items():
                m = re.findall(rf'<{k:06X}(\w)>', t)
                if m: todo.setdefault(fn, {})[k] = m[-1]
    up = {int(f['entry'], 16): [int(c, 16) for c in f['callers']] for f in FNS()}
    with Pool(procs) as q:
        for level in range(2):                       # the routine itself, then its callers (they hand over pointers)
            jobs = []
            for f, v in todo.items():
                left = [(k, z) for k, z in v.items() if k not in res]; top = [f]
                for _ in range(level): top = [c for t in top for c in up.get(t, [])][:2]
                if left: jobs += [(f, t, left, seeds) for t in dict.fromkeys(top)]
            for got in q.imap_unordered(act, jobs, chunksize=1):
                for k, v in got.items(): res.setdefault(k, v)
    return res, wrong


def main(area, areas=None):
    areas = areas or [AREAS[area]]; J = json.load(open('disassembly/maps/decoded_labels.json'))['records']
    lab = {int(r['address'], 16): r for r in J if int(r['address'], 16) < 0x100000}
    ks = [r[0] for lo, hi, s in areas for r in CU.rows(lo, hi, s)]; ks = list(dict.fromkeys(ks)); res, wrong = measure(areas); ok = True
    def rep(n, good, t):
        nonlocal ok; ok &= good; print('PASS' if good else 'FAIL', '', n, '', t, flush=True)
    c = sum(res.get(k) == 'compared' for k in ks); m = sum(isinstance(res.get(k), list) for k in ks)
    rep('A1', not wrong, f'{c} of {len(ks)} numbers seen in a comparison with the cell the text names, {len(wrong)} wrong {list(wrong.items())[:3]}')
    rep('B1', c + m > .6 * len(ks), f'{m} more change a RAM cell or the answer of their routine when the number is changed; {len(ks) - c - m} made no difference in these runs')
    d = [r for lo, hi, s in areas for r in CU.rows(lo, hi, s) if r[2] != r[3]]
    rep('C1', True, f'{len(d)} differ between stock and 20.19c: {[hex(r[0]) for r in d][:12]}')
    if all(k in lab for k in ks):
        here = lambda k: any(lo <= int(f, 16) < hi and not any(x <= int(f, 16) < y for x, y in sk) for f in re.findall(r' in 0x(\w{6})', lab[k]['comment']) for lo, hi, sk in areas)   # a number read in two areas is checked where its label saw it
        e = [hex(k) for k in ks if here(k) and (res.get(k) == 'compared') < ('Seen in a comparison' in lab[k]['comment'])]
        rep('D1', not e, f'every label that says "seen in a comparison" was seen there again {e[:5]}')
    print(f'\n{len(ks)} numbers.', 'ALL PASS' if ok else 'FAILED'); return res, ks, ok


if __name__ == '__main__':
    a = sys.argv[1] if len(sys.argv) > 1 else 'fuel'; r = main(a); sys.exit(not r[2])
