#!/usr/bin/env python3
"""Checks the texts of scripts/mapping/constant_uses.py on the emulator: at each comparison the register must hold the number, and the other
register the RAM cell the text names.  Usage: emu_constants.py [LO HI]; without arguments it checks the areas of the docs/constants pages."""
import os, re, sys
sys.path[:0] = ['scripts/trace', 'scripts', 'scripts/mapping']
import table_probe as TP, constant_uses as CU
from sh2e_disasm import decode
import sh2e_emu as E, random
import emu_requested_torque as T

def plan(lo, hi, skip=()):
    """pc -> (constant, size, cell) for comparisons of one plain number with one plain cell"""
    out = {}
    for k, uses in CU.collect(lo, hi, skip).items():
        for (fn, pc, kind), t in uses.items():
            m = re.fullmatch(r'(?:\[(\w{4})\]|<(\w{6})(\w)>) (?:>=|>|=) (?:\[(\w{4})\]|<(\w{6})(\w)>)', t)
            if kind == 'compare' and m and (m[1] or m[4]) and (m[2] or m[5]):
                out[pc] = (fn, k, m[3] or m[6], int(m[1] or m[4], 16), bool(m[1]))
    return out

def job(a):
    fn, pcs, seeds, args = a
    good, bad = {}, {}
    for sd in range(seeds):
        if len(good) == len(pcs): break
        e = TP.P(TP.C); e.init[:] = b'\x01' * len(e.init); e.out = {}; e.setup(sd, fn)
        r = random.Random(sd)
        for i in range(4, 8): e.R[i] = r.choice((0, 0, 1, 1, 2, 3)); e.FR[i] = T.f2b(2.0 ** r.randint(-3, 11))
        for i in range(8, 15): e.R[i] = 0
        for q, t in args.items():            # arguments that every caller fills from the same cell
            if isinstance(t, int): e.R[int(q[1:])] = t; continue
            m = re.fullmatch(r'\[(\w{4})\]', t)
            if m and q[0] == 'f': e.FR[int(q[2:])] = e.read(0xFFFF0000 + int(m[1], 16), 4)
            elif m: e.R[int(q[1:])] = e.read(0xFFFF0000 + int(m[1], 16), 1)
        e.R[15], e.pr, e.pc = E.STACK_TOP, E.RETURN_MAGIC, fn
        n = 0
        try:
            while e.pc != E.RETURN_MAGIC and n < 6000:
                n += 1; pc = e.pc
                if pc in TP.OKCHK or pc in TP.STUB0: e.R[0] = 0; e.pc = e.pr; continue
                if pc in pcs:
                    k, sz, cell, first = pcs[pc]
                    op, _, arg = decode(CU.U(pc, 2), pc)[0].partition(' '); x, y = arg.split(',')
                    val = lambda q: e.FR[int(q[2:])] if q[0] == 'f' else e.R[int(q[1:])]
                    kr, cr = (val(x), val(y)) if first else (val(y), val(x))
                    w = 4 if sz == 'f' else int(sz); mask = (1 << 8 * w) - 1
                    cw = 4 if sz == 'f' else 1 if w == 1 else w
                    # the cell may be a byte compared with a word number: compare the low part that both share
                    want = {e.read(0xFFFF0000 + cell, q) for q in ((4,) if sz == 'f' or cell % 2 == 0 and w == 4 else (1, 2) if cell % 2 == 0 else (1,))}
                    ok = kr & mask == CU.U(k, w) and any(cr & (1 << 8 * q) - 1 in want for q in (1, 2, 4))
                    (good if ok else bad).setdefault(pc, (sd, hex(kr), hex(cr), [hex(z) for z in want]))
                e.step()
        except (E.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return fn, good, bad

def check(lo, hi, skip=(), seeds=60):
    from multiprocessing import Pool
    p = plan(lo, hi, skip); by = {}
    for pc, (fn, *r) in p.items(): by.setdefault(fn, {})[pc] = tuple(r)
    g, b = {}, {}
    with Pool(6) as q:
        for fn, x, y in q.imap_unordered(job, [(f, v, seeds, {r: x.n if x.n is not None else x.t for r, x in CU.SEED.get(f, {}).items()}) for f, v in by.items()]): g.update(x); b.update(y)
    return p, g, b

if __name__ == '__main__':
    AREAS = [p[2:] for p in CU.PAGES]
    a = [int(x, 16) for x in sys.argv[1:3]] or None
    tot = True
    for lo, hi, skip in ([(*a, ())] if a else AREAS):
        p, g, b = check(lo, hi, skip)
        only = {pc: v for pc, v in b.items() if pc not in g}; loop = len(b) - len(only)      # loop: right at first, then the next number of a list
        ok = len(g) > .5 * len(p) and not only
        tot &= ok
        print(f'{lo:06X}..{hi:06X}', 'PASS' if ok else 'FAIL', f'{len(p)} plain comparisons, {len(g)} reached and right, {len(only)} wrong, {loop} right at first and then the next one of a list, {len(p) - len(g) - len(only)} not reached', flush=True)
        for pc, v in list(only.items())[:12]: print('   ', hex(pc), p[pc], v)
    print('ALL PASS' if tot else 'FAIL'); sys.exit(not tot)
