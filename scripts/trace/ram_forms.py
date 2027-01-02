#!/usr/bin/env python3
"""In which form is each RAM cell stored?  Every census function runs on random states (ram_writers.py) and every store is looked at:
   u8, u16      a store of 1 or 2 bytes
   u8 pair      2 bytes, the second the inverse of the first (kept value: read the first byte)
   u16 pair     4 bytes, the last two the inverse of the first two (kept value: read the first two bytes)
   f32          4 bytes from a float register
   long         4 bytes from an integer register: a float copied as it is, or a whole number
Cells that no run wrote take the width of the stores found from the registers, with no word on pairs.
Writes disassembly/maps/ram_cell_forms.json: {cell: [form, 'seen' or 'bytes']}.      python3 scripts/trace/ram_forms.py"""
import collections, json, os, random, re, sys
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ram_writers as RW
import table_probe as TP
import sh2e_emu as EM
C = TP.C
OUT = os.path.join(RW.R_, 'disassembly', 'maps', 'ram_cell_forms.json')

# what a label comment says at its start, and what a form needs there
TYPE = re.compile(r'^(?P<k>kept )?(?P<t>u8|s8|u16|s16|f32|u32|s32|byte|Byte|float|Float)(?P<p> pair, value byte| pairs?\b| with complement| and complement|\+check| kept\b)?(?=[\s:,.;]|$)')
NEED = {'u8': (1, False), 'u16': (2, False), 'u8 pair': (1, True), 'u16 pair': (2, True), 'f32': (4, False), 'long': (4, False)}


def told(comment):
    """(match, width, kept with its inverse) of the type word a comment opens with, or None"""
    m = TYPE.match(comment)
    return m and (m, {'u8': 1, 's8': 1, 'byte': 1, 'u16': 2, 's16': 2}.get(m['t'].lower(), 4), bool(m['k'] or m['p']))


def load():
    return {int(a, 16): v for a, v in json.load(open(OUT)).items()}


def look(job):
    e, regs, seeds = job
    got = {}

    class W(TP.P):
        def write(s, a, n, v):
            a &= 0xFFFFFFFF
            if 0xFFFF0000 + RW.LO <= a < 0xFFFF0000 + RW.HI and a < TP.STACK:
                v &= (1 << 8 * n) - 1; h = 4 * n
                p = n > 1 and (v >> h) ^ (v & (1 << h) - 1) == (1 << h) - 1
                k = {1: 'u8', 2: 'u8 pair' if p else 'u16', 4: 'u16 pair' if p else 'f32' if C[s.pc] >> 4 == 15 else 'long'}[n]
                got.setdefault(a & 0xFFFF, collections.Counter())[k] += 1
            super().write(a, n, v)
    for seed in range(seeds):
        for rg in regs or [None]:
            m = W(C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(seed, e); r = random.Random(seed)
            for i in range(4):
                p = rg[i] if rg else None
                m.R[4 + i] = p if p is not None else r.choice((0, 0, 1, 1, 2, 3, 7, 100)); m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
            m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, e; n = 0
            try:
                while m.pc != EM.RETURN_MAGIC and n < 3000:
                    n += 1
                    if m.pc in TP.OKCHK or m.pc in TP.STUB0: m.R[0], m.pc = 0, m.pr; continue
                    m.step()
            except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return got


def forms(workers=5):
    with Pool(workers) as p:
        want, wid = collections.defaultdict(set), collections.defaultdict(collections.Counter)
        for e, out, args in p.map(RW.static, RW.ENTRY, chunksize=20):
            for a, z, k, pc in out:
                if k == 'W': wid[a][z] += 1
            for x in args:
                if x[0] == 'to' and any(q is not None and q >= 0xFFFF0000 for q in x[2]): want[x[1]].add(x[2])
        seen = collections.defaultdict(collections.Counter)
        for g in p.imap_unordered(look, [(e, sorted(want.get(e, ()), key=str)[:120], 4 if want.get(e) else 12) for e in RW.ENTRY], chunksize=10):
            for a, c in g.items(): seen[a].update(c)
    res = {}
    for a in sorted(set(seen) | set(wid)):
        c = seen.get(a)
        if c:
            t = sum(c.values()); top, n = c.most_common(1)[0]
            pair = [k for k in ('u8 pair', 'u16 pair') if c[k] >= .6 * t]
            res[a] = [pair[0] if pair else 'f32' if c['f32'] and not c['u8'] + c['u16'] else top if n >= .6 * t else 'mixed', 'seen']
        else:
            w = wid[a]; res[a] = [{1: 'u8', 2: '2 bytes', 4: '4 bytes'}[next(iter(w))] if len(w) == 1 else 'mixed', 'bytes']
    return res


if __name__ == '__main__':
    r = forms(); json.dump({f'{a:04X}': v for a, v in r.items()}, open(OUT, 'w'), indent=0); open(OUT, 'a').write('\n')
    print(len(r), 'cells', dict(collections.Counter(' '.join(v) for v in r.values())))
