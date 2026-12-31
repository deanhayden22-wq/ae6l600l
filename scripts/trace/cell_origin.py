"""Where does the value stored in a RAM cell come from?  Runs the writers on random states (scripts/trace/table_probe.py) and compares the
stored value with everything the run saw: another cell (copy), a table result, a constant, its own old value plus or minus one.
    python3 scripts/trace/cell_origin.py 7990 79F0          every cell in the range
A relation is reported with the share of the stores it explains; it is evidence about the store, not about the meaning."""
import collections, os, random, sys
from multiprocessing import Pool
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import table_probe as TP
import ram_writers as RW
import sh2e_emu as EM

C, T = TP.C, TP.T
RET = {0xBE960: 'max', 0xBE970: 'min', 0xBE56C: 'clamp', 0xBEA40: 'lag', 0xBEAB0: '|a-b|', 0xBE628: 'divide'}


def job(a):
    fn, regs, seeds = a
    rel, tot = collections.defaultdict(collections.Counter), collections.Counter()

    class W(TP.P):
        def write(s, ad, n, v):
            ad &= 0xFFFFFFFF
            if 0xFFFF2000 <= ad < TP.STACK:
                k = (ad & 0xFFFF, n)
                old = s.cache.get((ad, n)) if ad not in s.own else int.from_bytes(bytes(s.own[ad + i] for i in range(n)), 'big')
                tot[k] += 1
                c = rel[k]
                if n == 4 and v & 0x7FFFFFFF:
                    for x in s.tab.get(v, ()):
                        c['table 0x%06X' % x] += 1
                    for x in s.fn.get(v, ()):
                        c[x] += 1
                for x in s.seen.get((v, n), ()) if v & 0x7FFFFFFF else ():
                    c[('copy [%04X]' % x) if x >> 20 != 0 or x > 0x1FFF else x] += 1 if x != ad & 0xFFFF else 0
                if n < 4 and old is not None:
                    c['+1'] += v == old + 1
                    c['-1'] += v == old - 1
                    c['0'] += v == 0
                    c['1'] += v == 1
                if n == 4 and v == 0:
                    c['0'] += 1
                if n == 4:
                    c['const'] += v in s.con
            super().write(ad, n, v)

        def read(s, ad, n):
            v = super().read(ad, n)
            ad &= 0xFFFFFFFF
            if 0xFFFF2000 <= ad < TP.STACK:
                s.seen[v, n].add(ad & 0xFFFF)
            elif 0xC0000 <= ad < 0xE0000 and n == 4:
                s.con.add(v)
            return v
    for seed in (seeds if isinstance(seeds, range) else range(seeds)):
        for rg in regs or [None]:
            m = W(C)
            m.init[:] = b'\1' * len(m.init)
            m.seen, m.tab, m.fn, m.con, m.out = collections.defaultdict(set), collections.defaultdict(set), collections.defaultdict(set), set(), {}
            m.setup(seed, fn)
            r = random.Random(seed)
            for i in range(4):
                p = rg[i] if rg else None
                m.R[4 + i] = p if p is not None else r.choice((0, 0, 1, 1, 2, 3))
                m.FR[4 + i] = T.f2b(2. ** r.randint(-3, 11) * 1.0001)
            m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, fn
            n, wait = 0, []
            try:
                while m.pc != EM.RETURN_MAGIC and n < 4000:
                    n += 1
                    while wait and m.pc == wait[-1][0]:
                        _, what = wait.pop()
                        (m.tab[m.FR[0]].add(what) if isinstance(what, int) else m.fn[m.FR[0]].add(what))
                    if m.pc in TP.LOOK:
                        wait.append((m.pr, m.R[4]))
                    elif m.pc in RET:
                        wait.append((m.pr, RET[m.pc]))
                    if m.pc in TP.OKCHK or m.pc in TP.STUB0:
                        m.R[0], m.pc = 0, m.pr
                        continue
                    m.step()
            except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError):
                pass
    return fn, dict(rel), dict(tot)


def origins(fns, seeds=60, args=None):
    out = collections.defaultdict(list)
    with Pool(8) as p:
        for fn, rel, tot in p.imap_unordered(job, [(f, sorted((args or {}).get(f, ()), key=str)[:24], seeds) for f in fns]):
            for k, n in tot.items():
                out[k].append((fn, n, [(x, round(q / n, 2)) for x, q in rel.get(k, collections.Counter()).most_common(6) if q > .08 * n]))
    return out


if __name__ == '__main__':
    lo, hi = int(sys.argv[1], 16), int(sys.argv[2], 16)
    rd, wr, run = RW.collect()
    fns = {e for a in range(lo, hi) for e, *_ in run.get(a, ())}
    o = origins(sorted(fns))
    for k in sorted(k for k in o if lo <= k[0] < hi):
        for fn, n, r in sorted(o[k]):
            print('[%04X]/%d by %06X %4d: %s' % (*k, fn, n, ', '.join(f'{x} {q}' for x, q in r)))
