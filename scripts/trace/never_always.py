#!/usr/bin/env python3
"""Are the notes right where they say "always 0", "always 1", "never written", "never read"?  (plan row 904)

    python3 scripts/trace/never_always.py          # about a minute on 8 processors

1 CELLS.   Every function that writes the cell is run on 800 random states, with the cell itself and the other cells of this list held at
           the value the notes give.  The cell may then only get that value (or a start value, listed).  The list is the proof by
           induction: if every cell has its value before a pass, it has it after the pass.
2 TABLES.  Every function of the ROM is run on random states and every calibration byte it reads is kept; the functions that hold a pointer
           to a table without a read are run again with many more states.  Then the gates named in the notes are held at their value."""
import collections, json, os, random, sys, time
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(R_, 'scripts', 'trace'), os.path.join(R_, 'scripts')]
import ram_writers as RW, defs                                  # noqa: E402
TP, EM, C = RW.TP, RW.EM, RW.C
F1 = 0x3F800000
# cell: (size, value, where the notes say so)
HELD = {0x5BDF: (1, 0, 'item 420'), 0x5D00: (1, 0, 'item 437'), 0x5D03: (1, 0, 'item 437'), 0x5D7A: (1, 0, 'item 420'), 0x5D7D: (1, 0, 'item 420'),
        0x5D7E: (1, 0, 'item 420'), 0x5D80: (1, 0, 'item 420'), 0x5DB5: (1, 0, 'item 120'), 0x5DB6: (1, 0, 'item 120'), 0x5DB7: (1, 0, 'item 120'),
        0x5DB8: (1, 0, 'items 120, 639'), 0x5DBA: (1, 0, 'item 420'), 0x5DE0: (1, 1, 'item 270'), 0x65B1: (1, 1, 'item 136'), 0x65C5: (1, 1, 'item 107'),
        0x69D0: (1, 0, 'item 304'), 0x69D2: (1, 0, 'item 304'), 0x69D5: (1, 1, 'item 304'), 0x69D6: (1, 1, 'item 304'), 0x69E0: (2, 0, 'item 304'),
        0x6A27: (1, 0, 'item 437'), 0x72A3: (1, 0, 'item 402'), 0x73AC: (4, 0, 'item 414'), 0x77F4: (4, 0, 'item 408'), 0x781C: (4, 0, 'item 406'),
        0x7856: (2, 0, 'item 439'), 0x79C6: (1, 0, 'item 437'), 0x7AE4: (4, 0, 'item 232'), 0x7C1C: (4, 0, 'item 232'), 0x7D10: (1, 8, 'item 270'),
        0x7D2C: (1, 8, 'item 242'), 0x7D54: (1, 0, 'item 304'), 0x7DA4: (4, F1, 'item 115'), 0x8068: (4, F1, 'item 243'), 0x80EC: (1, 0, 'item 411'),
        0x8204: (4, 0, 'item 147'), 0x8208: (4, 0, 'item 147'), 0x8200: (4, 0, 'item 147'), 0x8214: (4, 0, 'item 147'), 0x8218: (4, 0, 'item 157'),
        0x822D: (1, 0, 'item 157'), 0x844C: (1, 0, 'item 437'), 0x8C20: (4, 0, 'item 412'), 0x907C: (1, 0, 'item 317'), 0xA56A: (1, 0, 'item 357'),
        0xA8C8: (2, 0, 'item 390'),
        # cells the list above leans on
        0x69A9: (1, 0, 'found here'), 0x69AA: (1, 1, 'item 236'), 0x7AF4: (4, 0, 'item 108'), 0x7B38: (1, 0, 'item 108'), 0x8C41: (1, 0, 'item 412'), 0x844F: (1, 0, 'item 121'), 0x5DD8: (1, 0, 'item 440'), 0x5E96: (1, 0, 'item 440'),
        0x7D11: (1, 0, 'item 270'), 0x7D18: (1, 0, 'item 270'), 0x7D22: (1, 0, 'found here'), 0x7D23: (1, 0, 'found here'), 0x7D24: (4, 0x41000000, 'item 242')}
START = {0x5DBA: 1, 0x8200: 0x80000000}                         # also allowed: a start value that the next pass replaces, and -0.0
GATE = {0xFFFF0000 | k: v[1] for k, v in HELD.items()}


def go(job):
    """run one function; -> (entry, calibration addresses read, {(cell, size): values written})"""
    e, regs, seeds, steps, held = job
    rom, val = set(), {}

    class W(TP.P):
        def read(s, a, n):
            b = a & 0xFFFFFFFF
            if 0xAA000 <= b < 0x100000:
                rom.update(range(b, b + n))
            return super().read(a, n)

        def write(s, a, n, v):
            a &= 0xFFFFFFFF
            if 0xFFFF2000 <= a < 0xFFFFBF00 and a < TP.STACK:
                g = val.setdefault((a & 0xFFFF, n), set())
                if len(g) < 8:
                    g.add(v & ((1 << 8 * n) - 1))
            super().write(a, n, v)
    for seed in seeds if isinstance(seeds, range) else range(seeds):
        for rg in regs or [None]:
            m = W(C); m.init[:] = b'\x01' * len(m.init); m.out = {}; m.setup(seed, e)
            if held:
                m.force = GATE
            r = random.Random(seed)
            for i in range(4):
                p = rg[i] if rg else None
                m.R[4 + i] = p if p is not None else r.choice((0, 0, 1, 1, 2, 3, 7, 100))
                m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
            m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, e
            n = 0
            try:
                while m.pc != EM.RETURN_MAGIC and n < steps:
                    n += 1
                    if m.pc in TP.OKCHK or m.pc in TP.STUB0:
                        m.R[0], m.pc = 0, m.pr
                        continue
                    m.step()
            except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError):
                pass
    return e, rom, val


def setup(p):
    want, writer = collections.defaultdict(set), collections.defaultdict(set)
    for e, out, args in p.map(RW.static, RW.ENTRY, chunksize=20):
        for a, z, k, _ in out:
            if k == 'W' and a in HELD:
                writer[a].add(e)
        for x in args:
            if x[0] == 'to' and any(q is not None and q >= 0xFFFF0000 for q in x[2]):
                want[x[1]].add(x[2])
    return want, writer


def sweep(p, want, held, seeds=16, skip=()):
    jobs = [(e, (g := sorted(want.get(e, ()), key=str))[:60], max(2, seeds // 5) if g else seeds, 3000, held) for e in RW.ENTRY]
    read, wrote = collections.defaultdict(set), collections.defaultdict(set)
    for e, rom, val in p.imap_unordered(go, jobs, chunksize=8):
        if len(rom) < 3000 and not 0xBE000 <= e < 0xBF000:              # not the ROM sum checks, not a lookup helper on a random pointer
            for a in rom:
                read[a].add(e)
        for (a, n) in val:
            wrote[a].add(e)
    return read, wrote


def cells(p):
    FUN = {int(f['entry'], 16): f for f in RW.FUN}
    NAME = {int(r['address'], 16): r['name'] for r in json.load(open(os.path.join(R_, 'disassembly/maps/decoded_labels.json')))['records']}
    want, writer = setup(p)
    _, wrote = sweep(p, want, False)
    for a in HELD:
        writer[a] |= {e for e in wrote.get(a, ()) if FUN[e]['insns'] < 700}
    w = sorted({e for s in writer.values() for e in s})
    got = collections.defaultdict(dict)
    for e, rom, val in p.imap_unordered(go, [(e, sorted(want.get(e, ()), key=str)[:10], 60 if want.get(e) else 600, 2500, True) for e in w]):
        for (a, n), s in val.items():
            if a in HELD:
                got[a].setdefault(n, {})[e] = s
    print('1 CELLS: %d, %d functions write them, each on 600 states' % (len(HELD), len(w)))
    bad = 0
    for a, (n, v, src) in sorted(HELD.items()):
        v2 = {v, START.get(a, v)}
        o = {e: s - v2 for z, d in got[a].items() for e, s in d.items() if s - v2}
        bad += bool(o)
        print('  [%04X] %-4s %-16s %-9s %s' % (a, {F1: '1.0', 0x41000000: '8.0'}.get(v, v), src, '%d writers' % len(writer[a]) if writer[a] else 'no writer',
              'holds' if not o else 'OTHER: ' + '; '.join('%05X %s %s' % (e, NAME.get(e, '?')[:30], sorted(x)[:3]) for e, x in o.items())))
    print('  %d of %d hold' % (len(HELD) - bad, len(HELD)))


def refs(a):
    w, o = a.to_bytes(4, 'big'), []
    i = C.find(w)
    while i >= 0:
        o.append(i)
        i = C.find(w, i + 1)
    return o


def users(a):
    """functions that load the address, its record, or a pointer list that holds either"""
    out = set()
    for q in refs(a):
        for p in [q] + [x for k in range(0, 20, 4) for x in refs(q - k)]:
            for pc in range(max(0, p - 1024) & ~1, p, 2):
                w = RW.fc.u16(C, pc)
                if w >> 12 == 13 and ((pc + 4) & ~3) + (w & 255) * 4 == p:
                    out |= {int(f['entry'], 16) for f in RW.FUN if int(f['entry'], 16) <= pc < int(f['end'], 16)}
    return out


def tables(p):
    D = defs.load()
    T = [t for t in (D.get(n) for n in (D.names() if hasattr(D, 'names') else [t.name for t in D.tables])) if t.address and 0xAA000 <= t.address < 0x100000 and t.byte_length]
    hit = lambda t, R: any(a in R for a in range(t.address, t.address + t.byte_length))
    want, _ = setup(p)
    U = T
    for held in (True,):
        read, _ = sweep(p, want, held)
        U = [t for t in U if not hit(t, read)]
        n0 = len(U)
        US = {t.name: users(t.address) for t in U}
        for seeds in (300, 2600):
            need = sorted({e for t in U for e in US[t.name]})
            if seeds > 300:
                need = [e for e in need]
            r2 = collections.defaultdict(set)
            # the seeds are split into parts so that one long function does not hold up the rest
            for e, rom, val in p.imap_unordered(part, [(e, [], k, k + 100, 6000) for e in need for k in range(0, seeds, 100)]):
                for a in rom:
                    r2[a].add(e)
            U = [t for t in U if not hit(t, r2)]
    print('2 TABLES: %d in the definition; with the cells of part 1 at their value %d are read at once, %d only after more states, %d never:' % (len(T), len(T) - n0, n0 - len(U), len(U)))
    for t in sorted(U, key=lambda t: t.address):
        print('  0x%06X %-62s %s' % (t.address, t.name[:62], ' '.join('%05X' % e for e in sorted(US[t.name])) or 'no function loads it'))


def part(job):
    e, regs, lo, hi, steps = job
    return go((e, regs, range(lo, hi), steps, True))


if __name__ == '__main__':
    t0 = time.time()
    with RW.Pool(8) as p:
        for w in sys.argv[1:] or ('cells', 'tables'):
            {'cells': cells, 'tables': tables}[w](p)
    print('(%.0f s)' % (time.time() - t0), file=sys.stderr)
