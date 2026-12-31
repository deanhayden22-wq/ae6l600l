#!/usr/bin/env python3
"""Names for RAM cells that no trace named: one rule for all, from the stores the ROM makes (item 444).
    python3 scripts/trace/cell_names.py 010000-02E000[,LO-HI...]          print the proposals for cells written in these code ranges
A name says WHO writes the cell and WHAT KIND of value it is, never a physical meaning:
    <source>_copy_XXXX       the stored value follows a named cell when that cell is forced to another value
    <writer>_table_XXXX      a table result            <writer>_lag_XXXX   filtered    <writer>_limit_XXXX  after max / min / clamp
    <writer>_flag_XXXX       0 or 1 only               <writer>_count_XXXX / _timer_XXXX  steps by +1 / -1
    <writer>_clear_XXXX      only ever set to 0        <writer>_out_XXXX   anything else that another function reads
    <writer>_work_XXXX       anything else, used only by its writers
Left out: cells touched by the anti-theft and access-lock code, bytes inside a wider cell that has a name, cells nobody writes."""
import collections, glob, json, os, re, sys
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(R_, 'scripts', 'trace'), os.path.join(R_, 'scripts'), os.path.join(R_, 'scripts', 'mapping')]
from multiprocessing import Pool
import cell_origin, ram_writers as RW, table_probe as TP

LOCK = ((0x4B000, 0x4F400), (0x57A88, 0x57FA0), (0x5CD7C, 0x5CE20), (0x99E64, 0x9A100), (0x261B2, 0x2639B), (0x8F60, 0x982B), (0x8990, 0x8EC7),
        (0x11D64, 0x11E1F), (0x1D7C, 0x1E90), (0x3CB90, 0x3CB91), (0x5E7FA, 0x5E7FB), (0x5DF04, 0x5DF05), (0x3BDF8, 0x3BE70))
LOCKCELL = {0x426B, 0x4276, 0x834E, 0x838B, 0x8D6A, 0x840C, 0x69A8, 0x7CF4, 0x7D48, 0x425F, 0x4254, 0x69AC, 0x33F4, 0x341A, 0x341C, 0x3420} | set(range(0x8F40, 0x8F50))
# ordinary functions that sit between them (fuel pump, message interrupts, second chip, plate target, torque request), traced by these items
ORDINARY = {int(x['address'], 16) for x in json.load(open(os.path.join(R_, 'disassembly', 'maps', 'decoded_labels.json')))['records']
            if x['kind'] == 'function' and x['item'] in (125, 218, 246, 299, 319, 324, 372, 379, 380, 384, 385, 387)}
locked = lambda f: f not in ORDINARY and any(a <= f < b for a, b in LOCK)
INIT = re.compile(r'init|start|clear|reset|zero|default')
WORD = {1: 'u8', 2: 'u16', 4: '32 bit'}


def _static(e):
    try:
        return e, [(c, z, k) for c, z, k, _ in RW.static(e)[1]]
    except Exception:
        return e, []


def labels():
    d = json.load(open(os.path.join(R_, 'disassembly', 'maps', 'decoded_labels.json')))['records']
    return {int(x['address'], 16): x for x in d}


def sentences():
    t = collections.defaultdict(list)
    for f in sorted(glob.glob(os.path.join(R_, 'disassembly', 'analysis', '*trace.txt'))):
        if '_names' in os.path.basename(f):
            continue
        for l in open(f, errors='replace'):
            if re.match(r'[0-9A-F]{6}: |;', l):
                continue
            for m in set(re.findall(r'\[([0-9A-F]{4})\]', l)):
                t[int(m, 16)].append((l.strip(), os.path.basename(f)))
    return t


def said(a, t):
    """the line of an older trace that states what is stored there, if there is one"""
    h = f'\\[{a:04X}\\]'
    c = [(l, f) for l, f in t.get(a, ()) if re.search(h + r'\s*(:?=|is |counts|follows|holds|:)', l) and 25 < len(l) < 230]
    return min(c, key=lambda x: (not x[0].startswith('CONTRACT'), len(x[0])), default=None)


def follows(job):
    """(writer, target, size, source, seeds): in how many runs does the stored value follow the source when that is forced to a new value?"""
    f, a, z, b, seeds = job
    hit = n = 0
    for sd in seeds:
        x = TP.run(f, sd, steps=4000)['out'].get(0xFFFF0000 | a)
        if x is None or x[0] != z:
            continue
        n += 1
        v = TP.T.f2b(3.17 + sd % 100 * .41) if z == 4 else (1000 + 37 * sd) & 0xFFFF if z == 2 else 23 + sd * 7 % 200
        y = TP.run(f, sd, force={0xFFFF0000 | b: v}, steps=4000)['out'].get(0xFFFF0000 | a)
        hit += y == (z, v)
        if n >= 25:
            break
    return job[:4], hit, n


def propose(ranges, old=None):
    """ranges [(lo, hi)] of code -> [(address, size, name, statement, writers, readers)], {reason: [cells left out]}"""
    lab = {a: x for a, x in labels().items() if old is None or a not in old}
    nm = {a & 0xFFFF: x['name'] for a, x in lab.items() if a >> 16 == 0xFFFF}
    fn = {a: x['name'] for a, x in lab.items() if a < 0x100000}
    acc = collections.defaultdict(lambda: ([], []))
    with Pool(8) as p:
        for e, l in p.imap_unordered(_static, RW.ENTRY, chunksize=40):
            for c, z, k in l:
                acc[c, z][k == 'W'].append(e)
        inr = lambda f: any(a <= f < b for a, b in ranges)
        cells = {k for k, v in acc.items() if any(inr(f) for f in v[1])}
    fns = sorted({f for k in cells for f in acc[k][1]})
    org = cell_origin.origins(fns, seeds=60)
    names, out, left = {}, [], collections.defaultdict(list)
    T = sentences()
    covered = set()
    todo = []
    for a, z in sorted(cells, key=lambda k: (k[0], -k[1])):
        if a in nm or any((a - i) in nm and any((a - i, q) in acc and q > i for q in (2, 4)) for i in (1, 2, 3)):
            continue
        if a in covered:
            continue
        covered |= set(range(a, a + z))
        w, r = sorted(set(acc[a, z][1])), sorted({f for q in (1, 2, 4) for f in acc.get((a, q), ((), ()))[0]})
        if a in LOCKCELL or any(locked(f) for f in w + r):
            left['anti-theft or access lock'].append(a); continue
        if not any(f in fn for f in w):
            left['writer has no name'].append(a); continue
        todo.append((a, z, w, r))
    cand = {(f, a, z, int(x[6:10], 16)) for a, z, w, r in todo for f, _, l in org.get((a, z), ()) for x, q in l if x.startswith('copy [') and q >= .3}
    with Pool(8) as p:
        proved = {k: (h, n) for k, h, n in p.imap_unordered(follows, [(*k, range(120)) for k in sorted(cand)], chunksize=4)}
    for _ in range(4):                                  # copies of copies
        for a, z, w, r in todo:
            if a in names:
                continue
            rel, n = collections.Counter(), 0
            for f, k, l in org.get((a, z), ()):
                n += k
                for x, q in l:
                    rel[x] += q * k
            sh = {x: q / n for x, q in rel.items()} if n else {}
            main = sorted((f for f in w if f in fn), key=lambda f: (bool(INIT.search(fn[f])), -sum(k for g, k, _ in org.get((a, z), ()) if g == f), f))[0]
            src = [(h / n, b, f) for (f, c, y, b), (h, n) in proved.items() if (c, y) == (a, z) and n >= 8 and h >= .6 * n]
            named = sorted(((q, s, f) for q, s, f in src if s in nm or s in names), reverse=True)
            o, tab = fn[main], sorted(((q, x) for x, q in sh.items() if x.startswith('table')), reverse=True)
            fx = sorted(((q, x) for x, q in sh.items() if x in ('lag', 'max', 'min', 'clamp')), reverse=True)
            g = lambda k: sh.get(k, 0)
            if named and named[0][0] >= .5 and not (tab and tab[0][0] >= named[0][0]):
                s = named[0][1]; b = nm.get(s) or names[s][0]
                x = (re.sub(r'(_copy)?(_[0-9A-F]{4})?$', '', b) + '_copy', f'copy of [{s:04X}] (follows it in {named[0][0]:.0%} of the runs of 0x{named[0][2]:06X})')
            elif not n:
                x = (o + '_val', 'the store was not reached in the runs')
            elif tab and tab[0][0] >= .4:
                x = (o + '_table', f'result of {tab[0][1]}')
            elif fx and fx[0][0] >= .4:
                x = (o + '_' + {'lag': 'lag'}.get(fx[0][1], 'limit'), f'result of {fx[0][1]}()')
            elif g('0') > .97:
                x = (o + '_clear', 'only 0 was stored in the runs')
            elif z < 4 and n >= 8 and g('0') + g('1') > .97:
                x = (o + '_flag', '0 or 1 (or a step from 0 to 1)')
            elif z < 4 and g('+1') > .25:
                x = (o + '_count', 'steps up by 1')
            elif z < 4 and g('-1') > .25:
                x = (o + '_timer', 'steps down by 1')
            else:
                x = (o + '_val', 'worked out in the writer')
            if x[0].endswith('_val'):
                x = (x[0][:-3] + ('out' if set(r) - set(w) else 'work'), x[1])
            k = x[0].rsplit('_', 1)
            names[a] = (re.sub(r'^(thunk_to|call|chain\d*|store|fn|sub)_', 'at_', k[0])[:36].rstrip('_') + f'_{k[1]}_{a:04X}', x[1])
    for a, z, w, r in todo:
        f = lambda l: ', '.join(f'0x{q:06X}' for q in l[:3]) + (f' and {len(l) - 3} more' if len(l) > 3 else '')
        s = f'{WORD[z]}: {names[a][1]}. Written by {f(w)}' + (f'; read by {f([q for q in r if q not in w])}' if set(r) - set(w) else '; used only there')
        t = said(a, T)
        out.append((a, z, names[a][0], s + '.' + (f' Trace {t[1]}: "{t[0]}"' if t else ''), w, r))
    return out, left


KEEP = {0xBDBCC: 'float', 0xBDB92: '32 bit'}                # guarded write: value at r4, its check word at r4 + 4
STUBS = (0x317C, 0x3190)


def frames(rom=TP.C):
    """the message table 0x063690: 16 bytes each, id, channel word (third byte = length), buffer -> {cell: (id, byte number)}"""
    out, a = {}, 0x63690
    while 0 < int.from_bytes(rom[a:a + 4], 'big') < 0x800 and rom[a + 8:a + 10] == b'\xff\xff':
        for i in range(rom[a + 6]):
            out[int.from_bytes(rom[a + 10:a + 12], 'big') + i] = (int.from_bytes(rom[a:a + 4], 'big'), i)
        a += 16
    return out


def _calls(e):
    try:
        return e, [q for q in RW.static(e)[2] if q[0] == 'to']
    except Exception:
        return e, []


def inside(a, nm, acc):
    """is a one of the later bytes of a named cell that some code uses with that width?"""
    return any(a - i in nm and any(q > i and (a - i, q) in acc for q in (2, 4)) for i in (1, 2, 3))


def rest(old=None):
    """cells that code uses but no store with a known address writes: [(address, size, kind, name, statement, evidence, readers)]"""
    lab = {a: x for a, x in labels().items() if old is None or a not in old}
    nm = {a & 0xFFFF for a in lab if a >> 16 == 0xFFFF}
    fn = {a: x['name'] for a, x in lab.items() if a < 0x100000}
    ext = sorted((int(f['entry'], 16), int(f['end'], 16)) for f in RW.FUN)
    home = lambda pc: max((e for e, x in ext if e <= pc < x), default=None)
    rd, wr, run = RW.collect()
    acc, keep = collections.defaultdict(lambda: ([], [])), collections.defaultdict(set)
    with Pool(8) as p:
        for e, l in p.imap_unordered(_static, RW.ENTRY, chunksize=40):
            for c, z, k in l:
                acc[c, z][k == 'W'].append(e)
        for e, l in p.imap_unordered(_calls, RW.ENTRY, chunksize=40):
            for _, t, r in l:
                if t in KEEP and r[0] is not None and r[0] >> 16 == 0xFFFF:
                    keep[r[0] & 0xFFFF].add((e, t))
    out, seen, FR = [], set(), frames()
    f3 = lambda l: ', '.join(f'0x{q:06X}' for q in l[:3]) + (f' and {len(l) - 3} more' if len(l) > 3 else '')
    short = lambda f: re.sub(r'^(thunk_to|call|chain\d*|store|fn|sub)_', 'at_', fn.get(f, f'fn_{f:06X}'))[:34].rstrip('_')
    for a, z in sorted(acc, key=lambda k: (k[0], -k[1])):
        if a in nm or a in seen or inside(a, nm, acc) and not keep.get(a):
            continue
        seen |= set(range(a, a + z))
        r, w = sorted({f for q in (1, 2, 4) for f in acc.get((a, q), ((), ()))[0]}), sorted({f for q in (1, 2, 4) for f in acc.get((a, q), ((), ()))[1]})
        if a in LOCKCELL or any(locked(f) for f in r + w):
            continue
        ran = collections.Counter(home(pc) for e, pc, *_ in run.get(a, ()) if home(pc) and not 0xBD000 <= pc < 0xBF000)
        used = f'; used by {f3(r)}' if r else '; no reader with a known address'
        if keep.get(a):
            k = sorted(keep[a]); q = min(k, key=lambda x: (bool(INIT.search(fn.get(x[0], ''))), x))
            out.append((a, 4, 'kept', f'{short(q[0])}_kept_{a:04X}', f'{KEEP[q[1]]}: guarded value, its check word at +4. Stored through 0x{q[1]:06X} by {f3([x[0] for x in k])}{used}.', k, r))
        elif w:
            k = 'out' if set(r) - set(w) else 'work'
            out.append((a, z, k, f'{short(w[0])}_{k}_{a:04X}', f'{WORD[z]}: worked out in the writer. Written by {f3(w)}{used}.', w, r))
        elif ran:
            q = ran.most_common(1)[0][0]
            out.append((a, z, 'elem', f'{short(q)}_elem_{a:04X}', f'{WORD[z]}: element of a table or record. Stored through a pointer or index in 0x{q:06X}{used}.', q, r))
        elif a in FR:
            i, n = FR[a]
            out.append((a, z, 'rxbyte', f'can_{i:03X}_byte_{n}_{a:04X}', f'u8: byte {n} (from 0) of message 0x{i:03X}, put there by the receive routine 0x005EA4 (table 0x063690){used}.', (i, n), r))
        elif r:
            out.append((a, z, 'in', f'{short(r[0])}_in_{a:04X}', f'{WORD[z]}: no store was found{used}.', None, r))
    return out


if __name__ == '__main__':
    rg = [tuple(int(x, 16) for x in p.split('-')) for p in sys.argv[1].split(',')]
    o, left = propose(rg)
    for a, z, n, s, *_ in o:
        print(f'{a:04X}|{n}|{s}')
    print({k: len(v) for k, v in left.items()}, len(o), file=sys.stderr)
