"""Shared check for the items that name RAM cells with scripts/trace/cell_names.py.
  C1  every function a comment names as a writer has a store to that cell of that width in its own code
  C2  cells called a copy: on fresh random states the stored value follows the source when that is forced to a new value
  C3  cells called a flag: on fresh random states only 0, 1 or a step is stored
  C4  no cell of the anti-theft or access-lock code is named; names are unique
  C5  names ending in _out_ have a reader outside their writers, names ending in _work_ have none (by loads with a known address)"""
import collections, json, os, re
from multiprocessing import Pool
import cell_names as N, cell_origin as O, ram_writers as RW


def main(item):
    d = json.load(open(os.path.join(N.R_, 'disassembly', 'maps', 'decoded_labels.json')))['records']
    mine = {int(x['address'], 16) & 0xFFFF: x for x in d if str(x.get('item')) == str(item) and int(x['address'], 16) >> 16 == 0xFFFF}
    acc = collections.defaultdict(lambda: (set(), set()))
    with Pool(8) as p:
        for e, l in p.imap_unordered(N._static, RW.ENTRY, chunksize=40):
            for c, z, k in l:
                acc[c, z][k == 'W'].add(e)
    kind = lambda x: x['name'].rsplit('_', 2)[1]
    size = lambda x: {'u8': 1, 'u16': 2}.get(x['comment'].split(':')[0], 4)
    says = lambda x: {int(q, 16) for q in re.findall(r'0x(0[0-9A-F]{5})', x['comment'].split('Written by')[1].split(';')[0])}
    bad = 0

    def report(k, wrong, text):
        nonlocal bad
        bad += bool(wrong)
        print(k, 'FAIL' if wrong else 'PASS', text, sorted(wrong)[:12] if wrong else '', flush=True)
    report('C1', {f'{a:04X}' for a, x in mine.items() if not says(x) <= acc[a, size(x)][1]}, f'{len(mine)} cells, every named writer stores there')
    cp = {a: int(re.search(r'copy of \[(\w{4})\]', x['comment'])[1], 16) for a, x in mine.items() if 'copy of [' in x['comment']}
    fl = {a for a, x in mine.items() if kind(x) == 'flag'}
    o = O.origins(sorted({f for a in fl for f in acc[a, size(mine[a])][1]}), seeds=range(500, 550))

    def share(a, keys):
        t = s = 0
        for _, n, r in o.get((a, size(mine[a])), ()):
            t += n; s += n * sum(q for x, q in r if x in keys)
        return s / t if t else None
    with Pool(8) as p:
        jobs = [(f, a, size(mine[a]), b, range(500, 620)) for a, b in cp.items() for f in ([int(q, 16) for q in re.findall(r'of the runs of 0x(\w{6})', mine[a]['comment'])] or acc[a, size(mine[a])][1])]
        s = {}
        for k, h, n in p.imap_unordered(N.follows, jobs, chunksize=4):
            s[k[1]] = max(s.get(k[1], 0), h / n if n else 0)
    report('C2', {f'{a:04X} {v:.2f}' for a, v in s.items() if v < .3}, f'{len(cp)} copies, lowest share {min(s.values(), default=1):.2f}')
    s = {a: share(a, ('0', '1', '+1', '-1')) for a in fl}
    report('C3', {f'{a:04X} {v}' for a, v in s.items() if v is not None and v < .8}, f'{len(fl)} flags')
    n = [x['name'] for x in d]
    report('C4', {f'{a:04X}' for a, x in mine.items() if a in N.LOCKCELL or any(N.locked(f) for f in acc[a, size(x)][0] | acc[a, size(x)][1]) or n.count(x['name']) > 1}, 'no lock cells, unique names')
    def out(a, x):
        return bool({f for q in (1, 2, 4) for f in acc[a, q][0]} - acc[a, size(x)][1])
    report('C5', {f'{a:04X}' for a, x in mine.items() if kind(x) == 'out' and not out(a, x) or kind(x) == 'work' and out(a, x)}, 'readers fit the names')
    print('ALL PASS 5' if not bad else 'FAIL')
