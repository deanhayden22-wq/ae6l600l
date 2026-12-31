"""Item 448 (plan row 258): RAM cells that no store with a known address writes.
  R1  kept values: the caller passes this address to the guarded write; run on its own the write puts the value there and a check at +4
  R2  elements: a store from inside the named function was seen in the runs
  R3  message bytes: the cell lies in the buffer that the message table 0x063690 gives for the frame in its name
  R4  cells called 'no store was found': none by the static search, none in the runs
  R5  with these names every RAM cell that code uses has a name, is part of a named one, or belongs to the anti-theft / access-lock code"""
import collections, json, os, re
from multiprocessing import Pool
import cell_names as N, ram_writers as RW, table_probe as TP


def store(rec, a):
    """the row's buffer covers the cell and the row says eight bytes or fewer"""
    b, n = int.from_bytes(TP.C[rec + 10:rec + 12], 'big'), TP.C[rec + 6]
    return b <= a < b + n <= b + 8


def main():
    d = json.load(open(os.path.join(N.R_, 'disassembly', 'maps', 'decoded_labels.json')))['records']
    mine = {int(x['address'], 16) & 0xFFFF: x for x in d if str(x.get('item')) in ('448', '449') and int(x['address'], 16) >> 16 == 0xFFFF}
    bad = 0

    def report(k, wrong, text):
        nonlocal bad
        bad += bool(wrong)
        print(k, 'FAIL' if wrong else 'PASS', text, sorted(wrong)[:10] if wrong else '', flush=True)
    acc, call = collections.defaultdict(lambda: (set(), set())), collections.defaultdict(set)
    with Pool(8) as p:
        for e, l in p.imap_unordered(N._static, RW.ENTRY, chunksize=40):
            for c, z, k in l:
                acc[c, z][k == 'W'].add(e)
        for e, l in p.imap_unordered(N._calls, RW.ENTRY, chunksize=40):
            for _, t, r in l:
                if t in N.KEEP and r[0]:
                    call[r[0] & 0xFFFF].add(e)
    rd, wr, run = RW.collect()
    kind = lambda x: x['name'].rsplit('_', 2)[1]
    fns = lambda t: {int(q, 16) for q in re.findall(r'0x(0\w{5})', t)}
    w = set()
    for a, x in mine.items():
        if kind(x) == 'kept':
            by = fns(x['comment'].split(' by ')[1].split(';')[0])
            e = TP.E.Emu(TP.C)
            for s in N.STUBS:
                e.stub(s, r0=0)
            e.call(0xBDBCC, regs={4: 0xFFFF0000 | a}, fregs={4: 12.5})
            v = TP.T.b2f(e.read(0xFFFF0000 | a, 4)); s = e.read(0xFFFF0004 + a, 2) + e.read(0xFFFF0000 | a, 2) + e.read(0xFFFF0002 + a, 2)
            if not by <= call[a] or v != 12.5 or s & 0xFFFF != 0xFFFF:
                w.add(f'{a:04X}')
    report('R1', w, f"{sum(kind(x) == 'kept' for x in mine.values())} kept values")
    end = {int(f['entry'], 16): int(f['end'], 16) for f in RW.FUN}
    w = set()
    for a, x in mine.items():
        if kind(x) == 'elem':
            f = int(re.search(r'index in 0x(\w{6})', x['comment'])[1], 16)
            if not any(f <= q[1] < end[f] for q in run.get(a, ())):
                w.add(f'{a:04X}')
    report('R2', w, f"{sum(kind(x) == 'elem' for x in mine.values())} elements")
    m = {a: x for a, x in mine.items() if x['name'].startswith('can_') and '_byte_' in x['name']}
    w = set()
    for a, x in m.items():
        i, n = N.frames()[a]
        rec = next(r for r in range(0x63690, 0x63900, 16) if int.from_bytes(TP.C[r:r + 4], 'big') == i)
        got = store(rec, a)
        if x['name'] != f'can_{i:03X}_byte_{n}_{a:04X}' or got is False:
            w.add(f'{a:04X}')
    report('R3', w, f'{len(m)} message bytes, each inside the buffer of its table row')
    w = {f'{a:04X}' for a, x in mine.items() if 'no store was found' in x['comment'] and (run.get(a) or any(acc[a, z][1] for z in (1, 2, 4)))}
    report('R4', w, f"{sum('no store was found' in x['comment'] for x in mine.values())} cells without a store")
    nm = {int(x['address'], 16) & 0xFFFF for x in d if int(x['address'], 16) >> 16 == 0xFFFF}
    left = {a for a, z in list(acc) if (acc[a, z][0] or acc[a, z][1]) and a not in nm and not N.inside(a, nm, acc)}
    lock = {a for a in left if a in N.LOCKCELL or any(N.locked(f) for z in (1, 2, 4) for f in acc[a, z][0] | acc[a, z][1])}
    report('R5', {f'{a:04X}' for a in left - lock}, f'{len({a for a, z in acc})} cells used, {len(lock)} left to the lock code')
    print('ALL PASS 5' if not bad else 'FAIL')


if __name__ == '__main__':
    main()
