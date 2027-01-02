"""Item 443 (plan row 253): the list of car logs is complete, typed right and fits.
  L1  the ROM's own loads and stores use every listed cell with the listed width
  L2  logcfg.txt asks for the bytes the list counts with (read from the file), and no group is larger than the SWAP block it replaces
  L3  docs/car-log-list.md and logs/logcfg_car_groups.txt are what the script writes; every item number exists and mentions the cell
  L4  the RAM read of the logger patch: 0xFFxxxx in the config is the cell 0xFFFFxxxx"""
import os, re, sys
from concurrent.futures import ProcessPoolExecutor
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import car_log_groups as L
import ram_writers as W


def one(e):
    try:
        return [(c, z) for c, z, _, _ in W.static(e)[1]]
    except Exception:
        return []


def asked():
    """[(name, address, bytes, in the SWAP block)] of the ssmcan part of logcfg.txt"""
    sec = ''; d = {}; o = []; swap = False
    for l in open(os.path.join(L.ROOT, 'logs', 'logcfg.txt'), encoding='utf-8').read().splitlines() + ['paramname = end']:
        k, e, v = (x.strip() for x in l.split(';')[0].partition('='))
        if (e and k in ('type', 'paramname', 'conditionrpn')) or l.startswith(';====='):
            if sec == 'ssmcan' and 'paramid' in d:
                o.append((d['paramname'], int(d['paramid'], 16), 4 if d.get('isfloat') == '1' else int(d.get('databits', 8)) // 8, swap))
            d = {}
        if l.startswith(';====='):
            swap = ' SWAP:' in l
        if e:
            d[k] = v
            if k == 'type':
                sec = v
    return o


def main():
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text, flush=True)
    rows = [(a, t, i) for g in L.G for a, t, _, _, _, i in g[3]] + [(a, t, i) for _, a, t, _, _, i in L.PARKED]
    want = {a: L.SIZE.get(t, 1) for a, t, _ in rows}; got = {}
    with ProcessPoolExecutor(8) as p:
        for l in p.map(one, W.ENTRY, chunksize=40):
            for c, z in l:
                if c in want:
                    got.setdefault(c, set()).add(z)
    wrong = {f'{a:04X}': sorted(got.get(a, ())) for a, z in want.items() if z not in got.get(a, ())}
    report('L1', set(wrong) <= INDIRECT, f'{len(want)} cells; width seen directly for {len(want) - len(wrong)}; reached only through pointers or record helpers: {wrong}')
    s = {g[0]: L.size(g) for g in L.G}
    q = asked(); b, k = (sum(z for _, _, z, w in q if w == x) for x in (False, True))
    report('L2', max(s.values()) <= L.SWAP and (b, k) == (L.BASE, L.SWAP) and b + k <= L.LIMIT, f'bytes per group {s}; logcfg.txt {b} + {k} in its SWAP block, of {L.LIMIT}')
    same = all(open(os.path.join(L.ROOT, p), encoding='utf-8').read() == f() for p, f in L.FILES)
    c = open(os.path.join(L.ROOT, 'docs', 'corrections.md'), encoding='utf-8').read(); no = []
    for a, _, i in rows:
        M = [re.search(rf'^## {j}\. .*?(?=^## \d+\.|\Z)', c, re.S | re.M) for j in str(i).split(', ')]   # a cell may list several items: each must exist, one must name the cell
        text = ''.join(m.group(0) for m in M) if all(M) else ''
        if f'{a:04X}' not in text and not (0x9FD1 <= a <= 0x9FD4 and '9FD1' in text and '9FD4' in text):
            no.append((f'{a:04X}', i))
    report('L3', same and not no, f'files match the script: {same}; cells not named in their item: {no}')
    cfg = open(os.path.join(L.ROOT, 'logs', 'logcfg_car_groups.txt'), encoding='utf-8').read()
    ids = re.findall(r'paramid = 0xFF([0-9A-F]{4})\n', cfg); names = re.findall(r'paramname = (\w+)', cfg)
    stay = {n for n, *_ in q}; cells = {a & 0xFFFF for _, a, _, w in q if a > 0xFF0000 and not w}
    both = sorted(f'{a:04X}' for g in L.G for a, *_ in g[3] if a in cells)
    report('L4', len(ids) == sum(len(g[3]) for g in L.G) and len(set(names)) == len(names) == len(ids) and len(stay) == len(q) and not set(names) & stay and not both,
           f'{len(ids)} channels, names unique and not used in logcfg.txt; cells asked for twice: {both}')
    print('ALL PASS 4' if not bad else 'FAIL')


INDIRECT = {'320C', '3214', '321C', '3224', '31BC', '31C4', '31CC', '31D4', '2060', '5BAE',
            '81AD', '81AE', '81AF', '81B0', '81B6', '81B7', '81B8', '81B9', '81D0', '81D1', '81D2', '81D3', '7D8C', 'B740'}    # items 225, 372, 398, 532, 156, 514, 472 give their types
if __name__ == '__main__':
    main()
