#!/usr/bin/env python3
"""Plan row 918, item 1118: every one-byte cell of working memory held at 0, 1 and 2 in the running program.

    python3 scripts/trace/every_flag_byte.py [workers] [--bytes F] [--out F] [state ...]      about 15 minutes

The cells: every byte of 0xFFFF4000..BF9F that some function loads or stores as a byte (found in the code, not in the notes).  In a copy of the
running machine one byte is held at another value for 0.4 s and timing, fuel, throttle, boost and cam are compared with an untouched copy
(change_and_compare.py).  States: steady cruise, full pedal, idle and closed pedal at speed.  An effect slower than 0.4 s is not seen."""
import collections, json, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
STATES = {'cruise': 'cruise', 'full pedal': 'full pedal', 'idle': dict(rpm=800., pedal=.9, map=250., maf=1.4, speed=0.), 'closed pedal': dict(rpm=2800., pedal=.9, map=200., maf=1.3, speed=90.)}


def find(workers):
    """{cell: [functions that load it, functions that store it]}"""
    import ram_writers as W
    B = collections.defaultdict(lambda: [set(), set()])
    with get_context('fork').Pool(workers) as p:
        for e, out, _ in p.imap_unordered(W.static, W.ENTRY, 20):
            for a, z, k, pc in out:
                if z == 1 and 0x4000 <= a < 0xBFA0: B[a][k == 'W'].add(e)
    return {a: [sorted(x) for x in v] for a, v in B.items()}


def main():
    A = sys.argv[1:]; opt = {k: A.pop(A.index(k) + 1) for k in ('--bytes', '--out') if k in A}; A = [x for x in A if not x.startswith('--')]
    n = int(A.pop(0)) if A and A[0].isdigit() else 6
    if os.path.exists(opt.get('--bytes', '')): B = {int(k, 16): v for k, v in json.load(open(opt['--bytes'])).items()}
    else:
        B = find(n)
        if '--bytes' in opt: json.dump({'%04X' % a: v for a, v in B.items()}, open(opt['--bytes'], 'w'))
    import change_and_compare as D, whole_car as W
    print('%d cells are loaded or stored as a byte; %d of them are loaded somewhere' % (len(B), sum(bool(v[0]) for v in B.values())), flush=True); R = {}
    for s in A or STATES:
        c = W.Car('20.19c', STATES[s], force={0x6354: 90.}); c.drive(6000)
        J = {(a, v): (lambda c, a=a, v=v: hold(c, a, v)) for a, x in B.items() if x[0] and not c.e.c.flen[a] for v in (0, 1, 2) if c.b(a) != v}
        r = D.compare(c, J, 400, workers=n); print('%-12s %d trials, %d change something (%d cells)' % (s, len(J), len(r), len({a for a, _ in r})), flush=True)
        for (a, v), d in r.items(): R.setdefault('%04X' % a, {}).setdefault(s, {})[v] = [c.b(a), d]
    if '--out' in opt: json.dump(R, open(opt['--out'], 'w'))
    L = {r['address'][6:]: r for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if r['address'].startswith('0xFFFF')}; T = open('docs/corrections.md').read()
    for a in sorted(R):
        k = ' ; '.join('%s %s: %s' % (s, '/'.join('%d>%s' % (x[0], v) for v, x in d.items()), ', '.join(sorted({o for x in d.values() for o in x[1]}))) for s, d in R[a].items())
        print('  %s %-4s %-38s %s' % (a, '' if a in T else 'NEW', L.get(a, {}).get('name', '-')[:38], k))


def hold(c, a, v):
    c.e.c.flen[a] = 1; c.e.c.fval[a] = v; c.e.put(a, 1, v)


if __name__ == '__main__': main()
