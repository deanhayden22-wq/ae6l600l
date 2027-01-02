#!/usr/bin/env python3
"""Plan rows 918, 925 and 926, items 1118, 1125 and 1126: every one-byte (or two-byte) cell of working memory held at other values in the running program.

    python3 scripts/trace/every_flag_byte.py [workers] [--bytes F] [--out F] [--size 2] [state ...]      about 15 minutes

The cells: every byte of 0xFFFF4000..BF9F that some function loads or stores as a byte (found in the code, not in the notes).  In a copy of the
running machine one byte is held at another value for 0.4 s and timing, fuel, throttle, boost and cam are compared with an untouched copy
(change_and_compare.py).  States: steady cruise, full pedal, idle and closed pedal at speed.  An effect slower than 0.4 s is not seen.
--size 2 takes the cells loaded or stored as 16 bits and holds them at 0, 1, 200 more than now, and 30000.
Two more states, each followed longer: 'start' = the first 3 s of a start at 20 C with the small engine model of emu_idle_whole_program.py, 'after a cut' = 1.2 s after the pedal comes back at speed.
--ms 5000 follows the steady states for 5 s instead of 0.4 s, at the values 0 and 30000 only (size 2, plan row 1826); the starts then also take 0 and 30000.
start:-10 is a start at -10 C, start:100 at 100 C, and so on (plan row 1722)."""
import collections, json, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
STATES = {'cruise': 'cruise', 'full pedal': 'full pedal', 'idle': dict(rpm=800., pedal=.9, map=250., maf=1.4, speed=0.), 'closed pedal': dict(rpm=2800., pedal=.9, map=200., maf=1.3, speed=90.)}


def find(workers, size=1):
    """{cell: [functions that load it, functions that store it]}"""
    import ram_writers as W
    B = collections.defaultdict(lambda: [set(), set()])
    with get_context('fork').Pool(workers) as p:
        for e, out, _ in p.imap_unordered(W.static, W.ENTRY, 20):
            for a, z, k, pc in out:
                if z == size and 0x4000 <= a < 0xBFA0: B[a][k == 'W'].add(e)
    return {a: [sorted(x) for x in v] for a, v in B.items()}


def main():
    A = sys.argv[1:]; opt = {k: A.pop(A.index(k) + 1) for k in ('--bytes', '--out', '--size', '--skip', '--ms') if k in A}; A = [x for x in A if not x.startswith('--')]
    skip = json.load(open(opt['--skip'])) if '--skip' in opt else ()      # cells already known to act: the --out file of an earlier run
    size = int(opt.get('--size', 1)); n = int(A.pop(0)) if A and A[0].isdigit() else 6
    if os.path.exists(opt.get('--bytes', '')): B = {int(k, 16): v for k, v in json.load(open(opt['--bytes'])).items()}
    else:
        B = find(n, size)
        if '--bytes' in opt: json.dump({'%04X' % a: v for a, v in B.items()}, open(opt['--bytes'], 'w'))
    import change_and_compare as D, whole_car as W
    print('%d cells are loaded or stored as %d byte; %d of them are loaded somewhere' % (len(B), size, sum(bool(v[0]) for v in B.values())), flush=True); R = {}
    for s in A or STATES:
        ms, step = int(opt.get('--ms', 400)), None
        if s.startswith('start'):
            import emu_idle_whole_program as I
            c = I.Idle('20.19c', 900., start=float(s[6:] or 20)); ms, step = max(3000, ms), lambda c, ms, each: c.run(ms, each)
        else: c = W.Car('20.19c', 'cruise' if s == 'after a cut' else STATES[s], force={0x6354: 90.}); c.drive(3000 if s == 'after a cut' else 6000)
        if s == 'after a cut': c.state(STATES['closed pedal']); c.drive(5000); assert c.b(0x7C68) == 1, 'no fuel cut'
        if s == 'after a cut': ms, step = 1200, lambda c, ms, each: (c.state('cruise'), c.drive(ms, each))
        now = (lambda a: c.b(a)) if size == 1 else (lambda a: c.u16(a)); V = lambda a: ((0, 1) if s[:5] in ('start', 'after') else (0, 1, 2)) if size == 1 else (0, 30000) if '--ms' in opt else (0, 1, min(65535, now(a) + 200), 30000)
        J = {(a, v): (lambda c, a=a, v=v: hold(c, a, v, size)) for a, x in B.items() if x[0] and '%04X' % a not in skip and not any(c.e.c.flen[a + i] for i in range(size)) for v in V(a) if s[:5] == 'start' or now(a) != v}
        r = D.compare(c, J, ms, workers=n, step=step, group=24 if s[:5] in ('start', 'after') or '--ms' in opt else 8); print('%-12s %d trials, %d change something (%d cells)' % (s, len(J), len(r), len({a for a, _ in r})), flush=True)
        for (a, v), d in r.items(): R.setdefault('%04X' % a, {}).setdefault(s, {})[v] = [now(a), d]
    if '--out' in opt: json.dump(R, open(opt['--out'], 'w'))
    L = {r['address'][6:]: r for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if r['address'].startswith('0xFFFF')}; T = open('docs/corrections.md').read()
    for a in sorted(R):
        k = ' ; '.join('%s %s: %s' % (s, '/'.join('%d>%s' % (x[0], v) for v, x in d.items()), ', '.join(sorted({o for x in d.values() for o in x[1]}))) for s, d in R[a].items())
        print('  %s %-4s %-38s %s' % (a, '' if a in T else 'NEW', L.get(a, {}).get('name', '-')[:38], k))


def hold(c, a, v, size=1):
    c.e.c.flen[a] = size; c.e.c.fval[a] = v; c.e.put(a, size, v)


if __name__ == '__main__': main()
