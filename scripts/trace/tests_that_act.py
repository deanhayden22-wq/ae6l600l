#!/usr/bin/env python3
"""Plan row 1811: which self tests ask the engine for something?  Every RAM cell that self-test code writes and control code reads, directly or through a small getter.

    python3 scripts/trace/tests_that_act.py list                 the cells, from the bytes
    python3 scripts/trace/tests_that_act.py force [workers]      each cell held at another value for 2.5 s in the whole program (newest 20.19g): what moves?
    python3 scripts/trace/tests_that_act.py logs [workers]       how often the two tests that act while driving are in the car logs"""
import collections, csv, glob, json, os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import ram_writers as RW                                                     # noqa: E402
TEST = ((0x065000, 0x0A4000),); CTRL = ((0x020000, 0x047000), (0x04B000, 0x065000))     # control code without the task lists at 0x047000 to 0x04AFFF
SIZE = {}
EXTRA = {0x94B1: 1, 0x94B3: 1, 0xA4DD: 1, 0xA4D5: 1}      # items 254, 932, 1708: stored through a pointer.  Running every routine (ram_writers.collect) adds only these, [9418] and the lamp cells AE08..AE0F
isin = lambda e, r: any(a <= e < b for a, b in r)


def cross():
    """cell -> (test routines that store something, control routines that read it)"""
    F = json.load(open('disassembly/maps/function_census.json'))['functions']; F = F.values() if isinstance(F, dict) else F
    call = {int(str(f['entry']), 16): [int(str(x), 16) for x in f.get('callers', [])] for f in F}
    RW.LO, RW.HI = 0x2000, 0xC000; wr, rd = collections.defaultdict(set), collections.defaultdict(set)
    with RW.Pool(5) as p:
        for e, out, _ in p.map(RW.static, RW.ENTRY, chunksize=40):
            for a, z, k, _ in out: (wr if k == 'W' else rd)[a].add(e); SIZE[a] = max(SIZE.get(a, 1), z)
    D = {}
    for a in wr:
        w = {e for e in wr[a] if isin(e, TEST)}
        if not w or any(isin(e, CTRL) for e in wr[a]): continue
        r = {e for e in rd[a] if isin(e, CTRL)}
        via = {c for e in rd[a] if isin(e, TEST) for c in call.get(e, []) if isin(c, CTRL)}
        if r | via: D[a] = (sorted(w), sorted(r), sorted(via))
    return D


def front(f):
    """runs of the front sensor test in one log: AFC steps of 4 to 8 %, up and down in turn, 0.3 to 0.75 s apart, five or more; and the seconds in which it could run (item 254)"""
    K = ('time', 'AFC', 'MPH', 'RPM', 'MAF', 'CL/OL'); R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[c]) for c in K]
        except Exception: continue
        if not R or v[0] > R[-1][0]: R.append(v)
    ok = lambda x: x[2] >= 25 and 1000 <= x[3] <= 4000 and 10 <= x[4] <= 40 and x[5] == 8
    may = sum(b[0] - a[0] for a, b in zip(R, R[1:]) if ok(a) and b[0] - a[0] < 1); st = []
    for a, b in zip(R, R[1:]):
        if b[0] - a[0] < .3 and ok(b) and 4 <= abs(b[1] - a[1]) <= 8: st.append((b[0], b[1] > a[1]))
    runs = []; cur = []
    for s in st:
        if cur and s[1] != cur[-1][1] and .3 <= s[0] - cur[-1][0] <= .75: cur.append(s); continue
        if len(cur) >= 5: runs.append((cur[0][0], cur[-1][0]))
        cur = [s]
    if len(cur) >= 5: runs.append((cur[0][0], cur[-1][0]))
    return f, may, runs


if __name__ == '__main__':
    L = {int(r['address'], 16) & 0xFFFFFFFF: r['name'] for r in json.load(open('disassembly/maps/decoded_labels.json'))['records']}
    what = sys.argv[1] if len(sys.argv) > 1 else 'list'; n = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    if what == 'list':
        D = cross(); print(len(D), 'cells')
        for a, (w, r, v) in sorted(D.items()): print('%04X %-44s W %s | R %s | via %s' % (a, L.get(0xFFFF0000 + a, '?')[:44], ' '.join('%05X' % x for x in w[:3]), ' '.join('%05X' % x for x in r[:4]), ' '.join('%05X' % x for x in v[:4])))
    if what == 'force':
        import change_and_compare as C, emu_knock_whole_program as K, emu_idle_whole_program as I, emu_editor_limits as M, files_19g
        files_19g.put(M.ROMS); N = '20.19g newest'; D = cross(); size = {**{a: SIZE[a] for a in D}, **EXTRA}; hit = {}
        def coast():
            c = K.Knock(N, 2500, .9); c.hold(0x6354, 4, 0x42B40000); c.drive(5000); c.state(dict(rpm=2500., speed=2500 / 35., pedal=I.PED0, map=180., maf=K.volts(N, 6.))); c.drive(3000); return c
        def steady(rpm, load): c = K.Knock(N, rpm, load); c.hold(0x6354, 4, 0x42B40000); c.drive(6000); return c
        def idle(): c = I.Idle(N); c.run(8000); return c
        for nm, mk, st in (('cruise', lambda: steady(2800, .6), None), ('load', lambda: steady(4400, 2.4), None), ('idle', idle, lambda c, ms, each: c.run(ms, each)), ('coast', coast, None)):
            for a, d in C.compare(mk(), {a: C.hold_other(a, z) for a, z in size.items()}, 2500, workers=n, step=st).items(): hit.setdefault(a, {})[nm] = d
            print(nm, 'done', flush=True)
        print(len(size), 'cells held at another value,', len(hit), 'change something')
        for a, d in sorted(hit.items()): print('  %04X %-40s %s' % (a, L.get(0xFFFF0000 + a, '?')[:40], ' ; '.join(k + ': ' + ', '.join('%s %s' % (x, y if isinstance(y, str) else '%+g' % y) for x, y in v.items()) for k, v in d.items())))
    if what == 'logs':
        from multiprocessing import Pool
        fs = sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*/*.csv')))
        with Pool(n) as p: R = [r for r in p.imap_unordered(front, fs, chunksize=2) if r[1] > 60]
        k = [b - a for _, _, q in R for a, b in q]; may = sum(r[1] for r in R)
        print(f'{len(R)} logs with over a minute of driving in which the front test may run, {may / 3600:.1f} h of it; the pattern is in {sum(bool(r[2]) for r in R)} of them, {len(k)} times, {sum(k) / 60:.0f} minutes = {100 * sum(k) / may:.1f} %')
        k.sort(); print('   length of one run, s: middle %.1f, longest tenth from %.1f, longest %.1f' % (k[len(k) // 2], k[len(k) * 9 // 10], k[-1]))
        t = sorted(min(a for a, _ in q) for _, _, q in R if q); per = collections.Counter(len(q) for _, _, q in R); print('   runs per log:', dict(sorted(per.items())))
