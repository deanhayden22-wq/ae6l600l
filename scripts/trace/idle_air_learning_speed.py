#!/usr/bin/env python3
"""Plan row 733, item 933: how long the idle air takes to learn again after a flash, in the program and in the logs.

  E1  quick part [3428]: one step of 0.08 each 2 s while the idle feedback [8998] is over 0.1 (0x052BCE), limits before and after the kept flag [3470]
  E2  slow part: average [3464] and count [346C] (0x0550EE), only with coolant at 80 C, 60 s after the start, learning allowed and the feedback settled; the count is kept over a restart
  E3  key-off (0x055062): with the flag at 0 the floor air [345C] takes the whole average at once; with the flag at 1 it moves 0.07 or 0.04
  E4  a key-off before the count is full changes nothing      E5  the same in three bins
  L1  logs: seconds of idle that count, per folder, added up since the tune was changed, and the learned air of item 930
Logs are only read.
"""
import collections, csv, glob, os, re, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M
import emu_requested_torque as T
import second_read_plate_target as P
from emu_torque_self_tests import A, BINS, C, mk, call
LOGS = os.path.expanduser('~/personal/ae6l600l/logs/'); OK = []; md = st.median; F, G = T.f2b, T.b2f


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def new(b=C):
    e = mk(BINS[b] if isinstance(b, str) else b); call(e, 0x54FD6); call(e, 0x54FC4)
    for a, v in ((0x6354, 20.), (0x6350, 90.), (0x8998, 0.), (0x8A14, 0.)): e.write(A(a), 4, F(v))
    for a, s, v in ((0x67EC, 2, 60000), (0x65C0, 1, 1), (0x5BE3, 1, 0), (0x65C3, 1, 0), (0x8A20, 1, 1), (0x8E98, 1, 0), (0x8912, 2, 8)): e.write(A(a), s, v)
    e.stub(0x22CF4, r0=0); return e


def f(e, a): return G(e.read(A(a), 4))


def quick(b):
    o = []
    for flag in (0, 1):
        e = new(b); e.write(A(0x3470), 1, flag); e.write(A(0x8998), 4, F(.3)); t = None
        for k in range(1, 2100):
            e.write(A(0x8912), 2, 8 if k % 8 == 0 else 1); call(e, 0x52BCE)
            if t is None and f(e, 0x3428) > .07: t = k * .008
        o.append((t, f(e, 0x3428)))
        call(e, 0xBDBCC) if 0 else None
    e.write(A(0x8912), 2, 8); return o


def slow(a):
    b, held, secs, flag, ch = a; e = new(b); e.write(A(0x8A14), 4, F(held)); [e.write(A(x), s, v) for x, s, v in ch]
    if flag: e.write(A(0x3470), 1, 1)
    offs = []
    def idle(s):
        for k in range(int(s / 2)):
            full = not (k or offs)
            if not full: e.write(A(0x8BEE), 2, 249)                                                                         # 250 passes of 8 ms make one count; only the 1st count is run in full
            for _ in range(250 if full else 1): call(e, 0x55062); call(e, 0x550EE)
    def key():
        e.write(A(0x8E98), 1, 1); call(e, 0x55062); call(e, 0x550EE); offs.append((round(f(e, 0x345C), 3), e.read(A(0x346C), 2), round(f(e, 0x3464), 3))); e.write(A(0x8E98), 1, 0); call(e, 0x55062); call(e, 0x54FC4); e.write(A(0x8BEE), 2, 0)
    for s in secs: idle(s); key()
    return offs


K = ('time', 'RPM', 'ECT', 'MPH', 'Accelerator', 'IPW'); ROMS = dict(M.ROMS)                                             # a copy: P.log reads M.ROMS, which is changed below


def log(f):
    n = re.search(r'20\.1\d[a-g]?', f).group(); P.M.ROMS = dict(ROMS, **{'20.19c': ROMS[n], '20.19e': ROMS[n]}); a = [x[2] for x in P.log(f)[1]]; t = p = None; tot = 0.; end = None
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if p is not None and 0 < v[0] - p[0] < 1 and v[2] >= 176 and v[3] < 1 and v[4] <= .3 and 600 < v[1] < 1000 and v[5] > 0: tot += v[0] - p[0]
        p = v
    return f[len(LOGS):], md(a) if len(a) > 150 else None, tot


if __name__ == '__main__':
    J = [(b, 2.0, (210, 210), 0, ()) for b in BINS] + [('20.19c', 2.0, (100, 110, 5), 0, ()), ('20.19c', 2.0, (210, 210), 1, ()), ('20.19c', 2.0, (210,), 0, ((0x6350, 4, F(75.)),)), ('20.19c', 2.0, (210,), 0, ((0x8998, 4, F(.2)),)), ('20.19c', .6, (210,), 0, ())]
    fs = sorted(glob.glob(LOGS + '*20.1[89]*/log*.csv'), key=lambda x: ([int(v) for v in re.findall(r'\d+', x[len(LOGS):].split(' ')[0])], x))
    with Pool(8) as p: q = p.map_async(quick, list(BINS), 1); s = p.map_async(slow, J, 1); Z = p.map(log, fs, 1); q = q.get(); s = s.get()
    say('E1', all(1.9 < o[0][0] < 2.2 and o[0][1] < .66 and o[1][1] <= .601 for o in q), f'first step after {q[0][0][0]:.2f} s, {q[0][0][1]:.2f} units in 16.8 s (limit 6.0 before the flag, 0.6 after: {q[0][1][1]:.2f})')
    print('   key-offs as (floor air, count, average):'); [print('    ', j[0], f'holding {j[1]} units, idle {j[2]} s, flag {j[3]}', j[4] and hex(j[4][0][0]), r) for j, r in zip(J, s)]
    say('E3', 2.1 < s[0][0][0] < 2.3, f'first key-off after 210 s: floor air goes from 0 to {s[0][0][0]:.2f} at once'); say('E4', s[3][0][0] == 0 and s[3][1][0] > 1.5, f'100 s and key-off: {s[3][0][0]}; 110 s more in the next drive and key-off: {s[3][1][0]:.2f}')
    say('E6', .06 < s[4][0][0] < .08, f'with the flag already 1 the same idle gives {s[4][0][0]:.2f}'); say('E7', s[5][0][1] == 0 and s[6][0][1] == 0, 'no count at 75 C coolant, and none while the feedback is 0.2'); say('E5', s[0] == s[1] == s[2], 'same in ' + ', '.join(BINS))
    tune = None; cum = 0.
    for f_, a, t in Z:
        n = re.search(r'20\.1\d[a-g]?', f_).group()
        if n != tune: tune = n; cum = 0.; print(f'   {n}')
        print(f'     {f_:36} before {cum:5.0f} s, in it {t:4.0f} s' + (f', learned {a:.2f}' if a is not None else '')); cum += t
    w = collections.defaultdict(list); tune = None
    for f_, a, t in Z:
        n = re.search(r'20\.1\d[a-g]?', f_).group()
        if n != tune: tune = n; cum = 0.
        if a is not None: w[n].append((cum + t, a))
        cum += t
    lo = [a for c, a in w['20.19'] if c < 100]; hi = [a for n in ('20.19b', '20.19c') for c, a in w[n] if c > 300]; cold = [a for c, a in w['20.19e'] if c > 300]
    say('L1', max(lo) < .5 < min(hi), f'July and August: {len(lo)} log with under 100 s of such idle since the flash {max(lo):.2f} units, {len(hi)} logs after 300 s or more {min(hi):.2f} to {max(hi):.2f}'); print(f'   20.19e, November and December, after 300 s or more: {min(cold):.2f} to {max(cold):.2f} in {len(cold)} logs, so there it is small because little is needed')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
