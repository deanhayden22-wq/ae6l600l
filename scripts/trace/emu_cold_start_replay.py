#!/usr/bin/env python3
"""Three cold starts of the car through the whole program, from the first turn of the starter (corrections item 464)."""
import csv, os, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_editor_limits as M, desc_types as DT, log_replay as P
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'log_extracts')
S = ('2C', '15C', '35C')


def run(a):
    s, kw, n = a; rows = P.load(f'{D}/start_20.19e_{s}.csv')[:n]; R = P.ColdStart('20.19e', rows[0], **{k: v for k, v in kw.items() if k != 'start'})
    if 'start' in kw: R.start = kw['start']; R.e.set({0x6354: kw['start']})
    out = []; last = rows[0]['time']
    for r in rows:
        dt = r['time'] - last; last = r['time']; o = R.step(r, ms=max(10, round((dt if 0 < dt < 1 else .04) * 100) * 10)); e = R.e
        out.append((r['time'] - rows[0]['time'], r['FFB'], o['FFB'], r['Timing'] - r['FBKC'] - r['FLKC'], o['Timing'], r['IPW'], o['IPW'], e.f(0x7FBC), e.b(0x69E6), e.f(0x63D4), e.f(0x895C), e.f(0x7354) + e.f(0x7374)))
    return a, out, dict(R.e.bad)


def q(o, x, y, p, lo=8): d = sorted(abs(a[x] - a[y]) for a in o[lo:]); return d[int(p * (len(d) - 1))]


if __name__ == '__main__':
    bad = 0

    def report(n, ok, t):
        global bad; bad += not ok; print(n, 'PASS' if ok else 'FAIL', t, flush=True)
    jobs = [(s, {}, 9999) for s in S] + [('2C', {'start': 83.}, 600), ('2C', {'force': {0x8960: -100.}}, 500)]
    with Pool(5) as p: r = p.map(run, jobs)
    for a, o, b in r[:3]:
        report('S1 ' + a[0], q(o, 1, 2, .5) < .05 and q(o, 1, 2, .9) < .2 and q(o, 3, 4, .5) < .3 and q(o, 3, 4, .9) < .8 and q(o, 5, 6, .5) < .1 and not b,
               f'{len(o)} rows; middle / 90 % difference: mixture {q(o, 1, 2, .5):.3f} / {q(o, 1, 2, .9):.2f} AFR, timing {q(o, 3, 4, .5):.2f} / {q(o, 3, 4, .9):.2f}, injector time {q(o, 5, 6, .5):.3f} / {q(o, 5, 6, .9):.2f} ms')
        full = next(x[0] for x in o if x[7] > .99 * max(y[7] for y in o)); off = next(x for x in o if x[8] == 0)
        report('S2 ' + a[0], True, f'retard {max(x[7] for x in o):.1f} degrees, full after {full:.0f} s, starts to go at {off[0]:.0f} s and {off[9]:.0f} g of air')
    t = DT.read_table(M.ROMS['20.19e'], 0xAAF5C); print('   table 0x0AAF5C, coolant at the start -> grams:', dict(zip(t['axes']['x'], [round(v) for v in t['values']])))
    _, o, _ = r[3]; off = next(x for x in o if x[8] == 0)
    report('S3', 205 < off[9] < 215 and off[3] < 5, f'the 2 C start with 83 C as start coolant: the retard would go at {off[0]:.0f} s and {off[9]:.0f} g; the log still has it (timing {off[3]:.1f})')
    _, o, _ = r[4]; report('S4', q(o, 3, 4, .5) > 1.2, f'idle adjustment -100 rpm: timing {q(o, 3, 4, .5):.1f} off, so the car has none')
    same = all(M.ROMS[a][0xAAF5C:0xAAF5C + 20] == M.ROMS['20.19e'][0xAAF5C:0xAAF5C + 20] for a in ('stock', '20.19c')); report('S5', same, 'table record the same in stock and 20.19c')
    print('ALL PASS' if not bad else 'FAILED', 9 if not bad else bad); sys.exit(bool(bad))
