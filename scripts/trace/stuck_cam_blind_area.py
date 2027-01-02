#!/usr/bin/env python3
"""Row 577: where is a cam that does not follow never reported (P0011 / P0021)?
  map    every cell of the cam map: target - angle of the stuck cam against the limit 5300 / 313 = 16.93 degrees, rpm >= 1300
  model  the monitor 0x090930 (item 204) as a few lines, checked against the whole-program runs of item 764
  drives the real car's drives pass by pass (64 ms) through that model, with a cam stuck at 0 to 10 degrees, for the cam maps of stock, 20.19e and
         20.19g: when would the code have come?
stuck_cam_blind_area.py [map|model|drives] [workers]      no word: all three"""
import bisect, collections, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import defs
BIN = {'stock': 'ae5l600l.bin', '20.19e': 'AE5L600L 20g rev 20.19e.bin', '20.19g': 'AE5L600L 20g rev 20.19g.bin'}
ROM = {n: open(os.path.join(H, '../../rom', f), 'rb').read() for n, f in BIN.items()}
F = lambda r, a: defs.struct.unpack_from('>f', r, a)[0] if hasattr(defs, 'struct') else __import__('struct').unpack_from('>f', r, a)[0]
W = lambda r, a: int.from_bytes(r[a:a + 2], 'big')
D = defs.load(); MAP = {}
for n, r in ROM.items():
    for k in ('Cruise', 'Non-Cruise'):
        t = D.get('Intake Cam Advance Angle %s (AVCS)' % k); X, Y = ([F(r, a.address + 4 * i) for i in range(a.elements)] for a in t.axes); MAP[n, k] = (X, Y, t.read(r))
LIM = {n: (F(r, 0xC54D8), W(r, 0xC49C2), W(r, 0xC49BC), F(r, 0xC54C0), F(r, 0xC54C4), F(r, 0xC54BC)) for n, r in ROM.items()}   # sum, passes, steady passes, step, work, rpm


def look(m, load, rpm):
    X, Y, V = m
    def at(A, v):
        i = min(max(bisect.bisect_right(A, v) - 1, 0), len(A) - 2); return i, min(max((v - A[i]) / (A[i + 1] - A[i]), 0.), 1.)
    i, p = at(X, load); j, q = at(Y, rpm); a, b = V[j], V[j + 1]
    return (a[i] * (1 - p) + a[i + 1] * p) * (1 - q) + (b[i] * (1 - p) + b[i + 1] * p) * q


ANG = (0., 1., 2., 3., 5., 10.)
MAPS = {'stock': MAP['stock', 'Non-Cruise'], 'stock cruise map': MAP['stock', 'Cruise'], '20.19e': MAP['20.19e', 'Cruise'], '20.19g': MAP['20.19g', 'Cruise']}      # the tune has one map twice


class Monitor:
    """0x090930 once every 64 ms; r gets 'pass' or 'fail' with each verdict"""
    def __init__(s, n): s.top, s.need, s.calm, s.step, s.work, s.rpm = LIM[n]; s.sum = s.pos = s.neg = 0.; s.n = s.c = 0; s.last = 0.
    def stop(s): s.sum = 0.; s.c = 0
    def go(s, tgt, rpm, ect, angle, on=True):
        d, s.last = abs(tgt - s.last), tgt
        if s.sum < s.work:
            if on: s.sum += tgt
            s.c = 0; return None
        ok = False
        if on and ect > 60 and rpm >= s.rpm and d < s.step: ok = s.c >= s.calm; s.c += 1
        else: s.c = 0
        if not ok: return None
        if s.n >= s.need: v = 'fail' if s.pos > s.top or s.neg < -s.top else 'pass'; s.n = 0; s.pos = s.neg = 0.; return v
        if tgt:
            e = tgt - angle; s.n += 1
            if e < 0: s.neg += e
            else: s.pos += e


def drive(job):
    """one log: resampled to 64 ms; {(map, angle): [seconds judged, verdicts, seconds of driving to the first fail]}"""
    import drive_by_drive as DD
    f, latch = job; L = []
    for r in DD.rows(f, ('time', 'RPM', 'MAF', 'Accelerator', 'ECT', 'avcs')):
        if r and (not L or r[0] > L[-1][0]): L.append(r)
    if len(L) < 2000: return None
    KEY = [(n, a) for n in MAPS for a in ANG]; M = {k: Monitor(k[0].split()[0]) for k in KEY}; out = {k: [0, None, 0] for k in KEY}; gap = []
    run = held = drop = 0.; i = 0; t = L[0][0]; drove = warm = 0.; over = collections.Counter()
    while t < L[-1][0]:
        while L[i + 1][0] < t: i += 1
        a, b = L[i], L[i + 1]; p = (t - a[0]) / (b[0] - a[0]); t += .064
        if b[0] - a[0] > 1.5: continue
        rpm, maf, ped, ect, cam = (a[k] + (b[k] - a[k]) * p for k in range(1, 6)); ect = (ect - 32) / 1.8
        if rpm < 400:
            run = 0.; [m.stop() for m in M.values()]; continue
        run += .064; drove += .064; down = ped > .5; load = maf * 60 / rpm
        held = held + .064 if down else 0.
        warm += .064 * (ect > 60)
        for n in MAPS:
            tgt = look(MAPS[n], load, rpm) if down else 0.; on = ect >= 60 and run >= 10 and (tgt > 3 or rpm >= 3000)
            if not on: tgt = tgt if ect >= 60 else 0.
            if latch and 8 < held < 9.5: tgt = 0.           # the duty latch of item 140 takes the target away once per pedal press
            over[n] += .064 * (tgt > 16.93 and rpm >= 1300)
            if n == '20.19e' and on and M[n, 0.].c > 30: gap.append(tgt - cam)
            for ang in ANG:
                v = M[n, ang].go(tgt, rpm, ect, ang, on)
                if v:
                    o = out[n, ang]; o[0] += 1; o[2] += v == 'fail'
                    if v == 'fail' and o[1] is None: o[1] = drove
    gap.sort(); return f, drove, warm, {n: over[n] for n in MAPS}, out, (gap[len(gap) // 2], gap[len(gap) // 20], gap[-len(gap) // 20]) if len(gap) > 500 else None


def maps():
    for n in ROM:
        for k in ('Cruise', 'Non-Cruise'):
            X, Y, V = MAP[n, k]
            if k == 'Non-Cruise' and V == MAP[n, 'Cruise'][2]: print(n, 'Non-Cruise: the same map'); continue
            print('\n%s, %s: # = over the limit, a cam stuck at 0 is reported; + = within 2 degrees over it; . = never; rpm under 1300 is never judged' % (n, k)); print('  load ' + ' '.join('%4g' % round(x, 2) for x in X))
            for y, row in zip(Y, V): print('%6d ' % y + ' '.join('%3.0f%s' % (v, '.' if y < 1300 or v <= 16.93 else '+' if v < 18.93 else '#') for v in row))
            c = [(v > 16.93) for y, row in zip(Y, V) if y >= 1300 for v in row]; print('cells from 1300 rpm up that would report it: %d of %d' % (sum(c), len(c)))


def model():
    """item 764: cam stuck at 0, 12 s of run-in with the pedal touched, then a steady point; seconds to P0011 in the whole program"""
    bad = 0
    for n, rpm, load, want in (('stock', 1900, .55, 24), ('stock', 2400, .8, 27), ('stock', 2800, 1., None), ('20.19e', 1900, .55, 38), ('20.19e', 2400, .8, 39), ('20.19e', 2800, 1., None), ('20.19e', 3200, 1.6, 32), ('20.19e', 3600, 2.2, 29)):
        m = Monitor(n); tgt = look(MAP[n, 'Non-Cruise'], load, rpm); got = None
        for i in range(1100):
            if m.go(tgt, rpm, 90., 0.) == 'fail': got = i * .064; break
        ok = (got is None) == (want is None) and (got is None or 11 < got - want < 15); bad += not ok
        print('%-7s %d rpm load %.2f target %.1f | model from zero %s s | item 764 after its 12 s run-in %s s | %s' % (n, rpm, load, tgt, got and round(got), want, 'ok' if ok else 'FAIL'))
    return bad


if __name__ == '__main__':
    w = next((a for a in sys.argv[1:] if not a.isdigit()), ''); k = next((int(a) for a in sys.argv[1:] if a.isdigit()), 4); bad = 0
    print('limit: mean error %s degrees' % {n: round(v[0] / v[1], 2) for n, v in LIM.items()})
    if w in ('', 'map'): maps()
    if w in ('', 'model'): bad = model()
    if w in ('', 'drives'):
        import leak_in_logs as K
        J = [f for d, fs in K.files() for f in sorted(fs)]
        for latch in (0, 1):
            with Pool(k) as p: R = [r for r in p.imap(drive, [(f, latch) for f in J], 1) if r]
            tot = sum(r[1] for r in R) / 3600; print('\n%d logs, %.1f h with the engine running%s' % (len(R), tot, ', with the target taken away for 1.5 s once per pedal press' if latch else ''))
            for n in MAPS: print('  %s: target over 16.93 at 1300 rpm or more in %.1f %% of the time' % (n, 100 * sum(r[3][n] for r in R) / 3600 / tot))
            for key in R[0][4]:
                o = [r[4][key] for r in R]; c = sorted(x[1] / 60 for x in o if x[1] is not None); long_ = [(r, x) for r, x in zip(R, o) if r[2] > 1200]
                print('  %-16s cam stuck at %2d | verdicts %5d, of them fail %4d | logs with the code %d of %d, of those with 20 min warm %d of %d | first code after min: middle %s, quickest %s' % (*key, sum(x[0] for x in o), sum(x[2] for x in o), len(c), len(R), sum(x[1] is not None for _, x in long_), len(long_), c and round(c[len(c) // 2], 1), c and round(c[0], 1)))
        g = [r[5] for r in R if r[5] and '20.19e' in r[0]]; print('\ntarget of 20.19e - logged angle in steady driving, drives on 20.19e: middle, 5 %, 95 %:', [tuple(round(x, 1) for x in q) for q in g][:12])
    print('FAIL' if bad else 'checks passed'); sys.exit(bool(bad))
