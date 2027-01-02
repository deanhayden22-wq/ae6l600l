#!/usr/bin/env python3
"""Plan rows 1207 and 1208, item 1207: what gets into FLKC (the learned knock table): false flags at light load? knock after a pedal press? and how long does it stay?

  FLKC step = a drop of 0.8 to 1.2 from one row to the next.  Light load = under 1.25, where "Fine Correction Range (Load)" shuts learning off.
  F1  steps, by load and seconds after the press      F2  flags at load under 1.25 with an FLKC step within 0.3 s      F3  presses (pedal leaving closed) that reached load 1.3: with an FBKC step, with an FLKC step in the first 2.5 s      F4  after each step: seconds of driving at load 1.3 and more until FLKC is back at 0 or the log ends, and the degrees lost in them      F5  share of all time at load 1.3 and more with FLKC under 0, by tune      Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
OK = []; md = st.median; LATE = ('20.18a', '20.19', '20.19b', '20.19c', '20.19e', '20.19f')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def log(f):
    R = []; rev = os.path.basename(os.path.dirname(f)).split()[-1]; S = []; fl = [0, 0]; pr = []; T = [0, 0, 0.]
    for q in csv.DictReader(open(f, errors='replace')):
        try: R.append([float(q[k]) for k in ('time', 'RPM', 'MAF', 'FLKC', 'KNOCK_FLAG', 'Accelerator', 'FBKC')])
        except Exception: pass
    L = [r[2] * 60 / max(r[1], 1) for r in R]; low = None; cur = None
    for i in range(1, len(R) - 10):
        a, b = R[i - 1], R[i]; step = -1.2 < b[3] - a[3] < -.8
        if b[5] < .5: low = b[0]; cur = None
        elif a[5] < .5: cur = [0, 0, 0]; pr.append(cur)
        if cur is not None and b[0] - low < 2.5: cur[0] |= L[i] >= 1.3; cur[1] |= b[6] - a[6] < -.9; cur[2] |= step
        if b[4] >= .5 > a[4] and L[i] < 1.25 and b[1] > 1000: fl[0] += 1; fl[1] += any(-1.2 < R[j][3] - R[j - 1][3] < -.8 for j in range(i, i + 8))
        if L[i] >= 1.3 and b[1] >= 1600: T[0] += 1; T[1] += b[3] < -.1; T[2] += min(b[3], 0) * .04
        if step:
            n = lost = 0; back = False
            for j in range(i, len(R)):
                if L[j] >= 1.3 and R[j][1] >= 1600:
                    if R[j][3] > -.05 and n > 3: back = True; break
                    n += 1; lost += R[j][3] * .04
            S.append((rev, L[i], b[1], b[0] - low if low else 99, n * .04, lost, back, max(L[max(0, i - 5):i + 1])))
    return rev, S, fl, pr, T


if __name__ == '__main__':
    with Pool(4) as p: Z = p.map(log, [f for f in sorted(glob.glob(os.path.expanduser('~/personal/ae6l600l/logs/*20.1*/log[0-9]*.csv'))) if '_stale' not in f and 'KNOCK_FLAG' in open(f, errors='replace').readline()], 2)
    S = [s for z in Z for s in z[1]]; say('F1', len(S) > 10, f'{len(S)} steps of FLKC; load under 1.25 now and in the 0.2 s before: {sum(s[7] < 1.25 for s in S)}; within 2.5 s of a press {sum(s[3] < 2.5 for s in S)}, of these since 20.18a {sum(s[3] < 2.5 and s[0] in LATE for s in S)}; since 20.18a in all {sum(s[0] in LATE for s in S)}')
    print('     under 1.25: ', [(s[0], round(s[1], 2), round(s[2])) for s in S if s[7] < 1.25]); f = [sum(z[2][k] for z in Z) for k in (0, 1)]; say('F2', f[0] > 500, f'{f[0]} flags at load under 1.25, {f[1]} with a step of FLKC within 0.3 s')
    for n, w in (('all', lambda r: True), ('since 20.18a', lambda r: r in LATE)): P = [x for z in Z if w(z[0]) for x in z[3] if x[0]]; say('F3', len(P) > 100, f'{n}: {len(P)} presses to load 1.3 and more; FBKC step in {sum(x[1] for x in P)}, FLKC step in {sum(x[2] for x in P)}')
    b = [s for s in S if s[6]]; say('F4', len(b) > 5, f'{len(b)} of {len(S)} steps seen back at 0; until then {md(s[4] for s in b):.1f} s at load 1.3 and more in the middle, longest {max(s[4] for s in b):.0f} s; degrees lost times seconds {md(-s[5] for s in b):.1f} in the middle')
    D = collections.defaultdict(lambda: [0, 0, 0.]); [[D[z[0]].__setitem__(k, D[z[0]][k] + z[4][k]) for k in range(3)] for z in Z]; say('F5', len(D) > 5, 'share of the time at load 1.3 and more with FLKC under 0, and mean: ' + ', '.join(f'{r} {v[1] / v[0]:.0%} {v[2] / (v[0] * .04):+.2f}' for r, v in D.items() if v[0] > 500)); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
