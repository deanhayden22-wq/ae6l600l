#!/usr/bin/env python3
"""Is the knock right after a pedal press real, or has the ECU's threshold sunk in the fuel cut?  Plan row 1209, item 1209 (question of item 1205).

    python3 scripts/knock_or_noise.py "logs/<folder>" ["logs/<another>" ...]        a normal drive logged with logs/logcfg.txt as it is (KnkSig, KnkThr, KnkCnt1..4)
    python3 scripts/knock_or_noise.py --test                                        the same on 12-9 logs with these channels made up in four ways; each must be told right

  After = 0.1 to 1.0 s after the pedal leaves closed, load 1.0 and more.  Steady = 5 s and more after it, at the same rpm (400) and load (0.2).  Both in counts: 32 = a factor 2.
  threshold lower after a press, signal as in steady driving  -> noise: the ECU compares with a level from the fuel cut
  signal higher, threshold as in steady driving               -> the engine is louder there: knock or driveline noise; treat as knock
"""
import collections, csv, glob, os, random, statistics as st, sys
NEED = ('time', 'RPM', 'MAF', 'Accelerator', 'KnkSig', 'KnkThr', 'KnkCnt1', 'KnkCnt2', 'KnkCnt3', 'KnkCnt4'); md = st.median


def rows(f, fake=None, seed=1):
    r = random.Random(seed); o = []; low = None; cnt = [0] * 4
    for q in csv.DictReader(open(f, errors='replace')):
        try: t, n, a, p = (float(q[k]) for k in NEED[:4]); k = [float(q[c]) for c in NEED[4:]] if not fake else None
        except Exception: continue
        if p < .5: low = t
        d = t - low if low is not None else 99
        if fake:                                            # a made-up knock signal: 110 counts, threshold 46 over it
            s, h = r.gauss(110, 8), 156 + r.gauss(0, 3)
            if d < 1: h -= {'sunk': 40, 'both': 30}.get(fake, 0); s += {'loud': 30, 'both': 25}.get(fake, 0)
            if s > h: cnt[r.randrange(4)] += 1
            k = [s, h] + [c % 255 for c in cnt]
        o.append((t, n, a * 60 / max(n, 1), d, *k))
    return o


def judge(logs):
    """(text lines, verdict)"""
    after, ref = [], collections.defaultdict(list); hits = {'after': [0, 0], 'steady': [0, 0]}; press = 0
    for R in logs:
        for a, b in zip(R, R[1:]):
            press += a[3] < .04 <= b[3]
            if b[2] < 1 or not 1200 < b[1] < 6000: continue
            w = 'after' if .1 <= b[3] < 1 else 'steady' if b[3] >= 5 else None
            if w is None: continue
            box = int(b[1] // 400), int(b[2] / .2); hits[w][0] += 1; hits[w][1] += sum((y - x) % 255 for x, y in zip(a[6:10], b[6:10]) if (y - x) % 255 < 20)
            (after.append((box, b[4], b[5])) if w == 'after' else ref[box].append((b[4], b[5])))
    use = [(s - md(x[0] for x in ref[k]), h - md(x[1] for x in ref[k])) for k, s, h in after if len(ref[k]) > 20]
    T = [f'{press} presses; {len(after)} rows after a press at load 1.0 and more, {len(use)} with steady rows to compare; steady {hits["steady"][0]} rows'] + [f'knocks counted by the ECU, {w}: {h} in {n * .04:.0f} s ({h / max(n * .04 / 60, 1e-9):.1f} a minute)' for w, (n, h) in hits.items()]
    if len(use) < 100: return T, 'too few rows (100 needed): drive more, with lifts and presses in 3rd to 5th gear'
    s, h = md(x[0] for x in use), md(x[1] for x in use); T.append(f'after a press against steady driving: signal {s:+.0f} counts, threshold {h:+.0f} counts'); return T, 'threshold sunk: noise' if h <= -12 and s < 12 else 'signal louder: treat as knock' if s >= 12 and h > -12 else 'both: the threshold is low and the signal loud' if h <= -12 else 'no difference'


def main(a):
    if a == ['--test']:
        L = next(d for d in (os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'logs'), os.path.expanduser('~/personal/ae6l600l/logs')) if glob.glob(d + '/12-9*/log*.csv')); fs = [f for f in sorted(glob.glob(L + '/12-9*/log[0-9]*.csv')) if '_stale' not in f]; bad = 0
        for fake, want in (('sunk', 'threshold sunk'), ('loud', 'signal louder'), ('both', 'both'), ('none', 'no difference')):
            T, v = judge([rows(f, fake, i) for i, f in enumerate(fs)]); bad += not v.startswith(want); print('PASS' if v.startswith(want) else 'FAIL', f'made up: {fake} -> {v}'); [print('      ', x) for x in T]
        R = [rows(f, 'sunk') for f in fs[:1]]; T, v = judge([R[0][:3000]]); bad += not v.startswith('too few'); print('PASS' if v.startswith('too few') else 'FAIL', f'two minutes only -> {v}'); print('ALL PASS 5' if not bad else 'FAIL'); return bad
    fs = [f for x in a for f in (sorted(glob.glob(os.path.join(x, 'log[0-9]*.csv'))) if os.path.isdir(x) else [x])]; ok = []
    for f in fs:
        miss = [c for c in NEED if c not in next(csv.reader(open(f, errors='replace')), [])]
        print(f'{f}: left out, channels missing: {", ".join(miss)}') if miss else ok.append(f)
    if not ok: print('no log with the knock channels; use logs/logcfg.txt as it is, with its SWAP block in place'); return 2
    T, v = judge([rows(f) for f in ok]); [print(x) for x in T]; print('VERDICT:', v); return 0


if __name__ == '__main__': sys.exit(main(sys.argv[1:]) if len(sys.argv) > 1 else print(__doc__))
