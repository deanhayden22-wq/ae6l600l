#!/usr/bin/env python3
"""Car logs: does engine speed ever jump down and straight back, as one lost crank tooth would make it?  (plan row 1714)
A hit is one row (or two) at least 6 % under both neighbours while those agree within 3 %, above 1500 rpm.  Logs are only read."""
import collections, csv, glob, os, sys
from concurrent.futures import ProcessPoolExecutor
D = os.path.expanduser('~/personal/ae6l600l/logs')


def one(p):
    try:
        with open(p, newline='', errors='replace') as f:
            r = csv.reader(f); h = next(r); k = [i for i, x in enumerate(h) if x.strip().upper().startswith(('RPM', 'ENGINE SPEED'))]
            if not k: return None
            v = []
            for row in r:
                try: v.append(float(row[k[0]]))
                except (ValueError, IndexError): pass
    except (OSError, StopIteration): return None
    hit = []; up = 0
    for i in range(1, len(v) - 2):
        for n in (1, 2):
            a, b = v[i - 1], v[i + n]
            if min(a, b) < 1500 or abs(a - b) > .03 * a: continue
            m = v[i:i + n]
            if max(m) < .94 * min(a, b): hit.append((i, a, m, b))
            if min(m) > 1.06 * max(a, b): up += 1
    return os.path.relpath(p, D), len(v), sum(x > 1500 for x in v), hit, up


def near(f, at):
    """the rows round a hit: every column whose name says time, speed, pedal, throttle, gear or timing"""
    with open(os.path.join(D, f), newline='', errors='replace') as fh:
        r = csv.reader(fh); h = next(r); k = [i for i, x in enumerate(h) if x.strip().upper().startswith(('RPM', 'ENGINE SPEED'))][0]
        c = [i for i, x in enumerate(h) if any(y in x.lower() for y in ('time', 'rpm', 'vehicle', 'speed', 'accel', 'pedal', 'throttle', 'gear', 'timing', 'clutch'))][:10]
        n, out = 0, [[h[i][:12] for i in c]]
        for row in r:
            try: float(row[k])
            except (ValueError, IndexError): continue
            if at - 4 <= n <= at + 5: out.append([row[i][:9] for i in c])
            n += 1
            if n > at + 5: break
    return out


def main():
    fs = sorted(glob.glob(D + '/**/*.csv', recursive=True))
    with ProcessPoolExecutor(6) as p: R = [x for x in p.map(one, fs, chunksize=4) if x]
    print(f'{len(R)} of {len(fs)} files hold engine speed: {sum(x[1] for x in R)} rows, {sum(x[2] for x in R)} above 1500 rpm (some drives are in two files)')
    print(f'single dips of 6 % or more: {sum(len(x[3]) for x in R)}; single peaks the other way: {sum(x[4] for x in R)}')
    seen = {}
    for x in R:
        for h in x[3]: seen.setdefault((h[1], tuple(h[2]), h[3]), (x[0], h))
    c = collections.Counter(round(min(m) / ((a + b) / 2), 2) for a, m, b in seen)
    print(f'different dips: {len(seen)}; lowest row over its neighbours: {sorted(c.items())}')
    if 'near' in sys.argv:
        for f, h in list(seen.values())[::max(1, len(seen) // 9)]:
            print(f, h)
            for x in near(f, h[0]): print('    ', *(f'{y:>12}' for y in x))


if __name__ == '__main__':
    main()
