#!/usr/bin/env python3
"""Row 908, second part: time in the raw logs of 20.18 to 20.19f where the newest 20.19g asks for more plate (pedal 34 to 70 %, 2600 to 5000 rpm, warm), and knock steps there.
Needs the raw logs (added_timing_zone_in_logs.files()); not part of check.sh."""
import csv, os, re, sys
from collections import Counter
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import added_timing_zone_in_logs as Z                            # noqa: E402


def one(f):
    c = Counter(); m = re.search(r'20\.1[89][a-h]?', f); k = m[0] if m else None; was = None; run = 0.
    if not k: return c
    with open(f, errors='replace') as h:
        rd = csv.reader(h); hd = next(rd)
        try: ix = [hd.index(n) for n in ('time', 'RPM', 'load', 'Accelerator', 'ECT', 'FBKC')]
        except ValueError: return c
        for r in rd:
            try: t, n, l, p, e, k_ = (float(r[i]) for i in ix)
            except (ValueError, IndexError): was = None; continue
            if was and 0 < t - was[0] < .3 and e >= 160:
                d = t - was[0]; c[k, 'down'] += d * (p > 5)
                if 34 <= p <= 70 and 2600 <= n < 5000:
                    c[k, 'zone'] += d; c[k, 'high'] += d * (l >= 2); c[k, 'knock'] += k_ < was[1] - .3; run = run + d if run else d; c[k, 'stay'] += run == d; c[k, 'held'] += run >= 3 > run - d
                else: run = 0.
            else: run = 0.
            was = t, k_
    return c


if __name__ == '__main__':
    T = Counter()
    with Pool(8) as p:
        for c in p.imap_unordered(one, Z.files(), 1): T.update(c)
    print('rev      pedal down min | in the zone s | of it load 2 or more s | stays | held 3 s | knock steps')
    for k in sorted({a for a, _ in T}): print('%-8s %12.0f | %12.0f | %12.0f | %6d | %6d | %4d' % (k, T[k, 'down'] / 60, *(T[k, x] for x in ('zone', 'high', 'stay', 'held', 'knock'))))
