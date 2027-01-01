#!/usr/bin/env python3
"""Does the ECU keep up with the log?  Share of rows over 1500 rpm where RPM repeats the row before (item 610).

    python scripts/trace/log_row_rate.py "logs/<day>/log0001.csv" ...

0.8 to 1.0 % was normal with 46 bytes (December 2026)."""
import csv, sys


def share(f):
    n = same = 0; last = None
    with open(f, newline='', errors='replace') as h:
        for r in csv.DictReader(h):
            try:
                x = float(r['RPM'])
            except (TypeError, ValueError, KeyError):
                last = None; continue
            if last is not None and x > 1500:
                n += 1; same += x == last
            last = x
    return n, 100 * same / n if n else 0.


if __name__ == '__main__':
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    for f in sys.argv[1:]:
        n, p = share(f)
        print(f'{f}: {p:.2f} % of {n} rows', '' if n < 2000 else '- keeps up' if p < 2 else '- TOO MUCH asked: take the SWAP block out of logcfg.txt')
