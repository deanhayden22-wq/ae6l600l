#!/usr/bin/env python3
"""Sort the open-loop time of a log by the reason the decoded permission rule gives (corrections item 220).

    python3 scripts/analysis/cl_ol_reasons.py LOG.csv [LOG.csv ...]

Needs time, RPM, CL/OL (8 = closed, 10 = open, 7 = other), FFB, IPW, RQTQ, ECT.  Reasons, first match wins:
  cut     injectors off (IPW < 0.3 ms) now, or off within the last 1.2 s (the hold [7464] after a cut, 144 firings or less)
  enrich  final fuelling base richer than 14.3 (open-loop enrichment [798C] not 0)
  start   within 20 s of the engine starting
  other   none of these: what the rule would not explain
Also prints how long after the end of a cut the state goes back to 8.
"""
import csv
import sys


def run(path):
    T = {}
    cold = {}
    back, last, off_t, start_t, wait, prev_ipw = [], None, -99.0, -99.0, None, 1.0
    with open(path, errors='replace') as fh:
        for r in csv.DictReader(fh):
            try:
                t, rpm, st, ffb, ipw, ect = (float(r[k]) for k in ('time', 'RPM', 'CL/OL', 'FFB', 'IPW', 'ECT'))
            except (KeyError, ValueError, TypeError):
                continue
            dt = 0.0 if last is None or not 0 < t - last < 1 else t - last
            if last is None or not 0 < t - last < 1:
                off_t, wait = -99.0, None
            last = t
            if rpm < 400:
                start_t, wait = t, None
                continue
            if ipw < 0.3:
                off_t, wait = t, None
            elif prev_ipw < 0.3 and st == 10:
                wait = t
            prev_ipw = ipw
            if wait is not None:
                if st == 8:
                    back.append(t - wait)
                    wait = None
            why = 'closed' if st == 8 else 'cut' if t - off_t <= 1.2 else 'start' if t - start_t < 20 else 'enrich' if ffb < 14.3 else 'other'
            d = T if ect >= 150 else cold
            d[why] = d.get(why, 0.0) + dt
    for nm, d in (('ECT >= 150 F', T), ('colder', cold)):
        s = sum(d.values()) or 1
        print(f'  {nm:13s} {s / 3600:5.2f} h  ' + '  '.join(f'{k} {v / s:.1%}' for k, v in sorted(d.items(), key=lambda x: -x[1])))
    back.sort()
    if back:
        q = lambda p: back[int(p * (len(back) - 1))]
        print(f'  injectors back on -> state 8: n = {len(back)}, 10 / 50 / 90 % = {q(.1):.2f} / {q(.5):.2f} / {q(.9):.2f} s')


for p in sys.argv[1:]:
    print(p.split('/')[-1])
    run(p)
