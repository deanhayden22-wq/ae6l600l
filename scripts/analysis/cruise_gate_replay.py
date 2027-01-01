#!/usr/bin/env python3
"""Replay the ROM's cruise decision (corrections items 151, 219) over datalogs, to see when the Cruise maps are in use.

    python3 scripts/analysis/cruise_gate_replay.py LOG.csv [LOG.csv ...]

Needs columns time, RPM, MPH, MAF and RQTQ (RAM 0xFFFF8558, equal to the gate's input [85E4] -- item 219).  The rule, per 8 ms pass:
torque below SET(rpm) switches the torque flag on, at or above CLEAR(rpm) off; MAF on below 45 g/s, off at 50; both flags on for
2.0 s, and 3.0 s since cruise was last left, select Cruise.  NOT in the log and assumed clear: fault bytes, byte [5E96], the
neutral switch edge timer (2 / 3 s after a neutral change).  So Cruise time here is an upper bound.  Log rate is 25 Hz, so times
are good to 0.04 s.
"""
import csv
import sys

RPM = (300, 400, 800, 1200, 1600, 2000, 2400, 2800, 3200, 3600)
SET = (340, 130, 130, 130, 130, 110, 90, 55, 0, 0)          # 0x0AF630
CLEAR = (350, 180, 180, 180, 180, 160, 140, 105, 70, 0)     # 0x0AF644


def lut(y, x):
    if x <= RPM[0]:
        return y[0]
    for i in range(1, len(RPM)):
        if x <= RPM[i]:
            return y[i - 1] + (y[i] - y[i - 1]) * (x - RPM[i - 1]) / (RPM[i] - RPM[i - 1])
    return y[-1]


def replay(path):
    tq = maf = cruise = 0
    dwell, lock, last = 0.0, 99.0, None
    rows = []
    with open(path, errors='replace') as fh:
        for r in csv.DictReader(fh):
            try:
                t, rpm, mph, m, q = (float(r[k]) for k in ('time', 'RPM', 'MPH', 'MAF', 'RQTQ'))
            except (KeyError, ValueError, TypeError):
                continue
            dt = 0.0 if last is None else t - last
            last = t
            if not 0 <= dt < 1.0:                           # a new file or a gap: start again
                tq = maf = cruise = 0
                dwell, lock, dt = 0.0, 99.0, 0.0
            s, c = lut(SET, rpm), lut(CLEAR, rpm)
            tq = 1 if q < s else 0 if q >= c else tq
            maf = 1 if m < 45 else 0 if m >= 50 else maf
            dwell = dwell + dt if tq and maf else 0.0
            new = int(dwell >= 2.0 and (cruise or lock >= 3.0))
            lock = 0.0 if cruise and not new else lock + dt
            why = '' if new or not cruise else 'torque' if not tq else 'maf'
            cruise = new
            rows.append((dt, rpm, mph, m, q, c, cruise, why))
    return rows


if __name__ == '__main__':
    allr = [x for p in sys.argv[1:] for x in replay(p)]
    print(f'{sum(r[0] for r in allr) / 3600:.1f} h of log')
    print('  mph       hours   Cruise maps   torque >= exit   exits/min (torque, maf)   median rpm / torque')
    for lo, hi in ((0.5, 20), (20, 35), (35, 50), (50, 60), (60, 70), (70, 80), (80, 95)):
        b = [r for r in allr if lo <= r[2] < hi]
        T = sum(r[0] for r in b)
        if T < 60:
            continue
        med = lambda k: sorted(r[k] for r in b)[len(b) // 2]
        ex = [sum(r[7] == w for r in b) / T * 60 for w in ('torque', 'maf')]
        print(f'  {lo:4.0f}-{hi:<4d} {T / 3600:6.2f}   {sum(r[0] for r in b if r[6]) / T:8.1%}   {sum(r[0] for r in b if r[4] >= r[5]) / T:10.1%}'
              f'        {ex[0]:.2f}, {ex[1]:.2f}              {med(1):.0f} / {med(4):.0f}')
