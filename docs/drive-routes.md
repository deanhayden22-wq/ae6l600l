# The repeat routes, and what the logs on them score

Compare tune revisions on the same road and in the same direction: that cancels most of the hills. The logs hold no GPS
and no compass, so `scripts/analysis/route_sort.py` recognises a road by its hills. Written 2027-01-01 from 22 joined logs,
20.18 to 20.19f. Logs before 6-21 were not sorted. Route names are neutral on purpose; keep place names out of here.
**Unknown A, B and C are real repeat drives that the driver could not place (asked 2027-01-01).** They compare as well as any other route.

## Legs per route

A leg is one logger file. Temperature is the median intake air temperature in F.

| Route | Out | Back |
|---|---|---|
| **unknown A** (7.2 miles, no highway) | 18a: 7-18 log0005 (68). 19b: 7-26 log0001 (81). 19c: 8-2 log0008 (86), 8-8 log0001 (93), 8-22 log0001 (79) | 19c: 8-2 log0009 (91), 8-8 log0002 (93), 8-22 log0002 (82) |
| **unknown B** (3.5 miles, no highway) | 18a: 7-16 log0001 (70), 7-17 log0001 (70). 19c: 8-2 log0003 (79), 8-4 log0001 (77), log0005 (70). 19e: 12-9 log0008 (43), log0010 (41) | 18a: 7-16 log0002 (81), 7-17 log0004 (91). 19c: 8-2 log0004 (81), 8-4 log0004 (88), log0006 (90). 19e: 12-9 log0009 (41), log0011 (43) |
| **unknown C** (28 to 29 miles: the movies highway and part of its state highway, then another road) | 18a: 7-17 log0002 (81). 19c: 8-14 log0005 (82) | 18a: 7-17 log0003 (91). 19c: 8-14 log0006 (88) |
| **movies** (27.5 miles: highway, then a state highway) | 19c: 11-20 log0001 (68). 19f: 12-31 log0002 (36) | 19c: 11-20 log0002 (52). 19f: 12-31 log0004 (30) |
| **MA** (94 to 101 miles of mostly highway) | 19e: 12-9 log0001 (43) | 19e: 12-9 log0005 (55) |

Same road for part of the way:

- 11-20 is the movies road from end to end (r 0.84 out, 0.96 back). That it was the same destination is not confirmed.
- 7-17#2 log0002 / log0003 (18a, 91 / 88 F) is the movies road with about 2 to 3 miles missing at the far end.
- unknown C and movies share about 60 %, including the highway.
- movies highway: 12-9 log0001 and log0005 (19e) drive the same 10 miles. It is the only highway logged on 19c, 19e and 19f.
- 8-2 log0001 (19c, 68 F) is unknown B out and back in one file.

Gaps: **unknown A has nothing on 19e or 19f and nothing under 68 F.** Unknown B has nothing on 19f, unknown C nothing after 19c. MA has nothing on 19c or 19f.

## How sure

- Same drive = length within 3.5 % (4 % over 10 miles) and the whole hill profile at r >= 0.8. The 22 true pairs read 0.82 to 0.98. The best wrong
  pair (other direction, or another road of the same length) reads 0.74, and 0.31 with the hills upside down.
- Shared road = 2-mile windows (3 on long routes) at r >= 0.86. With the hills upside down 108 windows match against 2,293: about
  5 % of the matched windows can be chance. A share under 0.25 on a long route is ignored.
- That says "same road", not which place it leads to.

## Highway, the same 10 miles

Base fuel error at 2.83 V before the trims, on each revision's own MAF table. Negative = rich. Windows of data in brackets.
"5th knock" = knock steps in minutes of 5th gear at 3100 to 3600 rpm, load 0.9 to 1.45.

| | 19c 8-14 | 19c 11-20 | 19e 12-9 | 19f 12-31 |
|---|---|---|---|---|
| Out: air F | 81 | 68 | 39 | 34 |
| Out: fuel error % | -5.8 (22) | -6.2 (9) | -8.0 (9) | -6.0 (14) |
| Out: open loop % | 68 | 39 | 46 | 26 |
| Out: 5th knock | 2 in 3.0 | 0 in 1.6 | 1 in 2.0 | 0 in 3.1 (one FLKC -1) |
| Back: air F | 82 | 50 | 54 | 30 |
| Back: fuel error % | -4.7 (4) | -5.4 (8) | -4.4 (16) | -5.6 (2) |
| Back: open loop % | 57 | 45 | 55 | 21 |
| Back: 5th knock | 1 in 2.0 | 0 in 1.9 | 0 in 3.3 | 0 in 0.8 |

**Compare fuel at similar air temperature only.** The same tune (19e) read -8.0 % at 43 F and -4.4 % at 55 F on the two MA
days. That swing is bigger than the 2.4 % MAF step of 20.19g.

## All driving per revision

| Rev | Minutes moving | Hard presses / median timing fall | Knock within 1 s of a press | Pull-away min / steps | Mid boost min / steps | 5th knock zone min / steps | FLKC -1 |
|---|---|---|---|---|---|---|---|
| 19c | 452 | 314 / 18.5 deg | 4 | 2.16 / 4 | 0.53 / 0 | 11.8 / 3 | 1 |
| 19e | 350 | 95 / 17 deg | 2 | 0.94 / 8 | 0.26 / 0 | 42.9 / 14 | 2 |
| 19f | 64 | 22 / 18 deg | 0 | 0.09 / 0 | 0.10 / 0 | 3.9 / 0 | 1 |

On unknown A, 19c: 52 hard presses out (19.25 deg) and 67 back (19.0 deg). Logged throttle at a held pedal, 2400 to 3200 rpm, 3rd gear
and up, 19c/e/f together: 47.8 % at 45-50 % pedal, 49.4 at 50-55, 49.8 at 55-60, 50.8 at 60-65, 55.7 at 65-70 (0.8 to 6.6 s each, thin).

## What one drive can score

| Route | Good for | Cannot score |
|---|---|---|
| unknown A | tip-in timing pull (17 to 22 hard presses a leg), pull-away (about 5 s) | highway fuel, 5th gear knock |
| movies | highway fuel (16 s out, 6 s back at 2.83 V), 5th gear knock (142 / 80 s), tip-in (17 / 12 presses) | |
| MA | highway fuel (108 to 194 s), 5th gear knock (18 to 21 min) | |

No normal drive gives more than about 8 s of mid boost or a few seconds of steady half pedal. Those need deliberate pulls.

## Score a new log

```
python scripts/analysis/route_sort.py --logs DIR --csv OUT "new log.csv=20.19g"
```

It prints which route each leg is, then the scores per road section, per route and per revision. About 30 s.
