# Logs — inventory and column meanings

Captured 2026-05-04. Logs come from RomRaider Logger as CSV at 25 Hz
(0.04s per sample). They live in `logs/` of the repo.

## Inventory

13 files as of 2026-04-27, ~656k samples (~438 minutes of driving).
Newer logs from 4-27 onward and 5-2 are in subfolders.

```
logs/3-21.csv             36 cols, 55,414 rows  — has Misfire1-4 cols, missing AFR
logs/3-30.csv             33 cols, 63,923 rows
logs/3-31 black.csv       33 cols
logs/4-1.csv              33 cols, 21,305 rows
logs/4-11.csv             33 cols, 40,855 rows
logs/4-12 big.csv         33 cols, 255,150 rows  — biggest single log
logs/4-23/log0001.csv     29 cols, 23,508 rows  — older 29-col format
logs/4-23/log0002.csv     29 cols, 10,215 rows
logs/4-24/log0003.csv     29 cols, 27,006 rows
logs/4-24/log0004.csv     33 cols, 50,914 rows  — was THE oscillation log
logs/4-24/log0005.csv     29 cols, 4,549 rows
logs/4-24/log0006.csv     29 cols, 63,163 rows
logs/4-25/4-25 full.csv   33 cols, 131,516 rows  — 20.9 baseline
logs/4-27 20.10/4-27.csv  33 cols, 35,886 rows  — 20.10 verification
logs/4-27 20.10/log0001.csv
logs/4-27 20.10/log0002.csv
logs/4-27 20.10/log0003.csv
logs/5-2/5-2.csv          33 cols, 87,585 rows
logs/log0004.csv          29 cols, 20,327 rows
logs/log0005.csv          29 cols, 20,528 rows
logs/logcfg.txt           — RomRaider Logger config defining params
```

When loading logs, also load `logs/log0004.csv` and `logs/log0005.csv`
from the root — they're easy to miss alongside the dated subdirs.

When analyzing pedal/throttle behavior, **use all logs** unless there's
a specific reason to subset. Older logs (3-21, 3-30, 4-1, 4-11) were on
earlier tune revisions but still useful for engine-character profiling
(turbo response, AVCS, MAF-vs-TPS curve) since those are physics, not
tune-dependent.

## Columns

Since 20.19: 31 columns, from `logs/logcfg.txt`:

```
sample, time, wbo2, AFR, FFB, EGT, AFC, AFL, RPM, MPH, Timing, IAT, MAF, MAF(V), Accelerator, Throttle, RQTQ,
ATM(psi), MAP, Trgt_Boost, IAM, CL/OL, FLKC, FBKC, avcs, wgdc, tdi, Tdp, IPW, KNOCK_FLAG, ECT
```

Since 2027-01-01 (item 610) 20 more and no `KNOCK_FLAG`, first `KnkCnt1` to `KnkCnt4`, `KnkTrans`, `KnkMode`, `CutTier`, `TipCount`, then the SWAP block: `KnkSig`, `KnkThr`, `KnkCyl`, `KnkGain0` to `3`,
`KnkOfs0` to `3`, `FBKC_en`. What each means stands beside it in `logs/logcfg.txt`. `combine_logs.py` needs the same columns in every file, so keep drives with a test group in the SWAP block in a folder of their own.

Older logs have 29 or 33 columns; `correction`, `load`, `mrp` and `IDC` in them were worked out from the others, not read from the ECU.

## What each column is

Rewritten 2026-12-31 (corrections item 572). Cell, step and range were measured by running the ROM's own logger routine for each channel
(`scripts/trace/emu_log_columns.py`). Where each number comes from inside the program: [channel-index.md](channel-index.md).

| Column | What it is | Smallest step, range | Traps |
|---|---|---|---|
| **wbo2** | wideband, the logger's own input, AFR | – | 0.14 s behind the injector time, 0.2 to 0.25 s behind FFB over 40 g/s (571). Reads 19 to 20 after a fuel cut |
| **AFR** | front sensor of the car, lambda x 14.7 | 0.115 | never richer than 11.15 (239); exactly 14.70 after a start until the sensor is hot (248) |
| **FFB** | mixture asked for before the trims, AFR | 0.007 | in closed loop the target is elsewhere, `[77C8]` |
| **EGT** | resistance of the front AFR sensor, ohm | 1 | not exhaust temperature. Lower = hotter sensor, but the ECU holds it at 31, so it shows a change for some seconds only (item 610) |
| **AFC** | fast closed loop correction, % | 0.78 | **plus = adds fuel, minus = takes fuel away.** 0 in open loop (111, 115) |
| **AFL** | learned correction in use, % | 0.78 | same sign. Four airflow ranges; full pedal uses the one over 40 g/s (116, 542) |
| **RPM** | engine speed | 0.25 | the maps use a smoothed copy, equal at full pedal (133) |
| **MPH** | measured speed | 0.62 (1 km/h) | the program takes 10 km/h after a speed sensor fault (388) |
| **Timing** | final timing of cylinder 1, degrees | 0.5 | includes FBKC and FLKC; cylinder 4 has up to 1.05 more (441) |
| **IAT**, **ECT** | sensor values, °F | 1.8 (1 °C) | the first 0.3 s of a log can show the drive before (569). Once warm the program never uses less than 158 °F coolant (201) |
| **MAF** | airflow after the limit, g/s | 0.01 | |
| **MAF(V)** | sensor voltage | 0.02 | |
| **Accelerator** | pedal, % | 0.39 | |
| **Throttle** | measured plate, % | 0.39 | **1.25 times the plate angle the program uses** (80 is shown as 100) |
| **RQTQ** | requested torque, program units | full | 350 is the limit in gears 4 to 6 (436) |
| **ATM(psi)** | outside pressure, psi absolute | 0.145 | one value a few seconds old |
| **MAP** | intake pressure, psi absolute | 0.145 | **stops at 36.98**: boost over about 22.3 psi does not show. Boost = MAP − ATM. In the mountains the end comes at more boost |
| **Trgt_Boost** | boost target over outside pressure, psi | full | |
| **IAM** | knock multiplier | 0.0625 | the ECU works in finer steps |
| **CL/OL** | 8 closed loop, 10 open loop, 7 not ready after a start | – | 10 also comes after a fuel cut; 14 = front sensor fault |
| **FLKC** | learned knock correction in use, degrees | 0.25 | a grid by rpm and load: it also changes when the car moves to another cell |
| **FBKC** | knock correction now, degrees | full | stays 0 above 6100 rpm although knock is counted (473) |
| **avcs** | intake cam position, one side, degrees | 1 | 0 while parked |
| **wgdc** | wastegate duty, % | 0.39 | |
| **tdi**, **Tdp** | the two correction parts of the duty, % | full | 0 under a target of 12 psi (126, 530) |
| **IPW** | injector time of cylinder 1 with dead time, ms | **0.256** | that is 10 % of an idle pulse: average before comparing. 0 = fuel cut. Cylinders 2 to 4 are 3 to 4 % wider from 5600 rpm (514) |
| **KNOCK_FLAG** | 1 while the last check of a cylinder found knock | – | shows one knock in four, and 98 % of its rows are light load or idle. Count the steps of FBKC and FLKC (533) |

**Load** is MAF x 60 / RPM. The program's own load is up to 7 % higher (item 114); see the top of [channel-index.md](channel-index.md).

## Per-log review

The full SOP for reviewing a new log is in
`scripts/analysis/log_review_checklist.md`. Per-log writeups go in
`logs/REVIEW_LOG.md` (append-only, newest first). Per-metric trend
CSVs accumulate in `scripts/analysis/trends/`.

See also [methodology/cruise-residency.md](methodology/cruise-residency.md)
for the cruise filter that's locked across reviews.
