# Replay a car log through the ROM

The whole ECU program runs here on the numbers of a log and says what it would have commanded. (corrections item 461, 2026-12-30)

```bash
python3 scripts/trace/log_replay.py "logs/12-9 20.19e/12-9 20.19e.csv" 20.19e 33740 200
```

Arguments: log, ROM name (`stock`, `20.19c`, `20.19e` ...) or the path of a `.bin`, first row, number of rows. Each column shows `log / program`.
Needs `gcc` once, to build `out/fast_emu.so`. One second of driving takes about half a second.

**Goes in:** rpm, MAF, manifold pressure, atmosphere, speed, pedal, throttle plate, coolant, intake air, AFC, AFL.
**Comes out:** requested torque, boost target, wastegate duty, commanded mixture (FFB), timing, load, injector time.

## How well it fits (44,550 rows from 9 stretches of the logs of 2026-11-20 and 2026-12-09)

Middle / 90 % difference between log and program, pedal down:

| | boost over 5 psi | open loop | closed loop |
|---|---|---|---|
| requested torque | 0.3 / 1.3 | 1.2 / 2.3 | 1.0 / 1.9 |
| boost target, psi | 0.06 / 0.38 | 0.13 / 0.42 | 0.08 / 0.26 |
| wastegate duty, % | 0.2 / 0.7 | 0.1 / 0.4 | 0.1 / 0.5 |
| mixture, AFR | 0.01 / 0.14 | 0.02 / 0.09 | 0.05 / 0.23 |
| timing, degrees | 0.24 / 0.63 | 0.15 / 0.41 | 0.13 / 0.24 |
| injector time, ms | 0.09 / 0.22 | 0.07 / 0.13 | 0.07 / 0.14 |

(20.19e; 20.19c is about the same except the closed-loop mixture, see below.) Timing is within 1.5 degrees in 99.6 % of the rows.

## What it can and cannot say

* It can say what another ROM would have **commanded** in the same moment: give it the edited `.bin` and compare the two runs.
* It cannot say how the engine answers. Airflow, boost and knock stay as logged, so a higher boost target gives no more boost here.
* Knock correction is taken off the logged timing; IAM is 1.0 in the program.
* Lift-off and coasting fit too (item 462): 56 of 57 fuel cuts of the logs also happen in the program, most of them in the same log row.
* Clutch, neutral and power steering are not in the log. The replay assumes in gear, clutch up, no steering load. At a gear change the log then
  shows 7 to 20 degrees less timing than the program: the clutch-lift pull of item 226, not knock.
* A cold start fits as well (item 464): class `ColdStart` in `log_replay.py`, first row = the starter turning, and check that its coolant value is not left over from the last drive.
* Idle timing: 0.2 to 0.35 degrees apart in the middle, up to about 1 in 90 % of the rows. (An earlier "0.5 to 3" came from an idle setting left at -100 rpm in the program.)
* In the log of 2026-11-20 the closed-loop mixture is 0.4 to 0.9 AFR leaner than the program says. Likely the fuel taken out for tank vapour, `0xFFFF7A44` (item 229): not simulated and not logged.
