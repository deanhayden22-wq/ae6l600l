# The next steps with the car, one page

From items 545 and 580 to 595. Nothing here is built or flashed; the edits are the owner's (20.19f) or proposals to choose from. Details: `staged-20.19f.md`. Channels to paste: `logs/logcfg_car_groups.txt`, letter in the table.

## 1. Before the flash: one drive with 20.19e as it is

| Drive | Group | What it decides |
|---|---|---|
| Highway, 5th gear, half an hour or more at 3100 to 3600 rpm | G | **Is the highway knock real?** One cylinder's count going up, just after its gain step changes: noise or the sensor, and less timing will not help. Spread over cylinders, with the signal far over the threshold: real |
| On the same drive: defrost two minutes on, two off, three times | J | Does the mixture follow the compressor? If yes, look at pump voltage and grounds. The program itself changes nothing there (591) |

**How long (item 598):** half an hour in the zone for the steps on the highway. Write down the four counters (`0xFFFF81AD` to `81B0`) at each FBKC step. "Not all cylinders alike" can be said when one of them has 4 of 4, 5 of 6,
7 of 10 or 9 of 15 knocks. The counters also run at light load: 10 to 15 minutes of calm 5th gear at 2400 to 3100 rpm give as many. If light load and highway point at the same cylinder, they have the same source.

It can be skipped. Then 20.19f is flashed without knowing whether its timing half has anything to work on.

## 2. Build 20.19f

1. Start from the 20.19e of 29 November in `rom/` (md5 `8218227088515ae8565b136be6377e73`), not the one of 22 November.
2. Base timing: 8 cells, the same in all **four** maps. Cam: 1600 to 2200 rpm, in **both** maps. The other two edits are already in.
3. May go along without spoiling the score: gear thresholds (A, B and C), tip-in and pedal line, boost cut, boost target for the injectors, less timing in boost.
4. Leave out for now: open loop edge, airflow curve, hot edit.
5. `python scripts/check_tune.py "rom/<new file>.bin"`: no line beyond duty, cut, feed, gear4.

## 3. Drive

| Drive | Group | Stop or look when |
|---|---|---|
| One pull in 3rd, full pedal from 2500 rpm, **off at 5200**, warm, 40 s or more after a start, on a road where that is allowed (it ends near 63 mph) | H | boost over 20 psi for half a second; FBKC under −2.8; wideband leaner than the command by 0.5. 20.19f does not change the pull, so it counts for 20.19e too (587) |
| Normal driving with pull-aways, a few weeks | none | FBKC, FLKC. About 3 minutes in the pull-away zone are needed |
| Highway as it comes | none, or G | one to two hours of cruise say something only if the gain is large |

After each drive: `python scripts/score_log.py "logs/<day>" ...` with all days of 20.19f together.

## 4. What the results decide

| Result | Then |
|---|---|
| Pull: boost 18 to 19 psi, duty 54 to 64 %, no knock | the boost tables are right; the next limit is injector size (from about 5600 rpm) |
| Pull: duty stands at the maximum table and boost is short | that table holds it, not the turbo |
| Pull-aways: FEWER | the cam was it; leave it there |
| Pull-aways: not enough yet after 5 minutes in the zone | the gain is small; fuel and load rise are next (541) |
| Highway: FEWER | real knock, and timing is the lever. A next small step down is justified |
| Highway: not enough yet after 60 minutes in the zone | 0.7° does little. Do not take more out before the knock cells of group G have been logged |
| Mixture follows the defrost | electrical. Do not touch fuel tables |

## 5. Not now

* Learning below load 1.25 (593): takes off nothing more than now.
* The airflow curve at 8 to 12 g/s (528, 594): the signal itself moved between summer and November. Look at the sensor first.

The stop limits for FBKC and the wideband in step 3, and how to tell noise from knock in step 1, are judgement, not measured on this car.
