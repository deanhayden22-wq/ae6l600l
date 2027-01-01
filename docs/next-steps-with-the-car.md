# The next steps with the car, one page

> **20.19g (2027-01-01) is not in this page.** It is 20.19f plus the airflow curve, the cam half of the plan and up to 1.05 degrees MORE base timing at 4000 to 5200 rpm, load 1.44 to 1.9, half the tip-in timing pull, and 2 to 6 points more throttle plate at 2400 to 3200 rpm from 40 to 75 % pedal.
> Once it is flashed, score against 20.19f drives and read section 1 as "the tune on the car". Anything further from section 2 goes on top of 20.19g, not 20.19f.
> What 20.19g changes for this page (item 616): the highway zone stays as in 20.19f; the pull-away zone gets up to 3.7° less cam; the timing it adds lies at part pedal and is not tried by a full pedal pull. The cam step it makes at 2200 to 2500 rpm does no harm (612).

From items 545 and 580 to 595. **Corrected 2027-01-01 (item 607): the car runs the real 20.19f (MAF curve, load compensation, open loop fuel) since 2026-12-31.** The timing and cam edits below are
the owner's list of 2026-12-11, here "the December plan"; this page used to call them 20.19f. The cam half is now in 20.19g, built 2027-01-01 (`docs/tune-state.md`); the timing half is not built. Details: `staged-20.19f.md`. Channels for a special test: `logs/logcfg_car_groups.txt`, letter in the table, in place of the SWAP block of `logs/logcfg.txt`.

## 1. First: one highway drive with 20.19f as it is now

| Drive | Group | What it decides |
|---|---|---|
| Highway, 5th gear, half an hour or more at 3100 to 3600 rpm | none (in every log now) | **Is the highway knock real?** One cylinder's count going up, just after its gain step changes: noise or the sensor, and less timing will not help. Spread over cylinders, with the signal far over the threshold: real |
| On the same drive: defrost two minutes on, two off, three times | J | Does the mixture follow the compressor? If yes, look at pump voltage and grounds. The program itself changes nothing there (591) |

**How long (item 598):** half an hour in the zone for the steps on the highway. Write down the four counters (`0xFFFF81AD` to `81B0`) at each FBKC step. "Not all cylinders alike" can be said when one of them has 4 of 4, 5 of 6,
7 of 10 or 9 of 15 knocks. The counters also run at light load: 10 to 15 minutes of calm 5th gear at 2400 to 3100 rpm give as many. If light load and highway point at the same cylinder, they have the same source.

**First 20.19f highway log, 2026-12-31:** no FBKC step in 3.3 minutes of the zone (3100 to 3600 rpm, load 0.90 to 1.15, 5th gear); about one was to be expected at the old pace. 4.4 more minutes without an incident would read FEWER.
The knock cells were not logged. `logs/logcfg.txt` has them all now (item 610). If FEWER comes, the fuel and load edits did it, not timing, and the timing half of the plan may not be needed.

## 2. Build the December plan, if it is still wanted (needs a new rev name)

1. Start from the real 20.19f on `main` (md5 `45d10ecbe5f87e04f62bd8796f1bcc1a`), not from a 20.19e.
2. Base timing: 8 cells, the same in all **four** maps. Cam: 1600 to 2200 rpm, in **both** maps. The other two edits are already in.
3. May go along without spoiling the score: gear thresholds (A, B and C), tip-in and pedal line, boost cut, boost target for the injectors, less timing in boost.
4. Leave out for now: further changes to the open loop edge or the airflow curve, and the hot edit. The real 20.19f already changed the first two.
   They act in the highway zone (586), so the plan must be scored against 20.19f drives, not against 20.19e. The plan has not been tried on top of the real 20.19f.
5. `python scripts/check_tune.py "rom/<new file>.bin"`: no line beyond duty, cut, feed, gear4.

## 3. Drive

| Drive | Group | Stop or look when |
|---|---|---|
| One pull in 3rd, full pedal from 2500 rpm, **off at 5200**, warm, 40 s or more after a start, on a road where that is allowed (it ends near 63 mph) | H | boost over 20 psi for half a second; FBKC under −2.8; wideband leaner than the command by 0.5. The December plan does not change the pull (587); emulated with 20.19e, f and g (616): boost and duty the same, timing within 0.6° |
| **With 20.19g only:** part pedal at 4000 to 5200 rpm, load 1.4 to 1.9, a few seconds at a time | none | FBKC or FLKC falls: take the added timing out first (`docs/tune-state.md`). Full pedal is at load 3.2 and more there |
| Normal driving with pull-aways, a few weeks | none | FBKC, FLKC. About 3 minutes in the pull-away zone are needed |
| Highway as it comes | none | one to two hours of cruise say something only if the gain is large |

After each drive: `python scripts/score_log.py "logs/<day>" ...` with all days of one rev together. Its "before" is 20.19 to 20.19e.

## 4. What the results decide

| Result | Then |
|---|---|
| Pull: boost 18 to 19 psi, duty 54 to 64 %, no knock | the boost tables are right; the next limit is injector size (from about 5600 rpm) |
| Pull: duty stands at the maximum table and boost is short | that table holds it, not the turbo |
| Pull-aways: FEWER | with 20.19g: the cam was it; leave it there. With 20.19f the cam is still that of 20.19e, so it was not the cam |
| Pull-aways: not enough yet after 5 minutes in the zone | the gain is small; fuel and load rise are next (541) |
| Highway: FEWER | with 20.19f or g: fuel and load did it, and the timing half may not be needed. Only after the timing half is built: real knock, and timing is the lever |
| Highway: not enough yet after 60 minutes in the zone | the change does little. Do not take more out before the knock cells have been logged (every log has them since item 610) |
| Mixture follows the defrost | electrical. Do not touch fuel tables |

## 5. Not now

* Learning below load 1.25 (593): takes off nothing more than now.
* The airflow curve at 8 to 12 g/s (528, 594): the signal itself moved between summer and November. Look at the sensor first. Learned fuel fell by 4 points with it, and closed loop corrects what is left (613).
* A less sensitive knock detector (615): it would hide medium knocks. First see from the counters whether it is noise.

The stop limits for FBKC and the wideband in step 3, and how to tell noise from knock in step 1, are judgement, not measured on this car.
