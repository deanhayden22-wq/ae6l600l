# The next steps with the car, one page

> **20.19g (2027-01-01) is not in this page.** It is 20.19f plus the airflow curve, the cam half of the plan and up to 1.05 degrees MORE base timing at 4000 to 5200 rpm, load 1.44 to 1.9, half the tip-in timing pull, 2 to 6 points more throttle plate at 2400 to 3200 rpm from 40 to 75 % pedal, radiator fans about 5 °F earlier, 7 % instead of 15 % extra fuel after a fuel cut, and 2 to 7 points more throttle at 37 to 64 % pedal from 2800 to 4800 rpm.
> **20.19g (built 2027-01-01, not flashed) has its own section below,** "What the program says about 20.19g". Sections 1 to 4 were written for 20.19f. 20.19g is 20.19f plus the airflow curve, the cam half of the plan and up to 1.05 degrees MORE base timing at 4000 to 5200 rpm, load 1.44 to 1.9.
> Once it is flashed, score against 20.19f drives and read section 1 as "the tune on the car". Anything further from section 2 goes on top of 20.19g, not 20.19f.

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
   They act in the highway zone (586), so the plan must be scored against 20.19f drives, not against 20.19e. The timing half has been tried on top of 20.19g: same effect (item 624).
5. `python scripts/check_tune.py "rom/<new file>.bin"`: no line beyond duty, cut, feed, gear4.

## 3. Drive

| Drive | Group | Stop or look when |
|---|---|---|
| One pull in 3rd, full pedal from 2500 rpm, **off at 5200**, warm, 40 s or more after a start, on a road where that is allowed (it ends near 63 mph) | H | boost over 20 psi for half a second; FBKC under −2.8; wideband leaner than the command by 0.5. The December plan does not change the pull (587); the real 20.19f changes the airflow curve only up to 3.26 V, and 20.19g the same up to 3.52 V; in emulation the pull is the same with 20.19e, f and g, within 0.4° and 0.1 AFR (616) |
| One pull in 3rd, full pedal from 2500 rpm, **off at 5200**, warm, 40 s or more after a start, on a road where that is allowed (it ends near 63 mph) | H | boost over 20 psi for half a second; FBKC under −2.8; wideband leaner than the command by 0.5. The December plan does not change the pull (587); the real 20.19f changes the airflow curve only up to 3.26 V, and in the program its pull is that of 20.19e from 4000 rpm up (item 620) |
| Normal driving with pull-aways, a few weeks | none | FBKC, FLKC. About 3 minutes in the pull-away zone are needed |
| Highway as it comes | none | one to two hours of cruise say something only if the gain is large |

After each drive: `python3 scripts/after_a_drive.py "logs/<day>"` gives the short answer first (item 1276). For several days of one rev together: `python scripts/score_log.py "logs/<day>" ...` with all days of one rev together. Its "before" is 20.19 to 20.19e.

## 4. What the results decide

| Result | Then |
|---|---|
| Pull: boost 18 to 19 psi, duty 54 to 64 %, no knock | the boost tables are right; the next limit is injector size (from about 5600 rpm) |
| Pull: duty stands at the maximum table and boost is short | that table holds it, not the turbo |
| Pull-aways: FEWER | the cam was it; leave it there |
| Pull-aways: not enough yet after 5 minutes in the zone | the gain is small; fuel and load rise are next (541) |
| Highway: FEWER | real knock, and timing is the lever. A next small step down is justified |
| Highway: not enough yet after 60 minutes in the zone | 0.7° does little. Do not take more out before the knock cells have been logged (every log has them since item 610) |
| Mixture follows the defrost | electrical. Do not touch fuel tables |

## What the program says about 20.19g

**Short version, with the old value of every cell: [first-drives-20.19g.md](first-drives-20.19g.md)** (item 996).

* **Full pedal (620):** the same pull as 20.19e and f. It tests the boost tables, not the added timing.
* **Everyday driving (621):** timing within 0.3° of 20.19f below 4000 rpm, up to 1.2° more from there; cam 1 to 3.5° lower at 1600 to 2400 rpm.
* **The added timing (622)** acts at part pedal, 3900 to 5300 rpm and load 1.4 to 2.1: 93 seconds in 16 logged hours. It needs a drive of its own: 3rd gear, part pedal, load 1.5 to 1.9 (about 1 to 6 psi), FBKC and FLKC in view.
* **Mixture (623):** learned fuel starts at 0 after the flash. At 3.1 to 3.5 V the wideband should read 0.1 to 0.4 AFR richer than FFB. Leaner than FFB there: the airflow curve went too far.
* **The timing half of the December plan (624)** does the same on 20.19g as before and shares no cell with its added timing.
* **Which 20.19g is in the car (625):** an OBD app shows the calibration number (CVN): `739D B4AC` is the one on `main` (1225), `42AA B4AC` and `214E B4AC` are older files of that name, `EEB9 B4AC` is 20.19f.
* **Which 20.19g is in the car (625):** an OBD app shows the calibration number (CVN): **`739D B4AC` is the newest file (2027-01-02), the one to flash** (item 1108), `EBA9 B4AC` the third, `42AA B4AC` the second, `214E B4AC` the first one, `EEB9 B4AC` is 20.19f.
* **Scoring (626):** in the highway zone compare with 17 incidents in 58.5 minutes, not in 52; the other zones stay as they are.
* **Load compensation (627):** no new steps. One cold drive asked for 1 to 6 % less at 2850 to 3450 rpm; check it on a warm log before touching the map.
* **More throttle in the rebuilt file (628):** up to 5.9 points more plate at 31 to 72 % pedal, 2100 to 3400 rpm; boost target and duty unchanged.
* **Half the tip-in timing pull (629):** 4 to 8° more timing for a moment after a quick press, in every gear. Look at FBKC in the second after a press at 2400 to 3200 rpm; more throttle acts there too. From about 10 % pedal there is no pull at all (699).
* **More throttle (628, corrected by 994):** 5 to 6.5 points more plate at 41 to 62 % pedal, 2800 to 3600 rpm; boost target up by 0.2 psi at most.
* **Half the tip-in timing pull (629):** 4 to 8° more timing for a moment after a quick press, in every gear. Look at FBKC in the second after a press at 2400 to 3200 rpm; more throttle acts there too.
* **Cold air (630):** at 30 to 50 °F the injectors are over 100 % open from 5600 rpm, as with 20.19e. Off the pedal by 5200 rpm in winter.
* **Cold day, part pedal (631):** up to 23.1° in the added zone, about the most ever logged there. Warm air takes 1.5 to 3° off, so test it in cool air.
* **Knock in the added zone (632)** shows as FLKC −1.0 for about 3 s; FBKC stays 0.
* **Timing low by 2 to 5° with FBKC and FLKC at 0 (638):** look at byte `0xFFFF6254`; at 1 with the pedal down it switches the knock advance off.
* **Code P0068 (641)** sets wastegate duty to 0 at once. Clear its cause before judging boost.
* **One press, two edits (642, corrected by 994):** the time of the knock cannot tell them apart: FBKC takes no step in the first half second after a press. Put the added throttle back first, then compare.
* **How long to test the added timing (643):** about 2.5 minutes inside the zone, collected over several drives; two FLKC falls of 1.0 there are enough to take it out again.
* **Never edit 18 small undefined tables (644)**, `0x0AB6C4` to `0x0ABD10` as listed there: they are the torque self-test's own questions, and a change gives P0606 and a fuel cut.
* **Airflow sensor code or plug off (646):** drive gently, no boost. The load worked out from pressure is 10 to 16 % too low in boost on this car.
* **How to drive the test (991):** 3rd gear from 50 mph, steady 20 to 24 % pedal to about 60, lift, again. 2 to 4 s in the added timing zone each time; usual driving gives only 4 s an hour. More pedal leaves the zone.
* **Look here first (987):** 37 to 66 % pedal at 2600 to 5000 rpm, 0.5 to 2 s after a press. It already takes 148 knock steps an hour there against 32 elsewhere under load, and 20.19g adds plate and timing at that moment. Most of that is the time after the press, not the pedal: steps bunch from 0.5 to 1 s after every press (1205), and whether that is knock or noise is open; treat it as knock until a log says otherwise (1212). On the highway too it comes while load is rising (1224).
* **First log of 20.19g (980):** `python3 scripts/check_19g.py "logs/<day>"` says which file is in the car, whether each edit shows and whether the car answers as forecast.
* **Scoring 20.19g (648):** `python scripts/score_log.py "logs/<day>"` now has a line for the added timing: minutes in the zone, minutes missing, knock.

## 5. Not now

* Learning below load 1.25 (593): takes off nothing more than now.
* The airflow curve at 8 to 12 g/s (528, 594): the signal itself moved between summer and November. Look at the sensor first.

The stop limits for FBKC and the wideband in step 3, and how to tell noise from knock in step 1, are judgement, not measured on this car.
