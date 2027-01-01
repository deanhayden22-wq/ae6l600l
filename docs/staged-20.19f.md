# The December plan (timing and cam), tried in a copy

> **Name corrected 2027-01-01 (item 607).** What this page calls **"the December plan"** is the owner's edit list of 2026-12-11: base timing and cam.
> It was called "20.19f" here until 2027-01-01. **It is not the 20.19f on the car, and as a whole it has not been built.** Its cam half went into **20.19g** (built 2027-01-01, in `rom/`, `docs/tune-state.md`); its timing half (3000 to 3700 rpm) is still open.
> The real 20.19f (`rom/AE5L600L 20g rev 20.19f.bin` on `main`, commit aaf246e, md5 `45d10ecbe5f87e04f62bd8796f1bcc1a`) was flashed and first logged on 2026-12-31. It changes the MAF curve, load
> compensation and open loop fuel. Base timing and cam are those of 20.19e. Scripts and traces named `staged_19f` are about the plan.

The edit list is the owner's (2026-12-11, `docs/tune-state.md`, "20.19e -> 20.19f", the name the list had then). Not built, not flashed. Everything here comes from a copy in memory
(`scripts/trace/emu_staged_19f.py`) run in the whole program.

## Build it from the right file

**Two of the four edits are already in the 20.19e file of 29 November** (md5 `8218227088515ae8565b136be6377e73`): the wastegate cell at 6400 rpm and the rpm axis of
"Knock Correction Advance Max Non-Cruise". The file of 22 November (md5 `a249be081121f49f20ae0b32f079f114`) has neither. Start from the newer one; then only base timing and cam are left. **Now out of date: the car runs the real 20.19f, so the plan would go on top of that file, under a new rev name (item 607).**

## What each edit does (item 394 of the plan, corrections item 580)

| Edit | In the program |
|---|---|
| Base timing, 8 cells in 4 maps | 0.70° less at 3300 to 3500 rpm from load 0.94 to 1.2, 0.47° at 3100, 0.23° at 3900, 0.18° at 2800; also 0.48° at load 0.8. Nothing at load 1.8 or outside 2600 to 4000 rpm |
| Cam back to 20.19c, 1600 to 2200 rpm | up to 3.7° less at 2000 rpm and load 1.12. It reaches to 2500 rpm (2.5° less at 2300) and from load 0.9 |
| Wastegate cell 6400 rpm, torque 0 | acts only at a nearly closed pedal at 6400 rpm: 45 % duty becomes 30. Nothing at full pedal |
| Knock advance axis | no difference below load 3.53 (item 575) |

Mixture, load, injector time, boost target, throttle, exhaust cam and codes: the same.

**The slope stays.** Timing at 3300 rpm falls by 0.3° from load 0.94 to 1.2 before and after: the edit moves the whole line down and does not make it fall with load.

## At the December knocks (item 581)

Each of the 34 knock steps of the 12-9 drives, with the seconds before it, run again with the December plan:

| Where | Steps | the December plan gives |
|---|---|---|
| Highway, 3100 to 3600 rpm, load 0.9 to 1.2 | 12 | 0.69° less timing, at all twelve |
| Pull-away, 1500 to 2500 rpm | 9 | 2.5° less cam, at all nine; timing the same |
| The rest (boost, 2500 to 3000 rpm, load over 1.25) | 13 | six get a little less timing, seven nothing |

**The edits hit the right cells. Whether 0.7° is enough is doubtful:** 20.12 to 20.18a ran within 0.2° of what the December plan goes back to.

| Base timing + knock advance at 3350 rpm, load 1.0 | Minutes in the zone | Incidents a minute (95 % range) |
|---|---|---|
| 20.3° (20.12 to 20.18a) | 90 | 0.20 (0.12 to 0.32) |
| 20.8° (20.19 to 20.19e) | 52 | 0.33 (0.19 to 0.53) |

Lower, but chance alone does that one time in ten. With the same cam, 20.18a (20.3°) and 20.19 / 20.19c (20.8°) knocked alike: 0.38 and 0.32.

## How to score it on the highway (item 582)

The staged rule is 15 minutes in the zone, 0.2 steps a minute or less = worked, 0.4 or more = not. Worked out with the chances of such small counts:

| What the December plan really does | Rule says "worked" after 15 min | after 30 min |
|---|---|---|
| nothing | 16 % | 5 % |
| helps as 20.12 to 20.18a did (0.33 to 0.20 incidents a minute) | 46 % | 36 % |
| takes knock to a quarter | 87 % | 91 % |

So "worked" after 30 minutes can be believed. "Not worked" cannot: a real but small gain fails the rule more often the longer the drive. **A fairer way: count incidents (steps within 3 s = one) and wait
for the time that fits the gain you want to see:**

| Gain to be seen | Minutes in the zone | Highway, about | Worked if at most |
|---|---|---|---|
| to a quarter | 17 | 2 h | 2 incidents |
| to half | 44 | 4 h | 9 |
| as in the past | 76 | 7 h | 18 |

`scripts/trace/highway_knock_by_rev.py` counts minutes and incidents from the raw logs. The zone is 3100 to 3600 rpm, log load 0.90 to 1.15, 5th gear: about 27 minutes in every 143 of highway.

## With the other edits proposed so far (item 586)

| Edit | Same bytes as the December plan | In the same flash? |
|---|---|---|
| Tip-in and pedal line (531), boost cut (517), boost target for the injectors (525), less timing in boost (537), gear thresholds (585) | none | yes: they do nothing in the highway and pull-away cells, so the score stays clean |
| Open loop edge, 14.7 up to load 1.0 (494) | none | works, but **makes the knock zone up to 1.3 AFR leaner**: then the score says nothing about timing |
| Smoother airflow curve (527) | none | works, but moves load by up to 0.07 there: later |
| Hot pull backs off (559) | none | gives the zone 0.4° back at 68 °F: later, or not at all |
| The whole cam step of 20.19e put back (568) | 44 | contains the cam edit of the December plan; one or the other |

## Full pedal (item 587)

**The December plan does not change a full pedal pull.** 3rd and 4th gear from 2000 rpm and a part pedal roll-on in 5th, at 40 and 80 °F: boost, duty, mixture, torque request and timing are the same to the last digit
shown; only the cam is up to 3.9° lower below 2500 rpm. The load is past the changed timing cells before 2600 rpm. So the boost pull that 20.19e still owes (item 545) can be driven with the December plan and counts for both.

## Will less timing help at all? (item 588)

**The logs cannot say that it will.** In 146 minutes of 5th gear at 3100 to 3600 rpm and log load 0.90 to 1.15, over all revs since April, the steps do not follow the timing: one degree more goes with 0.98 times as many incidents,
and anything from 0.65 to 1.39 fits. What does count is load: 0.38 a minute above load 1.0, 0.15 below. The knock flag also comes up at light load (0.3 to 0.7), where real knock is unlikely, at least as often as at 0.8 to 1.1, so
part of it may be noise. The December plan is then also the test of that: **if the count stays the same with 0.7 degrees less, more of the same will not help either.** To tell knock from noise log the four cells of item 148:
`0xFFFF8138` signal, `0xFFFF8148` baseline, `0xFFFF8154` threshold, byte `0xFFFF81AC` cylinder.

## The cam part has history on its side (item 589)

Zone 1600 to 2400 rpm, log load 1.0 to 1.3, warm engine, same timing (17.4 to 17.5 degrees) in all these revs:

| Cam map there | Revs | 1st to 3rd gear | 4th and 5th gear |
|---|---|---|---|
| 21 | 20.15 to 20.18 | 12 incidents in 1.6 min | 14 in 6.8 min |
| 14 | 20.19e | 6 in 1.2 min | 0 in 3.3 min |
| 10 (the December plan goes back to this) | 20.18a to 20.19c | 9 in 4.3 min | 1 in 10.4 min |

Less cam went with much less knock, in both groups of gears. **If only one half of the December plan is wanted, this is the half with evidence**; for the highway timing there is none yet (item 588). After the December plan expect about 2 a minute here
in low gears, not zero. Because this zone fills by a few seconds per pull-away, it takes about 3 minutes in it, some weeks of driving, to tell.

## Before flashing the built file (item 590)

`python scripts/check_tune.py "rom/<the new file>.bin"` now also says when one of the four timing maps or one of the two cam maps was forgotten, when the gear tables A, B, C differ, and when the file was started from the 20.19e of
22 November. For a right build of the plan it prints nothing that it does not print for 20.19e itself: duty, cut, feed, gear4.

## Scoring the next drive: one command (item 592)

```
python scripts/score_log.py "logs/<day>" "logs/<next day>"
```

All folders of one rev together. It prints minutes, incidents and a verdict for the highway, for pull-aways in 1st to 3rd and for roll-ons in 4th and 5th, and says whether the full pedal pull is still missing. **"Not enough yet" is
the normal answer at first.** It is stricter than the table above, because it also allows for chance in the old count. "FEWER" on the highway needs at most:

| Minutes in the zone | 10 | 15 | 20 | 30 | 45 | 60 | 90 |
|---|---|---|---|---|---|---|---|
| Incidents | 0 | 1 | 2 | 4 | 7 | 11 | 18 |

Pull-aways: 0 in 1 minute, 3 in 2, 5 in 3, 10 in 5.

**More on this (item 596):** counted per firing, the steps at load 1.0 to 1.3 are no more frequent than the knock flag at load 0.3 to 0.9 and the same rpm, where real knock is unlikely. So all of the highway steps could be the detector
going off by itself. Look at the knock cells first; every log has them since item 610 (`next-steps-with-the-car.md`).

## Both halves in one flash? Yes (item 599)

The cam part does nothing in the highway zone, the timing part nothing in the pull-away zone, and together they are exactly the sum. `score_log.py` scores the two zones apart, so one flash answers both questions.

## On warm days (item 601)

Air temperature changes nothing in what the December plan takes off. But the cam edit ends at 2400 rpm: at 2600 to 2900 rpm and load 1.1 the cam stays at 14°, where 20.19c had 10°. The knocks of August lay at 2000 to 3000 rpm. So watch 2400 to 3000 rpm on the
first warm days; if knock comes there, carry the cam edit on to 3000 rpm.

**If knock comes at 2400 to 3000 rpm on warm days (item 604): the next step, ready to type in.** Rows 2500, 2800 and 3000 rpm, in **both** intake cam maps, the values of 20.19c: load 1.0: 12.50, 1.1: 10.00, 1.2: 10.75, 1.3: 11.75.
Nothing else in the program moves. Do not put it in together with the December plan: it also takes up to 2.7° of cam out at 3100 to 3200 rpm, so the highway score would no longer be about timing alone.

`score_log.py` now has a fourth zone for warm days (item 606): 2400 to 3000 rpm, load 1.0 to 1.2, intake air over 95 °F. Before: 1 incident in 3.9 minutes. If the hot knock of 20.18 came back, MORE would show after about 1.5 minutes in the zone.
