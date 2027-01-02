# What only the car can tell

One list of every open question that needs a log or a parked read (items 106 to 954). Made by `scripts/trace/car_log_groups.py`; edit the list there.

**Normal drives need nothing from this page.** `logs/logcfg.txt` asks for 75 of 84 bytes and covers a pull, the highway and knock at once (items 608, 610). The old group G (knock) is part of it now.

**For a special test:** take the SWAP block (18 bytes, marked) out of `logcfg.txt` and paste one group of `logs/logcfg_car_groups.txt` in its place. Every group is 18 bytes or less, so the log stays as fast. Put the block back afterwards. None of these channels has been tried on the car.

**Code P0108 in a pull** (items 358 and 418), the one finding that can cost power, shows in every log: wgdc at 0 while MAP stays high. It comes back as soon as pressure is under the limit (item 900), so look for short pieces.

## A. Full-throttle pull, 3rd and 4th gear

Two pulls to 6000 rpm. The most useful drive. 16 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF7E9C` | float | TimCyl4 | How much more timing has cylinder 4? | expect up to 1.05 above logged timing | 441 |
| `0xFFFF323C` | float | IamStep | Was the learned knock table wiped in the pull? | back to 0.25 = wiped; compare KnkMode | 243 |
| `0xFFFF8354` | float | PumpDuty | Does the fuel pump run at 100 % under load? | under 100 above 8 psi would be new | 324 |
| `0xFFFF8360` | float | PumpFlow | How far off is the ECU flow estimate? | compare with injector duty after a swap | 324 |

## B1. Normal mixed drive with lifts and shifts

Twenty minutes, warm engine. 13 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF77C8` | float | CL_tgt | What does closed loop aim at? | about 1.0 warm | 408 |
| `0xFFFF805C` | float | TipPull | Is the short timing drop after a pedal press the stock pull? | equals the drop: yes | 224 |
| `0xFFFF7C3C` | float | TipAmt | How much fuel does a tip-in pulse add? | microseconds added per pulse; TipCount goes up with each and is 0 again 0.18 s after the last; expect about 5 on a stab | 495 |
| `0xFFFFAD44` | byte | CodeLamp | Is a trouble code stored? | 1 = yes, or it was and three good drives have not passed. 0 = no code is changing timing, boost or cams; the front sensor codes can show as 0 | 1707 |

## B2. Normal mixed drive: load, engine speed and torque the maps use

Same drive, other channels. 9 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF63F8` | float | ECU_load | Which load do the tables really use? | expect up to 7 % above logged load | 114 |
| `0xFFFF6790` | byte | RpmMode | Do the maps read a smoothed engine speed on roll-ons? | 1 at part load: yes, compare MapRPM | 133 |
| `0xFFFF679C` | float | MapRPM | same | same | 133 |

## C. Overrun: coast in gear from 4000 rpm to idle, five times

Warm engine. 14 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF5FB7` | byte | CutEnd | Does a request from another unit end the cut? | 1 at the end of a cut: yes | 392 |
| `0xFFFF7912` | byte | RearTrim | Is the lean-step fuel correction ever armed? | 0 always: it never acts | 152 |
| `0xFFFF77D8` | float | LeanStep | same | -0.06 for up to 15 s after a fuel cut, 140 s after one of over 5 s (already seen in the mixture) | 152, 928, 932 |
| `0xFFFF89C8` | float | IdlePcor | Is the pressure correction behind a dip when coasting to a stop? | moves together with the dip: yes | 309 |
| `0xFFFF89B8` | float | IdlePwant | same | wanted pressure, compare with MAP | 309 |

## D1. Highway, 10 minutes

Steady 65 to 75 mph, once with cruise control. 10 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF90A8` | float | CruiseW | How often do the Cruise maps apply? | 0 = Cruise, 1 = Non-Cruise | 219 |
| `0xFFFF90BE` | byte | CruiseReq | same | 1 = cruise maps asked for | 219 |
| `0xFFFF6155` | byte | CCtorque | Does cruise control ask for full torque on hills? One old log shows up to 290 (item 911) | 1 = its torque request is active | 332 |
| `0xFFFF60AC` | float | CCreq | same | size of the request | 332 |

## D2. Highway: cams and misfires

Same drive, other channels. 13 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF9184` | float | CamErr | How well do the cams follow? | near 0 when steady: good. A lasting error late in the drive: that cam or valve is slow | 413 |
| `0xFFFF9288` | float | CamHold | same | hold duty, compare early and late in the drive | 413 |
| `0xFFFF9FC9` | byte | Rough | Does the engine come near the misfire limit? | counts in 200 turns; 0 is good | 331 |
| `0xFFFF9FD1` | byte | Mis1 | Misfires of cylinder 1 | 0 is good | 322 |
| `0xFFFF9FD2` | byte | Mis2 | cylinder 2 | 0 is good | 322 |
| `0xFFFF9FD3` | byte | Mis3 | cylinder 3 | 0 is good | 322 |
| `0xFFFF9FD4` | byte | Mis4 | cylinder 4 | 0 is good | 322 |

## E1. Warm idle, 3 minutes

After a drive, no A/C. 16 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF320C` | float | IdlT1 | Is one cylinder weak? Timing trims of cylinder 1 to 4 | one at its limit: look at that cylinder | 225 |
| `0xFFFF3214` | float | IdlT2 | same | same | 225 |
| `0xFFFF321C` | float | IdlT3 | same | same | 225 |
| `0xFFFF3224` | float | IdlT4 | same | same | 225 |

## E2. Warm idle: fuel trims and limits

Same idle, other channels. 18 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF31BC` | float | IdlF1 | Fuel trims of cylinder 1 to 4 | one at its limit: that injector or cylinder | 225 |
| `0xFFFF31C4` | float | IdlF2 | same | same | 225 |
| `0xFFFF31CC` | float | IdlF3 | same | same | 225 |
| `0xFFFF31D4` | float | IdlF4 | same | same | 225 |
| `0xFFFF89EB` | byte | IdlLimA | Does idle control reach its limits? | only useful if idle misbehaves | 326 |
| `0xFFFF89ED` | byte | IdlLimB | same | same | 326 |

## F. Cold start, first 60 seconds

Overnight cold engine; start the logger at key-on. 14 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF8E7E` | byte | AirValve | When do the cold-start air valves close? | 0 = shut; expect 20 s after the start, or when the car moves | 415 |
| `0xFFFF7FBC` | float | ColdTim | Direct proof of the cold-start retard (already seen in the timing) | expect about 20 within 12 s, then 0 | 464 |
| `0xFFFF6458` | float | Tumble1 | Do both tumble valves move? | 0 shut, 100 open | 222 |
| `0xFFFF645C` | float | Tumble2 | same | one stuck: that valve | 222 |
| `0xFFFF90BE` | byte | CruiseReq2 | same | 1 = asked to open or shut | 222 |

## H. Boost and duty: full-throttle pulls in 20.19e

For the 80 against 90 % duty test, 6 or more pulls a side. Also a pull in air under 45 F (item 511). 14 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF620C` | float | MAPabs | Is there more boost at 90 % duty than at 80 %? | mmHg absolute; the standard channel stops at 18.4 psi | 516 |
| `0xFFFF5C98` | float | DutyOut | same | final duty | 516 |
| `0xFFFF5CC4` | float | DutyMax | same | limit in force; duty equal to it: the limit decides | 516 |
| `0xFFFF9718` | byte | FlapOff | Does a tumble valve read as shut switch the boost off? | 1 = boost off by this | 468 |
| `0xFFFF647C` | byte | FlapShut | same | 1 = read as shut | 468 |

**First pull, to test the edits of 20.19e** (item 545): 3rd gear, full pedal from 2500 rpm, off the pedal at 5200. Beside the channels above log
FBKC, FLKC, wideband and injector time. In the program with a turbo model, 14.4 psi outside:

| rpm | Target psi | Boost psi | Duty % | Timing | Injectors open % |
|---|---|---|---|---|---|
| 3200 | 18.3 | 5 | 80 | 16.6 | 30 |
| 3600 | 18.3 | 11 | 75 | 14.7 | 42 |
| 4000 | 18.3 | 18 to 20 | 55 to 64 | 11.2 | 68 |
| 4400 | 18.3 | 18 to 19 | 56 to 65 | 11.4 | 73 |
| 4800 | 18.3 | 18 to 19 | 55 to 64 | 11.5 | 79 |
| 5200 | 18.3 | 18 to 19 | 54 to 64 | 12.6 | 85 |

Boost clearly under target with duty at 65: the max duty table holds it. Over 20 psi for longer than half a second: stop.

In 4th gear (item 553) the same numbers hold, except that boost is there from 3600 rpm, so timing is 14.2 at 3200 rpm and 10.7 at 3600. It tests other cells
(the 350 columns) and stays at full boost for 6 s instead of 2.5.

## I. First drives with the new injectors

Half an hour, warm, with idle and steady 30 to 60 mph. Then run `scripts/trace/injector_errors_from_logs.py` (item 529). 12 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF4130` | float | BattV | Is dead time right at other battery voltages? | trims that move with voltage: that dead time column is off | 529 |
| `0xFFFF7D8C` | float | PulseC3 | How much wider does cylinder 3 run than the logged cylinder 1? | microseconds with dead time; 3 to 4 % wider from 5600 rpm is normal | 514 |
| `0xFFFF8360` | float | PumpFlow2 | Is the fuel pump estimate right after the swap? | far from injector duty: 0x0C14D0 was not scaled (item 518) | 324 |

## J. Defrost on and off on the highway

5th gear, steady, load about 1.0: two minutes on, two minutes off, three times. 9 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF5BE2` | byte | ACcomp | Does the mixture follow the air conditioning compressor? | 1 = compressor on; wideband over command moves with it: pump voltage or grounds, not the program | 595 |
| `0xFFFF8354` | float | PumpDuty2 | same | 100 the whole time at load 1.0; compare only rows with the same duty | 595 |
| `0xFFFF4130` | float | BattV2 | same | volts; a drop with the compressor on that goes with a leaner wideband: pump voltage | 595 |

## K. One lift of more than 6 s in gear, then two minutes of steady driving

Warm engine, three times. 15 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF43FC` | float | RearO2 | Why does the ECU hold the richer aim after a long lift? | rear sensor voltage: slow to rise after the lift = the sensor, see code P013F | 932 |
| `0xFFFFA4DD` | byte | RearTest | same | state of the rear sensor test | 932 |
| `0xFFFF7824` | 16 bit | LeanCnt | same | counter of the richer aim | 928, 932 |
| `0xFFFF77D8` | float | LeanStep2 | same | -0.06 while the richer aim is on | 928, 932 |
| `0xFFFF40D0` | float | FrontV | Is the front oxygen sensor getting slow? | voltage before the ECU speed limit: it should jump within 0.1 s when fuel comes back | 954 |

## L. Warm idle and a few stops, compressor on and off

Ten minutes, best on the first drives after a flash. 14 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF345C` | float | AirLearn | How much idle air has the ECU learned? | near 0 after a flash; engine speed dips on a clutch-in go with a low value | 910, 930, 933 |
| `0xFFFF346C` | 16 bit | AirLearnN | same | counts up while it learns | 933 |
| `0xFFFF8A14` | float | AirLearnU | same | the part in use now | 910, 930 |
| `0xFFFF8A50` | float | AirAC | What does the compressor add? | steps up with the compressor | 910 |

## M. Cold drive-away, first 3 minutes

Overnight cold engine; once with the compressor off, once with defrost on. 12 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF7FBC` | float | ColdTim2 | When does the cold-start retard end? | half a second after the pedal is pressed | 920, 926 |
| `0xFFFF63D4` | float | AirSum | same | grams of air since the start, held during fuel cuts | 920 |
| `0xFFFF8000` | float | ColdTim3 | Is the second retard hidden by the compressor? | 4.92 with the compressor off, 0 with it on (ACon in logcfg.txt) | 926, 938 |
| `0xFFFF63D4` | float | AirSum | same | grams of air since the start | 920 |
| `0xFFFF8000` | float | ColdTim3 | Is the second retard hidden by the compressor? | 4.92 with the compressor off, 0 with it on | 926, 938 |

## N. Town driving with shifts and lifts: sudden timing drops

Fifteen minutes, warm. 12 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF805C` | float | TipPull2 | Which drops are the pull after a pedal press? | equals the drop: this one | 915 |
| `0xFFFF8028` | float | LiftPull | Which are the clutch-lift pull? | equals the drop: this one | 462, 922 |
| `0xFFFF7EC8` | float | CoastTim | Which are the coasting timing? | equals logged timing: this one | 226, 922 |

## Drives that need no extra channel

| Drive | Question | Item |
|---|---|---|
| Any drive, `logcfg.txt` as it is | Is `0xFFFF65C0` the neutral switch, and is the air conditioning rule right? `python3 scripts/after_a_drive.py "logs/<folder>"` says it | 901, 1258, 1277 |
| One full-pedal pull with both wastegate duty tables at 0 | What pressure does the wastegate spring hold? No map goes below it | 530 |
| A full pull in air under 45 F | Does the smaller duty limit cost spool? | 511 |
| A normal summer drive with the car as it is | Is the light load tilt the season or a change to the car? | 528 |
| An hour of mixed driving with lifts and presses, `logcfg.txt` as it is | Is the knock in the first second after a pedal press real? `python3 scripts/knock_or_noise.py "logs/<folder>"` says it | 1209 |
| The same hour of driving | Is one cylinder loud all the time under load? `python3 scripts/loud_cylinder.py "logs/<folder>"` says it | 1790 |

## Parked reads

| When | Address | Type | Question | What the answer means | Item |
|---|---|---|---|---|---|
| Engine off, key on | `0xFFFF2060` | byte | Has the ECU ever had an internal fault? | 0 = none since the battery was connected; else read 12 bytes per entry from `0xFFFF2064` | 372 |
| Engine off, key on | `0xFFFF6C4C` | byte | Has a self-test ever failed? | 128 or more = a stored fault number; `0xFFFF6C4D` is the second | 321 |
| Right after a hard drive, before key-off | `0xFFFF5BAE` | byte | Did the ECU run out of time? 13 bytes | all 0 = never | 398 |
| After any flash, before a drive | `0xFFFFA374` | byte | Are the code tests of this drive finished? (not P0171, P0172 and misfire) | 0 = yes | 344, 1612 |
| With a misfire code, before clearing | `0xFFFF259C` | float | Where did it misfire? | rpm; load % at `0xFFFF25A4`, coolant at `0xFFFF25AC` | 342 |
| When logged speed stands at 6.2 mph | `0xFFFF5E40` | byte | Is it the network fault? | 1 = yes; needs a restart | 388 |
| When the CRUISE lamp blinks | `0xFFFF20DA` | byte | Why is cruise refused? | reason number, see item 287 | 333 |
| Once, before the first RAM patch: one drive with a key-off, `logs/logcfg_ram_check.txt` | `0xFFFFB740` | float | Is the free RAM really unused? | 0, and `0xFFFFB900`, `0xFFFFBC00`, `0xFFFFBEF0` too; the file also reads five cells from `0xFFFF3D20` to `0xFFFF3FE4`, which must never change | 472 |
| Warm, engine off | `0xFFFF2150` | float | Does the throttle rest position move? | compare on two days with `0xFFFF2158`, `0xFFFF625C` | 338 |

## Not on this list

How it feels, sensor and wiring faults, and anything a dyno or a wideband decides. Those are in `open-issues.md`.
