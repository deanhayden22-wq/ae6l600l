# What only the car can tell

One list of every open question that needs a log or a parked read (items 106 to 595). Made by `scripts/trace/car_log_groups.py`; edit the list there.

**How to use it.** One group per drive. `logs/logcfg.txt` asks for 64 of 84 bytes (item 386) since the "Knock" block came in, so 20 are left. **Fit as they are:** C, F, I, J. **Take the whole "Knock" block (18 bytes) out of `logcfg.txt` first:** A, B, D, E, G, H. For G it is easier to leave the block in and paste only KnkCnt1 to KnkCnt4 and KnkTrans (5 bytes); the rest of G is the block itself. Ready-to-paste channels: `logs/logcfg_car_groups.txt`. None of these channels has been tried on the car.

**Start with A.** It checks whether code P0108 cuts the boost in a pull (items 358 and 418), the one finding that can cost power.

## A. Full-throttle pull, 3rd and 4th gear

Two pulls to 6000 rpm. The most useful drive. 32 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF9707` | byte | MapCode | Does P0108 set in boost and switch the wastegate off? | 1 with wgdc 0 above 22 psi: yes. 0 in every pull: the 0.58 s at 22.1 psi was not reached | 138 |
| `0xFFFF7CB8` | byte | RevCut | Is a fuel loss near redline the rev cut? | 1 = rev cut active; it ends only under 9.67 psi of boost | 435 |
| `0xFFFF5D07` | byte | BoostOff | Did low IAM and learned knock switch the boost off? | 1 = yes | 126 |
| `0xFFFF8138` | float | KnkSigA | How close does the knock signal run to its threshold? | gap to KnkThrA large: real quiet; near 0 all the time: noise can trigger it | 411 |
| `0xFFFF8154` | float | KnkThrA | same | same | 411 |
| `0xFFFF81AD` | byte | KnkA1 | Which cylinder knocks, also above 6100 rpm where FBKC stays 0? | knocks of cylinder 1 since the ECU started | 532 |
| `0xFFFF81AE` | byte | KnkA2 | same | cylinder 2 | 532 |
| `0xFFFF81AF` | byte | KnkA3 | same | cylinder 3 | 532 |
| `0xFFFF81B0` | byte | KnkA4 | same | cylinder 4 | 532 |
| `0xFFFF7E9C` | float | TimCyl4 | How much more timing has cylinder 4? | expect up to 1.05 above logged timing | 441 |
| `0xFFFF3244` | byte | KnkMode | Was the learned knock table wiped in the pull? | low four bits go to 10 (0x0A) and FLKC to 0: wiped, knock was real | 243 |
| `0xFFFF323C` | float | IamStep | same | back to 0.25 = wiped | 243 |
| `0xFFFF8354` | float | PumpDuty | Does the fuel pump run at 100 % under load? | under 100 above 8 psi would be new | 324 |
| `0xFFFF8360` | float | PumpFlow | How far off is the ECU flow estimate? | compare with injector duty after a swap | 324 |

## B. Normal mixed drive with lifts and shifts

Twenty minutes, warm engine. 27 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF63F8` | float | ECU_load | Which load do the tables really use? | expect up to 7 % above logged load | 114 |
| `0xFFFF77C8` | float | CL_tgt | What does closed loop aim at? | about 1.0 warm | 408 |
| `0xFFFF805C` | float | TipPull | Is the short timing drop after a pedal press the stock pull? | equals the drop: yes | 224 |
| `0xFFFF6254` | byte | TipGate | Is tip-in fuel free to act? | 0 with the throttle open: yes | 226 |
| `0xFFFF7C5C` | byte | TipCount | How many tip-in pulses come on a stab, and while the car rocks in 2nd gear? | goes up by one per pulse; expect about 5 on a stab | 495 |
| `0xFFFF7C3C` | float | TipAmt | same | microseconds added per pulse | 495 |
| `0xFFFF6790` | byte | RpmMode | Do the maps read a smoothed engine speed on roll-ons? | 1 at part load: yes, compare MapRPM | 133 |
| `0xFFFF679C` | float | MapRPM | same | same | 133 |
| `0xFFFF8558` | float | TqDown | Does the slow torque run-down cause a hang after a lift? | falls over about 1 s at 1500 rpm | 385 |

## C. Overrun: coast in gear from 4000 rpm to idle, five times

Warm engine. 15 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF7C9A` | byte | CutTier | When does the cut start and end? | 0 none, 1 or 2 part, 4 all injectors | 113 |
| `0xFFFF5FB7` | byte | CutEnd | Does a request from another unit end the cut? | 1 at the end of a cut: yes | 392 |
| `0xFFFF7912` | byte | RearTrim | Is the lean-step fuel correction ever armed? | 0 always: it never acts | 152 |
| `0xFFFF77D8` | float | LeanStep | same | -0.06 for a moment: it acts | 152 |
| `0xFFFF89C8` | float | IdlePcor | Is the pressure correction behind a dip when coasting to a stop? | moves together with the dip: yes | 309 |
| `0xFFFF89B8` | float | IdlePwant | same | wanted pressure, compare with MAP | 309 |

## D. Highway, 10 minutes

Steady 65 to 75 mph, once with cruise control. 23 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF90A8` | float | CruiseW | How often do the Cruise maps apply? | 0 = Cruise, 1 = Non-Cruise | 219 |
| `0xFFFF90BE` | byte | CruiseReq | same | 1 = cruise maps asked for | 219 |
| `0xFFFF6155` | byte | CCtorque | Does cruise control ask for full torque on hills? | 1 = its torque request is active | 332 |
| `0xFFFF60AC` | float | CCreq | same | size of the request | 332 |
| `0xFFFF9184` | float | CamErr | How well do the cams follow? | near 0 when steady: good. A lasting error late in the drive: that cam or valve is slow | 413 |
| `0xFFFF9288` | float | CamHold | same | hold duty, compare early and late in the drive | 413 |
| `0xFFFF9FC9` | byte | Rough | Does the engine come near the misfire limit? | counts in 200 turns; 0 is good | 331 |
| `0xFFFF9FD1` | byte | Mis1 | Misfires of cylinder 1 | 0 is good | 322 |
| `0xFFFF9FD2` | byte | Mis2 | cylinder 2 | 0 is good | 322 |
| `0xFFFF9FD3` | byte | Mis3 | cylinder 3 | 0 is good | 322 |
| `0xFFFF9FD4` | byte | Mis4 | cylinder 4 | 0 is good | 322 |

## E. Warm idle, 3 minutes

After a drive, no A/C. 34 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF320C` | float | IdlT1 | Is one cylinder weak? Timing trims of cylinder 1 to 4 | one at its limit: look at that cylinder | 225 |
| `0xFFFF3214` | float | IdlT2 | same | same | 225 |
| `0xFFFF321C` | float | IdlT3 | same | same | 225 |
| `0xFFFF3224` | float | IdlT4 | same | same | 225 |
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

## G. Knock: half pedal in top gear from 2600 to 3400 rpm, then a third-gear pull

Roll into it several times. Settles if a single logged knock is real or noise. 22 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF81AD` | byte | KnkCnt1 | Which cylinder knocks? The ECU keeps a count for each one; a knock between two log rows is not lost | cylinder 1, knocks since the ECU started, 254 then 0. Look at which one goes up when FBKC or FLKC steps down; the total says nothing, light load counts too (item 533) | 532 |
| `0xFFFF81AE` | byte | KnkCnt2 | same | cylinder 2 | 532 |
| `0xFFFF81AF` | byte | KnkCnt3 | same | cylinder 3 | 532 |
| `0xFFFF81B0` | byte | KnkCnt4 | same | cylinder 4 | 532 |
| `0xFFFF7BE2` | byte | KnkTrans | Is knock in a pull kept out of learning? | 1 while the engine gains speed: FBKC only | 473 |
| `0xFFFF8234` | byte | KnkHold | same | 1 = learning closed, FBKC answers; 0 = FLKC answers | 473 |
| `0xFFFF8138` | float | KnkSig2 | How close does the knock signal run to its threshold? | as in A | 411 |
| `0xFFFF8154` | float | KnkThr2 | same | as in A | 411 |
| `0xFFFF81D0` | byte | KnkG0 | Is a single knock only the sensor gain stepping? | gain step of firing slot 0 (cylinder 1); a knock right after it changes: the step, not the engine | 532 |
| `0xFFFF81D1` | byte | KnkG1 | same | gain step of firing slot 1 (cylinder 3); a knock right after it changes: the step, not the engine | 532 |
| `0xFFFF81D2` | byte | KnkG2 | same | gain step of firing slot 2 (cylinder 2); a knock right after it changes: the step, not the engine | 532 |
| `0xFFFF81D3` | byte | KnkG3 | same | gain step of firing slot 3 (cylinder 4); a knock right after it changes: the step, not the engine | 532 |
| `0xFFFF81B6` | byte | KnkR0 | same | range offset of slot 0, 0 or 55 | 532 |
| `0xFFFF81B7` | byte | KnkR1 | same | range offset of slot 1, 0 or 55 | 532 |
| `0xFFFF81B8` | byte | KnkR2 | same | range offset of slot 2, 0 or 55 | 532 |
| `0xFFFF81B9` | byte | KnkR3 | same | range offset of slot 3, 0 or 55 | 532 |

## H. Boost and duty: full-throttle pulls in 20.19e

For the 80 against 90 % duty test, 6 or more pulls a side. Also a pull in air under 45 F (item 511). 26 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF620C` | float | MAPabs | Is there more boost at 90 % duty than at 80 %? | mmHg absolute; the standard channel stops at 18.4 psi | 516 |
| `0xFFFF5C98` | float | DutyOut | same | final duty | 516 |
| `0xFFFF5CC4` | float | DutyMax | same | limit in force; duty equal to it: the limit decides | 516 |
| `0xFFFF5CAC` | float | DutyP | Does the correction act? | 0 all the time: it is off (target under 12 psi, item 530) | 516 |
| `0xFFFF5CB0` | float | DutyI | same | same | 516 |
| `0xFFFF5CA4` | float | BoostTgt | same | mmHg over the outside pressure | 516 |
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

## Drives that need no extra channel

| Drive | Question | Item |
|---|---|---|
| One full-pedal pull with both wastegate duty tables at 0 | What pressure does the wastegate spring hold? No map goes below it | 530 |
| A full pull in air under 45 F | Does the smaller duty limit cost spool? | 511 |
| A normal summer drive with the car as it is | Is the light load tilt the season or a change to the car? | 528 |

## Parked reads

| When | Address | Type | Question | What the answer means | Item |
|---|---|---|---|---|---|
| Engine off, key on | `0xFFFF2060` | byte | Has the ECU ever had an internal fault? | 0 = none since the battery was connected; else read 12 bytes per entry from `0xFFFF2064` | 372 |
| Engine off, key on | `0xFFFF6C4C` | byte | Has a self-test ever failed? | 128 or more = a stored fault number; `0xFFFF6C4D` is the second | 321 |
| Right after a hard drive, before key-off | `0xFFFF5BAE` | byte | Did the ECU run out of time? 13 bytes | all 0 = never | 398 |
| After any flash, before a drive | `0xFFFFA374` | byte | Are all code tests finished? | 0 = yes | 344 |
| With a misfire code, before clearing | `0xFFFF259C` | float | Where did it misfire? | rpm; load % at `0xFFFF25A4`, coolant at `0xFFFF25AC` | 342 |
| When logged speed stands at 6.2 mph | `0xFFFF5E40` | byte | Is it the network fault? | 1 = yes; needs a restart | 388 |
| When the CRUISE lamp blinks | `0xFFFF20DA` | byte | Why is cruise refused? | reason number, see item 287 | 333 |
| Once, before the first RAM patch | `0xFFFFB740` | float | Is the free RAM really unused? | 0, and `0xFFFFB900`, `0xFFFFBC00`, `0xFFFFBEF0` too | 472 |
| Warm, engine off | `0xFFFF2150` | float | Does the throttle rest position move? | compare on two days with `0xFFFF2158`, `0xFFFF625C` | 338 |

## Not on this list

How it feels, sensor and wiring faults, and anything a dyno or a wideband decides. Those are in `open-issues.md`.
