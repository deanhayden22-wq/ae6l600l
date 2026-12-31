# What only the car can tell

One list of every open question that needs a log or a parked read (items 106 to 442). Made by `scripts/trace/car_log_groups.py`; edit the list there.

**How to use it.** One group per drive. Each group fits in one log request beside today's `logs/logcfg.txt` (38 bytes are left of 84, item 386). Ready-to-paste channels: `logs/logcfg_car_groups.txt`. None of these channels has been tried on the car.

**Start with A.** It checks whether code P0108 cuts the boost in a pull (items 358 and 418), the one finding that can cost power.

## A. Full-throttle pull, 3rd and 4th gear

Two pulls to 6000 rpm. The most useful drive. 29 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF9707` | byte | MapCode | Does P0108 set in boost and switch the wastegate off? | 1 with wgdc 0 above 22 psi: yes. 0 in every pull: the 0.58 s at 22.1 psi was not reached | 138 |
| `0xFFFF7CB8` | byte | RevCut | Is a fuel loss near redline the rev cut? | 1 = rev cut active; it ends only under 9.67 psi of boost | 435 |
| `0xFFFF5D07` | byte | BoostOff | Did low IAM and learned knock switch the boost off? | 1 = yes | 126 |
| `0xFFFF8138` | float | KnkSig | How close does the knock signal run to its threshold? | gap to KnkThr large: real quiet; near 0 all the time: noise can trigger it | 411 |
| `0xFFFF8154` | float | KnkThr | same | same | 411 |
| `0xFFFF81AC` | byte | KnkSlot | Which cylinder? | 0, 1, 2, 3 = cylinder 1, 3, 2, 4 | 441 |
| `0xFFFF7E9C` | float | TimCyl4 | How much more timing has cylinder 4? | expect up to 1.05 above logged timing | 441 |
| `0xFFFF3244` | byte | KnkMode | Was the learned knock table wiped in the pull? | low four bits go to 10 (0x0A) and FLKC to 0: wiped, knock was real | 243 |
| `0xFFFF323C` | float | IamStep | same | back to 0.25 = wiped | 243 |
| `0xFFFF8354` | float | PumpDuty | Does the fuel pump run at 100 % under load? | under 100 above 8 psi would be new | 324 |
| `0xFFFF8360` | float | PumpFlow | How far off is the ECU flow estimate? | compare with injector duty after a swap | 324 |

## B. Normal mixed drive with lifts and shifts

Twenty minutes, warm engine. 30 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF63F8` | float | ECU_load | Which load do the tables really use? | expect up to 7 % above logged load | 114 |
| `0xFFFF73B4` | float | TransFuel | Is the extra fuel on a pedal press this term? | FFB minus map follows it: yes | 111 |
| `0xFFFF77C8` | float | CL_tgt | What does closed loop aim at? | about 1.0 warm | 408 |
| `0xFFFF805C` | float | TipPull | Is the short timing drop after a pedal press the stock pull? | equals the drop: yes | 224 |
| `0xFFFF7EC8` | float | ClutPull | Is the timing drop in a quick shift the stock clutch pull? | 7 to 20 while it lasts: yes | 226 |
| `0xFFFF6254` | byte | TipGate | Is tip-in fuel free to act? | 0 with the throttle open: yes | 226 |
| `0xFFFF6790` | byte | RpmMode | Do the maps read a smoothed engine speed on roll-ons? | 1 at part load: yes, compare MapRPM | 133 |
| `0xFFFF679C` | float | MapRPM | same | same | 133 |
| `0xFFFF8558` | float | TqDown | Does the slow torque run-down cause a hang after a lift? | falls over about 1 s at 1500 rpm | 385 |

## C. Overrun: coast in gear from 4000 rpm to idle, five times

Warm engine. 24 bytes.

| Address | Type | Channel | Question | What the answer means | Item |
|---|---|---|---|---|---|
| `0xFFFF7C9A` | byte | CutTier | When does the cut start and end? | 0 none, 1 or 2 part, 4 all injectors | 113 |
| `0xFFFF5FB7` | byte | CutEnd | Does a request from another unit end the cut? | 1 at the end of a cut: yes | 392 |
| `0xFFFF7464` | byte | PostCut | How long is closed loop held off after a cut? | 144 counts down one per firing | 220 |
| `0xFFFF7BCC` | float | PostFuel | Is the extra fuel after a cut applied? | 0.15 = about 2 AFR richer | 220 |
| `0xFFFF43FC` | float | RearO2 | Does the rear sensor end it? | it ends when this goes rich | 220 |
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
| Warm, engine off | `0xFFFF2150` | float | Does the throttle rest position move? | compare on two days with `0xFFFF2158`, `0xFFFF625C` | 338 |

## Not on this list

How it feels, sensor and wiring faults, and anything a dyno or a wideband decides. Those are in `open-issues.md`.
