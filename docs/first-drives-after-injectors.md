# The first drives after new injectors, one page

From corrections items 480, 518, 529, 530, 554, 555, 561 and 570. Numbers are for 1000 cc/min; 680 and 850 react about two thirds and four fifths as much to a wrong dead time.
The edits themselves are in `injector-rescale.md`.

## Before the flash

* `python3 scripts/check_tune.py NEW.bin OLD.bin` must show no swap warning. It finds a half-done worksheet and wrong dead time tables.
* Keep the airflow curve, the cam maps and the throttle stab shape as they are in this rev. Otherwise the steps below cannot be told apart.
* Old values of AFC + AFL (item 984, logs since 11-20): **idle +2.7, 10 g/s −0.8, 28 g/s −1.2 %.** Everything below is the difference to that.
* After the swap `python3 scripts/trace/injector_baseline.py "logs/<folder>"` prints the differences and the nearest mistake. One log shows the big mistakes; for 3 % take three logs.

## The steps

| # | Do | Look at | Good | Not good |
|---|---|---|---|---|
| 1 | Cold start | does it run through the first 45 s? | starts and idles | catches, then stumbles: dead time table too short. Black smoke: too long |
| 2 | Warm up, one idle under 1100 rpm at a standstill | `avcs` | 0 when cold, moves later in the drive | the cams stay parked until this idle has happened |
| 3 | One minute each: idle, 10 g/s, 28 g/s, closed loop | AFC + AFL less the old values | within 3 % at all three | read the table below, correct, flash, start again at 1 |
| 4 | Some gentle throttle stabs at 2500 rpm | wideband | like before | rich dip, 1.8 times the stab fuel: the tables in ms were left out |
| 5 | Half an hour of normal driving | `injector_errors_from_logs.py "logs/<folder>" --cc <number set>` | flow within 3 %, dead time within 0.03 ms | correct with its two numbers |
| 6 | Full pedal, 3rd gear, short, 40 s or more after a start | wideband against the command | as lean or rich as before the swap | see "full pedal" below. Lift at once if it is leaner than before |

## What step 3 means (change of AFC + AFL in %)

| Mistake | Idle | 10 g/s | 28 g/s | First full pedal |
|---|---|---|---|---|
| Dead time table 0.2 ms too short | +28 | +22 | +11 | 3 % lean |
| Dead time table 0.1 ms too short | +16 | +11 | +5 | 1 % lean |
| Dead time table 0.1 ms too long | −16 | −10 | −6 | 1 % rich |
| Dead time table 0.2 ms too long | −31 | −21 | −13 | 3 % rich |
| **Injectors 10 % smaller than set** | +13 | +10 | +10 | **12 % lean** |
| Injectors 10 % bigger than set | −10 | −8 | −10 | 10 % rich |
| Axes in ms not scaled | −2 | **+10** | −3 | 1 % lean |
| Tables in ms not scaled | 0 | 0 | 0 | 0, but 1.8 times the stab fuel |

* **Falls from idle to 28 g/s:** dead time. **The same everywhere:** flow number. **Only the middle is off:** the axes.
* **Full pedal:** only the flow number matters there, and no code warns before 24 %. That is why step 3 comes first.
* **No warning lamp is not a good sign,** just no sign (item 555).
