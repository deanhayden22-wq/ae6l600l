# Boost control

Rewritten 2026-12-31 (corrections item 573) for 20.19e, the rev on the car until 2026-12-31 (20.19f has the same boost tables), with stock beside it. The values are read from the ROMs by
`scripts/trace/emu_boost_page.py`, which also works the duty out from the tables and compares it with the program in a full pull: same within 0.8 % at nine of ten steps.
The older page described two idle air tasks (`0x054852`, `0x0549FA`) as boost control. They are not (items 142, 154, 412); git keeps the old text.

## How it works

Every 64 ms (`0x01383C`):

1. **Target** (`0x0139F0`): "Target Boost" by rpm and requested torque, times three compensations. `[5CA4]` = target less outside pressure.
   The table is an absolute pressure, so the boost shown rises by as much as the outside pressure falls (item 908).
2. **Limit** `[5CC4]`: "Max Wastegate Duty" times its compensations, never over **80 %** (stock 90). Cells over 80 act as 80.
3. **Duty** `[5C98]` (`0x013D58`): "Initial Wastegate Duty" times the same compensations + P + I, between 0 and the limit.
4. **P and I** (`0x013B98`) come from the boost error. Both are 0 while the target is under 12 psi; from 13 psi they work; between, the last state stays.

All three maps are read at the **requested torque**, so a change of the pedal map moves the place where they are read. From 4th gear up the torque limit of 350
holds the request between two columns (350 and 360): 4th tests other cells than 3rd (item 553).
The valve gets the duty within 0.01 %; under 1.27 % it is fully off, over 98.75 % fully on (item 364). Frequency 25.0 Hz (stock 15.3).

## Tables

| Table | Address | 20.19e | Stock |
|---|---|---|---|
| Target Boost | `0xC1340` | rpm x requested torque | changed |
| Initial Wastegate Duty | `0xC1150` | rpm x requested torque | changed |
| Max Wastegate Duty | `0xC0F58` | rpm x requested torque | changed |
| Target compensation, intake air | `0xC0E3C` | 0 from 32 °F, −5 % at 14, −15 % at −4 | 0 from 68 °F |
| Target compensation, outside pressure | `0xC0EC4` | 0 from 13.9 psi; −14 % at 13.0 psi from 5000 rpm | |
| Target compensation, coolant; 1st gear | `0xC0CF4`; `0xC0C0C` | 0 everywhere | same |
| Duty compensation, intake air | `0xC0C94` | 0 from 50 °F, −15 % at 30, −26 % at 16 | +12 % from 122 °F |
| Duty compensation, coolant | `0xC0CB4` | **−100 % up to 50 °F**, 0 from 68 °F | 0 everywhere |
| Duty compensation, outside pressure | `0xC0E7C` | 0 from 13.9 psi; at 13.0 +25 % at 4000 rpm, −25 % from 5000 | |
| P by boost error | `0xC0D28` | see below | |
| I down, I up by boost error | `0xC0D60`, `0xC0D98` | see below | |
| P and I work from | `0xC0BD4` | 12.0 off, 13.0 on (psi of target) | 4.06, 5.03 |
| I goes down under | `0xC0BDC` | +0.1 psi of error | 0 |
| I range | `0xC0BF0` | −90 to **+5 %** | −90 to +15 |
| Boost Limit (Fuel Cut) | `0xD2560` | 40.0 psi absolute from 13.9 psi outside | 31.9 |

```
P            error, psi  -3.00  -2.00  -1.00   0.00   0.58   1.10   2.02   4.00   8.00
  20.19c/e   duty, %    -15.07 -10.00  -5.01   0.01   1.92   3.50   5.77   9.51  15.08
  stock      error      -3.09  -1.55  -0.77  -0.39   0.00   0.39   0.77   1.55   3.09
             duty       -8.00  -3.00  -1.00  -0.50   0.00   0.50   1.00   3.00   8.00
I down       error      -4.64  -3.87  -3.09  -2.32  -1.55  -0.77  -0.39  -0.19  -0.01
  20.19c/e   per step   -1.00  -0.75  -0.55  -0.35  -0.20  -0.10  -0.05  -0.03  -0.02
I up         error       0.00   0.19   0.39   0.77   1.55   2.32   3.19   3.97   4.00
  20.19c/e   per step    0.00   0.04   0.07   0.14   0.28   0.45   0.70   1.00   0.00
```

There is no D part. I does not grow while the duty is at its limit or the error is over 4 psi, and every lift sets it to 0.

## What switches the duty off

Duty, P and I go to 0 together:

* pedal released, or engine stopped;
* **knock:** IAM under 0.50 and two cells of the learned knock table under −2.0, and IAM not being learned at that moment; back when IAM reaches 0.65 (items 126, 456, 492);
* **P0108:** manifold pressure over 36.48 psi absolute (22.1 psi of boost) for 0.58 s (items 418, 478). In 20.19c a good pull in 3rd can set it; 20.19e (18 psi) is clear of it;
* wastegate valve codes P0245 / P0246, from a status byte `[97F9]` of the output chip, not from any table (items 141, 207 to 209);
* P0244, when the boost-limit fuel cut acts. In 20.19c/e/f it cannot above about 2300 rpm with 13.7 psi or more outside: P0108 comes first. Below either it can (note in item 418). It works with the limit at 21 psi **and** the wait byte `0x0CBC0D` at 5 (item 517);
* some other sensor codes: [sensor-failures.md](sensor-failures.md).

## For the tune

| Question | Answer | Item |
|---|---|---|
| Lower boost | not by "Target Boost" alone: at 12.5 psi or less P and I are off and boost goes to 18 to 22 psi. Lower the 12 / 13 psi threshold and the start duty too | 530 |
| More boost | the injectors end first (about 23 psi at 5200 rpm, 19 at 5600, 15.5 at 6000); after an injector swap P0108 at 22.1 psi | 519, 535, 544 |
| Cold air | duty and limit shrink under 50 °F (−13 % at 32 °F); the target stays until 32 °F | 511 |
| Hot air | nothing is taken off | 551 |
| Height | the target is an absolute pressure: at 1000 m 1.7 psi more boost at 4000 rpm, 2.7 less at 6000 | 482 |
| Is 80 % the limit? | only a test with 80 against 90 can tell, 6 to 40 pulls a side | 516 |
| How close does the loop get? | with a turbo model it overshoots 0 to 2.2 psi, then stays within 0.5 | 478 |
| Which table is in charge at which rpm | [full-pedal-limits.md](full-pedal-limits.md) | 465 |
| Slow boost at low rpm | from 2400 to 3200 rpm the duty is at its limit of 80 % while boost is short; under that the start table alone counts | 465 |

**To log:** f32 `0xFFFF620C` (pressure, mmHg absolute; the logged MAP stops at 36.98 psi), `0xFFFF5CA4`, `0xFFFF5C98`, `0xFFFF5CC4`, `0xFFFF5CAC` (P), `0xFFFF5CB0` (I).

Dead in all three ROMs: "Boost disable during fuel cut" (needs 12,800 rpm), the 1st gear target compensation (0 %).
