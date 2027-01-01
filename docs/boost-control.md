# Boost control

Captured 2026-05-04. Full disassembly is in
`disassembly/analysis/boost_control_analysis.txt` (430 lines) — this
page is the navigation layer + tuning-relevant summary.

**Values on this page** were re-read on 2026-10-11 from **rev 20.19c**
(`rom/AE5L600L 20g rev 20.19c.bin`, the rev on the car, md5 `92cae827…`)
through `scripts/defs.py`, with stock (`rom/ae5l600l.bin`) alongside where it
differs. Identities come from the definition XMLs. Corrections items 98 and 99.

> **⚠ Superseded in part, 2026-11-29 (corrections items 126 and 130).** The boost control law is
> decoded from bytes in `disassembly/analysis/boost_control_trace.txt`: the runner is `0x01383C` (64-tick
> task `0x04A03E`), the duty law `0x013D58`, Turbo Dynamics `0x013B98`, and the duty is f32 `0xFFFF5C98`.
> **"Task 51 @ `0x054852`" below is not boost control**: its output `0xFFFF8B5C` is an addend of the idle
> air demand (item 130), decoded in item 142 (`idle_air_sum_terms_trace.txt`): a pull-away term that adds air
> for an engine-speed sag at ≤ 4 km/h with the pedal off its closed position, 0 .. 10, gone within seconds of
> moving off. Read item 126 before using anything on this page; the table values re-read on
> 2026-10-11 are still right as values.

## Architecture

> **Read this first (item 456).** The two "tasks" described in this section are idle air, not boost (items 142, 154, 412).
> The real chain: target `0x0139F0` and law `0x013D58`, both run by `0x01383C` every 64 ms; result `0xFFFF5C98` (item 126).
> The text below is kept as history.

Two periodic scheduler tasks plus a reset:

- **Task 51 — target calculation** (`task51_boost_wg_calc @ 0x054852`):
  reads throttle / MAF / RPM / load / ECT and computes target wastegate
  duty cycle via three RPM-indexed 1D descriptors plus a MAF-error
  correction.
- **Task 52 — feedback / trim** (`task52_boost_feedback @ 0x0549FA`):
  IIR (exponential moving average) loop on boost error and RPM error.
  > **Not boost — corrections item 154 (2026-12-27).** `0x0549FA` is a crank-synchronous rpm-change filter
  > (`[8B84]` / `[8B88]`) feeding the idle-air anti-stall term `[8B60]`; nothing in it or in `0x0549D4` touches
  > boost. Names retired: `task52_boost_feedback`, `boost_ign_switch_filter`, `boost_rpm_error_filtered`,
  > `boost_error_filtered`, `boost_rpm_filtered_prev` and the `gbr_boost_8B60`..`8BA1` workspace names.
- **Reset** (`boost_feedback_reset @ 0x054A5A`): zeros all feedback
  workspace on engine-state change.

> **Disputed 2026-10-11 — corrections item 99.** `0x054852` reads **none** of
> the boost calibrations in the definition XML. Each has exactly one
> literal-pool reference in the image, and none is in this function:
> `0xC0BF8`/`0xC0BFC` at `0x013AB0`/`0x013AC4`, `0xC0BD4` at `0x013D18`, the
> three Turbo Dynamics tables through descriptors at `0x0AA91C`/`0x0AA930`/
> `0x0AA944`, Target Boost through `0x0AA9FC`. The function's own constants
> (`0xD670C`–`0xD6724`, descriptors `0xAEFE4`/`0xAEFF0`/`0xAEFFC`) have no
> definition entry, and the value its enable flag compares is `0xFFFF65FC`,
> **vehicle speed** (corrections item 8). Whether `0x054852`/`0x0549FA` are
> boost control at all is NOT settled, and the RAM names under GBR
> `0xFFFF8B50` carry the same doubt. What `0x054852` does is decoded under
> "What `0x054852` does" below.

The wastegate solenoid is driven via PWM at the frequency set by
`WastegateDutyCycleFreq` (0xC009E): 15.3 Hz stock, 25.0 Hz in 20.19e (16375 / 10000 counts; Hz = 250000/x per `definitions/32BITBASE.xml:93`, count rate confirmed from the timer set-up, item 218).
The duty reaches the output within 0.01 %; under 1.27 % the valve stays off and above 98.75 % it stays on (item 364).

GBR workspace base for boost: **0xFFFF8B50**.

> **Item 412 (2026-12-30): not boost.** `[8B50]`..`[8BD0]` are the pull-away idle air: rpm lines and rpm differences.
> Pressure, target boost and duty do not change them. Do not log them as boost.

## Tunable tables (from project XML)

| Table | Address | Notes |
|---|---|---|
| Target Boost | 0xC1340 | RPM × RQTQ (3D) |
| Initial Wastegate Duty | 0xC1150 | RPM × RQTQ (3D) |
| Max Wastegate Duty | 0xC0F58 | RPM × RQTQ (3D) |
| Target Boost Comp ECT | 0xC0CF4 | ECT compensation |
| Target Boost Comp IAT | 0xC0E3C | acts only below 32 °F in the tune (stock: below 68 °F), item 511 |
| Target Boost Comp Atm | 0xC0EC4 | altitude compensation |
| Target Boost Comp 1st Gear | 0xC0C0C | (currently 1.0 = no comp) |
| Init Max WG Duty Comp ECT | 0xC0CB4 | ECT compensation on WG duty |
| Init Max WG Duty Comp IAT | 0xC0C94 | start value and limit; acts only below 50 °F in the tune: −13 % at 32 °F, −28 % at 14 °F (item 511) |
| Init Max WG Duty Comp Atm | 0xC0E7C | altitude compensation on WG duty |
| Boost Limit Fuel Cut | 0xD2560 | boost-pressure overpressure cut. **Cannot act in 20.19c/e/f above about 2300 rpm at 13.7 psi outside or more (it can below either, note in item 418):** P0108 comes first (36.48 psi absolute, 0.58 s) and holds its counter at 0 (item 418) |
| Wastegate Duty Cycle Freq | 0xC009E | 15.3 Hz stock, 25.0 Hz in 20.19e |

**RQTQ axis dependency:** Target Boost, Initial WG Duty, and Max WG
Duty all use RQTQ as their X-axis. Pedal-map changes shift these
lookups too — see [pedal-throttle.md](pedal-throttle.md).

## Turbo Dynamics correction tables

Rev 20.19c. Three 9-cell tables indexed by **boost error** (target − actual,
psi); output is wastegate duty correction (% absolute). Data is uint16,
displayed `(x*.00390625)-50`. **There is no derivative term** — the definition
set has only these three.

| Table | Data | Boost Error axis |
|---|---|---|
| Turbo Dynamics Proportional | `0xC0D28` | `0xC0D04` |
| Turbo Dynamics Integral Negative | `0xC0D60` | `0xC0D3C` |
| Turbo Dynamics Integral Positive | `0xC0D98` | `0xC0D74` |

```
Turbo Dynamics Proportional
  20.19c  axis  -3.00  -2.00  -1.00   0.00   0.58   1.10   2.02   4.00   8.00
          data -15.07 -10.00  -5.01   0.01   1.92   3.50   5.77   9.51  15.08
  stock   axis  -3.09  -1.55  -0.77  -0.39   0.00   0.39   0.77   1.55   3.09
          data  -8.00  -3.00  -1.00  -0.50   0.00   0.50   1.00   3.00   8.00

Turbo Dynamics Integral Negative
  20.19c  axis  -4.64  -3.87  -3.09  -2.32  -1.55  -0.77  -0.39  -0.19  -0.01
          data  -1.00  -0.75  -0.55  -0.35  -0.20  -0.10  -0.05  -0.03  -0.02
  stock   axis  -4.64  -3.87  -3.09  -2.32  -1.55  -0.77  -0.39  -0.19   0.00
          data  -2.50  -1.50  -1.00  -0.70  -0.45  -0.20  -0.10  -0.05   0.00

Turbo Dynamics Integral Positive
  20.19c  axis   0.00   0.19   0.39   0.77   1.55   2.32   3.19   3.97   4.00
          data   0.00   0.04   0.07   0.14   0.28   0.45   0.70   1.00   0.00
  stock   axis   0.00   0.19   0.39   0.77   1.55   2.32   3.09   3.87   4.64
          data   0.00   0.05   0.10   0.20   0.45   0.70   1.00   1.50   2.50
```

An earlier version of this section listed `0xC0D04` (−160), `0xC0D3C` (−240)
and `0xC0D74` (0.0) as the P, I and D **gains**. They are the three axes above;
those numbers were each axis's first breakpoint in raw units. It also called
`0xC0D74` Task 52's IIR filter coefficient with a value of 0.5; it reads 0.0
in every rev.
Whether Task 52 has a filter coefficient elsewhere was **not checked**. (Moot: item 154 shows `0x0549FA` is not boost code; its lag constant is `0x0D6748` = 0.5.)

### Activation and range constants

Boost-error and target-boost constants are stored raw and displayed
`x*.01933677` psi (definition scaling). The previous table mixed raw and
display units.

| Address | 20.19c | Stock | Definition name | Raw (20.19c) |
|---|---|---|---|---|
| `0xC0BD4` | **12.0, 13.0 psi** | 4.06, 5.03 psi | TD Activation Thresholds (Target Boost) | 620.58, 672.29 (stock 210, 260) |
| `0xC0BDC` | **0.1 psi** | 0.0 | TD Integral Negative Activation (Boost Error) | 5.17 |
| `0xC0BE0` | 0.097 psi | same | TD Integral Positive Activation (Boost Error) | 5.0 |
| `0xC0BE4` | 5.0 % | same | TD Integral Negative Activation (Wastegate Duty) | 5.0 |
| `0xC0BF0` | −90, **5** % | −90, 15 % | TD Integral Cumulative Range (WGDC Correction) | same |

`0xC0BD4` and `0xC0BDC` have held these values since at least 20.10
(corrections item 98). Read in the code since (item 126): the correction is off while target minus outside pressure
is under 12 psi, with a hold band up to 13. The integral steps down for any error under +0.1 psi, because the negative
side is tested first.

## Knock-related boost disable

| Address | 20.19c | Stock | Definition name |
|---|---|---|---|
| `0xC0BFC` | **0.50**, 0.65 | 0.20, 0.65 | Boost Control Disable (IAM) |
| `0xC0BF8` | **−2.0** | −1.0 | Boost Control Disable (Fine Correction) |
| `0xC0BAD` | 2 | 2 | Boost Control Disable Delay (Fine Correction) |

Read in the code (item 126): wastegate duty goes to zero when IAM is under the first `0xC0BFC` value **and** at least
two cells of the learned knock table (FLKC, `0xFFFF3248` + 8k) are under `0xC0BF8`. `0xC0BAD` = 2 is that number of
cells, not a delay as its name says. One of the 35 cells is looked at per pass. Duty comes back when IAM reaches the second value.
Third condition (item 492): bit 0 of byte `0xFFFF3244` must be set. While the ECU is still learning IAM (mode 6) boost is not cut.

## Fault disables of the duty (items 126, 141)

Two DTC paths switch the wastegate duty, P and I off through `[971A]`, and both are live on a running car:

* **P0245 / P0246 (records 55 / 56), monitor `0x08DA2C`, every 128 ticks from ~1 s after start.** It acts on byte
  `[97F9]`, a fault code from an external output-driver chip read over a serial link: 2 or 3 with duty under 75 % five
  times → P0245; 1 with duty 25 % or more five times → P0246. The code, and the duty held at 0, clear on the second good
  reading in a row. A duty of 75 % or more stops the P0245 count, and the 80 % cap (item 126) allows that.
* **P0244 (record 57), the boost-limit fuel cut** (`0x08DBC0`), unless P0245 / P0246 is already set or byte `[36F4]` is
  0xFF / 0xA5 (0 on a normal car).

Both are held off for 2 s after a scan-tool code clear, in SSM test mode and with the battery under 10.9 V (the cut
link only by the first two). Log `0xFFFF97F9` beside `0xFFFF5C98` to see whether the chip ever reports a fault.

## What `0x054852` does (decoded 2026-10-11, rev 20.19c)

This replaces the old "Enable hysteresis" section and ramp table, which had the
compared value (load → actually vehicle speed) and the flag direction wrong,
and named inputs from labels since corrected. It is not boost control but idle air when pulling away (items 142, 412).

**Enable flag `byte[gbr+128]`** (`0x05488C`–`0x0548A6`), compared value
`[0xFFFF65FC]` = vehicle speed (km/h):

- **set to 1** when speed ≤ `[0xD6720]` = 4.0
- **cleared** when speed > `[0xD6724]` = 5.0
- held between.

**Output `[0xFFFF8B5C]`** (GBR-relative `[0xFFFF8BD0 − 116]`), by path:

| Condition (checked in this order) | Address | Effect |
|---|---|---|
| `0x22CF4` returns 0 (labelled `check_engine_running`) | `0x0548B8`–`0x0548C6` | `[0xFFFF8B50]` and output set to 0.0 at once |
| `byte[0xFFFF65C0]` == 1 (neutral switch, item 216) or `byte[0xFFFF64F5]` == 1 (debounced closed pedal, item 76) | `0x0548C8`–`0x0548D2` → `0x054978` | output = max(output − `[0xD6714]` (1.0), 0) |
| flag == 0 | `0x0548D4`–`0x0548D8` → `0x05495E` | output = max(output − `[0xD6710]` (0.01), 0) |
| counter `byte[gbr+124]` < `byte[0xD6185]` (8) | `0x0548DC`–`0x0548EA` → `0x05495E` | same 0.01 decay |
| otherwise (active) | `0x0548EC`–`0x05495C` | RPM (`0xFFFF6624`) lookups of `0xAEFE4`, `0xAEFF0`; output = max(output − `[0xD670C]` (0.005), computed floor) — rises at once, falls at most 0.005 per call |

The counter (`0x054990`–`0x0549B4`) increments (saturating, `0xBE53C`) while
both bytes above are 0 and the flag is set; otherwise it is zeroed.

Corrections to the old table: `0xFFFF65C0` is the neutral switch, not
throttle (corrections items 16, 216); `0xFFFF64F5` is a debounced closed-pedal flag
(item 76), not a boost flag; the 0.005
rate is the active path's descent limit, **not** a "counter < 8" ramp — that
case decays at 0.01. `0x22CF4`'s "engine running" meaning is its label, not
re-checked.

## Why this matters for the current tune

The 20G undershoots target boost at 0.38 attainment ratio across
1500–4000 RPM (see [turbo-character.md](turbo-character.md)).
Low-RPM under-response is fundamentally a boost-control problem, not a
pedal-map problem. The lever for fixing it is in this subsystem —
specifically Target Boost (0xC1340), Initial WG Duty (0xC1150), and Max
WG Duty (0xC0F58). All three use RQTQ as X-axis, so any pedal-map
changes propagate through.

This is a queued workstream — see "Low-RPM under-response is
fundamentally turbo-lag bound" in [open-issues.md](open-issues.md).
The plan is to wait for v9 pedal-map verification first (so the
operating-point distribution stabilizes), then review the WG strategy.

## Recently changed in 20.10 (per byte-diff)

Two boost-related tables changed in 20.10 with origin not established:

- **Max Wastegate Duty** — definition address `0xC0F58`, which is where
  the table **data starts**. `0xC0FE0` is a cell 0x88 bytes into it.
- **Initial Wastegate Duty** — definition address `0xC1150`, again the
  start of the data. `0xC11D8` is a cell 0x88 bytes into it.

Corrected 2026-10-11 (corrections item 100): this used to call `0xC0F58`
and `0xC1150` "table headers" and the other two addresses "the table
data". Definitions point at data, never at a header.

These changes were detected via byte-diff of the 20.9 → 20.10 ROMs but
weren't documented in working notes. If they need re-derivation,
extract both versions and diff cell-by-cell.

## The wastegate duty monitor: what switches it on (added 2026-12-19, single reader)

Corrections item 126 found that the duty feeds a monitor whose codes (P0245 / P0246) switch the duty off. Its
inputs are now read (items 207–209, `monitor_inhibit_list_trace.txt`, `monitor_gate_bytes_trace.txt`,
`driver_status_bytes_trace.txt`). Not audited.

- It runs whenever the key is on, the ECU is not in scan-tool test mode, 2 s have passed since a code clear, the
  battery is at 10.9 V or more (byte `0xFFFFAE09`, item 208) and 125 passes of the 8-tick task have gone by since
  cranking ended. Its "enable list" (list 70) is empty: no stored code holds it off (item 207).
- It counts only while byte `0xFFFF97F9` is 1, 2 or 3. That byte is a status delivered from outside the code —
  the second output-driver device, channel 4, fetched every 128 ticks (items 141, 215). 0 is healthy; 0xFF is "nothing
  new" and neither counts nor clears.
- So no boost table and no duty value sets P0245 / P0246 by itself; the duty only qualifies a reported status
  (under 75 for "low", 25 or more for "high"). The chip is polled every 32 ticks (item 141); what
  the three status values mean electrically is not established.
- The boost-limit fuel cut's own report (record 57) needs byte `0xFFFFAE08` (the same gate without the battery
  test) and no stored P0245 / P0246 (list 71).

## 4th gear and up ask for less boost (item 436)

"Requested Torque Limit A" is 350 in gears 4 to 6 (500 in stock), and the last column of the boost and wastegate
tables is 360. At full pedal in 20.19c the target is therefore 20.0 psi in 4th and up against 22.0 in 1st to 3rd at
4000 to 4800 rpm (seen in the 2026-08-08 log), with 7 to 11 points less first duty. In 20.19e the targets are equal
from 3200 rpm; the first duty is still 5 points lower from 4400 rpm. A pull in 3rd does not test the 4th gear cells.
See [tune-edits.md](tune-edits.md).

## The loop with a turbo in it (item 478)

With a turbo model set from the logs the loop reaches the target, overshoots 0 to 2.2 psi and stays within 0.5 psi. The integral waits until boost is
close to the target, so it does not wind up in spool; it can add at most 5 % duty. In 20.19c in 3rd gear the 22.3 psi target is above the P0108 limit
(36.48 psi absolute for 0.58 s): when boost holds the target, duty is taken away. 20.19e (18.3 psi) is clear of it. To try other turbo or target
numbers: `scripts/trace/emu_boost_loop_whole_program.py`.

## At height (item 482)

"Target Boost" is an absolute pressure, and "Target Boost Compensation (Atm. Pressure)" is 0 up to 4000 rpm until 13.0 psi outside. At 1000 m the car therefore asks for
1.7 psi more boost at 4000 rpm than at sea level, and 2.7 psi less at 6000 rpm (the table takes 14 % there). The logs so far are all between 13.93 and 14.80 psi outside.
