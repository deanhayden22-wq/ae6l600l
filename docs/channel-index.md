# Channel index: what makes each logged number, and where it was traced

## No longer true (checked 2026-12-30 against items up to 441, corrections item 442)

| This page says | What the ROM does | Item |
|---|---|---|
| IAM: "its writer was not found" | `0x045BFE` moves it, `0x045B44` sets it to 1.0. | 243, 426 |
| ATM: how `[689C]` and `[6898]` relate is open | `[6898]` takes 760 mmHg when the sensor has a stored fault. `[689C]` does not. | 278 |
| MPH: relation of `[6600]` and `[65FC]` not traced | `[65FC]` is a copy of `[6600]`, or 10 km/h with a stored speed sensor code or a network fault. | 388, 442 |
| Timing | The logged timing is cylinder 1. Cylinder 4 runs up to 1.05 degrees more. | 441 |
| Knock slot `[81AC]` = cylinder | It counts in firing order: 0, 1, 2, 3 = cylinder 1, 3, 2, 4. | 441 |

**Look here first** when a logged value does not match its table, whatever the parameter. The rule is in
`CLAUDE.md`, "Trace before you guess". Built 2026-12-28.

**Status words.**
- **Rebuilt**: the traced formula was run on existing logs and reproduces the channel; the hit rate is given.
- **Traced**: the code is decoded, not yet checked against a log here.
- **Partly**: a named piece is missing (last column).

**Where traces are.** Files are in `disassembly/analysis/`, items in `docs/corrections.md`. Since 2026-12-28 main holds
items 136-158 and 200-215 (200-214 were first written as 139-153, then 155-169, so older notes may use those numbers).
The overnight job adds newer items on its own branches: list them with `git branch -r --no-merged origin/main` and read
them without switching branch, `git show <branch>:<path>`.

## Read this before using any load cell

**The log's `load` column is not the load the ECU looks tables up with.** The log computes MAF x 60 / RPM. The ECU then
multiplies by "Engine Load Compensation (MP)" (record `0x0AB004`, 0.984 to 1.074 in 20.19b/c/d/e, 0.973 to 1.078 in 20.19f/g, to 1.066 in 20.18 to 20.19a, **up to 1.137 in 20.9 to 20.17a**, 1.121 in 20.8) and lags the result
(`fn_01FE46_trace.txt`). The biggest difference is at 3300-3900 rpm from about 8 to 1 psi of vacuum: typically +5 %, up to 7 %.
The lag is 135 ms at 2000 rpm, 77 at 3500 and 54 at 5500 (item 710).
Near atmospheric at 2000-3300 rpm it is 2-4 %. Checked by a second method: the best-fit load factor follows the map, not a flat 5 %.
With an airflow sensor code the ECU works load out from pressure: mmHg x 0.001751 - 0.0834 (item 646); the log's column then shows nothing useful.
Every timing, open-loop fuel and cam cell picked with the logged column there is slightly off.
`scripts/ecu_load.py` applies the correction; use it for any cell lookup. These tools do, and print which load they used:
`explain_channel.py`, `replay_commanded_afr.py`, `cell_residency.py`, `flkc_cell_trace.py`, `log_review_ingest.py` (knock cells),
`dashboard.py`, `avcs_cruise_review.py`, `cross_rev_diff.py`, `knock_shift_filter.py`, the live view, and `combine_logs.py` (column `load_ecu`).
Still on the logged column: `ghost_zone_fires.py` (its zones were drawn on it), the dated one-off scripts, and rows in
`trends/knock_by_cell.csv` with `load_used` blank.

## Tools

```
python scripts/analysis/explain_channel.py --log <log.csv> --rom <the bin the car was running>      (seconds)
python scripts/analysis/replay_commanded_afr.py --log <log.csv> --rom <bin>                         (about a minute)
```

The first rebuilds requested torque, timing, target boost, wastegate duty, cam angle, throttle, pulse width and the open-loop fuel map, one term
at a time, so the line where the gap closes names the cause. The second runs the ROM's own pressure-rate fuel routine.

Hit rates below: 7-18 20.18a / 7-19 20.19 / 7-26 20.19b, warm, pedal applied, above 1200 rpm. "Steady" = rpm, load and
pedal barely moving for 0.2 s. **What they cover:** 74 % / 74 % / 27 % of all rows; the rest is pedal released, cold or below
1200 rpm. Steady rows are nearly all cruise (load 2.5 and up: 140 / 91 / 0 rows), so **boost is thinly tested**. The fuel replay
uses warm open-loop rows, with no pedal filter. No 20.19c or 20.19e log was available on the machine used.

## Commanded and calculated channels

| Channel (other names) | What makes it | Trace | Status | If it still does not match, what is missing |
|---|---|---|---|---|
| **FFB** (commanded AFR, final fueling base, target AFR) | Open loop: 14.7 / (1 + map + pressure-rate enrichment `[73B4]` + small terms). Map read is "Primary Open Loop Fueling (KCA Alternate Mode)"; the Failsafe one below IAM 0.5. "KCA Additive B" maps are never read. Terms add to fuel, not AFR, so the gap is not constant | `ffb_residual_trace`, `ffb_cl_side_trace`, `ol_enrichment_trace`, items 111, 114, 120, 123 | **Rebuilt**, warm open loop: 93 % / 96 % / 82 % within 0.25 AFR, average miss 0.10 / 0.05 / 0.24 AFR (10 random windows per log) | Steady load: 95.7 % within 0.15 AFR; the rows outside are changing load, `[73B4]`, −0.47 AFR in the middle (item 906). Log `[6854]` (pressure-rate term) and `[6860]` (map result). Closed loop: log `[77C8]` (target) |
| **Timing** | base map + coolant + intake air + "Knock Correction Advance Max" x IAM + FBKC + FLKC. The knock-advance map is worth several degrees at load, so the base map alone never matches | `timing_sum_trace`, `base_timing_trace`, items 122, 128, 904 | **Rebuilt**, and no term is missing (blind search); a sudden drop of one to three rows with FBKC 0 is not knock (item 915); 5 degrees under at light load in the first two minutes after a cold start is `[8000]`, not knock, and only with the air conditioning compressor off (items 926, 938): within 1 deg on 99.9 % of steady rows in all three logs, 95-98.5 % of all rows | Pedal released: "Base Timing Idle Minimum" floor (item 122). Cut exit: `[8028]` (items 113, 118). Cold start: log `[7FBC]` |
| **RQTQ** (requested torque) | min(per-gear limit, pedal map) at pedal x map speed `[679C]` | `requested_torque_trace`, item 120 | **Rebuilt**: within 5 on 99.9-100 % of steady rows | Nothing. Gear is worked out from logged MPH and RPM as the ROM does it (item 153). Over 20 with the pedal at 0 = cruise control (item 911) |
| **Trgt_Boost** | "Target Boost" at requested torque x RPM, x atmosphere factor, minus atmosphere | `boost_control_trace`, items 126, 908 | **Rebuilt**: within 0.3 psi on 99.1 % of rows above 5 psi when torque and rpm may come from a neighbouring row | Nothing. A single row can miss by 1 psi: about 0.17 psi per unit of torque near 260 |
| **wgdc** (wastegate duty) | clamp(initial map x compensations + P + I, 0, max map; hard cap 80 %). Eight conditions force 0, a search found no other | `boost_control_trace`, items 126, 141, 905 | **Rebuilt**: within 1.5 % on 99.6-99.9 % of steady rows | Duty 0 in boost: log the disable bytes `[5D07]` `[971A]` |
| **tdi / Tdp** | Integral and proportional tables on boost error; both 0 unless target is about 12 psi over atmosphere | `boost_control_trace`, item 126 | **Traced** | Nothing: replayable from MAP, target and RPM |
| **avcs** | Measured cam angle `[9168]`, not the target. Target = cam map at load x RPM, 0 with the pedal released, parked until warm | `avcs_target_trace`, items 127, 140, 204-206 | **Rebuilt** (measured vs target): within 2 deg on 99.0-99.7 % of steady rows; 89-94 % overall, the rest is cam lag | Log the target byte `[688B]` to separate lag from a gate |
| **Throttle** (TPS, plate) | Measured plate, not the target. Target = pedal table + idle-air plate, a sum. Off idle the added air comes from "Idle Airflow Min Target Decel Adder", worth about 7 points. Logged % = 1.25 x plate units | `throttle_plate_trace`, `throttle_servo_trace`, items 130, 139 | **Partly**: pedal table alone is 8-9 points low; with the air floor it is 0.9-1.7 points low, and 62 % / 76 % / 98 % of steady rows are within 2 points | The steady 1-2 points left. Two learned idle-air terms are not modelled: `[8A14]` can add about 0.6 point at most, `[8B30]` about 1 (items 142, 212, 213; sizes inferred from their bounds). Log both, plus `[8CE0]` (target) to rule out the plate missing its target |
| **IPW** (pulse width), **IDC** | load x flow scaling x fuel (14.7 / FFB) x (1 + AFC + AFL) x small corrections, **plus injector dead time**, about 0.8 ms. Tip-in adds pulse time that never shows in FFB | `injector_path_trace`, `tipin_enrichment_trace`, items 115, 121, 129 | **Rebuilt**: within one logger step (0.26 ms) on 90-99 % of steady rows, assuming 14 V | Battery voltage (P17) sets the dead time and is not logged. Tip-in: log `[6254]` |
| **AFC** | Closed-loop integrator on 1/target minus 1/measured lambda | `afc_coefficients_trace`, `cl_target_to_fuel_trace`, items 70, 111, 112, 152 | **Traced** | The target it chases: log `[77C8]` |
| **AFL** | Applied learned trim; follows one of four airflow cells (20.19c edges 6 / 23 / 40 g/s) | `afl_learning_trace`, items 70, 116; about 4 points apart between August and November (613) | **Traced** | Which cell is active: log byte `[787F]` |
| **avcs** | Measured cam angle `[9168]`, not the target. Target = cam map at load x RPM, 0 with the pedal released, parked until warm | `avcs_target_trace`, items 127, 140, 204-206 | **Rebuilt** (measured vs target): within 2 deg on 99.0-99.7 % of steady rows; 89-94 % overall, the rest is cam lag: 0.4 to 0.5 s for a big rise, 0.7 s after an upshift (item 912) | Log the target byte `[688B]` to separate lag from a gate |
| **Throttle** (TPS, plate) | Measured plate, not the target. Target = pedal table + idle-air plate, a sum. Off idle the added air comes from "Idle Airflow Min Target Decel Adder", worth about 7 points. Logged % = 1.25 x plate units | `throttle_plate_trace`, `throttle_servo_trace`, items 130, 139 | **Rebuilt** (item 910): with one learned air value per log 99.7 % of steady rows are within 1 point | Nothing. The learned air `[345C]` (0 to 2 points, cleared by a flash) and the load air `[8A50]` (air conditioning 0.8 point) add to the floor; log both to split them |
| **IPW** (pulse width), **IDC** | load x flow scaling x fuel (14.7 / FFB) x (1 + AFC + AFL) x "Per Injector Pulse Width Compensation A" (0.90 to 1.08; about 0.95 at full pedal from 5000 rpm, item 902), **plus injector dead time**, about 0.8 ms. Tip-in adds pulse time that never shows in FFB | `injector_path_trace`, `tipin_enrichment_trace`, items 115, 121, 129 | **Rebuilt**: within one logger step (0.26 ms) on 90-99 % of steady rows, assuming 14 V | Battery voltage (P17) sets the dead time and is not logged. Tip-in: log `[6254]` |
| **AFC** | Closed-loop integrator on 1/target minus 1/measured lambda | `afc_coefficients_trace`, `cl_target_to_fuel_trace`, items 70, 111, 112, 152 | **Traced** | The target it chases: log `[77C8]`. Within 42 s of a fuel cut, and up to 140 s after one of over 5 s, the target is often 0.88 AFR richer (`[77D8]`, seen in the logs, items 928 and 932). For airflow curve work keep only rows with the front sensor over 14.2 (item 934) |
| **AFL** | Applied learned trim; follows one of four airflow cells (20.19c edges 6 / 23 / 40 g/s) | `afl_learning_trace`, items 70, 116, 913 | **Rebuilt**: 96 % of returns to an airflow band show the value last seen there | Nothing. The value changes with the band, 1 to 2 s after MAF crosses an edge. Cell byte: `[787F]` |
| **correction** | AFC + AFL, worked out by the log tools. Only meaningful when CL/OL = 8 | `scripts/combine_logs.py` | arithmetic | Nothing |
| **CL/OL** | **In logs up to 8-2 read once in 60 rows, so up to 2.4 s late; use AFC there, exactly 0 is open loop (item 940).** 8 = closed loop, 10 = open loop. 7 = engine stopped, held until closed loop first starts. 14 = open loop with the front O2 fault flag set; never seen in the three logs. Writer `0x0A85B2` | `0x022F92` tests `[65F6]` (item 124); `0x029808` reads `[970A]` (`dtc_flag_bytes_trace`); `[7449]`: `closed_loop_gate_bytes_trace` | **Traced** | Nothing |
| **IAM** | `[3234]`. Scales knock advance; below 0.5 selects the Failsafe fuel map | items 81, 123, 128, 243, 903 | **Traced** | Nothing. `0x045BFE` moves it, only while it is being learned; 1.0 in every logged row |
| **FBKC** | Steps on the knock flag, recovers over time | `fbkc_path_trace`, `fn_0448F4_trace`, items 114, 137, 147 | **Traced** | Why a step fired: knock signal against threshold, next row |
| **FLKC** | Learned per-cell value; an rpm x load grid, so it changes as the car crosses cells. A fall to -1.0 inside one cell is one tripped knock reading, nothing else. Steps of -0.25 just after entering a cell are a filter gliding to an old value, not knock (item 939) | `flkc_grid_interpolation_trace`, `flkc_minus_one_trace`, items 50, 99, 609 | **Traced** | Nothing for reading it; use the ECU's load to pick the cell. Real knock or noise: next row |
| **KNOCK_FLAG** | 1 when the knock signal passes baseline + K x spread for that cylinder | `knock_threshold_trace`, `knock_baseline_tracking_trace`, items 44, 82, 148 | **Partly** | How close it ran: log `[8138]` signal, `[8154]` threshold, `[81AC]` cylinder. 25 Hz sees only some firings; the counters `[81AD]`..`[81B0]` see every firing, but a knock on the very next firing is not counted (items 532, 1133). It also comes up with the fuel cut (item 609), so a flag is not proof of knock |

## Sensor channels: is the logged number the one the tables read?

Source cells were read from the logger's own routines in the 20.19c bytes on 2026-12-28.

| Channel | Logged cell | Cell the tables read | Difference that can mislead |
|---|---|---|---|
| **load** | none (MAF x 60 / RPM) | `[63F8]` | Up to 7 % low, and not lagged: the ECU trails it by 0.18 s at 2000 rpm, 0.12 s at 3000, 0.07 s at 5000 (item 909). See the top of this page |
| **RPM** | `[6624]` | `[6624]`, or map speed `[679C]` for torque, base timing and knock advance | Differ only in part-load transients (item 133) |
| **MAF** | `[63C4]` | same | Average of the highest and lowest sample since the last pass, capped at the MAF limit (`fn_01FE46_trace`) |
| **MAF(V)** | word `[4042]` | same, through "MAF Sensor Scaling" | None found |
| **MAP**, **mrp** | `[620C]` | `[620C]`, `[6210]` for dead time | Logged in 1 kPa steps, so small pressure rates are hidden |
| **ATM** | `[689C]` | `[6898]` | Two different cells, equal within 0.06 psi in the logs (item 908) |
| **IAT** | `[4128]` | `[6364]` | Tables see 20 C if the sensor has a fault, otherwise a copy |
| **ECT** | `[4144]` | `[6350]` | The first row of a log can still show the drive before: skip one second (item 945). After reaching 70 C once, tables never see less than 70 C (item 201) |
| **Accelerator** | `[64D8]` | same | None found |
| **MPH** | `[6600]` | `[65FC]` | Same, but 10 km/h with a speed sensor or network fault (items 388, 442) |
| **AFR** | `[653C]` front sensor lambda, atmosphere-corrected | same | Not the wideband. Cannot read richer than 11.15; moves at most about 11 AFR/s (item 239); after a fuel cut ignore it for 0.8 s (item 954) |
| **EGT** | `[40C8]` | same | **Not exhaust temperature.** `logcfg.txt` reads P56, front A/F sensor resistance in ohms. Lower = hotter, but the ECU heats the sensor to hold 31, so it only shows changes for some seconds (item 610) |
| **wbo2** | logger's analog input | none | Outside the ECU. Lags FFB by about 8 samples. Reads 24 for the first 23 s after every start: its warm-up (item 925). Agrees with AFR within 0.2 from 12 to 15; AFR stops at 11.14, so use this one at full pedal (item 935) |

## What to add to the log

**For open questions, use [`car-log-list.md`](car-log-list.md)** (item 443): one group of channels per drive, with what each answer means.

**Look in [`ssm-ids.md`](ssm-ids.md) first** (item 400): battery volts, throttle motor duty, fuel pump duty, the second cam, the clutch and the misfire counts
have a one-byte id, against four bytes for a RAM float.

`logs/logcfg_trace_channels.txt` has these ready to paste. Addresses come from the traces; **none has been confirmed on
the car yet.** Each channel costs sample rate, so add only the group being worked on,
and **keep the existing channels**: `explain_channel.py` needs them and `combine_logs.py` needs matching columns in a batch.
What each one costs: item 610. `logs/logcfg.txt` is at 75 of 84 bytes (item 1277), so a new channel goes in place of its SWAP block.

| Priority | Channel | Settles |
|---|---|---|
| 1 | ECU load `[63F8]` | Which cell every load table really used. Confirms the load finding above on the car |
| 1 | Pressure-rate fuel `[6854]`, open-loop map result `[6860]` | The rest of commanded AFR vs map |
| 1 | Battery voltage (P17) | Pulse width and duty cycle |
| 2 | Cam target `[688B]` | Cam lag vs a gate |
| 2 | Throttle target `[8CE0]`, motor duty `[8D4C]` | Plate not following pedal |
| 2 | Learned idle air `[345C]`, load air `[8A50]` | Splits the last 1-2 points of throttle into learned air and air conditioning (item 910) |
| 2 | Closed-loop target `[77C8]` | Closed-loop AFR and trims |
| 3 | Knock signal `[8138]`, threshold `[8154]`, cylinder `[81AC]` | Real knock vs noise |
| 3 | Tip-in gate `[6254]` | Nothing new: tip-in fuel fires (item 918, from the wideband) |
| 3 | Map speed `[679C]` | Part-load transients |

## Keeping this current

When a trace or a replay changes an answer, change the row in the same edit as the `docs/corrections.md` item.
