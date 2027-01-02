# The Cruise maps, and the addresses of the tables used at cruise

Rewritten 2026-12-31 (corrections item 574). Checked in the whole program by `scripts/trace/emu_cruise_page.py`.

## Short answer

**With a warm engine it makes no difference on this car whether the program is in cruise or not.** In 20.19e every warm Cruise / Non-Cruise pair holds the same
numbers, and holding the decision at one or the other leaves timing, mixture, cam, throttle, boost and injector time the same. In stock it moves timing by up to
13 degrees and the cam by 12.

* **Edit both maps of a pair alike.** An edit in the Cruise map alone is never used above 80 mph, and below 50 mph it is used for about two thirds of the time.
* To give cruise its own map again, first read "when" below: it is not what the word suggests.

## When the program is in cruise

Byte `0xFFFF90BE` = 1. All of these, for 2.0 s, and 3.0 s after the last time it ended (items 151, 219). One more gate, far from ordinary driving: under 6.25 intake-valve moves per km (item 317).

* **torque request** (RQTQ in the log) under the "enter" line; it ends at the "leave" line:

| rpm | 400 to 1600 | 2000 | 2400 | 2800 | 3200 | 3600 and up |
|---|---|---|---|---|---|---|
| enter under | 130 | 110 | 90 | 55 | **0** | 0 |
| leave at | 180 | 160 | 140 | 105 | 70 | **0** |

* **airflow** under 45 g/s; it ends at 50;
* bytes `[972E]`, `[9705]` and `[90C4]` clear (two fault bytes and one of the cam code), and 2 to 3 s after a change of the neutral switch.

The change from one map to the other takes 1.0 s (`0xFFFF90A8`, 0 = Cruise, 1 = Non-Cruise). The pairs for cranking and "Timing Compensation Imm." switch at once.
The lines are in `0xD9BE4` / `0xD9C44` (rpm in `0xD9BA4` / `0xD9C04`), airflow in `0xD9B34` / `0xD9B38`, times in `0xD9AD8` / `0xD9ADA`. None has a definition; all are as in stock.

Share of driving time in cruise, 20.19e logs (7.7 h, replayed with `scripts/analysis/cruise_gate_replay.py`; an upper bound, the fault bytes are not logged):

| mph | 0 to 20 | 20 to 35 | 35 to 50 | 50 to 60 | 60 to 70 | 70 to 80 | 80 to 95 |
|---|---|---|---|---|---|---|---|
| in cruise | 89 % | 68 % | 62 % | 38 % | 33 % | 12 % | 0.1 % |

So "Cruise" means light pedal at low rpm, not the highway. Over 33.6 h of 20.18 and 20.19 logs the shares are about the same, a stay lasts 7 s in the middle and always
ends by torque. At the switch the air per turn does not change by the 1 % that could be seen, so the tumble valves, which the same flag shuts, probably do not move (item 914).

## The pairs

| Pair | Cells that differ, 20.19e | 20.19c | Stock |
|---|---|---|---|
| Base Timing Primary; Base Timing Reference | 0 of 306 each | 0 | 121 each |
| Knock Correction Advance Max | 0 of 306 | 0, but the rpm axes differ (item 128) | 68 |
| Intake Cam Advance Angle (AVCS) | 0 of 288 | 0 | 96 |
| Target Throttle Plate Position | 0 of 256 | 0 | 162 |
| Engine Load Compensation; Timing Compensation Imm. A, B | 0 | 0 | 0 |
| CL Fueling Target Compensation Imm. (ECT) | 18 of 48 | 18 | 18 |
| Min Primary Base Enrichment 1 | 63 of 128 | 63 | 63 |
| Cranking Fuel IPW Compensation Imm. (RPM) | 17 of 35 | 17 | 17 |

The last three act on a cold engine only. At 20 to 60 °C coolant cruise also changes the cold-engine retard by up to 0.8 degrees and the plate by up to 2.4 % with it.

**Names not to trust:** the 48 "Map Switching" numbers in ECUFlash do not switch these maps. What each does: `definition-names-checked.md` (item 432).

## Addresses

The project XML overrides base XML axis sizes for several of these.
Values below are from the project XML, with scalings inherited from
`definitions/32BITBASE.xml`. Confirmed by reading raw bytes from rev
20.9 and 20.10 ROMs and verifying that
`load_addr + 4 × N_load == rpm_addr` and
`rpm_addr + 4 × N_rpm == table_addr`.

Axes are float32 big-endian; raw value = display value (g/rev for load,
RPM for speed).

## The five RPM × Load tables used in cruise residency analysis

| Table | Table addr | Load addr / N | RPM addr / N | Cell type | Scaling | Units |
|---|---|---|---|---|---|---|
| Intake Cam Advance Cruise (AVCS) | 0xda96c | 0xda8e4 / 18 | 0xda92c / 16 | uint16 BE | raw × 0.0054931640625 | deg |
| Primary OL Fueling KCA-B Low | 0xd0244 | 0xd01b8 / 17 | 0xd01fc / 18 | uint8 | 14.7 / (1 + raw × 0.0078125) | AFR |
| Primary OL Fueling KCA-B High | 0xd0404 | 0xd0378 / 17 | 0xd03bc / 18 | uint8 | same as B Low | AFR |
| Base Timing Primary Cruise | 0xd4714 | 0xd4688 / 17 | 0xd46cc / 18 | uint8 | raw × 0.3515625 − 20 | deg BTDC |
| Knock Correction Adv Max Cruise | 0xd5904 | 0xd5878 / 17 | 0xd58bc / 18 | uint8 | raw × 0.3515625 | deg |
| CL Fueling Target Comp A (Load) | 0xd14d0 | 0xd147c / 11 | 0xd14a8 / 10 | uint16 BE | raw × 0.000224304213 − 7.35 | AFR pts |

**Storage layout for all:** row-major with outer index = Y (RPM), inner
= X (Load). Read as `T[y][x] = raw[y × N_load + x]`.

## Non-Cruise siblings

Same storage layout, different tables. Addresses from project XML:

| Table | Address |
|---|---|
| Base Timing Primary Non-Cruise | 0xd48d4 |
| Base Timing Reference Non-Cruise | 0xd4c54 |
| Knock Correction Adv Max Non-Cruise | 0xd5ac4 |
| Intake Cam Advance Non-Cruise | 0xdac34 |

Note: a stale candidate of 0xdac7c for Non-Cruise AVCS has appeared in
working notes; the canonical from the project XML is **0xdac34**.

## Open loop fuel

Of the five maps only "KCA Alternate Mode" (`0xCFD30`) is read, and its failsafe twin (`0xCFEF0`) while IAM is under 0.5. The two "KCA-B" maps in the list above
are never read (items 123, 417). See [ol-fueling.md](ol-fueling.md).

## Pedal-to-throttle table addresses

Documented in [pedal-throttle.md](pedal-throttle.md). Summary:

| Table | Address |
|---|---|
| Requested Torque APP — Sport | 0xF99E0 |
| Requested Torque APP — Sport Sharp | 0xF9C60 |
| Requested Torque APP — Intelligent | 0xF9EE0 |
| Requested Torque Base (RPM) | 0xF8B54 |
| Target Throttle Plate — Cruise | 0xF9004 |
| Target Throttle Plate — Non-Cruise | 0xF9284 |
| Target Throttle Plate — Maximum | 0xF9504 |

## Boost control RQTQ-axis tables

| Table | Address |
|---|---|
| Target Boost | 0xC1340 |
| Initial WG Duty | 0xC1150 |
| Max WG Duty | 0xC0F58 |

## MAF Sensor Scaling

| Table | Address |
|---|---|
| MAF Sensor Scaling | 0xd8c9c |

32-entry float table + 3 extended-region cells past idx 31. Edited in
20.11 — see [tune-state.md](tune-state.md).
