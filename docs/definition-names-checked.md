# Names in ECUFlash compared with the code

A name in the definition file is not proof of what a number or table does. This page
says what the code does with each one that was checked. Nothing in `definitions/` was
changed; renames wait for the owner (`definition-renames.md`).

## Map Switching and Timing Blend: the single numbers (item 432)

**None of these 55 switches between the Cruise and Non-Cruise maps.** That choice is made
elsewhere (`cruise-tables.md`). Almost every name in these two groups is wrong. No tune has
changed any of them, and there is no reason to start: use the timing maps.

"In use" = can change something on this car as it is tuned now.

| Address | Name in ECUFlash | Value | What the code does with it | In use |
|---|---|---|---|---|
| `0x0D29AC` | Cruise Switch Counter A | 50 | `[7EFC]` passes since the pedal press after which the pressure timing cap may end; the cap never starts | no |
| `0x0D29AE` | Cruise Switch Min Delay A | 38 | `[5E74]` kept at 0 on this manual; count for automatics in the timing cap | no |
| `0x0D29B0` | Cruise Switch Counter B | 100 | `[7EFE]` 100 passes with the throttle closed end the clutch-lift retard | yes |
| `0x0D29B2` | Cruise Switch Min Delay B | 38 | `[67EC]` 38 passes of 8 ms (0.3 s) after cranking: the after-start extra timing starts to fade | yes |
| `0x0D2A08` | Engine Speed Threshold | 2000 | `[6624]` 2000 rpm limit of a forced idle timing, only while the ECU test mode asks for it | no |
| `0x0D2A0C` | Requested Torque Ratio Threshold | 0.879806 | `[62F8]` plate opening over idle under 0.88: one of six conditions for the 4 degree timing right after an idle load change | yes |
| `0x0D2A10` | MAF/Load Threshold | 2 | `[65FC]` vehicle speed under 2 km/h: same six conditions | yes |
| `0x0D2A14` | Vehicle Speed Low Threshold | 550 | `[6624]` engine speed from 550 rpm: same six conditions | yes |
| `0x0D2A18` | Vehicle Speed High Threshold | 1300 | `[6624]` engine speed under 1300 rpm: same six conditions | yes |
| `0x0D2A1C` | IAT Threshold | 80 | `[6350]` coolant from 80 C, not intake air: same six conditions | yes |
| `0x0D2A34` | Idle Mode Threshold | 0 | degrees taken off the timing in test mode 3; value 0 | no |
| `0x0D2A38` | SI-Drive Mode Threshold | 4 | the timing itself, 4 degrees, for at most 10 passes under the six conditions | yes |
| `0x0D2A40` | ECT Cold Threshold Low | -39 | `[6354]` coolant under -39 C ends a timing floor; not reached | no |
| `0x0D2A44` | ECT Cold Threshold High | -20 | lowest timing the ECU may use, -20 degrees | yes |
| `0x0D2A50` | ECT/IAT Hot Threshold A | 120 | `[62FC]` plate opening limit 120 of the pressure timing cap; never reached and the cap never starts | no |
| `0x0D2A54` | ECT/IAT Hot Threshold B | 60 | `[62F8]` plate opening limit 60 of the same cap | no |
| `0x0D2A58` | Ratio Modifier Min | 0 | `[73E8]` limit of a fuel value that ends the same cap | no |
| `0x0D2A5C` | Ratio Modifier Scale | 13 | `[65FC]` 13 km/h: chooses which of the next two steps is used; both are 0.7 | no |
| `0x0D2A60` | Ramping Adder A | 0.7 | 0.7 degrees per pass at which the cap would be released | no |
| `0x0D2A64` | Ramping Adder B | 0.7 | the same above 13 km/h | no |
| `0x0D2A68` | MAF Sensor Threshold A | 60 | `[6364]` intake air 60 C: chooses between the next two pressures of the cap | no |
| `0x0D2A6C` | MAF Sensor Threshold B | 0 | pressure of the cap in warm air, 0 | no |
| `0x0D2A70` | Requested Torque Min | 5 | pressure of the cap in cool air, 5 | no |
| `0x0D2A74` | Per-Gear RPM Threshold 1 | 4000 | rpm limit of the cap in 1st gear | no |
| `0x0D2A78` | Per-Gear RPM Threshold 2 | 4000 | the same in 2nd gear | no |
| `0x0D2A7C` | Per-Gear RPM Threshold 3 | 4000 | the same in 3rd gear | no |
| `0x0D2A80` | Per-Gear RPM Threshold 4 | 4000 | the same in 4th gear | no |
| `0x0D2A84` | Per-Gear RPM Threshold 5 | 4000 | the same in 5th gear | no |
| `0x0D2A88` | Per-Gear RPM Threshold 6 | 4000 | the same in 6th gear or none | no |
| `0x0D2A8C` | Base RPM Threshold | 2800 | the same for an automatic | no |
| `0x0D2A90` | ECT Compensation A | 10 | timing of the cap in 4th gear, 10 degrees | no |
| `0x0D2A94` | ECT Compensation B | 10 | timing of the cap in 5th gear, 10 degrees | no |
| `0x0D2A98` | ECT Threshold | 69.7 | timing of the cap in other gears, 69.7 degrees = no cap | no |
| `0x0D2A9C` | RPM Override Threshold | 12000 | `[6624]` engine speed limit of the same cap logic, 12000 rpm | no |
| `0x0D2AA0` | Load Override Threshold | 5 | `[63F8]` load limit of the same cap logic, 5 g/rev | no |
| `0x0D2AA4` | Speed/Load Check Value | 10 | `[6634]` rpm must rise by 10 or more per half turn for the clutch-lift retard | yes |
| `0x0D2AA8` | Engine Speed Hysteresis Low | 7900 | `[6624]` 7900 rpm: clutch-lift retard allowed again at or under this | yes |
| `0x0D2AAC` | Engine Speed Hysteresis High | 8000 | `[6624]` 8000 rpm: clutch-lift retard off above this | yes |
| `0x0D2AB0` | Ratio Minimum Bound | 0 | `[6350]` coolant from 0 C for the clutch-lift retard | yes |
| `0x0D2AB4` | Ratio Maximum Bound | 20 | `[65FC]` speed from 20 km/h for the clutch-lift retard | yes |
| `0x0D2ABC` | Percentage Ceiling | 100 | the clutch-lift retard ends in one pass: 100 degrees per pass | yes |
| `0x0D2AE8` | Lookup Input Threshold | 10 | 10 degrees, start value of an idle timing branch that is switched off by byte 0x0C1491 | no |
| `0x0D2AEC` | RPM Activation Threshold | 700 | `[6624]` over 700 rpm: low-idle timing map 0x0AE300 off; used only with [8BA1] = 1 | no |
| `0x0D2AF0` | RPM Secondary Threshold | 600 | `[6624]` under 600 rpm: the same map on; used only with [8BA1] = 1 | no |
| `0x0D2AF4` | IAT Threshold A | 69.65 | upper limit of the coasting and idle timing, 69.65 degrees = no limit; not a temperature | no |
| `0x0D2AF8` | IAT Threshold B | 69.65 | the same for the other switch state | no |
| `0x0D2AFC` | Correction Offset | -3 | `[6354]` coolant under -3 C: no after-start extra timing | yes |
| `0x0D2B00` | RPM Max for Blending | 10000 | `[6624]` after-start extra timing only under 10000 rpm, so always | no |
| `0x0D2B04` | Ramping Rate | 0.35 | the after-start extra timing fades by 0.35 degrees per pass | yes |
| `0x0D2B08` | Correction Threshold | 44 | if base timing falls by 44 degrees or more in one pass, the mean of old and new is used once | no |
| `0x0D2B0C` | Half Ratio (Map Ratio E42) | 0.5 | 0.5: base timing moves half way per pass, only while [7BE2] = 1 (closed-loop target limited to 0.95); otherwise it follows at once | yes |
| `0x0D2B10` | Minimum Ratio | 0 | `[6624]` engine speed limit for reading the maps with a delayed engine speed; 0 = never, for a manual | yes |
| `0x0D2B14` | RPM Limit | 6000 | `[6624]` the same limit for an automatic | no |
| `0x0D2B18` | Ratio Floor | 0 | cam target and position from 0: always true | yes |
| `0x0D2B1C` | Ratio Ceiling | 1 | the difference to the Reference timing map stops counting in one pass once the cams work | yes |

## Other single numbers (item 432)

| Address | Name in ECUFlash | Fits the code? |
|---|---|---|
| `0x0C009E` | Wastegate Duty Cycle Frequency | yes; a period in counts (Hz = 250000 / number) |
| `0x0C0BC8`, `0x0C0BCC`, `0x0C0BD0` | Boost disable during fuel cut: boost, load, RPM threshold | yes, but the RPM threshold of 12800 keeps it from ever acting |
| `0x0CC500`, `0x0CC504` | Rev Limit On, Off | yes; the launch patch adds its offset |
| `0x0CC508`, `0x0CC50C` | Rev Limit On (2), Off (2) | no effect since the launch patch |
| `0x0CC510`, `0x0CC514` | Rev Limit On (3), Off (3) | yes, second stage; keep equal to the first |
| `0x0CCDA0` | CL to OL Enrichment Threshold (MAF) | no: the first cell of the table "Minimum Primary Open Loop Enrichment" at the same address |
| `0x0D6214` | Idle Airflow Min Target Decel Initial Idle Activation Max Mode Counter | yes; also the pass count that starts idle speed feedback |
| `0x0D6480`, `0x0D6484`, `0x0D64A4`, `0x0D64A8` | Idle Airflow Min Target Decel: Active Veh Speed A, Initial Idle Min Airflow A, Ramping Adder | yes |
| `0x0F104C`, `0x0F1050`, `0x0F1054` | LC disable speed, LC RPM delta, FFS RPM delta | the launch patch; see `rev-limit-patch.md` |
