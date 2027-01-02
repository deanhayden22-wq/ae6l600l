# Names in ECUFlash compared with the code

A name in the definition file is not proof of what a number or table does. This page
says what the code does with each one that was checked. The names below are the ones in
the definition file since 2027-01-01; what was renamed or taken out is in `definition-renames.md`.

## Map Switching and Timing Blend: the single numbers (item 432)

**Taken out of ECUFlash's list on 2027-01-01** (Dean's choice). The numbers are still in the ROM; this table is where to look them up.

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
| `0x0CC500`, `0x0CC504` | Rev Limit (Fuel Cut), Rev Limit Off | yes; the launch patch adds its offset |
| `0x0CC508`, `0x0CC50C` | Rev Limit On (2), Off (2) | no effect since the launch patch |
| `0x0CC510`, `0x0CC514` | Rev Limit On (3), Off (3) | worked out but never chosen on a manual (item 901); keep equal to the first |
| `0x0CCDA0` | CL to OL Enrichment Threshold (MAF) | no: the first cell of the table "Minimum Primary Open Loop Enrichment" at the same address; removed from the definition 2027-01-01 |
| `0x0D6214` | Idle Airflow Min Target Decel Initial Idle Activation Max Mode Counter | yes; also the pass count that starts idle speed feedback |
| `0x0D6480`, `0x0D6484`, `0x0D64A4`, `0x0D64A8` | Idle Airflow Min Target Decel: Active Veh Speed A, Initial Idle Min Airflow A, Ramping Adder | yes |
| `0x0F104C`, `0x0F1050`, `0x0F1054` | LC disable speed, LC RPM delta, FFS RPM delta | the launch patch; see `rev-limit-patch.md` |

## Fuel and airflow tables (item 433)

"Read or compared with" is measured: the RAM cell that arrives at the lookup when the real code runs in
the emulator, or the cell a number is compared with. "Name fits" = no means the name or an axis says
something the code does not do. "No effect today" comes from `tables-without-effect.md`.

<!-- fuel tables -->
| Address | Name in ECUFlash | Read or compared with | Name fits | Remark |
|---|---|---|---|---|
| `0x0CE5A4` | Primary Open Loop Enrichment Ramp Step (RPM) | `[6624]` engine speed | yes | step at which open loop enrichment comes in; not fuel learning. "AFL Ramp Rate" until 2027-01-01 |
| `0x0CFD30` | Primary Open Loop Fueling (KCA Alternate Mode) | `[63F8]` load x `[6624]` engine speed | yes |  |
| `0x0CFEF0` | Primary Open Loop Fueling (Failsafe)(KCA Alternate Mode) | `[63F8]` load x `[6624]` engine speed | yes |  |
| `0x0CC16C` | Primary Open Loop Fuel Map Switch (IAM) | `[3234]` IAM | yes |  |
| `0x0CC170` | Minimum Active Primary Open Loop Enrichment | enrichment wanted | yes | less enrichment than this counts as none |
| `0x0CCDA0` | Minimum Primary Open Loop Enrichment (Throttle) | `[62DC]` throttle plate | yes |  |
| `0x0CCDC0` | Minimum Primary Open Loop Enrichment (Accelerator) | `[64D8]` pedal | yes |  |
| `0x0CE6CC` | Primary Open Loop Fueling Compensation (ECT) | `[6350]` coolant | yes |  |
| `0x0CCD30` | Primary Open Loop Fueling Compensation (Timing Compensation) | `[7F6C]` intake air timing term | no | only the intake air part of timing is looked up; all cells are 0 |
| `0x0CBC62` | CL to OL Delay | sets `[79C4]` | yes | 0 in the tune: open loop at once |
| `0x035FFC` | AF 3 Correction Limits | a number in the code | yes | limits the rear sensor trim; 0 in the tune, 0.5 in stock |
| `0x0D8DA8` | Front Oxygen Sensor Scaling | `[40E0]` front sensor current | yes |  |
| `0x021CAC` | Front Oxygen Sensor Rich Limit | a number in the code | yes |  |
| `0x0C3708` | Front Oxygen Sensor Compensation (Atm. Pressure) | `[6898]` outside pressure | yes |  |
| `0x0D14D0` | CL Fueling Target Compensation A (Load) | `[63F8]` load x `[6624]` engine speed | yes |  |
| `0x0D13B0` | CL Fueling Target Compensation Imm. Cruise (ECT) | `[6350]` coolant x `[63F8]` load | yes |  |
| `0x0D141C` | CL Fueling Target Compensation Imm. Non-Cruise (ECT) | `[6350]` coolant x `[63F8]` load | yes |  |
| `0x0CBF9C` | CL Fueling Target Compensation (ECT) Disable | `[6354]` coolant | yes |  |
| `0x0CC064` | A/F Learning #1 Limits | limits `[7878]` | yes |  |
| `0x0CC074` | A/F Learning #1 Airflow Ranges | `[63C4]` airflow | yes |  |
| `0x0CFA38` | AFC Model Dead Time (MAF x RPM) | `[63C4]` airflow x `[6624]` engine speed | yes | dead time of the closed loop fuel model. "Intake Duty Correction A" until 2027-01-01 |
| `0x0D121C` | AFC Model Time Constant (MAF x RPM) | `[63C4]` airflow x `[6624]` engine speed | yes | time constant of the same model. "Exhaust Duty Correction A" until 2027-01-01 |
| `0x0357C8` | Rear O2 Trim Limits | numbers in the code | yes | upper and lower limit of the rear sensor trim; 0 in the tune, +0.5 and -0.5 in stock |
| `0x0C3100` | MAF Limit (Maximum) | limits `[63C4]` airflow | yes | above the end of the MAF curve (440.6), so it clips nothing |
| `0x0D8C9C` | MAF Sensor Scaling | `[4000]` MAF voltage | yes |  |
| `0x020384` | Engine Load Limit A (Maximum) | a number in the code | yes |  |
| `0x0C3608` | Engine Load Limit B Maximum (RPM) | `[6624]` engine speed | yes |  |
| `0x0C3C3C` | Engine Load Compensation Cruise (MP) | `[620C]` manifold pressure x `[6624]` engine speed | yes |  |
| `0x0C3D3C` | Engine Load Compensation Non-Cruise (MP) | `[620C]` manifold pressure x `[6624]` engine speed | yes |  |
| `0x0AAE20` | Engine Load Limit B Maximum (RPM) - Multiplier | a number in the lookup record | yes |  |
| `0x0D106C` | Injector Latency | `[4130]` battery x `[6210]` manifold minus outside pressure | yes |  |
| `0x0CBE0C` | Injector Flow Scaling | multiplies `[63F8]` load | yes |  |
| `0x0D07E8` | Per Injector Pulse Width Compensation A | `[7324]` base pulse x `[6624]` engine speed | yes |  |
| `0x0D0994` | Per Injector Pulse Width Compensation B | `[7324]` base pulse x `[6624]` engine speed | yes |  |
| `0x0D0B40` | Per Injector Pulse Width Compensation C | `[7324]` base pulse x `[6624]` engine speed | yes |  |
| `0x0D0CEC` | Per Injector Pulse Width Compensation D | `[7324]` base pulse x `[6624]` engine speed | yes |  |
| `0x0C1598` | Cluster Display Fuel Consumption Correction | multiplies `[5F64]` fuel use | yes | display only |
| `0x04BBAC` | Fuel Pump Duty | numbers in the code | yes | the 100 % step is not in this list |
| `0x0CD078` | Small Pulse Fuel Multiplier | `[7344]` base pulse | yes |  |
| `0x0CEDBC` | Throttle Tip-in Enrichment B | `[62E4]` plate change | yes |  |
| `0x0CC4A4` | Minimum Tip-in Enrichment Activation | `[7C30]` tip-in amount | yes | 0.250 ms in the tune, 0.330 in stock; shown four times too high (1.00 and 1.32) until 2027-01-01 |
| `0x0CC4A0` | Minimum Tip-in Enrichment Activation (Throttle) | `[62E4]` plate change | yes | throttle plate, not pedal |
| `0x0CD14C` | Tip-in Enrichment Compensation (Boost Error) | worked out: larger of target boost `[5CA8]` and outside pressure, minus manifold pressure | yes |  |
| `0x0CD118` | Tip-in Enrichment Compensation (RPM) | `[6624]` engine speed | yes |  |
| `0x0CD155` | Tip-in Enrichment Compensation A (ECT) | `[6350]` coolant | yes |  |
| `0x0CEE00` | Tip-in Enrichment Compensation C (ECT) | `[6350]` coolant | yes |  |
| `0x0CEE40` | Tip-in Enrichment Compensation D (ECT) | `[6354]` coolant | yes |  |
| `0x0CC4A8` | Tip-in Enrichment Compensation D (ECT) Activation | `[62E4]` plate change | yes |  |
| `0x0CD175` | Tip-in Enrichment Disable Applied Counter Threshold B (ECT) | `[6350]` coolant | yes |  |
| `0x0CBC08` | Tip-in Enrichment Applied Counter Reset | `[7C64]` passes | yes |  |
| `0x0CEE80` | Tip-in Enrichment Disable Throttle Cumulative Threshold B (ECT) | `[6350]` coolant | yes |  |
| `0x0CBC09` | Tip-in Throttle Cumulative Reset | `[7C64]` passes | yes |  |
| `0x0CD746` | Load Fall Fuel 1, Valves Open (ECT) | `[6350]` coolant | yes | coolant factor of the fuel taken back when load falls. "Tau Input A Falling Load Activation" until 2027-01-01. Tumble valves open, first part |
| `0x0CD766` | Load Fall Fuel 1, Valves Shut (ECT) | `[6350]` coolant | yes | coolant factor of the fuel taken back when load falls. "Tau Input A Falling Load Activation" until 2027-01-01. Tumble valves shut, first part |
| `0x0CD848` | Load Fall Fuel 2, Valves Open (ECT) | `[6350]` coolant | yes | coolant factor of the fuel taken back when load falls. "Tau Input A Falling Load Activation" until 2027-01-01. Tumble valves open, second part |
| `0x0CD868` | Load Fall Fuel 2, Valves Shut (ECT) | `[6350]` coolant | yes | coolant factor of the fuel taken back when load falls. "Tau Input A Falling Load Activation" until 2027-01-01. Tumble valves shut, second part |
| `0x0CD706` | Load Rise Fuel, Valves Open (ECT) | `[6350]` coolant | yes | coolant factor of the extra fuel when load rises. Cut out of "Tau Input A Rising Load Activation" 2027-01-01. Tumble valves open, normal driving |
| `0x0CD726` | Load Rise Fuel, Valves Shut (ECT) | `[6350]` coolant | yes | coolant factor of the extra fuel when load rises. Cut out of "Tau Input A Rising Load Activation" 2027-01-01. Tumble valves shut |
| `0x0CD2E6` | Cranking Fuel Injector Pulse Width A (ECT) | `[6350]` coolant | yes |  |
| `0x0CD306` | Cranking Fuel Injector Pulse Width B (ECT) | `[6350]` coolant | yes |  |
| `0x0CD326` | Cranking Fuel Injector Pulse Width C (ECT) | `[6350]` coolant | yes |  |
| `0x0CF704` | Cranking Fuel IPW Compensation Imm. Cruise (RPM) | `[6624]` engine speed x `[6350]` coolant | yes |  |
| `0x0CF6B0` | Cranking Fuel IPW Compensation Imm. Non-Cruise (RPM) | `[6624]` engine speed x `[6350]` coolant | yes |  |
| `0x0CC868` | Cranking Fuel IPW Compensation (MAP) | `[620C]` manifold pressure | yes |  |
| `0x0CC89C` | Cranking Fuel IPW Compensation (Accelerator) | `[64D8]` pedal | yes |  |
| `0x0CC8BC` | Cranking Fuel IPW Compensation (IAT) | `[6364]` intake air temp | yes |  |
| `0x0CF95C` | Min Primary Base Enrichment 1 Cruise | `[6350]` coolant x `[63F8]` load | yes |  |
| `0x0CF8B8` | Min Primary Base Enrichment 1 Non-Cruise | `[6350]` coolant x `[63F8]` load | yes |  |
| `0x0CD446` | Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1A | `[6350]` coolant | yes |  |
| `0x0CD4A6` | Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1B | `[6350]` coolant | yes |  |
| `0x0CD4E6` | Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2A | `[6350]` coolant | yes |  |
| `0x0CD546` | Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2B | `[6350]` coolant | yes |  |
| `0x0CD3A6` | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_1A | `[6350]` coolant | yes |  |
| `0x0CD3C6` | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_1B | `[6350]` coolant | yes |  |
| `0x0CD3E6` | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2A | `[6350]` coolant | yes |  |
| `0x0CD406` | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2B | `[6350]` coolant | yes |  |
| `0x0CD5A6` | Table_Post_Start_Enrich_High_Speed_Decay_Step_Value_1 | `[6350]` coolant | yes |  |
| `0x0CD5E6` | Table_Post_Start_Enrich_High_Speed_Decay_Step_Value_2 | `[6350]` coolant | yes |  |
| `0x0CD426` | Table_Post_Start_Enrich_Low_Speed_Decay_Delay_1 | `[6350]` coolant | yes |  |
| `0x0CD586` | Table_Post_Start_Enrich_Low_Speed_Decay_Delay_2 | `[6354]` coolant | yes |  |
| `0x0CD666` | Table_Post_Start_Enrich_Low_Speed_Decay_Delay_Multiplier | `[6350]` coolant | yes |  |
<!-- end fuel tables -->

## Timing and knock tables (item 434)

Same method as above.

<!-- timing tables -->
| Address | Name in ECUFlash | Read or compared with | Name fits | Remark |
|---|---|---|---|---|
| `0x0D4714` | Base Timing Primary Cruise | `[63F8]` load x `[679C]` map engine speed | yes |  |
| `0x0D4A94` | Base Timing Reference Cruise (AVCS related) | `[63F8]` load x `[679C]` map engine speed | yes | keep equal to Primary |
| `0x0D48D4` | Base Timing Primary Non-Cruise | `[63F8]` load x `[679C]` map engine speed | yes |  |
| `0x0D4C54` | Base Timing Reference Non-Cruise (AVCS related) | `[63F8]` load x `[679C]` map engine speed | yes | keep equal to Primary |
| `0x0D31A6` | Base Timing Idle A (In-Gear) | `[6350]` coolant | yes | while both tumble valves are shut |
| `0x0D31B6` | Base Timing Idle B (In-Gear) | `[6350]` coolant | yes | tumble valves open, normal driving |
| `0x0D31C6` | Base Timing Idle A (Neutral) | `[6350]` coolant | yes | while both tumble valves are shut |
| `0x0D31D6` | Base Timing Idle B (Neutral) | `[6350]` coolant | yes | tumble valves open, normal driving |
| `0x0D319D` | Base Timing Idle Minimum | `[6624]` engine speed | yes |  |
| `0x0D2ADC` | Base Timing Idle Minimum Vehicle Speed Enable | `[65FC]` speed | yes |  |
| `0x0D5904` | Knock Correction Advance Max Cruise | `[63F8]` load x `[7F4C]` map engine speed | yes |  |
| `0x0D5AC4` | Knock Correction Advance Max Non-Cruise | `[63F8]` load x `[7F4C]` map engine speed | yes |  |
| `0x0D2DAC` | Feedback Correction Range (RPM) | `[6624]` engine speed | yes |  |
| `0x0D2DA4` | Feedback Correction Minimum Load | `[63F8]` load | yes |  |
| `0x0D2DCC` | Feedback Correction Retard Value | taken from `[81F0]` | yes |  |
| `0x0D2DC8` | Feedback Correction Retard Limit | limits `[81F0]` | yes |  |
| `0x0D2DD0` | Feedback Correction Negative Advance Value | added to `[81F0]` | yes |  |
| `0x0D29DE` | Feedback Correction Negative Advance Delay | `[8224]` passes | yes |  |
| `0x0D2DD8` | Extended Feedback Correction High RPM Compensation | multiplies `[81FC]` | yes | 1.0 in stock and tune |
| `0x0D2F6C` | Fine Correction Range (RPM) | `[6624]` engine speed | yes |  |
| `0x0D2F7C` | Fine Correction Range (Load) | `[63F8]` load | yes |  |
| `0x0D2F0C` | Fine Correction Rows (RPM) | `[6624]` engine speed | yes |  |
| `0x0D2F28` | Fine Correction Columns (Load) | `[63F8]` load | yes |  |
| `0x0D2F50` | Fine Correction Retard Value | taken from the learned cell | yes |  |
| `0x0D2F4C` | Fine Correction Retard Limit | limits the learned cell | yes |  |
| `0x0D2F48` | Fine Correction Advance Value | added to the learned cell | yes |  |
| `0x0D2F44` | Fine Correction Advance Limit | limits the learned cell | yes |  |
| `0x0D29EE` | Fine Correction Advance Delay | `[8294]` passes | yes |  |
| `0x0D2EBC` | Rough Correction Range (RPM) | `[6624]` engine speed | yes |  |
| `0x0D2ECC` | Rough Correction Range (Load) | `[63F8]` load | yes |  |
| `0x0D2EDC` | Rough Correction Minimum KC Advance Map Value | `[8258]` knock advance | yes |  |
| `0x0D3C2C` | Rough Correction Learning Delay (Increasing) | `[6624]` engine speed | yes |  |
| `0x0D2EE0` | Advance Multiplier (Initial) | sets `[3234]` IAM | yes |  |
| `0x0D2EE4` | Advance Multiplier Step Value | sets `[323C]` | yes |  |
| `0x0D3288` | Timing Compensation A (IAT) | `[6364]` intake air temp | yes |  |
| `0x0D4DC8` | Timing Compensation A (IAT) Activation | `[6624]` engine speed x `[63F8]` load | yes |  |
| `0x0D38A0` | Timing Compensation B (IAT) | `[6364]` intake air temp | yes |  |
| `0x0D2CF4` | Timing Compensation B (IAT) IAM Activation | `[3234]` IAM | yes |  |
| `0x0D2CD8` | Timing Compensation B (IAT) Max Additive | limits `[8258]` minus `[8260]` | yes |  |
| `0x0D3226` | Timing Compensation Imm. Cruise A (ECT) | `[6350]` coolant | yes | throttle closed |
| `0x0D3236` | Timing Compensation Imm. Cruise B (ECT) | `[6350]` coolant | yes | throttle open |
| `0x0D3206` | Timing Compensation Imm. Non-Cruise A (ECT) | `[6350]` coolant | yes | throttle closed |
| `0x0D3216` | Timing Compensation Imm. Non-Cruise B (ECT) | `[6350]` coolant | yes | throttle open |
| `0x0D54B0` | Timing Compensation Per Cylinder A | `[6624]` engine speed x `[63F8]` load | yes | first firing slot, not cylinder A |
| `0x0D5544` | Timing Compensation Per Cylinder B | `[6624]` engine speed x `[63F8]` load | yes | second slot |
| `0x0D55D8` | Timing Compensation Per Cylinder C | `[6624]` engine speed x `[63F8]` load | yes | third slot |
| `0x0D5670` | Timing Compensation Per Cylinder D | `[6624]` engine speed x `[63F8]` load | yes | fourth slot |
| `0x0D2D9C` | Timing Comp Minimum Load (Per Cylinder) | `[63F8]` load | yes |  |
| `0x0D2D98` | Timing Comp Maximum RPM (Per Cylinder) | `[6624]` engine speed | yes |  |
| `0x0D2DA0` | Timing Comp Minimum Coolant Temp (Per Cylinder) | `[6350]` coolant | yes |  |
| `0x0D91E0` | Ignition Dwell | `[4150]` engine speed x `[4130]` battery | yes |  |
<!-- end timing tables -->

## Boost, throttle, idle, cam, limit and sensor tables (item 435), and every table without effect

Same method as above. Since 2027-01-01 the three lists follow ECUFlash's folders, so the last one also holds folder 99.

<!-- other tables -->
| Address | Name in ECUFlash | Read or compared with | Name fits | Remark |
|---|---|---|---|---|
| `0x0C1340` | Target Boost | `[8558]` requested torque x `[6624]` engine speed | yes |  |
| `0x0C0CF4` | Target Boost Compensation (ECT) | `[6350]` coolant | yes |  |
| `0x0C0E3C` | Target Boost Compensation (IAT) | `[6364]` intake air temp | yes |  |
| `0x0C0EC4` | Target Boost Compensation (Atm. Pressure) | `[6898]` outside pressure x `[6624]` engine speed | yes |  |
| `0x0C1150` | Initial Wastegate Duty | `[8558]` requested torque x `[6624]` engine speed | yes |  |
| `0x0C0F58` | Max Wastegate Duty | `[8558]` requested torque x `[6624]` engine speed | yes |  |
| `0x014004` | Max Wastegate Duty Limit Post-Compensation | a number in the code | yes | caps every wastegate duty |
| `0x0C0C94` | Initial/Max Wastegate Duty Compensation (IAT) | `[6364]` intake air temp | yes |  |
| `0x0C0CB4` | Initial/Max Wastegate Duty Compensation (ECT) | `[6350]` coolant | yes |  |
| `0x0C0E7C` | Initial/Max Wastegate Duty Compensation (Atm. Pressure) | `[6898]` outside pressure x `[6624]` engine speed | yes |  |
| `0x0C0D28` | Turbo Dynamics Proportional | `[5CA0]` boost error | yes |  |
| `0x0C0D98` | Turbo Dynamics Integral Positive | `[5CA0]` boost error | yes |  |
| `0x0C0D60` | Turbo Dynamics Integral Negative | `[5CA0]` boost error | yes |  |
| `0x0C0CC4` | TD Proportional Compensation (IAT) | `[6364]` intake air temp | yes |  |
| `0x0C0CE4` | TD Integral Positive Compensation (IAT) | `[6364]` intake air temp | yes |  |
| `0x0C0CD4` | TD Integral Negative Compensation (IAT) | `[6364]` intake air temp | yes |  |
| `0x0C0BE8` | TD Activation Thresholds (RPM) | `[6624]` engine speed | yes |  |
| `0x0C0BD4` | TD Activation Thresholds (Target Boost) | `[5CA4]` target boost | yes | target minus outside pressure |
| `0x0C0BF0` | TD Integral Cumulative Range (WGDC Correction) | limits `[5CB0]` integral | yes |  |
| `0x0C0BDC` | TD Integral Negative Activation (Boost Error) | `[5CA0]` boost error | yes |  |
| `0x0C0BE0` | TD Integral Positive Activation (Boost Error) | `[5CA0]` boost error | yes |  |
| `0x0C0BE4` | TD Integral Negative Activation (Wastegate Duty) | `[5C98]` wastegate duty | yes |  |
| `0x0F99E0` | Requested Torque (Accelerator Pedal) SI-DRIVE Sport | `[64D8]` pedal x `[679C]` map engine speed | yes |  |
| `0x0F8B54` | Requested Torque Base (RPM) | `[679C]` map engine speed | yes |  |
| `0x0F9004` | Target Throttle Plate Position Cruise (Requested Torque Ratio) | `[8558]` requested torque x `[679C]` map engine speed | yes |  |
| `0x0F9284` | Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) | `[8558]` requested torque x `[679C]` map engine speed | yes |  |
| `0x0F9504` | Target Throttle Plate Position Maximum (Requested Torque Ratio) | `[8558]` requested torque x `[679C]` map engine speed | yes |  |
| `0x0C1800` | Calculated Engine Torque A | `[63F8]` load x `[6624]` engine speed | yes | Cruise |
| `0x0C1A80` | Calculated Engine Torque B | `[63F8]` load x `[6624]` engine speed | yes | Non-Cruise |
| `0x0C1D00` | Calculated Engine Torque C | `[63F8]` load x `[6624]` engine speed | yes | Cruise, used as IAM falls |
| `0x0C1F80` | Calculated Engine Torque D | `[63F8]` load x `[6624]` engine speed | yes | Non-Cruise, used as IAM falls |
| `0x0F9788` | Requested Torque Limit A (Per Gear/Engine Speed) | `[679C]` map engine speed x worked out | yes |  |
| `0x0DA96C` | Intake Cam Advance Angle Cruise (AVCS) | `[63F8]` load x `[6624]` engine speed | yes |  |
| `0x0DAC34` | Intake Cam Advance Angle Non-Cruise (AVCS) | `[63F8]` load x `[6624]` engine speed | yes |  |
| `0x0D6F34` | Idle Speed Target A | `[6350]` coolant | yes | just started, engine warming up or stopped |
| `0x0D6FB4` | Idle Speed Target C | `[6350]` coolant | yes | driven, warm |
| `0x0D7054` | Idle Speed Target D | `[6350]` coolant | yes | driven, not yet warm |
| `0x0D8084` | Idle Speed Stability B | `[895C]` idle target x `[6634]` rpm change | yes |  |
| `0x0CEED0` | Overrun Fueling RPM Resume Threshold | `[6350]` coolant | yes |  |
| `0x0CC498` | Overrun Enrich RPM Delta Activation | `[6634]` rpm change | yes |  |
| `0x0CC49C` | Overrun initial injector enrichment (pulsewidth) | sets `[7C28]` | yes |  |
| `0x0CC4EC` | Overrun Fueling Cut Counter RPM Threshold | `[6624]` engine speed | yes |  |
| `0x0CBCA0` | Overrun Fuel Cut Delay (1st Gear) | passes with the pedal released | yes | count to the first step, which cuts one injector |
| `0x0CBCA8` | Overrun Fuel Cut Delay (2nd Gear) | same | yes | same |
| `0x0CBCB0` | Overrun Fuel Cut Delay (3rd Gear) | same | yes | same |
| `0x0CBCB8` | Overrun Fuel Cut Delay (4th and 5th Gear) | same | yes | same |
| `0x0D7E40` | Idle Airflow Min Target Decel Adder (RPM x ECT) | `[6624]` engine speed x `[6350]` coolant | yes |  |
| `0x0CC410` | Extra Fuel After Fuel Cut | sets `[7BCC]` | yes | extra fuel after every fuel cut, until the rear sensor reads rich |
| `0x0D2560` | Boost Limit (Fuel Cut) | `[6898]` outside pressure x `[6624]` engine speed | yes |  |
| `0x0C0BFC` | Boost Control Disable (IAM) | `[3234]` IAM | yes |  |
| `0x0C0BF8` | Boost Control Disable (Fine Correction) | learned knock correction | yes |  |
| `0x0C0BAD` | Boost Control Disable Delay (Fine Correction) | `[5D02]` passes | yes |  |
| `0x0CC500` | Rev Limit (Fuel Cut) | engine speed | yes |  |
| `0x0CC518` | Rev Limit Fuel Resume (Boost) | `[620C]` manifold pressure | yes | fuel returns after a rev cut only under this pressure, 9.67 psi boost |
| `0x0F8948` | Speed Limiting A (Throttle) SI-DRIVE Sport/Sport Sharp | vehicle speed | yes |  |
| `0x0F8960` | Speed Limiting B (Throttle) SI-DRIVE Sport/Sport Sharp | vehicle speed | yes |  |
| `0x0D8AD8` | Manifold Pressure Sensor Scaling | `[4300]` MAP voltage | yes |  |
| `0x0D8A88` | Manifold Pressure Sensor Limits (CEL) | `[4300]` MAP voltage | yes |  |
| `0x0D8A39` | Manifold Pressure Sensor CEL Delays | passes of a fault test | yes |  |
| `0x0D9024` | Fuel Temp Sensor Scaling | worked out | yes |  |
| `0x0D8F34` | Intake Temp Sensor Scaling | worked out | yes |  |
| `0x0D8E4C` | Coolant Temp Sensor Scaling | worked out | yes |  |
| `0x0D932C` | Radiator Fan Modes A (ECT) | off `[8DF0]`, on `[8DF8]` (item 1151) | yes |  |
| `0x0D933C` | Radiator Fan Modes B (ECT) | off `[8DF0]`, on `[8DF8]` (item 1151) | yes | steady cruising: fans start later |
| `0x0D934C` | Radiator Fan Modes (Veh. Speed) | `[65FC]` speed | yes |  |
| `0x0C3474` | Gear Determination Thresholds A | sets `[6814]` | yes | A, B and C must stay equal |
| `0x0C3488` | Gear Determination Thresholds B | sets `[6814]` | yes | same |
| `0x0C349C` | Gear Determination Thresholds C | sets `[6814]` | yes | same |
| `0x0C0C0C` | Target Boost Compensation (1st Gear) | limits `[5CFC]` | yes | no effect today |
| `0x0C0C08` | Target Boost Compensation (1st Gear) Speed Disable | `[65FC]` speed | yes | 0, so only at standstill |
| `0x0D0244` | Primary Open Loop Fueling (KCA Additive B Low) | never looked up | yes | no effect today |
| `0x0D0404` | Primary Open Loop Fueling (KCA Additive B High) | never looked up | yes | no effect today |
| `0x0D05C4` | Primary Open Loop Fueling (Failsafe) | never looked up | yes | no effect today |
| `0x0D1740` | CL Fueling Target Compensation B (Load) | `[63F8]` load x `[6624]` engine speed | yes | no effect today |
| `0x0CBC5C` | CL to OL Delay/Switch SI-DRIVE Intelligent | sets `[79C4]` | yes | no effect today |
| `0x0CCD78` | CL to OL Transition with Delay (Throttle) | `[6624]` engine speed | yes | no effect today |
| `0x0CC178` | CL to OL Transition with Delay Throttle Hysteresis | `[62DC]` throttle plate | yes | no effect today |
| `0x0CE5F8` | CL to OL Transition with Delay (Base Pulse Width) | `[6624]` engine speed | yes | no effect today |
| `0x0CC174` | CL to OL Transition with Delay BPW Hysteresis | `[7348]` base pulse | yes | no effect today |
| `0x0CE640` | CL to OL Transition Counter Step Value (MAF) | `[63C4]` airflow | yes | no effect today |
| `0x0CC1D8` | CL Delay Maximum (Throttle) | `[62DC]` throttle plate | yes | no effect today |
| `0x0CC1F4` | CL Delay Maximum (Vehicle Speed) | `[65FC]` speed | yes | no effect today |
| `0x0CC17C` | CL Delay Minimum (ECT) | `[6350]` coolant | yes | no effect today |
| `0x0CC204` | CL Delay Maximum (Engine Load) | `[63F8]` load | yes | no effect today |
| `0x0CBC5A` | CL Delay Engine Load Counter Threshold | `[79EE]` passes | yes | no effect today |
| `0x0CC180` | CL Delay Maximum Engine Speed (Per Gear) | `[6624]` engine speed | yes | no effect today |
| `0x0CC1A8` | CL Delay Maximum Engine Speed (Neutral) | `[6624]` engine speed | yes | no effect today |
| `0x0CD346` | Cranking Fuel Injector Pulse Width D (ECT) | `[6350]` coolant | yes | no effect today |
| `0x0CD366` | Cranking Fuel Injector Pulse Width E (ECT) | `[6350]` coolant | yes | no effect today |
| `0x0CD386` | Cranking Fuel Injector Pulse Width F (ECT) | `[6350]` coolant | yes | no effect today |
| `0x0CED50` | Throttle Tip-in Enrichment A | `[62E4]` plate change | yes | no effect today |
| `0x0CEDE0` | Tip-in Enrichment Compensation B (ECT) | `[6350]` coolant | yes | no effect today |
| `0x0CD165` | Tip-in Enrichment Disable Applied Counter Threshold A (ECT) | `[6350]` coolant | yes | no effect today |
| `0x0CEE60` | Tip-in Enrichment Disable Throttle Cumulative Threshold A (ECT) | `[6350]` coolant | yes | no effect today |
| `0x0CC830` | Min Primary Base Enrichment 1 (Non-Primary OL) | `[6350]` coolant | no | factor on the after-start fuel while the test-mode connector is joined; ECUFlash shows half the real number; no effect today |
| `0x0C3BB0` | MAF Compensation (IAT) | `[6364]` intake air temp x `[6420]` airflow | yes | no effect today |
| `0x0F9C60` | Requested Torque (Accelerator Pedal) SI-DRIVE Sport Sharp | `[64D8]` pedal x `[679C]` map engine speed | yes | no effect today |
| `0x0F9EE0` | Requested Torque (Accelerator Pedal) SI-DRIVE Intelligent | `[64D8]` pedal x `[679C]` map engine speed | yes | no effect today |
| `0x0CC520` | Speed Limiting Enable (Fuel Cut) | `[65FC]` speed | yes | no effect today |
| `0x0CC528` | Speed Limiting Disable (Fuel Cut) | `[65FC]` speed | yes | no effect today |
| `0x0F8954` | Speed Limiting (Throttle) SI-DRIVE Intelligent | vehicle speed | yes | no effect today |
| `0x0D6F74` | Idle Speed Target B | `[6350]` coolant | yes | no effect today |
| `0x0D7EE8` | Idle Speed Stability A | `[895C]` idle target x `[6634]` rpm change | yes | no effect today |
| `0x0F98A0` | Requested Torque Limit B (Per Gear/Engine Speed) | `[679C]` map engine speed x worked out | yes | no effect today |
| `0x0D5394` | Timing Compensation Per Gear (1st) | `[63F8]` load x `[6624]` engine speed | yes | no effect today |
| `0x0D53C4` | Timing Compensation Per Gear (2nd) | `[63F8]` load x `[6624]` engine speed | yes | no effect today |
| `0x0D53F4` | Timing Compensation Per Gear (3rd) | `[63F8]` load x `[6624]` engine speed | yes | no effect today |
| `0x0D5424` | Timing Compensation Per Gear (4th) | `[63F8]` load x `[6624]` engine speed | yes | no effect today |
| `0x0D5454` | Timing Compensation Per Gear (5th) | `[63F8]` load x `[6624]` engine speed | yes | no effect today |
| `0x0D2D38` | Timing Compensation Per Gear Activation (RPM) | `[6624]` engine speed | yes | no effect today |
| `0x0D2D40` | Timing Compensation Per Gear Activation (Load) | `[63F8]` load | yes | no effect today |
<!-- end other tables -->
