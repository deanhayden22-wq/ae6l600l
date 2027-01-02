# Which table for which effect

Made by `scripts/trace/which_table_for_which_effect.py` from the measurements of `what-each-table-moves.md` (20.19e, every table up and down by a tenth of its largest value). Strongest first, at most eight.
First number: the table raised. Second: lowered. `↑` or `↓`: only raising or only lowering does something.
Sensor curves and the airflow curve move almost everything and are left out: they are there to make the reading true, not to tune with.
Strength compares a tenth of each table's own largest value. It is not a rank of how good an edit is.

## Timing (degrees)

| Situation | Tables |
|---|---|
| pedal press | Timing Compensation Imm. Cruise A (ECT) (+3.61 / −5.62); Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −2.01); Timing Compensation Imm. Cruise B (ECT) (↓ −5.33); Timing Compensation Per Cylinder A (+4.57 / −4.57); Base Timing Idle Minimum (+4.02 / −4.02); Timing Compensation A (IAT) (+3.61 / −0.6); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −1.9); Target Throttle Plate Position Cruise (Requested Torque Ratio) (−0.49 / +1.57) … |
| full pull | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Timing Compensation Per Cylinder A (+4.57 / −4.57); Turbo Dynamics Integral Positive (↓ +3.53); Timing Compensation B (IAT) (↓ −2.54); Target Boost Compensation (Atm. Pressure)_ (−0.48 / +1.19) … |
| lift and fuel cut | Timing Compensation Imm. Non-Cruise A (ECT) (+0.59 / −5.62); Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.04); Timing Compensation Per Cylinder A (+4.57 / −4.57); Base Timing Idle Minimum (+4.22 / −4.22); Timing Compensation A (IAT) (+3.73 / −0.63); Base Timing Primary Non-Cruise (↓ −1.05); Base Timing Reference Non-Cruise (AVCS related) (↓ −1.05); Knock Correction Advance Max Non-Cruise (↑ +1.05) … |
| cranking | Timing Compensation Imm. Cruise A (ECT) (+5.62 / −5.62); Base Timing Idle A (In-Gear) (↑ +3.58); Base Timing Idle B (In-Gear) (↑ +3.58); Timing Compensation A (IAT) (+0.91 / −0.91) |
| start at 20 °C | Timing Compensation Imm. Cruise A (ECT) (+5.62 / −5.62); Base Timing Idle A (Neutral) (↑ +3.87); Base Timing Idle B (Neutral) (↑ +3.58); Timing Compensation A (IAT) (↑ +0.91) |
| steady 3000 rpm, load 0.6, pedal well in | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation Per Cylinder A (+4.57 / −4.57); Timing Compensation A (IAT) (+4.54 / −4.54); Knock Correction Advance Max Non-Cruise (↑ +1.05); Engine Load Compensation Non-Cruise (MP) (−0.6 / +0.84); MAF Compensation (IAT) (−0.52 / +0.73) |
| hot, high load | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Timing Compensation Per Cylinder A (+4.57 / −4.57); Knock Correction Advance Max Non-Cruise (+1.05 / −1.05); Engine Load Compensation Non-Cruise (MP) (−0.63 / +0.63); MAF Compensation (IAT) (−0.54 / +0.54) … |
| idle | Timing Compensation Imm. Cruise A (ECT) (+5.62 / −5.48); Timing Compensation Per Cylinder A (+4.56 / −4.42); Idle Speed Target C (↑ −4.28); Base Timing Idle A (Neutral) (+3.86 / −3.72); Idle Speed Stability B (−2.41 / +3.52); Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ −1.49); Radiator Fan Modes A (ECT) (↓ −0.33) |
| light cruise, tumble valves shut | Timing Compensation Imm. Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Cruise (↓ −5.27); Base Timing Reference Cruise (AVCS related) (↓ −5.27); Timing Compensation Per Cylinder A (+4.57 / −4.57); Timing Compensation A (IAT) (+1.09 / −1.09); Knock Correction Advance Max Cruise (↑ +1.05) |
| driving, coolant 40 °C | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Knock Correction Advance Max Non-Cruise (+1.05 / −1.05); Engine Load Compensation Non-Cruise (MP) (−0.68 / +0.93); MAF Compensation (IAT) (−0.59 / +0.8); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −0.8) … |
| start at 0 °C | Timing Compensation Imm. Cruise A (ECT) (+5.62 / −5.62); Base Timing Idle A (Neutral) (↑ +3.76); Timing Compensation A (IAT) (↑ +3.43); Base Timing Idle B (Neutral) (↑ +3.09) |
| start at 50 °C | Timing Compensation Imm. Cruise A (ECT) (+5.62 / −5.62); Base Timing Idle A (Neutral) (↑ +3.87); Base Timing Idle B (Neutral) (↑ +3.87); Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ −1.59); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ −1.05) |
| 1st gear, high load | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Timing Compensation Per Cylinder A (+4.57 / −4.57); Knock Correction Advance Max Non-Cruise (+1.05 / −1.05); Engine Load Compensation Non-Cruise (MP) (−0.88 / +0.86); MAF Compensation (IAT) (−0.77 / +0.76) |
| 5th gear, high load | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Timing Compensation Per Cylinder A (+4.57 / −4.57); Knock Correction Advance Max Non-Cruise (+1.05 / −1.05); Engine Load Compensation Non-Cruise (MP) (−0.88 / +0.88); MAF Compensation (IAT) (−0.77 / +0.77) |
| at the rev limit | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Timing Compensation Per Cylinder A (+4.57 / −4.57); Knock Correction Advance Max Non-Cruise (+1.05 / −1.05) |
| 215 to 245 km/h | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.61); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Timing Compensation Per Cylinder A (+4.57 / −4.57); Knock Correction Advance Max Non-Cruise (+1.05 / −1.05); Engine Load Compensation Non-Cruise (MP) (−0.44 / +0.32); MAF Compensation (IAT) (↑ −0.37) |
| after knock | Timing Compensation Imm. Non-Cruise B (ECT) (+5.62 / −5.62); Base Timing Primary Non-Cruise (↓ −5.27); Base Timing Reference Non-Cruise (AVCS related) (↓ −5.27); Timing Compensation A (IAT) (+4.57 / −4.57); Timing Compensation Per Cylinder A (+4.57 / −4.57); Fine Correction Range (Load) (↓ +2.96); Knock Correction Advance Max Non-Cruise (+1.05 / −1.05); Feedback Correction Retard Value (−0.7 / +0.7) … |
| fuel learning, 40 s | Engine Load Compensation Non-Cruise (MP) (−0.78 / +0.8); MAF Compensation (IAT) (−0.69 / +0.69) |

## Mixture (factor on fuel, 0.01 = 1 %)

| Situation | Tables |
|---|---|
| pedal press | Tau Input A Rising Load Activation (+0.25 / −0.07); Min Primary Base Enrichment 1 Cruise (↑ +0.06); Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +0.06); CL Fueling Target Compensation A (Load) (−0.01 / +0.02); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.01) |
| full pull | Turbo Dynamics Integral Negative (↑ +0.18); Turbo Dynamics Integral Positive (+0.01 / −0.1); Primary Open Loop Fueling (KCA Alternate Mode) (+0.04 / −0.04); Initial Wastegate Duty_ (+0.01 / −0.03); Initial/Max Wastegate Duty Compensation (Atm. Pressure) (+0.01 / −0.03); Primary Open Loop Fueling Compensation (ECT) (+0.03 / −0.03); Engine Load Compensation Non-Cruise (MP) (↓ −0.02); Initial/Max Wastegate Duty Compensation (ECT) (+0.01 / −0.02) … |
| lift and fuel cut | Tau Input A Rising Load Activation (+0.16 / −0.09); Min Primary Base Enrichment 1 Non-Cruise (↑ +0.07); Tau Input A Falling Load Activation (−0.05 / +0.05); CL Fueling Target Compensation A (Load) (−0.02 / +0.01); CL Fueling Target Compensation Imm. Non-Cruise (ECT) (↓ −0.02) |
| cranking | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2A (+0.22 / −0.22); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1A (↑ +0.09); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2A (↑ +0.09); Min Primary Base Enrichment 1 Cruise (+0.07 / −0.07); CL Fueling Target Compensation A (Load) (↓ +0.02) |
| start at 20 °C | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2A (+0.22 / −0.22); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1A (↑ +0.09); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2A (↑ +0.08); Min Primary Base Enrichment 1 Cruise (+0.07 / −0.07); CL Fueling Target Compensation A (Load) (↓ +0.02) |
| steady 3000 rpm, load 0.6, pedal well in | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.1); Requested Torque Base (RPM) (↓ +0.1); Min Primary Base Enrichment 1 Non-Cruise (↑ +0.07); CL Fueling Target Compensation A (Load) (−0.01 / +0.02); CL Fueling Target Compensation Imm. Non-Cruise (ECT) (↓ −0.01); Minimum Primary Open Loop Enrichment (Accelerator) (↑ −0.01); Minimum Primary Open Loop Enrichment (Throttle) (↑ −0.01) |
| hot, high load | Primary Open Loop Fueling (KCA Alternate Mode) (+0.04 / −0.04); Primary Open Loop Fueling Compensation (ECT) (+0.03 / −0.03); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +0.02) |
| idle | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +0.44); Min Primary Base Enrichment 1 Cruise (↑ +0.07); CL Fueling Target Compensation A (Load) (↑ −0.03); CL Fueling Target Compensation Imm. Cruise (ECT) (↓ −0.03); Minimum Primary Open Loop Enrichment (Accelerator) (↑ −0.03); Minimum Primary Open Loop Enrichment (Throttle) (↑ −0.03); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.03) |
| light cruise, tumble valves shut | Min Primary Base Enrichment 1 Cruise (↑ +0.07); CL Fueling Target Compensation A (Load) (−0.01 / +0.02); CL Fueling Target Compensation Imm. Cruise (ECT) (↓ −0.01) |
| driving, coolant 40 °C | Min Primary Base Enrichment 1 Non-Cruise (+0.07 / −0.02); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.07); Requested Torque Base (RPM) (↓ +0.07); CL Fueling Target Compensation A (Load) (↓ +0.03); Primary Open Loop Fueling (KCA Alternate Mode) (+0.03 / −0.03); Primary Open Loop Fueling Compensation (ECT) (+0.02 / −0.02); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +0.01) |
| start at 0 °C | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2A (+0.22 / −0.22); Timing Compensation Imm. Cruise A (ECT) (↓ +0.21); Base Timing Idle A (Neutral) (↓ +0.17); Idle Speed Target A (↓ +0.15); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1A (↑ +0.09); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2A (↑ +0.09); Min Primary Base Enrichment 1 Cruise (+0.07 / −0.07); CL Fueling Target Compensation A (Load) (↓ +0.02) |
| start at 50 °C | Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2A (+0.19 / −0.02); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1A (+0.09 / −0.04); Min Primary Base Enrichment 1 Cruise (↑ +0.07); Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2A (↑ +0.04); Base Timing Idle A (Neutral) (↑ −0.03); Idle Speed Target A (−0.03 / +0.02); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ −0.03); Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ −0.03) … |
| 1st gear, high load | Primary Open Loop Fueling (KCA Alternate Mode) (+0.04 / −0.04); Primary Open Loop Fueling Compensation (ECT) (+0.03 / −0.03); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +0.02) |
| 5th gear, high load | Primary Open Loop Fueling (KCA Alternate Mode) (+0.04 / −0.04); Primary Open Loop Fueling Compensation (ECT) (+0.02 / −0.02); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +0.02); Engine Load Compensation Non-Cruise (MP) (↑ +0.01) |
| at the rev limit | Primary Open Loop Fueling (KCA Alternate Mode) (+0.04 / −0.04); Primary Open Loop Fueling Compensation (ECT) (+0.03 / −0.03); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +0.02) |
| 215 to 245 km/h | Primary Open Loop Fueling (KCA Alternate Mode) (+0.04 / −0.04); Primary Open Loop Fueling Compensation (ECT) (+0.03 / −0.03); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +0.02) |
| after knock | Primary Open Loop Fueling (KCA Alternate Mode) (+0.04 / −0.04); Primary Open Loop Fueling Compensation (ECT) (+0.02 / −0.02); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +0.02) |
| fuel learning, 40 s | CL Fueling Target Compensation A (Load) (−0.01 / +0.02); CL Fueling Target Compensation Imm. Non-Cruise (ECT) (↓ −0.01) |

## Injector time without dead time (µs)

| Situation | Tables |
|---|---|
| pedal press | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+1681 / −681); Requested Torque Base (RPM) (−571 / +1668); Per Injector Pulse Width Compensation A (+1155 / −1155); Injector Flow Scaling (+1150 / −1056); CL to OL Delay_ (↑ −599); MAF Compensation (IAT) (+572 / −580); Engine Load Compensation Non-Cruise (MP) (+504 / −525); Target Throttle Plate Position Cruise (Requested Torque Ratio) (+265 / −298) … |
| full pull | Turbo Dynamics Integral Negative (+7242 / −51.2); Turbo Dynamics Integral Positive (+516 / −5261); Per Injector Pulse Width Compensation A (+2355 / −2355); Injector Flow Scaling (+2052 / −2052); Rev Limit (Fuel Cut) (↓ −1380); Rev Limit On (↓ −1380); Target Boost Compensation (Atm. Pressure)_ (+1366 / −1358); Target Boost Compensation (ECT) (+1366 / −1358) … |
| lift and fuel cut | Per Injector Pulse Width Compensation A (+405 / −330); Injector Flow Scaling (+351 / −330); Min Primary Base Enrichment 1 Non-Cruise (↑ +196); Engine Load Compensation Non-Cruise (MP) (+193 / −194); MAF Compensation (IAT) (+178 / −179); CL Fueling Target Compensation A (Load) (−45.2 / +43.5); CL Fueling Target Compensation Imm. Non-Cruise (ECT) (↓ −45.2) |
| cranking | Cranking Fuel Injector Pulse Width A (ECT) (+12872 / −12872); Cranking Fuel IPW Compensation (MAP) (+2438 / −2438); Cranking Fuel IPW Compensation (Accelerator) (+2241 / −2241); Cranking Fuel IPW Compensation (IAT) (+2241 / −2241); Cranking Fuel IPW Compensation Imm. Cruise (RPM) (+2241 / −1681) |
| start at 20 °C | Cranking Fuel Injector Pulse Width A (ECT) (+13954 / −13954); Cranking Fuel IPW Compensation (MAP) (+2438 / −2438); Cranking Fuel IPW Compensation (Accelerator) (+2430 / −2430); Cranking Fuel IPW Compensation (IAT) (+2430 / −2430); Cranking Fuel IPW Compensation Imm. Cruise (RPM) (+2430 / −2430); Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +79) |
| steady 3000 rpm, load 0.6, pedal well in | Injector Flow Scaling (+321 / −337); Per Injector Pulse Width Compensation A (+326 / −326); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +302); Requested Torque Base (RPM) (↓ +302); Min Primary Base Enrichment 1 Non-Cruise (↑ +211); Engine Load Compensation Non-Cruise (MP) (+189 / −199); MAF Compensation (IAT) (+164 / −172); CL Fueling Target Compensation A (Load) (−46.8 / +51.8) … |
| hot, high load | Per Injector Pulse Width Compensation A (+1641 / −1641); Injector Flow Scaling (+1430 / −1430); Engine Load Compensation Non-Cruise (MP) (+904 / −895); MAF Compensation (IAT) (+782 / −776); Primary Open Loop Fueling (KCA Alternate Mode) (+439 / −439); Primary Open Loop Fueling Compensation (ECT) (+305 / −306); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +176) |
| idle | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +1910); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +448); Idle Speed Target C (↑ +218); Timing Compensation Imm. Cruise A (ECT) (−73 / +170); Per Injector Pulse Width Compensation A (+153 / −152); Idle Speed Stability B (+94.2 / −150); Injector Flow Scaling (+130 / −134); Timing Compensation Per Cylinder A (−63 / +124) … |
| light cruise, tumble valves shut | Per Injector Pulse Width Compensation A (+280 / −280); Injector Flow Scaling (+255 / −255); Engine Load Compensation Cruise (MP) (+148 / −148); Min Primary Base Enrichment 1 Cruise (↑ +146); MAF Compensation (IAT) (+128 / −128) |
| driving, coolant 40 °C | Injector Flow Scaling (+931 / −1065); Per Injector Pulse Width Compensation A (+1012 / −1012); Engine Load Compensation Non-Cruise (MP) (+375 / −607); MAF Compensation (IAT) (+326 / −502); Primary Open Loop Fueling (KCA Alternate Mode) (+275 / −275); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +200); Requested Torque Base (RPM) (↓ +200); Min Primary Base Enrichment 1 Non-Cruise (+194 / −68.2) … |
| start at 0 °C | Cranking Fuel Injector Pulse Width A (ECT) (+13966 / −13965); Cranking Fuel IPW Compensation (MAP) (+3961 / −3961); Cranking Fuel IPW Compensation (Accelerator) (+3949 / −3949); Cranking Fuel IPW Compensation (IAT) (+3949 / −3949); Cranking Fuel IPW Compensation Imm. Cruise (RPM) (+3949 / −3949); Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +119) |
| start at 50 °C | Cranking Fuel Injector Pulse Width A (ECT) (+13948 / −6566); Cranking Fuel IPW Compensation (MAP) (+914 / −914); Cranking Fuel IPW Compensation (Accelerator) (+910 / −910); Cranking Fuel IPW Compensation (IAT) (+910 / −910); Cranking Fuel IPW Compensation Imm. Cruise (RPM) (+910 / −910) |
| 1st gear, high load | Per Injector Pulse Width Compensation A (+1512 / −1512); Injector Flow Scaling (+1318 / −1318); Engine Load Compensation Non-Cruise (MP) (+826 / −847); MAF Compensation (IAT) (+715 / −732); Primary Open Loop Fueling (KCA Alternate Mode) (+366 / −366); Primary Open Loop Fueling Compensation (ECT) (+240 / −240); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +146) |
| 5th gear, high load | Per Injector Pulse Width Compensation A (+1494 / −1494); Injector Flow Scaling (+1419 / −1302); Engine Load Compensation Non-Cruise (MP) (+934 / −830); MAF Compensation (IAT) (+803 / −723); Primary Open Loop Fueling (KCA Alternate Mode) (+370 / −366); Primary Open Loop Fueling Compensation (ECT) (+224 / −224); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +146) |
| at the rev limit | Rev Limit (Fuel Cut) (↑ +10874); Rev Limit On (↑ +10874); Per Injector Pulse Width Compensation A (↑ +1246); Injector Flow Scaling (↑ +1149); Engine Load Compensation Non-Cruise (MP) (↑ +696); MAF Compensation (IAT) (↑ +608); Primary Open Loop Fueling (KCA Alternate Mode) (↑ +322); Primary Open Loop Fueling Compensation (ECT) (↑ +246) … |
| 215 to 245 km/h | Rev Limit (Fuel Cut) (↓ −11980); Rev Limit On (↓ −11980); Per Injector Pulse Width Compensation A (+1400 / −1375); Injector Flow Scaling (+1120 / −1198); Engine Load Compensation Non-Cruise (MP) (+668 / −709); MAF Compensation (IAT) (+582 / −611); Primary Open Loop Fueling (KCA Alternate Mode) (+317 / −329); Primary Open Loop Fueling Compensation (ECT) (+246 / −253) … |
| after knock | Per Injector Pulse Width Compensation A (+1196 / −1196); Injector Flow Scaling (+1128 / −1034); Engine Load Compensation Non-Cruise (MP) (+753 / −658); MAF Compensation (IAT) (+651 / −571); Primary Open Loop Fueling (KCA Alternate Mode) (+352 / −327); Primary Open Loop Fueling Compensation (ECT) (+210 / −198); Primary Open Loop Fueling Compensation (Timing Compensation)_ (↑ +138) |
| fuel learning, 40 s | Per Injector Pulse Width Compensation A (+160 / −310); Injector Flow Scaling (+135 / −280); CL Fueling Target Compensation Imm. Non-Cruise (ECT) (↑ +208); Engine Load Compensation Non-Cruise (MP) (↓ −154); CL Fueling Target Compensation A (Load) (−42.5 / +152); MAF Compensation (IAT) (↓ −134) |

## Throttle plate (%)

| Situation | Tables |
|---|---|
| pedal press | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+45.7 / −14.3); Requested Torque Base (RPM) (−12 / +45.7); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+7.91 / −4.06); Target Throttle Plate Position Cruise (Requested Torque Ratio) (+4.54 / −0.69); Idle Airflow Min Target Decel Adder (RPM x ECT) (+0.93 / −0.98) |
| full pull | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↓ −4.81); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −0.69) |
| lift and fuel cut | Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (↑ +8.6); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +4.59); Requested Torque Base (RPM) (↓ +2.3); Idle Airflow Min Target Decel Adder (RPM x ECT) (+0.81 / −0.9) |
| cranking | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +8.54); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +1.54) |
| start at 20 °C | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +8.31); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +2.89) |
| steady 3000 rpm, load 0.6, pedal well in | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+47.9 / −12.8); Requested Torque Base (RPM) (−11.4 / +47.9); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+8.6 / −8.6); Requested Torque Limit A (Per Gear/Engine Speed) (↓ −4.92); Idle Airflow Min Target Decel Adder (RPM x ECT) (+0.91 / −0.96) |
| hot, high load | Requested Torque Limit A (Per Gear/Engine Speed) (↓ −48.2); Requested Torque Base (RPM) (↑ −39) |
| idle | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +9.07); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +2.85); Idle Speed Target C (↑ +1.15); Idle Speed Stability B (+0.5 / −0.86) |
| light cruise, tumble valves shut | Target Throttle Plate Position Cruise (Requested Torque Ratio) (+8.6 / −3.78); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+2.48 / −2.56); Idle Airflow Min Target Decel Adder (RPM x ECT) (+0.99 / −1.18) |
| driving, coolant 40 °C | Requested Torque Limit A (Per Gear/Engine Speed) (↓ −50.5); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+47.9 / −11.3); Requested Torque Base (RPM) (−41.3 / +47.9); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+8.6 / −8.6) |
| start at 0 °C | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +8.54); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +3.47); Idle Speed Target A (↑ +1.55); Idle Speed Stability B (↑ +1.2); Base Timing Idle A (Neutral) (↓ +0.99); Timing Compensation Imm. Cruise A (ECT) (↓ +0.97) |
| start at 50 °C | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +6.72); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.82) |
| 5th gear, high load | Requested Torque Limit A (Per Gear/Engine Speed) (↓ −50.4); Requested Torque Base (RPM) (↑ −40.9) |
| at the rev limit | Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+8.6 / −8.6); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+6.91 / −4.8); Requested Torque Base (RPM) (−2.77 / +4.41); Idle Airflow Min Target Decel Adder (RPM x ECT) (+0.67 / −0.67) |
| 215 to 245 km/h | Speed Limiting B (Throttle) SI-DRIVE Sport/Sport Sharp (↑ +62.6); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+8.6 / −8.6); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+2.31 / −2.19); Requested Torque Base (RPM) (−0.58 / +0.81); Idle Airflow Min Target Decel Adder (RPM x ECT) (+0.67 / −0.67) |
| after knock | Requested Torque Limit A (Per Gear/Engine Speed) (↓ −51.7); Requested Torque Base (RPM) (↑ −42.6); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −24.6); Target Throttle Plate Position Maximum (Requested Torque Ratio) (↓ −1.2); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (↓ −1.2) |

## Torque request

| Situation | Tables |
|---|---|
| pedal press | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −38.3) |
| full pull | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −38.3) |
| lift and fuel cut | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −5.19) |
| cranking | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +38.3) |
| start at 20 °C | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +38.3) |
| steady 3000 rpm, load 0.6, pedal well in | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −38.3); Requested Torque Limit A (Per Gear/Engine Speed) (↓ −11) |
| hot, high load | Requested Torque Limit A (Per Gear/Engine Speed) (+22.2 / −50); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −16.1) |
| idle | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +38.3) |
| light cruise, tumble valves shut | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −26) |
| driving, coolant 40 °C | Requested Torque Limit A (Per Gear/Engine Speed) (+29.3 / −50); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −38.3) |
| start at 0 °C | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +38.3) |
| start at 50 °C | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +38.3) |
| 1st gear, high load | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −38.3) |
| 5th gear, high load | Requested Torque Limit A (Per Gear/Engine Speed) (+25.8 / −50); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −12.5) |
| at the rev limit | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −38.3) |
| 215 to 245 km/h | Speed Limiting B (Throttle) SI-DRIVE Sport/Sport Sharp (↑ +247); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+38.3 / −38.3); Requested Torque Limit A (Per Gear/Engine Speed) (↑ +10) |
| after knock | Requested Torque Limit A (Per Gear/Engine Speed) (+22.2 / −50); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −22.6) |

## Boost target (mmHg, 51.7 = 1 psi)

| Situation | Tables |
|---|---|
| pedal press | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+113 / −280); Target Boost_ (↓ −170); Target Boost Compensation (Atm. Pressure)_ (+158 / −158); Target Boost Compensation (ECT) (+158 / −158); Target Boost Compensation (IAT)_ (↑ +155) |
| full pull | Target Boost Compensation (Atm. Pressure)_ (+172 / −172); Target Boost Compensation (ECT) (+172 / −172); Target Boost_ (+170 / −170); Target Boost Compensation (IAT)_ (+169 / −169) |
| lift and fuel cut | Target Boost_ (+170 / −170); Target Boost Compensation (Atm. Pressure)_ (↑ +157); Target Boost Compensation (IAT)_ (+154 / −29.4); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +79.2); Target Boost Compensation (ECT) (↓ −29.9) |
| cranking | Target Boost_ (+170 / −170); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +67); Target Boost Compensation (Atm. Pressure)_ (↑ +27.9); Target Boost Compensation (ECT) (↓ −27.9); Target Boost Compensation (IAT)_ (+27.5 / −27.5) |
| start at 20 °C | Target Boost_ (+170 / −170); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +79.2); Target Boost Compensation (Atm. Pressure)_ (↑ +24.7); Target Boost Compensation (ECT) (↓ −24.7); Target Boost Compensation (IAT)_ (+24.3 / −24.3) |
| steady 3000 rpm, load 0.6, pedal well in | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+61.4 / −247); Target Boost_ (↓ −170); Target Boost Compensation (Atm. Pressure)_ (+163 / −163); Target Boost Compensation (ECT) (+163 / −163); Target Boost Compensation (IAT)_ (↑ +160); Requested Torque Limit A (Per Gear/Engine Speed) (↓ −14.3) |
| hot, high load | Target Boost Compensation (Atm. Pressure)_ (+172 / −172); Target Boost Compensation (ECT) (+172 / −172); Target Boost_ (+170 / −170); Target Boost Compensation (IAT)_ (+169 / −169) |
| idle | Target Boost_ (+170 / −170); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +78.7); Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ −32); Target Boost Compensation (Atm. Pressure)_ (↑ +27.9); Target Boost Compensation (ECT) (↓ −27.9); Target Boost Compensation (IAT)_ (+27.5 / −27.5) |
| light cruise, tumble valves shut | Target Boost_ (+170 / −170); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+79.2 / −53.7); Target Boost Compensation (Atm. Pressure)_ (↑ +33.8); Target Boost Compensation (ECT) (↓ −33.8); Target Boost Compensation (IAT)_ (+33.3 / −33.3) |
| driving, coolant 40 °C | Target Boost Compensation (Atm. Pressure)_ (+172 / −172); Target Boost Compensation (ECT) (+172 / −172); Target Boost_ (+170 / −170); Target Boost Compensation (IAT)_ (+169 / −169); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+114 / −70.5) |
| start at 0 °C | Target Boost_ (+170 / −170); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +79.2); Target Boost Compensation (Atm. Pressure)_ (↑ +24.7); Target Boost Compensation (ECT) (↓ −24.7); Target Boost Compensation (IAT)_ (+24.3 / −24.3) |
| start at 50 °C | Target Boost_ (+170 / −170); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +79.2); Target Boost Compensation (Atm. Pressure)_ (↑ +24.7); Target Boost Compensation (ECT) (↓ −24.7); Target Boost Compensation (IAT)_ (+24.3 / −24.3) |
| 1st gear, high load | Target Boost Compensation (Atm. Pressure)_ (+172 / −172); Target Boost Compensation (ECT) (+172 / −172); Target Boost_ (+170 / −170); Target Boost Compensation (IAT)_ (+169 / −169) |
| 5th gear, high load | Target Boost Compensation (Atm. Pressure)_ (+172 / −172); Target Boost Compensation (ECT) (+172 / −172); Target Boost_ (+170 / −170); Target Boost Compensation (IAT)_ (+169 / −169) |
| at the rev limit | Target Boost_ (+170 / −170); Target Boost Compensation (Atm. Pressure)_ (+156 / −82.4); Target Boost Compensation (ECT) (+156 / −82.4); Target Boost Compensation (IAT)_ (+154 / −81.1); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+85.8 / −69) |
| 215 to 245 km/h | Speed Limiting B (Throttle) SI-DRIVE Sport/Sport Sharp (↑ +708); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+396 / −33.9); Target Boost_ (+170 / −170); Target Boost Compensation (Atm. Pressure)_ (↑ +170); Target Boost Compensation (IAT)_ (+167 / −84.5); Target Boost Compensation (ECT) (↓ −85.8) |
| after knock | Target Boost Compensation (Atm. Pressure)_ (+172 / −172); Target Boost Compensation (ECT) (+172 / −172); Target Boost_ (+170 / −170); Target Boost Compensation (IAT)_ (+169 / −169) |

## Wastegate duty (%)

| Situation | Tables |
|---|---|
| pedal press | Max Wastegate Duty Limit Post-Compensation (+2.75 / −8); Initial/Max Wastegate Duty Compensation (ECT) (↓ −5.65); Initial/Max Wastegate Duty Compensation (IAT) (↓ −5.65); Max Wastegate Duty_ (↓ −5); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −5); Target Boost Compensation (Atm. Pressure)_ (↓ −5); Target Boost Compensation (ECT) (↓ −5); Target Boost_ (↓ −5) |
| full pull | Turbo Dynamics Integral Negative (−47.3 / −2.89); Turbo Dynamics Integral Positive (↓ −47.3); Max Wastegate Duty Limit Post-Compensation (+5.87 / −5); Target Boost_ (+5.23 / −5.13); Initial/Max Wastegate Duty Compensation (Atm. Pressure) (↓ −4.87); Target Boost Compensation (Atm. Pressure)_ (+4.85 / −4.74); Target Boost Compensation (ECT) (+4.85 / −4.74); Target Boost Compensation (IAT)_ (+4.77 / −4.66) … |
| lift and fuel cut | Initial/Max Wastegate Duty Compensation (Atm. Pressure) (+3.75 / −1.57); Initial/Max Wastegate Duty Compensation (ECT) (+3.75 / −1.57); Initial/Max Wastegate Duty Compensation (IAT) (+3.75 / −1.57); Max Wastegate Duty_ (+3.75 / −1.57); Initial Wastegate Duty_ (+3.41 / −1.57); Max Wastegate Duty Limit Post-Compensation (↓ −1.57); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (−1.57 / −1.57); Target Boost Compensation (ECT) (↓ −1.57) … |
| steady 3000 rpm, load 0.6, pedal well in | Initial/Max Wastegate Duty Compensation (Atm. Pressure) (↓ −9.89); Max Wastegate Duty_ (↓ −9); Initial/Max Wastegate Duty Compensation (ECT) (↓ −8.04); Initial/Max Wastegate Duty Compensation (IAT) (↓ −8.04); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −7.61); Max Wastegate Duty Limit Post-Compensation (↓ −7.12) |
| hot, high load | Turbo Dynamics Integral Positive (↓ −26.1); Target Boost Compensation (Atm. Pressure)_ (+1.39 / −17.4); Target Boost Compensation (ECT) (+1.39 / −17.4); Target Boost_ (+1.39 / −17.2); Target Boost Compensation (IAT)_ (+1.39 / −17.1); TD Integral Cumulative Range (WGDC Correction) (+1.03 / −9); Initial Wastegate Duty_ (+1.39 / −8); Max Wastegate Duty_ (↓ −7.61) … |
| light cruise, tumble valves shut | Initial/Max Wastegate Duty Compensation (Atm. Pressure) (↓ −9.38); Initial/Max Wastegate Duty Compensation (IAT) (+5 / −7.62); Initial/Max Wastegate Duty Compensation (ECT) (↑ +5); Max Wastegate Duty Limit Post-Compensation (↓ −3) |
| driving, coolant 40 °C | Initial/Max Wastegate Duty Compensation (Atm. Pressure) (+6.54 / −9.38); Max Wastegate Duty_ (+6.54 / −9); Initial/Max Wastegate Duty Compensation (IAT) (+6.54 / −7.62); Initial/Max Wastegate Duty Compensation (ECT) (+6.54 / −7.46); Max Wastegate Duty Limit Post-Compensation (↓ −3); Requested Torque Limit A (Per Gear/Engine Speed) (+1.54 / −1.19); Initial Wastegate Duty_ (↓ −1.36); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −1.05) |
| 1st gear, high load | Turbo Dynamics Integral Positive (↓ −46.6); Initial/Max Wastegate Duty Compensation (Atm. Pressure) (+7.5 / −8.7); Max Wastegate Duty_ (↓ −8.58); Initial Wastegate Duty_ (↓ −8); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −7.5); Initial/Max Wastegate Duty Compensation (ECT) (+6.09 / −6.99); Initial/Max Wastegate Duty Compensation (IAT) (+6.09 / −6.99); Turbo Dynamics Proportional (↓ −6.61) … |
| 5th gear, high load | Max Wastegate Duty_ (+3.17 / −9); Initial/Max Wastegate Duty Compensation (Atm. Pressure) (↓ −8.65); Initial/Max Wastegate Duty Compensation (ECT) (+7.03 / −7.03); Initial/Max Wastegate Duty Compensation (IAT) (+7.03 / −7.03); Turbo Dynamics Proportional (↓ −3.44); Requested Torque Limit A (Per Gear/Engine Speed) (↑ +3.26); Target Boost Compensation (Atm. Pressure)_ (↓ −2.19); Target Boost Compensation (ECT) (↓ −2.19) … |
| at the rev limit | Initial Wastegate Duty_ (+8 / −8); Initial/Max Wastegate Duty Compensation (Atm. Pressure) (+4.02 / −3.75); Initial/Max Wastegate Duty Compensation (ECT) (+3.31 / −3.05); Initial/Max Wastegate Duty Compensation (IAT) (+3.31 / −3.05); Max Wastegate Duty_ (↓ −1.62); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −1.62); TD Integral Cumulative Range (WGDC Correction) (↓ −1.62); Target Boost Compensation (Atm. Pressure)_ (↓ −1.62) … |
| 215 to 245 km/h | Speed Limiting B (Throttle) SI-DRIVE Sport/Sport Sharp (+11.4 / +1.3); Initial/Max Wastegate Duty Compensation (Atm. Pressure) (+8.75 / −5.02); Initial Wastegate Duty_ (+8 / −8); Initial/Max Wastegate Duty Compensation (ECT) (+7.11 / −5.02); Initial/Max Wastegate Duty Compensation (IAT) (+7.11 / −5.02); Max Wastegate Duty_ (+1.77 / −5.02); Turbo Dynamics Proportional (↓ −4.84); Target Boost_ (↓ −2.84) … |
| after knock | Initial/Max Wastegate Duty Compensation (Atm. Pressure) (+8.12 / −9.31); Max Wastegate Duty_ (+5.49 / −9); Requested Torque Limit A (Per Gear/Engine Speed) (+8.33 / −1.34); Initial/Max Wastegate Duty Compensation (ECT) (+6.6 / −7.57); Initial/Max Wastegate Duty Compensation (IAT) (+6.6 / −7.57); Initial Wastegate Duty_ (↓ −2.69); Max Wastegate Duty Limit Post-Compensation (↓ −2.51); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ −1.32) … |

## Intake cam target (degrees)

| Situation | Tables |
|---|---|
| pedal press | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+6 / −1.2); Requested Torque Base (RPM) (−1.2 / +5.93); Intake Cam Advance Angle Non-Cruise (AVCS) (+2.79 / −1.63); MAF Compensation (IAT) (+2.57 / −1.2); Engine Load Compensation Non-Cruise (MP) (+2.42 / −1.2); Intake Cam Advance Angle Cruise (AVCS) (↑ +1.38); Target Throttle Plate Position Cruise (Requested Torque Ratio) (+1.08 / −1.15); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+0.91 / −0.91) … |
| full pull | Turbo Dynamics Integral Positive (↓ −5); Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3); Intake Cam Advance Angle Cruise (AVCS) (+1.23 / −1.17); MAF Compensation (IAT) (↓ −0.51) |
| lift and fuel cut | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3) |
| steady 3000 rpm, load 0.6, pedal well in | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3); Engine Load Compensation Non-Cruise (MP) (↓ −0.53) |
| hot, high load | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3) |
| light cruise, tumble valves shut | Intake Cam Advance Angle Cruise (AVCS) (+3 / −3) |
| driving, coolant 40 °C | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3); Engine Load Compensation Non-Cruise (MP) (+2.84 / −2.84); MAF Compensation (IAT) (+2.46 / −2.46) |
| 1st gear, high load | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3) |
| 5th gear, high load | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3) |
| at the rev limit | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3) |
| 215 to 245 km/h | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3) |
| after knock | Intake Cam Advance Angle Non-Cruise (AVCS) (+3 / −3); Engine Load Compensation Non-Cruise (MP) (↑ +0.52) |

## Load (g/rev)

| Situation | Tables |
|---|---|
| pedal press | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+0.18 / −0.09); Requested Torque Base (RPM) (−0.07 / +0.18); MAF Compensation (IAT) (+0.08 / −0.08); Engine Load Compensation Non-Cruise (MP) (+0.07 / −0.07); Target Throttle Plate Position Cruise (Requested Torque Ratio) (+0.03 / −0.03); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+0.03 / −0.03) |
| full pull | Turbo Dynamics Integral Positive (+0.07 / −0.69); Turbo Dynamics Integral Negative (+0.58 / −0.02); Target Boost Compensation (Atm. Pressure)_ (+0.24 / −0.21); Target Boost Compensation (ECT) (+0.24 / −0.21); Target Boost Compensation (IAT)_ (+0.24 / −0.21); Target Boost_ (+0.24 / −0.21); Engine Load Compensation Non-Cruise (MP) (+0.18 / −0.18); MAF Compensation (IAT) (+0.16 / −0.16) … |
| lift and fuel cut | Engine Load Compensation Non-Cruise (MP) (+0.04 / −0.04); MAF Compensation (IAT) (+0.03 / −0.03) |
| start at 20 °C | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +0.15); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.07) |
| steady 3000 rpm, load 0.6, pedal well in | Engine Load Compensation Non-Cruise (MP) (+0.04 / −0.04); MAF Compensation (IAT) (+0.03 / −0.03) |
| hot, high load | Engine Load Compensation Non-Cruise (MP) (+0.14 / −0.14); MAF Compensation (IAT) (+0.12 / −0.12) |
| idle | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +0.35); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.1); Idle Speed Target C (↑ +0.05); Timing Compensation Imm. Cruise A (ECT) (↓ +0.04); Idle Speed Stability B (+0.02 / −0.03); Timing Compensation Per Cylinder A (↓ +0.03) |
| light cruise, tumble valves shut | Engine Load Compensation Cruise (MP) (+0.03 / −0.03); MAF Compensation (IAT) (+0.02 / −0.02) |
| driving, coolant 40 °C | Engine Load Compensation Non-Cruise (MP) (+0.09 / −0.09); MAF Compensation (IAT) (+0.08 / −0.08) |
| start at 0 °C | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +0.14); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.07) |
| start at 50 °C | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +0.22); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +0.12); Idle Speed Stability B (+0.09 / −0.04); Timing Compensation Imm. Cruise A (ECT) (↓ +0.05); Idle Speed Target A (↓ +0.04); Base Timing Idle A (Neutral) (↓ +0.03); Engine Load Compensation Cruise (MP) (+0.03 / −0.02); MAF Compensation (IAT) (+0.02 / −0.02) |
| 1st gear, high load | Engine Load Compensation Non-Cruise (MP) (+0.12 / −0.12); MAF Compensation (IAT) (+0.1 / −0.1) |
| 5th gear, high load | Engine Load Compensation Non-Cruise (MP) (+0.12 / −0.12); MAF Compensation (IAT) (+0.1 / −0.1) |
| at the rev limit | Engine Load Compensation Non-Cruise (MP) (+0.09 / −0.09); MAF Compensation (IAT) (+0.08 / −0.08) |
| 215 to 245 km/h | Engine Load Compensation Non-Cruise (MP) (+0.11 / −0.11); MAF Compensation (IAT) (+0.09 / −0.09) |
| after knock | Engine Load Compensation Non-Cruise (MP) (+0.11 / −0.11); MAF Compensation (IAT) (+0.09 / −0.09) |
| fuel learning, 40 s | Engine Load Compensation Non-Cruise (MP) (+0.03 / −0.03); MAF Compensation (IAT) (+0.03 / −0.03) |

## Tip-in fuel (µs)

| Situation | Tables |
|---|---|
| pedal press | Target Throttle Plate Position Cruise (Requested Torque Ratio) (+455 / −46.6); Tip-in Enrichment Compensation C (ECT) (+329 / −256); Throttle Tip-in Enrichment B (+257 / −255); Tip-in Enrichment Compensation (RPM) (+119 / −119); Tip-in Enrichment Compensation (Boost Error) (+95.5 / −95.5); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+15.6 / −36.5); Requested Torque Base (RPM) (−28.7 / +16.8) |
| full pull | Tip-in Enrichment Compensation (Boost Error) (+173 / +2004); Tip-in Enrichment Compensation C (ECT) (+108 / +1364); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↓ +55.9); Tip-in Enrichment Disable Throttle Cumulative Threshold B (ECT) (↓ −51.2); Tip-in Enrichment Compensation (RPM) (+37.3 / −37.3); Throttle Tip-in Enrichment B (+31.6 / −31.6); Requested Torque Base (RPM) (↑ −14.3) |
| lift and fuel cut | Tip-in Enrichment Compensation C (ECT) (+449 / −317); Throttle Tip-in Enrichment B (+303 / −303); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (+298 / −259); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ −187); Tip-in Enrichment Compensation (RPM) (+66.8 / −138); Tip-in Enrichment Compensation (Boost Error) (+130 / −130); Requested Torque Base (RPM) (−46.6 / +57.4); Idle Airflow Min Target Decel Initial Idle Activation Max Mode Counter (↓ −3.08) |
| steady 3000 rpm, load 0.6, pedal well in | Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (↑ −1670); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ −416); Requested Torque Base (RPM) (↓ −416) |
| idle | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +1007); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +552) |
| light cruise, tumble valves shut | Target Throttle Plate Position Cruise (Requested Torque Ratio) (↑ +1371); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +854) |
| driving, coolant 40 °C | Requested Torque (Accelerator Pedal) SI-DRIVE Sport (↑ +1736); Requested Torque Base (RPM) (↓ +1736); Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (↑ −400) |
| at the rev limit | Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (↑ +859); Requested Torque (Accelerator Pedal) SI-DRIVE Sport (+468 / −845); Throttle Tip-in Enrichment B (+319 / −319); Tip-in Enrichment Compensation C (ECT) (+296 / −296); Requested Torque Base (RPM) (↓ +213); Tip-in Enrichment Compensation (RPM) (↓ −86.1); Tip-in Enrichment Compensation (Boost Error) (+85.8 / −85.8); Target Boost_ (↓ −58) … |

## Cranking fuel (µs)

| Situation | Tables |
|---|---|
| cranking | Cranking Fuel Injector Pulse Width A (ECT) (+14000 / −14000) |
| start at 20 °C | Cranking Fuel Injector Pulse Width A (ECT) (+14000 / −14000) |
| start at 0 °C | Cranking Fuel Injector Pulse Width A (ECT) (+14008 / −14008) |
| start at 50 °C | Cranking Fuel Injector Pulse Width A (ECT) (+14008 / −9000) |

## FBKC (degrees)

| Situation | Tables |
|---|---|
| after knock | Fine Correction Range (Load) (↓ +5.6); Feedback Correction Retard Value (−0.7 / +0.7) |

## FLKC (degrees)

| Situation | Tables |
|---|---|
| after knock | Fine Correction Range (Load) (↓ −4.04); Fine Correction Retard Value (−0.5 / −0.49); Fine Correction Advance Delay (↑ −0.25) |

## IAM

| Situation | Tables |
|---|---|
| after knock | Fine Correction Range (Load) (↓ −0.25); Fine Correction Retard Value (↓ +0.25); Advance Multiplier (Initial) (+0.1 / −0.1); Advance Multiplier Step Value (−0.03 / +0.02) |

## AFC

| Situation | Tables |
|---|---|
| fuel learning, 40 s | Injector Flow Scaling (−0.06 / +0.12); Per Injector Pulse Width Compensation A (−0.06 / +0.11); Engine Load Compensation Non-Cruise (MP) (−0.06 / +0.07); CL Fueling Target Compensation Imm. Non-Cruise (ECT) (↑ +0.06); MAF Compensation (IAT) (−0.05 / +0.06); CL Fueling Target Compensation A (Load) (↓ +0.03) |

## AFL

| Situation | Tables |
|---|---|
| fuel learning, 40 s | CL Fueling Target Compensation A (Load) (−0.05 / −0.05); Engine Load Compensation Non-Cruise (MP) (−0.05 / +0.02); Injector Flow Scaling (−0.05 / +0.02); MAF Compensation (IAT) (−0.05 / +0.02); Per Injector Pulse Width Compensation A (−0.05 / +0.02); CL Fueling Target Compensation Imm. Non-Cruise (ECT) (↑ −0.01) |

## Closed loop target

| Situation | Tables |
|---|---|
| fuel learning, 40 s | CL Fueling Target Compensation Imm. Non-Cruise (ECT) (−0.07 / +0.01); CL Fueling Target Compensation A (Load) (+0.01 / −0.05) |
