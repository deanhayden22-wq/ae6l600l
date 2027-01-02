# What each table moves, measured

Made by `scripts/trace/emu_what_each_table_moves.py` and `emu_what_tables_move_more.py` on 20.19e; data in `disassembly/maps/table_effects.json`. Every table or number was raised and lowered by a tenth of its **largest** value, one at a time, and the running program compared with an untouched copy.
First number: raised. Second: lowered. One number: only one direction does something. Each is the largest shift of the highest or lowest value in that situation.
Units: timing, cam, FBKC and FLKC in degrees; pulse in µs without dead time; plate and duty in %; boost target in mmHg (51.7 = 1 psi); load in g/rev; mixture factor, AFC and AFL as they multiply fuel (0.01 = 1 %).

Situations: pedal press, full pull, lift and fuel cut, cranking, start at 20 °C, cruise, hot, high load, idle, light cruise, tumble valves shut, driving, coolant 40 °C, start at 0 °C, start at 50 °C, 1st gear, high load, 5th gear, high load, at the rev limit, 215 to 245 km/h, after knock, fuel learning, 40 s.

* It shows the size of an effect, not whether an edit is a good idea.
* A tenth of the largest value can be a lot for the small cells of the same table.
* **Base timing:** the ECU takes the smaller of the primary map and its "Reference" twin, so raising only one of them shows nothing. Edit both together (item 127).
* **Dead time** ("Injector Latency_") is added after the pulse shown here, so it is in the list at the end although it works. The same goes for values of cylinders 2 to 4: the page watches cylinder 1.
* **Boost tables:** the full pull uses a simple turbo model. Read the direction, not the last digit.
* "Moved nothing" means: not in these situations. Tables that can never act are in `tables-without-effect.md`.

316 tables and numbers; 96 moved something, 220 did not.

## Alpha Idle Control

| Table | Moves |
|---|---|
| Idle Airflow Min Target Decel Adder (RPM x ECT) (`0x0D7E40`) | **pedal press:** plate +0.93 / -0.98, pulse us +42 / -48<br>**lift and fuel cut:** plate +0.81 / -0.90<br>**cruise:** plate +0.91 / -0.96<br>**light cruise, tumble valves shut:** plate +0.99 / -1.18<br>**at the rev limit:** plate +0.67 / -0.67<br>**215 to 245 km/h:** plate +0.67 / -0.67 |
| Idle Airflow Min Target Decel Initial Idle Activation Max Mode Counter (`0x0D6214`) | **lift and fuel cut:** tip-in pulse -3.08 |

## Alpha Per Gear Requested Torque

| Table | Moves |
|---|---|
| Requested Torque Limit A (Per Gear/Engine Speed) (`0x0F9788`) | **cruise:** boost target mm -14, plate -4.92, torque request -11<br>**hot, high load:** duty +4.99, torque request +22 / -50, plate -48<br>**driving, coolant 40 °C:** duty +1.54 / -1.19, torque request +29 / -50, plate -50<br>**5th gear, high load:** duty +3.26, torque request +26 / -50, plate -50<br>**215 to 245 km/h:** torque request +10<br>**after knock:** duty +8.33 / -1.34, torque request +22 / -50, plate -52 |

## Alpha Transient Fueling (Tau)

| Table | Moves |
|---|---|
| Tau Input A Falling Load Activation (`0x0CD746`) | **lift and fuel cut:** mixture factor -0.05 / +0.05 |
| Tau Input A Rising Load Activation (`0x0CD6E6`) | **pedal press:** mixture factor +0.25 / -0.07<br>**full pull:** mixture factor +0.01 / -0.01<br>**lift and fuel cut:** mixture factor +0.16 / -0.09<br>**start at 50 °C:** mixture factor +0.02 / -0.02 |

## Boost Control - Target

| Table | Moves |
|---|---|
| Target Boost Compensation (Atm. Pressure)_ (`0x0C0EC4`) | **pedal press:** boost target mm +158 / -158, duty -5.00<br>**full pull:** boost target mm +172 / -172, duty +4.85 / -4.74, load +0.24 / -0.21, mixture factor +0.01 / -0.02 …<br>**lift and fuel cut:** boost target mm +157<br>**cranking:** boost target mm +28<br>**start at 20 °C:** boost target mm +25<br>**cruise:** boost target mm +163 / -163<br>**hot, high load:** boost target mm +172 / -172, duty +1.39 / -17<br>**idle:** boost target mm +28<br>**light cruise, tumble valves shut:** boost target mm +34<br>**driving, coolant 40 °C:** boost target mm +172 / -172<br>**start at 0 °C:** boost target mm +25<br>**start at 50 °C:** boost target mm +25<br>**1st gear, high load:** boost target mm +172 / -172, duty -4.79<br>**5th gear, high load:** boost target mm +172 / -172, duty -2.19<br>**at the rev limit:** boost target mm +156 / -82, duty -1.62, tip-in pulse -48<br>**215 to 245 km/h:** boost target mm +170<br>**after knock:** boost target mm +172 / -172 |
| Target Boost Compensation (ECT) (`0x0C0CF4`) | **pedal press:** boost target mm +158 / -158, duty -5.00<br>**full pull:** boost target mm +172 / -172, duty +4.85 / -4.74, load +0.24 / -0.21, mixture factor +0.01 / -0.02 …<br>**lift and fuel cut:** boost target mm -30, duty -1.57<br>**cranking:** boost target mm -28<br>**start at 20 °C:** boost target mm -25<br>**cruise:** boost target mm +163 / -163<br>**hot, high load:** boost target mm +172 / -172, duty +1.39 / -17<br>**idle:** boost target mm -28<br>**light cruise, tumble valves shut:** boost target mm -34<br>**driving, coolant 40 °C:** boost target mm +172 / -172<br>**start at 0 °C:** boost target mm -25<br>**start at 50 °C:** boost target mm -25<br>**1st gear, high load:** boost target mm +172 / -172, duty -4.79<br>**5th gear, high load:** boost target mm +172 / -172, duty -2.19<br>**at the rev limit:** boost target mm +156 / -82, duty -1.62, tip-in pulse -48<br>**215 to 245 km/h:** boost target mm -86, duty -2.18<br>**after knock:** boost target mm +172 / -172 |
| Target Boost Compensation (IAT)_ (`0x0C0E3C`) | **pedal press:** boost target mm +155<br>**full pull:** boost target mm +169 / -169, duty +4.77 / -4.66, load +0.24 / -0.21, mixture factor +0.01 / -0.02 …<br>**lift and fuel cut:** boost target mm +154 / -29, duty -1.57<br>**cranking:** boost target mm +28 / -28<br>**start at 20 °C:** boost target mm +24 / -24<br>**cruise:** boost target mm +160<br>**hot, high load:** boost target mm +169 / -169, duty +1.39 / -17<br>**idle:** boost target mm +28 / -28<br>**light cruise, tumble valves shut:** boost target mm +33 / -33<br>**driving, coolant 40 °C:** boost target mm +169 / -169<br>**start at 0 °C:** boost target mm +24 / -24<br>**start at 50 °C:** boost target mm +24 / -24<br>**1st gear, high load:** boost target mm +169 / -169, duty -4.68<br>**5th gear, high load:** boost target mm +169 / -169, duty -2.09<br>**at the rev limit:** boost target mm +154 / -81, duty -1.62, tip-in pulse -47<br>**215 to 245 km/h:** boost target mm +167 / -84, duty -2.07<br>**after knock:** boost target mm +169 / -169 |
| Target Boost_ (`0x0C1340`) | **pedal press:** boost target mm -170, duty -5.00<br>**full pull:** boost target mm +170 / -170, duty +5.23 / -5.13, load +0.24 / -0.21, mixture factor +0.01 / -0.02 …<br>**lift and fuel cut:** boost target mm +170 / -170, duty -1.57<br>**cranking:** boost target mm +170 / -170<br>**start at 20 °C:** boost target mm +170 / -170<br>**cruise:** boost target mm -170<br>**hot, high load:** boost target mm +170 / -170, duty +1.39 / -17<br>**idle:** boost target mm +170 / -170<br>**light cruise, tumble valves shut:** boost target mm +170 / -170<br>**driving, coolant 40 °C:** boost target mm +170 / -170<br>**start at 0 °C:** boost target mm +170 / -170<br>**start at 50 °C:** boost target mm +170 / -170<br>**1st gear, high load:** boost target mm +170 / -170, duty -4.72<br>**5th gear, high load:** boost target mm +170 / -170, duty -2.13<br>**at the rev limit:** boost target mm +170 / -170, duty -1.62, tip-in pulse -58<br>**215 to 245 km/h:** boost target mm +170 / -170, duty -2.84<br>**after knock:** boost target mm +170 / -170 |

## Boost Control - Turbo Dynamics

| Table | Moves |
|---|---|
| TD Integral Cumulative Range (WGDC Correction) (`0x0C0BF0`) | **full pull:** load -0.09, mixture factor -0.02, pulse us -738, timing +0.35<br>**hot, high load:** duty +1.03 / -9.00<br>**1st gear, high load:** duty -4.00<br>**at the rev limit:** duty -1.62<br>**215 to 245 km/h:** duty -1.61 |
| TD Proportional Compensation (IAT) (`0x0C0CC4`) | **full pull:** pulse us +45 / -45<br>**1st gear, high load:** duty -1.35<br>**at the rev limit:** duty -1.38 |
| Turbo Dynamics Integral Negative (`0x0C0D60`) | **full pull:** duty -47 / -2.89, load +0.58 / -0.02, mixture factor +0.18, pulse us +7242 / -51 … |
| Turbo Dynamics Integral Positive (`0x0C0D98`) | **full pull:** load +0.07 / -0.69, mixture factor +0.01 / -0.10, pulse us +516 / -5261, cam target -5.00 …<br>**lift and fuel cut:** duty -1.29<br>**hot, high load:** duty -26<br>**1st gear, high load:** duty -47<br>**at the rev limit:** duty -1.62<br>**215 to 245 km/h:** duty -1.61 |
| Turbo Dynamics Proportional (`0x0C0D28`) | **full pull:** load +0.09 / -0.08, mixture factor +0.01 / -0.02, pulse us +718 / -962, timing +0.49<br>**lift and fuel cut:** duty -1.57<br>**hot, high load:** duty +1.39 / -6.91<br>**1st gear, high load:** duty -6.61<br>**5th gear, high load:** duty -3.44<br>**at the rev limit:** duty -1.62<br>**215 to 245 km/h:** duty -4.84<br>**after knock:** duty -1.30 |

## Boost Control - Wastegate

| Table | Moves |
|---|---|
| Initial Wastegate Duty_ (`0x0C1150`) | **full pull:** load +0.12 / -0.09, mixture factor +0.01 / -0.03, pulse us +888 / -1154, timing +0.72<br>**lift and fuel cut:** duty +3.41 / -1.57<br>**hot, high load:** duty +1.39 / -8.00<br>**driving, coolant 40 °C:** duty -1.36<br>**1st gear, high load:** duty -8.00<br>**at the rev limit:** duty +8.00 / -8.00<br>**215 to 245 km/h:** duty +8.00 / -8.00<br>**after knock:** duty -2.69 |
| Initial/Max Wastegate Duty Compensation (Atm. Pressure) (`0x0C0E7C`) | **full pull:** load +0.13 / -0.08, mixture factor +0.01 / -0.03, pulse us +958 / -1084, duty -4.87 …<br>**lift and fuel cut:** duty +3.75 / -1.57<br>**cruise:** duty -9.89<br>**hot, high load:** duty +6.87 / -6.88<br>**light cruise, tumble valves shut:** duty -9.38<br>**driving, coolant 40 °C:** duty +6.54 / -9.38<br>**1st gear, high load:** duty +7.50 / -8.70<br>**5th gear, high load:** duty -8.65<br>**at the rev limit:** duty +4.02 / -3.75<br>**215 to 245 km/h:** duty +8.75 / -5.02<br>**after knock:** duty +8.12 / -9.31 |
| Initial/Max Wastegate Duty Compensation (ECT) (`0x0C0CB4`) | **pedal press:** duty -5.65<br>**full pull:** load +0.10 / -0.07, mixture factor +0.01 / -0.02, pulse us +786 / -888, duty -2.85 …<br>**lift and fuel cut:** duty +3.75 / -1.57<br>**cruise:** duty -8.04<br>**hot, high load:** duty +5.59 / -5.59<br>**light cruise, tumble valves shut:** duty +5.00<br>**driving, coolant 40 °C:** duty +6.54 / -7.46<br>**1st gear, high load:** duty +6.09 / -6.99<br>**5th gear, high load:** duty +7.03 / -7.03<br>**at the rev limit:** duty +3.31 / -3.05<br>**215 to 245 km/h:** duty +7.11 / -5.02<br>**after knock:** duty +6.60 / -7.57 |
| Initial/Max Wastegate Duty Compensation (IAT) (`0x0C0C94`) | **pedal press:** duty -5.65<br>**full pull:** load +0.10 / -0.07, mixture factor +0.01 / -0.02, pulse us +786 / -888, duty -2.85 …<br>**lift and fuel cut:** duty +3.75 / -1.57<br>**cruise:** duty -8.04<br>**hot, high load:** duty +5.59 / -5.59<br>**light cruise, tumble valves shut:** duty +5.00 / -7.62<br>**driving, coolant 40 °C:** duty +6.54 / -7.62<br>**1st gear, high load:** duty +6.09 / -6.99<br>**5th gear, high load:** duty +7.03 / -7.03<br>**at the rev limit:** duty +3.31 / -3.05<br>**215 to 245 km/h:** duty +7.11 / -5.02<br>**after knock:** duty +6.60 / -7.57 |
| Max Wastegate Duty Limit Post-Compensation (`0x014004`) | **pedal press:** duty +2.75 / -8.00<br>**full pull:** duty +5.87 / -5.00<br>**lift and fuel cut:** duty -1.57<br>**cruise:** duty -7.12<br>**light cruise, tumble valves shut:** duty -3.00<br>**driving, coolant 40 °C:** duty -3.00<br>**after knock:** duty -2.51 |
| Max Wastegate Duty_ (`0x0C0F58`) | **pedal press:** duty -5.00<br>**full pull:** duty -3.14, mixture factor -0.02, pulse us -233<br>**lift and fuel cut:** duty +3.75 / -1.57<br>**cruise:** duty -9.00<br>**hot, high load:** duty -7.61<br>**driving, coolant 40 °C:** duty +6.54 / -9.00<br>**1st gear, high load:** duty -8.58<br>**5th gear, high load:** duty +3.17 / -9.00<br>**at the rev limit:** duty -1.62<br>**215 to 245 km/h:** duty +1.77 / -5.02<br>**after knock:** duty +5.49 / -9.00 |

## Drive-by-Wire Throttle (DBW)

| Table | Moves |
|---|---|
| Requested Torque (Accelerator Pedal) SI-DRIVE Sport (`0x0F99E0`) | **pedal press:** boost target mm +113 / -280, cam target +6.00 / -1.20, load +0.18 / -0.09, mixture factor +0.01 …<br>**full pull:** torque request +38 / -38, duty +1.61, load -0.07, mixture factor -0.01 …<br>**lift and fuel cut:** boost target mm +79, duty -1.57 / -1.57, plate +4.59, tip-in pulse -187 …<br>**cranking:** boost target mm +67, plate +1.54, torque request +38<br>**start at 20 °C:** boost target mm +79, load +0.07, plate +2.89, torque request +38<br>**cruise:** boost target mm +61 / -247, mixture factor +0.10, plate +48 / -13, pulse us +302 …<br>**hot, high load:** torque request -16<br>**idle:** boost target mm +79, load +0.10, mixture factor +0.03, plate +2.85 …<br>**light cruise, tumble valves shut:** boost target mm +79 / -54, plate +2.48 / -2.56, tip-in pulse +854, torque request +38 / -26<br>**driving, coolant 40 °C:** boost target mm +114 / -71, mixture factor +0.07, plate +48 / -11, pulse us +200 …<br>**start at 0 °C:** boost target mm +79, load +0.07, plate +3.47, torque request +38<br>**start at 50 °C:** boost target mm +79, load +0.12, mixture factor -0.03, plate +0.82 …<br>**1st gear, high load:** torque request +38 / -38, duty -7.50<br>**5th gear, high load:** torque request -12<br>**at the rev limit:** boost target mm +86 / -69, plate +6.91 / -4.80, tip-in pulse +468 / -845, torque request +38 / -38 …<br>**215 to 245 km/h:** boost target mm +396 / -34, plate +2.31 / -2.19, torque request +38 / -38<br>**after knock:** duty -1.32, plate -25, torque request -23 |
| Requested Torque Base (RPM) (`0x0F8B54`) | **pedal press:** cam target -1.20 / +5.93, load -0.07 / +0.18, plate -12 / +46, pulse us -571 / +1668 …<br>**full pull:** tip-in pulse -14<br>**lift and fuel cut:** tip-in pulse -47 / +57, plate +2.30<br>**cruise:** plate -11 / +48, mixture factor +0.10, pulse us +302, tip-in pulse -416<br>**hot, high load:** plate -39<br>**driving, coolant 40 °C:** plate -41 / +48, timing -0.47, mixture factor +0.07, pulse us +200 …<br>**5th gear, high load:** plate -41<br>**at the rev limit:** plate -2.77 / +4.41, tip-in pulse +213<br>**215 to 245 km/h:** plate -0.58 / +0.81<br>**after knock:** plate -43 |
| Target Throttle Plate Position Cruise (Requested Torque Ratio) (`0x0F9004`) | **pedal press:** cam target +1.08 / -1.15, load +0.03 / -0.03, mixture factor +0.06, plate +4.54 / -0.69 …<br>**full pull:** plate -4.81<br>**cranking:** plate +8.54<br>**start at 20 °C:** load +0.15, plate +8.31, pulse us +79<br>**idle:** boost target mm -32, load +0.35, mixture factor +0.44, plate +9.07 …<br>**light cruise, tumble valves shut:** plate +8.60 / -3.78, tip-in pulse +1371<br>**start at 0 °C:** load +0.14, plate +8.54, pulse us +119<br>**start at 50 °C:** load +0.22, mixture factor -0.03, plate +6.72, timing -1.59 |
| Target Throttle Plate Position Maximum (Requested Torque Ratio) (`0x0F9504`) | **after knock:** plate -1.20 |
| Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) (`0x0F9284`) | **pedal press:** cam target +0.91 / -0.91, load +0.03 / -0.03, plate +7.91 / -4.06, pulse us +212 / -212<br>**lift and fuel cut:** plate +8.60, tip-in pulse +298 / -259<br>**cruise:** plate +8.60 / -8.60, tip-in pulse -1670<br>**driving, coolant 40 °C:** plate +8.60 / -8.60, tip-in pulse -400<br>**at the rev limit:** plate +8.60 / -8.60, tip-in pulse +859<br>**215 to 245 km/h:** plate +8.60 / -8.60<br>**after knock:** plate -1.20 |

## Fueling - CL/OL Transition

| Table | Moves |
|---|---|
| CL to OL Delay_ (`0x0CBC62`) | **pedal press:** pulse us -599 |
| Primary Open Loop Enrichment Ramp Step (RPM) (`0x0CE5A4`) | **pedal press:** pulse us +57 / -122 |

## Fueling - Closed Loop

| Table | Moves |
|---|---|
| CL Fueling Target Compensation A (Load) (`0x0D14D0`) | **pedal press:** mixture factor -0.01 / +0.02<br>**full pull:** mixture factor -0.01<br>**lift and fuel cut:** mixture factor -0.02 / +0.01, pulse us -45 / +44<br>**cranking:** mixture factor +0.02<br>**start at 20 °C:** mixture factor +0.02<br>**cruise:** mixture factor -0.01 / +0.02, pulse us -47 / +52<br>**idle:** mixture factor -0.03<br>**light cruise, tumble valves shut:** mixture factor -0.01 / +0.02<br>**driving, coolant 40 °C:** mixture factor +0.03, pulse us +88<br>**start at 0 °C:** mixture factor +0.02<br>**start at 50 °C:** mixture factor +0.02<br>**fuel learning, 40 s:** AFL -0.05 / -0.05, closed loop target +0.01 / -0.05, mixture factor -0.01 / +0.02, pulse us -42 / +152 … |
| CL Fueling Target Compensation Imm. Cruise (ECT) (`0x0D13B0`) | **idle:** mixture factor -0.03<br>**light cruise, tumble valves shut:** mixture factor -0.01 |
| CL Fueling Target Compensation Imm. Non-Cruise (ECT) (`0x0D141C`) | **lift and fuel cut:** mixture factor -0.02, pulse us -45<br>**cruise:** mixture factor -0.01, pulse us -47<br>**fuel learning, 40 s:** AFC +0.06, AFL -0.01, closed loop target -0.07 / +0.01, pulse us +208 … |

## Fueling - Cranking

| Table | Moves |
|---|---|
| Cranking Fuel IPW Compensation (Accelerator) (`0x0CC89C`) | **cranking:** pulse us +2241 / -2241<br>**start at 20 °C:** pulse us +2430 / -2430<br>**start at 0 °C:** pulse us +3949 / -3949<br>**start at 50 °C:** pulse us +910 / -910 |
| Cranking Fuel IPW Compensation (IAT) (`0x0CC8BC`) | **cranking:** pulse us +2241 / -2241<br>**start at 20 °C:** pulse us +2430 / -2430<br>**start at 0 °C:** pulse us +3949 / -3949<br>**start at 50 °C:** pulse us +910 / -910 |
| Cranking Fuel IPW Compensation (MAP) (`0x0CC868`) | **cranking:** pulse us +2438 / -2438<br>**start at 20 °C:** pulse us +2438 / -2438<br>**start at 0 °C:** pulse us +3961 / -3961<br>**start at 50 °C:** pulse us +914 / -914 |
| Cranking Fuel IPW Compensation Imm. Cruise (RPM) (`0x0CF704`) | **cranking:** pulse us +2241 / -1681<br>**start at 20 °C:** pulse us +2430 / -2430<br>**start at 0 °C:** pulse us +3949 / -3949<br>**start at 50 °C:** pulse us +910 / -910 |
| Cranking Fuel Injector Pulse Width A (ECT) (`0x0CD2E6`) | **cranking:** cranking pulse +14000 / -14000, pulse us +12872 / -12872<br>**start at 20 °C:** cranking pulse +14000 / -14000, pulse us +13954 / -13954<br>**start at 0 °C:** cranking pulse +14008 / -14008, pulse us +13966 / -13965<br>**start at 50 °C:** cranking pulse +14008 / -9000, pulse us +13948 / -6566 |

## Fueling - Injectors

| Table | Moves |
|---|---|
| Injector Flow Scaling (`0x0CBE0C`) | **pedal press:** pulse us +1150 / -1056<br>**full pull:** pulse us +2052 / -2052<br>**lift and fuel cut:** pulse us +351 / -330<br>**cruise:** pulse us +321 / -337<br>**hot, high load:** pulse us +1430 / -1430<br>**idle:** pulse us +130 / -134<br>**light cruise, tumble valves shut:** pulse us +255 / -255<br>**driving, coolant 40 °C:** pulse us +931 / -1065<br>**1st gear, high load:** pulse us +1318 / -1318<br>**5th gear, high load:** pulse us +1419 / -1302<br>**at the rev limit:** pulse us +1149<br>**215 to 245 km/h:** pulse us +1120 / -1198<br>**after knock:** pulse us +1128 / -1034<br>**fuel learning, 40 s:** AFC -0.06 / +0.12, AFL -0.05 / +0.02, pulse us +135 / -280 |
| Per Injector Pulse Width Compensation A (`0x0D07E8`) | **pedal press:** pulse us +1155 / -1155<br>**full pull:** pulse us +2355 / -2355<br>**lift and fuel cut:** pulse us +405 / -330<br>**cruise:** pulse us +326 / -326<br>**hot, high load:** pulse us +1641 / -1641<br>**idle:** pulse us +153 / -152<br>**light cruise, tumble valves shut:** pulse us +280 / -280<br>**driving, coolant 40 °C:** pulse us +1012 / -1012<br>**1st gear, high load:** pulse us +1512 / -1512<br>**5th gear, high load:** pulse us +1494 / -1494<br>**at the rev limit:** pulse us +1246<br>**215 to 245 km/h:** pulse us +1400 / -1375<br>**after knock:** pulse us +1196 / -1196<br>**fuel learning, 40 s:** AFC -0.06 / +0.11, AFL -0.05 / +0.02, pulse us +160 / -310 |

## Fueling - Primary Open Loop

| Table | Moves |
|---|---|
| Minimum Primary Open Loop Enrichment (Accelerator) (`0x0CCDC0`) | **pedal press:** pulse us +57<br>**cruise:** mixture factor -0.01<br>**idle:** mixture factor -0.03 |
| Minimum Primary Open Loop Enrichment (Throttle) (`0x0CCDA0`) | **pedal press:** pulse us +57<br>**cruise:** mixture factor -0.01<br>**idle:** mixture factor -0.03 |
| Primary Open Loop Fueling (KCA Alternate Mode) (`0x0CFD30`) | **pedal press:** pulse us +138 / -238<br>**full pull:** mixture factor +0.04 / -0.04, pulse us +574 / -574<br>**hot, high load:** mixture factor +0.04 / -0.04, pulse us +439 / -439<br>**driving, coolant 40 °C:** mixture factor +0.03 / -0.03, pulse us +275 / -275<br>**1st gear, high load:** mixture factor +0.04 / -0.04, pulse us +366 / -366<br>**5th gear, high load:** mixture factor +0.04 / -0.04, pulse us +370 / -366<br>**at the rev limit:** mixture factor +0.04 / -0.04, pulse us +322<br>**215 to 245 km/h:** mixture factor +0.04 / -0.04, pulse us +317 / -329<br>**after knock:** mixture factor +0.04 / -0.04, pulse us +352 / -327 |
| Primary Open Loop Fueling Compensation (ECT) (`0x0CE6CC`) | **pedal press:** pulse us -71<br>**full pull:** mixture factor +0.03 / -0.03, pulse us +493 / -494<br>**hot, high load:** mixture factor +0.03 / -0.03, pulse us +305 / -306<br>**driving, coolant 40 °C:** mixture factor +0.02 / -0.02, pulse us +157 / -157<br>**1st gear, high load:** mixture factor +0.03 / -0.03, pulse us +240 / -240<br>**5th gear, high load:** mixture factor +0.02 / -0.02, pulse us +224 / -224<br>**at the rev limit:** mixture factor +0.03 / -0.03, pulse us +246<br>**215 to 245 km/h:** mixture factor +0.03 / -0.03, pulse us +246 / -253<br>**after knock:** mixture factor +0.02 / -0.02, pulse us +210 / -198 |
| Primary Open Loop Fueling Compensation (Timing Compensation)_ (`0x0CCD30`) | **pedal press:** pulse us +46<br>**full pull:** mixture factor +0.02, pulse us +229<br>**hot, high load:** mixture factor +0.02, pulse us +176<br>**driving, coolant 40 °C:** mixture factor +0.01, pulse us +110<br>**1st gear, high load:** mixture factor +0.02, pulse us +146<br>**5th gear, high load:** mixture factor +0.02, pulse us +146<br>**at the rev limit:** mixture factor +0.02, pulse us +128<br>**215 to 245 km/h:** mixture factor +0.02, pulse us +133<br>**after knock:** mixture factor +0.02, pulse us +138 |

## Fueling - Tip-in Enrichment

| Table | Moves |
|---|---|
| Minimum Tip-in Enrichment Activation (Throttle) (`0x0CC4A0`) | **at the rev limit:** tip-in pulse +5.75 |
| Throttle Tip-in Enrichment B (`0x0CEDBC`) | **pedal press:** tip-in pulse +257 / -255<br>**full pull:** tip-in pulse +32 / -32<br>**lift and fuel cut:** tip-in pulse +303 / -303<br>**at the rev limit:** tip-in pulse +319 / -319 |
| Tip-in Enrichment Compensation (Boost Error) (`0x0CD14C`) | **pedal press:** tip-in pulse +95 / -95<br>**full pull:** tip-in pulse +173 / +2004<br>**lift and fuel cut:** tip-in pulse +130 / -130<br>**at the rev limit:** tip-in pulse +86 / -86 |
| Tip-in Enrichment Compensation (RPM) (`0x0CD118`) | **pedal press:** tip-in pulse +119 / -119<br>**full pull:** tip-in pulse +37 / -37<br>**lift and fuel cut:** tip-in pulse +67 / -138<br>**at the rev limit:** tip-in pulse -86 |
| Tip-in Enrichment Compensation C (ECT) (`0x0CEE00`) | **pedal press:** tip-in pulse +329 / -256<br>**full pull:** tip-in pulse +108 / +1364<br>**lift and fuel cut:** tip-in pulse +449 / -317<br>**at the rev limit:** tip-in pulse +296 / -296 |
| Tip-in Enrichment Disable Applied Counter Threshold B (ECT) (`0x0CD175`) | **at the rev limit:** tip-in pulse +1.84 |
| Tip-in Enrichment Disable Throttle Cumulative Threshold B (ECT) (`0x0CEE80`) | **full pull:** tip-in pulse -51 |

## Fueling - Warm-Up Enrichment

| Table | Moves |
|---|---|
| Min Primary Base Enrichment 1 Cruise (`0x0CF95C`) | **pedal press:** mixture factor +0.06, pulse us +74<br>**cranking:** mixture factor +0.07 / -0.07<br>**start at 20 °C:** mixture factor +0.07 / -0.07<br>**idle:** mixture factor +0.07, pulse us +83<br>**light cruise, tumble valves shut:** mixture factor +0.07, pulse us +146<br>**start at 0 °C:** mixture factor +0.07 / -0.07<br>**start at 50 °C:** mixture factor +0.07 |
| Min Primary Base Enrichment 1 Non-Cruise (`0x0CF8B8`) | **lift and fuel cut:** mixture factor +0.07, pulse us +196<br>**cruise:** mixture factor +0.07, pulse us +211<br>**driving, coolant 40 °C:** mixture factor +0.07 / -0.02, pulse us +194 / -68 |

## Idle Control

| Table | Moves |
|---|---|
| Idle Speed Target A (`0x0D6F34`) | **start at 0 °C:** plate +1.55, mixture factor +0.15<br>**start at 50 °C:** mixture factor -0.03 / +0.02, load +0.04 |
| Idle Speed Target C (`0x0D6FB4`) | **idle:** load +0.05, plate +1.15, pulse us +218, timing -4.28 |

## Idle control

| Table | Moves |
|---|---|
| Idle Speed Stability B (`0x0D8084`) | **idle:** load +0.02 / -0.03, plate +0.50 / -0.86, pulse us +94 / -150, timing -2.41 / +3.52<br>**start at 0 °C:** plate +1.20<br>**start at 50 °C:** load +0.09 / -0.04 |

## Ignition Timing - Advance

| Table | Moves |
|---|---|
| Base Timing Idle A (In-Gear) (`0x0D31A6`) | **cranking:** timing +3.58 |
| Base Timing Idle A (Neutral) (`0x0D31C6`) | **start at 20 °C:** timing +3.87<br>**idle:** pulse us -55 / +62, timing +3.86 / -3.72<br>**start at 0 °C:** timing +3.76, mixture factor +0.17, plate +0.99<br>**start at 50 °C:** mixture factor -0.03, timing +3.87, load +0.03 |
| Base Timing Idle B (In-Gear) (`0x0D31B6`) | **cranking:** timing +3.58 |
| Base Timing Idle B (Neutral) (`0x0D31D6`) | **start at 20 °C:** timing +3.58<br>**start at 0 °C:** timing +3.09<br>**start at 50 °C:** timing +3.87 |
| Base Timing Idle Minimum (`0x0D319D`) | **pedal press:** timing +4.02 / -4.02<br>**lift and fuel cut:** timing +4.22 / -4.22 |
| Base Timing Primary Cruise (`0x0D4714`) | **pedal press:** timing -1.46<br>**light cruise, tumble valves shut:** timing -5.27 |
| Base Timing Primary Non-Cruise (`0x0D48D4`) | **full pull:** timing -5.27<br>**lift and fuel cut:** timing -1.05<br>**cruise:** timing -5.27<br>**hot, high load:** timing -5.27<br>**driving, coolant 40 °C:** timing -5.27<br>**1st gear, high load:** timing -5.27<br>**5th gear, high load:** timing -5.27<br>**at the rev limit:** timing -5.27<br>**215 to 245 km/h:** timing -5.27<br>**after knock:** timing -5.27 |
| Base Timing Reference Cruise (AVCS related) (`0x0D4A94`) | **pedal press:** timing -1.46<br>**light cruise, tumble valves shut:** timing -5.27 |
| Base Timing Reference Non-Cruise (AVCS related) (`0x0D4C54`) | **full pull:** timing -5.27<br>**lift and fuel cut:** timing -1.05<br>**cruise:** timing -5.27<br>**hot, high load:** timing -5.27<br>**driving, coolant 40 °C:** timing -5.27<br>**1st gear, high load:** timing -5.27<br>**5th gear, high load:** timing -5.27<br>**at the rev limit:** timing -5.27<br>**215 to 245 km/h:** timing -5.27<br>**after knock:** timing -5.27 |
| Knock Correction Advance Max Cruise (`0x0D5904`) | **pedal press:** timing +1.05<br>**full pull:** timing +1.05<br>**light cruise, tumble valves shut:** timing +1.05 |
| Knock Correction Advance Max Non-Cruise (`0x0D5AC4`) | **full pull:** timing +1.05 / -1.05<br>**lift and fuel cut:** timing +1.05<br>**cruise:** timing +1.05<br>**hot, high load:** timing +1.05 / -1.05<br>**driving, coolant 40 °C:** timing +1.05 / -1.05<br>**1st gear, high load:** timing +1.05 / -1.05<br>**5th gear, high load:** timing +1.05 / -1.05<br>**at the rev limit:** timing +1.05 / -1.05<br>**215 to 245 km/h:** timing +1.05 / -1.05<br>**after knock:** timing +1.05 / -1.05 |

## Ignition Timing - Compensation

| Table | Moves |
|---|---|
| Timing Compensation A (IAT) (`0x0D3288`) | **pedal press:** timing +3.61 / -0.60<br>**full pull:** timing +4.57 / -4.57<br>**lift and fuel cut:** timing +3.73 / -0.63<br>**cranking:** timing +0.91 / -0.91<br>**start at 20 °C:** timing +0.91<br>**cruise:** timing +4.54 / -4.54<br>**hot, high load:** timing +4.57 / -4.57<br>**light cruise, tumble valves shut:** timing +1.09 / -1.09<br>**driving, coolant 40 °C:** timing +4.57 / -4.57<br>**start at 0 °C:** timing +3.43<br>**1st gear, high load:** timing +4.57 / -4.57<br>**5th gear, high load:** timing +4.57 / -4.57<br>**at the rev limit:** timing +4.57 / -4.57<br>**215 to 245 km/h:** timing +4.57 / -4.57<br>**after knock:** timing +4.57 / -4.57 |
| Timing Compensation A (IAT) Activation (`0x0D4DC8`) | **hot, high load:** timing -0.43 / +0.43 |
| Timing Compensation B (IAT) (`0x0D38A0`) | **full pull:** timing -2.54 |
| Timing Compensation Imm. Cruise A (ECT) (`0x0D3226`) | **pedal press:** timing +3.61 / -5.62<br>**cranking:** timing +5.62 / -5.62<br>**start at 20 °C:** timing +5.62 / -5.62<br>**idle:** pulse us -73 / +170, timing +5.62 / -5.48, load +0.04<br>**start at 0 °C:** timing +5.62 / -5.62, mixture factor +0.21, plate +0.97<br>**start at 50 °C:** mixture factor -0.03 / -0.03, timing +5.62 / -5.62, load +0.05 |
| Timing Compensation Imm. Cruise B (ECT) (`0x0D3236`) | **pedal press:** timing -5.33<br>**light cruise, tumble valves shut:** timing +5.62 / -5.62 |
| Timing Compensation Imm. Non-Cruise A (ECT) (`0x0D3206`) | **lift and fuel cut:** timing +0.59 / -5.62 |
| Timing Compensation Imm. Non-Cruise B (ECT) (`0x0D3216`) | **pedal press:** timing +5.62 / -2.01<br>**full pull:** timing +5.62 / -5.62<br>**lift and fuel cut:** timing +5.62 / -5.04<br>**cruise:** timing +5.62 / -5.62<br>**hot, high load:** timing +5.62 / -5.62<br>**driving, coolant 40 °C:** timing +5.62 / -5.62<br>**1st gear, high load:** timing +5.62 / -5.62<br>**5th gear, high load:** timing +5.62 / -5.62<br>**at the rev limit:** timing +5.62 / -5.62<br>**215 to 245 km/h:** timing +5.62 / -5.61<br>**after knock:** timing +5.62 / -5.62 |
| Timing Compensation Per Cylinder A (`0x0D54B0`) | **pedal press:** timing +4.57 / -4.57<br>**full pull:** timing +4.57 / -4.57<br>**lift and fuel cut:** timing +4.57 / -4.57<br>**cruise:** timing +4.57 / -4.57<br>**hot, high load:** timing +4.57 / -4.57<br>**idle:** pulse us -63 / +124, timing +4.56 / -4.42, load +0.03<br>**light cruise, tumble valves shut:** timing +4.57 / -4.57<br>**1st gear, high load:** timing +4.57 / -4.57<br>**5th gear, high load:** timing +4.57 / -4.57<br>**at the rev limit:** timing +4.57 / -4.57<br>**215 to 245 km/h:** timing +4.57 / -4.57<br>**after knock:** timing +4.57 / -4.57 |

## Ignition Timing - Knock Control

| Table | Moves |
|---|---|
| Advance Multiplier (Initial) (`0x0D2EE0`) | **after knock:** IAM +0.10 / -0.10 |
| Advance Multiplier Step Value (`0x0D2EE4`) | **after knock:** IAM -0.03 / +0.02 |
| Feedback Correction Retard Value (`0x0D2DCC`) | **after knock:** FBKC -0.70 / +0.70, timing -0.70 / +0.70 |
| Fine Correction Advance Delay (`0x0D29EE`) | **after knock:** FLKC -0.25 |
| Fine Correction Range (Load) (`0x0D2F7C`) | **after knock:** FBKC +5.60, FLKC -4.04, IAM -0.25, timing +2.96 |
| Fine Correction Retard Value (`0x0D2F50`) | **after knock:** FLKC -0.50 / -0.49, timing -0.50 / -0.49, IAM +0.25 |

## Manifold Pressure Sensor

| Table | Moves |
|---|---|
| Manifold Pressure Sensor Limits (CEL) (`0x0D8A88`) | **full pull:** duty -47, load +0.05, mixture factor +0.17, pulse us +2850<br>**lift and fuel cut:** mixture factor +0.14<br>**start at 20 °C:** mixture factor +4.41<br>**start at 0 °C:** mixture factor +18<br>**start at 50 °C:** load -0.04, mixture factor +1.95 |
| Manifold Pressure Sensor Scaling_ (`0x0D8AD8`) | **pedal press:** mixture factor +0.28 / -0.08, pulse us +98, tip-in pulse -22, cam target +0.71 …<br>**full pull:** duty -7.04 / -47, load -0.30 / +0.39, mixture factor -0.03 / -0.27, pulse us -2030 / +6596 …<br>**lift and fuel cut:** mixture factor +0.12 / -0.16, pulse us +470<br>**cranking:** pulse us +1934 / -5060<br>**start at 20 °C:** pulse us +79 / -5306<br>**cruise:** mixture factor +0.26 / -0.29, pulse us +830 / -907<br>**hot, high load:** duty -24 / +1.39, mixture factor +0.23, pulse us +2590<br>**idle:** mixture factor +0.50 / -0.52, plate -1.12 / +1.00, pulse us +643 / -670, timing +0.82 / -0.55<br>**light cruise, tumble valves shut:** mixture factor +0.28 / -0.32, pulse us +621 / -710<br>**driving, coolant 40 °C:** mixture factor +1.72 / -0.76, pulse us +9224 / -4982, cam target -0.52<br>**start at 0 °C:** mixture factor +0.19, pulse us +119 / -8625<br>**start at 50 °C:** mixture factor -0.03, pulse us -1988<br>**1st gear, high load:** duty -7.54, mixture factor +0.23 / -0.23, pulse us +2185 / -2179<br>**5th gear, high load:** duty -4.65, mixture factor +0.23 / -0.23, pulse us +2303 / -2179<br>**at the rev limit:** duty -1.62, mixture factor +0.22 / -0.22, pulse us +1740, tip-in pulse -100<br>**215 to 245 km/h:** duty -3.50, mixture factor +0.20 / -0.22, pulse us +1622 / -1866<br>**after knock:** mixture factor +0.22 / -0.23, pulse us +1959 / -1734, load +0.06 |

## Mass Airflow / Engine Load

| Table | Moves |
|---|---|
| Engine Load Compensation Cruise (MP) (`0x0C3C3C`) | **pedal press:** cam target +0.55 / -0.55, pulse us +139 / -161<br>**idle:** pulse us +71 / -68<br>**light cruise, tumble valves shut:** load +0.03 / -0.03, pulse us +148 / -148<br>**start at 50 °C:** load +0.03 / -0.02 |
| Engine Load Compensation Non-Cruise (MP) (`0x0C3D3C`) | **pedal press:** cam target +2.42 / -1.20, load +0.07 / -0.07, pulse us +504 / -525<br>**full pull:** load +0.18 / -0.18, pulse us +1202 / -1202, timing -0.48 / +1.08, mixture factor -0.02<br>**lift and fuel cut:** load +0.04 / -0.04, pulse us +193 / -194, timing -0.30 / +0.31<br>**cruise:** load +0.04 / -0.04, pulse us +189 / -199, timing -0.60 / +0.84, cam target -0.53<br>**hot, high load:** load +0.14 / -0.14, pulse us +904 / -895, timing -0.63 / +0.63<br>**driving, coolant 40 °C:** cam target +2.84 / -2.84, load +0.09 / -0.09, pulse us +375 / -607, timing -0.68 / +0.93<br>**1st gear, high load:** load +0.12 / -0.12, pulse us +826 / -847, timing -0.88 / +0.86<br>**5th gear, high load:** load +0.12 / -0.12, mixture factor +0.01, pulse us +934 / -830, timing -0.88 / +0.88<br>**at the rev limit:** load +0.09 / -0.09, pulse us +696<br>**215 to 245 km/h:** load +0.11 / -0.11, pulse us +668 / -709, timing -0.44 / +0.32<br>**after knock:** cam target +0.52, load +0.11 / -0.11, pulse us +753 / -658, timing -0.64 / +0.64<br>**fuel learning, 40 s:** AFC -0.06 / +0.07, AFL -0.05 / +0.02, load +0.03 / -0.03, timing -0.78 / +0.80 … |
| MAF Compensation (IAT) (`0x0C3BB0`) | **pedal press:** cam target +2.57 / -1.20, load +0.08 / -0.08, pulse us +572 / -580<br>**full pull:** load +0.16 / -0.16, pulse us +1042 / -1042, timing -0.37 / +0.88, cam target -0.51 …<br>**lift and fuel cut:** load +0.03 / -0.03, pulse us +178 / -179<br>**cruise:** load +0.03 / -0.03, pulse us +164 / -172, timing -0.52 / +0.73<br>**hot, high load:** load +0.12 / -0.12, pulse us +782 / -776, timing -0.54 / +0.54<br>**idle:** pulse us +62 / -59<br>**light cruise, tumble valves shut:** load +0.02 / -0.02, pulse us +128 / -128<br>**driving, coolant 40 °C:** cam target +2.46 / -2.46, load +0.08 / -0.08, pulse us +326 / -502, timing -0.59 / +0.80<br>**start at 50 °C:** load +0.02 / -0.02<br>**1st gear, high load:** load +0.10 / -0.10, pulse us +715 / -732, timing -0.77 / +0.76<br>**5th gear, high load:** load +0.10 / -0.10, pulse us +803 / -723, timing -0.77 / +0.77<br>**at the rev limit:** load +0.08 / -0.08, pulse us +608<br>**215 to 245 km/h:** load +0.09 / -0.09, pulse us +582 / -611, timing -0.37<br>**after knock:** load +0.09 / -0.09, pulse us +651 / -571, timing -0.55 / +0.55<br>**fuel learning, 40 s:** AFC -0.05 / +0.06, AFL -0.05 / +0.02, load +0.03 / -0.03, timing -0.69 / +0.69 … |
| MAF Sensor Scaling (`0x0D8C9C`) | **pedal press:** cam target +8.80 / -1.20, load +0.93 / -0.93, pulse us +7305 / -6739, timing -2.14 / +6.41<br>**full pull:** cam target +2.55 / -5.69, load +0.58 / -0.48, pulse us +3873 / -4156, timing -1.76 / +3.52 …<br>**lift and fuel cut:** cam target +0.51 / -4.43, load +0.77 / -0.72, mixture factor +0.09, pulse us +5650 / -330 …<br>**start at 20 °C:** load +1.48 / -1.58, mixture factor +0.07 / +0.02<br>**cruise:** cam target -5.98 / -5.98, load +0.88 / -0.88, mixture factor +0.16, pulse us +5446 / -2822 …<br>**hot, high load:** load +0.59 / -0.59, mixture factor +0.06 / -0.03, pulse us +4417 / -3890, timing -3.26 / +3.52<br>**idle:** load +3.29 / -3.24, mixture factor +0.05, pulse us +16697 / -1036, timing -1.27<br>**light cruise, tumble valves shut:** cam target -5.22 / -4.55, load +1.10 / -1.10, mixture factor +0.13, pulse us +7338 / -2248 …<br>**driving, coolant 40 °C:** cam target +6.51 / -8.73, load +1.10 / -1.10, mixture factor +0.11 / -0.08, plate -1.14 …<br>**start at 0 °C:** load +1.29 / -1.51, mixture factor +0.13 / +0.02, plate +0.61<br>**start at 50 °C:** load +1.85 / -1.92, pulse us +4934<br>**1st gear, high load:** load +0.57 / -0.57, mixture factor +0.03 / -0.05, pulse us +4120 / -4149, timing -3.01 / +2.87 …<br>**5th gear, high load:** load +0.66 / -0.66, mixture factor +0.05 / -0.05, pulse us +5033 / -4604, timing -3.66 / +3.34 …<br>**at the rev limit:** load +0.40 / -0.40, pulse us +2745, timing -1.22 / +1.17, mixture factor -0.03<br>**215 to 245 km/h:** load +0.46 / -0.46, pulse us +2905 / -3364, timing -1.72 / +1.48, mixture factor -0.03<br>**after knock:** FBKC +5.60 / -7.00, FLKC -4.04 / +3.04, IAM -0.25 / +0.25, cam target +13 / +4.46 …<br>**fuel learning, 40 s:** AFC -0.06 / +0.19, AFL -0.05 / -0.05, cam target -6.00 / -5.00, load +0.94 / -0.94 … |

## Miscellaneous - Limits

| Table | Moves |
|---|---|
| Rev Limit (Fuel Cut) (`0x0CC500`) | **full pull:** pulse us -1380<br>**at the rev limit:** pulse us +10874<br>**215 to 245 km/h:** pulse us -11980 |
| Speed Limiting B (Throttle) SI-DRIVE Sport/Sport Sharp (`0x0F8960`) | **215 to 245 km/h:** boost target mm +708, duty +11 / +1.30, plate +63, torque request +247 |

## Miscellaneous - Sensor Scalings

| Table | Moves |
|---|---|
| Coolant Temp Sensor Scaling (`0x0D8E4C`) | **full pull:** mixture factor +0.10 / +0.02, pulse us +1468 / +198, timing -2.46<br>**cruise:** timing -2.46<br>**hot, high load:** timing -2.46<br>**idle:** pulse us +51, timing -2.33 / +0.61<br>**after knock:** FBKC -7.00, FLKC +3.04, IAM +0.25, mixture factor +0.10 …<br>**fuel learning, 40 s:** AFC -0.06, AFL -0.05, mixture factor +0.10, pulse us +131 … |
| Intake Temp Sensor Scaling (`0x0D8F34`) | **pedal press:** timing +0.41<br>**lift and fuel cut:** timing -0.37 / +0.62<br>**cruise:** timing -0.84 / +1.06<br>**driving, coolant 40 °C:** timing -0.84 / +1.07<br>**1st gear, high load:** timing -0.84 / +1.07<br>**5th gear, high load:** timing -0.84 / +1.07<br>**at the rev limit:** timing -0.84 / +1.07<br>**215 to 245 km/h:** timing -0.84 / +1.07<br>**after knock:** timing -0.84 / +1.07<br>**fuel learning, 40 s:** timing -0.71 / +0.91 |

## Miscellaneous - Thresholds

| Table | Moves |
|---|---|
| Radiator Fan Modes A (ECT) (`0x0D932C`) | **idle:** timing -0.33 |

## Post Start Enrichment

| Table | Moves |
|---|---|
| Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1A (`0x0CD446`) | **cranking:** mixture factor +0.09<br>**start at 20 °C:** mixture factor +0.09<br>**start at 0 °C:** mixture factor +0.09<br>**start at 50 °C:** mixture factor +0.09 / -0.04 |
| Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2A (`0x0CD4E6`) | **cranking:** mixture factor +0.09<br>**start at 20 °C:** mixture factor +0.08<br>**start at 0 °C:** mixture factor +0.09<br>**start at 50 °C:** mixture factor +0.04 |
| Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2A (`0x0CD3E6`) | **cranking:** mixture factor +0.22 / -0.22<br>**start at 20 °C:** mixture factor +0.22 / -0.22<br>**start at 0 °C:** mixture factor +0.22 / -0.22<br>**start at 50 °C:** mixture factor +0.19 / -0.02 |

## Variable Valve Timing (AVCS)

| Table | Moves |
|---|---|
| Intake Cam Advance Angle Cruise (AVCS) (`0x0DA96C`) | **pedal press:** cam target +1.38<br>**full pull:** cam target +1.23 / -1.17<br>**light cruise, tumble valves shut:** cam target +3.00 / -3.00 |
| Intake Cam Advance Angle Non-Cruise (AVCS) (`0x0DAC34`) | **pedal press:** cam target +2.79 / -1.63<br>**full pull:** cam target +3.00 / -3.00<br>**lift and fuel cut:** cam target +3.00 / -3.00<br>**cruise:** cam target +3.00 / -3.00<br>**hot, high load:** cam target +3.00 / -3.00<br>**driving, coolant 40 °C:** cam target +3.00 / -3.00<br>**1st gear, high load:** cam target +3.00 / -3.00<br>**5th gear, high load:** cam target +3.00 / -3.00<br>**at the rev limit:** cam target +3.00 / -3.00<br>**215 to 245 km/h:** cam target +3.00 / -3.00<br>**after knock:** cam target +3.00 / -3.00 |

## tinywrex patches

| Table | Moves |
|---|---|
| Rev Limit On (`0x0CC500`) | **full pull:** pulse us -1380<br>**at the rev limit:** pulse us +10874<br>**215 to 245 km/h:** pulse us -11980 |

## Moved nothing here

| Group | Tables |
|---|---|
| Alpha Drive-by-Wire Throttle (DBW) | Calculated Engine Torque A; Calculated Engine Torque B; Calculated Engine Torque C; Calculated Engine Torque D |
| Alpha Engine Load Limit B Multiplier | Engine Load Limit B Maximum (RPM) - Multiplier |
| Alpha Fuel Pump | Fuel Pump Duty |
| Alpha Fueling - Injectors | Cluster Display Fuel Consumption Correction |
| Alpha Idle Control | Idle Airflow Min Target Decel Adder Active Veh Speed A; Idle Airflow Min Target Decel Initial Idle Min Airflow A; Idle Airflow Min Target Decel Ramping Adder Decreasing; Idle Airflow Min Target Decel Ramping Adder Increasing |
| Alpha Ignition Dwell | Ignition Dwell |
| Alpha Low PW Injector Comp | Low Pulse Width Fuel Injector Compensation (never acts); Low pulse width fuel injector compensation maximum IPW (never acts); Low pulse width fuel injector compensation maximum RPM (never acts) |
| Alpha OverRun Fueling | Overrun Enrich RPM Delta Activation; Overrun Fuel Cut Delay (1st Gear); Overrun Fuel Cut Delay (2nd Gear); Overrun Fuel Cut Delay (3rd Gear); Overrun Fuel Cut Delay (4th and 5th Gear); Overrun Fueling Cut Counter RPM Threshold; Overrun Fueling RPM Resume Threshold; Overrun initial injector enrichment (pulsewidth) |
| Alpha Per Gear Requested Torque | Requested Torque Limit B (Per Gear/Engine Speed) (never acts) |
| Alpha Transient Fueling (Tau) | Tau Input A Falling Load Activation A; Tau Input A Falling Load Activation B; Tau Input A Falling Load Activation C |
| Boost Control - Limits | Boost Control Disable (Fine Correction); Boost Control Disable (IAM); Boost Control Disable Delay (Fine Correction); Boost Limit (Fuel Cut)_ |
| Boost Control - Target | Target Boost Compensation (1st Gear) (never acts); Target Boost Compensation (1st Gear) Speed Disable |
| Boost Control - Turbo Dynamics | TD Activation Thresholds (RPM); TD Activation Thresholds (Target Boost)_; TD Integral Negative Activation (Boost Error); TD Integral Negative Activation (Wastegate Duty); TD Integral Negative Compensation (IAT); TD Integral Positive Activation (Boost Error); TD Integral Positive Compensation (IAT) |
| Drive-by-Wire Throttle (DBW) | Requested Torque (Accelerator Pedal) SI-DRIVE Intelligent (never acts); Requested Torque (Accelerator Pedal) SI-DRIVE Sport Sharp (never acts) |
| Fueling - AF Correction / Learning | A/F Learning #1 Airflow Ranges; A/F Learning #1 Limits; AF 3 Correction Limits |
| Fueling - CL/OL Transition | CL Delay Engine Load Counter Threshold (never acts); CL Delay Maximum (Engine Load) (never acts); CL Delay Maximum (Throttle) (never acts); CL Delay Maximum (Vehicle Speed) (never acts); CL Delay Maximum Engine Speed (Neutral) (never acts); CL Delay Maximum Engine Speed (Per Gear) (never acts); CL Delay Minimum (ECT) (never acts); CL to OL Delay/Switch SI-DRIVE Intelligent (never acts); CL to OL Transition Counter Step Value (MAF) (never acts); CL to OL Transition with Delay (Base Pulse Width) (never acts); CL to OL Transition with Delay (Throttle) (never acts); CL to OL Transition with Delay BPW Hysteresis (never acts); CL to OL Transition with Delay Throttle Hysteresis (never acts) |
| Fueling - Closed Loop | AFC Model Dead Time (MAF x RPM); AFC Model Time Constant (MAF x RPM); CL Fueling Target Compensation (ECT) Disable; CL Fueling Target Compensation B (Load) (never acts); Front Oxygen Sensor Compensation (Atm. Pressure); Front Oxygen Sensor Rich Limit; Front Oxygen Sensor Scaling |
| Fueling - Cranking | Cranking Fuel IPW Compensation Imm. Non-Cruise (RPM); Cranking Fuel Injector Pulse Width B (ECT); Cranking Fuel Injector Pulse Width C (ECT); Cranking Fuel Injector Pulse Width D (ECT) (never acts); Cranking Fuel Injector Pulse Width E (ECT) (never acts); Cranking Fuel Injector Pulse Width F (ECT) (never acts) |
| Fueling - Injectors | Injector Latency_; Per Injector Pulse Width Compensation B; Per Injector Pulse Width Compensation C; Per Injector Pulse Width Compensation D |
| Fueling - Primary Open Loop | Minimum Active Primary Open Loop Enrichment; Primary Open Loop Fuel Map Switch (IAM); Primary Open Loop Fueling (Failsafe) (never acts); Primary Open Loop Fueling (Failsafe)(KCA Alternate Mode); Primary Open Loop Fueling (KCA Additive B High) (never acts); Primary Open Loop Fueling (KCA Additive B Low) (never acts) |
| Fueling - Tip-in Enrichment | Minimum Tip-in Enrichment Activation; Throttle Tip-in Enrichment A (never acts); Tip-in Enrichment Applied Counter Reset; Tip-in Enrichment Compensation A (ECT); Tip-in Enrichment Compensation B (ECT) (never acts); Tip-in Enrichment Compensation D (ECT); Tip-in Enrichment Compensation D (ECT) Activation; Tip-in Enrichment Disable Applied Counter Threshold A (ECT) (never acts); Tip-in Enrichment Disable Throttle Cumulative Threshold A (ECT) (never acts); Tip-in Throttle Cumulative Reset |
| Fueling - Warm-Up Enrichment | Min Primary Base Enrichment 1 (Non-Primary OL)_ (never acts) |
| Idle Control | Idle Speed Target B (never acts); Idle Speed Target D |
| Idle control | Idle Speed Stability A (never acts) |
| Ignition Timing - Advance | Base Timing Idle Minimum Vehicle Speed Enable |
| Ignition Timing - Compensation | Timing Comp Maximum RPM (Per Cylinder); Timing Comp Minimum Coolant Temp (Per Cylinder); Timing Comp Minimum Load (Per Cylinder); Timing Compensation B (IAT) IAM Activation; Timing Compensation B (IAT) Max Additive; Timing Compensation Per Cylinder B; Timing Compensation Per Cylinder C; Timing Compensation Per Cylinder D; Timing Compensation Per Gear (1st) (never acts); Timing Compensation Per Gear (2nd) (never acts); Timing Compensation Per Gear (3rd) (never acts); Timing Compensation Per Gear (4th) (never acts); Timing Compensation Per Gear (5th) (never acts); Timing Compensation Per Gear Activation (Load) (never acts); Timing Compensation Per Gear Activation (RPM) (never acts) |
| Ignition Timing - Knock Control | Extended Feedback Correction High RPM Compensation; Feedback Correction Minimum Load; Feedback Correction Negative Advance Delay; Feedback Correction Negative Advance Value; Feedback Correction Range (RPM); Feedback Correction Retard Limit; Fine Correction Advance Limit; Fine Correction Advance Value; Fine Correction Columns (Load); Fine Correction Range (RPM); Fine Correction Retard Limit; Fine Correction Rows (RPM); Rough Correction Learning Delay (Increasing)_; Rough Correction Minimum KC Advance Map Value; Rough Correction Range (Load); Rough Correction Range (RPM) |
| Manifold Pressure Sensor | Manifold Pressure Sensor CEL Delays |
| Map Switching - Cruise/Non-Cruise | Map Switch Ramping Adder A; Map Switch Ramping Adder B; Map Switching Base RPM Threshold; Map Switching Cruise Switch Counter A; Map Switching Cruise Switch Counter B; Map Switching Cruise Switch Min Delay A; Map Switching Cruise Switch Min Delay B; Map Switching ECT Cold Threshold High; Map Switching ECT Cold Threshold Low; Map Switching ECT Compensation A; Map Switching ECT Compensation B; Map Switching ECT Threshold; Map Switching ECT/IAT Hot Threshold A; Map Switching ECT/IAT Hot Threshold B; Map Switching Engine Speed Hysteresis High; Map Switching Engine Speed Hysteresis Low; Map Switching Engine Speed Threshold; Map Switching IAT Threshold; Map Switching Idle Mode Threshold; Map Switching Load Override Threshold; Map Switching MAF Sensor Threshold A; Map Switching MAF Sensor Threshold B; Map Switching MAF/Load Threshold; Map Switching Per-Gear RPM Threshold 1; Map Switching Per-Gear RPM Threshold 2; Map Switching Per-Gear RPM Threshold 3; Map Switching Per-Gear RPM Threshold 4; Map Switching Per-Gear RPM Threshold 5; Map Switching Per-Gear RPM Threshold 6; Map Switching Percentage Ceiling; Map Switching RPM Override Threshold; Map Switching Ratio Maximum Bound; Map Switching Ratio Minimum Bound; Map Switching Ratio Modifier Min; Map Switching Ratio Modifier Scale; Map Switching Requested Torque Min; Map Switching Requested Torque Ratio Threshold; Map Switching SI-Drive Mode Threshold; Map Switching Speed/Load Check Value; Map Switching Vehicle Speed High Threshold; Map Switching Vehicle Speed Low Threshold |
| Map Switching - Timing Blend | Timing Blend Correction Offset; Timing Blend Correction Threshold; Timing Blend Half Ratio (Map Ratio E42); Timing Blend IAT Threshold A; Timing Blend IAT Threshold B; Timing Blend Lookup Input Threshold; Timing Blend Minimum Ratio; Timing Blend RPM Activation Threshold; Timing Blend RPM Limit (never acts); Timing Blend RPM Max for Blending; Timing Blend RPM Secondary Threshold; Timing Blend Ramping Rate; Timing Blend Ratio Ceiling; Timing Blend Ratio Floor |
| Mass Airflow / Engine Load | Engine Load Limit A (Maximum); Engine Load Limit B Maximum (RPM); MAF Limit (Maximum) |
| Miscellaneous - Limits | Rev Limit Fuel Resume (Boost); Speed Limiting (Throttle) SI-DRIVE Intelligent (never acts); Speed Limiting A (Throttle) SI-DRIVE Sport/Sport Sharp; Speed Limiting Disable (Fuel Cut) (never acts); Speed Limiting Enable (Fuel Cut) (never acts) |
| Miscellaneous - Sensor Scalings | Fuel Temp Sensor Scaling |
| Miscellaneous - Thresholds | Gear Determination Thresholds A; Gear Determination Thresholds B; Gear Determination Thresholds C; Radiator Fan Modes (Veh. Speed); Radiator Fan Modes B (ECT) |
| Post Start Enrichment | Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_1B; Table_Post_Start_Enrich_High_Speed_Decay_Initial_Start_2B; Table_Post_Start_Enrich_High_Speed_Decay_Step_Value_1; Table_Post_Start_Enrich_High_Speed_Decay_Step_Value_2; Table_Post_Start_Enrich_Low_Speed_Decay_Delay_1; Table_Post_Start_Enrich_Low_Speed_Decay_Delay_2; Table_Post_Start_Enrich_Low_Speed_Decay_Delay_Multiplier; Table_Post_Start_Enrich_Low_Speed_Decay_Initial_1A; Table_Post_Start_Enrich_Low_Speed_Decay_Initial_1B; Table_Post_Start_Enrich_Low_Speed_Decay_Initial_2B |
| tinywrex patches | Boost disable during fuel cut-Boost(bar) threshold; Boost disable during fuel cut-Boost(psi) threshold; Boost disable during fuel cut-Load threshold; Boost disable during fuel cut-RPM threshold; FFS RPM delta; LC RPM delta; LC disable speed(KMH)threshold; LC disable speed(MPH)threshold; Rev Limit Off; Rev Limit Off (2); Rev Limit Off (3); Rev Limit On (2); Rev Limit On (3) |
