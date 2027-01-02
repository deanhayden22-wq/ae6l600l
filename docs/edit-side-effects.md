# What else moves when one table is edited

Item 483. Each table of 20.19e that differs from stock, all values up 4 %, one at a time, in the emulated program: idle, light cruise (2000 rpm), cruise (2800), full pedal at 3000
and 5000 rpm, overrun. Airflow, pressure and rpm are held, so the answer of the engine itself is not in here. Changes are in psi, points of duty, degrees; fuel and load in %.

| Table | What moves |
|---|---|
| Target Boost_ | boost target: idle +0.37, light cruise +0.11, cruise +0.57, full pedal 3000 +0.72, full pedal 5000 +0.72, overrun +0.37, idle again +0.37; duty: full pedal 5000 +1.53 |
| Target Boost Compensation (IAT)_ | boost target: idle +0.21, light cruise +0.7, cruise +1.16, full pedal 3000 +1.31, full pedal 5000 +1.31, overrun +0.23, idle again +0.21; duty: full pedal 5000 +1.88 |
| Target Boost Compensation (Atm. Pressure)_ | boost target: light cruise +0.14, cruise +0.23, full pedal 3000 +0.26, full pedal 5000 +0.26; duty: full pedal 5000 +0.64 |
| Initial Wastegate Duty_ | duty: light cruise +3, full pedal 5000 +1.88 |
| Max Wastegate Duty Limit Post-Compensation | duty: cruise +2.33, full pedal 3000 +3.14 |
| Initial/Max Wastegate Duty Compensation (IAT) | duty: light cruise +0.59, full pedal 5000 +0.47 |
| Initial/Max Wastegate Duty Compensation (ECT) | duty: light cruise +0.59, full pedal 5000 +0.47 |
| Initial/Max Wastegate Duty Compensation (Atm. Pressure) | duty: light cruise +0.59, full pedal 5000 +0.47 |
| Primary Open Loop Fueling (KCA Alternate Mode) | fuel: full pedal 3000 +2.39, full pedal 5000 +2.3 |
| CL Fueling Target Compensation A (Load) | fuel: idle -0.64, light cruise -0.78 |
| MAF Sensor Scaling | fuel: idle +4.24, light cruise +3.63, cruise +3.83, full pedal 3000 +4.37, full pedal 5000 +4.18, idle again +3.73; load: idle +4, light cruise +4, cruise +4, full pedal 3000 +4, full pedal 5000 +4, overrun +4, idle again +4; timing: light cruise -0.16, cruise -0.6, full pedal 3000 -0.46, full pedal 5000 -0.4; cam: light cruise +0.26, cruise -0.75, full pedal 3000 +0.38 |
| Engine Load Compensation Cruise (MP) | fuel: idle +0.4; load: idle +0.39 |
| Engine Load Compensation Non-Cruise (MP) | fuel: light cruise +0.36, cruise +0.37, full pedal 3000 +0.42, full pedal 5000 +0.41; load: light cruise +0.39, cruise +0.39, full pedal 3000 +0.39, full pedal 5000 +0.39, overrun +0.39; timing: cruise -0.06 |
| Base Timing Primary Non-Cruise | timing: light cruise +1.05, cruise +0.93, full pedal 3000 +0.35, full pedal 5000 +0.65 |
| Base Timing Idle Minimum | timing: overrun +0.7 |
| Knock Correction Advance Max Non-Cruise | timing: light cruise +0.35, cruise +0.35, full pedal 3000 +0.35, full pedal 5000 +0.35 |
| Timing Compensation A (IAT) | timing: cruise +0.35, full pedal 3000 +0.35, full pedal 5000 +0.35 |
| Timing Compensation Imm. Cruise A (ECT) | timing: idle +0.35, idle again +0.35 |
| Timing Compensation Imm. Non-Cruise A (ECT) | timing: overrun +0.35 |
| Timing Compensation Imm. Non-Cruise B (ECT) | timing: light cruise +0.35, cruise +0.35, full pedal 3000 +0.35, full pedal 5000 +0.35 |
| Intake Cam Advance Angle Non-Cruise (AVCS) | cam: light cruise +0.68, cruise +0.75, full pedal 3000 +1.16, full pedal 5000 +0.2 |
| Requested Torque (Accelerator Pedal) SI-DRIVE Sport | boost target: light cruise +0.43, cruise +0.61; throttle: light cruise +1.96, cruise +5.34, idle again -0.41; torque: light cruise +8.59, cruise +12.15, full pedal 3000 +15.27, full pedal 5000 +14.68 |
| Requested Torque Base (RPM) | throttle: light cruise -1.32, cruise -4.62 |
| Target Throttle Plate Position Non-Cruise (Requested Torque Ratio) | throttle: light cruise +0.74, cruise +1.12, idle again -0.41 |
| Idle Speed Target A | throttle: idle +1.45 |
| Idle Speed Target C | throttle: idle +0.6, idle again +0.5; idle speed: idle +32.03, light cruise +32.03, cruise +32.03, full pedal 3000 +32.03, full pedal 5000 +32.03, overrun +32.03, idle again +32.03; timing: idle again +5 |
| Idle Airflow Min Target Decel Adder (RPM x ECT) | throttle: light cruise +0.17, cruise +0.2, overrun +0.22 |

## Pairs of limits (item 1600)

Move both numbers of an on/off pair by the same amount. If only one is moved past the other, the gap is gone and one of the two does nothing: for the rev limit a resume above the cut is
ignored and fuel goes off and on at the cut; for "Feedback Correction Minimum Load" and "TD Activation Thresholds" the lower number decides. If they are moved apart, the gap grows.

Knock windows (items 1600, 1729): at the bottom ends (rpm of Feedback, rpm and load of Rough and Fine Correction) the upper number decides. At the top ends, and in "Feedback Correction Minimum Load", the lower one does.

## Nothing moves in these states

These act only in other moments (rev limit, knock, tip-in, boost error, transitions, cold engine, failures) or not at all; see [tables-without-effect.md](tables-without-effect.md).

LC disable speed(MPH)threshold, LC RPM delta, FFS RPM delta, Rev Limit Off, Rev Limit Off (2), Rev Limit Off (3), AF 3 Correction Limits, Boost Limit (Fuel Cut)_, Boost Control Disable (IAM), Boost Control Disable (Fine Correction), Max Wastegate Duty_, Turbo Dynamics Proportional, Turbo Dynamics Integral Positive, Turbo Dynamics Integral Negative, TD Proportional Compensation (IAT), TD Integral Positive Compensation (IAT), TD Integral Negative Compensation (IAT), TD Activation Thresholds (Target Boost)_, TD Integral Cumulative Range (WGDC Correction), TD Integral Negative Activation (Boost Error), Manifold Pressure Sensor CEL Delays, Primary Open Loop Fueling (KCA Additive B Low), Primary Open Loop Fueling (KCA Additive B High), Primary Open Loop Fueling (Failsafe), Primary Open Loop Fueling (Failsafe)(KCA Alternate Mode), Primary Open Loop Fuel Map Switch (IAM), Minimum Active Primary Open Loop Enrichment, Primary Open Loop Fueling Compensation (ECT), Front Oxygen Sensor Compensation (Atm. Pressure), CL Fueling Target Compensation B (Load), CL to OL Delay_, CL to OL Transition with Delay Throttle Hysteresis, CL to OL Transition with Delay BPW Hysteresis, CL Delay Maximum (Throttle), CL Delay Maximum (Vehicle Speed), CL Delay Maximum (Engine Load), CL Delay Engine Load Counter Threshold, CL Delay Maximum Engine Speed (Per Gear), Throttle Tip-in Enrichment A, Throttle Tip-in Enrichment B, Minimum Tip-in Enrichment Activation, Minimum Tip-in Enrichment Activation (Throttle), Tip-in Enrichment Compensation (Boost Error), Tip-in Enrichment Compensation (RPM), Tip-in Enrichment Disable Applied Counter Threshold A (ECT), Tip-in Enrichment Disable Applied Counter Threshold B (ECT), A/F Learning #1 Airflow Ranges, MAF Limit (Maximum), Engine Load Limit A (Maximum), Engine Load Limit B Maximum (RPM), Base Timing Primary Cruise, Base Timing Reference Cruise (AVCS related), Base Timing Reference Non-Cruise (AVCS related), Base Timing Idle Minimum Vehicle Speed Enable, Knock Correction Advance Max Cruise, Timing Compensation B (IAT), Timing Compensation B (IAT) IAM Activation, Timing Compensation B (IAT) Max Additive, Timing Compensation Imm. Cruise B (ECT), Feedback Correction Range (RPM), Feedback Correction Minimum Load, Feedback Correction Negative Advance Delay, Fine Correction Range (Load), Fine Correction Rows (RPM), Fine Correction Columns (Load), Fine Correction Retard Value, Fine Correction Retard Limit, Fine Correction Advance Value, Fine Correction Advance Delay, Rough Correction Range (RPM), Rough Correction Range (Load), Rough Correction Learning Delay (Increasing)_, Advance Multiplier (Initial), Intake Cam Advance Angle Cruise (AVCS), Requested Torque (Accelerator Pedal) SI-DRIVE Sport Sharp, Requested Torque (Accelerator Pedal) SI-DRIVE Intelligent, Target Throttle Plate Position Cruise (Requested Torque Ratio), Target Throttle Plate Position Maximum (Requested Torque Ratio), Rev Limit (Fuel Cut), Speed Limiting (Throttle) SI-DRIVE Intelligent, Gear Determination Thresholds A, Gear Determination Thresholds B, Gear Determination Thresholds C, Idle Speed Target B, Idle Speed Target D, Calculated Engine Torque A, Calculated Engine Torque B, Calculated Engine Torque C, Calculated Engine Torque D, Requested Torque Limit A (Per Gear/Engine Speed), Requested Torque Limit B (Per Gear/Engine Speed), Engine Load Limit B Maximum (RPM) - Multiplier, Tau Input A Rising Load Activation, Overrun Fueling RPM Resume Threshold, Overrun Fueling Cut Counter RPM Threshold, Overrun Fuel Cut Delay (1st Gear), Overrun Fuel Cut Delay (2nd Gear), Overrun Fuel Cut Delay (3rd Gear), Overrun Fuel Cut Delay (4th and 5th Gear), Timing Compensation Per Gear (5th), Timing Compensation Per Gear Activation (RPM), Timing Compensation Per Gear Activation (Load).

Repair the checksum after an edit by hand. Without it an edit of a torque or throttle table gives P0605 and no fuel.
