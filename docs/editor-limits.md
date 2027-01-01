# Tables whose declared limits are too narrow

524 tables and axes with declared limits were read in every ROM on disk; 42 hold values outside them (item 450). Made by `scripts/trace/emu_editor_limits.py --write`.

**No sign of damage.** In no rev does a cell sit on a limit where stock was outside it, which is what a silent clamp would leave.

**The limits did not stop earlier edits.** 14 tables hold values that the tune itself put outside the limits, such as Target Boost 22.0 psi against a declared 19.34. Whether ECUFlash clamps when you type or use +/- on such a cell was not tried here. After an edit in one of these tables, read the cell once more before saving.

**To fix it,** change the limits of the scaling in ECUFlash. A scaling is shared, so the new limits apply to every table that uses it. The proposal below holds every value of every rev.

| Table | Address | Declared | Values in all revs | Proposed | Scaling |
|---|---|---|---|---|---|
| Idle Airflow Min Target Decel Ramping Adder Decreasing | `0x0D64A4` | 0 to 255 | -0.35 to -0.35 | -255 to 255 | negative_rawecuvalue |
| Low Pulse Width Fuel Injector Compensation | `0x0D39A8` | -10.16 to 14.84 | -100 to -100 | -100 to 100 | InjectorPulseWidthCompensation |
| Overrun Enrich RPM Delta Activation | `0x0CC498` | 0 to 420 | -17 to -17 | -255 to 420 | rawecuvalue |
| Requested Torque Limit A (Per Gear/Engine Speed) | `0x0F9788` | 0 to 455 | 350 to 500 | 0 to 500 | RequestedTorque(rawecuvalue) |
| Requested Torque Limit B (Per Gear/Engine Speed) | `0x0F98A0` | 0 to 455 | 350 to 500 | 0 to 500 | RequestedTorque(rawecuvalue) |
| Boost Control Disable (Fine Correction) **edited by the tune** | `0x0C0BF8` | -1 to 0.60 | -2 to -1 | -20 to 8 | CurrentFineCorrectionLearning(degreesofcorrection) |
| Target Boost_ **edited by the tune** | `0x0C1340` | -13.63 to 19.34 | -11.60 to 22.01 | -14.70 to 25 | BoostTarget(psirelativesealevel) |
| TD Activation Thresholds (Target Boost)_ **edited by the tune** | `0x0C0BD4` | -10 to 10 | 4.06 to 13.00 | -15 to 25 | TargetBoost(psirelative) |
| AF 3 Correction Limits | `0x035FFC` | -30 to 30 | -50 to 50 | -60 to 60 | A/FLearning#1Limits(%) |
| CL Delay Engine Load Counter Threshold **edited by the tune** | `0x0CBC5A` | 1 to 100 | 200 to 313 | 0 to 65535 | counterthreshold1 |
| CL Delay Maximum (Throttle) | `0x0CC1D8` | 4.60 to 108.30 | 50 to 108.33 | 0 to 110 | ThrottlePlateOpeningAngle(%) |
| CL Delay Maximum Engine Speed (Neutral) | `0x0CC1A8` | 0 to 2000 | 6000 to 6100 | 0 to 12000 | EngineSpeed(RPM)1 |
| CL Delay Maximum Engine Speed (Per Gear) **edited by the tune** | `0x0CC180` | 0 to 2000 | 3400 to 5400 | 0 to 12000 | EngineSpeed(RPM)1 |
| CL to OL Delay/Switch SI-DRIVE Intelligent | `0x0CBC5C` | 1 to 100 | 0 to 0 | 0 to 65535 | counterthreshold1 |
| CL to OL Delay_ **edited by the tune** | `0x0CBC62` | 1 to 100 | 0 to 750 | 0 to 65535 | counterthreshold1 |
| Front Oxygen Sensor Compensation (Atm. Pressure) **edited by the tune** | `0x0C3708` | 1 to 1.40 | 1.00 to 2.00 | 0.50 to 2 | FrontOxygenSensorCompensation |
| Minimum Active Primary Open Loop Enrichment **edited by the tune** | `0x0CC170` | 14 to 14.58 | 13.82 to 14.00 | 9 to 15 | EstimatedAir/FuelRatio1 |
| Idle Speed Stability A | `0x0D7EE8` | 0 to 255 | -15.52 to 70 | -128 to 128 | Idle Stability |
| Idle Speed Stability B | `0x0D8084` | 0 to 255 | -15.52 to 70 | -128 to 128 | Idle Stability |
| Timing Comp Maximum RPM (Per Cylinder) | `0x0D2D98` | 0 to 2000 | 7000 to 7000 | 0 to 12000 | EngineSpeed(RPM)1 |
| Timing Compensation Per Gear Activation (RPM) | `0x0D2D38` | 0 to 2000 | 1000 to 11000 | 0 to 12000 | EngineSpeed(RPM)1 |
| Feedback Correction Negative Advance Delay | `0x0D29DE` | 1 to 100 | 70 to 125 | 0 to 65535 | counterthreshold1 |
| Feedback Correction Range (RPM) **edited by the tune** | `0x0D2DAC` | 0 to 2000 | 1100 to 6400 | 0 to 12000 | EngineSpeed(RPM)1 |
| Fine Correction Advance Delay | `0x0D29EE` | 1 to 100 | 90 to 125 | 0 to 65535 | counterthreshold1 |
| Fine Correction Range (RPM) | `0x0D2F6C` | 0 to 2000 | 1500 to 6400 | 0 to 12000 | EngineSpeed(RPM)1 |
| Fine Correction Retard Limit **edited by the tune** | `0x0D2F4C` | -11.75 to 8 | -15 to -11.75 | -20 to 8 | degreesofcorrection |
| Fine Correction Rows (RPM) **edited by the tune** | `0x0D2F0C` | 0 to 2000 | 1600 to 12000 | 0 to 12000 | EngineSpeed(RPM)1 |
| Rough Correction Range (RPM) **edited by the tune** | `0x0D2EBC` | 0 to 2000 | 1500 to 6600 | 0 to 12000 | EngineSpeed(RPM)1 |
| Rev Limit (Fuel Cut) **edited by the tune** | `0x0CC500` | 0 to 2000 | 6650 to 6700 | 0 to 12000 | EngineSpeed(RPM)1 |
| Boost disable during fuel cut-Boost(psi) threshold | `0x0C0BC8` | -8.01 to 9.94 | 24.36 to 24.36 | 0 to 45 | psipressureabsolute |
| Boost disable during fuel cut-RPM threshold | `0x0C0BD0` | 0 to 12000 | 12800 to 12800 | 0 to 20000 | LCRPM |
| Idle Airflow Min Target Decel Adder (RPM x ECT) (Coolant Temp axis) | `0x0D7E38` | 188.60 to 221 | 122 to 140 | -40 to 260 | CoolantTemp(DegreesF) |
| Tau Input A Falling Load Activation (Coolant Temperature axis, and 16 more tables) | `0x0CC624` | 188.60 to 221 | -40 to 230 | -40 to 260 | CoolantTemp(DegreesF) |
| Tau Input A Rising Load Activation (Engine Load axis) | `0x0CCDCC` | 0 to 5 | 1.40 to 8 | 0 to 10 | g/rev |
| Exhaust Duty Correction A (Engine Speed axis) | `0x0D11F8` | 0 to 2000 | 650 to 3600 | 0 to 12000 | EngineSpeed(RPM)1 |
| Intake Duty Correction A (Engine Speed axis) | `0x0CFA14` | 0 to 2000 | 650 to 3600 | 0 to 12000 | EngineSpeed(RPM)1 |
| Turbo Dynamics Proportional (Boost Error axis) **edited by the tune** | `0x0C0D04` | -4.64 to 4.83 | -4.00 to 8.00 | -15 to 15 | psi |
| Idle Speed Stability A (Idle Speed Error axis) | `0x0D7E80` | 0 to 10000 | -150 to 600 | -1000 to 10000 | RPM |
| Idle Speed Stability A (Engine Speed Delta axis) | `0x0D7EC4` | 0 to 10000 | -50 to 50 | -1000 to 10000 | RPM |
| Idle Speed Stability B (Idle Speed Error axis) | `0x0D801C` | 0 to 10000 | -150 to 600 | -1000 to 10000 | RPM |
| Idle Speed Stability B (Engine Speed Delta axis) | `0x0D8060` | 0 to 10000 | -50 to 50 | -1000 to 10000 | RPM |
| Table_Post_Start_Enrich_Low_Speed_Decay_Delay_2 (Coolant Temperature axis) | `0x0CC664` | 188.60 to 221 | -40 to 230 | -40 to 260 | CoolantTemp(DegreesF) |

Some of these tables have a wrong unit or do nothing at all: `0x0D39A8` (item 36), and those in `tables-without-effect.md`.
