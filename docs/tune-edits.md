# Does each edit in the tune reach the engine?

Stock against 20.19c and 20.19e (corrections item 436, 2026-12-30). Each changed table was put back to stock on its
own and the code that reads it was run on both versions. Check: `scripts/trace/emu_tune_edits.py`. This says whether
an edit does something, not whether it is a good one.

## Edits held back by another limit

| Edit | What holds it back |
|---|---|
| Boost target above the 350 torque column (`0x0C1340`) | "Requested Torque Limit A" is 350 in gears 4, 5 and 6, so in those gears the last boost column (360) is never used. In 20.19c at full pedal, 4000 to 5200 rpm, the target is 20.0 psi in 4th and up against 21.5 to 22.0 in 1st to 3rd. In 20.19e the two columns are equal from 3200 rpm, so only the duty differs |
| Wastegate duty in the same column (`0x0C1150`, `0x0C0F58`) | same limit: in 20.19c the first duty in 4th and up is 57 to 60 % where 1st to 3rd get 67 %; in 20.19e 55 against 60 % |
| Max Wastegate Duty above 80 % (75 of 195 cells) | "Max Wastegate Duty Limit Post-Compensation" (`0x014004`) is 80 (item 126) |
| MAF Limit 475 g/s (`0x0C3100`) | "MAF Sensor Scaling" ends at 440.6 g/s (item 114) |
| Boost Limit (Fuel Cut) (`0x0D2560`) | sensor code P0108 comes first and blocks it above about 2300 rpm near sea level; elsewhere the edit works (item 418) |
| Requested torque above 360 (`0x0F99E0`) | the boost and wastegate tables end at 360; above that nothing more is asked for |
| Timing Compensation B (IAT) maximum 1.0 (`0x0D2CD8`) | acts only while IAM is under 1.0; at IAM 1.0 there is nothing to add |

The 350 limit shows in the log of 2026-08-08 (20.19c, full pedal): logged target 22.4 psi in the first three gears, 20.4 psi in 4th
at 4200 to 4600 rpm. It was 500 in stock, so it is one of the tune's own edits.

## Edits without effect

| Table | Address | Why |
|---|---|---|
| Primary Open Loop Fueling (KCA Additive B Low), (B High), (Failsafe) | `0x0D0244`, `0x0D0404`, `0x0D05C4` | never read; the "KCA Alternate Mode" pair is the one in use |
| CL Fueling Target Compensation B (Load) | `0x0D1740` | never read while P0420 is off; edit A |
| Throttle Tip-in Enrichment A; Tip-in Disable Applied Counter Threshold A | `0x0CED50`, `0x0CD165` | the B tables are in use |
| Timing Compensation Per Gear (5th), and both Activation tables | `0x0D5454`, `0x0D2D38`, `0x0D2D40` | multiplied by 0.0 |
| CL Delay Maximum (Throttle), (Vehicle Speed), (Engine Load), Engine Speed (Per Gear); Engine Load Counter Threshold | `0x0CC1D8`, `0x0CC1F4`, `0x0CC204`, `0x0CC180`, `0x0CBC5A` | they pick a delay that is 0 in both cases |
| CL to OL Transition with Delay, Throttle and BPW Hysteresis | `0x0CC178`, `0x0CC174` | same delay |
| Requested Torque SI-DRIVE Sport Sharp, Intelligent; Requested Torque Limit B | `0x0F9C60`, `0x0F9EE0`, `0x0F98A0` | the Sport map and Limit A are used; keep them equal |
| Speed Limiting (Throttle) SI-DRIVE Intelligent | `0x0F8954` | same |
| Idle Speed Target B | `0x0D6F74` | needs a start at 119 C coolant |
| Rev Limit Off (2) | `0x0CC50C` | the launch patch replaced its reader |
| MAF Compensation (IAT), airflow axis | `0x0C3BB0` | every cell is 0 % |
| Minimum Tip-in Enrichment Activation (Throttle); Timing Compensation B (IAT) IAM Activation | `0x0CC4A0`, `0x0D2CF4` | not real edits: the same 0.85 and 0.6, rounded differently on saving |

## Everything else works

The other changed tables change a result when put back. So do the 34 code switches (item 344) and the launch values. Two
changed numbers have no usable table in ECUFlash: `0x0C009E` wastegate frequency (15.3 to 25.0 Hz) and `0x0D29C4` (item 111).
