# Tables in ECUFlash that do nothing in the current tune

What the others do, with numbers: `what-each-table-moves.md` (item 662).

Checked on 20.19c (corrections item 417, 2026-12-30). Look here before editing a
table. "Switch" is what keeps the table off. Evidence: `scripts/trace/emu_tables_without_effect.py`
runs each reader as the car has it (table never read, or result unchanged) and
again with the switch flipped (table read, or result changed).

Since 2027-01-01 ECUFlash shows these in the folder "99 No Effect In This Tune", apart from "Timing Blend RPM Limit" and
"Low Pulse Width ...", which are no longer shown.

## Never read

| Table | Address | Switch, as the car has it | Edit instead |
|---|---|---|---|
| Throttle Tip-in Enrichment A | `0x0CED50` | byte `[844F]` = 0 | Tip-in Enrichment B |
| Tip-in Enrichment Compensation B (ECT) | `0x0CEDE0` | same | Compensation C (ECT) |
| Tip-in Disable Applied Counter Threshold A | `0x0CD165` | same | Threshold B |
| Tip-in Disable Throttle Cumulative Threshold A | `0x0CEE60` | same | Threshold B |
| Primary Open Loop Fueling (KCA Additive B Low), (KCA Additive B High), (Failsafe) | `0x0D0244`, `0x0D0404`, `0x0D05C4` | byte `0x0D299B` = 0 | (KCA Alternate Mode) and (Failsafe)(KCA Alternate Mode) |
| CL Fueling Target Compensation B (Load) | `0x0D1740` | byte `[984D]` = 0: test P0420 is off | Compensation A |
| Cranking Fuel Injector Pulse Width D, E, F | `0x0CD346`, `0x0CD366`, `0x0CD386` | byte `[90C1]` = 0 | A, B, C |
| Idle Speed Stability A | `0x0D7EE8` | byte `[65C5]` = 1: manual gearbox | Stability B |
| Idle Speed Target B | `0x0D6F74` | needs coolant of 119 C at the start (`0x0D64CC`) | Target A, C, D |
| Timing Blend RPM Limit | `0x0D2B14` | byte `[65C5]` = 1 | none |
| Map Switching Base RPM Threshold, Map Switching Cruise Switch Min Delay A | `0x0D2A8C`, `0x0D29AE` | same: for an automatic gearbox | none |
| Min Primary Base Enrichment 1 (Non-Primary OL) | `0x0CC830` | test-mode connector `[65C1]` open | none |
| Speed Limiting (Throttle) SI-DRIVE Intelligent | `0x0F8954` | byte `[5DB5]` = 0: no SI-DRIVE | Speed Limiting A and B |
| CL to OL Delay/Switch SI-DRIVE Intelligent | `0x0CBC5C` | same (read from the listing) | none |
| Low Pulse Width Fuel Injector Compensation, and its maximum RPM and maximum IPW | `0x0D39A8`, `0x0D2D28`, `0x0D2D2C` | empty window; not about injectors at all (item 36) | item 414 for small pulses |

## Read, but the result is not used

| Table | Address | Why |
|---|---|---|
| Requested Torque SI-DRIVE Sport Sharp, Intelligent; Requested Torque Limit B | `0x0F9C60`, `0x0F9EE0`, `0x0F98A0` | bytes `[5DB5]` and `[5DB8]`, both always 0, take Sport and Limit A. Keep all of them equal anyway |
| Timing Compensation Per Gear 1st to 5th, and its two Activation tables | `0x0D5394`..`0x0D5454`, `0x0D2D38`, `0x0D2D40` | multiplied by `0x0D2D48` = 0.0. **Never set that to 1: it would add 9 to 13 degrees. Only -0.12 makes the table do what the editor shows (item 524).** The tune's edit to 5th gear and to the activation limits does nothing |
| CL Delay Minimum (ECT); CL Delay Maximum (Throttle), (Vehicle Speed), (Engine Load), Engine Speed (Per Gear), (Neutral); Engine Load Counter Threshold | `0x0CC17C`, `0x0CC1D8`, `0x0CC1F4`, `0x0CC204`, `0x0CC180`, `0x0CC1A8`, `0x0CBC5A` | they only set the delay to 0, and "CL to OL Delay" is 0 already (750 in stock) |
| CL to OL Transition with Delay: (Throttle), (Base Pulse Width), both hystereses; Transition Counter Step Value (MAF) | `0x0CCD78`, `0x0CE5F8`, `0x0CC178`, `0x0CC174`, `0x0CE640` | they only run the counter that is compared with that delay |

If "CL to OL Delay" is ever set above 0 again, the last two rows come back to life.

## Works, but out of reach as set

| Table | Address | Value |
|---|---|---|
| Speed Limiting Enable / Disable (Fuel Cut) | `0x0CC520`, `0x0CC528` | 317 mph |
| Target Boost Compensation (1st Gear) | `0x0C0C0C` | its speed limit is 0, so only at standstill |

## What this list does not promise

Changing 206 of the 291 tables tried changed something in the function that reads
them. That is not proof of an effect on the engine. The numbers once called "Map Switching ..."
and "Timing Blend ..." are out of the definition file; `definition-names-checked.md` says what each does. A table missing from this page was not shown to be without effect.

Checked a second way on 2027-01-02 (item 1105): every function of the ROM was run on random states and every table byte it read was kept. Nothing
on the "never read" list was read, and no other defined table is missing from it.

Added by item 436: "Rev Limit On (2)" and "Rev Limit Off (2)" (`0x0CC508`, `0x0CC50C`; the launch patch replaced their
reader) and "MAF Compensation (IAT)" (`0x0C3BB0`; read, but every cell is 0 %). Edits of the tune itself: [tune-edits.md](tune-edits.md).
