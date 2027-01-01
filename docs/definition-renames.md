# Changes to the definition file (open-holes #14)

> **2027-01-01, second step, approved by Dean: the file for this car now stands alone, and the list is cleaned up.**
> 471 entries became 419, in 18 folders that follow the order of work. Nothing in any ROM changes.
>
> - **No more empty folders.** ECUFlash made one for every group of `32BITBASE.xml` that has no address on this car
>   ("Knock Sensor", "Misfire", "OBD-II", "Checksum Fix", "Fuel" and five "Alpha ..." ones). The file no longer includes the
>   base; what it used from there is written out in it. 402 entries read the same as before on stock, 20.19f and 20.19g.
> - **Taken out (64):** the 55 "Map Switching" / "Timing Blend" numbers (E, A7, C5), "Low Pulse Width ..." (A5, A6), three
>   second views of an address already shown (boost threshold in bar, launch speed in km/h, "Rev Limit On"), two "AF 3
>   Correction Adder" entries without an address, and "Tau Input A Rising Load Activation" (replaced, next line).
> - **G1, G2 applied:** "Load Rise Fuel, Valves Open / Shut (ECT)" `0x0CD706` / `0x0CD726` and "Load Fall Fuel 1 / 2, Valves
>   Open / Shut (ECT)" `0x0CD746`, `0x0CD766`, `0x0CD848`, `0x0CD868`. Row `0x0CD6E6` (never used) and the three numbers at `0x0CCDCC`
>   (exhaust temperature estimate) are no longer shown. Both differ from stock in the tune and do nothing (items 433, 409).
> - **"Wastegate Duty Cycle Frequency"** had a scaling that did not exist. It now reads in Hz (250000 / number): 25 in the tune.
> - **"Rev Limit (Fuel Cut)"** keeps its numbers but takes the limits of its removed twin (0 to 12000 rpm; it declared 2000).
> - **New (10):** Tip-in Timing Pull Multiplier `0x0D2C9C` and its late twin `0x0D2CA4`, Boost Cut Wait Time `0x0CBC0D`, Rear O2 Trim
>   Limits `0x0357C8`, Extra Fuel After Fuel Cut `0x0CC410`, Small Pulse Fuel Multiplier `0x0CD078`, Small Pulse Multiplier Upper
>   Limit `0x0CC400`, Shortest Injector Pulse `0x0CBE08`, Fuel Pump Assumed Injector Flow `0x0D6028`, Dash Fuel Use Assumed Injector
>   Flow `0x0C14D0`.
> - **Folder 99** holds the 48 entries that do nothing in this tune (C, and `tables-without-effect.md`).
>
> **Still open:** G3, the description texts (D), the too narrow limits (`editor-limits.md`).

> **Applied 2027-01-01, approved by Dean: A1, A2, A3, A4, B1, B2.** Each was first re-checked against ROM bytes and by
> running `0x031DB4` and `0x03606C` in the emulator. Names used: "AFC Model Dead Time (MAF x RPM)", "AFC Model Time
> Constant (MAF x RPM)", "Primary Open Loop Enrichment Ramp Step (RPM)"; the `0x0CCDA0` duplicate is removed.
> `0x0CC4A4` now shows **0.250 ms** in the tune (0.330 stock): numbers noted from the old display are four times
> too high. Loaded in ECUFlash the same day. The rest of this page is the list as it was written; what is still open is said above.

Written 2026-12-19 by a single reader. Nothing in `definitions/` was edited then. This is the list to act on.

The definition XMLs belong to ECUFlash (`CLAUDE.md`, "Do NOT edit the definition XMLs in the repo"). Every
entry below is a place where the editor shows a name, a scale or a table that the ROM code does not back up.
Each one was found by decoding the table's consumer; the decodes are the audited batch traces cited per row and
were **not** re-derived here. What was re-checked on 2026-12-19, with `scripts/defs.py` and
`scripts/desc_types.py` on stock, 20.19c and 20.19e: the definition's address, type and scaling, the table
record's bytes and scale, how many places in the image refer to the record, and whether the data differs from
stock.

New names below are **proposals**. Pick your own wording; what matters is that the old name goes.

## How to apply

On the Windows PC, repo at `C:\Users\Dean\Documents\GitHub\ae6l600l`, ECUFlash closed:

1. `.\scripts\sync_defs.ps1` — report only. Go on only if it says *in sync*.
2. Edit `definitions\AE5L600L 2013 USDM Impreza WRX MT.xml` byte-safely (the file is LF; a text-mode write on
   Windows turns all 7,709 lines into CRLF).
3. `.\scripts\sync_defs.ps1 -Push` from an elevated shell, then start ECUFlash.
4. In the repo: `python scripts/coverage_map.py`, then `.\scripts\check.ps1`.

**One trap.** The project XML binds to `32BITBASE.xml` **by table name**. The tables marked *base* below
take their type, axes, category or description from the base entry of the same name. Renaming
one in the project XML alone cuts that link, so the renamed entry must carry everything itself (type,
category, scaling, description, both axes with `elements` and `address`). Tables marked *project* exist only in
the project XML and can be renamed freely.

## A. The name is wrong — rename

| # | Shown as | Data | Kind | What the code does with it | Proposed name | Differs from stock |
|---|---|---|---|---|---|---|
| A1 | Intake Duty Correction A | `0x0CFA38` | *base*, category "Alpha Variable Valve Timing (AVCS)" | Dead time of the closed-loop fuel (logged AFC) model, in combustion events, on Mass Airflow × Engine Speed: 5..22, capped at 40 in code. Only reader: `0x031DB4`. Nothing AVCS reads it. | AFC Model Dead Time (MAF x RPM) | no, in any rev |
| A2 | Exhaust Duty Correction A | `0x0D121C` | *base*, same category | Time constant of the same model: 0.090..0.350. Only reader: `0x031DB4`. **Scaling is wrong too — see B1.** | AFC Model Time Constant (MAF x RPM) | no |
| A3 | AFL Ramp Rate (CL to OL Transition Speed) | `0x0CE5A4` | *project* | The step added to open-loop enrichment `[798C]` on each pass while it ramps up to its target; nine cells on Engine Speed. Only reader: `0x03606C`. Nothing A/F-learning reads it and nothing decays. The description text ("AFL correction decays toward zero ... CL to OL mode switch fires") is wrong as a whole. | Primary Open Loop Enrichment Ramp Step (RPM) | no |
| A4 | CL to OL Enrichment Threshold (MAF) | `0x0CCDA0` | *project*, no type, float, scaling "Air/FuelRatio" | **A duplicate with the wrong shape.** The same address is already defined correctly as "Minimum Primary Open Loop Enrichment (Throttle)" (*base*; six uint8 cells on Throttle Plate Opening Angle: 0, 0, 0, 0, 0.109, 0.109). The duplicate reads those six bytes as one float AFR. | **Delete this entry**; keep "Minimum Primary Open Loop Enrichment (Throttle)" | no |
| A5 | Low Pulse Width Fuel Injector Compensation | `0x0D39A8` | *base*, category "Alpha Low PW Injector Comp" | Not an injector table. Its axis is fed engine speed (700..4500 rpm, not 0.7..4.5 ms), its result is a byte in the ignition map-switching function `0x043470`, and the branch that reads it is dead twice over. All eight cells are raw 0, which the editor shows as "−100 %". **Populating it would not touch fuel.** | Unused table in `0x043470` (do not edit) — or hide it | no |
| A6 | Low pulse width fuel injector compensation maximum RPM / ... maximum IPW | `0x0D2D28` / `0x0D2D2C` | *base* | Both are engine-speed bounds of the dead branch in A5: lower and upper bound of a window that is empty (10000 / 10000). The second is not a pulse width; "10.0 ms" is 10000 rpm seen through `x*.001`. | as A5 | no |
| A7 | Timing Blend Minimum Ratio | `0x0D2B10` | *project*, category "Map Switching - Timing Blend" | An engine-speed limit, not a ratio (value 0.0). | Timing Blend Engine Speed Limit (rename only if you keep the category) | no |

Evidence: A1, A2 `disassembly/analysis/afc_coefficients_trace.txt`, corrections item 112. A3, A4
`ol_enrichment_trace.txt`, item 123. A5, A6 corrections item 36. A7 `rpm_679C_trace.txt`, item 133.
Record bytes re-read today: `0x0AD620` uint8, scale 0.2, one reference (`0x031F5C`); `0x0AD848` uint16, scale
2⁻¹⁴, one reference (`0x031F6C`); `0x0AD090` uint16, scale 2⁻¹⁵, one reference (`0x0362F0`); `0x0AC5D0` uint8,
scale 1/256, one reference (`0x0362AC`); `0x0AE000` one reference (`0x043558`).

**What a rename buys.** A1/A2: an edit there changes how fast logged AFC corrects, not cam timing — the
editor currently files them under AVCS. A3: this is the lever for how quickly open-loop enrichment comes in
after the CL→OL switch (the delay itself is word `0x0CBC62`, 0 in the tune). A5/A6: removes a table that looks
like a broken calibration waiting to be filled in.

## B. The displayed number is wrong — fix the scaling

| # | Table | Data | Editor shows | Code uses | Fix |
|---|---|---|---|---|---|
| B1 | Exhaust Duty Correction A (A2) | `0x0D121C`, uint16 | `(x*.003051758)-100` → −95.5 .. −82.5 "degrees" | the record's own scale 2⁻¹⁴ → **0.090 .. 0.350** | new scaling, `toexpr="x*.00006103515625"`, `frexpr="x/.00006103515625"`, uint16 |
| B2 | Minimum Tip-in Enrichment Activation | `0x0CC4A4`, float | `x*.004` → 1.00 ms in the tune (1.32 stock) | compared with the tip-in amount in units of 0.001 ms → **0.25 ms** (0.33 stock) | scaling with `x*.001` (the existing `BasePulseWidth(ms)` has that expression) |

B2 evidence: `tipin_enrichment_trace.txt`, item 121. The base table "Throttle Tip-in Enrichment B" is uint16
with record scale 4.0, so its `x*.004` display is right; the float threshold is already in those units and
must not be multiplied by 4 again. Raw value: 250.0 in 20.19c/e, 330.0 stock.

Already applied, for the record: the `storagetype` fixes at `0x0C0BCC` and `0x0D6214` (item 85, 2026-08-19).

## C. Never read on this calibration — an edit does nothing

Not renames. Worth a note in each table's description so an edit is not made there by mistake.

| # | Table(s) | Why it is not read | State in 20.19e |
|---|---|---|---|
| C1 | Primary Open Loop Fueling (KCA Additive B Low) `0x0D0244`, (KCA Additive B High) `0x0D0404` | Path selectors: cal byte `0x0D299B` = 0 and cal byte `0x0CBBF2` = 90 in every bin. The map used is "(KCA Alternate Mode)" `0x0CFD30`, or "(Failsafe)(KCA Alternate Mode)" `0x0CFEF0` while IAM is below `0x0CC16C` (0.5). Item 123. | **Both were edited in 20.19e (5 cells each, with the live map).** Harmless, and without effect. |
| C2 | Primary Open Loop Fueling (Failsafe) `0x0D05C4` | same selectors | as 20.19c |
| C3 | Throttle Tip-in Enrichment **A** `0x0CED50`; Tip-in Enrichment Disable Applied Counter Threshold **A** (ECT) `0x0CD165`; ... Throttle Cumulative Threshold **A** (ECT) `0x0CEE60`; Tip-in Enrichment Compensation **B** (ECT) `0x0CEDE0` | Byte `[844F]` selects the A set when it is 1; its only writer stores 0. The code reads the **B** base, the **B** thresholds and Compensation **C** (ECT). Item 121. | Each A table equals its B twin (and Compensation B equals C) in all three bins, so nothing differs today. Keep them equal, or edit the B / C tables. |
| C4 | Requested Torque (Accelerator Pedal) SI-DRIVE Intelligent `0x0F9EE0`, SI-DRIVE Sport Sharp `0x0F9C60` | The selector bytes `[5DB5]` / `[5DB8]` are only ever written 0: both maps are looked up and discarded; Sport `0x0F99E0` with "Requested Torque Limit A" is always used. Item 120. | The three maps are identical and Limit B equals Limit A in every bin. Keep it so. |
| C5 | Timing Blend RPM Limit `0x0D2B14` | never loaded (byte `[65C5]` is always 1). Item 133. | 6000.0, as stock |

## D. The description text is wrong

| # | Table | Text says | Code does | Evidence |
|---|---|---|---|---|
| D1 | Minimum Tip-in Enrichment Activation (Throttle) `0x0CC4A0` (*base*) | "the minimum throttle tip-in" — no interval, no signal named | the change of the throttle **plate** `[62DC]` over **two** task-9 passes must reach this value (0.85); the pedal is not read | item 121 |
| D2 | AFL Ramp Rate ... (A3, *project*) | AFL decay, "~1.68 s transition" | see A3 | item 123 |
| D3 | Overrun Fuel Cut Delay (1st / 2nd / 3rd / 4th and 5th Gear) `0x0CBCA0`..`0x0CBCB8` (*project*; text written 2026-11-21 from item 103) | "Counts the pedal must stay released before injectors cut on overrun" | the count to **tier 1, which cuts one injector channel**. All four are cut at this count + an extension (the undefined words at `0x0CBCF2`..). Editing a cell moves every tier by the same count. "About 8 ms per count" is from logs, not from the bytes. | item 113 |

## E. A whole category to distrust, not a rename list

All 48 "Map Switching - *" names are project-invented (no hit in `32BITBASE.xml`), and none of them gates the
Cruise / Non-Cruise blend (item 38: the blend ratio is `0xFFFF90A8`, decided by `0x060ECC`..`0x06114E`,
calibrated at `0x0D9AC4`..`0x0D9E26`). All of them have now been compared with the
code: `docs/definition-names-checked.md` (item 432) says what each number does. 21 of the 55 have some effect on this car.

## F. Checked and found right

"Manifold Pressure Sensor Scaling_" (`0x0D8AD8` multiplier, `0x0D8ADC` offset): the code computes
`[42FC]` = offset + multiplier × volts exactly as the description says (item 200). The **label** side is what
disagrees (`cal_baro_scale`, `baro_pressure`) — a Ghidra-label matter for open-holes #8, not a definition change.

## G. Found by the full check of the fuel tables (item 433)

| # | Shown as | Data | What it is | Proposed |
|---|---|---|---|---|
| G1 | Tau Input A Rising Load Activation | `0x0CD6E6` | Three separate coolant tables, 16 cells each, `0x0CD6E6`, `0x0CD706`, `0x0CD726`. There is no load axis: the numbers shown as Engine Load (1.4 / 3 / 8 in the tune, 2 / 4 / 8 in stock) sit at `0x0CCDCC` and are part of the exhaust temperature estimate | three tables: Load Rise Fuel (ECT) not used / tumble valves open / tumble valves shut |
| G2 | Tau Input A Falling Load Activation, A, B, C | `0x0CD746`, `0x0CD766`, `0x0CD848`, `0x0CD868` | coolant factors, not limits that switch something on | Load Fall Fuel (ECT) 1 open / 1 shut / 2 open / 2 shut |
| G3 | Min Primary Base Enrichment 1 (Non-Primary OL) | `0x0CC830` | factor on after-start fuel, only with the test-mode connector joined; shown as 0.5 where the code has 1.0 | After Start Fuel Factor, Test Mode |

## What to decide

1. A1–A4 and B1–B2 are the ones that mislead a tuning edit. A4 is a pure deletion.
2. A5/A6: rename, or drop the three entries from the project XML so the editor stops offering them.
3. C1–C5 and D1–D3: description notes only, if wanted. D3 is the project's own text and is simply out of date.
