# AE5L600L ROM Analysis

## Trace before you guess (Dean, 2026-12-28)

Applies to **any** parameter: fuel, timing, throttle, AVCS, boost, knock, a sensor. When a logged value does not match its
table, the ROM says why. "I'm not sure why" is not an answer, and neither is a list of things to try.

1. **Look it up.** [`docs/channel-index.md`](docs/channel-index.md): what makes the channel, its trace, its known limits.
   Findings newer than main are on unmerged branches; the index says how to read them.
2. **Trace what is not covered.** Decode the writer, every term, clamp and gate (tracing-rom-code skill).
3. **Replay it on logs that exist.** `scripts/analysis/explain_channel.py` first. Run the formula, or the ROM routine in
   the emulator, on logged inputs and give the hit rate. "Needs a log" often means "nobody replayed one".
4. **Answer.** Name the term that closes the gap, how much of it, and what share of rows it explains.
5. **Only then ask Dean for anything.** If it is still open, give one block, not a list of tests:
   - **Not settled:** the exact part, and how big it is.
   - **Why:** what steps 1-3 showed and where they stopped.
   - **Missing:** the one input needed (channel and address, log, bin, branch), and how to get it.
   - **What it will tell us:** what each possible reading would mean.

   Add that input to the index so it is ready next time.

A test drive is for confirming a traced answer or supplying a named missing input. It is never the first step.

## CPU architecture — read this before touching ROM code

**Renesas SH7058 = SH-2E core, big-endian.** SH-2E is the classic SH-2 integer
ISA **plus a single-precision FPU**. Not plain SH-2 (no FPU). Not SH-2A.

About 10% of all instructions in this ROM are FPU instructions (~27,000 sites).
A decoder without FPU support does not error out — it **silently stops**. That
failure mode has already cost this project real time, so:

- **Ghidra language: `SuperH:BE:32:SH-2A`** (the only FPU-capable SuperH language
  in Ghidra 12). Never `SH-2` — it has zero FPU support.
- **`SH-2E` is the CORE. `SH-2A` is the GHIDRA LANGUAGE. There is no `SH-2E`
  language in Ghidra** — this doc says "SH-2E" everywhere and the collision has
  already sent someone looking for a language that does not exist. Verified
  against Ghidra 12.0.2: SuperH ships exactly three ids (`SH-1`, `SH-2`,
  `SH-2A`) and only `sh-2a.slaspec` sets `@define FPU "1"`, which is what
  `superh.sinc` gates the FPU block on. The id has a **hyphen** — filtering the
  import dialog for `sh2a` matches nothing; use `superh` or `sh-2a`.
- SH-2A is a **superset** of SH-2E, so Ghidra decodes instructions this chip
  cannot execute. That is the deliberate trade for having an FPU at all, and it
  is why the "instructions the SH7058 cannot execute" list below matters.
- **Canonical decoder: `scripts/sh2e_disasm.py`.** The ~27 older per-script
  decoders in `scripts/disasm/` are independent copies; usable, not authoritative.
- Full detail and evidence: **[`docs/architecture.md`](docs/architecture.md)**.

### Instructions the SH7058 cannot execute

`FSQRT`, `FSCHG`, `FRCHG`, any double-precision op, `MOVI20`, `MOVU`, any SH-2A
32-bit instruction.

If one appears in a listing, **you are decoding data as code**. That is a region
boundary error, not a discovery. Do not build an explanation on top of it.

## Rules for answering questions about ROM code

These exist because confident-but-wrong answers have been produced here before.

1. **Verify against ROM bytes.** The Ghidra export XML and the `analysis/*.txt`
   files are *derived products*. `disassembly/maps/disassembly.txt` is **not a
   disassembly at all** despite its name — it is a Ghidra statistics summary
   from a 2026-03-08 FPU-blind export, with zero instruction lines in it. Decode
   the actual bytes with `scripts/sh2e_disasm.py` before making a claim about
   control flow, function boundaries, or semantics. To check a whole file:

   ```
   python scripts/verify_disasm_v2.py disassembly/analysis/<file>.txt
   ```

   Both gates at once (Windows PowerShell 5.1 has no `&&`, so use the wrapper):

   ```
   .\scripts\check.ps1
   ```

   Current baseline: **99.99% of 352,043 lines match; 0 known errors**
   (`scripts/check.sh`, 2026-12-30). The 29 remaining
   mismatches are 28 deliberate symbolic labels plus one self-correcting
   reasoning passage — that count has not moved as the corpus grew.
   Keep it that way — re-run the verifier after editing any analysis file.
   Do **not** use `scripts/verify_disassembly.py` — it is deprecated and was
   structurally blind to every bug class actually present here.
2. **A short function is suspicious.** If a function "ends" and the next word
   starts with `0xF`, that is FPU truncation from the old SH-2 import, not a
   short function.
3. **"This region is data / unanalyzable" is suspect** when it traces back to the
   old Ghidra view. That conclusion was frequently a failed FPU decode.
4. **Don't trust a derived file's header.** `disassembly.txt` stated the RAM range
   as `0xFFFF8000-0xFFFFFFFF (32KB)` for months. It is actually
   `0xFFFF0000-0xFFFFBFFF (48KB)` — and the wrong version excludes the RAM
   addresses this project reasons about (`FFFF6624` RPM, `FFFF6350` ECT, `FFFF63F8` load).
   (Not all of them are what the logger reads: logged "ECT" is SSM id `0x008`,
   whose getter `0x05D204` packs `f32[0xFFFF4144]`, not `0xFFFF6350` — item 107.)
5. **Check for stale shadow copies — but check which copy is actually right.**
   `~/ghidra_scripts/ImportAE5L600L.java` shadowed the repo copy (Ghidra's default
   script path wins over `-scriptPath`). It was assumed stale and overwritten from
   the repo — but it was **correct** about `FFFF65FC` (vehicle speed) and
   `FFFF63F8` (engine load), and the repo copy was wrong on both. "Differs from
   the repo" is not "wrong". See `docs/corrections.md` items 6 and 9.
6. **State your evidence.** Cite `file:line` for derived claims and
   `address: bytes -> mnemonic` for binary claims. If you did not verify it,
   say so rather than presenting it as established.
7. **A LABEL IS NOT EVIDENCE. Check its tag before building on it.**
   Every Ghidra label's comment now opens with its evidence class, stamped by
   `scripts/mapping/label_provenance.py`:

   | tag | meaning | what you may do |
   |---|---|---|
   | `[DECODED]` | a function entry whose **body** is ≥90% present, instruction by instruction, in verifier-checked files that **analyse** it — a `*_raw.txt` listing dump does not count (`function_census.json` `analysed_pct`). Added 2026-11-27, items 107-108 | reason from the contract in the comment; the name may still be a summary |
   | `[TRACED]` | the address string **occurs** in a verifier-checked file under `disassembly/analysis/` — a call-site *mention* qualifies; it does **not** mean the body was decoded | reason from it, but see below |
   | `[CITED]` | mentioned in `corrections.md`, no byte-level check | treat as a lead |
   | `[UNVERIFIED]` | **the name is the only artefact** | a hypothesis. Never a premise. |

   **About 1,650 labels are still `[UNVERIFIED]` and about 4,300 are `[DECODED]`** (2026-12-30).
   In the listing they look exactly like the rest.

   **`[TRACED]` on a function label is weaker than it reads** (corrections item
   105): a mention is enough for it. Check `traced_pct` for the entry in
   `disassembly/maps/function_census.json` before leaning on one. Batch 1
   (item 107) decoded those helpers and retired **60 contradicted names** —
   e.g. `0x0BDBCC` "desc_read_float_safe" is a guarded-record WRITE,
   `0x0BE800` "float_clamp_with_step" is a hysteresis comparator. Labels that a
   trace settled now carry `[DECODED]` (managed block at the end of
   `ImportAE5L600L.java`, from `disassembly/maps/decoded_labels.json`).

   Even a decoded body means the *address was decoded*, not that the *name is right*
   — the same distinction as `VERIFIED-BOTH` on the table side.

   > **Three for three.** Every time this project has inferred an identity from a
   > project-assigned label, it has been wrong: the wall-wetting reading from
   > `transient_state_flag` proximity (item 88); `0xAB03C` from
   > `manifold_pressure_map` proximity (item 94); the enrichment reading from
   > `ol_enrichment_accum` (item 95). Every time it has decoded structure from
   > bytes, that has held. **Decode the consumer. Do not reason from the name.**

8. **Check operands, not just mnemonics.** The known errors in this repo are
   almost all operand-level: wrong displacement field width, wrong register
   field, missing `& ~3` on PC-relative targets, inverted `fmov.s` direction.
   A mnemonic-only comparison passes all of them.

### Open work

**[`docs/analysis-plan.md`](docs/analysis-plan.md)** is the game plan — measured
hit rates, the triage-before-decode sequence, and the standing rules that each
cost something to learn. Read it before starting a new line of analysis.
**Part 1 (2026-11-27) is the function programme.** Its table of rows and `docs/corrections.md` (items 106 on) say what is done:
by 2027-01-02 97.0 % of the code is analysed. Left undescribed on purpose: the anti-theft and access-lock code.
**[`docs/findings-for-the-tune.md`](docs/findings-for-the-tune.md) is the one-page result.** Read it before a tune question.

**[`docs/open-holes.md`](docs/open-holes.md)** holds the open points that need
the owner or the car. Its item 7, the 947 tables without a definition: those the tuned code reads now have a measured
input and target cell (`docs/undefined-tables.md`, items 369 and 370).

> **Join on the DATA pointer only.** Definitions point at data, never at
> descriptor records. Counting a table as named because its *axis* is claimed
> undercounts by 161 — and throws away the best signal in the programme: 158
> unnamed tables share an axis with a named one, so their axis identity is free. Read it before
picking up anything, and update it when you close one.

> **Item 4's stated next move was wrong for a year-old reason worth carrying:**
> it read `r9` in the knock detector as a stack frame. `r9` is the literal
> `0xFFFF8158` (pool `0x0439BC`), so every `[r9-NN]` is a RAM address, and the
> "consumer" it named never touched the value. Before chasing a frame slot,
> check whether the base register is loaded from a literal pool — item 82.

### Ghidra labels are ADDITIVE — deleting a call does not unlabel anything

`ImportAE5L600L.java` labels with `createLabel(addr, name, true)`, which **adds**
a label and makes it primary. It never removes one, and Ghidra allows several
labels per address. Removing a `labelComment` call stops the name being
re-applied; it does **not** remove it from a program already imported. The stale
name survives as a secondary symbol, still searchable and still in the Symbol
Tree.

**After any label retirement, run `disassembly/ghidra/RetireStaleLabels.java`
first, then re-run the import.** The script prints how many names it removes; the
block of the function programme is written by `sync_decoded_labels.py`. It is idempotent and touches only those exact
(address, name) pairs.

> **Ghidra runs the copies in `~/ghidra_scripts`, not the repo's.** Copy both scripts
> there, then touch them: PowerShell `cp` keeps the old modified time and Ghidra will
> silently run its stale compiled class. Trust the printed counts, not "Finished!" -- and labels are per program, four in the project.

> **Editing the import script: match on the PARSED address, not the literal
> text.** The same address appears as `0xAD090`, `0x0AD090L`, `0x000AD090` and
> `0x00E5ECL`. Text-keyed regex edits have silently missed labels four times
> (item 93).

### Corrections history

**[`docs/corrections.md`](docs/corrections.md)** records every verified error and
its status. Two worth carrying in your head:

- **`0xBE960` is `float_MAX`; `0xBE970` is `float_MIN`.** Swept and fixed
  2026-07-26. They were swapped consistently across ~25 files because a 2026-04
  "correction" reversed the `FCMP/GT` operand order and went the wrong way. If
  you see a claim that BE960 is min, it predates the fix.
- **Operand-level errors are the failure mode here**, not mnemonics. 415 were
  found and fixed on 2026-07-26 — including a knock call graph that was wrong at
  95 sites because every `jsr` decoded as `jsr @r0`.
- **Four core RAM identities were wrong and are now fixed** (item 9):
  `FFFF63F8` = **engine load** (was `iat_current`), `FFFF65FC` = **vehicle speed
  km/h** (was `engine_load_current`), `FFFF620C` = **manifold pressure** (was
  `airflow_maf_current`), `FFFF61CC` = **diag status bytes** (was `vehicle_speed`).
  Settled by tracing each RAM variable to the lookup axis it feeds and reading
  the axis name out of the definition XMLs.
- **A further 17 RAM identities corrected** (items 10-26), including two straight
  swaps: `FFFF4130` is **battery voltage** (was `atm_pressure_baro`) while
  `FFFF6C48` — labelled `battery_voltage` — is a **byte status code**.
  **IAT is `FFFF6364`** (was `ect_startup`); the earlier item-9 claim that IAT
  was `FFFF69F0` is **RETRACTED** — `FFFF69F0` reaches zero named axes.
  Several "sensors" are diagnostic plumbing read only as bytes: `FFFF67EC` is a
  uint16 count of task-9 passes since cranking ended (item 114: `0x023A94` zeroes it while
  the crank/stall flag `[726C]` is 1; item 15's "DTC counter" was wrong), `FFFF65C0` the
  neutral switch (item 216). Real throttle is
  `FFFF62DC` (plate) and `FFFF64D8` (**pedal**, not throttle_raw).
- **The FFB transient term `0xFFFF7B8C` tops out at +0.047, not its +0.09998 clamp** (item
  109). The 2026-08-19 "FFB 10.2 = this term pinned at its clamp" answer is retracted; the
  rest of the transient excess comes from another addend (open-holes #12). A clamp is a
  ceiling, not a value — bound the inputs before explaining a measurement with one.
- **`0xFFFF77BC`/`0xFFFF77C8` are the closed-loop lambda target** (item 108), not "AFC
  output"; `0xFFFF653C` is the atmospheric-compensated front-O2 lambda, not a sensor
  voltage. Hole #9's zeroed trim adds to that target (positive = leaner), but only when
  `0x033460` is not on its SPECIAL exit — which is cold-start-only (secondary-air
  DTCs, coolant-at-start window; settled in item 238: 20 s at most after a cold start, never warm).
- **Logged AFC (`0xFFFF76D4`) is a live closed-loop integrator** (item 111). Its error
  is 1/target − 1/front-O2 lambda, and its gains are recomputed every call from a plant model.
  **"Intake Duty Correction A" (`0xCFA38`) and "Exhaust Duty Correction A" (`0xD121C`) are
  that model's dead time and time constant on MAF × RPM, not AVCS tables** (item 112):
  their only consumer is `0x031DB4`. Both were `VERIFIED-BOTH` — the flag never covered the name. Renamed in the
  definition 2027-01-01: "AFC Model Dead Time (MAF x RPM)" and "AFC Model Time Constant (MAF x RPM)" (open-holes #14).
- **The overrun retard arm fires at the cut exit, not through the cut** (item 113,
  correcting 103 and 79), and the "Overrun Fuel Cut Delay" cells set the count to tier
  1, which cuts one channel. The full cut is at cell + ext2.
- **The injector pulse is decoded to the register** (item 115): u16 `0xFFFFF640 + 2j` =
  min((trunc(4·PW) + "Injector Latency_") >> 4, 0xFFFF), PW = clamp(per-cylinder FFB ·
  (AFC + AFL + `[7AE4]`, always 0, item 232) · load · "Injector Flow Scaling" · "Per Injector Pulse Width
  Compensation" · low-pulse factor, 300, 262136), then an after-start floor. The real
  low-pulse multiplier is "Small Pulse Fuel Multiplier", record `0x0AC760` (up to +26.6 % below 4000 rpm and 0.6 ms, item 414) — "Low Pulse Width Fuel Injector
  Compensation" is not it (item 36). `[7D80]`'s four cut channels are the injectors.
- **AFL learns from W0, the 1/64 lag of logged AFC** (item 116): four cells at `0xFFFF316C`..
  selected by "A/F Learning #1 Airflow Ranges" (6/23/40 g/s in 20.19c), ±0.001 per 16- or
  40-pass vote window, ±0.25; logged AFL is a smoothed copy of the current cell. The
  breakpoints choose which cell a decision lands in, not where its samples came from.
- **RAM `0xFFFF4000`..`BF9F` is zeroed by DMA on every reset; `0xFFFF2000`..`3FFF` is kept**
  (item 117), and `0xFFFF0000`..`0008` is a boot watchdog, not standby registers. Every
  latch named in items 111-114 starts at 0 at every kernel start.
- **The 20.19c MAF limit of 475 g/s clips nothing**: "MAF Sensor Scaling" ends at 440.6 g/s
  (item 114). Extend the MAF curve to move the airflow ceiling.
- **Tip-in enrichment is extra injector time added in the driver, outside FFB and the pulse
  formula** (item 121): trigger = throttle PLATE change over two task-9 passes ≥ 0.85, amount =
  "Throttle Tip-in Enrichment **B**" × RPM × boost-error × "Compensation **C** (ECT)"; the A tables
  are never read. **No pulse while byte `0xFFFF6254` != 0, forced to 1 in
  the first passes of a start.** The logs show it does clear in driving (item 226, inferred from 202 lifts), so it does
  not block tip-in (open-holes #15).
- **Clutch-lift timing pull** (item 226): clutch in, pedal closed, rpm rising: 7-20 degrees off for about 0.9 s, by manifold
  pressure. Timing near 0-5 right after a quick lift is this, not knock.
- **The 20° coasting plateau is "Base Timing Idle Minimum"** (item 122), applied while the
  accelerator-released flag `0xFFFF85D7` is set and speed ≥ `0xD2ADC` (8.05 km/h in the tune). FBKC
  takes no knock steps during that blend and for ~64 calls after the pedal goes back down.
- **Requested torque = min("Requested Torque Limit A", SI-DRIVE *Sport* map)** (item 120): the
  SI-DRIVE selector bytes are only ever written 0, so the Intelligent and Sport Sharp maps are
  computed and discarded. Keep the three maps identical and Limit B equal to Limit A.
- **`0xFFFF895C` is the idle speed target, and the overrun resume threshold is that table PLUS it**
  (item 120): 1000 + 800 = 1800 rpm warm in 20.19c to g, 300 + 700 in stock.
- **OL enrichment `0xFFFF798C` never exceeds its map** (item 123); "Primary Open Loop Fueling (KCA
  Additive B Low/High)" and "(Failsafe)" are never read; the CL→OL delay is 0 in the tune; and the
  definition "AFL Ramp Rate (CL to OL Transition Speed)" is really the OL enrichment ramp step
  (renamed "Primary Open Loop Enrichment Ramp Step (RPM)" 2027-01-01).
- **A scan-tool "clear codes" (service 0x04) resets AFL, IAM and the FLKC grid at the next start**
  (item 124). `0xFFFF65F6` (copy of `0xFFFF415C`) means "engine stopped", not closed loop.
- **Boost control is decoded** (item 126): duty `0xFFFF5C98` = clamp(initial × comps + P + I, 0, limit), limit
  capped by "Max Wastegate Duty Limit Post-Compensation" (**80 in 20.19c to g — Max Wastegate Duty cells above 80 act
  as 80**). Turbo Dynamics is off below a 12-psi target-minus-atmosphere, with a hold band to 13. **The boost-limit
  fuel cut also zeroes duty, P and I** (through DTC record 57 and `[971A]`), **but in 20.19c/e/f it cannot come above about
  2300 rpm at 13.7 psi outside or more: P0108 (36.48 psi absolute for 0.58 s) is set first and holds its counter at 0; duty goes to 0 then too
  (items 358, 418). Under that rpm, or at 13.3 psi outside and less, the cut still works (note in item 418).** "Boost disable during fuel cut" is dead
  (12,800 rpm). Both fault disables are live on a running car; the duty monitor (P0245 / P0246) acts on `[97F9]`, a
  fault code from an external driver chip read over a serial link every 128 ticks (item 141).
- **Logged timing = base + coolant + IAT term + "Knock Correction Advance Max" × IAM (+ FBKC, FLKC)** (item 128):
  in 20.19c the knock-advance term adds 5.27° from load 1.2 (7.38° in the top columns). **Its Cruise and Non-Cruise
  records hold the same data on different RPM axes, so `[90A8]` moves timing by up to 0.79°** although the base maps
  are equal (20.19e, f and g: same axis, so no step; item 1108). Per-gear timing is dead (multiplier 0.0). Edit Primary base timing and its "Reference (AVCS related)"
  twin together (item 127).
  The timing-vs-reference monitor's 157-call latch `[6BEC]` only sets DTC **P050B** (record 141, enabled in all bins;
  item 144) — no timing, fuel or throttle reader — and it runs only standing still with `[7FBC]` ≥ 6.0.
- **AVCS intake target** = blended Cruise/Non-Cruise cam map, no rate limit, parked at 9.36 % duty until coolant ≥ 60,
  the base angle learned and target > 3° or rpm ≥ 3000 (item 127).
- **A cam-map edit is limited by how well the cam follows, not by the cell value** (item 140): about 8 s or more at 2.6 to 4.6°
  short of target (rpm-dependent) drops the cam for 1.5 s with no code; a 16.93° average error over 20 s sets P0011 / P0021,
  behind or ahead. Log hold duty `0xFFFF9288` (ceiling 52.8) and duty `0xFFFF91C4` (trips above 56).
- **Final throttle target = pedal table + idle-air plate, no delay** (item 130). Off idle the adder's floor is "Idle
  Airflow Min Target Decel Adder (RPM x ECT)" (not stock in 20.19c) — the lever for extra throttle at light pedal.
  Of the idle-air SUM terms, `[8A14]` (learned, ±1.6) and `[8B30]` (±1.25) are constants off idle and `[8B5C]` is a
  pull-away term; only `[8AFC]` (≤ 1.90 warm, from `[7FBC]` + `[8000]`) can move while driving (item 142).
- **The maps read engine speed `[679C]`, not logged RPM** (item 133): equal at WOT/above 4500 rpm, trails in part-load
  mode-1 acceleration. "Timing Blend Minimum Ratio" is a speed limit; "Timing Blend RPM Limit" is never loaded.
  The ECU broadcasts five CAN frames (item 146): 0x410/0x411/0x412/0x601 every 10th task-7 call, 0x600 every 50th.
  0x411 carries the hold/cruise bytes `[5FCA]` `[6155]` `[5FCD]`; 0x601 atmospheric and manifold pressure and IAM;
  0x600 a fuel-flow term (injector time × rpm), coolant + 40 and a counter. Whether anything reads the buffers back was not searched.
- **The knock task's `[8214]` / `[8204]` / `[8208]` / `[8200]` are a switched-off knock-advance probe** (item 147): byte
  `0x0D299B` = 0, every step 0.0, both tables empty — 0.0 on every pass. Filling `0xAE664` alone does nothing (corrects item 137).
- **The knock baseline follows the signal at 2 % per firing in steady rpm, 6 % with rpm changing** (item 148); the spread
  moves 0.05 count per firing (32 counts = a doubling of raw signal), floored 8..13 by rpm, so threshold A sits 1.8x..3.5x
  above a cylinder's tracked level. The offset step has a FLOOR of 1 count (`knock_threshold_trace.txt` read min).
- **No warm fuel term moves with intake air temperature in `0x02E000`–`0x03C000`** (item 149): flat tables and thresholds
  (AFL learns only below 70 °C intake air); the IAT / coolant soak term `0x037ABA` → `[7AB8]` has weights 0 and a zero table. The one
  IAT-proportional value found is `[68F4]`: the air pump model, not fuel (item 155).
- **`[7278]` (0x02F2D8) is a constant 180 in the injector-channel angle `[7280]`, not fuel** (item 150): two equal tables
  `0x0AD508` / `0x0AD4EC` blended by `[90A8]`; cam maps and the cruise weight cannot move it.
- **The Cruise maps are chosen by one condition, `0x060ECC`, held 2.0 s** (item 151): torque `[85E4]` below SET(rpm) (0 from
  3200 rpm) and above CLEAR(rpm) exits (0 from 3600), MAF 45/50 g/s, 3.0 s re-entry lockout, 1.0 s ramp of `[90A8]` (0 = Cruise).
  One more gate, far from ordinary driving: under 6.25 intake-valve moves per km (item 317).
  The maps start on Cruise at every power-on. `[85E4]` is logged RQTQ (item 219): at 3000 rpm cruise ends at 10.9 % pedal, and in
  the logs the Cruise maps run 10-15 % of the time at 70-80 mph and never above 80. The big table pairs are identical in 20.19c to g.
- **Idle cylinder balance** (item 225): under 850 rpm warm, each cylinder learns its own timing trim (up to 3.5 degrees, `[320C + 8j]`) and,
  under 900, fuel trim (up to 3 %, `[31BC + 8j]`). Logging those eight cells at idle is a free cylinder health check.
- **Tip-in timing pull** (item 224): for 0.7 s after the pedal leaves closed, each quick rpm rise takes 12 to 30 degrees out (`[805C]`, by gear).
  "Tip-in Timing Pull Multiplier" scales it (0.5 in 20.19g). In logs: a one-to-three-row timing drop with FBKC 0. It is not knock.
- **A parked rev limit by time** (item 223): stopped, pedal down, warm, all injectors are cut after 30 s at 5600 rpm, 70 s at 4000 or 300 s
  at 2600 (`[7CD5]`). It sees the real rpm, so it also ends a two-step hold of over 70 s.
- **"Cruise" maps = tumble valves (TGV) closed, "Non-Cruise" = open** (item 222): the cruise flag `[90BE]` also drives the valve motor, and
  a valve fault does not stop the map switch. The valves also pick the transient-fuel tables (items 247, 433). Whether the car still has the valves is not recorded; log `0xFFFF6458` / `0xFFFF645C`.
- **Another control unit can cap the torque request** (item 221): received frame 0x501 bit 0 with a target in byte 3 × 1.6 caps logged
  RQTQ below the pedal map (`[5FB5]`, `[8C58]`). This request can never cut cylinders: byte `[5DE0]` is always 1 (items 270, 1104). The start bits of frames 0x514 / 0x620 can (`[7D48]`), but only when they come within 2 s of key-on (item 1124). Log `0xFFFF5FB5` before
  blaming a map for an RQTQ drop at steady pedal.
- **After every fuel cut the ECU holds closed loop off and adds 15 % fuel** (item 220): counter `[7464]`, up to 144 firings (about 0.95 s
  with the throttle open), term `[7BCC]` = 0.15, 0.07 in 20.19g (`0x0CC410`..`0x0CC41C`) until the rear sensor goes rich. A logged FFB of 12.67 just
  after a cut is this, not a lean-out or tip-in. The full closed-loop condition list is in that item.
- **`[77D8]` HAS a writer** (item 152, correcting item 83): `0x033A22` sets −0.06 into the closed-loop target after a lean
  episode (lagged front lambda > 1.18) while `[43FC]` < 0.25, for up to 15 s (140 s after a fuel cut of over 5 s, item 932; the next short lift cuts that to 42 s, item 1732), ECT ≥ 70. `[7868]` is "engine stopped", `[7830]` ECT.
  `[7912]` is written every pass by `0x034F94` through table `0x063A88` (item 158): the rear-O2 trim enable, 1 in warm closed loop
  once `[63A4]` (rear O2 ≥ 0.45 for 32 passes) has latched and 400..4,250 g of air have passed since start. No gate is pinned off,
  so the step is live for the rest of the drive after the first such pass — log `0xFFFF77D8` and `0xFFFF7912` around a fuel cut.
- **`[5FC0]` is the gear** (item 153): 1..5 (6 = none) from km/h per 1000 rpm `[680C]` against "Gear Determination
  Thresholds", the same as `[6810]`. The hold controller's main / set / resume / cancel bytes are debounced bits of u16 `[4484]`,
  u16 `[447C]` and byte `[4482]`: brake, main, clutch, neutral are port D pins, the stop light an external chip's register 25, and
  the stalk buttons one resistor ladder on A/D channel 27 `[405A]` (item 217). None comes from CAN.
- **`0xFFFF65A8`..`65E5` are the car's switches** (item 216, one writer `0x022760`): `[65C0]` = 1 in **neutral**, `[65D0]` = 1 with the
  **clutch** pressed (clears after 7 passes), `[65BE]` stop light, `[5FC4]` brake, `[65C1]` test-mode connector, `[65C6]`..`[65C9]`
  lights / blower / defogger / wiper from received frames `0x514` / `0x620`, `[65C5]` = 1 = manual. Neutral has a second source (the
  Neutral idle-timing records); the other names come from a public scan-tool table — log `0xFFFF65C0` and `0xFFFF65D0` once to confirm.
- **The idle-air SUM term `[8B60]` is an anti-stall bump** (item 154): 0 .. 3.0, only at ≤ 4 km/h with the pedal released and
  rpm 100 below the idle target; 0 within 8 passes once the car moves. `0x0549FA` / `0x0549D4` are not boost code.
- **The "EGR" region `0x075xxx`–`0x078xxx` is the misfire monitor** and the DTC set/clear labels `0x09ED90`/`0x09EDEC`
  were swapped (item 131). `0x018DC0`..`0x01BA34` is cruise control (items 132, 145, 272, 332), not ADC code.
  The hold controller's torque floor engages only on a set / resume edge (`[5FCB]` / `[5FCC]`) while the permit
  `[6165]` holds (main byte `[5FCA]`, 32 ≤ S < 255, `[5FC0]` 2..6, rpm < 6600, no cancel byte) and ramps up from 0;
  item 145. Why cruise dropped out or refused: byte `0xFFFF20DA` (item 287).
  The misfire monitor's 400-pass count `[9FA8]` does nothing outside it: all five readers test only `< 65535` (item 143); the signals
  `0x0764EE` writes are differences of successive crank-window values (±3999 = off if those are rpm; log `[4330]`).
  The tip-in override ends by itself early in each run (item 129) — open-holes #15 is now only a log.
- **The IAT factor `[68F4]` is the secondary-air pump model's air-density term** (item 155), not a fuel term: it reaches fuel only as
  pump air flow `[68D8]` added to MAF, 0.0 unless the secondary-air sequencer `[8E7E]` runs (cold start). No warm fuel term scales with
  IAT (items 149, 155). `[4108]` is a pressure in mmHg (scan-tool id 0x108), not throttle position.
- **One knock count is ×2^(1/32) of one A/D read per cylinder, gated 20° after the arm-step edge for 35..50°** (item 156).
  `0x043B7C` auto-ranges each cylinder's gain from its own threshold headroom (`[81D0+c]` g, `[81B6+c]` 55 in range 2), with
  no hysteresis, and the detector undoes it as 32 × g. No ROM path adds signal, so a false flag needs a chip gain-step
  error at a switch or real noise in the window. Log `0xFFFF81D0`..`81D3` and `0xFFFF81B6`..`81B9` with `0xFFFF81BA`.
- **The rest of the knock task is dead as shipped** (item 157): the probe mode `[822D]` (`0x044E04`) is 0 on every call because
  `0x0D299B` = 0, and only 0 or 95 even with it set (`0x0D299D` = 0). `[8226]` `[8238]` `[821C]` `[8218]` `[8254]` reach only
  mode-10 or `0x0D299B` paths; none moves FBKC, `[8234]` or timing.
- **`0xFFFF7A44` HAS a writer** (`0x0371E6`, through a pointer argument; item 120) — item 114 said
  it had none. **A writer search that finds nothing is a lower bound; never conclude a cell is
  constant from it.**
- **`0x04AA58` and `0x04A94C` are crank-synchronous tasks** (one step per 30° of crank), `0x04907C`
  runs every 8 timer ticks, `0x049CF0` every 32, `0x04A03E` every 64 (item 120). **One tick is 1.000 ms** (peripheral
  clock 20 MHz, item 218), so pass counts are times.
- **`0xFFFF7FBC` is the cold-start retard, and it is real on the car** (item 464): up to 20 degrees within 7 to 12 s of a start, held until
  the grams of air since the start `[63D4]` pass table `0x0AAF5C` at the START coolant `[6354]` (23 to 61 s in the logs), then gone in 20 to 25 s. None above
  70 C. Logged timing of 0 to 4 degrees there is not knock. Whether 20.19c's window B (`0xD29C4` = 438) ever acts is still open.
- **The cruise/non-cruise blend ratio is `0xFFFF90A8`, not `0xFFFF7F60`**
  (item 38). The decision is the `0x60ECC`–`0x6114E` chain calibrated at
  `0xD9AC4`–`0xD9E26`, **not** tasks 50/32/31/33 and **not** the `0xD29AC` /
  `0xD2A08` constants. None of the 55 `Map Switching *` / `Timing Blend *`
  numbers (taken out of the definition 2027-01-01) gates cruise; what each does is in `docs/definition-names-checked.md` (item 432).

## Definitions are primary ground truth — and check the flag before trusting an area

### The definition XMLs outrank the disassembly layer on identity and units

**Since 2027-01-01 this car's file stands alone:**

- `definitions/AE5L600L 2013 USDM Impreza WRX MT.xml` — everything for *this* ROM:
  address, category, `<description>`, **axis names**, scalings. It has no
  `<include>`, so nothing comes from `32BITBASE`. Do not put the include back: every
  base name without an address here shows up in ECUFlash as an empty folder.
- `definitions/32BITBASE.xml` — abstract, for every Subaru 32-bit ROM, no addresses.
  Kept as reference for names this ROM does not use. **Never delete from it:** about
  327 other ROM files in ECUFlash's folder include a base of that name.
- Folders in ECUFlash follow the order of the tables in the file. Put a new table
  next to the others of its folder. Folder `99 No Effect In This Tune` is the list of
  `docs/tables-without-effect.md`. What was renamed or taken out: `docs/definition-renames.md`.
- Older revisions of the file (git history) do include the base, which then binds
  **by table name**; `defs.py` reads both kinds.

Do not parse them by hand. **`scripts/defs.py` is the canonical loader** and
already resolves inheritance, scalings and geometry:

```python
import sys; sys.path.insert(0, "scripts")
import defs
d = defs.load()
t = d.get("Target Boost_"); t.read(rom)        # DISPLAY values, toexpr applied
```

Always resolve `toexpr`: **92 of the 126 referenced scalings store something other
than what they display.** `LCSPEED(MPH)` is `x*.621`, so the raw value is km/h;
`CoolantTemp(DegreesF)` is `(x*1.8)+32`, so the raw ECT axis is Celsius.

The axis names are the single most under-used asset in the repo. They are what
lets a RAM address be tied to a physical quantity **mechanically**: descriptor
axis pointer → definition axis name → the RAM variable traced feeding it. That
method is what identified `0xFFFF63F8`, and it would have prevented corrections
#6 and #8 from ever being applied backwards.

### Do NOT edit the definition XMLs in the repo

ECUFlash owns these files. Its definition directory is recorded in
`HKCU:\Software\OpenECU\EcuFlash\files` → *metadata directory* (currently
under `Program Files`), and it **rewrites the whole project XML on save**. A
repo-side edit is therefore lost the next time ECUFlash saves, and the two
copies diverge silently while each looks correct on its own — the same failure
class as every correction in `docs/corrections.md`.

- `.\scripts\sync_defs.ps1` on its own reports divergence and changes nothing.
  **Run it first, every time.**
- **The repo→editor path is verified** (2026-08-19, corrections item 85) and is
  the right one for anything the UI cannot express, e.g. a `storagetype`. Only
  when the report says *in sync* and **ECUFlash is not running**: edit the repo
  XML, then `.\scripts\sync_defs.ps1 -Push` **from an elevated shell** (it writes
  into `Program Files`), then restart ECUFlash so it reloads.
- Edit the XMLs **byte-safely** — they are LF. A text-mode Python write on
  Windows rewrites all 7,709 lines to CRLF and buries the real change.
- The older "repo is ~37 tables ahead, a blind `-Pull` deletes them" warning was
  **stale and is removed**; the copies were SHA256-identical on 2026-08-19.
  Re-check with the report rather than trusting either claim.
- Analysis tooling reads the **repo** copy via `scripts/defs.py`.

### Check the flag before building on an area

Every addressed table, every addressed axis, every descriptor-backed calibration
block and every RAM variable carries exactly one flag in
**[`docs/verification-status.md`](docs/verification-status.md)** (human) and
`docs/verification-status.json` (machine, one record per entity, look up by
`entities[].address`).

| Flag | What you may do with it |
|---|---|
| `VERIFIED-BOTH` | Reason from it, including about **identity**. Definition and re-derived ROM-code evidence agree. |
| `VERIFIED-BYTES` | Reason about **contents only, never meaning**. Nothing corroborates the identity; a `0xC0BCC`-class error would not have been caught. |
| `BOUNDS-SUSPECT` | The value is right, the editor's declared min/max is not. Never conclude a value is out of spec because a tool clamped it. |
| `CONFLICT` | **Stop.** Two independent sides disagree. Settle it from ROM bytes, record it in `docs/corrections.md`, then continue. |
| `DEFS-ONLY` / `DISASM-ONLY` / `UNMAPPED` | No cross-check exists. Say so in whatever you write (rule 6 above). |

Current state, regenerated 2026-11-27 (4,727 entities): **367 VERIFIED-BOTH,
266 VERIFIED-BYTES, 0 CONFLICT, 52 BOUNDS-SUSPECT, 6 DEFS-ONLY, 958
DISASM-ONLY, 3,078 UNMAPPED**, and **79.7% of data-classified ROM bytes are
claimed by neither side.** (The fixed-type cell widths of item 106 moved four
tables to VERIFIED-BOTH and released ~1,100 over-claimed bytes.) Only ~13% is verified at all. Most of this ROM is
not verified. Treat an unflagged or `UNMAPPED` area as unknown, not as safe.

**Both CONFLICTs are now 0** — `0xC0BCC` and `0xD6214` were definition-XML
storagetype errors where the ROM code was right, fixed in the XMLs and pushed to
ECUFlash on 2026-08-19 (`docs/corrections.md` item 85). `0xC0BCC` now reads
**1.70**, not the 1.00 the editor used to display, so any older reasoning that
used "boost disable during fuel cut = 1.00 load" used a wrong number.

> The 3,078 `UNMAPPED` entities are **all RAM addresses**, not tables. Do not
> quote that figure as the table gap — for tables the number is 947 of 1,094
> descriptors (item 87).

> A flag of `VERIFIED-BOTH` covers the *definition vs. ROM-code* cross-check.
> It does **not** mean the table's NAME is right. `0xD39A8` was a well-formed
> entity whose name, axis units and data scaling were all wrong for this ROM —
> caught only by decoding its single consumer. See `docs/corrections.md` item 36.

### Regenerate it — never hand-edit it

```
python scripts/coverage_map.py            # rewrites both files from scratch
python scripts/coverage_map.py --check    # exits 1 if the on-disk copy is stale
```

It re-derives the code side from ROM bytes on every run (literal-pool dereference
back-trace, table descriptors decoded out of ROM, RAM→lookup-axis feed trace) and
treats `ram_reference.txt`, `descriptor_map.txt`, `cal_crossref.txt` and
`analysis/*.txt` as **claims to be tested, never as evidence**. Re-run it after
editing a definition XML, after a new tune rev, and after any correction.

> **Descriptor typecodes — fixed 2026-08-16, see `docs/corrections.md` item 39.**
> The single source of truth is now **`scripts/desc_types.py`**. Import it; never
> re-declare the map (it had been copy-pasted into five scripts and all five
> carried a guess).
>
> ```
> 0x00 -> float32, 4 B    0x04 -> uint8,  1 B    0x08 -> uint16, 2 B
> 0x0C -> int8,    1 B    0x10 -> int16,  2 B
> ```
>
> Decoded from the dispatch table of longs at `0xBE860` (handlers `0xBEACC` /
> `0xBEB20` / `0xBEB6C` / `0xBEAE4` / `0xBEB00`). Because it is indexed by the
> raw byte into a table of longs, the typecode is **always a multiple of 4** —
> `0x02` and `0x0A` are structurally impossible. Typecode lives at record `+2`
> for 1-D and `+16` for 2-D.
>
> The earlier note here said the `Type` column was "1-byte and 2-byte
> **inverted**". That was wrong in three ways: it is a *shifted* mapping, not an
> inversion; signedness was also wrong on all 215 rows labelled `int16` (they
> are unsigned bytes); and typecodes `0x0C`/`0x10` were dropped entirely.
> **611 of 760 descriptors had the wrong cell width**, hence the wrong extent.
>
> **As of 2026-08-16 `descriptor_map.txt`, `descriptor_labels.txt`,
> `named_descriptors.txt`, `desc_func_xref.txt` and the `desc_*` labels in
> `ImportAE5L600L.java` have all been regenerated or rewritten correctly.**
> Anything that read a cell width or table extent out of those files **before**
> that date is still suspect. They remain derived products — rule 1 still applies.
>
> **The census also changed: 760 → 1,094 descriptors** (1-D 851, 2-D 243;
> float32 326, uint8 287, uint16 481). The old scanner missed a third of them
> for three separate reasons, all fixed — see `docs/corrections.md` item 60.
> `ImportAE5L600L.java` now labels all 1,094, one symbol per address.
> (One record is missing from it: `0x0ABF70`, a 2-D record with a one-point axis,
> passed to `0x0BE8E4` at `0x02B998` — items 107, 119. `function_census.py` and
> `fn_dump.py` use the union of both scanners, 1,095 records.)
>
> **The typecode byte is DEAD for 48 records (item 106, 2026-11-27).** Only the
> TYPED wrappers `0x0BE830`/`0x0BE8E4` read it. The fixed-type wrappers
> (`0x0BE874`/`0x0BE8AC` 1-D uint8/uint16, `0x0BE88C`/`0x0BE8C4` with an int32
> axis, `0x0BE928`/`0x0BE944` 2-D, `0x0BE4FA` step lookup) set the cell type by
> which wrapper is called and read no scale/bias. 48 records reach them with a
> byte that says otherwise — mostly `0x00`, so the "float32 326" above is
> overstated by at least 48. `desc_types.typecode()`/`read_table()` now consult
> `disassembly/maps/fixed_type_records.json` (generated from the call sites by
> `scripts/mapping/fixed_type_records.py`); `typecode_byte()` is the raw byte.
> `descriptor_map.txt` and its derivatives are stale on those rows.
>
> ### Two traps that have each cost this project a wrong conclusion
>
> **1. Typecode `0x00` (float32) has NO scale/bias.** `table_lookup` skips them
> (`0BE84A tst r3,r3 / bt`), and the record's scale/bias fields hold unrelated
> bytes — all 326 float32 descriptors have an implausible value sitting there.
> Applying it silently collapses a table to ~0. That is how the AVCS VVT-error
> feedback surface got recorded as "zeroed" when it is populated
> (−10.55…+4.69, item 67), and how the knock threshold tables got called
> "all zero" when they hold 3.45–3.60 (item 59).
> **Use `desc_types.read_table()`; never hand-roll `raw * scale + bias`.**
>
> **2. `sh2e_disasm` prints displacements ALREADY IN BYTES** — `mov.l r0,@(d8*4,gbr)`,
> `mov.w r0,@(d4*2,Rn)`. Multiplying by the operand size again puts `mov.w`
> targets 2× and `mov.l` targets 4× too far (item 61).

## Tools — check here before writing a new script

Built 2026-08-16 because each replaced an ad-hoc pass that had already produced a
wrong answer. Import them; do not re-derive.

| tool | use it for |
|---|---|
| `scripts/desc_types.py` | **The** typecode map, plus `read_table()` / `scaling()` / `typecode()` / `is_2d()`. Single source of truth. Never re-declare the map — it was copy-pasted into five scripts and all five carried a guess. `typecode()` is the EFFECTIVE cell type (consumer wrapper wins, item 106); `typecode_byte()` the raw byte. |
| `scripts/mapping/fixed_type_records.py` | Derive which records the fixed-type wrappers consume, from every call site (CFG register propagation, plus three byte-checked memory routes). Writes `disassembly/maps/fixed_type_records.json`, which `desc_types` reads. Re-run after a census change. Item 106. |
| `scripts/doc_coherence.py` | **The stale-file check.** Flags any doc that mentions an address a `corrections.md` item re-settled AFTER that doc was last committed. Runs inside `check.ps1`. Its first real run found `docs/open-issues.md` still asserting the RPM×IAT knock threshold that item 49 retracted in June. |
| `scripts/mapping/label_provenance.py` | Classify every Ghidra label `[TRACED]` / `[CITED]` / `[UNVERIFIED]` and stamp the class into its comment. Idempotent — re-run after new analysis and classes upgrade automatically. **Run it after any labelling work.** |
| `scripts/mapping/function_census.py` | **The function-level denominator.** Recursive descent from both vector tables, through `jsr`/`jmp` (targets by forward constant propagation over the CFG, `reg_states()` — item 106), `bsr`, `bra` tail calls, indexed dispatch tables and pointer-held entries; data-like seeds rejected and listed, and the descent is re-run until no seed is found false (a constant or two instructions read as a pointer, a pointer table decoded as code — item 119). One row per function: extent, instructions, callers, callees, GBR, RAM/descriptor/cal literals, and how much of the body is already in a verified file. `--rank N` prints the untraced worklist. Writes `disassembly/maps/function_census.json`. Built 2026-11-27; corrections item 105. |
| `scripts/mapping/fn_dump.py` | Print one function as a **verifier-format listing** with every literal, pool word, resolved call target, GBR offset and descriptor geometry annotated from bytes. Blind by default; `--labels` appends existing names as claims; `--tables` dumps the tables it reads. **Start every trace from this — never type a listing by hand.** Start it at the real function entry: register values (call targets, GBR) are propagated from there. |
| `scripts/mapping/stub_classes.py` | Group small functions by instruction shape with literals masked (1,278 of the 1,646 functions of ≤12 instructions fall into 127 shapes). Writes `disassembly/maps/stub_classes.json`. Tier 3 of `analysis-plan.md`. |
| `scripts/mapping/stub_member_names.py` | Name the members of the 127 small-function shape classes from each member's own parameters (`get_s8_FFFF5B6C`, `irq_v72_ack_halt` ...), parsing the member maps in `stub_shapes_a/b_trace.txt`. Members that already have a label keep it. `--apply` merges into `decoded_labels.json`; then run `sync_decoded_labels.py --apply`. 918 named, item 111. |
| `scripts/mapping/sync_decoded_labels.py` | Apply `disassembly/maps/decoded_labels.json` (labels a byte-level trace settled) to `ImportAE5L600L.java` as one managed block placed last (so primary); removes every older statement at those addresses and adds contradicted names to `RetireStaleLabels.java`. Idempotent. Item 107. |
| `scripts/mapping/table_triage.py` | Triage every ROM descriptor no definition names: geometry, cell type, scale, data range, flat?, axis names where an axis is shared with a defined table, consumers, RAM context, subsystem hint. `--live` drops flat and diagnostic. **947 unnamed → 73 worth looking at.** Built 2026-08-19; see `docs/analysis-plan.md`. |
| `scripts/mapping/old_name.py` | What is an old label name called today? Also finds label comments that quote a retired name (item 887). |
| `scripts/trace/cell_readers.py` | Who READS a RAM cell, also through a pointer or a table of addresses (every routine run, reads recorded). Use it before calling a cell unused (item 898). |
| `scripts/find_label.py` | **Find an address by words** (`fuel pump duty`), what an address is, and `--log` prints the logcfg lines with the stored width (item 892). |
| `scripts/trace/ram_forms.py` | The form of every RAM cell measured from the stores: byte, 16 bit, float, value with its inverse (item 889). |
| `scripts/mapping/find_writers.py` | Find every WRITE to a RAM address. Handles direct, displacement, indexed `@(r0,Rn)` and GBR-relative forms, and tracks `r0` through `add`/`extu`. |
| `scripts/trace/ram_writers.py` | Run every function and record which RAM cells it reads and writes. Finds writes through a pointer argument that `find_writers.py` misses. |
| `scripts/trace/never_always.py` | Tests "always 0 / never written / never read" claims: runs every writer, and lists the defined tables no function reads (item 1105). |
| `scripts/trace/table_probe.py` | Which RAM cell arrives at a table's axis and where the result goes, measured in the emulator (items 369, 370, 451). |
| `scripts/trace/definition_tables.py` | A defined table against the code that reads it: axes, shown numbers, input cells (items 433-435). |
| `scripts/mapping/constant_uses.py` | Every use of a single calibration number (items 424-429). |
| `scripts/trace/emu_tune_edits.py` | Does an edit reach the engine: each changed table put back to stock and compared (item 436). |
| `scripts/trace/car_log_groups.py` | Source of `docs/car-log-list.md` and the logger groups for it (item 443). |
| `scripts/mapping/reconcile_ram_labels.py` | Harvest and rank conflicting RAM-address label claims across the artifacts. Reports; does not adjudicate. |
| `scripts/mapping/sync_import_java_labels.py` | Sync descriptor labels into `ImportAE5L600L.java`. Address-keyed, additive, idempotent. **Use this, not `update_import_java.py`** (insert-only, would duplicate every label). |
| `scripts/mapping/dedupe_import_java_labels.py` | Resolve addresses carrying two `desc_*` labels. |
| `scripts/liveview/` | **Live view**: gauges, live cell on any ROM table, CSV recording, from the car over CAN (OpenPort) or replaying a log. Reads only over CAN; the only writes are the three K-line ECU adjustments (timing retard, idle A/C off/on), allow-listed in the bridge itself. Searchable channel picker built from `logs/logcfg.txt` + RomRaider's logger def, with ECU support read from the ROM's 0xAA info block (0x0D97ED). See its `README.md`. Not yet tested on the car. |
| `scripts/rom_checksum.py` | Validate the checksum table exactly as the ECU does (`0x01002A`); `--fix OUT` writes a repaired copy, never in place. Proven on all 19 bins + mutation controls (`--selftest`). |
| `scripts/join_lines.py` | Rehearse the merge of the overnight branch lines in a throwaway clone, with all clashes settled the same way each time; then run `check.sh` there. Merges nothing in the repo (item 1123). |
| `scripts/rom_allocation.py` | The ROM/RAM allocation registry `docs/allocation.json`: `--audit` proves every off-table byte in a bin is claimed, `--free` lists free ROM, `--check-claims` tests a new patch's ranges. |
| `scripts/patch_lint.py` | Flash-safety gates 1-5 (diff whitelist, checksum, never-touch, SH-2E legality, calling convention). `--live` lints the two patches on the car from `docs/patch-specs/`. |
| `scripts/check.sh` | Linux twin of `check.ps1`, plus the checksum, patch-lint and patch-emulation gates. `--full` adds the emulator and checksum self-tests (~2 min). |
| `scripts/sh2e_emu.py` | SH-2E emulator (gate 8). Own decoder, cross-checked against `sh2e_disasm` on every instruction; `--selftest` runs five ROM-routine oracles, including **the ROM's own FPU self-test at `0x058696`**. Float arithmetic is exact and **rounded toward zero**, as the chip does — the SH7058 FPU has no other rounding mode (manual feature list, item 110; the ROM self-test proves it, item 106). Before 2026-11-27 it rounded to nearest, wrong in the last bit. Use it to settle what a routine computes instead of reasoning about it. |
| `scripts/sh2e_asm.py` | Two-pass SH-2E assembler for patch code. Every emitted instruction is round-tripped through `sh2e_disasm` (a mismatch is an error); it re-assembles the live launch detour byte-identically. Not `patch_rom.py`'s assembler (quarantined). |
| `scripts/patchbuild/<patch>.py` | One build script per patch; `--gates` builds shadow + live bins into `out/` (git-ignored) and runs every gate. Placeholders live in one `PLACEHOLDERS` block, and gate 6 refuses them. |
| `scripts/patch_emulate.py` | Runs a patch over a grid against an oracle written from its doc. `--live` covers the patches on the car. |
| `pipeline/run.py` | The verify pipeline, in its own herdr session `rom` (never the work session): two blind readers (Claude + Codex), settle, critique, owner gate, apply. `rom new …` from any terminal (`~/.local/bin/rom`), `rom console` for the web console (http://127.0.0.1:47831: status page, live panes, gate and dialog buttons, records), `rom open <slug>` to rebuild a closed workspace. See `docs/pipeline-plan.md`. |
| `scripts/analysis/route_sort.py` | Which repeat route each leg of a log is, by its hills, and the scores per road and revision. Use it before comparing two revisions (`docs/drive-routes.md`). |
| `scripts/analysis/flkc_cell_trace.py` | Replicate the FLKC band selector over a log and classify FLKC steps as cell traversal vs in-cell learning. |

### The method that actually settles things

Three of the four identity errors fixed this session were settled the same way,
after label-based reasoning had failed on all of them:

1. **Find the WRITER, not the readers.** `0xFFFF6354`, `0xFFFF4130` and
   `0xFFFF81BA` all had 100% reads in the literal pool. The writes were indexed
   stores off a neighbouring base, or GBR-relative. A literal-pool scan settles
   nothing on its own.
2. **Read the clamp/limit constants before calling anything a live lever.**
   `0xAD258` looked like a live fuel multiplier until its bound turned out to be
   `0.0` on both branches.
3. **Decode the consumer.** A claim that survives only because nobody decoded the
   consuming function is not verified, however many artifacts repeat it.

## How much of this ROM is actually known (measured 2026-08-19; code figures re-measured 2027-01-02)

Quote these rather than re-deriving them, and do not confuse the layers.

```
image        1,048,576 bytes
  code         444,928   42.4%      <- WRONG, see below: control flow reaches 572,310 bytes of code
  float_data   395,776   37.7%
  rom_hole     194,560   18.6%      (0xFF, empty)
  mixed/uint8   13,312    1.2%
```

| layer | figure |
|---|---|
| code **reached by control flow** (`function_census.py`) | **286,174 instructions = 572,348 bytes in 5,095 functions** (5,146 before item 119 removed 52 false entries) — the block above is a 256-byte classifier that files FPU-dense code and literal pools under `float_data` |
| code **analysed** — in a verified file that states what it does | **277,623 instructions = 97.0 % of code** (26.0 % after batch 6; census `analysed_pct`; the `*_raw.txt` listing dumps do not count, item 108) |
| functions ≥90 % analysed / never listed | 4,986 / 102 of 5,095. What is not analysed is 3.0 % of the code, much of it anti-theft code left alone on purpose |
| names settled by a trace (`decoded_labels.json`) | 5,009 functions, 8,005 RAM cells, 5,652 ROM addresses. Most RAM names of items 444-449 only say who writes the cell |
| table descriptors decoded from bytes | 1,094 |
| …**named** by a definition | **147** |
| …**unnamed** | **947** (open-holes #7) |
| data bytes claimed by neither defs nor disassembly | **256,237 of 321,468 = 79.7%** |
| bytes of the ROM with no known reader or job (`scripts/trace/what_every_byte_is.py`, item 1127) | **441**; scrambled, they move nothing |
| entities `VERIFIED-BOTH` | 367 of 4,727 = 7.8% |

**Analysed is not the same as proven on the car.** Nearly all of it was read by one reader and checked in the emulator.
What only a log can settle is in `docs/car-log-list.md`.

> ⚠ **`disassembly/maps/disassembly.txt` is NOT a coverage listing.** It is the
> old **FPU-blind** Ghidra export, it carries its own warning banner, and it
> describes **rev 20.2**, not the current rev. Its header records that 994 of
> 3,042 code blocks terminate at the byte before an FPU word. Never cite it as
> evidence of what is or is not decoded; decode the bytes with
> `scripts/sh2e_disasm.py` instead.

## Table data vs. code

Tune revs differ almost entirely in **calibration data** — stock → 20.19b is
12,084 differing bytes, of which all but ~263 are tables (corrections item 101). For code questions the
choice of rev is nearly irrelevant.

**Two exceptions — both are live code patches in every ROM flashed to the car** (plus three
off-table calibration edits, all listed in `docs/allocation.json`; one of them, `0x0357C8`,
completes the switching-off of the rear-O2 fuel trim -- open-holes item 9):

1. **`0x09A3C2`–`0x09A473` (178 bytes)** — the SSM read-addresses patch that makes
   extended datalogging possible. See [`docs/ssm-read-patch.md`](docs/ssm-read-patch.md).
   For SSM **writes** (not a patch, stock code) see
   [`docs/ssm-writable-settings.md`](docs/ssm-writable-settings.md): over CAN
   only setting 0x60 (reset ECU) is accepted, while K-line accepts all 32.
2. **`0x0F1000`–`0x0F1057` (88 bytes)** — launch control / 2-step. Injected into
   the big ROM hole, reached by literal redirects at `0x03B79C`/`0x03B7A8`. When
   vehicle speed (`0xFFFF65FC`) is below ~8.05 km/h (5 mph) it adds **2700 RPM** to the value the rev limiter
   compares, so the limiter trips at an actual **4000 RPM** instead of 6700.
   Side effect: the second rev-limit pair (`0xCC508`/`0xCC50C`) is now
   **unreachable** — edit `0xCC500` (cut) / `0xCC504` (resume) **and** the second stage `0xCC510` / `0xCC514`
   (the patch offset reaches both; item 108). The whole latch freezes while byte `0xFFFF8EDC` != 0 —
   "woken by the timer", never 1 in a drive (items 266, 269, 281).
   See [`docs/rev-limit-patch.md`](docs/rev-limit-patch.md).

> When diffing revs, do **not** filter to code-classified regions only. Injected
> code lives in `rom_hole` (0xFF) space by definition, and will be missed.

Note: `patches/` also contains prose about patch 2, but it is untrusted per the
rule below and is factually wrong about which address is which. Use
`docs/rev-limit-patch.md`.

## Do NOT reference

- `patches/` - Experimental patches with unverified addresses and logic.
- `merp mod/archive_v1/` - Archived MerpMod port (v1). Contains known errors. Do not use for reference.
- `merp mod/` (all of it) and `scripts/patch_rom.py` - **Untrusted and out of scope (owner, 2026-11-15).** `patch_rom.py` assembles retracted RAM identities into its airflow code (IAT = engine load, atmo = a DTC counter). Not a reference, not a patch candidate. See `docs/pipeline-plan.md`.

## Verified directories

When analyzing the ROM, use content from:
- `disassembly/` - Verified disassembly work (primary reference)
- `definitions/` - Verified ROM definitions
- `rom/` - Stock ROM binaries
- `scripts/` - Analysis scripts
- `logs/` - Data logs
- `docs/` - Subsystem notes, tune state, architecture reference
