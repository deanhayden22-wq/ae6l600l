# Known Corrections — verified errors still present in committed files

Each entry was re-verified from ROM bytes on the date shown. Where the wrong value
is still baked into analysis files, that is stated explicitly.

---

## 1. `0xBE960` / `0xBE970` — min and max were SWAPPED — **SWEPT AND FIXED 2026-07-26**

| Address | **Truth** | Files said (before the sweep) |
|---|---|---|
| `0xBE960` | **`float_max`** | `float_min` |
| `0xBE970` | **`float_min`** | `float_max` |

This was "corrected" on 2026-04-07 — in the wrong direction. The `ImportAE5L600L.java`
labels, the Ghidra export XML, and all analysis files were then updated to the
wrong identity, so the error became consistent and self-reinforcing. That is why
it survived so long: every file agreed with every other file.

**Root cause:** operand order rendered backwards. `0xFnm5` is `FCMP/GT FRm,FRn`
with `n` = bits 8–11 and `m` = bits 4–7, setting `T = (FRn > FRm)`. So `F455` is
`fcmp/gt fr5,fr4` (n=4, m=5) — **not** `fcmp/gt fr4,fr5`. Reversing the operands
inverts the result.

**Proof:**

```
0BE960  F455  fcmp/gt fr5,fr4   ; T = (FR4 > FR5)
0BE962  8F02  bf/s 0x0BE96A     ; T==0  -> FR6 = FR5
0BE966  A001  bra 0x0BE96C
0BE968  F64C  fmov fr4,fr6      ; delay slot; T==1 -> FR6 = FR4
0BE96A  F65C  fmov fr5,fr6
0BE96C  000B  rts
0BE96E  F06C  fmov fr6,fr0      ; FR6 always gets the LARGER value => MAX
```

`0xBE970` is the same shape with `F545` (n=5, m=4), so it keeps the **smaller**
value => MIN.

**Affected subsystems** (files referencing these): CL/OL master + ramp + state
machine, AFC PI controller trace, boost control, fueling pipeline, knock/FLKC,
ignition timing, injection timing, map switching, FBKC path trace.

**Downstream consequence — now resolved.** Every "float_max provides a floor
clamp" reading was actually a **ceiling/cap**, and vice versa. The CE5A4
OL-enrichment-ramp finding depended on this; its clamp direction has been
corrected and now reads more coherently than before (see the sweep notes below).

**Sweep completed 2026-07-26.** Method: normalize-to-truth per address rather
than a blanket swap, because the corpus was *not* uniformly wrong — 3 lines
already carried the correct pairing and a blind swap would have broken them.

- 268 lines referenced `BE960`/`BE970`; most are bare address references
  (`; =0x000BE960 (ROM)`) that carry no semantic label and were left alone.
- **81 lines corrected** across 19 files, plus 4 `FCMP/GT` operand-order
  renderings (`F455 = fcmp/gt FR4,FR5` → `FR5,FR4`, and the mirror for `F545`).
- **3 lines already correct** — untouched, which validated the method.
- **3 lines naming both addresses** — fixed by hand.
- **10 historical/narrative lines** rewritten by hand, because they described the
  *earlier* swap and a mechanical pass would have made them doubly confusing.
- **2 duplicate label blocks** in `ImportAE5L600L.java`; the later one still had
  stale descriptions and would have overwritten the corrected comment in Ghidra.
- Ghidra DB re-labelled (3,445 label operations re-applied).
- Verified: **0 remaining wrong assertions** in the corpus.

Directional prose was corrected too: `0xBE970` = min means the CE5A4 OL-enrichment
accumulator is **capped from above** at the blended target (`FFFF7990`), not
clamped from below. That is more physically coherent than the old reading — the
accumulator ramps up and converges on its target rather than being held above it.

**Still open:** `0xBE960`/`0xBE970` carry unrelated wrong identities in a few
places — `float_abs` (`sensor_diag_analysis.txt:97,124`), `pack_helper` /
`pack/unpack` (`region_010000_scout.txt:179,201,438`), `rate_limit_interp`
(`isr22_trace.py`, `trace_fuel_pump.py`, `disasm_afc_stages.py`, and
`SYMBOL NAME="rate_limit_interp"` in the old export XML),
`adc_convert_indexed` (`adc_pipeline_trace.py:127`), and "Table processor
variant" (`disassembly.txt:3176-3177`). 14 lines total — a separate cleanup.

---

## 2. RAM range in `disassembly.txt` header — FIXED 2026-07-26

Was `RAM: 0xFFFF8000-0xFFFFFFFF (32KB)`. Actual: **`0xFFFF0000-0xFFFFBFFF` (48KB)**.

Proof: reset SP at `0x00000004` = `0xFFFFBFA0`; highest RAM literal anywhere in
the ROM is `0xFFFFBFFC`.

Mattered because the logged addresses `FFFF6624` (RPM), `FFFF6350` (ECT), and
`FFFF65FC` (load) all sit *below* `0xFFFF8000` and looked invalid under the old
range.

---

## 3. VBR is `0x000FFC50`, not `0x00000000` — **FIXED 2026-07-26**

Startup at `0x00FA3E`: `mov.l @(0x00FCC4),r2` (= `0x000FFC50`) then `ldc r2,vbr`.
Peripheral vector *N* resolves to `0x000FFC50 + 4N`. The table at `0x0-0x3FF` is
only the reset/exception block hardware uses *before* VBR is programmed.

`isr_map.txt` previously claimed "The SH7058 in this ECU does NOT use per-vector
hardware dispatch for peripherals." That was **wrong**, and the cause is
instructive: the peripheral vectors were read at VBR = 0, where they land in
instruction bytes (`vec[64] @0x000100 = 0x8B04D62B`) — which looks like garbage,
so the conclusion drawn was that dispatch must not be used.

The real table is fully populated: **236 entries, 234 pointing into ROM, 134
distinct handlers**. Default `0x0000E852` (71 vectors), then `0x0000E8CE` (32).
Single-use handlers share a shape — load a small ID into R4, call a common
reporter at `0xE794`/`0xE774`, then `bra self` — i.e. a per-source fault trap.

**For patching:** hook the table at `0x0FFC50`. The free-space map does not
overlap it (holes stop at `0x0FFAF8` / `0x0FFB00-0x0FFB80`), but the "PRIMARY
PATCH AREA" ends only `0x158` bytes before it — an overrunning patch there would
silently clobber interrupt vectors. Prefer `0x0DAE8C-0x0F8900` for anything big.

Also at `0x00FA42`: `lds r2,fpscr` with `0x00040001` — round-toward-zero,
denormals flushed. FPSCR is live state, not a don't-care.

---

## 4. Ghidra language was `SH-2` (no FPU) — FIXED 2026-07-26

Re-imported as `SuperH:BE:32:SH-2A`. Old DB decoded 0 FPU instructions and 16.4%
of the ROM; new DB decodes 26,933 FPU instructions and 51.4%. See
[`architecture.md`](architecture.md).

---

## 5. Fake `FSQRT` in ~27 scripts — FIXED 2026-07-26

`0xFn6D` was decoded as `fsqrt`, which SH-2E does not have. Now emits
`.INVALID_SH2E`. Seeing that token means data is being decoded as code.

---

## 6. `~/ghidra_scripts/ImportAE5L600L.java` shadowed the repo copy — FIXED 2026-07-26

Ghidra's default script path outranks `-scriptPath`. The home copy was stale and
labelled `FFFF65FC` as "vehicle speed" (it is `engine_load_current`) and
`FFFF63F8` as "engine load g/rev" (it is `iat_current`). Replaced from repo;
backup at `ImportAE5L600L.java.stale-backup-2026-07-26`.

---

## 7. Operand-level errors — **FOUND AND FIXED 2026-07-26**

**Baseline: `disassembly/verification_report_v2.txt`.** Regenerate with:

```
python scripts/verify_disasm_v2.py
```

| | Before | After |
|---|---|---|
| Instruction lines checked | 22,487 | 22,487 |
| Agree | 22,041 (98.02%) | **22,458 (99.87%)** |
| **Real errors** | **415** | **0** |
| Symbolic labels (not errors) | 28 | 28 |
| Prose replacing an instruction | 3 | 0 |

Mnemonics were essentially perfect all along; the errors were in **operands**,
which is why they survived — the old verifier compared mnemonics only, skipped
every `.word` line, and misdecoded FPUL/FPSCR. See the deprecation banner in
`scripts/verify_disassembly.py`.

### What was wrong, and what it was worth

| Count | Class | Example |
|---|---|---|
| 141 | DROPPED | real instruction as `.word`: `0x4F13`=`stc.l gbr,@-r15`, `0x0D29`=`movt r13`, `0x425A`=`lds r2,fpul` |
| 113 | DATA-AS-CODE | `SHAD`/`SHLD` decoded where SH-2E has no such instruction — every one inside a literal pool |
| 95 | WRONG REGISTER FIELD | every `jsr` in `knock_flkc_analysis.txt` read `jsr @r0`; truth `@r2`, `@r5`, `@r14` |
| 43 | WRONG DISPLACEMENT | low byte instead of low nibble: `0x8062` → `@(98,r6)`, truth `@(2,r6)` |
| 22 | OTHER | `MOV.W @(disp,PC)` off by 2 (the `& ~3` mask is for `MOV.L`/`MOVA`, not `MOV.W`); `0x4n12`/`0x4n16` as FPSCR when they are MACL |
| 1 | WRONG MNEMONIC | prose explaining the PC-relative rule that computed the wrong target |

The one that mattered: **the knock call graph was wrong at 95 sites.** With the
registers corrected and back-traced, `knock_detector` is now readable — it calls
`float_clamp_range` (`0xBE56C`), `float_lerp` (`0xBEA40`), and
`table_desc_1d_float` (`0xBE830`), none of which were visible before.

### How it was repaired

`scripts/repair_disasm.py` rewrites only verifier-flagged lines, preserving
column layout and hand-written annotations. Annotations *derived* from the bad
decode (e.g. `; CALL @ 0xFFFFFFE4`, computed by reading `jsr @r5` as `jsr @r0`)
are discarded and recomputed: for `JSR`/`JMP` it back-traces the target register
to the literal-pool load that filled it and names the callee from
`ImportAE5L600L.java`. Correcting the register text alone would have left the
call graph unreadable.

Deliberately **not** auto-repaired:
- `clol_gap_closure.txt:414` — a worked reasoning passage that gets the answer
  wrong, catches itself, and lands correctly two lines later. The trail is worth
  more than the tidy line.
- 28 lines using symbolic labels (`bf skip`, `@pool`) rather than addresses.
  Legitimate style, not errors.

`accel_enrichment_raw.txt:135-148` was fixed by hand: it asserted "each JSR reads
args from words embedded after the call". Those words are the JSRs' **delay
slots**. Since a delay slot executes before control transfers, R0 still holds the
*previous* call's result — the idiom saves each query's result to the local frame
at `@(4,R15)`, `@(8,R15)`, `@(12,R15)`.

---

## 8. `0xFFFF65FC` is VEHICLE SPEED (km/h), not engine load — **FIXED 2026-07-26** (see item 9 for the full identity set)

`disassembly/maps/ram_reference.txt` and `ImportAE5L600L.java` label `0xFFFF65FC`
as `engine_load_current` ("Engine load in g/rev", 135 refs). **That is wrong.**
It is vehicle speed in km/h.

History: analysis files originally called it "BPW"; a 2026-04-07 pass "corrected"
it to `engine_load_current`. Both readings are wrong.

### Three independent proofs

1. **Behavioural.** The launch-control patch at `0x0F1000` reads `*0xFFFF65FC`
   and compares it to `8.0515`. Below the threshold it adds **2700 RPM** to the
   value the rev limiter tests — fuel cut at ~4000 RPM. Log
   `logs/7-26 20.19b/` reaches **6027 RPM**, so the comparison must have gone the
   other way. But logged load maxes at **3.53 g/rev** and can never exceed 8.05.
   As load, launch control would be permanently armed and the car capped at 4000
   RPM at all times — which plainly is not happening.
2. **Definition scaling.** That constant is exposed as *"LC disable speed(MPH)
   threshold"* (`0xF104C`) with `LCSPEED(MPH) toexpr="x*.621"` — **raw is km/h**.
   Raw `8.0515` displays as **5 mph**, a textbook launch cutoff. `LoadGRev` is
   defined `max="5"` g/rev; 8.05 is not representable as load.
3. **Axis breakpoints.** `0xFFFF65FC` is the `FR4` axis input to descriptor
   `0x0AA760` (called via `table_desc_1d_float` @ `0xBE830`); its axis at
   `0x0C0294` reads `0, 8, 16, … 120` — 0–120 km/h in steps of 8. A load axis
   would run 0–5 g/rev.

### Scope

- **Log-based analysis is unaffected.** The CSV `load` column holds plausible
  g/rev values (0.11–3.53) with `MPH` as a separate column, so the logger sources
  load elsewhere. `logs/logcfg.txt` is stale (no `load`, `EGT`, `AFR`, `IDC`,
  `KNOCK_FLAG` channels) and cannot confirm which address.
- **ROM-side analysis is affected** at up to 135 read sites.
- `0xFFFF61CC` is separately labelled `vehicle_speed` (56 refs). Both cannot be
  as labelled; **the relationship between the two is unresolved.**
- **The true engine-load address has NOT been identified.** Do not substitute a
  guess.

### Not yet applied

`ram_reference.txt`, `ImportAE5L600L.java`, and any analysis text reasoning about
"engine load" at this address still carry the wrong identity. Fixing it needs the
`61CC`/`65FC` relationship resolved first, so the replacement label is right —
this project has now been bitten three times by corrections applied in the wrong
direction, and a fourth is not wanted.

---

## 9. Four core RAM identities were wrong — **FIXED 2026-07-26**

Item 8 found one. Systematic re-derivation found it was four, rotated.

| Address | `ram_reference.txt` said | **Truth** |
|---|---|---|
| `0xFFFF63F8` | `iat_current` | **engine load (g/rev)** |
| `0xFFFF65FC` | `engine_load_current` | **vehicle speed (km/h)** |
| `0xFFFF620C` | `airflow_maf_current` | **manifold pressure** |
| `0xFFFF61CC` | `vehicle_speed` | **diag monitor status bytes** (not a float) |

Real IAT is **`0xFFFF6364`** (see item 12). *An earlier version of this item
claimed `0xFFFF69F0`; that is RETRACTED — see the retraction note further down.*
`0xFFFF69F0` is listed in `ram_reference.txt` as `iat_input_float`
with the correct "float, −40..120 C" range. **Two IAT entries was the tell.**

### The method that settled it

The breakthrough was using the **definition XMLs' axis names**, which the project
had never exploited. A RAM variable is traced to the table-lookup axis it feeds;
the definitions *name* that axis. That turns identity into a mechanical lookup
instead of an inference.

1. **Definition-named axes.** `0xFFFF63F8` feeds **21 of 21** definition-named
   axes, every one named "**Engine Load**" — `Calculated Engine Torque A–D`
   (`0xC1780`/`0xC1A00`/`0xC1C80`/`0xC1F00`), `CL Fueling Target Compensation B
   (Load)` (`0xD16DC`), `Timing Compensation Per Gear (1st)` (`0xD5374`). Never
   once a temperature axis. `0xFFFF620C` feeds `0xCC840` "*Cranking Fuel IPW
   Compensation (MAP) / **Manifold Pressure***".
2. **Axis breakpoint envelope.** `0xFFFF65FC` feeds 13 axes spanning **0..300**;
   every definition-named load axis in this ROM spans 0.2..8. Its axis `0x0C0294`
   reads `0, 8, 16 … 120` = km/h.
3. **Access-width census.** `0xFFFF61CC`: **26 int8 accesses, zero float** —
   against `0xFFFF63F8` 86/86 float and `0xFFFF6624` 298/301 float.
4. **Threshold pairing.** The function at `0x0141D6` compares three RAM values
   against the three `c0bc*` thresholds *in order*, and the definitions name each
   threshold: Boost→`0xFFFF620C`, **Load→`0xFFFF63F8`**, RPM→`0xFFFF6624`.

### Why it survived so long

It was **noticed at least five times and never acted on**. `knock_flkc_report.txt`
calls `0xFFFF63F8` "load/TPS-like value" (:98), "load-like" (:134), "Load-like
variable used as Y-axis in 3D tables" (:585); `docs/knock.md:151` repeats it;
`scripts/analysis/knock_flkc_analysis.py:51` names the handler "knock load/TPS
area"; `cl_ol_master_analysis.txt:602` tags the IAT reading `[NEEDS VERIFICATION]`.

Every author saw the smell, wrote a hedge, and deferred to the label. Nothing
recorded how strongly the label was held, so a confident name outranked five
hedged observations. That is precisely what `docs/verification-status.md` exists
to prevent.

`ImportAE5L600L.java` even contains the wrong-direction correction in the act:

```
// REMOVED: 0xFFFF65FC "vehicle_speed" — wrong. This is engine_load, not speed.
```

The removed label was the correct one. Both stale notes are now marked SUPERSEDED.

### Also corrected

The stale `~/ghidra_scripts/ImportAE5L600L.java` shadow copy (corrections item 6)
had **both** `0xFFFF65FC` = "vehicle speed" and `0xFFFF63F8` = "engine load g/rev"
— i.e. it was **right on both**, and was overwritten from the wrong repo copy on
2026-07-26 during this same session. Backup: `ImportAE5L600L.java.stale-backup-2026-07-26`.
Item 6's framing was wrong; only its point about shadowing order stands.

### Still open — flagged CONFLICT, not corrected

`0xFFFF65C0 throttle_position` (89 int8 / 0 float) and `0xFFFF6254 maf_current`
(51 int8 / 0 float) claim `(float)` but are only ever accessed as bytes. The
**names** may be right; the **storage width** is unsupported. Not renamed —
a byte-sized field at the base of a struct whose float lives at an offset would
produce the same census, and this project has now been burned four times by
corrections applied on incomplete evidence.

---

# Second pass, 2026-07-26 — items 10 to 25

Same mechanical method as item 9 (trace a RAM variable into a table-lookup call,
read the axis **name** out of the definition XMLs), with two extensions that both
paid off:

1. **All eight lookup entry points**, not two. The ROM has a family of eight
   routines sharing one calling convention (`R4` = descriptor, `FR4` = axis-0
   input, `FR5` = axis-1 input) and differing only in return type:
   1D `0x0BE830` (float), `0x0BE874`/`0x0BE88C` (u8), `0x0BE8AC`/`0x0BE8C4` (u16);
   2D `0x0BE8E4` (float), `0x0BE928` (u8), `0x0BE944` (u16).
   `scripts/coverage_map.py` follows only the two float ones. **Both** proofs
   that `0xFFFF4130` is battery voltage run through `0x0BE944`.
2. **Struct-field addressing.** `mov #imm,Rn` + `fmov.s @(R0,Rm),FRn` reaches a
   large fraction of this ECU's RAM. `0xFFFF5CA0` (boost error) has **zero** pool
   literals and is invisible without it.

**Everything below was re-derived from `rom/ae5l600l.bin` bytes for this commit.**
No derived `.txt` file was used as evidence for any claim.

---

## 10. `0xFFFF4130` is BATTERY VOLTAGE, not atmospheric/baro — **FIXED 2026-07-26**

`ram_reference.txt` had it as `atm_pressure_baro`, "Atmospheric pressure / baro
ADC output (float). ADDR 4 in ADC pipeline", 77 refs — and added the further
wrong claim "Real battery voltage is at FFFF41E0".

Two independent definition-named pairings, both through `0x0BE944` (the 2D
uint16 lookup, which `coverage_map.py` does not follow):

```
00894A: D30C  mov.l @(0x00897C),r3   ; pool 00897C = 0xFFFF4130
00894C: D20C  mov.l @(0x008980),r2   ; pool 008980 = 0xFFFF4150
00894E: F538  fmov.s @r3,fr5         ; FR5 = *(0xFFFF4130)
008950: D40C  mov.l @(0x008984),r4   ; = 0x000AF4B0  (descriptor)
008952: D10D  mov.l @(0x008988),r1   ; = 0x000BE944  (2D u16 lookup)
008954: 410B  jsr @r1
008956: F428  fmov.s @r2,fr4         ; delay slot: FR4 = *(0xFFFF4150)
```

Descriptor `0x0AF4B0` = counts 16 x 5, axis0 `0xD918C`, axis1 `0xD91CC`.

| slot | fed from | axis | definition name | breakpoints |
|---|---|---|---|---|
| FR4 / axis0 | `0xFFFF4150` | `0xD918C` | `Ignition Dwell / Engine Speed` | 500 … 8000 RPM |
| FR5 / axis1 | `0xFFFF4130` | `0xD91CC` | `Ignition Dwell / Battery Volts` | 8, 10, 12, 14, 16 V |

Second, independent site — injector dead time:

```
0303C6: D210  mov.l @(0x030408),r2   ; = 0xFFFF4130
0303C8: F428  fmov.s @r2,fr4
0303CA: D210  mov.l @(0x03040C),r2   ; = 0xFFFF6210
0303CC: F528  fmov.s @r2,fr5
0303CE: D410  mov.l @(0x030410),r4   ; = 0x000AD7E0 (descriptor)
0303D0: D210  mov.l @(0x030414),r2   ; = 0x000BE944
0303D2: 420B  jsr @r2
```

Descriptor `0x0AD7E0` = counts 5 x 3, axis0 `0xD104C` =
`Injector Latency_ / Battery Output` (**6.5, 9.0, 11.5, 14.0, 16.5 V**), axis1
`0xD1060` = `Injector Latency_ / Manifold Pressure` (−1000, 0, +1000 raw =
−19.34 … +19.34 psi relative).

**Every one of the 8 axes this variable feeds spans 6..20.** Zero pressure-shaped
axes. Width census: float x77, 0 integer. Injector dead time as *f*(battery
volts, MAP) and dwell as *f*(RPM, battery volts) are the textbook forms.

Note `ram_reference.txt` already called the sibling `0xFFFF6210` "Second input
to dead time table lookup" — the file was internally contradicting itself.

---

## 11. `0xFFFF6898` is ATMOSPHERIC PRESSURE, not manifold pressure and not an RPM delta — **FIXED 2026-07-26**

`ram_reference.txt:61` said `manifold_pressure`; `ImportAE5L600L.java` said
`rpm_delta` in one place and `manifold_pressure` in another. All three wrong.

```
013B02: D272  mov.l @(0x013CCC),r2   ; = 0xFFFF6898
013B04: F428  fmov.s @r2,fr4
013B06: D272  mov.l @(0x013CD0),r2   ; = 0xFFFF6624  (rpm)
013B08: F528  fmov.s @r2,fr5
013B0A: D472  mov.l @(0x013CD4),r4   ; = 0x000AA99C  (descriptor)
013B0C: D272  mov.l @(0x013CD8),r2   ; = 0x000BE8E4  (2D float lookup)
013B0E: 420B  jsr @r2
```

Descriptor `0x0AA99C` = counts 6 x 6, axis0 `0xC0E94` =
`Target Boost Compensation (Atm. Pressure)_ / **Atmospheric Pressure**`,
breakpoints **440, 580, 670, 720, 740, 760** (= 8.51 … 14.70 psi absolute via
`psi1` toexpr `x*.01933677`); axis1 `0xC0EAC` = `/ Engine Speed`.

Three more definition-named `Atmospheric Pressure` axes are fed from it:
`0xC0E54` (Initial/Max WGDC Comp (Atm. Pressure)), `0xC36F8` (Front Oxygen
Sensor Compensation (Atm. Pressure)), `0xD2530` (Boost Limit (Fuel Cut)).
**Zero** `Manifold Pressure` axes. Width: float x48.

**Two corroborations that also kill the `rpm_delta` reading:**

* The thresholds it is compared against, `CC1DC` = 691.9 and `CC1E0` = 699.9,
  sit inside the 440..760 barometric range — an altitude hysteresis pair.
* `ImportAE5L600L.java` documented `FFFF7458 set=1 if (FFFF6898-FFFF620C) <= 570`.
  `0xFFFF620C` is manifold pressure (settled, item 9). **Baro minus MAP is
  manifold vacuum** — dimensionally coherent. "RPM delta minus manifold
  pressure" is not.

The calibration labels `OL_Condition_RPMDelta_Lo/Hi` are therefore misnamed;
flagged in the Java file, not renamed (they are calibration labels, out of scope
for this pass).

---

## 12. `0xFFFF6364` is INTAKE AIR TEMPERATURE, not ECT at start — **FIXED 2026-07-26**

Was `ect_startup`, "ECT at engine start or secondary RPM (float). NOT
atmospheric pressure", 48 refs. The width claim (float) was right; the name was
wrong.

```
013A0A: D235  mov.l @(0x013AE0),r2   ; = 0xFFFF6364
013A0C: FF28  fmov.s @r2,fr15
...
013A34: D431  mov.l @(0x013AFC),r4   ; = 0x000AA974  (descriptor)
013A36: D230  mov.l @(0x013AF8),r2   ; = 0x000BE830  (1D float lookup)
013A38: 420B  jsr @r2
013A3A: F4FC  fmov fr15,fr4          ; delay slot supplies the axis input
```

Descriptor `0x0AA974` axis `0xC0E24` = `Target Boost Compensation (IAT)_ /
**Intake Temperature**`, breakpoints −20, −10, 0, 10, 20, 40 °C.

Independent second site:

```
040428: D20C  mov.l @(0x04045C),r2   ; = 0xFFFF6364
04042A: FE28  fmov.s @r2,fr14
04043C: D40C  mov.l @(0x040470),r4   ; = 0x000ADC14
04043E: D20D  mov.l @(0x040474),r2   ; = 0x000BE830
040440: 420B  jsr @r2
040442: F4EC  fmov fr14,fr4
```

Descriptor `0x0ADC14` axis `0xD3248` = `Timing Compensation A (IAT) / **Intake
Temperature**`.

Across its traced descriptors, **8 of 8** definition-named axes are Intake
Temperature (`0xD3248`, `0xC0C54`, `0xC0E24`, `0xCC8A8`); **zero** are coolant.

**The decisive detail:** the *same instruction block* at `0x013A06` loads
`0xFFFF6350` separately into FR14 and feeds it to `0xC0C14` "Initial/Max
Wastegate Duty Compensation (ECT) / **Coolant Temperature**". The ROM uses the
two side by side. They cannot both be coolant.

---

## 13. `0xFFFF62DC` is THROTTLE PLATE angle and `0xFFFF64D8` is ACCELERATOR PEDAL angle — **FIXED 2026-07-26**

`ram_reference.txt` had `fuel_rate` and `throttle_raw`; `ImportAE5L600L.java`
additionally had `engine_load_metric` for `0xFFFF62DC`.

Both settle in one function, in adjacent instructions:

```
036094: D280  mov.l @(0x036298),r2   ; = 0xFFFF62DC
036096: F428  fmov.s @r2,fr4         ; FR4 <- throttle
036098: D280  mov.l @(0x03629C),r2   ; = 0xFFFF64D8
03609A: FF28  fmov.s @r2,fr15        ; FR15 <- pedal
...                                    (FR4 is not rewritten on the path below)
0360B0: 8905  bt 0x0360BE
0360BE: D47B  mov.l @(0x0362AC),r4   ; = 0x000AC5D0
0360C0: D279  mov.l @(0x0362A8),r2   ; = 0x000BE830
0360C4: 420B  jsr @r2                ; ---> (Throttle) table, FR4 = 0xFFFF62DC
0360C6: 0009  nop
0360CA: D479  mov.l @(0x0362B0),r4   ; = 0x000AC5E4
0360CC: D276  mov.l @(0x0362A8),r2   ; = 0x000BE830
0360CE: 420B  jsr @r2                ; ---> (Accelerator) table
0360D0: F4FC  fmov fr15,fr4          ; delay slot: FR4 = 0xFFFF64D8
```

| descriptor | axis | definition name | breakpoints |
|---|---|---|---|
| `0x0AC5D0` | `0xCCD88` | `Minimum Primary Open Loop Enrichment (Throttle) / **Throttle Plate Opening Angle**` | 10.93 … 89.06 |
| `0x0AC5E4` | `0xCCDA8` | `Minimum Primary Open Loop Enrichment (Accelerator) / **Accelerator Pedal Angle**` | 0, 20, 40, 60, 80, 100 |

FR4 liveness was checked instruction-by-instruction over `0x036096`–`0x0360C4`:
the only branch in that range is `bt 0x0360BE`, whose *not-taken* path
(`0x0360B2`–`0x0360BC`) ends in `bra 0x0360D2` and skips the lookup entirely.
On the path that reaches the call, FR4 is untouched.

This is the strongest single piece of evidence in this pass: the ROM feeds the
(Throttle) variant and the (Accelerator) variant of the *same table* from those
two addresses in two consecutive calls. Widths: float x18 and float x27.

Second site for the pedal: `0x02F9B8` → descriptor `0x0AC360` → axis `0xCC874`
`Cranking Fuel IPW Compensation (Accelerator) / Accelerator Pedal Angle`.

**Bonus:** this explains a value that never made sense. `ol_condition_checker`
compares `0xFFFF62DC` against 90.0 / 91.0, which the calibration labels call
`OL_Condition_Load_A/B`. Load axes in this ROM span 0.2..3, so 90 was never a
load; it sits just above the top of the 10.93..89.06 throttle axis — a
wide-open-throttle gate.

---

## 14. `0xFFFF6C48` is a diagnostic status BYTE, not battery voltage — **FIXED 2026-07-26**

Width census: **int8 x34, float x0** (13 loads, 21 stores). Every store writes a
nibble-doubled sentinel — `0x00`, `0x33`, `0x55`, `0x77`, `0xAA`, `0xBB`,
`0xDD`, `0xEE`:

```
02C148: E2BB  mov #-69,r2            ; 0xBB
02C14A: D12C  mov.l @(0x02C1FC),r1   ; = 0xFFFF6C48
02C14C: 2120  mov.b r2,@r1
```

Consumption is boolean: `02C11C mov.b @r1,r2 / 02C11E tst r2,r2 / 02C120 bt`.
A voltage does not take eight discrete hand-written values. It reaches zero
lookup axes. Renamed `diag_status_code_6C48`; **which** diagnostic it reports is
UNRESOLVED and deliberately not guessed. Real battery voltage is item 10.

---

## 15. `0xFFFF67EC` is a uint16 DTC maturation COUNTER, not atmospheric pressure — **FIXED 2026-07-26**

Both the width and the name were wrong.

**Width:** 99 of 99 dereferences are `mov.w`, zero `fmov.s` — e.g. `01202A
mov.l @(0x01210C),r6 ; 01202C mov.w @r6,r11`. The same function reads genuine
floats through `fmov.s` from `0xFFFF6624` / `0xFFFF6634`, so the FPU is
available and simply is not used here.

**Name:**

```
023AA2: E000  mov #0,r0
023AA4: D119  mov.l @(0x023B0C),r1   ; = 0xFFFF67E8
023AA6: A00F  bra 0x023AC8
023AA8: 8112  mov.w r0,@(4,r1)       ; reset [0xFFFF67EC] = 0
...
023AAE: 8512  mov.w @(4,r1),r0
023AB0: 640D  extu.w r0,r4
023AB2: 460B  jsr @r6                ; = 0x000BE554
023AB4: E501  mov #1,r5              ; increment by 1
```

`0x0BE554` is the universal saturating u16 increment
(`extu.w/extu.w/add/cmp.hs 0xFFFF/clamp`), verified from bytes.
Threshold pairing: `012076 mov.l @(0x01211C),r2` (= `0x000C0212`) `; 012078
mov.w @r2,r6 ; 01207E cmp/ge r6,r2` — the counter is compared against a uint16
**calibration** at `0xC0212` (= 306). Barometric pressure is not compared
against an integer count.

Neighbourhood census corroborates a counter block: `0xFFFF67E8/EA/EC/EE/F0/F2`
are int16 ×3/×8/×99/×14/×2/×1 with **zero** float accesses anywhere in the run.

Renamed `dtc_maturation_counter_67EC`. Barometric pressure is `0xFFFF6898`
(item 11).

---

## 16. `0xFFFF65C0` is a diagnostic precondition BYTE flag, not throttle position — **FIXED 2026-07-26**

Left flagged CONFLICT by item 9 ("the NAME may still be right"). It is not.

**Width:** 89 of 89 dereferences are `mov.b`, zero float.

**Name:** used as a boolean —
`01573A mov.l @(0x015808),r2 ; 01573C mov.b @r2,r0 ; 015748 cmp/eq #1,r0 ;
01574A bt/s 0x015778`, and `0x015778` zeroes a DTC maturation counter,
skipping the `0x0BE554` increment. Same shape at `0x01F798`, `0x023C7A`,
`0x015DD2`, `0x018972`.

**The struct-offset escape was checked and it fails.** The whole run
`0xFFFF65B7, 65BA, 65BC, 65BD, 65BE, 65BF, 65C0, 65C1 … 65C6` is byte-addressed
at every offset with zero float accesses anywhere in the block, so there is no
float field an offset could point at. `0xFFFF65BD` is already named
`engine_state_byte` in the same file.

Renamed `diag_precondition_flag_65C0`. Which monitor it gates is UNRESOLVED.
Pedal angle is `0xFFFF64D8`, throttle plate angle `0xFFFF62DC` (item 13).

---

## 17. `0xFFFF6254` is a BYTE flag, not MAF — **FIXED 2026-07-26**

Also left flagged CONFLICT by item 9. **Width:** 51 of 51 `mov.b`, zero float.

**Name:** it is set as part of a block initialisation, to the literal 1,
alongside four sibling bytes:

```
01DA98: E001  mov #1,r0
01DA9A: D551  mov.l @(0x01DBE0),r5   ; = 0xFFFF6250
01DA9C: 8052  mov.b r0,@(2,r5)
01DA9E: 8053  mov.b r0,@(3,r5)
01DAA0: 8059  mov.b r0,@(9,r5)
01DAA2: 8055  mov.b r0,@(5,r5)
01DAA4: 8054  mov.b r0,@(4,r5)       ; 0xFFFF6254
01DAA6: D64F  mov.l @(0x01DBE4),r6   ; the uint16 cal at 0xC3078 ...
01DAA8: 6261  mov.w @r6,r2           ; ... into the uint16 at 0xFFFF6250
```

A mass-airflow reading in g/s is not set to the constant 1 alongside four
siblings. Consumption is `cmp/eq #1` (`0x01D5A8`, `0x025148`, `0x01A2BE`).
Neighbourhood: `0xFFFF624C` int8, `0xFFFF6250` int16, `0xFFFF6254` int8,
`0xFFFF6264` int32 — nearest floats are `0xFFFF6270`/`0x6274`, 0x1C–0x20 bytes
away and unreachable as a field of this base.

Renamed `flag_6254`. **The real MAF variable is NOT identified and was not
guessed** — no axis in either definition XML is named MAF / mass air / airflow,
so the axis-name method has nothing to vote against. See item 23.

---

## 18. `0xFFFF8C98` is a uint16 DTC counter struct, not a timing float workspace — **FIXED 2026-07-26**

**Width:** 5 accesses, all `mov.w`, zero float.

```
055F74: D157  mov.l @(0x0560D4),r1   ; = 0xFFFF8C98
055F76: 8511  mov.w @(2,r1),r0
055F78: 640D  extu.w r0,r4
055F7A: 420B  jsr @r2                ; = 0x000BE554 (saturating u16 increment)
055F7C: E501  mov #1,r5
...
055FA2: 6611  mov.w @r1,r6           ; the base word itself
055FA4: 420B  jsr @r2
055FA6: 646D  extu.w r6,r4
055FAC: 2101  mov.w r0,@r1
055FB0: 2121  mov.w r2,@r1           ; reset arm, r2 = 0
```

The `+2` counter is compared against the uint16 calibration at `0xD61C8`
(`0x055F8C`) and the verdict written as a byte to `+8` (`0x055F96`). Struct
members: `+0` int16 ×5, `+2` int16 ×1, `+4` int16 ×14, `+6` int16 ×1, `+8` int8
×7 — a counter/flag struct.

The "(float)" claim rested entirely on the note *"Adjacent to
timing_workspace_A"*. **Adjacency is not evidence.** The float at `0xFFFF8C88`
is *before* the base, not at an offset from it. Renamed `dtc_counter_struct_8C98`.

---

## 19. `0xFFFF8CFC` is a BYTE flag inside the knock struct, not a float workspace — **FIXED 2026-07-26**

5 accesses, all `mov.b`, zero float.
`056CCC mov #1,r2 ; 056CCE mov.l @(0x056D90),r6 (= 0xFFFF8CFC) ; 056CD0
mov.b r2,@r6`, after a chain of byte tests on `0xFFFF366C`, the calibration byte
at `0xD6177`, and `0xFFFF307C`. Loads are `cmp/eq #1` / `tst`.

**This is the one address where the "byte field inside a float struct" escape
was genuinely available, and it still fails.** `0xFFFF8CE8`, `8CEC`, `8CF0`,
`8CF8` *are* float, and `ram_reference.txt` correctly calls `0xFFFF8CE0` a
116-byte knock/timing struct. Floats do live in this struct — just not at
`+0x1C`. Those 4 bytes are byte-accessed 5/5 times and `0xFFFF8D04` beside them
is int8 too. Renamed `knock_struct_flag_8CFC`.

---

## 20. `0xFFFF4254` is a BYTE flag, not an AFR/lambda workspace — **FIXED 2026-07-26**

9 accesses, all `mov.b` (7 stores, 2 loads), zero float. The only values ever
written are the literals 0 and 1:

```
0089DE: E400  mov #0,r4
0089EA: D132  mov.l @(0x008AB4),r1   ; = 0xFFFF4254
0089EC: 2140  mov.b r4,@r1           ; clear, in a run that also zeroes
                                     ; 0xFFFF4237 and 0xFFFF4252
008D96: E301  mov #1,r3
008D98: D220  mov.l @(0x008E1C),r2   ; = 0xFFFF4254
008D9A: 2230  mov.b r3,@r2           ; set
```

A lambda ratio is a continuous float. The whole run `0xFFFF4246, 4247, 4248,
4252, 4253, 4254, 4255, 425D, 425E` is int8 and `0xFFFF4258`/`425A` are int16 —
**no float anywhere**, so no offset can rescue the claim. `ram_reference.txt`
already names `0xFFFF425F` `injection_state_flag`, i.e. a known byte-flag
cluster. Renamed `flag_4254`; the specific meaning is UNRESOLVED and deliberately
not named after a quantity.

---

## 21. `0xFFFF61CC` was a FALSE CONFLICT — the tool matched its own correction — **FIXED 2026-07-26**

`docs/verification-status.md` flagged `0xFFFF61CC` CONFLICT. The file was
already right: item 9 had corrected it to *"BYTE array of diag monitor status.
26 int8 accesses, ZERO float. NOT speed."*

`scripts/coverage_map.py` contradiction test (a) fires on
`re.search(r'\bfloat\b', claim_text, re.I)` over name + description. **The word
`float` inside the corrective phrase "ZERO float" matched.** The tool flagged the
correction as the error.

Fixed on the data side: the description now reads "zero FP accesses". Re-derived
independently for this commit and the existing line is confirmed — 26
dereferences, all `mov.b`, zero `fmov.s`; neighbours `0xFFFF61CC/CD/CE/CF/D0` are
int8 ×26/×7/×7/×13/×7 (a contiguous byte array); stores at `0x1BDFE`, `0x1BE4E`,
`0x1BE78`, `0x1BEA2`, `0x1BF10` are all `mov.b`.

**The tool-side fix was NOT applied** — see item 23, tool defect (d). Changing
the measurement instrument in the same commit as the measurement would make the
before/after coverage numbers unattributable.

---

## 22. Five RAM variables identified for the first time — **ADDED 2026-07-26**

None of these appeared in `ram_reference.txt`. All are tuning-relevant.

### `0xFFFF8558` = REQUESTED / CALCULATED ENGINE TORQUE — the Target Boost X axis

```
0139FE: D235  mov.l @(0x013AD4),r2   ; = 0xFFFF8558
013A00: F428  fmov.s @r2,fr4
013A02: D235  mov.l @(0x013AD8),r2   ; = 0xFFFF6624 (rpm)
013A04: F528  fmov.s @r2,fr5
013A1C: D433  mov.l @(0x013AEC),r4   ; = 0x000AA9F0
013A1E: D234  mov.l @(0x013AF0),r2   ; = 0x000BE8E4
013A20: 420B  jsr @r2
```
Descriptor `0x0AA9F0` axis0 `0xC12D8` = `Target Boost_ / **Requested Torque**`
(0, 100, 170, 200, 240, 280, 310, 320, 330, 340, 350); axis1 `0xC1304` =
`/ Engine Speed`. **This is the RAM variable that selects the Target Boost
column.** The same function then folds in the ECT, IAT and Atm. Pressure
compensations. float ×6 + int32 ×1.

### `0xFFFF5CA0` = BOOST ERROR (target − actual) — the Turbo Dynamics input

Reached as a struct field; **zero** pool literals, so it is invisible to any
literal-only trace:

```
013BA8: D559  mov.l @(0x013D10),r5   ; = 0xFFFF5D18
013BAE: E088  mov #-120,r0           ; SIGN-EXTENDED
013BB0: FE56  fmov.s @(r0,r5),fr14   ; => *(0xFFFF5D18-120) = *(0xFFFF5CA0)
```
FR14 is not rewritten anywhere in `0x013BB2`–`0x013C02` (checked instruction by
instruction). Three calls follow, each with delay slot `fmov fr14,fr4`:

| site | descriptor | axis | definition name |
|---|---|---|---|
| `0x013C02` | `0x0AA914` | `0xC0D04` | `Turbo Dynamics Proportional / **Boost Error**` (−160…160) |
| `0x013C32` | `0x0AA928` | `0xC0D3C` | `Turbo Dynamics Integral Negative / **Boost Error**` |
| `0x013C7C` | `0x0AA93C` | `0xC0D74` | `Turbo Dynamics Integral Positive / **Boost Error**` |

3 of 3 named axes agree. **Read the `mov #-120` as unsigned and you land on
`0xFFFF5DA0`** — a plausible-looking wrong address that is self-consistent at
every site. That is the exact failure class item 7 documents; see item 23,
tool defect (a).

### `0xFFFF62E4` = THROTTLE ANGLE CHANGE — the tip-in trigger

`03A9BC mov.l @(0x03AA70),r2 (= 0xFFFF62E4) ; 03A9BE fmov.s @r2,fr4` (FR4 not
rewritten before the call) `; 03A9D0 jsr 0x0BE830` → descriptor `0x0AD368`, axis
`0xCED08` = `Throttle Tip-in Enrichment A / **Throttle Angle Change**`
(0 … 31.3). The alternate branch reaches `0xCED74` (Tip-in Enrichment B),
selected by the byte at `0xFFFF844F`.

Note `ram_reference.txt:111` puts `throttle_delta_pos` at `0xFFFF7D68`, which
feeds only `0xC43CC`/`0xC43E4` (0..0.25) — a different, much smaller quantity.

### `0xFFFF7324` = LAST CALCULATED BASE PULSE WIDTH

`038DCE mov.l @(0x038E14),r2 (= 0xFFFF7324) ; 038DD0 fmov.s @r2,fr4 ; 038DD8
jsr 0x0BE8E4` with delay `fmov fr15,fr5` (FR15 = `[0xFFFF6624]` rpm) →
descriptor `0x0AD738`, axis0 `0xD0760` = `Per Injector Pulse Width Compensation
A / **Last Calculated Base Pulse Width**` (1000 … 16000 = 1 … 16 ms), axis1
`0xD07A4` = `/ Engine Speed`. Repeated at `0x038DE6`/`0x038DF2`/`0x038DFE` for
compensations B/C/D — 4 of 4 named axes agree.

### `0xFFFF7F4C` = ENGINE SPEED (the base-timing / knock-advance copy)

`040160 mov.l @(0x040354),r12 (= 0xFFFF7F60) ; 040174 mov #-20,r0 ; 040176
jsr @r14 (= 0x0BE8E4) ; 040178 fmov.s @(r0,r12),fr5` ⇒ `0xFFFF7F60-20 =
0xFFFF7F4C` → descriptor `0x0AE31C` axis1 `0xD46CC` = `Base Timing Primary
Cruise / **Engine Speed**`. Six further sites give six more Engine Speed axes
(`0xD488C`, `0xD4A4C`, `0xD4C0C`, `0xD58BC`, `0xD5A7C`); 0 dissent.

---

## 23. NOT corrected — insufficient evidence, and what would settle each

This project has been burned four times by corrections applied in the wrong
direction. Everything in this section stays as it is until the named evidence
exists.

### `0xFFFF69F0` — the "Real IAT" claim is NO LONGER SETTLED

Item 9 asserted *"Real IAT is `0xFFFF69F0`"*. Item 12 shows `0xFFFF6364` is the
address every definition-named Intake Temperature axis actually reads.
`0xFFFF69F0` reaches **zero** definition-named axes (its only axis, `0xC4514`,
is an unnamed 0..1 ratio at four sites), and its only two literal-pool stores are
not sensor-like:

```
0273E0: F89D  fldi1 fr8              ; 1.0
0273E2: D23F  mov.l @(0x0274E0),r2   ; = 0xFFFF69F0
0273E6: F28A  fmov.s fr8,@r2         ; set to exactly 1.0
```
and `0x0275B4`–`0x0275C8` reads it, adds the calibration float at `0xC41F4`,
clamps with `0xBE970` against `0xC41F8`, and stores back — a ramp-to-limit.

**NOT renamed.** The evidence identifies which address the cal tables read, not
which address is "the" IAT. `ram_reference.txt` now carries the doubt explicitly
instead of the confident cross-reference.
*What would settle it:* the store path (a `fmov.s FRm,@(R0,Rn)` or
pointer-mediated write that a literal back-trace does not catch), or a log
correlating `0xFFFF69F0` against `0xFFFF6364`.

### Medium-confidence identities held back

| address | one traced named axis | why not applied |
|---|---|---|
| `0xFFFF4150` | `Ignition Dwell / Engine Speed` (item 10, same instruction pair) | single site; float ×7 |
| `0xFFFF6634` | `Idle Speed Stability A / Engine Speed Delta` (−50…50) | 2 sites |
| `0xFFFF89C8` | `Idle Speed Stability A / Idle Speed Error` (−150…600) | 1 site |
| `0xFFFF40E0` | `Front Oxygen Sensor Scaling / Front Oxygen Sensor` (−1.3…0.74 mA) | 1 site; contradicts the existing `ATU_output_ctrl` name (float ×4 from 5 literals argues against a hardware register, but one site is not a family) |
| `0xFFFF63C0` | `MAF Compensation (IAT) / Mass Airflow` (1.6…290 g/s) | 1 site, computed address |
| `0xFFFFA198` | none — 36 hits, all RPM-shaped envelopes, **zero named** | envelope only |

*What would settle these:* more sites, i.e. more **named axes** — see the
binding limit below.

### Genuinely unresolved

* **`0xFFFF63C4` `ect_compensation`** — a real three-way split. Its 9 traced
  hits give `Intake VVT Error` (`0xCF9EC`), `Exhaust VVT Error` (`0xD11D0`) and
  `Mass Airflow` (`0xCE618`). Either it is a reused scratch slot with different
  contents at different call sites, or a linear sweep is carrying a stale FR tag
  across a basic-block boundary. Nothing supports "ECT compensation".
  *What is missing:* per-function control-flow-aware tracing, not a linear sweep.
* **`0xFFFF63CC` `ram_ECT`** — one named hit, the `Smoothed MAF` X axis
  `0xD9280` (20…44 g/s) of the table bound in item 26. Its other envelopes
  (0…75, 10…50, 20…44, 0…60) are temperature-compatible *and*
  time/percentage-compatible. Neither confirmed nor corrected.
* **`0xFFFF5FFC` `io_state_register`** — float ×22 from 16 literals, feeding 12
  numeric lookup axes spanning 0..250. An I/O state register that is only ever
  read as a float and used as a table index is mislabelled; all 12 axes are
  unnamed, so the replacement is unknown.
* **The real MAF/airflow variable** (item 17). *What is missing:* an axis named
  MAF / mass air / airflow in the definition XMLs. Do not guess.
* **Which monitor each settled byte flag belongs to** — `0xFFFF4254`,
  `0xFFFF6254`, `0xFFFF65C0`, `0xFFFF8CFC`, `0xFFFF6C48` — and which DTC the
  counters `0xFFFF67EC` and `0xFFFF8C98` mature. The replacement names are
  deliberately neutral for that reason.
* **Unmapped calibration thresholds.** `0xC0212` (uint16 306, paired with the
  `0xFFFF67EC` counter), `0xD61C8` (paired with `0xFFFF8C98+2`), `0xC3078`
  (loaded into `0xFFFF6250`), `0xD6177` (byte, gates `0xFFFF8CFC`). None has a
  definition entry. Adding them would give future runs a threshold-pairing
  handle on the whole diagnostic block.

### Tool defects found, recorded, NOT applied in this commit

Deliberately deferred: `scripts/coverage_map.py` is the instrument that produces
the before/after coverage numbers. Changing it in the same commit as the data
would make the delta unattributable. Each is verified from ROM bytes.

**(a) `coverage_map.py:461` — `mov #imm,Rn` sign-extension.**
`elif hi == 0xE: reg[n] = w & 0xFF`. SH-2E **sign-extends** the 8-bit immediate.
Latent today only because the tracer nulls `fmov.s @(R0,Rm),FRn` so `R0` never
reaches an address computation; it goes live the moment anyone extends the trace.
Concretely: `0x013BAE mov #-120,r0` must give −120, not +136. Getting it wrong
puts boost error at `0xFFFF5DA0` instead of `0xFFFF5CA0` — wrong by exactly 256,
consistently, at every site.

**(b) `_TYPECODE_WIDTH` (line 351) is incomplete.** `0x0BE830` dispatches on the
byte at descriptor+2 (`0BE83C mov.b @(2,r4),r0 / 0BE840 mova / 0BE842
mov.l @(r0,r3),r2`) through a **five**-entry table at `0x0BE860`, read from ROM as
`0xBEACC, 0xBEB20, 0xBEB6C, 0xBEAE4, 0xBEB00` = float, uint8, uint16, **signed
int8**, **signed int16**. Add `0x0C00 -> 1` and `0x1000 -> 2`.

**(c) Descriptor typecode is DEAD for six of the eight lookups.** `0x0BE874`,
`0x0BE88C`, `0x0BE8AC`, `0x0BE8C4`, `0x0BE928`, `0x0BE944` **hardcode** the cell
width and never read descriptor+16 — verified: `0BE8AC … 0BE8B6 bsr 0x0BEB6C`
(the u16 cell fetch, `0BEB6E shll r0 / 0BEB74 mov.w @r1+,r0`), and `0BE944 …
0BE94E bsr 0x0BEC78 … 0BE956 extu.w r0,r0`. Descriptors consumed by these carry
a **dead** `0x0000` typecode.

This is why `0xD106C` (Injector Latency) and `0xD3C2C` (Rough Correction
Learning Delay) were flagged CONFLICT. **They are false conflicts — the
definitions are right.** `0xD106C`: 15 uint16 = 12588/6857/4499/3225/2693 ×3
→ ×0.00025 = 3.147/1.714/1.125/0.806/0.673 ms, textbook dead time falling with
voltage across the 6.5…16.5 V axis; at 4 bytes/cell the 60-byte extent would
overlap the next descriptor's axis at `0xD108C`. `0xD3C2C`: 10 uint16 = stock
32,32,32,32,40,48,56,64,72,80 and 20.19b 16,16,16,16,20,24,28,32,36,40 (exactly
halved — a coherent edit); as float the same bytes are 2.9e-39 denormals, and
10×2 = 20 bytes abuts the next descriptor's data at `0xD3C40` exactly.

*Fix:* back-trace the descriptor through the pool (D1 already does this) and
suppress the bytes/cell claim when the consumer is one of the six
width-hardcoded entry points. 63 pool references vs 322 to the
typecode-dispatching `0x0BE830`/`0x0BE8E4`.

**(d) Contradiction test (a) matches prose, not type annotations** (item 21).
*Fix:* require the word inside the parenthesised type slot, which is how every
genuine claim in `ram_reference.txt` is written — `(float)`, `(float, g/s)`,
`(float, -40..120 C)` — e.g. `re.search(r'\(\s*(?:[^)]*,\s*)?float\b', ...)`.

**(e) D3 follows only two of the eight lookup entry points.** `trace_axis_feeds`
knows `0x0BE830` and `0x0BE8E4`. Every table whose cells are integers is
invisible to it — which is exactly why the Injector Latency battery-voltage feed
never appeared. The printed headline "93 RAM variables" also double-counts:
it is `len(fr4) + len(fr5)` (line 688), and variables appearing in both are
counted twice.

### The binding limit on this whole method

The definition XMLs name only **211 of the ~780 descriptor axes**. Every unnamed
axis is a lost vote, and roughly 60 traced variables reach only unnamed axes and
therefore get envelope evidence at best. **Naming more axes in
`definitions/AE5L600L*.xml` converts directly into settled RAM identities** and
is higher-leverage than any further tracer work.

---

## 24. `0xC0BCC` was declared uint16 but the ROM reads it as a float — **FINDING STANDS, EDIT REVERTED**

> **Status 2026-07-26:** the XML edit was applied and then **reverted** at the
> owner's request — ECUFlash round-trips these files, so repo-side edits are
> lost on its next save and the two copies silently diverge. The *finding*
> below is unaffected and verified from bytes; only the edit was rolled back.
> `c0bcc` still displays 1.00 g/rev in ECUFlash where the true value is 1.70.
> Deliberately left alone: not a table this project tunes.

`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml`, table
"Boost disable during fuel cut-Load threshold", had
`scaling="EngineLoad(g/rev)"` — a **uint16** scaling
(`32BITBASE.xml:79`, toexpr `x*.00006103516`).

This address is reached by a **raw literal**, not a descriptor: `0x0C0BCC`
appears exactly once in the pools, at `0x014268`.

```
0141DE: D21D  mov.l @(0x014254),r2   ; = 0xFFFF620C  manifold pressure
0141E0: FE28  fmov.s @r2,fr14
0141E2: D21D  mov.l @(0x014258),r2   ; = 0xFFFF63F8  ENGINE LOAD
0141E4: FF28  fmov.s @r2,fr15
0141E6: D21D  mov.l @(0x01425C),r2   ; = 0xFFFF6624  rpm
0141E8: FC28  fmov.s @r2,fr12
0141F0: D61C  mov.l @(0x014264),r6   ; = 0x000C0BC8
0141F2: F868  fmov.s @r6,fr8
0141F4: F8E5  fcmp/gt fr14,fr8       ; vs MAP
0141FA: D61B  mov.l @(0x014268),r6   ; = 0x000C0BCC
0141FC: F868  fmov.s @r6,fr8         ; <-- FLOAT read
0141FE: F8F5  fcmp/gt fr15,fr8       ; vs ENGINE LOAD
014202: D61A  mov.l @(0x01426C),r6   ; = 0x000C0BD0
014204: F868  fmov.s @r6,fr8         ; vs rpm
```

The two siblings read exactly the same way were **already** declared float
(`c0bc8` barpressureabsolute, `c0bd0` LCRPM). Only `c0bcc` was not.

Bytes at `0xC0BCC` = `3F D9 99 99` = float **1.70 g/rev**. Read the declared way
(uint16 `0x3FD9` × .00006103516) it showed **1.00 g/rev** — a plausible-looking
number, which is why the error survived.

**Fix applied:** `scaling="g/rev"` (`32BITBASE.xml:250`, float, toexpr `x`).
Identity toexpr is required: the code compares the raw float against the raw
float at `0xFFFF63F8`. The shared base scaling `EngineLoad(g/rev)` was **not**
touched. Displayed value goes 1.00 → **1.70 g/rev**.

This function is also the threshold-pairing corroboration for three settled
identities at once: MAP → `0xFFFF620C`, load → `0xFFFF63F8`, RPM → `0xFFFF6624`.

---

## 25. `0xD6214` was declared float but the ROM reads it as uint16 — **FINDING STANDS, EDIT REVERTED**

> **Status 2026-07-26:** as item 24 — the XML edit was reverted; the
> byte-level finding below is unaffected.

Table "Idle Airflow Min Target Decel Initial Idle Activation Max Mode Counter"
inherited `scaling="rawecuvalue"` from `32BITBASE.xml:5373`, which is **float**.

Never reached by a descriptor — only by raw literals (pool slots `0x50998`,
`0x50C98`, `0x50DB8`). All six dereference sites are `mov.w`:

```
0507CA: D273  mov.l @(0x050998),r2   ; = 0x000D6214
0507CC: 6621  mov.w @r2,r6
0507CE: 3062  cmp/hs r6,r0           ; unsigned compare against a counter
...
050CF0: D631  mov.l @(0x050DB8),r6
050CF2: 6261  mov.w @r6,r2
050CF4: 662D  extu.w r2,r6
050CF6: 3563  cmp/ge r6,r5
```
plus `0x0507DC`, `0x050B2C`, `0x050B44`, `0x050D0E`. **Zero `fmov.s`.**

Bytes `0xD6214` = `00 12` = uint16 **18 counts**. Read the declared way the four
bytes `00 12 00 08` are float 1.653e-39 — a **denormal** the ECU never uses — and
the 4-byte extent also swallowed the separate uint16 at `0xD6216` (= 8), which is
why `defs.covering(0xD6216)` returned this table.

**Fix applied:** a new local scaling `rawecuvalue(uint16)` (identity toexpr,
uint16) and `scaling="rawecuvalue(uint16)"` on the table. The base `rawecuvalue`
was **not** touched — 50 base tables reference it and they are genuinely float.
Displayed value goes 0.0 → **18 counts**.

*Side effect:* `0xD6216` (uint16 = 8) is freed and becomes an honest UNMAPPED
word needing its own table.

---

## 26. New table binding: Front AF Sensor Smoothing Table at `0xD92A0` — **PROPOSED, NOT IN THE XML**

> **Status 2026-07-26:** the binding was added and then **reverted** with the
> rest of the definition edits. The geometry evidence below stands; re-apply
> it in ECUFlash's UI rather than the repo XML if it is wanted.

`0xD92A0` was UNMAPPED. Descriptor `0x0AF4C4`, raw bytes:

```
00 04 00 04 | 00 0D 92 80 | 00 0D 92 90 | 00 0D 92 A0 | 00 00 00 00
counts 4 x 4 | axis1 d9280 | axis2 d9290 | data d92a0 | typecode 0x0000 (float)
```

`32BITBASE.xml:5291` declares `Front AF Sensor Smoothing Table` as 3D with
X axis "Smoothed MAF" (4 elements, `g/s`) and Y axis "Engine Load"
(4 elements, `g/rev`). Byte checks against that template:

* axis1 = 20, 26, 32, 44 → plausible g/s
* axis2 = 0.6, 0.75, 0.975, 1.2 → g/rev, matching the load range exactly
* data = 0.05 … 0.90 → through `SmoothingFactor` toexpr `(x*(-100))+100` =
  10 % … 95 %, inside the range the base description warns about
  ("DO NOT SET TO 100% or higher")

**Verified against code, not geometry alone.** The descriptor has exactly one
pool reference (`0x058A54`), and its consumer is:

```
058946: D241  mov.l @(0x058A4C),r2   ; = 0xFFFF63CC
058948: F428  fmov.s @r2,fr4         ; FR4 -> axis1 (Smoothed MAF)
05894A: D241  mov.l @(0x058A50),r2   ; = 0xFFFF63F8  ENGINE LOAD (settled item 9)
05894C: F528  fmov.s @r2,fr5         ; FR5 -> axis2 (Engine Load)
05894E: D441  mov.l @(0x058A54),r4   ; = 0x000AF4C4  descriptor
058950: D241  mov.l @(0x058A58),r2   ; = 0x000BE8E4  2D float lookup
058952: 420B  jsr @r2
058958: F20A  fmov.s fr0,@r2         ; result -> 0xFFFF8DE0
```

The settled engine-load address lands on the axis the base names "Engine Load".
That is the same mechanical check that settled item 9, applied in reverse.

**Caveat recorded in the XML:** the FR4 side comes from `0xFFFF63CC`, whose own
identity is UNRESOLVED (item 23). That does not affect the binding, only the
interpretation of the X axis.

No other proposal from the block triage was applied. Everything else in that
pass was geometry-only, and geometry without a code-verified axis feed is not
enough to name a table here.

---

## 27. Five verified defects in `coverage_map.py` — **FIXED 2026-07-26**

The flag tool itself had bugs, two of which manufactured **false** CONFLICTs.
Found during the semantic-layer pass and deliberately reported rather than
patched mid-run; fixed afterwards. `CONFLICT` went **3 → 0** and the RAM→axis
trace broadened from 93 variables / 572 sites to **98 / 638**.

| # | Defect | Effect |
|---|---|---|
| a | `mov #imm,Rn` read unsigned | SH-2E **sign-extends**. `mov #-120,r0` became +136, shifting computed RAM addresses by exactly 256 — self-consistently, so it looked right. Latent, would have gone live on any trace extension. Same class as item 7. |
| b | `_TYPECODE_WIDTH` missing two cases | The dispatch table at `0x0BE860` has **five** entries — float, uint8, uint16, **signed int8, signed int16**. `0x0C00`→1 and `0x1000`→2 were dropped. |
| c | Dead typecodes treated as width claims | Six of the eight lookup routines (`0xBE874/88C/8AC/8C4/928/944`) **hardcode** cell width and never read the descriptor typecode, so those descriptors carry a dead `0x0000` — which decodes as "4 bytes/cell, float". **Caused both remaining table conflicts.** Now the tool records which routine consumes each descriptor and suppresses the claim when every consumer is width-hardcoded. |
| d | `float` matched corrective prose | The float-vs-access-width test matched the word inside *"NOT a float"* / *"0 float accesses"*, so every address just corrected re-flagged itself against its own correction note. Now requires the parenthesised type slot: `(float)`, `(float, g/rev)`. |
| e | Trace followed only 2 of 8 lookup routines | Every **integer-celled** table was invisible — which is why the Injector Latency battery-voltage feed (`0xFFFF4130`) never appeared. |

Defect (c) is the instructive one: the tool was reading a field the ROM's own
code never reads. `0xD106C` (Injector Latency_) and `0xD3C2C` (Rough Correction
Learning Delay) were **correct all along** and were nearly "corrected" into being
wrong — a fifth wrong-direction correction, caught by the agent refusing to
apply a fix it could not fully justify.

Both now read `VERIFIED-BYTES` with an explicit note naming the consuming
routine, so the reasoning is visible rather than silently suppressed.

---

# Third pass, 2026-07-27 — items 28 to 35: the MAF hunt, and the deferred cases

Item 23 left eleven identities deferred and said the axis-name method had hit its
binding limit (the XMLs name only ~211 of ~780 descriptor axes). Two **new
instruments** broke that limit. Neither depends on a definition axis *name*, so
both can be used to arbitrate when the axis names themselves are wrong — which,
for the first time in this project, turned out to matter.

### Instrument A — the SSM getter table at `0x06423C`

`docs/ssm-read-patch.md` documents that the *stock* SSM handler bounds-checks the
requested "address" against 848 and uses it as an **index into a function-pointer
table at `0x06423C`**. Those 848 getters had never been read. Each is a tiny leaf:

```
05D3AC  sts.l pr,@-r15
05D3AE  mov.l @(0x05D5B8),r2   ; = 0xFFFF63C4      <-- the RAM address
05D3B0  fmov.s @r2,fr4         ; FR4 = value
05D3B2  mov.l @(0x05D598),r2   ; = 0x000BE5D8
05D3B4  fldi0 fr6              ; FR6 = offset = 0.0
05D3B6  mova @(0x05D5BC),r0    ; -> 0.01
05D3B8  jsr @r2
05D3BA  fmov.s @r0,fr5         ; delay slot: FR5 = scale = 0.01
```

and `0x0BE5D8` / `0x0BE5A8` are both `clamp_u16(round((FR4 - FR6) / FR5))`,
verified from bytes (`fsub fr6,fr4` / `fdiv fr5,fr4` / `fadd 0.5` / `ftrc` /
clamp against `0x0000FFFF` and 0).

**The address a getter reads is the ECU's own copy of that logged quantity, and
the offset/scale pair is its unit conversion.** Four settled identities reproduce
exactly, which is the self-check:

| PID | getter | RAM | offset / scale | agrees with |
|---|---|---|---|---|
| `0x0E`/`0x0F` | `0x05D334` | `0xFFFF6624` | 0 / 0.25 | settled RPM; `logcfg` `x,4,/` |
| `0x29` | `0x05D4F8` | `0xFFFF64D8` | 0 / 0.392157 | settled pedal (item 13); `logcfg` `x,100,*,255,/` |
| `0x0D`, `0x24` | `0x05D31E`, `0x05D4BC` | `0xFFFF620C` | 0 / 7.5006 | settled MAP (item 9) |
| `0x1C` | `0x05D43E` | `0xFFFF4130` | 0 / **0.08** | settled battery voltage (item 10) |

Four for four, from an instrument that was not used to derive any of them.

### Instrument B — threshold pairing against named calibration **tables**

Item 9 used threshold pairing against *scalars*. Extending it to definition-named
**tables** (`scripts/defs.py` supplies the name *and* the scaling) is much
stronger, because the scaling states the units.

---

## 28. `0xFFFF63C4` is **MASS AIRFLOW (g/s)** — the MAF variable, found at last — **FIXED 2026-07-27**

`ram_reference.txt` and `ImportAE5L600L.java` called it `ect_compensation`. Item
23 listed it under "genuinely unresolved" with a three-way axis split.

**Proof 1 — SSM.** Getter-table entry `0x13`/`0x14` is SSM *Mass Airflow*
(`logs/logcfg.txt`: `paramname = MAF`, `paramid = 0x000013`, `databits = 16`,
`scalingrpn = x,100,/`). Its getter `0x05D3AC` is quoted in full above: it reads
`0xFFFF63C4` with offset 0 and scale 0.01, so the transported word is
`value * 100` and `logcfg`'s `/100` returns **`value` in g/s unchanged**.

**Proof 2 — threshold pairing.**

```
034D52: D245  mov.l @(0x034E68),r2   ; pool 034E68 = 0xFFFF63C4
034D54: F828  fmov.s @r2,fr8         ; FR8 = mass airflow
...                                    (FR8 not rewritten; only int ops + branches)
034D76: D240  mov.l @(0x034E78),r2   ; = 0x000CC074
034D78: F928  fmov.s @r2,fr9
034D7A: F985  fcmp/gt fr8,fr9        ; T = (FR9 > FR8), i.e. MAF < threshold
034D7E: D23F  mov.l @(0x034E7C),r2   ; = 0x000CC078
034D8A: D23D  mov.l @(0x034E80),r2   ; = 0x000CC07C
```

`0xCC074` is the definition table **`A/F Learning #1 Airflow Ranges`**, scaling
`MassAirflow(g/s)1`, values **5.6 / 10.0 / 50.0**. The block is a 4-bin airflow
classifier gated by `0xCC070` = 1.6 and `0xCC080` = 80, result written to
`0xFFFF787F` — already named `afl_airflow_range_idx` in the corpus.

**Proof 3 — the producer.** See item 29: `0xFFFF63C4` is written as
`min(MAF x IATcomp, MAF Limit (Maximum))`, and `MAF Limit (Maximum)` (`0xC3100`)
is stock **300.0 g/s**.

**Proof 4 — the logs.** `logs/7-26 20.19b/` MAF spans **2.40 … 296.24 g/s**; the
widest axis `0xFFFF63C4` feeds is **0..300**.

### The three-way split is resolved — and it was NOT a tracer artefact

Item 23 offered two explanations and said control-flow-aware tracing would
decide. It decided against both: the split survives, because **two of the three
axis NAMES are wrong in `32BITBASE.xml`.**

```
031DD0: D25A  mov.l @(0x031F3C),r2   ; pool 031F3C = 0xFFFF63C4
031DD2: FE28  fmov.s @r2,fr14        ; FR14 = mass airflow   (loaded ONCE)
031DD4: D254  mov.l @(0x031F28),r2   ; = 0xFFFF6624 rpm
031DD6: FF28  fmov.s @r2,fr15
031E16: F4EC  fmov fr14,fr4  / 031E18: 4A0B jsr @r10 / 031E1A: F5FC fmov fr15,fr5
031E36: F4EC  fmov fr14,fr4  / 031E38: 4A0B jsr @r10 / 031E3A: F5FC fmov fr15,fr5
031E6A: F4EC  fmov fr14,fr4  / 031E6C: 4A0B jsr @r10 / 031E6E: F5FC fmov fr15,fr5
```

FR14 is written exactly once, at `0x031DD2`, and never again in the function;
FR12–FR15 are callee-saved and were spilled at entry (`0x031DC4`–`0x031DCA`), so
the three intervening `jsr`s cannot clobber it. The three descriptors decode as:

| desc | counts | axis0 (fed by FR14) | definition name for axis0 | axis1 (fed by FR15 = RPM) |
|---|---|---|---|---|
| `0x0AD620` | 10 x 9 | `0xCF9EC` | `Intake Duty Correction A / **Intake VVT Error**` | `0xCFA14` Engine Speed 650…3600 |
| `0x0AD848` | 10 x 9 | `0xD11D0` | `Exhaust Duty Correction A / **Exhaust VVT Error**` | `0xD11F8` Engine Speed 650…3600 |
| `0x0AD864` | 8 x 9 | `0xD12D0` | (unnamed) | `0xD12F0` |

**One value cannot be both the intake VVT error and the exhaust VVT error.** The
descriptors match the project XML's own bindings exactly (data `0xCFA38` /
`0xD121C`, axes `0xCF9EC` / `0xD11D0`), so the *tables* are bound correctly and
only the axis **labels** are wrong. Both axes read `4, 6, 10, 15, 20, 25, 30, 40,
60, 80` — impossible as cam phase error (authority is ~50 crank degrees; 60 and 80
would be unreachable), and entirely ordinary as g/s across the 650…3600 RPM
sibling axis. Intake/Exhaust Duty Correction A are **f(mass airflow, engine
speed)**.

This is the first case where the axis-name method's own input was shown wrong,
and it is exactly why Instruments A and B matter: the axis-name vote here was 1
for MAF and 2 against, and the *minority* was right.

> **The definition XMLs were NOT edited.** ECUFlash owns them (items 24–26). The
> observation is recorded here and in `ram_reference.txt` only.

Renamed `mass_airflow_gps` in `ram_reference.txt` and `ImportAE5L600L.java` —
**all three duplicate `labelComment` blocks** (`ect_compensation` appeared 3x;
per item 1, a later stale block silently overwrites the corrected one in Ghidra).

---

## 29. The complete MAF pipeline — **ADDED 2026-07-27**

Every step re-derived from `rom/ae5l600l.bin` bytes.

```
0xFFFF4042  uint16 ADC counts        <- SSM PID 0x1D source (getter 0x05D454)
   |  004A32 mov.w @r4,r4 ; 004A3E float fpul,fr3 ; 004A44 fmul fr2,fr4
   |  FR2 = *(0x004A80) = 7.629394531e-05 = 5.0/65536      => VOLTS (never stored)
   v
   |  004A42 jsr 0x0BE830 with r4 = 0x0AF45C
   |    descriptor 0x0AF45C = count 54 / axis 0xD8BC4 / data 0xD8C9C
   |    == definition "MAF Sensor Scaling" (54 g/s) over axis "MAF sensor"
   |       (54 volts, 0.898 .. 5.000)   <-- element counts match exactly
   v
0xFFFF40B4  instantaneous g/s        004A46 mov.l @(0x004A8C),r2 ; 004A4C fmov.s fr0,@r2
   |  0203E0 -> 0xFFFF63B4 -> 0xFFFF6424
   v
0xFFFF63B8 / 0xFFFF63BC   2-entry sample shift register (0x01FF00-0x01FF14)
   |  01FF2A fadd fr9,fr8 ; 01FF30 fmul fr4,fr8 with *(0x020090) = 0.5
   v
0xFFFF63C0  = 0.5*(63B8+63BC)        01FF34 fmov.s fr8,@(r0,r1)  r1=0xFFFF6430 r0=-112
   |  01FF3A fmov.s @(r0,r1),fr5 ; 01FF3E jsr 0x0BE8E4 with r4 = 0x0AAFE8
   |    descriptor 0x0AAFE8 = counts 5 x 8 / axis0 0xC3B7C / axis1 0xC3B90 / data 0xC3BB0
   |    axis1 0xC3B90 == "MAF Compensation (IAT) / Mass Airflow" (1.6 .. 290 g/s)
   |    axis0 0xC3B7C == "... / Intake Temperature"    -> comp factor -> 0xFFFF63F0
   |  01FF56 fmac fr0,fr8,fr14   (FR0 = 0xFFFF63C0, FR8 = comp factor)
   |  01FF5E jsr 0x0BE970 (float_MIN, item 1) with FR5 = *(0x0C3100)
   |    0xC3100 == "MAF Limit (Maximum)"   stock 300.0 g/s, 20.19c 475.0 g/s
   v
0xFFFF63C4  THE MAF (g/s)            01FF66 fmov.s fr0,@(r0,r1)  r0=-108
   |  == SSM PID 0x13/0x14  == the logged MAF channel (2.40 .. 296.24 g/s)
   |  020490 jsr 0x0BEA40 with FR4 = 63C4, FR5 = 63CC, FR6 = *(0x0C3108) = 0.5
   v
0xFFFF63CC  smoothed MAF (g/s)       020496 fmov.s fr0,@(r0,r14)  r14=0xFFFF63D8 r0=-12
```

**`0xFFFF4042` renamed** `pMafSensorVoltage` -> `maf_sensor_adc_counts` (it holds
counts, not volts). **`0xFFFF40B4` renamed** `maf_raw_gs` -> `maf_instantaneous_gps`;
its old note "feeds FFFF6254 and FFFF620C" was wrong — `0xFFFF6254` is a byte flag
(item 17).

**The MAF *voltage* is never stored to RAM.** It exists only in FR4 across
`0x004A44`. Any file claiming a RAM address holds MAF volts is making a claim the
ROM does not support — see item 35.

---

## 30. `0xFFFF63CC` is SMOOTHED MASS AIRFLOW, not ECT — **FIXED 2026-07-27**

Was `ram_ECT`, "Coolant temperature / ECT (float)". Item 23 left it unresolved
with one named hit that later evaporated when the item-26 XML edit was reverted.
It does not need that label:

```
020472: DE68  mov.l @(0x020614),r14  ; = 0xFFFF63D8
020474: E0EC  mov #-20,r0
020476: FEE6  fmov.s @(r0,r14),fr14  ; FR14 = *(0xFFFF63C4)  = the MAF
020482: F4EC  fmov fr14,fr4          ; FR4 = new sample
020484: C766  mova @(0x020620),r0    ; -> 0.00457764
020486: FF08  fmov.s @r0,fr15
020488: F7FC  fmov fr15,fr7          ; FR7 = deadband epsilon
02048A: D266  mov.l @(0x020624),r2   ; = 0x000C3108
02048C: F628  fmov.s @r2,fr6         ; FR6 = alpha = 0.5
02048E: E0F4  mov #-12,r0
020490: 460B  jsr @r6                ; r6 = 0x000BEA40
020492: F5E6  fmov.s @(r0,r14),fr5   ; delay slot: FR5 = *(0xFFFF63CC), previous
020496: FE07  fmov.s fr0,@(r0,r14)   ; *(0xFFFF63CC) = result
```

`0x0BEA40` decoded from bytes is a **first-order lag filter**, not the
`float_lerp`/`rate_limit_interp` its old labels suggest: NaN/Inf reset via the
`0x7F800000` mask, then `fsub fr4,fr5` / `fldi1 fr0` / `fsub fr6,fr0` /
`fmac fr0,fr5,fr6` giving `(1-alpha)*(old-new) + new`, then a
`|new - result| < FR7` deadband that snaps to the new sample.

So `0xFFFF63CC = lag(0xFFFF63C4, alpha 0.5)` — **smoothed mass airflow**. This
independently confirms item 26's proposed binding of axis `0xD9280` as the
`Smoothed MAF` X axis (20 / 26 / 32 / 44 g/s) of the Front AF Sensor Smoothing
Table, from the *code* side rather than from the reverted XML label. Renamed
`maf_smoothed_gps`.

---

## 31. `0xFFFF40E0` is FRONT OXYGEN / AF SENSOR CURRENT (mA) — **FIXED 2026-07-27**

Was `ATU_output_ctrl`, "ATU output control register". Item 23 held it back at one
site. It now has two independent lines, and the single site turns out to be an
entire dedicated function:

```
058902: 4F22  sts.l pr,@-r15
058904: D24B  mov.l @(0x058A34),r2   ; = 0xFFFF40E0
058906: F428  fmov.s @r2,fr4         ; FR4 = value     (no branch, no call between)
058908: D44B  mov.l @(0x058A38),r4   ; = 0x000AF468
05890A: D24C  mov.l @(0x058A3C),r2   ; = 0x000BE830
05890C: 420B  jsr @r2
058910: D24B  mov.l @(0x058A40),r2   ; = 0xFFFF8DE4
058916: F20A  fmov.s fr0,@r2         ; store the resulting AFR
```

Descriptor `0x0AF468` = count **13** / axis `0xD8D74` / data `0xD8DA8` — exactly
the definition `Front Oxygen Sensor Scaling` (13 elements, `Air/FuelRatio`
11.15 … 20.28) over axis `Front Oxygen Sensor` in **mA**, breakpoints
-1.3 … +0.74.

Second, independent: SSM getter-table entry `0x42` (`0x05D726`) reads the same
address with **FR6 = -16.0, FR5 = 0.125**, so `value = (raw - 128) x 0.125` over
`[-16, +15.875]` — a signed bipolar current in the same units and sign convention
as the axis. A hardware output-control register is not read as a float and used
as a table index. Renamed `front_o2_sensor_ma`.

---

## 32. Three idle / engine-speed identities settled — **FIXED 2026-07-27**

### `0xFFFF4150` = ENGINE SPEED from the crank tooth period

Item 23 held this at "single site". The **producer and the consumer** settle it
without using any axis name:

```
007B9E: 425A  lds r2,fpul            ; r2 = accumulated tooth period
007BA2: F32D  float fpul,fr3
007BA4: F208  fmov.s @r0,fr2         ; *(0x007C04) = 1.2e8
007BA6: F233  fdiv fr3,fr2           ; FR2 = 1.2e8 / period  -> a FREQUENCY
007BAA: D317  mov.l @(0x007C08),r3   ; = 0xFFFF4150
007BAC: F32A  fmov.s fr2,@r3
```

```
0232B4: D294  mov.l @(0x023508),r2   ; = 0xFFFF4150
0232B6: F828  fmov.s @r2,fr8
0232B8: DC94  mov.l @(0x02350C),r12  ; = 0xFFFF6648
0232BA: E0DC  mov #-36,r0
0232BC: FC87  fmov.s fr8,@(r0,r12)   ; 0xFFFF6648-36 = 0xFFFF6624
```

**`0xFFFF6624` — the settled `rpm_current` — is a straight copy of this address.**
Third line of support: it is the FR4/axis0 input of descriptor `0x0AF4B0`, axis
`0xD918C` = `Ignition Dwell / Engine Speed` (500…8000), the same call whose
FR5/axis1 is the settled battery voltage `0xFFFF4130` (item 10) — dwell as
*f*(RPM, volts) is the textbook form. Named `rpm_from_tooth_period`.

### `0xFFFF6634` = ENGINE SPEED DELTA (low-pass filtered)

```
r12 = 0xFFFF6648 ; r11 = 0xFFFF67AC
023362: F8C6  fmov.s @(r0,r12),fr8   ; r0=-36 -> 0xFFFF6624, the settled RPM
023366: F9B6  fmov.s @(r0,r11),fr9   ; r0=+16 -> 0xFFFF67BC, the reference speed
023368: F891  fsub fr9,fr8           ; RPM - reference
02336C: F9C6  fmov.s @(r0,r12),fr9   ; r0=-20 -> 0xFFFF6634, previous
02336E: F890  fadd fr9,fr8
023374: F892  fmul fr9,fr8           ; *(0x023544) = 0.5
023378: FC87  fmov.s fr8,@(r0,r12)   ; 0xFFFF6634 = 0.5*((RPM-ref) + previous)
```

A low-pass-filtered difference against the settled RPM, and 2 of 2
definition-named axes agree: `0xD7EC4` / `0xD8060`, both `Idle Speed Stability
A/B / Engine Speed Delta` (-50…50), reached from `0x051D7A fmov.s @r2,fr14` /
`0x051DB4 fmov fr14,fr5` / `0x051DB6 jsr 0x0BE8E4`. Named `engine_speed_delta`.

### `0xFFFF89C8` = IDLE SPEED ERROR

It is computed as a difference **one instruction before** it is used as the axis:

```
051D88: D19C  mov.l @(0x051FFC),r1   ; = 0xFFFF89C8
051D8C: F816  fmov.s @(r0,r1),fr8    ; r0=-28 -> 0xFFFF89AC
051DA2: D69A  mov.l @(0x05200C),r6   ; = 0xFFFF895C
051DA4: F968  fmov.s @r6,fr9
051DA6: F891  fsub fr9,fr8           ; a DIFFERENCE
051DAA: D499  mov.l @(0x052010),r4   ; = 0x000AF0C8
051DAC: 8F01  bf/s 0x051DB2
051DAE: F18A  fmov.s fr8,@r1         ; delay slot: *(0xFFFF89C8) = the difference
051DB0: D498  mov.l @(0x052014),r4   ; = 0x000AF0AC   (the other path)
051DB4: F5EC  fmov fr14,fr5          ; FR5 = 0xFFFF6634 (engine speed delta)
051DB6: 420B  jsr @r2                ; = 0x000BE8E4
051DB8: F418  fmov.s @r1,fr4         ; delay slot: FR4 = the value just stored
```

Both path descriptors' axis0s are definition-named `Idle Speed Error`
(`0xD7E80` / `0xD801C`, -150…600) — 2 of 2. Named `idle_speed_error`.

> **Tool defect, recorded not fixed:** `coverage_map.quantity_of("Idle Speed
> Error")` returns `vehicle_speed`, because the `vehicle_speed` pattern contains a
> bare `\bspeed\b`. Same class as item 27(d). It would flag a *correct*
> `idle_speed_error` name as CONFLICT via contradiction test (b). Not patched in
> this commit, for the reason item 23 gave: do not change the instrument in the
> commit that reports the measurement.

---

## 33. `0xFFFF69F0` is a 0..1 RATIO — the IAT claim is refuted outright — **FIXED 2026-07-27**

Item 9 said "Real IAT is `0xFFFF69F0`"; item 23 **retracted** that but left the
name in place because the write path had not been found. The name is now refuted
positively, not merely unsupported:

```
0272CE: D283  mov.l @(0x0274DC),r2   ; = 0x000BE56C
0272D0: F69D  fldi1 fr6              ; hi = 1.0
0272D2: F58D  fldi0 fr5              ; lo = 0.0
0272D4: D682  mov.l @(0x0274E0),r6   ; = 0xFFFF69F0
0272D6: 420B  jsr @r2
0272D8: F468  fmov.s @r6,fr4         ; delay slot: FR4 = *(0xFFFF69F0)
```

`0x0BE56C` is `clamp(FR4, lo=FR5, hi=FR6)`, verified from bytes
(`F455 fcmp/gt fr5,fr4` -> `T = (FR4 > FR5)`, then `F645` -> `T = (FR6 > FR4)`).
So the value is **clamped to [0.0, 1.0]**; repeated at `0x0273BA`. Its only store
sets it to exactly 1.0 (`0273E0 fldi1 fr8` / `0273E6 fmov.s fr8,@r2`).

A value clamped to [0,1] cannot be a -40…120 °C temperature. Full control-flow
tracing finds 4 sites, all the *same* unnamed 0..1 axis `0xC4514`, and **zero**
Intake Temperature axes — while `0xFFFF6364` (item 12) reaches 9.

Renamed to the neutral `ratio_0to1_69F0`. **Which** ratio it is remains
UNRESOLVED and is deliberately not guessed. Real IAT is `0xFFFF6364`; the stale
"Real IAT is 0xFFFF69F0" cross-reference in the `0xFFFF63F8` comment block of
`ImportAE5L600L.java` was corrected in the same pass.

---

## 34. `0xFFFFA198` is an ENGINE SPEED snapshot, not EGR diag state — **FIXED 2026-07-27**

Item 23 had it at "36 rpm-shaped axes, none NAMED — envelope only", which by this
project's own rule is not enough for a rename. It does not need an axis name:

```
075934: D248  mov.l @(0x075A58),r2   ; = 0xFFFF6624  (settled RPM)
075936: F828  fmov.s @r2,fr8
075938: D243  mov.l @(0x075A48),r2   ; = 0xFFFFA198
07593A: F28A  fmov.s fr8,@r2         ; *(0xFFFFA198) = RPM
```

and identically at `0x075CA2` / `0x075CA6` / `0x075CA8`. Two independent straight
assignments from the settled RPM variable, corroborated by 53 lookup sites across
10 functions whose axes are all RPM-shaped (700…6700, 750…6700, 4000…6700,
3500…7000) with zero dissent.

The old `egr_diag_state` name came from `0xFFFFA198` *also* being loaded into GBR
(`0x0758E8`, `0x075C54`) as a struct base. That describes the **struct**; the
float at offset 0 is an RPM snapshot. Renamed `rpm_snapshot_A198`, with the
struct role kept in the description so nothing is lost.

---

## 35. NOT corrected — `0xFFFF5FFC` and `0xFFFF6228`: names refuted, replacements unknown

Both names are now positively refuted. Neither is renamed: a neutral name would
discard information, and a physical one would be a guess.

### `0xFFFF5FFC` `io_state_register`

A struct base loaded into GBR (`0x018DDA mov.l @(0x019008),r0` / `0x018DDC ldc
r0,gbr`) **and** a float read 26 times, feeding 15 numeric lookup axes spanning
0..250 across 5 functions. An I/O state register is not read as a float and used
as a table index. All 15 axes — `0xC2408`, `C242C`, `C24AC`, `C24F8`, `C2510`,
`C25A4`, `C2614`, `C2764`, `C277C`, `C2794`, `C27AC`, `C2CC8`, `C2D24`, `C2F88` —
are UNNAMED in both definition XMLs. *What would settle it:* name any one of them.

### `0xFFFF6228` `maf_voltage`

The real MAF voltage is `0xFFFF4042 x 5/65536` and is **never stored to RAM**
(item 29). `0xFFFF6228` has a different source and a different scale — it is its
own GBR base (`0x01D8FC` / `0x01D8FE ldc r0,gbr`), and:

```
01D94A: D210  mov.l @(0x01D98C),r2   ; = 0x000BE598  (u16 -> float: FR5 + FR4*x)
01D94C: C50F  mov.w @(30,gbr),r0     ; the uint16 at 0xFFFF6246
01D950: F58D  fldi0 fr5
01D954: 420B  jsr @r2
01D956: F408  fmov.s @r0,fr4         ; *(0x01D990) = 0.0305176
01D95A: F20A  fmov.s fr0,@r2         ; *(0xFFFF6228) = counts * 0.0305176
```

Second writer `0x01D6F0` / `0x01D6FA`, same constant. `0.0305176` is not
`5/65536`, so this is not a 0–5 V ADC conversion. It feeds **zero** lookup axes,
so the axis-name method has nothing to say either. UNRESOLVED.

### Still open from earlier passes, unchanged (as of pass 3)

* Which 0..1 ratio `0xFFFF69F0` is (item 33).
* Which monitor each settled byte flag belongs to (`0xFFFF4254`, `0xFFFF6254`,
  `0xFFFF65C0`, `0xFFFF8CFC`, `0xFFFF6C48`), and which DTC `0xFFFF67EC` /
  `0xFFFF8C98` mature.
* The `coverage_map.quantity_of` `\bspeed\b` defect (item 32).
* The binding limit itself: the XMLs still name only ~211 of ~780 descriptor
  axes. Item 28 adds a caveat that was not there before — **a named axis can also
  be wrong**, so a lone axis-name vote should be corroborated by an SSM getter, a
  threshold pairing, a producer/consumer assignment, or a log range before it is
  treated as settled.

---

# Fourth pass, 2026-07-28 — items 36 to 38: the injector-rescale sweep

Prompted by an upcoming injector swap. The question asked was narrow — "which
tables hold an injector pulse width" — and answering it from ROM bytes rather
than from table names turned up three errors, one of which would have sent the
rescale at a table that has nothing to do with fuelling.

The working list this produced is `docs/injector-rescale.md`; the tool is
`scripts/injector_rescale.py`.

---

## 36. `0xD39A8` "Low Pulse Width Fuel Injector Compensation" is NOT an injector table — its axis is RPM — **FIXED 2026-07-28**

This is a `0xC0BCC`-class error: a real generic Subaru table name from
`32BITBASE.xml`, bound by the project XML to an address that holds something
else entirely on this ROM.

**What the definitions claim.** `Fueling - Injector` category. Data `0xD39A8`,
8 x uint8, scaling `InjectorPulseWidthCompensation` = `(x*.78125)-100`, so the
factory contents (all raw `0x00`) display as **-100% on all eight cells**. Y
axis `0xD3988`, 8 x float32, scaling `BasePulseWidth(ms)` = `x*.001`, so raw
`700..4500` displays as **0.7 to 4.5 ms**. Two companion scalars,
`0xD2D28` "maximum RPM" and `0xD2D2C` "maximum IPW" (`x*.001` -> 10.0 ms).

Taken at face value that reads as: below 4.5 ms of pulse width, delete 100% of
the fuel, with the gate wide open at 10 ms / 10000 RPM. The car runs, so
something in that story is false.

**What the ROM says.** Descriptor `0x0AE000` = `00080000 000D3988 000D39A8
00060400` — 8 elements, axis `0xD3988`, data `0xD39A8`, typecode `0x0400`
(1 byte/cell, per item 27b). It has **exactly one** literal reference in the
1 MB image, at `0x043558`, in the pool of the function at `0x043470`. So there
is one consumer and no other.

That function loads its inputs once, at entry, and never reloads them:

```
043472 mov.l @(0x043530),r2 / 043474 fmov.s @r2,fr8   ; fr8 = [0xFFFF62F8] torque_ratio
043476 mov.l @(0x043534),r2 / 043478 fmov.s @r2,fr9   ; fr9 = [0xFFFF65FC] vehicle speed
04347A mov.l @(0x043538),r2 / 04347C fmov.s @r2,fr4   ; fr4 = [0xFFFF6624] ENGINE SPEED
04347E mov.l @(0x04353C),r2 / 043480 fmov.s @r2,fr6   ; fr6 = [0xFFFF6350] ECT
```

and then calls the lookup with `fr4` still holding RPM:

```
0434C2 mov.l @(0x043558),r4   ; r4 = 0x000AE000  (the descriptor)
0434C4 mov.l @(0x04355C),r2   ; r2 = 0x000BE874
0434C6 jsr   @r2
0434CE mov.b r0,@r5           ; result byte -> [0xFFFF80EC]
```

`0xBE874` takes its axis input in **FR4** — verified from its own bytes:

```
0BE876 mov.w @(0,r4),r0     ; element count  <- descriptor+0
0BE878 mov.l @(4,r4),r1     ; axis pointer   <- descriptor+4
0BE87A bsr   0x0BECA8       ; axis search
0BE87C fmov  fr4,fr0        ; delay slot: THE SEARCH KEY IS FR4
0BE880 mov.l @(8,r4),r1     ; data pointer   <- descriptor+8
0BE88A extu.b r0,r0         ; returns a byte
```

`0xBECA8` in turn walks the axis array comparing each element against **FR0**
(`0BECAC fmov.s @(r0,r1),fr1 / 0BECAE fcmp/gt fr0,fr1`) and returns the
interpolated position `(fr0−fr1)/(fr2−fr1)`. So the key is FR0, which `0xBE874`
sets from FR4 in the delay slot. And FR4 is written exactly once in `0x043470`
— at `0x04347C` — and only read afterwards (`0x0434AE`, `0x0434B6`, both
`fcmp/gt`). It still holds RPM at the call.

`0xFFFF6624` is `rpm_current`: 301 references, the most-referenced float in the
ROM, an SSM-logged channel (`scale 0.25 = logcfg x/4`), settled long before this
item. The function also never touches `0xFFFF7324`
(`last_calc_base_pulse_width`), which is the ROM's actual base-pulse-width
variable and the feed a low-pulse-width compensation would necessarily use.

Two derived files reached the same conclusion independently and were never
reconciled with the XML: `descriptor_map.txt:545` records the axis range as
`[700.0..4500.0]`, and `named_descriptors.txt:680` types the descriptor
`1D_RPM_f32_8`.

### One argument used here originally was wrong — withdrawn

The first version of this item also argued that `700, 800, 900, 1400, 2000,
2500, 3500, 4500` is implausible as milliseconds ("0.1 ms steps at the bottom,
then a jump to 1.4"). **That is not a valid argument and it is withdrawn.**
`0.7/0.8/0.9/1.4/2.0/2.5/3.5/4.5` ms is precisely the shape a low-pulse-width
linearisation axis should have — fine resolution through the non-linear region,
coarse above it. Nor do the raw magnitudes discriminate: this ROM stores a
genuine millisecond axis as raw ×1000 (`0xD0760` holds `1000.0 … 16000.0` for
1–16 ms), so raw `700` = `0.7` ms is exactly the right convention.

The identity rests on the **feed**, and on the feed alone. Retaining a
plausibility argument that does not survive checking would repeat the exact
failure this project keeps hitting — see items 6, 8 and 12, all of which were
"corrections" applied on reasoning that felt right.

### The cheapest argument of all, needing no disassembly

Read the definition at face value: eight cells at **−100%**, `maximum RPM` =
10000, `maximum IPW` = 10.0 ms. Both gates always satisfied, so a 100% fuel cut
below 4.5 ms of pulse width, at every RPM. The car idles. The definition is
therefore not describing what this ECU does, whatever the correct reading turns
out to be.

**`0xD2D28` and `0xD2D2C` are both RPM bounds, and neither is an IPW.** Each has
exactly one literal reference (`0x04354C`, `0x043550`), both in this same pool,
and both are compared against `fr4`:

```
0434AA mov.l @(0x04354C),r2 / 0434AC fmov.s @r2,fr8   ; fr8 = [0xD2D28] = 10000.0
0434AE fcmp/gt fr4,fr8        ; T = (fr8 > fr4) = (10000 > RPM)
0434B0 bt  0x0434D0           ; -> exit.  continue requires RPM >= 0xD2D28
0434B2 mov.l @(0x043550),r2 / 0434B4 fmov.s @r2,fr8   ; fr8 = [0xD2D2C] = 10000.0
0434B6 fcmp/gt fr4,fr8        ; T = (10000 > RPM)
0434B8 bf  0x0434D0           ; -> exit.  continue requires RPM <  0xD2D2C
```

(`fcmp/gt FRm,FRn` sets T when FRn > FRm; `0xF845` is n=8, m=4. Operand order
was checked deliberately — reversing it is the mistake behind item 12.)

They form the half-open window `[0xD2D28, 0xD2D2C)` on RPM. Both hold 10000.0,
so the window is **empty** and the branch is unreachable. `0xD2D2C` displaying
as "10.0 ms" is an artefact of the XML applying `x*.001` to the number 10000.

**The rest of the function is map switching, not fuelling.** Its other gates are
`0xD2A0C` (0.8798) and `0xD2A1C` (80.0) — the same two constants
`map_switching_analysis.txt` names `MapSwitch_TorqueRatioThreshold` and
`MapSwitch_IATThreshold` at `0x03F49A` / `0x03F4CE`. It reads
`0xFFFF5BE3` (`clutch_state`, "task50 map switching" in `ram_reference.txt`) and
writes its result to `0xFFFF80EC`, which `ram_reference.txt:797` already calls
`timing_comp_lowpw_state` — *ignition* timing state, not fuel.

There is a second, independent kill: at `0x0434A6` the code tests
`fcmp/gt fr9,fr8` with `fr8 = [0xD2D24] = 0.0` and `fr9` = vehicle speed, then
`bf` to the exit. That is "continue only if `0.0 > vehicle_speed`" — never true.
The branch is dead twice over.

**Status.** Corrected in `disassembly/maps/disassembly.txt` (the LOW PULSE WIDTH
block and the two task summaries at Tasks 46/47) and in the do-not-touch list of
`scripts/injector_rescale.py`.

**The definition XML is NOT changed here.** ECUFlash owns those files and
rewrites them on save (see CLAUDE.md); a repo-side edit would be lost and would
diverge silently. The names `Low Pulse Width Fuel Injector Compensation`,
`… maximum RPM` and `… maximum IPW` are still wrong in
`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml` and in `32BITBASE.xml`.
Fixing them means editing in the ECUFlash UI and pulling with
`.\scripts\sync_defs.ps1 -Pull` — and the repo is already ~37 tables ahead of
ECUFlash, so that pull needs checking first.

**Practical consequence.** Nothing to do for the injector swap, which is the
point: the all-`-100%` table looks exactly like a broken calibration begging to
be populated, and populating it would have written bytes into an ignition
timing state path.

---

## 37. Injector dead time was stated in microseconds, off by ~40x — **FIXED 2026-07-28**

`disassembly/analysis/injector_deadtime_analysis.txt` printed a "physical
interpretation" of `0xD106C` that divided the stored values by 16 and assumed a
~10 MHz ATU clock:

    6.5V -> 787 ticks ~ 78.7 us   ...   14.0V -> 201 ticks ~ 20.1 us

No port injector opens in 20 microseconds; a Subaru top-feed injector is roughly
0.7–1.1 ms at 14 V. The definition XML declares `Latency(ms)`, uint16,
`toexpr = x*.00025`, which gives **3.147 / 1.714 / 1.125 / 0.806 / 0.673 ms**
across the 6.5…16.5 V axis — a textbook dead-time curve, and the same reading
item 27(c) already used when it cleared this table of its false CONFLICT.

The `>>4` in the apply path (`0x00A152`, `0x00A0D2`) is real and does not
conflict: it shifts `(base_pulse_width + dead_time)` **as a pair**, so the stored
unit is 1/16 ATU tick and the tick works out at 4 us. That 4 us is derived from
the scaling, not read out of the ATU prescaler registers; the file now says so
rather than asserting a clock rate.

Also corrected in the same file: the secondary axis `0xD1060` `[-1000, 0, 1000]`
is raw; the XML scales it `psirelative` to ±19.34 psi, i.e. a fuel-pressure-delta
axis. All three rows are identical, so it is unused on this ROM.

---

## 38. Three CL/OL tables reported as "all zeros" were read as float32 — **FIXED 2026-07-28**

`cl_ol_analysis.txt`, `cl_ol_state_machine.txt` and
`cl_ol_comprehensive_review.txt` all stated that the delay-path thresholds were
empty. They are not. Every one had been read as float32 at stride 4, with the
element count inferred from that stride instead of taken from the definition:

| Address | Claimed | Actual (stock == 20.19c) |
|---|---|---|
| `0xCCD78` | all zeros | 16 x **uint8**, `x*.581287202` -> 86.03% x13, then 0,0,0 |
| `0xCE5F8` | 8 floats, all 0.0000 | 16 x **uint16**, `x*.004` -> 5.3, 5.3, 5.3, 5.7, 6.7, 6.6, 6.6, 6.5, 6.3, 5.6, 4.1, 3.6, 1.8, 0, 0, 0 ms |
| `0xCE640` | `[0,0,0,0,0,1,2,3]` | 10 x **uint16**, identity -> all 1s |

The mechanism is the same each time: `0xCE5F8`'s bytes are `05 2D 05 2D …`, and
`0x052D052D` as a float32 is `8.1e-36` — a denormal that prints as `0.0000` at
four decimal places. Nothing errored; the numbers just looked empty.

`0xCE640`'s scaling is literally named
`CLtoOLCounterIncrement(WARNING-value should NEVER be zero)`. Reporting zeros in
a table whose own name forbids them should have been read as a decode failure on
sight — that is the cheap tell this class of bug leaves behind.

The downstream conclusion in those files ("moot with delay=0") survives, because
`CL to OL Delay_` `0xCBC62` really is 0 in 20.19c (stock 750). But it rested on
the wrong premise. `0xCE5F8` matters for a different reason: it is the **only
absolute-pulse-width threshold in the whole CL/OL path**, so it belongs on the
injector-rescale list even though it is currently inert — if the delay is ever
re-enabled with unrescaled thresholds, the OL trigger moves.

### Also swept, not a numbered item

`map_switching_analysis.txt` labelled `0xFFFF65FC` `load_current` /
"Engine load (g/rev)" in two places while reading it as a vehicle speed in four
others. Item 9 settled it as vehicle speed; the two stale lines are corrected.
~~Left OPEN and flagged in the file: `0xD2A14`/`0xD2A18` hold 550.0 and 1300.0,
which are not km/h-shaped, so what those two actually gate is unresolved.~~
**CLOSED 2026-07-28 by item 38:** both are compared against `fr12` = RPM
(`0xFFFF6624`), not against speed. 550–1300 RPM is an idle band. The
definition names "Map Switching Vehicle Speed Low/High Threshold" are wrong,
and are project-invented rather than inherited from `32BITBASE.xml`.

### Still open after this pass

* Everything listed under pass 3 above.
* The three definition-XML names in item 36 (`0xD39A8`, `0xD2D28`, `0xD2D2C`) —
  correct in the repo's analysis layer, still wrong in the XMLs, and only
  fixable through ECUFlash.
* Whether `Per Injector Pulse Width Compensation A`–`D` are per-cylinder trims
  or a shared linearisation curve. They differ from each other in 151–249 of 289
  cells and sit at stock values, so they encode something real about the OEM
  injector — which means they are wrong for a different injector regardless of
  whether the ms axis is rescaled. See `docs/injector-rescale.md`.

---

## 38. The cruise/non-cruise blend ratio was the wrong address, and the whole subsystem was documented in the wrong place — **FIXED 2026-07-28**

Asked to walk through the cruise→non-cruise logic, the committed answer would
have been wrong in three structural ways at once. All three are corrected.

### (a) The ratio is `0xFFFF90A8`, not `0xFFFF7F60`

`map_switching_analysis.txt` (Sections 1, 2, 8), `torque_management_analysis.txt`
(Section 9 and two diagrams) and `ram_reference.txt` all named `0xFFFF7F60` as
the cruise/non-cruise blend ratio, with a sub-claim that "the actual blend ratio
output is at `0xFFFF7F4C`".

`0xFFFF7F4C` was already settled as ENGINE SPEED by item 22 — the file simply
never got updated. And `0xFFFF7F60` is a **uint16 counter**, read with `mov.w`:

```
04008E: C52A  mov.w @(84,gbr),r0    ; GBR = 0xFFFF7F0C, +0x54 => 0xFFFF7F60
040094: 3026  cmp/hi r2,r0          ; unsigned compare against [0xD29D4] = 88
```

The real ratio is `0xFFFF90A8`. It has **exactly one write site in the ROM**:

```
0611DE: D621  mov.l @(0x061264),r6  ; = 0xFFFF90A8
0611E0: F60A  fmov.s fr0,@r6
```

and is consumed by task 32 as a linear interpolation weight:

```
0401D6: F9F8  fmov.s @r15,fr9       ; fr9 = ratio
0401DC: F862  fmul fr6,fr8          ; fr8 = ratio * NonCruise
0401DE: F09D  fldi1 fr0
0401E0: F091  fsub fr9,fr0          ; fr0 = 1.0 - ratio
0401E6: F89E  fmac fr0,fr9,fr8      ; fr8 += (1 - ratio) * Cruise
```

`ram_reference.txt` called `0xFFFF90A8` `timing_dispatch_state`, and
`ignition_timing_analysis.txt` called it `timing_state`. Both renamed.

### (b) The decision is not in tasks 50/32/31/33

The subsystem was documented as four scheduler tasks in `0x3F368-0x410D4`. Only
task 32 is involved, and only as the *consumer*. The decision is a four-function
chain called back-to-back from one parent:

```
0605E6: B471  bsr 0x060ECC   ; evaluate condition, maintain dwell counter A
0605EA: B57C  bsr 0x0610E6   ; arm  -> writes 0xFFFF90C4
0605EE: B597  bsr 0x061120   ; re-entry lockout counter B
0605F2: B5AC  bsr 0x06114E   ; ramp 0xFFFF90A8 by +/-0.008, clamp [0,1]
```

Its calibration lives at `0xD9AC4-0xD9E26`, an area with **no ECUFlash
definitions at all**. The governing gate is a torque-domain value
(`0xFFFF85E4`) against two RPM-indexed hysteresis curves (`0xD9BE4` SET /
`0xD9C44` CLEAR, axes `0xD9BA4` / `0xD9C04`). In descriptor units:

| RPM | 300 | 400–1600 | 2000 | 2400 | 2800 | 3200 | 3600+ |
|---|---|---|---|---|---|---|---|
| SET | 340 | 130 | 110 | 90 | 55 | **0** | 0 |
| CLEAR | 350 | 180 | 160 | 140 | 105 | 70 | **0** |

The SET curve is zero from 3200 RPM up, so cruise cannot be *entered* above
3200 at any torque; the CLEAR curve is zero from 3600 up, so it is force-exited
there. Plus a 250-count dwell (`0xD9AD8`) that any transient resets, and a
375-count re-entry lockout (`0xD9ADA`). That is the mechanical reason the
Cruise tables see little residency.

### (c) The `Map Switching *` definitions are project-invented and misnamed

Zero of the 48 `Map Switching *` table names occur in
`definitions/32BITBASE.xml`. They exist only in the project XML, with
AI-shaped descriptions ("Stock value: 2000 RPM"). None of them gates cruise.
The block they describe (`0x03F49A-0x03F584`) is a **stationary/idle
classifier**, and every comparison in the write-up was inverted:

```
03F49E: F8E5  fcmp/gt fr14,fr8  ; n=8,m=14 -> T = (0.8798 > torque_ratio)
03F4A0: 8B70  bf 0x03F584       ; continue requires torque_ratio < 0.8798
03F4A6: F8F5  fcmp/gt fr15,fr8  ; T = (2.0 > vehicle_speed)
03F4AE: F8C5  fcmp/gt fr12,fr8  ; T = (550 > RPM)   -- RPM, not speed
03F4B6: F8C5  fcmp/gt fr12,fr8  ; T = (1300 > RPM)
03F4D2: F875  fcmp/gt fr7,fr8   ; T = (80 > ECT)    -- ECT, not IAT
```

Read correctly: warm engine, stopped, 550–1300 RPM, low torque, clutch out.
Same operand-order failure as items 1 and 12 — `fcmp/gt FRm,FRn` sets
`T = (FRn > FRm)`, and `0xFnm5` has n in bits 8–11.

Section 3.3 was inverted the same way: it requires `[0xFFFF7F68] <= 0.0` and
`RPM < 2000`, not `> 0.0` and `RPM > 2000`.

### `0xFFFF90BE` is the cruise-request flag, not `ect_mode_flag`

`fueling_pipeline_analysis.txt` and `startup_enrichment_analysis.txt` both
named `0xFFFF90BE` `ect_mode_flag`. It has one writer — `0x0611BC`, in the
cruise ramp — and 12 readers, all `mov.b` loads.

Those two files are also what **confirmed the polarity**, independently and
before this pass: `startup_enrichment` records `0xFFFF90BE = 0 → 0xCF6B0
(Non-Cruise)` / `≠ 0 → 0xCF704 (Cruise)` for Cranking Fuel IPW Comp, and
`fueling_pipeline` records `R6 == 0 → 0xD3206/0xD3216` (Timing Compensation
Imm. **Non-Cruise** A/B) / `R6 != 0 → 0xD3226/0xD3236` (**Cruise** A/B). Both
match the ramp direction derived from bytes at `0x0611C4-0x0611D4`. Renamed in
both files; the table mappings there were already right.

Worth carrying: these two consumers **hard-select** off the raw flag. They snap.
Only the base-timing path uses the ramped `0xFFFF90A8` interpolation.

### Consequence for the current tune

In `20.19c` the Cruise and Non-Cruise sides have been flattened to identical
for Base Timing Primary (0/306 cells differ; stock 121), Base Timing Reference
(0/306; stock 121), Knock Correction Advance Max (0/306; stock 68), Intake Cam
Advance (0/288; stock 96) and Target Throttle Plate (0/256; stock 162). For
those the blend is a no-op regardless of the ratio. Still differing: CL Fueling
Target Comp (18/48), Cranking Fuel IPW Comp (17/35), Min Primary Base
Enrichment 1 (63/144) — all at stock values.

The decision calibration `0xD9AC0-0xD9E30` is byte-identical to stock.

### Not fixed here

* **The definition XML is unchanged.** ECUFlash owns it (see CLAUDE.md). The 48
  `Map Switching *` names remain wrong in
  `definitions/AE5L600L 2013 USDM Impreza WRX MT.xml`, and `0xD9AD8`/`0xD9ADA`
  and the rest of `0xD9AC4-0xD9E26` remain undefined. Fixing means editing in
  the ECUFlash UI and pulling with `.\scripts\sync_defs.ps1 -Pull`, and the
  repo is already ~37 tables ahead of ECUFlash.
* **The scheduler rate of the `0x60562` parent is not established** — no literal
  reference and no in-range branch to it was found. So the 250/375 dwell counts
  and the 125-invocation ramp **cannot be stated in seconds**. Do not.
* **`0xFFFF85E4`'s physical unit is unverified.** The raw table values (20800,
  28800, 54400) are all divisible by 128 and match the raw-torque encoding of
  the per-gear torque cap (44800 = 350), which is suggestive, not proof.
  Writers are at `0xBC61C-0xBCA3E`.
* ~~`0xFFFF90F0` is unidentified.~~ **RESOLVED same day.** The workspace
  loader at the top of the parent function fills it: `060592 mov.l ...,r2 (=
  0xFFFF63C4) ; 060594 fmov.s @r2,fr8 ; 060598 ... fmov.s fr8,@(r0,r6)` with
  r6 = 0xFFFF9120 and r0 = -48. `0xFFFF63C4` is **mass airflow g/s** (item 28).
  So the 45/50 pair at `0xD9B34`/`0xD9B38` is a **MAF gate: set below 45 g/s,
  clear at 50 g/s** — not a temperature. The same loader settles the rest of
  the workspace: `0xFFFF90E0` <- ECT, `0xFFFF90E4` <- IAT (`0xFFFF6364`),
  `0xFFFF90E8` <- RPM, `0xFFFF90EC` <- vehicle speed. That confirms the
  SET/CLEAR curve axis really is RPM, and makes the `[0xD9B2C] = 4.0` test a
  "stopped" check on speed.
* **Section 4.2's SI-DRIVE reading is unverified and probably wrong** — the bit
  tests at `0x040098`/`0x0400AC` select an engine-speed source, and neither
  branch writes `0xFFFF90A8`. This car has no SI-Drive input.

---

## 39. The descriptor typecode map was guessed, and it mis-sized 611 of 760 tables — **FIXED 2026-08-16**

**Reference bin:** `rom/AE5L600L 20g rev 20.19c.bin`, md5 `92cae8275cd4f9b473a3a9e36efe6449`.

`scripts/mapping/scan_descriptors.py` carried this map in its docstring and in
`TYPE_NAMES`/`TYPE_SIZES`:

```
0x00 = float32   0x02 = int8   0x04 = int16   0x08 = uint8   0x0A = uint16
```

It was never decoded — it was inferred from the data. The real map comes out of
the loader dispatch table at `0x0BE860`, which `table_lookup` (`0x0BE830`)
indexes with the typecode byte via `mova @(0x0BE860),r0 / mov.l @(r0,r3),r2`.
Because that is a table of **longs**, the typecode is always a multiple of 4 —
`0x02` and `0x0A` are structurally impossible encodings.

| typecode | handler | index scaling | load | truth |
|---|---|---|---|---|
| `0x00` | `0x0BEACC` | `shll2` (x4) | `fmov.s` | float32, 4 B |
| `0x04` | `0x0BEB20` | `add r0,r1` (x1) | `mov.b` + `extu.b` | **uint8**, 1 B |
| `0x08` | `0x0BEB6C` | `shll` (x2) | `mov.w` + `extu.w` | **uint16**, 2 B |
| `0x0C` | `0x0BEAE4` | `add r0,r1` (x1) | `mov.b`, no extu | int8, 1 B |
| `0x10` | `0x0BEB00` | `shll` (x2) | `mov.w`, no extu | int16, 2 B |

**Scope of the damage.** Audited every row of `descriptor_map.txt` against the
typecode byte in the bin (1-D at record+2, 2-D at record+16):

* 1-D: 621 rows, **492 wrong** (331 "uint8" really uint16, 161 "int16" really uint8)
* 2-D: 139 rows, **119 wrong** (65 "uint8" really uint16, 54 "int16" really uint8)
* **Total 611 of 760 rows had the wrong cell width**, i.e. the wrong table extent.

The file never once said `uint16`, though 396 of the 760 descriptors are uint16.
It said `int16` 215 times; there are zero int16 descriptors in this ROM.

This is NOT the "1-byte/2-byte inverted" note in CLAUDE.md — that note described
the symptom and got the mechanism wrong. It is a shifted mapping.

**Fixed:** typecode map corrected in `scripts/mapping/scan_descriptors.py`
(names, sizes, `read_data_1d` branches, and both docstrings), and
`disassembly/maps/descriptor_map.txt` regenerated. New totals — uint16 396,
uint8 215, float32 149 — reproduce an independent hand audit exactly. Every
other column (address, dim, count, scale, bias, pointers, axis range) is
identical to the previous file, so only the type/width claim moved.

`disassembly/maps/descriptor_labels.txt` inherited the same error in its label
names (`..._u8_16_AD258`). 610 of its 760 typed labels were rewritten from the
ROM typecode; 150 were already right; the 15 hand-named labels carry no type
token and were left alone. Final tallies match `descriptor_map.txt` exactly.

**Also fixed alongside:** `ROM_DIR` in `scan_descriptors.py` and
`desc_to_func_xref.py`, and `DISASM_DIR` in `gen_descriptor_labels.py`, all
resolved one level short (`scripts/rom`, `scripts/disassembly`). None of the
three could run from the repo as committed.

**Consequence to carry:** anything that read a cell width, a table extent, or a
cell value out of `descriptor_map.txt` before this date is suspect for 80% of
descriptors. The definition XMLs were never affected — they are independent.

---

## 40. `0xFFFF6354` is coolant temperature, not vehicle speed — **FIXED 2026-08-16**

Three artifacts disagreed:

| artifact | claim |
|---|---|
| `disassembly/maps/ram_reference.txt:139` | `ect_raw_adc` — ECT raw ADC value |
| `disassembly/analysis/diag_tasks_analysis.txt:123` | **Vehicle speed** |
| `disassembly/analysis/disasm_3162C_annotated.txt:254` | **Input to speed computation** |

`diag_tasks_analysis.txt` contradicted *itself* — line 54 of the same file
already said `ect_raw_adc`.

**Settled from the writer.** All 69 literal-pool references to `0xFFFF6354` are
**reads**, which is why earlier passes could not resolve it. The writes are
indexed stores off a neighbouring base:

```
01F72C  D283  mov.l @(0x01F93C),r2    ; r2 = 0xFFFF6360
01F72E  E0F4  mov  #-12,r0
01F730  F2E7  fmov.s fr14,@(r0,r2)    ; [FFFF6354] = FR14      (good path)
01F742  D27E  mov.l @(0x01F93C),r2
01F744  E0F4  mov  #-12,r0
01F746  F247  fmov.s fr4,@(r0,r2)     ; [FFFF6354] = FR4       (failsafe path)
```

Routine `0x01F6E0` reads ONE source float — `0xFFFF4144`, the linearised sensor
in the same ADC block as `0xFFFF4130` battery voltage — and fans it out to
`FFFF6350` / `FFFF6354` / `FFFF6358` / `FFFF635C` under four different validity
gates. On every failsafe path it writes the constant at `0x01F940`:

```
0x01F940 = 0x428C0000 = 70.0
```

**70 is the limp-home coolant temperature in Celsius.** A vehicle-speed failsafe
would be 0.0. `FFFF6350` — already accepted as ECT — is written by the same
routine from the same source float, four bytes away.

Corroborating, independently:
* The one table it feeds, descriptor `0xAD258`, has a −40..110 axis at `0xCC664`,
  which the project definition XML names **"Coolant Temperature"** (lines 423, 1646).
* The main IPW calculator at `0x03817C` loads it directly
  (`038194 mov.l @(0x03837C),r2 ; 038196 fmov.s @r2,fr12`, `0x03837C = 0xFFFF6354`) —
  expected for coolant, not for a speed copy.

**"raw ADC" was also wrong.** The raw value is upstream at `0xFFFF4144`;
`0xFFFF6354` is the scaled Celsius value after failsafe substitution.
Renamed `ect_raw_adc` -> **`ect_gated_c`** in `ram_reference.txt`,
`ImportAE5L600L.java`, `diag_tasks_analysis.txt` and `disasm_3162C_annotated.txt`.

The speed label most likely leaked in from the neighbouring `0xFFFF67EC` speed
compare in the same key-address list in `disasm_3162C_annotated.txt`.

---

## 41. The FLKC grid is bucketed 7x5=35, not an interpolated 6x4 — **FIXED 2026-08-16**

Two RAM identities were wrong, and the whole access model was wrong.

**`0xFFFF3248` was `per_cylinder_knock_retard`, "float[4] indexed by cylinder".**
It is the **FLKC learning grid: 35 cells x 8 bytes**. Nothing indexes it by
cylinder. Three independent confirmations:
1. read `0x0462AE` and write `0x0464D8` both use `index*8`;
2. the reset loop at `0x046824` runs `mov #35,r12` / `add #8,r13`;
3. `0xFFFF3248 + 35*8 = 0xFFFF3360`, exactly the base of the parallel u16 array.

**`0xFFFF8298` was `flkc_fg_cyl_index`, "current cylinder/bank index".** It is
the **grid cell index, 0..34**, computed as `rpm_band*5 + load_band` and bounded
by `mov #35,r5 / cmp/ge` at `0x046288`. A cylinder index would be 0..3.
Same mislabel class as the gear byte (`cylinder_index` at `0xFFFF6812`).

**The access model.** The axis values at `0xD2F0C` (6 RPM) and `0xD2F28`
(4 load) are **band BOUNDARIES, not cell centres**. The selector at `0x0461D2`
walks each axis and returns `band = count of boundaries <= input`, giving
**7 RPM bands and 5 load bands = 35 cells**. Downward transitions require extra
margin (`0xD2F24` = 50 rpm, `0xD2F38` = 0.02 load); upward transitions are
immediate. There is **no interpolation anywhere** — write is one cell, read is
one cell. Out-of-grid is unreachable because the outermost band is unbounded.

**Consequence:** a knock event at one load **cannot** bleed into cells at another
load. Any claim that a mid-load event "taxes the boost cells" is false.

Newly named in the same pass: `0xFFFF82A8` `flkc_rpm_band`, `0xFFFF82A9`
`flkc_load_band`, `0xFFFF82AD..B0` the four range-gate flags. The gate
(ANDed into `0xFFFF829E` at `0x0467E8`) gates **writes only** — the readback at
`0x0462AE` is unconditional. Benign at current calibration because the reset
loop zeroes all 35 cells.

Full trace: `disassembly/analysis/flkc_grid_interpolation_trace.txt`.

---

## 42. `0xAD258` is not a WOT enrichment factor and is inert — **FIXED 2026-08-16**

`disassembly/analysis/fueling_pipeline_analysis.txt:60` and `:426` said
`0x39528  WOT enrichment factor (2D map 0xAD258)`, `(RPM x load)`, output
"used by Main IPW calculator". Wrong on four counts:

1. **Function entry is `0x3952C`**, not `0x39528` (`0x39528` is `bra 0x039668`,
   a sibling dispatch stub). `func_3952C` is reached by `bra` from `0x039524`;
   there is no literal `0x0003952C` in the ROM and no bsr in range.
2. **The table is 1-D, 16 points, uint16**, scale 1/2048, bias 0.0 — not 2-D.
3. **Its axis is coolant temperature** (`0xCC664`, −40..110 °C), not RPM x load.
4. **It is not on the IPW path.** Its outputs are `FFFF7BAC`/`FFFF7BA8`
   (AFR-deviation metric); `0xFFFF7BC0` is a scratch spill read once, eight
   instructions later. The IPW calculator at `0x03817C` has **zero** references
   to the `FFFF7B90-7BD0` block (literal pool `0x038370-0x038420` scanned).

**And it is inert three times over**, any one sufficient: the data is flat 1.0
at all 16 points; the branch that uses it is only reached when
`byte[0xFFFF782C] != 0`; and that branch's result is clamped to `[0.0, 0.0]` by
`0x0CC3EC` (CL) and `0x0CC3F0` (OL), **both of which are 0.0**. `clamp(v,0,0)`
returns 0.0 for every v.

The `0xFFFF7448` CL/OL mode flag selects which of the two zero limits is used —
the OL branch is the only one that multiplies by the table at all (`0x0395B8
fmul fr9,fr4`), and it is zeroed regardless.

The sibling branch (`byte[0xFFFF782C] == 0`, subroutine `0x3961C`) never touches
the table and uses a **live** limit of `0x0CC3E8 = 0.03`.

**Consequence:** `0xAD258` was logged as "the last unextracted multiplier in the
IPW stack". It was never in that stack. Closing it removes it as an injector-
sizing lever. Full trace and the redirect for the FFB-below-map gap:
`disassembly/analysis/ad258_wot_enrichment_trace.txt`.

---

## 43. `desc_func_xref.txt` marked 874 of 995 descriptors "invalid" because of an off-by-one — **FIXED 2026-08-16**

`is_valid_axis()` in `scripts/mapping/desc_to_func_xref.py` counted monotonic
**pairs** (maximum `len(vals)-1`) but compared against `len(vals) * 0.7`:

```python
increasing = sum(1 for i in range(len(vals)-1) if vals[i+1] >= vals[i])
return increasing >= len(vals) * 0.7
```

The caller passes `min(size, 3)`, so `vals` has 3 elements, `increasing` maxes
at 2, and the threshold is 2.1. **A perfectly monotonic axis returned False.**
The function returned False for every axis it was ever given, so every 1-D
descriptor was classified `invalid`; only 2-D descriptors (which skip the axis
check) survived.

Fixed to compare against the pair count. A second, unrelated guard rejected
`size > 64`, which is wrong for two real descriptors — `0xAE284` (65 points) and
`0xAB334` (78 points); raised to 256.

**Result: `invalid` drops from 874 to 2**, and both survivors are genuine —
`0xAF970` is float data (`bf800000` = −1.0, ...) that the pointer scan
mis-picked. `0xAD258` now classifies correctly as `1D_vs_ECT`, which is what
CLAUDE.md's rule-1 warning about derived products was pointing at.

**Open, flagged not settled:** with the classifier fixed, `0xAE284` decodes as a
**1-D, 65-point, float32** descriptor (axis `0xD4128` spanning 0..3.5, data
`0xD422C` spanning 0..304), classified `1D_vs_Load` and sitting in `knock_area`.
Project notes record `0xAE284` as an **RPM x IAT** knock-detection threshold.
Those cannot both be right. Not resolved here — flagged for a dedicated pass.

---

## 44. `KNOCK_FLAG` (`0xFFFF81BA`) is the shared pre-gate knock trigger — **RESOLVED 2026-08-16**

The repo's `logs/logcfg.txt` did not define `KNOCK_FLAG`, so the paramid behind
log column 34 was unknown and the channel was barred from use. The live logger
config was pulled off the SD card on 2026-08-16 and now matches the log:

```
paramname = KNOCK_FLAG
paramid   = 0xFF81BA          -> RAM 0xFFFF81BA (byte)
scalingrpn = x
```

**Writer.** Written at exactly two sites, both GBR-relative (which is why a
pointer-based scan finds only reads), inside the knock detector whose prologue
sets `GBR = 0xFFFF80FC` at `0x043798`:

```
043B5A  C0BE  mov.b r0,@(190,gbr)     ; 0xFFFF80FC + 190 = 0xFFFF81BA
043B5E  C0BE  mov.b r0,@(190,gbr)
```

Cleared to 0 on either early-out; set to 1 when the detector's magnitude test
passes and the cycle counter `r11` has reached the u16 threshold at
`0x0D29DC` (= 250). The companion byte `0xFFFF81BB` (`@(191,gbr)`) sub-classifies
the two set paths.

**Consumers.** Thirteen read sites. Two matter:
* `0x0443C4` — the FBKC path (`fbkc_path_trace.txt:21` calls it the primary
  FBKC trigger).
* `0x0463E2` — the FLKC learn routine loads it into `r7`; at `0x046460`
  `tst r7,r7` routes zero to the advance path and non-zero to the retard path.

**Verdict: it is a genuine knock-sensor-domain flag sitting UPSTREAM of both
FBKC and FLKC** — the pre-gate signal the channel was hoped to be. It is usable,
but as a witness of *detection*, not of *applied retard*, and with two caveats:

1. It is a **per-ignition-event** flag. At ~2000 rpm a 4-cylinder fires roughly
   every 15 ms while the logger samples at 25 Hz (40 ms), so the logged channel
   is an aliased ~1-in-2.7 snapshot. Counts are lower bounds and absence proves
   nothing.
2. Detection does not imply correction. The 8-14 concentration at rpm ~1999 x
   load ~0.44 sits **below the FLKC enable gate** (load 1.25, item 41), so FLKC
   provably cannot act there — which explains flag-set samples with no FLKC
   movement without needing any error in either channel.

---

## 45. `0xFFFF4130` — `adc_pipeline_trace.txt` and `boost_control_*` were wrong; item 10 was right — **FIXED 2026-08-16**

Three artifacts disagreed with `docs/corrections.md` item 10:

| artifact | claim |
|---|---|
| `disassembly/analysis/adc_pipeline_trace.txt:15` | ADDR 4 out = `0xFFFF4130` = **Atmospheric Pressure (Baro)** |
| `disassembly/analysis/adc_pipeline_trace.txt:18` | ADDR 7 out = `0xFFFF41E0` = **Battery Voltage** |
| `disassembly/analysis/boost_control_analysis.txt:190,330` | `ignition_switch_state`, "float, Ignition switch" |
| `disassembly/analysis/boost_control_raw.txt:209,274,789,867` | `ignition_switch_state` |

**Item 10 was right. `0xFFFF4130` is BATTERY VOLTAGE.** Settled again here from
the writer and its scaling, independently of the axis-name argument item 10 used:

```
005A40  C70C  mova @(0x005A74),r0    ; [0x5A74] = 0x47800000 = 65536.0
005A46  F32D  float fpul,fr3
005A48  F323  fdiv fr2,fr3           ; fr3 = filtered / 65536.0
005A4C  D30A  mov.l @(0x005A78),r3   ; [0x5A78] -> 0x0C0098, value 20.0
005A52  F312  fmul fr1,fr3           ; fr3 = (filtered/65536) * 20.0
005A56  F23A  fmov.s fr3,@r2         ; [0xFFFF4130] = fr3
```

Full scale is **0..20** — volts. Baro would scale to ~15 psi / ~101 kPa / ~1 bar.
This agrees with item 10's finding that `0xFFFF4130` feeds the definition-named
axis `0xD91CC` "Ignition Dwell / Battery Volts" (8, 10, 12, 14, 16 V).

The ADC **pipeline structure** in `adc_pipeline_trace.txt` is correct and is
corroborated by the writer (raw `0xFFFF402C` → filt `0xFFFF4134` → out
`0xFFFF4130`). Only the sensor NAME attached to ADDR 4 was wrong.

**`0xFFFF41E0` is not battery voltage either**, as item 10 already said. Traced:

```
008150  D215  mov.l @(0x0081A8),r2   ; -> 0x0C00B0 = 25.0
00815C  D313  mov.l @(0x0081AC),r3   ; -> 0x0C00B4 = -62.5
008160  F008  fmov.s @r0,fr0         ; inline float at 0x81B0 = 5/65536
008162  F23E  fmac fr0,fr3,fr2       ; fr2 = raw*25.0*(5/65536) - 62.5
008166  F12A  fmov.s fr2,@r1         ; [0xFFFF41E0] = fr2
```

Range **−62.5 .. +62.5**, zero at mid-scale — a bidirectional quantity, neither
volts nor pressure. **Identity NOT established; left deliberately unnamed.**

Corrected: `adc_pipeline_trace.txt` (ADDR 4, ADDR 7, and the summary line
claiming battery voltage = `0xFFFF41E0`), `boost_control_analysis.txt` and
`boost_control_raw.txt` (`ignition_switch_state` → `battery_voltage`, 5 sites).

`ad258_wot_enrichment_trace.txt` needed no change — its parenthetical
"(same block as FFFF4130 battery voltage)" is correct.

---

## 46. Seven fuel-dispatch slots are `bra` trampolines, and there is a THIRD dispatch table — **RESOLVED 2026-08-16**

Decoded from the bin. A slot is a trampoline when the address it holds is a `bra`.

```
table A @ 0x0480B8 (19 entries) -- one trampoline
  A[13] 0x03756C -> 0x03757E
table B @ 0x04A0B8 (20 entries) -- six trampolines
  B[ 5] 0x03160A -> 0x03161E     B[ 8] 0x039528 -> 0x039668
  B[10] 0x036C3C -> 0x036C48     B[11] 0x037B68 -> 0x037B74
  B[15] 0x03605E -> 0x03643A     B[17] 0x03A222 -> 0x03A230
```

The entry addresses in `fueling_pipeline_analysis.txt:50-72` all match the bin,
so the tables are right — but any analysis that read forward from a stub address
instead of the branch target analysed two instructions and then whatever
followed.

**`func_3952C`'s caller is found.** There is a third dispatch table: 93
contiguous code pointers at **`0x04ACB8`–`0x04AE28`**. Slot 20 (`0x04AD08`)
holds `0x00039524`, the stub whose `bra` lands on `0x03952C`.

```
0x00039524  occurs exactly once in the ROM, at 0x04AD08   (table C slot 20)
0x00039528  occurs exactly once, at 0x04A0D8 = table B base + 4*8  (B[8])
0x0003952C  occurs nowhere
0x00039668  occurs nowhere
```

So the 4-byte-apart stub pair `0x39524`/`0x39528` is **not** an off-by-one — the
two stubs belong to two different dispatch tables. Table B slot 8 reaches
`0x39668`; table C slot 20 reaches `func_3952C`. This closes the "caller
unlocated" item left open in `ad258_wot_enrichment_trace.txt`.

**Still open:** no 4-aligned literal points at `0x04ACB8` or `0x04ACB4`, so
table C's consumer is not located. Presumably reached with a non-zero
displacement or a computed base.

---

## 47. `0x37B74` — both existing names are unsupported — **OPEN 2026-08-16**

`0x037B68` is `A004` = `bra +4` → `0x037B74`, but it is one of **three adjacent
stubs**, not a lone trampoline:

```
0x37B68  A004 -> 0x37B74
0x37B6C  A071 -> 0x37C52
0x37B70  A096 -> 0x37CA0     <- itself slot 29 of table C (0x04AD2C)
```

`func_37B74` preamble, VERIFIED:

```
GBR = 0xFFFF7AB4                    (literal 0x037CEC)
r13 = 0xFFFF7AD8                    (literal 0x037D24)
fr8 = float[0xFFFF6624]  = RPM      -> [r13-4] = 0xFFFF7AD4
fr8 = float[0xFFFF6350]  = ECT      -> [r13]   = 0xFFFF7AD8
two table_lookup (0xBE830) calls on descriptors 0x0AC648 and 0x0AC634
```

Both descriptors decoded:

| desc | dim | count | type | axis | data |
|---|---|---|---|---|---|
| `0x0AC634` | 1D | 16 | uint8, 1/128 | `0x0CCE18` = 0,800,…,6400 (**RPM**) | `0x0CCE58` = **all zero** |
| `0x0AC648` | 1D | 16 | uint8, 1/128 | `0x0CC624` = −40..110 (**ECT**) | `0x0CCE68` = **all zero** |

`fueling_pipeline_analysis.txt:61` calls B[11] "Injector compensation (2D maps,
RPM/load indexed)" — wrong on dimensionality (1-D) and on axis (ECT, not load).
The competing "enrichC / AFL application" name is at least consistent with the
workspace (`enrichC` = `0xFFFF7AE4` = r13+12), but the write to `0xFFFF7AE4` was
**not** traced, so it is not asserted here.

**Neither name is supported by what was decoded, and no third name is invented.**
VERIFIED: 1-D, RPM- and ECT-indexed, both comps flat zero, workspace
`0xFFFF7AD8` under GBR `0xFFFF7AB4`. Like `0xAD258`, this term contributes
nothing on the current calibration. Whether the multiplicative fuel model's
third term is mislabeled remains **OPEN**.

---

## 48. 88 addresses are both a GBR base and a named scalar — `ram_reference.txt` ref counts are contaminated — **DOCUMENTED 2026-08-16**

Brief #2's D2 asked whether `0xFFFF798C` is a GBR workspace base or a scalar.
**It is both, and so are 87 other addresses.**

`cl_ol_analysis.txt:86` was **right**: `0xFFFF798C` is installed as a GBR base at
`0x03607E` and `0x036856` — the exact two sites it names, and the only two of
the ROM's 651 `ldc r0,gbr` sites that install that value. It is *also* written
as a float (`0x03603E`, `0x03621E`, `0x036236`, `0x036270`, `0x036306`, all
`fmov.s frX,@(r0,rN)` off base `0xFFFF79F0` with `r0 = -100`) and as a byte
(`0x0354B2`, `mov.b r0,@(224,gbr)`, GBR `0xFFFF78AC`). Both artifacts were
correct; they were describing different roles of the same address.

Computed mechanically — 459 distinct GBR base values against 481 named scalars:

- **88 addresses are both.** 36 are already named as a base/workspace/struct;
  52 read as physical scalars.
- **Dual-role is normal, not an error.** `0xFFFF6350 ect_current` (205 refs),
  `0xFFFF6624 rpm_current` (301), `0xFFFF63C4 mass_airflow_gps` (43) and
  `0xFFFF62DC throttle_plate_angle` (20) are all correctly named *and* GBR
  bases. A struct base whose offset 0 is the value itself. Do not "fix" them.
- **What is wrong is the `N refs` column** for those 88: it conflates GBR-base
  loads with scalar accesses, so the count overstates the evidence behind the
  NAME.

Treat the low-ref, workspace-shaped ones as **unverified naming** — the name may
have been invented to explain a base load: `0xFFFF798C timing_state_var`,
`0xFFFF7954 ol_enrichment_factor_A`, `0xFFFF7F74 blend_correction_C`,
`0xFFFF7AB4 afl_multiplier_output`, `0xFFFF8000 base_timing_offset`,
`0xFFFF805C timing_corr_5C`, `0xFFFF7A20 o2_sensor2_output`,
`0xFFFF7AF4 fuel_ipw_state_B`.

Banner added to `ram_reference.txt`. Reproduce with
`scripts/mapping/find_writers.py`.

---

## 49. `0xAE284` is a knock-signal transfer curve, not an RPM×IAT threshold — **FIXED 2026-08-16**

Project notes recorded `0xAE284` as the knock detection threshold, **RPM × IAT**,
with "no mrp/load input". Decoded from the bytes, all three parts are wrong.

The descriptor is **1-D, 65 points, float32**: axis `0x0D4128` spanning
0.0–3.5, data `0x0D422C` spanning 0.0–304.0. It read `invalid` in
`desc_func_xref.txt` until item 43's off-by-one was fixed *and* the `size > 64`
guard was raised — which is why it had never been decoded.

Its one consumer is the knock detector at `0x043798` (GBR `0xFFFF80FC`, the same
function that writes `KNOCK_FLAG`). The lookup input is neither RPM, load, nor IAT:

```
0437A8  D283  mov.l @(0x0439B8),r2   ; 0x0439B8 = 0xFFFF4304  (knock signal)
0437AA  F828  fmov.s @r2,fr8
0437AC  FC8D  fldi0 fr12
0437AE  FC85  fcmp/gt fr8,fr12       ; clamp at zero
0437B2  F8CC  fmov fr12,fr8
0437B8  F987  fmov.s fr8,@(r0,r9)    ; [0xFFFF8134] = clamped signal
0437BA  D481  mov.l @(0x0439C0),r4   ; r4 = 0x000AE284
0437BC  DC81  mov.l @(0x0439C4),r12  ; r12 = 0x000BE830 (table_lookup)
0437BE  4C0B  jsr  @r12
0437C0  F496  fmov.s @(r0,r9),fr4    ; delay slot: fr4 = the clamped signal
```

So it maps **knock signal level (0–3.5) → 0–304**. A sensor transfer curve.

The "no load input" claim is contradicted separately: the knock module contains
2-D **RPM × LOAD** tables, decoded from the bytes —

| desc | dim | Y axis (RPM) | X axis (LOAD) |
|---|---|---|---|
| `0x0AE5D8` | 14×5 uint8 | 1200,1600,2000,2400,2800,3200,3600,4000… | 0.5, 0.8, 1.4, 1.8, 2.2 |
| `0x0AE5F4` | 14×5 uint8 | same | same |
| `0x0AE610` | 14×5 uint8 | same | same |
| `0x0AE62C` | 14×6 uint8 | same | 0.5, 0.8, 1.0, 1.3, 1.8, 2.3 |

consumed at `0x0441C0`–`0x0441F0`. The detector itself also reads RPM
(`0xFFFF6624` → FR15) and engine load (`0xFFFF63F8` → FR14) at `0x04379C`/`0x0437A0`.

**Stated limit:** it is NOT established here that the 14×5 tables *are* the
detection threshold. What is settled is narrower and sufficient to retire the
old claim: `0xAE284` is not the threshold, is not 2-D, and is not RPM × IAT.
Treat "knock detection has no load input" as **UNVERIFIED**, not inverted.

---

## 50. The 8-14 FLKC movement was in-drive LEARNING, not map traversal — **CORRECTED 2026-08-16**

The prior reading of the 8-14 log was: "all 33 step-downs passed the traversal
test (0.25 steps in consecutive 40 ms samples) = lookups of a pre-learned map,
not in-drive learning." **That is backwards, and the method was invalid.**

Step SIZE cannot discriminate under a bucketed map (item 41). 0.25 is exactly
the Fine Correction Advance Value (`0xD2F48`), so an in-place ramp and a
traversal look identical by step size. Only the **cell index** separates them.

New tool `scripts/analysis/flkc_cell_trace.py` replicates the ECU band selector
exactly — boundaries plus downward-only hysteresis (50 rpm `0xD2F24`, 0.02 load
`0xD2F38`) — and computes `cell = rpm_band*5 + load_band` per sample.

Result on `logs/8-14 weekend 20.19c` (221,829 samples):

```
FLKC changes total : 64
  CELL TRAVERSAL   :  5   (index moved -- a different cell was read)
  IN-CELL CHANGE   : 59   (index held -- the STORED VALUE moved = LEARNING)
in-cell step sizes : {-1.00: 3, -0.25: 29, +0.25: 23, +0.50: 2, +1.00: 2}
```

**92% of FLKC movement was in-cell.** The textbook learn-then-recover cycle,
in place — e.g. cell 18 ramping 0.00 → −0.25 → −0.50 → −0.75 → −1.00 over four
consecutive samples at 2952–2998 rpm / 1.57–1.67 load, then cell 19 recovering
−1.00 → 0.00 in four +0.25 steps.

**The ECU was actively learning during the 8-14 drive.** Anything that treated
that FLKC map as historical readback needs revisiting.

Caveats: FLKC logs at 0.25 resolution (`x,0.25,*,32,-`), so sub-step movement is
invisible and counts are lower bounds; the band index is reconstructed from the
same 25 Hz rpm/load, so a fast excursion between samples could be misclassified
— but 5 of 64 is far too low to flip the conclusion.

---

## 51. Both registry CONFLICTs settled on the ROM side — XML fix is ECUFlash-side — **ROM SIDE FIXED 2026-08-16**

Both are definition-XML storagetype errors; the ROM code is right in both cases.
Per CLAUDE.md the repo XMLs must not be hand-edited — ECUFlash owns them.

**`0xC0BCC`** — "Boost disable during fuel cut-Load threshold" (tinywrex patches),
XML line 39, `type="1D" scaling="EngineLoad(g/rev)"`.

```
bytes 3f d9 99 99
  as float  = 1.7      <- how the ROM code reads it
  as uint16 = 16345    <- what the XML implies; nonsense as a load
```

**The editor currently displays 1.00 for this table. The real threshold is
1.7 g/rev.** Any reasoning that used "boost disable during fuel cut = 1.00 load"
used a wrong number.

**`0xD6214`** — "Idle Airflow Min Target Decel Initial Idle Activation Max Mode
Counter" (Idle Control), XML line 1422.

```
bytes 00 12 00 08
  as int16 = 18        <- how the ROM code reads it, and a sane counter
  as float = 1.65e-39  <- what the XML declares; a denormal, garbage
```

**Fix, in the ECUFlash UI, then `.\scripts\sync_defs.ps1 -Pull`:**
`c0bcc` → storagetype float; `d6214` → storagetype uint16/int16, scaling
rawecuvalue. Run `.\scripts\sync_defs.ps1` first — repo and ECUFlash have been
out of sync since 2026-04-07 and the repo carries ~37 tables ECUFlash does not,
so a blind `-Pull` deletes them.

---

## 52. Writer traces for items 3–5 — **PARTIALLY FIXED 2026-08-16**

New tool `scripts/mapping/find_writers.py` handles all four write forms (direct,
displacement, indexed `@(r0,Rn)`, GBR-relative) and resolves base registers by
backwards scan. Self-tested against `0xFFFF6354` and `0xFFFF81BA`; it reproduced
every known writer **and found one additional writer for each**
(`0x01F888` and `0x0440A4` respectively) that the hand method had missed.

- **`0xFFFF782C`** (selects which branch of `func_3952C` runs): written at
  `0x03408C` (`mov.b r2,@r5`) and `0x03445E` (`mov.b r0,@(12,gbr)`,
  GBR `0xFFFF7820`). Both byte-sized. The write *conditions* are not decoded.
- **`0xFFFF7800`**: written at `0x03407E` / `0x034088`, `fmov.s frX,@(r0,r5)`
  off base `0xFFFF782C` with `r0 = -44`. Note the base is the item-3 flag
  itself, so `0xFFFF782C` is both a byte flag and a struct base.
- **`0xFFFF77D8` / `0xFFFF77DC`**: **no writer found.** Stated plainly — the
  tool resolves bases loaded from a literal pool, so a base built by arithmetic
  is invisible to it. Do NOT conclude these are read-only.

---

## 53. The knock detector's tables are knock-signal and RPM — the RPM×LOAD tables belong to timing blend — **REFINES item 49, 2026-08-16**

Item 49 established that `0xAE284` is a 1-D knock-signal curve, not an RPM×IAT
threshold, and noted that the knock module contains 2-D **RPM × LOAD** tables.
Tracing those tables end to end changes the second half of that conclusion.

**The detector (`0x043798`, GBR `0xFFFF80FC`) does exactly two lookups:**

| desc | shape | input | data |
|---|---|---|---|
| `0xAE284` | 1-D, 65pt, float32, axis 0.0–3.5 | `float[0xFFFF4304]` clamped ≥0 (knock signal), call site `0x0437BA` | 0.0–304.0 |
| `0xAE290` | 1-D, 10pt, float32, axis 800–8000 | FR15 = RPM (`0xFFFF6624`), call site `0x043942` | **all zero** |

Neither is IAT-indexed. Neither is load-indexed. `0xAE290` is flat zero as
calibrated, so it contributes nothing.

**The four 2-D RPM × LOAD tables are not part of detection.** Traced:

- Written at `0x0441C0`–`0x0441FE`: four `jsr 0xBE8E4` (2-D lookup) calls with
  FR4 = FR15, FR5 = FR12, results stored to `0xFFFF81DC` / `81E0` / `81E4` /
  `81E8` (base `0xFFFF81E8`, `r0` = −12/−8/−4/0).
- Axis inputs, from literals `0x044244`/`0x044248`/`0x04424C`: FR15 = RPM
  (`0xFFFF6624`), FR12 = **engine load** (`0xFFFF63F8`), FR14 = ECT
  (`0xFFFF6350`). Gated on `[0xD2D98]` = 7000, `[0xD2D9C]` = 0.0,
  `[0xD2DA0]` = 60.0.
- **Read at `0x03F5F0`, `0x03F680`, `0x03F734` — all inside
  `task50_timing_blend` (`0x03F368`–`0x03FCA2`)**, not by the knock detector.

**Net, stated carefully because it partly walks back item 49:**

- "Threshold = RPM × IAT @ `0xAE284`" — **wrong**, unchanged.
- "The detector has no load input" — the detector *does* read engine load into
  FR14 at `0x0437A0`, so the literal statement is false. **But** neither of its
  two lookup tables is load-indexed, and the RPM×LOAD tables turn out to be
  timing-blend inputs. So the *spirit* of the old claim — no load term in the
  detection threshold — now looks **more** likely, not less.
- What FR14 is used for inside the detector is **not traced**. Until it is,
  neither "has a load term" nor "has no load term" is established.

The address and the axes were wrong; the conclusion may well be right for the
wrong reason. Do not cite either version as settled.

---

## 54. `0x37B74` does NOT write enrichC — **NARROWS item 47, 2026-08-16**

`scripts/mapping/find_writers.py` over `0xFFFF7AE4` (enrichC) returns exactly
one writer in the whole ROM:

```
FFFF7AE4  WRITE GBR  0367F2: mov.l r0,@(80,gbr)   ; GBR=FFFF79A4 set @03644E
```

Two consequences:

1. The write is `mov.l` of an **integer** register, not `fmov.s`. Whatever
   `0xFFFF7AE4` holds, it is not written as a float here.
2. The writer sits in the function whose GBR is installed at `0x03644E` — the
   **OL fuel map selector** reached via table B[15] (`0x03605E` → `0x03643A`).
   It is **not** `func_37B74`.

So the pairing "enrichC (`0xFFFF7AE4`, AFL application `0x37B74`)" is wrong:
the two halves describe different functions. `func_37B74`'s own outputs go to
its `0xFFFF7AD8` workspace (`[r13-4]` = `0xFFFF7AD4`, `[r13]` = `0xFFFF7AD8`).

**"AFL application writing enrichC" is now positively excluded** — which is
progress, because it was the load-bearing half of the multiplicative fuel
model's third term. What `func_37B74` actually is remains open (item 47); both
candidate names stay unsupported.

---

## 55. ECUFlash definition sync — the repo is ahead by 37 tables but has one bounds REGRESSION — **REPORTED 2026-08-16**

Ran `.\scripts\sync_defs.ps1` (report-only; nothing was written). Both files
show DIVERGED / "ECUFLASH is newer", but that is a **52-second mtime artifact**
(repo 7/26 9:23:08 PM vs ECUFlash 7/26 9:24:00 PM), not newer content.

| | repo | ECUFlash |
|---|---|---|
| project XML | 104,949 B / 533 named tables | 64,712 B / 499 |
| base XML | 585,548 B / 1235 tables | 585,194 B / 1235 |

**Project — the repo is AHEAD.** 37 tables exist only in the repo (matching
CLAUDE.md's "~37 tables"): the fuel-pump duty split, the CL/OL MAF hysteresis
set, post-transient knock window/bleed defs, map-switching secondary gates,
boost enable/disable thresholds, torque-request MAF gates. Only 3 exist only in
ECUFlash, and all three are superseded predecessors:

- `Fuel Pump Duty` → repo split into High / Low / Max
- `CL to OL Enrichment Threshold (MAF)` → repo **deliberately removed** it; the
  repo's 32BITBASE carries a comment recording that it duplicated
  `Minimum Primary Open Loop Enrichment (Throttle)` at the same ROM address,
  with a throttle axis (10.93–89.06), not MAF
- `AFL Ramp Rate (CL to OL Transition Speed)`

A blind `-Pull` would delete 37 tables and resurrect 3 superseded ones.

**Base — identical table membership (1235 both sides).** The 354-byte delta is
almost all reordering plus that removal comment, with one real change, and on
that one **the repo is WRONG**:

```
scaling EngineLoad(g/rev)1
    ECUFlash:  max="8"
    repo:      max="5"     <-- REGRESSION
```

`Engine Load Limit A (Maximum)` reads **8.00** in the 19c bin (via
`scripts/defs.py`). With `max=5` ECUFlash would **clamp** that table — exactly
the `BOUNDS-SUSPECT` failure mode CLAUDE.md warns about.

**Recommended order (not executed — writing to Program Files is Dean's call):**

1. Fix `EngineLoad(g/rev)1` `max` back to **8** first, or a `-Push` writes the
   clamp into ECUFlash.
2. Then `-Push` (repo → ECUFlash), **not** `-Pull`.
3. Re-run `.\scripts\sync_defs.ps1` to confirm convergence.

This closes the "repo and ECUFlash have been out of sync since 2026-04-07"
item with a direction and a reason, rather than leaving it as a standing warning.

---

## 56. The knock detector DOES have a load input — four per-cylinder 2×2 RPM×LOAD tables, all zeroed — **SETTLES items 49 and 53, 2026-08-16**

Items 49 and 53 each got half of this. This is the traced answer.

The detector at `0x043798` performs **three** table lookups, not two. The third
is the one that matters:

```
043860  D65D  mov.l @(0x0439D8),r6   ; r6 = 0x00063E68 (per-cylinder ptr table)
043862  C4B0  mov.b @(176,gbr),r0    ; r0 = byte[0xFFFF81AC] = CYLINDER index
043866  4008  shll2 r0
043868  046E  mov.l @(r0,r6),r4      ; r4 = that cylinder's descriptor
04386A  F4FC  fmov fr15,fr4          ; FR4 = RPM          (0xFFFF6624)
04386C  D559  mov.l @(0x0439D4),r5   ; r5 = 0x000BE8E4 (2-D table_lookup)
04386E  450B  jsr  @r5
043870  F5EC  fmov fr14,fr5          ; FR5 = ENGINE LOAD  (0xFFFF63F8)
043872  E0D8  mov #-40,r0
043874  F907  fmov.s fr0,@(r0,r9)    ; result -> workspace
```

Pointer table at `0x00063E68`, exactly four entries (one per cylinder; the next
two words are `0xFFFF81AD`/`0xFFFF81AF`, adjacent unrelated data):

| cyl | descriptor | shape | Y = RPM | X = LOAD | data |
|---|---|---|---|---|---|
| 0 | `0x0AE724` | 2×2 float32 | 800, 7600 | 0.8, 2.2 | all 0.0 |
| 1 | `0x0AE74C` | 2×2 float32 | 800, 7600 | 0.8, 2.2 | all 0.0 |
| 2 | `0x0AE738` | 2×2 float32 | 800, 7600 | 0.8, 2.2 | all 0.0 |
| 3 | `0x0AE760` | 2×2 float32 | 800, 7600 | 0.8, 2.2 | all 0.0 |

Typecode is `0x00` (float32), so `table_lookup` skips scale/bias entirely — the
apparent scale/bias fields in those records are meaningless and must not be quoted.

**This reconciles the whole argument:**

- The detection path **is** structurally indexed by RPM × engine load, per
  cylinder. "No load input" is **false** as a claim about the code.
- Those tables are **zero in every cell**, so the load term contributes nothing
  as this ROM is calibrated. "No load input" is **true** as a claim about
  observed behaviour.

That is why the old note survived empirical checking for so long: right about
the effect, wrong about the mechanism. Both earlier passes in this session were
half-right — item 49 said the load claim was false, item 53 said it looked true
again; neither had found this lookup.

**It also makes the load term a latent lever.** Populating `0xAE724` / `0xAE738`
/ `0xAE74C` / `0xAE760` would make knock detection load-sensitive. Recorded, not
proposed.

Corrected lookup count for the detector — **three**: `0xAE284` (1-D on knock
signal `0xFFFF4304`, live, 0–304), `0xAE290` (1-D on RPM 800–8000, all zero),
and the four per-cylinder 2×2 RPM × LOAD tables above (all zero).

**Still open:** whether the 2×2 lookup is the threshold itself or a per-cylinder
trim added to one. Its result lands at `[r9-40]` and is consumed by the
arithmetic at `0x043888`–`0x0438B0`.

---

## 57. All three fuel dispatch tables are equally unreferenced — reframes item 46 — **SCOPED 2026-08-16**

Item 46 left "table C's consumer is not located" as an open item. Checked
exhaustively, then checked the same way against the two *known* tables:

| table | address | literal refs anywhere, any alignment | `mova` into it |
|---|---|---|---|
| A | `0x0480B8` | **0** | 0 |
| B | `0x04A0B8` | **0** | 0 |
| C | `0x04ACB8` | **0** | 0 |

**This was never a table-C anomaly.** No dispatch table in this ROM has a
locatable reference, which means the existing analysis of tables A and B never
established their consumer either. The access is presumably a base built by
arithmetic (task id → table address) or a pointer initialised into RAM at
startup.

The open question is therefore not "what calls `func_3952C`" — item 46 answered
that (table C slot 20) — but "what walks the dispatch tables at all". That is a
scheduler question, not a fuel question. Correctly scoped, still open.

---

## 58. `0xAD7E0` is not a valid table; `0xCC51C`/`0xCC530` are not "gains" — **CHECKED 2026-08-16**

The three addresses brief #2 flagged as the genuine unknowns, all sourced from
`fueling_pipeline_analysis.txt` — the file that got `0xAD258` wrong four ways.

**`0xAD7E0`** parses as 2-D 5×3 float32, Y = 6.5 / 9.0 / 11.5 / 14.0 / 16.5,
X = −1000 / 0 / 1000, data at `0x0D106C`. The axes are plausible; the data is not
a table:

```
[0.0, 0.0, 0.0]
[0.0, 0.0, 0.0]
[0.0, 0.0, 5.0]
[7.0, 10.0, 1.29e+20]        <- garbage
[1.73e+18, 131328.0, 0.0]    <- garbage
```

No calibration table contains 1.29e+20. **The descriptor is malformed or its
data pointer is wrong. Treat `0xAD7E0` as NOT a valid table and do not cite it.**
One literal reference, at `0x030410`.

**`0xCC51C`** = `43 ff 00 00` = float **510.0** (literal ref `0x03BD0C`).
**`0xCC530`** = `46 1c 40 00` = float **10000.0** (literal ref `0x03BD20`).

Project notes label these "tip-in/out gains". 510 and 10000 are not gains — they
are limits or counter thresholds, and the surrounding code at `0x03BC30`–`0x03BC64`
is byte flag / state-machine work (`mov.b r0,@(1..7,r14)`, `cmp/hi`), not a
multiplicative fuel path. **Values VERIFIED; the "gains" name is UNSUPPORTED.**
Not renamed — there is no evidence for a replacement name yet.

---

## 59. CORRECTION TO ITEM 56 — the knock threshold tables are NOT zeroed; they are populated, and the load dimension is exactly FLAT — **2026-08-16**

Item 56 said the per-cylinder RPM × LOAD tables were "zero in every cell". **That
was my decode error, not the ROM.** I multiplied by the `scale`/`bias` fields of
records whose typecode is `0x00` (float32) — and `table_lookup` explicitly
**skips** scale/bias for typecode 0 (`0x0BE84A tst r3,r3 / bt 0x0BE858`). Those
fields hold unrelated bytes, so the product came out ~1e-37 and rounded to 0.0.
Same class of error as the descriptor width bug: trusting a field the code
doesn't read.

### The detector's five lookups, decoded correctly

| # | site | helper | descriptor(s) | input | data |
|---|---|---|---|---|---|
| 1 | `0x0437BE` | `0xBE830` 1-D | `0xAE284` | knock signal `0xFFFF4304`, clamped ≥0 | 0, 0, 32, 51, 64, 74 … 304 |
| 2 | `0x043858` | `0xBE8E4` 2-D | per-cyl `0xAE6D4`/`6E8`/`6FC`/`710` via ptr table `0x063E58` | FR4 = RPM, FR5 = **LOAD** | **3.60 → 3.45** |
| 3 | `0x04386E` | `0xBE8E4` 2-D | per-cyl `0xAE724`/`738`/`74C`/`760` via `0x063E68` | FR4 = RPM, FR5 = **LOAD** | **1000.0** everywhere |
| 4 | `0x043920` | `0xBE830` 1-D | per-cyl `0xAE29C`/`2A8`/`2B4`/`2C0` via `0x063E48` | RPM | **16.0** everywhere |
| 5 | `0x043944` | `0xBE830` 1-D | `0xAE290` | RPM | 8, 10, 10, 10, 10, 10, 12, 13, 10, 10 |

There are **five** lookups and **two** of them are 2-D RPM × LOAD, per cylinder.
Item 56 found only one of the two and mis-read its data.

### Lookup 2 is the real threshold, and here are its numbers

`0xAE6D4` (cylinder 0; the other three are structurally identical):
18-point RPM axis `0xD5C0C` = 800, 1200 … 7600; 2-point load axis `0xD5C54` =
**0.8, 2.2**; data at `0xD5C5C`, 36 float32.

```
RPM   800 1200 1600 2000 2400 2800 3200 3600 4000 4400 4800 5200 5600 6000 6400 6800 7200 7600
val  3.60 3.60 3.60 3.60 3.60 3.60 3.55 3.55 3.55 3.55 3.50 3.45 3.45 3.45 3.45 3.45 3.45 3.45
```

**The two load planes are byte-identical** — verified directly:
`rom[0xD5C5C:0xD5C5C+72] == rom[0xD5C5C+72:0xD5C5C+144]` is `True`. The 2-D
helper reads the row count from `mov.w @(0,r4),r0` (= 18) and the data pointer
from `mov.l @(12,r4),r1`, so the layout is two 18-value load planes, not 18
rows of 2.

### Final answer on the load question

- The knock detection threshold **is** structurally RPM × engine load, per
  cylinder, and it **is** populated: 3.60 at low RPM falling to 3.45 above 5200.
- **The load dimension is exactly flat.** Both load planes are identical, so
  changing load changes the threshold by nothing.
- That is why "knock detection has no load input" survived every empirical
  check: correct about the effect, wrong about the mechanism — and item 56's
  "zeroed" explanation was also wrong. The tables are populated; it is the load
  *axis* that is degenerate.
- It remains a **latent lever**: differentiating the two load planes in
  `0xAE6D4`/`6E8`/`6FC`/`710` would make detection load-sensitive. Recorded, not
  proposed — and note the threshold is in knock-signal units (same 0–3.5 domain
  as `0xAE284`'s axis), not degrees.

### Scope of the decode error

Checked every other table decoded this session for the same mistake:
`0xAC634` / `0xAC648` (item 47, `0x37B74`'s comps) are typecode `0x04` (uint8),
where scaling **is** applied — and their RAW bytes are all zero, so that
conclusion stands. `0xAD7E0` (item 58) was read raw both times, so its garbage
data stands. Only item 56's four 2×2 tables and `0xAE290` were affected.

---

## 60. The descriptor scanner under-reported by 30% — two more instances of the same off-by-one, plus a phase-locked walk — **FIXED 2026-08-16**

Ran the typecode-0 sweep Dean asked for. It found no corrupted values in any
committed artifact (see the sweep result at the end), but it did expose that
`descriptor_map.txt` was **missing a third of the descriptors in the ROM**.

### Bug A — the same `is_valid_axis` off-by-one, in two more files

Item 43 fixed this in `desc_to_func_xref.py`. It was also present, verbatim, in
`scan_descriptors.py` and `name_descriptors.py`:

```python
increasing = sum(1 for i in range(len(vals)-1) if vals[i+1] >= vals[i])
return increasing >= len(vals) * 0.7
```

`increasing` counts **pairs**, so its maximum is `len(vals)-1`, but the
threshold is `len(vals)`. **For a 2-point axis that is `1 >= 1.4` — False for a
perfectly monotonic axis.** Every narrow-axis descriptor in the ROM was silently
excluded, including all eight per-cylinder knock tables
(`0xAE6D4`/`6E8`/`6FC`/`710` and `0xAE724`/`738`/`74C`/`760`) — the very tables
item 59 had to decode by hand because they were not in the map.

### Bug B — the walk was phase-locked

```python
d = try_parse_2d(rom, addr) or try_parse_1d(rom, addr)
if d: addr += d["total_bytes"]     # 20 or 28
else: addr += 2
```

Advancing by the **record size** means any descriptor starting inside the
skipped span is never tested. Descriptors are interleaved at 12-byte offsets in
places, so the walk locked onto one phase. Symptom: raising the size guard
swapped `0xAE290`/`2A8`/`2C0`/`2D8` **out** and `0xAE284`/`29C`/`2B4`/`2CC`
**in** — while the detector trace proves *both* sets are real. Fixed to a fixed
4-byte stride (descriptors are 4-byte aligned; they hold u32 pointers).

### Bug C — the `size > 64` guard, third instance

Raised to 256 here too. `0xAE284` is 65 points and `0xAB334` is 78.

### Result

| | before | after |
|---|---|---|
| descriptors | 760 (1D 621 / 2D 139) | **1094** (1D 851 / 2D 243) |
| float32 / uint8 / uint16 | 149 / 215 / 396 | 326 / 287 / 481 |
| known-real descriptors missed | 12 of 16 | **0 of 16** |

Validation, because a 44% jump demands it:
- **1094 distinct data pointers, zero aliasing.** No two descriptors claim the
  same data pointer — random false positives would collide.
- **818 pass the strict contiguity rule** (`axis + count*4 == data`), against
  the 780 that `coverage_map.py` accepts independently by that same rule. The
  ~276 that don't are exactly the case coverage_map documents as its own blind
  spot: descriptors that *share* an axis with a neighbour.
- `scan_descriptors.py` and `name_descriptors.py` are independent
  implementations and now agree on 1094.

### Also fixed

- `scan_descriptors.py` applied `raw * scale + bias` unconditionally in its
  data-sample block, and printed the scale/bias columns for float32 rows. Both
  are now guarded; float32 rows print `--`, so the typecode-0 trap cannot be
  re-entered by reading the artifact.
- `scan_descriptors.py` now imports `TYPE_NAMES`/`TYPE_SIZES` from
  `scripts/desc_types.py` — the last duplicated copy of that map is gone.
- `gen_descriptor_labels.py` read `disassembly/named_descriptors.txt` and wrote
  `disassembly/descriptor_labels.txt`; both live under `disassembly/maps/`.
  Fixed, and `descriptor_labels.txt` regenerated to 1094 labels
  (f32 326 / u8 287 / u16 481 — matching the map exactly).
- `scripts/desc_types.py` gained `read_table()`, `scaling()`, `typecode()` and
  `is_2d()`. **Use `read_table()`; do not hand-roll `raw * scale + bias`.** It
  returns `scale=None` for typecode 0 and decodes 2-D data as X planes of Y
  values (verified on `0xAE6D4`, whose two 18-value load planes are
  byte-identical).

### Sweep result — no committed artifact was corrupted

All 149 (now 326) float32 descriptors hold an implausible value in the scale
field, so applying it always corrupts. Checked every `disassembly/analysis/*.txt`
and `disassembly/maps/*.txt` that mentions a float32 descriptor: eleven files do,
and **none of them print decoded values** — they are pool references, call sites
and labels. The corruption was confined to my own session analysis (item 56),
already corrected by item 59.

### Known gap, deliberately not closed

`ImportAE5L600L.java` still carries **860** `desc_*` labels covering the old
760-descriptor census. Those labels are correct but incomplete — 334 new
descriptors have no Ghidra label. `update_import_java.py` **must not be re-run**
to fix it: it is insert-only (appends a block before the final printf), so a
re-run duplicates every label, and its paths are wrong. A do-not-run banner was
added to that script. Closing the gap needs a replace-in-place rewrite.

---

## 61. `find_writers.py` double-scaled displacements — item 54's citation was wrong — **FIXED 2026-08-16**

Working item 4b exposed two bugs in the tool built for item 52.

**Bug A — displacements were scaled twice.** `sh2e_disasm` already prints every
displacement in **bytes**:

```python
0x1: f"mov.w r0,@({d8*2},gbr)"   0x2: f"mov.l r0,@({d8*4},gbr)"
op 0x1: f"mov.l {F},@({d4*4},{R})"   0x1: f"mov.w r0,@({d4*2},{F})"
```

`find_writers.py` then multiplied by the operand size again, putting every
`mov.w` target **2×** and every `mov.l` target **4×** too far. Fixed in both the
GBR and the register-displacement branches.

**Impact, checked rather than assumed.** In the `0xFFFF77D0`–`0xFFFF7990` sweep,
21 of 121 GBR writes are `mov.w`/`mov.l` and so had wrong targets before; 100 are
`mov.b` and were always correct. Every writer cited in **items 48 and 52** is
`mov.b` or INDEXED — those claims stand unchanged. `0xFFFF798C` in fact gains a
writer (`0x035A6A mov.w r0,@(56,gbr)`, GBR `0xFFFF7954`), reinforcing item 48's
dual-role finding.

**Item 54 is the one that was wrong.** It cited
`0x0367F2 mov.l r0,@(80,gbr)` (GBR `0xFFFF79A4`) as the writer of `0xFFFF7AE4`.
With the correct math that instruction targets `0xFFFF79A4 + 80 = 0xFFFF79F4`,
not `0xFFFF7AE4`. The real writer is:

```
FFFF7AE4  WRITE GBR  0365AA: mov.w r0,@(320,gbr)   ; GBR=FFFF79A4 set @03644E
```

**Item 54's conclusion survives** — the writer is still in the OL fuel map
selector region, still not `func_37B74`, so "enrichC = AFL application at
`0x37B74`" remains positively excluded. Only the address and width were wrong.
The width is worth noting on its own: `0xFFFF7AE4` is written **16-bit**, which
sits badly with the fuel model treating `enrichC` as a float multiplier.

**Bug B — `r0` was only tracked through `mov #imm,r0`.** Real code walks a struct
with `mov #-64,r0 / extu.b r0,r0 / add #4,r0 / …`, so most indexed writes were
invisible. `r0` is now tracked through `add #imm,r0` and `extu.{b,w} r0,r0`, and
invalidated when any other instruction writes it.

---

## 62. Item 4b — `0xFFFF77D8` / `0xFFFF77DC` writers still not found, but the question they gate is now CLOSED — **2026-08-16**

After fixing both tool bugs above, all four addressing forms still find **no
writer** for either address. Stated plainly rather than concluded away: the tool
cannot resolve a base register loaded from memory or built by register
arithmetic, so absence here is not proof.

**But the reason the item mattered is settled without them.** These two feed
branch A of `func_3952C` (the branch that does NOT use `0xAD258`), via
subroutine `0x3961C`:

```
039624  F540  fadd fr4,fr5     ; sum = [FFFF77DC] + [FFFF77D8]
039626  F89D  fldi1 fr8
039628  F580  fadd fr8,fr5     ; t = 1.0 + sum
       BE608(t, 0.0, 1/8192)   ; t approximately zero?  -> output 0
       BE628(1.0, t)           ; 1/t
039650  F080  fadd fr8,fr0     ; fr0 = 1/t - 1     (fr8 = -1.0)
039656  D647  mov.l @(0x039774),r6  ; = 0x000CC3E8 = 0.03
03965A  420B  jsr @r2               ; BE56C = clamp(value, 0.0, 0.03)
03965E  FE0A  fmov.s fr0,@r14       ; [FFFF7BAC] = result
```

The clamp floor is **0.0**, so the output exceeds zero only when
`1/t - 1 > 0`, i.e. `t < 1.0`, i.e.:

> **branch A produces a non-zero result only when
> `[0xFFFF77DC] + [0xFFFF77D8] < 0`, and even then it is capped at 0.03.**

It is a one-sided, 3%-max enrichment that arms only on a *negative* combined
trim. Whatever writes those two addresses, the branch contributes nothing while
their sum is ≥ 0.

**This closes the caveat left open in item 42.** That item said branch B is
clamped to `[0.0, 0.0]` but flagged that "which branch the car actually runs is
UNVERIFIED … it does determine whether the 0.03 limit at `0xCC3E8` is live".
Now: branch B is identically zero, and branch A is zero unless the trim sum goes
negative. So `func_3952C` contributes nothing to `0xFFFF7BAC` in the ordinary
case regardless of which branch runs, and `0xAD258` — which only branch B
consults — is inert either way.

Remaining, and correctly scoped: *what writes* `0xFFFF77D8`/`0xFFFF77DC`, and
whether their sum ever goes negative in practice. The second is a log question
(they are the AFC/AFL trim pair region), not a disassembly one.

---

## 63. ITEM 7 RESOLVED — the "fuel dispatch tables" are LITERAL POOLS, and nothing walks them — **2026-08-16**

Item 57 left this as "what walks the dispatch tables — a scheduler question".
The answer is that **nothing does, because they are not tables.**

### They are literal pools

For each of the three regions, the fraction of entries individually loaded by a
PC-relative `mov.l @(disp,PC),Rn` instruction:

| region | entries | individually PC-relative loaded |
|---|---|---|
| "table A" `0x047F9C`–`0x048100` | 90 | **89 (99%)** |
| "table B" `0x04A070`–`0x04A1D4` | 90 | **90 (100%)** |
| "table C" `0x04ACB8`–`0x04AE28` | 93 | **93 (100%)** |

There is no base pointer because none is needed — every entry is addressed
individually from code within PC-relative range. That is exactly why item 57's
exhaustive search found no literal and no `mova` for any of the three: it was
looking for something that does not exist.

**The analysis-assumed start addresses were also wrong.** `fueling_pipeline_analysis.txt`
treats the tables as beginning at `0x0480B8` and `0x04A0B8`; the actual
contiguous pointer runs begin at `0x047F9C` and `0x04A070`, so the assumed bases
are slots 71 and 18 of their pools, not slot 0.

### What the "slots" actually are

Two of the three pools serve **hand-unrolled straight-line call sequences** —
long runs of the identical three-instruction pattern:

```
04AA6C  D292  mov.l @(0x04ACB8),r2
04AA6E  420B  jsr  @r2
04AA70  1F41  mov.l r4,@(4,r15)      ; delay slot
04AA72  D292  mov.l @(0x04ACBC),r2
04AA74  420B  jsr  @r2
04AA76  0009  nop
                ... 92 consecutive calls ...
```

| pool | call sequence | count |
|---|---|---|
| C | `0x04AA6C`–`0x04AC8E` | 92 consecutive `jsr` |
| B | `0x049E14`–`0x04A030` | 91 consecutive `jsr` |

Pool A's consumers are scattered rather than one unrolled chain, but it is still
a literal pool (89 of 90 entries individually loaded).

The enclosing function for pool C begins at `0x04AA58` and is guarded:

```
04AA5C  D295  mov.l @(0x04ACB4),r2   ; 0x04ACB4 = 0xFFFF8EDC (sched_disable_flag)
04AA5E  6620  mov.b @r2,r6
04AA60  2668  tst r6,r6
04AA62  8901  bt 0x04AA68
04AA64  A1FD  bra 0x04AE62            ; disabled -> skip the whole sequence
```

So these ARE the scheduler task lists — but implemented as unrolled code, not as
data walked by an interpreter. The "slot index" is a pool ordinal, which happens
to equal call order, so the **ordering is meaningful** even though the
"dispatch table" mechanism is fiction.

### This also completes item 46

Item 46 found that `0x04AD08` holds `0x00039524`, the stub whose `bra` reaches
`func_3952C`, and called it "table C slot 20". The fact stands and now has a
mechanism:

```
04AAE4  D288  mov.l @(0x04AD08),r2   ; r2 = 0x00039524
04AAE6  420B  jsr  @r2               ; <-- THE CALLER OF func_3952C
04AAE8  0009  nop
```

`func_3952C` is **call #20** of the 92-call sequence at `0x04AA6C`. For contrast,
`0x039528` (which reaches `0x039668`) is **call #26** of pool B's sequence, from
`0x049EB2`. The two stubs 4 bytes apart are reached from two different call
sequences — as item 46 said, but now with the call sites named rather than
inferred.

### Corrections owed

- `fueling_pipeline_analysis.txt`'s "dispatch table A/B" framing is wrong in
  mechanism and wrong in base address. The entry addresses it lists are correct
  and the ordering is meaningful; the "table" is a literal pool.
- Item 57's framing ("all three dispatch tables are equally unreferenced …
  presumably a base built by arithmetic or a pointer initialised into RAM") is
  superseded: there is no base at all.

---

## 64. ITEM 9b RESOLVED — `func_37B74` is a bounded multiplicative fuel correction, and it IS on the fuel path — **2026-08-16**

Item 47 left both candidate names unsupported. Tracing the function's output
settles it.

### What it computes

```
037C10  F49D  fldi1 fr4              ; fr4 = 1.0
037C14  F0D6  fmov.s @(r0,r13),fr0   ; r0=-28 -> [0xFFFF7ABC]
037C18  F8D6  fmov.s @(r0,r13),fr8   ; r0=-24 -> [0xFFFF7AC0]
037C1A  F082  fmul fr8,fr0
037C1E  F8D6  fmov.s @(r0,r13),fr8   ; r0=-20 -> [0xFFFF7AC4]
037C20  F082  fmul fr8,fr0
037C24  F8D6  fmov.s @(r0,r13),fr8   ; r0=-16 -> [0xFFFF7AC8]
037C26  F48E  fmac fr0,fr8,fr4       ; fr4 = 1.0 + (A*B*C*D)
037C28  D247  mov.l @(0x037D48),r2   ; 0x000BE56C = clamp
037C2C  C748  mova @(0x037D4C),r0    ; upper = 1.5
037C30  420B  jsr  @r2
037C32  F508  fmov.s @r0,fr5         ; lower = 0.5
037C38  FD07  fmov.s fr0,@(r0,r13)   ; r0=-36 -> [0xFFFF7AB4]  <-- OUTPUT
```

with `r13 = 0xFFFF7AD8`, so the output address is **`0xFFFF7AB4`**.

**`output = clamp(1.0 + A·B·C·D, 0.5, 1.5)`** — and the bypass path writes
**1.0** exactly:

```
037C3A  F49D  fldi1 fr4
037C3E  FD47  fmov.s fr4,@(r0,r13)   ; r0=-36 -> [0xFFFF7AB4] = 1.0
```

A term whose neutral value is 1.0 and whose range is bounded ±50% is a
**multiplicative correction**, not a compensation offset.

### It is on the fuel path

`0xFFFF7AB4` has exactly two readers, and both are decisive:

| reader | enclosing function |
|---|---|
| `0x0301FC` | **`fuel_pw_calc`** (`0x0301E4`–`0x030674`) |
| `0x0347D4` | **`afl_pipeline`** (`0x034488`–`0x037B74`) |

`0x0301FC` sits 24 bytes into the fuel pulse-width calculator — it is one of the
first things that routine reads. **That closes item 47's "is it on the fuel path
at all" question: yes.**

### Which name is right

- **"Injector compensation (2D maps, RPM/load indexed)"**
  (`fueling_pipeline_analysis.txt:61`) is **WRONG**. Its two comps are **1-D**
  and indexed by **RPM** (`0xAC634`) and **ECT** (`0xAC648`) — not 2-D, not load.
- **"AFL application"** is **SUPPORTED**: the output RAM `0xFFFF7AB4` is already
  named `afl_multiplier_output` independently, and one of the two readers is the
  AFL pipeline itself.
- The **`enrichC` = `0xFFFF7AE4` half of that pairing stays wrong** (items 54,
  61): `func_37B74` does not write `0xFFFF7AE4`; that address is written 16-bit
  at `0x0365AA` from the OL fuel map selector.

So the fuel model's third term is an **AFL multiplier at `0xFFFF7AB4`**, not
`enrichC` at `0xFFFF7AE4`. Those were two different quantities merged under one
label.

### Gating

Bypass (output forced to 1.0) if any of: three stack status bytes equal 2;
`byte[0xFFFF7AD0] == 1`; `byte[0xFFFF7AD2] == 1`; or RPM ≥ `[0xCC2F0]`.
**`0xCC2F0` = 10000.0**, which is above any reachable engine speed, so that last
gate is a safety guard that never fires.

### Not established

Whether `A·B·C·D` is non-zero in practice. All four inputs
(`0xFFFF7ABC`/`7AC0`/`7AC4`/`7AC8`) have real writers from live code
(`0x037DBE`, `0x037EB0`, `0x037BCC`, `0x037BBC`), so the product is not
structurally zero — but the two comps this function itself contributes
(`0xAC634`, `0xAC648`) are flat zero on this calibration. Whether the whole
term collapses to 1.0 needs the other two inputs traced. Recorded as open.

---

## 65. ITEM 10b RESOLVED — `0xCC51C` is a speed-limiter cut, `0xCC530` an RPM guard. "Tip-in/out gains" was wrong — **2026-08-16**

Item 58 verified the values (510.0 and 10000.0) but could not support the
"tip-in/out gains" name and declined to invent one. The code trace plus the
definition XML settle it.

### The consuming routine is the LIMITER block

Function `0x03BB6C`. Its three inputs, from literals `0x03BCE8`/`EC`/`F0`:

```
03BB7A  mov.l @(0x03BCE8),r2 ; fmov.s @r2,fr12   ; 0xFFFF65FC = VEHICLE SPEED
03BB7E  mov.l @(0x03BCEC),r2 ; fmov.s @r2,fr9    ; 0xFFFF6624 = RPM  -> @r15
03BB84  mov.l @(0x03BCF0),r2 ; fmov.s @r2,fr13   ; 0xFFFF620C = MANIFOLD PRESSURE
```

It then selects a cut/resume pair on a mode flag:

```
03BBA8  cmp/eq #1,r0
03BBAA  bf 0x03BBB6
03BBAC  mov.l @(0x03BD04),r2 ; fr15 = [0xCC520] = 510   ; mode A cut
03BBB0  mov.l @(0x03BD08),r2 ; fr14 = [0xCC528] = 505   ; mode A resume
03BBB6  mov.l @(0x03BD0C),r2 ; fr15 = [0xCC51C] = 510   ; mode B cut
03BBBA  mov.l @(0x03BD10),r2 ; fr14 = [0xCC524] = 505   ; mode B resume
03BBD4  fcmp/gt fr12,fr14                               ; compare vs VEHICLE SPEED
```

### The definition XML names the sibling pair

`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml`:

```
line 971:  <table name="Speed Limiting Enable (Fuel Cut)"  address="cc520">
line 974:  <table name="Speed Limiting Disable (Fuel Cut)" address="cc528">
```

Mode A uses `0xCC520`/`0xCC528` — **defined**, and named exactly what the code
trace independently shows. Mode B uses `0xCC51C`/`0xCC524` — **undefined**, and
structurally identical.

> **`0xCC51C` = Speed Limiting Enable (Fuel Cut), alternate set** (510)
> **`0xCC524` = Speed Limiting Disable (Fuel Cut), alternate set** (505)

This mirrors the rev limit, which has three parallel pairs in the same block —
`0xCC500`/`504`, `0xCC508`/`50C`, `0xCC510`/`514`, all defined as
"Rev Limit On/Off (1)(2)(3)".

> **`0xCC530` = 10000.0, an RPM ceiling guard** in the same routine, compared
> against `float[0xFFFF6624]` at `0x03BBF2`. Above any reachable engine speed,
> so it never fires — the same never-fires guard pattern as `0xCC2F0` in
> `func_37B74` (item 64).

`0xCC52C` = 1260 is the manifold-pressure guard, compared against
`float[0xFFFF620C]`; the same 1260 appears at `0xCC518`, defined as
"Rev Limit Fuel Resume (Boost)".

### Stock comparison — these are FACTORY values, not a tune change

| addr | stock | 20.19c |
|---|---|---|
| `0xCC500` Rev Limit cut | 6700 | 6700 |
| `0xCC504` Rev Limit resume | 6650 | **6680** |
| `0xCC508`/`50C`, `0xCC510`/`514` | 6700 / 6650 | 6700 / **6680** |
| `0xCC51C`–`0xCC528` speed limiter | 510 / 510 / 505 / 505 | unchanged |
| `0xCC530` | 10000 | unchanged |

510 km/h (~317 mph) is unreachable, i.e. **no speed limiter by fuel** (there is one by
throttle at 143 mph, item 240) — factory, not something the tune did. The only changes in this
block are the three rev-limit resume values, 6650 → 6680.

**"Tip-in/out gains: CC51C-CC530" is wrong** and should not be carried forward.
The block is rev limiter + speed limiter + their boost/RPM guards.

---

## 66. ITEM 11 (D5) — the "446 conflicting RAM labels" is really 26 — **2026-08-16**

Brief #2's D5 reported "446 RAM addresses carrying two or more distinct labels,
390 of which differ on the first word", and correctly warned that most of it was
prose noise from a crude regex. Doing the harvest properly:

> **26 addresses carry genuinely conflicting label claims. All 26 touch a
> priority subsystem.** 94% of the original figure was noise.

New durable tool: **`scripts/mapping/reconcile_ram_labels.py`** — harvests
address→label claims from every `disassembly/analysis/*.txt` and
`disassembly/maps/*.txt`, groups them, and ranks by (distinct labels) ×
(priority subsystem) × (registry flag). It **reports only**; adjudication is
writer-based, because the majority label has been the wrong one before
(`0xFFFF4130`, item 45).

### The four noise classes it removes

Each was a real defect in the naive approach, not just tuning:

1. **Prose words.** `\b(FFFF….)\s{2,}(IDENT)\b` harvests "when", "mov", "loaded",
   "does" as names. Fixed by requiring snake_case (`_` present, length ≥ 5) plus
   a small allow-list for genuine single-word names (rpm, iat, ect, …).
2. **Artifact filenames.** "… see `fueling_subfunctions_analysis`" was harvested
   as a label for whatever address preceded it. Rejected by filestem match and by
   `_analysis` / `_raw` / `_trace` / `_report` / `_review` / `_scout` suffix.
3. **Newline spanning — the worst one.** `\s` matches newlines, so
   `fuel_enrichment_A @ FFFF76D4` followed by `fuel_enrichment_B @ FFFF7878`
   paired `FFFF76D4` with `fuel_enrichment_B` and manufactured a conflict in the
   *fuel enrichment term naming* — the exact area where a real mispairing
   existed (item 64). Fixed with `[ \t]` instead of `\s`.
   **`fueling_pipeline_analysis.txt` is in fact self-consistent** on
   A = `0xFFFF76D4`, B = `0xFFFF7878`, C = `0xFFFF7AE4`.
4. **Type tokens** (`u8`, `f32`, `float32`) harvested as names.

### Two resolved this pass, writer-based

**`0xFFFF6254`** — claimed as `maf_current` (avcs, startup), `torque_related`
(ignition), `gear` (fueling), `torque` (accel). All four are unsupported as
stated. It is a **byte at offset +4 of a struct based at `0xFFFF6250`**, written
once, at `0x01DBC2`:

```
01DBAC  cmp/hs r2,r5
01DBB0  mov.b @r15,r1      / tst r1,r1   / bf 0x01DBC0
01DBB6  mov.b @(4,r15),r0  / tst r0,r0   / bf 0x01DBC0
01DBBE  mov #1,r0     <- all conditions met
01DBC0  mov #0,r0     <- otherwise
01DBC2  mov.b r0,@(4,r7)   ; r7 = 0xFFFF6250  ->  [0xFFFF6254]
```

It is written **0 or 1** from a three-condition test — a **boolean validity flag,
not a sensor value**. That rules out `maf_current` (a value) as well as `gear`
and `torque`. Its writer sits in the sensor/MAF region (`0x01Dxxx`, the same
region that hosts the `maf_voltage` GBR base at `0x01D8FE`), so it is
MAF/sensor-domain — consistent with CLAUDE.md already recording "51 int8 / 0
float" accesses for it. **No replacement name is invented**; what is established
is: byte flag, struct `0xFFFF6250`+4, sensor-domain, set by a 3-condition test.

**`0xFFFF7D18`** — claimed as `knock_suppress_flag` (knock_flkc) and
`fuel_system_state` (ignition_timing). **Both are right, from opposite ends.**
Its single writer is `0x03C75C mov.b r0,@(7,gbr)` with GBR `0xFFFF7D11`, in the
**fuel** region; its notable reader is the **FLKC learn routine** (`0x0463DE`).
So it is a fuel-state byte that the knock path consumes as a suppression gate.
`fuel_system_state` names its identity, `knock_suppress_flag` names its use —
a naming collision, not a factual conflict.

### Triage of the remaining 24

| class | count | note |
|---|---|---|
| already settled earlier this session | 5 | `0xFFFF3248`, `0xFFFF8298` (item 41), `0xFFFF4130` (item 45), `0xFFFF6354` (item 40), `0xFFFF829E` (item 6) |
| registry already `VERIFIED-BOTH` | 3 | `0xFFFF6350`, `0xFFFF63F8`, `0xFFFF6354` — the two labels are synonyms (`ect_current`/`ect_float`) |
| synonym / wording only | ~9 | e.g. `0xFFFF4284` `workspace_base` vs `intake_workspace_base` (same file), `0xFFFF826C` `knock_retard_value` vs `..._accumulator` (same file), `0xFFFF726C` three spellings of the same transient flag |
| genuinely open, materially different | ~7 | `0xFFFF64F5` boost flag vs engine-state byte; `0xFFFF3234` `flkc_work_bank1` vs `knock_learn_coarse`; `0xFFFF8258` `knock_metric` vs `flkc_retard`; `0xFFFF7F68`, `0xFFFF1288`, `0xFFFF8F24`, `0xFFFF895C` |

### Brief #2's HUNCH, tested

D5 suspected (~65%) that `boost_control_analysis.txt` and `avcs_analysis.txt`
were over-represented among conflicts. **Not supported.** In the cleaned list the
heaviest contributors are `ignition_timing_analysis.txt` (9 of 26) and
`knock_flkc_analysis.txt` (5); `boost_control_analysis.txt` appears twice and
`avcs_analysis.txt` once. The over-representation was an artifact of the noise
those two files' formatting happened to trigger.

### Status

The sweep is **scoped and tooled, not finished**: ~7 addresses still need
writer-based adjudication. That is a tractable list rather than the 446 it
looked like. Re-run the tool after any label change.

---

## 67. ITEM 12 — the AVCS VVT-error tables are NOT zeroed, and `trace_map_switching.py`'s descriptor decoder was wrong in every field — **FIXED 2026-08-16**

Item 12 was "re-derive the three `*_analysis.txt` prose files against the
corrected widths". Two of the three carried conclusions that the width fix
invalidates, and one generator turned out to be structurally broken.

### A. `avcs_analysis.txt` — a live feedback surface was declared inert

The four VVT-error feedback tables at `0xAF830` / `0xAF84C` / `0xAF868` /
`0xAF884` were described as "9x9, zeroed" and "all zeroed in stock". Decoded at
the correct width (**uint16**, not uint8; scale `0.0030517578125`, bias `-100.0`):

```
Y axis = VVT error  -11 -8 -6 -3  0  3  6  8 11   (degrees)
X axis = RPM        800 1200 1600 2000 2400 2800 3200 3600 4000

plane 0:  -7.00 -7.00 -5.47 -4.69  0.00  2.34  3.52  3.52  3.52
plane 3:  -7.00 -7.00 -7.00 -4.69  0.00  2.34  4.69  4.69  4.69
plane 8: -10.55 -7.00 -7.00 -4.69  0.00  3.52  4.69  4.69  4.69
```

Range **−10.55 .. +4.69**, monotonic in VVT error and **exactly 0.0 at error = 0**
— the signature of a live feedback table, not a stub. It is **byte-identical in
stock and 20.19c**, so this was never a tune artifact; the "zeroed" reading was
simply a wrong-width decode.

**This matters beyond bookkeeping:** an active AVCS error-feedback surface had
been written off as inert, which removes it from consideration in any AVCS
reasoning. Corrected at all six sites in the file.

Also in the same file, `0xAD848` (Exhaust Duty Correction A) was documented as
"uint16, scale=0.000061, **bias=-100**. All values cluster near -100 (effective
zero correction)." Decoded: **bias is 0.0**, and the values are **0.09 .. 0.35** —
they do not cluster near −100. The −100 was picked up from a neighbouring
record's field. The file's *conclusion* ("NOT ACTIVE on EJ255 — no exhaust AVCS
hardware") still stands, but on hardware grounds, not on the numeric argument it
gave.

Checked and found **correct**, no change: `0xAD620` (10x9 uint8, scale 0.2,
values 5.0–22.0 duty %).

### B. `trace_map_switching.py` — `decode_descriptor` was wrong in every field

```python
flags = r_u8(desc_addr)          # +0/+1 is a u16 COUNT, not flags
dtype = r_u8(desc_addr + 1)      # +1 is the SIZE byte; typecode is +2 (1D) / +16 (2D)
ycnt  = r_u8(desc_addr + 2)      # +2 is the TYPECODE
is_2d = bool(flags & 0x01)       # 2-D is signalled by +3 != 0
data_addr  = r_u32(desc_addr + 4)   # +4 is the AXIS pointer
xaxis_addr = r_u32(desc_addr + 8)   # +8 is the DATA pointer
scale_f    = r_f32(desc_addr + 16)  # +16 is the BIAS; scale is +12
```

Every descriptor line that file ever emitted was structurally wrong — which is
why `0xADB4C` printed as `1D unk_10 0 scale=-20`. `unk_10` was the *count* (16)
being read as a typecode, `0` was the typecode being read as a count, and `-20`
was the *bias* labelled as the scale.

**This also means my own earlier "fix" was cosmetic on top of a broken line.**
In corrections item 60 I surgically rewrote the type tokens in that file rather
than regenerating (to preserve hand-added instruction decodes). That put a
correct-looking `uint8` onto a line whose other four fields were still garbage.
Rewritten now from the canonical layout in `scripts/desc_types.py`; the five
`desc_timing_blend_*` lines read correctly:

```
Descriptor @ 0x0ADB4C: 1D uint8 16  scale=0.351562 bias=-20.0000  [desc_timing_blend_0]
```

So the timing-blend tables are 16-point uint8, scale 0.3516, bias −20 — i.e.
degrees over roughly −20 .. +69.7, on an ECT axis at `0x0D2F8C`.

### C. `boost_control_analysis.txt` — nothing to correct

Its only mention of an affected descriptor is a category count
(`1 x 2D_RPMxBoost (0xAB058)`). Verified independently: `0xAB058` is 9x7 uint16,
Y = RPM 800..4000, X = boost 0..25.3, values 0..100. The prose makes no width or
value claim, so there is nothing to fix.

### Status

Item 12 is **done for the width-dependent claims**, which is what it was scoped
to. These files contain much more prose than that, and the rest has not been
re-derived — it was never in scope and is not implied by this entry.

---

## 68. Ghidra descriptor labels synced — 1094/1094, and a new idempotent tool — **FIXED 2026-08-16**

Item 60 left a deliberate gap: `ImportAE5L600L.java` carried labels for the old
760-descriptor census while `descriptor_labels.txt` had grown to 1094. The gap
could not be closed by re-running `update_import_java.py`, which is insert-only
(it appends a block before the final printf) and would have duplicated every
label; its paths were wrong too.

New tool: **`scripts/mapping/sync_import_java_labels.py`**.

### Why address-keyed and additive rather than a rewrite

The java is not machine-owned. Of its existing descriptor entries, **123 are
hand-annotated `labelComment(...)` calls** carrying `"RR: <table name>"` prose
and multi-line comments no generator can reproduce — e.g.

```java
count += labelComment(0x0AF0ACL, "desc_2D_range_150_600_xIAT_u16_17x9_AF0AC",
    "RR: Idle Speed Stability A");
```

A block replace would have destroyed them. So the tool:

- **leaves every address already present exactly as it is** — hand comments,
  and the corrected type tokens from item 60, both survive untouched;
- **adds only missing addresses**, into one delimited block it owns and
  regenerates in place;
- **never deletes.** Addresses in the java that are not in the descriptor list
  are reported and left alone.

### Result

| | before | after |
|---|---|---|
| `desc_*` entries | 860 | 1178 |
| distinct addresses | 795 | 1113 |
| descriptors covered | 780 / 1094 | **1094 / 1094** |
| duplicate addresses | 65 | 65 (unchanged) |
| duplicate names | 0 | 0 |

318 labels added. Idempotency verified by running `--apply` three times and
comparing md5 — identical each time. (The first implementation was **not**
idempotent: `strip_block` removed the managed block but left the blank line
after it, so the file gained one blank line per run. Caught by the md5 check,
fixed by swallowing the trailing newline.)

### Left alone, deliberately — 19 `desc_*` labels that are not descriptors

- **8 RAM workspaces** (`0xFFFF2398`, `0xFFFF24A8`, `0xFFFF2D88`, `0xFFFF2E48`,
  `0xFFFF2EF4`, `0xFFFF2F84`, `0xFFFF30E4`, `0xFFFF34EC`) whose names merely
  begin with `desc_`.
- **3 code addresses** (`0x00DCE4`, `0x0BDBCC`, `0x0BDCB6`) — helper functions.
- **8 ROM addresses** `0xAF238`–`0xAF318` that are **not descriptors**: their
  `+4` field is `0x08000000`, not a ROM pointer. They were mislabelled before
  this session and are flagged here rather than silently removed — deleting a
  label is a human judgement call, not a sync script's.

### Pre-existing issue, reported not fixed

**65 addresses carry two different `desc_*` labels each** — a generated name and
a hand-written semantic one, e.g. `0x0AC484` has both
`desc_1D_ECT_u8_16_AC484` and `desc_avcs_run_time_corr`. This predates the sync
(65 before, 65 after) and would give Ghidra two labels at one address. The hand
names carry meaning and the generated ones carry the type, so which to keep is a
judgement call. Listed for a human pass.

---

## 69. The 61 duplicate Ghidra labels resolved — one label per address — **FIXED 2026-08-16**

Item 68 reported, but did not fix, 61 addresses carrying two `desc_*` labels
each. Ghidra applies every `label()` call, so those addresses ended up with two
symbols and an arbitrary primary. Resolved with a new tool,
**`scripts/mapping/dedupe_import_java_labels.py`**.

They were never factual disagreements — nobody was wrong about what the table
is. They were two naming passes colliding, and they fall into three groups:

| group | count | shape | rule applied |
|---|---|---|---|
| A | 52 | generated + hand, e.g. `desc_1D_ECT_u8_16_AC484` + `desc_avcs_run_time_corr` | keep the **hand** name |
| B | 4 | two hand names, `0xADBC4`–`0xADC00`: `desc_timing_ect_corr_N` vs `desc_ect_warmup_1D_modeNN` | keep the **mode-bit** name |
| C | 5 | two hand names, `0xAE54C`–`0xAE5BC`: `desc_ign_timing_modeN` vs `desc_final_timing_X` | keep `desc_final_timing_*` |

Group B keeps the mode-bit name because it encodes the throttle × engine-running
selector state — the thing you would actually search for; the index name does not
say which condition selects the table. Group C is arbitrary on information
grounds, so the name that says what the table *is* wins over the one that says
which slot it occupies.

### Result

```
entries    1178 -> 1113        distinct addresses 1113 (unchanged)
duplicate addresses 61 -> 0    duplicate names 0 -> 0
descriptor coverage 1094/1094  (unchanged)
braces balanced, paren delta unchanged
```

97 lines removed. Idempotent by construction — after a successful run no address
has two labels, so a second run reports 0 and does nothing. Verified.

### One decision reversed mid-implementation, deliberately

The first draft folded the deleted generated name's geometry (`1D uint8 16pt`)
into the surviving label's comment, so the type information would not be "lost".
**That was the wrong call and it was dropped.**

Geometry is already held authoritatively in `descriptor_map.txt` and
`descriptor_labels.txt`, both regenerated from ROM bytes on every run. Copying it
into a hand-frozen Java comment would create another copy that drifts the moment
a descriptor changes — which is *exactly* the failure mode behind items 39, 43
and 60 (one typecode map copy-pasted into five scripts, all five wrong; one
off-by-one copy-pasted into three). Nothing is lost by omitting it: look the
geometry up where it is derived.

The rationale is recorded in the tool's source so a future pass does not
"helpfully" add it back.

### Note

This is the only **destructive** edit in the whole descriptor sweep — everything
else was additive or in-place correction. Backed by git; the pre-state is commit
`8d7e02f`.

---

## 70. Logged `AFC`/`AFL` are `0xFFFF76D4`/`0xFFFF7878`, NOT `0xFFFF77D8`/`0xFFFF77DC` — item 62's "log question" is unanswerable as posed — **CORRECTS ITEM 62, 2026-08-17**

Reference bin for every byte claim below: `rom/AE5L600L 20g rev 20.19c.bin`,
md5 `92cae8275cd4f9b473a3a9e36efe6449` (re-verified from disk this session).

### What item 62 claimed

Item 62 closed the `func_3952C` branch-A question and left two things open, the
second with a parenthetical:

> Remaining, and correctly scoped: *what writes* `0xFFFF77D8`/`0xFFFF77DC`, and
> whether their sum ever goes negative in practice. The second is a log question
> (they are the AFC/AFL trim pair region), not a disassembly one.

**The parenthetical is wrong, and it is the load-bearing part** — it is what made
the item look answerable from the existing 55-log corpus. It is not.

### VERIFIED — the SSM getters

`logs/logcfg.txt` declares `AFC paramid = 0x000009` and `AFL paramid = 0x00000A`.
Those are **stock SSM parameter indices (P3/P4), not tagged RAM reads**, so they
route through the getter-pointer table at `0x06423C` rather than through the
read-address patch (`docs/ssm-read-patch.md`).

```
064260: 0005D2C0        ; getter table index 0x09  (AFC)
064264: 0005D2DA        ; getter table index 0x0A  (AFL)

05D2C0  4F22  sts.l pr,@-r15
05D2C2  D2AE  mov.l @(0x05D57C),r2      ; [0x05D57C] = FFFF76D4
05D2C4  F428  fmov.s @r2,fr4            ; <- AFC source

05D2DA  4F22  sts.l pr,@-r15
05D2DC  D2AA  mov.l @(0x05D588),r2      ; [0x05D588] = FFFF7878
05D2DE  F428  fmov.s @r2,fr4            ; <- AFL source
```

**Logged `AFC` = `0xFFFF76D4`. Logged `AFL` = `0xFFFF7878`.**

Two independent corroborations, both already in-repo and both previously
un-cross-referenced:

- `disassembly/analysis/cl_ol_master_analysis.txt:786` — "FFFF7878 float SSM AFL
  display value (PID 0x0A reads this)"; `:830` — "0x0005D2DA SSM PID 0x0A getter
  (reads FFFF7878)".
- `disassembly/analysis/fueling_pipeline_analysis.txt:366-367` — `fuel_enrichment_A
  @ FFFF76D4`, `fuel_enrichment_B @ FFFF7878`. So **the logged trims ARE enrichA
  and enrichB**, the first two terms of the multiplicative fuel model.

### Consequence

`[0xFFFF77D8] + [0xFFFF77DC] < 0` **cannot be evaluated against any log we have.**
Neither address appears in `logs/logcfg.txt` in any rev. Do not re-open this as a
corpus query.

### But the static route narrows it to ONE address

`0xFFFF77DC`'s writer IS findable — not by `find_writers.py` (the destination is
passed by pointer, so no literal store exists to match), but by reading the caller.

```
033342  B4BD  bsr 0x033CC0            ; r4 = 0x00063A44  (loaded at 0x033340)
        063A44 -> FFFF77DC            ; pointer-to-destination

033CC0  ...   mov r4,r13
033CCC  D26E  mov.l @(0x033E88),r2    ; = FFFF6624  (RPM)  -> fr15
033CD0  D26E  mov.l @(0x033E8C),r2    ; = FFFF63F8         -> fr14
033CF2  D469  mov.l @(0x033E98),r4    ; = 0x000AD8D4   \
033CF6  D469  mov.l @(0x033E9C),r4    ; = 0x000AD8B8    |  4-way selector on a
033CFE  D468  mov.l @(0x033EA0),r4    ; = 0x000AD90C    |  byte arg + [FFFF984D]
033D02  D468  mov.l @(0x033EA4),r4    ; = 0x000AD8F0   /
033D04  D268  mov.l @(0x033EA8),r2    ; = 0x000BE8E4  (2-D interpolate)
033D0C  62D2  mov.l @r13,r2           ; r2 = *(0x63A44) = FFFF77DC
033D0E  F20A  fmov.s fr0,@r2          ; <- the write
```

So the routine at `0x33CC0` is a **selector over four tables**, not one. All four
descriptor records read from bytes:

| descriptor | shape | data | XML name |
|---|---|---|---|
| `0xAD8B8` | 11×10 | `0xD14D0` | **CL Fueling Target Compensation A (Load)** (`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml:483`) |
| `0xAD8D4` | 11×10 | `0xD1600` | *(not in the XML)* |
| `0xAD8F0` | 13×12 | `0xD1740` | **CL Fueling Target Compensation B (Load)** (`…xml:488`) |
| `0xAD90C` | 13×12 | `0xD18DC` | *(not in the XML)* |

All four: typecode `0x08` = uint16, scale `1/65536`, offset `−0.5`, Y = load
(0.200…1.600), X = RPM (800…5000).

**Every cell of all four tables is negative.** Combined range **−0.00475 …
−0.14999**; `0` cells `>= 0` out of 532. The `0xAD8D4` grid decodes to clean round
calibration values (−0.008 / −0.009 / −0.010 / −0.0105 / −0.011 / −0.012 / −0.013 /
−0.0135 / −0.014 / −0.015 / −0.016 / −0.017 / −0.020 / −0.030 / −0.050 / −0.075 /
−0.100 / −0.125 / −0.150), deepening with load — the 1.6 row walks −0.050 → −0.150
across RPM. Round values are themselves the confirmation that the scale/offset
decode is right.

### What this does to item 62's conclusion

Item 62 stated the criterion correctly but framed it as an edge case:

> branch A produces a non-zero result only when `[0xFFFF77DC] + [0xFFFF77D8] < 0`

**Since `0xFFFF77DC` is unconditionally negative by at least 0.00475 and by up to
0.15, that is the DEFAULT state, not the exception.** Branch A is suppressed only
when `[0xFFFF77D8] >= +0.00475…+0.150` (cell-dependent). The reasonable prior is
now that branch A is **live**, and that the `0.03` cap at `0xCC3E8` is a real
term in the fuel stack — the opposite of the "contributes nothing in the ordinary
case" reading item 62 landed on.

**The whole question now reduces to the sign and magnitude of `0xFFFF77D8` alone.**
`afc_pi_controller_trace.txt:191` places it at `R9+0xB0` — a struct-relative store
that `find_writers.py` structurally cannot resolve (item 62 said as much), so the
tool failing twice on it is expected, not evidence of absence.

### Two traps recorded

1. **`descriptor_map.txt:692` lists `0xD1600` as `0xAD8D4`'s X-axis pointer. It is
   the DATA pointer.** The real X axis is `0xD15D8`. Decoding the table at the
   descriptor address itself produces the item-60 phase-locked walk (values that
   look table-shaped but shift one column every two rows). The descriptor record
   layout read from bytes at `0xAD8D4` is unambiguous:
   `000B 000A | 000D15AC | 000D15D8 | 000D1600 | 08000000 | 37800000 | BF000000`
   = rows | cols | Y | X | **DATA** | typecode | scale | offset.
2. **Definition gap:** `0xD1600` and `0xD18DC` are live, selector-reachable
   siblings of the two named CL Fueling Target Comp tables and are **absent from
   the XML**. Anyone editing Comp A/B in RomRaider is editing two of four
   reachable tables. Candidates for the next definition sync (cf. item 55).

### How to close the remainder

`0xFFFF77D8` is directly loggable — the read-address patch supports arbitrary RAM
reads and the `F4` tag selects a 4-byte read (`docs/ssm-read-patch.md`). Adding
`paramid = 0xF477D8` (plus `0xF477DC` as the control, `0xF47BAC` for branch A's
output, `0xF47AB4` for `func_37B74`'s product — item 64's open question) settles
items 62 and 64 empirically in one drive. Costs +16 bytes on the SSM stream;
watch the cadence, `8-4 20.19c` is already a cadence-era boundary in the corpus.


---

## 71. `Intake`/`Exhaust Duty Correction A` declare X and Y backwards — the data is read with the wrong stride — **EXTENDS ITEM 28, 2026-08-17**

Reference bin for every byte claim below: `rom/ae5l600l.bin`, md5
`a8ea39d447f977e270e27ee670243c88`. Both tables are **byte-identical to stock in
all 19 bins in `rom/`**, so nothing has been mis-edited through the bad view.

### What item 28 established, and the part it did not reach

Item 28 proved from code that descriptor `0x0AD620` takes axis0 (`0xCF9EC`) from
FR14 = `0xFFFF63C4` = **mass airflow g/s**, and axis1 (`0xCFA14`) from FR15 =
RPM — so the axis *name* "Intake VVT Error" is wrong. It then concluded:

> The descriptors match the project XML's own bindings exactly (data `0xCFA38` /
> `0xD121C`, axes `0xCF9EC` / `0xD11D0`), so the *tables* are bound correctly and
> only the axis **labels** are wrong.

The bindings are indeed right. But "only the labels" is incomplete: the axis
**roles** are also wrong. `32BITBASE.xml:5042` types `Engine Speed` (9 elements)
as the **X Axis** and the 10-element axis as the **Y Axis**. X is the fast
(contiguous) axis, so anything honouring that declaration strides the 90 data
bytes by **9** when the ROM lays them out by **10**.

### VERIFIED — three independent lines, none reading a derived file

**1. The descriptor convention.** Across every 3-D table where a ROM descriptor
and both addressed axes exist, the `+4` pointer (with the `+1` count) is the
definition's **X** axis in **61 of 63** tables, and no table fails to match a
pointer. The two exceptions are exactly these:

```
desc 0x0AD620  00 0A 00 09 | 000CF9EC | 000CFA14 | 000CFA38
                  ^ +1 = 10   ^ +4 = the 10-point axis   ^ data
desc 0x0AD848  00 0A 00 09 | 000D11D0 | 000D11F8 | 000D121C
```

The `+4` pointer is the 10-point airflow axis, not the 9-point RPM axis.

**2. Contiguous layout.** `0xCF9EC` (10 floats) + 40 = `0xCFA14` (9 floats)
+ 36 = `0xCFA38` (data). The fast axis is laid down first — the same rule that
holds for the 57 other 3-D tables whose axes are contiguous.

**3. The data.** Read stride-10, the *exhaust* table is **9 identical rows** — a
pure function of airflow, flat in RPM. Read stride-9, it becomes a staircase
that shifts one cell per row. The intake table's row roughness is **5.56**
stride-10 vs **10.59** stride-9.

### It is not a display-orientation choice

A cosmetic X/Y swap would make the declared view the **transpose** of the ROM
view. It does not: stride-9 and stride-10 agree on **2 of 90 cells**. Only the
first cell survives. This is a different byte-to-cell mapping, not a rotated one.

### The correct reading — f(mass airflow, engine speed)

Display values (`Intake Duty Correction (uint8)`, `x*0.2`), 9 RPM rows x 10 g/s
columns:

```
 RPM \ MAF g/s    4     6    10    15    20    25    30    40    60    80
      650      11.6  10.0   6.6   6.0   5.6   5.0   5.0   5.0   5.0   5.0
      800      12.4  10.8   7.0   6.2   5.8   5.6   5.4   5.4   5.4   5.4
     1000      13.6  11.2   8.2   6.8   6.0   5.6   5.4   5.4   5.4   5.4
     1200      14.6  12.2   8.8   7.2   6.4   5.8   5.4   5.4   5.4   5.4
     1600      16.0  15.4  11.2   9.2   7.8   6.8   6.6   6.2   6.0   5.8
     2000      18.0  16.0  12.6  10.4   9.0   8.0   7.2   6.6   6.4   6.2
     2400      19.0  17.0  14.0  11.2  10.2   9.2   8.0   7.2   6.8   6.4
     3000      20.0  18.0  15.6  13.4  12.4  11.0  10.0   8.8   8.0   7.6
     3600      22.0  21.0  19.8  15.2  14.2  13.0  12.6  11.6  10.0  10.0
```

Monotone in both directions — more duty as revs rise, less as airflow rises.
Under the declared stride-9 view the maxima instead walk one cell right per row
(11.6, 12.4, 13.6, 14.6, 16.0, 18.0, 19.0, 20.0, 22.0), which is the signature
of a wrong stride, not a calibration surface.

### The fix — in the ECUFlash UI, not the repo

The X/Y typing is inherited from `32BITBASE.xml`, so it also affects the
unmapped `B`/`C`/`D` variants of both families. For each of the two addressed
tables, the 10-element axis must become the **X Axis** and the 9-element
`Engine Speed` axis the **Y Axis**:

```xml
<table name="Intake Duty Correction A" address="cfa38" scaling="Intake Duty Correction (uint8)">
    <table name="Mass Airflow"  type="X Axis" address="cf9ec" elements="10" scaling="MassAirflow(g/s)1"/>
    <table name="Engine Speed"  type="Y Axis" address="cfa14" elements="9"/>
</table>

<table name="Exhaust Duty Correction A" address="d121c">
    <table name="Mass Airflow"  type="X Axis" address="d11d0" elements="10" scaling="MassAirflow(g/s)1"/>
    <table name="Engine Speed"  type="Y Axis" address="d11f8" elements="9"/>
</table>
```

`MassAirflow(g/s)1` is the correct existing scaling (`32BITBASE.xml:129`:
float, `toexpr="x"`, units `Mass Airflow (g/s)`) -- do **not** invent a new
scaling name, and do **not** use `MassAirflow(g/s)` (line 128), which is uint16
with `x*.004577637`. The axis currently carries `VVT Error`, also `toexpr="x"`
on a float, so the displayed breakpoints do not change -- only the name, the
units and the role do.

The axis rename is item 28's outstanding fix, folded in here because it is the
same edit. Per items 24-26 the repo XMLs are **not** edited: make the change in
ECUFlash and bring it back with `.\scripts\sync_defs.ps1 -Pull`.

> **`sync_defs.ps1` now reports both XMLs SHA256-identical to the ECUFlash copies
> under `C:\Program Files (x86)\OpenECU\EcuFlash\rommetadata\subaru`.** CLAUDE.md
> still warns that the repo is ~37 tables ahead of ECUFlash and that a blind
> `-Pull` would delete them; that warning is **stale as of 2026-08-17** and the
> pull path is clear. Re-check before relying on it.

### Open

**What ECUFlash actually renders is not established here.** All three lines of
evidence above are about ROM bytes and the XML text; none of them observes
ECUFlash's own axis-role resolution. If the table shows column headers
`650 … 3600`, ECUFlash strides by 9 and the displayed surface is scrambled; if
it shows `4 … 80`, ECUFlash reads it correctly and the defect is confined to
`scripts/defs.py` and anything downstream of it. Settle it by looking at the
column headers before assuming which tool needs fixing.

### Status

Recorded here only. No XML edited, no data changed. `docs/verification-status.md`
is unaffected — `coverage_map.py` checks geometry and width, not axis role, so
neither table was ever flagged.

---

## 72. `func_37B74`'s fuel multiplier is DEAD — `A` reads a neutral-filled table and both AFL ramp rates are `0.0` — **CLOSES OPEN-HOLE 2, 2026-08-18**

Open-hole 2 asked whether the product term in

```
[0xFFFF7AB4] = clamp(1.0 + A*B*C*D, 0.5, 1.5)      bypass writes exactly 1.0
A = [0xFFFF7ABC]  B = [0xFFFF7AC0]  C = [0xFFFF7AC4]  D = [0xFFFF7AC8]
```

can ever go non-zero. Its output is read by `fuel_pw_calc` at `0x0301FC` and by
the AFL pipeline at `0x0347D4`, so a non-zero product would be a live
multiplicative fuel term. **It is zero. The multiplier is a constant 1.0.**

Settled by decompiling the two writers in Ghidra (SH-2A re-import, 2026-08-18)
and then verifying every constant against ROM bytes in
`rom/AE5L600L 20g rev 20.19d.bin`.

### A (`0xFFFF7ABC`) is a table read, and the table is neutral everywhere

`FUN_00037d74` — the function holding the two indexed writes at `0x037DBE` /
`0x037DC6` — does not compute `A`. It looks it up:

```c
if (afl_transient_copy == 0 && afl_engine_status_copy == 0
    && afl_counter_1 > 1 && afl_counter_2 > 1) {
    afl_2d_correction = table_lookup_2D(&desc_2D_BoostxLoad_u8_16x2);   // 0xAD71C
} else {
    afl_2d_correction = 0.0;
}
```

Descriptor `0xAD71C` decoded with `scripts/desc_types.py` (never hand-rolled —
see the float32 trap in CLAUDE.md): 2-D, typecode `0x04` = uint8, 16 x 2,
scale `0.00390625`, bias `-0.5`, data at `0x0D0740`.

```
0x0D0740: 8080 8080 8080 8080 8080 8080 8080 8080
          8080 8080 8080 8080 8080 8080 8080 8080
```

All 32 cells are raw `0x80`. `0x80 * 0.00390625 - 0.5 = 0.0`. The table is
**deliberately neutral-filled, not empty** — raw zero would display `-0.5`.

So `A` is identically `0.0` on both branches, therefore `A*B*C*D = 0`,
therefore `[0xFFFF7AB4] = clamp(1.0, 0.5, 1.5) = 1.0` for every operating point.
Same shape as the `0xAD258` result (item 40): live code, dead calibration.

### B (`0xFFFF7AC0`) is a STEP, not a ramp — both rates are zeroed calibrations

`FUN_00037e70` holds all four writers of `B` (`0x037EB0`, `0x037EC6`,
`0x037EEE`, `0x037EF4`). The decompiler renders its two ramp arms as
`afl_ramp_multiplier + 0.0` and `afl_ramp_multiplier - 0.0`. Those are literal
pool loads, resolved from bytes:

```
037EB6: D22E  mov.l @(0x037F70),r2   ->  0x000CC32C   ramp-UP rate
037EDE: D226  mov.l @(0x037F78),r2   ->  0x000CC330   ramp-DOWN rate

0xCC32C: 00000000 = 0.0
0xCC330: 00000000 = 0.0
```

`min(x + 0.0, 1.0)` and `max(x - 0.0, 0.0)` are both no-ops. `B` therefore only
ever takes the values written directly:

```
037EAA: F59D  fldi1 fr5   ...  037EB0: F65A  fmov.s fr5,@r6    ->  1.0
037EF0: F58D  fldi0 fr5   ...  037EF4: F65A  fmov.s fr5,@r6    ->  0.0
```

`B` in `{0.0, 1.0}`. It **can** be non-zero — `A` is what kills the product.
Note this for any future work: even with `A` populated, `B` snaps rather than
ramps until `0xCC32C`/`0xCC330` are set.

### Three latent levers, none defined in either XML

`defs.covering()` returns NONE for all of them.

| what | address | current value |
|---|---|---|
| AFL 2-D correction data | `0x0D0740` | 32 x `0x80` -> `0.0` |
| AFL ramp-up rate | `0x000CC32C` | `0.0` |
| AFL ramp-down rate | `0x000CC330` | `0.0` |

Same pattern as the per-gear timing comp (`0xD5454` gated by `0xD2D48` = 0.0):
live code, zeroed calibration, no definition. Not a lever until defined and
populated — and populating `0x0D0740` alone would revive a fuel multiplier on
the IPW path, so it is not a casual edit.

### Naming caution — `desc_2D_BoostxLoad_u8_16x2` is not supported by the ROM

The descriptor's own axis arrays are placeholder index ramps:

```
y-axis @0x0D06F8 (16 floats): 0,1,2,3,...,15
x-axis @0x0D0738 ( 2 floats): 0,1
```

No physical units, no breakpoints. "Boost x Load" is a project guess, exactly
the `0xD39A8` failure mode of item 36. Whatever selects this surface, it is not
established here. **Do not reason from the name.**

### Incidental: `0xBE960`/`0xBE970` re-confirmed from an undecoded path

```
037F74 -> 0x000BE970   called with ceiling 1.0  (fldi1)  => float_MIN
037F7C -> 0x000BE960   called with floor   0.0  (fldi0)  => float_MAX
```

Independent re-confirmation of the identity that was backwards across ~25 files,
from a function nothing had previously decoded.

### Status

Recorded here. No XML edited, no ROM byte changed. `docs/verification-status.md`
is unaffected — none of `0x0D0740`, `0x0CC32C`, `0x0CC330` is a defined entity,
so `coverage_map.py` never flagged them and still will not.

---

## 73. `find_writers.py` reported PHANTOM WRITERS in calibration space — it decoded the whole 1 MB as code — **FIXED 2026-08-18**

`scripts/mapping/find_writers.py` is the tool CLAUDE.md points at for settling
RAM identities, and three of the four identity fixes on 2026-08-16 came from it.
It had no region filter: it ran the SH-2E decoder over all 1,048,576 bytes and
reported every apparent store, including ones inside calibration tables.

Found while working open-hole 1. `find_writers.py FFFF895C` returned three
writers, two of them at `0x0D7E84` and `0x0D8020`. Decoded in context:

```
0D7E80: C316  trapa #22
0D7E82: 0000  .word 0x0000
0D7E84: C2FA  mov.l r0,@(1000,gbr)
0D7E86: 0000  .word 0x0000
0D7E88: C2C8  mov.l r0,@(800,gbr)
0D7E8C: C296  mov.l r0,@(600,gbr)
0D7E90: C248  mov.l r0,@(288,gbr)
```

Read as 32-bit floats instead — which is what they are:

```
C3160000  C2FA0000  C2C80000  C2960000  C2480000
  -150.0    -125.0    -100.0     -75.0     -50.0
```

A descending float axis. `rom_region_map.txt` puts the main code region at
`0x000C0C-0x0A0000`; `0x0D7E84` is ~220 KB past its end, and the block is
classified `float_data`. `0xFFFF895C` has exactly **one** real writer,
`05189C: fmov.s fr0,@(r0,r14)`.

### Why this is the same failure class as everything else here

The regular `C2xx 0000` stride of a float table decodes as a regular stride of
`mov.l r0,@(disp,gbr)`. It does not look like garbage. It looks like a
purpose-built initialiser writing a series of related offsets off one base —
which is exactly the shape a real RAM-structure writer has. Nothing flags it.

### The fix — annotate, never drop

`find_writers.py` now classifies each hit's PC against
`disassembly/maps/rom_region_map.txt` and marks anything outside `code`:

```
FFFF895C  WRITE GBR  0D7E84: mov.l r0,@(1000,gbr)  <-- IN FLOAT_DATA, LIKELY NOT A REAL WRITER
```

Hits are **annotated, never filtered out**. The region map is itself a derived
product and has misclassified real code as `float_data` before (STATUS.md
records 5 such entries corrected), so a silent filter would hide precisely the
computed-addressing writers this tool exists to find. `--code-only` suppresses
them for anyone who wants that after reading them.

### What else needs rechecking

**Any conclusion resting on a `find_writers.py` hit above `0x0A0000` is
suspect** and should be re-run. The tool has been in use since 2026-08-16.
Re-running is cheap; the affected identities are the ones in
`docs/corrections.md` items 62, 64, 66 and open-hole 1.

### Addendum, same day — two more phantoms, and a region-map error the filter exposed

Re-running open-hole 1 through the annotated tool found two more phantom
writers, both verified from bytes:

**`0xFFFF1288`, apparent writer `0x00336E`.** The bytes there are a literal
pool holding the target address itself:

```
00336C: FFFF 12B0    = 0xFFFF12B0
003370: FFFF 1288    = 0xFFFF1288     <-- the address being searched for
```

Read two bytes out of phase, `12B0` decodes as `mov.l r11,@(0,r2)` and `1288`
as `mov.l r8,@(32,r2)`. The scanner found a "write" whose opcode bytes ARE the
pointer it was looking for. `scripts/sh2e_disasm.py` self-flags it — the words
either side print `.word 0xFFFF (INVALID-SH2E)`.

**`0xFFFF7F68`, apparent writer `0x03C61A`.** A pointer table:

```
03C614: 0x000BE8C4     03C618: 0x000AC298     03C61C: 0x000BE88C
```

Three ROM addresses — two in the table-processor library, one in descriptor
space. Decoded as code they yield `rts / mov #-60,r8 / sts mach,r0 /
mov.l r0,@(608,gbr)`.

**Both identities change as a result.** `0xFFFF7F68` does NOT have one writer
in fuelling and one in ignition; the fuelling-side hit was the phantom. Its
only real writer is `0403F8: fmov.s fr0,@r2`, in the ignition region and in the
delay slot of an `rts`. That favours `blend_output` over `ect_blend_correction`
— it does not settle it.

### The region map got one wrong, in the direction that matters

`0x002DB6` is classified `float_data` and is **real code**:

```
002DB0: mov.b @r5,r3 / cmp/ge r3,r14 / bf 0x002DBC
002DB6: mov.b r7,@r5
002DB8: mov.w @(4,r5),r0 / mov.w r0,@(6,r5)
002DBC: mov.l @r15,r3 / ldc r3,sr      <- restores SR, ends a critical section
```

A guarded byte store inside an interrupt-masked section, updating a small
struct at `r5`. This is the 6th such misclassification (STATUS.md records 5
corrected). **It is the exact reason the filter annotates instead of dropping:**
`--code-only` would have hidden the only real writer of `0xFFFF1288`.

A parser bug found in the same pass: `rom_region_map.txt` carries a coarse
hand-written summary whose ranges overlap the 256-byte blocks
(`0x000C0C-0x0A0000 652276 bytes Main code region`). Matching those lines
shadowed the fine-grained classification and reported the type as `Main`. The
loader now accepts only the block types `code / float_data / mixed_data /
uint8_data / rom_hole`, and parses 522 blocks.

---

## 74. `task37_timing_multiaxis` identified — a ONE-SHOT timing retard feeding the knock workspace, with three neutered gates — **NEW, 2026-08-18**

Found while sweeping descriptors that no definition XML covers (the "option B"
sweep). `task37_timing_multiaxis` at `0x000419BA` had **19 descriptors and zero
definitions**. It is a dispatcher:

```c
void task37_timing_multiaxis(void) {
    FUN_00041a02(); FUN_00041a48(); FUN_00041a7e(); FUN_00041be4();
}
```

`FUN_00041be4` is the one that matters. Decompiled in Ghidra (SH-2A re-import,
2026-08-18) with every literal resolved against ROM bytes.

### The mechanism

```
GBR = 0xFFFF8020  (knock / FLKC workspace)

inputs   fr12 = engine_speed_delta [0xFFFF6634]   fr13 = ect_current [0xFFFF6350]
         fr15 = rpm_current [0xFFFF6624]          fr14 = [0xFFFF7C78]   (unlabelled)
         r13  = byte [0xFFFF5E94]                 r11  = byte [0xFFFF7C9A] (unlabelled)
         r14  = flag_6254 [0xFFFF6254]            r12  = [0xFFFF65C0]
         jsr  0x00022CF4 = check_engine_running

trigger  [0xFFFF8034] == 4  AND  [0xFFFF7C78] > rpm_current
         -> 8032 = 0, 8033 = 1
         8034 latches the PREVIOUS pass's value of 0xFFFF7C9A, so this is
         EDGE detection: it fires on the pass AFTER 7C9A becomes 4.
         8036 likewise latches the previous [0xFFFF65C0].

apply    8033 != 0  ->  [0xFFFF8020] = table_lookup_1D(desc @0x0ADE08)
                        ECT axis, uint8, 16 cells:
                        [0, 0, 0, 0, 0, -8.09, -11.95, -16.17, ...]

recover  8033 == 0  ->  [0xFFFF8020] = float_min([0xFFFF8020] + 0.7, 0.0)
                        +0.7 deg per call, clamped at 0 -- never advances

abort    (!running && [0xFFFF5E94] < 4) || flag_6254 == 0
         || engine_speed_delta < -20.0 || rpm_current < 0.0
         ->  [0xFFFF8020] = 0, both counters = 0

output   [0xFFFF8028] = float_min([0xFFFF8020], [0xFFFF8024])
```

### Why this is worth knowing

**It is a retard source of up to -16.17 deg that is neither FBKC nor FLKC**, and
it writes into the knock GBR workspace. If it fires it moves total timing while
appearing in no knock channel. Anything reading a log and attributing all
retard to the knock channels would misread it.

The `float_min([8020], [8024])` output also shows this is one of SEVERAL such
channels arbitrated most-retard-wins. `FUN_00041be4` touches **only** `0x0ADE08`;
the `-24.96/-15.12` and `-20.04` tables in the same descriptor array belong to
sibling paths (`task33_timing_ws_init`, `task36_timing_percond`,
`task41_ign_calc_b`), not to this one.

### Three parts of it are neutered

| element | address | value | effect |
|---|---|---|---|
| RPM abort threshold | `0x0D2C0C` | `0.0` | `rpm_current < 0.0` can never be true. Gate is dead. |
| recovery multiplier | in-path | `* 1.0` | exact no-op on the `(8036==0 && [65C0]==1)` branch |
| apply-window reload | `0x0D2980/81` | `8032=0, 8033=1` | the ECT table applies for exactly ONE call |

Same shape as item 72 and the per-gear timing comp: live code, zeroed
calibration. The only live gate is `engine_speed_delta < -20.0` at `0x0D2C08`,
which abandons the retard during a hard speed drop.

**None of `0x0D2C08`, `0x0D2C0C`, `0x0D2980`, `0x0D2981`, `0x0D2982` has an XML
definition** (`defs.covering()` returns NONE for all five).

### Descriptor array layout

The 17 records from `0x0ADE08` are contiguous at the 1-D record stride of
`0x14`: `ADE08, ADE1C, ADE30, ADE44 ... ADF48`. Only `0x0ADE08` is loaded by
literal anywhere in `0x419BA-0x41D40`; `0x0AE170`/`0x0AE17C` (both all-zero) are
used by `FUN_00041a7e`. Contiguity makes an indexed array plausible but the code
does NOT demonstrate indexing -- at `0x41C9E` the base is passed straight to
`table_desc_1d_float` as a plain single lookup. **Do not assume the other 16 are
selected by index from here.**

### Open

`0xFFFF7C9A` (the trigger byte -- what makes it 4?) and `0xFFFF7C78` (the RPM
threshold it is compared against) are both unlabelled and unidentified. Until
they are known, **whether this path ever fires on this calibration is unknown.**
Do not assume it does; do not assume it does not.

---

## 75. Correctness-debt audit: NO phantom writers in the corpus — but three more region-map errors — **2026-08-18**

Item 73 warned that any conclusion resting on a `find_writers.py` hit above
`0x0A0000` was suspect, and named items 62, 64 and 66. Rather than re-run the
tool item by item, every writer PC **already cited in prose** was screened
against `rom_region_map.txt`.

Result: **no citation in `docs/corrections.md` is a phantom.** Items 62, 64 and
66 stand exactly as written.

Only two citations landed in a block classified `float_data` — the strong
signal. Both verified from bytes and both are real code:

```
item 33   0273E0: F89D  fldi1 fr8
          0273E2: D23F  mov.l @(0x0274E0),r2
          0273E4: 000B  rts
          0273E6: F28A  fmov.s fr8,@r2        <- delay slot, tail-store of 1.0

item 66   03C75A: E001  mov #1,r0
          03C75C: C007  mov.b r0,@(7,gbr)     <- the cited write
          03C764: 4F17  ldc.l @r15+,gbr       <- function epilogue
          03C766: 4F26  lds.l @r15+,pr
```

The remaining flagged citations are all `region=unmapped`, which means only that
no 256-byte block claims the address. Today established that is **not** evidence
of data: `0x002DB6` is `float_data` and real, `0x0403F8` is `unmapped` and real.
Treat `unmapped` as no information.

### What the audit actually found

**`rom_region_map.txt` misclassifies real code as `float_data` in at least
three more places:** `0x002DB6` (item 73), `0x0273E6`, `0x03C75C`. STATUS.md
records 5 previously corrected. That is 8 known, which is enough to say the map
should be regenerated rather than patched — and enough to justify why
`find_writers.py` annotates instead of filtering.

The debt was in the map, not in the conclusions.

---

## 76. `0xFFFF64F5` is a DEBOUNCED CLOSED-PEDAL flag — both competing labels were wrong — **CLOSES 1 OF 7 IN OPEN-HOLE 1, 2026-08-18**

Open-hole 1 listed `0xFFFF64F5` as `boost_related_flag` (boost_control) vs
`engine_state_byte` (ignition_timing). Neither is right.

`find_writers.py` gave four byte writes, three of them in one function with GBR
based on `0xFFFF64D8` (accelerator pedal). Decompiling `FUN_000218F6`:

```c
if (0.0009999999 <= accel_pedal_angle) {
    if (0.25199997 <= accel_pedal_angle)  [FFFF653B] = 0;   // released -> pressed
} else {
    [FFFF653B] = 1;                                          // pressed  -> released
}
uVar3 = 0;
if ([FFFF653B] == 1) uVar3 = uint16_add_sat([FFFF64F0], 1);
[FFFF64F0] = uVar3;

if (adc_channel_status == 1)      [FFFF64F5] = fuel_system_state;
else if ([FFFF653B] == 1)       { [FFFF64F5] = (2 < uVar3); mode = 1; }
else                            { [FFFF64F5] = 0;           mode = 0; }
[FFFF64F6] = mode;
```

So the chain is:

| address | what it is |
|---|---|
| `0xFFFF653B` | raw pedal-released flag, **hysteretic**: set below `0.001`, cleared at/above `0.252` |
| `0xFFFF64F0` | uint16 saturating counter, incremented while released, zeroed when pressed |
| `0xFFFF64F5` | **`counter > 2`** — pedal released and *debounced* for 3 consecutive passes |
| `0xFFFF64F6` | latched mode byte accompanying it |

`0xFFFF64F5` is a debounced closed-pedal condition. It is not boost-related and
it is not an engine state code.

### The overload worth knowing

When `adc_channel_status == 1`, `0xFFFF64F5` is **not** the debounced flag at
all — it is assigned `fuel_system_state` verbatim. The slot carries two
different quantities depending on ADC status. That is very likely how both
original names arose: one camp read it in one mode, the other in the other.
Same shape as `0xFFFF7D18` (item 66), where both names were right from opposite
ends — except here neither name was right in either mode.

### Status

The hysteresis band (`0.001` / `0.252`) and the debounce depth (`> 2`) are
**inline constants**, not calibrations, and carry no XML definition. They cannot
be tuned without a code patch.

---

## 77. `coverage_map.py` could not see the SECOND calibration band — 38 descriptors, including the whole DBW region — **FIXED 2026-08-18**

Chasing an apparent census mismatch (`coverage_map.py` reported 780 descriptors,
`descriptor_map.txt` reports 1094). **The 780 was not a stale scanner** — item 60
already records that coverage_map applies a deliberately stricter acceptance rule
(exact contiguous layout) and that ~276 shared-axis descriptors are its
documented blind spot. Loosening it would have destroyed the corroboration the
cross-check exists to provide.

But item 60 also predicted **818** rows would pass strict contiguity, against the
780 coverage_map accepted. That 38-row gap was real, and it had exactly one
cause.

### One cause, no residue

Of the 585 1-D rows in `descriptor_map.txt` that satisfy `axis + count*4 ==
data`, coverage_map rejected 22 — every one of them because the **axis pointer
fell outside `CAL_LO..CAL_HI = 0x0C0000..0x0E0000`**. `585 - 22 = 563`, which is
exactly what it accepted. Nothing unexplained.

They point into `0x0F89xx`:

```
0x0AB0A4  axis=0x0F8930  data=0x0F8938
0x0F8930: 459ED000 45AFF800 801A0000  =  5082.0, 5631.0, -0.0
```

Clean RPM breakpoints, and **byte-identical in stock `ae5l600l.bin`** — factory
tables, not patch additions.

### There are TWO calibration bands, not one

`rom_region_map.txt` has said so all along:

```
0x0DAF00-0x0F8900   121344 bytes  rom_hole
0x0F8900-0x0F9700     3584 bytes  float_data
0x0F9700-0x0F9900      512 bytes  mixed_data
0x0F9900-0x0FA500     3072 bytes  float_data
```

A second calibration region sits **above the big ROM hole**, and 38 descriptors
point their axis or data into it. It contains the DBW pedal->throttle tables the
project actively works on: `0x0F8B54` base RPM, `0x0F9004`/`0x0F9284`/`0x0F9504`
throttle-by-ratio, `0x0F99E0` pedal map.

A single window assumed one contiguous band and silently excluded the lot. This
is the same blind spot CLAUDE.md already warns about for rev diffs -- *"do not
filter to code-classified regions only; injected code lives in rom_hole space by
definition"* -- reappearing in a different filter.

### Fix

`CAL_LO/CAL_HI` replaced by `CAL_BANDS` plus an `_in_cal()` helper, applied at
all five acceptance tests:

```python
CAL_BANDS = ((0x0C0000, 0x0E0000), (0x0F8900, 0x0FA600))
```

The acceptance RULE is unchanged -- still exact contiguity, still ~40 bits of
coincidence, still high-precision-not-high-recall. Only the address window moved.

### Result, and why it is trustworthy

```
780 descriptors (563 1D, 217 2D)  ->  818 (584 1D, 234 2D)
```

**818 is exactly the number item 60 predicted** from a completely separate
implementation. Two scanners that do not read each other now agree.

| flag | before | after |
|---|---|---|
| entities | 4,691 | 4,720 |
| VERIFIED-BOTH | 336 | **360** |
| VERIFIED-BYTES | 290 | **266** |
| DISASM-ONLY | 927 | 956 |
| CONFLICT | 2 | 2 |
| UNMAPPED bytes | 79.9% | 79.4% |

The 24 that moved VERIFIED-BYTES -> VERIFIED-BOTH are definitions that always
had correct bytes but no independent corroboration, because the descriptor that
corroborates them lives in the band coverage_map could not see. Per the flag
table those go from *"contents only, never meaning"* to *"reason from it,
including about identity"* -- and they are concentrated in the DBW region.

---

## 78. The last 2 of 765 impossible instructions: a literal pool and 4 bytes of alignment padding — **DIAGNOSED 2026-08-18**

`ClearImpossibleSH2E.java` cleared 763 of 765 in bulk and correctly refused the
last two, flagging both `REVIEW` at 510 and 154 bytes per hit against 5-9 for
every data run. Both needed a human decision, and both turned out to be a
different problem from the other 763.

Both are the word `0x0000`, which matches the `MOVI20` encoding
`0000nnnniiii0000`. Neither is a calibration block.

### `0x04BBE4-0x04BBFB` — a literal pool, 24 bytes

Sits after `04BBE0: rts / 04BBE2: mov #60,r5` (delay slot), with real code
resuming at `04BBFC: mov #0,r0`. Every word resolves to a named entity:

```
04BBE4: 0xFFFF8366  fuel_pump_workspace
04BBE8: 0x0000317C  irq_level_set
04BBEC: 0x00003190  irq_level_restore
04BBF0: 0x41000000  float 8.0
04BBF4: 0x000D6018  cal_FuelPump_RunTimeGateA
04BBF8: 0x000D601A  cal_FuelPump_RunTimeGateB
```

Six words, all meaningful, for the surrounding fuel-pump control code. **The
"impossible instruction" at `0x04BBF2` is the low half of the float 8.0.**
The enclosing function's body over-extends past its own `rts`.

### `0x0BF600-0x0BF603` — alignment padding, 4 bytes

`0x0BEDB8-0x0BF600` is an all-`0xFF` ROM hole. Then two `0x0000` words, then a
genuine prologue:

```
0BF5F0..0BF600: ffffffffffffffffffffffffffffffff
0BF600: 0000 / 0BF602: 0000
0BF604: D225  mov.l @(0x0BF69C),r2
0BF606: F828  fmov.s @r2,fr8
```

**The function starts at `0x0BF604`, not `0x0BF600`.** This is a wrong function
boundary, not a data region.

### Fix, in Ghidra

* `0x04BBE4-0x04BBFB`: clear (`C`), define as 6 dwords (`T`). The function
  should end after the delay slot at `0x04BBE3`.
* `0x0BF600`: delete the function, clear the 4 bytes, create the function at
  `0x0BF604` (`F`).

### Worth keeping

`0x0000` padding and `0x0000`-containing constants decode as `MOVI20` under
`SuperH:BE:32:SH-2A`. Any future impossible-instruction hit that is a lone
`0x0000` is padding or a constant's low half, **not** a calibration block --
the bytes-per-hit ratio separates the two cleanly, and did here.

---

## 79. `task37`'s trigger is the DECEL FUEL-CUT dwell tier, and its sibling channel is inert — **EXTENDS ITEM 74, 2026-08-18**

Item 74 left two things open: what the `0xFFFF7C9A` tiers mean, and what drives
the `gbr_kflk_8024` channel that `0xFFFF8028 = float_min(8020, 8024)` arbitrates
against. Both are now settled from ROM bytes.

### The tier state belongs to the decel fuel-cut classifier

The five writes to `0xFFFF7C9A` (`0x03AF04/20/3A/4C/5E`) sit in the function
starting at `0x03AE6C`, GBR `0xFFFF7C92` (`gbr_tim_7C92`). **The same function**
holds the RPM ladder at `0x03AFF6`, whose thresholds resolve to:

```
03B074 -> 0x000CC4EC   Overrun_FuelCut_RPMThreshold   = 2250.0
03B078 -> 0x000CC4F0                                  = 3000.0
```

That is exactly the 3-tier decel fuel-cut classifier already recorded at code
`0x3AFF6`, at the 20.x value of 2250. So `0xFFFF7C9A` is a state code inside the
**decel fuel-cut / overrun** subsystem, not an unrelated classifier.

### What the tiers are: a DWELL ladder

The `0x03AF04` ladder compares `@(24,gbr)` = `0xFFFF7CAA` against three uint16
thresholds at `0xFFFF7C92/94/96`. `0xFFFF7CAA` is a **saturating uint16
counter**:

```
03B5E4: mov.w @(62,gbr),r0     read  [0xFFFF7CAA]
03B5E8: jsr @r2                saturating add, r5 = 1
03B5EC: mov.w r0,@(62,gbr)     write back        <- INCREMENT while condition holds
03B5FC: mov.w r0,@(62,gbr)     r0 = 0            <- RESET on exit path A
03B610: mov.w r0,@(62,gbr)     r0 = 0            <- RESET on exit path B
03B614: ldc.l @r15+,gbr                             function epilogue
```

So tiers **0-3 are DWELL**: how long the overrun condition has persisted, banded
by three duration thresholds. **Tier 4 is NOT on that ladder** — it is a separate
branch at `0x03AF4A` that also sets four companion flags at once, i.e. an
immediate/exceptional entry rather than an accumulated one.

**`timing_oneshot_retard` fires on the edge into tier 4**, so it is armed by the
exceptional overrun entry, not by dwell.

### The sibling channel is dead

`gbr_kflk_8024` is written only by `FUN_00041a7e` — **task37's own stage 3**, not
an independent subsystem. Stage 3 is a mode switch:

```
mode 1   8024 = float_min(8024 + table_lookup_1D(0x0AE17C), 0.0)
mode 2   8024 = float_min(8024 + table_lookup_1D(0x0AE170), 0.0)
mode 3   8024 = *[0x0D2C28]
else     8024 = 0.0
```

Every source is zero on this calibration:

| source | value |
|---|---|
| `desc 0x0AE17C` | 6 cells, all `0.00` |
| `desc 0x0AE170` | 6 cells, all `0.00` |
| `0x0D2C28` | `0.0` |

Modes 1 and 2 accumulate zero and clamp at zero; mode 3 and the default write
zero outright. **`gbr_kflk_8024` is identically `0.0`.**

Since `0xFFFF8020` is itself always `<= 0` (it is retard, clamped by
`float_min(x, 0.0)`), `float_min(8020, 0.0) == 8020`. **The arbitration is a
no-op: `0xFFFF8028` equals `0xFFFF8020` exactly.**

### Net effect on item 74

`task37` has exactly ONE live retard path: stage 4's ECT table `0x0ADE08`,
applied for one call on entry to overrun tier 4, recovering at `+0.7 deg`/call.
Stage 3 contributes nothing. That also accounts for the `-24.96/-15.12` and
`-20.04` tables in the descriptor array: they are NOT reached by stage 3 either,
so they belong to `task33`/`task36`/`task41` or to nothing at all. **Still
unattributed.**

### Addendum, same day — tier 4 is REACHABLE, and not calibration-gated

Three branches reach the tier-4 entry at `0x03AF4A`, all from one chain:

```
03AED2: cmp/gt r4,r6      r4 = [0x0CBC90] uint16 = 625      require r6 > 625
03AED4: bf 0x03AEF2                                          else -> dwell ladder
03AED8: cmp/eq #1,r0      r0 = byte [0xFFFF65D0]             require == 1
03AEE0: cmp/ge r5,r6                                         require r6 >= r5
03AEE6: tst r13,r13       r13 = [0xFFFF8E46] fuel_mode_flags
03AEE8: bt 0x03AF4A                                          -> TIER 4 if flags == 0
03AEEC: mov.w @r6,r2      r2 = [0x0CBC92] uint16 = 0
03AEEE: tst r2,r2
03AEF0: bt 0x03AF4A                                          -> TIER 4, ALWAYS
```

**`0x0CBC92` is `0` in both stock and 20.19d**, so `tst r2,r2` sets T and the
second branch is taken unconditionally once control reaches `0x03AEEA`. Tier 4
is therefore **not** disabled by calibration, and `timing_oneshot_retard` is a
live path rather than dead code.

Neither `0x0CBC90` nor `0x0CBC92` has an XML definition, and `0xFFFF65D0` is
unlabelled.

**Not established:** what `r6` and `r5` actually are at `0x03AED2`. `r6` comes
from `extu.w r0,r6` at `0x03AECA` off a value spilled at `0x03AEC8`, which was
not traced further back. So the gate STRUCTURE is settled and reachability is
settled, but the operating condition -- when in real driving this fires -- is
NOT. Do not claim it fires during any particular manoeuvre without tracing `r6`.

---

## 80. Open-hole 1: five more RAM conflicts adjudicated from writers — two names right, two pairs BOTH wrong — **2026-08-18**

Continues item 76. Each address had exactly one verified real writer; each writer
was decoded and its literals resolved.

### `0xFFFF7F68` — ECT warm-up blend. `ect_blend_correction` is right.

Writer `0x0403F8`, in the delay slot of an `rts`. The function is a 2x2 selector:

```
0403C6  fr4  = *[0xFFFF6350]          ect_current
0403CA  r6   =  [0xFFFF90BE]          flag A
0403CE  r5   =  [0xFFFF6254]          flag B  (flag_6254)
        r4 = one of four descriptors by (A,B):
             0x0ADBC4 mode00   0x0ADBD8 mode01
             0x0ADBEC mode10   0x0ADC00 mode11
0403EC  jsr 0x0BE830 = table_lookup_1D
0403F8  fmov.s fr0,@r2               -> 0xFFFF7F68
```

All four descriptors are named `desc_ect_warmup_1D_mode**`, 16 cells, live
(`8.09, 8.09, 8.09, 8.09, 7.03, ...`). The input is `ect_current`, which is
`VERIFIED-BOTH`. So this is an ECT warm-up correction blended across four modes.
`ect_blend_correction` names the identity; `blend_output` names the same thing
from the consumer side. **Not a conflict -- identity vs use, like `0xFFFF7D18`.**

### `0xFFFF1288` — `rtos_scheduler_state`. `inj_gate_hook_ptr` is WRONG.

Writer `0x002DB6`, inside an SR-masked critical section:

```
002DA4  r3 = 0xFFFF1230 (SH7058_TIER_MTU0) + index*2 ; store [r5+4]
002DB0  r3 = byte [r5]                     r5 = 0xFFFF1288
002DB2  cmp/ge r3,r14                      raise-to-higher-priority test
002DB6  mov.b r7,@r5
002DBA  [r5+6] = [r5+4]                    save previous
002DBE  ldc r3,sr                          end critical section
```

A byte priority compared and conditionally raised, a previous-value save, and an
`SH7058_TIER_MTU0` timer array indexed alongside -- all under interrupt mask, in
the RTOS region. The long written to `[r5+8]` (`0x1000` at `0x002D20`) is the
pointer-shaped field that probably produced the `inj_gate_hook_ptr` name. The
address already carried `rtos_scheduler_state` in the Java; the code confirms it.

### `0xFFFF8258` — a knock-workspace product INTEGRATOR. `knock_metric` in kind.

Writer `0x0459E4` (base `0xFFFF826C`, `r0 = -20`):

```
0459C0  fr9 = fr8                                     previous value
        fr8 = [0xFFFF8214] * [0xFFFF8204]
                           * [0xFFFF821C] knock_thresh_calc
                           * [0xFFFF8218] knock_det_workspace_ext
0459E0  fmac fr0,fr8,fr9    fr9 += [0xFFFF826C] * product
0459E4  fmov.s fr9,@(r0,r5)                           -> 0xFFFF8258
```

An accumulator over a product of four knock-detector workspace terms, with a
gain. That is a metric being integrated, not a timing quantity. `knock_metric`
describes what it IS. **`flkc_retard` is not supported here** -- nothing in this
function produces degrees. Whether the accumulated value is later converted to
retard is NOT established.

### `0xFFFF8F24` — a debounced status flag. BOTH names unsupported.

Writer `0x05E9C6` (`mov.b r0,@(8,r1)`, `r1 = 0xFFFF8F1C`):

```
05E9AC  r0 = byte [0xFFFF8F12]
05E9B0  cmp/eq #90,r0    ->  [0xFFFF8F24] = 1
        else  r2 = byte [0xFFFF8F1C]
05E9C0  cmp/hs #6,r2     ->  [0xFFFF8F24] = 0
        else             ->  uint8_add_sat path (increment the counter)
05E9CC  [0xFFFF8F1C] = 0                    reset on either decision
```

`0xFFFF8F24` is set when a status byte equals **90**, cleared after **6**
consecutive non-90 samples, with `0xFFFF8F1C` as the debounce counter. Same shape
as `0xFFFF64F5` (item 76). **Neither `blend_state_b` nor `global_cl_enable` is
supported by the code.** `0xFFFF8F12` is unlabelled and unidentified, so what
"status 90" means is open.

### `0xFFFF895C` — a clamped difference. BOTH names unsupported.

Writer `0x05189C` (base `0xFFFF8964`, `r0 = -8`):

```
051878  fr0 = fr0 - [r14-48] - [r14-28]  ; fr14 = fr0
05188E  jsr float_min(fr4, *[0x0D6280] = 1000.0)
051896  jsr float_max(fr14, that)
05189C  -> 0xFFFF895C , and the same value to 0xFFFF8964
```

A difference of two subtractions, floored by `max` against a value ceilinged at
**1000.0**. **Neither `injector_data` nor `afl_value` is supported.** `afl_value`
is additionally doubtful because item 70 established the logged AFL channel is
`0xFFFF7878`.

### Status of open-hole 1

Six of seven addressed (item 76 plus these five). Only `0xFFFF3234` remains, and
it has **no writer even on a 96-byte window scan** -- it needs a method that does
not start from writes.

Two of the five ended with **both** competing names wrong, matching `0xFFFF6254`
and `0xFFFF64F5`. Per the standing rule, no replacement name is invented for
those beyond what the code establishes: a debounced flag, and a clamped
difference.

---

## 81. `0xFFFF3234` is the IAM — settled from the DEFINITION XML — **CLOSES OPEN-HOLE 1, 2026-08-18**

The last of the seven. `find_writers.py` found nothing at this address, nor
anywhere in a 96-byte window, so the base is computed and no writer-based method
could reach it. It was settled from the read side instead.

### The neighbourhood already said knock-learning

`0xFFFF3234` appears as a literal-pool word at **14 sites**, and its neighbours
are all named:

```
0xFFFF322C  FLKC_slow_learning_value   (-8)
0xFFFF3234  ram_IAM                    ( 0)   <- 14 pool sites
0xFFFF323C  FLKC_BASE_STEP             (+8)
0xFFFF3244  flkc_fg_R0_init           (+16)
0xFFFF3248  flkc_grid                 (+20)
```

It is read as a **float** (`fmov.s @r2,fr8`), at `0x042F50`, immediately beside
`FLKC_slow_learning_value` at `0x042F54`.

### The proof is in the definition XML, not the labels

At `0x042F70` the same function gates on it:

```
042F4C  r2 = [0x043070] = 0xFFFF6364   fr4 = *r2     IAT
042F50  r2 = [0x043074] = 0xFFFF3234   fr8 = *r2     <- the address in question
042F70  r2 = [0x04308C] = 0x000D2CF4   fr6 = *r2     a CALIBRATION
042F74  fcmp/gt fr8,fr6
042F76  bt 0x043014                                   bail if cal > [0xFFFF3234]
```

`0x000D2CF4` is a **defined table** in the project XML:

* name **`Timing Compensation B (IAT) IAM Activation`**
* category `Ignition Timing - Compensation`
* scaling **`IgnitionAdvanceMultiplier(IAM)`**, units "Ignition Advance
  Multiplier (IAM)", min `-1.0`, max `1.0`
* value **0.6000** in both stock and 20.19d
* description: *"When the ignition advance multiplier (IAM) is greater than this
  threshold, the 'Timing Compensation B (IAT)' will potentially be active ...
  When the IAM is less than or equal to this threshold, this timing compensation
  will be set to zero."*

The definition says the threshold is compared against IAM. The ROM code compares
it against `0xFFFF3234`, in a function that also loads IAT. **`0xFFFF3234` is
the IAM.** This is the definition-XML method CLAUDE.md recommends -- calibration
name to RAM variable, mechanically -- and it is `VERIFIED-BOTH` class evidence:
definition side and code side, independently.

### Adjudication

| claim | verdict |
|---|---|
| `flkc_work_bank1` (knock_flkc) | **WRONG.** FLKC's own values are the neighbours at `322C`/`323C`/`3244`/`3248`. This is not FLKC workspace. |
| `knock_learn_coarse` (ignition_timing) | **RIGHT in substance.** IAM is exactly the coarse global knock-learning term, as distinct from FLKC's fine per-cell learning. |
| `ram_IAM` (already in `ImportAE5L600L.java`) | **CORRECT**, and now verified rather than asserted. |

### Still open about it

**The writer is still unfound.** IAM is learned, so something must write it, but
it is not reachable by any of the four addressing forms `find_writers.py`
handles. That is a limitation of the tool, not evidence the value is constant.

### Open-hole 1 is CLOSED

All seven addresses adjudicated (items 76, 80, 81). Final tally: **two names
right, one right in substance, and four of seven where BOTH competing labels
were wrong** (`0xFFFF6254`, `0xFFFF64F5`, `0xFFFF8F24`, `0xFFFF895C`).

That last number is the durable lesson. Where a majority of disputed addresses
have no correct name on either side, agreement between artifacts was never
evidence -- it meant two files had copied one guess.

---

## 82. The knock detection threshold: lookup 2 is a SIGMA MULTIPLIER, and `r9` was never a stack frame — **CLOSES OPEN-HOLE 4, 2026-08-19**

Open-hole 4 asked whether `0xAE6D4`/`6E8`/`6FC`/`710` is "the threshold itself or
a per-cylinder trim on one". It is neither. Full trace with verified
disassembly: `disassembly/analysis/knock_threshold_trace.txt` (195/195 lines
agree against ROM bytes; the code is byte-identical in stock and 20.19c).

### The mistake that kept this open

The old entry read `[r9-40]` as a stack slot and pointed at `0x043888`–`0x0438B0`
as the consumer. Both follow from treating `r9` as a frame pointer. It is not:

```
0437B4: D981  mov.l @(0x0439BC),r9      ; [0439BC] = FFFF8158
043798: 401E  ldc r0,gbr                ; [0439A8] = FFFF80FC
```

`r9` is a **fixed RAM workspace base**, `r14` is the same value, and
`mov.b @(176,gbr),r0` is the cylinder index at `0xFFFF81AC`. Once that is fixed,
every slot is a real address and the consumer is findable mechanically.

Lookup 2 stores to `[r9-44]` = **`0xFFFF812C`** (`04385E: F907`), lookup 3 to
`[r9-40]` = `0xFFFF8130` (`043874: F907`). `[r9-44]` is read exactly twice, at
`0x043ABE` and `0x043AEA` — 560 bytes past where the entry said to look.

### What it actually computes

```
043AB8: E0F0  mov #-16,r0
043ABA: F896  fmov.s @(r0,r9),fr8       ; baseline   [r9-16] = FFFF8148
043ABC: E0D4  mov #-44,r0
043ABE: F096  fmov.s @(r0,r9),fr0       ; K          [r9-44] = FFFF812C
043AC0: E0F8  mov #-8,r0
043AC2: F996  fmov.s @(r0,r9),fr9       ; deviation  [r9-8]  = FFFF8150
043AC4: F89E  fmac fr0,fr9,fr8          ; baseline + K*deviation
```

then clamped to `[float 0x0D2D88 = 50.0, float 0x0D2D8C = 359.0]` and stored to
`[r9-4]` = `0xFFFF8154`. A second copy at `0x043AE0`–`0x043B08` multiplies
lookup 3 in and clamps to `[50.0, float 0x0D2D90 = 1000.0]`, stored to `[r9+0]`
= `0xFFFF8158`.

So **K is dimensionless** — it multiplies a deviation. The old "units are
knock-signal units (the same 0–3.5 domain as `0xAE284`'s axis)" is wrong; the
3.45–3.60 resemblance to that axis is coincidence. The signal domain is the
50–359 one the clamps sit in.

`0x043888`–`0x0438B0`, which the entry named as the consumer, is the **deviation
estimator**: `[r9-20] = min(1.0, min(abs(signal - baseline) * [r9-92],
abs([r9-24])))`. That value then drives the baseline tracking at
`0x0438C0`–`0x0438FC`, which is what establishes `[r9-16]` as a tracked mean.

### The decision, and a delay-slot trap

```
043B3C: F895  fcmp/gt fr9,fr8           ; T if threshold_A > signal
043B3E: 890D  bt 0x043B5C               ; -> no knock
043B48: 3253  cmp/ge r5,r2              ; word[FFFF67EC] >= word[0x0D29DC] (250)
043B4A: 8B07  bf 0x043B5C               ; -> no knock
043B52: F895  fcmp/gt fr9,fr8           ; T if threshold_B > signal
043B54: 8D03  bt/s 0x043B5E
043B56: E001    mov #1,r0               ; DELAY SLOT - runs on BOTH paths
043B58: A003  bra 0x043B62
043B5A: C0BE    mov.b r0,@(190,gbr)     ; DELAY SLOT - stores 1
043B5C: E000  mov #0,r0
043B5E: C0BE  mov.b r0,@(190,gbr)
043B60: E000  mov #0,r0
043B62: C0BF  mov.b r0,@(191,gbr)
```

Both arms of the `bt/s` write **1** to `GBR+190` = `0xFFFF81BA` = `KNOCK_FLAG`.
The comparison only selects whether `GBR+191` = `0xFFFF81BB` gets 0 or 1.
Reading that `fcmp` as gating `KNOCK_FLAG` would be wrong.

⇒ **`0xFFFF81BB`'s existing label `KNOCK_BANK_FLAG` is unsupported.** This
function is per-cylinder (index from `0xFFFF4308`, gated `< 4`), not per-bank,
and `81BB` is set by an *upper-threshold* comparison. Recorded, not renamed.

### Calibration inventory — all of it invisible to ECUFlash

`0xAE6D4/6E8/6FC/710`, `0xAE724/738/74C/760`, `0xAE284`, `0xAE290`,
`0xAE29C/2A8/2B4/2C0`, `0x0D2D84` (8.0), `0x0D2D88` (50.0), `0x0D2D8C` (359.0),
`0x0D2D90` (1000.0), `0x0D2D94` (2.0), `0x0D29DC` (uint16 250), `0x0D298B`
(byte 255). Checked 2026-08-19: **zero** of these carry an `address=` entry in
`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml`.

### Consequence for the load-plane lever

The two 18-value load planes of lookup 2 are byte-identical (re-confirmed via
`desc_types.read_table` on `0xAE6D4` and `0xAE6E8`), so the load axis is exactly
flat and "knock detection has no load input" is right about the effect. Because
K is a sigma multiplier, differentiating the planes is a well-defined lever:
**lower K = more sensitive detection**, higher K = less. Breakpoints 0.80 and
2.20 g/rev, RPM 800–7600 in 400 steps.

### Status

Recorded and verified. No ROM bytes changed, no XML edited.

---

## 83. `0xFFFF77D8` has NO writer, and the branch it feeds is a +3%-capped fuel trim — **CLOSES OPEN-HOLE 3, 2026-08-19**

Settled statically, without the drive that option 1 of the hole called for. Full
trace: `disassembly/analysis/ffff77d8_trace.txt` (88/88 instruction lines verify).

### The writer question is answered: there isn't one

Four independent methods, all negative:

1. `find_writers.py FFFF77D8` → no writes.
2. **Exhaustive literal enumeration.** The value `FFFF77D8` occurs at exactly
   four aligned offsets in the image: `0x032450`, `0x03972C`, `0x07D788` (three
   literal pools) and `0x063A34` (a pointer-table slot). Every PC-relative load
   resolving to the three pools was enumerated — three instructions, **all
   reads** (`0x032260`, `0x03953A`, `0x07D680`).
3. **Store-base back-trace** over `0x000000`–`0x0C0000` for `fmov.s frM,@rN`,
   `fmov.s frM,@-rN`, `mov.l rM,@rN`, resolving the base through literal loads,
   `mov rM,rN`, `mov.l @rM,rN`, `mov.l @(disp,rM),rN` and accumulated
   `add #imm,rN`: **zero** hits.
4. **GBR enumeration.** All 651 `ldc rN,gbr` sites resolved to their bases; the
   three that can reach `0xFFFF77D8` have no matching store inside their live
   range (the apparent hits at `0x067900`+ are data-as-code, item 73's class).
   SH-2E has no GBR-relative float store anyway, and all three reads are
   `fmov.s`.

**The pointer-table slot is unreachable.** `0xFFFF77DC`'s writer works by being
handed `&0x063A44` (literal at `0x03342C`, `bsr 0x033CC0`, deref-and-store). No
literal in the image holds `0x00063A34`, and the two helpers that receive a
neighbouring slot index past it, not onto it:

```
0x033658  r11 = r5 = 0x63A2C ; mov.l @(4,r11),r2   -> 0x63A30 = FFFF77CC
0x033D1C  r13 = r5 = 0x63A2C ; mov.l @(12,r13),r2  -> 0x63A38 = FFFF77E4
```

Each of the six helpers has exactly one caller (every `bsr` displacement in the
image was scanned).

### What the pair actually does

Only `func_3952C` consumes them, and only when `byte[0xFFFF782C] == 0` — on the
non-zero path `fr4`/`fr5` are overwritten at `0x039566`/`0x039574` without use.
The live path calls `0x03961C`:

```
S = 1.0 + [0xFFFF77D8] + [0xFFFF77DC]
if |S| <= 0.0001220703125:  [0xFFFF7BAC] = 0.0
else:                       [0xFFFF7BAC] = clamp(1.0/S - 1.0, 0.0, 0.03)
```

Helpers verified from bytes: `0x0BE608(x,c,eps)` returns 1 when `x` is outside
`c ± eps` (a divide-by-zero guard); `0x0BE628` is division (opens with a
zero-denominator test); `0x0BE56C(x,lo,hi)` is `clamp`. Ceiling is float
`[0x0CC3E8] = 0.03`.

### Numerically

`0xFFFF77DC` comes from the four CL Fueling Target Comp tables, re-read
2026-08-19 with `desc_types.read_table`: 532 cells, all negative,
**−0.14999 … −0.00475**. With `[77D8] = 0`, `S ∈ [0.85001, 0.99525]`, so
`1/S − 1 ∈ [0.00477, 0.17646]` — always positive.

* The `[0xFFFF7BAC] = 0.0` path is **unreachable** for any value these tables
  can produce; it would need the sum near −1.0.
* The trim **saturates at the +3% cap for 56 of 532 cells (10.5%)**. The rest
  give a graded +0.48%…+3%.

### Corrections to the previous open-holes entry

* "suppressed only when `[0xFFFF77D8] >= +0.00475…+0.150`" — **wrong**. The test
  is `|1 + [77D8] + [77DC]| <= 1.22e-4`. Those figures are the *magnitudes of the
  77DC table data*, not a threshold on 77D8.
* "Branch A arms by default" — right conclusion, wrong reason. It arms because
  the guard is a divide-by-zero check that never trips.
* The suggested `map_gbr_structures.py` next move does not apply: the
  `afc_pi_controller_trace.txt:191` "R9+0xB0" reading is corroborated by no store
  this trace can find.

### Status

Recorded and verified. No ROM bytes changed, no XML edited. Open: whether
`0xFFFF77D8` is explicitly zeroed at reset (it lies in `FFFF4000..FFFFBF9F`, the
fourth entry of the RAM region table at `0x011CCC`–`0x011CE8`, whose consumer was
not decoded) or merely never written — either way it is constant per power cycle.

---

## 84. The scheduler DOES have a walker — a 5-slot coalescing event queue that silently drops overflow — **CLOSES OPEN-HOLE 5, 2026-08-19**

Item 63 was right that nothing walks the unrolled call runs. What it left open —
"what calls the enclosing functions" — resolves to a real RTOS post/dispatch
path. Full trace: `disassembly/analysis/scheduler_event_queue_trace.txt`
(162/162 instruction lines verify).

### The chain

```
ISR stub (0x00E970 family, r4 = event id)
  -> 0x00E774     raise SR to IMASK=15 (stc sr / and / or #240 / ldc)
  -> 0x00010800   pack (id, payload), enter critical section
  -> 0x00010B2A   THE WALKER
  -> later, task stubs at 0x00E4xx call 0x04A94C / 0x04AA58 / 0x049A7A /
     0x049BA4 / 0x049CF0 — each a straight-line jsr run
```

### The event table

```
count   byte  @ 0xFFFF2060
entries       @ 0xFFFF2064, STRIDE 12   (add #12,r13/r12/r14 at 0x010BB8-0x010BC2)
  +0  word  event id
  +4  long  payload
  +8  byte  pending counter, saturates at 255 (ceiling 0x00FF @ 0x010B92)
last posted id      -> word @ 0xFFFF20A0
last posted payload -> long @ 0xFFFF20A4
```

Two behaviours worth carrying:

* **Coalescing.** A repeat of a queued id bumps that slot's counter instead of
  taking a second slot. The counter is the multiplicity.
* **Silent drop.** `mov #5,r2 / cmp/ge r2,r9 / bt/s` at `0x010BCC` skips the
  insert when the count has reached **5**. A new event id arriving on a full
  queue is discarded — no error path, no overflow flag, no else branch.

### Two Java labels were wrong

* `0x04A94C` was labelled "calls 59 tasks from task_table @ 0x04AD40". It makes
  exactly **23 `jsr @r2` calls plus one tail `jmp @r2`** between its
  `byte[0xFFFF8EDC]` gate and its `rts` at `0x04A9F0`. First task is
  `0x043750` (knock_wrapper); ninth is `0x033304`.
* `0x04AD40` was labelled `task_table`. It is a **literal pool** — the longs are
  `0x00042A32`, `0x0003EA0C`, `0x0003EA5A`, `0x00044188`, `0x00045970`,
  `0x00045098`, `0x00045670`, the jsr targets of the run that precedes it.
  Exactly the shape item 63 described; the label predates that finding.

Likewise `0x00E5EC`–`0x00E6C0` (54 longs, all ROM code addresses, bounded by
`rts/nop` at `0x00E5E8` and code at `0x00E6C4`) is the **shared literal pool** of
the `0x00E4xx` stub region, not a dispatch table. No literal in the image points
at its base; the individual entries are reached by `mov.l @(disp,pc)` from the
stubs (`0x00E4AE`, `0x00E4C8`, `0x00E52E`, `0x00E542`, `0x00E556`).

### Status

Recorded and verified. No ROM bytes changed, no XML edited. Open: what DRAINS the
table (start from `0xFFFF2060`/`0xFFFF2064`); the guarded-RAM accessor prologue
`jsr 0x0000317C ; r4 = 16` shared by `0x0BDA70`/`0x0BDAAC`/`0x0BDB6E`/`0x0BDB80`;
the full event-id map (80, 84, 90, 92 seen); and the writer of `0xFFFF8EDC`.

---

## 85. Definition fixes applied: both registry CONFLICTs cleared, and the AVCS duty tables re-verified before the X/Y swap — **2026-08-19**

Closes the repo half of open-hole 6 and the outstanding fixes from items 51 and
71. **Registry CONFLICT count went 2 → 0** and VERIFIED-BOTH 360 → 363.

### What changed

| where | table / scaling | change |
|---|---|---|
| project | `c0bcc` Boost disable during fuel cut-Load threshold | scaling `EngineLoad(g/rev)` → **`EngineLoad(g/rev)1`** |
| project | *(new)* `rawecuvalue(uint16)` | added |
| project | `d6214` Idle Airflow … Max Mode Counter | scaling → **`rawecuvalue(uint16)`** |
| project | `cfa38` / `d121c` axis children | renamed `* VVT Error` → **`Mass Airflow`**, reordered |
| base | 8 × `{Intake,Exhaust} Duty Correction A-D` | **X/Y swapped**: `Mass Airflow` X/10/`MassAirflow(g/s)1`, `Engine Speed` Y/9 |

Verified through `scripts/defs.py` after the edit: `c0bcc` now reads **1.70**
(was displaying 1.00), `d6214` reads **18** (was the denormal 1.65e-39), and
`Intake Duty Correction A` resolves as **9 rows × 10 cols**.

`rawecuvalue` could **not** be changed in place — it is `storagetype="float"` and
**50 base tables use it**. Hence the sibling scaling rather than a global edit.

### The X/Y swap was re-derived from bytes, not taken from item 71

Item 71 recorded the swap but explicitly left open "what ECUFlash actually
renders". Rather than apply it blind, the data was read both ways:

```
Intake  cfa38 uint8 x0.2   stride 10 -> 9x10  monotone rows 9/9,  cols 10/10
                           stride  9 -> 10x9  monotone rows 2/10, cols  0/9
Exhaust d121c uint16       stride 10 -> 9x10  monotone rows 9/9,  cols 10/10
                           stride  9 -> 10x9  monotone rows 2/10, cols  0/9
```

Stride 10 is the physical surface in both. The axis at `cf9ec`/`d11d0` is
**4, 6, 10, 15, 20, 25, 30, 40, 60, 80** — a mass-airflow ladder, and the
correction *decreases* along it, which is backwards for a position-error input
and correct for an airflow feed-forward. The 9-element axis is
650…3600 RPM. Geometry also checks arithmetically:
`cf9ec + 10*4 = cfa14`, `cfa14 + 9*4 = cfa38`.

> **Trap avoided.** A first pass read `cfa38` as uint16 and got garbage in both
> orientations. The project XML **overrides** the base `Intake Duty Correction`
> (uint16) with `Intake Duty Correction (uint8)`. Resolve inheritance before
> judging a surface — this is exactly what `scripts/defs.py` exists for.

### NEW, recorded not applied — the Exhaust table's scaling is wrong

`d121c` inherits the base `Intake Duty Correction` = `(x*.003051758)-100`, which
displays **−82.5 … −95.5**. Dropping the `-100` gives **17.5, 15.0, 10.0, 7.5,
6.5, 6.0, 5.5, 5.0, 4.5, 4.5** — the same shape and magnitude as the Intake
table's first row (11.6 … 5.0). The `-100` offset looks spurious.

**Not changed.** It is a data-interpretation change outside the authorised fix
set, and getting it wrong would mislead tuning. Also note **every RPM row of the
exhaust table is byte-identical** — its RPM axis is exactly flat, the same
degenerate shape as the knock load planes in item 82.

### Status

Repo-side applied and verified. `.\scripts\sync_defs.ps1 -Push` **still owed** —
it writes into `Program Files` and needs an elevated shell. Restart ECUFlash
after pushing so it reloads. Files were edited byte-safely; both keep LF endings
(a first text-mode attempt rewrote all 7,709 lines to CRLF and was reverted).

---

## 86. The undefined-ROM programme, slice 1: 786 descriptors have no definition; the 41 RPM x load ones triaged — **NEW, 2026-08-19**

`docs/open-holes.md` was empty after items 1-6 closed. This opens the successor
programme. Full slice: `disassembly/analysis/unnamed_tables_rpm_load.txt`.

### Sizing the gap — and a join that had been done wrong

1,094 table descriptors decode cleanly from ROM bytes. Joining each descriptor's
**data and axis pointers** against every address the definition XMLs claim:

```
descriptor data/axis IS defined in the XML :  308
NO definition anywhere                     :  786   (775 plausible, 11 artefacts)
```

> **The join is on the POINTERS INSIDE the record, not the descriptor address.**
> Definitions point at data (`0xD14D0`), never at descriptor records
> (`0xAD8B8`). Joining on the descriptor's own address returns **zero** matches
> and reads as "nothing is defined anywhere", which is wrong by construction.

Axis breakpoints classify mechanically: **441 of 786 (56%)** get at least one
axis physically identified (RPM ladder, ECT/IAT °C, load g/rev, MAF g/s) from a
crude classifier. This is the "axis names are the most under-used asset" method
in CLAUDE.md, run in reverse.

### Slice 1 — the 41 on RPM x engine load

| finding | count |
|---|---|
| FLAT (every cell identical, inert as shipped) | **14** |
| consumer touches the diagnostic-monitor workspace | 11 |
| consumer touches the OL enrichment workspace | 6 |
| already identified — knock front-end, item 82 | 8 |
| CL Fuelling Target Comp siblings, item 70 | 3 |
| scanner artefact (`0xABC1C`, values to 1.7e22) | 1 |

The eight `0xAE6D4`/`0xAE724`-family rows appearing here is itself a result: the
knock front-end carries **no XML definition at all**, exactly as item 82 found.
`0xAD8D4`/`0xAD90C` likewise confirm item 70's "live siblings missing from the
XML".

### The one cluster worth pursuing

`0xAD960`/`0xAD97C`/`0xAD998`/`0xAD9B4`/`0xAD9D0` all hang off `0x03684A`, whose
GBR is `0xFFFF798C`. Its lookup inputs are read straight from RAM:

```
03685A: D26F  mov.l @(0x036A18),r2   ; FFFF6624  RPM
03685E: D26F  mov.l @(0x036A1C),r2   ; FFFF63F8  ENGINE LOAD
036874: F860  fadd fr6,fr8           ; [FFFF7F48] + [FFFF8258]
036876: F891  fsub fr9,fr8           ;          - [FFFF7E90]  -> FFFF79B4
03688E: 8909  bt 0x0368A4            ; [FFFF798C] == 0 -> 0xAD97C, else 0xAD960
```

The selector is `0x0BE608` — the same outside-a-band helper decoded in item 83 —
with `c = 0.0`, `eps = 3.0517578125e-05`, i.e. "is `[0xFFFF798C]` non-zero".

All five are RPM 800–6400 × load 0.30–2.50 g/rev, properly scaled and populated
(except `0xAD9D0`, flat 0.01). `0xFFFF798C` carries the project label
`ol_enrichment_accum` and `0xFFFF8258` was settled in item 80 as a knock-workspace
integrator — so the cluster is both fuel- and knock-adjacent, which is precisely
why it is **not named here**. `0xFFFF7F48` and `0xFFFF7E90` are unidentified.
**Structure established, meaning not.**

### Cautions carried into the worklist

* "Subsystem" in the slice file is a **hint** from RAM referenced near the call
  site. Several of those RAM labels are themselves project guesses.
* **FLAT ≠ a free lever.** `0xAD258` and `0xD2D48` are both flat and both feed
  multipliers separately clamped to zero. Read the consumer first.
* `0xAD6AC` and `0xAE664` are 18×15 RPM × load surfaces, **entirely zero**, whose
  consumers touch the FLKC workspace (`0xFFFF3234` IAM, `0xFFFF323C`
  FLKC_BASE_STEP). A dormant FLKC feature, worth understanding before anyone
  populates it.

### Status

Recorded. No ROM bytes changed, no XML edited, **no table named**.

---

## 87. Item 86's join was wrong (147/947, not 308/786) — and slice 2: 157 unnamed COOLANT-indexed tables — **CORRECTS ITEM 86, 2026-08-19**

Full slice: `disassembly/analysis/unnamed_tables_coolant_axis.txt` (27/27
instruction lines verify).

### The correction

Item 86 counted a descriptor as "defined" if its **data OR an axis** pointer was
claimed. Sharing an axis with a named table says nothing about whether *that*
table is named. The correct test is the **data pointer alone**:

```
join on data OR axis (item 86, WRONG) :  308 named /  786 unnamed
join on DATA pointer only (correct)   :  147 named /  947 unnamed
```

Slice 1's 41-row RPM × load content is unaffected — every row was unnamed under
either rule — but item 86's framing numbers are superseded. **947, not 786.**

The signal item 86 was throwing away is the useful one: **158 unnamed tables
share an axis array with a named table, 157 of them the "Coolant Temperature"
axis.** That is ground-truth axis identity from the XML, not a breakpoint guess —
and it is a far better slice criterion than the heuristic classifier, which would
have mislabelled the 4–80 g/s mass-airflow ladder as a temperature axis.

### The coolant axis

Four distinct arrays, all holding the **identical** 16-point ladder, −40…+110 °C
in 10° steps (−40…+230 °F): `0xD67C8` (67 users), `0xCC624` (57), `0xCC664` (24),
`0xD2F8C` (9). One ladder, four copies, one per consuming subsystem.

### Result

**157 unnamed coolant-indexed tables. 66 are FLAT** — inert as shipped. That is
42%: most of the coolant-indexed surface in this ROM is switched off.

* `0x50000`–`0x55000` (37 populated) — **OBD diagnostics, not levers.** Call
  sites touch `gbr_sens_8A84`, `gbr_sens_8AC0`, `diag_precondition_flag_65C0`;
  payloads are rationality-shaped (0.96–0.99 ratio bands, a 250–400 band, a
  0–180 ramp).
* `0x2F000`–`0x31000` (25 populated) — the **fuel region**, where the
  tuning-relevant material is.

### The find: eight undefined coolant fractions in the transient fuel path

Two 2×2 families, all 1-D uint16 ×16 on the coolant axis, all fractions just
under unity, **none defined in any XML**:

```
0xAC840  0.8500..0.9400     0xAC818  0.9000..0.9600
0xAC890  0.8750..0.9000     0xAC868  0.9000..0.9600
0xAC854  0.8500..0.9400     0xAC82C  0.9000..0.9600
0xAC8A4  0.8750..0.9000     0xAC87C  0.9000..0.9600
```

```
02F03C: D230  mov.l @(0x02F100),r2   ; FFFF6354  coolant
02F040: D617  mov.l @(0x02F0A0),r6   ; FFFF3158
02F044: D22F  mov.l @(0x02F104),r2   ; FFFF90C1
02F04A: 8B65  bf 0x02F118            ; [FFFF90C1] != 0 -> elsewhere
02F04E: 8F12  bf/s 0x02F076          ; [FFFF3158] != 0 -> second pair
02F050: C465    mov.b @(101,gbr),r0
02F058: 8B06  bf 0x02F068            ; gbr+101 == 1 ? 0xAC840 : 0xAC890
```

then `r14 = 0xFFFF72D0`. The second family at `0x2F126`–`0x2F158` is the same
shape into the same workspace.

**Shape argument only, and it is flagged as such in the slice file.** The region
touches `transient_state_flag` and `FFFF7328`/`732C`/`7330`/`7334`, and
`0x02F550` nearby is the known transient-knock-inhibit writer. A coolant-indexed
fraction slightly under 1.0, selected 2×2, feeding a transient workspace has the
shape of a wall-wetting / X-factor term — which would bear directly on the cusp
tip-in conclusion that the stab-lean is wall-wetting rather than deliverable
fuel. `0xFFFF72D0`, `0xFFFF72C8`, `0xFFFF3158` and `gbr+101` are all
unidentified. **Nothing is named.** Settling it means decoding `0x02F162` onward.

### Also worth a look (populated, fuel region, undefined)

`0xACD7C`/`0xACD90` (1.25–2.20, 0–2.75) and `0xACDA4`/`0xACDB8` sit on
`base_fuel_map_output`. `0xAD7F4`/`0xAD810`/`0xAD82C` span **1.00–12.11** — a 12×
authority for a coolant term.

### Status

Recorded. No ROM bytes changed, no XML edited, no table named.

---

## 88. The eight coolant fractions are a STAGED DECAY BANK — and inert above 40 °C. Retires item 87's wall-wetting hypothesis — **2026-08-19**

Full trace: `disassembly/analysis/coolant_decay_bank_trace.txt` (41/41 lines
verify). Closes open-holes #7 next-move 0.

### What they are

The decay **rate** of a single multiplicative accumulator with four staged
latch-off thresholds, in function `0x02EFD2` (GBR `0xFFFF726C`):

```
charge:  [FFFF728C] = [FFFF72DC];  [FFFF7290/7294/7298/729C] = same
         byte[gbr+3..6] = 1
decay:   [FFFF7274] = f(coolant)
         [FFFF728C] = max( [FFFF728C] * f(coolant), 0.0 )     ; 0x0BE960 = MAX
         [FFFF7290] = max(acc, [FFFF7328])  ; gbr+3 -> 0 when acc < threshold
         [FFFF7294] = max(acc, [FFFF732C])  ; gbr+4 -> 0
         [FFFF7298] = max(acc, [FFFF7330])  ; gbr+5 -> 0
         [FFFF729C] = max(acc, [FFFF7334])  ; gbr+6 -> 0
```

`find_writers.py FFFF728C` returns exactly two writes, both inside this
function. `0x0BE960` re-verified from bytes as MAX.

**GBR+2 is `0xFFFF726E`, the transient knock inhibit flag** (writer `0x02F550`,
already traced). The bank sits two bytes away in the same workspace.

### Why item 87's hypothesis is wrong

```
degC     -40    -30    -20    -10      0     10     20     30     40 .. 110
AC840   0.940  0.940  0.920  0.920  0.850  0.850  0.875  0.875  0.900 (flat)
AC818   0.960  0.960  0.940  0.940  0.900  0.900  0.900  0.900  0.900 (flat)
```

* **Above 40 °C all eight curves are a constant 0.900.** Normal coolant is
  80–100 °C. In the entire regime the car runs in, the coolant axis contributes
  nothing.
* **Colder = slower decay**, so the accumulator and its flags persist longer when
  cold — the signature of a cold-start hold, not a fuel-film term.
* The 2×2 selection is nearly moot: `0xAC840` == `0xAC854` byte for byte,
  `0xAC890` == `0xAC8A4`, and all four of `0xAC818`/`868`/`82C`/`87C` are
  identical.

⇒ Item 87 flagged these as having the shape of a wall-wetting / X-factor term,
which would have borne on the cusp stab-lean conclusion. **Ruled out for this
path.** At operating temperature they are a constant and cannot explain any
temperature-varying transient behaviour. They remain a real cold-start lever and
are still undefined in every XML — but they are not the thing.

This is the "read the clamp constants before calling anything a live lever" rule
(CLAUDE.md) catching a hypothesis one step after it was raised.

### Still open

`[FFFF72DC]` (charge value) and the four thresholds `[FFFF7328]`/`[732C]`/
`[7330]`/`[7334]` are **RAM**, so the staging is set at runtime, not by
calibration — their writers are not traced. Nor is what consumes the four flags
`0xFFFF726F`–`0xFFFF7272` or the four outputs `0xFFFF7290`–`0xFFFF729C`.
`byte[0xFFFF3158]`, `byte[0xFFFF90C1]` and `gbr+101` remain unidentified.

### Status

Recorded. No ROM bytes changed, no XML edited, no table named.

---

## 89. The `0xAD960` cluster is a two-stage thermal-lag model with a 930.0 trip — **CLOSES open-holes #7 next-move 1, 2026-08-19**

Full trace: `disassembly/analysis/thermal_lag_model_trace.txt` (72/72 lines
verify).

The five unnamed RPM × load tables from slice 1 are not five maps. They are one
model:

```
target  = table2D(load,RPM)          ; 0xAD960 (390..866) or 0xAD97C (390..1138)
        x table1D(0xAC60C, knock_mix); 1.0000 .. 1.0469
hysteresis band 20.0 (0x0CC224) picks the filter coefficient:
        rising  -> 0xAD998      falling -> 0xAD9B4      (0.0117 .. 0.1094)
stage 1 [FFFF79A4] = lag(target,     [FFFF79A4], alpha(load,RPM), snap 0.02288818)
stage 2 [FFFF79A8] = lag([FFFF79A4], [FFFF79A8], 0.0100,          snap 0.02288818)
trip    [FFFF79A4] >= 930.0 (0x0CC210/0x0CC214) -> byte[FFFF79FC] = 1
```

`knock_mix` = `[FFFF7F48] + [FFFF8258] − [FFFF7E90]`, where `0xFFFF8258` is the
knock-workspace integrator from item 80 — so ignition retard raises the modelled
quantity by up to **+4.7%**.

Helpers verified from bytes: `0x0BEA40` is a first-order lag with a snap-to-target
deadband, `0x0BEAB0` is `|a−b|`, `0x0BE608` is the outside-a-band test from item
83. The snap threshold `0.02288818` is exactly one LSB of `0xAD960`'s scale.

**A second trip is calibrated off.** `0x0457F4` compares the stage-2 output
against `[0x0CC220]`/`[0x0CC21C]`, both **10000.0**, against a quantity whose base
map maxes at 1138. `byte[0xFFFF8253]` can never be set.

**Both stages are exposed for logging** via the SSM getter at `0x024564`, but
neither appears in `logs/logcfg.txt` in any rev.

### What it is — inference, not a name

Every property fits an **exhaust-gas / catalyst temperature model driving
open-loop enrichment for component protection**: a 390–1138 quantity on a
load × RPM base map, two-stage thermal lag with separate heating and cooling
constants, raised by ignition retard, tripping at 930.0 — a textbook
catalyst/turbine limit — in a module whose GBR is labelled `ol_enrichment_accum`.

**No name is asserted.** Settling it means tracing what consumes
`byte[0xFFFF79FC]`. Note also that `[0xFFFF79F8]`, labelled `ol_enrich_func_ptr`,
is **not a function pointer** — it holds a table descriptor address.

None of `0xAD960`, `0xAD97C`, `0xAD998`, `0xAD9B4`, `0xAD9D0`, `0xAC60C`,
`0x0CC20C`–`0x0CC228` has an `address=` entry in the project XML.

---

## 90. 91 Ghidra addresses carry CONFLICTING labels — item 69's sweep only covered `desc_*` — **NEW, 2026-08-19**

Found while checking `0xFFFF798C`, which carries both `ol_enrichment_accum`
(line 1855) and `timing_state_var` (line 2636).

A scan of `labelComment(` calls finds **91 addresses with two or more different
names**.

> **The 91 is an undercount — the real figure is 118, and 112 of them pre-date
> this session (item 91).** This scan keyed on the address *string*, so
> `0x0000E774` and `0xE774` counted as different addresses. Item 91 re-counts by
> parsed integer. Same derived-number failure this repo keeps hitting.

Item 69 resolved 61 duplicates, but
`scripts/mapping/dedupe_import_java_labels.py` handles **`desc_*` labels only** —
the general ones were never in scope. Examples where the two names cannot both be
right:

```
0x000299BC   diag_check_P0137          / float_store_to_ram
0x000278D2   check_maf_valid           / dwell_calculator
0x000281DC   check_diag_mode_active    / sensor_scale_helper
0x00023E48   check_afl_ready           / fuel_desc_reader
0x000297A0   diag_flag_reader_cluster_start / float_load_from_desc
```

One family looks like a **bulk pattern-scan** that assigned diagnostic names
across a range which a later, evidence-based pass renamed as generic helpers.
Whichever is right, the file currently asserts both.

**Six of them are mine, added across this session without checking whether the
address already had a label** — the exact mistake this item documents:

| address | existing | mine | resolution |
|---|---|---|---|
| `0x0000E774` | `ADC_StateMachine` | `sched_isr_common_entry` | item 84's trace supersedes |
| `0x00010800` | `event_notify` | `sched_event_post` | same thing, merged |
| `0xFFFF79A4` | `ol_condition_checker_GBR` | `thermal_model_stage1` | **both true**, merged |
| `0x0BEA40` | `float_lerp` | `float_lag_filter` | **the old name was right**; it is a lerp used as a lag |
| `0x0BEAB0` | `table_lookup_err_scale` | `float_abs_diff` | 3 instructions, `fsub/fabs/rts` — old name unsupported |
| `0xFFFF3158` | `afl_diagnostic_flag` | `fn_2F03C_pair_select` | mine described a *use*, not an identity; folded into the existing comment |

Two of those six went the other way from what I expected: `float_lerp` was
already correct, and my `fn_2F03C_pair_select` was a use-description masquerading
as an identity. All six are merged to one label per address.

**The other 87 are NOT resolved here** — each needs deciding on evidence, which
is exactly the work item 69 did for descriptors. Recorded as open-holes #8.

### Status

Recorded. Two labels merged; 89 conflicts outstanding.

---

## 91. The `isr_handler_N` / `dtbl_isr_*` family: 106 labels built on a table that does not exist — **2026-08-19**

### The decisive test

`0x00E5EC`–`0x00E6C0` carried 52 `dtbl_isr_handler_N` labels ("Dispatch table[N]
-> 0x…"), and the 51 addresses those slots point at carried matching
`isr_handler_N` labels. Three checks, all negative:

1. **Every one of the 51 is a value in that pool, and every `N` equals the pool
   slot index exactly** — 51/51. The naming is purely positional.
2. **Not one of the 51 appears in the `0x0`–`0x400` interrupt vector table**
   (227 distinct entries). They are not ISR handlers.
3. **Item 84 already proved the premise false**: `0x00E5EC`–`0x00E6C0` is the
   shared *literal pool* of the `0x00E4xx` task stubs — 54 longs bounded by
   `rts/nop` at `0x00E5E8` and code at `0x00E6C4`, with no literal anywhere
   pointing at its base.

### What was done

| action | count |
|---|---|
| `isr_handler_N` dropped where a semantic label already existed | 23 |
| `isr_handler_N` renamed → `stubpool_target_N` (was the sole label) | 28 |
| `dtbl_isr_*` renamed → `stubpool_slot_N`, comment re-derived from ROM bytes | 52 |
| short-form false-premise labels dropped (`0x00E5EC`, `0x00E628`, `0x04A94C`) | 3 |
| **total retired** | **106** |

The *pointer* facts were true and are preserved: each `stubpool_slot_N` comment
now states its slot address and the long it holds, re-read from bytes rather than
trusted.

### Also resolved, from evidence already in the repo

`0xFFFF3234` → `ram_IAM` (item 81, proven from the definition XML);
`0xFFFF3248` → `flkc_grid`; `0xFFFF1288` → `rtos_scheduler_state` (item 80);
`0x04A94C` → `sched_periodic_dispatch` (item 84 — 23 `jsr` + a tail `jmp`, and
absent from the vector table, so not an ISR).

### Honest accounting for this session

**13 conflicts were introduced by me**, by adding a label without checking
whether the address already had one. All 13 are merged. Two went against my
expectation: the pre-existing `float_lerp` on `0x0BEA40` was already right, and
my `fn_2F03C_pair_select` was a use-description competing with a real identity
claim. Standing rule now: **keep the pre-existing name unless a byte-level trace
positively contradicts it.**

```
conflicts at session start : 112
introduced this session    : +13   (all merged)
resolved this session      : -42
conflicts now              :  83
```

### Status

`javac` exit 0 against Ghidra 12.0.2. **83 conflicts remain**, all pre-existing.
They are not one family — each needs its own evidence. See open-holes #8.

---

## 92. The auto-generated flag-reader labels were RIGHT; the hand-written "helper" names were wrong — **2026-08-19**

Item 91 left 83 conflicts and predicted that the `check_*` / `diag_*` family —
headed in the file as *"FLAG READER LABELS (auto-generated from ROM byte pattern
scan)"* — was "the same shape of error as the one just retired" and should be
tested as a family first.

**That prediction was backwards.** Decoding the functions settles it the other
way: the auto-generated names describe what the code does; the hand-written
"Miscellaneous High-Call-Count / Sensor Reading Helpers" names do not.

All five contested functions are six-instruction **byte flag readers**:

```
0297A0: D65C  mov.l @(0x029914),r6   ; FFFF9704
0297A2: 6260  mov.b @r6,r2
0297A4: 2228  tst r2,r2
0297A6: 8F01  bf/s 0x0297AC
0297A8: E002    mov #2,r0
0297AA: E000  mov #0,r0
0297AC: 000B  rts
```

| address | reads | retired name | why it is wrong |
|---|---|---|---|
| `0x0297A0` | `byte[FFFF9704]` | `float_load_from_desc` | no float, no descriptor |
| `0x0299BC` | `byte[FFFF971C]` | `float_store_to_ram` | it is a READ, and no float |
| `0x0281DC` | `byte[FFFF96A8]` | `sensor_scale_helper` | no scaling, no float |
| `0x0278D2` | `byte[FFFF6A29]` | `dwell_calculator` | five-instruction bit test |
| `0x023E48` | `byte[FFFF67FC]` | `fuel_desc_reader` | no descriptor |

Tell-tale that should have been caught earlier: **both blocks quoted the same
call counts** for the same addresses (14 for `0x0299BC`, etc.). They were always
describing the same functions.

`0x02999C` was a true synonym pair — `flkc_flag_slot15` and
`flkc_state_flag_slot15` both correctly describe `byte[FFFF971B]` → 2/0. Merged,
alias recorded.

`0x000E5EC`'s last claimant, `isr_dispatch_table` ("Interrupt dispatch table: 54
function pointers"), is retired — it used a third address-literal form
(`0x000E5ECL`) and survived item 91's sweep. **Zero labels now assert a dispatch
table.**

### Lesson

"Auto-generated" is not a synonym for "unreliable". The pattern scan was derived
from the actual byte pattern and was accurate; the hand-written names were
plausible-sounding guesses. Judge the label by whether the bytes support it, not
by how it was produced — the `isr_handler_N` family was wrong because its
*premise* was disproved, not because it was generated.

```
conflicts: 83 (item 91) -> 76
```

### Status

`javac` exit 0. 2,595 labels. **76 conflicts remain.**

## 93. The four `desc_*` vs semantic conflicts resolved — item 85's axis fix settles two of them — **2026-08-19**

| address | verdict |
|---|---|
| `0x0AD090` | **Both wrong.** Data `0x0CE5A4` is named **"AFL Ramp Rate (CL to OL Transition Speed)"** in the project XML. `OL_Enrich_RampRate_Desc` is a misnomer — AFL is the long-term trim, not OL enrichment. `desc_1D_RPM_wide_u16_9` had the geometry right (1-D uint16 ×9 on Engine Speed `0x0CE580`, 0–8000). Renamed **`AFL_RampRate_Desc`**. |
| `0x0AD620` | **Semantic wins.** Data `0x0CFA38` = "Intake Duty Correction A". `desc_2D_ThrottlexRPM_u8_10x9` had geometry right but **axes wrong** — Mass Airflow × Engine Speed, not throttle × RPM. |
| `0x0AD848` | **Semantic wins.** Same, `0x0D121C` = "Exhaust Duty Correction A". Cell type differs from its intake sibling: exhaust uint16, intake uint8. |
| `0x0AD928` | **Neither verified.** Data `0x0D1A68` is claimed by no XML and both axes are unnamed. The two names agreed in substance (AFC integral / PI blend) so they are merged, but the identity is **not** established. What *is* established: all 110 cells are 0.0 — inert as shipped — and the consumer at `0x034106` sits in the CL fuelling path near `byte[FFFF782C]`. |

**Two of the four are settled by this session's own item 85**, which proved from
the data stride that those axes are Mass Airflow × Engine Speed and fixed it in
the XML. The `ThrottlexRPM` naming predates that.

### A tooling lesson that has now cost four failed edits

Address literals in `ImportAE5L600L.java` appear in **at least four forms** for
the same address:

```
0xAD090        0x0AD090L        0x000AD090        0x00E5ECL
```

Regex edits keyed on the literal text silently miss labels — that is why item 91
left `isr_dispatch_table` behind and why three drops failed here. **Any script
that edits this file must match on the PARSED address, not the text.** The
conflict counter was fixed this way in item 91; the editors were not.

### Attempted and NOT settled

`0xFFFF5DB5` (`cl_ol_gate_flag` | `si_drive_mode`) was chased and left open.
It is read as a byte at 11 sites; `find_writers` returns a single hit that the
tool itself annotates as a likely phantom in a data region. The nearby switch
compares (`cmp/eq #1..#5` at `0x03649A` and `0x04F718`) are on a **different
register**, so they do not establish the byte's cardinality. Neither a binary
gate nor a 3-state SI-Drive mode is supported by what was decoded.

```
conflicts: 76 -> 72
```

## 94. `0xAB03C` is a MAP-sensor rationality monitor input, not a boost lever — and the GBR signal beat the RAM signal — **2026-08-19**

Full trace: `disassembly/analysis/map_rationality_monitor_trace.txt` (54/54
lines verify). First Phase-3 target from the table triage.

`0xAB03C` is 2-D uint8, **31 throttle-angle rows × 15 RPM columns**, values
0–100. It supplies the **expected manifold pressure** term of an OBD-II
MAP-sensor rationality monitor:

```
residual = [FFFF2240] − ( [FFFF620C] + table2D(0xAB03C, RPM, throttle) )
                          ^ actual MAP

run only if ECT > −30.0, 1000 < RPM < 6500, throttle > table1D(0xAAF84, RPM),
and a precondition byte is clear
```

A coolant floor, an RPM window, a minimum throttle and a precondition byte is
the signature of a rationality monitor, not a control path. `0xAAF84` (1-D ×15,
13.64→57.30) is the throttle threshold, and its units matching `0xAB03C`'s
31-value row axis is what identifies that axis as throttle angle.

### The part worth keeping

I called this "the single most interesting unexamined table in the ROM" because
its consumer touches `manifold_pressure_map`, so the triage's **RAM signature**
classified it *boost / MAP*. The **GBR-base signal** classified it *ADC / I-O*.

**The GBR signal was right and the RAM signal was wrong.** The RAM near a call
site can be an incidental read; the enclosing function's GBR is the workspace the
code actually belongs to. That is why `matched_by` is recorded per row — when the
two signals disagree, prefer the GBR one, and treat a RAM-derived hint as the
weaker evidence.

None of `0xAB03C`, `0xAAF84`, `0x0C34F0`, `0x0C34F4`, `0x0C34F8` is in the XML.

Not established: the 31-value axis units are inferred from `0xAAF84` sharing
them, not read from a definition; `0xFFFF2240` and `fn_0x29AA0` are undecoded;
nothing is named.

## 95. The 930.0 trip feeds a DTC maturation counter, not enrichment — **CORRECTS ITEM 89, 2026-08-19**

Full trace: `disassembly/analysis/thermal_trip_consumer_trace.txt` (28/28 lines
verify).

Item 89 inferred "an exhaust / catalyst temperature model driving **open-loop
enrichment** for component protection" and named the consumer of
`byte[0xFFFF79FC]` as the single test that would settle it. **Tested — the
enrichment half is wrong.**

### Every consumer, enumerated

`byte[0xFFFF79FC]` is `gbr+88` with GBR `0xFFFF79A4`. Searching both access forms
— direct literal and GBR-relative `mov.b @(88,gbr)`:

```
WRITE 0x036698, 0x0366AA     the 930.0 set/clear (item 89)
READ  0x0366E4, 0x03676C     the only two reads
literal at 0x036A88, loaded 0x03699C -- as a BASE POINTER ([r14-48], [r14-44]),
                                        not a read of the flag
```

Both reads gate an increment of `word[gbr+76]` via helper `0x0BE554`, then test it
against `word[0x0CBC5A]` = **200** and `word[0x0CBC64]` = **0** (always true, so
that path exits immediately). Reaching either branches to `0x03682A` — the
function's **exit**, which clears `word[gbr+32]` and `byte[gbr+35]` and returns.

A flag gating a counter, the counter compared against a calibrated count, and a
reset-and-return on reaching it, is **fault maturation**. Not a control path.

And the model's two outputs:

```
0xFFFF79A4  -> 0x03644C (this monitor's own GBR setup) and 0x024564 (SSM getter)
0xFFFF79A8  -> 0x0457F4 (the trip calibrated OFF at 10000.0) and 0x024568 (SSM)
```

**No fuel-path consumer anywhere in the image.**

### What stands and what does not

The model stands: load × RPM base × knock uplift, two cascaded lag filters with
separate rise/fall coefficients, a 930.0 trip. Range, structure and limit are
still consistent with an exhaust or catalyst temperature estimate.

"Driving open-loop enrichment" does not. That came from the enclosing module's
GBR being labelled `ol_enrichment_accum` — **a project guess** — plus the
plausibility of the numbers. Neither is evidence, and the consumer enumeration
contradicts it.

Corrected: **a modelled temperature with a 930.0 over-temperature monitor whose
only outputs are a maturation counter and two SSM-visible values.** No name
asserted.

> This is the third time this session that a plausible-sounding inference built
> on a project-assigned label was wrong — after the wall-wetting reading (item
> 88) and `0xAB03C` (item 94). The pattern is consistent: **structure decoded
> from bytes has held every time; identity inferred from a label has not.**

### Still open

Whether the counter sets a specific DTC (`word[gbr+32]`/`byte[gbr+35]` are
cleared on the exit path; the non-zero writer was not chased);
`word[0xFFFF79F0]` is also loaded at `0x03603A` and `0x0360D2`; and
`ol_enrichment_accum` on `0xFFFF798C` now has evidence against it in this context.

---

## 96. Blind audit of function labels: seven label comments describe code that is not at the labelled address — **2026-10-11**

**Status: labels changed 2026-10-11** in `ImportAE5L600L.java`; old names added to
`RetireStaleLabels.java` (21 across items 96 and 97). Each row below was re-decoded
from rev 20.19c bytes before the rename. Ghidra re-imported 2026-10-11 in one
program of the project ("removed 21 of 150", "Applied 3756"); the project holds
four programs and labels are per program.

### How these were found

`scripts/mapping/blind_audit.py` re-derived a random sample of labelled
functions from ROM bytes with every project label stripped (only the five
`VERIFIED-BOTH` RAM identities and the `0xBE000` maths helpers were left
visible), then graded each blind answer against the label on record. Report:
`docs/exploration/blind_audit/sample1/report.md`.

| group | graded | agree | partly | **disagree** | blind unknown |
|---|---|---|---|---|---|
| named tables (definition XML, names hidden) | 29 | 7 | 20 | **0** | 2 |
| `[TRACED]` function labels | 28 | 1 | 21 | **5** | 1 |
| `[UNVERIFIED]` function labels | 18 | 0 | 13 | **3** | 2 |

The blind reader never contradicted a definition-file table, so its
disagreements are not noise. All eight were then decoded by hand with
`scripts/sh2e_disasm.py` against rev 20.19c. Seven go against the label.

### The seven, with bytes

| address | label on record | what the bytes do |
|---|---|---|
| `0x045098` | `task02_knock_window` `[TRACED]` — "Knock window setup. KNOCK_FLAG+MAF, sets GBR, cal 0xD29E4/D2E60/D2E64" | Seven instructions. `04509A`–`04509C` load `0xFFFF6364` (IAT) into `fr5`; `0450A0`/`0450A4` load `[0xFFFF8210]` into `fr4`; `0450A2 jsr float_min` (`0xBE970`); `0450AC fmov.s fr0,@r6` stores back to `0xFFFF8210`; `0450AA rts`. **A running minimum of intake air temperature.** No KNOCK_FLAG, no MAF, no `ldc`, none of the three calibrations. |
| `0x044DB0` | `task09_knock_det` `[UNVERIFIED]` — "Knock detection. KNOCK_FLAG+IAM+RPM, sets GBR" | `044DB4`–`044DB8` engine load (`0xFFFF63F8`) → `fr4`,`fr14`; `044DC8 jsr float_lag_filter` (`0xBEA40`) with coefficient `[0xD2E18]` = 0.03125 and previous value `[0xFFFF81F4]`; `044DD0` stores the filtered load to `0xFFFF81F4`; `044DD4 fsub fr8,fr14`, `044DD6` stores **load − filtered load** to `0xFFFF81F8`; `044DDC rts`. KNOCK_FLAG is first read at `0x044DE0`, which is the NEXT function. |
| `0x00DD52` | `rtos_task1_fast_minimal` `[TRACED]` — "Body: JSR epilogue (0x35A4), RTS" | Not minimal. `00DD58 jsr rtos_task_gate` (r4=1); a loop `00DD6E`–`00DD9A` that enters a critical section, calls `0xF97C` on the object at `0xFFFF4520`, exits the critical section, and on a zero return calls through the pointer stored in that object (`00DD90`–`00DD92`); repeats while `byte[0xFFFF4572]` is non-zero; only then `00DDA0 jsr 0x35A4`. |
| `0x00DE92` | `rtos_task4_minimal` `[TRACED]` — "Body: epilogue (0x35A4), RTS. Lowest-priority placeholder" | Same shape as `0x00DD52`, on the object at `0xFFFF455C` and flag `byte[0xFFFF457B]`, gate argument 4, dispatcher argument 3. Not a placeholder. |
| `0x011880` | `atu_timer_capture_read` `[TRACED]` — "Reads ATU timer counter at FFFFF738 with overflow-bit handling" | A write. `011890 mov.w @r4,r2` / `011892 or r5,r2` (`0x7FFF`) / `011894 not r2,r2` isolates the inverse of bit 15; `011896`–`011898` keep bits 0–14; `01189A add`; `01189C mov.w r2,@r4` writes it back to `0xFFFFF738`, inside a critical section. **Toggles bit 15 of the word at `0xFFFFF738`.** Which peripheral register that is has NOT been checked. |
| `0x00300E` | `injector_ic_trigger` `[UNVERIFIED]` — "Sets bit15 on external injector IC at 0xF00F00" | `003010`–`003018` OR `0x00008000` into the long at RAM `0xFFFF1290`; `00301A`–`00301E` call through the pointer stored at `0x3F2C`; `003022`–`00302E` AND it back out with `0xFFFF7FFF`. The four literals it loads are `0xFFFF1290`, `0x00008000`, `0x3F2C` and `0xFFFF7FFF`; `0xF00F00` sits in the shared pool nearby but this function does not load it. Sibling `0x002FEC` (`inj_final_hw_write`) does the same with bit 14 and the pointer at `0x3F28`. |
| `0x009B2C` | `dt_float_correction` `[UNVERIFIED]` — "Dead time float correction … 3-branch interpolation from float tables at 0x9C14-0x9C28" | The "tables" are the constants **180.0, −60.0, 720.0, 660.0, −720.0**. `009B5E`–`009B68` compute (count × 180) ÷ period; `009B7A`–`009B9C` wrap the result by ±720. That is crank-angle arithmetic on a 720° cycle, not an injector dead-time correction. The purpose (the blind answer says event scheduling) is NOT verified; the dead-time reading is refuted. |

`0x088BD2` (`diag_sensor_threshold_multi`) was only decoded for its first 60 of
322 instructions: a chain of `uint16_unpack` calls on `0xFFFF2F88`, `2F90`,
`2F98` … each tested for non-zero and branched to one exit, with no threshold
compare in that span. Consistent with the blind answer, not settled.

### What kind of error this is

Not a decode error — every one of these addresses passes the verifier. Four of
the seven are **boundary errors in the description**: the comment describes a
larger body that starts at or after the next `rts`. `0x045098` ends at
`0x0450AA` and a new prologue starts at `0x0450AE`; `0x044DB0` ends at
`0x044DDC` and the knock-flag code begins at `0x044DE0`. The label landed on a
short helper and kept the description of its neighbour.

`[TRACED]` promised exactly what it delivered: the address was decoded. It
never promised the name. This puts a first number on the gap: **5 of 28 sampled
`[TRACED]` function labels (18%) and 3 of 18 `[UNVERIFIED]` ones (17%) were
disputed, and 7 of those 8 were wrong on inspection.** Small samples.

### What this does NOT establish

- `0xFFFF8210` (`knock_window_state`) and `0xFFFF81F8` (`knock_thresh_config`)
  are labelled as GBR workspace **bases**. This item shows what is stored at
  offset 0 of each (min IAT; load − filtered load) and at `0xFFFF81F4`
  (filtered load). It does not show the workspace names are wrong. Each has a
  second writer that was not decoded: `0x04430E` for `0xFFFF8210`, and an
  indexed store at `0x04435C` (base `0xFFFF8224`, offset −44) for `0xFFFF81F8`.
- Nothing about RAM-variable labels in general, or the 614 code labels that do
  not sit on a function entry. Neither was sampled.
- Function bounds in the audit come from a heuristic (a run of stack pushes
  marks an entry). All eight disputed functions were re-checked by hand; the
  "partly agree" rows were not.

### Still open

Rename or re-describe the seven labels and add the old names to
`RetireStaleLabels.java`; decode the rest of `0x088BD2`; identify the register
at `0xFFFFF738`; find what reads `0xFFFF81F8` and `0xFFFF8210`.

---

## 97. Blind audit, all remaining function-entry labels: twelve more descriptions wrong, one dispute the label won — **2026-10-11**

**Status: labels changed 2026-10-11** (see item 96's status). `0x0431B0` and
`0x050DE2` kept their names and had only the comment rewritten.

Continuation of item 96 over the other 123 `[TRACED]` labels that sit on a
function entry. Report: `docs/exploration/blind_audit/report.md`. 117 graded:
3 agree, 77 partly agree, **15 disagree**, 11 blind-unknown, 11 not comparable
(the comment on record was too thin to test), 6 declined by the API.

All 15 disputes were decoded by hand against rev 20.19c.

### Label description wrong (12)

| address | label on record | what the bytes do |
|---|---|---|
| `0x032958` | `fuel_correction_filter_init` — "Zeros 3 floats at FFFF770C" | `032966 fldi1 fr8`, then `03296C`/`032970`/`032972` store it to `0xFFFF7704`, `7708`, `770C`. **Sets them to 1.0, not 0**, and only when `check_cl_active` (`0x22F92`) returns 1. |
| `0x000F4C` | `isr_dispatch_manager` — "identifies interrupt source, calls handler from isr_dispatch_table" | Calls `0xEE4`; if the result is non-zero doubles its argument (`000F60 shll r4`); `000F68 jmp` to `0xD78`. No table access in this body. |
| `0x011848` | `descriptor_interpolation` — "1D interpolation. Allocs 224-byte workspace" | `0xE0` is the interrupt mask passed to `critical_section_enter`, not a size. Body stores a 16-bit value to a caller-supplied address twice (`01185E`, and again after `011860`) inside the critical section. No interpolation. |
| `0x071D14` | `sensor_float_clamp_b` — "Float clamp B" | `071D20 jsr float_deadband_check` on `[0xFFFF69F0]` against 0; the result byte goes to `0xFFFF97CB`; when set, `uint8_add_sat` increments a counter at `0xFFFF97C9`, otherwise it is zeroed. A deadband debounce counter, not a clamp. |
| `0x037ABA` | `injector_trim_application` — "Uses A/F learning tables" | Reads IAT (`0xFFFF6364`) and ECT (`0xFFFF6350`). If IAT < `[0xCC308]` (200.0) and ECT ≥ `[0xCC30C]` (−200.0) both go through `float_lag_filter` (coefficients `[0xCC304]`, `[0xCC310]`, both 0.0), else pass through raw. Stores them to `0xFFFF31A4` (IAT) and `0xFFFF31AC` (ECT), calls `0x37F00`, then `037B38`–`037B3C` write **1.0** to `0xFFFF7AB4`. No A/F learning table is read. |
| `0x037F00` | `afl_multiplier_computation` (from item 96's sample, graded partly-agree) | Follows from the row above: computes (`[31AC]`×`[0xCC2FC]` + `[31A4]`×`[0xCC2F4]`) ÷ `[0xCC300]` → `0xFFFF7AB8`. Its inputs are the filtered ECT and IAT, so this is a **temperature blend**, and all three constants are 0.0 in this calibration. `afl_interp_primary` / `afl_interp_secondary` on `0xFFFF31AC` / `31A4` are therefore misnamed. |
| `0x0627D8` | `vvt_error_feedback` — "PID function. Reads 4 descriptor tables … Writes FFFF920C-FFFF9228" | Thirteen instructions: one `table_lookup_2D` on `0xAF830`, result stored to `0xFFFF91FC`, returned multiplied by `[0xFFFF9210]`. The description belongs to a larger module. |
| `0x0431B0` | `task45_timing_lu_b` — "RPM+MAF, cal 0xD2D10" | Loads RPM, **ECT and IAT** (`0431B6`–`0431C0`); no MAF or load literal in the function. Looks up `0xADFC0` (1-D) and `0xAE530` (2-D). Body past the first ten instructions was not read line by line. |
| `0x0343CE` | `afc_output_clamp` — "Upper=200% (0xCC014), Lower=190% (0xCC018)" | `0343D6` loads the **accelerator pedal** (`0xFFFF64D8`); `0343E6`–`0343FA` set `byte[gbr+82]` when pedal ≥ `[0xCC014]` (200.0) and clear it when pedal < `[0xCC018]` (190.0). The two constants are hysteresis thresholds on an input, not clamp limits on an output. At 200/190 the flag cannot set on a 0–100 pedal. |
| `0x00D118` | `clamp_filter` — "Clamp/filter function" | `irq_level_set(16)`, store `fr4` → `0xFFFF4498` and `fr5` → `0xFFFF449C`, `irq_level_restore`. An interrupt-masked store of a float pair. |
| `0x066C40` | `task56_evap_test_sequence` — "EVAP active test sequence (state 1 or 2)" | While `0x21D9A` returns 2: `float_max` of `[0xFFFF653C]` into `0xFFFF9324` and `float_min` into `0xFFFF9328`. A running max/min of one signal. Nothing EVAP-specific in the body. |
| `0x00A660` | `task10_knock_signal_read` — "Reads processed knock ADC values into per-cylinder knock state bytes" | An initialiser: `00A676`–`00A680` fill four bytes at `0xFFFF430D` with 7 and four at `0xFFFF4309` with 1; `00A686` zeroes `0xFFFF4311`. Reads nothing. |

### Name defensible, comment wrong (1)

`0x050DE2` `etb_target_compute_main` — "626B (largest). ECT + atm + throttle".
The body at the label is a sequencer: eight `bsr` calls and a tail `bra` to
`0x0517A0`, 20 instructions, no RAM access. The size and inputs describe its
callees.

### The label won (1)

`0x00DF14` `rtos_task10_sensors`. The blind answer called it a one-shot startup
initialiser. Its address is stored at `0x00402C`, in the same 0x30-stride table
as `0x00DD52` (`0x003F9C`) and `0x00DE92` (`0x003FCC`), which supports the
label's RTOS-task reading. **A dispute is not a verdict.**

### Not settled (2)

`0x00ADD6` `diagnostic_monitor_dispatch` (blind answer: peripheral init; turns
on whether `0xFFFFED00`–`ED0A` are diagnostic timers or interrupt-priority
registers — not checked against the SH7058 register map) and `0x045670`
`task03_knock_thresh` (three `rts` inside the heuristic bounds, so more than
one function was shown).

### Totals for `[TRACED]` function-entry labels

145 graded across items 96 and 97; 20 disputed; **16 confirmed wrong in the
description (11%)**, 1 label upheld, 3 unsettled. The 98 "partly agree" rows
were not re-checked and are not evidence either way.

The dominant failure is still the one named in item 96: a description written
for a module, attached to a short helper at its start.

---

## 98. Blind audit of tuning conclusions: `boost-control.md` and `knock.md` quote stock values and misname constants; the OL-trigger memory note has the wrong layout — **2026-10-11**

**Status: recorded. The docs and memory notes named here have NOT been edited.**

`scripts/mapping/claim_audit.py` took every memory note and subsystem-doc
section citing two or more addresses (79), hid the text, and had each
re-derived from an evidence pack built from bytes. A second pass compared
statement by statement. Report: `docs/exploration/claim_audit/report.md`.

| source | claims | graded | agree | partly | **disagree** | declined by API |
|---|---|---|---|---|---|---|
| memory notes | 28 | 21 | 14 | 3 | **4** | 7 |
| doc sections | 51 | 30 | 17 | 7 | **6** | 21 |

Statements: 301 supported, **26 contradicted**, 219 not addressed. All six
disputed doc sections are in `boost-control.md` and `knock.md`. Nine of the ten
disputed claims were checked by hand against stock and rev 20.19c; each has at
least one real error.

### Stock values written as if current

| doc | address | doc says | stock | 20.19c | definition name |
|---|---|---|---|---|---|
| boost-control, PID terms | `0xC0BD4` | 210.0 | 210.0 | **620.58** | TD Activation Thresholds (Target Boost) |
| boost-control, PID terms | `0xC0BDC` | 0.0 | 0.0 | **5.17** | TD Integral Negative Activation (Boost Error) |
| boost-control, Safety | `0xC0BFC` | 0.2 | 0.2 | **0.5** | Boost Control Disable (IAM) |
| boost-control, Safety | `0xC0BF8` | −1.0 | −1.0 | **−2.0** | Boost Control Disable (Fine Correction) |
| knock, Key constants | `0xD2F48` | 0.35 | 0.35 | **0.25** | Fine Correction Advance Value |
| knock, Key constants | `0xD2F4C` | −11.75 | −11.75 | **−15.0** | Fine Correction Retard Limit |
| knock, Key constants | `0xD29EE` | 125 | 125 | **90** | Fine Correction Advance Delay |

`0xC0BD4` and `0xC0BDC` have held their current values since at least 20.10.

### Constants given the wrong identity

- **`boost-control.md` PID terms lists three AXES as gains.** `0xC0D04`,
  `0xC0D3C`, `0xC0D74` are the "Boost Error" axes of Turbo Dynamics
  Proportional (`0xC0D28`), Integral Negative (`0xC0D60`) and Integral Positive
  (`0xC0D98`) in the definition XML. The doc's −160 / −240 / 0.0 are each
  table's first breakpoint. **There is no derivative term.** The same section
  also gives `0xC0D74` as 0.5 ("IIR filter coefficient"); it reads 0.0 in every
  rev.
- **`knock.md` calls `0xD2F48` "FLKC retard step per knock event".** The
  definition names it Fine Correction **Advance** Value. The retard step is
  `0xD2F50` (Fine Correction Retard Value: 1.4 stock, 1.01 in 20.19c).

### Structure wrong

- **`project_ol_trigger_matrix` (memory).** The note puts five per-gear pairs at
  `0xCC180`–`0xCC190` on a 4-byte stride. The bytes are ten floats,
  `0xCC180`–`0xCC1A4`, in five (lower, upper) pairs **8 bytes apart**: stock
  (5300, 5400) (4300, 4400) (4200, 4300) (4100, 4200) (3700, 3800); 20.19c
  (3400, 3500) five times. So `0xCC184` is the first pair's upper value, not
  "2nd gear", and two of the five pairs lie outside the range the note gives.
  The definition names the block CL Delay Maximum Engine Speed (Per Gear).
  Which pair is which gear was not decoded.
- **`boost-control.md` Enable hysteresis.** Doc: "enables when load > 4.0,
  disables when ≤ 5.0". At `0x05488C`–`0x0548A6` the flag `byte[gbr+128]` is
  **set when the value is ≤ `[0xD6720]` (4.0) and cleared when it is >
  `[0xD6724]` (5.0)**. The direction is the reverse of the doc. Whether a set
  flag means enabled or inhibited was not decoded.
- **`project_overrun_fuelcut_tier_system` (memory).** `0xCBCC0` does hold the
  uint16 values 38, 38, 38, 6 (then 6, 6). But at `0x03B090`–`0x03B098` the
  first is read alone and **compared against a counter**; only if that passes
  is a per-tier value fetched through the pointer table at `0x063BB0`, whose
  entries are `0xCBCC2`, `0xCBCC4`, `0xCBCC6`. The per-tier values on that path
  are therefore offset by one from "[38, 38, 38, 6], one per tier". Only this
  fragment was decoded; the note needs a proper trace before it is rewritten.
- **`project_gear_determination` (memory).** The threshold set is selected by
  `byte[0xFFFF5F03]` and `byte[0xFFFF5FB8]` (`0x023EC6`–`0x023EFE`), not
  `FFFF5E93`/`FFFF5F03`. No consequence: the three sets are identical.
- **`knock.md` Pipeline.** The doc places `0x43D68`, `0x45BFE`, `0x463BA` in an
  event-driven chain and calls `0x45BFE` the per-event retard path. Their
  addresses are stored together with `0x4438C` in one pointer list
  (`0x04AD6C`–`0x04ADA4`), and the code around `0x45BFE` loads `0xFFFF3234`,
  the IAM. Consistent with the blind answer (IAM learning, called from a list);
  **not fully decoded**.
- **`project_undefined_rom_programme` (memory)** lists `0xABC1C` as a scanner
  artefact. It is loaded by code at `0x0783DC`, so it is a real descriptor read
  by a different helper; only its float decode is meaningless.

Not checked: `knock.md` Sign convention (`0x73600`), and the uses of `0xD2F40`,
`0xD2F54`, `0xD2F58` in Key constants.

### What this says

1. **The subsystem docs are older than the rule that the definition XMLs are
   ground truth, and it shows.** Every identity error above is contradicted by a
   name the definition file already had.
2. **"address = value" in a doc is checkable for free.** Seven of the 26
   contradictions are a doc quoting the stock ROM. No model is needed to catch
   those, only a script that reads each cited address in the current bin.
3. **The memory notes held up better** (14 of 21 clean, one significant error)
   than `boost-control.md` and `knock.md` (6 of the 9 graded sections disputed).
   `injector-rescale.md`, `rev-limit-patch.md`, `cruise-tables.md` and
   `pedal-throttle.md` came back with no contradiction.

### Limits

28 of 79 claims were declined by the API's safety filter and are unaudited,
including the FFB transient clamp, the knock-flag channel, cruise/non-cruise and
four of `transient-fuel.md`'s sections. 219 statements were not addressed. The
evidence pack follows direct literal references only. These rates are a floor.

---

## 99. `0x054852` ("task51_boost_wg_calc") reads no boost calibration and gates on vehicle speed; FLKC advance is positive — **2026-10-11**

**Status: `boost-control.md` and `knock.md` rewritten to match (Task 1 of
`docs/exploration/HANDOFF_2026-10-11.md`). Labels NOT changed.** Found while
decoding the two sections item 98 left "decode before rewriting". Rev 20.19c.

### `0x054852` is not shown to be boost control

Every boost calibration in the definition XML has exactly **one** literal-pool
reference in the image, and none is in `0x054852`:

```
0xC0BF8 Boost Control Disable (Fine Correction)  pool 0x013AB0
0xC0BFC Boost Control Disable (IAM)              pool 0x013AC4   (0xFFFF3234 IAM at 0x013AC0)
0xC0BD4 TD Activation Thresholds (Target Boost)  pool 0x013D18
0xC0D28 / 0xC0D60 / 0xC0D98  Turbo Dynamics P / I- / I+   descriptors 0x0AA91C / 0AA930 / 0AA944
0xC1340 Target Boost                             descriptor 0x0AA9FC
```

`0x054852`'s pool (`0x054AA0`–`0x054AFC`) holds instead `0xD670C`–`0xD6724`,
`0xD6185` and descriptors `0xAEFE4`/`0xAEFF0`/`0xAEFFC` — none with a
definition entry — plus RAM `0xFFFF65FC`, `0xFFFF6624`, `0xFFFF6640`,
`0xFFFF6644`, `0xFFFF65C0` (diag precondition, item 16) and `0xFFFF64F5`
(debounced closed pedal, item 76) — either set drives the output down at
`[0xD6714]` = 1.0 per call.

The "enable hysteresis" (`0x05488C`–`0x0548A6`) compares **`[0xFFFF65FC]`,
vehicle speed** (item 8), not load:

```
05488C mov.l @(0x054AC4),r6 ; fmov.s @r6,fr9   ; fr9 = [0xD6720] = 4.0
054890 fcmp/gt fr9,fr8                           ; T = speed > 4.0
054892 bt/s 0x05489C
054896 mov #1,r0 / 05489A mov.b r0,@(128,gbr)    ; speed <= 4.0 -> flag = 1
05489C ... [0xD6724] = 5.0 ; fcmp/gt ; bf          ; speed > 5.0 -> flag = 0
```

With the flag at 0 the output `[0xFFFF8B5C]` decays by `[0xD6710]` = 0.01 per
call to 0 (`0x05495E`, `float_max` `0xBE960`); with it set (and counter
`byte[gbr+124]` ≥ `byte[0xD6185]` = 8) the function does RPM lookups and lets
the output fall at most `[0xD670C]` = 0.005 per call. So set = active.

A function active only at ≤ 4 km/h, reading no boost calibration, is not
plausibly the wastegate loop. **What it is, is NOT established**; the
`task51_boost_*`/`task52_boost_*` names, the GBR base `0xFFFF8B50`
(`boost_gbr_base`) and the RAM names under it (`boost_enable_flag`,
`boost_wg_duty_final`, …) are all now unsupported. Not renamed.

### FLKC working sign is positive = advance

`knock.md` said "positive = retard". In `flkc_paths_FG` (`0x0463BA`) the
branch gated by Fine Correction Advance Delay (`0xD29EE`, `0x04648E`) **adds**
Fine Correction Advance Value (`0xD2F48`, +0.25) at `0x0464B2`, then clamps to
[`0xD2F4C` −15.0, `0xD2F44` +8.0] via `0xBE56C`. Advance is positive.

`0xD2F40` (100.0) is compared with `[0xFFFF8258]` at `0x04649C`–`0x0464A2`
and picks between two branches that **both** add the advance value — it is not
a retard gate. `0xD2F54`/`0xD2F58` (0.35) are stored to `[0xFFFF8290]`
(`0x046520`–`0x046532`), chosen by `byte[gbr+17]`; their consumer was not
checked, so "recovery rate" is withdrawn without replacement.

### Item 98's pipeline evidence, narrowed

The pointer list at `0x04AD6C`–`0x04ADA4` is confirmed (15 entries, including
`0x4438C`, `0x43D68`, `0x45BFE`, `0x463BA`). "Code around `0x45BFE` loads
`0xFFFF3234`" is loose: there is no such load in `0x045BFE`–`0x045D00`; the
nearby loads are at `0x045BA4`, `0x045BBC` (list entries `0x45B44`/`0x45BBC`)
and `0x045D50`.

### Not checked

What `0x054852` is; what reads `0xFFFF8B5C`; the code at `0x013AB0`–`0x013D18`
that really reads the boost-disable and TD constants; the `0x73600` commit
function; `0xD2F50`'s arithmetic; the consumer of `[0xFFFF8290]`.
---

## 100. Claim-audit retry: `0x3BB6C` is the speed limiter, not tip-in enrichment; five more doc sections wrong — **2026-10-11**

**Status: docs fixed (`transient-fuel.md`, `boost-control.md`,
`rev-limit-patch.md`, `CLAUDE.md`). `claim_audit.py` fixed. Labels NOT changed.**

The `claim_audit.py retry` run graded the 28 claims the API had declined
(report: `docs/exploration/claim_audit/report.md`). Doc-section disputes rose
from 6 to 15. The ones below were decoded by hand from rev 20.19c.

### `0x3BB6C` (`fuel_accel_enrich`) is the speed limiter

`transient-fuel.md` described `0x3BB6C` as tip-in enrichment with "gains" of
510 / 505 times a throttle delta, and offered those constants as levers for
the post-DFCO knock issue. From bytes:

```
03BB7A mov.l @(0x03BCE8),r2 ; fmov.s @r2,fr12   ; fr12 = [0xFFFF65FC] vehicle speed
03BB84 mov.l @(0x03BCF0),r2 ; fmov.s @r2,fr13   ; fr13 = [0xFFFF620C] manifold pressure
03BBAC mov.l @(0x03BD04),r2 ; fmov.s @r2,fr15   ; fr15 = [0xCC520] = 510
03BBB0 mov.l @(0x03BD08),r2 ; fmov.s @r2,fr14   ; fr14 = [0xCC528] = 505
03BBD4 fcmp/gt fr12,fr14                        ; T = 505 > speed   (active state)
03BC50 fcmp/gt fr12,fr15                        ; T = 510 > speed   (inactive state)
03BBE0 [0xCC52C] = 1260 ; 03BBE4 fcmp/gt fr13,fr8   ; 1260 > manifold pressure
03BC66 [0xCC530] = 10000 ; 03BC6A fcmp/gt fr8,fr9 ; bt -> stay inactive while 10000 > RPM
```

- The definition XML names `0xCC520` **Speed Limiting Enable (Fuel Cut)** and
  `0xCC528` **Speed Limiting Disable (Fuel Cut)** (scaling `x*.621`, so 510 and
  505 km/h display as 317 and 314 mph). Both are `VERIFIED-BOTH`. `0xCC51C` /
  `0xCC524` are the alternate pair, chosen when `0x22CF4` does not return 1.
- **No `fmul`, `fmac`, `fadd`, `fsub` or `fdiv` exists in `0x03BB6C`–`0x03BCCA`.**
  Nothing is multiplied by a gain.
- `0xCC52C` (1260) is compared with `[0xFFFF620C]`, manifold pressure (item 9),
  not RPM. `0xCC530` (10000) is compared with RPM, and activation needs
  RPM ≥ 10000, so the limiter cannot switch on by this path on this calibration.
- Each of the eight constants (`0xCC51C`–`0xCC530`, `0xCBC0B`, `0xCBC0C`) has
  exactly one literal reference in the image, all in this function's pool
  (`0x03BD04`–`0x03BD28`). The function's address is stored at `0x04A0B0`.

Consequence: the doc's three "levers" for the post-DFCO issue are not levers.

### `0x3735A` and `0x3740C` are not the tau table handlers

- `0x3735A` (16 instructions): `float_lag_filter` (`0xBEA40`) with input
  `[0xFFFF7A60]`, previous value `[0xFFFF7A54]`, `fr6` = `[0xFFFF7A58]`, `fr7` =
  the literal 0.004578 at `0x0373E8`; result stored to `0xFFFF7A54`. No table.
- `0x3740C`: adds `[0xFFFF7A54]` to `[0xFFFF3194]`; resets the sum to 0 when
  `byte[0xFFFFAF3B]` == 1, the previous copy `byte[0xFFFF7A74]` == 0 and
  `[0xFFFF8EAC]` ≥ `[0xCC2B0]` = 720.0. No table.
- "Tau Input A Rising Load Activation" (data `0xCD6E6`) is reached through
  descriptor `0xACB40`, whose only literal is at `0x030E08`, loaded at
  `0x030D40`. The record is 1-D, 16 points, uint16, scale 1/2048, axis
  `0xCC624` (Coolant Temperature). The doc's "3 load × 16 ECT" does not match.

### Smaller ones

- `boost-control.md` "Recently changed in 20.10" called `0xC0F58` and `0xC1150`
  "table headers". They are the definition addresses of Max / Initial Wastegate
  Duty, i.e. where the data starts.
- `rev-limit-patch.md` "The host function" labelled `0xFFFF620C` (loaded into
  `fr12` at `0x03B67E`–`0x03B680`) `airflow_maf_current`. It is manifold
  pressure (item 9).
- `CLAUDE.md` said the launch-control patch acts "when engine load is below
  ~8.05". `0F1000`–`0F1002` load `[0xFFFF65FC]`, vehicle speed, and `0x0F104C`
  holds 8.0515 (km/h = 5 mph). A leftover of the pre-item-8 label. Fixed.
- `knock.md` "Boost-control coupling" was disputed for quoting 0.2 and −1.0 for
  `0xC0BFC` / `0xC0BF8`. Already fixed with item 99's rewrite; no change.

### Upheld: `rev-limit-patch.md` "The injected code"

The blind reader called `0x0F1000`–`0x0F103C` unset data. It is code:
`0F1000: D00D -> mov.l @(0x0F1038),r0` (= `0xFFFF65FC`), ending
`0F1034: 402B -> jmp @r0`, with its pool at `0x0F1038`–`0x0F1057`. **The doc is
right and the dispute came from a tool defect:** `Rom.describe()` in
`claim_audit.py` labelled every address ≥ `0xA0000` "calibration data", so the
evidence pack presented the injected code as data. Fixed with an explicit
injected-code range; the claim has **not** been re-sent.

### Not checked

Whether rev-limit pair 2 is dead; what `0x1CF16`, `0x22CF4`, `0x297A0`,
`0x299BC` compute; whether anything else writes `[0xFFFF7CE0]`; the tail target
`0x3D2FC`; what `0xFFFF7A60` and `0xFFFF8EAC` hold; the function at `0x030Dxx`
that really applies the tau tables (it loads seven descriptors,
`0xACB40`–`0xACBB8`, at `0x030D32`–`0x030D5E`); the doc's three tau "load rows"; the one
remaining new dispute, in `ssm-read-patch.md` (claim `doc-ssm-read-patch-02`). The labels
`fuel_accel_enrich`, `tau_rising_handler` and `tau_falling_handler` are
candidates for the next rename pass.

## 101. Flashed revs carry 263-265 off-table bytes, not 178; the ECU checks its own checksum table; SSM handler entry is `0x09A3AC` — **2026-11-15**

**Status: `CLAUDE.md` and `docs/open-holes.md` (item 9) updated. Registry in
`docs/allocation.json`; proof is `scripts/rom_allocation.py --audit`. Labels NOT changed.**

Found while building Phase 0 of `docs/pipeline-plan.md`.

### Off-table changes: four groups besides the two patches

`CLAUDE.md` said stock -> 20.19b differs in 12,084 bytes, "all but 178 are tables".
Diffing every rev against stock, excluding every definition table/axis extent
(`scripts/defs.py`) and the checksum table, leaves **263 bytes (20.8-20.17a) or 265
(20.18 on)** in eight groups. All eight are now claimed in `docs/allocation.json`:

| range | what | was documented? |
|---|---|---|
| `0x09A3C2`-`0x09A473` | SSM read patch | yes |
| `0x03B6AE`-`0x03B6BD`, `0x03B79C`, `0x03B7A8`, `0x0F1000`-`0x0F1057` | launch patch (hook rewrite, two literals, body) | yes (`rev-limit-patch.md`) |
| `0x0357C8`-`0x0357CF` | two floats `+0.5`/`-0.5` -> `0.0`/`0.0` | **no** -- open-holes item 9 |
| `0x0C009E`-`0x0C009F` | 'Wastegate Duty Cycle Frequency'; defined, but its scaling `0.01` does not resolve in `defs.py`, so it has no extent | partly |
| `0x0D29C4`-`0x0D29C5` | knock window B length 0 -> 438 (from 20.18) | in `transient_knock_window_trace.txt:195` only; not in any definition XML |

### The checksum table, decoded from the ECU's own check

17 records of (start, end, stored) at `0x0FFB80`, terminator `0xFFFFFFFF` at
`0x0FFC4C`. Routine `0x01002A` (also `0x0101BA`, and the one ending `0x087EDA`):
sum the longs from start while the pointer < end (`010064`-`01006A`), add the stored
long (`01007A`), `cmp/eq` with `0x5AA5A55A` (`01007E`). Range-shape helper `0x010668`
requires start 4-aligned, start <= end, and end&3 == 3 or start == end. 12 records
used, 5 empty `(0, 0, 0x5AA5A55A)`. All 19 bins in `rom/` pass. What the ECU does
on a mismatch is NOT traced. `0x000000`-`0x001FFF` and `0x0FFAF8`-`0x0FFFFF` are
covered by no record. Tool: `scripts/rom_checksum.py`.

### SSM read handler entry

`ssm-read-patch.md` places the function at `0x09A3B0`; it begins at `0x09A3AC`
(`2F86 mov.l r8,@-r15` / `2F96 mov.l r9,@-r15`). A lint from `0x09A3B0` sees r8/r9
written without a push and an rts at stack depth 8.

### Launch hook: PC-relative loads in delay slots

The hook rewrite leaves `mov.l @(0x03B7A0),r2` at `0x03B6B2` and `mov.l
@(0x03B7A4),r2` at `0x03B6BC` in the delay slots of the two `jmp @r0`. Harmless
as built (r2 is reloaded at `0x0F1030` before use), and recorded as an accepted
warning in `docs/patch-specs/launch_control.json`. Open question for the patch:
the `fr15` offset also reaches the comparisons at `0x03B6DA`/`0x03B6EA`.

## 102. `0x0BE654` (`int32_div_sat`) is a signed 16.16 fixed-point divide, not a 32-bit unsigned divide — **2026-11-15**

**Status: label comment fixed in `ImportAE5L600L.java` (name kept). Found by the
emulator's self-test (`scripts/sh2e_emu.py --selftest`, oracle 4).**

The label said "32-bit unsigned divide with saturation ... saturates at +/-0x7FFFFFFF".
Executed on 1,013 operand pairs, `0x0BE654` returns `7 / 2 -> 229376` (`= 3.5 x 65536`),
and matches `trunc((a << 16) / b)` clamped to int32 on every case, with `b == 0`
giving `0x7FFFFFFF` or `0x80000000` by the sign of `a`, and `a == 0` giving 0. The
`div0s r5,r3` at `0x0BE688` makes it signed; the 16-bit pre-shift sits in the
`shal`/`rotcl` ladder ending at `0x0BE764`. It saturates at `-0x80000000`, not
`-0x7FFFFFFF`.

Any caller analysed as "integer divide" is off by a factor of 65536 unless its
inputs or output are rescaled. No doc or analysis file was found citing it
(`rg 0BE654 docs disassembly/analysis`); the name is left as is.

---

## 103. The overrun retard is HELD for the whole fuel cut, tier 4 is on the dwell ladder, and the lift-to-cut delay tables are found — **CORRECTS ITEMS 74 AND 79, 2026-11-21**

Full trace: `disassembly/analysis/overrun_cut_delay_and_retard_trace.txt` (77 instruction lines, verifier clean).

**Item 74 called the task37 retard "one-shot ... applies for exactly ONE call". Wrong.** The arm at
`0x041C22`-`0x041C3A` runs on every pass while `[0xFFFF7C78] > rpm` and the previous pass's tier byte
`[0xFFFF8034] == 4`, and each time reloads `[0xFFFF8033] = 1`. So `[0xFFFF8020]` is held at the `0xADE08` ECT
table value (-24.96 deg at 70 degC and above) for as long as tier 4 persists, then ramps out at +0.7 deg per call
(`0xD2C10`). Logs agree: Timing sits 15-25 deg low while IPW = 0 and recovers within 0.6 s of fuel resume.

**Item 79 said "Tier 4 is NOT on that ladder". Wrong.** `0x03AEB6`-`0x03AEBE` tests dwell `[0xFFFF7CAA]` >=
`[0xFFFF7C98]` first and branches to the tier-4 entry at `0x03AF4A`. It is the top rung. Item 79's second route
(dwell > 625 etc.) is real and additional.

**New: the lift-to-cut delay.** The function at `0x03AF88` picks an RPM band from `0xCC4EC`/`0xCC4F0`/`0xCC4F4`
(2250/3000/4500; stock 1800/2500/4500) and a gear from `[0xFFFF6810]`, then fetches a uint16 count through pointer
tables at `0x63B70`-`0x63BF0`. Counts at `0xCBCA0`-`0xCBCBF`, identical to stock, no XML definition:
gear 1 `44 44 6 13`, gear 2 `19 19 19 9`, gear 3 `25 25 13 6`, gear 4/5 `44 44 44 6`. Measured lift-to-cut times
in three logs match these row for row at about 8 ms per count. **Not walked:** the path from that count to the cut
flag; the identification rests on the measured match.

**Side effect:** the measured rows only line up if the 16.2 mph/1000 rpm gear is 4th. Log reviews before this date
that call it 3rd are off by one gear.


---

## 104. The final timing sum decoded; `0xFFFF803C` is a CAN-requested retard no definition covers — **NEW, 2026-11-25**

Full trace: `disassembly/analysis/timing_sum_and_can_retard_trace.txt` (203 instruction lines, verifier clean).
Reference bin 20.19e; every table and constant cited is byte-identical to stock.

**The sum.** With byte `[0xD2976] == 90` (stock and 19e) total timing is a straight sum at `0x03F618`-`0x03F674`
of sixteen RAM terms. Retard channels in it: `+[0xFFFF8028]` (the overrun retard of items 74/79/103),
`+[0xFFFF803C]` (new, below) and `-[0xFFFF8000]` (cold-engine retard, writer ~`0x0415B8`).

**`0xFFFF803C`, function `0x041E00`.** While byte `[0xFFFF5DD8] == 1` and float `[0xFFFF5E64] >= 1.0` it applies
descriptor `0xADE1C` indexed by `[0xFFFF5E64]` (0 / 1.96 / 3.92 / 5.88 / 7.84 / 25.1 / 100 ->
0 / -4.92 / -9.84 / -15.12 / -20.04 / 0 / 0 deg), then recovers at +1.05 deg per call above 800 rpm (`0xADE30`).
A continuous request is cut off after 125 calls (`[0xD29CC]`). `0xADE1C` is the "-20.04 table" item 74 left
unattributed.

**Its input is a CAN byte.** `[0xFFFF5E64]` = byte 1 of received frame `0x421` x 100/255 (unpack `0x016928`-`0x016940`,
message table `0x063690`, record `0x063730`). The same value also feeds a torque map at `0x03C82E` (`0xAD7C4`).

**`0xFFFF8000` is zero warm.** Every ECT-axis table its writer reads is 0 at 70 degC and above; `0xAE46C` holds
up to 20.04 deg at 20-50 degC. It is a cold-running retard, relevant to warm-up driveability only.

**Why this was traced:** post-shift timing stabs in the logs (REVIEW_LOG 2026-11-24, tip-in pass). The overrun
retard is excluded by observation (no retard during the short shift cut, so nothing to ramp out). `0xFFFF803C`
fits the shape (stab size follows a small request; recovery is fast). **NOT established:** that frame `0x421` is
present on this car, which module sends it, or that the channel is what fires. Settle by logging floats
`0xFFFF803C`, `0xFFFF8028` and `0xFFFF5E64` through a shift.

---

## 105. The coverage figures were wrong in both halves, `[TRACED]` means "mentioned", and there is now a function census — **NEW, 2026-11-27**

Tool: `scripts/mapping/function_census.py` -> `disassembly/maps/function_census.json`. Reference bin 20.19c.

**The denominator.** CLAUDE.md and `analysis-plan.md` quote "code 444,928 bytes (42.4%)" from
`rom_region_map.txt`, a 256-byte-block classifier. Following control flow from the two vector tables
(`0x0` and the live one at `0x0FFC50`), through every `bsr`, every `jsr`/`jmp` whose register is a
PC-relative literal (16-bit `mov.w` literals included: `000662: mov.w @(0x00071C),r3 / jsr @r3`), the
indexed dispatch tables, and pointer-held entries, reaches **286,155 instructions = 572,310 bytes** in
**5,151 functions**. The classifier files FPU-dense code and literal pools under `float_data`. Cross-checks:
zero reached instructions overlap a PC-relative literal word; the walk reaches 2,694 of the 2,699 function
entries in the Ghidra export; `0x40`-`0xC0000` accounts as 572 KB code, 105 KB literal pools, 55 KB erased,
58 KB other data (22.8 KB of it the descriptor records, 8.2 KB the pointer tables at `0x0640B2`).

**The numerator.** "18,099 instruction addresses traced" counted every line in `disassembly/analysis/*.txt`
shaped like an instruction. **2,527 of them are literal-pool words** that the `*_raw.txt` files print in
instruction format (`04836A`-`0484FE` in `fuel_pump_raw.txt` is a 203-word pool). The verifier passes them
because it decodes the same bytes the same way on both sides. Instructions actually traced: **15,798**.

**So: 5.5% of code is traced, not 8.1%.** 293 functions are at least 90% covered, 61 partly, **4,797 have
never had one instruction committed.** Only 578 of the 5,151 carry any label.

**`[TRACED]` does not mean the body was decoded.** `label_provenance.py` stamps `[TRACED]` when the
address string occurs anywhere in the analysis corpus, so a call-site mention qualifies. Of 489 function
labels tagged `[TRACED]`, **336 have zero body instructions in any verified file**; 127 are at least 90%
covered. The thirteen most-called helpers in the ROM (`0x0BE9A0` 487 callers, `0x0BE554` 402, `0x0BE53C`
271, `0x0BE830` 263, `0x00317C`/`0x003190` 234 each ...) are all tagged `[TRACED]` with no body on file.
Item 102 (`0x0BE654`) was one of these.

**Also found by the census**

* 170 functions (3,664 instructions) have **no static reference at all** - no literal, no `bsr`, no table
  slot (`0x008170`, the flag readers at `0x029878`-`0x029AE0`). Tagged `orphan`; dead unless an address is
  computed.
* 387 functions are entered only by a plain `bra` tail call (`034F24: bra 0x0355B8`, the open-holes #9
  routine). Any walk that names functions from `jsr`/`bsr` targets alone merges them into a neighbour.
* Two indexed pointer tables nobody has looked at: `0x06423C` (1,696 code pointers) and `0x064F7C` (848),
  dispatched from `0x05F738`/`0x05F78E` and from `0x09A690`/`0x09A69A` inside the SSM handler region.
* 419 indirect call sites remain unresolved (register not a literal). Their targets are reached only if
  something else names them.

**Limits.** Function extents are the address-order partition between entries; shared tails go to the lower
entry. `ptr` (95) and `orphan` (170) entries are heuristic and counted separately. `interrupt_vectors.txt`
still prints a table at VBR=0 that item 3 retired; it is stale, not re-examined here.

---

## 106. Four tools were wrong: the emulator rounds the wrong way, the census mis-resolved calls, and 48 table records are not the type their byte says — **CORRECTS ITEM 105 AND `desc_types.py`, 2026-11-27**

Found by the batch-1 function traces (item 107), each re-checked from bytes before the tool was changed.

**1. `sh2e_emu.py` rounded to nearest; the chip rounds toward zero.** Reset loads FPSCR = `0x00040001`
(`00FA42: D2A1 mov.l` / `00FA44: 426A lds r2,fpscr`; RM = 01, DN = 1) and the ROM's own FPU self-test at
`0x058696` compares x+x, x·2x+1 (`fmac`), x·2x (`fmul`) and (2x·x)/x on x = `0x414CCCCC` with stored answers
`0x41CCCCCC`, `0x43A45708`, `0x43A3D708` (= `0x43A45708` - 1.0), `0x41CCCCCA`. Computed exactly and truncated
those are what you get; rounded to nearest the last three come out `0x43A45709`, `0x43A3D709`, `0x41CCCCCC`
and the test loads its failure marker `0xAAAAAAAA` into r14 (`0586C4`, `0586D0`, `0586DE`). The emulator stored
the right FPSCR and never consulted it. **Fixed:** fadd/fsub/fmul/fdiv/fmac/float are computed exactly
(`fractions.Fraction`) and truncated to float32; overflow gives FLT_MAX. The self-test is now oracle 5 of
`--selftest` (passes; the old emulator fails it). Effect: the last bit of inexact float results, and now and
then the integer an `ftrc` produces. Six of the eight batch-1 emulation scripts asserted round-to-nearest bit
patterns and were repaired (item 107); no function contract changed. Fused-vs-unfused `fmac` is still not
settled (the self-test passes either way).

**What the self-test does NOT settle.** It checks its arithmetic while FPSCR still holds the reset value,
then itself writes FPSCR = `0x00000000` (`05873E: 426A lds r2,fpscr`) and returns without restoring it. Those
are the only two constant FPSCR loads in reached code (the other five pop a saved context). It is called
from the init routine `0x047C40` (task `0x00DF14`) through `0x07EF4A`. If the SH-2E honoured RM = 00 as
round-to-nearest, that task would round to nearest after init. As far as this project knows the SH-2E FPU
implements round-to-zero only, but no copy of the SH7058 manual's FPSCR table is in the repo to cite —
**settle it from the manual.** Until then the emulator models what the ROM demonstrably expects.

**2. `function_census.resolve_reg` named the wrong callee at branch joins.** It walked backwards in address
order. `0451CE: 420B jsr @r2` is reached by `04519E: bt 0x0451C8` with r2 = `0x0BE554` (loaded at `04519C`);
the backward walk finds `0451B8` (r2 = `0x0BE53C`) on the fall-through path. Seven sites were wrong this way
(`0x040E58`, `0x0451CE`, `0x0466F0`, `0x055484`, `0x067D94`, `0x087012`, `0x092DF8`), four of them "resolved" to
a RAM address or a pool word. **Fixed:** `reg_states()` propagates register values forward over the real
control-flow graph, delay slots included, keeping up to four constants per register at a join (r4 =
`0x0AC388` or `0x0AC394` before the call at `02FBD8`). It agrees with the old walk at every other site, never
fails where the old walk succeeded, and resolves 146 more: unresolved indirect sites 419 -> 273.
`fn_dump.py` uses it for every `jsr`/`jmp` and GBR annotation.

**3. The census walker dropped code that a branch enters through a delay slot.** A delay-slot address was
marked visited, so a later branch to it stopped the walk (`0x058686`, the tail of the FPU self-test's register
fill: seven live instructions printed as pool longs). Fixed: only addresses walked in sequence stop a walk.

**4. Twelve pointer/orphan seeds were data.** New rejection tests, each a property of the bytes: an
instruction that occurs nowhere in the 116,872 vector-rooted instructions and that data produces readily
(`trapa`, `sleep`, `mac.l`, `mac.w`); a post-increment load into its own address register (`mov.l @r6+,r6`,
undefined); a call whose target the CFG resolves to a constant that is not code (`0x011954`: `bra 0x0124C8`
with `mov #-46,r1` in the slot, then `jsr @r1`, a call to `0xFFFFFFD2`). The twelve are listed in
`function_census.json` under `rejected_seeds`. One known false positive survives (`0x0A9F5C`, 22 instructions in
a byte table) because none of the tests fires on it.

**New census: 5,146 functions, 286,163 instructions = 572,326 bytes** (item 105 said 5,151 / 572,310).
After batch 1: 24,930 instructions traced = **8.7%**; 541 functions at least 90% traced, 4,462 untouched.

**5. 48 table records are not the cell type their typecode byte says.** `0x0BE830`/`0x0BE8E4` dispatch on
the byte. The fixed-type wrappers never read it — the cell type is set by WHICH wrapper is called:
`0BE874 .. 0BE87E: B14F bsr 0x0BEB20` (uint8), `0BE8AC .. 0BE8B6: B159 bsr 0x0BEB6C` (uint16), `0x0BE88C`/
`0x0BE8C4` (same, with an INT32 axis and an integer input), `0x0BE928`/`0x0BE944` (2-D), and `0x0BE4FA`
(a step lookup: float thresholds, uint8 values, no interpolation). 48 records reach one of them with a byte
that says otherwise, almost all `0x00`. Read at face value they are float32: `08D3F2: D466` r4 = `0x0AB2A4`,
`08D3F4: D266` r2 = `0x0BE874`, `08D3F6: 420B jsr @r2`; record `0x0AB2A4` = count 4, data `0x0C5824`, and the
next record's axis starts at `0x0C5828` — four BYTES of data. `desc_types.read_table(0x0AB2A4)` returned
[-5.3e31, 700, 1000, 3]; it is uint8 [244, 39, 31, 23] on a -20..20 axis. **Fixed:**
`scripts/mapping/fixed_type_records.py` derives the list from every call site of the seven wrappers (three
records reach one through a GBR slot or a stack slot; those are listed with their bytes and re-checked each
run) and writes `disassembly/maps/fixed_type_records.json`; `desc_types.typecode()`, `scaling()` and
`read_table()` consult it, and `typecode_byte()` keeps the raw byte. So **the float32 count is overstated by
at least 48** (CLAUDE.md "float32 326"); `descriptor_map.txt` and its derivatives are stale on those rows
until regenerated. `coverage_map.py` now sizes these records by the wrapper too (it already knew the six
wrappers ignore the byte, but still used it for the extent): four definition-named tables moved to
VERIFIED-BOTH (363 -> 367) and ~1,100 over-claimed data bytes were released (unclaimed 79.4% -> 79.7%). The two independent traces that found this (helpers_interp: 46 records; helpers_arith:
the 2 step-lookup records) agree with the generated list exactly.

**Also:** `find_writers.py` misses stores whose base register is reloaded from a stack slot that holds a
literal (`0x042438`, `0x042482`, `0x041F9C` for `0xFFFF8080`); a writer list from it is a lower bound. Not fixed.

---

## 107. Function programme batch 1: the runtime library, the RTOS core, the diagnostic tables, open-holes #9 and `0x042506` decoded — **CORRECTS ITEM 84, 2026-11-27**

Eight clusters, each traced blind from bytes (listing printed by `fn_dump.py`), attacked by an independent
reviewer with its own emulation, then settled by a third decode; four were settled twice because of a
workflow re-run, and the second pass found more each time. Files in `disassembly/analysis/` (all verifier
clean; emulation scripts in `scripts/trace/emu_<cluster>.py`, all exit 0):

| cluster | file | instruction lines | functions with a contract |
|---|---|---|---|
| saturating / clamp / divide / convert helpers | `helpers_arith_trace.txt` | 662 | 13 |
| table wrappers, SR mask, lag filters | `helpers_wrap_trace.txt` | 699 | 22 |
| interpolation and axis search | `helpers_interp_trace.txt` | 625 | 15 |
| guarded RAM records `0x0BDB30`.. | `helpers_desc_read_trace.txt` | 998 | 19 |
| open-holes #9, `0xFFFF7904` controller | `hole9_afl_trace.txt` | 2,641 | 22 |
| RTOS / interrupt primitives | `rtos_core_trace.txt` | 2,161 | 9 |
| diagnostic getter/setter tables | `stub_tables_trace.txt` | 2,558 | 40 |
| `0x042506` | `fn_042506_trace.txt` | 1,158 | 14 |

Evidence class: bytes + emulation. The emulation ran on the round-to-nearest emulator (item 106); no
contract below depends on the last bit of a float, and the scripts were re-run on the fixed emulator.
The tracers made 398 claims; reviewers confirmed 359, refuted 7, called 32 imprecise and reported 57
omissions; the settled files carry 236 (merged, corrected, narrowed). 125 contradictions with existing
labels and docs were verified from bytes; the ones that matter are below, the full lists are in each file.

### The helper library (`0x0BDA70`-`0x0BEDB7`)

Every one of these had a `[TRACED]` label and no body on file (item 105). What the bytes say, where it
differs from the label:

* `0x0BE800` is a **hysteresis comparator returning an integer state**: 1 when not(fr5 > fr4), 0 when
  (fr5 - fr6) > fr4, else the caller's r4 unchanged (`0BE800: F545 fcmp/gt fr4,fr5` ... `0BE816: 6543`).
  The label `float_clamp_with_step` swapped two cases and returned a float. It is the gate behind the knock
  fine-correction RPM enable (>= 1600 on, < 1500 off).
* `0x0BE588` / `0x0BE598` are **raw-to-float conversions** fr0 = fr5 + fr4·raw (one `fmac`), not
  interpolation; `0x0BE5A8` / `0x0BE5D8` are the inverse **packers** trunc((x - fr6)/fr5 + 0.5) clamped to
  255 / 65535 (`0x0BE5A8` clamps to 255, not 65535 as items in this file said).
* `0x0BE56C`: **fr5 is the LOW bound, fr6 the HIGH** (the label had them reversed).
* `0x0BE608` returns 1 when x is **outside** the window (older text had the sense inverted).
* `0x0BE654` (item 102) has a guard hole: an integer quotient of exactly -32768 with a remainder returns a
  positive wrapped value (-98305/3 -> `0x7FFFAAAB`).
* `0x0BEA6C` is an integer lag filter whose factor is **(1 - r6/256)**: `0BEA6C: C709 mova` reads
  `0x3B800000` = 2^-8. The 1/65536 reading in `maf_scaling_raw.txt`, `maf_scaling_analysis.txt` and
  `adc_pipeline_trace.txt` is wrong by 256x, and so are the settle times derived from it.
* `0x0BEAB8` is a busy-wait (r0 never written); `0x0BE980`/`0x0BE990` return a check residue (0 when the
  value:~value pair is consistent), not the value; `0x0BE9C0` shifts 16 and saturates (label: 14).
* **Axis search is a linear scan down from the top and clamps at both ends** — no extrapolation, no binary
  search (`0x0BECA8`, `0x0BECDC`); a duplicated breakpoint is a step. `0x0BED98` is two float searches, no
  type logic. The 2-D cell is `data[i8·count4 + i4]`: in definition terms (X = the +4 axis) row-major.
* `0x0BDB30`-`0x0BDD9B` are **guarded RAM records**, not descriptor reads or peripheral I/O: a float or long
  plus two check words ~(hi16 + lo16). `0x0BDBCC` is the float WRITER (refuses NaN silently), `0x0BDCB6`
  the VALIDATOR (r0 = 0 means VALID — `cl_ol_analysis.txt:146` has the sense inverted), `0x0BDB92` /
  `0x0BDC6A` the long pair. Every `desc_read_*` and `peripheral_io_*` label on them was wrong.
  About 132 such records exist; their writers show up only as calls to `0x0BDBCC` / `0x0BDB92`.

### RTOS and interrupts — **item 84's "event queue" is a fatal-trap log**

* `0x00317C` **raises** the SR interrupt-mask field to r4 (an SR image: `0x10`/`0x90`/`0xB0`/`0xE0`, not a
  level 0-15) only when r4 is higher, and returns SR & `0xF0`; 404 call sites. `0x003190` loads SR from r4
  and, when the mask comes back to 0 and a switch is due, tail-jumps into the deferred task switch
  `0x003664`. They are critical-section brackets, not data accessors (every "A/D channel select",
  "injector gate" and "IPL 16" reading of them is wrong).
* `0x00E6E4` sets or clears bits of a 16-bit on-chip register word (136 sites). No event, no queue.
* **`0x00E774` never returns.** It masks interrupts, logs {code `0x4000`, vector number} through
  `0x010800` into the five-record table at `0xFFFF2060`, and jumps to `0x00FBA4`, which masks all
  interrupts, zeroes a register pair and stops: `00FBB6: AFFE bra 0x00FBB6`. Item 84 read the table as
  a coalescing scheduler event queue; the "event ids" are trap vector numbers and nothing drains it.
  Vectors 80, 172, 176 and 204 — `isr_map.txt` "RTOS SCHEDULER TICK", "ADC service" — are such traps.
* `0xFFFF12B8` and `0xFFFF1230` are on-chip RAM (the ready map and the queued-id array), not the SCI/MTU
  registers their labels name; `0x0035FC` is the task dispatcher, not "injection channel timer setup".

### The diagnostic tables `0x06423C` / `0x064F7C` (item 105's "1,696 pointers")

Two adjacent 848-entry tables: the GETTERS and SETTERS of the read/write-by-index services `0xA8` / `0xB8`,
dispatched from five sites (census missed `0x09A466`). 224 distinct stubs; 486 getter slots return the
constant `0xFF`, 816 setter slots are the null setter `0x05E76A`; one index (`0x060`) is writable through
service `0xB8`. `diag_dispatch_table_analysis.txt`'s "597 monitors x three pointers" is wrong.
Two consequences for log reading, both from the getters:
* logged **Throttle** (id `0x015`) is **1.25 x f32[`0xFFFF62D4`]**: the getter divides by 80/255
  (`05D3EC: C775 mova` -> `0x3EA0A0A0`), the logger's rpn assumes 100/255;
* logged **ECT** (id `0x008`) is f32[`0xFFFF4144`] (getter `0x05D204`), **not** `0xFFFF6350`. Whether the two
  are stages of one quantity is not established.

### The live SSM patch: the tagged read is unbounded

In the patched `0x09A3AC`, an FF / F2 / F4 item reads 1 / 2 / 4 bytes at `0xFFFF0000 | b1 b2` for ANY b1, b2
(on-chip registers included) and stores them from `0xFFFFB3F4` through a cursor nothing compares
(`09A418: DA33` r10 = `0xFFFFB3F4`; `09A44C`-`09A456` store and increment, no bound). The request-length rule
admits 84 items, so 23+ F4 items (or 45+ F2) overwrite `0xFFFFB44C` (the `0xB8` reply length), then the
mode byte `0xFFFFB450` and the transport ring header at `0xFFFFB454`. Stock stored one byte per item,
indexed, and could not pass `0xFFFFB447`. **The logcfg in use requests FF items only (one byte each, 84 at
most), so it cannot reach the overrun.** Do not log through F2/F4 tags with more than 22 four-byte or 44
two-byte items in one request. `docs/ssm-read-patch.md`'s example "`0xF465FC` load" names vehicle speed
(item 9).

### Open-holes #9: the zeroed clamp completes a disable the definition only half-does

`0x0357C8`/`0x0357CC` bound the output `0xFFFF7904` of a windowed PI controller (`0x0355B8`), added with
weight +1 into the 1.0-centred factor at `0xFFFF77BC` (clamped 0.75..1.25). Its twin pair `0x035FFC` /
`0x036000` — the definition's "AF 3 Correction Limits", min and max swapped in `disassembly.txt` — bounds
only the controller's stored centre `0xFFFF318C` (a guarded record, not `evap_pressure_baseline`). With only
the defined pair zeroed the controller still writes a non-zero `0xFFFF7904`; with both zeroed, as in every
flashed rev, the term is pinned at 0 apart from init/reload copies. In stock it stays within about
-0.13..+0.09. **Not established:** that it is the rear-O2 (AF #3) trim (only the definition name says so),
what `0xFFFF77BC` multiplies, or which sensor `0xFFFF43FC` is (u16 [`0xFFFF4050`] x 5/65536, from peripheral
`0xFFFFF834`).

### `0x042506`: a gear-indexed, non-positive timing term

It writes `0xFFFF805C`, summed into total timing at `03F656`; every value it can write is zero or negative
(down to about -30.7 here, for at most 24 consecutive calls on the product path). Selected by gear
(`0xFFFF6810` is the **gear estimate** 1..5, 6 = none, written by `0x023EB8` from the "Gear Determination
Thresholds" — not "ol_condition_selector"), the rpm side of 3000 and a 0..3 step counter. Its 12 tables and
18 step arrays have no definition and are identical stock -> tune; what changed is the gear thresholds.
`0xFFFF65C5` ("engine_running_flag") is a calibration option, always 1 in all 20 bins.

### Tooling corrections found on the way

Item 106. Plus: `find_writers.py` misses stack-slot-based stores (lower bound); 30 census entries are
fall-through targets of the code before them (one function split in two); `rom_region_map.txt` calls the
helper library and most of `0x042100`-`0x042A00` data.

### Labels

`scripts/mapping/sync_decoded_labels.py` applies `disassembly/maps/decoded_labels.json`: one label per
decoded function (and the RAM cells above), placed last in `ImportAE5L600L.java` so it is primary; every
contradicted name is removed and listed in `RetireStaleLabels.java`. Names the bytes do not contradict
(`uint8_add_sat`, `table_lookup_1D`, `interp_1d_*` ...) are kept; only their comments change.
**Run `RetireStaleLabels.java` before re-importing.**

---

## 108. Function programme batch 2: the launch patch closed, open-holes #9 traced to the closed-loop lambda target, five fuel/timing functions and 1,278 small functions decoded — **CORRECTS the labels at `0x0340A0`, `0xFFFF77C8`, `0xFFFF653C`, `0xFFFF7FBC`, `0xFFFF63B0`, 2026-11-27**

Nine clusters, same method as item 107 (blind trace from `fn_dump.py` → independent reviewer with its own
emulation → settle; the launch patch and hole #9 also got a fourth, independent audit). Files in
`disassembly/analysis/`, all verifier clean; emulation in `scripts/trace/emu_<cluster>.py`, all exit 0
(about 300,000 assertions between them):

| cluster | file | instruction lines | contracts |
|---|---|---|---|
| launch patch `0x0F1000` and its host `0x03B668`/`0x03B6B2` | `launch_closure_trace.txt` | 704 | 4 |
| hole #9: what `0xFFFF77BC`/`0xFFFF77C8` are | `hole9_identity_trace.txt` | 1,925 | 4 (+ O2 chain) |
| `0x0382C2` (state block `0xFFFF7AF4`) | `fn_0382C2_trace.txt` | 825 | 8 |
| `0x038E64` (state block `0xFFFF7B7C`) | `fn_038E64_trace.txt` | 866 | 10 |
| `0x032204` (the value behind logged AFC) | `fn_032204_trace.txt` | 903 | 4 |
| `0x0410D4` / `0x0415B8` (timing terms `0xFFFF7FBC` / `0xFFFF8000`) | `timing_0410D4_0415B8_trace.txt` | 1,288 | 5 |
| `0x03AF88` / `0x03AB94` (overrun count ladder, resume threshold) | `fns_03AF88_03AB94_trace.txt` | 737 | 3 |
| small-function shape classes 0–29 (983 functions) | `stub_shapes_a_trace.txt` | 219 | 34 |
| small-function shape classes 30–126 (295 functions) | `stub_shapes_b_trace.txt` | 787 | 102 |

The tracers made 407 claims; reviewers confirmed 369, refuted 1, called 37 imprecise and reported 49
omissions. 71 contradictions with existing labels and docs were verified from bytes. Every member of the
127 small-function classes was re-decoded, shape-matched and emulated from its own bytes (1,273 proved, 5
are data). Code listed in verified files: **24,930 → 32,111 instructions (8.7% → 11.2%)**; functions ≥90%
listed 541 → 719. **But see the last tooling bullet: only 22,698 (7.9%) is analysed** — the rest of
those figures, before and after, is raw listing dumps.

### Hole #9: the zeroed trim feeds the closed-loop lambda target (identity, sign, and when it applies)

`0x033460` (was `fuel_aggregator_tail`) writes `0xFFFF77BC` = clamp(clamp(S, 0.85, [7BDC]), 0.75, 1.25),
where S = 1.0 + the definition tables "CL Fueling Target Compensation A/B (Load)" and "... Imm. Cruise /
Non-Cruise (ECT)" (both scaled so they add AFR points / 14.7) + `[0xFFFF7904]` with weight +1 + other
addends. **So `0xFFFF77BC` is a closed-loop target in lambda units**, and `0xFFFF77C8` (was `afc_output`)
is what every other routine reads of it. Evidence: bytes + definitions (two definition-named tables feed
the sum with signs matching their scalings); emulated.

* **Sign:** positive `0xFFFF7904` raises the target lambda (leaner, by the definitions' AFR convention).
* **But** `0xFFFF77C8` follows that sum only on the COPY/COPY2/STEP exits. With byte `[0xFFFF8E7E]` == 1
  and byte `[0xFFFF9720]` == 0 the exit is always SPECIAL (`0x039E6E` clears `[0xFFFF7BEC]` on every
  call because `[0x0CC488]` = 0.0, so COPY2 never follows), where `[77C8]` is 1.0 — or **1.20 (17.64 AFR)
  at standstill** with byte `[0xFFFF85D7]` == 1 and `[0xFFFF65FC]` < 4.0 — whatever the trim or the CL
  target tables say.
* In this calibration the target never exceeds 1.05 (15.435 AFR) once `[7BDC]` is stored; every edit to
  the CL Fueling Target Compensation A/B tables can only enrich it. 20.19c differs from stock in 12 cells
  of those tables, all 0.0005–0.005 richer.
* The "hand-over capture" (`[77CC]`, `[7814]`/`[7818]`) is unreachable from any in-range state.
* **The O2 chain, from definition axes:** `0xFFFF40E0` front O2 current (mA) → `0x058902` → `0xFFFF8DE4`
  front O2 lambda ("Front Oxygen Sensor Scaling") → `0x021A3C` → `0xFFFF653C` atmospheric-compensated
  front-O2 lambda (was `o2_sensor_voltage`; "Front Oxygen Sensor Compensation (Atm. Pressure)", x =
  `0xFFFF6898` atmospheric pressure) → `0xFFFF6540` its lag (k = 0.5).
* **`0x0340A0` is not an "AFC PI output"** (label, `cl_ol_master_analysis.txt:595/:839`,
  `fueling_pipeline_analysis.txt:227-262`): `0xACEA0`/`0xACEC8` are looked up at `[0xFFFF6350]` (ECT axis)
  and `0xACEB4`/`0xACEDC` at `[0xFFFF68DC]` — not load and RPM (`0340EA`/`034118`: `F4FC fmov fr15,fr4`,
  fr15 = `[6350]` from `0340BA`; `0340F6`/`034122`: `F4DC fmov fr13,fr4`, fr13 = `[68DC]` from `0340C2`).
  There is no error input and no integrator. It computes the SPECIAL-exit term `[0xFFFF7810]` = (1-a)·B +
  a·A, a = `[0xFFFF780C]`, a 0..1 ramp; `[7810]` is 0.0 or 0.2000 in 20.19c and stock.

**Not established:** whether `[77C8]` reaches the injector pulse (`0x032204` takes 1/`[77C8]` into a
41-term model; next: `0x032B10`), and when `[8E7E]`/`[9720]` take the values that select SPECIAL (writers
`0x05A498`, `0x028210`). **Before re-enabling the trim, settle that**: if `[8E7E]` is usually 1 in closed
loop, the trim does nothing to the target other routines read.

### The launch patch: settled as documented, plus three things the audit found

The patch behaves as `docs/rev-limit-patch.md` says (below K = 8.0515 km/h the limiter compares
rpm + 2700: cut 4000, resume 3980; `0x0CC508`/`0x0CC50C` dead; the offset also reaches the second stage
`0x0CC510`/`0x0CC514` whenever the selector `0x03B6F4`..`0x03B714` picks `0xFFFF7CBA`). New:

1. **The whole latch freezes while byte `[0xFFFF8EDC]` != 0.** `0x03B668` runs only on passes of
   `0x04AA58` where that byte is 0 (`04AA62: 8901 bt` / `04AA64: A1FD bra 0x04AE62`); the same byte gates
   the reset caller `0x049BA4`. A cut latched at that moment holds until the byte returns to 0. Writers
   `0x05CB50`/`0x05CBE6` not decoded.
2. **Gate 8's launch oracle hard-coded 0.0 where the patch reads `[0x0F1048]`** (`0F102A: C707 mova`).
   0.0 in every live bin, so no live result changes; fixed in `scripts/patch_emulate.py` (live pass, 432
   points).
3. An active latch `0xFFFF7CB8` forces the channel-suppress word `0xFFFF7D80` = 0xFFFF (`0x03D2FC`) and
   clears bit 5 of `0xFFFF6A29` through `0x03B76E` → `0x026CF4`. Whether the suppressed channels are
   injectors or coils is not established.

Also: `pr` at patch entry is `0x03B6A8` (left by `jsr 0x0BE608` at `03B6A4`), not the caller's return
address as the old listing said — harmless, never read. The tune's `0x0CC4EC`/`0x0CC4F0` edits do not feed
this decision.

### Five fuel/timing functions

* **`0x0382C2` → `0xFFFF7AF4` is never non-zero on any shipped calibration.** Two clamped accumulators
  with anti-windup; all 16 of its tables are flat 0.0, and its only enable writer (`0x03817C`, `0381BC`..)
  always writes 0 (empty window, `K_C7A` = `K_C7C` = 0). `0xFFFF7B38` is not a "WOT active flag".
  `fueling_pipeline_analysis.txt:711-782` is wrong on four operand-level points (latch semantics, an
  inverted compare at `038342`, the selector at `038414`, min vs max at `03847A`).
* **`0x038E64` → `0xFFFF7B8C`** is an edge-seeded hold-and-decay term, not a recursive filter, and its
  reachable maximum is +0.046875 — see item 109. `0x038E30` (was `ltft_learning_algorithm`) is 24
  instructions that force flag bits and reset the block; `0x0CC3C4` = 3600.0 is a main-path gate, not an
  LTFT threshold.
* **`0x032204` → `0xFFFF76D4`, the value behind the logged AFC byte** (getter `0x05D2C0` ≈ 128·x): an
  accumulator clamped to [`[0xFFFF7714]`, `[0xFFFF7710]`] then [0.5, 1.5], reset to 1.0. It reads
  1/`[0xFFFF653C]` and 1/`[0xFFFF77C8]`. Whether it moves depends on coefficients written by `0x0320AC`
  (not decoded). `0x031C9C` (was `fuel_percyl_array_init`) zeroes 42/42/41-float state arrays — none
  indexed by cylinder. `0x04438C` (FBKC) runs with GBR = `0xFFFF81F0`, so its five gate bytes are
  `0xFFFF824A`/`8234`/`8235`/`824B`/`824C`, not `0xFFFF7494`/`7495` (`fbkc_path_trace.txt:18,31-33`).
* **`0x0410D4` / `0x0415B8`.** `0xFFFF7FBC` (was `timing_final_advance`) is a clamped integrator
  (0..`[0xFFFF7FC0]`) that `0x03F368` **subtracts** at every read (`03F8AC`, `03F8C8`: `fsub` of `sp+8`),
  so +1.0 lowers each timing output by 1.0. It is written only by `0x0410D4` and zeroed by `0x040970`.
  `0xFFFF8000` is a ramped, floored term from `0x0415B8`, subtracted only on `0x03F368`'s two sum paths.
  The only 20.19c change reaching these functions is `0x0D29C4` = 438 (stock 0), which enables the
  `[0xFFFF7FDC]` flag that blocks the integrator's increments. Whether `[7FBC]` can be non-zero on the
  car depends on `0x040AF6` (not decoded); "knock" is not established for either term.
* **`0x03AF88` / `0x03AB94`.** `0x03AF88` builds the four u16 rungs of the overrun count ladder
  (`0xFFFF7C92`..`98`) that `0x03AE6C` compares; `0x0CC4EC`/`F0`/`F4` are the rpm band edges choosing which
  row of counts loads — no band disables anything. Rung 3 always equals rung 4, so tier 3 is unreachable.
  The base counts are the definition's "Overrun Fuel Cut Delay" (`0x0CBCA0`..); rungs 2-4 come from
  undefined words `0x0CBCF2`..`0x0CBD91`. `0x03AB94` writes the resume threshold `0xFFFF7C78` = table
  `0x0AD40C`(ECT) + `[0xFFFF895C]` + adders 0..3000 rpm. `0x037546`'s claimed writers of this block are
  pool-long halves (`find_writers.py` false positives).

### Small functions: 1,278 in 127 shapes — mostly plumbing, and many labels on them were wrong

Accessors, setters, thunks, flag tests, float→byte scalings, 118 interrupt entry stubs and 64 interrupt
acknowledge handlers that each pass their own vector number to `0x00E774` — which batch 1 decoded as
`fatal_trap_log_and_halt`, so those 64 are **unexpected-interrupt traps**: acknowledge, log, halt until the
watchdog (the batch-2 traces stubbed `0x00E774`; the cross-check is this integration's). None reads a
calibration lever.
Labels on stubs whose bytes do not contain the described logic (retired): `0x000D78` (a busy-wait, not
`isr_int_acknowledge`), `0x05D1CA` (returns ROM constant `[0x064238]` = 0), `0x022CF4`
(`check_engine_running` — it tests the calibration option `0xFFFF65C5`, item 107). Still standing but wrong,
in names this batch did not replace: `0x004CCA`/`0x009106` are empty functions (`rts; nop`) — the bodies
the labels describe are at `0x004CCE`/`0x00910A`; `0x058524` reads unindexed `0xFFFFAD44`; `0x0297B0`
touches no float; `0x04BC20`, `0x040918`, `0x03CD34` have no GBR write; `0x03605E`, `0x03756C`,
`0x03A222`, `0x0900B4` and four more are `bra` thunks; `0x09DD78` is a 5-instruction indexed byte clear.
**`0xFFFF63B0` is not a temperature**: both writers derive it from `0xFFFF4130` (battery voltage, item 10)
— a bit copy at `0x01FDF2` and a k = 0.5 lag at `0x01FDD4`. `0xFFFF40C8`/`0xFFFF12B4` are on-chip RAM,
not peripheral registers.

### Tooling found on the way

* `find_writers.py` misses `@(r0,Rn)` stores whose `r0` comes from a `mov #imm` in a delay slot or another
  block, and `--reads` misses displacement reads (`0x03B71A`/`0x03B71E`). Writer/reader lists from it are
  lower bounds. Not fixed.
* The census undercounts tail-branch callers (`0x038158` → `0x038860`) and misses eight typed records at
  `0x038E64` because the E-input records are read through `0x0BE830` with a register-computed pointer.
* `sync_decoded_labels.py`: a name it applied in an earlier batch and a later batch renamed was never
  retired, and every run added a blank line. Both fixed.
* **"Traced" counted raw listing dumps, so `[DECODED]` overstated (CORRECTS items 105 and 107's
  figures).** The census's `traced` is "instruction present in a verifier-checked file". 13 files
  (`*_raw.txt`: `mystery_subs_raw`, `diag_tasks_raw`, `fuel_pump_raw`, `map_switching_raw` ...) are
  byte-correct listing dumps with no contracts. 187 of the 719 "≥90% traced" functions (and 9,413 of
  the 32,111 instructions) are in nothing else — `0x040AF6`, which the batch-2 timing tracers rightly
  called "not decoded", showed as 100% traced. 66 legacy names on such functions (`diag_check_P0113`,
  `full_maf_recalc`, `map_baro_processing` ...) were being stamped `[DECODED]`. The census now also
  reports `analysed` (raw dumps excluded): **22,698 instructions = 7.9%, 532 functions ≥90%**;
  `label_provenance.py` stamps `[DECODED]` from `analysed_pct` (365 → 295), and `--rank` ranks by it.

### Labels

196 new records in `disassembly/maps/decoded_labels.json` (317 total): 105 functions (every contract above
with a usable name; partly-decoded functions are not labelled) and 91 RAM cells. 35 more names are retired (245 in `RetireStaleLabels.java`). Twelve existing names
the bytes do not contradict were kept (`exc_trap_infinite_loop`, `ISR_IRQ0`, `diag_read_state_E_indexed`
...). **Run `RetireStaleLabels.java` before re-importing.**

---

## 109. The FFB transient term `0xFFFF7B8C` cannot reach its +0.09998 clamp — **RETRACTS the answer of `ffb_gap_resolved_2026-08-19.txt`, 2026-11-27**

`ffb_gap_resolved_2026-08-19.txt` explained "FFB 10.2 against an 11.0 map" as `0xFFFF7B8C` "pinned at
its upper clamp" +0.0999756 (table `0x0CE784` via record `0x0AD12C`), and called the block a recursive,
wall-wetting-style filter. Item 108's trace of `0x038E64` (`fn_038E64_trace.txt`, emulated, 17,061
cases) shows both are wrong:

* It is **edge-seeded hold-and-decay**: on a hysteresis edge each state is SET from a table at X0
  (`038FAA: FF0C fmov fr0,fr15` — a seed, not an accumulation), held for a counted number of calls
  (4 / 0 / 8 / 0), then stepped toward zero by a constant (`0x03949E`). Nothing feeds back.
* O1 = clamp(A·aL·aE + C·cL·cE·M, lo1, hi1), O2 = clamp(D·dL·dE·M + B·bL·bE, lo2, **0.0**), S = O1 + O2.
  With M = 1.0 (`K_P` = `K_Q` = 0.0) and the ROM tables, identical in stock, 20.19c and 20.19e
  (re-read 2026-11-27 with `desc_types.read_table`): seed A `0x0AC710` ∈ [−0.0352, 0], seed C `0x0AC724`
  ∈ [0.0117, **0.0234375**], B = 0, D ≤ 0; cL ≤ 1.0, **cE ≤ 2.0**. So **S ≤ 0.0234375 × 1 × 2 =
  +0.046875**, and the +0.0999756 bound is never attained.

**What this does to the FFB question:** the "10.2 vs 11.0" transient residual (median +0.053, max +0.098
in the 2026-08-19 logs) is NOT explained by this term, which supplies at most about half of it. The other
addends of the same sum at `0x02FFE0` (`base = 1.0 + [73B4] + [7A08] + [7A14] + [7AF4] + [7B8C]` per
`ffb_command_chain_trace.txt`) are the candidates; `[7AF4]` is excluded (item 108: it is never non-zero).
Decode `0x02FFE0` and the writers of `[0xFFFF73B4]`, `[0xFFFF7A08]`, `[0xFFFF7A14]`. The section 1 finding
of that file (settled WOT commands 11.0 exactly; the excess is transient-only) is not affected.

---

## 110. The SH7058 FPU rounds toward zero only — the emulator's rounding holds after init — **CLOSES open-holes #11 item 4 (the FPSCR caveat of item 106), 2026-11-27**

Item 106 proved from the ROM's own FPU self-test (`0x058696`) that arithmetic rounds toward zero with
FPSCR = `0x00040001`, but noted the self-test then writes FPSCR = 0 (`05873E`) and does not restore it, so
code after init might round to nearest if RM = 00 meant that on this core (it does on SH-4 and SH-2A).

Renesas's SH7058 F-ZTAT hardware manual lists, among the FPU features, that it supports round to zero as
the rounding mode, "subset of IEEE standard" — the same line appears in the SH7055S manual; a Renesas
community answer states that SH-2E always uses round to zero. SH-2A's manual, by contrast, lists two
rounding modes. **So the SH-2E FPU has no round-to-nearest mode to select, and `scripts/sh2e_emu.py`'s
round-toward-zero is right for code that runs after init as well.** Evidence class: manufacturer's
feature summary (cited, web, 2026-11-27); the manual's FPSCR bit-field table was not read, so what the
RM field holds after the write of 0 is not established (it cannot select a mode the FPU lacks).
Sources: renesas.com/en/document/mah/sh-2e-sh7058-f-ztat-tm-hardware-manual,
renesas.com/en/document/mah/sh-2e-sh7055s-hardware-manual,
community.renesas.com/mcu/legacy-mcu/f/sh-family/3773/fpu-usage-in-sh2e-cpu.

Effect on traces: every "depends on the unsettled FPU rounding mode" caveat in items 106-108 and in the
batch-2 files (`launch_closure_trace.txt` N6, the tie inputs at 4000 − 2⁻¹² / 3980 − 2⁻¹²) now resolves
to the round-toward-zero result the emulator gives. The fused-vs-unfused `fmac` question is separate and
still open.

---

## 111. Function programme batch 3: logged AFC is a live closed-loop integrator the hole #9 trim reaches, the SPECIAL exit and the FFB residual traced, the timing integrator latches to 0, the `0xFFFF8EDC` gate is set at most once per reset — **CORRECTS the labels at `0x032AA8`, `0x032892`, `0xFFFF7730`, `0xFFFF8EDC`, `0x00DCE4`, `0x04793C`, `0xFFFF90BE`, `0xFFFF90A8` and the status of `0xFFFF7FBC`, 2026-11-27**

Seven clusters, same method as items 107/108 (blind trace from `fn_dump.py` → independent reviewer with its
own emulation → settle; the FFB residual and the SPECIAL-exit gate also got a fourth, independent audit).
Files in `disassembly/analysis/`, all verifier clean; emulation in `scripts/trace/emu_<cluster>.py`, all
exit 0 when re-run at integration (about 4.7 million assertions between them, 2.26 million in the
SPECIAL-exit script alone):

| cluster | file | instruction lines | contracts |
|---|---|---|---|
| FFB residual: the sum `0x02FFE0` and the `[0xFFFF73B4]` tree `0x030C38` | `ffb_residual_trace.txt` | 2,392 | 8 |
| how `0xFFFF77C8` reaches fuel: the `0x032B10` bound chain, `0x0301E4` | `cl_target_to_fuel_trace.txt` | 1,239 | 16 |
| the SPECIAL exit's gate bytes: `0x05A498` (`[8E7E]`) and the `[9720]` path of `0x028210` | `special_exit_gate_trace.txt` | 2,128 | 18 |
| logged-AFC coefficients `0x031D88`..`0x0320AC`, filters `0x03297A` | `afc_coefficients_trace.txt` | 1,146 | 16 |
| the bound of the timing integrator `0xFFFF7FBC`: `0x040AF6` | `timing_bound_040AF6_trace.txt` | 1,295 | 9 |
| the overrun ladder `0x03AE5A` / `0x03AE6C` / `0x03B3DA` | `overrun_ladder_trace.txt` | 783 | 6 |
| the writer of byte `0xFFFF8EDC` (`0x05CB1C`) and the start-up path | `revlim_freeze_gate_trace.txt` | 999 | 18 |

The tracers made 253 claims; reviewers confirmed 213, refuted 3, called 35 imprecise and 2 unsupported, and
reported 37 omissions. 37 contradictions with existing labels and docs were verified from bytes. Spot-checked
again at integration from the bytes: the record/data references of item 112, the latch at `0x0411D8`..`0x041258`
(and that `find_writers` finds one store to `0xFFFF7FF4`), the arm at `0x041C22`..`0x041C3A` (item 113), and the
`[225C]` → `[8E68]` store at `0x05A31E`/`0x05A3D8`. Code analysed: **22,698 → 30,734 instructions (7.9% → 10.7%)**;
listed 32,111 → 38,965 (11.2% → 13.6%); functions ≥90% analysed 532 → 642.

### Logged AFC is a live closed-loop integrator, and the hole #9 trim reaches it

`0xFFFF76D4` (R8; SSM id `0x009` through the getter `0x05D2C0`) is updated on every pass of the `0x04A94C`
chain whose gate byte `[0xFFFF65F0]` is `00`/`06`/`0C`/`12` and with byte `[0xFFFF7448]` != 0:

    R8_n = clamp(clamp(R8_(n-1) + v_n, LO, HI), 0.5, 1.5)
    v_n  = SUM(k=1..d+1) P4[k]·h_k  +  P2·(R0_n − R0_(n−1))  +  P0·(R1_n − R0_n),   R1 = 1/[77C8],  R0 = 1/[653C]

so the driving error is **(1 / closed-loop target) − (1 / atmospheric-compensated front-O2 lambda)**, and h is
the history of v. Evidence: bytes + emulated (`afc_coefficients_trace.txt`, with `fn_032204_trace.txt` E9-E12).

* **The gains are not stored; they are recomputed every call from a plant model** (`0x031D88`..`0x0320AC`):
  T = 30/RPM, a dead time L = min(table `0x0AD620`(MAF, RPM), 40) whose integer part d is the controller's
  delay count, a time constant TAU = table `0x0AD848`(MAF, RPM), and an exp(−x) approximation `0x03286C`. At
  seven emulated operating points P0 = 0.0017..0.059, P2 = −0.59..+0.36, d = 9..12. The two tables are the
  ones the definitions call "Intake/Exhaust Duty Correction A" — **item 112**.
* **Authority.** HI = table `0x0AC4C0` at `[0xFFFF40C8]` (1.25 at ≤ 32, 1.1015625 from 96 up: +25 % / +10 %)
  in the default modes of `0x032B5E`; LO = max(table `0x0AC4D4`(`[40C8]`), 0.75) from `0x032E28`. The
  logged AFC in the two 20.19c logs spans −25.0 .. +20.3 % — the −25 % floor is LO = 0.75 exactly. The reset
  `0x032AA8` (was `fuel_correction_array`) sets LO = HI = 1.0 when byte `[65F6]` == 1, pinning R8 at 1.0. All
  of these tables are identical in every bin: no rev has touched this loop.
* **Consumer.** `0x0301E4` (was `fuel_pulse_width_calc`) forms C = (R8 + `[7878]` + `[7AE4]`) · `[7348]`, where
  `[7878]` is logged AFL (item 70) and `[7348]` = clamp(load `[63F8]` × "Injector Flow Scaling" raw, 0, 131072)
  (`0x030378`), and multiplies C into seven clamped outputs `[7320]`..`[7344]`, lower clamp `[733C]` (300, or
  0 when byte `[641C]` == 1). Whether those reach the injector pulse is **not traced**.
* **For hole #9 (open-holes #9, item 108's question (a)):** the trim `[7904]` reaches fuel. A larger target
  lambda makes R1 smaller and v more negative, so R8 falls — leaner, the same sign item 108 read. It does so
  through the P0 error term (non-zero at every emulated point) and, on SPECIAL/STEP exits only, through
  the clamp bounds (`0x033186`: K = R/`[77C8]` − 1 − `[7BE4]`, R = (`[63C4]` + `[68D8]`)/`[63C4]`, used by
  `0x0330CA`/`0x033128`; an upper bound built that way persists through modes 5/7/8/21/23). Its authority is
  R8's −25 / +25 % window. Not established: whether `[7320]`..`[7344]` are the injector pulse.
* `0x032892` (was `per_element_correction_calc`, "42-element loop") has no loop — 74 straight-line
  instructions writing P1..P3; the 41-iteration loop is in its caller `0x0320AC` (`0321D0`/`0321D2`).
  `0xFFFF7730` (was `fuel_correction_array_base`) is one float, the cap clamp(1/((1+`[7BE4]`)·T(`0x0ACE40`,
  `[6350]`)), 0.5, 1.5); the 29-float array `0x032AA8` fills starts at `0xFFFF7734`. `0x0ACE34`'s cells are
  uint16 (its only consumer is the fixed-type wrapper `0x0BE8AC`; already in `fixed_type_records.json`, item
  106), all 0 — its `desc_1D_Load_f32_16` label text is stale. `0x0AC4C0`/`0x0AC4D4` are looked up at `[40C8]`,
  not vehicle speed (`desc_1D_VehSpd_*` labels unsupported).

### The SPECIAL exit: when the target ignores the trim

`0x033460` takes SPECIAL (target 1.0, or 1.20 at standstill) exactly when byte `[8E7E]` == 1 and byte
`[9720]` == 0 (item 108). Now decoded:

* **`[9720]`** (`0x028210`, written every call) = 1 iff byte `[0xFFFFAD44]` == 1 and at least one of 17 DTC
  status bits is set. The 17 records of table `0x09A834` carry the codes 0410 0411 0413 0414 0416 0417 1410
  2431 2432 2433 2440 2441 2442 2443 2444 2257 2258; the 15 the project XML names are "(Pxxxx) SECONDARY AIR
  ..." (definition join). **20.19c disables those 15 DTCs** (enable byte 00; stock 01); whether a disabled
  DTC keeps its status bit clear is not decoded.
* **`[8E7E]`** = "an output of the sequencer `0x05A498` is on": it drives bits 0x20/0x40 of on-chip register
  word `0xFFFFF754` from bytes `[8E7F]`/`[8E80]`, and every store to `[8E7E]` writes ([8E7F]==1 || [8E80]==1)
  (sticky when neither is stored). In normal running it goes 0→1 only on a call where r5 =
  [8E46]==1 && [8E64]==1 && [8E45]==1 && [8E65]==0 && [8E68]==0, which also needs byte `[225C]` != 0 (else
  `0x05A26E` forces `[8E68]` = 1), `[8E6A]` == 0 and both hysteresis bytes `[8E79]` (MAF `[63C4]` vs 30.0) and
  `[8E7A]` at 0. Once the set-only latch `[8E66]` is 1 and both outputs are off, SPECIAL cannot be taken again
  in normal running. `[8E45]` needs `[8E38]` in [0, 60), and `[8E38]` is not live: it is a copy of `[4144]`
  (the logged ECT, item 107) taken by `0x0594F8` at init or by `0x05979C` on a 0→1 edge of `[65C2]`.
* **Reading (hypothesis, not established):** outputs on a port register, an enable window on coolant at
  start of 0..60 °C, and a fault byte built only from secondary-air DTCs look like the **cold-start
  secondary-air sequence**, during which the CL target is pinned. If so, SPECIAL is a cold-start-only state
  and the trim acts in ordinary warm closed loop. **Settle by logging `0xFFFF8E7E`, `0xFFFF8E66`,
  `0xFFFF8E65`, `0xFFFF8E68` and `0xFFFF8EDC` from a cold start.** Every function involved has the same code
  and calibration bytes in stock and 20.19c apart from those DTC enables.
* Scheduling: `0x05A498` (in `0x059F94`, from task function `0x049CF0`), `0x028210` (`0x04A03E`) and
  `0x033460` (`0x04A94C`) all run only on passes where byte `[8EDC]` == 0, so both gate bytes hold while it
  is non-zero.

### The FFB residual: `[0xFFFF73B4]` is the candidate (open-holes #12)

`0x02FFE0` forms S = `[73B4]` + `[7A08]` + `[7A14]` + `[7AF4]` + `[7B8C]` + 1.0 − `[7A44]` + `[7BCC]` + `[7BA8]` +
max(min(`[798C]`+`[7A20]`, 0.52), min(`[73A4]`+`[7BE4]`, 0.65) + `[7354]` + `[7374]`) and stores
clamp(S·`[7340]`, 0, 32) to `[730C]` (byte `0x0CBBD2` = 0 in every bin; `[7340]` = 1.0 unless byte `[8F24]` == 1).
Six addends enter only through the max and are masked while the other side is larger.

* **`0x030C38` writes `[73B4]` = (T1 + T2 + T3) · `[7400]`**, gated to 0 below a `[67EC]` threshold. T1 is a
  table product of the two-call change of `[73B0]` = 0.01·`[620C]` (manifold pressure), an rpm deadband, and
  **tauA = one of three planes of the definition table "Tau Input A Rising Load Activation"** (data
  `0x0CD6E6`; 20.19c 0.25/0.30/0.50 at 90 °C, stock 0.5); T2 = 0.02·`[73D8]`·k(ECT, `[73B0]`), `[73D8]` =
  `[73B0]` minus a slow lag of it; T3 = 0 here. `[7400]` is a cold multiplier seeded from `[6354]`
  (4.9502 at 0 °C, 1.25 at ≥ 80 °C) that decays to 1.0. **No clamp bounds `[73B4]` above** (+15.92 emulated
  cold); only the 32.0 clamp on the whole sum does.
* With the 20.19c tables, warm, a one-call step of `[73B0]` by 0.20 / 0.25 gives `[73B4]` = +0.059 / +0.082 on
  that call and the next, then a tail of about 0.004 for about 100 calls. A rise just after a fall takes the
  snap branch of `0x0312DE` and gives a larger, longer tail (2.64 vs 1.61 summed, 226 vs 160 calls).
* **Of the addends whose range is established from bytes, only `[73B4]` has a rate-of-change input, and it
  can supply the observed +0.05..+0.098 by itself;** `[7B8C]` adds at most +0.047 (item 109), `[7A08]` is 0
  warm, `[7BCC]`/`[7BA8]` are forced to 0 whenever OL enrichment `[798C]` is non-zero, `[7A14]`/`[7A20]` read no
  rate. **Not excluded:** `[7354]`, `[7374]`, `[7A44]` (no writer found by three searches) and the `[79C0]`
  scaling of `[798C]`.
* The tree's lag state `[73D0]` is also read by `0x01FE46`, which sets byte `[641C]` — the byte that drops
  `0x0301E4`'s lower clamp `[733C]` from 300 to 0. Editing table `0x0AC41C` (`[73E8]`, flat 1.0) would also move
  timing-code gates in `0x03F00C` (`03F10A`) and `0x041EEE` (`041FF6`).

### The timing integrator `0xFFFF7FBC` latches to 0, and may never act on the car

`0x040AF6` (was `timing_offset_applier`) and `0x041030` (was `timing_cyl_selector`) write only the bound
H = `[7FB8]`·`[7FB0]`·`[7FC4]`·`[7FD4]`·0.01 (×0 when byte `[67FC]` == 1). With the shipped tables H ≈ 20.04 at
`[6354]` ≤ 30 °C, ≈ 15.03 at ≥ 70 °C, **and non-zero only while byte `[3158]` == 1 or byte `[90BE]` == 1** (the
Cruise request; `[90BE]` was `ect_warmup_mode_flag_A`, and `0xFFFF90A8`, was `timing_dispatch_state`, is the
0..1 Non-Cruise weight of the `0x04004A` blend, stepped ±0.008 per call by `0x06114E`), `[9707]` == 0 and
`[67FC]` != 1. Same in stock and 20.19c.

**The latch item 108 did not have:** one `0x0410D4` call with byte `[69E6]` == 0 while |`[7FBC]`| ≤
0.001373291015625 (or NaN) sets byte `[0xFFFF7FF4]` = 1 (`0411D8`..`0411F6`: `tst r9,r9` on the `[69E6]` byte,
`jsr 0x0BE608` with tolerance `[0x041394]`, `C038 mov.b r0,@(56,gbr)`, GBR = `0xFFFF7FBC`), and from then on
`[7FBC]` := +0.0 on every call before any other step (`04124A`..`041258`). That store of 1 is the only writer
`find_writers` reports (a lower bound). `[69E6]` is set to 1 only by `0x026634` and cleared by `0x026698`
when ECT `[6350]` > 70.0 or a coolant-table test on `[63D4]` fails. **So `[7FBC]` can rise only in a window
while `[69E6]` == 1 and before the latch trips; whether that ever happens on the car is NOT established**
(power-on contents of `[7FF4]`/`[7FBC]`/`[69E6]`, and when `0x047C40` runs, decide it). The 20.19c change
`0x0D29C4` = 438 (window B, which blocks increments after a 0→1 edge of byte `[85D7]`) may therefore change
nothing in practice. Log `0xFFFF69E6`, `0xFFFF7FF4` and `0xFFFF7FBC` to settle it.

### The `0xFFFF8EDC` gate: written at most once per reset, on a warm start

`0x05CB1C` (only caller `0x04793C`, the handler of start-up event 16) writes the value:~value word
`0xFFFF8EDC` and shadow `0xFFFF8EED` with g = 0x00, 0xA5 or 0xFF: g = (V == 1) ? (CNT ≥ LIM ? 0xFF : 0xA5) : 0x00,
V from the validated word `0xFFFF8ECC` (`0x05B690`: an external device's register 17 and a window test), CNT
= byte `[0xFFFF3694]`, LIM = byte `[0xFFFF8EEE]`. It runs only on a warm start (marker word `0xFFFF2000` ==
0xAA55); the bytes describe the condition as two externally read counts ×60 matching a stored float near
3600 or 5400. 21 of the byte's 28 readers return at once for any non-zero value — `0x04AA58` (with it the
rev-limit latch, `0x03B668`, `0x038178`, `0x030C38`) among them — and 7 take other paths; the kernel and task
0 keep running, so the old label `sched_disable_flag` was wrong too. **No resolved code changes the byte
mid-drive**, so item 108's "a cut latched at that moment holds until the byte returns to 0" can only happen
from a reset onward, not later in a running cycle. A cold start depends on the reset DMA transfer
`0x010398` (CHCR `0x001F0128` not decoded): zero only if it is a fill. What the warm-start condition stands
for, and whether an ordinary key-on is a warm reset, are not established. Also: `0x049CF0`'s label comment is
reversed (gate 0x01/0xA5 → `jmp 0x05AB44` with r4 = 1; 0xFF calls `0x021F66` first); `0x00DCE4` (was
`desc_table_walk`) dispatches one row of the event table `0x011B98`; `0x04793C` (was `isr_rcan0`) is not an
ISR; task 10 (`0x00DF14`) is queued once per kernel start, not every 20 ms; `0xFFFF5B8D` is a start-up
status byte, not a sensor byte (`task10_analysis.txt:130`).

### Unsupported, not retracted

`0xFFFF67EC` (`dtc_maturation_counter_67EC`, item 15): `0x023A94` makes it a saturating count of passes
while byte `[726C]` != 1, zeroed while `[726C]` == 1; the overrun gate needs it ≥ 750 and the FFB tree uses
13/25/625/875. Nothing in those bytes involves a DTC. Its identity needs its readers decoded.

### Tooling found on the way

* `find_writers.py` lists `0x040AF6`'s stores to `0xFFFF7FB0`..`7FD7` but flags them "LIKELY NOT A REAL
  WRITER", and `--code-only` hides them — real writers can be suppressed by its heuristic. A reviewer's
  claim that it misses them outright did not reproduce. Writer counts from the whole-image scans are lower
  bounds (12,241 of 30,557 stores have an unresolved base).

### Labels

125 new records (item 111) in `disassembly/maps/decoded_labels.json`: 65 functions and 60 RAM cells, one naming
scheme for the logged-AFC loop (`afc_*`). Plus **918 small-function member names** from the batch-2 shape
classes (item 108), generated from each member's own parameters by the new
`scripts/mapping/stub_member_names.py` — members that already had a label keep it. 1,356 records in all;
29 more names retired (274 in `RetireStaleLabels.java`). **Run `RetireStaleLabels.java` before re-importing.**

---

## 112. "Intake Duty Correction A" and "Exhaust Duty Correction A" are the dead time and time constant of the logged-AFC model, not AVCS tables — **CORRECTS the definition names at `0x0CFA38` / `0x0D121C` and the label `avcs_control` at `0x031DB4`, 2026-11-27**

The project XML places the base tables "Intake Duty Correction A" (data `0x0CFA38`, record `0x0AD620`) and
"Exhaust Duty Correction A" (data `0x0D121C`, record `0x0AD848`) — base description "AVCS intake/exhaust cam
duty cycle correction based on VVT position error and engine speed", axes Mass Airflow × Engine Speed. Both
are `VERIFIED-BOTH`, which covers geometry and bytes, not identity (item 36).

**From the bytes** (`afc_coefficients_trace.txt`; re-checked at integration):

* Each record long occurs once in the image, in `0x031DB4`'s pool (`0x031F5C`, `0x031F6C`), and each data
  pointer occurs only in its record (`0x0AD62C`, `0x0AD854`). No other consumer.
* `0x031DB4` (was `avcs_control`): `031E12`..`031E28` look up `0x0AD620` through `0x0BE8E4` with fr4 =
  `[0xFFFF63C4]` (MAF g/s, `VERIFIED-BOTH`) and fr5 = `[0xFFFF6624]` (RPM), take min(·, 40.0) (`jsr 0x0BE970`,
  `[0x031F68]` = 40.0) and store L to `[0xFFFF7478]`; `031E34`..`031E40` look up `0x0AD848` → `[0xFFFF76E8]`, ×
  `0x0AC45C` → TAU `[0xFFFF7480]`. `0x031F98` uses trunc(L) as the integer dead time d of the AFC controller
  (`031FDA ftrc`) and TAU as the divisor of T = 30/RPM in its pole terms. There is no VVT-error input and no
  duty output. Its hysteresis is on `[0xFFFF40C8]` (byte `[7700]` = 1 at ≤ 500, 0 above 550), not rpm.
* So the "Intake" table is **the dead time of the closed-loop fuel model in combustion events** (5..22,
  capped at 40) and the "Exhaust" table **its time constant** (0.090..0.350, against T in seconds per event)
  — units inferred from the algebra. The axis names agree with the consumer; the table names do not.
* **The "Exhaust Duty Correction A" scaling is wrong for this ROM too:** the definition displays (x·0.003051758)
  − 100 (−95.5 .. −82.5 "degrees"); the code applies the record's scale 2⁻¹⁴ (0.090 .. 0.350). The "Intake"
  table's x·0.2 matches the record.
* Identical in every bin (stock through 20.19e).

**What follows:** editing these two tables changes logged-AFC loop dynamics (gains and delay), not cam
timing; no AVCS effect was found (`0x06847E`, a second reader of the model's W, is undecoded). The
definition XMLs are not edited here — ECUFlash owns them. Renaming the two tables and fixing the `0x0D121C`
scaling is the owner's decision, through the verified repo→editor path (`sync_defs.ps1 -Push`, item 85).
Until then, treat both editor names, and the "Exhaust" table's displayed values, as wrong.

---

## 113. The overrun retard arm fires at the cut exit, not through the cut, and the "Overrun Fuel Cut Delay" cells reach one channel — **CORRECTS ITEMS 79 AND 103 at `0x041BE4` and `0x03AE6C`, 2026-11-27**

`overrun_ladder_trace.txt` (783 lines; emulated, 65 cases plus the arm-timing test).

* **The arm** (`041C22: FEF5 fcmp/gt fr15,fr14` → T = `[7C78]` > x; `041C28`/`041C2A: 8804 cmp/eq #4` on
  `[0xFFFF8034]`, the tier the previous `0x041BE4` run saved at `041D12`) loads `[8032]`/`[8033]`. On the COUNT
  path with the band `[7C6C]` ≥ 0, tier 4 needs x ≥ `[7C78]`, so the arm and a counted cut are mutually
  exclusive: **the arm fires only once x has fallen below `[7C78]`** — on the first `0x041BE4` run after the
  `0x03AE5A` pass that drops the tier, and on any run between x falling and that pass. **Item 103's "held for
  the whole fuel cut" is wrong on the count path**; it holds only on the IMMEDIATE path (`03B53A`..`03B544`),
  with a negative band, or if `0x041BE4` runs while `0x03AE5A` does not (task 9's `0x04907C` is skipped while
  `[8EDC]` != 0). **Item 79's "fires on the edge into tier 4"** is wrong too: no edge into tier 4 is tested.
  Item 74's "one call" fits if `0x041BE4` runs once per `0x03AE5A` pass and after it (order not established).
* **Item 103's log observation still stands** — timing 15-25° low while IPW = 0, recovering within 0.6 s of
  resume — **but this arm does not explain it on the count path.** Either those cuts took the IMMEDIATE path,
  or another term lowers timing during the cut (open-holes #13).
* **The ladder:** rungs `[7C92]` = M + add, `[7C94]` = M + ext1 + add, `[7C96]` = `[7C98]` = M + ext2 + add,
  M = max(base, `[7C80]`). The tier sets bits of `[7D80]` (tier 1 → 0x0001, 2 → 0x0003, 4 → 0x000F), and a set bit
  makes `0x03DCB6` skip that output channel: **tier 1 cuts one channel, the full cut is tier 4.** Tier 4 is the
  top rung (`03AEBC`: `[7CAA]` ≥ `[7C98]` → `03AF4A`) or the second route; `0x03AF4A` is only the tier-4 store
  run, and `0x03AE6C` ends at `03AF84` (`jmp @r2` → `0x03D2FC`) — `0x03AFF6` belongs to `0x03AF88`. The label
  comments on `0xFFFF7C9A`/`0xFFFF7CAA` that still said "NOT on this ladder" are replaced.
* **The "Overrun Fuel Cut Delay" cells** (`0x0CBCA0`.., `VERIFIED-BYTES`; project-written description "Counts
  the pedal must stay released before injectors cut on overrun") are the BASE term: the count to tier 1, one
  channel. All four channels cut at base + ext2 (+ add), ext2 from the undefined words `0x0CBCF2`... Editing a
  cell shifts every tier by the same count. If the logged IPW item 103 matched is channel 0's, its match is
  with tier 1. The gate also needs `[67EC]` ≥ 750, the rpm window and five more flags (`03B5B4`..`03B5DA`).
* **8 ms per count is not in the bytes** (2,500 counts per CMT period, 8 handler entries per pass; the clock
  divider and P-clock are not in the ROM). It agrees with item 103's logs: corroboration only.
* The 20.19c band-edge move (1800/2500 → 2250/3000 rpm) never makes a tier come sooner while byte `[5DB8]` ==
  0; with `[5DB8]` != 0 it brings tier 1 forward for x in 2500..3000. The only writer found (`0x015BFA`) stores
  0. The flat 1000 resume table raises both the resume and the re-entry rpm.

---

## 114. Function programme batch 4: the injector pulse, AFL learning, the post-start FFB addends, the MAF/load cap, the overrun timing terms, power-on RAM, the FBKC step enable and the angle scheduler — **CORRECTS item 111's `0xFFFF79C0` (the OL multiplier is `0xFFFF79A0`) and the labels at `0xFFFF726C`, `0xFFFF63FC`, `0xFFFF7AB0`, `0xFFFF8258`, `0xFFFF81F8`, `0x0448F4`, `0x02EFD2`, 2026-11-27**

Eight clusters, same method as items 107-111 (blind trace from `fn_dump.py` → independent reviewer with
its own emulation → settle; the injector path and AFL learning also got a fourth, independent audit).
Files in `disassembly/analysis/`, all verifier clean; emulation in `scripts/trace/emu_<cluster>.py`, all
exit 0 when re-run at integration (about 1.56 million assertions between them):

| cluster | file | instruction lines | contracts |
|---|---|---|---|
| from `0x0301E4` to the injector register (item 115) | `injector_path_trace.txt` | 2,767 | 10 |
| how AFL learns (item 116) | `afl_learning_trace.txt` | 1,366 | 12 |
| the rest of the FFB sum: `[7354]`/`[7374]`, `[79A0]`, `[7A44]`, per-cylinder `[7A78+4i]` | `ffb_cl_side_trace.txt` | 1,741 | 26 |
| `0x01FE46` in full: the MAF/load cap and the lift latch `[641C]` | `fn_01FE46_trace.txt` | 1,008 | 9 |
| timing terms around the overrun cut (item 118) | `overrun_timing_trace.txt` | 1,684 | 22 |
| power-on RAM state (item 117) | `poweron_state_trace.txt` | 1,388 | 24 |
| `0x0448F4`: the FBKC step enable | `fn_0448F4_trace.txt` | 1,685 | 21 |
| `0x03D856` (the four-channel angle scheduler) and `0x02EB02` (EEPROM write-back) | `fns_03D856_02EB02_trace.txt` | 2,314 | 21 |

The tracers made 313 claims; reviewers confirmed 264, refuted 3, called 46 imprecise and reported 41
omissions. 54 contradictions with existing labels and docs were verified from bytes. Spot-checked again at
integration: `0x02FF8E`'s 300 / 0 clamp store, the definition data pointers of the per-injector, latency and
flow-scaling tables, the record `0x0AC760`, the CHCR field decode of item 117, and the tuned pool word
`0x020384`. Code analysed: **30,734 → 42,104 instructions (10.7% → 14.7%)**; listed 38,965 → 49,418
(13.6% → 17.3%); functions ≥90% analysed 642 → 830.

### The FFB sum is complete except `[798C]`'s ramp paths (open-holes #12)

* **`[7354]` and `[7374]` are post-start enrichment, not transient terms.** `0x0304BE` / `0x03082E` (and the
  seeders `0x030454` / `0x03076E` that run while the crank flag `[726C]` is 1) take their seeds, delays and
  steps from the definition tables `Table_Post_Start_Enrich_*`: `[7354]` = seed × `0x0AD594` (0.5 warm, up to
  4.53 cold), held for 39 task-9 passes after start, then decaying over about 217 calls; `[7374]` = 0.1001
  warm, up to 1.54 cold, decaying linearly over about 286 calls. Neither reads a load change.
* **Item 111 named the wrong cell:** the OL enrichment `[798C]` is multiplied by **`[0xFFFF79A0]`**, not
  `[79C0]` (`0x03606C`: r12 = `0xFFFF79F0` at `0360D2`, r0 = −80 at `036250` / `0362F8`). `[79A0]` is written
  only by `0x036962` as the definition table "Primary Open Loop Fueling Compensation (ECT)" at `[6350]`: 1.0
  at ≥ 60 °C in 20.19c, never above 1.0 — it can only scale the OL map down. `[79C0]` is a u16 CL→OL delay
  counter (`0x036322`); the old label `ol_blend_coeff` on `[79A0]` ("~0.1 from CC284",
  `cl_ol_master_analysis.txt:558`) was wrong too.
* ~~**`[7A44]` has no writer** (three searches plus this one) and item 117 shows it is zeroed at every reset,
  so the "− `[7A44]`" term of the sum is 0.0.~~ **RETRACTED by item 120:** `0x0371E6` writes it through a
  pointer argument (100·`[7D68]`·`[7A48]`, never negative). "CL integral" (`cl_ol_master_analysis.txt:615`) is
  still unsupported.
* The per-cylinder addends `[7A78+4i]` (`0x037710`) read no load rate either.
* **So for the warm tip-in excess, `[73B4]` remains the only established candidate;** `[798C]` on its
  `[79C6]` == 1 / 2 ramp paths is the last undecoded piece.
* `0xFFFF726C` (was `transient_state_flag`) is the **crank/stall flag**: `0x02EF56` sets it while RPM ≤ 300 and
  clears it once RPM > 500. `0xFFFF67EC` (item 111's "unsupported") is therefore the count of task-9 passes
  since cranking ended (`0x023A94`) — not a DTC counter.

### `0x01FE46`: the MAF/load cap and the lift latch

* `[63C4]` = min(MAF window mean × "MAF Compensation (IAT)" + `[69F4]`·`0x0C3104`, **"MAF Limit (Maximum)"**
  `0x0C3100`), written by `0x01FE46` itself at `01FF66`. **The 20.19c limit of 475 g/s clips nothing the sensor
  can report**: "MAF Sensor Scaling" ends at 440.6 g/s and the lookup clamps there, so raising the limit
  further changes nothing — extending the MAF curve is what would move the ceiling. Stock's 300 g/s would have
  clipped the logged peaks of 305-345 g/s. The g/rev loads are capped by "Engine Load Limit A (Maximum)"
  (a definition-named literal-pool word, `0x020384`: 4.0 stock, 8.0 in 20.19c/e) and Limit B (record `0x0AAE14`,
  also tuned), both about 8 g/rev in the tune.
* The "Cruise" and "Non-Cruise" Engine Load Compensation maps are byte-identical in every AE5L600L image, so
  the `[90A8]` blend between them is inert; editing only one of them would make it matter.
* **The lift latch `[641C]`** freezes engine load `[63F8]` against rising during a fast throttle close from
  boost (≥ 4400 rpm, ≥ 50 km/h, warm, lagged MAP ≥ about 1000-1060 mmHg) and drops `0x0301E4`'s lower pulse
  clamp to 0. Its fuel effect is not sized.
* `0xFFFF63FC` (was `barometric_pressure`) is the change of `[63F8]` in that call; `0xFFFF63B8`/`63BC` are the
  window max/min snapshots, not previous/current samples; `0xFFFF6430` is a 1.0-flat factor, not an ADC value.
  `0xFFFF65F6` (`cl_active_flag`) is unsupported: it is a copy of byte `[415C]` (`0x022F1C`), and while it is 1
  `0x020726` re-seeds airflow and load with coolant-indexed values every pass (2.2 g/s warm) — its identity
  needs `[415C]`'s writer.
* The census splits this function at a false pointer entry `0x020000` (it is 559 instructions, not 221) —
  see Tooling.

### `0x0448F4`: the FBKC step enable, and two knock-path identities

`0x0448F4` (was `task10_knock_config`; "10" was a call position, not a task) writes no timing or fuel value:
it computes byte `[0xFFFF8234]`, the enable of FBKC's knock step and delayed recovery in `0x04438C`. Its live
gates as shipped (identical in every bin): `0x0D2E08` (60 °C), `0x0D29E0` (13), `0x0D2EDC` (3.8), `0x0D2F6C`/`70`
(1500/1600 rpm), `0x0D2E10`/`14` (±0.1), `0x0D2997`/`98` (90/38), `0x0D2999` (63). **The FBKC window itself is
tuned in 20.19c** (`[824A]` load 0.95/1.0, rpm 1100/1200/6000/6100, recovery count 70, Rough Correction window,
Fine Correction upper load pair), so stock-based reasoning about when FBKC acts does not carry over.

* **`0xFFFF8258` is not a cumulative knock signal** (item 80, `docs/knock.md:210`): `0x045970` overwrites it
  each call with (1−w)·"KC Advance Max (Cruise)" + w·"(Non-Cruise)", w = `[90A8]`, and never reads the old value.
* `0xFFFF81F8` (was `knock_thresh_config`) = `[63F8]` − lag(`[63F8]`), a load high-pass; `0xFFFF8277` is the AND
  of four Rough Correction window bytes, not a roughness detector.

### `0x03D856` and `0x02EB02`

`0x03D856` is the four-channel angle scheduler that arms each channel's pulse (item 115) and the stage where the
cut mask `[7D80]` suppresses events (a cut bit means the record is counted but never fired, and `0x03D648`
reports 0.0). Its body reads no calibration; its ROM tables `0x063DDC`..`0x063E3B` are identical in every bin.
One undefined cal long, `0x0CBDB4` (0x7850), turns a duration into an angle for mode-1 re-fire checks — its
meaning is not established; do not edit it. `0x02EB02` is EEPROM write-back housekeeping (retry limit
`0x0C472C` = 3). `0xFFFF7D94`+4k are the per-channel active durations (not "sensor baselines"), `0xFFFF7E4C` an
int32 fire count (not `transient_accum_ptr`), and `0xFFFF65F1`'s label had its sense inverted.

### Tooling found on the way

* **The census splits functions at false pointer seeds.** `0x020000` (a long `0x00020000` somewhere) is
  accepted as a `ptr` entry inside `0x01FE46`, so the census files 0x01FE46..0x020000 (221) and
  0x020012..0x02035E (329, "tailbra") as two functions, with 0x020000..0x020010 in neither as a function body.
  A pointer seed that lands inside already-proven code that is not an entry should be rejected. Not fixed.
* **Two descriptor scanners disagree.** `coverage_map.scan_descriptors` (which `function_census.py` and so
  `fn_dump.py` use) finds 818 records; `descriptor_map.txt` (item 60's scanner) has 1,094. At least `0x0AAE00`
  and `0x0AAE50` are missing from the census set, so `fn_dump` prints their pool words as plain ROM, and the
  verification registry's "descriptors decoded" is also from the 818. Not fixed.
* `find_writers` reports a pool long at `037F88` as a GBR store to `0xFFFF7E90` (false positive), as it did for
  `0x037546` in item 108.

### Labels

214 new records (item 114) in `disassembly/maps/decoded_labels.json` (1,567 in all, 1,306 functions); 79 more
names retired (353 in `RetireStaleLabels.java`). Twelve existing names the bytes do not contradict were kept
(the batch-2 template names on six stubs, `prev_overrun_tier_041BE4`, `ffb_641C_threshold`, `halt_forever` ...);
`mass_airflow_gps` keeps its name with the decoded formula as its comment. **Run `RetireStaleLabels.java` before
re-importing.**

---

## 115. The injector pulse decoded end to end: logged AFC, AFL and FFB multiply it — **CLOSES open-holes #9's question (a); NEW, 2026-11-27**

`injector_path_trace.txt` (2,767 lines; audited; 180,838 assertions). For channel j (0..3) and a fresh pulse:

    PW_j      = [7290+4j]  (0x02EFD2)  = [7328+4j] once the after-start floor has released
    [7328+4j] = clamp( [7310+4j] · S4 · C · PIPWC_j · F ,  [733C] ,  262136 )          (0x0301E4)
    C         = ( [76D4] logged AFC + [7878] logged AFL + [7AE4] ) · [7348]
    [7348]    = clamp( [63F8] engine load · "Injector Flow Scaling" raw 4916.0 , 0 , 131072 )   (0x030378)
    [7310+4j] = per-cylinder FFB = clamp( (S + [7B44+4j] + [7A78+4j]) · [7340] , 0 , 32 )        (0x02FFE0)
    PIPWC_j   = "Per Injector Pulse Width Compensation A/B/C/D" ( [7324] , RPM )   0.898 .. 1.086   (0x038DC0)
    F         = clamp( record 0x0AC760 ([7344]) , 0.5 , 1.5 ) when RPM < 4000 and [7344] < 600, else 1.0 (0x0397AC)
    S4        = 1.0 (three of its four factors are 0.0 in every bin)                                (0x037B74)
    [733C]    = 300.0 (0x0CBE08), or 0.0 when the lift latch [641C] == 1                            (0x02FF8E)
    register  = min( (trunc(4·PW_j) + L) >> 4 , 0xFFFF )  ->  u16 0xFFFFF640 + 2j   (0x03DFC8 -> ... -> 0x011848)
    L         = "Injector Latency_" ( battery voltage [4130] , manifold pressure [6210] )           (0x0303C0)

and the pulse start is the compare value written to `0xFFFFF444 + 2j`. With the definitions' scalings (PW
axis ×0.001 ms, latency ×0.00025 ms) one register count is 4 µs; the timer clock itself is not established
from bytes. Everything after `0x0301E4` adds only: the after-start floor of `0x02EFD2` (while ANY of the four
flag bytes `[726F..7272]` is 1, every channel gets max(pulse, decaying floor `[728C]`) — collective, not per
channel; the floor decays by 0.85-0.96 per call and can be re-armed at run time when byte `[65F6]` becomes 1),
the factor `[7DA4]` = 1.0, truncation to quarter units, the latency, and per-channel suppression by `[7D80]`
in `0x03D856`. All 13,201 code and calibration bytes involved are identical in stock, 20.19c and 20.19e.

* **So hole #9 is closed through to the pulse:** the zeroed trim `[7904]` → CL target `[77C8]` (item 108) →
  logged AFC `[76D4]` (item 111) → C → the injector register. Remaining for #9: whether SPECIAL ends at warm-up
  (a cold-start log).
* **The real low-pulse-width multiplier is the undefined record `0x0AC760`** (data `0x0CD078`, axis
  `0x0CD058`): ×1.266 at a base pulse ≤ 300 (0.3 ms), falling to ×1.0 at 600, below 4000 rpm. The definition
  table "Low Pulse Width Fuel Injector Compensation" points elsewhere (`0x0D39A8`, item 36).
* The minimum pulse is 300 (0.3 ms) unless the lift latch is set. `0x0301E4`'s other outputs feed only the
  next pass's factors (`[7344]` → F, `[7320]` → S4, `[7324]` → the PIPWC axis) or A/F learning (`[7324] >
  [733C]` is one of nine terms of the AFL gate byte `[7883]`, item 116), and `0x07D620` (a diagnostic gate).
* Not covered: a pulse rewritten while in flight (`0x009C38`), `0x009F72`'s status-set branch, and MODE 0 —
  bytes only or not decoded.

---

## 116. How AFL learns: four airflow cells, stepped from the AFC lag W0, kept across warm resets — **CORRECTS the labels at `0x034884`, `0x03452A`, `0x0345A4`, `0x034D52`; NEW, 2026-11-27**

`afl_learning_trace.txt` (1,366 lines; audited; 424,219 checks).

* **The learned values are four float cells** in guarded 8-byte records at `0xFFFF316C`/`3174`/`317C`/`3184`
  (the block item 117 shows is kept across warm resets). The current cell `[787F]` comes from `0x034D52`
  comparing `[63C4]` with "A/F Learning #1 Airflow Ranges" (`0x0CC074`/`78`/`7C`): **stock 5.6 / 10 / 50 g/s,
  20.19c and 20.19e 6 / 23 / 40 g/s.**
* **Logged AFL `[7878]` is the applied value, not a cell:** each pass of `0x03452A` `0x034B1C` sets it to the
  current cell when within 0.02 (or on a forced snap), else lags toward it (k = 0.0156), clamped by "A/F
  Learning #1 Limits" (±0.25) and ±0.5.
* **The learning signal is W0 = `[7704]`, the k = 1/64 lag of logged AFC** (item 111), not AFC itself:
  e = W0 − 1/`[77C8]` + `[7BA8]` + 1.0 votes UP at ≥ 1.01 and DOWN below 0.99 (with target 1.0: W0 above +1 % /
  below −1 %). Votes accumulate over a window — **40 passes in mode 1** (`[6254]` == 1, each also needing
  |`[6540]` − `[77C8]`| < 0.05) or **16 in mode 0** — and the cell then steps **±0.001** if the votes are ≥ 144 /
  < 113 (of a 128 start), clamped to ±0.25 by `0x0CC04C`/`50` (not by the definition's Limits). Fastest: 0.001
  per 41 (mode 1) or 17 (mode 0) passes; 0.25 takes 250 steps.
* **Gates** (all must hold or the window restarts): ECT 75..95 °C, |load change| `[63FC]` < 0.012, the AFL
  gate `[7883]` (nine terms, one of them the base pulse above its 300 clamp), `[9709]` == 0, and more
  (`0x034778`, `0x0345A4`).
* **The breakpoints pick the cell that receives each decision, not where the samples came from:** a change of
  cell does not restart the window, so until neighbouring cells are 0.02 apart (20 steps; all are 0.0 after a
  clear) votes gathered in one airflow range can step another range's cell. Moving a breakpoint does not
  cleanly separate learning by airflow.
* **The cells are cleared on a cold start and on any start where word `[36BE]` == 0x4055** (set by `0x05D070`
  from handler `0x098FE4`, request not identified) with `[8EDC]` == 0 — so a warm start can reset AFL too.
* Logged AFL moves in steps of 1/128 = 0.78 %, so about 8 learning steps (≥ ~328 passes) per logged count.
  `[7878]` has seven readers, not one: besides `0x0301E4` (item 115), `0x02782C` ((1 + AFL) × table),
  `0x071AFA`, `0x03D0B8` and three exports — "AFL acts only through the pulse" is not established.
* Learning code, gates, rates and limits are identical in stock, 20.19c and 20.19e; only the breakpoints differ.
  Old labels on these functions (`afl_learning_entry`, `afl_value_update`, `afl_range_selection`,
  `afl_airflow_range_determination`, `afl_cl_active_check`) are replaced.

---

## 117. Power-on RAM: `0xFFFF4000`..`0xFFFFBF9F` is zeroed by DMA on every reset; `0xFFFF2000`..`3FFF` is kept — **CORRECTS `startup_hw_init_analysis.txt:172` and the labels at `0xFFFF0000`/`0004`/`0008`, `0x00AE50`; CLOSES the power-on questions of items 111 and 114, 2026-11-27**

`poweron_state_trace.txt` (1,388 lines; 24 functions from the reset vector to the kernel start).

* `0x010398` stores a zero long at `0xFFFF4000` and programs DMAC channel 0: SAR = DAR = `0xFFFF4000`, DMATCR =
  `0x1FE8`, CHCR = `0x001F0128`. By the SH7058 hardware manual's CHCR table that is auto-request (RS = 11111),
  source fixed (SM = 00), destination incremented (DM = 01), longword (TS = 10), burst (TM = 1): **0x1FE8
  copies of the zero long over 0xFFFF4000..0xFFFFBF9C, on every reset, warm or cold**, after a destructive
  pattern test of that range by `0x010290`, and on both outcomes of that test. Only `0xFFFF5B89` (test result)
  and `0xFFFF5B6C` are written in the range before the kernel starts. Evidence class: bytes + emulated + the
  manufacturer's register table (cited by the trace; not re-read here).
* `0xFFFF0000`..`1FFF` is pattern-tested and restored; **`0xFFFF2000`..`3FFF` is not touched at reset**
  (pre-reset content on a warm start, undefined on a cold one) — that is where the AFL cells (item 116) and the
  warm-start marker `0xFFFF2000` live. `0xFFFFBFA0`..`BFFF` is a boot-block area, not cleared.
* **Consequences:** byte `0xFFFF8EDC`, latch `0xFFFF7FF4`, integrator `0xFFFF7FBC`, gate `0xFFFF69E6`,
  `0xFFFF7A44` and latch `0xFFFF8E66` are all 0 at every kernel start. So the rev-limit freeze gate is 0 on a
  cold start (the open half of item 111), `[7A44]` starts at 0 (~~"0 forever", item 114~~ — it has a writer,
  item 120), and the SPECIAL-exit latch starts clear. For the timing integrator it means `[69E6]` = 0 and `[7FBC]` = 0 at start: if `0x0410D4` runs once
  before `0x026634` sets `[69E6]`, the latch trips at once and `[7FBC]` stays 0 for the drive. That order is
  still not established.
* `0xFFFF0000`/`0004`/`0008` are on-chip RAM (manual: H'FFFF0000..H'FFFFBFFF), not the standby-control
  registers `SH7058_STBCR*` the labels claimed: they hold a **boot watchdog** — limit 183 WDT intervals, the ITI
  count, and an expiry-code byte; if the count reaches the limit before the kernel starts, the ECU halts in
  `0x00FBA4`. Not a calibration and unchanged in all 20 bins, but **a patch that lengthens the boot path before
  `0x00FABC` could trip it.**
* `startup_hw_init_analysis.txt:172` ("RAM clear FFFF0000-FFFFBFFF zeroed") was wrong in range.

---

## 118. The timing terms around the overrun cut: the cut-exit retard `[8028]`, the post-sum bounds of `0x03F00C`, and "Map Switching" scalars that switch nothing — **CORRECTS item 74 (`0x0ADE08`, the `0x041BE4` reset gates) and the labels at `0x03F00C`, `0x0ADAFC`, `0x0ADB38`, `0xFFFF8020`, `0xFFFF7C68`, 2026-11-27**

`overrun_timing_trace.txt` (1,684 lines; 21,935 emulated cases).

* **No decoded term gated on an overrun-cut byte holds timing low through a counted (pedal-lift) cut.** The
  cut-gated term is `[8028]` = min(`[8020]`, `[8024]`) with `[8024]` = 0.0 in practice: on the arm (item 113)
  `[8020]` = record `0x0ADE08`(ECT), then it ramps out at +0.7 per call (`0x0D2C10`), 36 calls from −24.96.
  **Item 74's "up to −16.17°" was wrong: the table reaches −20.04 at 50-60 °C and −24.96 from 70 °C.** Item 74's
  "only live reset gate is engine-speed delta < −20" was wrong too: `[6254]` == 0, (`[65C5]` != 1 and `[5E94]` <
  4) and `[6634]` < −20.0 are all live. `[8028]` reaches the logged timing only on `0x03F368`'s sixteen-term
  sum path. Table and ramp are identical in stock, 20.19c and 20.19e — **they are the lever for the post-cut
  timing dip at ~1800 rpm exits**, and nothing else.
* **The 20° plateau logged through most coasting cuts** matches the 20.19c "Base Timing Idle Minimum" cell
  (`0x0ADB38`, 20.08 from 1800 rpm) feeding the `[85D7]`-gated blend in `0x03FBBC`: a closed-throttle
  mechanism, not a fuel-cut one — **a hypothesis**, open-holes #13. `0x0ADB38` is a 1-D rpm table used as a
  speed-gated floor max(`[7F28]`, ·) at `0x03FCA2`, not a "primary base timing map".
* **`0x03F00C`** (was `task49_base_advance`) writes the bounds applied after the timing sum: caps `[7EC0]`/`[7EC4]`,
  subtrahend `[7EC8]`, floor `[7EE4]`. `0x0ADAFC` is the `[7EC4]` cap against a count and `0x0ADB10` the `[7EC8]`
  subtrahend against `[620C]` (both 1-D; not "base advance maps"). **The `[7EC0]` cap's LOAD (`0x03ED56`, down to
  −2.07) is a live timing-lowering bound that is not cut-gated; whether it engages on the car is not
  established** — do not tune against it until its inputs are decoded or logged.
* **"Map Switching" scalars that switch nothing:** `0x0D2A40`/`44`/`50`/`54`/`58`/`5C`/`60`/`64`, `0x0D2A9C`, `0x0D2AA0`,
  `0x0D2ABC` and `0x0D29AC` (project-invented names, CLAUDE.md) are all consumed by `0x03F00C` as cap gates, ramps
  and decays — e.g. `0x0D2ABC` is the per-call decay of `[7EC8]`, `0x0D2A60`/`64` the +0.7 ramp of the `[7EC0]` cap.
  Names wrong, stored values right.
* `0xFFFF8020` is the overrun-retard block (written only by `0x041BE4`/`0x041A7E`/`0x041954`), not a knock/FLKC
  workspace; `0xFFFF7C68` is the OR of eleven cut bytes (the ladder's `[7C9D]` first), not an engine status.

---

## 119. The census counted 52 things that are not functions and missed the head of one that is — **CORRECTS the function count of items 105-114 (5,146 → 5,095) and item 114's two "not fixed" tooling notes at `0x01FE46`, `0x0BE914`, `0x09A004`, `0x003B2E`, 2026-11-28**

Batch 5 step 0 (script work, no agents). `scripts/mapping/function_census.py`; every figure below is from
the regenerated `disassembly/maps/function_census.json` and from a before/after comparison of the reached-code
sets.

**What was wrong.** The census accepts a "pointer seed" when an aligned long looks like a pointer to clean
code. It judged that before most of the code was known, and it went wrong three ways:

* **Constants and text read as pointers.** `0x00020000` (79 places in the image), `0x00008000`, an ASCII digit
  table ("..12" = `0x00003132`). Each lands inside a real function and splits it: `0x020000` split `0x01FE46`
  (221 → **559** instructions, item 114), `0x008000` split `0x007FDC`.
* **Two instructions read as a pointer.** `nop` followed by anything is `0009 xxxx`, i.e. "address
  `0x0009xxxx`": boot-block code that had not been reached yet supplied 13 such seeds into `0x094F26`..`0x09E708`
  (`0x00145C: 0009 8834` → "`0x098834`"). They split `0x09E218` (5 → **576**), `0x094D44` (241 → **514**),
  `0x0992A4` (39 → **272**), `0x079F8E`, `0x0987B6` and nine more; 13 `tailbra` entries existed only because of them.
* **A pointer table decoded as code.** The five longs at `0x0BE914`..`0x0BE927` (`0x0BEBC0`, `0x0BEC4C`, `0x0BEC78`,
  `0x0BEBF0`, `0x0BEC1C` — the 2-D lookup's per-type handlers) decode as `rts` + `mov #imm`, and the orphan pass
  had filed them as five two-instruction functions.

Separately, the 16 dispatch-table targets `0x003B2E`..`0x003B6A` are the rungs of one unrolled copy
(`0x003B2A`, entered by a computed jump and falling through rung to rung): case labels, not functions.

**The one real loss the false seeds were hiding:** `0x09A004` (94 instructions) is a real handler, referenced
from the command table at `0x09B800` / `0x09B908`. A false seed at `0x09A02C` covered its tail first, so the walk
from its true entry ran into committed code and was refused; only 73 of its instructions were ever counted.

**The fix.** The evidence against a seed is only complete once the descent has finished, so `census()` now
re-runs the descent until no seed is found false (3 passes, about 45 s). `false_seeds()` rejects a pointer seed
that is a delay slot, that the code before it falls into, that a conditional branch targets, or whose "pointer"
sits inside reached code; it rejects an orphan that is nothing but a run of entry pointers. Everything one pass
decoded as code cannot supply a pointer in the next (which stops the `0009 xxxx` seeds replacing one another),
and a rejected *pointer* to an address no longer stops the orphan pass from accepting a function there.
`demote_case_labels()` drops table targets that are fallen into. Before/after reached code: 10 false
"instructions" gone (the table), 21 real ones gained (the head of `0x09A004`); nothing else moved.

| | before | after |
|---|---|---|
| functions | 5,146 | **5,095** (52 false entries gone: 18 pointer seeds, 16 case labels, 13 consequent tail-branch entries, 5 table "orphans"; 1 real entry found) |
| instructions | 286,163 | 286,174 |
| functions ≥90% listed / ≥90% analysed | 995 / 830 | 977 / 812 (merged functions are larger; analysed instructions unchanged at 42,104 = 14.7%) |
| never touched | 3,975 | 3,944 |
| indirect call sites left unresolved | 273 | 220 (walks now start at true entries) |

**The descriptor set.** `function_census.py` (and so `fn_dump.py`) took its record addresses from
`coverage_map.scan_descriptors`, which is the high-PRECISION scanner: it demands the exact contiguous layout and
by design misses every record that shares an axis with a neighbour (818 records). That is right for the
verification registry, which must stay independent of `descriptor_map.txt` — **item 114 was wrong to call it a
disagreement to reconcile.** The census now uses the UNION with `scan_descriptors.scan()` (the 1,094 of item 60):
**1,095 records**, since the high-recall scanner in turn misses `0x0ABF70`, a 2-D record with a one-point axis
(11 × 1). No record of either set overlaps reached code. Distinct records referenced from decoded functions:
725 → 982; `fn_dump` now tags `0x0AAE00` / `0x0AAE50` (and 275 others) as `DESC` with their geometry instead of
plain ROM.

**Left as they are:** `disassembly/maps/stub_classes.json` (its class numbers are cited by the two stub trace
files; 16 of its members are the demoted rungs, whose `copy_Nlongs` labels remain valid as labels), and the
high-recall scanner's own rule (changing it would move the 1,094 census and everything generated from it).
Pointer seeds that are case labels but are NOT fallen into (a `bra` ends the case before them) cannot be told
from functions by these rules; 73 pointer-seeded entries remain.

---

## 120. Function programme batch 5: tip-in, requested torque, idle speed, coasting timing, OL enrichment, start-up order and the learned-state clear decoded — **CORRECTS item 114's "`0xFFFF7A44` has no writer" (it has: `0x0371E6`), and the labels at `0xFFFF895C`, `0xFFFF7D68`, `0xFFFF7F74`, `0x040516`, `0x09ED90`, `0x09EDEC`, 2026-11-29**

Nine clusters, same method as items 107-114 (blind trace from `fn_dump.py` → independent reviewer with its
own emulation → settle; tip-in, base timing and requested torque also got a fourth, independent audit). The
first run stopped at a usage limit after all nine traces and reviews; the seven missing settle passes and three
audits were run separately from the journal. Files in `disassembly/analysis/`, all verifier clean; emulation
in `scripts/trace/emu_<cluster>.py`, all exit 0 when re-run at integration:

| cluster | file | instruction lines | contracts |
|---|---|---|---|
| tip-in enrichment `0x03A684` to the injector driver (item 121) | `tipin_enrichment_trace.txt` | 1,998 | 6 |
| base timing `0x03FCA2` and the pedal-released flag `[85D7]` (item 122) | `base_timing_trace.txt` | 1,555 | 4 |
| pedal to requested torque `0x0BCEA4` | `requested_torque_trace.txt` | 3,345 | 6 |
| OL enrichment `0x03606C`, and `0x039B1E` (item 123) | `ol_enrichment_trace.txt` | 1,003 | 8 |
| idle speed target `0x050E0C` | `idle_speed_trace.txt` | 2,595 | 6 |
| the other readers of AFL and AFC (`0x02782C`, `0x071AFA`, `0x03CD4A`) | `afl_other_readers_trace.txt` | 1,970 | 8 |
| start-up order: task 10, task 6 and the kernel | `startup_order_trace.txt` | 1,193 | 11 |
| bytes `[415C]`/`[65F6]` and word `[36BE]` (item 124) | `flags_415C_36BE_trace.txt` | 2,134 | 17 |
| `0x040528`: the idle ignition offset | `timing_040528_trace.txt` | 1,131 | 19 |

The tracers made 328 claims; reviewers confirmed 290, refuted 1, called 36 imprecise and 1 unsupported, and
reported 52 omissions. Spot-checked again at integration from the bytes: the pointer store of `[7A44]`
(`0371CA`..`0371D2`, `03723E`/`03725A`/`03725E`), the coasting-floor table and its speed gate in three bins, the
overrun resume table and the idle targets, and the OL delay word `0x0CBC62`. Code analysed: **42,104 → 55,327
instructions (14.7% → 19.3%)**; listed 49,418 → 61,422 (17.3% → 21.5%); functions ≥90% analysed 812 → 994
(on the census of item 119).

### `[0xFFFF7A44]` has a writer — item 114 was wrong

Item 114 (and items 111/117 after it) said the FFB addend `[7A44]` "has no writer ... the − `[7A44]` term is
0.0". **Wrong.** `0x037186` builds the address as `r14 − 40` with r14 = `0xFFFF7A6C` (`0371CA: 64E3 mov r14,r4`,
`0371CC: 74D8 add #-40,r4`) and `0x0371E6` stores through it (`0371F6: 6E43 mov r4,r14`; `03723E: FEFA fmov.s
fr15,@r14`). No literal `0xFFFF7A44` sits next to a store, which is why four searches missed it. **A writer search
that finds nothing is a lower bound, not a result** — the caveat was written down each time and then ignored in
the conclusion.

* `[7A44]` = 100 · `[7D68]` · `[7A48]` (or min(100·`[7D6C]`·`[7A48]`, 0.5), or 0), `[7A48]` = clamp(lag(`[69F4]` /
  `[63C4]`), 0, 0.125). `[7D68]` (was `throttle_delta_pos`) is a 0..0.25 value stepped by `0x03D23A` from two lags
  of the ratio `[7D58]` = base pulse ratio − AFL − `[7AE4]` (`0x03D0B8`); it is 0 after every reset.
* So AFC acts on fuel twice: directly, as a factor of the pulse (item 115), and slowly through `[7D68]` → `[7A44]`
  → the FFB sum (subtracted) and the closed-loop target sum (`0x033D1C`: `[77E4]`, when `[7A44]` ≥ 0.05). The
  second path is inert until `[7D68]` has been stepped up. `[7A44]` is never negative, so it cannot add to the
  transient FFB excess (item 123).
* Logged AFL's other reader `0x02782C` scales the upper limit `[6A04]` of a stepped fraction `[69FC]` (was
  `ect_input_float`) — a PWM-fraction chain that looks like evaporative purge (not proven; the P0441/P0458/P0459
  enables are 0 in 20.19c/e). `0x071AFA` forms `[97B0]` = max(`[653C]` − `[77C8]` + AFC + AFL, 0) for monitors.
* `0x09ED90` / `0x09EDEC` had their polarity reversed in the labels: the first SETS and the second CLEARS the
  index bit in the kept array `0xFFFF3836`.

### Pedal to requested torque (`0x0BCEA4`)

`[85B8]` = min("Requested Torque Limit A (Per Gear/Engine Speed)"(`[679C]`, gear `[6810]`), "Requested Torque
(Accelerator Pedal) SI-DRIVE **Sport**"(pedal `[64D8]`, `[679C]`)), every pass of task 9, in stock, 20.19c and
20.19e. **The SI-DRIVE selector never selects:** the only stores found to the selector bytes `[5DB5]`/`[5DB8]`
write 0, so the Sport map with Limit A is always used and the Intelligent and Sport Sharp maps are looked up and
discarded. In stock that does not even depend on the selector (the three maps are identical and Limit A equals
Limit B); in the tune a non-zero selector could only remove the 350 clip in gears 4-6. **Edit the three maps
together and keep Limit B equal to Limit A**, or that stops being true. After the map come a rise ramp, a decay
and caps: `[8558]` is the value other code uses (the "Target Boost_" axis among them, item 121), not the map
output. The engine speed that indexes the maps, `[679C]`, is formed by a different branch while the rise ramp is
holding the request back; how far it then differs from `[6624]` is not established.

### Idle speed target (`0x050E0C`) and what the overrun resume threshold really is

`[0xFFFF895C]` (was `injector_data`) is the **final idle speed target in rpm** (`0x0517A0`: the "Idle Speed
Target A/B/C/D" chain with floors, plus a stored offset `[8960]` in 25-rpm steps kept across warm resets).
`0x03AB94` adds it into the overrun fuel-cut resume threshold: **resume = "Overrun Fueling RPM Resume
Threshold"(coolant) + `[895C]` + S.** So that table is a margin above idle, not an rpm: warm, 20.19c/e resumes at
1000 + 800 = **1800 rpm** + S, stock at 300 + 700 = 1000. Raising an idle target raises the resume speed by the
same amount. `[8910]` (was `ignition_system_state`) is the idle-feedback enable. Table B is used only with latched
coolant ≥ 119 °C on the after-start arms.

### Start-up order: the timing latch does not trip by accident

`0x04AA58` runs only as the body of task 6, and task 6 cannot run before task 10 has finished: the kernel start
queues only ids 0 and 10, task 10 has the top index, nothing that becomes ready can preempt it, and the interrupt
mask is 13 from `0x00DF1E` to `0x00E150` with every source but the boot watchdog at priority 0 (emulated on the
real kernel). Task 10 calls `0x047C40` as call 53, and `0x047C40` calls `0x026634` (`[69E6]` := 1) as call 36 of
263. **So `[69E6]` is 1 at the first `0x0410D4` call on every normal start, and item 111's latch `[7FF4]` does
not trip merely because of ordering.** Whether the integrator then rises still depends on coolant and `[63D4]`;
the log of `0xFFFF69E6`/`7FF4`/`7FBC` from key-on is still what settles it.

Activation, from the task records and the event table: `0x04907C` is call 6 of task 9, every 8 ticks; `0x049CF0`
every 32 ticks, `0x04A03E` every 64 (handlers of events 7 and 8 inside task 12); **`0x04AA58` and `0x04A94C` are
crank-synchronous** (task 6 / task 5, posted from the engine-position interrupt, one step per 30° of a 720° cycle),
not time-based. The tick length in ms is still not in the bytes.

### `0x040528`: an idle-speed ignition offset nobody had listed

`[0xFFFF7F74]` (was `blend_correction_C` / `gbr_tim_7F74`) is the fourth term of the timing sum: an offset from
idle-speed error, live only with byte `[6254]` == 1, engine speed in 300/400..2300 rpm and vehicle speed under
14/20 km/h. Until rpm first drops below the idle target it retards up to 4.53° with overshoot; after that it
follows (lagged rpm − rpm): **−8.59..+6.56°, advancing when rpm sags below its own average and retarding when it
flares.** No byte differs between stock and the tunes. Two 9×9 records and one multiplier in it are dead with the
shipped scalars. The six records are candidates for the base definitions "Ignition Timing Compensation Idle
Target ..." (not tied by address). `0x040516`/`0x040520` (`task34_timing_throttle`, `task34_throttle_calc_sub`)
read no throttle, MAF voltage or injector quantity; `ignition_timing_analysis.txt:219-296` is wrong on the
function's inputs, output and constants.

### Tooling

* The census misses call edges made by a tail `bra` out of a thunk (`0x03605E` → `0x03643A`, `0x007716` →
  `0x00718A`); callers lists are lower bounds there.
* `find_writers` marks a real store at `06FCF2` "LIKELY NOT A REAL WRITER" because the region map files the block
  as float data.

### Labels

120 new records (item 120) in `disassembly/maps/decoded_labels.json` (1,684 in all, 1,365 functions); 40 more
names retired (393 in `RetireStaleLabels.java`). **Run `RetireStaleLabels.java` before re-importing.**

---

## 121. Tip-in enrichment is extra injector time handed to the driver, and one gate decides whether it ever fires — **NEW, 2026-11-29**

`tipin_enrichment_trace.txt` (1,998 lines; audited).

* **Where it enters fuelling:** nowhere in the pulse-width computation and nowhere in the FFB sum. `0x03A684`
  (task 9) hands the amount straight to the injector driver (`0x00DCE4` row 7 → `0x04AF88` → `0x03DC46` →
  `0x03DCB6` → `0x00A280`), for each channel that is not cut by `[7D80]`. On an idle channel it is a pulse of its
  own, `(A·4 + latency) >> 4` in the same register as a normal pulse; on a channel that is injecting or armed,
  the same amount lengthens that pulse. So A is in the units of the synchronous pulse width (0.001 ms by the
  definitions' scalings).
* **Trigger:** `[62E4]` ≥ 0.85 ("Minimum Tip-in Enrichment Activation (Throttle)"), where `[62E4]` = throttle
  PLATE angle `[62DC]` now minus the plate **two task-9 passes earlier** — not the pedal, and not "current minus
  last" as the definition text says. One step is therefore seen on two consecutive passes.
* **Amount:** A = "Throttle Tip-in Enrichment B"(`[62E4]`) × "Compensation (RPM)" × "Compensation (Boost Error)"(max(
  atmospheric pressure, boost target) − manifold pressure) × "Compensation C (ECT)" × D × K, with D = K = 1.0 (their
  tables are 1.0 everywhere in every bin). Issued only when A ≥ "Minimum Tip-in Enrichment Activation" (250 = 0.25
  ms on the base table's scale; stock 330 — the definition's ×0.004 scaling displays it four times too large).
* **A and B tables:** byte `[844F]` selects them and its only writer stores 0, so this calibration reads the **B**
  base, the **B** counter and cumulative thresholds and "Compensation **C** (ECT)". The A tables and "Compensation B
  (ECT)" are not read. They hold the same data today, so nothing differs — but an edit to an A table alone would do
  nothing.
* **Limits:** at most 5 pulses in a row (stock 3), then nothing until 22 passes without one; a cumulative plate
  change of 23.0 also stops it. Cleared by a closing plate. While byte `[65F6]` == 1 (engine stopped, item 124)
  the five-pulse cap is lifted.
* **THE GATE THAT MATTERS (G3): no tip-in pulse while byte `[0xFFFF6254]` != 0.** `[6254]` is rewritten every pass
  by `0x01DAAE`: it is 1 while the plate is at its idle position with the pedal target at zero, and clears when
  the pedal target is non-zero and the plate has opened past idle + 1.09. **But in an "override" state — bytes
  `[62A8]`, `[62A9]` and the kept byte `[2170]` all zero — `[6254]` is forced to 1 on every pass and tip-in never
  fires**, except for two passes when a plate-substitute fault flag (`[972C]`/`[972D]`) comes on. What `[2170]`
  is, and so which state the car is in, is **not established** (no definition names it).
  **Log `0xFFFF6254` (with `0xFFFF972C`/`972D`) before crediting or tuning tip-in**: if it reads 1 with the
  throttle open, tip-in enrichment is not happening on this car at all.
* Stock → 20.19c: activation 330 → 250, counter threshold 3 → 5; 20.19e = 20.19c.

---

## 122. The 20° coasting plateau is "Base Timing Idle Minimum", switched by the pedal-released flag `0xFFFF85D7` — **CLOSES open-holes #13; CONFIRMS item 118's hypothesis; CORRECTS the label at `0xFFFF85D7`, 2026-11-29**

`base_timing_trace.txt` (1,555 lines; audited).

* `0x03FCA2` writes `[7F18]` = min(max(B, "Base Timing Idle Minimum"(rpm)), 69.65) + an after-start addition,
  the max applying only at or above the enable speed `0x0D2ADC`. B is the idle base (11.99 warm). In 20.19c/e
  the table is 11.99 to 1200 rpm, 14.10, 16.21, then **20.08 from 1800 rpm**, and the enable speed is 8.05 km/h
  (5 mph). Stock: 17.97 / 20.08 / **23.95**, enable 4.0 km/h. (Checked in three bins at integration.)
* `[7F18]` reaches the timing sum through the blend weight k = `[7F10]` (`0x03FBBC`): k steps toward 0 while byte
  `[85D7]` == 1 and toward 1 otherwise, about 65 calls end to end. At k = 0 the first term of the sum is `[7F18]`
  instead of the Cruise/Non-Cruise base maps. **So a coast with the pedal released above 8 km/h runs at the
  table value: 20° above 1800 rpm.** It is a closed-pedal mechanism; the fuel cut has nothing to do with it.
  To change coasting timing, edit "Base Timing Idle Minimum" (and `0x0D2ADC` for the speed below which it stops).
* **`[0xFFFF85D7]` is the accelerator-released flag** (was `fuel_system_state`): `0x04FBE0` latches when the
  pedal-equivalent `[8584]` is below 0.001 for one pass and sets the flag on the third pass while it stays below
  0.252. The same byte gates the SPECIAL lambda target at standstill, the overrun ladder and the timing
  integrator's window B.
* **New, and it matters for reading knock logs:** FBKC (`0x04438C`) takes its relax exit whenever k is off 1.0 —
  no knock steps, `[81F0]` relaxing toward 0. That holds through every pedal-off coast **and for about 64 calls
  after the pedal is pressed again**. FBKC is blind for that stretch of a tip-in after a lift.

---

## 123. OL enrichment `0xFFFF798C` never exceeds its map; the "AFL Ramp Rate" is the OL enrichment ramp; two OL maps are dead — **CORRECTS items 93 and 95 and the definition names at `0x0CE5A4` and `0x0CCDA0`; narrows open-holes #12 to one term, 2026-11-29**

`ol_enrichment_trace.txt` (1,003 lines).

* `0x03606C`: with the gate open (`[79C2]` ≥ delay word `[79C4]`), target = max(map cell, throttle floor, pedal
  floor) × `[79A0]`, and `[798C]` = min(`[798C]` + step, target) while ramping up, else the target itself. **It
  can exceed map × `[79A0]` only through the throttle floor (0.109 above plate 73.4), and it follows a falling
  target at once.** With `[7A44]` ≥ 0 (item 120), the post-start terms and the rest excluded (item 114), **the only
  addend left that can supply the transient FFB excess is `[73B4]`** — open-holes #12 now needs only the log.
* **The map actually used** is "Primary Open Loop Fueling (KCA Alternate Mode)" (`0x0AD674`), or the "(Failsafe)(KCA
  Alternate Mode)" map (`0x0AD690`) when `[3234]` is below `0x0CC16C` (0.5 in the tune, 0.35 stock). **"KCA Additive
  B Low", "KCA Additive B High" and "(Failsafe)" are never read** on the shipped path (byte `0x0D299B` = 0, byte
  `0x0CBBF2` = 90, all bins) — editing them does nothing.
* **The CL→OL delay is 0 in 20.19c/e** (word `0x0CBC62`: 750 stock, 0 tuned), so OL enrichment starts as soon as the
  map cell passes `0x0CC170` (0.0637), ramping from 0 at the step table.
* **That step table, `0x0AD090` (data `0x0CE5A4`), is the OL enrichment ramp rate.** Its one consumer adds it to
  `[798C]` under a min with the target; nothing AFL-related reads it and nothing decays. Item 93 renamed the
  label from `OL_Enrich_RampRate_Desc` to `AFL_RampRate_Desc` — the wrong way — and the definition name "AFL Ramp
  Rate (CL to OL Transition Speed)" and its description are wrong for this ROM (item 112's class; `VERIFIED-BOTH`
  covered bytes only). "CL to OL Enrichment Threshold (MAF)" at `0x0CCDA0` is really the six-cell data of the
  throttle floor record `0x0AC5D0`. The XMLs are not edited here (owner decision, open-holes #14).
* **Item 95 was wrong that the 930.0 trip is "not a control path":** its store at `03682C` zeroes the delay word
  `[79C4]`, which opens the OL gate at once (in stock; the tune's delay is already 0).
* The five records `0x0AD674`..`0x0AD6E4` are OL fuel maps, not "intake cam advance" descriptors. `[7990]` caps
  `[798C]` from above (`0x0BE970` is min) — two more unswept leftovers of the BE960/BE970 swap.
* `0x039B1E` writes an engine-speed-step flag `[7BE1]` (threshold flat 19.92); it touches no fuel directly but can
  pull the closed-loop target clamp `[7BDC]` from 1.05 to 0.95.

---

## 124. A scan-tool "clear codes" wipes the learned values at the next start; `0xFFFF65F6` is "engine stopped" — **CORRECTS item 116's "request not identified" and the label `cl_active_flag` at `0xFFFF65F6`, 2026-11-29**

`flags_415C_36BE_trace.txt` (2,134 lines).

* **Word `[36BE]` = 0x4055** is set by the handler of diagnostic **service 0x04 (clear diagnostic information)**,
  `0x098FE4`, reached through the service dispatcher `0x09CA18` (taken while `[B450]` == 0), or by a write of 0x40
  to index 0x060. At the next start that passes `0x04793C`'s checks, `0x047C40` then runs `0x048732`, which resets
  **the four A/F-learning cells to 0, the ignition advance multiplier to "Advance Multiplier (Initial)", the
  fine-correction (FLKC) grid to 0**, and most other kept state — not the whole block: about 1,100 never-written
  bytes survive, and 1,560 bytes are reloaded from an external image when its checksum is valid. **So a log taken
  after clearing codes starts from unlearned AFL, IAM and FLKC**, without a battery disconnect.
* **Byte `[415C]`, and its copy `[65F6]` that the rest of the ECU reads, means "no engine-position interrupt has
  arrived lately":** set at every start and when a hardware timer flag comes up, cleared by the position
  interrupt. Read as ENGINE STOPPED (key on and not cranked, or stalled) — an inference resting on the timer being
  the "no crank edge" compare. It is not a closed-loop flag. That fits everything gated on it: re-seeding airflow
  and load, resetting AFC's bounds, re-arming the after-start pulse floor, zeroing OL enrichment.

---

## 125. Function programme batch 6: boost control, AVCS, the timing sum, the tip-in gate, throttle and idle air, the misfire monitor, a hold controller, the map speed — **NEW, 2026-11-29**

Eight clusters, each traced blind, refuted, settled; boost control, AVCS and the timing sum also audited
(the boost and timing audits were re-run after a usage limit). Every file is verifier-clean and every emulation
script exits 0, re-run at integration. Items 126–133 are the findings.

| key | file | lines | item |
|---|---|---|---|
| `boost_control` | `boost_control_trace.txt` | 3,215 | 126 |
| `avcs_target` | `avcs_target_trace.txt` | 6,745 | 127 |
| `timing_sum` | `timing_sum_trace.txt` | 3,717 | 128 |
| `tipin_gate` | `tipin_gate_trace.txt` | 2,706 | 129 |
| `throttle_plate` | `throttle_plate_trace.txt` | 6,209 | 130 |
| `fn_077FA0` | `fn_077FA0_trace.txt` | 4,589 | 131 |
| `fns_01AF24_01991A` | `fns_01AF24_01991A_trace.txt` | 4,128 | 132 |
| `rpm_679C` | `rpm_679C_trace.txt` | 3,176 | 133 |

### Figures

Code analysed: **74,503 instructions = 26.0%** (55,327 = 19.3% after batch 5); listed 79,278 = 27.7%. Functions
≥90% listed / partly / untouched: 1,404 / 198 / 3,493, of which 1,270 are ≥90% analysed. Labels: 4,229 addresses
(2,952 ROM + 1,277 RAM), 875 `[DECODED]` (21%), 438 `[UNVERIFIED]` (10%); 1,951 of 5,095 functions labelled.
Verifier: 99.97% of 105,894 lines, 0 known errors.

### Labels

405 records from this item in `decoded_labels.json` (2,068 records in all), applied by
`sync_decoded_labels.py`; `RetireStaleLabels.java` now removes **488** names. Kept existing names at `0x01DAAE`,
`0xFFFF6258`, `0xFFFF5D8C`, `0xFFFF5D94` and `0xFFFF6624` (`rpm_current`). 95 newly retired names were wrong
subsystems outright: the misfire monitor filed as EGR, the throttle motor target as knock, the wastegate duty as an
SSM evaluator, a hold controller as ADC processing, the DTC set/clear pair swapped.

### Lesson carried forward

**"No writer found" failed again, twice** (`[62A9]`, item 129; and the boost audit's discovery that the cut byte
reaches the duty through a DTC record, item 126). Both went through a pointer record or an indirect path. The
protocol rule from item 120 stands: a writer search is a lower bound.

---

## 126. Boost control decoded: an 80 % duty cap, Turbo Dynamics only above a 12-psi target, and the boost-limit cut also zeroes the duty — **NEW; CORRECTS the labels at `0x013D58`, `0xFFFF5C98`, `0xFFFF4138`, `0xFFFF5D14` and the axis names of five `desc_*` records, 2026-11-29**

`boost_control_trace.txt` (audited). The runner `0x01383C` runs in the 64-tick task `0x04A03E`.

* **Duty law** (`0x013D58`): limit `[5CC4]` = clamp("Max Wastegate Duty_" × A × B × C, 0, **"Max Wastegate Duty Limit
  Post-Compensation"** = pool float `0x014004`); duty `[5C98]` = clamp("Initial Wastegate Duty_" × A × B × C + P + I,
  0, limit), A/B/C being the compensation tables. **The cap is 80.0 in 20.19c/e (90.0 stock), so every Max
  Wastegate Duty cell above 80 acts as 80.** `[5C98]`/100 goes to the PWM setter `0x005C2E`; the period word
  `0x0C009E` is 10,000 counts (16,375 stock), frequency in Hz not established.
* **Turbo Dynamics** (`0x013B98`): P = table(boost error) × an **intake-air-temperature** factor (records
  `0x0AA888`.. are fed `[6364]`, not ECT). P and I are 0 whenever target − atmospheric `[5CA4]` is below
  `0x0C0BD4` (620.6 mmHg ≈ 12 psi in 20.19c/e; stock 210) — and between 12 and 13 psi the gate keeps its previous
  state. In 20.19c/e I steps DOWN for any error below +0.1 psi (negative activation tested first), has a +5
  ceiling, cannot grow while the duty sits on its limit or above 4 psi of error, and is zeroed by every lift
  (`[85D7]`).
* **Eight disables zero duty, P and I** — pedal released, engine stopped, the IAM latch `[5D07]`, and DTC bytes
  `[9718]`/`[971A]`/`[9707]`/`[9721]`. **The audit found that the boost-limit fuel cut (`0x03BD38`: 63 consecutive
  32-tick passes over "Boost Limit (Fuel Cut)_", hysteresis 168) also zeroes the duty in the same 64-tick pass**,
  through `0x08DBC0` → DTC record 57 → `[971A]` (checked from bytes at integration). The duty restarts from I = 0.
* **A duty monitor can switch the duty off** (`0x08DA2C`, audit): five calls with duty < 75 or ≥ 25 under
  status `[97F9]` set DTC records 55/56, which also raise `[971A]`. Whether those enables are on in the tune is
  not established. (**On, on any running car: item 141**; the monitor runs every 128 ticks, not every 8.)
* **Dead levers on all three images:** "Boost disable during fuel cut" (its rpm threshold is 12,800), the 1st-gear
  target compensation (1.0), the cap ramp, and the alternate branch behind byte `0x0C0BAC` (0).
* `0x013D58` was `ssm_fuel_state_evaluator`, `0xFFFF5C98` `peripheral_control_GBR`, `0xFFFF4138`
  `baro_correction_factor` — all wrong.

---

## 127. The intake cam target is the blended Cruise/Non-Cruise map, parked at 9.36 % duty until four conditions hold — **NEW; CORRECTS the labels at `0x03FFD6`, `0x00C33E` and `0xFFFF683C`, 2026-11-29**

`avcs_target_trace.txt` (6,745 lines; audited). The first AVCS code anyone here has decoded.

* **Target** (`0x062C42`): raw = max((1−w)·"Intake Cam Advance Angle (Cruise)" + w·"(Non-Cruise)" + record
  `0x0AF910`·coolant table, 0) on load `[63F8]` × rpm `[6624]`, w = `[90A8]` (the blend ratio of item 38); then ×
  a coolant table and + an offset, stored to `[9244]`/`[9248]`. It is forced to 0 while the pedal is released
  (`[85D7]` == 1) below a speed threshold, or while a gate byte is set. The runner `0x06291E` zeroes every cam
  cell while cranking/stalled or while the enable byte `[9126]` == 0. **No rate limit as shipped**: the first lag
  stage has k = 1.0. The Cruise and Non-Cruise maps are identical in 20.19c/e, so w does nothing there beyond
  float rounding (≤ 1.9e-6°).
* **Duty** (`0x061FEA`): parked at 9.36 % (`[0DA010]`) until the feedback terms are active, which needs coolant
  ≥ 60 °C, word `[67EC]` (task-9 passes since cranking ended) ≥ 1250, the base angle learned, and target > 3° or
  rpm ≥ 3000. Then duty = clamp(hold + feedback term + kick, 9.36, `[0DA014]`). The PWM period is 6,666 counts.
* **Ignition link, inert today:** `0x03FFD6` (was `task31_timing_blend_ratio`) is not a blend ratio. It holds the
  weight `[7F3C]` = 1.0 until the cam feedback has been active once in a run (and whenever the cam code byte is
  set), and with that weight base timing is capped at min(Primary, "Base Timing Reference (AVCS related)").
  Primary and Reference are identical in stock, 20.19c and 20.19e, so nothing happens now. **Edit a Primary base
  timing map and its Reference twin together**, or a raised Primary cell is not delivered until the cam loop first
  engages.
* **Logging:** the target is also packed as one byte, `0xFFFF688B` = whole degrees + 40 (64-tick refresh); actual
  position is beside it at `0xFFFF6889`.
* `0x00C33E` (was `map_sensor_calibration`) writes the PWM period word `0x0C00D2` to four peripheral and four RAM
  words; `0xFFFF683C` is a packed snapshot of 58 live quantities (`0x0243B6`), not ADC data.
* The three cam-monitor families and their thresholds: item 140. Not established: whether more duty means more
  advance.

---

## 128. Logged timing = base map + coolant + intake air + knock-advance-max × IAM (+ FBKC + FLKC); the Cruise/Non-Cruise weight is NOT inert in 20.19c — **NEW; CORRECTS the `task*_timing_*` labels at `0x03F368`, `0x04004A`, `0x042D54`..`0x044296`, 2026-11-29**

`timing_sum_trace.txt` (audited). `0x03F368` (761 instructions) sums and clamps the four slots `[7E90..7E9C]`;
`0x04004A` forms the base term `[7F0C]`.

* **In steady warm driving logged timing is base map + coolant term `[7F68]` + intake-air term `[7F6C]` + "Knock
  Correction Advance Max" × IAM (+ FBKC, FLKC).** In 20.19c the knock-advance records add 5.27° from load 1.2 up
  (7.38° in the top two load columns) and 0 up to load 0.94, so a base-map edit appears in the log offset by that
  amount. Worked example 14.80 − 1.76 + 5.27 = 18.3, logged 18.5; a 20.19c log agrees within 1.0° in 98.7 % of
  steady samples.
* **The Cruise/Non-Cruise weight `[90A8]` matters in 20.19c/e although the four base maps are equal:** the two
  knock-advance records carry the same data on different RPM axes (Cruise re-axed 1900..3700 vs 2000..7600). That
  moves timing by up to 0.79° at load above 3.53 between 3000 and 4400 rpm. **Align those two axes if that is not
  intended.**
* The "Reference (AVCS related)" maps are a one-sided cap that does nothing while they equal Primary (item 127).
  The per-gear timing tables do nothing (multiplier `0x0D2D48` = 0.0). "Timing Compensation B (IAT)" adds at most
  `0x0D2CD8` (1.0) and only below IAM 1.0. The fixed 4.0° idle chain lasts at most 10 calls.
* **Audit:** the timing-vs-reference monitor `0x02BB10` (157 consecutive exceedances of 6.0°) judges only while
  the integrator `[7FBC]` ≥ 6.0. With `[7FBC]` latched at 0 (item 111) it never counts, so the extra knock advance
  cannot trip it unless `[7FBC]` comes alive — log `0xFFFF7FBC` and `0xFFFF6BE5` on a cold start.
* Several "Map Switching ..." scalars at `0x0D2A0C`..`0x0D2A38` are thresholds of the idle chain and diagnostic
  modes, not map switches (item 38's class).

---

## 129. The tip-in override is a start-of-run state the code ends by itself — **CORRECTS item 121's "possibly permanent"; narrows open-holes #15 to a log; CORRECTS `tipin_enrichment_trace.txt`'s "no writer of `[62A9]`", 2026-11-29**

`tipin_gate_trace.txt` (2,706 lines).

* The forced state of item 121 (bytes `[62A8]`, `[62A9]`, `[2170]` all zero) is how every run **starts**. It ends
  normally on the ninth task-9 pass: `0x01F148` stores word `[2170]` = 0x01FE and byte `[62A8]` = 1 once u16
  `[8C98]` ≥ 8 — and `[8C98]` counts passes with byte `[65A9]` == 1, which follows bit 1 of external-device
  register 17 (`0x022CB6`; the ignition switch is a reading, not established).
* **A second gate was missing from item 121:** the init `0x01DA98` sets byte `[0xFFFF6252]` (and `[6253]`, `[6254]`,
  `[6255]`, `[6259]`) to 1, and `[6252]` falls with the first plate target above zero (`[844E]` == 0). In 20.19c/e
  any requested-torque ratio above zero does that; in stock the Cruise plate table's 0.0 cell at (800 rpm, ratio
  0.05) delays it at idle.
* After both, `[6254]` is the plate-low latch of item 121. **So tip-in enrichment should be live on the car.** What
  remains is the log: `0xFFFF6252`, `0xFFFF6254`, `0xFFFF2170`, `0xFFFF6258`, `0xFFFF844E` from key-on through the
  first pedal press.
* `[62A9]` HAS a writer — `0x01EF06`, through the pointer record at ROM `0x0637E0` — and `[2170]` has a fifth store
  there. Another "no writer found" that was a lower bound.
* Labels corrected: `0x05AB44` is a device-bit-off shutdown sequence ending in `0x00FACA`, not a closed-loop state
  machine; `[8E98]` is its state byte; `[366C]`/`[366E]` are kept value:~value pairs, not I/O registers;
  `[20F4]` is a guarded float record (default 10.384) subtracted from the plate sensor `[44B4]`.

---

## 130. Final throttle target = pedal table + idle-air plate, with no delay; the off-idle adder comes from "Idle Airflow Min Target Decel Adder" — **CORRECTS `docs/pedal-throttle.md` and the labels at `0xFFFF8CE0`, `0xFFFF8D2C`, `0xFFFF8B5C`, `0x0500E8`, `0x050720`, 2026-11-29**

`throttle_plate_trace.txt` (6,209 lines).

* **Plate target** (`0x0BC1E0` → `0x0BBF98`): `[842C]` = clamp(pedal-table target + idle-air plate `[8798]`, 0, 86)
  — an ADD (`0BC20C: F860 fadd fr6,fr8`, checked at integration), not a max. The 51-step delay line at `[8478]` is
  filled every pass but its output is used only on a path the selector bytes `0x0F8A84`/`0x0F8A86` close (0 in
  stock, 20.19c, 20.19e). Units: editor cell = 1.19 × internal, logged Throttle = 1.25 × the
  MEASURED plate `[62D4]` (item 139), so 1.25 × this target only when the plate is on it.
* **Motor target** (`0x0BD914`): `[8CE0]` = clamp(`[842C]` + `[20F4]`, 0, `[2138]`) unless an override byte
  `[8CA2]`..`[8CA5]` is 1. `[8CE0]` was labelled
  `knock_timing_retard_base`; nothing here is knock. The servo between the count word `[8D5E]` and the duty word
  `[8D40]` is decoded in item 139.
* **Idle-air plate** (`0x0BD7C0`): air demand `[87B0]` → record `0x0AF1CC` (air → plate, undefined) → ×
  pressure factor → inverse lookup at map speed `[679C]` → clamp(·, 0.1, 26.8). **Off idle the demand is set by its
  floor, "Idle Airflow Min Target Decel Adder (RPM x ECT)" (`0x0D7E40`, 20.19c differs from stock)**: worth about
  5.8 / 8.2 / 10.2 logged throttle points at 2000 / 3000 / 4000 rpm warm in 20.19c (stock 4.8 / 6.9 / 9.3)
  (target side, plate on target).
  **To change the extra throttle seen at light pedal while driving, edit that table — raising the pedal table does
  not remove it.**
* The idle-speed feedback term is exactly 0 while moving at ≥ 1000 rpm (capped last by record `0x0AEFA8`).
  At idle the plate is base idle air by coolant (24 undefined records) + feedback + learned air (0..6).
* Not established: the other terms of the air sum (four of them since decoded: item 142), and whether the
  base-idle-air seed is a real coolant reading at task 10's call 22.

---

## 131. `0x077FA0` is the misfire monitor's threshold loader; the "EGR" region is the misfire monitor; the DTC set/clear labels are swapped — **CORRECTS the labels at `0x0758DE`, `0x04AED4`, `0x04AF12`, `0x09ED90`, `0x09EDEC`, `0x03A222`, `0xFFFF9FA4`..`9FE2`, 2026-11-29**

`fn_077FA0_trace.txt` (4,589 lines).

* `0x077FA0` makes 13 lookups and writes the 11 thresholds `[9A5C..9A88]` of the crank-speed misfire monitor:
  nine ratio curves on an engine-speed snapshot and two signed thresholds = surface(load, speed) × coolant factor
  × `[9A48]`. Its 32 records have no definitions, are byte-identical in stock, 20.19c and 20.19e, and six are
  unreachable (byte `[65B1]` is constant 1). **Not a fuel, spark, boost or throttle lever.** The DTC enables of the
  records it reports (P0301..P0304, P0300) are still 1, so the monitor runs as stock.
* **Region `0x078000`–`0x078FFF` was closed as "EGR, skip — no EGR valve" on a wrong name.** `0x0758DE`
  (`egr_main_setup`) is the channel-0 caller of the monitor chain; `0x04AED4`/`0x04AF12` (`ol_ignition_timing_A/B`)
  are the bodies of events 25/26 that call it.
* **`0x09ED90` is the DTC SET side and `0x09EDEC` the CLEAR side** — the labels `dtc_clear_code` / `dtc_set_code`
  were swapped.
* The monitor's counts do leave it: count word `[9FAA]` ≥ 18 early after a reset, with an AFL cell ≤ −0.09, sets
  byte `[7C18]` (`0x03A230`, was `percyl_fuel_trim`), which walks three FFB terms down; the 400-pass verdict
  with a stored misfire status sets bit 0 of `[A179]`, which holds the overrun ladder's `[5D85]` at 0. How many
  paths there are is open. **Log `0xFFFF7C18`, `0xFFFF9FAA` from key-on if misfire counting is suspected of touching
  fuel.**

---

## 132. `0x018DC0`..`0x01BA34` is a closed-loop hold controller that floors requested torque, not ADC processing — **CORRECTS the `gbr_adc_*`/`adc_*` labels at `0xFFFF6078`..`0xFFFF61AC` and the `desc_1D_Pressure_*` record names, 2026-11-29**

`fns_01AF24_01991A_trace.txt` (4,128 lines).

* The block holds f32 `[5FFC]` (S) at a stored set-point (records `[20CC]`/`[20C4]`, `0x01AF24`) with a proportional
  term (`0x01962C`) and an integrator `[6080]` (`0x01991A`, 0..320). **While latch byte `[6155]` == 1 the requested
  torque is floored at `[60AC]` (0..350, `0x019F8E`)**, which feeds the Requested Torque axis of Target Boost and
  the throttle maps. By behaviour a cruise control; the identity is not established.
* It forms no pressure or sensor value: the `gbr_adc_*` labels and the `desc_1D_Pressure_*` names of its records
  (`0x0AAB54`.. `0x0AADB0`, all fed S or A − S) are wrong.
* Manifold pressure `[620C]` is an input: it scales the proportional term ×1.0..1.5 (record `0x0AACEC`) and at
  400.0 arms two monitors that drop the latch. Nothing differs between stock, 20.19c and 20.19e. Log `0xFFFF6155`
  and `0xFFFF60AC` to see whether it ever engages.

---

## 133. The maps read engine speed `[679C]`, which leads or trails logged RPM in part-load transients — **CORRECTS the labels at `0xFFFF7F4C`, `0x043368`, `0xFFFF80E4`, `0x0AE260`, and the definition reading of "Timing Blend Minimum Ratio", 2026-11-29**

`rpm_679C_trace.txt` (3,176 lines).

* Requested torque, base timing, knock-advance-max and the engine-load computation read `[679C]`, not logged RPM
  `[6624]`. `0x023762`: in mode 1 (byte `[6790]` == 1: steady part load, gears 2–5, ≥ 20 km/h, five hysteresis
  flags) `[679C]` is a lag of rpm (k from record `0x0AAFAC`); otherwise `[679C]` = rpm + an offset that decays 5 %
  per half revolution. **At WOT and above 4500 rpm it is logged RPM**, so reading WOT cells at logged RPM is right.
  In part-load acceleration in mode 1 it trails by about 0.11 s of acceleration (112 rpm and +3.9 % load at 1000
  rpm/s, 3000 rpm), and after a lift-off it stays BELOW the falling RPM for a while. Part-throttle cells can be hit
  up to about a quarter of an axis step from where a log places them. None of it is tunable by a defined table.
* `0x043368` (`task46_inj_mps_timing`) reads no airflow or boost: `[80DC]` = clamp(trend − 0.02·(`[6624]` −
  `[679C]`), −0.5, 0.5), a timing addend. Record `0x0AE260` is fed an rpm difference, not IAT.
* **"Timing Blend Minimum Ratio" (`0x0D2B10`) is an engine-speed limit, not a ratio, and "Timing Blend RPM Limit"
  (`0x0D2B14`) is never loaded** (byte `[65C5]` is always 1). Both are among item 38's project-invented names.
* Requested torque is not broadcast on its own: byte 1 of the record `0x0636C0` (CAN id 0x410 by reading) is
  (`[8558]` + a manifold-pressure term, floored) + a 28..54 speed-dependent addend, at 1.6 per count.
* **Log byte `0xFFFF6790` and `0xFFFF679C` beside RPM** on a part-throttle roll-on and a lift to see whether mode 1
  ever occurs on this car.

## 134. All 32 SSM-writable settings traced; `0xFFFF85D7` is "accelerator released" (agrees with item 120); `0x03F374` is inside the timing sum (item 125); K-line baud found — **2026-12-11**

**Status: `docs/ssm-writable-settings.md` rewritten (section 3). Evidence:
`disassembly/analysis/ssm_writable_settings_trace_2026-12-11.txt` (210
instruction lines, 100 % verified). Labels: see item 135.**

*Merge note:* this item was written on main the same day as items 101-133 were merged
in from `function-programme-batch-1`, where it was first numbered 101. Where
those items already covered something, it is cited rather than repeated.

Corrections to that doc's 2026-12-11 morning version:

- **`0xFFFF85D7` = accelerator released for 3 passes**, not the "engine not
  running" hunch. Writer `0x04FC4A C053 mov.b r0,@(83,gbr)` with GBR =
  `0xFFFF8584` (`0x04FBE4 D044` / `0x04FBE6 401E`); count limit
  `[0xC30B0]` = 3. INFERRED weakest link: that axis input `0xFFFF8574` is the
  pedal. **Item 120 reached the same identity independently** (label
  `accel_released_flag_85D7`, writer `0x04FBE0`/`0x04FC4A`), and item 125's
  record for `0x041DA8` (`write_8038_stored_retard`) shows the same gate.
  Consequence: the SSM timing retard (setting `0x6F`; `0x041DC6`
  `tst r14,r14` / `bf 0x041DD4` writes 0 when 85D7 ≠ 0) applies only with
  the foot on the pedal.
- **`0x03F374` is not an "ECT warm-up routine"** (that wording came from the
  repo label `ect_warmup_consumer`, `[UNVERIFIED]`-class reasoning). It lies 12
  bytes inside `0x03F368`, which item 125 decodes as
  `ignition_timing_sum_and_clamp` (the final timing sum; item 104 for the sum
  itself). Setting `0x2B5`'s byte 8F16 is item 125's
  `ssm_2B5_timing_mode_byte`; this item adds what its values do.
- **SCI0 baud rate is set at `0x05A97C`** through base register r13 =
  `0xFFFFF000` (`0x05A988 EDF0` / `0x05A98A 4D18`), which is why no literal
  `0xFFFFF001` exists. BRR = 129 normally (`0x05A9CA E0F2`, `0x05A9CE 708F`),
  59 when setting `0x198` = 90 (`0x05A9FC E03B`).
- **`0x05E6AE` is not a reader of `0xFFFF8F08`**; it is a literal pool. The
  `0xFFFF36BE` word read at `0x048740` is dead (r6 is overwritten before use).
- **The test switches are two families.** 8F1D / 8F1E / 8F21 are self-test
  enables gated on `0xFFFF96A8` (engine stopped; store at `0x06F220`), not on
  the 0x5A unlock. Only 8F22 / 8F23 need the unlock `0xFFFF8F24`.

New, settled from bytes (details and tiers in the doc and analysis file):
`0x060` = learned-value reset at next start via magic word `0x4055`
(`[0x047EF6]`, compare `0x047DA0`); `0x191` = test-mode enrichment clamped to
1.0–1.2 (`0x02FFA2`); `0x2B5` = timing test override (value 1 → 12.0 at
`[0x03FB94]`); `0x190` b7–b4 = single-injector cut (else-if chain
`0x03CC02`); `0x0E8` = trouble-code mode 0xA5; `0x2A3` = crank/cam reference
reset at 90; `0x120` = 0x03 rewrites an 18-byte non-volatile block;
`0x083`, `0x188`, `0x18F`, `0x192`, `0x274` and `0x0DD`–`0x0DF` have no effect.

Deliberately not traced: settings `0x0E0`–`0x0E4` and `0x1B2` feed a module at
`0x04B000`–`0x04F400` that looks like the anti-theft (immobilizer) exchange.
Not a tuning subject.

### Not checked

What `0xFFFF36F4` holds (gates the self-tests); what float `0xFFFF7F1C`
holds (8F22 b5 fixed timing); which cylinder each 8F23 bit cuts; pins for
outputs `0xFFFF69F0`, `0xFFFF8E06`, `0xFFFF8E7F`, `0xFFFF8E80`; whether the
boot check `0x04793C` runs before `0x010124`; what `0x0A50A0` does; the
SH7058 peripheral clock (needed to turn BRR values into baud).

## 135. Label follow-up to item 134: `0x03F374` `ect_warmup_consumer` retired; no new name for `0xFFFF85D7` — **2026-12-11**

**Status: `ImportAE5L600L.java` and `RetireStaleLabels.java` (now 489 drops)
changed; NOT yet applied in Ghidra.**

- **`0x0003F374` `ect_warmup_consumer` retired, not renamed.** The function
  census has no entry at `0x03F374`; the routine starts at `0x03F368`, already
  labelled `ignition_timing_sum_and_clamp` by `decoded_labels.json` (item 125).
  The `labelComment` call is removed and the old name is a hand-added drop
  after the generated block, so `sync_decoded_labels.py` keeps it and counts it
  in the total.
- **`0xFFFF85D7` keeps item 120's `accel_released_flag_85D7`.** On main this
  item first renamed it `accel_released_flag`; that rename was dropped in the
  merge so the address carries one name. `fuel_system_state` was already
  retired by the decoded-label sync.

**To apply in Ghidra** (CLAUDE.md, "Ghidra labels are ADDITIVE"): copy both
scripts to `~/ghidra_scripts`, touch them, Refresh, run `RetireStaleLabels`
(on a program already synced to `function-programme-batch-1`, expect
"removed 1 of 489"), then `ImportAE5L600L`, on each of the four programs.

---

## 136. The 11 "diagnostic monitor" tables are misfire-monitor thresholds plus the thresholds of a second monitor that reports DTC record 159 (code field 219A); `0xABC1C` is a real table — **CORRECTS item 86's "scanner artefact" row and `unnamed_tables_rpm_load.txt` on `0xABC1C`, and the label claims at `0x07D526` and `0xFFFFA26C`; closes open-holes #7 move 2; SINGLE READER, 2026-12-18**

`crank_monitor_thresholds_trace.txt` (2,743 lines; 1,555 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_crank_monitor_thresholds.py` (14,081 cases, exit 0).

**Status: one reader plus emulation.** The second blind reader, the critique pass and the owner gate of
`docs/analysis-plan.md` have not been run. No label, definition or generated file was changed by this item.

* **None of the 11 tables is a lever.** Each record address occurs once in the image, in the pool of one loader.
  What the loaders write is read only by functions of the two crank-window chains (static access index plus two
  whole-chain access traps; both are lower bounds).
  * `0xABDF0`, `0xABE0C`, `0xABE44`, `0xABE60` — the signed thresholds of `0x077FA0` (already item 131).
  * `0xABDD4` / `0xABE28` — `0x077BC4`: `[9A24]` = clamp(surface(load, speed) × coolant curve × `[9A48]`, 0, 8000),
    the record chosen by byte `[6254]`; one pass later (`[9A28]`) it is compared with the window signal in
    `0x078800`.
  * `0xAC0DC` / `0xAC0F0` — `0x078142`: f32 `[9A34]`, the lower edge of the windows `0x0782B4` counts into bytes
    `[9FC9]` / `[9FCA]`.
  * **`0xABC1C` is a 14 × 10 table of bytes (20..100), not a scanner artefact**: `0x0783C2` keeps its running
    minimum in `[9FCB]`, `0x079A18` latches it to `[9FCE]` at pass 400, and the 400-pass misfire verdict fails only
    when the event count `[9FA8]` ≥ `[9FCE]` **and** (count × cal byte `0x0C4765` >> 2) ≥ `[9FC9]`. (Item 98 had
    already noted it is "a real descriptor read by a different helper"; the helper is the fixed uint8 wrapper
    `0x0BE928`.)
  * `0xAC104` / `0xAC12C` — `0x07DB0E`, in a **second chain `0x07D526`** that both event bodies run after the misfire
    chain: thresholds of two peak detectors on f32 `[99B4]`. Their counts, with the AFL cells `[316C]`..`[3184]` and
    `[318C]`, decide **DTC record 159, code field `219A`** — the record whose enable byte the definition names
    "(P219A) BANK 1 AFR IMBALANCE" (enable = 1 in stock, 20.19c and 20.19e).
* **49 further unnamed records are settled** as inputs of the same two monitors: 32 through the argument blocks
  `0x097DFC` / `0x097E74` of `0x077BC4`, 2 in its own pool, 6 in `0x078142`, 6 in `0x077A82`, 1 in `0x077B8E`, 2 in
  `0x07DB0E`. 20 of them sit on `[65B1]` != 1 arms and are never read on this car. **`0xAB51C` and `0xAB880` are
  not only diagnostic** — the same two records are in the pool of the fuel-side `0x037710`
  (`ffb_cl_side_trace.txt` item 6).
* As shipped, every `0x077BC4` output is table × coolant factor, clamped: `[9A4C]` (`0x077ADE`) is 0.0 on every
  path (cal floats `0x0C4F54`, `0x0C4F58`, `0x0C4F70` are all 0.0), `[9A44]` is 1.0 (record `0xABEB4` is flat 1.0)
  and cal `0x0C4FD0` is 1.0.
* **Label claims contradicted (not changed):** `0x07D526` `o2_catalyst_diag_dispatch` runs the record-159 monitor;
  none of the ten functions listed reads an oxygen-sensor or catalyst cell. `0xFFFFA26C`
  `diag_trip_tracking_flags` is a u16 pass counter (0..900). `0x07D554`, `0x07D620` and `0x07E014` (`o2_*`) are not
  decoded here, so their names are untested, not refuted.

### Not established

What the compared window signals are (`[9954]`/`[9958]`, `[9974]`/`[9978]`, `[99B4]`) and the units of any
threshold; what `0x078446`, `0x078692`, `0x07A7E8`, `0x07E13C` and `0x07E014` do; anything downstream of record 159
being set. "Not a lever" means no reader of the loader outputs was found outside the two chains.

---

## 137. The two all-zero tables `0xAD6AC` and `0xAE664` are not a dormant FLKC feature: one is an open-loop enrichment adder on a switched-off path, the other feeds an FBKC enable gate and would NOT be inert if populated — **CORRECTS item 86 and open-holes #7 move 3 on `0xAD6AC` / `0xAE664`; SINGLE READER, 2026-12-18**

`zero_tables_AD6AC_AE664_note.txt` (206 lines, 89 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_zero_tables_AD6AC_AE664.py` (3,432 checks, exit 0). Both consumers were already decoded and
emulated by the function programme (`ol_enrichment_trace.txt`, `fn_0448F4_trace.txt`); this item adds the populated
case, on the three bins in `rom/` today.

**Status: one reader plus emulation; no second reader. No label, definition or generated file was changed.**

* Both are 15 × 18 uint8 on load × engine speed, 270 zero bytes each in stock, 20.19c and 20.19e, one reference each.
* **`0xAD6AC`** (1/128 per count) is read only on PATH A1 of `0x03606C`:
  OL value = `0xAD674`(load, speed) + (1 − `[3234]`) × `0xAD6AC`(load, speed). PATH A1 needs cal byte `0x0D299B` = 0
  **and** cal byte `0x0CBBF2` ≠ 90; the bytes are 0 and 90, so PATH A2 runs. **Filling the table alone changes no
  byte `0x03606C` writes** (200 cases). Using it means changing `0x0CBBF2` too, which also drops the shipped
  switch to the "(Failsafe)" map `0xAD690`.
* **`0xAE664`** (0.3515625 per count) is read on every call of `0x045970` into `[826C]` (+0.0 as shipped). Two uses:
  a gain on an adder to the knock-advance-max value `[8258]`, taken only when cal byte `0x0D299B` ≠ 0 (off as
  shipped); and gates G15 / G17 of `0x0448F4`, which compare `[826C]` with 0.3515625 — exactly one count.
  **With one count in a cell, G17 sets the FBKC enable byte `[8234]` whenever |`[8214]`| > 2⁻⁷** (emulated at the
  function's every-gate-clear baseline). So this table is live code with zero data, not a dead table.
* Neither consumer writes an FLKC cell; `[3234]` is only a weight, and `[323C]` is read by neither.
* Still wrong in `ImportAE5L600L.java` (not changed here): `0xAD6AC` `desc_intake_cam_advance_alt` and its four
  neighbours `0xAD674`, `0xAD690`, `0xAD6C8`, `0xAD6E4` (`ol_enrichment_trace.txt` C6 found them wrong on
  2026-11-28), and `0xAE664` `desc_knock_retard_map`.

Not established: what `[8214]`, `[8204]`, `[821C]`, `[8218]` are (writer `0x0450AE` is not decoded). Nothing here is
a tuning proposal.

---

## 138. The `diag_check_Pxxxx` flag readers are named by position: 32 of 32 P-numbers are not a code of the byte they read; `[9704..9724]` are per-group DTC fault flags — **CORRECTS item 92's "the auto-generated flag-reader labels were RIGHT" and the labels at `0x0297A0`..`0x029A40`, `0xFFFF9704`, `0xFFFF970E`, `0xFFFF971B`; open-holes #8; SINGLE READER, 2026-12-19**

`dtc_flag_bytes_trace.txt` (531 lines, 269 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_dtc_flag_bytes.py` (550 checks, exit 0).

**Status: one reader plus emulation; no second reader. Labels changed in the repo scripts on Dean's word
(2026-12-19); NOT yet applied in Ghidra.**

* **What the bytes are.** `0x028210` (2,541 instructions, not decoded here) rewrites the 33 bytes `[9704..9724]` on
  every call, each to 1 or 0. A byte is 1 while the mask bit of any DTC record of its group is set in one of two
  status arrays (A = `0xFFFFAD52` + slot; B = the kept array `0xFFFF3836` + 2 × slot that `0x09ED90` sets). The map
  was taken from the ROM by emulation: one status bit at a time, then every bit except the ones found (nothing else
  moves a flag). 110 records appear; the full table is in the trace file.
* **Examples that change how other traces read.** `[9705]` = coolant-sensor codes (P0117, P0118, P0125, 0116): the
  byte behind the 70.0 coolant substitute of `idle_speed_trace.txt`. `[970E]` = knock-sensor codes (P0327, P0328):
  the byte that sets FBKC to −5.0 in `fn_0448F4_trace.txt`. `[9714]` = mass-airflow codes and `[970D]` = idle-control
  codes: that file's gates G1 / G2. `[9707]` manifold pressure, `[971A]` wastegate, `[971B]` camshaft / AVCS,
  `[971C]` the CAN (U) codes.
* **The gate.** 24 of the bytes are computed only while byte `[AD44]` == 1 or byte `[36F4]` is 0xFF / 0xA5, else
  written 0; `[9713]`, `[9720]`, `[9721]` need `[AD44]` == 1; `[9708]`, `[9709]`, `[971F]`, `[9723]`, `[9724]` have no
  gate; `[9718]` = (`[9715]` or `[9716]` or `[9719]`) and (byte `[647E]` == 1 or byte `[6480]` == 1).
* **The names.** The 33 getters (r0 = 2 when the byte is non-zero) carried `diag_check_Pxxxx`: a sorted list of
  P-codes laid over the stubs in address order. **None of the 32 numbers is a code of its byte.** Item 92 showed
  from the bytes that they are flag readers, which stands; its conclusion that the names were right does not.
  Equally wrong: `float_load_from_desc_B` (`0x0297B0`), `flkc_state_flag_reader_table` (`0x029858`),
  `flkc_state_flag_slot15` (`0x02999C`), and the RAM labels `learning_flag_table_base` (`[970E]`) /
  `learning_flag_slot15` (`[971B]`) with their "FLKC learning convergence state flag array" comment.
* **Label changes.** 66 records added to `disassembly/maps/decoded_labels.json` (33 RAM bytes
  `dtcflag_<group>_<byte>`, 33 getters `get2_dtcflag_<group>_<byte>`) and applied with `sync_decoded_labels.py`:
  39 old statements removed, 39 names added to `RetireStaleLabels.java` (now 528 drops), `ImportAE5L600L.java` now
  5,474 label statements. Three of open-holes #8's conflicts close with it (`0x0297A0`, `0x0297B0`, `0x029858`).
  Comments of other labels that still mention the old names were not swept.

### Not settled

The other twelve `diag_check_*` getters (`0x029AA0`..`0x029B60`): their bytes are written by `0x06FC8A`, `0x06FE28`,
`0x06FF7C`, `0x06FFDC`, `0x070242`, `0x0703E4`, and no status bit of either array moves them. What
`[647E]` and `[6480]` are (`[AD44]`: its rule is in item 140). What arrays A and B mean to a scan tool. The body of `0x028210` beyond four excerpts.

**To apply in Ghidra** (CLAUDE.md, "Ghidra labels are ADDITIVE"): copy both scripts to `~/ghidra_scripts`, touch
them, Refresh, run `RetireStaleLabels` (total printed: 528), then `ImportAE5L600L` (Applied 5474), on each of the
four programs.

---

## 139. The throttle servo closes the loop on the plate, and logged Throttle % is the measured plate, not the target — **CORRECTS the reading of item 130's formula, `etb_dbw_analysis.txt` and the labels listed in `throttle_servo_trace.txt`, 2026-12-22**

`throttle_servo_trace.txt` (2,257 instruction lines, verifier 0 mismatches) and `scripts/trace/emu_throttle_servo.py`.
Tracer, adversarial review, then settled by a third decode.

* **Servo** `0x057018`, every 2 ticks: PI on the lead-filtered position, output × 14 / supply, clamp ±2048, duty 0
  below 20 and 100 % above 1828. Target count `[8D5E]` from `[8CE0]` every 8 ticks; feedback `[624A]` = main sensor,
  or the second when `[9739]` == 1.
* **Logged Throttle** (id `0x015`) = 1.25 × `[62D4]`, `[62D4]` = max(`[44B4]` − `[20F4]`, 0), `[44B4]` = main sensor
  from converter word `[4024]`. No target cell is read. Item 130's target-side sum predicts it only with the plate on
  target.
* **How closely the real plate follows is not in the ROM.** Log f32 `0xFFFF8CE0` (target), `0xFFFF6228` (measured),
  `0xFFFF8D4C` (signed duty %).
* All servo calibration is stock in 20.19c / e and has no definition.
* `[6598]` is the throttle motor voltage and `[8D4C]` its duty: the getters at SSM indexes `0xFB` and `0xFA` scale them
  by 0.08 and by 0.78125 with offset −100, and the RomRaider logger definition (`logger_STD_EN_v370.xml`) names those
  addresses "Throttle Motor Voltage" (x*8/100 V) and "Throttle Motor Duty" ((x−128)*100/128 %).
* **Labels:** 19 records in `disassembly/maps/decoded_labels.json`, applied to the repo scripts with
  `sync_decoded_labels.py`. Applied in Ghidra 2026-12-22 to `AE5L600L 20g rev 20.19d 2.bin` only (367 of 540 removed,
  5481 applied); the project's other three programs were left alone.
* **`RetireStaleLabels.java` was deleting functions.** Deleting a function's own symbol removes the function (160 lost
  on a trial copy of that program). `drop()` now clears a function's name instead: 4,507 functions before and after.
  Earlier runs of the old script probably lost some; not checked.

Not established: that nothing sets `[8EDC]` after start-up; what sets the override bytes `[8CA2]`..`[8CA5]`; the 1 ms tick.

---

## 140. Two limits bound a cam-map edit, and both are about how well the cam follows: a lasting shortfall of 2.6 to 4.6° drops the cam for 1.5 s without a code, and 16.93° average error sets P0011 / P0021 — **ANSWERS item 127's open point; CORRECTS the labels at `0x0582D2`, `0x0A6728`, `0x058318`, `0x045E96`, `0x0467F4` and `dtc_diagnostics_analysis.txt`, 2026-12-23**

`avcs_monitors_trace.txt` (2,809 instruction lines, verifier 0 mismatches) and `scripts/trace/emu_avcs_monitors.py`.
Tracer, adversarial review, then settled by a third decode.

* **There is no limit on the target, on a cell, or on the step between cells.** The ROM looks only at target − position.
* **Met first, no code: the duty-window latch `0x061652`.** While the cam stays short of its target the control raises
  its duty; above 56 % for 438 passes (7.0 s) it drops the target to 0 for 1.0 s, pulses the valves for 0.5 s, then
  resumes. Smallest lasting shortfall that trips it: 4.64° at 1300 rpm, 3.85° at 2000, 3.37° at 2500, 2.79° at 3000,
  2.56° from 3600. Ahead of target (duty below 18 %): 7.18° at 1300, 4.90° from 2000. The target may move meanwhile,
  so long pulls count. In all it takes 8 to 13 s with the pedal down; it can happen once per pedal press.
* **Later, with a code: P0011 / P0021 (`0x090930`)**, every 64 ms, coolant > 60 °C, rpm ≥ 1300. The positive and the
  negative errors are summed apart over 313 counted passes (20 s); either sum beyond 5,300 (mean 16.93°) sets the code.
  So it is also set by a cam that is BEHIND, and by one that swings ±34°. A cell of 16.93° or less cannot trip the
  "behind" side.
* **The tune asks more of the cam on boost than stock does.** At load 2.0 / 2500 rpm 29.5° against 12.5 / 15.0; at load
  2.5 / 3000 rpm 30 against 10. Stock's 40° cells sit at load 0.5 to 0.8. The 20.19e cam maps differ from 20.19c in 34
  cells each (−0.9 to +4.0°, load 0.9 to 1.3).
* **The other two monitors cannot be tripped by a map edit:** `0x06E7D8` (P0016 / P0018) runs only in idle base learning
  with target 0; `0x072674` (P2088, P2089, P2092, P2093) compares valve duty with the measured valve quantity.
* **After a cam code** both cams are parked at 9.36 % duty, once `[AD44]` is 1. When that flag `[971B]` clears with the
  engine turning, `0x045E96` puts IAM back to "Advance Multiplier (Initial)" (1.0 in the tune, 0.5 in stock) and
  `0x0467F4` zeroes the 35 FLKC records. This is separate from the code-clear reset of item 124.
* All limits, counts and code are the same in stock, 20.19c and 20.19e, and none has a definition.
* **Log:** hold duty f32 `0xFFFF9288` (52.8 = at its ceiling), duty `0xFFFF91C4` (margin = 56 − duty), latch u8
  `0xFFFF9128`; for P0011 f32 `0xFFFFAC40` / `AC44` over u16 `0xFFFFAC18`; error `0xFFFF91A4`.
* **Labels:** 83 records in `disassembly/maps/decoded_labels.json`, applied to the repo scripts with
  `sync_decoded_labels.py`. **NOT yet applied in Ghidra** (planned for 2026-12-24 on the laptop).

Not established: what position this car's cam reaches, and whether the latch has ever tripped on it (needs the log);
whether the first or second P0011 detection parks the cams; which engine side channel 0 is; what `[AE09]`, `[65BD]`,
`[65BF]`, `[65C0]`, `[67EE]` and `[8E98]` are; what sets `[36F4]` = 0xA5 (tighter 6.40° limit); the 1 ms tick behind all times. **Answered later:** `[67EE]` counts 1.024 s steps since the start (item 449); the switches are in item 216.

---

## 141. Both boost disables of item 126 are live on a running car; `[97F9]` is a fault code from an external driver chip, read over a serial link — **ANSWERS item 126's open points (N13) and item 140's on `[AE09]` and `[36F4]` = 0xA5; CORRECTS "8-tick" for the duty monitor and the labels at `0x00CBAC`, `0x00CA72`, `0xFFFF447A`, 2026-12-23; SINGLE READER**

`boost_disable_inputs_trace.txt` (991 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_boost_disable_inputs.py` (20 sections PASS, three bins). Single reader, no adversarial review.

* **The duty monitor `0x08DA2C` (P0245 / P0246) is on from about 1 s after every start.** Its enable `[A880]` needs
  `[AE09]` == 1, inhibit list 70 (EMPTY in all three bins, so always passes) and `[67EC]` ≥ 125. `[AE09]` is written
  every 32 ticks by `0x0A6070`: not in the key-off sequence (`[8E98]` == 0), not in SSM test mode (`[8F24]` != 1), 2.0 s
  past a scan-tool code clear (`[AE10]`, loaded with 63 by the service-0x04 handler), and battery ≥ 10.9 V.
* **`[97F9]` is bits 1..0 of chip 1's register 0x4C**, polled every 4th task-9 pass over the serial port at
  `0xFFFFF010` (`0x00CBAC` → `0x00CA72` → `0x00CC1C` / `0x00CC80`), unpacked by `0x00CEE6` into the mailbox
  `[4452..4479]` and fetched by `0x00C9E8(1, 4)` from slot `[446A]`, which it then sets to 0xFF. A fault value (1..3)
  always overwrites the slot; 0 only fills an empty one. **So each monitor call sees the last fault among the four
  polls since the previous call**, 0 only if every answer was 0, 0xFF if the chip did not answer (counts then hold).
* **The monitor runs every 16th task-9 pass (128 ticks), not every pass**: `0x04907C` reaches `0x072F54` and
  `0x08DA2C` only when (`[8320]` & 15) == 0. A report needs 5 bad calls = 640 ticks; the clear needs 2 good calls in a row.
* **The cut → duty link `0x08DBC0` (record 57) is live** with `[AE08]` == 1, no P0245 / P0246 set (list 71 = records
  55, 56) and `[36F4]` not 0xFF / 0xA5. `[36F4]` (kept, with complement) is 0xA5 only while SSM setting 0x0E8 holds 0xA5
  (item 134), 0xFF only if byte `[65AD]` == 1 when the engine first runs (rpm ≥ 400, battery ≥ 8 V), else 0.
* **While P0245 or P0246 is set, record 57 is frozen** (neither set nor cleared by the cut).
* Inferred, not proven: chip channel 24 drives the wastegate solenoid; status 1 = fault with the output on, 2 / 3 = with it off.
* **Log** (all bytes): `0xFFFF97F9` beside duty `0xFFFF5C98`; `0xFFFFAE08`, `0xFFFFAE09`, `0xFFFFA880`, `0xFFFF36F4`,
  `0xFFFF65AD`; counts u16 `0xFFFFA87C` / `0xFFFFA87E`.
* A second read on another branch (now items 207–209) reached the same gate law; it gave the fetch as every 8 ticks and
  did not find the mailbox writer. Settled in item 215: 128 ticks.

Not established: the chip and its code meanings; what `[65AD]` (a debounced switch input, SSM switch byte 0x061) and
`[447B]` are; the 1 ms tick.

---

## 142. The four idle-air SUM terms item 130 left open are decoded: off idle three are constants or gone in seconds, and only `[8AFC]` can move — **ANSWERS item 130's "the other terms"; `0x054852` is not boost code**

`idle_air_sum_terms_trace.txt` (1,803 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_idle_air_sum_terms.py` (16 sections PASS, three bins, 137,447 emulated calls). Single reader, no
adversarial review. Code, tables and constants are byte-identical in stock, 20.19c and 20.19e.

* **`[8A14]` is learned idle air** (`0x052BCE`, permit `0x052644`): the sum of a base cell `[3428]` and, when byte
  `[5BE3]` == 1, one of `[3430]` / `[3438]` (by `[65C3]`) — kept records — plus a volatile cold cell `[8A1C]`. A cell steps
  ±0.08 per 250 passes of idle feedback `[8998]` beyond ±0.1, only while the permit `[8A20]` is 1: a warm (≥ 70 °C),
  stopped (≤ 1 km/h), accelerator-released idle with the six load bytes steady and engine speed within 35.2 rpm of
  target for 125 passes. **Off idle it is a constant: −1.6 .. +1.6 once `[3470]` == 1 (item 125's first learn), up to
  +12 before.** A request bit (`[61F4]` & 0x10) or the 0 → 1 step of `[3470]` zeroes every cell.
* **`[8AFC]` = 2-D table(`[7FBC]` + `[8000]`, idle target) × coolant factor** (`0x053ED8`), rising at once, falling
  through a lag. 0 while those two timing terms (items 108, 111) are 0; ≤ 1.90 warm, ≈ 7.2 at −40 °C. **The only one of
  the four that is not idle-gated** — log it.
* **`[8B5C]` is a pull-away term** (`0x054852`, crank-synchronous): it builds only at ≤ 4 km/h with the pedal off its
  closed position (`[64F5]` == 0) from a sag of the last-revolution speed `[6640]` below a falling reference (0 .. 10),
  and decays 0.01 per crank step above 5 km/h (gone in ~1,000 steps). The labels `task51_boost_wg_calc` (`0x054852`)
  and `boost_wg_duty_final` (`[8B5C]`) are **retired**: nothing here touches boost (boost-control.md's "Task 51" section).
* **`[8B30]` corrects a drift of measured air from commanded air** (`0x054640` / `0x05456E` / `0x054260`): at a
  closed-throttle idle (`[8B1C]`), `[8B28]` = lag(MAF) − lag(`[87A0]`); while the permit is on, a kept reference
  (`[344C]` / `[3454]`) follows it and the correction decays to 0; with the permit off, error = reference − `[8B28]`
  integrates ±0.0008 per pass plus a one-shot step ≤ 0.5. **Range −1.25 .. +1.20, held off idle**, and it is added
  after the clamp (`[87B0]` = `[87A0]` + `[8B30]`).
* So, while driving, these four add a constant −2.85 .. +2.80 (with `[3470]` == 1), plus `[8AFC]`, plus a `[8B5C]`
  tail of seconds. Six more names retired (`etb_*` at `0x052644`, `0x052BCE`, `0x053ED8`, `0x054260`, `0x05456E`,
  `0x054640`): those functions are the idle-air learners, not throttle-servo code.
* **Log**: `0xFFFF8AFC` with `0xFFFF7FBC` and `0xFFFF8000` while driving; `0xFFFF8A14`, byte `0xFFFF3470`; `0xFFFF8B30`,
  bytes `0xFFFF8B1C`, `0xFFFF8A20`; `0xFFFF8B5C` with byte `0xFFFF64F5` at a pull-away.

Not established: what bytes `[5BE3]` (labelled `clutch_state`, unverified), `[65C3]`, `[65BF]`, `[65C6..65C9]`, and
`[73D8]`, `[8964]`, `[8924]`, `[9741]`, `[6644]` are; the bounds do not depend on them. The air unit of the SUM.

## 143. The misfire monitor's 400-pass count does nothing outside it, and its signal writer `0x0764EE` is decoded — **ANSWERS item 131's open points on `[9FA8]` and the threshold magnitudes; CORRECTS the labels at `0xFFFF25CC` (`system_tick_counter`) and `0xFFFF984C`, 2026-12-24; SINGLE READER**

`misfire_signal_writer_trace.txt` and `scripts/trace/emu_misfire_signal_writer.py` (15 sections, 37 checks PASS, three
bins, 497,145 emulated calls). Single reader, no adversarial review. Code and constants are byte-identical in stock,
20.19c and 20.19e.

* **`[9FA8]` is used outside the monitor only as "count < 65535"**, by all five readers, in all three bins (limits
  `0x0C486C` and `0x0C4944`, both 65535). Emulated: every RAM write of every reader is the same for counts 0..65534.
  The readers are enables for other monitors: `0x073A74` / `0x074568` → byte `[984C]`, catalyst (record 29 P0420,
  with 70 P2096 / 77 P2097); `0x08054A` → bit 7 of `[A3AE]`, rear O2 (44 P0138, 41 P0137); `0x080E92` / `0x081240` →
  `[A3FA]` / `[A3FB]`, record 114 P0140. All six of those codes are enabled in stock and disabled in 20.19c / 20.19e.
* **The count is zeroed every 400 passes** (`0x079D00` at `[9FA4]` == 400) and only ever +1 saturating, so 65535
  needs tens of thousands of counted events in one window — not seen in normal driving (inferred; log it).
* **`0x0764EE`** turns the six newest crank-window values x0..x5 (copied from `[4330..4344]`) into D = (x1 − x0) −
  (x5 − x1)/4, E = (D_prev − c_prev) − (D − c_cyl), S1 = (x1 − x0) + (x2 − x3), S2 = (x1 − x0) + (x4 − x5) (the "+" terms
  dropped while `[9FA0]` ≤ 50 and `[9944]` / `[9948]` are high), max(S, 0), min(S2, 0) and their previous values, per
  channel (`0x097D84` / `0x097DC0`). c is a learned per-cylinder correction read (never written here) from the kept
  table `[25CC]` (u16 × 1/65.536 − 500, 78 cells per index, interpolated over the rpm axis `0x0C6F1C`). Load ≥ 5.0
  (`0x0AB97C`) zeroes it — dead in practice. `0xFFFF25CC` is that table, **not a tick counter**.
* So the threshold surfaces of item 131 compare speed changes between crank windows. If the window value is rpm
  (window length × 6666666 / elapsed count; true for a 40 MHz count and a length in degrees — inferred), ±3999.02
  is a change no engine makes: those cells are off.
* **Log**: float `0xFFFF4330` against `0xFFFF6624` at a steady speed (the unit); u16 `0xFFFF9FA8` with u16
  `0xFFFF9FA4` and byte `0xFFFFA176` (it should drop to 0 at every 400).

Not established: the writer of `[25CC]` (pool words at `0x02C724`.. and `0x074DA4`, `0x075464`); who consumes
`[984C]`, `[A3AE]`, `[A3FA]`/`[A3FB]` inside their own monitors; the writer of the cell byte `[A01B]`.

## 144. Item 128's timing monitor latch `[6BEC]` sets DTC P050B and nothing else; `0x02BDDC` is the cold-start monitor group (P050A / P050B / P050E) — **ANSWERS item 128's N15; 2026-12-24; SINGLE READER**

`timing_monitor_group_trace.txt` (1,202 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_timing_monitor_group.py` (11 sections, 23 checks PASS, three bins, 15,179 emulated calls). Code,
constants and the three DTC records are byte-identical in stock, 20.19c and 20.19e.

* **`[6BEC]` has one reader besides its own latch: `0x02BC6E`.** It turns (`[6BEC]` fail, `[6BED]` complete) into a
  state (2 failed, 1 passed, else kept; 0 while `[B71C]` != 0) and `0x07D0E4` reports **DTC record 141 = P050B**
  (cold start ignition timing performance) failing or passing. Emulated whole: timing 7.375° above its reference in
  one slot sets P050B on pass 157 of the group. The record is enabled in stock, 20.19c and 20.19e. No ROM word or GBR
  base reaches `[6BEC]` from timing, fuel or throttle code (a lower bound).
* **`[6BED]` is also read by `0x07D1D0`**, a per-drive counter pair in kept RAM (`[2E00]` +1 once per drive when all
  three cold-start monitors completed; `[2E04]` +1 once per drive on its own conditions) — the in-use ratio shape.
* **`0x02B334` enables**: P050B `[6BE5]` needs `[7FBC]` ≥ 6.00128, `[69E7]` != 0, `[7F82]` != 4, `[8F16]` 0 or ≥ 0xF0
  and a common chain (speed ≤ 2.0 km/h, `[62F8]` < 0.37 for a pass, `[726C]` != 1, `[65C0]` steady > 94 passes,
  `[67FC]` == 0, inhibit list 108 clear). P050A `[6BE6]` and P050E `[6BE7]` share the chain; P050E also needs the
  cold-start condition `[6BE4]` (`0x02B2D0`: 0 ≤ coolant < 40 °C and |coolant − intake air| ≤ 5 at start).
* **So the timing monitor only judges at a standstill with the timing integrator at 6° or more.** With item 111's
  one-way latch holding `[7FBC]` at 0 it would never run, never set P050B, and the per-drive numerator would never
  step (inferred; log it).
* **Log**: float `0xFFFF7FBC` at a cold-start idle; state bytes `0xFFFF6BF0` (P050B), `0xFFFF6BF6` (P050A),
  `0xFFFF6BF3` (P050E); u16 `0xFFFF2E00` / `0xFFFF2E04`.

Not established: the count logic of `0x02B7C0` (P050E) and `0x02B940` (P050A) and the filters of `0x02B68E` (listed,
not emulated); `0x07D2C4`; what `[7F82]`, `[8F16]`, `[8910]`, `[A5A3]`, `[A59D]` are.

## 145. Item 132's torque floor engages only on a set or resume edge while a 23-condition permit holds, and ramps up from 0 — **ANSWERS item 132's "when"; 2026-12-24; SINGLE READER**

`hold_controller_permit_trace.txt` (552 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_hold_controller_permit.py` (7 sections, 15 checks PASS, three bins, 27,915 emulated calls). Code
and constants are byte-identical in stock, 20.19c and 20.19e.

* **The latch `[6155]` (0x0BB52C, cited) is set only by a request byte**, and both requests are one-pass edges:
  set `[6156]` = rising edge of byte `[5FCB]` with 37 ≤ S < 144 (`[6134]`/`[6138]`); resume `[6157]` = rising edge
  of byte `[5FCC]` with S ≥ 32 and a non-zero stored set-point `[20CC]`. Both need `[6155]` == 0 and the permit.
* **The permit `[6165]` (`0x01A7A4`)** needs every one of: main byte `[5FCA]` == 1; `[8E98]`, `[5FCD]`, `[5FCF]`,
  `[5FD1]`, `[5FD4]`, `[5FB5]`, `[5F97..5F99]` all 0 and `[5FCE]` == 0 (unless `[616C]` == 1); byte `[5FC0]` in 2..6;
  engine speed < 6600; `[6634]` < 200 unless `[65C5]` != 1; 32 ≤ S < 255; `[5F00]` or `[5F40]` 0; not (`[6155]` and
  `[615F]` with S < 37); the four monitor bytes `[616A]` `[616D]` `[616F]` `[6170]` 0. Each was flipped singly in the
  emulator. Losing any one drops the floor on that pass.
* **The demand `[6088]` the floor is built from is 0 while off and is rate-limited toward `[609C]`** (`0x019D7A`):
  +1.0 / +0.6 per pass up, −4.0 / −0.8 down, so the floor ramps in from 0 at each engagement.
* By shape (main byte toggled by a switch edge in `0x0188A8`, set / resume edges, cancel bytes, a 32..255 window on S,
  `[5FC0]` 2..6) this is **a cruise control** with S the vehicle speed and `[5FC0]` a gear — inferred, not
  established; the switch decoding `0x0186C4`..`0x018DBC` is not decoded.
* **Log**: byte `0xFFFF6155` with bytes `0xFFFF5FCA`, `0xFFFF5FCB`, `0xFFFF5FCC`, `0xFFFF6165` and float
  `0xFFFF5FFC` while pressing the cruise buttons; if `[6155]` never goes to 1, the floor never touches the tune.

Not established: where the switch bytes come from (`0x01871E`..`0x018CB6`), what `[5FC0]`, `[8E98]`, `[5F00]`,
`[5F40]`, `[5FB5]`, `[5F97..5F99]` are.
(**Item 153** answers the first two: `[5FC0]` is the gear, and the switch bytes are debounced bits of u16 `[4484]`, u16
`[447C]` and byte `[4482]`.)

## 146. What the ECU broadcasts: five CAN frames, every byte decoded — **ANSWERS item 133's "what else is sent"; 2026-12-24; SINGLE READER**

`can_transmit_set_trace.txt` (1,105 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_can_transmit_set.py` (7 sections, 20 checks PASS, three bins, 10,215 emulated calls). Code, the
message table `0x063690` and the constants are byte-identical in stock, 20.19c and 20.19e.

* **Schedule** (`0x01430A`, emulated over 1,000 calls): 0x410, 0x411 (slot 1), 0x412 (slot 6), 0x601 (slot 7) on
  every 10th call, 0x600 (slot 8) on every 50th. None goes out while byte `[8E98]`, `[5E4C]` or `[B01B]` is 1.
* **Set-up** (`0x005C84` → `0x011282` → `0x0110E0`): every one of the 19 records gets mailbox word +0 =
  identifier << 4 and word +4 = 0x2000 | length, plus 0x0300 for the 12 records with byte +4 = 1 — the frames this
  ECU listens to (item 133's reading of byte +4 holds through the code that consumes it).
* **0x411**: three flag bytes — one of them is the hold controller's main byte `[5FCA]`, latch `[6155]`, cancel
  byte `[5FCD]` and override flag `[6154]` (items 132, 145) — plus u16 `[5D20]`, `[5D68]`/0.392, byte `[5D76]`,
  `[5D6C]`.
* **0x412**: byte `[5D77]`, `[5D60]` and `[5D5C]` ×10 as u16, `[62E0]`/0.392, bytes `[20BC]` `[20BE]`.
* **0x601**: (atmospheric pressure `[6898]` − 100)/3, (manifold pressure `[620C]` − 100)/3, IAM `[3234]` ×100, a
  flag bit `[5D85]`, byte `[5DD5]`; three bits are always 0 (`0x0161A4` zeroes their source bytes first).
* **0x600**: injector channel 0's open time `[7D94]` (item 114) × 9.025 × engine speed × 2e-6 / 60 in 0.001 units
  (a fuel-flow signal, inferred), coolant + 40 (0xFF while the coolant-sensor DTC flag `[9705]` is set), a rolling
  count, the constant 42 and a flag byte; bit 1 comes from `0x015AD2`, a count with speed / rpm / load windows
  whose meaning is not established.
* Whether any other code reads these buffers back was not searched; the packers only write them.
* **Log** to identify the staging values: f32 `0xFFFF5D68`, `0xFFFF5D6C`, `0xFFFF5D60`, `0xFFFF5D5C`, `0xFFFF62E0`.

Not established: the writers of the staging bytes and floats; the receive side of the 12 listened-to frames.


## 147. The unread part of the knock task is a switched-off knock-advance probe with every step zero: `[8214]`, `[8204]`, `[8208]`, `[8200]` are 0.0 on every pass — **ANSWERS Batch 7 row 9 and item 137's "what `[8214]` is"; CORRECTS item 137's "one count in `0xAE664` would turn G17 on"; 2026-12-26; SINGLE READER**

`knock_response_inputs_trace.txt` (645 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_knock_response_inputs.py` (11 checks PASS, about 55,000 emulated calls, three bins). Code,
constants and the records `0x0AE120` / `0x0AE648` are byte-identical in stock, 20.19c and 20.19e.

* **Held off three times.** The master byte `0x0D299B` = 0 keeps the mode byte `[822D]` at 0 (cited, item 137's
  sources); every ramp step and window is +0.0 (`0x0D2E6C`..`0x0D2E74`, `0x0D2E80`..`0x0D2E90`,
  `0x0D2DEC`..`0x0D2E04`); both tables are empty. A 1,000-pass chain with random sensors, and 500 more with
  `[822D]` forced to 10 and 98, leaves all four cells at 0.0. On copies with the steps, windows and tables filled in,
  the same code raises `[8214]` and `[8208]` to 1.0: the zeros, not the code, hold them.
* **`[8214]`** (`0x0450AE`, three stores): a 0..1 ramp, up after 255 knock-free passes with FBKC near 0 in mode
  `[822D]` = 10, down on knock or in any other mode. **`0x045354`** adds `[8204]` = `0x0AE648`(IAT, atmospheric
  pressure), a second ramp `[8208]` (mode 98) and `[8200]` = `[8208]` × `[8204]` × `[821C]`. **`0x0455E6`** writes the
  hold-off byte `[8236]` (read only by those two) and the rpm hysteresis bytes `[824F]` (1050 / 1000) and `[8250]`
  (7200 / 7000). **`0x044834`** copies FBKC into `[823C]` every call and counts `[822A]` / `[822B]` inside a window
  that is empty as shipped; the one reader of `[822A]`, `0x045BBC`, needs byte `0x0D29A5` = 0xAA (it is 0).
* Every reader found of `[8200]` (`0x03606C` PATH B, `0x0459F6`) and of `[8204]` (`0x045970`) runs only with
  `0x0D299B` ≠ 0. Switched on, `0x0459F6` would add `0x0AE6B8`(load, speed) × `[8200]` to the knock-advance term
  `[8260]`: a learned extra advance (inferred).
* **Item 137 corrected:** G17 of `0x0448F4` needs |`[8214]`| > 2⁻⁷ as well as one count of `0x0AE664`, and `[8214]`
  is 0.0 forever as shipped. Populating `0x0AE664` alone changes nothing, through G17 or through `0x045970`.
* **The −4.20 FBKC event** (`docs/open-issues.md` item 2) is not explained by this row: nothing here moves FBKC, its
  step enable `[8234]` or timing. **Log** `0xFFFF81BA` (knock byte), `0xFFFF8234` and `0xFFFF81F0` (FBKC) on the
  same roll-on to see why the detector fired.

Not established: `0x044E04` beyond its final store; `0x04530A`; the writers of `[8226]`, `[8238]`, `[821C]`,
`[8218]`, `[8254]`. Readers are a lower bound.

## 148. The knock baseline follows the signal at 2 % per firing in steady rpm (6 % with rpm changing), and the spread at 0.05 count per firing; the offset step has a floor of 1 count, not a ceiling — **ANSWERS Batch 7 row 10; CORRECTS `knock_threshold_trace.txt` BLOCK C ("min(1.0, …)") and the name of `[813C]`; 2026-12-26; SINGLE READER**

`knock_baseline_tracking_trace.txt` (810 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_knock_baseline_tracking.py` (12 checks PASS, about 22,000 emulated calls, three bins). Code,
constants `0x0D2D4C`..`0x0D2D94` and the 16 tables read are byte-identical in stock, 20.19c and 20.19e.

* **Signal scale.** `0x0AE284` turns the raw knock signal into 32 × log2(raw / 0.0048828) to within one count
  (emulated T1), minus 32 × byte `[81D0+c]` (7 after reset) plus byte `[81B6+c]`. A margin of k counts is a ratio
  of 2^(k/32) in raw signal.
* **The gains** (`0x043D68`, knock task): with |rpm change| `[8108]` < 80 over one 64-tick sample and `[810C]` < 100
  over five (`0x043F78`), `[8104]` = 0.02 and `[80FC]` = 0.0625; otherwise 0.0625 and 0.25. `[8100]` = 0.05
  (`0x0AE0F8`, flat; `0x0AE00C`, `0x0AE020` are 1 everywhere), or 0.05..0.125 from `0x0AE10C`(rpm) × `[810C]` / 150
  once `[810C]` ≥ 100.
* **The baseline** of cylinder c = max(0, `[813C]` + `[819C+c]`). `[813C]` is a common filtered level that closes
  `[8104]` of its gap to the signal on every firing — about 50 firings (0.5 s at 3000 rpm, inferred) in steady rpm.
  It is not a "baseline step" as `knock_threshold_trace.txt` called it. The offset moves by
  inc = max(1, min(|S − baseline| × `[80FC]`, |`[8140]`|)): **`0x0438A6`..`0x0438AC` set inc := 1.0 when 1.0 > inc,
  so 1 count is a floor** (the old trace read min; emulation D2 fails with min and passes with max).
* **The spread** of cylinder c grows by `[8100]` × inc outside [baseline − spread, baseline] and shrinks by twice that
  inside, clamped to [`0x0AE290`(rpm), 24]; the threshold uses it folded at 16 (`[8150]` = spread, or 32 − spread),
  so 8..16. Floor `0x0AE290` = 8 / 10 / 12 / 13 / 10 counts by rpm. At 0.05 count per firing, 10 → 16 takes at least
  120 firings of that cylinder (about 5 s at 3000 rpm, inferred).
* **What it means (inferred):** threshold A = baseline + K × `[8150]` (K 3.45..3.60, item 59) is 28..58 counts above
  the cylinder's tracked level, i.e. knock at 1.8x..3.5x its normal signal, most sensitive (2.2x) where the floor is
  10. None of these tables or constants is in the definition XML.
* Reset (`0x043FE0`, while `[65F6]` = 1): gains and levels 0, spreads 10, thresholds 50. `0x043D68` also sends
  `[8124]` = 20 and `[8128]` = 35..50 by rpm (`0x0AE26C`, `0x0AE278`) through `0x00A638` to `[4318]` / `[4314]`, which
  `0x00A914` turns into on-chip timer settings: inferred the knock sampling window, not traced.
* **Log** f32 `0xFFFF8138` (signal), `0xFFFF8148` (baseline), `0xFFFF8150` (spread used), `0xFFFF8154` (threshold A)
  and byte `0xFFFF81AC` (cylinder) with rpm to see how close the signal runs to the threshold on the car.

Not established: `0x00A914` and the timer side; the writers of `[81D0+c]` and `[81B6+c]` after reset; `0x04438C`'s
write to `[81F4]`.

## 149. No warm fuel term in `0x02E000`–`0x03C000` moves with intake air temperature; the IAT / coolant soak term `0x037ABA` / `0x037C52` is switched off twice — **ANSWERS Batch 7 row 11; bears on `docs/open-issues.md` item 5; 2026-12-26; SINGLE READER**

`iat_in_fuelling_trace.txt` (170 instruction lines, verifier 0 mismatches) and `scripts/trace/emu_iat_in_fuelling.py`
(9 checks PASS, three bins). Code, constants `0x0CC2F4`..`0x0CC31F` and the five tables are identical in stock, 20.19c
and 20.19e.

* **Ten functions read `[6364]` in the range** (writer scan, a lower bound). Eight have verified traces and are
  cited; above 40 °C none gives a value that changes with IAT: `0x0AC374` is 1.0 everywhere (`0x02F974`); the CL-target
  cap floor `0x0AD348` is 0.95 from 20 °C (`0x039D1C`); the `[7BE0]` window edge `0x0AD26C` is 19.80 from 40 °C
  (`0x0399FE`); the `0x039B1E` records are flat; the rest are thresholds — AFL learns only below 70 °C (`0x0CC020`,
  `0x03452A`), two gates need IAT ≥ 0 (`0x036BF4`, `0x037604`), and G2 (`0x032D52`, IAT ≥ 119) is dead as shipped.
* **The two unread readers** keep kept-RAM records `[31A4]` (IAT) and `[31AC]` (coolant) through the guarded writer
  `0x0BDBCC` with filter share 0 (`0x0CC304`, `0x0CC310`), so they hold the value captured when byte `[7AE2]` = 1 at
  start-up. The blend `0x037F00` gives `[7AB8]` = 0 × IAT + 0 × coolant over 0 = 0.0, and its consumer `0x037D74` reads
  table `0x0AD71C`, 0.0 in every cell, so the injector multiplier `[7AB4]` stays 1.0. On a copy with the constants filled
  in, the same code follows the sensors (emulated P1). Inferred: a heat-soak correction this calibration never uses.
  The labels "iat_filtered_31A4" / "ect_filtered_31AC" (item 97) are retired: share 0 is not a filter.
* **Outside the row:** `0x02528A` writes `[68F4]` = `0x0AAEE0`(IAT), a straight line 1.114 at −40 °C to 0.829 at 110 °C
  (−0.19 % per °C), beside a battery-voltage factor `[68F0]`. No reader of `[68F4]` was found (a lower bound) and the
  block around it (`0x0252D4`..`0x025FEC`) is unread. It is the only IAT-proportional value found; decode it next
  before blaming fuel tables for item 5.
* **Log** `0xFFFF68F4` beside IAT; `0xFFFF7AB8` / `0xFFFF7AB4` once (expect 0.0 / 1.0); and compare the open-loop
  error above and below 70 °C (158 °F), where AFL stops learning.

Not established: any reader of `[68F4]`; the writers of `[7AE2]` beyond `0x037A8E`; the 38 readers of `[6364]` outside the
range (timing, boost, idle air, AVCS, diagnostics).

## 150. The "cam-position fuel branch" `[7278]` is a constant 180 added into the injector-channel angle `[7280]`, not a fuel quantity; no cam-map or cruise-weight change moves it — **ANSWERS Batch 7 row 12 and avcs_target_trace.txt's open "what `[7278]` feeds"; 2026-12-26; SINGLE READER**

`cam_position_fuel_branch_trace.txt` (234 instruction lines, verifier 0 mismatches) and
`scripts/trace/emu_cam_position_fuel_branch.py` (9 checks PASS, about 8,000 emulated calls, three bins). Code
`0x02F22A`..`0x02F493` and `0x02F85E`, constants `0x0CBDBC`..`0x0CBDDB` and the five tables are identical in stock,
20.19c and 20.19e. None of the tables has a definition.

* **`0x02F2D8`:** `[7278]` = max(`[90A8]` × T(`0x0AD508`, load, rpm) + (1 − `[90A8]`) × T(`0x0AD4EC`, load, rpm),
  `0x0AC324`(coolant)) when gate byte `[72C9]` (pedal ≥ 0) or `[72CA]` (`[62F8]` ≥ 0) is set, or both cam-position
  bytes `[72CB]` / `[72CC]` (≥ 1000, cannot pass); `[727C]` when byte `[72A3]` = 90 (no writer of either found); else 0.
  Both tables are 180 in every cell and the floor is 0, so `[7278]` = 180 on every pass at every cruise weight, rpm and
  load.
* **What it feeds:** `0x02F22A` (knock task through `0x02EF4C`, and init) sums `[7280]` = T(`0x0AD4D0`, MAP, rpm) +
  `[72AC]` + `[7278]` = 0 + 0 + 180, and `[7284]` = `[7280]` − 170 (no reader found). `[7280]`'s one known reader is
  the injector-channel scheduler `0x03D50E` (`fns_03D856_02EB02_trace.txt`): after start each channel is armed at
  180 + `[7280]` = 360 crank degrees. So it places the injector pulse in the cycle (inferred: injection timing); it is
  not in FFB, the pulse width or AFC.
* **Cam maps and cruise weight:** the branch reads the cam positions only as dead gates and never the cam maps; the
  cruise weight blends two equal tables. Only editing `0x0AD508` / `0x0AD4EC` moves the angle (emulated P1).
  "gbr_fuel_7278" is retired.

Not established: writers of `[72A3]` and `[727C]`; a reader of `[7284]`; what the channels drive on the chip.

## 151. Exactly when the Cruise maps are used: one condition (`0x060ECC`) held 2.0 s, a 3.0 s re-entry lockout, and the maps start on Cruise at every power-on — **ANSWERS Batch 7 row 13 and item 38's "rate not established"; 2026-12-27; SINGLE READER**

`cruise_map_switch_gates_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_cruise_map_switch_gates.py`
(12 checks PASS, about 16,700 emulated calls, three bins). The parent `0x060568`, the chain `0x060E50`..`0x061243`,
the calibration `0x0D9AC4`..`0x0D9B53` and the tables `0x0AF630`..`0x0AF6A8` are identical in stock, 20.19c and
20.19e; none has a definition.

* **Rate:** `0x060568` is call 6 of task 9, every 8 ms (startup_order_trace.txt). Item 38's "cannot be stated in
  seconds" is answered: dwell 250 = 2.0 s, lockout 375 = 3.0 s, ratio swing 126 passes = 1.0 s.
* **The decision:** Cruise is requested (`[90BE]` = `[90C4]` = 1, `[90A8]` falls to 0) when for 2.0 s the torque
  value `[85E4]` stayed below CLEAR(rpm) after once being below SET(rpm), MAF stayed below 50 g/s after once being
  below 45, ECT ≥ −40, byte `[5E96]` = 0 and no fault hold (`[910D]`/`[910E]` = 2 via `[9704]`); at least 3.0 s since
  cruise was last left; and the car is below 4 km/h or byte `[65C0]` has not changed for 250/375 passes while byte
  `[65C5]` = 1. Fault bytes `[972E]`/`[9705]` force Non-Cruise. Any failing pass resets the dwell at once. Item 38's
  "any transient resets the dwell" is too broad: only these conditions do.
* **Gate values** (all three bins): SET 340/130/130/130/130/110/90/55/0 and CLEAR 350/180/180/180/180/160/140/105/70/0
  at 300/400/800/1200/1600/2000/2400/2800/3200/3600+ rpm. The IAT gate (`0x0AF6A8` = −40) cannot set; the three
  SI-DRIVE table pairs are equal and the selector is only ever 0.
* **On the highway the torque curve drops cruise:** no entry above 3200 rpm, forced exit above 3600, and at 3000 rpm
  entry needs `[85E4]` < 27.5 and exit comes at 87.5. MAF ≥ 50 g/s also exits. `[85E4]`'s unit is still unverified,
  so whether a given cruise passes needs a log.
* **Power-on:** RAM reset leaves `[90A8]` = 0 (Cruise) and the init `0x06081C` sets dwell = lockout = 0xFFFF and the
  arm to 1, so the maps run on Cruise from start until the first failing pass. Idle at low torque can stay there.
* **Not part of the decision:** `0x060AC4`, `0x060C04`, `0x061294`, `0x0613C0` read `[90BE]` but write none of the
  decision cells; they run a second machine writing `[9094]` (read by `0x0606A6`) and `[90C1]` (read by fuel code
  `0x02F046`..`0x030864`). Listed, not analysed: a lead. The scan's second writer of `[90A8]` at `0x05D5A8` is a
  literal-pool word; `0x06114E` remains the sole writer.
* Retired: "timing_dispatch_state" (`[90A8]`), "ect_warmup_mode_flag_A" (`[90BE]`), "gbr_sched_90B0/B2/B4".

Not established: `[85E4]`'s unit; what bytes `[65C0]`, `[65C5]`, `[5E96]` and the fault bytes are (their writers are
in code the region map calls data). `[90A0]` is written by `0x060608` (item 317). Log `[85E4]`, `[90BE]`, `[90A8]` on a highway run.

## 152. `[7830]` is a coolant copy and `[7868]` is "engine stopped"; the task they gate WRITES `[77D8]` — −0.06 into the closed-loop target after a lean episode — **CORRECTS ITEM 83 ("no writer"); ANSWERS Batch 7 row 14; 2026-12-27; SINGLE READER**

`closed_loop_gate_bytes_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_closed_loop_gate_bytes.py` (7 checks
PASS, about 3,600 emulated calls, three bins). Code `0x033380`..`0x033CBF`, the pointer tables `0x063A2C`..`0x063A6B`,
the constants and the records `0x0ACE54` / `0x0ACE60` are identical in stock, 20.19c and 20.19e; none is defined.

* **`[7830]` / `[7868]`:** `0x033380` (task `0x04A03E`, 64 ms; GBR = `0xFFFF7830`) stores `[7830]` := ECT and
  `[7868]` := (`[65F6]` == 1), the engine-stopped byte of item 124. They are not gate bytes of their own.
* **The lean episode:** `0x021C68` sets byte `[6554]` while the lagged front-O2 lambda `[6540]` is above 1.18 (off
  below 1.10) and counts its length in u16 `[6550]` (an overrun fuel cut is the obvious case, inferred).
* **The counter** `[7824]` (`0x033AD4`): on the 1 → 0 edge of `[6554]` it gains `0x0ACE54` = 234 (capped 654), or
  `0x0ACE60` = 2188 after 65+ passes of lean when byte `[A4DD]` = 1; −1 per pass; cleared when ECT < 70, the engine
  is stopped, byte `[786B]` (latched from byte `[7912]`) is 0, or `[43FC]` ≥ 0.25.
* **The writer item 83 missed:** `0x033A22` is handed `0x063A2C` in r5 and stores through slot 2 = `0xFFFF77D8`:
  −0.06 while the counter runs, the engine runs, byte `[7464]` = 0 and `[43FC]` < 0.25; otherwise +0.015 per pass back
  to 0. Item 83 enumerated the helpers given that table and saw only slots 1 and 3. Its "constant per power cycle" and
  its +3 % cap figures hold only while `[77D8]` = 0.
* **Effect:** `[77D8]` is an addend (through min(`[77D8]`, `[781C]` = 0)) of the closed-loop target sum of
  `0x033460`, where positive is leaner (item 108), so −0.06 asks for a richer mixture for up to 15 s (140 s on the
  `[A4DD]` side) after a lean episode, until `[43FC]` reaches 0.25. It also raises the `[7BAC]` trim toward its 3 %
  cap. `[7868]` and `[7830]` < 70 hold it off; they bound nothing else.
* `[43FC]` behaves like a rear narrow-band O2 voltage (0..5 V input regulated toward 0.7 by the `[7904]` controller,
  low after a lean episode) — inferred, not proved.
* Retired: "fuel_corr_param_B" (`[77D8]`), "gbr_afc_7830" (`[7830]`).

Not established: a writer of byte `[7912]` (in pointer table `0x063AF4`, user not found), of `[7464]` and of `[A4DD]` —
if `[7912]` is never 1 the step never fires. Log `0xFFFF77D8`, `0xFFFF7824`, byte `0xFFFF786B`, byte `0xFFFF6554` and
`0xFFFF43FC` across an overrun cut and resume.

## 153. `[5FC0]` is the gear, 1..5 (6 = none), from the same km/h-per-1000-rpm thresholds as `[6810]`; the hold controller's main / set / resume / cancel bytes are debounced bits of three raw input words — **ANSWERS Batch 7 row 15 and item 145's open points; 2026-12-27; SINGLE READER**

`gear_byte_cruise_switches_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_gear_byte_cruise_switches.py` (7
checks PASS, about 2,300 emulated calls, three bins). Code `0x0186C4`..`0x018DBF` and the constants `0x0C21C2`..`0x0C21D9`
are identical in stock, 20.19c and 20.19e.

* **The gear:** `0x018CB6` sets `[5FC0]` := 1..5 for the first threshold `[6814]`..`[6824]` that `[680C]` does not exceed,
  6 above all five, kept while the fault byte `[9704]` is set. `0x023EB8` (the writer of `[6810]`, item 120) writes
  `[680C]` := vehicle speed / (rpm / 1000) and the thresholds := "Gear Determination Thresholds A" (B and C are equal):
  stock 12.78 / 19.65 / 27.15 / 35.95 / 200, 20.19c and 20.19e 13.416 / 18.048 / 23.545 / 32.543 / 200. At 3000 rpm,
  30 / 50 / 65 / 90 / 110 km/h give gears 1 / 2 / 3 / 4 / 5 in both. `[5FC0]` differs from `[6810]` only above the
  fifth threshold, where `[6810]` stays at 5. The `[5E93]` branch needs byte `[65C5]` != 1, never true here (item 120).
  So item 145's permit "`[5FC0]` in 2..6" is "2nd gear and up".
* **The switch bytes:** `0x01871E` takes bits 1 / 3 / 0 / 2 / 4 of u16 `[4484]` into `[5FC2]` (set), `[5FC3]` (resume),
  `[5FD6]`, `[5FD5]`, `[5FD3]`; `0x0186C4` takes bits 2 / 1 / 3 of u16 `[447C]` CLEAR into `[5FC1]` (main), `[5FC4]`,
  `[5FC6]` (only while byte `[65B1]` = 1) and bit 0 of byte `[4482]` into `[5FC5]`. `[4484]` is written by `0x00CF58` /
  `0x00CFB0` from `0x00D0C0`, a port read not decoded here.
* **Debounce:** set `[5FCB]` and resume `[5FCC]` = input held 3 passes, and only while `[5FD0]` (all buttons released
  for 3 passes, `0x018BD2`); cancel inputs `[5FCD]` `[5FCE]` `[5FD1]` = held 2, `[5FD7]` = `[5FD5]` held 3, `[5FD4]` =
  byte `[65C0]` held 6; all only while `[5FF5]` and `[5FF6]`, which `0x0187F0` sets 38 passes after the latch `[6155]` /
  the resume request `[6157]` last ended. Main: `[5FC9]` = `[5FC1]` held 6 (`0x0187B0`), and `0x0188A8` toggles `[5FCA]`
  on each rising edge.
* Retired: "sensor_io_state_secondary" (`[5FC0]`), "io_peripheral_workspace" (`[5FC2]`), "gbr_io_5FC9" (`[5FC9]`),
  "atu_timer_period" (`[447C]`).

Inferred, not proved: that the bits are the cruise stalk (main / set / resume) and brake / clutch (cancel). The pass
rate of `0x018672` / `0x018660` (from `0x049BA4` / `0x048E16`) is not established, so no count is given in seconds.
Not followed: `[5FCF]` (`0x018BC6`), `[5FF9]` (`0x018C5E`), and the writers of `[6167]` `[6168]` `[61C0]` `[24E4]`
`[24A4]` `[61C4]`, which force main off. Log u16 `0xFFFF4484`, u16 `0xFFFF447C`, byte `0xFFFF4482` and bytes
`0xFFFF5FCA` / `5FCB` / `5FCC` while pressing each cruise button, the brake and the clutch.

## 154. The last idle-air SUM term `[8B60]` is an anti-stall bump, 0 .. 3.0, that acts only at a standstill with the pedal released and is 0 within 8 passes once the car moves; `0x0549FA` / `0x0549D4` are not boost code — **ANSWERS Batch 7 row 16 (items 130 / 142's open term); CORRECTS the "Task 52" boost labels; 2026-12-27; SINGLE READER**

`idle_air_term_8b60_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_idle_air_term_8b60.py` (8 checks PASS,
about 35,000 emulated calls, three bins). Code `0x0549D4`..`0x054FC3`, its constants and the records `0x0AEE1C`..
`0x0AEE6C` are identical in stock, 20.19c and 20.19e; none is defined.

* **The store** `0x054F36`: `[8B60]` = `[8BBC]`. Its × 0.0 branch needs the max of the last two battery readings
  (`[8B9C]`, `0x0549D4`) to exceed the battery lag (`[8B90]`, `0x054F18`) by 100 V, so it never fires.
* **When it can rise** (`0x054CA2`): enable `[8BA1]` (`0x054B18`: speed ≤ 4 km/h, off above 5; coolant ≥ 60 °C, off below
  55; bytes `[65D0]` = 1 and `[65C5]` = 1; bit 7 of `[61F4]` clear), rpm ≤ the ramped idle target `[8B8C]` − 100
  (latched to + 100), byte `[65C0]` = 0, u16 `[67EC]` ≥ 625, the accelerator released (`[85D7]`) for ≥ 250 passes, and the
  hold-controller cancel byte `[5FCE]` = 0. `[8B8C]` (`0x054BF2`) is the idle target `[895C]`, falling at once and
  rising +1 rpm per pass after 126 passes.
* **How much:** max of table(deficit) — `0x0AEE1C` (to 1.75) while rpm is rising, `0x0AEE30` (3.0 from 100 rpm short)
  otherwise — a peak-held slow lag of it, and table(rpm fall rate `[8B88]`) `0x0AEE58` / `0x0AEE6C` (3.0 at 15+ rpm per
  crank step). Otherwise it falls by 1.0 per pass (0.4 with `[8BA1]` = 0) to 0. **So 0 ≤ `[8B60]` ≤ 3.0, and above 5 km/h
  it is 0 within 8 passes.** With items 142 and 130 every SUM term is now bounded.
* `0x0549FA` (crank-synchronous) is a pair of rpm-change filters, not "task52_boost_feedback"; `0x0549D4` is the battery
  max, not "boost_ign_switch_filter". Retired with them: `boost_rpm_filtered_prev` (`[8B7C]`), `boost_rpm_error_filtered`
  (`[8B84]`), `boost_error_filtered` (`[8B88]`), `boost_ign_switch_filter_ws` (`[8B9C]`), `gbr_boost_8B60` / `8B8C` /
  `8B90` / `8BA1`, and the item-125 name `air_term_8B60`. `docs/boost-control.md`'s "Task 52" is corrected.

Inferred, not proved: that it catches a sag such as a clutch let out at idle or an electrical load switched on. The SUM's
air unit is still not established (item 142). Log `0xFFFF8B60` with `0xFFFF8B8C`, `0xFFFF6624` and byte `0xFFFF8BD3` at
idle when switching on the A/C or headlights and near a stall.

## 155. The IAT factor `[68F4]` is the air-density correction of the secondary-air pump model; it reaches fuel only through the secondary-air flow `[68D8]`, which is 0.0 whenever the secondary-air sequencer is off — **ANSWERS Batch 7 row 17 and item 149's "decode it next"; CORRECTS the `[4108]` "TPS / Throttle Position A" reading of `adc_pipeline_trace.txt` and the labels at `0x02528A`, `0xFFFF68DC` (`ram_coolant_alt`), `0xFFFF68C8` / `0xFFFF68EF` (`gbr_adc_*`); 2026-12-28; SINGLE READER**

`iat_factor_68f4_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_iat_factor_68f4.py` (19 checks PASS, 47,218
emulated calls, three bins, negative control). Code `0x02527A`..`0x025837` and `0x059FB4`..`0x05A067`, its constants and
the records `0x0AAECC` `0x0AAEE0` `0x0AAEF4` `0x0AAF08` `0x0AB088` are identical in stock, 20.19c and 20.19e; none is defined.

* **The writer** `0x02528A` (task `0x049CF0`) computes three factors side by side: `[68F0]` = `0x0AAECC`(battery), 1.0 at
  13.5 V; `[68F4]` = `0x0AAEE0`(IAT), 1.114 at −40 °C .. 1.000 at 20 °C .. 0.829 at 110 °C; `[68F8]` = `0x0AAEF4`(`[2200]`),
  exactly `[2200]` / 760. `[2200]` is a kept pressure in mmHg (the pressure axis of the air-density table below,
  subtracted from manifold pressure in `0x05A066`); no writer found.
* **Readers: only its own group.** The factors are read at offsets below the bases `0xFFFF6904` / `0xFFFF6908`, which is why
  item 149 found none; 28 other functions load a base near them and reach only their own cells (emulated S1). Nothing in
  timing or boost reads them.
* **It is the secondary-air pump model** (the region's sequencer `0x05A498` and its P0410..P2444 "SECONDARY AIR" records,
  `special_exit_gate_trace.txt`). `0x02538C` learns kept `[224C]` = mean of 16 samples of (`[6568]` − `[2200]`) /
  (`[68F0]` `[68F4]` `[68F8]`), 0..240, after 62 (first learn) or 15 settling passes, while `[8E7E]` = 0, `[8E46]` = 1,
  `[8E68]` = 1: a pressure rise normalised to 13.5 V, 20 °C, 760 mmHg. `[6568]` is a copy of `[4108]` (`0x021E96`), which
  scan-tool id 0x108 sends as `[4108]` / 7.5006 (mmHg → kPa), so `[4108]` is a pressure, **not** throttle position.
  With the sequencer on (`[8E7E]` = 1, no code), `0x025660` re-applies the factors: `[68D0]` = `[224C]` × factors − `[6574]`,
  a flow from `0x0AAF08`, half-step lagged into `[68D4]`, and `[68D8]` = `[68D4]` × `0x0AB088`(`[2200]`, IAT) / 60 —
  that table is 1.2048 at 760 mmHg / 20 °C, the density of air in kg/m³. Otherwise `[68D0]` = `[68D4]` = `[68D8]` = 0.0.
  `[68E4]` (expected rise, else 412) is read only by `0x059FB4`, a run gate of the sequencer (`[68E4]` ≤ 60, battery ≥ 10.9 V).
* **Fuel:** the closed-loop target adds `[68D8]` to MAF (`0x033186`: (`[63C4]` + `[68D8]`) / `[63C4]`; `0x033460`) — the
  pump's air in the exhaust. So the IAT factor moves fuel only while the secondary-air sequencer runs, after a cold start
  (item 111). **Warm it is 0.0 and the ratio is 1: this is not the light-load lean tilt** (`docs/open-issues.md` item 5);
  with item 149, no fuel term scales with IAT on a warm engine.
* Renamed: `0x02528A` (was `battery_iat_factors_68F0`), `0x059FB4`, `[68F0]`, `[68F4]`; retired `ram_coolant_alt`
  (`[68DC]` = `[224C]` / 188.16, the axis of `0x0340A0`'s SPECIAL-exit term, item 108), `gbr_adc_68C8`, `gbr_adc_68EF`.

Inferred, not proved: that `[2200]` is an atmospheric reference and `[4108]` a secondary-air pressure sensor (both are
pressures in mmHg by their use); that this car has a working pump. Not established: what `[6574]`, `[8E49]`, `[8E68]`,
`[8E69]` are; the unit of `0x0AAF08`'s output; writers of `[2200]` and `[6574]`; the readers of `[68EC]` / `[68ED]` /
`[68EE]` (`0x059DB4`, `0x05A26E`, `0x05A3F6`, `0x05D7B6`). Log byte `0xFFFF8E7E`, `0xFFFF68D8` (also scan-tool ids
0x182 / 0x183), `0xFFFF6568` and `0xFFFF2200` from a cold key-on; warm, `[8E7E]` and `[68D8]` should stay 0.

## 156. One knock count is a factor 2^(1/32) of a single A/D read of the knock channel, gated over 35..50° that start 20° after the arm-step edge; the ECU auto-ranges each cylinder's gain from its own threshold headroom and undoes it in the log scale — **ANSWERS Batch 9 row 18 and item 148's open points (`0x00A914`, the writers of `[81D0+c]` / `[81B6+c]`); CORRECTS item 148's "second writer of `[81F4]` is `0x04438C`" and the label `charge_accumulator` at `0x00A878`; 2026-12-28; SINGLE READER**

`knock_acquisition_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_knock_acquisition.py` (16 checks PASS, 6,934
emulated calls, three bins, negative control; the timer / A/D registers are modelled in the script). The code
`0x00A638`..`0x00ACF3`, `0x043750`..`0x043D67`, `0x058800`..`0x058A33`, `0x044326`..`0x04438B`, the calibration bytes it
reads and the records `0x0AE26C` / `0x0AE278` / `0x0AE284` are identical in stock, 20.19c and 20.19e; none is defined.

* **Schedule.** Task 5 (`0x00E486`) runs once per 30° crank step and calls `0x00A878`(step) before the detector
  dispatch. Steps 0/6/12/18 arm the window of slot step/6 (`0x00A914`); steps 5/11/17/23 read it (`0x00AA4C`). The
  detector for that slot runs at the next arm step.
* **Window.** It starts at `[416C]` (the step edge) + `[4318]` × `[4158]`/180 and lasts `[4314]` × `[4158]`/180
  counts of 4 MHz (`[4158]` = the last 180°, item 133). Both are programmed into the compare channel `0xFFFFF4C2` (1/16
  rate), opened in mode 1 and closed in mode 2 by the interrupt `0x00A70E`. `[4318]` = 20° at every rpm and `[4314]` =
  35° up to 4000 rpm, then 40/45/50° (`0x0AE26C` / `0x0AE278`, item 148), the same at every load.
* **Sample.** At the window end, one A/D read (`0x004912`, data word `0xFFFFF840`): `[4304]` = 5 − 5 × A/D/65536 V,
  so 0.0048828 V = one 10-bit code. The detector's `0x0AE284` makes it 32·log2(N), with N the codes below 5 V (0..320
  counts), then S = that − 32 × `[81D0+c]` + `[81B6+c]`. **One count is ×2^(1/32) = +2.2 %, and 32 counts are a doubling.**
* **Gain range.** `0x043B7C` runs right after the detector, from the slot's headroom `[818C+4c]` = threshold A + 2 ×
  spread − `[81B6+c]` (written by the detector). It sets g = 0/2/4/5/6/7 at ≥ 224/160/128/96/64/below, and range 2
  (offset 55, ×3.29) when headroom + offset ≥ 279, else range 1. It writes `[81D0+c]` = g and `[430D+c]` = g. **That is the
  writer of `[81D0+c]` and `[81B6+c]` after reset** (`0x043FE0` sets 7 at engine stop; `0x00A660` sets 7/1 at start-up).
  `0x00AB60` sends the gain code in bits 2-4 of `[414D]` (`0x011AAC`) and the range in bit 5 through `0x006BF0` slots 19
  and 18, at the end of the previous slot's window. The assumed ratios are ×4, ×4, ×2, ×2, ×2 per chip code, and ×3.29 for
  range 2. `0x0D2994` = 0xFF enables auto-ranging; the rpm route (`0x0D2D54`/`58` = 12799.8 rpm) is dead.
* **False fires (inferred).** No ROM path adds signal. A start push, a forced end and A/D clipping each make S read
  low. A flag without knock needs one of two things. One is a chip gain step far enough from the assumed ratio, 28..58
  counts (×1.8..×3.5), when a slot switches gain. Neither threshold has hysteresis, so a slot that sits on one can
  switch every window. The other is real mechanical noise inside the fixed 20°+35° window, which is the window at
  3151 rpm (the item 147 event).
* **`[81F4]`.** The second writer is `0x044326` (from `0x044300` and task `0x04907C`), not `0x04438C`. While the
  engine is stopped (`[65F6]` = 1) it seeds the load lag `[81F4]` with the current load and zeroes its high-pass
  `[81F8]`.
* Renamed: `0x00A878` (was `charge_accumulator`), `0x00A694` (was `stubpool_target_50`), `0x00A660` (was
  `init_byte_arrays_4309_430D`). Named 31 functions and cells (cluster `knock_acquisition`).

Inferred, not proved: that the gated input is an external knock-interface chip's integrator, and that `0x006BF0`
slots 18/19 set it up. Not established: the step-edge angle from TDC, the chip's real gain per code, what bit 0
of `[414D]` does, and which cylinder each slot is (now settled: knock slot 0..3 = cylinder 1, 3, 2, 4, item 441). Log bytes `0xFFFF81D0`..`81D3`, `0xFFFF81B6`..`81B9` and
`0xFFFF81AC`, f32 `0xFFFF4304` and `0xFFFF8138`, and `0xFFFF81BA`, through a repeat of the 3151 rpm × 1.49 roll-on. A
flag on the first event after `[81D0+c]` or `[81B6+c]` changed points at the gain switch.

## 157. The rest of the knock task is dead with this calibration: the probe mode `[822D]` is 0 on every call, and `[8226]` `[8238]` `[821C]` `[8218]` `[8254]` reach nothing but the switched-off probe — **ANSWERS Batch 9 row 19 and item 147's open points (`0x044E04` past its final store, `0x04530A`, the writers of `[8226]` / `[8238]` / `[821C]` / `[8218]` / `[8254]`); 2026-12-28; SINGLE READER**

`knock_task_leftovers_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_knock_task_leftovers.py` (11 checks PASS,
41,944 emulated calls, three bins, positive controls on mutated copies). The code `0x044E04`..`0x045097`,
`0x04530A`..`0x045353`, `0x045572`..`0x0455E5`, `0x045670`..`0x0456DF`, the bytes `0x0D299B`..`A6` and the floats it
compares with are identical in stock, 20.19c and 20.19e; none is defined.

* **`0x044E04` (mode select).** It keeps `[824E]` (coolant below −40 °C, cleared from −39) and `[8251]`
  (atmospheric pressure below 900, cleared from 902) and counts FLKC cells below 0 and, in a band of the grid, below −20.
  It then stores the probe mode `[822D]` = 0 / 95 / 98 / 10. **With master byte `0x0D299B` = 0, `[822D]` = 0 on every
  call.** Switched on, it would still give only 0 or 95, because `0x0D299D` = 0 makes the "count ≥ limit" test true for
  every byte. Modes 10 and 98, the only ones FBKC (`0x04438C` at `0x0445E2`) and `0x0448F4` treat differently, are
  unreachable in all three bins.
* **`0x04530A`.** Pedal figure `[8584]` ≥ 85 sets u16 `[8226]` = 0xFFFF and `[820C]` = rpm. Below 85 the count restarts at
  0 and climbs to 0xFFFE (`0x044326` sets 0xFFFE at a stop). Read only on the mode-10 paths of `0x0450AE` / `0x045354`.
* **`0x045572` (task `0x04907C`).** `[8252]` = IAT ≥ 38 °C (cleared below 35), `[8238]` = `[8252]`, and `[8218]` ramps by
  `0x0D2E98` = **0.0**, so it stays 0.0. `[8238]` does follow IAT, but its readers (`0x0445FE`, `0x0450AE`) run only in mode 10.
* **`[821C]`.** `0x044326` sets 1.0 at an engine stop. `0x045670` adds `[8220]` (0.0 unless mode 10/98) while `[822C]` ≥
  `[8232]`, so it stays 1.0. It is read only behind `0x0D299B` and in `[8200]`, whose other factors are 0.0 (item 147).
* **`[8254]`.** Written at the end of `0x04438C` (0 or 1 by path), read only by `0x044834` inside its empty window. Dead.
* Differential check: 8,640 runs of `0x04438C`, `0x0448F4`, `0x045970`, `0x0450AE`, `0x045354` and `0x044834` write
  identical bytes whatever these nine cells hold, with `[822D]` 0 or 95. With `0x0D299B` = 1 and `[822D]` = 10 the
  same test finds dependence. **None of these can move FBKC, `[8234]`, the knock-advance term or timing.**
* Named 4 functions and 12 cells (cluster `knock_task_leftovers`). Retired five contradicted names: `0x044E04`
  `task08_knock_window`, `0x04530A` `task05_knock_det`, `0x045670` `task03_knock_thresh`, `0xFFFF8218`
  `knock_det_workspace_ext` and `0xFFFF821C` `knock_thresh_calc` (none is a window, a detector or a threshold).

Not established: what `0x02F8FE` / `0x058524` report, what `[822E]`/`[822F]`/`[8230]` count, and what `[8584]` is
beyond a pedal-derived value. None of it matters while `0x0D299B` = 0 and `0x0D299D` = 0.

## 158. Byte `[7912]` is the rear-O2 trim enable, written every pass by `0x034F94` through the pointer table `0x063A88`; no gate on the path to item 152's −0.06 lean step is pinned off, so the step is live after the first warm closed-loop pass of a drive — **ANSWERS Batch 9 row 20 and item 152's open points (the writers of `[7912]`, `[7464]`, `[A4DD]`); CORRECTS find_writers' store at `0x0351BE` (a pool word) and the labels at `0x031A4C` / `0xFFFF7464`; 2026-12-28; SINGLE READER**

`lean_step_7912_trace.txt` (verifier 0 mismatches) and `scripts/trace/emu_lean_step_7912.py` (11 checks PASS, 2,996
emulated calls, three bins, negative controls). The code, the pointer tables `0x063A88` / `0x06394C`, the constants
`0x0CC094`..`0x0CC0B3`, `0x0C30F8`, `0x0C302C` and the record `0x0AD944` are identical in stock, 20.19c and 20.19e;
none is defined.

* **The writer.** `0x034F94` loads r4 = `0x063A88` and r5 = 0, pops PR and falls into a shared body at `0x034FDA`. That
  body stores `[7912]` through slot 108 (`0x063AF4`): := 1 at `0x035106`, := 0 at `0x0351DE`, on every pass. It is the
  enable of the `[7904]` rear-O2 controller that `hole9_afl_trace.txt` decoded without naming the store. The "byte
  store at `0x0351BE`" is the low half of the pool word `0x000CC094`.
* **When it is 1.** rpm < 6000, load ≥ 0.15, coolant ≥ −40, 0.895 ≤ CL target − `[318C]` < 1.036, closed loop
  (`[7448]` = 1, `[7453]` = 1), no rear-O2 DTC (`[9711]` = 0), `[7BE2]` = 0, `[94B1]` = 0 and `[63A4]` = 1. It also
  needs the **air mass since start** `[63D4]` (smoothed MAF × 32 ms, summed) to reach `0x0AD944`(start coolant):
  4,250 g at −40 °C, 1,000 g at 20, 570 g at 60, 400 g from 90 °C.
* **`[63A4]`** (`0x01FC90`) latches 1 once per reset. That happens after 32 consecutive passes of the rear-O2 signal
  `[43FC]` ≥ 0.45, or when `[8D80]` ≥ 3816.8.
* **`[7448]`** (`0x031528`) = `[8E98]` == 0, not (`[8F24]` == 1 and `[8F08]` != 0), and `[7452]` == 1 with mode
  `0x021D9A` ∈ {1, 2}.
* **Pinned bytes, all pinned open.** `[94B1]` and `[A4DD]` have no store anywhere, so both are 0 (the 2,188-pass
  branch is dead). `[7464]`'s only store is `0x031A4C`, := 0 at an engine stop, so the step's `[7464]` = 0 always holds.
  **(WRONG, item 220: `0x031A6A` sets it to 144 in a fuel cut through `0x06395C`; it counts down after the cut.)**
* **End to end** (three bins): gates held → `[7912]` = 1 → `[786B]` latches → a lean episode ends with `[7824]` = 234
  → `[77D8]` = −0.06 while `[43FC]` < 0.25. With `[63A4]` = 0, or with the load floor raised, nothing moves. **So once a
  drive has been warm in closed loop with the rear O2 active, every later overrun cut is followed by up to 234 passes
  (≈ 15 s) of a 6 % richer closed-loop target.**
* Named 7 functions and 10 cells (cluster `lean_step_7912`). Retired `fuel_trim_init_B` (`0x031A4C`) and
  `cl_throttle_gate` (`0xFFFF7464`, only ever 0).

Not established: the inputs of `[7452]` / `[7453]` in `0x03161E`, the mode of `0x021D9A`, what `[8E98]` / `[8F08]` /
`[8F24]` / `[8D80]` are, and the car's values. Log byte `0xFFFF7912`, byte `0xFFFF786B`, f32 `0xFFFF77D8`, byte
`0xFFFF63A4` and f32 `0xFFFF43FC` across a warm overrun cut and resume.

---

> **Renumbered 2026-12-28, twice.** Items 200–214 below were written on 2026-12-19 as items 139–153. A separate
> line of work (the branches from 2026-12-22 on) also used 139–154, so this branch first moved its items to 155–169;
> that line then reached 155–158 the same day, so they moved again, to 200–214. Every reference on this branch was
> moved with them. Commit subjects still carry the old numbers: 2026-12-18/19 add 61 (old 139 = 200), and the first
> renumbering commit (`22cf459`) add 45 (155 = 200).

## 200. The integer lag `0x0BEA6C` at its 11 call sites: three channels are not filtered at all, and the settle times in three files were wrong by 256 — **CORRECTS `adc_pipeline_trace.txt`, `maf_scaling_analysis.txt`, `maf_scaling_raw.txt` (and a note in `task10_analysis.txt`); closes open-holes #11 thread 2; SINGLE READER, 2026-12-19**

`scripts/trace/emu_lag_filter_sites.py` (35,169 checks, exit 0; `--table` prints the per-site table). The helper
itself was settled by item 107 (`helpers_wrap_trace.txt`, contract 24 and audit note A9): the constant at
`0x0BEA94` is `0x3B800000` = 2⁻⁸. A9 left open which coefficient word reaches `r6` at each call site; this item
closes that from bytes and corrects the three files that still said 1/65536.

**Status: one reader plus emulation; no second reader. No label, definition or generated map was changed.**

* **The routine:** state = new + trunc((1 − k/256) × (old − new)), truncated toward zero. The weight on the new
  sample is k/256. The error left over is truncated toward zero, so the state always lands on the sample exactly —
  there is no dead band. For 16-bit operands and k ≤ 256 the float arithmetic is exact (the product is below 2²⁴).
* **Every caller passes r4 = the new raw word, r5 = the state word, r6 = a ROM word** (registers read at the `jsr` in
  the emulator, all 11 sites). The same values in stock, 20.19c and 20.19e:

  | k word | k | weight on new | function (called from) | raw → state | calls every | time constant | last count of a 1 V step |
  |---|---|---|---|---|---|---|---|
  | `0x0C00B8` | 256 | 1 | `0x00A59C` (task 7 body `0x00E2FC`) | `[4040]` → `[4300]` | 1 tick | none | 1 tick |
  | `0x0C009C` | 256 | 1 | `0x005A20` (task 8 body `0x00E3B2`) | `[402C]` → `[4134]` | 4 ticks | none | 4 ticks |
  | `0x0C00BA` | 256 | 1 | `0x0056F4` (task 8 body) | `[402E]` → `[410C]` | 4 ticks | none | 4 ticks |
  | `0x0AF92E` | 64 | 1/4 | `0x00658C` (event-9 handler `0x00E576`) | `[405E]` → `[4148]` | 128 ticks | 3.5 calls = 0.45 s | 31 calls = 4.0 s |
  | `0x0AF930` | 64 | 1/4 | `0x005980` (event 9) | `[4060]` → `[412C]` | 128 ticks | 0.45 s | 4.0 s |
  | `0x0AF932` | 64 | 1/4 | `0x0081C8` (event 9) | `[4058]` → `[41EC]` | 128 ticks | 0.45 s | 4.0 s |
  | `0x0D8A68` | 64 | 1/4 | `0x00D4FC` (event-8 handler `0x00E55C`) | `[403A]` → `[44B0]`, `[4046]` → `[44B2]` | 64 ticks | 0.22 s | 2.0 s |
  | `0x0C0104` | 16 | 1/16 | `0x00812C` (event 8) | `[4032]` → `[41E4]` | 64 ticks | 15.5 calls = 1.0 s | 114 calls = 7.3 s |
  | `0x0AF92C` | 1 | 1/256 | `0x005798` (event-7 handler `0x00E54E`) | `[405C]` → `[4114]` | 32 ticks | 255.5 calls = 8.2 s | 1,156 calls = 37 s |
  | `0x0C3058` | 1 | 1/256 | `0x022292`, `0x0224DA` (from `0x049CF0`) | `[402E]` → kept word `[2218]` | 32 ticks when reached | 8.2 s | 37 s |

  Seconds assume the 1 ms tick of `startup_order_trace.txt` (Pφ = 20 MHz; Pφ is not in the ROM). Call periods are
  that file's, with each handler's call list re-read here.
* **So: manifold pressure, battery voltage and the `[4108]` channel are unfiltered.** The old table gave them
  "~256 samples to settle". Coolant, intake and fuel temperature have a 0.45 s time constant, not "~1024 samples".
  With k = 1 the last 256 counts close at exactly one count per call.
* **Each state word is seeded with the raw word at start-up** by a short entry in front of each function
  (`0x0056EC`, `0x005790`, `0x005978`, `0x005A18`, `0x006584`, `0x008124`, `0x0081C0`, `0x00A594`; 8 instructions at
  `0x00D4EC`) that the init task `0x00DF14` calls once and that falls into the function. Emulated per site.
* **Found on the way, not changed:**
  * `0x38A00000`, the float every channel multiplies its word by, is 5/65536 (volts per count). `maf_scaling_*`
    called it 1/32768.
  * `[42FC]` = −414.0 + 514.2 × V uses the two floats of the definition "Manifold Pressure Sensor Scaling_"
    (`0x0D8AD8` multiplier, `0x0D8ADC` offset; display psi = mmHg × 0.01933677). By the definition it is manifold
    absolute pressure in mmHg. The labels `baro_pressure` (`0xFFFF42FC`) and `cal_baro_scale` (`0x0D8AD8`, one of
    open-holes #8's contradictory pairs) say otherwise and were **not** changed.
  * `[4108]` = 300.0 + 165.0 × V has no definition. `0x022292` / `0x0224DA` lag the same word into the guarded kept
    word `[2218]` (and a float lag of `[4108]` into `[2210]`), with a default of 760.0 and limits 400.0 .. 800.0. The
    numbers fit a barometric pressure in mmHg and do not fit the name "TPS / Throttle Position A" in
    `adc_pipeline_trace.txt`. Not established: the conditions under which `0x022292` takes its lag path.
  * `[4110]` = −150.0 + 250.0 × V has no definition; "Front O2 / A-F Sensor" in the same file is unverified.

Files corrected: `adc_pipeline_trace.txt` (the coefficient table, rewritten), `maf_scaling_analysis.txt` (section 5
and the constants table), `maf_scaling_raw.txt` (sections 7 and 8, comments only — no instruction line changed),
`task10_analysis.txt` (a note: the "FMAC interpolation via 0xBEA6C" calls are the seed entries). Not swept:
`task_scheduler_analysis.txt:185` ("injection timing struct" for `0x00A59C`) and the auto-comment
`fuel_pump_raw.txt:4413`.

---

## 201. `0xFFFF4144` and `0xFFFF6350` are one coolant value, but `[6350]` reads 70.0 on a sensor fault and — once the engine has been at 70 °C in a run — whenever the sensor reads lower; `[6354]`, `[6358]`, `[635C]` are latched copies — **answers open-holes #11 thread 3; extends `idle_speed_trace.txt` on `0x01F6E0`; SINGLE READER, 2026-12-19**

`coolant_cells_trace.txt` (166 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_coolant_cells.py` (88,840 checks, exit 0). The code is byte-identical in stock, 20.19c and 20.19e.

**Status: one reader plus emulation; no second reader. No label, definition or generated map was changed.**

* **One quantity.** `0x00658C` writes `[4144]` (the coolant record of the lagged ADC word, item 200) and, in the same
  event-9 pass, `0x04A420` calls `0x01F6E0` first, which stores it in `[6350]`. Every 128 ticks; no extra filter and
  no delay between the two (order emulated).
* **Two substitutes, both 70.0, both only in `[6350]`:**
  1. byte `[9705]` non-zero — the coolant-sensor DTC flag of item 138;
  2. a **warm latch**: byte `[6361]` is set by the first reading ≥ 70.0 taken while byte `[65F6]` == 0 and cleared
     only while `[65F6]` != 0 (`[65F6]` = "engine stopped", item 124). While it is set, a reading below 70.0 is
     stored as 70.0, unless byte `[65C0]` == 1, `[65F6]` == 1 or bit 7 of byte `[61F4]` is set.
* **So a logged coolant value below 70 °C late in a run is not what the tables see.** The logger reads `[4144]`
  (item 107); the timing, fuel, boost, idle and AVCS tables read `[6350]` (204 literal references, 134 table records
  with a "Coolant Temperature" axis) and get 70.0. Before 70 °C is first reached the two are equal. On a healthy
  thermostat this should not show while driving; it would on a stuck-open thermostat or a long cold descent.
* **`[6354]` is a latched copy, not a running value** (as `idle_speed_trace.txt` said): written at init and at each
  0 → 1 step of byte `[65C2]`, 70.0 if the fault flag is set then. New here: `[6358]` is latched at the same step
  unless byte `[72A1]` == 3; `[635C]` takes the sensor value at that step unless `[72A1]` == 3, with no fault
  substitute; and on a 1 → 0 step of byte `[65BD]` the value (or 70.0) goes to the kept-RAM record `0xFFFF217C`.
  `[8E38]` (special-exit gate, item 111) is latched on the same `[65C2]` step.
* Stores to `[6350]`: `01F7C2`, `01F7CC` and the init stub's `01F88E`; `find_writers.py` finds the same three.

Not established: what `[65C0]`, `[65C2]`, `[65BD]`, `[72A1]` and bit 7 of `[61F4]` are (`base_timing_trace.txt` reads
`[65C0]` == 0 as the "In-Gear" branch); ten further occurrences of the word `0xFFFF4144` beside undecoded code at
`0x08E61C`..`0x0BF69C`; whether the floor is ever met on the car. **To see it: log float `0xFFFF6350` beside the
logged coolant value and byte `0xFFFF6361`.**

---

## 202. The census's fall-through entries: 45, not 30, and 41 of them are real second entries; `0x002D10` / `0x002DE4` stay outside the census by decision — **CORRECTS the "30 fall-through targets" of item 107 and open-holes #11 thread 5; census tool and map changed (fields added, partition unchanged); SINGLE READER, 2026-12-19**

`census_fallthrough_note.txt` (the pair table) and `scripts/mapping/census_fallthrough.py` (10,219 checks, exit 0; it
re-derives every pair from bytes and tests the census fields against that; `--note` prints the boundary instructions).

**Status: mechanical, one reader. No function was decoded. No label or definition changed.**

* **"30" is stale.** It was item 107's count of entries the code above falls into *and nothing calls*. Item 119's
  census fix rejected the false `ptr` seeds among them; the same rule gives **4** on today's census
  (`0x082ABE`, `0x083A34`, `0x0A98D8`, `0x0A9AC0`, all `tailbra`: shared tails another function branches into).
* **Counting every entry the function above runs into, there are 45**, and none is a wrong entry:
  19 *prefix* pairs (the upper entry is also called from elsewhere; the lower function ends by running it — nine are
  the start-up seeds of the sensor channels of item 200), 19 *twice* pairs (the lower function calls the upper entry
  and then falls into it with a second argument set), and 7 *tail* pairs (the 4 above plus 3 long-jump targets inside
  the giants `0x091AA4` and `0x092F1A`).
* **What the partition hides, now recorded:** each census row carries `fallen_into_from`, the row above `falls_into`,
  and `fn_dump.py` prints both in its header. `callers` never included the function above (`0x00658C` showed one
  caller and has two ways in). A lower function's size stops at the boundary: **the giants `0x091AA4` and `0x092F1A`
  are 2,382 and 2,492 instructions**, not 2,263 and 2,383.
* **`0x002D10` (92 instructions) and `0x002DE4` (109)** — unreferenced, listed in `rtos_core_trace.txt` — are skipped
  by the orphan pass because `0x002D10` sits behind two pool longs (`0x002D08`, `0x002D0C`) that no instruction
  loads, and `0x002DE4` behind `0x002D10`'s own literals. A rule that accepts that case finds exactly these two and
  nothing else in the ROM (reported as `unreferenced_not_seeded` in the census summary). **They were not added:**
  `emu_rtos_core.py` asserts they are outside the code map, and adding them moves the denominator to 5,097 functions /
  286,375 instructions. Owner's call.
* **The census map was regenerated** (`disassembly/maps/function_census.json`): same 5,095 entries, extents, evidence
  and callers; the new fields; and the analysis added by items 136–138, 200–201 (analysed 74,503 → 76,328 instructions,
  26.0 % → 26.7 %; functions ≥ 90 % analysed 1,270 → 1,289; never touched 3,493 → 3,473).
* **Found stale on the way, not fixed:** `scripts/trace/emu_helpers_interp.py` stops at its "E9 continuations"
  assertion (it expects `0x020000` to be a census entry; item 119 removed it). Same class as the stale scripts
  listed in `docs/exploration/SESSION_2026-12-18.md`.

---

## 203. Function programme batch 7, cluster 1: the throttle servo `0x057018` is a PI position loop on a lead-filtered count, and it leaves no standing error — **NEW; CORRECTS the label `ol_sensor_processing` at `0x04AFC4`; closes N1 of `throttle_plate_trace.txt` (item 130); SINGLE READER, 2026-12-19**

`throttle_servo_second_read_trace.txt` (1,206 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_throttle_servo_second_read.py` (157,027 checks, exit 0, about five minutes; `--quick` 30 s).

**Status: one reader plus emulation; no second reader, no audit. No label, definition or table was changed.**
The emulation is a Python transcription of all 24 functions run against the ROM from the same random and targeted
RAM: every byte either side writes is compared, per function and for the whole pass. 1,161 of the 1,174 instructions
ran; the other 13 are two arms no state reaches with the shipped constants.

* **What runs it.** `0x007F44` (every-tick task 7) posts event 27 on every second call; its handler `0x04AFC4`
  (was `ol_sensor_processing`) runs `0x02262C`, the measured-side routine `0x01D2FC`, the servo, and `0x04B1C4`. So one servo
  pass per 2 ticks; the target (`0x0579B4`, task 9) changes every 4 passes.
* **The loop.** Error e = T′ − M on counts of 1/32.768 internal plate unit (T′ = the target, rounded to 4 counts
  unless byte `[624C]` == 1). The controller acts on ef = T′ − y, where y is M through a lead filter (zero at
  z = 0.932, pole at z = −0.542: about 13.6 passes of rate). P = Kp·ef/256, an integrator fed by Ki·ef/256 with
  anti-windup at ±100 %, a kick into the integrator when the target starts to move or reverses, sum × battery factor
  (3584 / volts), clamp ±2048 = ±100 %, a 0.98 % dead band and a snap to 100 % above 89.3 %.
* **Gains.** Rest: Kp = 768/256 = 3.0 duty counts per count, integral ≈ 0.586 duty counts per count per pass (about
  14 % duty per second per count). While |e| > 16 counts, or for the first 12 passes inside that band, both come from
  tables of |e| (Kp 2.75..3.0).
* **Does the plate follow the target?** By construction yes: the integrator's input is zero only when y = T′. The
  filter's rest gain is 0.998, so the measured count rests a few counts above the target on average. [CORRECTED
  2026-12-28, item 215: the band is about −5..+14 counts, not 0–9.] A model run against an assumed motor settles at target +0..+6 counts. This agrees with
  the flat residuals of the 11-24 log in `docs/pedal-throttle.md`.
* **When it does not try.** Byte `[8D54]` = 1 only while byte `[8CA9]` == 1 and byte `[973A]` == 0; otherwise the
  command is 0 and the plate is on its springs, the integrator is reset and the filter is preset for a bumpless
  start.
* **Nothing here is tunable or tuned:** no definition, and the code, the constants (`0x0D6179`..`0x0D620C`) and the
  five tables (`0x0AE850`..`0x0AE880`) are byte-identical in stock, 20.19c and 20.19e.

Not established: the measured side (`0x01D2FC` and its callees, about 350 instructions — how `[624A]` is built and
how it relates to the logger's `[62D4]`); what sets `[8CA9]` / `[973A]`; the kept byte `[2172]` and kept float
`[2150]`; `0x056DB8` (an output on `0xFFFFF754` beside the servo); and the motor. **Log float `0xFFFF8D4C`** (the
command in percent) beside throttle to see the loop work. Proposed names are at the end of the trace file, NOT
applied.

After this item the census reads 77,495 instructions analysed (27.1 %), 1,316 functions ≥ 90 % analysed, 3,449 never
touched.

---

## 204. Function programme batch 7, cluster 2 (first family): `0x090930` is the cam target-following monitor that reports P0011 / P0021; it checks the error, never the map — **NEW; narrows N9 of `avcs_target_trace.txt` (item 127); SINGLE READER, 2026-12-19**

`avcs_follow_monitor_trace.txt` (599 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_avcs_follow_monitor.py` (104,681 checks, exit 0, about 95 s; `--quick` 40 s).

**Status: one reader plus emulation; no second reader, no audit. No label, definition or table was changed.** The
emulation is a Python transcription of the ten functions run against the ROM from the same random RAM, comparing
every byte written and every call that leaves the family; all 599 instructions ran. Code, constants and pointer
records are byte-identical in stock, 20.19c and 20.19e.

* **What it reports:** DTC records 20 and 21 (P0011 / P0021 in the record table of item 138), once per 64 ticks, per cam.
* **What it judges:** the error = unlagged target − position (`[91A4]` / `[91A8]`), summed by sign while the target
  is steady and non-zero. After 313 accumulating passes (20 s): FAIL if the positive sum > +5300 or the negative sum
  < −5300, else PASS; then it restarts. **That is 16.9° of average standing error** (16.9 passes and 17.0 fails on the
  ROM). With byte `[36F4]` == 0xA5: 469 passes and ±3000 (6.4°). **No threshold is a limit on a cam-map value.**
* **When it looks:** byte `[AE09]` == 1, the enable list answers 1 for monitor 75, coolant > 60, engine speed ≥ 1300,
  cam feedback active (`[91F9]`), both cams' targets summed since the start ≥ 8000 degree-passes, and both targets
  changing by less than 1.07° per pass for 47 passes. A healthy cam gets its first PASS 680 passes (43.5 s) after a
  start at a steady 25° target.
* **A second half is inert:** `0x090B38` wants the error outside ±100° for 313 passes. It only ever passes.
* **For a cam-map edit:** a moving target is not judged, a target of 0 never is, and a cell the cam cannot reach or
  hold is what fails — only after 20 s of holding it.
* `0x0582D2` (`check_engine_running_diag`) and `0x0A6728` (`engine_running_state_eval`) are not about a running
  engine as far as their 20 instructions show: `0x0582D2(n)` returns a per-monitor answer from a list. Labels not
  changed.

Not established: the enable list `0x0A6742` (so whether this monitor runs on the car), what sets `[AE09]`, the
result recorder `0x058318`, the second entry `0x090942`, and the other two families of the cluster (`0x06E7D8`,
`0x072674`). **Log floats `0xFFFF91A4` / `0xFFFF91A8` beside the targets** to see the real margin.

---

## 205. Function programme batch 7, cluster 2 (second family): `0x072674` is the cam-solenoid circuit monitor (P2088 / P2089 / P2092 / P2093) — electrical, nothing to do with the cam map — **NEW; SINGLE READER, 2026-12-19**

`ocv_circuit_monitor_trace.txt` (369 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_ocv_circuit_monitor.py` (50,267 checks, exit 0, 23 s).

**Status: one reader plus emulation; no second reader, no audit. Nothing changed besides the new files.**

* Every 16 ticks, per solenoid, from the output duty `[91CC]` / `[91D0]`, the wanted current `[9300]` / `[9304]` and
  the measured current `[92F0]` / `[92F4]`:
  **open** (records 90 / 88): duty ≥ 99.61 % with measured < 0.306; **short** (records 89 / 87): duty < 0.39 % with
  measured ≥ 0.306. Each must hold 125 passes in a row (2.0 s). The pass verdicts need |wanted − measured| < 0.08
  (and, for "open", wanted ≥ 0.14) for 125 passes.
* Enabled while byte `[AE09]` == 1, the enable list answers 1 for monitor 74 and cal byte `0x0D9E5C` == 0.
* **No cam target, position or map is read.** A cam-map edit cannot trip these four codes.
* Code and constants identical in stock, 20.19c and 20.19e; no definition names a constant.

Left in cluster 2: the `0x06E7D8` family and the second entry `0x090942`.

## 206. Function programme batch 7, cluster 2 (third family): `0x06E7D8` learns a cam rest reference at a standing idle and reports P0016 / P0018 against it; it never sees a cam-map value — **NEW; confirms `ssm_writable_settings_trace_2026-12-11.txt` part 11 and settles its inferred P0016 / P0018; NARROWS row 0x2A3 of `docs/ssm-writable-settings.md`; SINGLE READER, 2026-12-19**

`cam_correlation_monitor_trace.txt` (825 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_cam_correlation_monitor.py` (130,748 checks, exit 0, about five minutes; `--quick` about three
and a half).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: one row of
`docs/ssm-writable-settings.md`, a section in `docs/avcs.md`.**

* Every 8 ticks (task 9), per cam: V = cam-block cell `[91AC]` / `[91B0]` + a coolant term + a speed term, and F = V
  filtered halfway per pass.
* **Learning.** With the conditions below held, a 625-pass (5 s) window keeps the maximum and minimum of each F and
  of engine speed. Spreads under 2.0° (both cams) and 100 rpm: each reference becomes the middle of its range, in
  kept RAM (`0xFFFF24E8` / `0xFFFF24EC`, state word `0xFFFF24F0`). It goes on re-learning while both cams are within
  8.5° of their reference, so slow drift is followed.
* **Verdict**, DTC records 117 / 116 = P0016 / P0018: FAIL when |F − reference| > 8.5° for 2,500 passes (20 s), or
  the edge angle `[9154]` / `[9158]` is outside 17..55° for 2,500 passes. PASS when within 8.5° and the angle has
  been inside 17..55° for 125 passes; it is then reported again on every pass.
* **When.** Byte `[AE09]` == 1, `[65BD]` == 1, `[9124]` == 1, 600 ≤ engine speed < 1000, word `[67EE]` ≥ 59, bytes
  `[65BF]` / `[65C0]` unchanged for 375 passes; then the list `0x0582D2(76)` == 1, both cam targets < 0.01,
  |`[915C]`| and |`[9160]`| < 1.0, for 375 more passes; coolant ≥ 60 for the range half, ≥ 70 for the reference
  half and the learning. From zeroed RAM on the ROM: reference stored on pass 1374 (11.0 s), first PASS on pass
  1375; a value 9° off a kept reference fails on pass 3249 (26 s); 8° off is re-learned instead.
* **No cam-map cell is involved.** `[9124]` == 1 is the control's idle base-angle-learning state, which needs the
  accelerator released, and in that state the target is 0 by two routes whatever the maps hold
  (`avcs_target_trace.txt` ANSWER 2a, 2b, 2d, audited). A deduction from two decodes, not a joint run.
* **Cluster 2's question — which thresholds a cam-map edit must stay inside — has the same answer in all three
  families: none on the map.** P0011 / P0021 judge standing error at a steady non-zero target (item 204), the four
  circuit codes are electrical (item 205), P0016 / P0018 look only at the resting cam.
* **SSM setting 0x2A3** (byte `[8F15]` == 90): the earlier trace's control flow is confirmed, and its inferred codes
  now rest on the record numbers this family reports. Narrowed on the ROM: the setting zeroes the learned STATE on
  every pass, not the reference words; the reference half then neither passes nor fails; **the edge-angle half
  still fails the two records**. Released, the reference is learned again (the window carries on from where it
  stopped). The doc row said "the correlation check is off until it relearns".
* This reference is not the control's learned base angle `[36D8]` / `[36E0]` (item 127); the monitor keeps its own.
* Code, constants, the three pointer records and the four small tables are identical in stock, 20.19c and 20.19e;
  no definition names any of them.

### Not established

1. What cell `[91AC]` / `[91B0]` is in the cam block, and so what angle the reference physically is.
2. The writers of `[AE09]`, `[65BD]`, `[65BF]`, `[65C0]`, `[67EE]`; the list behind `0x0582D2`.
3. The other writers of the kept cells (`0x06E834` / `0x06E844` / `0x06E854`, the checker `0x06E7F6`); `0x06E760`,
   `0x06E79C` and `0x06E7C2` were read, not emulated.

The plan's cluster 2 list is complete with this. Found beside it and not in the plan: the second entry `0x090942`.

## 207. The "enable list" `0x0582D2` is a fault inhibit — a per-monitor list of DTC records whose stored bit holds the monitor off; it is empty for the cam circuit and correlation monitors. `0x090942` / `0x090962` keep an in-use ratio for the cam monitor — **CORRECTS the labels `check_engine_running_diag` (`0x0582D2`) and `engine_running_state_eval` (`0x0A6728`), and a caller note in `avcs_follow_monitor_trace.txt` (item 204); settles "is it enabled on the car?" of items 204–206 as far as the list goes; first part of batch 7 cluster 3 ("lists 70 / 71"); SINGLE READER, 2026-12-19**

`monitor_inhibit_list_trace.txt` (398 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_monitor_inhibit_list.py` (52,530 checks, exit 0, about two minutes; `--quick` 15 s).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: prose in
`avcs_follow_monitor_trace.txt`, `ocv_circuit_monitor_trace.txt`, `cam_correlation_monitor_trace.txt`; `docs/avcs.md`.
No label was changed.**

* **`0x0582D2(n)`** hands n to `0x0A6728`, which calls `0x0A6742` (or answers 1 for everything when calibration byte
  `0x0C474A` ≠ 0; it is 0 in all three bins). `0x0A6742` walks the list at `*(0x0AA3E4 + 8n)` — DTC record numbers
  ended by 0xC3 — and answers **0 when the status bit of any listed record is set in the kept array
  `0xFFFF3836 + 2·slot`, else 1**. 111 lists; 50 are empty. Table, lists and code identical in stock, 20.19c, 20.19e.
* So it is not a switch. The bit is set by the record's "fail" report and cleared by its "pass" (cited from
  `afl_other_readers_trace.txt`). With nothing stored every monitor gets 1.
* **The cam monitors.** Lists 74 (solenoid circuit, item 205) and 76 (correlation, item 206) are empty: always 1.
  List 75 (P0011 / P0021, item 204) holds the cam-sensor codes P0340, P0345, P0341, P0346, the four circuit codes
  P2088, P2089, P2092, P2093, and P0366, P0391 (the last two switched off in every bin).
* **Boost.** List 70 is empty; list 71 is P0245 / P0246 — as `boost_control_trace.txt` found by emulation (item 126).
* **The codes the tune switches off.** 20.19c / 20.19e clear the enable byte of 34 records stock has on. Nine of
  them are in lists (P0458, P0459, P0037, P0038, P0137, P0138, P0140, P2096, P2097). Their monitors can no longer
  set the bit (cited contract of `0x09ED90`), so they no longer hold off the monitors of lists 0–9, 11, 12, 18, 20
  and 42. A bit set before the flash is not followed.
* **Who asks.** 110 call sites of `0x0582D2` in 100 functions, every one with a constant number; 67 different
  numbers. `0x0A7B32` (not decoded) asks `0x0A6728` directly for 20. 36 lists have no caller found (a lower bound).
* **`0x090942`** (task 12, about once a second) keeps, per cam, how often the P0011 / P0021 monitor reached a
  verdict (kept words `0xFFFF30DC` / `0xFFFF310C`) against how often a run qualified (`0xFFFF30E0` / `0xFFFF3110`:
  cam feedback active on more than 10 passes, or on two separate runs of two), each counted once a run; and the
  ratio in 1/8192 (`0xFFFFAC1A` / `0xFFFFAC36`). "Reached a verdict" = the record's bit in the volatile array
  `0xFFFFADAC` is clear: the start-up routine `0x09EB62` sets it for every enabled record (first loop read and
  emulated; the rest of that function is not decoded), and a "fail" or "pass" report clears it. **`0x090962`** halves both counts when one reaches 0xFFFF. By that
  arithmetic it is an in-use performance ratio — an inference; no reader was decoded. It feeds no control and no
  verdict found.
* **Labels.** `check_engine_running_diag` and `engine_running_state_eval` are contradicted: nothing about a running
  engine is read. Proposed names are at the end of the trace; not applied.
* **Own error corrected.** Item 204's trace gave `0x090942`'s caller as `0x0729DC` and listed `0x090FFC` / `0x091008`
  under it. The caller is `0x04A6FA`; those two belong to `0x090962`.

### Not established

1. Bytes `0xFFFFA59D` and `0xFFFFA5A3` (read by some fifteen functions of other monitors in the same way).
2. Whether anything sets bits of the volatile array `0xFFFFADAC` again within a run, and whether anything but a
   reset clears the once-bytes and the counters (no other writer found; a lower bound).
3. The readers of the counts (`0x0878E2`), `0x0A7B32`, and the block's other entries (442 instructions, listed in the
   trace).
4. A status bit that was set before its record was switched off; what clears the kept array besides a "pass".
5. What each monitor number is, beyond the callers named in the trace's table.

## 208. The monitor gate bytes `0xFFFFAE08`–`0xFFFFAE0E` are a chain of plain conditions rewritten every 32 ticks; `[AE09]` — which the cam monitors and the boost duty monitor need — is "key on, no test mode, 2 s after a code clear, battery ≥ 10.9 V" — **NEW; settles "who writes `[AE08]` / `[AE09]`" of `boost_control_trace.txt` (item 126) and of items 204–206; second part of batch 7 cluster 3; SINGLE READER, 2026-12-19**

`monitor_gate_bytes_trace.txt` (170 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_monitor_gate_bytes.py` (50,076 checks, exit 0, about 10 s; all 170 instructions executed).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: pointer notes in the
three cam-monitor traces and (marked as added, outside its audit) in `boost_control_trace.txt`; `docs/avcs.md`.**

* The 32-tick task `0x049CF0` calls `0x09EED8` (six small functions, interrupts masked) and `0x09E1CA` → `0x0A6122`:

  | byte | is 1 when |
  |---|---|
  | `[AE08]` | byte `[8E98]` == 0 (key-off state, cited) and byte `[AE10]` == 0 and byte `[8F24]` ≠ 1 (test mode, cited) |
  | `[AE09]` | `[AE08]` and battery `[4130]` not below 10.9 |
  | `[AE0A]` | `[AE09]` and barometric pressure `[6898]` not below `0x0D88F8` = 563.0 |
  | `[AE0B]` | `[AE0A]` and `[637C]` not below `0x0D88FC` = 9.6 |
  | `[AE0C]` | `[AE09]` and `[682C]` not below `0x0D8900` = −7.0 |
  | `[AE0D]` | `[AE08]` and byte `[7D18]` == 0 |
  | `[AE0E]` | battery not below 10.9 (no chain) |

  No hysteresis and no count: a value on the limit passes, one below fails on that pass.
* **`[AE10]` is a hold after a code clear.** Only the service-0x04 handler `0x098FE4` loads it (byte `0x0D88A0` = 63)
  and zeroes the gates; `0x0A603A` steps it down once a pass. Every monitor behind these bytes stands still for 63
  passes (2.0 s) after a "clear codes" and resumes on the 64th; after a reset there is no hold (both run on the ROM).
* **So the cam monitors' and the boost duty monitor's `[AE09]` == 1 is nothing a tune touches**, and on a running
  car with a healthy battery it is 1. With item 207 every enabling condition of the three cam monitors is now read.
* Readers: seven getters at `0x0584BE + 10·i` (43, 59, 6, 2, 0, 0, 9 callers) and one direct reader of `[AE08]`,
  `0x0A8D14`. `[AE0C]` and `[AE0D]` have no reader found.
* Thresholds, delay and code are the same in stock, 20.19c and 20.19e; no definition names them.

### Not established

1. What `[637C]` and `[682C]` are (a fuel level and a temperature would fit their axis spans), and byte `[7D18]`. `[682C]` is settled in item 237.
2. What `0x0A8D14` gates on `[AE08]`; byte `[AE0F]` and its writer `0x09DEAC`.
3. **Byte `[97F9]`**, the last open input of the boost duty monitor. Read, not emulated in this item: `0x072F5E`
   (task 9, through `0x072F54`) stores seventeen results of `0x00C9E8(chip, channel)` into `[97F1]`..`[9801]`, and
   `[97F9]` = `0x00C9E8(1, 4)`. `find_writers.py` missed that store. About 280 instructions with the routines that
   read the bytes back (`0x073006` / `0x07307E`); that is what is left of cluster 3.

## 209. Byte `0xFFFF97F9`, the boost duty monitor's fault input, is a status fetched from a mailbox every 128 ticks — one of seventeen output-driver status bytes `[97F1]`..`[9801]` written by `0x072F5E` — **NEW; settles "what byte `[97F9]` is (no writer found)" of `boost_control_trace.txt` (item 126) as far as the code goes; closes batch 7 cluster 3; SINGLE READER, 2026-12-19**

`driver_status_bytes_trace.txt` (278 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_driver_status_bytes.py` (35,113 checks, exit 0, about two minutes; `--quick` 16 s; all 278 instructions executed).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: a section in
`docs/boost-control.md`.**

* Task 9 calls `0x072F54` on every 16th pass, 128 ticks [CORRECTED 2026-12-28, item 215; this said every 8 ticks]. `0x072F5E` calls `0x00C9E8(chip, channel)` seventeen times and stores each
  answer in its own byte, `[97F1]`..`[9801]`; **`[97F9]` = `0x00C9E8(1, 4)`**. The stores use a base register held
  across the calls, which is why `find_writers.py` shows no writer for any of these bytes.
* `0x00C9E8` returns byte `[4452 + 20·chip + channel]` of a mailbox and leaves 0xFF there: each status is delivered
  once, and a read with nothing new returns 0xFF.
* `0x073006` / `0x07307E` then walk a table of the same seventeen bytes (`0x097BB0`, 28 pairs of pointer and chip)
  and set `[97F0]` = 1 when chip 0 or chip 1 gave no status 0..3 on this pass.
* **Cluster 3's question — is the duty monitor, and its link to the duty, enabled on the car — is answered:** it
  runs on any running car (items 207, 208) and acts only when that reported status is 1, 2 or 3. Nothing in a tune
  sets it off.

### Not established

1. [ANSWERED by item 141: `0x00CEE6`, from a serial link polled every 32 ticks.] Who fills the mailbox (`0x00CEE6` loads its address; `0x00CB08`, read, initialises it to 0xFF), so what a "chip"
   and a "channel" are, what 1 / 2 / 3 mean electrically, and how often a status arrives. If it arrives less often
   than every 8 ticks, the parts of item 126's contract that need `[97F9]` == 0 on two calls in a row would not be
   met — not checked.
2. The readers of the other sixteen bytes and of `[97F0]` (listed in the trace), and `0x08CF84`, the second caller
   of `0x00C9E8`.

## 210. Function programme batch 7, cluster 4 (first term): `0x053ED8` writes the idle-air addend `0xFFFF8AFC` — air for ignition retard, 0 when there is none — **NEW; CORRECTS the label `etb_thermal_protection` at `0x053ED8` (already called unsupported by `throttle_plate_trace.txt`, item 130); SINGLE READER, 2026-12-19**

`idle_air_retard_term_trace.txt` (162 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_idle_air_retard_term.py` (8,812 checks, exit 0, about 50 s; all 162 instructions executed).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: a section in
`docs/pedal-throttle.md`. No label changed.**

* Every 8 ticks: P = T(X) · W(coolant) · K, with X = `[7FBC]` + `[8000]` (the timing integrator plus the
  cold-running retard, both cited from `timing_sum_trace.txt`). `[8AFC]` takes P at once when P is higher, else moves
  half the distance per pass (a sixteenth while byte `[67FC]` == 1) and lands on P within 0.0046.
* T: 0 at X = 0, 0.70 at 2°, 1.90 from 14° (byte `[647C]` ≠ 1) or 0.11 at 3° to 1.28 from 21° (`[647C]` == 1); the
  record's second axis, the idle speed target, changes nothing. W: 3.8 cold, 3.5 at 40–60 °C, 1.6 at 70, 1.0 from
  80 °C. K: five calibration floats chosen by state, all 1.0.
* **The bound the plan asked for:** warm, the term is at most 1.90 air units and 0 with no retard; cold, up to 3.8
  times that (20° at 20 °C gives 6.83, run on the ROM).
* Code, records and constants identical in stock, 20.19c and 20.19e; no definition names any of them.
* The 0.0625 step also shows the general form of the lag `0x0BEA40`: old + step · (new − old). Item 206's trace wrote
  it the other way round for a step of 0.5, where the two forms give the same number; its wording is corrected.

### Not established

1. Whether `[7FBC]` is ever non-zero on the car (item 111) and how large `[8000]` is on a cold start.
2. Bytes `[65C5]`, `[67FC]`, `[8E7E]`, `[647C]`; the air unit.
3. The other three terms of cluster 4: `[8A14]` (`0x052BCE`, 256 instructions), `[8B30]` (`0x054260`, 327),
   `[8B5C]` (`0x054852`, 193).

## 211. Function programme batch 7, cluster 4 (second term): `0x054852` writes the idle-air addend `0xFFFF8B5C` — air when engine speed sags while pulling away at walking pace, 0 to 10 — **NEW; CORRECTS the labels `task51_boost_wg_calc` (`0x054852`) and `boost_wg_duty_final` (`0xFFFF8B5C`), already doubted by `throttle_plate_trace.txt` (item 130); SINGLE READER, 2026-12-19**

`idle_air_speed_drop_term_trace.txt` (193 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_idle_air_speed_drop_term.py` (13,005 checks, exit 0, about 17 s; all 193 instructions executed).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: the section in
`docs/pedal-throttle.md`. No label changed.**

* Called on every step of the crank-synchronous task `0x04AA58`. It keeps a reference speed `[8B50]` just under the
  engine speed N = `[6640]` — max(N of the step before − 10..50 + gain × its change, reference − 10..100) — and sets
  the term to max(term − 0.005, air(N − reference)); air is 2 units per 100 of drop, 10 at 500 and beyond.
* That arm needs: byte `[65C5]` == 1, accelerator not released (`[64F5]`), byte `[65C0]` ≠ 1, vehicle speed at 4.0 or
  less (flag cleared above 5.0), all held for 8 steps. Otherwise the term only falls: to 0 at once when not enabled,
  1.0 a step with the accelerator released or `[65C0]` == 1, 0.01 a step above walking pace.
* **The bound the plan asked for:** 0..10 air units, and above 5 km/h it can only decay — from its maximum it is
  gone in about 83 engine revolutions. While driving it is 0 except for the tail of a pull-away.
* Code, records and constants identical in stock, 20.19c and 20.19e; no definition names any of them.

### Not established

1. What `[6640]` and `[6644]` are exactly (an engine speed and its change per step, by their use; label
   `rpm_mean_last_revolution` untested); bytes `[65C5]` and `[65C0]`.
2. The other two terms of cluster 4: `[8A14]` (`0x052BCE`, 256 instructions), `[8B30]` (`0x054260`, 327).

## 212. Function programme batch 7, cluster 4 (third term): `0x052BCE` writes the idle-air addend `0xFFFF8A14` — the learned air, three kept cells stepped from the idle feedback — **NEW; CORRECTS the label `etb_torque_map` at `0x052BCE` (already called unsupported by `throttle_plate_trace.txt`, item 130); SINGLE READER, 2026-12-19**

`idle_air_learned_term_trace.txt` (256 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_idle_air_learned_term.py` (19,845 checks, exit 0, about 27 s; all 256 instructions executed).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: the section in
`docs/pedal-throttle.md`. No label changed.**

* `[8A14]` = clamp(`[8A1C]` + `[3428]` + load cell, ±150); load cell = `[3430]` or `[3438]` (by byte `[65C3]`) while
  byte `[5BE3]` == 1, else nothing. The three are guarded records in kept RAM. `[8A1C]` belongs to a condition that
  needs a latched coolant below −40 °C and stays 0.
* **Learning.** While byte `[8A20]` == 1 two counts run on the idle feedback `[8998]`: passes at +0.1 or more, and
  passes under −0.1. On a sample pass (one in eight) the cell of the present condition steps +0.08 or −0.08 when its
  count has reached 250 (2.0 s), is clamped and written back. Under a steady feedback the cell steps every 256
  passes (run on the ROM).
* **Bounds:** base −0.6..6.0, load cells −1.0..6.0; with the kept flag `[3470]` == 1 they become ±0.6 and ±1.0, and
  the clamp acts on the next sample pass without any step (a cell at 3.0 is cut to 0.6).
* **The bound the plan asked for:** the term is within ±1.6 air units once `[3470]` is 1 (up to +12 before). It is in
  the sum on every pass, and its positive part, times 0.5 in that state, is in the off-idle floor target of item
  130: at most +0.8 on the floor while driving.
* The routine reads no vehicle speed and no pedal: whether learning pauses while driving rests on byte `[8A20]`,
  which is not established.
* Code and constants identical in stock, 20.19c and 20.19e; no definition names any of them.

### Not established

1. Byte `[8A20]`; bytes `[5BE3]` / `[65C3]` (a load and its level, by `idle_speed_trace.txt`).
2. When `[3470]` becomes 1 on the car, and the cells' values there — log `0xFFFF3428`, `0xFFFF3430`, `0xFFFF3438`
   and byte `0xFFFF3470`.
3. The last term of cluster 4: `[8B30]` (`0x054260`, 327 instructions).

## 213. Function programme batch 7, cluster 4 (last term): `0x054260` writes the idle-air addend `0xFFFF8B30` — a slow and a quick correction towards a kept reference, added after the clamp of the sum — **NEW; CORRECTS the label `etb_altitude_temp_comp` at `0x054260` as far as the function goes; closes batch 7 cluster 4; SINGLE READER, 2026-12-19**

`idle_air_reference_term_trace.txt` (327 instruction lines, verifier 0 mismatches against stock and 20.19c) and
`scripts/trace/emu_idle_air_reference_term.py` (25,423 checks, exit 0, about 40 s; all 327 instructions executed).

**Status: one reader plus emulation; no second reader, no audit. Changed besides the new files: the section in
`docs/pedal-throttle.md`. No label changed.**

* Error `[8B38]` = kept reference − `[8B28]`; the reference is `[344C]` with the load byte `[5BE3]` on and `[3454]`
  with it off, each with a kept "valid" byte. Term `[8B30]` = slow part `[8B2C]` + quick part `[8B34]`.
* It acts only with byte `[8B1C]` == 1, a valid reference, and six state bytes (`[5BE3]`, `[65BF]`, `[65C6]`..`[65C9]`)
  unchanged for 125 passes (1.0 s). On other passes the term keeps its value.
* Slow part: +0.0008 a pass while the error is 0.3 or more and the term under 0.7; −0.0008 while the error is −0.5
  or less and the term above −1.25; else 0.0002 towards 0; clamp −1.8..1.8 (0..1.8 while kept byte `[3444]` == 1).
  Quick part: set once to (error ∓ 0.5) × 1.0 clamped to 0..0.5, then left alone until byte `[8B1D]` is cleared
  elsewhere.
* **The bound the plan asked for:** −1.8..+2.3 by the clamps, −1.25..+1.2 by the stepping rules. It is added after
  the sum's clamp (item 130), so the ceiling does not limit it.
* **Cluster 4 as a whole** (items 210–213), warm and without ignition retard: `[8AFC]` = 0; `[8B5C]` = 0 above 5 km/h;
  `[8A14]` within ±1.6 once its kept flag is 1; `[8B30]` within −1.25..+1.2. Code and constants of all four are
  identical in stock, 20.19c and 20.19e, and no definition names any of them.

### Not established

1. What `[8B28]` measures; who sets `[8B1C]`, clears `[8B1D]` and writes the kept references. The neighbours
   `0x05456E` (61 instructions) and `0x054640` (166) load the same bases and are not decoded.
2. Whether the term acts while driving: the function reads neither speed nor pedal. Log `0xFFFF8B30`, `0xFFFF8B28`
   and bytes `0xFFFF8B1C`, `0xFFFF8B1D`.
3. The six state bytes; the second reader of `[8B30]`, `0x01D540`.

## 214. Function programme batch 7, cluster 5 (reader side): the misfire count word `0xFFFF9FA8` does nothing outside the misfire monitor below 65,535 — all five readers test it against a word that is 65535 — **NEW; answers point (c) "NOT TRACED" of `fn_077FA0_trace.txt` (item 131) for the count word; SINGLE READER, 2026-12-19**

`misfire_count_readers_trace.txt` (excerpts only, 42 instruction lines, verifier 0 mismatches against stock and
20.19c) and `scripts/trace/emu_misfire_count_readers.py` (16,105 checks, exit 0, about five minutes).

**Status: one reader; no second reader, no audit. The five readers (709 instructions) are NOT decoded: only their
use of the count is settled, by asking the ROM. Nothing else changed.**

* Each reader — `0x073A74`, `0x074568`, `0x08054A`, `0x080E92`, `0x081240` — has one instruction that looks at the
  count: `cmp/ge limit, count`, true → the reader's "not ready" side. The limit is word `0x0C486C` (first two) or
  word `0x0C4944` (last three, two of them through record `0x097F64` + 52). **Both words are 65535 in stock, 20.19c
  and 20.19e.**
* Emulated: in 25 states per reader that reach the compare, the count at 0, 1, 2, 399, 400, 1600, 0x7FFF, 0x8000
  and 0xFFFE gives byte-identical writes. A state where 0xFFFF itself changes the writes was found for three of
  the five readers.
* In a running window the count cannot reach 0xFFFF: the monitor adds 1 per count event and zeroes the word at the
  end of every 400-pass window (cited from item 131's trace). Whether counts can pile up while the window's pass
  counter stands still is not stated there.
* **So the misfire count holds off another monitor at most when it has saturated at 65,535, and otherwise never,
  on this calibration.** The readers are "may this monitor run"
  routines (two belong to DTC record 29, P0420); lowering the two words is what would make the count matter.

### Not established

1. The five readers themselves and the monitors they serve.
2. The monitor's other ways out: the per-index count bytes `[9FD1]`..`[9FD4]` (four getters) and the status bits of
   records 39 / 40.
3. **The other half of cluster 5: the signal writer `0x0764EE` (1,671 instructions). Not started.**

---

## 215. Batch 7 rows 1 to 5 were decoded twice, on two branches; the two reads agree except on three points — **CORRECTS items 203 and 209 and `docs/boost-control.md`, `docs/pedal-throttle.md`; 2026-12-28**

`open-holes-2026-12-18` (items 200–214) and the overnight branches (items 139–158) covered the same functions without
seeing each other and were merged on this date. Both sets of traces and scripts are kept: 139 and 203 (throttle servo),
140 and 204–206 (cam monitors), 141 and 207–209 (boost disables), 142 and 210–213 (idle air), 143 and 214 (misfire
count). Where a finding below disagrees with an older one, this item is the one to use.

* **How often `[97F9]` is read: every 128 ticks, not 8.** Item 141 is right, item 209 was wrong. OBSERVED, bytes
  re-read: in `0x04907C`, `0x0496F0`..`0x049712` takes `[8320]` & 15 and skips to `0x0498C0` unless it is 0; both
  `0x072F54` (`0x049716`) and `0x08DA2C` (`0x04973A`) are behind that test, and `[8320]` goes up by 1 per call. The only
  other call of `0x072F54` (`0x0490A4`) has the same test. The mailbox item 209 left open is filled by `0x00CEE6` (item 141).
* **Where the plate comes to rest: a wider band than item 203's "0–9 counts above".** Item 139 is right. OBSERVED, the
  filter `0x057194` run on the ROM at fixed positions, 40 passes each: filtered minus actual position is −7..+5 counts in
  fine mode (100 to 1016) and −12..+4 in coarse mode (to 3456), and at about 40 % of positions it alternates between two
  values on every pass (951: +4, −7). Item 203 sampled five positions. On average the plate still aims to rest slightly
  above its target; at most about half a point of logged Throttle %.
* **Logged Throttle % against the servo's own feedback**, open in item 203, is settled by item 139: both come from the
  main sensor, and the log is the measured plate.
* **SSM setting 0x2A3**: item 206's fuller reading is kept in `docs/ssm-writable-settings.md` (the edge-angle half of the
  monitor still judges while no reference is learned).
* Item 142 answers what items 212 and 213 left open: the permit byte `[8A20]`, and `[8B28]` = lag(MAF) − lag(`[87A0]`).

Not re-checked: every other number in the paired items was compared as text only, and no further contradiction was found.
Items 200–214 keep their "single reader" status; agreement on the main results is not an audit of every line.

---

## 216. The block `0xFFFF65A8`..`65E5` is the car's switches: `[65C0]` is the neutral switch, `[65D0]` the clutch switch — **ANSWERS plan row 21; CORRECTS item 16's "diagnostic precondition" and the labels at `[65BF]`, `[65BD]`, `[65AB]`; 2026-12-29; SINGLE READER**

`disassembly/analysis/switch_status_block_trace.txt`; `scripts/trace/emu_switch_status_block.py` (12 checks, all PASS, 21,274
calls, stock / 20.19c / 20.19e identical).

* **One writer.** `0x022760` (498 instructions) fills the block on every pass of `0x048E16` from debounced port words `[447C]`,
  `[447E]`, `[4480]`, byte `[4482]`, and two received frames (`0x514` byte 3, `0x620` byte 0). OBSERVED.
* **How each byte got its name.** Each raw input was run alone through `0x022760` and the ROM's own scan-tool getters, to see
  which answer bit moves (OBSERVED). What that bit is called comes from the public FreeSSM table (INFERRED).
* **Neutral** `[65C0]` = bit 4 of `[447C]` clear, no delay. Second source: `0x040314` uses the "(Neutral)" idle-timing records
  when it is 1. It "gated a DTC monitor" in item 16 only because monitors also ask whether the car is in neutral.
* **Clutch** `[65D0]` = bit 3 of `[447C]` clear: set on the first pass, cleared after 7 passes released.
* **Others:** `[65BE]` stop light, `[5FC4]` brake, `[65C1]`/`[65AD]` test-mode connector, `[65C4]` A/C, `[65C3]` A/C mid pressure
  (750 passes each way), `[65BF]` power steering (after `[67EC]` > 250), `[65BD]` ignition, `[65CF]` starter, `[65C6]` lights, `[65C7]`
  blower, `[65C8]` rear defogger, `[65C9]` wiper, `[65CA]` left/right-hand strap (latched once per run), `[65C5]` = 1 = manual.
  `[65C2]` = cranking requested and not running yet, by logic.
* **Open points this closes** in items 140, 141, 142, 151, 153, 154, 201, 204 and 206: the bytes above that they left unnamed.
  In plain words: the overrun cut takes its shortest delays in neutral, and a held clutch is its second way to the full cut
  (item 113); the anti-stall bump (item 154) needs the clutch pressed and the lever out of neutral.
* **Launch control:** the patch at `0x0F1000` tests the clutch byte, but adds 2700 rpm on both branches, so it works with the
  clutch in or out (`docs/rev-limit-patch.md`).

Named 7 functions and 35 RAM cells (cluster `switch_status_block`).

Not established: which ECU pins, and that each switch is wired and reads this way on the car — log `0xFFFF447C`, `0xFFFF447E`,
`0xFFFF4482`, `0xFFFF65C0`, `0xFFFF65D0`, `0xFFFF65BE` while working clutch, brake and lever; what `[65B9]`/`[65D2]`, `[69A9]`, `[69AA]`,
`[2220]` and `[6620]` are; the pass period of `0x048E16` (row 23).

---

## 217. The switch words come from the ECU's own inputs: brake, clutch, neutral and cruise main are port D pins, the stop light is a register of an external chip, the stalk buttons are one analog wire — **ANSWERS plan row 22 and the wiring question of item 153; 2026-12-29; SINGLE READER**

`disassembly/analysis/raw_switch_inputs_trace.txt`; `scripts/trace/emu_raw_switch_inputs.py` (8 checks, all PASS, 20,910 calls,
three bins identical).

* **Nothing here comes from a received frame.** `0x00CFB0` (task 8, every 4 ticks) and the start-up twin `0x00CF58` read port D
  into `[447C]`, port F into `[447E]`, port H into `[4480]`, external device registers 25 and 17 into `[4482]` and `[4483]`, and
  the stalk code into `[4484]`. OBSERVED.
* **Port D pins 0 to 4** are starter, brake, cruise main, clutch and neutral (names from item 216). The brake switch and the
  stop light switch therefore arrive by two separate routes: a chip pin and the external device.
* **The stalk is a resistor ladder on A/D channel 27** (`[405A]`, register `0xFFFFF846`). `0x00D0C0`: 10 to 30 % of full scale = set,
  30 to 50 % = cancel, 50 to 70 % = resume, below 10 % = its own input `[5FD6]`, 70 to 90 % = no button, 90 % and up = the
  connected flag `[5FD3]` drops, which blocks the main switch.
* **Filter:** a bit changes after two equal reads, so 4 to 8 ticks for a switch; the stalk is sampled every 16 ticks and takes
  up to 34.
* **`0x006BC4` / `0x006BF0` read and write registers of an external chip on an 8-bit parallel bus** on port H (pins 0-7 data, 8 to
  11 strobes). Item 156's knock settings, registers 18 and 19, use the same bus. Which chip it is, is not in the ROM.
* `adc_pipeline_trace.txt` called channel 27 "Switch Input (A/C or PS)"; that guess was wrong and is fixed.

Named 15 functions and 5 RAM cells (cluster `raw_switch_inputs`).

Not established: the connector pins and the stalk voltages on this car — log `0xFFFF447C`, `0xFFFF4482`, `0xFFFF4484` and `0xFFFF405A`
while pressing each button and pedal; port F pin 8; which button is the "below 10 %" one.

---

## 218. One scheduler tick is 1.000 ms: the peripheral clock is 20 MHz, shown by three separate parts of the ROM — **ANSWERS plan row 23; closes the "1 ms tick" caveat of items 113, 134, 139 to 141 and others; 2026-12-29; SINGLE READER**

`disassembly/analysis/scheduler_time_base_trace.txt`; `scripts/trace/emu_scheduler_time_base.py` (9 checks, all PASS, three bins
identical). Register meanings are from the SH7058 hardware manual (REJ09B0046 rev. 3.00), read for this item, not recalled.

* **The timer:** compare match timer channel 1, control `0x00C0` = peripheral clock / 8, compare 2499 (`0x010C9C`). One tick =
  20,000 peripheral clocks. OBSERVED + manual.
* **The clock is 20 MHz**, three ways. (a) `0x007B14` computes a true rpm only if the crank stamp clock is 4 MHz, and `0x00B0E4`
  divides the peripheral clock by 5 for it. (b) Both CAN controllers are set to 20 quanta of 2 clocks, exactly 500 kbit/s.
  (c) The K-line rate values 129 and 59 (item 134) give 4,808 and 10,417 baud, 0.16 % from 4,800 and 10,400. (b) and (c)
  assume the standard rates; (a) does not.
* **Periods:** task 7 1 ms; `0x048E16` 4 ms; `0x04907C` 8 ms; `0x049BA4` 16; `0x049CF0` 32; `0x04A03E` 64; `0x04A420` 128;
  `0x04A674` 256; `0x04A6C6` 512; `0x04A6FA` 1,024. `0x047C40` runs once at start-up. Every "N passes" in this file can be read
  as time. So "8 ms per count is not in the bytes" (item 113) and "Pφ is not in the ROM" (the filter-table item) no longer hold.
* **Injector register:** 250 kHz, 4.000 us per count, from the timer set-up. Item 115 had it only from definition scalings.
* **Wastegate PWM:** 250 kHz, so 10000 = 25.0 Hz (20.19c, 20.19e) and 16375 = 15.27 Hz (stock). The definition was right.
* **The ECU tests its own tick:** `0x04B1C4` compares the tick timer with two 2 MHz pulse counters and latches `[832D]` when they
  are more than 30 us apart.

Named 10 functions and 1 RAM cell (cluster `scheduler_time_base`).

Not established: the crystal's own error, and whether a task ever loses an activation at high rpm (the ECU counts that itself: item 398). Log u16 `0xFFFF67EC` against
wall time: it must rise by 125 per second once cranking has ended.

---

## 219. `[85E4]`, the torque in the cruise decision, is the requested torque already logged as RQTQ; above 80 mph the Cruise maps are never used, and in the tune the flip changes almost nothing — **ANSWERS plan row 24 and item 151's "unit unverified"; 2026-12-29; SINGLE READER**

`disassembly/analysis/torque_85E4_cruise_gate_trace.txt`; `scripts/trace/emu_torque_85E4.py` (3 checks PASS);
`scripts/analysis/cruise_gate_replay.py` (the gate of item 151 run over a log).

* **Source and unit:** `0x0BC87C` stores it as the pedal request after rise ramp and fall decay (item 120). Same unit as the
  pedal map. It equals the logged `[8558]` bit for bit on 840 emulated passes; they part only while byte `[8C54]` = 1 or above 500.
* **The gate in pedal terms** (20.19c, 20.19e, steady): enter / leave at 11.6 / 17.2 % at 2000 rpm, 7.6 / 12.5 % at 2800, 3.7 / 10.9 % at
  3000; no entry from 3200 rpm; always out from 3600.
* **On the road** (12-9, 8-2 and 8-14 logs, 11.5 h): Cruise maps are in use 25 to 37 % of the time at 60-70 mph, 10 to 15 % at 70-80
  and 0 to 0.1 % at 80-95. Torque causes every exit. This is an upper bound: the fault bytes, `[5E96]` and the hold after a
  neutral change are not logged.
* **Effect in the tune:** throttle, base timing, knock-advance and cam pairs hold identical data in 20.19c and 20.19e (they
  differ in stock). The knock-advance rpm axes still differ in 20.19c (item 128) and are **the same in the 20.19e bin in `rom/`**.
  The CL coolant pair "CL Fueling Target Compensation Imm." still differs, as in stock.
* **So the flip is not the cause of the cruise pedal hunting** in `docs/open-issues.md`: both throttle tables are the same (inferred).

Named 1 function and 1 RAM cell (cluster `torque_85E4`); retired "fuel_knock_state_var".

Not established: the unlogged gate inputs. Log byte `0xFFFF90BE` and f32 `0xFFFF90A8` on a highway run to confirm the replay.

---

## 220. The full closed-loop permission, and a hold after every fuel cut with 15 % extra fuel — **CORRECTS item 158: `[7464]` is NOT always 0; ANSWERS plan row 25; 2026-12-29; SINGLE READER**

`disassembly/analysis/closed_loop_permission_trace.txt`; `scripts/trace/emu_closed_loop_permission.py` (8 checks PASS, three bins);
`scripts/analysis/cl_ol_reasons.py`.

* **Permission `[7452]`** (`0x03161E`) needs all of: coolant ≥ −15 °C; start delay over (3.1 s at 90 °C, 10.5 s at 40 to 70, 17.8 s at 0,
  101.7 s at −40); open-loop enrichment `[798C]` = 0; `[7A20]` ≤ 1/256; no cut byte `[7D18]`; vacuum ≤ 570 or rpm ≤ 1000; engine
  running; hold `[7464]` = 0; `[7BA8]` < 0.11; `[7BB0]` = 0; two diagnostic bytes settled; bit 3 of `[61F4]` clear.
* **The hold.** `0x031A6A` writes `[7464]` through slot 2 of the pointer table `0x06395C`. It is 144 in a fuel cut and drops by 1 per
  firing after it. It ends early when the front sensor comes back from ≥ 1.15 to < 1.05 lambda, and loses 100 to 0 counts (by rpm)
  when the throttle opens. Longest: 2.16 s at 2000 rpm closed, about 0.95 s with the throttle open. Item 158 called `0x031A4C` its only
  store; one more "no writer found" that was a lower bound. So item 152's lean step also waits for the hold to end.
* **15 % extra fuel in the hold.** `0x03988E` sets the fuel-base term `[7BCC]` to 0.15 while the hold runs, the rear sensor reads under
  0.25 V and front lambda is ≥ 1.0. The values are the words `0x0CC410`..`0x0CC41C`; no definition names them.
* **Logs** (10.6 h warm, 20.19c and e): the logged fuel base after a cut is 12.67 = 14.57 / 1.15; the state is back to closed after a
  median 0.80 s in two logs and 2.0 s in the 8-2 log. Logged CL/OL is 6 + `[AF71]`. Only 0.3 to 1.2 % of the time is open loop
  without a decoded reason.
* `0x033DBE` always writes `[77F4]` = 0.

Named 4 functions and 3 cells (cluster `closed_loop_permission`); retired `cl_gate_7464_always_0`.

Not established: what `[7D10]` / `[7D11]` and bit 3 of `[61F4]` are; who sets `[7829]` (item 408); the owners of `[A56B]` / `[ACF0]`. Log byte
`0xFFFF7464`, byte `0xFFFF7452`, f32 `0xFFFF7BCC` and f32 `0xFFFF43FC` across an overrun cut.

---

## 221. What can hold the torque request under the pedal map: a torque target in received frame 0x501, which also cuts cylinders at a target of 0 — **ANSWERS plan row 26, item 120's "what `[5FB5]` and `[8C58]` are" and item 220's `[7D10]` / `[7D11]`; 2026-12-30; SINGLE READER**

`disassembly/analysis/torque_request_cap_trace.txt`; `scripts/trace/emu_torque_request_cap.py` (8 checks PASS, three bins).

* **Switch:** `[8C54]` = `[5FB5]` = (`[5F94]` = 1 and `[5DDF]` ≠ 1). `[5F94]` is bit 0 of byte 4 of received frame 0x501.
* **Value:** `[8C58]` = max(target − friction + correction, 0). Target `[5F60]` = byte 3 × 1.6; friction `[5D90]` is 28 to 54 by rpm; the
  correction is table `0x0AE83C` on target − own torque `[5D98]`, plus an integral of ±0.6 a pass. Emulated: the pedal asks 316, the
  frame asks 160, logged `[8558]` = 122. A lost frame means target 408 and no request.
* **Cylinder cut:** `0x03C440` cuts when 100 × target / own torque is ≤ 0. Its three thresholds are all 0.0, so only a target of exactly 0
  cuts, and then two firings of eight keep fuel. This is the cut source `[7D11]` that also holds closed loop off (item 220). **Item 270: this
  cut never happens; `[5DE0]` is always 1.**
* **On the car:** nothing in the ECU itself holds the request down here. A drop of RQTQ under the pedal map at steady pedal means this
  path. The sender is by its content the stability / traction control unit (inferred; the ROM only knows the number).

Named 11 functions and 5 cells (cluster `torque_request_cap`).

Not established: whether this car's unit ever sets the bit; the conditions of `[5DDF]` / `[5DE0]`; how `[5D98]` is built. Log byte
`0xFFFF5FB5`, f32 `0xFFFF5F60`, byte `0xFFFF7D10`.

---

## 222. The "Cruise" maps are the tumble-valves-closed maps: the second machine behind the cruise decision drives the TGV motor — **ANSWERS plan row 27 and the lead in item 151; 2026-12-30; SINGLE READER**

`disassembly/analysis/tumble_valve_control_trace.txt`; `scripts/trace/emu_tumble_valve_control.py` (7 checks PASS: the ROM's own
task code against a toy valve).

* **What it is:** `[9094]` is a motor duty; `0x06089C` corrects it for battery and coolant and gives it a direction (`[90BB]`). The
  machine reads the tumble-valve fault bytes `[9715]` / `[9716]` / `[9717]` and the valve positions `[6458]` / `[645C]` (0 to 100).
* **What the cruise flag does:** `[90BE]` = 1 closes the valves, 0 opens them. The map ratio `[90A8]` moves in the same second. So
  "Cruise" / "Non-Cruise" really mean valves closed / valves open. That 0 is the closed end is inferred from two signs that agree
  (which way each "stuck" fault parks the motor; closed at light load).
* **Faults:** a valve fault stops or parks the motor but not the map switch.
* **Start:** valves are driven closed first at any coolant from −40 to 120, and `[90C1]` stays 0, so the fuel code always uses its
  `[90C1]` = 0 tables.
* **For the tune:** equal Cruise / Non-Cruise pairs (20.19c, item 219) are right if the valves are gone or locked open. With working
  valves the two sets serve two different engine states. The repo does not say which the car has; the twelve DTCs are enabled.

Named 12 functions and 3 cells (cluster `tumble_valve_control`); `[9094]` "sched_task_GBR" and `[90C1]` "fn_2F03C_gate" are replaced.

Not established: whether the car has working valves. Log f32 `0xFFFF6458`, `0xFFFF645C` and byte `0xFFFF90BE`: 0 with the flag on
and 100 with it off means working. The key-off sequence `0x061294` was read, not emulated.

---

## 223. Five more fuel cuts, and none can cause a stumble on the road: a parked rev limit by time, a dead speed limiter, anti-theft, throttle fault, ignition off — **ANSWERS plan row 28; 2026-12-30; SINGLE READER**

`disassembly/analysis/five_fuel_cuts_trace.txt`; `scripts/trace/emu_five_fuel_cuts.py` (8 checks PASS). All values are the same in stock,
20.19c and 20.19e, and none has a definition. All cut fuel through `[7D80]`; none touches spark.

* **Parked rev limit** (`0x03B8E6`, byte `[7CD5]`): with the car under 6 km/h, the pedal down and coolant from 60, all injectors are cut
  after 30 s at 5600 rpm, 70 s at 4000 or 300 s at 2600. Fuel returns under 1250 rpm and is cut again at 1500, until the pedal is
  released. **It uses the real engine speed, so the 4000 rpm launch hold ends in this cut after 70 s.**
* **Suspect speed signal** (`0x03B810`, byte `[7CD3]`): keeps a failed speed sensor from tripping that limit while driving.
* **Speed limiter** (`0x03BB6C`): needs 10,000 rpm, so it cannot act.
* **Anti-theft** (`0x03BDF8`, `[7CF4]`), **throttle fault** (`0x03BE70`, `[7CF9]`), **ignition off** (`0x03B7C4`, `[7CBC]`): full cuts that
  need their own condition. With no fault stored the throttle one never cuts.

Named 7 functions and 3 cells (cluster `five_fuel_cuts`).

Not established: what sets the throttle-system fault bytes `[972C]`..`[9741]` (`0x06FC8A` and neighbours); `[61F4]` bit 7.

---

## 224. Pressing the pedal can pull 12 to 30 degrees of timing for a moment: a stock anti-shunt term, seen in the logs — **ANSWERS plan row 29 and item 107's open points on `0x042506`; 2026-12-30; SINGLE READER**

`disassembly/analysis/tipin_timing_pull_trace.txt`; `scripts/trace/emu_tipin_timing_pull.py` (6 checks PASS);
`scripts/trace/replay_tipin_timing_pull.py` (log replay). Same bytes in stock, 20.19c and 20.19e; no definition.

* **Window** (`0x041EEE`): 0.7 s from the moment the pedal leaves closed, in gear, 600 to 6000 rpm, 4 to 200 km/h. It is armed when the
  throttle plate opens quickly.
* **Trigger** (`0x04209A`): engine speed over its own lagged value `[804C]` by 22 rpm, or 50 from 3000 rpm. Steady or falling speed: no pull.
* **Size** (`[805C]`, warm): up to 30.6 degrees in 1st, 24.5 in 2nd and 3rd, 18.4 in 4th, 12.2 in 5th. On and off in one step.
* **Logs:** of 420 random pedal presses in 20.19c/e, 254 show a sudden timing drop. The ROM code replayed on the logged data gives a pull in
  190 of those, with the same median size (-15.4 against -15.5 degrees), and none in 156 of the 166 presses without a drop.
* **It is not knock retard.** A one-to-three-row timing drop of about 15 degrees just after tip-in, with FBKC at 0, is this term.

Named 3 functions and 3 cells (cluster `tipin_timing_pull`).

Not established: whether it can be felt; `[805C]` was not logged, so the match in time and size is the evidence. **Log to settle: f32
`0xFFFF805C` with the pedal and rpm.** Two of the 64 drops the replay missed were read; both were gentle presses at the edge of the trigger.

---

## 225. At warm idle each cylinder gets its own timing and fuel trim, learned from how much it slows the engine — **ANSWERS plan row 30 and half of row 32; 2026-12-30; SINGLE READER**

`disassembly/analysis/idle_cylinder_balance_trace.txt`; `scripts/trace/emu_idle_cylinder_balance.py` (9 checks PASS). Same in stock, 20.19c
and 20.19e; no definition.

* **Measurement** (`0x023458`): each cylinder's crank-speed loss over its own firing, average and scatter of ten.
* **Timing** (`0x042B90`): up to 3.5 degrees, more advance for a weak cylinder. Active at idle under 850 rpm, coolant from 75. Kept over a
  restart in `[320C + 8j]`, used only under 1000 rpm and load 0.5.
* **Fuel** (`0x0389C4`, `0x038BD2`): the roughest cylinder gets richer and the steadiest leaner, 0.1 % per ten firings, up to 3 %. Active under
  900 rpm, coolant from 70. Kept in `[31BC + 8j]`. So besides AFL there is one more learned fuel value, for idle only.
* **It runs on this car:** in the 20.19c/e logs warm idle is about 804 rpm, and 94 % of its rows are under 850. A warm idle target of 850 or
  more would switch the timing half off.
* `0x04322A` only resets the dead timing term `[80C4]`.

Named 8 functions and 4 cells (cluster `idle_cylinder_balance`).

**Log to settle how even the cylinders are** (warm idle, f32): timing trims `0xFFFF320C`, `3214`, `321C`, `3224`; fuel trims `0xFFFF31BC`, `31C4`,
`31CC`, `31D4`. A trim at its limit points to a weak or rough cylinder. In address order these are cylinder 1, 2, 3, 4 (item 441).

---

## 226. Clutch in, pedal closed and rpm still climbing pulls 7 to 20 degrees of timing for about 0.9 s; and the logs show the tip-in gate opens — **ANSWERS plan row 31, N10 of `overrun_timing_trace.txt` and most of open-holes 15; 2026-12-30; SINGLE READER**

`disassembly/analysis/clutch_lift_retard_trace.txt`; `scripts/trace/emu_clutch_lift_retard.py` (7 checks PASS). Same in stock, 20.19c and
20.19e.

* **Clutch-lift timing pull `[7EC8]`** (`0x03EEB2`, `0x03EF58`, `0x03F00C`): starts with pedal closed, clutch pressed, rpm rising and 20 km/h or
  more. Size by manifold pressure at that moment: 7.4 degrees up to 400 mmHg, 20 from 700. It ends when the pedal opens or 0.80 s after byte
  `[6254]` goes to 1. **It is not knock.**
* **In the logs:** of 2,987 lifts, those where rpm still climbs show about 3 degrees 0.3 s later, against 24 otherwise. 202 lifts recover in
  one step to 20 degrees, 90 % of them 0.88 to 0.92 s after the lift. The clutch is not logged, so the match is inferred from size and duration.
* **Tip-in (open-holes 15):** this pull cannot start if `[6254]` is stuck at 1. So on this car `[6254]` is 0 with the throttle open, and it does
  not block tip-in enrichment (inferred from the logs).
* **The other closed-pedal term is dead:** `0x03EBD8` needs coolant at 200 C, so the `[7EC0]` cap never loads.
* The "Map Switching ..." definition names on `0xD2AA4`..`0xD2AB4` and `0xD29B0` are wrong: they are this pull's limits (definitions not edited).

Named 2 functions and 2 cells (cluster `clutch_lift_retard`).

**Log to confirm:** byte `0xFFFF7EED`, f32 `0xFFFF7EC8`, byte `0xFFFF65D0` in quick shifts; byte `0xFFFF6254` as before.

---

## 227. A restart between -25 and -3 C cranks its first 3 or 4 counts without spark; `[3158]` means "restart", not a diagnostic flag — **ANSWERS the rest of plan row 32; 2026-12-30; SINGLE READER**

`disassembly/analysis/cold_restart_no_spark_trace.txt`; `scripts/trace/emu_cold_restart_no_spark.py` (6 checks PASS). Same in stock, 20.19c
and 20.19e.

* **Row 32's question:** besides AFL and FLKC only the idle fuel balance `[31BC]` (item 225) is learned into fuelling. `0x03E8DC` is not fuel.
* **`0x03E8DC` sets the spark mode `[7E88]`:** 2 running, 1 cranking, 0 cranking with every coil masked. Mode 0 needs a restart (`[3158]` = 1) and
  coolant from -25 to -3; it lasts 4 counts below -15 and 3 above. Purpose (inferred): clear wet plugs.
* **`[3158]`** = this crank follows a run, or a long crank, with the key off for less than 2 to 60 s since. `[3202]` = the last start worked.
  `[3200]` = counts since then, kept over a reset.
* **`0x03EB8C`** masks all coils 0.5 s after the key goes off.
* Two old names were wrong: "afl_diagnostic_flag" (`[3158]`) and "fuel_overrun_cutoff" (`0x03EB8C`).

Named 7 functions and 4 cells (cluster `cold_restart_no_spark`). Not established: how much crank turn one count is. `0x046B54`: item 407.

---

## 228. The throttle fault bytes all come with a trouble code, except a short disagreement between the two throttle sensors, which switches the throttle motor off silently — **ANSWERS plan row 33 and the open point of item 223; 2026-12-30; SINGLE READER**

`disassembly/analysis/throttle_fault_bytes_trace.txt`; `scripts/trace/emu_throttle_fault_bytes.py` (8 checks PASS). Same in stock, 20.19c
and 20.19e.

* **`[972C]`..`[9737]`** are ORs of kept fault bytes for the two throttle and two pedal sensors. `0x0707A8` reports a code for each of 29 kept bytes.
* **Levels** come from a 22-row table at `0x0979F0`. One bad throttle sensor is enough to switch the motor off (`[973A]`) and start the limp fuel
  cuts; one bad pedal sensor is not.
* **Silent case:** throttle sensors that differ by more than 5 to 12 (by opening) for 24 ms switch the motor off and cut fuel from 3000 rpm.
  P2135 is stored only at 212 ms. A shorter one leaves only kept byte `[2504]` = 1.
* **On this car:** 1.9 million steady-pedal log rows hold one throttle sag, and there requested torque dropped first (item 221), so no sign of it.
* **`[9740]`** (motor supply under 6.0 V for 5 s) has no code of its own.

Named 12 functions and 4 cells (cluster `throttle_fault_bytes`). What `[2504]` changes afterwards: item 241.

---

## 229. The slow fuel term `[7A44]` is the fuel left out for tank vapour, and is 0 under boost; above 101 C coolant the ECU adds enrichment by itself — **ANSWERS plan row 34; 2026-12-30; SINGLE READER**

`disassembly/analysis/vapour_fuel_hot_enrichment_trace.txt`; `scripts/trace/emu_vapour_fuel_hot_enrichment.py` (6 checks PASS). Same in stock,
20.19c and 20.19e.

* **`[7A44]`** = 100 x vapour strength `[7D68]` x (valve flow / engine airflow). It is a fraction of the basic fuel. Steady limit by manifold
  pressure: 0 up to 192 mmHg, 0.22 at 300, 0.35 from 400. The flow is 0 without a pressure drop, so it is 0 in boost.
* It follows the valve in 0.3 to 1 s. That it is the canister purge is a strong inference; the output pin is not proven.
* **`[7A20]` hot-coolant enrichment:** +0.10 from 101 C, +0.20 from 105 C, off under 100 C, with the throttle open. **Corrected by item 487:** no load limit on this manual car (the 0.95 here was the automatic's table).
  It is added to open-loop enrichment and keeps closed loop off. No definition covers it. The logs never pass 99 C (210 F).
* The old names "fuel_transient_comp" (`0x037186`) and "o2_sensor2_output" (`[7A20]`) were wrong.

Named 8 functions and 2 cells (cluster `vapour_fuel_hot_enrichment`). Not established: what the kept flow sum `[3194]` is for. **Answered later:** vapour drawn since the last long stop (item 402).

---

## 230. Cranking fuel is a plain injector time that "Injector Flow Scaling" does not touch, so an injector swap needs the six cranking tables scaled by hand — **ANSWERS plan row 35; 2026-12-30; SINGLE READER**

`disassembly/analysis/cranking_fuel_trace.txt`; `scripts/trace/emu_cranking_fuel.py` (7 checks PASS). Same in stock, 20.19c and 20.19e.

* **Pulse** = coolant table x MAP x accelerator x IAT x rpm factor x long-crank factor. First start at 250 rpm: 83 ms at -20 C, 24 ms at 20 C,
  5 ms from 80 C. The flow scaling is not in the formula.
* **Which of "Cranking Fuel Injector Pulse Width A" to "F":** A first start, B key switched off and on again within the memory time (2 s warm, 60 s at
  40 C and below), C stalled and cranked again with the key on. D, E, F are the same three for tumble valves starting open, which this car does not use
  (item 222). The definition text calls this condition unknown.
* **Flooding:** after 4.9 s of turning (9.7 s at -20 C) fuel falls to 30 % over 3.9 s. Accelerator to the floor cuts it, to zero at a reading of 90.
* **Always off:** the addend `[7300]` belongs to the test-mode connector and its amounts are 0.

Named 8 functions and 4 cells (cluster `cranking_fuel`); "transient_correction_fr9" on `[72F4]` was wrong.

---

## 231. The closed-loop target at warm cruise is 14.4 to 14.5 AFR; only the load/rpm table and a small vapour term move it — **ANSWERS plan row 36; 2026-12-30; SINGLE READER**

`disassembly/analysis/cl_target_helpers_trace.txt`; `scripts/trace/emu_cl_target_helpers.py` (7 checks PASS). Helpers same in stock, 20.19c, 20.19e.

* **Target in 20.19c, emulated:** 14.51 at 2400 rpm / 0.5 load, 14.48 at 3200 / 0.8, 14.26 at idle, 13.23 at 5000 / 1.2.
* **Vapour term `[77E4]`:** 0.025 x the fuel left out for tank vapour (item 229), at most 0.009 (0.13 AFR) in steady running.
* **Warm-up limit `[7800]`:** for 60 s after a start at 40 to 70 C coolant the target is held at 0.969 (14.24) or richer, off idle and below load 1.4.
* `[7858]` / `[785A]` count passes since the throttle-closed and neutral bytes changed; `[785C]` / `[785E]` never count.

Named 4 functions and 2 cells (cluster `cl_target_helpers`); "cl_afr_bound" and "fuel_corr_param_D" are replaced.

---

## 232. `[7AE4]`, the third trim in the injector pulse, is always 0; the injector trim is exactly AFC + AFL — **ANSWERS plan row 37; 2026-12-30; SINGLE READER**

`disassembly/analysis/neutral_fuel_terms_trace.txt`; `scripts/trace/emu_neutral_fuel_terms.py` (8 checks PASS). Same in stock, 20.19c and 20.19e.

* **`[7AE4]`** is a trim by number of trips. Its mode byte `0x0CBBFC` is 0 and its four targets are 0. Only its kept trip count `[31B8]` still runs.
* **`[7A78 + 4i]`** (cited from `ffb_cl_side_trace.txt`): up to +0.8 and +0.6 of the basic fuel on two cylinders, only at rough hot idle 0.6 to 60 s
  after a start. Not on the road.
* **Off as well:** `[7C1C]` (load over 5.0 at over 301 km/h, amount 0), `[7C04]` / `[7C05]` / `[7BEC]`, the event counts `[7C10 + 2i]`, the gate `[7ADC]`.

Named 8 functions and 3 cells (cluster `neutral_fuel_terms`); "fuel_enrichment_C" on `[7AE4]` was wrong.

---

## 233. The logged ignition timing is the timing the coil fires at, within 0.3 degree — **ANSWERS plan row 38; 2026-12-30; SINGLE READER**

`disassembly/analysis/spark_output_trace.txt`; `scripts/trace/emu_spark_output.py` (8 checks PASS; ROM code run tooth by tooth against a modelled
output timer). Same in stock, 20.19c and 20.19e.

* **Nothing lies between `[7E90 + 4i]` and the coil.** 144 sparks at 800 to 7000 rpm: fired minus asked is 0.00 to +0.28 deg (early), timer
  rounding. Gaining 3000 rpm per second: within 0.1 deg. The ROM cannot show the coil's and the sensor's own delay; a timing light can.
* **The log shows cell 0 only.** The coils fire in the order 0, 2, 1, 3, so cell 0..3 = cylinder 1..4 (inferred from the firing order 1-3-2-4).
  That also names the cylinders in the idle balance cells of item 225 (`[320C + 8j]`, `[31BC + 8j]`), if they use the same index.
* **Dwell** is "Ignition Dwell" (rpm x battery volts) to one 4 us step.
* **Cranking:** the spark is at 10 deg BTDC whatever the maps say. The timing maps start to count when `[7E88]` turns 2 (500 rpm).
* **Camshaft sensor trouble code:** byte `[65F8]` = 1 and the coils fire in pairs.

Named 23 functions and 5 cells (cluster `spark_output`). "cyl_timing_normalizer", "percyl_pulse_emit" and "percyl_timing_array" were loose names for
the coil requests. `[82B4]` is the anti-theft spark stop (item 241).

---

## 234. Tank vapour is burned only in closed loop with the throttle open; byte `[67FC]` marks a stumble after the start — **ANSWERS plan row 39; 2026-12-30; SINGLE READER**

`disassembly/analysis/purge_permission_trace.txt`; `scripts/trace/emu_purge_permission.py` (9 checks PASS). Same in stock, 20.19c and 20.19e.

* **Bit 7 of `[6A29]`** = the vapour valve may open. It needs closed loop, `[6254]` = 0 (so not at idle or coasting), over 20 mmHg of vacuum, the
  warm-up latch `[69E8]` (540 g of air since the start at 90 C, 7200 g at 0 C), the rear-sensor trim to have run (`[7912]`), no trouble code and no cut.
* **The valve also waits** for the countdown `[787E]` (runs while the front sensor reads near its target), unless intake air is 55 C or more. That is
  not a gate of fuel learning (item 116), so whether vapour is kept away from learning is not proven.
* **For logs:** in light-load closed loop, AFC can move because the valve opened. Byte `0xFFFF6A29` of 128 or more shows it.
* **`[67FC]`** = 1 when rpm rose 100 over the idle target and then fell over 400 under it, 0.5 to 10 s after cranking, at 0 C or warmer, standing in
  neutral. It holds until the engine stops and switches idle timing and after-start fuel to other tables. A guard against poor fuel (inferred).

Named 14 functions and 5 cells (cluster `purge_permission`). `[682C]` is not a fuel level (item 237).

---

## 235. The idle air learns only at a standstill, never while driving; the load air (air conditioning, steering, lights) is decoded and also lifts the throttle floor while driving — **ANSWERS plan row 40; CLOSES item 212 point 1 on `[8A20]`; 2026-12-30; SINGLE READER**

`disassembly/analysis/idle_load_air_trace.txt`; `scripts/trace/emu_idle_load_air.py` (10 checks PASS). Same in stock, 20.19c and 20.19e.

* **Permit `[8A20]`:** speed within 1 km/h, accelerator released, coolant 70 C or more, loads steady for 1 s.
* **Minimum idle air `[345C]`:** steps +0.07 or -0.04 at key-off, only after 202 s or more of warm steady idle (count `[346C]` over 100). The average
  it judges is kept `[3464]`.
* **Load air `[8A50]`:** air conditioning 1.1 (inferred from its pressure switch), power steering 0.8, lights 0.17, blower 0.18, rear defogger 0.25,
  fans up to 0.3 (electric loads capped at 0.6). It is in the off-idle floor too, so these loads open the throttle slightly more at light pedal.
* The in-gear air `[8A8C]` is for automatics and is 0 on this car.

Named 11 functions and 3 cells (cluster `idle_load_air`). Not established: `[8E46]`, `[8E0A]` / `[8E0B]` (radiator fans likely). **Answered later:** `[8E46]` is the air pump (item 238), `[8E0A]`/`[8E0B]` the fans (item 236).

---

## 236. The air-conditioning compressor is cut at 75 % pedal for up to 18 s, and the radiator fans start at 95 and 97 C, or 100 and 102 C in calm cruise — **ANSWERS plan row 41; CLOSES the `[5BE3]`, `[8E0A]`, `[8E0B]` points of items 212 and 235; 2026-12-30; SINGLE READER**

`disassembly/analysis/ac_and_fans_trace.txt`; `scripts/trace/emu_ac_and_fans.py` (9 checks PASS). Same in stock, 20.19c and 20.19e.

* **`[5BE3]`** = compressor allowed (old label "peripheral_status"). Cut by the pedal at 75 % (30 % under about 36 km/h while moving), by 5800 rpm
  and by 112 C coolant. A pedal cut lasts 18 s with the pedal held, then the compressor returns; it ends as soon as the pedal comes back (1 s at least).
* **Fans** `[8E0A]`, `[8E0B]`: on at 95 and 97 C, off under 91 and 94. In calm cruise (45 to 90 km/h, no A/C, under 3000 rpm, low load) 5 C later.
  With A/C on they run from the start. Coasting over 1100 rpm with 90 C or more turns both on.
* A coolant swing between 91 and 102 C in a log is the fan rule, not a fault.

Named 12 functions and 4 cells (cluster `ac_and_fans`). Not established: that the output bits are the fan relays (strong inference); `[2270]`.

---

## 237. `[682C]` is the coldest temperature seen since the start, not a fuel level; `[2270]` is the ECU's outside-air estimate — **ANSWERS plan row 42; CORRECTS the fuel-level guess in items 211 and 234; 2026-12-30; SINGLE READER**

`disassembly/analysis/outside_air_estimate_trace.txt`; `scripts/trace/emu_outside_air_estimate.py` (7 checks PASS). Same in stock, 20.19c and 20.19e.

* **`[682C]`** (C) = the lowest of coolant and intake air since the start; it only falls. A warm restart begins at the kept value + 2 at most.
  It blocks some monitors in the cold (under -7 C, item 211), and under 40 C, so nearly always, the vapour valve takes its fast steps.
* **`[2270]`** (C, kept) = outside air: intake air less the heat `[2260]` it picks up at a standstill. Limit 35 for the calm-cruise fan rule (item 236).
* Old label "adc_processed_misc" of `[682C]` was wrong.

Named 7 functions and 3 cells (cluster `outside_air_estimate`). Not established: `[637C]`, an average of `[6374]` with the key on. **Answered later:** `[637C]` is the fuel level in litres, 12 s average (item 257).

---

## 238. `[8E46]` is the secondary-air pump: about 20 s after a cold start, never warm; the pinned closed-loop target is that phase — **ANSWERS plan row 43; SETTLES the "SPECIAL is the cold-start secondary-air phase" hypothesis of item 111; 2026-12-30; SINGLE READER**

`disassembly/analysis/secondary_air_pump_trace.txt`; `scripts/trace/emu_secondary_air_pump.py` (6 checks PASS). Same in stock, 20.19c and 20.19e.

* **Emulated start at 20 C:** pump and both valves on during cranking, valves closed at 20.0 s, pump off at 22.6 s. Coolant at the start 0 to 60 C.
* **Needs** coolant 25 C under the last key-off, so a warm restart never runs it. The valves close as soon as the car moves (4 km/h).
* **For the tune:** while a valve is open the closed-loop target is pinned at 1.0 or 1.20 (item 108). It is a cold-start state only; leave those
  seconds out of fuel reviews. 20.19c turns off the trouble codes, not the pump.
* Old labels "fuel_mode_flags" (`[8E46]`) and "knock_level_accum" (`[8E38]`, coolant at the start) were wrong.

Named 9 functions and 2 cells (cluster `secondary_air_pump`). Not established: whether the pump is fitted on this car.

---

## 239. The logged front AFR cannot read richer than 11.15 and cannot change faster than about 11 AFR per second; both limits show in the car's logs — **ANSWERS plan row 44, which named the wrong functions; 2026-12-30; SINGLE READER**

`disassembly/analysis/front_afr_path_trace.txt`; `scripts/trace/emu_front_afr_path.py` (7 checks PASS). Same in stock, 20.19c and 20.19e.

* **Floor:** the sensor table ends at 11.15 AFR. In 170 log files (some are copies), 22,042 of 25,778 rows at load over 2 (86 %) sit at exactly 11.14. Under boost the log
  says "11.15 or richer" and nothing more; only a separate wideband can say how rich.
* **Speed limit:** the driver `0x005376` lets the sensor voltage move 0.00488 V per ms. Between 11.2 and 14.2 that is about 11 AFR per second:
  14.7 to 11.2 takes 0.32 s to show. The logs' fastest changes sit flat at 10.6. **A short lean spike under boost is shown smaller, or not at all.**
* Steps to or from exactly 14.70 are a substitute value, not the mixture.
* `0x021FE0`, `0x022292`, `0x0224DA` and `[6584]`..`[6594]` belong to the secondary-air pressure sensor `[4108]`.

Named 6 functions and 3 cells (cluster `front_afr_path`). What clears byte `[5C44]`: item 248.

---

## 240. The pedal zero cannot spoil the pedal maps; the stock 143 mph throttle speed limit is still live in the tune — **ANSWERS plan row 45; 2026-12-30; SINGLE READER**

`disassembly/analysis/pedal_zero_and_speed_cut_trace.txt`; `scripts/trace/emu_pedal_zero_and_speed_cut.py` (8 checks PASS). Same in stock, 20.19c and 20.19e.

* **Zero `[21D4]`, `[21DC]`:** moves down only on a steady release at a standstill, by at most 0.0645 sensor units (about 0.5 % pedal) each time;
  up by 0.0322 at most once per start. One false low reading adds about 0.5 % pedal; a released pedal still reads 0.0.
* **Throttle speed limit:** at 5082 rpm and over, `0x0BB9EA` cuts the pedal percent to 20 % between 228 and 230 km/h (141.6 to 142.8 mph). These are
  the defined tables "Speed Limiting ... (Throttle)" (`0xF8948`, `0xF8954`, `0xF8960`), at stock values. The factory
  **fuel** speed cut (510 km/h) can never act, so an earlier note here said "no speed limiter"; by throttle there is one.

Named 9 functions and 3 cells (cluster `pedal_zero`). Not established: the car's own learned zeros (parked read of `0xFFFF21D4`, `0xFFFF21DC`).

---

## 241. A remembered throttle fault only delays the next start; `[82B4]` is the anti-theft spark stop, not a test gate — **ANSWERS plan row 46; CORRECTS item 233's "test gate"; 2026-12-30; SINGLE READER**

`disassembly/analysis/start_hold_6620_trace.txt`; `scripts/trace/emu_start_hold_6620.py` (6 checks PASS). Same in stock, 20.19c and 20.19e.

* **Start hold `[6620]`:** at key-on it is 1 after a remembered throttle fault (`[2504]` = 1), with no learned closed-throttle position (`[212C]` = 0)
  or after an unfinished key-off routine (`[3474]` = 0). No crank request, fuel or spark until the throttle motor has moved to its target.
  After a remembered fault that takes about 0.1 s if all throttle checks pass, up to 5 s if not. The flag is cleared in the same start.
* **On the car:** one start that cranks for a few seconds before firing, then normal. Driving is not changed.
* **`[82B4]`** gives the same answer as the anti-theft fuel cut `[7CF4]` (item 223) for all 96 input states.

Named 4 functions and 2 cells (cluster `start_hold`). Not established: whether `[65C2]` drives a starter relay on this car.

---

## 242. `[7D18]` marks a cylinder cut asked for by another control unit; the gate `[7D2C]` is for an automatic gearbox and never acts here — **ANSWERS plan row 47 and item 116's `[7D18]`; 2026-12-30; SINGLE READER**

`disassembly/analysis/gearbox_cylinder_cut_trace.txt`; `scripts/trace/emu_gearbox_cylinder_cut.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* **`[7D18]`** is 1 while the cut `[7D11]` of item 221 (frame 0x501, stability control inferred) is on and for 250 calls after it. Fuel learning,
  closed loop and knock learning pause meanwhile. Without such a cut it is always 0. **Item 270: that cut never happens, so `[7D18]` stays 0.**
* **`[7D2C]`** = firings of eight that keep fuel, from a torque reduction a gearbox unit sends (50 % asked: 4 of 8). Its receive function does
  nothing when `[65C5]` = 1, always so on this car: 400 random message states gave no cut.

Named 7 functions and 2 cells (cluster `gearbox_cut`). Nothing here needs a log.

---

## 243. One FLKC cell at −3.8° wipes the whole learned knock table and restarts IAM learning, but only inside the IAM window — **ANSWERS plan row 48; 2026-12-30, corrected the same day; SINGLE READER**

`disassembly/analysis/knock_learning_first_run_trace.txt`; `scripts/trace/emu_knock_learning_first_run.py` (12 checks PASS). Code same in stock, 20.19c and 20.19e.

* **The wipe is `0x045B44`**: IAM `[3234]` := `0x0D2EE0` (1.0 in the tune, 0.5 stock), its step := 0.25, all 35 FLKC cells := 0. It runs once each time
  kept byte `[3244]` says "learn IAM first" and the engine is in the IAM window.
* **It is armed in normal driving** by `0x045DF8`: the cell just learned is at or beyond −3.8° and 40 % of "Knock Correction Advance Max", in the IAM
  window, IAM ≥ 0.35. Also after a learned-state clear (item 124), and when IAM is 0.31–0.69 with four or more cells learned up.
* **Corrected (the owner disagreed, rightly):** −3.8 is not a floor. "FLKC cannot settle much below −4" was wrong as a general rule. Outside the IAM window (1800 to 6600 rpm,
  load 1.0 to 4.0 in the tune), with knock advance under 3.8° or IAM under 0.35, nothing is armed and a cell can go on to its limit `0x0D2F4C`: −15 in the
  tune, −11.75 stock. Inside them −4.0 and −11.4 both arm it [E4]. The −11.45 in the logs is FBKC (5-30, 6-15, 6-21), not FLKC.
* **Reading logs:** going from −3 to 0 can be this wipe, and with IAM restarting at 1.0 it does not show in the IAM
  column. 172 logs: lowest FLKC −3.0 (some of the owner's logs may not be on this machine); one event that fits (4-24, rev 20.8, 5523 rpm, load 3.28); inferred, the cells were not read.
* `[8068]` is always 1.0; `0x0458A0` / `0x046104` only check the kept records at key-on; `0x046A4A` is the learned table's rpm / load window.

Worth a log: byte `0xFFFF3244` and f32 `0xFFFF323C` beside FLKC and IAM. Named 10 functions and 2 cells (cluster `knock_wipe`).

---

## 244. One damaged kept value makes the ECU forget everything it has learned at key-on; the joined test connector holds IAM at 0 — **ANSWERS plan row 49, item 243's open road and N10 of item 116's trace; 2026-12-30; SINGLE READER**

`disassembly/analysis/kept_memory_checks_trace.txt`; `scripts/trace/emu_kept_memory_checks.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* **Key-on check `0x04793C`:** 25 checks compare at least 1,571 kept values with their stored complements. One mismatch anywhere gives a cold start, and
  fuel trims, IAM, FLKC, idle air and the pedal and throttle zeros all go back to their start values. Learned values that vanish together point to
  lost memory (weak battery while cranking), not to a repaired fault.
* **Test connector `[65C1]` joined:** `[726E]` = 1, and `0x04438C` holds IAM at 0.0 and arms the FLKC wipe of item 243. Do not drive with it joined.
* **`[8233]`** = 1 while FBKC is acting or blocked; IAM learning waits for 0.

Named 6 functions and 2 cells (cluster `kept_memory`). Nothing here needs a log.

---

## 245. Atmospheric pressure `[6898]` comes from the secondary-air pump's pressure sensor; without that sensor the ECU assumes 760 mmHg — **ANSWERS plan row 50; 2026-12-30; SINGLE READER**

`disassembly/analysis/air_pressure_trace.txt`; `scripts/trace/emu_air_pressure.py` (7 checks PASS). Same in stock, 20.19c and 20.19e.

* `[6898]` = kept `[2210]`, learned by `0x022292` from `[4108]` while the air pump is off: 90 % of a step in 18 s, limits 400..800 mmHg. This is the
  value item 239 listed as an "offset" of that sensor.
* **Sensor fault (`[9721]`):** 760 mmHg at once, for boost, throttle and idle air alike. (In 20.19c/e P2431 to P2433 are off, but P2257 is on and sets the same byte: item 278.) Do not remove that sensor with an air-pump delete.
* `[2240]`, a second estimate from the manifold sensor, is read only by fault monitors as far as found.
* Output `[6A5C]` is on above about 1 psi of boost; which valve it drives is not known.
* 172 logs: logged atmospheric pressure 13.93 to 14.95 psi, so the sensor works on this car.

Named 7 functions and 2 cells (cluster `air_pressure`). Nothing here needs a log.

---

## 246. The throttle's closed position is learned at every key-off by pressing the plate on its stop — **ANSWERS plan row 51; 2026-12-30; SINGLE READER**

`disassembly/analysis/throttle_zero_trace.txt`; `scripts/trace/emu_throttle_zero.py` (7 checks PASS). Same in stock, 20.19c and 20.19e. Settles
the open reading in `tipin_gate_trace.txt` that `[20F4]` is a learned zero.

* **Key-off:** once under 300 rpm, within 5 s, the motor pushes the plate shut; a steady reading goes into kept `[211C]`. First time whole, later a
  quarter of the difference. Range 9.355 to 20.645 units (1 unit = 1.25 points of logged throttle). Key-on does it only if nothing was learned.
* **Check:** a reading within 0.887 of the spring's rest position (`[2150]`, about 22) means the motor did not move the plate; default 10.384.
* **While driving:** idle air sitting at its limit moves the zero 0.03 at a time, at most 0.5 (`[2104]`).
* A cleaned or dirty throttle body corrects itself over a few key-offs. Do not cut the battery feed within 10 s of key-off.
* The sentence in the item 245 label about distance is now exact (metres).

Named 8 functions and 5 cells (cluster `throttle_zero`). **One parked read:** f32 `0xFFFF20F4`, `0xFFFF211C`, `0xFFFF2104`, `0xFFFF2140`,
byte `0xFFFF627E`.

---

## 247. The tumble-valve position picks which transient-fuel ("Tau Input A") tables are used; the learned end positions cannot switch the Cruise maps — **ANSWERS plan row 52; 2026-12-30; SINGLE READER**

`disassembly/analysis/tumble_valve_position_trace.txt`; `scripts/trace/emu_tumble_valve_position.py` (6 checks PASS). Same in stock, 20.19c and
20.19e. Gives `[647C]`, which items 109 and 122 left undecoded, its meaning.

* `[21AC]`..`[21C4]` are the valve sensors' readings when closed and open; `[6458]`, `[645C]` are the positions made from them, 0 to 100.
* The Cruise maps follow the command `[90BE]`, not the position. A bad learned value cannot switch them.
* **Byte `[647C]` = 1 (both valves under 20 %) picks tables:** "Tau Input A Rising Load Activation" third plane when closed, first two when open;
  "Falling ... A" and "C" when closed, the unlettered one and "B" when open. After-start fuel has two sets as well.
* **Before editing the Tau tables, check which plane the car uses.** With the valves removed it depends on the sensor wires: a reading near 0 means
  always closed, a high or middle one means open.

Named 4 functions and 4 cells (cluster `tumble_valve_position`). **Two parked reads:** bytes `0xFFFF647C` and `0xFFFF647D`, at idle and at full throttle.

---

## 248. After a start the logged AFR sits at exactly 14.70 until the sensor is hot, up to 47 s; while driving 14.70 is a real reading — **ANSWERS plan row 53; 2026-12-30; SINGLE READER**

`disassembly/analysis/logged_afr_1470_trace.txt`; `scripts/trace/emu_logged_afr_1470.py` (5 checks PASS). Same in stock, 20.19c and 20.19e. Closes
the open point of item 239.

* Byte `[5C44]` = 0 (logged AFR forced to 14.70) needs battery under 9 V or over 16 V, coolant under −40 °C, or cranking.
* A cold sensor passes no current and also reads 14.70, with no flag in the log. Files start with 5 to 8 s of it mostly; 36 and 47 s at 43 °F.
* **Rule for logs:** drop AFR from a start until the first value other than 14.70. The log's AFR step is about 0.115, so 14.70 later is ordinary.
* The five stretches over 2 s at 14.70 while moving agree with the wideband column.
* `[40C8]` is the front sensor's resistance in ohms: hot at 35 or less, cold above 40. This names the axis of the tables in items 111 and 112.

Named 3 functions and 3 cells (cluster `logged_afr_1470`). Nothing here needs a log. The heater control: item 252.

---

## 249. `[6B20]`..`[6BB4]` is a slow catalyst heat estimate from manifold pressure, read only by monitors — **ANSWERS plan row 54; 2026-12-30; SINGLE READER**

`disassembly/analysis/catalyst_heat_estimate_trace.txt`; `scripts/trace/emu_catalyst_heat_estimate.py` (5 checks PASS). Same in stock, 20.19c and
20.19e. The row's own title ("engine speed and firing statistics") was wrong.

* `0x02ACD4` turns manifold pressure `[61FC]` into `[6B30]`: 30 with the engine stopped, 480 at 400 mmHg, 764 at 760, 800 under boost. It rises in
  tens of seconds and falls over minutes. That it is the catalyst temperature in °C is **inferred**.
* `[6B62]` = hot for a while, no recent fuel cut, pedal not released for over two minutes.
* Readers found: four monitor functions, one of them the enable of P0420, which is off in the tune. No fuel, spark, boost or throttle code.
* **So it is not an exhaust-temperature protection.** `[61FC]` is manifold pressure (mean of crank samples), not a spare A/D input.

Named 4 functions and 2 cells (cluster `catalyst_heat_estimate`). Nothing here needs a log.

---

## 250. `[2278]`..`[2330]` is a record of the last very hard stop: 7 seconds of rpm, pedal, brake, plate, speed and gear — **ANSWERS plan row 55; 2026-12-30; SINGLE READER**

`disassembly/analysis/hard_stop_recorder_trace.txt`; `scripts/trace/emu_hard_stop_recorder.py` (7 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x025D4A` keeps the last 15 half-second samples and copies them to kept memory two seconds after byte `[2330]` turns 1.
* Trigger `0x025FEC`: any of four CAN values taken for the wheel speeds (**inferred**) falls 10 km/h or more in 256 ms, to under 20 km/h.
* A new event overwrites the old one. No engine code reads it.
* It adds 92 kept values to the start-up check of item 244, where one damaged value clears everything learned.
* It can be read parked with the extended logger: 15 values each from `0xFFFF227C` (rpm / 27.34), `0xFFFF229A`, `0xFFFF22B8`, `0xFFFF22D6`,
  `0xFFFF22F4` (km/h) and `0xFFFF2312`, every second byte, newest first.

Named 4 functions and 3 cells (cluster `hard_stop_recorder`). Not established: what the word `[2278]` (copy of `[3140]`) counts. **Answered later:** it is the distance counter in 2 km steps, copied at a hard stop (item 259).

---

## 251. `[2338]`..`[2354]` is the self-test of the ECU's analogue inputs (P060B); it corrects nothing — **ANSWERS plan row 56; 2026-12-30; SINGLE READER**

`disassembly/analysis/adc_self_test_trace.txt`; `scripts/trace/emu_adc_self_test.py` (6 checks PASS). Same in stock, 20.19c and 20.19e. The row's guess
(an airflow value learned at key-off) was wrong.

* The ECU reads a fixed reference on its own A/D channel (`[8DE8]`), which should be 2.625 V.
* More than 0.078 V off, or jumps of more than 0.029 V, for 0.2 s sets `[233C]`: P060B, and by item 228 throttle limp mode.
* The last readings and the battery voltage are saved once at `[2340]`..`[2354]`. `0xFFFF2354` tells whether the supply was low at that moment.

Named 5 functions and 2 cells (cluster `adc_self_test`). Nothing here needs a log.

---

## 252. The front oxygen sensor is heated late after a short cold drive: the ECU keeps a "water in the exhaust" value — **ANSWERS plan row 57; 2026-12-30; SINGLE READER**

`disassembly/analysis/front_sensor_heater_trace.txt`; `scripts/trace/emu_front_sensor_heater.py` (6 checks PASS); 115 logged starts. Same in stock,
20.19c and 20.19e. Settles the open point of item 248. That the kept value stands for water is **inferred** from how it is used.

* Key-off stores `[20B0]`, high after a short cold drive and 0 after a long or warm one.
* The next start waits for that many grams of air, limited by intake air at start: 620 g at 5 °C, 207 g at 15 °C, none from 20 °C. Until then the
  heater gets 5.5 %, then 30 % for 4 s, then full.
* Logs: 642 and 702 g before the first AFR reading at 5 °C, 282 g at 15 °C; other starts at 0 to 5 °C needed only about 100 g.
* So up to 50 s without closed loop after some cold starts is stock behaviour, not a fault. No table to change.

Named 5 functions and 3 cells (cluster `front_sensor_heater`). Nothing here needs a log.

---

## 253. The kept pair `[31F0]` / `[31F8]` and outputs `[7E58]` / `[7E60]` belong to a pressure test, not to fuel or timing — **ANSWERS plan row 58; 2026-12-30; SINGLE READER**

`disassembly/analysis/tank_pressure_pair_trace.txt`; `scripts/trace/emu_tank_pressure_pair.py` (6 checks PASS). Same in stock, 20.19c and 20.19e.

* `[31F0]`, `[31F8]` hold the last pressure seen with both outputs off for 78 passes. No reader outside the block was found (a lower bound).
* Outputs `[7E58]`, `[7E60]` follow the monitor's request bytes `[ACDD]`, `[ACDE]` or a scan-tool test, and are held off below −38.3 mmHg.
* That this is the fuel tank leak test is **inferred** from how the outputs and the pressure are used; the pins were not traced.
* Nothing to tune. The old label `fuel_timing_corr` on `[7E68]` is wrong: it is a pressure that only fault monitors read.

Named 9 functions and 2 cells (cluster `tank_pressure_pair`). Not read: the monitor `0x091AA4` (2,263 instructions).

---

## 254. At steady cruise the ECU swings fuel ±3 % once a second to test the front oxygen sensor; the logs show it — **ANSWERS plan row 59 and open point N4 of `fn_032204_trace.txt`; 2026-12-30; SINGLE READER**

`disassembly/analysis/front_sensor_test_trace.txt`; `scripts/trace/emu_front_sensor_test.py` (5 checks PASS); 172 log files. Same in stock, 20.19c and
20.19e.

* `[94B1]` = 1 makes `0x032204` replace its correction by a square wave: average +3 % for 0.5 s, −3 % for 0.5 s. A/F learning is paused.
* It needs 40 km/h, 1000 to 4000 rpm, 10 to 40 g/s, a warm engine and catalyst, closed loop and steady load, and first starts after about 170 s.
* 115 of 172 log files hold at least one run of such steps, alternating every 0.50 s.
* **Leave these stretches out when averaging AFC by MAF cell.** They are not hunting, a leak or a MAF error.
* The lean and rich codes P0171 / P0172 (already traced in `afl_other_readers_trace.txt`) need about 27 to 40 % of total correction and are on.

Named 7 functions and 2 cells (cluster `front_sensor_test`). Nothing here needs a log; byte `0xFFFF94B1` marks the test directly.

---

## 255. `0x055BD8` and `0x055D10` place the throttle plate while the engine is being stopped; they cannot act in driving — **ANSWERS plan row 60; 2026-12-30; SINGLE READER**

`disassembly/analysis/throttle_stop_moves_trace.txt`; `scripts/trace/emu_throttle_stop_moves.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* `[8C88]` = 2.0 units above the zero while the engine runs down (phase byte `[8CA2]`); a table by rpm exists but is switched off.
* `[8C7C]` lowers the wanted position to 0 in steps of 0.4 to press the plate on its stop (phase byte `[8CA3]`, item 246).
* Both are used only while their phase byte is 1, and `0x05604E` sets those only around key-off and key-on. The row's title "position checks" was a guess.

Named 2 functions and 2 cells (cluster `throttle_stop_moves`). Nothing here needs a log.

---

## 256. `[8D7C]` is a heater duty, very likely of the rear oxygen sensor: 30 % in cruise, off under load — **ANSWERS plan row 61; 2026-12-30; SINGLE READER**

`disassembly/analysis/rear_sensor_heater_trace.txt`; `scripts/trace/emu_rear_sensor_heater.py` (5 checks PASS). Same code in stock, 20.19c and 20.19e.

* `0x057FCC` (every 256 ms) works out 0..100 % and hands it to output driver `0x00C70C`. The rear sensor is inferred: the check group that reads
  `[8D7C]` stores P0037 / P0038.
* Start at 20 °C: 99 % for about 15 s, 60 % to about 61 s, then 30 %. At −10 °C nothing for about 20 s.
* Off above a load of 0.80 (to 2000 rpm) falling to 0.45 (3600 rpm), and always from 4400 rpm.
* The tune has P0037 and P0038 switched off, so a broken heater wire stores no code. No effect on fuel, timing or boost.

Named 3 functions and 2 cells (cluster `rear_sensor_heater`). Nothing here needs a log.

---

## 257. `[637C]` is the fuel level in litres; only monitors read it, and under 9.6 litres some fault checks stop — **ANSWERS plan row 62; settles the open points on `[637C]` in items 208 and 237; 2026-12-30; SINGLE READER**

`disassembly/analysis/fuel_level_trace.txt`; `scripts/trace/emu_fuel_level.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x01FA9C` turns a sender resistance `[5EC0]` into litres through table `0x0AF450` (0 ohm = 65, 50 ohm = 34, 95 ohm = 0.7). Fuel is a strong
  inference. The resistance is received from another control unit.
* `[637C]` is a 12.3 s average; `[219C]` keeps it at key-off.
* Fourteen functions read it, all monitors. Under 9.6 litres the lean code P0171 is held back and `[AE0B]` is 0.
* **A nearly empty tank changes no fuelling, and "no codes" from such a drive proves little.**

Named 4 functions and 3 cells (cluster `fuel_level`). Optional log: f32 `0xFFFF637C`.

---

## 258. `[2004]`..`[203A]` is the VIN, kept three times in the memory chip; it changes nothing in how the engine runs — **ANSWERS plan row 63; 2026-12-30; SINGLE READER**

`disassembly/analysis/memory_chip_id_trace.txt`; `scripts/trace/emu_memory_chip_id.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* 18 bytes, three copies from chip words `0x18`..`0x32`. `0x0A9A02` answers 1 + 17 characters as entry `0x02` of the vehicle-information table, which in the
  scan-tool standard is the VIN (strong inference).
* Two equal copies repair the third. If all three differ, the block is filled with `0xFF`.
* Only scan-tool functions read it. A flash does not change it, because it is not in the ROM file.

Named 5 functions and 1 cell (cluster `memory_chip_id`). Nothing here needs a log.

---

## 259. `[3140]` is the ECU's own odometer, one count per 2 km; the hard-stop record carries it — **ANSWERS plan row 64; settles the open word `[2278]` of item 250; 2026-12-30; SINGLE READER**

`disassembly/analysis/distance_counter_trace.txt`; `scripts/trace/emu_distance_counter.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x02D67E` sums the speed every 64 ms and adds 1 for each 2 km. Three copies, saved to the memory chip at key-off, two of three win at start.
* It survives a battery change, and nothing in fuel, timing or boost reads it.
* `[2278]` in the hard-stop record (item 250) is this distance at the time of the stop.

Named 4 functions and 2 cells (cluster `distance_counter`). Optional parked read: u16 `0xFFFF3140` × 2 km against the dash.

---

## 260. The front-sensor test ends after three usable swings each way; a "delayed" code needs 432 ms in both directions — **ANSWERS plan row 65; closes the open points of item 254; 2026-12-30; SINGLE READER**

`disassembly/analysis/front_sensor_limits_trace.txt`; `scripts/trace/emu_front_sensor_limits.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x06A568` ends the test at 3 usable swings each way. `0x06A61C` then judges, once 90 s of driving data are in.
* P015A and P015B: average delay of 54 passes of 8 ms in both directions. P014C and P014D: response below its minimum. All four codes are on.
* **No such code means the ECU finds the sensor quick enough. It says nothing about accuracy when rich** (item 239).

Named 4 functions and 3 cells (cluster `front_sensor_limits`). Optional parked read after a cruise: u16 `0xFFFF9498`, `0xFFFF94A0` (× 8 ms). Not
established: how `[9398]` and `[93A0]` are built.

---

## 261. After key-off the ECU drives the throttle half open and lets it fall to test the return spring (P1160) — **ANSWERS plan row 66; closes "what the monitor behind `[627E]` stores" of item 246; 2026-12-30; SINGLE READER**

`disassembly/analysis/throttle_spring_test_trace.txt`; `scripts/trace/emu_throttle_spring_test.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* Phase `[8CA4]` lasts about 3.6 s: 7 units, a ramp to 40 units, motor off at 1.8 s.
* The plate must fall 2 units by itself. If not, kept byte `[2F48]` = 1, code P1160 "abnormal return spring", which is on in the tune.
* The matching test of the opening spring has limits of 0 and always passes, in stock too.
* A dropped closed-stop value goes to `[2E2C]`, code P2109.
* **The throttle noise for about 4 s after switching off is this test, not a fault.**

Named 7 functions and 1 cell (cluster `throttle_spring_test`). Nothing here needs a log. Not established: what `[6AD5]` is for. **Answered later:** the throttle cut-off test at the end of key-off is running (item 265).

---

## 262. The four injector records are cylinders 1 to 4 in order (inferred); the torque cap is cleared at standstill — **ANSWERS plan row 67; 2026-12-30; SINGLE READER**

`disassembly/analysis/injector_slots_trace.txt`; `scripts/trace/emu_injector_slots.py` (3 checks PASS). Same in stock, 20.19c and 20.19e.

* The tank valve outputs of this row were finished in item 253: no fuel or timing term.
* `0x03D7F0` gives records 0..3 at `0xFFFF7DA8` the crank angles 0, 360, 180 and 540 and channels 0..3. With firing order 1-3-2-4 that is cylinder 1, 2,
  3, 4. The coils follow the same order (item 233). Inferred: it needs angle 0 to be cylinder 1.
* `0x03C3A4` sets the torque cap `[7D04]` to 100 with the engine stopped, and writes nothing while it turns.

Named 3 functions (cluster `injector_slots`). Nothing here needs a log. Not established: the connector pin of each channel.

---

## 263. A ready-made logging block: 58 running values and 41 flags in 90 bytes at `0xFFFF683C`, refreshed every 64 ms — **ANSWERS plan row 68; answers "who reads `[683C]`" of item 127 as far as the ROM can; 2026-12-30; SINGLE READER**

`disassembly/analysis/value_snapshot_trace.txt` (full map); `scripts/trace/emu_value_snapshot.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x0243B6` and `0x02487C` pack the block in the 64 ms task, always, not on a fault. A reset clears it, so it is no crash record.
* It holds rpm, load, pressure, AFC, closed-loop target, timing, FBKC, FLKC, IAM, wastegate duty, cam angles, the Cruise/Non-Cruise flag and more.
* No reader in this ROM was found (lower bound). Probably made for an outside tool (inferred).
* **Possible use: with the 4-byte reads of the SSM patch, 23 entries fetch everything, against 58 entries and 232 reply bytes one by one.** Limits: 15.6
  updates a second, coarser steps (0.35° for knock terms, 1/16 for IAM).
* **Corrected: the block is already in use on the car.** The logged FFB channel is id `0xFF6852`, 16 bits, inside it. Other values can be added the same way, e.g.
  `0xFF684C` = the air pressure the ECU uses (mmHg). Only FFB is proven on the car; the 4-byte form for the whole block is not.

Named 2 functions and 1 cell (cluster `value_snapshot`). Nothing here needs a log. Not established: the logger's request size limit. **Answered later:** 84 single bytes (item 386).

---

## 264. Block `[9058]` is the ECU's own starter control, active only with an equipment bit set — **ANSWERS plan row 69; 2026-12-30; SINGLE READER**

`disassembly/analysis/starter_control_trace.txt`; `scripts/trace/emu_starter_control.py` (3 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x05F954` works a starter output on port 17 bit 0 (identity inferred from its inputs and its fault monitor). It lets go at 650 rpm for 48 ms or 1000 rpm.
* With `[69A9]` and `[69AA]` = 0 the output is always off. Item 282: on this ROM `[69AA]` = 1, so it is active.
* No fuel, timing or throttle cell is written. The checks that allow a start belong to the anti-theft code and are not described.

Named 4 functions and 2 cells (cluster `starter_control`). Optional parked read: bytes `0xFFFF69A9`, `0xFFFF69AA`. Not established: the pins and the source of
the equipment bits.

---

## 265. P060A: five tests of the ECU's second chip and of the throttle cut-off; any failure switches the throttle motor off — **ANSWERS plan row 70; closes `[6AD5]` of item 261; 2026-12-30; SINGLE READER**

`disassembly/analysis/ecu_self_tests_trace.txt`; `scripts/trace/emu_ecu_self_tests.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x02A6A0` sets kept byte `[2570]` (P060A, on in the tune) when any of `[2564]`, `[2566]`, `[2568]`, `[256A]`, `[256E]` is 1. Item 228: motor off, limp.
* A counter from a second chip must keep changing (fault after 0.2 s), and its answers must match.
* At the end of the key-off sequence the plate is told to open with the motor cut. If it moves 2 units, the cut-off does not work.
* **P060A is a fault inside the ECU or its supply, not in the throttle body or the tune.**

Named 7 functions and 2 cells (cluster `ecu_self_tests`). Nothing here needs a log. Not established: what the second chip is, and `0x02A7CC`. **Answered later:** `0x02A7CC` is a memory check (item 277).

---

## 266. The ECU sets a timer and wakes itself every hour after key-off; `[8EDC]` means "woken by the timer" — **ANSWERS plan row 71; EXPLAINS the rev-limit freeze byte of item 111; 2026-12-30; SINGLE READER**

`disassembly/analysis/wake_timer_trace.txt`; `scripts/trace/emu_wake_timer.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x05BB38` asks for 1 hour eight times, then 1.5 hours; `0x05CD04` sends it in minutes. Kept byte `[3694]` counts the wake-ups.
* The counts 5, 7 and 9 at `0x0C47BF` are 5, 7 and 9.5 hours after key-off: the fuel tank leak test (use inferred).
* Item 111's byte `[8EDC]` is non-zero only when the timer value fits, so when the ECU woke by itself. The engine is off then, and the frozen rev-limit latch
  does not matter on the road (inferred: a key turn during a wake-up was not traced).

Named 4 functions and 2 cells (cluster `wake_timer`). Nothing here needs a log. Not established: whether the timer is armed every night.

---

## 267. At key-off the misfire monitor's learned tables are copied to the memory chip; nothing the engine needs — **ANSWERS plan row 72; EXTENDS items 143, 259; 2026-12-30; SINGLE READER**

`disassembly/analysis/misfire_table_save_trace.txt`; `scripts/trace/emu_misfire_table_save.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x02C270` runs the save in the key-off sequence only: mark what differs, write one cell at a time, check, store the result in kept `[313C]`.
* Saved: the four tables of 78 cells at `[25CC]` and their states at `[2AB4]`. No fuel trim, knock learning or idle learning is in this block.
* Below 6 V nothing is written. After an early battery cut the older copy stays (inferred) and the monitor learns again.

Named 6 functions and 1 cell (cluster `misfire_table_save`). Nothing here needs a log. Not established: how long a full save takes, and when `0x02D17E` loads the tables back. **Answered later:** `0x02D17E` runs only after "clear codes" (item 294).

---

## 268. Seven small leftover functions of the tuned code change neither fuel nor timing — **ANSWERS plan row 73; EXTENDS item 220; 2026-12-30; SINGLE READER**

`disassembly/analysis/tuned_code_leftovers_trace.txt`; `scripts/trace/emu_tuned_code_leftovers.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* `[7BD0]` (`0x039820`, `0x039868`) is a wait, in firings, before the extra fuel after a cut may start. Its setting `0x0CBC03` is 0: no wait.
* `0x02F85E` adds two tables that are 0 everywhere. `0x042E2E` clears the idle balance working cells with the engine stopped.
* `0x038CDA`, `0x042DEC`, `0x03CCC2` are damage checks of kept values (item 244 says what follows).
* Six functions of 30 or more instructions there are still unread or read in part: `0x02E45C`, `0x02E67C` (the VIN store, named in item 258 without a listing), `0x030ACC`, `0x03817C`, `0x03CBB4`, `0x045F9A` (64 to 77 % read).

Named 8 functions and 1 cell (cluster `tuned_code_leftovers`). Nothing here needs a log. Not established: the kept values `[24E8]`..`[24F0]`. **Answered later:** the learned rest angles of the two cams and their mark (item 140).

---

## 269. Turning the key during a timed wake-up restarts the ECU, so the rev limiter cannot stay frozen — **ANSWERS plan row 74; CLOSES the open point of items 111 and 266; 2026-12-30; SINGLE READER**

`disassembly/analysis/wake_and_key_trace.txt`; `scripts/trace/emu_wake_and_key.py` (all PASS). Same in stock, 20.19c and 20.19e.

* With the key on at start, `[8EDC]` is 0: the wake-up test needs the key bit to be 0.
* During a wake-up the 4 ms task still reads the key bit. Its rise posts event 3, which ends in the endless loop `0x00FBA4`; the shutdown loop `0x00FACA`
  polls the same bit and goes there too. The watchdog reset that follows is inferred.
* So the rev limiter, launch control included, works on every start with the key.

Named 4 functions (cluster `wake_and_key`). Nothing here needs a log. Not established: how long the restart takes.

---

## 270. Traction control cannot cut cylinders on this car: the "not able" byte `[5DE0]` is always 1 — **ANSWERS plan row 75; CORRECTS the cylinder cut of item 221 and `[7D18]` of item 242; 2026-12-30; SINGLE READER**

`disassembly/analysis/torque_not_able_trace.txt`; `scripts/trace/emu_torque_not_able.py` (all PASS). Same in stock, 20.19c and 20.19e.

* `[5DE0]` (`0x0152A4`) is 1 with coolant above −39 °C (`0x0C1554`) and also below −5 °C, so at every temperature. `0x03C440` tests it first and never cuts.
  `[7D10]` stays 8 and the learning pause of item 242 does not come from here.
* `[5DDF]` (`0x01511C`), the same answer for the throttle cap, is 0 in normal driving. It is 1 while cranking, below 8 V, with a throttle fault and in a few
  more cases. The throttle cap of item 221 stays live.
* The engine's own torque `[5D98]` is `[5D50]` + friction `[5D90]`.

Named 8 functions and 3 cells (cluster `torque_not_able`). Nothing here needs a log. Not established: what `[7E76]`, `[5DE1]` and `[5F95]` are. **Answered later:** engine not started, engine fault lamp, sender of frame 0x512 fine (item 292).

---

## 271. P0101 looks at the airflow meter's voltage, not at g/s; this car keeps 0.38 V of margin — **ANSWERS plan row 76 (its boost valve guess was wrong); 2026-12-30; SINGLE READER**

`disassembly/analysis/maf_voltage_check_trace.txt`; `scripts/trace/emu_maf_voltage_check.py` (all PASS). Same in stock, 20.19c and 20.19e.

* `0x06BC5C`: loaded (rpm ≥ 2500, plate ≥ 15, manifold ≥ 400 mmHg absolute) under 1.50 V, or idle (600 to 900 rpm, closed plate) at 1.95 V and more, for
  79 calls, sets P0101. Rescaling the MAF table cannot trip or clear it.
* 170 logs: lowest loaded voltage 1.88 V, highest idle voltage 1.52 V, no row past a limit.
* **A larger intake tube lowers the voltage.** After such a change check MAF(V) at 2500 rpm and light load.
* `0x06C00A` is the front sensor's pin check (P0131 / P0132): a wiring fault, not a mixture.

Named 5 functions and 1 cell (cluster `maf_voltage_check`). Nothing here needs a log. Not established: how many seconds 79 calls are. **Answered later:** 5.1 s (item 305).

---

## 272. Cruise control can stay off without a code: eight stops with only one of the two brake contacts working — **ANSWERS plan row 77; 2026-12-30; SINGLE READER**

`disassembly/analysis/pedal_and_brake_checks_trace.txt`; `scripts/trace/emu_pedal_and_brake_checks.py` (all PASS). Same in stock, 20.19c and 20.19e.

* **Brake contacts** (`0x06CE8A`): after 40 km/h, a stop with one of `[5FC4]` / `[5FC5]` on and the other off for 5 s is a bad stop. Eight of them set kept
  byte `[24A4]`, which keeps cruise control's main switch off until the next normal key-off (item 280). No trouble code was found for it. That these two are the brake contacts is inferred.
* **P2138** (`0x06C4A2`): the two pedal sensors, each less its rest value, differ by more than 1.47 (closed) to 3.12 (open) for 120 ms.
* Neither touches fuel or timing.

Named 9 functions and 2 cells (cluster `pedal_and_brake_checks`). Only if cruise control will not switch on: read byte `0xFFFF24A4` once.

---

## 273. The "slow front sensor" code compares how sharply the signal bends with how far it moves — **ANSWERS plan row 78; closes the open point of item 260; 2026-12-30; SINGLE READER**

`disassembly/analysis/front_sensor_sharpness_trace.txt`; `scripts/trace/emu_front_sensor_sharpness.py` (all PASS). Same in stock, 20.19c and 20.19e.

* `[9398]` = sum of |second difference| of front lambda, sampled every 128 ms. `[93A0]` = sum of |change| of a smoothed copy every 512 ms. Both over 90 s.
* P014C / P014D need `[9398]` < min(`[93A0]`, 4). With a made-up 6 % step every half second the ratio is 2.5 at a lag of 20 ms and still 1.5 at 500 ms.
* `[93B8]`, `[93BC]` are the ms the signal stands still at its rich and lean turns; `[93B0]`, `[93B4]` their differences.
* **So no code means "not very slow", not "fresh".** Nothing here changes fuel.

Named 17 functions and 2 cells (cluster `front_sensor_sharpness`). Optional parked read after a drive: f32 `0xFFFF9398`, `0xFFFF93A0`.

---

## 274. One cell (`0x0C51B0`, 40 km/h) would keep the ±3 % fuel swing from starting; there is no need to — **ANSWERS plan row 79; adds to item 254; 2026-12-30; SINGLE READER**

`disassembly/analysis/fuel_swing_control_trace.txt`; `scripts/trace/emu_fuel_swing_control.py` (all PASS). Same in stock, 20.19c and 20.19e.

* Start settings: speed `0x0C51B0` = 40 km/h, rpm `0x0C51B8`/`BC` = 1000/4000, air flow `0x0C51C0`/`C4` = 10/40 g/s, coolant `0x0C51AC` = 70 °C. None is in the
  definition file. Raising the speed, rpm, air-flow or coolant floor out of reach each stops the test (emulated on a copy in memory).
* **No reason to do it:** the swing keeps its average, learning is paused, and a blocked test would likely leave a readiness check open (inferred).
* `0x069D38` shifts the swing's centre when average lambda is more than 0.025 off target. `[94C8]`, `[94CC]` are copies of air flow and rpm.

Named 8 functions and 3 cells (cluster `fuel_swing_control`). Nothing here needs a log.

---

## 275. Air pump codes P2444 and P1410: what sets them, and that the tune has them off, so a leaking air valve gives no warning — **ANSWERS plan row 80; adds to items 238 and 245; 2026-12-30; SINGLE READER**

`disassembly/analysis/air_pump_checks_trace.txt`; `scripts/trace/emu_air_pump_checks.py` (all PASS). Code and limits same in stock, 20.19c and 20.19e.

* **P2444, pump stuck on** (`0x06DEB2`): 8 s after the pump stops, line pressure `[6570]` is still over its starting value + 50 mmHg. Key off: over 850 mmHg for 5 s.
* **P1410, valve stuck open** (`0x06DC40`; the meaning is inferred): with pump and valves off, 20 windows of 2 s in which the pressure sensor's voltage spans over
  0.05 V and moves over 5 V in total.
* **Both are on in stock and off in 20.19c and 20.19e.** A leaking valve would send hot exhaust to the sensor that also gives the ECU its air pressure (item 245).
* No effect on fuel, timing or boost. Air flow is only a condition.

Named 15 functions and 2 cells (cluster `air_pump_checks`). Optional log, warm and driving: u16 `0xFFFF402E`; jumps over about 650 counts mean a leaking valve.

---

## 276. The last part-read functions in the tuned code hold no new lever; the stock Cruise warm-up table has a dip at −10 °C — **ANSWERS plan row 81; adds to items 223, 225; 2026-12-30; SINGLE READER**

`disassembly/analysis/unread_tuned_branches_trace.txt`; `scripts/trace/emu_unread_tuned_branches.py` (6 checks PASS).

* **Dip:** "Min Primary Base Enrichment 1 Cruise" gives 11 % at −10 °C (14 °F), 27 % at −20 °C and 30 % at 0 °C (load 0.6; the same dip in every load column). The
  Non-Cruise table is smooth: 34, 29, 26 %. Same in stock, 20.19c and 20.19e. Other cold terms add to it. The coldest coolant in the logs is 2 °C, so no log covers it.
* **Fine knock learning window** (`0x045F9A`, "Rough Correction Range"): 1800 to 6550 rpm and load 1.0 to 3.95 in the tune, 1600 to 5500 and 1.0 to 2.95 in stock.
  Outside it FLKC cannot move.
* `0x03817C` is dead: it never allows the idle correction `0x0382C2` (window 0/0). `0x03CBB4` is the scan tool's one-injector cut, pedal closed only.
* `0x042DB8`, `0x038CA6` clear the idle trims of item 225; `0x03C238`..`0x03C314` belong to the throttle-fault cut of item 223.

Named 11 functions and 1 cell (cluster `unread_tuned_branches`). Optional log, only on a start below 25 °F: f32 `0xFFFF73A4` beside coolant and AFR.

---

## 277. The key-on check `0x02A7CC` covers 875 kept values of the fault monitors; one damaged one wipes the learned fuel and knock values too — **ANSWERS plan row 82; adds to item 244, closes an open point of item 265; 2026-12-30; SINGLE READER**

`disassembly/analysis/monitor_memory_check_trace.txt`; `scripts/trace/emu_monitor_memory_check.py` (all PASS). Same in stock, 20.19c and 20.19e.

* 67 groups, `0xFFFF2338`..`0xFFFF3610`: 508 values are the misfire monitor's (plus 312 state bytes that must be 1 or 2), 64 the tank leak test's, 41 the air pump's
  (both inferred), 36 the front oxygen sensor monitor's. None is a fuel, knock or idle-balance value.
* The check compares a value with its copy, so no table setting can trigger it. Codes switched off in the tune do not remove their values from the check.
* A full wipe (AFL, FLKC and IAM all at start values) says memory was lost somewhere, not that fuel or knock was the cause.
* `0x02A7CC` has nothing to do with the second chip of item 265.

Named 2 functions (cluster `monitor_memory_check`). Nothing here needs a log.

---

## 278. The tune's switched-off air-pump codes also removed a safety net: a dead air-pump pressure sensor would bring a boost fuel cut at 10 to 13 psi with no code — **ANSWERS plan row 83; ADDS to items 138, 245, 275; 2026-12-30; SINGLE READER; the title holds in emulation at 0 V only, CONTRADICTED by the owner's test on the car**

`disassembly/analysis/fault_fallbacks_in_tune_trace.txt`; `scripts/trace/emu_fault_fallbacks_in_tune.py` (all PASS).

* **A code that is switched off also loses its fallback:** `0x09ED90` returns at once when the enable byte is 0, so the fault byte of item 138 never becomes 1.
* The tune has 34 codes off that stock has on (tank, catalyst, rear oxygen sensor, air pump). The fallbacks for airflow meter, manifold pressure, coolant, intake air,
  knock, crank, cam, front oxygen sensor and boost valve are all still there.
* **The exception that matters: P2431 to P2433.** That sensor also gives the outside air pressure. Dead (0 V) in stock: code, 760 mmHg at once, spring-pressure boost.
  In 20.19c/e: no code, `[6898]` falls to 400 mmHg (425 after 10 s), boost target × 0.60 to 0.74, boost fuel cut at 9.9 to 12.8 psi instead of 25.7.
* **Corrected: the owner has unplugged the sensor and saw 14.7 psi; the recommendation is withdrawn.** The case above assumed 0 V, and what an unplugged input reads is not known.
  P2257 (on in the tune) sets the same fault byte, so unplugging may bring the 760 mmHg default that way (inferred, not shown).
* **Not explained:** logged ATM is `[689C]` from kept `[2208]` (`0x021FE0`), which does not take the default: 5.8 psi at 0 V, 21.8 at 5 V, or its last value while held [F1].
  Which sensor was unplugged, and where 14.7 was read, is not recorded.
* **Settled by a log:** `0xFF684C` (16 bits, mmHg, the pressure used) beside ATM, sensor unplugged, parked at idle.
* For the record, not advised: enable bytes `0x09A7E0` (P2432) and `0x09A7DF` (P2433) from 0 to 1 bring the stock behaviour back, with the light and spring-pressure
  boost while the fault is there.

Named 4 functions (cluster `fault_fallbacks_in_tune`).

---

## 279. The kept block `0xFFFF238C`..`2473` is the last front oxygen sensor test, value by value; a scan tool can probably read the sensor's delay in milliseconds — **ANSWERS plan row 84; adds to items 260 and 277; 2026-12-30; SINGLE READER**

`disassembly/analysis/front_sensor_memory_trace.txt`; `scripts/trace/emu_front_sensor_memory.py` (all PASS). Same in stock, 20.19c and 20.19e.

* 11 results with their limits, written by `0x06A61C`, plus a "not done" mark for each. No running sums. Item 277's guess about the owner was right.
* **"Clear codes" erases the results; the three counters `[238C]`, `[2390]`, `[2394]` (tests done, chances, ratio; inferred) stay.** A full memory loss clears all.
* The ROM lists them under the standard monitor and test numbers of scan-tool service $06 (inferred; reply code not read, not tried on the car).
  **Monitor 01, test DF = sensor delay in ms (the shorter of the two directions), limit 424.** The same number is u16 `0xFFFF2438`. A rising value over months = an ageing sensor.

Named 9 functions (cluster `front_sensor_memory`). Optional parked read after a cruise: u16 `0xFFFF2438`, byte `0xFFFF2470` (0 = done).

---

## 280. A cruise button stuck for 130 s switches cruise control off until the next key-off; so does the brake contact flag of item 272 — **ANSWERS plan row 85; COMPLETES item 272; 2026-12-30; SINGLE READER**

`disassembly/analysis/cruise_button_check_trace.txt`; `scripts/trace/emu_cruise_button_check.py` (all PASS). Same in stock, 20.19c and 20.19e.

* Main, set, resume, cancel or the lowest ladder step on without a break for 130.0 s: kept byte `[24E4]` = 1, and the cruise main switch no longer latches. No code.
* **It is cleared at the next start after a normal key-off** (kept `[366C]` = 1), not by letting go. **The same holds for `[24A4]`**, and its eight bad stops must happen
  in one drive.
* Cruise control dead for one drive and fine on the next = one of these two. No effect on fuel, timing or boost.

Named 5 functions (cluster `cruise_button_check`). Only if it happens: read bytes `0xFFFF24E4` and `0xFFFF24A4` before switching off.

---

## 281. The rest of the wake-up timer code sets and tests the timer, nothing else; it never writes the rev-limit freeze byte — **ANSWERS plan row 86; closes the open point of items 266 and 269; 2026-12-30; SINGLE READER**

`disassembly/analysis/wake_timer_running_trace.txt`; `scripts/trace/emu_wake_timer_running.py` (all PASS). Same in stock, 20.19c and 20.19e.

* `0x05BE18`, `0x05C0C0`, `0x05C538`: in 6,000 random runs only the timer block `[8EA8..8EEF]` and its kept words `[3674..36B2]` changed. `[8EDC]` never did.
* `0x05BE18` asks for the next wake-up. The other two start the timer from zero and count beside it: the timer's self-test, code P2610 (inferred), on in the tune.
* No tuning lever, no hidden limit.

Named 3 functions (cluster `wake_timer_running`). Nothing here needs a log.

---

## 282. A lost speed signal reads as 10 km/h, so it cannot switch launch control on; `[61F4]` is a fixed option byte, 0 on this ROM — **ANSWERS plan row 87; CLOSES the open `[61F4]` and equipment-bit points of items 201, 220, 223 and 264; 2026-12-30; SINGLE READER**

`disassembly/analysis/start_and_sensor_leftovers_trace.txt`; `scripts/trace/emu_start_and_sensor_leftovers.py` (all PASS). Same in stock, 20.19c and 20.19e.

* **Vehicle speed `[65FC]`:** with a stored speed code, a network code or a missing message (inferred) it is a fixed 10 km/h. That is above the launch patch's 8.05, so the
  limiter stays at its normal value.
* **`[61F4]` = ROM byte `0x0C303A` = 0.** Every condition on its bits in older items is always "clear". Do not change that byte.
* **Equipment bits:** `[69A9]` = 0, `[69AA]` = 1 on this ROM, so the starter control of item 264 is active.
* P0606 (`[307C]`) needs 7 calls of 8 ms with `[65A2]` = 1. The other functions check the ROM sum or serve the memory chip.

Named 6 functions (cluster `start_and_sensor_leftovers`). Nothing here needs a log.

---

## 283. State machine `[8F34]`, `[903C]` is the old serial scan-tool connection; it reads RAM without the logging patch and can write RAM — **ANSWERS plan row 88; CONFIRMS the inferred block write in `docs/ssm-writable-settings.md`; 2026-12-30; SINGLE READER**

`disassembly/analysis/kline_frames_trace.txt`; `scripts/trace/emu_kline_frames.py` (all PASS). Same in stock, 20.19c and 20.19e.

* It does nothing unless a tool on that line (K-line, inferred) sends a command. There is no speed or engine check.
* Commands A8 and A0 return RAM bytes in the stock code. Only the CAN connection needs the logging patch.
* Block write B0 stores bytes directly into `0xFFFF3FE4`..`0xFFFFBF9F`, with no other check. Learned values and fault memory below that are read-only, except one small block
  (item 258).

Named 5 functions (cluster `kline_frames`). Not established: how fast it is against CAN. Nothing here needs a log.

---

## 284. Extra idle air after a start fades within 7 to 13 seconds, but only once the engine has reached its idle target — **ANSWERS plan row 89; 2026-12-30; SINGLE READER**

`disassembly/analysis/after_start_idle_air_trace.txt`; `scripts/trace/emu_after_start_idle_air.py` (5 checks PASS). Code and tables same in stock, 20.19c and 20.19e.

* `[8AE4]`, one term of the idle-air sum of item 130, starts at 2.5 to 11 by coolant temperature and halves in 1 to 3 s.
* An engine that stays below its idle target keeps the full extra air.
* `0x055716` and `0x0558AC` serve the subtracted term `[8C20]`, which stays 0 because byte `[8C41]` is 0 (item 120).
* None of these functions changes the idle speed target `[895C]`.

Named 7 functions (cluster `after_start_idle_air`). Nothing here needs a log.

---

## 285. `0x060392` is not a timing check: it smooths the rev counter signal, which can hide an rpm dip while rolling to a stop — **ANSWERS plan row 90; RETRACTS the "diag_monitor" / "diag_readiness" labels of this group; 2026-12-30; SINGLE READER**

`disassembly/analysis/rev_counter_output_trace.txt`; `scripts/trace/emu_rev_counter_output.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* The ECU puts out a square wave with one pulse per half turn (a rev counter signal, inferred). Normally it follows engine speed without smoothing.
* Rolling with the pedal up and rpm below the idle target, it moves only 0.5 % per crank step: a dip from 1000 to 700 rpm shows as 855.
* Logged engine speed `[6624]` does not go through this. Trust the log, not the needle, for dips when coasting to a stop.
* No fuel, timing or air value is written.

Named 8 functions and 2 cells (cluster `rev_counter_output`). Not established: the pin, and whether the gauge uses it or CAN. Nothing here needs a log.

---

## 286. Six small functions that read airflow and lambda do not change fuel in normal driving — **ANSWERS plan row 91; 2026-12-30; SINGLE READER**

`disassembly/analysis/small_flags_trace.txt`; `scripts/trace/emu_small_flags.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x067034`, `0x067A00`, `0x067B38` belong to the front oxygen sensor tests (items 254, 260).
* `0x026512` keeps a counter `[69CC]` that never moves: its two step tables are zero.
* `0x027408` switches the vapour valve on and off every 1.5 s, only in a diagnostic mode.
* `0x022D2C` holds a flag for 52 ms at the starter request.

Named 6 functions (cluster `small_flags`). Nothing here needs a log.

---

## 287. The ECU records why cruise control dropped out or refused: `[61CC]`..`[61D0]` and kept byte `[20DA]` — **ANSWERS plan row 92; ADDS a direct check to items 272 and 280; 2026-12-30; SINGLE READER**

`disassembly/analysis/cruise_off_reasons_trace.txt`; `scripts/trace/emu_cruise_off_reasons.py` (4 checks PASS). Same in stock, 20.19c and 20.19e.

* **Drop-out:** one bit per cause, kept until the next event. `[61CC]`: 0x40 brake, 0x10 neutral, 0x08 / 0x20 cancel. `[61CD]`: 0x10 rpm or gear, 0x08 speed under 32 km/h,
  0x02 pedal pressed for 75 s, 0x01 speed away from the set speed for 75 s. `[61CE]`: 0x80 another unit asked for less torque.
* **Main switch refused:** kept `[20DA]`: 0x80 brake contacts disagree (item 272), 0x04 stuck button (item 280), 0x40 neutral switch code. It outlives a key-off (code read).
* It only records. No fuel, timing or throttle value is written.

Named 7 functions and 3 cells (cluster `cruise_off_reasons`). Only if cruise control misbehaves: read bytes `0xFFFF61CC`..`0xFFFF61D0` and `0xFFFF20DA` before switching off.
Not established: what sets `[6167]` and `[6168]`. **Answered later:** item 292.

---

## 288. Four more checks named: P0134, P2257, P1449 and P0451; none sets fuel, timing or throttle itself — **ANSWERS plan row 93; 2026-12-30; SINGLE READER**

`disassembly/analysis/sensor_check_leftovers_trace.txt`; `scripts/trace/emu_sensor_check_leftovers.py` (6 checks PASS). Code and limits same in stock, 20.19c and 20.19e.

* **P0134** (`0x06C2A8`): front oxygen sensor still above 500 ohm after about 41 s with the heater at 70 or more.
* **P2257** (`0x06CAFE`): air-pump control state wrong for 2.7 s (21 passes of 128 ms; this line said 0.17 s until item 314).
* **P1449** (`0x06F6E2`): tank pressure jumps by 5.9 to 11.6 mmHg, by speed.
* **P0451** (`0x06FA10`): tank pressure 49 mmHg from its reference. **Switched off in 20.19c and 20.19e** (byte `0x09A80C`), on in stock.

Named 4 functions (cluster `sensor_check_leftovers`). Nothing here needs a log. Not established: what writes `[97F5]`; what the ECU does after each code. **Answered later:** `0x072F5E`, a copy of the output chip status (item 391).

---

## 289. P2610: the key-off timer may be 24 % out before the code is set — **ANSWERS plan row 94; COMPLETES item 281; 2026-12-30; SINGLE READER**

`disassembly/analysis/wake_timer_limits_trace.txt`; `scripts/trace/emu_wake_timer_limits.py` (6 checks PASS). Same in stock, 20.19c and 20.19e.

* **Long test** (`0x096B64`): timer against the ECU's own count, more than 24 % apart is bad. Counts for runs of 600 s to 17 h, above 10.9 V.
* **Short test:** `[8EB8]` must be exactly 2.046.
* The code is asked for at once, or at the second bad result in a row when a kept bit in `[399E]` is set. Switched on in the tune.
* It is a check of the ECU's clock. Run here it wrote only its own results; no fuel, timing or throttle.

Named 1 function (cluster `wake_timer_limits`). Nothing here needs a log. Not established: what sets the kept bit in `[399E]`. **Answered later:** the word holds one stored-mark bit per code, set when a code is stored (item 423).

---

## 290. The message reader `0x0167F0` is off on this ROM; `[5E40]` is the CAN hardware fault byte — **ANSWERS plan row 95; ADDS to items 270 and 282; 2026-12-30; SINGLE READER**

`disassembly/analysis/can_bus_state_trace.txt`; `scripts/trace/emu_can_bus_state.py` (5 checks PASS). Same in stock, 20.19c and 20.19e.

* **`0x0167F0`** reads three messages (automatic gearbox, inferred) only when `[65C5]` is not 1. It is always 1 here, so none is read.
* **`0x016580`** watches the CAN hardware with the ignition on and over 10.9 V: a fault for 0.44 s, after the first second, sets `[5E40]`. It stays set until cleared at a
  start or by `0x016776`. The readers then use fixed values, such as the 10 km/h of item 282.
* No fuel, timing or boost lever.

Named 5 functions and 2 cells (cluster `can_bus_state`). Nothing here needs a log. Not established: when `0x016776` runs. **Answered later:** only when "clear codes" runs: its one caller is `0x04AFFC` (item 449).

---

## 291. `0x016FAA` reads the body unit's two messages; its fault byte `[5EBC]` does not feed the torque value `[5D50]` — **ANSWERS plan row 96; ADDS to items 257, 264 and 270; 2026-12-30; SINGLE READER**

`disassembly/analysis/unit_messages_trace.txt`; `scripts/trace/emu_unit_messages.py` (11 checks PASS). Same in stock, 20.19c and 20.19e.

* **The sender is the body unit** (CAN frames 0x514 and 0x620): its two faults are the codes the definition file names U0140 and U0422 "BIU". They bring cruise switches,
  lights, the fuel sender, a temperature for the fans and the blower level.
* **`[5D50]` is the engine's own torque**, a load x rpm table (`0x014EF0`), 0 to 360. The same with `[5EBC]` at 0 or 1.
* **Lost** after 0.5 s without a frame, or after 2 s with its counter standing still, or at once below 9.0 V. Then: all switches off, -40 C, 0 ohm = a full tank.
* 1,500 random frames wrote no fuel, timing, boost or throttle cell. No lever.

Named 19 functions and 4 cells (cluster `unit_messages`). Nothing here needs a log. Not established: the names of the switches; one start-up condition is of the family
of item 264 and is not described.

---

## 292. Frames 0x515 and 0x520 come from a unit that asks cruise control for a speed; `[5F95]`, `[5DE1]`, `[7E76]`, `[6167]`, `[6168]` named — **ANSWERS plan row 97 and the open points of items 270 and 287; 2026-12-30; SINGLE READER**

`disassembly/analysis/cruise_unit_messages_trace.txt`; `scripts/trace/emu_cruise_unit_messages.py` (13 checks PASS). Same in stock, 20.19c and 20.19e.

* **The two frames carry the same request twice** (target speed, request bit, stop bit). When they agree, cruise follows that speed, never above the driver's set speed,
  and the brake lamp switch stops cancelling cruise while the unit brakes. By this it is a radar or camera cruise unit (inferred).
* **It needs `[5F00]` = 1**, a bit from the body unit. With 0 nothing of it is used and a missing unit is not counted as a fault.
* **`[5F95]`**: the sender of frame 0x512 works. **`[5DE1]`**: check-engine lamp state (inferred). **`[7E76]`**: engine not started (500 rpm up, 300 rpm down). Each of these can
  turn the throttle cap of item 221 off.
* **`[6167]`**: jumping speed signal. **`[6168]`**: a cruise button held from key-on. Both refuse the cruise main switch until the next start.
* No fuel, timing or boost cell is written. No lever.

Named 17 functions and 10 cells (cluster `cruise_unit_messages`). Nothing here needs a log; byte `0xFFFF5F00` would tell whether the car reports such a unit.
Not established: which units send the frames.

---

## 293. The memory-chip block `[7204]` holds four permanent fault codes, not fuel corrections — **ANSWERS plan row 98; RETIRES the "fuel correction loader" label of `0x02D718`; 2026-12-30; SINGLE READER**

`disassembly/analysis/permanent_codes_trace.txt`; `scripts/trace/emu_permanent_codes.py` (10 checks PASS). Code the same in stock, 20.19c and 20.19e.

* **What it is:** up to four codes that a scan tool reads with OBD request 0x0A (permanent codes). They sit twice in the memory chip.
* **How one leaves:** only when the eight kept counters of item 140 all reach 3 (three good drives, inferred). Clearing codes with a tool, or taking the battery off, does not remove it.
* **Codes the tune switches off** (34 against stock) cannot stay there.
* **Learned fuel, FLKC and IAM are not in the memory chip** among the writers found, so they go when the battery is disconnected (inferred). The chip also holds the VIN, the
  odometer copies, the misfire tables and the learned cam rest angles.
* The code list `0x09A838` (20 bytes a record, first word = the code) names every record number from ROM bytes: record 0x87 = U0140, 0x86 = U0422.

Named 16 functions and 3 cells (cluster `permanent_codes`). Nothing here needs a log. No lever.

---

## 294. The saved misfire tables come back only after a learned-value reset, and only when their sum is right — **ANSWERS plan row 99 and item 267's open points, 2026-12-30; SINGLE READER**

`disassembly/analysis/misfire_table_load_trace.txt`; `scripts/trace/emu_misfire_table_load.py` (7 checks PASS). Code the same in stock, 20.19c and 20.19e.

* **When:** the only caller of the loader `0x02C226` is `0x048732`, the learned-value reset of item 124. At a normal key-on the tables are still in kept memory and nothing is loaded.
* **The check:** the 703 chip words must add up to 0xAA55. The closing word, chip word 482, is computed for that and written last.
* **Bad copy** (one wrong word, empty chip, save cut half way): nothing is loaded. All cells stay at the neutral 0x8000 that `0x074C7E` has just written, and all are saved again at
  the next key-off. The misfire monitor then learns again.
* **So "clear codes" wipes the fuel and knock learning but not the misfire tables.** They return as they were at the last complete save.

Named 12 functions and 2 cells (cluster `misfire_table_load`; `0x02C226` keeps its older name). Nothing here needs a log. No lever.

---

## 295. Every periodic call of the ECU in one table: 761 calls in 13 lists, with rate and order — **ANSWERS plan row 100; RETIRES the names "fuel_dispatch_table..." and "ol_gated_..." of the task lists; 2026-12-30; SINGLE READER**

`disassembly/analysis/task_lists_trace.txt` (the table), `disassembly/maps/task_calls.json` (the same for scripts), `scripts/trace/emu_task_lists.py` (5 checks PASS). Same in
stock, 20.19c and 20.19e.

* **Periods:** 1, 4, 8, 16, 32, 64, 128, 256, 512 and 1,024 ms, and two crank lists. 278 of the calls are in the 8 ms list `0x04907C`.
* **Exceptions to "rate of the list":** in `0x04907C` twelve monitors run every 128 ms and two every 256 ms. In `0x04AA58` `0x06F0B8` runs on two of four crank steps, and
  `0x03A8C8` / `0x0903EA` on every 4th call.
* **The only condition is `[8EDC]`** (woken by the timer, item 266). Then the normal lists do not run at all; the short lists share only
  the interrupt mask pair, `0x03E6E0`, `0x05AB44`, `0x05C788` and `0x072F54` with them.
* **No older label that states a rate contradicts the table.** Look rates up in it from now on, instead of counting them again.

Named 13 functions and 2 cells (cluster `task_lists`). Nothing here needs a log. No lever.

---

## 296. The start-up list: 267 calls in fixed order at key-on, 12 or 6 when the timer wakes the ECU, and no order fault found — **ANSWERS plan row 101, 2026-12-30; SINGLE READER**

`disassembly/analysis/start_list_trace.txt` (the table), `scripts/trace/emu_start_list.py` (6 checks PASS). Same in stock, 20.19c and 20.19e.

* **After "clear codes"** the learned-value reset `0x048732` runs before every other start function, so they all see the reset values.
* **Woken by the timer** (`[8EDC]`, item 266) only 12 or 6 calls are made; learned values are not reset.
* **Ignition off again** within the wait: the ECU switches down through `0x00FACA` and the list does not run.
* **Order check:** all 267 were run for real on empty memory. 17 cells are read before they are set; only `[85D7]` (accelerator released) and the message cell `[5FC4]` then get
  something other than the 0 that was read. The first gives the timing block one false "pedal released" edge while the engine is still stopped, which should not matter (inferred).

Limits: sensors and the memory chip read as zero in that run. Named 1 function and 1 cell (cluster `start_list`). Nothing here needs a log. No lever.

---

## 297. Ten small sensor and self-test functions: a steadier gear byte, a cold-crank flag, the P2101 monitor and helpers of P060A — **ANSWERS plan row 102; CORRECTS the label `cylinder_index` at `0xFFFF6812`; 2026-12-30; SINGLE READER**

`disassembly/analysis/sensor_leftovers_trace.txt`; `scripts/trace/emu_sensor_leftovers.py` (9 checks PASS). Code and constants the same in stock, 20.19c and 20.19e.

* **`[6812]` is the gear, not a cylinder number:** the estimate `[6811]` after it has stood 0.5 s with the neutral switch off. It picks the per-gear timing table, which is dead
  (multiplier 0.0, item 128).
* **P2101 (throttle motor circuit):** input `[65A1]` = 1 for 0.5 s while the motor drive is on sets kept `[2560]`. Not a tune matter.
* **P060A after key-on:** three of its causes start fresh; the two tests that run during key-off keep their last result until they pass at a later key-off.
* **`[65F7]` / `[4171]`:** cranking with coolant under -10 °C; read only by the crank signal decoder `0x0073F2`.
* After a learned-value reset the three kept air pressures start at the pressure measured at that moment.

Named 16 functions and 4 cells (cluster `sensor_leftovers`). Nothing here needs a log. No lever. Not established: what the crank decoder does differently in the cold case.

---

## 298. The last 89 unread functions of the tuned code `0x02E000`..`0x046FFF`: the VIN writers, start values and small helpers, no lever — **ANSWERS plan row 103; 2026-12-30; SINGLE READER**

`disassembly/analysis/last_tuned_code_trace.txt`; `scripts/trace/emu_last_tuned_code.py` (7 checks PASS). The checked code is the same in stock, 20.19c and 20.19e.

* **Every function the census knows in `0x02E000`..`0x046FFF` (641, 41,795 instructions) is now in a trace.** That means decoded, not that every name or purpose is settled.
* `0x02E45C` / `0x02E67C` write the VIN to the memory chip (new number / repaired copies), 27 words, one per call.
* Eight functions clear timing, knock and lambda helper cells while the engine is stopped. `0x04356C` (reads load and rpm) is one of them.
* `[8224]` counts calls since the last knock; `[8210]` keeps the lowest intake temperature.

Labelled in cluster `last_tuned_code`; existing labels kept. Nothing here needs a log.

---

## 299. The ECU reports its own health to a second chip every 8 ms, and a wrong ROM checksum at key-on stores P0605, which switches the throttle motor off — **ANSWERS plan row 104; 2026-12-30; SINGLE READER**

`disassembly/analysis/second_chip_answers_trace.txt`; `scripts/trace/emu_second_chip_answers.py` (7 checks PASS). Same in stock, 20.19c and 20.19e.

* `0x04B50C` sends five pairs in turn: a start mark, the ROM checksum result, two sums over double-kept values, and a call count. A pair that stays wrong when read back is P060A (item 265).
* **None of the five functions switches the throttle motor off.** The chip can (inferred from the key-off test, which sends wrong pairs on purpose).
* **Checksum:** `0x087C9E` checks the whole ROM once at key-on, two tries. Bad = kept `[2F44]`, P0605, throttle motor off (item 228). The running check covers ten more regions of 2,816 bytes, each with its own sum.
  **Corrected in item 301:** this item first said those regions hold no tables. They do: `0x0F8900`..`0x0FBFFF` holds the requested torque maps, the throttle target
  maps and the torque limits. The other tables are only in the whole-ROM sum, so an edit there without a new checksum shows at the next key-on. All three bins pass. `scripts/rom_checksum.py` tests the same rule.
* `[8CFC]` is "restart command sent to the second chip". It has nothing to do with knock.

Named 21 functions and 6 cells (cluster `second_chip_answers`). Nothing here needs a log. Not established: whether a table edit can upset one of the 26 comparisons behind pair 5 (`0x07E31C`). **Answered later:** no table edit does (item 382).

---

## 300. What a stored trouble code changes: knock sensor code = fixed −5.0° feedback correction; MAP, wastegate, P2257 or tumble valve code = wastegate duty 0; MAP code also switches the boost-limit cut off — **ANSWERS plan row 105; BUILDS ON item 138; 2026-12-30; SINGLE READER**

`disassembly/analysis/code_effects_trace.txt` (full table); `scripts/trace/emu_code_effects.py` (18 checks PASS, stock, 20.19c and 20.19e). Item 138 has which code sets which byte; this adds the effect.

* **Duty 0:** P0244..P0246, P0107, P0108, P0068, P2257, and P2006..P2012 (tumble valves) while a valve reads under 20 %.
* **Feedback knock correction fixed at −5.0°:** P0327, P0328, and the same tumble valve case. A steady −5.0 is a fault mode, not knock.
* **Substitutes:** coolant 70 °C, intake air 20 °C, speed 10 km/h (P0500 or a network code), atmosphere 760 mmHg, load from manifold pressure after a MAF code.
* **After a MAP sensor code the boost-limit fuel cut is off**; duty is 0 at the same time.
* **Cam code:** cams parked at 9.36 %; IAM goes back to its start value only with the ignition off.
* **Speed code:** the launch limiter (below 8.05 km/h) stops working and the 6700 rpm limit applies.
* Most of these need byte `[AD44]` = 1 (item 140).

Named 3 functions (cluster `code_effects`). No lever. Not compared with a log: codes are not logged. Vapour valve and idle air readers: item 394.

---

## 301. The processor's torque self-test (P0606) cannot be upset by a normal table edit; how P2119 is timed — **ANSWERS plan row 106; CORRECTS one sentence of item 299; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/torque_self_tests_trace.txt`. Emulation: `scripts/trace/emu_torque_self_tests.py` (10 checks, all PASS).

* **`0x07E31C`** checks 26 results every 32 ms. The real pedal, torque and throttle code is run a second time with made-up inputs and small test tables, and must give fixed answers. It tests the processor, not the tune.
* **One cell can upset it:** the last cell (full request, 6800 rpm) of the Cruise or Non-Cruise throttle target map, when it is under 4.0 % plate. 20.19c holds 86.0 %. All other cells and both axes can hold anything.
* **A failure** for 16 rounds (0.5 s) stores kept `[2E24]` = P0606, and the throttle motor goes off (item 228).
* **P2119 (throttle not following):** plate `[44B4]` too far from the motor target `[8CE0]`. Too far open: 0.25 to 1 s. Too far shut: 1 s. Engine stopped: 5 s. It follows the target, so throttle tables do not trip it.
* **Correction of item 299:** the regions summed while driving (`0x0F8900`..`0x0FBFFF`) do hold tables: requested torque, throttle target, torque limits, throttle speed limits. A changed byte there without a new checksum gives P0605 after 0.6 s.
  Practical rule unchanged: fix the checksums before flashing.

Named 37 functions and 8 cells (cluster `torque_self_tests`). Nothing here needs a log. The nine test results one by one: item 395.

---

## 302. P0604: 43 values are kept twice; a table edit cannot break one, a patch that writes one can — **ANSWERS plan row 107; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/double_kept_values_trace.txt` (it lists all 43 pairs). Emulation: `scripts/trace/emu_double_kept_values.py` (8 checks, all PASS).

* **`0x08641C`** adds 43 values and their 43 inverted copies every 32 ms and compares the two sums. They cover the pedal, engine speed, throttle target, requested torque and measured plate.
* **16 different rounds in a row (0.5 s)** store kept `[2F1E]` = P0604, and the throttle motor goes off (item 228).
* **A table edit cannot cause it.** Each writer makes the copy from the value it just wrote. No writer of a value without its copy was found.
* **RULE FOR PATCHES:** never write one of these cells, for example engine speed `[6624]`, map speed `[679C]`, final plate target `[842C]` or requested torque `[8558]`, unless the inverted copy is written too.
  Change the value in a register instead. The launch patch does that and has no store; the SSM read patch writes only its reply buffer.
* The sums are one byte, so about 1 wrong value in 256 is not seen.
* A failed power-on RAM test also gives P0604 (`[2F1C]`).

Named 5 functions and 12 cells (cluster `double_kept_values`). Nothing here needs a log.

---

## 303. Cranking below -10 °C: the crank decoder keeps a confirmed position through odd tooth times — **ANSWERS plan row 108; closes the open point of item 297; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/crank_decoder_cold_trace.txt`. Emulation: `scripts/trace/emu_crank_decoder_cold.py` (7 checks on a modelled crank wheel, all PASS).

* **`0x0073F2`** finds the three gaps in the crank wheel. A gap is a tooth time over 1.66 times the one before; the next tooth time tells which gap it is.
* **`[4171]` = 1** (cranking under -10 °C with the position known) skips that second test once one gap has agreed. In the model, wrong positions from uneven cranking fall from 28 to 0 teeth at ±45 % and from 84 to 0 at ±60 %.
* **The first search is unchanged,** so it does not delay a cold start. At even speed the position is known after 3 to 18 teeth.
* **Slowest cranking:** the search needs more than about 30 rpm as the gap passes (167 ms limit); below that the position is not found.
* No tuning lever. Above -10 °C the flag is always 0.

Named 4 functions and 6 cells (cluster `crank_decoder_cold`). Nothing here needs a log. The wheel pattern is inferred from the slot table; the cam-signal part is item 320.

---

## 304. The block `[69CC]`..`[69E1]` runs all the time and switches nothing — **ANSWERS plan row 109; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/unused_block_69ac_trace.txt`. Emulation: `scripts/trace/emu_unused_block_69ac.py` (5 checks, all PASS).

* **The request byte `[69D2]` is only ever written 0** (`0x026470`). No writer of 1 was found; that is a search result, so a lower bound. `[69D0]`, `[69D3]`, `[69D4]`, `[69E0]` and `[7D54]` therefore stay 0.
* **The readers ignore it:** `0x09DEAC` loads `[69D3]` and `[69D4]` without using them, and the injector cut word `[7D80]` does not depend on `[69D2]`.
* `[69D5]` and `[69D6]` are always 1, because the coolant limit `0x0C3514` is 200 °C.
* The ROM sum in the first half of the block (item 282) goes to the anti-theft block and was left alone.

Named 6 functions and 3 cells (cluster `unused_block_69ac`). No lever, nothing for a log.

---

## 305. Second P0101 check looks at voltage too; P0030, seven network codes and the tank pressure gate — **ANSWERS plan row 110; COMPLETES item 271; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/remaining_sensor_checks_trace.txt`. Emulation: `scripts/trace/emu_remaining_sensor_checks.py` (8 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x06BE98` is the P0101 check of a test mode** (`[36F4]` of class 2). It compares the meter voltage: under 1.50 V loaded, 2.50 V and more at idle. A changed MAF curve or more boost cannot trip it.
* **Item 271's 79 calls are 5.1 s** (64 ms each).
* **P0030:** front oxygen sensor above 50 ohm after about 53 s of steady running.
* **Network codes** (`0x06D20C`): U0073, U0122, U0416, U0101, U0402, U0140, U0422, one receive flag each, set at once. U0073, U0122 and U0416 share their flags with the fixed 10 km/h of item 282, so they explain a speed stuck at 10.
* **P1449** is judged only after 10 s of steady tank pressure (`0x06F5C2`). There is no air pump test in this row.

Named 12 functions and 5 cells (cluster `remaining_sensor_checks`). Nothing here needs a log. Not established: what writes `[5C4B]`.

---

## 306. `[3674]`..`[36B2]` are the key-off wake timer's settings and results; `0x0585B0` is the CPU self-test — **ANSWERS plan row 111; ADDS to items 281, 289 and 301; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/wake_timer_kept_values_trace.txt`. Emulation: `scripts/trace/emu_wake_timer_kept_values.py` (9 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **The kept values** are the seconds `[3674]` and 28 bytes with inverse copies, all for the timer that wakes the ECU after key-off (P2610). No reader in fuel, timing, boost or throttle was found.
* **Cleared** all at once by `0x05B21A`, the results alone by `0x05B158`, and 11 of them by `0x05C94C` once the test has been judged.
* **`0x05C788` / `0x05C874`** only send "stay awake" and "done" events for the timer test.
* **CPU self-test** (`0x058594`, `0x0585B0`): once per start; two failures in a row set kept byte `[2E28]`, a third way to P0606. A tune cannot influence it.
* Emulator limit: it does not model the FPU status flags, so one flag was set by hand for this test.

Named 15 functions and 4 cells (cluster `wake_timer_kept_values`). Nothing here needs a log.

---

## 307. The last small functions of `0x020000` to `0x02DFFF`: filters, self-checks and vapour-valve steps — **ANSWERS plan row 112; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/small_leftovers_020000_trace.txt`. Emulation: `scripts/trace/emu_small_leftovers_020000.py` (10 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Air total since start** `[63D0]` grows only with the engine running and no fuel cut. `[63CC]` is airflow smoothed half way each 32 ms; `[63D8]` is a plain copy.
* **Vapour valve:** `[69F0]` is its opening, 0 to 1, which settles what item 33 left open. Step 5 opens it to 0.50 over 8.3 s and counts its flow as 0. In tests the opening is set directly and the flow comes from table `0x0AB26C`.
* **`[65A2]`** follows pin `0xFFFFF754` bit 0 after 16 ms. **`[6598]`** (supply volts, inferred) moves half way each 8 ms.
* **After key-off** the memory chip is written only when all "stay awake" events are released (`[8E9A]` = `[8E9B]`).
* **No tuning lever.** The ROM-sum and anti-theft part `0x0261B2`..`0x02639A` is left alone.

Nothing here needs a log. Not established: what sets bit 5 of `[6A29]`, which selects step 5.

---

## 308. Tank vapour is also burned in open loop at light load; four other "who sets this" points closed — **ANSWERS plan row 113; NARROWS item 234; closes points of items 289, 305 and 307; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/open_setters_trace.txt`. Emulation: `scripts/trace/emu_open_setters.py` (5 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Bit 5 of `[6A29]`** (`0x026CF4`): in open loop with enrichment above 0, a warm engine and moderate vacuum, the vapour valve opens slowly to half, and its flow is counted as 0. Item 234's "only in closed loop" holds for bit 7, not for the valve.
* **`[5C4B]`** (`0x013236`): 1 only at 100 % front heater duty, so P0030 is judged only at full heat.
* **`[399E]`:** the bit P2610 looks at is its own.
* **`[7829]`** (`0x033460`): 1 when a closed-loop target is set, 0 on the special exit.
* `0x02A7CC` was already answered by item 277.
* **New:** `0x013108` stops the front sensor heater once per start when the pedal is stamped on in the first 195 s, 1 to 18 s after `[5C10]` jumped. Heater only.

Named 5 functions and 3 cells (cluster `open_setters`). No lever. Nothing here needs a log. (`[5C10]` = wanted heater duty, item 319.)

---

## 309. Idle speed control works on manifold pressure; its main table is "Idle Speed Stability B" — **ANSWERS plan row 114; COMPLETES items 120 and 130 for the feedback half; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/idle_pressure_regulator_trace.txt`. Emulation: `scripts/trace/emu_idle_pressure_regulator.py` (8 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **How it works:** every 8 ms the regulator adds a table value to the measured manifold pressure (`0x051D70`, result `[89B8]`), then turns the pressure difference into air (`0x051E34`).
* **The table** is "Idle Speed Stability B" (`0xD8084`), in mmHg, by speed error and speed change. "A" (`0xD7EE8`) is never read: `[65C5]` is always 1. Both are stock in the tune.
* **Catch against stalling:** 300 rpm over target and falling fast it already adds 35 mmHg. Steady at 150 under target it adds 9.5.
* **A real lever** for an idle that hangs or dips, not yet tried. The definition's minimum of 0 is wrong for this table: about a third of its cells are negative, so an editor may clamp them.
* **"Steady at idle" clock** `[89E8]`: the allowed error shrinks from 400 to 40 rpm in about 4 s.

Named 5 functions and 7 cells (cluster `idle_pressure_regulator`). To judge a change, log f32 `0xFFFF89C8`, `0xFFFF6634`, `0xFFFF89B8` and `0xFFFF61FC` while coasting to a stop.

---

## 310. With a serious pedal-sensor fault the throttle plate goes to its spring position; the other idle and throttle leftovers do not move it — **ANSWERS plan row 115; COMPLETES items 130 and 228; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/throttle_idle_leftovers_trace.txt`. Emulation: `scripts/trace/emu_throttle_idle_leftovers.py` (9 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Pedal fault level 2 or 3** (`[972A]`, item 228): `0x056B02` gives the plate target `[8CF0]` and byte `[8CA5]` puts it in charge. Level 2 goes straight to the spring's rest position `[2150]`. Level 3 waits at the idle opening for about 0.5 s, then opens slowly (about 1.1 per second) to the same place.
* This closes the open point of the throttle servo item for `[8CA5]`; `[8CA2]` and `[8CA3]` were item 255.
* **The others** allow tests (`0x056502`), time the key-off run-down (`0x055E5E`, `0x056762`), check kept idle values, or set start-up values. None moves the plate while driving.

Named 15 functions and 7 cells (cluster `throttle_idle_leftovers`). No lever. Nothing here needs a log.

---

## 311. The chain `0x057A9A`..`0x05ED62` is the receiving half of the old serial scan-tool line — **ANSWERS plan row 116; COMPLETES item 283; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/serial_line_framing_trace.txt`. Emulation: `scripts/trace/emu_serial_line_framing.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* `0x05EC76` takes one byte, `0x05ED62` collects the message and passes it on only with the right sum, ECU address (0x10) and tester address `[904E]`.
* A receive error or a gap of more than 11 calls of `0x05EBE4` clears it. The next good message works again.
* `0x057A9A` sends service 0x27 (request for more access) to its own handler. That handler (`0x057C1A`, `0x057D86`, `0x057DDA`..`0x057FA0`) is the lock on reprogramming and is left unread on purpose.
* Nothing here touches engine control. The plan row's guess "start-up and key-off code" was wrong.

Named 6 functions and 3 cells (cluster `serial_line_framing`). No lever. Nothing here needs a log.

---

## 312. P2195 and P2196 compare the front oxygen sensor with the rear one in steady closed-loop cruise — **ANSWERS plan row 117; CORRECTS the EVAP labels at `0x06665E`, `0x066D20`, `0x066DEC`, `0x066EBC`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/front_sensor_stuck_test_trace.txt`. Emulation: `scripts/trace/emu_front_sensor_stuck_test.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **When it runs:** closed loop with rear trim, 70 °C, 20 km/h, 6 g/s, steady load, 60 s after start, no recent cut, rear sensor near its target or rear trim at its limit.
* **P2195:** smoothed front lambda `[6540]` under 0.85 for 10 s while the rear is under 0.7 V. **P2196:** over 1.15 for 10 s while the rear is over 0.2 V. About 14 s in all.
* **Name against ROM:** the definitions call P2195 "stuck lean", but the ROM sets it on a rich reading (under 0.85).
* **The tune:** open-loop tables, boost and full throttle cannot set these.
* The other functions count drives for the scan tool and keep those counts.

Named 26 functions and 6 cells (cluster `front_sensor_stuck_test`). Nothing here needs a log unless a code appears.

---

## 313. MAF "too high" (P0103) needs 4.952 V for 0.58 s; the car's logs top out at 4.38 V — **ANSWERS plan row 118; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/kept_test_counters_trace.txt`. Emulation: `scripts/trace/emu_kept_test_counters.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **MAF volts:** `0x06BAE2` P0103 at 4.952 V or more, `0x06BB52` P0102 under 0.220 V, nine passes of 64 ms. A stored MAF code switches load to the pressure sensor (item 300). The tune's curve ends at 4.96 V = 440.6 g/s; the highest value in 172 saved logs is 4.38 V, so there is room.
* **Front heater line:** P0031 after 1.0 s, P0032 after 2.0 s.
* **Pedal signals:** out of range at 4.783 V or more or under 0.301 V; kept flags `[249C]`, `[249E]`, `[24A0]`, `[24A2]` after 32 or 104 ms, cleared at key-on only after a completed key-off.
* **Others:** P2257, P2258, P04DB, P0560.

Named 48 functions and 6 cells (cluster `kept_test_counters`). No log needed now.

---

## 314. The kept values `[24A8]`..`[24E2]` are stored air-pump test results; P04AC / P04AD and P0458 / P0459 are plain wiring checks — **ANSWERS plan row 119; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/air_pump_kept_results_trace.txt`. Emulation: `scripts/trace/emu_air_pump_kept_results.py` (6 checks, all PASS). Same code in stock, 20.19c and 20.19e.

* **Kept values:** nine pairs with a second copy, checked at key-on. They do not steer the engine. Written by the P1410 and P2444 tests and shown to a scan tool: item 395.
* **`0x06E486` / `0x06E50E`:** P04AC and P04AD, 21 passes of 128 ms (2.7 s), from 1 s after cranking. One output line against the driver chip's status `[97F2]`.
* **`0x06E5CC`:** P0458 (valve under 75 % open) and P0459 (25 % or more), 20 passes. Both are switched off in 20.19c/e, on in stock.
* **CORRECTS the times in items 288 and 313:** P2257 and P2258 are also in the 128 ms branch, so their 21 passes are 2.7 s, not 0.17 s.
* **Cam rest angles `[24E8]`..`[24F0]`:** damaged pairs go back to "not learned".

Named 22 functions and 2 cells (cluster `air_pump_kept_results`). No tune effect, no log needed.

---

## 315. P0335 needs 3 s of cranking without a crank pulse; P0336 counts 30 pulses per revolution and only below 3000 rpm — **ANSWERS plan row 120; RETIRES the "MAF diag" labels at `0x06F0B8`..`0x06F29E`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/crank_and_valve_line_tests_trace.txt`. Emulation: `scripts/trace/emu_crank_and_valve_line_tests.py` (9 checks, all PASS). Same code in stock, 20.19c and 20.19e.

* **P0335 (`0x06EFE4`):** starter asked for, 8 V or more, no pulse for 3 s. A flat battery does not store it.
* **P0336 (`0x007D26`, `0x06F0B8`):** `[41D0]` = 1 for exactly 30 pulses in a revolution, 2 otherwise; wrong revolutions in a row store the code; one good one starts again. Not judged at 3000 rpm or more, so a crank signal that breaks up only at high rpm leaves no P0336.
* **P0413, P0414, P0416, P0417, P0451:** off in 20.19c/e, on in stock.
* **`0x0281DC`:** 0 in normal driving, 1 or 2 while a scan tool runs a test.
* No tune table can trip any of these.

Named 30 functions and 8 cells (cluster `crank_and_valve_line_tests`). No log needed.

---

## 316. No scan-tool test byte is set in normal driving; test mode ends about 3.6 s after the last unlock, but the fixed-timing byte `[8F16]` stays until key-off — **ANSWERS plan row 121; ADDS timing to item 134; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/scan_tool_forced_outputs_trace.txt`. Emulation: `scripts/trace/emu_scan_tool_forced_outputs.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* `0x05E994` runs every 512 ms. One unlock gives 7 passes of test mode; without it `[8F08]`, `[8F09]`, `[8F14]`, `[8F22]`, `[8F23]` are wiped.
* `[8F15]`, `[8F16]` and `[8F1D]`..`[8F21]` are not wiped. `[8F16]` (setting `0x2B5`, fixed timing) stays until key-off: never leave it set and drive.
* The setters are reached only from the scan-tool write tables. Reading with a logger changes none of them.
* `[8F17]`: status bits for the tool.

Listed 51 functions (cluster `scan_tool_forced_outputs`). No lever, no log needed.

---

## 317. The Cruise maps have one more gate: intake-valve moves per kilometre `[90A0]` must stay under 6.25 cycles — **CORRECTS item 151 ("no writer of `[90A0]`", "`[90C3]` is always 1"); ANSWERS plan row 122; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/starter_key_on_leftovers_trace.txt`. Emulation: `scripts/trace/emu_starter_key_on_leftovers.py` (8 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x060608` (64 ms)** writes `[90A0]` = ((moves `[36C8]` + 2) / 2) / max(km `[36D0]`, 100). Both are kept from drive to drive and start again at 0 when the memory is lost.
* **Effect:** at 6.25 or more, byte `[90C3]` = 0 and no new entry into the Cruise maps is allowed. That needs 1248 valve moves in the first 100 km, or 12.5 per km later. Ordinary driving is far below it, so item 151's timing stands.
* **Starter:** after a power dip while cranking the ECU goes on cranking by itself, at most 3 times. It lets go after 2.0 s without a crank or cam pulse.

Named 16 functions and 8 cells (cluster `starter_key_on_leftovers`). Optional log: f32 `0xFFFF90A0`. Not established: switches `[65D6]`, `[65D1]` on the car.

---

## 318. The engine-off time `[8EAC]` is counted by the wake-timer chip in minutes and reads 0 after a dead battery — **ANSWERS plan row 123; ADDS to item 306; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/engine_off_time_trace.txt`. Emulation: `scripts/trace/emu_engine_off_time.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **How:** chip count × 60 s = `[8EB0]`; plus earlier wake-ups = `[8EBC]`; `0x05C9B4` copies it to `[8EAC]` once at key-on.
* **0 seconds** when the last key-off was not finished, when any of seven timer fault bytes is set, and after the memory was lost.
* **Used by** the vapour-line sum (720 s) and fault tests. The cold-start permission compares it with 0, so it makes no difference there. No fuel, timing, boost or throttle reader was found.
* `[36B4]`: "ignition was on", cleared 0.19 s after switching off.

Named 24 functions and 5 cells (cluster `engine_off_time`). Nothing here needs a log. `0x05CD7C`, `0x05CDC6` belong to the access lock and were left unread on purpose.

---

## 319. The last small functions of `0x047000` to `0x06FFFF`; `[5C10]` is the wanted front-sensor heater duty — **ANSWERS plan row 124; CLOSES `[5C10]` of item 308 and the writer of `[24A8]` of item 314; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/last_leftovers_047000_trace.txt`. Emulation: `scripts/trace/emu_last_leftovers_047000.py` (8 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`[5C10]`** = wanted heater duty of the front oxygen sensor, **`[5C14]`** = smoothed. Both are written by `0x012B16` through the address table `0x063608`; a search for the address cannot see that.
* **`[24A8]`** is written by `0x06D8A2` (defaults) and `0x06D712` (restore).
* **`[85D0]`** (`0x04FC54`): the torque request turned back into a pedal opening. Only message 0x601 uses it.
* **`[3474]`** = 1 after four throttle self-tests have passed.

Named 33 functions and 5 cells (cluster `last_leftovers_047000`). No lever, no log needed. Left: the fuel-pump control `0x04B970`..`0x04BD92`, added to the plan as row 129.

---

## 320. The cam signals pick the engine turn by counting; one lost or extra pulse puts the position a full turn out for half a turn — **ANSWERS plan row 125; closes the open point of item 303; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/cam_signal_input_trace.txt`. Emulation: `scripts/trace/emu_cam_signal_input.py` (10 checks on a modelled wheel, all PASS). Same in stock, 20.19c and 20.19e.

* **Rule (`0x007950`):** twice per crank turn the ECU counts how many of the two cam signals pulsed. Slot 0: both = first turn, one = second. Slot 18: the other way round. None = keep going.
* **Start:** position known after 70 to 240 degrees of cranking in the model. Without cam pulses it is never found until the cam-sensor fault is stored; then the turn is guessed and the coils fire in pairs.
* **Running with a bad pulse:** the count is believed at once. One lost pulse of a pair, or one extra from the other cam, puts the 24-step counter 12 steps out for 180 crank degrees; it then corrects itself. Losing all pulses does nothing.
* `0x007C24` (tooth ratios) never runs: option byte `0x0C00AA` is 0, it needs 90.

Named 15 functions and 7 cells (cluster `cam_signal_input`). No lever, no log needed for the tune. The pulse pattern is inferred from the code; where the real pulses lie is not known from the ROM.

---

## 321. "Clear codes" is refused with a throttle or self-test fault while the engine runs; the first two self-test faults stay in the memory chip — **ANSWERS plan row 126; CLOSES note N5 (`[977C]`) of `flags_415C_36BE_trace.txt` and what `0x02C116` writes; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/throttle_safety_report_trace.txt`. Emulation: `scripts/trace/emu_throttle_safety_report.py` (8 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x0707A8`** (every 8 ms) reports 22 codes from the kept fault bytes: P0122, P0123, P0222, P0223, P1160, P2101, P2102, P2103, P2109, P2119, P2122, P2123, P2127, P2128, P2135, P2138, P0604, P0605, P0606 and P060A, P060B, P062F. It cuts nothing itself.
* **`[977C]`** = 1 while one of them is present. Then "clear codes" is refused while the engine runs (answer 0x22). Ignition on, engine off: it works.
* **Word 127 of the memory chip** keeps the first two different self-test faults (P0604 to P062F). They are never replaced, and neither "clear codes" nor a flat battery removes them. Read bytes `0xFFFF6C4C` and `0xFFFF6C4D`; 0x80 or more is a stored number, but what a new chip holds is not known.

Named 8 functions and 4 cells (cluster `throttle_safety_report`). No lever, no log needed.

---

## 322. Misfire codes: about 5 % to 25 % of firings over 200 turns, or 17 misfires in 1000 turns — **ANSWERS plan row 127; ADDS to items 131, 136 and 143; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/misfire_counting_trace.txt`. Emulation: `scripts/trace/emu_misfire_counting.py` (10 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **200 turns (400 firings):** the limit is the lowest value of table `0x0ABC1C` (load × rpm) met in the window: 100 of 400 at light load and low rpm, 20 to 23 at load 1.0 and more from 3500 rpm.
* **One failed window sets the code** if a misfire was counted above 1000 mmHg or above 3600 rpm. Otherwise it takes three.
* **1000 turns (2000 firings):** 17 misfires (0.85 %).
* **Both limits rise with rough running:** the misfires must be at least as many as the passes that were rough but no misfire.
* **Cylinder:** more than 90 % of the misfires on one cylinder gives P0301 to P0304, otherwise P0300.
* After a stumbling start the first 200-turn window is thrown away once, unless it holds 90 or more misfires.
* To watch it live: bytes `0xFFFF9FD1` to `0xFFFF9FD4` are the misfires of cylinders 1 to 4 in the present 200 turns.

Named 12 functions and 10 cells (cluster `misfire_counting`). No lever. Not run: the paths where a misfire code is already stored; not traced: what the snapshot bytes `[AF71]`..`[AFB5]` hold.

---

## 323. Misfires are not counted during any fuel cut, and the monitor learns each cylinder's own crank pattern — **ANSWERS plan row 128; EXTENDS items 131, 294 and 322; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/misfire_learning_trace.txt`. Emulation: `scripts/trace/emu_misfire_learning.py` (9 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Cuts do not look like misfires.** Any fuel cut stops the counting, and it stays off for about 1 s or 255 firings after it, whichever comes first.
* Counting runs from 550 to 6700 rpm, above a least manifold pressure (about 190 mmHg at 3000 rpm, 380 at 6500) that is worked out from the real timing, so retard is allowed for.
* Not counted either: fuel below 9.6 l, battery below 8.0 V, fast load, throttle or rpm changes, tank leak test, cold start below −6.67 °C until 21.11 °C.
* **Cams and injectors:** 78 cells (rpm × load) per cylinder learn the normal crank speed difference; 30 samples per cell and run, then 1/8 steps. A steady change is learned away (inferred).
* A run with one misfire or one rough pass is thrown away, so a real misfire is not learned as normal.
* After "clear codes" the tables start again (item 294); until then the check is less exact (inferred).

Named 14 functions and 10 cells (cluster `misfire_learning`). No lever. Not read in detail: `0x07A324`, `0x07B2D2`, `0x07C280`, `0x07BF3C`.

---

## 324. The fuel pump is at 100 % from about 7.6 psi of boost at any flow; its flow estimate has its own injector size — **ANSWERS plan row 129; ADDS to docs/injector-rescale.md; CORRECTS fuel_pump_analysis.txt; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/fuel_pump_control_trace.txt`. Emulation: `scripts/trace/emu_fuel_pump.py` (10 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **100 % for 30 s after the start**, and whenever the battery is at 8.0 V or less.
* **Then by fuel flow and manifold pressure.** 100 % starts at 24 l/h at 300 mmHg below atmosphere, 14 l/h at atmosphere, and at any flow from about 394 mmHg (7.6 psi) of boost. 33 % is only idle and light cruise.
* **The tune never leaves the pump on a low step under boost.** The definition name "High (Running)" for 66.7 % is the middle step.
* **For the injector swap:** the flow estimate uses its own constant, f32 `0x0D6028` = 9.42 cc/s (565 cc/min), which no definition and no list named. Left alone with 1000 cc/min injectors, the steps come at 1.8 times the real flow below 7.6 psi; above it nothing changes. Whether that matters, the ROM cannot say.
* Off at key-off or after 1 s without crank pulses. The pump unit's fault line (byte `[65D2]`, the pin P0230 checks; inferred) makes the ECU stop the pump for 48 ms, up to five times.
* The hot-idle-with-A/C rule needs a start coolant of 200 °C: dead.

Named 8 functions and 9 cells (cluster `fuel_pump_control`). To watch it: f32 `0xFFFF8354` (duty) and f32 `0xFFFF8360` (l/h). What else uses the count of step-ups `[3164]`: item 395.

---

## 325. The ECU can stop a coil or an injector on purpose to test its misfire monitor, but the settings are 0 — **ANSWERS plan row 130; CLOSES a point left open in item 323; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/cylinder_test_output_trace.txt`. Emulation: `scripts/trace/emu_cylinder_test_output.py` (5 checks, all PASS). Same in stock, 20.19c and 20.19e.

* `0x07BF3C` can stop one cylinder's coil for one firing in every N; `0x07C280` can stop one injector or a pair.
* The cylinder settings `0x0C4772`..`0x0C4775` are 0 in every bin, so neither ever does anything: it cannot be the cause of a dropped cylinder on the road.
* No other writer of the RAM bytes `[A157]`..`[A15A]` was found (lower bound). A tool that writes them would switch the test on: leave them alone.
* The old "egr_..." labels on this code were wrong.

Named 4 functions and 7 cells (cluster `cylinder_test_output`). No lever. Nothing here needs a log.

---

## 326. Idle speed codes: 100 rpm low or 200 rpm high for about 35 s, and only when the ECU has run out of air control — **ANSWERS plan row 131; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/idle_speed_codes_trace.txt`. Emulation: `scripts/trace/emu_idle_speed_codes.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **P0506:** more than 100 rpm under target (`0x0C5424`) for about 35 s with the idle feedback air held at its cap (`[89ED]` = 1).
* **P0507:** more than 200 rpm over target (`0x0C5428`) for about 35 s with the feedback air at its lower limit (`[89EB]` = 1); over 700 rpm high it needs no limit flag.
* Both compare with the target `[895C]`, so a higher idle target alone cannot set a code. Idle air tables that are too high or too low can.
* Judged only warm (70 °C), standing, idle feedback on, lambda 0.9-1.1, and with steady manifold pressure (no 30 mmHg swing in about 5 s). A hunting idle is never judged.
* Not settled: how often the car reaches the two limits. Bytes `0xFFFF89EB` and `0xFFFF89ED` in a warm idle log would show it; only useful if idle misbehaves.

Named 12 functions and 11 cells (cluster `idle_speed_codes`). No lever.

---

## 327. Knock sensor codes are a plain wiring check; coil codes need about 2.6 s of bad driver status — **ANSWERS plan row 132; CORRECTS the name of `[4311]` in `adc_pipeline_trace.txt`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/knock_coil_codes_trace.txt`. Emulation: `scripts/trace/emu_knock_coil_codes.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **P0328 / P0327:** the resting voltage of the knock sensor line over 4.71 V / under 0.24 V for 1 s without a break (5 V scale assumed). One good sample restarts the count, so knock or engine noise cannot set them; a wiring fault can. Either costs 5° of timing (item 300).
* **P0351-P0354:** ten bad driver-chip judgings in a row, about 2.6 s, for that cylinder. Not judged under 500 rpm, in the first second, with dwell under 2.0 ms, or while a coil is stopped on purpose, so a spark cut cannot set one.
* The coil test sees wiring and driver faults, not a weak spark. A weak coil shows as misfires (item 322).
* `[4311]` was called "MAP/Pressure Threshold"; it is the knock sensor line check.

Named 9 functions and 8 cells (cluster `knock_coil_codes`). No lever. Nothing here needs a log.

---

## 328. Lean / rich codes: about 50 s outside the limit, 42 minutes with a low tank; the rpm, load and coolant of the first fail are kept — **ANSWERS plan row 133; completes the P0171 / P0172 part of `afl_other_readers_trace.txt`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/lean_rich_codes_trace.txt`. Emulation: `scripts/trace/emu_lean_rich_codes.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **How long:** total correction outside about ±27 to 40 % for five steps of 10 s. Steps add up; 10 s of good running in a row clears them. Under 9.6 litres of fuel it takes 255 steps (42 min).
* **When:** while A/F learning is allowed, or in closed loop at 70 °C or warmer with steady load above about 0.22-0.25. Never in open loop, so full-throttle fuelling cannot set either code.
* **Kept over key-off:** rpm, load % and coolant of the first fail (f32 `0xFFFF2544`, `0xFFFF254C`, `0xFFFF2554`). A stored code heals only by good running in similar conditions: rpm within 375, load within 20 %, coolant on the same side of 71 °C.

Named 13 functions and 10 cells (cluster `lean_rich_codes`). No lever. Nothing here needs a log.

---

## 329. Rear oxygen sensor response codes: the ECU only waits for a 5-second overrun fuel cut; it does not change the fuel for the test — **ANSWERS plan row 134; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/rear_sensor_response_trace.txt`. Emulation: `scripts/trace/emu_rear_sensor_response.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e; all four codes are on.

* **Passive.** Everything these tests write is in their own memory; no fuel code reads it. The rich-to-lean step is the driver lifting off.
* **P013A:** rear sensor takes over 0.83 s from 0.5 to 0.2 V. **P013E:** still over 0.5 V after a 5 s cut. **P013B:** over 4.0 s from 0.3 to 0.5 V once the fuel is back. **P013F:** under 0.3 V for 2 minutes after the cut.
* **Needs:** a lean cut of 5 s begun over 1600 rpm, coolant over 70 °C, a temperature estimate `0xFFFFA484` over 450, rear heater on for 3 minutes, and a rear voltage of at least 0.55 V before the cut. Without that rich start there is no P013A result at all.
* `0xFFFFA484` is an exhaust or catalyst temperature estimate (inferred from what feeds it).

Named 101 functions and 20 cells (cluster `rear_sensor_response`), including the P0137 and P0140 steps, which are switched off. No lever. Nothing here needs a log.

---

## 330. Neutral and starter switch codes: three trips without a change set the neutral code; a wrong neutral signal touches the overrun cut, not the launch limiter — **ANSWERS plan row 136; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/switch_codes_trace.txt`. Emulation: `scripts/trace/emu_switch_codes.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **P0851 / P0852:** three trips from idle at a standstill to 64 km/h or more at 1600 to 2550 rpm with no change of the neutral switch. Stuck at neutral = P0851, stuck in gear = P0852.
* **Launch and rev limiter:** the neutral signal makes no difference on a manual (264 cases). The idle speed target is the same too.
* **Overrun fuel cut:** in neutral all steps use one fixed delay, 13 passes (`0x0CBC9E`), not the tuned delay tables. A switch stuck at neutral would switch those tables off.
* **P0616:** cranked for 0.83 s at a standstill and the start signal never seen. **P0617:** start signal still on after 30 s of running.
* **P081A and P0512** cannot be set on this ROM, because equipment bit `[69A9]` is 0.

Named 23 functions and 8 cells (cluster `switch_codes`). No lever. Optional parked check: byte `0xFFFF65C0`, 1 in neutral and 0 in gear.

---

## 331. The misfire detector: 12 to 60 rpm slower than the neighbours counts, "rough" is 80 to 100 % of that — **ANSWERS plan row 137; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/misfire_detection_trace.txt`. Emulation: `scripts/trace/emu_misfire_detection.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Three tests per firing:** against the previous cylinder (`0x078446`), against the neighbours (`0x078692`, the main one), against one crank turn earlier (`0x078800`). Each needs the next windows to look normal again (`0x0789C0`, `0x078AC2`, `0x078DEC`).
* **Smallest dip counted** (one invented sudden dip, neutral learned values): 25 rpm at idle, 12.5 to 17.5 rpm at light load between 1500 and 3000 rpm, 60 rpm at 3000 rpm and load 1.5, 50 rpm at 4000 rpm and load 2.0, 35 rpm at 6500 rpm.
* **Rough pass:** a dip between 80 and 100 % of the limit (`0x0782B4`, counter byte `0xFFFF9FC9`).
* **Smooth speed changes** up to 15 rpm per window are not counted, and a cylinder failing every cycle is counted on one counter only.
* **Inferred:** the unit is rpm (from `[4330]`, item 143). Counting was forced on in the test. How close this engine runs to the limits needs a log: bytes `0xFFFF9FC9` (rough) and `0xFFFF9FD1`..`0xFFFF9FD4` (misfires).

Named 13 functions and 7 cells (cluster `misfire_detection`). No lever.

---

## 332. Cruise control asks for power: 3 km/h too slow for 8 s means the full 350 torque request; the gear hardly matters — **ANSWERS plan row 138; COMPLETES item 132; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/cruise_gain_trace.txt`. Emulation: `scripts/trace/emu_cruise_gain.py` (9 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **The sum is in metric horsepower** (inferred from 716.2 and 9.8), then turned into torque with rpm and used as a floor under requested torque, up to 350.
* **How hard, at 100 km/h and 2600 rpm:** held 1 km/h slow it asks for 22 after half a second and 68 after 8 s. Held 3 km/h slow: 224 after 3 s and the ceiling before 8 s. On a long hill cruise control can therefore ask for as much as a floored pedal.
* **Gear:** the two factors per gear (`0x0C267C`, `0x0C26AC`) are 1.0 in all gears. Only the road-load table `0x0AAD08` differs by gear, about 3 PS. The gearbox swap does not upset it through these.
* **Speed used:** the wheel speed message `[5FA0]`, not the logged `[65FC]`.
* **Dead:** the old pedal-percent output `0x019F12` (mode byte `0x0C21AE` = 2).
* **Limits:** speed was held fixed in the test. A drive log of byte `0xFFFF6155` and float `0xFFFF60AC` shows how often it happens on the road.

Named 5 functions and 4 cells (cluster `cruise_gain`). No lever proposed.

---

## 333. Cruise buttons: a tap is 1 mph, a hold takes the speed at release, and a blinking CRUISE lamp means the ECU refused the main switch — **ANSWERS plan row 139; COMPLETES items 132 and 287; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/cruise_set_speed_trace.txt`. Emulation: `scripts/trace/emu_cruise_set_speed.py` (9 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Set** works from 37 to 144 km/h. **Tap** (under 0.3 s): 1.6 km/h, only within 6.8 km/h of the set speed.
* **Hold:** the set speed becomes the car's speed at release.
* **Resume** starts about 11 km/h above the present speed and climbs 2.3 km/h per second, so it does not ask for everything at once.
* **Lamp:** the CRUISE lamp blinks once every 2 s while the main switch is refused. Then read byte `0xFFFF20DA` for the reason (item 287).
* **Limits:** km/h and the button names are inferred; the speed was scripted.

Named 13 functions and 7 cells (cluster `cruise_set_speed`). No lever.

---

## 334. The "coil and injector output" functions at `0x00D140`-`0x00DC58` measure the cam angles; the correction for sensor delay stops at 6000 rpm — **ANSWERS plan row 140; CLOSES note N3 of `avcs_target_trace.txt`; CORRECTS old labels such as `injection_atu_commit_A`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/cam_angle_trace.txt`. Emulation: `scripts/trace/emu_cam_angle.py` (9 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Cam angle (`0x00D940`):** time since the cam edge divided by the time of the last half turn, times 180. Each intake cam is measured once per crank turn.
* **Sensor delay:** a table adds 0.0006 degree per rpm (100 microseconds). It ends at 6000 rpm, so at 7000 rpm the reading is about 0.6 degree low if the delay is constant.
* **Pulse check:** 3 pulses per two crank turns are expected; other counts lead to the cam sensor codes.
* **Also here:** the rev counter output start and stop (`0x00D268`) and the tumble valve position reading (`0x00D4FC`).
* **Limits:** timer hardware not modelled; whether cams 2 and 3 have sensors on this car is not in the ROM.

Named 18 functions and 7 cells (cluster `cam_angle`). No lever.

---

## 335. The misfire monitor's window values are rpm, averaged over 270 crank degrees — **ANSWERS plan row 141; CLOSES the unit question of items 143 and 331; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/crank_window_trace.txt`. Emulation: `scripts/trace/emu_crank_window.py` (8 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Unit:** `[4330]` reads 3000.0 at a steady 3000 rpm. The log that item 143 asked for is not needed.
* **Span:** each value covers 270 degrees and there are four per two turns, so they overlap. A drop lasting one half turn shows at two thirds of its size. The limits of item 331 apply to these averaged values.
* **Lost tooth:** if the tooth at a window start is missed, one window reads far too low (818 instead of 3000 rpm), because the old start time is used again. Whether the crank decoder stops that first was not run.
* **Second set** of windows: only above 8000 rpm, so never used.
* **Limits:** invented speed traces.

Named 15 functions and 5 cells (cluster `crank_window`). No lever.

---

## 336. The "injection state machine" at `0x009154` is the anti-theft line; the injector timing beside it holds the end of the pulse and moves the start — **ANSWERS plan row 142; CLOSES the four unread drivers of `fns_03D856_02EB02_trace.txt` and the "not covered" list of item 115 except mode 0; CORRECTS several `maf_*` and `injection_*` labels; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/injector_place_trace.txt`. Emulation: `scripts/trace/emu_injector_place.py` (10 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x009154`, `0x00938E`, `0x00910A`, `0x009326`:** a slow serial line used only by the anti-theft code. Named only; left unread on purpose.
* **Injector pulses end at a fixed crank angle.** A longer pulse starts earlier. If it is too late to start on time, the pulse begins at once and ends late.
* **Changes in flight:** an open injector gets the new total length straight away. A fuel cut cancels waiting pulses, but an open injector finishes.
* **For the injector swap:** shorter pulses start later and end at the same angle. No number in this code has to change.
* **Limits:** the timer hardware is modelled simply.

Read and named 20 functions and 2 cells, and named 4 more unread (cluster `injector_place`). No lever.

---

## 337. The 8 ms sensor pass reads the throttle and ends with the tip-in override; a plate correction in it is switched off by a 200 °C coolant limit — **ANSWERS plan row 143; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/sensor_pass_trace.txt`. Emulation: `scripts/trace/emu_sensor_pass.py` (8 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x01D31C`:** 22 calls in a fixed order. The last, `0x01DAAE`, is the only one that writes `[6254]`. Items 120 and 129 are unchanged.
* **Never runs:** `0x01D540` would correct the closed plate position (`[20EC]`), but only with coolant at 200 °C or more. The sensor table ends at 120 °C.
* **Throttle reading:** a finer reading is used near closed, a coarse one further open; both are matched just after key-on.
* **Equipment bytes** `0x0C3037`..`39` (03 02 02) set one flag that no code was found to read. Their meaning is not known. **Corrected:** the first byte is read, by the anti-theft area; the other two do nothing (item 550).

Named 19 functions and 5 cells (cluster `sensor_pass`). No lever.

---

## 338. The plate's rest position taken at key-off corrects the closed position at the next start; a battery disconnect resets both — **ANSWERS plan row 144; EXTENDS item 246; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/kept_positions_trace.txt`. Emulation: `scripts/trace/emu_kept_positions.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Key-off:** 3.6 s after key-off the spring rest position of the plate goes into kept `[2158]`. Skipped with the key back on, a throttle fault, a failed spring test or an odd reading.
* **Next start:** the closed position is moved by (rest at key-on − rest at key-off), at most 0.5 units.
* **Battery disconnect:** closed position 10.384 and "not learned", rest 22; the closed stop is learned again as item 246 describes.
* **Coolant:** `[217C]` is the first reading of this wake-up; `[2184]`, `[218C]` are the value when the engine stopped (−40 after a disconnect).
* **Only the car can tell:** how far the rest position really moves. Parked read of f32 `0xFFFF2150`, `0xFFFF2158`, `0xFFFF625C`.

Named 28 functions and 11 cells (cluster `kept_positions`). No lever.

---

## 339. Fuel use sent to the other units is worked out with its own injector size, 541.5 cc/min at `0x0C14D0`; the injector swap list did not have it — **ANSWERS plan row 145; EXTENDS item 146; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/dash_messages_trace.txt`. Emulation: `scripts/trace/emu_dash_messages.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Fuel use (frame 0x600):** injector open time × f32 `0x0C14D0` (9.025 cc/s) × 2 per turn. It does not follow "Injector Flow Scaling". Left alone with 1000 cc/min injectors it reads about 0.55 of the real use. Only the reported number is wrong; fuelling does not read it. That the dash uses it for fuel economy is inferred.
* **Engine speed:** sent as is, to 1 rpm.
* **Coolant:** `[6350]` in whole degrees, 255 on a sensor fault. After the engine has been at 70 °C, it reads 70 whenever the sensor reads lower (item 201).
* **Switched off:** a complete shift-up hint (gear limit `0x0C1495` = 0; nothing sends it).
* **Stored codes:** up to four go round in frame 0x411.
* `docs/injector-rescale.md` §6 has the new constant.

Named 31 functions and 6 cells (cluster `dash_messages`). **Lever for the swap:** f32 `0x0C14D0`.

---

## 340. Battery voltage and air pressure are used unsmoothed, intake air lags about 1.2 s, and the pedal ignores a bad reading for two passes — **ANSWERS plan row 146; EXTENDS item 200; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/sensor_filters_trace.txt`. Emulation: `scripts/trace/emu_sensor_filters.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **No smoothing at the first step:** battery `[4130]`, air pressure `[4108]` (4 ms), manifold pressure (item 200).
* **Intake air:** quarter-step lag every 128 ms. 90 % of a sensor step is in `[6364]` after 1.15 s. Coolant uses the same lag. The sensor's own delay comes on top and is not in the ROM.
* **Pedal:** `0x005840`, called an "injection interpolation" before, is the spike filter of the two pedal sensors. A reading outside 0.301 to 4.783 V is ignored twice and taken the third time (8 ms passes).
* **Intake air fault window:** below 0.395 V or from 4.712 V. With a stored fault the maps read 20 °C.
* **`0x007FDC`, `0x00804C`, `0x0080C6`** are the fuel pump output, not a "maf correction".
* **Unused:** inputs behind `[4110]` and `[41E0]` are read and smoothed, but no direct reader was found.

Named 20 functions and 7 cells (cluster `sensor_filters`). No lever.

---

## 341. After "clear codes" the first misfire test counts nothing until the crank pattern is learned again at that speed and load — **ANSWERS plan row 147; EXTENDS items 323 and 331; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/misfire_learned_cells_trace.txt`. Emulation: `scripts/trace/emu_misfire_learned_cells.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **First test off without learning:** the cylinder-against-previous test (`0x078446`) needs the learned cell for the present speed and load and its neighbour towards the present rpm. No sign that the other two tests need it (reader search only).
* **Learning needs steady speed:** samples count only within 100 rpm of 700, 1000, 1500 ... 6500 rpm, and not for 16 passes after a fuel cut or 8 after the purge valve moves.
* **Low speed:** one learned value at 700, 1000 and 1500 rpm serves the lowest three load rows.
* **Lean mixture** (front lambda above 1.25) neither counts nor hides a misfire; it spoils a learning run.
* **Practical (inferred):** after clearing codes, a quiet misfire monitor means less until the car has cruised steadily for a while.

Named 5 functions and 9 cells (cluster `misfire_learned_cells`). No lever.

---

## 342. A stored misfire code only counts a drive as good if the same speed and load came back without misfires — **ANSWERS plan row 148; EXTENDS item 322; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/misfire_clearing_trace.txt`. Emulation: `scripts/trace/emu_misfire_clearing.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Kept with the code:** engine speed (`0xFFFF259C`), load % (`0xFFFF25A4`) and coolant (`0xFFFF25AC`) at the misfire; for the 1000-turn code `0xFFFF25B4`, `0xFFFF25BC`, `0xFFFF25C4`. Worth reading before clearing a misfire code: it says where it happened.
* **One catch:** a misfire at 1000 to 2000 rpm, light load, warm engine is preferred, so the kept point is not always the first or the worst.
* **Similar conditions:** within 375 rpm and 20 % load, coolant on the same side of 71 °C.
* **Pass:** 400 firings there with fewer than 20 misfires (1000-turn code: 2000 firings, fewer than 17; read, not run).
* **Stored code:** needs 3 drives where both tests passed. Gentle driving after a high-load misfire does not count.
* **First-time code:** forgotten after a pass, or after 80 drives without a failure (the removal is read, not run).

Named 22 functions and 16 cells (cluster `misfire_clearing`). No lever.

---

## 343. The unknown check at `0x07D554` is the entry gate of P219A (one cylinder richer or leaner than the others): it only tests in steady warm closed-loop cruising — **ANSWERS plan row 149; COMPLETES item 136; CORRECTS three labels; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/cylinder_mixture_gate_trace.txt`. Emulation: `scripts/trace/emu_cylinder_mixture_gate.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Labels corrected:** `0x07D554`, `0x07D620` and `0x07E014` were named as oxygen sensor / catalyst code. They serve P219A.
* **When it tests:** 120 s after start, closed loop, no enrichment, no recent fuel cut, coolant above 70 °C, intake air below 70 °C, steady load and throttle, load above 0.22 to 0.25 g/rev, injector pulses above the minimum, and one second after any A/C, fan or steering switch change.
* **Meaning for the car:** it never runs in open loop or at full throttle, so a lean cylinder at high boost will not set this code.
* **Kept with the code:** rpm f32 `0xFFFF2E08`, load % f32 `0xFFFF2E10`, coolant f32 `0xFFFF2E18`.
* **No effect on the engine** in the functions read here.

Not traced: `[A56A]` (`0x08578C`) and `[ACE6]` (`0x094542`), written by the vapour and tank code.

Named 8 functions and 10 cells (cluster `cylinder_mixture_gate`). No lever.

---

## 344. Fuel level codes P0461-P0463, throttle motor codes P2102, P2103, P2109, P2119, and one byte that says "all tests finished" — **ANSWERS plan row 150; EXTENDS items 228 and 257; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/fuel_level_codes_trace.txt`. Emulation: `scripts/trace/emu_fuel_level_codes.py` (10 checks, all PASS). Same code in stock, 20.19c and 20.19e.

* **Fuel level:** P0463 at 7.21 V or more, P0462 under 0.173 V, P0461 when 165 kg of air (about 15 litres of petrol) moved the level by less than 2.6 litres.
* **Injector swap:** the P0461 test counts air, not injector time, so bigger injectors do not upset it.
* **Throttle motor:** P2119 when the motor works at 95 % or more for 2 s (5 s below 500 rpm); P2102 supply missing; P2103 supply stays on; P2109 learned closed position out of range.
* **Useful byte:** u8 `0xFFFFA374` = 0 means every enabled code has been tested since codes were cleared.
* **The tune has 34 codes switched off** that stock has on: catalyst P0420, rear sensor P0037, P0038, P0137, P0138, P0140, P0141, P2096, P2097, purge P0458, P0459, P0441, tank P0451-P0453, P0455, P0456, P2419, P2420, and the air pump codes P0410, P0411, P0413, P0414, P0416, P0417, P1410, P2431-P2433, P2440-P2444. Those tests may still run; nothing is reported.

Named 27 functions and 17 cells (cluster `fuel_level_codes`). No lever.

---

## 345. "CL Fueling Target Compensation B (Load)" is only used while the catalyst test P0420 runs, so in the tune it is never used — **ANSWERS plan row 151; CORRECTS item 70's reading of `[984D]`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/catalyst_test_trace.txt`. Emulation: `scripts/trace/emu_catalyst_test.py` (9 checks, all PASS). Code and test constants are the same in stock, 20.19c and 20.19e.

* **The table choice:** byte `0xFFFF984D` = 1 while the catalyst test is measuring. Only then does `0x033CC0` read Compensation B (`0x0D1740`); otherwise it reads Compensation A (`0x0D14D0`). It is not an automatic/manual flag; `0xAD8D4` and `0xAD90C` are the automatic gearbox twins.
* **In the tune:** P0420 is switched off in 20.19c and 20.19e, so the test never starts and **edits to table B do nothing; edit table A**. If P0420 is ever switched on again, B is used for some seconds of steady cruising per drive, so keep B equal to A in meaning.
* **When it runs (stock):** once per drive, warm, 60 km/h or more, 10-50 g/s, steady load, closed loop.
* **What it measures:** rear sensor movement against front sensor movement for 10 s, then the rear sensor's fall time in the next fuel cut. The number must stay at or under 7.94.
* **Changed exhaust:** a missing or weak catalyst makes the rear sensor follow the front one and raises the number; with the code off nothing is tested.

Both open points of this item (the writer of `[93E0]`, and "clear codes") are settled in item 356. Named 14 functions and 12 cells (cluster `catalyst_test`).

---

## 346. Coolant sensor check P0116 needs a 6-hour stop and can be fooled by a block heater; cam and throttle reading codes — **ANSWERS plan row 152; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/coolant_cam_supply_checks_trace.txt`. Emulation: `scripts/trace/emu_coolant_cam_supply_checks.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **P0116:** tested once at key-on after 6 h or more off (engine warm at the last key-off). Coolant more than 15 C above intake air and above 45 C = code. A block heater holding 50 C on a 0 C day sets it; 40 C does not.
* **P0340 / P0345:** no cam pulses for 3 s of cranking, or for 18 crank tests while running. **P0341 / P0346:** wrong pulse count, 4 more wrong than right.
* **P060B:** the two readings of the throttle sensor differ by about 10 % for 24 ms.

Named 16 functions and 12 cells (cluster `coolant_cam_supply_checks`). No lever.

---

## 347. P1400 stays on in the tune: unplugging the tank pressure valve sets it; a silent output chip is another cause of P0606 — **ANSWERS plan row 153; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/driver_chip_codes_trace.txt`. Emulation: `scripts/trace/emu_driver_chip_codes.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **P1400 / P1420:** one valve line (port `0xFFFFF74E` bit 15, moved by `0x02796C` in the tank leak test). A wrong line status for 2.7 s sets P1400 while off, P1420 while on. Both codes are on in 20.19c and 20.19e, while the other vapour codes are off. So if that valve is removed, its plug needs an equal load, or P1400 comes (inferred: an open line reads status 2 or 3).
* **P0606:** also set when one of the two output chips gives no status on any line for 2.7 s. P0606 switches the throttle motor off (item 301).
* **P0037 / P0038:** rear sensor heater line against its duty, 10 s and 2.6 s. Off in the tune.
* The plan row called `0x0825E8` a spring test; it is not.

Named 18 functions and 7 cells (cluster `driver_chip_codes`). No lever.

---

## 348. All 12 tumble valve (intake flap) codes are on in the tune: a flap delete must leave the motors and sensors plugged in — **ANSWERS plan row 154; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/intake_flap_codes_trace.txt`. Emulation: `scripts/trace/emu_intake_flap_codes.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Stuck closed** P2006 / P2007: under 64.3 after 4.6 s of opening, for 3 s. **Stuck open** P2004 / P2005: 64.3 or more after 3.2 s of closing, for 3 s.
* **Sensor line** P2016, P2017, P2021, P2022: out of range for 0.5 s. **Motor line** P2008, P2009, P2011, P2012.
* **Flap delete (inferred):** with only the plates removed every test still passes. With a motor or sensor unplugged a code comes. A stored one sets boost duty to 0 and feedback knock to −5.0° while a valve reads under 20 % (item 300).
* **P0068:** pressure sensor under 1.00 V (about 1.9 psi absolute) with throttle over 10, load over 1.36, under 2500 rpm; or 2.36 V (about 15.5 psi absolute) and more at a closed-throttle idle; 5 s.
* Row 154 named `0x0860B2` and `0x08611A`; they serve P2431. Row 159 lists `0x08DC80`..`0x08E1A4` for cam codes; they belong here.

Named 33 functions and 6 cells (cluster `intake_flap_codes`). No lever. Not established: the motor pins.

---

## 349. Most trouble codes light the lamp in the same drive; 40 codes and the misfire codes need two failing drives, and until then only show as pending — **ANSWERS plan row 155; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/code_storing_trace.txt`. Emulation: `scripts/trace/emu_code_storing.py` (9 checks, all PASS). Same record table in stock, 20.19c and 20.19e.

* **87 enabled codes** are stored with the lamp at the first failure.
* **40 enabled codes** (P0101, P0128, P0011, P0021, P0068, P0230, P0506, P0507, P2195, P2196 and others, listed in the trace) and P0300-P0304 need a failure in two drives. After the first one there is no lamp, only the kept "failed last drive" bit at `0xFFFF399E`.
* A good drive between starts over. A drive in which the test did not run does not.
* **For log reviews:** no lamp does not mean no fault. A scan tool's pending-code list shows these early; that link to the scan-tool service was not traced here.
* A code switched off in the enable table leaves nothing, not even a pending bit.

Named 14 functions and 1 cell (cluster `code_storing`). No lever.

---

## 350. After a repair the lamp goes off after 3 good drives and the code after 40 warm-ups; mixture codes only count drives in conditions like the failure — **ANSWERS plan row 156; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/code_healing_trace.txt`. Emulation: `scripts/trace/emu_code_healing.py` (11 checks, all PASS). The code record table is the same in stock, 20.19c and 20.19e.

* **Lamp:** off after 3 good drives. A good drive needs the tests of all stored codes to have run. If the test never runs, the lamp stays on.
* **Code:** erased after 40 warm-ups without a failure. A warm-up starts at 49 °C or colder and reaches 71 °C, so short trips never clear it.
* **P0171, P0172, P219A:** a good drive counts only when the test passed at an engine speed, load and temperature near those of the failure. 90 other good drives leave the lamp on. A single failure without lamp is forgotten after 1 similar or 80 other good drives.
* **P2610** needs one of its kept fault counts at 2, not only two failing drives.
* All ordinary codes share one counter: a second stored code that keeps failing holds the lamp for all.

Named 18 functions and 4 cells (cluster `code_healing`). No lever.

---

## 351. One snapshot of engine values is kept, taken when a code is stored; a mixture or misfire code replaces an ordinary one — **ANSWERS plan row 157; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/code_snapshots_trace.txt`. Emulation: `scripts/trace/emu_code_snapshots.py` (6 checks, all PASS, on 20.19c).

* **One snapshot for all codes**, at `0xFFFF3718`..`3774`; its code number is u16 `0xFFFF3758`. Read it with the scan tool's freeze-frame function before clearing codes.
* **Moment:** when the code is stored. A two-drive code gives the values of the second failing drive.
* **Priority:** the first ordinary code stays. P0171 / P0172, misfire and P219A codes replace an ordinary one and then stay.
* It holds rpm, load, coolant, intake air, manifold pressure, speed, timing, MAF, AFC, AFL, battery and commanded mixture. Knock values are not in it.
* Codes found with the engine off (tank leak tests) show 0 for rpm, speed, MAF and timing.

Named 17 functions and 7 cells (cluster `code_snapshots`). No lever. Not established: the scan-tool reply itself.

---

## 352. P0128 comes when the coolant stays about 11 °C below the ECU's own estimate: cruising below about 75 °C sets it — **ANSWERS plan row 158; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/warm_up_codes_trace.txt`. Emulation: `scripts/trace/emu_warm_up_codes.py` (6 checks, all PASS). Two thermostat cases compared across stock, 20.19c and 20.19e: same.

* **P0128 is on in the tune.** The ECU estimates the coolant from load, rpm and speed (f32 `0xFFFFA8AC`, up to 84-90 °C) and fails when the real one averages more than 11.1 °C below it for 30 s.
* **In a simulated steady cruise, 73 °C fails and 76 °C passes.** A cooler thermostat is safe for this code only if the engine still cruises above about 75 °C.
* Very slow warm-up also fails. It needs two failing drives, so the lamp comes in the second.
* **P0125:** still under 20 °C after several minutes. **P0111:** intake air reading that never moves.

Named 26 functions and 4 cells (cluster `warm_up_codes`). No lever. Optional log: f32 `0xFFFFA8AC` next to coolant.

---

## 353. P0500 comes only when the brake unit sends a wheel speed of 300 km/h or more; a speed stuck at 0 never sets it — **ANSWERS plan row 160; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/speed_sensor_codes_trace.txt`. Emulation: `scripts/trace/emu_speed_sensor_codes.py` (5 checks, all PASS). Same in stock, 20.19c and 20.19e.

* Speed reaches the engine unit only from the brake (ABS) unit over the network. P0500 = one of two wheel speeds at or above 300 km/h for 2.8 s, unless the brake unit announces it.
* **A speed stuck at 0 is not seen.** The launch limiter works below 8 km/h, so with a false 0 it would stay on while driving (inferred from item 300 and the limiter's own rule, not run).
* A silent brake unit gives a network code instead; both make the ECU use 10 km/h, which turns the launch limiter off.
* Plan row 159 (P0011 / P0021, P0016 / P0018) was already answered by items 140, 204 and 206.

Named 7 functions and 4 cells (cluster `speed_sensor_codes`). No lever.

---

## 354. The parked tank leak test still runs in the tune; a missing or dead leak pump sets P2404 or P2401, a leaking tank sets nothing — **ANSWERS plan row 161; reads the monitor item 253 left; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/tank_leak_codes_trace.txt`. Emulation: `scripts/trace/emu_tank_leak_codes.py` (7 checks, all PASS; nine model cars). Same code and settings in stock, 20.19c and 20.19e.

* Hours after key-off the ECU wakes and tests the tank with a small pump for 10 to 23 minutes. It needs battery 10.9 V, coolant 4.4 to 45 °C and enough vapour flow in the last drive.
* **P2404** (on): the pump does not pull right against its own hole, or its valve does not move. **P1451** (on): the tank side reaches deep vacuum in under 30 s, so a hose is blocked. Both need two failing tests.
* **P2401 / P2402** (on): the pump's line has the wrong electrical state for 2.7 s. One drive is enough.
* Small and large leak (P0456, P0455) are still found but not stored: **the tune gives no warning for a leaking tank, cap or hose.**
* So the leak pump and its plug must stay fitted, or these codes come (inferred for an unplugged pump).
* Which part is which is inferred from the order of the outputs; no pin was traced.

Named 58 functions and 9 cells (cluster `tank_leak_codes`). No lever.

---

## 355. After "clear codes" the tune shows catalyst, vapour system and air pump as finished at once; the O2 sensor group takes a real drive — **ANSWERS plan row 162; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/inspection_readiness_trace.txt`. Emulation: `scripts/trace/emu_inspection_readiness.py` (5 checks, all PASS), run for stock, 20.19c and 20.19e.

* The readiness byte a scan tool reads (PID 01) is kept at `0xFFFF3C98`; 0 = all finished.
* **Stock:** six groups are unfinished after a clear. **Tune:** three. The groups whose codes are switched off count as finished without being tested, and the unit still says they are fitted.
* **EGR/VVT** waits for P0011 and P0021. **O2 heaters** for P0030, P0031 and P0032.
* **O2 sensors** is the slow one: ten tests must each pass once. They need steady warm cruise in closed loop (items 254, 312) and a 5 s overrun fuel cut from over 1600 rpm with the rear sensor rich before it (item 329). That P014C to P015B are the cruise test of item 254 is inferred.
* A failing test keeps its group unfinished until its code is stored.

Named 14 functions and 4 cells (cluster `inspection_readiness`). No lever. Nothing here needs a log.

---

## 356. The catalyst test cannot start in the tune, not even after "clear codes"; "CL Fueling Target Compensation B" is never read — **ANSWERS plan row 163 and both open points of item 345; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/catalyst_test_start_trace.txt`. Emulation: `scripts/trace/emu_catalyst_test_start.py` (4 checks, all PASS), run for stock, 20.19c and 20.19e.

* The test needs P0420's bit in the "still to test" list at `0xFFFFADAC`. Only key-on and "clear codes" fill that list, and both skip switched-off codes. The service mode needs the same bit.
* So in 20.19c and 20.19e byte `0xFFFF984D` stays 0 and **edits to Compensation B (`0x0D1740`) do nothing**. Table A (`0x0D14D0`) is the live one.
* With P0420 switched back on, the test would start after about 2 s of warm steady cruise.
* `[93E0]` is written by the front sensor test at `0x06AF8C`; its table `0x0AB5A8` is 1.0 everywhere, so it has no effect.

Not proven: a write to the list through a passed pointer would have been missed. Named 14 functions and 3 cells (cluster `catalyst_test_start`).

---

## 357. The vapour flow test P0441 does nothing in the tune: no valve movement, no hold on A/F learning — **ANSWERS plan row 164 and the open point `[A56A]` of an earlier item; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/vapour_flow_test_trace.txt`. Emulation: `scripts/trace/emu_vapour_flow_test.py` (6 checks, all PASS), run for stock and 20.19c; the list check also for 20.19e.

* **Tune:** bytes `0xFFFFA56A` and `0xFFFFA56B` stay 0, because P0441 is off and never gets on the list of tests to do.
* **Stock:** the ECU first watches whether the tank reading moves with normal purging. If not, it shuts the purge for 6 s in warm cruise, then opens the vapour valve itself for up to 30 s and wants to see 5 mmHg of fall. A/F learning is held meanwhile.
* **For reading logs:** in 20.19c and 20.19e an odd fuel trim in cruise is not this test.

Named 14 functions and 6 cells (cluster `vapour_flow_test`). No lever. Nothing here needs a log.

---

## 358. Boost held above about 22 psi for 0.58 s sets P0108, which drops wastegate duty to 0; short spikes in the logs already touch the limit — **ANSWERS plan row 165; BUILDS ON item 300; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/sensor_range_codes_trace.txt`. Emulation: `scripts/trace/emu_sensor_range_codes.py` (6 checks, all PASS), run for stock, 20.19c and 20.19e.

* **P0108:** pressure reading of 4.47 V or more, **36.48 psi absolute**, for 9 checks in a row. That is about 22.1 psi of boost at 14.4 psi outside. It is a sensor fault limit, but a real pressure sets it too.
* **The wait is shorter in the tune:** 0.58 s against 2.05 s in stock ("Manifold Pressure Sensor CEL Delays", `0x0D8A39`, 31 to 8). Limit: "Manifold Pressure Sensor Limits (CEL)", `0x0D8A88`.
* **What follows (item 300):** wastegate duty 0 and the boost-limit fuel cut off.
* **In the logs:** peaks of 36.98 psi absolute (7-18, 20.18a), 36.68 (5-8, 20.11) and 36.54 (8-8, 20.19c). Longest time at or above the limit is 0.08 s, so none of these runs would have set it.
* **P0107** under 0.82 V. **P0118** at 4.70 V or more, **P0117** under 0.46 V, all after 0.58 s.

Not seen on the car: codes are not logged. A sudden drop of duty to 0 while boost stands above 22 psi would be the sign. Named 16 functions and 6 cells (cluster `sensor_range_codes`).

---

## 359. The once-a-second block at `0x0870F4` only counts drives for inspection numbers — **ANSWERS plan row 166; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/inspection_drive_counts_trace.txt`. Emulation: `scripts/trace/emu_inspection_drive_counts.py` (6 checks, all PASS), 20.19c.

* **Purpose:** the "in-use" numbers of a scan tool: how many drives met the standard conditions (`0xFFFF2F24`) and how many starts there were (`0xFFFF2F20`).
* **A drive counts** with 600 s of running, 300 s at 40 km/h or more and 30 s of idle in a row, coldest temperature over -6.7 C, outside pressure over 563 mmHg.
* **Counting stops** while one of 19 sensor codes fails or failed in the last drive.
* **Byte `[A59C]`:** 1 = these two counters survive when memory goes back to defaults.
* Nothing here changes fuel, timing or boost.

Named 15 functions and 5 cells (cluster `inspection_drive_counts`). No lever. The three pair-choice functions were read, not run.

---

## 360. The air pump test still shuts the two air valves in turn at a cold start, from 3.5 to 6.5 s; it does not make the cold-start phase longer — **CORRECTED by item 367 (times); ANSWERS plan row 167; BUILDS ON items 238 and 111; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/air_pump_tests_trace.txt`. Emulation: `scripts/trace/emu_air_pump_tests.py` (6 checks, all PASS), 20.19c; no constant of the block differs from stock.

* **At a cold start (20 C):** one valve shut at 3.5 s, both at 4.5 s, the other at 5.5 s, both open again at 6.5 s. Once a drive. (First written as 8.5 and 12.5 s: that emulation left out two tasks of the test, so each step ran to its 4 s limit. Item 367.)
* **The phase itself is the same:** valves shut at 20.0 s, pump off at 22.6 s, with or without the test.
* **Closed loop:** for the 1 s (4 s at most) with both valves shut the pinned target of item 111 is off. Another reason to leave the first 25 s after a cold start out of fuel reviews.
* **The tune turns off the codes, not the test.** With no pump fitted P0410 is reported and dropped.

Named 22 functions and 6 cells (cluster `air_pump_tests`). No lever. Not established: whether the pump is fitted on this car; the second part of the tests (`0x089830` on) only makes codes.

---

## 361. `0x080AFA`..`0x08250C` is the rear oxygen sensor's bookkeeping and P0141, not the front sensor; no effect on fuel — **ANSWERS plan row 168, whose name was wrong; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/heater_check_kept_trace.txt`. Emulation: `scripts/trace/emu_heater_check_kept.py` (5 checks, all PASS), 20.19c.

* **P0141 (rear heater):** 10 s with the heater asked for under 30 % while the driver chip reports a fault, engine warm. On in stock, off in 20.19c/e.
* **The rest** checks, copies and resets kept test results of P0140, P0141, P0037 and P0038.

Named 22 functions and 3 cells (cluster `heater_check_kept`). No lever. `0xFFFF5C28` in the P0141 conditions is the FRONT sensor heater's duty in % (`front_sensor_heater_trace.txt`), so P0141 is judged only at 75 % or less.

---

## 362. Misfire flag bits run in firing order (1, 3, 2, 4), the live counts `0xFFFF9FD1`..`9FD4` in cylinder order; no hidden condition in the counting — **ANSWERS plan row 169; BUILDS ON items 322, 323 and 331; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/misfire_count_parts_trace.txt`. Emulation: `scripts/trace/emu_misfire_count_parts.py` (6 checks, all PASS), run on 20.19c; same bytes in stock and 20.19e.

* **Bits:** in `[A170]`, `[A186]` and `[A188]` bit 0 is cylinder 1, bit 1 cylinder 3, bit 2 cylinder 2, bit 3 cylinder 4. **A log of these bytes must be read that way.** The four counts need no change.
* **When a window counts:** marked now, or marked as a candidate and not cleared by both later checks (64 combinations run).
* **After start** the crank pattern learning waits 62 turns.

Named 11 functions and 2 cells (cluster `misfire_count_parts`). No lever.

---

## 363. P2096 / P2097 watch the slow trim centre `[318C]`: +0.028 / -0.024 lambda, 2.3 s; both off in the tune — **ANSWERS plan row 170; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/rear_trim_codes_trace.txt`. Emulation: `scripts/trace/emu_rear_trim_codes.py` (5 checks, all PASS), 20.19c.

* **P2097** when `0xFFFF318C` is +0.028 or more, **P2096** at -0.024 or less, 2.3 s after the controller is ready. On in stock, **off in 20.19c/e: no tune change can set them.**
* A code that failed before uses wider limits (+0.043, -0.030; read, not run). The first failure keeps rpm, load and coolant at `0xFFFF3060`, `3068`, `3070`.
* **Inferred:** `[318C]` is the rear sensor's trim. The code numbers mean that, which supports the definition name "AF 3 Correction Limits".

Named 12 functions and 1 cell (cluster `rear_trim_codes`). No lever.

---

## 364. The wastegate duty reaches the valve within 0.01 %; under 1.27 % is fully off, above 98.75 % fully on — **ANSWERS plan row 171; BUILDS ON items 126 and 218; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/output_duty_drivers_trace.txt`. Emulation: `scripts/trace/emu_output_duty_drivers.py` (6 checks, all PASS), three bins.

* **Wastegate:** 25.0 Hz in 20.19c/e, 15.27 Hz in stock. No table step is lost. The code never makes an on or off time under 0.5 ms (126 counts), hence the two ends.
* **Late interrupts do not matter:** each edge is timed from the last one.
* **Vapour valve** 10 Hz, same method. **A third output** (20 Hz) is always told 0.
* `0x006704`..`0x006A48` is the serial port of the outside memory chip.
* **Inferred, not in the ROM:** the valve's own opening delay takes a bigger share of the period at 25 Hz than at 15 Hz, so a duty table made for one frequency does not carry over to the other.

Named 24 functions and 2 cells (cluster `output_duty_drivers`). No new lever; `0x0C009E` was known.

---

## 365. `0x00AD98`..`0x00B99A` sets up the chip's registers and puts them back while running; there is no rpm limit in it — **ANSWERS plan row 172, whose name was wrong; CORRECTS the label at `0x00ADD6`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/chip_register_recheck_trace.txt`. Emulation: `scripts/trace/emu_chip_register_recheck.py` (6 checks, all PASS), 20.19c; same bytes in stock and 20.19e.

* **Guard:** one flipped bit in any of 56 registers is put back at the next pass; 51 are also reported as an event, 5 are only rewritten.
* **Timers:** eight timers must stay within 14 counts (56 us) of the main one, or the program stops and the watchdog restarts the ECU. All share one clock, so only a chip fault can do that (inferred).
* **For tuning: nothing here.**

Named 19 functions (cluster `chip_register_recheck`). No lever. Not established: how often `0x00E1B0` runs it.

---

## 366. Tank pressure sensor codes P0452 (under 0.973 V) and P0453 (4.095 V or more) after 1.1 s, both off in the tune; `[35E4]`..`[35FA]` are P2610's kept results — **ANSWERS plan row 175; BUILDS ON items 289, 306 and 354; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/tank_sensor_codes_trace.txt`. Emulation: `scripts/trace/emu_tank_sensor_codes.py` (6 checks, all PASS), 20.19c.

* **On in stock, off in 20.19c/e.** A dead tank pressure sensor therefore gives no code in the tune.
* A fault seen during the parked leak test is kept and reported at the next key-on.
* `[35DC]` and `[35E0]` count drives for the leak test's inspection number. `0x0971A6` checks that the key-off timer chip steps at the right moment.

Named 23 functions and 5 cells (cluster `tank_sensor_codes`). No lever. Nothing here needs a log.

---

## 367. The second part of the air pump tests makes P0411 and P2440-P2443, all off in the tune, and ends the valve steps early: valves shut 3.5 to 6.5 s after a cold start, not 12.5 s — **ANSWERS plan row 176; CORRECTS item 360 (times); 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/air_pump_codes_trace.txt`. Emulation: `scripts/trace/emu_air_pump_codes.py` (5 checks, all PASS), 20.19c. The air line in it is a simple model with my own numbers.

* **Correction:** item 360's emulation left out the 4 ms and 8 ms halves of the test, so every step ran to its 4 s limit. With them each step takes 1 s, and both valves are shut for 1 s, not 4.
* **Which fault gives which code:** a valve stuck shut P2441 or P2443, stuck open P2440 or P2442 with P0411, pump and valves blocked off only P0410.
* **Nothing else uses the results.** No reader in fuel, timing or boost; the pump phase ends at the same second in every case.
* Leaving the first 25 s after a cold start out of fuel reviews still holds: the phase itself lasts that long.

Named 38 functions and 3 cells (cluster `air_pump_codes`). No lever. Not established: which exhaust pipe each valve feeds.

---

## 368. A scan tool sees stored codes (service 03) and pending ones (07), never those the tune switched off; a restart without a proper key-off loses the codes of that drive — **ANSWERS plan row 177; BUILDS ON items 244, 321 and 349; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/scan_tool_codes_trace.txt`. Emulation: `scripts/trace/emu_scan_tool_codes.py` (7 checks, all PASS), 20.19c.

* **Service 03** lists stored codes. **Service 07** lists what failed this drive or the last one that tested: a two-drive code shows there one drive before the lamp.
* **Switched-off codes are in neither list**, even while the test fails. A clean scan of the tune says nothing about those 34 (item 344).
* **Reading codes changes nothing.**
* **Lost codes:** the code memory is copied at key-off. If the ECU restarts without finishing a key-off (power cut, watchdog), the copy comes back and codes set since the last key-off are gone. Read codes before disconnecting anything.

Named 20 functions and 2 cells (cluster `scan_tool_codes`). No lever. Nothing here needs a log.

---

## 369. Of 343 undefined tables read by the fuel, ignition and knock code, 202 are flat; the other 141 now have a measured input and target cell — **ANSWERS plan row 178; PROGRESS on open-holes 7; 2026-12-30; SINGLE READER**

List: **`docs/undefined-tables.md`**. Trace: `disassembly/analysis/undefined_tables_fuel_trace.txt`. Emulation: `scripts/trace/emu_undefined_tables_fuel.py` (4 checks, all PASS), tool `scripts/trace/table_probe.py`.

* **How:** the real reader runs on random states where each RAM value carries its own address, so the axis cell is measured, not guessed. Changing only the table result shows which cell moves. Five tables traced by hand earlier give the same answer.
* **Changed by the tune although undefined:** `0x0ACB54` and `0x0ACB68` (extra fuel on a load rise, `[73B4]`, item 111) and one axis point of `0x0AC5F8` (thermal model, a code only, item 95). ECUFlash may show them through a table that shares their data.
* **Worth knowing for the injector change:** `0x0AC760`, the small-pulse multiplier (1.00 to 1.27 against injector time, item 115), is live and has no definition.
* **Dead:** `0x0ADAFC` (only from 12000 rpm).
* The list says where a table acts first, not what an edit would do. None was tried on the car.

Named no new function (cluster `undefined_tables_fuel`). Nothing here needs a log.

---

## 370. The other 292 undefined tables of the tuned code: 105 flat, 187 with a measured input and target cell, four of them switched off — **ANSWERS plan row 179; PROGRESS on open-holes 7; 2026-12-30; SINGLE READER**

List: **`docs/undefined-tables.md`**. Trace: `disassembly/analysis/undefined_tables_rest_trace.txt`. Emulation: `scripts/trace/emu_undefined_tables_rest.py` (5 checks, all PASS). Method: item 369.

* **Switched off** in stock and tune: `0x0AAC04`, `0x0AAC10`, `0x0AAD94` (old cruise pedal output) and `0x0AEEE4` (throttle run-down after key-off).
* **`0x0AA89C`** looks like a wastegate correction by intake air and moves a duty cell, but only an unused branch reads that cell (item 126). Editing it does nothing. The live one is "Initial/Max Wastegate Duty Compensation (IAT)", which shares its axis.
* **Idle air and idle speed** have the most undefined live tables: base air by coolant `0x0AE9CC` and `0x0AE9E0`, idle speed floors `0x0AEB34` to `0x0AEBC0`.
* No boost target, boost correction or cam target table is missing a definition in this list, apart from the cam control tables `0x0AF7F4` to `0x0AF884`.

Named no new function (cluster `undefined_tables_rest`). Nothing here needs a log.

---

## 371. A stored code freezes 37 values from the same cells the logger reads; an ordinary OBD app can also show commanded lambda, but no pressure above 36.98 psi absolute — **ANSWERS plan row 180; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/code_snapshot_values_trace.txt`. Emulation: `scripts/trace/emu_code_snapshot_values.py` (7 checks, all PASS), value check on stock, 20.19c and 20.19e.

* **Same cells, coarser steps.** rpm, coolant, AFC, AFL, timing, MAF, manifold pressure and battery come from the cells the logger reads. They are renewed every 64 ms.
* **Frozen with a code:** all of those, plus throttle, pedal, load, fuel system state and commanded lambda. **Not frozen:** the measured front lambda. So a frozen P0171 shows what was asked for, not what was measured.
* **Manifold pressure stops at 255 kPa = 36.98 psi absolute**, in the live value and in the snapshot. Above about 22 psi of boost use the SSM value.
* **Commanded lambda (id 44)** is the closed loop target, or in open loop the full enrichment sum (`[73A4]`, `[798C]`, `[7A20]`).
* **Absolute load (id 43)** is worked out for 2.457 litres (`0x0D890C`). It is not the g/rev load of the maps.
* Three drives in a row that stay below 4.4 °C or above about 2,500 m make an inspection group count as finished without its test.

Named 35 functions and 3 cells (cluster `code_snapshot_values`). No lever. Nothing here needs a log.

---

## 372. No ROM check can restart the engine while driving; the ECU keeps its own log of internal faults at `0xFFFF2060`, and nothing ever reads it — **ANSWERS plan row 181 and the open point of item 365; CORRECTS the label at `0x010A78`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/background_jobs_trace.txt`. Emulation: `scripts/trace/emu_background_jobs.py` (6 checks, all PASS); the "nothing calls it" checks on stock, 20.19c and 20.19e.

* **ROM checks:** the one in the background loop is never switched on. The working ones are at key-on and in a 16 ms task (item 299); a bad sum gives P0605 and switches the throttle motor off. It does not restart the ECU.
* **What does restart it:** a task that waited 0.1 s for the processor, an unknown interrupt, timers apart, or chip register `F70B` wrong. Each writes a log entry first.
* **The log survives key-off** and is emptied only when the battery was disconnected. **Read once with the engine off:** byte `0xFFFF2060` = number of entries. 0 means no internal fault since the battery was last connected. If it is not 0, read 12 bytes per entry from `0xFFFF2064`: code (u16), value (long), count (byte).
* Code `0x2000` with a task number would mean the processor ran out of time. That is the one to look for after a patch or with very fast logging.
* `0x010A78` measures how much stack was never used. It is not a ROM size check.

Named 19 functions and 3 cells (cluster `background_jobs`). Not established: how long one background round takes; whether this car's log is empty.

---

## 373. One failed test sets three marks; storing also restarts the good-drive and warm-up counts. The trip count works only for ordinary codes, and switching a code off wipes it within a second but leaves the lamp on for three more good drives — **ANSWERS plan row 182; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/failed_test_report_trace.txt`. Emulation: `scripts/trace/emu_failed_test_report.py` (7 checks on 20.19c, all PASS).

* **Trip count** (byte 7 of the code's record, table `0x09A834`): 1 stores at the first failure, 2 needs two drives. Changing it works for ordinary codes such as P0101 or P0103. **It does nothing for P0171, P0172, P219A and the misfire codes**: they always need two drives.
* **A code switched off in the enable table** loses its marks about a second after the engine-running code starts. The lamp follows its own count of good drives, so it stays on for three more drives and is off in the fourth. "Clear codes" turns it off at once. This assumes the kept memory survives the flash, which was not checked.
* **A drive counts after 1 second of running.** A warm-up starts at 49 °C or colder and reaches 71 °C.
* **Complete drive** (`0xFFFFAF3E`): 600 s running, 300 s above 40 km/h, and one idle of 30 s. Permanent codes of two record kinds can only be removed in such a drive.

Named 17 functions and 3 cells (cluster `failed_test_report`). Not established: whether kept memory survives a flash on this car.

---

## 374. One drive with a passed test wipes a pending ordinary code; with the test-mode connector plugged in a scan tool shows only this run's failures, plus four codes that are marked before any test — **ANSWERS plan row 183 and the open point of item 124; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/passed_test_report_trace.txt`. Emulation: `scripts/trace/emu_passed_test_report.py` (6 checks on 20.19c, all PASS).

* **Pending code:** a pass clears it at the next key-off. If the test never runs again, it stays pending without limit. Mixture, misfire and P219A codes keep theirs longer (item 350).
* **Test-mode connector plugged in** (`0xFFFF36F4` = 0xFF): nothing gets stored, and service 03 answers with what failed in this run. **Codes stored earlier are not shown there**, but they are kept and come back at the next normal key-on. Read codes with the connector unplugged.
* **In that mode P0851, P0852, P2195 and P2196 show from key-on** until their tests pass. They are not faults.
* **Lamp in that mode, engine running:** quick flicker = nothing failed; steady or slow blink = something failed in this run.
* `0x0A50A0` and `0x0A5D40` are the same for SSM setting 0x0E8 = 0xA5.

Named 15 functions and 2 cells (cluster `passed_test_report`). Not established: what makes the lamp blink slowly instead of staying on. **Answered later:** byte `[AE0F]`: slow blink when something failed while the test-mode connector is joined (item 374 trace).

---

## 375. An ordinary OBD app gets 42 live values, six per request, at most 15 fresh ones a second; no knock, boost target, wastegate or cam values — **ANSWERS plan row 184; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/scan_tool_live_data_trace.txt`. Emulation: `scripts/trace/emu_scan_tool_live_data.py` (6 checks, all PASS), id list on stock, 20.19c and 20.19e.

* **42 values are announced and answered.** Two more (ids 53 and 56) sit in the table but are never answered. The tune changed nothing here.
* **Six ids per request at most.** Seven get no answer at all, and no error message. An app that "sees nothing" may just ask for too many.
* **Fresh values every 64 ms**, in coarse steps. For tuning keep using the SSM logger: it reads the cells themselves.
* **Not in OBD:** FBKC, FLKC, IAM, boost target, wastegate duty, cam angles. Manifold pressure stops at 36.98 psi absolute (item 371).
* **Freeze frame (service 02)** answers only while a code is stored. "Clear codes" empties it.

Named 17 functions and 3 cells (cluster `scan_tool_live_data`). No lever. Nothing here needs a log.

---

## 376. MAF and manifold pressure are the middle between the highest and lowest 1 ms reading of each half turn, so one spike counts for half; sensor words are 1 to 16 ms old — **ANSWERS plan row 185; EXTENDS items 29, 249 and 340; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/converter_readings_trace.txt`. Emulation: `scripts/trace/emu_converter_readings.py` (5 checks, all PASS). Sampling order the same in stock, 20.19c and 20.19e.

* **Read every 1 ms:** throttle plate, battery, air pressure, front O2 current, manifold pressure, MAF. **Every 4 ms:** pedal, tumble valves, rear O2. **Every 16 ms:** coolant, intake air, fuel temperature, cruise stalk.
* **No averaging in the converter code.** Filters come later (items 200 and 340).
* **MAF `[63C4]` and manifold pressure `[61FC]`** are (highest + lowest) / 2 of the 1 ms readings in each half turn of the crank. Item 249 called `[61FC]` a mean of samples; it is the middle of the range. A single 1 ms spike moves the value by half its height.
* **Delay at the moment of renewal:** 16 ms at 1000 rpm, 6 ms at 3000, 3.5 ms at 6000. In a log the logger's own delay is added; the ROM does not say how long that is.
* **`0x004DAC` is the front O2 heater**, switched with a 128 ms period, not converter code.

Named 16 functions and 4 cells (cluster `converter_readings`). No lever.

---

## 377. A flash that is cut off does not silence the ECU while the first 4 KB are intact: it still listens on CAN at power-up — **ANSWERS plan row 186; BUILDS ON items 117 and 299; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/boot_decision_trace.txt`. Emulation: `scripts/trace/emu_boot_decision.py` (9 checks, all PASS). The first 8 KB are the same bytes in stock, 20.19c and 20.19e.

* **Two boot stages.** Stage 1 (`0x000000`..`0x000FFF`) waits at every power-up for one CAN message and then enters its own loader, whatever the rest of the ROM holds. Stage 2 (`0x001000`..`0x001FFF`) has a second command loop.
* **Rest blank:** the ECU stays in one of the two loops without any message.
* **Middle blank, last part still old:** it jumps into the erased program and hangs. Then only the stage 1 message at the next power-up helps.
* **The wait is about 11 ms** (inferred), so a tool must already be sending when power comes on.
* **No sum is made at this point.** The boot code only looks for blank words; the main program's checksum follows at key-on (item 299).
* **So the first 8 KB are the part to leave alone.** No tune revision here changes them.

Named 15 functions and 1 cell (cluster `boot_decision`). Not tried on an ECU. Not established: whether the flash tool in use speaks this loader and in which order it erases.

---

## 378. The boot block can only load a small program into RAM over CAN and start it; it cannot erase or write the ROM itself — **ANSWERS plan row 187; BUILDS ON item 377; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/boot_loader_commands_trace.txt`. Emulation: `scripts/trace/emu_boot_loader_commands.py` (6 checks, all PASS). The same 4 KB in stock, 20.19c and 20.19e.

* **Commands:** set an address, store up to six bytes, sum a range, start at the address, three fixed identity answers.
* **Stores reach RAM only** (`0xFFFF0000`..`0xFFFFBFFF`). ROM and chip registers are refused.
* **The erasing and writing code comes from the flash tool.** A search of all known code found nothing that addresses the chip's flash control registers. So what gets erased, in which order, and whether it is checked afterwards is up to the tool.
* **A wrong or unknown message** gets no answer; the loader keeps waiting.

Named 14 functions and 4 cells (cluster `boot_loader_commands`). Bit rate and message ids: item 405.

---

## 379. The flash loader of boot stage 2 writes only to RAM `0xFFFF3000`..`0xFFFF4FFF`, which wipes learned trims, IAM and stored codes; the ROM is written by the tool's own program — **ANSWERS plan row 188 and part of the open point of item 373; BUILDS ON items 377, 378 and 117; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/flash_stage_two_trace.txt`. Emulation: `scripts/trace/emu_flash_stage_two.py` (7 checks, all PASS). The same 4 KB in stock, 20.19c and 20.19e.

* **No erase or write code here either.** It takes a program of up to 8 KB, checks its sum and starts it. Nothing is checked after the flash.
* **ROM addresses are refused** in every command. Whether the first 8 KB get touched is up to the program the tool loads.
* **Learned memory:** the program lands on the second half of the kept memory. Slow trims, IAM, idle air, stored codes and readiness lie there, so after a flash along this road they start from their defaults (inferred; the length of the tool's program is not known).
* **For log reviews:** expect AFL and IAM to be fresh after a flash, not carried over, unless a log shows otherwise.

Named 16 functions and 7 cells (cluster `flash_stage_two`). Row 190 looks at what the main program does after a ROM change.

---

## 380. The running ECU refuses a flash request at 14.0 V or more, under 10 V, from 100 rpm or while rolling — **ANSWERS plan row 189; BUILDS ON items 377 to 379; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/flash_request_services_trace.txt`. Emulation: `scripts/trace/emu_flash_request_services.py` (8 checks, all PASS), first check on stock, 20.19c and 20.19e.

* **Conditions:** battery 10.0 V to just under 14.0 V, under 100 rpm, under 1 km/h, coolant between -40 and 215 °C.
* **A battery charger can be too strong.** One that holds the battery at 14.0 V or more makes the ECU answer "conditions not right".
* **Reading and writing services (31, 34, 35, 37) are always refused** by the running program. Loading happens in the boot code only.
* **An ECU alone on a bench** has a second way in that asks for the voltage only.
* **Which way the flash tool takes is not in the ROM.** The power-up message of item 377 has none of these conditions.

The access step itself is left unread on purpose. Named 9 functions and 4 cells (cluster `flash_request_services`).

---

## 381. The scan tool's check number tells which tune is in the car; the ECU does not notice a changed ROM, but the flash loader wipes the learned values anyway — **ANSWERS plan row 190; BUILDS ON items 379, 244 and 117; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/calibration_check_number_trace.txt`. Emulation: `scripts/trace/emu_calibration_check_number.py` (6 checks, all PASS).

* **Check number** (OBD service 09, item 06), tables then code: stock `CBC7 C2B3`, 20.19c `E092 B4AC`, 20.19e `A24E B4AC`. The calibration id reads `AE5L600L` in all three.
* **Use it to confirm a flash:** an ordinary OBD app can show which bin is in the car. The numbers for any bin can be worked out with `cvn()` in the script.
* **It covers** `0x0C0034`..`0x0FC003` and `0x002038`..`0x0BF603`, not the boot blocks.
* **After a flash** no key-on check compares the ROM with the learned values. But the loader writes the tool's program over kept memory (item 379); eight wrong bytes fail one check, and one failed check resets everything (item 244): AFL, IAM, FLKC, idle air, codes and readiness. Inferred, since the tool's program was not seen.

Named 12 functions and 9 cells (cluster `calibration_check_number`).

---

## 382. No table edit trips a processor or torque self-test, as long as the checksum is fixed — **ANSWERS plan row 191; EXTENDS item 301 to all 468 defined tables; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/table_edit_self_tests_trace.txt`. Emulation: `scripts/trace/emu_table_edit_self_tests.py` (6 checks, all PASS).

* **The torque self-test reads two defined tables,** the Cruise and Non-Cruise throttle target maps. The only limit is the one of item 301: last cell (full request, 6800 rpm) not under 4.0 % plate. Axis edits do not matter, even odd ones.
* **The other running tests and the key-on memory checks read none.**
* **What remains is the checksum** (P0605). Twelve tables are summed again while driving: the requested torque maps, base and limits, the speed limiting maps and the throttle target maps.

No new names. Not judged: tables that have no definition.

---

## 383. An ordinary OBD app shows misfires per cylinder and how near 57 self-tests are to their limits — **ANSWERS plan row 192; ADDS to items 375, 322 and 331; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/scan_tool_test_results_trace.txt` (list of all groups and tests). Emulation: `scripts/trace/emu_scan_tool_test_results.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Misfires per cylinder without a laptop:** "Mode 06", groups A2 to A5 (cylinder 1 to 4), test 0C = misfires of this drive; before the engine has run 1 s, those of the last drive. Test 0B = average over drives. Group A1 = all cylinders.
* **Also there, each with its lowest and highest allowed value:** front and rear O2 sensors and heaters, catalyst, both cam channels, leak test, vapour flow, cold-start air pump and valves.
* **Use:** a value close to its limit gives warning before the code comes.
* **Three zeros** mean "no result yet", not "good".
* With the test-mode connector plugged in, five groups show other results. Read with it unplugged.

Named 4 functions and 6 cells (cluster `scan_tool_test_results`).

---

## 384. A scan tool can start the tank leak test and read its result, although the tune stores no leak codes — **ANSWERS plan row 193; ADDS to items 354 and 383; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/remaining_scan_services_trace.txt`. Emulation: `scripts/trace/emu_remaining_scan_services.py` (7 checks, all PASS; model tanks of item 354).

* **OBD service 08, test 01** starts the leak test with the key on and the engine stopped, at 10.9 V or more and 4.4 to 45 °C. In the model a tight tank takes 11 minutes, a leaking one 22.
* **No code is set.** The values appear in "Mode 06", group 3C, with their limits. Tight tank: all inside. Leak: at least one outside.
* **Why it matters:** the tune does not store P0455 and P0456 (item 354), so the car never reports a leaking tank, cap or hose by itself.
* **Limits:** not tried on the car; the app must offer service 08; the pump runs on the battery all that time.
* Services B6 and B7 always refuse, AA returns fixed bytes. Nothing else among them moves a part.

Named 12 functions and 5 cells (cluster `remaining_scan_services`).

---

## 385. After a lift in gear the torque request runs down over 0.4 to 1.2 s; the pedal map read backwards is harmless as it is — **ANSWERS plan row 194; EXTENDS items 120 and 122; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/torque_map_backwards_trace.txt`. Emulation: `scripts/trace/emu_torque_map_backwards.py` (6 checks, all PASS).

* **Lift with the clutch up:** the request falls at once to 15 / 45 / 80 / 300 (1500 / 2500 / 4000 / 6000 rpm) and then runs down in 1.2 / 0.7 / 0.44 / 0.35 s. Throttle, boost target and wastegate duty follow it. With the clutch pressed: 8 ms. Same in stock.
* **Tip-in from zero:** full pedal 40 to 56 ms, quarter pedal 64 to 104 ms.
* **Reading logs:** a plate that stays open for about half a second after a lift in gear is this, not a fault.
* **Backwards map:** gives the first pedal opening with that torque. **Do not put zeros beyond the first pedal column** of the Sport map: the ECU would take the pedal as released there, with coasting timing. No current bin does.
* Item 120 left the pass time open; it is 8 ms (item 295).

Named 10 functions (cluster `torque_map_backwards`). Optional log: f32 `0xFFFF8558` beside the pedal, to see the run-down.

---

## 386. One log request may ask for 84 single bytes, or 22 four-byte values; more four-byte values can write into chip registers — **ANSWERS plan row 195; SETTLES the open part of open-holes 10; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/log_request_limit_trace.txt`. Emulation: `scripts/trace/emu_log_request_limit.py` (5 checks, all PASS).

* **Today's logging is safe.** `logs/logcfg.txt` asks for 46 single bytes of 84 possible. Room for 38 more, or 9 float channels.
* **Tags F2 and F4** (two and four bytes per item) are safe up to 44 and 22 items. The length check admits 84.
* **From 24 four-byte items** the scan-tool services stop answering until the next key cycle.
* **With 25** one stray byte goes to `0xFFFFB45A` + the top half of the logged value, for floats from 1 to 3000 a chip register. A logged 30.0 hits `0xFFFFF64A`, an injector pulse register.
* **Rule:** keep single-byte items. A rebuilt patch needs a limit. What the stray byte does to the engine was not traced.

Named 1 function (cluster `log_request_limit`).

---

## 387. The ECU needs about 24 ms per log row for the present 46 bytes, 40 ms for the maximum of 84 — **ANSWERS plan row 196; EXTENDS item 386; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/scan_tool_message_layer_trace.txt`. Emulation: `scripts/trace/emu_scan_tool_message_layer.py` (8 checks, all PASS; model bus).

* **Time per row:** 10 bytes 10 ms, 28 bytes 18 ms, 46 bytes 24 ms, 60 bytes 30 ms, 84 bytes 40 ms, with a tool that never waits. The ECU sends one frame of 7 bytes every 2 ms at best.
* **Your logs** have a new row every 40 ms, so the present set fits. Inferred: about 70 bytes should still give 25 rows per second. A float channel costs about 1.6 ms.
* **Faster logs** need a shorter list, if the logger can use the time.
* **Broken requests** end by themselves after 75 or 150 ms, and the next one works.
* The 1 ms timer unit is inferred from the standard's usual times. The logger's own delay was not measured.

Named 57 functions and 7 cells (cluster `scan_tool_message_layer`).

---

## 388. After a network fault of more than 0.44 s the used speed stays at 10 km/h until restart or "clear codes", even if the network comes back — **ANSWERS plan row 197; EXTENDS items 282, 290; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/lost_network_trace.txt`. Emulation: `scripts/trace/emu_lost_network.py` (5 checks, all PASS).

* **Under 0.44 s:** no effect.
* **Longer:** fault byte `0xFFFF5E40` = 1 and vehicle speed `0xFFFF65FC` = 10 km/h. Both stay when the network is healthy again. The next start-up or "clear codes" ends it.
* **How to see it:** logged speed stands at 6.2 mph while the car drives. Then read byte `0xFFFF5E40`.
* **The software** does not restart the network hardware while driving, only once after key-off. That the chip comes back by itself is inferred from bit 7 of its control register.
* Which wiring fault sets the hardware's status bits was not checked.

Named 34 functions and 2 cells (cluster `lost_network`).

---

## 389. Without a finished key-off the results of 20 tests go back to the last key-off, with the codes; learned fuel, IAM and knock values never do — **ANSWERS plan row 198; EXTENDS item 368; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/kept_test_results_trace.txt`. Emulation: `scripts/trace/emu_kept_test_results.py` (6 checks, all PASS), 20.19c.

* **Key-off** copies codes, scan-tool counters and 20 tests' results (1435 bytes). A normal start puts nothing back.
* **After a power cut with the key on** all of it returns to the last key-off. One damaged copy is enough to stop this; then the newer values stay.
* **"Clear codes"** wipes the results of 43 tests at once, copies included.
* **Learned fuel cells, IAM and the knock grid** are in neither. "Clear codes" resets them at the next start (item 124).
* **In practice:** switch the key off and let the ECU finish before you disconnect the battery.

Named 16 functions and 2 cells (cluster `kept_test_results`).

---

## 390. The two "unread code tests" set no code: they count drives for P0111 and P0128 — **ANSWERS plan row 199; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/drive_counts_p0111_p0128_trace.txt`. Emulation: `scripts/trace/emu_drive_counts_p0111_p0128.py` (4 checks, all PASS). Same in stock, 20.19c and 20.19e.

* Per code: drives in which the test ran, standard drives, and the ratio of the two. Once a second, each at most once per drive.
* P0111 and P0128 are both switched on in the tune.
* `0x08E5D0` would lengthen the P0128 warm-up estimate, but its constants are 0.
* No effect on the engine, no lever, no log needed. No reader of the two ratios was found.

Named 14 functions and 7 cells (cluster `drive_counts_p0111_p0128`).

---

## 391. Six small open points closed: `[5DFD]` is a factory test that cannot happen in the car — **ANSWERS plan row 200; CLOSES points of items 305, 307, 308 and 314; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/factory_frame_and_open_points_trace.txt`. Emulation: `scripts/trace/emu_factory_frame_and_open_points.py` (4 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`[5DFD]` bit 0:** five sensor and switch states that never occur together (coolant -30 to -20 °C with intake air 100 to 120 °C, MAF at most 3.07 V, starter on, test mode connector in). Then network frame 0x410 carries fixed ROM bytes.
* **`[97F5]`:** status of one output line (chip 1, line 10), used by P2257 / P2258. `0x072F5E` copies 17 such bytes every 8 ms.
* **`[6167]`, `[6168]`:** answered in item 292. **`[5C4B]`, bit 5 of `[6A29]`:** answered in item 308.
* **Vapour valve `[6A45]`:** a stored code of the vapour system or key-off closes it before any other rule.

Named 12 functions and 3 cells (cluster `factory_frame_and_open_points`). No lever, no log needed.

---

## 392. The last unread pieces below `0x020000`: one network request ends the overrun fuel cut, the rest has no engine effect — **ANSWERS plan row 201; ADDS to items 221, 290 and 385; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/start_up_pieces_below_020000_trace.txt`. Emulation: `scripts/trace/emu_start_up_pieces_below_020000.py` (6 checks, all PASS). Code the same in stock and 20.19c.

* **`[5FB7]`** (`0x018534`) = a bit of frame 0x501 AND a bit of frame 0x512 AND pedal released AND engine able to give torque. While it is 1 the overrun fuel cut ends at once and the slow run-down of the torque request (item 385) is skipped. It looks like the stability control's aid against engine braking (inferred); whether the car ever sends it is not known.
* **Automatic gearbox unpackers** (`0x016BAE` and 12 more): never fed on this ROM, values stay at their defaults.
* **`[5FB8]`** picks between gear tables with the same data: no effect.
* **`[61C0]`**: writer found. One of three fault bytes refuses cruise control.
* **`[639C]`**: rear O2 value at the moment `[7C9D]` goes on, for the catalyst and rear sensor tests.

Named 42 functions and 6 cells (cluster `start_up_pieces_below_020000`). No lever. Optional log: byte `0xFFFF5FB7`. `[9741]` and `[AD44]`: see item 393.

---

## 393. Byte `[AD44]` is the check-engine lamp; while it is on, cruise control is refused whatever the code is — **ANSWERS plan row 202 and the open points of items 140 and 392; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/engine_lamp_state_trace.txt`. Emulation: `scripts/trace/emu_engine_lamp_state.py` (4 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`[AD44]`** is 1 from the moment a lamp code is stored until three good drives have passed (eight kept counts under 3). The same step switches the lamp on.
* **Cruise control:** with the lamp on, `0x01BBF0` sets `[61C0]` and the cruise main switch goes off. A throttle fault with the 3000 rpm cut (`[9741]`) does the same.
* **`[972C]`..`[9741]`** were already answered in item 228.
* **Other readers:** fans, a gearbox message, the vapour block. The knock code reads it only for the switched-off probe (item 157).
* **In use:** if cruise control does not come on, read the codes first.

Named 4 functions and 2 cells (cluster `engine_lamp_state`). No lever, no log needed.

---

## 394. A stored MAP or speed sensor code switches the idle speed feedback off; mixture, front O2 and MAF codes stop the closed-loop vapour purge — **ANSWERS plan row 203; COMPLETES item 300; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/idle_and_vapour_with_codes_trace.txt`. Emulation: `scripts/trace/emu_idle_and_vapour_with_codes.py` (3 checks, all PASS; idle part in stock, 20.19c and 20.19e).

* **Idle speed feedback `[8910]`** is off with a MAP sensor code, a speed sensor code or a serious throttle fault. Idle air is then a fixed amount and the engine speed is not corrected. The P0108 of item 358 is one of these codes.
* **Smallest idle air** is 1.0 g/s instead of 0 with a MAF or speed sensor code.
* **Closed-loop vapour purge** is not allowed with P0171 / P0172, a front O2 code, a MAF code or a throttle fault with the 3000 rpm cut.
* **`[A56A]` and `[ACE6]`** were already answered: items 357 (never runs in the tune) and 354 (started from a scan tool).

Named 4 functions and 1 cell (cluster `idle_and_vapour_with_codes`). No lever. Not compared with a log: codes are not logged.

---

## 395. An OBD app still shows a leaking air valve or a stuck air pump, although the tune has those codes off; three other groups of small results do nothing — **ANSWERS plan row 204; COMPLETES items 301, 314, 322 and 324; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/small_results_trace.txt`. Emulation: `scripts/trace/emu_small_results.py` (4 checks, all PASS). Code the same in stock, 20.19c and 20.19e.

* **Where to look:** "Mode 06", group 71. Tests 9F and A1 = air valve does not close (over 5000 or 50 is bad). Test 9E = pump does not stop. Three zeros mean "no result yet".
* The two tests keep running and store their result with P1410 and P2444 switched off (both are off in 20.19c/e, item 275).
* **Fuel pump count `[3164]`** runs only with the test-mode connector in, and feeds a pulse of size 0.0.
* **Nine self-test results `[8604]`..`[8674]`:** second runs of nine torque request functions, named in the trace. Compared with fixed answers only.
* **Snapshot `[AF71]`..`[AFB5]`:** the live scan-tool values listed in item 371.

Named 4 functions and 3 cells (cluster `small_results`). Nothing here needs a log. Not known: what an app shows on the car.

---

## 396. Throttle and checksum faults are forgotten at the next start only if the last key-off finished; one damaged kept value of any code test counts as lost memory — **ANSWERS plan rows 205 and 206; EXTENDS items 277 and 389; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/key_on_checks_trace.txt`. Emulation: `scripts/trace/emu_key_on_checks.py` (7 checks, all PASS).

* **Ten fault bytes** (P2119, P2109, P2135, both throttle sensors, P060B, P0605 and the call count fault) go back to 0 at start-up when the last key-off ran to its end. After a power cut with the key on they stay, and the throttle fault mode with them.
* **In practice:** a throttle fault mode that survives a restart is first tried with key off, wait until the ECU is off, key on. A real fault comes back.
* **The 18 checks** only answer good or damaged. One damaged value makes the start-up reset everything learned (item 277).
* **While running** five of the bytes are written again from a working copy when damaged.
* **P0230** needs 2.5 s with the pump on, from 3 minutes after the start. **P0113 / P0112:** 0.58 s at 4.71 V or more / under 0.39 V.

Named 64 functions (cluster `key_on_checks`). No lever. Nothing here needs a log. Inferred: that the pin read for P0230 is the pump relay line.

---

## 397. "Clear codes" leaves only the code mode and the last key-off snapshot; an unused live-tuning tool sits at `0x0BF6E4` — **ANSWERS plan row 207; ADDS to items 140 and 389; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/code_memory_leftovers_trace.txt`. Emulation: `scripts/trace/emu_code_memory_leftovers.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **"Clear codes"** writes the same 1348 bytes as lost memory, except the code mode `[36F4]`, the last key-off snapshot and a save marker. Readiness starts again.
* **Conditions stored with a misfire, rear lambda or P219A code** are forgotten after 80 good drives under other conditions, or when the code has healed.
* **`0x0BF6E4`** is a small command routine (TRNS, ESTR, EEND) that lays 16 KB pages over ROM tables, as a development tool does (inferred). Nothing calls it, and it needs memory at `0xFFFB0000` that is not known on this chip. Not a way to tune live.

Named 22 functions and 1 cell (cluster `code_memory_leftovers`). No lever. Nothing here needs a log.

---

## 398. A task that is still busy loses the pass, and the ECU counts every lost pass at `0xFFFF5BAE` + task — **ANSWERS plan row 208 and the open point "does a task ever lose an activation" of the time base item; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/lost_passes_trace.txt`. Emulation: `scripts/trace/emu_lost_passes.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **One pass late is only delayed; a second one is lost.** Each task holds one running and one waiting request. The next is dropped and counted in a byte that stops at 255 and starts at 0 at key-on.
* **Useful, one read after a hard drive and before key-off:** 13 bytes from `0xFFFF5BAE`. `0xFFFF5BB5` = 1 ms task, `0xFFFF5BB6` = 4 ms, `0xFFFF5BB7` and `0xFFFF5BBA` = 8 ms, `0xFFFF5BB3` and `0xFFFF5BB4` = crank tasks. All 0 means the ECU never ran out of time, also not under the logger's load (item 386). The values on the car are not known.
* **A request that has not started after 101 ms** writes entry 0x2000 in the fault log at `0xFFFF2060` (item 372) and stops the ECU; the outside watchdog should restart it (inferred).
* **Message queues** hold 10, 10, 30 and 230 messages. A full queue refuses the new one; nothing counts that.

Named 30 functions and 1 cell (cluster `lost_passes`). No lever. Not checked: whether each sender of a message looks at the answer.

---

## 399. After a program error the ECU stops, and its fault log holds the code address where it happened — **ANSWERS plan row 209; ADDS to item 372; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/program_errors_trace.txt`. Emulation: `scripts/trace/emu_program_errors.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Useful after a new patch:** read byte `0xFFFF2060` (number of entries) with the engine off. For each entry `i`: code u16 at `0xFFFF2064 + 12 i`, value u32 at `+4`, count u8 at `+8`. For codes `0x1000` to `0x1700` (illegal instruction, bad address, float unit and so on) the value is the program address at or just after the bad instruction. `0x0F1000`..`0x0F1057` = launch control, `0x09A3C2`..`0x09A473` = the logging patch.
* **The first address is kept.** The same code again only raises the count. Five different codes fit; a sixth is not stored.
* **Then the ECU loops forever,** and the outside watchdog should restart it (inferred).
* **Leaves no trace:** an error in the first 4 KB, and the NMI pin held low.
* **Shutdown:** switching the key back on while the ECU waits for its power to go makes it restart.

Named 32 functions and 1 cell (cluster `program_errors`). No lever. Not established: whether this car's log is empty.

---

## 400. What the 848 standard logger ids send; several replace a four-byte RAM read — **ANSWERS plan row 210; 2026-12-30; SINGLE READER; EMULATION ONLY**

List: **`docs/ssm-ids.md`** (cell, step and offset of every usable id). Trace: `disassembly/analysis/ssm_ids_trace.txt`. Emulation, which also writes the list: `scripts/trace/emu_ssm_ids.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **Counts:** 113 numbers, 17 switch bytes, 57 that always send the same byte, 158 trouble-code bytes, 503 empty.
* **Useful, saves log space:** an id costs 1 byte of the request, a RAM float 4 (item 386). `0x01C` battery volts, `0x03B` fuel pump duty, `0x0FA` throttle motor duty, `0x03C` the other intake cam, `0x03E`/`0x03F` cam valve duty, `0x0D0` closed-loop trim, `0x0CE`, `0x0CF`, `0x0D8`, `0x0D9` misfire counts. They are coarser than the float.
* **Useful for shifts:** id `0x121` has the clutch switch in bit 7 and the brake in bit 3. Id `0x062` has neutral in bit 7 and pedal released in bit 6. Id `0x196` bit 7 is the check-engine lamp.
* **No id** for engine load `[63F8]`, map speed `[679C]`, requested torque `[8558]`, target boost `[5CA4]` or FBKC `[81F0]`.
* None of the new ids has been read on the car yet.

Named 53 functions (cluster `ssm_ids`). No lever.

---

## 401. The 26 messages between tasks; a full queue refuses silently; the key-off power hold ends after ten minutes at most — **ANSWERS plan row 211; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/messages_trace.txt`. Emulation: `scripts/trace/emu_messages.py` (4 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **One sender, `0x00DCE4`,** picks a record from three groups (9, 15 and 2 messages). 12 of the 26 run at once in the sender. 14 wait in the queue of a task.
* **Full queue:** 10, 10, 30 and 230 places. The next message is refused. The sender gets a 1, but no direct sender reads it and nothing counts it. That a queue ever fills on the car is not shown.
* **Useful, key-off:** fourteen jobs vote with "stay awake" (`[8E9A]`) and "done" (`[8E9B]`). The ECU switches itself off when both are equal. If one job never ends, it holds its own power for **600 s** and then switches off anyway. So a stuck job costs ten minutes of battery, not a flat one.
* **After key-off with a finished save** the power goes off after at least 6 passes (about 0.2 s) of the 32 ms task.

Named 10 functions and 2 cells (cluster `messages`). No lever.

---

## 402. Eleven small open cells: none changes fuel or timing on a warm engine — **ANSWERS plan row 212; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/small_cells_trace.txt`. Emulation: `scripts/trace/emu_small_cells.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e. Closes open points of items 150, 155, 157, 158, 201 and 229.

* **`[72A1]` kind of start:** 2 = restart after a stall (it had run, key not switched off), 1 = it had run and the key was off, 0 = neither. The value 3 is never written, so item 201's "unless 3" never applies.
* **`[72A3]` and `[727C]`:** a fixed injection angle for the bench, used when `[72A3]` = 90. No writer found, so it is off (a writer search is a lower bound). `[7284]` has no reader.
* **`[6574]`** is the measured pressure rise of the air pump. **`[8E49]`** says the coolant fell 25 C or more since the last stop. **`[8E68]`** blocks the air pump. All three are cold-start air only.
* **`[3194]`** is the vapour drawn in since the last stop of 12 minutes or longer. Only the fuel-tank leak test reads it.
* **`[822E]`, `[822F]`, `[8230]`** count for the knock probe that is switched off (item 157) and stay 0.
* `[7453]` was already answered (strict closed-loop readiness, `closed_loop_permission_trace.txt`).

Named 2 functions and 9 cells (cluster `small_cells`). No lever.

---

## 403. The millisecond clock: no two slow task lists ever fall in the same pass — **ANSWERS plan row 213; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/task_clock_trace.txt`. Emulation: `scripts/trace/emu_task_clock.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e. The row called these pieces a network driver; they are not.

* **Clock `0x010D10`, every 1 ms:** the 4 ms task starts on ms 2 of 4, the two 8 ms tasks on ms 4 of 8. They never start on the same millisecond.
* **Slow lists `0x010D58`, every 8 ms:** after the 8 ms list at most one of the 16, 32, 64, 128, 256, 512 and 1024 ms lists. **Useful for a new patch:** a job on a slow list shares its pass only with the 8 ms list.
* **`0x0118AC`** pulses the outer watchdog pin while the memory chip is read at key-on.
* **`0x010DF4`, `0x010E12`, `0x010F4C`** are six spare software timers without a caller.
* **`0x011E4C`** checks the kept start counter `[20AC]`.

Named 8 functions and 2 cells (cluster `task_clock`). No lever.

---

## 404. Five small start-up and slow-task pieces; none touches fuel, timing or boost — **ANSWERS plan row 214; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/start_pieces_trace.txt`. Emulation: `scripts/trace/emu_start_pieces.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x01672C`, every 1 ms:** only after key-off. If the network chip reports a fault it is set up again, once.
* **`0x014454`, every 32 ms:** feeds the self-test of the gearbox request with fixed inputs. The sum is 2 at any overrun limit `[7C78]`, and the test wants 2 (byte `0x0C4738`). So no edit of the overrun table can trip it.
* **`0x018672`, every 16 ms:** reads the cruise switches in a fixed order. **`0x018630`** is the damage check of the kept cruise values.
* **`0x016240`:** after lost memory two kept start counts `[20BC]` and `[20BE]` go to 0. They are only sent on the network (frame 0x412).

Named 7 functions (cluster `start_pieces`). No lever.

---

## 405. The boot loader uses the same bit rate as the running ECU; ids 0xFFFFE/0x21 for stage 1 and 0x7E0/0x7E8 for stage 2 — **ANSWERS plan row 215 and the open point of item 378; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/boot_network_trace.txt`. Emulation: `scripts/trace/emu_boot_network.py` (5 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **The leftovers `0x001040`..`0x00193A`** are the network driver of boot stage 2. They add no check before or after a flash; items 377 to 380 already answer that. Seven of them have no caller.
* **Bit rate:** stage 1 and the main program write the same two words (0xD411, 0x0001). Stage 2 leaves the rate alone.
* **Ids:** stage 1 listens to the long id 0xFFFFE and answers with 0x21, on both network units. Stage 2 uses the normal diagnostic pair 0x7E0 / 0x7E8.
* **After a cut-off flash** the ECU can be reached at one of these two pairs, at normal speed. When which one answers is in item 377. Not tried on an ECU.
* `0x001D7C`..`0x001E62` unscramble the loaded program. They belong to the access protection and stay undescribed on purpose.

Named 19 functions (cluster `boot_network`). No lever.

---

## 406. 85 addresses carried two or three names; each has one now, chosen from the bytes or the definition file — **ANSWERS plan row 216, CLOSES open-holes item 8; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/two_names_trace.txt`. Emulation: `scripts/trace/emu_two_names.py` (8 checks, all PASS).

* **Names that could have misled a tune edit:** the three records called `TipIn_Enrichment_*` (`0x0AC34C`, `0x0AC360`, `0x0AC374`) are the **cranking** fuel tables. The AFL limits were labelled the wrong way round: `0x0CC064` is -0.25, `0x0CC068` is +0.25.
* **Names that were simply wrong:** `[80F8]` "final timing advance" is a 0/1 byte. `[4024]` "knock" is the start of the 32 converter results. `0x0717B2` "eeprom" is a step counter. `0x03CD34` "warm-up enrichment" and `0x0320AE` "final fuel correction" do neither.
* **Boot vectors:** `0x24` is a bad address, `0x2C` the NMI pin; the names at `0x20` and `0x2C` were shifted.
* **No effect in the three bins:** `0x03439E` always writes 0, `0x036E60` picks between two values that are both 0.1.
* The 25 calibration constants keep the definition name. **That is not proof of what they do** (items 38 and 133 have examples that do something else or nothing).
* In Ghidra: run `RetireStaleLabels.java` first, then the import.

One name at 90 addresses (cluster `two_names`). No lever.

---

## 407. The last sensor and misfire pieces: none reaches fuel, timing or throttle — **ANSWERS plan row 217 and the open `0x046B54` of the cold-restart item; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/last_sensor_pieces_trace.txt`. Emulation: `scripts/trace/emu_last_sensor_pieces.py` (6 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x077B8E`** makes a factor `[9A44]` for the misfire limits. Its table is 1.0 in every cell.
* **`0x0990B6`** ends "clear codes": code judging is allowed again (`[B71C]` = 0) and the answer goes out.
* **`0x00C7D6`, `0x00C966`** set the wake-up time in the power chip at key-off, in minutes, and read it back.
* **`0x046B54`** is the anti-theft spark stop of item 241. It is the only one of the eight that can touch the engine; its inputs stay undescribed on purpose.
* **`0x037450`** makes a copy nobody reads (item 402). **`0x004826`, `0x004B92`** have no caller (item 399).

Named 5 functions (cluster `last_sensor_pieces`). No lever.

---

## 408. Closed loop: 51 guessed RAM names replaced; there is no separate P or I cell to log — **ANSWERS plan row 218 and "who sets `[7829]`" of item 220; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_closed_loop_trace.txt`. Emulation: `scripts/trace/emu_names_closed_loop.py` (10 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **"afc_p_term" `[7814]` and "afc_i_accum" `[7818]`** are the lambda error at the moment closed loop starts. They stay 0. The seven cells `[7838]`..`[7850]` named "P" and "I" are parts of one target addend that only counts with the air pump sequence.
* **To log closed loop use f32 `[76D4]`** (the correction, = logged AFC) **and `[77C8]`** (the target).
* **Other wrong names:** `[77C0]` "coolant" is a target value; `[7454]`/`[7456]` "speed threshold" are start delays in 8 ms passes; `[747C]`, `[76E8]`.. "intake/exhaust duty" belong to the closed-loop model; `[78B0]` is the airflow added up since the start.
* **`[7829]`** is set by `0x033460` itself: 1 after its SPECIAL exit. It picks the start delay table.
* Neutral names were kept for five hysteresis flags that were read but not run one by one.

Named 16 functions and 51 cells (cluster `names_closed_loop`). No lever.

---

## 409. The two "open-loop enrichment maps" `0x0AD960` / `0x0AD97C` are an exhaust temperature estimate; 41 more RAM names settled — **ANSWERS plan row 219, ADDS to items 89 and 123; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_open_loop_trace.txt`. Emulation: `scripts/trace/emu_names_open_loop.py` (7 checks, all PASS). Same in stock, 20.19c and 20.19e.

* **`0x036848` keeps an estimate of exhaust temperature** in f32 `[79A4]` (`0xFFFF79A4`), renewed every 128 ms from load, rpm, timing held back and "enrichment on or off". Celsius is inferred from the values and from the limit of 930. Steady values: 390 at idle, 634 at 2400 rpm cruise, 858 at 6000 rpm and load 2.3 with enrichment, 1100 without. 12 degrees less timing adds 40.
* **It changes nothing in 20.19c/e.** At 930 it sets the open-loop delay to 0, and that delay is already 0.
* **As a log channel it is only a table value.** It does not see the real mixture and must not be used as a safety limit.
* **"AFL" names that are not the learned correction:** `[7AB4]`..`[7ADE]` belong to an injector factor that is 1.0 in every bin. The learned correction is `[7878]` and the four cells from `[316C]`.
* **`[7A08]`** is extra fuel for leaving neutral; it is off on this car (byte `[65C5]` = 1).

Named 22 functions, 42 cells and 7 table records (cluster `names_open_loop`). No lever.

---

## 410. Cells around the fuel cut: "transient fuel" `[7BE4]` is the extra fuel of the cold-start air pump, "AFR deviation" `[7BA8]` is not a measurement — **ANSWERS plan row 220, ADDS to item 109; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_fuel_cut_trace.txt`. Emulation: `scripts/trace/emu_names_fuel_cut.py` (6 checks, all PASS). The code and constants run here are the same in stock, 20.19c and 20.19e.

* **`0x039F42` adds fuel while the cold-start air pump runs:** f32 `[7BE4]`, up to about +0.21 between about 2 and 18 s after a start at 20 °C or more, nothing from 0 °C down. When the pump stops it runs off by 0.02 per call, or 0.03 with the pedal released.
* **`0x03952C` adds at most 0.03** when the closed-loop target is richer than 1.0, and nothing once open-loop enrichment runs. It is a request, not a measured error.
* **Do not log these by their old names:** `[7BE2]` was "cl_enable_final" and is a flag for the lower target limit; the closed-loop switch is byte `[7448]`. `[7BE4]` was "transient fuel"; tip-in is `[7C30]`. `[7CBC]` and `[7CC8]` were "torque" cells and are the key-off cut and a speed-signal count.
* **Not run to its end:** `[7BB0]` (rear sensor rich for long). My inputs did not set it.

Named 22 functions and 33 cells (cluster `names_fuel_cut`). No lever.

---

## 411. Which knock and timing cells to log; one cylinder runs up to 1.05° more timing than the log shows; 48 names settled — **ANSWERS plan row 221, ADDS to items 128, 148 and 156; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_knock_timing_trace.txt`. Emulation: `scripts/trace/emu_names_knock_timing.py` (4 checks, all PASS). The results in checks 1 and 2 are the same in stock, 20.19c and 20.19e; checks 0 and 3 were run on 20.19c.

* **To see real knock, log** f32 `0xFFFF8138` (signal), f32 `0xFFFF8154` (threshold), byte `0xFFFF81AC` (firing slot) and byte `0xFFFF81BA` (knock). They change at every firing, so a log catches only some of them.
* **To see the result, log** f32 `0xFFFF81F0` (feedback correction), byte `0xFFFF8298` (cell of the learned table, 0 to 34) and byte `0xFFFF829E` (learning allowed).
* **One firing slot has its own timing trim.** The fourth slot gets up to +1.05° from table `0x0AE62C` (record address): 1.05° at 1600 rpm and load 1.0 and at 4000 rpm and load 1.8, 0.70° at 6000 rpm and load 1.8 to 2.3. The logged timing is the first slot, which gets none. Factory setting, also in stock.
* **Wrong old names:** `[7E94]` `[7E98]` `[7E9C]` were "warm-up corrections" and are the final timing of the other three slots. `[81BB]` was a "bank" flag and is a second knock level that cannot be reached (1000 against a signal of 304 at most).
* **The fourth slot is cylinder 4** (settled in item 441; it was open here).

Named 14 functions and 49 cells (cluster `names_knock_timing`). No lever.

---

## 412. The eleven "boost" cells `[8B50]`..`[8BD0]` are extra idle air for pulling away; 28 idle names settled — **ANSWERS plan row 222, CLOSES the open part of item 99 on these cells; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_idle_air_trace.txt`. Emulation: `scripts/trace/emu_names_idle_air.py` (4 checks, all PASS). The code and tables run here are the same in stock, 20.19c and 20.19e.

* **`0x054852` adds air when rpm drops while pulling away.** It draws a slow line under the rpm and adds 0 to 10 by how far rpm falls below it: 4.3 for 30 rpm lost per crank step, 10 for 60. It works standing, in gear, with the pedal pressed; not in neutral, not with the pedal released, not at 20 km/h.
* **None of it is boost.** Setting pressure, target boost and duty to three different values left the result the same. `docs/boost-control.md` now says so at the cell list.
* **Other wrong names:** `[8A74]` was "knock_flkc_state" and is the steering pump's request; `[8C9C]` was a "timing workspace" and is the step of the key-off throttle test; `[8D04]` was an "ignition counter" and holds the throttle motor driver off.

Named 10 functions, 28 cells and 3 table records (cluster `names_idle_air`). No lever.

---

## 413. Cam valve duty = learned hold duty + error part; the hold duty starts at 40 % at every start-up — **ANSWERS plan row 223, ADDS to items 67, 127 and 140; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_cam_trace.txt`; listings in `avcs_target_trace.txt`. Emulation: `scripts/trace/emu_names_cam.py` (5 checks, all PASS). The code and tables run here are the same in stock, 20.19c and 20.19e.

* **Duty = hold duty `[9288]` + error part `[91E0]`.** At 3000 rpm the error part is +3.3 % for a cam 3° short of target, +4.7 % at most, and −9.0 % for a cam 10° too far. Both cams and both pedal states use the same numbers.
* **The hold duty is learned anew on every drive.** It starts at 40 %, moves only while target and cam stand still for 63 passes and the target is above 3°, and stays within 24.4 to 52.8 %. While the target moves, nothing corrects a wrong hold duty, so the cam then lags or overshoots by a steady amount.
* **For a log of cam following** take the error f32 `0xFFFF9184` and the hold duty f32 `0xFFFF9288`. Compare cam error late in a drive, not in the first minutes. How large the error is on the car is not established; only a log shows it.
* **Wrong old names:** `[920C]` `[9210]` `[9220]` `[9228]` were "vvt error feedback" and are coolant factors, all 1.0. `[9314]` `[9318]` were "evap pressure" and are a band around the kept rear sensor trim; no reader was found.

Named 14 functions and 16 cells (cluster `names_cam`). No lever.

---

## 414. Three small-pulse numbers are missing from the injector swap list — **ANSWERS plan row 224, CORRECTS `docs/injector-rescale.md` §3, ADDS to items 115 and 369; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_start_trace.txt`. Emulation: `scripts/trace/emu_names_start.py` (6 checks, all PASS).

* **`docs/injector-rescale.md` said this ROM has no small-pulse table. It has one** (record `0x0AC760`, item 115). Below 4000 rpm and below a base pulse of 0.6 ms it adds up to 26.6 % fuel. The same in stock, 20.19c and 20.19e.
* **For the planned swap three more numbers must be scaled:** the gate f32 `0x0CC400` = 600, the eight axis values at `0x0CD058` (300 to 650), and the shortest pulse f32 `0x0CBE08` = 300. None has a definition and `scripts/injector_rescale.py` does not list them.
* **Left alone with 1000 cc/min injectors,** light-load fuel that takes 0.8 ms today would get 6 % too much, 0.6 ms 20 %. With gate and axis scaled the factors are the same as today. The document now lists them.
* **Not established:** the shortest pulse the new injector delivers reliably, and whether the stock multiplier fits it. That needs its data sheet.
* **Wrong old names:** `[71EA]` "fuel timing state" is part of saving misfire counts; `[726F]`..`[728C]` "coolant decay" is the after-start floor of the pulse; `[73AC]` "base fuel map output" is always 0.

Named 7 functions and 22 cells (cluster `names_start`).

---

## 415. The "scheduler" cells are fans, air pump, wake-up timer, serial line and starter; `[8F08]` is extra fuel from a scan tool — **ANSWERS plan row 225, CORRECTS a line in `secondary_air_pump_trace.txt`; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/names_sched_trace.txt`. Emulation: `scripts/trace/emu_names_sched.py` (5 checks, all PASS).

* **None of the 25 cells belongs to a scheduler or to closed-loop control.** The old names were guesses.
* **`[8F08]` ("cl readiness") is a request from a scan tool for 0 to 20 % more fuel.** It works only in test mode, which ends about 3.6 s after the last unlock (item 316). In normal driving the factor is 1.0.
* **`[8E7E]` ("afc enable flag A") is the state of the cold-start air valves.** It does stop normal closed-loop targets while they are open (item 111), so the old name was near the effect, not the cause.
* **Radiator fans:** step 1 at 95 °C and off under 91, step 2 at 97 and off under 94, the same in stock, 20.19c and 20.19e. While byte `0xFFFF8E0E` is set the limits are 100 and 102.
* **Corrected:** the air pump time limits follow the higher of coolant and air temperature, not the lower.

The cells written by the access lock code were left alone on purpose. Named 4 functions and 25 cells (cluster `names_sched`). No lever, no log needed.

---

## 416. The injector swap list is complete: six entries have no definition, one of them is new — **ANSWERS plan row 226, ADDS to items 324, 339 and 414; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/injector_swap_sweep_trace.txt` (a table of every reader). Emulation: `scripts/trace/emu_injector_swap_sweep.py` (5 checks, all PASS).

* **Every function that reads an injector time was checked.** One more number turned up: the fuel flow axis at `0x0C7360` (8 values), used only by the rear oxygen sensor test. It does not affect how the engine runs.
* **Six entries have no definition, so ECUFlash cannot show them:** `0x0CC400`, `0x0CD058`, `0x0CBE08`, `0x0D6028`, `0x0C14D0`, `0x0C7360`. They are the same in stock, 20.19c and 20.19e. `scripts/injector_rescale.py` now prints them as group 4, and both worksheets are regenerated. Nothing else in the worksheets changed.
* **Checked by emulation at 1000 cc/min:** with the six scaled, the fuel pump flow estimate, the small-pulse factor and the test's heat term come out as today. Left alone the pump estimate is 45 % low.
* **Injection timing needs no change.** The angle does not depend on the pulse length.
* **Not established:** anything about the new injectors themselves (dead time, shortest pulse, small-pulse behaviour); nothing was tried on the car.

Named 3 functions and 3 cells (cluster `injector_swap_sweep`).

---

## 417. 42 of the tables ECUFlash shows do nothing in the current tune; `docs/tables-without-effect.md` lists them — **ANSWERS plan row 227; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/tables_without_effect_trace.txt`. Emulation: `scripts/trace/emu_tables_without_effect.py` (16 checks, all PASS): each reader as the car has it, then with the switch flipped.

* **New in the list:** the seven "CL Delay ..." limits and the five "CL to OL Transition ..." numbers. "CL to OL Delay" is 0 in the tune, and these only shorten that delay or count towards it. They matter again if the delay is raised.
* **New:** "Idle Speed Target B" is only used when the coolant is 119 C or more at the start. "Speed Limiting (Throttle) SI-DRIVE Intelligent" is never read.
* **Edits in 20.19c that do nothing:** 5th gear in "Timing Compensation Per Gear", its two activation tables, and the changed "CL Delay" limits.
* **Known before, now in one place:** tip-in A set, three open loop maps, closed loop target B, cranking D to F, idle stability A, the two unused SI-DRIVE torque maps and Limit B.
* **Not established:** that every other table has an effect on the engine. A table missing from the list was only not shown to be without effect.

---

## 418. In 20.19c and 20.19e the boost-limit fuel cut can never act: P0108 comes first and switches it off — **ANSWERS plan row 228; BUILDS ON items 126, 300 and 358; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/map_sensor_limits_trace.txt` (all limits in order). Emulation: `scripts/trace/emu_map_sensor_limits.py` (6 checks, all PASS).

* **The fuel cut** ("Boost Limit (Fuel Cut)_", `0x0D2560`) needs 2069 mmHg, about 25.6 psi of boost, for 2.02 s. **P0108** needs 1886 mmHg, about 22.1 psi, for 0.58 s, and a MAP code holds the cut's counter at 0 (`0x03BD80`). So in the tune the cut never comes. What is left is wastegate duty 0, which does not help if the wastegate itself is stuck shut.
* **In stock the order is the other way round:** cut from 1650 mmHg (17.5 psi) after 2.02 s, P0108 after 2.05 s.
* **What made it so:** the limit was raised from 1650 to 2069 and the P0108 wait (`0x0D8A39`) cut from 31 to 8. The cut can act again only if its limit is under 36.48 psi absolute.
* **Boost target against the P0108 limit:** the highest target cell is 1898 mmHg in every rev from 20.19 to 20.19d (4000 to 4800 rpm), 12 mmHg **above** the limit. A car that met that target for 0.58 s would have set P0108. 20.19e asks for 1691 mmHg (18.3 psi) and is clear of it.
* **Another sensor** needs four numbers: `0x0D8AD8`, `0x0D8ADC`, `0x0D8A88`, `0x0D8A8A`. Everything after them is in mmHg absolute.
* **Reports:** OBD pressure and SSM id `0x00D` stop at 37.0 psi absolute, SSM id `0x024` at 18.4 psi of boost. The logged RAM float does not stop.
* **Not established:** none of this was seen on the car; the logs show 0.08 s at most over the P0108 limit (item 358). Boost figures are for 14.4 psi outside.

---

## 419. Nine raw sensor cells had the wrong name: "filtered_charge" is crank angle, "batv_calibrated" is tank pressure, "knock_adc_group1" is a block of converter channels — **ANSWERS plan row 229; BUILDS ON items 115 and 418; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/raw_sensor_cells_trace.txt` (old and new names side by side). Emulation: `scripts/trace/emu_raw_sensor_cells.py` (8 checks, all PASS).

* **Wrong and now fixed:** `[407C]`, `[40AB]`, `[4168]`, `[4294]`, `[42FC]`, `[432C]`, `[43FC]`, `[44BC]`, `[44C0]`, and the ROM table `0x011A7C` (the four injector output registers, not "intake channels").
* **Right:** `[4042]` airflow sensor count, `[40B4]` airflow, `[4130]` battery, `[4150]` rpm, `[4280]` injector dead time.
* **Injector pulses over 65535 ticks** are run in two parts; the rest waits in `[4294 + 28 i]`. A long pulse is not cut off by the 16-bit register.
* **Worth logging:** f32 `[40B4]` (`0xFFFF40B4`) is airflow every 1 ms before averaging and before the MAF limit. It shows what the sensor said when the logged airflow looks smoothed. Optional.
* **Not described on purpose:** `[4254]` and `[425F]`, which belong to anti-theft code.

---

## 420. 36 network and input cells named; "system_init_counter_A" is a factory A/C run timer and "engine_condition_flags" is the A/C compressor output — **ANSWERS plan row 230; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/network_input_cells_trace.txt`. Emulation: `scripts/trace/emu_network_input_cells.py` (7 checks, all PASS).

* **Wrong names, now fixed:** `[20AC]` A/C run time, `[5BE2]` A/C compressor output, `[5C75]` tumble motor line, `[5E94]` gearbox torque request (0 on a manual car), `[5F97]`..`[5F99]` three bits of frame 0x512 that block cruise control, `[5FFC]` cruise control speed.
* **Factory A/C run:** with the test connector plugged in and over 2000 rpm the compressor may run without its normal conditions, for 60 s in all. The count is kept with the key off. Without the connector it does nothing.
* **Brake-press count for the A/C** is switched off by a speed limit of 0 km/h.
* **No tuning use:** the cells here that touch throttle or fuel stay 0 on this car. Nothing here needs a log.
* **Inferred, not proven:** that `[5F5C]` (frame 0x501) is a torque number; only its use by the idle air floor points to that. Which unit sends each frame is not in this ROM.

---

## 421. 54 sensor area cells named; "ect_input_float" is the fuel tank vapour flow and "transient_enable_gate" is a crank step number — **ANSWERS plan row 231; BUILDS ON items 137, 260 and 332; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/sensor_area_cells_trace.txt`. Emulation: `scripts/trace/emu_sensor_area_cells.py` (6 checks, all PASS). Most names come from earlier items; the six checks cover the cells that had no trace of their own.

* **Wrong names, now fixed:** `[69FC]` and `[69F0]` (vapour valve, not temperatures), `[65F1]` (30-degree step 0 to 5, not a transient gate), `[65A2]` (a pin of the second chip), `[61F4]` (option byte `0x0C303A`, 0), `[6134]`..`[613C]` (cruise set speed 37 to 144 km/h and its steps), `[6155]` (cruise asks for torque), `[6490]` (pedal sensors).
* **Right all along:** pressure, rpm, load, speed, pedal, plate, coolant and intake air. They now have a checked record.
* **Older notes** that read `[69FC]` or `[69F0]` as coolant or intake air temperature are wrong; `CLAUDE.md` already withdrew `[69F0]`.
* **Not named on purpose:** `[69AC]`, part of the anti-theft sum.

---

## 422. 106 check and code cells named; "dtc_master_enable" blocks codes instead of enabling them, and the "EGR" cells belong to coil and injector cut tests — **ANSWERS plan row 232; BUILDS ON item 131; 2026-12-30; SINGLE READER; EMULATION ONLY FOR FIVE CELLS**

Trace: `disassembly/analysis/check_and_code_cells_trace.txt`. Emulation: `scripts/trace/emu_check_and_code_cells.py` (5 checks, all PASS). The other cells are named from the store instruction and the already decoded function around it, not from a run.

* **`[B71C]`** = 1 drops every code report. It is 1 only while "clear codes" runs. The old name "dtc_master_enable" said the opposite.
* **No EGR:** `[9FAE]`, `[9FB2]`, `[A1FA]` are steps of the coil and injector cut tests.
* **No MAP sensor:** `[ABF4]` counts missing cam signals, `[AB96]` is the second throttle plate sensor too low (P0222).
* **`[AF3B]`** = engine has run for 1 s in this drive.
* **No tuning use.** These cells feed checks, codes and scan tool answers only.
* **`[A224]`** has no reader or writer that the index can see; that is a lower bound.

---

## 423. Kept memory named: 50 cells, among them learned fuel, IAM and the knock grid; five "injector", "knock" and "mode" names there were wrong — **ANSWERS plan row 233; BUILDS ON items 124 and 389; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/kept_cells_named_trace.txt`. Emulation: `scripts/trace/emu_kept_cells_named.py` (6 checks, all PASS). Cells without a check are named from the store instruction and the already decoded function around it.

* **Learned fuel:** f32 `[316C]`, `[3174]`, `[317C]`, `[3184]`. **IAM:** f32 `[3234]`, its step `[323C]`. **Knock grid:** 35 records from `[3248]`, flags from `[3360]`.
* **"Clear codes"** sets all of these to their start values at the next start (item 124), and test results at once (item 389).
* **Wrong names:** `[3C90]` "knock_status_shadow" is km driven with the lamp on; `[36F0]` "diag_mode_status" is the cylinder bits of the last misfire code; `[323C]` "FLKC_BASE_STEP" belongs to IAM; `[3D08]`..`[3D1C]` "inj_..." only test the memory at key-on; `[2368]` "evap_..." is the front O2 sensor.
* **`[3654]`** = coolant temperature when the engine stopped, used at the next start for the air pump.
* **Left out on purpose:** `[33F4]`, `[341A]`, `[341C]`, `[3420]` (anti-theft).
* **`[322C]`** is a learned timing term, 0 to 1.0 degree, added to timing only while IAM is under 1 and falling 0.1 per call on knock (`0x042F48`, `timing_sum_trace.txt`). At IAM = 1 it adds nothing.

---

## 424. A list of the 297 single numbers the fuel code reads and no definition names; the tune changed none of them — **ANSWERS plan row 234; 2026-12-30; SINGLE READER; READ FROM BYTES, COMPARISONS CHECKED IN THE EMULATOR**

Trace: `disassembly/analysis/undefined_numbers_fuel_trace.txt`. List: `docs/constants/fuel.md`. Tool: `scripts/mapping/constant_uses.py` (`--doc` writes the pages). Check: `scripts/trace/emu_constants.py`: 187 plain comparisons in this area, 136 reached and right, 0 wrong, 51 not reached.

* **Richest open loop:** `0x0CBE04` = 0.52 limits the enrichment sum, about 9.7 AFR.
* **Learned fuel** is only updated with coolant 75 to 95 °C and airflow 1.6 to 80 g/s (as item 116). At 80 g/s and above the last cell is used but not changed.
* **Correction limits:** closed loop 0.75 to 1.25, learned fuel -25 % to +25 %.
* **Switched off by value:** limits of 10000 to 13000 rpm and of 119 °C.
* **Limits of the list:** it says what is compared with what, not whether that path is ever taken. "?" marks a value the tool could not follow (about 25 rows).

---

## 425. A list of the 378 single numbers of open loop, idle fuel and the fuel cuts that no definition names; the tune changed none of them — **ANSWERS plan row 235; 2026-12-30; SINGLE READER; READ FROM BYTES, COMPARISONS CHECKED IN THE EMULATOR**

Trace: `disassembly/analysis/undefined_numbers_open_loop_trace.txt`. List: `docs/constants/open-loop-and-cuts.md`. Check: `scripts/trace/emu_constants.py`: 297 plain comparisons in this area, 241 reached and right, 0 wrong, 56 not reached.

* **After an overrun cut** 0.15 is added to the fuel sum, the same in all four cases (`0x0CC410`..`0x0CC41C`).
* **Overrun resume speed** has four adders outside the definition: 300, 1100, 1000 and 600 rpm, each with its own condition.
* **Boost-limit cut** lets go 168 mmHg (3.2 psi) under its limit. See item 418 first: the cut cannot act in 20.19c/e.
* **Not in use, all zero:** `0x0CC2F4`..`0x0CC348` and `0x0CC350`..`0x0CC3A0`.
* **Limits of the list:** as item 424.

---

## 426. A list of the 289 single numbers of timing and knock that no definition names; the leftover stock steps beside "Fine Correction" do nothing — **ANSWERS plan row 236, CLOSES the open point on `[8290]` in `docs/knock.md`; 2026-12-30; SINGLE READER; READ FROM BYTES, COMPARISONS CHECKED IN THE EMULATOR**

Trace: `disassembly/analysis/undefined_numbers_timing_knock_trace.txt`. List: `docs/constants/timing-and-knock.md`. Check: `scripts/trace/emu_constants.py`: 178 plain comparisons in this area, 121 reached and right, 0 wrong, 2 right at first and then the next one of a list, 57 not reached.

* **The tune changed one of them:** `0x0D29C4`, 0 to 438 (item 111).
* **Fine correction steps:** the tune set +0.25 and -1.01. Five numbers beside them still hold the stock 0.35 / 1.4 / 2.8. They only go to `[8290]`, whose one reader multiplies it by record `0x0AE2CC`, all zero. **No need to change them.**
* **Outside the definition file:** knock correction works from 60 °C coolant; -5° is used with a knock sensor fault; IAM learning ends when its step is 0.0625 or less.
* **Limits of the list:** as item 424.

---

## 427. A list of the 423 single numbers of throttle, idle speed and torque that no definition names; the tune changed none of them — **ANSWERS plan row 237; 2026-12-30; SINGLE READER; READ FROM BYTES, COMPARISONS CHECKED IN THE EMULATOR**

Trace: `disassembly/analysis/undefined_numbers_throttle_idle_trace.txt`. List: `docs/constants/throttle-idle-torque.md`. Check: `scripts/trace/emu_constants.py`: 221 plain comparisons in this area, 163 reached and right, 0 wrong, 58 not reached.

* **Idle speed:** the 100 rpm offsets (`0x0518FC`) work only on an automatic in gear. A low battery sets a floor of 800 rpm, under the tune's warm target of 1000.
* **Learned idle air** is updated from 70 °C coolant, within 35 rpm of the target.
* **Throttle motor control:** gains 768 and 1280, command limited to 2048 = 100 %.
* **Left out on purpose:** the access lock code (service 27).
* **Limits of the list:** as item 424.

---

## 428. A list of the 350 single numbers of cams, fans, air pump and torque request that no definition names; the tune changed none of them — **ANSWERS plan row 238; 2026-12-30; SINGLE READER; READ FROM BYTES, COMPARISONS CHECKED IN THE EMULATOR**

Trace: `disassembly/analysis/undefined_numbers_cams_fans_trace.txt`. List: `docs/constants/boost-cams-pump.md`. Check: `scripts/trace/emu_constants.py`: 189 plain comparisons in this area, 155 reached and right, 0 wrong, 34 not reached.

* **Cams** work from 0 to 5 °C up to 110 to 115 °C coolant, and from 200 to 300 up to 8500 to 8600 rpm.
* **Cam control:** the direct correction is 0 within 5° of error, then 1.25 (positive) or 1.5 (negative) times two tables; learned holding duty 24.4 to 52.8 %; learned zero angle 0 to 50°.
* **Cruise / non-cruise blend** needs 125 passes from one side to the other.
* **Left out on purpose:** the anti-theft code.
* **Limits of the list:** as item 424.

---

## 429. A list of the 810 single numbers of sensors, air conditioning, cruise control and network that no definition names; the tune changed none of them — **ANSWERS plan row 239; 2026-12-30; SINGLE READER; READ FROM BYTES, COMPARISONS CHECKED IN THE EMULATOR**

Trace: `disassembly/analysis/undefined_numbers_sensors_trace.txt`. List: `docs/constants/sensors-and-network.md`. Check: `scripts/trace/emu_constants.py`: 503 plain comparisons in this area, 399 reached and right, 0 wrong, 104 not reached.

* **Air conditioning** is blocked from 112 °C coolant and from 5800 rpm.
* **Load from the pressure sensor** (used with a stored MAF code) = 0.001751 x mmHg - 0.0834. These are stock engine numbers (`0x0C312C`, `0x0C3130`).
* **Outside pressure** is learned with the engine stopped, at wide open throttle and while coasting in gear; it stays between 570 and 770 mmHg.
* **The undefined wastegate numbers** are neutral, 0 or 100.
* **Limits of the list:** as item 424.

---

## 430. Calibration names given by this project: 109 of 135 did not say what the number does; all now carry a name taken from its use — **ANSWERS plan row 240; 2026-12-30; SINGLE READER; NAMES COMPARED WITH THE CODE THAT READS THE NUMBER**

Trace: `disassembly/analysis/calibration_names_trace.txt`. Check: `scripts/trace/emu_calibration_names.py` (unit words in the new names against the compared RAM cell; definition quotes against the definition file). The comparisons themselves were run in the emulator in items 424 to 429.

* **264 labels quote a definition**: each stands on the address the definition gives. That does not prove the definition name is right.
* **176 were this project's own words.** 135 were checked, 109 were wrong or too vague. 41 were left: 39 are definition names or axes and data of defined tables, two (`0x0CFA38`, `0x0D121C`) wait for the owner since item 112.
* **Worst cases:** `0x0CC574` "MAF upper gate for torque request, 1000 g/s" is an rpm limit; `0x0D2CB8` "dwell angle 75 degrees" is a coolant temperature; `0x0CC354` "WOT load threshold 118 g/rev" is a coolant temperature; `0x0CBEC0`/`C4` "AVCS enable rpm" is the front O2 sensor resistance (500 / 550 ohms); `0x0C50DC` "EVAP min rpm" is a coolant temperature.
* **`0x0CC1B0`..`0x0CC1D4` "neutral state 1..5"** are the rpm limits for gears 1 to 5 of an automatic. This manual car uses `0x0CC180`..`0x0CC1A4`.
* **Found on the way:** the definition name "Low pulse width fuel injector compensation maximum IPW" (`0x0D2D2C`) is wrong too: the code compares it with engine speed. Other single-value definition names have not been checked this way.
* In Ghidra: run `RetireStaleLabels.java` first, then the import script.

---

## 431. Code names older than the function programme: 242 are right by rule, 139 replaced — **ANSWERS plan row 241; 2026-12-30; SINGLE READER; NAMES COMPARED WITH BYTES AND WITH EARLIER TRACES**

Trace: `disassembly/analysis/code_names_trace.txt`. Emulation and byte rules: `scripts/trace/emu_code_names.py`.

* **406 names below `0x0A9000` had no settled trace**: 140 on a function start, 48 inside a function, 218 on data.
* **Right, in all three bins:** 12 interrupt names, 53 pool slot names, 26 "return 0" names and all 151 fault code switch names. So the switches seen in ECUFlash do belong to the codes they name.
* **Replaced: 139.** 91 function names, 40 names inside a function (now `mid_...`), 8 names of data.
* **Worst cases:** `avcs_control__...` (`0x031DEA`..`0x031EAE`) is the closed-loop fuel model; `fuel_system_init` (`0x00FC04`) stops the program for reflashing; `stack_frame_setup` (`0x002EDC`) starts a task; `ipw_output_pack` (`0x02EE78`) clears kept bytes; `sensor_dtc_dispatch` (`0x07CCD0`) sets the injector codes; `evap_workspace_init` (`0x0665C0`) belongs to the front O2 sensor check.
* **Task times in the old names were wrong**: task 8 runs every 4 ms and task 9 every 8 ms (item 403), not 20 ms.
* **Limit:** the function contracts are one reader's summary of short code; 15 of them were run in the emulator, 12 empty ones and jumps were checked by rule, the others come from the listing or from an earlier trace. Older prose may still use the old names.
* In Ghidra: run `RetireStaleLabels.java` first, then the import script.

---

## 432. The 55 single numbers named "Map Switching" and "Timing Blend" do not switch maps; what each one does is now listed — **ANSWERS plan row 242; 2026-12-30; SINGLE READER; COMPARED WITH THE CODE, THREE ROUTINES EMULATED**

Trace: `disassembly/analysis/definition_single_names_trace.txt`. Emulation: `scripts/trace/emu_definition_single_names.py`. List: `docs/definition-names-checked.md`.

* **No number of these two groups in ECUFlash chooses between the Cruise and Non-Cruise maps.** They belong to five small timing functions: a 4 degree timing after an idle load change, a timing cap that never starts, the pull on a clutch lift, coasting and after-start timing, and the smoothing of base timing.
* **21 of the 55 can change something on this car**, 34 cannot. None was changed by any of the ROMs in `rom/`.
* **Examples:** "MAF/Load Threshold" is 2 km/h; "Ratio Minimum Bound" is a coolant temperature; "Timing Blend IAT Threshold A" is an upper limit in degrees of timing; "SI-Drive Mode Threshold" is a timing of 4 degrees.
* **Other single numbers:** the idle, boost and rev limit names fit the code. "CL to OL Enrichment Threshold (MAF)" (`0x0CCDA0`) is only the first cell of a table that is defined properly elsewhere.
* **Nothing to do for the tune.** Renaming waits for the owner (`docs/definition-renames.md`, section E).

---

## 433. "Tau Input A Rising Load Activation" has no load axis: its rows are three coolant tables, and only rows 2 and 3 are used; the other 112 fuel tables have the right axes — **ANSWERS plan row 243; 2026-12-30; SINGLE READER; EMULATED ON THREE ROMS**

Trace: `disassembly/analysis/definition_fuel_tables_trace.txt`. Emulation: `scripts/trace/emu_definition_fuel_tables.py`, tool `scripts/trace/definition_tables.py`. List: `docs/definition-names-checked.md`.

* **`0x0CD6E6`, extra fuel when load rises.** ECUFlash shows coolant against engine load. The code never looks at load here. Row 2 is used in normal driving (tumble valves open), row 3 while both tumble valves are shut, row 1 never. **An edit meant for "high load" (row 3) works at every load, but only with the valves shut; the edit of row 1 in 20.18 and later (3.4 to 2.9) does nothing.**
* **Its three "Engine Load" numbers belong to the exhaust temperature estimate** (record `0x0AC5F8`). The tune changed them from 2 / 4 / 8 to 1.4 / 3 / 8. No harm: that estimate changes nothing in 20.19c/e (item 409). This also explains the three "undefined tables changed by the tune" of item 369.
* **The four "Falling Load Activation" tables** are factors by coolant, not switch-on limits; valves open or shut chooses the pair.
* **Wrong number shown:** `0x0CC830` (half the real value; test-mode connector only). `0x0CC4A4` was known.
* Names that do not fit are marked in the list; proposals are in `docs/definition-renames.md`, section G.

**For tuning load-rise fuel: warm engine, row 2 only.** Not tried on the car.

---

## 434. All 58 timing and knock tables in ECUFlash have fitting names and axes; which of the A and B tables is used is now settled — **ANSWERS plan row 244; 2026-12-30; SINGLE READER; EMULATED ON THREE ROMS**

Trace: `disassembly/analysis/definition_timing_tables_trace.txt`. Emulation: `scripts/trace/emu_definition_timing_tables.py`. List: `docs/definition-names-checked.md`.

* **"Base Timing Idle A" is for closed tumble valves, "B" for open ones** (warm engine). "In-Gear" and "Neutral" are right.
* **"Timing Compensation Imm. ... A (ECT)" is for a closed throttle, "B" for an open one.** "Cruise" and "Non-Cruise" are right.
* **"Per Cylinder A" to "D" are the four firing slots in order.** Slot 0..3 = cylinder 1..4 (item 441).
* **Numbers shown are right**, except 5th gear timing (`0x0D5454`), which has no effect because the code multiplies it by 0 (item 297).

The "Map Switching" and "Timing Blend" single numbers are item 432. Nothing here needs a log.

---

## 435. The other 71 tables in ECUFlash have fitting names and axes apart from the two "Duty Correction" ones; after a rev cut, fuel also waits for boost to drop under 9.67 psi — **ANSWERS plan row 245; 2026-12-30; SINGLE READER; EMULATED ON THREE ROMS**

Trace: `disassembly/analysis/definition_other_tables_trace.txt`. Emulation: `scripts/trace/emu_definition_other_tables.py`. List: `docs/definition-names-checked.md`.

* **Boost, wastegate, throttle, idle, cam, fan, gear and sensor tables:** all axes and shown numbers agree with the code. Only "Intake Duty Correction A" and "Exhaust Duty Correction A" are named wrong (item 112).
* **Rev limit:** once fuel is cut, it comes back only when engine speed is under the resume limit **and** manifold pressure is under "Rev Limit Fuel Resume (Boost)" (`0x0CC518`, 9.67 psi boost). At high boost the cut therefore lasts until boost has fallen, not just 20 rpm. Same in stock and in every ROM here; the launch limit uses the same release.
* **Engine torque tables:** A and C are for Cruise, B and D for Non-Cruise; C and D count only as IAM falls.
* **Idle speed target:** A just after the start, C when driven and warm, D when driven and still cold. All four hold the same values in 20.19c/e.

Optional log: byte `0xFFFF7CB8` (1 = rev cut active) with manifold pressure. Rows 243 to 245 together: 242 tables checked, 13 with a wrong name or axis.

---

## 436. 25 of the tune's 123 table edits do nothing; from 4th gear up the 350 torque limit keeps the last boost column out of use — **ANSWERS plan row 246; ADDS to items 120, 126 and 417; 2026-12-30; SINGLE READER; EMULATED ON THREE ROMS; ONE PART SEEN IN A LOG**

Trace: `disassembly/analysis/tune_edits_trace.txt`. Emulation: `scripts/trace/emu_tune_edits.py`. List: `docs/tune-edits.md`.

* **Method:** each changed table was put back to stock on its own; the code that reads it ran on both versions with the same inputs.
* **Boost by gear:** "Requested Torque Limit A" is 350 in gears 4 to 6 (stock 500) and the last boost column is 360. In 20.19c at full pedal the target is 20.0 psi in 4th and up against 22.0 in 1st to 3rd at 4000 to 4800 rpm; the log of 2026-08-08 shows the same step (22.4 to 20.4). In 20.19e the targets are equal from 3200 rpm, but the first duty is still 5 points lower from 4400 rpm.
* **Also held back:** 75 of 195 "Max Wastegate Duty" cells are above the 80 % cap; the MAF limit is above the end of the MAF curve; the boost-limit fuel cut is blocked by P0108 (item 418).
* **No effect:** 25 edits, among them the "KCA Additive B" fuel maps, "CL Fueling Target Compensation B", the 5th gear timing table, the delay tables whose delay is 0, and "Rev Limit Off (2)". Two are only rounding by the editor.

Emulation shows that a result changes, not by how much on the road.

---

## 437. Six hidden switches of the factory software (fixed wastegate duty, target boost, plate, enrichment, injection angle, vapour valve) are never set: no code writes them — **ANSWERS plan row 247; ADDS to items 126, 130 and 402; 2026-12-30; SINGLE READER; EMULATED ON THREE ROMS**

Trace: `disassembly/analysis/cells_without_writer_trace.txt`. Emulation: `scripts/trace/emu_cells_without_writer.py`. New tool: `scripts/trace/ram_writers.py` (writers of every RAM byte, including writes through pointers and helpers).

* **Row's cells:** nine of eleven have a writer. `[72A3]` and `[727C]` have none.
* **Whole ROM:** 14,241 bytes are read, 179 of them have no writer. 34 of those are six switches and their values: byte `[5D00]` = 90 would fix the wastegate duty, `[5D03]` the target boost at 1260 mmHg, `[6A27]` the vapour valve, `[72A3]` the injection angle; `[844C]` 1 to 3 the throttle plate; `[79C6]` 1 or 2 the open loop enrichment.
* **On the car:** reset clears them and nothing sets them, so the normal code always runs. Over CAN the ECU takes no write except reset, so a scan tool cannot set them either. They are probably left from the maker's test bench (inferred).
* **For a patch:** these are ready-made entry points in stock code. Fixing the throttle plate or the wastegate this way skips the normal limits after the map; not a recommendation.

The other 145 bytes are buffers and indexed tables, sorted by reader and place only. A search like this is a lower bound.

---

## 438. 46 older notes use 614 names that later traces replaced; each now says so at the top — **ANSWERS plan row 248; FOLLOWS items 406, 419 to 423, 430 and 431; 2026-12-30; TEXT CHECK, NO ROM CLAIM**

Trace: `disassembly/analysis/old_names_in_notes_trace.txt`. Check: `scripts/trace/emu_old_names_in_notes.py`. Tool: `scripts/mapping/old_names_in_notes.py`.

* **Notes:** the 55 older notes in `disassembly/analysis/` now open with a list of address, old name and settled name, plus the main cells they mention. Their own text is unchanged.
* **Reference docs:** 333 old names next to their address in `docs/undefined-tables.md`, `docs/ssm-ids.md` and `docs/constants/` were replaced in place.
* **The usual misreadings:** `[63F8]` is engine load, not air temperature; `[65FC]` is speed, not load; `[620C]` is manifold pressure, not airflow; `[69F0]` and `[69FC]` are the vapour valve, not temperatures; `[65F6]` means engine stopped, not closed loop.
* **After a new batch of labels:** run `python3 scripts/mapping/old_names_in_notes.py --apply`.

Wrong reasoning that does not print an old name beside its address is not found by this.

---

## 439. 415 unnamed cells of the fuel and timing code now have names — **ANSWERS plan row 249; FOLLOWS items 419 to 423; 2026-12-30; SINGLE READER; STORES EMULATED**

Trace: `disassembly/analysis/cells_fuel_timing_names_trace.txt`. Emulation: `scripts/trace/emu_cells_fuel_timing_names.py`. New tool: `scripts/trace/cell_origin.py` (says whether a stored value is a copy, a table result, a constant or a count).

* **Done:** 415 of 502 cells or small groups in `0x02E000`..`0x046FFF`. Most are work cells of functions already traced; their names say which table or cell they come from.
* **New channels worth knowing (all optional):** f32 `0xFFFF73B4` = total transient fuel, f32 `0xFFFF7C50` = boost error used by tip-in, f32 `0xFFFF78B8` = rear O2 target in volts, f32 `0xFFFF7B44`..`7B50` and `0xFFFF8088`..`8094` = idle fuel and timing trims per firing slot.
* **Not named:** anti-theft cells, on purpose, and about 60 work bytes whose stores do not show a purpose.

A name here describes the store. The runs use random states, so a rare path can be missed.

---

## 440. 331 functions that had a trace but no name now have one — **ANSWERS plan row 250; FOLLOWS items 107 to 439; 2026-12-30; SINGLE READER; STORES RUN**

Trace: `disassembly/analysis/names_for_traced_functions_trace.txt`. Emulation: `scripts/trace/emu_names_for_traced_functions.py`.

* **Done:** 331 short names, from the start values of nearly every block to the inner entries of the shift routines. A listing now reads without looking addresses up.
* **Left without a name:** about 100 functions of the anti-theft and access-lock code (on purpose), two stack-pointer helpers, and 62 with an older name that was not judged here.
* **Two census entries are not code:** `0x0A9D78` and `0x0A9F5C` are bytes of the lists before `0x0AA3E4`.
* No lever for the tune. Nothing here needs a log.

A name is a summary. Where it matters, read the trace of the function.

---

## 441. The slot with up to 1.05° more timing than the log shows is cylinder 4 — **ANSWERS plan row 251; CLOSES the open point of items 411, 225 and 156; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/fourth_firing_slot_trace.txt`. Emulation: `scripts/trace/emu_fourth_firing_slot.py`.

* **Slot 0, 1, 2, 3 = cylinder 1, 2, 3, 4** for final timing (`0xFFFF7E90`, `7E94`, `7E98`, `7E9C`), coils, injectors and the idle trims. Found by letting one coil fail and reading which misfire counter (P0301 to P0304) the ROM raises.
* **Cylinder 4 gets the extra timing:** 1.05° at 1600 rpm and load 1.0 and at 4000 rpm and load 1.8. The log shows cylinder 1. Factory setting, unchanged in the tune.
* **Knock cells count differently:** byte `0xFFFF81AC` and the groups at `0xFFFF81D0` and `0xFFFF81B6` are in firing order, 0, 1, 2, 3 = cylinder 1, 3, 2, 4.
* **Optional log:** f32 `0xFFFF7E9C` beside the normal timing shows cylinder 4.

Rests on an invented speed trace in which a misfire slows the crank during its own power stroke. The coil wiring is not in the ROM.

---

## 442. 39 statements in the tuning notes were no longer true; the 5th gear timing filled in for 20.17 never did anything — **ANSWERS plan row 252; ADDS to items 417, 436 and 438; 2026-12-30; SINGLE READER; KEY POINTS EMULATED**

Trace: `disassembly/analysis/docs_against_findings_trace.txt`. Emulation: `scripts/trace/emu_docs_against_findings.py`.

* **Where:** a table "No longer true" in `ol-fueling`, `transient-fuel`, `knock`, `avcs`, `pedal-throttle`, `turbo-character`, `channel-index` (top) and `open-issues` (end).
* **5th gear timing:** `open-issues.md` counts it as part of the 20.17 fix against knock at 17 psi. It is multiplied by 0, so that pull runs without it. The base map is the table that would take timing out there, in every gear.
* **Open loop fuel:** the rule "change all three maps" is now "change KCA Alternate Mode"; the other two are never read.
* **Torque limit A** is 350 in gears 4 to 6, not 500 everywhere.
* **6400 rpm row of the pedal map:** 350 at full pedal in 20.19e. Two notes still called it part of the soft rev cut.
* **Speed:** the logged speed is the measured one. The ECU uses 10 km/h instead with a stored speed sensor code or a network fault.

Not checked: statements about the drives, and `tune-state`, `boost-control`, `cruise-tables`, `injector-rescale` line by line.

---

## 443. One list of what only a car log can settle: six drives and eight parked reads — **ANSWERS plan row 253; COLLECTS items 106 to 442; 2026-12-30; SINGLE READER; TYPES CHECKED AGAINST THE CODE**

List: `docs/car-log-list.md`. Paste-ready channels: `logs/logcfg_car_groups.txt`. Both come from `scripts/trace/car_log_groups.py`. Trace: `disassembly/analysis/car_log_list_trace.txt`. Check: `scripts/trace/emu_car_log_list.py`.

* **Do drive A first,** two full-throttle pulls in 3rd and 4th. Byte `0xFFFF9707` turning 1 while the wastegate duty drops to 0 would prove items 358 and 418 on the car.
* **Each group fits in one request** beside today's `logcfg.txt`: 34 bytes at most, 38 are free.
* **Each row says what the answer means,** so a log can be read without looking the item up.
* Left out: questions that change nothing for the tune, such as switch wiring and stalk voltages.

None of these channels has been tried on the car. Check that the first values are plausible before trusting a group.

---

## 444. 1231 more RAM cells of the sensor and message code have a name: who writes it and what kind of value — **ANSWERS plan row 254; METHOD OF item 439, by one rule; 2026-12-30; SINGLE READER; MECHANICAL**

Trace: `disassembly/analysis/cells_sensor_messages_trace.txt`. Rule: `scripts/trace/cell_names.py`. Check on fresh random states: `scripts/trace/emu_cells_sensor_messages.py`.

* **What a name says:** `<writer>_<kind>_<address>`. Kinds here: 548 work, 325 out, 166 copy, 57 table, 56 count, 26 clear, 15 flag, 15 limit, 13 timer, 10 lag.
* **What it does not say:** no physical meaning. It is a signpost to the writer. If an older trace states what is stored, the comment quotes it.
* **404 cells are read by another function,** the rest are scratch or memory of their own writer.
* 24 cells of the anti-theft and access-lock code stay without a name on purpose.

* **Ghidra import script:** with these labels it would have needed about 68,000 constants in one Java class; the limit is 65,535 and it would not have compiled. The labels now sit in nested classes, and `sync_decoded_labels.py` stops if a class gets too large. There is no Java compiler here, so the script was **not** compiled; look at Ghidra's console at the next import.

Readers that use a pointer or a table are not seen. No lever.

---

## 445. 1340 more RAM cells of the throttle, idle, boost and cam code have a name: who writes it and what kind of value — **ANSWERS plan row 255; METHOD OF item 439, by one rule; 2026-12-30; SINGLE READER; MECHANICAL**

Trace: `disassembly/analysis/cells_throttle_boost_cams_trace.txt`. Rule: `scripts/trace/cell_names.py`. Check on fresh random states: `scripts/trace/emu_cells_throttle_boost_cams.py`.

* **What a name says:** `<writer>_<kind>_<address>`. Kinds here: 466 work, 421 out, 157 copy, 101 table, 62 count, 59 limit, 36 clear, 18 flag, 15 timer, 5 lag.
* **What it does not say:** no physical meaning. It is a signpost to the writer. If an older trace states what is stored, the comment quotes it.
* **532 cells are read by another function,** the rest are scratch or memory of their own writer.
* 226 cells of the anti-theft and access-lock code stay without a name on purpose.

Readers that use a pointer or a table are not seen. No lever.

---

## 446. 669 more RAM cells of the self-tests at 0x070000 to 0x083FFF have a name: who writes it and what kind of value — **ANSWERS plan row 256; METHOD OF item 439, by one rule; 2026-12-30; SINGLE READER; MECHANICAL**

Trace: `disassembly/analysis/cells_self_tests_first_trace.txt`. Rule: `scripts/trace/cell_names.py`. Check on fresh random states: `scripts/trace/emu_cells_self_tests_first.py`.

* **What a name says:** `<writer>_<kind>_<address>`. Kinds here: 273 out, 230 work, 80 copy, 28 count, 26 timer, 17 table, 6 lag, 5 clear, 2 limit, 2 flag.
* **What it does not say:** no physical meaning. It is a signpost to the writer. If an older trace states what is stored, the comment quotes it.
* **322 cells are read by another function,** the rest are scratch or memory of their own writer.
* 4 cells of the anti-theft and access-lock code stay without a name on purpose.

Readers that use a pointer or a table are not seen. No lever.

---

## 447. 1292 more RAM cells of the self-tests from 0x084000 and the driver code have a name: who writes it and what kind of value — **ANSWERS plan row 257; METHOD OF item 439, by one rule; 2026-12-30; SINGLE READER; MECHANICAL**

Trace: `disassembly/analysis/cells_self_tests_second_trace.txt`. Rule: `scripts/trace/cell_names.py`. Check on fresh random states: `scripts/trace/emu_cells_self_tests_second.py`.

* **What a name says:** `<writer>_<kind>_<address>`. Kinds here: 557 out, 504 work, 121 copy, 45 count, 22 clear, 22 table, 12 timer, 4 limit, 3 flag, 2 lag.
* **What it does not say:** no physical meaning. It is a signpost to the writer. If an older trace states what is stored, the comment quotes it.
* **592 cells are read by another function,** the rest are scratch or memory of their own writer.
* 75 cells of the anti-theft and access-lock code stay without a name on purpose.

Readers that use a pointer or a table are not seen. No lever.

---

## 448. The RAM cells without a direct store have a name now: 275 kept values, table elements and message bytes — **ANSWERS plan row 258; COMPLETES items 439 and 444 to 447; 2026-12-30; SINGLE READER; MECHANICAL**

Trace: `disassembly/analysis/cells_without_store_trace.txt`. Emulation: `scripts/trace/emu_cells_without_store.py` (5 checks, all PASS).

* **41 kept values:** stored through the guarded write `0x0BDBCC`. The value is at the address, its check word at +4.
* **92 table elements** and **40 bytes of received messages,** both stored through a pointer. The receive table `0x063690` gives frame and byte number, so the names say `can_501_byte_3_5F7C`.
* **85 cells with a known writer** that the earlier items missed, 22 of them converter channels `[4024]`..`[4062]`.
* **17 cells with no store found.** Two are dead copies, the rest are filled by hardware or through pointers (inferred).
* **Corrected by item 449:** this item missed 311 cells that sit right behind a named one.
* **Exception:** cells of the anti-theft and access-lock code stay without a name on purpose.

Names state the writer and the kind of value, not a meaning. No lever.

---

## 449. Small open questions are answered in place; item 448 had missed 311 cells — **ANSWERS plan rows 259 and 260; CORRECTS item 448; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/small_open_questions_trace.txt`. Check: `scripts/trace/emu_cells_without_store.py` (5 checks, all PASS).

* **18 earlier items** now carry the answer next to their "not established" line. Nearly all had been answered later without a note.
* **New:** `0x016776`, which clears the network fault byte `[5E40]`, runs only for "clear codes". `[67EE]` counts 1.024 s steps since cranking ended.
* **Correction to item 448:** it took cells right after a named cell for a part of it, and left out cells that the fuel pump code reads because that code lies between lock functions. 311 more cells have a name now, and 17 cells changed from "work" to "out" because another function reads them.
* **What stays open** needs the car (`docs/car-log-list.md`), a wiring diagram, or a chip's data sheet.

No lever.

---

## 450. 42 tables have declared limits that are too narrow; nothing was clamped so far — **ANSWERS plan row 261; ADDS to docs/verification-status.md section 5; 2026-12-30; SINGLE READER; DATA ONLY**

Trace: `disassembly/analysis/editor_limits_trace.txt`. Check: `scripts/trace/emu_editor_limits.py` (5 checks, all PASS). List: `docs/editor-limits.md`.

* **No damage found:** in none of the 20 ROMs does a cell sit on a limit where stock was outside it.
* **The limits did not stop earlier edits.** 14 tables hold tune values outside them, such as Target Boost 22.0 psi with a declared 19.34. The statement that the editor clamps on write (`docs/verification-status.md`) is therefore unproven.
* **Until the limits are fixed,** read a cell once more after editing one of these tables: Rev Limit (declared 0 to 2000 rpm), Target Boost, the CL/OL delays, the knock correction ranges, Idle Speed Stability.
* **Proposed limits** for each scaling are in the list. The definitions belong to ECUFlash and were not changed.

What ECUFlash does with such a cell was not tried.

---

## 451. All axis names and units fit the cells that feed them, except the one "Engine Load" axis already known — **ANSWERS plan row 262; COMPLETES items 432 to 435; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/axis_units_trace.txt`. Check: `scripts/trace/emu_axis_units.py` (4 checks, all PASS).

* **198 axes measured:** name, unit, conversion and range fit the RAM cell that arrives at the lookup.
* **One wrong axis:** "Engine Load" on "Tau Input A Rising Load Activation" (`0x0CD6E6`). Its rows are three coolant tables picked by driving mode (item 433).
* **12 axes have no RAM cell** at the lookup, each for a known reason (never read, sensor voltage passed directly, row = gear).

No lever.

---

## 452. One page now says what the ROM work means for the tune: `docs/findings-for-the-tune.md` — **ANSWERS plan row 264; SUMMARY of items 106 to 451; 2026-12-30; SINGLE READER; NO NEW FINDING**

Trace: `disassembly/analysis/findings_page_trace.txt`. Check: `scripts/trace/emu_findings_page.py` (4 checks, all PASS).

* **First on the page:** the boost-limit fuel cut cannot act (items 358, 418); 20.19c asks for boost right at the P0108 limit; 4th gear and up asks for 20 psi, not 22 (436); 25 edits do nothing (436).
* **Then** what to know before an edit, the injector swap numbers, odd log values and what they are, signs on the car, flashing.

Every line carries its item number. Linked from `docs/README.md`.

---

## 453. `CLAUDE.md` brought up to date: about 25 statements were behind the findings — **ANSWERS plan row 265; CORRECTS `CLAUDE.md`; 2026-12-30; SINGLE READER; NO NEW FINDING**

Trace: `disassembly/analysis/claude_md_trace.txt`. Check: `scripts/trace/emu_claude_md.py` (4 checks, all PASS).

* **Could mislead before:** the boost-limit cut (it cannot come in 20.19c/e, items 358 and 418), the "hold controller" (it is cruise control), `[68F4]`, `[7AE4]`, `0x0357C8`, `[8EDC]`, and the "Map Switching" numbers.
* **Coverage:** 95.7 % of the code is read, not 26 %. The text now says that read is not the same as proven on the car.
* **Added:** a pointer to `docs/findings-for-the-tune.md` and six newer tools.
* **Left alone:** the working rules, the flash-safety text and everything the owner wrote.

Not tried: what the file says about Ghidra, Windows and the ECUFlash sync.

---

## 454. The launch limiter on one page: above 9.67 psi boost the cut does not let go, whatever the rpm — **ANSWERS plan row 268; BRINGS TOGETHER items 108, 216, 223, 282, 300, 323, 388, 435; 2026-12-30; SINGLE READER; EMULATED ON ALL ROMS WITH THE PATCH**

Trace: `disassembly/analysis/launch_limiter_all_trace.txt`. Emulation: `scripts/trace/emu_launch_limiter_all.py` (4 checks, all PASS). Table: `docs/rev-limit-patch.md`.

* **Works** under 8.05 km/h, clutch in or out: cut at 4000 rpm, fuel back under 3980.
* **Boost over 9.67 psi:** once cut, fuel stays off at any rpm until boost has fallen.
* **Does not work** when a speed or network fault has fixed the speed at 10 km/h: then 6700.
* **70 s limit:** also counts when rpm swings around 4000. A steady 3990 does not start it, but 2600 to 4000 rpm is cut after 300 s.
* **20.9 and 20.10** also had flat-foot shifting: 4700 rpm with the clutch in while moving. It is off since 20.12.

Optional log: `0xFFFF7CB8` with rpm, boost and speed during a launch.

---

## 455. The last 688 unread functions outside the lock code: getters, setters, interrupt entries and empty stubs; the network chip's start-up test is switched off — **ANSWERS plan rows 269 and 270; 2026-12-30; SINGLE READER; EMULATED**

Trace: `disassembly/analysis/small_functions_trace.txt`. Emulation: `scripts/trace/emu_small_functions.py` (3 checks) and `scripts/trace/emu_can_setup_leftovers.py` (4 checks), all PASS.

* **`0x005C84`** sets up the network chip and its 19 message slots. Its slot test runs byte `0x0C00F4` times, and that byte is 0, so `[413C]` can never show a fault.
* **685 functions of up to 12 instructions** were each run. None makes a decision beyond "is this byte 1". Every name that states an address agrees with the run.
* **`0x0038F4`, `0x003B2A`:** kernel helpers. Only start mode 0 has tasks, all 13.
* **Coverage:** outside the lock and key code, every function the census finds is now listed in a trace.

Named 52 functions (cluster `small_functions`). No lever. Nothing here needs a log.

---

## 456. Five notes checked against the findings: duty is cut by two learned knock cells under −2.0 with IAM under 0.5, not after a "delay" — **ANSWERS plan rows 271 and 272; CORRECTS `docs/boost-control.md`, `docs/cruise-tables.md`, `docs/open-issues.md`; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/notes_boost_cruise_trace.txt`. Check: `scripts/trace/emu_notes_boost_cruise.py` (4 checks, all PASS).

* **Knock switch-off of boost:** needs IAM under 0.5 and at least two cells of the learned knock table (FLKC) under −2.0. `0x0C0BAD` = 2 is that count; its name in ECUFlash says "Delay". Same as item 126; the page still had the old text.
* **Cruise maps:** 2.0 s to enter, 3.0 s lockout. 20.19e has the same Cruise / Non-Cruise counts as 20.19c.
* **`docs/open-issues.md`:** the start order of the timing integrator is no longer open (item 120). Whether it ever leaves 0 on the car still needs a log of `0xFFFF7FBC`.
* **No change:** `docs/injector-rescale.md` is up to date. `docs/tune-state.md` is the owner's history and was left alone.

Limit: `docs/tune-state.md` was searched, not read line by line.

---

## 457. How long the slow things take: a full key-off save 1.3 to 2.5 s, a background round about 1 ms, one crank count is half a turn — **ANSWERS plan row 273; CLOSES open points of items 227, 267 and 365, part of 269 and 372; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/slow_things_trace.txt`. Emulation: `scripts/trace/emu_slow_things.py` (4 checks, all PASS), on the new `scripts/trace/whole_ecu.py`, which runs all task lists in order and at their rates.

* **Save of the misfire tables at key-off:** one cell every 8 ms. All 156 cells take 1.3 s, or 2.5 s if the chip is slow. Pulling the battery sooner only loses cells not yet written.
* **Cold restart without spark (item 227):** the count is half a crank turn, so 2 turns below −15 °C and 1.5 turns up to −3 °C.
* **Background round:** 18,709 instructions, 0.3 ms at best, about 4 ms at 7000 rpm if an instruction takes two clocks.
* **Processor load** is at least 22 % at idle and 44 % at 7000 rpm. The 80 MHz clock is from the data sheet, not from the ROM.
* **Not established:** the wait of the outside watchdog before a restart. The start-up list itself is 1 to 2 ms.

---

## 458. The 350 torque limit is the only reason 4th gear and up ask for less boost: the whole program run from pedal to duty — **ANSWERS plan row 267; CONFIRMS item 436 by a second way; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/torque_limit_350_trace.txt`. Emulation: `scripts/trace/emu_torque_limit_350.py` (6 checks, all PASS), with every task list running (`scripts/trace/whole_ecu.py`).

* **20.19c, full pedal, 4400 rpm:** 3rd gear asks for 22.3 psi with 73 % duty, 4th to 6th for 20.3 psi with 71 % (at 745 mmHg outside).
* **Proof of the cause:** the same ROM with "Requested Torque Limit A" (`0x0F9788`) at 500 in all gears gives 4th exactly the numbers of 3rd. No other limit is involved.
* **20.19e:** the target is the same in all gears (18.3 psi); 4th starts with about 5 points less duty.
* **Half pedal and stock:** no difference between gears.
* **Fixed on the way:** `whole_ecu.py` switched off only the first 90 of 196 code slots in its ROM copy; now all.

Limit: made-up constant sensor values, so the boost feedback does not settle.

---

## 459. The whole program confirms it: in the tune P0108 comes 0.58 s after overboost and the fuel cut never does; in stock P0108 also ends the cut, 32 ms after it began — **ANSWERS plan row 266; CONFIRMS item 418 by a second way and ADDS the stock case; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/p0108_second_proof_trace.txt`. Emulation: `scripts/trace/emu_p0108_second_proof.py` (7 checks, all PASS), every task list running (`scripts/trace/whole_ecu.py`), the pressure given as a converter count.

* **20.19c and 20.19e, step to 25.9 psi of boost:** P0108 and wastegate duty 0 after 0.58 s; no fuel cut in 2.15 s.
* **P0108 is the cause:** with only P0108 switched off in a copy, the cut comes after 2.02 s.
* **The edge** is between 1880 and 1892 mmHg, as item 418 says (1886).
* **New, stock:** above the P0108 limit the cut comes after 2.02 s, P0108 32 ms later, and that ends the cut. So the stock cut holds only between 17.5 and 22.1 psi of boost.
* **After P0108** the ECU uses a stand-in pressure (1729 mmHg here), not the sensor.

Limit: made-up values for the other sensors; never seen on the car. The log that would show it is drive A in `docs/car-log-list.md`.

---

## 460. All 316 emulation checks run again: no finding fell; 7 scripts or lists were out of date and are repaired, 12 stay as they are for known reasons — **ANSWERS plan row 263; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/all_checks_once_more_trace.txt`. Check: `scripts/trace/emu_all_checks_once_more.py` (3 checks, all PASS). New: `scripts/trace/run_all_emulations.py` runs every emulation script and lists what does not pass (about an hour).

* **297 passed** on the state of item 453.
* **7 repaired:** four scripts and lists expected an older census or an old mistake, two pages lacked newer names, one script only needed more than 15 minutes.
* **10 left alone:** they name the 20.19e build of 2026-11-22. With the build in the repo 9 pass; `emu_timing_sum.py` does not, because the knock-advance axes it calls different are equal in that build. **2 more** need an older `stub_classes.json`. The owner chose not to fix these (`docs/exploration/SESSION_2026-12-18.md`).

Limit: a passing check shows agreement with the ROM bytes, not completeness.

---

## 461. The whole program, fed with the car's logs, commands what the car logged — **ANSWERS plan row 274; 2026-12-30; SINGLE READER; confirms items 95, 111, 115, 126, 128 on the car's own data**

Trace: `disassembly/analysis/log_replay_boost_trace.txt`. Checks: `scripts/trace/emu_log_replay_boost.py` (7 log stretches, all PASS), `scripts/trace/emu_fast_emu.py` (4, all PASS). How to use it: **`docs/replay-a-log.md`**.

* **It fits.** 44,550 rows from the logs of 2026-11-20 (20.19c) and 2026-12-09 (20.19e). Middle difference with the pedal down: boost target 0.06 to 0.14 psi, wastegate duty 0.1 to 0.2 %, timing 0.13 to 0.24 degrees, injector time 0.07 to 0.11 ms (the log stores steps of 0.256), commanded mixture 0.01 to 0.05 AFR in 20.19e.
* **Use:** give it an edited `.bin` and it shows what that ROM would have commanded in the same drive. It does not show how the engine would answer: airflow, boost and knock stay as logged.
* **Does not fit:** closed-loop mixture on 2026-11-20 (log 0.4 to 0.9 AFR leaner; probably fuel taken out for tank vapour, `[7A44]`, item 229, inferred), idle timing (0.5 to 3 degrees), lift-off (row 275).
* **After a start** the program adds fuel by `[7A14]`: 0.30 at first, 0 after about 33 s with a warm engine. A replay must run that long first.
* New tool: `scripts/trace/fast_emu.py` runs the whole program about 1000 times faster than before; it was compared with `scripts/sh2e_emu.py` over 1.57 million instructions without a difference.

Limits: AFC and AFL come from the log; IAM is 1.0; knock correction is taken off the logged timing.

---

## 462. Lift-off in the log and in the whole program: the same fuel cuts, the same 20 degree level, the same clutch-lift pull — **ANSWERS plan row 275; 2026-12-30; SINGLE READER; confirms items 113, 122 and 226 on the car's own data**

Trace: `disassembly/analysis/log_replay_liftoff_trace.txt`. Check: `scripts/trace/emu_log_replay_liftoff.py` (6 checks, all PASS). How to use the replay: `docs/replay-a-log.md`.

* **Fuel cut:** 56 of the 57 cuts in 44,550 log rows also happen in the program, 80 % starting within one log row. During the cut timing is within 1 degree in 92 % of the rows. The 20 degree level is "Base Timing Idle Minimum" (item 122).
* **The 7 to 20 degrees missing at a gear change are the clutch-lift pull of item 226, not knock.** With the clutch put in by hand the program follows the log within 0.4 degrees for 0.7 s. FBKC and FLKC are 0 there.
* **The one-row dip to 9 degrees when the pedal comes back** is the cut-exit retard `[8028]` (log 9.0, program 9.08).
* **Power steering load raises the cut and resume rpm by 300.** With the switch on there would be no cut at 2,030 rpm in 5th gear.

Limits: clutch and power steering are not logged. I chose the moment the clutch pull starts; its size and length come from the program. Cuts end up to half a second later in the program in some cases.

---

## 463. Logged injector time is load x fuel x 4.916 + 0.81 ms, on 550,000 log rows — **ANSWERS plan row 276; 2026-12-30; SINGLE READER; confirms item 115 on the car's own data**

Trace: `disassembly/analysis/injector_time_replay_trace.txt`. Check: `scripts/trace/emu_injector_time_replay.py` (4 checks, all PASS).

* **IPW [ms] = 14.7 / FFB x (1 + (AFC + AFL)/100) x load x 4.916 + 0.806** (dead time at 14 V). A straight line through the logs alone gives 4.86 to 5.06 and 0.79 to 0.85 in four logs.
* The program is within 5 % of this in 96 % of the rows; the rest is the per-injector table (-10 to +9 %).
* **IDC is IPW x rpm / 1200**, worked out by the logger, dead time included. Highest on 2026-12-09: 73 %.
* **The low-pulse factor does nothing in normal driving:** it needs a load under 0.12. One row in 534,171.

Limit: battery voltage is not logged. This shows that the ROM uses its dead time, not that the number suits the injectors.

---

## 464. After a cold start the ECU takes up to 20 degrees of timing out for 23 to 61 seconds, until enough air has passed; the program and the log agree — **ANSWERS plan row 277; ANSWERS "is `[7FBC]` ever non-zero on the car" (items 111, 120): yes; CORRECTS the runner of items 461-463; 2026-12-30; SINGLE READER**

Trace: `disassembly/analysis/cold_start_replay_trace.txt`. Check: `scripts/trace/emu_cold_start_replay.py` (9 checks, all PASS).

* **Three starts of the car (2, 15, 35 C) run through the whole program from the first turn of the starter:** timing within 0.2 degrees (middle), mixture 0.02 AFR, injector time 0.08 ms.
* **`0xFFFF7FBC` is the cold-start retard:** full after 7 to 12 s (20.0 degrees; 19.0 at 35 C). Logged timing is then 0 to 4 degrees. It is not knock.
* **It ends by air, not by time:** grams since the start `[63D4]` above table `0x0AAF5C` at the start coolant (980 g at 0 C, 570 at 10, 280 at 20, 210 from 50). Then timing comes back in 20 to 25 s. A start above 70 C has none. Same in stock.
* `[7FBC]` itself is not in the logs. It is inferred: without it the program is 20 degrees off.
* **`[6354]` is the coolant at the start,** on the car too: twelve starts fit the table with that value, none with the running coolant.
* **Runner corrected:** crank step numbers, injector busy bytes, idle adjustment default, start coolant. Checks of 461 to 463 pass again.

Not tested: closed loop and learning permission (AFC and AFL are fed in from the log).

---

## 465. Full pedal on one page: which table is in charge at each engine speed and gear — **ANSWERS plan row 278; CONFIRMS items 126, 436 and 442 with the whole program; 2026-12-30; SINGLE READER; EMULATION ONLY**

Page: `docs/full-pedal-limits.md`. Trace: `disassembly/analysis/full_pedal_limits_trace.txt`. Check: `scripts/trace/emu_full_pedal_limits.py` (6 checks, all PASS).

* **Torque request:** the Sport map in 2nd and 3rd; "Requested Torque Limit A" (350) from 4th up, to about 6000 rpm.
* **Boost target, mixture, timing:** always "Target Boost_", "Primary Open Loop Fueling (KCA Alternate Mode)", and base timing + "Knock Correction Advance Max".
* **Duty with boost 5 psi short:** 80 (the cap) at 2400 to 3200 rpm in 3rd. Above that "Max Wastegate Duty_" in 20.19c in 3rd (73 to 75 %) and in 20.19e in 4th (65 %).
* **20.19c lets go early:** request 360 at 6000 rpm, 215 at 6200, 70 at 6400. 20.19e holds 350 to 6400.

Limit: boost and airflow are put in. This is what the ECU asks for. No log here has a full-pedal pull on 20.19e above about 3400 rpm.

---

## 466. The launch limiter in the whole program: 4000 / 3975 rpm at a standstill, no release above 9.67 psi, and nothing but fuel is cut — **ANSWERS plan row 279; CONFIRMS item 454 by a second way; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/launch_whole_program_trace.txt`. Check: `scripts/trace/emu_launch_whole_program.py` (8 checks, all PASS).

* Pedal down, standing: cut at 4000 rpm, fuel back at 3975, with the clutch switch on or off. At 12 km/h the next cut is at 6700.
* **With boost held at 12 psi the cut does not let go,** down to 1000 rpm. Back under 9.67 psi, fuel returns within 50 ms.
* **All four injectors or none.** Timing (19 degrees), throttle request, boost target and wastegate duty (74 %) stay as at full pedal.

Limit: how fast the engine speeds up and slows down is made up, and boost is put in by hand.

---

## 467. One sensor fails at a time, in the whole program: the code, the time and what the engine does — **ANSWERS plan row 280; CONFIRMS items 228 and 300 by a second way, NARROWS item 300 for the tumble valve sensors; 2026-12-30; SINGLE READER; EMULATION ONLY**

Page: `docs/sensor-failures.md`. Trace: `disassembly/analysis/sensor_failures_trace.txt`. Check: `scripts/trace/emu_sensor_failures.py` (10 checks, all PASS; 20.19e, 20.19c, stock).

* **Throttle plate sensor, either one:** motor off and fuel cut after 24 ms. **Pedal sensor, either one:** pedal held at 15 %, motor stays on.
* **MAP sensor:** wastegate duty 0 after 0.6 s, and it stays 0.
* **Tumble valve position sensor:** at full pedal at most 0.06 s of duty 0, then normal, because the program goes on with the commanded position. This narrows item 300. A motor code on top is item 468.
* **Knock sensor:** FBKC −5.0 and 10.3 degrees less timing at full pedal, not 5: `0x044296` then adds only FBKC. **Knock advance and FLKC are left out of the timing** while their logged values stay as they were.
* **MAF:** load comes from the MAP sensor; at 14.6 psi fuel rises from 13.9 to 16.1 ms.
* **Air pump pressure sensor:** nothing in the tune (codes off); in stock wastegate duty 0.
* **Tool:** `fast_emu.py` can now be fed sensor voltages (`sensors=True`).

Limit: cams, network and heater are not fed. A drifting sensor sets none of these codes.

---

## 468. Six of the 12 tumble valve codes take the boost away: stuck shut (P2006, P2007) and motor line (P2008, P2009, P2011, P2012); the other six do not — **ANSWERS plan row 281; NARROWS items 300 and 348; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/tumble_valve_boost_trace.txt`. Check: `scripts/trace/emu_tumble_valve_boost.py` (7 checks, all PASS; 20.19e, 20.19c, stock).

* **Stuck shut or motor line code:** wastegate duty 0 and FBKC −5.0 for the whole pull, because the valves then stay where cruise left them: shut.
* **Stuck open or sensor code alone:** boost normal. Motor and sensor code together: boost lost.
* **Valve delete:** with the plates out and everything plugged in, nothing changes. With motors unplugged and the codes on (as in the tune) boost can be lost. With the 12 codes off boost was normal in all nine cases.
* **Codes off and the sensor wire at 0 V:** the program believes the valves are always shut and uses those fuel and idle timing tables (item 247).

Limit: where a real valve rests without its motor is not known. **To see it on the car:** bytes `0xFFFF9718` (1 = boost off by this) and `0xFFFF647C` (1 = read as shut) at full pedal.

---

## 469. A sensor plug that drops out for less than half a second sets no code, but the engine feels it: MAP stops the fuel and then doubles it, MAF makes it lean with more timing — **ANSWERS plan row 282; ADDS to items 408 and 467; 2026-12-30; SINGLE READER; EMULATION plus log search**

Trace: `disassembly/analysis/loose_plug_trace.txt`. Check: `scripts/trace/emu_loose_plug.py` (7 checks, all PASS). Tools: `scripts/trace/whole_car.py` (the program with a simple car around it), `scripts/trace/drop_out_search.py` (search in logs).

* **MAP, 20 ms at full pedal:** no fuel for 26 ms, then up to 1.9 times the fuel, normal again after 1.1 s (corrected by item 477; first written as 2.7 times and 1.5 s). Reason: the fuel-film model uses manifold pressure (`[73B0]`, item 408), although load comes from MAF.
* **MAF, 0.1 to 0.4 s at full pedal:** fuel down to 5.0 ms and then to nothing, timing up from 14.4° to 22.9° and 29.4°.
* **Throttle plate sensor:** 28 ms is enough for a code; the motor stays off for the rest of the run. **Pedal sensor:** 0.1 s is a torque dip, 0.4 s a code.
* **In the logs:** none. 9.7 million samples, lowest MAF voltage with the engine running 1.08 V, no MAP drop-out.

Limit: speed, airflow and pressure are held in the run. A drop-out under 40 ms can fall between two log samples.

---

## 470. A sensor that reads a little wrong sets no code; only the MAF voltage changes fuel by much (5 % of voltage is about 17 % of airflow at full pedal), and a wrong MAP reading changes only the boost — **ANSWERS plan row 283; ADDS to item 467; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/sensor_a_little_wrong_trace.txt`. Check: `scripts/trace/emu_sensor_a_little_wrong.py` (7 checks, all PASS).

* **MAF:** ±1.5 % of voltage (0.04 V) is ±3.5 % airflow and fuel at full pedal; ±5 % is −18 / +17 %, with +2.6° / −1.7° timing.
* **MAP:** fuel the same. With the true pressure at the target, a reading 2 % high takes wastegate duty from 63 to 47, 5 % high to 15, 2 % low to 74. So boost ends off by about the error (inferred).
* **Intake air and coolant a few degrees off:** timing only, 1° or less; no fuel at all.
* **Battery reading 5 % low:** 4 % more injector time at cruise, 0.6 % at full pedal.

Limit: errors before the oxygen sensor correction; speed and airflow were held.

---

## 471. The processor is 27 to 35 % full at idle and 38 to 49 % at 7500 rpm; a patch of a few hundred instructions fits in any list — **ANSWERS plan row 284; ADDS to items 403 and 457; 2026-12-30; SINGLE READER; EMULATION, clock counts from chip knowledge**

Trace: `disassembly/analysis/processor_time_left_trace.txt`. Check: `scripts/trace/emu_processor_time_left.py` (4 checks, all PASS). `fast_emu.py` now also counts clocks (`E.c.lo`, `E.c.hi`).

* **Largest user:** the 8 ms lists, 15 to 20 % at any speed. The half-turn list grows from 1 % to 11 %.
* **100 more instructions at 7500 rpm:** 0.4 % in the 30° list, 0.25 % in the 1 ms list, 0.06 % in the half-turn list, 0.03 % in the 8 ms list.
* **Tightest place:** the 30° list has 667 µs per step at 7500 rpm and takes at most about 200.
* **Do not put one long job in the 8 ms list:** half-turn, 4 ms and 8 ms lists have the same priority and wait for each other (inferred from the task records).

Limit: interrupts and task switches are not counted. The live launch patch adds almost nothing: stock and 20.19e differ by less than 1 %.

---

## 472. 2,016 bytes of RAM are free for patches: `0xFFFFB720`..`0xFFFFBEFF` — **ANSWERS plan row 285 and the open note in `docs/allocation.json`; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/free_ram_trace.txt`. Check: `scripts/trace/emu_free_ram.py` (3 checks, all PASS). `fast_emu.py` can now show every byte a run touched (`E.c.seen`).

* **From the bytes, all 20 ROMs:** nothing names an address in the block.
* **By running:** six drives and all 5,095 functions one by one never touch it, except scan-tool routines given a record number that does not exist.
* **It is 0 at every start** and is lost at a restart. Only boot and reflash code uses it, before and instead of the main program.
* **Other gaps are not proven.** `B520`..`B6B3` looks free but is the end of the scan-tool buffer.
* **Before the first patch uses it:** log long `0xFFFFB740`, `0xFFFFB900`, `0xFFFFBC00`, `0xFFFFBEF0` once; all must stay 0.

---

## 473. Knock in the whole program: FBKC and FLKC come back by the clock (560 and 720 ms), most knock in a pull is not learned, and above 6100 rpm nothing new is taken off — **ANSWERS plan row 286; ADDS to items 114, 243 and 410; 2026-12-30; SINGLE READER; EMULATION, FBKC TIMES CONFIRMED BY LOGS**

Trace: `disassembly/analysis/knock_whole_program_trace.txt`. Check: `scripts/trace/emu_knock_whole_program.py` (7 checks, all PASS). Page: `docs/knock.md`, "How knock is answered".

* **Answer within one half turn:** FBKC −1.4°, FLKC −1.01° per knock. **Return by time:** +0.35° every 560 ms and +0.25° every 720 ms; the "Advance Delay" numbers count 8 ms passes. The logs show the same 560 ms.
* **A pull is mostly not learned.** From 1700 to 4400 rpm at load 1.2 to 2.8, while the engine gains more than about 620 rpm/s, byte `0xFFFF7BE2` sends knock to FBKC only. Learned cells are still used.
* **Above 6100 rpm** neither answers in 20.19e (stock: above 6400). A correction already there stays.
* **Four knocks in a row in one cell** wipe the learned table; four more bring IAM from 1.0 to 0. All in a quarter of a second.
* **Reading logs:** FLKC at 0 after a pull does not mean there was no knock. Look at FBKC, and at 6100 rpm and more at neither.

Worth a log: bytes `0xFFFF7BE2`, `0xFFFF8234` and `0xFFFF81BA` beside FBKC in one third-gear pull.

---

## 474. After a MAF edit: AFC + AFL shows the error after a few seconds; AFL needs 20 to 32 s of steady driving in each of its four airflow ranges — **ANSWERS plan row 287; SECOND PROOF of items 111 and 116; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/fuel_learning_maf_trace.txt`. Check: `scripts/trace/emu_fuel_learning_maf.py` (5 checks, all PASS).

* **MAF 5 % wrong, 20.19e:** AFC corrects it within 0.2 to 4.5 s. AFL takes it over at about 0.18 % a second, per airflow range (limits 6, 23 and 40 g/s).
* **Up to 1 % stays in AFC for good.** So read AFC + AFL together, never AFL alone.
* **Full pedal:** AFC is off, the learned value of the range above 40 g/s stays. It is learned only at a steady 40 to 80 g/s in closed loop. After a flash it is 0, so the first full-pedal log
  shows the bare MAF curve; later logs show curve plus that cell.
* **A stored code with byte `0xFFFF9709` = 1 stops all fuel learning;** AFC goes on.

To test a MAF edit: hold each range for 30 s, then read AFC + AFL; note AFL at the start of every full-pedal run.

---

## 475. Idle: timing catches the speed within 0.1 s, the plate follows in seconds; the program settles by itself at the car's 800 rpm, 12° and 2 % throttle — **ANSWERS plan row 288; SECOND PROOF of items 120, 130 and 309; 2026-12-30; SINGLE READER; EMULATION WITH AN ENGINE MODEL, REST POINT AND TIMING CONFIRMED BY LOGS**

Trace: `disassembly/analysis/idle_whole_program_trace.txt`. Check: `scripts/trace/emu_idle_whole_program.py` (5 checks, all PASS).

* **Rest point:** 796 rpm, 12.1°, 2.0 % throttle, 3.7 g/s in the program; 805, 11.5°, 2.0 %, 3.75 g/s in the logs. Speed and timing were not put in.
* **Timing is quick and limited:** +2.6° at 35 rpm under target, at most 16.6°, down to about 4° when too fast. **The plate is slow:** 2 to 10 s, then timing is back at 12°.
* **A/C is announced:** the plate opens 1.26 % at once and makes the dip a third to a half smaller (item 476).
* **Air leaks:** about 1 g/s is taken up, 2.5 g/s is not (about 940 rpm with the plate nearly shut).
* **Tune against stock:** the target is 100 rpm higher; the way it is held is the same.

**Reading logs:** timing steadily away from about 12° at warm idle, or throttle under 1 %, means the idle air is off: leak, dirty plate or wrong MAF.

---

## 476. This car's cam reaches its map: within 1° when steady, 0.24 s behind while moving; timing and fuel do not notice a cam that is short — **ANSWERS plan row 289; CLOSES the log question of items 140 and 413 for steady driving; CORRECTS the start condition named in items 474 and 475; 2026-12-30; SINGLE READER; EMULATION WITH A CAM MODEL, PROVEN ON 17 LOG FILES**

Trace: `disassembly/analysis/cam_whole_program_trace.txt`. Checks: `scripts/trace/emu_cam_whole_program.py` (4 checks, all PASS), `scripts/trace/cam_following_in_logs.py` (logs).

* **Steady:** the logged cam (column `avcs`) is within 1° of the map in the median and within 2° for 95 % of the samples, for every target from 8 to 30°. 2 of 534,000 steady samples are more than 4° short.
* **Moving:** about 0.24 s behind the target.
* **Pulling away:** the cam starts from 0. Mostly on its map in 0.3 to 0.6 s; 8 of 94 starts took 1 to 3 s. The program drives the valve within 0.05 s, so the delay is in the cam or in a wrong learned hold duty. Log f32 `0xFFFF9288` to tell which.
* **No correction:** with the cam short, the program uses the same timing, fuel and boost duty. Base timing assumes the cam is on its map.
* **After a warm start** the base fuel is richer for 45 to 60 s: about 10.4 AFR at 3 s, 12.2 at 15 s, 14.55 from 40 to 60 s (logs; the program gives 11.1 at 5 s, 12.4 at 15 s). Do not judge fuel in the first minute.
* **Correction:** the runs of items 464 to 475 had coolant at start `[6354]` at 0, not 90 °C as 474 and 475 say. Both give the same result from 60 s after the start, so the steady findings stand for an engine running more than a minute. (Item 477: the short transients of item 469 did not, and are corrected there.) The lowest speed with A/C in item 475 is 734 rpm, not 723.

---

## 477. After a start the base fuel is rich for 40 s, and a hot restart (79 °C and up) is richer than a 50 °C start: that is a fixed +30 % in the program, the same as stock — **ANSWERS plan row 290; CORRECTS item 469 (fuel after a MAP drop-out) and one line of 476; ADDS to items 409 and 464; 2026-12-30; SINGLE READER; EMULATION, MATCHES THE MEDIANS OF 33 LOGGED STARTS within 0.9 AFR**

Trace: `disassembly/analysis/after_start_fuel_trace.txt`. Check: `scripts/trace/emu_after_start_fuel.py` (5 checks, all PASS).

| Coolant at the start | 5 s | 15 s | 25 s | 40 s | 60 s |
|---|---|---|---|---|---|
| 0 °C | 7.8 | 9.6 | 10.7 | 12.0 | 12.3 |
| 20 °C | 9.5 | 11.9 | 13.3 | 13.3 | 13.3 |
| 35 °C | 11.6 | 14.2 | 14.3 | 14.4 | 14.3 |
| 65 °C | 13.0 | 13.7 | 14.3 | 14.3 | 14.3 |
| 80 and 90 °C | 10.0 to 10.4 | 11.5 | 12.7 | 14.3 | 14.3 |

(Base fuel in AFR at idle, from the first turn of the starter.)

* **Hot restart:** coolant from 79 °C (`0x0CC234`) and intake air from 0 °C give `0xFFFF7A14` = 0.30 (`0x0CC244`), full for about 10 s, gone before 40 s, at most 0.15 with the pedal pressed a little later. The logs show the jump between 76 and 83 °C.
* **So a rich mixture in the first half minute after a hot restart is asked for by the program.** It says nothing about the injectors or the MAF table.
* **When to judge fuel from a log:** 40 s after a start from 35 °C or more; from colder, only when the engine is warm.
* **Correction of item 469:** a MAP drop-out of 20 ms at full pedal gives up to 1.9 times the fuel for 1.1 s, not 2.7 times. That run was made seconds after a start. Items 467, 470 and 474 were run again: same results, except that a coolant sensor fault costs no timing at cruise.

~~Not explained: two hot restarts in the logs that are leaner or colder-looking.~~ **Explained (item 569):** both were cold starts at 22 and 34 °C; the first rows of those logs still show the coolant of the drive before. Not on the car: starts below 0 °C.

---

## 478. With a turbo that answers, the boost loop reaches its target and overshoots 0 to 2 psi; in 20.19c in 3rd gear it holds boost above the P0108 limit and loses it — **ANSWERS plan row 291; CONFIRMS items 126 and 418 with a closed loop; ADDS to item 240: a speed sensor or network code cuts the pedal above 5100 rpm; 2026-12-30; SINGLE READER; EMULATION WITH A TURBO MODEL SET FROM LOGS**

Trace: `disassembly/analysis/boost_loop_whole_program_trace.txt`. Check: `scripts/trace/emu_boost_loop_whole_program.py` (6 checks, all PASS).

* **The loop is sound.** 20.19e in 3rd and 5th and 20.19c in 5th reach the target and stay within 0.5 psi of it with six different turbos. Overshoot 0 to 2.2 psi; the logs show mostly 0.4 to 1.5.
* **The integral does not wind up while the turbo spools.** It starts close to the target and then takes up −5 to +4 % duty. Its upper limit is +5.
* **20.19c, 3rd gear:** the target of 22.3 psi at 4000 to 4800 rpm is above 36.48 psi absolute. If boost holds it for 0.58 s, P0108 comes and duty goes to 0, again and again: with 4 of 6 turbos in the run. Not at 13.5 psi outside, not with the target 4 % lower, never in 20.19e. On the car the longest time over 36.0 psi was 0.28 s, the highest reading 36.54.
* **Speed sensor code (`0xFFFF9704` = 1) or network code (`0xFFFF971C` = 1):** the program reads a full pedal as 54 % at 5400 rpm and 20 % from 5800 rpm, in every gear, stock too. A car that suddenly stops pulling above 5200 rpm may have one of these codes.

Limit: how fast boost comes is put in from the logs. So this does not say what the 80 % cap costs in spool.

---

## 479. Rolling into full pedal: closed loop ends at load 0.9, the enrichment takes up to 0.7 s, and the load-change fuel covers the gap, so the tune asks for no lean moment — **ANSWERS plan row 292; CONFIRMS items 123 and 220 with the whole program; 2026-12-30; SINGLE READER; EMULATION, PROVEN ON 12 REPLAYED ROLL-INS**

Trace: `disassembly/analysis/into_open_loop_trace.txt`. Check: `scripts/trace/emu_into_open_loop.py` (6 checks, all PASS).

* **Closed loop ends** as soon as the open loop map gives any enrichment: load 0.83 to 0.95 at 3000 rpm.
* **Then the enrichment climbs at a fixed speed:** 0.305 per second to 4000 rpm, half of that from 5000 rpm (table `0x0CE5A4`, "AFL Ramp Rate"). With load rising in 0.3 s it is 0.31 s behind, after a gear change at 5500 rpm 0.47 s. With a rise in 1 s or more it is not behind at all.
* **No lean moment is asked for:** the load-change fuel fills the gap. The worst is 0.35 AFR leaner than at the end, after a gear change.
* **In the logs:** 12 of 105 roll-ins replayed, FFB within 0.03 AFR in the middle.
* **How to read the wideband:** it shows what was asked about 0.5 s earlier at 30 to 60 g/s and 0.3 s earlier at 60 to 120 g/s. Compare it with FFB shifted by that much. (Item 571, many more windows: 0.2 to 0.25 s over 40 g/s against FFB, 0.14 s against the injector time. Use those.) A lean sample right after the pedal goes down belongs to the time before.
* **Stock** stays in closed loop for 4 to 5 s at load 2.2 (delay word 750, `0x0CBC62`). The tune has 0.

Not needed by the logs, but possible: a ramp twice as fast closes the gap on a fast stab and halves it after a gear change.

---

## 480. After a flash the cams stay parked until one warm idle under 1100 rpm, and the fuel trim for full pedal can stay at 0 for days — **ANSWERS plan row 293; ADDS to items 127, 379 and 474; 2026-12-30; SINGLE READER; EMULATION, SEEN IN TWO LOGS**

Trace: `disassembly/analysis/after_a_flash_trace.txt`. Check: `scripts/trace/emu_after_a_flash.py` (4 checks, all PASS); logs: `scripts/trace/after_flash_in_logs.py`. Table for use: `docs/after-a-flash.md`.

* **Cam zero** `[36D8]`, `[36E0]`: needs 10 s above 50 °C coolant, then about 2 s of idle under 1100 rpm at a standstill, at 50 to 100 °C. Until then both cams stay parked, for a whole drive if need be. Same in stock.
* **Seen on the car:** of 20 cold starts only the first after 20.19c and the first after 20.19e read 3 to 4 degrees of cam while cold; both fall to 0 as rpm first goes under 1100. So `avcs` above 0 at a cold idle means the learned values were wiped (inferred, two cases).
* **Fuel trim above 40 g/s**, the cell full pedal uses: still 0 after 107 minutes and 54 km on 20.19e. Compare full-pedal fuel between drives only with that cell in view.
* **IAM** is 1.0 and the fine knock table 0 from the first start in the tune.

---

## 481. Hot intake air takes timing only: 0.39 degrees per 10 °F above 50 °F, seen in the logs; cold air takes wastegate duty — **ANSWERS plan row 294; ADDS to items 126 and 128; 2026-12-30; SINGLE READER; EMULATION, PROVEN IN THE LOGS**

Trace: `disassembly/analysis/hot_intake_air_trace.txt`. Check: `scripts/trace/emu_hot_intake_air.py` (5 checks, all PASS); logs: `scripts/trace/intake_air_in_logs.py`.

* **Hot:** 0.39 degrees less timing per 10 °F above about 50 °F ("Timing Compensation A (IAT)"), nothing up to load 0.4 and all of it from load 0.6. The logs of 20.19c and 20.19e give 0.40 and 0.38 at the same rpm and load. Fuel, boost target, duty, throttle, cams and idle do not change.
* **In real pulls:** intake air at the start is 82 °F in the middle (1.6 degrees off), 102 °F at 90 % (2.4 off), 153 °F at most (4.3 off).
* **For log reviews:** compare timing between pulls only at the same intake air temperature, or add 0.39 degrees per 10 °F. A pull soon after a stand is 2 to 4 degrees short without any knock.
* **Cold:** wastegate duty is reduced under 50 °F (80 to 75 % at 41 °F and 3000 rpm), the target only under 32 °F.

---

## 482. At 1000 m the same map asks for 1.7 psi more boost at 4000 rpm and 2.7 psi less at 6000 rpm, because the target is an absolute pressure — **ANSWERS plan row 295; ADDS to items 126 and 478; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/thin_air_trace.txt`. Check: `scripts/trace/emu_thin_air.py` (5 checks, all PASS).

* **"Target Boost" is absolute pressure.** Up to 4000 rpm nothing is taken off until 13.0 psi outside (about 1000 m), so the boost over outside pressure rises by what the air loses. In 20.19c the turbo works at 2.8 times the outside pressure there, against 2.5 at sea level.
* **From 5000 rpm** the target falls quickly under 13.9 psi outside: 14 % at 13.0 psi, and wastegate duty with it. The pull is strong in the middle and weak on top. Stock has the same shape.
* **Codes:** none new. P0108 in 20.19c comes at 14.0 psi outside and more, not at 13.5.
* **Idle and cruise:** only the throttle opens about a degree more.
* The logs so far lie between 13.93 and 14.80 psi outside, so none of this has been driven yet. Before pulls in the mountains, look at the "Target Boost Compensation (Atm. Pressure)" row for 4000 rpm and below.

---

## 483. Editing one table: only the MAF curve reaches fuel, load, timing and cams at once; almost every other table moves its own output alone — **ANSWERS plan row 296; ADDS to items 299 and 465; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/edit_side_effects_trace.txt`. Check: `scripts/trace/emu_edit_side_effects.py` (4 checks, all PASS). Table for use: `docs/edit-side-effects.md`.

* **Tested:** the 130 tables that 20.19e changed against stock, each 4 % up, in seven driving states. 27 move something there, 103 do not.
* **MAF curve +4 %:** load and fuel +4 %, timing 0.2 to 0.6 degrees less, cams up to 0.75 degrees. After a MAF edit, compare timing at the new load.
* **Sport pedal map +4 %:** throttle +5 degrees at cruise, and 0.4 to 0.6 psi more boost target at part pedal.
* **Boost target:** moves duty only where duty is under its limit of 80; at 3000 rpm it does not.
* **No code and no fuel cut** from any of them, provided the checksum is repaired. Without the repair an edit of a torque or throttle table gives P0605 and no fuel, while other edits show nothing.

---

## 484. The gear is read right in all five gears of the changed gearbox, without delay; only 7 % clutch slip in 3rd would read as 2nd — **ANSWERS plan row 297; CONFIRMS the thresholds of 20.7; ADDS to items 120, 153, 458; 2026-12-30; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/gear_believed_trace.txt`. Check: `scripts/trace/emu_gear_believed.py` (4 checks, all PASS); logs: `scripts/trace/gear_in_logs.py`.

* **In the logs of 20.19c and 20.19e:** over a million samples with a gear engaged, none with a wrong gear. With the stock thresholds 3rd would be read as 2nd and 4th as 3rd.
* **After a shift** both gear bytes are right within 20 ms. While the clutch is open they follow rpm and road speed and can pass through other gears, 0.4 to 0.8 s when a gear is skipped.
* **Distance to the edges:** 3rd is 7 % from "2nd", the other gears 11 % or more. A slipping clutch in 3rd would therefore show as gear 2 in byte `0xFFFF6810`.
* **What hangs on it at full pedal:** the torque limit, 371 in 1st to 3rd and 350 in 4th and 5th at 4500 rpm, which is the 2 psi step of 20.19c.

---

## 485. A warm start idles normally from the fifth second; after a cool start 1500 rpm with 0° timing and 12 % throttle is normal for the first half minute — **ANSWERS plan row 298; ADDS to items 464, 475 and 477; 2026-12-30; SINGLE READER; EMULATION WITH AN ENGINE MODEL, FIRST 20 S CONFIRMED BY 56 LOGGED STARTS**

Trace: `disassembly/analysis/cold_start_idle_trace.txt`. Check: `scripts/trace/emu_cold_start_idle.py` (5 checks, all PASS); logs: `scripts/trace/start_idle_in_logs.py`.

| Coolant at the start | Idle target 20.19c/e | Stock | Timing after 20 s |
|---|---|---|---|
| 0 °C | 1600 | 1600 | about 3° |
| 20 and 40 °C | 1500 | 1500 | about 0° |
| 60 °C | 1200 | 1200 | about 0° |
| 75 and 85 °C | 800 | 700 | 12 to 14° |
| 95 °C | 800 | 750 | 11° |

* **Cool start:** the cold-start retard (item 464) pulls the timing, and the plate opens to about 12 % to hold the speed. The logs of starts at 30 to 70 °F: 1540 rpm, 1°, 11.8 % after 15 s.
* **Warm start:** no special steering. The failed check of item 475 with a warm start was too strict (plate moved 0.02 %); it is now 5 of 5 either way.
* **Not usable:** the idle speed of the model after the retard ends at 20 and 40 °C is 300 rpm too high against the logs. Its friction is that of a warm engine.

---

## 486. A cold engine is hardly held back: full wastegate duty from 20 °C coolant, and up to 3.9° more timing at full pedal below 50 °C; as warm from 60 °C — **ANSWERS plan row 299; SECOND PROOF of item 113 (`[8000]`); ADDS to items 126, 127 and 464; 2026-12-30; SINGLE READER; EMULATION, TIMING CONFIRMED BY LOGS**

Trace: `disassembly/analysis/cold_engine_pull_trace.txt`. Check: `scripts/trace/emu_cold_engine_pull.py` (6 checks, all PASS); logs: `scripts/trace/cold_timing_in_logs.py`.

| Coolant | Wastegate duty | Timing at full pedal against warm | Cams |
|---|---|---|---|
| to 10 °C (50 °F) | 0 | +5.6° at 10 °C | parked |
| 15 °C | half | +4.7° | parked |
| 20 °C (68 °F) | full | +3.9° | parked |
| 40 °C (104 °F) | full | +2.1° | parked |
| 50 °C (122 °F) | full | 0 | parked |
| 60 °C (140 °F) and up | full | 0 | on the map |

* **The duty limit is the tune's own:** `0x0C0CB4` "Initial/Max Wastegate Duty Compensation (ECT)" is all zeros in stock.
* **The added timing is stock:** `0x0D3216` "Timing Compensation Imm. Non-Cruise B (ECT)". Seen on the car: cold samples of the logs are warm timing plus this table, middle difference 0.0°.
* **Part load after a cool start:** 4.9° less for up to 105 s or about 1400 g of air (start at 20 °C). In the logs: −4.4° in the first 45 s, 0.0° after 80 s. It is not knock.
* **Boost target, torque request and throttle** do not look at coolant.
* **On the car:** nothing in the logs below 60 °C goes past half pedal, so this is about what the program would allow. Whether the extra timing matters for a cold engine is not judged.

---

## 487. Hot engine: timing falls from 90 °C, extra fuel from 101 °C at any load, cams off at 115 °C, but boost is never reduced and no code is set — **ANSWERS plan row 300; CORRECTS item 229 (load limit of the hot-coolant enrichment); ADDS to items 127 and 236; 2026-12-30; SINGLE READER; EMULATION, TIMING CONFIRMED BY LOGS TO 98 °C**

Trace: `disassembly/analysis/hot_engine_trace.txt`. Check: `scripts/trace/emu_hot_engine.py` (6 checks, all PASS); logs: `scripts/trace/hot_coolant_in_logs.py`.

| Coolant | What starts |
|---|---|
| 90 °C (194 °F) | timing falls: −2.1° at 100 °C, −3.9° from 110 °C on |
| 95 and 97 °C | radiator fans (item 236) |
| 101 °C (214 °F) | +10 % fuel, closed loop ends |
| 105 °C (221 °F) | +20 % fuel |
| 112 °C (234 °F) | air conditioning off (item 236) |
| 115 °C (239 °F) | cams parked (112 °C: not yet) |

* **Not protected:** boost target, wastegate duty, torque request and throttle stay the same up to 125 °C, and there is no code. Same tables in stock and tune.
* **Correction of item 229:** the extra fuel has no load limit on this car. The limit of 0.9 to 1.6 is for the automatic gearbox; the manual uses table `0x0ADA08`, which is all zeros. What it needs is about 2800 rpm with the throttle some 12° open. So a hot engine runs 13.4 to 12.3 AFR at highway cruise too.
* **On the car:** the coolant never went over 99 °C in 1.57 million logged samples. Between 90 and 98 °C the logged timing follows the table within 0.3°. The fuel part was never seen.
* **Reading a log:** at 97 °C coolant 1.3° less timing is normal.

---

## 488. Battery voltage: injector dead time and coil time are corrected, nothing else; no code from 7 to 16.5 V — **ANSWERS plan row 301; COLLECTS the voltage limits of items 208, 248, 310, 324, 380 and 427; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/battery_voltage_trace.txt`. Check: `scripts/trace/emu_battery_voltage.py` (6 checks, all PASS).

| Voltage | What happens | Item |
|---|---|---|
| 14 → 12 → 10 V | injector dead time 0.81 → 1.06 → 1.48 ms; coil time at 3000 rpm 3.6 → 4.4 → 5.6 ms | this one |
| under 12.5 V | idle at least 800 rpm; no change in the tune | 427 |
| under 10.9 V | cam, wastegate and other monitors stop testing | 208 |
| under 9 or over 16 V | front oxygen sensor not used, logged AFR reads 14.70 | 248 |
| 8 V or less | fuel pump at 100 % | 324 |
| under 6 V | throttle motor off | 310 |

* **Unchanged by voltage:** fuel part of the pulse, timing, boost target, wastegate duty, cam valve duty, throttle target. No code and no fuel cut at any voltage tried.
* **Both correction tables are stock.** For other injectors "Injector Latency_" must be replaced with their data.
* **At the injector limit it matters a little:** 14 to 12 V costs 1.4 % of the available time at 6500 rpm, and the logs already reach about 100 % there.
* **To log it:** battery volts are SSM id `0x01C` (1 byte).

---

## 489. After a coasting fuel cut the engine is rich, not lean: 15 % extra fuel for 0.6 to 0.9 s, then normal — **ANSWERS plan row 302; SECOND PROOF of item 220 (`[7BCC]`, hold `[7464]`), now with 1545 logged returns; 2026-12-30; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/fuel_after_cut_trace.txt`. Check: `scripts/trace/emu_fuel_after_cut.py` (5 checks, all PASS); logs: `scripts/trace/fuel_after_cut_in_logs.py`.

* **On the wideband:** still "air" for 0.3 to 0.5 s, then 13.2 to 13.7, about 14 from 1.5 s on. Between 1.0 and 1.5 s only 17 of 1545 returns are leaner than 15.5.
* **Cause:** the extra 15 % of item 220 (commanded 12.67). It ends when the front sensor reads rich again. If that never happened it would end after about 2.5 s with the pedal up, 1.1 s with the pedal down.
* **Not the cause:** fuel film (pulse changes under 2 %) and trim (AFC is 0 then).
* **Same in stock, 20.19c and 20.19e.** The amount is four words, `0x0CC410`..`0x0CC41C`, 0.15 each, with no definition. At 0 the fuel comes back at 14.56, and closed loop returns no sooner. The condition on the rear sensor suggests it is there for the catalyst (inferred).
* **Reading a log:** a high wideband value in the first 0.5 s after a coast is old exhaust, not a lean engine.

---

## 490. After a full-pedal upshift boost is back in about a second with little overshoot; in 20.19c a shift into 3rd reaches the P0108 limit — **ANSWERS plan row 303; ADDS to items 436 and 478; 2026-12-30; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/upshift_full_pedal_trace.txt`. Check: `scripts/trace/emu_upshift_full_pedal.py` (5 checks, all PASS); logs: `scripts/trace/upshifts_in_logs.py` (6 shifts, all 20.19c).

* **Boost loop:** the integral starts again from 0, duty is back at its start value within 0.2 s. Overshoot is 1.8 psi at most in the program and 2.2 psi in the logs.
* **Timing** follows load: about 20 degrees while boost builds, 10 to 12 at full boost. Program and logs agree.
* **Highest pressure, psi absolute (P0108 limit 36.48):**

| Shift | Program | Logs |
|---|---|---|
| 20.19c, target 22.3 psi (into 3rd) | 37.3 to 38.3 | 36.54, 36.54 |
| 20.19c, target 20.3 psi (into 4th) | 34.4 to 35.7 | 34.5, 35.2, 35.5 |
| 20.19e, into 4th | 32.5 to 34.5 | no such shift logged |

* The sixth logged shift was at low rpm and boost did not get back to the target in 2.4 s.
* **So** the shift into 3rd is where 20.19c comes closest to P0108 on the car. The code needs 0.58 s over the limit.

---

## 491. At 73 to 90 mph the car cruises on the edge of open loop: up to 14 hops a minute between 14.5 and 13.8, and there is no hysteresis — **ANSWERS plan row 304; ADDS to items 123, 220 and 479; 2026-12-30; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/open_loop_edge_trace.txt`. Check: `scripts/trace/emu_open_loop_edge.py` (5 checks, all PASS); logs: `scripts/trace/open_loop_hops_in_logs.py`.

| Engine speed | Edge in the program (load) | Middle load of the logged hops |
|---|---|---|
| 2000 rpm | 1.15 | 1.11 |
| 2500 rpm | 1.00 | 1.00 |
| 3000 rpm | 0.93 | 0.89 |
| 3500 rpm | 0.85 | 0.82 |

* **What sets it:** the open loop map cell against word `0x0CC170` (0.0637 = 13.8 AFR). Under it: closed loop. Over it: open loop at once, because the delay word `0x0CBC62` is 0 in the tune (750 in stock).
* **In the logs:** 1436 hops in 4.9 h of steady driving. 30 % of that time is open loop; at load 0.9 it is 64 %, with 14 hops a minute.
* **Cost:** about 4.7 % of the fuel burnt in steady driving is this enrichment (estimate). AFR trims do not learn in open loop.
* **Levers:** the map cells at load 0.8 to 1.1 from 2000 to 3500 rpm. At 14.5 or leaner there, closed loop goes on to a higher load. Whether knock allows that is not established here.
* **Not a lever:** a delay word above 0 stops the hops, but then the enrichment at load 1.2 never comes (3000 rpm, 8 s tried).
* **Not established:** that the hops cause the cruise pedal hunting in `docs/open-issues.md`. Rpm range is the same, nothing more.

---

## 492. IAM under 1.0 takes timing only; under 0.5 fuel goes 1.3 to 2.0 AFR richer; boost is cut only once IAM is no longer being learned — **ANSWERS plan row 305; ADDS a third condition to items 126 and 456; 2026-12-30; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/iam_steps_trace.txt`. Check: `scripts/trace/emu_iam_steps.py` (6 checks, all PASS).

| IAM (20.19c and 20.19e) | What changes |
|---|---|
| 1.0 down to 0.5 | timing at load 1.6 and over: −0.53° for every 0.1. Nothing at cruise (load 0.5). |
| under 0.5 | also the richer open loop map, in one step: 12.5 → 11.2 at half pedal, 11.0 → 9.67 at 4400 rpm full pedal. Stock does this under 0.35. |
| under 0.5, with two learned knock cells under −2.0 | also wastegate duty 0, **but only while bit 0 of `[3244]` is set** (mode 5, learning the cells). In mode 6 (learning IAM) boost is not cut. |
| 0 | timing −5.3°. Without knock the learned cells then grow to about +2.5 to +3.0 and give part of it back. |

* **The third condition** is `0x01398E`: with bit 0 of `[3244]` clear it sets the count of bad cells to 0. So during heavy knock that is still moving IAM, the boost cut waits.
* **Never touched by IAM:** boost target, torque request, throttle.
* **In the logs:** IAM is 1.0 in all 4.7 million samples of 123 logs, except seven single samples of 0.0 that look like read errors.
* **To see it on the car:** byte `0xFFFF3244` beside IAM and FLKC.

---

## 493. A pulse longer than one engine cycle just leaves the injector open; the excess is lost and nothing warns — **ANSWERS plan row 306; EXTENDS items 336 and 463; 2026-12-30; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/injectors_open_trace.txt`. Check: `scripts/trace/emu_injectors_open.py` (5 checks, all PASS); logs: `scripts/trace/injector_duty_in_logs.py`.

| Engine speed | Load at which 100 % is reached (20.19c and 20.19e, 14 V) |
|---|---|
| 5000 rpm | just over 3.6 (97 % at 3.6) |
| 5500 rpm | 3.4 |
| 6000 rpm | about 3.05 |
| 6500 rpm | about 2.8 |

* **The table is for cylinder 1, the logged one.** Cylinders 2 to 4 get there 0.1 to 0.16 load earlier from 5600 rpm up (item 514).
* **Up to 100 %** every pulse is delivered in full. **Over 100 %** the injector stays open and the part over one cycle is lost. It is not made up later.
* **No warning:** no code, no fuel cut, no change of boost, torque or timing, tried up to 126 %.
* **A little room:** an injector that never closes has no dead time, so fuel gets short only 3 to 4 % after the logged duty says 100 % (inferred).
* **On the car, no leaning seen:** full pedal over 4000 rpm, the wideband reads 2 to 3 % leaner than commanded at every duty from 50 to 99 %, also in the top group.
* **So** more load than in the table has no fuel behind it with these injectors, and the only sign is the wideband going lean at high rpm.

---

## 494. With the open loop map at 14.7 up to load 1.0 the highway hops are gone and nothing else moves; full-pedal fuel is the same — **ANSWERS plan row 307; FOLLOWS item 491; 2026-12-30; SINGLE READER; EMULATION WITH LOG REPLAY, NOT TRIED ON THE CAR**

Trace: `disassembly/analysis/open_loop_edge_moved_trace.txt`. Check: `scripts/trace/emu_open_loop_edge_moved.py` (5 checks, all PASS).

Tried in a copy in memory: the map in use, "Primary Open Loop Fueling (KCA Alternate Mode)" (`0x0CFD30`), with its cells at load 1.0 and under, up to 4000 rpm, at 14.7.

| Three 100 s highway pieces from the log | 20.19e as is | Copy |
|---|---|---|
| Time in open loop | 36, 61, 43 % | 12, 10, 10 % |
| Hops to open loop | 31, 28, 22 | 11, 1, 2 |
| Fuel | | 2.0, 3.8, 2.6 % less |
| Timing, wastegate duty, torque request | | no difference |

* **Edge:** load 1.06 to 1.08 at 2500 to 3500 rpm, before 0.85 to 1.0.
* **Into full pedal:** the end value is the same. A slow roll-in (1.5 s) is at most 0.38 AFR leaner for a moment around load 1.0.
* **What this cannot say:** whether the engine knocks more or the exhaust gets hotter at 14.5 instead of 13.5 at load 0.85 to 1.05. That needs a drive with FBKC, FLKC and EGT in view. Stock does run closed loop there.
* The failsafe map (`0x0CFEF0`, IAM under 0.5) was left as it is.
* *(2026-12-31, item 541: knock steps in the logs come more often within 1 s of going to open loop, while load rises. Reason for care with this edit.)*

---

## 495. A throttle stab at part load ends up rich, not lean; much of its extra fuel comes in tip-in pulses that no logged column shows — **ANSWERS plan row 308; SECOND PROOF of items 121 and 129 (tip-in is live, inferred from the replay); 2026-12-30; SINGLE READER; 47 LOGGED STABS REPLAYED**

Trace: `disassembly/analysis/throttle_stabs_trace.txt`. Check: `scripts/trace/emu_throttle_stabs.py` (4 checks, all PASS); logs: `scripts/trace/throttle_stabs_in_logs.py`.

* **On the wideband:** a short lean reading first (15.2 in the middle, over 16 in 9 of 47), then rich (12.3 in the middle of the richest). AFC takes 3 to 5 % off for about a second.
* **What covers a stab:** the load-change term `[73B4]`, +17 to +41 % for a moment, visible in FFB; and the tip-in pulses.
* **Tip-in in the replay:** 28 of 47 stabs, usually 5 pulses with 2.75 ms together per cylinder. The normal pulse before the stab is 2.05 ms. Neither FFB nor IPW shows this fuel.
* **Program against log:** commanded mixture 0.01 AFR apart in the middle.
* **For tuning:** if stabs are to be less rich, look at the tip-in amount first ("Throttle Tip-in Enrichment B"), because FFB looks right without it. Nothing here says that they must be.
* **Not established:** the number of tip-in pulses on the car. Log byte `0xFFFF7C5C` (pulses) and f32 `0xFFFF7C3C` (amount) with byte `0xFFFF6254`.

---

## 496. In hard frost the tune starts and idles like stock; the factory fuel is richest at 0 °C, not at −20 °C — **ANSWERS plan row 309; 2026-12-30; SINGLE READER; EMULATION WITH AN ENGINE MODEL FITTED TO A WARM ENGINE**

Trace: `disassembly/analysis/hard_frost_start_trace.txt`. Check: `scripts/trace/emu_hard_frost_start.py` (6 checks, all PASS).

* **Tune against stock, −20 to 20 °C, first two minutes:** same idle target, held from 10 s on; mixture within 0.3 AFR; no codes.
* **What the tune changed for the cold:** idle target +200 rpm later on, wastegate duty 0 (item 486), the rpm at which fuel returns after a coasting cut, and up to 5 tip-in pulses instead of 3. Nothing there looks wrong.
* **Odd but factory:** commanded mixture at idle after 20 s is 11.5 at −20 °C, 13.1 at −10 °C, 11.2 at 0 °C and 13.2 at 20 °C. The tables `0x0AD604` and `0x0AD880` have a bump at 0 °C, the same in stock.
* **Closed loop** is not allowed at −17 °C and colder in the first 40 s; at −10 °C from 18 s.
* **Coldest start in the logs:** 2 °C, command 8.9 at 8 s and over 13 from 48 s, 1490 to 1635 rpm.
* **Not answered:** whether the real engine starts and runs well at −20 °C. No log is colder than 2 °C.

---

## 497. At full pedal into 6700 rpm the pedal map has closed the throttle to a third and let boost go before the fuel cut comes — **ANSWERS plan row 310; CONFIRMS items 435, 465; 2026-12-30; SINGLE READER; EMULATION WITH A MADE-UP CAR, TWO REAL HITS IN THE LOGS**

Trace: `disassembly/analysis/rev_limiter_full_pedal_trace.txt`. Check: `scripts/trace/emu_rev_limiter_full_pedal.py` (5 checks, all PASS).

* **Before the cut (20.19e, 6400 to 6690 rpm):** torque request 350 to 79, plate 96 to 32 %, boost target 15.3 to 1.3 psi. 20.19c lets go 200 to 300 rpm earlier.
* **The cut:** all four injectors at 6700; fuel back under 6680 and under 24.4 psi absolute. First cut 0.1 to 0.3 s, then about four to five a second while the pedal is held.
* **Everything else stays calm:** timing 19 to 24°, mixture 11.2 to 12, duty 30 %, no code, no extra fuel afterwards.
* **Logs:** nobody held it there. Two hits (6744 and 6681 rpm, 20.17a and 20.18), both in an upshift with the clutch down, one logged row without fuel each.
* **For tuning:** a higher rev limit alone gives nothing in 20.19e or 20.19c. The torque request by pedal and rpm has to be raised above 6400 rpm as well.

---

## 498. With the rear trim off, a wrong front oxygen sensor goes 1:1 into the mixture and nothing warns; on this car it is 1 % from the wideband and steady — **ANSWERS plan row 311; SHOWS THE EFFECT of open-holes 9; 2026-12-30; SINGLE READER; EMULATION WITH A SIMPLE ENGINE, AND LOGS**

Trace: `disassembly/analysis/ageing_front_sensor_trace.txt`. Check: `scripts/trace/emu_ageing_front_sensor.py` (6 checks, all PASS); logs: `scripts/trace/front_sensor_in_logs.py`.

* **20.19e / 20.19c:** a sensor that reads 2 or 5 % wrong makes the engine run 2 or 5 % wrong in closed loop, without end and without a code.
* **Stock:** the rear sensor moves the target. A front sensor reading 5 % rich is put right in about 3 minutes; one reading lean only slowly. In every flashed ROM that term is held at 0 (`0x0357C8`, `0x0357CC` and the pair at `0x035FFC`).
* **Codes only for big errors:** 15 % for P2195 / P2196, 27 to 40 % for P0171 / P0172, 432 ms delay both ways for P015A / P015B.
* **Full pedal:** not touched, unless AFL above 40 g/s has learned the error.
* **This car, 1226 steady windows, August to December:** wideband 0.4 to 1.5 % leaner than the command, the same in every drive. The front sensor has not moved.
* **Useful habit:** compare wideband and command in steady closed loop once per log. It takes the place of the missing rear trim.

---

## 499. Full pedal in 1st and 2nd gear asks for exactly what 3rd gear asks; no low-gear limit is in use — **ANSWERS plan row 312; EXTENDS items 436, 465; 2026-12-30; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/low_gears_trace.txt`. Check: `scripts/trace/emu_low_gears.py` (3 checks, all PASS); logs: `scripts/trace/full_pedal_by_gear_in_logs.py`.

* **Program:** torque request, boost target, duty limits, timing and mixture are the same in 1st, 2nd and 3rd gear, 20.19c and 20.19e. From 4th gear up the request is held at 350 (item 436).
* **Low-gear tables that do nothing now:** "Target Boost Compensation (1st Gear)" and its speed limit are 0, "Timing Compensation Per Gear" 1st to 4th are 0, "Requested Torque Limit A" is 500 in gears 1 to 3.
* **Logs, 20.19c:** 2nd gear is on target from about 4500 rpm (22.3 psi at most). 1st gear reaches about 11 psi by 5000 rpm, because the pull is over too soon.
* **The P0108 limit of item 418** can be met in 2nd gear as well as in 3rd: the target is the same.
* **If less torque is wanted in the low gears,** rows 1 to 3 of "Requested Torque Limit A" (and B) are the place that acts.
* 20.19e has nearly no full-pedal rows in the logs, so its numbers are from the program only.

---

## 500. All full-pedal driving above 4600 rpm shares one learned knock cell; a handful of cells hold nearly all driving — **ANSWERS plan row 313; EXTENDS items 41, 473; 2026-12-30; SINGLE READER; LOGS, CELL PICKER CHECKED AGAINST THE ROM**

Trace: `disassembly/analysis/knock_cells_visited_trace.txt`. Check: `scripts/trace/emu_knock_cells_visited.py` (3 checks, all PASS); logs: `scripts/trace/learned_knock_cells_in_logs.py`.

* **One cell for the top end:** over 4600 rpm at full pedal there is a single FLKC cell in 20.19c (load over 2.0) and in 20.19e (over 2.8). Knock learned at 4700 rpm also takes timing off at 6500. Stock splits at 5600 rpm.
* **Where learning happened, 20.19c:** 34 steps down at 4000 to 4600 rpm, load over 2.0; 17 at 2800 to 3400 rpm, load 1.5 to 2.0.
* **20.19e:** 38 of 39 steps down at 2800 to 3400 rpm, load under 1.7. That is rolling on at highway speed, not a pull.
* **Rarely visited cells** (under a second in 8 to 10 hours) keep an old value for a long time. A read-out of the 35 cells (`0xFFFF3248 + 8 i`) shows them; the FLKC column does not.
* **The limits are tables** (`0x0D2F0C` rpm, `0x0D2F28` load). Moving one gives old cell values a new meaning, so the learned table should be cleared together with such a change.

---

## 501. The logged low-speed stutter is 5 Hz rocking in 2nd gear with the foot moving along; the ECU neither starts nor damps it, but the tune adds tip-in pulses to it — **ANSWERS plan row 314; 2026-12-30; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/logged_stutter_trace.txt`. Check: `scripts/trace/emu_logged_stutter.py` (4 checks, all PASS); logs: `scripts/trace/steady_pedal_swings_in_logs.py`.

* **Pedal really still:** 188 windows of 4 s, rpm swings by 7 to 10 rpm, never over 17.5. No stutter, and no number that goes with it.
* **Strongest swings:** 2nd gear, 15 to 25 mph, 5 a second, with the pedal moving about 1 % in the same rhythm. The car rocks, the foot rocks with it (inferred).
* **The program:** rpm swinging alone moves neither plate, timing nor fuel. A pedal swing of ±1.3 % gives ±15 % torque request 10 ms later.
* **Tip-in joins in:** the same foot sets off 89 tip-in pulses in 6 s in 20.19c / 20.19e and none in stock (start value and amount of fuel together; **corrected by item 509**, this item first named the start value alone). That is fuel no logged column shows (item 495).
* **What could be tried:** a flatter pedal map around 10 to 15 % pedal, or stock tip-in start value and amount together (item 509). Both are ideas from the program, not tested on the car.
* **`stutter_events.csv`:** many of its events have the pedal at 0 (coasting, idle, shifts) and say nothing about stutter.

---

## 502. The stock rear oxygen trim works with the tuned tables in a copy; it repairs a rich-reading front sensor — **ANSWERS plan row 315; P2096 part CORRECTED by item 513; 2026-12-30; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/rear_trim_copy_trace.txt`. Check: `scripts/trace/emu_rear_trim_copy.py` (6 checks, all PASS).

* **Copy in memory:** 20.19e with `0x0357C8`/`CC` and `0x035FFC`/`0x036000` as in stock.
* **Front sensor 5 % rich:** true lambda after 5 minutes 0.998 with the trim, 1.040 without. With the trim on the P2096 test fails after 290 s, but no code comes: it is switched off in the tune (item 513; this line said "stored").
* **Front sensor 5 % lean:** 0.947 with, 0.940 without. Slow in this direction, as in stock.
* **Good sensor:** cruise moves by half a percent. Full pedal: nothing changes.
* **Not a recommendation:** the model has a healthy converter. Which exhaust the car has, and why the numbers were zeroed (open-holes #9), is not known here.

---

## 503. A higher rev limit alone gives nothing: the pedal maps close the throttle first, and past 6600 rpm the injectors are at their end — **ANSWERS plan row 316; 2026-12-30; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/higher_rev_limit_trace.txt`. Check: `scripts/trace/emu_higher_rev_limit.py` (4 checks, all PASS).

* **Limit alone at 7000 rpm (copy):** at 6800 rpm the plate is at 32 % and the target at 1.3 psi, because all three pedal maps fall to 70 between 6400 and 6700 rpm.
* **Limit and pedal maps:** request, 15.3 psi target and 11.0 fuel hold to 7000 rpm, no code.
* **Injectors:** 101 to 107 % open from 6600 rpm on, with the filling of 6000 rpm. No fuel in hand, and the ECU gives no warning (item 493).
* **Untested cells:** timing goes on to 19.4° from cells no pull has visited, and knock heard over 6100 rpm is not learned (item 473).
* **Not advice:** valve train, turbo and gearbox are outside the ROM.

---

## 504. "Requested Torque Limit A" in 1st and 2nd gear works by closing the throttle; boost comes down only under about 300 — **ANSWERS plan row 317; 2026-12-30; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/low_gear_limit_trace.txt`. Check: `scripts/trace/emu_low_gear_limit.py` (4 checks, all PASS).

* **Copies in memory** with 1st and 2nd at 300, 250, 200 (500 today, which does nothing: item 499).
* **Request** follows the limit exactly. **Plate:** 44 to 50 % with 300, 33 to 41 % with 250 (3000 to 5000 rpm).
* **Boost target:** unchanged 18.3 psi with 300 from 4000 rpm; 15.5 with 250; 15.3 with 200.
* **Into 3rd:** full request again within 50 ms of the pedal, no ramp. **Gear read as 2nd at full pedal:** the plate drops within 10 ms.
* **For less boost in 1st gear** there is a target compensation (0 today, item 499); it does not exist for 2nd, and it must not bring the target under 12 psi (item 515, correcting this line). Limit A is the way for less torque. Tried only in memory.

---

## 505. A 3.5 % change of fuel need is learned away in 10 s in closed loop, but full pedal gets it only once the cell over 40 g/s has learned it — **ANSWERS plan row 318; 2026-12-30; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/alcohol_fuel_trace.txt`. Check: `scripts/trace/emu_alcohol_fuel.py` (2 checks, all PASS).

* **Closed loop:** all corrected within 10 s in all four airflow cells; 2.3 to 3.4 % learned.
* **Full pedal:** 3.4 % leaner until the cell over 40 g/s has learned, then 1 %. The cell for 23 to 40 g/s does not help.
* **After a fill-up with other fuel:** a few minutes over 40 g/s in closed loop (steady, light boost at most) before a pull. Log AFL to see it.
* **Cold start:** the full 3.5 % is missing until closed loop starts (item 512).

---

## 506. After a hot stop only full-pedal timing is taken off, 0.7° per 10 °C, and only for the minute or two the sensor stays hot — **ANSWERS plan row 319; 2026-12-30; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/heat_soak_trace.txt`. Check: `scripts/trace/emu_heat_soak.py` (6 checks, all PASS).

* **Tune (20.19c / 20.19e):** full-pedal timing 14.6° at 25 °C, 12.2° at 60 °C, 10.7° at 80 °C (4000 rpm, load 2.4). Fuel, torque request, boost target and duty stay the same to 90 °C. Cruise timing stays the same.
* **Logs:** the hottest intake air is 165 °F (74 °C), leaving a stop. One to two minutes of driving bring 140-165 °F down to about 100-125 °F.
* **No waiting in the program:** the timing is back within a second of cooler air.
* **Boost is not held back by hot intake air** in the tune at all; the only protection is timing and knock control.

---

## 507. While the turbo spools, duty stands at its cap of 80 up to 3200 rpm and at "Max Wastegate Duty" above — **ANSWERS plan row 320; 2026-12-30; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/spool_duty_trace.txt`. Check: `scripts/trace/emu_spool_duty.py` (5 checks, all PASS).

* **Program and logs agree:** 80, 80, 78, 76 at 2800, 3000, 3200, 3400 rpm at full pedal (program 80, 80, 80, 78). I stays 0; P asks for more than allowed.
* **What holds it:** the cap `Max Wastegate Duty Limit Post-Compensation` (80) up to 3200 rpm, `Max Wastegate Duty` from 3400 rpm.
* **To get more duty while spooling** both have to go up: 5 to 10 more in the copy. The initial duty table does nothing there.
* **Only a log can say** if more than 80 % shuts the wastegate any further. More duty also means more overshoot, and 20.19c already touched the P0108 limit (items 478, 490).

---

## 508. The learned knock limits can be moved: learning and use follow the table, but kept values stay by row number — **ANSWERS plan row 321; 2026-12-30; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/knock_limits_moved_trace.txt`. Check: `scripts/trace/emu_knock_limits_moved.py` (5 checks, all PASS).

* **Copies in memory** of 20.19e with other limits at `0x0D2F0C`. With 4600 and 5600 as the last two, three knocks at 4800 rpm take timing off at 5300 (−2.0°) and nothing at 5900 or 6400. As it is now they take 1.5° off there.
* **Kept values go by row, not by rpm.** Last two limits moved: only row 5 changes meaning (learned at 4000 to 4600, used at 4600 to 5600). All six moved: every value is used one row off.
* **So clear codes once after such a flash** (it empties the table, item 124).
* **The price:** six limits only. A split at 5600 makes 3400 to 4600 one row, where 20.19c learned most (item 500).
* **Tried only in memory.**

---

## 509. The tip-in pulses while the car rocks come from start value and amount together; the start value alone does nothing — **ANSWERS plan row 322; 2026-12-30; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/stock_tip_in_trace.txt`. Check: `scripts/trace/emu_stock_tip_in.py` (5 checks, all PASS).

* **CORRECTS item 501:** it named the lower start value as the reason. The start value alone (stock 1.32 in place of 1.0) leaves all 89 pulses.
* **Start value and stock amount together:** 4 pulses in place of 89 (±1.3 %, 5 Hz, 6 s), 12 in place of 119 (±2 %).
* **Real stabs with that copy:** 14 of 17 still get pulses, 1.43 ms in place of 2.82 ms in the middle.
* **Stock count (3 in place of 5):** only cuts long runs short.
* **Not settled:** if the pulses are felt, and if the stabs can do without the extra. The logged stabs are rich (item 495).

---

## 510. Where the car rocks in 2nd gear the tune has a flatter pedal than stock; a straighter line there also stops the tip-in pulses — **ANSWERS plan row 323; 2026-12-30; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/pedal_map_rocking_trace.txt`. Check: `scripts/trace/emu_pedal_map_rocking.py` (4 checks, all PASS).

* **11 to 18 % pedal, 1600 to 2800 rpm:** 8 to 11 torque units per 1 % pedal in the tune, 12 to 18 in stock. Under 8 % pedal the tune is about twice as steep.
* **Same foot swing (±1.3 %, 5 Hz, 2400 rpm):** ±24 units in the tune, ±31 in stock, ±20 with a straight line from 8 to 31 % pedal.
* **Tip-in pulses:** 89 in the tune, 0 with the straight line, 0 in stock. A threshold effect: a larger swing can start them again (inferred).
* **Price of the straight line:** less torque asked for at 20 to 31 % pedal, and a steeper plate near 30 %.
* **Not a recommendation;** tried only in memory.

---

## 511. Boost does not care about air temperature above 50 °F in the tune; below that the duty limit shrinks first and the target only from 32 °F — **ANSWERS plan row 324; ADDS to items 126, 481 and 506; 2026-12-31; SINGLE READER; EMULATION, DUTY PROVEN IN THE LOGS**

Trace: `disassembly/analysis/cold_air_boost_trace.txt`. Check: `scripts/trace/emu_cold_air_boost.py` (7 checks, all PASS).

| Intake air | 20.19e target / duty at 4000 rpm | stock target / duty at 4000 rpm |
|---|---|---|
| 14 °F (−10 °C) | 16.7 psi / 54 % | 10.8 psi / 30 % |
| 32 °F (0 °C) | 18.3 / 64 | 11.7 / 46 |
| 41 °F (5 °C) | 18.3 / 68 | 12.2 / 52 |
| 50 °F (10 °C) | 18.3 / 72 | 12.7 / 58 |
| 68 °F (20 °C) | 18.3 / 72 | 13.6 / 63 |
| 140 °F (60 °C) | 18.3 / 73 | 13.6 / 73 |

(Full pedal, 3rd gear, boost 6 psi short of the target. 20.19c has the same two tables as 20.19e.)

* **The cold cut is on the duty limit too,** so the boost feedback cannot make up for it. At 32 to 50 °F the tune asks for the full target with less duty to get there.
* **Seen on the car:** in four cold stretches (36 to 50 °F) the program's duty is within 0.25 % of the log. Told 68 °F instead, it gives 2.6 to 7.6 % too much.
* **Hot air:** stock adds up to 11.7 % duty, the tune nothing. Neither lowers the target.
* **For log reviews:** 65 to 75 % duty instead of 80 in cold air is this table, not a fault. Compare spool only between pulls at the same air temperature, or above 50 °F.
* **Not shown:** whether this costs spool on the car. None of the cold logged pulls got to its target. A full pull in air under 45 °F would settle it; the usual channels are enough.

---

## 512. A cold start with 10 % alcohol fuel is 3.5 % leaner only until closed loop starts (13 to 47 s), still rich; the learned cell for 6 to 23 g/s removes it — **ANSWERS plan row 325 and the open point of item 505; 2026-12-31; SINGLE READER; EMULATION WITH AN ENGINE MODEL**

Trace: `disassembly/analysis/cold_start_alcohol_trace.txt`. Check: `scripts/trace/emu_cold_start_alcohol.py` (5 checks, all PASS).

* **Nothing learned yet:** the whole 3.5 % is missing until closed loop starts; 4 s later it is gone. Closed loop starts at 13 s (20 °C) or 18 s (0 °C) with a quick sensor, at 47 s with the slowest one in the logs.
* **Still rich:** lambda 0.69 to 0.89 at 0 °C and 0.86 to 0.93 at 20 °C, because the start fuel is far richer than that.
* **Learned fuel works from the first second of a cold start**, but a cold fast idle draws 9 to 13 g/s, so it is the **second** cell (`0xFFFF3174`, 6 to 23 g/s) that counts, not the warm-idle cell.
* **After a fill-up with other fuel:** some warm light cruising, then the next cold start is right.
* **Not in the model:** alcohol evaporates worse in the cold, so the real engine may notice more; cranking.

---

## 513. P2096 and P2097 cannot come in the tune, for two reasons: both are switched off, and the value they watch stays 0 without the rear trim — **ANSWERS plan row 326; CORRECTS item 502 ("P2096 is stored"); 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/p2096_in_the_tune_trace.txt`. Check: `scripts/trace/emu_p2096_in_the_tune.py` (5 checks, all PASS).

| 20.19e with | `0xFFFF318C` after 5 min, front sensor 5 % rich | P2096 |
|---|---|---|
| trim off, codes off (as flashed) | 0 | nothing |
| trim off, codes on | 0 | nothing |
| trim on, codes off (the copy of item 502) | -0.0265, past the limit of -0.024 after 290 s | the test fails, no mark is left |
| trim on, codes on | the same | marked as failed; stored in the second such drive |

* **Switches:** `0x09A7B6` and `0x09A7BD`, 1 in stock, 0 in 20.19c/e. `0x09ED90` returns at once when the byte is not 1.
* **Error in item 502:** the emulator's list `said` notes every call of `0x09ED90`, switched off or not. It is a list of failed tests, not of codes. No other item from 450 on names a switched-off code.
* **For the car:** nothing in the ECU warns of a front sensor that drifts up to 15 %. Comparing wideband and command (item 498) is the only check.

---

## 514. Near 100 % open the log shows the injector with the most room: cylinders 2 to 4 are 3 to 4 % wider than the logged cylinder 1 from 5600 rpm up — **ANSWERS plan row 327; ADDS to item 493; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/injector_time_per_cylinder_trace.txt`. Check: `scripts/trace/emu_injector_time_per_cylinder.py` (4 checks, all PASS); logs: `scripts/trace/injector_per_cylinder_in_logs.py`.

| rpm | Load at 100 %, cylinder 1 (logged) | Cylinder 2 | 3 | 4 |
|---|---|---|---|---|
| 5400 | 3.44 | 3.38 | 3.35 | 3.37 |
| 5600 | 3.32 | 3.19 | 3.16 | 3.19 |
| 6000 | 3.07 | 2.97 | 2.97 | 2.97 |
| 6600 | 2.79 | 2.71 | 2.71 | 2.71 |

* **Why:** "Per Injector Pulse Width Compensation A" (cylinder 1) takes 4.7 to 5.5 % away there, B to D only 0.8 to 1.6 %. Factory values, the same in the tune. Above 6000 rpm the last row is held.
* **Logged pulse** = `0xFFFF7D84`, cylinder 1 with dead time. **Rule: from 5600 rpm up add 3 to 4 % to the logged duty; 96 % in the log is the end.**
* **On the car:** in 15 of 55 rows from 5000 rpm at full pedal cylinders 2 to 4 were at 100 % or more, mostly 102 to 103 % (20.19c). The log showed it once. That is within what an always-open injector gains, so no leaning is expected, and none was seen.
* **Optional log:** f32 `0xFFFF7D8C` (cylinder 3 with dead time) instead of the normal pulse.

---

## 515. The boost compensation by gear exists for 1st gear only, and in the tune a cut that brings the target under 12 psi gives MORE boost, not less — **ANSWERS plan row 328; CORRECTS the last line of item 504; ADDS to item 126; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/gear_boost_compensation_trace.txt`. Check: `scripts/trace/emu_gear_boost_compensation.py` (5 checks, all PASS).

| Factor in 2nd (copy with one code byte changed) | Target at 6000 rpm | Duty | Boost |
|---|---|---|---|
| 1 | 17.4 psi | 58 % | 17.7 psi |
| 0.90 | 14.2 | 53 % | 15.0 |
| 0.84 | 12.3 | 50 % | 13.5 |
| 0.82 | 11.7 | **60 %** | **18.5** |
| 0.60 | 4.7 | 60 % | 18.5 |

* **The code asks for gear 1** (`0x013B36`), so no table gives 2nd gear its own boost. Only "Requested Torque Limit A" acts per gear (item 504).
* **The factor is on absolute pressure:** 0.9 takes about 3 psi off.
* **The trap, for any low target:** under 12 psi (`0x0C0BD4`; 4 psi in stock) the correction stops, and the start duty does not follow the target. **A "Target Boost" cell under 12 to 13 psi lowers boost only if the duty tables are lowered too.**
* **After the shift** the full target is back within 50 ms, boost about 0.1 to 0.2 s later than without a cut. No codes.
* Not a proposal: 2nd gear would need a code patch.

---

## 516. An 80 against 90 % duty test needs 6 to 40 pulls a side, not two, and the program steps in only at 22 psi — **ANSWERS plan row 329; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/duty_test_pulls_trace.txt`. Check: `scripts/trace/emu_duty_test_pulls.py` (5 checks, all PASS); `scripts/trace/spool_spread_in_logs.py` for the logs.

* **Spread in the logs:** at the same duty in 2nd gear boost rises 2.1 to 5.8 psi per second with a spread of 0.4 to 1.2. Seeing 15 % more takes 23 to 40 pulls at each setting, 30 % more 6 to 10. Back-to-back pulls may need fewer (not measured).
* **The cap alone gives 85 %, not 90.** Cap and `Max Wastegate Duty` at 90 give 90 up to 2800 rpm, then 88, 86, 83 at 3000, 3200, 3400 rpm, because initial duty + P is less than the limit there. Adds to item 507: the initial table does nothing only while the limit is the lower of the two.
* **Log:** RPM, speed, intake temperature, f32 `0xFFFF620C` (boost; the standard pressure stops at 18.4 psi), `0xFFFF5C98` (duty), `0xFFFF5CC4` (limit), `0xFFFF5CAC` (P), `0xFFFF5CB0` (I), `0xFFFF5CA4` (target).
* **Use 20.19e:** 19.2 to 19.5 psi at most in the model, no code. 20.19c passes the P0108 limit with or without the change.
* **The program is no safety net:** P0108 needs 22.1 psi for 0.58 s and then only sets duty to 0, no help with a stuck wastegate. The driver has to lift.
* Not a proposal. The cap of 80 is the owner's choice, with the valve frequency change.

---

## 517. A boost cut that works needs two numbers in 20.19e: the limit at about 21 psi and the wait byte `0x0CBC0D` from 63 to 5 — **ANSWERS plan row 330; ADDS to items 418 and 516; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/boost_cut_that_works_trace.txt`. Check: `scripts/trace/emu_boost_cut_that_works.py` (5 checks, all PASS); logs: `scripts/trace/boost_peaks_in_logs.py`.

| Wastegate stays shut, limit 21 psi | Highest boost in the model | P0108 |
|---|---|---|
| as flashed (25.6 psi, 2.0 s) | runs on up | at 0.58 s over 22.1 psi, no cut |
| wait 63 (2.0 s) | runs on up | the same |
| wait 16 (0.5 s) | runs on up | comes and ends the cut |
| wait 10 (0.32 s) | 29 psi, or runs on if boost falls slowly | sometimes |
| wait 5 (0.16 s) | 25 psi | never |

* **The limit alone does nothing:** the wait has to be shorter than the 0.58 s of P0108, with room for boost to fall.
* **Normal pulls:** none of 18 with six turbo models is cut (highest 20.0 psi). Highest boost in the 20.19e logs: 17.8 psi.
* **Not for 20.19c:** its logs stood over 21 psi for up to 0.52 s in good pulls.
* **When it acts** all injectors go off and on again each time boost has fallen 3.2 psi, and P0244 is stored.
* **Not a proposal;** tried only in memory. `0x0CBC0D` has no definition. How boost really falls with the injectors off is not known.

---

## 518. The injector worksheet is right and complete: with all its numbers in a copy, fuel is the same within 0.04 % from cranking to 6500 rpm — **ANSWERS plan row 331; CONFIRMS items 230, 324, 414 and 416 together; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/injector_swap_whole_program_trace.txt`. Check: `scripts/trace/emu_injector_swap_whole_program.py` (4 checks, all PASS).

| 1000 cc/min, in the copy | Cranking | Light load, lift-off | Cruise, full pedal | Fuel pump estimate |
|---|---|---|---|---|
| whole worksheet | as today | as today | as today | as today |
| only what ECUFlash can show | as today | 9 to 21 % more injector time | as today | 45 % low |
| "Injector Flow Scaling" alone | 82 % too much | 9 to 21 % more | cylinders up to 5 % apart, tip-in 80 % too much | 45 % low |

* **So the six numbers without a definition** (`0x0CC400`, `0x0CD058`, `0x0CBE08`, `0x0D6028`, `0x0C14D0`, `0x0C7360`) have to be changed too.
* **Dead time becomes the big item:** 0.1 ms wrong is 14 % at idle after the swap (8 % today), 1.3 % at full pedal. Trims off at idle but right at full pedal mean dead time, not the flow number.
* **Not known here:** dead time, real flow and smallest steady pulse of the new injectors.

---

## 519. The present injectors feed about 23 psi at 5200 rpm, 19 at 5600 and 15.5 at 6000 to 6400; 20.19e asks for 17 at 6000 — **ANSWERS plan row 332; ADDS to items 493 and 514; 2026-12-31; SINGLE READER; LOGS, WITH THE PROGRAM AS SECOND WAY**

Trace: `disassembly/analysis/boost_for_the_injectors_trace.txt`. Check: `scripts/trace/emu_boost_for_the_injectors.py` (3 checks, all PASS; needs the raw logs).

| rpm | Boost with cylinders 2 to 4 at 100 %, intake air 50 / 80 / 110 °F | Target 20.19c | Target 20.19e |
|---|---|---|---|
| 5200 | 21.1 / 23.1 / 25.2 psi | 21.5 | 18 |
| 5600 | 17.3 / 19.2 / 21.1 | **20.6** | 18 |
| 6000 | 13.8 / 15.5 / 17.2 | **18.5** | **17** |
| 6400 | 13.6 / 15.3 / 16.9 | **18** | 15 |

* **Two ways agree within 1.6 psi;** the second gives the higher numbers. The logged rows over 100 % fit the first.
* **Cold air costs room:** about 2 psi less per 30 °F.
* **Would fit down to 50 °F:** 17 psi at 5600, 14 at 6000, 13.5 at 6400. Not a proposal.
* **Going over** costs nothing for about 1 psi more (the injector no longer closes), then the mixture leans without a warning.
* **Thin data:** 13 rows at 6000 and 8 at 6400 rpm, 1 to 2 psi either way.

---

## 520. To outlast a shift the overrun cut delay needs 115 to 150 counts; the logs show almost nothing to gain — **ANSWERS plan row 333 and the question of 2026-11-24 in `docs/open-issues.md`; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/fuel_cut_delay_and_shifts_trace.txt`. Check: `scripts/trace/emu_fuel_cut_delay_and_shifts.py` (4 checks, all PASS); logs: `scripts/trace/shifts_and_cuts_in_logs.py`.

* **Rule:** the first injector stops count × 8 ms + 16 ms after the lift. All four stop 50 to 150 counts later. The count is chosen at the lift; a gear change after it does not matter.
* **563 logged upshifts:** pedal at 0 for 0.5 to 0.9 s in the middle, 0.9 to 1.3 s for nine in ten. 20.19e waits 0.07 to 0.4 s from 2250 rpm up in 1st to 3rd gear, so nearly all get a cut, mostly of one or two injectors.
* **115 counts (0.94 s)** cover most shifts, **150 (1.2 s)** nearly all.
* **Gain:** knock retard follows 9 of 539 shifts with a cut (1.7 %), two steps at most. Of the 24 without a cut none; too few to compare.
* **Cost:** every real lift, 4 to 5 times as many, starts its cut 0.7 to 1 s later.
* **Not a proposal.** What the driver feels is not in the program.

---

## 521. In steady open loop the only fuel over the command is "Engine Load Compensation (MP)", 0 to 7 %; the 0.4 AFR of richness in light boost is not from the program — **ANSWERS plan row 334 and part of item 5 in `docs/open-issues.md`; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/open_loop_fuel_over_command_trace.txt`. Check: `scripts/trace/emu_open_loop_fuel_over_command.py` (4 checks, all PASS); logs: `scripts/trace/open_loop_mixture_in_logs.py`.

* **In the program:** with that table at 0 (copy in memory) fuel is the command within 0.6 % at every point. With it, 6 % over at 3450 rpm and −2 psi, 0 from 6 psi up. The logged airflow and load do not show it.
* **In 2570 logged points:**

| Load | Fuel the program gave over the command | Wideband over the command (rich +) |
|---|---|---|
| 0.9 to 1.2 | +4.4 % | −0.6 % (the table is right on the whole) |
| 1.2 to 1.6 | +0.5 % | **+3.4 %, −0.42 AFR** |

* **So the richness in light boost** is from the airflow curve at 70 to 120 g/s, the injector curve or the wideband. These logs cannot tell which.
* **Day to day** the same load reads from −3.4 % (8-2) to +3.8 % (11-20). Intake air temperature changes nothing in the program. 12-9 was as cold as 11-20 and read −0.6 %, so it is not simply temperature.

---

## 522. The −4.20 of 8-14 is three knocks in a tenth of a second at one cylinder's rhythm, and nothing was learned from it; the learned −1.0 is one single knock in a later drive — **ANSWERS plan row 335; CORRECTS the reading of item 2 of 8-14 in `docs/open-issues.md`; 2026-12-31; SINGLE READER; LOG ROWS FED TO THE WHOLE PROGRAM**

Trace: `disassembly/analysis/deepest_knock_trace.txt`. Check: `scripts/trace/emu_deepest_knock.py` (4 checks, all PASS; needs the raw logs); logs: `scripts/trace/knock_runs_in_logs.py`.

* **8-14, 3151 rpm, load 1.49:** knocks every 4th half turn give the logged −1.4, −2.8, −4.2 row by row. Every half turn is too fast, every 8th too slow. Four half turns is one engine cycle, so one cylinder in three cycles in a row fits. The 40 ms rows do not prove it.
* **Not learned:** byte `0xFFFF7BE2` was 1 in the program (engine gaining), so the knocks went to FBKC only. FLKC stays 0 in the log too.
* **The learned −0.25 to −1.0** is one knock in `log0006`, 3287 rpm, load 1.57. The smaller numbers are the program moving to and from that cell in steps of 0.25.
* **The other −4.20, 12-9 (20.19e), 3326 rpm, load 0.96, 39 °F:** one knock, then two more half a second later, in steady cruise.
* **All 20.19c and 20.19e raw logs:** 54 events in 17.5 hours, 44 of them one single knock.

Worth a log: the knock counters, bytes `0xFFFF81AD`..`81B0` = cylinder 1 to 4 (item 532), beside FBKC, at 3100 to 3400 rpm in top gear. *(Corrected the same night: this line first named `81B6`..`81B9` and `81D0`..`81D3`. Those are sensor range and gain per cylinder; they only show if a knock came from a gain step.)*

---

## 523. One false knock costs 1.4° for up to 2.3 s at the tune's count of 70; a count of 35 halves that but nearly doubles the knocks when they are real — **ANSWERS plan row 336; ADDS to item 473; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/false_knock_return_trace.txt`. Check: `scripts/trace/emu_false_knock_return.py` (3 checks, all PASS); logs: `scripts/trace/timing_lost_to_knock_in_logs.py`.

| "Feedback Correction Negative Advance Delay" (`0x0D29DE`) | One knock, back at 0 after | Six knocks (−8.4) | Real knock, needs 1° off: knocks in 20 s | Average taken off |
|---|---|---|---|---|
| 125 (stock) | 4.0 s | 24 s | 6 | 1.57° |
| 70 (20.19c/e) | 2.3 s | 14 s | 10 | 1.56° |
| 35 | 1.2 s | 7 s | 18 | 1.55° |

* **With real knock** a shorter count gives no timing back, only more knocks. Real knock is a simple model here: a fixed limit.
* **Logs, 17.5 hours of 20.19c/e:** 15 cases within 2.5 s after a fuel cut, the deepest −2.8. The chains of −8 and more from June are gone.
* **So:** nothing to win by changing it.

---

## 524. The 5th gear timing table would work with `0x0D2D48` at −0.12; at 1.0 it would ADD 9 to 13° at full boost — **ANSWERS plan row 337; ADDS to items 128 and 417; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/fifth_gear_timing_trace.txt`. Check: `scripts/trace/emu_fifth_gear_timing.py` (5 checks, all PASS).

| `0x0D2D48` in a copy of 20.19e | 5th, 3000 rpm, load 2.5 | 5th, 4500 rpm, load 3.0 | 4th |
|---|---|---|---|
| 0.0 (as in every ROM) | 12.1° | 12.1° | no change |
| **−0.12** | 11.0° | 10.5° | no change |
| **1.0** | **21.1°** | **25.1°** | no change |

* **Why:** the program uses the raw cells (0, 0, 0, 9, 13). The editor's −1.08 and −1.56 come from the definition's factor −0.12, which the program does not have while this number is 0. **Never make it positive.**
* **It starts** half a second after the shift. With a speed sensor or network code the 3rd gear table (all 0) is used instead.
* **The activation pairs** in the tune are the wrong way round and do no harm: on from 1000 rpm and load 0.95.
* **It would not have touched** the two −4.2 events of item 522: they were at load 1.49 and 0.96, the table acts above 2.0.
* **Not a proposal.**

---

## 525. A boost target that falls with engine speed is followed 0.8 to 1.9 psi late; 20.19e as it is asks up to 2 psi more than the injectors feed at 80 °F — **ANSWERS plan row 338; ADDS to item 519; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/boost_target_for_injectors_trace.txt`. Check: `scripts/trace/emu_boost_target_for_injectors.py` (5 checks, all PASS).

| "Target Boost" at 5200 / 5600 / 6000 / 6400 rpm | Most over what the injectors feed, 80 °F | 50 °F |
|---|---|---|
| 20.19e: 18 / 18 / 17 / 15 | 1.8 to 2.3 psi | 3.5 to 4.0 |
| 18 / 17 / 14 / 13.5 | up to 0.5 | 1.3 to 2.2 |
| 17 / 15.5 / 12.8 / 12.8 | under it | 0.1 to 1.2 |

* **Start the fall about 400 rpm early:** the turbo needs 0.3 to 0.8 s to follow.
* **It matters only from 5400 to 6200 rpm,** about a second per pull in 3rd. Above that the pedal map shuts the plate (item 497).
* **No code and no hump,** and the target stays over the 12 psi the correction needs (item 515).
* **Not a proposal,** tried only in memory.

---

## 526. Knock in the 20.19c/e logs follows load, not a few cells; below load 1.5 the tune has 5 to 17° less timing than stock there, above 2.0 it has 2 to 5° more — **ANSWERS plan row 339; ADDS to items 128 and 522; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/timing_where_it_knocks_trace.txt`. Check: `scripts/trace/emu_timing_where_it_knocks.py` (3 checks, all PASS); logs: `scripts/trace/where_it_knocks_in_logs.py`.

| Load | Events | Minutes there | Per minute | Tune against stock (program, under load) |
|---|---|---|---|---|
| 0.9 to 1.2 | 34 | 103 | 0.3 | 6 to 17° less |
| 1.2 to 1.5 | 10 | 21 | 0.5 | 5 to 8° less |
| 1.5 to 2.0 | 4 | 4.4 | 0.9 | 2° less |
| over 2.0 | 9 | 1.9 | **4.8** | **2 to 5° more** |

* **Compare with stock's Non-Cruise map.** Under load the program uses that one. Stock's Cruise map has up to 14° less at light load and makes the tune look close to stock.
* **Light-load events** are single and spread over every cell, at 17 to 20° of timing. Too much timing in the map is not a likely cause (inferred).
* **Look first at load 2.0 and more, 3000 to 4400 rpm.** But that is under two minutes of logs: the rate can be wrong by half.
* **Not a proposal.** Stock timing belongs to the stock turbo, cams and fuel.

---

## 527. Light boost runs rich because the airflow curve is bumpy: 2.83 V reads 8 % too much air, 3.15 and 3.26 V 5 %, 3.52 V 6 %, the points between are right — **ANSWERS plan row 340; ADDS to item 521; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/airflow_curve_trace.txt`. Check: `scripts/trace/emu_airflow_curve.py` (4 checks, all PASS); logs: `scripts/trace/airflow_curve_in_logs.py`, `scripts/trace/airflow_curve_fit.py`.

| "MAF Sensor Scaling" point | 20.19e g/s | Reads too much by | Would fit the logs |
|---|---|---|---|
| 2.733 V | 57.4 | −1.9 % | 58.5 |
| **2.827 V** | 73.9 | **+7.7 %** | 68.6 |
| 2.912 to 3.065 V | 76.6 to 89.3 | within 1.5 % | as it is |
| **3.151 V** | 109.6 | **+5 %** | 104.1 |
| **3.260 V** | 125.7 | **+4 to +5 %** | 120.2 |
| 3.408 V | 138.5 | +1 to +3 % | 136.4 |
| **3.520 V** | 163.5 | **+6 %** | 154.4 |

* **The same points on every day** from August to December, and they are the points that stand above their neighbours in the curve (correlation 0.73). So it is the curve, not injectors or wideband (inferred).
* **Learning cannot fix it:** above 2.5 V the car is in open loop.
* **A change there** moves fuel by about the same share and timing by up to 0.8°. The boost target does not move.
* **Use it as a guide for a smooth refit,** not as a list of single points to patch. Above 3.6 V the numbers depend on the assumed wideband delay.
* **Not a proposal.**

---

## 528. The light load tilt is a fixed curve error of about ±3 % plus a summer / winter change that exists only between about 8 and 12 g/s; the program, dead time and fuel are ruled out — **ANSWERS plan row 341; ADDS to items 149, 155 and 527; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/light_load_tilt_trace.txt`. Check: `scripts/trace/emu_light_load_tilt.py` (3 checks, all PASS); logs: `scripts/trace/light_load_tilt_in_logs.py`.

| Airflow | July, August | November, December | Change |
|---|---|---|---|
| 6 g/s | +1.2 % | +3.1 % | 2 |
| **8 to 12 g/s** (1.5 to 1.8 V) | **−3 to −4 %** (lean) | **+2 to +4 %** (rich) | **6 to 8** |
| 16 to 22 g/s | +0.2 to +1.5 % | +2.6 to +3.2 % | 2 to 3 |
| 31 to 37 g/s | +1.8 % | +1.4 % | 0 |

* **Inside one day it does not follow intake air,** and the program's trims are the same at 10 and 45 °C.
* **Ruled out:** load compensation, learned airflow ranges, dead time, fuel blend (would shift all airflows alike), a fixed-size air leak (would be largest at 6 g/s).
* **Left over (inferred):** the airflow signal itself changes around 1.5 to 1.8 V: the sensor, dirt on it, or the flow past it. A change to the car between 8-22 and 11-20 would look the same.
* **Leave the curve alone there.** It now sits between summer and winter, and closed loop takes the rest.

---

## 529. A tool now reads dead time and flow error of the new injectors out of a normal drive: dead time within about 0.03 ms, flow within about 3 % — **ANSWERS plan row 342; ADDS to item 518; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/dead_time_from_trims_trace.txt`. Check: `scripts/trace/emu_dead_time_from_trims.py` (4 checks, all PASS). Tool: `scripts/trace/injector_errors_from_logs.py "logs/<folder>" --cc <number set>`.

| What is wrong (1000 cc/min, whole program) | Idle | Light load 1600 rpm | 10 g/s | 28 g/s | 39 g/s |
|---|---|---|---|---|---|
| Dead time 0.10 ms too long in the table | −16 % | −23 % | −10 % | −6.5 % | −5 % |
| Flow 5 % more than set | −5.5 % | −5.3 % | −4 % | −5 % | −4.5 % |

* **Flow shifts all trims alike, dead time shifts the short pulses most.** A wrong airflow curve drops out, because the tool compares with the logs from before the swap at the same voltage.
* **Self test:** each day of the present logs was given a made-up error. Days with 12 or more airflow bands gave dead time back within 0.03 ms and flow within 3 %. Short drives are up to twice as far off.
* **Only near 14 V.** The colder-battery cells need the data sheet, or a log with battery voltage f32 `0xFFFF4130`.
* **Keep the airflow curve unchanged for the first drive,** or the comparison breaks.
* **Not covered:** injectors that are not linear below about 1 ms.

---

## 530. A low-boost map needs three edits together; "Target Boost" alone at 12.5 psi or less gives 18 to 22 psi, more than today — **ANSWERS plan row 343; ADDS to items 126 and 515; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/lowest_boost_trace.txt`. Check: `scripts/trace/emu_lowest_boost.py` (4 checks, all PASS).

| Copy of 20.19e, full pedal in 3rd | Most boost | At 5800 rpm | Duty |
|---|---|---|---|
| as it is (18 psi) | 19 to 20 psi | 18 | 53 to 58 % |
| target 13.5 | 16 to 17 | 14.4 | 47 to 52 % |
| **target 12.5 or 10, nothing else** | **19 to 22** | **19 to 22** | **60 %, no correction** |
| target 10, threshold 4 / 5 psi | 13.5 to 14 | 11 | 41 to 46 % |
| **target 10, threshold 4 / 5, start duty 45 %** | **10.6 to 11.7** | **10.4** | 40 to 45 % |
| both duty tables 0 | the spring | the spring | 0 |

* **The three edits:** "Target Boost", "TD Activation Thresholds (Target Boost)" (`0x0C0BD4`, 12 / 13 psi in the tune, 4 / 5 in stock) and "Initial Wastegate Duty".
* **Down to 13.5 psi the target alone is enough.**
* **Simplest safe first drive:** both duty tables at 0. Boost is then what the wastegate spring holds.
* **Worth a log:** one full-pedal pull like that. No log shows the spring pressure, and no map can go below it.
* **Limits:** under 50 % duty the turbo model is a straight line drawn further. Not a proposal.

---

## 531. The two stutter edits add up: together a 2 % pedal swing gets 4 tip-in pulses in place of 119, and real stabs are not hurt by the pedal line — **ANSWERS plan row 344; ADDS to items 509 and 510; 2026-12-31; SINGLE READER; EMULATION AND LOG REPLAY**

Trace: `disassembly/analysis/both_stutter_edits_trace.txt`. Check: `scripts/trace/emu_both_stutter_edits.py` (3 checks, all PASS; about 4 minutes, needs the raw logs).

| Copy of 20.19e, 2nd gear, 2400 rpm | Pulses in 6 s, ±1.3 % | ±2 % | ±3 % | 14 logged stabs, extra fuel together |
|---|---|---|---|---|
| as it is | 89 | 119 | 151 | 24.1 ms |
| stock tip-in start value and amount | 4 | 12 | 104 | 12.4 ms |
| straight pedal line | 0 | **119** | 150 | 24.1 ms |
| **both** | **0** | **4** | 67 | 11.0 ms |

* **The line alone is fragile:** it works at 1.3 % and not at all at 2 %.
* **Stabs:** the line changes nothing. The stock amount halves their extra fuel. The logged stabs are rich (item 495), so that may be fine; only a drive can say.
* **If one is tried, the tip-in values first:** they do more and the pedal feels the same.
* **Not shown:** that fewer pulses stop the car from rocking. Not a proposal.

---

## 532. The ECU keeps a knock count for each cylinder, bytes `0xFFFF81AD` to `0xFFFF81B0`; the list of car logs is up to date with nine drives — **ANSWERS plan row 345; CORRECTS the log line of item 522; EXTENDS items 148, 411 and 443; 2026-12-31; SINGLE READER; BYTES AND EMULATION**

List: `docs/car-log-list.md`, channels to paste: `logs/logcfg_car_groups.txt`. Trace: `disassembly/analysis/knock_counters_trace.txt`. Checks: `scripts/trace/emu_knock_counters.py` (5 checks, all PASS), `scripts/trace/emu_car_log_list.py` (4 checks, all PASS).

| Byte | `0xFFFF81AD` | `0xFFFF81AE` | `0xFFFF81AF` | `0xFFFF81B0` |
|---|---|---|---|---|
| Counts knocks of | cylinder 1 | cylinder 2 | cylinder 3 | cylinder 4 |

* **No knock is lost between two log rows.** The logged knock flag is 1 for one firing only and is mostly missed at 25 rows a second. The count stays until the next restart.
* **It also counts where FBKC and FLKC stay 0:** at light load and above 6100 rpm.
* **Reading it (corrected by item 533):** look at which byte goes up at the moment FBKC or FLKC steps down. Do not compare the totals: at light load the counters go up about every 20 s without any meaning for timing. It runs to 254 and starts again at 0. Knocks at two firings in a row count once.
* **Worth adding to every log:** 4 bytes.
* **Gain and range,** bytes `0xFFFF81D0` `81D1` `81D2` `81D3` and `0xFFFF81B6` `81B7` `81B8` `81B9`, show if a single knock came right after a gain step (item 156).
* **New in the list:** G knock, H boost and duty, I first drives with the new injectors, and three drives that need no extra channel. **Taken out, answered since:** extra fuel on a pedal press (495), clutch pull (462), fuel after a cut (489).

None of these channels has been tried on the car.

---

## 533. The steps of FBKC and FLKC show every knock that matters; the logged knock flag shows one in four of them, and 98 % of its rows are light load or idle, where nothing answers — **ANSWERS plan row 346; CORRECTS how to read the counters of item 532; 2026-12-31; SINGLE READER; 17.5 HOURS OF LOGS AND EMULATION**

Trace: `disassembly/analysis/knocks_missed_trace.txt`. Checks: `scripts/trace/emu_knocks_missed.py` (3 checks, all PASS; needs the raw logs), `scripts/trace/knock_flag_in_logs.py`. Page: `docs/knock.md`.

| 57 logs of 20.19c and 20.19e | Rows |
|---|---|
| FBKC or FLKC steps down | 70 |
| of these with KNOCK_FLAG at 1 | 19 (19.8 expected for a flag that lasts one firing) |
| KNOCK_FLAG at 1 | 1,188 |
| of these without a step | 1,169: 882 at load under 0.9, 237 under 1050 rpm, 51 others (one row with a step is among the 882) |

* **Old knock counts can be compared** as long as they count steps of FBKC and FLKC. Counts of KNOCK_FLAG rows cannot.
* **The 51 others:** the same knock put into the whole program at the same row gives no step either, 51 of 51; where the car did step, 17 of 18. The load the ECU uses lags the airflow while the plate opens and was still under 1.0 in 47 of them.
* **The detector flags about once in 21 s over all driving,** up to 8 times a minute at load 0.3 and 2000 to 3000 rpm. Whether any of that is real knock cannot be told from the logs.
* **For the counters of item 532:** look at which byte goes up when FBKC steps, not at the totals.

---

## 534. A smoother airflow curve moves fuel and hardly anything else: timing +0.1° on average, boost and duty not at all — **ANSWERS plan row 347; ADDS to items 483, 494 and 527; 2026-12-31; SINGLE READER; 15 LOGGED PIECES REPLAYED IN THE WHOLE PROGRAM**

Trace: `disassembly/analysis/airflow_side_effects_trace.txt`. Check: `scripts/trace/emu_airflow_side_effects.py` (5 checks, all PASS; needs the raw logs).

The curve of item 527 (bumps at 2.83, 3.15, 3.26 and 3.52 V taken out) against 20.19e, same drive, same sensor voltage:

| | Steady driving at load 1.3 to 1.5, 3200 to 3600 rpm (12 pieces) | Highway at the edge of open loop (3 pieces) |
|---|---|---|
| Fuel | 1.6 to 5.3 % less, so 0.2 to 0.6 AFR leaner | 0.5 to 1.0 % less |
| Timing | +0.05 to +0.20° on average, −0.3 to +0.3° for moments | +0.1°, −0.3 to +0.5° for moments |
| Intake cam target | up to 3.7° less for moments | up to 2.8° less for moments |
| Boost target, duty, torque request | no change | no change |
| Time in open loop | no change | 2 to 6 points less, no more changes back and forth |
| Learned knock cell | another one in up to 20 % of the rows | under 1 % |

* **After such an edit compare fuel, nothing else.** Knock at the same spots would then be from the leaner mixture, not from timing.
* **The learned knock grid:** the other cell comes from the border at load 1.2, where nothing is learned anyway (learning starts at 1.30).
* **Not a proposal.** Whether the engine likes load 1.4 at the leaner mixture is for a drive with FBKC, FLKC and EGT in view.

---

## 535. After the injector swap the next limit is the pressure sensor code at 22.1 psi, at every engine speed; maps, airflow curve and injectors all reach further — **ANSWERS plan row 348; FOLLOWS items 418, 518 and 519; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/limits_after_swap_trace.txt`. Check: `scripts/trace/emu_limits_after_swap.py` (5 checks, all PASS; needs the raw logs).

| Limit, air at 80 °F | Boost |
|---|---|
| **P0108, 0.58 s over it: wastegate duty 0, no fuel cut** | **22.1 psi** |
| Last column of the fuel and timing maps (load 4.0) | 25 to 30 psi, 4000 rpm first |
| Boost-limit fuel cut as flashed | 25.6 psi, but P0108 switches it off |
| Pressure sensor at 5 V by its own scaling | 27.3 psi |
| End of the airflow curve (440.6 g/s) | 32 psi at 6400 rpm, more below |
| 1000 cc injectors | 61 % open at 21.5 psi and 6400 rpm; today's would need 111 % |

* **So a target of about 20 psi is the most that leaves room** for the 0 to 2 psi of overshoot seen in the model (item 478), at any engine speed.
* **About 680 cc/min would be enough** for 21.5 psi at 90 % open. 1000 cc is not needed for this turbo's airflow; it costs small-pulse range (row 349).
* **Mixture asked and timing do not change with the swap.** At 21.5 psi the maps give 9.4° at 4000 rpm and 16.2° at 6400.
* **Not in here:** knock, exhaust heat, fuel pump, and whether the turbo makes 21 psi at 6400 rpm. Load per psi above 5600 rpm rests on 23 log rows.
* **Not a proposal.**

---

## 536. With 1000 cc injectors the idle pulse is 0.7 to 0.85 ms and coasting goes down to 0.4 ms; the program's own small-pulse factor reaches that only if its gate and axis are moved up — **ANSWERS plan row 349; ADDS to items 414 and 518; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/small_pulses_after_swap_trace.txt`. Check: `scripts/trace/emu_small_pulses_after_swap.py` (4 checks, all PASS); logs: `scripts/trace/small_pulses_in_logs.py`.

| Fuel pulse without dead time, warm, from the logs: middle (shortest 1 %) | Today 550.7 cc | 680 cc | 1000 cc |
|---|---|---|---|
| Idle, standing | 1.50 (1.28) ms | 1.21 (1.04) | 0.83 (0.70) |
| Coasting with fuel on | 1.37 (0.95) | 1.11 (0.77) | 0.75 (0.52) |
| Last second before a coasting cut | 1.21 (0.77) | 0.98 (0.62) | 0.67 (0.42) |
| Pedal, load under 0.3 | 1.36 (0.99) | 1.10 (0.80) | 0.75 (0.55) |
| Pedal, load 0.3 and more | 3.43 (1.52) | 2.78 (1.23) | 1.89 (0.84) |

* **For choosing injectors:** the data sheet should show an even flow from about 0.7 ms up for 1000 cc, without dead time. Under that the trims have to cover it at idle.
* **The program's own factor** (record `0x0AC760`, gate `0x0CC400`, axis `0x0CD058`) adds fuel to short pulses. With the worksheet numbers it starts at 0.33 ms, where the engine never is.
* **It can be used:** with gate and axis doubled (1.2 ms) it added 10 % at idle and 30 % at light load in the copy, and nothing at cruise. The factors at `0x0CD078` would then come from the data sheet. No definition exists for any of the three.
* **Left at today's 0.6 ms** it does little: 5 % more fuel while coasting, nothing at idle.
* **Not known:** how the new injectors behave under 1 ms.

---

## 537. Timing in boost is best taken out of "Base Timing Primary Non-Cruise"; taken out of "Knock Correction Advance Max" it switches IAM off where that table falls under 3.8° — **ANSWERS plan row 350; FOLLOWS item 526; ADDS to items 127 and 243; 2026-12-31; SINGLE READER; EMULATION ONLY**

Trace: `disassembly/analysis/less_timing_in_boost_trace.txt`. Check: `scripts/trace/emu_less_timing_in_boost.py` (6 checks, all PASS).

Two degrees less at load 2.13 and more, 2600 to 4400 rpm, tried in copies of 20.19e:

| Edit | Cells | Timing there | After thirty knocks in a row |
|---|---|---|---|
| Primary, Non-Cruise only | 54 | −2.1° | IAM 0, grid learned, as before |
| Primary and "Reference" twins, both modes | 216 | −2.1° | the same |
| **"Knock Correction Advance Max", both modes** | 108 | −2.1° | **IAM stays 1.0** |

* **The border is 3.8° of knock advance** (`0x0D2EDC`, "Rough Correction Minimum KC Advance Map Value"). The tune has 5.27° there, so up to 1.4° can come out of that table without harm.
* **Under 3.8° after a flash or a wipe** not even the learned grid works there until the ECU has confirmed IAM somewhere else (bit 0 of byte `0xFFFF3244`). Only FBKC answers.
* **The smallest edit is enough:** under load the program is in Non-Cruise, and the "Reference" twin is only an upper limit (item 127). Lowering Primary needs no twin; raising it does.
* **Nothing else moves:** cam target, duty, mixture, torque request and the neighbours at load 1.9 and under, 2200 and 4800 rpm.
* **Not a proposal.** Item 526 rests on nine knocks in two minutes above load 2.0. More log time there comes first.

---

## 538. The learned fuel cell full pedal uses is filled by cruise at 40 to 50 g/s, which wants up to 3 % less fuel; full pedal does not, so once it fills, full pedal runs about 1.5 % leaner — **ANSWERS plan row 351; NUMBERS CORRECTED by item 542; ADDS to items 116, 480, 505 and 527; 2026-12-31; SINGLE READER; 17.5 HOURS OF LOGS AND EMULATION**

Trace: `disassembly/analysis/learned_fuel_at_full_pedal_trace.txt`. Check: `scripts/trace/emu_learned_fuel_at_full_pedal.py` (5 checks, all PASS); logs: `scripts/trace/learned_fuel_at_full_pedal.py`.

| Airflow | What the logs ask for | What the cell held |
|---|---|---|
| over 40 g/s, closed loop (almost all of it 40 to 50) | AFC + AFL −2 to −5 % counting changes of load; **calm driving 0 to −3 %** (item 542) | 0 to −0.8 %, 20.19c up to +1.6 |
| 60 to 170 g/s, open loop | 3 to 4 % less fuel | the same cell |
| 170 to 220 g/s, open loop | 1 % **more** fuel (19 points) | the same cell |

* **Why it is still empty:** closed loop over 40 g/s comes in short pieces, 24 minutes of 5.7 hours. Learning needs calm driving (inferred). Two minutes at a steady 43 g/s fill it in the whole program.
* **What happens then:** full pedal 3 % leaner for a curve that reads 4 % too high at 43 g/s only.
  *(Item 542: with the errors of the calm log rows the cell ends near −1.5 %, not −3.)*
* **With the limit at 50 g/s, as in stock,** ("A/F Learning #1 Airflow Ranges", `0x0CC07C`) that value goes into the cell below and full pedal keeps 0. Closed loop over 50 g/s was 0.1 minutes in all logs.
* **The price:** full pedal then never learns anything, also not a change of fuel (item 505: 3.5 % with 10 % alcohol).
* **Watch it together with item 494:** closed loop up to load 1.06 on the highway means more time over 40 g/s, so this cell would fill.
* **Better than both:** the smoother airflow curve first (item 527), then the cell has little to learn.
* **Not a proposal.** AFR 11.0 asked becomes about 11.2 (11.4 in the first version of this item); no danger by itself, but it changes between drives. Before comparing full-pedal fuel look at AFL during the pull.

---

## 539. 7.7 hours of 20.19e logs test the cam and open-loop edits only; 18 psi was reached once for a moment, and full torque at 6400 rpm not at all — **ANSWERS plan row 352; ADDS to items 491 and 526; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/what_19e_logs_tested_trace.txt`. Check: `scripts/trace/emu_what_19e_changed.py` (5 checks, all PASS); logs: `scripts/trace/tested_cells_in_logs.py`, `scripts/trace/cam_cells_before_after.py`.

| Edit in 20.19e | Time in the changed cells | Result |
|---|---|---|
| Cam +2.5 to +4° at load 1.0 to 1.3 | 63 min | **works:** 14.0° logged, table 14.3 (20.19c 12.4) |
| Open loop later, 3300 to 4400 rpm | 63 min | **works:** open loop at load 0.75 to 0.80 falls from 36 to 7 %, at 0.80 to 0.85 from 64 to 42 % |
| Target Boost 18 psi | 13 s in 23 logs, in short pieces | target is read right; reached once: 17.8 psi at 3400 rpm, 85 mph, target 17.5 |
| Initial Wastegate Duty | 22 s | too short to judge |
| Max Wastegate Duty | 3 s | not tested |
| Full torque at 6400 rpm | 0.2 s, at 20 % pedal | **not tested**; no row over 6000 rpm above 25 % pedal |
| Knock grid columns 1.2 / 1.7 / 2.2 / 2.8 | learned at load 1.1 to 1.7, −1.0 at most | upper two columns not tested |

* **Knock in the changed cam cells:** same boxes of rpm and load, 0.59 steps a minute with 20.19e, 0.37 with 20.19c. **Not proven to be the cam:** 28 of the 37 events sit in two pieces of one trip, and intake air was 53 °F against 86, which alone adds over a degree of timing.
* **If it is to be settled:** the same hill and speed twice, steady load 1.1 to 1.4 at 2900 to 3300 rpm, FBKC and FLKC logged; once with each cam table.
* **Open loop must be read from the `CL/OL` column** (10 = open). The command moves between 14.2 and 15 in closed loop too; "below 14.6" gave the opposite answer here.
* **One pull to 6500 rpm tests four of these edits at once** (drive H in `docs/car-log-list.md`). Injector limits of items 519 and 525 first: 18 psi is more than they feed from about 5700 rpm.

---

## 540. Six small edits in one copy of 20.19e each still do their job; only the airflow curve and the timing edit touch each other, 0.8° at one point of a pull — **ANSWERS plan row 353; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/small_edits_together_trace.txt`. Check: `scripts/trace/emu_small_edits_together.py` (6 checks, all PASS).

| Edit | Item | Alone | All six together |
|---|---|---|---|
| Stock tip-in start and amount, straight pedal line | 531 | 0 and 67 pulses for 89 and 151 | the same |
| Boost cut 21 psi, wait 5 | 517 | 25.3 psi with a stuck wastegate, no P0108 | the same |
| Target Boost 17 / 14 / 13.5 psi from 5600 rpm | 525 | 17.8 / 15.4 / 9.9 psi at 5600 / 6000 / 6400 | the same |
| Open loop from load 1.06 | 494 | 12 % open, 11 hops, for 36 % and 31 | the same |
| Smoother airflow curve | 527 | pulse 11.9 to 11.4 ms at 3600 rpm (corrected by 553) | the same |
| 2° less timing above load 2.13 | 537 | −0.9° at 3600 rpm in a pull | **+0.6°** |

* **Why the last one:** the smoother curve takes the ECU's load at 3600 rpm from 2.00 to 1.91, so the timing edit has not begun yet. From 3800 rpm on both add up.
* **Order that follows:** airflow curve first, a log, then timing. Any cell chosen from older logs sits at a load 3 to 5 % too high where the curve was corrected.
* **No byte is used by two edits,** so each can be put in or left out on its own.
* **Normal pull with all six:** 18.9 psi at most, no cut, no code.
* **Not in the copy:** the low-boost map of item 530, which wants the opposite of the boost edit here.
* **Not a proposal.** On the car one edit at a time still tells more.

---

## 541. The December knock steps come while load is rising, not with more timing or more cam than calm driving at the same spot — **ANSWERS plan row 354; ADDS to items 494 and 539; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/knock_bunches_trace.txt`. Check: `scripts/trace/emu_knock_bunches.py` (5 checks, all PASS); logs: `scripts/trace/knock_bunches_in_logs.py`.

| 23 knock steps of 20.19e over 2600 rpm, load 0.9 to 1.5 | At the knock | Calm seconds, same rpm and load |
|---|---|---|
| Timing | 19.8° | 19.9° |
| Cam | 13.7° | 14.0° |
| Intake air | 54 °F | 54 °F |
| Wideband | 12.6 | 12.4 |
| Pressure over atmosphere | −0.7 psi | −0.2 psi |
| Within 1 s of going to open loop | **22 %** | **6 %** |

* **Pressure behind airflow and a leaner wideband** both say: load was just going up. The program is not late there: mixture command and timing follow the held values (checked for 0.3, 1 and 3 s).
* **The cam edit does not add timing:** 20.19c and 20.19e give the same timing to 0.1° with 3.1° more cam.
* **Cold air does:** 18.6° at 30 °C, 20.1° at 12, 20.3° at 4 (3200 rpm, load 1.2). That is the 53 against 86 °F of item 539: about 1.5° more in the 20.19e logs.
* **So the higher rate of item 539** has a likely cause other than the cam (inferred).
* **Before the open loop edge is moved (item 494):** the command at load 0.98 becomes 14.5 in place of 13.1, and knock steps come just at this change-over. 5 of the 23 were under load 1.06. Move it in two steps, and look at FBKC and FLKC between.
* **Limits:** 23 events, 18 columns compared; one or two differ by chance. The wideband is 0.3 s late.

---

## 542. Closed loop up to load 1.06 fills the learned fuel cell of full pedal within a minute, but only to −1.5 %: 0.16 AFR leaner at full pedal — **ANSWERS plan row 355; CORRECTS the numbers of item 538; ADDS to item 494; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/closed_loop_learned_fuel_trace.txt`. Check: `scripts/trace/emu_closed_loop_learned_fuel.py` (5 checks, all PASS); logs: `scripts/trace/closed_loop_trims_over_40.py`.

| 300 s of logged highway in the whole program | Closed loop over 40 g/s | Cell after 50 s / 300 s | Full pedal gets |
|---|---|---|---|
| 20.19e as it is | 37 s | 0 / −1.4 % | −1.4 % |
| Open loop edge at load 1.06 (item 494) | 137 s | −1.1 / −1.5 % | −1.5 % |
| the same, last airflow limit 50 g/s | 137 s | 0 / −0.1 % | −0.1 % |
| edge at 1.06, curve errors twice as large | 137 s | −1.5 / −2.3 % | −2.3 % |

* **So the edge edit of item 494 does not need the limit at 50 g/s.** It changes when the cell fills, not how far.
* **Correction to item 538:** it took the middle of all rows, also those with load changing, and got −2 to −5 %. Calm rows give 0 to −3 % at 34 to 60 g/s, and open loop over the same airflow is right within 1 %.
* **Why the value is small:** the curve errors change sign between 36 and 57 g/s (+2.4 % at 42, −0.7 % at 57), and the cell learns their mean.
* **The car agrees:** 12-9, the longest highway trip, held −0.8 %.

---

## 543. The worksheet for 680 cc injectors is ready and proven; they keep idle pulses at 1.0 ms and are 85 to 97 % open at 22 psi — **ANSWERS plan row 356; FOLLOWS items 518, 535 and 536; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/injector_swap_680_trace.txt`. Check: `scripts/trace/emu_injector_swap_680.py` (3 checks, all PASS). Worksheet: `docs/injector-rescale-worksheet-680cc.txt`.

| | Today (551) | 680 cc | 1000 cc |
|---|---|---|---|
| Fuel against today, cranking to 6500 rpm | | within 0.01 % | within 0.02 % |
| Pulse at warm idle | 1.26 ms | 1.02 | 0.70 |
| Pulse when coasting down | 0.57 ms | 0.47 | 0.32 |
| 0.1 ms of wrong dead time at idle | 8 % | 10 % | 14 % |
| Open at load 3.47 (22 psi), 5200 / 5600 / 6000 / 6400 rpm | 94 / 106 / 112 / 120 % | 76 / 85 / 91 / 97 % | 52 / 58 / 62 / 66 % |

* **Percent open is without dead time** (about 1 ms more, 4 to 5 points) and at full filling. Above 5600 rpm the engine fills less than that (item 535), so 6000 and 6400 are upper bounds.
* **What 680 cc leaves no room for:** more than 22 psi above 5600 rpm, or fuel with much alcohol.
* **The same six numbers without a definition** have to be changed, with k = 0.8098.
* **Not known here:** dead time and real flow of any such injector at this car's fuel pressure. Dead time comes from the data sheet.

---

## 544. A 22 psi target runs without a code if P0108 goes to 4.7 V and the boost cut to 23.5 psi with its wait at 5; moving P0108 alone leaves the car without any boost cut — **ANSWERS plan row 357; FOLLOWS items 418, 517 and 535; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/p0108_limit_moved_trace.txt`. Check: `scripts/trace/emu_p0108_limit_moved.py` (7 checks, all PASS).

| Copy of 20.19e asking for 22 psi | Good pulls, three turbos | Wastegate stuck shut |
|---|---|---|
| limits as flashed | P0108 in 2 of 3 | P0108, no cut, boost runs on |
| P0108 at 4.7 V, nothing else | clean | P0108 later, no cut, boost runs on |
| **P0108 at 4.7 V, cut 23.5 psi, wait 5** | **clean, 22.5 psi at most** | **cut, 27.5 to 28 psi at most, no P0108** |
| P0108 wait back to stock (31), cut 23.5, wait 5 | P0108 in 1 of 3 | cut, the same |
| cut with wait 16 (0.5 s) | | 36 psi |

* **The numbers:** "Manifold Pressure Sensor Limits (CEL)" `0x0D8A88`, "Manifold Pressure Sensor CEL Delays" `0x0D8A39`, "Boost Limit (Fuel Cut)" `0x0D2560`, and the wait byte `0x0CBC0D`, which has no definition.
* **How far the sensor goes:** 4.7 V is 24.3 psi of boost, 5 V is 27.3. Above that the ECU is blind, so the cut limit belongs under about 24 psi.
* **A broken sensor wire (5 V) still sets P0108** after 0.54 s. With the short wait the injectors are also off for that third of a second. The same holds for the copy of item 517.
* **Above 22.6 psi** the one-byte pressure for a scan tool stops rising. Log f32 `0xFFFF620C`.
* **Not a proposal.** Today's injectors do not feed 22 psi above about 5300 rpm (item 519). Knock and exhaust heat are not in the model.

---

## 545. The pull that tests the boost edits of 20.19e is 3rd gear from 2500 rpm; stop the first one at 5200 rpm, where half the changed cells are used and the injectors still have room — **ANSWERS plan row 358; FOLLOWS items 519, 525 and 539; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/pull_that_tests_19e_trace.txt`. Check: `scripts/trace/emu_pull_that_tests_19e.py` (3 checks, all PASS).

| Full pedal from 2500 rpm | to 5200 rpm | to 6000 | to 6600 |
|---|---|---|---|
| 2nd gear: seconds, changed cells used | 2.3 s, 16 | 3.0 s, 22 | 3.6 s, 25 |
| **3rd gear** | **4.9 s, 16** | **6.4 s, 22** | **7.5 s, 31** |
| 4th gear | 9.0 s, 16 | 11.7 s, 22 | 13.7 s, 28 |

* **142 cells of Target Boost and the two duty tables were changed;** one full-pedal pull reaches 31. The others belong to part pedal, or can be reached only on the way.
* **Injectors (corrected by item 553; first given 7 points too high):** 85 % open at 5200 rpm, 95 % at 5600, 98 % at 6000 (model, widest cylinder, dead time not in it). So a pull to 6000 tests the injectors as well, and they fail the test on paper (item 525).
* **All is well if** boost is 18 to 19 psi from about 4000 rpm with a target of 18.3, and duty settles between 54 and 64 %. Duty at 65 (the max table) with boost under target: the limit is too low for this turbo.
* **The 6400 row:** start duty 30 and limit 45 let boost fall from 17 to about 11 psi between 6000 and 6400 rpm. The full torque put in there gives little.
* **The upper knock grid columns** (load 2.2 and 2.8) are used from about 3700 rpm in any of these pulls.
* **Table to hold beside the log:** `docs/car-log-list.md`, drive H.

---

## 546. In freezing air 20.19e asks for 2 to 4.4 psi more than the injectors feed from 5600 rpm up; the worst is 30 °F, because the ECU lowers the target only below that — **ANSWERS plan row 359; ADDS to items 511, 519 and 525; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/boost_in_freezing_air_trace.txt`. Check: `scripts/trace/emu_boost_in_freezing_air.py` (5 checks, all PASS; needs the raw logs).

Target minus what the injectors feed, psi (+ = too much):

| rpm | 10 °F | 30 °F | 50 °F | 80 °F | 110 °F |
|---|---|---|---|---|---|
| 5200 | −2.4 | −1.6 | −2.8 | −4.8 | −6.9 |
| 5600 | +1.1 | **+2.0** | +1.0 | −0.9 | −2.8 |
| 6000 | +3.4 | **+4.4** | +3.5 | +1.8 | +0.1 |
| 6400 | +1.7 | **+2.6** | +1.7 | 0 | −1.6 |

* **"Target Boost Compensation (IAT)"** gives 0.99 at 30 °F and 0.93 at 10. To stay at what the injectors feed, 0.88 (5600 rpm), 0.74 (6000) and 0.82 (6400) would be needed at 30 °F. One factor for all speeds would take too much at 4000 rpm, so the target table by rpm is the better place (item 525).
* **The duty limit** falls too in the cold (72 to 61 % at 5200 rpm), so the car may not reach the target. That is no protection to count on.
* **Until then, in air under 50 °F:** off the pedal by about 5300 rpm.
* **Check of the air temperature rule:** in the logs load per psi is 1.6 to 15.9 % higher in cold air (41 to 45 °F against 82 to 91), the rule says 8 to 10; the middle is within 1 %. No logged boost was colder than that range shows, so 10 to 30 °F is the rule carried on.
* **Thin data:** the feed limit at 6000 and 6400 rpm rests on a handful of log rows (item 519), 1 to 2 psi either way.

---

## 547. A new tune file can be checked for the known traps before the flash: `python scripts/check_tune.py NEW.bin` — **ANSWERS plan row 360; 2026-12-31; SINGLE READER; TOOL, TESTED ON COPIES**

Trace: `disassembly/analysis/check_tune_trace.txt`. Check: `scripts/trace/emu_check_tune.py` (6 checks, all PASS).

It compares a file with 20.19e (or a second file you name), lists the tables changed, and names:

| Group | Traps |
|---|---|
| File | checksum, bytes changed that no definition names, an axis that goes down, edits in tables that do nothing |
| Boost | target within 2 psi of P0108, boost cut that cannot act or waits long, target too low for the correction, duty over 80, target over what the injectors feed, target changed without duty |
| Timing | Primary above its "Reference" twin, knock advance under the IAM border, gear timing factor above 0 |
| Pedal and rev limit | SI-DRIVE maps or Limits A and B not equal, zero torque request, 4th gear limit, rev limit stages not equal |
| Fuel | lean cells in boost, airflow curve that goes down, CL to OL Delay, airflow curve together with timing, injector size without all its numbers, dead time forgotten |

* **On 20.19e:** two traps, both known: the boost cut cannot act (item 418), and the 6000 rpm target is 1.5 psi over the injectors (item 519).
* **Tested:** 19 bad edits, each seen and nothing else blamed; four harmless edits stay quiet; the repaired setups of items 517, 519 and 518 lose their trap.
* **Not a safety check.** "No trap found" says nothing about knock, heat, or an edit this project has not looked at.
* **Two rules are rough:** the feed limit is for 80 °F air (item 546), and lean means over 12.5 AFR from load 2.0 and 2400 rpm, a plain choice.

---

## 548. After the smoother airflow curve no other map has to follow: timing moves by 0.9° at most, the mixture command by 0.1 AFR nearly everywhere; only loads read from older logs need correcting — **ANSWERS plan row 361; FOLLOWS items 527, 534 and 540; 2026-12-31; SINGLE READER; EMULATION, WEIGHTED WITH THE LOGS**

Trace: `disassembly/analysis/after_the_airflow_curve_trace.txt`. Check: `scripts/trace/emu_after_the_airflow_curve.py` (5 checks, all PASS; the log times need the raw logs).

151 points, 1600 to 6400 rpm, same sensor voltage, 20.19e against the copy with the curve of item 527. **To find the cell an older log row will use after the edit:**

| Sensor voltage in the log | 2.83 | 2.91 to 3.07 | 3.15 | 3.26 | 3.41 | 3.52 | 3.61 | 3.84 | 3.97 |
|---|---|---|---|---|---|---|---|---|---|
| Load after the edit | −7 % | ±1 % | −5 % | −4 % | −2 % | −5 to −6 % | −2 to −3 % | +1 to +2 % | +2 to +3 % |

* **Timing:** +0.05° on average over the time in the logs. The most is +0.9° at 4800 rpm (load 0.92 and 2.04) and +0.6 to +0.7° at 3200 to 4400 rpm and load 2.0 to 2.5, the area where the logs knock (item 526). So look at FBKC there first.
* **The other way at the top:** at 3.97 V the load goes up and timing down, 0.8° at 4800 rpm.
* **Mixture command:** leaner by up to 0.1 AFR, with two steps: +0.44 at 4400 rpm, load 1.0, and +0.28 at 3600 rpm, load 2.7. That comes on top of the 4 to 7 % less fuel from the curve itself.
* **Learned knock cell:** another one at 8 of 128 points. The grid need not be wiped by hand; a flash does that anyway (item 379).
* **No cliff found** between the points the curve moves. Steepest: 1.5° per 0.1 load at 4800 rpm under load 1.0.
* **Not a proposal.**

---

## 549. The five "open threads" of the plan are all answered: `[7F48]` is the base timing map alone, and the 930 °C trip changes nothing — **ANSWERS plan row 362; CLOSES the open point of items 86 and 89; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/open_threads_trace.txt`. Check: `scripts/trace/emu_open_threads.py` (6 checks, all PASS).

| Thread (August) | Answer | Item |
|---|---|---|
| Who uses the 930 °C trip `[79FC]` | the open-loop delay, already 0; trip on or off gives the same command, timing and injector time | 95, 409, here |
| The unnamed tables | listed with their measured input and target | 369, 370 |
| `[7F48]`, `[7E90]` in the exhaust estimate | base map alone, and final timing | here |
| Knock follower gains `[80FC]`, `[8100]`, `[8104]` | 0.0625, 0.05, 0.02 in steady running | 148 |
| Who empties the log `[2060]` | nobody; it is the ECU's own fault log | 372 |

* **New for the exhaust estimate:** its third input is map + full knock advance − final timing. That is all timing held back: by knock, by hot intake air, by IAM. Cold coolant adds timing and makes it negative.
* **First guess corrected:** `[7F48]` was expected to include the coolant and air terms. It does not.

---

## 550. The last small open cells: none is a lever; equipment bytes `0x0C3038` and `39` change nothing, `0x0C3037` belongs to the anti-theft area — **ANSWERS plan row 363; CORRECTS item 337's "set one flag that no code was found to read" for the first byte; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/equipment_bytes_trace.txt`. Check: `scripts/trace/emu_equipment_bytes.py` (4 checks, all PASS).

| Cell | Answer | Item |
|---|---|---|
| `[5C4B]` | 1 only at 100 % front heater duty | 308 |
| `[6A29]` bit 5 | vapour valve half open in open-loop enrichment; its flow is not counted in the fuel | 308 |
| `[A56A]`, `[ACE6]` | P0441 test, never runs in the tune; leak test, only from a scan tool | 357, 354 |
| `[AF71]`..`[AFB5]` | the live values a scan tool reads | 371 |
| `0x0C3038`, `0x0C3039` | other values change ten flag bytes that nothing reads, and no other byte of RAM in idle, cruise, pull and lift | here |
| `0x0C3037` | its copy `[61E4]` is read by the starter and anti-theft area; not followed (item 241). Do not change it | here |

* **Four of the five had been answered** without a note at the row's source.

---

## 551. In a full-pedal pull the ECU gives no less timing at 140 °F intake air than at 80 from 4000 rpm up: the thinner air lowers the load, and the map gives back what the temperature table takes — **ANSWERS plan row 364; ADDS to item 481; bears on `docs/open-issues.md` item 4; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL, AND LOGS**

Trace: `disassembly/analysis/hot_air_full_pedal_trace.txt`. Check: `scripts/trace/emu_hot_air_full_pedal.py` (4 checks, all PASS; needs the raw logs).

20.19e, 3rd gear from 2500 rpm, same turbo:

| Intake air | Timing at 3200 / 3600 / 4000 / 4800 / 5600 rpm | Load at 4800 | Boost | Widest injector at 6000 |
|---|---|---|---|---|
| 50 °F | 17.3 / 15.5 / 12.3 / 12.6 / 14.9 | 3.32 | 18.7 psi | 104 % |
| 80 °F | 16.6 / 14.6 / 11.1 / 11.4 / 13.7 | 3.13 | 18.7 | 98 % |
| 110 °F | 16.1 / 14.0 / 10.7 / 11.3 / 13.7 | 2.97 | 18.7 | 93 % |
| 140 °F | 15.4 / 13.4 / 10.8 / 11.7 / 13.9 | 2.82 | 18.7 | 88 % |

* **What it means (inferred):** hot air at the same boost knocks more easily, and the ECU takes nothing off for it above 4000 rpm. Only FBKC answers. Item 481's 0.39° per 10 °F holds at the same load, not at the same boost.
* **Good side:** the injectors have 10 points more room at 140 °F.
* **Corrected by item 553:** injector numbers were 6 to 8 points too high at first.
* **In the logs** there is no sign of more knock in hot air: over load 1.2, 1.8 steps a minute under 60 °F, 4.7 at 60 to 80, 8.7 at 80 to 95, 3.7 at 95 to 110, none in the one minute over 110. The groups differ in load, and over load 2.0 there is almost nothing above 95 °F. (Matched for rpm, load and load rise the difference between 80 to 95 °F and cooler air is gone: item 563.)
* **So the missing log stays missing.** One 3rd gear pull to 5200 rpm at 100 °F or more, with FBKC, FLKC and bytes `0xFFFF81AD`..`81B0`; expect the timing of the table above. Lower than that is knock.
* **Not in the model:** the turbo may make less boost in hot air, and the charge cooler's own heat.

---

## 552. Light-load knock in hot air was a 20.18 problem: 5.3 events a minute there, 0.4 in 20.18a, 0.3 in the 20.19 revs; the 1.4° given back in 20.19 did not bring it back — **ANSWERS plan row 365; bears on `docs/open-issues.md` item 3; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/light_load_hot_trace.txt`. Check: `scripts/trace/emu_light_load_hot.py` (4 checks, all PASS; needs the raw logs).

Knock events (steps down of FBKC or FLKC, 1 s apart), load 0.8 to 1.2, 1500 to 3000 rpm, intake air over 95 °F:

| | 20.12 to 20.17a | **20.18** | 20.18a | 20.19 to 20.19e |
|---|---|---|---|---|
| Minutes in the logs | 10 | 20.5 | 7.2 | 15.4 |
| Events | 16 | **108** | 3 | 5 |
| A minute | 1.6 | **5.3** | 0.4 | 0.3 |

* **In the 20.19 revs hot air is no worse than cool air** at light load: 0.13 a minute at 95 to 110 °F and 0.44 over 110, against 0.21 to 0.49 below. Little time over 110 (7 minutes, 3 events).
* **The air table:** "Timing Compensation A (IAT)" takes 1.8° between 80 and 127 °F in the tune, before and after the change.
* **Timing at the two spots of the open issue:** 1779 rpm at 127 °F: 13.9° (stock 22.9). 2735 rpm at 110 °F: 17.1° (stock 32.1). Held points without knock correction.
* **First wording corrected before it went out:** "the older revs had 3.4 a minute" was true only on paper; one rev made nearly all of it.
* **Not split here:** which of the edits from 20.18 to 20.18a ended it. **Answered later:** the intake cam maps, the only difference (item 557).
* **Open issue 3** can stay on "do not chase".

---

## 553. In 4th gear the test pull uses the 350 columns of the three boost tables, in 3rd the 360 columns: no cell is shared, so each gear tests its own 16 edits; and injector room in items 545 and 551 was stated 7 points too low — **ANSWERS plan row 366; CORRECTS numbers in items 540, 545 and 551; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/fourth_gear_pull_trace.txt`. Check: `scripts/trace/emu_fourth_gear_pull.py` (3 checks, all PASS).

20.19e, full pedal from 2500 to 5200 rpm:

| | 3rd | 4th |
|---|---|---|
| Torque request, column used | 365 to 383, **360** | 350, **350** |
| Changed cells used | 16 | 16 others |
| Full boost from | 4000 rpm | 3600 rpm |
| Time over 15 psi | 2.5 s | 5.9 s |
| Duty once boost is there | 54 to 65 % | 53 to 65 % |
| Timing at 3200 / 3600 / 4000 / 5200 rpm | 16.6 / 14.7 / 11.2 / 12.6 | 14.2 / 10.7 / 11.2 / 12.6 |
| Widest injector at 4000 / 5200 rpm | 68 / 85 % | 65 / 84 % |
| Speed at 5200 rpm | 65 mph | 87 mph |

* **The 350 and 360 columns now hold nearly the same numbers** (target 18 in both; max duty 65 against 71 to 74), so a good 3rd gear pull makes a good 4th gear pull likely. A later edit has to be made in **both** columns, or the gears differ.
* **Under 4000 rpm 4th has 2 to 4° less timing**, because boost comes earlier. That is the map, not knock.
* **3rd stays the first pull:** shorter and slower. 4th is the better one for the duty question, with more than twice the time at full boost.
* **The mistake:** the model pulls in items 540, 545 and 551 began 15 s after the start with a hot engine. The program adds fuel for about 33 s then (`[7A14]`, item 477). Boost, duty and timing did not change; fuel was 7 to 10 % too high. All three were run again after 40 s. Of the other scripts that read fuel, five were run with the term held at 0 and gave the same output.

---

## 554. New injectors with a dead time 0.1 ms off start and idle normally; 0.3 ms too short runs lean (lambda 1.23) for the first half minute of a 20 °C start, and cranking itself hardly notices — **ANSWERS plan row 367; ADDS to items 512, 518 and 529; 2026-12-31; SINGLE READER; EMULATION WITH AN ENGINE MODEL**

Trace: `disassembly/analysis/cold_start_dead_time_trace.txt`. Check: `scripts/trace/emu_cold_start_dead_time.py` (5 checks, all PASS).

Lambda, 1000 cc/min worksheet in 20.19e; error = table minus real dead time:

| | −0.3 ms | −0.2 | −0.1 | 0 | +0.1 | +0.2 | +0.3 |
|---|---|---|---|---|---|---|---|
| Start at 0 °C, 5 s | 0.94 | 0.85 | 0.78 | 0.72 | 0.67 | 0.62 | 0.58 |
| Start at 20 °C, 5 s | **1.23** | 1.08 | 0.97 | 0.88 | 0.80 | 0.73 | 0.68 |
| Hot restart, 10 s | **1.19** | 1.02 | 0.90 | 0.80 | 0.72 | 0.66 | 0.61 |
| Hot, after 60 s | **1.18** | 1.02 | 0.97 | 0.97 | 0.97 | 0.97 | 0.87 |

* **680 cc is about two thirds as sensitive:** −0.3 ms gives 1.09 at 20 °C.
* **Cranking:** the cold pulses are 13 to 38 ms, so 0.3 ms is 1 to 2 %. On a hot engine the pulse is 2.8 ms and it is 11 %.
* **The program cannot help before closed loop,** here 12 s hot and 30 s cold. AFC then has 25 % and uses it up at 0.3 ms on a hot engine; after that only slow learning helps.
* **Would it start?** Within 0.1 ms yes (inferred from lambda 0.67 to 0.97). At −0.2 to −0.3 ms expect it to catch and then stumble; at +0.3 ms and 0 °C wet plugs are possible. The model knows no misfire.
* **Cold battery:** the error at 9 to 11 V can differ from the one at 14 V. Only the data sheet covers that.

---

## 555. Injectors that are 5 or 10 % off their label: closed loop hides it in seconds, the first full pedal has all of it, and no code comes before 24 % too small or 34 % too big — **ANSWERS plan row 368; ADDS to items 328, 518 and 529; 2026-12-31; SINGLE READER; EMULATION WITH AN ENGINE MODEL**

Trace: `disassembly/analysis/wrong_injector_size_trace.txt`. Check: `scripts/trace/emu_wrong_injector_size.py` (4 checks, all PASS; about 8 minutes).

| Real flow against the set one | First full pedal after the flash | AFC + AFL in cruise | Full pedal after a minute at 43 g/s |
|---|---|---|---|
| −20 % | **25 % lean** | +22 % | 14 % lean |
| −10 % | **11 % lean** | +10 % | 1 % lean |
| −5 % | **5 % lean** | +5 % | right |
| +5 % | 5 % rich | −5 % | 2 % rich |
| +10 % | 9 % rich | −10 % | 2 % rich |
| +20 % | 17 % rich | −18 % | 6 % rich |

* **Full pedal uses only the learned value of the cell over 40 g/s** (items 474, 538, 542). On the real car that cell is seldom reached in closed loop, so count on the second column, not on the last one.
* **Learning takes 0.18 % a second and stops at 25 %;** AFC has another 25 %. Together they hold lambda at target down to about −35 %.
* **Codes:** the limit is ±27 % from 10 g/s up and ±38 % at 4 g/s, for about 50 s. That is −24 % or +34 % in flow. A silent lamp says nothing about a 10 % error.
* **Idle** shows more than cruise when small injectors are also slow to open; the tool of item 529 separates the two.
* **So after a swap:** closed loop first, correct "Injector Flow Scaling", then full pedal. Added to `docs/injector-rescale.md`.

---

## 556. 0.1 AFR in the high-load map is worth 0.3 psi of boost at the injectors; the command of 10.3 to 10.9 in a pull is the map's 11.0 plus fuel for the rising load, gone 2 s later — **ANSWERS plan row 369; SECOND PROOF of open hole 12 (`[73B4]`); ADDS to items 519 and 521; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/mixture_injector_room_trace.txt`. Check: `scripts/trace/emu_mixture_injector_room.py` (5 checks, all PASS; needs the raw logs).

| Map from load 2.9 up | Widest injector at 5600 / 6000 / 6400 rpm, 18 psi, without dead time | Boost for the same injector time as now |
|---|---|---|
| 10.8 | 95 / 101 / 108 % | −0.6 psi |
| **11.0 (now)** | 94 / 100 / 106 % | 0 |
| 11.2 | 92 / 98 / 104 % | +0.6 |
| 11.4 | 90 / 96 / 102 % | +1.2 |
| 11.6 | 89 / 94 / 101 % | +1.8 |

* **Small lever:** even 11.6 does not make room for the 17 psi that 20.19e asks at 6000 rpm on a cold day (item 546). Lower target or bigger injectors do.
* **Costs the safety margin:** a leaner map runs hotter and knocks sooner. The program has no answer to heat (item 551). Not a proposal.
* **The extra fuel:** while boost rises `[73B4]` adds up to 0.09 (10.35 asked instead of 11.07). 1 s after boost is steady a tenth of an AFR is left. With `[73B4]` at 0 the command is the map.
* **The logs agree:** 3.7 % over the map when load passes 2.4, 1.3 % after 1 s, −0.5 % after 2 s.
* **For log reviews:** compare the command with the map only from 2 s into full boost.

---

## 557. Less intake cam advance alone ended the hot light-load knock of 20.18: 7.0 events a minute became 0.5 with the same timing; 20.19e gives 2 to 3° of that cam back and has not been driven in hot air — **ANSWERS plan row 370 and the open point of item 552; 2026-12-31; SINGLE READER; FILES, EMULATION AND LOGS**

Trace: `disassembly/analysis/hot_knock_cam_trace.txt`. Check: `scripts/trace/emu_hot_knock_cam.py` (4 checks, all PASS; needs the raw logs).

* **One variable:** 20.18 and 20.18a differ in 276 bytes, all in the two intake cam maps. Timing and everything else is the same.

1500 to 3000 rpm, load 0.8 to 1.2, knock events a minute (minutes logged):

| Spots where 20.18a took 4° or more of cam out | Air 95 °F and up | Cooler air |
|---|---|---|
| 20.18 | **7.0** (15.5) | 3.2 (11.1) |
| 20.18a | 0.5 (5.4) | 0.5 (27.7) |
| 20.19c | 0.4 (9.7) | 0.3 (23.4) |
| 20.19e | **no log** | 0.5 (25.3) |

* **Where less than 4° was taken out** (the light end) no rev knocked at all, 38 minutes.
* **Cam target at 2400 rpm, load 1.0 / 1.2:** 20.18 20.0 / 21.5, 20.18a to 20.19c 12.5 / 10.8, **20.19e 15.0 / 14.0**, stock 18.3 / 15.0. Stock holds more cam with far more timing there, so cam alone is not the fault; on this engine and fuel the pair of 20.18 was.
* **For 20.19e:** it has the cam half-way back **and** 2° more timing than 20.18a. Cool air shows nothing unusual (12 events in 25 minutes against 6 in 23; could be chance). **The first warm days are the test:** 2000 to 3000 rpm, load 1.0 to 1.2, intake air over 95 °F. Log FBKC, FLKC and bytes `0xFFFF81AD`..`81B0`.
* **If it comes back:** the cam maps are the lever that is proven to work.

---

## 558. The whole-program model rests on sound ground: of the codes it always carries only two do anything, U0122 (pedal limited above about 5000 rpm) and P0032 (no closed loop, no learning), and both were already handled by hand — **ANSWERS plan row 371; CORRECTS one column of item 527; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/codes_of_the_model_car_trace.txt`. Check: `scripts/trace/emu_codes_of_the_model_car.py` (5 checks, all PASS).

The same drive of 20.19e with and without stored codes, 102 readings in six states:

| Code (why the model has it) | What it changes |
|---|---|
| U0122 (no network) | above about 5000 rpm: torque request 360 → 182, plate 96 → 37 %, boost target and duty down |
| P0032 (no front O2 heater) | no closed loop, no fuel learning |
| P0340, P0345, P0462, P2089, P2093 | nothing that was read |
| P0038, P0138 | switched off in the file |

* **Never changed by any code:** timing, knock advance, IAM, cam target, mixture command, load.
* **The boost scripts** hold `[971C]` and `[9704]` at 0 and give the boost, duty and throttle of a car without codes. The fuel scripts switch the sensor on by hand.
* **Seven scripts of this batch series run again** without codes: same output, except codes that they look for on purpose, and the boost target in the three top rows of item 527. There old and new airflow curve still give the same target.
* **For the car:** a real P0032 (front O2 heater circuit) or U0122 has the same effects. With P0032 stored AFC and AFL stand still, so such a log says nothing about the airflow curve.

---

## 559. A full pull can be made to back off in hot air with two existing tables, without touching cool air or light load: 3.5° less timing or 1.3 psi less boost at 140 °F — **ANSWERS plan row 372; FOLLOWS item 551; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/hot_pull_backs_off_trace.txt`. Check: `scripts/trace/emu_hot_pull_backs_off.py` (5 checks, all PASS).

Copies of 20.19e in memory, full pedal in 3rd:

| | Edit | 80 °F | 110 °F | 140 °F | Light load (to 1.1) |
|---|---|---|---|---|---|
| Timing | "Timing Compensation A (IAT)": 104 / 122 / 140 °F and up from −2.5 / −3.2 / −3.9 to −3.5 / −5.3 / −7.4; "… Activation": −39 % below load 1.3 | same | −1.4° | **−3.5°** | at most 0.6° |
| Boost | "Target Boost Compensation (IAT)": last cell (104 °F) 0 → −5 % | −0.4 psi | −1.3 psi | **−1.3 psi** | same |

* **The activation table is the key for timing:** it says by rpm and load how much of the air table counts (−100 = nothing, 0 = all). The steeper table can so work in boost only.
* **The boost table is coarse:** six points, the last at 104 °F, and it fades in from 68 °F. Above 104 °F it stays at the last value. Its 5 % is of the pressure from zero, so 1.6 psi of target. Lower boost gives up to 0.5° of timing back through the map.
* **How much is needed is not known.** No log has a pull above 95 °F over load 2.0 (item 551). If the first hot pull shows FBKC, this is where to act; if not, leave it.
* **Not a proposal;** tried only in memory.
* **Item 578:** the lower share also gives light load 0.6° more timing at 80 °F.

---

## 560. Warm, the tune's extra fuel for a fast load rise is about 60 % of stock's peak but 86 to 89 % of the fuel; in the logs ordinary rises stay near 15.4 at the leanest, so there is no reason to add any — **ANSWERS plan row 373; ADDS to items 111, 495 and 556; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/load_rise_fuel_trace.txt`. Check: `scripts/trace/emu_load_rise_fuel.py` (5 checks, all PASS); logs: `scripts/trace/load_rise_in_logs.py`.

* **What the tune changed:** rows 2 and 3 of "Tau Input A Rising Load Activation" (`0x0CD6E6`), from 60 °C up: 0.50 → 0.30 and 0.50 → 0.25 when hot. Every rev from 20.8 on has it. Putting stock's rows back in 20.19e gives stock's numbers, so that is the whole difference.

Peak of `[73B4]` at 90 °C coolant (0.10 = 10 % more fuel):

| Rise | Stock | 20.19e |
|---|---|---|
| Small step, 2 psi in 0.15 s | 0.10 | 0.06 |
| Stab, 8 psi in 0.2 s | 0.32 | 0.20 |
| Big stab, 13 psi in 0.3 s | 0.33 | 0.21 |
| Roll-in, 10 psi in 1.5 s | 0.04 | 0.04 |
| Spool-up, 21 psi in 1.2 s | 0.12 | 0.11 |

* **Cold engine:** at 40 °C both give three times the hot amount, and the same.
* **Logs, 527 warm rises of 3 psi or more in half a second with no fuel cut near them:** leanest reading 15.4 in the middle, then 12.4. Over 16.5 in about 13 %. 20.19c and 20.19e look alike.
* **The 27 biggest (over 5 psi)** read over 16.5 in 59 %. Too few and too mixed to act on; item 495 found the 47 logged stabs rich after the first moment.
* **Reading trap:** within a second of a fuel cut or shift the wideband shows 19 to 20. That is air from the cut, not a lean tip-in. Check IPW = 0 first.

---

## 561. The tune file checker now also sees a half-done injector swap from the other side, four kinds of wrong dead time, and boost edits made for one gear only — **ANSWERS plan row 374; ADDS to item 547; 2026-12-31; SINGLE READER; TOOL, TESTED ON COPIES**

Trace: `disassembly/analysis/check_tune_swap_trace.txt`. Check: `scripts/trace/emu_check_tune.py` (6 checks, all PASS, now 25 bad edits).

| New key | What it finds |
|---|---|
| `halfswap` | three or more tables of the swap worksheet changed, but "Injector Flow Scaling" still old (until now only the other way round was seen) |
| `deadrows` | the three rows of "Injector Latency_" not equal |
| `deadshape` | dead time that does not fall with rising battery voltage |
| `deadbig` | dead time at 14 V moved over 0.3 ms with the same injector flow (item 554) |
| `deadsize` | dead time outside 0.3 to 1.6 ms at 14 V |
| `column` (to look at) | target or duty edited in only one of the columns 350 and 360: 3rd gear reads 360, 4th 350 (item 553) |

* **Repaired:** the finished worksheet was told that "Throttle Tip-in Enrichment A" does nothing. True, but it belongs to the worksheet, so it is quiet now when the cranking tables changed too.
* **Quiet as it should be:** 0.05 ms on the dead time, duty changed in both columns.
* **The limits 0.3 and 1.6 ms are a plain choice,** not read from the ROM.

---

## 562. For pump gas and up to 20 psi, 850 cc injectors have room at every engine speed, 680 cc up to 5600 rpm; 1000 cc is only needed for E85 and has the shortest idle pulse — **ANSWERS plan row 375; BRINGS TOGETHER items 519, 535, 536, 543, 554 and 555; 2026-12-31; SINGLE READER; EMULATION PLUS ARITHMETIC ON LOGGED NUMBERS**

Trace: `disassembly/analysis/which_injector_size_trace.txt`. Check: `scripts/trace/emu_which_injector_size.py` (3 checks, all PASS). New worksheet: `docs/injector-rescale-worksheet-850cc.txt`.

| | Today (551) | 680 cc | 850 cc | 1000 cc |
|---|---|---|---|---|
| Fuel pulse at warm idle | 1.26 ms | 1.02 | 0.82 | 0.70 |
| Fuel pulse at light load | 0.69 ms | 0.56 | 0.45 | 0.38 |
| 0.1 ms of wrong dead time at idle | 8 % | 10 % | 12 % | 14 % |
| Boost it feeds at 90 % open, 80 °F air: 5200 / 5600 / 6000 / 6400 rpm | 19 / 16 / 12 / 12 | 27 / 23 / 19 / 18 | 37 / 32 / 27 / 27 | 47 / 40 / 34 / 34 |
| The same in 50 °F air | 17 / 14 / 11 / 11 | 25 / 21 / 17 / 17 | 35 / 29 / 25 / 24 | 43 / 37 / 32 / 31 |
| E85, 80 °F: 5200 / 6400 rpm | 9 / 4 | 15 / 9 | 22 / 14 | 29 / 20 |

* **The pressure side stops first:** code P0108 at 22.1 psi, so about 20 psi is the most to ask for (item 535). More injector than that needs is paid for at idle only.
* **Worksheets:** with any of the three the whole program gives today's fuel within 0.03 %, cranking included.
* **Item 535 said 680 cc is enough for 21.5 psi.** That leaves out dead time and uses the other of the two ways of item 519, which reads 1 to 2 psi higher. With dead time and the careful numbers it is 18.4 psi at 6400 rpm and 90 % open.
* **What decides more than the size:** a data sheet with dead time against voltage at 43.5 psi and an even flow down to the idle pulse above. Without it any size is a guess.
* **Not a proposal.** Dead time was taken as today's 0.81 ms for all; alcohol factors (1.13, 1.42) are common figures, not from the ROM. Pump and fuel lines are not looked at.

---

## 563. Knock at 80 to 95 °F is not worse than in cooler air once the driving is the same: 23 steps where 21 were to be expected; what counts is load and above all rising load — **ANSWERS plan row 376; SETTLES the open point of item 551; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/warm_knock_trace.txt`. Check: `scripts/trace/emu_warm_knock.py` (4 checks, all PASS; needs the raw logs); logs: `scripts/trace/warm_knock_in_logs.py`.

All logs of 20.19 to 20.19e, load over 1.2; cells of 500 rpm × 0.3 load × load rising or not:

| Comparison in the same cells | Knock steps | Expected if air made no difference |
|---|---|---|
| 80 to 95 °F against 60 to 80 | 23 | 21.0 |
| 80 to 95 °F against under 60 | 23 | 20.9 |
| 95 to 110 °F against 60 to 80 | 2 | 3.7 |

* **Load rising against steady:** 41 steps in 8 minutes against 46 in 34, almost **4 times** the rate. At load 1.2 to 1.5 3 times, at 2.1 to 2.7 3 to 5 times.
* **Where the warm steps come from:** 41 of 46 from three drives (7-19, the 8-14 weekend, 8-22). All are single steps of −1.4°.
* **The program already allows for air:** at the same rpm and load it takes 1.4° off from 70 to 105 °F. In a full pull that is given back by the lower load (item 551).
* **The 8.7 a minute of item 551** counted every step, also several within a second, on 20.19c and 20.19e only. Counted once a second it is 4.5 for 20.19c and 3.2 for all revs.
* **What this cannot say:** anything over load 2.4 in warm air (about a minute of it), or over 110 °F.

---

## 564. Full pedal within 20 s of a hot start runs about 1 AFR richer and fills the injectors by 5600 rpm; wait half a minute — **ANSWERS plan row 377; ADDS to items 477 and 553; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/full_pedal_after_start_trace.txt`. Check: `scripts/trace/emu_full_pedal_after_start.py` (4 checks, all PASS).

20.19e, 3rd gear from 2500 rpm, coolant 90 °C at the start:

| Pedal down after | Mixture asked at 4000 / 4800 / 5600 rpm | Widest injector at 4800 / 5600 / 6000 |
|---|---|---|
| 3 s, 10 s | 9.5 / 9.9 / 9.9 | 88 / 106 / 109 % |
| 20 s | 10.0 / 10.4 / 10.6 | 83 / 99 / 102 % |
| 30 s and more | 10.5 / 11.0 / 11.0 | 79 / 95 / 98 % |

* **Boost and timing are the same** whenever the pull begins.
* **Only after a hot start,** coolant 79 °C and up (item 477). Started at 60 °C the pull is normal from the third second.
* **While the pedal is down the extra fades slowly:** begun after 3 s it is still 0.36 at 6000 rpm.
* **Stock does the same:** 95 % open at 5600 rpm instead of 86.
* **For test pulls and logs:** wait 40 s after any start. No log has such a pull sooner, so nothing logged so far is affected.

---

## 565. At the knocks the cam is where its map wants it, or behind, not ahead: 8 of 188 steps with more than 3° too much — **ANSWERS plan row 378 (row 381 was answered before, item 482); ADDS to items 476, 541, 557 and 563; 2026-12-31; SINGLE READER; LOGS AND EMULATION**

Trace: `disassembly/analysis/cam_at_knock_trace.txt`. Check: `scripts/trace/emu_cam_at_knock.py` (4 checks, all PASS; needs the raw logs); logs: `scripts/trace/cam_at_knock_in_logs.py`.

Logged cam minus the map of the file that was on the car, load 0.8 to 3.2, 1500 to 5500 rpm:

| | Knock steps | Cam over map at the knock, middle | Same cells without knock | More than 3° over: knock / calm |
|---|---|---|---|---|
| 20.18a to 20.19e, steady load | 125 | −0.2° | −0.2° | 2 / 2 % |
| 20.18a to 20.19e, load rising | 63 | −0.6° | −0.7° | 10 / 6 % |
| 20.18, load rising | 75 | **−5.1°** | −1.5° | 0 / 0 % |

* **So neither cam lag nor overshoot explains the knock of a rising load.** In 20.18 the cam was still on its way up when it knocked.
* **Timing at the knock** is the same as in calm driving in the newer revs (17 to 20°).
* **The program is not ahead either:** with load going up in half a second its cam target stays within 2° (ahead) and 3° (behind) of the map.
* **The map itself is bumpy:** at 3000 rpm it goes 18 → 11 to 15 → 30° from load 0.5 over 1.0 to 2.4. The cam has to go down and up in one pedal push.
* **What is left for a rising load** (not tested here): cylinder filling ahead of the airflow sensor, fuel on the walls, and false knock noise. Six of the 63 steps had the cam over 3° too far; too few to tell from chance.

---

## 566. With the pedal already open nothing in the program takes timing off while load rises: timing stays within 0.4° of the map, and no table can change that — **ANSWERS plan row 379; FOLLOWS item 563; ADDS to items 104, 122 and 224; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/timing_in_a_load_rise_trace.txt`. Check: `scripts/trace/emu_timing_in_a_load_rise.py` (3 checks, all PASS).

The terms of the final timing sum (`0x03F618`..`0x03F674`, addresses read from the ROM) during load rises from 0.3 or 0.5 to 2.4 in 0.3 to 1 s:

| Pedal before the rise | Terms that move on their own | Timing against steady timing at the same load |
|---|---|---|
| Open | none | within 0.4° (20.19e), 0.8° (stock) |
| Closed, rpm steady | the coasting level of 20° fading into the map (`[7F0C]`, item 122) | 8 to 9° less for a moment at the start (stock 21°) |
| Closed, rpm climbing | the same plus `[805C]`, the anti-shunt pull (item 224) | 15° less for 0.2 s in 3rd |

* **So for the knock that comes with rising load** (item 563) the program has no lever of its own. What remains is less timing in the cells themselves, steady driving included (item 537), or less cam there (item 557).
* **The anti-shunt tables** (`0x0ADE58`, 40 bytes per gear) act only within 0.7 s of leaving a closed pedal and cannot be turned to this use.
* **For logs:** a load rise from part pedal that shows timing more than 1° under the map at its load is knock correction or intake air, nothing else.

---

## 567. Taking timing off in cold air is a clean one-table edit, but the logs give no case for it: the cold knock is one drive, 12-9, and 41 to 60 °F knocks less than warm air — **ANSWERS plan row 380; ADDS to items 541, 559 and 563; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/less_timing_cold_trace.txt`. Check: `scripts/trace/emu_less_timing_cold.py` (5 checks, all PASS); logs: `scripts/trace/cold_knock_matched.py`.

**The edit, tried in memory:** "Timing Compensation A (IAT)" at 50 / 32 / 14 °F and colder from 0 to −0.4 / −1.1 / −1.8.

* **It does just that** from load 0.6 up: 3000 rpm, load 1.2 gives 19.0 / 19.3 / 19.7 / 18.5° at 32 / 41 / 50 / 80 °F instead of 20.0 / 20.0 / 20.0 / 18.5. Load 0.3, idle after a start and everything at 80 °F stay the same. A full pull at 32 °F gets 1.1° less.

**The logs of 20.19e, load over 0.8, same cells of rpm, load and load rise:**

| Air | Knock steps | Expected if air made no difference |
|---|---|---|
| Under 41 °F against 41 to 60 | 12 | 4.4 |
| 41 to 60 °F against over 60 | 13 | 23.3 |
| Under 41 °F without the log of 12-9 | 0 | 0.2 |

* **All 14 cold steps are in one log** (12-9, `log0001`, 10.5 minutes). That can be the air, the fuel of that tank or the road.
* **No steady trend:** 41 to 60 °F is the quietest of the three.
* **What would settle it:** two or three more drives under 41 °F with load over 0.8. If they knock like 12-9, this table is the place; if not, leave it.

---

## 568. The cam step of 20.19e can be taken back on its own: 28 cells in each cam map, up to 3.9° less, and nothing else in the program moves — **ANSWERS plan row 382; FOLLOWS item 557; 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/cam_put_back_trace.txt`. Check: `scripts/trace/emu_cam_put_back.py` (4 checks, all PASS).

* **The cells:** columns of load 0.95 to 1.35, rows of 1500 to 3600 rpm, in "Intake Cam Advance Angle Cruise (AVCS)" and "… Non-Cruise (AVCS)", with the values of 20.18a to 20.19c. Both maps have to be edited alike.

| Cam target at 2800 rpm, load | 0.8 | 1.0 | 1.1 | 1.2 | 1.5 |
|---|---|---|---|---|---|
| 20.19e | 17.3° | 14.7 | 14.0 | 14.3 | 20.7 |
| Put back | 17.3° | 11.8 | 10.3 | 11.1 | 20.7 |

* **Timing, mixture, load, boost, throttle, injector time and codes** are the same at all 20 points tried. The program never asks for the cam when it works out fuel or timing (item 476).
* **The engine does notice:** less cam takes less air, so the same torque needs 2 to 4 points more pedal (seen when 20.18a came, `docs/tune-state.md`). That is not in the emulation.
* **When:** only if the first warm days bring knock at 2000 to 3000 rpm and load 1.0 to 1.2 (item 557). In cool air 20.19e is fine.
* **The other way round** would be 2° less timing in the same cells; that costs torque at once, the cam edit first costs pedal.

---

## 569. The two "lean hot restarts" were cold starts: the first rows of a log can still show the coolant of the drive before — **ANSWERS plan row 383 and the open line of item 477; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/two_lean_restarts_trace.txt`. Checks: `scripts/trace/emu_two_lean_restarts.py` (3 checks, all PASS), `scripts/trace/stale_first_rows_in_logs.py` (1 check, PASS).

| Log | Coolant in the first rows | 0.2 s later | Fuel asked for, distance to the program at the real coolant | At 86 °C |
|---|---|---|---|---|
| 8-2, `log0008` | 187 °F | 72 °F | 0.46 AFR | 0.58 |
| 12-9, `log0002` | 183 °F | 93 °F | 0.65 AFR | 2.02 |

* **Nothing is wrong with the hot restart fuel** and nothing with the car.
* **13 of 105 logs begin this way**, for 0.04 to 0.32 s; in six of seven looked at, the value is the last one of the log before or within 2 °F of it.
* **For any log:** read the coolant (and intake air) of a start 2 s after the first row.
* **Old results:** `start_idle_in_logs.py` (item 485) took it from the start row; now 2 s later. Its groups shift by one to three starts and its conclusion stands. Scripts that need a warm engine lose nothing but a few rows.
* **Not established:** whether the logger or the ECU supplies the old value. The ECU clears that RAM at a reset (item 117), so the logger is likelier (inferred).

---

## 570. Three trim readings tell the usual injector mistakes apart; the order of the first drives is now on one page — **ANSWERS plan row 384; JOINS items 480, 518, 529, 530, 554, 555 and 561; 2026-12-31; SINGLE READER; EMULATION**

Page: `docs/first-drives-after-injectors.md`. Trace: `disassembly/analysis/first_drives_after_swap_trace.txt`. Check: `scripts/trace/emu_first_drives_after_swap.py` (4 checks, all PASS).

Eleven cases in the whole program, 1000 cc/min worksheet in copies of 20.19e, against the same program with the worksheet done right:

* **With everything right** the trims, the throttle stab and the full pedal are those of today's 20.19e.
* **Dead time** moves idle 2.5 to 3 times as much as 28 g/s and full pedal by only 1 to 3 %.
* **The flow number** moves everything alike, and the first full pedal by all of it: 10 % too small is 12 % lean there.
* **Axes in ms left unscaled:** +10 % at 10 g/s, almost nothing at idle and 28 g/s. New: this pattern looks like an airflow fault and is not one.
* **Tables in ms left unscaled:** no trim shows it; the stab fuel is 1.8 times too much.
* **The four numbers without a definition** show in none of these steps. `check_tune.py` finds them.

---

## 571. The wideband is about 0.14 s behind the injector time and 0.2 to 0.25 s behind the logged command; a fuel cut shows first after 0.18 to 0.3 s — **ANSWERS plan row 385; REPLACES the delay numbers of item 479; CHECKS items 541 and 560; 2026-12-31; SINGLE READER; LOGS ONLY**

Trace: `disassembly/analysis/wideband_delay_trace.txt`. Tool: `scripts/trace/wideband_delay_in_logs.py` (114 logs, 15 s).

| Airflow g/s | Fuel cut: first answer (1 AFR) | Half of the step | Fuel back: first answer | Best fit to injector time | Best fit to FFB |
|---|---|---|---|---|---|
| 6 to 10 | 0.26 s | 0.38 | 0.54 | – | – |
| 10 to 15 | 0.22 | 0.34 | 0.42 | – | – |
| 15 to 25 | 0.22 | 0.34 | 0.34 | – | – |
| 25 to 40 | 0.30 | 0.46 | 0.30 | 0.14 | – |
| 40 to 80 | 0.26 | 0.42 | 0.22 | 0.14 | 0.22 |
| Over 80 | 0.18 | 0.26 to 0.30 | – | 0.10 (few) | 0.26 (few) |

* **To compare `wbo2` with FFB** shift FFB by 0.2 to 0.25 s over 40 g/s. With the injector time and airflow use 0.14 s.
* **After a fuel cut** the wideband answers later than that, because one AFR of change has to build up. At idle airflow it needs half a second to show fuel again.
* **Earlier items hold:** item 560 was run again with 0.15 instead of 0.25 s; shares change by one point, conclusions not. Item 541 compared levels over longer stretches.
* **The logger writes a row every 0.04 s,** so differences under that mean nothing.

---

## 572. What each log column is, measured through the ROM's own logger routines: AFC plus means fuel added (the page said the opposite), Throttle is 1.25 times the program's plate angle, MAP stops at 36.98 psi — **ANSWERS plan row 386; CORRECTS `docs/logs.md` and two rows of `docs/ssm-ids.md` (item 400); 2026-12-31; SINGLE READER; EMULATION**

Trace: `disassembly/analysis/log_columns_trace.txt`. Check: `scripts/trace/emu_log_columns.py` (2 checks, all PASS).

Each ECU column of `logs/logcfg.txt` was sent by the ROM from a known value and decoded with the formula of that file.

* **`docs/logs.md` was wrong on:** AFC ("accel enrichment, negative = enriching"; it is the closed loop correction and minus takes fuel away), AFL ("not characterized"), KNOCK_FLAG, the wideband delay, and the column list. Rewritten.
* **The formulas in `logcfg.txt` are right** for all columns but one: Throttle shows 1.25 times the plate angle in `[62D4]` (item 139 had seen it). Keep it for comparison with old logs; multiply by 0.8 to compare with a table in plate angle.
* **Coarse columns:** IPW 0.256 ms (10 % of an idle pulse), Timing 0.5°, AFC and AFL 0.8 %, avcs 1°.
* **MAP ends at 36.98 psi absolute**, 22.3 psi of boost at 14.7 outside. P0108 sits just there (item 535), so this column cannot show whether a pull went over it.
* **`docs/ssm-ids.md`:** id `0x009` has no offset (`[76D4]` is a factor, 1.0 = no correction), id `0x032` is 0 to 1, not 0 to 100. The routine changes both values before sending. All other float ids were tested one by one and are right.

---

## 573. The boost page rewritten: the duty worked out from the tables it lists matches the program through a whole pull; half of the old page was idle air — **ANSWERS plan row 387; CONFIRMS item 126 with the whole program; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Page: `docs/boost-control.md`. Trace: `disassembly/analysis/boost_page_trace.txt`. Check: `scripts/trace/emu_boost_page.py` (3 checks, all PASS).

* **Duty law proven on a pull:** clamp("Initial Wastegate Duty" + P + I, 0, min(80, "Max Wastegate Duty")) gives the program's duty within 0.8 % at nine of ten steps, in stock, 20.19c and 20.19e, 1700 to 6300 rpm in 3rd.
* **The 12 psi gate:** P and I were 0 at all 10 steps with a lower target.
* **20.19c in the same pull** lost its duty at 4280 rpm to P0108, as item 478 said. 20.19e and stock did not.
* **Left out of the old page although it matters:** "Initial/Max Wastegate Duty Compensation (ECT)" is −100 % up to 50 °F coolant in the tune (0 in stock), so there is no boost control at all until 68 °F.
* **Wrong on the old page:** the 1st gear compensation "1.0" is 0 %; the two "tasks"; the plan for v9 of the pedal map, long done.
* `docs/knock.md` no longer calls the reader of the boost disable untraced.

---

## 574. In 20.19e with a warm engine it makes no difference whether the program is in cruise; the cruise page rewritten around that — **ANSWERS plan row 388; SECOND PROOF of items 151 and 219; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Page: `docs/cruise-tables.md`. Trace: `disassembly/analysis/cruise_page_trace.txt`. Check: `scripts/trace/emu_cruise_page.py` (4 checks, all PASS).

* **Held at cruise and at non-cruise, 90 °C coolant:** timing, mixture, closed loop target, cam, throttle, boost target and injector time are the same in 20.19e. In stock timing differs by up to 13° and the cam by 11.7°.
* **Cold engine (20 to 60 °C), new:** in cruise the cold-engine retard `[8000]` differs by 0.5 to 0.8°, and the plate by 1.9 to 2.4 % because air is added for that retard. Under about 40 °C the mixture moves by 1 to 10 %.
* **The decision** is as items 151 and 219 say at 35 steady points, including "stays as it was" between the two lines.
* **Logs of 20.19e, 7.7 h:** in cruise 89 % of the time under 20 mph, 62 to 68 % at 20 to 50, 12 % at 70 to 80, 0.1 % over 80.
* **Old page:** said "cruise is unavailable on the highway" (right over 80 mph only), called the torque value unlogged (it is RQTQ), and listed three fuel maps that are never read.

---

## 575. The tune history read line by line: 13 statements about the program no longer hold, 9 open points have an answer; 28 of the 147 table edits since 20.8 sit in tables the program never uses — **ANSWERS plan row 389; COMPLETES item 456; 2026-12-31; SINGLE READER**

Page: `docs/tune-state.md` (new first section; the history below it is unchanged). Trace: `disassembly/analysis/tune_state_page_trace.txt`. Tool: `scripts/trace/rev_edits_that_work.py`.

* **Edits without effect, 28 of 147:** the second and third copy of the pedal map and of the open loop map (harmless, kept equal), tip-in threshold A, and the three "Per Gear" timing tables of 20.17 (multiplied by 0.0).
* **The bytes called "undecoded" all have a table:** `0xD7E4C` to `0xD7E74` is "Idle Airflow Min Target Decel Adder", `0xD328D` to `0xD5BED` is "Timing Compensation A (IAT)" and "Knock Correction Advance Max Non-Cruise". Only `0xD29C4` has none (items 103, 111).
* **Two files were called 20.19e** (22 and 29 November). They give the same timing except above load 3.53 at 3000 to 4400 rpm, by 0.79° at most. The highest load in 577,188 logged rows is 3.41, so it does not matter for any log so far and no log can tell which is on the car.
* **The "lockout" of the cam on the first drive after a flash** fits a wiped learned base angle (items 127, 244): inferred, not tested.

---

## 576. The open issues scored from the raw logs: six are left, nine are closed; the first is that 20.19e has no full-pedal pull — **ANSWERS plan row 390; COLLECTS items 517 to 575; 2026-12-31; SINGLE READER; LOGS**

Page: `docs/open-issues.md` (new first section). Trace: `disassembly/analysis/open_issues_scored_trace.txt`. Tool: `scripts/trace/open_issues_scores.py` (needs the raw logs; copies of a drive are counted once).

* **Knock steps with the pedal down per hour:** 5.7 in 20.18a, 8.5 in 20.19, 1.8 in 20.19c, 3.9 in 20.19e. The drives differ too much to compare revs by this number.
* **Pull-away at load 1.0 to 1.3:** 7 steps in 2.3 minutes in 20.19e against 2 in 4.4 in 20.19c, but 4 in 2.7 in 20.18a and 3 in 0.6 in 20.19. It is not new in 20.19e.
* **Highway cruise at 3200 to 3550 rpm:** 2, 3, 3 and 9 steps in 9, 9, 4 and 15 minutes: the same in every rev.
* **Open loop above 70 mph:** 52 % in 20.19c, 48 % in 20.19e.
* **Longest full pedal in boost on 20.19e:** none, in 7.7 hours.

---

## 577. The log review counts a learned knock each time FLKC falls; 102 of 108 such falls are only another cell being read — **ANSWERS plan row 391; ADDS to items 41, 533, 569 and 571; 2026-12-31; SINGLE READER; LOGS**

Page: `scripts/analysis/log_review_checklist.md` (new section at the top). Trace: `disassembly/analysis/log_review_checklist_trace.txt`. Tool: `scripts/trace/checklist_rules_in_logs.py` (57 logs of 20.19c and 20.19e).

* **FLKC:** the log shows the value of the cell the engine is in. 92 falls were 0.25, 10 were 0.75, 6 were 1.0. One learning step is 1.0, so at most six are knocks. `flkc_decrements` in `log_health.csv` and `event_count_flkc` in `knock_by_cell.csv` are far too high for this reason.
* **FBKC:** 65 steps, 17 of them within 1.5 s of a closed pedal. 2,332 rows are under 0: that counts the way back, not knocks.
* **The wideband shift of 8 rows may stay.** 6 rows fit best over 40 g/s, but the difference is 0.006 AFR, and 8 to 10 rows give the fewest false "divergence" events.
* **Not changed:** the scripts and the trend files, so that old and new rows stay comparable. A change is the owner's call.

---

## 578. Eight edits in one copy of 20.19e still each do their job at 30, 80 and 140 °F; the two timing edits add up to 5.7° at 4000 rpm in hot air, so do not use both in full — **ANSWERS plan row 392; EXTENDS item 540; ADDS to items 559 and 568; 2026-12-31; SINGLE READER; EMULATION WITH A TURBO MODEL**

Trace: `disassembly/analysis/later_edits_together_trace.txt`. Check: `scripts/trace/emu_later_edits_together.py` (7 checks, all PASS).

In the copy: the six of item 540 (stutter, boost cut, target for the injectors, open loop edge, airflow curve, less timing in boost), the hot pull that backs off (559) and the cam step put back (568).

| Timing in the 3rd gear pull, 140 °F | 3600 rpm | 4000 | 4400 | 4800 | 5600 |
|---|---|---|---|---|---|
| 20.19e | 13.4° | 10.8° | 11.2° | 11.7° | 14.0° |
| hot edit alone | 9.9 | 7.3 | 7.7 | 8.2 | 10.4 |
| all eight | 9.8 | **5.1** | **5.3** | 7.6 | 10.6 |

* **No byte is changed by two edits, no cut and no code** in any of 15 pulls. Boost is that of the target edit alone. The cam edit does not touch the pull.
* **New about the hot edit (559):** at light load (to 1.1) it gives **0.6° more** timing at 80 °F, because the lower share counts for the whole table, not only for the hot end. That is where the logs knock. The share goes by rpm and load only, so it cannot be limited to hot air. Without the change of the share, light load would lose timing in hot air instead.
* **The airflow curve and the hot edit touch** at 3300 rpm and load 1.3: the curve takes the ECU load to 1.22, over the border of the edit, which then takes 1.1° less off at 140 °F.
* **Not a proposal;** tried only in memory.

---

## 579. The three advice pages (injectors, full pedal, findings) agree with the ROM and the later items except for four places, now corrected — **ANSWERS plan row 393; CONFIRMS item 465; 2026-12-31; SINGLE READER; BYTES AND EMULATION**

Trace: `disassembly/analysis/injector_pages_checked_trace.txt`. Check: `scripts/trace/advice_pages_check.py` (6 checks, all PASS).

* **Corrected:** the tip-in start value on the injector page is 0.25 ms, not 1.0 (ECUFlash shows four times too much, item 509; scaling by k is still right). "37 tables ahead of ECUFlash" was withdrawn long ago (item 85). "680 cc is enough for 22 psi" holds to 5600 rpm only; at 6400 they are 97 % open. Tip-in A is never read.
* **No contradiction:** today's injectors feed 23 / 19 / 15.5 psi at 100 % open (519) and 19 / 16 / 12 at 90 % (562).
* **The full-pedal page** comes out the same in all 60 rows, and now says what it leaves out: injector room, fuel for rising load, air temperature, boost that lags its target.

---

## 580. The staged 20.19f does what it says and touches nothing else; two of its four edits are already in the 20.19e file of 29 November, so it must be built from that one — **ANSWERS plan row 394; ADDS to items 128, 568 and 575; 2026-12-31; SINGLE READER; EMULATION**

Page: `docs/staged-20.19f.md`. Trace: `disassembly/analysis/staged_19f_trace.txt`. Check: `scripts/trace/emu_staged_19f.py` (6 checks, all PASS).

* **Timing:** 0.70° less at 3300 to 3500 rpm and load 0.94 to 1.2, fading out to 2600 and 4000 rpm. The fall of timing with load stays at 0.3° from load 0.94 to 1.2: the line moves down, it does not get steeper.
* **Cam:** up to 3.7° less, 1400 to 2500 rpm, load 0.9 to 1.5.
* **Already done:** the wastegate cell at 6400 rpm and the axis of "Knock Correction Advance Max Non-Cruise" are in the file of 29 November, not in that of 22 November.
* **The wastegate cell** acts only with the pedal nearly closed at 6400 rpm.
* `check_tune.py` names the same four points as for 20.19e, none new.

---

## 581. The staged 20.19f reaches every knock it is meant for, with 0.69° less timing on the highway and 2.5° less cam in the pull-aways; older revs with nearly that timing still knocked 0.20 times a minute against 0.33 — **ANSWERS plan row 395; FOLLOWS item 580; ADDS to items 541 and 563; 2026-12-31; SINGLE READER; LOGS FED TO THE WHOLE PROGRAM**

Page: `docs/staged-20.19f.md`. Trace: `disassembly/analysis/staged_19f_december_trace.txt`. Scripts: `scripts/trace/replay_19f_december.py`, `scripts/trace/highway_knock_by_rev.py` (raw logs needed).

* **34 knock steps in the 12-9 logs:** 12 on the highway (3100 to 3600 rpm, load 0.9 to 1.2), all get 0.62 to 0.70° less; 9 pull-aways (1500 to 2500 rpm), all get 1.8 to 3.5° less cam; 13 others, seven of them not touched.
* **The replay is sound:** its 20.19e timing is within 0.2° of the log in half of the rows, 0.6° in nine of ten.
* **The past is a test of the timing edit:** 20.12 to 20.18a had 20.3° at 3350 rpm and load 1.0, 20.19 and later 20.8°; 20.19f goes to 20.1°. Incidents a minute in that zone: 0.20 (18 in 90 min) against 0.33 (17 in 52 min). Chance alone gives that in 10 % of cases. With the same cam map, 20.18a and 20.19/19c do not differ (0.38, 0.32).
* **Expect fewer, not none.**

---

## 582. The 15 minute rule for 20.19f sees only a large gain: with nothing changed it says "worked" in one drive of six, with a gain as in the past in less than half — **ANSWERS plan row 396; FOLLOWS item 581; 2026-12-31; SINGLE READER; ARITHMETIC ON LOGGED COUNTS**

Page: `docs/staged-20.19f.md`. Trace: `disassembly/analysis/how_long_to_judge_trace.txt`. Check: `scripts/trace/how_long_to_judge.py` (4 checks, all PASS).

* **Staged rule (0.2 or less = worked, 15 min):** 16 % false "worked" when nothing changed, 5 % at 30 min. If the gain is as from 0.33 to 0.20 incidents a minute, it says "worked" in 46 %, and less the longer the drive, because 0.20 incidents are 0.27 steps.
* **Better:** count incidents. Worked if at most 2 in 17 minutes (gain to a quarter), 9 in 44 (to half), 18 in 76 (as in the past). Minutes are minutes in the zone; 143 minutes of highway gave 27.

---

## 583. The leaner open loop after the stop at Concord is not the fuel pump step: the pump is at 100 % on that highway before and after, and battery voltage explains 0.7 % at most — **ANSWERS plan row 397 and the lead in the 2026-12-09 notes; ADDS to items 324 and 488; 2026-12-31; SINGLE READER; LOG FED TO THE WHOLE PROGRAM**

Trace: `disassembly/analysis/concord_pump_trace.txt`. Check: `scripts/trace/emu_concord_pump.py` (4 checks, all PASS); by time: `scripts/trace/open_loop_mixture_by_time.py` (raw logs needed).

* **Pump step:** at 3350 rpm the program asks for 67 % up to load 0.7 and 100 % from 0.85 up. In 24 pieces of 12-9 log0005, 12 before and 12 after the stop, every row is at 100 %. At 12.5 V the same as at 14.0. So no change of step can be behind it, and there is no step above it.
* **Closed loop runs at 67 %, open loop at 100 %.** That is the one thing in the pump logic that differs between the two (the border lies near load 0.8). It does not change with time, so it cannot make a step at one moment.
* **Battery:** 1.5 V less gives 0.19 ms more dead time and leaves the fuel part alone. The 0.04 ms longer pulse seen in the log is 0.3 V. If the injectors did not follow the table at all, that would be 0.7 % of a 5.8 ms pulse.
* **The step, over all rows at load 0.85 to 1.25:** wideband over command 1.00 before the stop, 1.03 after; the day before 0.97. The closed loop trims go from +0.5 to −1 %: no change in the same direction.
* **To log it anyway:** pump duty f32 `0xFFFF8354`, battery SSM id `0x01C`.

---

## 584. Nearly every fault shows in the closed loop trims too; an error in open loop only leaves three kinds, and the Concord step is 2.5 % at every fuel flow, so no pump or filter that runs out — **ANSWERS plan row 398; FOLLOWS item 583; 2026-12-31; SINGLE READER; EMULATION WITH AN ENGINE MODEL, AND LOG**

Trace: `disassembly/analysis/open_loop_only_error_trace.txt`. Check: `scripts/trace/emu_open_loop_only_error.py` (3 checks, all PASS); log: `scripts/trace/concord_by_fuel_flow.py`.

Cruise at 3350 rpm, one minute in closed loop (load 0.72) with the fault, then open loop (load 1.0):

| Made-up fault | Closed loop trims | Open loop, wideband over command |
|---|---|---|
| All injectors 5 % less (pressure, fuel, one clogged line) | +5.4 % | +1.6 % (the rest is learned) |
| Injectors open 0.29 ms late (voltage) | +7.6 | −0.6 |
| Airflow signal 5 % low everywhere | +5.1 | +1.5 |
| Oil or fuel vapour that used to come along is gone (catch can) | +7.6 | −0.6 |
| Both sensors read 5 % lean | +5.5 | +1.9 |
| **5 % less only while the pump is at 100 %** | **0** | **+5.3** |
| **Airflow signal 5 % low above 50 g/s only** | **0** | **+5.0** |
| **Both sensors show only 60 % of the distance from 14.7** | **+1.1** | **+3.3** |

* **So the catch can, the battery and the fuel are out** as the single cause: each would have moved the trims by more than the open loop.
* **The step in the log, by fuel flow:** +1 % at 18 to 20 l/h, +2.5 % from 20 to 31 l/h, the same at 21 and at 29. A pump or filter at its end would get worse with flow.
* **Airflow signal:** manifold pressure at the same logged load rises by 0.4 to 0.7 % across the stop. That is the most the airflow signal can explain.
* **Not found.** Left are a small loss of pressure while the pump runs at 100 %, or the sensors. Only a fuel pressure gauge or sender tells. The size, 2.5 %, is within the ±3 % the notes give for one day's wideband.

---

## 585. The proposed gear thresholds widen the narrowest gap from 7 to 10 % slip and change nothing else; the present ones have not misread an engaged gear yet — **ANSWERS plan row 399; FOLLOWS item 484; 2026-12-31; SINGLE READER; EMULATION AND LOGS**

Trace: `disassembly/analysis/gear_thresholds_trace.txt`. Check: `scripts/trace/emu_gear_thresholds.py` (4 checks, all PASS).

Slip (wheels slower than the engine says) until the gear is misread, in the whole program:

| Gear | 7197 / 5350 / 4101 / 2967 (now) | 7700 / 5480 / 4250 / 2967 (proposed) |
|---|---|---|
| 2nd | 16 % slower = 1st, 15 % faster = 3rd | 21 %, **12 %** |
| 3rd | **7 %** slower = 2nd, 22 % faster = 4th | **10 %**, 18 % |
| 4th | 10 % slower = 3rd, 25 % faster = 5th | 13 %, 25 % |
| 5th | 20 % slower = 4th | 20 % |

* **Full pedal:** 1st, 2nd and 3rd read as one another give the same torque request, boost target, duty and timing. Only 4th read as 3rd differs: 379 in place of 350 at 3600 rpm and up to 7.5 points more duty.
* **Logs:** of 1.38 million rows since 7-19, 3,950 would show another gear, all of them between gears. Tyres do not matter so far: 5th is 2371 to 2373 rpm per mile in every folder.
* **So:** fine to put in with another edit (all three tables A, B, C alike), not worth a flash of its own.

---

## 586. 20.19f goes together with every edit proposed so far, but three of them act in the same knock zone and would spoil its score — **ANSWERS plan row 400; FOLLOWS items 578, 580 and 582; 2026-12-31; SINGLE READER; EMULATION**

Page: `docs/staged-20.19f.md`. Trace: `disassembly/analysis/staged_19f_with_others_trace.txt`. Check: `scripts/trace/emu_staged_19f_with_others.py` (3 checks, all PASS).

* **No byte is shared** with tip-in and pedal line (531), boost cut (517), boost target (525), less timing in boost (537), open loop edge (494), airflow curve (527), hot pull (559) and gear thresholds (585). With each of them on top 20.19f takes off the same timing (within 0.05°) and cam.
* **The cam edit of 568** holds the cam part of 20.19f: 44 bytes are the same cells with the same numbers.
* **Keep out while scoring:** the open loop edge makes 3300 rpm x load 0.95 up to 1.3 AFR leaner, the airflow curve moves load there by up to 0.07, the hot edit gives 0.4° back at 68 °F.
* **Free to add now:** tip-in and pedal line, boost cut, boost target, less timing in boost, gear thresholds.
