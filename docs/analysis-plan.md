# Analysis game plan

Written 2026-08-19, after open-holes 1–7 closed and two slices of the
undefined-ROM programme. Grounded in measured hit rates from those slices, not
in what sounds productive.

Read with **[`open-holes.md`](open-holes.md)** (the live worklist) and the
"How much of this ROM is actually known" section of `CLAUDE.md` (the numbers).

---

# Part 1 — the function programme (written 2026-11-27)

The table programme below (Part 2) asks "what is this table". This part asks the
question it cannot: **which code has nobody read, and in what order should it be
read.** Everything here is measured by `scripts/mapping/function_census.py`
(corrections item 105). Re-run it; do not quote these numbers from memory.

## The denominator, by function

Measured 2026-11-29 after batch 6 (item 125), on the corrected census (item 119). Item 105's first
figures were 5,151 functions / 572,310 bytes / 15,798 traced (5.5%); after batch 1, 24,930 (8.7%);
batch 2, 32,111 listed / 22,698 analysed; batch 3, 38,965 / 30,734; batch 4, 49,418 / 42,104;
batch 5, 61,422 / 55,327.

```
functions                 5,095      875 labels now [DECODED]; 1,951 carry a label
                                     (5,146 before item 119 removed 52 false entries)
instructions            286,174      = 572,348 bytes of code (NOT 444,928)
  listed, byte-verified  79,278      = 27.7%  (21.5% after batch 5, 17.3% after batch 4)
  ...analysed            74,503      = 26.0%  (19.3% after batch 5; listed in a file that
                                               states what the code does; the 13
                                               *_raw.txt dumps excluded)

functions >= 90% listed   1,404      (1,150 after batch 5)
  ...>= 90% analysed      1,270      (994 after batch 5; 134 are covered by raw dumps alone)
functions partly listed     198
functions never touched   3,493      (3,754 after batch 5; 4,797 before batch 1, old census)
```

Re-measured 2026-12-19 after the single-reader items 136-138, 200-214 (no batch): 85,631 listed (29.9%), 81,076
analysed (28.3%); 1,503 functions >= 90% listed, 1,371 >= 90% analysed, 196 partly, 3,396 never touched.
45 entries are run into by the function above (`fallen_into_from` / `falls_into` in the census rows, item 202).

**"Listed" is not "decoded".** Until item 108 every figure here, and the `[DECODED]`
tag, counted the `*_raw.txt` files: byte-correct listing dumps with no contracts (and
their headers still say "SH-2" and carry old guessed names). The census now reports
both; `--rank` and the `[DECODED]` tag use `analysed`.

| region | functions | never touched | instructions | listed | analysed |
|---|---|---|---|---|---|
| `0x000000` | 862 | 620 | 26,582 | 24.1% | 23.0% |
| `0x010000` | 505 | 355 | 27,163 | 28.0% | 28.0% |
| `0x020000` | 503 | 314 | 27,412 | 22.2% | 21.5% |
| `0x030000` | 402 | 138 | 26,508 | **76.6%** | **75.5%** |
| `0x040000` | 304 | 144 | 26,177 | **49.2%** | **43.0%** |
| `0x050000` | 631 | 385 | 26,927 | 37.6% | 35.0% |
| `0x060000` | 369 | 250 | 22,906 | 23.4% | 18.2% |
| `0x070000` | 409 | 348 | 27,602 | 12.4% | 11.4% |
| `0x080000` | 492 | 464 | 27,583 | 1.8% | 1.8% |
| `0x090000` | 333 | 295 | 23,371 | 5.8% | 5.1% |
| `0x0A0000` | 179 | 165 | 17,389 | 3.9% | 3.9% |
| `0x0B0000` | 105 | 15 | 6,526 | **69.2%** | **69.2%** |
| `0x0F0000` | 1 | 0 | 28 | 100% — the launch patch | 100% |

| function size | functions | share of code |
|---|---|---|
| 1–12 instructions | 1,611 | 3.4% |
| 13–40 | 1,645 | 13.8% |
| 41–150 | 1,424 | 38.7% |
| 151–500 | 373 | 31.6% |
| over 500 | 42 | 12.5% |

Two things follow. **A third of the functions are 3.5% of the code** — they get
classified by pattern, not read. And **416 functions hold 44% of the code** — they
get triaged before anyone commits to reading one.

## The unit of work is a function card, produced the same way every time

1. **Listing from the tool, never by hand.** `scripts/mapping/fn_dump.py 0xENTRY`
   prints the function in verifier format with every literal, pool word, resolved
   call target, GBR offset and descriptor geometry annotated from bytes. Blind by
   default; `--labels` adds existing names as claims. Every operand error in
   `corrections.md` came from a hand-made listing.
2. **Blind first.** The contract is worked out from bytes before any label, doc or
   analysis file about that address is opened. Comparison with existing claims is
   a separate, later step, and it reports both contradictions and confirmations.
3. **Emulate what is numeric.** `scripts/sh2e_emu.py`, script saved under
   `scripts/trace/emu_<target>.py`, grid includes the edges. A contract that was
   only read is weaker than one that was run.
4. **A second reader tries to break it.** Independently re-decodes, attacks each
   claim separately (operand order, T-bit sense, delay slots, signedness, resolved
   addresses, typecode), writes its own emulation with different inputs. It never
   edits the file.
5. **A third decode settles disagreements** and repairs the file. Neither earlier
   reader is presumed right.
6. **Gates:** `verify_disasm_v2.py` on the file, mismatch 0, against stock and the
   reference bin. Pool words only as `;` comment lines.
7. **Integrate:** corrections item, relabel through the address-keyed tools,
   `coverage_map.py`, `label_provenance.py`, then re-run the census.

> **Independence caveat.** Steps 2, 4 and 5 are three Claude sessions.
> `pipeline-plan.md` is right that a second vendor is stronger. What makes these
> results trustworthy is the mechanical part — the generated listing, the verifier
> and the emulator — not the head count. Anything a later patch will depend on
> still goes through the two-vendor pipeline.

## Order of attack

**Tier 0 — shared runtime. Bottom of the call graph, read first.** — **DONE, batch 1.**
The helper library `0x0BDB30`–`0x0BEDB8` (about 70 functions, ~1,900 instructions)
and the RTOS primitives (`0x00317C`, `0x003190`, `0x002B8C`, `0x00E6E4`). Between
them they are called from several thousand sites, and almost none has a body on
file. Every trace above them currently rests on the helper's *name*. Item 102
showed what that costs: `int32_div_sat` was a 16.16 fixed-point divide, off by
65536 for anyone who trusted the label.

**Tier 1 — code that is in the car and unexplained.** — **done, batches 1–4.**
Open-holes #9 (the zeroed clamp at `0x0357C8`, routine `0x0355B8`, output
`0xFFFF7904`): mechanism (batch 1), identity (batch 2: a trim on the
closed-loop lambda target `0xFFFF77BC`) and reach (batch 3: it drives logged AFC
`0xFFFF76D4`, a live integrator; batch 4: AFC multiplies the injector register,
item 115) settled; what is left is a cold-start log of the SPECIAL-exit bytes.
The dependency closure of both live patches is done (SSM: batch 1, open-holes #10;
launch: batch 2, `launch_closure_trace.txt`; the `0xFFFF8EDC` gate: batch 3 —
written at most once per reset, on a warm start).

**Tier 2 — tuned subsystems, largest untraced function first.**
`0x2E000`–`0x47000` (fuel, CL/OL, ignition, knock). The head of the list as it
stood after batch 1 (`0x042506` and `0x0359A4` came off it in batch 1; the
seven marked ✓ in batch 2, `0x030C38` in batch 3, `0x0448F4`, `0x037710`, `0x03D856`,
`0x02EB02` in batch 4):

| entry | instructions | descriptors | GBR |
|---|---|---|---|
| ✓ `0x032204` | 748 | 1 | – |
| ✓ `0x0382C2` | 593 | 8 | `0xFFFF7AF4` |
| ✓ `0x0410D4` | 505 | 0 | `0xFFFF7FBC` |
| ✓ `0x038E64` | 479 | 12 | `0xFFFF7B7C` |
| ✓ `0x03AF88` | 423 | 0 | `0xFFFF7C80` |
| ✓ `0x0448F4` | 421 | 0 | `0xFFFF81F8` |
| ✓ `0x037710` | 329 | 3 | `0xFFFF7A78` |
| ✓ `0x03D856` | 328 | 0 | – |
| ✓ `0x0415B8` | 292 | 6 | `0xFFFF8000` |
| ✓ `0x03AB94` | 287 | 0 | `0xFFFF7C6C` |
| ✓ `0x02EB02` | 283 | 0 | `0xFFFF7244` |
| ✓ `0x030C38` | 279 | 6 | `0xFFFF73B0` |

`python scripts/mapping/function_census.py --rank 60` prints the live list.
Descriptor-heavy functions first: each one decoded also settles the tables it
consumes, which is how Part 2's 947 unnamed tables actually get closed.

**Tier 3 — bulk classification by script.** — **done, batches 1–3.**
The diagnostic getter/setter tables (batch 1, 224 stubs in 63 classes) and the
127 shapes of `stub_classes.json` (batch 2: 1,278 functions, every member
re-decoded, shape-matched and emulated from its own bytes —
`stub_shapes_a/b_trace.txt`, `--map` on their scripts prints each member's
parameters). Left: the 368 small functions in singleton shapes, the 168
unreferenced functions. **Members are named** (batch 3:
`scripts/mapping/stub_member_names.py` gave 918 of the 1,273 members a name from
their own parameters, e.g. `get_s8_FFFF5B6C`; members that already had a label kept it,
and 104 in classes without a template were left). Group by instruction pattern with literals masked, decode
one example per class, emit the map. Reading these one at a time would cost more
than everything in Tiers 0–2 and establish less.

**Tier 4 — triage the giants before reading any.**
`0x028210` (2,541 instructions), `0x092F1A` (2,383), `0x091AA4` (2,263),
`0x0764EE` (1,671), `0x08641C` (1,378), `0x06A61C` (1,112), `0x04D3D2` (1,032).
For each: GBR bases, RAM and peripheral literals, callees, callers — enough to
say comms / diagnostics / bootloader / control, and only then decide.

**Tier 5 — diagnostics, comms, bootloader (`0x000000`–`0x020000`,
`0x050000`–`0x0A0000`).** 60% of the code and the least tuning value. Read on
demand: when a patch, a logging need or a DTC question lands there.

## Batch 1 — done 2026-11-27 (corrections items 106, 107)

Eight clusters: the helper library in three parts, the guarded-record helpers,
the RTOS core, the diagnostic tables, open-holes #9 and `0x042506`. 24 agents
(trace, refute, settle), four clusters settled twice by a workflow re-run, then six
emulation scripts repaired for the emulator fix. About 2.5 hours of wall clock.

| measure | result |
|---|---|
| verified instruction lines added | 11,502 in 8 files (9,132 distinct new instructions in the census) |
| functions newly at >= 90% traced | 248 |
| claims made / confirmed / refuted / imprecise / missed | 398 / 359 / 7 / 32 / 57 |
| contradictions with existing labels and docs, verified from bytes | 125 |
| labels retired (contradicted names) | 60 — `RetireStaleLabels.java` now drops 210 |
| tool bugs found, all fixed | 5 (emulator rounding, call resolution at joins, delay-slot walk, data seeds, 48 mistyped descriptors) |
| items corrected | item 84 retracted in part; item 105's figures; `desc_types.py` |

**What it taught:**

* **Decoding the runtime first paid immediately.** Every one of the 60 retired
  names sat on a function hundreds of traces call by name. 0x0BDBCC, called
  "desc_read_float_safe" from 324 sites, is a WRITE.
* **The tools were the weakest link, and the traces found it.** Every tool bug
  above came out of a tracer or reviewer disagreeing with a tool's output. Feed
  them back BEFORE the next batch; the next batch's listings depend on them.
* **Check the checker.** The emulator had been "validated" by four oracles and
  still rounded the wrong way. The ROM's own FPU self-test settled it. Look for
  the firmware's self-checks before trusting an emulator result to the last bit.
* **A second settle pass found more every time it ran** (four clusters, by
  accident). For a cluster something will later depend on, settle twice.

## Batch 2 — done 2026-11-27 (corrections items 108, 109)

Nine clusters: the launch-patch closure, hole #9's identity, five tuned-region
functions (`0x0382C2`, `0x038E64`, `0x032204`, `0x0410D4`/`0x0415B8`,
`0x03AF88`/`0x03AB94`) and the 127 small-function shapes. 29 agents (trace, refute,
settle; an extra audit on the two clusters that are in the car), no failures,
about 1.6 hours of wall clock.

| measure | result |
|---|---|
| verified instruction lines added | 8,254 in 9 files (7,181 distinct new instructions in the census) |
| functions newly at >= 90% traced | 178 |
| claims made / confirmed / refuted / imprecise / missed | 407 / 369 / 1 / 37 / 49 |
| contradictions with existing labels and docs, verified from bytes | 71 |
| labels | 196 new decoded records; 35 more names retired — `RetireStaleLabels.java` drops 245 |
| retracted | the answer of `ffb_gap_resolved_2026-08-19.txt` (item 109) |
| gate fixed | gate 8's launch oracle (`0x0F1048` was hard-coded 0.0) |

**What it taught:**

* **Bound the term before you explain a measurement with it.** The 2026-08-19
  FFB answer read a clamp table and stopped. The seeds and weights upstream of the
  clamp cap the term at half of it. A clamp is a ceiling, not a value.
* **"Is this lever live" has a cheap answer more often than not.** `0x0382C2`'s
  output can never be non-zero (16 flat tables, an empty enable window);
  `0x032204`'s calibration is inert; the hole #9 trim is overridden by the
  SPECIAL exit whenever `[8E7E]`==1. Read the enable path and the clamp constants
  first (standing rule 2), then decide whether the body is worth reading.
* **Cross-check a batch's stubs against the last batch's contracts.** Batch 2
  stubbed `0x00E774` and called 64 handlers "returning to the interrupt exit";
  batch 1 had decoded it as a fatal halt. Integration is where those meet.

## Batch 3 — done 2026-11-27 (corrections items 111, 112, 113)

Seven clusters: the FFB residual (`0x02FFE0`, the `0x030C38` tree), the CL target's
route to fuel (the `0x032B10` bound chain), the SPECIAL-exit gate (`0x05A498`, the
`[9720]` path of `0x028210`), logged AFC's coefficients (`0x031D88`..`0x0320AC`), the
timing integrator's bound (`0x040AF6`), the overrun ladder (`0x03AE6C`, `0x03B3DA`) and
the `0xFFFF8EDC` gate (`0x05CB1C`). 23 agents (trace, refute, settle; an extra audit on
the FFB residual and the SPECIAL exit), no failures, about 2.5 hours of wall clock. The
Tier 3 follow-through (918 member names) ran as a script at integration.

| measure | result |
|---|---|
| verified instruction lines added | 9,982 in 7 files (8,036 more instructions analysed, 6,854 more listed) |
| functions newly at >= 90% analysed | 110 |
| claims made / confirmed / refuted / imprecise / unsupported / missed | 253 / 213 / 3 / 35 / 2 / 37 |
| contradictions with existing labels and docs, verified from bytes | 37 |
| labels | 125 new decoded records + 918 small-function names; 29 more names retired — `RetireStaleLabels.java` drops 274 |
| definition names contradicted by their consumer | 2 — "Intake/Exhaust Duty Correction A" are logged-AFC model tables (item 112) |
| corrected | items 79 and 103 (the overrun retard arm, item 113); item 108's launch-latch caveat (narrowed) |

**What it taught:**

* **The definition layer can be wrong about identity even when every byte agrees.**
  Both misnamed tables are `VERIFIED-BOTH`. Their axis names were right, and that is
  what made the consumer readable: MAF × RPM into a dead time and a time constant.
  Join on the axes, then decode the consumer before trusting a table name.
* **Look for latches before you emulate a climb.** The first timing-bound answer
  was "YES, it can be non-zero". It had set the gate byte to 1 by construction and
  missed a one-way latch that pins the term at 0 the first time the gate is 0. When
  a term "can rise", ask what stops it from ever starting.
* **A log beats a trace for "does it happen on the car".** Four questions this batch
  narrowed now hinge on run-time state the bytes cannot give (power-on RAM, task
  order, which path a cut takes). The logs that settle them are listed below; take
  them before tracing further on those fronts.

**Logs that would settle more than another trace:**

1. Cold start to warm: `0xFFFF8E7E`, `0xFFFF8E66`, `0xFFFF8E65`, `0xFFFF8E68`, `0xFFFF8EDC`
   (does SPECIAL end at warm-up? open-holes #9).
2. Tip-ins, including lift-then-tip-in: `0xFFFF73B4` alongside FFB (open-holes #12).
3. A few overrun lifts: `0xFFFF7C9A`, `0xFFFF7CAA`, `0xFFFF8020`, timing, IPW (open-holes #13).
4. Any drive: `0xFFFF69E6`, `0xFFFF7FF4`, `0xFFFF7FBC` (is the timing integrator ever
   non-zero?).

## Batch 4 — done 2026-11-27 (corrections items 114-118)

Eight clusters: the injector path (`0x0301E4` to the register), the rest of the FFB sum,
`0x01FE46`, the overrun timing terms, power-on RAM, `0x0448F4`, `0x03D856`/`0x02EB02`, and
AFL learning. 26 agents (trace, refute, settle; an extra audit on the injector path and AFL),
no failures, about 2.2 hours of wall clock.

| measure | result |
|---|---|
| verified instruction lines added | 13,953 in 8 files (11,370 more instructions analysed, 10,453 more listed) |
| functions newly at >= 90% analysed | 188 |
| claims made / confirmed / refuted / imprecise / missed | 313 / 264 / 3 / 46 / 41 |
| contradictions with existing labels and docs, verified from bytes | 54 |
| labels | 214 new decoded records; 79 more names retired — `RetireStaleLabels.java` drops 353 |
| closed | open-holes #9 (a): the injector pulse formula (item 115); the power-on questions of items 111/114 (item 117) |
| corrected | item 111's `[79C0]` (it is `[79A0]`), item 74's `0x0ADE08` range and reset gates, item 80's `[8258]` |

**What it taught:**

* **Ask the reset path before arguing about a latch.** Three open questions across two
  batches (the cold-start rev-limit freeze, `[7A44]`, the timing latch's start state) were
  all answered by one fact: the reset DMA zero-fills 0xFFFF4000..BF9F. Decode start-up once,
  early, for any new subsystem.
* **Follow the outputs of a "consumer" to a register, not to a name.** `0x0301E4` had been
  labelled `fuel_pulse_width_calc` for a year; the real pulse also passes through a per-channel
  floor, per-injector trims and an undefined low-pulse table before it reaches `0xFFFFF640`.
* **The census is now the weakest tool again.** It split `0x01FE46` at a false pointer seed and
  works from an 818-record descriptor set. Fix it before the next batch (step 0 below).

## Batch 5 — done 2026-11-29 (corrections items 119-124)

Step 0 fixed the census (item 119: 52 false function entries, the union descriptor set). Then nine
clusters: tip-in enrichment, base timing and the pedal-released flag, requested torque, OL enrichment,
idle speed target, the other readers of AFL/AFC, start-up order, the `[415C]`/`[36BE]` flags and
`0x040528`. 30 agents in two runs — the first stopped at a usage limit after every trace and review,
and the seven missing settle passes and three audits ran separately from its journal. About 2.5 hours.

| measure | result |
|---|---|
| verified instruction lines added | 16,924 in 9 files (13,223 more instructions analysed, 12,004 more listed) |
| functions newly at >= 90% analysed | 182 |
| claims made / confirmed / refuted / imprecise / unsupported / missed | 328 / 290 / 1 / 36 / 1 / 52 |
| labels | 120 new decoded records; 40 more names retired — `RetireStaleLabels.java` drops 393 |
| closed | open-holes #13 (the coasting plateau, item 122); #12 narrowed to one term and a log (item 123) |
| corrected | item 114's "`[7A44]` has no writer"; items 93 and 95 (the "AFL ramp rate", the 930 trip); item 116's unidentified request |
| definition names found wrong for this ROM | 2 more ("AFL Ramp Rate ...", "CL to OL Enrichment Threshold (MAF)") — open-holes #14 |

**What it taught:**

* **"No writer found" is not "no writer".** `[7A44]` was declared constant after four searches; its
  store goes through a pointer argument (`base − 40` passed in r4). Every writer search here is a
  lower bound, and the write-ups said so — then drew the conclusion anyway. When a cell matters, keep
  it "not established" until its readers' behaviour is explained some other way, or trace the
  functions that load a neighbouring base.
* **A complete descriptor set names functions for free.** The three most useful clusters of this batch
  (tip-in, requested torque, idle speed) were invisible until step 0 gave the census all 1,095 records:
  then their definition-named tables identified them. Join definition data pointers → records →
  consuming functions BEFORE ranking by size (the table below).
* **A gate upstream of everything can make a whole table family inert.** Tip-in has eleven definition
  tables; one byte (`[6254]`) decides whether any of them is ever read into a pulse. Read the gates and
  their writers before sizing a subsystem's tables — standing rule 2, again.
* **A stalled run is recoverable.** The journal holds every finished agent's result; a small follow-up
  workflow with those results embedded finished the missing stages without redoing any.

## Batch 6 — done 2026-11-29 (corrections items 125-133)

Eight clusters, chosen by joining definition tables to their consuming functions: boost control, the AVCS
target, the timing sum, the tip-in gate, throttle plate and idle air, `0x077FA0`, `0x01AF24`/`0x01991A`,
the map speed `[679C]`. 29 agents; the boost and timing audits stopped at a usage limit and were re-run from
the journal on another model. About 3 hours.

| measure | result |
|---|---|
| verified instruction lines added | 21,683 in 8 files (19,176 more instructions analysed, 17,856 more listed) |
| functions newly at >= 90% analysed | 276 |
| claims made / confirmed / refuted / imprecise / unsupported / missed | 310 / 269 / 0 / 41 / 0 / 53 |
| labels | 405 new decoded records; 95 more names retired — `RetireStaleLabels.java` drops 488 |
| closed or narrowed | open-holes #15 narrowed to a log (item 129: the override ends by itself) |
| corrected | "EGR" region is the misfire monitor; DTC set/clear labels swapped; wastegate duty, throttle motor target and a hold controller all filed under the wrong subsystem; `docs/boost-control.md` and `docs/pedal-throttle.md` |
| definition names found wrong for this ROM | "Timing Blend Minimum Ratio" (a speed limit), "Timing Blend RPM Limit" (never loaded) |

**What it taught:**

* **Whole subsystems were mislabelled, not just cells.** The wastegate duty was an "SSM evaluator", the
  throttle motor target "knock retard", the misfire monitor "EGR", a cruise-like controller "ADC". A
  region closed as "skip" on a name (`0x078000`) held 32 live tables. Never skip a region on a label.
* **The audit found the most important link again.** The settled boost file said the boost-limit cut does
  not touch the duty; the audit followed the cut byte through a DTC record and found it zeroes the duty in
  the same pass. Keep the audit stage for anything a tuning decision hangs on.
* **Equal maps are not inert maps.** The four base timing maps are equal in 20.19c, but the two
  knock-advance records carry the same data on different RPM axes, so the cruise weight still moves timing.
  Compare axes as well as cells.

## Batch 7 — next

> **Rows 394 to 421 say "20.19f" for the owner's timing and cam list of 2026-12-11, which was never built (item 607).** The real 20.19f, on the car since 2026-12-31, changes the MAF curve, load compensation and open loop
> fuel; timing and cam are those of 20.19e. Its file is on `main` (commit aaf246e). Use that file for anything about the car as it is now.

| # | cluster | entries | why |
|---|---|---|---|
| 1 | ✓ **Throttle servo** — done 2026-12-22 | `0x057018` and callees | closed loop on the plate; logged Throttle % is measured position (item 139); real tracking needs a log. Second read: item 203 |
| 2 | ✓ **AVCS monitors** — done 2026-12-23 | `0x090930`, `0x06E7D8`, `0x072674` and callees | no limit on the map itself: a lasting shortfall of 2.6 to 4.6° drops the cam for 1.5 s without a code, a 16.93° average error sets P0011 / P0021 (item 140); the real cam's shortfall needs a log. Second read: items 204–206, and 207 for the in-use ratio `0x090942` / `0x090962` |
| 3 | ✓ **Boost-disable inputs** — done 2026-12-23 | writers of `[97F9]`, `[AE08]`; `0x0582D2` lists 70/71 | both are on from ~1 s after start (list 70 is empty; `[AE08]`/`[AE09]` drop only at key-off, in SSM test mode, 2 s after a code clear, under 10.9 V); `[97F9]` is a driver-chip fault code read over a serial link every 128 ticks (item 141); whether the chip ever reports a fault needs a log. Second read: items 207–209 (207 has all 111 inhibit lists) |
| 4 | ✓ **Idle-air sum terms** — done 2026-12-24 | `0x052BCE`, `0x053ED8`, `0x054260`, `0x054852` | off idle `[8A14]` (−1.6..1.6) and `[8B30]` (−1.25..1.20) are learned constants, `[8B5C]` is a pull-away term gone in seconds; only `[8AFC]` (0..1.90 warm, from the timing terms `[7FBC]`+`[8000]`) can move while driving (item 142). Second read: items 210–213 |
| 5 | ✓ **Misfire signal writer** — done 2026-12-24 | `0x0764EE` (1,671) and the five readers of `[9FA8]` | the count does nothing outside the monitor: all five readers (catalyst, rear-O2 P0138, P0140 enables, codes off in the tunes) test only `[9FA8] < 65535`; `0x0764EE` writes differences of successive crank-window values, minus a learned per-cylinder correction from kept `[25CC]` (item 143). Second read of the readers: item 214 |
| 6 | ✓ **Timing monitor group** — done 2026-12-24 | `0x02BDDC`, `0x02B334`, readers of `[6BEC]` | it reports DTC P050B (cold-start timing, enabled in stock and both tunes) and feeds a per-drive counter, nothing else; the monitor runs only at ≤ 2 km/h with `[7FBC]` ≥ 6.0, so it may never run if `[7FBC]` stays 0 (item 144) |
| 7 | ✓ **Hold-controller permit** — done 2026-12-24 | `0x01A7A4`, `0x019D7A` | only on a rising edge of a set byte `[5FCB]` (37 ≤ S < 144) or resume byte `[5FCC]` (S ≥ 32, stored set-point) while the 23-condition permit `[6165]` holds (main byte `[5FCA]`, `[5FC0]` 2..6, rpm < 6600, 32 ≤ S < 255, no cancel byte); the demand then ramps up from 0 at ≤ 1.0 per pass — a cruise control by shape (item 145) |
| 8 | ✓ **CAN transmit set** — done 2026-12-24 | `0x011282`, `0x01469A`, `0x01497C`, `0x014BEE`, `0x014A18` | five 8-byte frames: 0x410 (item 133), 0x411 (flags incl. the hold/cruise bytes `[5FCA]` `[6155]` `[5FCD]`), 0x412, 0x601 (atm and manifold pressure, IAM ×100) every 10th call, 0x600 (injector-time × rpm fuel term, coolant + 40, counter) every 50th; 12 of the 19 mailboxes are set up to listen (item 146) |
| 9 | ✓ **Knock response inputs** — done 2026-12-26 (batch 8) | `0x0450AE` (writes `[8214]`), `0x045354` (records `0x0AE120`, `0x0AE648`), `0x044834`, `0x0455E6` | a switched-off knock-advance probe: master byte `0x0D299B` = 0, every step and window 0.0, both tables empty, so `[8214]` `[8204]` `[8208]` `[8200]` are 0.0 on every pass and nothing here moves FBKC, `[8234]` or timing; the −4.20 event went through the live knock byte `[81BA]` (item 147); why the detector fired needs a log of `0xFFFF81BA` `0xFFFF8234` `0xFFFF81F0` |
| 10 | ✓ **Knock baseline tracking** — done 2026-12-26 (batch 8) | `0x043FE0` and `0x043D68` (both write `[80FC]`..`[8104]`), records `0x0AE284`, `0x0AE290` of `0x043782` | the common level closes 2 % of its gap per firing in steady rpm (6 % with rpm changing; offset gain 0.0625 / 0.25); the spread moves 0.05 count per firing (32 counts = a doubling), floored 8..13 by rpm; threshold A is 1.8x..3.5x a cylinder's tracked signal; the offset step's 1-count bound is a floor (item 148) |
| 11 | ✓ **Intake-air temperature in fuelling** — done 2026-12-26 (batch 8) | every reader of `[6364]` in `0x02E000`–`0x03C000`; unread: `0x037ABA`, `0x037C52` | none moves fuel with IAT once the air is above 40 °C: flat tables and on / off thresholds (AFL learns only below 70 °C); `0x037ABA` / `0x037C52` are an IAT / coolant soak term switched off twice (weights 0, table `0x0AD71C` 0). The one IAT-proportional value found is `[68F4]` from `0x02528A`, outside the range, reader unknown (item 149) |
| 12 | ✓ **Cam-position fuel branch** — done 2026-12-26 (batch 8) | `0x02F22A`, `0x02F2D8` (records `0x0AD4D0`, `0x0AD4EC`, `0x0AD508`, `0x0AC324`) | `[7278]` is a constant 180 (two equal tables blended by `[90A8]`, gated on pedal ≥ 0) summed into `[7280]`, the angle at which the injector channels are armed (360°): injection timing, not fuel quantity; no cam-map or cruise-weight change moves it (item 150) |
| 13 | ✓ **Cruise-map switch gates** — done 2026-12-27 (batch 8) | `0x060ECC`, `0x060C04`, `0x060AC4`, `0x061294`, `0x060E50` | item 151: one condition (`0x060ECC`: torque `[85E4]` < SET(rpm) / ≥ CLEAR, MAF 45/50 g/s) held 2.0 s, a 3.0 s re-entry lockout, 1.0 s ramp; values equal in stock/20.19c/20.19e; on the highway the torque curve drops cruise (no entry above 3200 rpm, exit above 3600); the maps start on Cruise at every power-on. `0x060C04`/`0x060AC4`/`0x061294` are a second machine (`[9094]`), not the gate |
| 14 | ✓ **Closed-loop gate bytes** — done 2026-12-27 (batch 8) | `0x033380`, `0x033AD4` (records `0x0ACE54`, `0x0ACE60`), `0x033A22` | item 152: `[7830]` is a coolant copy and `[7868]` is "engine stopped"; the task they gate WRITES `[77D8]` (item 83 said no writer): −0.06 into the closed-loop target for up to 15 s after a lean episode (front lambda > 1.18) while `[43FC]` < 0.25, ECT ≥ 70. Whether it fires needs byte `[7912]` (no writer found) — log `0xFFFF77D8` |
| 15 | ✓ **Gear byte and cruise switches** — done 2026-12-27 (batch 8) | `0x018CB6` (writes `[5FC0]`), `0x01871E`, `0x01895A`, `0x018BD2`, `0x0188A8` | item 153: `[5FC0]` IS the gear, 1..5 (6 = none), from speed / (rpm/1000) against "Gear Determination Thresholds" (13.4 / 18.0 / 23.5 / 32.5 in 20.19c), so the hold permit is 2nd gear and up. Main / set / resume / cancel bytes are debounced (2..6 passes) bits of u16 `[4484]`, u16 `[447C]`, byte `[4482]` — which switch is which needs a log of those three |
| 16 | ✓ **Last unread idle-air term** — done 2026-12-27 (batch 8) | `0x054CA2` (writes `[8BBC]`; five records from `0x0AEE1C`), `0x054F36`, `0x054BF2` | item 154: `[8B60]` is an anti-stall bump, 0 .. 3.0, only at ≤ 4 km/h with the pedal released 2 s and rpm 100 below the (ramped) idle target; above 5 km/h it is 0 within 8 passes, so it cannot move while driving. `0x0549FA` / `0x0549D4` are not boost code (labels retired). Whether it fires at idle needs a log of `0xFFFF8B60` |
| 17 | ✓ **IAT factor `[68F4]`** — done 2026-12-28 (batch 9) | `0x02528A` (writes `[68F4]` from record `0x0AAEE0`, beside `[68F0]`), the unread block `0x0252D4`..`0x025FEC`, readers of `[68F4]` | item 155: the secondary-air pump model, not a fuel term — `[68F4]` is the air-density correction beside battery `[68F0]` and pressure `[2200]`/760 `[68F8]`, read only inside `0x02538C` (learns kept `[224C]`, the pump pressure rise at 13.5 V / 20 °C / 760 mmHg) and `0x025660`; it reaches fuel only as secondary-air flow `[68D8]` added to MAF in the closed-loop target, 0.0 whenever the sequencer `[8E7E]` is off, so not the warm lean tilt. `[4108]` is a pressure (mmHg), not TPS. Whether the pump runs needs a cold-start log of `0xFFFF8E7E`, `0xFFFF68D8` |
| 18 | ✓ **Knock signal acquisition** — done 2026-12-28 (batch 9) | `0x00A914`, the writers of `[81D0+c]` and `[81B6+c]` after reset, `0x04438C` (writes `[81F4]`) | item 156: one count = ×2^(1/32) of a single A/D read per cylinder (`[4304]` = 5 − 5·A/D/65536 V, 1 code = 5/1024 V), gated 20° after the arm-step edge for 35° (to 4000 rpm) .. 50°; `0x043B7C` writes `[81D0+c]` / `[81B6+c]` every event, auto-ranging the gain from the cylinder's own headroom with no hysteresis (×4/×4/×2/×2/×2 per chip code, ×3.29 for range 2). No ROM path adds signal: a false flag needs a chip gain step off by ×1.8+ at a switch or real noise in the window. `[81F4]`'s second writer is `0x044326` (engine-stop seed), not `0x04438C`. Log `0xFFFF81D0`..`81D3`, `0xFFFF81B6`..`81B9`, `0xFFFF4304` with `0xFFFF81BA` |
| 19 | ✓ **Knock task leftovers** — done 2026-12-28 (batch 9) | `0x044E04` (past its final store), `0x04530A`, writers of `[8226]`, `[8238]`, `[821C]`, `[8218]`, `[8254]` | item 157: all dead with this calibration. `0x044E04` stores the probe mode `[822D]` = 0 on every call (`0x0D299B` = 0), and only 0 / 95 if switched on (`0x0D299D` = 0), so modes 10 / 98, the only ones FBKC and `0x0448F4` branch on, never occur. `0x04530A` (`[8226]`/`[820C]`, pedal ≥ 85), `0x045572` (`[8252]`/`[8238]` IAT ≥ 38, `[8218]` ramp step 0.0) and `0x045670` (`[821C]` stays 1.0) feed only mode-10 or `0x0D299B` paths; `[8254]` only `0x044834`'s empty window. 8,640 differential runs: FBKC, `[8234]` and the knock-advance term ignore all nine cells |
| 20 | ✓ **Lean-step enable `[7912]`** — done 2026-12-28 (batch 9) | `0x034F94` (store at `0x0351BE`), pointer-table slot `0x063AF4`; writers of `[7464]` and `[A4DD]` | item 158: `0x034F94` falls into a shared body that stores `[7912]` through `0x063A88` + 108 on every pass (`0x035106` := 1, `0x0351DE` := 0); the `0x0351BE` "store" is a pool word. `[7912]` = 1 in warm closed loop (rpm < 6000, load ≥ 0.15, `[7448]` = `[7453]` = 1, no rear-O2 DTC) once `[63A4]` has latched (rear O2 ≥ 0.45 for 32 passes) and 400..4,250 g of air have passed since start. `[94B1]` and `[A4DD]` have no writer (0); `[7464]` is only ever set 0. No gate is pinned off: the −0.06 step is live after every overrun cut once `[786B]` latches (emulated end to end, three bins) |
| 21 | ✓ **Switch and status byte block `[65AA]`..** — done 2026-12-29 (batch 9) | `0x022760` (498 insns, ~30 % analysed; GBR `0xFFFF65AA` from `0x022774`), `0x022746`, `0x022B9E`, `0x022BB0` | item 216: one function writes the block from debounced port words and two received frames. `[65C0]` = neutral switch, `[65D0]` = clutch switch, `[65BE]` = stop light, `[65C1]` / `[65AD]` = test-mode connector, `[65BF]` = power steering, `[65BD]` = ignition, `[65C3]` = A/C pressure, `[65C5]` = manual gearbox, `[65C6]`..`[65C9]` = lights / blower / defogger / wiper, `[65CA]` = left/right-hand strap. Names through the ROM's scan-tool bits and a public name table; neutral also by the Neutral idle-timing records. Polarity on the car needs a log |
| 22 | ✓ **Raw switch input words** — done 2026-12-29 (batch 9) | `0x00CF58`, `0x00CFB0` (both write u16 `[4484]`), `0x00D0C0`, the writers of u16 `[447C]` and byte `[4482]` | item 217: all from the ECU's own inputs, none from a received frame. Port D pins 0-4 = starter, brake, cruise main, clutch, neutral; the stop light is bit 0 of register 25 of an external chip on an 8-bit bus (port H); the stalk buttons are a resistor ladder on A/D channel 27 (`0x00D0C0`: set 10-30 %, cancel 30-50 %, resume 50-70 % of full scale). Two equal reads needed: 4 to 8 ticks for switches, up to 34 for the stalk |
| 23 | ✓ **Scheduler time base** — done 2026-12-29 (batch 9) | the task lists `0x047C40`, `0x048E16`, `0x04907C`, `0x049BA4` and the timer interrupt that steps them (`rtos_core_trace.txt`, "RTOS SCHEDULER TICK") | item 218: one tick = **1.000 ms**. Timer = compare match channel 1, 20,000 peripheral clocks per tick (`0x010C9C`); the peripheral clock is 20 MHz by three separate lines (crank stamp clock 4 MHz x prescaler 5, CAN 500 kbit/s, K-line 4,800 / 10,400 baud). `0x048E16` 4 ms, `0x04907C` 8, `0x049BA4` 16, `0x049CF0` 32, `0x04A03E` 64; `0x047C40` once at start. Also confirms 4 us per injector count and 25.0 / 15.27 Hz wastegate PWM |
| 24 | ✓ **Torque estimate `[85E4]`** — done 2026-12-29 (batch 9) | the writer of `[85E4]` (the six GBR hits from `find_writers.py` are all in calibration space, so not real), its reader `0x060ECC` | item 219: `[85E4]` is the **requested torque** after its ramps (`0x0BC87C`), equal to the logged RQTQ `[8558]`. At 3000 rpm cruise is entered below 3.7 % pedal and left at 10.9 %. Replayed over 11.5 h of logs: Cruise maps 10-15 % of the time at 70-80 mph, never above 80. In 20.19c / e the throttle, timing and cam pairs are identical, so the flip does not cause the pedal hunting |
| 25 | ✓ **Closed-loop permission** — done 2026-12-29 (batch 10) | `0x03161E` (writes `[7452]` / `[7453]`), `0x021D9A` (the mode), `0x033DBE` (inputs `[77F4]`, `[65C2]`, load), `0x031A6A`; what `[8F08]` and `[8D80]` are | item 220: twelve conditions, listed. New: after a fuel cut a counter `[7464]` (item 158 said always 0) holds closed loop off for up to 144 firings (about 0.95 s with the throttle open, 2.2 s at 2000 rpm with it closed) and the ECU adds 15 % fuel (`[7BCC]`) until the rear sensor goes rich. Logs agree: fuel base 12.67 = 14.57 / 1.15 after cuts; 99 % of open-loop time has a decoded reason |
| 26 | ✓ **Torque-request cap `[8C54]`** — done 2026-12-29 (batch 10) | writers of `[5FB5]` (`0x018460`, `0x018468`) and `[8C58]`, `0x0559C4`, `0x0559D8`, `0x0BC608` | item 221: only another control unit can, through **received frame 0x501** (by its content the stability control; inferred): bit 0 turns the cap on, byte 3 × 1.6 is the torque target. A target of exactly 0 also cuts six firings of eight (byte `[7D11]`, the "other cut" of item 220). Nothing else in the ECU holds the request under the pedal map |
| 27 | ✓ **Second cruise machine `[9094]`** — done 2026-12-29 (batch 10) | `0x060AC4`, `0x060C04`, `0x061294`, `0x0613C0`, reader `0x0606A6`; the fuel readers of `[90C1]` (`0x02F046`, `0x03045C`, `0x03050A`, `0x030864`) | item 222: it is the **tumble-valve (TGV) motor control**. The cruise flag closes the valves, no cruise opens them, and the map blend runs in the same second: "Cruise" maps are the valves-closed maps. A valve fault does not stop the map switch. `[90C1]` is 0 at every normal start |
| 28 | ✓ **Torque / fuel gate group `[7CC8]`..`[7CF9]`** — done 2026-12-29 (batch 10) | `0x03B8E6`, `0x03B810`, `0x03BB6C`, `0x03BE70`, `0x03BFA6` | item 223: all five cut fuel, none cuts spark, and none can act at 6 km/h or more without a stored fault. The one that matters: a **parked rev limit by time** (30 s at 5600 rpm, 70 s at 4000, 300 s at 2600), which also ends a two-step hold of over 70 s. The speed limiter is set out of reach |
| 29 | ✓ **Timing terms `[804C]` / `[8075]` / `[8080]`** — done 2026-12-29 (batch 10) | `0x041EEE` (213), `0x04209A` (277, 27 % analysed) and callees | item 224: they time a **tip-in timing pull**: for 0.7 s after the pedal leaves closed, each quick rise in engine speed takes 12 to 30 degrees out, by gear. Stock, no definition, and seen in about 6 of 10 pedal presses in the logs with FBKC at 0 |
| 30 | ✓ **Crank-synchronous timing `[8098]`..`[80C8]`** — done 2026-12-29 (batch 10) | `0x042A78`, `0x042B90`, `0x04322A` | item 225: an **idle cylinder balance**: each cylinder gets up to 3.5 degrees from its own speed loss at warm idle under 850 rpm. It runs on this car (warm idle is about 804 rpm). `0x04322A` only resets a dead term |
| 31 | ✓ **Closed-throttle terms `[7ED4]` / `[7EEC]`** — done 2026-12-29 (batch 10) | `0x03EBD8`, `0x03EEB2` | item 226: one term is live: a **clutch-lift timing pull** `[7EC8]` of 7 to 20 degrees for 0.9 s when rpm flares with the pedal closed (seen in 202 logged lifts). The other (`0x03EBD8`) needs coolant at 200 and is dead. The same logs show `[6254]` clears in driving, so it does not block tip-in |
| 32 | ✓ **Learned value `[31BC]` and `[7B60]`** — done 2026-12-29 (batch 10) | `0x038932`, `0x0389C4` (225), `0x03E8DC` (`[3158]`, `[3200]`, `[7E88]`) | items 225 and 227: `[31BC]` is a small learned **idle fuel trim per cylinder** (up to 3 %). `0x03E8DC` is not fuel: it **holds the spark back for the first 3-4 counts of a cold restart** (coolant -25 to -3) |
| 33 | ✓ **Throttle fault bytes `[972C]`..`[9741]`** — done 2026-12-29 (batch 11) | `0x06FC1E`, `0x06FC8A` (172), `0x06FC3C`, `0x06FE28` | the bytes are ORs of 29 kept fault bytes and **every one stores a trouble code**. One exception acts first: the two throttle sensors disagreeing for 24 to 212 ms **switches the throttle motor off with no code**. No sign of it in 172 logs |
| 34 | ✓ **Slow fuel addend chain `[7D68]` / `[7A48]`..`[7A5C]`** — done 2026-12-29 (batch 11) | `0x037186`, `0x03726A` (120), `0x037492`, `0x036F76`, `0x03700A` | `[7A44]` is the **fuel left out for tank vapour**: up to 0.35 at light load, **0 under boost**. The helpers beside it are a stock **hot-coolant enrichment**: +0.10 from 101 C, +0.20 from 105 C, never reached in the logs (hottest 99 C) |
| 35 | ✓ **Start and after-start fuel group `[72A0]`..`[7308]`** — done 2026-12-29 (batch 11) | `0x02F494`, `0x02FB96`, `0x02FC5C`, `0x02FD8C`, `0x02FDE0`, `0x02FE7E` | cranking fuel is **plain milliseconds, not scaled by "Injector Flow Scaling"**: at the injector swap the six cranking tables need scaling by hand. The table is picked by the kind of start (first / key cycled / stalled); a long crank drops fuel to 30 % after 5 to 9 s; `[72A0]` is a coolant step |
| 36 | ✓ **Closed-loop target helpers `[7858]` / `[785C]` / `[782C]` / `[77F0]`** — done 2026-12-29 (batch 11) | `0x03388C`, `0x0338E2`, `0x033D1C`, `0x033FCE` (105) | in warm steady cruise only the load/rpm table and a small **vapour term** (at most 0.13 AFR) move the target: it sits at **14.4 to 14.5, not 14.7**. For 60 s after a start at 40 to 70 C it is held at 14.24 or richer. The other two helpers are counters, one of them dead |
| 37 | ✓ **Rear-sensor and per-cylinder fuel terms `[7C0C]`..`[7C20]`, `[7AD0]`..`[7AEC]`** — done 2026-12-29 (batch 11) | `0x039E6E`, `0x03A350`, `0x03A4A8`, `0x03A4FE`, `0x037CA0`, `0x037DD2`, `0x038076` | `[7AE4]` is **always 0**, so the injector trim is exactly AFC + AFL; `[7C1C]` and its neighbours are off too. `[7A78 + 4i]` can add up to 0.8, but only on two cylinders, at rough hot idle in the first minute after a start |
| 38 | ✓ **Spark output: dwell and coil driver** — done 2026-12-29 (batch 11) | `0x046CEA`, `0x0471E8` (305), `0x047468`, `0x047754`, `0x047018`, `0x046B54` | **logged timing is fired timing**, 0 to 0.3 deg early from timer rounding at 800–7000 rpm; the log is cylinder 1 only. Dwell = "Ignition Dwell" to 0.004 ms. While cranking the spark is fixed at 10 deg BTDC. With a cam sensor fault coils fire in pairs |
| 39 | ✓ **Engine-state block `[67F0]`..`[6808]` and `[69E8]`..`[6A29]`** — done 2026-12-29 (batch 11) | `0x023BA4` (155), `0x023D60`, `0x0267D8`, `0x026CF4`, `0x026E4C`; triage `0x0268AE` (428) | bit 7 of `[6A29]` = **the tank vapour valve may open**: only in closed loop, throttle off its stop, over 20 mmHg vacuum, warmed up. `[67FC]` = the engine stumbled in the first 10 s after this start; it then gets richer tables |
| 40 | ✓ **Idle learning switch `[8A20]` and the idle inputs `[8A84]` / `[8ABC]`** — done 2026-12-29 (batch 11) | `0x0550EE` (167), `0x0536BC` (242), `0x053248` (145) | **the idle air learns only at a standstill** (speed within 1 km/h, foot off, 70 C or more), never while driving; the minimum idle air moves at most one step per key-off. The load air is decoded: air conditioning 1.1, steering 0.8, lights / blower / defogger / fans up to 0.6 |
| 41 | ✓ **Air conditioning and radiator fans `[5BE3]`, `[8E0A]`, `[8E0B]`** — done 2026-12-29 (batch 12) | `0x058AC2` (241), `0x058CA4` (151), `0x058E28` (112), `0x059080` (277) | the **compressor is cut for up to 18 s when the pedal reaches 75 %** (30 % under about 36 km/h), at 5800 rpm or 112 C. **Fans start at 95 and 97 C**, 5 C later in calm cruise, and run on full while coasting at 90 C or more |
| 42 | ✓ **Slow input `[682C]` (fuel level?) and its neighbours** — done 2026-12-29 (batch 12) | `0x024150` (119), `0x0259E0` (96), `0x0258DE` (77) | not a fuel level: `[682C]` is the **coldest coolant or intake air temperature seen since the start**. `[2270]` is the ECU's **running estimate of the outside air**, used by the fans |
| 43 | ✓ **State byte `[8E46]` and its block `[8E38]`..`[8E80]`** — done 2026-12-29 (batch 12) | `0x059564` (137), `0x0599FE` (114), `0x059DB4` (180) | `[8E46]` is the **secondary-air pump**: after a cold start (0 to 60 C) it blows air into the exhaust for about 20 s, and the closed-loop target is pinned meanwhile. Never on a warm restart or in warm driving |
| 44 | ✓ **Front oxygen sensor path `[6584]`..`[6594]`** — done 2026-12-29 (batch 12) | `0x021FE0` (201), `0x022292` (218), `0x0224DA` (97) | the row named the wrong code: those three functions are the secondary-air pressure sensor. The **logged AFR stops at 11.15 and moves at most about 11 AFR per second**; both show on the car (86 % of boost rows sit at 11.14) |
| 45 | ✓ **Pedal and throttle sensor learned zeros `[21D4]`..`[21FE]`** — done 2026-12-29 (batch 12) | `0x02121C` (88), `0x021338` (111), `0x021416` (401) | the pedal zero is learned **at a standstill, downward, at most 0.5 % pedal per release**, so a bad learn cannot shift the pedal maps. Found on the way: the stock **throttle speed limit is still live** (full pedal reads 20 % from 143 mph at 5082 rpm and over) |
| 46 | ✓ **Kept fault flag `[2504]` and spark test gate `[82B4]`** — done 2026-12-29 (batch 12) | `0x0231C2`, `0x023120` (81), `0x046B54` | a remembered throttle fault changes **one start only**: it may crank up to about 5 s without firing until the throttle check is done; driving is unchanged. `[82B4]` is the **anti-theft spark stop**, the twin of the fuel cut `[7CF4]`, not a coil test mode |
| 47 | ✓ **Fuel gate leftovers `[7D18]`..`[7D42]`** — done 2026-12-29 (batch 12) | `0x03C7EE`, `0x03C82E` (104), `0x03C8FE` (58), `0x03C972` (102), `0x03CABE` (68) | `[7D18]` = another control unit (frame 0x501) is **cutting cylinders or just did**; it pauses fuel and knock learning and is otherwise 0. The gate `[7D2C]` is a cylinder cut for an **automatic gearbox** and never acts on this manual car |
| 48 | ✓ **Knock leftovers `[8274]`, `[82AD]`, `[8068]`** — done 2026-12-29 (batch 12) | `0x045B44` (60), `0x0458A0` (53), `0x046104`, `0x046A4A` (65), `0x04248C` (61) | **yes: one learned knock cell reaching −3.8° sends the ECU back to IAM learning and zeroes the whole FLKC table, inside the IAM window only; elsewhere a cell can go to −15** (IAM restarts at 1.0 in the tune), so FLKC back at 0 after a pull is not proof the knock went away. The other functions change nothing |
| 49 | ✓ **Way back to IAM learning, and lost learned values at key-on** — done 2026-12-29 (batch 13) | the path in `0x04438C` that calls `0x045EF2`; writer of `[8233]`; `0x02EDE4` (58), `0x02EEAE` (45), `0x03E868` (46), its call in `0x04793C` | **yes: one damaged value out of about 1,570 kept ones makes the ECU drop everything it has learned at key-on.** The second road to the FLKC wipe is the **test connector**: while it is joined IAM is held at 0 |
| 50 | ✓ **Air pressure estimate `[6898]`** — done 2026-12-29 (batch 13) | `0x027AB8` (154), `0x02796C` (142), `0x024DE8` (74), `0x0250FC` (92) | `[6898]` is read from the **secondary-air pump's pressure sensor** with the pump off, with an 18 s lag; boost cannot disturb it. **If that sensor fails (or was removed) the ECU assumes 760 mmHg.** The estimate from the manifold sensor `[2240]` only serves fault monitors |
| 51 | ✓ **Throttle closed-position learning `[212C]`, `[2150]`** — done 2026-12-29 (batch 13) | `0x01E360` (386), `0x04B358` (147), `0x05604E` (178) | the throttle's zero `[20F4]` is learned at **every key-off**: the motor presses the plate on its stop within 5 s and a quarter of the difference is taken over; at key-on only after a battery reset. Driving adds at most ±0.5 from idle air. A cleaned throttle body corrects itself over a few key-offs |
| 52 | ✓ **Learned voltages `[21AC]`..`[21D0]`** — done 2026-12-29 (batch 13) | `0x0209DC` (506), `0x020E6A` (100) | learned end readings of the tumble valves. They cannot switch the Cruise maps, but **the measured valve position `[647C]` picks which "Tau Input A" planes (transient fuel) are used**: third plane = closed, first two = open. Without working valves the plane depends on what the sensor wires read |
| 53 | ✓ **Logged AFR replaced by 14.70: byte `[5C44]`** — done 2026-12-29 (batch 13) | the function around `0x0129A8`; `0x021B64` (130, reads `[77C8]`) | `[5C44]` is only cleared by battery under 9 V or over 16 V and while cranking, so not in driving. **The real trap is a cold sensor: it reads exactly 14.70 for 5 to 8 s after most starts and up to 47 s after a cold one.** Drop AFR rows from a start until the first value other than 14.70; later 14.70 is a normal reading |
| 54 | ✓ **Engine speed and firing statistics `[6B20]`..`[6BAC]`** — done 2026-12-29 (batch 13) | `0x02ACD4` (456), `0x02B0D0` (134) | not speed statistics: a slow **catalyst heat estimate** made from manifold pressure (30 stopped, 480 at 400 mmHg, 800 under boost). Only monitor code reads it (P0420, off in the tune); no fuel, spark or boost code does, so there is no exhaust-temperature protection behind it |
| 55 | ✓ **Kept block `[2278]`..`[2330]`, `[3140]`** — done 2026-12-29 (batch 13) | `0x025D4A` (228), `0x025CB4` (75), `0x025FEC` (87) | neither: the ECU keeps **a 7-second record of the last very hard stop** (rpm, pedal, brake, plate, speed, gear every half second, 5 s before and 2 s after), triggered by a wheel speed falling 10 km/h in a quarter second to under 20 km/h. No effect on the engine; readable at `0xFFFF227C` |
| 56 | ✓ **Kept block `[2338]`..`[2340]`, `[6A64]`..`[6A98]`** — done 2026-12-29 (batch 13) | `0x027C20` (87), `0x027D86` (87), `0x027E34` (281), `0x0280CC` (79) | neither: **the self-test of the analogue inputs, code P060B**. A reference channel must read 2.625 V within 0.078 V and be steady; 0.2 s of failure stores the code and puts the throttle in limp mode. No airflow or fuel code reads it |
| 57 | ✓ **Front oxygen sensor heater** — done 2026-12-29 (batch 14) | `0x012B16` (294), `0x004DAC` (159) | the ECU remembers water in the exhaust. **After a short cold drive the next cold start heats the sensor only after up to 620 g of air at 5 °C (about 47 s at fast idle); after a long drive it takes 7 s.** The logs match the table. In driving the heater only stops on low or high battery |
| 58 | ✓ **Learned pair `[31F0]`, `[31F8]` and `[7E58]`..`[7E70]`** — done 2026-12-29 (batch 14) | `0x03E2BC` (75), `0x03E352` (153), `0x03E4C4` (68), `0x03E54C` (107), `0x03E6E0` (67) | they belong to a pressure test, very likely the fuel tank leak test, and reach neither fuel nor timing: two outputs that follow the monitor's requests and a kept copy of the last quiet pressure. Nothing to tune |
| 59 | ✓ **Rich / lean fuel fault monitor** — done 2026-12-29 (batch 14) | `0x0693EC` (482), `0x0724C8` (94) | lean / rich codes need about 27 to 40 % total correction and are on in the tune (already traced). The row's main function is another thing: **at steady cruise the ECU swings the fuel ±3 % once a second to test the front oxygen sensor, with A/F learning paused; 115 of 172 logs show it.** A 1 Hz AFC square wave in a log is not a fault |
| 60 | ✓ **Throttle position checks `[8CA2]`, `[8CA3]`** — done 2026-12-29 (batch 14) | `0x055BD8` (124), `0x055D10` (167) | they are no checks: they place the plate while the engine is being stopped (held 2 units open during run-down, then pressed on its stop to learn the zero). In driving both are idle |
| 61 | ✓ **Slow block `[8D7C]`..`[8D9C]`** — done 2026-12-29 (batch 14) | `0x057FCC` (282) | a control: very likely the rear oxygen sensor heater. 99 % for 15 s and 60 % to about a minute after a cold start, 30 % in cruise, off under load and from 4400 rpm. Its two trouble codes are switched off in the tune |
| 62 | ✓ **Input `[6374]`, `[637C]`, kept `[219C]`** — done 2026-12-29 (batch 14) | `0x01FAFC` (123) | the fuel level in litres (`[637C]`, 12 s average, kept at key-off), received from another unit. Only monitors read it; under 9.6 litres the lean code P0171 is held back. No effect on fuel, timing or boost |
| 63 | ✓ **Memory-chip block `[2004]`..`[203A]`** — done 2026-12-29 (batch 14) | `0x02E050` (169), `0x02E1A2` (206), `0x02E45C` (262), `0x02E67C` (156) | no: the block is the car's identification number (VIN), kept three times and repaired by vote; only scan-tool answers read it. It lives in the memory chip, so a flash does not change it |
| 64 | ✓ **Memory-chip words `[3140]`..`[314C]`** — done 2026-12-29 (batch 14) | `0x02D398` (97), `0x02D45A` (118), `0x02D554` (149) | a mileage: one count = 2 km, saved to the memory chip at key-off, readable as u16 `0xFFFF3140`. So the hard-stop record of item 250 carries the distance at which it happened |
| 65 | ✓ **Front-sensor test: end and pass limits** — done 2026-12-29 (batch 15) | `0x06A61C` (1112, triage), `0x067D18` (403) | three usable swings each way end the test; a "delayed" code needs an average delay of 432 ms or more in both directions, and all four codes are on. So no such code = the ECU finds the front sensor quick enough (not: accurate when rich) |
| 66 | ✓ **Throttle key-off test and its report** — done 2026-12-29 (batch 15) | `0x056BB8` (88), `0x07F826` | after key-off the plate is driven half open and let go for a return-spring test, about 3.6 s in all; a plate that stays open stores P1160 (on in the tune). The noise after switching off is this test |
| 67 | ✓ **Tank valve outputs and leftovers `[7DA8]`, `[7D04]`** — done 2026-12-29 (batch 15) | `0x03E2BC` (75), `0x03E352` (153), `0x03E4C4` (68), `0x03E54C` (107), `0x03E6E0` (67), `0x03D7F0` (51), `0x03C3A4` (40) | the tank outputs were already traced (item 253) and touch no fuel or timing. New: the four injector records are cylinders 1, 2, 3, 4 in order (inferred from their crank angles and the firing order), and the torque cap is cleared whenever the engine is stopped |
| 68 | ✓ **Snapshot of running values** — done 2026-12-29 (batch 15) | `0x0243B6` (435), `0x02487C` (422) | a ready-made logging block: 58 running values and 41 flags packed into 90 bytes at 0xFFFF683C, refreshed every 64 ms, lost at restart. With the 4-byte reads of the SSM patch 23 entries fetch all of it, against 58 entries one by one (the logged FFB channel already reads from it; the 4-byte form is not tried) |
| 69 | ✓ **Block `[9058]`..`[9071]`** — done 2026-12-29 (batch 15) | `0x05F954` (454), `0x060044` (190) | the ECU's own starter control (inferred), for cars where an equipment bit is set; it lets go at 650 rpm. No fuel, timing or throttle cell is written |
| 70 | ✓ **ECU self-tests `[2564]`..`[2570]`** — done 2026-12-29 (batch 15) | `0x029EFE` (85), `0x02A0C0` (97), `0x02A1BC` (209), `0x02A46C` (158), `0x02A6A0` (83) | all five feed code P060A, and that code switches the throttle motor off. They test a second chip inside the ECU and whether the throttle motor can be cut; nothing in the calibration tables can cause it |
| 71 | ✓ **Block `[8EA8]`..`[8EC4]`** — done 2026-12-29 (batch 15) | `0x05B82E` (317), `0x05BB38` (308), `0x05C0C0` (501), `0x05C538` (215) | a timer that wakes the parked ECU every hour, for the tank leak test at 5, 7 and 9.5 hours after key-off (use inferred). Nothing the engine needs. It also explains byte `[8EDC]` of item 111: non-zero means "woken by the timer, not by the key" |
| 72 | ✓ **Memory-chip writer `[71E0]`** — done 2026-12-29 (batch 15) | `0x02C7C0` (723, triage), `0x02C47C` (384), `0x02CDCA` (208), `0x02CFAC` (188) | only the misfire monitor's learned tables are saved here, cell by cell in the key-off sequence. Cutting the battery early leaves the older copy; the monitor learns again and the engine runs the same |
| 73 | ✓ **Small leftovers in the tuned code** — done 2026-12-29 (batch 16) | `0x02E81E` (67), `0x02F85E` (36), `0x039820` (32), `0x03CCC2` (31), `0x038CDA` (30), `0x042DEC` (30), `0x042E2E` (30) | no. They are damage checks, start-up values that are all 0, and a wait after a fuel cut that is set to 0. Still unread or part-read there: `0x02E45C`, `0x02E67C`, `0x030ACC`, `0x03817C`, `0x03CBB4`, `0x045F9A` |
| 74 | ✓ **Key turned during a timed wake-up** — done 2026-12-29 (batch 16) | `0x05BE18` (287), `0x05B2E4` (145), `0x05AEB8` (240) | yes: the key bit is still read during a self wake-up, and its rise sends the ECU into a restart; with the key on at start `[8EDC]` is always 0. So the rev limiter cannot stay frozen on the road |
| 75 | ✓ **Bytes `[5D9E]`, `[5D9F]`** — done 2026-12-29 (batch 16) | `0x0152A4`, `0x01628A` | they limit nothing: they are parts of the answer "not able" to a torque request from another control unit. The answer for cutting cylinders is always "not able", so traction control on this car can only close the throttle |
| 76 | ✓ **Boost valve and pressure sensor checks** — done 2026-12-29 (batch 16) | `0x06C00A` (292), `0x06BC5C` (208) | the guess was wrong: these are the airflow meter check P0101 and the front sensor pin check. P0101 looks at volts only: under 1.50 V with the engine loaded, or 1.95 V and more at idle. This car's logs stay clear of both (1.88 V and 1.52 V at worst) |
| 77 | ✓ **Throttle checks `[9580]`, `[95B4]`** — done 2026-12-29 (batch 16) | `0x06C4A2` (169), `0x06CE8A` (215), `0x06D07E` (178) | `[9580]` is P2138, the two pedal sensors compared. `[95B4]` compares the two brake switch contacts: eight stops with only one working keep cruise control off, and no code was found for it |
| 78 | ✓ **Front-sensor passive test** — done 2026-12-29 (batch 16) | `0x068972` (329), `0x068F62` (229), `0x0685C0` | `[9398]` adds up how sharply the lambda signal bends, `[93A0]` how far it moves. A "slow" code needs sharpness below movement, so only a very slow sensor fails. No effect on fuel |
| 79 | ✓ **Test control `[94CC]`** — done 2026-12-29 (batch 16) | `0x069D38` (181), `0x069EDE` (233), `0x06A0B0` (257), `0x068304` (189), `0x06819E` (133) | yes: raising one cell (for example the 40 km/h at `0x0C51B0`) keeps the swing from ever starting, but there is no need. `[94CC]` is a copy of rpm; this row's functions centre and measure the swing |
| 80 | ✓ **Air-pump checks `[24A8]`** — done 2026-12-29 (batch 16) | `0x06D95C` (130), `0x06DEB2` (226), `0x06E0D4` (132) | P2444: 8 s after the pump stops the pressure is still 50 mmHg over its starting value. P1410: exhaust pulses reach the pressure sensor with the valve closed. Both are off in the tune, so a leaking air valve gives no warning |
| 81 | ✓ **Unread branches in the tuned code** — done 2026-12-29 (batch 17) | `0x03817C` (163), `0x03CBB4` (81), `0x045F9A` (65), `0x030ACC` (58), `0x042DB8`, `0x038CA6`, `0x03C238`..`0x03C314` | no new lever. Found on the way: the stock Cruise warm-up table dips at -10 C (14 F): 11 % extra fuel against 27 % at -20 C and 30 % at 0 C. Fine knock learning stops above 6550 rpm and load 3.95 |
| 82 | ✓ **Kept-memory check at a warm start `0x02A7CC`** — done 2026-12-29 (batch 17) | `0x02A7CC` (508) | all of them, as item 244 says. The 875 values checked here belong to the fault monitors (508 to the misfire monitor), none to fuel or knock, so a full wipe does not point to fuel or knock |
| 83 | ✓ **Large function `0x028210`, part 1: triage** — done 2026-12-29 (batch 17) | `0x028210` (2541, 29 % read), first half | item 138 already mapped it: stored codes become 33 fault bytes. New: a code switched off loses its fallback too. In emulation, that sensor at 0 V gives no code in the tune and the ECU then believes in 400 mmHg; the owner unplugged it on the car and saw 14.7 psi, so no change is advised (item 278, corrected) |
| 84 | ✓ **Kept block `[238C]`..`[2418]`** — done 2026-12-29 (batch 17) | `0x067234` (278), `0x067534` (251), `0x06B258` (213) | no running sums: it keeps the 11 results of the last front oxygen sensor test with their limits. Clearing codes erases them, the test counters stay. Probably readable with a scan tool: service $06, monitor 01, test DF = sensor delay in ms, fails at 432 |
| 85 | ✓ **Cruise buttons check `[24E4]`** — done 2026-12-29 (batch 17) | `0x06E2C6` (187), `0x06E26A`, `0x06E29A` | a cruise button or main switch that stays pressed for 130 s switches cruise control off with no code, until the next key-off. The brake contact flag of item 272 also ends at the next key-off |
| 86 | ✓ **Tank leak test, engine-side parts** — done 2026-12-29 (batch 17) | `0x05BE18` (287), `0x05C0C0` (501), `0x05C538` (215) | only the timer that wakes the ECU after key-off. While the engine runs they test that timer (code P2610, inferred); 6,000 random runs changed nothing outside the timer block, and never the rev limiter freeze byte |
| 87 | ✓ **Start-up and sensor leftovers** — done 2026-12-29 (batch 17) | `0x026104` (70), `0x0261B2` (102), `0x0262BE` (95), `0x02303E` (64), `0x02BF54` (74), `0x02C116` (101), `0x02C37C` (68) | a lost speed signal is replaced by 10 km/h, so launch control cannot drop the rev limit to 4000 on the road because of it. `[61F4]` is a fixed option byte (0). The starter equipment bit `[69AA]` is set. The rest does not reach the engine |
| 88 | ✓ **State machine `[8F34]`, `[903C]`** — done 2026-12-29 (batch 17) | `0x05F08C` (283), `0x05F316` (373), `0x05EE9C` (186) | the old serial (K-line) scan-tool connection. It acts only when a tool sends a command. It reads RAM without the logging patch, and its block write to RAM is now confirmed |
| 89 | ✓ **Idle leftovers** — done 2026-12-29 (batch 18) | `0x053CEA` (71), `0x053D78` (109), `0x055716` (104), `0x0558AC` (86) | extra idle air after a start: 2.5 to 11 by coolant, gone 7 to 13 s after the engine reaches idle speed. Stock tables. The other two functions do nothing on this car |
| 90 | ✓ **Timing-check helper at `[7FBC]`** — done 2026-12-29 (batch 18) | `0x060392` (126), caller `0x0602DC` | not a timing check: it sets the smoothing of the rev counter signal (inferred). Rolling to a stop with the pedal up, a dip to 700 rpm shows as 855 there; the logged rpm is not affected. No lever |
| 91 | ✓ **Small averages and flags** — done 2026-12-29 (batch 18) | `0x067A00` (130), `0x067B38` (125), `0x067034` (129), `0x026512` (57), `0x027408` (56), `0x022D2C` (49) | none changes fuel in normal driving: three belong to the front-sensor tests, one is a workshop test of the vapour valve, one counter has zero tables, one is a 52 ms starter hold |
| 92 | ✓ **Why cruise control switches off** — done 2026-12-29 (batch 18) | `0x01BD34` (313), `0x01C13E` (111) | the ECU writes the reason down: bytes `0xFFFF61CC`..`0xFFFF61D0` for a drop-out or refused set / resume, kept byte `0xFFFF20DA` for a refused main switch |
| 93 | ✓ **Sensor and throttle check leftovers** — done 2026-12-29 (batch 18) | `0x06C2A8` (106), `0x06CAFE` (77), `0x06F6E2` (98), `0x06FA10` (135) | P0134, P2257, P1449 and P0451 checks; they only write their own counters; P0451 is switched off in the tune |
| 94 | ✓ **Wake-up timer monitor limits** — done 2026-12-29 (batch 18) | `0x096B64` (622) | P2610: the key-off timer may be 24 % out against the ECU's own count over 600 s to 17 h; a clock check, nothing to do with the tune |
| 95 | ✓ **Torque and brake messages, part 1** — done 2026-12-29 (batch 18) | `0x0167F0` (433), `0x016580` (157) | `0x0167F0` (automatic gearbox messages, inferred) reads nothing on this ROM; `0x016580` sets the CAN fault byte `[5E40]` after 0.44 s of a hardware fault |
| 96 | ✓ **Torque and brake messages, part 2** — done 2026-12-30 (batch 18) | `0x016FAA` (863) | the body unit's two messages (lights, cruise switches, fuel sender, blower). `[5EBC]` = that unit is silent (code U0140); it does not feed the torque value `[5D50]`, which is a load x rpm table |
| 97 | ✓ **Messages from other units, part 3** — done 2026-12-30 (batch 19) | `0x017AB8` (317), `0x0183DC`, `0x0155F8`; writers of `[7E76]`, `[6167]`, `[6168]` | item 292: a radar or camera cruise unit (inferred) that asks for a speed; used only when the body unit sets `[5F00]`. `[5DE1]` = check-engine lamp state, `[7E76]` = engine not started, `[6167]` = jumping speed signal, `[6168]` = button stuck at key-on |
| 98 | ✓ **Memory-chip block `[7204]`** — done 2026-12-30 (batch 19) | `0x02DC7E` (365), `0x02DAF4` (161), `0x02D7E8` (162), `0x02D9B8`, `0x02DA5E`, `0x02D92C`, `0x02D718` | item 293: the four **permanent fault codes** (OBD request 0x0A). They leave only after three good drives. No learned fuel or knock value is in the memory chip |
| 99 | ✓ **Misfire tables loaded back at key-on** — done 2026-12-30 (batch 19) | `0x02CDCA` (208), `0x02CFAC` (188), `0x02D17E` (170) | item 294: loaded only after a learned-value reset ("clear codes"), and only when the sum of the copy is 0xAA55. A bad copy is ignored and the monitor learns again |
| 100 | ✓ **The task lists** — done 2026-12-30 (batch 19) | `0x04907C` (887), `0x049CF0` (314), `0x04A03E` (309), `0x04AA58` (330), `0x049BA4`, `0x04A6FA`, `0x04A420` | item 295: 761 periodic calls with rate and order in `task_lists_trace.txt` and `disassembly/maps/task_calls.json`. Fourteen monitors in the 8 ms list really run every 128 or 256 ms |
| 101 | ✓ **The start-up list** — done 2026-12-30 (batch 19) | `0x047C40` (941) | item 296: 267 calls in fixed order at key-on, 12 or 6 after a timer wake-up. All run for real: no value that matters for fuel, timing or boost is read before it is set |
| 102 | ✓ **Sensor and self-test leftovers** — done 2026-12-30 (batch 19) | `0x021E22`, `0x0210DA`, `0x0211A6`, `0x022EB4`, `0x024024`, `0x029CBA`, `0x029D68`, `0x029E50`, `0x02A04A`, `0x02A63A` | item 297: no lever. `[6812]` is the gear steadied over 0.5 s (feeds only a dead timing term); `0x029CBA` sets P2101; the rest are start values and checks |
| 103 | ✓ **Last unread tuned code** — done 2026-12-30 (batch 19) | `0x02E45C`, `0x02E67C`, `0x03AB60`, `0x04356C`, `0x030C10`, `0x04343C`, `0x037A90`, `0x033278` and 81 tiny ones | item 298: no lever. VIN writers, start values, clears while the engine is stopped. Every function the census knows in 0x02E000 to 0x046FFF is now in a trace |
| 104 | ✓ **Throttle motor cut-off tests** — done 2026-12-30 (batch 19) | `0x04B6BC`, `0x04B50C`, `0x04B5EC`, `0x056CDE`, `0x02BF00` | item 299: they report the ECU's health to a second chip and do not cut the motor themselves. A wrong ROM checksum at key-on stores P0605, which does |
| 105 | ✓ **Which trouble code switches what** — done 2026-12-30 (batch 20) | `0x028210` (2,541), `0x029750` (40) | item 300: table of effects. MAP, wastegate, P2257 and tumble valve codes = no boost control; knock sensor code = fixed −5.0°; MAP code also switches the boost-limit cut off. Item 138 already had the code-to-byte half |
| 106 | ✓ **The 26 comparisons behind P0606** — done 2026-12-30 (batch 20) | `0x07E31C` (392), 26 callees, `0x07E26C`, `0x0BBCF8` (251) | item 301: a self-test with made-up inputs; only a last throttle-map cell under 4 % could upset it (86 % now). P2119 timing found. Corrects item 299: the torque and throttle tables are summed while driving |
| 107 | ✓ **The double-kept values behind P0604** — done 2026-12-30 (batch 20) | `0x08641C` (1,378) | item 302: 43 values and inverted copies (pedal, rpm, throttle, torque). Tables cannot break one. A patch that writes one without its copy gives P0604 and throttle motor off after 0.5 s; both live patches are fine |
| 108 | ✓ **The crank signal decoder in the cold** — done 2026-12-30 (batch 20) | `0x0073F2` (213), `0x00760A`, `0x0072A2` | item 303: below -10 °C a confirmed crank position is kept through odd tooth times. Helps cold cranking, never delays it; no lever |
| 109 | ✓ **The block `[69AC]`..`[69D4]`** — done 2026-12-30 (batch 20) | `0x0261B2` (102), `0x0262BE` (95), `0x0264A0` (57), `0x026410` (48), `0x02627E`, `0x026470`, `0x026584` | item 304: an unused function that still runs; its request byte `[69D2]` is only ever 0, so it switches nothing |
| 110 | ✓ **Mid-range tests of MAF, front lambda and air pump** — done 2026-12-30 (batch 20) | `0x06BE98` (107), `0x06B4CE` (112), `0x06B5CC` (104), `0x06F5C2` (121), `0x06D2DE` (101) | item 305: the MAF check looks at voltage, so neither the MAF curve nor boost can trip it; the rest are P0030, network codes and the tank pressure gate |
| 111 | ✓ **Kept counters at `[3674]`..`[3692]`** — done 2026-12-30 (batch 20) | `0x05B2E4` (145), `0x05B21A` (101), `0x05C788` (118), `0x0585B0` (234) | item 306: settings and results of the key-off wake timer (P2610), not read by engine control; `0x0585B0` is the CPU self-test behind P0606 |
| 112 | ✓ **Small leftovers 0x020000 to 0x02DFFF** — done 2026-12-30 (batch 20) | `0x021DC8`, `0x0226B6`, `0x027918`, `0x020468`, `0x027586`, `0x02A428`, `0x02C0BC`, `0x02C034` and the rest under 45 instructions | item 307: filters, kept-value checks and vapour-valve steps; `[69F0]` is the vapour valve opening; no lever |
| 113 | ✓ **Five open setters** — done 2026-12-30 (batch 21) | writers of `[5C4B]`, bit 5 of `[6A29]`, the kept bit in `[399E]`, `[7829]`; `0x02A7CC` | item 308: all five answered; the vapour valve also opens, slowly and to half, in open loop at light load |
| 114 | ✓ **Idle speed: the five 8 ms steps** — done 2026-12-30 (batch 21) | `0x051B06` (100), `0x051BCE` (78), `0x051C6A` (61), `0x051D70` (98), `0x051E34` (96) | item 309: idle control sets a wanted manifold pressure; "Idle Speed Stability B" is the table in use and a real lever, "A" is never read |
| 115 | ✓ **Throttle and idle leftovers** — done 2026-12-30 (batch 21) | `0x055000`, `0x0541CE`, `0x055E5E`, `0x055F18`, `0x056502` (80), `0x056762`, `0x056B02` (69), `0x052E62`, `0x052EE8` | item 310: only a serious pedal-sensor fault moves the plate here, to its spring position; the rest is tests, key-off timing and start-up values |
| 116 | ✓ **The chain `0x057A9A`..`0x057FA0` with `0x05EBE4`..`0x05ED62`** — done 2026-12-30 (batch 21) | `0x05ED62` (123), `0x05EBE4` (73), `0x05EC76` (70), `0x057B02`, `0x057A9A` | item 311: the receiving half of the old serial scan-tool line; no effect on engine control. Its access lock is left unread on purpose |
| 117 | ✓ **Oxygen sensor test results** — done 2026-12-30 (batch 21) | `0x0662D4`..`0x066F94` (22 functions, 981), `0x067136` (97) | item 312: P2195 and P2196, front sensor against rear in steady closed-loop cruise; open loop and boost cannot set them |
| 118 | ✓ **Kept test counters `[2338]`, `[249C]` and their judges** — done 2026-12-30 (batch 21) | `0x06B420`..`0x06BB52` (588), `0x06C6F8`..`0x06CD00` (700) | item 313: MAF volts code P0103 at 4.952 V for 0.58 s (logs top out at 4.38 V); pedal signals 0.301 to 4.783 V; heater, air pump and supply checks |
| 119 | ✓ **Kept test values `[24A8]`..`[24E0]` and the two timed tests** — done 2026-12-30 (batch 21) | `0x06D5EE`..`0x06D8A2` (338), `0x06E486`..`0x06E7F6` (495) | item 314: stored air-pump test results; P04AC / P04AD and P0458 / P0459 are wiring checks, no tune effect |
| 120 | ✓ **Crank, air-valve line and tank pressure tests** (listed as "Battery and vapour-valve flow tests") — done 2026-12-30 (batch 21) | `0x06EFE4` (83), `0x06F0CE`, `0x06F114`, `0x06F1AC` (70), `0x06F29E`, `0x06F356`, `0x06F8C4` (82), `0x06F968` (84) | item 315: P0335 = 3 s of cranking without a pulse; P0336 = not 30 pulses per revolution, judged only below 3000 rpm; no tune table can trip them |
| 121 | ✓ **What a scan tool can force** — done 2026-12-30 (batch 22) | setters and tests of `[8F08]`..`[8F23]` in `0x05E7A8`..`0x05EB92`, `0x05E9F0`, `0x05D078`..`0x05D16E` (199) | item 316: nothing sets these in normal driving; test mode ends about 3.6 s after the last unlock; the fixed-timing byte `[8F16]` stays until key-off |
| 122 | ✓ **Starter, key-on and kept speed leftovers** — done 2026-12-30 (batch 22) | `0x05F89C` (92), `0x05FE08`, `0x05FDAC`, `0x0601C2`, `0x060254`, `0x060608` (79) | item 317: finds the missing writer of `[90A0]`: Cruise maps are refused above 12.5 intake-valve moves per km, far from normal use; starter carries on after a power dip, at most 3 times |
| 123 | ✓ **Engine-off time and key-off bookkeeping** — done 2026-12-30 (batch 22) | `0x05C9B4`, `0x05CA42` (75), `0x05CE10`..`0x05CFF4` (240), `0x05AAD6`, `0x05B1F6` | item 318: a chip counts minutes while the ECU sleeps; the time reads 0 after a dead battery or a timer fault; used by fault tests and the vapour sum only |
| 124 | ✓ **Last leftovers of 0x047000-0x06FFFF, and three open cells** — done 2026-12-30 (batch 22) | `0x0582E0`..`0x058458` (197), `0x059348` (81), `0x04FC54` (81), `0x055FB8`, `0x04AFFC`; cells `[5C10]`, `[24A8]` | item 319: `[5C10]` = wanted front-sensor heater duty; both writers found; `[85D0]` is only a message value; no lever |
| 125 | ✓ **Cam signal input and joining crank with cam** — done 2026-12-30 (batch 22) | `0x007886`, `0x007950`, `0x0075DE`, `0x007C24`, `0x0071CC`, `0x007086` | item 320: counts cam pulses twice per turn; one lost or extra pulse puts spark and fuel a turn out for 180°; no lever |
| 126 | ✓ **Throttle safety report** — done 2026-12-30 (batch 22) | `0x0707A8` (877), `0x0706E4`, `0x070602`, `0x070F9C` | item 321: reports codes only; "clear codes" is refused with such a fault while the engine runs; first two self-test faults stay in the memory chip |
| 127 | ✓ **Misfire monitor, counting and codes** — done 2026-12-30 (batch 22) | `0x079108` (199), `0x0792A2` (319), `0x07963C`, `0x079A30`, `0x079AFA` (222) | item 322: 5 to 25 % of firings over 200 turns (once at boost or above 3600 rpm, else three times), or 17 misfires in 1000 turns; no lever |
| 128 | ✓ **Misfire monitor, limits against load and rpm** — done 2026-12-30 (batch 22) | `0x07A324` (450), `0x07A7E8` (392), `0x07AB36` (277) | item 323: not counted in any fuel cut nor for about 1 s after it; retard is allowed for; each cylinder's normal pattern is learned in 78 cells; no lever |
| 129 | ✓ **Fuel pump control** — done 2026-12-30 (batch 22) | `0x04B970`, `0x04B9A2` (60), `0x04BA1A` (203), `0x04BC28` (98), `0x04BCEC` (71), `0x04BD7A` | item 324: 100 % for 30 s after start, then by fuel flow and pressure; always 100 % from 7.6 psi; its flow constant `0x0D6028` (565 cc) must be thought of in the injector swap |
| 130 | ✓ **Misfire monitor, cylinder test output** — done 2026-12-30 (batch 23) | `0x07C280` (280), `0x07BF3C` (319), `0x07C242`, `[2BFC]`, `[A17E]`..`[A185]` | item 325: a built-in "make a misfire" test; its settings are 0, so it never runs on the road |
| 131 | ✓ **Idle speed codes P0506 / P0507** — done 2026-12-30 (batch 23) | `0x07F106` (205), `0x07F460` (69), `0x07F3B2` (51), `0x07F418`, `0x07F4EA`, `0x07F08A` | item 326: 100 rpm low or 200 rpm high for ~35 s with the idle air at its limit; judged against the target, so a higher target alone sets nothing |
| 132 | ✓ **Knock sensor and coil line codes** — done 2026-12-30 (batch 23) | `0x07F58E`, `0x07F5EE` (48), `0x07CF94` (84), `0x07CEF4` (80), `0x07CE80` (58), `0x07CDCE`, `0x07D070` | item 327: knock sensor codes = line voltage out of range for 1 s, noise cannot set them; coil codes = 2.6 s of bad driver status |
| 133 | ✓ **Lean / rich code monitor, the rest** — done 2026-12-30 (batch 23) | `0x071B58` (124), `0x071D92` (148), `0x072108` (98), `0x072272` (81), `0x072314` (76), `0x0723AC` (88) | item 328: 50 s outside the limit, 42 min with a low tank, never in open loop; rpm, load and coolant of the first fail are kept |
| 134 | ✓ **Rear sensor response codes P013A..P013F** — done 2026-12-30 (batch 23) | `0x0808C2` (222), `0x081120` (144), `0x081468` (127), `0x081626` (160), `0x08179A` (89), `0x081B4A` (108), `0x081C84` (129) | item 329: the tests are passive; they wait for a lean overrun cut of 5 s and never touch the fuel; limits 0.83 s falling, 4.0 s rising |
| 135 | ✓ **Front sensor response codes P014C / P014D / P015A / P015B** — already done, items 254, 260, 273 (batch 23) | the addresses first listed here are the rear sensor's (item 329) | here the ECU does move the fuel itself: a ±3 % swing in a steady warm cruise, judged after 90 s of data; the normal closed loop plays no part in the verdict |
| 136 | ✓ **Neutral, clutch and starter switch codes** — done 2026-12-30 (batch 23) | `0x080232` (141), `0x08034C`, `0x08D09E` (116), `0x08D1DE` (125) and 19 more | item 330: three trips without a change set the neutral code; a wrong neutral signal changes the overrun cut delay, not the launch limiter or the idle target; P081A and P0512 cannot be set |
| 137 | ✓ **Misfire monitor, the detection itself** — done 2026-12-30 (batch 23) | `0x078800` (207), `0x078AC2` (370), `0x078DEC` (378), `0x078446` (208), `0x078692` (123) and 8 more | item 331: a crank window 12 to 60 rpm slower than its neighbours counts as a misfire, by speed and load; "rough" is 80 to 100 % of that |
| 138 | ✓ **Cruise control, the speed and gain part** — done 2026-12-30 (batch 24) | `0x018DC0` (287), `0x019460` (131), `0x019720` (172), `0x019F12` (62), `0x0196E6` | item 332: works in horsepower; held 3 km/h slow for 8 s it asks for the full 350 torque; all per-gear factors are 1.0 |
| 139 | ✓ **Cruise control, set speed and exits** — done 2026-12-30 (batch 24) | `0x01AB1A` (153), `0x01ADDC` (133), `0x01ACCE`, `0x01AD7E`, `0x01B6EC`, `0x01B74C` (60), `0x01BAB0` (135), `0x01C090` (87) and 5 more | item 333: a tap is 1 mph, a hold takes the speed at release; a blinking CRUISE lamp means refused, reason in `[20DA]` |
| 140 | ✓ **Coil and injector output drivers** (really: cam angle measurement) — done 2026-12-30 (batch 24) | `0x00D268` (159), `0x00D140`, `0x00D4FC`, `0x00D800`, `0x00D8D0`, `0x00D940` (252) and 12 more | item 334: the cam angle is timed once per crank turn; the sensor delay correction stops at 6000 rpm |
| 141 | ✓ **Crank window events** — done 2026-12-30 (batch 24) | `0x00BB6C`, `0x00BC8C`, `0x00BF80`, `0x00C148` and 11 more | item 335: `[4330]` is rpm averaged over 270 crank degrees, four overlapping windows per two turns |
| 142 | ✓ **Block 0x009154, called an injection state machine** — done 2026-12-30 (batch 24) | `0x009154`, `0x00938E`, `0x00910A`, `0x009326` (named only); `0x009860`..`0x00A5DE` read | item 336: it is the anti-theft line, left unread; the injector timing beside it holds the end of each pulse |
| 143 | ✓ **Throttle and analogue inputs, start-up and 8 ms part** — done 2026-12-30 (batch 24) | `0x01CB68`, `0x01CA48`, `0x01D1A0`, `0x01D1FC`, `0x01D26A`, `0x01D31C`, `0x01D540` | item 337: throttle readings only; the tip-in override is the last step; one plate correction is switched off by a 200 °C limit |
| 144 | ✓ **Learned throttle and pedal positions** — done 2026-12-30 (batch 24) | `0x01D85A`, `0x01EDD4`, `0x01F08A`, `0x01F20E`, `0x01F416`, `0x01F7E0` | item 338: the rest position at key-off corrects the closed position at the next start, by at most 0.5 units |
| 145 | ✓ **Messages the engine unit sends to the dash and other units** — done 2026-12-30 (batch 24) | `0x0153D0`, `0x015820`, `0x015924`, `0x015DB6`, `0x014D20`, `0x014F8E`, `0x015672`, `0x015D58` | item 339: engine speed is unsmoothed; the fuel-use number has its own injector size `0x0C14D0`, missing from the swap list |
| 146 | ✓ **Sensor converter readings and their first filters** — done 2026-12-30 (batch 25) | `0x0056F4`, `0x005798`, `0x005840`, `0x005900`, `0x005980`, `0x005A20`, `0x007FDC`, `0x00804C`, `0x00812C`, `0x0081C8`, `0x00D4FC` | item 340: battery and pressure are not smoothed; intake air lags 1.2 s; the pedal ignores a bad reading twice |
| 147 | ✓ **Misfire monitor leftovers: extra conditions** — done 2026-12-30 (batch 25) | `0x07A324`, `0x07B2D2`, `0x07AF32`, `0x07ADD8`, `0x07A724` | item 341: the first misfire test counts nothing until that speed and load is learned; steady speed teaches it |
| 148 | ✓ **Misfire codes: what is stored and what clears them** — done 2026-12-30 (batch 25) | `0x07B7A8`, `0x07B8C2`, `0x07BA3C`, `0x07BBE4`, `0x07BCC0`, `0x07BE64`, `0x079A30`, `0x079AFA`, `0x079F8E` | item 342: the code keeps rpm, load and coolant; three good drives must repeat them |
| 149 | ✓ **Unknown check at 0x07D554** — done 2026-12-30 (batch 25) | `0x07D554`, `0x07D620`, `0x07E014`, `0x07E13C` | item 343: entry gate of P219A (cylinder mixture); steady closed-loop cruising only |
| 150 | ✓ **Fuel level checks** — done 2026-12-30 (batch 25) | `0x07FA08`, `0x07F962`, `0x07FB7A`, `0x07FC90`, `0x07FE5C`, `0x0710D2`, `0x071152`, `0x07132C` | item 344: fuel level, throttle motor supply and "all tests finished"; 34 codes are off in the tune |
| 151 | ✓ **Catalyst check, first part** — done 2026-12-30 (batch 25) | `0x0734E6`, `0x0737F4`, `0x073BF0`, `0x0742C4`, `0x073FC4`, `0x074054`, `0x07411E`, `0x074208`, `0x0744B2`, `0x0745FE` | item 345: once per warm cruise; it alone selects target table "Compensation B", which the tune therefore never uses |
| 152 | ✓ **Fast throttle and cam sensor checks** — done 2026-12-30 (batch 25) | `0x08F864`, `0x08FDEE`, `0x08FF28`, `0x0900D2`, `0x090334`, `0x090408`, `0x090484` | item 346: P060B in 24 ms, P0116 after a 6-hour stop, cam codes in 3 s of cranking |
| 153 | ✓ **Spring test codes and P1400 / P1420** — done 2026-12-30 (batch 25) | `0x0825E8`, `0x082702`, `0x08232E`, `0x08245C`, `0x084E80`, `0x084F86`, `0x085068`, `0x085164` | item 347: output chip code P0606, rear heater codes, and one valve line that must stay connected |
| 154 | ✓ **Intake flap codes and P0068** — done 2026-12-30 (batch 26) | `0x08DC2C`..`0x08E3B0`, `0x085D88`, `0x013534` | item 348: all 12 flap codes are on; plates may go, motors and sensors must stay plugged in |
| 155 | ✓ **Storing a code: when the lamp comes on** — done 2026-12-30 (batch 26) | `0x0A1CC0`, `0x0A240C`, `0x0A24DA`, `0x0A259E`, `0x09FAC8` | item 349: 87 codes light the lamp at once, 40 and the misfire codes need two failing drives |
| 156 | ✓ **How a code heals: lamp off and code gone** — done 2026-12-30 (batch 26) | `0x09FB7E`, `0x0A0566`..`0x0A115E`, `0x0A267C`, `0x0A2F42`, `0x0A3528`, `0x0A3846` | item 350: lamp off after 3 good drives, code gone after 40 warm-ups; mixture codes need conditions like the failure |
| 157 | ✓ **The snapshot kept with a code** — done 2026-12-30 (batch 26) | `0x0A4214`, `0x0A4576`, `0x0A47A8`, `0x0A4ADA`, `0x0A3EDC`, `0x0A3BEC`, `0x0A67E2` | item 351: one snapshot, taken when a code is stored; mixture and misfire codes replace an ordinary one |
| 158 | ✓ **Thermostat and warm-up codes P0128, P0125, P0111** — done 2026-12-30 (batch 26) | `0x08E4F4`..`0x08ED54`, `0x08FA3A`..`0x08FB58`, `0x08D39C`..`0x08D6F4` | item 352: P0128 comes when coolant stays 11 °C under the ECU estimate; cruising below about 75 °C sets it |
| 159 | ✓ **Cam timing codes P0011 / P0021 and P0016 / P0018** — already done (batch 26) | `0x090930`, `0x06E7D8` | items 140, 204, 206: P0011 / P0021 = 16.9° average error over 20 s above 1300 rpm; P0016 / P0018 = rest position 8.5° off for 20 s at idle; a duty limit drops the cam earlier without a code |
| 160 | ✓ **Speed sensor and kept electrical checks** — done 2026-12-30 (batch 26) | `0x09123C`..`0x091292`, `0x0905A6`, `0x0906EE` | item 353: P0500 needs a wheel speed of 300 km/h or more from the brake unit for 2.8 s; a speed stuck at 0 is not seen |
| 161 | ✓ **Tank leak codes that are still on: P1451, P2401, P2402, P2404** — done 2026-12-30 (batch 26) | `0x095216`, `0x091AA4`, `0x092F1A`, `0x094C52`, `0x094D44`, `0x095E6C`, `0x095FD0` | item 354: the parked leak test still runs; a missing or dead leak pump sets P2404 or P2401, a blocked hose P1451; a leaking tank gives no code in the tune |
| 162 | ✓ **Inspection readiness: what the scan tool shows after clearing codes** — done 2026-12-30 (batch 27) | `0x0A7118`..`0x0A8FAA` | item 355: in the tune catalyst, vapour and air pump show finished at once; O2 sensors needs steady warm cruise plus a 5 s overrun cut |
| 163 | ✓ **Catalyst test, second half, and what can start it** — done 2026-12-30 (batch 27) | `0x073164`..`0x07494E`, `0x06AF8C` | item 356: nothing can start it in the tune; load table B is never read |
| 164 | ✓ **Vapour flow test P0441 and tank pressure codes** — done 2026-12-30 (batch 27) | `0x08522C`..`0x085D14` | item 357: in the tune the test never runs, moves no valve and holds no learning |
| 165 | ✓ **Pressure and temperature sensor range codes** — done 2026-12-30 (batch 27) | `0x085F8C`..`0x08614E`, `0x08FC10`..`0x08FC8A`, `0x0065CC` | item 358: 36.48 psi absolute (about 22 psi boost) for 0.58 s sets P0108 and drops duty to 0; logs show only spikes up to 0.08 s |
| 166 | ✓ **The once-a-second block that reads all pending bits** — done 2026-12-30 (batch 27) | `0x087084`..`0x087BDE` | item 359: counts drives for the inspection in-use numbers, nothing for driving |
| 167 | ✓ **Secondary air pump tests, first part: triage** — done 2026-12-30 (batch 27) | `0x088520`..`0x089948`, `0x08B2CC`..`0x08B4CC` | item 360: the test still shuts the air valves in turn 3.5 to 6.5 s after a cold start (12.5 s if its measurements fail; item 367); phase length unchanged |
| 168 | ✓ **Front sensor kept results and heater checks** — done 2026-12-30 (batch 27) | `0x080ACC`..`0x082298` | item 361: it is the REAR sensor: P0141 (off in the tune) and kept results; no effect on fuel |
| 169 | ✓ **Misfire counting, the parts read only by emulation** — done 2026-12-30 (batch 27) | `0x075C4A`, `0x0792A2`, `0x07A708`, `0x074A82`..`0x0752D4` | item 362: no hidden condition; flag bits run in firing order 1, 3, 2, 4, the live counts in cylinder order |
| 170 | ✓ **Conditions of the two learned-mixture codes, 256 ms block** — done 2026-12-30 (batch 28) | `0x08C3F4`..`0x08CBDA` | item 363: P2096 / P2097 at -0.024 / +0.028 lambda of trim centre; both off in the tune |
| 171 | ✓ **Valve output drivers: wastegate, cam and other pulsed outputs** — done 2026-12-30 (batch 28) | `0x0054E4`..`0x006A48`, `0x00EB42`..`0x00EFA4` | item 364: wastegate duty is exact to 0.01 % at 25 Hz; under 1.27 % off, above 98.75 % on |
| 172 | ✓ **Crank timer hardware layer** — done 2026-12-30 (batch 28) | `0x00AD98`..`0x00B99A` | item 365: chip register set-up and guard, no rpm limit; a timer 56 us out of step restarts the ECU |
| 173 | ✓ **Cell writers not found so far** — already done in items 252 and 308 (found 2026-12-30, batch 28) | `[5C28]`, `[5C4B]`, `[6A29]` bit 5, `[3194]` | `[5C28]` front heater duty; `[5C4B]` full front heat; bit 5 of `[6A29]` slow vapour opening in open loop; `[3194]` is the vapour flow sum the parked tank leak test needs (`0x09155E`) |
| 174 | ✓ **Second P0441 path: the measuring part** — already done in item 357 (found 2026-12-30, batch 28) | `0x0853B6`..`0x085D14` | item 357: in the tune it never moves a valve nor holds A/F learning |
| 175 | ✓ **Tank pressure sensor, crank sensor and kept values in `0x096`** — done 2026-12-30 (batch 28) | `0x09619C`..`0x0973B0` | item 366: P0452 / P0453 at 0.973 / 4.095 V, off in the tune; the kept block belongs to P2610 |
| 176 | ✓ **Secondary air pump tests, second part** — done 2026-12-30 (batch 28) | `0x089830`..`0x08C0F8` | item 367: codes only, all off in the tune; valves shut 3.5 to 6.5 s, not 12.5 s (item 360 corrected) |
| 177 | ✓ **What a scan tool is told about codes** — done 2026-12-30 (batch 28) | `0x09B778`, `0x098E68`..`0x099590`, `0x09E218`..`0x09F952` | item 368: 03 stored, 07 pending, switched-off codes never; a restart without key-off loses that drive's codes |
| 178 | ✓ **Undefined tables read by the fuel, ignition and knock code** — done 2026-12-30 (batch 29) | `docs/undefined-tables.md` | item 369: 343 tables, 202 flat, 141 with measured input and target; only one is dead |
| 179 | ✓ **Undefined tables read by the sensor, boost, throttle, idle and cam code** — done 2026-12-30 (batch 29) | `docs/undefined-tables.md` | item 370: 292 tables, 105 flat, 187 listed, 4 switched off; the undefined wastegate table `0x0AA89C` does nothing |
| 180 | ✓ **What a code snapshot holds** — done 2026-12-30 (batch 29) | `0x0A67E2`, `0x09B99C`, `0x09BD88` | item 371: 37 values from the logger's own cells; measured front lambda is not frozen; pressure stops at 36.98 psi absolute |
| 181 | ✓ **Background jobs: how often the ECU checks its own ROM and chip** — done 2026-12-30 (batch 29) | `0x00E1B0`, `0x0101BA`, `0x0109B8`, `0xFFFF2060` | item 372: no ROM sum restarts the engine; a kept fault log at `0xFFFF2060` shows any internal fault since the battery was connected |
| 182 | ✓ **A failed test report, step by step, first half** — done 2026-12-30 (batch 29) | `0x0A1CC0`, `0x0A08AE`, `0x0A0ABA`, `0x0A0BEE`, `0x0A12EE`, `0x09F0BC` | item 373: three marks per failure; the trip count works for ordinary codes only; a code switched off is wiped in 1 s but its lamp stays for three good drives |
| 183 | ✓ **A passed test report and the similar-conditions memory** — done 2026-12-30 (batch 29) | `0x0A5180`, `0x0A5AF0`, `0x0A5D40`, `0x0A4FE4`, `0x0A50A0`, `0x09DE16` | item 374: one passed drive wipes an ordinary pending code; with the test connector plugged in only this run is shown, and four codes show without a fault |
| 184 | ✓ **Live data for a scan tool (service 01 and 02)** — done 2026-12-30 (batch 29) | `0x0989A4`, `0x098BC4`, `0x09852A`, `0x098728`, `0x098A32`, `0x098C54`, `0x0987B6` | item 375: 42 values, six per request, renewed every 64 ms; no knock, boost target, wastegate or cam values |
| 185 | ✓ **Converter readings: how a voltage becomes a value** — done 2026-12-30 (batch 29) | `0x00432A`..`0x004DAC` | item 376: sensor words are 1, 4 or 16 ms old; MAF and manifold pressure are the middle of the highest and lowest 1 ms reading of each half turn; delay 16 ms at 1000 rpm, 3.5 ms at 6000 |
| 186 | ✓ **Power-up: how the ECU decides whether its ROM is fit to run** — done 2026-12-30 (batch 30) | `0x00065C`, `0x0007E0`, `0x0012C0`, `0x001EC8` | item 377: with the first 4 KB intact the ECU still listens on CAN at power-up after a broken flash (emulation only); it looks for blank words, makes no sum |
| 187 | ✓ **The boot block's own mode** — done 2026-12-30 (batch 30) | `0x000924`, `0x000A34`, `0x000A7A`, `0x000B1C`, `0x0000B4`, `0x0000C2` | item 378: loads a program into RAM over CAN and starts it; cannot erase or write the ROM, the flash tool brings that code |
| 188 | ✓ **The writing program for a flash started from a running ECU** — done 2026-12-30 (batch 30) | `0x001296`, `0x00134E`, `0x001A72`, `0x001B3C`, `0x001C6E` | item 379: it writes only to RAM `0xFFFF3000`..`4FFF` and starts what was loaded; that wipes learned trims, IAM and stored codes; ROM writing is the tool's own code |
| 189 | ✓ **The services that lead into a flash** — done 2026-12-30 (batch 30) | `0x099B3C`, `0x09A190`, `0x09A200`, `0x09A254`, `0x09A2A8`, `0x09A2E4`, `0x09A004`, `0x09A106` | item 380: refused under 10 V, at 14.0 V or more, from 100 rpm, from 1 km/h; a strong charger can block it |
| 190 | ✓ **Calibration id and check number (service 09), and what follows a ROM change** — done 2026-12-30 (batch 30) | `0x0997D0`..`0x099984`, `0x0A9914`, `0x0A9A96`..`0x0A9CD0` | item 381: check number 20.19c = `E092 B4AC`, 20.19e = `A24E B4AC`, stock = `CBC7 C2B3`; a changed ROM is not noticed, but the flash loader damages kept memory and so resets all learned values |
| 191 | ✓ **Can a table edit trip a self-test?** — done 2026-12-30 (batch 30) | `0x07E31C`, `0x02A7CC` and the tuned tables they reach | item 382: no, for all 468 defined tables, as long as the checksum is fixed; only the last cell of the two throttle target maps has a limit (4.0 % plate) |
| 192 | ✓ **Test results for a scan tool, service 06** — done 2026-12-30 (batch 30) | `0x099130`, `0x0991C4`, `0x09922E`, `0x0992A4` | item 383: 57 results with limits; groups A2 to A5, test 0C = misfires of this drive per cylinder, readable with an ordinary OBD app |
| 193 | ✓ **The remaining services: 08, 28, A8, AA, B6, B7, B8** — done 2026-12-30 (batch 30) | `0x099630`..`0x09973E`, `0x0A9756`, `0x09A500`, `0x09A5A4`, `0x09A5E8`, `0x09A0E6` | item 384: service 08 test 01 starts the tank leak test with the key on; results in Mode 06 group 3C; the only part a scan tool can move this way |
| 194 | ✓ **The torque map read backwards** — done 2026-12-30 (batch 31) | `0x0BDD9C`, `0x0BD68C`, `0x04F6E8`, `0x0BC728` | item 385: harmless as tuned, but no zeros beyond the first pedal column; after a lift in gear the request needs 0.4 to 1.2 s to run down, none with the clutch pressed |
| 195 | ✓ **How much one log request may ask for** — done 2026-12-30 (batch 31) | patched `0x09A3AC`, RAM `0xFFFFB3F4`..`B460` | item 386: 84 single bytes, 44 two-byte or 22 four-byte items; the present 46 bytes are safe; 25 four-byte items can write into a chip register |
| 196 | ✓ **The message layer under the scan tool** — done 2026-12-30 (batch 31) | `0x09CC28`..`0x09DD78` | item 387: 24 ms per log row at the present 46 bytes, 40 ms at the maximum of 84; broken requests end by themselves after 75 to 150 ms |
| 197 | ✓ **The network driver and a lost bus** — done 2026-12-30 (batch 31) | `0x005EA4`..`0x006E68`, `0x00FD34`, `0x01106C`..`0x011750` | item 388: a network fault over 0.44 s fixes the used speed at 10 km/h until restart or "clear codes", even after the network is back |
| 198 | ✓ **Kept test results: what a stored or cleared code rolls back** — done 2026-12-30 (batch 31) | `0x0729DC`..`0x072DD4`, `0x0881B4`..`0x088238`, `0x088BD2`..`0x088F72` | item 389: a power cut with the key on puts codes and 20 tests back to the last key-off; "clear codes" wipes 43 tests; learned fuel, IAM and knock values are in neither |
| 199 | ✓ **Two unread code tests** — done 2026-12-30 (batch 31) | `0x08D324`..`0x08D8B8`, `0x08E3E4`, `0x08E4B6`, `0x08E56C`, `0x08E5D0`, `0x08EDAA`..`0x08EF62` | item 390: no code tests at all, only drive counters for P0111 and P0128, both codes on in the tune |
| 200 | ✓ **Small open points of items 305, 307 and 314** — done 2026-12-30 (batch 31) | `0x0BF604`, `0x0BF66E`, `0x072F5E`, `0x0272E2`, `0x0276FC`, `0x01A090`..`0x01A18E` | item 391: `[5DFD]` is a factory test frame that cannot occur in the car, `[97F5]` one output status; the other four were already answered in items 292 and 308 |
| 201 | ✓ **Unread start-up and slow-task pieces below `0x020000`** — done 2026-12-30 (batch 31) | `0x016BAE`..`0x016EF8`, `0x017722`, `0x018302`..`0x018C5E`, `0x01FCF0`, `0x013422`, `0x0127DA`..`0x0128F8` | item 392: one network request, `[5FB7]`, ends the overrun fuel cut and the slow torque run-down; the rest has no engine effect |
| 202 | ✓ **Throttle system fault bytes `[972C]`..`[9741]` and the byte `[AD44]`** — done 2026-12-30 (batch 32) | `0x09DEAC`, `0x058524`, `0x029B40`, `0x01BBF0`, `0x01C13E` | item 393: `[AD44]` is the check-engine lamp, and cruise control is refused while it is on; the other bytes were answered in item 228 |
| 203 | ✓ **Tests that move the vapour valve or the idle air by themselves** — done 2026-12-30 (batch 32) | `0x050A5A`, `0x050720`, `0x0268AE`, `0x054640`, `0x052644`, `0x0703E4` | item 394: a MAP or speed sensor code switches the idle speed feedback off; the two tests were answered in items 354 and 357 |
| 204 | ✓ **Four small counts and results without a known user** — done 2026-12-30 (batch 32) | `[3164]`, `[24A8]`, `[8604]`, `[AF71]`, `0x02FE7E`, `0x0BCB2A`, `0x0BCD46`, `0x0BCBBA` | item 395: the air pump tests still store results that an OBD app can read in group 71, with the codes off; the rest has no engine use |
| 205 | ✓ **Key-on checks and start values of the code tests, `0x070000` to `0x07FFFF`** — done 2026-12-30 (batch 32) | `0x070558`..`0x07FCCA` | item 396: they only say good or damaged; ten throttle and checksum faults are forgotten at start-up only after a finished key-off |
| 206 | ✓ **Key-on checks and start values of the code tests, `0x080000` to `0x09FFFF`** — done 2026-12-30 (batch 32) | `0x082820`..`0x09845C` | item 396, together with row 205 |
| 207 | ✓ **Code memory: lists, defaults and the last leftovers above `0x09D000`** — done 2026-12-30 (batch 32) | `0x09E754`, `0x09E96C`, `0x0A6464`..`0x0A66B6`, `0x0BDAE8`, `0x0BF6E4` | item 397: "clear codes" leaves only the code mode and the last key-off snapshot; `0x0BF6E4` is an unused development tool |
| 208 | ✓ **Operating system: task switch, event queue and the four dispatch loops** — done 2026-12-30 (batch 32) | `0x002FA8`..`0x003EB4`, `0x00DD52`..`0x00DE92`, `0x00F69A`..`0x00F97C`, `0x00FE5C`..`0x00FFBE` | item 398: one late pass waits, the next is lost and counted at `0xFFFF5BAE` + task; stuck for 101 ms = stop |
| 209 | ✓ **Exceptions, watchdog and the last chip pieces below `0x010000`** — done 2026-12-30 (batch 32) | `0x000BAC`..`0x000F4C`, `0x00E774`..`0x00E8D8`, `0x00FACA`, `0x00F390`..`0x00F460` | item 399: a program error stops the ECU and leaves its code address in the fault log at `0xFFFF2060`; readable after a new patch |
| 210 | ✓ **Standard logger ids: what each of the 848 entries of the SSM table reads** — done 2026-12-30 (batch 33) | table `0x06423C`, getters `0x05D1CA`..`0x05E76A` | item 400: list in `docs/ssm-ids.md`; one-byte ids exist for battery, fuel pump duty, throttle motor duty, cam valve duty, clutch and misfires |
| 211 | ✓ **Message senders and the full queue** — done 2026-12-30 (batch 33) | `0x00DCE4`, tables `0x011B98` and `0x011BD4`, `0x00FDB4` and its callers | item 401: 26 messages, 14 queued; a full queue refuses silently; the key-off power hold ends after 600 s at most |
| 212 | ✓ **Small open cells in the fuel, idle and knock code** — done 2026-12-30 (batch 33) | `[72A3]`, `[727C]`, `[7284]`, `[72A1]`, `[7453]`, `[6574]`, `[8E49]`, `[8E68]`, `[822E]`..`[8230]`, `[3194]` | item 402: none changes fuel or timing on a warm engine; start kind, air pump, leak test and an unused bench switch |
| 213 | ✓ **Network driver leftovers `0x010D58` to `0x0118AC`** — done 2026-12-30 (batch 33) | `0x010D58`, `0x010DF4`, `0x010E12`, `0x010F4C`, `0x0118AC`, `0x011E4C`, `0x011EFA` | item 403: not a network driver but the millisecond clock; no two slow lists share a pass; watchdog pulse; unused timers |
| 214 | ✓ **Unread slow-task and start-up pieces `0x014454` to `0x018672`** — done 2026-12-30 (batch 33) | `0x014454`, `0x016240`, `0x01672C`, `0x018630`, `0x018672` | item 404: self-test feed, one network restart after key-off, cruise inputs, kept-memory helpers; nothing for fuel or timing |
| 215 | ✓ **Boot stage leftovers `0x001040` to `0x001E62`** — done 2026-12-30 (batch 33) | `0x001040`..`0x00193A`; `0x001D7C`..`0x001E62` left out on purpose | item 405: network driver of the flash loader, no extra check; same bit rate as the running ECU; ids 0xFFFFE/0x21 and 0x7E0/0x7E8 |
| 216 | ✓ **Addresses with two names, and the shifted vector names** — done 2026-12-30 (batch 33) | 85 addresses with two or three names; boot vectors `0x000000`..`0x00002C` | item 406: one name each; "TipIn" records are the cranking tables, AFL limit names were swapped, `[80F8]` is a 0/1 byte; open-holes item 8 closed |
| 217 | ✓ **Last pieces without an answer in the sensor and misfire code** — done 2026-12-30 (batch 33) | `0x077B8E`, `0x0990B6`, `0x00C7D6`, `0x00C966`, `0x046B54`, `0x037450`, `0x004826`, `0x004B92` | item 407: a misfire factor that is always 1.0, the end of "clear codes", the wake-up alarm, the anti-theft spark stop (item 241); none reaches fuel, timing or throttle otherwise |
| 218 | ✓ **RAM names never checked: closed loop** — done 2026-12-30 (batch 34) | `0xFFFF7448`..`0xFFFF7460`, `0xFFFF747C`..`0xFFFF78B0`; code `0x031000`..`0x034FFF` | item 408: 51 names replaced; no separate P or I cell exists, log `[76D4]` and `[77C8]`; `[7829]` is set by `0x033460` |
| 219 | ✓ **RAM names never checked: open loop enrichment and the filters beside it** — done 2026-12-30 (batch 34) | `0xFFFF794C`..`0xFFFF7ADE`; code `0x035000`..`0x037FFF` | item 409: `0x036848` is an exhaust temperature estimate, f32 `0xFFFF79A4`, without effect in the tune; the "AFL" cells `[7AB4]`.. are an injector factor fixed at 1.0 |
| 220 | ✓ **RAM names never checked: after a fuel cut, and the cut itself** — done 2026-12-30 (batch 34) | `0xFFFF7B60`..`0xFFFF7D5C`; code `0x038000`..`0x03CFFF` | item 410: `0x039F42` = extra fuel while the cold-start air pump runs (`[7BE4]`, up to +0.21); `0x03952C` = at most +0.03 for a target richer than 1.0; 33 guessed names replaced |
| 221 | ✓ **RAM names never checked: timing and knock** — done 2026-12-30 (batch 34) | `0xFFFF7E8C`..`0xFFFF82B8`; code `0x03D000`..`0x047FFF` | item 411: log `[8138]` `[8154]` `[81AC]` `[81BA]` for real knock; the fourth firing slot runs up to 1.05° more timing than logged; "warm-up correction" cells are final timing |
| 222 | ✓ **RAM names never checked: idle speed and idle air** — done 2026-12-30 (batch 34) | `0xFFFF8680`..`0xFFFF8D04`; code `0x04F400`..`0x056FFF` | item 412: the eleven "boost" cells `[8B50]`..`[8BD0]` are extra idle air when rpm drops while pulling away, no boost; 28 guessed names replaced |
| 223 | ✓ **RAM names never checked: cams, and the cam valve control step** — done 2026-12-30 (batch 34) | `0xFFFF90C5`..`0xFFFF9318`; `0x062310`, `0x062F08`, `0x0633F8`, `0x063550` | item 413: duty = learned hold duty (starts at 40 % at every start-up) + error part (at most +4.7 / about -10.5 %); the "vvt_error_feedback" cells are coolant factors of 1.0 |
| 224 | ✓ **RAM names never checked: start and injection** — done 2026-12-30 (batch 34) | `0xFFFF71E0`..`0xFFFF7400`; code `0x02C000`..`0x030FFF` | item 414: the small-pulse factor (gate `0x0CC400`, axis `0x0CD058`) and the shortest pulse `0x0CBE08` were missing from the injector swap list; left alone, light-load fuel gets 6 to 20 % too much with 1000 cc/min |
| 225 | ✓ **RAM names never checked: "scheduler" and "sched" cells** — done 2026-12-30 (batch 34) | `0xFFFF8DA0`..`0xFFFF90E0`; code `0x057000`..`0x060FFF` without the access lock | item 415: fans, cold-start air pump, wake-up timer, old serial line, starter; `[8F08]` "cl readiness" is extra fuel asked by a scan tool in test mode only |
| 226 | ✓ **Injector swap: a full sweep** — done 2026-12-30 (batch 35) | readers of `[7290]`..`[7350]`, `[7D94]`, `[734C]`; `docs/injector-rescale.md` | item 416: the list is complete; six entries have no definition (one new: `0x0C7360`, rear sensor test only) and are now in the rescale tool and both worksheets |
| 227 | ✓ **Defined tables whose edit does nothing in the current tune** — done 2026-12-30 (batch 35) | all addressed tables; `docs/tables-without-effect.md` | item 417: 42 tables, each with its switch; new are the twelve "CL Delay" and "CL to OL Transition" entries (the delay is 0) and Idle Speed Target B |
| 228 | ✓ **Pressure sensor: every number and every limit** — done 2026-12-30 (batch 35) | `0x00A59C`, `0x00A5DE`, `0x03BD38`; `0x0D8AD8`, `0x0D8A88`, `0x0D2560` | item 418: in the tune P0108 (22.1 psi, 0.58 s) always comes before the boost-limit fuel cut (25.6 psi, 2 s) and switches it off, so the cut never acts; 20.19 to 20.19d also ask for boost above the P0108 limit |
| 229 | ✓ **RAM names never checked: raw sensor values** — done 2026-12-30 (batch 35) | `0xFFFF4040`..`0xFFFF44C4`, `0x011A7C` | item 419: nine cells and one ROM table had the wrong name, now fixed; `[40B4]` = airflow every 1 ms, before averaging, may be logged |
| 230 | ✓ **RAM names never checked: network and input cells** — done 2026-12-30 (batch 35) | `0xFFFF5BD8`..`0xFFFF5FFC`, `0xFFFF20AC` | item 420: 36 cells named; `[20AC]` is a 60 s factory A/C run timer, `[5BE2]` the compressor output, `[5F97]`..`[5F99]` network bits that block cruise |
| 231 | ✓ **RAM names never checked: sensor area** — done 2026-12-30 (batch 35) | `0xFFFF6130`..`0xFFFF6BDC` | item 421: 54 cells named; `[69FC]` / `[69F0]` are the fuel tank vapour valve, `[65F1]` a crank step number, `[61F4]` an option byte that is 0; the main sensor cells were right |
| 232 | ✓ **RAM names never checked: checks and codes** — done 2026-12-30 (batch 35) | `0xFFFF933C`..`0xFFFFB71C` | item 422: 106 cells named; `[B71C]` = 1 blocks codes (old name said the opposite), the "egr" cells are coil and injector cut tests, the "mps" cells cam and throttle checks |
| 233 | ✓ **RAM names never checked: kept memory** — done 2026-12-30 (batch 35) | `0xFFFF2064`..`0xFFFF3D1C` | item 423: 50 cells named; learned fuel, IAM and the knock grid are kept and only "clear codes" or lost memory resets them; "injector" and "knock" names there were wrong |
| 234 | ✓ **Constants no definition names: fuel** — done 2026-12-30 (batch 36) | `0x02E000`..`0x035FFF` | item 424: list of 297 in `docs/constants/fuel.md`, none changed by the tune; open loop enrichment is limited to about 9.7 AFR, learned fuel is updated only at 75 to 95 °C and 1.6 to 80 g/s |
| 235 | ✓ **Constants no definition names: open loop, idle fuel, cuts** — done 2026-12-30 (batch 36) | `0x036000`..`0x03FFFF` | item 425: list of 378 in `docs/constants/open-loop-and-cuts.md`, none changed by the tune; 0.15 extra fuel after an overrun cut, boost cut releases 168 mmHg under its limit |
| 236 | ✓ **Constants no definition names: timing and knock** — done 2026-12-30 (batch 36) | `0x040000`..`0x046FFF` | item 426: list of 289 in `docs/constants/timing-and-knock.md`; the tune changed one (`0x0D29C4`); the leftover stock steps beside "Fine Correction" go into a table of zeros and do nothing |
| 237 | ✓ **Constants no definition names: throttle, idle speed and torque** — done 2026-12-30 (batch 36) | `0x050000`..`0x057FFF` | item 427: list of 423 in `docs/constants/throttle-idle-torque.md`, none changed by the tune; the 100 rpm idle offsets are for automatics only, idle air is learned from 70 °C within 35 rpm of the target |
| 238 | ✓ **Constants no definition names: boost, cams, fuel pump, fans** — done 2026-12-30 (batch 36) | `0x047000`..`0x04FFFF`, `0x058000`..`0x065FFF` | item 428: list of 350 in `docs/constants/boost-cams-pump.md`, none changed by the tune; cams work from 0 to 115 °C coolant; the direct cam correction is 0 within 5° of error |
| 239 | ✓ **Constants no definition names: sensors and network** — done 2026-12-30 (batch 36) | `0x011000`..`0x02DFFF` | item 429: list of 810 in `docs/constants/sensors-and-network.md`, none changed by the tune; air conditioning blocked from 112 °C and 5800 rpm; load from pressure = 0.001751 x mmHg - 0.0834 |
| 240 | ✓ **Calibration names given by this project, not by the definition file** — done 2026-12-30 (batch 36) | 176 own names in `0x0C0000`..`0x0DFFFF` | item 430: 135 compared with the code, 109 wrong or too vague, all renamed; 264 labels that quote a definition stand on the right address |
| 241 | ✓ **Code names never checked** — done 2026-12-30 (batch 36) | 406 names below `0x0A9000` | item 431: 242 right by rule (all 151 fault code switches among them), 139 replaced: wrong, inside a function, or naming what lies elsewhere |
| 242 | ✓ **Single numbers in the definition file: do the names fit the code** — done 2026-12-30 (batch 37) | 55 "Map Switching" and "Timing Blend" numbers and 18 others | item 432: none of the 55 switches maps, nearly all names wrong, 21 have some effect on this car; idle, boost and rev limit names fit. `docs/definition-names-checked.md` |
| 243 | ✓ **Fuel tables in the definition file: do names and axes fit the code** — done 2026-12-30 (batch 37) | 113 tables, `0x030C38` | item 433: axes right in all but "Tau Input A Rising Load Activation", which is three coolant tables without a load axis; row 2 is normal driving, row 1 never used. `docs/definition-names-checked.md` |
| 244 | ✓ **Timing and knock tables in the definition file: the same check** — done 2026-12-30 (batch 37) | 58 tables, `0x040314`, `0x0403C4` | item 434: all names and axes fit; "Idle A/B" = tumble valves shut/open, "Compensation (ECT) A/B" = throttle closed/open |
| 245 | ✓ **Throttle, idle, boost, cam and sensor tables in the definition file: the same check** — done 2026-12-30 (batch 37) | 71 tables, `0x03B6B2`, `0x014EF0` | item 435: names and axes fit apart from the two "Duty Correction" tables; after a rev cut fuel also waits for boost under 9.67 psi (`0x0CC518`) |
| 246 | ✓ **Every table changed by the tune: does the change reach the engine** — done 2026-12-30 (batch 37) | 123 tables; `docs/tune-edits.md` | item 436: 98 edits work, 25 do nothing; in 4th gear and up the 350 torque limit keeps the last boost column out of use (20.0 against 22.0 psi in 20.19c) |
| 247 | ✓ **Cells that are read but have no known writer** — done 2026-12-30 (batch 37) | whole RAM; `scripts/trace/ram_writers.py` | item 437: nine of the eleven cells have a writer; six hidden factory switches (`[5D00]`, `[5D03]`, `[6A27]`, `[72A3]`, `[844C]`, `[79C6]`) are never set |
| 248 | ✓ **Older notes that still use names since proved wrong** — done 2026-12-30 (batch 37) | 55 notes in `disassembly/analysis/`, `docs/*.md` | item 438: 46 notes used 614 replaced names; each now lists them at the top, and 333 were replaced in `docs/` |
| 249 | ✓ **Cells of the fuel and timing code without a name** — done 2026-12-30 (batch 37) | RAM used in `0x02E000`..`0x046FFF` | item 439: 415 of 502 cells named from what the code stores in them; the rest are work bytes or left out on purpose |
| 250 | ✓ **Functions that are traced but carry no name** — done 2026-12-30 (batch 38) | about 400 census entries without a label | item 440: 331 named; the rest are anti-theft code, older names, or data taken for code |
| 251 | ✓ **Which cylinder is the fourth firing slot** — done 2026-12-30 (batch 38) | slot tables of coil and injector, misfire codes P0301 to P0304, `0x0AE62C` | item 441: cylinder 4; slots 0 to 3 are cylinders 1 to 4, while the knock slot byte counts in firing order (1, 3, 2, 4) |
| 252 | ✓ **Notes in `docs/` against the settled findings** — done 2026-12-30 (batch 38) | eight notes in `docs/` | item 442: 39 statements no longer true, listed in each note; the 5th gear timing of 20.17 never acted, and only one of the three open loop maps is read |
| 253 | ✓ **What only a car log can settle, in one list** — done 2026-12-30 (batch 38) | items 106 to 442 | item 443: `docs/car-log-list.md`, six drives and eight parked reads, with paste-ready channels in `logs/logcfg_car_groups.txt` |
| 254 | ✓ **Cells of the sensor and message code without a name** — done 2026-12-30 (batch 38) | RAM used in `0x010000`..`0x02DFFF` | item 444: 1231 cells named by one rule, writer and kind of value; no physical meaning claimed |
| 255 | ✓ **Cells of the throttle, idle, boost and cam code without a name** — done 2026-12-30 (batch 38) | RAM used in `0x047000`..`0x06FFFF` and `0x0BB000`..`0x0BDFFF` | item 445: 1340 cells named by one rule, writer and kind of value; no physical meaning claimed |
| 256 | ✓ **Cells of the self-tests and trouble codes without a name, first half** — done 2026-12-30 (batch 38) | RAM used in `0x070000`..`0x083FFF` | item 446: 669 cells named by one rule, writer and kind of value; no physical meaning claimed |
| 257 | ✓ **Cells of the self-tests and trouble codes without a name, second half, and of the driver code** — done 2026-12-30 (batch 38) | RAM used in `0x084000`..`0x0A9FFF` and `0x000000`..`0x00FFFF` | item 447: 1292 cells named by one rule, writer and kind of value; no physical meaning claimed |
| 258 | ✓ **Cells that no store with a known address writes** — done 2026-12-30 (batch 39) | about 280 cells | item 448: 275 named: kept values, table elements, received message bytes; every cell outside the lock code has a name |
| 259 | ✓ **Small questions left open by finished items, first set** — done 2026-12-30 (batch 39) | `[6AD5]`, `[7E76]`, `[5DE1]`, `[5F95]`, `[97F5]`, `[5C4B]`, `[6167]`, `[6168]` | item 449: all answered by later items; the earlier items now say so |
| 260 | ✓ **Small questions left open by finished items, second set** — done 2026-12-30 (batch 39) | bit 5 of `[6A29]`, the kept bit in `[399E]`, `0x016776`, `[24E8]`..`[24F0]`, `0x02D17E`, the 79 calls of the MAF check | item 449: answered in place; `0x016776` runs only for "clear codes", `[67EE]` counts seconds since the start |
| 261 | ✓ **Editor limits that would clamp a real value** — done 2026-12-30 (batch 39) | 524 tables and axes in 20 ROMs | item 450: 42 too narrow, listed with proposed limits in `docs/editor-limits.md`; no cell was clamped so far |
| 262 | ✓ **Axis names against the cells that feed them** — done 2026-12-30 (batch 39) | 211 axes of 147 tables | item 451: name, unit and range fit everywhere except the known "Engine Load" axis of `0x0CD6E6` |
| 263 | ✓ **All emulation checks once more on the final state** — done 2026-12-30 (batch 39) | 316 scripts `scripts/trace/emu_*.py` | item 460: 297 pass, 7 repaired (none was a wrong finding), 12 known and left alone |
| 264 | ✓ **One page with the findings that matter for the tune** — done 2026-12-30 (batch 39) | items 106 to 451 | item 452: `docs/findings-for-the-tune.md`, 46 items cited |
| 265 | ✓ **`CLAUDE.md` against the settled findings** — done 2026-12-30 (batch 39) | `CLAUDE.md` | item 453: about 25 places corrected, among them the boost-limit cut that cannot come and the coverage numbers |
| 266 | ✓ **P0108 against the boost-limit fuel cut, second proof from the sensor count to the injectors** — done 2026-12-30 (batch 40) | `0x03BD38`, `0x0D2560`, `[9707]`, `[7CE8]`, `[7D80]` | item 459: same order in the whole program: P0108 at 0.58 s, no cut in the tune; in stock P0108 ends the cut after 32 ms |
| 267 | ✓ **The 350 torque limit in 4th gear and up, second proof from pedal to duty** — done 2026-12-30 (batch 40) | `0x0F9788`, `[8558]`, `[5CA8]`, `[5C98]` | item 458: whole program gives 22.3 psi in 3rd, 20.3 in 4th to 6th; with the limit at 500 they are equal |
| 268 | ✓ **Everything that touches the launch limiter** — done 2026-12-30 (batch 40) | `0x0F1000`, `0x03B668`, `0x03B8E6` | item 454: works under 5 mph with the clutch in or out; above 9.67 psi the cut holds until boost falls; 70 s limit; no launch control with a lost speed signal |
| 269 | ✓ **The last long unread function and the two partly read ones** — done 2026-12-30 (batch 40) | `0x005C84`, `0x0038F4`, `0x003B2A` | item 455: network chip set-up with a slot test that is switched off; two kernel helpers |
| 270 | ✓ **The small functions that no trace lists** — done 2026-12-30 (batch 40) | 685 functions of up to 12 instructions | item 455: getters, setters, interrupt entries, pass-ons and empty stubs; all names agree with what they do |
| 271 | ✓ **`tune-state.md` and `boost-control.md` line by line** — done 2026-12-30 (batch 40) | the ROM statements in both pages | item 456: boost page corrected in four places; the knock switch-off counts cells, it is no delay; tune-state left alone |
| 272 | ✓ **`cruise-tables.md`, `injector-rescale.md` and `open-issues.md` line by line** — done 2026-12-30 (batch 40) | the ROM statements in the three pages | item 456: cruise waits are 2.0 and 3.0 s; one answered question closed; injector page is up to date |
| 273 | ✓ **How long the slow things take** — done 2026-12-30 (batch 40) | `0x00E1B0`, `0x02C7C0`, `0x03E8DC`, start-up list | item 457: full save 1.3 to 2.5 s; background round about 1 ms; one crank count = half a turn; load at least 44 % at 7000 rpm |
| 274 | ✓ **Boost runs from the car's own log replayed through the whole program** — done 2026-12-30 (batch 41) | `scripts/trace/log_replay.py`, `docs/replay-a-log.md` | item 461: commands match the log: boost target within 0.1 psi, duty 0.2 %, timing 0.25 degrees, injector time 0.1 ms (middle values); an edited ROM can now be tried on an old log |
| 275 | ✓ **Lift-off, fuel cut and back on the pedal, replayed from the log** — done 2026-12-30 (batch 41) | `scripts/trace/log_replay.py`; `[7C9D]`, `[7EC8]`, `[8028]`, `[65BF]` | item 462: 56 of 57 fuel cuts match; the 7 to 20 degrees missing at gear changes are the clutch-lift pull, not knock |
| 276 | ✓ **Injector time, from logged airflow to microseconds** — done 2026-12-30 (batch 41) | `0x0301E4`, `[7D84]`; four logs | item 463: IPW = 14.7/FFB x (1+AFC+AFL) x load x 4.916 + 0.81 ms, in the ROM and in the logs |
| 277 | ✓ **A cold start in the whole program** — done 2026-12-30 (batch 41) | start-up list, cranking, first 60 s; `[7FBC]`, `[69E6]`, `[6354]`, `[63D4]`, `0x0AAF5C` | item 464: program and log agree from the first turn of the starter; the 20-degree cold-start retard is real and ends by grams of air |
| 278 | ✓ **Which limit acts at full pedal, by rpm and gear** — done 2026-12-30 (batch 41) | `[8558]`, `[5CA8]`, `[5C98]`; 2000 to 6800 rpm, gears 2 to 5 | item 465: one page, `docs/full-pedal-limits.md` |
| 279 | ✓ **The launch limiter in the whole program** — done 2026-12-30 (batch 41) | `0x03B668`, `0x0F1000`, `[7CB8]`, `[7D80]`, `0x0CC518` | item 466: as item 454 found; only fuel is cut, timing and duty stay as at full pedal |
| 280 | ✓ **One sensor fails at a time, in the whole program** — done 2026-12-30 (batch 41) | `[4024]`..`[4062]`, `[8CE0]`, `[973A]`, `[5C98]` | item 467: table in `docs/sensor-failures.md`; knock sensor fault = 10 degrees less timing, not 5 |
| 281 | ✓ **Tumble valve codes and boost** — done 2026-12-30 (batch 41) | `[9715]`..`[9719]`, `[647C]`, `0x028210` | item 468: P2006, P2007, P2008, P2009, P2011 and P2012 give duty 0 while a valve reads shut; P2004, P2005 and the sensor codes do not |
| 282 | ✓ **A loose plug: one sensor drops out for a moment** — done 2026-12-30 (batch 42) | converter counts `[4024]`..`[4062]`, `[73B0]`, `[7D84]` | item 469: under 0.5 s no code; MAP stops then doubles the fuel, MAF gives lean and more timing; no such drop-out in any log |
| 283 | ✓ **A sensor that reads a little wrong** — done 2026-12-30 (batch 42) | MAP, MAF, intake air, coolant, battery, `[6898]` | item 470: MAF volts 5 % off = 17 % fuel; MAP off = boost off, fuel the same; temperatures move only timing, by 1 degree or less |
| 284 | ✓ **How much processor time is left at high rpm** — done 2026-12-30 (batch 42) | task lists, `0x003F84` | item 471: 38 to 49 % full at 7500 rpm; 100 more instructions cost 0.4 % at most |
| 285 | ✓ **RAM that nothing reads or writes** — done 2026-12-30 (batch 42) | `0xFFFFB720`..`0xFFFFBEFF`, `docs/allocation.json` | item 472: 2,016 bytes free by two proofs; one read on the car still to do |
| 286 | ✓ **Knock heard in the whole program** — done 2026-12-30 (batch 42) | `[81BA]`, `[81F0]`, `[828C]`, `[3234]`, `[7BE2]`, `0x0448F4` | item 473: answers within half a turn, returns by time (560 / 720 ms); in a pull below 4400 rpm knock is not learned; nothing new above 6100 rpm |
| 287 | ✓ **Fuel learning with a wrong MAF curve** — done 2026-12-30 (batch 42) | `[76D4]`, `[7878]`, `[316C]`.., `[653C]`, `[9709]` | item 474: AFC + AFL is right after seconds; AFL needs 20 to 32 s per airflow range and leaves up to 1 % in AFC |
| 288 | ✓ **Idle in the whole program** — done 2026-12-30 (batch 42) | `[895C]`, `[8798]`, `[7E90]`, `[7F74]`, `[5BE3]` | item 475: timing holds the first second, the plate the rest; settles at the logs' idle point; the tune only moves the target |
| 289 | ✓ **Cam timing in the whole program** — done 2026-12-30 (batch 42) | `[9244]`, `[9164]`, `[91C4]`, `[9288]`, `[9128]` | item 476: the car's cam is on its map when steady (logs), 0.24 s behind when moving, sometimes 1 to 3 s late pulling away; timing and fuel do not notice |
| 290 | ✓ **The first minute after a start: fuel** — done 2026-12-30 (batch 43) | `[7A14]`, `[7354]`, `[7374]`, `[73A4]`, `0x0CC234`..`0x0CC258` | item 477: from 79 °C a hot restart gets +30 % for 10 s, gone at 40 s, same as stock and in the logs; judge fuel from 40 s after a warm start; corrects item 469 |
| 291 | ✓ **Boost control with a turbo that answers** — done 2026-12-30 (batch 43) | `[5C98]`, `[5CA4]`, `[5CB0]`, `0x0BB9EA`, `[9704]`, `[971C]` | item 478: target reached, 0 to 2 psi over, no wind-up; 20.19c in 3rd holds boost above the P0108 limit and loses it, 20.19e does not; a speed sensor or network code cuts the pedal to 20 % from 5800 rpm |
| 292 | ✓ **Rolling into full pedal: the moment between closed and open loop** — done 2026-12-30 (batch 43) | `[7452]`, `[798C]`, `[7310]`, `0x0CE5A4`, `0x0CBC62` | item 479: closed loop ends at load 0.9, enrichment climbs 0.3 per second, load-change fuel covers the gap; the wideband shows it 0.3 to 0.5 s later |
| 293 | ✓ **After a flash: when is everything learned again** — done 2026-12-30 (batch 43) | `[36D8]`, `[36E0]`, `[36E8]`, `[9130]`, `[3184]` | item 480: cams parked until one warm idle under 1100 rpm (seen in both first-start logs); fuel trim above 40 g/s still 0 after 54 km; `docs/after-a-flash.md` |
| 294 | ✓ **Hot intake air and heat soak** — done 2026-12-30 (batch 43) | `[6364]`, `[7E90]`, `[5CA8]`, `[5C98]` | item 481: 0.39 deg less timing per 10 F above 50 F, the same in the logs; nothing else moves; cold air under 50 F takes duty |
| 295 | ✓ **Boost, load and torque in thin air** — done 2026-12-30 (batch 43) | `[6898]`, `[5CA8]`, `[5CA4]`, `[5C98]` | item 482: the target is absolute, so at 1000 m 1.7 psi more boost at 4000 rpm and 2.7 psi less at 6000; no new code |
| 296 | ✓ **Side effects of a table edit** — done 2026-12-30 (batch 43) | 130 changed tables, seven states | item 483: only the MAF curve reaches fuel, load, timing and cams at once; the rest stay with their own output; `docs/edit-side-effects.md` |
| 297 | ✓ **The gear the ECU believes, with the changed gearbox** — done 2026-12-30 (batch 43) | `[6810]`, `[5FC0]`, `0x0C3474` | item 484: right in every one of a million logged samples; stock thresholds would read 3rd and 4th one too low; 7 % clutch slip in 3rd reads as 2nd |
| 298 | ✓ **Idle in the first minute after a warm start** — done 2026-12-30 (batch 44) | `[895C]`, `[7FBC]`, `[7E90]`, `[62DC]` | item 485: warm start is normal idle from the fifth second; after a cool start 1500 rpm, 0 deg and 12 % throttle is normal |
| 299 | ✓ **Full pedal with an engine that is not warm yet** — done 2026-12-30 (batch 44) | `0x0C0CB4`, `0x0D3216`, `0x0AE450`, `[8000]` | item 486: full duty from 20 C, up to 3.9 deg more timing below 50 C, same as warm from 60 C; logs confirm the timing |
| 300 | ✓ **An engine that gets too hot** — done 2026-12-30 (batch 44) | `0x0D3216`, `[7A20]`, `0x0ADA08`, `[8E0A]`, `[91C4]` | item 487: timing from 90 C, fuel from 101 C at any load (corrects 229), cams off at 115 C; boost never reduced, no code; the car never passed 99 C |
| 301 | ✓ **Low and high battery voltage** — done 2026-12-30 (batch 44) | `[4130]`, `[4280]`, `0x0D106C`, `0x0D91E0` | item 488: only injector dead time and coil time are corrected; no code from 7 to 16.5 V; O2 sensor used from 9 to 16 V only |
| 302 | ✓ **Fuel coming back after a coasting cut** — done 2026-12-30 (batch 44) | `[7BCC]`, `[7464]`, `0x0CC410`.. | item 489: rich, not lean: 15 % extra for 0.6 to 0.9 s until the front sensor reads rich; 1545 logged returns agree |
| 303 | ✓ **The first second after an upshift at full pedal** — done 2026-12-30 (batch 44) | `[5C98]`, `[5CB0]`, `[7E90]`, `[6810]` | item 490: boost back in about 1 s, overshoot 2 psi at most; 20.19c into 3rd reached 36.54 psi absolute on the car, P0108 limit 36.48 |
| 304 | ✓ **Cruise at the edge of open loop** — done 2026-12-30 (batch 44) | `[7448]`, `[798C]`, `0x0CC170`, `0x0CBC62` | item 491: 30 % of steady driving is open loop, up to 14 hops a minute at load 0.9; edge = map cell against `0x0CC170`, no hysteresis |
| 305 | ✓ **IAM falling from 1.0 to 0** — done 2026-12-30 (batch 44) | `[3234]`, `[3244]`, `0x01398E`, `0x0CC16C` | item 492: −0.53° per 0.1; richer map under 0.5; duty cut only while `[3244]` bit 0 is set, not while IAM is being learned |
| 306 | ✓ **Injectors open all the time** — done 2026-12-30 (batch 45) | `0x009F72`, `0x00A1A6`, `[7D94]`, `[4280]` | item 493: over 100 % the injector stays open, the excess is lost, no code and no cut; logs show no leaning up to 99 % |
| 307 | ✓ **The open loop edge moved out of the cruise range** — done 2026-12-30 (batch 45) | `0x0CFD30`, `[7448]`, `[798C]` | item 494: with 14.7 up to load 1.0 in a copy the hops are nearly gone, 2 to 4 % less fuel on the highway, timing and full pedal unchanged; not tried on the car |
| 308 | ✓ **Throttle stabs at part load** — done 2026-12-30 (batch 45) | `[73B4]`, `[7C3C]`, `[7C5C]`, `[6254]` | item 495: rich, not lean; load-change term +17 to +41 % and up to 5 unlogged tip-in pulses, 2.75 ms together |
| 309 | ✓ **A start in hard frost** — done 2026-12-30 (batch 45) | `0x0AD604`, `0x0AD880`, `[7452]`, `[895C]` | item 496: tune = stock from -20 to 20 °C; factory fuel is richest at 0 °C; closed loop not allowed at -17 °C and colder in the first 40 s |
| 310 | ✓ **Into the rev limiter at full pedal** — done 2026-12-30 (batch 45) | `0x0CC500`..`518`, `[7D80]`, `[8558]` | item 497: the pedal map closes the plate to 32 % and drops boost first; then short full cuts, 4 to 5 a second; two real hits in the logs |
| 311 | ✓ **An ageing front oxygen sensor** — done 2026-12-30 (batch 45) | `[653C]`, `[7904]`, `0x0357C8`, `[76D4]`, `[7878]` | item 498: the error goes 1:1 into closed-loop fuel because the rear trim is off in the tune; logs: 1 % from the wideband, no drift |
| 312 | ✓ **Full pedal in 1st and 2nd gear** — done 2026-12-30 (batch 45) | `[6810]`, `[8558]`, `[5CA8]`, `0x0C0C0C`, `0x0F9788` | item 499: the same as 3rd in every number; the 1st-gear boost table is 0; logs: 2nd reaches 22.3 psi, 1st about 11 |
| 313 | ✓ **Which learned knock cells the driving visits** — done 2026-12-30 (batch 45) | `0x0461D2`, `0x0D2F0C`, `0x0D2F28`, `0x3248` | item 500: one cell for all full pedal above 4600 rpm; 20.19e learned at 2800 to 3400 rpm, load under 1.7 |
| 314 | ✓ **What a logged stutter is** — done 2026-12-30 (batch 46) | `[8CE0]`, `[8558]`, `[7E90]`, `[7C5C]` | item 501: 5 Hz rocking in 2nd gear with the foot; the ECU does not start or damp it, the tune adds tip-in pulses that stock does not |
| 315 | ✓ **The rear trim switched on again in a copy** — done 2026-12-30 (batch 46) | `0x0357C8`, `0x035FFC`, `[7904]` | item 502: works with the tuned tables; repairs a rich-reading front sensor in 5 minutes, moves good cruise by 0.5 %, leaves full pedal alone, fails the P2096 test, which is switched off (item 513) |
| 316 | ✓ **A higher rev limit in a copy** — done 2026-12-30 (batch 46) | `0x0CC500`, pedal maps, `[7D94]` | item 503: the pedal maps let go from 6400 rpm, so the limit alone gives nothing; with both, injectors need 101 to 107 % from 6600 rpm |
| 317 | ✓ **Less torque in the low gears by Limit A** — done 2026-12-30 (batch 46) | `0x0F9788`, `[8558]`, `[8CE0]`, `[5CA8]` | item 504: acts by throttle at once (plate 33 to 50 %), boost target falls only under a request of about 300; full request within 50 ms in 3rd; no code |
| 318 | ✓ **Fuel with 10 % alcohol** — done 2026-12-30 (batch 46) | `[76D4]`, `[7878]`, `[317C]`, `[3184]` | item 505: closed loop learns it in 10 s; full pedal is 3.4 % leaner until the cell over 40 g/s has learned it, then 1 % |
| 319 | ✓ **A heat-soaked restart in summer** — done 2026-12-30 (batch 46) | `[6364]`, `[7E90]`, `[7310]`, `[5CA8]` | item 506: only full-pedal timing falls, 0.7 deg per 10 C, and it is back as soon as the sensor cools (1 to 2 minutes in the logs); fuel and boost do not change |
| 320 | ✓ **Which limit holds the turbo while it spools** — done 2026-12-30 (batch 46) | `[5C98]`, `[5CC4]`, `[5CB0]` | item 507: the cap of 80 up to 3200 rpm, the max duty table above; the initial table does nothing; logs show the same duty |
| 321 | ✓ **Learned knock limits moved to another rpm** — done 2026-12-30 (batch 46) | `0x0D2F0C`, `0x3248 + 8 i`, `[8298]` | item 508: learning and use follow the table; kept values stay by row number, so clear codes after such a flash; a split at 5600 costs one lower down |
| 322 | ✓ **The stock tip-in activation in a copy** — done 2026-12-30 (batch 47) | `0x0CC4A4`, `0x0CD165`, `0x0CEDBC`, `[7C5C]` | item 509: the start value alone does nothing; with the stock amount too the swings fall from 89 to 4 pulses, and real stabs get half the fuel; corrects item 501 |
| 323 | ✓ **The pedal map between 8 and 20 % pedal** — done 2026-12-30 (batch 47) | `0x0F99E0`, `[8558]`, `[8CE0]`, `[7C5C]` | item 510: flatter than stock where the car rocks, twice as steep under 8 %; a straight line from 8 to 31 % stops the tip-in pulses in the swing |
| 324 | ✓ **Which boost numbers move with air temperature** — done 2026-12-31 (batch 47) | `0x0C0E3C`, `0x0C0C94`; `[5CA8]`, `[5CC4]`, `[5C98]` | item 511: in the tune nothing from 50 F up; below it the duty and its limit shrink (13 % at 32 F), the target only under 32 F; stock starts at 68 F; the cold logs show the same duty |
| 325 | ✓ **A cold start with alcohol fuel** — done 2026-12-31 (batch 47) | `[7310]`, `[7448]`, `[7878]`, `[3174]` | item 512: 3.5 % leaner, still rich, until closed loop starts at 13 to 47 s; nothing missing once the cell for 6 to 23 g/s has learned the fuel |
| 326 | ✓ **P2096 and P2097 in the tune** — done 2026-12-31 (batch 47) | `0x09A7B6`, `0x09A7BD`, `0x09ED90`, `[318C]` | item 513: neither can come: both are switched off, and the watched value stays 0 without the rear trim; corrects item 502 |
| 327 | ✓ **Injector time past 100 % and the per-cylinder tables** — done 2026-12-31 (batch 47) | `[7D94]`..`[7DA0]`, `[7D84]`, `0x0D07E8`..`0x0D0CEC` | item 514: cylinders 2 to 4 reach the end first, 0.1 to 0.16 load before cylinder 1, the one in the log; 96 % in the log is the end |
| 328 | ✓ **Less boost in 2nd gear by the gear compensation** — done 2026-12-31 (batch 47) | `0x013B36`, `0x0C0C0C`, `0x0C0BD4`, `[5CF4]` | item 515: exists for 1st gear only; works down to a factor of 0.84, below it the target is under 12 psi and boost goes UP; full target 50 ms after the shift |
| 329 | ✓ **Two pulls at 80 and 90 % duty: what to log** — done 2026-12-31 (batch 47) | the cap and the max duty table in a copy with a turbo that answers; P0108, P0244, `[5CB0]`, `[5CAC]` | item 516: two pulls are too few (6 to 40 a side); log `[620C]` `[5C98]` `[5CC4]` `[5CAC]` `[5CB0]` `[5CA4]`, on 20.19e; the program steps in only at 22.1 psi for 0.58 s, with duty 0 |
| 330 | ✓ **A boost cut that works, in a copy of 20.19e** — done 2026-12-31 (batch 48) | `0x0D2560`, `0x03BD38`, `[9707]`, `[7CE8]`, `[7D80]` | item 517: limit 21 psi and wait `0x0CBC0D` 5 in place of 63; then boost stops near 25 psi with a stuck wastegate and no normal pull is cut; the limit alone does nothing |
| 331 | ✓ **The injector worksheet in the whole program** — done 2026-12-31 (batch 48) | `docs/injector-rescale-worksheet-1000cc.txt`, `0x0CBE0C`, `[7D84]`, `[7304]` | item 518: fuel the same within 0.04 % from cranking to 6500 rpm with the whole worksheet; without the six numbers ECUFlash cannot show, light load gets 9 to 21 % more; dead time becomes the big item |
| 332 | ✓ **How much boost the present injectors can feed** — done 2026-12-31 (batch 48) | `[7D94]`..`[7DA0]`, `[63F8]`, "Target Boost", `[5CA4]` | item 519: at 80 F about 23 psi at 5200 rpm, 19 at 5600, 15.5 at 6000 and 6400; 2 psi less at 50 F; 20.19e asks for 17 at 6000 |
| 333 | ✓ **A fuel cut delay that outlasts a shift** — done 2026-12-31 (batch 48) | `0x0CBCA0`..`0x0CBCBF`, `0x0CC4EC`, `0x03AF88`, `[7D80]` | item 520: 115 counts for most shifts, 150 for nearly all; only 1.7 % of shifts with a cut show knock retard, and every real lift would start its cut 0.7 to 1 s later |
| 334 | ✓ **Open loop 0.45 AFR richer than the log's command** — done 2026-12-31 (batch 48) | `[7AD4]`, `[7878]`, `[73B4]`, `[7354]`, `0x02FFE0` | item 521: the program adds only "Engine Load Compensation (MP)", 0 to 7 % at 2000 to 3900 rpm near atmospheric pressure; the 0.4 AFR in light boost is the airflow curve, injectors or wideband |
| 335 | ✓ **The deepest knock in the logs, step by step** — done 2026-12-31 (batch 48) | `0x0448F4`, `[81BA]`, `[81F0]`, `[323C]`, `0x0D2DCC`, log 8-14 | item 522: three knocks four half turns apart (fits one cylinder) in 0.1 s, not learned; the learned -1.0 is one other knock in a later drive |
| 336 | ✓ **False knock after a shift: what shortens the timing loss** — done 2026-12-31 (batch 48) | `0x0D29DE`, `0x0D2DD0`, `0x0D2DCC`, `[81BA]` | item 523: one knock costs up to 2.3 s at 70, 4.0 at 125, 1.2 at 35; with real knock 35 nearly doubles the knocks and wins no timing; only 15 cases in 17.5 hours of logs, so leave it |
| 337 | ✓ **Less timing in 5th gear only, in a copy** — done 2026-12-31 (batch 48) | `0x0D2D48`, `0x0D5454`, `0x0D2D38`, `0x0D2D40`, `[7E90]` | item 524: the factor `0x0D2D48` must be -0.12, then 5th loses 1.1 to 1.6 degrees from load 2.5; at 1.0 it would ADD 9 to 13 degrees |
| 338 | ✓ **A boost target the injectors can feed, in a copy** — done 2026-12-31 (batch 49) | `0x0C1340` "Target Boost", `[5CA4]`, `[5C98]`, `[5CB0]`, `[7D94]` | item 525: followed 0.8 to 1.9 psi late; 17 / 14 / 13.5 is right at 80 F, 17 / 15.5 / 12.8 from 5200 rpm at 50 F; 20.19e is up to 2 psi over at 80 F |
| 339 | ✓ **Timing at the spots where the logs knock** — done 2026-12-31 (batch 49) | `[7E90]`, `[80F0]`, `0x0D4714` base timing, `[81F0]`, the 54 events of item 522 | item 526: events follow load (0.3 a minute at 1.0, about 5 over 2.0), not a few cells; 5 to 17 degrees under stock below load 1.5, 2 to 5 over stock above 2.0 |
| 340 | ✓ **The airflow curve at 70 to 120 g/s** — done 2026-12-31 (batch 49) | `0x0D8C9C` "MAF Sensor Scaling", `[63B4]`, `[63F8]`, `[7878]` | item 527: single points stand out of the curve, 2.83 V by 8 %, 3.15 / 3.26 V by 5 %, 3.52 V by 6 %, and the logs run rich exactly there; a smooth refit would take most of it away |
| 341 | ✓ **The lean tilt at light load** — done 2026-12-31 (batch 49) | `[76D4]`, `[7878]`, `0x0C3C3C`, "MAF Sensor Scaling", 1.5 to 2.4 V | item 528: none of the three: a fixed curve error of about 3 % plus a summer / winter change of 6 to 8 % that exists only at 8 to 12 g/s; leave the curve alone there |
| 342 | ✓ **Injector dead time from the first log after the swap** — done 2026-12-31 (batch 49) | `0x0D106C`, `[7D84]`, `[7878]`, `[76D4]`, `0x0D2F0C` | item 529: flow shifts all trims alike, dead time the short pulses (0.1 ms = 16 % at idle, 5 % at 39 g/s); `injector_errors_from_logs.py` works both out from one drive, within 0.03 ms and 3 % |
| 343 | ✓ **The lowest boost the program can hold** — done 2026-12-31 (batch 49) | "Target Boost", `[5CC4]`, `[5CE0]`, `0x0C0BD4`, `[5C98]` | item 530: target alone works down to 13.5 psi; 12.5 or less gives 18 to 22 psi; 10 psi needs the target, the 4 / 5 psi threshold and a lower start duty together; duty tables at 0 = spring pressure |
| 344 | ✓ **Both stutter edits together, in a copy** — done 2026-12-31 (batch 49) | `0x0CC4A4`, `0x0CEDBC`, `0x0F99E0`, `[7C5C]`, `[8558]` | item 531: they add up: 4 pulses in place of 119 at a 2 % swing; the line alone fails there; stabs keep their pulses, the stock amount halves their fuel |
| 345 | ✓ **The log list brought up to date** — done 2026-12-31 (batch 49) | `docs/car-log-list.md`, all "Worth a log" lines since item 443 | item 532: nine drives now, three questions answered and taken out; found on the way: bytes `81AD`..`81B0` count the knocks of cylinder 1 to 4 and miss none |
| 346 | ✓ **The knocks the logs miss** — done 2026-12-31 (batch 50) | `[81BA]`, `[81F0]`, `0x0448F4`, `[81AD]`..`[81B0]`, all 20.19c and 20.19e logs | item 533: none that matters; every one is a step of FBKC or FLKC. The flag shows one in four, and 98 % of its rows are noise at light load. Corrects how to read the counters of item 532 |
| 347 | ✓ **What a smoother airflow curve moves besides fuel** — done 2026-12-31 (batch 50) | `0x0D8C9C` "MAF Sensor Scaling", `[63F8]`, `[7E90]`, `[5CA4]`, `[7D80]` | item 534: almost nothing. Fuel 2.5 to 5 % less at 70 to 165 g/s, timing +0.1 on average (−0.3 to +0.5), cam up to 3.7° less for moments; boost, duty and torque request do not move |
| 348 | ✓ **The next limit after the injector swap** — done 2026-12-31 (batch 50) | `0x0D8C9C`, `[63F8]`, `[620C]`, P0108, `0x0D2F0C`, last columns of fuel and timing maps | item 535: the pressure sensor code P0108 at 22.1 psi, at every engine speed. Map columns end at 25 psi, the airflow curve at 32. At 21.5 psi 1000 cc injectors are 61 % open |
| 349 | ✓ **Small pulses after the injector swap** — done 2026-12-31 (batch 50) | `0x0AC760`, `0x0D106C`, `[7D84]`, `[7D94]`, idle and light-load rows of the logs | item 536: idle needs 0.7 to 0.85 ms, coasting down to 0.4 ms with 1000 cc (0.6 ms with 680 cc). The program's own small-pulse factor acts under 0.33 ms with the worksheet, so it helps only if its gate and axis are set to the new injector |
| 350 | ✓ **Less timing above load 2.0, in a copy** — done 2026-12-31 (batch 50) | `0x0D4714` and its twin, `0x0D5904`.., "Knock Correction Advance Max", `[7E90]`, `[80F0]` | item 537: "Base Timing Primary Non-Cruise" alone does it, 54 cells, nothing else moves. Not through "Knock Correction Advance Max": under 3.8 degrees there IAM can no longer fall |
| 351 | ✓ **The learned fuel cell that full pedal uses** — done 2026-12-31 (batch 50) | "A/F Learning #1 Airflow Ranges", `[316C]`.., `[7AD4]`, 20 to 120 g/s | item 538: nearly empty so far (0 to −0.8 %). Cruise at 40 to 50 g/s wants 0 to −3 %, full pedal over 170 g/s wants nothing; once the cell fills, full pedal gets about 1.5 % leaner (corrected by item 542). With the limit at 50 (stock) it never fills |
| 352 | ✓ **What the 20.19e logs have tested so far** — done 2026-12-31 (batch 50) | diff of 20.19c and 20.19e, logs 11-24, 11-28, 12-9 | item 539: the cam and open-loop edits are tested and do what the program says; 18 psi was reached once, for a moment; duty, full torque at 6400 and the top of the knock grid are not tested. Knock steps in the changed cam cells 0.6 a minute against 0.4, not yet a proven difference |
| 353 | ✓ **The small edits together, in one copy** — done 2026-12-31 (batch 50) | edits of items 510, 517, 527, 530 and rows 347, 350 | item 540: six edits in one copy do not disturb each other; only the airflow curve shifts where a timing edit begins (0.8 degrees at 3600 rpm), so do the airflow curve first |
| 354 | ✓ **The two bunches of knock on the December trip** — done 2026-12-31 (batch 51) | logs 12-9 `log0001`, `log0004`; `[7E90]`, `[9244]`, `[6364]`, `[63F8]` | item 541: not more timing and not more cam than in calm seconds at the same rpm and load; they come while load is rising, 22 % within 1 s of going to open loop (calm 6 %). The cam edit does not touch timing; cold air adds 1.8 degrees from 30 to 4 °C |
| 355 | ✓ **Closed loop to load 1.06 and the learned fuel cell** — done 2026-12-31 (batch 51) | `0x0CFD30`, `0x0CC07C`, `[7878]`, `[316C]`..`[3184]` | item 542: the cell fills in a minute in place of five, but only to −1.5 %; full pedal is 0.16 AFR leaner, with or without the edge edit. Corrects the numbers of item 538 |
| 356 | ✓ **The injector worksheet for 680 cc** — done 2026-12-31 (batch 51) | `docs/injector-rescale-worksheet-1000cc.txt`, `0x0CBE0C`, `0x0CC400`, `0x0CD058`, cranking tables | item 543: written and proven, fuel within 0.01 % of today; idle pulse 1.0 ms in place of 0.7 with 1000 cc, 0.1 ms of wrong dead time costs 10 % at idle in place of 14. `docs/injector-rescale-worksheet-680cc.txt` |
| 357 | ✓ **The P0108 limit moved, in a copy** — done 2026-12-31 (batch 51) | P0108 limit and time, `[620C]`, `[9707]`, `0x0D2560` | item 544: two cells, volts `0x0D8A88` 4.47 to 4.7 and the boost cut to 23.5 psi with wait 5; then a 22 psi target runs clean and a stuck wastegate is cut at 28 psi. Sensor ends at 27.3 psi |
| 358 | ✓ **One pull that tests the boost edits of 20.19e** — done 2026-12-31 (batch 51) | "Target Boost", both duty tables, requested torque row 6400, `0x0D2F28` | item 545: 3rd gear, full pedal from 2500 rpm; to 5200 rpm it uses 16 of the 31 changed cells full pedal can reach, to 6600 all 31, but the injectors are full from 5500. Table of what the log should show is in `docs/car-log-list.md`, drive H |
| 359 | ✓ **Boost and injectors in freezing air** — done 2026-12-31 (batch 51) | `[7D94]`, `[5CA4]`, `0x0C0E3C`, `0x0C0C94`, `[6364]` | item 546: worst at 30 °F, where the target is 2.0 psi too high at 5600 rpm, 4.4 at 6000 and 2.6 at 6400; 5200 is fine. The ECU's temperature table takes only 1 % off there |
| 360 | ✓ **A checker for a new tune file** — done 2026-12-31 (batch 51) | findings of items 106 to 540 that are traps for an edit | item 547: `scripts/check_tune.py NEW.bin` names 21 traps with the item that explains each; all seen in test copies, harmless edits stay quiet. On 20.19e it names two: the dead boost cut and the 6000 rpm target |
| 361 | ✓ **The airflow curve first, then what?** — done 2026-12-31 (batch 51) | `0x0D8C9C`, `[63F8]`, `[7E90]`, `[798C]`, `[8298]` | item 548: same pedal and road give 4 to 7 % less load at four voltages, up to 0.9° more timing and up to 0.4 AFR on the command at single points, 0.05° in everyday driving; no cliff, no map needs to follow |
| 362 | ✓ **The five "open threads" of this plan** — done 2026-12-31 (batch 52) | `[79FC]`, `[7F48]`, `[7E90]`, `[80FC]`, `[8100]`, `[8104]`, `[2060]` | item 549: all five are answered, none needs a trace. `[7F48]` is the base timing map alone, `[7E90]` the final timing |
| 363 | ✓ **Five small cells nobody followed up** — done 2026-12-31 (batch 52) | `[5C4B]`, `[6A29]` bit 5, `0x0C3037`..`39`, `[A56A]`, `[ACE6]`, `[AF71]`..`[AFB5]` | item 550: four were answered by later items; the equipment bytes `0x0C3038` and `39` change nothing, `0x0C3037` belongs to the anti-theft area and is left alone. None is a lever |
| 364 | ✓ **Full pedal in hot air** — done 2026-12-31 (batch 52) | `[6364]`, `[5CA4]`, `[7E90]`, `[7D94]`, `[8258]` | item 551: same boost, duty and mixture at 140 °F as at 80; timing is only 1° less below 3600 rpm and the same from 4000 up, because thinner air reads as less load and the map gives the degrees back. The program does not protect a hot pull |
| 365 | ✓ **Light-load knock in hot air** — done 2026-12-31 (batch 52) | `0x0D4714`, `0x0D48D4`, "Timing Compensation (IAT)", `[7E90]` | item 552: it was a 20.18 problem (5.3 events a minute over 95 °F), gone since 20.18a (0.4) and in the 20.19 revs (0.3); the 1.4° given back in 20.19 did not bring it back |
| 366 | ✓ **The test pull in 4th gear** — done 2026-12-31 (batch 52) | "Target Boost" column 350, `0x0F9788`, `[8558]` | item 553: 4th uses the 350 columns, 3rd the 360 columns, no cell in common; 4th has 5.9 s at full boost against 2.5. Found on the way: injector numbers of items 545 and 551 were 7 points too high (after-start fuel in the model), now corrected |
| 367 | ✓ **A cold start with the wrong dead time** — done 2026-12-31 (batch 52) | `0x0D106C`, cranking tables, `[7D94]`, `[6364]` | item 554: cranking hardly notices (0.3 ms is 2 % of the cold pulse); the time before closed loop does: 0.3 ms too short gives lambda 1.23 after a 20 °C start, 0.1 ms either way stays rich enough and not too rich, and the trims remove it in a minute |
| 368 | ✓ **A wrong injector size** — done 2026-12-31 (batch 52) | `0x0CBE0C`, `[76D4]`, `[78AC]`, P0171 / P0172 | item 555: the trims hide up to about 20 % in closed loop within seconds, but the first full pedal after the flash has the whole error (5 % small = 5 % lean); learned fuel takes it out of full pedal after a minute at 40 to 50 g/s. P0171 only from 24 % too small, P0172 from 34 % too big |
| 369 | ✓ **What the open loop mixture costs in injector room** — done 2026-12-31 (batch 52) | `0x0CFD30`, `[7310]`, `[7D94]` | item 556: 0.1 AFR is 0.7 to 0.9 points of injector time or 0.29 psi; the extra over the map is `[73B4]`, fuel for a rising load, gone 2 s after boost stops rising, so it is not there where the injectors run out |
| 370 | ✓ **What ended the hot light-load knock between 20.18 and 20.18a** — done 2026-12-31 (batch 53) | the two ROM files, `[7E90]` at 1500 to 3000 rpm, load 0.8 to 1.2 | item 557: the intake cam maps alone, the only bytes that differ: 2 to 11° less advance at load 0.8 to 1.2 took hot knock from 7.0 events a minute to 0.5 with the same timing. 20.19e gives 2 to 3° of it back and has no hot log yet |
| 371 | ✓ **The codes the made-up car carries** — done 2026-12-31 (batch 53) | `whole_car.py`, P0340, P0345, P0138, P0462, P0230, U0122, P2089, P2093 | item 558: two codes matter: U0122 limits the pedal above about 5000 rpm, P0032 stops closed loop and learning. Timing, knock, cams, boost and the mixture command do not depend on any of them. One column of item 527 was affected and is corrected |
| 372 | ✓ **A hot pull that backs off by itself** — done 2026-12-31 (batch 53) | `0x0D3288`, `0x0D4DC8`, target by intake air | item 559: possible with calibration alone. Steeper "Timing Compensation A (IAT)" plus its activation table turned down below load 1.3 gives 3.5° less at 140 °F in boost and under 0.6° change at light load; or "Target Boost Compensation (IAT)" −5 % gives 1.3 psi less. How much is needed only a hot log can say |
| 373 | ✓ **The load-rise fuel: stock against the tune** — done 2026-12-31 (batch 53) | `0x0ACB54`, `0x0ACB68`, `[73B4]` | item 560: warm, the tune gives about 60 % of stock's peak on a fast pedal step and 86 to 89 % of the fuel over 3 s; slow rises and spool-up 90 to 100 %; same as stock at 40 °C. 500 logged rises dip to 15.4 and then read 12.4: nothing to change |
| 374 | ✓ **The tune file checker and the injector swap** — done 2026-12-31 (batch 53) | `scripts/check_tune.py`, 350 and 360 columns, `0x0D106C` | item 561: six more traps in `check_tune.py`: a swap with the flow number left old, a dead time that is uneven, rising, too big a step or out of range, and boost edits in only one of the columns 350 and 360. The finished worksheet no longer gets a false warning |
| 375 | ✓ **Which injector size: 680, 850 or 1000** — done 2026-12-31 (batch 53) | `[7D94]`, `[7344]`, idle, 22 psi | item 562: for pump gas and 20 psi 850 cc has room everywhere (26.7 psi at 6400 rpm, 90 % open) with a 0.82 ms idle pulse; 680 cc is enough to 5600 rpm (18.4 psi at 6400); 1000 cc only pays for E85. All three worksheets give today's fuel |
| 376 | ✓ **The warm August drives: knock at 80 to 95 °F** — done 2026-12-31 (batch 53) | 20.19c logs, `[8298]`, `[7E90]` | item 563: other driving, not warmer air. At the same rpm, load and load rise 23 steps came where 21 were expected. The steps come from three drives and from rising load (almost 4 times as often as steady); the program already takes 1.4° off from 70 to 105 °F at the same load |
| 377 | ✓ **Full pedal soon after a start** — done 2026-12-31 (batch 53) | `[7A14]`, `[7A18]`, `0x0CC244` | item 564: after a hot start (79 °C and up) a pull begun within 20 s is asked about 1 AFR richer and holds the injectors 4 to 11 points more open, full at 5600 rpm; nothing left from 30 s on. Boost and timing do not change, and a start at 60 °C has none of it |
| 378 | ✓ **The cam at the moment of a knock** — done 2026-12-31 (batch 54) | column `avcs`, `[9244]`, logs of 20.18a to 20.19e | item 565: no. At 188 knock steps of 20.18a to 20.19e the cam was more than 3° over its map in 8; with load rising it was 0.6° under it, as in calm rises. In 20.18 it was 5° behind. Cam lag is not the cause |
| 379 | ✓ **Does anything take timing off while load rises?** — done 2026-12-31 (batch 54) | `[7E90]` and its addends in a load ramp, `[7FBC]` | item 566: only when the pedal was closed before: then `[805C]` takes 15° for 0.2 s (item 224) and the 20° coasting level fades out. With the pedal already open timing follows the map within 0.4° and no table of the program can take 1 to 2° off only then |
| 380 | ✓ **Less timing in cold air** — done 2026-12-31 (batch 54) | "Timing Compensation A (IAT)" `0x0D3288` under 50 °F | item 567: the table can do it cleanly (1.1° less at 32 °F from load 0.6 up, nothing at 80 °F, idle or light load), but the logs give no reason: all 14 cold knock steps are from one drive, and 41 to 60 °F knocks less than warmer air |
| 381 | ✓ **Full pedal high up in the hills** — done 2026-12-31 (batch 54) | outside pressure 10.5 to 14.7 psi, `[5CA4]`, `[6898]` | already done, item 482: the target is absolute pressure, so at 1000 m 1.7 psi more boost at 4000 rpm and 2.7 psi less at 6000; no new code. "Target Boost Compensation (Atm. Pressure)" is the lever |
| 382 | ✓ **The cam of 20.18a put back at load 1.0 to 1.3** — done 2026-12-31 (batch 54) | the two intake cam maps, `[9244]`, `[7E90]`, `[73B0]` | item 568: 28 cells in each of the two cam maps, load 0.95 to 1.35 and 1500 to 3600 rpm; the cam target goes down by up to 3.9° and nothing else in the program moves. Keep ready for the first warm days; on the car it costs 2 to 4 points of pedal |
| 383 | ✓ **Two hot restarts that look lean** — done 2026-12-31 (batch 54) | `[7A14]`, logs of item 477 | item 569: they were cold starts (22 and 34 °C). The first 0.04 to 0.3 s of a log can still show the coolant of the drive before; 13 of 105 logs do. The program's fuel at the real coolant fits |
| 384 | ✓ **The first drives after the injector swap, one page** — done 2026-12-31 (batch 54) | kept memory, `[78AC]`, `[76D4]`, items 480, 518, 529, 554, 555 | item 570: docs/first-drives-after-injectors.md. AFC + AFL at idle, 10 and 28 g/s tells the mistakes apart: falling = dead time, equal = flow number, only the middle = axes not scaled; only a wrong flow number is dangerous at full pedal |
| 385 | ✓ **How late the wideband reads** — done 2026-12-31 (batch 54) | columns `wbo2` and `IPW` at fuel cuts, by airflow | item 571: 0.14 s behind the injector time and 0.2 to 0.25 s behind the command (FFB) over 25 to 40 g/s; at a fuel cut the first answer comes after 0.18 to 0.3 s and half of the step after 0.3 to 0.45 s. Items 541 and 560 do not change |
| 386 | ✓ **The log columns, each against the ROM** — done 2026-12-31 (batch 55) | `docs/logs.md`; getters of the logged ids (`docs/ssm-ids.md`), `[76D4]`, `[78AC]`, `[8280]`, `[3234]` | item 572: docs/logs.md rewritten; AFC plus = adds fuel (the page had it backwards), Throttle is 1.25 times the program's plate angle, MAP stops at 36.98 psi absolute, IPW steps are 0.256 ms; two scales in docs/ssm-ids.md corrected |
| 387 | ✓ **The boost page, line by line** — done 2026-12-31 (batch 55) | `docs/boost-control.md`, `0x0139F0`, `0x013D58`, `0x013B98`, `0x0C0BC8`..`0x0C0C60` | item 573: docs/boost-control.md rewritten, 272 to about 100 lines; duty worked out from its tables alone matches the program in a full pull; new on it: the coolant table takes all duty away up to 50 °F |
| 388 | ✓ **The cruise map page, line by line** — done 2026-12-31 (batch 55) | `docs/cruise-tables.md`, `[90A8]`, `0x060ECC`..`0x06114E`, `0x0D9AC4`..`0x0D9E26` | item 574: docs/cruise-tables.md rewritten; in 20.19e, warm, cruise or not makes no difference to any output; the decision is as stated at 35 points; 62 to 89 % of the time in cruise under 50 mph, 0.1 % over 80 |
| 389 | ✓ **The tune-state page: statements about the program** — done 2026-12-31 (batch 55) | `docs/tune-state.md` (1,018 lines) | item 575: a list at the top of docs/tune-state.md says what is no longer true (13 statements) and which open points have an answer (9); 28 of 147 table edits from 20.8 to 20.19e sit in tables never used, all harmless copies or multiplied by 0 |
| 390 | ✓ **The open issues, scored again** — done 2026-12-31 (batch 55) | `docs/open-issues.md`, raw logs of 20.19c and 20.19e | item 576: a score block at the top of docs/open-issues.md: one table of knock, open loop, boost and injector numbers per rev from the raw logs, 6 points still open, 9 closed; the first is a full-pedal pull on 20.19e |
| 391 | ✓ **The log review checklist and its scripts** — done 2026-12-31 (batch 55) | `scripts/analysis/log_review_checklist.md`, `log_review_ingest.py`, `log_health.py`, `knock_by_cell` | item 577: of 108 falls of FLKC in the 20.19c/e logs only 6 can be a learned knock, the rest is another cell being read; the 8 row wideband shift may stay; 12 rules annotated at the top of the checklist |
| 392 | ✓ **The later edits together in one copy** — done 2026-12-31 (batch 55) | items 525, 517, 537, 559, 568, 494; `scripts/check_tune.py` | item 578: all eight edits in one copy still do their job at 30, 80 and 140 °F, no cut, no code; two timing edits add up to 5.7° less at 4000 rpm in hot air, and the hot edit gives back 0.6° at light load at 80 °F |
| 393 | ✓ **The injector and full-pedal pages against the last forty items** — done 2026-12-31 (batch 55) | `docs/injector-rescale.md`, `docs/full-pedal-limits.md`, `docs/findings-for-the-tune.md` | item 579: the numbers hold; four places corrected (tip-in start is 0.25 ms, not 1.0; 680 cc is 97 % open at 22 psi and 6400 rpm), the full-pedal page now says what its tables leave out |
| 394 | ✓ **The staged 20.19f in a copy** — done 2026-12-31 (batch 56) | `docs/tune-state.md` in the owner's checkout (staged 2026-12-11, not built); `0x0D4714`, `0x0D48D4`, `0x0D4A94`, `0x0D4C54`, both cam maps, `0x0D5A7C`, "Initial Wastegate Duty" | item 580: every edit does its job and nothing else moves; the wastegate cell and the axis are already in the 20.19e file of 29 November, so build from that one; page `staged-20.19f.md` |
| 395 | ✓ **20.19f on the December highway** — done 2026-12-31 (batch 56) | 12-9 logs fed to the whole program with 20.19e and with the copy of row 394; `[7E90]`, `[63F8]`, `[7D94]` | item 581: all twelve highway knocks get 0.69° less timing, all nine pull-away knocks 2.5° less cam; but 20.12 to 20.18a ran within 0.2° of that and still had 0.20 incidents a minute (0.33 since) |
| 396 | ✓ **How long a drive must be to judge 20.19f** — done 2026-12-31 (batch 56) | the scoring rule in the staged note (0.2 and 0.4 steps a minute, 15 min); steps of FBKC in the logs | item 582: after 15 min the rule says worked in 16 % of cases when nothing changed and in only 46 % when it helps as in the past; count incidents: at most 2 in 17 min, 9 in 44, 18 in 76 |
| 397 | ✓ **The mixture step at Concord: fuel pump and battery** — done 2026-12-31 (batch 56) | 12-9 day 2, log0005; pump steps (item 324), battery and dead time (item 488); SSM ids `0x03B`, `0x01C` | item 583: neither. The pump is at 100 % in those rows before and after the stop (from load 0.85 up), whatever the voltage; the 0.04 ms longer pulse is 0.3 V and explains 0.7 % at most of the 2.5 to 7 % |
| 398 | ✓ **An error that shows in open loop only** — done 2026-12-31 (batch 56) | `[76D4]`, `[7310]`, AFL cells `0xFFFF316C`; the same log | item 584: pressure, injectors, airflow and vapour all show in the closed loop trims; only a fault tied to the 100 % pump step, to airflow over 50 g/s or to both sensors fits, and the log speaks against a pump that runs out: 2.5 % at every flow |
| 399 | ✓ **Gear detection after the gearbox swap** — done 2026-12-31 (batch 56) | gear thresholds (proposed 7700 / 5480 / 4250 / 2967), `[63E9]` or whatever holds the gear; every reader | item 585: the present thresholds never misread an engaged gear; the proposed ones widen the narrowest gap from 7 to 10 % (3rd against 2nd), and a misread there changes nothing at full pedal: harmless, not needed |
| 400 | ✓ **20.19f with the edits proposed so far** — done 2026-12-31 (batch 56) | copy of row 394 plus items 494, 517, 525, 527, 531, 568 | item 586: eight of nine share no byte and leave its timing and cam alone; but the open loop edge, the airflow curve and the hot edit change the knock zone themselves, so leave them out while 20.19f is scored |
| 401 | ✓ **20.19f and full pedal** — done 2026-12-31 (batch 56) | copy of row 394 in the 3rd and 4th gear pulls of items 545 and 553 | item 587: no change in a pull in 3rd, 4th or 5th except up to 3.9° less cam below 2500 rpm; the boost pull still owed by 20.19e can be driven with 20.19f |
| 402 | ✓ **The highway knock: real knock or noise?** — done 2026-12-31 (batch 57) | knock steps in 5th at 3100 to 3600 rpm in every log since April beside the timing of each rev; detector thresholds of item 148 against stock | item 588: incidents do not follow timing over 5° of history (x 0.98 per degree, 0.65 to 1.39), they follow load; the knock flag is as frequent at light load; no rev touched the detector. Noise is possible, not proved |
| 403 | ✓ **Pull-away knock against the cam, rev by rev** — done 2026-12-31 (batch 57) | all logs, 1600 to 2400 rpm, load 1.0 to 1.3, gears 1 to 3; cam maps of each rev | item 589: at the same timing 7.5 incidents a minute with cam 21, 4.9 with 14 (20.19e), 2.1 with 10; the cam half of 20.19f has evidence, the December count alone could be chance (11 %) |
| 404 | ✓ **A half-built 20.19f and the checker** — done 2026-12-31 (batch 57) | `scripts/check_tune.py`; the four base timing maps, both cam maps, `0x0C3474` / `88` / `9C` | item 590: it did not notice; now check_tune.py names a forgotten timing or cam map, one gear table alone and the old 20.19e as base, and stays quiet on a right 20.19f |
| 405 | ✓ **Defrost on at the highway: what the program does** — done 2026-12-31 (batch 57) | A/C request and compressor bytes, 5th gear cruise; `[7D94]`, `[7E90]`, `[8354]`, plate | item 591: compressor after 0.4 s, both fans on, plate 0.6 % more; mixture command, pulse, timing, cam and pump duty do not move. A change of the wideband in the on / off test would then come from hardware |
| 406 | ✓ **One command to score the next log** — done 2026-12-31 (batch 57) | `highway_knock_by_rev.py`, `how_long_to_judge.py`, the score rules in `docs/staged-20.19f.md` | item 592: scripts/score_log.py prints minutes, incidents and a verdict per zone, and repeats the counts of items 581 and 589; the day files hold the same rows as their parts and are counted once |
| 407 | ✓ **Letting the program learn the highway knock** — done 2026-12-31 (batch 57) | FLKC load axis, `0x0D2F..` learning limits, FLKC grid (items 41, 147, 541) | item 593: it can be switched on by the load range alone, but takes off the same 0.02° on average as now, because a learned step is gone in 3.6 s; a burst would wipe the table and cost IAM. Not worth it |
| 408 | ✓ **Open points of the last seventy items** — done 2026-12-31 (batch 57) | "not established", "not tried", "inferred" in items 512 to 587 | item 594: two settled from old logs (the winter change at light load is the airflow signal; the cam effect stands after the June repairs in 4th and 5th gear), six groups wait for the car |
| 409 | ✓ **The next steps with the car on one page** — done 2026-12-31 (batch 57) | `docs/staged-20.19f.md`, `docs/car-log-list.md`, `docs/open-issues.md`, items 545, 580 to 587 | item 595: docs/next-steps-with-the-car.md; first a highway drive with the knock cells, then 20.19f, then one pull to 5200 rpm; log group J added for the defrost test |
| 410 | ✓ **Where the knock detector is most sensitive** — done 2026-12-31 (batch 58) | threshold K and spread floor by rpm (`0x0AE290`, item 148), steps and flag by rpm in all logs | item 596: equally sensitive from 1600 to 4800 rpm; per firing the steps at load are no more frequent than the flag at light load, so the highway steps could all be false |
| 411 | ✓ **Do knock incidents come singly or in bunches?** — done 2026-12-31 (batch 58) | time between incidents in the highway zone, all logs | item 597: singly, as if by dice (35 incidents, spread 1.03); the verdicts of score_log.py hold, about 7 % wrong each way |
| 412 | ✓ **How many knocks tell one cylinder from four** — done 2026-12-31 (batch 58) | counters `0xFFFF81AD`..`B0`, gain steps, group G of the log list | item 598: half an hour on the highway if 80 % come from one cylinder; 5 of 6 or 7 of 10 is enough; light load gives the same number in a quarter of the time |
| 413 | ✓ **20.19f built in halves** — done 2026-12-31 (batch 58) | copies with only the cam and only the timing part; `check_tune.py`, `score_log.py` | item 599: the cam half does nothing in the highway zone, the timing half nothing in the pull-away zone; one flash can be scored for both |
| 414 | ✓ **A longer hold for learned knock** — done 2026-12-31 (batch 58) | "Fine Correction Advance Delay" `0x0D29EE`, FLKC grid, boost switch-off (126, 141) | item 600: 6 s keeps a part, from 60 s up every fourth knock wipes the learned table and puts 3° back within half a second; not a proposal |
| 415 | ✓ **20.19f on a warm day** — done 2026-12-31 (batch 58) | pull-away and cruise at 80 to 95 °F, intake air terms of items 481, 557 | item 601: the same in any air; but the cam edit ends at 2400 rpm, and at 2600 to 2900 rpm the cam stays 4° above 20.19c, inside the zone of the August knocks |
| 416 | ✓ **The airflow signal 6 % high at 1.5 to 1.7 V** — done 2026-12-31 (batch 58) | `MAF Sensor Scaling`, AFL ranges, load, timing (items 528, 594) | item 602: timing within 0.2°, cam within 0.4°; learned fuel spreads it over 6 to 23 g/s; nothing to edit, look at the sensor |
| 417 | ✓ **Roll-on knock in 4th and 5th under 2400 rpm** — done 2026-12-31 (batch 58) | logs by rev, load rise, cam, tip-in fuel | item 603: clearly better than cam 21 (0 where 7 were due), but 3.3 minutes in cold air do not show it is as good as cam 10; 10 clean minutes would |
| 418 | ✓ **The cam edit of 20.19f carried on to 3000 rpm** — done 2026-12-31 (batch 59) | both intake cam maps, 2400 to 3200 rpm, load 0.8 to 1.3; load, timing, torque (items 557, 601) | item 604: 12 cells in each cam map, nothing else moves; it reaches into the highway zone, so keep it for a step of its own |
| 419 | ✓ **When the learned knock table is wiped with today's tune** — done 2026-12-31 (batch 59) | `0x0D29EE` at 90, wipe of item 243, knock every 0.5 to 3 s | item 605: when one spot knocks every 0.5 to 2 s; 3° come back in half a second with IAM still near 1.0; faster knock takes IAM to 0 |
| 420 | ✓ **Hot-weather zone for the score** — done 2026-12-31 (batch 59) | `scripts/score_log.py`, 2400 to 3000 rpm, load 1.0 to 1.2, air over 95 °F (items 557, 601) | item 606: added to score_log.py; 1 incident in 3.9 minutes before, 10 in 3.3 with 20.18; a return of that shows after about 1.5 minutes |
| 421 | ✓ **Cam step between 2300 and 2600 rpm in the December plan** — already done on `batch-60-answers-2027-01-01`, item 612 | cam target, cam control, cam codes (items 127, 140) | item 612: answered for 20.19g, which has the step: no change in timing or fuel, no code; the cam is 2.3° behind at most, in 1st gear |
| 422 | ✓ **How far learned fuel really moves with the season** — already done on `batch-60-answers-2027-01-01`, item 613 | logged AFL by airflow cell, July to December (items 116, 602) | item 613: about 4 points from August to November; 1 to 2 points of the local error reach 12 to 23 g/s and closed loop takes them out |
| 423 | ✓ **More fuel than airflow: 6 % in, up to 7.6 % out** — already done on `batch-60-answers-2027-01-01`, item 614 | pulse formula of item 115, light load, 8 to 10 g/s | item 614: the stock table "Per Injector Pulse Width Compensation" adds the rest; nothing to edit |
| 424 | ✓ **A less sensitive knock detector** — already done on `batch-60-answers-2027-01-01`, item 615 | factor `0x0D5C5C`, floor `0x0AE290`, signal sizes (items 59, 148, 596) | item 615: factor +20 % trips by itself 4 to 11 times less, but loses most single knocks of 1.5 times the normal signal; log KnkSig and KnkThr first |
| 425 | ✓ **Open points of items 595 to 603** — already done on `batch-60-answers-2027-01-01`, item 616 | docs/corrections.md, docs/next-steps-with-the-car.md | item 616: three settled; a full pedal pull with 20.19f or g looks like one with 20.19e; the rest needs the car |
| 426 | ✓ **The full pedal pull with the real 20.19f and 20.19g** — done 2027-01-01 (batch 60) | `[5C98]`, `[5CA4]`, `[7E90]`, `[7D94]`, `[7310]` in the turbo model of items 545, 587 | item 620: from 4000 rpm up all files give the same pull, 18 psi, duty 59 %, injectors 95 to 98 % at 5600 to 6000; the timing added in 20.19g is not reached at full pedal |
| 427 | ✓ **Everyday driving: 20.19e to f to g at the same real air** — done 2027-01-01 (batch 60) | `MAF Sensor Scaling`, "Engine Load Compensation", `[63F8]`, `[7E90]`, `[9244]`, `[7310]` | item 621: 20.19e to f: load within 4.5 %, timing within 0.5°; f to g: timing within 0.3° under 4000 rpm, up to 1.2° more above, cam up to 3.5° less at 1600 to 2400 |
| 428 | ✓ **Where the added timing of 20.19g is used** — done 2027-01-01 (batch 60) | the ten cells of the four base timing maps, 4000 to 5200 rpm, load 1.44 to 1.9 | item 622: 93 s in 16 hours of pedal, mostly 20 to 40 % pedal in 2nd to 4th, longest stay 3.8 s, no knock there; only a drive made for it can score the edit |
| 429 | ✓ **Learned fuel across the change from 20.19f to 20.19g** — done 2027-01-01 (batch 60) | AFL cells `0xFFFF316C`..`3184`, `[7878]`, `[76D4]` | item 623: the flash wipes learned fuel, so nothing is carried over; without trims 20.19g should run 0.8 to 3.9 % richer than asked from 2.8 to 3.5 V, closer than 20.19f and not lean |
| 430 | ✓ **The timing half of the December plan on top of 20.19g** — done 2027-01-01 (batch 60) | eight cells of the four base timing maps, 3000 to 3700 rpm | item 624: the same as on 20.19e: up to 0.70° less at 3000 to 3800 rpm, load 0.8 to 1.5; nothing else moves and it does not meet the timing added in 20.19g |
| 431 | ✓ **Two files named 20.19g** — done 2027-01-01 (batch 60) | `scripts/check_tune.py`, `0xD2C9C`, `0xD2CA4`, "Target Throttle Plate Position" | item 625: yes: the OBD check number (CVN) is 42AA B4AC for the rebuilt file, 214E B4AC for the first and EEB9 B4AC for 20.19f; a new script lists it for every file |
| 432 | ✓ **What is a fair "before" for scoring 20.19g** — done 2027-01-01 (batch 60) | `scripts/score_log.py`, zones of items 592, 606 | item 626: three of four zones hold the same driving; on the highway the same drives count as 58.5 minutes with 17 incidents, 0.29 a minute instead of 0.33 |
| 433 | ✓ **Load compensation of 20.19f: the new rows** — done 2027-01-01 (batch 60) | both "Engine Load Compensation" maps and their rpm axes, 2400 to 4300 rpm | item 627: both maps are the same and gentler than in 20.19e (steepest fall 2.7 % per 100 rpm, was 5.9); one cold drive asks for 1 to 6 % less at 2850 to 3450 rpm and more at 1950 to 2250; above 3600 rpm untested |
| 434 | ✓ **The rebuilt 20.19g at part pedal: more throttle from 2400 to 3200 rpm** — done 2027-01-01 (batch 61) | both "Target Throttle Plate Position" maps, `[8558]`, `[8CE0]`, `[63F8]`, `[5C98]` | item 628: up to 5.9 points more plate at 31 to 72 % pedal, 2100 to 3400 rpm; torque request, boost target and duty unchanged; steady load only a few hundredths more by the old logs; the speed of the rise needs a log |
| 435 | ✓ **Half the tip-in timing pull in the rebuilt 20.19g** — done 2027-01-01 (batch 61) | floats `0xD2C9C`, `0xD2CA4`, `[805C]`, `[7E90]` (item 224) | item 629: every pull in every gear is halved: after a quick press 7.6 degrees instead of 15.1 in 2nd and 3rd, 5.7 instead of 11.3 in 4th, 3.8 instead of 7.6 in 5th; `0xD2C9C` does nearly all of it |
| 436 | ✓ **Full pedal with 20.19g in cold air and on high ground** — done 2027-01-01 (batch 61) | `[5CA4]`, `[5C98]`, `[7D94]`, `[7E90]`, turbo model of items 545, 620 | item 630: from 4000 rpm up the same pull as 20.19e in every case; at 30 to 50 °F the injectors are over 100 % open from 5600 rpm even without dead time; at 12.8 psi outside they stay under 80 % |
| 437 | ✓ **Total timing in the added zone of 20.19g on a cold day** — done 2027-01-01 (batch 61) | `[7E90]` at 4000 to 5200 rpm, load 1.44 to 1.9; intake air and coolant terms (item 128) | item 631: hardly: 19.4 to 23.1° in cold air, where up to 23.0° was logged before; the air term adds 1.5° from 80 to 50 °F and no more below; 2.5 to 9° under stock at 30 °F |
| 438 | ✓ **Knock in the added zone of 20.19g: what would the ECU learn** — done 2027-01-01 (batch 61) | FLKC cells and their use, `[8258]` block (items 473, 500, 600, 605) | item 632: one knock: FLKC −1.0°, FBKC stays 0, back after 2.9 s; cells 26, 27, 31, 32; a knock every 3 s never adds up, one every second goes to −4 and wipes the table |
| 439 | ✓ **Old coolant in the first rows of a log: ECU or logger?** — done 2027-01-01 (batch 61) | `0xFFFF4144`, getter `0x05D204`, start-up order (items 117, 569) | item 633: the logger: after a reset the ECU can only answer 32 °F until its first reading, and the old values leave the log one column at a time within 0.3 s |
| 440 | ✓ **Undefined numbers changed by the tunes** — done 2027-01-01 (batch 61) | `scripts/check_tune.py`, all files in `rom/` | item 634: eleven places, all with a known meaning; since 20.8 only `0xD29C4` (20.18) and the two tip-in steps (rebuilt 20.19g) were changed; `check_tune.py` does not know these three and raises a false alarm |
| 441 | ✓ **Cells with a name that only says who writes them: do any steer the engine?** — done 2027-01-01 (batch 61) | names of items 444 to 449, `scripts/trace/ram_writers.py` | item 635: 71 of 2377 cells change an output at two warm points, all on paths already described; no hidden lever; twelve "knock" cells are really limits and scales of the pedal, throttle and tumble valve sensors and are renamed |
| 442 | ✓ **Which tables without a definition move the engine** — done 2027-01-01 (batch 62) | the 947 records of `docs/undefined-tables.md`, whole program | item 636: 13 of 823 move an output within half a second: pedal scale, cam target, warm-up fuel, idle air and idle timing, one cylinder cut pattern; no missing lever for power |
| 443 | ✓ **Which single numbers without a definition move the engine** — done 2027-01-01 (batch 62) | calibration numbers `0x0C0000`..`0x0DFFFF` read by the code, item 424 to 429 | item 637: 13 of 2517 move an output within a quarter of a second; eleven are switches and steps that stock leaves at 0, one is the pedal sensor scale; none is a lever worth a definition |
| 444 | ✓ **The flag `[6254]` and timing** — done 2027-01-01 (batch 62) | `0x01DAAE`, bytes `[6250]`..`[6259]`, readers of `[6254]` | item 638: with the throttle closed the flag switches the whole knock advance off (1.8 to 5.3°); it is 0 again 12 ms after the pedal goes down, so driving loses nothing |
| 445 | ✓ **The byte `[5DB8]` and the torque request** — done 2027-01-01 (batch 62) | writer `0x015BFA`, readers `0x0BCEA4`, `0x060ECC`, `0x03FCA2`, `0x03AF88`, `0x03AB94` | item 639: nothing sets it: its only writer stores 0 every pass; at 1 the request would rise by 12 to 22 at 4400 rpm with the throttle already wide open |
| 446 | ✓ **Cells that steer only at idle, cold or off the pedal** — done 2027-01-01 (batch 62) | `scripts/trace/emu_which_cells_steer.py` | item 640: 99 cells act at idle, at 20 °C or while coasting: the idle air sum, the idle target, fan and switch levels and fault flags, all known; no new path |
| 447 | ✓ **Cells of the self-tests and kept cells that steer the engine** — done 2027-01-01 (batch 62) | names of items 446 to 448 | item 641: 37 of 2547: throttle sensor checks, injector stops, the clutch-lift pull; in practice code P0068 sets boost duty to 0 at once and P0111 makes the ECU use 20 °C intake air |
| 448 | ✓ **One pedal press with the rebuilt 20.19g, both edits together** — done 2027-01-01 (batch 62) | `[8CE0]`, `[805C]`, `[7E90]`, `[7D94]` in the second after a press, 2nd to 4th gear | item 642: they come one after the other: up to 8.8° more timing in the first 0.25 s at load under 0.5, then 2.5 to 4 points more throttle with unchanged timing |
| 449 | ✓ **A score for the added timing of 20.19g** — done 2027-01-01 (batch 62) | `scripts/score_log.py`, zone of item 622, FLKC steps of item 632 | item 643: 2.3 minutes in the zone without a knock step rule out one a minute, 1.2 minutes two a minute; the 93 s so far rule out more than 1.5; the neighbours knock 1.2 to 7 times a minute |
| 450 | ✓ **Tables and numbers without a definition during a pedal press** — done 2027-01-01 (batch 63) | records of `docs/undefined-tables.md`, calibration numbers of items 424 to 429 | item 644: the timing pull and transient fuel pieces, all described; and 18 small tables of the torque self-test that set P0606 and cut the fuel when changed: never touch them |
| 451 | ✓ **Tables and numbers without a definition in a full pull** — done 2027-01-01 (batch 63) | the same, with the turbo model of item 478 | item 649: no undefined table moves boost target or duty in a pull; only the fuel for rising load, the cam and the self-test tables act: every lever on a full pull has a definition |
| 452 | ✓ **Tables without a definition in the first seconds of a start** — done 2027-01-01 (batch 63) | the same tables, start at 20 °C with the idle engine model | item 650: the transient fuel and idle air tables, and the self-test tables; `0x0ACD90` has one odd factory cell that gives a start at freezing 17 % more fuel for three seconds: normal |
| 453 | ✓ **Tables and numbers without a definition with a hot engine** — done 2027-01-01 (batch 63) | the same, coolant 108 °C and intake air 65 °C | item 645: nothing new: hot, the same few tables act as warm; protection against heat sits only in tables that have a definition (items 487, 559) |
| 454 | ✓ **Tables and numbers without a definition with one sensor lost** — done 2027-01-01 (batch 63) | the same, one of air flow, pressure, intake air, coolant, pedal 2 missing | item 646: four numbers: load from pressure without the airflow sensor, pressure from load without the pressure sensor; the first is 10 to 16 % too low in boost on this car, so no boost with an airflow code |
| 455 | ✓ **The rest of the copied block `[8DC0]`..`[8DDF]`** — done 2027-01-01 (batch 63) | writer `0x058800`, readers `0x00D940`, `0x011B74` pools | item 647: cam sensor numbers: the crank steps at which each cam angle is measured, the step at which pulses are counted and how many are expected; 16 names corrected |
| 456 | ✓ **Which tables without a definition deserve one** — done 2027-01-01 (batch 63) | items 369, 370, 636 and rows 450 to 454 | item 651: six; `docs/tables-worth-a-definition.md` gives address, type, scale, axes and values for each, checked with the program's own lookup; none is needed for more power |
| 457 | ✓ **A score for the added timing of 20.19g in `score_log.py`** — done 2027-01-01 (batch 63) | `scripts/score_log.py`, zone of item 622, time needed from item 643 | item 648: `score_log.py` has a zone for it: minutes in the zone, minutes still missing, and what one or two knock incidents mean |
| 458 | ✓ **Single numbers without a definition in the first seconds of a start** — done 2027-01-01 (batch 64) | calibration numbers of items 424 to 429, start at 20 °C | item 652: transient fuel, idle switches left at 0 and the zero points of throttle and pedal; nothing worth an edit |
| 459 | ✓ **The load formula for a lost airflow sensor, fitted to this car** — done 2027-01-01 (batch 64) | `0x0C312C`, `0x0C3130`, logs of 20.19 to 20.19f | item 653: a better line exists (0.002007, 0.206) but is still 12 % too low from 4000 rpm at load 1.5 to 2; not worth an edit |
| 460 | ✓ **Tables and numbers without a definition when the pedal is released** — done 2027-01-01 (batch 64) | 5th gear, 4000 rpm, lift, fuel cut, pedal again | item 654: nothing new: extra fuel after a cut, transient fuel, idle air while coasting; the levers for the cut have a definition |
| 461 | ✓ **Answers slower than half a second** — done 2027-01-01 (batch 64) | the same changes, 5 s of cruise and of idle | item 659: nothing in cruise; at idle only numbers of the idle speed control that the factory left at 0 |
| 462 | ✓ **Label comments that still say "not decoded"** — done 2027-01-01 (batch 64) | `decoded_labels.json`, about fifteen functions and cells | item 656: fifteen comments completed from later items; new: bit 1 of frame 0x600 is an economy lamp: light driving under 107 km/h for 20 calls |
| 463 | ✓ **`check_tune.py` and the self-test tables** — done 2027-01-01 (batch 64) | `scripts/check_tune.py`, items 634 and 644 | item 657: `check_tune.py` now names any of the 18 self-test tables as a trap, and the false alarm for 0xD29C4, 0xD2C9C, 0xD2CA4 is gone |
| 464 | ✓ **Are the tables listed as without effect really without effect?** — done 2027-01-01 (batch 64) | `docs/tables-without-effect.md` (item 417), 45 tables | item 658: yes: 45 tables changed four ways in seven situations move nothing, six working tables are all seen |
| 465 | ✓ **The front pages against items 620 to 660** — done 2027-01-01 (batch 64) | `CLAUDE.md`, `docs/channel-index.md`, `docs/findings-for-the-tune.md`, `docs/open-holes.md` item 7 | item 660: four pages updated: one-page result, next steps, open holes item 7, channel index; one line for `CLAUDE.md` is proposed, not applied |
| 700 | ✓ **Second reading: boost-limit fuel cut and P0108** — done 2027-01-01 (batch 80) | `0x0D2560` and its readers, `0x0CBC0D`, the P0108 limits and counter, readers of `0xFFFF620C` | item 900: the claims hold in a second reading; P0108 lets go as soon as pressure is normal, so duty comes back; no stored code can switch its test off |
| 701 | ✓ **Second reading: rev limit, second stage and launch patch** — done 2027-01-01 (batch 80) | `0x03B79C`..`0x03B7A8`, `0x0F1000`, `0x0CC500`..`0x0CC518` | item 901: the limits hold in a second reading and show in 54 cuts in old logs; clutch byte `[65D0]` is 1 with the clutch in; the second stage is never used on a manual |
| 702 | ✓ **Second reading: injector pulse and the 100 % limit** — done 2027-01-01 (batch 80) | pulse chain up to `0xFFFFF640`, `0x0AC760`, per-cylinder factor | item 902: the formula holds and 57 logs show it: the logged injector is the one table A cuts by 5 %, so the other three reach 100 % first; the small-pulse factor is not in use on the warm car |
| 703 | ✓ **Second reading: what one knock does to FBKC, FLKC and IAM** — done 2027-01-01 (batch 80) | `0x043750`..`0x046FFF`, `0x0D2CF4` and the learning limits | item 903: the numbers hold: −1.4 by FBKC or −1.01 by FLKC, never both, seen in 467 and 25 log steps; the FBKC floor of −11.8 was reached twice; IAM never left 1.0 |
| 704 | ✓ **Second reading: the sum behind logged timing** — done 2027-01-01 (batch 80) | final timing sum, intake air and coolant terms, `0x0D2D48` | item 904: the list is complete: a blind search over working memory finds the same 27 cells; the sum matches 282,400 steady log rows, middle difference 0.00° |
| 705 | ✓ **Second reading: wastegate duty and its limits** — done 2027-01-01 (batch 80) | `0x012000`..`0x014FFF`, `0x014004`, `0x0F9788` | item 905: the law and limits hold: 99.9 % of 394,209 log rows fit, never over 80 %; only eight bytes switch the duty off; the correction never worked under a 12 psi target |
| 706 | ✓ **Second reading: open loop, learned fuel at full pedal and tip-in** — done 2027-01-01 (batch 80) | writers of `0xFFFF798C`, AFL cells `0xFFFF316C`, tip-in trigger | item 906: 15 fuel terms and no more; in a steady warm pull only the open loop map is left (95.7 % of 18,363 rows within 0.15 AFR); AFC is 0 and AFL mostly 0 there |
| 707 | ✓ **Second reading: what a lost sensor and hot coolant change** — done 2027-01-01 (batch 80) | fallback values of MAP, MAF, coolant, speed and knock sensor | item 907: a knock sensor code costs 10.3° at full pedal and nothing at cruise; a coolant sensor code adds 10 % fuel; the rest holds; no fault state in 127 logs |
| 708 | ✓ **Logged boost target: what the misses are** — done 2027-01-01 (batch 81) | `0x0139F0`, `0x013B00`, `0xFFFF5CA4`, `0xFFFF6898` against `0xFFFF689C` | item 908: no term is missing: 99.1 % of rows fit once channels may be a row apart; the target is an absolute pressure |
| 709 | ✓ **Second reading: engine load, the number every map is read by** — done 2027-01-01 (batch 81) | `0xFFFF63F8` and its writers, `0x0AB004`, the lag behind it | item 909: holds on the car within 1.6 %; the load trails the air by 0.12 s at 3000 rpm, so a quick tip-in reads the maps at half the load |
| 710 | ✓ **Second reading: throttle plate target** — done 2027-01-01 (batch 81) | writers of `0xFFFF8CE0`, pedal table, idle air floor | item 910: the last 1 to 2 points are learned idle air and the air conditioning; 99.7 % of steady rows fit; a flash clears the learned part |
| 711 | ✓ **Second reading: torque request and everything that caps it** — done 2027-01-01 (batch 81) | `0xFFFF8558`, `0xFFFF85E4`, `0xFFFF5FB5`, the limit tables by gear | item 911: follows the pedal map in all 1.07 million rows; never capped; cruise control was on once and uses the same maps |
| 712 | ✓ **Second reading: cam target and how far the cam trails** — done 2027-01-01 (batch 81) | `0xFFFF9268`, `0xFFFF9168`, parking conditions | item 912: 93 % of rows within 2°; a big rise takes 0.4 to 0.5 s; every upshift starts with the cam at 0 and about 0.7 s short of its map |
| 713 | ✓ **Second reading: closed-loop correction and what fuel learning takes from it** — done 2027-01-01 (batch 81) | `0xFFFF76D4`, `0xFFFF7878`, `0xFFFF316C`.. | item 913: four values by airflow seen on the car; 6 to 40 g/s goes from about 0 in August to −4 or −5 % in December; in boost never past 0.8 % |
| 714 | ✓ **Second reading: when the Cruise maps are used** — done 2027-01-01 (batch 81) | `0x060ECC`..`0x06114E`, `0xFFFF90A8`, `0xFFFF90BE` | item 914: rule holds in all bins; none above 80 mph; nothing logged changes at the switch, air per turn within about 1 %, so the tumble valves probably do not move |
| 715 | ✓ **Second reading: short timing drops that are not knock** — done 2027-01-01 (batch 81) | `0xFFFF805C`, `0xFFFF8028`, `0xFFFF7FBC`, `0xFFFF803C` | item 915: 96 % have a known cause that is not knock; 31 at a light pedal and 51 with the pedal closed are open, log `[805C]`, `[64F5]`, `[8075]` |
| 716 | ✓ **Second reading: the overrun fuel cut on the car** — done 2027-01-01 (batch 82) | entry delay, resume speed `0xFFFF895C` + table, ladder `0x03AE5A` | item 916: starts at the table time to one log row; fuel back at 1800 rpm, 2100 with the air conditioning; a cut can only start from 2000 or 2400 |
| 717 | ✓ **Second reading: fuel after a cut** — done 2027-01-01 (batch 82) | `0xFFFF7464`, `0xFFFF7BCC`, `0x0CC410`..`0x0CC41C` | item 917: follows every cut of 1 s or more, about 126 times an hour, for 0.8 s; wideband then 14.0, nothing lean |
| 718 | ✓ **Second reading: tip-in fuel on the car** — done 2027-01-01 (batch 82) | trigger and tables of item 121, `0xFFFF6254` | item 918: tip-in fuel does fire: fast presses read 0.7 AFR richer, and not in the May tunes with the higher start value; closes open-holes 15 |
| 719 | ✓ **Second reading: idle speed, idle air and idle timing** — done 2027-01-01 (batch 82) | `0xFFFF895C`, `0xFFFF8A14`, `0xFFFF345C`, idle timing records | item 919: 804 rpm against 800 warm, on "Idle Speed Target A" from cold; 5 of 126 stops dip under 600 and recover |
| 720 | ✓ **Second reading: every cold start in the logs** — done 2027-01-01 (batch 82) | `0xFFFF7FBC`, `0xFFFF63D4`, `0x0AAF5C`, after-start fuel | item 920: 46 of 53 cold starts follow the gram table at the start coolant; no retard from 72 °C |
| 721 | ✓ **Second reading: boost against its target in every pull** — done 2027-01-01 (batch 82) | `0xFFFF5C98`, P and I parts, hold band | item 921: holds within 1 psi once there, but only 5 % of demands get there: the plate is 20 to 40 % open while the target asks 11 to 15 psi |
| 722 | ✓ **Second reading: timing with the pedal closed** — done 2027-01-01 (batch 82) | `0xFFFF85D7`, "Base Timing Idle Minimum", `0xD2ADC` | item 922: coasting timing on its rule from 12 mph up; the pull at the end of a cut is left out with the clutch in; 27 of the 51 open drops are the clutch-lift pull; walking pace not solved |
| 723 | ✓ **Which tune was in the car for each log** — done 2027-01-01 (batch 82) | constants that show in the logs: airflow curve, pedal map, timing map | item 923: 108 of 109 folder names fit; 3-30 and 4-1 carry the tables of 20.8, not stock |
| 724 | ✓ **Timing at walking pace with the pedal closed** — done 2027-01-01 (batch 83) | `0xFFFF7F18`, `0xFFFF7EC8`, idle speed error terms of the timing sum | item 924: idle-speed term, on under 14 km/h: fit 94 %, was 26 %; the tumble valves read as shut there |
| 725 | ✓ **Cold idle leaner than asked** — done 2027-01-01 (batch 83) | after-start fuel `0xFFFF7354` `0xFFFF7374`, open loop map, dead time | item 925: closed loop has its own cold aim and meets it within 0.04; FFB is not that aim |
| 726 | ✓ **The seven cold starts outside the band** — done 2027-01-01 (batch 83) | `0xFFFF7FBC`, `0xFFFF69E6`, `0x0AAF5C` | item 926: the pedal ends the retard in half a second; a second term of 4.92 degrees stays for 80 to 130 s of driving |
| 727 | ✓ **Lean moment of a slow pedal press** — done 2027-01-01 (batch 83) | `0xFFFF7B8C`, `0xFFFF73B4`, `0xFFFF7BCC` | item 927: 4 to 12 % lean for 0.4 s, growing with the pressure rise; load-rise fuel gives only about 2 %, in stock too |
| 728 | ✓ **The lean step of item 152 on the car** — done 2027-01-01 (batch 83) | `0xFFFF77D8`, `0xFFFF7912`, `0xFFFF43FC` | item 928: yes: near 13.8 for up to 15 s a cut, in 18 % of warm closed-loop driving; it is the ECU's own aim |
| 729 | ✓ **Plate opening and boost at a quarter pedal** — done 2027-01-01 (batch 83) | plate tables, `0xFFFF8558`, "Target Boost_" | item 929: from torque 205 the target asks 9 to 15 psi with the plate at 27 to 32 %, which gives 0 to 3; over 10 psi needs 42 % |
| 730 | ✓ **Stops that dip under 600 rpm** — done 2027-01-01 (batch 83) | `0xFFFF89C8`, `0xFFFF8B60`, `0xFFFF7C78` | item 930: little learned idle air on a hot day, as after a flash: 44 % of returns dip, otherwise 5 %; all recover |
| 731 | ✓ **Knock by tune, like for like** — done 2027-01-01 (batch 83) | FBKC and FLKC steps, load, rpm, intake air | item 931: 20.18 knocked 2.1 to 2.5 times as often as the others in the same conditions, 20.19c less than half; the rest cannot be told apart |
| 732 | ✓ **The lean step that outlasts its counter** — done 2027-01-01 (batch 84) | byte `0xFFFF6554`, `0xFFFF6540`, `0xFFFF7824`, limits 1.18 and 1.10 | item 932: the long steps are the rear oxygen sensor test: after a cut of over 5 s the richer aim is held up to 140 s; items 158 and 329 corrected; read the codes for P013F |
| 733 | ✓ **How fast idle air is learned after a flash** — done 2027-01-01 (batch 84) | `0xFFFF3428`, `0xFFFF345C`, `0xFFFF8A14`, `0x052BCE` | item 933: about 3.5 minutes of warm standing in all and one key-off give all of it back at once; advice of item 930 corrected |
| 734 | ✓ **The airflow curve without the lean step** — done 2027-01-01 (batch 84) | "MAF Sensor Scaling", AFC + AFL by airflow, `0xFFFF77D8` | item 934: about half a percent, 1.2 at most; keep only rows with the front sensor over 14.2 and it is gone |
| 735 | ✓ **Front sensor against the outside wideband** — done 2027-01-01 (batch 84) | columns AFR and wbo2, June to December | item 935: within 0.1 to 0.2 AFR from 12 to 15, no drift; the front sensor stops at 11.14, so use the wideband at full pedal |
| 736 | ✓ **Where the fuel goes** — done 2027-01-01 (batch 84) | pulse width x rpm, by steady speed, idle, lean step, after-cut fuel and open loop | item 936: 19.4 mpg over all logs, 24 to 25 at steady 30 to 75 mph, 18 at 87; open loop costs 6 % of the fuel, the after-cut richer aim 1 % |
| 737 | ✓ **Exhaust temperature in the logs** — done 2027-01-01 (batch 84) | column EGT, timing, mixture, load, rpm | item 937: not usable as a temperature: it is the front sensor resistance, held at 31 ohm; a pull lowers it by 2, a longer pull no further |
| 738 | ✓ **Is it the air conditioning that hides the second cold retard?** — done 2027-01-01 (batch 84) | `0xFFFF8000`, byte `0xFFFF5BE3`, plate levels of item 910 | item 938: yes: compressor off, all 8 starts have the 4.92 degrees; on, none of 7; and the air limit has a head start that item 926 missed (403 g at 60 C, not 960) |
| 739 | ✓ **What fine knock learning held over the year** — done 2027-01-01 (batch 84) | FLKC by load and rpm cell, all logs with a tune number | item 939: under 0 in 0.25 % of rows, 8 days at the longest, healed by driving; steps of -0.25 in FLKC are a glide to an old value, a new knock is one fall of 1.0 |
| 740 | ✓ **Why the car leaves closed loop at light load** — done 2027-01-01 (batch 85) | CL/OL 7 and 10 at load under 1.2; the conditions of item 220, "Primary Open Loop Fueling" start tables | item 940: the open loop map itself: its line is at load 0.76 to 0.85 over 3000 rpm in 20.19c, 1.0 in 20.19g, 1.35 to 1.48 in stock; the CL/OL column is up to 2.4 s late in logs up to 8-2 |
| 741 | ✓ **What the air sum does after a warm start** — done 2027-01-01 (batch 85) | `0xFFFF78B0`, `0x034EC8`, tables `0x0AD054`, `0x0AC558`, `0x0AC580`, `0x0AC4FC`, `0x0AC510` | item 941: in the tune nothing for fuel: it steers only the rear sensor trim, which is switched off; in stock the trim gets full strength after 1600 g of air |
| 742 | ✓ **The dent in the fuel correction at 6 to 8 g/s** — done 2027-01-01 (batch 85) | "MAF Sensor Scaling", AFC + AFL by airflow and tune, front sensor over 14.2 | item 942: mostly the curve: 7.58 g/s at 1.48 V stands 10 % over its neighbours and the correction jumps 3 to 7 points there on every day; the rest is standing with extra load |
| 743 | ✓ **Does the fuel keep up at full load?** — done 2027-01-01 (batch 85) | IPW, RPM, MAF, MAP, wbo2; item 324 | item 943: yes: the same fuel per ms within 1 % up to over 90 % duty and 36 psi absolute, no fall in long pulls, 1.8 % between May and December |
| 744 | ✓ **Why fuel use jumps at 80 mph** — done 2027-01-01 (batch 85) | speed, rpm, load, CL/OL, AFR in steady driving | item 944: four fifths is work (air drag), one fifth the open loop mixture; no fault at 80 mph; the map of 20.19g should give about 0.7 mpg back |
| 745 | ✓ **How the car starts** — done 2027-01-01 (batch 85) | RPM from the first row of every log, coolant, intake air | item 945: 126 starts all catch within 0.36 s (0.52 at 27 F), starter speed steady from July to November, no stall; the first ECT row can be from the drive before |
| 746 | ✓ **Does the thermostat hold?** — done 2027-01-01 (batch 85) | ECT by speed, load and intake air; the warm-up codes of item 348 area | item 946: it holds 178 to 185 F on the highway all year, 4.6 min to 160 F; at most 3.9 C under the ECU estimate where P0128 needs 11.1 |
| 747 | ✓ **How much timing warm intake air costs** — done 2027-01-01 (batch 85) | IAT, timing, "Timing Compensation (IAT)" terms, pulls and cruise | item 947: little: 1.5 degrees in the middle of 214 pulls, mostly weather; heat under the hood 0.2, and 1.1 in the first minute after a stand |
| 748 | ✓ **Why injector time rises more than the airflow** — done 2027-01-01 (batch 86) | item 602: +6 % airflow gave +6.1 to +7.6 % injector time; injector dead time, low pulse table `0x0AC760`, load tables | item 948: the four "Per Injector Pulse Width Compensation" tables: uphill from 1.0 to 1.5 ms; the logs say they fit the injectors in the car (slope -0.07, uncertainty 0.20) |
| 749 | ✓ **The 426 boost target rows that did not fit** — done 2027-01-01 (batch 86) | item 908; 12-9 20.19e logs; Trgt_Boost, RQTQ, RPM | item 949: pedal flicker between two log rows explains 420 of 426; on the way: at 4000 rpm one pedal step moves the tuned target by up to 2.4 psi, 0.4 in stock |
| 750 | ✓ **Does the clutch hold?** — done 2027-01-01 (batch 86) | RPM against MPH in every gear in pulls, by month and torque; gear thresholds of item 484 | item 950: it holds: rpm per mph under boost within 0.1 % of light driving in gears 2 to 5, no trend by month or torque; a planted 3 % slip is found |
| 751 | ✓ **Does the engine breathe the same all year?** — done 2027-01-01 (batch 86) | MAF against MAP, RPM, IAT and cam in steady rows and pulls, May to December | item 951: yes: winter +0.9 % against summer at equal rpm, pressure and cam, all 27 days within 3.1 %; 55 F colder air brings only 2 % more airflow |
| 752 | ✓ **Does the turbo spool the same all year?** — done 2027-01-01 (batch 86) | MAP and RPM in full-pedal pulls by gear, duty 80, month and tune | item 952: no large change: +4 % rise time May to December, uncertainty 9, but +18 % with a temperature term; 8 rises in December are too few to settle it |
| 753 | ✓ **How steady is the warm idle over the year?** — done 2027-01-01 (batch 86) | RPM, timing, IPW, MAP standing warm, by month and tune | item 953: steady: 9 to 12 rpm spread all year, no sign of a miss or a leak, dips fewest since November |
| 754 | ✓ **How quick is the front oxygen sensor?** — done 2027-01-01 (batch 86) | AFR, FFB, IPW at each end of a fuel cut; item 273 | item 954: AFR cannot tell: the ECU limits its speed and hides a sensor lag up to 0.2 s; quicker than about 0.3 s in every month; log f32 `0xFFFF40D0` to see more |
| 755 | ✓ **One page with the results of rows 700 to 754** — done 2027-01-01 (batch 86) | items 900 to 954; `docs/findings-for-the-tune.md`, `docs/car-log-list.md` | item 955: section "What the logs of April to December 2026 say about the car" in findings-for-the-tune.md, and log groups K to N |
| 756 | ✓ **Does the same boost need the same wastegate duty all year?** — done 2027-01-01 (batch 87) | wgdc, MAP, RPM, IAT in held boost; items 921 and 952 | item 956: no boost leak (-0.4 psi, uncertainty 0.5) and boost climbs as fast in December; duty itself cannot be used, it follows the shortfall |
| 757 | ✓ **Is the pressure sensor right with the engine off?** — done 2027-01-01 (batch 87) | MAP and ATM rows at 0 rpm before each start, by month | item 957: yes: within one log step (0.145 psi) of the outside sensor at the first turns of 143 starts, May to December; no drift |
| 758 | ✓ **Is the throttle plate getting dirty?** — done 2027-01-01 (batch 87) | Throttle, MAF, MAP, IAT at warm idle and closed-pedal coasting, by month | item 958: no dirt; but one step between 8-22 and 11-20: 1.6 g/s more air at every opening since then (cleaned throttle body, or a crankcase valve that stays open) |
| 759 | ✓ **Does a new tank of fuel show in the trims?** — done 2027-01-01 (batch 87) | AFC + AFL at steady cruise, drive by drive; item 943 | item 959: no tank shows; warm drives differ by 2.1 %, so one drive tells a trim to about 2 % and four drives to about 1 % |
| 760 | ✓ **Is the mixture right after a hot restart?** — done 2027-01-01 (batch 87) | starts with coolant over 160 F; AFR, wbo2, AFC, IAT, MAF in the first 3 minutes | item 960: 6 % rich for the first 30 s (closed loop takes up to 17 % out), right from 60 s on; hot air makes no difference; leave the first 60 s out of trim work |
| 761 | ✓ **At which moment does it knock?** — done 2027-01-01 (batch 87) | FBKC and FLKC steps in all logs; pedal, gear change and boost just before | item 961: the 1.5 s after a gear change: 26 % of all knocks in 3 % of the time, 4 times the average of the same rpm and pressure, though timing is 1.1 degrees lower there |
| 762 | ✓ **Does it knock more while warming up?** — done 2027-01-01 (batch 87) | FBKC steps against ECT, IAT and time since the start, like for like in rpm and load; item 931 | item 962: no temperature stands out for certain; over 195 F coolant twice as many knocks, nearly all in 20.18; intake air makes no difference |
| 763 | ✓ **One command that checks the car from a new log** — done 2027-01-01 (batch 87) | scripts of items 943, 945, 946, 950, 951, 953 and rows 756 to 758 | item 963: `python3 scripts/check_car.py "logs/<folder>"`: nine parts in seconds; 4 false alarms in 158 figures, nine of nine planted faults found |
| 764 | ✓ **What sets the gear changes that knock apart?** — done 2027-01-01 (batch 88) | item 961; cam, timing, mixture, pedal, pressure, temperature in the 1.5 s after a shift, with and without a knock | item 964: the intake cam: 2.6 degrees more at the knock, same tune, rpm and pressure; less timing, same mixture; agrees with item 557 |
| 765 | ✓ **Does the gear itself make noise the knock sensor hears?** — done 2027-01-01 (batch 88) | FBKC steps by gear at equal rpm and pressure; the gearbox has other 1st, 3rd and 4th gears since 2025-12 | item 965: no: in steady driving the stock 2nd has as many knocks for its load as the swapped 3rd and 4th; 5th has the fewest |
| 766 | ✓ **How much knock does one degree of timing or cam bring?** — done 2027-01-01 (batch 88) | timing and cam at each knock against all rows of the same rpm and pressure, across all tunes; items 557 and 931 | item 966: cam: at least 1.2 times per degree where the map is over about 15 degrees; timing: no usable step in the logs |
| 767 | ✓ **How good is the mixture in the first second after a gear change?** — done 2027-01-01 (batch 88) | AFR, wbo2, FFB, IPW after shifts; items 220, 917, 918, 927 | item 967: right from 0.4 s on since July (within 1.3 %); before that the sensor only sees air from the fuel cut |
| 768 | ✓ **Which cam and timing cells does a gear change pass?** — done 2027-01-01 (batch 88) | cam, timing, load and rpm in the 1.5 s after a shift; "Intake Cam Advance" and base timing maps | item 968: 1800 to 3200 rpm, load 0.85 to 1.35; 20.18a lowered only the cam there and knocks after shifts fell from 29 to 1; 20.19e gives part of it back |
| 769 | ✓ **How much fuel do lifts burn before the cut starts?** — done 2027-01-01 (batch 88) | IPW with the pedal closed and speed over 10 mph; overrun cut tables of item 916 | item 969: 1.13 % of all fuel; half the wait would save 0.56 %, so choose the delay by feel |
| 770 | ✓ **What does a cold start cost in fuel?** — done 2027-01-01 (batch 88) | fuel from IPW over the first 10 minutes, cold against warm starts at the same driving; items 925, 936 | item 970: about 58 g (0.02 gallons), half of it in the first minute, none after the fifth; it goes to the fast idle |
| 771 | ✓ **Do the three overnight lines fit together?** — done 2027-01-01 (batch 88) | git merge-tree on the last branch of each line; no merge is made | item 971: yes: no number has two meanings; order first run, tandem, lane3, lane4; `python3 scripts/check_lines.py` checks it again |
| 772 | ✓ **Did the cam edit of 20.18a cost or save fuel on the highway?** — done 2027-01-01 (batch 89) | logs of 20.18 and 20.18a, which differ in the cam maps alone (item 968); fuel from injector time (item 969) at equal speed, road load and wind | item 972: air and boost: no cost seen; fuel: a few percent more air a mile is possible, not proven (three drives of 20.18) |
| 773 | ✓ **Did the cam edit of 20.18a cost pull at part load?** — done 2027-01-01 (batch 89; no cost in air or boost can be seen, item 972) | the same two tunes: airflow at equal rpm and pressure, pressure rise after a press, 1800 to 3200 rpm | what the 10 degrees less cam cost in air and boost, the other side of item 968 |
| 774 | ✓ **What knock is left since 20.18a?** — done 2027-01-01 (batch 89) | every FBKC step of 20.18a to 20.19f: place, moment, temperature, route; items 939, 961, 962, 968 | item 974: mostly single steps on the highway (69 of 124, one every 3.4 minutes at load), spread like chance |
| 775 | ✓ **Did the new airflow curve of 20.19f do its job on the car?** — done 2027-01-01 (batch 89) | logs of 12-31; item 623, 934, 942: trims and open loop mixture by sensor voltage, against 20.19e | item 975: not measurably: still 3 to 4 % too much air from 1.8 to 2.8 V; 20.19g should read the same there (rich, the safe side) |
| 776 | ✓ **How long does rpm hang after a lift for a gear change?** — done 2027-01-01 (batch 89) | rpm fall with the clutch in, by tune; idle air for a released pedal (item 130), item 226 | item 976: fuel holds it up, not idle air; the longer "Overrun Fuel Cut Delay" of 20.19e costs 0.1 to 0.2 s a shift |
| 777 | ✓ **Which gear passes best from 50 to 70 and 60 to 80 mph?** — done 2027-01-01 (batch 89) | all pulls in 3rd to 5th gear; speed, pressure, knock; items 910, 952 | item 977: 4th: 10 mph in half the time of 5th at the same pedal, no more knock; 3rd is faster still up to about 75 mph |
| 778 | ✓ **How much of a log is missing, frozen or late?** — done 2027-01-01 (batch 89) | all logs: gaps in time, channels that stand still, rows in the wrong order; items 689, 940 | item 978: nothing is missing in 4.7 million rows; the time column is counted, not measured, and the ECU knock clock confirms it; two files hold two recordings |
| 779 | ✓ **Power at the wheels by tune** — done 2027-01-01 (batch 89) | full pedal pulls in one gear, speed gain and weight, drag from coasting; items 943, 951 | item 979: about 274 hp at the wheels at best (20.19c, good to 10 %); 20.19c and e do 3 to 5 % more for the same air than the average, 20.18 did 9 % less |
| 780 | ✓ **One command that holds the first 20.19g log against its forecasts** — done 2027-01-02 (batch 91) | forecasts of items 622, 623, 632, 968 and 975; `scripts/score_log.py` | item 980: `python3 scripts/check_19g.py "logs/<folder>"` says for each edit: as forecast, as before, or too few rows |
| 781 | ✓ **How sure is the cam result when whole drives are counted?** — done 2027-01-02 (batch 91) | items 964, 966, 968, 972: the 29 knocks to 1 were counted by rows; drives and roads differ too | item 981: yes: 10 of 83 changes against 1 of 101, by chance 0.03 %; up to 15 degrees is as good as 11, 18 and more knocks |
| 782 | ✓ **Why do gears 2 to 4 knock 3 times as often even when steady?** — done 2027-01-02 (batch 91) | open point of item 965: FBKC steps against gear at the same rpm, load, cam, timing and time since the last change | item 982: the first 3 s after the change: 9 of 15 events; after that no more than 5th gear |
| 783 | ✓ **Has the wideband drifted?** — done 2027-01-02 (batch 91) | `wbo2` in long fuel cuts (free air), by month; items 935 and 959 | item 983: no: 19.86 to 19.94 in air in every month, within 0.16 AFR at 14.7; the rich end has no fixed point to test |
| 784 | ✓ **Which scripts stumble over two recordings in one file?** — done 2027-01-02 (batch 91) | item 978: 5-23 `log0003.csv`, 6-3 `log0001.csv`; scripts that subtract times or look back over rows | item 993: none: with both files split every check still passes and only last digits move |
| 785 | ✓ **Do all checks of this line still pass together?** — done 2027-01-02 (batch 91) | every script of items 900 to 979, run on the newest branch | item 993: yes, all of items 900 to 992; `check_car.py --test` needed a fix in a copy without logs |
| 786 | ✓ **What do today's injectors read, before they are swapped?** — done 2027-01-02 (batch 91) | `scripts/trace/injector_errors_from_logs.py`, `docs/first-drives-after-injectors.md` step 3 and 5; logs since November | item 984: idle +2.7, 10 g/s -0.8, 28 g/s -1.2 %; one log shows the big mistakes, three logs 0.03 ms or 2.7 % flow |
| 787 | ✓ **How long after a flash are the learned values back?** — done 2027-01-02 (batch 91) | first drives after each revision: AFL cells, FLKC, IAM; items 480, 930, 939 | item 985: about 10 minutes of driving for the fuel trims; knock and closed loop count from the first minute |
| 788 | ✓ **Where does 20.19g go beyond anything this car has run without knock?** — done 2027-01-02 (batch 92) | timing and cam of the fourth 20.19g file at every logged rpm and load; the highest timing each cell has run, with minutes and knock steps | item 986: hardly anywhere, but the year has only 3.3 minutes in the zone, all without knock; the test drive is still needed |
| 789 | ✓ **What does the new mid pedal of 20.19g add?** — done 2027-01-02 (batch 92) | requested torque at 37 to 64 % pedal (main, 2027-01-02); logs: time at that pedal, load and boost reached, knock at 3000 to 3800 rpm and load 2.0 to 3.3 | item 987: it acts 14 s an hour, where the car knocks most (148 events an hour against 32): the first thing to check after the flash |
| 790 | ✓ **Will the radiator fans of 20.19g ever shut off at a warm idle?** — done 2027-01-02 (batch 92) | fan limits 190.4 / 197.6 F; logged coolant standing and crawling, slope with the fans on and off | item 988: yes: the coolant still falls 10.8 F a minute at 190; about 0.6 minutes on and 0.6 off |
| 791 | ✓ **How lean will the fuel after a cut be with 7 % in place of 15?** — done 2027-01-02 (batch 92) | wideband against command 0.4 to 1.5 s after each fuel cut in all logs; items 220, 489, 917 | item 989: about 14.4 in the middle at 0.8 s, unchanged from 1 s on; most lean moments after coasts of over 5 s |
| 792 | ✓ **Is half the tip-in timing pull safe where it acts?** — done 2027-01-02 (batch 92) | presses from a closed pedal; the timing 20.19g would give then, against the timing that ran without knock at the same rpm, load and cam; items 224, 915 | item 990: no sign of risk: 142 presses already ran the full timing and knocked as often (6.3 against 5.5 %) |
| 793 | ✓ **How many drives does it take to test 20.19g?** — done 2027-01-02 (batch 92) | minutes per drive in each of its zones (items 622, 643, 981, 980), by route and day | item 991: the added timing needs its own drive (3rd gear, steady 20 to 24 % pedal, 52 to 60 mph); the rest comes with a few hours of usual driving |
| 794 | ✓ **How often are the injectors over 90 % open at part pedal?** — done 2027-01-02 (batch 92) | injector time and rpm in all logs, by pedal, rpm and air temperature; items 482, 630, 902 | item 992: 14 s in 52 hours, more than at full pedal; the mixture holds within 0.5 %; 20.19g adds seconds at most |
| 795 | ✓ **Do the four files named 20.19g leave wrong numbers in the docs?** — done 2027-01-02 (batch 92) | pages and items that quote 20.19g: items 620 to 648, 944, 968, 975; the fourth file on main | item 994: nearly all hold; items 628 and 642 need new plate figures, and the 0.3 s rule of item 642 was wrong |
| 796 | ✓ **What makes a pedal press knock?** — done 2027-01-02 (batch 93) | item 987: 15 events in 365 s; cam, timing, mixture, pressure, air and load of knocking presses against quiet ones at the same rpm and load | item 995: mainly its load; cam, timing, mixture and air are the same as in quiet presses |
| 797 | ✓ **One page for the first drives with 20.19g** — done 2027-01-02 (batch 93) | items 980 to 994; old and new value of each changed cell | item 996: `docs/first-drives-20.19g.md`; each of the eight edits can be put back alone |
| 798 | ✓ **Is highway knock about heat or about the tune?** — done 2027-01-02 (batch 93) | item 974: 9 an hour under 60 °F, 25 over 80; compare inside one tune | item 997: no heat effect inside a tune; the quiet winter logs are all 20.19e, so only warm-weather logs of the new tunes can tell |
| 799 | ✓ **Does more plate at half pedal bring more air?** — done 2027-01-02 (batch 93) | 20.19g opens the plate 2 to 7 points more; pairs of presses at the same rpm and seconds after the press | item 998: yes, about 4.4 % load for 5 points at 40 to 50 % plate; 20.19g should add about 5 % while boost builds |
| 1200 | ✓ **What does the knock flag show that FBKC does not?** — done 2027-01-02 (batch 93) | `KNOCK_FLAG` in 10 % of presses, FBKC blind for the first half second (items 122, 990, 994) | item 1200: noise, by all signs: rarer with more load, no less with timing pulled, twice as frequent after a fuel cut |
| 1201 | ✓ **Do the four lines of work contradict each other?** — done 2027-01-02 (batch 93) | items on the same subject in `lane3-`, `lane4-`, `tandem-` and the first line: 987 and 1109, 988 and 1111, 989 and 1110, others found by address | item 1201: no new contradiction; the 0.3 s knock rule was wrong in all four and is corrected here |
| 1202 | ✓ **Would the December timing plan reach the presses that knock?** — done 2027-01-02 (batch 93) | items 580, 624: up to 0.7 degrees less at 3000 to 3800 rpm; item 987: 2400 to 3600 rpm | item 1202: only 12 of 37; most come under 3200 rpm, where the plan hardly acts; highway 59 % |
| 1203 | ✓ **Do some days or tanks knock more than others?** — done 2027-01-02 (batch 93) | knock events by drive at equal rpm and load, same tune | item 1203: no, not since 20.18: the spread over days is what chance gives |
| 1204 | ✓ **Does the knock baseline sink while no fuel burns?** — done 2027-01-02 (batch 94) | item 1200: twice as many flags after a fuel cut, cause inferred; baseline code of item 148 run over a made-up signal | item 1204: yes, within 0.5 s, but a flag needs a signal four times as strong after the cut; possible, not shown |
| 1205 | ✓ **How long is FBKC blind after a press, and what sets it?** — done 2027-01-02 (batch 94) | items 122, 994: about 64 calls or half a second; gate code and logs by engine speed | item 1205: 0.52 s at every rpm; right after it ten times as many steps as later, which explains the knock of item 987 |
| 1206 | ✓ **At which load does the ECU not answer knock at all?** — done 2027-01-02 (batch 94) | FBKC took no step under load 1.0 in the logs, FLKC has its own borders; gate code of both | item 1206: under load 1.0, stock 0.8; the car is at 0.8 to 1.0 longer than over 1.0 |
| 1207 | ✓ **Does a false knock flag ever cost timing?** — done 2027-01-02 (batch 94) | items 609, 1200: flags at light load, one flag can take 1.0 out of FLKC | item 1207: no: 0 of 2,530 flags at light load |
| 1208 | ✓ **Does knock after a press stay behind in FLKC?** — done 2027-01-02 (batch 94) | the 73 press knocks of item 995 and FLKC in the minute after each | item 1207: no; since 20.18a an FLKC step in 1 of 1,315 presses to load 1.3 and more |
| 1209 | ✓ **One set of log channels for the first 20.19g drives** — done 2027-01-02 (batch 94) | open questions of items 224, 1200 and the page docs/first-drives-20.19g.md; size limit of a log request (item 1106 of the lane4 branches) | item 1209: none needed: `logcfg.txt` has them; `scripts/knock_or_noise.py` reads the answer |
| 1210 | ✓ **Can every page made this week be found from docs/README.md?** — done 2027-01-02 (batch 94) | all pages added since 2026-12-30 in this line; links in both directions | item 1210: now yes; 15 of 24 new pages were missing in the index |
| 1211 | ✓ **Do the checks of batches 93 and 94 pass together on the newest files?** — done 2027-01-02 (batch 94) | scripts of items 995 on, all bins of today, all logs | item 1211: all 17 pass; one got a short form |
| 1212 | ✓ **Does load matter for press knock once the seconds after the press are equal?** — done 2027-01-02 (batch 95) | item 995 said load; item 1205 found steps bunch from 0.5 to 1 s; both in one table | item 1212: seconds count (x 7.3), load is not shown (x 1.5, range 0.7 to 3.8); corrects item 995 |
| 1213 | ✓ **Do the cam and tune results hold at equal seconds after the press?** — done 2027-01-02 (batch 95) | items 931, 968, 974, 981 compared knock by tune, cam and gear change without the time after the press | item 1213: yes: 20.18 x 3.2 against the tunes after it (2.0 to 4.9); nothing changes |
| 1214 | ✓ **Do the steps after a press fade with firings or with seconds?** — done 2027-01-02 (batch 95) | noise from a sunk baseline fades with firings (item 1204), a shaking driveline or real knock with time; logs at 1800 to 4500 rpm | item 1212: 24 of 28 early steps come later than a sunk threshold lasts in the emulator |
| 1215 | ✓ **Do the steps after a press go with the shaking of the driveline?** — done 2027-01-02 (batch 95) | engine speed swings in the first second after a press (item 224) in presses with and without a step, same rpm and load | item 1212: no: rpm is no more uneven than in quiet presses |
| 1216 | ✓ **Do the steps after a press come less often with less timing?** — done 2027-01-02 (batch 95) | real knock must; timing at the step against quiet presses at the same rpm, load and seconds | item 1212: cannot be told: 3 events with less timing |
| 1217 | ✓ **What do the steps after a press cost?** — done 2027-01-02 (batch 95) | FBKC 1.4 to 2.8 degrees and how long it stays (item 286); share of presses | item 1217: 1.4 degrees for 2 s about once in two hours; no edit |
| 1218 | ✓ **If they are noise, which number would stop them, and what else does it move?** — done 2027-01-02 (batch 95) | gate code of item 1205: blend, load border, thresholds K of item 59, spread floor | item 1218: float `0x0D2D74`, but no edit advised: a sunk threshold explains few of the steps |
| 1219 | ✓ **Should the scoring scripts count knock by seconds after the press?** — done 2027-01-02 (batch 95) | scripts/score_log.py, scripts/check_19g.py; item 1205 | item 1219: named, not taken out: 3 of 43 incidents |
| 1220 | ✓ **What is different in the presses that knock, at equal seconds?** — done 2027-01-02 (batch 96) | items 995, 1212: timing coming back after the tip-in pull, mixture after the cut, length of the cut, pressure rise, row by row in the first second | item 1220: nothing: all 14 logged figures are as in quiet presses |
| 1221 | ✓ **Which cylinder knocks: a reader for the new counters** — done 2027-01-02 (batch 96) | `KnkCnt1` to `KnkCnt4` in `logs/logcfg.txt` (items 532, 610); counters run on false flags too (item 533) | item 1221: `scripts/which_cylinder.py`; 5 steps show one bad cylinder alone |
| 1222 | ✓ **Are the 20 new logger channels asked for rightly?** — done 2027-01-02 (batch 96) | address, type and scaling of each in `logs/logcfg.txt` against the code that writes the cell; request length | item 1222: yes, all 27; comment on TipCount corrected |
| 1223 | ✓ **Which open points of the old traces are answered by now?** — done 2027-01-02 (batch 96) | 155 "NOT ESTABLISHED" lists in `disassembly/analysis/`, `decoded_labels.json` | item 1223: no open code point that bears on the tune among the 61 read; 140 need a log |
| 1224 | ✓ **What comes just before a knock step on the highway?** — done 2027-01-02 (batch 96) | 69 single steps of item 974; pedal, pressure, timing and rpm in the second before, against other moments of the same drive | item 1224: load rising: 0.3 a minute when steady, 1.9 when it rises fast |
| 1225 | ✓ **Does the page for the first 20.19g drives still hold after items 1205 to 1219?** — done 2027-01-02 (batch 96) | `docs/first-drives-20.19g.md`, `docs/next-steps-with-the-car.md`, `docs/knock.md` | item 1225: yes; two old lines on the next-steps page corrected (check number 739D B4AC) |
| 1226 | ✓ **One page of results of items 956 to 1219** — done 2027-01-02 (batch 96) | item 955 did this for 900 to 954 | item 1226: section "Knock and the rest" in `docs/findings-for-the-tune.md` |
| 1227 | ✓ **Do the checks of batches 95 and 96 pass together?** — done 2027-01-02 (batch 96) | `scripts/trace/run_checks.py` (item 1211) | item 1227: all pass: `scripts/trace/run_checks.py` |
| 1228 | ✓ **Is rising load the one reason behind knock after presses, after shifts and on the highway?** — done 2027-01-02 (batch 97) | items 961, 1212, 1224: knocks a minute by load rise and by place, in one table, where FBKC answers whatever load does | item 1228: part of it after presses, not after shifts; x 2.5 in all driving |
| 1229 | ✓ **Has the engine more timing than its map while load rises?** — done 2027-01-02 (batch 97) | items 709, 909: the load the maps read trails the air; logged timing against the map at the load of the air, steady and rising | item 1229: no extra timing; but up to 4 % lean while load rises fast |
| 1230 | ✓ **Is the mixture lean while load rises on the highway?** — done 2027-01-02 (batch 97) | wideband against FFB with the sensor delay taken out (items 927, 935), steady and rising load at 1.0 to 1.5 | item 1229: lean by 0.8, 2.3 and 3.9 % as load rises faster |
| 1231 | ✓ **Which timing terms react to rising load, and are they on?** — done 2027-01-02 (batch 97) | `0x03F368` and its addends, tip-in pull `[805C]`, `[7BE2]`; whole program with load rising at a held pedal | item 1231: none; confirms item 566 |
| 1232 | ✓ **Does a faster pedal knock more, and how much faster will 20.19g be?** — done 2027-01-02 (batch 97) | item 998 (5 points more plate, 4.4 % more load), presses and roll-ons of all tunes by load rise | item 1232: 2 to 7 % more at mid pedal: cannot be seen |
| 1233 | ✓ **Did the cam edit of 20.18a work through rising load?** — done 2027-01-02 (batch 97) | items 968, 1213, 1224: 20.18 against 20.18a to b by load rise | item 1228: ranges too wide in this band: x 4.4 with load rising, x 6.2 without; the proof stays with items 968 and 1213 |
| 1234 | ✓ **Can the knock signal be expected to rise with load rise?** — done 2027-01-02 (batch 97) | signal model of items 148 and 1218; level follows at 2 % a firing; load rise of 0.1 in 0.3 s | item 1234: only if the signal grows like load to the fourth: noise is less likely |
| 1235 | ✓ **Do the checks of batch 97 pass together, and do the pages agree?** — done 2027-01-02 (batch 97) | `scripts/trace/run_checks.py`, `docs/knock.md`, `docs/findings-for-the-tune.md` | item 1235: 11 scripts pass; two files renamed |
| 1236 | ✓ **Does the knock at load 1.0 to 1.2 come at 14.7, or also when the ECU asks for more fuel?** — done 2027-01-02 (batch 98) | FFB before each step against other rows at equal rise, rpm and tune (items 1224, 1228) | item 1236: 42 of 43 come with more fuel asked for; an earlier open loop would not help |
| 1237 | ✓ **Why is the mixture lean while load rises: late fuel, or fuel that stays on the port walls?** — done 2027-01-02 (batch 98) | injector time against manifold pressure, rising and steady (items 909, 927, 1229) | item 1237: not late: enough is injected, part stays in the port |
| 1238 | ✓ **Is the lean moment deeper with a cooler engine or cooler air?** — done 2027-01-02 (batch 98) | items 927, 1229: by coolant and intake air temperature; fuel on the walls should depend on them | item 1238: deeper with a cold engine (12.5 against 3 %), not with cool air: fits the walls |
| 1239 | ✓ **What would more load-rise fuel do to the lean moment of item 1229?** — done 2027-01-02 (batch 98) | `0x0CBE20` and the Tau tables in the whole program, with the rises seen in the logs (item 927) | item 1239: fills the gap at about 0.04 but stays on too long; not a proposal |
| 1240 | ✓ **The 249 old open points nobody has read again** — done 2027-01-02 (batch 98) | `scripts/trace/old_open_points.py --list left` (item 1223), all traces from before item 215 | item 1240: one: `0x0D29C4` = 438 does work after a cold start |
| 1241 | ✓ **Which of the 140 open points that need a log does the new `logcfg.txt` answer?** — done 2027-01-02 (batch 98) | `scripts/trace/old_open_points.py --list log`, `logs/logcfg.txt`, `docs/car-log-list.md` | item 1241: none; three are worth a second log, the tumble valves first |
| 1242 | ✓ **Does the lean moment also come after a gear change?** — done 2027-01-02 (batch 98) | items 964, 1228, 1229: wideband against FFB in the 1.5 s after a shift | item 1238: 1.4 points leaner than other rises as fast; not the main cause of knock there |
| 1243 | ✓ **Do the checks of batch 98 pass together, and do the pages agree?** — done 2027-01-02 (batch 98) | `scripts/trace/run_checks.py`, `docs/knock.md`, `docs/transient-fuel.md` | item 1243: 9 scripts pass; three pages up to date |
| 1244 | ✓ **Do the car logs show that `0x0D29C4` = 438 works after a cold start?** — done 2027-01-02 (batch 99) | item 1240; logged cold starts with a pedal press, run through the whole program with 438 and with 0 | item 1244: 438 fits within 0.4 degrees, 0 is 6.0 off: confirmed on the car |
| 1245 | ✓ **Knock after a gear change with load not rising: what is different?** — done 2027-01-02 (batch 99) | items 961, 964, 1228: 10 of 14 steps; cam, timing, rpm, mixture, time since the shift, against shifts that did not knock | item 1245: mostly 20.18 and its cam map: 7 steps in 1.2 minutes, 3 in 5.4 since |
| 1246 | ✓ **Does the car knock more at some engine speeds than others at equal load?** — done 2027-01-02 (batch 99) | all steps since 20.18a per 250 rpm, FBKC and FLKC, load 1.0 and more | item 1246: no speed stands out |
| 1247 | ✓ **What does all the knock since 20.18a cost together?** — done 2027-01-02 (batch 99) | FBKC and FLKC of every row since 20.18a, by load; items 1206 and 1217 for parts of it | item 1246: 0.022 degrees on average at load 1.0 and more: no edit against knock is worth it now |
| 1248 | ✓ **Does knock come at the same hills on repeated roads?** — done 2027-01-02 (batch 99) | `docs/drive-routes.md`, `scripts/analysis/route_sort.py`, load rise of item 1224 | item 1248: not enough to say: 6 meet, 3.3 by chance |
| 1249 | ✓ **The old open points that name none of fuel, timing, boost or throttle** — done 2027-01-02 (batch 99) | `scripts/trace/old_open_points.py --list left`, about 180 from before item 215 | item 1249: none |
| 1250 | ✓ **Is the lean moment deeper in one tune than another?** — done 2027-01-02 (batch 99) | items 1229, 1238: 20.17 to 20.19f at equal rise, load, rpm and a warm engine | item 1250: cannot be told; differences under 1 point do not show, and the control failed |
| 1251 | ✓ **Do the checks of batch 99 pass together, and do the pages agree?** — done 2027-01-02 (batch 99) | `scripts/trace/run_checks.py`, `docs/knock.md`, `docs/findings-for-the-tune.md` | item 1251: 9 scripts pass; the control of 1250 failed and is reported |
| 1252 | ✓ **Why do some logged starts of item 1244 fit the program badly with the pedal up?** — done 2027-01-02 (batch 100) | items 236, 1244; clutch by gear and air conditioning on or off in the replay | item 1252: the replay took the throttle for open; with `0xFFFF6254` at 1 the error halves |
| 1253 | ✓ **Why does every second log differ from the rest in the lean moment (the control that failed in item 1250)?** — done 2027-01-02 (batch 100) | item 1250: way out and back, warm-up, road, tune | item 1253: five long logs; with at most 300 rows a log the control holds |
| 1254 | ✓ **Which number adds load-rise fuel on a cold engine only, and how much driving would it touch?** — done 2027-01-02 (batch 100) | item 1238, `0x0AD810`, `0x0AD82C`; minutes by coolant | item 1254: `0x0AD810`; 7 of 1,867 minutes would feel it, not worth an edit |
| 1255 | ✓ **What does 20.19g change in a cold start against 20.19f?** — done 2027-01-02 (batch 100) | logged cold starts through both programs | item 1255: only the halved tip-in pull and less fuel after a cut |
| 1256 | ✓ **The eight RAM cells of the old open points that still have no record** — done 2027-01-02 (batch 100) | `0xFFFF94AD`, `78A7`, `78A8`, `9680`, `9685`, `1289`, `1290`, `1298` | item 1256: all eight have a record; none can be used for the tune |
| 1257 | ✓ **Does idle with the air conditioning on change with 20.19g?** — done 2027-01-02 (batch 100) | item 1252; warm idle in the whole program, `[5BE3]` on and off, 20.19c, f and g | item 1255: the same in 20.19c, f and g, air conditioning off and on |
| 1258 | ✓ **Can old logs tell when the air conditioning was on?** — done 2027-01-02 (batch 100) | item 1252: timing at warm idle with both states | item 1258: yes at a warm idle: airflow under 4.35 g/s off, over 4.75 on |
| 1259 | ✓ **Do the checks of batch 100 pass together, and do the pages agree?** — done 2027-01-02 (batch 100) | `scripts/trace/run_checks.py`, `docs/transient-fuel.md`, `docs/findings-for-the-tune.md` | item 1259: 9 scripts pass; two pages up to date |
| 1260 | ✓ **Does the replay fit ordinary warm drives better with the throttle-closed byte held?** — done 2027-01-02 (batch 101) | items 461, 1252; ten pieces of 120 s from five warm drives | item 1260: only standing or crawling with the pedal up; driving does not change |
| 1261 | ✓ **Which earlier findings rest on the replay with the pedal up, and do they stand?** — done 2027-01-02 (batch 101) | items 461, 462, 464, 477, 494, 534, 540 and the finding of item 1252 | item 1260: all stand: nothing moves with the pedal down or at speed |
| 1262 | ✓ **Does the car knock more with the air conditioning on?** — done 2027-01-02 (batch 101) | item 1258: stretches between two idles of the same state, July and August | item 1262: too little data: 2 steps in 6 minutes on, 1 in 1 off |
| 1263 | ✓ **Is the warm idle mixture different with the air conditioning on?** — done 2027-01-02 (batch 101) | item 1258: AFC, AFL and wideband in both groups | item 1263: trim about 5 to 7 % lower with it on, timing the same; compare off with off |
| 1264 | ✓ **Do the four lines of the night still fit together?** — done 2027-01-02 (batch 101) | `scripts/check_lines.py` with the newest branches | item 1264: yes; about 77 double names, one real contradiction, settled |
| 1265 | ✓ **Does the first-drive page need anything from items 1239 to 1262?** — done 2027-01-02 (batch 101) | `docs/first-drives-20.19g.md`, `docs/next-steps-with-the-car.md` | item 1267: a warm idle to compare with and the air conditioning rule added |
| 1266 | ✓ **Do idle timing and idle airflow after the 20.19g flash have a fair "before"?** — done 2027-01-02 (batch 101) | item 1258: warm idle of 20.19c, e, f with the air conditioning off | item 1263: 20.19e, air conditioning off: timing 11.9, airflow 3.77 g/s, plate 1.98 %, AFL +1.6 % |
| 1267 | ✓ **Do the checks of batch 101 pass together, and do the pages agree?** — done 2027-01-02 (batch 101) | `scripts/trace/run_checks.py`, `docs/findings-for-the-tune.md` | item 1267: 8 scripts pass; two pages up to date |
| 1276 | ✓ **Can one command read a new log and give the short answer first?** — done 2027-01-02 (batch 102) | `check_19g.py`, `check_car.py`, `score_log.py`, `knock_or_noise.py`, `which_cylinder.py`, item 1263 | item 1276: yes: `scripts/after_a_drive.py`, about 15 lines on top |
| 1277 | ✓ **Which channels can still go into every log at no cost in time?** — done 2027-01-02 (batch 102) | item 610: 71 of 84 bytes, 75 take the same time; items 901, 938, 1252, 1258 | item 1277: air conditioning, throttle closed, neutral, clutch; 75 of 84 bytes, same speed |
| 1278 | ✓ **Why does the check of the car log list fail since groups K to N?** — done 2027-01-02 (batch 102) | `scripts/trace/emu_car_log_list.py` L3 | item 1277: it could not read several items for one cell, and three item numbers were wrong; both repaired |
| 1279 | ✓ **Do the first-drive pages name the one command?** — done 2027-01-02 (batch 102) | `docs/first-drives-20.19g.md`, `docs/next-steps-with-the-car.md` | item 1283: yes, both |
| 1280 | ✓ **Does the one command read the new channels right?** — done 2027-01-02 (batch 102) | a copy of an old log with the columns added from rules | item 1276: 95 % and more right, 5 % and less turned round |
| 1281 | ✓ **Does the ECU routine accept the longer request?** — done 2027-01-02 (batch 102) | `scripts/trace/emu_log_request_limit.py`, `logcfg_types.py`, `log_request_time.py` | item 1277: yes: 75 bytes, one byte each, 34.7 ms |
| 1282 | ✓ **Do the four lines still fit together?** — done 2027-01-02 (batch 102) | `scripts/check_lines.py` | item 1283: numbers, rows and files fit; only names clash |
| 1283 | ✓ **Do the checks of batch 102 pass together?** — done 2027-01-02 (batch 102) | `scripts/trace/run_checks.py` | item 1283: 8 scripts pass |
| 1268 | ✓ **Why is the warm idle trim lower with the air conditioning on?** — done 2027-01-02 (batch 103) | open point of item 1263; `0x027032` and the logs of 20.18a to 20.19f | item 1268: not vapour, heat or pulse length; the airflow reading is what is left |
| 1269 | ✓ **Do the radiator fans change the airflow reading or the trim at idle?** — done 2027-01-02 (batch 103) | items 988, 1258: coolant falling or rising, air conditioning off | item 1269: no: airflow +0.02 g/s, trim 0.0 % |
| 1270 | ✓ **What will a warm idle read with the airflow curve of 20.19g?** — done 2027-01-02 (batch 103) | logged sensor volts of 20.19c, e and f through both curves | item 1270: the same as now: 3.8 g/s off, about 5.5 on |
| 1271 | ✓ **Does the air conditioning rule of item 1258 hold in 20.19g?** — done 2027-01-02 (batch 103) | the same volts; limits 4.35 and 4.75 g/s | item 1270: yes, with the same limits |
| 1272 | ✓ **Which lines of CLAUDE.md are out of date after items 900 to 1270?** — done 2027-01-02 (batch 103) | `CLAUDE.md` against the corrections of this line of work | item 1275: two sentences, with their replacements, listed for the owner |
| 1273 | ✓ **Is an airflow edit for idle worth making?** — done 2027-01-02 (batch 103) | items 1263, 1268 to 1270 | item 1269: no: closed loop holds idle and the cause is not known |
| 1274 | ✓ **Do the four lines still fit together at the end of the night?** — done 2027-01-02 (batch 103) | `scripts/check_lines.py`, `scripts/trace/names_that_clash.py` | item 1275: numbers, rows and files fit; only names clash |
| 1275 | ✓ **Do the checks of batch 103 pass together, and do the pages agree?** — done 2027-01-02 (batch 103) | `scripts/trace/run_checks.py`, `docs/findings-for-the-tune.md` | item 1275: 7 scripts pass; lines for CLAUDE.md listed |
| 1292 | ✓ **What in a log means stop and look, and can a script find it?** — done 2027-01-02 (batch 105) | limits of `docs/next-steps-with-the-car.md`, items 358, 545 | item 1292: yes: six alarms, shown first by `after_a_drive.py` |
| 1293 | ✓ **How often did that happen in 2026?** — done 2027-01-02 (batch 105) | all logs of 20.15 to 20.19f | item 1292: since 20.18a knock 0.3 and lean 0.2 an hour; before 3.6 and 4.2 |
| 1294 | ✓ **Does the one command show it first?** — done 2027-01-02 (batch 105) | `scripts/after_a_drive.py` | item 1292: yes, first |
| 1295 | ✓ **Does each alarm fire when it should, and only then?** — done 2027-01-02 (batch 105) | a calm log made by rule, each one put in and just missed | item 1292: six of six, none false |
| 1296 | ✓ **Was the boost of 8-8 over its target?** — done 2027-01-02 (batch 105) | `docs/tune-state.md`, the target of 20.19c | item 1292: as asked: that tune asked for about 22 psi |
| 1297 | ✓ **Does the first-drive page name the alarms?** — done 2027-01-02 (batch 105) | `docs/first-drives-20.19g.md` | item 1299: yes |
| 1298 | ✓ **Do the four lines still fit together?** — done 2027-01-02 (batch 105) | `scripts/check_lines.py` | item 1299: numbers, rows and files fit; only names clash |
| 1299 | ✓ **Do the checks of batch 105 pass together?** — done 2027-01-02 (batch 105) | `scripts/trace/run_checks.py` | item 1299: 5 scripts pass |
| 1284 | ✓ **Does the clutch slip under load?** — done 2027-01-02 (batch 104) | all logs of 2026: rpm per mph at high and low load, 3rd to 5th gear | item 1284: no: 0.4 % at most, no trend |
| 1285 | ✓ **Does the turbo come up as fast as it did?** — done 2027-01-02 (batch 104) | presses over 40 % pedal from 2200 to 3600 rpm, by tune group | item 1285: the same in August as in May; too few presses since November |
| 1286 | ✓ **How long does the engine take to warm up?** — done 2027-01-02 (batch 104) | every start under 80 F coolant | item 1286: about 8 minutes idling, 4 driving |
| 1287 | ✓ **Why did the warm-up of 12-31 take 21 minutes?** — done 2027-01-02 (batch 104) | coolant every two minutes against other cold starts | item 1286: it idled in 36 F air; no sign of a bad thermostat on the road |
| 1288 | ✓ **Is it better to idle or to drive off?** — done 2027-01-02 (batch 104) | the starts of row 1286 | item 1286: drive off gently: twice as fast |
| 1289 | ✓ **Do the results pages name the health of the car?** — done 2027-01-02 (batch 104) | `docs/findings-for-the-tune.md` | item 1291: yes, one line |
| 1290 | ✓ **Do the four lines still fit together?** — done 2027-01-02 (batch 104) | `scripts/check_lines.py` | item 1291: numbers, rows and files fit; only names clash |
| 1291 | ✓ **Do the checks of batch 104 pass together?** — done 2027-01-02 (batch 104) | `scripts/trace/run_checks.py` | item 1291: 6 scripts pass |
| 1300 | ✓ **What caused each of the lean moments since 20.18a?** — done 2027-01-02 (batch 106) | `scripts/alarms.py` on the logs of 20.18a to 20.19f (item 1292) | item 1300: five of eight are real; three are mostly the delay of the wideband; load rising fast in six, no cause in two |
| 1301 | ✓ **What did the deep knock steps since 20.18a have in common?** — done 2027-01-02 (batch 106) | the same, kind knock (item 1292) | item 1300: 9 of 13 come within 2.5 s of a closed pedal, 16 % of the time; rpm, air and mixture do not join them |
| 1302 | ✓ **Why does the idle airflow read differently with the air conditioning on?** — done 2027-01-02 (batch 106) | item 1268: vapour, heat and pulse length are ruled out | item 1302: settled: the airflow curve of the tune is 8 % over the stock shape at 1.36 V, where the air conditioning puts idle, and level at 1.28 V; through the stock shape the difference goes from -5.0 to +0.2 % |
| 1303 | ✓ **Is the drop in lean and knock moments after 20.18 the tune or the season?** — done 2027-01-02 (batch 106) | hits an hour at like intake air and load, 20.15 to 20.18 against later | item 1301: the car, not the season: knock a seventh at equal air and load; July alone 12 in 37 min against 3 in 126; lean fell too, with a wide range |
| 1304 | **Would the alarms have missed anything the log reviews found?** (batch 106) | the findings in `docs/tune-state.md` for the logs of 2026 against `scripts/alarms.py` | missed ones, and whether a limit should change |
| 1305 | **Which limits of `scripts/alarms.py` does the ECU itself act on?** (batch 106) | items 358, 418; the chosen limits of item 1292 | per alarm: the ECU limit and what it does then |
| 1306 | **Do the scripts of the night pass on the joined lines?** (batch 106) | the newest branches of all lines joined in a scratch folder, `scripts/trace/run_checks.py` | pass or fail per script |
| 1307 | **Do the checks of batch 106 pass together?** (batch 106) | `scripts/trace/run_checks.py` | one line that says what was run and passed |

Rows 9 to 16 are batch 8, added 2026-12-26, and rows 17 to 24 are batch 9, added 2026-12-28, under this heading because the
overnight job reads this table. They are leads from the census and earlier items' open points, not findings: if a row's premise
is wrong or already settled, say so and tick it.
Batch 93 goes on with rows 1200 to 1203 (items from 1200) because rows 800 to 999 belong to other lines of work.
Rows 1 to 5 were decoded twice, on two branches merged 2026-12-28; item 215 says where the two reads differed.

**Logs that settle more than a trace** (each from key-on): `0xFFFF6252`, `0xFFFF6254`, `0xFFFF2170`,
`0xFFFF844E` through the first pedal press (#15); `0xFFFF6790`, `0xFFFF679C` beside RPM on a roll-on and a lift
(item 133); `0xFFFF6155`, `0xFFFF60AC` (item 132); `0xFFFF7C18`, `0xFFFF9FAA` (item 131); `0xFFFF7FBC`,
`0xFFFF6BE5` on a cold start (items 111, 128); `0xFFFF73B4` beside FFB through tip-ins (#12); a cold start
with `0xFFFF8E7E`, `0xFFFF8E66`, `0xFFFF8E65`, `0xFFFF8E68` (#9).

Run it as a FRESH workflow with these targets. (Cluster 1 was done by one reader in the session of 2026-12-19;
it has had no second reader and no audit. `0xFFFF8D4C`, the motor command in percent, joins the log list.)

## Rules this part adds

* **Count functions, not lines.** A line total cannot tell a pool word from an
  instruction; 2,527 of the old "traced" lines were pool words.
* **`[TRACED]` on a function label means the address was mentioned.** 336 of 489
  have no body on file. Check `traced_pct` in the census before leaning on one.
* **A `bra` out of a function is a call.** 387 functions are entered only that way.
* **No reference is not no function.** 170 functions have no static reference.
* **Do not regenerate shared maps while a batch is running.** Agents read
  `function_census.json`. The same goes for the emulator, `desc_types.py` and
  `fn_dump.py`: change them between batches, then re-run every `scripts/trace/emu_*.py`.
* **A descriptor's typecode byte is only meaningful to the typed wrappers.** 48
  records consumed by fixed-type wrappers carry a dead byte; `desc_types` reads
  `disassembly/maps/fixed_type_records.json` for them (item 106).

---

# Part 2 — the table programme (written 2026-08-19)

> The percentages in the next block are superseded by Part 1 and corrections item
> 105: code is 572,310 bytes, and 5.5% of it is traced. The table counts stand.

## Where we actually are

```
image 1,048,576 B   code 42.4%   float_data 37.7%   rom_hole 18.6%

code decoded in Ghidra          ~100%   (automatic, given SH-2A — means nothing alone)
code traced and byte-verified     8.1%   (18,099 instructions)
table descriptors decoded         1,094
  ...named by a definition          147
  ...unnamed                        947
data bytes claimed by nobody      79.4%
```

**Fully disassembled, barely analysed.** The verified 8% sits almost entirely in
knock, fuelling, CL/OL and the scheduler — the right places, but it means most of
this ROM has never been read.

## The measured hit rate — read this before committing effort

Two slices, 198 tables triaged:

| slice | tables | flat/inert | diagnostic | mechanisms found | *useful* levers |
|---|---|---|---|---|---|
| RPM × load | 41 | 14 (34%) | 11 | 1 (thermal-lag model) | 0 confirmed |
| coolant axis | 157 | 66 (42%) | 37 | 1 (staged decay bank) | 0 — inert above 40 °C |

**Roughly 40% of unnamed tables are flat, and a further ~25% are OBD
diagnostics.** Two full mechanism traces produced zero confirmed tuning levers —
one model is unnamed pending a single unchased consumer, the other turned out
inert in the regime the car runs in.

That is not a reason to stop. It *is* a reason to **triage broadly before
decoding deeply** — the triage is cheap and the deep dives are not.

---

## Phase 0 — build the tool — **DONE 2026-08-19**

`scripts/mapping/table_triage.py`. One row per unnamed descriptor:

```
address | dim | cell type | shape | scale/bias | data min/max | FLAT?
axis addresses + axis NAME where the axis is shared with a defined table
consumer call sites | RAM touched near each | subsystem guess
```

Everything in that row is already proven mechanical. Two details that must be
carried over or the output is wrong:

* **Join on the DATA pointer only.** Definitions point at data, never at
  descriptor records. Including the axis pointer undercounts the unnamed set by
  161 (item 87).
* **Axis identity is free where an axis array is shared with a named table.**
  158 unnamed tables have one; 157 share the *Coolant Temperature* axis. This is
  ground truth from the XML and beats any breakpoint heuristic — a naive
  classifier calls the 4–80 g/s mass-airflow ladder a temperature axis.

## Phase 1 — triage all 947 — **DONE 2026-08-19**

```
python scripts/mapping/table_triage.py --json disassembly/maps/table_triage.json
python scripts/mapping/table_triage.py --live --json disassembly/maps/table_triage_live.json
```

| | predicted | **actual** |
|---|---|---|
| named by a definition | — | 147 |
| scanner artefacts | ~11 | **14** |
| unnamed, triaged | 947 | **936** |
| flat (inert as shipped) | ~380 | **383** (41%) |
| diagnostic | ~240 | **109** |
| **live and non-diagnostic** | ~330 | **472** |
| axis identity free from a shared axis | 158 | **158** |
| with a direct call site | — | 828 |

The flat prediction was almost exact; the diagnostic share was overestimated
because the first two slices happened to land in diagnostic-heavy regions.

## Phase 2 — rank, do not sweep — **SHORTLIST PRODUCED**

The classifier uses **two independent signals**, both hints, never
identifications, and the row records which one fired (`matched_by`):

1. **GBR base of the enclosing function** — strongest of the three. Nearly every
   function sets GBR from a literal, and the repo already labels those bases with
   a subsystem prefix (`gbr_adc_`, `gbr_io_`, `gbr_diag_`, `gbr_tim_`,
   `gbr_fuel_`, `gbr_afc_`, `gbr_sched_`), so mapping the prefix is mechanical.
   **When this disagrees with the RAM signature, prefer it** — item 94 is the
   worked example, where the RAM said boost/MAP and the GBR said ADC/IO and the
   GBR was right.
2. **RAM signature** — a workspace base or subsystem variable near the call site. Discriminating addresses only: `ect_current`, `rpm_current`,
   `vehicle_speed_kmh` and `ect_gated_c` are the four commonest RAM references in
   the corpus and classify nothing, so they are deliberately excluded.
3. **Consumer code region** — which 4KB block the call site lives in. Only regions with a decoded anchor function
   are listed, and each carries its anchor so the claim is auditable.

Widening the signatures on 2026-08-19 (first pass → second pass):

| | first | **widened** |
|---|---|---|
| unassigned (all rows) | 658 | **357** |
| correctly caught as diagnostic | 109 | **204** |
| live, non-diagnostic | 472 | **400** |
| live rows still unassigned | 399 | **211** |

The live count *fell* because 95 more tables were correctly recognised as
diagnostics and dropped — a better result than a bigger list.

### The live set, by hint

```
transient fuel 31 | ADC/IO 29 | AFC/AFL trim 22 | knock 18 | scheduler 16
ignition timing 12 | evap 12 | base fuelling 10 | throttle/pedal 9 | FLKC 9
CL/OL 8 | OL enrichment/thermal 6 | boost/MAP 5 | idle 2 | unassigned 211
```

**132 sit in a subsystem that actually gets tuned**; 57 are infrastructure
(ADC/IO, scheduler, evap) and can wait; 211 remain unclassified — a gap in the
signature list, not evidence the tables are uninteresting.

**947 → 132 worth reading.** Work from
`disassembly/maps/table_triage_live.json`.

Sanity check that the tool finds real things: it independently re-surfaced every
cluster traced by hand — the `0xAC818`/`0xAC840` coolant decay rates (item 88),
the `0xAD960` thermal-lag model (item 89), `0xAE284`/`0xAE290` in the knock
detector (item 82), and `0xAD8D4`/`0xAD90C`, the CL Fuelling Target Comp
siblings (items 70, 83).

### Biggest unexamined candidates

| descriptor | shape | range | status |
|---|---|---|---|
| `0xAB03C` | 2-D uint8 31×15 | 0 … 100 | **DONE, item 94 — MAP rationality monitor, a diagnostic. Not a lever.** |
| `0xAA850` | 2-D uint16 29×11 | 0 … 1045 | GBR `gbr_io_5C24` → ADC/IO |
| `0xAB288` | 2-D uint16 13×13 | 0.053 … 1.0 | GBR `ratio_0to1_69F0` |
| `0xAAD08` / `0xAAD24` | 2-D uint16 6×11 | 7 … 261 / 1.4 … 331 | GBR `FFFF6118` → ADC/IO |
| `0xAD054` | 1-D uint16 ×16 | 0 … 29000 | GBR `FFFF787E` → AFC/AFL trim |

> **`0xAB03C` is the cautionary tale for this whole programme.** It was the
> largest and most promising-looking unexamined table, its consumer touched
> `manifold_pressure_map`, and it turned out to be an OBD rationality monitor.
> Size and an evocative neighbour are not evidence.

### To widen further

Add to `RAM_SIGNATURES` or `CODE_REGIONS` in the tool. The productive move is
**code regions**, since it needs only one decoded anchor per region rather than a
list of variables. The largest unclassified consumer regions are `0x0BB000`,
`0x08E000`, `0x012000`, `0x019000`, `0x025000` and `0x055000` — one anchor
function decoded in each would classify roughly 60 more tables.

## Phase 3 — deep-dive, one cluster at a time — **NEXT**

Only now decode consumers. The sequence that worked on both clusters today:

1. find the consumer (resolve every PC-relative `mov.l` against every aligned
   occurrence of the descriptor address — catches pointer-table dispatch too);
2. read the RAM near the call site for a subsystem;
3. decode the consumer to the **output store**, not just to the lookup;
4. **read the clamp and limit constants before calling anything a lever.**

Step 4 is what matters. It killed two hypotheses today — the coolant fractions
(flat 0.900 above 40 °C) and the second thermal trip (thresholds at 10000.0
against a quantity that maxes at 1138). It is the same rule that caught
`0xAD258` and `0xD2D48`.

---

## Standing rules — each of these cost something today

**On claims**

* **Read the data before arguing from shape.** The eight coolant fractions
  *looked* exactly like a wall-wetting term; the curve values retired that in one
  command. Raise the hypothesis and check it in the same pass.
* **Don't trust a label's provenance.** "Auto-generated" is not a synonym for
  unreliable — the pattern-scan flag-reader names were right and the hand-written
  "helper" names were wrong (item 92). Judge by whether the bytes support it.
* **A family premise is worth testing before individual labels.** One test
  retired 106 labels (item 91); the alternative was 106 individual decisions.

**On derived numbers**

* **Key on parsed values, never on strings.** `0x0000E774` vs `0xE774` gave a
  conflict count of 91 instead of 118. Joining on the wrong pointer gave 786
  unnamed instead of 947. Both were reported before being caught.
* **Re-derive counts after any change**, and state which measurement a number is
  — "descriptors", "entities" and "bytes" are three different denominators, and
  the 3,078 `UNMAPPED` entities are all RAM, not tables.

**On the Ghidra script**

* **Check whether an address already has a label before adding one.** 13 of the
  118 conflicts got there that way in a single session.
* **Keep the pre-existing name unless a byte-level trace positively contradicts
  it.** Twice the older name turned out to be right.
* **Match on the parsed address when editing the file.** The same address appears
  as `0xAD090`, `0x0AD090L`, `0x000AD090`, `0x00E5ECL`; text-keyed edits have
  silently missed labels four times.
* **Labels are additive.** Removing a `labelComment` call does not unlabel
  anything already imported — run `RetireStaleLabels.java` first, then the
  importer.

---

## What NOT to spend time on

* **The remaining 72 label conflicts.** Both bulk families and the `desc_*` group
  are resolved; what is left is ~25 harmless synonym pairs (both names correct —
  nothing is misleading) and ~10 genuinely contradictory ones needing a full
  trace each. Low return.
* **Naming tables from subsystem hints.** The hint comes from RAM near the call
  site, and several of those RAM labels are themselves guesses. 48 invented
  `Map Switching *` names are the cautionary tale.
* **Flat tables, as levers.** Flat ≠ available. `0xAD258` and `0xD2D48` are both
  flat *and* feed multipliers separately clamped to zero.

## Open threads worth picking up, in order

> **All five are answered (item 549, 2026-12-31); kept for the record.** 1: items 95 and 409. 2: items 86 to 89, 369, 370. 3: `[7F48]` is the base timing map alone, `[7E90]` the final timing. 4: item 148. 5: item 372, the fault log; nothing in the ECU reads it.

1. **`byte[0xFFFF79FC]`** — the 930.0 trip flag's consumer. One trace converts
   the thermal-lag model from a strong inference into an identification, and it
   is the single highest-value unchased item.
2. **Phase 0 + Phase 1** — the tool and the full 947-table triage. Cheap, and it
   makes every later decision better.
3. **`0xFFFF7F48` / `0xFFFF7E90`** — the two unidentified terms of the knock mix
   that feeds that model.
4. **Knock estimator RAM** — `0xFFFF80FC` (deviation-estimator gain),
   `0xFFFF8100`/`0x8104` (filter coefficients). These set how fast the knock
   baseline tracks, which is the other half of the sigma lever from item 82.
5. **The event-queue drain side** — `0xFFFF2060`/`0xFFFF2064`. Would show whether
   the 5-slot ceiling is ever approached. Curiosity, not a lever.
