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
| 382 | ✓ **The cam of 20.18a put back at load 1.0 to 1.3** — done 2026-12-31 (batch 54) | the two intake cam maps, `[9244]`, `[7E90]`, `[73B0]` | item 568: 28 cells in each of the two cam maps, load 0.95 to 1.35 and 1500 to 3600 rpm; the cam target goes down by up to 3.9° and nothing else in the program moves. Keep ready for the first warm days; on the car it costs well under 1 point of pedal (item 611; this said 2 to 4) |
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
| 421 | ✓ **Cam step between 2300 and 2600 rpm in the December plan** — done 2027-01-01 (batch 60) | cam target, cam control, cam codes (items 127, 140) | item 612: answered for 20.19g, which has the step: no change in timing or fuel, no code; the cam is 2.3° behind at most, in 1st gear |
| 422 | ✓ **How far learned fuel really moves with the season** — done 2027-01-01 (batch 60) | logged AFL by airflow cell, July to December (items 116, 602) | item 613: about 4 points from August to November; 1 to 2 points of the local error reach 12 to 23 g/s and closed loop takes them out |
| 423 | ✓ **More fuel than airflow: 6 % in, up to 7.6 % out** — done 2027-01-01 (batch 60) | pulse formula of item 115, light load, 8 to 10 g/s | item 614: the stock table "Per Injector Pulse Width Compensation" adds the rest; nothing to edit |
| 424 | ✓ **A less sensitive knock detector** — done 2027-01-01 (batch 60) | factor `0x0D5C5C`, floor `0x0AE290`, signal sizes (items 59, 148, 596) | item 615: factor +20 % trips by itself 4 to 11 times less, but loses most single knocks of 1.5 times the normal signal; log KnkSig and KnkThr first |
| 425 | ✓ **Open points of items 595 to 603** — done 2027-01-01 (batch 60) | docs/corrections.md, docs/next-steps-with-the-car.md | item 616: three settled; a full pedal pull with 20.19f or g looks like one with 20.19e; the rest needs the car |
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
| 466 | ✓ **What each table of ECUFlash moves, and how much** — done 2027-01-01 (batch 65) | 316 tables and numbers with a definition, 20.19e, eight situations | item 662: 85 of 316 tables move something in eight situations; page `docs/what-each-table-moves.md` |
| 467 | ✓ **The same with the Cruise maps in use** — done 2027-01-01 (batch 65) | tumble valves closed (`[90A8]` = 0), light load | item 663: with the valves shut only the Cruise maps act (27 tables), no Non-Cruise map moves anything |
| 468 | ✓ **The same with a cold and a half-warm engine** — done 2027-01-01 (batch 65) | starts at 0 and 50 °C, driving at 40 °C coolant | item 664: driving at 40 °C needs no table of its own; starts use cranking table A, three after-start tables and idle speed target A |
| 469 | ✓ **What the knock control tables move** — done 2027-01-01 (batch 65) | 22 tables of "Ignition Timing - Knock Control", one knock put into the whole program (tool of item 632) | item 665: six of the 22 act on a knock event directly; the other 16 are limits, borders and delays not reached by six knocks |
| 470 | ✓ **The same in 1st and 5th gear, at the rev limit and at top speed** — done 2027-01-01 (batch 65) | tables by gear, rev limit, speed limits | item 666: only Speed Limiting B, the rev limit and two tip-in numbers are special; 1st and 5th gear use the same tables; the throttle closes to a third between 141.6 and 142.8 mph |
| 471 | ✓ **What the fuel learning tables move** — done 2027-01-01 (batch 65) | "Fueling - AF Correction / Learning" and "Closed Loop", a lasting sensor error of some percent | item 667: in 40 s only the ordinary fuel, airflow and target tables steer AFC and AFL; the learning limits and ranges are not reached |
| 472 | ✓ **Tables that moved nothing anywhere: why** — done 2027-01-01 (batch 65) | rest of rows 466 to 471 minus `docs/tables-without-effect.md` | item 668: 82 of the 175 act on something not watched (dead time, cylinders 2 to 4, gear, fan, knock borders); 93 changed no cell in 17 situations: limits and states not reached |
| 473 | ✓ **Which table for which effect** — done 2027-01-01 (batch 65) | results of rows 466 to 471 | item 669: page `docs/which-table-for-which-effect.md`: 17 outputs by situation, strongest table first |
| 474 | ✓ **Starts in the whole program lacked the after-start fuel: which findings change?** — done 2027-01-01 (batch 65) | `scripts/trace/whole_car.py`, `emu_idle_whole_program.py`, items 485, 496, 512, 564, 650, 652, 658 | item 661: the ECU loads after-start fuel only while the cranking flag is 1, and the program had it pinned at 0: starts were 1.1 AFR off the logs, now 0.4. Item 650's "17 % at 0 °C" is really 1 to 2 %; the other start findings stand |
| 475 | ✓ **What else does the whole program hold still?** — done 2027-01-01 (batch 66) | `NORMAL` in `scripts/trace/log_replay.py` (17 cells) and what `whole_car.Car`, `Knock`, `Idle` pin on top | item 670: no other held cell hides a finding: 13 change nothing when let go, the rest are unconnected switches and sensors held at their healthy value |
| 476 | ✓ **The tables that changed nothing, in the states not run so far** — done 2027-01-01 (batch 66) | 93 tables of item 668; low IAM, a sensor fault, launch control at a standstill, neutral, clutch lift, hot intake air | item 675: 34 of the 93 act once their state is reached (low IAM, bad knock cells, launch, clutch lift, rolling to a stop); 59 still change nothing |
| 477 | ✓ **The second in which the two map sets blend** — done 2027-01-01 (batch 66) | `[90A8]` between 0 and 1, all Cruise / Non-Cruise pairs of 20.19e | item 671: the mix is a straight line over 1.0 s; in 20.19e both sets give the same result, so nothing steps; stock moves timing up to 17 degrees in steps of 0.2 |
| 478 | ✓ **How knock values come back** — done 2027-01-01 (batch 66) | FBKC, FLKC and IAM after the last knock, several minutes; advance values, delays and limits of the 22 knock tables | item 677: one knock: 2.2 s (FBKC) or 3.6 s (FLKC); three: 9.4 s; thirty: FLKC 44 s, IAM 56 s. The advance delay and advance step of each correction set it, in proportion |
| 479 | ✓ **The tables at altitude** — done 2027-01-01 (batch 66) | outside pressure 600 to 690 mmHg, same situations as item 662 | item 672: no table acts only at altitude; duty reaches 80 % at 3200 rpm from 690 mmHg on; above 5000 rpm the boost target falls to 16.5 psi at 690 and 13.6 at 600 mmHg |
| 480 | ✓ **Do two edits add up?** — done 2027-01-01 (batch 66) | pairs of the strongest tables of item 669, each alone and together, and half steps | item 676: yes for timing, load, injector, cam and boost target; 113 of 132 pairs add up within 15 %; not near a limit: in the pedal map 2.5 % gives 5 points of plate and 5 % gives 48, because the plate map jumps from about 54 to 102 at the torque cap |
| 481 | ✓ **Which cells of the main maps the logs use** — done 2027-01-01 (batch 66) | raw 20.19 to 20.19g logs; timing, open loop fuel, boost target, cam, airflow curve | item 673: page `docs/cells-used-in-logs.md`: 70 of 306 timing cells were used for 10 s or more in 16 hours; of the ten that 20.19g changes only four, 11 to 13 s each |
| 482 | ✓ **One command that says what a new file changes on the running engine** — done 2027-01-01 (batch 66) | two ROM files, all situations of items 662 to 667 | item 674: `python3 scripts/compare_on_engine.py OLD NEW`: changed tables, 132 steady points, 17 situations, all edits together and one by one, in 4 minutes |
| 483 | ✓ **The step in the throttle plate map at the torque cap, in the logs** — done 2027-01-01 (batch 67) | "Target Throttle Plate Position" ratio 0.99 to 1.0; RQTQ, pedal and throttle in the 61 raw logs | item 678: 94 crossings in 16.3 h, 75 of them short pedal stabs as in downshifts; over 2800 rpm always at 75 % pedal or more; no hunting at the step found |
| 484 | ✓ **The tables at the points the car really uses** — done 2027-01-01 (batch 67) | the five most used points of `docs/cells-used-in-logs.md`, light pedal as logged | item 679: at 7 to 8 % pedal only the Cruise maps act, at 18 % pedal only the Non-Cruise maps; the emulated timing is within 0.4 degrees of the logs at all seven points |
| 485 | ✓ **What each revision changed on the running engine** — done 2027-01-01 (batch 67) | all files of `rom/` from 20.8 to 20.19g, `scripts/compare_on_engine.py` | item 685: 18 of 20 steps move something; biggest: 20.18a cam down up to 11.8 degrees, 20.16/20.17 boost target, 20.18 airflow curve, 20.19 timing up to 2.5 degrees up; page docs/what-each-revision-changed.md |
| 486 | ✓ **How steep the throttle is against the pedal** — done 2027-01-01 (batch 67) | pedal map, plate map, idle adder; 1600 to 4400 rpm, 0 to 100 % pedal; stock, 20.19e, 20.19g | item 680: 20.19e: 0.6 to 0.9 plate points per 1 % pedal from 0 to 25 %, where stock has up to 1.7; the steepest part left is the step near 75 %; the old cliff at 16.5 % pedal is gone |
| 487 | ✓ **Steep places in the finished timing** — done 2027-01-01 (batch 67) | base timing plus knock advance and compensations, as the program works them out, 20.19e and 20.19g | item 681: load 0.5 to 0.6 at every rpm, about 3 degrees per 0.1 load with warm intake air: base map and intake air correction meet there; nothing steep against rpm; 20.19g adds none |
| 488 | ✓ **Does the comparison command catch a bad edit?** — done 2027-01-01 (batch 67) | `scripts/compare_on_engine.py`, `scripts/check_tune.py`; files with a planted mistake in memory | item 684: all eight planted mistakes are noticed, but only by both commands together; a dent in the plate map is seen only by the engine run, a forgotten twin or self-test table only by check_tune |
| 489 | ✓ **The tables in a hot restart** — done 2027-01-01 (batch 67) | start at coolant 90 C and intake air 60 C, whole program | item 683: same tables as in a cold start; 9.4 to 10.5 is asked for in the first 5 s from about 80 C coolant up, in stock too and in the logs; intake air changes nothing in the start |
| 490 | ✓ **The last unread functions outside the lock code** — done 2027-01-01 (batch 67) | `0x0262BE`, `0x099E64`, `0x001DE0`, `0x001D7C`, `0x003B2A` | item 682: nothing outside the lock code is unread: 107 of the 109 are anti-theft or access lock, left alone on purpose; 0x003B2A was named in item 455 |
| 491 | ✓ **Where the tables end against what the car does** — done 2027-01-01 (batch 68) | axis ends of every defined table; the logs of 20.19c, e and f | item 686: no map that matters is ever left in 19 h of logs; boost target has no reduction for hot intake air (last point 104 F, value 0) |
| 492 | ✓ **Cells that stick out from their neighbours** — done 2027-01-01 (batch 68) | every defined table of 20.19e and 20.19g against stock | item 687: nothing looks like a typing error; the only new odd cell is the 0 at 4.0 psi in Turbo Dynamics Integral Positive, there since 20.8 and sensible |
| 493 | ✓ **The smallest change each table can store** — done 2027-01-01 (batch 68) | storage type and scaling of every defined table | item 688: timing tables store steps of 0.35 degrees, open loop fuel about 0.11 AFR, load compensation 0.39 %; boost target, duty and cam are fine |
| 494 | ✓ **How old a logged value can be** — done 2027-01-01 (batch 68) | every channel of `logs/logcfg.txt`, watched each ms in the whole program | item 689: FFB, target boost, duty and CL/OL are renewed every 64 ms, pedal, plate and torque request every 8 ms, the rest at every firing; fresher commanded mixture: f32 0xFFFF7310 |
| 495 | ✓ **What a small sensor error does** — done 2027-01-01 (batch 68) | airflow, pressure, intake air, coolant, outside pressure, pedal, battery; each a little off | item 690: only the airflow sensor matters: 5 % moves fuel 5 %, timing 0.2 to 0.9 degrees, and tips highway cruise at load 0.9 into open loop; coolant over 90 C takes 1.1 degrees per 5 C |
| 496 | ✓ **Which script answers which question** — done 2027-01-01 (batch 68) | 758 scripts in `scripts/` | item 691: page docs/emulation-tools.md (question to command, and eight traps), search command scripts/trace/find_tool.py |
| 497 | ✓ **How much timing coolant and intake air take out** — done 2027-01-01 (batch 68) | coolant 60 to 110 C, intake air 0 to 70 C, whole program | item 692: coolant: nothing from 158 to 194 F, then 1 degree per 9 F; intake air at load: 0.7 degrees per 18 F above 77 F; 212 F with 131 F takes 4.2 degrees; not knock |
| 498 | ✓ **The comparison command at the points the car uses most** — done 2027-01-01 (batch 68) | `scripts/compare_on_engine.py`, the seven points of item 679 | item 693: new situation "road"; 20.19g against 20.19e: nothing at light cruise, 0.10 less fuel factor at 3300 rpm highway cruise, from the open loop map |
| 499 | ✓ **Every stored code in the running program: what changes at the engine?** — done 2027-01-01 (batch 69) | items 138, 300, 394 (read piece by piece); the code bytes `[97xx]`, `[98xx]` | item 694: 28 of 195 code records act, in eight groups; a knock sensor code costs 10.3 degrees in boost (FBKC shows only 5.0), a coolant sensor code ends closed loop and adds 10 % fuel |
| 500 | ✓ **A speed signal stuck at 0 while driving** — done 2027-01-01 (batch 69) | items 300, 353; launch patch `0x0F1000`; `0xFFFF65FC` | item 695: yes, in the tune the cut then comes at 4000 rpm in every gear (stock: 6700); never seen in 55.8 h of logs |
| 501 | ✓ **The boost-limit cut on high ground, with a turbo that answers** — done 2027-01-01 (batch 69) | item 418 (note of 2026-12-31): "worked out from the tables, not run"; `0x0D2560` | item 696: 5th gear: yes, after about 6 s near 3550 rpm at 12.9 psi outside or less; 3rd gear: no, the pull is too short; the car has never been that high |
| 502 | ✓ **Fuel that needs more or less of it (more ethanol, another season)** — done 2027-01-01 (batch 69) | whole program with an engine model for the front sensor; `0xFFFF76D4`, `0xFFFF316C`.. | item 697: a change of 3 to 10 % is hidden at once in closed loop and learned in about a minute of steady cruise; boost then gets it too, about 1 % is left over |
| 503 | ✓ **How fast may the pedal go down before tip-in fuel and the timing pull act?** — done 2027-01-01 (batch 69) | `[7C3C]`, `[805C]`, `[7E90]`; presses of 0.1 to 2 s | item 699: the pull comes from a closed pedal at any pedal speed and never from 10 % pedal; tip-in fuel is largest with presses of 0.7 to 1 s, small and slow ones have none |
| 504 | ✓ **Odd cells and lost small edits in `check_tune.py`** — done 2027-01-01 (batch 69) | `scripts/check_tune.py`, `scripts/trace/odd_cells.py` (items 684, 687, 688) | item 698: yes: check_tune.py names an edited cell that sticks out; sees 76 % of single cells wrong by 10 % of the range, 89 % at 20 %, with alarms in 2 of 20 real steps |
| 505 | ✓ **A minute of full load: does anything change with time?** — done 2027-01-01 (batch 69) | whole program, 4000 and 5000 rpm, full pedal, 60 s | item 700: nothing moves after the first seconds; the only heat protection is coolant and intake air temperature: at 219 F coolant 2.8 degrees less and 8 % more fuel |
| 506 | ✓ **A front oxygen sensor that reads a little off, or slowly** — done 2027-01-01 (batch 69) | as row 502; `0xFFFF653C` | item 701: closed loop takes the whole error; boost gets what is learned: 1 % error nothing, 2 % about 1 %, 3 % about 2 %; only the wideband shows it |
| 507 | ✓ **Does a code that is only stored, not failing now, still change the engine?** — done 2027-01-02 (batch 70) | status arrays `[AD52 + slot]` (now) and `[3836 + 2 slot]` (kept); item 694 | item 702: yes, until its test passes once; that is at once for most sensor codes, later for eight whose test needs special conditions; lamp and stored code change nothing |
| 508 | ✓ **The high-ground cut: 4th gear, and which edit avoids it** — done 2027-01-02 (batch 70) | item 696; "Boost Limit Fuel Cut", "Target Boost_", boost cut wait byte `0xCBC0D` | item 703: 4th gear is cut after 5 s at 12.9 psi outside or less; a lower target does not help, duty decides; filling the high-ground columns of the limit table ends it, and leaves no cut there |
| 509 | ✓ **What the front oxygen sensor scaling does to fuel** — done 2027-01-02 (batch 70) | reader of the front sensor A/D value up to `[653C]`; item 667 left these tables out | item 704: only the cells 14.19 and 14.70 move fuel (closed loop, 1 to 2 % for 2 %), and the logged AFR hides it; the rich cells change only the logged AFR in boost |
| 510 | ✓ **A slow front oxygen sensor in quick changes** — done 2027-01-02 (batch 70) | engine model of item 480; pedal steps; "AFC Model Dead Time" and "Time Constant" | item 705: not until it is about twice as slow in delay and three times in lag (AFC swings 1 to 4 %); at 4 and 6 times closed loop swings by half all the time |
| 511 | ✓ **Full pedal straight after a fill with another fuel** — done 2027-01-02 (batch 70) | item 697 (inferred line), learned cells `0xFFFF316C`.. | item 706: by the whole difference; only steady closed loop over 40 g/s teaches the cell a pull uses (1.7 % per 10 s); item 505 had it already, item 697 is corrected |
| 512 | ✓ **The last three unexplained cold-start pieces** — done 2027-01-02 (batch 70) | `0x02B68E`, `0x02B7C0` (P050E), `[5DBC]`; item 656 | item 707: P050E judges once, 14 s after a cold start, from intake pressure, real retard and air pump; `[5DBC]` = a scan tool has stopped code storing; no tune lever |
| 513 | ✓ **The codes item 694 could not test: cam, idle speed, vehicle speed** — done 2027-01-02 (batch 70) | cams fed, rpm left to follow the idle air; records of P0011, P0021, P0340, P0345, P0500, P0506, P0507 | item 708: all ten cam codes park both cams at 0 while timing, fuel and the logged target stay; P0500 opens the plate by 1.8 points at idle; idle speed and network codes nothing |
| 514 | ✓ **The first 1.5 s after a full-pedal gear change, in the program** — done 2027-01-02 (batch 70) | pedal, clutch and rpm as in a shift; timing, cam target, fuel factor, tip-in, FBKC enable | item 709: load is 0.2 to 0.3 behind the air while boost returns, which gives 1 to 1.7 degrees more timing than steady for 0.5 to 1 s; fuel gets 0.14 extra; equal after 1.5 s |
| 515 | ✓ **The lag in the load the maps use** — done 2027-01-02 (batch 71) | `0x01FE46` after "Engine Load Compensation"; lag constants near `0x0C3000`, `0x0AAE50`, `0x0AAE64` | item 710: `0x0C3124` / `0x0C3128` = 0.09 per half turn: load is 135 / 77 / 54 ms late at 2000 / 3500 / 5500 rpm; twice the number halves it; same in stock; no need for an edit in the logs |
| 516 | ✓ **After a gear change in the logs: is timing higher or lower?** — done 2027-01-02 (batch 71) | `scripts/trace/after_gear_change.py`; existing logs | item 711: lower: 4.2 degrees at 0.15 to 0.3 s, 0.8 by 1 s, 0.3 in boost; the lag of item 709 is there but worth only 0.2 to 0.5 degrees, since real boost returns slower than the model |
| 517 | ✓ **What clears the eight codes that stay after a repair** — done 2027-01-02 (batch 71) | tests of P0116, P0125, P0111, P0068, P0101, P0245, P0246, P2257 | item 712: P0101 and P0068 need 5 s under load and 5 s of idle in one drive; P0245 / P0246 a good chip answer; P2257 never clears by its own test, erase it; P0116 6 hours off |
| 518 | ✓ **When each sensor test first runs after key-on** — done 2027-01-02 (batch 71) | the tests of item 702 with real cranking (item 661) | item 713: 36 to 64 ms after the first turn of the starter for 13 sensor codes, so the first start after a repair already runs with the real sensor |
| 519 | ✓ **Cold start without its timing retard** — done 2027-01-02 (batch 71) | `0x0AAF5C`, the cold-start retard tables, P050E (item 707) | item 714: no code with the retard gone or halved; airflow a third lower, idle within about 50 rpm; P050E is not judged under 5 degrees asked and passes with half |
| 520 | ✓ **Signs of a slow front sensor in the logs** — done 2027-01-02 (batch 71) | item 705; existing logs | item 715: no: 3 to 5 % peak to peak in every tune from May to December, no growth; no sign of a sensor getting slower |
| 521 | ✓ **From the rev limit to the last injection** — done 2027-01-02 (batch 71) | limiter `0x03B6DC` region, injector driver | item 716: 1 to 5 ms, 2 to 50 rpm over; all four injectors at once; fuel back at about 6670 rpm but only under 9.67 psi; highest in the logs 6744 rpm |
| 522 | ✓ **Pedal held down through a gear change** — done 2027-01-02 (batch 71) | limiter, clutch switch `[65D0]`, `[7EC8]`, `[805C]`, boost duty | item 717: rev limit within 0.1 s, all fuel off until boost is under 9.67 psi (0.25 to 0.7 s, by assumed boost fall); plate shut to 26 % for 0.1 s; no timing pull, no code |
| 523 | ✓ **What takes away the mark that a test failed, besides a passed test** — done 2027-01-02 (batch 72) | items 702, 712; bit in `[3836 + 2 x slot]`, records 191, 107 and others; "clear codes", warm-up counters, the drives of P0116, P0125, P0111 | item 718: only a passed test or "clear codes"; 60 drives without an answer change nothing, so P2257 never heals by itself; with a pass the mark goes at once, the lamp after 3, the code after 40 drives |
| 524 | ✓ **The 123 tables that hold only zeros: what would each one do** — done 2027-01-02 (batch 72) | items 634, 644 (tables not tried there); zero tables of 20.19e filled with a small value in memory | item 719: 119 do nothing in seven states; four act (`0x0AD154` fuel limit, `0x0AE170` timing, `0x0AE88C` idle air, `0x0AF37C` throttle), all only in the unwanted direction; all 0 in stock |
| 525 | ✓ **An airflow or pressure sensor that reads wrong in a pedal press** — done 2027-01-02 (batch 72) | items 690, 701 (steady driving only); airflow 5 % off, pressure 2 % off, airflow late | item 720: 5 % airflow error: under 1.5 % in the first 0.3 s, 4 to 6 % after 1 s; pressure 0.3 psi off: 0.1 %; airflow 100 ms late: 16 % lean for 0.3 s |
| 526 | ✓ **Airflow noise from the logs with a shorter load lag** — done 2027-01-02 (batch 72) | items 689, 710; scatter of logged airflow at steady full pedal, lag numbers `0x0C3124` / `0x0C3128` | item 721: timing scatter 0.03 degrees now, 0.04 to 0.07 with two to four times the number, 0.14 without lag; only 22 steady stretches in boost; gain is small too, so no edit |
| 527 | ✓ **A pedal press with a cold engine** — done 2027-01-02 (batch 72) | items 630, 664, 699, 927; coolant 20, 40, 60 and 85 C; mixture, tip-in fuel, timing pull | item 722: 10, 14 and 20 % richer in the first 0.3 s at 60, 40 and 20 C, 2 to 4 degrees more timing; same as warm within about 2 % after a second |
| 528 | ✓ **Downshift and full pedal on the highway** — done 2027-01-02 (batch 72) | items 484, 709, 711; 5th to 4th and 5th to 3rd at 65 mph, whole program and logs | item 723: nothing in the way: 16 psi after 1.7 s in 5th, 1.45 s by 4th, 1.35 s by 3rd (rev limit at 1.9 s); a blip costs up to 10 degrees for a moment and saves 0.08 s |
| 529 | ✓ **A neutral, clutch or brake switch that sticks** — done 2027-01-02 (batch 72) | items 216, 217, 226; `[65C0]` `[65D0]` `[5FC4]` `[65BE]` held wrong in cruise, pull, lift and idle | item 724: full pedal: nothing; neutral stuck: plate 4 to 6 points less at part pedal and after a lift; clutch stuck: 1 point less plate after a lift; brake and stop light: nothing |
| 530 | ✓ **One cylinder without fuel or spark** — done 2027-01-02 (batch 72) | items 225, 322, 331; engine model with one cylinder missing at idle, cruise and full pedal | item 725: AFC to +25 % in 1 to 5 s, AFL +22 % in 2 minutes; the three good cylinders at lambda 0.74, and 0.67 at full pedal; no injector cut, boost and timing unchanged; clear learned fuel after the repair |
| 531 | ✓ **Battery off: do stored codes and marks come back from the second memory chip** — done 2027-01-02 (batch 73) | item 718; `0x09F880`, `0x09F952`, `0x09E218`, kept memory `0xFFFF3400` to `3DFF` | item 726: no: the copies are in the same kept memory; battery off clears codes and marks, P2257 too, and with them everything learned |
| 532 | ✓ **How late is the airflow signal on this car** — done 2027-01-02 (batch 73) | items 689, 720; airflow against manifold pressure and rpm in quick presses of the raw logs | item 727: no: 0 to 20 ms against pressure in 362 presses, less than one log row; a late airflow sensor is not the cause of a lean press |
| 533 | ✓ **Presses with a cold engine in the logs** — done 2027-01-02 (batch 73) | item 722; AFR, FFB, timing in presses at coolant under 60 C against warm ones | item 728: as good as warm: 11 % more fuel asked for, 3 to 4 % richer on the wideband, never over 16; only 7 presses at 120 to 150 F |
| 534 | ✓ **How fast does real boost come after a downshift** — done 2027-01-02 (batch 73) | items 711, 723; downshifts with over 60 % pedal in the raw logs | item 729: not known for full pedal: no such downshift in the logs; at 30 % pedal zero boost takes about 1.1 s with or without a shift, so the times of item 723 are the shortest possible |
| 535 | ✓ **Stuck switches: starting, slow traffic and codes** — done 2027-01-02 (batch 73) | items 216, 264, 330, 724; `[65C0]` `[65D0]` held wrong in a real start, at walking speed and while rolling to a stop | item 730: start: no difference; walking speed and rolling to a stop: neutral stuck at "neutral" takes 1.2 to 1.7 points of throttle; clutch and brake nothing; no code within a minute |
| 536 | ✓ **One dead cylinder at idle, and when the codes come** — done 2027-01-02 (batch 73) | items 322, 328, 725; idle engine model with three cylinders, misfire counts fed, the codes of the setup switched off | item 731: keeps idling (585 rpm for a moment, then 834 with nearly twice the throttle); P0171 after 51 s of steady driving; misfire code after about 45 s at idle, 18 s at 2000 rpm, 3 s at 4000 |
| 537 | ✓ **Several small sensor errors at once at full pedal** — done 2027-01-02 (batch 73) | items 690, 701; airflow, front sensor, pressure, intake air each at the edge of what is normal, all in the bad direction | item 732: yes: errors only add up; worst case 3 % less fuel with 0.7 degrees more timing; only the airflow sensor moves fuel |
| 538 | ✓ **One page: what the car does when something fails** — done 2027-01-02 (batch 73) | items 300, 469, 487, 488, 694 to 725 | item 733: new page `docs/when-something-fails.md`: from what is seen to the cause, what is no fault, and what to do after the repair |
| 539 | ✓ **The all-zero tables in faults and rare states** — done 2027-01-02 (batch 74) | items 476, 719; fault, launch, low IAM, rev limit, high ground, hot and cold states | item 734: three more act, only while the starter turns: `0x0AC9CC` and `0x0ACA30` add fuel, `0x0AF130` opens the throttle; 116 of 123 stay silent everywhere; all zero in stock |
| 540 | ✓ **Why P0171 stays away at idle** — done 2027-01-02 (batch 74) | items 328, 731; `0x071ABA`, `[97C8]`, `[6254]`, blocking lists | item 735: the limit is 1.38 at idle against 1.27 from 9 g/s; one dead cylinder needs 1.33; with 1.40 the code comes at idle after 71 s |
| 541 | ✓ **One injector that flows 10 % less or more** — done 2027-01-02 (batch 74) | items 287, 343, 725; engine model, P219A test | item 736: 20 % down: that cylinder at lambda 0.97 to 1.01 at full pedal, the others 0.78 to 0.81; trims only +5 %, no P0171; the wideband shows a quarter of the error |
| 542 | ✓ **Crawling in first gear with the neutral switch stuck** — done 2027-01-02 (batch 74) | items 288, 730; idle engine model with the car behind it | item 737: no: about 150 rpm deeper (645 rpm on a 4 % slope), then caught by the idle control; clutch switch nothing |
| 543 | ✓ **Does the misfire test see one dead cylinder** — done 2027-01-02 (batch 74) | items 131, 143, 322, 731; `0x0764EE`, threshold tables, speed dips of a dead cylinder from the engine torque | item 738: yes, 100 of 100 at every point; half the torque missing is counted or "rough", a quarter is not seen |
| 544 | ✓ **Leaks: before the turbo, after it, and in the exhaust** — done 2027-01-02 (batch 74) | items 584, 701, 720; engine model with air lost or added at each place | item 739: before the turbo: the same + everywhere and lean at full pedal; manifold: + largest at idle; turbo to throttle: trims 0 and rich in boost; exhaust: + only at low flow |
| 545 | ✓ **How fast learned fuel goes back after a repair** — done 2027-01-02 (batch 74) | items 116, 538, 725; AFL +22 % and then a healthy engine | item 740: two minutes of closed loop per airflow cell for +22 %, 54 s at most for +10 %; the cell over 40 g/s is rarely visited, so clear it after a repair |
| 546 | ✓ **How close the trims came to a mixture code in the logs** — done 2027-01-02 (batch 74) | item 328; AFC and AFL of all 20.18 to 20.19f logs against the limits of P0171 and P0172 | item 741: plenty: nearest 13 points to P0171 and 9 to P0172 in 5,221 stretches of 10 s; middle values -2 to +2 % |
| 547 | ✓ **How weak one cylinder must be before P219A comes** — done 2027-01-02 (batch 75) | items 343, 736, 738; the run test `0x07D526` with one cylinder at part torque and AFL moved as in item 736 | item 742: it cannot come in the tune: it needs the rear trim `[318C]` below 0, which the tune holds at exactly 0; in stock it can |
| 548 | ✓ **What the idle balance does about one weak injector** — done 2027-01-02 (batch 75) | items 225, 736; idle fuel trims `0xFFFF31BC + 8j` with one cylinder short of torque | item 743: yes for a weak one: +3.5 degrees in that cylinder at 20 % down, +0.8 to +2 at 10 % down; a big one hardly shows |
| 549 | ✓ **The leak repaired on 13 June, seen in the logs** — done 2027-01-02 (batch 75) | item 739; the logs before and after the drive marked "leak fix", and the one marked "pcv fix" | item 744: after-turbo leaks do not show in the trims; the PCV leak does: throttle 0.4 % in place of 4 % at warm idle with the same airflow, trims -7 to -15 % there |
| 550 | ✓ **Load at the same pressure and rpm, month by month** — done 2027-01-02 (batch 75) | item 739; warm steady rows of all logs by rpm and pressure | item 745: no: it follows the intake air temperature (exponent 0.35); after that only the June leak drives stand out, by 3 % |
| 551 | ✓ **The hose leak once it has been learned** — done 2027-01-02 (batch 75) | items 739, 740; 20, 30 and 40 mm split before the turbo, cruise over 40 g/s, then full pedal | item 746: only if learned over 40 measured g/s; otherwise 0.89 (20 mm) to 0.95 (30 mm) at full pedal, with 1 to 2 degrees more timing and no code; a 40 mm split gives P0171 after 51 s |
| 552 | ✓ **Letting the clutch up with the neutral switch stuck** — done 2027-01-02 (batch 75) | item 737; engine model of row 288 with a clutch that takes torque over 1 s | item 747: no: the drop is over before the program can answer, equal with both; afterwards about 270 rpm less at 4 % pedal |
| 553 | ✓ **How much learned fuel the full pedal pulls in the logs had** — done 2027-01-02 (batch 75) | items 116, 538, 740; AFL in all pulls of 20.18 to 20.19f | item 748: nearly: -1.2 to +2.3 %, mostly 0, in 15 of 16 drives; only 21 June had -2.6 %; no such pull with 20.19e or f yet |
| 554 | ✓ **A ten-minute health check from one log** — done 2027-01-02 (batch 75) | items 739 to 741 and 733; which channels, what is normal on this car from its own logs | item 749: yes: new `health_check.py` and `docs/health-check.md`, 11 values against 12 drive days; it names the June leak drives and finds 31 December all ok |
| 555 | ✓ **Codes the tune switched off without meaning to** — done 2027-01-02 (batch 76) | item 742; every test that calls `0x09ED90`, its limits and the RAM cells it reads, stock against 20.19e, in the whole program | item 750: none found beyond P219A, P2096 and P2097: 2 limits differ (P0107 and P0108 delay, on purpose), 9 cells stand still and no test names one |
| 556 | ✓ **Idle with air past the throttle** — done 2027-01-02 (batch 76) | items 288, 744; engine model with 1, 2, 3 and 4 g/s of measured air past the throttle; codes P0506 and P0507 | item 751: 1.5 g/s more than in the winter logs; then the throttle is at its stop and idle climbs by 130 to 150 rpm per g/s; no code in 90 s |
| 557 | ✓ **Throttle at warm idle, drive by drive** — done 2027-01-02 (batch 76) | items 744, 749; warm idle in neutral, all logs, by airflow and intake air | item 752: yes, half of it: since 20 November 1.2 to 1.8 g/s of measured air goes past the throttle in every drive; 0 in all 20 drives of May and of 21 June to August |
| 558 | ✓ **Boost per duty, drive by drive** — done 2027-01-02 (batch 76) | items 126, 739; logs with boost by rpm and logged duty | item 753: not this way: 20 to 90 % scatter; the drives since November are low (-11 to -36 %), a hint only |
| 559 | ✓ **The pressure sensor against the outside pressure** — done 2027-01-02 (batch 76) | items 696, 732; logged pressure with the engine stopped or at wide throttle and low rpm, against logged outside pressure | item 754: none over about 0.3 psi: 55 rows wide open at low rpm within -0.44 to +0.14; no row with the engine stopped |
| 560 | ✓ **Wideband against the front sensor, drive by drive** — done 2027-01-02 (batch 76) | items 498, 701; closed loop, steady, 24 to 33 g/s | item 755: no: the wideband is 0.00 to 0.19 AFR leaner in all 27 drives, mostly 0.02 to 0.1, without a trend |
| 561 | ✓ **Warm-up time of all drives** — done 2027-01-02 (batch 76) | items 634, 722; coolant from start to 160 F against intake air | item 756: it closes: 160 F after 5 to 6 minutes from 65 F and 7 to 9 minutes from 40 F in easy driving, 3 to 5 when driven harder |
| 562 | ✓ **The health check with the new values** — done 2027-01-02 (batch 76) | items 749 and the rows above | item 757: yes: 13 values now; all 5 drives since 20 November and both June leak drives get a LOOK for air past the throttle, no summer drive does |
| 563 | ✓ **Why P0507 stayed away with idle at 1265 rpm** — done 2027-01-02 (batch 77) | items 326, 711, 751; gate of `0x07F054` read while the idle model runs 465 rpm too high | item 758: yes: in item 751 other codes of the test setup blocked it; without them P0507 fails after 41 s with 5 g/s and 95 s with 3 g/s, never with 2.5 |
| 564 | ✓ **A start with air past the throttle** — done 2027-01-02 (batch 77) | items 661, 752; real start with 1.5 and 3 g/s more | item 759: flare 120 rpm higher per 1.5 g/s and slower to settle; 13 June shows it (1212 to 1286 rpm after 5 to 10 s), the winter starts do not |
| 565 | ✓ **Learned idle air with air past the throttle** — done 2027-01-02 (batch 77) | items 142, 246, 751; `[8A14]`, its limits, and what stays after a battery-off | item 760: only weakly: -0.6 with 1 and 1.5 g/s alike, 0 at the feedback limit; closing the hole at idle dips to 698 / 605 / 339 rpm and recovers |
| 566 | ✓ **Everything that reads the slow rear trim** — done 2027-01-02 (batch 77) | items 513, 742; all readers of `0xFFFF318C` including those through a base register | item 761: one more: after-start fuel is no longer taken away when a too rich engine misfires (flag 0xFFFF7C18 can never be set); nothing else beyond P219A, P2096, P2097 |
| 567 | ✓ **What 1.5 g/s past the throttle changes in driving** — done 2027-01-02 (batch 77) | item 752; lift, coast, overrun cut and tip-in with the plate and airflow of November | item 762: nothing that matters; coasting shows the same 0.8 to 1.4 g/s more air from 2400 rpm up, a second proof of item 752 |
| 568 | ✓ **The airflow and throttle plausibility codes with air past the throttle** — done 2027-01-02 (batch 77) | items 712, 752; P0068, P0101 with 1.5, 3 and 6 g/s | item 763: not at idle: neither in 150 s with up to 10 g/s; only P0507 comes, from 3 g/s up. Driving was not run |
| 569 | ✓ **Do the cam monitors still judge in the tune** — done 2027-01-02 (batch 77) | items 140, 708, 750; `[AC08]`, `[AC24]` in a pull with the cam maps of 20.19e and of stock | item 764: yes: with a stuck cam P0011 comes at 4 of 5 points up to 3600 rpm in the tune (29 to 39 s), at 2 in stock; the target must be over 16.93 degrees |
| 570 | ✓ **Findings that lean on logged throttle at small openings** — done 2027-01-02 (batch 77) | items 628 to 752; text search and the 2 points of item 752 | item 765: one: the idle model of item 475 carries the winter air (2 % throttle; a tight engine has about 4 %). No conclusion changes |
| 571 | **Which stored code silences which test** (batch 78) | items 140, 758; the 111 lists at `0x0AA3E4`, read by `0x0A6742` | one stored code can hide others: a table of what stays untested with each code |
| 572 | ✓ **P0068 and P0101 while driving with air past the throttle** — done 2027-01-02 (batch 78) | items 712, 763; 2500 to 4000 rpm with the path of item 752, and two and four times as large | item 766: throttle, pedal and self-test codes silence most tests; fuel level, speed and cam sensor codes also silence misfire, P0171 or idle codes; corrects the list in item 758 |
| 573 | **The air path under boost** (batch 78) | items 739, 752; air going backwards through a hole that passes 1.5 g/s at idle | how much metered air is lost in a pull, and what the mixture does |
| 574 | **Other flags that can never be set in the tune** (batch 78) | items 750, 761; conditions against cells the tune holds at 0 (`[318C]`, `[7904]` and what follows from them) | item 761 found one by reading; are there more? |
| 575 | **The first start after the repair** (batch 78) | items 759, 760; learned idle air -0.6 and learned fuel of winter, then no extra air | does the engine stall or dip after the hose is fixed? |
| 576 | **Idle with too little air** (batch 78) | items 326, 751, 758; a dirty plate or a blocked path, P0506 | the other direction of items 751 and 758 |
| 577 | **Where a stuck cam is never reported** (batch 78) | items 140, 764; every cam cell of 20.19e, 20.19g and stock under 16.93 degrees | a map of the blind area before the next cam edit |
| 578 | **Coasting air in the health check** (batch 78) | items 757, 762; `health_check.py` | a second value for air past the throttle that needs no idling |
| 600 | ✓ **What the fuel, ignition and knock cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x02E000`..`0x046FFF` (81 cells) | item 800: 79 cells named by meaning; each cause of an injector cut has its own flag per channel; IAM learns from 1800 to 6550 rpm and load 1.00 to 3.95; ten of the cells can never change |
| 601 | ✓ **What the boost, A/C and tumble valve cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x012000`..`0x014FFF` (31 cells) | item 801: 33 cells named by meaning; `[5DD7]` means cold, not warm; A/C is held off from 5800 rpm; `[5DBC]` = a scan tool has stopped the storing of codes |
| 602 | ✓ **What the pedal and torque request cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x0BB000`..`0x0BDFFF` (32 cells) | item 802: 52 cells named by meaning; 37 are processor test results that never move, so logging them tells nothing; one bad pedal sensor limits the pedal to 15 percent |
| 603 | ✓ **What the throttle cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x057000`..`0x05DFFF` (84 cells) | item 803: all 84 cells named by meaning, plus 15 helpers; only 11 are throttle motor cells, the rest are fans, the cold-start air pump, the key-off timer and scan-tool bytes; no lever |
| 604 | ✓ **What the idle cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x050000`..`0x056FFF` (53 cells) | item 804: 53 cells named by meaning: idle floors, idle air parts, torque cap, key-off throttle tests; 12 are fixed on a manual car; the floors (750 to 800 rpm) do not show over the tuned 800 rpm table; no lever |
| 605 | ✓ **What the cam and Cruise map cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x05E000`..`0x065FFF` (60 cells) | item 805: 60 cells named by meaning: byte `0xFFFF91D7` says why a cam does or does not move (5 normal, 6 condition missing, 1 parked, 4 cleaning pulses); `[90C8]` = Cruise maps wanted but held off; no lever |
| 606 | ✓ **What the sensor cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x01C000`..`0x02DFFF` (171 cells) | item 806: 84 cells of the throttle, pedal, pressure, lambda, switch and start inputs named by meaning; `[627E]` = the motor did not move the plate at the stop learning; five switch inputs are fixed on this car; no lever. The cells from `0x024100` on are row 608 |
| 607 | ✓ **What the torque message and cruise control cells mean** — done 2027-01-01 (batch 70) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x015000`..`0x01BFFF` (126 cells) | item 807: 126 cells of the torque answers, network messages and cruise control named by meaning; 19 gearbox cells are fixed on a manual car; `[5DD9]` is under, not above, the overrun resume speed; no lever |
| 608 | ✓ **What the fault test, purge and memory chip cells mean** — done 2027-01-01 (batch 70, second half of row 606) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x024100`..`0x02DFFF` (87 cells) | item 808: 87 cells of the self-tests, vapour valve, cold start checks and memory chip saving named by meaning; P050E uses a heat score, not a temperature; five cells are always 0; no lever |
| 609 | ✓ **What the throttle and pedal fault group cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x06F000`..`0x071FFF` (46 cells) | item 809: 46 cells named by meaning; `[9733]` alone switches the throttle motor off with no code; kept bytes `[250E]` and `[2510]` name the sensor that failed; P1160 and P060A get a second chance at key-off; no lever |
| 610 | ✓ **What the front oxygen sensor test cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x066000`..`0x069FFF` (87 cells) | item 810: 87 cells named by meaning: 11 kept results with limit, done mark and copy, the stuck test lambdas and the drive counters; `[94B0]` = front sensor factor ready for the catalyst test; no lever |
| 611 | ✓ **What the rear sensor, air pump and contact test cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x06B000`..`0x06EFFF` (54 cells) | item 811: 54 cells named by meaning: kept results of P0030, P0031, P0032, P2444 and P1410, pedal and brake marks, a stuck cruise button; the writers item 314 missed are found; no lever |
| 612 | ✓ **What the output line and catalyst test cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x072000`..`0x073FFF`, `0x080000`..`0x080FFF` (51 cells) | item 812: 60 cells named by meaning: status bytes of injectors, coils, air valves and leak pump, kept results of P0420 and P0140; one function and two cells had wrong names; no lever |
| 613 | ✓ **What the misfire monitor cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x074000`..`0x079FFF` (145 cells) | item 813: 148 cells named by meaning: misfire counts of cylinders 1 to 4 for this drive, the last drive and on average, the worst cylinder, the speed signals and the stored scan tool values; a free cylinder health check by log; no lever |
| 614 | ✓ **What the drive count and air pump result cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x082000`..`0x089FFF` (150 cells) | item 814: 168 cells named by meaning: kept self-test values and their limits, drive conditions, in-use ratios, spring tests, air pump tests; two wrong names corrected; no lever |
| 615 | ✓ **What the air valve test and throttle range test cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x08A000`..`0x090FFF` (110 cells) | item 815: 140 cells named by meaning: air valve tests with results and limits, service air test, starter, intake air, coolant and thermostat checks, throttle sensor codes, cam following; valve state 3 is both shut; four wrong names corrected; no lever |
| 616 | ✓ **What the leak test, wake timer and scan value cells mean** — done 2027-01-01 (batch 71) | names ending in `_out_XXXX` of items 444 to 449 whose writer is in `0x094000`..`0x096FFF`, `0x0A6000`..`0x0A6FFF` (167 cells) | item 816: 173 cells named by meaning: ten kept leak test results, shop-tool leak test, line checks, wake timer test, monitor gates and the scan-tool values with their ids from the ROM table; one wrong name corrected; no lever |
| 617 | ✓ **What the remaining fuel, memory chip and fuel cut cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x02E000`..`0x03BFFF` (94 cells) | item 817: 94 cells named by meaning: VIN and cam angle saving, start fuel, learning hold, open-loop marks, fuel cut marks; `[78A3]` = nothing holds learning back; many belong to parts that are switched off; no lever |
| 618 | ✓ **What the remaining timing, knock, injection and cam cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x03C000`..`0x04EFFF`, `0x060000`..`0x065FFF` (167 cells) | item 818: 167 cells named by meaning; only the start (`[801C]`, `[7FF5]`) and the clutch lift (`[7F0B]`) explain a timing value the maps do not give; `0xFFFF33BC`..`33EC` keep the throttle readings of a P2119; no lever |
| 619 | ✓ **What the remaining throttle and idle cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x04F000`..`0x057FFF` (178 cells) | item 819: 178 cells named by meaning; off idle only the rise limit of the torque request (`[8588]`..`[8594]`, 8 ms steps, 2 to 3 times faster at a second press `[85D8]`) touches the plate, for about a tenth of a second |
| 620 | ✓ **What the remaining fan, air conditioning and key-off cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x058000`..`0x05FFFF` (77 cells) | item 820: 77 cells named by meaning; `0xFFFF8E0F` says which rule drives the fans (3 = sensor fault, full); the key job `[8EFC]` and the cold-start air pump `[8E60]` keep the ECU awake after the key |
| 621 | ✓ **What the remaining boost, torque and network cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x010000`..`0x017FFF` (176 cells) | item 821: 176 cells named by meaning; none caps torque or boost by itself; the second wastegate ceiling `[5CE0]` is switched off (`0x0C0BAC` = 0); `[5D9C]` and `[5D9D]` say why a torque request is refused |
| 622 | ✓ **What the remaining cruise and sensor input cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x018000`..`0x023FFF` (152 cells) | item 822: 152 cells named by meaning; `[6361]` = 1 makes the ECU use 70 C for a colder coolant reading; `[6539]`, `[21CE]`, `[21D0]`, `[221C]` say whether a learned position or pressure is real; all bits of the cruise refusal byte `[20DA]` known |
| 623 | ✓ **What the remaining sensor state and fault snapshot cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x024000`..`0x02DFFF` (222 cells) | item 823: 222 cells named by meaning; nothing here is saved when a code sets; misfire counts, permanent codes, distance and the self-test fault go to the memory chip at key-off; `[6BF0]` `[6BF3]` `[6BF6]` = answers of the cold start checks |
| 624 | ✓ **What the remaining self-test cells mean** — done 2027-01-01 (batch 72) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x066000`..`0x07AFFF` (248 cells) | item 824: 248 cells named by meaning; five are in scan tool form, the rest only a log shows; `[97DC]` `[97DD]` climb before P0171 / P0172, `[95C0]` to `[95C3]` say which brake contact keeps cruise off |
| 625 | ✓ **What the remaining cylinder, injector, coil and throttle motor tests cells mean** — done 2027-01-01 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x07B000`..`0x07FFFF` (99 cells) | item 825: 127 cells named by meaning; `[A229]` to `[A22C]` (injectors), `[A235]` to `[A238]` (coils), `[A378]` `[A384]` `[A388]` (throttle motor) climb before a code sets; `[A39D]` `[A39E]` both 0 = the neutral switch works |
| 626 | ✓ **What the remaining rear exhaust sensor tests cells mean** — done 2027-01-01 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x080000`..`0x084FFF` (87 cells) | item 826: 122 cells named by meaning; u16 `[A48A]` (fall, over 26 = P013A) and `[A4D2]` (rise, over 125 = P013B) show a slow rear sensor before the code; the exhaust temperature estimate `[A484]` is open step by step |
| 627 | ✓ **What the remaining vapour, memory and air pump test cells mean** — done 2027-01-01 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x085000`..`0x08AFFF` (69 cells) | item 827: 135 cells named by meaning; u16 `[A57A]` and `[A57C]` climb to 78 before P0068; u16 `[A5D6]` must stay 0 after a flash (32 = P0605, region `[A5D2]`); the vapour and air pump counts lead to no code in the tune |
| 628 | ✓ **What the remaining starter, tumble valve, thermostat and throttle sensor test cells mean** — done 2027-01-01 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x08B000`..`0x090FFF` (91 cells) | item 828: 140 cells named by meaning; no count on its way to a code survives key-off, only drive counts (`[3088]`..`[309C]`), shares and final throttle sensor faults; float `[A8B4]` shows the thermostat (over 11.1 for 30 s = P0128) |
| 629 | ✓ **What the remaining tank leak test and scan tool answer cells mean** — done 2027-01-01 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x091000`..`0x09BFFF` (148 cells) | item 829: 213 cells named by meaning; `[34DE]` before key-off and `[34DA]` after it say why the leak test did not run, `[ACD0]`..`[ACD9]` why it failed; six good / bad counter pairs of item 422 were swapped |
| 630 | ✓ **What the remaining start-up and chip driver cells mean** — done 2027-01-01 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x000000`..`0x007FFF` (88 cells) | item 830: 102 cells named by meaning; only `[414C]` (driver chip) and `[4193]` with `[4192]` (crank signal) show a fault, the rest are plain working values |
| 631 | ✓ **What the remaining crank, injector and network driver cells mean** — done 2027-01-01 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x008000`..`0x00FFFF` (69 cells) | item 831: 76 cells named by meaning; `[44E8]`..`[44EB]` (pulse counts) and `[44E4]`..`[44E7]` (verdict) show a lost cam signal; a lost crank signal shows only in `[4192]` / `[4193]` of item 830 |
| 632 | ✓ **What the remaining late driver and helper cells mean** — done 2027-01-02 (batch 73) | names ending in `_out_XXXX` or `_work_XXXX` of items 444 to 449 whose writer is in `0x09C000`..`0x0BFFFF` (171 cells) | item 832: 172 cells named by meaning; 52 survive a reset, all code memory or scan tool values, none an input of the tune; `[3718]` is the fuel control state, not coolant (corrects item 423); bytes `[AF2F]` / `[AF30]` mark the first failure of P0171 / P0172 |
| 633 | ✓ **What the scan value and torque request helper tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x09E000`..`0x0BFFFF` (87 cells) | item 833: 87 cells named by meaning; the limit that holds is Requested Torque Limit A: 350 in 4th and 5th at full pedal (the Sport map asks 360 to 383 there); every other cap is 500 and never reached |
| 634 | ✓ **What the throttle and idle air tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x047000`..`0x055FFF` (127 cells) | item 834: 127 cells named by meaning; at a steady warm pedal only the decel adder by rpm and coolant moves the plate (6.0 at 2000 rpm, 9.0 at 3000, 12.0 at 4000); under about 2000 rpm the idle air sum can win, and then the A/C compressor adds 1.1 |
| 635 | ✓ **What the boost, torque and network tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x004000`..`0x017FFF` (100 cells) | item 835: 100 cells named by meaning; at full pedal, 100 of 117 logged rows more than 2 psi under target boost had wastegate duty at the "Max Wastegate Duty" limit, so that table and not the target holds boost while it is late |
| 636 | ✓ **What the cruise control and sensor input tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x018000`..`0x01FFFF` (124 cells) | item 836: 124 cells named by meaning; none counts toward a sensor code, but the gap between the two plate sensors (floats `0xFFFF6300`, `0xFFFF6304`) shows a failing throttle sensor long before P2135, which allows 5.15 near closed and 12.4 wide open |
| 637 | ✓ **What the sensor state, air meter and snapshot tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x020000`..`0x02DFFF` (140 cells) | item 837: 140 cells named by meaning; only four lie between air meter and fuel (`[63E4]` → `[6408]` → `[63E8]` → engine load `[63F8]`), and manifold pressure helps only in the first passes of a start (`[640C]`, factor `[6414]` 1.0 to 2.3) |
| 638 | ✓ **What the fan, air conditioning, self-test result and key-off tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x056000`..`0x05FFFF` (69 cells) | item 838: 72 cells named by meaning; after key-off the ECU stays awake until every "stay awake" message has its "done" (`0xFFFF8E9A` = `0xFFFF8E9B`), the save is finished (`0xFFFF6C4E` = 1) and the engine stands, or 10 minutes (18,750 passes) have gone |
| 639 | ✓ **What the cam, cruise map and self-test tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x060000`..`0x06EFFF` (162 cells) | item 839: 159 cells named by meaning. The Cruise maps start when the torque request is under a limit by rpm (130 up to 1600 rpm, 0 from 3200) with airflow under 45 g/s, and end at a higher limit (0 from 3600 rpm) or 50 g/s |
| 640 | ✓ **What the throttle safety and misfire test tables, copies, limits and counts mean** — done 2027-01-02 (batch 74) | names ending in `_copy_XXXX`, `_table_XXXX`, `_count_XXXX`, `_limit_XXXX`, `_timer_XXXX`, `_clear_XXXX`, `_flag_XXXX` or `_lag_XXXX` of items 444 to 449 whose writer is in `0x070000`..`0x07FFFF` (105 cells) | item 840: 105 cells named by meaning; nearest to a misfire code is u16 `0xFFFF9FAA` (17 in 1000 turns), with `0xFFFF9FD6`, `9FD8`, `9FDA`, `9FDC` for cylinder 1 to 4; for lean and rich codes float `0xFFFF97B4`; no throttle count here is nearer than those of items 825 and 832 |
| 641 | ✓ **What the misfire signals, limits and kept misfire values mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF25B4`..`0xFFFF25C4`, `0xFFFF2BFE`, `0xFFFF2D48`..`0xFFFF2D80`, `0xFFFF4334`..`0xFFFF43AD`, `0xFFFF9900`..`0xFFFF9A20` (40 cells) | item 841: the test compares a signal with the limit of the same firing, one or two firings later; rpm, load and coolant of a misfire code stay in `0xFFFF25B4`, `25BC`, `25C4`; eight kept floats are always 0 |
| 642 | ✓ **What the kept learned values of throttle, pedal, temperatures, idle air and scan tool mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF20EC`..`0xFFFF2268`, `0xFFFF24F8`, `0xFFFF3204`..`0xFFFF3CE8`, `0xFFFF85EC`..`0xFFFF85FC` (31 cells) | item 842: a dead battery loses the throttle stop, pedal rest, tumble valve ends and idle references, which are learned again; read float `0xFFFF3204` once: it must be 0, or a scan tool left a timing retard in |
| 643 | ✓ **What the A/D results mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF4026`..`0xFFFF4060` (26 cells) | item 843: the 32 converter inputs are at `0xFFFF4024` + 2 x input, and each is matched to its sensor; inputs 6, 23 and 24 have no reader |
| 644 | ✓ **What the bytes of the received network frames 0x420 to 0x620 mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF5E78`..`0xFFFF5F90` (48 cells) | item 844: ten frames, and what every byte used becomes; only brake unit frame 0x501 can cut power; four wheel speeds are at floats `0xFFFF5F68` to `0xFFFF5F74` |
| 645 | ✓ **What the idle air, injection and timing cells set through a pointer mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF6A53`, `0xFFFF7913`..`0xFFFF7EE0`, `0xFFFF87F8`..`0xFFFF886C` (35 cells) | item 845: base idle air is one of ten coolant tables, picked by idle state and tumble valves; settled warm idle is `0x0AE968`, 2.5 from 90 C; the automatic tables are never used |
| 646 | ✓ **What the cam angle cells and cam tests mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF43DC`..`0xFFFF43E8`, `0xFFFF44C8`..`0xFFFF44E5`, `0xFFFF914C`..`0xFFFF91A0`, `0xFFFFAC08`..`0xFFFFAC36` (21 cells) | item 846: one measured angle per cam feeds control, learning and tests; for a lagging cam log floats `0xFFFF9184` and `0xFFFF9188` beside target `0xFFFF9244` |
| 647 | ✓ **What the sensor driver, heater and sensor test cells mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF40D0`..`0xFFFF40F5`, `0xFFFF444C`..`0xFFFF44B8`, `0xFFFF5C28`..`0xFFFF5C82`, `0xFFFF6000`..`0xFFFF67EE`, `0xFFFF931C`..`0xFFFF94B4`, `0xFFFFA3F0`..`0xFFFFA7D8` (32 cells) | item 847: the sensor test results a log can show are the done flags `0xFFFFA49A`, `A49B`, `A50F`, `A510`, five drive ratios and the tumble valve 2 counts u16 `0xFFFF5C7E`, `5C82`; the rest are working values |
| 648 | ✓ **What the messages, scan tool buffers, VIN copy, wake-up timer and leak test cells mean** — done 2027-01-02 (batch 75) | cells of items 444 to 449 still named only by their writer, in `0xFFFF203A`..`0xFFFF204A`, `0xFFFF4572`..`0xFFFF457B`, `0xFFFF834F`, `0xFFFF8EE0`..`0xFFFF904A`, `0xFFFF96B2`..`0xFFFF9702`, `0xFFFFB202`..`0xFFFFB6B6` (37 cells) | item 848: only the four queue counts touch the running engine; the rest serve a scan tool, the time after key-off or the tank pressure codes P1449 and P0451 |
| 649 | ✓ **What the old RAM labels from before the function programme really are** — done 2027-01-02 (batch 76) | labels in `ImportAE5L600L.java` with no record in `decoded_labels.json`, at RAM addresses (42 labels: chip register names, task blocks, work areas) | item 849: the register names were RAM; 22 "idle" and "knock" labels belong to the anti-theft code; `0xFFFF7C10` counts rough firings and changes nothing |
| 650 | ✓ **What the trouble code switches do** — done 2027-01-02 (batch 76) | labels in `ImportAE5L600L.java` with no record in `decoded_labels.json`, in `0x09A771`..`0x09A833` (151 labels) | item 850: every switch matches its code; 34 are off in the tune; 20 codes that are on have no entry in the definition |
| 651 | ✓ **What the axis labels belong to** — done 2027-01-02 (batch 76) | labels in `ImportAE5L600L.java` with no record in `decoded_labels.json`, named only after the quantity, such as `cal_Engine_Speed` (145 labels) | item 851: all 124 scales carry the right quantity and now name their table and input cell; 21 labels are tables, not scales; four scales are shared, so one edit moves several tables |
| 652 | ✓ **What the old calibration labels name** — done 2027-01-02 (batch 76) | labels in `ImportAE5L600L.java` with no record in `decoded_labels.json`, other names starting `cal_` (158 labels) | item 852: 37 names do not fit; the "Map Switching" and "Timing Blend" numbers belong to the clutch-lift retard, a dead timing cap and after-start timing |
| 653 | ✓ **What the table record labels name** — done 2027-01-02 (batch 76) | labels in `ImportAE5L600L.java` with no record in `decoded_labels.json`, names starting `desc_` (137 labels) | item 853: five "cam advance" records are open loop fuel maps, five "avcs" ones the closed-loop model, 18 had the wrong input; 20 without a definition are flat |
| 654 | ✓ **What the last old code and table labels name** — done 2027-01-02 (batch 76) | labels in `ImportAE5L600L.java` with no record in `decoded_labels.json`, the rest (62 labels and 54 `stubpool_slot` labels) | item 854: no injector chip at `0xF00F00`; 195 trouble code records, not 93; 54 slots named by the routine they hold |
| 655 | ✓ **What the small routines named by their shape do** — done 2027-01-02 (batch 76) | function names such as `call_X_then_Y`, `chain3_X_Y`, `self_test_X` (195 functions) | item 855: lists, single writes and processor test comparisons now carry the name of their job; none holds a tunable number |
| 656 | ✓ **What the old RAM names that end in an address mean** — done 2027-01-02 (batch 76) | names ending in `_XXXX` from items before 444 (340 cells) | item 856: all 328 have a plain name now; `[7FB0]` to `[7FF0]` are the cold start retard, `[7883]` belongs to the lean / rich code |
| 657 | ✓ **What the routines that only jump on or call a list lead to** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address: `thunk_to_`, `jmp_to_`, `call_`, `chain`, `jump_` (175 functions) | item 857: each one leads to one routine, named in its label now; two hand over a value of their own |
| 658 | ✓ **What the routines that hand out one value hand out** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address: `get_`, `f2u8_`, `read_` (158 functions) | item 858: each now carries the name of its value, with the scan tool number and step in the comment; a logged value can hide changes smaller than its step |
| 659 | ✓ **What the routines that set, clear or copy one value are for** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address: `set_`, `put_`, `copy`, `zero_`, `init_`, `write_` (150 functions) | item 859: each now carries the name of its value; the comment says what is written and when, mostly only after lost memory |
| 660 | ✓ **What the routines that do nothing stand for** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address: `ret0_`, `ret_const_`, `empty_fn_` (142 functions) | item 860: they are empty places; the fault questions are always answered no, and the listed scan tool numbers show a fixed number |
| 661 | ✓ **What the small test routines ask** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address: `is_`, `test_`, `kept_`, `gate_`, `hyst_`, `self_` (143 functions) | item 861: each name is now the question it answers; seven ask about options this ROM has off, so they always say no |
| 662 | ✓ **What the routines below `0x030000` with an address in the name do** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address, the rest, `0x000000`..`0x02FFFF` (167 functions) | item 862: yes; each has a name for its job now, and the `hold_ctl` routines are the cruise control |
| 663 | ✓ **What the fuel, timing and knock routines with an address in the name do** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address, the rest, `0x030000`..`0x04FFFF` (165 functions) | item 863: yes; parts that are switched off now say so, and "ctl7904" is the rear sensor trim |
| 664 | ✓ **What the idle, throttle and self-test routines with an address in the name do** — done 2027-01-02 (batch 77) | function names in `decoded_labels.json` that still hold an address, the rest, from `0x050000` on (145 functions) | item 864: yes; several idle air terms are 0 in this tune and say so now |
| 665 | ✓ **What the single numbers of fuel, closed loop and learning are for** — done 2027-01-02 (batch 78) | single numbers the code reads from the calibration area that have no label, read at `0x02E000`..`0x035FFF` (`docs/constants/fuel.md`) | item 865: 259 numbers named by the cell they act on; 187 seen to act in the emulator, 19 are limits no real reading reaches |
| 666 | ✓ **What the single numbers of timing and knock are for** — done 2027-01-02 (batch 78) | single numbers the code reads from the calibration area that have no label, read at `0x040000`..`0x046FFF` (`docs/constants/timing-and-knock.md`) | item 866: 260 numbers named by the cell they act on; 176 seen to act in the emulator, 16 are limits no real reading reaches |
| 667 | ✓ **What the single numbers of open loop and the cuts are for** — done 2027-01-02 (batch 78) | single numbers the code reads from the calibration area that have no label, read at `0x036000`..`0x03FFFF` (`docs/constants/open-loop-and-cuts.md`) | item 867: 329 numbers named by the cell they act on; 288 seen to act in the emulator, 20 are limits no real reading reaches |
| 668 | ✓ **What the single numbers of throttle, idle and torque are for** — done 2027-01-02 (batch 78) | single numbers the code reads from the calibration area that have no label, read at `0x050000`..`0x057FFF` (`docs/constants/throttle-idle-torque.md`) | item 868: 422 numbers named by the cell they act on; 323 seen to act in the emulator, 8 are limits no real reading reaches |
| 669 | ✓ **What the single numbers of boost, cams and pumps are for** — done 2027-01-02 (batch 78) | single numbers the code reads from the calibration area that have no label, read at `0x047000`..`0x065FFF` (`docs/constants/boost-cams-pump.md`) | item 869: 339 numbers named by the cell they act on; 291 seen to act in the emulator, 10 are limits no real reading reaches |
| 670 | ✓ **What the single numbers of sensors and network are for** — done 2027-01-02 (batch 78) | single numbers the code reads from the calibration area that have no label, read at `0x011000`..`0x02DFFF` (`docs/constants/sensors-and-network.md`) | item 870: 788 numbers named by the cell they act on; 680 seen to act in the emulator, 23 are limits no real reading reaches |
| 671 | ✓ **What the single numbers of the self-tests are for** — done 2027-01-02 (batch 78) | single numbers the code reads from the calibration area that have no label, read from `0x066000` on and below `0x011000`. No page lists them yet | item 871: 1417 numbers named by the cell they act on; 1020 seen to act in the emulator, 9 are limits no real reading reaches |
| 672 | ✓ **What the RAM cells and numbers with an address left in the name are for** — done 2027-01-02 (batch 78) | names in `decoded_labels.json` that still hold an address: RAM cells and ROM numbers | item 872: for 178 names, yes; 130 keep it because it is the only thing that tells them apart |
| 673 | ✓ **What the lookup tables of fuel, closed loop and learning are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read at `0x02E000`..`0x035FFF` | item 873: 131 tables named; 128 seen working in the emulator, 73 are flat |
| 674 | ✓ **What the lookup tables of open loop, idle fuel and the cuts are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read at `0x036000`..`0x03FFFF` | item 874: 92 tables named; 92 seen working in the emulator, 54 are flat |
| 675 | ✓ **What the lookup tables of timing and knock are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read at `0x040000`..`0x047FFF` | item 875: 72 tables named; 57 seen working in the emulator, 47 are flat |
| 676 | ✓ **What the lookup tables of throttle and torque are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read at `0x048000`..`0x050FFF` | item 876: 37 tables named; 34 seen working in the emulator, 10 are flat |
| 677 | ✓ **What the lookup tables of idle speed and idle air are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read at `0x051000`..`0x057FFF` | item 877: 79 tables named; 71 seen working in the emulator, 18 are flat |
| 678 | ✓ **What the lookup tables of boost, cams, fans and pumps are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read at `0x058000`..`0x065FFF` | item 878: 46 tables named; 42 seen working in the emulator, 27 are flat |
| 679 | ✓ **What the lookup tables of sensors, boost duty, cruise and network are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read below `0x02E000` | item 879: 118 tables named; 110 seen working in the emulator, 48 are flat |
| 680 | ✓ **What the lookup tables of the self-tests are for** — done 2027-01-02 (batch 79) | table records still named after their size and address, read from `0x066000` on | item 880: 208 tables named; 187 seen working in the emulator, 62 are flat |
| 681 | ✓ **What the stores behind the unverified RAM labels are** — done 2027-01-02 (batch 80) | about 1,450 RAM labels tagged UNVERIFIED by the tag tool | item 881: 1412 labels now have their store on file; three labels moved from an impossible address to the right one |
| 682 | ✓ **What the last unnamed cells of sensors, fuel, idle and timing hold** — done 2027-01-02 (batch 80) | RAM cells `0xFFFF2000`..`0xFFFF8FFF` with a writer and no label | item 882: 132 cells named: 10 counters, 19 flags, 73 values; 99 seen in the emulator |
| 683 | ✓ **What the last unnamed cells of the front sensor, cam rest and catalyst tests hold** — done 2027-01-02 (batch 80) | `0xFFFF9000`..`0xFFFF9FFF`, the same | item 883: 106 cells named: 40 counters, 15 flags, 43 values; 71 seen in the emulator |
| 684 | ✓ **What the last unnamed cells of the rear sensor, tumble valve and cam tests hold** — done 2027-01-02 (batch 80) | `0xFFFFA000`..`0xFFFFBEFF`, the same | item 884: 84 cells named: 19 counters, 29 flags, 17 values; 60 seen in the emulator |
| 685 | ✓ **What the ECU can tell about its own reasons is** — done 2027-01-02 (batch 80) | the log addresses scattered over items 800 to 848 | item 885: 42 addresses that say why, by symptom, on one page: `docs/which-byte-says-why.md` |
| 686 | ✓ **What the tables flat at a value other than 0 do is** — done 2027-01-02 (batch 80) | lookup tables without a definition that hold one value, not 0, as shipped (item 719 did the all-zero ones) | item 886: 228 tables hold one value, same as stock: 114 handed on as it is, 19 a factor, 15 a limit or part, 80 not seen; `docs/flat-tables.md` |
| 687 | ✓ **What the old names still quoted in label comments should read is** — done 2027-01-02 (batch 80) | label comments in `decoded_labels.json` that quote a name no label carries any more | item 887: 208 comments give today's name; `scripts/mapping/old_name.py` looks an old name up |
| 688 | ✓ **What the limits no reading can reach are** — done 2027-01-02 (batch 80) | the numbers of items 865 to 871 | item 888: 105 checks with only one possible answer, all stock: 49 never fire, 56 always do; `docs/checks-switched-off.md` |
| 689 | ✓ **What the width and form of the RAM cells are** — done 2027-01-02 (batch 81) | RAM labels whose type word does not fit the stores | item 889: 159 type words corrected, 103 of them "u32 pair"; `[7F64]` is a byte, not a timing value; map of 10,919 cells |
| 690 | ✓ **What the log lists ask for is** — done 2027-01-02 (batch 81) | `logs/logcfg.txt`, `logs/logcfg_car_groups.txt`, the pages that name a cell with its type | item 890: no channel of the log lists and no typed cell on a page asks for a wrong width |
| 691 | ✓ **What the items 800 to 888 mean for the tune is** — done 2027-01-02 (batch 81) | the findings of this line, spread over ninety items | item 891: eleven lines on `docs/findings-for-the-tune.md`, no edit proposed |
| 692 | ✓ **What the label list can answer in plain words is** — done 2027-01-02 (batch 81) | 18,000 label names and comments | item 892: `scripts/find_label.py`: address by words, and logger lines with the right width |
| 693 | ✓ **What the names used for two things should be** — done 2027-01-02 (batch 81) | names that a routine and a cell, or two cells, share | item 893: 25 names stood for two or three addresses; 28 labels got a name of their own |
| 694 | ✓ **What the RAM labels without a type word hold** — done 2027-01-02 (batch 81) | about 600 RAM labels that do not say byte, 16 bit or float | item 894: 570 labels now say byte, 16 bit, float or value with inverse |
| 695 | ✓ **What the checks of batches 70 to 81 say together is** — done 2027-01-02 (batch 81) | every check script of items 800 to 893 | item 895: 94 of 96 scripts passed at once; 870 and 871 failed on a test that was too wide, fixed; no label was wrong |
| 696 | ✓ **What the "Written by" lists leave out is** — done 2027-01-02 (batch 81) | about 120 labels whose named writer no search confirms | item 896: 127 named writers confirmed, none wrong; 52 store through addresses read from the bytes |
| 697 | ✓ **What the labels that two lines of this night name differently should be** — done 2027-01-02 (batch 82) | the label lists of the four lines of work | item 897: 72 labels named differently on two lines; 8 groups differed in meaning and are settled from the routines |
| 698 | ✓ **What the cells without a writer really are** — done 2027-01-02 (batch 82) | 20 RAM labels that say no writer or never written | item 899: 14 cells confirmed without a writer; no address table in the ROM reaches them |
| 699 | ✓ **What the cells called "no direct reader found" are read by** — done 2027-01-02 (batch 82) | 157 RAM labels with that remark | item 898: 81 of 157 cells have a reader that works through a pointer; 54 were not read in any run |
| 1600 | ✓ **What the two halves of each on/off pair of numbers must keep is** — done 2027-01-02 (batch 82) | limit pairs in the calibration, `0x0BE800`, the rev limiter | item 1600: 126 pairs; crossed, none flutters by itself, but the gap is gone and one of the two numbers does nothing. Move both by the same amount |
| 1601 | **What the limits that the logs come close to are** (batch 82) | the single numbers of items 865 to 871 against the logged readings | which checks sit within a few percent of what the car does in normal driving? |
| 1602 | **What the scan tool can read without an address is** (batch 82) | the scan tool ids and the RAM cells behind them | which named cells have an id, so a plain logger can show them? |
| 1603 | **What the signed cells are** (batch 82) | RAM labels of byte and 16-bit cells | which can go negative, so that the logger needs a signed type? |
| 1604 | **What the two model values behind `0xFFFF94B4` stand for** (batch 82) | `0xFFFF76D8`, `0xFFFF76DC`, routine `0x032204` | which one is the fuel step and which the sensor, in the front sensor test? |

Rows 9 to 16 are batch 8, added 2026-12-26, and rows 17 to 24 are batch 9, added 2026-12-28, under this heading because the
overnight job reads this table. They are leads from the census and earlier items' open points, not findings: if a row's premise
is wrong or already settled, say so and tick it.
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
