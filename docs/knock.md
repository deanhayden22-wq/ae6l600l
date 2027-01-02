# Knock and FLKC

## No longer true (checked 2026-12-30 against items up to 441, corrections item 442)

| This page says | What the ROM does | Item |
|---|---|---|
| The detector runs "on every 4th firing, cylinders 0, 6, 12, 18" | 0, 6, 12, 18 are crank steps of 30 degrees: it runs once per half turn, for every cylinder. Knock slot 0, 1, 2, 3 = cylinder 1, 3, 2, 4. | 156, 441 |
| `[6624]` is rpm x 16/9, gate at 7200 rpm | `[6624]` is plain rpm. The gate is at 12,800 rpm, so it never acts. | 156 |
| `0x043D68` holds four "retard amount" tables | They set how fast the knock baseline follows the signal. No table there retards timing. | 148 |
| `0x045BFE` is the fast retard path | It moves **IAM**. The fast retard (FBKC, `[81F0]`) is `0x04438C`. | 114, 426 |
| `[93E0]` is the logged FLKC, `0x73600` commits it | `[93E0]` is a factor of the catalyst test. There is no commit step. | 356 |
| Fine correction works down to -15 | True only outside the IAM window. Inside it, a cell at -3.8 (and 40 % of the knock advance) clears the **whole** learned table and restarts IAM at 1.0. FLKC back at 0 does not prove the knock is gone. | 243 |
| Boost disable by IAM and fine correction "is not traced" | Traced: IAM under 0.5 **and** enough learned cells below -2.0 set duty to 0. | 126, 141 |

Captured 2026-05-04. Full disassembly is in
`disassembly/analysis/knock_flkc_analysis.txt` (2,748 lines) with a
shorter summary in `knock_flkc_report.txt` (605 lines). This page is
the navigation layer + tuning-relevant summary.

**Values on this page** were re-read on 2026-10-11 from **rev 20.19c**
(`rom/AE5L600L 20g rev 20.19c.bin`, the rev on the car, md5 `92cae827…`)
through `scripts/defs.py`, with stock alongside where it differs. Corrections
items 98 and 99.

## Pipeline

Runs once per half turn of the crank, at crank steps 0, 6, 12 and 18 (30 degrees each), once for each cylinder:

```
knock_wrapper (0x43750)        — cylinder gate + status guard
      │
      ▼
knock_detector (0x43782)       — signal processing + threshold compare
      │
      ▼
knock_gain_range_select (0x43B7C) — gain range of the next window: g 0/2/4/5/6/7 (item 156; the rpm gate is dead)
      │
      ▼
task12_knock_post (0x43D68)    — per-cycle retard amount table lookups
      │
      ▼
flkc_path_J (0x45BFE)          — FAST: per-event retard + counter recovery
      │
      ▼
flkc_paths_FG (0x463BA)        — SLOW: sustained knock state machine
```

A separate task (`task11_knock_flag_read @ 0x4438C`) reads the knock
flag from a different path.

**The sampled signal (item 156).** Each cylinder's sample is one A/D read of the knock channel, gated over
35° (to 3600 rpm, 40° at 4000) .. 50° starting 20° after the edge of crank step 0 / 6 / 12 / 18. The detector's scale is
32 × log2 of the codes below 5 V, so one count is ×2^(1/32). The gain is auto-ranged per cylinder by `0x043B7C` and
undone as 32 × `[81D0+c]` − `[81B6+c]`; see `disassembly/analysis/knock_acquisition_trace.txt`.

> **Disputed 2026-10-11 — not settled (corrections item 98).** The addresses
> of `0x4438C`, `0x43D68`, `0x45BFE` and `0x463BA` are stored together in one
> 15-entry pointer list at `0x04AD6C`–`0x04ADA4`, which reads more like "called
> from a list" than the event-driven chain drawn above. `0xFFFF3234` (IAM) is
> loaded at `0x045BA4`, `0x045BBC` and `0x045D50`, and by `0x0463BA` itself at
> `0x0463D0`. Calling `0x45BFE` the per-event retard path is unverified.
> Decode before relying on the ordering.

## Key constants

All eight are read by `flkc_paths_FG` (`0x0463BA`, GBR `0xFFFF8290`), in
its advance branch `0x04648E`–`0x046532` and retard branches from `0x04669C`.
Rev 20.19c.

| Address | 20.19c | Stock | Definition name | What the code does with it |
|---|---|---|---|---|
| `0xD29EE` | **90** | 125 | Fine Correction Advance Delay | the advance branch runs only when counter `word[gbr+4]` ≥ this; otherwise it branches to `0x04679A` (`0x04648E`–`0x046498`) |
| `0xD2F48` | **0.25** | 0.35 | Fine Correction **Advance** Value | **added** to the cell value (`0x0464AE`–`0x0464B2`, `0x046534`–`0x046538`), then `float_min` against a ceiling computed at `0x0463FC`–`0x046400` from IAM and `[0xFFFF8258]` |
| `0xD2F44` | 8.0 | 8.0 | Fine Correction Advance Limit | upper bound of `float_clamp_range` (`0xBE56C`) after each step |
| `0xD2F4C` | **−15.0** | −11.75 | Fine Correction Retard Limit | lower bound of the same clamp |
| `0xD2F50` | **−1.01** | −1.40 | Fine Correction Retard Value (stored +1.01, scaling `-x`) | loaded at `0x04669C` and `0x04673A`, followed by the same clamp. Arithmetic not decoded |
| `0xD2F40` | 100.0 | 100.0 | — (no definition) | compared with `[0xFFFF8258]` at `0x04649C`–`0x0464A2`; selects between two branches that **both** add the advance value. Not a retard gate |
| `0xD2F54` | 0.35 | 0.35 | — (no definition) | stored to `[0xFFFF8290]` (this function's GBR base) when `byte[gbr+17]` ≠ 1 (`0x04652A`–`0x046532`) |
| `0xD2F58` | 0.35 | 0.35 | — (no definition) | stored to the same place when `byte[gbr+17]` == 1 (`0x046520`–`0x046528`) |

The earlier version called `0xD2F48` the retard step per knock event; the
retard step is `0xD2F50`. It called `0xD2F40` a gate on retard and
`0xD2F54`/`0xD2F58` recovery rates; neither holds as written. What reads
`[0xFFFF8290]` is settled (2026-12-30, corrections item 426): only `0x045BFE`
reads it and multiplies it by record `0x0AE2CC`, which is all zero. So
`0xD2F54`/`0xD2F58` (0.35), `0xD2F5C`/`0xD2F60` (1.4) and `0xD2F68` (2.8) have no effect. `0xFFFF8258` carried three conflicting labels in
`ImportAE5L600L.java` (`flkc_fg_limit_FR15`, `flkc_retard`,
`knock_metric_accum`). **Settled 2026-11-27 (corrections item 114, `fn_0448F4_trace.txt`):**
`0x045970` overwrites it every call with (1−w)·"KC Advance Max (Cruise)" + w·"KC Advance Max
(Non-Cruise)", w = the cruise blend `[0xFFFF90A8]`, and never reads the old value. So the FLKC
fine-correction ceiling above is built from the KC Advance Max tables, not a knock integrator.

Knock-intensity thresholds (input to level code 0/2/4/5/6/7):

| Threshold | Value (raw signal) |
|---|---|
| Above limit (code 0) | 224.0f |
| Code 2 | 160.0f |
| Code 4 | 128.0f |
| Code 5 | 96.0f |
| Code 6 | 64.0f |
| Else (code 7) | < 64.0f |

`task12_knock_post` thresholds: 80.0f (low/high gate) and 100.0f
(secondary gate).

## RPM gate

`[0xFFFF6624]` is plain rpm. The gate is at 12,800 rpm, so it never acts (item 156).

## How knock is answered, whole program (item 473, 2026-12-30)

Knock was put into the whole 20.19e program one half turn at a time. The FBKC times also match the logs.

| | FBKC | FLKC |
|---|---|---|
| Answer | -1.4° at the next half turn, floor -11.8° | -1.01° at the next half turn |
| Never both | one knock moves FBKC or FLKC, not both; 467 and 25 steps in the logs, none together (item 903) | |
| Way back | +0.35° every 560 ms (70 passes of 8 ms) | +0.25° every 720 ms (90 passes of 8 ms) |

* The two "Advance Delay" numbers are **time**, 8 ms each, not crank turns. Stock 125 is 1.0 s. One false knock is gone after 4 steps: 4.0 s at 125, 2.3 s at 70, 1.2 s at 35. When the knock is real, 35 means nearly twice as many knocks and no more timing (item 523).
* When learning opens again, FBKC comes back 0.35° every half turn, so even -4° is gone in 0.1 s. A fast return does not prove the knock has stopped.
* **Steady knock goes quiet for the ECU (item 1735):** knock at every firing is flagged for 0.1 to 0.7 s, then counts as normal, because the level follows the signal. Knock now and then stays flagged.
  One weak, steadily knocking cylinder gives one or two FBKC steps and then none. To see it, compare KnkThr by KnkCyl (both in `logcfg.txt`): 15 counts or more above the usual value at that rpm means loud all the time.
* **Who answers (steady running, 20.19e):** load under 0.95: nobody. Up to about load 1.25, or while learning is held off: FBKC. Load 1.3 and more, 1600 to 6000 rpm: FLKC.
* **Above 6100 rpm nothing new is taken off** in 20.19e and 20.18 ("Feedback Correction Range (RPM)" ends at 6000/6100; stock 6300/6400). FLKC may
  learn up to 6300 by its own range, but did not at 6200. What was taken off before stays as it is.
* **In a pull most knock is not learned.** Between 1700 and 4400 rpm at load 1.2 to 2.8, once the engine gains more than about 620 rpm/s with the plate over
  about 18°, byte `0xFFFF7BE2` = 1 and holds learning off until about 0.5 s (warm air) or 2 s (under 10 °C) after leaving that range. A moving load (0.1 from its
  short average) holds it off too. The learned cells are still used, only not changed.
* **The fourth knock in a row in one cell** passes -3.8, wipes the learned table and restarts IAM at 1.0; each further knock takes 0.25 off IAM. Eight knocks in 0.25 s end at IAM 0.

**Steady knock (item 1790).** Knock at every firing of a cylinder is flagged one to three times, then taken for normal: timing comes back in full and it knocks on. So FBKC 0 and IAM 1
prove only that nothing changed. In a pull too: one or two
steps at the start, 0 to 2.7 degrees out where 5 are needed, nothing at the top (item 1810). In a log it looks like one single knock. KnkThr by KnkCyl shows it: 40 counts or more above that cylinder's usual value (item 1773).

## Log the knock counters (item 532, 2026-12-31)

Bytes `0xFFFF81AD`, `81AE`, `81AF`, `81B0` count the knocks of cylinder 1, 2, 3, 4 since the ECU started. They miss nothing between two log rows and also count
above 6100 rpm and at light load, where FBKC and FLKC stay 0. They are in `logs/logcfg.txt`, so in every log, since 2027-01-01 (item 610).
Read which byte goes up when FBKC or FLKC steps down; `scripts/which_cylinder.py` does it for whole folders (item 1221). The totals say nothing: see below.

## Knock in a log: count the steps, not the flag (item 533, 2026-12-31)

* **Every knock that matters lowers FBKC or FLKC,** and that stays for half a second or more. Counting those steps misses nothing.
* **KNOCK_FLAG just after a pedal press at light load is noise by all signs (item 1200):** rarer with more load, no less when timing is pulled, twice as frequent after a fuel cut. Under load 0.8 no flag ever came with an FBKC step.
* **Knock goes with rising load (items 563, 1224, 1228):** at load 1.0 to 1.2 0.55 a minute with load not rising, 2.4 when it rises by over 0.1 in 0.28 s. Timing is the same as in steady driving, the mixture up to 4 % lean (item 1229), which is the best candidate but not proven. It is lean because part of the fuel stays in the port (item 1237), deeper with a cold engine (item 1238). An earlier switch to open loop would not help: 42 of 43 knocks at load 1.0 to 1.2 come with more fuel already asked for (item 1236). All knock since 20.18a together takes out 0.022 degrees on average at load 1.0 and more, and no engine speed stands out (item 1246), so no edit against it is worth making now. The knock after gear changes was mostly the cam map of 20.18 (item 1245). No timing term acts only on a rise (items 566, 1231). A lagging threshold explains it only if the signal grows much faster than load (item 1234). Knock after a gear change is a cause of its own (items 964, 1228).
* **Steady knock in one cylinder hardly shows in FBKC:** one or two flags, then the ECU takes it for normal. `scripts/loud_cylinder.py` finds it in a log made with `logs/logcfg.txt` (item 1790).
* **FBKC is blind for 0.52 s after the pedal leaves closed, then steps ten times as often as later (item 1205),** at load 1.0 and more, mostly after a fuel cut. Real knock or noise is open; `scripts/knock_or_noise.py` tells from a log made with `logs/logcfg.txt` (item 1209). Most of these steps come too late for a threshold that sank in the fuel cut (item 1212). They cost 1.4 degrees for 2 s about once in two hours (item 1217). On the highway too knock comes mostly while load is rising: six times as often when it rises fast (item 1224). So compare FBKC only at the same time after the press; from 1 s on it is nearly as in steady driving.
* **KNOCK_FLAG shows one knock in four.** It is 1 for a single firing, about 10 ms at 3000 rpm; the log has a row every 40 ms.
* **Most flagged rows mean nothing.** 1,188 rows in 17.5 hours have the flag, 1,169 of them without a step: at light load and idle the detector flags
  about every 20 s. Nothing answers under load 0.95, rising 1.0 ("Feedback Correction Minimum Load"); stock answers from 0.8. The car is at load 0.8 to 1.0
  longer than over 1.0, so "FBKC 0" on the highway often says nothing (item 1206).
* A flag at a logged load over 1.0 without a step: the plate was just opening, and the load the ECU uses was still under 1.0.

## Where to take timing out (item 537, 2026-12-31)

Use "Base Timing Primary Non-Cruise". Under load the ECU reads that one; its "Reference" twin need not follow when timing goes down.
Keep "Knock Correction Advance Max" at 3.8 or more wherever the car makes boost. Under 3.8 IAM cannot fall there any more, and after a flash the
learned grid does not work there either.

## Where the 20.19c and 20.19e logs knock (item 526, 2026-12-31)

59 events in 11 hours with the injectors on. They follow load: 0.3 a minute at load 0.9 to 1.2, 0.9 at 1.5 to 2.0, about 5 over 2.0.
Below load 1.5 the tune has 5 to 17 degrees less timing than stock at those spots, over 2.0 it has 2 to 5 more. Compare with stock's
Non-Cruise map: that is the one in use under load.

## One -1.0 in FLKC (item 609, 2027-01-01)

It means the knock flag came up for one firing in steady running. Nothing else in the program lowers a learned cell. The step is always 1.01, so it does not
tell how hard it knocked. The flag also comes up about once in ten logged minutes with all injectors off, so a single -1.0 is a question, not proof of knock.

## Sign convention

Internal FLKC working values: **positive = advance, negative = retard**,
clamped to [`0xD2F4C`, `0xD2F44`] = **[−15.0, +8.0]** deg on 20.19c (stock
[−11.75, +8.0]). Evidence: the advance branch **adds** +`0xD2F48` at
`0x0464B2` before the clamp, and the definition names the +8.0 bound the
Advance Limit. This reverses the earlier "positive = retard".

Not checked: the claim that a commit function around `0x73600` maps the
working value to `0xFFFF93E0` (FLKC) and `0xFFFF93DC` (FBKC), and any sign
flip it applies (corrections item 98).

In log column terms (see [logs.md](logs.md)):

- **FBKC** column — feedback knock correction (degrees).
  **Negative = pulling timing for active knock.**
- **FLKC** column — fine learning knock correction. Long-term learning.
- **IAM** — ignition advance multiplier. 1.0 = max. Drops only under
  sustained knock; transient knock that doesn't pull IAM is still real
  but hasn't ratcheted yet.

## Tunable tables

The Pull3DFloat descriptors used by the knock pipeline:

> **The detection threshold is RAM, not a table** — `docs/corrections.md` item
> 82, full trace `disassembly/analysis/knock_threshold_trace.txt`:
>
> ```
> threshold_A = clamp( baseline + K * deviation,          50.0,  359.0 )  -> 0xFFFF8154
> threshold_B = clamp( baseline + K * 1000.0 * deviation, 50.0, 1000.0 )  -> 0xFFFF8158
> ```
>
> `K` is `0xAE6D4` and is **dimensionless** — it multiplies a tracked deviation,
> so it is a sigma count, not knock-signal units. `baseline` (`0xFFFF8148`) and
> `deviation` (`0xFFFF8150`) are per-cylinder tracked statistics. **Lower K =
> more sensitive detection.** `r9` in the detector is the literal `0xFFFF8158`,
> not a stack frame — reading it as one is what kept this open for a year.
>
> **None of the twelve knock-detection calibrations has an `address=` entry in
> the project XML.** The whole detection front-end is invisible to ECUFlash.

| Descriptor | Used in | Purpose |
|---|---|---|
| 0x000AE284 | knock_detector | **1-D curve on the KNOCK SIGNAL** (`0xFFFF4304`, clamped >=0), 65 pt float32, data 0..304. **NOT an RPM/load or RPM/IAT threshold** — corrected 2026-08-16, corrections.md items 49/59 |
| 0x000AE290 | knock_detector | 1-D on RPM 800..8000, data 8,10,10,10,10,10,12,13,10,10 |
| 0x0AE6D4/6E8/6FC/710 | knock_detector | **the SIGMA MULTIPLIER `K`** — dimensionless, per-cylinder 18 RPM x 2 LOAD, data 3.60 -> 3.45. **NOT the threshold** (corrected 2026-08-19, item 82). The two load planes are BYTE-IDENTICAL, so the load axis is exactly flat |
| 0x0AE724/738/74C/760 | knock_detector | per-cylinder 2x2 RPM x LOAD, 1000.0 everywhere. Multiplies `K` for **threshold B only** |
| 0x0AE29C/2A8/2B4/2C0 | knock_detector | per-cylinder 1-D RPM, 16.0 everywhere |
| 0x000AE0F8 | task12_knock_post | per-cycle retard amount lookup 1 |
| 0x000AE00C | task12_knock_post | per-cycle retard amount lookup 2 |
| 0x000AE020 | task12_knock_post | per-cycle retard amount lookup 3 |
| 0x000AE10C | task12_knock_post | per-cycle retard amount lookup 4 |
| 0x000AE134 | flkc_path_J | RPM-indexed FLKC threshold |
| 0x000AE2CC | flkc_path_J | per-cyl knock retard amount |

The user-tunable table set is:

| Table | Address |
|---|---|
| Knock Correction Adv Max Cruise | 0xd5904 |
| Knock Correction Adv Max Non-Cruise | 0xd5ac4 |

(Full address/scaling reference in
[cruise-tables.md](cruise-tables.md).)

## Trend store — knock-by-cell

The append-only `scripts/analysis/trends/knock_by_cell.csv` accumulates
per-(rpm_bin, load_bin) knock event counts across every reviewed log,
with `rom_rev` as a column. This is what enables ghost-zone detection:
**a (rpm_bin, load_bin) cell with `event_count_fbkc > 0` across 3+
distinct rom_rev values is a ghost zone** — knock that persists across
revs in the same cell despite changes elsewhere.

Per [open-issues.md](open-issues.md), the current ghost zone is:

> **2200–3300 RPM × 1.0–1.4 g/rev** — knock has appeared in every
> rom_rev (stock + 20.7 + 20.8 + 20.9 + 20.10) in cells (2200, 1.17),
> (2600, 1.0), (3300, 1.36). Adjacent cells in zone hit 4/5.

The leading hypothesis is that AVCS in this zone is +5 to +11° more
advance than stock (10–15° → 20–23.5°). Decision (2026-05-03): hold
further table changes; observe whether the existing 20.x timing + AVCS
smoothing resolves it. Don't propose new edits until 2–3 fresh logs on
flashed rev are ingested.

## Boost-control coupling

The boost control system reads IAM and fine knock correction and
backs off the wastegate when they go bad. See
[boost-control.md](boost-control.md):

- Boost Control Disable (IAM) (`0xC0BFC`) = **0.50, 0.65** on 20.19c
  (stock 0.20, 0.65) — per the definition, disable below the first,
  re-enable at the second.
- Boost Control Disable (Fine Correction) (`0xC0BF8`) = **−2.0** on 20.19c
  (stock −1.0).

Both must hold, and IAM must not be being learned at that moment. `0xC0BAD` = 2 is the number of learned cells under −2.0, not a delay (items 126, 456, 492).

So sustained knock cuts boost as a side effect; you don't see this
directly in the knock pipeline but it's the safety interaction.

## Open questions (from disassembly)

Documented in `knock_flkc_report.txt`, kept here for context:

- `rpm_current @ 0xFFFF6624` is RPM-scaled (RPM × 16/9). Source likely
  computed from crank timer ISR.
- `0xFFFF63F8` is **ENGINE LOAD**, not IAT — settled in corrections.md item 9
  and stated in CLAUDE.md; IAT is `0xFFFF6364`. The detector reads it at
  `0x0437A0` into FR14 and uses it as the X axis of the per-cylinder
  RPM x LOAD lookup at `0x043858`. So the detector DOES have a load input —
  but that axis is calibrated exactly flat, which is why "knock detection has
  no load input" held up empirically while being false about the code.
- ~~`knock_metric @ 0xFFFF8258` — cumulative knock signal~~ — **wrong (item 114):** it is the
  Cruise/Non-Cruise blend of the "KC Advance Max" tables, rewritten every call by `0x045970`.
- `0x0448F4` computes `[0xFFFF8234]`, the enable of FBKC's knock step and delayed recovery
  (item 114). The FBKC window it uses is tuned in 20.19c (load 0.95/1.0, rpm 1100/1200/6000/6100,
  recovery count 70), so stock-based reasoning about when FBKC acts does not carry over.
- `0xFFFF93E0` (FLKC displayed by RomRaider) vs the internal working
  values (positive = advance, see Sign convention) — the commit function
  around 0x73600 is not checked.
- IAM is `0xFFFF3234` (corrections item 81), not `0xFFFF9270`, and it IS
  read in these paths: `flkc_paths_FG` loads it at `0x0463D0` (pool
  `0x0465B0`), and four more literals for it sit in `0x43D00`–`0x46800`
  (`0x44F70`, `0x45AC4`, `0x45D94`, `0x46060`). `0xFFFF9270` has no literal
  reference anywhere in the image. IAM is **written** by
  `0x045BFE` (steps) and `0x045B44` (restart), items 243 and 903.

## A timing drop at tip-in that is not knock

Just after the pedal is pressed, logged timing can drop by about 15 degrees for one to three rows while FBKC and FLKC stay 0. That is the
stock tip-in timing pull `[805C]` (corrections item 224), not the knock control. It shows in about 6 of 10 presses from a closed pedal.
A second drop in the same press is half as deep. After any lift, however short, the next press gets a whole one again (item 1720).

## Learning below load 1.25? Not worth it (item 593)

If "Fine Correction Range (Load)" began at 0.85 / 0.90, the highway knock would go into FLKC in place of FBKC: −1.01° for 3.6 s in place of −1.40° for 2.3 s. At the logged rate that is 0.02° less timing on average, as now. FLKC
comes back by +0.25° every 0.72 s, so nothing builds up at one knock every three minutes. What it would add: a cell left at −1 acts again on the next visit, with the present columns also at load 0.6; and a burst of four or five knocks
at load 1.15 wipes the whole learned table and takes IAM to 0.75.

## A longer hold for learned knock? (item 600)

"Fine Correction Advance Delay" counts 8 ms passes for each +0.25° back: 90 = 0.72 s. A hold of 6 s (750) keeps part of a step between pulls. **From 60 s (7500) up it turns against the engine:** at one knock every 20 s the cell goes to
−1, −2, −3, and the fourth knock wipes the whole table (item 243), so 3° of timing come back within about half a second, right after a knock. Never hold so long that a cell can reach −3.8.

**With today's 0.72 s (item 605):** at steady full load in the learning window the table is wiped when the same spot knocks every 0.5 to 2 s: after 3 to 6 knocks FLKC reaches −4, and about 3° come back in half a second. Then it starts again. A knock every 2.5 s
or slower did not wipe it in 20 s. Knock every 0.25 s does not end in that loop: IAM goes to 0 and FLKC to −15. In a log it looks like a saw: −1, −2, −3, −4, 0 with IAM at 1.0 all the time.

## Making the detector less sensitive: what it would hide (item 615, 2027-01-01)

Not a proposal. With the factor 20 % higher the detector trips by itself 4 to 11 times less often in emulation, still sees every single knock of 4 times the normal signal, and loses most of those of 1.5 times.
Log KnkSig and KnkThr first (both are in `logs/logcfg.txt`): trips just over the threshold point to noise, trips at two or three times the threshold to real knock.
