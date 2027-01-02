# Tune state — AE5L600L 20G

## Read this first: what later findings changed (2026-12-31, corrections item 575)

This page is a history. What was written at the time stays as it was; this list says which statements about the **program** are wrong today and which open points
have an answer. Which table each rev changed, and whether the program uses it: `python3 scripts/trace/rev_edits_that_work.py` (147 table edits from 20.8 to 20.19e, 28 in tables that are never used).

| This page says | What the program does | Item |
|---|---|---|
| The three open loop maps must be changed together | Only "KCA Alternate Mode" (`0xCFD30`) is used. Copies in B Low and B High do nothing. "OL B map crosses 13.82" means this map | 123, 417 |
| 20.15: throttle and amount gates block tip-in; counter 3 to 5 = 160 to 265 ms | The gate looks at the throttle **plate**, not the pedal. 5 is a number of pulses in a row, then a pause of 22 passes; only Threshold **B** counts. "1.00 ms" is really 0.25 ms | 121, 432 |
| 20.15 to 20.17a: tip-in tables A and B | Only base table B and "Compensation C (ECT)" are used | 121 |
| "AFC accel enrichment had expired" | AFC is the closed loop trim. Extra fuel on rising load is a term of its own, `[73B4]` | 111, 560 |
| `0xCC4EC` is a decel tier boundary | Right: rpm borders that choose the cell of the delay tables | 103, 113 |
| 20.17: "Timing Comp Per Gear", 5th gear | Multiplied by 0.0: no effect. Setting the factor to 1 would add 9 to 13 degrees | 128, 524 |
| 20.18: "Post-Transient Knock Window A/B Length" `0xD29C4` | Not a knock window: how long the cold-start retard `[7FBC]` waits after the pedal is let go, 4.4 s in place of 0. Works only in the first half minute after a cold start | 103, 111, 464, 1240 |
| 20.18: "Tau Input A Rising Load Activation" | The rows are not load. Row 2 works in normal driving, row 3 only with the tumble valves shut, row 1 never | 433 |
| 20.19b/c: undecoded bytes at `0xD7E4C` to `0xD7E74` | "Idle Airflow Min Target Decel Adder (RPM x ECT)": the air at closed pedal, so the rev hang lever | 130 |
| 20.19: undecoded bytes `0xD328D` to `0xD5BED` | "Timing Compensation A (IAT)" and "Knock Correction Advance Max Non-Cruise" | |
| 20.12: `0xF1054` unknown | The rpm number of the launch patch | 108 |
| No calibration lever holds the cam by coolant | The program parks the cam valve until 60 °C coolant, about 10 s of running and a learned base angle. None of these has a name in ECUFlash. A flash wipes learned values, which would explain the "lockout" on the first drive (inferred) | 127, 244 |
| 20.19d: FLKC change | It moved the load borders (`0xD2F28`) | |
| Knock advance axis fix "not yet in a bin in `rom/`" | It is, in the file called 20.19e since 29 November. See below | 128 |

| Open point on this page | Answer | Item |
|---|---|---|
| −4.20 at 3151 rpm on 8-14, "the ECU then learned" | Three knocks in 0.1 s of one cylinder; nothing was learned from it | 522 |
| Ghost zone knock, load 1.0 to 1.4 | It follows **rising** load, not a cell, not heat, not the cam | 526, 541, 563, 565 |
| Hot light-load knock until 20.18 | Ended with the cam maps of 20.18a | 552, 557 |
| A(IAT) roll-back in hot full-pedal air | Nothing is taken off from 4000 rpm up at 140 °F; a steeper table gives −3.5° | 551, 559 |
| Lean at 1.5 to 1.6 V, rich at 2.1 to 2.4 V | A curve error of 3 % plus the season; leave it | 528 |
| Rich by 0.45 AFR in open loop | The airflow curve has bumps at 2.83 to 3.52 V; the program adds nothing of that size | 521, 527 |
| IDC over 100 % | The injectors feed about 23 psi at 5200 rpm, 19 at 5600, 15.5 at 6000 | 519 |
| Fuel cut still fires on 39 of 40 lifts | The delay needs 115 to 150 counts to outlast a shift | 520 |
| 18 psi, duty and 6400 rpm edits of 20.19e untested | Still so after 7.7 h of logs; the pull that tests them is worked out | 539, 545 |

**Two files have been called 20.19e.** The one of 22 November (the car had it when it was flashed) and the one of 29 November, now in `rom/` on this branch. They differ in the rpm axis of
"Knock Correction Advance Max Non-Cruise" and one start duty cell at 6400 rpm and zero torque. The axis moves timing by 0.79 degrees at most, only above load 3.53 between about
3000 and 4400 rpm. The highest load in any 20.19e log is 3.41 (at most 3.6 as the ECU counts it), where the files are under 0.2 degrees apart: it makes no difference to the logs
so far, and they cannot say which file is on the car.

Captured 2026-06-04, updated 2026-06-05. 20.17 was driven 6-3 — a gentle 7-session commute (64 min sampled, **peak mrp only 14.35 psi**, so its top-end boost intent is still UNTESTED). Valid data (AVCS healthy, IAM 1.0 all drive). The drive was used for a deep **tip-in cusp-knock** investigation (1600-3000 × load 1.0-1.25). **20.17a built 2026-06-04**: single-variable BE-comp data reshape to defeat the low-BE tip-in cut. **Driven 6-5** (32 min, thin cusp data): first read says the cusp lean/knock is **NOT a tip-in fuel deficit** — see `20.17a verification drive (6-5)`. The earlier 5-25 AVCS-lockout note is preserved below.

**On car for the 6-5 drive:** 20.17a *as-driven* = BE-comp `0xCD14C` lift PLUS an **accidental decel-tier change** (`0xCC4EC`: 2250/3000/4500 → 1000/2000/3500 RPM, a walked-back "stock decel" leftover). Dean reverted the decel post-drive (his tool recomputed the checksum), so the **on-disk `rom/AE5L600L 20g rev 20.17a.bin` is now BE-comp-only** (11-byte diff vs 20.17 = BE-comp data + checksum). **Staged to flash next:** that clean 20.17a bin, for a **weekend long drive** (more cusp residency + ideally a real boost pull). **Verdict so far (6-5, thin data):** cusp lean/knock is NOT a tip-in fuel deficit — confirm on the weekend.
**Key reframe this session:** the cusp transient knock is probably **NOT a tip-in fuel deficit** — 20.x already runs more tip-in than stock on every lever, yet stock had zero cusp transient knock. Likely the built-engine/20G airflow transient into knock-marginal cells. 20.17a is the clean test (see `20.17 → 20.17a`). Don't move AVCS yet.
**MAF rescale status:** Dean verified converged on 378k-sample offline analysis (5-23). No MAF changes needed for 20.15. The 8-50 g/s cruise band runs −0.1% to −1.4% (median ≈ −0.5%); only the 161-180 g/s band shows a coherent −3 to −5.7% lean across 3 cells but residency is lower (boost-build transient territory). Defer.

ROM revs are in `rom/AE5L600L 20g rev X.Y tiny wrex.bin`. Bins are
overwritten in place — same filename, new content — so a recorded hash
or table dump may not match what's currently on disk. Re-extract before
acting.

The high-level direction is **cruise smoothness via cliff resolution**
in RPM × Load tables, applied across AVCS, base timing, knock advance,
OL, and CL fueling comp. The same residency-on-grid method applies to
all of them — see `methodology/cruise-residency.md`.

## Pre-20.7 history

This document starts at 20.9. Earlier revs (`AE5L600L 20g rev 20.7
tiny wrex.bin`, `20.8`, etc., plus the stock `ae5l600l.bin` and the
`13 20g Base rev 25 e garn.hex` starting point in `rom/`) exist as
binaries but their per-rev change history wasn't captured in working
notes that travel with the repo. If you need to know what changed in
an older rev, byte-diff the bins directly (e.g.,
`scripts/analysis/cross_rev_diff.py` once axis-mismatch support
lands — see [avcs.md](avcs.md) "Pending tool enhancements"). The
trend store at `scripts/analysis/trends/knock_by_cell.csv` does carry
older revs as `rom_rev` rows for ghost-zone analysis.

## What each rev changed

### 20.9 → 20.10 (cruise smoothness session, ended 2026-04-25)

| Table | Change |
|---|---|
| **Intake AVCS Cruise** | Cliff count 55 → 37. Cruise-on-cliff cells dropped to 3 (near 5–5.5° threshold floor in 0.20–0.30 load corner at 1900–2200 RPM). Closed. |
| **Base Timing Cruise** | 47 cells changed. 0.27/0.50 load columns pulled −1.4 to −2.8° at 1600–5550 RPM (those cols sat at 30°+ advance). 0.94 column got selective bumps at 1900–3000 RPM. **Side effect:** BTC-only delta at the (1900, 0.94)→(1900, 1.20) pair grew to 7.03°. **Score on Sum map (BTC + KCA·IAM), not BTC alone** — see open-issues.md. |
| **Knock Correction Adv Max Cruise** | Unchanged from 20.9. Has its own 4.57° step at the 0.94→1.20 boundary (2200–3300 RPM) but that step **opposes** BTC at the same boundary (BTC drops, KCA rises). Net Sum cliff at this pair is only −1.4 to −2.1°, not the previously-noted ~10°. Worst Sum cliff in the cruise zone is at **0.65→0.94** (KCA=0 on both sides), where Sum drops 4.9–7.7° depending on RPM. See `open-issues.md` "Cruise-zone advance cliffs" for the full table. |
| **OL B Low / B High** | At the 4-25 snapshot, unchanged. Superseded by 4-27 amendment below. |
| **CL Fueling Target Comp A (Load)** | Unchanged. Essentially flat. |

### 20.10 amendments (4-27 part-throttle / OL fueling chat, 2026-04-28)

Same `20.10` file, overwritten in place with additional changes:

- **Primary OL Fueling B Low + B High + KCA Alt** (kept identical per
  the all-three rule — see [ol-fueling.md](ol-fueling.md)): smoothed
  to reduce column-direction cliffs.
  - Cliff at 0.57→0.73 column (high-RPM) reduced ~25%: 4400 row, AFR
    drop went −1.26 → −0.97.
  - Cliff at 1.17→1.36 column softened: 2200 row, −0.86 → −0.39.
  - Method: graduated leanout +0.21 to +0.40 AFR in 3700–5500 RPM ×
    0.73–1.36 cells; mostly +0.32 to +0.40 in column 1.36 across
    2200–6000 RPM. 6000–6600 RPM extended +0.07 to +0.25.
  - One cell deliberately **richer**: (2200, 1.17) by −0.10 AFR, paired
    with leaning (2200, 1.36) by +0.37 — smoothed gradient between the
    two.
- **Other tables also changed in 20.10** (per byte-diff of 20.9 →
  20.10), origin not established in the 4-27 chat — likely from a
  parallel session: Max Wastegate Duty (0xc0fe0), Initial Wastegate
  Duty (0xc11d8), Overrun Fueling RPM Resume Threshold (0xceed0),
  Base Timing Primary Non-Cruise (0xd48d4 — companion to the Cruise
  change), Base Timing Reference Cruise + Non-Cruise (0xd4a94, 0xd4c54),
  Intake Cam Advance Non-Cruise (0xdac34 — companion to AVCS Cruise).

**Verification — 4-27 logs (3 logs, ~36k samples):**

- cmd-vs-actual fueling delta improved: +0.26 (20.9) → +0.14 (20.10) in
  4000–4500 OL, 0.7–1.3 load. Engine now closer to commanded.
- WBO2 went leaner ~0.08 in 3500–4000, 1.0–1.3 load (target effect,
  achieved).
- **Knock activity up significantly in the leaned cells:**

  | Cell | Before | After |
  |---|---|---|
  | 3500–4000, 1.0–1.3 | 0.0% | 2.9% |
  | 4000–4500, 0.7–1.0 | 0.0% | 8.7% |
  | 4000–4500, 1.0–1.3 | 0.0% | 9.9% |
  | 3500–4500, 1.3–1.6 | 0.0% | **34.1%** |

- IAM still 1.000 — knock not sustained enough to ratchet.
- **Confound:** timing + AVCS were also changed simultaneously, so
  knock can't be cleanly attributed to the OL leanout alone. See
  [open-issues.md](open-issues.md) for the disentangling plan.

**Two distinct knock event patterns identified in 4-27 logs:**

1. **Log 0002, one event, 16 samples in 0.7s** — 6-second steady
   tip-in, AVCS pinned at 0° the entire time. Not a shift event.
   AVCS map appears to command 0° in 3500–4500 RPM × ~1.2 load ×
   non-cruise (static map issue).
2. **Log 0003, one event, 13 samples** — post-DFCO recovery with AVCS
   ramping 0→23° at ~18°/s. Knock fires at AVCS=12° (mid-ramp).
   Matches the "tip-in + AVCS ramp lag" hypothesis. AFC accel
   enrichment had already expired before knock — extending its decay
   tail could help.

### 20.10 → 20.11 (5-2 log analysis session, 2026-05-03)

File: `rom/AE5L600L 20g rev 20.11.bin`.

- **AVCS Cruise + AVCS Non-Cruise** (paired, identical 7-cell change):
  softened the 1900↔2200 / 0.20–0.30 cliff (35 mph stutter zone).
  - Lifted: (1600, 0.20) 5.0→6.5; (1600, 0.30) 9.5→11.0; (1900, 0.20)
    9.5→11.0; (1900, 0.30) 13.2→14.5.
  - Dropped: (2200, 0.20) 14.0→13.5; (2200, 0.30) 18.0→17.5; (2500,
    0.30) 20.0→19.5.
  - Reduces 1900↔2200 cliff from 4.5–4.7° to 2.5–3.0° at the 35 mph
    residency cells.
- **Base Timing × 4 variants** (Primary Cruise, Primary Non-Cruise,
  Reference Cruise, Reference Non-Cruise — kept identical, 25 cells
  each):
  - **1.20 load column** pulled −0.4 to −2.1° (mostly −1.0 to −1.8°)
    from 1900 to 5900 RPM. Targets the 38540/38622/38777-knock cluster
    at 2200–3000 RPM × 1.0–1.2 load.
  - **3.07 load column** pulled mostly −0.7° from 3000 to 7000 RPM.
    Targets the 32871 high-RPM/high-load OL knock at 4247 / 3.30.
  - **(2200, 3.07) intentionally bumped UP**: raw 69→70, +0.35° —
    smoothing only, prevents a steep cliff into adjacent cells in the
    3.07 column. Confirmed intentional, **not** an error.
- **MAF Sensor Scaling** (0xd8c9c, 32-entry float table + 3 extended
  cells past idx 31):
  - Pulled idx 11 (1.302V): 4.890 → 4.700 g/s (−3.90%)
  - Pulled idx 12 (1.363V): 5.681 → 5.625 g/s (−0.99%)
  - Pulled idx 30 (2.388V): 38.329 → 37.573 g/s (−1.97%)
  - Pulled idx 31 (2.449V): 43.067 → 42.218 g/s (−1.97%)
  - Bumped 3 extended cells UP: 133.114 → 135.790, 155.534 → 161.849,
    167.332 → 172.402.
  - **Method:** per-cell wbo2 vs commanded AFR. ECU was consistently
    pulling fuel (negative trim) at those V points — engine running
    rich there — MAF over-reading airflow. Pulling MAF down brings
    ECU's calc in line with delivered AFR. Independent of FBKC/load
    knock — different correction loop on a different axis.
- **0xffb88 region** updated automatically (firmware
  checksum/signature).

**20.11 in-rev findings (cumulative over 6 logs: 5-8, 5-10/log0003,
5-11/log0001+0002+0003, 5-12; full per-log writeups in
`logs/REVIEW_LOG.md`):**

- *35 MPH stutter not fully resolved.* AVCS-led clusters concentrated
  at 2500-3000 RPM × 0.20-0.30 load (25/82 clusters on 20.11). Root
  cause: a single-cell peak at (2500, 0.20) = 18° on AVCS Cruise,
  inherited from 20.10 — the 20.11 1600/1900 fix didn't reach it.
  Motivated 20.12's AVCS plateau extension.
- *Ghost zone 2200-3300 × 1.0-1.4 g/rev elevated on 20.11.* 4 of 4
  zone-exposed logs fired FBKC<0 in zone. 20.10 pooled = 85.4
  FBKC<0/zone-min; 20.11 pooled = ≥217/zone-min. IAM held 1.000 in
  every log. Not single-log noise.
- *5-12 added a high-RPM ghost extension* at 4000-4400 × 1.0-1.17
  (15 fresh FBKC<0 from one partial-throttle climb pull).
- *5-11/log0001 added a low-RPM ghost extension* at 1250-1750 × 1.0
  (23 FBKC<0). All three sub-zones likely share a root.
- *Post-20.10 OL knock 3500-4500 × high-load still firing.* 5-10's
  log0003 ratcheted FLKC=-1 across two pulls; 5-11/log0001's WOT pull
  (sole sustained TPS>95 on 20.11) hit FBKC -1.4 / FLKC -1.0 at
  4039-4497 × 3.43-3.86, then recovered. Motivated 20.12's BT retard
  at L=2.25-4.00 and Max WG cut.
- *WOT health (5-11/log0001):* peak mrp 21.74 psi at 4071 RPM, target
  22.29, 97.5% attainment. Healthy. 5-10 had 1.04-1.05 over-target on
  similar RPM, which is what the Max WG cut was sized against.
- *AVCS-swing "regression" claim from 5-10 doesn't hold up* under
  strict-SOP measurement. Recomputed: 4-27=1.84, 5-2=5.84, 5-8=3.73,
  5-10=4.19, 5-11=5.60, 5-12=2.63 clu/min. 20.11 vs 20.10 inconclusive.
  AVCS osc at 2000-RPM band is real (16/21 events in 5-11/log0001)
  but the monotonic upward trend was a methodology artifact.
- *MAF rescale moved trim health right direction.* 20.10 in_tol 50%,
  mean|c| 1.92%; 20.11 in_tol 82-89%, mean|c| 1.05-1.34% across 4
  logs. But 5-12 introduced a new mid-V slope walk (V=1.91→2.45,
  -1.79% → -4.44% — engine ~3-4% richer than cmd in that band).
  Tracked but didn't trigger action on 20.12.

### 20.11 → 20.12 (2026-05-10)

File: `rom/AE5L600L 20g rev 20.12.bin` (md5
`534720b84959cac2a0f14ee641cc6360`).

- **AVCS Intake Cruise (0xDA96C) + Non-Cruise (0xDAC34)** — paired,
  identical 12-cell edit per table. Plateau extension on the 0.20 and
  0.30 load columns to match higher-load (0.50+) column shape.
  - 0.20 column: (2200) 13.5→14.0, **(2500) 18.0→15.0**, (2800) 15.0
    (keep), (3000) 12.5→14.0, (3400) 9.0→10.0, plus shape-only
    (3800) 5.0→6.25.
  - 0.30 column: (2200) 17.5→18.0, **(2500) 19.5→18.0**, (2800)
    17.5→18.0, (3000) 15.5→17.0, (3400) 12.25→13.25, plus shape-only
    (3800) 8.0→9.25.
  - 0.50 column: shape-only (3800) 11.0→11.76.
  - The (3800) edits at all three loads are sub-1% strict-cruise
    residency, accepted as shape-only edits per the residency
    threshold rule — they smooth the column but won't appear in
    logs to verify.
  - Targets the 2500-3000 RPM × 0.20-0.30 AVCS-led stutter zone
    (19 of 25 clusters on 20.11 fired in this region).
- **Base Timing × 4 variants** (Primary Cruise/NC, Reference Cruise/NC
  — locked-identity holds, all four byte-identical to each other):
  30 cells retarded per table, -0.35 to -1.05°.
  - Cruise-side cells (2800-4150 RPM × 0.20-0.70 load): pulls
    timing in the AVCS-led stutter zone (timing osc is a
    co-participant in the stutter signature).
  - High-load cells (2800-4150 RPM × 2.25-4.00 load): pulls timing
    in the post-20.10 OL knock zone (3500-4500 RPM × high load,
    14 FBKC events on 20.11's 5-10 log).
  - One rev tests both hypotheses simultaneously. Scorecard's
    `timing_osc_per_min` resolves the cruise-side question;
    `total_knock_per_min` and `min_fbkc_depth` resolve the OL
    question.
- **Max Wastegate Duty (0xC0F58)** — 70 cells reduced, -0.4 to -2.1%.
  Spool-region focus: 1350-2200 RPM band gets the bulk of the pulls.
  Absolute max raw stays at 32768 (50.0% full-range). Reduces spool
  aggressiveness, not the ceiling — `glide-not-slam` per memory.
- **Initial WG Duty (0xC1150):** UNCHANGED.
- **Target Boost (0xC1340):** UNCHANGED.
- **MAF Sensor Scaling (0xD8C9C):** UNCHANGED (deferred to 20.13+
  pending more 20.11/20.12 cruise samples per small-sample reasoning).
- **0xF1054 (2 bytes):** changed; possible FFS RPM delta or similar.
  Identity to confirm on next verification pass.

**20.12 flashed between 5-12 and 5-17.** Verification drive on 5-17
produced 6 logs in `logs/5-17 20.12/` (log0002, log0003-0006, log0007;
total ~5.7 h of operation — log0002 at 157.6 min and log0007 at 133.7
min are full road sessions, the rest are 12-14 min each).

**20.12 verification — 5-17 logs vs 20.11 baseline (scorecard delta):**

| Gate | 20.11 → 20.12 | Result |
|---|---|---|
| AVCS plateau drops global stutter signature (gate <1.80) | 1.89 → 1.37 | **PASS** (-0.53) |
| BT retard reduces cruise-side timing osc (gate <0.70/min) | 0.87 → 0.71 | **MARGINAL** (-0.17, just over gate) |
| BT retard reduces OL knock events (gate <0.40/min) | 0.64 → 0.26 | **PASS** (-0.38) |
| BT retard reduces FBKC depth (gate shallower than -4.0°) | -4.2° → -7.0° | **FAIL — regressed -2.8°** |
| Max WG smooths spool (attn 0.75-0.90, no overshoot >1.05) | attn 0.77 → 0.83; peak mrp 13.56 → 9.87 psi; 0 overshoot pulls | **PASS** |
| AVCS-led clusters at 2500-3000 × 0.20-0.30 (gate ≤10, was 19) | TBD — needs per-cell cluster re-bin on 5-17 data | Open |

Also moved on 5-17 data:
- `rpm_swing_per_min`: 2.38 → 1.07 (-1.31, big improvement)
- `throttle_hunt_per_min`: 0.50 → 0.23 (-0.27)
- `afr_osc_per_min`: 1.20 → 0.90 (-0.30)
- `ffb_wbo2_div_per_min`: 2.81 → 2.05 (-0.76)
- `maf_corr_mean_pct`: -1.08% → **+1.83%** (sign flip; engine now leaner
  than commanded — likely the long log0007 sat in cells where wbo2
  ran lean of FFB; 20.12 didn't touch MAF directly)
- `maf_corr_mean_abs_pct`: 1.43% → 2.39% (trim health degraded)

**Headline 20.12 read:** 3 gates passed, 1 marginal, 1 regressed. The
event-count regression (FBKC depth -4.2 → -7.0) is concentrated in
the **ghost zone proper at 2600-3300 RPM × 1.0-2.0 g/rev** — the BT
retard was applied at L=2.25-4.00 and missed the dominant ghost
cells. log0007 hit this cluster hard:

- 2600 × 1.17: 81 FBKC<0, min -7.0°
- 2600 × 1.36: 23 FBKC<0, min -7.0°
- 2600 × 1.51: 23 FBKC<0, min -6.65°
- 2600 × 1.64-1.95: 30 FBKC<0, min -5.6 to -6.3°
- 3000 × 1.95-2.6: 89 FBKC<0, min -3.85 to -5.6°
- 3300 × 1.51-1.95: 44 FBKC<0, min -5.6 to -6.65°
- Plus FLKC ratchet at 3300-4000 × 2.0-3.0 (57 FLKC events on 5-17).

This is a worse cluster (deeper) than anything seen on 20.11 — both
the OL knock zone and the ghost zone proper need attention in 20.13.

### 20.12 → 20.13 (2026-05-17 — built today, not flashed)

File: `rom/AE5L600L 20g rev 20.13.bin`.

Rom byte-diff (`scripts/analysis/rom_diff.py`): **439 bytes** in **43
runs** (after the 5-21 axis revert — see #3 below). Full cell-by-cell
decode done 2026-05-21 (byte-diff of the two bins, all changed tables
decoded in scaled units).

| Table region | runs | bytes | addr range |
|---|---:|---:|---|
| AVCS Intake Cruise (`0xDA96C`) | 9 | 38 | 0xDA96D–0xDAA90 |
| AVCS Intake Non-Cruise (`0xDAC34`) | 8 | 37 | 0xDAC58–0xDAD58 |
| Firmware checksum (auto) | 1 | 4 | 0xFFB88–0xFFB8C |
| OL fueling block (3 tables, all-three) | 24 | 426 | 0xCFD68–0xD04F1 |
| **Timing Compensation A (IAT)** (`0xD3288`) | 1 | 11 | 0xD328D–0xD3298 |

(`rom_diff.py`'s KNOWN_TABLES doesn't carry the OL-fueling, IAT-comp, or
AVCS-axis addresses, so it lumps them into "(unknown region)
0xCFD68–0xDA932". The table above is the resolved identity per
`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml`.)

**1. OL richening (DOCUMENTED, intentional).** Three tables changed
**byte-identically** — 117 cells each, same coords, same values
(all-three rule confirmed, see [ol-fueling.md](ol-fueling.md)):

- Primary OL Fueling (KCA Alternate Mode) — `0xCFD30`
- Primary OL Fueling (KCA Additive B Low) — `0xD0244`
- Primary OL Fueling (KCA Additive B High) — `0xD0404`

(Failsafe `0xD05C4` and Failsafe-KCA-Alt `0xCFEF0` were **not** touched.)
Predominantly richer, sized to the 5-17 knock clusters:
- 2600-3300 RPM × 1.0-2.0 load: −0.1 to −0.5 AFR (the FBKC −7.0° depth
  cluster).
- High-RPM/high-load 4000-5500 × 1.36-1.95: the largest pulls, −0.7 to
  **−1.04 AFR** (the FLKC ratchet band at 3300-4000 × 2.0-3.0 and above).
- A handful of low-RPM/high-load cells (800-1900 × 2.28-2.90) leaned
  slightly +0.07 to +0.23 — gradient smoothing, not a richening target.

**2. AVCS plateau extension (DOCUMENTED, intentional).** Cruise +
Non-Cruise, **20 paired cells** (byte-identical between the two tables):
0.30 column lifted 0→5°; 0.50 column flattened to a 10° plateau across
1900-3400 (was 1.75-7.0°); 0.60/0.70 selective bumps; and the 18° peak
**trimmed to 17°** at high-RPM/high-load (0.80×4150, 0.90×4750,
1.00×5500) plus 1.20×1100 17→16°. Extends 20.12's plateau work.

**3. Three changes NOT in the original announcement (surfaced by the
5-21 diff per `feedback_verify_rom_changes_against_user_claims`; Dean
confirmed to document and keep — all judged in-line with active knock
issues):**

- **Timing Compensation A (IAT)** (`0xD3288`, scaling
  `IgnitionTimingCorrection(degrees)`, axis = intake-air temp −40→110°C):
  11 cells, **added retard at hot IAT** (cells ≤0°C untouched):
  10°C −0.70°; 20-30°C −1.05°; 40-70°C −0.70°; 80-90°C −0.35°;
  100-110°C −1.05°. End state: −1.41° at 10°C ramping to −8.09° at
  110°C. **Alignment:** IAT rises under sustained boost, so this is a
  second lever (IAT axis) on the **same** high-load knock cluster the OL
  richen targets — complementary, plausibly helpful. **Caveat:** it
  confounds 20.13 knock attribution (OL-richen vs IAT-retard both pull
  the same cells the same way; scorecard can't separate them).
- **AVCS Cruise RPM axis** breakpoint idx1 had moved **1100 → 1300 RPM**
  (`0xDA930`) while the Non-Cruise axis (`0xDABF4`) stayed at 1100 —
  this was an **accidental** edit (would have de-paired the two AVCS
  tables' RPM axes). **Reverted locally 2026-05-21**; both axes are back
  at 1100 in the bin. This is why the diff is now 439 bytes / 43 runs
  (was 440 / 44).
- **AVCS Cruise-only cell** (0.20 load, 1000 RPM): 0.50 → 0.00°, with
  **no** matching Non-Cruise edit. Sub-1% residency → shape-only per the
  residency-threshold rule; not a testable hypothesis. Kept.

**MAF Sensor Scaling (0xD8C9C):** UNCHANGED. MAF rescale work is in
progress against the 20.12 5-17 evidence (Dean working on it manually
— "a lot of info, going to take some time"). Targeted for 20.14.

**20.13 flashed; verified on 5-22 (2026-05-22).** One long log
`logs/5-22 20.13/log0001.csv` (249,171 samples / ~166 min, 1 road
session). Scored against the pre-drive gates:

| Gate | 20.12 → 20.13 | Result |
|---|---|---|
| OL richen kills FBKC depth (gate shallower than -4.5°) | -7.0° → **-2.8°** | **PASS** |
| FLKC ratchet at 3300-4000 × 2.0-3.0 (gate <0.05/min) | 0.166 → **0.000**/min (55 → **0** events) | **PASS (strong)** |
| AVCS work tightens cluster (gate avcs_osc <1.0/min) | 1.127 → 1.114 | **FAIL — didn't move** |
| OL richen no wbo2 blowback (gate ≤2.5/min) | 2.05 → 2.00 | **PASS** |

- **IAM held 1.000 the entire drive; FLKC never ratcheted negative
  anywhere.** No learned-knock damage. The severe knock is gone.
- **Caveat — knock is de-fanged, not eliminated.** Depth dropped
  decisively (nothing deeper than -2.8° in the whole 2600-3300 × 1.0-2.0
  band, was -7.0°) but shallow FBKC trims got **more frequent and more
  spread**. Cluster band fbkc<0 samples: 20.12 log0007 = 468 (deepest
  -7.0°) → 20.13 = 774 (deepest -2.8°), and the 3000-RPM row + upper
  3300 row (1.36-1.95) now show shallow knock that 20.12 log0007 didn't.
  Normalized by duration the shallow-knock rate rose ~33%. Reading: the
  cells are still right at the knock threshold; the ECU now catches it
  with many small -1.0 to -2.8° trims instead of occasional -7.0° slams.
- **ATTRIBUTION CONFOUND stands:** OL richen and the IAT retard both
  pull these same cells the same way — this is "OL richen AND/OR IAT
  retard worked," not OL richen alone.
- **AVCS gate failed for a clear reason:** the 20.13 edit lifted the
  0.30/0.50 columns, but the residency-weighted oscillation lives in the
  **0.20 load column at 2800-3000 RPM** (3000×0.20: 46→48 events;
  2800×0.20: 25→28; 2500×0.20: 19→19 — essentially untouched). 123 of
  185 osc events still in the 2500-3000 × 0.20-0.30 zone. Next AVCS lever
  is the 0.20 column, not 0.30+.
- **Also moved (scorecard, 20.12 → 20.13):** `mean_target_attainment`
  0.829 → **0.955** (boost healthier, 37 pulls, 0 wgdc-pegged);
  `rpm_swing_per_min` 1.069 → 0.921; `ffb_wbo2_div` 2.05 → 2.00;
  `maf_corr_mean_abs_pct` 2.393 → **1.121** (trim health improved — but
  20.13 didn't touch MAF; drive-context shift). Slight regressions:
  `afr_osc_per_min` 0.904 → 1.011, `stutter_signature_per_min` 1.366 →
  1.451 (minor; possibly the OL richen adding small AFR ripple).

### 20.13 → 20.14 (staged 2026-05-22 — pedal map; bin exists, not yet driven)

Driven by Dean's "sluggish off the line" report. Analysis on the 5-22
log established that 20.13's pedal map gives **less than half** the
low-RPM throttle stock does at light pedal (16.5% APP @ 800 RPM:
commanded throttle 8.6% vs stock 18.9%) — the cruise-hunting fix that
lowered the 16.5% column also flattened/inverted stock's low-RPM
"tip-in hump." See `methodology/` and the new `pedal-map.md` /
`feedback`/`project` memory for the DBW pedal→ratio→throttle chain.

**1. Pedal-map hump restore (Sport map `0xF99E0`; i==s==sharp identical).**
8 cells, low-RPM launch block only, partial-restore toward stock
(monotonicity-capped under the unchanged 31% column):

| RPM | APP col | 20.13 RQTQ | → 20.14 | raw |
|---|---|---|---|---|
| 800 | 16.5% | 109.9 | 135 | 17280 |
| 1200 | 16.5% | 127.2 | 150 | 19200 |
| 1600 | 16.5% | 135.1 | 155 | 19840 |
| 2000 | 16.5% | 133.5 | 155 | 19840 |
| 800 | 25% | 137.4 | 150 | 19200 |
| 1200 | 25% | 165.6 | 178 | 22784 |
| 1600 | 25% | 194.2 | 210 | 26880 |
| 2000 | 25% | 197.8 | 218 | 27904 |

(Values scaled Requested Torque, ×128 = raw uint16. 10% column left
alone — already ≥ stock. All rows ≥2400 left alone — keeps clear of the
2700-3300 steady-cruise hunt band and the spool region.) Recovers ~70-80%
of the stock low-RPM throttle: commanded throttle at 16.5%@800 goes
8.6% → 15.4% (stock 18.9). **Dean applied + lightly smoothed this in his
tool**; the smoothed commanded-throttle surface was reviewed — monotonic
across the driving range (only inversion is the 6400-RPM rev-limiter
taper), hump restored, 2700-3300 hunt rows untouched (gain stays 0.83
vs stock 0.97 %thr/%APP).

**Push-further rule (if still soft):** each cell must stay below the cell
to its right; the 16.5% column has the most headroom under its 25%
neighbor. Going fully to stock requires lifting 31%/37%/44% too, which
re-creates stock's steep 10%→16.5% tip-in cliff (the thing the hunt fix
removed) — so increment the 800-1600 rows modestly, don't overshoot.

**2. MAF rescale** — Dean working offline on the 20.12 5-17 evidence.
Outcome (5-23 analysis, 378k samples): current MAF curve is converged
across the cruise band (8-50 g/s runs −0.1% to −1.4%). No MAF table
changes shipped in 20.14. See `### 20.14 verification drive` below for
the residency-weighted check.

**Evaluated and DEFERRED for 20.14 (with reasons):**
- **AVCS:** no broad work. With steady inputs at low RPM, true AVCS
  hunting is <1% — most low-RPM cam motion is legitimate commanded sweep.
  Only confirmed steady hunt is the 0.20-load column at 2800-3000 (the
  25-mph cruise stutter; gate-3 miss) — ~4% of low-RPM time. Optional
  micro-smooth later if it nags; the pedal hump may mask it by getting
  through the light-load zone faster.
- **Timing cliffs / knock:** not the low-RPM smoothness lever. Steady
  low-RPM timing osc is ~1%, only 3% knock-adjacent, and clusters at
  0.30 load (not the 0.65→0.94 BTC cliff). Dean accepts the shallow
  -1.4 to -2.8° FBKC ("noisy engine, not worried").

**Key finding behind the deferrals:** the low-RPM "not super smooth"
feel is **transient (load/throttle transitions), not steady-state
hunt** — held steady, the engine is calm (≤1% osc on AVCS/timing/RPM).
So the lever is spending *less time* in the low-RPM transition zone,
which the pedal hump does directly. Also confirmed: during take-offs
the driver is **not** pedal-chasing — APP-vs-RPM correlation median
−0.50 (foot eases as revs climb) while commanded throttle holds/rises;
the torque-based DBW scales throttle up with RPM correctly.

### 20.14 verification drive (5-23, three logs)

Flashed and driven 2026-05-23. Three logs: log0001 (warm, 24 min city,
WOT pull, 125 FBKC<0 with min −4.2°), log0002 (cold start, 8.9 min,
0 knock, 25-mph AVCS hunting), log0003 (BIG way-home, 253 min, 21 psi
peak boost, 699 FBKC<0, FLKC latched in some boost cells).

**Pedal-hump scoring:**
- **PASS** — stutter_events/min: 6.02 (20.13) → **3.95** (20.14 big log) = −34%. The 20.14 lever measurably reduced stutter signature.
- **Subjective:** Dean reports sluggishness fix achieved; low-RPM transit feel is improved.
- Cold 25-mph stutter still present but separate mechanism — AVCS oil-hydraulics-limited cam tracking during warmup (`avcs_pct_zero` 86% in first 100s, then bimodal 0°↔20° as oil warms). Not a calibration issue; oil viscosity. No calibration lever in this ROM gates AVCS by ECT directly. Accept as cold-start character.

**MAF check** (`378k samples, Dean's offline analysis`):
| g/s range | avg correction | comment |
|---|---|---|
| 8–50 (cruise band) | −0.1% to −1.4%, median ≈ −0.5% | **clean** |
| 50–90 (mid-load) | +0.81 to +2.56% | mild positive bias, 4-cell coherent |
| 89–135 | −1.13 to −0.30% | near-neutral |
| 161–180 | −3.07 to −5.73% | coherent 3-cell lean band; lower residency (boost build) |
| 203–286 | mixed, max +3.76% | high-boost samples, noisier |
| 349+ g/s | flagged unused | exclude |

**Verdict: no MAF changes for 20.15.** The 161-180 band is the only candidate for a future minor bump (+3-5%) and is deferred until more samples accumulate.

**Lean-on-accel discovery (the headline new finding):**
Diagnosed across all three logs and especially log0003. 279
tip-in-shortfall lean events in 253 min (1.1/min), median lean peak
+7.22 AFR, in OL at throttle-opening transitions. Mechanism: tip-in
enrichment effectively inactive in 20.14 due to two coupled issues:

1. **Min Throttle Activation at 2.0%** (20.x value vs stock/garn 0.85%) — DBW-smoothed pedal ramps produce ~1.5-2%/sample throttle Δ, below the gate.
2. **BoostErr comp curve calibrated for stock's structurally-elevated target boost.** Stock keeps target ~5-12 psi ABOVE achievable at light-throttle/mid-RPM, so BE during transients lives ABOVE the 9.9 psi axis top (comp = 0%, neutral). The 20.x base was edited to bring target closer to achievable, which moved BE distribution into the 2-6 psi range (BE comp = −50 to −80%, suppression zone). See `project_target_boost_tipin_coupling.md` memory for the coupling.

Sample-105349 root cause walk-through preserved in
`scripts/analysis/quick_5_23_105385_drill.py` output.

**Knock map after shift-knock filter** (see
`project_shift_knock_filter.md`): 699 raw FBKC<0 reduced to **447
real load-knock samples** (36% were shift-related false positives,
including ALL of the 1600/1900 × 1.00 cells). The cleaned cluster is
2600-3700 RPM × 1.00-1.17 load, peak −8.05° at 3000/1.17. This may
partially resolve with the 20.15 tip-in fix (less transient lean →
less heat dump arriving at the transition cusp).

### 20.14 → 20.15 (staged 2026-05-23 — tip-in enrichment fix)

The full changeset, with byte-level edits to flash:

**1. Min Tip-in Throttle Activation** (`0xCC4A0`, float, %):
- 2.00 → **0.85** (match stock/garn — DBW-smoothed ramps now pass first gate)

**2. Min Tip-in IPW Activation** (`0xCC4A4`, float × 0.004 → ms; *the real scale is × 0.001 and the definition shows that since 2027-01-01: 330 = 0.330 ms, 250 = 0.250 ms*):
- 1.32 ms (raw float 330) → **1.00 ms** (raw float 250)
- Lets smaller computed enrichments still apply; smooth-ramp throttle changes now have a chance to clear post-comp.

**3. Tip-in Applied Counter Threshold A** (`0xCD165`, 16 uint8, ECT-indexed):
- All 16 cells: 3 → **5** (match garn)
- Extends the enrichment window from ~160ms to ~265ms.

**4. Tip-in Applied Counter Threshold B** (`0xCD175`, 16 uint8):
- All 16 cells: 3 → **5** (paired with A)

**5. Tip-in BoostErr comp axis compression** (`0xCD128`, 9 floats × 4 bytes):
- Compresses the axis from 0-9.9 psi to **0-6.7253 psi** to fit the observed BE distribution. **DATA bytes at `0xCD14C` UNCHANGED** (preserves the Subaru-tuned S-curve shape).

| cell | current axis psi | **new axis psi** | raw float (current) | **raw float (new)** | comp % at this cell |
|---:|---:|---:|---:|---:|---:|
| 0 | 0.00 | **0.000** | 0.0000 | **0.0000** | −90.62 |
| 1 | 1.24 | **0.930** | 64.1265 | **48.0949** | −87.50 |
| 2 | 2.48 | **1.860** | 128.2531 | **96.1898** | −81.25 |
| 3 | 3.71 | **2.790** | 191.8624 | **144.2847** | −73.44 |
| 4 | 4.95 | **3.710** | 255.9890 | **191.8624** | −63.28 |
| 5 | 6.19 | **4.640** | 320.1155 | **239.9573** | −50.00 |
| 6 | 7.43 | **5.570** | 384.2420 | **288.0522** | −32.03 |
| 7 | 8.66 | **6.500** | 447.8514 | **336.1471** | −5.47 |
| 8 | 9.90 | **6.7253** | 511.9780 | **347.7985** | 0.00 |

Anything BE > 6.7253 psi clamps at comp = 0 (neutral). The tight final cell (6.50 → 6.7253, 0.23 psi span) creates a sharp "soft clamp" shoulder.

**Why this combination:**
- Throttle gate at 0.85% + IPW gate at 1.0 ms together let smooth pedal ramps with reasonable RPM comp clear the floor at moderate BE.
- Applied counter 5 doubles the enrichment window so tip-in lasts long enough to bridge the AFC-PI catch-up time.
- The BE axis compression is shape-preserving (zero data bytes change). It moves the Subaru-tuned S-curve to operate at the BE values you actually see (2-6 psi instead of 7-12 psi).
- **No changes to RPM comp.** Already aggressive in 20.x (+71% at 2800 RPM, +87% at 3600). Doesn't need a touch and adding a 5th lever hurts test attribution.
- **No changes to base Tip-in A/B tables.** 20.x values are already 17-32% bigger than stock — magnitude is fine, the gates were the bottleneck.
- **No changes to target boost map or its compensations.** This avoids re-touching the WGDC/spool work from 20.12.

**Coverage prediction:** ~30-45% of the 279 lean events should now fire tip-in (those with throttle stab ≥7% AND BE ≥ 4-6 psi). Smooth ramps under ~4-5% per sample remain blocked by the 1.0 ms IPW gate and won't fire. That's acceptable; the deepest lean events tend to be the harder stabs.

**Gates for scoring 20.15** (see `open-issues.md` for the full table):
- **G1 (primary):** tip-in-shortfall events/min: 1.10 → target **< 0.8** (a ≥30% reduction)
- **G2:** median lean peak: 7.22 AFR → target **< 6.0**
- **G3 (regression check):** CL steady cruise AFC mean shifts: must stay **within ±1.5%** (no over-enrichment in steady cruise)

### 20.15 verification drive (5-25, 1 log, ~12 min — DATA INVALID, AVCS LOCKED OUT)

Flashed and driven 2026-05-25. Single log `logs/5-25 20.15/log0001.csv` (12893 samples / 12.05 min, 17.83 Hz). **Data is unusable for 20.15 evaluation:** post-reflash AVCS lockout was active for the whole drive (known quirk — see `[[avcs-post-reflash-lockout-known-quirk]]`). Restart between flash and drive would have cleared it.

**AVCS lockout evidence (vs 20.14 5-23 log0003 baseline):**

| RPM band | 20.15 (5-25) median | 20.14 (5-23) median |
|---:|---:|---:|
| 1500-2000 | 4° | 9° |
| 2000-2500 | 5° | **19°** |
| 2500-3000 | 5° | **19°** |
| 3000-3500 | 6° | **19°** |
| 3500-4000 | 7° | **17°** |

Whole-log AVCS p95 = 7°, max = 11° (vs 22° and 31° on 20.14). 99.9% of samples at AVCS ≤ 10°. WOT pull at 4304 RPM topped out at 8° (should be 22-25°).

**What this contaminates:**
- Lean-event magnitudes (cylinder fill state is wrong → tip-in fueling references the wrong VE)
- Knock metrics ("zero knock" is meaningless under retarded cam)
- Cruise AFC drift (the -3.4% low-load richening goes away with working AVCS)
- Stutter / RPM swing rates (stutter mechanisms are AVCS-coupled)
- Target attainment / WGDC metrics

**What survives:**
- G3 BE-coverage shift was 85.7% (BE ≥ 5 psi at event start, vs target >40%). This is a ROM-byte-pure check — the BE axis compression is in the bytes, operates the same regardless of cam state. The BE distribution moving into the comp's coverage zone is real and confirms the axis edit landed.
- Knock at the transition cusp (zero in this log) needs to be re-verified on a clean drive.

### 20.15 → next steps (still tip-in fix in flight; no new lever staged)

**Required:** Dean restarts the car to clear the AVCS lockout, then drives a normal log (target 30-60 min mixed highway + city). Re-score against the same G1-G5 gates with the clean log.

The contingency lever (drop **Min Tip-in IPW Activation (0xCC4A4)** from 1.0 → 0.7 ms on the old display, 0.250 → 0.175 ms since 2027-01-01, raw 250 → 175) stays in the queue for *if* G1/G2 miss on a clean log. Not staging it yet — there's no signal to act on from data this contaminated.

**Lesson learned (saved as memory):** On any first log after a fresh reflash, run an AVCS sanity pass *before* scoring anything else: if AVCS p95 across the log is < ~12°, treat as locked out and ask for a restart-and-redrive.

### 20.15 verification drives (5-26 + 5-28 — tip-in fix CONFIRMED)

Two clean post-restart logs (AVCS healthy on both). **The tip-in enrichment fix works.**

- **5-26** (`logs/5-26 20.15/log0001.csv`, 26.3 min, n=38 warm tip-ins): first clean read looked great (−40 to −51% in the worst bands) but n=38 is small.
- **5-28** (`logs/5-28 20.15/log0001.csv`, 164 min, n=1816): the real confirmation. **~18% overall lean-spike reduction vs 20.14 L3** under a uniform same-code rerun (the 5-26 40-50% was small-sample optimism). Strongest in 1500-2000 RPM (−37%). No meaningful improvement <1500 RPM — the gate may still sit above the tiniest tip-in deltas there. Combined n=1953; call it confirmed at −18%.

**New issues surfaced on 5-28 (carried to open-issues):**
- **AFL drift:** long-term fuel trim has walked monotonically 0 → 0 → −1.07 → −2.34 median across 20.13 → 20.14 L1 → 20.14 L3 → 20.15. Engine learned-rich; candidates are MAF over-read in the cruise V-range, injector-flow drift, or fuel-pressure drift. Watch; act if it holds ≤ −2.0.
- **FLKC transient to −1.75** in the 3400-3800 RPM × high-load OL zone (the long-standing high-RPM mid-load OL cluster). 20.15 didn't touch this zone, so persistence is expected.
- Ghost-zone knock (2200-3300 × 1.0-1.4) UNCHANGED at 24.2 samp/min (vs 20.13 baseline 22.2).

### 20.15 → 20.16 (Target Boost raise + base-timing pull; flashed & driven 5-30)

**Build / anchor mismatch:** the flashed 20.16 (md5 `b8bd7091…`) differs from what the working anchor described. Binary diff vs 20.15 showed the *actual* changes were **Target Boost RAISED at 16 cells** (+2.0 to +8.0 psi — the anchor had said "unchanged"), Initial WGDC lowered at 2 cells, four small Base Timing pulls, and all three pedal maps updated identically. MAF scaling unchanged.

**5-30 drive (`logs/5-30 20.16/log0001.csv`, 48.8 min) — TWO P0 regressions:**

1. **Ghost-zone knock REGRESSION.** FBKC ratcheted to **−11.80°** twice (same 2627 × 1.05 cell, 1.5 s apart). Ghost-zone FBKC<0 rate **156 samp/min vs 20.15's 24.2 (6.4×)** — ~50/min even excluding the −11.8 cluster. Mechanism: the raised Target Boost spools harder into the un-protected ghost-zone cells, and the 20.16 base-timing pull sits one load band above where the cell actually fires so it doesn't cover it. IAM stayed 1.0 / FLKC stayed 0 — no learned damage *yet*, but two −11.x events in one drive is one repeat away from an IAM ratchet.
2. **Injector IDC saturation.** IDC hit **101.86%** at partial throttle (TPS 54%, 4923 RPM, 17.68 psi). 3 samples ≥100%, 49 ≥85%. The 20.16 boost raise pushes the current injectors past their physical limit. **Injector swap is now blocking further boost work.**

AFL held steady at −2.34 median (not deepening). AVCS healthy. AVCS 28-36 MPH cruise band actually IMPROVED (2.48 clu/min vs 5.6-5.8 prior).

### 20.16 → 20.17 (built 2026-06-02 — NOT yet driven; INTENT NEEDS CONFIRMATION)

> ⚠️ This section documents the byte-level **WHAT** (measured from the 20.16→20.17 binary diff). The **why is unconfirmed** — Dean needs to supply the one-line intent before this is flashed.

341 bytes / 35 runs changed vs 20.16. Tables touched (mapped to `definitions/AE5L600L 2013 USDM Impreza WRX MT.xml`):

| Table | Addr | What changed |
|---|---|---|
| **Target Boost_** | c1340 | **Top-end RAISED / taper killed.** On the 25% and 31% pedal paths, boost now holds ~15 psi flat from 3600-6400 RPM instead of drooping to 4-8 psi (25% path: +2.7 to +8.3 psi at 3600-6400; 31% path: +2.5 to +7.2 psi at 5200-6400). **Ghost-zone cells (2200-3300, low pedal) are largely unchanged (+0.0).** |
| Max Wastegate Duty_ | c0f58 | changed (165 bytes) |
| Initial Wastegate Duty_ | c1150 | changed |
| Turbo Dynamics Proportional | c0d28 | changed |
| OL Fueling — KCA Alternate Mode / Additive B Low / Additive B High | cfd30 / d0244 / d0404 | three tables changed (137 bytes each) |
| Timing Comp Per Gear — Activation RPM / 5th gear | d2d38 / d5454 | changed |

**Tension to resolve before flashing:** 20.17 RAISES top-end boost, but the 5-30 log already showed injectors saturating (IDC >100%) at 17 psi. Either (a) the new injectors are assumed on-car for 20.17, or (b) the OL-fueling KCA edits lean the top-end to keep IPW in range. Also, 20.17 does **not** appear to address the 20.16 ghost-zone knock regression — those cells are unchanged on the logged pedal paths. Confirm the plan. (Comparison tool: `scripts/analysis/pedal_boost_2017_compare.py`; plot `plots/pedal_boost_2016_vs_2017.png`.)

### 20.17 verification drive (6-3) — tip-in cusp-knock deep dive (NOT a boost test)

`logs/6-3 20.17/log0001.csv` — 7-session commute, 98,427 samples / **64 min sampled** (big overnight gaps). **Peak mrp only 14.35 psi** → never made real boost, so 20.17's top-end intent is **still untested**. Data valid: AVCS p95 20°, **IAM 1.0 the whole drive**, FLKC 0, peak IDC 72.6% (no saturation). None of the 20.16 P0s reproduced (no −11.8° slam).

**The whole drive was used to characterize the perceived "tip-in knock."** Findings (scripts: `tipin_knock_levers_2017.py`, `cusp_knock_steady_vs_transient.py`, `cusp_longitudinal.py`, `knock_vs_lean_timing.py`):

- **10 knock-fires** (FBKC down-steps), all at **load ≈ 1.0, RPM 1600-3000**, max depth −2.8° (de-fanged, IAM intact). 9/10 preceded by a throttle stab.
- **Cusp knock is TRANSIENT-bound:** 1.04 min of steady cusp cruise (no stab, load flat) fired **0** knock; all fires followed a stab/load-change at the *same* load steady cruise sits at calmly.
- **Knock fires at near-commanded mixture** (median +0.9 AFR lean at the instant), ~0.5 s AFTER the acute lean peak. The acute "+9 AFR" lean is largely `wbo2` recovering out of fuel-cut, not in-cylinder.
- **It is probably NOT a tip-in fuel deficit.** Stock vs 20.17: 20.17 already runs MORE tip-in on every lever (base +30%, RPM comp higher, BE-comp less-attenuating via compressed axis, IPW gate 1.0 vs stock 1.32 ms) and sees the same BE during stabs (~2.3 psi), yet **stock logs had ZERO cusp transient knock** and 20.17 has ~11/min. Differentiator is hardware (built engine + 20G airflow step), not fueling. See memory `[[cusp-transient-knock-is-not-a-tip-in-fuel-deficit-likely-hardware-transient]]`.
- **`cc4ec` is NOT an overrun-cut RPM threshold** (Ghidra mislabel) — it's a decel-fuelcut tier boundary, and raising it is fuel-favorable. Decel is not a lever here. Memory `[[cc4ec-is-a-decel-fuelcut-tier-boundary-not-an-overrun-cut-rpm-threshold]]`.

### 20.17 → 20.17a (built 2026-06-04 — single-variable tip-in test)

**One change: BE-comp DATA (`0xCD14C`), low-BE cells lifted.** Everything else held (base, RPM comp, gates, axis, AVCS, timing, decel).

| cell | BE psi | 20.17 comp% | → 20.17a comp% | byte |
|---:|---:|---:|---:|---|
| 0 | 0.00 | −88 | −88 (keep) | 0F |
| 1 | 0.93 | −85 | **−58** | 36 |
| 2 | 1.86 | −80 | **−40** | 4D |
| 3 | 2.79 | −72 | **−25** | 60 |
| 4 | 3.71 | −62 | **−14** | 6E |
| 5 | 4.64 | −48 | **−7** | 77 |
| 6 | 5.57 | −31 | **−3** | 7C |
| 7 | 6.50 | −5.5 | **−1** | 7F |
| 8 | 6.73 | 0 | 0 (keep) | 80 |

Bytes @ `0xCD14C`: `0F 36 4D 60 6E 77 7C 7F 80`. Delivers ~**3× tip-in at the cusp** (BE 1-3 psi); deep-settled (BE>6.7) **unchanged** (cell 8 kept). Rationale: the BE comp is blind to wall-wetting (only gates on spool/boost-error), so it cuts fuel in the early-stab window where the lean is. Dean chose to defeat that cut rather than chase target boost (which caused the 20.16 regression).

**Pre-drive gates (score on cusp 1600-3000 × load 1.0-1.25):**
- **G1 (lean):** median cusp stab-lean (wbo2−FFB) 2.24 → target **< 1.5**.
- **G2 (the goal):** fewer cusp transient knock-fires; nothing deeper than −2.8°.
- **G3 (regression):** steady-cruise AFC within ±1.5%; peak IDC < ~85%; watch cold-start tip-in richness (ECT comp no longer tamed by BE cut).
- **DECISIVE READ:** if G1 improves but G2 doesn't → knock was never fuel; stop touching tip-in, it's the load/timing/hardware substrate. If both improve, fuel was the lever.

**Verify on ingest:** confirm the byte diff is BE-comp-only before scoring (per `feedback_verify_rom_changes_against_user_claims`). Flash + restart (AVCS lockout), normal commute with coast-then-stabs; no WOT needed.

### 20.17a verification drive (6-5) — BE-comp lift: cusp lean/knock is NOT fuel (thin data; confirm on weekend)

`logs/6-5 20.17a/log0001.csv` — 48,440 samples / 25 Hz = **32.3 min, one
continuous segment**. Sanity gate PASS (AVCS p95 20°, max 28°; IAM 1.0, FLKC 0).
**Third log running with no real boost** (peak mrp 13.77 psi; the lone
100%-throttle sample made 3 psi) — top-end/WOT intent still untested. Peak IDC
70.4%, no saturation.

**The verify-on-ingest step earned its keep** (`feedback_verify_rom_changes_against_user_claims`):
the as-driven bin was NOT BE-comp-only — it also had `0xCC4EC` decel-tier
boundaries lowered (2250/3000/4500 → 1000/2000/3500 RPM), an accidental
walked-back-"stock decel" leftover. Dean reverted it after the drive; on-disk
20.17a is now BE-comp-only. **This 6-5 log carries a decel confound the weekend
log won't.**

**Gate scoring (cusp 1600-3000 × load 1.00-1.25):**

| gate | target | result |
|---|---|---|
| G1 cusp stab-lean | < 1.5 AFR | 2.24 → **2.08** (real non-DFCO 1.76) — **FAIL** |
| G2 fewer fires / nothing deeper than −2.8° | — | shift-filtered ≤ −1.4°; deep −8.40° is overrun noise |
| G3a steady-cruise AFC | ±1.5% | −1.80% mean / −1.56% median — WATCH |
| G3b peak IDC | < 85% | 70.4% — **PASS** |

- **Tip-in IS firing harder** (median IPW jump +2.05 ms at cusp stabs, BE-at-stab
  3.29 psi median) yet the real non-DFCO stab-lean only fell 2.24 → 1.76 AFR. The
  DFCO-recovery portion (15/54 stabs) sits at 3.22 AFR — wbo2 climbing out of
  fuel-cut, unfixable by tip-in by definition. Residual lean = wall-wetting /
  sensor-lag, not deliverable fuel.
- **The deep FBKC is noise:** all 4 episodes ≤ −3° are at mrp ≤ 1.3 psi (the
  −8.40° at **−1.2 psi vacuum**), shift/overrun transients. Real cusp knock stays
  ≤ −1.4° (shallower than 20.17's −2.8°). IAM/FLKC never moved.
- Cusp residency only **0.59 min** (vs 1.63 on 6-3; steady residency 0.24 min) —
  low test power. Two steady-context cusp fires appeared (20.17 had zero), at
  rich/neutral mixture.
- **Cold over-richness did NOT appear** (the G3 worry): 150 warmup tip-ins
  (ECT<160 °F) ran +0.25 AFR (at command), warmup peak IDC 70%.

**Decisive read:** G1 barely moved *despite confirmed +2 ms fuel delivery*, and G2
showed no fuel-attributable knock change. **The cusp lean/knock is not a tip-in
fuel deficit** — next lever is the load/timing/AVCS substrate, not tip-in fuel
(memory `[[cusp-transient-knock-is-not-a-tip-in-fuel-deficit-likely-hardware-transient]]`).
Two caveats keep the thread formally open: thin cusp residency, and the decel
confound. **The weekend long drive on the clean BE-comp-only bin settles it**
(more cusp residency, ideally a real boost pull; also watch whether the overrun
FBKC false-positives drop once the decel tiers are back at 2250/3000/4500 — that
would retroactively confirm the lowered tiers fed them).

Longitudinal stab-lean trend (`scripts/analysis/cusp_longitudinal.py`): 20.14
3.40 → 20.15 2.96 → 20.17 2.24 → **20.17a 2.08** — the lowest in the series, but
the floor is wall-wetting, not deliverable fuel.

### 20.17a verification drive (6-7 BIG, fixed bin) — thread SETTLED: not fuel; steady cusp knock confirmed; first real boost

`logs/6-7 BIG 20.17a fixed/log0001.csv` — 753,009 samples / 25 Hz = **502 min,
largest log in corpus (2x the 5-23 L3)**. 13 recording segments. Sanity PASS
(AVCS p95 23°, IAM 1.0). Bin verified before scoring: on-disk 20.17a md5
`234c0839…` = 20.17 + BE-comp lift ONLY (7 bytes `0xCD14D-53` + checksum); the
6-5 decel-tier oopsie is reverted (verified against git HEAD build).

**Decel-revert A/B — CONFIRMED.** Deep (≤−3°) overrun-context FBKC episodes:
6-3 clean tiers 0.000/min → 6-5 oopsie tiers 0.124/min → 6-7 fixed 0.016/min.
The lowered decel tiers were the feeder. Closed.

**Cusp at 12x test power (20.5 min residency):**

| gate | result |
|---|---|
| G1 stab-lean | 2.42 overall / **1.71 non-DFCO** (n=472) — unchanged vs 6-5's 1.76. Fuel-deficit theory dead with real statistics. |
| G2 fires | 63 = 3.07/min overall. **STEADY-context fires are real: 18 / 10.59 min = 1.70/min**, typical −1.4°, one chain to −8.05 (episode min −10.15) at 2140-2270 × ~1.15 (s=347153, fueled, near-commanded mixture). |
| G3a cruise AFC | +0.28% mean — PASS (6-5's −1.80 was AFC/AFL split migration, not a real fix) |
| G3b IDC | **85.5% at 57% throttle** — at the flag line without a WOT pull |

6-3's "transient-bound, 0 steady knock" was a residency artifact (1.6 min of
cusp vs 20.5 here). **The cusp knocks in steady state too** — shallow, but with
one deep walk. Next lever = load/timing/AVCS substrate. Tip-in fuel thread closed.

**First real boost on any 20.17x log:** peak mrp 19.71 psi, 585 samples >15 psi.
Knock-free at 17-19 psi (FBKC 0 through both stabs), wbo2 10.6-11.1, Timing ~9.5°.
Boost tracking median **−3.46 psi UNDER target** in spool (p95 −0.08, max over
+1.45) — targets are optimistic vs natural flow, no overboost, no slam (wgdc 80%
saturated at spool / ~60-64% settled). BUT both qualifying pulls were short stabs
(1.2 s / 1.6 s, 2nd-gear + high-gear roll-on at 2700-3000) — **the top-end taper
verdict and the 3400-3800 WOT FLKC test are STILL pending a clean 3rd-gear pull
to 6000+.** And at 85.5% IDC from 57% throttle, that pull will exceed 85% —
injector swap is now blocking, measured not extrapolated.

> **For the swap (item 230):** cranking fuel is a plain injector time. "Injector Flow Scaling" does not reach it, so scale the six
> "Cranking Fuel Injector Pulse Width" tables by old flow / new flow as well.

**Backstop:** FLKC one transient cluster (139 decrements / 15.9 min, floor −1.0)
at 2800-3250 × 1.2-1.5 during a 76-93 MPH highway stint; fully recovered, 0 for
final 5 h — same family as 5-28's 3400-3800 cluster. AFL re-walked from
reflash-zero to −2.34 median (drift REPRODUCES from a clean slate; per-cell MAF
corrections still mild). Deepest event −10.85 = DFCO-resume + 2→3 shift riding
−8° into a 10 psi partial pull (overrun-resume family, FLKC didn't learn). Cold
start clean. 20.16 P0s stayed dead.

Longitudinal stab-lean trend: 20.14 3.40 → 20.15 2.96 → 20.17 2.24 → 20.17a 2.08
→ **6-7 2.42 overall / 1.71 non-DFCO** — the non-DFCO floor is flat across ~3×
fuel authority. Wall-wetting/sensor-lag, confirmed.

**Trends-store note (6-7 session):** first-instance fire rates now in
`scripts/analysis/trends/zone_fire_rates.csv` (legacy FBKC<0 samp/min is
inflated by retard-holding chains — use fires/min for cross-rev claims).


---

# 20.18 → 20.19d — reconstructed 2026-08-19

> **Provenance.** This whole block was reconstructed on 2026-08-19, when
> `tune-state.md` was found to stop at 20.17a (6-07) while the car had moved
> through **seven revs and fourteen driven logs**. Every "what changed" line is
> from `scripts/analysis/rom_diff.py` run against the actual bins; every drive
> result is from the per-log `note` field in `logs/rom_rev_map.csv`, which was
> being maintained while this file was not. Nothing here is new analysis — it is
> the existing record, finally assembled. Where the two disagree, the binary diff
> wins.
>
> `REVIEW_LOG.md` is *also* stale past 6-5 (it has only a 20.19d stub). The
> per-log notes are the surviving record for this period.

### 20.17a → 20.18 (flashed & driven 7-12) — load-comp substrate + MAF + boost

Verified diff, **502 bytes / 38 runs**:

| what | bytes |
|---|---|
| Engine Load Compensation **Cruise** (axes + data) `0xC3BD9` | 197 |
| Engine Load Compensation **Non-Cruise** (axes + data) `0xC3CD9` | 197 |
| MAF Sensor Scaling `0xD8C9D` | 107 |
| Max Wastegate Duty `0xC0FB2` | 70 |
| Boost Error axis `0xC0D15` | 15 |
| Turbo Dynamics Proportional `0xC0D28` | 13 |
| Initial Wastegate Duty `0xC11DE` | 12 |
| Tau Input A Rising Load Activation `0xCD6E6` | 9 |
| **Post-Transient Knock Window A/B Length `0xD29C4`** | 2 |

This is the "load/timing/AVCS substrate" lever 6-7 pointed at after the tip-in
fuel theory closed — plus the knock-window arm that `transient_knock_window_trace.txt`
identified.

**7-12 drive** (272.6 min, hot: IAT med 97 / max 149, with AC):
- **IDC 114.9%** @ 6052 rpm / 18.7 psi, knock-free — injector ceiling again, worse
  than the 100.5% seen later on 18a.
- Rectangle fires **1.97 → 3.41/min** vs 6-21 — worse.
- **FLKC 518 decrements**, floor −1.75, recovered.
- 8 of 12 deep FBKC are the **DFCO-resume family**, not real knock.
- AFL recovering −1.56 → 0, total cruise trim −2.34.

### 20.18 → 20.18a (flashed & driven 7-15…7-18) — the AVCS carve, single variable

Verified diff, **280 bytes / 25 runs** — and it is *only* AVCS:

| what | bytes |
|---|---|
| AVCS Intake **Cruise** `0xDA97A` | 138 |
| AVCS Intake **Non-Cruise** `0xDAC42` | 138 |

A clean single-variable test. Five logs:

- **7-15** (31.5 min, around town): no reflash lockout (p95 16–20°). Zero fires in
  rect/ghost zones, FLKC 0. Knock-drop **not callable** on this exposure; steady
  VE cost nil. Total CL trim −1.56.
- **7-16** (18.1 min, cool IAT 77): 2 trivial −1.4 fires, 0 deep, FLKC 0. Pooled
  carve rect **1 onset / 1.54 min vs 1.97–3.41 baseline** (P .19/.03).
  Pedal cost read as +2–4 APP points at matched RPM × MAF. *(2027-01-01, item 611: too high. It came from 7-15 and
  7-16, 57 steady seconds in these cells. All five 20.18a drives give about 0.3 points.)*
- **7-17** (98.7 min highway): backstop clean. One −4.2 deep **traced to 2nd-gear
  tip-in on the AVCS 0→12° ramp** (lean tip-in + cam transit) — *not* carve knock.
- **7-17 #2** (warm, IAT med 93 / max 138): 5 carve-rect fires all −1.4, zero deep,
  including a **knock-free 17.8 psi / 4846 rpm pull** — first real 18a load.
  IDC 85.0%.
- **7-18** (162.9 min, 7 segments — de-duped first; log0001-04 were byte-identical
  re-copies of 7-17 #2): **carve holds under load — 23 boost events to 22.5 psi,
  all knock-free.** 28 onsets all −1.4, FLKC 0, IAM 1.0. IDC peak 100.5%.
  **Answered the heat-vs-relaxation question: matched cruise trim ~0 at 79 °F vs
  −1.56 at 77 °F on 7-16 = real AFL relaxation, not heat.**

**Verdict: the AVCS carve is validated.** Knock-neutral to knock-better, no VE
cost, at the price of about 0.3 APP points in the carved cells (item 611; this said 2–4 until 2027-01-01).

### 20.18a → 20.19 (flashed & driven 7-19) — timing give-back + A(IAT) rollback

Verified diff, **273 bytes / 102 runs**:

| what | bytes |
|---|---|
| Base Timing Primary Cruise `0xD4714` | 57 |
| Base Timing Primary Non-Cruise `0xD491B` | 48 |
| Base Timing Reference Cruise `0xD4ADB` | 48 |
| Knock Adv Max Cruise `0xD594C` | 41 |
| Base Timing Reference Non-Cruise `0xD4C9B` | 39 |
| (undecoded, `0xD328D`–`0xD5BED`) | 52 |

Per the 7-19 note: base timing on all four tables, KCA Adv Max Cruise + NC, and
**Timing Comp A(IAT) idx 5–15 thermal retard rolled back +1.41 uniform 50–230 °F**
(≈ the 20.8 curve). AVCS carve / MAF / Target Boost byte-identical — the carve was
held fixed.

**7-19 drive** (156.3 min, warm-hot highway, IAT med 86 / max 154, ECT max 205):
- **Target dip give-back LANDED** — driven-bin confirmed by the dip timing
  signature (+2–3° vs 18a).
- **COST: first FLKC learning since the carve** — flkc_min −1.0, 39 decrements,
  concentrated at **3200 rpm × load 0.90–1.35** = the give-back cells plus a
  steepened 0.94→1.20 base cliff.
- FBKC min −2.8 (lone event, 1600 × 1.12 on the boundary). IAM 1.0.
- **The A(IAT) global rollback went UNTESTED at its real risk**: zero samples at
  throttle > 90 & mrp > 8, IAT max 106 in boost, no top-end (RPM max 5742).
- Backstop clean: matched total trim 0.0, AVCS cruise osc 0.19%, MAF-V 4.26.
  IDC peak **104.3%** @ 4746 / load 3.68 — injector limiter again.

### 20.19 → 20.19b (flashed & driven 7-26) — load comp + MAF re-cut

Verified diff, **146 bytes / 19 runs**: Engine Load Compensation Cruise (71) and
Non-Cruise (71), MAF Sensor Scaling (49), plus 16 undecoded bytes at `0xD7E70`.

**7-26 drive** (57.2 min, around town + 10 boost events to 20.7 psi / 5493 rpm,
knock-free, min FBKC −1.4): post-reflash relearn, so matched trim unsettled.
**A(IAT) hot-WOT and the rev-hang lever remained undertested.**

### 20.19b → 20.19c (flashed & driven 7-29 onward) — boost raise

Verified diff, **243 bytes / 53 runs**:

| what | bytes |
|---|---|
| Initial Wastegate Duty `0xC11FA` | 82 |
| **Target Boost `0xC13D1`** | 39 |
| Boost Error axis `0xC0D05` | 31 |
| Base Timing Primary Cruise / NC, Reference Cruise / NC | 13 each |
| MAF Sensor Scaling `0xD8CD1` | 10 |
| Turbo Dynamics Proportional `0xC0D28` | 6 |
| (undecoded, `0xD7E4C`–`0xD7E74`) | 30 |

**Six logs on 20.19c — the best-covered rev in the project.**

- **7-29** (25.9 min, MAF/comp focus): cruise CL trim ~0, not a relearn floor.
  2.5–2.9 V rich is eff-OL / injector-confounded, not a cruise over-read.
  Flagged at the time: **MAF c35 was raised the WRONG way**.
- **8-2** (186.5 min, big hot drive, IAT med 99 / max 153, ECT max 210):
  **SETTLED — cruise matched trim ~0** (AFL & AFC median 0.0, n = 205k) = the
  19b/19c MAF + comp cuts landed. IAM 1.0 and **FLKC 0 the whole drive**. Knock =
  **one** shallow −2.8 at 1779 rpm / load 1.0 / IAT 127, self-recovered — the
  **A(IAT) rollback hot-side low-rpm cost** (same cell: cool < 95 °F = 18°, zero
  knock; hot > 120 °F = 15.5°, 37 samples). **The 3200 × 0.90–1.35 give-back zone
  was well provoked for 2.8 min with ZERO knock — the give-back holds.** Peak mp
  18.3 @ 4500 at 51% throttle, under target, no overboost.
- **8-4** (43.3 min, cold-start suburban, no boost): logger-config log, first full
  25 Hz CL/OL/AFL/MPH/IAT — **the cadence-era boundary**. Backstop clean.
  Closes nothing.
- **8-4 #2** (48.5 min, evening hot, IAT med 104 / max 147): first real residency
  in 3900–4700 × 1.9–3.3 — **reads back PRE-LEARNED FLKC retard −0.25…−1.00
  across 4000–4600 × 2.0–3.2**. The 12 "decrements" are **cell traversal, not
  learning** (0.25 steps in consecutive 40 ms samples, zero FBKC within 3 s); the
  learning happened in unlogged driving after 8-2. Per-V trim tilt **worsened**:
  1.5 V +5.47 / 1.6 V +4.69 lean vs 2.1–2.4 V −1.56…−2.34 rich.
- **8-8** (25.3 min): **FIRST held-WOT log on 19c.** 4-pull run through gears —
  **boost ON TARGET, 21.9 @ 4800 vs ask 22.1, peak mrp 22.32 vs 22.38, no
  overshoot, wgdc max 76 not pegged. The 19c +2 psi target raise is VALIDATED at
  moderate IAT** (high-IAT WOT still open). **IDC peak 106.4% @ 6315** — injector
  ceiling. **FLKC 0 the entire log**, including 6.5 s in the zone 8-4 #2 read as
  pre-learned — it took real WOT hits knock-free. Revved to 6626 knock-free.
- **8-14 weekend** (147.9 min, 7 source logs; note the folder's log0001/2 were
  SD re-copies of 8-8 and were removed before ingest): **deepest FBKC on 19c to
  date, −4.20 at 3151 rpm × load 1.49, on a 12 s progressive highway roll-on —
  NOT a tip-in or resume transient.** The ECU then **learned FLKC −0.25…−1.00
  into 2900–4300 × 1.4–2.8** and reads it back on every later traversal (291
  samples). Matched trim back to ~0.00; AFL relearned up to +1.56/+2.34 with AFC
  offsetting. Light-load lean back at 1.6 V +3.12 **against the charge-temp
  hunch** (8-8 was +0.78 at similar IAT).

- **8-22** (28.1 min, reviewed 2026-11-21): 8 boost events to 20.7 psi vs target 20.3, knock-free (FBKC 0 all log).
  IDC max 93.6% @ 4618 rpm at 58% throttle. No sustained WOT (longest 0.84 s). FLKC: only cell 29
  (4000-4600 x load >= 2.0) holds retard, -0.75.
- **11-20** (80.4 min highway, **first cold-season log**, IAT med 68 / min 46, no boost): one trivial FBKC -1.4.
  FLKC identical to 8-22 (cell 29 = -0.75, all else 0). **Runs rich in cold air**: cruise trim -0.8..-3.9% with
  AFL -3.12; steady OL 0.45 AFR richer than commanded (vs +0.42 lean at IAT 99 on 8-2). **Highway is 42% open
  loop above 70 mph**, entered by load where the OL B map crosses 13.82 — not by the 3400 rpm per-gear limit.
  *(2026-12-28: the loads here are the log's `load` column. At 3300-4000 rpm the load the ECU uses is about 5 % higher
  (`docs/channel-index.md`). On 7-18 and 7-19 the half-open-loop point is 0.72-0.73 logged but 0.77-0.78 in ECU load.
  Compare table columns with the ECU figure. Not re-measured on 19c / 19e: those logs are on the laptop.)*

### 20.19c → 20.19d — BUILT, NOT FLASHED, NOT DRIVEN

Verified diff, **15 bytes / 2 runs**: 13 bytes at **`0xD2F29`–`0xD2F36`** plus the
checksum. That address block is the **FLKC calibration** (`0xD2F44`–`0xD2F50` hold
the FLKC limits, advance and retard rates), so 20.19d is an FLKC-parameter change.

**Status: built 2026-08-16, never driven.** `docs/code_chase_2026-08-16.md` records
that its justification rested on the FLKC bilinear-vs-nearest-cell question —
which was settled since: **the FLKC grid is BUCKETED 7×5, write and read each
touch exactly one cell** (`project_flkc_grid_is_bucketed`). Re-check the intent
against that finding before flashing.

**Re-checked 2026-11-21 — do not flash 19d as built.** Gate hysteresis decoded (`0x046A4A` -> `0x0BE800`):
the lower load flag sets at >= 1.30 and clears below 1.25; the upper flag clears at >= 3.50. With 19d's first
boundary at 1.30, band 0 (everything below 1.30, i.e. all cruise) is writable while load falls through 1.25-1.28
and is read back unconditionally. Its top band (>= 3.50) can never be written. Proposed replacement axis:
**1.20 / 1.70 / 2.20 / 2.80** — band 0 dead and always 0, four live bands, widest 0.70 load. Not built.
Current need is small: the only stored FLKC on the car is cell 29 at -0.75.

### 20.19d -> 20.19e — FLASHED, first log 2026-11-24

**2026-12-09 update:** four more days, 356 min, 143 min of it in 5th above 70 mph (`logs/12-9 20.19e/` day1-day4; dates inferred from the logger clock). No reflash. No WOT (throttle max 51%).
- **OL entry (0.73 column): measured on the highway, small gain.** 50% OL crossing moved 0.775 -> 0.825 load at 3300-3500 rpm (0.75 -> 0.80 at 3500-3700, 0.825 -> 0.85 at 3100-3300). Matched cells: 46.9% OL vs 53.5% at 19c rates. 80-90 mph cruise sits at load 0.85 and is still 54-61% open loop.
- **FLKC axis: works.** Cell 16 (2800-3400 x load 1.2-1.7) learned -1.0 twice and recovered to 0 within 6-10 min each time. Band 0 stayed 0, so cruise knock below load 1.2 is never learned.
- **AVCS +3: low-rpm pull-away knock repeated** (5 incidents at 1720-2310 x 1.02-1.18, three at -2.8). Zone 1600-2400 x 1.0-1.3: 5.1 steps per zone-minute vs 1.0 on 19c, confounded with cold-air timing (17.5 vs 15-16 deg). Whole zone 0.69 vs 0.50, no clear change.
- **Steady highway cruise knock** at 3200-3550 x 0.93-1.14 (10 incidents, one -4.2): 0.43 steps per minute in the cell, inside the 0.20-0.40 seen on 18a / 20.19 / 19c.
- Boost: 5th-gear roll-on peaked 17.8 psi vs target 17.5-18.1 at 39-47% throttle. **Held WOT, WGDC and the 6400 rpm change still untested.**
- Loads here are the log's `load` column; the ECU's load is about 5 % higher at 3300-4000 rpm (see the note under 11-20).
- Decided 2026-12-11, never built: the AVCS and base timing edits in "Plan of 2026-12-11" below.
See REVIEW_LOG 2026-12-06 .. 2026-12-09.

**2026-11-28 update:** two more drives (`logs/11-28 20.19e/` day1 = 11-25, day2 = 11-28). No reflash. Knock: 3 incidents on day2, 2 of them inside the AVCS +3 zone (2754 x 1.07 post-shift in 3rd; 1700-1784 x 1.04 1st-gear pull-away, IAT 86), both -2.8. Low-validation; watch it before adding more cam. Boost peak 16.7 psi vs target 17.2 in a 1.3 s burst; the 18 psi top end, highway OL change and pedal pull-away cells are still unmeasured. See REVIEW_LOG 2026-11-25 + 2026-11-28.

Built from 19d with the FLKC axis replaced, so effectively 19c + the list below. **19d was never flashed.**
Verified diff 19c -> 19e: **457 bytes / 65 runs**, checksum valid, every changed byte inside a defined table.

| Table | 19c -> 19e |
|---|---|
| Target Boost (`0xC1340`) | 20 -> 18 psi at 3200-5600 rpm x torque >= 320; 22 -> 18 at 4000-4800 x 360; 6000 row -> 17, 6400 row -> 15 |
| Max Wastegate Duty (`0xC0F58`) | -4..-7 at 4400-6000 x torque 300-350; 6400 row 0 -> 45 |
| Initial Wastegate Duty (`0xC1150`) | -7 in the 360 column from 4000 rpm; +1..+3.6 at 3600-4000; 6400 row 0 -> 30 (cell at torque 0 = 59.96, probably a leftover) |
| Requested Torque, 3 SI-DRIVE maps | 6400 row at full pedal 70 -> 350; RPM axis tail 6450/6500 -> 6700/7000 |
| Intake AVCS cruise + non-cruise | +2.5..+4 deg at load 1.0-1.3 x 1600-3800 (10-12.5 -> 14-15) |
| Primary OL (KCA Alt, B Low, B High) | 0.73 load column -> 14.7 at 3300-4400; 13.44 -> 13.94 at 4800 |
| FLKC load axis (`0xD2F28`) | 0.75/1.10/1.50/2.00 -> 1.20/1.70/2.20/2.80 (the 11-21 replacement for 19d's axis) |
| Overrun Fuel Cut Delay (`0xCBCA0`-`0xCBCBF`) | 1st `44 44 6 13` -> `44 44 35 25`; 2nd `19 19 19 9` -> `38 38 24 9`; 3rd `25 25 13 6` -> `50 50 28 6`; 4th/5th `44 44 44 6` -> `88 88 47 6` |

**11-24 log (42 min town, cold start, no WOT, peak 12.6 psi):**
- Overrun delay measures as built in all six cells sampled (count x 8 ms). The cut still fires on 39 of 40 lifts
  because a shift is 0.5-0.8 s off the pedal.
  *(2026-11-27, corrections item 113: each cell is the count to TIER 1 of the overrun ladder, which cuts one
  output channel. All four cut at cell + ext2 from undefined words `0x0CBCF2`..; editing a cell shifts every
  tier by the same count. The "x 8 ms" is corroborated by these logs but is not in the ROM bytes.)*
- OL entry at 3300-4000 rpm moved from load ~0.76-0.80 toward ~0.85 (thin, n = 20-58 per cell; highway not driven).
  *(2026-12-28: logged load. In the ECU's load that is roughly 0.80-0.84 toward ~0.89, inferred from the 5 % found on the
  July logs; see the note under 11-20.)*
- AVCS delivers 13-15 deg in the edited zone, no knock in 40 s.
- One shift-class FBKC -1.4. IAM 1.0. FLKC and AFL reset by the flash.
- **Untested: 18 psi target, WGDC, 6400 limit removal, FLKC axis.**
  *(2026-12-31: state after all 20.19e logs in corrections item 539.)*

### 20.19e -> 20.19f — FLASHED, first log 2026-12-31

301 bytes: MAF 13 points 2.25-3.26 V (-3.8% at 2.83 V, +2.6% at 2.73 V); load comp, both maps, reworked 2400-4000 rpm
(1200 row dropped, 4300 row of zeros added); open-loop fuel, all three maps, 1.00 and 1.17 load leaned at 3000-4400 rpm.

**12-31 log:** open loop now starts near load 1.0; MAF and load comp changes landed as predicted; the 2.83 V error fell by
about a third, not half. One -1.0 FLKC. Top end not driven. Full entry in `logs/REVIEW_LOG.md`.

### Plan of 2026-12-11, then called "20.19f" — NEVER BUILT; not the 20.19f on the car

**Checked 2027-01-01 against `rom/` (bytes):** none of the edits below is in the 20.19f bin. The four base timing maps, both
intake cam maps and Initial Wastegate Duty are byte-identical in 20.19e and 20.19f. "19f" in this section means the plan.
The last bullet is already done: in the current 20.19e and 20.19f bins `0xD5A7C` equals the Cruise axis (item 219).
The cam part was built into 20.19g on 2027-01-01, and the wastegate cell already reads 30 in 20.19f. Whether to build the timing part is open. 20.19f changed the open-loop cells next to the knock cells, so score 20.19f first.

Chosen by Dean from the 12-9 review (REVIEW_LOG 2026-12-06 .. 2026-12-09). Dean applies it in the editor.

**Base timing, all four tables identically** (Primary Cruise `0xD4714`, Primary Non-Cruise `0xD48D4`, Reference
Cruise `0xD4A94`, Reference Non-Cruise `0xD4C54`):

| rpm x load | 19e | 19f |
|---|---|---|
| 3000 x 0.94 | 20.43 | 20.08 |
| 3300 x 0.94 | 20.78 | 20.08 |
| 3700 x 0.94 | 21.48 | 20.78 |
| 3000 x 1.20 | 14.80 | 14.45 |
| 3300 x 1.20 | 15.16 | 14.46 |
| 3700 x 1.20 | 15.86 | 15.16 |
| 3300 x 1.44 | 14.45 | 14.10 |
| 3700 x 1.44 | 15.51 | 14.81 |

Why: steady 5th-gear cruise knock at 3227-3529 rpm x load 0.93-1.14 (10 of 32 FBKC steps in the 3300 x 0.94 cell,
18.35% of on-pedal samples). Delivered timing was flat 20.8 -> 20.4 from load 0.94 to 1.20 because Knock Correction
Advance Max (0 -> 5.27) hands back the base-timing drop. After: 20.08 / 19.73 / 19.37 / 19.02 at 3300 rpm.
Takes back the 20.19 give-back in the 0.94 column.

**Score on the next highway log:** 3100-3600 rpm x load 0.90-1.10 in 5th, >= 15 min. Worked: <= 0.2 FBKC steps per
minute and nothing deeper than -1.4 (19e: 0.43, one -4.2). Not worked: >= 0.4. Between: needs a second log.

**Also in 19f (Dean, 2026-12-11):**

- **Intake AVCS back to 19c values at 1600-2200 rpm x load 1.0-1.3**, Cruise and Non-Cruise maps alike
  (19e -> 19f): 1600: 12.95 -> 12.96, 13.89 -> 11.92, 13.89 -> 12.29, 14.23 -> 12.79; 1900: 13.97 -> 12.73,
  13.95 -> 10.00, 13.95 -> 10.75, 14.61 -> 11.75; 2200: 15.00 -> 12.50, 14.00 -> 10.00, 14.00 -> 10.75,
  15.00 -> 11.75 (load 1.0 / 1.1 / 1.2 / 1.3). Rows 2500+ stay at 19e. Why: 5 pull-away knock incidents at
  1720-2310 x 1.02-1.18 on the 12-9 logs, after 1 on 11-28. Score: FBKC steps per zone-minute at 1600-2400 x
  1.0-1.3 in gears 1-3 (19e: 5.1; 19c in summer: 1.0).
- **Initial Wastegate Duty (6400 rpm, torque 0): 59.96 -> 30**, to match the rest of the row.
- **Knock Correction Advance Max Non-Cruise RPM axis (`0xD5A7C`) -> the Cruise axis.** Dean expected this in 19e;
  the 19e bin in `rom/` (2026-11-22, built before item 128) still has the stock axis 800/1200/../7600 on Non-Cruise
  against 800/1200/1600/1900/2200/2600/3000/3300/3700/4000/4400/4800/5200/5550/5900/6200/6600/7000 on Cruise, with
  identical data. Not fixed yet; goes in 19f.

### 20.19f -> 20.19g — FLASHED, first log 2027-01-02 (date assumed)

**First log:** the final file is on the car (requested torque matches it in 120 of 120 rows the mid-range edit changed). Two single FBKC steps of -1.4, FLKC 0. Peak 17.8 psi. Extra fuel after a cut at 7 %: leanest 15.1 after 1 s,
so it stays. No full-pedal pull, no highway; the coolant never got hot enough to test the fans. Full entry in `logs/REVIEW_LOG.md`.

Eight edits Dean chose on 2027-01-01 and 02, in four steps. The first three: [20.19g tune proposal](https://claude.ai/artifact/Ldpd2xqkKdXZZRE2xgoT4t). The next two: [low-end changes](https://claude.ai/artifact/2bJHPMAfNXjEe5NxCrdsd9). The fans and the fuel after a cut Dean edited in ECUFlash the same evening. The last: [mid-range pedal](https://claude.ai/artifact/RPKKbjZWRxh6PupwiyXnXq).
**Four files have had this name; flash only the last.** Current: sha256 `2434179d4b430fdb`..., "Requested Torque (Accelerator Pedal) SI-DRIVE Sport" at 3600 rpm x 44 % reads **316.5** and "Extra Fuel After Fuel Cut" reads **7**.
Replaced, never flashed: `3e6ba689c612a877` ("Target Throttle Plate Position Cruise" at 2800 rpm, ratio 0.96 reads 40.2), `abdea71803c51d5e` (that cell 45.0, extra fuel 15), `0d0d26408a364346` (extra fuel 7, Sport cell 306.5).
374 bytes differ from 20.19f, all in the cells below plus the checksum (valid).

- **MAF Sensor Scaling**, 4 points (g/s): 2.827 V 71.11 -> 69.40, 3.151 V 106.72 -> 104.60, 3.260 V 122.41 -> 120.20,
  3.520 V 163.45 -> 158.50 (thin evidence).
- **Intake cam, Cruise and Non-Cruise**, 11 cells each, back to 20.19c: 1600 rpm x load 1.1 / 1.2 / 1.3 = 11.92 / 12.29 / 12.79;
  1900 x 1.0 to 1.3 = 12.73 / 10.00 / 10.75 / 11.75; 2200 x 1.0 to 1.3 = 12.50 / 10.00 / 10.75 / 11.75.
- **Base timing, all four maps**, 10 cells: 4000 rpm x load 1.67 / 1.90 = 16.21 / 14.10; 4400 x 1.44 / 1.67 / 1.90 = 16.91 / 16.91 / 15.16;
  4800 x 1.44 / 1.67 / 1.90 = 17.62 / 17.62 / 15.86; 5200 x 1.67 / 1.90 = 17.62 / 16.21.

**The timing cells and three of the MAF points share airflow (3.14 to 3.48 V).** If mid boost knocks, undo the timing first. Score it on FBKC and FLKC.
Not built from the plan of 2026-12-11: the timing cut at 3000 to 3700 rpm, which waits for 15 minutes of highway.

Added in the second step:

- **Tip-in timing pull halved** (item 224): floats `0xD2C9C` and `0xD2CA4` 1.0 -> 0.5. In ECUFlash since 2027-01-01 as "Tip-in Timing Pull Multiplier" and "(Late Pulls)". Deepest pull, warm: 1st 30.6 -> 15.3 degrees, 2nd / 3rd 24.5 -> 12.2,
  4th 18.4 -> 9.2, 5th 12.2 -> 6.1 (emulated on both files; length unchanged). FBKC takes no steps for about the first 0.5 s after a closed pedal (item 122), so it would not catch knock there: do not go to 0 without a log.
- **Target Throttle Plate Position, Cruise and Non-Cruise**, torque ratio 0.91 / 0.96 / 0.98 / 0.99: 2400 rpm = 32 / 41 / 48 / 55 (was 29.8 / 37.4 / 42.4 / 47.5); 2800 = 34 / 45 / 52 / 59 (31.6 / 40.2 / 45.8 / 51.4);
  3200 = 33 / 43 / 50 / 57 (32.0 / 41.0 / 46.9 / 52.8). About 2 to 6 points more plate from 40 to 75 % pedal; nothing under about 30 % and at full pedal.

**Score these two:** the pull in the first 0.8 s after a closed pedal (20.19c to f: median 17 degrees on presses past 30 % pedal, 7 knock steps within 1 s in 2,820 presses). The throttle on three or four steady 50 % pedal pulls in
4th from 2200 to 3300 rpm: logged throttle and boost after 2 s, knock at load 1.3 and up (20.19c to f: 10 steps in 10.8 min at 2200 to 3400 rpm, load 1.3 to 2.4).

Added in the third step (28 bytes against the second file, 4 of them the checksum):

- **Radiator fans earlier**, "Radiator Fan Modes A (ECT)" and "B (ECT)", both now first stage off / on 190.4 / 197.6 °F, second stage off / on 195.8 / 201.2. Was A 195.8 / 203.0 / 201.2 / 206.6 and B (calm cruise, A/C off) 204.8 / 212.0 / 210.2 / 215.6.
  Why: warm timing starts to fall at 194 °F (item 487), and stopped the coolant was at 203 °F or more 8 % of the warm time. On the move it sits near 178 °F, so the fans should still shut off.
- **"Extra Fuel After Fuel Cut"** (`0x0CC410`, items 220 and 489) 15 -> 7 %, all four cells. Commanded AFR just after a cut 12.68 -> 13.62 (emulated on this file); closed loop comes back no sooner.

**Score these two:** the fans must shut off at a warm idle with the A/C off, near 190 °F. Wideband half a second after the fuel returns from a cut: about 14.2 to 14.7 expected (estimate; 13.2 to 13.7 before). Leaner than 15.5 after one second: back to 15 %.
The tip-in timing and this fuel both act as the pedal comes back down. If that moment gets worse, put the fuel back first.

Added in the fourth step (206 bytes against the third file, checksum included):

- **"Requested Torque (Accelerator Pedal)", SI-DRIVE Sport, Sport Sharp and Intelligent**, 31 cells each, kept identical:

  | rpm | 37 % pedal | 44 % | 52 % | 58 % | 64.3 % |
  |---|---|---|---|---|---|
  | 2800 | 298.0 -> 301.8 | 308.0 -> 313.0 | 312.5 -> 317.2 | 315.0 -> 318.8 | 317.7 -> 320.4 |
  | 3200 | 297.0 -> 302.9 | 307.0 -> 316.4 | 311.5 -> 319.2 | 316.0 -> 321.7 | 319.0 -> 323.4 |
  | 3600 | 296.0 -> 303.4 | 306.5 -> 316.5 | 310.6 -> 320.7 | 315.0 -> 323.5 | 319.0 -> 324.8 |
  | 4000 | 295.0 -> 302.5 | 306.0 -> 315.5 | 309.8 -> 319.3 | 314.0 -> 321.9 | 319.0 -> 323.9 |
  | 4400 | 290.7 -> 299.3 | 304.6 -> 314.6 | 308.4 -> 318.6 | 313.5 -> 321.0 | 318.7 -> 323.3 |
  | 4800 | 287.0 -> 291.6 | 303.0 -> 308.2 | 306.7 -> 311.9 | 312.0 -> 316.3 | 318.0 -> 319.8 |

  and 3600 rpm x 71.4 % 325.0 -> 325.7.
- **Target Throttle Plate Position, Cruise and Non-Cruise**, 4 cells each: 3600 rpm x ratio 0.78 / 0.86 = 21.5 / 25.4 (was 20.5 / 24.4), 4000 = 22.1 / 25.5 (was 21.1 / 24.9). Evens out a step at 25 to 27 % pedal.
- **Why:** Dean wants more mid-range from the pedal. In the emulator, 37 to 64 % pedal opens the throttle about 3 points more at 2800 rpm, 4 to 7 at 3600 and 4400, 2 to 3 at 4800. No change at full pedal.
  Boost target up to 0.9 psi higher at the same pedal, timing up to 1.3 degrees lower and the commanded AFR up to 0.25 richer, because the load is higher.

**Score this one:** knock at 3000 to 3800 rpm, load 2.0 to 3.3, on FBKC and FLKC. 20.19c to f: 4 steps in 43 s (3 of them on the 12-9 log); 20.18 to 20.19b: 3 in 219 s. If it knocks there, put these 31 cells back first.

### Owner notes after batch 6 (2026-11-29)

- **The 80 % wastegate duty cap is intentional.** "Max Wastegate Duty Limit Post-Compensation" (`0x014004`,
  90 -> 80) goes with the wastegate frequency change ("Wastegate Duty Cycle Frequency" `0x0C009E`, 16375 -> 10000
  counts). Item 126's "Max Wastegate Duty cells above 80 act as 80" still describes the code; it is a choice,
  not a finding to fix.
- **The Cruise / Non-Cruise knock-advance RPM axis mismatch (item 128) is fixed by the owner** in the next rev.
  Not yet in a bin in `rom/`: when that bin arrives, confirm the two "Knock Correction Advance Max" records
  share one RPM axis. *(2026-12-29, item 219: in the `rom/` copy of 20.19e the two axes read the same; in 20.19c they differ.)*

## Baseline log

`logs/4-25/4-25 full.csv` — 131,516 samples, ~33.8% pass cruise filter
(~1,778s of cruise time). Captures real-world cruise distribution well
at 2200–3400 RPM / 0.30–0.94 g/rev. **Almost no cruise residency above
4150 RPM** in this log — if asked about cruise behavior at higher RPM
or far outside the captured cells, this log is silent there.

## Plots and scripts produced from this iteration

- `logs/4-25/plots/avcs_cruise_heatmap_4-25.png`,
  `heatmap_Base_Timing_Cruise_4-25.png`,
  `heatmap_Knock_Adv_Max_Cruise_4-25.png`,
  `heatmap_OL_B_{Low,High}_4-25.png`,
  `heatmap_CL_Fuel_Comp_A_Load_4-25.png`
- `scripts/analysis/extract_avcs_table.py`,
  `cruise_heatmap_avcs_4-25.py`, `cruise_heatmap_multi_4-25.py`
- `logs/4-25/avcs_tables_209_vs_2010.json` — extracted axis + table
  values

Scripts have hardcoded session paths at the top — they need a path
edit before running locally.
