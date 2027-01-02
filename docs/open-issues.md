# Open issues — AE5L600L tuning

## SCORE, 2026-12-31 (corrections item 576): read this, the rest is history

Numbers from the raw logs with `python3 scripts/trace/open_issues_scores.py`; answers from the items named. 20.19f is on the car since 2026-12-31 (item 607); the numbers here are from 20.19e and before.

| | 20.18a | 20.19 | 20.19c | 20.19e |
|---|---|---|---|---|
| hours logged | 6.5 | 2.6 | 9.8 | 7.7 |
| knock steps with the pedal down, per hour | 5.7 | 8.5 | 1.8 | 3.9 |
| deepest step | −4.2 | −2.8 | −4.2 | −4.2 |
| highway cruise, 3200 to 3550 rpm, load 0.93 to 1.14 | 2 in 9 min | 3 in 9 | 3 in 4 | 9 in 15 |
| pull-away, 1600 to 2400 rpm, load 1.0 to 1.3 | 4 in 3 min | 3 in 0.6 | 2 in 4 | 7 in 2 |
| over 95 °F air, load 0.8 to 1.2 | 1 in 5 min | 0 in 0.4 | 3 in 12 | 0 in 0.2 |
| over 8 psi of boost | 0 in 2 min | 0 in 1 | 0 in 1 | 3 in 0.4 |
| open loop above 70 mph | 61 % | 65 % | 52 % | 48 % |
| highest boost / injector share | 22.5 psi / 101 % | 21.9 / 104 | 22.3 / 106 | 17.8 / 76 |
| longest full pedal in boost | 0.6 s | – | 1.9 s | **none** |

**Open, in order of use**

1. **No full-pedal pull on 20.19e.** One 3rd gear pull from 2500 to 5200 rpm tests the boost edits (item 545). Everything about the top end waits for it.
2. **Injectors** end at about 23 psi at 5200 rpm, 19 at 5600, 15.5 at 6000 to 6400 (item 519); 20.19e asks for 1.8 psi more than that at 6000 rpm and 80 °F, 4.4 more at 30 °F (546). Swap: `injector-rescale.md`, then
   `first-drives-after-injectors.md`.
3. **Knock at pull-away** (gears 1 to 3, load 1.0 to 1.3): 7 steps in 2.3 minutes against 2 in 4.4 on 20.19c. Steps come while load rises (items 541, 563). The cam edit of 20.19e can be taken
   back alone (568), and nothing else moves. Too few minutes to prove it is the cam (565).
4. **Knock at highway cruise:** 9 steps in 15 minutes, on all revs alike, 1.4° each, gone in about 2 s. It is never learned under load 1.2. If timing is taken out there, take it from "Base Timing Primary" (item 537).
5. **Warm weather on 20.19e** has no log: 2000 to 3000 rpm, load 1.0 to 1.2, over 95 °F (items 552, 557).
6. **Airflow curve** at 2.83 to 3.52 V: bumps, 5 to 8 % rich in light boost (items 527, 534). Smooth it with the next refit, before any timing work (548).

**Closed since the list below was written**

| Issue | Outcome | Item |
|---|---|---|
| The −4.20 of 8-14 and "the ECU then learned" | three knocks in 0.1 s of one cylinder; nothing learned | 522 |
| Hot low-rpm knock since the A(IAT) change | no more than in cool air; the cam maps before 20.18a were the cause of the old one | 552, 557 |
| Full pedal in hot air | same timing as in cool air from 4000 rpm up, by design of the maps | 551 |
| Light load lean, mid load rich | 3 % curve error plus the season; leave it | 528 |
| Rich by 0.45 AFR in open loop | not from the program | 521 |
| Deceleration fuel cut on every shift | the delay would need 115 to 150 counts | 520 |
| 35 mph stutter | both edits together: 4 pulses instead of 119, in the program | 531 |
| Cruise map against Non-Cruise | no difference in 20.19e | 574 |
| Initial Wastegate Duty 59.96 at 6400 rpm, torque 0 | 30 in the 20.19e file of 29 November; that cell is never used at full pedal | 575 |

Last updated **2026-12-09** (four more 20.19e days, `logs/12-9 20.19e/`, 356 min with 143 min of highway: OL entry moved up 0.025-0.05 load but 80-90 mph is still half open loop; new FLKC axis works; low-rpm pull-away knock in the AVCS +3 zone repeated; steady highway cruise knock at 3200-3550 x load 0.93-1.14 at its historical rate; still no held WOT; block added below). Before that **2026-11-28** (two more 20.19e drives, `logs/11-28 20.19e/` day1/day2: **2 of 3 knock incidents fell in the 19e AVCS +3 zone** (1600-3800 x load 1.0-1.3; 2.1 vs 0.44 steps per zone-minute on 19c, n=2 incidents, watch item); held WOT, >70 mph highway and pedal pull-aways still not driven; gear-threshold recentre proposed 7700/5480/4250/2967, not staged). Before that **2026-11-24** (first 20.19e log; block added below). Before that **2026-11-21** (two more 19c logs). Previously **2026-08-19** (20.19c re-score; see the CURRENT STATE block below).
The paragraph that follows is the 2026-06-05 header, kept for the trail: — 20.17a driven 6-5 (`logs/6-5 20.17a/log0001.csv`, 32 min, thin cusp data): **the cusp lean/knock is NOT a tip-in fuel deficit** (G1 barely moved despite +2 ms more IPW; deep FBKC is overrun noise) → move to the load/timing/AVCS substrate. See "20.17a watch". Still **part-throttle only — 3rd log running with no real boost** (peak 13.77 psi), so the 20.17 top-end / 17-psi FLKC fix is STILL untested (WOT test pending). 20.15 tip-in fix was a real ~18% gain; tip-in is now ~3× lifted at the cusp via 20.17a BE-comp but the residual lean is wall-wetting, not fuel.
**On car for 6-5:** 20.17a *as-driven* = BE-comp lift + an accidental `0xCC4EC` decel-tier change (reverted post-drive). **On-disk `rom/AE5L600L 20g rev 20.17a.bin` is now BE-comp-only**, staged for the weekend long drive. (Underlying 20.17 base: target → ~17 to arm Turbo Dynamics + WGDC down + TD-negative up + per-gear 5th timing comp + OL richen; TD-arm confirmed 6-3, high-load knock fix still UNTESTED.)
**Prior P0s (from 20.16, still open):** ghost-zone −11.8° knock (2200-3300 × 1.0-1.4) + injector IDC >100% at top end — see "20.16 watch". (6-3 in-zone IDC was fine at 54-62%, but that was part-throttle, ≤14.3 psi.)
**MAF rescale:** CLOSED — Dean's 378k-sample offline check showed the current curve is converged in the cruise band. No changes needed.

> **Added 2026-12-31 (item 527):** that holds for the cruise band only. From 2.8 to 3.5 V (open loop, light boost) the curve has bumps: 2.83 V reads 8 % too much air, 3.15 and 3.26 V 5 %, 3.52 V 6 %. Smooth them when the curve is next refitted.

Each entry: symptom → where it shows in data → what's been tried →
what's next.

This is a working list, not a final state. Update as issues open and
close per ROM rev. The same content lives in working memory and may
diverge from this snapshot.

---

## CURRENT STATE — 20.19c, re-scored 2026-08-19 against six 19c logs

> This block was written 2026-08-19. Everything below it was last touched
> **2026-06-05/07 and describes 20.17a** — seven revs and fourteen logs ago. The
> older sections are kept as the verification trail; **read this block first, and
> treat anything below as history unless it is repeated here.** Rev-by-rev detail
> is in `tune-state.md` ("20.18 → 20.19d — reconstructed 2026-08-19").

**On car:** 20.19f since 2026-12-31 (first log reviewed, no urgent issue: `logs/REVIEW_LOG.md` 2026-12-31; was 20.19e from 2026-11-24). **Built 2027-01-01, not yet flashed or driven:** 20.19g (MAF, low-rpm cam, mid-boost timing, tip-in timing pull halved, more throttle at 40 to 75 % pedal, earlier radiator fans, 7 % instead of 15 % extra fuel after a cut, more throttle at 37 to 64 % pedal from 2800 to 4800 rpm; rebuilt three times, check cell in `tune-state.md`). **Built but never driven:** 20.19d (13 bytes of FLKC
calibration at `0xD2F29`–`0xD2F36`; re-check its intent against
`project_flkc_grid_is_bucketed` before flashing — the question it was built to
answer has since been settled).

### Update 2026-12-09 — four more 19e days, first highway sample

Full entry in `logs/REVIEW_LOG.md` (2026-12-06 .. 2026-12-09). Dates inferred from the logger clock.
*(Added to main 2027-01-01; written before 20.19f, which went on the car 2026-12-31. Loads are the log's `load` column, about 5 %
below the ECU's at 3300-4000 rpm. Above 70 mph 20.19f is 22 % open loop against 48 % here.)*

- **Highway open loop — measured, small gain, still open.** 5th > 70 mph is 48% OL over 143 min. At matched cells
  46.9% vs 53.5% at 19c rates; the 50% crossing moved up 0.025-0.05 load (to 0.80-0.85 at 3100-3700 rpm). Cruise
  at 80-90 mph sits at load 0.85. Raising the entry further puts stoich fuelling into the cell below.
- **Steady highway cruise knock, 3200-3550 rpm x load 0.93-1.14, 5th gear** — 10 incidents in 25 min of cell
  residency, nine at -1.4, one -4.2 with pedal and load flat. 0.43 steps per minute; 18a / 20.19 / 19c read
  0.40 / 0.20 / 0.25 in the same cell, so not a 19e regression. On the new FLKC axis (band 0 dead below load 1.2)
  it cannot be learned. Lever if wanted: base timing or cam at that cell. High residency (7% of the log), so a
  change there can be scored.
- **Low-rpm pull-away knock in the AVCS +3 zone — repeated.** 5 incidents at 1720-2310 x 1.02-1.18, gears 1-3,
  three at -2.8. 5.1 steps per zone-minute (1600-2400 x 1.0-1.3) vs 1.0 on 19c, but 19c residency is summer
  (timing 15-16 deg) and 19e is cold (17.5 deg). The 11-28 rule was: if it repeats, back the +3 deg off at
  1600-2200 rpm. Dean chose that on 2026-12-11, but it was never built:
  the cam maps are the same in 20.19e and 20.19f (`tune-state.md`, "Plan of 2026-12-11").
- **FLKC axis — works as built.** Cell 16 (2800-3400 x 1.2-1.7) learned -1.0 twice, recovered to 0 in 6-10 min.
- **OL fuel offset moves day to day at fixed commanded fuel.** Same cell, FFB, IPW and MAF: wideband 12.3-12.4
  on the outbound leg, 13.0-13.3 on the return. The stock front A/F sensor agrees with the wideband and MAF vs
  MAP is the same both days, so the mixture really changed. **Not the fuel:** the fill-up was the 3.3 min gap
  between log0004 and log0005 (Dracut) and the error is the same 16 miles either side of it. The shift happened
  overnight on the old tank (-3.6% -> ~0%) and again near Concord (~0% -> +2.7%). OL moved +5.5 points, CL trim
  +2.4. Cause not identified; barometer (14.5-14.8 psi out, 14.07-14.36 back) is the only channel that moves with it.
  Dean: day2 was warm, humid, raining on and off from Boston; day1 cold. Same pulse per unit air both days, so no
  ECU table is involved. Very likely the same thing as the "cold rich bias" item. **Rule until explained: do not
  adjust OL fuel or MAF scaling from one day's wideband; the weather swing is about 6% peak to peak.**
  **Revised the same day with strict 4 s windows:** at load ~1.25 the day2 morning reads the same as day1
  (-5.0% vs -4.1%), so the overnight / weather shift is not confirmed. The solid event is a single step at the
  Concord stop: 4.5-7 points leaner for the last 50 miles, OL only, both sensors, CL trim unchanged, back to rich on
  the next two days. Pulse width at fixed fuel rose ~0.04 ms across it (what ~0.3-0.5 V less battery voltage adds
  through injector latency). Lead: fuel pump duty tier (33/67/100%) x system voltage. **Next: add battery voltage
  and fuel pump duty to the logger; decode the pump tier logic at `0x4B970`-`0x4BC10` from bytes.**
  *(The pump logic is decoded: corrections item 324.)*
  Dean: the defrost (A/C compressor) was probably switched on at Concord. Fits the timing; not visible at idle in
  the log. **Cheapest test: defrost on / off in 2 min blocks at a steady 5th-gear cruise, load ~1.0.**
  Second candidate (Dean): catch-can contents drawn into the turbo inlet. Fits direction and the OL-only shape;
  needs ~630 g of burnable liquid over the trip up to Concord. Check the can, its plumbing and the inlet hose.
- **Still untested on 19e:** held WOT, the 18 psi target under sustained load, WGDC, full torque to 6400 rpm.
  One part-throttle 5th-gear roll-on reached 17.8 psi vs target 17.5-18.1.

### Update 2026-11-24 — 20.19e flashed, first log

Full entry in `logs/REVIEW_LOG.md`; changeset in `tune-state.md` ("20.19d -> 20.19e"). **On car: 20.19e.**
19d was never flashed. The log is 42 min of town driving with a cold start, no held WOT, peak 12.6 psi.

- **Overrun fuel cut delay — works as built.** Six cells measured, all moved by count x 8 ms. The cut still fires
  on 98% of lifts because shifts keep the pedal at 0 for 0.5-0.8 s. Open: is the delay meant to outlast a shift?
  *(2026-12-31, corrections item 520: that would take 115 to 150 counts; only 1.7 % of shifts with a cut show knock retard.)*
- **Highway open loop — improved where sampled, not measured on the highway.** 3300-4000 rpm x load 0.75-0.80:
  17-25% OL vs 38-100% on 11-20 (n = 20-58).
  *(2026-12-28: that band is logged load; it is roughly 0.79-0.84 in the ECU's load, inferred. See `tune-state.md`, 11-20.)*
- **AVCS +3 deg at load 1.0-1.3** — delivered, knock-free in 40 s. Low-validation.
- **Untested on 19e:** the 18 psi boost target (down from 20), WGDC, full torque to 6400 rpm, the new FLKC axis.
  *(2026-12-31, corrections item 539, all three 20.19e folders: still untested, except that 17.8 psi was reached once, at 3400 rpm. Cam
  and open-loop edits are tested and work. Knock steps in the changed cam cells 0.59 a minute against 0.37 on 20.19c; not proven to be the cam.)*
- **Item 1 (injector ceiling)** now matters at a new place: full requested torque runs to 6400 rpm (was tapered to
  70 at 6400). 8-8 saw IDC 106% at 6315 rpm on 19c at ~21 psi.
- **Item 2 (FLKC cell 29)** — cleared by the flash.
- **Cold rich bias** — OL still 0.45-0.59 AFR rich of command. With one filter across logs it reads -0.46 on 8-22
  (IAT 81) and -0.12 on 8-14 (IAT 82), so it does not sort by intake temperature.
- **Check:** Initial Wastegate Duty (6400 rpm, torque 0) = 59.96, rest of row 30.

### Update 2026-11-21 — two more 19c logs (8-22, and 11-20 = first cold-season log)

Full entry in `logs/REVIEW_LOG.md`. What moved:

- **Item 2 (FLKC band) — improved.** Per-cell map on both logs: every cell in 2900-4300 x 1.4-2.8 is back to 0.
  **One cell remains: cell 29 (4000-4600 rpm x load >= 2.0) = -0.75**, unchanged from 8-22 to 11-20. It is
  residency-starved (seconds per drive), not actively knocking.
- **Item 5 (light-load lean tilt) — reframed.** In cold air (IAT med 68) the tilt is gone and the whole cruise band
  trims -0.8..-3.9% with AFL -3.12. Steady OL reads 0.45 AFR richer than commanded at IAT 52, +0.42 lean at IAT 99.
  It is a **temperature-dependent fuelling error (~7% hot-to-cold in OL)**, cause unknown. Not a MAF-curve tilt.

  **Refined 2026-11-21:** the richness does NOT track intake temperature within the 11-20 drive (steady OL wb-cmd: -0.35 at IAT 40-55, -0.46 at 55-65, -0.63 at 65-75, -0.43 at 75-85). It is a per-day / seasonal offset, not a function of logged IAT. `MAF Compensation (IAT)` (`0xC3BB0`) is all zeros in stock and 19c, so no IAT fuel table is involved. Candidates, none verified: fuel density/temperature, winter blend, MAF sensor. *(2026-12-31, corrections item 521: confirmed, the program adds nothing but the load compensation, 0 to 7 %. The steady part is load 1.2 to 1.6, 70 to 120 g/s, 3.4 % rich on every day with points.)*
- **Item 1 (injector ceiling)** — 93.6% at 4618 rpm / 58% throttle / IAT 81 on 8-22. Cold air will make it worse.
- **NEW: highway open loop.** 5th gear > 70 mph is 42% OL on 11-20. Entry follows load and matches the interpolated
  OL B map crossing 13.82 (`Minimum Active Primary Open Loop Enrichment`) with `CL to OL Delay` = 0. The 3400 rpm
  per-gear limit is **not** what forces it (load < 0.7 above 3400 rpm stays closed loop).
- **20.19d should not be flashed as built.** Its first FLKC load boundary (1.30) leaves a writable sliver in the cell
  that reads back for all load < 1.30, and its top boundary (3.50) is dead. Proposed replacement axis
  1.20 / 1.70 / 2.20 / 2.80 — not built.

### What is now SETTLED

| thread | verdict |
|---|---|
| **AVCS carve (20.18a)** | **VALIDATED.** 23 boost events to 22.5 psi knock-free on 7-18; knock-neutral-to-better; no VE cost. Price: about 0.3 APP points in the carved cells (item 611; "+2–4" came from two short drives). |
| **Fuelling / MAF cuts (19b + 19c)** | **LANDED.** 8-2: cruise matched trim ~0, AFL & AFC median 0.0 over n = 205k, by-MAF-V within ±1.6%. Not a relearn floor. |
| **Boost raise (19c, +2 psi)** | **VALIDATED at moderate IAT.** 8-8 held-WOT: 21.9 @ 4800 vs ask 22.1, peak 22.32 vs 22.38, no overshoot, wgdc max 76 not pegged. |
| **Timing give-back zone (3200 × 0.90–1.35)** | **HOLDS.** 8-2 provoked it 2.8 min with zero knock. |
| **Tip-in fuel deficit** | Closed 6-7. Not revisited; nothing since contradicts it. |

### What is OPEN, in priority order

**1. Injector ceiling — blocking, and now measured three times.**
IDC **114.9%** (7-12), **104.3%** (7-19), **106.4% @ 6315 rpm** (8-8). This caps
top-end and is a *fuel* limit, not a knock limit. Nothing in the ROM fixes it —
it needs the injector swap. **Everything top-end is gated behind this.**

**2. NEW on 8-14 — deepest FBKC on 19c, and it is not a transient.**
**−4.20 at 3151 rpm × load 1.49**, IAT 78.8, 80 mph, 34% throttle, on a **12 s
progressive highway roll-on** — explicitly *not* a tip-in or resume transient, so
the shift-knock filter does not explain it. The ECU then **learned FLKC
−0.25…−1.00 into 2900–4300 × load 1.4–2.8** and reads it back on every later
traversal (291 samples). This is a new band, lower than the old 3400–3800 one.
**This is the most actionable open item that does not need new hardware.**
*(2026-12-26, corrections item 147: the knock task's probe inputs `[8214]` / `[8200]` are 0.0 on every pass and
cannot have caused it; the step came through the live knock byte. Log `0xFFFF81BA`, `0xFFFF8234`, `0xFFFF81F0`.)*
*(2026-12-28, corrections item 156: the sample is one A/D read per cylinder over 35° from 20° after the arm-step edge at
this rpm, and the gain is auto-ranged per cylinder without hysteresis. The ROM adds no signal of its own: either a chip gain
step that is off at a range switch, or real noise in that window. Add `0xFFFF81D0`..`81D3` (gain index), `0xFFFF81B6`..`81B9`
(range offset) and f32 `0xFFFF4304` (sample, V) to the log; a flag on the first event after a gain change points at the switch.)*
*(2026-12-28, corrections item 157: the rest of the knock task (`0x044E04`, `0x04530A`, `0x045572`, `0x045670`) is dead as
shipped -- the probe mode `[822D]` is 0 on every call -- so the knock byte, FBKC and FLKC are the only knock paths left to log.)*
*(2026-12-31, corrections item 522: this event is three knocks 0.1 s long at one cylinder's rhythm and was NOT learned. The learned -0.25 to -1.0
is one single knock in a later drive, `log0006`, 3287 rpm x load 1.57, read back afterwards.)*
**Better first (item 532):** the knock counters, bytes `0xFFFF81AD`..`81B0` = cylinder 1 to 4. They count every knock except one on the very next firing.

**3. A(IAT) rollback hot-side cost — two confirmed instances, both trivial so far.**
The 20.19 global +1.41 rollback shows up as low-rpm light-load knock when hot:
−2.8 at 1779 × 1.00 / IAT 127 (8-2) and −1.4 at 2735 × 1.01 / IAT 106 (8-4 #2).
Same cell reads 18° and knock-free below 95 °F, 15.5° and knocking above 120 °F.
Self-recovering both times. **Watch, do not chase yet.**
*(2026-12-31, corrections item 552: over all logs, load 0.8 to 1.2 above 95 °F: 5 knocks in 15 minutes in the 20.19 revs, no more than in cool air. 20.18 had 5.3 a minute, 20.18a 0.4. Nothing to do.)*
*(Item 557: the cam carve of 20.18a ended it. **20.19e puts 2 to 3° of cam back at load 1.0 to 1.2 and has no log above 95 °F.** Look at 2000 to 3000 rpm there in the first
warm days.)*

**4. High-IAT WOT still untested.** 8-8 validated the boost raise at IAT ~91.
There is still **no held-WOT log at high IAT**, which is where the A(IAT)
rollback and the boost raise interact. This is the single most valuable drive
still missing.
*(2026-12-31, corrections item 551: at 140 °F the program gives the same timing as at 80 °F from 4000 rpm up, because the load is lower. So there
is no extra margin in a hot pull. The item has the timing to expect.)*

**5. Light-load lean tilt — unresolved and non-monotonic in IAT.**
1.5–1.7 V cells run lean (+3 to +5.5%) while 2.1–2.4 V run rich (−1.5 to −3%).
The charge-temp hunch **failed on 8-14**: lean returned at IAT 88–91 having
receded at IAT 93 on 8-8. Mechanism unknown.
2026-12-26 (corrections item 149): no fuel term in `0x02E000`–`0x03C000` scales with IAT above 40 °C, so the
fuel tables are not the cause. Next: decode `0x02528A`'s `[68F4]` (−0.19 %/°C, reader unknown) and log it.
2026-12-28 (corrections item 155): `[68F4]` is the air-density factor of the secondary-air pump model, and reaches fuel only
as the pump's air flow `[68D8]` while the secondary-air sequencer runs after a cold start; warm it is 0.0. **No warm fuel term
scales with IAT**, so the lean tilt is not a temperature term in the code; what it is remains open.
2026-12-31 (corrections item 528): two parts. The curve is about 3 % off either way from 1.45 to 1.75 V on every day, and between 8 and 12 g/s
the mixture goes from 3 to 4 % lean in summer to 2 to 4 % rich in winter, with no change above 30 g/s. Not fuel, not dead time, not the load
compensation. Likely the airflow signal itself. Nothing to change in the tune.

### Downgraded from the 6-7 ACTIVE list

- **Shift / overrun knock** — still present but **all trivial**. 8-8: 4 of 6 FBKC
  within 2 s of a fuel-cut resume, every one −1.4. No longer worth a lever;
  keep the `knock_shift_filter.py` classification step when scoring.
- **Steady-state cusp knock (1600–3000 × 1.00–1.25)** — has not reappeared as a
  cluster on 19c. What remains in that region is item 3 above, which is a
  different mechanism (hot-side A(IAT), not substrate).
- **20.16 P0-1 ghost zone** — not reproduced on any 17x/18x/19x log.
- **FLKC −1.75 @ 3400–3800 high-load OL** — the original band read **clean** on
  8-8 under real WOT. Superseded by item 2's new, lower band.

---

## ACTIVE (2026-06-07, SUPERSEDED by the block above) — shift/overrun knock mitigation (opened 6-7, investigation 6-7/6-8)

**Symptom:** deep FBKC chains (−4 to −10.85°) triggered by shift/DFCO-resume
rattle, not real knock. 6-7 first-instance data: 52% of SHIFT/MAYBE fires within
1.0 s of DFCO-resume vs 3% of real LOAD-class — time-since-resume separates the
populations 17:1; load does NOT (4/10 deep shift events at load ≥1.3, incl. both
worst). Cost is real: recovery is +0.35°/0.56 s, so a false −8.4° = ~13 s of
degraded timing right after a shift.

**Rejected:** raising FBKC min load to 1.3 (Dean's first instinct). FLKC's own
floor is 1.25/1.30 (0xD2F7C), so 0.95–1.3 would have NO knock response at all —
and that band holds 80% of real LOAD-class knock incl. the −10.15 steady cusp
chain. Also misses both worst shift events (load ≥1.3). Note: FBKC min load was
already raised 0.75/0.80 → 0.95/1.00 in 20.x; garn runs 1.0/1.05 but pairs it
with FLKC floor LOWERED to 0.95 (continuous coverage — different architecture).

**Primary lever found (6-7/6-8 disassembly + cross-ROM survey):** factory
post-transient knock window, dormant on WRX cals. Window B (0xD29C4, uint16)
= 438 on every STI cal checked, 0 on every WRX cal. While active it bleeds the
knock accumulator (FFFF7FBC) by 0.015/tick (0xD2BCC/0xD2BD0). Full trace:
`disassembly/analysis/transient_knock_window_trace.txt`. ECUFlash defs added
2026-06-08 ("Post-Transient Knock Window A/B Length", "...Accumulator Bleed
A/B" + 2 alt-path bleeds). Survey data: `rom/reference/README.md`.

**Open before flash:** effect SIGN unproven (noise-floor adder → sensitizes vs
evidence-integrator → desensitizes); event-B source untraced; tick unit
unverified (~8 ms family → 438 ≈ 3.5 s). Either sign is engine-safe to A/B.

> **Update 2026-11-27 (corrections item 108, `timing_0410D4_0415B8_trace.txt`):
> the sign is settled from bytes.** `FFFF7FBC` is a clamped integrator (0 .. `[FFFF7FC0]`)
> written only by `0x0410D4`, and the timing routine `0x03F368` **subtracts** it at every
> read (`03F8AC`/`03F8C8`), so it can only retard its outputs (`[FFFF7EA0..7EAC]`, clamped
> −20..69.65). (Item 128, 2026-11-29: `0x03F368` is now decoded whole in `timing_sum_trace.txt`;
> `[7EA0..]` are the reference slots, and the timing-vs-reference monitor `0x02BB10` judges only while
> `[7FBC]` ≥ 6.0.) Window B (`0xD29C4` = 438, armed since 20.19c) enables flag `[FFFF7FDC]`,
> which blocks every increment of the integrator and, with byte `[FFFF65C0]` == 1 (neutral switch, item 216), bleeds it
> by 0.015 — so arming it can only REMOVE that retard. Still open: whether the integrator is
> ever non-zero on the car (its bound's four factors come from `0x040AF6`, not decoded),
> and that "knock" is what drives it (not established either way). Batch 3, item 4.
>
> **Update 2026-11-27 (corrections item 111, `timing_bound_040AF6_trace.txt`): the window may
> be acting on a term that is always 0.** The bound H is non-zero only while the Cruise
> request byte `[FFFF90BE]` == 1 or byte `[FFFF3158]` == 1 (≈ 20.0 cold, ≈ 15.0 at ≥ 70 °C, same in
> stock). More importantly, a one-way latch `[FFFF7FF4]` pins `FFFF7FBC` at 0 from the first call
> where gate byte `[FFFF69E6]` is 0 and the integrator is near 0 (`0411D8`..`041258`; the only writer
> found stores 1). `[69E6]` is set only at init (`0x026634`) and is cleared once ECT exceeds 70 °C. So
> the integrator can rise only in an early window, if at all. Whether it is ever non-zero on the car
> is not established. **Log `0xFFFF69E6`, `0xFFFF7FF4` and `0xFFFF7FBC` before crediting the 20.19c
> window B change with any effect** — it may have none.
>
> **Update 2026-11-27 (corrections item 117):** RAM 0xFFFF4000..BF9F is zero-filled by DMA on every
> reset, so `[FFFF69E6]` and `[FFFF7FBC]` are 0 at every kernel start and the latch `[FFFF7FF4]` starts
> clear. If the integrator's update `0x0410D4` runs once before init `0x026634` sets `[69E6]`, the latch
> trips at once and `FFFF7FBC` is 0 for the whole drive. *(Item 120: the order is fine, `[69E6]` is set first, so the
> start does not trip it.)*
>
> **Update 2026-12-30 (corrections item 464): it does leave 0.** `[7FBC]` is the cold-start retard, about 20 degrees, seen in the timing of
> twelve logged starts. Window B needs the pedal pressed and released while that retard is on; its effect on the car is still not shown.

**Plan (Dean to schedule):**
1. 20.18 candidate = single-variable: arm window B 0 → 438 (factory STI value,
   bleed untouched). Purpose of first log = sign determination via shift-class
   fires/min vs 6-7 baseline (`trends/zone_fire_rates.csv` + knock_shift_filter).
   Do NOT soften (438/2 or 0.015/2) on the first test — weakens the signal;
   tune duration only after the direction is known.
2. Fallback/companion lever (proven plumbing): FBKC no-knock advance delay
   0xD29DE 70 → 35 — halves false-pull duration (13 s → 6.5 s from −8.4°).
   Hold for 20.19 to keep attribution clean.
3. Next disassembly session: ~~FFFF7FBC comparison consumer (sign, static)~~ (done,
   item 108 — subtracted at every read), flagB
   writer (event B), ctrB incrementer (tick unit), FFFF65C1 writer (the other
   inhibit's duration source).

## ACTIVE (2026-06-07, SUPERSEDED by the block above) — steady-state cusp knock: substrate work (opened 6-7)

**6-7 BIG log (502 min, fixed bin) settled the 20.17a test — see `tune-state.md`
"20.17a verification drive (6-7 BIG)".** Outcomes:
- **NOT a tip-in fuel deficit (final):** non-DFCO stab-lean flat at 1.71 AFR across
  ~3× BE-comp authority. Tip-in fuel thread CLOSED.
- **Steady-state cusp knock confirmed** at 12x residency: 1.70 fires/min in steady
  context, typical −1.4°, one fueled chain to −8.05 (episode −10.15) at 2140-2270 ×
  ~1.15. The "transient-only" comfort from 6-3 was a test-power artifact.
- **Decel-tier oopsie confirmed as the deep-overrun-FBKC feeder** (0.124/min on the
  6-5 bin → 0.016/min after revert). CLOSED.
- **Next lever: load/timing/AVCS substrate at 1600-3000 × 1.0-1.25.** Candidates
  from the 6-3 deep dive: 20.x added AVCS advance / pulled-base-timing interaction
  at the cusp; design a single-variable test. Do NOT stack with the pending
  injector/boost work.
- Cross-rev metric note: use `trends/zone_fire_rates.csv` fires/min (first-instance)
  for any cusp/ghost rate claim; the legacy samp/min metric double-counts retard-holds.

## 20.17a watch — tip-in cusp-knock TEST — CLOSED 2026-06-07 (settled by 6-7 BIG log)

**6-5 first read (`logs/6-5 20.17a/log0001.csv`, 32.3 min, thin cusp data — DECISIVE branch fired: NOT fuel).**
Sanity PASS (AVCS p95 20°, IAM 1.0, FLKC 0). 3rd log running with **no real boost**
(peak mrp 13.77 psi) — top-end still untested. **G1 FAIL** (cusp stab-lean 2.24 → 2.08;
real non-DFCO 1.76) *despite tip-in firing +2.05 ms more IPW* — the residual lean is
wall-wetting/sensor-lag, not deliverable fuel. **G2 no fuel-attributable change** —
shift/overrun-filtered, no real cusp knock deeper than −1.4°; the scary −8.40° FBKC is
overrun noise at −1.2 psi vacuum. G3b IDC 70% PASS; G3a cruise AFC −1.8% WATCH; cold
over-richness did not appear (+0.25 AFR warmup tip-ins). **Read: the cusp lean/knock is
NOT a tip-in fuel deficit → move to the load/timing/AVCS substrate, not more tip-in fuel.**
Two caveats keep it formally open: cusp residency was only 0.59 min (low power), and the
as-driven bin carried an **accidental `0xCC4EC` decel-tier change** (2250/3000/4500 →
1000/2000/3500, reverted post-drive — on-disk bin is now BE-comp-only). **Weekend long
drive on the clean bin settles it.** Full scoring in `tune-state.md` "20.17a verification
drive (6-5)" + `REVIEW_LOG.md` 6-5 entry.

Perceived "tip-in knock" lives at **1600-3000 RPM × load 1.0-1.25**. Deep dive on the 6-3 20.17 log established two things that reframe it:

- **It's transient-bound, not steady** — 1.04 min of steady cusp cruise fired 0 knock; all fires followed a stab/load-change at the *same* load steady cruise sits at calmly. Knock fires at near-commanded mixture ~0.5 s after the acute lean (which is largely wbo2 recovering from fuel-cut).
- **It's probably NOT a tip-in fuel deficit** — 20.x already runs MORE tip-in than stock on every lever and sees the same BE at stab (~2.3 psi), yet **stock had ZERO cusp transient knock**. Likely the built-engine/20G airflow transient into knock-marginal cells. Memory: `[[cusp-transient-knock-is-not-a-tip-in-fuel-deficit-likely-hardware-transient]]`.

**20.17a = single-variable test.** Only the BE-comp DATA (`0xCD14C`) low-BE cells were lifted (−88/−58/−40/−25/−14/−7/−3/−1/0; ~3× tip-in at the cusp, deep-settled unchanged). Full byte table + rationale in `tune-state.md` "20.17 → 20.17a".

- **Gates:** G1 cusp stab-lean 2.24 → <1.5; G2 fewer cusp transient knock-fires, nothing deeper than −2.8°; G3 steady AFC ±1.5%, IDC <85%, watch cold richness.
- **DECISIVE:** lean drops but knock persists → it was never fuel; stop touching tip-in, look at load/timing substrate. Both drop → fuel was the lever. **Do not move AVCS yet** (possible original cliff cause).
- Dead ends ruled out this session: `cc4ec` is a decel-fuelcut tier boundary (not an overrun-cut lever, mislabeled); raising base/RPM-comp/gate further is fighting a system already richer than stock.

## 20.16 watch — TWO P0 REGRESSIONS (5-30 drive) — OPEN

20.16 (Target Boost raise + base-timing pull) flashed and driven 2026-05-30 (`logs/5-30 20.16/log0001.csv`, 48.8 min). Two P0s, neither learned-damaging yet (IAM 1.0, FLKC 0 all log) but both one repeat from harm.

### P0-1: Ghost-zone knock REGRESSION (2200-3300 × 1.0-1.4) — NOT REPRODUCED on 20.17/20.17a (6-7 update)
- **6-7 update:** under the consistent first-instance metric (`zone_fire_rates.csv`),
  ghost-zone fires/min: 20.16 **17.7** → 20.17 2.33 → 20.17a 2.27 pooled (1.97 on the
  502-min 6-7 log). No −11.8 events since 5-30; IAM 1.0 throughout. The 20.16 spike was
  real and the 20.17 boost-path reshape removed the trigger. Residual 2/min sits slightly
  above the 20.12-20.15 era (0.6-1.7) — folded into the steady-cusp substrate thread above.
  Downgraded from P0; keep the cell on watch in each review.
- **Symptom:** FBKC ratcheted to **−11.80°** twice in 1.5 s on the same 2627 × 1.05 cell (coast→spool tip-ins). Ghost-zone FBKC<0 rate **156 samp/min vs 20.15's 24.2 (6.4×)**; ~50/min even excluding the −11.8 cluster.
- **Mechanism:** the 20.16 Target Boost raise spools harder into the un-protected ghost-zone cells. The 20.16 base-timing pull sits one load band ABOVE where the cell fires (it covers 1.67-2.37, the cell is at 1.05) so it does nothing here.
- **Candidate levers (pick one to attribute):** (a) extend the base-timing pull DOWN to L=1.0-1.2 at R=2400-3000; (b) pull AVCS back from the 19-20° plateau at that cell; (c) roll Target Boost back at the cells feeding the harder spool.
- **Note:** 20.17 does NOT address this — its Target Boost edits are top-end; the ghost-zone cells are unchanged on the logged pedal paths.

### P0-2: Injector IDC saturation >100% — CEILING NOW MEASURED (6-7 update)
- **6-7 update:** IDC peaked **85.5% at 57% throttle** (5204 RPM, 17.7 psi, MAF 4.08 V) —
  no >100% repeat, but the margin to saturation at full pedal is gone. Injector swap remains
  BLOCKING for sustained top-end work; one diagnostic WOT pull is acceptable exposure,
  repeated pulls are not.
- **Symptom:** IDC hit **101.86%** at partial throttle (TPS 54%, 4923 RPM, 17.68 psi). 3 samples ≥100%, 49 ≥85%. IPW 24.83 ms at 4923 RPM = duty ≥100%.
- **Cause:** the 20.16 boost raise pushes the current injectors past their physical limit. Fuel — not knock — is now the top-end ceiling under 20.16 targets.
- **Status:** injector swap (already on the horizon) is now **blocking** further boost work. 20.17 raises top-end boost further, which makes this worse unless new injectors are on-car or OL-KCA leans the top-end (see tune-state "20.16 → 20.17" tension).

### AFL drift — WATCH, REPRODUCES FROM CLEAN SLATE (6-7 update: fresh-reflash re-learned 0 → −2.34 over 8 h; AFC not clamping; per-cell MAF corr mild ≤2.2%; fold into pre-injector-swap MAF baseline refit rather than standalone fix)
- **Symptom:** long-term fuel trim has walked monotonically 0 → 0 → −1.07 → −2.34 median across 20.13 → 20.14 L1 → 20.14 L3 → 20.15, and held at −2.34 on 20.16 (not deepening, not reverting). Engine learned-rich; >|2%| on ~53% of CL samples.
- **Candidates:** MAF over-read in the cruise V-range (floor at V=1.6-2.0), injector-flow drift, or fuel-pressure drift. ROM hasn't touched MAF scaling, so this is hardware/sensor drift.
- **Next:** if it holds ≤ −2.0 for one more log, plan a MAF mid-V investigation against WB residuals (Josh F exp fit per `feedback_maf_no_cellwise_patches.md`).

### FLKC −1.75 in 3400-3800 × high-load OL — MECHANISM SOLVED (6-04), WOT TEST STILL PENDING (6-7: no 3400-3800 WOT exposure; NEW sibling cluster at 2800-3250 × 1.2-1.5, transient −1.0, fully recovered — 2nd instance of the boost-transition-band FLKC family)
- **What it is (solved this session):** genuine knock from the boost OVERSHOOT. The 5th-gear target was capped at 12.7 (below the 15 psi spring), so boost floored at the spring and ran UNCONTROLLED to 17-18 psi; 17 psi at 3400-3800 is knock-limited to ~7.5-8° and FLKC (the per-cell *Fine Correction* — retard 1.01 / adv 0.25 / delay 90, grid `0xD2F0C`/`0xD2F28`) pulled to −1.75. FLKC is INDEPENDENT of FBKC and load-gated; knock detection has NO boost/MAP input — **but the mechanism stated here was wrong and is corrected**: `0xAE284` is a 1-D knock-signal TRANSFER CURVE (65 pt float32, data 0..304), not an RPM×IAT threshold; the "IAT axis" was that table's DATA misread (corrections items 49/59). The real threshold is RAM `0xFFFF8154` = clamp(baseline + K×deviation, 50, 359), where K is desc `0xAE6D4`, a DIMENSIONLESS sigma multiplier whose two load planes are byte-identical (item 82). No-boost-input is right about the EFFECT, wrong about the mechanism — overboost reaches it via LOAD + cylinder pressure. Full mechanism: `[[knock-detector-has-no-boost-input]]`.
- **Why TD couldn't fight the overshoot before:** Turbo Dynamics was hard-zeroed because target (12.7) sat under its activation gate (`0xC0BD4` = enable >13 psi).
- **20.17 fix (flying):** target → ~17 (clears the 13 gate → arms TD to *control* boost instead of overshooting), WGDC down, TD-negative up, per-gear 5th timing comp populated (−1.08/−1.56° @ load 2.5/3.0 — `[[per-gear-timing-comp-5th-lever]]`), AVCS-pull held as fallback.
- **20.17 drive (6-3 log) — PARTIAL validation only:** TD **ARMED** ✓ (tdi/Tdp now live vs hard-0 before — the gate fix worked), AVCS valid (p95 29°), boost controlled, AFR rich/good, **zero FLKC**. BUT never went WOT (max 51% throttle, max 14.3 psi) → **the 17-psi knock condition was never recreated, so the fix is UNTESTED at the conditions that matter.**
- **Open action items:**
  1. **WOT 5th-gear pull at 3400-3800 needed** to validate. Note: target=17 + TD armed means that pull WILL now drive boost to ~17 in the zone (controlled, not an overshoot) — so it's both the test and the first real exposure.
  2. **Verify the per-gear 5th timing comp actually arms BEFORE that pull** — its load activation (`0xD2D40` enable>0 / disable<8 g/rev) looked possibly inert; if it isn't arming, 17 psi runs at the old too-aggressive timing and FLKC (or sub-sample knock) finds it.
  3. **Fallback if 15 psi still knocks at the spring floor:** drop AVCS in the Non-Cruise high-load cells (cylinder-pressure lever that works *under* the spring; cam is at ~28° advance there). The real "more power here" path is octane/E85 + new injectors, not more boost at less timing (knock-limited zone, ~7.5° at 17 psi cool IAT = boost-heavy/timing-light = heat). No EGT probe = flying blind on the thermal floor.

---

## 20.12 watch — gate scoring after 5-17 drive (CLOSED 2026-05-17)

20.12 was flashed between 5-12 and 5-17. Verification drive on 5-17
produced 6 logs / ~5.7 h on `logs/5-17 20.12/` (log0002, 0003-0006,
0007 — log0002 and log0007 are full road sessions). Scoring against
the pre-drive gates:

| hypothesis | gate | actual | verdict |
|---|---|---|---|
| AVCS plateau extension softens 28-36 MPH stutter | AVCS-led cluster ≤10 in 2500-3000 × 0.20-0.30 (was 19) | per-cell cluster re-bin not yet run on 5-17 data | OPEN — needs cluster re-bin |
| AVCS plateau drops global stutter signature | `stutter_signature_per_min` 2.20 → <1.80 | 1.89 → **1.37** | **PASS** (-0.53) |
| BT retard reduces cruise-side timing oscillation | `timing_osc_per_min` 0.94 → <0.70 | 0.87 → **0.71** | **MARGINAL** (just over gate) |
| BT retard reduces OL knock events | `total_knock_per_min` <0.40, `min_fbkc_depth` shallower than -4.0° | 0.64 → 0.26 ✓; -4.2° → **-7.0°** ✗ | **MIXED** — events down but depth REGRESSED |
| Max WG spool reduction smooths boost build | attainment 0.75-0.90, no overshoot >1.05 | attn 0.77 → 0.83; peak mrp 13.56 → 9.87 psi; 0 overshoot pulls | **PASS** |

**Where the FBKC depth regression came from:** 20.12's BT retard at
2800-4150 × **2.25-4.00** missed the dominant cluster, which on 5-17
fired at 2600-3300 × **1.0-2.0** g/rev. log0007 shows:

- 2600 × 1.17: 81 FBKC<0, min -7.0°
- 2600 × 1.36-1.95: 76 FBKC<0, min -5.6 to -7.0°
- 3000 × 1.95-2.6: 89 FBKC<0, min -3.85 to -5.6°
- 3300 × 1.51-1.95: 44 FBKC<0, min -5.6 to -6.65°
- Plus 57 FLKC events at 3300-4000 × 2.0-3.0 (ratchet still firing
  in this band even though FBKC events dropped overall).

This cluster overlaps the ghost zone (2200-3300 × 1.0-1.4) and
extends both up in RPM and up in load. **Dean's response in 20.13:
richen the OL map** (rom_diff shows 426 bytes in the OL fueling block
at 0xCFD68-0xDA932 covering Primary OL Fueling + KCA variants) plus
further AVCS work. See [tune-state.md](tune-state.md) "20.12 → 20.13"
for the changeset.

**Also moved on 5-17:**
- `rpm_swing_per_min`: 2.38 → 1.07 (-1.31, big improvement)
- `throttle_hunt_per_min`: 0.50 → 0.23 (-0.27)
- `afr_osc_per_min`: 1.20 → 0.90 (-0.30)
- `ffb_wbo2_div_per_min`: 2.81 → 2.05 (-0.76)
- `maf_corr_mean_pct`: -1.08% → **+1.83%** (sign flip; 20.12 didn't
  touch MAF directly — probably long log0007 cell exposure pulled the
  pooled mean lean)
- `maf_corr_mean_abs_pct`: 1.43% → 2.39% (trim health degraded)

---

## 20.13 watch — gate scoring after 5-22 drive (CLOSED 2026-05-22)

20.13 flashed; verified on one ~166-min log `logs/5-22 20.13/log0001.csv`.
Scoring against the pre-drive gates:

| hypothesis | gate | actual | verdict |
|---|---|---|---|
| OL richening eliminates the 2600-3300 × 1.0-2.0 FBKC depth cluster | depth shallower than -4.5°; per-cell FBKC<0 at 2600×1.17 drops 81 → <20 | depth -7.0° → **-2.8°** ✓; per-cell 2600×1.17 81 → **129** ✗ (but all shallow, max -1.4°) | **MIXED** — depth fixed, count rose |
| OL richening reduces FLKC ratchet at 3300-4000 × 2.0-3.0 | flkc events <0.05/min (was 0.17/min) | 0.166 → **0.000**/min; 55 → **0** events in band | **PASS (strong)** |
| Further AVCS work tightens the AVCS-led cluster | avcs_osc <1.0/min (was 1.13); cluster count at 2500-3000 × 0.20-0.30 drops | 1.127 → **1.114** (flat); zone osc 109 → **123** | **FAIL** |
| OL richening doesn't blow back into wbo2 lag | divergence ≤2.5/min; no lean spikes >+0.5 AFR | 2.05 → **2.00** | **PASS** |

**Headline:** the dangerous part of the ghost zone is gone — deepest
FBKC in the whole 2600-3300 × 1.0-2.0 band went -7.0° → -2.8°, the
3300-4000 × 2.0-3.0 FLKC ratchet went from 55 events to **zero**, and
**IAM held 1.000 the entire drive with FLKC never ratcheting negative**.
No learned-knock damage anywhere.

**But the zone is de-fanged, not eliminated.** Shallow FBKC trims got
more frequent and more widespread: cluster-band fbkc<0 samples 468
(20.12 log0007, deepest -7.0°) → 774 (20.13, deepest -2.8°); the
3000-RPM row (3000 × 1.0-1.51) and the upper 3300 row (3300 × 1.36-1.95)
now carry shallow knock that 20.12 log0007 didn't show. Duration-
normalized, shallow-knock rate rose ~33%. The cells are still sitting
right at the knock threshold — the ECU now catches it early with many
small -1.0 to -2.8° trims instead of occasional -7.0° slams. **This is
acceptable as-is** (no deep knock, no IAM damage), but the zone is not
"resolved" — it's been moved from dangerous to benign.

**Attribution confound stands (per the pre-drive note):** OL richen and
the IAT retard both pull these cells the same direction; the scorecard
can't separate them. The knock pass is "OL richen AND/OR IAT retard
worked."

**Why the AVCS gate failed:** the 20.13 AVCS edit lifted the 0.30/0.50
columns, but the residency-weighted oscillation lives in the **0.20 load
column at 2800-3000 RPM** — which the edit barely touched (only the
sub-1% (0.20, 1000) cell was zeroed). Per-cell osc on 5-22: 3000×0.20 =
48 (was 46), 2800×0.20 = 28 (was 25), 2500×0.20 = 19 (unchanged). 123 of
185 osc events still in the 2500-3000 × 0.20-0.30 zone. **Next AVCS
lever: the 0.20 column at 2800-3000 RPM, not the 0.30+ columns already
worked.**

**Boost/secondary movement (20.12 → 20.13):** `mean_target_attainment`
0.829 → 0.955 (37 pulls, 0 wgdc-pegged, healthy); `rpm_swing_per_min`
1.069 → 0.921; `maf_corr_mean_abs_pct` 2.393 → 1.121 (trim health up —
20.13 didn't touch MAF, drive-context shift). Minor regressions:
`afr_osc_per_min` 0.904 → 1.011 and `stutter_signature_per_min` 1.366 →
1.451 (small; possibly OL richen adding AFR ripple — watch, don't act).

---

## Superseded — 20.13 pre-drive gates (opened 2026-05-17, scored above)

**Methodology notes for the 20.13 review:**
- Re-run `python3 scripts/analysis/scorecard.py --recompute-durations` after ingesting 20.13 logs (the `--recompute-durations` flag is needed when new rom_rev_map entries land).
- For the OL richening verdict, compare per-cell FBKC<0 sample counts at the cells listed in the 20.12 cluster (above) — these are the cells the richen was sized to address.
- Per `feedback_verify_rom_changes_against_user_claims`: full 5-21 cell-by-cell diff = **439 bytes** (after the axis revert below). OL block matches the announcement (3 tables, 117 cells each, all-three rule holds, richer at the knock cluster). AVCS = 20-cell paired plateau extension. **Three items were NOT in the original announcement** (details in [tune-state.md](tune-state.md) "20.12 → 20.13"):
  1. **Timing Comp A (IAT)** `0xD3288` — 11-cell hot-IAT retard (−0.35 to −1.05° at 10-110°C). KEPT — a second lever on the same high-load knock cluster as the OL richen.
  2. **AVCS Cruise RPM axis** idx1 1100→1300 — **ACCIDENTAL, reverted locally 2026-05-21** (both axes back at 1100). Was a stray byte that would have de-paired the AVCS RPM axes.
  3. **AVCS Cruise-only cell** (0.20, 1000) 0.50→0.00 — KEPT, sub-1% residency, shape-only.
- **ATTRIBUTION CONFOUND for the knock verdict:** the IAT retard (#1 above) and the OL richen both pull the *same* high-load knock cells in the *same* direction. If 20.13 knock improves, the scorecard cannot separate which lever did it. Note this when scoring the OL-richening gates — a pass is "OL richen AND/OR IAT retard worked," not OL richen alone.
- MAF rescale is NOT in 20.13. Slated for 20.14. Don't propose MAF changes until that work lands.

**If any gate fails on next log:**
- min_fbkc_depth stays at -7.0 → OL richening was insufficient at the dominant cells. Re-shape the OL targets at 2600-3300 × 1.0-2.0 by 0.3-0.5 AFR more, OR layer a BT retard on the L=1.0-2.0 columns that 20.12 missed.
- flkc events stay elevated at 3300-4000 × 2.0-3.0 → boost overshoot is reaching cells the OL doesn't cover (CL-rich region) — consider another Max WG pull in the 3000-4000 RPM band.
- avcs_osc per min doesn't move → the 20.13 AVCS edit didn't reach the dominant osc cells. Re-bin AVCS osc events by exact RPM/load and compare against the edited cell coords.
- ffb_wbo2_div regresses → check at-cell wbo2-FFB at the richened cells; OL leanout might be inverted (too rich → ECU's MAF correction loop fights it).

---

## 20.14 watch — gate scoring after 5-23 drives (CLOSED 2026-05-23)

20.14 was flashed and driven on 2026-05-23 (3 logs: 24-min warm,
8.9-min cold, 253-min way-home — ~286 min total).

| hypothesis | gate | actual | verdict |
|---|---|---|---|
| Pedal hump restores low-RPM throttle | low-RPM transit time / stutter signature | stutter_events/min 6.02 → 3.95 (−34%) | **PASS** |
| Pedal hump fixes felt sluggishness | subjective Dean report | "sluggishness fix achieved" | **PASS** |
| Pedal hump doesn't re-create cruise hunt | AVCS std at highway 60-95 mph cruise | 0.71° (rock solid) | **PASS** |
| MAF rescale (deferred from 20.13) | 8-50 g/s correction in tolerance | −0.1 to −1.4%, median ≈ −0.5% | **PASS** (no change needed) |

**New issue discovered (escalated to 20.15 lever):**
- Lean-on-accel transients in OL — 279 events / 253 min, median +7.22 AFR lean, identified as tip-in enrichment shortfall (see new section "Active — lever in flight" below).

**Existing issues still open (carry over):**
- Cold 25-mph AVCS hunting — confirmed in log0002. Mechanism is oil-hydraulics-limited cam tracking during warmup (cam pct_zero = 86% first 100s, then bimodal 0°↔20° toggle as oil warms). No calibration lever in this ROM gates AVCS by ECT directly. **Accept as cold-start character.**
- Transition-cusp knock 2600-3700 × 1.00-1.17 — survives shift-knock filter (447 of 699 raw FBKC<0 samples are real load knock; peak −8.05° at 3000/1.17). May partially resolve with the 20.15 tip-in fix if heat-dump from transient lean is contributing. If not, revisit base timing or OL targets in 20.16+.

---

## Staged for verification (opened during pedal-tuning, 2026-04-27/28)

### Low-RPM "sluggish off the line" — pedal hump (CLOSED 2026-05-23 — see 20.14 watch above)

- **Symptom (Dean):** sluggish off the line; low RPM "not super smooth /
  a bit stuttery" though "felt pretty good overall."
- **Root cause (5-22 analysis):** 20.13's pedal map gives <half the
  low-RPM throttle stock does at light pedal (16.5% APP @ 800 RPM:
  commanded throttle 8.6% vs stock 18.9%). The cruise-hunting fix that
  lowered the 16.5% column also inverted stock's low-RPM tip-in hump.
- **Lever staged:** 8-cell pedal-hump restore (16.5% + 25% columns, rows
  800-2000), partial toward stock, monotonicity-capped. Full cell list
  in [tune-state.md](tune-state.md) "20.13 → 20.14". Recovers ~70-80% of
  stock low-RPM throttle without touching the 2700-3300 hunt rows.
- **The low-RPM stutter is TRANSIENT, not steady-state.** Held steady
  (foot+RPM+load), low-RPM oscillation is ≤1% on every signal (AVCS
  range≥8 = 0.9%, timing std>2 = 1.0%). The roughness is during load/
  throttle transitions through the lugging zone — partly inherent to a
  built turbo engine down low. So the lever is *less time in the zone*,
  which the pedal hump does directly (gets through it faster).
- **No pedal-chasing.** In low-speed take-offs, APP-vs-RPM correlation
  median −0.50 (foot eases as revs climb) while commanded throttle holds/
  rises — the torque-based DBW scales throttle up with RPM correctly. No
  mid-pull throttle deficit. Take-off pedal range: ~11% → ~24% peak.
- **AVCS NOT needed broadly** (see 20.14 deferrals in tune-state). Only
  confirmed steady hunt is the 0.20-load column at 2800-3000 (the 25-mph
  cruise stutter, gate-3 miss) — ~4% of low-RPM time; optional micro-fix
  later, may be masked by faster transit from the pedal hump.
- **Cruise residency (5-22):** city (20-55 mph) lives at 10% APP /
  2400-3200 RPM; highway (65-90 mph) lives at 16.5% APP / 2800-3600 —
  i.e. highway cruise sits ON the hunt band. Verdict: don't bump throttle
  in cruise (re-raises hunt gain where you spend cruise time); the
  10→16.5 cliff that caused the hunt is already smoothed (18.8 → ~12-13
  RQTQ/% pedal, matching the 16.5→25 slope) so no remaining cliff to
  smooth either. Cruise zone is in good shape — leave it.

### Cruise pedal hunting at 12–22% APP / 2700–3300 RPM

- **2027-01-01 (item 680):** the cliff described below is gone in 20.19e. The plate moves 0.6 to 0.9 points per 1 % pedal from 0 to 25 % pedal
  (stock up to 1.7). Whether the hunting is gone from the logs was not counted.

- **Symptom:** `4-24/log0004.csv` (50.9k samples) shows constant pedal
  correction in cruise zone. Heatmap of APP-direction-reversal events
  from 13 logs (656k samples, 12,202 events): worst cell APP 15–18% /
  RPM 3000–3300 = 392 over-response events (driver pulled back); paired
  under-response peak at APP 9–12% / RPM 3000–3300 = 389 events. Net
  heatmap shows hunting around ~14% APP — pushes to 17%, overshoots,
  pulls to 12%, under-shoots, pushes back. Classic too-steep-slope-in-
  cruise-zone signature.
- **Where:** Sport pedal map (0xF99E0) col 3 (16.5% APP) — RQTQ jumps
  from 42 (10% APP) to 165 (16.5% APP) at 3200 RPM = slope 18.8 RQTQ
  per 1% pedal. With 0.39% APP LSB pedal jitter, that's 7.2 RQTQ per
  LSB → through ratio→TPS that's enough to move throttle by detectable
  amounts.
- **Tried:** v9 design + Dean's tweaks, flashed/staged but not yet
  driven & logged. Uniform multipliers across all driving rows: 10%
  APP × 1.30 (raise — under-response), 16.5% APP × 0.85 (lower —
  over-response), 25% APP × 0.92 (mild lower). Cliff slope cut to
  ~13 RQTQ/% at 3200 RPM. Cols 5+ (31% APP onward) preserved from 20.8.
  WOT trigger pushed to 80% APP at RPM ≥ 2000 by Dean's x-axis edit
  (was 86.7% APP); 100% APP only at RPM < 2000.
- **Not the Cruise / Non-Cruise switch (2026-12-29, item 219):** it does flip in this window (exit at 10.9 % APP at 3000 rpm), but
  both throttle tables are identical in 20.19c and 20.19e.
- **Confound:** under-response cluster at 9–12% APP / 2700–3300 RPM is
  **turbo-spool-limited, not pedal-map-limited** — see
  [turbo-character.md](turbo-character.md). v9 may shrink the
  over-response cluster (cliff fix should reduce overshoot) but the
  under-response cluster will likely persist, and that's expected.
- **Next:** Drive v9, log it, re-run pedal-correction event detection
  (per [methodology/pedal-correction.md](methodology/pedal-correction.md)).
  Expected: over-response cluster at 15–18% APP / 3000–3300 shrinks
  below ~150 events. If it shrinks to that, close as resolved. If still
  hunts, raise multiplier asymmetry (e.g., 1.35/0.82 instead of 1.30/
  0.85) — limit is monotonicity at 800 RPM row.

### Marginal 2000 RPM × 80% APP cell (ratio at 1.001)

- **Symptom:** v9 + Dean's edits put RQTQ 250.3 at 2000 RPM × 80% APP,
  vs Base[2000]=250 → ratio = 1.001. Just barely past the WOT trigger
  (ratio ≥ 1.0). DBW PID could oscillate around that boundary if pedal/
  RPM noise pushes ratio just below/above 1.0.
- **Watch in next log:** look for hunting specifically at 80% APP /
  2000 RPM. Likely won't be an issue in practice (you'd usually be
  transiting through, not parked at it) but worth flagging.
- **If it shows:** Either raise the cell to ~260 (decisively WOT) or
  lower to ~245 (decisively non-WOT). Pick a side of the ratio=1.0
  cliff.

### Low-RPM under-response is fundamentally turbo-lag bound

- **Symptom:** Response-lag analysis on 13 logs (656k samples) — see
  [turbo-character.md](turbo-character.md) for the table.
- **Where:** 20G doesn't spool until ~3000 RPM; boost attainment ratio
  averages 0.38 across this band. Even WOT, the engine isn't making
  boost yet. **No pedal map can fix this.**
- **Lever (NOT in pedal map):** Target Boost (0xC1340), Initial WG Duty
  (0xC1150), Max WG Duty (0xC0F58), AVCS at cruise/light-load.
- **Status (2026-05-08):** Dean reports drive on 20.11 felt good in
  this regime ("really good today"). Provisionally close, but verify
  on next drive before retiring — 5-8 log had no sustained WOT pulls
  and didn't hit the response-lag conditions head-on. One more log
  with deliberate low-RPM tip-ins, then close if subjective and
  measured response both look fine.
- **If next log confirms:** Close as accepted. Boost-control table
  review (Round 2) deferred — only revisit if a regression appears.

---

## 20.15 watch — post-reflash AVCS LOCKOUT contaminated 5-25 drive (data invalid)

20.15 was flashed and driven 2026-05-25. The drive captured a **post-reflash AVCS lockout** (see `[[avcs-post-reflash-lockout-known-quirk]]` memory) — known intermittent quirk where AVCS doesn't engage on the first start after a flash. A restart clears it.

**AVCS lockout symptom on this log:**
- Whole-log AVCS p95 = 7°, max = 11° (vs ~22° / ~31° on a working drive)
- Median AVCS in the 2000-3500 RPM band: 5-6° (vs ~19° normal)
- WOT pull at 4304 RPM topped out at 8° (should be 22-25°)
- 99.9% of samples ≤ 10° advance

**What's contaminated** (all metric categories that depend on cam being where it should be):
- Lean-event magnitudes (G2)
- Knock-rate and depth (G4 — "zero knock" is meaningless under retarded cam)
- Cruise AFC drift (G5 — the -3.4% low-load richening goes away with working AVCS)
- Stutter / RPM swing / target attainment

**What survives:**
- **G3 BE-coverage shift** (events with BE ≥ 5 psi: 85.7% vs target >40%) — this is a ROM-byte-pure check. The BE axis compression is in the bin, operating exactly as designed. The lever landed structurally.

**No 20.15 conclusions and no 20.16 levers are being staged from this log.** Required: Dean restarts to clear AVCS, then a normal 30-60 min drive. Re-score G1-G5 from there.

The pre-drive contingency (drop **Min Tip-in IPW Activation 0xCC4A4** from 1.0 → 0.7 ms on the old display, 0.250 → 0.175 ms since 2027-01-01) is still in the queue *if* G1/G2 miss on a clean drive. Not staged yet.

---

## CLOSED — tip-in enrichment fix VERIFIED in 20.15 (5-26 + 5-28, ~18% reduction)

**Result (2026-06-02):** the 5 staged edits work. On the 5-28 log (n=1816 tip-ins) the fix delivers **~18% overall lean-spike reduction vs 20.14 L3**, strongest in 1500-2000 RPM (−37%). The 5-26 single-log 40-50% was small-sample optimism; the uniform same-code rerun lands at 18%. No meaningful gain <1500 RPM (gate may still sit above the tiniest deltas there — left as a minor open item). Combined n=1953. The contingency lever (drop IPW gate 1.0 → 0.7 ms) was NOT needed and is dropped from the queue. Original analysis kept below for the verification trail.

### Lean-on-accel transients in OL — tip-in enrichment fix flying in 20.15

- **Symptom:** wbo2 climbs to 16-20 AFR for 200-400ms during pedal-opening transitions in OL, while ECU is commanding FFB ~10-13. Lean recovers in 1-2s as AFC PI catches up.
- **Sample drill:** sample 105349 in `logs/5-23 20.14/log0003.csv` — 70 mph 5th-gear stab after lift. Throttle climbed 9.4 → 20% over 0.32s (~1.5%/sample). MAF jumped 10.2 → 30.8 g/s (+65 g/s/s). IPW climbed 2.3 → 3.3 ms — *not enough to keep up with MAF rate*. wbo2 peaked at 16.7. Full trace in `scripts/analysis/quick_5_23_105385_drill.py`.
- **Drive-wide sweep:** 279 lean events in 253-min way-home log (1.1/min in OL). Median throttle change at event onset: 1.96%/sample (right at the 2.0% activation threshold). Median lean peak: +7.22 AFR. Median BoostErr: 3.62 psi.
- **Root cause (NEW insight 5-23):** tip-in is effectively dormant for DBW-smoothed pedal ramps in 20.14 due to two coupled issues:
  1. **Throttle activation gate at 2.0%** (stock/garn 0.85%) — most smooth ramps don't pass
  2. **BoostErr comp calibrated for stock's structurally-elevated target boost.** Stock target sits 5-12 psi above achievable at light-throttle cells, so BE during transients lives above the comp axis top (9.9 psi → comp=0%). The 20.x base brought target close to achievable, moving BE into the 2-6 psi range (comp = −50 to −80%, suppression zone).
- **Lever staged for 20.15 (5 edits, see `tune-state.md`):**
  - Min Throttle Activation 2.00 → 0.85% (`0xCC4A0`)
  - Min IPW Activation 1.32 → 1.0 ms (`0xCC4A4`)
  - Applied Counter A & B both: 3 → 5 (`0xCD165` / `0xCD175`)
  - BoostErr axis: compress 0-9.9 psi → 0-6.7253 psi (`0xCD128`) — preserves S-curve shape, no data byte changes
  - **NO** changes to RPM comp, base tip-in A/B, or target boost map (deliberately — single-variable test discipline)
- **Coverage prediction:** ~30-45% of the 279 lean events should fire tip-in after the change.

### Pre-drive gates for scoring 20.15

| gate | metric | source | current | target |
|---|---|---|---|---|
| **G1: tip-in shortfall events** | OL-opening lean events ≥2 AFR for ≥100ms, per minute | sweep tool (`scripts/analysis/tipin_lean_event_sweep.py`) | 1.10/min | **<0.8/min** (≥30% reduction) |
| G2: median lean peak | peak (wbo2 − FFB) within events | sweep | 7.22 | **<6.0** |
| G3: BE-coverage shift | % lean events with BE ≥ 5 psi vs < 5 psi | sweep + classifier | 26% above 5 | **>40% above 5** (means tip-in caught the easy-to-fire half) |
| G4: knock at transition cusp | shift-filtered FBKC<0 events at 2600-3700 × 1.0-1.17 | `knock_shift_filter.py` | 304 samples | **<200** (only counts if 20.15's tip-in fixes the upstream heat issue) |
| G5: cruise regression check | CL steady cruise AFC mean | filter throttle_d ≈ 0, CL=8, RPM ≥ 1200 | +0.93% | **±1.5%** (no over-enrichment) |

**If any gate fails:**
- G1 or G2 fails by a lot → IPW activation gate is still too high for smooth ramps. Try dropping to 0.7 ms next rev. Or bump the base tip-in A/B values (currently in 20.x already 17-32% bigger than stock — could go further).
- G3 fails → the lean events are in the smooth-ramp regime that the IPW gate still blocks, regardless of BE comp. Either accept that those events are non-tip-in (might be tau / load filter), or bigger IPW gate cut.
- G4 doesn't move → transition-cusp knock isn't downstream of the tip-in lean. Go after it directly via base timing pull at 2600-3700 × 1.0-1.17 or richen OL targets there.
- G5 drifts negative >2% → tip-in is over-enriching in CL cruise. Tighten the BE comp axis cells 0-2 (raise the attenuation back toward original 20.14 values at the low-BE end).

### Ghost-knock zone: now 2200–3300 RPM × 1.0–2.0 g/rev (5-rev + 20.11 + 20.12 persistence; OL-richen lever flying in 20.13)

- **Persistence backstory:** Knock has appeared in **every** rom_rev
  (stock + 20.7 + 20.8 + 20.9 + 20.10) in cells (2200, 1.17), (2600,
  1.0), (3300, 1.36) — 5/5 revs each. Adjacent cells 4/5. On 20.11,
  4 of 4 zone-exposed logs fired in zone at ~217 FBKC<0/zone-min vs
  20.10's 85/zone-min. **On 20.12, the cluster expanded outward and
  deepened** — 5-17 log0007 hit FBKC -7.0° at 2600×1.17 (n=81), -7.0°
  at 2600×1.36, -6.65° at 2600×1.51 and 3300×1.51, plus 57 FLKC events
  in the adjacent 3300-4000 × 2.0-3.0 band. Reframing the zone as
  **2200-3300 × 1.0-2.0** per 20.12 evidence (the old "1.0-1.4"
  framing was too narrow).
- **What 20.12 tried and missed:** BT retard at 2800-4150 × 2.25-4.00
  + AVCS plateau extension at 0.20-0.30 + Max WG cut. The BT retard
  was applied at L=2.25-4.00 — one load band ABOVE where the cluster
  actually fired (L=1.0-2.0). Total knock events dropped (0.64 →
  0.26/min) but FBKC depth got worse (-4.2° → -7.0°) because the
  dominant cluster never got addressed.
- **20.13 lever landed & scored (5-22):** OL fueling richen + IAT
  retard + AVCS plateau extension. **Result: severe knock eliminated,
  zone de-fanged but not gone.** Deepest FBKC -7.0° → -2.8° across the
  whole band; 3300-4000 × 2.0-3.0 FLKC ratchet 55 events → 0; IAM held
  1.000. But shallow FBKC (-1.0 to -2.8°) is now more frequent and
  spread into the 3000-RPM row and upper 3300 row. Cells still sit at
  the knock threshold. Full scoring in the "20.13 watch (CLOSED)"
  section above. Knock improvement is OL-richen AND/OR IAT-retard
  (confounded — both pull the same cells).
- **Stock-vs-20.10 table compare in this zone (kept for reference):**

  | Table | Comparison |
  |---|---|
  | Base Timing Cruise | ±2° (similar) |
  | Base Timing Non-Cruise | 20.10 is **5–17° LESS** than stock at load=1.0 (already conservative) |
  | KCA Max Cruise | 20.10 = 0° at load=1.0 (was 3–4° on stock); recovery disabled |
  | AVCS Cruise/Non-Cruise | 20.10 is **+5 to +11° more advance** than stock (10–15° → 20–23.5°) — flagged in early sessions as likely contributor |
  | OL Fueling | NOW APPLIES — load extension into 1.5-2.0 + FLKC ratchet at 3300-4000 × 2.0-3.0 puts the cluster squarely into OL territory; that's why 20.13's lever is OL-side |

- **Open levers if 20.13 OL richen is insufficient:** (a) layer BT
  retard on L=1.0-2.0 columns at 2600-3300 (which 20.12's L=2.25-4.00
  retard missed), (b) revert some of 20.11's MAF rescale (the rescale
  improved trim health but coincides with the 20.11 ghost-zone
  intensification — Dean is doing MAF analysis separately for 20.14),
  (c) AVCS-toward-stock in 2200-3300 × 1.0-1.4 (-5 to -11°).
- **Workflow:** New log → `python3 scripts/analysis/log_review_ingest.py
  --log <path> --date <YYYY-MM-DD> --rom <rev>` → re-run scorecard
  with `--recompute-durations` → check per-cell FBKC<0 counts at the
  cluster cells listed above.

---

## Open (from 4-27 chat, 2026-04-28; updated through 20.12 evidence)

### Knock at high-RPM mid-load OL after 20.10 OL leanout — folded into ghost-zone lever for 20.13

- **Symptom history:** 4-27 logs showed 9–34% knock samples in
  3500–5500 RPM × 0.7–1.6 OL; 5-10/log0003 ratcheted FLKC=-1 across
  two WOT pulls at 4000-4400 × 1.5-3.2; 5-11/log0001's WOT pull hit
  FBKC -1.4 / FLKC -1.0 at 4039-4497 × 3.43-3.86; **5-17 log0007 shows
  57 FLKC events at 3300-4000 × 2.0-3.0 — the cluster is still active
  on 20.12.**
- **20.12 partially addressed it:** BT retard at 2800-4150 × 2.25-4.00
  + Max WG cut. Total knock event rate dropped (0.64 → 0.26/min); peak
  mrp dropped 13.56 → 9.87 psi. But FBKC depth got worse (-4.2° →
  -7.0°) and FLKC events stayed (57 on 5-17 vs 26 on 20.11).
- **Now coupled with the ghost zone.** The 5-17 cluster spans
  2600-4000 RPM × 1.0-3.0 load — the historical "ghost zone" and the
  "post-20.10 OL knock" are not separate clusters anymore. Both folded
  into the same 20.13 OL-richen lever (see ghost-zone entry above).
- **Status:** Open, lever flying in 20.13. If 20.13 doesn't move the
  3300-4000 × 2.0-3.0 FLKC ratchet specifically, the open levers are
  another Max WG pull in 3000-4000 RPM or a layered BT retard on
  L=2.0-3.0 (which 20.12 covered at L=2.25-4.0 only — the 2.0 column
  is just outside).

### Tip-in enrichment expires before AVCS finishes ramping (post-DFCO) — CLOSED on 5-8 evidence (2026-05-08)

- **Original symptom:** `4-27 20.10/log0003.csv` showed AVCS ramping
  0→23° over ~2.5s after DFCO; AFC accel enrichment expired partway
  through; knock fired while AVCS still mid-ramp (FBKC min -7.0,
  70 fbkc<0 samples in the post-DFCO window). AVCS ramp rate ~18°/s.
- **Lever (kept on file):** Extending AFC decay rate / magnitude tables
  would keep fuel-cooling active during the AVCS ramp window. Def XML
  analysis exists at `disassembly/analysis/accel_enrichment_analysis.txt`.
- **Re-screen on 5-8 20.11 (2026-05-08):** 33 post-DFCO tip-ins detected
  (DFCO via AFR=20.33, APP rise ≥5% within 1s of exit). Of those, 9 had
  cold AVCS at exit (≤2°) — the structural match to the original. **3 of
  9 hit the original prerequisite (AFC expired before AVCS reached 90% of
  peak); 0 of 9 produced any FBKC<0.** Cleanest match: t=2065.12, AVCS
  1→23° over 1.76s, AFC active 0.96s — no knock. Trend file
  `scripts/analysis/trends/postdfco_tipins_5_8.csv`.
- **One residual event:** t=420.84 had FBKC down to -2.8 in the post-DFCO
  window, but AVCS exit was 18° (already advanced) and knock fired at
  avcs=19° AFTER ramp completed — high-load spool tip-in pattern, not
  AVCS-ramp pattern. Severity also lower than original (-2.8 vs -7.0).
- **Cross-check on full-log knock distribution:** 196 of 276 FBKC<0
  samples in 5-8 fall within 3s of a DFCO exit, but 187/196 (95%) at
  AVCS >15° (settled). 0 samples at AVCS ≤5°. Post-DFCO knock in this
  log is ghost-zone knock, not AVCS-ramp knock.
- **Caveat:** n=9 cold-AVCS events from a single 30-min log. Reopen if
  a future log shows knock during a cold-AVCS post-DFCO ramp.

### AFR cmd-vs-actual delta — now MAF analysis is the work item for 20.14

- **History:** Steady-state OL operation in 4000-4500 × 0.7-1.3 showed
  engine ~+0.22 AFR richer than cmd on 4-27 (20.10); improved to +0.14
  in early 20.10 amendments but never zeroed. 20.11 MAF rescale moved
  trim health right direction (in_tol 50% → 82-89%) but didn't
  resolve. 5-11 showed engine -0.34 AFR LEANER than cmd at adjacent
  high-load OL cells (3750-4250 × 1.3-3.4) — sign flipped at different
  cells. 5-12 showed a new mid-V slope walk at V=1.91-2.45 (engine
  3-4% richer than cmd in that band).
- **5-17 / 20.12 read:** Pooled `maf_corr_mean_pct` flipped again:
  -1.08% on 20.11 → +1.83% on 20.12 (engine now ~2% leaner than cmd
  on average). Trim health degraded: `maf_corr_mean_abs_pct` 1.43% →
  2.39%. 20.12 didn't touch MAF — the shift is from drive context
  (long log0007 sat in cells where wbo2 ran lean of FFB).
- **Status (2026-05-17):** Dean is doing manual MAF analysis on the
  5-17 evidence — "a lot of info, going to take some time". Slated for
  20.14, NOT in 20.13. Until then, don't propose MAF table changes.
- **Coupling note:** AVCS edits in cruise zone don't materially shift
  MAF readings (median |ΔMAF| 1.7% across 20.9→20.10 cross-rev diff
  at fixed pedal). Safe to iterate MAF independent of cruise AVCS.

---

## Open (earlier sessions)

### Cruise-zone advance cliffs — analyze on the COMBINED map (BTC + KCA·IAM)

**Methodology change (Dean, 2026-05-08):** Stop scoring Base Timing
Cruise (BTC, 0xd4714) and Knock Correction Adv Max Cruise (KCA, 0xd5904)
as separate cliffs. The advance the engine actually sees in cruise is
**Sum = BTC + (KCA × IAM)**, with IAM=1.0 at no learned-knock damage.
Score cliffs on the Sum map.

**Sum at 0.94→1.20 boundary (20.11, IAM=1.0):**

| RPM | BTC@.94 | KCA@.94 | Sum@.94 | BTC@1.20 | KCA@1.20 | Sum@1.20 | ΔSum |
|----:|--------:|--------:|--------:|---------:|---------:|---------:|-----:|
| 1600 | 16.91 | 0.00 | 16.91 | 10.23 | 5.27 | 15.51 | **−1.41** |
| 1900 | 18.67 | 0.00 | 18.67 | 11.64 | 5.27 | 16.91 | **−1.76** |
| 2200 | 19.38 | 0.00 | 19.38 | 12.70 | 4.57 | 17.27 | **−2.11** |
| 2600 | 20.43 | 0.00 | 20.43 | 14.10 | 4.57 | 18.67 | **−1.76** |
| 3000 | 20.78 | 0.00 | 20.78 | 14.45 | 4.57 | 19.02 | **−1.76** |
| 3300 | 21.48 | 0.00 | 21.48 | 15.16 | 4.57 | 19.73 | **−1.76** |

The 0.94→1.20 boundary **does not stack** — BTC drops ~−6.5° but KCA
rises +4.6 to +5.3° (KCA Cruise has zeros across the 0.27/0.50/0.65/0.94
columns then jumps to ~5°). Net Sum cliff is only −1.4 to −2.1°. The
prior "stacking ~10° swing" framing in earlier notes was wrong — they
oppose, not stack.

**Largest Sum cliffs in the cruise zone are at 0.65→0.94** (KCA = 0 on
both sides, so it's pure BTC):

| RPM | Sum@.65 | Sum@.94 | ΔSum |
|----:|--------:|--------:|-----:|
|  800 | 19.38 | 11.64 | **−7.73** |
| 1200 | 21.84 | 16.21 | **−5.62** |
| 1600 | 22.54 | 16.91 | **−5.62** |
| 1900 | 23.95 | 18.67 | **−5.27** |
| 2200 | 24.65 | 19.38 | **−5.27** |
| 2600 | 25.70 | 20.43 | **−5.27** |
| 3000 | 26.05 | 20.78 | **−5.27** |
| 3300 | 26.41 | 21.48 | **−4.92** |

**Priority:** Cruise residency at 0.65 column is also limited (light
loads), so this cliff matters mainly when load briefly transits across
it during pedal modulation. Lower priority than the 5-8 ghost-zone
knock issue.

**Next when revisiting:** Soften the 0.65→0.94 column step in BTC by
shaving 1–2° from the 0.65-column rows in the 800–2200 RPM band, so
Sum delta moves into the −3 to −4° range. Don't touch the 0.94→1.20
boundary unless KCA is also re-shaped at the same time.

**Tooling todo:** Add Sum-map computation to `cross_rev_diff.py` /
new helper, so cliff scoring is always done on Sum, not on BTC and
KCA separately.

---

## Closed / resolved (kept for verification trail)

### Intake AVCS Cruise — oscillation in steady cruise

- **Resolved in 20.10** — cliff count 55 → 37, cruise-on-cliff cells
  dropped to 3.
- **Status:** Dean confirmed "nailed it" per cruise-smoothness session.

### AVCS pinned at 0° in non-cruise high-load (load 1.0–1.4 × RPM 3000–4500)

- **Original symptom:** `4-27 20.10/log0002.csv` showed AVCS at 0°
  during 6-second steady tip-in; knock at upper end.
- **Resolution (Dean, 2026-05-08):** Caused by ECU restart, not a
  table value. AVCS was sitting in the post-restart re-learn / warm-up
  state; not a calibration issue.
- **Status:** Closed. If pattern reappears in a log without a recent
  restart event, reopen.

---

## No longer true (checked 2026-12-30 against items up to 441, corrections item 442)

| This page says | What the ROM does | Item |
|---|---|---|
| 20.17: "per-gear 5th timing comp populated", "verify that it arms" | It cannot act: the result is multiplied by 0 (`0x0D2D48`). It would need -0.12 there; 1.0 would ADD 9 to 13 degrees (item 524). No 5th gear timing was ever taken out in 20.17 to 20.19e. | 417 |
| 20.15: Applied Counter A and tip-in table A as levers | Only the B tables and Compensation C are read. The other 20.15 edits work. | 121, 417 |
| "No calibration lever gates AVCS by coolant" | There is one: the cams stay parked under 60 C (record `0x0AF6D8`; no definition). | 127 |
| "Extending AFC decay keeps fuel cooling active" | AFC is the oxygen sensor correction, not acceleration fuel. | 111 |
| Ghost zone: knock clean when FLKC is back at 0 | A cell at -3.8 clears the whole learned table. See knock.md. | 243 |
| Combined timing = base + knock advance x IAM | Right, but the Cruise and Non-Cruise knock tables sit on different rpm axes, so the blend moves timing by up to 0.79 degrees. | 128 |
