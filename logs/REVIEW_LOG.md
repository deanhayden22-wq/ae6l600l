# Log Review Log

Append-only running history. Newest entries on top.
SOP: `scripts/analysis/log_review_checklist.md`.
Trends: `scripts/analysis/trends/`.

Per-entry template:

```
## YYYY-MM-DD — log: <relative path> — rom: <rom_rev>

**Knock:** <event count>, top cells: <(rpm,load): n>, ghost zones: <list>
**WOT:** <pull count>, knock-during: <n>, fueling notes: <...>
**MAF corr:** filtered samples: <n>, drift cells: <list with delta>
**Cliffs:** <count by table, top 3 by residency × delta>
**Stutter:** <count by signal type, top 3 events>
**VE:** <cells changed >3% vs last log, with rom_rev attribution>

**Prior-flagged areas re-checked:**
- <issue>: <status — resolved / improved / unchanged / regressed>

**New issues:**
- <description, RPM/load zone, evidence>

**Staged for next session:**
- <action items>
```

---

<!-- Entries below this line, newest first -->

## 2027-01-02 (date assumed) — log: logs/1-2 20.19g/1-2 20.19g.csv — rom: 20.19g (first 19g log)

49,266 rows / 41 min, 2 source logs (log0001 26.9 min, mostly parked; log0002 14.2 min), 21 min and 12.4 miles moving. IAT 27-72 F, ECT max 189.
AVCS p95 20, no lockout. IAM 1.0. **Date assumed:** the logger's clock reads 2009; the file on the car was finished 2027-01-02 00:05 and the logs were read that morning.
**This log runs at 20 rows a second, not 25.** Use 0.05 s a row. Cause not tested.

**Rev confirmed from contents (observed):** requested torque matches the final file (sha256 `2434179d4b430fdb`) within 1.5 in 120 of 120 rows
where the mid-range pedal edit changed the map; 20.19f and the file before that edit miss by 8.2. FFB after a cut reads 13.61 (12.67 on 19f), the 7 % setting.
The learned-knock-table-wiped code (`KnkMode` 10) is set at the first start and AFL starts at 0.

**Knock:** 2 FBKC steps of -1.4, FLKC 0 throughout.

| s | rpm x ECU load | boost | cylinder | what |
|---|---|---|---|---|
| 3106.3 | 3989 x 3.13 | 15.4 psi | 4 | 1.0 s after the shift into 4th, load rising (`classify_knock_events`: shift). Boost then held 16.1-17.8 psi for 1.2 s with no further step |
| 3132.1 | 2120 x 1.14 | -1.2 psi | 2 | pull-away at 22 % pedal, in the cells where 19g put the cam back to 19c. 0.1 min in the zone: too little to judge |

3000-3800 rpm in boost: no step, in 2.5 s.

**Boost:** 6.9 s over 8 psi, 1.25 s over 17. Peak 17.8 psi, target 18.3; over 16.8 psi at 44-49 % throttle (35-39 % pedal), 4040-4505 rpm. Duty was 56 % there (cap 80) and the throttle half open,
so the turbo probably has room above the target (inferred, no full-pedal pull). IDC max 84.4 % at 4445 rpm / 16.1 psi / 39 F.
**WOT:** none. Most throttle 57.6 %, most pedal 59.2 %.
**Fuel in boost:** wideband against FFB, 6 rows of delay: -3.6 % at 3.3-3.5 V (37 rows), -2.3 % at 3.5-3.7 V, +0.9 % over 10 psi (87 rows). Thin.
**Fuel after a cut, 15 -> 7 %:** 14 warm returns with the pedal down: median 14.5 on the wideband after 1 s, leanest 15.1; none over 15.5 (19f: median 13.55, 34 returns). Keep 7 %.
**Tip-in timing pull, halved:** 5 hard presses, median fall 11.5 degrees (19f: 18, 22 presses), no knock within 1 s.
**Fans:** not tested. ECT never reached the first stage-on point of 197.6 F.

**Parked button check:** the log order is main, RESUME (24), SET (18), CANCEL (17), main, brake, clutch, 2.5 to 3 s each, from 85.9 to 119.8 s, then CANCEL held 5.25 s at 929 s.
That is Dean's own list step for step, which is where the button names come from (Dean was not sure of the order; the match and the long CANCEL hold back it up). The codes were read from `0xFFFF4485` and the pins from `0xFFFF447D`. CANCEL is 17 = `[5FD6]`. Code 20 never appeared.
**Free RAM, first look:** `0xFFFFB741` and `0xFFFF3D21` read 0 in every row, also after the 12-minute stop (the knock counters restarted, so the ECU did). Nothing wrote them. A cell that is always 0 does not show that memory survives key-off.

**Prior-flagged areas re-checked:**
- Pull-away knock, 1600-2400 x 1.0-1.3: 1 incident in 0.1 min, not enough yet.
- Highway cruise knock and open-loop entry: no row above 76 mph and none in the 5th-gear zone, not driven.
- Full-pedal pull (item 545): still to be driven.

**Staged for next session:**
- One pull held at 50-60 % throttle from 3500 to 4600 rpm, then the same wide open.
- A warm idle long enough for the fans: on near 198 F, off near 190 F.
- A start some hours later with the same logger file, then the normal file back on the card.

## 2026-12-31 — log: logs/12-31 20.19f/12-31 20.19f.csv — rom: 20.19f (first 19f log)

139,223 rows / 92.8 min, 4 source logs (log0001 2.4 min cold idle, log0002 53.2 min, log0003 5.5 min, log0004 31.7 min).
Date confirmed by Dean. IAT 25-72 F, ECT max 187. AVCS p95 20, no lockout. IAM 1.0. Dean: "nothing jumped out"; the data agrees.

**Rev confirmed from contents (observed):** logged MAF / curve at 2.81-2.86 V = 0.968 on 19e, 0.999 on 19f (336 rows); at
2.70-2.76 V = 1.022 / 1.000 (1,308 rows). Commanded-AFR replay within 0.25: 48.2% with 19e, 96.5% with 19f. AFL starts at 0.

**Knock:** one real event (observed). log0002 t 11113.24, sample 53790: 3316 rpm x ECU load 1.36, 84 mph 5th, pedal 22%,
1.3 psi, steady, not a shift. FLKC 0 -> -1.0, in-cell learning (cell 16), back to 0 by t 11116.16. FBKC 0 on every row.
- Same spot on 19e: 12-9 log0001 t 1141.56, 3265 rpm x 1.39, 83 mph, 1.3 psi, -1.0. Not caused by the 19f OL edit
  (inferred: that changed the 1.00 and 1.17 load columns, not 1.36).
- Why FBKC stayed 0 (corrected 2026-12-31; the first version called this open and listed retracted addresses, item 108): FBKC
  can step only while its enable byte `0xFFFF8234` is 1, and that byte is set by 23 conditions such as load moving fast
  (`fn_0448F4_trace.txt`). In steady driving inside the FLKC window it can be 0, and FLKC then takes the step alone. Fits this
  event (steady), but **inferred**: `0xFFFF8234` was not logged. Logs 20.17a on separate the two only partly: load moved
  > 0.1 in the prior 8 rows on 3 of 10 FLKC-only steps and 44 of 81 FBKC steps.

**FLKC history, all logs (observed; 61 logs read: 60 mapped + 12-9 20.19e; `3-31 black` unusable).** Single -1.0 in-cell steps from 0:
25 found. Load below is logged load.

| Spot | Steps | Revs | Now |
|---|---|---|---|
| Light boost: 3135-3380 rpm x 1.2-1.6, 7 of 8 at 79-85 mph, 0-4 psi | 8 | 20.17a (2), 20.18, 20.19, 20.19c, 20.19e (2), 20.19f | still happening |
| High boost: 3390-3620 rpm x about 3, 86-91 mph, 17-19 psi | 8 | 20.12 (3), 20.14, 20.15 (2), 20.19 (2) | none since 7-19, but under 2 min at load 1.6+ / 2800-3600 rpm on 19c/e/f: not proven fixed |
| Scattered | 9 | 20.8 to 20.19c | no clear pattern |

- Light-boost spot, pedal-on minutes at 2800-3600 x 1.2-1.6: 0 steps in about 34 min before 20.17a, 8 in about 65 min since.
  Small counts; cause not found. The FLKC rpm/load window is the same from 20.8 to 20.19f, so it does not explain the start.
- Less timing did not stop it: 20.19 took out about 0.7 deg there (base + knock advance at 3300 x 1.4: 20.6 -> 19.8; stock 25.4).
  3 steps in 39 min before, 5 in 26 min after. Happened with IAT from 34 to 90 F, so heat is not required.
- **Not settled:** real knock or noise. **Why:** logs show only that the flag tripped; the ECU also switches knock gain per
  cylinder (item 156). **Missing:** `0xFFFF8138` (signal), `0xFFFF8154` (threshold), `0xFFFF81AC` (cylinder slot), `0xFFFF81D0`-`81D3` (gain step),
  `0xFFFF81B6`-`81B9` (gain range offset), `0xFFFF81BA` (flag), plus `0xFFFF8234`; all in `logs/logcfg.txt`, on a normal 80-85 mph drive; about one event per 5-8 min in that spot. **Reads as:** a trip at a gain switch =
  likely false; a jump at steady gain, same cylinder = real knock or mechanical noise. No timing change until then.
- **Added 2027-01-01 (corrections item 609):** the -1.0 has one cause in the program, a knock flag for one firing. The flag also came up
  on 11 rows in 118 min of logs with the injectors off (none in 22 min on 19e/f), so it is not proof of knock. The per-cylinder counters
  `0xFFFF81AD`-`81B0` are now in `logs/logcfg.txt` too.

**WOT:** none. Peak 8.0 psi vs target 16.8 at 43% pedal (log0004 t 26517.5-26521.8, 3316-4409 rpm), wb 11.56 vs cmd 11.73.
No overshoot; wgdc within 1.5% of its map on 99.4% of rows. IDC max 48.7%.
**OL entry (the 19f OL edit) — works (observed):** 2800-3200 rpm x load 0.9-1.0 is 3% OL (19e 12-9: 80%); above 70 mph 22%
(48%). CL/OL flips 8.7 per pedal-on minute at 2800-4500 rpm (14.8). No knock steps in 5.0 min at 2800-4200 x 0.95-1.2;
about 2 expected at the 12-9 rate, so encouraging, not proven.
**MAF + load comp — did what the tables say (observed).** Base fuel error with trims removed, steady, + = lean. "Predicted"
= 19e rows (IAT < 50 F) with the 19f tables applied. IAT about 41 F (19e) vs 34 F (19f).

| MAF V | 19e seen | 19f predicted | 19f seen | 19f rows |
|---|---|---|---|---|
| 2.27-2.42 | -1.6% | -0.7% | -0.5% | 8,454 |
| 2.42-2.58 | -3.5% | -2.2% | -1.6% | 10,263 |
| 2.58-2.68 | -5.0% | -4.6% | -3.4% | 4,259 |
| 2.68-2.78 | -2.5% | -3.0% | -3.0% | 2,212 |
| 2.78-2.87 | -8.5% | -5.6% | -5.9% | 535 (5 passes) |
| 2.87-2.95 | -4.2% | -2.9% | -2.5% | 203 (1 pass) |

- The "halve the 2.83 V error" check FAILED: about a third removed. The cut averages 2.6% over the band, the error was 8.5%.
- 2.73 V: no gain. The +2.3% MAF raise cancels the about -1.8% load comp cut at 3000-3400 rpm.
**Steady OL, wb - commanded, 2800-3600 rpm:** -0.32 AFR at load 1.0-1.1 (n 3,034), -0.53 at 1.2-1.35 (n 682); 19e below
50 F: -0.35 / -0.76. Still rich of command.
**Lean patch, 3550-4300 rpm light throttle:** still there, thin. 7 passes, base fuel 4-7% short on 5; closed loop covered it
(those passes average 14.5-14.8, highest 15.77). 12 short peaks >= 15.7 pedal held, none at 3400-4300 (2.6 min there).
**Stutter:** 484 events, 5.2/min (19e: 5.1-9.4/min, different drives).
**Cliffs / VE:** not run.

**Verdict: KEEP 20.19f.** The go-back test in PR 65 (knock correction at load 0.95-1.2 worse than on 19e) is not met. No
new edit yet: the cells that look wrong rest on 5 to 7 passes.

| First-drive watch item | Answer |
|---|---|
| Knock at load 0.95-1.2 | No sign of harm, not proven: 0 steps in 5.0 min, 14 in 33.8 min on 12-9; 0 would happen about 1 time in 8 by luck |
| Light-throttle load comp, 4000-4300 rpm | **Not settled:** about 100 pedal-on rows (4 s) at 4000-4500 rpm x load 0.7-0.9. Needs 30 s or more held there |
| MAF 2.25-2.68 V | Better |
| MAF 2.73 V / 2.83 V | No gain / about a third better, goal was half |
| MAF 2.95-3.26 V | **Not settled:** changed in 19f, no scored rows |

A second session recomputed the figures from the raw files. Differences: steady OL is 0.2-0.3 AFR rich at load 1.0-1.1 and
0.4-0.5 at 1.2-1.35 depending on the lag used (0.51 on log0002, 0.05 on log0004 at the higher load); lean peaks of 15.7+
are 23 or more depending on the filter, worst 17.04 (t 10786.76, 1925 rpm), mostly after a fuel cut or shift blip. Leave
out the first 22 s of log0003: wideband above 23, probably not warm.

**Prior-flagged areas re-checked:**
- Highway open loop above 70 mph: improved (above).
- Light-throttle lean patch: still lean, thin data.
- Cold rich bias in OL: still present.
- Held WOT / 18 psi target / top-end WGDC / MAF above about 3.1 V: still not driven.

**New issues:**
- Repeat single -1.0 FLKC at about 3265-3316 rpm x 1.36-1.39, 82-84 mph, on 19e and 19f. Not new: see FLKC history above.

**Staged for next session:**
- Candidates, not decided: another cut near 2.83 V (thin evidence); drop the 2.73 V raise at 3000-3600 rpm.
- Held pull 3000 -> 6400 in 3rd/4th; steady light throttle at 3600-4200 rpm.
- Add the knock channels listed under FLKC history to the next highway log.

## 2026-12-06 .. 2026-12-09 — logs: logs/12-9 20.19e/12-9 20.19e day1.csv … day4.csv — rom: 20.19e

> **Added to main 2027-01-01.** Written 2026-12-09, before 20.19f; text unchanged. Read it with these:
> - The same 11 logs are in `logs/rom_rev_map.csv` and `trends/` as one combined log, `12-9 20.19e.csv`. The four day files are not
>   listed there, because that would count the same driving twice. The auto-rollups below were made from the day files.
> - Loads are the log's `load` column. The ECU's load is about 5 % higher at 3300-4000 rpm (`docs/channel-index.md`), so counts
>   differ from the 12-31 entry, which uses ECU load in places.
> - The fuel pump lead is now decoded (corrections item 324): steps by fuel flow and manifold pressure, 100 % at 8 V or less.
>   Open-loop richness and the day-to-day spread: item 521.
> - 20.19f has since moved the open-loop entry (12-31 entry). The timing and cam edits chosen from this review were never built.

Eleven source logs, 356 min, uploaded as one folder. Split by the logger's continuous clock into four days:
day1 = log0001-0003 (146.5 min, road trip out), day2 = log0004-0007 (166.5 min, trip back, cold start), day3 =
log0008-0009 (23.9 min, two cold-start commutes), day4 = log0010-0011 (19.3 min, town). **Dates are inferred**
(last log taken as 12-9, earlier ones placed by clock offset: 0 h, +24.5 h, +45 h, +69 h); not confirmed by Dean.
No reflash (rev confirmed 19e; AFL and FLKC carried over). AVCS p95 19-20 every day, no lockout. IAM 1.0.
**First real highway sample on 19e: 143 min in 5th above 70 mph (max 97.6).** No WOT at all: Throttle max 51%,
pedal max 76%.

**Knock:** 24 incidents, 32 FBKC steps, min -4.2. Classifier: 18 load, 3 shift, 3 maybe-shift. 19 of 24 sit at
load 0.93-1.33.
- **Steady 5th-gear cruise, 10 incidents:** 3227-3529 rpm x load 0.93-1.14, 81-89 mph, throttle 23-28%, OL,
  timing 19.5-20.5, avcs 13-14, wb 12.3-13.2, IAT 39-72. Nine are single -1.4 steps; one is -1.4 then -2.8 =
  **-4.2 at 3338 x 0.96** with nothing changing (pedal 18%, load flat for 1 s before). Each clears in ~2 s.
  Cell 3100-3600 x 0.90-1.10 in 5th: 11 steps / 1530 s = **0.43 steps per minute**. Same cell on earlier revs:
  19c 2 / 485 s (0.25), 20.19 3 / 900 s (0.20), 18a 6 / 905 s (0.40). Not distinguishable from history
  (observed); it is a long-standing light knock in a cell that is 7% of this log. Timing there reads 20.5 in
  cold air (11-20 also 20.5) against 18.5-19.5 in summer.
- **Low-rpm pull-away, 5 incidents:** 1720-2310 rpm x load 1.02-1.18 in 1st-3rd, closed loop (one OL at ECT 145),
  wb 14.4-15.6, avcs 13-14, IAT 52-84, three of them -2.8. This is the low end of the 19e AVCS +3 zone and the
  item flagged on 11-28. Zone 1600-2400 x 1.0-1.3, gears 1-3, pedal on: 19e 10 steps / 118 s (5.1 per min,
  this log 8 / 88 s) vs 19c 4 / 239 s (1.0 per min). **Confounded:** the 19c residency is all summer (IAT
  87-109, timing 15-16 there); 19e is cold (IAT 52, timing 17.5). 20.19 in July read 3 / 31 s (5.9 per min) at
  avcs 10. So cam +3 and cold-air timing +2 both sit under it (inferred; not separable from logs).
- Whole AVCS +3 zone (1600-3800 x 1.0-1.3, all gears): 19e 22 steps / 1901 s (0.69 per min) vs 19c 12 / 1451 s
  (0.50) and 20.19 11 / 1148 s (0.57). No clear change.
- In boost: 3218 x 2.35 -> 3.25, 5th-gear roll-on to 17.8 psi, -2.1 (wb 10.3-10.9); 3374 x 2.45 at 10.3 psi -1.4;
  5205 x 2.57 at 10.3 psi in 3rd, -1.4 for 0.3 s (avcs 4).
- Remaining: clutch take-up at 1251 rpm, one post-shift / fuel-resume -2.8 at 2810 x 1.11, one tip-in at
  3105 x 1.29, one 5th-gear lug at 2505 x 1.49 after a cut.
**FLKC (new axis 1.20/1.70/2.20/2.80), first real data:** works as designed (observed). Only cell 16 (2800-3400
rpm x load 1.2-1.7) ever held a value. Day1: -1.0 written at t=1141 s, 14 s after a -1.4 FBKC that crossed load
1.2; read back -0.5 at 1215 s and 1344 s, -0.25 from 1352 s, last seen 1484 s. Day2: same cell -1.0 at 1714 s
after a 3rd-gear -1.4, back to -0.25 by 2184 s, 0 for the rest of the trip. Band 0 (load < 1.2) stayed 0, as
intended, so **the cruise knock at load 0.93-1.14 is never learned**; FBKC handles each event.
**WOT:** none. Boost events (mrp > 8): 12, all part throttle. Best: 5th-gear roll-on 3200 -> 3570 rpm, peak 17.8
psi vs target 17.5-18.1, throttle 39-47%, wgdc 60-71, wb 10.5 vs FFB 10.6. No overshoot beyond +0.3. IDC max
73.3 at 5051 rpm / 11.2 psi / 34% throttle. A 1st-gear part-throttle rev reached 6394 rpm at 34 mph (load 1.0).
**18 psi held target, WGDC and the top end are still untested (no held WOT on any 19e log).**
**Highway open loop (the 0.73-column change), now measured:** 5th > 70 mph, pedal on, 143 min: 48.0% OL
(11-20: 42.1% on 14.9 min; 19c 11-20 + 8-14 pooled: 50.8% on 31 min). At matched rpm x load cells (91% of this
log's highway samples) 19e is 46.9% against 53.5% predicted from 19c cell rates. Load where OL share crosses
50%: 3100-3300 rpm 0.825 -> 0.85; 3300-3500 0.775 -> 0.825; 3500-3700 0.75 -> 0.80. Cell 3300-3700 x 0.75-0.80:
13% OL (n=7916) vs 37% on 11-20. By speed: 70-75 mph 29% OL, 75-80 34%, 80-85 54%, 85-90 61%. **The entry moved
up by 0.025-0.05 load as built; 80-90 mph cruise sits at load 0.85 and is still about half open loop.**
wb < 12.5 for 15.5% of highway time (16.3% on 11-20), < 11.5 for 1.8%.
**MAF corr / fuelling:** CL total trim -1.2 (day1), -1.7 (day2), -1.3, -1.6; -0.8 .. -2.1 across 1.5-2.5 V
(n=180.8k). AFL sits at -2.3 .. -4.7 in the two cruise airflow ranges with AFC +1.1 .. +2.6 against it; idle
range AFL +0.8 .. +3.1, idle total trim +2.3. Steady OL wb - FFB (8-sample lag): load 0.70-0.85 **+0.37**
(n=10.2k), 0.85-1.2 **-0.38 day1 / +0.17 day2**, 1.2-2.0 -0.63 / -0.39.
- **Matched-cell day-to-day shift (observed, cause unknown):** steady OL at 3150-3450 rpm x load 0.90-1.00,
  same FFB (12.9), same IPW (6.40 ms median), same MAF (51-53 g/s), same AFL (-0.78): wideband 12.32-12.40 on
  day1 (IAT 39-43, ATM 14.5-14.8) and 12.66 -> 12.99 -> 13.29 across log0004 -> log0005 on day2 (IAT 54-72, ATM
  14.07-14.36). 0.9 AFR (7%) at the same commanded fuel. CL trim at 2.3-2.5 V moved far less (log0001 -1.2,
  log0004 -3.3, log0005 -0.4). Was the car refuelled between the two legs? Not IAT (11-20 at IAT 50 read -0.39).
  **Follow-up the same day (Dean: there was a fill-up; which stop is not yet known):**
  - The stock front A/F sensor shows the same shift (12.06-12.29 day1 -> 12.63-13.09 day2 in that cell), so it is
    a real mixture change, not a wideband artefact (observed).
  - Air metering is the same both days: MAF per rpm per MAP, temperature-corrected with IAT, 0.368-0.369 day1 vs
    0.369-0.381 day2 (observed). No sign of a leak or a MAF shift of that size.
  - Size, same driving, 3100-3500 rpm above 70 mph: OL error (wb / FFB - 1) averages -3.6% on day1 and +1.9% on
    log0005 = **+5.5 points**; CL trim in the adjacent cell (load 0.65-0.82) goes -2.2% -> +0.2% = **+2.4 points**.
    A fuel change would move both by the same amount.
  - It is not a step at any engine-off gap. OL error drifts leaner inside each highway leg (log0001 -4.5 -> -2.3
    over 70 min; log0004 -1.4 -> +0.1; log0005 +0.1 -> +2.9) and is unchanged across the 3.3 min stop between
    log0004 and log0005 (+0.1 before, +0.1 after).
  - Reading at that point: the fill explains at most the ~2 points common to CL and OL.
  **Route from Dean (same day), which settles the fill:** log0001 = Plymouth NH -> Plaistow (101.5 mi), log0002 =
  Plaistow -> Boston (41.1 mi), overnight, log0004 = Boston -> Dracut (39.7 mi; 13 min warm-up idle, a 9.4 min
  engine-on stop at mile 38.6), **fuel = the 3.3 min engine-off gap between log0004 and log0005**, log0005 =
  Dracut -> Concord (pizza, ~2 min stopped at mile 44) -> Plymouth (94.5 mi).
  - Across the fill, same cell at FFB ~12.9: last 16 miles on the old tank +0.1 / +1.1%, first 16 miles on the new
    tank -0.2 / -1.1 / +0.9%. **No change at the fill (observed). The fuel is not the cause.**
  - The shift is in two other places: overnight in Boston on the OLD tank (log0001 / log0002 average -3.6%, log0004
    about 0%), and near Concord, 44 miles after the fill (about 0% before, +2.2 .. +3.0% after, stock sensor
    -1.2 -> +1.2%). Pulse width per unit air is the same on both sides of each.
  - Only logged channel that moves with it: barometer. Plymouth read 14.51 psi leaving and 14.07 returning; highway
    legs in the corpus at <= 14.36 psi read -0.13 .. +0.45 AFR (5 legs), at >= 14.5 psi -0.38 .. -0.61 (3 legs).
    No mechanism of that size identified, and the Concord step does not line up with it. Hunch only.
  - **Weather, from Dean:** leaving Boston on day2 it was warm, humid and raining on and off; day1 was cold
    (IAT 39-43). So the overnight shift coincides with a weather change, and this is very likely the same thing as
    the standing "cold rich bias" (cold dry days rich of command, summer and this humid day lean of command).
  - Not the ECU: pulse width per unit air is the same on both days at the same FFB (effective pulse +0.9% on day2,
    which reads 5.5 points LEANER). No compensation table is doing this.
  - Direction check on the obvious mechanisms (inferred): colder fuel is denser, ~1-2 points rich on the cold day,
    in CL and OL alike, which is about the CL shift seen (+2.4). Humidity displaces oxygen and would make the
    humid day RICHER, the wrong way, ~1 point. That leaves ~3-4 points that show only in open loop, unexplained.
  - Correction to the air-metering bullet above: the MAF-vs-MAP match uses IAT as the charge-temperature proxy. A
    rain-wet top-mount intercooler could hide 2-3% there, so air metering is checked to about +/-3%, not 1-2%.
  - **Defined fuel modifiers keyed on ATM or IAT, checked (Dean's question):** `MAF Compensation (IAT)` (`0xC3BB0`)
    all zero. `Front Oxygen Sensor Compensation (Atm. Pressure)` (`0xC3708`): tune axis 10.13/11.64/13.15/14.00 psi
    -> 2.0/1.213/1.109/1.0 (stock axis ends 14.66, first cell 1.4), so it is 1.0 on both days (ATM 14.07-14.80) and
    it only scales the front sensor's distance from 14.7. `Engine Load Compensation (MP)` is keyed on manifold
    pressure, which matched (11.9-12.3 psi both days). `Injector Latency` is battery x manifold pressure. The decoded
    pulse formula (item 115) has no ATM or IAT term. Data closes the undefined-table gap: logged MAF g/s per MAF
    volt is identical on log0001 and log0005 (66 voltage bins, median difference -0.03%), and pulse per unit air
    at equal FFB matches, so nothing keyed on weather moved either the air number or the pulse.
  - Front O2 tables vs stock, byte-compared in the garn base and all 19 bins 20.8 .. 20.19e: `Front Oxygen Sensor
    Scaling` (`0xD8DA8`, axis `0xD8D74`) and `Front Oxygen Sensor Rich Limit` (`0x21CAC`, 11.025) are identical to
    stock everywhere. Only the Atm. Pressure compensation differs: stock and garn base `b333 9b44 8df4 8000` on axis
    ..14.66 psi; 20.8 onward `ffff 9b44 8df4 8000` on axis ..14.00 psi.
  - Cause: not identified. Working rule: one day's wideband in open loop carries about +/-3% of weather.
  **Re-measured with strict windows (4 s, FFB range < 0.2, rpm range < 80, throttle range < 1.6; 165 windows):**
  - FFB 12.2-12.6 (load ~1.25): day1 -4.1% (n=13), day2 Dracut -> Concord **-5.0%** (n=11), Concord -> Plymouth
    **-0.4%** (n=12). Stock sensor -8.0 / -8.9 / -3.9. FFB 12.6-12.8 (load ~1.0): day1 -2.0% (n=8), Concord ->
    Plymouth +5.0% (n=8). CL trim at 3000-3600 x load 0.75-0.85: day1 -1.2, Concord -> Plymouth -1.5 (no change).
  - **This revises the reading above.** At load ~1.25 the day2 morning equals day1, so the "overnight / weather"
    shift is not confirmed; the looser 1 s filter in the steep 0.88-1.05 cell (FFB falls 0.7 AFR across it) is
    exposed to which side of the cell the cruise sits on. **What is solid is one step at the Concord stop**:
    4.5-7 points leaner for the last 50 miles, open loop only, both sensors, gone again on the day3/day4 town logs.
  - Pulse-width intercept at fixed fuel (IPW minus slope x MAF/RPM/FFB x trim), three MAP bands: Dracut -> Concord
    0.957 / 1.185 / 2.115 ms, Concord -> Plymouth 0.986 / 1.226 / 2.172 ms (+0.03..+0.06, s.e. 0.005-0.008). On the
    `Injector Latency_` table (1.12 ms at 11.5 V, 0.81 at 14.0 V) that is what ~0.3-0.5 V less battery voltage would
    add (inferred, indirect). Day1 Plymouth -> Plaistow reads 0.978 / 1.192 / 2.169, as high as the lean segment,
    so the intercept alone does not sort rich from lean.
  - Lead, not a finding: the ECU runs the fuel pump at 33.3 / 66.7 / 100 % duty (`0x4BBB0` / `0x4BBAC` / `0x4BBA0`,
    all stock). Fuel flow in the affected cells is 4.4-5.8 g/s (21-28 L/h). A pump on a fixed low duty delivers less
    at lower system voltage, which would lean mid-load open loop and leave light-load closed loop alone. The tier
    switch conditions are not decoded (`fuel_pump_analysis.txt` predates the FPU fix and uses retracted RAM names).
    Test: log battery voltage and fuel pump duty.
  - **Dean: the defrost was probably switched on at Concord** (pizza steaming the windows), which engages the A/C
    compressor. Fits the timing of the step. Not confirmed by the log: warm idle at the last stop (79 min, 134 s)
    reads 3.66 g/s and 1.98% throttle against 3.64-3.72 g/s and 2.0-2.2% before Concord, i.e. no compressor load
    visible there. No A/C or electrical channel is logged. Mechanism from compressor/defrost to mixture not
    established. Test: steady 5th-gear cruise at load ~1.0, defrost on 2 min / off 2 min, three cycles, with battery
    voltage added to the logger.
  - **Dean's hypothesis: catch-can contents being drawn into the intake.** Direction fits if the long rich state
    (day1 through Concord, and the cold-season logs) is the abnormal one: ingested oil / fuel condensate is unmetered
    fuel. Shape fits if the can drains to the turbo inlet (after the MAF): that path flows at mid and high load, so
    open loop only. Size needed, from the log: fuel burned in OL at load >= 0.85 was 8.6 kg on day1 and 5.4 kg on
    day2 up to Concord; 4.5% of that is ~390 g + ~245 g = ~630 g of burnable liquid (~0.75 L). Large for a can, and it
    would also be oil consumption. Not testable from the log. Checks: can level and contents, where its outlet goes,
    oil in the turbo inlet hose, dipstick level. History: a PCV lean leak was fixed 6-16..6-21 (rom_rev_map).
**Stutter:** 885 / 1000 / 166 / 137 auto-detected = 6.0 / 6.0 / 6.9 / 7.1 per min (11-28: 8.2; 11-24: 9.4).
**VE:** see the auto-rollup below (no boost residency worth comparing).

**Prior-flagged areas re-checked:**
- Highway OL above 70 mph: **measured, small improvement** (above).
- FLKC axis: **works** (above).
- Knock in the re-advanced AVCS zone at low rpm: **repeated** (5 pull-away incidents). The 11-28 note said to back
  the +3 deg off at 1600-2200 rpm if it repeats.
- Held WOT / 18 psi target / WGDC / 6400 rpm: not done.
- Pedal-map pull-away cells: not scored.
- Cold rich bias in OL: present on day1 (-0.38), absent on the day2 return leg (+0.17) at the same cell.
- Injector ceiling: not exercised (IDC max 73.3).

**New issues:**
- Steady highway cruise knock at 3200-3550 x 0.93-1.14 cannot be learned by FLKC on the new axis (band 0 is dead by
  design). Rate is historical, depth reached -4.2 once. If it is to go, it has to come out of the timing or cam
  table for that cell.
- Moving OL entry higher than load ~0.85 at 3100-3700 would put stoich fuelling into the cell that knocks at
  12.3-13.2 AFR today. Do not raise the entry further without dealing with that first (inferred).

**Staged for next session:**
- Decide: revert Intake AVCS at 1600-2200 rpm x load 1.0-1.3 to the 19c values (cruise and non-cruise maps).
- Decide: 1 deg out of base timing at 3100-3600 x load 0.9-1.15, or leave it (FBKC active ~1.6% of the time there).
- A held pull, 3rd or 4th, 3000 -> 6400. Still the single missing test for the boost, WGDC and torque edits.
- Dean to confirm the four dates and whether there was a fill-up between the two highway legs.

## ingest 2026-12-09 (rev 20.19e) auto-rollup (2026-12-09 19:40)

## VE proxy: 20.19e vs 20.19c
  cells with data — 20.19c: 291, 20.19e: 288
  overlap (≥30 samples in each): 193
  cells with |Δ| ≥ 3%: 88

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19c → 20.19e):
    3700 × -10.5   13.87 →  17.04 g/s  (+22.82%, n=643/222)
    1200 ×  -5.0   13.32 →  15.73 g/s  (+18.11%, n=140/52)
    1200 × -10.5    4.86 →   5.70 g/s  (+17.25%, n=397/854)
    1200 ×  -7.0   11.12 →  12.75 g/s  (+14.62%, n=613/40)
    3700 × -10.0   17.88 →  20.27 g/s  (+13.36%, n=59/73)
    4000 ×  -0.5   77.62 →  87.74 g/s  (+13.03%, n=39/60)
    3000 ×  +1.0   57.93 →  65.17 g/s  (+12.50%, n=103/391)
    1900 ×  -0.0   37.08 →  41.46 g/s  (+11.80%, n=91/30)
    1900 ×  -8.0   13.70 →  15.11 g/s  (+10.27%, n=2163/241)
    1200 × -10.0    5.32 →   5.85 g/s  (+10.05%, n=2740/4621)

  Top VE LOSSES:
    2600 ×  +2.5   62.92 →  55.71 g/s  (-11.46%, n=48/85)
    1900 ×  -2.0   32.44 →  31.07 g/s  (-4.24%, n=331/634)
     800 ×  -7.5    5.88 →   5.64 g/s  (-4.08%, n=7192/134)
    3700 ×  -7.5   33.74 →  32.67 g/s  (-3.16%, n=346/670)
    2600 ×  -3.5   38.68 →  39.84 g/s  (+3.02%, n=1356/865)
    3000 ×  -5.5   34.29 →  35.32 g/s  (+3.02%, n=1688/3016)
    3000 ×  -4.5   38.55 →  39.71 g/s  (+3.02%, n=2336/2804)
    2600 ×  -1.5   45.26 →  46.65 g/s  (+3.07%, n=546/755)
    3700 ×  -0.0   73.38 →  75.64 g/s  (+3.08%, n=113/378)
    1200 ×  -9.0    7.29 →   7.52 g/s  (+3.09%, n=20632/9307)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19c: cells= 66  mean|c|= 1.23%  median|c|= 1.34%  in_tol= 84.8%  max= 3.7%
             20.19e: cells= 61  mean|c|= 1.47%  median|c|= 1.91%  in_tol= 63.9%  max= 3.6%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)


## ingest 2026-12-08 (rev 20.19e) auto-rollup (2026-12-09 19:40)

## VE proxy: 20.19e vs 20.19c
  cells with data — 20.19c: 291, 20.19e: 286
  overlap (≥30 samples in each): 192
  cells with |Δ| ≥ 3%: 86

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19c → 20.19e):
    3700 × -10.5   13.87 →  17.04 g/s  (+22.82%, n=643/222)
    1200 ×  -5.0   13.32 →  15.73 g/s  (+18.11%, n=140/52)
    1200 × -10.5    4.86 →   5.70 g/s  (+17.25%, n=397/854)
    1200 ×  -7.0   11.12 →  12.75 g/s  (+14.62%, n=613/40)
    3700 × -10.0   17.88 →  20.27 g/s  (+13.36%, n=59/73)
    4000 ×  -0.5   77.62 →  87.74 g/s  (+13.03%, n=39/60)
    3000 ×  +1.0   57.93 →  65.17 g/s  (+12.50%, n=103/391)
    1200 × -10.0    5.32 →   5.85 g/s  (+10.02%, n=2740/4605)
    2200 ×  +1.0   46.00 →  50.60 g/s  (+10.00%, n=263/97)
    3000 ×  +1.5   63.89 →  70.27 g/s  (+9.99%, n=63/451)

  Top VE LOSSES:
    2600 ×  +2.5   62.92 →  55.71 g/s  (-11.46%, n=48/85)
    1900 ×  -2.0   32.44 →  30.58 g/s  (-5.73%, n=331/551)
     800 ×  -7.5    5.88 →   5.64 g/s  (-4.08%, n=7192/134)
    3700 ×  -7.5   33.74 →  32.67 g/s  (-3.16%, n=346/670)
    2600 ×  -9.0   16.19 →  16.68 g/s  (+3.04%, n=6237/2685)
    3000 ×  -5.5   34.29 →  35.33 g/s  (+3.04%, n=1688/3005)
    3000 ×  -4.5   38.55 →  39.72 g/s  (+3.05%, n=2336/2793)
    3700 ×  -0.0   73.38 →  75.64 g/s  (+3.08%, n=113/378)
    2600 ×  -1.5   45.26 →  46.69 g/s  (+3.15%, n=546/742)
    2600 ×  -0.0   50.83 →  52.44 g/s  (+3.16%, n=86/178)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19c: cells= 66  mean|c|= 1.23%  median|c|= 1.34%  in_tol= 84.8%  max= 3.7%
             20.19e: cells= 61  mean|c|= 1.42%  median|c|= 1.80%  in_tol= 63.9%  max= 3.8%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)


## ingest 2026-12-07 (rev 20.19e) auto-rollup (2026-12-09 19:40)

## VE proxy: 20.19e vs 20.19c
  cells with data — 20.19c: 291, 20.19e: 280
  overlap (≥30 samples in each): 189
  cells with |Δ| ≥ 3%: 81

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19c → 20.19e):
    3700 × -10.5   13.87 →  17.04 g/s  (+22.82%, n=643/222)
    1200 ×  -5.0   13.32 →  15.73 g/s  (+18.11%, n=140/52)
    1200 × -10.5    4.86 →   5.70 g/s  (+17.25%, n=397/854)
    1200 ×  -7.0   11.12 →  12.79 g/s  (+14.97%, n=613/33)
    3700 × -10.0   17.88 →  20.27 g/s  (+13.36%, n=59/73)
    4000 ×  -0.5   77.62 →  87.74 g/s  (+13.03%, n=39/60)
    3000 ×  +1.0   57.93 →  65.17 g/s  (+12.50%, n=103/391)
    2200 ×  +1.0   46.00 →  50.60 g/s  (+10.00%, n=263/97)
    1200 × -10.0    5.32 →   5.85 g/s  (+9.99%, n=2740/4582)
    3000 ×  +1.5   63.89 →  70.27 g/s  (+9.99%, n=63/451)

  Top VE LOSSES:
    2600 ×  +2.5   62.92 →  55.71 g/s  (-11.46%, n=48/85)
    1900 ×  -2.0   32.44 →  30.39 g/s  (-6.33%, n=331/525)
     800 ×  -7.5    5.88 →   5.64 g/s  (-4.08%, n=7192/134)
    3700 ×  -7.5   33.74 →  32.68 g/s  (-3.15%, n=346/669)
    1600 ×  -8.5   10.03 →  10.34 g/s  (+3.00%, n=8109/4346)
    2200 ×  -8.5   15.40 →  15.87 g/s  (+3.07%, n=9866/2270)
    3700 ×  -0.0   73.38 →  75.64 g/s  (+3.08%, n=113/378)
    3000 ×  -4.5   38.55 →  39.74 g/s  (+3.09%, n=2336/2760)
    3000 ×  -5.5   34.29 →  35.35 g/s  (+3.10%, n=1688/2940)
    2600 ×  -1.5   45.26 →  46.69 g/s  (+3.15%, n=546/742)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19c: cells= 66  mean|c|= 1.23%  median|c|= 1.34%  in_tol= 84.8%  max= 3.7%
             20.19e: cells= 61  mean|c|= 1.37%  median|c|= 1.75%  in_tol= 63.9%  max= 3.9%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)


## ingest 2026-12-06 (rev 20.19e) auto-rollup (2026-12-09 19:40)

## VE proxy: 20.19e vs 20.19c
  cells with data — 20.19c: 291, 20.19e: 251
  overlap (≥30 samples in each): 178
  cells with |Δ| ≥ 3%: 144

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19c → 20.19e):
    3700 × -10.5   13.87 →  17.51 g/s  (+26.18%, n=643/199)
    3000 ×  +1.0   57.93 →  72.81 g/s  (+25.69%, n=103/57)
    1200 ×  -5.0   13.32 →  15.73 g/s  (+18.11%, n=140/52)
    3000 ×  +0.5   56.71 →  66.94 g/s  (+18.03%, n=172/87)
    1200 × -10.5    4.86 →   5.67 g/s  (+16.69%, n=397/802)
    3700 ×  -2.0   56.92 →  66.18 g/s  (+16.27%, n=177/265)
    3300 ×  -0.5   58.73 →  67.70 g/s  (+15.28%, n=1637/1280)
    3000 ×  +1.5   63.89 →  73.47 g/s  (+15.00%, n=63/46)
    3700 × -10.0   17.88 →  20.27 g/s  (+13.36%, n=59/73)
    3700 ×  -1.0   65.53 →  74.28 g/s  (+13.35%, n=96/111)

  Top VE LOSSES:
    1200 ×  -6.5   12.61 →  11.36 g/s  (-9.92%, n=610/51)
    1900 ×  -2.0   32.44 →  30.31 g/s  (-6.57%, n=331/508)
     800 ×  -9.0    4.11 →   3.85 g/s  (-6.23%, n=50294/12442)
     800 ×  -7.5    5.88 →   5.64 g/s  (-4.08%, n=7192/134)
    2600 ×  -7.0   23.89 →  24.61 g/s  (+3.01%, n=5794/1569)
    3000 ×  -2.0   48.97 →  50.46 g/s  (+3.03%, n=860/1208)
    3000 ×  -3.0   45.65 →  47.04 g/s  (+3.05%, n=1910/1118)
    3300 ×  -4.5   43.67 →  45.01 g/s  (+3.07%, n=2121/3003)
    2600 ×  -5.0   32.31 →  33.30 g/s  (+3.08%, n=2953/1784)
    1200 ×  -6.0   12.54 →  12.93 g/s  (+3.11%, n=408/41)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19c: cells= 66  mean|c|= 1.23%  median|c|= 1.34%  in_tol= 84.8%  max= 3.7%
             20.19e: cells= 57  mean|c|= 1.22%  median|c|= 1.54%  in_tol= 64.9%  max= 4.8%
    verdict: WIN — VE up + trim tighter

## 2026-11-25 + 2026-11-28 — logs: logs/11-28 20.19e/11-28 20.19e day1.csv, … day2.csv — rom: 20.19e

Two drives uploaded in one folder. Split by the logger's own clock (it runs continuously across key cycles; file
times read 2009-01-01 for log0001-0003 and 2009-01-03 for log0004-0007): day1 = log0001-0003 (24.7 min, cold start),
day2 = log0004-0007 (40.5 min, ~2.7 days later). Dates confirmed by Dean. No reflash since 11-24 (AFL carried
over at 3.9). AVCS p95 19 / 20, no lockout. IAM 1.0, FLKC 0 both days.

**Knock:** day1 none. Day2: 3 incidents, 6 FBKC steps, min -2.8.
- 2754-2787 rpm x load 1.05-1.09, 3rd gear 33 mph, 1.3-1.5 s after a shift, OL, avcs 13, IAT 61 -> -2.8 (shift class).
- 1700-1784 rpm x load 1.03-1.05, 1st-gear pull-away at 9 mph, CL, wb 14.6-14.7, avcs 12, IAT 86 -> -2.8
  (classifier says maybe-shift only because MPH < 10; it is a pull-away).
- 4950 rpm x load 2.72, 13.9 psi, 0.48 s after a shift, wb 12.11 vs FFB 11.64 -> -1.4 (shift class).
- One more single step: 5054 rpm x load 1.05, 1st gear, pedal 19%, OL -> -1.4 (load class).
- **Two of the three incidents are inside the 19e AVCS +3 zone (1600-3800 x load 1.0-1.3).** Zone knock rate:
  19c 0.44 steps per zone-minute (12 steps / 1625 s); 19e pooled 2.1 (4 / 115 s: 11-24 0/37 s, day1 0/40 s,
  day2 4/38 s). Two incidents only, so not significant yet; first sign the cam re-advance may cost knock margin
  at low rpm. Watch item (observed events, inferred cause).
**WOT:** none held. Day1: a 1.3 s burst to 16.7 psi at 3939 rpm vs target 17.2 (throttle 57%, wgdc 68, IDC 76,
FBKC 0) and an 11-sample throttle-100 stab at 2967-3254. **18 psi target, WGDC changes and top end still untested.**
Day2 boost max 13.9 psi (pedal <= 64%).
**MAF corr / fuelling:** cold-season CL trims still read rich: day1 -4.7 / -5.2 at 1.5 / 1.6 V (IAT 37), day2
-2.4 .. -3.0 across 1.4-1.9 V (IAT 52-61). Steady OL wb - FFB (8-sample lag) -0.39 / -0.42 (day1), -0.31 / -0.42
(day2) at load 0.85-1.2 / 1.2-2.0: same rich-of-command offset as 11-20 and 11-24.
**OL entry (0.73 column):** day2 3300-3700 x load 0.80-0.85 96% OL (n=27), 0.75-0.80 0% (n=62); 3700-4400 x
0.75-0.80 31% (n=39), 0.80-0.85 68% (n=62). Thin; no >70 mph highway on either day (max 69.6).
**Stutter:** auto-detected 126 (day1, 5.1/min) and 334 (day2, 8.2/min); 11-24 9.4/min.
**Gearing (observed):** day2 1st-gear part-throttle rev to 6559 rpm at 35.4 mph = 11,110 rpm/mile, the same short
1st seen in every post-swap log (Type RA 3.083 would read ~39.7 mph there).

**Prior-flagged areas re-checked:**
- Held-WOT / 18 psi target: not done.
- Highway OL above 70 mph: not done.
- Pedal-map pull-away cells (1100-2100 rpm x pedal 22-40%): 0.17% / 0.24% of samples, still not testable from
  normal driving.
- Cold rich bias: unchanged.

**New issues:**
- Knock in the re-advanced AVCS zone (above). If it repeats, back the +3 deg off at 1600-2200 rpm first.

**Staged for next session:**
- Same three deliberate tests: held pull 3000 -> 6400 in 3rd/4th; 5th above 70 mph; 1200-2000 rpm pull-aways at
  25-35% pedal.
- Add the ECU gear estimate (byte 0xFFFF6810) to the logger to verify the gear-threshold proposal.
## ingest 2026-11-28 (rev 20.19e) auto-rollup (2026-11-28 11:54)

## VE proxy: 20.19e vs 20.19c
  cells with data — 20.19c: 291, 20.19e: 171
  overlap (≥30 samples in each): 125
  cells with |Δ| ≥ 3%: 61

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19c → 20.19e):
    3700 × -10.5   13.87 →  17.22 g/s  (+24.10%, n=643/128)
    1200 ×  -5.0   13.32 →  16.10 g/s  (+20.91%, n=140/47)
    1200 × -10.5    4.86 →   5.88 g/s  (+20.85%, n=397/148)
    3700 ×  -9.5   20.99 →  25.17 g/s  (+19.89%, n=286/85)
    3700 ×  -8.5   26.67 →  31.95 g/s  (+19.79%, n=299/43)
    3300 ×  -9.5   18.23 →  21.00 g/s  (+15.18%, n=981/193)
    3700 ×  -8.0   29.49 →  33.65 g/s  (+14.11%, n=150/55)
    3300 × -10.0   15.83 →  18.04 g/s  (+13.99%, n=849/77)
    1200 ×  -8.5    7.74 →   8.77 g/s  (+13.36%, n=5990/942)
    3000 × -10.0   13.50 →  15.27 g/s  (+13.10%, n=1975/238)

  Top VE LOSSES:
    3000 ×  -4.0   41.65 →  38.14 g/s  (-8.42%, n=3066/215)
    1900 ×  -2.0   32.44 →  30.13 g/s  (-7.12%, n=331/478)
    2600 ×  -3.0   41.10 →  38.32 g/s  (-6.77%, n=1526/116)
     800 ×  -9.0    4.11 →   3.84 g/s  (-6.51%, n=50294/12328)
     800 ×  -7.5    5.88 →   5.62 g/s  (-4.43%, n=7192/133)
    3300 × -10.5   12.01 →  11.59 g/s  (-3.51%, n=4965/100)
    2600 ×  -2.0   44.63 →  43.08 g/s  (-3.46%, n=820/35)
    2600 ×  -9.0   16.19 →  16.69 g/s  (+3.07%, n=6237/1238)
    1900 ×  -7.5   15.28 →  15.76 g/s  (+3.16%, n=1988/171)
    2200 ×  -7.0   20.73 →  21.40 g/s  (+3.22%, n=4784/533)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19c: cells= 66  mean|c|= 1.23%  median|c|= 1.34%  in_tol= 84.8%  max= 3.7%
             20.19e: cells= 42  mean|c|= 1.22%  median|c|= 1.49%  in_tol= 64.3%  max= 8.6%
    verdict: WIN — VE up + trim tighter


## ingest 2026-11-25 (rev 20.19e) auto-rollup (2026-11-28 11:53)

## VE proxy: 20.19e vs 20.19c
  cells with data — 20.19c: 291, 20.19e: 154
  overlap (≥30 samples in each): 106
  cells with |Δ| ≥ 3%: 81

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19c → 20.19e):
    3700 × -10.5   13.87 →  19.04 g/s  (+37.26%, n=643/96)
     800 ×  -9.0    4.11 →   5.08 g/s  (+23.59%, n=50294/283)
    1200 ×  -5.0   13.32 →  16.10 g/s  (+20.91%, n=140/47)
    1200 × -10.5    4.86 →   5.88 g/s  (+20.85%, n=397/148)
    3700 ×  -9.5   20.99 →  25.17 g/s  (+19.89%, n=286/85)
    3700 ×  -8.5   26.67 →  31.95 g/s  (+19.79%, n=299/43)
    3000 × -10.0   13.50 →  15.66 g/s  (+15.96%, n=1975/188)
    1200 ×  -8.5    7.74 →   8.92 g/s  (+15.34%, n=5990/888)
    3300 ×  -9.5   18.23 →  21.00 g/s  (+15.18%, n=981/193)
    3700 ×  -8.0   29.49 →  33.79 g/s  (+14.58%, n=150/54)

  Top VE LOSSES:
    1900 ×  -6.0   20.10 →  20.76 g/s  (+3.27%, n=1512/43)
    3000 ×  -5.5   34.29 →  35.47 g/s  (+3.44%, n=1688/346)
    2200 ×  -3.5   33.37 →  34.53 g/s  (+3.50%, n=3115/301)
    3000 ×  -8.0   22.93 →  23.79 g/s  (+3.79%, n=3502/587)
    1600 ×  -6.5   14.83 →  15.39 g/s  (+3.79%, n=1728/70)
    1900 × -10.5    8.02 →   8.33 g/s  (+3.89%, n=7994/845)
    2600 ×  -4.5   34.39 →  35.77 g/s  (+4.00%, n=1612/162)
     800 ×  -8.5    5.20 →   5.41 g/s  (+4.05%, n=14418/179)
    3700 ×  -5.0   46.05 →  48.08 g/s  (+4.41%, n=347/32)
    3300 × -11.0   11.29 →  11.82 g/s  (+4.72%, n=1963/424)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19c: cells= 66  mean|c|= 1.23%  median|c|= 1.34%  in_tol= 84.8%  max= 3.7%
             20.19e: cells= 40  mean|c|= 0.81%  median|c|= 0.90%  in_tol= 85.0%  max= 9.4%
    verdict: WIN — VE up + trim tighter


## 2026-11-24 — log: logs/11-24 20.19e/11-24 20.19e.csv — rom: 20.19e

First 19e log. 42.1 min, 5 source logs, town driving (5th gear 99 s, max 68 mph), starts with a cold start
(ECT 43 F, IAT 39 F, 6 min idle warm-up). IAT med 52 / max 90. ECU learning was reset by the flash (AFL 0 and
FLKC 0 at the first sample). No AVCS lockout (p95 20).

**Changeset 19c -> 19e (457 bytes, checksum valid, every byte named; 19d was never flashed):** Target Boost
20 -> 18 psi at 3200-5600 rpm x torque >= 320 and 22 -> 18 at 4000-4800 x 360; Max WGDC -4..-7 at 4400-6000 x
torque 300-350; Initial WGDC -7 in the 360 column; 6400 rpm WGDC rows 0 -> 45 / 30; Requested Torque 6400 row at
full pedal 70 -> 350 with the taper rows moved to 6700 / 7000 (all three SI-DRIVE maps); Intake AVCS cruise and
non-cruise +2.5..+4 deg at load 1.0-1.3 x 1600-3800; Primary OL (KCA Alt, B Low, B High) 0.73 column -> 14.7 at
3300-4400; FLKC load axis 0.75/1.10/1.50/2.00 -> 1.20/1.70/2.20/2.80; Overrun Fuel Cut Delay roughly doubled below
3000 rpm in 2nd-5th and raised at 3000-4500. One odd cell: Initial WGDC (6400 rpm, torque 0) = 59.96, rest of the
row 30. The boost cut, the 6400 change and that cell were not in the 11-21 staged list.

**Knock:** 1 FBKC event, -1.4, 3235 rpm x load 1.54, 2nd gear, mrp +2.7, OL, IAT 46, 1.0 s after a 1-2 shift =
shift class (classifier: 56/56 samples `shift`). IAM 1.0, FLKC 0 all log. Nothing in the re-advanced AVCS zone.
**WOT:** none (Throttle >= 95 for 4 samples total). 4 part-throttle boost events, peak mrp 12.6 psi vs target 18.1
at 4112 rpm, pedal 35-50%, driver lifted while boost was still building. IDC max 69.7, wgdc max 80, RPM max 5433.
**The boost-target cut, the WGDC changes and the 6400 limit removal are untested.**
**MAF corr / fuelling:** cruise CL total trim +2.3 (1.7 V), 0.0 (1.9 V), -0.8..-1.6 (2.0-2.3 V), matched-point -0.39,
with AFL relearning from 0. Steady OL still reads rich of command: wb - FFB (8-sample lag) -0.59 at load 0.85-1.2
(n=525, IAT 46), -0.45 at 1.2-2.0 (n=417). Same filter on 19c: -0.45 / -0.41 (11-20), -0.46 / -0.42 (8-22),
-0.12 / -0.39 (8-14). Not a 19e effect. Note this filter gives -0.12 on 8-14 and -0.46 on 8-22 at the same IAT,
so the 11-21 "hot = on target, cold = rich" reading does not survive it; the offset varies by day.
**Cliffs:** not re-run for the AVCS change (zone residency 40 s).
**Stutter:** 398 auto-detected events / 42 min (9.4/min; 11-20 9.8, 8-22 11.0). Fuel-cut-exit timing dip median
-8.5 (n=67) vs -8.0 on 11-20: unchanged, as expected (retard table not touched).
**VE:** no boost residency to compare.

**What 19e changed, scored:**
- Overrun fuel cut delay: **works as built (observed).** Median lift-to-cut, warm, gear held through the cut:
  2nd 3000-4500 0.20 -> 0.24 s (count 19 -> 24), 2nd 2250-3000 0.20 -> 0.32 (19 -> 38), 3rd 3000-4500 0.12 -> 0.28
  (13 -> 28), 4th 2250-3000 0.36 -> 0.76 (44 -> 88), 4th 3000-4500 0.40 -> 0.40 (44 -> 47), 1st 3000-4500
  0.08 -> 0.28 (6 -> 35). n = 1-4 per cell. Unchanged cells (> 4500 rpm) unchanged. All six sampled cells moved
  by count x 8 ms, which is the first before/after test of the item-103 identification, and it holds.
  **But the cut still happens on 39 of 40 lifts (98%; 19c 91-97%)**: a shift keeps the pedal at 0 for 0.5-0.8 s
  (37 of 40 lifts were >= 0.5 s), longer than every new delay except 4th/5th below 3000.
- OL entry (0.73 column): **moved the right way, thin (observed, low-validation).** Pedal on, warm, share of
  samples in OL: 3300-3700 rpm x load 0.75-0.80 17% (n=53) vs 38% on 11-20; 3700-4000 x 0.75-0.80 25% (n=20) vs
  100%; 3300-3700 x 0.80-0.85 71% (n=58) vs 85%. Predicted crossing from the map is load ~0.85 at 3300-4400.
  5th gear > 70 mph was not driven, so the highway number this was built for is not measured.
- AVCS +3 deg at load 1.0-1.3: **delivered, no knock, 40 s residency (low-validation).** Actual cam 13-15 deg vs
  10-12 on 19c. Pedal for the same load reads 20-22% vs 18-20% on 11-20 and 20-23% on 8-22, i.e. inside
  log-to-log spread; no pedal benefit can be claimed.
- FLKC axis: nothing to read. FLKC is 0 everywhere after the reset.

**Prior-flagged areas re-checked:**
- Injector ceiling (#1): not exercised (IDC max 69.7).
- FLKC cell 29 (#2): cleared by the flash; relearning starts from 0 on the new axis.
- Cold rich bias: still present in OL (-0.59 / -0.45). CL trims near 0 with AFL fresh.
- Highway open loop: partially addressed, not measured on the highway.

**New issues:**
- Initial WGDC (6400 rpm, torque 0) = 59.96 against 30 across the row. Looks like a paste leftover.
- Full requested torque now runs to 6400 with fuel cut at 6700. 8-8 hit IDC 106% at 6315 rpm on 19c.

**Tip-in pass (added 2026-11-25; pedal +4 points in 0.2 s, warm, 1200-4200 rpm, not followed by a shift):**
- From a fuelled state (n=32): peak wb - FFB 1.80 AFR / 0.30 s below 2400 rpm, 1.08 / 0.10 s at 2400-4200, then
  ~1.1 rich. No knock follows. Same filter: 11-20 1.85 / 1.32, 7-19 (20.19) 1.93 / 1.51, 5-28 (20.15) 2.10 / 1.75.
  Part of the peak is the FFB step on CL -> OL against a 0.32 s wideband lag. Tip-in fuel is not the weak point.
- After a gear change (fuel resume with the pedal on, cut and resume in different gears; 26 of 79 resumes): timing
  median 8.5-9.5 deg against ~20 settled, 65-67% dip more than 10 deg. Fuelled tip-ins at matched pedal (>= 20%)
  and load (>= 0.9) hold 17 deg (19c: n=69 fuelled 17.0, n=10 from cut 4.0). The low readings are single-sample
  stabs (4-11 deg) on the rpm upswings of a ~6 Hz, +/-60-170 rpm oscillation lasting 2-3 cycles after re-engagement.
  Same size on 20.15 (-14.5..-15.5), 20.19 (-10.4..-14.6) and 19c (-12..-15.8): long-standing, not a 19e effect.
  Wideband is on target within the sensor lag after resume. Which routine produces the stabs is NOT identified.
  (Traced the same day: corrections item 104. Parked by Dean - stock tables, not a tuning target.)
- Breakdown, 8-14 + 11-20 + 11-24 pooled (n=234 fuelled tip-ins): largest lean blip is below 2000 rpm with a
  6-12 point throttle step: 2.10 AFR median, 3.04 p90, 0.50 s (n=22). 2000-2800: 1.24-1.91. 2800-4200: 1.30-1.64.
  A rich swing of 1.0-1.5 AFR follows about 1.8-2.1 s later, also when the tip-in stays in closed loop.
  Knock within 2 s: 2 of 234, both above 2800 rpm.
- Air path: throttle follows pedal by ~40 ms (cross-correlation peak at 1 sample), load reaches 90% about 0.12 s
  after the pedal does, with 9-17% overshoot. Same or slightly quicker than the 3-21 garn-base log.

**Staged for next session:**
- A held-WOT pull (3rd or 4th, 3000 -> 6400+) to score the 18 psi target, the WGDC and the top end.
- A highway stretch in 5th above 70 mph for the OL-entry change.
- Decide whether the overrun delay is meant to outlast a shift; if so it needs ~0.9 s (about 110 counts).

## 2026-11-20 (+ 2026-08-22) — logs: logs/11-20 20.19c/1120 20.19c.csv, logs/8-22 20.19c/8-22 20.19c.csv — rom: 20.19c

Reviewed 2026-11-21. 8-22 had been driven in August but never copied or reviewed; both scored together.
11-20 is the first cold-season log (IAT med 68 / min 46). No AVCS lockout on either (p95 20).

**Knock:** 11-20: 1 FBKC onset, -1.4, 2785 rpm x load 1.45, 2nd gear, OL, IAT 57 — trivial. 8-22: FBKC 0 all log. IAM 1.0 both.
FLKC (per-cell, bucketed selector): **exactly one cell holds retard on both logs — cell 29 (4000-4600 rpm x load >= 2.0) = -0.75.** Every other visited cell reads 0. It was -1.00 on 8-14. Unchanged 8-22 -> 11-20 = residency-starved, not relearning.
**WOT:** none sustained (8-22 longest 0.84 s; 11-20 none). 8-22: 8 boost events, peak 20.7 vs target 20.3, wgdc max 80, knock-free. IDC max **93.6% @ 4618 rpm, 58% throttle, IAT 81**.
**MAF corr / fuelling:** 11-20 cruise CL total trim -0.8..-3.9% across 1.55-2.55 V, AFL learned -3.12. The summer light-load lean (+5.5% at 1.65-1.75 V on 8-14 and 8-22) is gone. Steady OL at load 0.85-1.2 reads **0.45 AFR richer than commanded** at IAT 52 (n=3628) vs +0.42 lean at IAT 99 (8-2) and 0.00 at IAT 81 (8-14). ~7% hot-to-cold swing. Cause unknown.
**Refined 2026-11-21:** the richness does NOT track intake temperature within the 11-20 drive (steady OL wb-cmd: -0.35 at IAT 40-55, -0.46 at 55-65, -0.63 at 65-75, -0.43 at 75-85). It is a per-day / seasonal offset, not a function of logged IAT. `MAF Compensation (IAT)` (`0xC3BB0`) is all zeros in stock and 19c, so no IAT fuel table is involved. Candidates, none verified: fuel density/temperature, winter blend, MAF sensor.
**Cliffs:** not re-run (no table change since 8-14).
**Stutter:** auto-detector 788 events / 80 min (11-20), 309 / 28 min (8-22) — in family with prior 19c logs. Fuel-cut-exit timing dip (min timing in 0.6 s after resume vs 1.5 s later, pedal on, 2000-3800 rpm): median -9.5 (11-20), -15.5 (8-22), -12.5 (8-14), -14.0 (8-2), -15.5 (7-26 19b). Present on every log, so not a 19b artefact. Not compared against garn base with this definition.
**VE:** see auto-rollup below; no rev change.

**Highway open loop (observed, 11-20):** 5th gear > 70 mph on-pedal is 42% OL. OL entry follows LOAD, not the 3400 rpm per-gear limit: at 3000-3400 rpm load 0.8-0.9 is 57% OL and >= 0.9 is 98%; at 3400-3900 rpm load < 0.7 is 0-1% OL. The switch point matches where the interpolated Primary OL B map crosses `Minimum Active Primary Open Loop Enrichment` (13.82): load 0.94 @ 3000, 0.85 @ 3200, 0.80 @ 3600, with `CL to OL Delay` = 0 (stock 750). This corrects the 2026-11-15 reading that the 3400 rpm limit forces OL regardless of load. The 13.82 comparison itself is still not decoded from ROM bytes — the evidence is that the log matches the map crossing at every RPM band checked.

**Driver-reported stutter located (added 2026-11-21):** 11-20 log0002, 100-165 s after its start, 3rd gear,
35-40 mph, 2150-2500 rpm, pedal 11-20%, load 0.65-1.1, closed loop, ECT 140 -> 176 F (warm-up).
Observed: nothing the ECU commands oscillates (timing 19-24 steady, AVCS 10-20 following load, throttle sd 0.2%,
no fuel cut, FBKC 0, front AFR on target). Pedal jitter is 3-4x normal (0.36 %/sample vs 0.08-0.13) and tracks
crank speed at zero lag (r = +0.65, ~6 Hz) = the car was physically shaking the driver's foot. The car
under-accelerates for its airflow: 3rd gear 2200-2600 rpm at load 0.75-0.9 gives -3 rpm/s in the window vs +20
elsewhere in the same log; load 1.0-1.15 gives +18 vs +127 (n=54, thin). AFC ran +1.6..+4.7 in the window against
a drive that otherwise trimmed negative. The 25 Hz RPM ripple metric does NOT discriminate (same value in 5th-gear
cruise at equal load, every log). Hunch, not verified: weak combustion / misfire during warm-up; a road grade is
the alternative and cannot be excluded from this log. (Later the same day: Dean confirmed the road climbs, and the gear is 4th not 3rd — see corrections item 103 — so this reads as lugging; misfire is the less likely explanation.) Misfire counters (SSM 0x0000CE/CF/D8/D9) are not in the
current logger config.

**Prior-flagged areas re-checked:**
- Injector ceiling (#1): unchanged — 93.6% at part throttle, 4618 rpm.
- 8-14 FLKC band 2900-4300 x 1.4-2.8 (#2): all those cells back to 0; only cell 29 remains at -0.75. Improved.
- A(IAT) hot-side low-load knock (#3): no instance (neither log was hot).
- High-IAT WOT (#4): still untested; will not be testable until summer.
- Light-load lean tilt (#5): reversed in cold air; now reads as part of a temperature-dependent fuelling error rather than a fixed MAF-curve tilt.

**New issues:**
- Cold-air rich bias: ~3% in CL (trimmed), ~0.45 AFR beyond command in OL. Raises injector duty at WOT in winter.
- 20.19d as built has a flaw: first FLKC load boundary at 1.30 leaves a writable sliver (load 1.25-1.28 falling; gate hysteresis decoded at 0x046A4A/0x0BE800) in the cell that is read back for all load < 1.30. Top boundary 3.50 is dead (gate clears at 3.50). Proposed replacement axis 1.20 / 1.70 / 2.20 / 2.80. Not built.

**Staged for next session:**
- Decide: corrected FLKC axis (replaces 19d) and the OL-map 0.73-column change for highway CL.
- Cold held-WOT log to read IDC and boost overshoot in dense air.
- Compare the fuel-cut-exit timing dip against a garn-base log with the same definition.

## ingest 2026-11-20 (rev 20.19c) auto-rollup (2026-11-21 17:50)

## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 291
  overlap (≥30 samples in each): 82
  cells with |Δ| ≥ 3%: 37

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3000 × -11.0    8.81 →  10.37 g/s  (+17.62%, n=969/1027)
    1200 ×  -9.5    5.48 →   6.40 g/s  (+16.73%, n=385/14354)
    3300 × -11.0    9.73 →  11.29 g/s  (+16.08%, n=291/1963)
    1600 × -10.5    6.40 →   7.08 g/s  (+10.66%, n=536/1862)
    1600 × -10.0    6.84 →   7.56 g/s  (+10.51%, n=243/4429)
    3700 × -11.0   11.01 →  12.09 g/s  (+9.79%, n=47/1620)
    2200 × -10.5    7.91 →   8.67 g/s  (+9.62%, n=181/22841)
    2600 × -11.0    8.12 →   8.88 g/s  (+9.38%, n=2270/570)
     800 ×  -7.0    6.64 →   7.25 g/s  (+9.29%, n=238/388)
    1900 × -10.5    7.35 →   8.02 g/s  (+9.17%, n=384/7994)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   4.86 g/s  (-12.46%, n=54/397)
    2200 ×  -6.0   25.91 →  23.76 g/s  (-8.28%, n=58/5701)
    2200 ×  -5.5   27.88 →  25.59 g/s  (-8.22%, n=149/4267)
    1200 × -10.0    5.78 →   5.32 g/s  (-8.10%, n=314/2740)
    2200 ×  -5.0   29.63 →  27.28 g/s  (-7.92%, n=222/4800)
    2200 ×  -4.5   31.18 →  29.45 g/s  (-5.53%, n=128/3623)
    2200 ×  -8.0   18.14 →  17.17 g/s  (-5.33%, n=308/6869)
    2200 ×  -8.5   16.03 →  15.40 g/s  (-3.93%, n=178/9866)
     800 ×  -8.5    5.40 →   5.20 g/s  (-3.60%, n=951/14418)
    3700 ×  -7.5   34.98 →  33.74 g/s  (-3.55%, n=35/346)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 66  mean|c|= 1.23%  median|c|= 1.34%  in_tol= 84.8%  max= 3.7%
    verdict: WIN — VE up + trim tighter


## ingest 2026-08-22 (rev 20.19c) auto-rollup (2026-11-21 17:50)

## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 291
  overlap (≥30 samples in each): 82
  cells with |Δ| ≥ 3%: 38

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    1200 ×  -9.5    5.48 →   6.41 g/s  (+16.86%, n=385/11660)
    3300 × -11.0    9.73 →  11.29 g/s  (+16.06%, n=291/1955)
    3000 × -11.0    8.81 →  10.13 g/s  (+14.89%, n=969/864)
    3700 × -11.0   11.01 →  12.09 g/s  (+9.78%, n=47/1602)
    2600 × -11.0    8.12 →   8.88 g/s  (+9.38%, n=2270/570)
     800 ×  -7.0    6.64 →   7.25 g/s  (+9.29%, n=238/388)
    1600 × -10.5    6.40 →   6.95 g/s  (+8.69%, n=536/1525)
    1600 × -10.0    6.84 →   7.34 g/s  (+7.27%, n=243/2877)
    1900 × -10.5    7.35 →   7.83 g/s  (+6.61%, n=384/6276)
    1600 ×  -6.5   13.91 →  14.82 g/s  (+6.53%, n=55/1725)

  Top VE LOSSES:
    2200 ×  -6.0   25.91 →  23.59 g/s  (-8.93%, n=58/4517)
    2200 ×  -5.5   27.88 →  25.43 g/s  (-8.81%, n=149/3565)
    2200 ×  -5.0   29.63 →  27.11 g/s  (-8.50%, n=222/3947)
    1200 × -10.5    5.56 →   5.11 g/s  (-7.94%, n=54/160)
    2200 ×  -4.5   31.18 →  29.43 g/s  (-5.59%, n=128/2859)
    2200 ×  -8.0   18.14 →  17.16 g/s  (-5.36%, n=308/6274)
    1200 × -10.0    5.78 →   5.50 g/s  (-4.96%, n=314/1912)
    2200 ×  -8.5   16.03 →  15.23 g/s  (-4.94%, n=178/8360)
    2200 ×  -9.0   13.71 →  13.12 g/s  (-4.30%, n=66/5742)
    3000 × -10.5   11.20 →  10.72 g/s  (-4.28%, n=321/10608)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 66  mean|c|= 1.20%  median|c|= 1.29%  in_tol= 83.3%  max= 3.4%
    verdict: WIN — VE up + trim tighter


## ingest 2026-08-14 (rev 20.19c) auto-rollup (2026-08-16 17:21)

## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 289
  overlap (≥30 samples in each): 82
  cells with |Δ| ≥ 3%: 38

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    1200 ×  -9.5    5.48 →   6.41 g/s  (+16.94%, n=385/11043)
    3300 × -11.0    9.73 →  11.25 g/s  (+15.72%, n=291/1631)
    3000 × -11.0    8.81 →  10.09 g/s  (+14.47%, n=969/700)
    3700 × -11.0   11.01 →  12.07 g/s  (+9.58%, n=47/1525)
     800 ×  -7.0    6.64 →   7.25 g/s  (+9.29%, n=238/388)
    1600 × -10.5    6.40 →   6.95 g/s  (+8.61%, n=536/1457)
    2600 × -11.0    8.12 →   8.82 g/s  (+8.61%, n=2270/439)
    1600 × -10.0    6.84 →   7.34 g/s  (+7.28%, n=243/2766)
    1900 × -10.5    7.35 →   7.82 g/s  (+6.51%, n=384/5788)
    1600 ×  -6.5   13.91 →  14.79 g/s  (+6.29%, n=55/1638)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   4.78 g/s  (-14.01%, n=54/97)
    2200 ×  -6.0   25.91 →  23.58 g/s  (-8.98%, n=58/4414)
    2200 ×  -5.5   27.88 →  25.44 g/s  (-8.76%, n=149/3497)
    2200 ×  -5.0   29.63 →  27.12 g/s  (-8.46%, n=222/3930)
    2200 ×  -4.5   31.18 →  29.44 g/s  (-5.59%, n=128/2856)
    2200 ×  -8.0   18.14 →  17.15 g/s  (-5.41%, n=308/6185)
    2200 ×  -8.5   16.03 →  15.23 g/s  (-4.94%, n=178/8046)
    3000 × -10.0   13.73 →  13.08 g/s  (-4.71%, n=135/1326)
    2200 ×  -9.0   13.71 →  13.10 g/s  (-4.46%, n=66/5518)
    1200 × -10.0    5.78 →   5.53 g/s  (-4.42%, n=314/1710)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 66  mean|c|= 1.17%  median|c|= 1.20%  in_tol= 83.3%  max= 3.5%
    verdict: WIN — VE up + trim tighter


## ingest 2026-08-08 (rev 20.19c) auto-rollup (2026-08-13 00:30)

## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 272
  overlap (≥30 samples in each): 82
  cells with |Δ| ≥ 3%: 33

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3300 × -11.0    9.73 →  11.24 g/s  (+15.53%, n=291/305)
    3000 × -11.0    8.81 →  10.17 g/s  (+15.43%, n=969/163)
    1200 ×  -9.5    5.48 →   6.05 g/s  (+10.41%, n=385/4268)
    3700 × -11.0   11.01 →  12.11 g/s  (+9.94%, n=47/493)
    1600 × -10.5    6.40 →   6.96 g/s  (+8.79%, n=536/806)
    1600 × -10.0    6.84 →   7.36 g/s  (+7.61%, n=243/2066)
    1900 × -10.5    7.35 →   7.85 g/s  (+6.85%, n=384/3627)
    2200 × -10.5    7.91 →   8.44 g/s  (+6.81%, n=181/10629)
    1600 ×  -6.5   13.91 →  14.84 g/s  (+6.62%, n=55/1416)
    2600 × -11.0    8.12 →   8.61 g/s  (+6.09%, n=2270/175)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   4.82 g/s  (-13.16%, n=54/45)
    2200 ×  -6.0   25.91 →  23.65 g/s  (-8.69%, n=58/2651)
    2200 ×  -5.5   27.88 →  25.57 g/s  (-8.31%, n=149/2016)
    2200 ×  -5.0   29.63 →  27.28 g/s  (-7.95%, n=222/2309)
    3000 × -10.0   13.73 →  12.87 g/s  (-6.24%, n=135/773)
    2200 ×  -8.0   18.14 →  17.09 g/s  (-5.74%, n=308/4307)
    2200 ×  -8.5   16.03 →  15.18 g/s  (-5.26%, n=178/6018)
    2200 ×  -4.5   31.18 →  29.70 g/s  (-4.75%, n=128/1890)
    2600 ×  -5.0   33.46 →  31.89 g/s  (-4.68%, n=206/1564)
    1200 × -10.0    5.78 →   5.51 g/s  (-4.66%, n=314/526)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 58  mean|c|= 1.28%  median|c|= 1.37%  in_tol= 77.6%  max= 4.9%
    verdict: WIN — VE up + trim tighter



## 2026-08-04 — log: logs/8-4 2 20.19c/8-4 2 20.19c.csv — rom: 20.19c  [HUMAN REVIEW]

Second drive of 8-4 (evening, hot). Bin md5 `92cae827` re-verified from disk = unchanged
from the anchor, same-rev drive, no re-diff. 72.7k samp / 48.5 min / 2 raw segments.
Era-2 logger cadence (full 25 Hz CL/OL, AFL, MPH, IAT). Hottest short drive in the
corpus by IAT median: 104 F med / 132.8 p95 / 147.2 max, ECT med 183 max 199.

**HEADLINE — the FLKC map is carrying learned retard in the 19c boost/timing band.**
This is the first log with real residency in 3900-4700 rpm x load 1.9-3.3 (10.5 s here
vs 1.9 s on 8-2, 5 samples in the tight 4000-4400 x 2.9-3.3 cell). What it reads there:

    FLKC by cell (min value seen, load bins 0.25 wide)
    rpm\load   1.50   1.75   2.00   2.25   2.50   2.75   3.00
      4000       .    -0.25  -0.75  -0.75  -0.75    .     -1.00
      4200       .      .    -0.75  -0.75  -0.75  -0.75   -1.00
      4400     -0.75  -0.75    .    -0.75  -0.75  -0.75   -1.00
      4600       .      .      .      .    -0.75    .       .

log_health counts 12 "decrements", but ALL 12 are cell TRAVERSAL, not learning:
they step 0.25 between CONSECUTIVE 40 ms samples (rows 55778->55779, 59471->59472,
67872->67873), and FBKC is 0.0 for the full 3 s before every one of them. The first
read (row 23657) jumps 0 -> -1.00 in one sample as rpm crosses 4200 at load 3.14, then
walks back to -0.75 and 0 as the cell moves — that is a map lookup, not a learn step.

So the retard was learned BEFORE this drive and we have no log of the learning event:
7-29, 8-2 and 8-4#1 all read flkc_min 0.0, but 8-2 only spent 1.9 s in the zone and
8-4#1 never made boost at all (mrp max 5.9). The learning sits somewhere in unlogged
driving since the 19c flash. **The zone overlaps 19c's own edits** — base timing
+0.35..+0.70 deg at 3700-4800 x load 1.9-2.83 (all four tables) and Target Boost
+2.0 psi at 3200-5600. Caveat before acting: logged load is PRE-comp and the timing
table axis is corrected load, so the overlap is approximate, not cell-exact.

**Boost — 19c's raised target is still untested.** No sustained WOT again. Longest
Throttle>=95% run is 0.08 s (2 samples, mrp ~0 = snap-throttle blips, not pulls).
All 9 boost events are part-throttle roll-ons at 33-55% throttle. Peak mrp 18.12 @
4756 rpm, 48% throttle, load 3.31, wgdc 75 (not pegged), knock-free. Made-vs-asked by
rpm bin (mrp - Trgt_Boost, median over mrp>7 samples): -9.3 at 3600, -7.0 at 3800,
-6.2 at 4000, **-2.5 at 4200, -1.1 at 4400, -1.9 at 4600, -2.3 at 4800**. Under target
everywhere, but at 40-50% throttle that measures the driver, not the tune. The +2 psi
19c target ask (~20 psi at 3200-5600) has still never been chased.

**Knock (backstop).** One FBKC onset, -1.4, 1.9 s, self-recovered, IAM 1.0 the whole
drive. Row 29099: 2735 rpm x load 1.01, IAT 106, 5th gear (MPH/RPM ~12.1), throttle
creeping 21->25%, mrp -2.0 (vacuum), at the CL->OL handoff (FFB steps 14.50 -> 13.48
two samples before the retard). Timing 17.5 -> 15.5.
**This is the second instance of the 8-2 class** — 8-2's lone event was 1779 rpm x
load 1.01, IAT 127, low-speed tip-in, -2.8. Common factors: load ~1.0, hot IAT (>=105),
light throttle, no boost. Different rpm, so it is not one cell; it is a light-load hot
band. Consistent with the A(IAT) +1.41 global give-back leaving too much advance on
the hot side at low load, and with FLKC being blind below load 1.25 (FBKC is sole
protection there). Two trivial events is not yet a case for pulling the give-back back
out, but it is now a pattern, not a one-off.
Zones: ghost 0.66/min (=this event), cusp 0.77/min (same event, low end of the chronic
0.4-5), rect 0.00 in 0.84 min residency.

**Fueling — the light-load band has gone LEAN, and it tracks heat.** Repo matched-band
trim -1.17 (vs 8-2 -0.78, 8-4#1 -0.78) — that summary hides the shape. Total trim
(AFL+AFC) by MAF-V cell, CL / MPH>20 / pedal>0:

    V      1.5    1.6    1.7    1.8    1.9    2.0    2.1    2.2    2.3    2.4
    8-4#2 +5.47  +4.69  +3.91  +0.78   0.0    0.0  -1.56  -2.34  -1.56  -1.56
    8-4#1   .    +1.56  +0.78   0.0   +0.78   0.0  -1.56  -3.13  -1.56  -1.56

Independent confirmation from the MAF-correction channel (weighted by sample):
V<=1.8 mean correction **+1.70%** on 8-4#2 vs **+0.87%** on 8-2 vs **-1.41%** on 8-4#1.
Whole-log MAF corr is the corpus best (mean -0.31%, mean|corr| 0.92%, vs 8-2's
-0.86/1.21) — the mid-band really is dialed; the error has moved to the ends.
The 8-4#1 vs 8-4#2 flip is same rev, same day, ~10 h apart, cool vs hot — which
*suggests* the light-load error is charge-temp driven rather than a MAF curve offset.
HUNCH, ~55%: 8-4#1 was a cold start (ECT 64 F) with unsettled learning, so the pair is
confounded and does not prove a temperature mechanism on its own. Needs a hot/cool pair
that are both settled.
Direction check: 19c cut MAF c13 (V1.395) by -3.0% to fix a 2-3% idle over-read. The
low-V band now wants fuel ADDED. That cut has at minimum been fully spent.

**Rest of the backstop is clean.** IDC peak 77.6%, 0 s over 85. MAF-V peak 4.04 (<4.8).
AVCS p95 20, max 28, no post-reflash lockout. Tip-in 64 events, med lean 8.13,
fbkc_follow 0 (vs 8-4#1's 2). Stutter 452 events. EGT min 27 ohms (hot, expected on
this drive). DFCO ~292 s (7298 fuel-cut samples), no resume knock.

**Verdict.**
- IMPROVED: whole-log MAF correction (corpus best); rect zone clean; IDC headroom;
  no knock under boost at 147 F peak IAT.
- DECLINED: light-load (V<=1.8) fueling has gone lean and grown vs 8-2; FLKC retard
  is present in the 4000-4600 boost band where 8-2 read zero (though thin 8-2 coverage
  means "grown" is not provable — "first properly measured" is the honest phrasing).
- NEXT: (1) a sustained held-WOT pull at heat, still the #1 open item and now doubly
  overdue — it is the only test of the 19c boost raise AND the only way to catch the
  FLKC zone learning live. (2) Decide whether the low-V MAF cut needs partial restore;
  hold until a settled cool log confirms the tilt is not purely thermal. (3) Watch the
  light-load hot FBKC class — two instances now.

**Ingest note (2026-08-06):** running `log_review_ingest.py --map --all` over the device
bridge is not viable — the bridge kills any command at 45 s and background/nohup does not
survive (each call is a fresh sandbox), and the kill truncated `stutter_events.csv`
mid-write. Restored that file from HEAD and re-ingested 7-29, 8-2, 8-4, 8-4#2 with
per-log `--log` runs (idempotent, so this is lossless). **Use per-log ingest from the
bridge, never `--all`.** metrics_dashboard.html is no longer hand-built: added
`scripts/analysis/metrics_dashboard_data.py`, which regenerates the embedded `#data`
payload from the trends store and splices it back into the HTML.


## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 262
  overlap (≥30 samples in each): 82
  cells with |Δ| ≥ 3%: 31

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3000 × -11.0    8.81 →  10.25 g/s  (+16.27%, n=969/85)
    3300 × -11.0    9.73 →  11.29 g/s  (+16.07%, n=291/207)
    3700 × -11.0   11.01 →  12.39 g/s  (+12.51%, n=47/274)
    1200 ×  -9.5    5.48 →   6.08 g/s  (+10.99%, n=385/3803)
    1600 × -10.5    6.40 →   6.94 g/s  (+8.55%, n=536/746)
    2200 × -11.0    7.58 →   8.19 g/s  (+8.08%, n=408/120)
    1600 × -10.0    6.84 →   7.36 g/s  (+7.62%, n=243/2040)
    1900 × -10.5    7.35 →   7.89 g/s  (+7.37%, n=384/3334)
    2200 × -10.5    7.91 →   8.46 g/s  (+7.02%, n=181/10094)
    1600 ×  -6.5   13.91 →  14.84 g/s  (+6.62%, n=55/1416)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   5.02 g/s  (-9.59%, n=54/31)
    2200 ×  -6.0   25.91 →  23.61 g/s  (-8.86%, n=58/2572)
    2200 ×  -5.5   27.88 →  25.56 g/s  (-8.32%, n=149/1981)
    2200 ×  -5.0   29.63 →  27.23 g/s  (-8.10%, n=222/2254)
    3700 ×  -7.5   34.98 →  32.35 g/s  (-7.51%, n=35/73)
    3000 × -10.0   13.73 →  12.82 g/s  (-6.64%, n=135/679)
    2200 ×  -8.0   18.14 →  17.10 g/s  (-5.71%, n=308/4206)
    2200 ×  -8.5   16.03 →  15.15 g/s  (-5.46%, n=178/5808)
    2200 ×  -4.5   31.18 →  29.55 g/s  (-5.21%, n=128/1781)
    2600 ×  -5.0   33.46 →  31.74 g/s  (-5.15%, n=206/1472)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 58  mean|c|= 1.23%  median|c|= 1.29%  in_tol= 77.6%  max= 4.8%
    verdict: WIN — VE up + trim tighter


## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 262
  overlap (≥30 samples in each): 82
  cells with |Δ| ≥ 3%: 31

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3000 × -11.0    8.81 →  10.25 g/s  (+16.27%, n=969/85)
    3300 × -11.0    9.73 →  11.29 g/s  (+16.07%, n=291/207)
    3700 × -11.0   11.01 →  12.39 g/s  (+12.51%, n=47/274)
    1200 ×  -9.5    5.48 →   6.08 g/s  (+10.99%, n=385/3803)
    1600 × -10.5    6.40 →   6.94 g/s  (+8.55%, n=536/746)
    2200 × -11.0    7.58 →   8.19 g/s  (+8.08%, n=408/120)
    1600 × -10.0    6.84 →   7.36 g/s  (+7.62%, n=243/2040)
    1900 × -10.5    7.35 →   7.89 g/s  (+7.37%, n=384/3334)
    2200 × -10.5    7.91 →   8.46 g/s  (+7.02%, n=181/10094)
    1600 ×  -6.5   13.91 →  14.84 g/s  (+6.62%, n=55/1416)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   5.02 g/s  (-9.59%, n=54/31)
    2200 ×  -6.0   25.91 →  23.61 g/s  (-8.86%, n=58/2572)
    2200 ×  -5.5   27.88 →  25.56 g/s  (-8.32%, n=149/1981)
    2200 ×  -5.0   29.63 →  27.23 g/s  (-8.10%, n=222/2254)
    3700 ×  -7.5   34.98 →  32.35 g/s  (-7.51%, n=35/73)
    3000 × -10.0   13.73 →  12.82 g/s  (-6.64%, n=135/679)
    2200 ×  -8.0   18.14 →  17.10 g/s  (-5.71%, n=308/4206)
    2200 ×  -8.5   16.03 →  15.15 g/s  (-5.46%, n=178/5808)
    2200 ×  -4.5   31.18 →  29.55 g/s  (-5.21%, n=128/1781)
    2600 ×  -5.0   33.46 →  31.74 g/s  (-5.15%, n=206/1472)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 58  mean|c|= 1.23%  median|c|= 1.29%  in_tol= 77.6%  max= 4.8%
    verdict: WIN — VE up + trim tighter


## ingest 2026-08-04 (rev 20.19c) auto-rollup (2026-08-06 01:43)

## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 262
  overlap (≥30 samples in each): 82
  cells with |Δ| ≥ 3%: 31

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3000 × -11.0    8.81 →  10.25 g/s  (+16.27%, n=969/85)
    3300 × -11.0    9.73 →  11.29 g/s  (+16.07%, n=291/207)
    3700 × -11.0   11.01 →  12.39 g/s  (+12.51%, n=47/274)
    1200 ×  -9.5    5.48 →   6.08 g/s  (+10.99%, n=385/3803)
    1600 × -10.5    6.40 →   6.94 g/s  (+8.55%, n=536/746)
    2200 × -11.0    7.58 →   8.19 g/s  (+8.08%, n=408/120)
    1600 × -10.0    6.84 →   7.36 g/s  (+7.62%, n=243/2040)
    1900 × -10.5    7.35 →   7.89 g/s  (+7.37%, n=384/3334)
    2200 × -10.5    7.91 →   8.46 g/s  (+7.02%, n=181/10094)
    1600 ×  -6.5   13.91 →  14.84 g/s  (+6.62%, n=55/1416)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   5.02 g/s  (-9.59%, n=54/31)
    2200 ×  -6.0   25.91 →  23.61 g/s  (-8.86%, n=58/2572)
    2200 ×  -5.5   27.88 →  25.56 g/s  (-8.32%, n=149/1981)
    2200 ×  -5.0   29.63 →  27.23 g/s  (-8.10%, n=222/2254)
    3700 ×  -7.5   34.98 →  32.35 g/s  (-7.51%, n=35/73)
    3000 × -10.0   13.73 →  12.82 g/s  (-6.64%, n=135/679)
    2200 ×  -8.0   18.14 →  17.10 g/s  (-5.71%, n=308/4206)
    2200 ×  -8.5   16.03 →  15.15 g/s  (-5.46%, n=178/5808)
    2200 ×  -4.5   31.18 →  29.55 g/s  (-5.21%, n=128/1781)
    2600 ×  -5.0   33.46 →  31.74 g/s  (-5.15%, n=206/1472)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 58  mean|c|= 1.23%  median|c|= 1.29%  in_tol= 77.6%  max= 4.8%
    verdict: WIN — VE up + trim tighter


## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 252
  overlap (≥30 samples in each): 81
  cells with |Δ| ≥ 3%: 33

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3300 × -11.0    9.73 →  11.25 g/s  (+15.73%, n=291/172)
    3000 × -11.0    8.81 →  10.15 g/s  (+15.21%, n=969/76)
    1200 ×  -9.5    5.48 →   6.05 g/s  (+10.37%, n=385/3508)
    1600 × -10.5    6.40 →   6.94 g/s  (+8.52%, n=536/728)
    2200 × -11.0    7.58 →   8.19 g/s  (+8.08%, n=408/120)
    3700 × -11.0   11.01 →  11.86 g/s  (+7.69%, n=47/87)
    1600 × -10.0    6.84 →   7.33 g/s  (+7.12%, n=243/1785)
    1900 × -10.5    7.35 →   7.86 g/s  (+7.00%, n=384/2903)
    2600 ×  -0.5   47.37 →  50.60 g/s  (+6.80%, n=117/55)
    1600 ×  -6.5   13.91 →  14.82 g/s  (+6.53%, n=55/1139)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   5.02 g/s  (-9.68%, n=54/30)
    3000 × -10.0   13.73 →  12.53 g/s  (-8.77%, n=135/472)
    2200 ×  -6.0   25.91 →  23.67 g/s  (-8.63%, n=58/2062)
    2200 ×  -5.5   27.88 →  25.68 g/s  (-7.91%, n=149/1789)
    2200 ×  -5.0   29.63 →  27.35 g/s  (-7.68%, n=222/1909)
    3700 ×  -7.5   34.98 →  32.59 g/s  (-6.85%, n=35/47)
    2200 ×  -8.0   18.14 →  17.07 g/s  (-5.90%, n=308/3235)
    2200 ×  -8.5   16.03 →  15.10 g/s  (-5.79%, n=178/4242)
    2600 ×  -5.0   33.46 →  31.76 g/s  (-5.07%, n=206/990)
    2200 ×  -4.5   31.18 →  29.60 g/s  (-5.06%, n=128/1480)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 58  mean|c|= 1.30%  median|c|= 1.33%  in_tol= 79.3%  max= 4.9%
    verdict: WIN — VE up + trim tighter



## 2026-08-04 — log: logs/8-4 20.19c/8-4 20.19c.csv — rom: 20.19c

LOGGER-CONFIG log, not a rev change: bin md5 92cae827 verified unchanged from disk = same-rev drive, no re-diff. 64.9k samp / 43.3 min / 6 raw logs, cold start (ECT 64F) + suburban (peak thr 52%, peak mrp 5.9, no WOT). Purpose: first log with CL/OL at full 25 Hz — sampinterval decimation removed from CL/OL (60→1), AFL (5→1), MPH (2→1), IAT (20→1); ECT still 20, ATM/IAM still 60; base rate still 40 ms. Verified in-data (min change gaps 1 vs 8-2's 60/5/2/20). All CL/OL transition timing in pre-8-4 logs carries up to ±2.4 s slop; this log forward it's 40 ms.

**CL/OL shift (the target):**
- 171 OL episodes, med 1.6 s; **62% shorter than 2.4 s** — structurally invisible at the old cadence. Composition: 108 enrichment, 47 DFCO, 16 marginal flickers.
- **Flag→OL is RPM-transit, not a timer:** flip lands at 1965–3188 rpm (p10–p90, med 2543) regardless of when FFB went rich (onset med 1847 rpm); corr(lag, onset rpm) = −0.33. Every sustained (>1.5 s) rich command that never flipped started ≤2360 rpm; every never-flip with onset >2500 rpm was a short transient (med 0.32 s, max 1.16 s) that ended before the flag could respond. Consistent with the lowered per-gear CC180 gate (cl_ol_master disasm). Nominal "flag lag" from rich-onset: med 2.24 s, but that's rpm-climb time.
- **Flag→CL on exit is instant:** med 0.00 / p90 0.08 s after FFB returns ≥14.6 (165 re-entries). DFCO entry: flag flips med 0.4 s after IPW=0.
- **NEW — boundary chatter:** ~14 one-to-five-sample 8↔10 flickers at 22–25% thr × load 0.75–1.05 × 2300–3330 rpm, with logged FFB 14.0–14.7 the whole time (leaner than the 13.82 cc170 trigger — flag flips without FFB ever crossing it; blend/rounding at the boundary). Cosmetic so far; only mechanism touched is AFC freeze/unfreeze churn. Watch.
- **No lean cost at the shift:** 10/78 non-DFCO CL→OL shifts show wbo2>15.2 within 1 s (wb shifted 3), all ≤0.24 s, max 16.1, all at lift or tip-in edge. 7-18 "rich-not-lean handoff" conclusion holds at full rate.
- AFL (now full-rate) changed on 124 OL sample-pairs — most likely airflow-range bin changes (AFL stored per cc074 ranges), NOT learning-in-OL; log alone can't separate. Flagged, not concluded.

**Knock:** 1 event: 2.0 s, depth −1.4, 2944 rpm × load 1.25 (rect band), IAT 70 — post-DFCO-resume tip-in during a shift (APP +10, gear ratio moving) = known resume/shift class. Self-recovered, FLKC 0 whole log, IAM 1.0. Trivial.
**WOT:** none. 19c boost-raise (+2 psi target) still untested; boost barely exercised.
**MAF corr / fueling:** matched-band per-V-cell total trim med −1.56% (cells −0.78..−2.34, 1.8–2.5 V) vs 8-2's −0.78 = 1 LSB richer-learned on a cold-start city drive vs settled hot highway. Watch, not act.
**IDC:** peak 53.3%. **MAF-V:** max 3.54. **AVCS:** p95 20, no lockout. **Cliffs/stutter/VE:** not swept (focused review; log too mild to move them).

**Prior-flagged areas re-checked:**
- Fueling settled (punch #1): holds within 1 LSB of 8-2 (above).
- FLKC give-back zone: 0 FLKC, no regression.
- A(IAT) hot-side: NOT exercised (IAT max 108F).
- Rev-hang adder: not scored this log.

**New issues:**
- CL/OL boundary chatter zone (above) — cosmetic, watch for AFC churn effects.

**Staged for next session:**
- Held-WOT-at-heat pull remains THE open item (punch #2 + 19c boost/timing test + injector ceiling).
- Filter note: CL=8 gating now excludes sub-2.4 s OL flickers it used to silently include; cruise/steady-state metrics unaffected (steady-state filter already killed transients), but don't cross-compare raw CL-residency percentages pre/post 8-4.

## 2026-08-02 — log: logs/8-2 20.19c/8-2 20.19c.csv — rom: 20.19c  [HUMAN REVIEW]

Big HOT drive: 279.7k samp / 186.5 min, 10 raw logs / 10 seams (double-dip CLEAN). Bin md5 92cae827 unchanged since 7-29 = same-rev drive, no re-diff. IAT med 98.6 / p95 138 / max 152.6F, ECT max 210 = hottest sustained drive in the corpus. CL 84% / OL 14% / warmup 2%.

**Knock:** ONE ~3s FBKC event (74 samp, onset s194115) at 1779 rpm x load 1.01, IAT 127, slight vacuum (mrp -1.7), low-speed tip-in (AFC -8.6). Depth -2.8, self-recovered, no FLKC ratchet, IAM 1.0 whole drive. Zones: ghost 0 fires (4.5min res), cusp 0.41/min (2 onsets = this event, 4.9min res), rect 0 (2.4min res). Boost knock-free (0 FBKC in 50 hot-boost >120F samp).
**A(IAT) attribution:** same low-rpm/light-load cell, cool<95F = 18deg timing / 0 knock vs hot>120F = 15.5deg / 37 samp. The +1.41deg 20.19 A(IAT) give-back is the hot-side cost surfacing at LOW rpm (not the WOT case we were watching). Mild; watch recurrence. ~70% attribution.
**WOT:** 1 short Throttle>95 run (1.2s, no top-end). Boost hit at PART throttle: peak mrp 18.3 @ 4500rpm / 51% thr / load 3.30, UNDER target (18.8), wgdc 60 (not maxed), knock-free. Late spool = turbo char (target 16-20 thru 3000-4000, actual 5-12, catches ~4500). No overboost.
**Fueling:** SETTLED (not relearn). Cruise matched trim ~0 (AFL & AFC med 0.0, n=205k; by-MAF-V within +-1.6%). log_health total_trim_matched -0.78 vs 7-26/7-29 relearn -2.34. The 19b/19c MAF+comp cuts have landed.
**MAF corr:** mean -0.86% / mean|abs| 1.21% (87.6k samp) = tight.
**IDC:** peak 85.3% (0.12s >85) = no ceiling pressure (no sustained WOT). **MAF-V:** max 4.08 (<<4.8). **AVCS:** p95 20, no lockout; cruise-band swing ~18% of 28-36mph inband, consistent w/ prior, not a new regression.

**Prior-flagged areas re-checked:**
- Fueling residual (punch #1): RESOLVED on this settled log = matched trim neutral.
- 7-19 FLKC give-back zone 3200x0.90-1.35 (punch #4): CLOSED FAVORABLY = 2.8min residency, ZERO FLKC + ZERO FBKC. Give-back holds without knock cost on a hot drive.
- A(IAT) rollback hot test (punch #2): PARTIAL = hot boost roll-ons clean; one shallow low-rpm hot-cruise event. WOT-at-heat still untested (no sustained pull).
- Rev-hang adder (punch #3): exercised (multi-gear) but NOT conclusively scored = lift detector caught throttle-blip artifacts; needs dedicated shift-trough pass or seat read.
- Injector ceiling / top-end: still uncovered (IDC 85 peak, 11.5s >4500rpm, 36s >1.5 load).

**New issues:**
- A(IAT) hot-side low-rpm knock signature (1500-2000 x 0.6-1.0, IAT>120): new, mild (-2.8, self-corrected). Lever if it grows = A(IAT) hot-side taper (already named lever).

**Staged for next session:**
- Top-end + WOT-at-heat coverage gap persists = need a sustained held-WOT pull at high IAT to close punch #2 + exercise injector ceiling + the undecoded 19c boost tables (0xC0D/0xC12/0xC14, 0xD4773) under real boost.
- Decode the 19c boost tables before attributing any boost-table effect.

## ingest 2026-07-29 (rev 20.19c) auto-rollup (2026-08-02 21:14)

## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 247
  overlap (≥30 samples in each): 79
  cells with |Δ| ≥ 3%: 32

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3300 × -11.0    9.73 →  11.25 g/s  (+15.73%, n=291/172)
    3000 × -11.0    8.81 →  10.15 g/s  (+15.21%, n=969/76)
    1200 ×  -9.5    5.48 →   6.13 g/s  (+11.91%, n=385/1615)
    1600 × -10.5    6.40 →   6.97 g/s  (+8.94%, n=536/588)
    3700 × -11.0   11.01 →  11.86 g/s  (+7.69%, n=47/87)
    1600 × -10.0    6.84 →   7.34 g/s  (+7.34%, n=243/1420)
    1900 × -10.5    7.35 →   7.88 g/s  (+7.30%, n=384/2516)
    2600 ×  -0.5   47.37 →  50.66 g/s  (+6.94%, n=117/32)
    1600 ×  -6.5   13.91 →  14.87 g/s  (+6.90%, n=55/415)
    2200 × -11.0    7.58 →   8.04 g/s  (+6.12%, n=408/35)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   5.02 g/s  (-9.68%, n=54/30)
    2200 ×  -6.0   25.91 →  23.63 g/s  (-8.80%, n=58/1830)
    3000 × -10.0   13.73 →  12.52 g/s  (-8.79%, n=135/385)
    2200 ×  -5.5   27.88 →  25.53 g/s  (-8.44%, n=149/1630)
    2200 ×  -5.0   29.63 →  27.16 g/s  (-8.32%, n=222/1709)
    2200 ×  -8.5   16.03 →  15.01 g/s  (-6.31%, n=178/3777)
    2200 ×  -8.0   18.14 →  17.00 g/s  (-6.27%, n=308/2291)
    2200 ×  -4.5   31.18 →  29.52 g/s  (-5.31%, n=128/1412)
    2600 ×  -5.0   33.46 →  31.77 g/s  (-5.05%, n=206/881)
    2200 ×  -9.5   12.04 →  11.43 g/s  (-5.01%, n=116/2703)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 57  mean|c|= 1.21%  median|c|= 1.15%  in_tol= 75.4%  max= 4.8%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ingest 2026-08-02 (rev 20.19c) auto-rollup (2026-08-02 21:13)

## VE proxy: 20.19c vs 20.19b
  cells with data — 20.19b: 124, 20.19c: 247
  overlap (≥30 samples in each): 79
  cells with |Δ| ≥ 3%: 31

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19b → 20.19c):
    3300 × -11.0    9.73 →  11.25 g/s  (+15.73%, n=291/172)
    3000 × -11.0    8.81 →  10.15 g/s  (+15.21%, n=969/76)
    1200 ×  -9.5    5.48 →   6.18 g/s  (+12.69%, n=385/1479)
    1600 × -10.5    6.40 →   6.99 g/s  (+9.28%, n=536/450)
    3700 × -11.0   11.01 →  11.89 g/s  (+8.01%, n=47/64)
    1600 × -10.0    6.84 →   7.35 g/s  (+7.46%, n=243/1261)
    1900 × -10.5    7.35 →   7.88 g/s  (+7.32%, n=384/2454)
    1600 ×  -6.5   13.91 →  14.89 g/s  (+7.04%, n=55/346)
    2600 ×  -0.5   47.37 →  50.66 g/s  (+6.94%, n=117/32)
    2200 × -11.0    7.58 →   8.04 g/s  (+6.12%, n=408/35)

  Top VE LOSSES:
    1200 × -10.5    5.56 →   5.02 g/s  (-9.68%, n=54/30)
    2200 ×  -6.0   25.91 →  23.54 g/s  (-9.13%, n=58/1687)
    3000 × -10.0   13.73 →  12.52 g/s  (-8.79%, n=135/385)
    2200 ×  -5.5   27.88 →  25.44 g/s  (-8.75%, n=149/1401)
    2200 ×  -5.0   29.63 →  27.09 g/s  (-8.57%, n=222/1561)
    2200 ×  -8.5   16.03 →  14.95 g/s  (-6.68%, n=178/3262)
    2200 ×  -8.0   18.14 →  16.99 g/s  (-6.30%, n=308/1996)
    2200 ×  -4.5   31.18 →  29.43 g/s  (-5.60%, n=128/1323)
    2200 ×  -9.5   12.04 →  11.41 g/s  (-5.18%, n=116/2453)
    2200 ×  -9.0   13.71 →  13.02 g/s  (-5.04%, n=66/3012)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
             20.19c: cells= 57  mean|c|= 1.19%  median|c|= 1.08%  in_tol= 75.4%  max= 5.1%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ingest 2026-07-26 (rev 20.19b) auto-rollup (2026-07-26 16:29)

## VE proxy: 20.19b vs 20.19
  cells with data — 20.19: 270, 20.19b: 124
  overlap (≥30 samples in each): 77
  cells with |Δ| ≥ 3%: 47

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.19 → 20.19b):
    1200 × -10.0    4.42 →   5.78 g/s  (+30.94%, n=2186/314)
    1200 × -10.5    4.37 →   5.56 g/s  (+27.05%, n=159/54)
    3300 × -11.0    8.74 →   9.73 g/s  (+11.22%, n=932/291)
    3000 × -10.5   10.18 →  11.20 g/s  (+10.05%, n=651/321)
    3700 ×  -7.5   32.39 →  34.98 g/s  (+8.01%, n=292/35)
    2600 × -11.0    7.74 →   8.12 g/s  (+4.85%, n=1273/2270)
    2200 ×  -8.0   17.40 →  18.14 g/s  (+4.23%, n=438/308)
    2200 × -11.0    7.28 →   7.58 g/s  (+4.15%, n=388/408)
    2200 ×  -5.0   28.46 →  29.63 g/s  (+4.09%, n=74/222)
     800 ×  -8.0    5.45 →   5.67 g/s  (+3.96%, n=858/3628)

  Top VE LOSSES:
    1200 ×  -9.5    6.89 →   5.48 g/s  (-20.44%, n=3210/385)
    1900 ×  -9.5   10.62 →   9.07 g/s  (-14.54%, n=368/89)
     800 ×  -9.0    4.64 →   4.00 g/s  (-13.66%, n=666/13853)
     800 × -10.0    4.01 →   3.64 g/s  (-9.11%, n=4415/297)
    2200 × -10.5    8.65 →   7.91 g/s  (-8.63%, n=475/181)
    1600 ×  -8.5   11.08 →  10.19 g/s  (-8.03%, n=354/349)
    1600 ×  -6.5   14.99 →  13.91 g/s  (-7.16%, n=178/55)
    1900 × -10.0    8.99 →   8.36 g/s  (-6.95%, n=245/62)
    2600 ×  -0.0   52.28 →  48.68 g/s  (-6.89%, n=40/102)
    2600 ×  -0.5   50.74 →  47.37 g/s  (-6.63%, n=89/117)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.19: cells= 53  mean|c|= 1.21%  median|c|= 1.09%  in_tol= 67.9%  max= 3.0%
             20.19b: cells= 39  mean|c|= 2.05%  median|c|= 1.92%  in_tol= 51.3%  max= 6.3%
    verdict: LOSS — VE down + trim worse


## 2026-07-19 — log: logs/7-19 20.19/7-19 20.19.csv — rom: 20.19

FIRST 20.19 log (flashed+driven). 234,494 samp / 156.3 min, warm-HOT highway (IAT med 86 / max 154, ECT max 205). Bin md5 8278a9b3 (drifted from 362bb112 in notes — rebuilt, ADDED an A(IAT) edit). Changeset vs 20.18a re-verified 273B/8 clusters: base timing all-4 (0.94 +0.35-0.70, 1.44 -0.35..-1.05, 1.20 ~flat) + KCA Cruise+NC (1.20 +0.70 @2200+, 1.44/1.67 +0.70 & 1.90 +0.35 @4000+) + Timing Comp A(IAT) idx5-15 thermal retard rolled back +1.41 UNIFORM 50-230F (~20.8) + checksum; AVCS carve/MAF/Target Boost byte-identical. Driven-bin confirmed via dip timing signature +2-3 vs 18a; method validated (reproduces 7-18 stored exactly).

**Target (dip give-back): LANDED.** Cruise dip timing (2600-3300x0.94) 17.0->19.0 @80-100F, 17.5->20.5 @60-80F. Spool bought back: post_dfco attainment 0.774 / peak mrp 13.0 (highest recent, vs 18a 0.39-0.58); scorecard mean_peak_mrp +1.23, target_attainment +0.068 vs prior.

**Knock:** 24 fires, 0 deep, fbkc_min -2.8 (lone 1603rpm x1.12 part-throttle on the steepened 0.94->1.20 boundary; cusp). FIRST FLKC learning since carve: flkc_min -1.0, 39 decrements, cells 3200rpm x {0.90,1.05,1.20,1.35} all -1.0 (give-back + boundary) + secondary 3200-3600 x1.95-3.00 (A(IAT) +1.41 offset the 1.44 base pull). IAM 1.0. Zones: rect 0.721/min (min -1.4), cusp 0.894 (min -2.8), ghost 0.502 (min -1.4).

**WOT:** 0 qualifying pulls (Throttle>90 & mrp>8 = 0 samp). Boost brief blips (mrp>15 0.35min, IAT max 106). No top-end (RPM max 5742). => A(IAT) GLOBAL rollback UNTESTED at its real risk (WOT/high-IAT).

**MAF corr:** 178 cells; OL boost-rich 3.2-3.6V -4.95% (vs 18a -6.32); maf_corr_mean_abs 1.21%.

**Cliffs:** 0.94->1.20 base cliff STEEPENED by the 0.94 give-back: -5.98->-6.68 @1900, -5.62->-6.33 @2200. Fires cluster at 1.20-col boundary (0.94/1.20/1.44 = 8/9/6).

**Stutter:** 639 events ingested; dashboard clusters 0; stutter_signature 1.011/min (-0.722 vs prior). No regression.

**VE:** 76 cells |d|>=3% vs 18a; top gains low-mrp cruise (1200x-7.0 +13.6%, 2600x-10.5 +9.3%, 2200x-10.0 +8.9%) — more timing -> more airflow at matched cruise.

**Prior-flagged re-checked:**
- Cruise total trim (WATCH1): matched 0.0 — holds, no regression.
- IDC ceiling (WATCH2): 104.3% peak (up from 100.5), 3.04s>85% @4746/load3.68/65%thr — injector limiter, structural, ticked up.
- AVCS carve: byte-identical preserved; cruise osc 0.19% — no regression.
- OL boost-rich: -4.95% — persists ~stable.

**New issues:**
- First FLKC learning since carve at 3200x0.90-1.35 (give-back + steepened cliff); modest (-1.0, IAM 1.0) but real.
- A(IAT) global +1.41 rollback unvalidated at WOT/high-IAT (0 WOT pulls this log).
- Confound: base+KCA+A(IAT) moved together — no single-variable attribution.

**Staged for next session:**
- Hot WOT pulls (3rd/4th to redline, IAT up) to clear the A(IAT) rollback — PRIORITY.
- Decide 3000-3300x0.94: trim ~0.35 (one step) or accept -1.0 FLKC.
- Option: reshape 1.20-col base to flatten the 0.94->1.20 cliff instead of the 0.94 raise.


## ingest 2026-07-19 (rev 20.19) auto-rollup (2026-07-20 10:43)

## VE proxy: 20.19 vs 20.18a
  cells with data — 20.18a: 339, 20.19: 270
  overlap (≥30 samples in each): 177
  cells with |Δ| ≥ 3%: 76

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.18a → 20.19):
    1200 ×  -7.0   11.48 →  13.04 g/s  (+13.62%, n=133/33)
    2600 × -10.5    9.53 →  10.42 g/s  (+9.32%, n=6684/516)
    2200 × -10.0    9.61 →  10.47 g/s  (+8.92%, n=2400/409)
    1200 ×  -9.5    6.35 →   6.89 g/s  (+8.59%, n=6188/3210)
    1900 ×  -7.0   16.96 →  18.22 g/s  (+7.38%, n=319/115)
    2200 × -10.5    8.07 →   8.65 g/s  (+7.18%, n=6981/475)
    1900 ×  -8.0   13.85 →  14.83 g/s  (+7.07%, n=556/36)
    2200 ×  -1.5   39.95 →  42.77 g/s  (+7.06%, n=795/164)
    1600 ×  -9.5    8.07 →   8.62 g/s  (+6.78%, n=1324/266)
    1900 ×  -9.0   11.28 →  12.04 g/s  (+6.69%, n=656/133)

  Top VE LOSSES:
    1200 × -10.0    5.57 →   4.42 g/s  (-20.67%, n=692/2186)
    1200 × -10.5    5.27 →   4.37 g/s  (-16.96%, n=163/159)
    3300 × -11.5    8.97 →   7.75 g/s  (-13.57%, n=842/1422)
    3700 × -11.5    9.45 →   8.31 g/s  (-12.04%, n=848/155)
    3000 × -11.5    8.59 →   7.59 g/s  (-11.56%, n=558/1992)
    2200 ×  -3.5   34.02 →  30.76 g/s  (-9.58%, n=1542/97)
    2600 × -11.5    7.79 →   7.06 g/s  (-9.38%, n=211/1242)
    3300 × -11.0    9.60 →   8.74 g/s  (-8.88%, n=3510/932)
    3700 ×  -7.5   34.69 →  32.39 g/s  (-6.64%, n=401/292)
    2200 ×  -2.5   36.03 →  33.80 g/s  (-6.20%, n=968/84)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.18a: cells= 64  mean|c|= 1.17%  median|c|= 1.45%  in_tol= 87.5%  max= 4.3%
              20.19: cells= 53  mean|c|= 1.21%  median|c|= 1.09%  in_tol= 67.9%  max= 3.0%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)



## 2026-07-18 — log: 7-18 20.18a/7-18 20.18a.csv — rom: 20.18a

*(Cleaned: raw log0001–04 were byte-identical re-copies of 7-17#2 from an uncleared SD card; combined rebuilt from log0005–11 only. 244,278 samp / 162.9 min, 7 segs, IAT med 86 / cruise 79 MODERATE. Biggest load coverage yet on 20.18a — 23 boost events to 22.5 psi.)*

**HEADLINE — AVCS carve HOLDS UNDER LOAD (win confirmed).** The decisive under-load test the carve was missing (7-15/16 around-town; 7-17#2 had one 17.8 psi pull). 23 boost events ≥12 psi to a 22.5 psi peak, ALL knock-free bar a single −1.4 floor tick (log0006 @19.3 psi). Carve-zone rect: 5 first-instance onsets / 9.76 min = 0.51/min — MOST rect residency of any single log at the LOWEST rate. Pooled 20.18a rect now 0.68 onsets/min (10/14.73 min, 5 logs) vs 20.18 1.97 (6-21) / 3.41 (7-12). Cam is a real knock lever, not noise → carve is a keeper; stop carving.

**Knock:** 28 first-instance onsets, ALL at the −1.4 trivial floor (min FBKC −1.4), deep=0, FLKC decrements=0, IAM 1.0 driving (min 0.0 = 7 key-on inits). Zone onsets/min: rect 0.51, cusp 0.62, ghost 0.53.
**WOT:** boost is roll-on style (partial throttle, tall gears), not dyno WOT — only 1 throttle≥95% qualifying pull, 23 events ≥12 psi on pressure. knock-during 1 (−1.4). IDC peak 100.5% (OVER static), 2.5 s >85%, at 4858 rpm / 20 psi / 51% throttle — injector ceiling. MAF-V max 4.32 (<4.8).
**MAF corr:** matched-point cruise trim 0.0 (median-of-cells) at cruise-IAT 79. Boost-onset 3.2–3.6 V still −6.18% (OL rich, MAF over-read).
**Cliffs:** AVCS cruise osc 13.3% (range≥10°/1 s) — in-band with pre-carve 20.18 (9.8–12.7% same method); no carve-induced cliff.
**Stutter:** 1069 signal-side events (20G cusp character; not re-litigated).
**VE:** vs 20.18 — 62 cells |Δ|≥3%; gains at 3700 rpm deep-vacuum, losses 1200–2600 low-mrp; trim tighter (in-tol 69.6→87.5%). Consistent with the carve trimming low-end VE (the priced pedal cost).

**Prior-flagged areas re-checked:**
- WATCH #1 cruise total trim → RESOLVED, real not heat. Matched-trim walk −1.95 (7-15) → −1.95 (7-16) → −0.78 (7-17#1) → 0.0 (7-17#2) → 0.0 (7-18). 7-18 is moderate (cruise 79 ≈ 7-16's 77) yet 0.0 vs 7-16's −1.95 → not heat. Read as post-7-14-reflash AFL re-learning settling. Residual −2.34 at the 2.2 V cell.
- WATCH #2 IDC ceiling → CONFIRMED 100.5% over static; injector swap remains the top-end gate.
- AVCS cruise oscillation → NON-regression (same band as 20.18).
- boost-onset OL rich (3.2–3.6 V) → still present −6.18% (7-12 −5.2, 7-16 −4.6); folds into injector-swap MAF rescale.

**New issues:** none. No top-end (>6000 rpm) coverage — RPM capped 5500.

**Staged for next session:**
- Carve is a keeper → decide the fold-forward: rebase the queued 20.19 AVCS 12-cell edit (built vs 20.18) onto the 20.18a carve baseline before flashing.
- Injector swap is now the single gate on top-end AND the OL boost rich bias.
- Optional: one moderate-temp log with a deliberate pull to redline to formally close 20.18a's top end (injector ceiling caps the payoff).

---
## 2026-07-17 — log: 7-17 2 20.18a/7-17 2 20.18a.csv — rom: 20.18a

*(2nd drive of the day. 116,639 samp / 77.8 min, WARM IAT med 93 / max 138, 45.1% >50 mph. This session's raw log0001–04 were later mistakenly re-copied into the 7-18 folder and de-duped there; this is the canonical scoring.)*

**Knock:** 5 first-instance onsets, ALL −1.4, deep=0, FLKC 0, IAM 1.0. Cleanest carve log at the time — includes a knock-free 17.8 psi / 4846 rpm pull (first substantial 20.18a load).
**WOT:** 1 qualifying pull (17.8 psi), knock-during 0. IDC 85.0% on the pull. MAF-V max 4.10.
**MAF corr:** matched-trim 0.0 — but HOT (IAT 93); heat-vs-relaxation unresolved here (later settled by 7-18).
**Cliffs:** AVCS cruise osc ~9.5% (same method), in-band with 20.18.
**Stutter:** 504 events.
**VE:** vs 20.18 — trim in-tol 83.1%; mixed.

**Prior-flagged areas re-checked:**
- Cruise total trim → moved to 0.0 but hot; flagged for a moderate-temp confirm (delivered 7-18).
- Carve knock-drop → holding; first real boost pull knock-free.

**New issues:** none.

**Staged for next session:** moderate-temp log to disambiguate the trim relaxation (done 7-18).

---
## 2026-07-17 — log: 7-17 20.18a/7-17 20.18a.csv — rom: 20.18a

*(1st drive of the day, first 20.18a highway log. 148,050 samp / 98.7 min, IAT med 84, 30.6% >50 mph.)*

**Knock:** 9 first-instance onsets, 1 deep (−4.2) — the ONLY deep event across all five 20.18a logs. TRACED as a 2nd-gear tip-in @16 mph during the AVCS 0→12° ramp (lean tip-in + cam-transit), NOT steady carve knock. Rest at the −1.4 floor. FLKC 0, IAM 1.0.
**WOT:** 1 pull detected, no qualifying ≥7 psi shortlist pull (no real boost coverage). IDC max 58.9%. MAF-V 3.6.
**MAF corr:** matched-trim −0.78 (cell-coverage read; flat −1.6/−2.3 at high-n 2.0–2.4 V cells).
**Cliffs:** AVCS cruise osc in-band with 20.18.
**Stutter:** 880 events.
**VE:** vs 20.18 — trim in-tol 87.5%.

**Prior-flagged areas re-checked:**
- Carve knock-drop → clean (the single deep is a traced tip-in, not carve).
- Cruise trim → −0.78, still relaxing from the chronic −1.56.

**New issues:** none (the −4.2 tip-in is characterized, not a new open item).

**Staged for next session:** more highway/boost coverage to load the carve (delivered 7-17#2 + 7-18).

## ingest 2026-07-18 (rev 20.18a) auto-rollup (2026-07-18 17:34)

## VE proxy: 20.18a vs 20.18
  cells with data — 20.18: 318, 20.18a: 339
  overlap (≥30 samples in each): 221
  cells with |Δ| ≥ 3%: 62

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.18 → 20.18a):
    3700 × -10.5   13.18 →  15.87 g/s  (+20.36%, n=65/185)
    3700 × -10.0   17.23 →  18.99 g/s  (+10.20%, n=49/87)
    3700 × -11.0    9.84 →  10.84 g/s  (+10.11%, n=219/617)
     800 ×  -7.5    5.93 →   6.45 g/s  (+8.72%, n=6511/1092)
    3700 ×  -7.5   32.19 →  34.69 g/s  (+7.75%, n=448/401)
    4400 × -11.5   13.64 →  14.46 g/s  (+6.00%, n=473/120)
    3700 ×  -7.0   34.22 →  36.06 g/s  (+5.36%, n=740/378)
    3700 ×  -9.0   22.50 →  23.61 g/s  (+4.92%, n=181/223)
    3700 ×  -9.5   20.24 →  21.23 g/s  (+4.88%, n=170/206)
    1900 × -10.0    8.24 →   8.61 g/s  (+4.51%, n=2357/1522)

  Top VE LOSSES:
    2600 × -11.5    9.00 →   7.79 g/s  (-13.46%, n=163/211)
    1900 × -11.0    7.41 →   6.61 g/s  (-10.81%, n=335/484)
    1200 ×  -7.5   10.31 →   9.33 g/s  (-9.50%, n=327/454)
    1600 ×  -9.0    9.49 →   8.73 g/s  (-7.91%, n=1782/3818)
    1600 ×  -9.5    8.73 →   8.07 g/s  (-7.51%, n=983/1324)
    1200 ×  -7.0   12.40 →  11.48 g/s  (-7.40%, n=195/133)
    2600 ×  +3.5   71.39 →  66.61 g/s  (-6.69%, n=54/59)
    3700 × -11.5   10.13 →   9.45 g/s  (-6.65%, n=1101/848)
    1200 ×  -6.0   14.66 →  13.73 g/s  (-6.31%, n=66/141)
    1900 ×  -8.0   14.64 →  13.85 g/s  (-5.44%, n=302/556)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.18: cells= 69  mean|c|= 1.62%  median|c|= 1.75%  in_tol= 69.6%  max= 3.3%
             20.18a: cells= 64  mean|c|= 1.17%  median|c|= 1.45%  in_tol= 87.5%  max= 4.3%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ingest 2026-07-17 (rev 20.18a) auto-rollup (2026-07-18 17:34)

## VE proxy: 20.18a vs 20.18
  cells with data — 20.18: 318, 20.18a: 258
  overlap (≥30 samples in each): 197
  cells with |Δ| ≥ 3%: 63

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.18 → 20.18a):
    3700 × -10.5   13.18 →  15.45 g/s  (+17.23%, n=65/151)
    3700 × -11.0    9.84 →  11.39 g/s  (+15.73%, n=219/323)
     800 ×  -7.5    5.93 →   6.46 g/s  (+8.93%, n=6511/1067)
    3700 × -10.0   17.23 →  18.53 g/s  (+7.51%, n=49/61)
    3300 × -11.0    9.38 →   9.91 g/s  (+5.70%, n=4785/1488)
    1900 ×  -6.5   18.13 →  19.01 g/s  (+4.81%, n=185/286)
    3300 × -10.5   11.64 →  12.17 g/s  (+4.54%, n=900/701)
    1900 × -10.0    8.24 →   8.59 g/s  (+4.29%, n=2357/1089)
    1900 ×  -4.5   24.02 →  24.87 g/s  (+3.54%, n=253/155)
    3700 ×  -7.5   32.19 →  33.32 g/s  (+3.49%, n=448/133)

  Top VE LOSSES:
    1900 × -11.0    7.41 →   6.18 g/s  (-16.65%, n=335/290)
    2600 × -11.5    9.00 →   7.79 g/s  (-13.46%, n=163/211)
    2600 ×  +4.0   72.15 →  64.64 g/s  (-10.41%, n=87/57)
    1200 ×  -7.5   10.31 →   9.29 g/s  (-9.92%, n=327/448)
    1600 ×  -9.5    8.73 →   7.98 g/s  (-8.53%, n=983/1013)
    3700 ×  -1.5   64.28 →  58.86 g/s  (-8.43%, n=1299/405)
    1200 × -10.5    5.51 →   5.05 g/s  (-8.42%, n=460/101)
    1600 ×  -9.0    9.49 →   8.72 g/s  (-8.03%, n=1782/3705)
    2600 ×  +3.0   63.76 →  58.85 g/s  (-7.70%, n=73/35)
    1200 ×  -7.0   12.40 →  11.48 g/s  (-7.40%, n=195/133)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.18: cells= 69  mean|c|= 1.62%  median|c|= 1.75%  in_tol= 69.6%  max= 3.3%
             20.18a: cells= 59  mean|c|= 1.63%  median|c|= 1.76%  in_tol= 83.1%  max= 3.5%
    verdict: LOSS — VE down + trim worse


## ingest 2026-07-17 (rev 20.18a) auto-rollup (2026-07-18 17:34)

## VE proxy: 20.18a vs 20.18
  cells with data — 20.18: 318, 20.18a: 234
  overlap (≥30 samples in each): 179
  cells with |Δ| ≥ 3%: 63

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.18 → 20.18a):
    3700 × -10.5   13.18 →  15.25 g/s  (+15.72%, n=65/115)
    3700 × -11.0    9.84 →  11.30 g/s  (+14.76%, n=219/277)
     800 ×  -7.5    5.93 →   6.60 g/s  (+11.19%, n=6511/686)
    1900 × -10.0    8.24 →   8.84 g/s  (+7.40%, n=2357/422)
    3700 × -10.0   17.23 →  18.49 g/s  (+7.28%, n=49/58)
    3300 × -11.0    9.38 →   9.98 g/s  (+6.47%, n=4785/1331)
    1900 ×  -6.5   18.13 →  19.27 g/s  (+6.24%, n=185/222)
    1900 ×  -4.5   24.02 →  25.39 g/s  (+5.70%, n=253/58)
    1200 ×  -9.5    6.30 →   6.64 g/s  (+5.33%, n=5211/4305)
    2600 × -10.5    9.30 →   9.72 g/s  (+4.49%, n=10301/2959)

  Top VE LOSSES:
    1900 × -11.0    7.41 →   6.03 g/s  (-18.66%, n=335/250)
    2600 × -11.5    9.00 →   7.79 g/s  (-13.46%, n=163/211)
    2600 ×  +4.0   72.15 →  64.64 g/s  (-10.41%, n=87/57)
    1200 ×  -7.5   10.31 →   9.29 g/s  (-9.93%, n=327/447)
    1600 ×  -9.5    8.73 →   7.99 g/s  (-8.49%, n=983/792)
    1600 ×  -9.0    9.49 →   8.73 g/s  (-8.00%, n=1782/3661)
    2600 ×  +3.0   63.76 →  58.85 g/s  (-7.70%, n=73/35)
    1200 ×  -7.0   12.40 →  11.52 g/s  (-7.04%, n=195/130)
    2600 ×  +2.5   61.17 →  57.04 g/s  (-6.76%, n=176/57)
    1200 ×  -6.0   14.66 →  13.71 g/s  (-6.49%, n=66/139)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.18: cells= 69  mean|c|= 1.62%  median|c|= 1.75%  in_tol= 69.6%  max= 3.3%
             20.18a: cells= 54  mean|c|= 1.57%  median|c|= 1.32%  in_tol= 72.2%  max= 4.6%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)



## 2026-07-16 — log: 7-16 20.18a/7-16 20.18a.csv — rom: 20.18a (carve log #2, cool day)

**Setup verified:** bin md5 fb5807e4… matches 7-15 anchor (no re-flash). Driven-bin confirmed
from log: steady carve-core cam med **10.0°** (n=794, 1900–3400 × L 1.1–1.3), on the 18a
targets (10–11.75°). No lockout (whole-log avcs p95 20, max 27).

**Log:** 2 segments 9.5 h apart (10.6 + 7.5 min = 18.1 min). **Coolest 20.x comparator yet:
IAT med 77 / p95 82 / max 90°F** (7-15: 88–106; 7-12: 97). ATM 14.22. No boost (peak mrp 8.3),
no WOT (thr max 53%), MPH max 65. 79.7% CL. Combined CSV integrity checked (full precision,
src/seam intact, 15971+11236 rows match raws).

**Knock (carve test, still interim):** 2 fires whole-log, both **−1.4 trivial onsets**, zero
deep, FLKC 0, IAM 1.0.
- s10564 (log0001 t=433): 2272 × L1.00, **5th gear** (RPM/MPH 39.3) 58 mph gentle roll-in
  (APP 13→18 over 7 s, no DFCO prior 8 s), cam mid-transit 13° — ghost/cusp fire, first
  in-zone fire under carved cam. The substrate signature, at trivial depth.
- s20110 (log0002 t=34641): 2937 × L1.08, 2.8 s after IPW=0 exit during a shift —
  DFCO-resume family. This is the rect fire.
- **Pooled carve (7-15 + 7-16): rect 1.54 min residency, 1 onset (0.65/min) vs baselines 1.97
  (6-21) / 3.41 (7-12) onsets/min → P(≤1) = 0.19 / 0.03. Ghost 2.12 min, 1 onset (0.47/min)
  → P = 0.19 / 0.02. Cusp 3 onsets/1.89 min (1.59/min) — flat vs baselines.** Depth: 49.6
  pooled carve minutes, FBKC min −1.4 anywhere, 0 deep vs baseline 0.044 deep/min → P(0) = 0.11.
  Tip-in FBKC-follow: 0/79 pooled vs 2.6–4.1% baseline → P(0) ≈ 0.09.
- **CONFOUND: this log is 11–20°F cooler than every baseline** — cool days knock less, so 7-16
  adds direction but weak attribution. All 4 carve-era fires are exactly −1.4, all
  roll-in/DFCO-adjacent, all in carved rows: trivial-fire floor persists under mild cam
  (noise-hypothesis-consistent), while depth and steady in-zone fires are so far absent.
  **Verdict unchanged: leans knock-drop, not callable. Decisive log = weekend highway/5th-gear.**

*(2027-01-01: the later 20.18a drives do not repeat this pedal cost; about 0.3 points, corrections item 611.)*

**Pedal cost (Dean's question: "same power but more accelerator?") — YES, measured:** matched
RPM×MAF cells (same air = same power), steady, 1000–3400 band, n≥30 both sides:
- **Carved cells (implied L≥1.05): APP +1.5 to +5.9 points** (7-16 vs 7-12: +2.0 wtd, worst
  cells +2.4 to +3.5; 7-15 vs baselines: +4.3 to +5.9 on 4–5 thin cells). Throttle plate
  +0.9 to +5.4 same pattern.
- **Control cells (L<0.95, table untouched): −0.1 to +0.6** — flat. The cell split is clean
  attribution; weather can't produce it.
- Inverse view: MAF at matched RPM×APP −1.3 to −5.7% wtd in-band. 7-16's cool dense air
  (~+3.7% density vs 7-12) should push airflow UP at matched throttle, so if anything these
  understate the carve cost. Same story as 7-15's −1 to −3% at matched pedal, now with a
  control band. Practical size: ~2–4 pedal points on a 25–30% pedal ≈ ~10% more pedal travel
  in the 2500–3200 roll-on band. Peak power path (L≥1.5, WOT) untouched by the carve.

**Backstop sweep:**
- Steady-CL-cruise TOTAL trim **−1.56** (n=6.4k; AFL −0.78 flat across thirds, AFC 0) — holds
  7-15's improvement vs 7-12's −2.34. (−3.91 at segment ends is standstill idle-range cell.)
- 3.2–3.6 V corr **−4.6%** (n=87) — the 20.18 boost-onset rescale overshoot watch item
  persists; still thin. Idle band unreadable (n=3 moving).
- Tip-in: cusp-band non-DFCO median lean **1.97 AFR** (n=7) vs 2.16 on 6-21 — no regression.
  Store metric 6.22 (n=33) vs 7.59/7.75 baselines.
- IDC max 54%, MAF(V) 3.56, EGT floor ≈ baseline — nothing near flags (no boost coverage).
- Rest is clean at this coverage; boost/WOT/IDC untestable this log.

**Bookkeeping:** ingested (knock_by_cell 5, pull_ramps 3, maf_corr 84, stutter 142, ve_proxy
147, wot 0); zone_fire_rates +3 rows; **log_health regenerated — it was missing the 7-15 row**
(ingest gap closed; 7-15 row confirms IDC 91.2 already in the 7-15 entry); tipin_per_log +2 rows
(7-15/7-16, fbkc_follow 0 both). **Full tipin_corpus_sweep rerun on-device same session** (43
logs, 16 s): tipin_per_log/entry_split/longitudinal.png all regenerated corpus-wide;
tipin_corpus_sweep.py `order` list extended with "20.18a" (the rev-bump maintenance item —
the other 4 REV_ORDER scripts still end at 20.18, extend on next scorecard run). 20.18a split
row: n=79, 35.4% DFCO-entry (corpus-low, driving-mix), med_fueled 6.42 (n=51) vs 20.18's 6.07
— flat; the 4500–6500 band 14.78 is thin-n (7-15's single high-RPM stab), not a signal.
rom_rev_map row added. Sweep scratch dir left in `_to_delete/tipin_sweep_tmp` (bridge can't
delete files — Dean: nuke that folder).
**Late-session refresh (same day): ALL stale stores regenerated on-device** — tau_effect_scan
(43 rows, +7-15/7-16), dfco_recovery (+20.18a: n=59, pk_lean 3.54, 240 ms, 0% unrec),
rom_changeset (+20.18→20.18a transition), scorecard+dashboard (run 22:47, 240 rows, 20.18a in),
stutter_clusters, tune_progress; cell_residency re-run scoped --revs 20.18 20.18a (full-corpus
aggregate can't fit the 45 s bridge window — run full locally if the whole-corpus grid is
needed). **REV_ORDER CENTRALIZED: new scripts/analysis/rev_order.py is the single source;
scorecard.py / dashboard.py / rom_changeset.py / dfco_recovery_sweep.py / tipin_corpus_sweep.py
now import it. Rev bump = append in ONE place.** metrics_dashboard.html added at repo root
(82-series all-metrics view; session artifact — rebuilt on request, not by a generator).
NOTE 20.18a scorecard caveats: 2 short around-town logs — pedal_throttle (+0.78 hunt) and wgdc
rows (attainment 0.58, 12 'pulls' = stabs) are driving-mix artifacts, not regressions.
**Metrics expansion (same day, per Dean):** log_health.py extended with 8 new columns —
egt_min, fbkc_fires_resume, fbkc_retard_pct (retard DUTY — the delay-70 mechanism),
knock_recov_med_s + knock_unrecovered, cam_transit_onset_pct (|Δcam|>4°/0.5 s at onset),
total_trim_matched_med (median of per-MAF-V-cell trim medians, 1.8–3.0 V, n≥100 — the
matched-point fueling-error signal), idc_s_over85; NEW stores total_trim_by_vcell.csv
(195 rows) + spool_per_log.csv (pull_ramps rollup, 2000–3500 RPM entry-matched, 23 rows).
Full 44-log backfill run on-device (log_health gained --budget for 45 s chunking; old CSV
parked in _to_delete/log_health_pre_extend.csv). First reads: matched trim clean-era stable
−1.56, both carve logs −1.95 (slightly deeper — WATCH, possible carve↔MAF interaction);
20.18a retard duty 0.17–0.23% = corpus low (20.18: 0.59–0.61%); 7-12 knock recovery median
2.24 s vs 6-21 1.28 s at equal duty. **Retirements:** avcs_holdswater.csv ARCHIVED (7-13
audit closed — do not extend or flag stale); cell_residency.csv reclassified ON-DEMAND
design tool (no freshness tracking). tune_progress LEDGER curated: carve-test status on
both knock items, AFL numbers refreshed, new "AVCS carve pedal/VE cost" WATCH row.
metrics_dashboard.html rebuilt (95 series / 61 charts) + artifact updated.

**Staged for next session:**
- Unchanged: the decisive highway/5th-gear log (≥8–10 min rect, 20–30% pedal holds at
  2500–3200, note IAT) — expected weekend 7-18/19.
- On that log, redo the matched RPM×MAF pedal-cost split with real 5th-gear residency; decide
  whether −2 to −4 pedal points is a keep-or-revert cost if knock verdict comes back positive.

## ingest 2026-07-16 (rev 20.18a) auto-rollup (2026-07-16 21:59)

## VE proxy: 20.18a vs 20.18
  cells with data — 20.18: 318, 20.18a: 183
  overlap (≥30 samples in each): 131
  cells with |Δ| ≥ 3%: 72

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.18 → 20.18a):
    3700 × -10.5   13.18 →  15.63 g/s  (+18.61%, n=65/89)
     800 ×  -7.5    5.93 →   6.55 g/s  (+10.38%, n=6511/620)
    2200 ×  -5.5   25.65 →  27.95 g/s  (+8.96%, n=3020/149)
    3700 × -11.0    9.84 →  10.64 g/s  (+8.11%, n=219/118)
    2200 ×  -2.0   37.94 →  40.81 g/s  (+7.58%, n=1491/58)
    2200 ×  -1.5   39.64 →  42.41 g/s  (+7.00%, n=1372/89)
    2200 ×  -3.5   33.11 →  35.38 g/s  (+6.87%, n=1951/220)
    1900 ×  -6.5   18.13 →  19.30 g/s  (+6.43%, n=185/146)
    2200 ×  -5.0   27.60 →  29.24 g/s  (+5.96%, n=3087/104)
    1900 × -10.0    8.24 →   8.73 g/s  (+5.95%, n=2357/107)

  Top VE LOSSES:
    1900 × -11.0    7.41 →   5.88 g/s  (-20.59%, n=335/225)
    1600 × -10.5    6.86 →   5.59 g/s  (-18.46%, n=2378/77)
    2200 × -11.0    7.72 →   6.30 g/s  (-18.38%, n=5587/358)
    2600 × -11.5    9.00 →   7.40 g/s  (-17.80%, n=163/91)
    3000 × -11.5    8.90 →   7.71 g/s  (-13.35%, n=1114/31)
    1200 ×  -7.5   10.31 →   9.17 g/s  (-11.06%, n=327/361)
    2600 × -11.0    8.48 →   7.57 g/s  (-10.79%, n=13082/554)
    2600 ×  +4.0   72.15 →  64.64 g/s  (-10.41%, n=87/57)
    1900 ×  -8.0   14.64 →  13.20 g/s  (-9.84%, n=302/53)
    2600 ×  +3.0   63.76 →  57.52 g/s  (-9.78%, n=73/31)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.18: cells= 69  mean|c|= 1.62%  median|c|= 1.75%  in_tol= 69.6%  max= 3.3%
             20.18a: cells= 44  mean|c|= 2.61%  median|c|= 2.45%  in_tol= 45.5%  max= 5.7%
    verdict: LOSS — VE down + trim worse


## ingest 2026-07-15 (rev 20.18a) auto-rollup (2026-07-15 20:57)

## VE proxy: 20.18a vs 20.18
  cells with data — 20.18: 318, 20.18a: 157
  overlap (≥30 samples in each): 106
  cells with |Δ| ≥ 3%: 54

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.18 → 20.18a):
    3700 × -10.5   13.18 →  15.63 g/s  (+18.61%, n=65/89)
     800 ×  -7.5    5.93 →   6.59 g/s  (+11.04%, n=6511/569)
    3700 × -11.0    9.84 →  10.64 g/s  (+8.11%, n=219/118)
    2200 × -10.0    9.54 →  10.08 g/s  (+5.65%, n=1582/101)
    1200 ×  -8.5    7.94 →   8.33 g/s  (+4.98%, n=1071/2586)
    3000 ×  -4.0   41.35 →  43.28 g/s  (+4.67%, n=3147/118)
     800 ×  -9.0    4.53 →   4.73 g/s  (+4.56%, n=2400/305)
    3700 ×  -6.0   39.66 →  41.25 g/s  (+4.01%, n=726/34)
    3300 ×  -5.0   40.19 →  41.72 g/s  (+3.80%, n=2671/79)
    1200 ×  -9.0    7.19 →   7.44 g/s  (+3.47%, n=2267/1128)

  Top VE LOSSES:
    2200 × -11.0    7.72 →   6.33 g/s  (-17.91%, n=5587/116)
    2600 × -10.0   12.01 →  10.18 g/s  (-15.24%, n=2103/32)
    1200 ×  -7.5   10.31 →   9.02 g/s  (-12.49%, n=327/306)
    1900 ×  -8.0   14.64 →  12.97 g/s  (-11.43%, n=302/40)
    1900 ×  -9.5    9.89 →   8.81 g/s  (-10.95%, n=888/88)
    2600 ×  +4.0   72.15 →  64.64 g/s  (-10.41%, n=87/57)
    2600 ×  +3.0   63.76 →  57.52 g/s  (-9.78%, n=73/31)
    1600 ×  -9.5    8.73 →   7.92 g/s  (-9.24%, n=983/79)
    2600 ×  +2.5   61.17 →  55.67 g/s  (-8.99%, n=176/51)
    2600 ×  -9.5   14.48 →  13.19 g/s  (-8.88%, n=3305/32)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.18: cells= 69  mean|c|= 1.62%  median|c|= 1.75%  in_tol= 69.6%  max= 3.3%
             20.18a: cells= 38  mean|c|= 2.58%  median|c|= 2.18%  in_tol= 47.4%  max= 6.0%
    verdict: LOSS — VE down + trim worse


## 2026-07-15 — log: 7-15 20.18a/7-15 20.18a.csv — rom: 20.18a (AVCS CARVE, first driven log)

**Setup verified:** rom_diff 20.18 → 20.18a re-confirmed: 280 B / 25 runs = AVCS Intake Cruise
(0xDA97A–0xDAB0E) + NC (0xDAC42–0xDADD6, byte-identical edit) + checksum. md5 fb5807e4… matches
the 7-14 anchor. Cell decode: core box 1900–3400 × L 1.1–1.3 carved 20–23.5° → **10–11.75°**
(−10 to −11.75°); blend cols at L 0.8/0.9/1.0/1.5 as designed. **DESIGN DEVIATION: rows
1000–1600 ALSO carved (e.g. 1600×1.3: 22.21→12.79) and 3800 row + 4150×1.3 tapered — the 7-13
design entry said no edits ≤1600 or ≥3800. Flagged to Dean (intentional?).**
**Driven-bin confirmed from log:** steady carve-core cam med 12.5°, resid +0.36° vs 20.18a
targets (−10.07 vs 20.18). **No reflash lockout** (per-segment avcs p95 16–20°, max 29).

**Log:** 6 short around-town segments, 31.5 min total, warm (seg IAT med 88–106°F — overlaps
7-12 hot baseline). NO qualifying WOT pull, no highway/5th-gear. Coverage thin: rect residency
0.85 min, ghost 1.24 min, cusp 0.91 min (baselines had 7.6–16 min).

**Knock (headline — carve elimination test, EARLY READ):**
- **Zero fires in rect (0/0.85 min) and ghost (0/1.24 min).** Whole-log FBKC min **−1.4**,
  FLKC 0 decrements, IAM 1.0. Zero deep events anywhere.
- **[RESOLVED same session] Metric discrepancy:** the 7-12 "matched cross-log" rates (rect
  1.97→3.41/min) were **onsets-from-zero** (down-step with FBKC==0 prior — the strict
  first-instance definition); the store's fires_per_min (3.38→6.16) counts **every down-step**
  incl. within-chain deepening. Reproduced exactly. ghost_zone_fires.py now emits BOTH
  (n_onsets/onsets_per_min added; store fully regenerated, 43 logs).
- Poisson read on the zero, both metrics: all-steps rect P(0|0.85 min) ≈ 5.7% (6-21) / 0.5%
  (7-12); **onsets rect P(0) ≈ 18.8% (6-21) / 5.6% (7-12)**. IAT-matched comparator is 7-12.
  Under the stricter onset metric the zero is suggestive, not significant.
- The only 2 fires: 1784×1.02 and 1712×1.22 RPM×load, both **−1.4 trivial**, 11.6–14.1 s after
  DFCO exit (outside <5 s resume family), first has KNOCK_FLAG=1 (noise-reject flagged). Both
  sit in rows that WERE carved (~12–13° commanded) — trivial fires persist under mild cam;
  faint first hint that the noise floor doesn't go to zero.
- **Verdict: LEANS knock-drop, NOT callable.** Deep-rate unreadable at this residency
  (P(0 deep|0.85 min) ≈ 41–57% even at baseline rates). Need a highway/5th-gear log with
  ≥8–10 min box residency.

**Carve cost watch (CORRECTED same session — match on THROTTLE, not load):** the first pass
matched RPM×load cells (−0.3 to −1.0%) but load is MAF-derived, so it hides VE loss. Steady
warm RPM×Throttle-matched cells in the box (load>0.85): **median MAF −2.0% vs 7-12, −3.9% vs
6-21**; ~1% of that is baro (7-15 ATM 14.22 vs 14.36 psi) + ~1% IAT vs 6-21 → **net carve VE
cost ≈ −1 to −3% at matched pedal**, and it scales with the carve: deepest-carved cells (cam
10–12°, thr 24–27%) run −5 to −9%, lightly-carved 21%-thr column −2% to flat — weather can't
produce that cell structure. Load at matched throttle fell 0.02–0.04. Caveat: 7-15 cells are
thin (n 19–165 vs thousands). This is the predicted earlier-IVC filling loss, real but modest;
Dean to seat-check. Spool/transient feel unmeasurable (no scoreable pulls). Boost: 161 samples
>7 psi, med 5.5 psi under target (spool-dominated), peak mrp 19.4, wgdc max 74.9. One 1.28 s
throttle-saturated stab shortlisted (s42845, knock-free, attainment 48%) — ran with cam ~0°
the whole stab; same-metric dead-cam rate (cmd≥8°, avcs≤1°, warm) is 7.6% on this log vs
5.9%/3.0% on 7-12/6-21 → within normal transient/DFCO behavior, NOT a new anomaly, but it
depresses that stab's spool numbers.

**Backstop sweep:**
- AFL med −0.78 (fresh post-reflash relearn, max 0.0/min −4.69); steady-CL-cruise TOTAL trim
  **−1.56** (n=4.8k) vs −2.34 on 7-12 — improving, keep watching.
- AFC −25 saturation: 168 samples, 157 cold warmup (ECT 84–100°F post-reflash), 11 warm
  (0.44 s, log0002) — transient, not a concern.
- IDC peak 91.2% @4747 (brief; known injector ceiling). MAF(V) 4.16. Tip-in stab lean med
  0.59 AFR (n=64, detector not strictly matched — no strong claim).
- **CL=8 with FFB<13.8 confirmed functionally OL** (Dean's row-46358 question): AFC/AFL frozen
  through the FFB 12.8→11.0 stretch (s46360–46410), wbo2 tracks OL command, narrowband pegged.
  12.3% of flagged-CL samples. Consistent with cc170=13.82 being the real switch. These regions
  are valid for manual MAF math (lag-shift wbo2, skip transitions).
- Rest is clean: no tip-in lean spikes of note, no overrun-FBKC regression visible (residency
  thin), MPH max 66.

**Bookkeeping (closed this session):** 7-15 ingested (log_review_ingest: ve_proxy 157 rows,
maf_corr 99, stutter 260, wot 1, knock_by_cell 13 — rollup below); zone_fire_rates regenerated
corpus-wide with the new onsets metric; rom_rev_map row added; rect-rate discrepancy resolved
(see above). Ingest gap flagged on 7-12 was already closed same-day (log_health/ve_proxy
current through 7-12 before this session).

**Staged for next session:**
- Get a highway/5th-gear log on 20.18a: ≥8–10 min in rect at steady cruise + passing pulls —
  that's the log that calls the elimination test. Note IAT.
- ~~Ask Dean: 1000–1600-row + 3800-row carve intentional?~~ CONFIRMED 7-15: intentional
  smoothing. Seat-check the −1 to −3% matched-pedal airflow cost on the next drive; include
  a few deliberate 20–30% pedal holds at 2500–3200 on the highway log to firm up the number.

## 2026-07-13 — DEEP-HISTORY AUDIT (Car folder archive, 2023→2026) — CAM IS THE LAST UNTESTED LEVER

**Source:** Desktop/Car folder — full rev lineage (garn a–h, lettered L→P11x, AI 2–20, 20–20.4)
+ Logs/2023.7z (227 csvs, Jan–Nov 2023) + 2024/2025 zips + 2026 folders. Silver-car bins
present (separate car — VF52→11-blade stage 2; excluded).

**Finding 1 — measured cam at the knock box is ~19–21° in EVERY driven era, 2023→2026.**
Bins tell a different story (L/N/O/P command 15.0; garn b–d command 10.0) but the LOGS from
those eras measured 20.0 at the box — the saved bins were not what was driven (third
bins-vs-road divergence today, after the "stock" mislabel and the stock-valley-never-ran
finding). THE CAR HAS NEVER DRIVEN THE KNOCK CELLS AT MILD CAM outside reflash lockouts
(5.5 min corpus-wide, 2026: 0.90 fires/min, 0 deep — vs 1.41/min, 0.276 deep/min normal-cam;
suggestive, thin).

**Finding 2 — the box knock is PERMANENT, not a regression.** Every era shows 0.4–5
first-instance fires/min at 1600–3200 × 1.0–1.35: garn-rev 2023 ~0.5–1.4, summer-2023 L-era
2.0–5.1 (with deep −4.2/−5.6), P11-fall-2023 2.9–3.9 (0 deep), 2026 spring 1.1–2.1, 2026
summer 2.9–5.1. Never absent, never IAM-threatening. Three years of timing/fuel/boost/tau
work modulated it; nothing eliminated it.

**Finding 3 — era/IAT/delay attribution is CONFOUNDED at this residency** (1–4.5 min per
era×IAT cell). Delay-125 eras trend cleaner than delay-70 eras but the summer-2023 L-era
(delay 125) is the dirtiest cell in the table, and within-2023 the cool logs out-knocked the
hot ones (5.1 vs 2.0/min) — opposite of 2026. The 7-12 IAT-dominance read did not survive
either. Nothing here is clean enough to act on alone.

**VERDICT (Dean's call, 2026-07-13): AVCS carve REINSTATED as the decisive ELIMINATION
experiment** — not on the dead factory-valley argument, but because cam is literally the last
untested lever at these cells. Both outcomes are decisive: knock drops → real combustion
knock, keep carve, consider timing give-back; knock unchanged → with fuel/timing/tau/boost/cam
all acquitted, the NOISE hypothesis (sensor artifact — mechanical/lash; note 8/12 deep 7-12
events sit ≤5 s after DFCO exit = torque-reversal moments) becomes primary → respond
detection-side (delay revert, thresholds) + accept-and-contain, stop spending timing.
**Design:** carve on TOP OF 20.18 (NOT 20.19 — its load-comp reshape moves the load calc and
muddies the cam A/B vs the two clean 20.18 baselines 6-21/7-12); core 50% toward stock at
1900–3400 × 1.1–1.3, residency-informed edges per the 7-12 analysis (−1° blend at 1.0 col;
−2° at 1.5 × 2800–3400 only; no edits ≤1600 (launch cells, stock agrees) or ≥3800; Cruise ≡
NC). Score IAT-matched: zone_fire_rates (cusp/rect) + log_health deep-split vs 6-21 (IAT 88)
and 7-12 (IAT 97). AVCS post-reflash lockout check applies (ironically, lockout minutes are
bonus mild-cam data — log them, don't discard).

**Housekeeping:** channel mapper extended — old logger names "Feedback Knock Correction
(4-byte)* (degrees)" (asterisk variant) and "Intake VVT Advance Angle Left (degrees)" now map
to FBKC/avcs; one missing asterisk had blinded 57 of the 2023 logs. 94/156 old files still
fail to parse (format variants — open item). 4 logs carry per-cylinder Knock Sum channels
(which-cylinder question — open item). 2023 scan artifacts: outputs/scan2023_v2.csv.
Standing rule learned three times today: BINS AND LABELS LIE; LOGS ARE GROUND TRUTH — verify
what was DRIVEN from measured channels before any era claim.

---

## ingest 2026-07-12 (rev 20.18) auto-rollup (2026-07-12 17:39)

## VE proxy: 20.18 vs 20.17a
  cells with data — 20.17a: 348, 20.18: 318
  overlap (≥30 samples in each): 220
  cells with |Δ| ≥ 3%: 76

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.17a → 20.18):
    2600 × -11.5    7.05 →   9.00 g/s  (+27.59%, n=760/163)
    1600 × -11.0    5.50 →   6.46 g/s  (+17.47%, n=151/32)
    1200 × -10.5    4.82 →   5.51 g/s  (+14.48%, n=190/460)
    2600 ×  +3.5   63.73 →  71.39 g/s  (+12.02%, n=87/54)
    2600 ×  +4.5   69.09 →  75.86 g/s  (+9.80%, n=68/77)
    1200 ×  -7.5    9.41 →  10.31 g/s  (+9.54%, n=318/327)
    3300 ×  +1.5   72.17 →  78.86 g/s  (+9.28%, n=2785/434)
    3300 ×  +1.0   69.40 →  75.66 g/s  (+9.02%, n=2843/318)
    3300 ×  +2.0   74.69 →  81.26 g/s  (+8.80%, n=1816/228)
    2600 ×  +4.0   66.42 →  72.15 g/s  (+8.63%, n=124/87)

  Top VE LOSSES:
    3700 × -11.0   11.55 →   9.84 g/s  (-14.77%, n=452/219)
    2200 × -10.0   10.58 →   9.54 g/s  (-9.84%, n=2200/1582)
     800 ×  -9.5    4.25 →   3.85 g/s  (-9.50%, n=59770/16557)
    4400 × -11.5   15.06 →  13.64 g/s  (-9.46%, n=91/473)
    3700 × -10.5   14.43 →  13.18 g/s  (-8.68%, n=117/65)
     800 × -10.0    4.15 →   3.81 g/s  (-8.31%, n=787/1811)
    3300 × -10.5   12.64 →  11.64 g/s  (-7.91%, n=1313/900)
     800 ×  -7.5    6.40 →   5.93 g/s  (-7.26%, n=2273/6511)
    3700 × -10.0   18.56 →  17.23 g/s  (-7.13%, n=118/49)
    3700 ×  -9.5   21.68 →  20.24 g/s  (-6.62%, n=279/170)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
             20.17a: cells= 94  mean|c|= 0.86%  median|c|= 1.80%  in_tol= 56.4%  max= 5.4%
              20.18: cells= 69  mean|c|= 1.62%  median|c|= 1.75%  in_tol= 69.6%  max= 3.3%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)


## ingest 2026-06-14 (rev 20.17a) auto-rollup (2026-07-12 17:39)

## VE proxy: 20.17a vs 20.17
  cells with data — 20.17: 217, 20.17a: 348
  overlap (≥30 samples in each): 141
  cells with |Δ| ≥ 3%: 61

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.17 → 20.17a):
    1200 ×  -6.5   11.30 →  13.54 g/s  (+19.81%, n=367/168)
     800 ×  -6.0    7.35 →   8.22 g/s  (+11.83%, n=31/253)
    2600 ×  -2.0   40.87 →  44.42 g/s  (+8.69%, n=35/1390)
    1200 ×  -7.0   10.58 →  11.47 g/s  (+8.45%, n=185/122)
    2600 ×  -2.5   39.89 →  42.91 g/s  (+7.57%, n=69/989)
    1200 ×  -8.0    7.86 →   8.45 g/s  (+7.55%, n=209/402)
    3700 ×  -8.5   25.50 →  27.28 g/s  (+6.95%, n=35/732)
    3300 ×  -1.5   52.62 →  56.03 g/s  (+6.47%, n=254/6799)
    3300 ×  +1.5   67.85 →  72.17 g/s  (+6.37%, n=114/2785)
    3300 ×  -1.0   54.92 →  58.24 g/s  (+6.06%, n=108/5986)

  Top VE LOSSES:
     800 ×  -9.0    5.41 →   4.60 g/s  (-14.96%, n=153/9412)
    1900 × -11.0    7.62 →   6.83 g/s  (-10.30%, n=39/491)
    1900 ×  -9.0   11.86 →  10.76 g/s  (-9.29%, n=99/998)
    1900 ×  -8.5   13.36 →  12.25 g/s  (-8.26%, n=213/804)
    2200 ×  -9.0   14.99 →  13.83 g/s  (-7.74%, n=283/1772)
    3300 × -10.5   13.67 →  12.64 g/s  (-7.55%, n=225/1313)
    1900 ×  -9.5   10.76 →   9.97 g/s  (-7.33%, n=165/1719)
    3300 × -11.0   10.38 →   9.64 g/s  (-7.20%, n=524/5391)
    2600 × -10.5    9.83 →   9.20 g/s  (-6.39%, n=965/9120)
    2200 ×  -9.5   12.43 →  11.66 g/s  (-6.21%, n=377/3322)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.17: cells= 44  mean|c|= 1.14%  median|c|= 1.26%  in_tol= 77.3%  max= 3.6%
             20.17a: cells= 94  mean|c|= 0.86%  median|c|= 1.80%  in_tol= 56.4%  max= 5.4%
    verdict: WIN — VE up + trim tighter


## 2026-07-12 — log: 7-12 20.18/7-12 20.18.csv — rom: 20.18 (2nd log on this build; HOT DAY + AC)

**Context:** 408,951 samples / 272.6 min, 8 segments (two long highway legs 121.6 + 109.4 min).
Hot: IAT med 97°F, p95 124, max 149 (heat soak). AC on. AVCS sanity PASS (p95 21°, max 30).
**Driven-bin verification:** 20.18 (md5 506e90b9, unchanged since 6-16) — inferred from log, not
assumed: at the 412 steady samples where 20.18 and the unflashed 20.19 AVCS tables disagree
(L=1.50 row, 1900–3000), actual cam sits +0.33° off 20.18 targets vs +1.04° off 20.19. 20.19
(built 6-21, 194 bytes = Load Comp Cruise+NC + 20 AVCS intake cells, NOT flashed) stays staged.

**Knock:** 46 first-instance FBKC events, 0.174/min overall (vs 6-21 0.262/min), worst −8.4
(s404270, 2607×1.23, 0.5 s after DFCO exit, 31% APP swing). 12 deep (≤−3), ALL in cusp band
1875–3050 × 1.02–1.26, partial throttle, low/neg mrp.
- **Deep-event attribution: 8/12 are DFCO-resume** (<5 s since IPW=0 exit, APP swings 20–43%);
  only 2–3 quasi-steady (s47076, s209503, s396200 borderline). Only 2 of 12 in 5th (RPM/MPH ≈40);
  most are 3rd/4th tip-ins around town. Today's deep knock is the overrun-resume family, not the
  5th-gear steady substrate.
- **Matched cross-log vs 6-21 (same bin, first-instance fires/min):** rect (2250–3150 × 1.05–1.40)
  1.97 → 3.41/min (+73%), deep 0.66 → 1.05/min; cusp (1600–3000 × 1.00–1.25) 2.00 → 2.89/min,
  deep 0.38 → 0.80/min. Same ROM both days → environmental (heat/AC/fuel batch) + driving mix,
  not a tune regression. Onset rate by IAT band is NOT monotonic (0.13 / 0.21 / 0.15 per min for
  60-90/90-110/110-150°F) — AC ran all day so heat vs compressor-load can't be separated.
- **FLKC now participating: 518 decrements (6-21: 7), floor −1.75, 1.7% of samples.** Fully
  recovered to 0 by end of every segment; IAM 1.0 all day. Cascade behaving as designed
  (sustained cusp knock → FLKC tier engages). Decrements concentrate 2000–3000 RPM ×
  ~1.0–1.27 load; heaviest in log0001 (299) incl. the IAT 120–145°F heat-soak first 15 min.

**WOT:** 0 qualifying pulls (≥95% ≥1 s + mrp≥7). BUT one short ripper s232136–232160 (log0005):
4557→6214 RPM, peak mrp 18.7 psi, **IDC peaked 114.9% @ 6052 RPM** (11 samples >85%, IPW 23.0 ms).
Knock-free (FBKC 0), timing 11.5–14° in boost, wbo2 ~10.5–11.1 through the lag-shifted peak-demand
window — commanded ~10.0–10.5, so actual ran slightly lean-of-command but rich of 11.3; injectors
technically saturated (>100% static) yet mixture held THIS time. First >100% IDC at true top-end
RPM — hardest injector-ceiling datapoint yet (6-21 peak was 93.7%). Boost during stab tracked
−6.3 psi under 22.2 target (turbo ceiling, consistent with 6-13 finding). MAF(V) max 4.38 — headroom.
Clean 3rd-gear pull to redline STILL missing (this was a quick stab + shift at 6682).

**MAF corr (recomputed, CL=AFC+AFL / OL=wbo2 lag-3 vs FFB):**
- Idle band 1.18–1.30V: **+3.41%** (n=7.9k) — was +0.78% on 6-21, −5.5% pre-rescale. Sign flipped
  to under-read. CONFOUND: AC compressor load on idle all day; don't touch MAF off this log.
- Cruise bands: 1.9–2.2V −1.8%, 2.2–2.5V −1.2%, 2.7–2.96V −2.2% — the ~2% cruise over-read persists.
- **3.2–3.6V: −5.2% (n=520)** — boost-onset region where the 20.18 rescale added +10% (2.83–3.26V).
  Possible overshoot of that rescale; watch, n small and mostly OL.
- OL mrp≥14: med(wbo2−FFB) −0.17 AFR (n=81, thin) — rich bias family still visible.

**Fuel trims:** AFL med −1.56 (was −2.34), decile walk −3.91 → **0.0 by end of day** — the 6-21
"slow lean re-learn after MAF rescale" hunch is holding. BUT total trim (AFC+AFL) at steady CL
cruise: med **−2.34** (n=142k) — unchanged. AFL recovery is learning redistribution; the cruise
flow band still over-reads ~2%. AFC not clamping (0.01% at limit).

**Transients:** non-DFCO tip-in peak lean med +2.93 AFR / p90 +4.99 (n=824; broader detector than
the 6-21 cusp-specific 2.16 figure — NOT directly comparable, do not trend these two numbers).

**Cliffs / Stutter / VE:** not run — trends pipeline not ingested (see gap below).

**Prior-flagged areas re-checked:**
- Load-comp lean dead zone (2.7–2.96V, <3350, >−1 psi): **−0.80%** — fix HOLDING (was +4–8% lean).
- Idle-band over-read: regressed to +3.41% but AC/heat confounded — WATCH, not actionable.
- AFL drift: recovering (above). Cruise total trim unchanged −2.34.
- Deep overrun IPW=0 FBKC (decel-tier family): clean — deep events are resume-side, not in-DFCO.
- AVCS: p95 21°, tracking +0.33° median at steady state. Clean.
- Boost: no overboost; stab tracked under target (ceiling). wgdc peak 74%.
- 20.16 P0s: no −11.8 ghost events; IDC>100 DID recur but at true redline WOT (mechanism is
  injector size, not the 20.16 partial-throttle pathology).

**New issues:**
- **IDC >100% at top end** (s232150, 114.9% @ 6052 RPM / 18.7 psi). Mixture survived; margin is
  zero. Injector swap is now blocking for ANY top-end work, incl. the missing redline pull.
- Knock-rate elevation on hot+AC days (rect +73% fires/min at same ROM) — quantifies the
  environmental sensitivity of the edge-of-knock cusp zone; FLKC tier absorbs it as designed.

**Pipeline gap:** rom_rev_map.csv + trends/ CSVs last ingested 6-7. Missing: 6-13, 6-15, 6-21,
7-12. REV_ORDER lists in scorecard/dashboard/rom_changeset also stale (no 20.18). Backfill needed
before any trends-CSV-based cross-rev claim.

**Staged for next session:**
- ~~Warm rising-tau restore (0xCD6E6)~~ **RETRACTED same day — see amendment below.**
- Clean 3rd-gear WOT pull to redline still owed — but IDC hit 114.9% at 6052/18.7 psi today;
  margin at the top is zero, decide injector timing first.
- Backfill trends ingest 6-13 → 7-12. **DONE same day** (commit 2f0b5a9: 7 logs, all trend
  surfaces through 20.18, rect zone + log_health.csv added).

**AMENDMENT (same day, after Dean supplied the tau history):** The warm-tau cut was DELIBERATE,
not inherited-unexplained: with tau at stock, leaning into high-boost zones stacked transient
enrichment on the OL map — map commanded 11.1, FFB delivered ~10.1 — maxing injectors early.
Dean landed the current values where high-load pulls command ≈ the OL map. Two measurements on
the 7-12 log then killed the restore proposal outright:
1. **The deep-resume knock events don't consult the halved cells.** 6/8 never exceeded load 1.4
   in the 2 s pre-onset window; the load ≤1.4 row is ALREADY STOCK. Restoring the 3.0/8.0 warm
   columns adds nothing at the loads where the deep events fire.
2. **The landing criterion still holds on 20.18:** settled high-load OL FFB sits +0.24 AFR rich
   of the OL B map (n=37); rising-load transients stack +0.47 median / +0.97 peak (redline stab:
   map 11.0, FFB 10.04 at the IDC-114.9% moment). Restoring warm tau would widen exactly this
   stack with injectors already saturated.
Also downgraded: "resume family" may be stab-selection — aggressive stabs in normal driving
follow coasts, so ≤5 s-from-IPW=0 tags stabs, not a distinct resume mechanism; the stab-lean
fuel thread already died on 6-5/6-7 BE-comp evidence. Deep transient knock = the transient face
of the edge-of-knock substrate, contained by FBKC/FLKC (IAM 1.0 throughout).
**Revised next flash: 20.19 as-built** (Engine Load Comp Cruise+NC pull in the cusp band —
lowers calc load → timing demand where BOTH knock flavors fire — plus 12 AVCS trim cells).
Score it on: rect/cusp fires/min (zone_fire_rates), deep events/hr (log_health), FLKC
engagement, with weather noted — 7-12 showed hot+AC inflates rates ~+70% at fixed ROM.

**AMENDMENT 2 (same day — outside-the-box sweep):**
- **AVCS knock-cell plateau found (prime substrate suspect).** Stock intake-cam table dives
  to 0–15° at exactly 2000–3400 × load 1.10–1.40 (factory anti-knock valley: 0.0° at
  2300×1.25); the 20.8 base map filled it to a flat 20–25.5° and it's byte-stable through
  20.19. Every "NOT cam" verdict only verified actual-tracks-target. Corpus: stock cusp
  0.38 fires/min max −1.4 vs 20.x pooled 2.82/min to −11.8; deep (≤−4) cusp knock first
  appears at 20.8. Confounds noted (thin stock residency, March weather, VF52 regime, 20.8
  changed everything at once). **20.20 candidate: half-carve the valley (1.10–1.40 cols
  only, ≈10–13°), after 20.19 baselines.** Details: memory project_avcs_knock_cell_plateau.
- **Window B acquitted as the stab-rate culprit:** consistent onset-only detector shows cusp
  stab-context fires FLAT across the arming boundary (6-7: 2.62/min → 6-21: 2.63/min); the
  old 6.59→9.42 "jump" was the legacy counter's artifact. Steady-context walked 0.74→1.26→
  1.97/min across the same span — 3-way confounded (load-comp reshape / weather / window B),
  sign test still open but demoted.
- **Tau corpus scan (tau_effect_scan.csv):** cut era holds the landing criterion everywhere
  (rising stack +0.38 pooled, settled +0.14, never the old ~1.0); the pre-cut counterfactual
  predates the corpus; 20.18's row-1 warm restore was a measurable no-op. Tau book closed.

---

## 2026-06-15 — ROM binary-diff: 20.17a → 20.18 (no log; bin diff only)

**Bins:** 20.17a md5 `234c0839…` (unchanged) → 20.18 md5 `506e90b9…` (re-saved mid-session;
the Turbo Dynamics Proportional table picked up 2 more low-boost-error cells during the diff).
**502 bytes / 38 runs, fully labeled** (added Boost Error, Turbo-D P, Engine Load Comp blocks,
Tau Rising-Load A, Post-Transient Knock Window to `rom_diff.py` KNOWN_TABLES; re-run `python
scripts/analysis/rom_diff.py --before 20.17a --after 20.18`).

**Reconciles the open commit note ("docs say 20.18 = arm window B; bin = load-comp reshape").**
It is ONE bin doing BOTH, not two builds:

1. **Post-Transient Knock Window B Length @0xD29C4: 0 → 438** — window B ARMED, to the STI
   factory value. Window A (0xD29C2) stays 0; accumulator bleed targets (0xD2BCC/0xD2BD0 =
   15477) unchanged — window turned on, bleed mechanism stock.
2. **Engine Load Comp (Cruise + Non-Cruise, IDENTICAL reshape) — matches
   `load_comp_proposed_20.18.csv` as proposed.** Full re-grid, not a cell bump: RPM axis
   1600–4000 (was the degenerate 3350–4475 cluster), MP axis −10.6..+3.87 psi (was −11.8..0).
   True interpolated surface delta (18 − 17a, comp %):
   - **+1 to +3.3%** added at 2000–3200 RPM × 0..+2 psi (raises calc load at tip-into-boost).
   - **−4 to −13%** pulled at 3600–4000 RPM × −8..−4 psi (lowers calc load in the steady-cusp
     knock band → pulls timing demand with it — the load/timing substrate move the 6-7 cusp
     thread pointed to).
3. **MAF Sensor Scaling rescale (29/54 pts, 0.93–3.84V):** −10% at low airflow (0.9–1.4V ≈
   idle/light cruise) → leaner; **+10% at boost-onset airflow (2.83–3.26V ≈ 67–126 g/s)** →
   richer into boost; mid −1..−5%.
4. **Boost control:** Boost Error axis + Turbo Dynamics Proportional nudged; Max WGDC (7 cells)
   + Initial WGDC (6 cells) top rows.
5. **Tau Input A Rising Load** (transient enrichment): a few cells, faster rising-load tau.

**Confound to flag before scoring:** the global MAF rescale shifts fueling everywhere, so a
clean log on 20.18 will NOT isolate whether window-B arming vs the load-comp pull is what moves
the cusp knock. The window-B + load-comp pair was the intended test; the MAF rescale muddies the
attribution. Verification checklist from the 6-07 proposal entry still applies for the load-comp half.

---

## ingest 2026-06-05 (rev 20.17a) auto-rollup (2026-06-07 22:50)

## VE proxy: 20.17a vs 20.17
  cells with data — 20.17: 217, 20.17a: 345
  overlap (≥30 samples in each): 141
  cells with |Δ| ≥ 3%: 65

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.17 → 20.17a):
    1200 ×  -6.5   11.30 →  13.39 g/s  (+18.54%, n=367/117)
     800 ×  -6.0    7.35 →   8.22 g/s  (+11.83%, n=31/253)
    2600 ×  -2.0   40.87 →  44.49 g/s  (+8.87%, n=35/1349)
    2600 ×  -2.5   39.89 →  42.97 g/s  (+7.70%, n=69/976)
    1200 ×  -8.0    7.86 →   8.42 g/s  (+7.21%, n=209/237)
    3700 ×  -8.5   25.50 →  27.28 g/s  (+6.95%, n=35/732)
    1900 ×  -6.5   17.94 →  19.15 g/s  (+6.75%, n=61/119)
    3300 ×  -1.5   52.62 →  56.03 g/s  (+6.47%, n=254/6793)
    1200 ×  -7.0   10.58 →  11.25 g/s  (+6.39%, n=185/107)
    3300 ×  +1.5   67.85 →  72.17 g/s  (+6.37%, n=114/2785)

  Top VE LOSSES:
     800 ×  -9.0    5.41 →   4.55 g/s  (-16.01%, n=153/5394)
    1900 × -11.0    7.62 →   6.83 g/s  (-10.30%, n=39/491)
    3300 × -10.5   13.67 →  12.61 g/s  (-7.80%, n=225/837)
    3000 × -10.5   11.25 →  10.41 g/s  (-7.50%, n=285/3551)
    2600 × -10.5    9.83 →   9.11 g/s  (-7.30%, n=965/8766)
    3300 × -11.0   10.38 →   9.63 g/s  (-7.22%, n=524/5387)
    1900 ×  -4.5   25.77 →  24.27 g/s  (-5.85%, n=34/170)
    1600 × -10.5    7.38 →   6.96 g/s  (-5.62%, n=61/1288)
    3700 × -11.5   10.70 →  10.10 g/s  (-5.56%, n=38/1465)
    2200 ×  -9.0   14.99 →  14.19 g/s  (-5.32%, n=283/1221)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.17: cells= 44  mean|c|= 1.14%  median|c|= 1.26%  in_tol= 77.3%  max= 3.6%
             20.17a: cells= 65  mean|c|= 0.63%  median|c|= 1.02%  in_tol= 73.8%  max= 3.8%
    verdict: WIN — VE up + trim tighter


## ingest 2026-06-03 (rev 20.17) auto-rollup (2026-06-07 22:50)

## VE proxy: 20.17 vs 20.16
  cells with data — 20.16: 163, 20.17: 217
  overlap (≥30 samples in each): 91
  cells with |Δ| ≥ 3%: 66

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.16 → 20.17):
    3000 × -11.5    8.26 →   9.23 g/s  (+11.76%, n=188/61)
    1600 × -10.5    6.66 →   7.38 g/s  (+10.75%, n=792/61)
    1900 × -10.5    7.22 →   7.93 g/s  (+9.82%, n=659/450)
     800 ×  -9.0    5.02 →   5.41 g/s  (+7.85%, n=4495/153)
    1900 ×  -6.0   19.97 →  21.15 g/s  (+5.94%, n=50/37)
     800 × -10.0    4.18 →   4.38 g/s  (+4.67%, n=374/35)
    2600 × -10.0   12.29 →  12.86 g/s  (+4.66%, n=216/235)
    3700 × -11.5   10.26 →  10.70 g/s  (+4.30%, n=105/38)
    1900 ×  -9.5   10.33 →  10.76 g/s  (+4.23%, n=48/165)
    1900 × -11.0    7.31 →   7.62 g/s  (+4.14%, n=359/39)

  Top VE LOSSES:
    1200 ×  -8.5    9.92 →   7.26 g/s  (-26.89%, n=211/824)
    1200 ×  -8.0   10.60 →   7.86 g/s  (-25.87%, n=118/209)
    1200 ×  -9.0    8.31 →   7.08 g/s  (-14.81%, n=333/467)
    1200 ×  -7.5   11.23 →   9.78 g/s  (-12.95%, n=117/246)
    2600 ×  -3.5   42.46 →  37.38 g/s  (-11.96%, n=69/56)
    2200 ×  -4.5   33.53 →  29.64 g/s  (-11.61%, n=45/262)
    3000 ×  +0.0   60.81 →  54.30 g/s  (-10.70%, n=38/256)
    1200 ×  -9.5    7.35 →   6.58 g/s  (-10.51%, n=984/3217)
    2600 ×  -2.0   45.40 →  40.87 g/s  (-9.99%, n=69/35)
    2200 × -10.5    9.51 →   8.57 g/s  (-9.90%, n=468/1376)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.16: cells= 43  mean|c|= 1.79%  median|c|= 1.69%  in_tol= 69.8%  max= 4.5%
              20.17: cells= 44  mean|c|= 1.14%  median|c|= 1.26%  in_tol= 77.3%  max= 3.6%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)



## auto-generated rev rollup (2026-06-03 00:24)

## VE proxy: stock vs old_2023_base
  cells with data — old_2023_base: 53, stock: 210
  overlap (≥30 samples in each): 11
  cells with |Δ| ≥ 3%: 10

  Top VE GAINS (rpm × mrp psi → MAF g/s old_2023_base → stock):
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)

  Top VE LOSSES:
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
      old_2023_base: cells= 19  mean|c|= 5.12%  median|c|= 4.89%  in_tol=  0.0%  max= 7.5%
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.7 vs stock
  cells with data — stock: 210, 20.7: 244
  overlap (≥30 samples in each): 127
  cells with |Δ| ≥ 3%: 88

  Top VE GAINS (rpm × mrp psi → MAF g/s stock → 20.7):
    1200 ×  -9.0    7.19 →   9.19 g/s  (+27.86%, n=9552/292)
    3300 × -11.0    9.63 →  11.78 g/s  (+22.35%, n=105/318)
    2200 × -11.5    6.48 →   7.86 g/s  (+21.29%, n=69/3489)
    1600 × -11.0    5.70 →   6.80 g/s  (+19.23%, n=137/841)
    1600 ×  -8.5   10.34 →  12.25 g/s  (+18.43%, n=2742/606)
    2200 × -10.5    8.83 →  10.40 g/s  (+17.75%, n=1168/728)
    2600 × -11.5    7.02 →   8.22 g/s  (+17.08%, n=543/4905)
    1200 ×  -8.0    8.88 →  10.39 g/s  (+17.05%, n=323/95)
    1200 × -10.5    4.95 →   5.79 g/s  (+17.02%, n=79/1161)
    3300 × -12.0    8.21 →   9.58 g/s  (+16.71%, n=85/378)

  Top VE LOSSES:
    2200 ×  -4.5   31.44 →  28.47 g/s  (-9.46%, n=638/50)
    2200 ×  -4.0   34.10 →  31.08 g/s  (-8.86%, n=749/184)
    3300 × -10.5   16.63 →  15.47 g/s  (-6.97%, n=43/608)
    2200 ×  -3.5   35.52 →  33.43 g/s  (-5.89%, n=761/125)
    3700 ×  -9.5   23.92 →  22.66 g/s  (-5.26%, n=65/276)
    3300 ×  -7.0   36.20 →  34.35 g/s  (-5.13%, n=32/1354)
    4000 × -10.5   22.67 →  21.51 g/s  (-5.12%, n=98/31)
    2200 ×  -5.0   29.03 →  27.73 g/s  (-4.51%, n=907/114)
    3700 ×  -7.5   36.12 →  34.60 g/s  (-4.22%, n=90/474)
    3700 ×  -6.5   41.41 →  39.70 g/s  (-4.11%, n=134/663)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.8 vs 20.7
  cells with data — 20.7: 244, 20.8: 257
  overlap (≥30 samples in each): 158
  cells with |Δ| ≥ 3%: 100

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.7 → 20.8):
    2200 ×  -4.5   28.47 →  30.99 g/s  (+8.85%, n=50/251)
    3700 ×  +2.0   85.75 →  91.11 g/s  (+6.24%, n=32/35)
    1600 ×  -7.5   13.08 →  13.79 g/s  (+5.42%, n=52/1884)
    2200 ×  -4.0   31.08 →  32.06 g/s  (+3.18%, n=184/338)
    2600 ×  -1.5   45.86 →  47.27 g/s  (+3.07%, n=427/159)
    2600 ×  -2.5   44.86 →  43.45 g/s  (-3.14%, n=439/196)
    3300 ×  -5.5   41.59 →  40.27 g/s  (-3.18%, n=2296/534)
     800 ×  -9.5    4.29 →   4.15 g/s  (-3.25%, n=35932/15876)
    2200 ×  -7.0   22.16 →  21.44 g/s  (-3.25%, n=106/409)
    3300 ×  +2.5   81.60 →  78.94 g/s  (-3.27%, n=100/40)

  Top VE LOSSES:
    1200 ×  -8.5    9.73 →   7.53 g/s  (-22.60%, n=109/372)
    1200 ×  -9.0    9.19 →   7.46 g/s  (-18.77%, n=292/3495)
    3300 × -11.0   11.78 →   9.75 g/s  (-17.20%, n=318/1326)
    1200 × -10.5    5.79 →   4.82 g/s  (-16.85%, n=1161/63)
    1600 ×  -8.5   12.25 →  10.21 g/s  (-16.65%, n=606/994)
    2200 × -10.5   10.40 →   8.77 g/s  (-15.72%, n=728/972)
    1200 ×  -8.0   10.39 →   8.81 g/s  (-15.24%, n=95/35)
    1600 ×  -9.0   10.49 →   9.02 g/s  (-14.01%, n=719/5193)
    3000 × -11.0   10.51 →   9.04 g/s  (-13.98%, n=834/3859)
    2600 × -10.5   11.81 →  10.32 g/s  (-12.62%, n=779/1528)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)

## VE proxy: 20.9 vs 20.8
  cells with data — 20.8: 257, 20.9: 211
  overlap (≥30 samples in each): 155
  cells with |Δ| ≥ 3%: 45

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.8 → 20.9):
     800 × -10.0    3.83 →   4.30 g/s  (+12.22%, n=127/314)
    4000 ×  -9.5   27.17 →  30.39 g/s  (+11.87%, n=48/54)
     800 ×  -8.5    5.50 →   6.06 g/s  (+10.18%, n=278/703)
    2200 ×  -1.5   39.69 →  43.70 g/s  (+10.09%, n=252/269)
    4000 × -11.5   11.08 →  12.16 g/s  (+9.78%, n=32/40)
    2200 ×  -2.0   37.89 →  41.28 g/s  (+8.96%, n=79/182)
    1900 ×  -8.0   14.39 →  15.51 g/s  (+7.77%, n=203/143)
    1900 ×  -8.5   12.77 →  13.65 g/s  (+6.88%, n=469/210)
    1200 × -10.0    5.68 →   6.06 g/s  (+6.60%, n=1141/441)
    1200 × -10.5    4.82 →   5.12 g/s  (+6.24%, n=63/74)

  Top VE LOSSES:
    1200 ×  -8.5    7.53 →   6.51 g/s  (-13.52%, n=372/49)
    1200 ×  -9.0    7.46 →   6.65 g/s  (-10.97%, n=3495/513)
    2200 ×  -6.0   24.23 →  22.83 g/s  (-5.77%, n=548/237)
    3700 × -10.5   16.93 →  15.97 g/s  (-5.65%, n=137/34)
    3700 ×  +2.5   96.62 →  91.17 g/s  (-5.64%, n=33/38)
    2200 × -10.5    8.77 →   8.27 g/s  (-5.63%, n=972/341)
    2600 ×  -0.5   50.11 →  47.39 g/s  (-5.44%, n=34/471)
    3700 ×  -9.0   24.66 →  23.43 g/s  (-5.01%, n=80/88)
    2200 ×  -5.0   28.33 →  27.11 g/s  (-4.28%, n=343/443)
    3000 × -10.5   12.14 →  11.67 g/s  (-3.94%, n=1091/337)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.10 vs 20.9
  cells with data — 20.9: 211, 20.10: 200
  overlap (≥30 samples in each): 129
  cells with |Δ| ≥ 3%: 51

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.9 → 20.10):
    1200 ×  -8.5    6.51 →   8.55 g/s  (+31.38%, n=49/811)
    1200 × -10.5    5.12 →   5.94 g/s  (+16.12%, n=74/66)
    1200 ×  -9.0    6.65 →   7.57 g/s  (+13.98%, n=513/2979)
    3300 × -11.0    9.65 →  10.79 g/s  (+11.75%, n=193/304)
    3700 × -10.5   15.97 →  17.62 g/s  (+10.31%, n=34/33)
    2200 ×  -6.0   22.83 →  24.88 g/s  (+8.99%, n=237/428)
    2200 ×  -3.5   32.38 →  34.48 g/s  (+6.47%, n=224/261)
    2200 ×  -5.0   27.11 →  28.77 g/s  (+6.12%, n=443/383)
    3300 × -10.5   14.32 →  15.15 g/s  (+5.78%, n=44/74)
    1900 ×  -4.0   26.27 →  27.71 g/s  (+5.48%, n=90/190)

  Top VE LOSSES:
    2600 × -10.5   10.73 →   9.90 g/s  (-7.66%, n=1188/590)
    3300 ×  -8.5   24.12 →  22.57 g/s  (-6.44%, n=495/271)
    3000 ×  -0.5   56.18 →  53.00 g/s  (-5.67%, n=43/53)
    1900 ×  -8.0   15.51 →  14.64 g/s  (-5.57%, n=143/282)
     800 ×  -8.5    6.06 →   5.73 g/s  (-5.41%, n=703/245)
     800 × -10.0    4.30 →   4.07 g/s  (-5.36%, n=314/87)
    3300 ×  +0.5   68.63 →  65.09 g/s  (-5.16%, n=143/50)
    3000 ×  -1.5   52.28 →  49.68 g/s  (-4.98%, n=290/32)
    3000 ×  -0.0   59.26 →  56.32 g/s  (-4.95%, n=44/71)
    1900 ×  -5.5   22.52 →  21.46 g/s  (-4.73%, n=129/91)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 185
  overlap (≥30 samples in each): 113
  cells with |Δ| ≥ 3%: 37

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    1200 ×  -7.0   12.03 →  13.42 g/s  (+11.56%, n=98/31)
    3300 ×  -8.5   22.57 →  24.34 g/s  (+7.86%, n=271/449)
    2200 × -10.5    8.44 →   9.00 g/s  (+6.61%, n=891/1214)
    1900 × -10.0    8.88 →   9.36 g/s  (+5.34%, n=198/207)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.16 g/s  (+4.74%, n=98/449)
    2200 ×  -9.5   12.70 →  13.21 g/s  (+4.03%, n=859/765)
    3300 ×  -7.5   28.63 →  29.70 g/s  (+3.72%, n=123/585)
    3000 ×  -5.5   34.31 →  35.53 g/s  (+3.56%, n=481/243)
    2200 ×  -2.0   40.49 →  39.21 g/s  (-3.15%, n=378/350)

  Top VE LOSSES:
    1200 ×  -8.5    8.55 →   7.22 g/s  (-15.56%, n=811/299)
    1200 × -10.5    5.94 →   5.40 g/s  (-9.18%, n=66/173)
    3300 × -11.0   10.79 →   9.83 g/s  (-8.88%, n=304/420)
    1900 ×  -5.0   24.22 →  22.42 g/s  (-7.44%, n=178/288)
     800 × -10.0    4.07 →   3.78 g/s  (-7.11%, n=87/389)
    3300 ×  -5.0   44.06 →  41.07 g/s  (-6.78%, n=79/209)
    1900 ×  -4.5   25.80 →  24.12 g/s  (-6.48%, n=212/47)
     800 ×  -8.0    6.05 →   5.69 g/s  (-6.06%, n=30/45)
    3300 × -10.0   17.39 →  16.42 g/s  (-5.57%, n=97/191)
     800 ×  -8.5    5.73 →   5.44 g/s  (-5.20%, n=245/308)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 52  mean|c|= 1.42%  median|c|= 1.28%  in_tol= 84.6%  max= 3.7%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)

## VE proxy: 20.12 vs 20.11
  cells with data — 20.11: 185, 20.12: 299
  overlap (≥30 samples in each): 126
  cells with |Δ| ≥ 3%: 47

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.11 → 20.12):
    1600 × -10.0    7.10 →   8.11 g/s  (+14.36%, n=223/387)
    1900 ×  -9.5   10.18 →  11.46 g/s  (+12.53%, n=215/364)
    1600 ×  -9.5    8.35 →   9.27 g/s  (+11.06%, n=265/2157)
     800 ×  -9.0    4.63 →   4.96 g/s  (+7.01%, n=1096/1298)
    2600 × -10.5   10.00 →  10.69 g/s  (+6.85%, n=492/1344)
    1600 ×  -8.5   10.94 →  11.67 g/s  (+6.67%, n=528/548)
    1900 ×  -8.5   13.12 →  13.92 g/s  (+6.11%, n=523/496)
    1900 ×  -9.0   11.68 →  12.39 g/s  (+6.05%, n=217/312)
    2600 × -10.0   12.09 →  12.82 g/s  (+6.02%, n=242/882)
    3000 × -10.5   11.57 →  12.23 g/s  (+5.70%, n=413/947)

  Top VE LOSSES:
    3700 × -12.0    9.98 →   8.46 g/s  (-15.20%, n=115/90)
    3700 ×  -8.5   29.30 →  26.47 g/s  (-9.65%, n=272/456)
    3700 ×  -9.0   25.87 →  23.56 g/s  (-8.93%, n=106/571)
    1200 ×  -7.0   13.42 →  12.47 g/s  (-7.06%, n=31/57)
    1200 ×  -8.5    7.22 →   6.78 g/s  (-6.18%, n=299/50)
    3300 ×  -9.5   19.84 →  18.63 g/s  (-6.11%, n=433/2323)
    3700 ×  -7.5   35.24 →  33.30 g/s  (-5.52%, n=222/780)
    3300 × -10.5   14.46 →  13.69 g/s  (-5.36%, n=219/291)
    3300 ×  -8.0   27.16 →  25.73 g/s  (-5.25%, n=449/1173)
    3700 ×  -8.0   32.13 →  30.45 g/s  (-5.23%, n=115/396)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.11: cells= 52  mean|c|= 1.42%  median|c|= 1.28%  in_tol= 84.6%  max= 3.7%
              20.12: cells= 70  mean|c|= 2.39%  median|c|= 1.88%  in_tol= 84.3%  max= 3.8%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.13 vs 20.12
  cells with data — 20.12: 299, 20.13: 280
  overlap (≥30 samples in each): 172
  cells with |Δ| ≥ 3%: 97

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.12 → 20.13):
    3700 × -11.0   12.12 →  14.33 g/s  (+18.16%, n=124/34)
    3700 × -12.0    8.46 →   9.72 g/s  (+14.88%, n=90/826)
    4000 ×  -9.5   25.91 →  29.40 g/s  (+13.50%, n=98/40)
    2200 ×  +0.0   42.92 →  47.66 g/s  (+11.04%, n=40/49)
    2200 ×  +0.5   42.87 →  47.43 g/s  (+10.63%, n=36/39)
    3700 ×  -8.5   26.47 →  29.17 g/s  (+10.18%, n=456/430)
    3700 ×  -9.0   23.56 →  25.83 g/s  (+9.64%, n=571/296)
    4000 ×  -3.0   59.72 →  64.72 g/s  (+8.37%, n=129/73)
    4000 ×  -4.0   54.65 →  59.21 g/s  (+8.35%, n=183/138)
    3300 × -11.0    9.62 →  10.42 g/s  (+8.29%, n=1982/404)

  Top VE LOSSES:
    1200 ×  -9.5    6.68 →   5.57 g/s  (-16.66%, n=5668/298)
    4000 × -12.0   12.17 →  10.97 g/s  (-9.82%, n=115/40)
     800 ×  -9.0    4.96 →   4.67 g/s  (-5.79%, n=1298/80)
    1200 × -10.0    5.86 →   5.58 g/s  (-4.75%, n=1713/1065)
    1900 ×  -9.0   12.39 →  11.82 g/s  (-4.63%, n=312/41)
    1900 ×  -9.5   11.46 →  10.93 g/s  (-4.57%, n=364/164)
    1600 × -11.0    6.52 →   6.24 g/s  (-4.34%, n=189/777)
     800 ×  -9.5    4.23 →   4.10 g/s  (-3.19%, n=22846/8149)
    3300 × -11.5    9.38 →   9.08 g/s  (-3.17%, n=2877/3415)
    3700 ×  +0.0   69.92 →  72.04 g/s  (+3.04%, n=974/280)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.12: cells= 70  mean|c|= 2.39%  median|c|= 1.88%  in_tol= 84.3%  max= 3.8%
              20.13: cells= 57  mean|c|= 1.12%  median|c|= 1.25%  in_tol= 91.2%  max= 2.6%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.14 vs 20.13
  cells with data — 20.13: 280, 20.14: 313
  overlap (≥30 samples in each): 160
  cells with |Δ| ≥ 3%: 77

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.13 → 20.14):
    1900 × -11.5    5.69 →   7.37 g/s  (+29.68%, n=113/271)
    1200 ×  -9.5    5.57 →   7.13 g/s  (+27.97%, n=298/2775)
     800 ×  -9.0    4.67 →   5.65 g/s  (+20.92%, n=80/309)
    3000 × -11.0    9.38 →  10.94 g/s  (+16.64%, n=1866/430)
    2600 × -11.0    8.54 →   9.87 g/s  (+15.52%, n=2034/917)
    3300 × -11.0   10.42 →  11.92 g/s  (+14.41%, n=404/164)
    2200 × -11.0    7.84 →   8.77 g/s  (+11.88%, n=713/799)
    2600 × -10.0   13.17 →  14.64 g/s  (+11.13%, n=336/1009)
    3000 × -10.5   12.62 →  13.83 g/s  (+9.57%, n=740/711)
    2600 × -10.5   11.24 →  12.16 g/s  (+8.13%, n=627/611)

  Top VE LOSSES:
    1600 ×  -9.5    9.90 →   8.76 g/s  (-11.52%, n=62/2307)
    1900 ×  -8.5   14.72 →  13.89 g/s  (-5.62%, n=94/100)
    1900 × -10.0    9.92 →   9.52 g/s  (-4.09%, n=135/144)
    2600 ×  -3.5   41.43 →  39.90 g/s  (-3.69%, n=180/352)
    3000 ×  -3.5   44.03 →  45.37 g/s  (+3.03%, n=950/379)
    3700 ×  +0.5   75.12 →  77.42 g/s  (+3.05%, n=302/774)
    3000 ×  -9.0   19.75 →  20.36 g/s  (+3.10%, n=1836/1634)
     800 × -10.0    3.97 →   4.10 g/s  (+3.11%, n=3235/19999)
    3300 × -11.5    9.08 →   9.37 g/s  (+3.12%, n=3415/2505)
    3000 ×  -1.5   50.46 →  52.08 g/s  (+3.20%, n=664/500)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.13: cells= 57  mean|c|= 1.12%  median|c|= 1.25%  in_tol= 91.2%  max= 2.6%
              20.14: cells= 61  mean|c|= 0.66%  median|c|= 0.74%  in_tol= 95.1%  max= 2.6%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.15 vs 20.14
  cells with data — 20.14: 313, 20.15: 272
  overlap (≥30 samples in each): 177
  cells with |Δ| ≥ 3%: 144

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.14 → 20.15):
    4000 × -12.0   11.56 →  11.98 g/s  (+3.65%, n=185/71)
    2200 ×  +1.5   48.80 →  47.29 g/s  (-3.09%, n=30/251)
    1900 ×  -6.5   18.92 →  18.31 g/s  (-3.24%, n=45/159)
    2600 ×  -4.0   38.96 →  37.66 g/s  (-3.34%, n=439/265)
    2600 ×  -4.5   37.32 →  36.05 g/s  (-3.40%, n=403/388)
    3000 ×  -6.5   31.18 →  30.12 g/s  (-3.41%, n=559/658)
    3700 ×  -4.0   51.59 →  49.80 g/s  (-3.46%, n=3240/995)
    3000 ×  -1.0   54.28 →  52.33 g/s  (-3.60%, n=394/856)
    3000 ×  -4.5   40.98 →  39.47 g/s  (-3.69%, n=572/1260)
     800 ×  -9.5    4.34 →   4.18 g/s  (-3.70%, n=14133/4590)

  Top VE LOSSES:
     800 ×  -7.5    8.11 →   5.56 g/s  (-31.44%, n=55/412)
     800 ×  -8.0    7.89 →   5.73 g/s  (-27.37%, n=52/3016)
    1200 ×  -7.0   14.21 →  11.39 g/s  (-19.79%, n=36/112)
    3300 × -11.0   11.92 →   9.57 g/s  (-19.70%, n=164/1318)
     800 ×  -8.5    6.87 →   5.53 g/s  (-19.47%, n=158/1295)
    1200 ×  -7.5   12.96 →  10.73 g/s  (-17.20%, n=57/227)
    3000 × -11.0   10.94 →   9.09 g/s  (-16.94%, n=430/5522)
    3300 × -12.0    9.29 →   7.74 g/s  (-16.65%, n=1554/39)
    2600 × -11.0    9.87 →   8.24 g/s  (-16.52%, n=917/6882)
    2200 × -11.5    7.70 →   6.48 g/s  (-15.76%, n=2178/340)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.14: cells= 61  mean|c|= 0.66%  median|c|= 0.74%  in_tol= 95.1%  max= 2.6%
              20.15: cells= 60  mean|c|= 0.81%  median|c|= 1.07%  in_tol= 80.0%  max= 3.2%
    verdict: LOSS — VE down + trim worse

## VE proxy: 20.16 vs 20.15
  cells with data — 20.15: 272, 20.16: 163
  overlap (≥30 samples in each): 101
  cells with |Δ| ≥ 3%: 49

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.15 → 20.16):
    1200 ×  -8.5    8.48 →   9.92 g/s  (+17.00%, n=514/211)
     800 ×  -7.5    5.56 →   6.44 g/s  (+15.77%, n=412/386)
    1200 ×  -9.0    7.33 →   8.31 g/s  (+13.34%, n=2528/333)
    1200 ×  -9.5    6.57 →   7.35 g/s  (+11.89%, n=2302/984)
    2200 ×  -5.0   27.33 →  30.58 g/s  (+11.88%, n=229/61)
    2200 ×  -4.5   30.02 →  33.53 g/s  (+11.71%, n=260/45)
     800 ×  -8.0    5.73 →   6.38 g/s  (+11.38%, n=3016/705)
    1200 ×  -8.0    9.54 →  10.60 g/s  (+11.04%, n=355/118)
    3300 × -11.0    9.57 →  10.36 g/s  (+8.20%, n=1318/30)
     800 ×  -8.5    5.53 →   5.97 g/s  (+7.87%, n=1295/158)

  Top VE LOSSES:
    2600 × -11.5    7.64 →   6.83 g/s  (-10.58%, n=560/100)
    3000 × -11.5    8.86 →   8.26 g/s  (-6.77%, n=2881/188)
    1600 ×  -8.0   12.10 →  11.35 g/s  (-6.20%, n=489/137)
    2600 × -10.0   12.95 →  12.29 g/s  (-5.11%, n=632/216)
    3000 × -10.5   11.94 →  11.49 g/s  (-3.80%, n=1201/105)
    1900 ×  -9.5   10.71 →  10.33 g/s  (-3.58%, n=376/48)
    2600 ×  -7.0   24.58 →  23.71 g/s  (-3.56%, n=386/319)
    3000 ×  -7.5   25.48 →  26.33 g/s  (+3.34%, n=905/343)
    1900 × -11.0    7.08 →   7.31 g/s  (+3.37%, n=746/359)
    1900 ×  -6.0   19.31 →  19.97 g/s  (+3.41%, n=163/50)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.15: cells= 60  mean|c|= 0.81%  median|c|= 1.07%  in_tol= 80.0%  max= 3.2%
              20.16: cells= 43  mean|c|= 1.79%  median|c|= 1.69%  in_tol= 69.8%  max= 4.5%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)


## 2026-05-30 — log: 5-30 20.16/log0001.csv — rom: 20.16 — **CATASTROPHIC −11.8° KNOCK + IDC SATURATION; ANCHOR/BUILD MISMATCH FLAGGED**

48.8 min, 67,872 samples @ 25 Hz, 35 cols.

**ROM fingerprint — CRITICAL DRIFT:** Current 20.16.bin md5 = `b8bd7091b918ab16820eb05dd7aebf7e` (mtime 2026-05-30 14:16:45 UTC). Anchor was `9e47549801946d8ada6c4a6e562f49f4`. **Dean re-flashed 20.16 today.** Re-ran binary diff vs 20.15:

- **Target Boost (0xC1340): RAISED at 16 cells.** Anchor said "UNCHANGED." Actual deltas +1.99 to +8.01 psi. Headline cells: +7.00, +7.50, +8.01 psi. This is the dominant change in the new build.
- **Initial WGDC (0xC1150): LOWERED at 2 cells.** 70.20%→67.01% and 66.95%→63.96% (Δ ≈ −3 pts each). Anchor said "raised to ~67% at WOT column" — current build has the lower values, not the raise.
- **Base Timing × 4 tables (all identical):** 5 small runs each, much smaller pyramid than anchor described.
- **Sport + Sport Sharp + Intelligent pedal maps:** all 3 updated identically (12-cell Sport diff shown earlier, repeated in Sharp/Intel).
- **MAF Sensor Scaling: UNCHANGED** (matches anchor — only thing that does).
- 185 bytes / 81 runs total.

The active build is DIFFERENT from what the anchor described. Treat all anchor-cited 20.16 claims as stale; this entry reflects the build actually flashed today.

**Drive shape:** mostly partial-throttle cruise with a few aggressive tip-ins. 78% CL=8, 20% OL=10, 1.6% warm-up. Peak MAF V 4.34 (well under 4.8). Throttle≥95% sustained ≥1 s: 0 qualifying pulls. 9 APP-based pull ramps detected; two were ramps the driver shoved to TPS=100% briefly but never sustained.

**HEADLINE EVENT #1 — Sample 67380–67429 (t=2923.4–2925.3 s): FBKC ratchet to −11.80°.**
Tip-in from coast into spool. At first knock onset (s67380): RPM 2627 × **load 1.045 g/rev** × mrp 2.71 psi (climbing, target 3.6) × Throttle 25.88% × APP 23.14% × Timing 16° × **AVCS 19-20°** × wgdc pegged 74.9 × wbo2 13.37 / FFB 12.35 (engine 1.0 AFR RICHER than commanded after lag — **not a lean failure**). FBKC ratchets in 9 samples (0.36 s): −1.4, −2.8, −4.2, −5.6, −7.0, −8.4, −9.8, −11.2, −11.8. Held at −11.8 for ~2 s. Driver lifted; re-attempted same spool 0.5 s later (s67442); cell fired again at −1.4. **IAM stayed 1.0, FLKC stayed 0** — no learning damage, but the FBKC budget got fully spent twice on the same operating cell within 1.5 s.

The first-knock cell (2627, 1.045) sits squarely in the **2200-3300 × 1.0-1.4 ghost zone** that's persisted across 6+ revs. The 20.16 base-timing pull at 2600-3300 × L=1.67-2.37 **does not cover this cell** (load axis lower than pull region). Mechanism candidates: AVCS plateau at 19-20° + raised Target Boost driving harder spool into the cell + un-pulled timing.

**HEADLINE EVENT #2 — Sample 26357 (t=1070.9 s): IDC saturated at 101.86%.**
At PARTIAL THROTTLE (TPS 54.51%, APP 53.73%), RPM 4923 × load 3.81 × mrp 17.68 psi (target 17.90 → attainment 0.99). IPW 24.83 ms at 4923 RPM = injector duty cycle physically ≥100%. wbo2 10.46 / FFB 11.10 → engine 0.6 AFR richer than commanded. 3 samples ≥100% IDC, 49 samples ≥85% IDC. The 20.16 Target Boost raises plus the existing OL fueling tables are demanding more fuel than the injectors can deliver at this duty cycle. **Injector swap (already on the horizon per `project_injector_upgrade.md`) is no longer optional under the 20.16 boost targets.**

**Knock summary:**
- FBKC<0 samples: 411 across 11 clusters / 36 deepening events / FBKC min −11.80
- FLKC stayed at 0 throughout (no learned ratchet)
- IAM stayed at 1.0 throughout (no learned timing damage)
- Top clusters: s67380-67429 (n=104, RPM 2298-2668, the −11.8 event), s37658-37761 (n=104, similar zone, FBKC min −11.2), s37269-37314 (n=46, −4.2), s37347-37385 (n=39, −7.0)

**Ghost-zone (2200-3300 × 1.0-1.4) FBKC<0 rate (apples-to-apples, samp/zone-min):**
- 20.13 5-22: 22.2
- 20.14 5-23 L3: 14.1
- 20.15 5-28: 24.2
- **20.16 5-30: 156.0** — 6.4× worse than 20.15. Even excluding the −11.8 cluster, the remainder of the ghost-zone samples still puts the rate at ~50/min — 2× the 20.15 baseline.

**AFL drift — HOLDING, not deepening.** CL filter (CL=8, FFB≤14.7, |corr|<25, APP>2): n=23,865.
- AFL median: **−2.34** (identical to 5-28)
- AFL mean:  −1.46 (improved from 5-28 −1.85)
- >|2%|: 53.5% (was 56.5%)
- AFC mean: −0.37 (clean, not clamping)
- AFL by MAF V band: AFL=−2.34 floor at V=1.6–2.0 (light cruise), then AFL=0 at V≥2.1 — same shape as 5-28; not deepening but not reverting. ROM didn't touch MAF Scaling, so this is unchanged sensor/injector/fuel-pressure drift — consistent with the hypothesis space in `project_afl_drift_5_28.md`.

**Tip-in lean spikes (strict detector, n=60 in this log):**
- Overall mean lean: +3.83 AFR (vs 5-28 +2.35, +63% regression direction)
- <1500 RPM: +4.11 (vs 5-28 +3.12)
- 1500-2000 RPM: +3.37 (vs 5-28 +2.99) — still better than 20.14 L3 +4.73
- 2000-2500 RPM: +3.60 (vs 5-28 +2.52)
- **Caveat: n=60 vs 5-28 n=1816** — small sample. Direction is concerning but not statistically locked. The 20.16 pedal map raised APP=16.5% column (+0.24 to +0.98%), which would deliver MORE air sooner during a tip-in — that mechanism is consistent with bigger lean spikes if accel-enrichment can't keep up. Worth a focused tip-in log next session.

**AVCS swing in 28-36 MPH × APP≤20:**
- Inband samples: 9,202 (6.13 min)
- AVCS swings (rolling 1 s, max−min ≥10°, std(RPM)<50, std(load)<0.05): 380 samples → **2.48 clu/min**
- vs 5-2 (20.10): 5.84, 5-11 (20.11): 5.60 — **down**. The 20.16 build is calmer in this band.

**WOT pulls:** 0 qualifying (Throttle≥95% sustained ≥1 s with peak mrp ≥7). 9 partial-throttle ramps with peak mrp 6-19 psi; best attainment 1.08 (s33654, 3rd-gear partial). Boost in-boost median attainment 0.857, mean 0.711 — undertarget. New higher Target Boost in 20.16 isn't being reached; the turbo isn't natural-flow-capable at the new targets in the operating-points logged.

**FLKC zone (3000 × 2.13) targeted by 20.16 base-timing pull:** only 101 samples landed inside the pulled box (2600-3300 × 1.67-2.37) — engine never made the load to test it. Cannot score the pull from this log.

**MAF V peak:** 4.34 V — well under 4.8 bar.
**IAM:** 1.0 throughout — no learned timing damage.

**Prior-flagged areas re-checked:**
- **Ghost-zone knock 2200-3300 × 1.0-1.4:** **MAJOR REGRESSION.** 156 samp/min vs 20.15's 24.2. Driven by Target Boost raise causing harder spool into un-protected ghost zone cells.
- **AFL drift:** **STEADY** at −2.34 median. Not deepening, not reverting. Open.
- **20.15 tip-in fix:** **PROVISIONAL REGRESSION** (+3.83 vs +2.35), but n=60 is too small. Re-log needed.
- **FLKC 3400-3800 × high-load (5-28 ratched to −1.75):** **NOT RE-OBSERVED** in this log (9 FBKC<0 in the box, no FLKC). Either zone wasn't visited under conditions to trigger or the 20.16 timing pull helped; can't separate.
- **AVCS 28-36 MPH cruise band:** **IMPROVED.** 2.48 clu/min vs 5.6-5.8 prior.

**New issues / surfaced:**
- **(P0) Ghost-zone regression severe enough to risk IAM ratchet.** Two −11.x knock events in the same log. If next drive repeats the partial-throttle spool through 2627×1.05, FLKC will start ratcheting. Action candidates: extend 20.16 base-timing pull DOWN to L=1.0-1.2 at R=2400-3000, OR pull AVCS back from 20° plateau at the same cell, OR drop Target Boost back at the cells driving harder spool into the ghost zone. Need to pick one to attribute.
- **(P0) Injector saturation at partial-throttle high-boost OL.** IDC>100% at TPS 54% × RPM 4923. The 20.16 boost raise pushes existing injectors past their physical limit. Injector swap is now blocking further boost work; alternatively, OL fueling target leaned out at this cell to reduce IPW demand.

**Staged for next session:**
- Re-flash decision needed: roll Target Boost back to 20.15 at the ghost-zone-feeding cells, OR pull timing at L=1.0-1.2 × R=2400-3000 in next build, OR leave 20.16 alone and gather more data to see if knock reproduces.
- Update `current_rev_anchor.md` to reflect ACTUAL 20.16 build (b8bd7091, not 9e475498). Anchor's "Target Boost UNCHANGED" / "Initial WGDC raised" claims are wrong for the current build.
- One more 20.16 log to confirm AFL drift status (drift is steady, not deepening — close to acting on MAF investigation if it holds 2 more logs).
- Targeted tip-in log on 20.16 — Dean does deliberate small APP rises across 1000-3000 RPM band, 30+ events min, so lean-spike regression can be confirmed/refuted at n≥200.

---

## 2026-05-28 — log: 5-28 20.15/log0001.csv — rom: 20.15 — TIP-IN FIX PARTIAL CONFIRM; AFL drift + transient FLKC -1.75 flagged

164.2 min, 246,366 samples @ 25 Hz, 35 cols. ROM bin md5 `55f28ef9d7c22344a79b3f20a9994f5e` (unchanged from 5-24 — same 20.15 build that produced 5-25 and 5-26 logs). This is the 3rd 20.15 log and the biggest by far.

**Drive shape:** Heavily cruise-weighted — 73% of warm samples in 2500-3500 RPM band, only 71 in-boost samples (mrp>5 with throttle>50), Throttle>95% for 12 samples total (0.5 s), peak MAF V=4.0, peak IDC 77.2%. No qualifying WOT pulls.

**AVCS sanity (post-reflash lockout check):** PASS — overall p95=21°, max=30°, 2000-3500 band median=19°, p95=21°. Cam working.

**Baseline-sweep health bars:**
- AFL: median **-2.34%**, mean -1.85%, 56.5% of CL samples outside ±2% (acceptable but at the edge of the ±5% ideal-window margin). **Drift trend:** AFL median has walked 0 → 0 → -1.07 → **-2.34** across 5-22 (20.13) / 5-23 L1 (20.14) / 5-23 L3 (20.14) / 5-28 (20.15). Monotonic and now sitting outside the ±2% ideal band. Convention reminder: AFL negative = ECU has learned engine runs rich and is pulling fuel via long-term trim. Consistent with MAF over-reading at the V-range exercised by this drive (V=1.5-3.0 cruise).
- AFC: mean +1.18%, clamp <0.05%. Clean.
- IDC: peak 77.2%, p99 29.7% — under the 85% bar.
- MAF V: peak 4.0 V, no samples >4.8 V — under the bar (and no WOT to exercise high-V region).
- Boost: only 71 samples in boost. p05 mrp-target delta -8.64 (target running ahead in low-spool transitions). Can't draw conclusions on boost control from this log.

**Knock:** 1153 FBKC<0 samples / 32 deepening events / FBKC min -7.00. FLKC traveled **down to -1.75** (deeper than any prior 20.15 log; deeper than 5-23 20.14 L3's -1.0 latch), then recovered to 0 by end of log. Time at FLKC<0: 11.3 s (vs 5-23 L3's 42.7 s, vs 5-26's 0 s). Less persistent but more intense single excursion.

  Top knock cells (FBKC<0 sample count):
  - (2500, 1.19): 154
  - (3250, 1.19): 143
  - (3250, 1.02): 114
  - (2750, 1.19): 102
  All squarely inside the **2200-3300 × 1.0-1.4 ghost zone**.

  **Ghost-zone knock rate (apples-to-apples, FBKC<0 samples per zone-minute):**
  - 20.13 5-22: 22.2 samp/min
  - 20.14 5-23 L3: 14.1 samp/min
  - 20.15 5-28: 24.2 samp/min
  Ghost zone is alive and active on 20.15. Not regressed vs 20.13 baseline; not improved vs 20.14.

  **FLKC walk events (all OL, 3400-3800 RPM × load 2.0-3.1 × mrp 7-18 psi — the "high-RPM mid-load OL" open-issue cluster):**
  - s=182165 (R3426 × L=3.07 × 17.97 psi): instant -1.0 ratchet (large single step, unusual)
  - s=186771-186778 (R3386-3413 × L=2.5-2.7): standard 0→-0.75 ratchet
  - s=196044-196051 (R3400-3429 × L=2.0-2.2): standard 0→-0.75
  - s=199983-199993 (R3407-3415 × L=2.99-3.11 × 17.4 psi): **walked to -1.75 (biggest)**
  - s=222902-223017 (R3404-3565 × L=2.6-2.9): walked to -1.5
  - s=223047-223050: brief +1.25/-1.25 spike-recover
  20.15 didn't touch base timing or boost in this zone (only tip-in fueling), so the persistence is expected.

**Tip-in lean-spike (strict detector — CL/OL=7 excluded, fuel-cut excluded, wbo2 saturation gated):**

| RPM band | 20.14 5-23 L3 (n=1703) | 20.15 5-26 (n=122) | 20.15 5-28 (n=1816) |
|---|---|---|---|
| <1500 | +3.39 | +3.08 | +3.12 |
| 1500-2000 | +4.73 | +2.06 | **+2.99** (−37% vs L3) |
| 2000-2500 | +2.84 | +2.64 | +2.52 (−11%) |
| 2500-3000 | +2.54 | +1.28 (n=4) | **+2.06** (−19%) |
| 3000-3500 | +2.35 | +2.12 (n=3) | +2.06 (−12%) |
| 3500+ | +2.21 | — | +3.00 (n=25 — small) |
| OVERALL | +2.85 | +2.55 | **+2.35** (−18%) |

Note: prior 5-26 review compared bands with a stricter (now-irreproducible) detector that produced n=38 / +2.21 overall. Under a uniform same-code rerun applied to all three logs, 20.14 L3 lands at +2.85 overall (not +2.57 quoted in memory), 5-26 at +2.55, and 5-28 at +2.35. The improvement direction holds — 20.15 is better than 20.14 baseline in 1500-3500 RPM bands — but the magnitude is closer to **18% overall** than the 40-50% the 5-26 single-log suggested. The 5-26 numbers were small-sample optimism.

**<1500 band shows no meaningful improvement** on 5-28 (n=246, +3.12 vs L3 n=316, +3.39). The 20.15 changeset's APP-gate at 0.85% may still be above the tiniest tip-in deltas at very low RPM, or the BE-axis isn't active at idle-region loads. Worth a future look.

**Worst lean spikes are detector artifacts:** Top 5 spikes on 5-28 (8.7-14.4 lean) are all wbo2-transport-lag artifacts at coast→tip-in transitions where wbo2 was still saturated lean (>17 AFR) from prior DFCO/idle when the tip-in fired. The 8-sample lag-shift isn't enough at <1500 RPM where exhaust transport is slower. Detector enhancement deferred (gate on pre-tipin wbo2 saturation).

**MAF correction by V band (re-check of 5-12 mid-V slope walk):** 5-12 had a monotonic negative drift at V=1.91-2.45. **Does NOT cleanly reproduce on 5-28.** Pattern is now:
- V=1.55-1.65 cluster: median -2.34% (small but offset)
- V=1.80-1.85 cluster: median -2.34/-1.56% (n=4345/3847, real)
- V=1.90-2.10: median 0 to +0.78% (slightly positive — opposite of 5-12)
- V=2.15-2.90: median 0 to -0.78%
No basis for a mid-V refit on this evidence. The AFL whole-log drift is the cleaner signal.

**Stutter quick check (28-36 MPH × APP≤20, 1s AVCS swing ≥10°, std(RPM)<50, std(load)<0.05):** 607 windows in 8.37 in-band minutes = 72.5/min. Vastly higher than 5-11's 5.60/min under the same SOP. Worth a careful look but I want to re-verify the methodology against the 5-11 detector code before raising it as a regression — could be a noise difference between the two implementations.

**Prior-flagged areas re-checked:**
- AVCS post-reflash lockout: PASSED (cam healthy whole log).
- 20.15 tip-in fix: PARTIALLY CONFIRMED. 18% overall reduction vs L3 holds at n=1816. Strongest in 1500-2000 (-37%). No real improvement <1500 RPM.
- Ghost-zone knock (2200-3300 × 1.0-1.4): UNCHANGED — 24.2 samp/min vs 20.13 baseline 22.2.
- High-RPM mid-load OL FLKC cluster (3400-3800 × 2.0-3.1): ACTIVE — went to -1.75 transiently. 20.15 didn't address this zone; persistence expected.

**New observations:**
- **AFL monotonic drift toward -2.34% median across 20.13→20.14→20.15.** Long-term trim is increasingly pulling fuel — engine learned-rich. Direction: MAF over-read in cruise V-range, OR injector-flow drift, OR fuel-pressure drift. Watch on next log; if it continues, candidate for action.
- 5-12 V=1.91-2.45 monotonic slope walk did NOT reproduce. Pattern now scattered, not monotonic.

**Staged for next session:**
- Resolve stutter-detector methodology (72.5/min vs historical 5.6/min suggests measurement difference, not 13× regression). Pin the exact filter & re-baseline.
- One more substantial drive on 20.15 to lock in tip-in improvement (now n=1953 across 5-26+5-28 — call it confirmed at -18% overall if the next log holds).
- Decide on AFL drift: re-measure next log; if median stays ≤-2.0%, plan a MAF mid-V investigation against WB residuals (Josh F exp fit per `feedback_maf_no_cellwise_patches.md`).
- 20.15 still has no high-load OL action — FLKC excursion to -1.75 in 5-28 reinforces that the 4000-4400 × L≥1.5 cluster is open. Next ROM iteration candidate.

---

## 2026-05-26 — log: 5-26 20.15/log0001.csv — rom: 20.15 — TIP-IN FIX VALID (single log, n=38)

26.3 min drive across 4 chunks, 39,510 samples at 25 Hz. Mostly 1800-2300 RPM around-town. Bin md5 `55f28ef9d7c22344a79b3f20a9994f5e`, mtime 2026-05-24 02:10:13 UTC.

**AVCS sanity (post-reflash lockout check):** PASSED — warm p95=20°, max=28°, median 18° in 2000-3500 RPM band. The 5-25 lockout cleared with restart. Log is valid for scoring.

**Tip-in lean-spike comparison (peak `wbo2 − FFB` first 1 s post-tipin, 320 ms lag-corrected, fuel-cut filtered):**

| RPM band | 20.14 5-23 L1 (n=35) | 20.14 5-23 L3 (n=463) | 20.15 5-26 (n=38) |
|---|---|---|---|
| <1500 | +4.38 | +4.51 | **+2.73** (−40% vs L3) |
| 1500-2000 | +2.75 | +3.83 | **+1.86** (−51% vs L3) |
| 2000-2500 | +2.08 | +2.40 | **+1.82** |
| 2500-3000 | +0.49 | +2.23 | **+1.51** |
| 3000-3500 | +0.78 (n=1) | +2.16 | +3.11 (n=2) |
| OVERALL | +3.22 | +2.57 | **+2.21** |

20.15 changeset (accel-enrich throttle gate 2.0→0.85%, IPW gate 1.32→1.0 ms, applied counter 3→5, BE axis 0→6.7253 psi) is doing what it was designed to do. Biggest wins in the bands that historically had the worst spikes.

**Knock at tip-in:** 2/38 events (5.3%), comparable to 20.14 L1 (8.6%) and L3 (3.5%). No regression.
- s=19038: FBKC −1.4 on low-RPM 798→1637 tip-in, mrp stayed in vacuum — ghost-zone signature, not tip-in fueling.
- s=25854: FBKC −2.8 at boost-crossing moment (mrp first +0 at s=25901, BE=−5.88 psi). Spool-up knock, not tip-in.

**Worst lean spike:** +5.51 at s=21006 (RPM 690.75, OL state). KNOCK_FLAG ×3 but FBKC=0. Very-low-RPM corner — possibly below the new gate window. Worth eyeballing if Dean cares.

**IPW step in 400 ms post-tipin:** median 1.54 ms on 20.15 vs 2.05 ms on 20.14 L3 — smaller bump, longer apply, smoother delivery. Consistent with design intent.

**Prior-flagged areas re-checked:**
- AVCS post-reflash lockout: resolved by restart, log valid.
- Tip-in lean spike: improved across all bands with sufficient n.

**New issues:** None opened. 3000-3500 band (n=2) and very-low-RPM corner (n=1 at +5.51 spike) under-sampled.

**Staged for next session:**
- 1-2 more mixed 20.15 logs to confirm lean-spike improvement at n>100.
- Full SOP review on next 20.15 log (knock, MAF corr, cliffs, stutter, VE, WOT) — Dean called this thread short, full diag is next thread.

---

## 2026-05-25 — log: 5-25 20.15/log0001.csv — rom: 20.15 — DATA INVALID (AVCS LOCKOUT)

12.05 min, 12893 samples, 17.83 Hz. Drive shape: stop-and-go around-town with a mid-drive gas-station stop. **Post-reflash AVCS lockout active for the whole drive** — known intermittent quirk that a restart clears (see new memory `project_avcs_post_reflash_lockout.md`).

**AVCS lockout evidence:**
- Whole-log AVCS p95 = 7°, max = 11° (vs 22° / 31° on the 20.14 5-23 baseline)
- RPM 2000-3500 band: AVCS median 5-6° (working: ~19°)
- WOT pull at 4304 RPM: AVCS max 8° (working: 22-25°)
- 99.9% of samples at AVCS ≤ 10°

**Verdict: log is unusable for 20.15 gate scoring.** Knock metrics, fueling metrics, stutter signatures, and lean-event magnitudes are all contaminated because the cam was in the wrong place. Pre-drive gate readings (G1 marginal, G2 fail, G4 pass strong, G5 mixed) are not meaningful — discarded.

**What survives the contamination:**
- G3 BE-coverage shift (85.7% of events at BE ≥ 5 psi vs target >40%) — pure ROM-byte check, axis compression is in the bin and operating as designed.

**Lesson saved as memory:** `project_avcs_post_reflash_lockout.md` — on any first log after a fresh reflash, sanity-check AVCS p95 across the drive before scoring anything else. If p95 < 12°, treat as locked out and ask Dean to restart and re-drive.

**Required next step:** Dean restarts the car (clears AVCS lockout), drives a normal 30-60 min mixed log. Re-run gate scoring on that.

---

## ingest 2026-05-23 (rev 20.14) auto-rollup (2026-05-23 19:46)

## VE proxy: 20.14 vs 20.13
  cells with data — 20.13: 280, 20.14: 313
  overlap (≥30 samples in each): 160
  cells with |Δ| ≥ 3%: 77

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.13 → 20.14):
    1900 × -11.5    5.69 →   7.37 g/s  (+29.68%, n=113/271)
    1200 ×  -9.5    5.57 →   7.13 g/s  (+27.97%, n=298/2775)
     800 ×  -9.0    4.67 →   5.65 g/s  (+20.92%, n=80/309)
    3000 × -11.0    9.38 →  10.94 g/s  (+16.64%, n=1866/430)
    2600 × -11.0    8.54 →   9.87 g/s  (+15.52%, n=2034/917)
    3300 × -11.0   10.42 →  11.92 g/s  (+14.41%, n=404/164)
    2200 × -11.0    7.84 →   8.77 g/s  (+11.88%, n=713/799)
    2600 × -10.0   13.17 →  14.64 g/s  (+11.13%, n=336/1009)
    3000 × -10.5   12.62 →  13.83 g/s  (+9.57%, n=740/711)
    2600 × -10.5   11.24 →  12.16 g/s  (+8.13%, n=627/611)

  Top VE LOSSES:
    1600 ×  -9.5    9.90 →   8.76 g/s  (-11.52%, n=62/2307)
    1900 ×  -8.5   14.72 →  13.89 g/s  (-5.62%, n=94/100)
    1900 × -10.0    9.92 →   9.52 g/s  (-4.09%, n=135/144)
    2600 ×  -3.5   41.43 →  39.90 g/s  (-3.69%, n=180/352)
    3000 ×  -3.5   44.03 →  45.37 g/s  (+3.03%, n=950/379)
    3700 ×  +0.5   75.12 →  77.42 g/s  (+3.05%, n=302/774)
    3000 ×  -9.0   19.75 →  20.36 g/s  (+3.10%, n=1836/1634)
     800 × -10.0    3.97 →   4.10 g/s  (+3.11%, n=3235/19999)
    3300 × -11.5    9.08 →   9.37 g/s  (+3.12%, n=3415/2505)
    3000 ×  -1.5   50.46 →  52.08 g/s  (+3.20%, n=664/500)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.13: cells= 57  mean|c|= 1.12%  median|c|= 1.25%  in_tol= 91.2%  max= 2.6%
              20.14: cells= 61  mean|c|= 0.66%  median|c|= 0.74%  in_tol= 95.1%  max= 2.6%
    verdict: WIN — VE up + trim tighter


## auto-generated rev rollup (2026-05-23 09:12)

## VE proxy: stock vs old_2023_base
  cells with data — old_2023_base: 53, stock: 210
  overlap (≥30 samples in each): 11
  cells with |Δ| ≥ 3%: 10

  Top VE GAINS (rpm × mrp psi → MAF g/s old_2023_base → stock):
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)

  Top VE LOSSES:
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
      old_2023_base: cells= 19  mean|c|= 5.12%  median|c|= 4.89%  in_tol=  0.0%  max= 7.5%
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.7 vs stock
  cells with data — stock: 210, 20.7: 244
  overlap (≥30 samples in each): 127
  cells with |Δ| ≥ 3%: 88

  Top VE GAINS (rpm × mrp psi → MAF g/s stock → 20.7):
    1200 ×  -9.0    7.19 →   9.19 g/s  (+27.86%, n=9552/292)
    3300 × -11.0    9.63 →  11.78 g/s  (+22.35%, n=105/318)
    2200 × -11.5    6.48 →   7.86 g/s  (+21.29%, n=69/3489)
    1600 × -11.0    5.70 →   6.80 g/s  (+19.23%, n=137/841)
    1600 ×  -8.5   10.34 →  12.25 g/s  (+18.43%, n=2742/606)
    2200 × -10.5    8.83 →  10.40 g/s  (+17.75%, n=1168/728)
    2600 × -11.5    7.02 →   8.22 g/s  (+17.08%, n=543/4905)
    1200 ×  -8.0    8.88 →  10.39 g/s  (+17.05%, n=323/95)
    1200 × -10.5    4.95 →   5.79 g/s  (+17.02%, n=79/1161)
    3300 × -12.0    8.21 →   9.58 g/s  (+16.71%, n=85/378)

  Top VE LOSSES:
    2200 ×  -4.5   31.44 →  28.47 g/s  (-9.46%, n=638/50)
    2200 ×  -4.0   34.10 →  31.08 g/s  (-8.86%, n=749/184)
    3300 × -10.5   16.63 →  15.47 g/s  (-6.97%, n=43/608)
    2200 ×  -3.5   35.52 →  33.43 g/s  (-5.89%, n=761/125)
    3700 ×  -9.5   23.92 →  22.66 g/s  (-5.26%, n=65/276)
    3300 ×  -7.0   36.20 →  34.35 g/s  (-5.13%, n=32/1354)
    4000 × -10.5   22.67 →  21.51 g/s  (-5.12%, n=98/31)
    2200 ×  -5.0   29.03 →  27.73 g/s  (-4.51%, n=907/114)
    3700 ×  -7.5   36.12 →  34.60 g/s  (-4.22%, n=90/474)
    3700 ×  -6.5   41.41 →  39.70 g/s  (-4.11%, n=134/663)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.8 vs 20.7
  cells with data — 20.7: 244, 20.8: 257
  overlap (≥30 samples in each): 158
  cells with |Δ| ≥ 3%: 100

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.7 → 20.8):
    2200 ×  -4.5   28.47 →  30.99 g/s  (+8.85%, n=50/251)
    3700 ×  +2.0   85.75 →  91.11 g/s  (+6.24%, n=32/35)
    1600 ×  -7.5   13.08 →  13.79 g/s  (+5.42%, n=52/1884)
    2200 ×  -4.0   31.08 →  32.06 g/s  (+3.18%, n=184/338)
    2600 ×  -1.5   45.86 →  47.27 g/s  (+3.07%, n=427/159)
    2600 ×  -2.5   44.86 →  43.45 g/s  (-3.14%, n=439/196)
    3300 ×  -5.5   41.59 →  40.27 g/s  (-3.18%, n=2296/534)
     800 ×  -9.5    4.29 →   4.15 g/s  (-3.25%, n=35932/15876)
    2200 ×  -7.0   22.16 →  21.44 g/s  (-3.25%, n=106/409)
    3300 ×  +2.5   81.60 →  78.94 g/s  (-3.27%, n=100/40)

  Top VE LOSSES:
    1200 ×  -8.5    9.73 →   7.53 g/s  (-22.60%, n=109/372)
    1200 ×  -9.0    9.19 →   7.46 g/s  (-18.77%, n=292/3495)
    3300 × -11.0   11.78 →   9.75 g/s  (-17.20%, n=318/1326)
    1200 × -10.5    5.79 →   4.82 g/s  (-16.85%, n=1161/63)
    1600 ×  -8.5   12.25 →  10.21 g/s  (-16.65%, n=606/994)
    2200 × -10.5   10.40 →   8.77 g/s  (-15.72%, n=728/972)
    1200 ×  -8.0   10.39 →   8.81 g/s  (-15.24%, n=95/35)
    1600 ×  -9.0   10.49 →   9.02 g/s  (-14.01%, n=719/5193)
    3000 × -11.0   10.51 →   9.04 g/s  (-13.98%, n=834/3859)
    2600 × -10.5   11.81 →  10.32 g/s  (-12.62%, n=779/1528)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)

## VE proxy: 20.9 vs 20.8
  cells with data — 20.8: 257, 20.9: 211
  overlap (≥30 samples in each): 155
  cells with |Δ| ≥ 3%: 45

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.8 → 20.9):
     800 × -10.0    3.83 →   4.30 g/s  (+12.22%, n=127/314)
    4000 ×  -9.5   27.17 →  30.39 g/s  (+11.87%, n=48/54)
     800 ×  -8.5    5.50 →   6.06 g/s  (+10.18%, n=278/703)
    2200 ×  -1.5   39.69 →  43.70 g/s  (+10.09%, n=252/269)
    4000 × -11.5   11.08 →  12.16 g/s  (+9.78%, n=32/40)
    2200 ×  -2.0   37.89 →  41.28 g/s  (+8.96%, n=79/182)
    1900 ×  -8.0   14.39 →  15.51 g/s  (+7.77%, n=203/143)
    1900 ×  -8.5   12.77 →  13.65 g/s  (+6.88%, n=469/210)
    1200 × -10.0    5.68 →   6.06 g/s  (+6.60%, n=1141/441)
    1200 × -10.5    4.82 →   5.12 g/s  (+6.24%, n=63/74)

  Top VE LOSSES:
    1200 ×  -8.5    7.53 →   6.51 g/s  (-13.52%, n=372/49)
    1200 ×  -9.0    7.46 →   6.65 g/s  (-10.97%, n=3495/513)
    2200 ×  -6.0   24.23 →  22.83 g/s  (-5.77%, n=548/237)
    3700 × -10.5   16.93 →  15.97 g/s  (-5.65%, n=137/34)
    3700 ×  +2.5   96.62 →  91.17 g/s  (-5.64%, n=33/38)
    2200 × -10.5    8.77 →   8.27 g/s  (-5.63%, n=972/341)
    2600 ×  -0.5   50.11 →  47.39 g/s  (-5.44%, n=34/471)
    3700 ×  -9.0   24.66 →  23.43 g/s  (-5.01%, n=80/88)
    2200 ×  -5.0   28.33 →  27.11 g/s  (-4.28%, n=343/443)
    3000 × -10.5   12.14 →  11.67 g/s  (-3.94%, n=1091/337)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.10 vs 20.9
  cells with data — 20.9: 211, 20.10: 200
  overlap (≥30 samples in each): 129
  cells with |Δ| ≥ 3%: 51

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.9 → 20.10):
    1200 ×  -8.5    6.51 →   8.55 g/s  (+31.38%, n=49/811)
    1200 × -10.5    5.12 →   5.94 g/s  (+16.12%, n=74/66)
    1200 ×  -9.0    6.65 →   7.57 g/s  (+13.98%, n=513/2979)
    3300 × -11.0    9.65 →  10.79 g/s  (+11.75%, n=193/304)
    3700 × -10.5   15.97 →  17.62 g/s  (+10.31%, n=34/33)
    2200 ×  -6.0   22.83 →  24.88 g/s  (+8.99%, n=237/428)
    2200 ×  -3.5   32.38 →  34.48 g/s  (+6.47%, n=224/261)
    2200 ×  -5.0   27.11 →  28.77 g/s  (+6.12%, n=443/383)
    3300 × -10.5   14.32 →  15.15 g/s  (+5.78%, n=44/74)
    1900 ×  -4.0   26.27 →  27.71 g/s  (+5.48%, n=90/190)

  Top VE LOSSES:
    2600 × -10.5   10.73 →   9.90 g/s  (-7.66%, n=1188/590)
    3300 ×  -8.5   24.12 →  22.57 g/s  (-6.44%, n=495/271)
    3000 ×  -0.5   56.18 →  53.00 g/s  (-5.67%, n=43/53)
    1900 ×  -8.0   15.51 →  14.64 g/s  (-5.57%, n=143/282)
     800 ×  -8.5    6.06 →   5.73 g/s  (-5.41%, n=703/245)
     800 × -10.0    4.30 →   4.07 g/s  (-5.36%, n=314/87)
    3300 ×  +0.5   68.63 →  65.09 g/s  (-5.16%, n=143/50)
    3000 ×  -1.5   52.28 →  49.68 g/s  (-4.98%, n=290/32)
    3000 ×  -0.0   59.26 →  56.32 g/s  (-4.95%, n=44/71)
    1900 ×  -5.5   22.52 →  21.46 g/s  (-4.73%, n=129/91)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 185
  overlap (≥30 samples in each): 113
  cells with |Δ| ≥ 3%: 37

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    1200 ×  -7.0   12.03 →  13.42 g/s  (+11.56%, n=98/31)
    3300 ×  -8.5   22.57 →  24.34 g/s  (+7.86%, n=271/449)
    2200 × -10.5    8.44 →   9.00 g/s  (+6.61%, n=891/1214)
    1900 × -10.0    8.88 →   9.36 g/s  (+5.34%, n=198/207)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.16 g/s  (+4.74%, n=98/449)
    2200 ×  -9.5   12.70 →  13.21 g/s  (+4.03%, n=859/765)
    3300 ×  -7.5   28.63 →  29.70 g/s  (+3.72%, n=123/585)
    3000 ×  -5.5   34.31 →  35.53 g/s  (+3.56%, n=481/243)
    2200 ×  -2.0   40.49 →  39.21 g/s  (-3.15%, n=378/350)

  Top VE LOSSES:
    1200 ×  -8.5    8.55 →   7.22 g/s  (-15.56%, n=811/299)
    1200 × -10.5    5.94 →   5.40 g/s  (-9.18%, n=66/173)
    3300 × -11.0   10.79 →   9.83 g/s  (-8.88%, n=304/420)
    1900 ×  -5.0   24.22 →  22.42 g/s  (-7.44%, n=178/288)
     800 × -10.0    4.07 →   3.78 g/s  (-7.11%, n=87/389)
    3300 ×  -5.0   44.06 →  41.07 g/s  (-6.78%, n=79/209)
    1900 ×  -4.5   25.80 →  24.12 g/s  (-6.48%, n=212/47)
     800 ×  -8.0    6.05 →   5.69 g/s  (-6.06%, n=30/45)
    3300 × -10.0   17.39 →  16.42 g/s  (-5.57%, n=97/191)
     800 ×  -8.5    5.73 →   5.44 g/s  (-5.20%, n=245/308)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 52  mean|c|= 1.42%  median|c|= 1.28%  in_tol= 84.6%  max= 3.7%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)

## VE proxy: 20.12 vs 20.11
  cells with data — 20.11: 185, 20.12: 299
  overlap (≥30 samples in each): 126
  cells with |Δ| ≥ 3%: 47

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.11 → 20.12):
    1600 × -10.0    7.10 →   8.11 g/s  (+14.36%, n=223/387)
    1900 ×  -9.5   10.18 →  11.46 g/s  (+12.53%, n=215/364)
    1600 ×  -9.5    8.35 →   9.27 g/s  (+11.06%, n=265/2157)
     800 ×  -9.0    4.63 →   4.96 g/s  (+7.01%, n=1096/1298)
    2600 × -10.5   10.00 →  10.69 g/s  (+6.85%, n=492/1344)
    1600 ×  -8.5   10.94 →  11.67 g/s  (+6.67%, n=528/548)
    1900 ×  -8.5   13.12 →  13.92 g/s  (+6.11%, n=523/496)
    1900 ×  -9.0   11.68 →  12.39 g/s  (+6.05%, n=217/312)
    2600 × -10.0   12.09 →  12.82 g/s  (+6.02%, n=242/882)
    3000 × -10.5   11.57 →  12.23 g/s  (+5.70%, n=413/947)

  Top VE LOSSES:
    3700 × -12.0    9.98 →   8.46 g/s  (-15.20%, n=115/90)
    3700 ×  -8.5   29.30 →  26.47 g/s  (-9.65%, n=272/456)
    3700 ×  -9.0   25.87 →  23.56 g/s  (-8.93%, n=106/571)
    1200 ×  -7.0   13.42 →  12.47 g/s  (-7.06%, n=31/57)
    1200 ×  -8.5    7.22 →   6.78 g/s  (-6.18%, n=299/50)
    3300 ×  -9.5   19.84 →  18.63 g/s  (-6.11%, n=433/2323)
    3700 ×  -7.5   35.24 →  33.30 g/s  (-5.52%, n=222/780)
    3300 × -10.5   14.46 →  13.69 g/s  (-5.36%, n=219/291)
    3300 ×  -8.0   27.16 →  25.73 g/s  (-5.25%, n=449/1173)
    3700 ×  -8.0   32.13 →  30.45 g/s  (-5.23%, n=115/396)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.11: cells= 52  mean|c|= 1.42%  median|c|= 1.28%  in_tol= 84.6%  max= 3.7%
              20.12: cells= 70  mean|c|= 2.39%  median|c|= 1.88%  in_tol= 84.3%  max= 3.8%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.13 vs 20.12
  cells with data — 20.12: 299, 20.13: 280
  overlap (≥30 samples in each): 172
  cells with |Δ| ≥ 3%: 97

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.12 → 20.13):
    3700 × -11.0   12.12 →  14.33 g/s  (+18.16%, n=124/34)
    3700 × -12.0    8.46 →   9.72 g/s  (+14.88%, n=90/826)
    4000 ×  -9.5   25.91 →  29.40 g/s  (+13.50%, n=98/40)
    2200 ×  +0.0   42.92 →  47.66 g/s  (+11.04%, n=40/49)
    2200 ×  +0.5   42.87 →  47.43 g/s  (+10.63%, n=36/39)
    3700 ×  -8.5   26.47 →  29.17 g/s  (+10.18%, n=456/430)
    3700 ×  -9.0   23.56 →  25.83 g/s  (+9.64%, n=571/296)
    4000 ×  -3.0   59.72 →  64.72 g/s  (+8.37%, n=129/73)
    4000 ×  -4.0   54.65 →  59.21 g/s  (+8.35%, n=183/138)
    3300 × -11.0    9.62 →  10.42 g/s  (+8.29%, n=1982/404)

  Top VE LOSSES:
    1200 ×  -9.5    6.68 →   5.57 g/s  (-16.66%, n=5668/298)
    4000 × -12.0   12.17 →  10.97 g/s  (-9.82%, n=115/40)
     800 ×  -9.0    4.96 →   4.67 g/s  (-5.79%, n=1298/80)
    1200 × -10.0    5.86 →   5.58 g/s  (-4.75%, n=1713/1065)
    1900 ×  -9.0   12.39 →  11.82 g/s  (-4.63%, n=312/41)
    1900 ×  -9.5   11.46 →  10.93 g/s  (-4.57%, n=364/164)
    1600 × -11.0    6.52 →   6.24 g/s  (-4.34%, n=189/777)
     800 ×  -9.5    4.23 →   4.10 g/s  (-3.19%, n=22846/8149)
    3300 × -11.5    9.38 →   9.08 g/s  (-3.17%, n=2877/3415)
    3700 ×  +0.0   69.92 →  72.04 g/s  (+3.04%, n=974/280)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.12: cells= 70  mean|c|= 2.39%  median|c|= 1.88%  in_tol= 84.3%  max= 3.8%
              20.13: cells= 57  mean|c|= 1.12%  median|c|= 1.25%  in_tol= 91.2%  max= 2.6%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.14 vs 20.13
  cells with data — 20.13: 280, 20.14: 106
  overlap (≥30 samples in each): 60
  cells with |Δ| ≥ 3%: 41

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.13 → 20.14):
    1900 × -11.5    5.69 →   7.38 g/s  (+29.72%, n=113/93)
    1200 ×  -9.5    5.57 →   7.22 g/s  (+29.55%, n=298/2265)
     800 ×  -9.0    4.67 →   5.72 g/s  (+22.42%, n=80/51)
    2600 × -11.0    8.54 →  10.36 g/s  (+21.33%, n=2034/161)
    3000 × -10.5   12.62 →  14.40 g/s  (+14.04%, n=740/44)
    3000 × -10.0   15.38 →  17.38 g/s  (+13.01%, n=512/35)
    2600 × -10.0   13.17 →  14.84 g/s  (+12.69%, n=336/317)
    2200 × -11.0    7.84 →   8.71 g/s  (+11.09%, n=713/319)
    2600 × -10.5   11.24 →  12.36 g/s  (+9.91%, n=627/135)
    3300 ×  -9.5   19.52 →  21.45 g/s  (+9.89%, n=1272/122)

  Top VE LOSSES:
    1600 ×  -9.5    9.90 →   8.65 g/s  (-12.61%, n=62/2061)
    2600 ×  -5.0   34.80 →  35.90 g/s  (+3.15%, n=331/183)
    3000 ×  -5.0   37.33 →  38.55 g/s  (+3.27%, n=923/62)
    1900 × -11.0    7.14 →   7.43 g/s  (+4.05%, n=1282/393)
    3300 ×  -7.5   30.28 →  31.54 g/s  (+4.15%, n=1112/31)
    3000 ×  -6.0   33.15 →  34.53 g/s  (+4.17%, n=956/179)
    2200 ×  -7.5   19.74 →  20.58 g/s  (+4.26%, n=254/359)
    2600 ×  -9.0   17.44 →  18.20 g/s  (+4.37%, n=529/711)
    2600 ×  -7.5   23.12 →  24.14 g/s  (+4.41%, n=224/268)
    3000 ×  -8.5   21.40 →  22.35 g/s  (+4.44%, n=1818/123)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.13: cells= 57  mean|c|= 1.12%  median|c|= 1.25%  in_tol= 91.2%  max= 2.6%
              20.14: cells= 35  mean|c|= 1.90%  median|c|= 1.75%  in_tol= 60.0%  max= 3.5%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)


## ingest 2026-05-12 (rev 20.11) auto-rollup (2026-05-13 00:03)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 185
  overlap (≥30 samples in each): 113
  cells with |Δ| ≥ 3%: 37

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    1200 ×  -7.0   12.03 →  13.42 g/s  (+11.56%, n=98/31)
    3300 ×  -8.5   22.57 →  24.34 g/s  (+7.86%, n=271/449)
    2200 × -10.5    8.44 →   9.00 g/s  (+6.61%, n=891/1214)
    1900 × -10.0    8.88 →   9.36 g/s  (+5.34%, n=198/207)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.16 g/s  (+4.74%, n=98/449)
    2200 ×  -9.5   12.70 →  13.21 g/s  (+4.03%, n=859/765)
    3300 ×  -7.5   28.63 →  29.70 g/s  (+3.72%, n=123/585)
    3000 ×  -5.5   34.31 →  35.53 g/s  (+3.56%, n=481/243)
    2200 ×  -2.0   40.49 →  39.21 g/s  (-3.15%, n=378/350)

  Top VE LOSSES:
    1200 ×  -8.5    8.55 →   7.22 g/s  (-15.56%, n=811/299)
    1200 × -10.5    5.94 →   5.40 g/s  (-9.18%, n=66/173)
    3300 × -11.0   10.79 →   9.83 g/s  (-8.88%, n=304/420)
    1900 ×  -5.0   24.22 →  22.42 g/s  (-7.44%, n=178/288)
     800 × -10.0    4.07 →   3.78 g/s  (-7.11%, n=87/389)
    3300 ×  -5.0   44.06 →  41.07 g/s  (-6.78%, n=79/209)
    1900 ×  -4.5   25.80 →  24.12 g/s  (-6.48%, n=212/47)
     800 ×  -8.0    6.05 →   5.69 g/s  (-6.06%, n=30/45)
    3300 × -10.0   17.39 →  16.42 g/s  (-5.57%, n=97/191)
     800 ×  -8.5    5.73 →   5.44 g/s  (-5.20%, n=245/308)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 52  mean|c|= 1.42%  median|c|= 1.28%  in_tol= 84.6%  max= 3.7%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## auto-generated rev rollup (2026-05-12 01:28)

## VE proxy: stock vs old_2023_base
  cells with data — old_2023_base: 53, stock: 210
  overlap (≥30 samples in each): 11
  cells with |Δ| ≥ 3%: 10

  Top VE GAINS (rpm × mrp psi → MAF g/s old_2023_base → stock):
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)

  Top VE LOSSES:
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
      old_2023_base: cells= 19  mean|c|= 5.12%  median|c|= 4.89%  in_tol=  0.0%  max= 7.5%
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.7 vs stock
  cells with data — stock: 210, 20.7: 244
  overlap (≥30 samples in each): 127
  cells with |Δ| ≥ 3%: 88

  Top VE GAINS (rpm × mrp psi → MAF g/s stock → 20.7):
    1200 ×  -9.0    7.19 →   9.19 g/s  (+27.86%, n=9552/292)
    3300 × -11.0    9.63 →  11.78 g/s  (+22.35%, n=105/318)
    2200 × -11.5    6.48 →   7.86 g/s  (+21.29%, n=69/3489)
    1600 × -11.0    5.70 →   6.80 g/s  (+19.23%, n=137/841)
    1600 ×  -8.5   10.34 →  12.25 g/s  (+18.43%, n=2742/606)
    2200 × -10.5    8.83 →  10.40 g/s  (+17.75%, n=1168/728)
    2600 × -11.5    7.02 →   8.22 g/s  (+17.08%, n=543/4905)
    1200 ×  -8.0    8.88 →  10.39 g/s  (+17.05%, n=323/95)
    1200 × -10.5    4.95 →   5.79 g/s  (+17.02%, n=79/1161)
    3300 × -12.0    8.21 →   9.58 g/s  (+16.71%, n=85/378)

  Top VE LOSSES:
    2200 ×  -4.5   31.44 →  28.47 g/s  (-9.46%, n=638/50)
    2200 ×  -4.0   34.10 →  31.08 g/s  (-8.86%, n=749/184)
    3300 × -10.5   16.63 →  15.47 g/s  (-6.97%, n=43/608)
    2200 ×  -3.5   35.52 →  33.43 g/s  (-5.89%, n=761/125)
    3700 ×  -9.5   23.92 →  22.66 g/s  (-5.26%, n=65/276)
    3300 ×  -7.0   36.20 →  34.35 g/s  (-5.13%, n=32/1354)
    4000 × -10.5   22.67 →  21.51 g/s  (-5.12%, n=98/31)
    2200 ×  -5.0   29.03 →  27.73 g/s  (-4.51%, n=907/114)
    3700 ×  -7.5   36.12 →  34.60 g/s  (-4.22%, n=90/474)
    3700 ×  -6.5   41.41 →  39.70 g/s  (-4.11%, n=134/663)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.8 vs 20.7
  cells with data — 20.7: 244, 20.8: 257
  overlap (≥30 samples in each): 158
  cells with |Δ| ≥ 3%: 100

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.7 → 20.8):
    2200 ×  -4.5   28.47 →  30.99 g/s  (+8.85%, n=50/251)
    3700 ×  +2.0   85.75 →  91.11 g/s  (+6.24%, n=32/35)
    1600 ×  -7.5   13.08 →  13.79 g/s  (+5.42%, n=52/1884)
    2200 ×  -4.0   31.08 →  32.06 g/s  (+3.18%, n=184/338)
    2600 ×  -1.5   45.86 →  47.27 g/s  (+3.07%, n=427/159)
    2600 ×  -2.5   44.86 →  43.45 g/s  (-3.14%, n=439/196)
    3300 ×  -5.5   41.59 →  40.27 g/s  (-3.18%, n=2296/534)
     800 ×  -9.5    4.29 →   4.15 g/s  (-3.25%, n=35932/15876)
    2200 ×  -7.0   22.16 →  21.44 g/s  (-3.25%, n=106/409)
    3300 ×  +2.5   81.60 →  78.94 g/s  (-3.27%, n=100/40)

  Top VE LOSSES:
    1200 ×  -8.5    9.73 →   7.53 g/s  (-22.60%, n=109/372)
    1200 ×  -9.0    9.19 →   7.46 g/s  (-18.77%, n=292/3495)
    3300 × -11.0   11.78 →   9.75 g/s  (-17.20%, n=318/1326)
    1200 × -10.5    5.79 →   4.82 g/s  (-16.85%, n=1161/63)
    1600 ×  -8.5   12.25 →  10.21 g/s  (-16.65%, n=606/994)
    2200 × -10.5   10.40 →   8.77 g/s  (-15.72%, n=728/972)
    1200 ×  -8.0   10.39 →   8.81 g/s  (-15.24%, n=95/35)
    1600 ×  -9.0   10.49 →   9.02 g/s  (-14.01%, n=719/5193)
    3000 × -11.0   10.51 →   9.04 g/s  (-13.98%, n=834/3859)
    2600 × -10.5   11.81 →  10.32 g/s  (-12.62%, n=779/1528)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)

## VE proxy: 20.9 vs 20.8
  cells with data — 20.8: 257, 20.9: 211
  overlap (≥30 samples in each): 155
  cells with |Δ| ≥ 3%: 45

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.8 → 20.9):
     800 × -10.0    3.83 →   4.30 g/s  (+12.22%, n=127/314)
    4000 ×  -9.5   27.17 →  30.39 g/s  (+11.87%, n=48/54)
     800 ×  -8.5    5.50 →   6.06 g/s  (+10.18%, n=278/703)
    2200 ×  -1.5   39.69 →  43.70 g/s  (+10.09%, n=252/269)
    4000 × -11.5   11.08 →  12.16 g/s  (+9.78%, n=32/40)
    2200 ×  -2.0   37.89 →  41.28 g/s  (+8.96%, n=79/182)
    1900 ×  -8.0   14.39 →  15.51 g/s  (+7.77%, n=203/143)
    1900 ×  -8.5   12.77 →  13.65 g/s  (+6.88%, n=469/210)
    1200 × -10.0    5.68 →   6.06 g/s  (+6.60%, n=1141/441)
    1200 × -10.5    4.82 →   5.12 g/s  (+6.24%, n=63/74)

  Top VE LOSSES:
    1200 ×  -8.5    7.53 →   6.51 g/s  (-13.52%, n=372/49)
    1200 ×  -9.0    7.46 →   6.65 g/s  (-10.97%, n=3495/513)
    2200 ×  -6.0   24.23 →  22.83 g/s  (-5.77%, n=548/237)
    3700 × -10.5   16.93 →  15.97 g/s  (-5.65%, n=137/34)
    3700 ×  +2.5   96.62 →  91.17 g/s  (-5.64%, n=33/38)
    2200 × -10.5    8.77 →   8.27 g/s  (-5.63%, n=972/341)
    2600 ×  -0.5   50.11 →  47.39 g/s  (-5.44%, n=34/471)
    3700 ×  -9.0   24.66 →  23.43 g/s  (-5.01%, n=80/88)
    2200 ×  -5.0   28.33 →  27.11 g/s  (-4.28%, n=343/443)
    3000 × -10.5   12.14 →  11.67 g/s  (-3.94%, n=1091/337)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.10 vs 20.9
  cells with data — 20.9: 211, 20.10: 200
  overlap (≥30 samples in each): 129
  cells with |Δ| ≥ 3%: 51

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.9 → 20.10):
    1200 ×  -8.5    6.51 →   8.55 g/s  (+31.38%, n=49/811)
    1200 × -10.5    5.12 →   5.94 g/s  (+16.12%, n=74/66)
    1200 ×  -9.0    6.65 →   7.57 g/s  (+13.98%, n=513/2979)
    3300 × -11.0    9.65 →  10.79 g/s  (+11.75%, n=193/304)
    3700 × -10.5   15.97 →  17.62 g/s  (+10.31%, n=34/33)
    2200 ×  -6.0   22.83 →  24.88 g/s  (+8.99%, n=237/428)
    2200 ×  -3.5   32.38 →  34.48 g/s  (+6.47%, n=224/261)
    2200 ×  -5.0   27.11 →  28.77 g/s  (+6.12%, n=443/383)
    3300 × -10.5   14.32 →  15.15 g/s  (+5.78%, n=44/74)
    1900 ×  -4.0   26.27 →  27.71 g/s  (+5.48%, n=90/190)

  Top VE LOSSES:
    2600 × -10.5   10.73 →   9.90 g/s  (-7.66%, n=1188/590)
    3300 ×  -8.5   24.12 →  22.57 g/s  (-6.44%, n=495/271)
    3000 ×  -0.5   56.18 →  53.00 g/s  (-5.67%, n=43/53)
    1900 ×  -8.0   15.51 →  14.64 g/s  (-5.57%, n=143/282)
     800 ×  -8.5    6.06 →   5.73 g/s  (-5.41%, n=703/245)
     800 × -10.0    4.30 →   4.07 g/s  (-5.36%, n=314/87)
    3300 ×  +0.5   68.63 →  65.09 g/s  (-5.16%, n=143/50)
    3000 ×  -1.5   52.28 →  49.68 g/s  (-4.98%, n=290/32)
    3000 ×  -0.0   59.26 →  56.32 g/s  (-4.95%, n=44/71)
    1900 ×  -5.5   22.52 →  21.46 g/s  (-4.73%, n=129/91)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 181
  overlap (≥30 samples in each): 111
  cells with |Δ| ≥ 3%: 41

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    1200 ×  -7.0   12.03 →  13.42 g/s  (+11.56%, n=98/31)
    3300 ×  -8.5   22.57 →  24.34 g/s  (+7.86%, n=271/449)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.16 g/s  (+4.74%, n=98/442)
    1900 ×  -8.0   14.64 →  15.18 g/s  (+3.67%, n=282/257)
    3000 ×  -5.5   34.31 →  35.56 g/s  (+3.63%, n=481/241)
    3300 ×  -7.5   28.63 →  29.66 g/s  (+3.57%, n=123/545)
    2600 ×  -9.0   16.75 →  16.23 g/s  (-3.10%, n=1089/563)
    2200 ×  -3.0   36.90 →  35.72 g/s  (-3.21%, n=315/495)
    2200 ×  -6.0   24.88 →  24.07 g/s  (-3.27%, n=428/388)

  Top VE LOSSES:
    1200 ×  -8.5    8.55 →   6.90 g/s  (-19.35%, n=811/219)
     800 ×  -9.0    4.88 →   4.42 g/s  (-9.45%, n=635/721)
    1200 × -10.5    5.94 →   5.39 g/s  (-9.29%, n=66/172)
    3300 × -11.0   10.79 →   9.83 g/s  (-8.88%, n=304/420)
    1900 ×  -5.0   24.22 →  22.25 g/s  (-8.13%, n=178/224)
     800 × -10.0    4.07 →   3.76 g/s  (-7.57%, n=87/372)
    2200 ×  -4.0   33.32 →  30.83 g/s  (-7.46%, n=310/339)
    3300 ×  -5.0   44.06 →  41.00 g/s  (-6.95%, n=79/198)
    3300 ×  -6.0   38.52 →  35.96 g/s  (-6.65%, n=91/222)
     800 ×  -8.5    5.73 →   5.36 g/s  (-6.50%, n=245/266)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 50  mean|c|= 1.34%  median|c|= 1.32%  in_tol= 82.0%  max= 3.4%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## auto-generated rev rollup (2026-05-12 00:56)

## VE proxy: stock vs old_2023_base
  cells with data — old_2023_base: 53, stock: 210
  overlap (≥30 samples in each): 11
  cells with |Δ| ≥ 3%: 10

  Top VE GAINS (rpm × mrp psi → MAF g/s old_2023_base → stock):
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)

  Top VE LOSSES:
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
      old_2023_base: cells= 19  mean|c|= 5.12%  median|c|= 4.89%  in_tol=  0.0%  max= 7.5%
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.7 vs stock
  cells with data — stock: 210, 20.7: 244
  overlap (≥30 samples in each): 127
  cells with |Δ| ≥ 3%: 88

  Top VE GAINS (rpm × mrp psi → MAF g/s stock → 20.7):
    1200 ×  -9.0    7.19 →   9.19 g/s  (+27.86%, n=9552/292)
    3300 × -11.0    9.63 →  11.78 g/s  (+22.35%, n=105/318)
    2200 × -11.5    6.48 →   7.86 g/s  (+21.29%, n=69/3489)
    1600 × -11.0    5.70 →   6.80 g/s  (+19.23%, n=137/841)
    1600 ×  -8.5   10.34 →  12.25 g/s  (+18.43%, n=2742/606)
    2200 × -10.5    8.83 →  10.40 g/s  (+17.75%, n=1168/728)
    2600 × -11.5    7.02 →   8.22 g/s  (+17.08%, n=543/4905)
    1200 ×  -8.0    8.88 →  10.39 g/s  (+17.05%, n=323/95)
    1200 × -10.5    4.95 →   5.79 g/s  (+17.02%, n=79/1161)
    3300 × -12.0    8.21 →   9.58 g/s  (+16.71%, n=85/378)

  Top VE LOSSES:
    2200 ×  -4.5   31.44 →  28.47 g/s  (-9.46%, n=638/50)
    2200 ×  -4.0   34.10 →  31.08 g/s  (-8.86%, n=749/184)
    3300 × -10.5   16.63 →  15.47 g/s  (-6.97%, n=43/608)
    2200 ×  -3.5   35.52 →  33.43 g/s  (-5.89%, n=761/125)
    3700 ×  -9.5   23.92 →  22.66 g/s  (-5.26%, n=65/276)
    3300 ×  -7.0   36.20 →  34.35 g/s  (-5.13%, n=32/1354)
    4000 × -10.5   22.67 →  21.51 g/s  (-5.12%, n=98/31)
    2200 ×  -5.0   29.03 →  27.73 g/s  (-4.51%, n=907/114)
    3700 ×  -7.5   36.12 →  34.60 g/s  (-4.22%, n=90/474)
    3700 ×  -6.5   41.41 →  39.70 g/s  (-4.11%, n=134/663)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.8 vs 20.7
  cells with data — 20.7: 244, 20.8: 257
  overlap (≥30 samples in each): 158
  cells with |Δ| ≥ 3%: 100

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.7 → 20.8):
    2200 ×  -4.5   28.47 →  30.99 g/s  (+8.85%, n=50/251)
    3700 ×  +2.0   85.75 →  91.11 g/s  (+6.24%, n=32/35)
    1600 ×  -7.5   13.08 →  13.79 g/s  (+5.42%, n=52/1884)
    2200 ×  -4.0   31.08 →  32.06 g/s  (+3.18%, n=184/338)
    2600 ×  -1.5   45.86 →  47.27 g/s  (+3.07%, n=427/159)
    2600 ×  -2.5   44.86 →  43.45 g/s  (-3.14%, n=439/196)
    3300 ×  -5.5   41.59 →  40.27 g/s  (-3.18%, n=2296/534)
     800 ×  -9.5    4.29 →   4.15 g/s  (-3.25%, n=35932/15876)
    2200 ×  -7.0   22.16 →  21.44 g/s  (-3.25%, n=106/409)
    3300 ×  +2.5   81.60 →  78.94 g/s  (-3.27%, n=100/40)

  Top VE LOSSES:
    1200 ×  -8.5    9.73 →   7.53 g/s  (-22.60%, n=109/372)
    1200 ×  -9.0    9.19 →   7.46 g/s  (-18.77%, n=292/3495)
    3300 × -11.0   11.78 →   9.75 g/s  (-17.20%, n=318/1326)
    1200 × -10.5    5.79 →   4.82 g/s  (-16.85%, n=1161/63)
    1600 ×  -8.5   12.25 →  10.21 g/s  (-16.65%, n=606/994)
    2200 × -10.5   10.40 →   8.77 g/s  (-15.72%, n=728/972)
    1200 ×  -8.0   10.39 →   8.81 g/s  (-15.24%, n=95/35)
    1600 ×  -9.0   10.49 →   9.02 g/s  (-14.01%, n=719/5193)
    3000 × -11.0   10.51 →   9.04 g/s  (-13.98%, n=834/3859)
    2600 × -10.5   11.81 →  10.32 g/s  (-12.62%, n=779/1528)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)

## VE proxy: 20.9 vs 20.8
  cells with data — 20.8: 257, 20.9: 211
  overlap (≥30 samples in each): 155
  cells with |Δ| ≥ 3%: 45

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.8 → 20.9):
     800 × -10.0    3.83 →   4.30 g/s  (+12.22%, n=127/314)
    4000 ×  -9.5   27.17 →  30.39 g/s  (+11.87%, n=48/54)
     800 ×  -8.5    5.50 →   6.06 g/s  (+10.18%, n=278/703)
    2200 ×  -1.5   39.69 →  43.70 g/s  (+10.09%, n=252/269)
    4000 × -11.5   11.08 →  12.16 g/s  (+9.78%, n=32/40)
    2200 ×  -2.0   37.89 →  41.28 g/s  (+8.96%, n=79/182)
    1900 ×  -8.0   14.39 →  15.51 g/s  (+7.77%, n=203/143)
    1900 ×  -8.5   12.77 →  13.65 g/s  (+6.88%, n=469/210)
    1200 × -10.0    5.68 →   6.06 g/s  (+6.60%, n=1141/441)
    1200 × -10.5    4.82 →   5.12 g/s  (+6.24%, n=63/74)

  Top VE LOSSES:
    1200 ×  -8.5    7.53 →   6.51 g/s  (-13.52%, n=372/49)
    1200 ×  -9.0    7.46 →   6.65 g/s  (-10.97%, n=3495/513)
    2200 ×  -6.0   24.23 →  22.83 g/s  (-5.77%, n=548/237)
    3700 × -10.5   16.93 →  15.97 g/s  (-5.65%, n=137/34)
    3700 ×  +2.5   96.62 →  91.17 g/s  (-5.64%, n=33/38)
    2200 × -10.5    8.77 →   8.27 g/s  (-5.63%, n=972/341)
    2600 ×  -0.5   50.11 →  47.39 g/s  (-5.44%, n=34/471)
    3700 ×  -9.0   24.66 →  23.43 g/s  (-5.01%, n=80/88)
    2200 ×  -5.0   28.33 →  27.11 g/s  (-4.28%, n=343/443)
    3000 × -10.5   12.14 →  11.67 g/s  (-3.94%, n=1091/337)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.10 vs 20.9
  cells with data — 20.9: 211, 20.10: 200
  overlap (≥30 samples in each): 129
  cells with |Δ| ≥ 3%: 51

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.9 → 20.10):
    1200 ×  -8.5    6.51 →   8.55 g/s  (+31.38%, n=49/811)
    1200 × -10.5    5.12 →   5.94 g/s  (+16.12%, n=74/66)
    1200 ×  -9.0    6.65 →   7.57 g/s  (+13.98%, n=513/2979)
    3300 × -11.0    9.65 →  10.79 g/s  (+11.75%, n=193/304)
    3700 × -10.5   15.97 →  17.62 g/s  (+10.31%, n=34/33)
    2200 ×  -6.0   22.83 →  24.88 g/s  (+8.99%, n=237/428)
    2200 ×  -3.5   32.38 →  34.48 g/s  (+6.47%, n=224/261)
    2200 ×  -5.0   27.11 →  28.77 g/s  (+6.12%, n=443/383)
    3300 × -10.5   14.32 →  15.15 g/s  (+5.78%, n=44/74)
    1900 ×  -4.0   26.27 →  27.71 g/s  (+5.48%, n=90/190)

  Top VE LOSSES:
    2600 × -10.5   10.73 →   9.90 g/s  (-7.66%, n=1188/590)
    3300 ×  -8.5   24.12 →  22.57 g/s  (-6.44%, n=495/271)
    3000 ×  -0.5   56.18 →  53.00 g/s  (-5.67%, n=43/53)
    1900 ×  -8.0   15.51 →  14.64 g/s  (-5.57%, n=143/282)
     800 ×  -8.5    6.06 →   5.73 g/s  (-5.41%, n=703/245)
     800 × -10.0    4.30 →   4.07 g/s  (-5.36%, n=314/87)
    3300 ×  +0.5   68.63 →  65.09 g/s  (-5.16%, n=143/50)
    3000 ×  -1.5   52.28 →  49.68 g/s  (-4.98%, n=290/32)
    3000 ×  -0.0   59.26 →  56.32 g/s  (-4.95%, n=44/71)
    1900 ×  -5.5   22.52 →  21.46 g/s  (-4.73%, n=129/91)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 181
  overlap (≥30 samples in each): 111
  cells with |Δ| ≥ 3%: 41

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    1200 ×  -7.0   12.03 →  13.42 g/s  (+11.56%, n=98/31)
    3300 ×  -8.5   22.57 →  24.34 g/s  (+7.86%, n=271/449)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.16 g/s  (+4.74%, n=98/442)
    1900 ×  -8.0   14.64 →  15.18 g/s  (+3.67%, n=282/257)
    3000 ×  -5.5   34.31 →  35.56 g/s  (+3.63%, n=481/241)
    3300 ×  -7.5   28.63 →  29.66 g/s  (+3.57%, n=123/545)
    2600 ×  -9.0   16.75 →  16.23 g/s  (-3.10%, n=1089/563)
    2200 ×  -3.0   36.90 →  35.72 g/s  (-3.21%, n=315/495)
    2200 ×  -6.0   24.88 →  24.07 g/s  (-3.27%, n=428/388)

  Top VE LOSSES:
    1200 ×  -8.5    8.55 →   6.90 g/s  (-19.35%, n=811/219)
     800 ×  -9.0    4.88 →   4.42 g/s  (-9.45%, n=635/721)
    1200 × -10.5    5.94 →   5.39 g/s  (-9.29%, n=66/172)
    3300 × -11.0   10.79 →   9.83 g/s  (-8.88%, n=304/420)
    1900 ×  -5.0   24.22 →  22.25 g/s  (-8.13%, n=178/224)
     800 × -10.0    4.07 →   3.76 g/s  (-7.57%, n=87/372)
    2200 ×  -4.0   33.32 →  30.83 g/s  (-7.46%, n=310/339)
    3300 ×  -5.0   44.06 →  41.00 g/s  (-6.95%, n=79/198)
    3300 ×  -6.0   38.52 →  35.96 g/s  (-6.65%, n=91/222)
     800 ×  -8.5    5.73 →   5.36 g/s  (-6.50%, n=245/266)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 50  mean|c|= 1.34%  median|c|= 1.32%  in_tol= 82.0%  max= 3.4%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ingest 2026-05-11 (rev 20.11) auto-rollup (2026-05-11 19:11)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 181
  overlap (≥30 samples in each): 111
  cells with |Δ| ≥ 3%: 41

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    1200 ×  -7.0   12.03 →  13.42 g/s  (+11.56%, n=98/31)
    3300 ×  -8.5   22.57 →  24.34 g/s  (+7.86%, n=271/449)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.16 g/s  (+4.74%, n=98/442)
    1900 ×  -8.0   14.64 →  15.18 g/s  (+3.67%, n=282/257)
    3000 ×  -5.5   34.31 →  35.56 g/s  (+3.63%, n=481/241)
    3300 ×  -7.5   28.63 →  29.66 g/s  (+3.57%, n=123/545)
    2600 ×  -9.0   16.75 →  16.23 g/s  (-3.10%, n=1089/563)
    2200 ×  -3.0   36.90 →  35.72 g/s  (-3.21%, n=315/495)
    2200 ×  -6.0   24.88 →  24.07 g/s  (-3.27%, n=428/388)

  Top VE LOSSES:
    1200 ×  -8.5    8.55 →   6.90 g/s  (-19.35%, n=811/219)
     800 ×  -9.0    4.88 →   4.42 g/s  (-9.45%, n=635/721)
    1200 × -10.5    5.94 →   5.39 g/s  (-9.29%, n=66/172)
    3300 × -11.0   10.79 →   9.83 g/s  (-8.88%, n=304/420)
    1900 ×  -5.0   24.22 →  22.25 g/s  (-8.13%, n=178/224)
     800 × -10.0    4.07 →   3.76 g/s  (-7.57%, n=87/372)
    2200 ×  -4.0   33.32 →  30.83 g/s  (-7.46%, n=310/339)
    3300 ×  -5.0   44.06 →  41.00 g/s  (-6.95%, n=79/198)
    3300 ×  -6.0   38.52 →  35.96 g/s  (-6.65%, n=91/222)
     800 ×  -8.5    5.73 →   5.36 g/s  (-6.50%, n=245/266)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 50  mean|c|= 1.34%  median|c|= 1.32%  in_tol= 82.0%  max= 3.4%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ROM binary-diff: `AE5L600L 20g rev 20.10 tiny wrex.bin` → `AE5L600L 20g rev 20.11.bin`

- bytes changed: **148** in **112** contiguous run(s)

| Table region | runs | bytes | addr range |
|---|---:|---:|---|
| Base Timing Primary Cruise | 26 | 26 | 0xD474B–0xD490C |
| Base Timing Primary Non-Cruise | 25 | 25 | 0xD491C–0xD4ACC |
| Base Timing Reference Cruise | 25 | 25 | 0xD4ADC–0xD4C8C |
| Base Timing Reference Non-Cruise | 24 | 24 | 0xD4C9C–0xD4D82 |
| MAF Sensor Scaling | 3 | 24 | 0xD8CC9–0xD8D4B |
| AVCS Intake Cruise | 4 | 13 | 0xDA9D8–0xDAA48 |
| AVCS Intake Non-Cruise | 4 | 13 | 0xDACA0–0xDAD10 |
| Firmware checksum (auto) | 1 | 4 | 0xFFB88–0xFFB8C |

## ingest 2026-05-11 (rev 20.11) auto-rollup (2026-05-11 19:11)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 180
  overlap (≥30 samples in each): 111
  cells with |Δ| ≥ 3%: 41

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    1200 ×  -7.0   12.03 →  13.42 g/s  (+11.56%, n=98/31)
    3300 ×  -8.5   22.57 →  24.31 g/s  (+7.71%, n=271/395)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.13 g/s  (+4.62%, n=98/418)
    1900 ×  -8.0   14.64 →  15.18 g/s  (+3.67%, n=282/257)
    3000 ×  -5.5   34.31 →  35.45 g/s  (+3.32%, n=481/208)
    1600 × -10.5    6.72 →   6.94 g/s  (+3.24%, n=526/309)
    3300 ×  -7.5   28.63 →  29.54 g/s  (+3.18%, n=123/504)
    2600 ×  -9.0   16.75 →  16.24 g/s  (-3.03%, n=1089/520)
    2200 ×  -3.0   36.90 →  35.72 g/s  (-3.21%, n=315/495)

  Top VE LOSSES:
    1200 × -10.5    5.94 →   4.68 g/s  (-21.28%, n=66/66)
    1200 ×  -8.5    8.55 →   6.91 g/s  (-19.19%, n=811/209)
     800 ×  -9.0    4.88 →   4.41 g/s  (-9.50%, n=635/713)
    3300 × -11.0   10.79 →   9.89 g/s  (-8.35%, n=304/382)
    1900 ×  -5.0   24.22 →  22.24 g/s  (-8.17%, n=178/172)
     800 ×  -8.0    6.05 →   5.56 g/s  (-8.07%, n=30/38)
    2200 ×  -4.0   33.32 →  30.83 g/s  (-7.46%, n=310/339)
     800 × -10.0    4.07 →   3.79 g/s  (-6.96%, n=87/293)
     800 ×  -8.5    5.73 →   5.35 g/s  (-6.79%, n=245/262)
    3300 ×  -5.0   44.06 →  41.09 g/s  (-6.73%, n=79/158)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 50  mean|c|= 1.38%  median|c|= 1.27%  in_tol= 82.0%  max= 3.7%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ROM binary-diff: `AE5L600L 20g rev 20.10 tiny wrex.bin` → `AE5L600L 20g rev 20.11.bin`

- bytes changed: **148** in **112** contiguous run(s)

| Table region | runs | bytes | addr range |
|---|---:|---:|---|
| Base Timing Primary Cruise | 26 | 26 | 0xD474B–0xD490C |
| Base Timing Primary Non-Cruise | 25 | 25 | 0xD491C–0xD4ACC |
| Base Timing Reference Cruise | 25 | 25 | 0xD4ADC–0xD4C8C |
| Base Timing Reference Non-Cruise | 24 | 24 | 0xD4C9C–0xD4D82 |
| MAF Sensor Scaling | 3 | 24 | 0xD8CC9–0xD8D4B |
| AVCS Intake Cruise | 4 | 13 | 0xDA9D8–0xDAA48 |
| AVCS Intake Non-Cruise | 4 | 13 | 0xDACA0–0xDAD10 |
| Firmware checksum (auto) | 1 | 4 | 0xFFB88–0xFFB8C |

## 2026-05-12 — log: logs/5-12 20.11/5-12.csv — rom: 20.11

Log: 17,715 rows / 11.81 min @ 25 Hz. Schema 34 cols (includes KNOCK_FLAG).
20.12 still staged, NOT flashed — md5 `74f59846…` unchanged on disk since
2026-05-11 01:25:33 UTC. 6th log on 20.11.

**Drive shape:** RPM 353–4530 (median 1840); MPH 0–62 (median 25); CL/OL
state 8 (CL) 16,260 / 10 (OL) 1,453 / 0 (key-on, 2 samples only). Throttle
peak **32.2%**, APP peak **29.0%**, **mrp peak 0.43 psi** — no boost, no
WOT. IAM=1.000 throughout (sample 0 was the key-on IAM=0 artifact, cleared
by sample 1). FLKC start=0, end=0, min=0 — no learned-knock decrement.
Strict-cruise filter passes 5,363 samples = 30.3% of log = 3.58 min.

**Single-event log.** ALL 56 FBKC<0 samples fall inside ONE 2.20-second
window (samples 8065–8120, time 322.6→324.8 s). Zero FBKC<0 outside that
window. The pull is a **partial-throttle cruise climb** with the following
trajectory:
- RPM 2009 → 4448 in 2.5 s
- Load 0.22 → 1.20 g/rev (climbed into the mid-load band)
- mrp -10.01 → -2.18 psi (vacuum throughout — turbo never produced boost)
- APP 0 → 25.5%, TPS 12 → 31% (held ~24-30% APP for the climb)
- wgdc 0 → 74.9% (cap pegged at the 20.11 Max WGDC ceiling, not at 100)
- AVCS 17° → peak 21° → falls to 4° as RPM climbs past 4000
- Timing 17 → 27.5 → pulled back to 11° at end of event
- CL/OL transitions CL=8 → OL=10 at sample 8102 (RPM 3660 / load 1.06)
- Lag-corrected AFR delta (wbo2[t+8] − FFB[t]): min −1.77 (engine richer
  by 1.77 AFR at OL transition), max +1.10 (early CL phase). Median −0.34.

**Knock:** 56 FBKC<0 samples, depths {-1.4, -1.05, -0.7, -0.35}, 1 FBKC
event. 0 FLKC decrements. 20 KNOCK_FLAG=1 samples (no overlap with FBKC<0,
no co-occurrence within 200ms). 9 cell rows appended to knock_by_cell.csv.

**Knock by cell:**
- Ghost zone (2200-3300 × 1.0-1.4): 33 FBKC<0 samples, ALL at load_bin=1.00
  (zero at 1.17 / 1.36 columns). Concentrated at the **left edge** of the
  zone — different distribution from 5-8 (spread across all 3 cols) and
  5-11/log0001 (heavy at 2200×1.00 specifically).
- High-RPM extension (3700-4400 × 1.0-1.17): 23 FBKC<0 samples — NEW
  signal at these cells. Prior 20.11 logs had 0 samples here.
  - 4000 × 1.17: 6 samples, depth -0.35
  - 4400 × 1.17: 7 samples, depth -0.35
  - All from the same pull bleeding into OL territory at the RPM tail.

**Ghost-zone re-check (FBKC<0 / zone-min, warm-only):**
- 20.10 pooled (n=2): **85.4/min**
- 20.11 pooled (n=3, prior): **217/min**
- 5-12 alone: 33 FBKC<0 / 0.10 zone-min = **278/min** (rate matches log0001)
- 20.11 pooled (n=4 incl. 5-12): rate stays elevated
- Verdict: 4th 20.11 log to confirm ghost-zone elevation vs 20.10. Cluster
  reproducible. No FLKC ratchet this time — looser hold than 5-10/log0003
  (which carried FLKC=−1 across the drive). FBKC handled it.

**WOT (TPS>95):** 0 pulls. Throttle never exceeded 32.2%. wot_shortlist=0,
wot_trajectories=0, wot_writeups=0.

**Pull ramps (APP≥30 ≥0.6s, peak mrp ≥5):** 0 pulls. The partial-throttle
climb peaked at APP=25.5% and mrp=-2.18 — fails both criteria. The detector
working as designed; the event of interest is sub-threshold for "pull"
classification but is captured by knock_by_cell as the single FBKC cluster.

**MAF corr (filter: FFB≤14.7, |corr|<25, APP>2, CL=8):** 65 cells appended.
Trim health (cells ≥30 samples):
- 5-12: 25 cells, mean|c| **2.01%**, in_tol 52.0%, max 4.44%
- 5-11 pooled (n=3): 84 cells, mean|c| 1.75%, in_tol 60.7%, max 5.15%
- 5-10: 23 cells, mean|c| 0.99%, in_tol 95.7%, max 3.20%
- 5-12 is WORSE than both prior windows. mean|c| up +0.26%, in_tol down 8.7pp.
- **Monotonic slope walk in V=1.91→2.28 band** (cell mean correction):
  V=1.91 → -1.79%, V=2.05 → -0.21%, V=2.17 → -2.14%, V=2.25 → -3.52%,
  V=2.28 → -4.44%, V=2.39 → -3.82%, V=2.45 → -3.37%. Engine running
  ~3-4% richer than commanded across the 30-42 g/s mid-airflow band
  (highway cruise / partial-throttle). MAF over-reading in this V range.
- This is a different V band from the historical 4000-4500 OL concern
  (V=3.5-4.5). 5-12 saw very little high-V residency (no WOT). The mid-V
  slope walk is a fresh signal worth tracking.

**Cliffs (cruise residency check on 20.11-edited zones):** Cliff scan still
not auto-ingested; manual residency check below.
- AVCS edit 1900 × 0.20-0.30: **5.37% cruise residency** ✓ (above 1% rule)
- AVCS edit 2200 × 0.20-0.30: **6.86% cruise residency** ✓
- AVCS edit 2500 × 0.20-0.30: 0.34% cruise residency ✗ (sub-1% — this log
  can't validate the 2500 RPM AVCS edit)
- BTC cliff 1900 × 0.65-0.94: 3.64% cruise residency ✓
- BTC cliff 2200 × 0.65-0.94: **7.53% cruise residency** ✓ (highest)

**Stutter:** 67 events.
- ffb_wbo2_divergence: 19
- rpm_swing_steady_tps: 18
- avcs_oscillation: 13 (median magnitude 15°, clustered at 2000-2250 RPM ×
  load 0.21-0.28 — same 2000-RPM band signature as 5-11/log0001's 16/21
  AVCS osc cluster)
- afr_osc: 8
- throttle_hunt_at_steady_app: 5
- timing_osc: 4
- **AVCS-swing rate at 28-36 MPH × APP≤20 (strict SOP detector): 3 clusters
  in 1.14 inband-min = 2.63 clu/min.** LOWER than all prior 20.11 logs
  (3.73-6.14) and lower than 5-2 (5.84, 20.10). Two reasonable readings:
  (a) cruise stutter regime got smaller exposure in 5-12 — only 1.14
  inband-min vs 1.43/0.98 in 5-11 logs. Small-sample variance. (b) Real
  reduction, possible if drive context (longer steady-cruise stretches at
  speed) muted the trigger. Don't read a step-down from a 1-log point.

**VE proxy (cells ≥3% drift vs 5-11 pooled, ≥30 samples each side):**
- Largest gains: 1200 × -8.5 (+17%, low n), 800 × -9.0 (+15%, idle),
  3300 × -6.0 (+12%), 800 × -9.5 (+11%), 2200 × -10.5 (+11%).
- Largest losses: 1200 × -9.5 (-9%, n_5-12=3373 / n_prior=533), 1900 × -7.5 (-8%).
- Mostly low-mrp cruise/idle cells. Heavy weighting in 5-12 at specific
  RPM × mrp combos (long cruise climb visiting different residency than
  prior logs) — likely sample-distribution variance within bin, not true
  VE shift. The MAF over-reading direction (sec above) is consistent with
  the +11-17% reading-up cluster — if MAF reads 3-4% high at mid-V, the VE
  proxy will skew up by the same amount in cells residing in that V band.

**KNOCK_FLAG (20 samples):**
- Same characterization as log0001: clustered at low-RPM/low-load
  (500-2250 × 0.25-0.5). 12/20 in CL state, 8/20 in OL.
- ZERO co-occurrence with FBKC<0 (not even within ±200ms). Reinforces the
  "leading-indicator gated by transient_knock_inhibit / FLKC learning"
  interpretation — events that the ECU detected but didn't pull timing for.

**Prior-flagged areas re-checked:**
- **Ghost zone 2200-3300 × 1.0-1.4 (open since 5-3, elevated since 5-8):**
  STILL ELEVATED. 4th 20.11 log to reproduce. 5-12 specifically lit up the
  load=1.0 column edge during a partial-throttle climb. Rate ≈ log0001.
  Not resolving on its own. Lever decision still pending — MAF revert vs
  timing extend vs AVCS-toward-stock.
- **Historic concern 4000-4500 × 0.7-1.3 (open since 4-28):** This log
  introduced FRESH FBKC<0 evidence at this cell (15 samples at 4000-4400
  × 1.0-1.17, all from the partial-throttle pull tail in OL). Prior 20.11
  logs hadn't visited these cells under conditions producing FBKC. This
  expands the cluster's footprint from "high-load WOT-adjacent" to also
  "partial-throttle climb into OL transition" — broader than expected.
- **High-load lean at 3750-4250 OL (5-11 new finding):** 5-12 visited this
  band but at low load (1.0-1.2 g/rev, not 2.5-3.4 where 5-11 saw it). Not
  a refresh of that measurement. AFR delta at the OL transition this log
  was negative (engine richer) — opposite of 5-11's high-load delta.
- **MAF cmd-vs-actual delta refresh at 4000-4500 × 0.7-1.3:** Engine in
  this cell hit FBKC<0 in 5-12. At-cell wbo2-vs-FFB lag-shifted = up to
  −1.4 AFR (engine RICHER than cmd by 1.4 AFR) at the OL transition end
  — same direction as the historic +0.22 finding, magnitude much larger.
  Caveat: only the tail end of a 2.2s pull, n~10 lagged samples — not a
  steady-state measurement.
- **28-36 MPH AVCS-swing stutter (5-10 staged):** 5-12 rate 2.63 clu/min is
  LOWER than 20.11 pooled. The "monotonic 20.11 elevation vs 20.10" claim
  remains unsupported under strict SOP detector across 4 20.11 logs.
- **KNOCK_FLAG characterization:** Reinforced — 20 KNOCK_FLAG=1 samples,
  zero overlap with FBKC<0. Disassembly trace from 5-11 holds.

**New issues:**
- **Mid-V MAF slope walk (V=1.91→2.45 band)**: monotonic negative drift
  -1.79 → -4.44% across n≥45 samples per cell. Different V band from
  historic concern. Per `feedback_maf_no_cellwise_patches.md`, this is the
  exact slope-walk signature the methodology warns about — track for at
  least 1 more log before considering a region refit.
- **High-RPM/low-load FBKC extension (4000-4400 × 1.0-1.17)**: 15 fresh
  FBKC<0 samples at cells previously unobserved on 20.11. Same root pull
  as ghost zone. If the next log reproduces, the ghost zone footprint
  extends 1100 RPM further up than current "2200-3300" framing.

**Staged for next session:**
- Decide on 20.13 plan now that 20.12 is BUILT but not flashed AND we have
  the cleanest single-event ghost-zone signature on 20.11. Three options
  still on the table from the 5-11 review (MAF revert / timing extend /
  AVCS toward stock); the 5-12 evidence on mid-V MAF slope walk is the
  newest input — argues for MAF revert/refit as a candidate.
- Flash 20.12 to see if WGDC cap + L=1.67-2.83 timing pull shifts the
  partial-throttle climb behavior. Open question: 20.12 doesn't directly
  touch the 2200-3300 × 1.0-1.2 cells where 5-12 fired (it pulls timing
  at L=1.67+). So 20.12 may NOT move the 5-12-style event.
- Add cliff scan to ingest pipeline (still on prior staging list).
- Get one more 20.11 log with WOT pull conditions to re-measure the
  4000-4400 cluster under high-load OL, before deciding lever for 20.13.

---

## 2026-05-11 — log: logs/5-11 20.11/log0001.csv — rom: 20.11

Log: 23,672 rows / 15.78 min @ 25 Hz. Schema 34 cols (includes KNOCK_FLAG).
Sample-locator convention per `feedback_log_output_units`: events cited by sample
row, not seconds. Time(s) = sample × 0.04 + first-sample offset (4.48s here).

**Drive shape:** RPM 169–5981 (median 2065); MPH 0–60 (median 27); CL/OL state
8 (CL) 20,143 / 10 (OL) 3,000 / 7 (warmup) 529. Strict-cruise filter passes 9,201
samples = 38.9% of log = 6.13 min — solid cruise coverage. One sustained WOT
pull (TPS>95 for 3.16s, samples 19169–19248).

**Knock:** 364 FBKC<0 samples / 5 FBKC events; 5 FLKC decrement events. 24
KNOCK_FLAG=1 samples. IAM held 1.000 throughout. FLKC start=0 end=0 (full
recovery within the drive, unlike 5-10 which ended at −1.0).
- Top cells by FBKC<0 sample count:
  - 2200×1.00: **196 samples / 4 events / min −2.10** — ghost zone, hammered
  - 2000×1.00: **78 samples** — extension of ghost zone into low-RPM
  - 1500×1.00 + 1750×1.00: 10+7 samples — new low-RPM cluster
  - 5500–5750 × 3.25–3.50: 5+5 samples — WOT pull tail
- Ghost zone re-check (2200-3300 × 1.0-1.4, FBKC<0 per zone-minute):
  - 20.10 pooled (n=2 logs, 3.43 min in-zone): **85.4/min**
  - 20.11 pooled (n=3 logs, 1.86 min in-zone): **217.2/min**
  - This log alone (0.77 min in-zone): **310/min**, 1160 in-zone samples
  - 20.11 stays elevated across n=3 logs. The "single-log noise" hypothesis
    from 5-10's review is weaker with this data.
- FLKC decrement zones: 4000 RPM × 1.78-3.70 load (5 events, all in two pulls).
  Same 4000-4400 high-load cluster as 5-10. FLKC ratchet still present, but
  recovered to 0 within the drive — looser hold than 5-10.

**WOT (TPS>95):** 1 pull, 3.24s, peak RPM 5981, peak mrp 21.74 psi @ 4071 RPM /
load 3.99, target 22.29 — **97.5% attainment, NOT overshooting** (5-10 had
1.04-1.05 attn at similar RPM). FBKC min −1.4 during pull (at 5472-5846 RPM ×
2.5-3.4 load), FLKC −1.0 (at 4039-4497 × 3.43-3.86). knock_during=1. Timing
already pulled to 9.5-13° at peak boost — aggressive cal even before FBKC fired.
Tdp tracked positive through ramp (max +10.08), wgdc peaked 80% at start then
glided to 64-71% as target was approached — boost-control behavior healthy.
mean(wbo2−FFB)=+0.25 during pull (slightly leaner than commanded).

**Pull ramps:** 4 detected, all `post_dfco`.
- pull 0: small, 7.68 psi peak, attn 0.50 — driver short-shifted or relented
- pull 1: 8.40 psi peak @ 2.76s, attn 0.58
- pull 2: 16.38 psi peak @ 4091 RPM, attn 0.92, 1 FLKC event during
- pull 3: 21.74 psi peak @ 4071 RPM, attn 0.975, FBKC −1.4, FLKC −1.0, 2 FLKC
  events — matches pull 3 in 5-10. Boost-control healthy; knock pressure real.

**MAF corr:** 108 cells appended. ALL-pedal high-OL operating cells:
4000-4500 RPM × 0.7-1.3 g/rev OL × APP>30 = **0 samples** — the car never drove
that operating combo in this log (low-load OL only happens at low pedal here).
Cannot refresh the historical "+0.22 AFR engine-richer-than-cmd" measurement
from this log. At HIGH-load OL though (1.3–3.4 g/rev, where this log lived):
delta = FFB−wbo2 = +0.06 to −0.42 AFR — engine LEANER than commanded across
3500-4250 RPM (median −0.34 at 3750-4250). Different cell, different sign —
flag but don't act on a 12-14 sample/cell read.

**Cliffs:** Residency check on 20.11-edit zones:
- AVCS Cruise 1600-2500 × 0.20-0.30 (the 7 cells changed in 20.11):
  - 1900 × 0.20-0.30: 245 strict-cruise samples (1.03%)
  - 2200 × 0.20-0.30: 253 (1.07%)
  - 2500 × 0.20-0.30: 296 (1.25%)
  - All above 1% residency rule. The 20.11 edits ARE being driven over.
- BTC 0.65→0.94 worst-cliff cells: 1900 × 0.65-0.94 = 473 samples (2.0%),
  2200 × 0.65-0.94 = 1102 (4.66%). Well-driven; cliff still unaddressed.

**Stutter:** 118 events appended.
- ffb_wbo2_divergence: 35
- rpm_swing_steady_tps: 31
- avcs_oscillation: 21 — **16 of 21 at 2000-RPM band**, median magnitude 16°,
  load 0.17-0.89. This is exactly the AVCS-edit zone × cruise band.
- timing_osc: 15, afr_osc: 14, throttle_hunt: 2
- AVCS-swing rate in 28-36 MPH × APP≤20 band (consistent re-measurement
  across all logs, strict SOP criteria): 4-27=1.84, 5-2=5.84, 5-8=3.73,
  5-10=4.19, **5-11=5.60 clu/min**. Re-measured numbers DO NOT match the
  trend cited in memory (0.25/0.70/1.47/1.91) — methodology used to produce
  the memory numbers is not present in current scripts. Under consistent
  measurement, 5-11 is in the same band as 5-2/5-8/5-10 (3.7-5.8/min), not
  a step-change. Cross-rev verdict on 20.11 vs 20.10 is **inconclusive** at
  the strict-SOP detector; the AVCS osc clustering at 2000 RPM in this log
  is still notable on its own.

**VE:** vs 20.10 pooled — 109 overlap cells ≥30 samples, 42 with |Δ|≥3%.
Largest losses still at 1200-RPM low-mrp (−21%, −19%) — almost certainly
shift-tail air-flow tails, not cal change. MAF trim health: 20.11 mean|c|
1.05% vs 20.10's 1.92%, in_tol 89.6% vs 50.0% — **MAF trim is tighter on
20.11**. Suggests the 20.11 MAF rescale at idx 11/12/30/31 did move the
needle the right direction. Stand by the "MAF rescale stays deferred for
20.12" call until or unless we see a high-pedal OL drift cell reopen.

**KNOCK_FLAG (24 samples):**
- Disassembly: KNOCK_FLAG = RAM byte FFFF81BA, read by task11_knock_flag
  (0x4438C). The task is gated by transient_knock_inhibit (FFFF726E via
  0x2F8FE) and by FLKC learning state — meaning the flag can fire without
  necessarily triggering FBKC if a gate blocks the corresponding correction
  application. Threshold byte: cal 0xD2995 `knock_count_thresh_val`.
- Observed: 22/24 KNOCK_FLAG=1 samples have FBKC=0 at the same instant; only
  2/24 co-occur with FBKC<0 within ±200 ms. 20/24 in CL state, 4/24 in OL.
  Heavily clustered at low-RPM/low-load (500-2500 × 0.25-1.25), often coast/
  vacuum conditions.
- Provisional reading: knock-detection threshold trip, sometimes gated off
  from triggering FBKC. Treat as leading-indicator log signal, not actionable
  in isolation. Defer characterization until we have a deeper trace.

**Prior-flagged areas re-checked:**
- **Ghost zone 2200-3300 × 1.0-1.4 (5-10 staged)**: Not resolved. n=3 20.11
  logs at 217/zone-min vs n=2 20.10 logs at 85/zone-min. Stays elevated.
  5-10 staged target was >2000 in-zone samples; 5-11 contributed 1160 alone,
  pooled 20.11 = 2800 — at-target. Verdict: real elevation, not single-log
  noise.
- **FLKC ratchet 4000-4400 × 1.5-3+ load (5-10 staged)**: FLKC fired again
  (5 decrements at 4000 RPM × 1.78-3.70 load), but recovered to 0 within
  drive. Less persistent than 5-10. **Still firing under WOT** — 20.12 boost
  cap + timing pull plan stays relevant.
- **28-36 MPH AVCS-swing regression (5-10 staged)**: Re-measurement
  inconclusive (see Stutter section). Still see AVCS osc clustering at
  2000-RPM band, magnitude 16° median — the symptom is present but the
  monotonic upward trend in memory does not reproduce.
- **KNOCK_FLAG semantic characterization (5-10 staged)**: Partial — see
  KNOCK_FLAG block. Disassembly identified the address, task, gates. Full
  trace-level semantics still open.
- **MAF cmd-vs-actual delta refresh (5-10 staged)**: Can't refresh the
  4000-4500 × 0.7-1.3 OL cell from this log; car never drove that combo
  with APP>30. Adjacent high-load OL cells show engine LEANER than cmd by
  −0.3 to −0.4 AFR at 3750-4250 — opposite sign from historical concern.

**New issues:**
- **Ghost-zone elevation now sustained across 3 20.11 logs** at ~2.5× the
  20.10 pooled rate. Either revert MAF high-V scaling, extend timing pull
  to L=1.10/1.30 columns, or test AVCS-toward-stock in 2200-3300 × 1.0-1.4.
- **High-load OL leaner-than-cmd at 3750-4250 RPM** (n=33 samples, median
  Δ −0.34 AFR). Opposite of historical concern; suggests the boost is
  reaching cells where the OL fueling table is undercommanding fuel
  delivery. Watch for FBKC/FLKC ratchet at these cells in next log.
- **Low-RPM ghost-zone extension (1250-1750 × 1.0 g/rev)**: 23 FBKC<0
  samples across this band. Not previously a hot zone. May share root with
  ghost-zone; check timing cliffs / AVCS at these cells.

**Staged for next session:**
- Decide ghost-zone lever: MAF revert vs timing extend vs AVCS revert.
- Verify whether 20.12 (built but not flashed) was re-saved relative to the
  `400ebaa7...` md5 recorded in `project_open_issues.md`. Current disk md5
  is `534720b8...` and matches `current_rev_anchor`. Re-diff 20.11 → 20.12.bin
  on disk and refresh the changeset section before flashing.
- Add cliff scan to ingest pipeline (currently skipped — cliffs_flagged.csv
  is empty header-only).
- Investigate methodology gap on the AVCS-swing trend numbers — the
  in-memory trend doesn't reproduce under strict SOP criteria.
- Get one more 20.11 log under WOT conditions to settle the 4000-4400
  FLKC ratchet question definitively.

---

## ingest 2026-05-11 (rev 20.11) auto-rollup (2026-05-11 11:00)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 175
  overlap (≥30 samples in each): 109
  cells with |Δ| ≥ 3%: 42

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    3300 ×  -8.5   22.57 →  24.18 g/s  (+7.15%, n=271/317)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3300 ×  -8.0   25.93 →  27.08 g/s  (+4.43%, n=98/385)
    3000 ×  -6.0   32.16 →  33.36 g/s  (+3.74%, n=1035/436)
    2200 × -10.0   11.13 →  11.50 g/s  (+3.33%, n=386/133)
    3000 ×  -5.5   34.31 →  35.45 g/s  (+3.32%, n=481/208)
    1600 ×  -8.0   12.19 →  12.59 g/s  (+3.30%, n=1358/368)
    1600 × -10.5    6.72 →   6.94 g/s  (+3.18%, n=526/308)
    3300 ×  -7.5   28.63 →  29.52 g/s  (+3.10%, n=123/467)
    2200 ×  -3.0   36.90 →  35.72 g/s  (-3.21%, n=315/495)

  Top VE LOSSES:
    1200 × -10.5    5.94 →   4.68 g/s  (-21.28%, n=66/66)
    1200 ×  -8.5    8.55 →   6.97 g/s  (-18.51%, n=811/118)
     800 ×  -9.0    4.88 →   4.41 g/s  (-9.50%, n=635/713)
    3300 × -11.0   10.79 →   9.88 g/s  (-8.40%, n=304/377)
    1900 ×  -5.0   24.22 →  22.24 g/s  (-8.17%, n=178/172)
     800 ×  -8.0    6.05 →   5.56 g/s  (-8.07%, n=30/38)
    2200 ×  -4.0   33.32 →  30.83 g/s  (-7.46%, n=310/339)
     800 ×  -8.5    5.73 →   5.33 g/s  (-7.08%, n=245/259)
     800 × -10.0    4.07 →   3.79 g/s  (-6.96%, n=87/293)
    3300 ×  -5.0   44.06 →  41.09 g/s  (-6.73%, n=79/158)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 48  mean|c|= 1.05%  median|c|= 1.06%  in_tol= 89.6%  max= 3.5%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ROM binary-diff: `AE5L600L 20g rev 20.10 tiny wrex.bin` → `AE5L600L 20g rev 20.11.bin`

- bytes changed: **148** in **112** contiguous run(s)

| Table region | runs | bytes | addr range |
|---|---:|---:|---|
| Base Timing Primary Cruise | 26 | 26 | 0xD474B–0xD490C |
| Base Timing Primary Non-Cruise | 25 | 25 | 0xD491C–0xD4ACC |
| Base Timing Reference Cruise | 25 | 25 | 0xD4ADC–0xD4C8C |
| Base Timing Reference Non-Cruise | 24 | 24 | 0xD4C9C–0xD4D82 |
| MAF Sensor Scaling | 3 | 24 | 0xD8CC9–0xD8D4B |
| AVCS Intake Cruise | 4 | 13 | 0xDA9D8–0xDAA48 |
| AVCS Intake Non-Cruise | 4 | 13 | 0xDACA0–0xDAD10 |
| Firmware checksum (auto) | 1 | 4 | 0xFFB88–0xFFB8C |

## ingest 2026-05-10 (rev 20.11) auto-rollup (2026-05-11 00:32)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 166
  overlap (≥30 samples in each): 91
  cells with |Δ| ≥ 3%: 44

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    3300 ×  -8.5   22.57 →  23.89 g/s  (+5.84%, n=271/183)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3700 × -11.5    9.65 →   9.96 g/s  (+3.18%, n=120/81)
    3000 ×  -4.5   40.10 →  38.89 g/s  (-3.01%, n=345/107)
    1600 ×  -6.0   17.07 →  16.52 g/s  (-3.23%, n=53/103)
    3700 ×  -5.0   47.22 →  45.66 g/s  (-3.29%, n=72/30)
    2600 ×  -9.0   16.75 →  16.20 g/s  (-3.31%, n=1089/436)
    2600 ×  -4.0   38.05 →  36.78 g/s  (-3.35%, n=209/31)
    3300 ×  -5.5   41.30 →  39.88 g/s  (-3.44%, n=45/56)
    2200 × -10.5    8.44 →   8.14 g/s  (-3.61%, n=891/301)

  Top VE LOSSES:
    1200 × -10.5    5.94 →   4.68 g/s  (-21.28%, n=66/66)
    1200 ×  -9.0    7.57 →   6.45 g/s  (-14.89%, n=2979/47)
    1200 ×  -9.5    6.82 →   5.93 g/s  (-13.14%, n=6017/416)
    2200 ×  -4.0   33.32 →  30.19 g/s  (-9.40%, n=310/166)
     800 ×  -9.0    4.88 →   4.46 g/s  (-8.67%, n=635/184)
    1900 ×  -5.0   24.22 →  22.13 g/s  (-8.63%, n=178/66)
    3300 × -11.0   10.79 →   9.89 g/s  (-8.28%, n=304/321)
    2200 ×  -6.0   24.88 →  23.09 g/s  (-7.23%, n=428/94)
    2600 ×  -5.0   34.29 →  31.83 g/s  (-7.18%, n=469/159)
     800 ×  -8.0    6.05 →   5.62 g/s  (-7.17%, n=30/34)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 44  mean|c|= 0.85%  median|c|= 0.91%  in_tol= 95.5%  max= 4.0%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## ROM binary-diff: `AE5L600L 20g rev 20.10 tiny wrex.bin` → `AE5L600L 20g rev 20.11.bin`

- bytes changed: **148** in **112** contiguous run(s)

| Table region | runs | bytes | addr range |
|---|---:|---:|---|
| Base Timing Primary Cruise | 26 | 26 | 0xD474B–0xD490C |
| Base Timing Primary Non-Cruise | 25 | 25 | 0xD491C–0xD4ACC |
| Base Timing Reference Cruise | 25 | 25 | 0xD4ADC–0xD4C8C |
| Base Timing Reference Non-Cruise | 24 | 24 | 0xD4C9C–0xD4D82 |
| MAF Sensor Scaling | 3 | 24 | 0xD8CC9–0xD8D4B |
| AVCS Intake Cruise | 4 | 13 | 0xDA9D8–0xDAA48 |
| AVCS Intake Non-Cruise | 4 | 13 | 0xDACA0–0xDAD10 |
| Firmware checksum (auto) | 1 | 4 | 0xFFB88–0xFFB8C |

## 2026-05-10 — log: logs/5-10 20.11/log0003.csv — rom: 20.11

Log: 11,021 rows / 7.34 min @ 25 Hz. Schema includes KNOCK_FLAG.
**Sample-locator convention** in this entry (per feedback_log_output_units): events
cited by sample row, not time-in-seconds. Time(s) = sample × 0.04 + 174.92 if needed.
Caveat: short log; multiple SOP steps will be sample-count-light vs the 5-8 baseline.

**Knock (FBKC<0 OR FLKC[t]<FLKC[t-1]):**
- 0 FBKC<0 samples; 14 FLKC step-down events; 83 FLKC<0 samples (none new — single
  ratchet to -1.0 in each pull, sustained while in-zone).
- Cells (RPM bin × load bin) with FLKC events:
  4000×1.51 (1), 4000×2.28 (1), 4000×2.44 (1), 4000×2.60 (2), 4000×2.90 (4),
  4000×3.22 (2), 4400×2.44 (1), 4400×2.90 (2). Pattern = 4000-4400 RPM ×
  load 1.51-3.22 g/rev = high-RPM mid-to-high-load OL.
- KNOCK_FLAG=1 (separate signal, meaning still uncharacterized): 6 events.
  - sample 112 (idle, APP=0, load 0.39): noise.
  - sample 1416 (RPM 2252, APP=0, load 0.21, MAP 3.19, coast): noise.
  - **sample 1692 (RPM 1887, MPH 19, APP 20, load 0.97, MAP 10.30, timing 19.5°,
    OL): hits the 1900/0.94 Sum-map cliff — open issue.**
  - sample 1957 (idle, APP=0): noise.
  - sample 8620 (RPM 3122, APP 7, load 0.34, MAP 4.64, OL): light load, mild.
  - **sample 9004 (RPM 2838, MPH 71, APP 14, load 0.77, MAP 10.01, timing 22°,
    OL): post-20.10 OL knock zone, expected.**
- Cross-check ghost zone (2200-3300 RPM × 1.0-1.4): **0 SOP-knock events in zone.**
  Re-bin filter on full data: 119 samples in zone, 0 with FBKC<0 and 0 FLKC<0.
  20.11's first-log ghost-zone rate-jump signal does NOT recur in this drive.
  But this drive only spent 119/11021 = 1.08% in the zone (vs 5-8's 2.74%) — n
  is too small to claim a trend. Need more zone exposure on 20.11.
- Cross-check post-20.10 OL knock zone (3500-5500 RPM × 0.7-1.6 OL): **all 14
  FLKC events fell in the higher-RPM/higher-load extension of this band**
  (4000-4400 × 1.51-3.22). Pulls 1+2 sustained FLKC=-1 while in zone. Issue
  was open from 4-27 chat — not resolved on 20.11.

**WOT/Pull ramps:** 0 sustained TPS>95 pulls (longest 22 samples = 0.88s, missed
the ≥25-sample threshold — same as 5-8). 6 APP-based pull ramps captured (all
post_dfco entry). Per-pull peaks (mrp psi / RPM):
- pull 0 sample 6495: 12.75 / 4513, target_attn 0.75
- pull 1 sample 6625: 13.91 / 3990, target_attn 0.82
- pull 2 sample 10543: 5.07 / 3578, target_attn 0.40
- pull 3 sample 13142: 16.09 / 4397, target_attn 0.94
- **pull 4 sample 13241: 18.99 / 4607, target_attn 1.05 (over-target)**
- **pull 5 sample 13293: 18.70 / 4143, target_attn 1.04 (over-target)**
- knock_during=0 in all 6 (ingest only counts FBKC<0; gap noted below).
- Cross-rev (post_dfco only, all logs): 20.11 mean peak_mrp 13.85 (n=11) vs
  20.10 11.01 (n=4). 20.11 mean target_attn 0.79 vs 20.10 0.69. Both go in the
  right direction. min_fbkc -0.13 mean (one pull from 5-8 had FBKC, none in
  this log).

**MAF corr:** 3,767 filtered samples (BELOW the >5,000 SOP threshold — flag low
confidence). 23 cells n>=30. **In-tol 95.7%** (vs 5-8 92.3%, 20.10 50.0%).
mean|c|=0.99%, max|c|=3.20% (5-8 max=4.4%). Two cells differ from 5-8 by >2pp:
mafv=2.253 / g/s=33.7 (+4.5pp) and mafv=2.253 / g/s=30.9 (+2.4pp) — same V bin,
adjacent g/s bins, 5-10 reads about 2-4pp richer. Possibly operating-condition
delta (warmer/different grade fuel/road) at the 2.25V breakpoint, not enough
samples to claim drift.

**Cliffs:** Pipeline still not auto-populating cliffs_flagged.csv (same gap as
5-8 review). Manual residency in known cliff zones:
- 1900/0.94 Sum-map cliff: 40 samples in 1800-2050 × 0.85-1.05 (0.36% residency).
  **Hit by KNOCK_FLAG once (sample 1692).** Light-load (cold-AVCS) tip-in event.
- 28-36 MPH cruise band: 1,286 samples (10.18% residency, single-largest band).
  **14 AVCS-swing clusters (≥8° in 1s, APP≤20)** — see Stutter.
- 4150 RPM AVCS cliff (-3.6 to -5.3°): present in pull windows. Pulls 4+5 peaked
  at 4143 / 4607 RPM straddling this cliff with avcs going 14→11 (pull 4) and
  20→22 (pull 5) — coupled with FLKC=-1 in both pulls.

**Stutter:** 85 events total. Signal-side breakdown:
  rpm_swing_steady_tps: 29
  ffb_wbo2_divergence: 26
  afr_osc: 14
  avcs_oscillation: 7
  throttle_hunt_at_steady_app: 5
  timing_osc: 4
- **User-reported felt stutter at 30-35 MPH:** focused review on 28-36 MPH band
  (1,286 samples, 10 stutter events). Co-occurrence cluster sample 10079→10153
  (~3s span, 28-29 MPH, 2850-2950 RPM): throttle_hunt + avcs_oscillation 14° +
  timing_osc 3.7° + ffb_wbo2_divergence — all firing during a coast→tip-back-on
  transition where AVCS collapsed from 24°→1° in ~1s during DFCO and then had
  to re-ramp. Same pattern at samples 9735-9766 (30-32 MPH, AVCS swing 23°)
  and 10322-10347 (30-32 MPH, AVCS swing 19°). Repeats throughout the log.
- **Cross-rev rate (AVCS-swing clusters at 28-36 MPH cruise, APP≤20):**
  | rev   | log         | clu/min |
  |-------|-------------|--------:|
  | 20.10 | 4-27        | 0.25    |
  | 20.10 | 5-2         | 0.70    |
  | 20.11 | 5-8         | 1.47    |
  | 20.11 | 5-10        | 1.91    |
  20.11 shows 2-3× more AVCS-swing clusters in this band than 20.10 across both
  20.11 logs. **Candidate stutter source matches user's felt sensation.**

**VE:** 4,212 sample base (low, like MAF corr). 16 cells |delta|>3% vs 5-8 within
20.11 (no rom change between 5-8 and 5-10): 12 gains concentrated 2600-3300 ×
-5 to -9 mrp (cruise zone, 5-10 read MAF higher). 2 losses at 800/-8.5 (-19%)
and 1200/-10.0 (-15%) idle/decel cells. Plausibly trip-profile difference (5-10
spent more time at mid-RPM cruise than 5-8). Not a ROM-attributable change.

**Prior-flagged areas re-checked:**
- 1900/0.94 base timing cliff: KNOCK_FLAG fired at this exact cell (sample 1692,
  RPM 1887, load 0.97). One sample, low load, OL. **REGRESSED — first observed
  hit.** Note: KNOCK_FLAG is the new uncharacterized column; FBKC and FLKC did
  NOT fire at this sample. Severity unclear pending KNOCK_FLAG semantics.
- Post-20.10 OL knock 3500-5500 × 0.7-1.6: **UNCHANGED — recurring on 20.11.**
  All 14 FLKC step-downs cluster at 4000-4400 RPM × 1.5-3.2 load (extension of
  the prior zone toward higher RPM/load). FLKC went 0→-0.25→-0.5→-0.75→-1.0
  in pull 1 (samples 2168-2176), held at -1.0, ratcheted back in pull 2 starting
  at sample 8828.
- Ghost zone 2200-3300 × 1.0-1.4: **n too small this log to update rate (1.08%
  residency).** No FBKC/FLKC events in zone. Don't draw conclusions.
- Marginal 2000/80% APP cell: no high-APP cruise samples this log; can't evaluate.
- Cruise pedal hunt (v9): 0 throttle_hunt events in 10-25% APP range. **HOLDING.**
- AVCS=0 in NC high-load: log starts at idle (sample 0 RPM 197, EGT 255Ω cold);
  AVCS=0 in early samples is post-start warm-up (closed previously). No new
  evidence.
- WOT pulls were finally captured (n=6) — ingest now has 20.11 pull data.

**New issues:**
- **NEW (P2 — observation):** 28-36 MPH AVCS-swing rate up 2-3× on 20.11 vs 20.10
  across both 20.11 logs. Light-cruise/coast transitions fire AVCS osc + timing
  osc + AFR div + throttle hunt within ~1s windows. Plausible source of user's
  felt "tiniest stutter at 30-35 MPH". Lever candidates: AVCS Cruise edits at
  1600-2500 × 0.20-0.30 in 20.11 may be making AVCS more responsive at a load
  boundary that's heavily occupied during 28-36 MPH light cruise.
- **NEW (P3 — gap):** ingest's `knock_during` flag for pull_ramps only counts
  FBKC<0, not FLKC step-downs. This log has 14 FLKC events inside pull windows
  but knock_during=0 on all 6 pulls. Methodology gap; consider extending the
  flag to FBKC<0 OR FLKC[t]<FLKC[t-1].

**Staged for next session:**
- Get 1 more 20.11 log targeting the ghost zone (need >2,000 samples in the
  2200-3300 × 1.0-1.4 cell range) to settle the rate-jump question.
- Watch FLKC trajectory in 4000-4400 × high-load OL: stays at -1.0 in this log
  meaning the long-term learning hasn't recovered. If it ratchets to -1.5 or
  -2.0 in subsequent logs, the post-20.10 OL knock issue is escalating.
- 28-36 MPH AVCS-swing investigation: pull AVCS Cruise NC table values at the
  exact load boundary (~0.20-0.30) the cruise zone is hitting; consider rolling
  back the 20.11 1600-2500 × 0.20-0.30 edits as a test.
- Pull-ramp `knock_during` should include FLKC; patch ingest.

---

## ingest 2026-05-10 (rev 20.11) auto-rollup (2026-05-10 18:11)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 166
  overlap (≥30 samples in each): 91
  cells with |Δ| ≥ 3%: 44

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
    3300 ×  -8.5   22.57 →  23.89 g/s  (+5.84%, n=271/183)
    2600 ×  -0.5   48.01 →  50.45 g/s  (+5.08%, n=270/34)
    3700 × -11.5    9.65 →   9.96 g/s  (+3.18%, n=120/81)
    3000 ×  -4.5   40.10 →  38.89 g/s  (-3.01%, n=345/107)
    1600 ×  -6.0   17.07 →  16.52 g/s  (-3.23%, n=53/103)
    3700 ×  -5.0   47.22 →  45.66 g/s  (-3.29%, n=72/30)
    2600 ×  -9.0   16.75 →  16.20 g/s  (-3.31%, n=1089/436)
    2600 ×  -4.0   38.05 →  36.78 g/s  (-3.35%, n=209/31)
    3300 ×  -5.5   41.30 →  39.88 g/s  (-3.44%, n=45/56)
    2200 × -10.5    8.44 →   8.14 g/s  (-3.61%, n=891/301)

  Top VE LOSSES:
    1200 × -10.5    5.94 →   4.68 g/s  (-21.28%, n=66/66)
    1200 ×  -9.0    7.57 →   6.45 g/s  (-14.89%, n=2979/47)
    1200 ×  -9.5    6.82 →   5.93 g/s  (-13.14%, n=6017/416)
    2200 ×  -4.0   33.32 →  30.19 g/s  (-9.40%, n=310/166)
     800 ×  -9.0    4.88 →   4.46 g/s  (-8.67%, n=635/184)
    1900 ×  -5.0   24.22 →  22.13 g/s  (-8.63%, n=178/66)
    3300 × -11.0   10.79 →   9.89 g/s  (-8.28%, n=304/321)
    2200 ×  -6.0   24.88 →  23.09 g/s  (-7.23%, n=428/94)
    2600 ×  -5.0   34.29 →  31.83 g/s  (-7.18%, n=469/159)
     800 ×  -8.0    6.05 →   5.62 g/s  (-7.17%, n=30/34)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 44  mean|c|= 0.85%  median|c|= 0.91%  in_tol= 95.5%  max= 4.0%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## auto-generated rev rollup (2026-05-09 02:39)

## VE proxy: stock vs old_2023_base
  cells with data — old_2023_base: 53, stock: 210
  overlap (≥30 samples in each): 11
  cells with |Δ| ≥ 3%: 10

  Top VE GAINS (rpm × mrp psi → MAF g/s old_2023_base → stock):
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)

  Top VE LOSSES:
    2200 × -11.5    6.91 →   6.48 g/s  (-6.24%, n=213/69)
    1600 ×  -9.0    9.44 →   9.05 g/s  (-4.20%, n=37/6770)
    2600 × -11.5    7.32 →   7.02 g/s  (-4.05%, n=51/543)
    1600 × -11.0    5.54 →   5.70 g/s  (+3.02%, n=55/137)
    1600 × -10.5    6.63 →   6.90 g/s  (+4.03%, n=32/934)
     800 × -10.0    3.62 →   3.80 g/s  (+4.94%, n=81/299)
    2600 × -11.0    7.73 →   8.27 g/s  (+7.01%, n=57/2237)
    1900 × -11.0    6.28 →   7.41 g/s  (+17.97%, n=65/269)
    1200 × -10.0    4.71 →   5.64 g/s  (+19.75%, n=32/396)
     800 ×  -9.5    3.41 →   4.19 g/s  (+22.73%, n=718/13727)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
      old_2023_base: cells= 19  mean|c|= 5.12%  median|c|= 4.89%  in_tol=  0.0%  max= 7.5%
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.7 vs stock
  cells with data — stock: 210, 20.7: 244
  overlap (≥30 samples in each): 127
  cells with |Δ| ≥ 3%: 88

  Top VE GAINS (rpm × mrp psi → MAF g/s stock → 20.7):
    1200 ×  -9.0    7.19 →   9.19 g/s  (+27.86%, n=9552/292)
    3300 × -11.0    9.63 →  11.78 g/s  (+22.35%, n=105/318)
    2200 × -11.5    6.48 →   7.86 g/s  (+21.29%, n=69/3489)
    1600 × -11.0    5.70 →   6.80 g/s  (+19.23%, n=137/841)
    1600 ×  -8.5   10.34 →  12.25 g/s  (+18.43%, n=2742/606)
    2200 × -10.5    8.83 →  10.40 g/s  (+17.75%, n=1168/728)
    2600 × -11.5    7.02 →   8.22 g/s  (+17.08%, n=543/4905)
    1200 ×  -8.0    8.88 →  10.39 g/s  (+17.05%, n=323/95)
    1200 × -10.5    4.95 →   5.79 g/s  (+17.02%, n=79/1161)
    3300 × -12.0    8.21 →   9.58 g/s  (+16.71%, n=85/378)

  Top VE LOSSES:
    2200 ×  -4.5   31.44 →  28.47 g/s  (-9.46%, n=638/50)
    2200 ×  -4.0   34.10 →  31.08 g/s  (-8.86%, n=749/184)
    3300 × -10.5   16.63 →  15.47 g/s  (-6.97%, n=43/608)
    2200 ×  -3.5   35.52 →  33.43 g/s  (-5.89%, n=761/125)
    3700 ×  -9.5   23.92 →  22.66 g/s  (-5.26%, n=65/276)
    3300 ×  -7.0   36.20 →  34.35 g/s  (-5.13%, n=32/1354)
    4000 × -10.5   22.67 →  21.51 g/s  (-5.12%, n=98/31)
    2200 ×  -5.0   29.03 →  27.73 g/s  (-4.51%, n=907/114)
    3700 ×  -7.5   36.12 →  34.60 g/s  (-4.22%, n=90/474)
    3700 ×  -6.5   41.41 →  39.70 g/s  (-4.11%, n=134/663)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              stock: cells= 52  mean|c|= 1.84%  median|c|= 1.96%  in_tol= 67.3%  max= 5.2%
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.8 vs 20.7
  cells with data — 20.7: 244, 20.8: 257
  overlap (≥30 samples in each): 158
  cells with |Δ| ≥ 3%: 100

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.7 → 20.8):
    2200 ×  -4.5   28.47 →  30.99 g/s  (+8.85%, n=50/251)
    3700 ×  +2.0   85.75 →  91.11 g/s  (+6.24%, n=32/35)
    1600 ×  -7.5   13.08 →  13.79 g/s  (+5.42%, n=52/1884)
    2200 ×  -4.0   31.08 →  32.06 g/s  (+3.18%, n=184/338)
    2600 ×  -1.5   45.86 →  47.27 g/s  (+3.07%, n=427/159)
    2600 ×  -2.5   44.86 →  43.45 g/s  (-3.14%, n=439/196)
    3300 ×  -5.5   41.59 →  40.27 g/s  (-3.18%, n=2296/534)
     800 ×  -9.5    4.29 →   4.15 g/s  (-3.25%, n=35932/15876)
    2200 ×  -7.0   22.16 →  21.44 g/s  (-3.25%, n=106/409)
    3300 ×  +2.5   81.60 →  78.94 g/s  (-3.27%, n=100/40)

  Top VE LOSSES:
    1200 ×  -8.5    9.73 →   7.53 g/s  (-22.60%, n=109/372)
    1200 ×  -9.0    9.19 →   7.46 g/s  (-18.77%, n=292/3495)
    3300 × -11.0   11.78 →   9.75 g/s  (-17.20%, n=318/1326)
    1200 × -10.5    5.79 →   4.82 g/s  (-16.85%, n=1161/63)
    1600 ×  -8.5   12.25 →  10.21 g/s  (-16.65%, n=606/994)
    2200 × -10.5   10.40 →   8.77 g/s  (-15.72%, n=728/972)
    1200 ×  -8.0   10.39 →   8.81 g/s  (-15.24%, n=95/35)
    1600 ×  -9.0   10.49 →   9.02 g/s  (-14.01%, n=719/5193)
    3000 × -11.0   10.51 →   9.04 g/s  (-13.98%, n=834/3859)
    2600 × -10.5   11.81 →  10.32 g/s  (-12.62%, n=779/1528)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.7: cells= 59  mean|c|= 2.44%  median|c|= 1.50%  in_tol= 74.6%  max= 6.3%
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)

## VE proxy: 20.9 vs 20.8
  cells with data — 20.8: 257, 20.9: 211
  overlap (≥30 samples in each): 155
  cells with |Δ| ≥ 3%: 45

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.8 → 20.9):
     800 × -10.0    3.83 →   4.30 g/s  (+12.22%, n=127/314)
    4000 ×  -9.5   27.17 →  30.39 g/s  (+11.87%, n=48/54)
     800 ×  -8.5    5.50 →   6.06 g/s  (+10.18%, n=278/703)
    2200 ×  -1.5   39.69 →  43.70 g/s  (+10.09%, n=252/269)
    4000 × -11.5   11.08 →  12.16 g/s  (+9.78%, n=32/40)
    2200 ×  -2.0   37.89 →  41.28 g/s  (+8.96%, n=79/182)
    1900 ×  -8.0   14.39 →  15.51 g/s  (+7.77%, n=203/143)
    1900 ×  -8.5   12.77 →  13.65 g/s  (+6.88%, n=469/210)
    1200 × -10.0    5.68 →   6.06 g/s  (+6.60%, n=1141/441)
    1200 × -10.5    4.82 →   5.12 g/s  (+6.24%, n=63/74)

  Top VE LOSSES:
    1200 ×  -8.5    7.53 →   6.51 g/s  (-13.52%, n=372/49)
    1200 ×  -9.0    7.46 →   6.65 g/s  (-10.97%, n=3495/513)
    2200 ×  -6.0   24.23 →  22.83 g/s  (-5.77%, n=548/237)
    3700 × -10.5   16.93 →  15.97 g/s  (-5.65%, n=137/34)
    3700 ×  +2.5   96.62 →  91.17 g/s  (-5.64%, n=33/38)
    2200 × -10.5    8.77 →   8.27 g/s  (-5.63%, n=972/341)
    2600 ×  -0.5   50.11 →  47.39 g/s  (-5.44%, n=34/471)
    3700 ×  -9.0   24.66 →  23.43 g/s  (-5.01%, n=80/88)
    2200 ×  -5.0   28.33 →  27.11 g/s  (-4.28%, n=343/443)
    3000 × -10.5   12.14 →  11.67 g/s  (-3.94%, n=1091/337)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.8: cells= 58  mean|c|= 1.85%  median|c|= 2.03%  in_tol= 51.7%  max= 5.5%
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
    verdict: WIN — VE up + trim tighter

## VE proxy: 20.10 vs 20.9
  cells with data — 20.9: 211, 20.10: 200
  overlap (≥30 samples in each): 129
  cells with |Δ| ≥ 3%: 51

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.9 → 20.10):
    1200 ×  -8.5    6.51 →   8.55 g/s  (+31.38%, n=49/811)
    1200 × -10.5    5.12 →   5.94 g/s  (+16.12%, n=74/66)
    1200 ×  -9.0    6.65 →   7.57 g/s  (+13.98%, n=513/2979)
    3300 × -11.0    9.65 →  10.79 g/s  (+11.75%, n=193/304)
    3700 × -10.5   15.97 →  17.62 g/s  (+10.31%, n=34/33)
    2200 ×  -6.0   22.83 →  24.88 g/s  (+8.99%, n=237/428)
    2200 ×  -3.5   32.38 →  34.48 g/s  (+6.47%, n=224/261)
    2200 ×  -5.0   27.11 →  28.77 g/s  (+6.12%, n=443/383)
    3300 × -10.5   14.32 →  15.15 g/s  (+5.78%, n=44/74)
    1900 ×  -4.0   26.27 →  27.71 g/s  (+5.48%, n=90/190)

  Top VE LOSSES:
    2600 × -10.5   10.73 →   9.90 g/s  (-7.66%, n=1188/590)
    3300 ×  -8.5   24.12 →  22.57 g/s  (-6.44%, n=495/271)
    3000 ×  -0.5   56.18 →  53.00 g/s  (-5.67%, n=43/53)
    1900 ×  -8.0   15.51 →  14.64 g/s  (-5.57%, n=143/282)
     800 ×  -8.5    6.06 →   5.73 g/s  (-5.41%, n=703/245)
     800 × -10.0    4.30 →   4.07 g/s  (-5.36%, n=314/87)
    3300 ×  +0.5   68.63 →  65.09 g/s  (-5.16%, n=143/50)
    3000 ×  -1.5   52.28 →  49.68 g/s  (-4.98%, n=290/32)
    3000 ×  -0.0   59.26 →  56.32 g/s  (-4.95%, n=44/71)
    1900 ×  -5.5   22.52 →  21.46 g/s  (-4.73%, n=129/91)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
               20.9: cells= 47  mean|c|= 1.33%  median|c|= 0.86%  in_tol= 80.9%  max= 3.2%
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
    verdict: MIXED — VE up but trim looser (suspect MAF over-scale)

## VE proxy: 20.11 vs 20.10
  cells with data — 20.10: 200, 20.11: 143
  overlap (≥30 samples in each): 83
  cells with |Δ| ≥ 3%: 40

  Top VE GAINS (rpm × mrp psi → MAF g/s 20.10 → 20.11):
     800 ×  -8.5    5.73 →   6.17 g/s  (+7.65%, n=245/34)
    3300 ×  -8.5   22.57 →  23.50 g/s  (+4.11%, n=271/101)
    3700 × -11.5    9.65 →   9.95 g/s  (+3.11%, n=120/47)
    3000 ×  -9.5   17.01 →  16.48 g/s  (-3.10%, n=1150/480)
    3000 ×  -5.0   37.14 →  35.98 g/s  (-3.14%, n=890/128)
    1600 ×  -6.0   17.07 →  16.52 g/s  (-3.23%, n=53/103)
    3700 ×  -5.0   47.22 →  45.66 g/s  (-3.29%, n=72/30)
    2600 ×  -4.0   38.05 →  36.78 g/s  (-3.35%, n=209/31)
    2600 ×  -9.0   16.75 →  16.18 g/s  (-3.38%, n=1089/432)
    3300 ×  -7.0   32.99 →  31.81 g/s  (-3.57%, n=52/68)

  Top VE LOSSES:
    1200 × -10.5    5.94 →   4.67 g/s  (-21.34%, n=66/61)
    1200 ×  -9.0    7.57 →   6.45 g/s  (-14.89%, n=2979/47)
    1200 ×  -9.5    6.82 →   5.95 g/s  (-12.89%, n=6017/364)
    1900 ×  -5.0   24.22 →  21.94 g/s  (-9.40%, n=178/50)
    2200 ×  -4.0   33.32 →  30.19 g/s  (-9.40%, n=310/166)
    2600 ×  -5.0   34.29 →  31.48 g/s  (-8.20%, n=469/143)
     800 ×  -9.0    4.88 →   4.48 g/s  (-8.14%, n=635/132)
    3300 × -11.0   10.79 →   9.93 g/s  (-7.92%, n=304/265)
     800 × -10.0    4.07 →   3.77 g/s  (-7.39%, n=87/278)
    2200 ×  -6.0   24.88 →  23.09 g/s  (-7.23%, n=428/94)

  MAF trim health (cells with ≥30 samples; in-tol = |mean_corr|<2%):
              20.10: cells= 52  mean|c|= 1.92%  median|c|= 1.93%  in_tol= 50.0%  max= 6.0%
              20.11: cells= 39  mean|c|= 0.83%  median|c|= 1.03%  in_tol= 92.3%  max= 4.4%
    verdict: MIXED — VE down but trim tighter (correcting prior over-scale?)


## 2026-05-08 — log: logs/5-8 20.11/5-8.csv — rom: 20.11

Log: 44,906 rows / 29.9 min @ 25 Hz. Schema = 33 std + new KNOCK_FLAG col.
Driving profile: city/cruise mix, RPM 146-5362, MPH 0-74, peak Throttle 100% but
**zero sustained WOT pulls** (longest TPS>95% run = 22 samples = 0.88s, missed
the ≥25-sample threshold). CL/OL split: CL=8 30,473 (68%), OL=10 11,622 (26%),
CL=7 2,811 (6%). IAM held 1.00 entire drive — no learned-knock damage.
Caveat: 20.11 has only THIS log; n=1 vs 20.10's 5 logs / 218 min. Rates below
are normalized per-minute where comparison is meaningful.

**Knock:** 12 FBKC events / 276 fbkc<0 samples (verified equal to raw counts).
Top cells (raw fbkc<0 sample count):
- 2600/1.10  n=30  min=-2.45°  AVCS@knock=19.5°  CL/OL=10
- 2600/1.20  n=16  min=-2.80°  AVCS@knock=19.7°  CL/OL=10
- 2800/1.10  n=16  min=-1.40°  AVCS@knock=20.2°  CL/OL=10
- 2600/1.30  n=14  min=-2.80°  AVCS@knock=22.5°  CL/OL=10

201/276 knock samples (73%) in CL/OL=10 (OL with O2). Of total samples, 164
fall in **the ghost zone (2200-3300 RPM × 1.0-1.4 g/rev)** — same zone flagged
in `project_open_issues.md`. Per-min rate vs prior revs:

| rev   | mins  | events/min | samps/min | min FBKC |
|-------|-------|-----------:|----------:|---------:|
| 20.7  | 197   | 0.13       | 3.56      | -9.45    |
| 20.8  | 95    | 0.12       | 2.76      | -4.20    |
| 20.9  | 72    | 0.04       | 1.31      | -2.80    |
| 20.10 | 218   | 0.07       | 1.70      | -7.00    |
| 20.11 | 30    | **0.30**   | **6.76**  | -4.20    |

20.11 ghost-zone knock RATE is the highest of any rev, but DEPTH is shallower
than 20.10 (-4.2° vs -7.0°). 2600/1.17 zone breakdown: 377 samples, 69 with
FBKC<0, AVCS at knock = 20.1° vs all-zone-mean 17.3° — knock fires when AVCS
commands ABOVE-mean advance. Timing 15.6° at knock vs 16.7° all-zone =
FBKC pulled it back, not over-advanced at command. wbo2=13.21 / FFB=12.78
at knock = engine slightly RICHER than commanded (not the lean culprit).

**Hypothesis tested and REJECTED.** Diffed 20.10 NC vs 20.11 NC AVCS table
directly from the .bin files (Cruise 0xda96c, NC 0xdac34, scaling=raw×0.0054932°).
Result: **NC AVCS at the ghost zone (2200-3300 × 1.0-1.4) is byte-identical
between 20.10 and 20.11.** Both have 20.0° / 20.0° / 21.5° / 23.5° at load
1.00 / 1.10 / 1.20 / 1.30. Furthermore, **20.10 NC was already byte-identical
to 20.10 Cruise across the entire 288-cell table**, and so were 20.9 and 20.8.
The "NC=Cruise change in 20.11" never happened — NC has equaled Cruise for at
least 4 ROM revs. The actual 20.11 AVCS NC change vs 20.10 NC is just the
4 cells at 1600-1900 RPM × 0.20-0.30 (+1.3 to +1.5°), inherited because Cruise
got those edits and NC mirrors Cruise.

**ROM diff (full) 20.10 → 20.11 — what actually changed:**
- AVCS Cruise (0xda96c): 7 cells at 1600-2500 RPM × 0.20-0.30, ±0.49 to +1.50°
- AVCS Non-Cruise (0xdac34): same 7 cells (because NC mirrors Cruise)
- **Base Timing Primary Cruise (0xd4714): 23 cells RETARDED, mostly at L=1.20
  column from 1900-4400 RPM, range -1.05° to -2.11°**
- **Base Timing Primary Non-Cruise (0xd48d4): identical 23-cell retard**
- **Base Timing Reference Cruise (0xd4a94): identical 23-cell retard**
- **Base Timing Reference Non-Cruise (0xd4c54): identical 23-cell retard**
- **MAF Sensor Scaling (0xd8c9c) g/s output: 7 floats changed.** Low end
  (V=0.07-0.31) trimmed -0.06 to -0.19 g/s. High end (V=4.66+) bumped UP
  +2.7 to +6.3 g/s.
- (Pedal maps Sport / Sport Sharp / Intelligent: byte-identical 20.10→20.11.
  v9 has been flashed since 20.9 — its first log was 4-25.)

**Ghost-zone re-analysis with corrected change set:** Base Timing was PULLED
1.05-1.76° at 2200-3300 × 1.20 in all 4 timing tables. Pulling timing should
REDUCE knock m
---

## 2026-06-03 — log: logs/6-3 20.17/log0001.csv — rom: 20.17 (first driven log)

**Bin verification:** 20.17 ≠ 20.16, 363 bytes / 70 runs, concentrated in the
boost/WGDC region (0xC0D05–0xC1485, incl. verified WGDC 0xC1150/0xC1340), plus
6-byte-row tables 0xCFDB5–0xD0533 (per-gear timing comp pattern) and isolated
bytes 0xCD119, 0xD2D38, 0xD5457, 0xFFB88. Consistent with documented 20.17
intent (boost taper kill + Max/Initial WGDC + Turbo Dynamics P + OL KCA +
per-gear timing). Log carries no embedded ROM byte — flash identity rests on
folder label, not binary proof.

**Sanity gate (post-reflash AVCS lockout):** PASS. avcs p95 (RPM>2000) = 21.0°,
median 19°, max 30°. Not locked out; log is scoreable.

**Time-units note:** `time` col is non-monotonic — 8 recording segments, 7
discontinuities (−87.7 s to +29,555 s jumps). Raw time_end = 41,897 s is
garbage; real recorded drive = 98,427 samples / 25 Hz = **65.6 min**. Locate
all events by `sample` index. (Memory feedback_log_output_units updated.)

**Coverage gap:** NO WOT. Throttle max 51%, APP max 51%, RPM max 5246, peak mrp
14.35 psi. Cruise/partial-throttle drive only. The headline 20.17 intent
(top-end boost taper kill, ~15 psi flat 3600-6400) is UNTESTED by this log.
Need a clean WOT pull to evaluate it — and to see whether IDC saturates given
72.6% at part throttle.

**Baseline sweep:**
- IDC: peak 72.6% @ Throttle 51% (0 samples >85, 0 >100). No saturation here,
  but 72.6% at half throttle corroborates the 20.16 injector-limit finding —
  a WOT pull on 20.17 will likely peg.
- MAF(V): peak 3.90 V (well under 4.8).
- AFC: median 0.0, range −25 to +16.4; 9 samples clamped at −25 (minor).
- AFL: median 0.0, min −6.25. **AFL=0 is the post-reflash learn-reset, NOT a
  reversal of the 5-28 rich drift (−2.34). Drift trend cannot be evaluated
  from a first-post-reflash log.**
- IAM: 1.0 throughout (single IAM=0 is the startup-glitch sample 1864, ECT=0).
- FLKC: never decremented (min 0). **Zero learned knock.** Contrast 20.16's
  ghost-zone FLKC −11.80.
- AVCS: p95 21°, tracking (no lockout, no obvious oscillation flagged).

**KNOCK pass (first-instance attribution, 6 onsets; 301 FBKC<0 samples are
mostly recovery carrying the −1.4 retard):** All onsets FBKC −1.4 (one mild
step, two deepened to −2.8), ALL at low load (1.02–1.13 g/rev) in/near vacuum
(mrp −0.6 to −1.9). This is **part-throttle / tip-in knock, not high-load.**

| sample | RPM | load | mrp | Thr | APP | MPH | wbo2 | FFB | class | note |
|--------|-----|------|-----|-----|-----|-----|------|-----|-------|------|
| 24658 | 2293 | 1.13 | −1.6 | 30 | 27 | 37 | 12.36 | 12.61 | load (tip-in) | rich, fine |
| 34861 | 1651 | 1.09 | −1.3 | 26 | 15 | 8 | 15.10 | 13.67 | maybe-shift | LEAN tip-in, low speed |
| 36406 | 1644 | 1.02 | −1.9 | 23 | 17 | 9 | 14.42 | 13.93 | maybe-shift / AC-like | LEAN, steady light thr |
| 42817 | 2625 | 1.13 | −0.9 | 36 | 32 | 66 | 11.94 | 12.87 | load (tip-in) | hwy tip-in, rich |
| 47423 | 1567 | 1.12 | −0.6 | 31 | 28 | 15 | 14.72 | 13.59 | SHIFT (gear 0.64) | post-shift load step |
| 89281 | 3142 | 1.02 | −0.6 | 29 | 24 | 38 | 14.72 | 12.79 | SHIFT (gear 0.61) | post-shift load step |

**Shift knock:** 2 of 6 (samples 47423, 89281) are gear-ratio-confirmed shift
events — clutch-engage load step, not a tune target. Discard from timing-table
attribution.

**A/C knock:** CANNOT confirm. The logger has no A/C-clutch status channel.
IAT ran 93°F median / 136°F peak (heat-soak at low speed) so A/C was plausibly
on. Sample 36406 fits an A/C-load profile (steady light throttle, 9 MPH, 1644
RPM, load present) but is indistinguishable from light creeping throttle without
a clutch channel. **Action: add A/C status to logcfg if we want to settle this.**

**Real (tune-relevant) knock:** 4 of 6 are part-throttle tip-in. Two are LEAN
(samples 34861, 36406: wbo2 15.1/14.4 vs cmd 13.7/13.9) at low RPM/low speed —
lean tip-in → knock. Tip-in lean is broadly present (232 rising-pedal samples
with wbo2 leaner than command, some inflated by overrun). This points back at
tip-in enrichment / AFL, not the timing table. None of it learned (FLKC=0), so
not urgent, but it's the live thread.

**Staged for verification next log:** clean WOT pull on 20.17 to (1) test the
boost-taper-kill intent and (2) check IDC saturation at top end.


## 2026-06-05 — log: logs/6-5 20.17a/log0001.csv — rom: 20.17a (BE-comp tip-in test)

First driven log on 20.17a. **As-driven bin = BE-comp lift (`0xCD14C`) PLUS an
accidental decel-tier change (`0xCC4EC`: 2250/3000/4500 → 1000/2000/3500 RPM).**
The verify-on-ingest step caught it (per `feedback_verify_rom_changes_against_user_claims`):
the bin was NOT the BE-comp-only single-variable test the build notes claimed.
Dean confirmed the decel edit was a leftover from a walked-back "go back to stock
decel" idea and **reverted it immediately after the drive** (his tool recomputed
the checksum). On-disk 20.17a is now BE-comp-only (11-byte diff vs 20.17). So
THIS log carries a decel confound the weekend log won't.

**Sanity gate: PASS.** AVCS p95 (RPM>2000) = 20°, max 28°. Not locked out;
scoreable. 48,440 samples / 25 Hz = **32.3 min, ONE continuous segment** (no time
discontinuities — contrast 6-3's 8 segments). IAM 1.000 flat, FLKC 0 all drive.

**Coverage gap (3rd log running): NO real boost.** Peak mrp 13.77 psi (spring is
15). Throttle hit 100% for a single sample (3 psi @ 4039 RPM); max APP 75%.
Top-end / WOT intent STILL untested. Peak IDC 70.4% (part-throttle, no saturation).
ECT 66→189 °F (cold start → operating temp; ~12 min warmup).

### Gate scoring (cusp 1600-3000 × load 1.00-1.25)

| gate | target | result | verdict |
|---|---|---|---|
| G1 cusp stab-lean | < 1.5 AFR | 2.24 → **2.08** (real non-DFCO 1.76) | **FAIL** |
| G2 fewer fires / nothing deeper than −2.8° | — | shift-filtered ≤ −1.4°; deep events are overrun noise | **no fuel-attributable change** |
| G3a steady-cruise AFC | ±1.5% | −1.80% mean / −1.56% median | WATCH |
| G3b peak IDC | < 85% | 70.4% | **PASS** |

**G1 — FAIL but informative.** DFCO-recovery stabs (15/54) = 3.22 AFR (wbo2
climbing out of fuel-cut, not fixable by tip-in); real non-DFCO stabs (39/54) =
**1.76 AFR**. **Tip-in IS firing** — median IPW jump at cusp stabs **+2.05 ms**
(post 7.17 ms), BE-at-stab median 3.29 psi. ~40% more fuel delivered and the real
lean only moved 2.24 → 1.76. The residual cusp lean is wall-wetting / wbo2
sensor-lag, **not a deliverable-fuel deficit**.

**G2 — deep numbers are noise.** Whole-log FBKC min −8.40°, cusp min −4.20°, BUT
all 4 deep (≤−3°) episodes are overrun/shift artifacts at mrp ≤ 1.3 psi (the
−8.40 is at **−1.2 psi vacuum**; 2 shift-classified, 1 high-gear coast, 1 light
stab in 5th at 0.7 psi). Shift/decel-filtered, no real cusp knock deeper than
~−1.4° (≤ 20.17's −2.8°). IAM/FLKC never moved. New vs 20.17: 2 steady-context
cusp fires (−1.4°, at rich/neutral mixture) where 6-3 had 0 — but cusp residency
was only **0.59 min vs 1.63 on 6-3**, so low test power. (The aggravated overrun
FBKC false-positives are plausibly the now-reverted decel-tier lowering pushing
low-RPM decel into harsher cut tiers — confirm/deny on the weekend clean-bin log.)

**G3 — mostly clean.** Peak IDC 70.4% < 85 (PASS). Steady-cruise AFC −1.80% mean
(just outside ±1.5% — WATCH; reads like the ongoing MAF/AFL rich drift, not the
tip-in lift). AFL −0.75%, but short post-reflash log → drift trend not evaluable
(same caveat as 6-3). **Cold over-richness did NOT appear:** 150 warmup tip-ins
(ECT<160 °F) ran +0.25 AFR (at command, slightly lean), warmup peak IDC 70%. The
feared "ECT comp untamed by the BE cut → cold rich" did not materialize.

### Decisive read

Pre-drive rule was: G1 improves but G2 doesn't → knock was never fuel. **That is
what happened — and stronger:** G1 barely improved *despite confirmed +2 ms fuel
delivery*, and the real non-DFCO lean held at 1.76 AFR. Both the cusp lean and the
cusp knock are insensitive to ~3× tip-in BE-comp authority. **The cusp lean/knock
is not a tip-in fuel deficit** (confirms `[[cusp-transient-knock-is-not-a-tip-in-fuel-deficit-likely-hardw
## 2026-08-16 — rom: 20.19d — BUILT, NOT FLASHED, NOT DRIVEN (stub)

No log exists for this rev. Stub entry only, so the rev is not invisible.

**Changeset vs 19c: exactly 15 bytes.** Re-verified from the bins this session
(19c md5 `92cae8275cd4f9b473a3a9e36efe6449`, 19d md5 `ace1a5f86670ae120eda8925c162cf41`):

- `0x0D2F29–2B`, `0x0D2F2D–2F`, `0x0D2F30–33`, `0x0D2F35` — 11 bytes, the
  **Fine Correction Columns (Load)** axis, `0.75 / 1.10 / 1.50 / 2.00`
  → `1.30 / 1.65 / 2.40 / 3.50`
- `0x0FFB88–8B` — checksum

Nothing else moved. Boost, WGDC, turbo dynamics, all four base timing tables,
KCA, MAF, load comp, AVCS, every FBKC/FLKC scalar and both knock windows are
byte-identical to 19c.

**⚠ THE STATED JUSTIFICATION FOR THIS REV DID NOT SURVIVE CODE REVIEW.**

19d was built on the premise that the FLKC grid interpolates, so that a
mid-load knock event near load 1.5 would bleed into the load-2.0+ columns and
"tax the boost cells". The FLKC store and read paths were traced on 2026-08-16
(`disassembly/analysis/flkc_grid_interpolation_trace.txt`, `docs/corrections.md`
item 41) and that premise is **false**:

- The grid is **bucketed**, not interpolated. Axis values are band
  **boundaries**, so 6 RPM + 4 load boundaries give **7 × 5 = 35 cells**.
- A knock event writes **exactly one cell** (`0x0464D8`, `index*8`), and a
  lookup reads **exactly one cell** (`0x0462AE`, `index*8`). There is no
  weighting and no interpolation anywhere.
- Therefore a load-1.5 event under 19c writes only band `[1.50, 2.00)`. Loads
  at or above 2.00 select a **different cell** it never touched. It cannot tax
  the boost cells.

**What 19d actually buys** (the honest, smaller case):

| | 19c live load bands (gate 1.25–3.45) | 19d |
|---|---|---|
| dead below gate | b0 (<0.75), b1 (0.75–1.10) | — |
| live | b2 1.25–1.50 (0.25), b3 1.50–2.00 (0.50), b4 2.00–3.45 (**1.45**) | b0 sliver 1.25–1.30, b1 1.30–1.65 (0.35), b2 1.65–2.40 (0.75), b3 2.40–3.45 (**1.05**) |
| dead above gate | — | b4 (≥3.50) |
| usable bands | **3** | **4** |

Worst-case band narrows 1.45 → 1.05 load units, and 19d stops wasting two of
five bands below the enable gate — but it introduces a new wasted band above it.
The readback footprint of a load-1.5 event narrows 0.50 → 0.35, a real but
modest improvement.

**Also flagged:** the "33 step-downs of 0.25 in consecutive 40 ms samples =
traversal of a pre-learned map" reading is not safe under a piecewise-constant
map — traversal produces irregular jumps, and 0.25 is exactly the Fine
Correction Advance Value (`0xD2F48`). Discriminator, computable from the
existing 8-14 log with no new data: recompute `rpm_band*5 + load_band` (with the
50 rpm / 0.02 load downward hysteresis) and check whether the cell index
actually changed across those samples. If it held constant, it was relearning,
not traversal.

**Decision pending.** Whether 19d is still worth a flash is a tuning call, not a
code call. Nothing here says it is harmful.

## 2026-08-19 — GAP NOTICE: 20.18 through 20.19c were never written up here

This file has per-drive entries through **6-5 (20.17a)** and then a 20.19d stub.
The **fourteen logs from 7-12 to 8-14** — 20.18, 20.18a x5, 20.19, 20.19b and six
on 20.19c — were ingested and analysed, but the analysis landed only in the
`note` column of `logs/rom_rev_map.csv`, never here.

Rather than back-fill fourteen entries from a summary, the record was assembled
into `docs/tune-state.md` ("20.18 -> 20.19d - reconstructed 2026-08-19"), with the
byte-level changeset for every rev boundary re-derived from the bins via
`scripts/analysis/rom_diff.py`, and `docs/open-issues.md` re-scored against the
20.19c evidence.

**For anything in 7-12 .. 8-14, read those two files, not this one.**

