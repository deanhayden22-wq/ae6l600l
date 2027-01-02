# AVCS — findings and tools

## No longer true (checked 2026-12-30 against items up to 441, corrections item 442)

| This page says | What the ROM does | Item |
|---|---|---|
| The table target is what the cam gets | Target is 0 with the pedal released, and the cams stay parked until coolant 60 C, 10 s of running, a learned base angle, and target over 3 degrees or 3000 rpm. | 127 |
| (missing) | The logged `avcs` is the measured angle of one cam, not the target. | 204 |
| (missing) | After an upshift or tip-in the cam starts from 0 and needs about 0.7 s to reach the map. | 912 |
| (missing) | A stored cam sensor or cam valve code parks both cams. | 300 |

Captured 2026-05-04. AVCS = Active Valve Control System (Subaru's
intake cam phaser). On AE5L600L there's a Cruise / Non-Cruise pair for
the Intake Cam Advance Angle table. Both are addressed by RPM × Load.

## What the cam step did on the road (2027-01-01, corrections item 611)

At load 1.0 to 1.3, 3° more cam takes about 0.5 % more air at the same manifold pressure and 9.5° about 1.3 %. No gain in pull shows;
under about 3 % the logs cannot tell. Less cam costs about 0.3 points of pedal, not 2 to 4. Check: `scripts/analysis/cam_power_compare.py`.

**The step 20.19g makes** (10° at 2200 rpm, 14° at 2500, load 1.1; items 612, 617): the cam follows within about 2°, no code, no change in timing, load or fuel. It needs no smoothing.

## Verified addresses

| Table | Address | Notes |
|---|---|---|
| Intake Cam Advance Cruise | 0xda96c | uint16 BE × 0.0054931640625, deg |
| Intake Cam Advance Non-Cruise | 0xdac34 | per project XML line 691 |

The 4-27 chat referenced 0xdac7c for Non-Cruise; that's stale. The
canonical from the project XML is **0xdac34**. Re-verify before acting.

For full table addressing including axes and storage layout, see
[cruise-tables.md](cruise-tables.md).

## Stock comparator caveat

Comparing tuned AVCS values against stock is only valid where both
engines are in the same pressure regime. Stock is a VF52 (lights
~2000–2200 RPM); the 20G doesn't make positive boost in cruise until
~1.3 g/rev × 2500+ RPM.

This is important enough to have its own methodology page —
[methodology/stock-comparator.md](methodology/stock-comparator.md).
The short version: don't recommend AVCS pulls in 1.0–1.2 load just
because the tune is X° above stock. Stock is in boost there; the 20G
isn't.

## AVCS↔MAF coupling in cruise (empirical, 20.9 → 20.10)

Measured via `cross_rev_diff.py --before 20.9 --after 20.10` on 254k
samples spanning 4-25 (20.9, 131k samples) and 4-27 + 5-2 (20.10, 124k
samples).

**Fact:** Across 16 changed cells with sufficient sample coverage on
each side, matched at same pedal/RPM/IAT (Strategy B):

- Median |ΔMAF| = 0.30 g/s (~1.7%)
- Largest = −1.67 g/s at (3000, 0.30) (−7.8%, only +1.54° actual AVCS
  shift, likely transient-contaminated)
- The deliberate +18° table jump at (2500, 0.20) produced only
  −0.27 g/s of MAF shift (−2.5%) at fixed pedal
- Sign of ΔMAF was inconsistent across cells with similar AVCS Δ — no
  coherent predictive coefficient

**Why this matters:** The framing "if I reduce AVCS by X, g/s reduces
by X" isn't supportable at this signal level. The corollary is
operationally useful: **AVCS edits in the cruise zone don't significantly
contaminate MAF scaling**, so AVCS can be iterated without chasing MAF
behind it.

**How to apply:**

- Don't propose MAF re-scaling as a follow-up to small AVCS
  cliff-smoothing edits in cruise. The signal is below the practical
  noise floor for fuel trim tuning.
- Cross-rev diff still has value as a **diagnostic** ("did the edit
  move actual AVCS at the operating points the engine spent time at"),
  not predictive ("if I move AVCS by X, MAF moves by Y").
- The +18° cell at (2500, 0.20) was a deliberate cliff fix for a felt
  35–40 mph stutter; "actual delta only +5°" reflects oscillation
  removal, not unrealized intent. **Mean-AVCS is the wrong diagnostic
  for cliff fixes — swing-in-window is right** (queued as a tool
  enhancement, see below).
- This finding is for the cruise zone only (CL=8, 0.2–1.0 g/rev, mid
  RPM). At full boost / OL the coupling may be stronger; not yet
  measured.

## Analysis tools

Both live in `scripts/analysis/` and write reports into
`scripts/analysis/trends/`.

### `avcs_cruise_review.py` — single-rev review

Inputs: `--rom`, optional `--prior`, `--logs`, `--label`.

Outputs: AVCS Cruise table dump, NC=Cruise byte-identity check, diff vs
prior ROM, bilinear-interp comparison vs stock cruise + stock non-
cruise (both columns shown side-by-side; pick the right comparator per
turbo regime), cruise + all-state residency heatmaps, RPM cliffs and
load cliffs above thresholds, residency-weighted candidate-edit cells,
and an optional knock overlay from `trends/knock_by_cell.csv` if
`rom_rev` row exists there.

Example:

```
python scripts/analysis/avcs_cruise_review.py \
    --rom "rom/AE5L600L 20g rev 20.11.bin" \
    --prior "rom/AE5L600L 20g rev 20.10 tiny wrex.bin" \
    --logs "logs/**/*.csv" \
    --label 20.11
```

Output: `scripts/analysis/trends/avcs_review_<label>.txt`

### `cross_rev_diff.py` — diagnostic before/after across two revs

Inputs: `--before <label>`, `--after <label>` (labels match
`rom_rev_map.csv` and the `ROM_FILES` dict at top of the script).
Auto-pulls logs mapped to each rev.

Outputs: list of changed cells with table-Δ; for each cell with
sufficient samples on each side, two matching strategies:

- **A.** Match on (RPM, load) cell — same fill, see how throttle / MAF
  / MRP shifted.
- **B.** Match on (RPM±100, Throttle±1%, IAT±5°C) — same pedal, see how
  MAF and load shifted.

Example:

```
python scripts/analysis/cross_rev_diff.py --before 20.9 --after 20.10
```

Output: `scripts/analysis/trends/cross_rev_<before>_<after>.txt`

### Pending tool enhancements

Sessions queued, not yet built:

1. `avcs_cruise_review.py` — boost-regime overlay column on the stock
   comparison table, auto-flagging cells where stock is in boost but
   the 20G isn't. So the regime-mismatch caveat fires automatically
   without re-deriving it.
2. `cross_rev_diff.py` — apply the steady-state filter from
   [methodology/cruise-residency.md](methodology/cruise-residency.md)
   (1s std on RPM/load/throttle) before computing AVCS statistics; add
   max-swing-in-2s-window per cell. Without stability gating,
   transient samples inflate variance and mask cliff-fix wins.
3. `cross_rev_diff.py` — bilinear-remap support for stock → 20.8 (axes
   differ between Subaru and tuned ROMs); current code aborts on axis
   mismatch.

## Related

- [methodology/stock-comparator.md](methodology/stock-comparator.md) —
  why stock-vs-tune AVCS comparison breaks at the boost-transition load
  band.
- [methodology/cruise-residency.md](methodology/cruise-residency.md) —
  the cruise filter and cliff thresholds these tools use.
- [open-issues.md](open-issues.md) — AVCS-pinned-at-0° in non-cruise
  high-load and AVCS ramp-lag issues.

## The cam monitor that sets P0011 / P0021 (added 2026-12-19, single reader)

`disassembly/analysis/avcs_follow_monitor_trace.txt`, corrections item 204. Not audited.

**Is the cam still quick? (item 1780)** `python3 scripts/trace/cam_rise_in_logs.py`: the fastest quarter of the rises was 37 to 53 degrees per second in every folder of 2026. Under 25 in a warm drive means a slow cam; no code would say so.


- **No cam-map cell is checked against a limit.** The monitor (`0x090930`, every 64 ticks) judges the error =
  target − measured position, not the target.
- It sums that error, positive and negative separately, over 313 passes (20 s) of **steady, non-zero** target, and
  fails when either sum passes ±5300 — an average of **16.9°** of standing error. (With byte `0xFFFF36F4` = 0xA5:
  469 passes, ±3000, 6.4°.)
- It only looks when: coolant > 60, engine speed ≥ 1300, cam feedback active, both cams have accumulated 8000
  degree-passes of target since the start (320 passes at 25°), and both targets have moved less than 1.07° per pass
  for 47 passes. A moving target is not judged; a target of 0 is never judged.
- So the ramp-lag and pinned-at-0 questions in `open-issues.md` do not by themselves risk the code: lag during a
  ramp is not counted, and a 0° target never accumulates. A cell the cam cannot reach or hold, held steady for 20 s,
  is what would.
- **What it misses in the tune (item 1603):** a cam stuck at rest is found within minutes, but one that hangs 3 degrees or more off rest is not. The cruise targets (17 to 20) clear the 16.9 by little.
  An edit that takes 2 to 3 degrees of cam out at load 0.3 to 0.8 and 1900 to 3400 rpm leaves little but boost to find it. Compare the logged cam angle with the map in steady driving instead.
- **A slow cam sets no code (item 1730):** not even at 0.5 degrees per second. The 1.5 s drop-out comes first, from about 2 degrees per second down. This car's cam rises at 48 to 84 degrees per second
  at least once in every log; under about 20 in a whole drive means it is slow.
- It is held off while a cam-sensor code (P0340, P0345, P0341, P0346) or a solenoid-circuit code (P2088, P2089,
  P2092, P2093) is stored: that is all the "enable list" `0x0582D2(75)` is (item 207,
  `monitor_inhibit_list_trace.txt`). Its other condition, byte `0xFFFFAE09`, is no more than: key on, not in scan-tool test mode, more than 2 s after
  a code clear, battery at 10.9 V or more (item 208, `monitor_gate_bytes_trace.txt`). To see the
  margin, log floats `0xFFFF91A4` / `0xFFFF91A8` (error) beside the targets `0xFFFF9244` / `0xFFFF9248`.
- The four solenoid circuit codes (P2088 / P2089 / P2092 / P2093, `0x072674`, item 205) are electrical only: full
  duty with no current, or no duty with current, for 2 s. They read no target, position or map.

## The cam monitor that sets P0016 / P0018 (added 2026-12-19, single reader)

`disassembly/analysis/cam_correlation_monitor_trace.txt`, corrections item 206. Not audited.

- **No cam-map cell is involved here either.** The monitor (`0x06E7D8`, every 8 ticks) runs only with the car
  standing at a warm idle with the accelerator released — the control's own base-angle-learning state, in which the
  target is forced to 0 whatever the maps hold (`avcs_target_trace.txt`, ANSWER 2a / 2b / 2d).
- There it **learns a reference** for each cam's resting value: 5 s of steady idle with less than 2° of spread (and
  less than 100 rpm), stored in kept RAM (`0xFFFF24E8` / `0xFFFF24EC`, not cleared at reset). It goes on re-learning
  while the cam rests within 8.5° of the reference, so slow drift is followed, not failed.
- It fails P0016 (cam 0) / P0018 (cam 1) when the resting value sits more than **8.5°** from the learned reference
  for 20 s of qualifying idle, or the measured edge angle `0xFFFF9154` / `0xFFFF9158` is outside **17..55°** for
  20 s. It passes when within 8.5° and inside the range.
- From nothing learned: 3 s of unchanged idle state, 3 s of readiness, 5 s of window — the reference is stored
  after 11 s of qualifying idle and the first pass is reported on the next 8-tick pass.
- This reference is **not** the control's learned base angle (`0xFFFF36D8` / `0xFFFF36E0`); the monitor keeps its own.
- SSM setting 0x2A3 = 90 marks the reference as not learned and blocks learning while held; the 17..55° half still
  judges (`ssm-writable-settings.md`).
- No stored code holds it off: its list in `0x0582D2` (monitor 76) is empty, as is the circuit monitors' (74)
  (item 207). Byte `0xFFFFAE09`, which all three cam monitors need, is the general gate described above (item 208).
- Beside the monitors the ECU keeps an in-use ratio for the P0011 / P0021 monitor (verdicts reached over qualifying
  runs, kept words `0xFFFF30DC` / `0xFFFF30E0` and `0xFFFF310C` / `0xFFFF3110`). Bookkeeping only (item 207).

## Does the cam reach the map? (item 476)

Yes, in the logs of 20.19c and 20.19e: steady, the median error is within 1 degree and 95 % of the samples are within 2 degrees. While the target moves the cam is about 0.24 s
behind. Pulling away it is sometimes 1 to 3 s late. The program does not correct timing or fuel for a late cam. Check a new cam map with
`python3 scripts/trace/cam_following_in_logs.py`.
