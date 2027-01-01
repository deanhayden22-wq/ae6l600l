# Pedal-to-throttle architecture

## No longer true (checked 2026-12-30 against items up to 441, corrections item 442)

| This page says | What the ROM does | Item |
|---|---|---|
| "Requested Torque Limit A/B are 500 everywhere" | Limit A is **350 in gears 4 to 6** in 20.19c and 20.19e (stock 500). That keeps the last boost and wastegate column (360) out of use there. B is never used. | 436 |
| Three-table chain gives the plate | Add the idle-air plate, about 7 to 13 logged points. | 130 |
| Rows 6400, 6450 and 6500 are all the soft cut | 20.19e raised the 6400 row to 350 at full pedal (20.19c: 70). Only 6450 and 6500 still cut. | 442 |
| "Boost 80 to 100 % pedal: +28 to +37 psi" | Those are absolute pressures. Take off 14.7 for boost. | 442 |

Captured 2026-05-04. Verify table addresses against
`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml` before acting on
them. Bins are overwritten in place; table contents drift.

## The three-table chain

The drive-by-wire pedal-to-throttle path on AE5L600L goes through three
tables:

```
APP, RPM ─► Requested Torque (APP)            (3D, 15×17 uint16 × 0.0078125)
            0xF99E0  Sport
            0xF9C60  Sport Sharp
            0xF9EE0  Intelligent
            (byte-identical on this ROM — USDM MT has no SI-DRIVE switch)
            outputs RQTQ (logged as Requested Torque, raw 0–360)
                          │
                          ▼
RPM       ─► Requested Torque Base (RPM)      (2D, 16-entry uint16 × 0.0078125)
            0xF8B54
            ratio = RQTQ / Base
                          │
                          ▼
ratio,RPM ─► Target Throttle Plate Position   (3D, 16×16 uint16 × 0.002270655)
            0xF9004  Cruise
            0xF9284  Non-Cruise
            0xF9504  Maximum
            outputs target TPS%, then DBW PID closes on it
```

## Why this matters

Touching the pedal map ripples through every downstream lookup: ratio
(col 1) → TPS (col 2) → and into Target Boost, which uses RQTQ as its
own X-axis directly. You can't reason about pedal-map effects in
isolation.

Reverse-engineering an RQTQ value from a TPS table **fails** when TPS
saturates at 102.4 — every RQTQ ≥ Base produces TPS = 102.4. If you're
inspecting a TPS table from the user's mapping app and a cell shows
102.4, the underlying RQTQ is unrecoverable; ask for the RQTQ table.

## State of the structural tables on this ROM

- **Cruise / Non-Cruise Target Throttle** are byte-identical from rev
  20.6 onward. The prior tuner flattened the 162 cells that differ in
  stock. The cruise/non-cruise blend is effectively a no-op here.
- **Maximum Target Throttle** (0xF9504) is fully open at 102.4 across
  the board — also a no-op limiter.
- **Sport / Sport Sharp / Intelligent pedal maps** are byte-identical
  on this ROM (no SI-DRIVE switch on USDM MT). Update all three together
  to preserve identity.

## The ratio = 1.0 cliff (the WOT trigger)

The Target Throttle table has a **step at ratio = 1.0**:

- ratio 0.99 → 52.8% TPS at 3200 RPM
- ratio 1.00 → 102.4% TPS

That step **is** the WOT mode trigger. You cannot get TPS > ~52% without
crossing it. Anywhere a pedal map cell lands ratio ≥ 1.0 produces a
hard throttle-open cliff at that pedal position.

This is structural — design the pedal map around where the ratio = 1.0
cliff lands in pedal travel. Don't try to engineer around the cliff
without moving it.

## Downstream consumers of RQTQ

Pedal-map changes shift these lookups too:

- **Target Boost** (0xC1340) — uses RQTQ as X-axis.
- **Initial WG Duty** (0xC1150) — uses RQTQ.
- **Max WG Duty** (0xC0F58) — uses RQTQ.

Any RQTQ shift moves the operating point through the boost-control
strategy. If the goal is purely pedal feel, keep RQTQ shifts modest in
the operating band.

## Current pedal map design state

As of 2026-04-27, the Sport pedal map is being iterated to fix cruise
oscillation and customize throttle character for the 20G turbo. Working
files are in `Throttle tuning/`.

X-axis was modified from stock `…78.6, 86.7, 100` to `…75, 80, 100` to
bring the WOT trigger closer in pedal travel.

Cruise smoothing applied to fix hunting at APP 12–22% / RPM 2700–3300
(heatmap showed 392 over-response events at the worst cell — see
[methodology/pedal-correction.md](methodology/pedal-correction.md)):

- Col 2 (10% APP) × 1.30 across all driving rows — raise (was
  under-pushing here)
- Col 3 (16.5% APP) × 0.85 — lower (was over-pushing here)
- Col 4 (25% APP) × 0.92 — mild lower
- Cols 5+ (31% APP onward) preserved from 20.8

Slope through 10→16.5% APP cliff: cut from ~18.8 RQTQ/% (20.8) to
~13 RQTQ/% (current) at the worst hunting RPMs.

### WOT trigger placement (per-RPM, intentional)

| RPM range | WOT trigger |
|---|---|
| 800–1600 | 100% APP only (col 14) — 20G can't spool, no benefit from early WOT, avoid low-RPM lurch |
| 2000+ | 80% APP (col 13) — helps the 20G light off |
| 6400+ | never WOT — soft cut zone |

At 5600 and 6000 RPM the user explicitly lowered col 12 (75% APP) below
Base (313 and 302 respectively) to keep the cliff cleanly at
75→80% APP at high RPM.

### Boost modulation 80→100% APP (verified working)

| RPM | 80% APP | 100% APP | Sweep |
|---|---|---|---|
| 2400 | +24 psi | +28 psi | +4 psi |
| 2800 | +26 psi | +33 psi | +6 psi (biggest) |
| 3200 | +30 psi | +35 psi | +5 psi |
| 3600+ | ~34–37 psi | ~34–37 psi | flat (TB map ceiling) |

### Marginal cell to watch

(2000 RPM, col 13) = 250.3 RQTQ vs Base = 250 → ratio 1.001. Just past
the WOT trigger. See the corresponding entry in
[open-issues.md](open-issues.md).

### Soft rev limiter

User-implemented soft cut on top of the 6700 RPM hard fuel-cut (from
0xCC500/CC504, stock value):

- Rows 6450 and 6500 in the pedal map cap RQTQ to 70 (well below
  Base[6450/6500] = 279) — forces ratio ≪ 1.0 → TPS clamped low →
  engine can't make power → RPM rolls back.
- 6400 RPM row also has soft taper (RQTQ at 100% APP = 70).
- Per Dean: "the current cut works well, no need to smooth into those
  values" — leave 6400/6450/6500 alone.

## Reviewing proposed map changes

When proposing a new pedal map (RQTQ table), **also compute and show
the resulting TPS table**. The TPS table is what the user reviews — TPS
is what the engine sees and what causes the felt behavior. RQTQ is an
intermediate; sanity-checking only at the RQTQ layer misses problems
caused by the Target Throttle table (ratio = 1.0 cliff, low-RPM
plateaus, monotonicity violations across RPM).

Specifically watch for:

- **TPS cliffs** (large jumps between adjacent cells in pedal direction)
  — caused by ratio crossing 1.0.
- **Cross-RPM bumps in a single APP column** (TPS not monotonic as RPM
  rises) — caused by uneven RPM-weighted smoothing.
- **TPS at the cruise dwell points** (12–21% APP, 2400–3800 RPM)
  matches expectation.

Apply changes uniformly across rows unless there's a specific physical
reason to bias by RPM. v8 had cross-RPM bumps from per-RPM-weighted
smoothing; v9's uniform multiplier fixed it.

## Related

- [turbo-character.md](turbo-character.md) — the 20G's spool/response
  character constrains what the pedal map can fix.
- [methodology/pedal-correction.md](methodology/pedal-correction.md) —
  how to detect hunting in logs to validate post-flash.
- [open-issues.md](open-issues.md) — current pedal-tuning issues are
  staged for verification there.

## Pedal map history and log check (added 2026-11-27)

Fingerprinted across every saved bin (`Requested Torque (Accelerator Pedal) SI-DRIVE Sport`):
changed in garn (88 cells vs stock), 20.8 (215), 20.9 (87, axis tail 78.6/86.7 -> 75/80),
20.14 (24), 20.16 (16), 20.19e (8, top-end only). Identical 20.9-20.13, 20.14-20.15, 20.16-20.19d.
`Requested Torque Base` and both Target Throttle tables were rewritten in 20.8 and are unchanged since.
Per-gear `Requested Torque Limit A` is 500 in gears 1 to 3 and 350 in gears 4 to 6 (item 436; this line said 500 everywhere).

Light pedal has been raised three times (20.8, 20.9, 20.16): at 8% pedal RQTQ is 56-92 vs stock 28-48.
16.5-25% is back near stock after the 20.9 hunting cut and the 20.14 partial restore.

Logs (steady pedal, warm, garn 3-21/3-30/4-1 vs 19c 8-22/11-20 vs 19e 11-24):
- Town driving sits at 0-16.5% pedal almost all the time; above 25% is under 3% of on-pedal time.
  Median pedal fell from ~12% (garn) to ~8% (19e).
- Load per pedal at 2400-2800 rpm (19e): 0.32 / 0.45 / 0.59 / 0.76 / 0.89 for 0-4 / 4-8 / 8-12 /
  12-16.5 / 16.5-20%: close to linear in airflow. Garn base: 0.25 / 0.35 / 0.44 / 0.70 / 1.00.
- Throttle saturation (19c+19e): manifold reaches ~atmospheric at ~28% plate at 1400-2000 rpm and
  ~28-32% at 2000-3200. More plate than that waits on the turbo.
- Only deficit vs stock: 1200-2000 rpm x 20-37% pedal, modelled target plate 20-25% vs stock 25-31%
  (i.e. stock reaches atmospheric there, 19e stops about 2 psi short). The 20.14 "push further" rule applies.
- ~~Modelled target plate reads ~8 points below logged `Throttle`, unexplained.~~ **Explained
  2026-11-27** (byte-level, not yet a verifier-checked trace file):
  1. Units. The code reads the target tables through descriptors `0x0AF22C`/`0x0AF248` with scale
     `0x3AFA0000` = 0.0019073 (max cell 86.0); the definition displays them at 0.0022707, i.e. **1.19x**
     the ECU value. Logged `Throttle` (id `0x015`) is **1.25x** f32[`0xFFFF62D4`], the measured plate
     above the learned stop, not the target (corrections item 139; diagnostic tables section: getter
     divides by 80/255, logger rpn assumes 100/255).
  2. An adder. `0x0BC468` writes target = cruise/non-cruise blend (`0xFFFF90A8`) + f32[`0xFFFF8578`]
     (= table `0x0AF37C` x factor, all zero -> 0), clamped to the max table, into `0xFFFF8550`.
     `0x04F2E8` copies it to `0xFFFF8434`; `0x0BC1E0` adds f32[`0xFFFF8798`] and pushes the sum through a
     0-50 step delay line at `0xFFFF8478`. `0xFFFF8798` is written only by `0x0BD7C0` (`0BD886`): an
     airflow demand f32[`0xFFFF87B0`] converted to plate at the current rpm (tables `0x0AF1CC`,
     `0x0AF398` inverted via `0x0BDD9C`, baro factor `0x0AF194` of `0xFFFF6898`), clamped by
     `0x0F8AEC`/`0x0F8AF0`. It is the idle-airflow plate, added on top of the pedal target always.
     All of those tables are stock in 20.19e.
  Check (11-24 20.19e log, ECU units = logged/1.25 vs table x 0.0019073): the residual is flat across
  target opening at a given rpm (6.3-6.6 at 2500-3000 for targets 0-30) and equals the pedal-off plate
  at the same rpm (2000-2500 5.33 vs 5.33; 2500-3000 6.55 vs 6.59; 3000-3500 7.07 vs 7.22; 3500-4000
  7.90 vs 7.84; 4000-5000 9.76 vs 9.41). Rule of thumb for steady driving, plate on target: logged
  Throttle ~= 1.05 x ECUFlash cell + 1.25 x idle-air plate (~7 logged points at 2000-2500, ~8 at 2800,
  ~10 at 3600, ~12-13 at 5000). A gap from this is a plate that is not on its target.
  Rev-to-rev comparisons were unaffected (same adder both sides). Not established: what writes
  `0xFFFF87B0` and which definition tables set it; whether idle-airflow tables differ from stock.
  **Settled 2026-11-29 (corrections item 130, `throttle_plate_trace.txt`):** the delay line is filled but its
  output is used only on a path the selector bytes `0x0F8A84`/`0x0F8A86` close (0 in every bin), so the sum is
  undelayed. `[87B0]` is written by `0x04FE00`; off idle its floor is **"Idle Airflow Min Target Decel Adder (RPM
  x ECT)" (`0x0D7E40`), which is NOT stock in 20.19c/e** — "all of those tables are stock" above was wrong. That
  table is the lever for the extra throttle at light pedal while driving.

## Past the target: the throttle motor loop (added 2026-12-19, single reader)

`disassembly/analysis/throttle_servo_trace.txt`, corrections item 139 (reviewed); second read
`throttle_servo_second_read_trace.txt`, item 203. Where they differ: item 215.

- The plate target becomes a count (`0xFFFF8D5E` = 32.768 × internal angle, refreshed every 8 ticks) and a
  position loop at `0x057018` runs every second tick: proportional and integral action on the error between
  that count and a lead-filtered copy of the measured count, gains scheduled on the size of the error, a
  breakaway kick when the target starts moving or reverses, battery-voltage compensation, ±100 % limit.
- **It aims the plate at the target with no standing error** beyond its own arithmetic: the measured count
  rests a few counts above the target on average, within about −5..+14 counts (at most about half a logged
  point; item 215). So the rule of
  thumb above (logged Throttle ≈ 1.05 × ECUFlash cell + 1.25 × idle-air plate) is not hiding a servo offset —
  as the flat residuals of the 11-24 log already suggested.
- **Nothing in it is tunable from a defined table**, and nothing in it differs from stock in any rev. Its
  constants are at `0x0D6179`..`0x0D620C` and five small tables at `0x0AE850`..`0x0AE880`.
- With the loop disabled (byte `0xFFFF8D54` = 0) the motor command is zero and the plate is on its springs.
- The measured count `0xFFFF624A` is the main throttle sensor (or the second, when byte `0xFFFF9739` is 1), and
  the enable conditions are in item 139's trace. To watch the loop on the car, log floats `0xFFFF8CE0` (target),
  `0xFFFF6228` (measured) and `0xFFFF8D4C` (the motor command in percent, signed).

## The idle-air sum's other terms (added 2026-12-19, single reader)

The idle-air plate (item 130) is a sum; four of its addends were not decoded then. Not audited.

- **`0xFFFF8AFC` — air for ignition retard** (`0x053ED8`, corrections item 210,
  `disassembly/analysis/idle_air_retard_term_trace.txt`). A table of the retard in degrees
  (`0xFFFF7FBC` + `0xFFFF8000`, the timing integrator plus the cold-running retard) times a coolant factor (3.8
  cold, 1.0 from 80 °C). 0 with no retard; at most 1.90 units warm (14° of retard and more); 6.8 at 20 °C with 20°
  of cold-running retard. It rises at once and falls by half the distance every 8 ticks. No definition names its
  tables.
- **`0xFFFF8B5C` — air when engine speed sags at walking pace** (`0x054852`, item 211,
  `disassembly/analysis/idle_air_speed_drop_term_trace.txt`). Runs once per 30° of crank. With the accelerator on,
  under 4 km/h (until above 5), it keeps a reference just under engine speed and adds 2 units per 100 rpm that the
  speed falls below it, up to 10. Above 5 km/h it only decays (0.01 per step); with the accelerator released,
  1.0 per step. So while driving it is 0 except for the tail of a pull-away. Its labels call it a wastegate duty;
  it is not.
- **`0xFFFF8A14` — the learned air** (`0x052BCE`, item 212,
  `disassembly/analysis/idle_air_learned_term_trace.txt`). The sum of a kept base cell `0xFFFF3428` and, with the
  load byte `0xFFFF5BE3` on, one of two kept load cells (`0xFFFF3430` / `0xFFFF3438`). A cell steps ±0.08 when the
  idle feedback has stayed beyond ±0.1 for 2 s — the standing part of the feedback moves into it. Bounds: base
  −0.6..6.0, load cells −1.0..6.0; once the kept flag `0xFFFF3470` is 1 they narrow to ±0.6 and ±1.0, so the term
  is then within ±1.6. Its positive part, halved, also raises the off-idle floor. Worth logging: the three cells
  and the flag.
- **`0xFFFF8B30` — a correction towards a kept reference** (`0x054260`, item 213,
  `disassembly/analysis/idle_air_reference_term_trace.txt`). Added after the clamp of the sum, so the ceiling does
  not hold it back. Error = a kept reference (`0xFFFF344C` with the load byte on, `0xFFFF3454` with it off) minus
  the cell `0xFFFF8B28`. It acts only after six state bytes have held still for 1 s. A slow part moves 0.1 per
  second while the error is beyond +0.3 / −0.5 and stops when the term reaches 0.7 / −1.25; a quick part of up to
  0.5 is set once. The most the rules allow is −1.25..+1.2. What `0xFFFF8B28` measures and what enables the term
  (byte `0xFFFF8B1C`) are not established — log them with the term.

**Summing up the four** (non-feedback air while driving, warm, no ignition retard): the retard term is 0, the
speed-sag term is 0 above 5 km/h, the learned term is within ±1.6 once its kept flag is set, and the reference
term is within −1.25..+1.2. None of the four is tuned or named by a definition.

