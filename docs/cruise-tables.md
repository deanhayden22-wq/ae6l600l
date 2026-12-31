# Cruise tuning tables — verified addresses and scalings

Captured 2026-05-04. For AE5L600L (2013 USDM Impreza WRX MT, 20g
tinywrex variant). Re-verify against
`definitions/AE5L600L 2013 USDM Impreza WRX MT.xml` before relying on
any value.

## Before you tune a Cruise table: does it ever run?

Added 2026-07-28 from ROM bytes — see [corrections.md](corrections.md) item 38
and `disassembly/analysis/map_switching_analysis.txt` Section 1.

**Cruise is unavailable on the highway, and in 20.19c most of the pairs are
identical anyway.** Two separate reasons, both worth knowing before spending
time on a Cruise table.

Measured against 213 min of 20.19/20.19b logs (2026-07-28), using the two
gates that are directly loggable — RPM and MAF g/s:

| | |
|---|---|
| Hard floor on **non**-cruise time | **27.5%** |
| Upper bound on cruise-eligible time | **72.5%** (torque gate not included) |
| Highway (≥50 mph) time above the 3200 RPM ceiling | **55.5%** |
| City (5–50 mph) time above the ceiling | 8.6% |

The true figure sits below the upper bound by an unknown amount, because the
third gate is a torque-domain value (`0xFFFF85E4`, a float the logging patch can read) that is **not a logged
channel** so far. Do not quote a single number for cruise residency — quote the
bound and say what is missing.

Per-RPM-band, the torque ceiling the gate applies (descriptor units):

| RPM band | % of drive time | ceiling | MAF gate pass rate |
|---|---|---|---|
| 0–1600 | 26.7% | 130 | 100% |
| 1600–2400 | 7.6% | 110 | 99% |
| 2400–2800 | 10.9% | 72 | 91% |
| 2800–3200 | 22.5% | 28 | 71% |
| 3200–3600 | 24.9% | **0 — impossible** | 33% |
| 3600+ | 7.4% | **0 — impossible** | 21% |

### 1. The entry gate closes at 3200 RPM

A torque-domain value (`0xFFFF85E4`) is tested against two RPM-indexed
hysteresis curves. Values in descriptor units (raw × 0.00625):

| RPM | 300 | 400–1600 | 2000 | 2400 | 2800 | 3200 | 3600+ |
|---|---|---|---|---|---|---|---|
| **enter** cruise below | 340 | 130 | 110 | 90 | 55 | **0** | 0 |
| **exit** cruise at/above | 350 | 180 | 160 | 140 | 105 | 70 | **0** |

The enter curve is zero from 3200 RPM up — cruise cannot be entered above 3200
at *any* torque. The exit curve is zero from 3600 up — it is force-cleared
there. Highway cruise (2800–3600 RPM) sits on and above that ceiling; city
cruise (2400–3200) is marginal, with a ceiling that falls from 90 to 0.

The third gate is a MAF hysteresis on `0xFFFF63C4` (**mass airflow, g/s** —
identified via the workspace loader at `0x060592`): set below **45 g/s**
(`0xD9B34`), cleared at **50 g/s** (`0xD9B38`). That one IS loggable.

On top of that: a **250-count dwell** (`0xD9AD8`) that any transient resets to
zero, and a **375-count re-entry lockout** (`0xD9ADA`) after every dropout. The code runs every 8 ms, so that is
**2.0 s** and **3.0 s**, and the change from one map to the other takes 1.0 s (item 151). Only the listed conditions reset the
dwell, not "any transient".

Curve data: `0xD9BE4` (enter) / `0xD9C44` (exit), uint16 ×16; axes `0xD9BA4` /
`0xD9C04`, float RPM ×16. **None of this has an ECUFlash definition** — it is
raw-byte territory. It is byte-identical to stock in 20.19c.

### 2. In 20.19c most pairs are already identical

Cells differing between the Cruise and Non-Cruise side (via `scripts/defs.py`):

20.19e has the same counts as 20.19c (item 456).

| Pair | 20.19c | stock |
|---|---|---|
| Base Timing Primary | **0/306** | 121 |
| Base Timing Reference (AVCS) | **0/306** | 121 |
| Knock Correction Advance Max | **0/306** | 68 |
| Intake Cam Advance (AVCS) | **0/288** | 96 |
| Target Throttle Plate | **0/256** | 162 |
| Engine Load Compensation | 0/154 | 0 |
| Timing Compensation Imm. A / B | 0/16 each | 0 |
| CL Fueling Target Comp (ECT) | 18/48 | 18 |
| Cranking Fuel IPW Comp (RPM) | 17/35 | 17 |
| Min Primary Base Enrichment 1 | 63/128 | 63 |

Where the count is 0 the blend cannot change anything — editing only the Cruise
copy of those is a no-op unless you also intend the Non-Cruise copy to diverge.
Re-run the comparison after any new rev; these counts go stale silently.

### Two different consumption modes

- **Base timing** uses the ramped blend `0xFFFF90A8`
  (`result = ratio × NonCruise + (1 − ratio) × Cruise`), so it crossfades.
- **Cranking Fuel IPW Comp** and **Timing Compensation Imm. A/B** hard-select
  off the raw flag `0xFFFF90BE` — they snap, no interpolation.
- Re-confirmed from bytes 2026-11-27 (corrections item 111, `timing_bound_040AF6_trace.txt`):
  `0x06114E` steps `[0xFFFF90A8]` by ±0.008 per call within 0..1 (toward 0 = Cruise while
  `[0xFFFF90BE]` == 1) and is the only writer found of `0xFFFF90BE`, which it sets from
  bytes `[972E]`, `[9705]` and `[90C4]` — no temperature input (the old Ghidra names
  `timing_dispatch_state` / `ect_warmup_mode_flag_A` are retired). The same request byte
  also enables the bound of the timing integrator `0xFFFF7FBC` (`0x040AF6`).

### Do not use these names

The 48 `Map Switching *` tables in the project XML (`0xD29AC`, `0xD2A08`–
`0xD2ABC`) are project-invented — none appear in `32BITBASE.xml` — and **none
of them gates cruise**. Known wrong: "Vehicle Speed Low/High Threshold"
(`0xD2A14`/`0xD2A18`) are RPM bounds; "IAT Threshold" (`0xD2A1C`) is compared
against ECT; "MAF/Load Threshold" (`0xD2A10`) is compared against vehicle speed.
What each number really does: `definition-names-checked.md` (item 432).

The project XML overrides base XML axis sizes for several of these.
Values below are from the project XML, with scalings inherited from
`definitions/32BITBASE.xml`. Confirmed by reading raw bytes from rev
20.9 and 20.10 ROMs and verifying that
`load_addr + 4 × N_load == rpm_addr` and
`rpm_addr + 4 × N_rpm == table_addr`.

Axes are float32 big-endian; raw value = display value (g/rev for load,
RPM for speed).

## The five RPM × Load tables used in cruise residency analysis

| Table | Table addr | Load addr / N | RPM addr / N | Cell type | Scaling | Units |
|---|---|---|---|---|---|---|
| Intake Cam Advance Cruise (AVCS) | 0xda96c | 0xda8e4 / 18 | 0xda92c / 16 | uint16 BE | raw × 0.0054931640625 | deg |
| Primary OL Fueling KCA-B Low | 0xd0244 | 0xd01b8 / 17 | 0xd01fc / 18 | uint8 | 14.7 / (1 + raw × 0.0078125) | AFR |
| Primary OL Fueling KCA-B High | 0xd0404 | 0xd0378 / 17 | 0xd03bc / 18 | uint8 | same as B Low | AFR |
| Base Timing Primary Cruise | 0xd4714 | 0xd4688 / 17 | 0xd46cc / 18 | uint8 | raw × 0.3515625 − 20 | deg BTDC |
| Knock Correction Adv Max Cruise | 0xd5904 | 0xd5878 / 17 | 0xd58bc / 18 | uint8 | raw × 0.3515625 | deg |
| CL Fueling Target Comp A (Load) | 0xd14d0 | 0xd147c / 11 | 0xd14a8 / 10 | uint16 BE | raw × 0.000224304213 − 7.35 | AFR pts |

**Storage layout for all:** row-major with outer index = Y (RPM), inner
= X (Load). Read as `T[y][x] = raw[y × N_load + x]`.

## Non-Cruise siblings

Same storage layout, different tables. Addresses from project XML:

| Table | Address |
|---|---|
| Base Timing Primary Non-Cruise | 0xd48d4 |
| Base Timing Reference Non-Cruise | 0xd4c54 |
| Knock Correction Adv Max Non-Cruise | 0xd5ac4 |
| Intake Cam Advance Non-Cruise | 0xdac34 |

Note: a stale candidate of 0xdac7c for Non-Cruise AVCS has appeared in
working notes; the canonical from the project XML is **0xdac34**.

## All five OL fueling tables

For the full set including Failsafe and KCA Alternate Mode, plus the
"identity of three" rule, see [ol-fueling.md](ol-fueling.md).

Identity findings as of 20.9 and 20.10 — these may go stale silently
on any new rev:

- B Low ≡ B High ≡ KCA Alternate Mode (byte-identical).
- Failsafe ≡ Failsafe Alt (byte-identical to each other, different
  from B Low).

Re-verify with md5 / cmp before assuming on any future rev.

## Pedal-to-throttle table addresses

Documented in [pedal-throttle.md](pedal-throttle.md). Summary:

| Table | Address |
|---|---|
| Requested Torque APP — Sport | 0xF99E0 |
| Requested Torque APP — Sport Sharp | 0xF9C60 |
| Requested Torque APP — Intelligent | 0xF9EE0 |
| Requested Torque Base (RPM) | 0xF8B54 |
| Target Throttle Plate — Cruise | 0xF9004 |
| Target Throttle Plate — Non-Cruise | 0xF9284 |
| Target Throttle Plate — Maximum | 0xF9504 |

## Boost control RQTQ-axis tables

| Table | Address |
|---|---|
| Target Boost | 0xC1340 |
| Initial WG Duty | 0xC1150 |
| Max WG Duty | 0xC0F58 |

## MAF Sensor Scaling

| Table | Address |
|---|---|
| MAF Sensor Scaling | 0xd8c9c |

32-entry float table + 3 extended-region cells past idx 31. Edited in
20.11 — see [tune-state.md](tune-state.md).
