# Primary OL Fueling — five tables, identity rule

## No longer true (checked 2026-12-30 against items up to 441, corrections item 442)

| This page says | What the ROM does | Item |
|---|---|---|
| "Change all three of B Low, B High and KCA Alt together" | Only **KCA Alternate Mode** (`0x0CFD30`) works. B Low, B High and Failsafe (`0x0D05C4`) are never read; keeping them equal is harmless. | 417 |
| Failsafe pair: touch only for failsafe | Of the pair only `0x0CFEF0` works. It takes over when IAM is under 0.5. | 123 |
| The `[77D8]` trim is limited to +3 %, "editing those cells does nothing" | Of the two "CL Fueling Target Compensation (Load)" tables only A (`0x0D14D0`) is read in this tune; B (`0x0D1740`) does nothing. | 345, 356 |
| (missing) | Enrichment above 0.52 (about 9.7 AFR) is cut off by the code. | 424 |

Captured 2026-05-04. For full table addressing including axes and
storage layout, see [cruise-tables.md](cruise-tables.md).

## The five tables

> **Corrected 2026-11-29 — corrections item 123 (`disassembly/analysis/ol_enrichment_trace.txt`).**
> * **The 930.0 trip IS a control path** (item 95 and the first bullet below said it was not): its store
>   at `03682C` zeroes the CL→OL delay word `[0xFFFF79C4]`, which opens the open-loop gate at once. In
>   stock that cancels the 750-count delay (`0x0CBC62`); in 20.19c/e the delay is already 0.
> * **The OL enrichment `[0xFFFF798C]`** = min(ramp, max(map, throttle floor, pedal floor) × `[79A0]`): it
>   never exceeds the map except through the 0.109 throttle floor. The map read is "Primary Open Loop
>   Fueling (KCA Alternate Mode)" or "(Failsafe)(KCA Alternate Mode)"; **"KCA Additive B Low/High" and
>   "(Failsafe)" are never read on this calibration.**
> * The table the definitions call "AFL Ramp Rate (CL to OL Transition Speed)" is the OL enrichment ramp
>   step (0.00305 per call at ≤ 4000 rpm). Nothing AFL reads it.
>
> **Added 2026-08-19 — two undefined mechanisms in this area.**
>
> * **A two-stage thermal-lag model with a 930.0 trip** —
>   `disassembly/analysis/thermal_lag_model_trace.txt`, item 89. Descriptors
>   `0xAD960`/`97C`/`998`/`9B4`/`9D0` are not five maps but one model: a
>   load × RPM base quantity × a knock-derived uplift, through two cascaded lag
>   filters with separate rise/fall coefficients. **It does NOT drive enrichment**
>   — item 95 enumerated every consumer of its 930.0 trip flag and they are a DTC
>   maturation counter and two SSM-visible values. A modelled temperature with an
>   over-temperature monitor; no fuel-path consumer exists. Not named.
> * **CORRECTED 2026-12-27 (item 152): `0xFFFF77D8` HAS a writer** — `0x033A22` sets it to −0.06 after a lean
>   episode (front lambda > 1.18) while `[43FC]` < 0.25, then lets it decay to 0; the claim below holds only while it
>   is 0 (`closed_loop_gate_bytes_trace.txt`). Old text:
> * **`0xFFFF77D8` has no writer anywhere in the ROM** —
>   `disassembly/analysis/ffff77d8_trace.txt`, item 83. It and `0xFFFF77DC` feed
>   `[0xFFFF7BAC] = clamp(1/(1+A+B) − 1, 0, 0.03)`. With `77D8` stuck at 0 the
>   trim is driven entirely by the CL Fueling Target Comp tables and **saturates
>   at the +3% cap in 56 of 532 cells** — editing those cells does nothing.

In the project XML category "Fueling - CL/OL Transition":

| Table | Address |
|---|---|
| Primary OL Fueling (KCA Additive B Low) | 0xd0244 |
| Primary OL Fueling (KCA Additive B High) | 0xd0404 |
| Primary OL Fueling (Failsafe) | 0xd05c4 |
| Primary OL Fueling (KCA Alternate Mode) | 0xcfd30 |
| Primary OL Fueling (Failsafe)(KCA Alternate Mode) | 0xcfef0 |

Each is **17 cols × 18 rows = 306 bytes, uint8** encoded.

Scaling: `AFR = 14.7 / (1 + raw × 0.0078125)`.

## The identity-of-three rule

Dean keeps three of the five mirrored:

> "There's three OL maps, I make them all the same."

Verified by md5 in 20.9 and 20.10:

- **B Low ≡ B High ≡ KCA Alt** — all three byte-identical. This is
  "the three" Dean keeps in sync.
- **Failsafe ≡ Failsafe Alt** — these two are byte-identical to each
  other but **different** from B Low (separate pair, presumably
  failsafe-specific values).

So the actual variants on this ROM are 2, not 5.

## How to apply

- When proposing changes to OL fueling, change **KCA Alt**: it is the only one of the three
  the ECU reads (item 417). Copy it to B Low and B High to keep them mirrored, as Dean does.
- The Failsafe pair is independent; touch only if specifically
  discussing failsafe behavior.
- Re-verify identity by md5 on any new rev. Bins overwrite in place;
  prior identity claims can go stale silently.

## Recent changes

20.10 leanout (per [tune-state.md](tune-state.md)) — graduated +0.21 to
+0.40 AFR in 3700–5500 RPM × 0.73–1.36 cells, mostly +0.32 to +0.40 in
column 1.36 across 2200–6000 RPM. This produced a knock spike in
3500–5500 RPM × 0.7–1.6 OL — see [open-issues.md](open-issues.md).

## Rolling into load (item 479)

Closed loop ends as soon as the open loop map gives any enrichment (load 0.83 to 0.95 at 3000 rpm). The enrichment then climbs by "AFL Ramp Rate" (`0x0CE5A4`, a wrong
name): 0.305 per second to 4000 rpm, half from 5000 rpm. A fast stab leaves it 0.3 s behind, a gear change 0.5 s; the load-change fuel covers that. On a log, compare the wideband with
FFB from 0.5 s earlier (30 to 60 g/s) or 0.3 s earlier (60 to 120 g/s).
