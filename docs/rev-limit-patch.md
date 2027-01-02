# The `0x0F1000` Rev-Limit Patch (launch control / 2-step)

The second of two live code patches in every ROM flashed to this car, and the
safety-relevant one. Undocumented until 2026-07-26.

- **Location:** `0x0F1000`–`0x0F1057` (88 bytes), injected into the big ROM hole
  (`0x0DAE8C`–`0x0F8900`, which is `0xFF` in stock)
- **Entry:** two literal redirects, `0x03B79C` and `0x03B7A8`, both changed from
  `0x000CC500` / `0x000CC50C` to `0x000F1000`
- **Exit:** returns into the stock rev-limit path at `0x03B6B2`
- **Present in:** every rev 20.8 → 20.19b
- **Absent from:** stock, and from `13 20g Base rev 25 e garn.hex`

> **Diffing note:** a region-classified diff will MISS this patch. It lives in
> space classified `rom_hole`, not `code` — which is exactly where injected code
> goes. Diff the whole ROM and inspect `rom_hole` deltas.

---

## The host function

The rev limiter begins at `0x03B668`. Its inputs, resolved from the literal pool
at `0x03B778`:

| Register | Source | Meaning |
|---|---|---|
| `FR15` | `0xFFFF6624` | **rpm_current** |
| `FR14` | `0xFFFF65FC` | **vehicle speed (km/h)** — repo labels this `engine_load_current`, which is wrong; see `corrections.md` item 8 |
| `FR12` | `0xFFFF620C` | **manifold pressure** — the old label `airflow_maf_current` is wrong; see `corrections.md` item 9 |

Stock then selects one of two cut/resume pairs based on a condition result:

```
03B6A8  extu.b r0,r2
03B6AA  tst r2,r2
03B6AC  bt 0x03B6B8          ; r2 == 0 -> pair B
        ; pair A
03B6AE  mov.l @(0x03B79C),r2 ; -> 0xCC500   cut
03B6B0  fmov.s @r2,fr8
03B6B2  mov.l @(0x03B7A0),r2 ; -> 0xCC504   resume
03B6B4  bra 0x03B6C0
03B6B6  fmov.s @r2,fr6
        ; pair B
03B6B8  mov.l @(0x03B7A4),r2 ; -> 0xCC508   cut
03B6BA  fmov.s @r2,fr8
03B6BC  mov.l @(0x03B7A8),r2 ; -> 0xCC50C   resume
03B6BE  fmov.s @r2,fr6
03B6C0  fcmp/gt fr15,fr8     ; T = (cut > RPM)  -> not over limit
```

Calibration values (rev 20.19b): `0xCC500` = 6700, `0xCC504` = 6680,
`0xCC508` = 6700, `0xCC50C` = 6680.

## What the patch changes

Both paths are diverted into `0x0F1000`, using the `jmp` **delay slot** to keep
the stock literal load:

```
03B6AE  mov.l @(0x03B79C),r0 ; -> 0x0F1000
03B6B0  jmp @r0
03B6B2  mov.l @(0x03B7A0),r2 ; delay slot: r2 = 0xCC504
```

## The injected code

```
0F1000  mov.l @(0x0F1038),r0   ; r0 = 0xFFFF65FC   VEHICLE SPEED (km/h)
0F1002  fmov.s @r0,fr9         ; FR9 = speed
0F1004  mova @(0x0F104C),r0
0F1006  fmov.s @r0,fr6         ; FR6 = 8.0515 km/h = 5 mph
0F1008  mov.l @(0x0F103C),r0   ; r0 = 0xFFFF65D0
0F100A  mov.b @r0,r0           ; r0 = state flag byte
0F100C  cmp/eq #1,r0
0F100E  bf/s 0x0F101E
0F1010  nop
        ; flag == 1
0F1012  fcmp/gt fr9,fr6        ; T = (5mph > speed)
0F1014  bt/s 0x0F1024          ; below 5 mph -> +2700
0F1016  nop
0F1018  mova @(0x0F1054),r0    ; 0.0
0F101A  bra 0x0F102C
0F101C  nop
        ; flag != 1
0F101E  fcmp/gt fr6,fr9        ; T = (speed > 5mph)
0F1020  bt/s 0x0F102A          ; above 5 mph -> +0.0
0F1022  nop
0F1024  mova @(0x0F1050),r0    ; 2700.0
0F1026  bra 0x0F102C
0F1028  nop
0F102A  mova @(0x0F1048),r0    ; 0.0
0F102C  fmov.s @r0,fr8
0F102E  fadd fr8,fr15          ; *** RPM += 0 or 2700 ***
0F1030  mov.l @(0x0F1044),r2   ; r2 = 0x000CC500
0F1032  mov.l @(0x0F1040),r0   ; r0 = 0x0003B6B2
0F1034  jmp @r0                ; back into the stock path
0F1036  fmov.s @r2,fr8         ; delay slot: FR8 = *0xCC500 = 6700
```

Embedded constants:

| Address | Value |
|---|---|
| `0x0F1038` | `0xFFFF65FC` — **vehicle speed (km/h)**, not load; see corrections.md item 8 |
| `0x0F103C` | `0xFFFF65D0` — clutch switch, 1 = pressed (byte, item 216) |
| `0x0F1040` | `0x0003B6B2` — return address |
| `0x0F1044` | `0x000CC500` — cut-RPM table |
| `0x0F1048` | `0.0` |
| `0x0F104C` | `8.0515` km/h = **5 mph** — LC disable speed threshold |
| `0x0F1050` | `2700.0` — **LC RPM delta** (ECUFlash table) |
| `0x0F1054` | `0.0` — **FFS RPM delta** (flat-foot shift; currently disabled) |

## What it does, in one line

**Below 5 mph, the patch adds 2700 RPM to the value the limiter compares against
— so the limiter trips at an actual 4000 RPM instead of 6700.**
(`6700 − 2700 = 4000`.)

That is launch control: hold 4000 RPM at a standstill, and the moment the car
exceeds 5 mph the normal 6700 limit returns. The threshold, the delta, and the
flat-foot-shift delta are all exposed as ECUFlash tables under the
**"tinywrex patches"** category (`docs/AE5L600L_table_inventory.md`):

| Table | Address | Value in 20.19b |
|---|---|---|
| LC disable speed(MPH) threshold | `0xF104C` | 5 mph (raw 8.0515 km/h) |
| LC RPM delta | `0xF1050` | 2700 |
| **FFS RPM delta** | `0xF1054` | **0 — flat-foot shift is OFF** |

Both branches of the flag test converge on the same behaviour (below threshold
⇒ +2700); only the boundary at exactly 5 mph differs.

## The three rev-limit pairs — which are live

All six are exposed as ECUFlash tables and all currently hold the same values
(6700 cut / 6680 resume), so today they are indistinguishable. They are **not**
equally reachable:

| Pair | Cut / Resume | Status | Notes |
|---|---|---|---|
| 1 | `0xCC500` / `0xCC504` | **LIVE** | First limiter stage; sets flag `@(1,r5)` |
| 2 | `0xCC508` / `0xCC50C` | **DEAD** | Bypassed by the patch — see below |
| 3 | `0xCC510` / `0xCC514` | worked out, **never chosen on a manual** (item 901) | Second limiter stage at `0x03B6D6`/`0x03B6E6`; sets flag `@(2,r5)` |

`r5` = `0xFFFF7CB8`, so the two stages set independent status bytes at
`0xFFFF7CB9` and `0xFFFF7CBA`.

**Pair 3 also sees the launch-control offset.** The patch modifies `FR15` before
returning, and `FR15` is still live when stage 2 runs at `0x03B6D6` — so both
stages are shifted by the +2700 during launch control.

### Why pair 2 is dead

Both entries now jump to `0x0F1000`, and the patch always returns to `0x03B6B2`,
which loads `0xCC504` for the resume value. Path B's delay slot does set
`r2 = 0xCC508`, but the patch overwrites `r2` at `0x0F1030` before it is used.

**Editing `0xCC508`/`0xCC50C` will do nothing.** To change the limiter, edit
pair 1 (`0xCC500`/`0xCC504`) and pair 3 (`0xCC510`/`0xCC514`) — the
second is never chosen while `[65C5]` = 1 (manual, all bins; item 901), so changing it is only for tidiness.

## Verified listing and audit (2026-11-27, corrections item 108)

`disassembly/analysis/launch_closure_trace.txt` is the verified listing of the patch and
its host (`0x03B668`, `0x0F1000`, `0x03B6B2`), traced blind, reviewed, settled and then
independently audited; `scripts/trace/emu_launch_closure.py` (132,910 checks, exit 0).
Everything above holds. The audit added:

- **The latch freezes while byte `0xFFFF8EDC` != 0.** `0x03B668` is called from
  `0x04AA58` only on passes where that byte is 0 (`04AA62`/`04AA64`); the same byte gates
  the reset caller `0x049BA4`. A cut latched at that moment holds until the byte returns
  to 0. **Narrowed 2026-11-27 (corrections item 111, `revlim_freeze_gate_trace.txt`):**
  the byte is written by `0x05CB1C` at most once per reset, only on a warm start (marker
  `0xFFFF2000` == 0xAA55) that meets narrow start-up conditions, and no resolved code
  changes it mid-drive. So the freeze can only apply from a reset onward, never partway
  through a drive. While it is non-zero, `0x04AA58` does nothing, so the rev-limit latch
  does not run at all until the next reset. On a cold start it is 0: the reset DMA
  `0x010398` zero-fills 0xFFFF4000..BF9F on every reset (corrections item 117). What physical situation the
  warm-start condition stands for, and whether an ordinary key-on is a warm reset, are
  not established.
- **An active latch `0xFFFF7CB8`** forces the channel-suppress word `0xFFFF7D80` to
  0xFFFF (`0x03D2FC`) and clears bit 5 of `0xFFFF6A29` (`0x03B76E` → `0x026CF4`). Whether
  those channels are injectors or coils is not established. **Settled 2026-11-27 (corrections item 115):
  they are the four injector channels** — the angle scheduler `0x03D856` that arms each injector's
  pulse register skips a channel whose `[7D80]` bit is set (one exception, the resync path `0x03DB16`).
- **Gate 8's oracle read 0.0 where the patch reads `[0x0F1048]`.** Fixed in
  `scripts/patch_emulate.py`; the word is 0.0 in every live bin, so no result changed.
- `pr` on entry to the patch is `0x03B6A8` (left by the window test's `jsr`), not the
  host's return address. Harmless: nothing reads it before the host restores `pr`.
- Results at exactly `4000 − 2⁻¹²` and `3980 − 2⁻¹²` round down (the SH7058 FPU
  rounds toward zero only — corrections item 110), as the emulator models.

## `0xFFFF65D0` is the clutch switch (corrections item 216)

- Written by `0x022760` (`0x022B52`, `0x022B6A`) from bit 3 of the port word `[447C]`, active low: 1 on the first pass with the
  clutch pressed, 0 after 7 passes released (`0x0C3040`), only on a manual (`0x0C303F` ≠ 0xAA).
- The name comes from the ROM's scan-tool switch byte `0x121` bit 7 through a public name table, so it was inferred. Old logs settle
  which way it reads (item 901): the 4700 rpm flat-foot cut of 20.8 to 20.11 needs the byte at 1 and comes only with the clutch in.
- **The patch tests it, but below 5 mph both branches add 2700.** The two differ only at exactly 5 mph. So launch control
  works today with the clutch in or out; the byte is there for a version that needs the clutch.

## Why this file matters beyond the limiter

Together with [`ssm-read-patch.md`](ssm-read-patch.md), this is one of only two
pieces of custom code running on this ECU, and the better example of hooking
technique: it redirects via a **literal-pool value** rather than patching an
instruction, borrows the existing `jmp` delay slot to preserve the stock load,
and returns mid-function with registers set up exactly as the host expects.
Anyone writing new code for this ROM should read it first.

## A second limit on a long two-step hold

A stock function (`0x03B8E6`, corrections item 223) cuts all injectors after 70 s at 4000 rpm or more with the car stopped, the pedal down
and coolant at 60 or more. It reads the real engine speed, not the patched one. Releasing the pedal resets it.

## Fuel returns only when boost has dropped (item 435)

After any rev cut, the launch limit included, being back under the resume speed is not enough. The cut also
stays on until manifold pressure is under "Rev Limit Fuel Resume (Boost)" (`0x0CC518`), 1260 mmHg = 9.67 psi
boost, the same in stock and in every ROM here (`0x03B72C`; byte `[7CB8]`). The cut itself comes 1 to 5 ms after the limit (item 716). Seen in the code and in the emulator,
not looked for in a log.
boost, the same in stock and in every ROM here (`0x03B72C`; byte `[7CB8]`). Seen in the code, in the emulator
and once in a log (item 901: 4282 rpm, MAP 26.2 psi absolute, still no fuel).

## When launch control works, on one page (item 454)

| situation | limit | why |
|---|---|---|
| standing or under 8.05 km/h (5 mph), clutch in or out | cut at 4000, fuel back under 3980 rpm | the patch; the clutch does not matter |
| over 5 mph | 6700 / 6680 | normal limit |
| boost over 9.67 psi when the cut comes | fuel stays off, whatever the rpm, until boost is under 9.67 psi | `0x0CC518` (item 435) |
| speed signal lost, speed code or network fault | 6700, no launch control | speed is then fixed at 10 km/h (items 282, 300, 388) |
| held about 70 s with the pedal down, coolant from 60 °C | all fuel off until the pedal is released or rpm is under 1250 | parked limit, starts counting at 4000 rpm (item 223) |

* **Fuel only.** The cut stops all four injectors. Spark timing is not changed by the patch, so this is not an ignition-cut launch.
* **Only fuel is cut** (whole program run, item 466): timing, throttle request, boost target and wastegate duty stay as at full pedal.
* **Boost while waiting** is held down by the fuel rule: above 9.67 psi each cut lasts until boost has fallen.
* **The 70 s** also run when the engine swings around the limit (3850 to 4010 rpm). A steady 3990 rpm does not start them; from 2600 rpm the longer 300 s limit counts.
* **Misfires** are not counted during the cut or for about 1 s after it (item 323).
* All 19 ROMs with the patch agree at a standstill. 20.8 to 20.11 also had flat-foot shifting: 4700 rpm with the clutch in while moving.

Seen in old logs (item 901): two standing cuts at 4006 and 3986 rpm, 50 flat-foot cuts, two at 6700.
