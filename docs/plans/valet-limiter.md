# Plan: valet mode that survives key-off

Track B item (`docs/pipeline-plan.md`). **Stage: built on 20.19g and emulated 2027-01-02. NOT TO BE FLASHED until the overnight
kept-RAM read has passed on the car and Dean says so.** The file name still says "limiter": that was the 2026-11-15 idea, a hard 4000 rpm cut.

## The build (2027-01-02)

`python3 scripts/patchbuild/valet_mode.py --gates` writes `out/valet-mode/AE5L600L 20.19g + valet mode TEST - do not flash yet.bin`,
sha256 `1f9b7e60566b3707311f824ed43d931f5f74897c4fafbd33e68be2742e23e94d`. 20.19g itself is unchanged.

What it does (Dean's choices of 2027-01-01 and 2027-01-02):

- **Switch:** hold cruise CANCEL for 5.0 s (625 passes of the 8 ms task), key on, under 1 km/h. Same again to switch off. Works with the engine stopped.
- **Driving:** the SI-DRIVE byte `[5DB5]` becomes 3, so the torque request comes from the Intelligent pedal map, capped at 200 and faded from 3600 to 4400 rpm.
- **Parked:** under 5 mph the launch patch's cut comes at 3000 rpm instead of 4000, fuel back at 2980. That is how a neutral rev shows valet is on. Never above 5 mph.
- **Kept:** word `56A7E701` (on) or `0FF50FF5` (off) at `0xFFFF3FD0`, its complement at `0xFFFF3FD4`. Anything else means off.
- **Locked while moving:** what is in force is taken at the first pass after a start and then only under 1 km/h.
- **Needs a release first:** a hold counts only if the button was seen released, with the key on, since the start, the last toggle and the last key-off.
  CANCEL is the lowest step of the stalk's resistor ladder, under 10 % of full scale (item 217), so a dead or grounded wire reads as
  CANCEL. Without this rule and the key test, the time the ECU stays awake after key-off could toggle the setting by itself.

| where | what |
|---|---|
| `0x0144F0` | literal `0x00015C14` -> `0x000F1060`: TICK runs in place of the four byte clears of `0x015C14`, and does them itself |
| `0x0F102E`-`1031` | launch detour's tail -> REV (`0x0F1114`) |
| `0x0F1060`-`1165` | the code, 262 bytes |
| `0xF9EE0` | Intelligent pedal map, capped. Shown in ECUFlash, so the cap can be edited there |
| `0xFFFFB740`-`B745` | working bytes, zeroed at every start: in force, armed, what the kept word says (0 off, 1 on, 2 lost), first pass done, hold counter (uint16). Log `0xFFFFB740` and `0xFFFFB742` |

Checked:

- Gates 1-5, 2, 6 and 8 pass. Seven deliberately broken copies were all caught by gate 8.
- `scripts/trace/emu_valet_mode.py` (whole program, all PASS). Valet off or lost: every RAM byte equals 20.19g in six driving states, except the
  program's own discarded look-up of the Intelligent map. Full pedal with valet on:

| rpm | torque request | throttle plate | boost target | fuel cut |
|---|---|---|---|---|
| 2000 | 200 | 31 % | 2.3 psi | none |
| 3000 | 200 | 31 % | 2.8 psi | none |
| 3500 | 200 | 32 % | 3.3 psi | none |
| 4000 | 100 | 28 % | vacuum | none |
| 4400 | 5 | 21 % | vacuum | none |

**Cruise control can pass the cap, and stays that way (Dean, 2027-01-02).** Its torque floor `[60AC]` (up to 350) is applied after the pedal map. With the floor forced
to 300 in the emulator, the request is 300 with valet on, as in 20.19g. Nothing is built to stop it.

**Not shown:** that the kept RAM survives key-off on this car; anything on the car itself; real engine torque at a request of 200.

Before a flash: `keep_test.py write`, key off 15 minutes or more, `read`, then an overnight `read`. After the flash the setting reads as lost, so valet starts off.

## Why the 2026-11-15 draft was replaced (written 2027-01-01)

**The draft bins must not be flashed.** Its timer follows engine speed (V4; its button guess turned out right, V2), and the hard 4000 rpm cut has a
problem nobody knew about when it was chosen. The owner chose the soft torque cap at 200 in its
place on 2027-01-01.

What later work settled (emulator runs are on 20.19g, in memory only):

- **The fuel cut can last.** After a rev cut, fuel returns only under the resume rpm **and** under 9.67 psi
  (`0x0CC518`, items 435, 454, 466). At full pedal the boost target at 4000 rpm is about 18 psi, so a valet cut while
  driving would hold until boost falls.
- **Chosen instead (owner, 2027-01-01): the unused Intelligent pedal map as a valet torque map.** The SI-DRIVE byte `[5DB5]` is written 0
  every 8 ms by `0x015C14`, reached only through the literal at `0x0144F0` (loaded at `0x0143DC`, called from
  `0x01436E` in the 8 ms task `0x04907C`). Writing 3 there selects "Requested Torque (Accelerator Pedal) SI-DRIVE
  Intelligent" (`0xF9EE0`). Map capped at 200 and faded from 3600 to 4400 rpm, full pedal: plate target 30 % at
  2500 rpm, 32 % at 3500, 28 % at 4000, 21 % at 4400; boost target at most 3.3 psi; no fuel cut. With today's
  identical maps a steady cruise differs in no RAM byte but `[5DB5]`.
- **Not shown:** a speed limit through the Intelligent throttle table `0xF8954`. Lowering it with its gates `0xF890C` and
  `0xF8930` did nothing in two sets of runs. The rest of `0x0BB9EA` is not traced.
- **Feedback (Q5) does not work as decided.** The launch patch already cuts at 4000 rpm below 5 mph, clutch in or out
  (`docs/rev-limit-patch.md`), so a standing rev check looks the same with valet on or off. Hence the 3000 rpm
  parked limit of the build.

| item | result |
|---|---|
| V1 | Key-off keeps `0xFFFF2000`..`3FFF` (item 117). The marker is the word `[2000]` = 0xAA55, not `[BFFC]`. Start-up `0x010124` zeroes the whole block when the marker is gone or any kept-value check fails. Clear codes and setting 0x60 leave `3D1C`..`3FFF` alone. A flash writes RAM `3000`..`4FFF` (item 379), so treat the flag as lost after one. Logged AFL was the same after 12 of 13 stops of 3 to 41 hours; the exact flag bytes still need a test on the car |
| V2 | **Settled on the car, 2027-01-02 (date assumed): CANCEL is `[5FD6]`, stalk code 17** (byte `0xFFFF4485`, bit 0). RESUME reads 24, SET 18, no button 16. Code 20 (`[5FD5]`), which this row named before from its role in the code, never appeared. The names come from the order Dean noted, which the log matches step for step. Log `logs/1-2 20.19g`, entry in `logs/REVIEW_LOG.md` |
| V3 | 501,486 logged rows read exactly 0.0 mph; the next values are 1.0 and up |
| V4 | The host `0x03B668` runs with the crank (item 457), so 200 calls is **not** 5 s and it never runs with the engine stopped. Time the hold in the 8 ms task instead: 625 calls = 5.0 s |
| V5 | `[65D0]` is the clutch switch (item 216) |
| V6 | `0xFFFF3D20`..`3FDF` is used by nothing but the start-up clear (emulator, 2027-01-01, draft PR 80; not yet confirmed on the car); the guessed `3FD0` lies inside it |

**The two checks on the car (no flash): the first is ready but not run, the second is done:**

1. **Does the memory survive key-off?** `scripts/liveview/keep_test.py` writes `A5 5A C3 3C` to `0xFFFF3FE4` with the stock
   K-line block write B0 (it reaches `3FE4`..`BF9F` only, item 283) and reads it back. `write` with the key on and the
   engine off, key off for 15 minutes or more (the ECU can hold its own power for up to 600 s), then `read`; repeat
   overnight. Do not flash in between. Reading alone proves nothing, because the block reads 0 whether it was kept or
   wiped. Checked against the ROM's own K-line code by `scripts/trace/emu_keep_test.py`; not tried with a cable.
2. **Which button is CANCEL?** Done on the 20.19g drive of 2027-01-02 (date assumed): `[5FD6]`, stalk code 17. See V2 above.

Everything below is the 2026-11-15 plan as it was written.

## Goal

A valet mode that caps engine speed at **4000 RPM** until it is switched off again,
and that stays on across key-off and restart. The owner switches it on and off by
holding a cruise-control button at a standstill, with no laptop.

## Design in one paragraph

Extend the launch-control detour at `0x0F1000`, which already rewrites the rev
limiter's RPM input (`fr15`) before both limiter stages compare it
(`docs/rev-limit-patch.md`; gates 1-5 and 8 pass today). When valet is on, the
detour adds `6700 − valet_limit` to `fr15`. If launch control would also add its
offset, the larger offset wins, so the lower limit applies (owner, 2026-11-15). The on/off flag lives in
a two-byte pattern in **battery-retained RAM**. It counts as ON only when it reads
exactly `A5 5A`, so garbage after a battery reconnect reads as OFF. A small state
machine counts the activation sequence and toggles the flag.

## Activation sequence (owner chose: cruise-button hold)

```
precondition : vehicle speed (0xFFFF65FC) < 1.0 km/h for the whole hold
hold         : the cruise CANCEL button held continuously for 5.0 s
action       : toggle the flag once (OFF -> ON writes A5 5A; ON -> OFF writes 00 00);
               the button must be released before the next hold can count
abort        : speed > 0, or the button released before 5.0 s -> timer back to 0
```

- **Cannot fire while driving:** the speed must stay at exactly 0 for the whole
  hold. At a standstill, cruise control cannot engage, so a held button does
  nothing else.
- **The cruise switch inputs are not identified anywhere in this repo.** The
  definitions' "Cruise" tables are the steady-cruise *timing regime*, not cruise
  control: `0xFFFF90BE` is that regime flag (corrections item 38). V2 below finds
  the switch inputs.
- **Feedback:** with valet on, the limiter cuts at 4000. Rev the engine in neutral
  with the accelerator and you'll hear and feel the cut. The patch also writes the
  flag to a byte the SSM read patch can log. No light or chime: the owner chose
  that (Q5), so the patch writes no output.

## Draft build (2026-11-15): placeholders, not flashable

The owner chose to keep going on best guesses. The bins are built and gated now,
and each guess is a single constant in `scripts/patchbuild/valet_limiter.py` (removed 2027-01-02, in git history)
(`PLACEHOLDERS`), so a verify result is a one-line change and a rebuild.

| placeholder | value | settled by | why this guess |
|---|---|---|---|
| `STATE` (8 B flag/latch/counter) | `0xFFFF3FD0` | V1 + V6 | near the top of a 712-byte gap no literal points into (`0xFFFF3D1C`-`0xFFFF3FE4`), next to the learned values (IAM `0xFFFF3234`); avoids the stack below SP `0xFFFFBFA0` |
| `BUTTON` (CANCEL flag) | `0xFFFF5FD6` | V2b log | one of the five-switch group; SSM `0x0000D7` bit 0 also reports it |
| `HOLD_TICKS` (5.0 s) | 200 calls | V4, or the shadow log (`STATE+4` counts up while CANCEL is held) | assumes a 25 ms task |

Fixed design values: valet limit 4000 RPM (Q2); "standstill" = speed < 1.0 km/h,
tolerant of a noisy zero. The plan's "exactly 0" was too brittle; V3 says what the
sensor reads.

```
python3 scripts/patchbuild/valet_limiter.py --gates     # build both bins, run every gate
```

| gate | shadow | live |
|---|---|---|
| 1-5 `patch_lint.py` (diff whitelist, checksum, never-touch, SH-2E legality, convention) | pass | pass |
| 2 `rom_checksum.py` | pass | pass |
| 8 `patch_emulate.py`: 1,728 grid points (launch behaviour x 4 valet flag states) plus hold sequences | pass | pass |
| 6 `rom_allocation.py --check-claims` | **FAIL by design: the RAM claim is a PLACEHOLDER** | same |

- **Shadow vs live:** they differ at exactly one instruction, `0x0F10D8` (`fmov
  fr6,fr8` vs `nop`), plus the checksum words.
- **Mutants:** seven, each caught. Hold count 150, speed check removed, `max()`
  reversed, wrong button, latch never set, and each bin run against the other
  mode's oracle.
- **No new registers:** the block writes only `r0`, `r2`, `fr6`, `fr8`, `fr9` and
  `fr15`, the launch detour's own clobber set. It uses 168 B at
  `0x0F1060`-`0x0F1107`, with a 4-byte hook at `0x0F102E` that `amends`
  `launch_body`.
- **Assembler:** `scripts/sh2e_asm.py`. Every instruction is round-tripped through
  `sh2e_disasm`, and it re-assembles the live launch detour byte for byte.

## Verify items: Gate 0, before this plan can be approved

Each one is a `rom new` item; its claim is in `docs/plans/valet-limiter.claims.md`.
**All must settle `confirmed` or `corrected`, and their corrected facts flow back
into this plan.**

| id | question | why the plan needs it |
|---|---|---|
| V1 | Which on-chip RAM survives key-off while the battery stays connected? What do the warm-start marker (`0xFFFFBFFC == 0x5AA5A55A`, tested at `0x00068A`, written at `0x000752`) and a cold start each clear? Is retained RAM covered by any checksum or integrity check besides the marker? | Persistence rests on it. A checksum we don't update could wipe learned values (IAM, FLKC) at the next start |
| V2 | **Discovery.** V2a is done: five discrete switch flags, `0xFFFF5FC1`/`5FC2`/`5FC3`/`5FD5`/`5FD6`, which a stuck-switch monitor at `0x06E2C6` reads as one group. V2b, your standstill button log, decides which one is CANCEL. Details in the claims file | the activation input |
| V3 | `0xFFFF65FC` is vehicle speed in km/h, and it is 0 at a standstill | precondition input; `DISASM-ONLY` today |
| V4 | Which scheduler task calls the rev-limiter host (`0x03B668`), and at what period? | the 5.0 s hold is counted in host calls, so the period must be known exactly |
| V5 | What is `0xFFFF65D0`, the launch patch's flag? Lead: SSM `0x000121` reports it as bit 7, next to the switch flags (V2a). The V2b log's clutch step should settle it | valet shares the detour; launch behaviour must stay the same |
| V6 | A retained-RAM range of 8 bytes that nothing reads or writes (direct, indexed `@(r0,Rn)`, displacement and GBR forms; `find_writers.py` plus a reader scan) | the RAM claim in `docs/allocation.json`. Sequenced after V1 |

## Repos affected

Main repo: ae6l600l. No other repo.

## Files to touch (at build, not now)

- `docs/allocation.json`: grow the `launch_body` claim, or add `valet_body` in the
  ROM hole after `0x0F1058`; add a RAM claim of 8 bytes from V6, with its evidence.
- `docs/patch-specs/launch_control.json`: becomes `launch_valet.json`, with new
  clobbers if any, and every existing check still passing.
- `scripts/patch_emulate.py`: a `launch_valet` oracle (below). The existing
  `launch_control` oracle must still pass on the valet bin with valet OFF.
- `docs/rev-limit-patch.md`: a valet section. `docs/corrections.md`: an entry for
  any fact V1-V6 corrects.
- Output bins in `out/valet-limiter/`, never in `rom/`: a shadow bin and a live bin
  built on the current rev.

## Acceptance criteria

1. With valet OFF (any flag value except `A5 5A`), the patched bin behaves exactly as
   the current rev on all 432 `launch_control` points, plus the valet grid's OFF half.
2. With valet ON, both limiter stages trip at 4000 RPM at any speed, and the
   launch limit still applies when it is lower.
3. The toggle fires on exactly a 5.0 s hold at speed 0. It doesn't fire on a 4.9 s
   hold, on another button, or if the speed reaches 1.0 km/h during the hold. It toggles
   both ways, once per hold.
4. The flag survives a simulated warm start: emulate the start-up path with the
   marker set, and the flag bytes are untouched. It reads OFF after a simulated cold
   start, whatever RAM held. V1 decides how to model both.
5. `patch_lint.py`: gates 1-5 pass. Calling convention holds on every path, the
   detour writes only its declared registers, and there is no SH-2A word.
6. `rom_allocation.py --check-claims`: the new ROM and RAM claims are clear, and the
   RAM claim carries V6's evidence.
7. `rom_checksum.py`: both bins are valid. ECUFlash recomputes on write anyway, but
   the bins we hand over must already pass.
8. Shadow-bin log review (the `reviewing-a-new-log` skill): the logged "valet would
   limit" byte follows the sequence as driven, survives a key-off/on, and the engine
   behaves exactly as the current rev.

## Test plan

- **Emulation (gate 8):** a `launch_valet` oracle written from this file, not from
  the code. One grid over (valet flag in {`A5 5A`, `00 00`, `A5 00`, `FF FF`, random})
  x speed x RPM x launch flag x prior stage state. Sequence tests drive the toggle
  with timed button traces: a 5.0 s hold, a 4.9 s hold, the wrong button, speed
  rising mid-hold, a held button not counting twice, ON to OFF.
- **Mutants:** the gate must catch at least a wrong hold time, the wrong button,
  a missing speed precondition, and the offsets swapped.
- **Shadow flash, then live flash,** each behind an owner gate. No exceptions.

## Risks and rollback

- **Retained RAM is not what we think (V1).** Worst case: the flag byte collides
  with a learned value, or an integrity check wipes learning. Mitigation: V1 and V6
  before any build, and the shadow bin logs the learned values next to the flag.
- **The cruise inputs turn out to be CAN-derived or debounced elsewhere (V2).** The
  hold logic then reads whatever the ECU itself uses; if that is not a stable byte,
  re-plan under Gate 1.
- **Accidental activation.** The hold only counts with the speed at exactly 0. A
  held button does nothing at a standstill otherwise. Turning it off again is the
  same hold.
- **Rollback:**
  - Reflash the current rev; valet code and flag are gone.
  - Or set the valet limit equal to the normal limit (a table edit, no code change).
  - Or disconnect the battery, which clears the flag (decision 3).

## Open questions for the owner

None. Gate 0 (the verify items) is what stands between this plan and approval.

## Decisions

- 2026-11-15: activation by a button sequence, not a laptop SSM write (owner).
- 2026-11-15: Q1 -- a cruise-button hold, not pedal pumps (owner).
- 2026-11-15: Q2 -- valet limit 4000 RPM, as a calibration constant (owner).
- 2026-11-15: Q3 -- a battery disconnect clears valet mode; that is acceptable (owner).
- 2026-11-15: Q4 -- with launch control also active, the lower limit wins (owner).
- 2026-11-15: Q6 -- persistence in battery-retained RAM, never the external EEPROM (owner).
- 2026-11-15: Q7 -- toggle by holding CANCEL for 5 s at a standstill (owner).
- 2026-11-15: Q5 -- feedback is the rev check in neutral plus the logged flag byte;
  no dash light, so no output is written (owner).

- 2027-01-01: replaces Q2 -- a soft torque cap at 200 that fades from 3600 to 4400 rpm, not a 4000 rpm fuel cut (owner).

## Scope additions

## Objections
