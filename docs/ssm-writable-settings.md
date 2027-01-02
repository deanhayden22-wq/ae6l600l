# AE5L600L — settings the ECU lets a scan tool write

Companion to [`ssm-read-patch.md`](ssm-read-patch.md), which covers reads.
This doc covers SSM **writes**: which settings are writable, over which link,
and what each one changes.

Mapped 2026-12-11 from `rom/AE5L600L 20g rev 20.19e.bin`. The write handlers,
the write routines and the routine table are **byte-identical in stock
`ae5l600l.bin` and every rev 20.8 → 20.19e**, so nothing here is tune-specific.

Evidence tags: **OBSERVED** = read from ROM bytes / RomRaider code, with the
address. **INFERRED** = follows from observed code, weakest link named.
**UNKNOWN** = routine found, meaning not traced.

---

## 1. The big finding: over CAN, only "reset ECU" is accepted

Your cable talks to this ECU over CAN (RomRaider setting: SSM over ISO15765).

- **CAN write handler, 0x09A628 (OBSERVED).** Takes a write-single (0xB8)
  request: 3-byte setting number + 1 data byte. It checks the number is under
  848, then checks it against a list at 0x09CA0C that has **one entry: 0x60**.
  Anything else gets the "conditions not correct" reply (0x22).
- **0x60 is RomRaider's "Reset ECU" (OBSERVED).** RomRaider's CAN protocol
  class has `resetAddress = 00 00 60`, sent as a 0xB8 write, expecting 0x40
  back.
- **There is no CAN block-write (0xB0) handler** (OBSERVED: no 0xB0 command
  byte in the CAN code). RomRaider agrees: its CAN class throws
  "Write memory command is not supported on CAN".

So over CAN, RomRaider's Global Adjustment (timing retard / idle up) should
be refused by this ECU. If those adjustments ever worked for you, it was
either a different connection (below) or a different car.

### Follow-up dig (2026-12-11), after Dean said it has worked before

- **Both CAN service tables send 0xB8 to this same handler (OBSERVED).** The
  table at 0x09B778 (used from 0x09CC10) has services 01–0A, 10, 27, 28, 31,
  34, 35, 37, 85, A8, AA, B6, B7, B8. The table at 0x09B88C (used from
  0x09CB3C) is a shorter set that also has B8. Every B8 entry points to
  0x09A628. There is no second CAN write route.
- **The other unusual CAN services aren't writes (OBSERVED, skimmed).** 0xAA
  reads from a fixed table at 0x065EF4. 0xB6 only checks for 0x84 and
  replies. 0x85 replies 0xC5 (DTC-setting control).
- **The handler and allow-list are identical in every ROM on disk (OBSERVED):**
  stock `ae5l600l.bin`, all 20.x revs, and `13 20g Base rev 25 e garn.hex`.
  No ROM in the repo has ever allowed 0x6F/0x70/0x71 over CAN.
- **What RomRaider sends (OBSERVED, from javap of `SSMGlobalAdjustManager`):**
  P239/P240/P241 → `sendAddressWrites` → 0xB8 to 0x00006F / 0x000070 /
  0x000071, the same over either link.
- **RomRaider's log on this PC (`~/.RomRaider/rr_system.log`, from
  2025-06-15):** not one successful car connection. Every attempt is either
  "no devices available" (cable not seen) or the Bluetooth COM3 fallback.
  There is no Global Adjustment attempt in it. So the times it worked aren't
  recorded on this PC.
- **COM3 is a Bluetooth serial link (OBSERVED),** not a K-line cable. The
  OpenPort shows up as USB VID_0403 / PID_CC4D.

**Conclusion.** On this ECU's code, only the serial (K-line) path takes the
idle and timing writes. Dean confirmed it worked on this car, so it was over
K-line.

### Serial path traced end to end (2026-12-11), all OBSERVED in ROM bytes

1. **Serial channel 0 receive, 0x05EC76:** reads SCI0's receive register
   (0xFFFFF005) into 0xFFFF8F2C, clears the receive flag and checks the error
   flags. While the ECU is transmitting, it compares each received byte with
   the byte it just sent. That's echo checking, which only makes sense on a
   **single-wire, half-duplex bus like K-line**.
2. **Frame assembly, 0x05ED62:** bytes are stored at 0xFFFF8F3D onward with a
   running checksum. When the frame is complete (length byte + 4), it checks
   the checksum and that byte 0 = **0x80** (SSM header), byte 1 = **0x10**
   (ECU address), and byte 2 = the expected tester address at 0xFFFF904E. That
   address is set to **0xF0** (or 0xF2) at 0x05F7BE / 0x05F7C8. 0xF0 is what
   RomRaider sends.
3. **Command dispatch, 0x05F08C (base 0xFFFF8F34):** command byte = frame byte
   4. 0xB8 goes to 0x05F25A: setting number from frame bytes 5–7, rejected only
   if it's 848 or more. It replies 0xF8 and sets the "write pending" flag 0x0400
   in 0xFFFF9048.
4. **Action dispatch, 0x05F316:** flag 0x0400 → **0x05F4BE**. That takes the
   setting number from frame bytes 6–7 and the data from frame byte 8, then
   calls the writer at 0x05F758. The writer looks the number up in the routine
   table at 0x064F7C and calls that write routine. **No allow-list anywhere on
   this path.**

**Baud rate (found 2026-12-11, see setting 0x198 below):** set at
0x05A97C, which writes SCI0's bit-rate register (0xFFFFF001) through a base
register (r13 = 0xFFFFF000), which is why no literal 0xFFFFF001 exists.
Normal value 129 (0x05A9CA/0x05A9CE); 59 when setting 0x198 is 90. The ROM
can't show the board wiring (SCI0 → OBD pin 7), but the frame format,
addresses and echo check are the SSM K-line protocol.

**Tests that settle it (car on):**
1. RomRaider logger, transport **ISO9141** through the OpenPort, Global
   Adjustment → retard 1°. If it's accepted, K-line is the route.
2. Same on ISO15765 (CAN): expect a refusal. The ECU's reply is 7F B8 22.

## 2. The older serial (K-line) path accepts much more

A second command parser at **0x05F0D0** (OBSERVED) handles the same SSM
commands: 0xA0, 0xA8, 0xB0, 0xB8, 0xBF, 0x9F.

- **0xB8 write-single (0x05F25A):** checks only "number under 848". There is
  **no allow-list**. It then calls the same write routines as the CAN path
  (via 0x05F75A, which indexes the routine table at 0x064F7C). OBSERVED.
- **0xB0 write-block (0x05F1EC):** if the address high byte is 0xFx, it forms
  a 0xFF______ RAM address and stores it. No range check is visible in this
  parser, but 0x05F62A checks it later. OBSERVED (2026-12-30, corrections item
  283): it writes RAM bytes in 0xFFFF3FE4..0xFFFFBF9F; most of
  0xFFFF2000..0xFFFF3FE3 is read-only.
  The bytes are stored **four at a time while the reply goes out**, not when the
  message arrives: if the reply stops halfway, so does the write. A message that
  arrives damaged or cut off stores nothing. EMULATED on 20.19g (2027-01-02),
  `scripts/trace/emu_ram_test.py` F1 to F3.
- **K-line works on this car.** Dean confirmed (2026-12-11) that RomRaider's
  idle and timing adjustments worked on this car. CAN can't take those
  writes, so they went over K-line. The ROM-side path is traced in the
  follow-up section below.

---

## 3. The 32 writable settings

"Setting #" is the 3-byte number a scan tool sends. 29 of the 32 settings
have no name in `logger_STD_EN_v370.xml`. All 32 were traced on 2026-12-11
(corrections item 134).

### Named, and understood

| Setting # | What it is | What the write does | Who uses it | Evidence |
|---|---|---|---|---|
| 0x60 | **Reset learned values at next start** | byte → high byte of word 0xFFFF36BE (backup RAM; boot leaves it 0xAA55) | writing 0x40 makes the word 0x4055; at the next start 0x047C40 compares it with 0x4055 (0x047DA0, word at 0x047EF6) and calls the big init 0x048732, which re-initialises learned values; 0x05D032 then writes 0xAA55 back. Other values: next start treats backup RAM as invalid (INFERRED, boot order not traced) | OBSERVED (the 0x4055 test); INFERRED (exactly what is cleared) |
| 0x6F | **Global timing retard** | byte → float RAM 0xFFFF8F04 | 0x041DAA: clamps it to **0–5°**, filters it, writes it to 0xFFFF8038; forces it to 0 when 0xFFFF85D7 ≠ 0 | OBSERVED (5.0 cap from 0x041DF8) |
| 0x70 | **Idle speed adjust, A/C off** | byte → RAM 0xFFFF36BA | 0x0517AE: rpm = byte × 25 − 3200, clamped −100…+300, chosen by the A/C flag 0xFFFF5BE3, result → 0xFFFF8960/8964 | OBSERVED (constants at 0x0519D8–E8 match the logger def) |
| 0x71 | **Idle speed adjust, A/C on** | byte → RAM 0xFFFF36BC | same routine as 0x70 | OBSERVED |

### How the test and self-test switches are gated

Three flags decide when the switches below act. All OBSERVED from bytes
(analysis file: `disassembly/analysis/ssm_writable_settings_trace_2026-12-11.txt`).

- **0xFFFF8F24 = test mode unlocked.** Set to 1 when setting 0x18B (byte
  8F12) is 90 (0x5A) (0x05E9B0); 8F12 is cleared every pass, so the key must
  be re-sent; test mode drops after 6 passes without it (passes are 512 ms apart, so
  about 3.6 s after one unlock; item 316). Outside test mode
  the same task zeroes 8F08, 8F09, 8F14, 8F22 and 8F23 every pass (0x05EA08).
- **0xFFFF85D7 = accelerator released** (CORRECTS the earlier "engine not
  running" hunch). Written at 0x04FC4A (`mov.b r0,@(83,gbr)`, GBR = 0xFFFF8584).
  It becomes 1 once a pedal-driven figure (0xFFFF8584, from 2-D table 0xAF2D4,
  0 only at 0 %) has been below 0.001 for 3 passes ([0xC30B0] = 3). INFERRED
  weakest link: that the 0–100 % axis input 0xFFFF8574 is the pedal. This is
  why the SSM timing retard (0x6F) is zeroed while 85D7 ≠ 0: it only applies
  with the foot on the pedal.
- **0xFFFF96A8 = engine stopped, self-test allowed.** Set at 0x06F220 only
  when byte 65A9 = 1, RPM (0xFFFF6624) is within ±0.2 of 0, and byte
  0xFFFF36F4 = 0xFF. 36F4 is the trouble-code mode: 0 normal, 0xFF with the
  test-mode connector plugged in (byte 65AD = 1), 0xA5 while setting 0x0E8 is
  0xA5 (corrections item 374).

The switches split into two families:

- **8F1D, 8F1E, 8F21: per-output enables for a stopped-engine self-test.**
  Act only when 96A8 = 1. They do **not** need the 0x5A unlock. Most are on by
  default.
- **8F22, 8F23: scan-tool tests.** Need the unlock (8F24 = 1), and most also
  need 85D7 = 1 (foot off).

"Tick" = one run of the routine (task rate not traced).

| Setting # | Byte, bit | What it does | Evidence |
|---|---|---|---|
| 0x089 | 8F1D b7 | Fuel pump duty self-test: 0 → 33 → 100 % in 47-tick steps (0x04BACA, counter 0xFFFF8372; duty map 0x04B9A2; output to peripheral 0xFFFFF594 at 0x0080EA). Default on. | OBSERVED (duty path); "fuel pump" INFERRED |
| 0x089 | 8F1D b6 | Toggles a 0/1 duty output (0xFFFF69F0 → timer duty 0xFFFF4420) every 46 ticks (0x027426). Default on. | OBSERVED; actuator UNKNOWN |
| 0x089 | 8F1D b5 | Steps a 3-level output 0xFFFF8E06 (0/1/2) every 46 ticks (0x058B8C). Default on. | OBSERVED; radiator fan INFERRED (pin not traced) |
| 0x089 | 8F1D b4 | Toggles port 0xFFFFF75E bit 6 every 31 ticks (0x011F74 → port helper 0x00E6E4). Normally on with the A/C request (0xFFFF5BE3) above 725 rpm. Default on. | OBSERVED; A/C compressor relay INFERRED |
| 0x089 | 8F1D b1 | Toggles port 0xFFFFF74E bit 15 every 12 ticks (0x0279C6). Default on. | OBSERVED; identity UNKNOWN |
| 0x089 | 8F1D b0 | Nothing calls its check. | OBSERVED: no effect |
| 0x08A | 8F1E b2 | Wastegate duty self-test: 0 % / 100 % every 23 ticks (0x0138C4; 100.0 → 0xFFFF5C98 at 0x0138F8), only if 0xFFFF5D17 ≠ 0. Default on. | OBSERVED (duty writes); wastegate INFERRED (same routine reads the Initial/Max WG Duty descriptors) |
| 0x08A | 8F1E b0 | Toggles output 0xFFFF8E7F every 46 ticks (0x05A666). Default on. | OBSERVED; identity UNKNOWN |
| 0x08A | 8F1E b3 | Nothing calls its check. | OBSERVED: no effect |
| 0x18D | 8F21 b7 | Same as 8F1E b0 for the second output 0xFFFF8E80. Default on. | OBSERVED; identity UNKNOWN |
| 0x18D | 8F21 b6 | One-shot: byte 8E47 = 1 for up to 313 ticks ([0xD93B6]), then latched in 0xFFFF3668 so it doesn't repeat; turns both 8E7F and 8E80 on. Default off. | OBSERVED |
| 0x18D | 8F21 b5 | Toggles port 0xFFFFF75E bit 3 every 12 ticks (0x027B32). Normally on when in boost (baro − MAP ≤ −50). Default on. | OBSERVED; identity UNKNOWN |
| 0x18D | 8F21 b2 | Toggles port 0xFFFFF74E bit 14, 23 on / 23 off (0x03E3FE). Default off. | OBSERVED; identity UNKNOWN |
| 0x18D | 8F21 b1 | Toggles port 0xFFFFF75E bit 1, 23 on / 23 off (0x03E5B0). Default off. | OBSERVED; identity UNKNOWN |
| 0x18D | 8F21 b3 | Nothing calls its check. | OBSERVED: no effect |
| 0x18A | 8F22 b7 | **Fuel pump forced off** (duty 0). Needs 8F24 and 85D7 (0x04BAAC–0x04BABA → 0x04BBFC). | OBSERVED |
| 0x18A | 8F22 b6 | Fuel pump duty test (same 0/33/100 % pattern). Needs 8F24 and byte 65F6 = 1 (meaning UNKNOWN). | OBSERVED |
| 0x18A | 8F22 b5 | **Fixed ignition timing**: with 8F24, 85D7, ECT timing comp ≤ 0 and RPM < 2000 ([0xD2A08]), final timing is taken from float 0xFFFF7F1C, bypassing all corrections (0x03F470). | OBSERVED (branch); what 7F1C holds UNKNOWN |
| 0x18A | 8F22 b4 | Idle-rpm override (see 0x194) **and** decel fuel cut held off: 0x03B3E8 forces 0xFFFF7C9E = 0 (0x03B60C). | OBSERVED (writes); "fuel cut flag" INFERRED |
| 0x190 | 8F23 b7/b6/b5/b4 | **Single-injector cut test.** First set bit wins (else-if chain 0x03CC02–0x03CC2E) → 0xFFFF7D4C–7D50 → ORed into per-cylinder cut mask 0xFFFF7D80. Needs 85D7 and 8F24. | OBSERVED (data flow); "injector cut" INFERRED; cylinder order UNKNOWN |
| 0x190 | 8F23 b3/b2 | Read but the result is discarded. | OBSERVED: no effect |
| 0x188 | 8F1F | Only bit 0 has a check routine, and nothing calls it. | OBSERVED: no effect |
| 0x18F | 8F20 | Only bit 7 has a check routine, and nothing calls it. | OBSERVED: no effect |

Defaults come from the init routine at 0x05E96C: 8F1D = 0xFE, 8F1E = 0xFF,
8F1F = 0, 8F20 = 0, 8F21 = 0xB9, 8F22 = 0, 8F23 = 0.

**0x03F374 is not an "ECT warm-up routine"** (as this doc said before
2026-12-11). It lies inside 0x03F368, the final timing sum and clamp
(`ignition_timing_sum_and_clamp`, corrections items 104 and 125); its inputs
include the 0x8038 SSM retard and the 8F16 / 8F22 test overrides.

### The other settings

| Setting # | What it does | Evidence |
|---|---|---|
| 0x18B | Test-mode unlock key (see above). | OBSERVED |
| 0x194 | Idle-speed override: target = byte × 25 rpm, when 8F24 = 1 and 8F22 b4 is set (0x0517AE). | OBSERVED |
| 0x191 | **Fuel enrichment in test mode**: [0xFFFF7340] = clamp(1 + v/100, 1.0, 1.2) (0x02FFA2–0x02FFD8; 100.0 at 0x030180, 1.2 at 0x030188), applied to the commanded equivalence ratio and the per-cylinder values; also forces 0xFFFF7448 = 0, which drops closed-loop A/F feedback (0x03152A). Cleared every pass outside test mode. | OBSERVED (multiplier); "drops closed loop" INFERRED from the 7448 gate |
| 0x2B5 | **Ignition timing test override**, byte 8F16, never auto-cleared until the next boot. 1 = base timing fixed at [0xFFFF7EDC] = 12.0 (0x03F468; 12.0 at 0x03FB94) with the upper cap lifted to 69.65 and lower limit −20; 3 = an alternate base. Any value 1–239 also forces a cold-start monitor's enable off (0x02B646). | OBSERVED (branches, 12.0); degrees INFERRED |
| 0x2A3 | Writing 90 (0x5A) marks the learned cam reference of the crank/cam correlation monitor as not learned (0x06EDE0: the state word `0xFFFF24F0`, rewritten on every 8-tick pass while held; the reference words themselves are left) and blocks relearning while held. Without a learned reference the monitor's reference half can neither pass nor fail, so no pass is reported for P0016 / P0018; its edge-angle half (17..55°) still fails them. Released, it relearns at the next steady warm idle. Other values: no effect. | OBSERVED (control flow); emulated against a model, single reader, 2026-12-19 (`cam_correlation_monitor_trace.txt`, corrections items 206 and 140), which also settles P0016 / P0018 by the record numbers 117 / 116 |
| 0x0E8 | Only 0xA5 does anything: a trouble-code clear/inhibit mode (stored as byte + complement in backup-RAM word 0xFFFF36B8 via 0x0BE9A0). 0x02DA7A clears the code buffer and stored-code slots; 0x09F2BC/0x0A61F8 switch the code-setting path; at boot 0x047B1A treats it as "backup RAM invalid". | OBSERVED (the 0xA5 tests); what the alternate path 0x0A50A0 does UNKNOWN |
| 0x198 | **K-line baud rate.** 0x05A97C (when the value changes and the transmitter is idle): 90 (0x5A) → bit-rate register 59 and tester address 0xF2; any other value → 129 and 0xF0. Writing 90 drops the connection unless the tool follows the new rate. | OBSERVED (register writes); baud figures INFERRED (peripheral clock not read from the ROM) |
| 0x120 | Bit 1 → 0xFFFF7235 = 1; bit 0 → 0xFFFF7234 = 1 and 0xFFFF7236 = 0xAA. With all three set (value 0x03), 0x02E36C rewrites an 18-byte block (RAM 0xFFFF2004, three copies) to the ECU's non-volatile storage and reads it back. Bit 0 alone also fires a one-shot at 0x07C6A4. RomRaider's switch names for byte 0x120 describe its read-back, not writes. | OBSERVED (control flow); "non-volatile storage" INFERRED; block contents UNKNOWN |
| 0x000 | Byte 8F0B, boot default 0x04 (ROM byte 0x0D97EC in stock, 20.19c and 20.19e; corrected from 0x8C, item 803). Bit 2 is a read-protection flag for K-line memory reads of the program area (0x05F62A). No other bit is read. Not a tuning setting. | OBSERVED |
| 0x0E0, 0x0E1, 0x0E2–0x0E4, 0x1B2 | Feed a self-contained module at 0x04B000–0x04F400 that looks like the anti-theft (immobilizer) exchange. Not a tuning setting; not traced further on purpose. 0x1B2's byte has no reader outside that module's own bit updates. | INFERRED |
| 0x192, 0x274 | Bytes 8F09, 8F14: no consumer; zeroed every pass outside test mode. | OBSERVED: no effect (within scan coverage) |
| 0x083 | Byte 8F11: no consumer. | OBSERVED: no effect (within scan coverage) |
| 0x0DD, 0x0DE, 0x0DF | Write routines do nothing (0x05E7BA, 0x05E7BE return; 0x05E7C2 only touches its own stack frame). | OBSERVED: no effect |

"Within scan coverage": direct, base+offset and GBR-relative reads were
scanned; an `@(r0,Rn)` read with a computed r0 would not be found.

---

## 4. What this means for live tuning

- **Without ROM changes, over CAN:** reset ECU, and nothing else.
- **Without ROM changes, over K-line:** the timing retard (0–5°, applies
  only with the foot on the pedal) and idle offset (−100…+300 rpm) are the
  only tuning-style settings. With the 0x5A unlock you also get the idle
  override, a capped +20 % enrichment, a fixed-timing test, fuel pump and
  single-injector cut tests. These are workshop diagnostics, not tuning
  levers. 0x2B5 (timing override), 0x0E8 (trouble-code mode), 0x120
  (storage rewrite), 0x198 (baud) and 0x060 (learned-value reset) change
  behaviour beyond the current drive and should never be sent casually.
  Possibly any RAM byte through 0xB0, but RAM the ECU recalculates every
  cycle gets overwritten straight away.
- **Smallest ROM patch that opens CAN up:** the allow-list at 0x09CA0C has
  one entry and the loop count is hard-wired to 1 (0x09A712). Widening it is
  a tiny change. A real RAM-table tuning patch is still the bigger project
  (spare RAM, pointing table descriptors at RAM, init copy).

## Method

Everything here was decoded with `scripts/sh2e_disasm.py`. The one-off
search scripts were scratch files and **were not kept in the repo**. To
re-check a claim, disassemble the address it cites. The key starting points:

| What | Where |
|---|---|
| CAN service tables | 0x09B778 (full), 0x09B88C (short) |
| CAN 0xB8 write handler / allow-list check / allow-list | 0x09A628 / 0x09A710 / 0x09CA0C |
| Write routine table / read routine table / "do nothing" entry | 0x064F7C / 0x06423C / 0x05E76A |
| Write routines (all 32) | 0x05E764–0x05E8D4 |
| Serial receive / frame assembly / dispatch / action dispatch / write step | 0x05EC76 / 0x05ED62 / 0x05F08C / 0x05F316 / 0x05F4BE |
| Test-mode unlock / test-switch defaults / bit-check helpers | 0x05E99E / 0x05E96C / 0x05EA4E–0x05EB94 |

RomRaider side: `javap -c -p -constants` on `RomRaider.jar` classes
`com.romraider.io.protocol.ssm.iso15765.SSMProtocol` (resetAddress 00 00 60,
no block write on CAN) and
`com.romraider.logger.ecu.comms.globaladjust.SSMGlobalAdjustManager`
(P239/P240/P241 → 0xB8 writes).
