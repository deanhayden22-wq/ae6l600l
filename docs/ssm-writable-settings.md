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

Not found: where SCI0's baud rate is set. There's no literal 0xFFFFF001
anywhere in the code. The startup at 0x00B34C only writes the mode registers
of SCI0–4. Not needed for the conclusion. The ROM can't show the board
wiring (SCI0 → OBD pin 7), but the frame format, addresses and echo check
are the SSM K-line protocol.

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
  case. INFERRED: this is a write of any RAM bytes. Weakest link: I didn't
  trace the final copy loop to its end.
- **K-line works on this car.** Dean confirmed (2026-12-11) that RomRaider's
  idle and timing adjustments worked on this car. CAN can't take those
  writes, so they went over K-line. The ROM-side path is traced in the
  follow-up section below.

---

## 3. The 32 writable settings

"Setting #" is the 3-byte number a scan tool sends. 29 of the 32 settings
have no name in `logger_STD_EN_v370.xml`.

### Named, and understood

| Setting # | What it is | What the write does | Who uses it | Evidence |
|---|---|---|---|---|
| 0x60 | **Reset ECU** (clears learning) | byte → RAM 0xFFFF36BE | read as a word by 0x02C274, 0x047948, 0x047C40 (task10 CL/OL gate), 0x048738 | OBSERVED (RomRaider uses it, CAN allows it) |
| 0x6F | **Global timing retard** | byte → float RAM 0xFFFF8F04 | 0x041DAA: clamps it to **0–5°**, filters it, writes it to 0xFFFF8038; forces it to 0 when 0xFFFF85D7 ≠ 0 | OBSERVED (5.0 cap from 0x041DF8) |
| 0x70 | **Idle speed adjust, A/C off** | byte → RAM 0xFFFF36BA | 0x0517AE: rpm = byte × 25 − 3200, clamped −100…+300, chosen by the A/C flag 0xFFFF5BE3, result → 0xFFFF8960/8964 | OBSERVED (constants at 0x0519D8–E8 match the logger def) |
| 0x71 | **Idle speed adjust, A/C on** | byte → RAM 0xFFFF36BC | same routine as 0x70 | OBSERVED |

### The dealer test-mode block (0xFFFF8F04–8F24)

| Setting # | RAM byte | What it is | Evidence |
|---|---|---|---|
| 0x18B | 8F12 | **Unlock key.** Writing **90 (0x5A)** sets 0xFFFF8F24 = 1. It drops back to 0 after 6 cycles of any other value (0x05E99E). | OBSERVED |
| 0x194 | 8F13 | **Idle speed override.** Target rpm = byte × 25. Used only when the unlock is on **and** 8F22 bit 4 is set (0x0517AE). | OBSERVED |
| 0x18A | 8F22 | Test switches. Bits 7 and 6 → fuel pump routine 0x04BA30. Bit 5 → ECT warm-up routine 0x03F374. Bit 4 → idle override (above) and decel fuel-cut routine 0x03B3E8. Default 0. | OBSERVED (who reads); INFERRED (that these are forced-output tests) |
| 0x190 | 8F23 | Six test switches, bits 7–2, all read together by 0x03CBBE. Acts only when 0xFFFF85D7 = 1 **and** the unlock is on. Default 0. | OBSERVED (gating); UNKNOWN (which six outputs) |
| 0x089 | 8F1D | Switches. Bit 7 → fuel pump 0x04BA30. Bit 6 → 0x0272E6. Bit 5 → 0x058ACC. Bit 4 → task 0x011F18. Bit 1 → MAF check 0x027972. Default 0xFE. | OBSERVED (who reads); UNKNOWN (meaning) |
| 0x08A | 8F1E | Bit 2 → 0x01383C. Bit 0 → 0x05A4A6. Default 0xFF. | OBSERVED / UNKNOWN |
| 0x18D | 8F21 | Bit 7 → 0x05A4A6. Bit 6 → 0x059B42. Bit 5 → MAF check 0x027ABE. Bit 2 → 0x03E358. Bit 1 → 0x03E550. Default 0xB9. | OBSERVED / UNKNOWN |
| 0x188 | 8F1F | Only bit 0 is checked, and nothing calls that check. | OBSERVED: no effect |
| 0x18F | 8F20 | Only bit 7 is checked, and nothing calls that check. | OBSERVED: no effect |

Defaults come from the init routine at 0x05E96C.

**INFERRED:** this whole block is Subaru's dealer "active test / forced
operation" mode. You unlock it with 0x5A, then switch individual outputs.
Weakest link: 0xFFFF85D7. Its writer isn't found yet. Active tests need it
= 1, while the timing retard needs it = 0. **Hunch:** it means "engine not
running". Cheapest check: log 0xFF85D7 with the engine off and then running.

### Other writable settings, meaning not traced

| Setting # | Write does | Read by | Evidence |
|---|---|---|---|
| 0x000 | byte → 8F0B | 0x05F62A (inside the serial comms code) | UNKNOWN; likely comms-related |
| 0x083 | byte → 8F11 | no reader found by direct address | UNKNOWN |
| 0x0E0 | converted byte → word 8F0C | 0x05DF04 | UNKNOWN |
| 0x0E1 | calls 0x04E876 with the byte | same code area that reads 840D (0x1B2) | UNKNOWN |
| 0x0E2 / 0x0E3 / 0x0E4 | bytes → 8F0E / 8F0F / 8F10 | read as a set of three by 0x04CD40 and 0x04D904 (init-style code) | UNKNOWN |
| 0x0E8 | converted byte → word 36B8 | 0x02DA6C, 0x047948, 0x09F2A8 | UNKNOWN |
| 0x120 | bit 1 → sets 0xFFFF7235 = 1; bit 0 → sets 0xFFFF7234 = 1 and 0xFFFF7236 = 0xAA, or calls 0x02E35A | logger def names byte 0x120 as relay/idle switch bits (ETC motor relay, injector driver relay) | OBSERVED (writes); UNKNOWN (meaning) |
| 0x191 | byte → 8F08 | 0x02FFA2, 0x03152A, 0x05E69C. Repo label "cl_readiness_A_input" (label not re-verified) | lead only |
| 0x192 | byte → 8F09 | no reader found | UNKNOWN |
| 0x198 | → routine 0x05AA30 → byte 8E94 | 0x05A980 | UNKNOWN |
| 0x1B2 | byte → 840D | 0x04E982 | UNKNOWN |
| 0x274 | byte → 8F14 | no reader found | UNKNOWN |
| 0x2A3 | byte → 8F15 | 0x06EDCA | UNKNOWN |
| 0x2B5 | byte → 8F16 | 0x02B342, 0x03F01A, 0x03F374 (ECT warm-up) | UNKNOWN |
| 0x0DD / 0x0DE / 0x0DF | **routine does nothing** | n/a | OBSERVED: no effect |

"No reader found" means no direct address load was found. A routine could
still reach the byte through a base pointer plus offset, so that isn't proof
the byte is unused.

---

## 4. What this means for live tuning

- **Without ROM changes, over CAN:** reset ECU, and nothing else.
- **Without ROM changes, over K-line:** the timing
  retard (0–5°) and idle offset (−100…+300 rpm), the idle override, and the
  dealer test switches. Possibly any RAM byte through 0xB0, but RAM the ECU
  recalculates every cycle gets overwritten straight away.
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
