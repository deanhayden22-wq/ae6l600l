# Live timing: change ignition timing while the engine runs

**State 2027-01-02:** built on 20.19g as a separate file, emulated, not flashed. Parked use only until it has worked on the car.

- Build: `python3 scripts/patchbuild/live_timing.py --gates`
- Laptop program: `scripts/liveview/live_timing.py`
- Proof: `python3 scripts/trace/emu_live_timing.py`, tests T1 to T9 below; gate 8 in `scripts/patch_emulate.py`
- sha256 of the bin: `def2495182fbf25b77ec91baf2dcf7a0d360279483791bb40d6371ae96e5234d`

## The rule

- 306 one-byte timing changes sit in spare RAM at `0xFFFFBA00`, one for each cell of the base timing maps (18 rpm rows, 17 load columns,
  0.3516 degrees per step, 0 = no change).
- The change is looked up like the maps themselves and added to all four base timing maps: Primary and Reference, Cruise and Non-Cruise.
- It counts only while the 32-bit word at `0xFFFFB9F0` is exactly `0x4C54A55A`. Anything else is off.
- It is held between **-10 and +2 degrees** by numbers in the ROM. The laptop cannot pass them.
- The last change stays until key-off. The ECU zeroes this RAM at every start, so every start is the flashed tune.
- The ECU writes two things back: the change in use (`0xFFFFB9F4`, float) and a version word (`0xFFFFB9F8`, `LT` and the two limits).

The limits and "stays until key-off" are the recommended choices, used because no other was named. Both are easy to change:
`LIMIT_UP` and `LIMIT_DOWN` are two numbers in the build script.

## How it hooks in

The base timing routine `0x04004A` loads the address of the table lookup once, from the literal at `0x04035C`
(`040170: mov.l @(0x04035C),r14`), and calls it four times per pass, record `0x0AE31C` first. The literal now points at new code at
`0x0F1400`. That code works out the change on the first of the four calls, then does the stock lookup and adds it each time.
The valet build uses other addresses, so the two can be combined later.

The routine belongs to the crank task (`0x04AA58` is its only caller). With the engine off nothing runs, so the version word is 0 until the engine
turns. The laptop program says so and waits.

## What the emulator showed

| Test | Result |
|---|---|
| T1 all zeros, or switched off with random bytes in the table | 400 engine states, the same as 20.19g bit for bit. The patch writes 8 bytes of its own and nothing else |
| T2 random bytes in the whole spare block | 2,800 map values, change from -10.000 to +2.000 degrees |
| T3 a write cut off at eight points | each cell is old or new, never something else; always inside the limits |
| T4 a restart, and every one-bit error in the switch word | change 0 |
| T5 pedal pressed / idling | final base timing moves by the change in 80 of 80 states / does not move for -2 degrees in 80 of 80 |
| T6 size | 181 bytes differ from 20.19g, 4 of them the checksum. 85 more instructions per pass when off, 375 when on. No deeper stack |
| T7, T8, T9 the laptop program | sends what it says, compares, switches off; refuses another ROM and a moving car; notices a restart and a lost write |

**At idle a small change does not reach the engine.** With the pedal released the ECU uses its own idle timing (11.99 degrees warm), which is
below the map (about 18 there). To see a change, hold about 2500 rpm with the pedal. `compare` needs that.

## Can anything else write these bytes?

The searches and emulator runs of item 472 had left 4,126 memory instructions with a computed address that no run had reached
(1,239 of them writes). They were settled on 2027-01-02 by following every address through all 5,095 functions:

- Writes: a program bounded most of them. What it could not bound, in 53 functions, was read by hand. None can reach the change table in normal
  running. What can is start-up clearing, the start-up RAM tests, the reflash code and the scan-tool write command itself, which is
  how the laptop gets in.
- Reads: about 306 are not individually bounded. A read cannot change a byte.
- No 32-bit word anywhere in the ROM is an address inside the spare block, so no pointer list can lead there.
- **One place was worth moving the table for.** The scan-tool CAN message layer has a buffer number that is a byte. If it were ever wrong, the
  layer could write up to `0xFFFFB8DE`. 400 runs of random traffic through the ROM's own code (about 160,000 events) never made it
  wrong. The table was planned at `0xFFFFB800`; it is now at `0xFFFFBA00`, out of its reach.

Limits of that: it is analysis plus one parked test on the car, in which all 1,984 bytes stayed as written through idling and three revs.
The same check after a drive (`ram_test.py drive`) has not been run.

## On the car, 2027-01-02, with plain 20.19g

`ram_test.py parked`: every line PASS. One cell takes 42 ms (slowest 45), a whole table 1,391 ms (slowest 1,392). CAN answered 40 of 40
reads between the writes, so logging goes on. `keep_test.py`: the four test bytes were still there after the first key-off.

## First visit

Parked, no driving with live changes.

1. `py scripts/liveview/ram_test.py kept`, still on 20.19g. Go on only if it says PASS.
2. Flash the live timing bin. Keep the 20.19g file at hand.
3. Key on, engine off: `py scripts/liveview/live_timing.py`. It should say that the cable works and ask for the engine.
4. Start and idle. It should find the ROM, allow -10 to +2, and show a change of +0.00.
5. Warm, handbrake on, out of gear: `all -2`. It should answer 306 cells at -2.11.
6. Hold about 2500 rpm and type `compare`. It should say PASS with the logged timing about 2 degrees lower.
7. `off`, then `quit`. Flash 20.19g again before driving.
