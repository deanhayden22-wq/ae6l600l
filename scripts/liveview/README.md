# Live view

Gauges, live position on any ROM table, and CSV recording, from the car
through the Tactrix OpenPort 2.0 over CAN. **Logging is read-only**: over CAN
it only sends SSM 0xA8 (read addresses) and 0xAA (ECU info).

The one thing the page can write is the three **ECU adjustments**, over K-line, and
only when you press Set: timing retard (0-5 degrees) and idle speed adjust
with the A/C off and on (-100 to +300 rpm). These are the same three settings
RomRaider's Global Adjustment writes.

## Run it

One-time, build the 32-bit cable bridge (uses the .NET compiler built into
Windows):

```powershell
.\scripts\liveview\build_bridge.ps1
```

In the car (cable plugged in, ignition on):

```powershell
python scripts\liveview\liveview.py --live
```

At the desk, play back a recorded log at real time:

```powershell
python scripts\liveview\liveview.py --replay "logs\12-9 20.19e\12-9 20.19e.csv" --start 600 --loop
```

Then open http://127.0.0.1:8765. Stop with Ctrl+C.

Options: `--speed 2` (replay faster), `--start <seconds>`, `--loop`,
`--rom <bin>` (default: newest `rom/AE5L600L 20g rev *.bin`), `--port`.

## The page

- **Channels ▾**: searchable, grouped picker. What you tick is exactly what
  gets read from the ECU and what gets recorded. It shows the address count
  and how many requests per sample (84 addresses fit in one request; more
  requests means a lower sample rate). The selection is saved in
  `selection.json` here (not tracked). The default is your current
  `logs/logcfg.txt` set.
- **Table**: any of the ~120 ROM tables whose axes map to a live channel.
  The current cell is outlined, and an orange dot plus a short trail show
  where you sit between breakpoints. If an axis channel isn't picked, the
  page offers to add it. **Reload ROM** re-reads the bin after you save in
  EcuFlash.
- **Tiles**: value, 30-second sparkline and min/max for each picked channel.
  FBKC < 0, KNOCK_FLAG = 1, FLKC < 0 and IAM < 1 get a red outline and a
  label.
- **ECU adjustments** (live mode only): read the three settings from the
  ECU, pick a value from the list (no free typing), and press Set. A confirm
  box comes up before every write. After each write the server reads the
  value back and shows what the ECU actually holds; a non-zero value is shown
  in orange. "Reset all to 0" puts all three back to neutral.
- **Record**: writes the picked channels to `logs/liveview/liveview_<date>.csv`
  (`sample,time,<channels>`), the same column names as the combined logs.
  Channels can't be changed while recording.

## Where the channel list comes from

`catalog.py` merges three sources. If two use the same name, the earlier one wins:

1. **`logs/logcfg.txt`**: same ids and scaling as the SD-card logger, so the
   names match every analysis script. `wbo2` is the OpenPort's analog input,
   which isn't readable over CAN, so it's listed as not supported.
2. **Derived**: `load`, `mrp`, `IDC`, `correction` with the formulas from
   `scripts/combine_logs.py`, plus `load_ecu` (the load the ECU looks tables up
   with, `scripts/ecu_load.py`; load-axis tables follow this one, and a replay
   uses the bin `logs/rom_rev_map.csv` names) and `MAP_rel` (MAP − 14.696, the unit some
   table axes use). Live `correction` is only the closed-loop part
   (AFC + AFL when CL/OL = 8), because wbo2 isn't available.
3. **RomRaider's logger definition**
   (`Documents/Definitions/RomRaider/logger_STD_EN_v370.xml`): standard
   parameters (P), switches (S), and extended parameters (E) that list an
   address for this ECU ID.

**Which ones this ECU supports comes from the ROM**, not a guess. The CAN
0xAA handler (0x09A500) replies with the 104 bytes at 0x0D97ED. Bytes 3–7
are the ECU ID (`8A12587007`), and from byte 8 on are the capability bits
RomRaider's `ecubyteindex`/`ecubit` point at. For switches, the bit is the
switch's own `bit` (that's how RomRaider's `LoggerDefinitionHandler` reads
it). In 20.19e: 655 entries, 198 supported.

The category groups for RomRaider entries are keyword matches on the
parameter name (`CATEGORY_RULES` in `catalog.py`). They're for finding
things only, not a claim about what a parameter does.

## ECU adjustments, in detail

Why K-line: over CAN this ECU accepts only "reset ECU" (0x60). The K-line
serial path accepts these writes. See `docs/ssm-writable-settings.md`.

| setting | SSM address | raw byte | effect (from the ROM) |
|---|---|---|---|
| Timing retard | 0x6F | degrees, 0-5 | float RAM 0xFFFF8F04; consumer 0x041DAA clamps to 0..5 and removes it from total timing. **Only applies while the accelerator is pressed**: it is zeroed while 0xFFFF85D7 = 1 (accelerator released for 3 passes; corrections items 120 and 134) |
| Idle adjust, A/C off | 0x70 | (rpm + 3200) / 25 | RAM 0xFFFF36BA; consumer 0x0517AE: rpm = raw*25 - 3200, clamped -100..+300 |
| Idle adjust, A/C on | 0x71 | (rpm + 3200) / 25 | RAM 0xFFFF36BC; same consumer |

Two separate guards on what can be written:
- `kline.py` only builds frames for those three addresses and only for the
  values in its lists.
- `j2534_bridge.exe` checks every K-line frame itself (`KlineAllowed`):
  well-formed, addressed to the ECU, and only 0xA8 reads of, or 0xB8
  writes to, 0x6F / 0x70 / 0x71, plus the frames of `keep_test.py`, `ram_test.py` and `live_timing.py` below.
  Anything else is refused before it reaches the cable. Tested offline: reset (0x60), other RAM writes, other block writes (0xB0),
  reads of other addresses and bad checksums are all refused.

The K-line setup copies RomRaider's `J2534ConnectionISO9141`: ISO9141 at
4800 baud with the driver checksum off, P1_MAX=1, P3_MIN=1, P4_MIN=0,
loopback on, 8 data bits, no parity, pass-all filter. If the cable can't
open K-line while CAN is open, the server closes CAN, does the write and
read-back, then reopens CAN (logging pauses briefly). The status message
says which happened ("alongside CAN" or "switching off CAN").

Values live in ECU RAM, so they are expected to clear at key-off. Not
confirmed yet.

## Files

| file | what |
|---|---|
| `liveview.py` | server: sources (live / replay), selection, recording, HTTP + event stream |
| `catalog.py` | channel catalog, support flags from ROM, request packing (`Plan`) |
| `channels.py` | `logcfg.txt` parser and RPN scaling |
| `kline.py` | the three adjustments: allowed values, scaling, K-line frames |
| `j2534_bridge.cs` | 32-bit J2534 helper (op20pt32.dll is 32-bit only; Python here is 64-bit); CAN reads, K-line with its own write allow-list |
| `keep_test.py` | one-off test, run from a terminal: does the ECU's kept memory survive key-off? Writes four fixed bytes to 0xFFFF3FE4 over K-line with the engine off, and reads them back later. Checked by `scripts/trace/emu_keep_test.py`, first read passed on the car 2027-01-02 |
| `ram_test.py` | one-off test, run from a terminal, before any patch uses RAM: is the spare block 0xFFFFB740..BEFF really unused with the engine running, does writing it over K-line work (single cells, a whole 306-byte table, damaged messages), can CAN logging go on meanwhile, and does anything touch the unused kept memory. Writes only that spare block. Checked by `scripts/trace/emu_ram_test.py`, `parked` passed on the car 2027-01-02: one cell takes 42 ms, a whole table 1.39 s, CAN logging goes on meanwhile; `drive` and `kept` not run yet |
| `live_timing.py` | changes ignition timing while the engine runs, one typed command per line. Needs the live timing ROM (`docs/plans/live-timing.md`) and refuses any other. Parked use only for now. Same writes as `ram_test.py`, so the bridge does not change. Checked by `scripts/trace/emu_live_timing.py`, not tried with a cable |
| `build_bridge.ps1` | builds `j2534_bridge.exe` (not tracked) |
| `static/index.html` | the page |

## Known limits

- **Not tested on the car yet.** The bridge builds and loads the Tactrix
  driver; with no cable it stops at "PassThruOpen: no devices available",
  the same message RomRaider gives. The CAN details (IDs 0x7E0/0x7E8,
  500 kbit/s, padded ISO-TP, flow-control filter) follow RomRaider's CAN
  SSM code and the ECU's 0xA8 handler, but haven't been seen working end
  to end.
- The sample rate over USB is unknown until it's tried. The SD logger does
  25 Hz with the logcfg set.
- The adjustments were tested against a stand-in for the cable that answers
  like the ECU (read, set, reset, bad values refused, and the close-CAN
  fallback). The real K-line link hasn't been tried. Whether the OpenPort
  can run K-line and CAN at the same time is unknown; the fallback covers
  either case.
