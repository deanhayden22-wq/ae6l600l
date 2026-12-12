# Live view

Gauges, live position on any ROM table, and CSV recording, from the car
through the Tactrix OpenPort 2.0 over CAN. **Read-only**: it only sends SSM
0xA8 (read addresses) and 0xAA (ECU info). Nothing is written to the ECU.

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
- **Record**: writes the picked channels to `logs/liveview/liveview_<date>.csv`
  (`sample,time,<channels>`), the same column names as the combined logs.
  Channels can't be changed while recording.

## Where the channel list comes from

`catalog.py` merges three sources. If two use the same name, the earlier one wins:

1. **`logs/logcfg.txt`**: same ids and scaling as the SD-card logger, so the
   names match every analysis script. `wbo2` is the OpenPort's analog input,
   which isn't readable over CAN, so it's listed as not supported.
2. **Derived**: `load`, `mrp`, `IDC`, `correction` with the formulas from
   `scripts/combine_logs.py`, plus `MAP_rel` (MAP − 14.696, the unit some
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

## Files

| file | what |
|---|---|
| `liveview.py` | server: sources (live / replay), selection, recording, HTTP + event stream |
| `catalog.py` | channel catalog, support flags from ROM, request packing (`Plan`) |
| `channels.py` | `logcfg.txt` parser and RPN scaling |
| `j2534_bridge.cs` | 32-bit J2534 helper (op20pt32.dll is 32-bit only; Python here is 64-bit) |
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
- K-line writes (idle and timing adjustments,
  `docs/ssm-writable-settings.md`) are not in here yet.
