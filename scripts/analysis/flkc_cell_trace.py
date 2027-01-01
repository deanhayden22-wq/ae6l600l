#!/usr/bin/env python3
"""
Reconstruct the FLKC grid CELL INDEX per log sample, and classify every FLKC
step as CELL TRAVERSAL or IN-CELL CHANGE (i.e. actual learning).

Why this matters
----------------
The FLKC grid is BUCKETED, not interpolated (docs/corrections.md item 41).
Axis values at 0xD2F0C (RPM) and 0xD2F28 (load) are band BOUNDARIES, so
6 + 4 boundaries give 7 x 5 = 35 cells, and every lookup reads exactly ONE cell.

Consequence: a uniform 0.25 step between consecutive samples is NOT evidence of
traversing a pre-learned map. 0.25 is exactly the Fine Correction Advance Value
(0xD2F48). Under a piecewise-constant map, traversal produces jumps of whatever
separates two adjacent cells -- arbitrary, not uniformly 0.25.

The discriminator is therefore: did the CELL INDEX change across the step?
  index changed  -> traversal (you moved to a different cell)
  index constant -> the cell's own stored value moved = LEARNING

Band selection replicates the ECU exactly (selector 0x0461D2):
  band = number of boundaries <= input
  and a DOWNWARD band change requires the input to fall a further `hyst` below
  the boundary (50 rpm at 0xD2F24, 0.02 load at 0xD2F38). Upward changes are
  immediate. cell = rpm_band * 5 + load_band.

The load band is picked with the ECU's load (scripts/ecu_load.py), not the log's
`load` column. The bin comes from logs/rom_rev_map.csv, or from --rom; if neither
names one the script stops. `--load log` reproduces the old behaviour.

Usage:
    python scripts/analysis/flkc_cell_trace.py "logs/8-14 weekend 20.19c/8-14 weekend 20.19c.csv"
    python scripts/analysis/flkc_cell_trace.py <csv> --rom "rom/AE5L600L 20g rev 20.19d.bin"
"""
import csv
import os
import struct
import sys

import numpy as np

REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(REPO, "scripts"))
import ecu_load  # noqa: E402

RPM_AXIS_ADDR, RPM_N = 0xD2F0C, 6
LOAD_AXIS_ADDR, LOAD_N = 0xD2F28, 4
RPM_HYST_ADDR = 0xD2F24
LOAD_HYST_ADDR = 0xD2F38


def read_cal(rom_path):
    with open(rom_path, "rb") as f:
        rom = f.read()
    g = lambda a: struct.unpack_from(">f", rom, a)[0]  # noqa: E731
    return {
        "rpm": [g(RPM_AXIS_ADDR + 4 * i) for i in range(RPM_N)],
        "load": [g(LOAD_AXIS_ADDR + 4 * i) for i in range(LOAD_N)],
        "rpm_hyst": g(RPM_HYST_ADDR),
        "load_hyst": g(LOAD_HYST_ADDR),
    }


def band(value, bounds, prev, hyst):
    """Replicate the ECU band selector, including downward-only hysteresis."""
    b = 0
    while b < len(bounds) and bounds[b] <= value:
        b += 1
    if prev is not None and b < prev:
        # falling: require value to be `hyst` below the boundary of the new band
        if not (b < len(bounds) and value < bounds[b] - hyst):
            b = min(b + 1, prev)
    return b


def main():
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv")
    ap.add_argument("--rom", help="bin the car was running (default: from logs/rom_rev_map.csv)")
    ap.add_argument("--load", choices=["ecu", "log"], default="ecu", help="which load picks the band")
    a = ap.parse_args()
    csv_path, rom_path = a.csv, a.rom
    if rom_path is None:
        rev = ecu_load.rev_for_log(csv_path)
        if rev is None:
            sys.exit("this log is not in logs/rom_rev_map.csv: pass --rom <the bin the car was running>")
        try:
            rom_path = str(ecu_load.bin_for_rev(rev))
        except ecu_load.NoEcuLoad as e:
            sys.exit(f"{e}: pass --rom <the bin the car was running>")
    cal = read_cal(rom_path)
    print(f"ROM : {os.path.basename(rom_path)}")
    print(f"  RPM  boundaries {cal['rpm']}   hyst {cal['rpm_hyst']}")
    print(f"  LOAD boundaries {cal['load']}  hyst {cal['load_hyst']}")
    print(f"LOG : {os.path.basename(csv_path)}")

    with open(csv_path, newline="", encoding="utf-8", errors="replace") as f:
        rows = list(csv.DictReader(f))

    def num(s):
        try:
            return float(s)
        except (TypeError, ValueError):
            return float("nan")
    names = rows[0] if rows else {}
    cols = {c: np.array([num(r.get(c)) for r in rows]) for c in
            ("RPM", "load", "FLKC", "MAP", "mrp", "ATM(psi)", "ECU_load", "seam", "time") if c in names}
    if "load" not in cols and {"MAF", "RPM"} <= set(names):       # raw logger file
        maf = np.array([num(r.get("MAF")) for r in rows])
        cols["load"] = maf * 60 / np.where(cols["RPM"] == 0, np.nan, cols["RPM"])
    lack = [c for c in ("RPM", "load", "FLKC") if c not in cols]
    if lack:
        sys.exit("log has no column(s): " + ", ".join(lack))
    if a.load == "log":
        loads, used, note = cols["load"], ecu_load.LOG, "asked for"
    else:
        loads, used, note = ecu_load.cell_load(cols, rom=rom_path, rate_hz=ecu_load.log_rate(cols.get("time")))
    print(f"LOAD: {used} ({note})\n")

    prpm = pload = None
    prev_cell = prev_flkc = None
    traversal = incell = 0
    incell_steps, traversal_steps = [], []
    n = 0
    for row, rpm, load, flkc in zip(rows, cols["RPM"].tolist(), loads.tolist(), cols["FLKC"].tolist()):
        if rpm != rpm or load != load or flkc != flkc:
            continue
        n += 1
        rb = band(rpm, cal["rpm"], prpm, cal["rpm_hyst"])
        lb = band(load, cal["load"], pload, cal["load_hyst"])
        prpm, pload = rb, lb
        cell = rb * 5 + lb
        if prev_cell is not None and flkc != prev_flkc:
            d = round(flkc - prev_flkc, 4)
            if cell != prev_cell:
                traversal += 1; traversal_steps.append(d)
            else:
                incell += 1
                incell_steps.append((row.get("time", "?"), rpm, load, cell, prev_flkc, flkc, d))
        prev_cell, prev_flkc = cell, flkc

    print(f"samples parsed        : {n}")
    print(f"FLKC changes total    : {traversal + incell}")
    print(f"  CELL TRAVERSAL      : {traversal}   (index moved -- a different cell was read)")
    print(f"  IN-CELL CHANGE      : {incell}   (index held -- the stored value itself moved = LEARNING)\n")
    if incell_steps:
        from collections import Counter
        c = Counter(round(s[6], 2) for s in incell_steps)
        print("in-cell step sizes:", dict(sorted(c.items())))
        print("\nfirst 15 in-cell changes (time, rpm, load, cell, from -> to, delta):")
        for s in incell_steps[:15]:
            print(f"  {s[0]:>10s}  {s[1]:6.0f} {s[2]:5.2f}  cell {s[3]:2d}   {s[4]:+.2f} -> {s[5]:+.2f}  ({s[6]:+.2f})")
    if traversal_steps:
        from collections import Counter
        c = Counter(round(d, 2) for d in traversal_steps)
        print("\ntraversal step sizes (top 10):",
              dict(sorted(c.items(), key=lambda kv: -kv[1])[:10]))


if __name__ == "__main__":
    main()
