#!/usr/bin/env python3
"""Rebuild a logged channel from the traced ROM formula and say what is left over.

Use it when a logged value does not match its table, BEFORE proposing a test drive.
It reads the tables from the bin the car was running, puts the logged inputs through
the formula decoded in disassembly/analysis/, and prints how much of the gap each
term closes.  Read-only.

    python scripts/analysis/explain_channel.py --log "logs/7-26 20.19b/7-26 20.19b.csv" ^
        --rom "rom/AE5L600L 20g rev 20.19b.bin" [--channel Timing]

Channels: RQTQ, Timing, Trgt_Boost, wgdc, avcs, Throttle, IPW, FFB.  docs/channel-index.md has the
formula, the trace file and the known limits for every logged channel.

What this can NOT show: anything that needs a cell the log does not carry.  Rows where the
formula does not apply (cranking, pedal released, FBKC event ...) are left out and counted.
Map speed is taken as logged RPM; in part-load transients the ROM uses [679C] instead
(corrections item 133), so judge the "steady" line first.  "bias" is the signed median: near zero means centred, not that
misses are small.  Steady rows are mostly cruise; few are in boost.
"""
import argparse, csv, os, struct, sys
import numpy as np
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import desc_types as DT

MMHG_PER_PSI = 1 / 0.01933677
NEED = ["RPM", "load", "MPH", "Timing", "IAT", "Accelerator", "Throttle", "RQTQ", "ATM(psi)", "MAP",
        "Trgt_Boost", "IAM", "CL/OL", "FLKC", "FBKC", "avcs", "wgdc", "tdi", "Tdp", "ECT", "FFB", "IPW",
        "AFC", "AFL"]


def read_log(path):
    with open(path, newline="") as f:
        r = csv.reader(f)
        head = next(r)
        miss = [c for c in NEED if c not in head]
        if miss:
            sys.exit("log has no column(s): " + ", ".join(miss))
        ix = [head.index(c) for c in NEED]
        rows = []
        for row in r:
            try:
                rows.append([float(row[i]) for i in ix])
            except (ValueError, IndexError):
                rows.append([np.nan] * len(ix))
    a = np.array(rows).T
    return dict(zip(NEED, a))


class Rom:
    def __init__(self, path):
        self.b = open(path, "rb").read()

    def t(self, rec, a, b=None):
        """Table lookup as the ROM does it: linear, clamped at the axis ends.
        a = the +4 axis input, b = the +8 axis input (2-D only)."""
        d = DT.read_table(self.b, rec)
        v = np.array(d["values"], float)
        if d["dim"] == "1D":
            return np.interp(a, d["axes"]["x"], v)
        y, x = np.array(d["axes"]["y"]), np.array(d["axes"]["x"])
        def pos(q, ax):
            q = np.clip(np.nan_to_num(q), ax[0], ax[-1])
            i = np.clip(np.searchsorted(ax, q, "right") - 1, 0, len(ax) - 2)
            return i, (q - ax[i]) / (ax[i + 1] - ax[i])
        i, f = pos(a, y)
        j, g = pos(b, x)
        return ((v[j, i] * (1 - f) + v[j, i + 1] * f) * (1 - g) + (v[j + 1, i] * (1 - f) + v[j + 1, i + 1] * f) * g)


def rom_load(L, R):
    """[63F8] from logged MAF load, MAP and RPM.  The task runs once per 180 deg of crank,
    so 2 calls per rev (rpm_679C_trace.txt, startup_order_trace.txt); the lift latch [641C] and the idle factor [6414] are not modelled."""
    raw = L["load"] * R.t(0x0AB004, L["MAP"] * MMHG_PER_PSI, L["RPM"])
    k = 1 - 0.91 ** (np.nan_to_num(L["RPM"]) / 60 * 2 * 0.04)
    out, y = np.empty_like(raw), np.nan
    for i, (v, kk) in enumerate(zip(raw.tolist(), k.tolist())):
        if v != v:
            y = v
        else:
            y = v if y != y else y + kk * (v - y)
        out[i] = y
    return out


def build(L, R):
    """channel -> (unit, near, mask, logged, [(label, prediction), ...], note)"""
    rpm = L["RPM"]
    # The log's "load" column is MAF*60/RPM.  The ROM multiplies that by "Engine Load Compensation (MP)"
    # and lags it (k = 0.09 per call of 0x04AA58) before any table reads it (fn_01FE46_trace.txt).
    load = rom_load(L, R)
    iat, ect = (L["IAT"] - 32) / 1.8, (L["ECT"] - 32) / 1.8
    atm = L["ATM(psi)"] * MMHG_PER_PSI
    rq = L["RQTQ"]
    run = (rpm > 1200) & (L["IPW"] > 0.5) & np.isfinite(rpm)
    on = run & (L["Accelerator"] > 3)
    warm = ect >= 71
    o = {}
    # item 120: min(per-gear limit, pedal map) on pedal x map speed.  Gear is worked out the way the ROM does it:
    # km/h per 1000 rpm against the edges below (item 153).  Edges are 20.19c / e's.
    kmh = L["MPH"] / 0.621371192
    gear = 1.0 + np.sum([kmh / np.maximum(rpm, 1) * 1000 > q for q in (13.416, 18.048, 23.545, 32.543)], axis=0)
    m = R.t(0x0AF2D4, L["Accelerator"], rpm)
    o["RQTQ"] = ("raw", 5.0, on, rq, [("pedal map", m), ("limited per gear", np.minimum(m, R.t(0x0AF29C, rpm, gear)))], "")
    # item 128
    base = R.t(0x0AE31C, load, rpm)
    t1 = base + R.t(0x0ADBD8, ect)
    t2 = t1 + R.t(0x0ADC14, iat) * R.t(0x0AE38C, rpm, load)
    t3 = t2 + R.t(0x0AE680, load, rpm) * L["IAM"]
    t4 = t3 + L["FLKC"] + L["FBKC"]
    o["Timing"] = ("deg", 1.0, on & warm, L["Timing"],
                   [("base map", base), ("+ coolant", t1), ("+ intake air", t2), ("+ knock advance x IAM", t3),
                    ("+ FBKC + FLKC", t4)], "Cruise tables used for both weights")
    # item 126.  Logged value = target - atmosphere.
    tb = R.t(0x0AA9F0, rq, rpm)
    tb2 = tb * R.t(0x0AA99C, atm, rpm)
    o["Trgt_Boost"] = ("psi", 0.3, on, L["Trgt_Boost"],
                       [("target map", (tb - atm) / MMHG_PER_PSI), ("x atmosphere factor", (tb2 - atm) / MMHG_PER_PSI)], "")
    k = R.t(0x0AA980, atm, rpm) * R.t(0x0AA888, iat) * R.t(0x0AA8B0, ect)
    ini = R.t(0x0AA9D4, rq, rpm)
    cap = np.clip(R.t(0x0AA9B8, rq, rpm) * k, 0, struct.unpack_from(">f", R.b, 0x014004)[0])
    full = np.clip(ini * k + L["tdi"] + L["Tdp"], 0, cap)
    o["wgdc"] = ("%", 1.5, on, L["wgdc"], [("initial map", ini), ("x compensations", ini * k),
                                          ("+ P + I, capped", full)], "")
    # item 127.  Target is not logged; this compares the ACTUAL cam with it.
    o["avcs"] = ("deg", 2.0, on & warm, L["avcs"], [("cam target map", R.t(0x0AF8D8, load, rpm))],
                 "compares measured cam angle with the target; the gap is cam lag, not a missing term")
    # item 130: plate target = pedal table + idle-air plate; logged Throttle = 1.25 x measured plate.
    base_tq = np.interp(rpm, struct.unpack_from(">16f", R.b, 0x0F8B14),
                        np.array(struct.unpack_from(">16H", R.b, 0x0F8B54)) * 0.0078125)
    ped = R.t(0x0AF248, rq / base_tq, rpm)
    air = np.maximum(R.t(0x0AF090, rpm, ect), 3.0)
    o["Throttle"] = ("%", 2.0, on & warm & (kmh > 10), L["Throttle"],
                     [("pedal table", 1.25 * ped), ("+ idle-air floor", np.minimum(1.25 * (ped + R.t(0x0AF1CC, air)), 107.5))],
                     "off-idle air floor only (Idle Airflow Min Target Decel Adder); other air terms not modelled")
    # item 115.  Battery is not logged: 14 V dead time (0.806 ms) assumed.  Pulse terms within a few % left out.
    trim = 1 + (np.nan_to_num(L["AFC"]) + np.nan_to_num(L["AFL"])) / 100
    flow = struct.unpack_from(">f", R.b, 0x0CBE0C)[0] / 1000
    fuel = lambda q: flow * q * 14.7 / np.maximum(L["FFB"], 5) * trim
    o["IPW"] = ("ms", 0.26, on & warm & (L["FFB"] > 5), L["IPW"],
                [("load x fuel x trims", fuel(L["load"])), ("+ dead time at 14 V", fuel(L["load"]) + .806),
                 ("at the ECU's load", fuel(load) + .806)], "battery voltage not logged, 14 V assumed; one logger step is 0.256 ms")
    # items 111, 123: open loop only, map alone.  The transient term needs the emulator, see the index.
    fm = R.t(0x0AD674, load, rpm)
    fr = R.t(0x0AD674, L["load"], rpm)
    o["FFB"] = ("AFR", 0.25, on & warm & (L["CL/OL"] == 10) & (L["FFB"] > 5), L["FFB"],
                [("map at logged load", 14.7 / (1 + fr)), ("map at the ECU's load", 14.7 / (1 + fm))], "[73B4] (pressure-rate enrichment) not modelled here")
    return o


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", required=True)
    ap.add_argument("--rom", required=True)
    ap.add_argument("--channel")
    a = ap.parse_args()
    L, R = read_log(a.log), Rom(a.rom)
    n = len(L["RPM"])
    ddt = lambda q, w: np.nan_to_num(np.abs(q - np.roll(q, w)), nan=9e9)
    # steady: inputs barely moving over the last 5 samples (0.2 s at 25 Hz)
    st = np.ones(n, bool)
    for w in range(1, 6):
        st &= (ddt(L["RPM"], w) < 60) & (ddt(L["load"], w) < 0.04) & (ddt(L["Accelerator"], w) < 1.5)
    st[:5] = False
    for ch, (unit, near, mask, got, steps, note) in build(L, R).items():
        if a.channel and ch.lower() != a.channel.lower():
            continue
        mask = mask & np.isfinite(got)
        print(f"\n{ch}  ({mask.mean() * 100:.0f}% of {n} rows apply; {int((mask & st).sum())} steady){'  -- ' + note if note else ''}")
        for lab, p in steps:
            line = f"   {lab:24s}"
            for nm, mm in (("steady", mask & st), ("all", mask)):
                e = (got - p)[mm]
                e = e[np.isfinite(e)]
                if len(e):
                    line += (f" | {nm}: bias {np.median(e):+7.2f} {unit}, avg miss {np.abs(e).mean():6.2f}, within {near:g}: {np.mean(np.abs(e) <= near) * 100:5.1f}%"
                             f", p95 {np.percentile(np.abs(e), 95):6.2f}")
            print(line)


if __name__ == "__main__":
    main()
