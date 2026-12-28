#!/usr/bin/env python3
"""Run a log's MAP / RPM / coolant through the ROM's own fuel routine and rebuild commanded AFR.

    python scripts/analysis/replay_commanded_afr.py --log "logs/7-19 20.19/7-19 20.19.csv" ^
        --rom "rom/AE5L600L 20g rev 20.19.bin" [--windows 12] [--rate 2.0]

"Commanded AFR" is the logger's FFB (Final Fueling Base).  In warm open loop it is
    14.7 / (1 + ramped open-loop map cell at the ECU's load + [73B4])
[73B4] is the manifold-pressure-rate enrichment; it is stateful, so the ROM routine 0x030C38 is
executed (scripts/trace/emu_ffb_residual.py) instead of being approximated.  Read-only.

The routine runs once per 180 deg of crank = 2 per rev (rpm_679C_trace.txt); 1 and 4 fit the 20.19b
log much worse.  Assumed: MAP is interpolated between 25 Hz rows.  Not modelled: [7B8C] (at most +0.047, below 3600 rpm).
Random 500-row windows holding at least 60 open-loop rows, seed 1, so a run takes about a minute.
The emulated CODE is 20.19c's; every tuned rev checked (20.18a, 20.19, .19b, .19c, .19e) has the
same code and transient-fuel tables.
"""
import argparse, os, random, sys
from multiprocessing import Pool
import numpy as np
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "trace"), os.path.join(HERE, "..")]
sys.dont_write_bytecode = True
import explain_channel as X

W, WARMUP = 500, 50


def window(job):
    import emu_ffb_residual as M
    d, rate = job
    E, A, n = M.E, M.A, len(d["RPM"])
    b4, olr = np.full(n, np.nan), np.full(n, np.nan)
    e, o, acc = None, 0.0, 0.0
    for i in range(1, n):
        if not d["need"][i]:
            e = None
            continue
        p0, p1 = d["MAP"][i - 1] * X.MMHG_PER_PSI, d["MAP"][i] * X.MMHG_PER_PSI
        rpm, c = d["RPM"][i], d["ect"][i]
        if not np.isfinite([p0, p1, rpm, c]).all():
            e = None
            continue
        if e is None:
            e = E.Emu(M.ROM)
            M.setup_state(M.audit_state(c, rpm, p0 / 100))(e)
            o = acc = 0.0
        t = d["cell"][i] if d["cell"][i] >= 0.0636758 else 0.0        # minimum open-loop enrichment
        if d["Throttle"][i] > 70:                                     # throttle floor
            t = max(t, min(.109375, .109375 * (d["Throttle"][i] - 70) / 3.435))
        if not d["ol"][i]:
            t = 0.0
        acc += rpm / 60 * rate * 0.04
        m = int(acc)
        acc -= m
        step = M.lk1(0x0AD090, M.f32(round(rpm / 50) * 50.))          # open-loop entry ramp
        e.ram_f32(A(0x6624), M.f32(rpm))
        v = []
        for j in range(m):
            e.ram_f32(A(0x620C), M.f32(p0 + (p1 - p0) * (j + 1) / m))
            M.seq_call(e, 0x030C38)
            v.append(e.read_f32(A(0x73B4)))
            o = min(o + step, t)
        b4[i], olr[i] = (np.mean(v) if v else 0.0), o
    ok = d["ol"] & np.isfinite(b4) & (olr > 0) & (d["FFB"] > 8)
    i = np.flatnonzero(ok & np.roll(ok, 1))
    i = i[i >= 1]
    j = i - 1                                                          # logger lags one row
    return d["FFB"][i], d["raw"][j], d["cell"][j], olr[j], b4[j]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--log", required=True)
    ap.add_argument("--rom", required=True)
    ap.add_argument("--windows", type=int, default=12)
    ap.add_argument("--rate", type=float, default=2.0)
    a = ap.parse_args()
    L, R = X.read_log(a.log), X.Rom(a.rom)
    n = len(L["RPM"])
    ect = (L["ECT"] - 32) / 1.8
    ol = (L["CL/OL"] == 10) & (L["IPW"] > .5) & (ect >= 71) & (L["RPM"] > 1200)
    need = np.zeros(n, bool)
    for i in np.flatnonzero(ol):
        need[max(0, i - WARMUP):i + 1] = True
    d = dict(FFB=L["FFB"], RPM=L["RPM"], MAP=L["MAP"], Throttle=L["Throttle"], ect=ect, ol=ol, need=need,
             raw=R.t(0x0AD674, L["load"], L["RPM"]), cell=R.t(0x0AD674, X.rom_load(L, R), L["RPM"]))
    starts = [s for s in range(0, n - W, W) if ol[s:s + W].sum() >= 60]
    pick = sorted(random.Random(1).sample(starts, min(a.windows, len(starts))))
    jobs = [({k: v[s:s + W] for k, v in d.items()}, a.rate) for s in pick]
    with Pool(max(1, min(12, (os.cpu_count() or 4) - 4, len(jobs) or 1))) as pool:
        out = pool.map(window, jobs, chunksize=1)
    if not out:
        sys.exit("no window has 60 warm open-loop rows")
    ffb, raw, cell, olr, b4 = (np.concatenate(q) for q in zip(*out))
    print(f"{os.path.basename(a.log)}: {len(ffb)} warm open-loop rows from {len(pick)} of {len(starts)} windows")
    for lab, p in (("map at logged load", raw), ("map at the ECU's load", cell), ("+ entry ramp", olr),
                   ("+ pressure-rate term", olr + b4)):
        e = ffb - 14.7 / (1 + p)
        print(f"   {lab:22s} bias {np.median(e):+.3f} AFR, average miss {np.abs(e).mean():.3f}, "
              f"within 0.25: {np.mean(np.abs(e) <= .25) * 100:5.1f}%, p95 {np.percentile(np.abs(e), 95):.2f}")


if __name__ == "__main__":
    main()
