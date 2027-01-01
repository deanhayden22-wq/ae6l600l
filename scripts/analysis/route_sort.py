#!/usr/bin/env python3
"""Which of the usual roads is each drive on, and how did the car do there?  (docs/drive-routes.md)

Needs the raw logs (not in git).  The logs hold no GPS and no compass, so a road is recognised by its hills.

    python scripts/analysis/route_sort.py [--logs DIR] [--csv OUT_PREFIX] [--control] [LOG.csv[=REV] ...]

Without log names it reads the 22 joined logs of 20.18 to 20.19f.  Name a new log to sort and score it as well; =REV is
only needed while the log is not in logs/rom_rev_map.csv.

Method:
  1. Cut each log into legs (one logger file each).  Distance = speed integrated.
  2. Estimate the grade every 0.02 mile: engine force from airflow, less drag and acceleration.  Rows with the brakes, the
     clutch or a shift in them are left out.  The size is rough; the SHAPE repeats at r 0.9 to 0.99 on the same road.
  3. Same drive = length within 3.5 % (4 % over 10 miles) of a reference leg and the whole hill profile at r >= 0.8.
  4. Shared road: slide 2-mile windows (3 on long routes) of a leg over one reference leg per route and direction.  A window counts
     at r >= 0.86 and only with neighbours at the same offset within 0.15 mile (one; two on long routes).
--control repeats 4 with the hills turned upside down.  Every match it finds is false by construction.
"""
import argparse, sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd
from numpy.lib.stride_tricks import sliding_window_view

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import ecu_load  # noqa: E402

LOGS = ["6-21 pcv fix 20.18/6-21 6 logs combined", "7-12 20.18/7-12 20.18", "7-15 20.18a/7-15 20.18a", "7-16 20.18a/7-16 20.18a",
        "7-17 20.18a/7-17 20.18a", "7-17 2 20.18a/7-17 2 20.18a", "7-18 20.18a/7-18 20.18a", "7-19 20.19/7-19 20.19",
        "7-26 20.19b/7-26 20.19b", "7-29 20.19c/7-29 20.19c", "8-2 20.19c/8-2 20.19c", "8-4 20.19c/8-4 20.19c",
        "8-4 2 20.19c/8-4 2 20.19c", "8-8 20.19c/8-8 20.19c", "8-14 weekend 20.19c/8-14 weekend 20.19c",
        "8-22 20.19c/8-22 20.19c", "11-20 20.19c/1120 20.19c", "11-24 20.19e/11-24 20.19e", "11-28 20.19e/11-28 20.19e day1",
        "11-28 20.19e/11-28 20.19e day2", "12-9 20.19e/12-9 20.19e", "12-31 20.19f/12-31 20.19f"]
# route -> (log, logger file) of its reference leg.  Unknown = a real repeat drive whose destination nobody has named.
REF = {"unknown A out": ("8-2 20.19c", "log0008"), "unknown A back": ("8-8 20.19c", "log0002"),
       "unknown B out": ("12-9 20.19e", "log0010"), "unknown B back": ("12-9 20.19e", "log0009"),
       "unknown C out": ("8-14 weekend 20.19c", "log0005"), "unknown C back": ("8-14 weekend 20.19c", "log0006"),
       "movies out": ("12-31 20.19f", "log0002"), "movies back": ("12-31 20.19f", "log0004"),
       "MA out": ("12-9 20.19e", "log0001"), "MA back": ("12-9 20.19e", "log0005")}
# section -> (reference, first mile, last mile on it)
SECTION = {"shared road out": ("unknown B out", 0, 3.0), "shared road back": ("unknown B back", .6, 3.6),
           "unknown A far half out": ("unknown A out", 3.0, 7.2), "unknown A far half back": ("unknown A back", 0, 4.2),
           "movies highway out": ("movies out", 6.5, 17), "movies state road out": ("movies out", 18, 27.3),
           "movies state road back": ("movies back", 0, 9.5), "movies highway back": ("movies back", 10, 20),
           "MA highway out": ("MA out", 17, 101.5), "MA highway back": ("MA back", 0, 77)}
RPM_PER_MPH = np.array([139, 101.4, 82.8, 61.6, 39.45])
STEP, RMIN = 0.02, .86
COLS = ["time", "wbo2", "FFB", "AFC", "AFL", "RPM", "load", "MPH", "Timing", "IAT", "MAF", "MAF(V)", "Accelerator", "Throttle",
        "MAP", "mrp", "CL/OL", "FLKC", "FBKC", "IPW", "ECT"]


def read(path, rev):
    x = pd.read_csv(path, low_memory=False)
    d = pd.DataFrame({c: pd.to_numeric(x[c], errors="coerce") if c in x else np.nan for c in COLS})
    if "load" not in x:
        d["load"] = d.MAF * 60 / d.RPM.where(d.RPM > 0)
    if "mrp" not in x:
        d["mrp"] = d.MAP - pd.to_numeric(x["ATM(psi)"], errors="coerce")
    dt = d.time.diff()
    src = x["src"].astype(str).str.replace(".csv", "") if "src" in x else pd.Series(path.stem, index=x.index)
    d["part"] = ((dt <= 0) | (dt > 5) | (src != src.shift())).cumsum()
    d["leg"] = src if "src" in x else "part" + d.part.astype(str)
    d["dt"] = dt.where((dt > 0) & (dt < 1), .04).fillna(.04)
    start = (d.part != d.part.shift()).astype(int)
    d["L"] = ecu_load.calculate(d["load"], d.MAP, d.RPM, ecu_load.bin_for_rev(rev).read_bytes(), 25.0, start)
    d["log"], d["rev"] = path.stem, rev
    return d


def smooth(a, n):
    return pd.Series(a).rolling(n, center=True, min_periods=1).mean().to_numpy()


def grade(z):
    """(mile of each row, grade in % per 0.02-mile step, NaN where it cannot be told)."""
    dt, v = z.dt.to_numpy(), smooth(z.MPH.ffill().fillna(0), 25)
    mile = np.cumsum(v * dt) / 3600
    ms, rpm = v * .44704, z.RPM.to_numpy()
    acc = smooth(np.gradient(ms) / np.maximum(dt, .02), 25)
    geared = np.min([abs(rpm / np.maximum(v, 1) / g - 1) for g in RPM_PER_MPH], axis=0) < .06
    burn = np.where(z.IPW.to_numpy() <= .01, 0, 1.14 * z.MAF.to_numpy() * np.clip(1 - np.maximum(0, 30 - z.Timing.to_numpy()) * .006, .7, 1))
    force = 920 * (burn - 1.35 * 2.457 * rpm / 1200) / np.maximum(ms, 2)
    g = 100 * ((force - .45 * ms ** 2) / (1600 * 9.81) - .013 - acc * 1.04 / 9.81)
    ok = geared & (v > 12) & (acc > -.55) & (acc < 2) & np.isfinite(g)
    n = int(mile[-1] / STEP) + 1
    b = np.minimum((mile / STEP).astype(int), n - 1)
    all_, w = np.bincount(b, dt, n), np.bincount(b, dt * ok, n)
    s = np.where(w > .3 * all_, np.bincount(b, dt * ok * np.nan_to_num(g), n) / np.maximum(w, 1e-9), np.nan)
    s = pd.Series(np.clip(s, -15, 15)).interpolate(limit=15).rolling(8, center=True, min_periods=3).mean().to_numpy()
    return mile, s


def match(a, b):
    """Windows of a found in b: [(mile in a, mile in b, r)], lone ones dropped."""
    w = 100 if len(b) < 400 else 150
    if len(a) < w or len(b) < w:
        return []
    V = sliding_window_view(b, w)
    ok, hit = np.isfinite(V), []
    for i in range(0, len(a) - w + 1, 25):
        x, fx = a[i:i + w], np.isfinite(a[i:i + w])
        if fx.sum() < .7 * w:
            continue
        m = ok & fx
        n = np.maximum(m.sum(1), 1)
        p, q = np.where(m, np.nan_to_num(x), 0), np.where(m, np.nan_to_num(V), 0)
        mp, mq = p.sum(1) / n, q.sum(1) / n
        r = ((p * q).sum(1) / n - mp * mq) / np.sqrt(np.maximum(((p ** 2).sum(1) / n - mp ** 2) * ((q ** 2).sum(1) / n - mq ** 2), 1e-9))
        r[n < .6 * w] = -1
        j = int(r.argmax())
        if r[j] >= RMIN:
            hit.append((i * STEP, j * STEP, r[j]))
    near = lambda h: sum(abs(k[0] - h[0]) <= 3.1 and abs((k[1] - k[0]) - (h[1] - h[0])) < .15 for k in hit)   # counts itself
    return [h + (w * STEP,) for h in hit if near(h) >= (3 if w == 150 else 2)]


def whole(a, b):
    """r of the whole leg against the whole reference, lined up at the start or the end, shifted by up to 0.12 mile."""
    best = -1.0
    for x, y in ((a, b), (a[::-1], b[::-1])):
        for k in range(-6, 7):
            p, q = x[max(k, 0):], y[max(-k, 0):]
            n = min(len(p), len(q))
            m = np.isfinite(p[:n]) & np.isfinite(q[:n])
            if m.sum() > n / 2:
                best = max(best, np.corrcoef(p[:n][m], q[:n][m])[0, 1])
    return best


def near_end(h, g):
    """Short routes start or end at the same place as every trip: a match more than 10 miles from both ends of a leg is chance."""
    return h[0] < 10 or h[0] > len(g) * STEP - 12


def match_all(job):
    i, g, refs, control = job
    return i, {k: [h for h in match(g, r) if len(r) > 400 or near_end(h, g)] for k, r in refs.items()}, sum(len(match(g, -r)) for r in refs.values()) if control else 0


def on_ref(mile, hits):
    """Mile on the reference road for every row, NaN where no window covers it."""
    out, best = np.full(len(mile), np.nan), np.full(len(mile), 9e9)
    for a, b, _, w in hits:
        far = abs(mile - a - w / 2)
        k = (far <= w / 2) & (far < best)
        out[k], best[k] = (mile + b - a)[k], far[k]
    return out


def rows_for_score(z):
    """Flags that need the row order, added once per leg."""
    z = z.reset_index(drop=True)
    t = z.time.to_numpy()
    step = (z.part == z.part.shift()).to_numpy()
    z["fb"] = (z.FBKC.diff() < -.5).to_numpy() & step
    z["fl"] = (z.FLKC.diff() < -.9).to_numpy() & step & (z.L.diff(25).abs() < .25).to_numpy()
    shut = z.Accelerator <= .3
    last = pd.Series(np.where(shut, t, np.nan)).groupby(z.part).ffill().to_numpy()
    z["since"] = np.where(np.isnan(last), 99, t - last)
    z["warm"] = z.ECT > 160
    r = (z.RPM / z.MPH.where(z.MPH > 5)).to_numpy()
    off = np.abs(r[:, None] / RPM_PER_MPH - 1)
    z["gear"] = np.where(np.nanmin(np.nan_to_num(off, nan=9), 1) < .06, np.nan_to_num(off, nan=9).argmin(1) + 1, 0)
    # base fuel error, %: + = lean before the trims, 3 s steady windows (same filter as the 20.19g MAF step)
    g = z.groupby("part")
    roll = lambda c: (g[c].rolling(25).max() - g[c].rolling(25).min()).reset_index(level=0, drop=True)
    bad = ((z.IPW < 1.3) | shut | (z.wbo2 > 16.5)).astype(float)
    recent = bad.groupby(z.part).rolling(88).max().reset_index(level=0, drop=True)
    wb = sum(g.wbo2.shift(-s) for s in (5, 6, 7)) / 3
    trim = z.AFC + z.AFL
    closed = z["CL/OL"] == 8
    z["err"] = np.where(closed, trim, 100 * (wb / z.FFB * (1 + trim / 100) - 1))
    z["steady"] = (z.warm & (roll("MAF(V)") < .10) & (roll("RPM") < 150) & (roll("FFB") < .35) & (recent == 0) & (roll("CL/OL") == 0)
                   & z["CL/OL"].isin([8, 10]) & (z.RPM > 1100))
    # hard presses from a closed pedal: deepest timing fall in the first 0.76 s
    z["hard"], z["fall"], z["late"] = False, np.nan, False
    a, T = z.Accelerator.to_numpy(), z.Timing.to_numpy()
    closed10 = shut.astype(int).rolling(10).sum().shift().to_numpy() == 10
    for i in np.flatnonzero(closed10 & ~shut.to_numpy() & (z.MPH > 8).to_numpy() & (z.RPM > 1000).to_numpy() & z.warm.to_numpy()):
        j = i + int(np.searchsorted(t[i:i + 25] - t[i], .76))
        if j - i < 8 or a[i:j].max() <= 30:
            continue
        drop = max([T[k] - T[k + 1:k + 8].min() for k in range(i, j - 1)])
        k = i + int(np.searchsorted(t[i:i + 40] - t[i], 1.0))
        z.loc[i, ["hard", "fall", "late"]] = [True, drop, bool(z.fb[i:k].any())]
    return z


def score(q):
    """The numbers that judge 20.19g, on any set of rows."""
    on = q[(q.Accelerator > .3) & q.warm & (q.MPH > 5)]
    m = lambda k: k.sum() * .04 / 60          # minutes
    def zone(k):
        return m(k), int((on.fb & k).sum())
    o = {"min": m(q.MPH > 1), "IAT": q.IAT[q.MPH > 20].median(), "peak psi": q.mrp.max(), "max pedal": q.Accelerator.max()}
    cruise = on[(on.gear == 5) & (on.MPH > 70)]
    o["5th >70 min"], o["mph"], o["pedal"], o["timing"] = len(cruise) * .04 / 60, cruise.MPH.median(), cruise.Accelerator.median(), cruise.Timing.median()
    o["open loop %"] = 100 * (cruise["CL/OL"] == 10).mean()
    s = q[q.steady]
    for nm, lo, hi in (("2.83V", 2.78, 2.87), ("3.1-3.6V", 3.11, 3.57)):
        k = s[s["MAF(V)"].between(lo, hi)]
        w = k.groupby([k.log, k.leg, k.part, (k.time // 3)]).err.agg(["median", "size"])
        w = w[(w["size"] >= 5) & (w["median"].abs() < 20)]["median"]
        o["err " + nm], o["n " + nm] = w.median(), len(w)
    o["presses"], o["fall"], o["press knocks"] = int(q.hard.sum()), q.fall.median(), int(q.late.sum())
    h = on[on.Accelerator.between(45, 70) & on.RPM.between(2400, 3200) & (on.gear >= 3)]
    o["hold s"], o["hold throttle"] = len(h) * .04, h.Throttle.median()
    o["pull-away min"], o["pull-away kn"] = zone(on.RPM.between(1600, 2400) & on.L.between(1, 1.3) & (on.gear <= 3) & (on.since > 1))
    o["mid boost min"], o["mid boost kn"] = zone(on.RPM.between(4000, 5200) & on.L.between(1.44, 1.90))
    o["5th min"], o["5th kn"] = zone(on.RPM.between(3100, 3600) & on.L.between(.9, 1.45) & (on.gear == 5))
    o["FLKC -1"] = int(q.fl.sum())
    o["all kn"] = int(on.fb.sum())
    return o


def one_log(job):
    path, rev = job
    d = read(path, rev)
    out = []
    for leg, z in d.groupby("leg", sort=False):
        z = rows_for_score(z)
        z["mile"], g = grade(z)
        out.append((z, g))
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--logs", default=str(REPO / "logs")), p.add_argument("--csv"), p.add_argument("--control", action="store_true")
    p.add_argument("new", nargs="*")
    a = p.parse_args()
    jobs = []
    for f in LOGS:
        q = Path(a.logs) / (f + ".csv")
        rev = ecu_load.rev_for_log(REPO / "logs" / (f + ".csv"))
        jobs.append((q, rev)) if q.exists() and rev else print("left out (no file or rev):", f)
    for f in a.new:
        name, _, rev = f.partition("=")
        rev = rev or ecu_load.rev_for_log(name)
        if not rev:
            sys.exit(f"{name}: not in logs/rom_rev_map.csv, give it as LOG.csv=REV")
        jobs.append((Path(name), rev))
    with Pool(4) as pool:
        legs = [x for r in pool.imap(one_log, jobs) for x in r]
        G = {(z.log[0], z.leg[0]): g for z, g in legs}
        refs = {k: G[v] for k, v in REF.items() if v in G}
        found = {i: (h, c) for i, h, c in pool.imap_unordered(match_all, [(i, g, refs, a.control) for i, (_, g) in enumerate(legs)])}
    lost = [k for k, v in REF.items() if v not in G]
    if lost:
        print("no reference leg for:", ", ".join(lost))
    table, control, tagged = [], [0, 0], []
    for i, (z, g) in enumerate(legs):
        row = {"log": z.log[0], "leg": z.leg[0], "rev": z.rev[0], "start h": z.time[0] / 3600, "miles": z.mile.iloc[-1],
               "min": (z.MPH > 1).sum() * .04 / 60, "IAT": z.IAT[z.MPH > 20].median(), "start ECT": z.ECT.iloc[:50].median(),
               "same drive as": "", **{k: np.nan for k in REF}}
        for k, ref in REF.items():
            if ref not in G:
                continue
            hits = found[i][0][k]
            at = on_ref(z.mile.to_numpy(), hits)
            row[k] = len(np.unique(np.floor(at[np.isfinite(at)] / STEP))) / len(G[ref])
            if abs(len(g) / len(G[ref]) - 1) < (.04 if len(g) > 500 else .035) and whole(g, G[ref]) >= .8:
                row["same drive as"] = k
            elif row[k] < .25:
                at[:] = np.nan                         # too little of a long route: chance
            row[k + " r"] = np.median([h[2] for h in hits]) if hits else np.nan
            for s, (r, lo, hi) in SECTION.items():
                if r == k:
                    z[s] = (at >= lo) & (at <= hi)
            control[0] += len(hits)
        control[1] += found[i][1]
        z["route"] = row["same drive as"]
        table.append(row), tagged.append(z)
    T = pd.DataFrame(table)
    D = pd.concat(tagged, ignore_index=True)
    pd.set_option("display.width", 250, "display.max_rows", 500, "display.max_columns", 60)
    print("\nShare of each route found in each leg (1.0 = the whole road)")
    print(T[[c for c in T if not c.endswith(" r")]].round(2).to_string(index=False))
    if a.control:
        print(f"\ncontrol: {control[0]} windows matched, {control[1]} with the hills upside down")
    S = []
    for s in SECTION:
        for (rev, log), q in D[D[s]].groupby(["rev", "log"]):
            S.append({"section": s, "rev": rev, "log": log, **score(q)})
    for (k, rev), q in D[D.route != ""].groupby(["route", "rev"]):
        S.append({"section": "route: " + k, "rev": rev, "log": f"{len(q.groupby(['log', 'leg']))} legs", **score(q)})
    for rev, q in D.groupby("rev"):
        S.append({"section": "all driving", "rev": rev, "log": "all", **score(q)})
    S = pd.DataFrame(S)
    print("\nScores by road section")
    print(S.round(2).to_string(index=False))
    if a.csv:
        T.to_csv(a.csv + "_legs.csv", index=False), S.to_csv(a.csv + "_scores.csv", index=False)
        D.to_pickle(a.csv + "_rows.pkl")


if __name__ == "__main__":
    main()
