#!/usr/bin/env python3
"""Did a cam (AVCS) map change alter how much air the engine takes, or how hard it pulls?  (corrections item 611)

Needs the raw logs of 20.18 to 20.19f (not in git).  Every log that is missing is named and left out.

    python scripts/analysis/cam_power_compare.py [--logs DIR ...]     # DIR holds the folders of logs/; default logs/

Method, on 1 s windows of warm driving, one gear, pedal down, no fuel cut:
  air    steady windows: airflow per rev against rpm and manifold pressure (or throttle, or pedal).
  pull   change of acceleration between two windows 2 to 4 s apart in the same gear, against the change in rpm and
         airflow (or throttle, or pedal).  The road grade is nearly the same in both, so most of a hill cancels.
Each is fitted with a shift for the rev, air temperature, and the map difference to 20.19c (degrees) as the cam term.
The control rows give the cam term of 20.19e to revs that did NOT have it.  They should read 0: what they read
instead is the real uncertainty, which is larger than the 95 % range printed beside each number.
"""
import argparse, csv, sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import defs, ecu_load  # noqa: E402

REVS = {"20.18": "A18", "20.18a": "B18a", "20.19": "C19", "20.19b": "C19", "20.19c": "Dc", "20.19e": "Ee", "20.19f": "Ff"}
RATIO = {5: 39.45, 4: 61.6, 3: 82.8, 2: 101.4}          # rpm per mph, measured from the logs
TORQUE = {g: .9 * r / RATIO[5] for g, r in RATIO.items()}  # m/s2 per g/rev of load, estimated for about 1630 kg
COLS = ["time", "RPM", "load", "IAT", "MAF(V)", "Accelerator", "Throttle", "ATM(psi)", "MAP", "MPH", "avcs", "IPW", "ECT"]
N = 25                                                  # rows per window (1 s)
KR = [1700, 2100, 2500, 2900, 3300, 3700]
KA = [1700, 2000, 2300, 2600, 2900, 3200, 3500, 3700]
GRID = {"loadN": [.35, .6, .8, .95, 1.1, 1.25, 1.45, 2], "Throttle": [10, 14, 17, 20, 23, 26, 30, 35, 45],
        "Accelerator": [4, 8, 11, 14, 17, 20, 24, 30, 45], "MAP": [5, 7, 9, 11, 12.5, 14, 15.5, 18, 22]}
D = defs.load()
CAM = next(t for t in D.tables if t.address == 0xDA96C)
MAF = D.get("MAF Sensor Scaling")
ROM = {r: ecu_load.bin_for_rev(r).read_bytes() for r in REVS}
CX, CY = (np.array(a.read(ROM["20.19c"]), float) for a in (CAM.x_axis, CAM.y_axis))
CTAB = {r: np.array(CAM.read(b), float).reshape(len(CY), len(CX)) for r, b in ROM.items()}


def hat(x, k):
    k = np.asarray(k, float)
    x = np.clip(np.asarray(x, float), k[0], k[-1])
    i = np.clip(np.searchsorted(k, x, "right") - 1, 0, len(k) - 2)
    f = (x - k[i]) / (k[i + 1] - k[i])
    m = np.zeros((len(x), len(k)))
    r = np.arange(len(x))
    m[r, i], m[r, i + 1] = 1 - f, f
    return m


def surface(x, kx, y, ky):
    return (hat(x, kx)[:, :, None] * hat(y, ky)[:, None, :]).reshape(len(x), -1)


def cam_change(rev, load, rpm):
    """Map value of this rev minus 20.19c, degrees."""
    return ((hat(rpm, CY)[:, :, None] * hat(load, CX)[:, None, :]) * (CTAB[rev] - CTAB["20.19c"])).sum((1, 2))


def fit(y, s, x, block, ridge):
    """Least squares of y on a surface s and terms x; returns (value, standard error) of x[0], clustered by minute."""
    s = s[:, np.abs(s).sum(0) > 3]
    m = np.column_stack([s, x])
    p = np.r_[np.full(s.shape[1], ridge * len(y) / m.shape[1]), np.full(x.shape[1], 1e-9)]
    h = np.linalg.inv(m.T @ m + np.diag(p))
    b = h @ (m.T @ y)
    c = pd.factorize(block)[0]
    u = np.zeros((c.max() + 1, m.shape[1]))
    np.add.at(u, c, m * (y - m @ b)[:, None])
    return b[s.shape[1]], np.sqrt((h @ (u.T @ u) @ h)[s.shape[1], s.shape[1]])


def windows(job):
    path, rev, name = job
    d = pd.read_csv(path, low_memory=False, usecols=lambda c: c in COLS or c == "src")
    src = d.pop("src").astype(str) if "src" in d else pd.Series("", index=d.index)
    d = d.apply(pd.to_numeric, errors="coerce")
    dt = d.time.diff()
    out = []
    for s, g in d.groupby(((dt <= 0) | (dt > .5) | (src != src.shift())).cumsum(), sort=False):
        n = len(g) // N
        if n < 3:
            continue
        v = {c: g[c].to_numpy()[:n * N].reshape(n, N) for c in COLS}
        t = v["time"] - v["time"].mean(1, keepdims=True)
        o = pd.DataFrame({c: a.mean(1) for c, a in v.items()})
        o["slope"] = (t * v["RPM"]).sum(1) / (t * t).sum(1)
        o["bend"] = np.abs(v["RPM"] - v["RPM"].mean(1, keepdims=True) - o.slope.to_numpy()[:, None] * t).max(1)
        o["thr_rng"], o["load_rng"] = np.ptp(v["Throttle"], 1), np.ptp(v["load"], 1)
        o["ipw"], o["ped"] = v["IPW"].min(1), v["Accelerator"].min(1)
        o["seg"], o["i"] = f"{name}_{s}", np.arange(n)
        out.append(o)
    w = pd.concat(out, ignore_index=True)
    b = ROM[rev]
    w["rev"], w["log"] = rev, name
    w["el"] = w.load * ecu_load.comp_factor(b, w.MAP, w.RPM)
    curve = lambda r: np.interp(w["MAF(V)"], np.array(MAF.axes[0].read(ROM[r]), float), np.array(MAF.read(ROM[r]), float))
    w["loadN"] = w.load * curve("20.19c") / curve(rev)   # one MAF curve for all revs
    return w


def prepare(w):
    r = w.RPM / w.MPH.where(w.MPH > 10)
    w["gear"] = np.select([abs(r / RATIO[g] - 1) < tol for g, tol in ((5, .035), (4, .035), (3, .04), (2, .05))], [5, 4, 3, 2], 0)
    w["v"] = w.RPM / w.gear.map(RATIO) * .44704
    w["acc"] = w.slope / w.gear.map(RATIO) * .44704      # m/s2
    w["TK"] = (w.IAT - 32) / 1.8 + 273.15
    w["drag"] = w["ATM(psi)"] / 14.36 * 300 / w.TK * w.v ** 2 / 1000
    w["grp"] = w.rev.map(REVS).where(~w.log.str.startswith("1120"), "D20")   # the cold 20.19c drive on its own
    w["block"] = w.seg + "_" + (w.time // 60).astype("Int64").astype(str)
    base = (w.ipw > 0) & (w.ped > 3) & (w.ECT > 165) & (w.gear > 0) & (w.avcs > 2)
    w["pull_ok"] = base & (w.bend < 25) & (w.load_rng < .25) & w.RPM.between(1700, 3700) & w.loadN.between(.35, 2) & (w.v > 9)
    w["air_ok"] = base & (w.bend < 40) & (w.load_rng < .15) & (w.thr_rng < 4) & w.RPM.between(1700, 3700) & w.loadN.between(.5, 2)
    w["p_loadN"] = w.el                                  # load expected from the other inputs, so the cam term
    ref = w[w.pull_ok & w.grp.isin(["B18a", "C19", "Dc"])]   # never depends on the airflow it has to explain
    for var in ("Throttle", "Accelerator", "MAP"):
        f = lambda x: np.column_stack([surface(x.RPM, KR, x[var], GRID[var]), np.log(x.TK / 300) * x[var]])
        s = f(ref)
        w["p_" + var] = f(w) @ np.linalg.solve(s.T @ s + np.eye(s.shape[1]) * .5, s.T @ ref.el.to_numpy())
    return w


def air(w, var, test, ref, rev, deg):
    x = w[w.air_ok & w.grp.isin(test + ref) & w[var].between(GRID[var][0], GRID[var][-1])]
    g = x.grp.isin(test).to_numpy(float)
    p = x["p_" + var].to_numpy()
    lt = np.log(x.TK.to_numpy() / 300)
    t = np.column_stack([g * cam_change(rev, p, x.RPM) / deg, g, lt, lt * (p - 1), np.log(x["ATM(psi)"] / 14.36)])
    s = surface(x.RPM, KA, x[var], GRID[var])
    y = x.Accelerator if var == "loadN" else 100 * np.log(x.loadN)
    b, e = fit(y.to_numpy(), s, t, x.block, 1e-3)
    return f"{b:+.1f} +-{1.96 * e:.1f}"


def pull(w, var, test, ref, rev, deg, lag=2):
    est = []
    for gear in (5, 4, 3, 2):
        y = w[(w.gear == gear) & w.grp.isin(test + ref)]
        g = y.grp.isin(test).to_numpy(float)
        p = y["p_" + var].to_numpy()
        cam = g * cam_change(rev, p, y.RPM) / deg
        t = np.column_stack([cam * p, g, g * (p - .8), y.drag, (y.TK - 300) / 30 * p])
        s = surface(y.RPM, KR, y[var], GRID[var])
        m = ok = (y.pull_ok & y[var].between(GRID[var][0], GRID[var][-1])).to_numpy()
        idx = pd.MultiIndex.from_arrays([y.seg, y.i])
        for q in range(1, lag + 1):                      # every window between the two is in the same gear
            j = idx.get_indexer(pd.MultiIndex.from_arrays([y.seg, y.i + q]))
            m = m & (j >= 0)
        m = m & ok[j]
        a, b = np.where(m)[0], j[m]
        if (np.maximum(cam[a], cam[b]) > .33).sum() < 20:
            continue
        acc = y.acc.to_numpy()
        v, e = fit(acc[b] - acc[a], s[b] - s[a], t[b] - t[a], y.block.to_numpy()[a], 1e-4)
        est.append((100 * v / TORQUE[gear], 100 * e / TORQUE[gear]))
    if not est:
        return "no data"
    v, e = np.array(est).T
    return f"{(v / e**2).sum() / (1 / e**2).sum():+.1f} +-{1.96 / np.sqrt((1 / e**2).sum()):.1f}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--logs", nargs="+", type=Path, default=[REPO / "logs"])
    jobs = []
    roots = ap.parse_args().logs
    for row in csv.DictReader(open(REPO / "logs/rom_rev_map.csv", encoding="utf-8")):
        if row["rom_rev"] in REVS:
            hit = [r / row["log_path"] for r in roots if (r / row["log_path"]).is_file()]
            if hit:
                jobs.append((hit[0], row["rom_rev"], Path(row["log_path"]).stem))
            else:
                print("missing, left out:", row["log_path"])
    with Pool(4) as p:
        w = prepare(pd.concat(p.map(windows, jobs, chunksize=1), ignore_index=True))
    print(len(jobs), "logs,", int(w.pull_ok.sum()), "windows for pull,", int(w.air_ok.sum()), "for air\n")
    less = ["B18a", "C19", "Dc", "D20"]
    rows = [("20.18 against 20.18a, 9.5 deg more", ["A18"], less[:1], "20.18", 9.5),
            ("20.19e and f against less cam, 3 deg more", ["Ee", "Ff"], less, "20.19e", 3.),
            ("20.19e alone", ["Ee"], less, "20.19e", 3.),
            ("20.19e against the cold 20.19c drive", ["Ee"], ["D20"], "20.19e", 3.)]
    rows += [(f"control: {n}", [g], [x for x in less if x != g], "20.19e", 3.)
             for g, n in (("B18a", "20.18a"), ("C19", "20.19 and b"), ("Dc", "20.19c summer"), ("D20", "20.19c cold"))]
    print("Air, % at the same rpm and ...            (last column: pedal points at the same rpm and airflow)")
    print(f"{'':44}{'MAP':>14}{'throttle':>14}{'pedal':>14}{'pedal points':>16}")
    for n, *a in rows:
        print(f"{n:44}" + "".join(f"{air(w, v, *a):>14}" for v in ("MAP", "Throttle", "Accelerator")) + f"{air(w, 'loadN', *a):>16}")
    for lag in (2, 4):
        print(f"\nPull, % of engine torque at the same rpm, gear and ...   (windows {lag} s apart)")
        print(f"{'':44}{'airflow':>14}{'MAP':>14}{'throttle':>14}{'pedal':>14}")
        for n, *a in rows:
            print(f"{n:44}" + "".join(f"{pull(w, v, *a, lag=lag):>14}" for v in ("loadN", "MAP", "Throttle", "Accelerator")))
    print("\nPedal against the average of these logs, steady, load 1.03 to 1.35, 1900 to 3500 rpm (points, no temperature term)")
    x = w[w.air_ok & w.loadN.between(1.03, 1.35) & w.RPM.between(1900, 3500)].copy()
    s = surface(x.RPM, [1900, 2200, 2500, 2800, 3100, 3500], x.loadN, [1.03, 1.13, 1.23, 1.35])
    x["d"] = x.Accelerator - s @ np.linalg.solve(s.T @ s + np.eye(s.shape[1]) * .5, s.T @ x.Accelerator)
    for (r, n), g in x[x.rev.isin(["20.18", "20.18a"])].groupby(["rev", "log"]):
        print(f"  {r:8}{n:26}{len(g):5} windows  cam {g.avcs.mean():4.1f}  pedal {g.d.mean():+.1f}")


if __name__ == "__main__":
    main()
