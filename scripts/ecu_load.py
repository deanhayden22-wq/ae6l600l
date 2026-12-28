"""The load the ECU looks its tables up with, [63F8].  THE one place it is calculated.

A log's `load` column is MAF * 60 / RPM.  The ECU multiplies that by "Engine Load Compensation (MP)"
(record 0x0AB004, manifold pressure x RPM) and lags it before any table reads it
(disassembly/analysis/fn_01FE46_trace.txt; docs/channel-index.md, "Read this before using any load cell").
Use this module whenever a log row has to be matched to a table cell.

    import ecu_load
    load, used, note = ecu_load.cell_load(df, rev="20.19b", rate_hz=25)

`used` says which load came back; put it in the output:
    ecu_logged  the ECU_load channel, straight from the ECU
    ecu_calc    calculated from the log and the bin the car was running
    log         the plain log column.  Only when the ECU load cannot be worked out; `note` says why.

The bin is never guessed: a rev must match a file name in rom/ exactly, or there is no ECU load.
Not modelled: the throttle-lift latch [641C] and the start-up factor [6414].
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import desc_types as DT  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
ROM_DIR = REPO / "rom"
LOGS_DIR = REPO / "logs"

COMP_RECORD = 0x0AB004       # Cruise.  The Non-Cruise twin 0x0AB020 holds the same data in every bin in rom/
LAG_K = 0.09                 # per call of 0x04AA58, which runs twice per crank revolution
MMHG_PER_PSI = 1 / 0.01933677

ECU_LOGGED, ECU_CALC, LOG = "ecu_logged", "ecu_calc", "log"


class NoEcuLoad(Exception):
    """The ECU load cannot be worked out.  The message says what is missing."""


# ---- which bin ------------------------------------------------------------

def bin_for_rev(rev: str) -> Path:
    """The bin for a rev label as used in logs/rom_rev_map.csv.  Exact names only, no nearest match."""
    rev = str(rev).strip()
    if rev == "stock":
        names = ["ae5l600l.bin"]
    elif rev in ("garn_base", "old_2023_base"):
        names = ["13 20g Base rev 25 e garn.hex"]      # raw binary despite the extension
    else:
        names = [f"AE5L600L 20g rev {rev}.bin", f"AE5L600L 20g rev {rev} tiny wrex.bin"]
    hits = [ROM_DIR / n for n in names if (ROM_DIR / n).is_file()]
    if len(hits) != 1:
        raise NoEcuLoad(f"{'no' if not hits else 'more than one'} bin in rom/ for rev '{rev}'")
    return hits[0]


def rev_for_log(path) -> str | None:
    """The rev logs/rom_rev_map.csv gives this exact log file, or None."""
    target = Path(path).resolve()
    with open(LOGS_DIR / "rom_rev_map.csv", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (LOGS_DIR / row["log_path"].strip()).resolve() == target:
                return row["rom_rev"].strip()
    return None


# ---- the calculation ------------------------------------------------------

def _pos(q, ax):
    q = np.clip(q, ax[0], ax[-1])
    i = np.clip(np.searchsorted(ax, q, "right") - 1, 0, len(ax) - 2)
    return i, (q - ax[i]) / (ax[i + 1] - ax[i])


def comp_factor(rom: bytes, map_psi, rpm):
    """"Engine Load Compensation (MP)" at absolute manifold pressure (psi) and RPM."""
    d = DT.read_table(rom, COMP_RECORD)
    v = np.array(d["values"], float)                   # [rpm][pressure]
    map_psi, rpm = np.asarray(map_psi, float), np.asarray(rpm, float)
    bad = ~(np.isfinite(map_psi) & np.isfinite(rpm))
    i, f = _pos(np.where(bad, 0, map_psi) * MMHG_PER_PSI, np.array(d["axes"]["y"]))
    j, g = _pos(np.where(bad, 0, rpm), np.array(d["axes"]["x"]))
    out = ((v[j, i] * (1 - f) + v[j, i + 1] * f) * (1 - g)
           + (v[j + 1, i] * (1 - f) + v[j + 1, i + 1] * f) * g)
    return np.where(bad, np.nan, out)


class Lag:
    """The ECU's first-order lag, one log row at a time."""

    def __init__(self):
        self.y = float("nan")

    def step(self, v, rpm, dt):
        if not np.isfinite(v):
            self.y = float("nan")
            return v
        k = 1 - (1 - LAG_K) ** (rpm / 60 * 2 * dt)
        self.y = v if self.y != self.y else self.y + k * (v - self.y)
        return self.y


class Tracker:
    """ECU load one sample at a time, for the live view."""

    def __init__(self, rom: bytes):
        self.rom, self.lag, self.t = rom, Lag(), None

    def step(self, load, map_psi, rpm, t):
        """t = time in seconds.  A gap over 1 s or a clock reset restarts the lag."""
        dt = t - self.t if self.t is not None else 0.0
        self.t = t
        if not 0 <= dt <= 1:
            self.lag, dt = Lag(), 0.0
        return float(self.lag.step(load * float(comp_factor(self.rom, map_psi, rpm)), rpm, dt))


def calculate(load, map_psi, rpm, rom: bytes, rate_hz: float = 25.0, seam=None):
    """ECU load (g/rev) for every row.  load = the log column, map_psi = absolute.
    seam: 1 on the first row of each joined log, so the lag does not run across the join."""
    rpm = np.asarray(rpm, float)
    raw = np.asarray(load, float) * comp_factor(rom, map_psi, rpm)
    start = np.zeros(len(raw), bool) if seam is None else np.asarray(seam, float) == 1
    out, lag, dt = np.empty(len(raw)), Lag(), 1.0 / rate_hz
    for n, (v, r, s) in enumerate(zip(raw.tolist(), rpm.tolist(), start.tolist())):
        if s:
            lag = Lag()
        out[n] = lag.step(v, r, dt)
    return out


def log_rate(time) -> float:
    """Rows per second from a log's time column in seconds; 25 if it cannot be told."""
    d = np.diff(np.asarray(time if time is not None else [], float))
    d = d[(d > 0) & (d < 1)]
    return 1 / float(np.median(d)) if len(d) else 25.0


# ---- for the log tools ----------------------------------------------------

def _col(df, name):
    return np.asarray(df[name], float)


def ecu_load(df, rev=None, rom=None, rate_hz: float = 25.0):
    """(values, used, note) for a table of log columns; raises NoEcuLoad if it cannot be done.
    df: anything indexed by column name (DataFrame, dict of arrays), short column names.
    rom: path of the bin the car ran.  rev: its label, used when rom is not given."""
    if "ECU_load" in df:
        v = _col(df, "ECU_load")
        if len(v) and np.isfinite(v).mean() >= 0.95:
            return v, ECU_LOGGED, "ECU_load channel"
    if rom is None:
        if rev is None:
            raise NoEcuLoad("the rev the car was running is not known")
        rom = bin_for_rev(rev)
    miss = [c for c in ("load", "RPM") if c not in df]
    if "MAP" in df:
        map_psi = _col(df, "MAP")
    elif "mrp" in df and "ATM(psi)" in df:
        map_psi = _col(df, "mrp") + _col(df, "ATM(psi)")
    else:
        miss.append("MAP")
    if miss:
        raise NoEcuLoad("log has no " + ", ".join(miss))
    v = calculate(_col(df, "load"), map_psi, _col(df, "RPM"), Path(rom).read_bytes(), rate_hz,
                  _col(df, "seam") if "seam" in df else None)
    return v, ECU_CALC, Path(rom).name


def cell_load(df, rev=None, rom=None, rate_hz: float = 25.0):
    """Like ecu_load(), but falls back to the log column, saying so in `used` and `note`."""
    try:
        return ecu_load(df, rev, rom, rate_hz)
    except NoEcuLoad as e:
        return _col(df, "load"), LOG, str(e)
