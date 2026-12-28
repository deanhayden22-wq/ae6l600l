#!/usr/bin/env python3
"""Live view for the AE5L600L WRX: pick channels, watch gauges, see where you
are on any ROM table, record to CSV.

    python scripts/liveview/liveview.py --live                 # car, OpenPort over CAN
    python scripts/liveview/liveview.py --replay "logs/12-9 20.19e/12-9 20.19e.csv"
then open http://127.0.0.1:8765

Over CAN it only reads: SSM 0xA8 (read addresses) and 0xAA (ECU info),
through the 32-bit bridge (j2534_bridge.exe; build with build_bridge.ps1).
The one thing it can write is the three ECU adjustments in kline.py (timing
retard 0-5 deg, idle adjust A/C off / on), over K-line, only when you press
Set in the page. The bridge refuses any other K-line write on its own.

What can be read: catalog.py (logs/logcfg.txt + combine_logs derived columns
+ RomRaider's logger definition, filtered by the capability bits in the ROM).
What IS read: exactly the channels picked in the page (plus anything a
picked calculated channel needs), saved in selection.json next to this file.
Tables: the repo definition XMLs via scripts/defs.py, read from the ROM bin.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import queue
import subprocess
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "scripts"))

import catalog                    # noqa: E402
import channels as chmod          # noqa: E402
import ecu_load                   # noqa: E402
import kline                      # noqa: E402

BRIDGE = HERE / "j2534_bridge.exe"
STATIC = HERE / "static"
REC_DIR = REPO / "logs" / "liveview"
SELECTION_FILE = HERE / "selection.json"

# Table axis name (definition XMLs) -> channel NAME that feeds it. Names are
# the logcfg / combine_logs column names. Units checked against the axis
# scaling's display units: RPM, g/rev, F, F, raw, psi, psi rel. sea level,
# g/s, %.
AXIS_CHANNEL = {
    "Engine Speed": "RPM",
    "Engine Load": "load_ecu",        # the ECU's load, not MAF*60/RPM; see scripts/ecu_load.py
    "Coolant Temperature": "ECT",
    "Coolant Temp": "ECT",
    "Intake Temperature": "IAT",
    "Requested Torque": "RQTQ",
    "Atmospheric Pressure": "ATM(psi)",
    "Manifold Pressure": "MAP_rel",
    "Mass Airflow": "MAF",
    "Accelerator Pedal Angle": "Accelerator",
}


def finite_or_none(v):
    return v if isinstance(v, (int, float)) and math.isfinite(v) else None


# --------------------------------------------------------------------------
# selection + catalog
# --------------------------------------------------------------------------

class Selection:
    """The catalog and which entries are picked. Thread-safe swap."""

    def __init__(self, entries: Dict[str, catalog.Entry], default_ids: List[str], persist: bool):
        self.entries = entries
        self.persist = persist
        self.lock = threading.Lock()
        ids = default_ids
        if persist and SELECTION_FILE.exists():
            try:
                saved = json.loads(SELECTION_FILE.read_text())["selected"]
                ids = [i for i in saved if i in entries and entries[i].supported] or default_ids
            except (ValueError, KeyError):
                pass
        self.set(ids, save=False)

    def set(self, ids: List[str], save: bool = True):
        ids = [i for i in dict.fromkeys(ids) if i in self.entries and self.entries[i].supported]
        reads = catalog.resolve(self.entries, ids)
        with self.lock:
            self.selected = ids
            self.reads = reads
            self.version = getattr(self, "version", 0) + 1
        if save and self.persist:
            SELECTION_FILE.write_text(json.dumps({"selected": ids}, indent=1))

    @property
    def names(self) -> List[str]:
        return [self.entries[i].name for i in self.selected]


# --------------------------------------------------------------------------
# hub: latest sample, subscribers, recording
# --------------------------------------------------------------------------

class Hub:
    def __init__(self, sel: Selection):
        self.sel = sel
        self.lock = threading.Lock()
        self.subs: List[queue.Queue] = []
        self.status: Dict[str, object] = {"mode": "", "state": "starting", "message": "",
                                          "rate_hz": 0.0, "ecu": "", "vbatt": None,
                                          "recording": None, "addresses": 0, "requests": 0}
        self._rec_file = None
        self._rec_writer = None
        self._rec_cols: List[str] = []
        self._rec_n = 0
        self._t_hist: List[float] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=200)
        with self.lock:
            self.subs.append(q)
        q.put(("status", dict(self.status)))
        return q

    def unsubscribe(self, q):
        with self.lock:
            if q in self.subs:
                self.subs.remove(q)

    def _fan(self, kind, payload):
        with self.lock:
            subs = list(self.subs)
        for q in subs:
            try:
                q.put_nowait((kind, payload))
            except queue.Full:
                pass

    def set_status(self, **kw):
        with self.lock:
            self.status.update(kw)
            st = dict(self.status)
        self._fan("status", st)

    def publish(self, t: float, by_name: Dict[str, float]):
        now = time.monotonic()
        self._t_hist.append(now)
        self._t_hist = [x for x in self._t_hist if now - x < 2.0]
        if len(self._t_hist) > 2:
            self.status["rate_hz"] = round((len(self._t_hist) - 1) / (self._t_hist[-1] - self._t_hist[0]), 1)
        if self._rec_writer:
            row = [self._rec_n, round(t, 3)]
            for n in self._rec_cols:
                v = by_name.get(n)
                row.append(v if finite_or_none(v) is not None else "")
            self._rec_writer.writerow(row)
            self._rec_n += 1
        self._fan("sample", {"t": round(t, 3), "v": {k: finite_or_none(v) for k, v in by_name.items()}})

    def start_recording(self) -> str:
        REC_DIR.mkdir(parents=True, exist_ok=True)
        path = REC_DIR / ("liveview_%s.csv" % datetime.now().strftime("%Y-%m-%d_%H%M%S"))
        self._rec_cols = list(self.sel.names)
        self._rec_file = open(path, "w", newline="")
        self._rec_writer = csv.writer(self._rec_file)
        self._rec_writer.writerow(["sample", "time"] + self._rec_cols)
        self._rec_n = 0
        self.set_status(recording=str(path.relative_to(REPO)).replace("\\", "/"))
        return str(path)

    def stop_recording(self):
        if self._rec_file:
            self._rec_file.close()
        self._rec_file = self._rec_writer = None
        self.set_status(recording=None)

    @property
    def recording(self) -> bool:
        return self._rec_writer is not None


# --------------------------------------------------------------------------
# sources
# --------------------------------------------------------------------------

class LiveSource(threading.Thread):
    daemon = True

    def __init__(self, hub: Hub, sel: Selection):
        super().__init__()
        self.hub, self.sel = hub, sel
        self.proc: Optional[subprocess.Popen] = None
        self.jobs: queue.Queue = queue.Queue()
        self.kline_open = False
        self.kline_mode = ""          # "alongside CAN" | "switching off CAN"

    # ---- adjustment jobs (run on this thread, between polls) -------------
    def submit(self, fn, timeout: float = 15.0) -> Dict[str, object]:
        if self.hub.status.get("state") != "connected":
            return {"ok": False, "message": "not connected to the car (%s)" % (self.hub.status.get("message") or self.hub.status.get("state"))}
        done = threading.Event()
        box: Dict[str, object] = {}

        def job():
            try:
                box.update(fn())
            except Exception as e:                      # noqa: BLE001
                box.update({"ok": False, "message": str(e)})
            done.set()
        self.jobs.put(job)
        if not done.wait(timeout):
            return {"ok": False, "message": "timed out waiting for the cable"}
        return box

    def _run_jobs(self):
        while True:
            try:
                job = self.jobs.get_nowait()
            except queue.Empty:
                return
            job()

    def _kreq(self, frame: bytes) -> bytes:
        r = self._cmd("KREQ " + frame.hex())
        if not r.startswith("KRSP"):
            raise RuntimeError(r[4:] if r.startswith("ERR") else r)
        return kline.reply_payload(bytes.fromhex(r[5:]))

    def _with_kline(self, work):
        """Run work() with a K-line channel open. Keep CAN open if the cable
        allows both at once; otherwise close CAN, do the work, reopen CAN."""
        if not self.kline_open:
            r = self._cmd("KOPEN")
            if r.startswith("OK"):
                self.kline_open, self.kline_mode = True, "alongside CAN"
            else:
                self._cmd("CANCLOSE")
                r2 = self._cmd("KOPEN")
                if not r2.startswith("OK"):
                    self._cmd("OPEN")
                    raise RuntimeError("could not open K-line: %s / %s" % (r[4:], r2[4:]))
                try:
                    self.kline_mode = "switching off CAN"
                    return work()
                finally:
                    self._cmd("KCLOSE")
                    self._cmd("OPEN")
        return work()

    def _read_adjust(self) -> Dict[str, float]:
        order = list(kline.SETTINGS.values())
        p = self._kreq(kline.read_frame(order))
        if p[0] != 0xE8 or len(p) != 1 + len(order):
            raise RuntimeError("unexpected read reply %s" % p.hex(" "))
        return {s.key: s.display(p[1 + i]) for i, s in enumerate(order)}

    def adjust_read(self):
        vals = self._with_kline(self._read_adjust)
        st = {"values": vals, "message": "read from ECU over K-line (%s)" % self.kline_mode,
              "time": datetime.now().strftime("%H:%M:%S")}
        self.hub.set_status(adjust=st)
        return {"ok": True, **st}

    def adjust_set(self, changes: Dict[str, float]):
        def work():
            acks = {}
            for key, val in changes.items():
                s = kline.SETTINGS[key]
                p = self._kreq(kline.write_frame(s, val))
                if p[0] != 0xF8 or len(p) != 2:
                    raise RuntimeError("unexpected write reply %s" % p.hex(" "))
                acks[key] = s.display(p[1])
            return acks, self._read_adjust()
        acks, vals = self._with_kline(work)
        bad = [k for k, v in changes.items() if vals.get(k) != v]
        msg = ("ECU accepted; reads back %s" % ", ".join(
            "%s %g" % (kline.SETTINGS[k].label, vals[k]) for k in changes))
        if bad:
            msg = "ECU replied but reads back a different value for %s" % ", ".join(bad)
        st = {"values": vals, "message": msg + " (K-line, %s)" % self.kline_mode,
              "time": datetime.now().strftime("%H:%M:%S")}
        self.hub.set_status(adjust=st)
        return {"ok": not bad, **st}

    def _cmd(self, line: str) -> str:
        assert self.proc and self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        reply = self.proc.stdout.readline()
        if not reply:
            raise RuntimeError("bridge exited")
        return reply.strip()

    def _start_bridge(self):
        if not BRIDGE.exists():
            raise RuntimeError("j2534_bridge.exe not built - run scripts\\liveview\\build_bridge.ps1")
        cmd = [sys.executable, str(BRIDGE)] if BRIDGE.suffix == ".py" else [str(BRIDGE)]
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     text=True, bufsize=1,
                                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def run(self):
        self.hub.set_status(mode="live", state="connecting")
        t0 = time.monotonic()
        while True:
            try:
                if self.proc is None or self.proc.poll() is not None:
                    self._start_bridge()
                r = self._cmd("OPEN")
                if not r.startswith("OK"):
                    raise RuntimeError(r[4:] if r.startswith("ERR") else r)
                v = self._cmd("VBATT")
                vb = round(int(v.split()[1]) / 1000, 2) if v.startswith("OK") else None
                info = self._cmd("REQ AA")
                ecu = ""
                if info.startswith("RSP"):
                    b = bytes.fromhex(info[4:])
                    ecu = b[4:9].hex().upper() if len(b) >= 9 else b.hex()
                self.hub.set_status(state="connected", message="", vbatt=vb, ecu=ecu)
                last_vbatt = time.monotonic()
                plan, plan_ver = None, -1
                while True:
                    self._run_jobs()
                    if plan_ver != self.sel.version:
                        with self.sel.lock:
                            plan, plan_ver = catalog.Plan(self.sel.reads), self.sel.version
                        self.hub.set_status(addresses=len(plan.addresses), requests=len(plan.requests))
                    replies = []
                    for req in plan.requests:
                        r = self._cmd("REQ " + req.hex())
                        if not r.startswith("RSP"):
                            raise RuntimeError(r[4:] if r.startswith("ERR") else r)
                        replies.append(bytes.fromhex(r[4:]))
                    vals = plan.decode(replies) if plan.requests else {}
                    by_name = {self.sel.entries[i].name: v for i, v in vals.items()}
                    self.hub.publish(time.monotonic() - t0, by_name)
                    if not plan.requests:
                        time.sleep(0.2)
                    if time.monotonic() - last_vbatt > 10:
                        last_vbatt = time.monotonic()
                        v = self._cmd("VBATT")
                        if v.startswith("OK"):
                            self.hub.set_status(vbatt=round(int(v.split()[1]) / 1000, 2))
            except Exception as e:                      # noqa: BLE001
                self.hub.set_status(state="error", message=str(e), rate_hz=0.0)
                self.kline_open = False
                self._run_jobs()      # jobs queued before the drop fail fast via submit()'s state check next time
                try:
                    if self.proc and self.proc.poll() is None:
                        self._cmd("CLOSE")
                except Exception:                       # noqa: BLE001
                    self.proc = None
                time.sleep(2.0)


def replay_catalog(path: Path, logcfg: List[chmod.Channel], ecu: bool = False) -> Dict[str, catalog.Entry]:
    with open(path, newline="") as f:
        header = next(csv.reader(f))
    units = {c.name: (c.units if len(c.units) <= 16 else "") for c in logcfg}
    units.update(chmod.DERIVED_UNITS)
    cfg_names = set(units)
    comments = {c.name: c.comment for c in logcfg}
    out: Dict[str, catalog.Entry] = {}
    for col in header:
        if col in ("sample", "time", "src", "seam"):
            continue
        out["csv:" + col] = catalog.Entry(id="csv:" + col, name=col,
                                          category="Your logcfg" if col in cfg_names else "From this log",
                                          units=units.get(col, ""), source="log",
                                          desc=((comments.get(col) + " - ") if comments.get(col) else "") + "column in " + path.name)
    if "csv:MAP" in out and "csv:MAP_rel" not in out:
        out["csv:MAP_rel"] = catalog.Entry(id="csv:MAP_rel", name="MAP_rel", category="Your logcfg",
                                           units=chmod.DERIVED_UNITS["MAP_rel"], source="derived",
                                           desc="MAP - 14.696")
    if ecu:
        out["csv:load_ecu"] = catalog.Entry(id="csv:load_ecu", name="load_ecu", category="Your logcfg",
                                            units=chmod.DERIVED_UNITS["load_ecu"], source="derived",
                                            desc="load the ECU looks tables up with (scripts/ecu_load.py)")
    return out


def replay_tracker(path: Path, rom_arg: Optional[str]):
    """(tracker or None, message) for load_ecu in a replay.  Uses the bin the log map names, or --rom."""
    with open(path, newline="") as f:
        cols = next(csv.reader(f))
    if not {"load", "RPM", "MAP"} <= set(cols):
        return None, "this log has no load, RPM or MAP column"
    rev = ecu_load.rev_for_log(path)
    try:
        rom = ecu_load.bin_for_rev(rev) if rev else Path(rom_arg) if rom_arg else None
    except ecu_load.NoEcuLoad as e:
        return None, str(e)
    if rom is None:
        return None, "log is not in logs/rom_rev_map.csv; pass --rom"
    return ecu_load.Tracker(rom.read_bytes()), "calculated with %s" % rom.name


class ReplaySource(threading.Thread):
    daemon = True

    def __init__(self, hub: Hub, path: Path, speed: float, start: float, loop: bool, tracker=None):
        super().__init__()
        self.tracker = tracker
        self.hub, self.path, self.speed, self.start_s, self.loop = hub, path, speed, start, loop
        self.paused = False

    def run(self):
        self.hub.set_status(mode="replay", state="playing", message=str(self.path.name))
        while True:
            with open(self.path, newline="") as f:
                rd = csv.DictReader(f)
                wall0 = t_first = None
                for row in rd:
                    try:
                        t = float(row.get("time") or 0)
                    except ValueError:
                        continue
                    if t < self.start_s:
                        continue
                    if t_first is None:
                        t_first, wall0 = t, time.monotonic()
                    while self.paused:
                        time.sleep(0.1)
                        wall0 = time.monotonic() - (t - t_first) / self.speed
                    dt = wall0 + (t - t_first) / self.speed - time.monotonic()
                    if dt > 0:
                        time.sleep(dt)
                    elif dt < -1.0:          # fell behind, or a time jump at a seam: resync
                        t_first, wall0 = t, time.monotonic()
                    vals: Dict[str, float] = {}
                    for k, s in row.items():
                        if k in (None, "sample", "time", "src", "seam"):
                            continue
                        try:
                            vals[k] = float(s)
                        except (TypeError, ValueError):
                            vals[k] = float("nan")
                    if "MAP" in vals and "MAP_rel" not in vals:
                        vals["MAP_rel"] = vals["MAP"] - 14.696
                    if self.tracker:
                        ecu = vals.get("ECU_load", float("nan"))
                        calc = self.tracker.step(vals["load"], vals["MAP"], vals["RPM"], t)
                        vals["load_ecu"] = ecu if math.isfinite(ecu) else calc
                    self.hub.publish(t, vals)
            if not self.loop:
                self.hub.set_status(state="finished")
                return


# --------------------------------------------------------------------------
# ROM tables
# --------------------------------------------------------------------------

class Tables:
    def __init__(self, rom_path: Path):
        import defs
        self.defs = defs.load()
        self.rom_path = rom_path
        self.reload()

    def reload(self):
        self.rom = self.rom_path.read_bytes()
        self.loaded_at = datetime.now().strftime("%H:%M:%S")

    def listing(self):
        items = []
        for t in self.defs.search(""):
            if t.type not in ("2D", "3D") or not t.readable:
                continue
            axes = [a for a in (t.x_axis, t.y_axis) if a is not None]
            if not axes or not all(AXIS_CHANNEL.get(a.name) for a in axes):
                continue
            if t.type == "3D" and len(axes) != 2:
                continue
            items.append({"name": t.name, "category": t.category or "", "type": t.type,
                          "axes": [a.name for a in axes],
                          "channels": [AXIS_CHANNEL[a.name] for a in axes]})
        items.sort(key=lambda d: (d["category"], d["name"]))
        return items

    def _axis_json(self, a):
        if a is None:
            return {"name": "", "channel": None, "units": "", "values": [], "labels": []}
        vals = a.read(self.rom)
        return {"name": a.name, "channel": AXIS_CHANNEL.get(a.name),
                "units": a.scaling.units if a.scaling else "",
                "values": vals, "labels": [a.scaling.fmt(v) if a.scaling else str(v) for v in vals]}

    def table(self, name: str):
        t = self.defs.get(name)
        s = t.scaling
        data = t.read(self.rom)
        if t.type == "2D":
            xa, ya, rows = (t.x_axis or t.y_axis), None, [data]
        else:
            xa, ya, rows = t.x_axis, t.y_axis, data
        return {"name": t.name, "category": t.category, "type": t.type,
                "address": "0x%05X" % t.address, "units": s.units if s else "",
                "x": self._axis_json(xa), "y": self._axis_json(ya),
                "data": rows, "text": [[s.fmt(v) for v in r] for r in rows],
                "rom": self.rom_path.name, "loaded_at": self.loaded_at}


def newest_rom() -> Path:
    bins = sorted((REPO / "rom").glob("AE5L600L 20g rev *.bin"), key=lambda p: p.stat().st_mtime)
    if not bins:
        raise SystemExit("no 'AE5L600L 20g rev *.bin' in rom/ - pass --rom")
    return bins[-1]


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------

def make_handler(hub: Hub, sel: Selection, tables: Tables, source, mode: str):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _json(self, obj, code=200):
            b = json.dumps(obj, allow_nan=False, default=finite_or_none).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def do_GET(self):
            u = urlparse(self.path)
            q = parse_qs(u.query)
            if u.path in ("/", "/index.html"):
                b = (STATIC / "index.html").read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            elif u.path == "/api/catalog":
                plan = catalog.Plan(sel.reads)
                self._json({"mode": mode, "entries": [e.public() for e in sel.entries.values()],
                            "selected": sel.selected, "addresses": len(plan.addresses),
                            "requests": len(plan.requests), "max_per_request": catalog.Plan.MAX})
            elif u.path == "/api/adjust":
                self._json({"available": mode == "live",
                            "settings": [{"key": s.key, "label": s.label, "units": s.units,
                                          "values": list(s.values), "neutral": s.neutral}
                                         for s in kline.SETTINGS.values()],
                            "state": hub.status.get("adjust")})
            elif u.path == "/api/tables":
                self._json({"tables": tables.listing(), "rom": tables.rom_path.name})
            elif u.path == "/api/table":
                try:
                    self._json(tables.table(q["name"][0]))
                except Exception as e:                  # noqa: BLE001
                    self._json({"error": str(e)}, 400)
            elif u.path == "/api/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                sub = hub.subscribe()
                try:
                    last_status = 0.0
                    while True:
                        try:
                            kind, payload = sub.get(timeout=1.0)
                        except queue.Empty:
                            kind, payload = "status", dict(hub.status)
                        if kind == "sample" and time.monotonic() - last_status > 1.0:
                            last_status = time.monotonic()
                            self.wfile.write(b"event: status\ndata: " + json.dumps(hub.status).encode() + b"\n\n")
                        self.wfile.write(("event: %s\ndata: " % kind).encode() +
                                         json.dumps(payload, allow_nan=False, default=finite_or_none).encode() +
                                         b"\n\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    pass
                finally:
                    hub.unsubscribe(sub)
            else:
                self.send_error(404)

        def do_POST(self):
            u = urlparse(self.path)
            if u.path == "/api/select":
                if hub.recording:
                    self._json({"error": "stop recording before changing channels"}, 409)
                    return
                sel.set(self._body().get("selected", []))
                plan = catalog.Plan(sel.reads)
                self._json({"selected": sel.selected, "addresses": len(plan.addresses),
                            "requests": len(plan.requests)})
            elif u.path.startswith("/api/adjust/"):
                if not isinstance(source, LiveSource):
                    self._json({"ok": False, "message": "adjustments only work in --live mode"}, 409)
                    return
                body = self._body()
                try:
                    if u.path == "/api/adjust/read":
                        res = source.submit(source.adjust_read)
                    elif u.path == "/api/adjust/set":
                        key, val = body.get("key"), body.get("value")
                        if key not in kline.SETTINGS:
                            raise ValueError("unknown setting %r" % key)
                        kline.SETTINGS[key].raw(val)          # validates before queueing
                        res = source.submit(lambda: source.adjust_set({key: val}))
                    elif u.path == "/api/adjust/reset":
                        res = source.submit(lambda: source.adjust_set(
                            {k: s.neutral for k, s in kline.SETTINGS.items()}))
                    else:
                        self.send_error(404); return
                except ValueError as e:
                    res = {"ok": False, "message": str(e)}
                self._json(res, 200 if res.get("ok") else 409)
            elif u.path == "/api/record/start":
                self._json({"path": hub.start_recording()})
            elif u.path == "/api/record/stop":
                hub.stop_recording(); self._json({"ok": True})
            elif u.path == "/api/rom/reload":
                tables.reload(); self._json({"ok": True, "loaded_at": tables.loaded_at})
            elif u.path == "/api/replay/pause" and isinstance(source, ReplaySource):
                source.paused = not source.paused
                hub.set_status(state="paused" if source.paused else "playing")
                self._json({"paused": source.paused})
            else:
                self.send_error(404)

    return H


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--live", action="store_true", help="read the car through the OpenPort (CAN)")
    g.add_argument("--replay", metavar="CSV", help="play back a recorded log at real time")
    ap.add_argument("--speed", type=float, default=1.0, help="replay speed multiplier")
    ap.add_argument("--start", type=float, default=0.0, help="replay: skip to this log time (s)")
    ap.add_argument("--loop", action="store_true", help="replay: start over at the end")
    ap.add_argument("--rom", help="ROM bin for tables and ECU capabilities (default: newest rom/AE5L600L 20g rev *.bin)")
    ap.add_argument("--logcfg", default=str(chmod.LOGCFG), help="channel config (default logs/logcfg.txt)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--bridge", help=argparse.SUPPRESS)   # testing: a stand-in bridge program (.exe or .py)
    a = ap.parse_args()
    if a.bridge:
        global BRIDGE
        BRIDGE = Path(a.bridge)

    logcfg = chmod.load_logcfg(Path(a.logcfg))
    rom = Path(a.rom) if a.rom else newest_rom()
    tables = Tables(rom)

    if a.live:
        entries = catalog.build(tables.rom, logcfg)
        default = [i for i, e in entries.items() if e.source in ("logcfg", "derived") and e.supported]
        sel = Selection(entries, default, persist=True)
        hub = Hub(sel)
        src = LiveSource(hub, sel)
        mode = "live"
        print("ECU ID from ROM: %s" % catalog.ecu_id(tables.rom))
    else:
        p = Path(a.replay)
        if not p.is_absolute():
            p = (Path.cwd() / p) if (Path.cwd() / p).exists() else REPO / p
        tracker, why = replay_tracker(p, a.rom)
        if tracker is None:
            AXIS_CHANNEL["Engine Load"] = "load"
            print("WARNING: load tables follow the log's plain load column: %s" % why)
        else:
            print("ECU load: %s" % why)
        entries = replay_catalog(p, logcfg, ecu=tracker is not None)
        sel = Selection(entries, list(entries), persist=False)
        hub = Hub(sel)
        src = ReplaySource(hub, p, a.speed, a.start, a.loop, tracker)
        mode = "replay"
    src.start()

    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(hub, sel, tables, src, mode))
    print("ROM for tables: %s" % rom.name)
    print("open http://127.0.0.1:%d" % a.port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        hub.stop_recording()


if __name__ == "__main__":
    main()
