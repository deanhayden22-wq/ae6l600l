"""Everything the live view can read from this ECU, grouped for the picker.

Sources, in priority order (a later source never replaces an earlier one at
the same column name):
  1. logs/logcfg.txt          -> category "Your logcfg"; names match the logs
                                 and every analysis script, so they win.
  2. derived columns          -> scripts/combine_logs.py formulas (load, mrp...).
  3. RomRaider logger def     -> SSM standard parameters (P), switches (S) and
     (logger_STD_EN_v370.xml)    extended parameters (E) listed for this ECU ID.

Which P and S entries this ECU supports is read from the ROM, not guessed:
the CAN 0xAA (ECU info) handler at 0x09A500 replies with the 104 bytes at
0x0D97ED-0x0D9854. Bytes 3-7 are the ECU ID (8A12587007 in 20.19e), and
from byte 8 on are the capability bits RomRaider's ecubyteindex/ecubit
attributes index. E entries are "supported" when the def lists an address
for this ECU ID.

Categories for RomRaider entries are assigned from the parameter NAME by
keyword (see CATEGORY_RULES). That grouping is for finding things in the
picker only; it is not a claim about what the parameter does.
"""
from __future__ import annotations

import math
import re
import struct
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

import channels as chmod
import ecu_load                      # scripts/ is put on sys.path by liveview.py

RR_LOGGER_DEF = Path(r"C:/Users/Dean/Documents/Definitions/RomRaider/logger_STD_EN_v370.xml")
INFO_BLOCK = (0x0D97ED, 104)          # bytes the 0xAA reply is built from (see docstring)

CATEGORY_RULES = [
    ("AVCS & cams", r"VVT|AVCS|cam|valve timing|OCV"),
    ("Knock & timing", r"knock|timing|ignition|\bIAM\b|advance|retard|FLKC|FBKC|\bKCA\b"),
    ("Boost & wastegate", r"boost|wastegate|turbo|\bWG|manifold relative|\bTD\b"),
    ("Fueling", r"fuel|injector|\bIPW\b|A/F|AFR|lambda|O2|oxygen|enrich|\bCL\b|\bOL\b|closed loop|open loop|purge|evap"),
    ("Airflow & load", r"airflow|\bMAF\b|load|volumetric|manifold|\bMAP\b|atmospheric|barometric|pressure"),
    ("Throttle, pedal & torque", r"throttle|accelerator|pedal|torque|\bDBW\b|\bETC\b|tumble|TGV"),
    ("Temperatures", r"temp|ECT|IAT|coolant|exhaust gas|catalyst"),
    ("Speed, gear & clutch", r"engine speed|\brpm\b|vehicle speed|gear|clutch|neutral|cruise"),
    ("Idle", r"idle|ISC"),
    ("Electrical", r"volt|battery|alternator|current|duty|relay|fan|heater"),
]


def categorize(name: str) -> str:
    for cat, pat in CATEGORY_RULES:
        if re.search(pat, name, re.I):
            return cat
    return "Other"


@dataclass
class Entry:
    id: str                       # "cfg:RPM", "drv:load", "P8", "E120", "S5"
    name: str                     # column name used on screen and in recordings
    category: str
    units: str = ""
    desc: str = ""
    source: str = ""              # logcfg | derived | romraider
    supported: bool = True
    why: str = ""                 # why not supported
    addrs: List[int] = field(default_factory=list)
    decode: Optional[Callable[[bytes], float]] = None      # bytes (len(addrs)) -> value
    deps: List[str] = field(default_factory=list)            # entry ids
    calc: Optional[Callable[[Dict[str, float]], float]] = None  # values by entry id -> value

    def public(self):
        return {"id": self.id, "name": self.name, "category": self.category, "units": self.units,
                "desc": self.desc, "source": self.source, "supported": self.supported, "why": self.why,
                "nbytes": len(self.addrs), "addrs": self.addrs, "deps": self.deps,
                "calculated": self.calc is not None}


# ---------------------------------------------------------------------------

_INT_FMT = {"uint8": ">B", "int8": ">b", "uint16": ">H", "int16": ">h",
            "uint32": ">I", "int32": ">i", "float": ">f"}


def _raw(b: bytes, storagetype: Optional[str]):
    if storagetype in _INT_FMT and struct.calcsize(_INT_FMT[storagetype]) == len(b):
        return struct.unpack(_INT_FMT[storagetype], b)[0]
    return int.from_bytes(b, "big")


_REF = re.compile(r"\[([PE]\d+):([^\]]+)\]|\b([PE]\d+)\b")


def _compile_expr(expr: str):
    """RomRaider expr -> (python code, [(token, ref_id, units|None)])."""
    refs = []

    def sub(m):
        rid, units, bare = m.group(1), m.group(2), m.group(3)
        tok = "_r%d" % len(refs)
        refs.append((tok, rid or bare, units))
        return tok
    py = _REF.sub(sub, expr)
    if re.search(r"[^0-9.x+\-*/() _r]", py):
        raise ValueError("unsupported expr %r" % expr)
    return compile(py, "<expr>", "eval"), refs


def _safe_eval(code, env):
    try:
        v = eval(code, {"__builtins__": {}}, env)
        return float(v)
    except (ZeroDivisionError, OverflowError, TypeError, ValueError):
        return math.nan


def _info_block(rom: bytes) -> bytes:
    a, n = INFO_BLOCK
    return rom[a:a + n]


def _supported_bit(info: bytes, byteindex: Optional[str], bit: Optional[str]) -> Optional[bool]:
    if byteindex is None or bit is None:
        return None
    i, b = int(byteindex), int(bit)
    if i >= len(info):
        return False
    return bool(info[i] >> b & 1)


def build(rom: bytes, logcfg: List[chmod.Channel], rr_def: Path = RR_LOGGER_DEF) -> Dict[str, Entry]:
    info = _info_block(rom)
    ecu_id = info[3:8].hex().upper()
    entries: Dict[str, Entry] = {}
    names_taken = set()

    # 1. logcfg -----------------------------------------------------------
    for c in logcfg:
        e = Entry(id="cfg:" + c.name, name=c.name, category="Your logcfg",
                  units=c.units if len(c.units) <= 16 else "", source="logcfg",
                  desc="%s - logs/logcfg.txt id 0x%06X%s" % (c.comment or c.name, c.paramid,
                                                           " (float)" if c.isfloat else ""))
        if c.source == "ssmcan":
            e.addrs = c.addresses()
            e.decode = (lambda ch: (lambda b: ch.scale(ch.raw(b))))(c)
        else:
            e.supported, e.why = False, "OpenPort analog input (logcfg type=%s) - not readable over CAN" % c.source
        entries[e.id] = e
        names_taken.add(c.name)

    # 2. derived (combine_logs formulas) ----------------------------------
    tracker = ecu_load.Tracker(rom)
    def cfg(n): return "cfg:" + n
    derived = {
        "load": ([cfg("MAF"), cfg("RPM")], lambda v: v[cfg("MAF")] * 60 / v[cfg("RPM")] if v[cfg("RPM")] else math.nan),
        "load_ecu": ([cfg("MAF"), cfg("RPM"), cfg("MAP")],
                     lambda v: tracker.step(v[cfg("MAF")] * 60 / v[cfg("RPM")] if v[cfg("RPM")] else math.nan,
                                            v[cfg("MAP")], v[cfg("RPM")], time.monotonic())),
        "mrp": ([cfg("MAP"), cfg("ATM(psi)")], lambda v: v[cfg("MAP")] - v[cfg("ATM(psi)")]),
        "IDC": ([cfg("IPW"), cfg("RPM")], lambda v: v[cfg("IPW")] * v[cfg("RPM")] / 1200),
        "MAP_rel": ([cfg("MAP")], lambda v: v[cfg("MAP")] - 14.696),
        "correction": ([cfg("CL/OL"), cfg("AFC"), cfg("AFL"), cfg("FFB")],
                       lambda v: (v[cfg("AFC")] + v[cfg("AFL")]) if v[cfg("CL/OL")] == chmod.CL_CLOSED_LOOP
                       else math.nan),
    }
    for n, (deps, fn) in derived.items():
        if not all(d in entries for d in deps):
            continue
        e = Entry(id="drv:" + n, name=n, category="Your logcfg", units=chmod.DERIVED_UNITS.get(n, ""),
                  source="derived", desc="derived as in scripts/combine_logs.py", deps=deps, calc=fn)
        if n == "load_ecu":
            e.desc = "load the ECU looks tables up with, from the loaded ROM's load compensation (scripts/ecu_load.py)"
        if n == "correction":
            e.desc += " (closed-loop part only live: AFC + AFL when CL/OL = 8)"
        entries[e.id] = e
        names_taken.add(n)

    # 3. RomRaider logger def, SSM protocol -------------------------------
    if not rr_def.exists():
        return entries
    root = ET.parse(rr_def).getroot()
    ssm = next(p for p in root.iter("protocol") if p.get("id") == "SSM")

    def uniq(name):
        n, k = name, 2
        while n in names_taken:
            n = "%s (%d)" % (name, k); k += 1
        names_taken.add(n)
        return n

    pending_calc = []
    for p in ssm.find("parameters"):
        pid, name = p.get("id"), p.get("name")
        conv = p.find("conversions/conversion")
        if conv is None:
            continue
        units = conv.get("units", "")
        e = Entry(id=pid, name=uniq(name.strip()), category=categorize(name), units=units,
                  desc=(p.get("desc") or pid), source="romraider")
        sup = _supported_bit(info, p.get("ecubyteindex"), p.get("ecubit"))
        dep = p.find("depends")
        if dep is not None:
            e.deps = [r.get("parameter") for r in dep.findall("ref")]
            pending_calc.append((e, conv.get("expr")))
            e.category = "Calculated (RomRaider)"
        else:
            a = p.find("address")
            if a is None:
                continue
            base, ln = int(a.text, 16), int(a.get("length", "1"))
            e.addrs = [base + i for i in range(ln)]
            bit = a.get("bit")
            code, refs = _compile_expr(conv.get("expr"))
            st = conv.get("storagetype")
            if bit is not None:
                e.decode = (lambda bb, c=code: (lambda b: _safe_eval(c, {"x": (b[0] >> bb) & 1})))(int(bit))
            else:
                e.decode = (lambda c=code, st=st: (lambda b: _safe_eval(c, {"x": _raw(b, st)})))()
            if sup is False:
                e.supported, e.why = False, "ECU capability bit not set (ROM 0x%X byte %s bit %s)" % (
                    INFO_BLOCK[0] + int(p.get("ecubyteindex")), p.get("ecubyteindex"), p.get("ecubit"))
        entries[pid] = e

    for s in ssm.find("switches"):
        sid, name = s.get("id"), s.get("name")
        byte, bit = int(s.get("byte"), 16), int(s.get("bit"))
        e = Entry(id=sid, name=uniq(name.strip()), category="Switches", units="on/off",
                  desc="%s byte 0x%06X bit %d" % (sid, byte, bit), source="romraider",
                  addrs=[byte], decode=(lambda bb: (lambda b: float((b[0] >> bb) & 1)))(bit))
        # RomRaider's LoggerDefinitionHandler sets a switch's ecuBit from its
        # own `bit` attribute, so support = capability byte ecubyteindex, bit `bit`.
        sup = _supported_bit(info, s.get("ecubyteindex"), s.get("bit"))
        if sup is False:
            e.supported, e.why = False, "ECU capability bit not set (ROM 0x%X byte %s bit %s)" % (
                INFO_BLOCK[0] + int(s.get("ecubyteindex")), s.get("ecubyteindex"), s.get("bit"))
        entries[sid] = e

    for p in ssm.find("ecuparams"):
        pid, name = p.get("id"), p.get("name")
        conv = p.find("conversions/conversion")
        if conv is None:
            continue
        addr_el = None
        for ecu in p.findall("ecu"):
            if ecu_id in [x.strip().upper() for x in ecu.get("id", "").split(",")]:
                addr_el = ecu.find("address")
                break
        e = Entry(id=pid, name=uniq(name.strip().rstrip("*").strip() + "*"), category=categorize(name),
                  units=conv.get("units", ""), desc=(p.get("desc") or pid), source="romraider")
        if addr_el is None:
            e.supported, e.why = False, "no address for ECU ID %s in the RomRaider def" % ecu_id
        else:
            base, ln = int(addr_el.text, 16), int(addr_el.get("length", "1"))
            e.addrs = [base + i for i in range(ln)]
            code, _ = _compile_expr(conv.get("expr"))
            st = conv.get("storagetype")
            bit = addr_el.get("bit")
            if bit is not None:
                e.decode = (lambda bb, c=code: (lambda b: _safe_eval(c, {"x": (b[0] >> bb) & 1})))(int(bit))
            else:
                e.decode = (lambda c=code, st=st: (lambda b: _safe_eval(c, {"x": _raw(b, st)})))()
        entries[pid] = e

    for e, expr in pending_calc:
        try:
            code, refs = _compile_expr(expr)
        except ValueError:
            e.supported, e.why = False, "formula not supported"
            continue
        missing = [r for _, r, _ in refs if r not in entries or not entries[r].supported]
        if missing:
            e.supported, e.why = False, "needs %s, not available" % ", ".join(sorted(set(missing)))
        e.deps = sorted({r for _, r, _ in refs})
        e.calc = (lambda c=code, refs=refs: (lambda v: _safe_eval(c, {t: v.get(r, math.nan) for t, r, _ in refs})))()

    return entries


def ecu_id(rom: bytes) -> str:
    return _info_block(rom)[3:8].hex().upper()


def resolve(entries: Dict[str, Entry], selected: List[str]) -> List[Entry]:
    """Selected entries plus everything they depend on, dependencies first."""
    out: List[Entry] = []
    seen = set()

    def add(i):
        if i in seen or i not in entries:
            return
        seen.add(i)
        for d in entries[i].deps:
            add(d)
        out.append(entries[i])
    for i in selected:
        add(i)
    return out


class Plan:
    """Pack the read entries' addresses (deduplicated) into 0xA8 requests."""
    MAX = 84

    def __init__(self, reads: List[Entry]):
        self.reads = [e for e in reads if e.addrs and e.supported]
        self.calcs = [e for e in reads if e.calc is not None and e.supported]
        uniq: List[int] = []
        pos: Dict[int, int] = {}
        for e in self.reads:
            for a in e.addrs:
                if a not in pos:
                    pos[a] = len(uniq); uniq.append(a)
        self.addresses = uniq
        self.pos = pos
        self.requests = []
        for i in range(0, len(uniq), self.MAX):
            chunk = uniq[i:i + self.MAX]
            body = bytearray([0xA8, 0x00])
            for a in chunk:
                body += a.to_bytes(3, "big")
            self.requests.append(bytes(body))

    def decode(self, replies: List[bytes]) -> Dict[str, float]:
        data = bytearray()
        for r in replies:
            if not r or r[0] != 0xE8:
                raise ValueError("unexpected reply %s" % r[:8].hex(" "))
            data += r[1:]
        vals: Dict[str, float] = {}
        for e in self.reads:
            try:
                b = bytes(data[self.pos[a]] for a in e.addrs)
                vals[e.id] = e.decode(b)
            except (IndexError, TypeError, struct.error):
                vals[e.id] = math.nan
        for e in self.calcs:
            vals[e.id] = e.calc(vals)
        return vals
