"""Channel definitions for the live view, read from the OpenPort logcfg.txt.

`logs/logcfg.txt` is the single source of truth for what gets logged, how
many bytes each channel is and how it is scaled -- the same file the
OpenPort's SD-card logger uses. Nothing is re-declared here.

Derived columns (load, mrp, IDC, correction) are built in catalog.py with
the formulas from scripts/combine_logs.py.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

REPO = Path(__file__).resolve().parents[2]
LOGCFG = REPO / "logs" / "logcfg.txt"

CL_CLOSED_LOOP = 8
CL_OPEN_LOOP = 10


@dataclass
class Channel:
    name: str
    paramid: int
    databits: int = 8
    isfloat: bool = False
    rpn: str = "x"
    units: str = ""
    source: str = "ssmcan"      # 'ssmcan' | 'adc'
    sampinterval: int = 1
    comment: str = ""           # the ;Pxx/Exx line above it in logcfg.txt

    @property
    def nbytes(self) -> int:
        return 4 if self.isfloat else max(1, self.databits // 8)

    def addresses(self) -> List[int]:
        """One SSM address per byte, the way the OpenPort SD logger asks.

        Tagged RAM reads (0xFFxxxx) go through the read patch
        (docs/ssm-read-patch.md); untagged ids are stock getter indices.
        """
        return [self.paramid + i for i in range(self.nbytes)]

    def raw(self, b: bytes) -> float:
        if self.isfloat:
            return struct.unpack(">f", b)[0]
        return int.from_bytes(b, "big")

    def scale(self, x: float) -> float:
        return rpn_eval(self.rpn, x)


def rpn_eval(expr: str, x: float, env: Optional[Dict[str, float]] = None) -> float:
    stack: List[float] = []
    for tok in [t.strip() for t in expr.split(",") if t.strip()]:
        if tok in ("+", "-", "*", "/"):
            b = stack.pop(); a = stack.pop()
            if tok == "+": stack.append(a + b)
            elif tok == "-": stack.append(a - b)
            elif tok == "*": stack.append(a * b)
            else: stack.append(a / b if b else float("nan"))
        elif tok == "x":
            stack.append(x)
        elif env and tok in env:
            stack.append(env[tok])
        else:
            stack.append(float(tok))
    if len(stack) != 1:
        raise ValueError("bad rpn %r" % expr)
    return stack[0]


_UNITS = re.compile(r"\(([^()]*)\)\s*$")


def load_logcfg(path: Path = LOGCFG) -> List[Channel]:
    chans: List[Channel] = []
    cur: Dict[str, str] = {}
    ctype = None
    last_comment = ""

    def flush():
        nonlocal cur
        if "paramname" in cur:
            units = ""
            m = _UNITS.search(cur.get("_comment", ""))
            if m:
                units = m.group(1).strip()
            chans.append(Channel(
                name=cur["paramname"],
                paramid=int(cur.get("paramid", "0"), 0),
                databits=int(cur.get("databits", "8")),
                isfloat=cur.get("isfloat", "0").strip() == "1",
                rpn=cur.get("scalingrpn", "x"),
                units=units,
                source=cur.get("_type", "ssmcan"),
                sampinterval=int(cur.get("sampinterval", "1")),
                comment=cur.get("_comment", "").lstrip(";").strip(),
            ))
        cur = {}

    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s.startswith(";"):
            last_comment = s
            continue
        if "=" not in s:
            continue
        k, v = [p.strip() for p in s.split("=", 1)]
        k = k.lower()
        if k == "type":
            flush(); ctype = v.lower(); continue
        if k in ("conditionrpn", "action"):
            flush(); continue
        if k == "paramname":
            flush()
            cur = {"_type": ctype or "ssmcan", "_comment": last_comment}
        cur[k] = v
    flush()
    return chans


# ---- derived columns (scripts/combine_logs.py formulas) --------------------

DERIVED_UNITS = {"correction": "%", "load": "g/rev", "load_ecu": "g/rev", "mrp": "psi", "IDC": "%",
                 "MAP_rel": "psi rel. sea level"}
