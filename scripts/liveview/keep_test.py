#!/usr/bin/env python3
"""Does the ECU's kept memory survive key-off? Write four bytes, switch off, read them again. Nothing is flashed.

    py scripts/liveview/keep_test.py write     key on, engine OFF: writes A5 5A C3 3C to 0xFFFF3FE4, then reads it back
    py scripts/liveview/keep_test.py read      after the key has been off: are the bytes still there?
    py scripts/liveview/keep_test.py clear     puts the four bytes back to 0

Runs on the Windows laptop with the OpenPort in the OBD port. Close RomRaider and live view first: only one program can
use the cable. Rebuild the bridge once with build_bridge.ps1 before the first use.

Wait at least 15 minutes with the key off, because the ECU can hold its own power for up to 10. Then repeat overnight.

Why 0xFFFF3FE4: it is the lowest address the ECU's stock K-line block write (0xB0) can reach (corrections item 283), it
sits right after the unused kept block planned for valet mode, and no code uses it except the clear at start-up.
Every result is added to logs/keep_test.txt. j2534_bridge.exe has its own list and refuses any other write.
"""
from __future__ import annotations

import os
import struct
import subprocess
import sys
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kline  # noqa: E402

CELL = 0xFF3FE4
PATTERN, ZERO = bytes.fromhex("A55AC33C"), bytes(4)
TRIMS = (0xFF316C, 0xFF3174, 0xFF317C, 0xFF3184)             # the four learned fuel trims (item 116)
ADDRS = ([CELL + i for i in range(4)] + [0xFF2000, 0xFF2001] + [0xFF6624 + i for i in range(4)]
         + [t + i for t in TRIMS for i in range(4)])
LOG = os.path.join(HERE, "..", "..", "logs", "keep_test.txt")


def read_frame() -> bytes:
    return kline.frame(b"\xA8\x00" + b"".join(a.to_bytes(3, "big") for a in ADDRS))


def write_frame(data: bytes) -> bytes:
    if data not in (PATTERN, ZERO):
        raise ValueError("only the test bytes or zeros")
    return kline.frame(b"\xB0" + CELL.to_bytes(3, "big") + data)


def parse_read(p: bytes) -> dict:
    if p[0] != 0xE8 or len(p) != 1 + len(ADDRS):
        raise RuntimeError("unexpected read reply %s" % p.hex(" "))
    d = p[1:]
    return {"cell": d[:4], "marker": d[4:6], "rpm": struct.unpack(">f", d[6:10])[0],
            "trims": struct.unpack(">4f", d[10:26])}


def verdict(r: dict) -> str:
    trims = any(abs(t) > 1e-6 for t in r["trims"])
    if r["cell"] == PATTERN:
        return "KEPT: the four test bytes are there."
    if r["cell"] == ZERO:
        return ("NOT KEPT: the test bytes read 0, but learned fuel trims are still there, so only our bytes were lost."
                if trims else "WIPED: the test bytes and the learned fuel trims all read 0, so the whole kept memory was cleared"
                " (battery, flash, or a failed check).")
    return "CHANGED: the bytes are neither the test bytes nor 0. Something wrote there."


class Bridge:
    def __init__(self, cmd=None):
        exe = os.path.join(HERE, "j2534_bridge.exe")
        if cmd is None and not os.path.exists(exe):
            raise SystemExit("j2534_bridge.exe is missing. Run build_bridge.ps1 first.")
        self.p = subprocess.Popen(cmd or [exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def cmd(self, line: str) -> str:
        self.p.stdin.write(line + "\n"); self.p.stdin.flush()
        r = self.p.stdout.readline().strip()
        if not r or r.startswith("ERR"):
            raise RuntimeError(r[4:] if r else "the bridge stopped")
        return r

    def ask(self, frame: bytes) -> bytes:
        return kline.reply_payload(bytes.fromhex(self.cmd("KREQ " + frame.hex())[5:]))

    def close(self):
        try:
            self.p.stdin.write("QUIT\n"); self.p.stdin.flush(); self.p.wait(5)
        except Exception:                                    # noqa: BLE001
            self.p.kill()


def run(what: str, b) -> str:
    b.cmd("KOPEN")
    now = parse_read(b.ask(read_frame()))
    if what != "read":
        if not now["rpm"] == 0.0:
            raise RuntimeError("engine speed reads %.0f rpm. Switch the engine off (key on) first; nothing was written." % now["rpm"])
        data = PATTERN if what == "write" else ZERO
        p = b.ask(write_frame(data))
        if p != b"\xF0" + data:
            raise RuntimeError("unexpected write reply %s" % p.hex(" "))
        now = parse_read(b.ask(read_frame()))
        ok = now["cell"] == data
        text = ("WRITTEN and read back. Key off for 15 minutes or more, then run: read" if ok and what == "write"
                else "CLEARED and read back." if ok else "The ECU answered, but the bytes read back differently.")
    else:
        text = verdict(now)
    return "%s | bytes %s | marker %s | learned trims %s" % (
        text, now["cell"].hex(" "), now["marker"].hex(" "), " ".join("%+.3f" % t for t in now["trims"]))


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("write", "read", "clear"):
        print(__doc__); return 2
    b = Bridge()
    try:
        line = run(sys.argv[1], b)
    except RuntimeError as e:
        line = "FAILED: %s" % e
    finally:
        b.close()
    print(line)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write("%s  %-5s  %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), sys.argv[1], line))
    return 1 if line.startswith("FAILED") else 0


if __name__ == "__main__":
    sys.exit(main())
