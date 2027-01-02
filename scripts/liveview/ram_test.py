#!/usr/bin/env python3
"""Is the spare RAM really spare, and does writing it over the cable work? For valet mode, map switching and live tuning.
Nothing is flashed. About 10 minutes parked, then one normal drive.

    py scripts/liveview/ram_test.py parked    key on, engine OFF, car parked. Follow what it asks. Ends with a snapshot
    py scripts/liveview/ram_test.py drive     after a drive, engine STILL RUNNING since that drive: did anything change?
    py scripts/liveview/ram_test.py kept      any later day, key on: is the kept memory still as it was in the snapshot?

Runs on the Windows laptop with the OpenPort in the OBD port. Close RomRaider and live view first: only one program can use
the cable. Rebuild the bridge once with build_bridge.ps1 before the first use, because it has a list of its own.

What it touches: it writes only 0xFFFFB740..0xFFFFBEFF, 1,984 bytes that no code in the ROM uses and that are zeroed at every
start (corrections item 472). Everything else is read. 0xFFFF3D20..0xFFFF3FFF, the kept memory, is only read, because the
ECU's own write command does not reach below 0xFFFF3FE4 (item 283). keep_test.py is the test that writes there.

What it can NOT show: a part of the program that only reads the spare memory, unless the engine visibly reacts to the test
numbers, and a part that runs only in a state the test never reaches. Every result is added to logs/ram_test.txt.
"""
from __future__ import annotations

import json
import os
import struct
import sys
import time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kline  # noqa: E402
from keep_test import Bridge, LOG as KEEP_LOG  # noqa: E402

FREE, KEPT, RPM = (0xFFB740, 1984), (0xFF3D20, 736), 0xFF6624
TABLE = (0xFFBA00, 306)                                     # a 17 x 18 table of one-byte cells, the timing change table (live_timing.py)
PARTS = [("valet working bytes", 0xFFB740, 6), ("live timing switch", 0xFFB9F0, 12), ("live timing table", *TABLE),
         ("rest of the spare block", *FREE)]
KEPT_PARTS = [("valet setting", 0xFF3FD0, 8), ("room next to it for a map switch setting", 0xFF3FC0, 16), ("keep_test bytes", 0xFF3FE4, 4),
              ("rest of the kept block", *KEPT)]
BLOCK = 128
LOG, SNAP = (os.path.join(os.path.dirname(KEEP_LOG), n) for n in ("ram_test.txt", "ram_test_snapshot.json"))


def pattern(addr: int, n: int, seed: int) -> bytes:
    """Never 0, differs from byte to byte, and two seeds never agree at one address."""
    return bytes(1 + ((a * 37 + (a >> 8) * 11 + seed * 101) % 255) for a in range(addr, addr + n))


def differ(a: bytes, b: bytes, base: int) -> list:
    return [base + i for i in range(len(a)) if a[i] != b[i]]


def where(bad: list, parts: list) -> str:
    names = [n for n, a, k in parts[:-1] if any(a <= x < a + k for x in bad)] or [parts[-1][0]]
    return "%d bytes: %s%s (%s)" % (len(bad), " ".join("%06X" % x for x in bad[:12]), " ..." if len(bad) > 12 else "", ", ".join(names))


class Test:
    def __init__(self, b, ask=input, sleep=time.sleep):
        self.b, self.ask, self.sleep, self.lines, self.bad = b, ask, sleep, [], 0

    def say(self, ok, text: str):
        mark = {True: "PASS", False: "FAIL", None: "    "}[ok]
        self.bad += ok is False
        self.lines.append("%s  %s" % (mark, text)); print(self.lines[-1], flush=True)

    # ---- the cable ----
    def read(self, base: int, n: int) -> bytes:
        out = b""
        while len(out) < n:
            k, a = min(BLOCK, n - len(out)), base + len(out)
            p = self.b.ask(kline.frame(b"\xA0\x00" + a.to_bytes(3, "big") + bytes([k - 1])))
            if p[0] != 0xE0 or len(p) != k + 1:
                raise RuntimeError("unexpected block read reply %s" % p[:8].hex(" "))
            out += p[1:]
        return out

    @staticmethod
    def frame(addr: int, data: bytes) -> bytes:
        return kline.frame(b"\xB0" + addr.to_bytes(3, "big") + data)

    def write(self, addr: int, data: bytes):
        for i in range(0, len(data), BLOCK):
            d = data[i:i + BLOCK]
            p = self.b.ask(self.frame(addr + i, d))
            if p != b"\xF0" + d:
                raise RuntimeError("unexpected write reply %s" % p[:8].hex(" "))

    def rpm(self) -> float:
        p = self.b.ask(kline.frame(b"\xA8\x00" + b"".join((RPM + i).to_bytes(3, "big") for i in range(4))))
        return struct.unpack(">f", p[1:5])[0]

    def can_rpm(self) -> float:
        r = self.b.cmd("REQ A800" + "".join("%06X" % (RPM + i) for i in range(4)))
        return struct.unpack(">f", bytes.fromhex(r[4:])[1:5])[0]

    # ---- steps ----
    def same(self, want: bytes, block: tuple, parts: list, what: str) -> bool:
        bad = differ(self.read(*block), want, block[0])
        self.say(not bad, what + (": nothing changed" if not bad else ": CHANGED, " + where(bad, parts)))
        return not bad

    def damaged(self, base: bytes):
        a, n = TABLE[0], 16
        f, old = self.frame(a, bytes(x ^ 0x55 for x in base[:n])), base[:n]
        for text, cmd in (("a message cut off after 10 bytes", "KCUT 10 "), ("a message without its last byte", "KCUT %d " % (len(f) - 1)),
                          ("a message with a wrong checksum", "KBAD ")):
            said = self.b.cmd(cmd + f.hex())[2:].strip()
            self.say(self.read(a, n) == old, "%s: %s" % (text, "nothing written, next message fine" if not said else "ECU answered " + said))

    def parked(self):
        both = True
        try:
            self.b.cmd("OPEN")
        except RuntimeError as e:
            both = False; self.say(None, "CAN did not open (%s), going on with K-line alone" % e)
        try:
            self.b.cmd("KOPEN")
        except RuntimeError:
            both = False; self.b.cmd("CANCLOSE"); self.b.cmd("KOPEN")
        self.say(None, "Logging and writing at the same time: " + ("the cable opens both" if both else "the cable opens only one at a time"))
        if not self.rpm() == 0.0:
            raise RuntimeError("the engine is running. Switch it off (key on) first; nothing was written")
        kept, zero = self.read(*KEPT), bytes(FREE[1])
        self.same(zero, FREE, PARTS, "Spare block after key-on, should be all 0")
        one, two = (pattern(*FREE, s) for s in (1, 2))
        self.write(FREE[0], one); self.same(one, FREE, PARTS, "1,984 test bytes written and read back, engine off")
        at = TABLE[0] - FREE[0]
        self.damaged(one[at:at + TABLE[1]])
        self.ask("\nHandbrake on, out of gear. START the engine, let it idle about 20 seconds, then press Enter (Ctrl+C stops the test) ")
        r = self.rpm()
        if not r > 400:
            raise RuntimeError("engine speed reads %.0f rpm, expected a running engine" % r)
        now = self.read(*FREE)
        if now == zero:
            self.say(None, "The ECU restarted while cranking and cleared the block, as at any start. Writing the test bytes again")
            self.write(FREE[0], one)
        self.same(one, FREE, PARTS, "Test bytes with the engine started")
        for i in range(4):
            self.sleep(15)
            if not self.same(one, FREE, PARTS, "Idling, check %d of 4" % (i + 1)): break
        self.write(FREE[0], two); self.same(two, FREE, PARTS, "All bytes written with other numbers, engine running")
        self.ask("\nRev it gently to about 3000 rpm and let go, three times. Then let it idle and press Enter ")
        self.same(two, FREE, PARTS, "After the revs")
        self.speed(both, two)
        self.write(FREE[0], zero); self.same(zero, FREE, PARTS, "Spare block set back to 0")
        self.same(kept, KEPT, KEPT_PARTS, "Kept memory from before the start until now")
        with open(SNAP, "w", encoding="utf-8") as f:
            json.dump({"time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "kept": self.read(*KEPT).hex()}, f)
        v = kept[0xFF3FD0 - KEPT[0]:][:8]
        self.say(None, "Snapshot saved. Kept memory: %d of %d bytes are not 0; valet setting reads %s" % (sum(x > 0 for x in kept), len(kept), v.hex(" ")))

    def speed(self, both: bool, base: bytes):
        """Single cells and whole tables with the engine running, each read back; with CAN logging in between if the cable can."""
        a, n = TABLE; old = base[a - FREE[0]:][:n]; miss, ms, can = 0, [], 0
        for i in range(40):
            d = bytes([1 + (i * 7) % 255]); x = a + (i * 61) % n
            t = time.monotonic(); self.write(x, d); ms.append(1000 * (time.monotonic() - t)); miss += self.read(x, 1) != d
            if both:
                try:
                    can += self.can_rpm() > 400
                except RuntimeError:
                    pass
        self.say(miss == 0, "40 single cells written while idling, %d wrong; %.0f ms each, slowest %.0f" % (miss, sum(ms) / len(ms), max(ms)))
        if both: self.say(can == 40, "CAN answered %d of 40 times between those writes" % can)
        miss, ms = 0, []
        for s in range(3, 9):
            d = pattern(a, n, s); t = time.monotonic(); self.write(a, d); ms.append(1000 * (time.monotonic() - t)); miss += self.read(a, n) != d
        self.write(a, old)
        self.say(miss == 0, "6 whole timing tables (306 bytes) written while idling, %d wrong; %.0f ms each, slowest %.0f" % (miss, sum(ms) / len(ms), max(ms)))
        self.same(base, FREE, PARTS, "Bytes next to the table after all those writes")

    def later(self, drive: bool):
        if not os.path.exists(SNAP): raise RuntimeError("no snapshot yet. Run: parked")
        with open(SNAP, encoding="utf-8") as f: snap = json.load(f)
        self.b.cmd("KOPEN")
        if drive:
            if not self.rpm() > 400: raise RuntimeError("the engine is off, and the spare block is cleared at the next start. This check only works before the engine is switched off")
            want, mark = bytearray(FREE[1]), self.read(0xFFB9F4, 8)
            if mark[4:6] == b"LT": want[0x2B4:0x2BC] = mark                 # the live timing ROM keeps its own 8 bytes here
            self.same(bytes(want), FREE, PARTS, "Spare block after the drive, should be all 0")
        self.same(bytes.fromhex(snap["kept"]), KEPT, KEPT_PARTS, "Kept memory since the snapshot of " + snap["time"])


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("parked", "drive", "kept"):
        print(__doc__); return 2
    b = Bridge(); t = Test(b)
    try:
        t.parked() if sys.argv[1] == "parked" else t.later(sys.argv[1] == "drive")
    except (RuntimeError, ValueError, KeyboardInterrupt) as e:
        t.say(False, "STOPPED: %s" % (e or "by you") + ". Test bytes left in the spare block go away at the next start")
    finally:
        b.close()
    print("\nRESULT: " + ("all good" if not t.bad else "%d problem(s), see FAIL above" % t.bad))
    with open(LOG, "a", encoding="utf-8") as f:
        f.write("==== %s  %s\n%s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), sys.argv[1], "\n".join(t.lines)))
    return 1 if t.bad else 0


if __name__ == "__main__":
    sys.exit(main())
