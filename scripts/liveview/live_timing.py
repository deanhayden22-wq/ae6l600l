#!/usr/bin/env python3
"""Change ignition timing while the engine runs. Needs the live timing ROM (scripts/patchbuild/live_timing.py) in the car.

    py scripts/liveview/live_timing.py

Key on, engine off is fine to begin with: it says when to start the engine. It shows what the ECU is doing, and then takes one command per line:

    all -2                    every cell 2 degrees less
    set 2600 0.6 -1.5         the cell nearest to 2600 rpm and load 0.6
    area 2200-3000 0.3-1.2 -2 every cell in that range
    show                      the cells that are changed
    now                       rpm, load, the change in use and the logged timing, once
    compare                   switches the change off and on ten times and says what the logged timing did
    off                       back to the flashed tune (switch off, all cells to 0)
    quit                      ends the program. Changes that are on STAY on until the key is switched off

Degrees are CHANGES to the flashed tune, not timing values: minus is less timing. One step is 0.35 degrees. The ROM itself
holds the change between its two limits, whatever is sent. Every start of the ECU is the flashed tune again.

Parked use only for now: it refuses to change anything while the car moves. Runs on the Windows laptop with the OpenPort in
the OBD port. Close RomRaider and live view first. Everything is added to logs/live_timing.txt.
"""
from __future__ import annotations

import os
import struct
import sys
import time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from keep_test import Bridge, LOG as KEEP_LOG  # noqa: E402
from ram_test import Test  # noqa: E402

CTRL, TABLE = 0xFFB9F0, 0xFFBA00
ON, OFF = bytes.fromhex("4C54A55A"), bytes(4)
STEP = 0.3515625
LOADS = (.27, .503, .65, .94, 1.2, 1.436, 1.669, 1.902, 2.135, 2.368, 2.601, 2.834, 3.0675, 3.30, 3.534, 3.767, 4.0)
RPMS = (800, 1200, 1600, 1900, 2200, 2600, 3000, 3300, 3700, 4000, 4400, 4800, 5200, 5550, 5900, 6200, 6600, 7000)
N = len(LOADS) * len(RPMS)
RPM, LOAD, SPEED, CLOSED, TIMING = 0xFF6624, 0xFF63F8, 0xFF65FC, 0xFF85D7, 0x11       # CLOSED: 1 = pedal released, idle timing in use
LOG = os.path.join(os.path.dirname(KEEP_LOG), "live_timing.txt")


def signed(b: int) -> int:
    return b - 256 if b > 127 else b


class Live:
    def __init__(self, b, sleep=time.sleep, out=print):
        self.b, self.sleep, self.out, self.wire, self.can = b, sleep, out, Test(b), True
        self.cells, self.on, self.up, self.down = bytearray(N), False, 0, 0

    # ---- what the ECU says ----
    def connect(self):
        try:
            self.b.cmd("OPEN")
        except RuntimeError as e:
            self.can = False; self.out("CAN did not open (%s). Changes work, but rpm, load and timing cannot be shown." % e)
        self.b.cmd("KOPEN")
        c = self.wire.read(CTRL, 12)
        if c[8:] == bytes(4) and self.wire.rpm() == 0.0:
            self.out("The cable works. The timing code only runs with the crank turning, so start the engine now. Waiting up to 3 minutes ...")
            for _ in range(180):
                self.sleep(1)
                try:
                    if self.wire.rpm() > 400: self.sleep(1); c = self.wire.read(CTRL, 12); break
                except RuntimeError: pass                                  # the ECU can restart while cranking
            else: raise RuntimeError("the engine was not started. Nothing was written")
        if c[8:10] != b"LT":
            raise RuntimeError("this ECU does not run the live timing ROM. Nothing was written")
        self.up, self.down = signed(c[10]), signed(c[11])
        self.cells, self.on = bytearray(self.wire.read(TABLE, N)), c[:4] == ON
        self.out("Live timing ROM found. It allows %+d to %+d degrees. Changes are %s." % (self.down, self.up, "ON from before" if self.on else "off"))
        if self.on: self.show()
        self.now()

    def live(self) -> dict:
        """rpm, load, speed, closed throttle, logged timing and the change in use, all from one CAN answer."""
        ad = [a + i for a in (RPM, LOAD, SPEED, 0xFF0000 | (CTRL + 4) & 0xFFFF) for i in range(4)] + [CLOSED, TIMING]
        d = bytes.fromhex(self.b.cmd("REQ A800" + "".join("%06X" % a for a in ad))[4:])
        if d[0] != 0xE8 or len(d) != 1 + len(ad): raise RuntimeError("unexpected CAN answer %s" % d[:8].hex(" "))
        r, l, s, c = struct.unpack(">4f", d[1:17])
        return {"rpm": r, "load": l, "speed": s, "change": c, "closed": d[17] == 1, "timing": (d[18] - 128) / 2}

    def restarted(self) -> bool:
        if self.on and self.wire.read(CTRL, 4) != ON:
            self.cells, self.on = bytearray(self.wire.read(TABLE, N)), False
            self.out("The ECU has restarted since the last change, so it was back on the flashed tune."); return True
        return False

    # ---- commands ----
    def step(self, deg: float) -> int:
        s = round(deg / STEP)
        while s * STEP > self.up: s -= 1
        while s * STEP < self.down: s += 1
        if abs(s * STEP - deg) > STEP / 2 + 1e-9: self.out("Held at %+.2f, the limit in the ROM." % (s * STEP))
        return s

    def put(self, where: list, deg: float):
        if self.can and self.live()["speed"] > 0.5: raise ValueError("the car is moving. Parked only for now, nothing was changed")
        self.restarted()
        s = self.step(deg); new = bytearray(self.cells)
        for i in where: new[i] = s & 255
        try:
            if not self.on:                                                # off: everything may be written in peace
                self.wire.write(TABLE, bytes(new))
            else:
                for row in range(len(RPMS)):                               # on: only what changes, a row at a time
                    ix = [i for i in range(row * len(LOADS), (row + 1) * len(LOADS)) if new[i] != self.cells[i]]
                    if ix: self.wire.write(TABLE + ix[0], bytes(new[ix[0]:ix[-1] + 1]))
            got = self.wire.read(TABLE, N)
            if got != new: raise RuntimeError("the ECU does not hold what was sent")
            self.switch(True); self.cells = new
        except RuntimeError as e:
            raise RuntimeError("%s. Type off, or switch the key off, to be back on the flashed tune" % e)
        self.out("%d cells now %+.2f degrees. Changes are ON." % (len(where), s * STEP))

    def switch(self, on: bool):
        want = ON if on else OFF
        self.wire.write(CTRL, want)
        if self.wire.read(CTRL, 4) != want: raise RuntimeError("the switch did not take")
        self.on = on

    def off(self):
        self.switch(False); self.wire.write(TABLE, bytes(N)); self.cells = bytearray(N)
        if any(self.wire.read(TABLE, N)): raise RuntimeError("the cells are not all 0, but the switch is off, so the tune is the flashed one")
        self.out("Off. The ECU is on the flashed tune.")

    def show(self):
        self.restarted()
        rows = [r for r in range(len(RPMS)) if any(self.cells[r * 17:r * 17 + 17])]
        if not rows: self.out("No cell is changed."); return
        self.out("Changes are %s. Degrees added to the tune:\n  rpm  load " % ("ON" if self.on else "off") + "".join("%6.2f" % x for x in LOADS))
        for r in rows: self.out("%5d       " % RPMS[r] + "".join("%6.1f" % (signed(x) * STEP) if x else "     ." for x in self.cells[r * 17:r * 17 + 17]))

    def now(self):
        if not self.can: self.out("Change in use: %+.2f degrees." % struct.unpack(">f", self.wire.read(CTRL + 4, 4))[0]); return
        v = self.live()
        self.out("rpm %.0f  load %.2f  change in use %+.2f  logged timing %.1f%s" % (v["rpm"], v["load"], v["change"], v["timing"],
                 "  (pedal released: the ECU may use its idle timing instead, so the change need not show)" if v["closed"] and v["rpm"] > 400 else ""))

    def compare(self):
        if not self.can: raise ValueError("compare needs CAN")
        if not self.on: raise ValueError("set a change first, for example: all -2")
        v = self.live()
        if v["rpm"] < 1500 or v["closed"]: raise ValueError("hold the engine at about 2500 rpm with the pedal first")
        self.out("Hold it steady for about 25 seconds ...")
        got = {True: [], False: []}; used, rpm = [], []
        try:
            for i in range(20):
                on = bool(i % 2); self.switch(on); self.sleep(0.4)
                for _ in range(8):
                    v = self.live(); self.sleep(0.05)
                    if v["closed"]: raise ValueError("the pedal was let go. Try again")
                    got[on].append(v["timing"]); rpm.append(v["rpm"])
                    if on: used.append(v["change"])
        finally:
            self.switch(True)
        a, b = (sum(got[k]) / len(got[k]) for k in (False, True)); w = sum(used) / len(used); ok = abs(b - a - w) < 0.75 and abs(w) > 0.3
        self.out("%s  Logged timing %.1f without the change, %.1f with it: %+.1f. The change in use was %+.1f. Engine %.0f to %.0f rpm." % (
            "PASS" if ok else "NOT CLEAR", a, b, b - a, w, min(rpm), max(rpm)))
        return ok

    def do(self, line: str) -> bool:
        """One typed command. False = quit."""
        w = line.replace("−", "-").lower().split()
        if not w: return True
        c, a = w[0], w[1:]
        span = lambda t: [float(x) for x in (t.split("-") if "-" in t else (t, t))]                      # noqa: E731
        try:
            if c == "quit": return False
            elif c in ("show", "now", "compare", "off") and not a: getattr(self, c)()
            elif c == "all" and len(a) == 1: self.put(list(range(N)), float(a[0]))
            elif c == "set" and len(a) == 3:
                r, l = (min(range(len(ax)), key=lambda i: abs(ax[i] - float(t))) for ax, t in ((RPMS, a[0]), (LOADS, a[1])))
                self.out("Cell %d rpm, load %.2f:" % (RPMS[r], LOADS[l])); self.put([r * 17 + l], float(a[2]))
            elif c == "area" and len(a) == 3:
                (r0, r1), (l0, l1) = span(a[0]), span(a[1])
                ix = [r * 17 + l for r, x in enumerate(RPMS) for l, y in enumerate(LOADS) if r0 <= x <= r1 and l0 <= y <= l1]
                if not ix: raise ValueError("no cell lies in that range")
                self.put(ix, float(a[2]))
            else: self.out("Commands: all D | set RPM LOAD D | area RPM-RPM LOAD-LOAD D | show | now | compare | off | quit")
        except ValueError as e:
            self.out("Not done: %s" % e)
        except RuntimeError as e:
            self.out("FAIL  %s" % e)
        return True


def main() -> int:
    if len(sys.argv) != 1:
        print(__doc__); return 2
    f = open(LOG, "a", encoding="utf-8"); stamp = lambda: datetime.now().strftime("%Y-%m-%d %H:%M:%S")   # noqa: E731

    def out(t):
        print(t, flush=True); f.write(t + "\n"); f.flush()
    f.write("==== %s\n" % stamp()); b = Bridge(); v = Live(b, out=out); rc = 0
    try:
        v.connect()
        while True:
            line = input("\nlive timing> "); f.write("[%s] %s\n" % (stamp()[11:], line))
            if not v.do(line): break
    except (RuntimeError, ValueError) as e:
        out("STOPPED: %s" % e); rc = 1
    except (KeyboardInterrupt, EOFError):
        out("")
    finally:
        b.close()
    if v.on: out("Changes are still ON and stay on until the key is switched off.")
    f.close()
    return rc


if __name__ == "__main__":
    sys.exit(main())
