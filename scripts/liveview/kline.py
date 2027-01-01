"""The three ECU adjustments RomRaider's Global Adjustment writes, over K-line.

Why K-line: over CAN this ECU accepts only setting 0x60 (reset ECU); the
K-line serial path accepts these writes. See docs/ssm-writable-settings.md.

Each setting is one SSM "write single address" (0xB8). The ECU calls the
setting's write routine, reads the value back through its read routine, and
replies 0xF8 + that byte. Scaling is from the ROM:
  0x6F  timing retard  write routine 0x05E774 -> float RAM 0xFFFF8F04;
        consumer 0x041DAA clamps it to 0..5 degrees.  raw = degrees.
  0x70  idle adjust, A/C off  -> RAM 0xFFFF36BA }  consumer 0x0517AE:
  0x71  idle adjust, A/C on   -> RAM 0xFFFF36BC }  rpm = raw*25 - 3200,
                                                   clamped -100..+300.
Only these three, and only the values below, can be sent. j2534_bridge.exe
enforces the same address list on its own.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class Setting:
    key: str
    address: int
    label: str
    units: str
    values: tuple          # allowed DISPLAY values
    neutral: float         # value that means "no adjustment"

    def raw(self, v: float) -> int:
        if v not in self.values:
            raise ValueError("%s: %s is not one of %s" % (self.label, v, list(self.values)))
        if self.key == "timing_retard":
            return int(v)
        return int((v + 3200) // 25)

    def display(self, raw: int) -> float:
        if self.key == "timing_retard":
            return float(raw)
        return raw * 25 - 3200.0


SETTINGS: Dict[str, Setting] = {s.key: s for s in [
    Setting("timing_retard", 0x6F, "Timing retard (all cells)", "degrees removed", tuple(range(0, 6)), 0),
    Setting("idle_ac_off", 0x70, "Idle speed adjust, A/C off", "rpm", tuple(range(-100, 301, 25)), 0),
    Setting("idle_ac_on", 0x71, "Idle speed adjust, A/C on", "rpm", tuple(range(-100, 301, 25)), 0),
]}


def frame(payload: bytes) -> bytes:
    f = bytes([0x80, 0x10, 0xF0, len(payload)]) + payload
    return f + bytes([sum(f) & 0xFF])


def write_frame(s: Setting, value: float) -> bytes:
    return frame(bytes([0xB8]) + s.address.to_bytes(3, "big") + bytes([s.raw(value)]))


def read_frame(settings: List[Setting]) -> bytes:
    body = bytearray([0xA8, 0x00])
    for s in settings:
        body += s.address.to_bytes(3, "big")
    return frame(bytes(body))


def reply_payload(reply: bytes) -> bytes:
    """Strip header/length/checksum from an ECU reply frame (80 F0 10 LL ... CS)."""
    if len(reply) < 6 or reply[0] != 0x80 or reply[1] != 0xF0 or reply[2] != 0x10:
        raise ValueError("not an ECU reply frame: %s" % reply.hex(" "))
    n = reply[3]
    if len(reply) != n + 5 or (sum(reply[:-1]) & 0xFF) != reply[-1]:
        raise ValueError("bad length or checksum: %s" % reply.hex(" "))
    p = reply[4:4 + n]
    if p[0] == 0x7F:
        raise ValueError("ECU refused (negative reply %s)" % p.hex(" "))
    return p
