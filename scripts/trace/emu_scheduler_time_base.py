#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/scheduler_time_base_trace.txt -- how long one scheduler tick is (Batch 9 row 23,
corrections item 218).

    python3 scripts/trace/emu_scheduler_time_base.py          (a few seconds)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.
"manual" = Renesas SH7058 hardware manual, REJ09B0046 rev. 3.00.  The ROM's own set-up routines are run and the registers they
leave are read back; the formulas are the manual's.

  I1  identity of the code in the three bins
  T1  tick timer registers after 0x010C9C, 0x010CC0 and 0x010CE2
  C1  engine speed: 0x007B14 fixes the crank time stamp clock at 4 MHz; the prescaler register then gives the peripheral clock
  C2  CAN bit time from the registers written by 0x005C84(0) and (1)
  C3  K-line baud rates from 0x05A97C
  C4  tick timer against the 7A / 7B pulse counters: 0x007E98 and the ROM's own running check 0x04B1C4
  U1  the same clocks applied to the injector down-counters and the wastegate timer
  S1  0x010D10 and 0x010D58 for 1,024 ticks: spacing of each event
  N1  negative control: any other peripheral clock that a 4 or 8 times multiplier could give breaks C2 and C3
"""
import hashlib
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402

BINS = {
    '20.19c': ('rom/AE5L600L 20g rev 20.19c.bin', '92cae8275cd4f9b473a3a9e36efe6449'),
    'stock': ('rom/ae5l600l.bin', 'a8ea39d447f977e270e27ee670243c88'),
    '20.19e': ('rom/AE5L600L 20g rev 20.19e.bin', '8218227088515ae8565b136be6377e73'),
}
ROMS = {}
for _k, (_p, _md5) in BINS.items():
    with open(os.path.join(REPO, _p), 'rb') as _f:
        _b = _f.read()
    assert hashlib.md5(_b).hexdigest() == _md5, f'wrong bin for {_k}'
    ROMS[_k] = _b
ROM = ROMS['20.19c']
RNG = random.Random(20261229)
FAILS, CALLS = [], [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def R(a):
    return 0xFFFF0000 | a



class Chip(E.Emu):
    """Emu plus on-chip registers as plain bytes."""

    def __init__(self, rom):
        super().__init__(rom)
        self.io = {}
        for a in (0x00317C, 0x003190, 0x0BE81C, 0x0BE82C, 0x00E6C4):
            self.stub(a)                       # mask save / restore, counter start bits

    def read(self, a, n):
        a &= 0xFFFFFFFF
        if a >= 0xFFFFC000:
            return int.from_bytes(bytes(self.io.get(a + i, 0) for i in range(n)), 'big')
        return super().read(a, n)

    def write(self, a, n, v):
        a &= 0xFFFFFFFF
        if a < 0xFFFFC000:
            return super().write(a, n, v)
        for i, b in enumerate((v & (1 << 8 * n) - 1).to_bytes(n, 'big')):
            self.io[a + i] = b


def call(e, a, **k):
    CALLS[0] += 1
    return e.call(a, **k)


SPANS = [(0x5C84, 0x5DC0), (0x7B14, 0x7C0C), (0x7DDA, 0x7FD0), (0xB0E4, 0xB310), (0xF518, 0xF538), (0x10C9C, 0x10DE0),
         (0x4B1C4, 0x4B348), (0x5A97C, 0x5AA6C)]
report('I1', all(ROMS[k][a:z] == ROM[a:z] for k in ROMS for a, z in SPANS), 'code and pools identical in 20.19c / stock / 20.19e')

e = Chip(ROM)
call(e, 0x010C9C)
stopped = e.read(0xFFFFF710, 2) & 2
call(e, 0x010CC0)
regs = [e.read(a, 2) for a in (0xFFFFF710, 0xFFFFF718, 0xFFFFF71C)]
call(e, 0x010CE2)
report('T1', not stopped and regs == [2, 0x00C0, 2499] == [e.read(a, 2) for a in (0xFFFFF710, 0xFFFFF718, 0xFFFFF71C)],
       'CMT1: control 0x00C0 (clock select 0 = Pphi / 8), compare 2499: one tick = 2,500 x 8 = 20,000 peripheral clocks')

# C1 -- six 30-degree steps of p counts each = half a revolution
ok = True
for _ in range(300):
    p = RNG.randrange(700, 60000)
    e = Chip(ROM)
    e.write(R(0x4174), 4, p)
    for k in range(7):
        call(e, 0x007B14, regs={4: k})
    rpm = struct.unpack('>f', e.read(R(0x4150), 4).to_bytes(4, 'big'))[0]
    clock = rpm / 60 * 12 * p                  # 12 steps per revolution
    ok &= abs(clock / 4e6 - 1) < 1e-5
e = Chip(ROM)
call(e, 0x00B0E4)
psc1, psc2, psc3 = e.read(0xFFFFF404, 1), e.read(0xFFFFF406, 1), e.read(0xFFFFF408, 1)
tcr7a, tcr7b = e.read(0xFFFFF5A1, 1), e.read(0xFFFFF5A0, 1)
PPHI = 4e6 * (psc1 + 1)
report('C1', ok and PPHI == 20e6, f'0x007B14: speed is right only if the stamp clock is 4.000 MHz; prescaler 1 = {psc1} (Pphi / '
       f'{psc1 + 1}) -> Pphi = {PPHI / 1e6:.3f} MHz')

can = []
for ch, base in ((0, 0xFFFFD000), (1, 0xFFFFD800)):
    e = Chip(ROM)
    for f in (0x011254, 0x0113B4, 0x0113EC):
        e.stub(f)
    try:
        call(e, 0x005C84, regs={4: ch, 5: 0, 6: 0}, max_steps=400)
    except Exception:                          # only the first lines (bit timing) are wanted
        pass
    b1, b0 = e.read(base + 4, 2), e.read(base + 6, 2)
    can.append((b1, b0, (b0 & 0xFF) + 1, 1 + (b1 >> 12) + 1 + (b1 >> 8 & 7) + 1))
rate = lambda pp: [pp / (c[2] * c[3]) for c in can]
report('C2', rate(PPHI) == [5e5, 5e5], f'CAN: BCR1 {can[0][0]:04X} BCR0 {can[0][1]:04X} on both channels, {can[0][3]} quanta x {can[0][2]} '
       f'clocks -> {rate(PPHI)[0] / 1e3:.1f} kbit/s at 20 MHz')

brr = {}
for sel in (0, 90):
    e = Chip(ROM)
    e.write(R(0x8E94), 1, sel)
    e.write(R(0x8E95), 1, sel ^ 1)
    e.io[0xFFFFF004] = 0x04                    # transmitter idle
    for f in (0x05EBE4,):
        e.stub(f)
    call(e, 0x05A97C)
    brr[sel] = (e.read(0xFFFFF001, 1), e.read(0xFFFFF000, 1) & 3)
baud = lambda pp: [pp / (32 * (brr[s][0] + 1)) for s in (0, 90)]
err = lambda pp: max(abs(a / b - 1) for a, b in zip(baud(pp), (4800, 10400)))
report('C3', brr == {0: (129, 0), 90: (59, 0)} and err(PPHI) < 0.002, f'K-line: BRR 129 / 59, clock select 0 -> {baud(PPHI)[0]:.0f} and '
       f'{baud(PPHI)[1]:.0f} baud at 20 MHz (standard rates 4,800 and 10,400: off by 0.16 %)')

# C4
def scaled(n):
    return int(n * 0.79999995)                 # the ROM's constant is 0x3F4CCCCC


ratio = 8 / ((psc3 + 1) * 2 ** (tcr7a & 7))
ok = (tcr7a, tcr7b) == (0x11, 0x44)          # 7A, 7B: / 2; 7C, 7D: / 16
for _ in range(400):
    n = RNG.randrange(2500)
    e = Chip(ROM)
    e.write(0xFFFFF71A, 2, n)
    call(e, 0x007E98)
    ok &= [e.read(a, 2) for a in (0xFFFFF580, 0xFFFFF582, 0xFFFFF588, 0xFFFFF58A)] == [scaled(n)] * 2 + [4000] * 2
trip = {}
for n in range(0, 2500, 25):
    for d in (-61, -60, 0, 60, 61):
        e = Chip(ROM)
        e.write(R(0x8CA0), 1, 1)
        for f in (0x0BE53C, 0x0BE9A0):
            e.stub(f, fn=lambda em: trip.setdefault((n, d), 1))
        e.write(0xFFFFF71A, 2, n)
        v = 2000 + scaled(n) + d
        e.write(0xFFFFF580, 2, v)
        e.write(0xFFFFF582, 2, v)
        call(e, 0x04B1C4)
bad = [k for k in ((n, d) for n in range(0, 2500, 25) for d in (-61, -60, 0, 60, 61)) if 2000 + scaled(k[0]) + k[1] >= 2000
       and (k in trip) != (abs(k[1]) > 60)]
report('C4', ok and not bad and abs(ratio - 0.8) < 1e-9, f'counters 7A / 7B: prescaler {psc3} -> / {psc3 + 1}, second stage / 2; '
       f'ratio to the tick timer 0.8, the factor in 0x007E98 and 0x04B1C4; 0x04B1C4 trips beyond +-60 counts (30 us) {bad[:3]}')

e = Chip(ROM)
call(e, 0x00B0E4)
tcr8, tcr5 = e.read(0xFFFFF668, 1), e.read(0xFFFFF4EC, 1)
inj, wg = PPHI / (psc1 + 1) / 2 ** (tcr8 & 7), PPHI / (psc1 + 1) / 2 ** (tcr5 & 7)
per = [struct.unpack('>H', ROMS[k][0xC009E:0xC00A0])[0] for k in ROMS]
report('U1', tcr8 == 0x44 and tcr5 == 4 and inj == wg == 250000, f'injector down-counters and wastegate timer run at {inj / 1e3:.0f} kHz: 4 us per '
       f'injector count; wastegate period words {per} -> {[round(wg / x, 2) for x in per]} Hz')

# S1
e = Chip(ROM)
hits, now = {}, [0]
e.stub(0x00FDB4, fn=lambda em: hits.setdefault(em.R[4] & 0xFF, []).append(now[0]))
for now[0] in range(1, 1025):
    call(e, 0x010D10)
    if now[0] % 8 == 5:
        call(e, 0x010D58)
sp = {k: (v[0], sorted({b - a for a, b in zip(v, v[1:])})) for k, v in sorted(hits.items())}
want = {0: (1, [1]), 1: (3, [4]), 3: (5, [8]), 4: (5, [8]), 5: (5, [8]), 6: (5, [16]), 7: (13, [32]), 8: (29, [64]), 9: (61, [128]),
        10: (125, [256]), 11: (253, [512]), 12: (509, [])}
report('S1', {k: v for k, v in sp.items() if k in want} == want, f'event: (first tick, spacing) {sp}')

cands = [m * 1e6 for m in (5, 8, 9, 10, 12, 16, 18, 24)]
report('N1', all(rate(p)[0] != 5e5 and err(p) > 0.05 for p in cands), 'Pphi of 5, 8, 9, 10, 12, 16, 18, 24 MHz give neither 500 '
       'kbit/s nor 4,800 / 10,400 baud')
print(f'{CALLS[0]} emulated calls')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(bool(FAILS))
