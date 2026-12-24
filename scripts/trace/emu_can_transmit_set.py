#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/can_transmit_set_trace.txt -- what the ECU broadcasts: the four frame
packers that 0x01430A calls besides 0x014540 (item 133), the mailbox set-up 0x005C84 -> 0x011282 -> 0x0110E0,
and the send schedule.

    python3 scripts/trace/emu_can_transmit_set.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

The ROM code runs in scripts/sh2e_emu.py with the on-chip block 0xFFFFD000..0xFFFFDFFF as plain memory (as in
emu_rpm_679C.py).  0x00317C / 0x003190 / 0x0BE81C / 0x0BE82C (SR mask enter / leave) are stubbed.

  I   identity of the code, the message table 0x063690 and the constants in the three bins
  F   each packer against a model of its 8 data bytes, random inputs: 0x01469A (0x411), 0x01497C (0x412),
      0x014BEE (0x601), 0x014A18 (0x600); the bytes reach the slot's mailbox
  G   no frame while 0x016708 != 0 (bytes [8E98] [5E4C] [B01B])
  S   0x005C84 over the 19-record table: the identifier and control word written to each slot
  T   0x01430A over 1000 calls: which slots are sent how often
  N   negative control: F on a ROM copy with the 0.1 divisor of frame 0x412 doubled must fail
"""
import hashlib
import math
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
RNG = random.Random(20261224)
FAILS = []
CALLS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def rz(x):
    """x rounded to f32 toward zero, as the SH7058 FPU does (item 106)."""
    f = f32(x)
    if abs(f) > abs(x):
        b = struct.unpack('>I', struct.pack('>f', f))[0] - 1
        f = struct.unpack('>f', struct.pack('>I', b))[0]
    return f


def close(a, b, ulps=1):
    if a == b:
        return True
    if math.isnan(a) or math.isnan(b):
        return False
    return abs(a - b) <= ulps * max(abs(a), abs(b), 1e-30) * 2 ** -23 + 1e-38


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def kw(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def kl(rom, a):
    return struct.unpack('>I', rom[a:a + 4])[0]


class Emu(E.Emu):
    """Records every RAM read (address, size, float?) so a random state can be built for exactly what is read."""



M32 = 0xFFFFFFFF


class PEmu(E.Emu):
    """On-chip block 0xFFFFD000..0xFFFFDFFF as plain memory (reads of unwritten bytes 0)."""

    def __init__(self, img):
        super().__init__(img)
        self.periph = {}
        self.plog = []

    def read(self, a, n):
        a &= M32
        if 0xFFFFD000 <= a < 0xFFFFE000:
            return int.from_bytes(bytes(self.periph.get(a + i, 0) for i in range(n)), 'big')
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if 0xFFFFD000 <= a < 0xFFFFE000:
            v &= (1 << (8 * n)) - 1
            self.plog.append((a, n, v))
            for i, b in enumerate(v.to_bytes(n, 'big')):
                self.periph[a + i] = b
            return
        super().write(a, n, v)


def new(rom):
    e = PEmu(rom)
    for a in (0x00317C, 0x003190, 0x0BE81C, 0x0BE82C):
        e.stub(a, r0=0)
    for a in list(range(0xFFFF5C00, 0xFFFF5F00)) + list(range(0xFFFF2000, 0xFFFF2100)):
        e.ram_u8(a, 0)
    return e


def cv(x, sc, off, hi):
    q = rz(rz(f32(x) - f32(off)) / f32(sc))
    t = rz(q + 0.5)
    v = int(t) if t > 0 else 0
    return max(0, min(hi, v))


def flags(s, cells):
    v = 0
    for bit, a, inv in cells:
        if (s[a] == 1) != inv:
            v |= 1 << bit
    return v


def byt():
    return RNG.choice((0, 1, 1, 2, 0xFF, RNG.randrange(256)))


# record table 0x063690: (address, id, byte+4, slot, length, buffer)
def records(rom):
    out = []
    for i in range(19):
        a = 0x063690 + 16 * i
        out.append((a, kl(rom, a), rom[a + 4], rom[a + 5], rom[a + 6], kl(rom, a + 8)))
    return out


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x01430A, 0x01436E), (0x014540, 0x014D20), (0x015A06, 0x015D30), (0x015EEE, 0x015FC8),
         (0x016390, 0x0163A6), (0x0161A4, 0x016420), (0x016708, 0x01672C), (0x005C84, 0x005E86),
         (0x0110E0, 0x011334), (0x063690, 0x0637C0), (0x0C148F, 0x0C1497), (0x0C14D0, 0x0C14D4),
         (0x0C1590, 0x0C1594), (0x0AD44C, 0x0AD460)]
report('I1', all(ROMS[k][a:c] == ROM[a:c] for k in ROMS for a, c in SPANS),
       'the packers 0x01469A..0x014C9E, 0x014540, their helpers 0x015A06..0x015D2F 0x015EEE 0x016390 0x0161A4..'
       '0x01641F 0x016708, the scheduler 0x01430A, the set-up 0x005C84 / 0x0110E0..0x011333, the table 0x063690 '
       'and the constants 0x0C148F..0x0C1496, 0x0C14D0, 0x0C1590 byte-identical in stock / 20.19c / 20.19e')
REC = records(ROM)
want = {0x063690: (0x411, 0, 1, 8, 0xFFFF5D2F), 0x0636E0: (0x412, 0, 6, 8, 0xFFFF5D37),
        0x0636F0: (0x601, 0, 7, 8, 0xFFFF5D47), 0x063700: (0x600, 0, 8, 8, 0xFFFF5D3F),
        0x0636C0: (0x410, 0, 4, 8, 0xFFFF5D27)}
got = {r[0]: r[1:] for r in REC if r[0] in want}
report('I2', got == want and ROM[0x0C148F] == 90 and ROM[0x0C1493] == ROM[0x0C1494] == 42 and
       kf(ROM, 0x0C14D0) == f32(9.025),
       'records: 0x063690 = id 0x411 slot 1 -> 0xFFFF5D2F, 0x0636E0 = 0x412 slot 6 -> 0xFFFF5D37, 0x0636F0 = 0x601 '
       'slot 7 -> 0xFFFF5D47, 0x063700 = 0x600 slot 8 -> 0xFFFF5D3F (all byte +4 = 0, length 8); byte 0x0C148F = 90, '
       'bytes 0x0C1493 = 0x0C1494 = 42, f32 0x0C14D0 = 9.025')

# ------------------------------------------------------------------------------------------------ F packers
def m411(rom, s, f):
    b = [0] * 8
    b[0] = flags(s, [(7, 0xFFFF5DDD, 0), (6, 0xFFFF5DDE, 0), (5, 0xFFFF5D7B, 0), (4, 0xFFFF5D7C, 0),
                     (3, 0xFFFF5DE0, 1), (2, 0xFFFF5DB4, 0), (0, 0xFFFF5DDF, 0)])
    b[1], b[2] = s['w5D20'] & 0xFF, s['w5D20'] >> 8
    b[3] = cv(f[0xFFFF5D68], kf(rom, 0x014A44), 0, 255)
    b[4] = s[0xFFFF5D76]
    b[5] = cv(f[0xFFFF5D6C], 1.0, 0, 255)
    b[6] = flags(s, [(7, 0xFFFF61B8, 0), (6, 0xFFFF61B9, 0), (5, 0xFFFF6154, 0), (4, 0xFFFF5FCD, 0),
                     (3, 0xFFFF5FD9, 0), (2, 0xFFFF5FD8, 0), (1, 0xFFFF6155, 0), (0, 0xFFFF5FCA, 0)])
    b[7] = flags(s, [(7, 0xFFFF5DDC, 0), (6, 0xFFFF5DD6, 0), (5, 0xFFFF5D83, 0), (4, 0xFFFF5D7F, 0),
                     (3, 0xFFFF5D7E, 0), (2, 0xFFFF5DD9, 0), (1, 0xFFFF5DBC, 0), (0, 0xFFFF5DE1, 0)])
    return b


def m412(rom, s, f):
    k = kf(ROM, 0x014A60)          # reference bin: I1 proves the three are equal; N1 mutates the ROM under test
    v1, v2 = cv(f[0xFFFF5D60], k, 0, 65535), cv(f[0xFFFF5D5C], k, 0, 65535)
    return [s[0xFFFF5D77], v1 & 0xFF, v1 >> 8, v2 & 0xFF, v2 >> 8, cv(f[0xFFFF62E0], kf(rom, 0x014A44), 0, 255),
            s[0xFFFF20BC], s[0xFFFF20BE]]


def m601(rom, s, f):
    return [(s[0xFFFF5D85] == 1) << 3, cv(f[0xFFFF6898], 3.0, 100.0, 255), 0, cv(f[0xFFFF620C], 3.0, 100.0, 255),
            s[0xFFFF5DD5], cv(f[0xFFFF3234], kf(rom, 0x014D18), 0, 255), 0, 0]


def m600(rom, s, f, post):
    lo, hi = s[0xFFFF5DBE], s[0xFFFF5DBF]
    x = lo if (0xFF - lo - hi) & 0xFF == 0 else s[0xFFFF5E3F]
    fuel = rz(rz(rz(rz(f[0xFFFF7D94] * kf(rom, 0x0C14D0)) * f[0xFFFF6624]) * kf(rom, 0x014CB8)) / kf(rom, 0x014CBC))
    v = cv(fuel, kf(rom, 0x014CD8), 0, 65535)
    ect = 0xFF if s[0xFFFF9705] != 0 else cv(f[0xFFFF6350], 1.0, -40.0, 255)
    b6 = flags(s, [(7, 0xFFFF5DE3, 0), (6, 0xFFFF8409, 0), (5, 0xFFFF5D7D, 0), (4, 0xFFFF5D81, 0),
                   (3, 0xFFFF5D80, 0), (2, 0xFFFF65D0, 0), (0, 0xFFFF65C7, 0)])
    if post[0xFFFF5D84] == 1:
        b6 |= 2
    return [(x << 3) & 0x38, v & 0xFF, v >> 8, ect, (s[0xFFFF5D22] + 1) & 0xFF,
            rom[0x0C1494] if s[0xFFFF65C5] == 1 else rom[0x0C1493], b6, 0]


BYTES = {
    0x01469A: [0xFFFF5DDD, 0xFFFF5DDE, 0xFFFF5D7B, 0xFFFF5D7C, 0xFFFF5DE0, 0xFFFF5DB4, 0xFFFF5DDF, 0xFFFF5D76,
               0xFFFF61B8, 0xFFFF61B9, 0xFFFF6154, 0xFFFF5FCD, 0xFFFF5FD9, 0xFFFF5FD8, 0xFFFF6155, 0xFFFF5FCA,
               0xFFFF5DDC, 0xFFFF5DD6, 0xFFFF5D83, 0xFFFF5D7F, 0xFFFF5D7E, 0xFFFF5DD9, 0xFFFF5DBC, 0xFFFF5DE1],
    0x01497C: [0xFFFF5D77, 0xFFFF20BC, 0xFFFF20BE],
    0x014BEE: [0xFFFF5D85, 0xFFFF5DD5, 0xFFFF5D87, 0xFFFF5D88, 0xFFFF5D89],
    0x014A18: [0xFFFF5DBE, 0xFFFF5DBF, 0xFFFF5E3F, 0xFFFF9705, 0xFFFF5D22, 0xFFFF65C5, 0xFFFF5DE3, 0xFFFF8409,
               0xFFFF5D7D, 0xFFFF5D81, 0xFFFF5D80, 0xFFFF65D0, 0xFFFF65C7, 0xFFFF65BD],
}
FLOATS = {
    0x01469A: {0xFFFF5D68: (-10, 120), 0xFFFF5D6C: (-10, 300)},
    0x01497C: {0xFFFF5D60: (-10, 7000), 0xFFFF5D5C: (-10, 7000), 0xFFFF62E0: (-5, 110)},
    0x014BEE: {0xFFFF6898: (0, 900), 0xFFFF620C: (0, 900), 0xFFFF3234: (-0.1, 3.0)},
    0x014A18: {0xFFFF7D94: (0, 30), 0xFFFF6624: (0, 8000), 0xFFFF6350: (-50, 230), 0xFFFF65FC: (0, 250),
               0xFFFF63F8: (0, 3), 0xFFFF64D8: (0, 100), 0xFFFF6210: (-800, 900)},
}
FR = {0x01469A: (0x063690, m411), 0x01497C: (0x0636E0, m412), 0x014BEE: (0x0636F0, m601), 0x014A18: (0x063700, None)}


def run_packer(rom, fn, s, f, gate=0):
    e = new(rom)
    for a, v in s.items():
        if isinstance(a, int):
            e.ram_u8(a, v)
    if 'w5D20' in s:
        e.ram_u16(0xFFFF5D20, s['w5D20'])
    for a, v in f.items():
        e.ram_f32(a, v)
    for a in (0xFFFF8E98, 0xFFFF5E4C, 0xFFFFB01B):
        e.ram_u8(a, 0)
    if gate:
        e.ram_u8(gate, 1)
    e.call(fn)
    CALLS[0] += 1
    rec = FR[fn][0]
    slot, buf = rom[rec + 5], kl(rom, rec + 8)
    frame = [e.read_u8(buf + i) for i in range(8)]
    box = [e.periph.get(0xFFFFD100 + 32 * slot + 8 + i) for i in range(8)]
    post = {0xFFFF5D84: e.read_u8(0xFFFF5D84)}
    return frame, box, post, e


def rand_state(fn):
    s = {a: byt() for a in BYTES[fn]}
    if fn == 0x01469A:
        s['w5D20'] = RNG.randrange(65536)
    if fn == 0x014A18 and RNG.random() < 0.5:
        s[0xFFFF5DBF] = (0xFF - s[0xFFFF5DBE]) & 0xFF
    f = {a: f32(RNG.choice((RNG.uniform(lo, hi), lo, hi, 0.0))) for a, (lo, hi) in FLOATS[fn].items()}
    return s, f


def check_packers(rom, n):
    out = {}
    for fn, (rec, model) in FR.items():
        bad, sent = [], 0
        for _ in range(n):
            s, f = rand_state(fn)
            frame, box, post, e = run_packer(rom, fn, s, f)
            exp = m600(rom, s, f, post) if fn == 0x014A18 else model(rom, s, f)
            sent += box == frame
            if frame != exp or box != frame:
                bad.append((hex(fn), frame, exp, box))
        out[fn] = (bad, sent)
    return out


NAMES = {0x01469A: '0x411 (0x01469A)', 0x01497C: '0x412 (0x01497C)', 0x014BEE: '0x601 (0x014BEE)',
         0x014A18: '0x600 (0x014A18)'}
for k in ROMS:
    n = 1500 if k == '20.19c' else 300
    res = check_packers(ROMS[k], n)
    for fn, (bad, sent) in res.items():
        report('F1', not bad and sent == n, f'{k} frame {NAMES[fn]}: 8 data bytes equal the model in {n} random '
               f'states and reach the slot mailbox each time' + (f'; first bad {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ G gate
ok = True
for fn in FR:
    for g in (0xFFFF8E98, 0xFFFF5E4C, 0xFFFFB01B):
        s, f = rand_state(fn)
        _, box, _, e = run_packer(ROM, fn, s, f, gate=g)
        if any(a in (0xFFFFD020, 0xFFFFD022) for a, n, v in e.plog) or any(b is not None for b in box):
            ok = False
report('G1', ok, 'no mailbox copy and no request-bit write for any of the four while byte [8E98], [5E4C] or [B01B] '
       'is 1 (0x016708)')

# ------------------------------------------------------------------------------------------------ S set-up
for k in ROMS:
    rom = ROMS[k]
    e = new(rom)
    e.call(0x005C84, {4: 0, 5: 0x063690, 6: 19})
    CALLS[0] += 1
    bad = []
    for a, ident, rx, slot, ln, buf in records(rom):
        b = 0xFFFFD100 + 32 * slot
        w0 = (e.periph.get(b, 0) << 8) | e.periph.get(b + 1, 0)
        w4 = (e.periph.get(b + 4, 0) << 8) | e.periph.get(b + 5, 0)
        exp4 = 0x2000 | (0x300 if rx else 0) | ln
        if w0 != (ident << 4) & 0xFFFF or w4 != exp4:
            bad.append((hex(a), hex(w0), hex(w4)))
    tx = sorted({r[1] for r in records(rom) if r[2] == 0})
    rx = sorted({r[1] for r in records(rom) if r[2] != 0})
    report('S1', not bad, f'{k} 0x005C84(table 0x063690, 19): each slot gets word +0 = identifier << 4 and word +4 = '
           f'0x2000 | length, plus 0x0300 when byte +4 != 0; byte +4 = 0: {", ".join(hex(i) for i in tx)}; '
           f'byte +4 = 1: {", ".join(hex(i) for i in rx)}' + (f'; bad {bad}' if bad else ''))

# ------------------------------------------------------------------------------------------------ T schedule
e = new(ROM)
e.stub(0x0166BA, r0=0)
for a in (0xFFFF8E98, 0xFFFF5E4C, 0xFFFFB01B):
    e.ram_u8(a, 0)
for a in range(0xFFFF6000, 0xFFFF9000, 4):
    if not e.init[a - E.RAM_LO]:
        e.ram_u32(a, 0)
counts = {}
for i in range(1000):
    e.plog.clear()
    e.call(0x01430A)
    CALLS[0] += 1
    for a, n, v in e.plog:
        if a == 0xFFFFD022 and n == 2:
            counts[v] = counts.get(v, 0) + 1
    e.periph[0xFFFFD020] = e.periph[0xFFFFD021] = e.periph[0xFFFFD022] = e.periph[0xFFFFD023] = 0
exp = {1 << 1: 100, 1 << 4: 100, 1 << 6: 100, 1 << 7: 100, 1 << 8: 20}
report('T1', counts == exp, f'0x01430A x 1000 (start delay 0x0166BA stubbed to 0): request bits written to word '
       f'0xFFFFD022 {{{", ".join(f"0x{k:04X}: {v}" for k, v in sorted(counts.items()))}}}: slots 1 (0x411), 4 (0x410), '
       '6 (0x412), 7 (0x601) every 10th call, slot 8 (0x600) every 50th')

# ------------------------------------------------------------------------------------------------ N negative control
mut = bytearray(ROM)
mut[0x014A60:0x014A64] = struct.pack('>f', 0.2)
res = check_packers(bytes(mut), 200)
nb = len(res[0x01497C][0])
report('N1', nb > 0, f'F1 for frame 0x412 on a ROM copy with its divisor 0x014A60 set to 0.2 while the model keeps '
       f'0.1 fails as it should ({nb} of 200)')

print(f'\n{CALLS[0]} emulated calls; {len(FAILS)} failing section(s): {" ".join(FAILS) if FAILS else "none"}')
sys.exit(1 if FAILS else 0)
