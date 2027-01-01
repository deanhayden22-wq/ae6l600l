#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/raw_switch_inputs_trace.txt -- where the raw switch words [447C] [447E] [4480]
[4482] [4483] [4484] come from (Batch 9 row 22, corrections item 217).

    python3 scripts/trace/emu_raw_switch_inputs.py          (about 35 s)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.

  I1  identity of the code and tables in the three bins
  D1  pin directions after the ROM's own port set-up 0x00B4E2 + 0x00B588
  B1  the external register read 0x006BC4 and write 0x006BF0 against a model of an 8-bit bus device on port H
  C1  0x00CF58 (start copy) and 0x00CFB0 (two-equal-reads filter) against a Python model, random states
  L1  0x00D0C0, the resistor ladder, over all 1,024 A/D codes and the words around each limit
  A1  end to end: A/D channel 27 -> tick handler body 0x004218 -> 0x0042CA -> 0x00CFB0 -> [4484]; ticks needed
  E1  end to end: one pin or device bit -> 0x00CFB0 x 2 -> 0x0186C4 / 0x01871E: which hold-controller switch byte moves
  N1  negative control: a one-read glitch does not reach the words
"""
import hashlib
import os
import random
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
PD, PF, PH, PHIOR = 0xFFFFF746, 0xFFFFF74E, 0xFFFFF72C, 0xFFFFF728


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def R(a):
    return 0xFFFF0000 | a


class Bus(E.Emu):
    """Emu plus on-chip registers as plain cells, and an 8-bit indexed device on port H.
    Port H: bits 0-7 data, 8 = data (1) / address (0), 9 = select, 10 = write strobe, 11 = read strobe (active low)."""

    def __init__(self, rom):
        super().__init__(rom)
        self.p, self.dev, self.idx, self.hi = {}, {}, None, 0
        self.log, self.last = [], 0x0F00
        for a in (0x00317C, 0x003190, 0x0BE81C, 0x0BE82C):
            self.stub(a)                       # interrupt mask save / restore

    def read(self, a, n):
        a &= 0xFFFFFFFF
        if a == PH and n == 2:
            c = self.last >> 8 & 0xF
            if self.p.get(PHIOR, 0) & 0xFF:
                lo = self.last & 0xFF          # chip drives the bus
            else:
                lo = self.dev.get(self.idx, 0) if c == 0x5 else 0xFF
            return (self.hi & 0xF000) | (self.last & 0x0F00) | lo
        if a >= 0xFFFFE000:
            return self.p.get(a, 0) if n == 2 else (self.p.get(a & ~1, 0) >> (0 if a & 1 else 8)) & 0xFF
        return super().read(a, n)

    def write(self, a, n, v):
        a &= 0xFFFFFFFF
        if a < 0xFFFFE000:
            return super().write(a, n, v)
        if a == PH:
            old, new = self.last >> 8 & 0xF, v >> 8 & 0xF
            self.log.append((v >> 8 & 0xFF, v & 0xFF))
            if not old & 4 and new & 4 and not old & 2:       # write strobe goes high while selected
                if old & 1:
                    self.dev[self.idx] = self.last & 0xFF
                else:
                    self.idx = self.last & 0xFF
            self.last = v & 0xFFFF
            return
        if n == 2:
            self.p[a] = v & 0xFFFF
        else:
            w, s = self.p.get(a & ~1, 0), (0 if a & 1 else 8)
            self.p[a & ~1] = w & ~(0xFF << s) & 0xFFFF | (v & 0xFF) << s


def call(e, a, **k):
    CALLS[0] += 1
    return e.call(a, **k)


SPANS = [(0x40D4, 0x4210), (0x4218, 0x42EC), (0x4306, 0x497C), (0x6BC4, 0x6C1E), (0x6CE4, 0x6E60), (0x6FA4, 0x6FF0),
         (0xB4E2, 0xB79E), (0xCF58, 0xD118), (0x11900, 0x11909), (0x186C4, 0x187B0), (0x18870, 0x18898), (0xC21C2, 0xC21C4)]
report('I1', all(ROMS[k][a:z] == ROM[a:z] for k in ROMS for a, z in SPANS), 'code, pools and tables identical in 20.19c / '
       'stock / 20.19e')

e = Bus(ROM)
call(e, 0x00B4E2)
call(e, 0x00B588)
ior = {n: e.p[a] for n, a in (('D', 0xFFFFF740), ('F', 0xFFFFF748), ('H', 0xFFFFF728))}
fun = {n: e.p[a] for n, a in (('DH', 0xFFFFF742), ('DL', 0xFFFFF744), ('FH', 0xFFFFF74A), ('FL', 0xFFFFF74C), ('H', 0xFFFFF72A))}
report('D1', ior == dict(D=0x0100, F=0xF800, H=0x0F00) and fun == dict(DH=0, DL=0, FH=0x8000, FL=0, H=0),
       f'direction words D {ior["D"]:04X} F {ior["F"]:04X} H {ior["H"]:04X} (1 = output): D bits 0-7, F bits 0-10 and H bits '
       '12-15 are plain inputs')

bad, seqR, seqW = 0, None, None
for reg in range(256):
    e = Bus(ROM)
    e.p[PHIOR] = 0x0F00
    v, w = RNG.randrange(256), RNG.randrange(256)
    e.dev = {r: RNG.randrange(256) for r in range(256)}
    e.dev[reg] = v
    call(e, 0x006BC4, regs={4: reg})
    seqR = [c for c, _ in e.log]
    bad += e.R[0] & 0xFF != v or e.p[PHIOR] != 0x0F00
    before = dict(e.dev)
    e.log = []
    call(e, 0x006BF0, regs={4: reg, 5: w})
    seqW = [c for c, _ in e.log]
    before[reg] = w
    bad += e.dev != before or e.p[PHIOR] != 0x0F00
report('B1', bad == 0, 'x 256 registers: 0x006BC4(n) returns device register n, 0x006BF0(n, v) writes it and nothing else.\n'
       f'        control nibble, read {" ".join(f"{c:X}" for c in seqR)} / write {" ".join(f"{c:X}" for c in seqW)}')

W16 = ((PD, 0x447C, 0x4488), (PF, 0x447E, 0x448A), (PH, 0x4480, 0x448C))


def filt(cur, prev, now):
    return cur & (prev | now) | prev & now


def ladder(v):
    b = 1 if v < 0x1999 else 2 if v < 0x4CCC else 4 if v < 0x8000 else 8 if v < 0xB333 else 0
    return b | (16 if v < 0xE666 else 0)


bad = []
for rom in ROMS.values():
    for _ in range(700):
        e = Bus(rom)
        e.p[PHIOR] = 0x0F00
        r16, r8 = (lambda: RNG.randrange(65536)), (lambda: RNG.randrange(256))
        e.p[PD], e.p[PF], e.hi = r16(), r16(), r16()
        e.dev = {25: r8(), 17: r8()}
        adc, c, c0 = r16(), RNG.randrange(3), RNG.randrange(3)
        start = RNG.random() < .2
        st = {}
        for a in (0x447C, 0x4488, 0x447E, 0x448A, 0x4480, 0x448C, 0x4484, 0x4486):
            st[a] = r16()
            e.ram_u16(R(a), st[a])
        for a in (0x4482, 0x448E, 0x4483, 0x448F):
            st[a] = r8()
            e.ram_u8(R(a), st[a])
        e.ram_u16(R(0x405A), adc)
        e.ram_u8(R(0x40A8), c)
        e.ram_u8(R(0x4490), c0)
        now = {0x447C: e.p[PD], 0x447E: e.p[PF], 0x4480: None}
        call(e, 0x00CF58 if start else 0x00CFB0)
        want = {}
        for _p, a, b in W16:
            n = now[a]
            if n is None:
                n = e.read_u16(R(b))            # low byte is whatever is left on the bus; upper bits checked below
                if (n ^ e.hi) & 0xF000:
                    bad.append('PH')
            want[a], want[b] = (n if start else filt(st[a], st[b], n)), n
        for reg, a, b in ((25, 0x4482, 0x448E), (17, 0x4483, 0x448F)):
            n = e.dev[reg]
            want[a], want[b] = (n if start else filt(st[a], st[b], n)), n
        if start or c != c0:
            n = ladder(adc)
            want[0x4484], want[0x4486] = (n if start else filt(st[0x4484], st[0x4486], n)), n
        else:
            want[0x4484], want[0x4486] = st[0x4484], st[0x4486]
        for a, v in want.items():
            got = e.read_u8(R(a)) if a in (0x4482, 0x448E, 0x4483, 0x448F) else e.read_u16(R(a))
            if got != v:
                bad.append(f'{a:04X}')
report('C1', not bad, f'0x00CF58 / 0x00CFB0 x 2,100 random states (3 bins) equal the model {bad[:4]}')

e = Bus(ROM)
bad = 0
VALS = sorted({c << 6 for c in range(1024)} | {x + k for x in (0x1999, 0x4CCC, 0x8000, 0xB333, 0xE666) for k in range(-3, 4)})
for v in VALS:
    e.ram_u16(R(0x405A), v)
    call(e, 0x00D0C0)
    bad += e.R[0] != ladder(v)
report('L1', bad == 0, f'0x00D0C0 x {len(VALS):,}: < 10 % -> 1, < 30 % -> 2, < 50 % -> 4, < 70 % -> 8, else 0; + 16 below 90 %')


def start_words(e):
    for a in (0x447C, 0x447E, 0x4480, 0x4488, 0x448A, 0x448C, 0x4484, 0x4486):
        e.ram_u16(R(a), 0)
    for a in (0x4482, 0x4483, 0x448E, 0x448F, 0x4490):
        e.ram_u8(R(a), 0)


def adc_rig():
    e = Bus(ROM)
    e.p[PHIOR] = 0x0F00
    for i in range(48):
        e.p[0xFFFFF800 + 2 * i] = 0xFFC0
    e.dev = {25: 0, 17: 0}
    for a in range(0x4024, 0x40B4):
        e.ram_u8(R(a), 0)
    start_words(e)
    return e


lat = {}
for f, want in ((0.05, 17), (0.2, 18), (0.4, 20), (0.6, 24), (0.8, 16), (0.95, 0)):
    worst = 0
    for phase in range(0, 16, 1 if f in (0.2, 0.6) else 5):
        e = adc_rig()
        done = None
        for t in range(1, 160):
            if t == 64 + phase:
                e.p[0xFFFFF846] = int(f * 65536) & 0xFFC0
            call(e, 0x004218)                  # vector 192, every tick
            call(e, 0x0042CA)                  # task 7, every tick
            if t % 4 == 3:
                call(e, 0x00CFB0)              # task 8, ticks 3, 7, 11 .. (startup_order_trace.txt)
            if done is None and t >= 64 + phase and e.read_u16(R(0x4484)) == want:
                done = t - (64 + phase) + 1
        worst = max(worst, done or 999)
        if e.read_u16(R(0x4484)) != want:
            worst = 999
    lat[f] = worst
report('A1', all(v < 60 for v in lat.values()), 'register 0xFFFFF846 (A/D channel 27) -> [4484] with 0x0042CA every tick '
       f'and 0x00CFB0 every 4th; worst ticks to settle by level: {lat}')

NAMES = {0x5FC1: 'main', 0x5FC4: 'brake', 0x5FC5: 'stop light', 0x5FC6: 'clutch', 0x5FC2: 'set', 0x5FC3: 'resume',
         0x5FD5: 'ladder 30-50 %', 0x5FD6: 'ladder < 10 %', 0x5FD3: 'ladder < 90 %'}


def hold(pd=0xFFFF, stop=0, adc=0xFFC0, reads=2):
    e = Bus(ROM)
    e.p[PHIOR] = 0x0F00
    e.p[PD], e.p[PF], e.dev = 0xFFFF, 0xFFFF, {25: 0, 17: 2}
    for a in range(0x5FC0, 0x6000):
        e.ram_u8(R(a), 0)
    e.ram_u8(R(0x65B1), 1)
    e.ram_u8(R(0x4490), 0)
    e.ram_u16(R(0x405A), 0xFFC0)
    call(e, 0x00CF58)
    e.p[PD], e.dev[25] = pd, stop
    e.ram_u16(R(0x405A), adc)
    for i in range(reads):
        e.ram_u8(R(0x40A8), i + 1)
        call(e, 0x00CFB0)
    call(e, 0x0186C4)
    call(e, 0x01871E)
    return frozenset(NAMES[a] for a in NAMES if e.read_u8(R(a)))


got = [hold(), hold(pd=0xFFFB), hold(pd=0xFFFD), hold(pd=0xFFF7), hold(stop=1), hold(adc=0x0400), hold(adc=0x3000),
       hold(adc=0x6000), hold(adc=0x9000), hold(adc=0xD000)]
B = 'ladder < 90 %'
want = [set(), {'main'}, {'brake'}, {'clutch'}, {'stop light'}, {'ladder < 10 %', B}, {'set', B}, {'ladder 30-50 %', B},
        {'resume', B}, {B}]
report('E1', got == want, 'one input at a time: PD2 -> [5FC1] main, PD1 -> [5FC4] brake, PD3 -> [5FC6] clutch, device 25 bit 0 -> '
       '[5FC5] stop light,\n        ladder 10-30 % -> [5FC2] set, 50-70 % -> [5FC3] resume, 30-50 % -> [5FD5], < 10 % -> [5FD6]')
report('N1', hold(pd=0, stop=1, adc=0, reads=1) == frozenset(), 'negative control: every input flipped for ONE read moves nothing')

print(f'{CALLS[0]} emulated calls')
print('ALL PASS' if not FAILS else f'FAILED: {FAILS}')
sys.exit(1 if FAILS else 0)
