#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/knock_acquisition_trace.txt -- how the knock signal is sampled:
the window timer, the A/D read and the per-cylinder gain range (Batch 9 row 18, corrections item 156).

    python3 scripts/trace/emu_knock_acquisition.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   the code, the ladder constants and the calibration bytes are identical in all three bins
  D   0x00A878 (task 5, one call per 30-degree crank step): steps 0/6/12/18 arm the window of slot step/6,
      steps 5/11/17/23 run 0x00AC8C then 0x00AA4C
  W   0x00A914 arm: start = [416C] + trunc([4318] x [4158] / 180) (at least [431C] + 400, at least TCNT + 3),
      end [4324] = (start' + trunc([4314] x [4158] / 180)) / 16, compare 0xFFFFF4C2 = start / 16, mode 1,
      interrupt on, state [4327] = 4; state 0 -> 1 only; state 1 also sets up the gain first
      0x00A70E compare interrupt: state 4 -> compare := end, mode 2, state 3; else A/D read, [4304], [4308],
      state 2, [4320], gain set-up for the next slot
      0x00AA4C forced end at the read step when the window is still open (state 3 or 4)
  G   0x00AB60 gain set-up: byte [414D] = bit 0 | 0x0C00E7 bits 6-7 | mode bit 5 | 0x011AAC[2g] in bits 2-4,
      sent through 0x006BF0 slots 19 and 18; [431C] = 0xFFFFF430.  0x00AC8C clears bit 0 2040 counts after a
      window ends
  L   0x043B7C after the detector: gain index g from [818C+4c] (0 / 2 / 4 / 5 / 6 / 7 at 224 / 160 / 128 / 96 /
      64), range byte 1 or 2 from [818C+4c] + [81B6+c] >= 279, offset [81B6+c] = 55 in range 2, copied to
      [81D0+c] [430D+c] [4309+c]; 0x058800 fills [8DB0..8DB7] = 1,1,1,1,2,2,2,2
  X   0x044326 while the engine is stopped: [81F4] := load, [81F8] := 0 (the second writer of [81F4])
  S   static: who loads the window, sample and gain cells by literal (a lower bound)
  N   negative control: a copy with 0x0D2994 != 0xFF (fixed gain) disagrees with the ladder model
"""
import bisect
import hashlib
import json
import os
import random
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402
import sh2e_disasm as D       # noqa: E402
import desc_types as DT       # noqa: E402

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
RNG = random.Random(20261228)
FAILS = []
CALLS = [0]
M32 = 0xFFFFFFFF

TCNT, CMP, CTRL, FLAG, IEN, FRC = 0xFFFFF4C0, 0xFFFFF4C2, 0xFFFFF4CB, 0xFFFFF480, 0xFFFFF482, 0xFFFFF430


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def R(a):
    return 0xFFFF0000 | a


# float32 arithmetic rounded toward zero, as the SH7058 FPU does
def f32(x):
    return E.b2f(E.rz_bits(Fraction(x)))


def fmul(a, b):
    q = Fraction(a) * Fraction(b)
    return 0.0 if q == 0 else E.b2f(E.rz_bits(q))


def fdiv(a, b):
    return E.b2f(E.rz_bits(Fraction(a) / Fraction(b)))


def fadd(a, b):
    q = Fraction(a) + Fraction(b)
    return 0.0 if q == 0 else E.b2f(E.rz_bits(q))


def trunc(x):
    return int(x)                      # ftrc: toward zero


def s32(x):
    x &= M32
    return x - (1 << 32) if x & 0x80000000 else x


def s16(x):
    x &= 0xFFFF
    return x - 0x10000 if x & 0x8000 else x


class PE(E.Emu):
    """The emulator with the on-chip peripheral page backed by a byte store, so the routines can write the timer
    registers.  Only this script's model of the peripherals; sh2e_emu itself is unchanged."""

    def __init__(self, rom):
        super().__init__(rom)
        self.per = {}
        self.plog = []
        self.flag_set = True           # 0xFFFFF480 bit 5 reads as set (compare match happened)

    def read(self, a, n):
        a &= M32
        if a >= 0xFFFFE000:
            if a == FLAG and n == 2:
                return (self.per.get(a, 0) << 8 | self.per.get(a + 1, 0)) | (0x20 if self.flag_set else 0)
            return int.from_bytes(bytes(self.per.get(a + i, 0) for i in range(n)), 'big')
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if a >= 0xFFFFE000:
            self.plog.append((self.pc, a, n, v & ((1 << 8 * n) - 1)))
            for i, by in enumerate((v & ((1 << 8 * n) - 1)).to_bytes(n, 'big')):
                self.per[a + i] = by
            return
        super().write(a, n, v)

    def pset(self, a, n, v):
        for i, by in enumerate(v.to_bytes(n, 'big')):
            self.per[a + i] = by

    def pget(self, a, n):
        return int.from_bytes(bytes(self.per.get(a + i, 0) for i in range(n)), 'big')


def new(rom, adc=0):
    e = PE(rom)
    e.log = []
    for a in (0x00317C, 0x003190, 0x0BE82C):
        e.stub(a, r0=0)

    def mask(x):                       # 0x0BE81C: save SR at @r4 and raise the mask -- modelled as a store
        x.write(x.R[4], 4, 0xF0)
    e.stub(0x0BE81C, fn=mask)

    def bits(x):                       # 0x00E6E4(r4 = register, r5 = bits, r6 = set?) with interrupts masked
        a, m, on = x.R[4], x.R[5] & 0xFFFF, x.R[6] & 0xFFFF
        v = x.pget(a, 2)
        x.pset(a, 2, (v | m) if on else (v & ~m & 0xFFFF))
        x.log.append(('bits', a, m, bool(on)))
    e.stub(0x00E6E4, fn=bits)

    def ad(x):
        x.log.append(('adc',))
        x.R[0] = adc
    e.stub(0x004912, fn=ad)

    def ser(x):
        x.log.append(('6BF0', x.R[4] & 0xFF, x.R[5] & 0xFF))
    e.stub(0x006BF0, fn=ser)
    return e


def run(e, entry, regs=None):
    e.call(entry, regs=regs)
    CALLS[0] += 1


def b(e, a):
    return e.read_u8(R(a))


def setb(e, a, v):
    e.ram_u8(R(a), v)


def setl(e, a, v):
    e.ram_u32(R(a), v & M32)


def setf(e, a, v):
    e.ram_f32(R(a), v)


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x00A638, 0x00A660), (0x00A694, 0x00A8F8), (0x00A8F0, 0x00AA4C), (0x00AA4C, 0x00AB60),
         (0x00AB60, 0x00ACF4), (0x043750, 0x043D68), (0x043EEC, 0x043F00), (0x058800, 0x058A34),
         (0x044326, 0x04438C), (0x044530, 0x04455C),
         (0x0C00E7, 0x0C00EF), (0x011AAC, 0x011AC2), (0x0D2988, 0x0D2996), (0x0D2D4C, 0x0D2D5C),
         (0x0D2D90, 0x0D2D98)]
RECS = (0x0AE26C, 0x0AE278, 0x0AE284)
same = all(all(ROMS[k][a:z] == ROM[a:z] for a, z in SPANS) and
           all(DT.read_table(ROMS[k], r) == DT.read_table(ROM, r) for r in RECS) for k in ROMS)
report('I1', same, 'code 0x00A638..0x00ACF3, 0x043750..0x043D67, 0x058800..0x058A33, 0x044326..0x04438B with pools, '
       'the bytes 0x0C00E7..EE, 0x011AAC..C1, 0x0D2988..95, 0x0D2D4C..5B, 0x0D2D90..97 and the records 0x0AE26C '
       '0x0AE278 0x0AE284 are identical in stock, 20.19c and 20.19e')
SEL, ENDSTEP, ARMSTEP = list(ROM[0x0C00E7:0x0C00EB]), list(ROM[0x0C00EB:0x0C00EF]), list(ROM[0x011ABE:0x011AC2])
GT = list(ROM[0x011AAC:0x011ABC])
LAD = [kf(ROM, a) for a in (0x043CB0, 0x043CC0, 0x043EEC, 0x043EF0, 0x043EF4)]
C = dict(slots=ROM[0x0D2989], off=ROM[0x0D298A], modesel=ROM[0x0D298B], lo=list(ROM[0x0D298C:0x0D2990]),
         hi=list(ROM[0x0D2990:0x0D2994]), fixg=ROM[0x0D2994], k2=kf(ROM, 0x0D2D94), start0=kf(ROM, 0x0D2D4C),
         len0=kf(ROM, 0x0D2D50), rpm_on=kf(ROM, 0x0D2D58), rpm_off=kf(ROM, 0x0D2D54))
report('I2', SEL == [1, 1, 1, 1] and ENDSTEP == [23, 5, 11, 17] and ARMSTEP == [0, 6, 12, 18] and
       LAD == [224.0, 160.0, 128.0, 96.0, 64.0] and (C['slots'], C['off'], C['modesel'], C['fixg']) == (4, 55, 255, 255)
       and C['lo'] == [1, 1, 1, 1] and C['hi'] == [2, 2, 2, 2] and C['k2'] == 2.0,
       f'arm steps {ARMSTEP}, read steps {ENDSTEP}, select bytes {SEL}, gain bytes {GT}, ladder {LAD}, '
       + ', '.join(f'{k}={v}' for k, v in C.items()))
T_START = DT.read_table(ROM, 0x0AE26C)
T_LEN = DT.read_table(ROM, 0x0AE278)
report('I3', set(T_START['values']) == {20.0} and min(T_LEN['values']) == 35.0 and max(T_LEN['values']) == 50.0,
       f'0x0AE26C (window start, deg) = {sorted(set(T_START["values"]))}; 0x0AE278 (window length, deg) = '
       f'{T_LEN["values"]} on rpm {T_LEN.get("axis", T_LEN.get("x"))}')

# ------------------------------------------------------------------------------------------------ D dispatch
okD = True
for rom in ROMS.values():
    for step in range(24):
        e = new(rom)
        seq = []
        for a in (0x00AC8C, 0x00AA4C, 0x00A914):
            e.stub(a, fn=(lambda x, a=a: seq.append(a)))
        setb(e, 0x4326, 9)
        run(e, 0x00A878, regs={4: step})
        if step in (5, 11, 17, 23):
            want, cyl = [0x00AC8C, 0x00AA4C], 9
        elif step in (0, 6, 12, 18):
            want, cyl = [0x00A914], step // 6
        else:
            want, cyl = [], 9
        okD &= seq == want and b(e, 0x4326) == cyl
report('D1', okD, '0x00A878 over steps 0..23 (x3 bins): arm (0x00A914, [4326] := step / 6) at 0/6/12/18, '
       'read (0x00AC8C then 0x00AA4C) at 5/11/17/23, nothing else')


# ------------------------------------------------------------------------------------------------ W window
def arm_model(s):
    k = fdiv(f32(float(s['per'])), 180.0)
    a = min(trunc(fmul(s['st'], k)), 0x7FFF0) + s['ref']
    ln = min(trunc(fmul(s['ln'], k)), 0x7FFF0)
    end = ((a + ln) & M32) >> 4 & 0xFFFF
    if s32(a - s['last']) < 400:
        a = s['last'] + 400
    c = (a & M32) >> 4
    t3 = (s['tcnt'] + 3) & 0xFFFF
    if s16(c - t3) < 0:
        c = t3
    return c & 0xFFFF, end


okW1 = okW2 = True
nW = 0
for rom in ROMS.values():
    for i in range(300):
        rpm = RNG.uniform(500, 7600)
        per = int(4e6 * 30 / rpm)                       # counts of 4 MHz per 180 degrees
        s = dict(per=per, st=float(RNG.choice([20, 20, 15, 30])), ln=float(RNG.choice([35, 40, 45, 50])),
                 ref=RNG.randrange(0, 1 << 32), tcnt=RNG.randrange(0, 1 << 16))
        s['last'] = (s['ref'] - RNG.choice([RNG.randrange(0, 2000), RNG.randrange(0, 200000)])) & M32
        if i % 7 == 0:
            s['last'] = (s['ref'] + RNG.randrange(0, 3000)) & M32
        e = new(rom)
        stub = []
        e.stub(0x00AB60, fn=lambda x: stub.append(x.R[4] & 0xFF))
        st0 = [2, 2, 2, 1, 0][i % 5]
        setb(e, 0x4327, st0)
        setb(e, 0x4326, i % 4)
        setl(e, 0x4158, s['per'])
        setl(e, 0x416C, s['ref'])
        setl(e, 0x431C, s['last'])
        setf(e, 0x4318, s['st'])
        setf(e, 0x4314, s['ln'])
        e.pset(TCNT, 2, s['tcnt'])
        e.pset(CTRL, 1, 0xF6)
        run(e, 0x00A914)
        nW += 1
        if st0 == 0:
            okW1 &= b(e, 0x4327) == 1 and not e.plog and stub == []
            continue
        c, end = arm_model(s)
        okW1 &= (e.pget(CMP, 2) == c and e.read_u16(R(0x4324)) == end and e.pget(CTRL, 1) == 0xF1
                 and b(e, 0x4327) == 4 and ('bits', IEN, 0x20, True) in e.log
                 and any(a == FLAG and v == 0xFFDF for _, a, n, v in e.plog)
                 and stub == ([i % 4] if st0 == 1 else []))
report('W1', okW1, f'0x00A914 over {nW} random arms (rpm 500..7600, start 15..30 deg, length 35..50 deg, x3 bins): '
       'compare 0xFFFFF4C2 = (ref + trunc(start x per180 / 180), >= [431C] + 400) / 16, >= TCNT + 3; [4324] = '
       '(unpushed start + trunc(length x per180 / 180)) / 16; control low bits 1; flag cleared; interrupt on; '
       'state 4; state 1 sets up the gain of [4326] first; state 0 only becomes 1')

okW2 = True
for rom in ROMS.values():
    for i in range(200):
        e = new(rom, adc=RNG.randrange(0, 1 << 16) & 0xFFC0)
        nxt = []
        e.stub(0x00AB60, fn=lambda x: nxt.append(x.R[4] & 0xFF))
        st0 = [4, 3, 3][i % 3]
        cyl = i % 4
        endv, tc, frc = RNG.randrange(0, 1 << 16), RNG.randrange(0, 1 << 16), RNG.randrange(0, 1 << 32)
        setb(e, 0x4327, st0)
        setb(e, 0x4326, cyl)
        e.ram_u16(R(0x4324), endv)
        e.pset(TCNT, 2, tc)
        e.pset(CMP, 2, RNG.randrange(0, 1 << 16))
        cmp0 = e.pget(CMP, 2)
        e.pset(FRC, 4, frc)
        e.pset(CTRL, 1, 0x71)
        adc = e.stubs[0x004912]
        run(e, 0x00A70E)
        if st0 == 4:
            t3 = (tc + 3) & 0xFFFF
            want = endv if s16(endv - t3) >= 0 else t3
            okW2 &= (e.pget(CMP, 2) == want and e.pget(CTRL, 1) == 0x72 and b(e, 0x4327) == 3 and not nxt
                     and ('adc',) not in e.log)
        else:
            v = [x for x in e.log if x[0] == 'adc']
            raw = None
            # the A/D value the stub returned
            okW2 &= len(v) == 1
            got = e.read_f32(R(0x4304))
            okW2 &= (b(e, 0x4327) == 2 and b(e, 0x4308) == cyl and nxt == [(cyl + 1) % 4]
                     and ('bits', IEN, 0x20, False) in e.log
                     and e.read_u32(R(0x4320)) == (frc - 16 * ((tc - cmp0) & 0xFFFF)) & M32)
report('W2', okW2, '0x00A70E (compare interrupt) x 600: state 4 -> compare := [4324] (or TCNT + 3 if past), control '
       'low bits 2, state 3; state 3 -> interrupt off, one A/D read, [4308] = slot, state 2, [4320] = 0xFFFFF430 - '
       '16 x (TCNT - compare), gain set-up for slot + 1 (mod 4)')

okW3 = True
for rom in ROMS.values():
    for i in range(400):
        v = RNG.randrange(0, 1024) << 6
        e = new(rom, adc=v)
        e.stub(0x00AB60, fn=lambda x: None)
        setb(e, 0x4327, 3)
        setb(e, 0x4326, 0)
        e.pset(FRC, 4, 0)
        run(e, 0x00A70E)
        want = fadd(-fmul(float(v), kf(rom, 0x00A8E4)), 5.0)
        okW3 &= e.read_f32(R(0x4304)) == want and abs(want - (5.0 - 5.0 * v / 65536)) < 1e-5
report('W3', okW3, '[4304] = 5 - 5 x A/D / 65536 (V, 0x00A8E4 = 5/65536) over 1,200 10-bit codes: the sample is '
       '5 V minus the converted level, 0.0048828 V (= 5/1024) per code')

okW4 = True
for rom in ROMS.values():
    for st0 in (0, 1, 2, 3, 4):
        e = new(rom, adc=0x8000)
        nxt = []
        e.stub(0x00AB60, fn=lambda x: nxt.append(x.R[4] & 0xFF))
        setb(e, 0x4327, st0)
        setb(e, 0x4326, 3)
        setf(e, 0x4304, -1.0)
        e.pset(TCNT, 2, 0x1234)
        e.pset(CTRL, 1, 0xF1)
        run(e, 0x00AA4C)
        if st0 in (3, 4):
            okW4 &= (e.pget(CMP, 2) == 0x1237 and e.pget(CTRL, 1) == 0xF2 and b(e, 0x4327) == 2 and
                     b(e, 0x4308) == 3 and nxt == [0] and e.read_f32(R(0x4304)) == fadd(-fmul(32768.0, kf(rom, 0x00AB48)), 5.0))
        else:
            okW4 &= e.read_f32(R(0x4304)) == -1.0 and b(e, 0x4327) == st0 and not nxt
report('W4', okW4, '0x00AA4C at the read step: window still open (state 3 or 4) -> closed now (compare TCNT + 3, '
       'mode 2), A/D read, state 2, next slot set up; any other state -> nothing (x3 bins)')

# ------------------------------------------------------------------------------------------------ G gain set-up
okG1 = True
for rom in ROMS.values():
    for i in range(300):
        c, g, mode = i % 4, RNG.randrange(0, 8), RNG.choice([1, 2, 0, 3])
        sel = RNG.choice([1, 2, 3, 4, 0])
        r2 = bytearray(rom)
        r2[0x0C00E7 + c] = sel
        e = new(bytes(r2))
        init = RNG.randrange(0, 256)
        setb(e, 0x414D, init)
        setb(e, 0x4309 + c, mode)
        setb(e, 0x430D + c, g)
        frc = RNG.randrange(0, 1 << 32)
        e.pset(FRC, 4, frc)
        run(e, 0x00AB60, regs={4: c})
        top = {1: 0, 2: 64, 3: 128, 4: 192}.get(sel, 0)
        want = (init & 0x02) | 0x01 | top | (0 if mode == 1 else 32) | (GT[2 * g] & 0x1C)
        ser = [x for x in e.log if x[0] == '6BF0']
        okG1 &= (b(e, 0x414D) == want and ser == [('6BF0', 19, GT[2 * g + 1]), ('6BF0', 18, want)]
                 and e.read_u32(R(0x431C)) == frc)
report('G1', okG1, f'0x00AB60 x 900 (slot, g 0..7, range byte, select byte varied): [414D] = (old & 2) | 1 | '
       f'select->bits 6-7 | (range byte != 1) << 5 | 0x011AAC[2g] (bits 2-4: g0..7 -> {[GT[2 * k] for k in range(8)]}); '
       f'sent as 0x006BF0(19, 0x011AAC[2g+1] = {[GT[2 * k + 1] for k in range(8)]}) then 0x006BF0(18, [414D]); '
       '[431C] = 0xFFFFF430')

okG2 = True
for rom in ROMS.values():
    for i in range(200):
        e = new(rom)
        st0 = RNG.choice([2, 2, 3, 4])
        last, now = RNG.randrange(0, 1 << 32), 0
        dt = RNG.choice([RNG.randrange(0, 2041), RNG.randrange(2041, 100000)])
        now = (last + dt) & M32
        setb(e, 0x4327, st0)
        e.ram_u32(R(0x4320), last)
        e.pset(FRC, 4, now)
        init = RNG.randrange(0, 256)
        setb(e, 0x414D, init)
        run(e, 0x00AC8C)
        fire = st0 == 2 and dt > 2040
        ser = [x for x in e.log if x[0] == '6BF0']
        okG2 &= (b(e, 0x414D) == (init & 0xFE if fire else init)) and ser == ([('6BF0', 18, init & 0xFE)] if fire else [])
report('G2', okG2, '0x00AC8C x 600: with the window closed (state 2) and more than 2040 counts (510 us) since it '
       'ended ([4320]), bit 0 of [414D] is cleared and the byte re-sent on slot 18; otherwise nothing')


# ------------------------------------------------------------------------------------------------ L ladder
def ladder(lvl):
    for t, g in zip(LAD, (0, 2, 4, 5, 6)):
        if not t > lvl:
            return g
    return 7


def l_run(rom, cases, fixed=None):
    ok = True
    for c, lvl, off, rpm in cases:
        e = new(rom)
        run(e, 0x058800)
        e.writes.clear()
        setb(e, 0x81AC, c)
        setf(e, 0x6624, rpm)
        setf(e, 0x818C + 4 * c, lvl)
        setb(e, 0x81B6 + c, off)
        setb(e, 0x81D8, 0)
        run(e, 0x043B7C)
        flag = fadd(lvl, float(off)) >= 279.0
        mode = b(e, 0x8DB4 + c) if flag else b(e, 0x8DB0 + c)
        g = ladder(lvl) if fixed is None else fixed
        chip = g if g in (0, 2, 4, 5, 6, 7) else 7     # 0x043CFA..0x043D3C: any other byte sends code 7
        ok &= (b(e, 0x81B2 + c) == mode and b(e, 0x81B6 + c) == (55 if mode == 2 else 0) and b(e, 0x81B1) == g
               and b(e, 0x81D0 + c) == g and b(e, 0x430D + c) == chip and b(e, 0x4309 + c) == mode)
    return ok


e0 = new(ROM)
run(e0, 0x058800)
fill = [b(e0, 0x8DB0 + i) for i in range(8)]
report('L0', fill == C['lo'] + C['hi'], f'0x058800 copies 0x0D298C..0x0D2993 to [8DB0..8DB7] = {fill}')
CASES = [(RNG.randrange(4), RNG.choice([RNG.uniform(-40, 400), RNG.choice(LAD), RNG.choice([224.0 - 55, 279.0, 278.9])]),
          RNG.choice([0, 55]), RNG.uniform(500, 7500)) for _ in range(400)]
okL = all(l_run(r, CASES) for r in ROMS.values())
report('L1', okL, '0x043B7C x 1,200 (level -40..400 and the boundaries, offset 0 / 55, x3 bins): g = 0 / 2 / 4 / 5 / '
       '6 / 7 at level >= 224 / 160 / 128 / 96 / 64 / below; range byte = [8DB4+c] (2) if level + offset >= 279 else '
       '[8DB0+c] (1); offset := 55 in range 2 else 0; g -> [81B1] [81D0+c] [430D+c]; range -> [81B2+c] [4309+c]')

# ------------------------------------------------------------------------------------------------ X [81F4]
okX = True
for rom in ROMS.values():
    for stopped in (1, 0):
        e = new(rom)
        e.stub(0x022F92, r0=stopped)
        for a in (0x0456E0, 0x04578C, 0x0457D2, 0x0457F4):
            e.stub(a)
        load = RNG.uniform(0.1, 2.5)
        setf(e, 0x63F8, load)
        setf(e, 0x6624, 800.0)
        for a in (0x81F0, 0x81F4, 0x81F8, 0x81FC, 0x823C, 0x821C):
            setf(e, a, 7.0)
        run(e, 0x044326)
        if stopped:
            okX &= (e.read_f32(R(0x81F4)) == e.read_f32(R(0x63F8)) and all(e.read_f32(R(a)) == 0.0 for a in
                    (0x81F0, 0x81F8, 0x81FC, 0x823C)) and e.read_f32(R(0x821C)) == 1.0 and b(e, 0x8235) == 1
                    and e.read_u16(R(0x8226)) == 0xFFFE)
        else:
            okX &= not e.writes
report('X1', okX, '0x044326 (from 0x044300 and task 0x04907C): with [65F6] = 1 (engine stopped, 0x022F92) [81F4] := '
       'load [63F8], [81F0] [81F8] [81FC] [823C] := 0, [821C] := 1, [8235] := 1, [8226] := -2; otherwise nothing (x3 bins)')

# ------------------------------------------------------------------------------------------------ S static
with open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')) as _f:
    _fs = json.load(_f)['functions']
ENT = sorted((int(x['entry'], 16), int(x['end'], 16)) for x in _fs)
STARTS = [a for a, _ in ENT]


def fn_of(pc):
    i = bisect.bisect_right(STARTS, pc) - 1
    return ENT[i] if i >= 0 and pc < ENT[i][1] else None


lit = {}
for pc in range(0, 0x100000, 2):
    wd = struct.unpack('>H', ROM[pc:pc + 2])[0]
    if wd >> 12 == 0xD:
        a = ((pc + 4) & ~3) + (wd & 0xFF) * 4
        v = struct.unpack('>I', ROM[a:a + 4])[0]
        if 0xFFFF4300 <= v <= 0xFFFF4327 or 0xFFFF81B0 <= v <= 0xFFFF81DF:
            f = fn_of(pc)
            if f:
                lit.setdefault(v, set()).add(f[0])
want = {0xFFFF4304: {0x043782, 0x00A70E, 0x00AA4C}, 0xFFFF4309: {0x043B7C, 0x043FE0, 0x00A660, 0x00AB60},
        0xFFFF430D: {0x043B7C, 0x043FE0, 0x00A660, 0x00AB60}, 0xFFFF4318: {0x00A638, 0x00A914},
        0xFFFF4314: {0x00A638, 0x00A914}}
okS = all(lit.get(k, set()) == v for k, v in want.items()) and 0xFFFF81D0 not in lit and 0xFFFF81B6 not in lit
report('S1', okS, 'literal loads (a lower bound): [4304] only by the detector 0x043782 and the two readers 0x00A70E / '
       '0x00AA4C; [4309] / [430D] only by 0x043B7C, 0x043FE0, 0x00A660, 0x00AB60; [4314] / [4318] only by 0x00A638 '
       'and 0x00A914; [81D0] and [81B6] are never loaded as literals (reached from the bases 0xFFFF80FC / 0xFFFF81AC) '
       f'-- {", ".join(f"{k:#x}: " + " ".join(hex(x) for x in sorted(v)) for k, v in sorted(lit.items()) if k in want)}')

# ------------------------------------------------------------------------------------------------ N negative control
mut = bytearray(ROM)
mut[0x0D2994] = 0x03
okN = not l_run(bytes(mut), CASES[:60]) and l_run(bytes(mut), CASES[:60], fixed=3)
report('N1', okN, 'a copy with 0x0D2994 = 3 disagrees with the ladder model and agrees with a fixed g = 3 '
       '([81D0+c] = 3 but [430D+c] = 7: odd fixed values are sent to the chip as 7) -- 0x0D2994 = 0xFF is what '
       'turns the auto-range on')

print(f'{CALLS[0]} emulated calls')
if FAILS:
    print('FAILED:', ' '.join(FAILS))
    sys.exit(1)
print('ALL PASS')
