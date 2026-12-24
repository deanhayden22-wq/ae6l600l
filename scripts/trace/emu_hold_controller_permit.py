#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/hold_controller_permit_trace.txt -- when item 132's torque floor engages:
the permit 0x01A7A4 (byte [6165]), the two requests 0x01A96E ([6156]) and 0x01AA7E ([6157]) that set the latch
[6155] in 0x0BB52C, and 0x019D7A, the rate limit of record [6088] toward [609C] while the latch is on.

    python3 scripts/trace/emu_hold_controller_permit.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

The ROM code runs in scripts/sh2e_emu.py; bytes exactly, floats exactly against a model that rounds toward zero.
0x00317C / 0x003190 (SR mask enter / leave inside the guarded-record helpers) are stubbed, as in
emu_afl_learning.py; 0x0BE608 (float_outside_window) runs as ROM code.

  I   identity of the code and constants in the three bins
  P   0x01A7A4: [6165] against the model, random states plus every single-condition flip of a passing state
  Q   0x01A96E / 0x01AA7E: the set and resume requests and their reject flags, against the model
  L   0x0BB52C fed by P and Q: the latch sets only through a request while the permit holds (sequence)
  R   0x019D7A: the step of record [6088] toward [609C], against the model; 0 while [6155] != 1
  N   negative control: P on a ROM copy with the 6600 rpm limit set to 3000 must fail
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



def new(rom):
    e = E.Emu(rom)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190)
    return e


def b(p=0.8):
    return 1 if RNG.random() < p else RNG.choice((0, 0, 2, 0xFF))


def z(p=0.8):
    return 0 if RNG.random() < p else RNG.choice((1, 1, 2, 0xFF))


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x01A7A4, 0x01A8F4), (0x01A96E, 0x01AB1A), (0x019D7A, 0x019F12), (0x0BB52C, 0x0BB5B8),
         (0x0C21EA, 0x0C21EC), (0x0C22FC, 0x0C2340), (0x0C2364, 0x0C2374), (0x0C2388, 0x0C238C)]
report('I1', all(ROMS[k][a:c] == ROM[a:c] for k in ROMS for a, c in SPANS),
       '0x01A7A4, 0x01A96E..0x01AB1A, 0x019D7A, 0x0BB52C and the constants 0x0C21EA, 0x0C22FC..0x0C233F, '
       '0x0C2364..0x0C2373, 0x0C2388 byte-identical in stock / 20.19c / 20.19e')
K = {0x0C2364: 6600.0, 0x0C2368: 200.0, 0x0C236C: 32.0, 0x0C2370: 255.0, 0x0C2388: 32.0,
     0x0C22FC: 0.5, 0x0C2300: 10.0, 0x0C2304: 0.5, 0x0C2308: 30.0, 0x0C230C: 2.0, 0x0C2310: 10.0, 0x0C2314: 0.5,
     0x0C2318: 1.0, 0x0C231C: 0.5999999642372131, 0x0C2320: 4.0, 0x0C2324: 0.7999999523162842, 0x0C2328: 1.0,
     0x0C232C: 0.5999999642372131}
report('I2', all(kf(ROM, a) == f32(v) for a, v in K.items()) and kw(ROM, 0x0C21EA) == 63,
       'f32 0x0C2364 6600, 0x0C2368 200, 0x0C236C 32, 0x0C2370 255, 0x0C2388 32; steps 0x0C22FC..0x0C232C = 0.5 10 '
       '0.5 30 2 10 0.5 1.0 0.59999996 4.0 0.79999995 1.0 0.59999996 (1 ulp below 0.6 / 0.8); u16 0x0C21EA 63')

# ------------------------------------------------------------------------------------------------ P permit
PB = {  # byte cells of the permit and the value that passes
    0xFFFF8E98: 0, 0xFFFF5FCA: 1, 0xFFFF5FCD: 0, 0xFFFF5FCE: 0, 0xFFFF616C: 0, 0xFFFF5FD4: 0, 0xFFFF5FD1: 0,
    0xFFFF5FC0: 3, 0xFFFF65C5: 0, 0xFFFF5FCF: 0, 0xFFFF5F00: 0, 0xFFFF5F40: 0, 0xFFFF6155: 0, 0xFFFF615F: 0,
    0xFFFF5FB5: 0, 0xFFFF5F99: 0, 0xFFFF5F98: 0, 0xFFFF5F97: 0, 0xFFFF616F: 0, 0xFFFF6170: 0, 0xFFFF616A: 0,
    0xFFFF616D: 0}
PF = {0xFFFF6624: 2500.0, 0xFFFF6634: 0.0, 0xFFFF5FFC: 90.0, 0xFFFF6134: 37.0}


def permit_model(rom, s, lim=None):
    g = s.get
    r = (g(0xFFFF8E98) == 0 and g(0xFFFF5FCA) == 1 and g(0xFFFF5FCD) == 0 and
         (g(0xFFFF5FCE) == 0 or g(0xFFFF616C) == 1) and g(0xFFFF5FD4) == 0 and g(0xFFFF5FD1) == 0 and
         2 <= g(0xFFFF5FC0) <= 6 and (lim or kf(rom, 0x0C2364)) > f32(g(0xFFFF6624)) and
         (kf(rom, 0x0C2368) > f32(g(0xFFFF6634)) or g(0xFFFF65C5) != 1) and g(0xFFFF5FCF) == 0 and
         (g(0xFFFF5F00) == 0 or g(0xFFFF5F40) == 0) and
         not kf(rom, 0x0C236C) > f32(g(0xFFFF5FFC)) and kf(rom, 0x0C2370) > f32(g(0xFFFF5FFC)) and
         not (g(0xFFFF6155) == 1 and g(0xFFFF615F) == 1 and f32(g(0xFFFF6134)) > f32(g(0xFFFF5FFC))) and
         g(0xFFFF5FB5) == 0 and g(0xFFFF5F99) == 0 and g(0xFFFF5F98) == 0 and g(0xFFFF5F97) == 0 and
         g(0xFFFF616F) == 0 and g(0xFFFF6170) == 0 and g(0xFFFF616A) == 0 and g(0xFFFF616D) == 0)
    return int(r)


def permit_run(rom, s):
    e = new(rom)
    for a, v in s.items():
        if a in PF:
            e.ram_f32(a, v)
        else:
            e.ram_u8(a, v)
    e.call(0x01A7A4)
    CALLS[0] += 1
    wr = {a for a in e.writes if a < 0xFFFFBB00}
    return e.read_u8(0xFFFF6165), wr


def rand_permit():
    s = {a: (v if RNG.random() < 0.9 else RNG.choice((0, 1, 2, 6, 7, 0xFF))) for a, v in PB.items()}
    s[0xFFFF5FC0] = RNG.choice((0, 1, 2, 3, 4, 5, 6, 7, 0xFF)) if RNG.random() < 0.4 else RNG.choice((2, 6))
    s[0xFFFF6624] = RNG.choice((RNG.uniform(600, 7500), 6600.0, 6599.99))
    s[0xFFFF6634] = RNG.choice((RNG.uniform(-50, 300), 200.0, 0.0))
    s[0xFFFF5FFC] = RNG.choice((RNG.uniform(0, 300), 32.0, 255.0, 31.99, 36.0))
    s[0xFFFF6134] = RNG.choice((37.0, 0.0, 300.0))
    return s


def check_permit(rom, n, lim=None):
    bad, hits, flips = [], 0, 0
    for _ in range(n):
        s = rand_permit()
        got, wr = permit_run(rom, s)
        m = permit_model(rom, s, lim)
        hits += m
        if got != m or wr != {0xFFFF6165}:
            bad.append((s, got, m))
    base = dict(PB)
    base.update(PF)
    for a in list(PB) + list(PF):
        for v in ((0, 1, 2, 7, 0xFF) if a in PB else (0.0, 31.0, 300.0, 7000.0)):
            s = dict(base)
            s[a] = v
            got, wr = permit_run(rom, s)
            m = permit_model(rom, s, lim)
            flips += 1
            if got != m:
                bad.append((a, v, got, m))
    return bad, hits, flips


for k in ROMS:
    n = 3000 if k == '20.19c' else 600
    bad, hits, flips = check_permit(ROMS[k], n)
    got0, _ = permit_run(ROMS[k], {**PB, **PF})
    report('P1', not bad and hits > 0 and got0 == 1,
           f'{k} 0x01A7A4: [6165] against the model in {n} random states (1 in {hits}) and {flips} single-cell '
           'flips of a passing state; it writes only [6165]' + (f'; first bad {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ Q requests
def owin(rom, x):
    e = new(rom)
    e.call(0x0BE608, {}, {4: x, 5: 0.0, 6: 0.00390625})
    CALLS[0] += 1
    return e.R[0] & 0xFF


for k in ROMS:
    rom = ROMS[k]
    bad = []
    hs = hr = 0
    n = 3000 if k == '20.19c' else 600
    for _ in range(n):
        p, lat = z(0.5) ^ 1 if False else RNG.choice((0, 1, 1, 2)), z(0.6)
        S = RNG.choice((RNG.uniform(0, 200), 32.0, 37.0, 144.0, 31.99))
        lo, hi = RNG.choice(((37.0, 144.0), (37.0, 144.0), (0.0, 300.0)))
        sw_set, prev_set = b(0.6), z(0.6)
        sw_res, prev_res = b(0.6), z(0.6)
        main = b(0.7)
        sp = RNG.choice((0.0, 0.001, 0.0039, 0.004, 80.0, -5.0))
        e = new(rom)
        e.ram_u8(0xFFFF6165, p)
        e.ram_u8(0xFFFF6155, lat)
        e.ram_f32(0xFFFF5FFC, S)
        e.ram_f32(0xFFFF6134, lo)
        e.ram_f32(0xFFFF6138, hi)
        e.ram_u8(0xFFFF5FCB, sw_set)
        e.ram_u8(0xFFFF619A, prev_set)
        e.ram_u8(0xFFFF5FCC, sw_res)
        e.ram_u8(0xFFFF619B, prev_res)
        e.ram_u8(0xFFFF5FCA, main)
        e.ram_f32(0xFFFF20CC, sp)
        e.call(0x01A96E)
        e.call(0x01AA7E)
        CALLS[0] += 2
        S, lo, hi = f32(S), f32(lo), f32(hi)
        edge_s = lat == 0 and prev_set == 0 and sw_set == 1
        in_s = not lo > S and hi > S
        if p != 0:
            ms = (1, 0) if edge_s and in_s else ((0, 1) if edge_s else (0, 0))
        else:
            ms = (0, 1) if edge_s and in_s and main == 1 else (0, 0)
        edge_r = lat == 0 and prev_res == 0 and sw_res == 1
        ok_r = not kf(rom, 0x0C2388) > S and owin(rom, sp) != 0
        if p != 0:
            mr = (1, 0) if edge_r and ok_r else ((0, 1) if edge_r else (0, 0))
        else:
            mr = (0, 1) if edge_r and ok_r and main == 1 else (0, 0)
        hs += ms[0]
        hr += mr[0]
        got = (e.read_u8(0xFFFF6156), e.read_u8(0xFFFF615D), e.read_u8(0xFFFF619A),
               e.read_u8(0xFFFF6157), e.read_u8(0xFFFF615E), e.read_u8(0xFFFF619B))
        exp = ms + (sw_set,) + mr + (sw_res,)
        wr = {a for a in e.writes if a < 0xFFFFBB00}
        if got != exp or wr - {0xFFFF6156, 0xFFFF615D, 0xFFFF619A, 0xFFFF6157, 0xFFFF615E, 0xFFFF619B}:
            bad.append((p, lat, S, lo, hi, sw_set, prev_set, sw_res, prev_res, main, sp, got, exp))
    report('Q1', not bad and hs and hr,
           f'{k} 0x01A96E / 0x01AA7E: set request [6156] = rising edge of [5FCB] with [6155] == 0 and [6134] <= S < '
           '[6138]; resume request [6157] = rising edge of [5FCC] with [6155] == 0, S >= 32.0 and the stored set-point '
           '[20CC] outside +-0.0039; both only while [6165] != 0, else the reject bytes [615D] / [615E] (also set with '
           f'[6165] == 0 while the main byte [5FCA] == 1); {n} random calls (set {hs}, resume {hr})' +
           (f'; first bad {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ L latch sequence
for k in ROMS:
    rom = ROMS[k]
    e = new(rom)
    s = {**PB, **PF}
    for a, v in s.items():
        (e.ram_f32 if a in PF else e.ram_u8)(a, v)
    e.ram_f32(0xFFFF6138, 144.0)
    e.ram_u8(0xFFFF5FCB, 0)
    trace = []
    for i in range(1, 9):
        if i == 3:
            e.ram_u8(0xFFFF5FCB, 1)          # SET pressed
        if i == 6:
            e.ram_u8(0xFFFF5FCD, 1)          # a cancel byte
        e.call(0x01A7A4)
        e.call(0x01A96E)
        e.call(0x01AA7E)
        e.call(0x0BB52C, {4: 0})
        CALLS[0] += 4
        trace.append((e.read_u8(0xFFFF6165), e.read_u8(0xFFFF6156), e.read_u8(0xFFFF6155)))
    ok = (trace[:2] == [(1, 0, 0)] * 2 and trace[2] == (1, 1, 1) and trace[3:5] == [(1, 0, 1), (1, 0, 1)] and
          trace[5:] == [(0, 0, 0)] * 3)
    report('L1', ok, f'{k} permit, requests and 0x0BB52C in pass order: (permit, set request, latch) = {trace}: '
           'SET on pass 3 latches the floor on the same pass; the request is one pass long, the latch holds; a cancel '
           'byte [5FCD] on pass 6 drops the permit and the latch on that pass')

# ------------------------------------------------------------------------------------------------ R ramp
def ramp_model(rom, lat, cnt, A, B):
    if lat != 1:
        return 0.0
    k = lambda a: kf(rom, a)
    up = rz(B - A)
    dn = rz(A - B)
    ad = abs(dn)
    if cnt < 63:
        if not k(0x0C2310) > up:
            return min(rz(A + k(0x0C2328)), B) if rz(A + k(0x0C2328)) < B else B
        if not k(0x0C2314) > up:
            return min(rz(A + k(0x0C232C)), B) if rz(A + k(0x0C232C)) < B else B
    if not k(0x0C22FC) > ad and not k(0x0C2300) > up:
        v = rz(A + k(0x0C2318))
        return v if B > v else B
    if not k(0x0C22FC) > ad and not k(0x0C2304) > up:
        v = rz(A + k(0x0C231C))
        return v if B > v else B
    if not k(0x0C22FC) > ad and not k(0x0C2308) > dn:
        v = rz(A - k(0x0C2320))
        return v if v > B else B
    if not k(0x0C22FC) > ad and not k(0x0C230C) > dn:
        v = rz(A - k(0x0C2324))
        return v if v > B else B
    return B


for k in ROMS:
    rom = ROMS[k]
    bad = []
    n = 4000 if k == '20.19c' else 800
    for _ in range(n):
        lat = RNG.choice((1, 1, 1, 0, 2))
        cnt = RNG.choice((0, 62, 63, 1000))
        A = f32(RNG.uniform(0, 350))
        B = f32(A + RNG.choice((RNG.uniform(-60, 60), 0.0, 0.5, -0.5, 2.0, -2.0, 10.0, -30.0, 0.4, 9.99, -29.9)))
        e = new(rom)
        e.call(0x0BDBCC, {4: 0xFFFF6088}, {4: A})
        e.ram_u8(0xFFFF6155, lat)
        e.ram_u16(0xFFFF6120, cnt)
        e.ram_f32(0xFFFF609C, B)
        e.writes.clear()
        e.call(0x019D7A)
        CALLS[0] += 2
        m = ramp_model(rom, lat, cnt, A, B)
        got = e.read_f32(0xFFFF6088)
        wr = {a & ~7 for a in e.writes if a < 0xFFFFBB00}
        if got != m or wr - {0xFFFF6088}:
            bad.append((lat, cnt, A, B, got, m))
    # a broken record is reset first
    e = new(rom)
    e.ram_f32(0xFFFF6088, 50.0)
    e.ram_u32(0xFFFF608C, 0x12345678)
    e.ram_u8(0xFFFF6155, 1)
    e.ram_f32(0xFFFF609C, 80.0)
    e.call(0x019D7A)
    CALLS[0] += 1
    reset = e.read_f32(0xFFFF6088)
    report('R1', not bad and reset == 1.0,
           f'{k} 0x019D7A: record [6088] -> [609C] while [6155] == 1: up 1.0 per pass when 10 or more below, 0.6 '
           'when 0.5 .. 10 below, down 4.0 when 30 or more above, 0.8 when 2 .. 30 above, else equal; 0.0 while '
           f'[6155] != 1; {n} random calls; a record with a bad check word restarts from 0 (got {reset})' +
           (f'; first bad {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ N negative control
mut = bytearray(ROM)
mut[0x0C2364:0x0C2368] = struct.pack('>f', 3000.0)
bad, hits, flips = check_permit(bytes(mut), 300, lim=6600.0)
report('N1', len(bad) > 0, f'P1 on a ROM copy with the 6600 rpm limit 0x0C2364 set to 3000 fails as it should '
       f'({len(bad)} cases)')

print(f'\n{CALLS[0]} emulated calls; {len(FAILS)} failing section(s): {" ".join(FAILS) if FAILS else "none"}')
sys.exit(1 if FAILS else 0)
