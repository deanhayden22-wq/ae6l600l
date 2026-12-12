#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/fn_077FA0_trace.txt.

    python3 scripts/trace/emu_fn_077FA0.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also read    : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin (latest flashed): every record,
               axis, data block, scalar and DTC byte named in the trace is asserted identical in the three.

Functions run in scripts/sh2e_emu.py (callees executed from ROM unless a pass says "stubbed"):
  A  static: the 32 records (geometry, effective cell type -- 14 float32, 14 uint8, 4 two-dimensional uint16 --
     axes strictly increasing, data ranges, 3 bins); each record address occurs once in the image (its pool
     word) and each axis / data pointer once (in its record); no PC-relative load of a record's pool word
     outside 0x077FA0
  B  0x077FA0 with its real callees 0x022CEA / 0x0BE830 / 0x0BE8E4 over the selector truth table
     (bit 0 of byte [A174] x byte [65B1] x byte [6254]) and a grid of the three float inputs: the ORDER and
     ARGUMENTS of every lookup call, the 11 output cells, the exact set of RAM bytes written, and the
     callee-saved registers are compared with a Python model written from the bytes
  C  the two callers 0x0758DE / 0x075C4A with every callee stubbed: the gate that decides whether the chain
     (and so 0x077FA0) runs, over 288 input states each; position of 0x077FA0 in the chain -- call 22 of 64
     when the mode byte [A206] is not 1, call 24 of 66 when it is 1 (both ordinal sets asserted)
  C2 the two callers with every callee REAL, random RAM, stopped at the entry of 0x077FA0, in the home mode
     and in mode 1: float [9A48] is 1.0 there and float [A198] is the copy of float [6624]
  C3 the two callers with every callee REAL (report helpers stubbed) run to the end with an access trap on
     the 48 bytes [9A5C..9A8B]: which functions of the chain touch them
  D  the task bodies 0x04AED4 / 0x04AF12 (stubbed callees): byte [8EDC] != 0 skips the caller
  E  the four readers of the output cells -- 0x0789C0, 0x078AC2, 0x078DEC, 0x078800 -- against Python models
  E2 every compare of those readers that takes an output cell, one float32 below / at / above the product
     it is compared with (all are strict "greater than")
  F  the writers of the selector inputs: 0x077336 (bit 0 of [A174]), 0x077BBA ([9A48] = 1.0), 0x022CEA,
     0x076374 / 0x0763A4 (index byte [9FC6]), 0x01DA98 / 0x01DAAE (byte [6254])
  G  one level further: 0x0792A2 (flag bits -> counts), 0x079D00 / 0x079A30 / 0x079F8E (which DTC record is
     reported), 0x09ED90 (enable byte), 0x0A1CC0 (record 40 + mask byte [9FE2] -> records 33..36), and the
     DTC record table / enable bytes in the three bins
  G2 added by the settle pass: 0x09ED90 and 0x09EDEC over byte [B71C] x record x byte [36F4] (three drop
     conditions); the REAL 0x0A58D6 (the state-0 callee of 0x09EDEC: clears masks); 0x0A1CC0 clears the
     record's mask in the byte array 0xFFFFADAC, and for record 39 copies mask byte [9FE4] into the status
     bits of records 33..38 / 188; 0x079E8A (bit 0 of [A179]) and its getter 0x02B220; the two
     stores to bit 0 of [A178] in 0x079A30 / 0x079AFA; the 2000-pass report choice of 0x079F8E; 0x0792A2 for
     all four indices; 0x0772DE (the copies [99A8..99B8] that fuel-side functions read)
  H  0x00BC8C (the poster of events 25 / 26) with 0x00FDB4 stubbed; the seven-float shift of the record
  I  the pass counters 0x077A24 / 0x077A54 and 0x03A230, the reader of the count word [9FAA] that writes the
     fuel-side byte [7C18]

Table lookups are compared with a Python clamped linear / bilinear interpolation, tolerance 1e-4 relative
(no claim depends on the last bit of a float; corrections item 110).  Comparisons that decide a branch are
modelled with the emulator's own round-toward-zero product so that the SENSE of each compare is tested.
Names are neutral: [xxxx] is RAM 0xFFFFxxxx.  Nothing here establishes what an input IS.
Deterministic (fixed RNG seeds); exits 0 when every assertion holds; 16,728 cases, about 47 s.
"""
import bisect
import hashlib
import json
import math
import os
import random
import struct
import sys
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
import sh2e_emu as E            # noqa: E402
import desc_types as DT         # noqa: E402
import defs                     # noqa: E402

BIN = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
ROM = open(BIN, 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
assert hashlib.md5(R19E).hexdigest() == 'a249be081121f49f20ae0b32f079f114', 'wrong 20.19e bin'

f2b, b2f = E.f2b, E.b2f
M32 = 0xFFFFFFFF
RNG = random.Random(0x077FA0)
NCASES = {}


def A(x):
    return 0xFFFF0000 | x


def u32(rom, a):
    return struct.unpack_from('>I', rom, a)[0]


def f32(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def fmul(a, b):
    """float32 product as the emulator forms it (exact, rounded toward zero)."""
    if a == 0.0 or b == 0.0:
        return 0.0
    return b2f(E.rz_bits(Fraction(a) * Fraction(b)))


def fadd(a, b):
    q = Fraction(a) + Fraction(b)
    return 0.0 if q == 0 else b2f(E.rz_bits(q))


def sat8(v):
    return min(v + 1, 255)


def sat16(v):
    return min(v + 1, 65535)


def new_emu(fill=None):
    """Emulator with RAM 0xFFFF2000..0xFFFFBFFF initialised (zero, or one fill() word per long)."""
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    if fill is not None:
        e.ram[lo:hi] = b''.join(struct.pack('>I', fill() & M32) for _ in range((hi - lo) // 4))
    return e


def run(e, entry, hooks=None, regs=None, fregs=None, stop_at=(), max_steps=4_000_000):
    """Like Emu.call, plus hooks: {pc: fn(emu)} run when execution ARRIVES at pc (flow unchanged)."""
    e.R[15] = E.STACK_TOP
    for k, v in (regs or {}).items():
        e.R[k] = v & M32
    for k, v in (fregs or {}).items():
        e.set_fr(k, v)
    e.pr = E.RETURN_MAGIC
    e.pc = entry
    hooks = hooks or {}
    stop_at = set(stop_at)
    limit = e.steps + max_steps
    while True:
        pc = e.pc
        if pc == E.RETURN_MAGIC:
            return 'return'
        if pc in stop_at:
            return pc
        if pc in hooks:
            hooks[pc](e)
        if pc in e.stubs:
            r0, fr0, fn = e.stubs[pc]
            if fn:
                fn(e)
            if r0 is not None:
                e.R[0] = r0 & M32
            if fr0 is not None:
                e.set_fr(0, fr0)
            e.pc = e.pr
            continue
        if e.steps >= limit:
            raise E.EmuError(f'step limit at pc {pc:06X}')
        e.step()


def close(a, b, tol=1e-4):
    return abs(a - b) <= tol * max(1.0, abs(a), abs(b))


# --------------------------------------------------------------------------------------------------
# the 32 records, in the order of the pool words 0x0781F0..0x078278 they are loaded from
# --------------------------------------------------------------------------------------------------
SEL = {   # (bit0 of [A174], byte [65B1] == 1) -> records for [9A5C], [9A60], [9A64]
    (1, 1): (0x0AB8C8, 0x0AB8F8, 0x0AB910),
    (1, 0): (0x0AB8BC, 0x0AB8EC, 0x0AB904),
    (0, 1): (0x0AB8E0, 0x0AB91C, 0x0AB928),
    (0, 0): (0x0AB8D4, 0x0AB2B0, 0x0AB2C4),
}
SEL2 = {1: (0x0AB2D8, 0x0AB2EC), 0: (0x0AB300, 0x0AB314)}        # bit0 -> [9A68], [9A6C]
SEL3 = {   # byte [6254] == 1 -> [9A70], [9A74], [9A78], [9A7C], 2-D pos, 1-D pos factor, 2-D neg, 1-D neg factor
    1: (0x0AB368, 0x0AB37C, 0x0AB340, 0x0AB354, 0x0ABE0C, 0x0AB9C4, 0x0ABDF0, 0x0AB994),
    0: (0x0AB3B8, 0x0AB3CC, 0x0AB390, 0x0AB3A4, 0x0ABE60, 0x0AB988, 0x0ABE44, 0x0AB9AC),
}
RECORDS = sorted({r for v in SEL.values() for r in v} | {r for v in SEL2.values() for r in v}
                 | {r for v in SEL3.values() for r in v})
TWO_D = {0x0ABE0C, 0x0ABDF0, 0x0ABE60, 0x0ABE44}
OUT = [0x9A5C, 0x9A60, 0x9A64, 0x9A68, 0x9A6C, 0x9A70, 0x9A74, 0x9A78, 0x9A7C, 0x9A80, 0x9A88]
TAB = {r: DT.read_table(ROM, r) for r in RECORDS}


def interp1(rec, x):
    t = TAB[rec]
    ax, v = t['axes']['x'], t['values']
    if x <= ax[0]:
        return v[0]
    if x >= ax[-1]:
        return v[-1]
    i = bisect.bisect_right(ax, x) - 1
    fr = (x - ax[i]) / (ax[i + 1] - ax[i])
    return v[i] + fr * (v[i + 1] - v[i])


def interp2(rec, y, x):
    """y feeds the +4 axis (fr4), x the +8 axis (fr5); values[x][y]."""
    t = TAB[rec]
    ya, xa, v = t['axes']['y'], t['axes']['x'], t['values']

    def pos(ax, q):
        if q <= ax[0]:
            return 0, 0.0
        if q >= ax[-1]:
            return len(ax) - 2, 1.0
        i = bisect.bisect_right(ax, q) - 1
        return i, (q - ax[i]) / (ax[i + 1] - ax[i])
    iy, fy = pos(ya, y)
    ix, fx = pos(xa, x)
    a = v[ix][iy] + fy * (v[ix][iy + 1] - v[ix][iy])
    b = v[ix + 1][iy] + fy * (v[ix + 1][iy + 1] - v[ix + 1][iy])
    return a + fx * (b - a)


def find_all(rom, val):
    pat, out = struct.pack('>I', val), []
    i = rom.find(pat)
    while i >= 0:
        out.append(i)
        i = rom.find(pat, i + 1)
    return out


def test_static():
    assert len(RECORDS) == 32
    # cell types from the raw typecode byte: 14 float32 and 14 uint8 one-dimensional, 4 uint16 two-dimensional
    kinds = [('2D' if DT.is_2d(ROM, r) else '1D', DT.typecode_byte(ROM, r)) for r in RECORDS]
    assert (kinds.count(('1D', 0x00)), kinds.count(('1D', 0x04)), kinds.count(('2D', 0x08))) == (14, 14, 4), kinds
    assert [r for r in RECORDS if not DT.is_2d(ROM, r) and DT.typecode_byte(ROM, r) == 0x00] == [
        0x0AB8BC, 0x0AB8C8, 0x0AB8D4, 0x0AB8E0, 0x0AB8EC, 0x0AB8F8, 0x0AB904, 0x0AB910, 0x0AB91C, 0x0AB928,
        0x0AB988, 0x0AB994, 0x0AB9AC, 0x0AB9C4]
    # every record address occurs exactly once in the image, as its pool word; every axis / data pointer
    # exactly once, inside its own record (byte search at every offset, not only aligned ones)
    for r in RECORDS:
        hits = find_all(ROM, r)
        assert len(hits) == 1 and 0x0781F0 <= hits[0] < 0x07827C, (hex(r), hits)
        two = DT.is_2d(ROM, r)
        for p in struct.unpack_from('>III' if two else '>II', ROM, r + 4):
            hp = find_all(ROM, p)
            assert len(hp) == 1 and r + 4 <= hp[0] < r + (16 if two else 12), (hex(r), hex(p), hp)
    # no PC-relative mov.l outside 0x077FA0..0x078141 loads one of the 32 record pool words (0x078142, which
    # shares the pool, loads only the two lookup addresses 0x0781F4 / 0x07824C from it)
    rec_words = {a for a in range(0x0781F0, 0x07827C, 4) if u32(ROM, a) in RECORDS}
    assert len(rec_words) == 32
    for pc in range(0, len(ROM) - 1, 2):
        w = struct.unpack_from('>H', ROM, pc)[0]
        if w >> 12 == 0xD and ((pc & ~3) + 4 + (w & 0xFF) * 4) in rec_words:
            assert 0x077FA0 <= pc < 0x078142, hex(pc)
    pool = [u32(ROM, a) for a in range(0x0781F0, 0x07827C, 4)]
    in_pool = [v for v in pool if v not in (0x000BE830, 0xFFFF9A88, 0x000BE8E4)]
    assert sorted(in_pool) == RECORDS and len(in_pool) == 32, 'pool 0x0781F0..0x078278 = the 32 records'
    d = defs.load()
    axis_named = {}
    for t in d.tables:
        for ax in t.axes:
            if getattr(ax, 'address', None) is not None:
                axis_named.setdefault(ax.address, []).append(t.name)
    n = 0
    for r in RECORDS:
        t = TAB[r]
        two = DT.is_2d(ROM, r)
        assert two == (r in TWO_D)
        assert DT.fixed_type(r) is None, 'no fixed-type wrapper reads these records'
        tc = DT.typecode_byte(ROM, r)
        if two:
            assert tc == 0x08 and (ROM[r + 1], ROM[r + 3]) == (7, 14)
            ya, xa, dp = struct.unpack_from('>III', ROM, r + 4)
            ptrs, size, axes = [ya, xa], 7 * 14 * 2, [(ya, 7), (xa, 14)]
            assert f32(ROM, r + 20) == 0.1220703125
            assert f32(ROM, r + 24) == (-4000.0 if r in (0x0ABDF0, 0x0ABE44) else 0.0)
        else:
            cnt = struct.unpack_from('>H', ROM, r)[0]
            ax, dp = struct.unpack_from('>II', ROM, r + 4)
            ptrs, size, axes = [ax], cnt * DT.TYPE_SIZES[tc], [(ax, cnt)]
            assert tc in (0x00, 0x04)
            if tc == 0x04:
                assert f32(ROM, r + 16) == 0.0
                assert f32(ROM, r + 12) == (f32(ROM, 0x0AB3B8 + 12) if r == 0x0AB3B8 else 0.0078125)
        for k in t['axes'].values():
            assert all(b > a for a, b in zip(k, k[1:])), 'axis strictly increasing'
        assert not d.at(dp), f'record {r:06X}: data pointer is not definition-named'
        assert not any(p in axis_named for p in ptrs), 'no axis shared with a named table'
        for other in (STOCK, R19E):
            n_rec = 28 if two else 20
            assert other[r:r + n_rec] == ROM[r:r + n_rec]
            assert other[dp:dp + size] == ROM[dp:dp + size]
            for p, c in axes:
                assert other[p:p + 4 * c] == ROM[p:p + 4 * c]
        n += 1
    # contents quoted in the trace
    flat = lambda r: [x for row in TAB[r]['values'] for x in row] if r in TWO_D else TAB[r]['values']   # noqa: E731
    for r in (0x0AB8BC, 0x0AB8D4):
        assert flat(r) == [0.0, 0.0]
    for r in (0x0AB2B0, 0x0AB2C4):
        assert flat(r) == [0.5, 0.5]
    for r in (0x0AB988, 0x0AB9AC):
        assert set(flat(r)) == {10.0}
    for r in (0x0AB994, 0x0AB9C4):
        assert [round(x, 4) for x in flat(r)] == [4.0] * 4 + [1.7] * 2 + [1.0] * 10
    assert set(round(x, 3) for x in flat(0x0AB928)) == {0.3}
    live = {0x0ABE0C: 8, 0x0ABDF0: 8, 0x0ABE60: 8, 0x0ABE44: 8}
    for r, k in live.items():
        v = flat(r)
        off = [x for x in v if abs(abs(x) - 3999.0234375) < 1e-6]
        assert len(v) == 98 and len(v) - len(off) == k, (hex(r), len(v) - len(off))
    assert sorted(set(round(x, 3) for x in flat(0x0ABE0C))) == [43.945, 46.021, 3999.023]
    assert sorted(set(round(x, 3) for x in flat(0x0ABDF0))) == [-3999.023, -34.546, -26.978]
    assert sorted(set(round(x, 3) for x in flat(0x0ABE60))) == [21.606, 22.949, 3999.023]
    assert sorted(set(round(x, 3) for x in flat(0x0ABE44))) == [-3999.023, -10.986, -8.789]
    # scalars quoted in the trace, three bins
    for rom in (ROM, STOCK, R19E):
        assert rom[0x0C303F] == 0x55                       # makes [65B1] = 1 (idle_speed_trace.txt)
        assert list(rom[0x0C4753:0x0C4757]) == [2, 2, 27, 27]
        assert struct.unpack_from('>H', rom, 0x0C3078)[0] == 3
        assert f32(rom, 0x0C4FA0) == 100.0 and f32(rom, 0x0C4FEC) == 2000.0 and f32(rom, 0x0C4FF0) == 800.0
        assert rom[0x0C4761] == 10 and rom[0x0C475E] == 2
    # code and data ranges the trace relies on: byte-identical in stock, 20.19c and 20.19e
    for lo, hi in ((0x074A00, 0x07C600), (0x04AED4, 0x04B0AC), (0x00BA84, 0x00BE54), (0x022CEA, 0x022D28),
                   (0x01DA98, 0x01DC14), (0x09ED90, 0x09EF88), (0x0A1CC0, 0x0A2530), (0x09A834, 0x09B770),
                   (0x0A58D6, 0x0A5AEC), (0x02B220, 0x02B2CC), (0x05DCEE, 0x05DCFA), (0x05DEA0, 0x05DEAC),
                   (0x064570, 0x0645A4),
                   (0x011BD4, 0x011C88), (0x0C4750, 0x0C4780), (0x0C4F50, 0x0C5040), (0x0C5820, 0x0C5D70),
                   (0x0C6AD0, 0x0C8500)):
        assert STOCK[lo:hi] == ROM[lo:hi] == R19E[lo:hi], hex(lo)
    # the four s8 getters of the per-index count bytes [9FD1..9FD4] are held in a pointer table
    assert [u32(ROM, a) for a in (0x064574, 0x064578, 0x06459C, 0x0645A0)] == [0x05DCEE, 0x05DCF4, 0x05DEA0, 0x05DEA6]
    for g, cell in ((0x05DCEE, 0x9FD1), (0x05DCF4, 0x9FD2), (0x05DEA0, 0x9FD3), (0x05DEA6, 0x9FD4)):
        assert find_all(ROM, g) == [{0x05DCEE: 0x064574, 0x05DCF4: 0x064578, 0x05DEA0: 0x06459C,
                                     0x05DEA6: 0x0645A0}[g]]
        w0 = struct.unpack_from('>H', ROM, g)[0]                       # mov.l @(disp,pc),r2 / rts / mov.b @r2,r0
        assert w0 >> 8 == 0xD2 and ROM[g + 2:g + 6] == bytes.fromhex('000B6020')
        assert u32(ROM, (g & ~3) + 4 + (w0 & 0xFF) * 4) == A(cell)
    # DTC enable bytes 0x09A770 + k: 34 differ from stock in 20.19c (all 1 -> 0), none of them 33..36, 39, 40, 188
    off = [k for k in range(0x09A834 - 0x09A770) if STOCK[0x09A770 + k] != ROM[0x09A770 + k]]
    assert len(off) == 34 and all(STOCK[0x09A770 + k] == 1 and ROM[0x09A770 + k] == 0 for k in off)
    assert not set(off) & {33, 34, 35, 36, 39, 40, 188}
    for rom in (ROM, STOCK, R19E):
        assert all(rom[0x09A770 + k] == 1 for k in (33, 34, 35, 36, 39, 40, 188))
    assert ROM[0x09A770:0x09A834] == R19E[0x09A770:0x09A834]
    NCASES['A static: records x bins'] = n * 3


# --------------------------------------------------------------------------------------------------
# B  0x077FA0
# --------------------------------------------------------------------------------------------------
def model_fa0(a174, b65b1, b6254, N, L, T, M):
    """Returns (call sequence [(target, record, fr4, fr5)], {cell: value})."""
    seq, out = [], {}
    bit0 = a174 & 1
    p = 1 if b65b1 == 1 else 0
    s = 1 if b6254 == 1 else 0

    def l1(rec, x):
        seq.append((0x0BE830, rec, x, None))
        return interp1(rec, x)

    def l2(rec, y, x):
        seq.append((0x0BE8E4, rec, y, x))
        return interp2(rec, y, x)
    r = SEL[(bit0, p)]
    out[0x9A5C] = l1(r[0], N)
    out[0x9A60] = l1(r[1], N)
    out[0x9A64] = l1(r[2], N)
    r = SEL2[bit0]
    out[0x9A68] = l1(r[0], N)
    out[0x9A6C] = l1(r[1], N)
    r = SEL3[s]
    out[0x9A70] = l1(r[0], N)
    out[0x9A74] = l1(r[1], N)
    out[0x9A78] = l1(r[2], N)
    out[0x9A7C] = l1(r[3], N)
    pos = l2(r[4], L, N)
    pos = pos * l1(r[5], T)
    neg = l2(r[6], L, N)
    fac = l1(r[7], T)
    out[0x9A88] = pos * M
    out[0x9A80] = neg * fac * M
    return seq, out


def run_fa0(a174, b65b1, b6254, N, L, T, M):
    e = new_emu()
    e.ram_u8(A(0xA174), a174)
    e.ram_u8(A(0x65B1), b65b1)
    e.ram_u8(A(0x6254), b6254)
    e.ram_f32(A(0xA198), N)
    e.ram_f32(A(0x63F8), L)
    e.ram_f32(A(0x6350), T)
    e.ram_f32(A(0x9A48), M)
    e.ram_f32(A(0x9A84), 123.5)                  # not an output of this function: must survive
    saved = {12: 0x12121212, 13: 0x13131313, 14: 0x14141414}
    fsaved = {12: 12.5, 13: 13.5, 14: 14.5, 15: 15.5}
    seq = []
    hooks = {
        0x0BE830: lambda em: seq.append((0x0BE830, em.R[4], em.fr(4), None)),
        0x0BE8E4: lambda em: seq.append((0x0BE8E4, em.R[4], em.fr(4), em.fr(5))),
    }
    e.writes.clear()
    assert run(e, 0x077FA0, hooks=hooks, regs=saved, fregs=fsaved) == 'return'
    for k, v in saved.items():
        assert e.R[k] == v, 'r12-r14 restored'
    for k, v in fsaved.items():
        assert e.fr(k) == v, 'fr12-fr15 restored'
    assert e.R[15] == E.STACK_TOP
    written = set(e.writes)
    want = set()
    for c in OUT:
        want |= {A(c) + i for i in range(4)}
    assert written == want, [hex(x) for x in sorted(written ^ want)]
    assert e.read_f32(A(0x9A84)) == 123.5
    return seq, {c: e.read_f32(A(c)) for c in OUT}


def check_fa0(a174, b65b1, b6254, N, L, T, M):
    seq, out = run_fa0(a174, b65b1, b6254, N, L, T, M)
    mseq, mout = model_fa0(a174, b65b1, b6254, N, L, T, M)
    assert len(seq) == len(mseq) == 13
    for (t1, r1, a1, b1), (t2, r2, a2, b2) in zip(seq, mseq):
        assert t1 == t2 and r1 == r2, (hex(t1), hex(r1), hex(t2), hex(r2))
        assert f2b(a1) == f2b(a2), 'fr4 of the lookup'
        if b2 is not None:
            assert f2b(b1) == f2b(b2), 'fr5 of the 2-D lookup'
    for c in OUT:
        assert close(out[c], mout[c]), (hex(c), out[c], mout[c], a174, b65b1, b6254, N, L, T, M)
    return seq, out


def test_fa0():
    n_ax = sorted({x for r in RECORDS if r not in TWO_D and TAB[r]['axes']['x'][0] >= 700 for x in TAB[r]['axes']['x']}
                  | {x for r in TWO_D for x in TAB[r]['axes']['x']})
    n_list = sorted(set(n_ax) | {(a + b) / 2 for a, b in zip(n_ax, n_ax[1:])} | {-100.0, 0.0, 699.0, 6701.0, 9000.0})
    l_ax = TAB[0x0ABE0C]['axes']['y']
    l_list = sorted(set(l_ax) | {(a + b) / 2 for a, b in zip(l_ax, l_ax[1:])} | {0.0, 0.1, 3.0})
    t_ax = TAB[0x0AB994]['axes']['x']
    t_list = sorted(set(t_ax) | {-55.0, -5.0, 5.0, 15.0, 85.5, 130.0})
    n = 0
    shown = 0
    # 1. selector truth table x sampled floats
    for a174 in (0x00, 0x01, 0xFE, 0xFF):
        for b65 in (0, 1, 2, 0xFF):
            for b62 in (0, 1, 2, 0x81):
                for _ in range(12):
                    N, L, T = RNG.choice(n_list), RNG.choice(l_list), RNG.choice(t_list)
                    M = RNG.choice((1.0, 1.0, 0.5, 2.0))
                    seq, out = check_fa0(a174, b65, b62, N, L, T, M)
                    n += 1
                    if shown < 6 and _ == 0 and b65 in (0, 1) and b62 in (0, 1) and a174 in (0, 1):
                        shown += 1
                        print(f'  B  [A174]={a174:02X} [65B1]={b65} [6254]={b62} N={N} L={L:.4f} T={T} M={M} -> '
                              + ' '.join(f'{out[c]:.5g}' for c in OUT))
                        print('       records: ' + ' '.join(f'{r:06X}' for _t, r, _a, _b in seq))
    # 2. N sweep, every breakpoint and midpoint, the four shipped selector states ([65B1] = 1)
    for a174 in (0, 1):
        for b62 in (0, 1):
            for N in n_list:
                check_fa0(a174, 1, b62, N, 0.3, 90.0, 1.0)
                n += 1
    # 3. the 2-D surfaces: L x N, both branches; and the T factor
    for b62 in (0, 1):
        for L in l_list:
            for N in n_list[::2]:
                check_fa0(1, 1, b62, N, L, 90.0, 1.0)
                n += 1
        for T in t_list:
            check_fa0(0, 1, b62, 1000.0 if b62 else 2000.0, 0.25, T, 1.0)
            n += 1
    # 4. exact statements quoted in the trace (shipped state [65B1] = 1, M = 1.0)
    _, o = run_fa0(1, 1, 1, 850.0, 0.25, 90.0, 1.0)          # in the live window of the [6254] == 1 pair
    assert close(o[0x9A88], 43.9453125) and close(o[0x9A80], -26.9775390625)
    _, o = run_fa0(1, 1, 1, 850.0, 0.25, -20.0, 1.0)         # x 4 below -10
    assert close(o[0x9A88], 4 * 43.9453125) and close(o[0x9A80], 4 * -26.9775390625)
    _, o = run_fa0(1, 1, 1, 3000.0, 0.25, 90.0, 1.0)         # outside the window: 3999.02
    assert close(o[0x9A88], 3999.0234375) and close(o[0x9A80], -3999.0234375)
    _, o = run_fa0(0, 1, 0, 2000.0, 0.25, 90.0, 1.0)         # the other pair: x 10 at every T
    assert close(o[0x9A88], 216.064453125) and close(o[0x9A80], -87.890625)
    _, o = run_fa0(0, 1, 0, 5000.0, 1.0, 90.0, 1.0)
    assert close(o[0x9A88], 39990.234375) and close(o[0x9A80], -39990.234375)
    _, o = run_fa0(1, 1, 1, 4500.0, 0.25, 90.0, 1.0)         # set A ratios are 0 from 4500 up
    assert o[0x9A5C] == 0.0 and o[0x9A60] == 0.0 and o[0x9A64] == 0.0 and o[0x9A68] == 0.0 and o[0x9A6C] == 0.0
    _, o = run_fa0(0, 1, 1, 4500.0, 0.25, 90.0, 1.0)         # set B: [9A5C] 0 from 4000, the others not
    assert o[0x9A5C] == 0.0 and close(o[0x9A60], 0.45) and close(o[0x9A64], 0.3) and close(o[0x9A68], 0.5)
    NCASES['B 0x077FA0'] = n + 7


# --------------------------------------------------------------------------------------------------
# C / C2 / D  callers and task bodies
# --------------------------------------------------------------------------------------------------
CENSUS = {}
for _l in open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')):
    if _l.startswith('{"entry"'):
        _r = json.loads(_l.rstrip(',\n'))
        CENSUS[int(_r['entry'], 16)] = _r

CHAIN_A = None


def caller_model(which, st):
    """st: dict of byte cells.  Returns (run, final cells)."""
    st = dict(st)
    if which == 'A':
        st['A204'] = st['436C']
        home, flag, mine, other = 0, 'A226', 'A204', 'A205'
        st['A206'] = 0 if st['43B1'] == 1 else st['436D']
        if st['43B1'] == 1:
            st['43B0'] = st['43B1'] = 0            # 0x00BAC0
    else:
        st['A205'] = st['43AC']
        home, flag, mine, other = 2, 'A227', 'A205', 'A204'
        st['A206'] = 2 if st['43B0'] == 1 else st['43AD']
        if st['43B0'] == 1:
            st['43B0'] = st['43B1'] = 0
    if st[flag] & 1:
        st['A21D'] |= 1
        st[other] = st[mine]
        st[flag] &= 0xFE
    if st['A206'] == 1 and st['A207'] == home:
        st['A21D'] |= 1
        st[other] = st[mine]
        st[flag] |= 1
    if st['A206'] == 1 and not st['A21D'] & 1:
        st['A21D'] |= 1
        go = False
    elif st['A206'] == home:
        go = True
    elif not st['A21D'] & 1:
        go = False
    else:
        go = st['A204'] == st['A205']
    if go:
        st['A21D'] &= 0xFE
    st['A207'] = st['A206']
    st['98F6'] = 1 if go else 0
    return go, st


CELLS = {'436C': 0x436C, '436D': 0x436D, '43AC': 0x43AC, '43AD': 0x43AD, '43B0': 0x43B0, '43B1': 0x43B1,
         'A204': 0xA204, 'A205': 0xA205, 'A206': 0xA206, 'A207': 0xA207, 'A21D': 0xA21D, 'A226': 0xA226,
         'A227': 0xA227, '98F6': 0x98F6}


def run_caller(which, st):
    entry = 0x0758DE if which == 'A' else 0x075C4A
    e = new_emu()
    for k, v in st.items():
        e.ram_u8(A(CELLS[k]), v)
    e.ram_f32(A(0x6624), 2345.5)
    for i in range(12):
        e.ram_f32(A(0x4330) + 4 * i if i < 6 else A(0x4370) + 4 * (i - 6), 100.0 + i)
    calls = []
    snap = {}

    def mk(ci):
        def fn(em):
            calls.append((ci, em.R[4], em.R[5], em.R[6]))
            if ci == 0x077FA0:
                snap['A198'] = em.read_f32(A(0xA198))
            if ci == 0x00BAC0:
                em.ram_u8(A(0x43B0), 0)
                em.ram_u8(A(0x43B1), 0)
        return fn
    for c in CENSUS[entry]['callees']:
        ci = int(c, 16)
        e.stub(ci, r0=0, fn=mk(ci))
    assert e.call(entry) == 'return'
    return e, calls, snap


def test_callers():
    n = 0
    chains = {}
    ordinals, chain_len = {}, {}
    for which in ('A', 'B'):
        for t in (0, 1, 2, 3):
            for sw in (0, 1, 2):
                for fl in (0, 1):
                    for prev in (0, 1, 2):
                        for b in (0, 1):
                            for same in (0, 1):
                                st = {k: 0 for k in CELLS}
                                st['436C'], st['43AC'] = 2, 3
                                if which == 'A':
                                    st['436D'], st['43B1'], st['A226'] = t, sw, fl | 0x40
                                    st['A205'] = 2 if same else 1
                                    st['A204'] = 9
                                else:
                                    st['43AD'], st['43B0'], st['A227'] = t, sw, fl | 0x40
                                    st['A204'] = 3 if same else 1
                                    st['A205'] = 9
                                st['A207'], st['A21D'] = prev, b | 0x80
                                go, want = caller_model(which, st)
                                e, calls, snap = run_caller(which, st)
                                got = {k: e.read_u8(A(a)) for k, a in CELLS.items()}
                                for k in CELLS:
                                    assert got[k] == want[k], (which, k, st, got[k], want[k])
                                tg = [c[0] for c in calls]
                                assert (0x077FA0 in tg) == go
                                if go:
                                    i = tg.index(0x077FA0)
                                    assert tg.count(0x077FA0) == 1 and tg[i + 1] == 0x078142
                                    assert 0x077BBA in tg[:i] and 0x077336 in tg[:i] and 0x0763A4 in tg[:i]
                                    assert tg[i - 1] == 0x077A54
                                    # ordinals in the chain (after the bracket pair and 0x00BA84, and
                                    # 0x00BAC0 when the switch byte was 1): 64 calls when the mode byte is
                                    # not 1; 66 when it is 1 -- 0x0764EE and 0x077BC4 are then called twice,
                                    # so ordinals 8..13 move up by 1 and ordinals 14..64 by 2
                                    ch = tg[tg.index(0x076374):]
                                    m1 = want['A206'] == 1
                                    assert len(ch) == (66 if m1 else 64), len(ch)
                                    assert ch.count(0x0764EE) == ch.count(0x077BC4) == (2 if m1 else 1)
                                    if m1:
                                        assert ch[6] == ch[7] == 0x0764EE and ch[13] == ch[14] == 0x077BC4
                                    for tgt, k in ((0x076374, 1), (0x0763A4, 2), (0x077336, 6), (0x0772DE, 9),
                                                   (0x077BBA, 12), (0x07760E, 16), (0x077A24, 20), (0x077A54, 21),
                                                   (0x077FA0, 22), (0x078142, 23), (0x0789C0, 33), (0x078AC2, 34),
                                                   (0x078DEC, 35), (0x079108, 36), (0x0792A2, 37), (0x079F8E, 42),
                                                   (0x079A30, 43), (0x079AFA, 44), (0x079D00, 45), (0x079E8A, 46),
                                                   (0x078800, 63), (0x07879C, 64)):
                                        k1 = k if not m1 or k <= 7 else k + 1 if k <= 13 else k + 2
                                        assert ch.index(tgt) + 1 == k1, (hex(tgt), ch.index(tgt) + 1, k1)
                                    ordinals.setdefault(m1, set()).add(
                                        tuple(ch.index(t) + 1 for t in (0x077BBA, 0x077FA0, 0x0789C0, 0x078AC2,
                                                                        0x078DEC, 0x0792A2, 0x079D00, 0x079E8A,
                                                                        0x078800)))
                                    chain_len.setdefault((which, want['A206']), set()).add(len(ch))
                                    for k in (0x0789C0, 0x078AC2, 0x078DEC, 0x0792A2, 0x079D00, 0x078800):
                                        assert k in tg[i:], 'the readers run later in the same pass'
                                    assert tg.index(0x0789C0) < tg.index(0x078AC2) < tg.index(0x078DEC) \
                                        < tg.index(0x0792A2) < tg.index(0x079D00) < tg.index(0x078800)
                                    assert snap['A198'] == 2345.5, '[A198] = [6624] before the chain'
                                    key = (which, want['A206'])
                                    sig = tuple((c[0], c[1], c[2]) for c in calls if c[0] in (0x0764EE, 0x077BC4))
                                    chains.setdefault(key, set()).add(sig)
                                    chains.setdefault(('len', which, want['A206']), set()).add(len(tg))
                                n += 1
    a0 = ((0x0764EE, 0x097D84, 1), (0x077BC4, 0x097DFC, 1))
    b2 = ((0x0764EE, 0x097DC0, 2), (0x077BC4, 0x097E74, 2))
    both = (a0[0], b2[0], a0[1], b2[1])
    for key, v in chains.items():
        if key[0] == 'len':
            continue
        k0, k1 = key
        # caller A always passes argument set 1, caller B set 2; in mode 1 both callers pass both sets
        assert v == {both if k1 == 1 else a0 if k0 == 'A' else b2}, (k0, k1, v)
    assert {k for k in chains if k[0] != 'len'} >= {('A', 0), ('A', 1), ('B', 1), ('B', 2)}
    # 0x077BBA, 0x077FA0, the three readers, 0x0792A2, 0x079D00, 0x079E8A, 0x078800
    assert ordinals == {False: {(12, 22, 33, 34, 35, 37, 45, 46, 63)}, True: {(13, 24, 35, 36, 37, 39, 47, 48, 65)}}
    assert all(v == ({66} if k[1] == 1 else {64}) for k, v in chain_len.items()), chain_len
    assert {k for k in chain_len} >= {('A', 0), ('A', 1), ('A', 2), ('A', 3), ('B', 0), ('B', 1), ('B', 2), ('B', 3)}
    print('  C  chain length by (caller, mode byte): '
          + ', '.join(f'{k[0]} mode {k[1]}: {sorted(v)[0]}' for k, v in sorted(chain_len.items())))
    NCASES['C callers gate'] = n


def test_chain_prefix():
    """Callers with every chain callee REAL (only the SR brackets and the two 0x00BAxx helpers stubbed),
    stopped at the entry of 0x077FA0.  RAM is random: floats, or words of small bytes (index bytes that are
    out of range make some callee read unmapped memory; such states are counted and skipped)."""
    n = n_m1 = skipped = 0
    for which, entry, mode1 in (('A', 0x0758DE, False), ('B', 0x075C4A, False),
                                ('A', 0x0758DE, True), ('B', 0x075C4A, True)):
        ok = 0
        for case in range(60 if not mode1 else 30):
            def fill():
                if RNG.random() < 0.5:
                    return f2b(RNG.uniform(-100.0, 7000.0))
                return int.from_bytes(bytes(RNG.choice((0, 0, 1, 2, 3, 0xFF)) for _ in range(4)), 'big')
            e = new_emu(fill)
            for s in (0x0BE81C, 0x0BE82C, 0x00317C, 0x003190, 0x00BA84, 0x00BAC0):
                e.stub(s, r0=0)
            # force the home mode so the chain runs -- or mode 1 with the hand-over bit set and equal index
            # bytes, the state in which 0x0764EE and 0x077BC4 are both called twice before 0x077FA0
            if which == 'A':
                e.ram_u8(A(0x436D), 1 if mode1 else 0)
                e.ram_u8(A(0x43B1), 0)
                e.ram_u8(A(0xA226), 0)
            else:
                e.ram_u8(A(0x43AD), 1 if mode1 else 2)
                e.ram_u8(A(0x43B0), 0)
                e.ram_u8(A(0xA227), 0)
            if mode1:
                ix = RNG.choice((0, 1, 2, 3))
                for a in (0x436C, 0x43AC, 0xA204, 0xA205):
                    e.ram_u8(A(a), ix)
                e.ram_u8(A(0xA21D), 1)
                e.ram_u8(A(0xA207), 1)             # previous mode 1: no hand-over this call
            e.ram_f32(A(0x9A48), RNG.choice((0.0, 0.25, 3.0, -7.5)))
            rpm_bits = e.read_u32(A(0x6624))
            entered = {0x0764EE: 0, 0x077BC4: 0, 0x077BBA: 0}
            hooks = {pc: (lambda em, pc=pc: entered.__setitem__(pc, entered[pc] + 1)) for pc in entered}
            try:
                r = run(e, entry, hooks=hooks, stop_at=(0x077FA0,), max_steps=3_000_000)
            except E.EmuError as ex:
                assert 'unmapped' in str(ex), ex
                skipped += 1
                continue
            assert r == 0x077FA0
            assert entered == {0x0764EE: 2 if mode1 else 1, 0x077BC4: 2 if mode1 else 1, 0x077BBA: 1}, entered
            assert e.read_u8(A(0xA206)) == (1 if mode1 else 0 if which == 'A' else 2)
            assert e.read_u32(A(0x9A48)) == 0x3F800000, 'float [9A48] is 1.0 at the entry of 0x077FA0'
            assert e.read_u32(A(0xA198)) == rpm_bits and e.read_u32(A(0x6624)) == rpm_bits
            ok += 1
            n += 1
            n_m1 += mode1
        assert ok >= (15 if mode1 else 30), (which, mode1, ok)
    print(f'  C2 reached 0x077FA0 with [9A48] == 1.0 in {n} random states, {n_m1} of them in mode 1 '
          f'({skipped} skipped: out-of-range index)')
    NCASES['C2 chain prefix, real callees'] = n


def test_tasks():
    n = 0
    for entry, target in ((0x04AED4, 0x0758DE), (0x04AF12, 0x075C4A)):
        for gate in (0, 1, 0x80, 0xFF):
            for ran in (0, 1):
                e = new_emu()
                e.ram_u8(A(0x8EDC), gate)
                calls = []

                def mk(ci):
                    def fn(em):
                        calls.append(ci)
                        if ci == target:
                            em.ram_u8(A(0x98F6), ran)
                    return fn
                for ci in (0x0758DE, 0x075C4A, 0x07D526, 0x0232A2, 0x03757A, 0x03A226):
                    e.stub(ci, r0=0, fn=mk(ci))
                assert e.call(entry) == 'return'
                if gate:
                    assert calls == []
                elif ran:
                    assert calls == [target, 0x07D526, 0x0232A2, 0x03757A, 0x03A226]
                else:
                    assert calls == [target]
                n += 1
    NCASES['D task bodies'] = n


# --------------------------------------------------------------------------------------------------
# E  the readers of the output cells
# --------------------------------------------------------------------------------------------------
def rnd_ratio():
    return RNG.choice((0.0, 0.25, 0.3, 0.5, 0.6, 0.75, 1.0))


def rnd_sig():
    return RNG.choice((-200.0, -50.0, -10.0, -1.0, 0.0, 1.0, 8.0, 10.0, 12.5, 40.0, 100.0, 300.0))


def diff_writes(e, want, tag, ctx):
    got = dict(e.writes)
    for a, v in want.items():
        assert got.get(a, None) == v or (a not in got and e.read_u8(a) == v), \
            (tag, hex(a), got.get(a), v, ctx)
    for a in got:
        assert a in want, (tag, 'unexpected write', hex(a), ctx)


def test_9c0():
    n = 0
    for _ in range(600):
        idx = RNG.choice((0, 1, 2, 3, 3, 2, 1, 0, 4, 0xFF))
        a163, a16f, a173, cnt = RNG.getrandbits(8), RNG.getrandbits(8), RNG.getrandbits(8), RNG.choice((0, 7, 254, 255))
        v = {0x98F8: rnd_sig(), 0x98FC: rnd_sig(), 0x9900: rnd_sig(), 0x9904: rnd_sig(), 0x9A5C: rnd_ratio()}
        e = new_emu()
        e.ram_u8(A(0x9FC6), idx)
        e.ram_u8(A(0xA163), a163)
        e.ram_u8(A(0xA16F), a16f)
        e.ram_u8(A(0xA173), a173)
        e.ram_u8(A(0x9FDE), cnt)
        for c, x in v.items():
            e.ram_f32(A(c), x)
        e.writes.clear()
        assert e.call(0x0789C0) == 'return'
        want = {}
        if a163 & 1:
            ref, thr = v[0x9904], v[0x98FC]
        else:
            ref, thr = v[0x9900], v[0x98F8]
        prod = fmul(ref, v[0x9A5C])
        bit = {0: 0x04, 1: 0x08, 2: 0x01, 3: 0x02}.get(idx)
        if bit and a16f & bit:
            if thr > prod:
                want[A(0xA16F)] = a16f & ~bit & 0xFF
            else:
                want[A(0x9FDE)] = sat8(cnt)
                want[A(0xA173)] = a173 | bit
        diff_writes(e, want, '0789C0', (idx, a163, a16f, v))
        n += 1
    NCASES['E 0x0789C0'] = n


AC2_MAP = {0: (0x08, 0x80), 1: (0x01, 0x10), 2: (0x02, 0x20), 3: (0x04, 0x40)}


def test_ac2():
    n = 0
    outcomes = set()
    for _ in range(1500):
        idx = RNG.choice((0, 1, 2, 3, 0, 1, 2, 3, 5))
        a163, a173, a186, a174 = (RNG.getrandbits(8) for _ in range(4))
        if RNG.random() < 0.7:
            a186 |= 0x0F
        p65 = RNG.choice((1, 1, 1, 0, 2))
        cyc = RNG.choice((0, 3, 9, 10, 11, 0x80))
        b5e = RNG.choice((0, 2, 3, 200))
        cnt = RNG.choice((0, 9, 255))
        V = RNG.choice((0.0, 0.0, 5.0, -1.0, 60.0))
        W = RNG.choice((500.0, 799.0, 800.0, 801.0, 1999.0, 2000.0, 2500.0))
        v = {c: rnd_sig() for c in (0x9954, 0x9958, 0x995C, 0x9960, 0x9964, 0x9968)}
        v[0x9A60], v[0x9A64] = rnd_ratio(), rnd_ratio()
        e = new_emu()
        for a, x in ((0x9FC6, idx), (0xA163, a163), (0xA173, a173), (0xA186, a186), (0xA174, a174),
                     (0x65B1, p65), (0x9FCC, cyc), (0x5E94, b5e), (0x9FDF, cnt)):
            e.ram_u8(A(a), x)
        e.ram_f32(A(0x65FC), V)
        e.ram_f32(A(0xA198), W)
        for c, x in v.items():
            e.ram_f32(A(c), x)
        e.writes.clear()
        assert e.call(0x078AC2) == 'return'
        P = 1 if p65 == 1 else 0
        lim = f32(ROM, 0x0C4FF0) if P == 1 else f32(ROM, 0x0C4FEC)
        want = {A(0xA1B0) + i: b for i, b in enumerate(struct.pack('>f', lim))}
        if a163 & 1:
            R, f14, f8 = v[0x9960], v[0x9968], v[0x9958]
        else:
            R, f14, f8 = v[0x995C], v[0x9964], v[0x9954]
        f15, f13 = fmul(R, v[0x9A60]), fmul(R, v[0x9A64])
        if idx in AC2_MAP:
            bit, hbit = AC2_MAP[idx]
            s = (a173 | hbit) if a173 & bit else (a173 & ~hbit & 0xFF)
            q = a186
            if not a186 & bit:
                s &= ~bit & 0xFF
                oc = 'idle'
            else:
                if cyc >= ROM[0x0C4761]:
                    oc = 'count'
                elif f14 > f15:
                    oc = 'clear'
                elif f8 > f13:
                    oc = 'clear'
                elif not lim > W:
                    oc = 'count'
                elif P == 1 and V > 0.0 and not a174 & 1:
                    oc = 'clear'
                elif P != 0:
                    oc = 'count'
                elif b5e > ROM[0x0C475E]:
                    oc = 'clear'
                else:
                    oc = 'count'
                if oc == 'clear':
                    q = a186 & ~bit & 0xFF
                    s &= ~bit & 0xFF
                    want[A(0xA186)] = q
                else:
                    s |= bit
                    want[A(0x9FDF)] = sat8(cnt)
            want[A(0xA173)] = s
            outcomes.add(oc)
        diff_writes(e, want, '078AC2', (idx, a163, a173, a186, a174, p65, cyc, b5e, V, W, v))
        n += 1
    assert outcomes == {'idle', 'count', 'clear'}
    NCASES['E 0x078AC2'] = n


DEC_MAP = {0: (0x08, 0x80, 0x99A4), 1: (0x01, 0x10, 0x9998), 2: (0x02, 0x20, 0x99A0), 3: (0x04, 0x40, 0x999C)}


def test_dec():
    n = 0
    seen = set()
    for _ in range(2500):
        idx = RNG.choice((0, 1, 2, 3, 0, 1, 2, 3, 6))
        a163, a170, a171, a172 = (RNG.getrandbits(8) for _ in range(4))
        a18a = RNG.choice((1, 1, 0, 2))
        cnt = RNG.choice((0, 3, 254, 255))
        cells = (0x9974, 0x9978, 0x997C, 0x9980, 0x9984, 0x9988, 0x998C, 0x9990, 0x9994, 0x9998, 0x999C, 0x99A0, 0x99A4)
        v = {c: rnd_sig() for c in cells}
        for c in (0x9A68, 0x9A6C, 0x9A70, 0x9A74, 0x9A78, 0x9A7C):
            v[c] = rnd_ratio()
        v[0x9A88] = RNG.choice((-5.0, 0.0, 20.0, 45.0, 3999.0))
        v[0x9A84] = 777.0
        e = new_emu()
        for a, x in ((0x9FC6, idx), (0xA163, a163), (0xA170, a170), (0xA171, a171), (0xA172, a172),
                     (0xA18A, a18a), (0x9FE0, cnt)):
            e.ram_u8(A(a), x)
        for c, x in v.items():
            e.ram_f32(A(c), x)
        e.writes.clear()
        assert e.call(0x078DEC) == 'return'
        if a163 & 1:
            f9, f7, f6 = v[0x9988], v[0x9980], v[0x9978]
        else:
            f9, f7, f6 = v[0x9984], v[0x997C], v[0x9974]
        r5 = 0 if (f9 > fmul(f7, v[0x9A68]) or f6 > fmul(f7, v[0x9A6C])) else 1
        r4 = 0 if (f9 > fmul(f7, v[0x9A78]) or f6 > fmul(f7, v[0x9A7C])) else 1
        r14 = 1 if (a18a == 1 and v[0x9994] > fmul(v[0x9990], v[0x9A70])
                    and v[0x998C] > fmul(v[0x9990], v[0x9A74])) else 0
        want = {}
        if idx in DEC_MAP:
            bit, hbit, slot = DEC_MAP[idx]
            g170, g171, c = a170, a171, cnt
            slotv = v[slot]
            if a170 & bit and r5 == 1:
                c = sat8(c)
                g170 |= bit
                g171 &= ~bit & 0xFF
                seen.add('ratio-count')
            else:
                g170 &= ~bit & 0xFF
                if a172 & bit and r4 == 1:
                    g171 |= bit
                    slotv = f7
                    want.update({A(slot) + i: b for i, b in enumerate(struct.pack('>f', f7))})
                    seen.add('arm')
                else:
                    g171 &= ~bit & 0xFF
            dq = Fraction(slotv) - Fraction(v[0x9990])
            dv = 0.0 if dq == 0 else b2f(E.rz_bits(dq))
            want.update({A(0x9A84) + i: b for i, b in enumerate(struct.pack('>f', dv))})
            if g171 & hbit and r14 == 1 and dv > v[0x9A88]:
                c = sat8(c)
                g170 |= bit
                seen.add('delta-count')
            want[A(0xA170)] = g170
            want[A(0xA171)] = g171
            if c != cnt or (a170 & bit and r5 == 1) or (g171 & hbit and r14 == 1 and dv > v[0x9A88]):
                want[A(0x9FE0)] = c
        diff_writes(e, want, '078DEC', (idx, a163, a170, a171, a172, a18a, v))
        n += 1
    assert seen == {'ratio-count', 'arm', 'delta-count'}, seen
    NCASES['E 0x078DEC'] = n


def test_800():
    n = 0
    for _ in range(1500):
        idx = RNG.choice((0, 1, 2, 3, 0, 1, 2, 3, 4, 0x80))
        a160, a170, a171, a172, a176, a221 = (RNG.getrandbits(8) for _ in range(6))
        a189, a18a = RNG.choice((1, 1, 0, 2)), RNG.choice((1, 1, 0, 2))
        v = {c: rnd_sig() for c in (0x9974, 0x9978, 0x998C, 0x9A1C, 0x9A20, 0x9A28)}
        v[0x9A80] = RNG.choice((-3999.0, -40.0, -9.0, 0.0, 5.0))
        e = new_emu()
        for a, x in ((0x9FC6, idx), (0xA160, a160), (0xA170, a170), (0xA171, a171), (0xA172, a172),
                     (0xA176, a176), (0xA221, a221), (0xA189, a189), (0xA18A, a18a)):
            e.ram_u8(A(a), x)
        for c, x in v.items():
            e.ram_f32(A(c), x)
        e.writes.clear()
        assert e.call(0x078800) == 'return'
        r13 = 1 if idx in (0, 1, 2, 3) and a171 & (1 << idx) else 0
        if a160 & 1:
            f0, f8 = v[0x9978], v[0x9A20]
        else:
            f0, f8 = v[0x9974], v[0x9A1C]
        g221 = a221
        if a176 & 1:
            g221 = (a221 | 1) if (a189 == 1 and f0 > f8) else (a221 & 0xFE)
            if a18a == 1:
                r1 = 1 if f0 > v[0x9A28] else 0
                r13 = 1 if (v[0x9A80] > v[0x998C] and r13 == 1) else 0
            else:
                r1, r13 = 0, 0
        else:
            g221 &= 0xFE
            r1, r13 = 0, 0
        want = {A(0xA221): g221}
        if idx in (0, 1, 2, 3):
            b = 1 << idx
            want[A(0xA170)] = (a170 | b) if g221 & 1 else (a170 & ~b & 0xFF)
            want[A(0xA172)] = (a172 | b) if r1 else (a172 & ~b & 0xFF)
            want[A(0xA171)] = (a171 | (b << 4)) if r13 else (a171 & ~(b << 4) & 0xFF)
        diff_writes(e, want, '078800', (idx, a160, a170, a171, a172, a176, a221, a189, a18a, v))
        n += 1
    NCASES['E 0x078800'] = n


# --------------------------------------------------------------------------------------------------
# F  writers of the selector inputs
# --------------------------------------------------------------------------------------------------
def test_writers():
    n = 0
    # 0x077336: bit 0 of [A174]
    for _ in range(600):
        c65, a174 = RNG.choice((1, 1, 1, 0, 2, 0xFF)), RNG.getrandbits(8)
        V = RNG.choice((0.0, 0.0, 0.5, 1.0, -1.0, 1.001, -1.5, 30.0))
        X = RNG.choice((0.0, 650.0, 849.0, 850.0, 851.0, 2000.0))
        Y = RNG.choice((600.0, 750.0, 750.0, 1900.0))
        e = new_emu()
        e.ram_u8(A(0x65C0), c65)
        e.ram_u8(A(0xA174), a174)
        e.ram_f32(A(0x65FC), V)
        e.ram_f32(A(0x61FC), X)
        e.ram_f32(A(0x9A54), Y)
        e.writes.clear()
        assert e.call(0x077336) == 'return'
        inside = not (V < -1.0 or V > 1.0)
        on = c65 == 1 and inside and fadd(Y, f32(ROM, 0x0C4FA0)) > X
        want = (a174 | 1) if on else (a174 & 0xFE)
        assert e.read_u8(A(0xA174)) == want and set(e.writes) == {A(0xA174)}
        n += 1
    # 0x077BBA: [9A48] = 1.0
    e = new_emu()
    e.ram_f32(A(0x9A48), 7.0)
    e.writes.clear()
    assert e.call(0x077BBA) == 'return' and e.read_u32(A(0x9A48)) == 0x3F800000
    assert set(e.writes) == {A(0x9A48) + i for i in range(4)}
    n += 1
    # 0x022CEA: r0 = (byte [65B1] == 1)
    for b in range(256):
        e = new_emu()
        e.ram_u8(A(0x65B1), b)
        e.writes.clear()
        assert e.call(0x022CEA) == 'return' and e.R[0] == (1 if b == 1 else 0) and not e.writes
        n += 1
    # 0x076374 then 0x0763A4: [A160] bit 0 from the mode byte [A206]; [9FC6] = [A205] if that bit else [A204]
    for a160 in (0x00, 0x01, 0xFE, 0xFF):
        for a163 in (0x00, 0x01, 0xFE):
            for mode in (0, 1, 2, 3):
                e = new_emu()
                e.ram_u8(A(0xA160), a160)
                e.ram_u8(A(0xA163), a163)
                e.ram_u8(A(0xA206), mode)
                e.ram_u8(A(0xA204), 0x11)
                e.ram_u8(A(0xA205), 0x22)
                e.ram_u8(A(0x9FC6), 0x77)
                assert e.call(0x076374) == 'return'
                g163 = (a163 | 1) if a160 & 1 else (a163 & 0xFE)
                g160 = (a160 & 0xFE) if mode == 0 else (a160 | 1) if mode == 2 else a160
                assert e.read_u8(A(0xA163)) == g163 and e.read_u8(A(0xA160)) == g160
                assert e.call(0x0763A4) == 'return'
                assert e.read_u8(A(0x9FC6)) == (0x22 if g160 & 1 else 0x11)
                n += 1
    # 0x01DA98: the start-up writer of the block at 0xFFFF6250 ([6254] = 1)
    e = new_emu()
    e.writes.clear()
    assert e.call(0x01DA98) == 'return'
    assert e.read_u8(A(0x6254)) == 1 and e.read_u16(A(0x6250)) == 3
    assert [e.read_u8(A(0x6250) + k) for k in (2, 3, 5, 9)] == [1, 1, 1, 1]
    n += 1
    # 0x01DAAE: byte [6254] = 1 when the count word [6250] has reached cal word 0x0C3078 and the two
    # predicates are 0.  0x029AB0 / 0x029AC0 are stubbed (their bodies are not decoded here).
    c1, c2, lim = f32(ROM, 0x0C32D4), f32(ROM, 0x0C32D8), struct.unpack_from('>H', ROM, 0x0C3078)[0]
    seen = set()
    for _ in range(900):
        blk = [RNG.choice((0, 1, 1, 2)) for _ in range(10)]
        cntw = RNG.choice((0, 1, 2, 3, 4, 0x7FFF, 0xFFFF))
        pa, pb = RNG.choice((0, 0, 0, 1)), RNG.choice((0, 0, 0, 1, 0x100))
        TH, U = RNG.choice((0.0, 0.5, 1.2, 1.6, 2.5, 30.0)), RNG.choice((0.0, 0.3, 0.6, 1.5))
        b62a8, b62a9, b2170, b844e = (RNG.choice((0, 0, 1)) for _ in range(4))
        b844e = RNG.choice((0, 1, 2))
        e = new_emu()
        for k in range(2, 10):
            e.ram_u8(A(0x6250) + k, blk[k])
        e.ram_u16(A(0x6250), cntw)
        e.ram_f32(A(0x62DC), TH)
        e.ram_f32(A(0x8798), U)
        for a, x in ((0x62A8, b62a8), (0x62A9, b62a9), (0x2170, b2170), (0x844E, b844e)):
            e.ram_u8(A(a), x)
        e.stub(0x029AB0, r0=pa)
        e.stub(0x029AC0, r0=pb)
        assert e.call(0x01DAAE) == 'return'
        m = list(blk)
        lo = fadd(U, c1)
        hi = fadd(fadd(U, c1), c2)
        if not TH > lo:
            m[6] = 0
        elif TH > hi:
            m[6] = 1
        if b844e == 0:
            m[8] = 1
        if b62a8 == 0 and b62a9 == 0 and b2170 == 0:
            m[2] = 1
        elif (m[6] == 0 and m[7] == 1) or m[8] == 1:
            m[2] = 0
        if m[2] == 1:
            m[3] = 1
        elif b844e == 1 and lo > TH:
            m[3] = 1
        elif b844e == 0 and not hi > TH:
            m[3] = 0
        a0, b0 = pa & 0xFF, pb & 0xFF
        m[5] = 1 if (m[2] == 1 or (m[3] == 1 and m[9] == 1 and a0 == 0 and b0 == 0)) else 0
        w = sat16(cntw) if m[5] == 1 else 0
        m[4] = 1 if (w >= lim and a0 == 0 and b0 == 0) else 0
        m[7], m[9] = m[6], m[3]
        got = [e.read_u8(A(0x6250) + k) for k in range(10)]
        assert e.read_u16(A(0x6250)) == w, (cntw, w, e.read_u16(A(0x6250)))
        assert got[2:] == m[2:], (blk, got, m, TH, U, pa, pb, b844e)
        seen.add(m[4])
        n += 1
    assert seen == {0, 1}
    NCASES['F writers'] = n


# --------------------------------------------------------------------------------------------------
# G  one level further: counts and the DTC record
# --------------------------------------------------------------------------------------------------
def dtc_rec(rom, k):
    a = 0x09A834 + 20 * k
    return rom[a:a + 20]


def test_downstream():
    n = 0
    # DTC record table: records 33..36 carry codes 0301..0304, 39 / 40 carry 0000; enable bytes 1 in the 3 bins
    d = defs.load()
    for rom in (ROM, STOCK, R19E):
        for k, code, idx, mask in ((33, 0x0301, 0x13, 1), (34, 0x0302, 0x13, 2), (35, 0x0303, 0x13, 4),
                                   (36, 0x0304, 0x13, 8), (39, 0x0000, 0x14, 1), (40, 0x0000, 0x14, 2)):
            r = dtc_rec(rom, k)
            assert (r[4] << 8 | r[5]) == code and r[2] == idx and r[3] == mask
            assert rom[0x09A770 + k] == 1, 'enable byte'
            n += 1
        assert rom[0x09A770 + 37] == 0 and rom[0x09A770 + 38] == 0
    for k, name in ((33, '(P0301) MISFIRE CYLINDER 1'), (34, '(P0302) MISFIRE CYLINDER 2'),
                    (35, '(P0303) MISFIRE CYLINDER 3'), (36, '(P0304) MISFIRE CYLINDER 4')):
        assert [t.name for t in d.at(0x09A770 + k)] == [name]
    # 0x0792A2, index 0: the flag bits written by the readers become counts
    for a186, a170, a171, a173, counted in ((0x08, 0, 0, 0, True), (0, 0, 0, 0, False), (0, 0x08, 0x80, 0x80, False),
                                            (0, 0x08, 0x00, 0x80, True), (0, 0x08, 0x80, 0x00, True)):
        e = new_emu()
        for a, x in ((0x9FC6, 0), (0xA186, a186), (0xA170, a170), (0xA171, a171), (0xA173, a173), (0xA188, 0xFF)):
            e.ram_u8(A(a), x)
        e.ram_u16(A(0x9FA8), 5)
        e.ram_u16(A(0x9FAA), 9)
        for ci in (0x0583D2, 0x00317C, 0x003190):        # record store helper and the SR brackets
            e.stub(ci, r0=0)
        assert e.call(0x0792A2) == 'return'
        assert e.read_u16(A(0x9FA8)) == (6 if counted else 5) and e.read_u16(A(0x9FAA)) == (10 if counted else 9)
        assert e.read_u8(A(0xA188)) == (0xFF if counted else 0xF7)
        n += 1
    # 0x079D00: at word [9FA4] == 400 it reports DTC record 40 (0x09ED90 or 0x09EE48) and zeroes the tallies.
    # 0x09ED90 needs bit 0 of [A178] and one of: bit 0 of [A16C], byte [9FE1] >= 3, the record-40 status bit,
    # or (the record-39 status bit and 0x058530() == 0); the status bits are zero here.
    for w, a178, a16c, b9fe1 in ((400, 1, 1, 0), (400, 0, 0, 0), (399, 1, 1, 0), (401, 1, 1, 0), (400, 1, 0, 0),
                                 (400, 1, 0, 3), (400, 0, 1, 3), (400, 1, 0, 2)):
        e = new_emu()
        e.ram_u16(A(0x9FA4), w)
        e.ram_u8(A(0xA178), a178)
        e.ram_u8(A(0xA16C), a16c)
        e.ram_u8(A(0x9FE1), b9fe1)
        for a in (0x9FDE, 0x9FDF, 0x9FE0):
            e.ram_u8(A(a), 0x33)
        e.ram_u16(A(0x9FA8), 0x44)
        calls = []
        for ci in (0x09ED90, 0x09EE48, 0x058530):
            e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append((ci, em.R[4]))))
        assert e.call(0x079D00) == 'return'
        rep = [c for c in calls if c[0] != 0x058530]
        if w == 400:
            fail = bool(a178 & 1) and (bool(a16c & 1) or b9fe1 >= 3)
            assert rep == [(0x09ED90 if fail else 0x09EE48, 40)], (w, a178, a16c, b9fe1, rep)
            assert [e.read_u8(A(a)) for a in (0x9FDE, 0x9FDF, 0x9FE0)] == [0, 0, 0] and e.read_u16(A(0x9FA8)) == 0
            if fail:
                assert e.read_u8(A(0x9FE2)) == 0x40          # no share float above 0.9 (all zero here)
        else:
            assert rep == [] and [e.read_u8(A(a)) for a in (0x9FDE, 0x9FDF, 0x9FE0)] == [0x33] * 3
        n += 1
    # 0x079F8E: at word [9FA6] == 2000 it reports record 39
    for w in (2000, 1999):
        e = new_emu()
        e.ram_u16(A(0x9FA6), w)
        calls = []
        for ci in (0x09ED90, 0x09EDEC):
            e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append((ci, em.R[4]))))
        assert e.call(0x079F8E) == 'return'
        assert (len(calls) == 1 and calls[0][1] == 39) if w == 2000 else calls == []
        n += 1
    # 0x09ED90: nothing unless byte [B71C] == 0 and enable byte [0x09A770 + r4] == 1; then 0x0A1CC0(r4), 0x0A240C(r4)
    for b71c, rec, st in ((0, 40, 0), (1, 40, 0), (0, 37, 0), (0, 39, 0), (0, 40, 0xFF), (0, 40, 0xA5), (0, 40, 7)):
        e = new_emu()
        e.ram_u8(A(0xB71C), b71c)
        e.ram_u8(A(0x36F4), st)
        calls = []
        for ci in (0x0A1CC0, 0x0A240C, 0x0A4FE4, 0x0A50A0):
            e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append((ci, em.R[4]))))
        assert e.call(0x09ED90, regs={4: rec}) == 'return'
        if b71c or ROM[0x09A770 + rec] != 1 or st == 7:
            assert calls == []
        elif st == 0:
            assert calls == [(0x0A1CC0, rec), (0x0A240C, rec)]
        else:
            assert calls == [(0x0A4FE4 if st == 0xFF else 0x0A50A0, rec)]
        n += 1
    # 0x0A1CC0(40): ORs the masks of records 33..36 into the status word at index 0x13 for each bit of byte [9FE2]
    for m in range(16):
        e = new_emu()
        e.ram_u8(A(0x9FE2), m)
        e.stub(0x00317C, r0=0)
        e.stub(0x003190, r0=0)
        assert e.call(0x0A1CC0, regs={4: 40}) == 'return'
        w13 = e.read_u16(A(0x3836) + 2 * 0x13)
        w14 = e.read_u16(A(0x3836) + 2 * 0x14)
        if m:
            assert w13 == (m << 8 | (~m & 0xFF)), (m, hex(w13))
        else:
            assert w13 == 0
        assert w14 == 0x02FD, 'record 40 own bit: index 0x14, mask 0x02'
        assert e.read_u8(A(0xAD52) + 0x13) == m and e.read_u8(A(0xAD52) + 0x14) == 0x02
        n += 1
    # bit 6 of [9FE2] (0x40 = no single index above the 0.9 share): record 188, code field 0300
    r188 = dtc_rec(ROM, 188)
    assert (r188[4] << 8 | r188[5]) == 0x0300 and r188[2] == 0x58 and r188[3] == 0x80
    assert all(rom[0x09A770 + 188] == 1 and dtc_rec(rom, 188) == r188 for rom in (ROM, STOCK, R19E))
    e = new_emu()
    e.ram_u8(A(0x9FE2), 0x40)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190, r0=0)
    assert e.call(0x0A1CC0, regs={4: 40}) == 'return'
    assert e.read_u16(A(0x3836) + 2 * 0x58) == 0x807F and e.read_u16(A(0x3836) + 2 * 0x13) == 0
    n += 1
    # static: every call of the report helpers in the census functions 0x074A00..0x07C600 passes record 39 or 40
    import function_census as fc
    sites = []
    helpers = {0x09ED90, 0x09EDEC, 0x09EE48}
    for entry, row in CENSUS.items():
        if not 0x074A00 <= entry < 0x07C600 or not helpers & {int(c, 16) for c in row['callees']}:
            continue
        st = fc.reg_states(ROM, entry)
        for (pc, role), regs in st.items():
            w = struct.unpack_from('>H', ROM, pc)[0]
            if role is None and entry <= pc < int(row['end'], 16) and (w & 0xF0FF) in (0x400B, 0x402B):
                tg = regs[(w >> 8) & 0xF]
                if tg and helpers & set(tg):
                    args = fc.call_args(ROM, st, pc)
                    sites.append((pc, fc.single(tg), fc.single(args[4])))
    assert sorted(sites) == [(0x079A7C, 0x09EDEC, 40), (0x079E38, 0x09ED90, 40), (0x079E42, 0x09EE48, 40),
                             (0x07A146, 0x09ED90, 39), (0x07A150, 0x09EDEC, 39)], sites
    n += len(sites)
    NCASES['G downstream'] = n


# --------------------------------------------------------------------------------------------------
# H  the poster of events 25 / 26
# --------------------------------------------------------------------------------------------------
def test_poster():
    n = 0
    assert u32(ROM, 0x011C64) == 0x0004AED4 and u32(ROM, 0x011C6C) == 0x0004AF12
    assert (0x011C64 - 4 - 0x011C10) // 8 == 10 and (0x011C6C - 4 - 0x011C10) // 8 == 11   # rows 10, 11 = ids 25, 26
    assert ROM[0x011C60:0x011C64] == bytes.fromhex('00020000') and ROM[0x011C68:0x011C6C] == bytes.fromhex('00020000')
    for ch in (0, 1):
        for seg in range(4):
            e = new_emu()
            rec = A(0x4330) + 64 * ch
            start, length = 2, 27
            e.ram_u8(A(0x4166), 1)
            pos = (start + length + 18 * seg) % 72
            e.ram_u8(A(0x4165), pos % 36)
            e.ram_u8(A(0x4167), 12 if pos >= 36 else 0)
            e.ram_u8(rec + 58, start)
            e.ram_u8(rec + 59, length)
            e.ram_u8(rec + 54 + seg, 1)
            e.ram_u32(rec + 32 + 4 * seg, 1000)
            e.ram_u8(A(0x43B2), 5)
            e.mmio(0xFFFFF434, 1000 + 40000)
            posts = []
            e.stub(0x00FDB4, r0=0, fn=lambda em: posts.append((em.R[4], em.R[5])))
            assert e.call(0x00BC8C, regs={4: ch}) == 'return'
            assert posts == [(25 + ch, seg)], posts
            assert e.read_u8(rec + 60) == seg and e.read_u8(rec + 61) == 5
            assert close(e.read_f32(rec), length * 6666666.0 / 40000.0, 1e-5)
            n += 1
    NCASES['H poster 0x00BC8C'] = n


# --------------------------------------------------------------------------------------------------
# I  the pass counters and the one reader of the count word outside the monitor that writes a fuel-side byte
# --------------------------------------------------------------------------------------------------
def test_counts_to_fuel_flag():
    n = 0
    # 0x077A24 / 0x077A54: word [9FA4] / [9FA6] = pass counters, zeroed at >= 400 / >= 2000, +1 while bit 0 of [A176]
    for entry, cell, lim in ((0x077A24, 0x9FA4, 400), (0x077A54, 0x9FA6, 2000)):
        for w in (0, 1, lim - 2, lim - 1, lim, lim + 1, 0xFFFF):
            for a176 in (0x00, 0x01, 0xFE, 0xFF):
                e = new_emu()
                e.ram_u16(A(cell), w)
                e.ram_u8(A(0xA176), a176)
                assert e.call(entry) == 'return'
                base = 0 if w >= lim else w
                assert e.read_u16(A(cell)) == (base + 1 if a176 & 1 else base), (hex(entry), w, a176)
                n += 1
    # 0x03A230 (called through the thunk 0x03A222 from 0x049CF0): byte [7C18]
    for rom in (ROM, STOCK, R19E):
        assert [struct.unpack_from('>H', rom, a)[0] for a in (0x0CBDA8, 0x0CBDAA, 0x0CBDAC, 0x0CBDAE)] == [1000, 18, 65535, 0]
        assert rom[0x03A222:0x03A32E] == ROM[0x03A222:0x03A32E]
    assert ROM[0x03A222:0x03A226] == bytes.fromhex('A0050009')             # bra 0x03A230 / nop
    assert u32(ROM, 0x04A0FC) == 0x0003A222
    c_pos, c_cnt, c_hi, c_lo = (struct.unpack_from('>H', ROM, a)[0] for a in (0x0CBDA8, 0x0CBDAA, 0x0CBDAC, 0x0CBDAE))
    k1, k2 = f32(ROM, 0x0CC5F4), f32(ROM, 0x0CC5F8)
    seen = set()
    for _ in range(1500):
        cnt = RNG.choice((0, 5, 17, 18, 19, 300))
        pos = RNG.choice((0, 400, 999, 1000, 1500))
        p = RNG.choice((0, 0, 0, 1, 2))
        b7448 = RNG.choice((0, 0, 0, 1))
        b7c18, b7c19 = RNG.choice((0, 1, 0x55)), RNG.choice((0, 0, 0, 1))
        cells = [RNG.choice((-0.2, -0.1, -0.09, -0.089, 0.0, 0.05)) for _ in range(4)]
        v318c = RNG.choice((-0.05, -0.009, -0.0089, 0.0, 0.02))
        words = [RNG.choice((0, 0, 0, 1, 7, 0xFFFF)) for _ in range(4)]
        e = new_emu()
        e.ram_u16(A(0x9FAA), cnt)
        e.ram_u16(A(0x9FA6), pos)
        e.ram_u8(A(0x65F6), p)
        e.ram_u8(A(0x7448), b7448)
        e.ram_u8(A(0x7C18), b7c18)
        e.ram_u8(A(0x7C19), b7c19)
        for i in range(4):
            e.ram_f32(A(0x316C) + 8 * i, cells[i])
            e.ram_u16(A(0x7C10) + 2 * i, words[i])
        e.ram_f32(A(0x318C), v318c)
        e.writes.clear()
        assert e.call(0x03A230) == 'return'
        g19 = 1 if pos >= c_pos else b7c19
        hi = sum(1 for w in words if w > c_hi)
        lo = sum(1 for w in words if not w > c_hi and not w > c_lo)
        g18 = b7c18
        if p == 1:
            g18 = 0
        elif (b7448 == 0 and g19 == 0 and not f32(struct.pack('>f', min(cells)), 0) > k1 and not v318c > k2
              and (cnt >= c_cnt or (hi == 1 and lo == 3))):
            g18 = 1
        assert e.read_u8(A(0x7C18)) == g18 and e.read_u8(A(0x7C19)) == g19, (cnt, pos, p, b7448, b7c18, b7c19, cells, v318c)
        assert set(e.writes) <= {A(0x7C18), A(0x7C19)}
        seen.add((b7c18, g18))
        n += 1
    assert (0, 1) in seen and (1, 0) in seen and (1, 1) in seen
    NCASES['I counters, 0x03A230'] = n


# --------------------------------------------------------------------------------------------------
# passes added by the settle pass (2026-11-29).  They use their own RNG so that the cases of the
# passes above are unchanged.
# --------------------------------------------------------------------------------------------------
RNG2 = random.Random(0x077FA0C)
_ENTRIES = sorted(CENSUS)
_ENDS = {a: int(CENSUS[a]['end'], 16) for a in _ENTRIES}


def fn_of(pc):
    i = bisect.bisect_right(_ENTRIES, pc) - 1
    return _ENTRIES[i] if i >= 0 and pc < _ENDS[_ENTRIES[i]] else None


class TrapEmu(E.Emu):
    """Emu that records which census function touches the 48 bytes [9A5C..9A8B]."""
    LO, HI = 0xFFFF9A5C, 0xFFFF9A8C
    hits = None

    def read(self, a, n):
        a &= M32
        if self.hits is not None and a < self.HI and a + n > self.LO:
            self.hits.add(('R', fn_of(self.pc), a & 0xFFFF))
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if self.hits is not None and a < self.HI and a + n > self.LO:
            self.hits.add(('W', fn_of(self.pc), a & 0xFFFF))
        return super().write(a, n, v)


def test_chain_trap():
    """C3: the whole chain with real callees (SR brackets, the two 0x00BAxx helpers, the three report
    helpers and the record store 0x0583D2 stubbed), all four mode values, access trap on [9A5C..9A8B].
    A dynamic LOWER BOUND: it sees an access through a pointer argument or a stack slot that the static
    scan cannot, but only inside the chain and only on the paths these states take."""
    tot, n = set(), 0
    for which, entry in (('A', 0x0758DE), ('B', 0x075C4A)):
        for case in range(60):
            e = TrapEmu(ROM)
            lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
            e.init[lo:hi] = b'\x01' * (hi - lo)

            def fill():
                if RNG2.random() < 0.45:
                    return f2b(RNG2.uniform(-20.0, 4000.0))
                return int.from_bytes(bytes(RNG2.choice((0, 0, 0, 1, 1, 2, 3, 0xFF)) for _ in range(4)), 'big')
            e.ram[lo:hi] = b''.join(struct.pack('>I', fill() & M32) for _ in range((hi - lo) // 4))
            for s in (0x0BE81C, 0x0BE82C, 0x00317C, 0x003190, 0x00BA84, 0x00BAC0, 0x09ED90, 0x09EDEC, 0x09EE48,
                      0x0583D2):
                e.stub(s, r0=0)
            mode, idx = RNG2.choice((0, 1, 2, 3)), RNG2.choice((0, 1, 2, 3))
            if which == 'A':
                for a, x in ((0x436D, mode), (0x43B1, 0), (0xA226, 0), (0x436C, idx)):
                    e.ram_u8(A(a), x)
            else:
                for a, x in ((0x43AD, mode), (0x43B0, 0), (0xA227, 0), (0x43AC, idx)):
                    e.ram_u8(A(a), x)
            for a, x in ((0xA21D, 1), (0xA207, 3), (0xA204, idx), (0xA205, idx)):
                e.ram_u8(A(a), x)
            if case % 2:        # half the states: candidate bits set, so that the readers take their compares
                for a in (0xA16F, 0xA170, 0xA171, 0xA172, 0xA173, 0xA176, 0xA186):
                    e.ram_u8(A(a), RNG2.choice((0xFF, 0xFF, RNG2.getrandbits(8))))
                e.ram_u8(A(0xA18A), 1)
                e.ram_u8(A(0xA189), 1)
            e.hits = set()
            assert e.call(entry, max_steps=3_000_000) == 'return'
            assert e.read_u8(A(0x98F6)) == 1, 'the chain ran'
            tot |= e.hits
            n += 1
    by = {}
    for k, fn, a in tot:
        by.setdefault((k, fn), set()).add(a)
    # the trap records the START address of each access (all of them are 4-byte float accesses)
    assert set(by) <= {('W', 0x077FA0), ('R', 0x0789C0), ('R', 0x078AC2), ('R', 0x078DEC), ('W', 0x078DEC),
                       ('R', 0x078800)}, sorted(by)
    assert by[('W', 0x077FA0)] == set(OUT), 'only 0x077FA0 writes the 11 cells, and all of them'
    assert by[('W', 0x078DEC)] == {0x9A84}, '0x078DEC writes [9A84] only'
    assert by[('R', 0x0789C0)] == {0x9A5C}
    assert by[('R', 0x078AC2)] == {0x9A60, 0x9A64}
    assert {0x9A68, 0x9A6C, 0x9A70, 0x9A74, 0x9A78, 0x9A7C} <= by[('R', 0x078DEC)] \
        <= {0x9A68, 0x9A6C, 0x9A70, 0x9A74, 0x9A78, 0x9A7C, 0x9A84, 0x9A88}
    print('  C3 functions touching [9A5C..9A8B] in %d full-chain runs: ' % n
          + ', '.join(f'{k} 0x{fn:06X} [' + ' '.join(f'{c:04X}' for c in sorted(v)) + ']'
                      for (k, fn), v in sorted(by.items(), key=lambda x: (x[0][1], x[0][0]))))
    NCASES['C3 full chain, access trap'] = n


def f32r(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def fstep(x, up):
    """The float32 next to x (x != 0): above when up, else below."""
    assert x != 0.0
    b = f2b(x)
    return b2f(b + 1 if (x > 0) == up else b - 1)


def around(x):
    return ((fstep(x, False), 'below'), (x, 'equal'), (fstep(x, True), 'above'))


def setup(byte_cells, float_cells):
    e = new_emu()
    for a, v in byte_cells.items():
        e.ram_u8(A(a), v)
    for a, v in float_cells.items():
        e.ram_f32(A(a), v)
    e.writes.clear()
    return e


def test_reader_edges():
    """E2: each compare of a reader that involves one of the 11 cells, with the compared operand one
    float32 below, equal to and one float32 above the product (or threshold).  Every one is a strict
    'greater than': only the 'above' case takes the branch."""
    n = 0
    refs = (10.0, 37.5, 123.25, 3999.0234375)
    rats = tuple(f32r(x) for x in (0.25, 0.3, 0.546875, 0.7529412, 1.0))
    # 0x0789C0: the candidate is dropped only when x > ref * [9A5C]
    for idx, bit in ((0, 0x04), (1, 0x08), (2, 0x01), (3, 0x02)):
        for ch in (0, 1):
            for ref in refs:
                for rat in rats:
                    for x, where in around(fmul(ref, rat)):
                        fl = {0x9A5C: rat, 0x9900: -1e9, 0x9904: -1e9, 0x98F8: 1e9, 0x98FC: 1e9}
                        fl[0x9904 if ch else 0x9900] = ref
                        fl[0x98FC if ch else 0x98F8] = x
                        e = setup({0x9FC6: idx, 0xA163: ch, 0xA16F: 0xFF, 0xA173: 0, 0x9FDE: 7}, fl)
                        assert e.call(0x0789C0) == 'return'
                        drop = where == 'above'
                        assert e.read_u8(A(0xA16F)) == ((0xFF & ~bit) if drop else 0xFF), (idx, ch, ref, rat, where)
                        assert e.read_u8(A(0x9FDE)) == (7 if drop else 8)
                        assert e.read_u8(A(0xA173)) == (0 if drop else bit)
                        n += 1
    # 0x078AC2: DROP only when a > ref * [9A60] or b > ref * [9A64] (N = 5000, so "not dropped" counts)
    for idx, (bit, _hb) in AC2_MAP.items():
        for ch in (0, 1):
            R, a_, b_ = (0x9960, 0x9968, 0x9958) if ch else (0x995C, 0x9964, 0x9954)
            for ref in refs[:3]:
                for rat in rats[:3]:
                    for cell in (a_, b_):
                        for x, where in around(fmul(ref, rat)):
                            fl = {0x9A60: rat, 0x9A64: rat, R: ref, a_: -1e9, b_: -1e9, 0xA198: 5000.0, 0x65FC: 0.0}
                            fl[cell] = x
                            e = setup({0x9FC6: idx, 0xA163: ch, 0xA186: 0xFF, 0xA173: 0, 0x9FDF: 7, 0x9FCC: 0,
                                       0x65B1: 1, 0xA174: 0, 0x5E94: 0}, fl)
                            assert e.call(0x078AC2) == 'return'
                            drop = where == 'above'
                            assert e.read_u8(A(0xA186)) == ((0xFF & ~bit) if drop else 0xFF), (idx, ch, hex(cell), where)
                            assert e.read_u8(A(0x9FDF)) == (7 if drop else 8)
                            n += 1
    # 0x078DEC: the two tests behind r5, the two behind r4, the two behind r14, and [9A84] > [9A88]
    for idx, (bit, hb, slot) in DEC_MAP.items():
        for ch in (0, 1):
            U, RF, V = (0x9988, 0x9980, 0x9978) if ch else (0x9984, 0x997C, 0x9974)
            for ref in refs[:2]:
                for rat in rats[:2]:
                    for cell, ra, rb in ((U, 0x9A68, 0x9A78), (V, 0x9A6C, 0x9A7C)):
                        for x, where in around(fmul(ref, rat)):
                            # r5: the [A170] bit is kept and the tally bumped unless x > ref * ratio
                            fl = {0x9A68: 1e9, 0x9A6C: 1e9, 0x9A78: 0.0, 0x9A7C: 0.0, 0x9A70: 0.0, 0x9A74: 0.0,
                                  RF: ref, U: -1e9, V: -1e9, 0x9990: 1.0, 0x9994: 0.0, 0x998C: 0.0, 0x9A88: 1e9}
                            fl[ra] = rat
                            fl[cell] = x
                            e = setup({0x9FC6: idx, 0xA163: ch, 0xA170: bit, 0xA171: 0, 0xA172: 0, 0xA18A: 0,
                                       0x9FE0: 7}, fl)
                            assert e.call(0x078DEC) == 'return'
                            keep = where != 'above'
                            assert e.read_u8(A(0xA170)) == (bit if keep else 0), (idx, ch, hex(cell), where)
                            assert e.read_u8(A(0x9FE0)) == (8 if keep else 7)
                            # r4: with the [A172] bit, the [A171] bit is armed and the reference stored
                            # unless x > ref * ratio
                            fl = {0x9A68: 0.0, 0x9A6C: 0.0, 0x9A78: 1e9, 0x9A7C: 1e9, 0x9A70: 0.0, 0x9A74: 0.0,
                                  RF: ref, U: -1e9, V: -1e9, 0x9990: 1.0, 0x9994: 0.0, 0x998C: 0.0, 0x9A88: 1e9,
                                  slot: 555.0}
                            fl[rb] = rat
                            fl[cell] = x
                            e = setup({0x9FC6: idx, 0xA163: ch, 0xA170: 0, 0xA171: 0, 0xA172: bit, 0xA18A: 0,
                                       0x9FE0: 7}, fl)
                            assert e.call(0x078DEC) == 'return'
                            arm = where != 'above'
                            assert e.read_u8(A(0xA171)) == (bit if arm else 0), (idx, ch, hex(cell), where)
                            assert e.read_f32(A(slot)) == (ref if arm else 555.0)
                            n += 2
            # r14 and the delta test: history bit set, nothing else armed; slot - [9990] = 56 - 16 = 40 exactly
            base, rat = 16.0, 0.546875
            for which in ('9994', '998C', '9A88'):
                for x, where in (around(fmul(base, rat)) if which != '9A88' else around(40.0)):
                    fl = {0x9A68: 0.0, 0x9A6C: 0.0, 0x9A78: 0.0, 0x9A7C: 0.0, 0x9A70: rat, 0x9A74: rat,
                          RF: 1.0, U: 1e9, V: 1e9, 0x9990: base, 0x9994: 1e9, 0x998C: 1e9, 0x9A88: 30.0, slot: 56.0}
                    fl[int(which, 16)] = x
                    e = setup({0x9FC6: idx, 0xA163: ch, 0xA170: 0, 0xA171: hb, 0xA172: 0, 0xA18A: 1, 0x9FE0: 7}, fl)
                    assert e.call(0x078DEC) == 'return'
                    assert e.read_f32(A(0x9A84)) == 40.0
                    # [9994] / [998C] must be ABOVE their product; the threshold [9A88] must be BELOW the delta
                    cnt = (where == 'above') if which != '9A88' else (where == 'below')
                    assert e.read_u8(A(0xA170)) == (bit if cnt else 0), (idx, ch, which, where)
                    assert e.read_u8(A(0x9FE0)) == (8 if cnt else 7)
                    n += 1
    # 0x078800: y > lim, y > [9A28], and [9A80] > [998C]
    for idx in range(4):
        b = 1 << idx
        for ch in (0, 1):
            Y, LIM = (0x9978, 0x9A20) if ch else (0x9974, 0x9A1C)
            for which in ('lim', '9A28', '9A80'):
                for x, where in around(-26.9775390625 if which == '9A80' else 12.5):
                    fl = {Y: 0.0, LIM: 1e9, 0x9A28: 1e9, 0x9A80: -1e9, 0x998C: -26.9775390625}
                    if which == 'lim':
                        fl[LIM], fl[Y] = 12.5, x
                    elif which == '9A28':
                        fl[0x9A28], fl[Y] = 12.5, x
                    else:
                        fl[0x9A80] = x
                    e = setup({0x9FC6: idx, 0xA160: ch, 0xA170: 0, 0xA171: b, 0xA172: 0, 0xA176: 1, 0xA221: 0,
                               0xA189: 1, 0xA18A: 1}, fl)
                    assert e.call(0x078800) == 'return'
                    hit = where == 'above'
                    assert e.read_u8(A(0xA221)) == (1 if which == 'lim' and hit else 0), (idx, ch, which, where)
                    assert e.read_u8(A(0xA170)) == (b if which == 'lim' and hit else 0)
                    assert e.read_u8(A(0xA172)) == (b if which == '9A28' and hit else 0)
                    assert e.read_u8(A(0xA171)) == (b | ((b << 4) if which == '9A80' and hit else 0))
                    n += 1
    NCASES['E2 reader compare edges'] = n


def rec_idx_mask(k):
    a = 0x09A834 + 20 * k
    return ROM[a + 2], ROM[a + 3]


IDX_2A2 = {0: (0x08, 0x80, 0x9FD4, 0x9FDC), 1: (0x01, 0x10, 0x9FD1, 0x9FD6),
           2: (0x02, 0x20, 0x9FD3, 0x9FDA), 3: (0x04, 0x40, 0x9FD2, 0x9FD8)}


def test_review_downstream():
    """G2: what the settle pass added or corrected one level below the readers."""
    n = 0
    # 0x09ED90 / 0x09EDEC: THREE drop conditions -- byte [B71C] != 0, enable byte != 1, byte [36F4] not in
    # {0, 0xFF, 0xA5}.  Neither writes RAM itself.
    for entry, t0, t0b, tff, ta5 in ((0x09ED90, 0x0A1CC0, 0x0A240C, 0x0A4FE4, 0x0A50A0),
                                     (0x09EDEC, 0x0A58D6, 0x0A5ABC, 0x0A5AF0, 0x0A5D40)):
        for b71c in (0, 1, 0x80, 0xFF):
            for rec in (33, 36, 37, 38, 39, 40, 188, 24):
                for st in (0, 0xFF, 0xA5, 1, 7, 0x5A):
                    e = new_emu()
                    e.ram_u8(A(0xB71C), b71c)
                    e.ram_u8(A(0x36F4), st)
                    calls = []
                    for ci in (t0, t0b, tff, ta5):
                        e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append((ci, em.R[4]))))
                    e.writes.clear()
                    assert e.call(entry, regs={4: rec}) == 'return' and not e.writes
                    if b71c != 0 or ROM[0x09A770 + rec] != 1 or st not in (0, 0xFF, 0xA5):
                        assert calls == [], (hex(entry), b71c, rec, st, calls)
                    elif st == 0:
                        assert calls == [(t0, rec), (t0b, rec)]
                    else:
                        assert calls == [(tff if st == 0xFF else ta5, rec)]
                    n += 1
    assert ROM[0x09A770 + 24] == 0 and STOCK[0x09A770 + 24] == 1          # one of the 34 the tune zeroed
    # the REAL 0x0A58D6 (state-0 callee of 0x09EDEC): CLEARS the record's mask in the value : ~value word
    # array 0xFFFF3836 and in the byte array 0xFFFFADAC; for record 39 it also clears, in 0xFFFF3836 only, the
    # masks of records 33..38 and 188
    for rec in (39, 40, 33, 36, 188):
        for fillv in (0xFF, 0x00, 0xA5):
            e = new_emu()
            for i in range(0x5A):
                e.ram_u16(A(0x3836) + 2 * i, (fillv << 8) | (~fillv & 0xFF))
                e.ram_u8(A(0xADAC) + i, fillv)
            e.stub(0x00317C, r0=0)
            e.stub(0x003190, r0=0)
            assert e.call(0x0A58D6, regs={4: rec}) == 'return'
            idx, mask = rec_idx_mask(rec)
            want = {idx: fillv & ~mask & 0xFF}
            if rec == 39:
                for k in (33, 34, 35, 36, 37, 38, 188):
                    i2, m2 = rec_idx_mask(k)
                    want[i2] = want.get(i2, fillv) & ~m2 & 0xFF
            for i in range(0x5A):
                v = want.get(i, fillv)
                assert e.read_u16(A(0x3836) + 2 * i) == ((v << 8) | (~v & 0xFF)), (rec, i)
                assert e.read_u8(A(0xADAC) + i) == ((fillv & ~mask & 0xFF) if i == idx else fillv), (rec, i)
            n += 1
    e = new_emu()
    for i in range(0x5A):
        e.ram_u16(A(0x3836) + 2 * i, 0xFF00)
    e.stub(0x00317C, r0=0)
    e.stub(0x003190, r0=0)
    assert e.call(0x0A58D6, regs={4: 39}) == 'return'
    assert [e.read_u16(A(0x3836) + 2 * i) for i in (0x14, 0x13, 0x58)] == [0xFE01, 0xC03F, 0x7F80]
    n += 1
    # 0x0A1CC0 also CLEARS the record's mask in the byte array 0xFFFFADAC before it sets the status word
    for rec, fillv in ((40, 0xFF), (40, 0x02), (39, 0xFF), (33, 0xFF)):
        e = new_emu()
        for i in range(0x5A):
            e.ram_u8(A(0xADAC) + i, fillv)
        e.stub(0x00317C, r0=0)
        e.stub(0x003190, r0=0)
        assert e.call(0x0A1CC0, regs={4: rec}) == 'return'
        idx, mask = rec_idx_mask(rec)
        for i in range(0x5A):
            assert e.read_u8(A(0xADAC) + i) == ((fillv & ~mask & 0xFF) if i == idx else fillv), (rec, i)
        assert e.read_u16(A(0x3836) + 2 * idx) >> 8 == mask
        n += 1
    # 0x0A1CC0(39): record 39's own bit is set, and the status bits of records 33..38 (index 0x13, bits 0..5)
    # and 188 (index 0x58, bit 7) are made EQUAL to bits 0..5 and 6 of mask byte [9FE4] -- set where the bit
    # is set, cleared where it is clear; byte [9FE2] plays no part.  0x0A1CC0(40) only ORs (bits of [9FE2]).
    for pre in (0x00, 0xFF):
        for m in range(0x80):
            e = new_emu()
            for i in range(0x5A):
                e.ram_u16(A(0x3836) + 2 * i, (pre << 8) | (~pre & 0xFF))
            e.ram_u8(A(0x9FE4), m)
            e.ram_u8(A(0x9FE2), 0x55)
            e.stub(0x00317C, r0=0)
            e.stub(0x003190, r0=0)
            assert e.call(0x0A1CC0, regs={4: 39}) == 'return'
            v13, v58, v14 = (m & 0x3F) | (pre & 0xC0), (0x80 if m & 0x40 else 0) | (pre & 0x7F), pre | 0x01
            for idx, v in ((0x13, v13), (0x58, v58), (0x14, v14)):
                assert e.read_u16(A(0x3836) + 2 * idx) == ((v << 8) | (~v & 0xFF)), (pre, m, idx)
            n += 1
    for m in (0x00, 0x05, 0x4F):
        e = new_emu()
        for i in range(0x5A):
            e.ram_u16(A(0x3836) + 2 * i, 0xFF00)
        e.ram_u8(A(0x9FE2), m)
        e.ram_u8(A(0x9FE4), 0x00)
        e.stub(0x00317C, r0=0)
        e.stub(0x003190, r0=0)
        assert e.call(0x0A1CC0, regs={4: 40}) == 'return'
        assert all(e.read_u16(A(0x3836) + 2 * i) == 0xFF00 for i in range(0x5A)), 'record 40: nothing is cleared'
        n += 1
    # 0x079E8A (chain call 46): bit 0 of [A179] = bit 0 of [A178] AND (status bit of record 40 or 39 in the
    # word array 0xFFFF399E or 0xFFFF3B06); the other bits of the status byte do not matter
    assert struct.unpack_from('>H', ROM, 0x079F32)[0] == 0x0322 == 40 * 20 + 2
    assert rec_idx_mask(40) == (0x14, 0x02) and rec_idx_mask(39) == (0x14, 0x01)
    for bits in range(16):
        r40a, r40b, r39a, r39b = bits & 1, bits >> 1 & 1, bits >> 2 & 1, bits >> 3 & 1
        for a178 in (0x00, 0x01, 0xFE, 0xFF):
            for a179 in (0x00, 0x01, 0xFE, 0xFF):
                e = new_emu()
                noise = RNG2.choice((0x00, 0xFC, 0x80, 0x54))
                e.ram_u8(A(0x399E) + 0x28, noise | (2 if r40a else 0) | (1 if r39a else 0))
                e.ram_u8(A(0x3B06) + 0x28, noise | (2 if r40b else 0) | (1 if r39b else 0))
                e.ram_u8(A(0x399E) + 0x29, 0xFF)                 # the complement bytes are not read
                e.ram_u8(A(0x3B06) + 0x29, 0xFF)
                e.ram_u8(A(0xA178), a178)
                e.ram_u8(A(0xA179), a179)
                e.writes.clear()
                assert e.call(0x079E8A) == 'return'
                on = bool(a178 & 1) and bool(bits)
                assert e.read_u8(A(0xA179)) == ((a179 | 1) if on else (a179 & 0xFE)), (bits, a178, a179)
                assert set(e.writes) == {A(0xA179)}
                n += 1
    # getter 0x02B220: r0 = bit 0 of [A179]
    for b in range(256):
        e = new_emu()
        e.ram_u8(A(0xA179), b)
        e.writes.clear()
        assert e.call(0x02B220) == 'return' and e.R[0] == (b & 1) and not e.writes
        n += 1
    assert CENSUS[0x02B220]['callers'] == ['0x0155F8', '0x016102', '0x026410', '0x09DEAC', '0x0BB400']
    # the two stores to bit 0 of [A178]: 0x079A30 clears it (and calls 0x09EDEC(40)), 0x079AFA sets it, both
    # only at word [9FA4] == 400, on complementary sides of
    #     word [9FA8] >= byte [9FCE]  and  (word [9FA8] * cal byte 0x0C4765) >> 2 >= byte [9FC9]
    cal = ROM[0x0C4765]
    assert cal == 4 == STOCK[0x0C4765] == R19E[0x0C4765]
    seen = set()
    for _ in range(400):
        w4 = RNG2.choice((400, 400, 400, 399, 401, 0))
        cnt = RNG2.choice((0, 1, 5, 17, 18, 40, 100, 399, 0x8000, 0xFFFF))
        ce, c9 = RNG2.choice((0, 1, 5, 18, 40, 255)), RNG2.choice((0, 1, 5, 18, 40, 255))
        a178 = RNG2.choice((0x00, 0x01, 0xFE, 0xFF))
        cnt_sx = cnt | 0xFFFF0000 if cnt & 0x8000 else cnt        # mov.w sign-extends; cmp/hs is unsigned
        cond = cnt_sx >= ce and (((cnt * cal) & M32) >> 2) >= c9
        for entry in (0x079A30, 0x079AFA):
            e = new_emu()
            e.ram_u16(A(0x9FA4), w4)
            e.ram_u16(A(0x9FA8), cnt)
            e.ram_u8(A(0x9FCE), ce)
            e.ram_u8(A(0x9FC9), c9)
            e.ram_u8(A(0xA178), a178)
            calls = []
            for c in CENSUS[entry]['callees']:
                ci = int(c, 16)
                e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append((ci, em.R[4]))))
            assert e.call(entry) == 'return'
            g = e.read_u8(A(0xA178))
            if entry == 0x079A30:
                hit = w4 == 400 and not cond
                assert g == ((a178 & 0xFE) if hit else a178), (w4, cnt, ce, c9, a178, g)
                assert ((0x09EDEC, 40) in calls) == hit
                seen.add(('clear', hit))
            else:
                hit = w4 == 400 and cond
                assert g == ((a178 | 1) if hit else a178), (w4, cnt, ce, c9, a178, g)
                seen.add(('set', hit))
            n += 1
    assert seen == {('clear', True), ('clear', False), ('set', True), ('set', False)}
    # a corner of the pair, run in chain order on one RAM: with byte [9FCE] == 0 and the count under [9FC9],
    # 0x079A30 clears the bit and zeroes word [9FA8] and byte [9FC9]; 0x079AFA then finds 0 >= 0 twice and
    # sets the bit again.  With [9FCE] == 1 it stays clear.  (Whether [9FCE] can be 0 is not established.)
    for ce, want in ((0, 0x01), (1, 0x00)):
        e = new_emu()
        for a, x in ((0x9FCE, ce), (0x9FC9, 5), (0xA178, 1)):
            e.ram_u8(A(a), x)
        e.ram_u16(A(0x9FA4), 400)
        e.ram_u16(A(0x9FA8), 3)
        for entry in (0x079A30, 0x079AFA):
            for c in CENSUS[entry]['callees']:
                e.stub(int(c, 16), r0=0)
            assert e.call(entry) == 'return'
            if entry == 0x079A30:
                assert e.read_u8(A(0xA178)) == 0 and e.read_u16(A(0x9FA8)) == 0 and e.read_u8(A(0x9FC9)) == 0
        assert e.read_u8(A(0xA178)) == want, (ce, e.read_u8(A(0xA178)))
        n += 1
    # 0x079F8E at word [9FA6] == 2000 (arithmetic helpers real, only the two report helpers stubbed):
    # 0x09EDEC(39) when u16 [9FAA] < u8 [9FCF] or ([9FAA] * cal byte 0x0C4765) >> 2 < u8 [9FCA]; else
    # 0x09ED90(39); either way word [9FAA] and byte [9FCA] are zeroed
    seen = set()
    for _ in range(600):
        w6 = RNG2.choice((2000, 2000, 2000, 1999, 2001))
        cnt = RNG2.choice((0, 1, 5, 17, 18, 40, 300, 0x7FFF, 0x8000, 0xFFFF))
        cf, ca = RNG2.choice((0, 1, 5, 18, 40, 255)), RNG2.choice((0, 1, 5, 18, 40, 255))
        e = new_emu(lambda: f2b(RNG2.uniform(-5.0, 500.0)) if RNG2.random() < 0.5
                    else RNG2.choice((0, 1, 0x00050005, 0xFFFFFFFF)))
        e.ram_u16(A(0x9FA6), w6)
        e.ram_u16(A(0x9FAA), cnt)
        e.ram_u8(A(0x9FCF), cf)
        e.ram_u8(A(0x9FCA), ca)
        calls = []
        for ci in (0x09ED90, 0x09EDEC):
            e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append((ci, em.R[4]))))
        assert e.call(0x079F8E) == 'return'
        below = cnt < cf or (((cnt * cal) & M32) >> 2) < ca
        want = [] if w6 != 2000 else [(0x09EDEC, 39)] if below else [(0x09ED90, 39)]
        assert calls == want, (w6, cnt, cf, ca, calls, want)
        if w6 == 2000:
            assert e.read_u16(A(0x9FAA)) == 0 and e.read_u8(A(0x9FCA)) == 0
        else:
            assert e.read_u16(A(0x9FAA)) == cnt and e.read_u8(A(0x9FCA)) == ca
        seen.add((w6 == 2000, below))
        n += 1
    assert len(seen) == 4
    # 0x0792A2 for all four indices (pass G has index 0 on five states)
    seen = set()
    for _ in range(600):
        idx = RNG2.choice((0, 1, 2, 3, 0, 1, 2, 3, 4, 0xFF))
        a186, a170, a171, a173, a188, a177 = (RNG2.getrandbits(8) for _ in range(6))
        e = new_emu()
        for a, x in ((0x9FC6, idx), (0xA186, a186), (0xA170, a170), (0xA171, a171), (0xA173, a173),
                     (0xA188, a188), (0xA177, a177)):
            e.ram_u8(A(a), x)
        cb = {a: 0x10 + (a & 7) for a in (0x9FD1, 0x9FD2, 0x9FD3, 0x9FD4)}
        cw = {a: 0x100 + (a & 0xF) for a in (0x9FD6, 0x9FD8, 0x9FDA, 0x9FDC)}
        for a, v in cb.items():
            e.ram_u8(A(a), v)
        for a, v in cw.items():
            e.ram_u16(A(a), v)
        e.ram_u16(A(0x9FA8), 5)
        e.ram_u16(A(0x9FAA), 0xFFFF)                 # saturates
        calls = []
        for ci in (0x0583D2, 0x00317C, 0x003190, 0x076032):
            e.stub(ci, r0=0, fn=(lambda em, ci=ci: calls.append(ci)))
        assert e.call(0x0792A2) == 'return'
        w8, g188, g177, counted = 5, a188, a177, None
        if idx in IDX_2A2:
            bit, hb, cb_a, cw_a = IDX_2A2[idx]
            counted = bool(a186 & bit) or (bool(a170 & bit) and (not a173 & hb or not a171 & hb))
            if counted:
                cb[cb_a] += 1
                cw[cw_a] += 1
                w8 += 1
                g188 |= bit
                g177 |= 1
            else:
                g188 &= ~bit & 0xFF
        seen.add(counted)
        assert all(e.read_u8(A(a)) == v for a, v in cb.items()), idx
        assert all(e.read_u16(A(a)) == v for a, v in cw.items()), idx
        assert e.read_u16(A(0x9FA8)) == w8 and e.read_u16(A(0x9FAA)) == 0xFFFF
        assert e.read_u8(A(0xA188)) == g188 and e.read_u8(A(0xA177)) == g177
        assert (calls.count(0x0583D2) == 2 and calls[-1] == 0x076032) if counted else calls == []
        n += 1
    assert seen == {None, True, False}
    # 0x0772DE (chain call 9): the five floats [99A8..99B8] that fuel-side functions read are plain copies --
    # [99A8] [99AC] [99B0] of the caller's copies of channel-record floats +0 / +4 / +16, [99B4] [99B8] of
    # two signal cells -- selected by bit 0 of [A160].  Nothing 0x077FA0 writes is an input.
    src = {0: (0xA1C0, 0xA1C4, 0xA1D0, 0x994C, 0x996C), 1: (0xA1D8, 0xA1DC, 0xA1E8, 0x9950, 0x9970)}
    for a160 in (0x00, 0x01, 0xFE, 0xFF):
        e = new_emu()
        e.ram_u8(A(0xA160), a160)
        vals = {}
        for i, a in enumerate(sorted(set(src[0]) | set(src[1]))):
            vals[a] = 100.0 + 7 * i
            e.ram_f32(A(a), vals[a])
        for a in OUT:
            e.ram_f32(A(a), -555.0)
        e.writes.clear()
        assert e.call(0x0772DE) == 'return'
        assert set(e.writes) == {A(0x99A8) + i for i in range(20)}
        assert [e.read_f32(A(0x99A8) + 4 * i) for i in range(5)] == [vals[a] for a in src[a160 & 1]], a160
        n += 1
    NCASES['G2 settle pass: downstream'] = n


def test_poster_shift():
    """H2: 0x00BC8C moves SEVEN floats up one slot (+0..+24 -> +4..+28) before it stores the new value at
    +0; the value that was at +28 is lost.  (The callers copy only +0..+20.)"""
    n = 0
    for ch in (0, 1):
        for seg in range(4):
            e = new_emu()
            rec = A(0x4330) + 64 * ch
            start, length = 2, 27
            e.ram_u8(A(0x4166), 1)
            pos = (start + length + 18 * seg) % 72
            e.ram_u8(A(0x4165), pos % 36)
            e.ram_u8(A(0x4167), 12 if pos >= 36 else 0)
            e.ram_u8(rec + 58, start)
            e.ram_u8(rec + 59, length)
            e.ram_u8(rec + 54 + seg, 1)
            e.ram_u32(rec + 32 + 4 * seg, 1000)
            e.mmio(0xFFFFF434, 1000 + 40000)
            old = [11.0 + i for i in range(8)]
            for i, v in enumerate(old):
                e.ram_f32(rec + 4 * i, v)
            e.stub(0x00FDB4, r0=0)
            assert e.call(0x00BC8C, regs={4: ch}) == 'return'
            got = [e.read_f32(rec + 4 * i) for i in range(8)]
            assert got[1:] == old[:7], got
            assert close(got[0], length * 6666666.0 / 40000.0, 1e-5)
            n += 1
    NCASES['H2 poster: seven-float shift'] = n


def main():
    print('emu_fn_077FA0: reference', os.path.basename(BIN))
    test_static()
    test_fa0()
    test_callers()
    test_chain_prefix()
    test_tasks()
    test_9c0()
    test_ac2()
    test_dec()
    test_800()
    test_writers()
    test_downstream()
    test_poster()
    test_counts_to_fuel_flag()
    test_chain_trap()
    test_reader_edges()
    test_review_downstream()
    test_poster_shift()
    for k, v in NCASES.items():
        print(f'  {k:34s} {v:6d} cases')
    print(f'  {"total":34s} {sum(NCASES.values()):6d} cases')
    print('ALL ASSERTIONS HOLD')
    return 0


if __name__ == '__main__':
    sys.exit(main())
