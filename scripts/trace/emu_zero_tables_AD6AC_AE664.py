#!/usr/bin/env python3
"""Emulation checks for open-holes #7 move 3: the two all-zero 15 x 18 uint8 records 0x0AD6AC and 0x0AE664.

    python scripts/trace/emu_zero_tables_AD6AC_AE664.py       # about 15 s

SINGLE READER, 2026-12-18.  Both consumers were decoded and emulated before, by the function programme:
0x03606C in disassembly/analysis/ol_enrichment_trace.txt (PATH A1) and 0x045970 / 0x0448F4 in
disassembly/analysis/fn_0448F4_trace.txt (section D; gates G15 / G17).  This script does not re-derive them.
It asks the one question those files did not: WHAT HAPPENS IF EITHER TABLE IS POPULATED, on the bins that are
in rom/ today.  The image is only ever patched in memory.

Passes
  A   static, three bins: record bytes, geometry, scale; all 270 data bytes are 0; each record address occurs
      once in the image, in the pool of its one consumer; no definition names either data pointer; the two
      calibration bytes that select the code paths (0x0D299B = 0, 0x0CBBF2 = 90).
  B   0x045970, which reads 0x0AE664 on every call.
      B1 shipped image: f32 [826C] = +0.0 on every case.
      B2 copies with populated data, byte 0x0D299B = 0 (shipped): [826C] is the ROM's own 0x0BE8E4 lookup of
         the record, and [8258] is bit-identical to what the shipped image gives -- the additive arm is off.
      B3 the same copies with byte 0x0D299B = 1: [825C] = [8214] * [8204] * [821C] * [8218] and
         [8258] = blend + [826C] * [825C]  (1e-5 relative; four multiplies and an fmac, each rounded toward zero).
  C   gates G15 / G17 of 0x0448F4, on the value B2 produces from ONE count in every cell (0.3515625).
      Uses the every-gate-clear baseline state and the runner of emu_fn_0448F4.py.
  D   0x03606C, which reads 0x0AD6AC on PATH A1 only.
      D1 shipped selector bytes: a populated 0x0AD6AC changes no written byte, and [79E4] is not written.
      D2 a copy with byte 0x0CBBF2 = 0 (PATH A1): [79E4] is the ROM's lookup of the record and
         [7994] = floor0(0x0AD674(..) + (1 - [3234]) * [79E4])   (1e-5 relative).

Reference bin 20.19c and stock are md5-pinned.  The 20.19e file is compared range by range, not pinned (it was
rebuilt in place on 2026-11-29; docs/exploration/SESSION_2026-12-18.md).
"""
import hashlib
import importlib.util
import os
import random
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E            # noqa: E402
import desc_types as DT         # noqa: E402
import defs                     # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
BINS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', R19E))

RNG = random.Random(20261218)
f2b, b2f = E.f2b, E.b2f
NCASE = 0
T0 = time.time()

REC_OL, REC_KC = 0x0AD6AC, 0x0AE664          # the two records
FN_OL, FN_KC, FN_GATE = 0x03606C, 0x045970, 0x0448F4
POOL_OL, POOL_KC = 0x0362C4, 0x045B0C        # the one pool word that holds each record address
BYTE_ALT, BYTE_A2 = 0x0D299B, 0x0CBBF2       # path selectors: 0 and 90 as shipped


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def f32(x):
    return b2f(f2b(x))


def find_all(rom, val):
    pat, out = struct.pack('>I', val), []
    i = rom.find(pat)
    while i >= 0:
        out.append(i)
        i = rom.find(pat, i + 1)
    return out


def geom(rom, rec):
    ny, nx = rom[rec + 1], rom[rec + 3]
    ya, xa, dp = struct.unpack_from('>III', rom, rec + 4)
    return ny, nx, ya, xa, dp


def patched(changes, rom=ROM):
    r = bytearray(rom)
    for a, bs in changes.items():
        r[a:a + len(bs)] = bs
    return bytes(r)


def data_fill(rec, gen):
    """{data address: bytes} that puts gen() in each of the record's cells."""
    ny, nx, _, _, dp = geom(ROM, rec)
    return {dp: bytes(gen() & 0xFF for _ in range(ny * nx))}


def new_emu(rom):
    e = E.Emu(rom)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)          # RAM reads as initialised zero
    return e


def lk2(rom, rec, a, b):
    """The ROM's own typed 2-D lookup 0x0BE8E4(r4 = record, fr4 on the +4 axis, fr5 on the +8 axis) -> fr0."""
    e = E.Emu(rom)
    assert e.call(0x0BE8E4, regs={4: rec}, fregs={4: a, 5: b}) == 'return'
    return b2f(e.FR[0])


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


def close(a, b, rel=1e-5):
    return abs(a - b) <= rel * max(1.0, abs(a), abs(b))


def rnd(lo, hi):
    return f32(RNG.uniform(lo, hi))


# ------------------------------------------------------------------------------------------------
def pass_A():
    d = defs.load()
    for rec, pool, fn_name in ((REC_OL, POOL_OL, '0x03606C'), (REC_KC, POOL_KC, '0x045970')):
        ny, nx, ya, xa, dp = geom(ROM, rec)
        ok(DT.is_2d(ROM, rec) and (ny, nx) == (15, 18), f'{rec:#x}: geometry')
        ok(DT.typecode_byte(ROM, rec) == 0x04 and DT.typecode(ROM, rec) == 0x04 and DT.fixed_type(rec) is None,
           f'{rec:#x}: uint8 through the typed wrapper')
        ok(find_all(ROM, rec) == [pool], f'{rec:#x}: one reference, the pool word of {fn_name}')
        ok(find_all(ROM, dp) == [rec + 12], f'{rec:#x}: data pointer referenced by the record only')
        ok(not d.at(dp), f'{rec:#x}: a definition names the data')
        for name, rom in BINS:
            ok(rom[rec:rec + 28] == ROM[rec:rec + 28], f'{rec:#x} {name}: record differs')
            ok(rom[ya:ya + 4 * ny] == ROM[ya:ya + 4 * ny] and rom[xa:xa + 4 * nx] == ROM[xa:xa + 4 * nx],
               f'{rec:#x} {name}: axis differs')
            ok(rom[dp:dp + ny * nx] == bytes(ny * nx), f'{rec:#x} {name}: data not all zero')
    ok(DT.scaling(ROM, REC_OL) == (0.0078125, 0.0), 'scale of 0x0AD6AC')
    ok(DT.scaling(ROM, REC_KC) == (0.3515625, 0.0), 'scale of 0x0AE664')
    for name, rom in BINS:
        ok(rom[BYTE_ALT] == 0 and rom[BYTE_A2] == 90, f'{name}: path selector bytes')
        for lo, hi in ((0x03606C, 0x036322), (0x045970, 0x0459F6), (0x0448F4, 0x044CEA)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: code {lo:#x}..{hi:#x} differs')
    return ('each record: 15 x 18 uint8, 270 zero bytes in stock / 20.19c / 20.19e, one pool reference, no '
            'definition; scale 1/128 (0x0AD6AC) and 0.3515625 (0x0AE664); bytes 0x0D299B = 0, 0x0CBBF2 = 90')


# ------------------------------------------------------------------------------------------------
KC_IN = (0xFFFF63F8, 0xFFFF7F4C, 0xFFFF90A8, 0xFFFF8214, 0xFFFF8204, 0xFFFF821C, 0xFFFF8218)


def run_kc(rom, st):
    e = new_emu(rom)
    for a, v in zip(KC_IN, st):
        e.ram_f32(a, v)
    assert e.call(FN_KC) == 'return'
    return e


def kc_state():
    return (rnd(0.1, 2.8), rnd(500, 7800), RNG.choice([0.0, 1.0, rnd(0, 1)]),
            rnd(-2, 2), rnd(0, 2), rnd(0, 2), rnd(0, 2))


def pass_B():
    fills = [data_fill(REC_KC, lambda k=k: k) for k in (1, 3, 255)] + \
            [data_fill(REC_KC, lambda: RNG.randrange(256)) for _ in range(3)]
    n1 = n2 = n3 = 0
    for _ in range(60):
        st = kc_state()
        e0 = run_kc(ROM, st)
        w0 = nonstack(e0)
        ok(set(w0) == set(range(0xFFFF826C, 0xFFFF8270)) | set(range(0xFFFF8258, 0xFFFF825C)),
           'B1: written set is not [826C] + [8258]')
        ok(e0.read(0xFFFF826C, 4) == 0, 'B1: [826C] is not +0.0')
        n1 += 1
        blend = e0.read(0xFFFF8258, 4)
        for fill in fills:
            p = patched(fill)
            e1 = run_kc(p, st)
            want = lk2(p, REC_KC, st[0], st[1])
            ok(e1.read(0xFFFF826C, 4) == f2b(want), 'B2: [826C] is not the lookup of 0x0AE664')
            ok(e1.read(0xFFFF8258, 4) == blend, 'B2: [8258] moved although byte 0x0D299B is 0')
            ok(set(nonstack(e1)) == set(w0), 'B2: written set changed')
            n2 += 1
            p2 = patched({BYTE_ALT: b'\x01'}, p)
            e2 = run_kc(p2, st)
            prod = st[3] * st[4] * st[5] * st[6]
            ok(e2.read(0xFFFF826C, 4) == f2b(want), 'B3: [826C]')
            ok(close(e2.read_f32(0xFFFF825C), prod), 'B3: [825C] is not the product of the four cells')
            ok(close(e2.read_f32(0xFFFF8258), b2f(blend) + want * e2.read_f32(0xFFFF825C)),
               'B3: [8258] is not blend + [826C] * [825C]')
            ok(set(nonstack(e2)) == set(w0) | set(range(0xFFFF825C, 0xFFFF8260)), 'B3: written set')
            n3 += 1
    return (f'0x045970: shipped [826C] = +0.0 ({n1}); populated, byte 0x0D299B = 0: [826C] = lookup, [8258] '
            f'unchanged ({n2}); byte = 1: [8258] = blend + [826C] * [8214]*[8204]*[821C]*[8218] ({n3})')


# ------------------------------------------------------------------------------------------------
def pass_C():
    spec = importlib.util.spec_from_file_location('emu_fn_0448F4', os.path.join(HERE, 'emu_fn_0448F4.py'))
    G = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(G)
    ok(G.ROM == ROM and G.ENTRY == FN_GATE, 'C: the baseline belongs to another image or function')

    def gate(v826c, v8214, b822d):
        st = dict(G.BASE)
        st[0xFFFF826C], st[0xFFFF8214], st[0xFFFF822D] = v826c, v8214, b822d
        out = G.run(st)[0]
        return out[0xFFFF8234]

    one = patched(data_fill(REC_KC, lambda: 1))
    n = 0
    for _ in range(12):
        load, rpm = rnd(0.1, 2.8), rnd(500, 7800)
        shipped = b2f(run_kc(ROM, (load, rpm, 0.0, 0.0, 0.0, 0.0, 0.0)).read(0xFFFF826C, 4))
        popl = b2f(run_kc(one, (load, rpm, 0.0, 0.0, 0.0, 0.0, 0.0)).read(0xFFFF826C, 4))
        ok(shipped == 0.0 and popl == 0.3515625, 'C: one count in every cell is not exactly 0.3515625')
        for b in (0, 95):
            ok(gate(shipped, 1.0, b) == 0, 'C: shipped table sets [8234]')
            ok(gate(popl, 1.0, b) == 1, 'C: G17 did not fire on one count with |[8214]| > 2^-7')
            ok(gate(popl, 0.0, b) == 0, 'C: G17 fired with [8214] = 0')
        ok(gate(popl, 0.0, 10) == 1 and gate(shipped, 0.0, 10) == 0, 'C: G15 ([822D] == 10)')
        ok(gate(popl, 1.0, 98) == 0, 'C: [822D] == 98 reads [8268], not [826C]')
        n += 1
    ok(gate(0.3515625 * 0.5, 1.0, 0) == 0, 'C: half a count passes the gate')
    return (f'0x0448F4 at its every-gate-clear baseline ({n} points): shipped table -> [8234] = 0; one count '
            'everywhere -> 1 when byte [822D] is 0 or 95 and |[8214]| > 2^-7 (G17), or when [822D] is 10 (G15)')


# ------------------------------------------------------------------------------------------------
def run_ol(rom, load, rpm, iam):
    e = new_emu(rom)
    e.ram_f32(0xFFFF63F8, load)
    e.ram_f32(0xFFFF6624, rpm)
    e.ram_f32(0xFFFF3234, iam)
    e.ram_u16(0xFFFF79C2, 5)                 # gate word [79C2] >= [79C4] = 0: maps are read
    assert e.call(FN_OL) == 'return'
    return e


def pass_D():
    fills = [data_fill(REC_OL, lambda k=k: k) for k in (1, 64, 255)] + \
            [data_fill(REC_OL, lambda: RNG.randrange(256)) for _ in range(2)]
    cut = struct.unpack_from('>f', ROM, 0x0CC170)[0]
    n1 = n2 = 0
    for _ in range(40):
        load, rpm, iam = rnd(0.1, 2.8), rnd(500, 7800), RNG.choice([1.0, 0.0, rnd(0, 1)])
        w0 = nonstack(run_ol(ROM, load, rpm, iam))
        ok(not any(0xFFFF79E4 <= a < 0xFFFF79E8 for a in w0), 'D1: [79E4] written on the shipped path')
        for fill in fills:
            p = patched(fill)
            ok(nonstack(run_ol(p, load, rpm, iam)) == w0, 'D1: a populated 0x0AD6AC changed a written byte')
            n1 += 1
            pa1 = patched({BYTE_A2: b'\x00'}, p)
            e = run_ol(pa1, load, rpm, iam)
            t2 = lk2(pa1, REC_OL, load, rpm)
            ok(e.read(0xFFFF79E4, 4) == f2b(t2), 'D2: [79E4] is not the lookup of 0x0AD6AC')
            v = lk2(pa1, 0x0AD674, load, rpm) + (1.0 - iam) * t2
            got = e.read_f32(0xFFFF7994)
            if close(v, cut, 1e-4):
                continue                      # at the floor either answer is legitimate
            ok(close(got, 0.0 if cut > v else v), f'D2: [7994] = {got!r}, model {v!r}')
            n2 += 1
    return (f'0x03606C: shipped selectors, populated table: no written byte changes, [79E4] not written ({n1}); '
            f'byte 0x0CBBF2 = 0: [79E4] = lookup, [7994] = 0x0AD674 + (1 - [3234]) * 0x0AD6AC, floored ({n2})')


def main():
    for name, fn in (('A', pass_A), ('B', pass_B), ('C', pass_C), ('D', pass_D)):
        before = NCASE
        print(f'  {name}  {fn()}   [{NCASE - before} checks]')
    print(f'emu_zero_tables_AD6AC_AE664: all passes agree, {NCASE} checks, {time.time() - T0:.0f}s')


if __name__ == '__main__':
    main()
