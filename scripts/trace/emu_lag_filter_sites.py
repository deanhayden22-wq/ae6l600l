#!/usr/bin/env python3
"""Emulation checks for open-holes #11 thread 2: the integer lag 0x0BEA6C at each of its 11 call sites.

    python3 scripts/trace/emu_lag_filter_sites.py            # exit 0, a few seconds
    python3 scripts/trace/emu_lag_filter_sites.py --table    # also print the per-site settle table

SINGLE READER, 2026-12-19.  The helper itself was decoded and emulated by the function programme
(disassembly/analysis/helpers_wrap_trace.txt, contract 24 and audit note A9, corrections item 107):

    r0 = A + trunc((1 - (r6 & 0xFFFF) / 256) * (B - A))         trunc toward zero, single precision

A9 said the 1/65536 reading in three older files is wrong by 256 and left open "which calibration words reach
r6 at each call site".  This script settles that from bytes and runs every site.

Passes
  A   static, three bins (stock, 20.19c, 20.19e): the constant at 0x0BEA94 is 0x3B800000 = 2^-8; the literal
      0x000BEA6C occurs in exactly 10 pool words (11 call sites, two share a pool word); each coefficient
      address and its value; the code of every caller is byte-identical in the three bins.
  B   the helper: emulated against the exact integer model  A + tz((256 - k) * (B - A) / 256)  on a grid of
      16-bit operands for k = 0 .. 256 (exact in float32 for k <= 256: |256 - k| * |B - A| < 2^24).
  C   the nine channel functions, run as the ROM runs them (seed entry once, then N passes of the function):
      at the jsr, r4 = the raw word, r5 = the state word, r6 = the coefficient word; the state after every
      pass equals the model; the float output is the function's own scaling of the state.
  D   the two sites that keep their state in the guarded kept-RAM long 0xFFFF2218 (0x022400 in 0x022292,
      0x022518 in 0x0224DA): registers at the jsr.
  E   settle counts from the model (validated in C), per coefficient value actually in the ROM.

What is NOT established here: which physical sensor each raw word [0xFFFF4024 + 2n] carries (the outputs
whose scaling a definition names are marked), and the conditions under which 0x022292 reaches its call.
A "tick" is one entry of vector 192 (startup_order_trace.txt: 1.000 ms if Pphi = 20 MHz; Pphi is not in the ROM).
"""
import hashlib
import os
import struct
import sys
import time
from fractions import Fraction

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E            # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()   # rebuilt in place; not pinned
BINS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', R19E))

f2b, b2f = E.f2b, E.b2f
NCASE = 0
T0 = time.time()
LAG = 0x0BEA6C
VOLT = 0x38A00000            # 5 / 65536, the float every channel multiplies its word by


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def u16(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


def u32(rom, a):
    return struct.unpack_from('>I', rom, a)[0]


def fl(rom, a):
    return struct.unpack_from('>f', rom, a)[0]


def find_all(rom, val):
    pat, out = struct.pack('>I', val), []
    i = rom.find(pat)
    while i >= 0:
        if i % 4 == 0:
            out.append(i)
        i = rom.find(pat, i + 1)
    return out


def new_emu(rom=ROM):
    e = E.Emu(rom)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)          # RAM reads as initialised zero
    return e


def tz(num, den):
    """num / den truncated toward zero (den > 0)."""
    q = abs(num) // den
    return q if num >= 0 else -q


def model(a, b, k):
    """The helper for 16-bit operands and k <= 256: exact, see pass B."""
    return a + tz((256 - k) * (b - a), 256)


# ---- the sites -----------------------------------------------------------------------------------------
# jsr, function, seed entry, raw word(s), state word(s), coefficient address, period in ticks, caller, output
CH = [
    (0x00570E, 0x0056F4, 0x0056EC, (0xFFFF402E,), (0xFFFF410C,), 0x0C00BA, 4, 'task 8 body 0x00E3B2',
     ('lin', 0xFFFF4108, 0x0C00BC, 0x0C00C0)),
    (0x0057B2, 0x005798, 0x005790, (0xFFFF405C,), (0xFFFF4114,), 0x0AF92C, 32, 'event-7 handler 0x00E54E',
     ('lin', 0xFFFF4110, 0x0C0084, 0x0C0088)),
    (0x00599A, 0x005980, 0x005978, (0xFFFF4060,), (0xFFFF412C,), 0x0AF930, 128, 'event-9 handler 0x00E576',
     ('rec', 0xFFFF4128, 0x0AF480)),
    (0x005A38, 0x005A20, 0x005A18, (0xFFFF402C,), (0xFFFF4134,), 0x0C009C, 4, 'task 8 body 0x00E3B2',
     ('ratio', 0xFFFF4130, 0x0C0098)),
    (0x0065A6, 0x00658C, 0x006584, (0xFFFF405E,), (0xFFFF4148,), 0x0AF92E, 128, 'event-9 handler 0x00E576',
     ('rec', 0xFFFF4144, 0x0AF474)),
    (0x008146, 0x00812C, 0x008124, (0xFFFF4032,), (0xFFFF41E4,), 0x0C0104, 64, 'event-8 handler 0x00E55C',
     ('lin2', 0xFFFF41E0, 0x0C00B4, 0x0C00B0)),
    (0x0081E2, 0x0081C8, 0x0081C0, (0xFFFF4058,), (0xFFFF41EC,), 0x0AF932, 128, 'event-9 handler 0x00E576',
     ('rec', 0xFFFF41E8, 0x0AF48C)),
    (0x00A5B6, 0x00A59C, 0x00A594, (0xFFFF4040,), (0xFFFF4300,), 0x0C00B8, 1, 'task 7 body 0x00E2FC',
     ('lin', 0xFFFF42FC, 0x0D8ADC, 0x0D8AD8)),
    (0x00D544, 0x00D4FC, 0x00D4EC, (0xFFFF403A, 0xFFFF4046), (0xFFFF44B0, 0xFFFF44B2), 0x0D8A68, 64,
     'event-8 handler 0x00E55C', ('pair', 0xFFFF44A8, 0xFFFF8DD8, 0xFFFF8DD0)),
]
KEPT = [   # jsr, function, coefficient address, period, reached from
    (0x022400, 0x022292, 0x0C3058, 32, '0x049CF0 through 0x021F34'),
    (0x022518, 0x0224DA, 0x0C3058, 32, '0x049CF0 through 0x021F66'),
]
POOLS = [0x005770, 0x005814, 0x0059F8, 0x005A70, 0x006604, 0x0081A4, 0x008244, 0x00A618, 0x00D634, 0x0225C4]
KVAL = {0x0C00BA: 256, 0x0AF92C: 1, 0x0AF930: 64, 0x0C009C: 256, 0x0AF92E: 64, 0x0C0104: 16, 0x0AF932: 64,
        0x0C00B8: 256, 0x0D8A68: 64, 0x0C3058: 1}
# code extents that must not differ between the bins (seed entry .. last pool word of each caller)
CODE = [(0x0056EC, 0x005788), (0x005790, 0x00582C), (0x005978, 0x005A10), (0x005A18, 0x005A80),
        (0x006584, 0x00661C), (0x008124, 0x0081B8), (0x0081C0, 0x008258), (0x00A594, 0x00A630),
        (0x00D4EC, 0x00D644), (0x022292, 0x022604), (LAG, 0x0BEA98),
        (0x00E2FC, 0x00E694)]


def pass_a():
    for name, rom in BINS:
        ok(u32(rom, 0x0BEA94) == 0x3B800000, f'{name}: constant at 0x0BEA94')
        ok(fl(rom, 0x0BEA94) == 2.0 ** -8, f'{name}: 0x3B800000 is 2^-8')
        ok(find_all(rom, LAG) == POOLS, f'{name}: pool words holding 0x000BEA6C: {find_all(rom, LAG)}')
        for a, k in KVAL.items():
            ok(u16(rom, a) == k, f'{name}: coefficient word at {a:#08x} = {u16(rom, a)}')
        for lo, hi in CODE:
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: code {lo:#08x}..{hi:#08x} differs from 20.19c')
    ok(u32(ROM, 0x005774) == VOLT and abs(b2f(VOLT) - 5 / 65536) < 1e-12, 'volts-per-count constant')


def pass_b():
    e = new_emu()
    edge = [0, 1, 2, 255, 256, 257, 0x7FFF, 0x8000, 0x8001, 0xFFFE, 0xFFFF, 13107, 100, 40000, 51234]
    for k in list(range(0, 257)):
        pts = edge if k in (0, 1, 2, 15, 16, 17, 63, 64, 65, 127, 128, 255, 256) else edge[::4]
        for a in pts:
            for b in pts:
                ok(e.call(LAG, regs={4: a, 5: b, 6: k}) == 'return', 'helper returns')
                want = model(a, b, k)
                ok(E.s32(e.R[0]) == want, f'helper A={a} B={b} k={k}: {E.s32(e.R[0])} != {want}')
                ok(min(a, b) <= want <= max(a, b), 'result lies between the operands for k <= 256')
    # only the low 16 bits of r6 count
    ok(e.call(LAG, regs={4: 100, 5: 0, 6: 0x10040}) == 'return' and e.R[0] == model(100, 0, 0x40), 'r6 & 0xFFFF')


def at_jsr(e, entry, jsr, pre=None):
    """Run entry until the helper is entered; return (r4, r5, r6) as the helper receives them."""
    if pre:
        pre(e)
    ok(e.call(entry, stop_at=(LAG,)) == LAG, f'{entry:#08x} reaches the helper')
    ok(e.pr == jsr + 4, f'helper entered from {jsr:#08x} (pr {e.pr:#08x})')
    return e.R[4], e.R[5], e.R[6]


def lookup(rec, x_bits):
    e = E.Emu(ROM)
    e.FR[4] = x_bits
    ok(e.call(0x0BE830, regs={4: rec}) == 'return', 'typed 1-D lookup returns')
    return e.FR[0]


def close(a, b, rel=2e-6, ab=1e-4):
    return abs(a - b) <= max(ab, rel * max(abs(a), abs(b)))


def out_check(e, out, st):
    """The float each channel stores, from the state word(s) st."""
    v = b2f(VOLT)
    kind = out[0]
    if kind == 'lin':                       # [out] = cal[off] + (v * word) * cal[mul]
        _, dst, off, mul = out
        ok(close(e.read_f32(dst), fl(ROM, off) + v * st[0] * fl(ROM, mul)), f'[{dst:#x}] linear')
    elif kind == 'lin2':                    # [out] = cal[off] + (word * cal[mul]) * v
        _, dst, off, mul = out
        ok(close(e.read_f32(dst), fl(ROM, off) + st[0] * fl(ROM, mul) * v), f'[{dst:#x}] linear')
    elif kind == 'ratio':                   # [out] = (word / 65536) * cal[mul]
        _, dst, mul = out
        ok(close(e.read_f32(dst), st[0] / 65536.0 * fl(ROM, mul)), f'[{dst:#x}] ratio')
    elif kind == 'rec':                     # [out] = record(v * word), the ROM's own lookup
        _, dst, rec = out
        x = E.rz_bits(Fraction(st[0]) * Fraction(b2f(VOLT))) if st[0] else 0     # 0x0BE598: 0.0 + v * word, one fmac
        ok(e.read_u32(dst) == lookup(rec, x), f'[{dst:#x}] != record {rec:#08x} at {st[0]} counts')
    elif kind == 'pair':                    # [out + 4i] = max(0, [off + 4i] + (v * word_i) * [mul + 4i])
        _, dst, off, mul = out
        for i in range(2):
            want = e.read_f32(off + 4 * i) + v * st[i] * e.read_f32(mul + 4 * i)
            ok(close(e.read_f32(dst + 4 * i), max(0.0, want)), f'[{dst + 4 * i:#x}] pair')


def pass_c():
    steps = [(0, 0xFFFF), (0xFFFF, 0), (20000, 33107), (33107, 20000), (30000, 30100), (30100, 30000), (512, 513)]
    for jsr, fn, seed, raws, states, kaddr, _period, _who, out in CH:
        k = u16(ROM, kaddr)
        for start, new in steps:
            e = new_emu()
            if out[0] == 'pair':            # the two per-channel floats this function reads from RAM
                for i, (o, m) in enumerate(((-12.5, 30.0), (4.0, -1.0))):
                    e.ram_f32(out[2] + 4 * i, o)
                    e.ram_f32(out[3] + 4 * i, m)
            for i, r in enumerate(raws):
                e.ram_u16(r, (start + 7 * i) & 0xFFFF)
            ok(e.call(seed) == 'return', f'seed {seed:#08x} returns')
            st = [e.read_u16(s) for s in states]
            ok(st == [(start + 7 * i) & 0xFFFF for i in range(len(raws))], f'seed {seed:#08x}: state = raw word')
            out_check(e, out, st)
            for i, r in enumerate(raws):
                e.ram_u16(r, (new + 11 * i) & 0xFFFF)
            # registers at the jsr on the first pass after the step
            e2 = new_emu()
            e2.ram[:] = e.ram
            r4, r5, r6 = at_jsr(e2, fn, jsr)
            ok((r4, r5, r6) == (new & 0xFFFF, st[0], k), f'{jsr:#08x}: r4 = raw, r5 = state, r6 = k: {(r4, r5, r6)}')
            for _n in range(40 if k != 1 else 300):
                ok(e.call(fn) == 'return', f'{fn:#08x} returns')
                st = [model((new + 11 * i) & 0xFFFF, s, k) for i, s in enumerate(st)]
                got = [e.read_u16(s) for s in states]
                ok(got == st, f'{fn:#08x} pass {_n}: state {got} != model {st}')
                out_check(e, out, st)
            if k == 256:
                ok(st[0] == new & 0xFFFF, 'k = 256: the state IS the new sample after one pass')


def pass_d():
    # 0x0224DA is straight-line up to its call
    for raw, state in ((0x1234, 0x9000), (0xFFFF, 0), (0, 0xFFFF), (0x8000, 0x8000)):
        e = new_emu()
        e.ram_u16(0xFFFF402E, raw)                  # word [0xFFFF4024 + 10]
        e.ram_u16(0xFFFF2218, state)                # upper word of the kept long
        r4, r5, r6 = at_jsr(e, 0x0224DA, 0x022518)
        ok((r4, r5, r6) == (raw, state, 1), f'0x022518: {(r4, r5, r6)}')
        ok(e.read_u16(0xFFFF6584) == raw, 'word [6584] = word [402E]')
        # 0x022292: the fragment 0x0223EA .. 0x022400 (its entry conditions are not decoded here)
        e = new_emu()
        e.ram_u16(0xFFFF402E, raw)
        e.gbr = 0xFFFF6578
        sp = E.STACK_TOP - 0x80
        e.write(sp, 2, state)                       # 0222B6 / 0222B8: word @r15 = word [2218]
        ok(e.call(0x0223EA, regs={15: sp}, stop_at=(LAG,)) == LAG and e.pr == 0x022404, '0x022400 reached')
        ok((e.R[4], e.R[5], e.R[6]) == (raw, state, 1), f'0x022400: {(e.R[4], e.R[5], e.R[6])}')
    ok(ROM[0x0222B6:0x0222BA] == bytes.fromhex('62712F21'), '0222B6 mov.w @r7,r2 / 0222B8 mov.w r2,@r15')
    ok(u32(ROM, 0x022390) == 0xFFFF2218, 'r7 = 0xFFFF2218 at 0222AA')


def settle(k, d):
    """Calls until the error first falls to <= 36.8 %, <= 1 % and 0 of a step of d counts."""
    e, n, t63, t99 = d, 0, None, None
    while e:
        e = tz((256 - k) * e, 256)
        n += 1
        if t63 is None and e <= 0.368 * d:
            t63 = n
        if t99 is None and e <= 0.01 * d:
            t99 = n
    return t63, t99, n


def pass_e(show):
    want = {      # (k, step): (calls to 36.8 %, to 1 %, to zero error)
        (256, 13107): (1, 1, 1), (64, 13107): (4, 16, 31), (16, 13107): (16, 71, 114), (1, 13107): (252, 1025, 1156),
        (256, 65535): (1, 1, 1), (64, 65535): (4, 17, 37), (16, 65535): (16, 72, 139), (1, 65535): (255, 1134, 1565),
    }
    for (k, d), w in want.items():
        ok(settle(k, d) == w, f'settle k={k} step={d}: {settle(k, d)} != {w}')
    # k = 1: one count per call once the error is 256 counts or less
    for d in (1, 2, 100, 256):
        ok(settle(1, d)[2] == d, f'k = 1, {d} counts: {settle(1, d)[2]} calls')
    if not show:
        return
    print('\nPer-site settle table (a step of 1.000 V = 13107 counts; ticks = calls x period):')
    print('  jsr       function  raw word(s)          state      k addr      k    weight  period  63 %    99 %    exact')
    rows = [(j, f, r, s, ka, p) for j, f, _sd, r, s, ka, p, _w, _o in CH] + \
           [(j, f, (0xFFFF402E,), (0xFFFF2218,), ka, p) for j, f, ka, p, _w in KEPT]
    for j, f, r, s, ka, p in rows:
        k = u16(ROM, ka)
        a, b, c = settle(k, 13107)
        print(f'  {j:#08x}  {f:#08x}  {"/".join(f"{x & 0xFFFF:04X}" for x in r):<19}  '
              f'{"/".join(f"{x & 0xFFFF:04X}" for x in s):<9}  {ka:#08x}  {k:>3}  {k / 256:<6.4g}  {p:>4}    '
              f'{a * p:<6}  {b * p:<6}  {c * p}')


def main():
    show = '--table' in sys.argv
    pass_a()
    pass_b()
    pass_c()
    pass_d()
    pass_e(show)
    print(f'emu_lag_filter_sites: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
