#!/usr/bin/env python3
"""Emulation checks for open-holes #11 thread 3: f32 0xFFFF4144 (the logged coolant value) against the cells
0xFFFF6350 / 6354 / 6358 / 635C that the control maps read.

    python3 scripts/trace/emu_coolant_cells.py        # exit 0, about a minute

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/coolant_cells_trace.txt.

Passes
  A   static, three bins: the code of 0x01F6E0, 0x01F870, 0x0297B0 and the event-9 handler is byte-identical;
      the float at 0x01F940 is 70.0.
  B   0x01F6E0 on a full grid of its inputs and memory bytes, every RAM byte it writes compared with a model
      written from the listing (the kept record [217C] against the ROM's own 0x0BDBCC).  Stubbed: only the
      interrupt-mask pair 0x00317C / 0x003190 (the emulator does not model SR writes).
  C   the init stub 0x01F870: four copies of [4144] and one byte.
  D   order inside one event-9 pass: 0x00E576 -> 0x00658C (writes [4144]) -> ... -> 0x04A420 -> 0x01F6E0, with
      nothing in between writing [4144]; then 0x01F6E0 itself stores that value in [6350].
  E   a run: cold start, warm-up past 70, a reading that falls back below 70, engine stopped.
"""
import hashlib
import itertools
import math
import os
import struct
import sys
import time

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

FN, INIT, GETTER, WREC = 0x01F6E0, 0x01F870, 0x0297B0, 0x0BDBCC
T4144, C6350, C6354, C6358, C635C = 0xFFFF4144, 0xFFFF6350, 0xFFFF6354, 0xFFFF6358, 0xFFFF635C
M6360, M6361, M6362, B6363 = 0xFFFF6360, 0xFFFF6361, 0xFFFF6362, 0xFFFF6363
KEPT = 0xFFFF217C
B9705, B72A1, B65F6, B65C2, B65BD, B61F4, B65C0 = (0xFFFF9705, 0xFFFF72A1, 0xFFFF65F6, 0xFFFF65C2,
                                                   0xFFFF65BD, 0xFFFF61F4, 0xFFFF65C0)
SEVENTY = f2b(70.0)


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def new_emu(rom=ROM):
    e = E.Emu(rom)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)          # RAM reads as initialised zero
    e.stub(0x00317C, r0=0)                       # the interrupt-mask pair around 0x0BDBCC's store (SR writes)
    e.stub(0x003190, r0=0)
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


def fbytes(addr, bits):
    return {addr + i: b for i, b in enumerate(struct.pack('>I', bits))}


def kept_bytes(bits):
    """What the ROM's guarded float writer 0x0BDBCC(r4 = record, fr4) leaves in the record."""
    e = new_emu()
    e.FR[4] = bits
    ok(e.call(WREC, regs={4: KEPT}) == 'return', '0x0BDBCC returns')
    return nonstack(e)


def model(s):
    """Every RAM byte 0x01F6E0 writes, from its inputs s (see pass_b for the keys)."""
    out = {}
    t = s['t']                                   # bits of f32 [4144]
    tv = b2f(t)
    fault = s['9705'] != 0                       # 0x0297B0: r0 = 2 when byte [9705] != 0
    if s['65C2'] == 1 and s['6360'] == 0:        # a 0 -> 1 step of [65C2]
        if not fault:
            out.update(fbytes(C6354, t))
            if s['72A1'] != 3:
                out.update(fbytes(C6358, t))
        else:
            out.update(fbytes(C6354, SEVENTY))
            out.update(fbytes(C6358, SEVENTY))
        if s['72A1'] != 3:
            out.update(fbytes(C635C, t))         # the sensor value even with the fault flag set
    out[M6360] = s['65C2']
    if s['65BD'] == 0 and s['6362'] == 1:        # a 1 -> 0 step of [65BD]
        out.update(kept_bytes(SEVENTY if fault else t))
    out[M6362] = s['65BD']
    latch = s['6361']
    if s['65F6'] == 0:
        if not (70.0 > tv):                      # NaN counts as "not below"
            latch = 1
            out[M6361] = 1
    else:
        latch = 0
        out[M6361] = 0
    if fault:
        out.update(fbytes(C6350, SEVENTY))
    elif (s['65C0'] == 1 or s['65F6'] == 1 or latch != 1 or not (70.0 > tv) or (s['61F4'] & 0x80)):
        out.update(fbytes(C6350, t))
    else:
        out.update(fbytes(C6350, SEVENTY))       # warm latch set, reading below 70: 70.0 is used instead
    return out


def run(s):
    e = new_emu()
    e.ram_u32(T4144, s['t'])
    for key, addr in (('9705', B9705), ('72A1', B72A1), ('65F6', B65F6), ('65C2', B65C2), ('65BD', B65BD),
                      ('61F4', B61F4), ('65C0', B65C0), ('6360', M6360), ('6361', M6361), ('6362', M6362)):
        e.ram_u8(addr, s[key])
    for a in (C6350, C6354, C6358, C635C):
        e.ram_u32(a, 0xDEADBEEF)                 # so that "left alone" is visible
    ok(e.call(FN) == 'return', '0x01F6E0 returns')
    return e


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((FN, 0x01F954), (GETTER, GETTER + 0x10), (0x00E576, 0x00E590), (0x04A420, 0x04A442),
                       (0x00658C, 0x00661C)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: code {lo:#08x}..{hi:#08x} differs from 20.19c')
        ok(struct.unpack_from('>I', rom, 0x01F940)[0] == SEVENTY, f'{name}: constant at 0x01F940 is 70.0')
    for flag, want in ((0, 0), (1, 2), (2, 2), (0x80, 2), (0xFF, 2)):
        e = new_emu()
        e.ram_u8(B9705, flag)
        ok(e.call(GETTER) == 'return' and e.R[0] == want, f'getter 0x0297B0 on byte {flag}: r0 = {e.R[0]}')
        ok(not nonstack(e), 'getter writes nothing')


def pass_b():
    temps = [f2b(x) for x in (-40.0, 0.0, 20.0, 69.99, 70.0, 70.01, 90.0, 120.0)] + \
            [0x428BFFFF, 0x428C0001, 0x7FC00000]     # one bit below and above 70.0; a NaN
    grid = itertools.product(
        temps,
        (0, 1, 0x40),          # [9705]
        (0, 3, 1),             # [72A1]
        (0, 1, 2),             # [65F6]
        (0, 1, 2),             # [65C2]
        (0, 1),                # [65BD]
        (0x00, 0x80, 0x7F),    # [61F4]
        (0, 1, 2),             # [65C0]
        (0, 1),                # [6360]
        (0, 1, 2),             # [6361]
        (0, 1),                # [6362]
    )
    n = 0
    for t, f, b72, b65f6, b65c2, b65bd, b61f4, b65c0, m60, m61, m62 in grid:
        n += 1
        if n % 7 and not (b65c2 == 1 and m60 == 0 and n % 2):      # thin the grid; keep the latch moments dense
            continue
        s = {'t': t, '9705': f, '72A1': b72, '65F6': b65f6, '65C2': b65c2, '65BD': b65bd, '61F4': b61f4,
             '65C0': b65c0, '6360': m60, '6361': m61, '6362': m62}
        if math.isnan(b2f(t)) and b65bd == 0 and m62 == 1 and not f:
            continue                                   # 0x0BDBCC's NaN refusal is item 107's, not re-run here
        e = run(s)
        got, want = nonstack(e), model(s)
        ok(got == want, f'{s}: wrote {sorted(hex(a) for a in set(got) ^ set(want))} / '
                        f'{[(hex(a), got.get(a), want.get(a)) for a in sorted(set(got) & set(want)) if got[a] != want[a]]}')


def pass_c():
    for t, b in ((f2b(-40.0), 0), (f2b(20.5), 1), (f2b(88.0), 0), (0x7FC00000, 0xA5)):
        e = new_emu()
        e.ram_u32(T4144, t)
        e.ram_u8(B65F6, b)
        ok(e.call(INIT) == 'return', '0x01F870 returns')
        want = {}
        for a in (C6350, C6354, C6358, C635C):
            want.update(fbytes(a, t))
        want[B6363] = b
        ok(nonstack(e) == want, f'init stub at {t:#010x}: {nonstack(e)}')


def pass_d():
    for word in (0x0000, 0x2000, 0x8000, 0xC000, 0xFFFF):
        e = new_emu()
        e.ram_u16(0xFFFF405E, word)                    # the ADC word
        e.ram_u16(0xFFFF4148, word)                    # the lag state, already settled on it
        ok(e.call(0x00E576, stop_at=(FN,)) == FN, 'event-9 handler reaches 0x01F6E0 (gate byte [8EDC] = 0)')
        w = nonstack(e)
        t = e.read_u32(T4144)
        ok(all(w.get(T4144 + i) == b for i, b in enumerate(struct.pack('>I', t))), '[4144] written in this pass')
        ok(not any(C6350 <= a < C6350 + 16 for a in w), 'nothing wrote [6350..635F] before 0x01F6E0')
        ok(e.pr == 0x04A5BA, 'entered from the jsr at 0x04A5B6, the first call of 0x04A420 on gate 0')
        # finish 0x01F6E0 only (stop at its return address)
        ret = e.pr
        while e.pc != ret:
            e.step()
        ok(e.read_u32(C6350) == t, f'[6350] = [4144] = {b2f(t)} in the same pass')
    e = new_emu()
    e.ram_u8(0xFFFF8EDC, 1)
    ok(e.call(0x00E576, stop_at=(FN,)) == 'return', 'gate byte [8EDC] = 1: 0x01F6E0 is not called')


def pass_e():
    """Engine stopped at 20 C -> running, warming to 90 -> reading falls to 60 -> stopped."""
    e = new_emu()
    script = [   # ([65F6], temperature, expected [6350], expected latch)
        (1, 20.0, 20.0, 0), (0, 20.0, 20.0, 0), (0, 50.0, 50.0, 0), (0, 69.9, 69.9, 0), (0, 70.0, 70.0, 1),
        (0, 90.0, 90.0, 1), (0, 71.0, 71.0, 1), (0, 69.9, 70.0, 1), (0, 60.0, 70.0, 1), (0, -40.0, 70.0, 1),
        (0, 80.0, 80.0, 1), (0, 65.0, 70.0, 1), (1, 65.0, 65.0, 0), (0, 65.0, 65.0, 0), (0, 72.0, 72.0, 1),
    ]
    for stopped, temp, want, latch in script:
        e.ram_f32(T4144, temp)
        e.ram_u8(B65F6, stopped)
        ok(e.call(FN) == 'return', 'returns')
        ok(e.read_u32(C6350) == f2b(want), f'[65F6]={stopped} sensor {temp}: [6350] = {e.read_f32(C6350)}, want {want}')
        ok(e.read_u8(M6361) == latch, f'latch after sensor {temp}: {e.read_u8(M6361)}')
    # the two bytes that switch the floor off
    for addr, val in ((B65C0, 1), (B61F4, 0x80)):
        e.ram_u8(B65F6, 0)
        e.ram_f32(T4144, 90.0)
        e.call(FN)
        e.ram_u8(addr, val)
        e.ram_f32(T4144, 60.0)
        e.call(FN)
        ok(e.read_u32(C6350) == f2b(60.0) and e.read_u8(M6361) == 1, f'byte {addr:#x} = {val}: reading passes')
        e.ram_u8(addr, 0)
        e.call(FN)
        ok(e.read_u32(C6350) == SEVENTY, 'and is replaced again once the byte is clear')


def main():
    pass_a()
    pass_b()
    pass_c()
    pass_d()
    pass_e()
    print(f'emu_coolant_cells: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
