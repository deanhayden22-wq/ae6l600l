#!/usr/bin/env python3
"""Emulation checks for disassembly/analysis/dtc_flag_bytes_trace.txt
(open-holes #8: the "diag_check_Pxxxx" flag readers; which DTC records set each flag byte of 0x028210).

    python scripts/trace/emu_dtc_flag_bytes.py          # about 20 s

SINGLE READER, 2026-12-18.  No second blind reader and no audit pass.

0x028210 (2,541 instructions, GBR 0xFFFF9704, caller 0x04A03E) rewrites the 33 bytes [9704..9724] on every call.
This script does not model its code.  It asks the ROM, in scripts/sh2e_emu.py, which DTC status bits move which
byte: one bit at a time, then every bit EXCEPT the ones found (so a dependence that needs two bits would show).

Status bits.  A DTC record is 20 bytes at 0x09A834 + 20 * k: byte +2 a slot number, byte +3 a mask, +4..+5 the code.
0x028210 tests  byte [0xFFFFAD52 + slot] & mask  ("array A") and  byte [0xFFFF3836 + 2 * slot] & mask  ("array B",
the kept value:~value words whose high byte 0x09ED90 sets and 0x09EDEC clears -- afl_other_readers_trace.txt).

Passes
  A   static: 195 records; the 35 flag stores of 0x028210 (gbr +0..+32) and nothing else written; code, record
      table and getters byte-identical in stock, 20.19c and the 20.19e on main.
  B   the map, with byte [AD44] = 1 and byte [36F4] = 0: for every record and both arrays, the flags that change
      are exactly EXPECT; with all listed records clear and every other bit of both arrays set, nothing moves;
      with every bit set every flag but [9718] is 1; flags are only ever 0 or 1.
  C   the gate: which flags still respond with [AD44] = 0 (five), and with [AD44] = 0 but byte [36F4] = 0xFF or
      0xA5 (29).  0x0582AC (r0 = 0 / 1 / 2 for [36F4] = 0 / 0xFF / 0xA5, else 0) and 0x058524 (r0 = byte [AD44]).
  D   [9718] = 1 exactly when one of [9715] [9716] [9719] is 1 in the same call and (byte [647E] == 1 or
      byte [6480] == 1).
  E   the 33 getters: r0 = 2 when the byte is non-zero, else 0; nothing written.
  F   the 32 "diag_check_Pxxxx" names those getters carried on main 6c8d5d0 (frozen below): how many of the
      P-numbers are among the codes that set the byte.

Reference bin 20.19c and stock are md5-pinned; 20.19e is compared by range.
"""
import hashlib
import json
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
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()

FN, FN_END = 0x028210, 0x029750
TABLE, TABLE_END = 0x09A834, 0x09B770
NREC = (TABLE_END - TABLE) // 20
ARR_A, ARR_B = 0xFFFFAD52, 0xFFFF3836
F0, NF = 0xFFFF9704, 33
NCASE = 0
T0 = time.time()

# flag byte -> (records tested in array A, records tested in array B)
EXPECT = {
    0x9704: ((), (5, 194)),
    0x9705: ((), (10, 11, 12, 176)),
    0x9706: ((), (45, 46, 47)),
    0x9707: ((), (52, 53, 59)),
    0x9708: ((42, 43, 49, 51, 61), ()),
    0x9709: ((42, 43, 49, 51, 61, 62, 149, 150, 151, 152, 173, 174, 194), ()),
    0x970A: ((), (42, 43, 49, 51, 61, 62, 149, 150, 151, 152, 173, 174, 194)),
    0x970B: ((), (28, 32)),
    0x970C: ((), (27, 31)),
    0x970D: ((), (18, 19)),
    0x970E: ((), (6, 7, 194)),
    0x970F: ((), (0, 1, 194)),
    0x9710: ((), (39, 40)),
    0x9711: ((26, 41, 44, 48, 50, 114, 162, 163, 164, 165), ()),
    0x9712: ((), (26, 41, 44, 48, 50, 114, 162, 163, 164, 165)),
    0x9713: ((110, 111, 112), (107, 191)),
    0x9714: ((), (3, 4, 60)),
    0x9715: ((103, 104, 105, 106), ()),
    0x9716: ((95, 97), ()),
    0x9717: ((94, 96), ()),
    0x9718: ((), ()),
    0x9719: ((), (99, 100, 101, 102)),
    0x971A: ((), (55, 56, 57)),
    0x971B: ((20, 21, 80, 81, 87, 88, 89, 90, 116, 117, 186, 187, 194), ()),
    0x971C: ((), (134, 135, 136, 137, 138, 139, 140, 194)),
    0x971D: ((), (16, 17)),
    0x971E: ((), (172,)),
    0x971F: ((), (80, 81, 186, 187, 194)),
    0x9720: ((108, 109, 110, 111, 112, 113, 115, 118, 119, 120, 121, 122, 123, 124, 192), (107, 191)),
    0x9721: ((110, 111, 112), (107, 191)),
    0x9722: ((), (16,)),
    0x9723: ((), (147, 148, 156)),
    0x9724: ((145, 153, 154, 160), ()),
}
UNGATED = {0x9708, 0x9709, 0x971F, 0x9723, 0x9724}          # respond with [AD44] = 0 and [36F4] = 0
NEED_AD44 = {0x9713, 0x9720, 0x9721}                         # do not respond through [36F4] = 0xFF / 0xA5
GETTER = {
    0x9704: 0x0297A0, 0x9705: 0x0297B0, 0x9706: 0x0297C0, 0x9707: 0x0297D0, 0x9708: 0x0297E0, 0x9709: 0x0297F4,
    0x970A: 0x029808, 0x970B: 0x029828, 0x970C: 0x029838, 0x970D: 0x029848, 0x970E: 0x029858, 0x970F: 0x029868,
    0x9710: 0x029878, 0x9711: 0x029888, 0x9712: 0x02989C, 0x9713: 0x0298B4, 0x9714: 0x0298C8, 0x9715: 0x0298D8,
    0x9716: 0x0298E8, 0x9717: 0x02995C, 0x9718: 0x02997C, 0x9719: 0x02996C, 0x971A: 0x02998C, 0x971B: 0x02999C,
    0x971C: 0x0299BC, 0x971D: 0x0299AC, 0x971E: 0x0299CC, 0x971F: 0x0299DC, 0x9720: 0x0299F0, 0x9721: 0x029A00,
    0x9722: 0x029A18, 0x9723: 0x029A30, 0x9724: 0x029A40,
}
# "diag_check_Pxxxx" names in disassembly/ghidra/ImportAE5L600L.java on main 6c8d5d0 (2026-12-18), by getter
OLD_P = {
    0x0297A0: 0x0031, 0x0297B0: 0x0032, 0x0297C0: 0x0037, 0x0297D0: 0x0038, 0x0297E0: 0x0068, 0x0297F4: 0x0101,
    0x029808: 0x0102, 0x029828: 0x0103, 0x029838: 0x0107, 0x029848: 0x0107, 0x029858: 0x0108, 0x029868: 0x0111,
    0x029878: 0x0113, 0x029888: 0x0116, 0x02989C: 0x0118, 0x0298B4: 0x0122, 0x0298C8: 0x0123, 0x0298D8: 0x0125,
    0x0298E8: 0x0126, 0x02995C: 0x0128, 0x02997C: 0x0131, 0x02996C: 0x0132, 0x02998C: 0x0133, 0x0299BC: 0x0137,
    0x0299AC: 0x0138, 0x0299CC: 0x0171, 0x0299DC: 0x0141, 0x0299F0: 0x0171, 0x029A00: 0x0172, 0x029A18: 0x0222,
    0x029A30: 0x0223, 0x029A40: 0x0230,
}


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def rec(k, rom=ROM):
    b = rom[TABLE + 20 * k: TABLE + 20 * k + 20]
    return b[2], b[3], struct.unpack_from('>H', b, 4)[0]


def new_emu():
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    return e


def run(a=(), b=(), ad44=1, b36f4=0, extra=()):
    e = new_emu()
    for k in a:
        slot, mask, _ = rec(k)
        e.ram[ARR_A + slot - E.RAM_LO] |= mask
    for k in b:
        slot, mask, _ = rec(k)
        e.ram[ARR_B + 2 * slot - E.RAM_LO] |= mask
    e.ram[0xFFFFAD44 - E.RAM_LO] = ad44
    e.ram[0xFFFF36F4 - E.RAM_LO] = b36f4
    for adr, v in extra:
        e.ram[adr - E.RAM_LO] = v
    assert e.call(FN, max_steps=400000) == 'return'
    return bytes(e.ram[F0 - E.RAM_LO: F0 - E.RAM_LO + NF]), e


def responders(**kw):
    """{flag: (A records, B records)} whose single status bit changes the flag."""
    base, _ = run(**kw)
    got = {f: (set(), set()) for f in EXPECT}
    for k in range(NREC):
        fa, _ = run(a=[k], **kw)
        fb, _ = run(b=[k], **kw)
        for i in range(NF):
            if fa[i] != base[i]:
                got[0x9704 + i][0].add(k)
            if fb[i] != base[i]:
                got[0x9704 + i][1].add(k)
    return base, got


def pass_A():
    ok(NREC == 195 and (TABLE_END - TABLE) % 20 == 0, 'record count')
    for name, rom in (('stock', STOCK), ('20.19e', R19E)):
        ok(rom[FN:FN_END] == ROM[FN:FN_END], f'{name}: 0x028210 differs')
        ok(rom[TABLE:TABLE_END] == ROM[TABLE:TABLE_END], f'{name}: DTC record table differs')
        ok(rom[0x029750:0x029A50] == ROM[0x029750:0x029A50], f'{name}: getters differ')
    ok(len({(rec(k)[0], rec(k)[1]) for k in range(NREC)}) == NREC, 'two records share slot and mask')
    # every "mov.b r0,@(d,gbr)" (C0dd) the emulator executes writes one of the 33 flags and nothing else
    seen = set()
    for kw in ({}, {'ad44': 0}, {'a': range(NREC), 'b': range(NREC)}):
        _, e = run(**kw)
        w = {adr for adr in e.writes if not (E.STACK_TOP - 0x800 <= adr < E.STACK_TOP)}
        ok(w == set(range(F0, F0 + NF)), 'written set is not [9704..9724]')
        seen |= {pc for pc in e.executed if FN <= pc < FN_END and ROM[pc] == 0xC0}
    disp = sorted(ROM[pc + 1] for pc in seen)
    ok(sorted(set(disp)) == list(range(NF)), 'a flag has no store')
    ok(len(disp) == 35 and disp.count(24) == 2 and disp.count(28) == 2, 'store count')
    return f'{NREC} records; 35 stores to gbr +0..+32 and nothing else written; code and tables identical in 3 bins'


def pass_B():
    base, got = responders()
    ok(base == bytes(NF), 'flags are not all 0 with no status bit set')
    for f, (ea, eb) in EXPECT.items():
        ok(got[f] == (set(ea), set(eb)), f'[{f:04X}]: {sorted(got[f][0])} / {sorted(got[f][1])}')
    allk = set(range(NREC))
    for f, (ea, eb) in EXPECT.items():
        fl, _ = run(a=sorted(allk - set(ea)), b=sorted(allk - set(eb)))
        ok(fl[f - 0x9704] == 0, f'[{f:04X}] moves with none of its records set')
    full, _ = run(a=sorted(allk), b=sorted(allk))
    ok(all(full[i] == (0 if 0x9704 + i == 0x9718 else 1) for i in range(NF)), 'all bits set')
    n = sum(len(a) + len(b) for a, b in EXPECT.values())
    return f'map of {n} (flag, record) pairs reproduced bit by bit; complement test: nothing else moves a flag'


def pass_C():
    _, got0 = responders(ad44=0)
    ok({f for f, (a, b) in got0.items() if a or b} == UNGATED, 'ungated set')
    for f in UNGATED:
        ok(got0[f] == (set(EXPECT[f][0]), set(EXPECT[f][1])), f'[{f:04X}] ungated records')
    for v in (0xFF, 0xA5):
        _, g = responders(ad44=0, b36f4=v)
        want = {f for f, (a, b) in EXPECT.items() if (a or b) and f not in NEED_AD44}
        ok({f for f, (a, b) in g.items() if a or b} == want, f'[36F4] = {v:#x} set')
        for f in want:
            ok(g[f] == (set(EXPECT[f][0]), set(EXPECT[f][1])), f'[{f:04X}] with [36F4] = {v:#x}')
    for v, want in ((0, 0), (0xFF, 1), (0xA5, 2), (1, 0), (0x5A, 0)):
        e = new_emu()
        e.ram[0xFFFF36F4 - E.RAM_LO] = v
        assert e.call(0x0582AC) == 'return'
        ok(e.R[0] == want, '0x0582AC')
    for v in (0, 1, 2, 0x7F):
        e = new_emu()
        e.ram[0xFFFFAD44 - E.RAM_LO] = v
        assert e.call(0x058524) == 'return'
        ok(e.R[0] & 0xFF == v, '0x058524')
    return ('[AD44] = 0: only [9708] [9709] [971F] [9723] [9724] respond; [36F4] = 0xFF / 0xA5 opens all but '
            '[9713] [9720] [9721]')


def pass_D():
    n = 0
    for bits in ((), (('a', 103),), (('a', 95),), (('b', 99),), (('a', 103), ('b', 99)), (('a', 94),), (('b', 55),)):
        a = [k for w, k in bits if w == 'a']
        b = [k for w, k in bits if w == 'b']
        for v1 in (0, 1, 2):
            for v2 in (0, 1, 2):
                fl, _ = run(a=a, b=b, extra=((0xFFFF647E, v1), (0xFFFF6480, v2)))
                anyf = fl[0x11] == 1 or fl[0x12] == 1 or fl[0x15] == 1
                ok(fl[0x14] == (1 if anyf and (v1 == 1 or v2 == 1) else 0), f'[9718] {bits} {v1} {v2}')
                n += 1
    return f'[9718] = ([9715] or [9716] or [9719]) and ([647E] == 1 or [6480] == 1)   ({n} cases)'


def pass_E():
    for f, g in GETTER.items():
        for v in (0, 1, 2, 0x80, 0xFF):
            e = new_emu()
            e.ram[0xFFFF0000 + f - E.RAM_LO] = v
            assert e.call(g, max_steps=200) == 'return'
            ok(e.R[0] == (2 if v else 0), f'getter {g:#x}')
            ok(not [a for a in e.writes if not (E.STACK_TOP - 0x800 <= a < E.STACK_TOP)], 'getter writes')
    return '33 getters: r0 = 2 when its byte is non-zero, else 0'


def pass_F():
    hit = 0
    for g, p in OLD_P.items():
        f = next(b for b, gg in GETTER.items() if gg == g)
        codes = {rec(k)[2] for k in EXPECT[f][0] + EXPECT[f][1]}
        hit += p in codes
    ok(len(OLD_P) == 32 and hit == 0, f'{hit} of the old P-numbers are in the feeding set')
    return 'none of the 32 old "diag_check_Pxxxx" numbers is a code that sets its byte'


def main():
    for name, fn in (('A', pass_A), ('B', pass_B), ('C', pass_C), ('D', pass_D), ('E', pass_E), ('F', pass_F)):
        before = NCASE
        print(f'  {name}  {fn()}   [{NCASE - before} checks]')
    print(f'emu_dtc_flag_bytes: all passes agree, {NCASE} checks, {time.time() - T0:.0f}s')


if __name__ == '__main__':
    main()
