#!/usr/bin/env python3
"""What the misfire count word [9FA8] does OUTSIDE the misfire monitor: its five readers 0x073A74, 0x074568,
0x08054A, 0x080E92 and 0x081240 (batch 7, cluster 5, the reader side).

    python3 scripts/trace/emu_misfire_count_readers.py           # exit 0, about five minutes

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/misfire_count_readers_trace.txt.

This is NOT a transcription of the five functions (709 instructions): only their use of the count is settled.
The ROM itself is asked, as in emu_dtc_flag_bytes.py.  Each reader has ONE instruction that looks at the count, a
cmp/ge against a calibration word.  For each reader a guided random search finds RAM states in which that
compare is executed; in every such state the function is then run with the count at 0, 1, 2, 399, 400, 1600,
0x7FFF, 0x8000 and 0xFFFE -- every byte it writes must be the same -- and with 0xFFFF, where the writes may move.
Nothing is stubbed: the callees are the decoded getters, the list 0x0582D2 and library routines.

Passes: A static, three bins: the five compares and the two calibration words (both 65535)
        B per reader: states that reach the compare; no count below 65535 changes any write
"""
import hashlib
import json
import os
import random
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

RNG = random.Random(2026121912)
NCASE = 0
T0 = time.time()
A = 0xFFFF0000
COUNT = 0xFFFF9FA8
# entry, arguments, address of the cmp/ge on the count, where its limit word comes from
READERS = (
    (0x073A74, {4: 0x097D3C, 5: 70, 6: 77}, 0x073BB0, 0x0C486C),
    (0x074568, {}, 0x0745E2, 0x0C486C),
    (0x08054A, {}, 0x080614, 0x0C4944),
    (0x080E92, {}, 0x080F7A, 0x0C4944),
    (0x081240, {}, 0x08133C, 0x0C4944),
)
BELOW = (1, 2, 399, 400, 1600, 0x7FFF, 0x8000, 0xFFFE)
FLOATS = (0.0, 1.0, 14.0, 20.0, 50.0, 80.0, 95.0, 600.0, 2000.0, -10.0, 0.5, 1.5)
EXTRA = (0xFFFF36F4, 0xFFFF65F6, 0xFFFFAE08, 0xFFFFAE09, 0xFFFFAE0A)        # read by the getters these call
NEED = 25
# where the search starts: the three gate bytes at 1 and every "verdict awaited" bit of the volatile DTC array
# set (0xFFFFADAC + slot, 90 slots); everything else 0, which leaves the kept DTC arrays clear
SEED = {0xFFFFAE08: 1, 0xFFFFAE09: 1, 0xFFFFAE0A: 1}
SEED.update({0xFFFFADAC + s: 0xFF for s in range(90)})


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def cells_of(entry, end):
    """The RAM cells a reader can depend on: its own literals, and the RAM pointers held in the ROM records
    its literals name."""
    out = set(EXTRA)
    for a in range(entry & ~3, end + 0x120, 4):               # literal pools lie inside and after the function
        v = struct.unpack_from('>I', ROM, a)[0]
        if 0xFFFF2000 <= v < 0xFFFFC000:
            out.add(v)
        elif 0x097000 <= v < 0x09A000:
            for off in range(0, 96, 4):
                p = struct.unpack_from('>I', ROM, v + off)[0]
                if 0xFFFF2000 <= p < 0xFFFFC000:
                    out.add(p)
    out.discard(COUNT)
    return sorted(out)


def mutate(state, cells):
    s = dict(state)
    for _ in range(RNG.choice((1, 1, 2, 3, 5))):
        a = RNG.choice(cells)
        kind = RNG.random()
        if kind < 0.35:
            data = bytes([RNG.choice((0, 1, 1, 2, 3, 0xFF))])
        elif kind < 0.6:
            data = struct.pack('>H', RNG.choice((0, 1, 5, 100, 400, 2000, 0x7FFF, 0xFFFF)))
        else:
            data = struct.pack('>f', RNG.choice(FLOATS))
        for i, byte in enumerate(data):
            s[a + i] = byte
    return s


def run(entry, regs, state, count):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in state.items():
        e.ram[a - E.RAM_LO] = byte
    e.ram[COUNT - E.RAM_LO], e.ram[COUNT + 1 - E.RAM_LO] = count >> 8, count & 0xFF
    ok(e.call(entry, regs=regs) == 'return', f'{entry:#08x} returns')
    writes = {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}
    return writes, e.executed


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x073A74, 0x073CF0), (0x074568, 0x074708), (0x08054A, 0x0807C0), (0x080E44, 0x081340),
                       (0x0C486C, 0x0C486E), (0x0C4944, 0x0C4946), (0x097D3C, 0x097D7C), (0x097F64, 0x097FA4)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    ok(struct.unpack_from('>H', ROM, 0x0C486C)[0] == 0xFFFF and struct.unpack_from('>H', ROM, 0x0C4944)[0] == 0xFFFF,
       'both limit words are 65535')
    # each compare is "cmp/ge limit, count" on two zero-extended words: the limit register is loaded from the
    # calibration word (directly, or through the record 0x097F64 at +52)
    for entry, regs, cmp_at, limit in READERS:
        op = struct.unpack_from('>H', ROM, cmp_at)[0]
        ok(op & 0xF00F == 0x3003, f'{cmp_at:#08x} is a cmp/ge')
    ok(struct.unpack_from('>I', ROM, 0x097F64 + 52)[0] == 0x0C4944, 'record 0x097F64 + 52 points at 0x0C4944')
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    ok(sum(by[e]['insns'] for e, _, _, _ in READERS) == 709, 'the five readers are 709 instructions')
    return by


def pass_b(by):
    report = []
    for entry, regs, cmp_at, limit in READERS:
        end = int(by[entry]['end'], 16)
        cells = cells_of(entry, end)
        pool, reached, best = [dict(SEED)], [], (0, 0)
        for it in range(40000):
            if len(reached) >= NEED:
                break
            s = mutate(RNG.choice(reached[-6:] or pool[-6:]), cells)
            _, ex = run(entry, regs, s, 0)
            inside = [a for a in ex if entry <= a < end]
            depth = (max(inside), len(inside))
            if cmp_at in ex:
                reached.append(s)
            elif depth >= best:
                best = depth
                pool.append(s)
        print(f'  {entry:#08x}: search done, {len(reached)} states after {it} tries', flush=True)
        ok(len(reached) >= NEED, f'{entry:#08x}: the compare at {cmp_at:#08x} was reached in {len(reached)} states')
        moved = 0
        for s in reached:
            base, ex = run(entry, regs, s, 0)
            ok(cmp_at in ex, 'the compare is executed')
            for c in BELOW:
                w, _ = run(entry, regs, s, c)
                ok(w == base, f'{entry:#08x}: a count of {c} changes a write')
            w, _ = run(entry, regs, s, 0xFFFF)
            moved += w != base
        # second search: a state in which the conditions AFTER the compare hold too, so that a saturated count
        # is seen to change the result (not needed for the claim; it shows the test can see an effect)
        tries, checked = 0, len(reached)
        while moved == 0 and tries < 3000:
            tries += 1
            s = mutate(RNG.choice(reached), cells)
            base, ex = run(entry, regs, s, 0)
            if cmp_at not in ex:
                continue
            if run(entry, regs, s, 0xFFFF)[0] != base:
                moved, checked = 1, checked + 1
                for c in BELOW:
                    ok(run(entry, regs, s, c)[0] == base, f'{entry:#08x}: a count of {c} changes a write')
        report.append((entry, cmp_at, limit, checked, moved))
    return report


def main():
    by = pass_a()
    report = pass_b(by)
    for entry, cmp_at, limit, n, moved in report:
        print(f'{entry:#08x}: compare {cmp_at:#08x} against word {limit:#08x}: {n} states checked, no count below '
              f'65535 changes a write; a state where 65535 itself does: {"found" if moved else "not found"}')
    ok(report[1][4] > 0, 'in 0x074568, where the compare is the last condition, a count of 65535 moves the result')
    print(f'emu_misfire_count_readers: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
