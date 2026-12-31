#!/usr/bin/env python3
"""Row 269: network chip set-up 0x005C84 and the kernel helpers 0x0038F4 (task in start mode) and 0x003B2A (block copy)."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_start_list as SL
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)


def setup(rom, ch, table, n, repeats=None, broken=None):
    """returns (slots set up, slots tested, result byte)"""
    if repeats is not None: rom = rom[:0xC00F4] + bytes([repeats]) + rom[0xC00F5:]
    e = mk(rom); SL.Hw().attach(e); slots = []; tested = []; pat = {}
    e.write(A(0x5B6C), 1, 0); e.write(A(0x413C), 2, 0)
    for f in (0x11254, 0x1126C, 0x11334, 0x113B4, 0x113EC, 0x11428, 0x1149C): e.stub(f, r0=0)
    e.stub(0x11282, fn=lambda m: slots.append((m.R[4] & 255, m.R[5] & 255)))
    def w(m): tested.append((m.R[4] & 255, m.R[5] & 0xFFFF)); pat[m.R[4] & 255] = m.R[5] & 0xFFFF
    def c(m): m.R[0] = int((m.R[4] & 255) == broken or pat.get(m.R[4] & 255) != m.R[5] & 0xFFFF)
    e.stub(0x116EC, fn=w); e.stub(0x11750, fn=c)
    e.call(0x5C84, regs={4: ch, 5: table, 6: n}, max_steps=100_000)
    return slots, tested, e.read(A(0x413C + ch), 1)


if __name__ == '__main__':
    a = {n: setup(r, 1 if False else 0, 0x63690, 19) for n, r in BINS.items()}
    report('K1', len({str(v) for v in a.values()}) == 1 and len(a['stock'][0]) == 19 and not a['stock'][1] and a['stock'][2] == 0, f'the 19 slots are set up (slot, direction): {a["stock"][0]}; pattern test calls: {len(a["stock"][1])}; result {a["stock"][2]}; repeat byte 0x0C00F4 = { {n: r[0xC00F4] for n, r in BINS.items()} }')
    b = setup(C, 0, 0x63690, 19, repeats=1); d = setup(C, 0, 0x63690, 19, repeats=1, broken=b[0][4][0])
    report('K2', len(b[1]) == 38 and b[2] == 0 and d[2] == 1 and len(d[0]) == 19 and len(d[1]) < 38, f'with the repeat byte changed to 1 in a copy: {len(b[1])} pattern writes (0x5AA5, 0xA55A), result {b[2]}; one broken slot: result {d[2]}, test stops after {len(d[1])} writes, all {len(d[0])} slots still set up')
    limit = int.from_bytes(C[0x3F48:0x3F4A], 'big'); r = {}
    for mode in range(3):
        r[mode] = []
        for t in range(limit + 1):
            e = mk(C); e.write(A(0x1289), 1, mode); e.call(0x38F4, regs={4: t}, max_steps=200); r[mode].append(e.R[0])
    report('K3', r[0][limit] == 3 and set(sum(r.values(), [])) == {0, 3}, f'{limit} tasks; per start mode: 0 = task takes part, 3 = not (last entry is a task number too high): {r}')
    e = mk(C); src, dst = 0x7000, 0x7100
    for i in range(16): e.write(A(src + 4 * i), 4, 0x1000 + i); e.write(A(dst + 4 * i), 4, 0)
    e.call(0x3B2A, regs={1: A(dst), 2: A(src)}, max_steps=200); got = [e.read(A(dst + 4 * i), 4) for i in range(16)]
    report('K4', got == [0x1000 + i for i in range(16)], 'the unrolled copy moves 64 bytes from r2 to r1, last word first')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
