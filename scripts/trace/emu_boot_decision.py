#!/usr/bin/env python3
"""Row 186: what the boot code does at power-up with a whole, a half-written and an almost empty ROM.  Nothing is written to a ROM file."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s)
class Go(Exception): pass
def blank(rom, a, b): return rom[:a] + b'\xff' * (b - a) + rom[b:]
def stage1(rom, marker=False, msg=False):
    """0x00065C.  The message window 0x0007E0 is played: msg = the entry message arrives.  -> ('run', address) or ('listens', n)."""
    e = mk(rom); n = [0]
    for x in (0x4C, 0x762, 0x78E, 0x1B4, 0x598, 0x54A, 0xC54, 0xAD8, 0xEE4): e.stub(x, r0=0)
    def window(e):
        n[0] += 1
        if n[0] > 20: raise Go(('listens', n[0]))
        e.R[0] = 0 if msg else 1
    def go(e): raise Go(('run', e.R[4]))
    e.stub(0x7E0, fn=window); e.stub(0x40, fn=go)
    e.write(A(0xBFFC), 4, 0x5AA5A55A if marker else 0)
    try: e.call(0x65C, regs={4: 0, 5: 0}, max_steps=10 ** 6)
    except Go as g: return g.args[0]
def stage2(rom, r4=0):
    """0x0012C0 -> the address it jumps to."""
    e = mk(rom)
    for x in (0x1994, 0x1014, 0x1332, 0x105C, 0x19F0, 0x1EC8): e.stub(x, r0=0)
    def go(e): raise Go(e.R[4])
    e.stub(0x1008, fn=go)
    try: e.call(0x12C0, regs={4: r4}, max_steps=10 ** 5)
    except Go as g: return g.args[0]
def window(data, n=7):
    """0x0007E0 itself with one received message; -> (answer, watchdog periods waited)."""
    e = mk(C); got = [False]; waits = [0]
    e.stub(0x88C, r0=0); e.stub(0x4D6, r0=0)
    e.stub(0x556, fn=lambda e: e.R.__setitem__(0, 0 if got[0] else 1))
    for i, b in enumerate(data): e.write(A(0xB4E0 + i), 1, b)
    def slot(e): got[0] = True; e.R[0] = A(0xB4E0) & 0xFFFFFFFF
    e.stub(0x524, fn=slot); e.mmio(0xFFFFEC10, 0x80)
    e.stub(0x484, fn=lambda e: waits.__setitem__(0, waits[0] + 1))
    e.call(0x7E0, regs={4: n}, max_steps=10 ** 5)
    return e.R[0], waits[0]
if __name__ == '__main__':
    N = len(C)
    report('B1', len({b[:0x2000] for b in BINS.values()}) == 1, f'the first 8 KB are the same bytes in {", ".join(BINS)}')
    w = {m: (stage1(C, m), stage2(C)) for m in (False, True)}
    report('B2', all(v == (('run', 0x127C), 0xFA34) for v in w.values()), 'whole ROM: stage 1 -> 0x00127C -> stage 2 -> 0x00FA34 (main program)')
    a = window([0xFF, 0x86, 0, 0, 0, 0, 0, 0]); b = window([0xFF, 0x86, 0, 0, 0, 0, 0, 1]); c = [stage1(r, msg=True) for r in (C, blank(C, 0x1000, N))]
    report('B3', a == (0, 0) and b == (1, 7) and c == [('run', 0x924)] * 2, f'first power-up, entry message in the window: {a[0]}; other message: {b[0]} after {b[1]} watchdog periods; with it stage 1 enters its own loader 0x000924, ROM whole or blank from 0x1000')
    report('B4', stage1(C, True, True) == ('run', 0x127C), 'after a restart without loss of power (marker 0xFFFFBFFC present) the window is skipped')
    r = blank(C, 0x1000, N)
    report('B5', stage1(r)[0] == 'listens' and stage1(r, True)[0] == 'listens', 'blank from 0x1000 up: stage 1 listens without end')
    r = blank(C, 0x2000, N)
    report('B6', stage1(r) == ('run', 0x127C) and stage2(r) == 0x134E, 'blank from 0x2000 up: stage 2 stays in its own command loop 0x00134E')
    r = blank(C, 0x2000, 0xE0000); r2 = blank(C, 0x8000, 0xE0000)
    report('B7', (stage1(r), stage2(r)) == (('run', 0x127C), 0x134E) and (stage1(r2), stage2(r2)) == (('run', 0x127C), 0xFA34), 'middle erased, last block intact: with 0x002000.. gone it stays in the command loop; with 0x002000..0x007FFF still there it jumps into the erased main program')
    r = blank(C, 0xE0000, N)
    report('B8', stage2(r) == 0x134E, 'only the last block (0x0E0000 up) erased: stage 2 stays in its command loop')
    bad = bytearray(C); bad[0x90000] ^= 1
    report('B9', stage2(bytes(bad)) == 0xFA34, 'one wrong bit elsewhere: not noticed here (no sum is made); the main program tests itself later (item 299)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
