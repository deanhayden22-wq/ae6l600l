#!/usr/bin/env python3
"""Row 187: the boot block's own loader 0x000924, fed with messages.  Nothing is written to a ROM file."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s)
class Stop(Exception): pass
ID = C[0xFE0]
class Loader:
    def __init__(s, rom=C):
        s.e = mk(rom)
    def run(s, *msgs):
        """Plays 8-byte messages; returns (list of replies, end)."""
        e, q, out = s.e, [bytes(m) + bytes(8 - len(m)) for m in msgs], []
        for x in (0x58, 0x4D6, 0x484, 0xEE4): e.stub(x, r0=0)
        e.stub(0x556, fn=lambda e: e.R.__setitem__(0, 1 if q else 0))
        def slot(e):
            for i, b in enumerate(q.pop(0)): e.write(A(0xB4E0 + i), 1, b)
            e.R[0] = A(0xB4E0) & 0xFFFFFFFF
        e.stub(0x524, fn=slot)
        def reply(e): out.append((e.R[4] & 0xFF, bytes(e.read((e.R[6] + i) & 0xFFFFFFFF, 1) for i in range(e.R[5]))))
        e.stub(0x4C2, fn=reply)
        def idle(e):
            if not q: raise Stop('waits')
        e.stub(0xAD8, fn=idle)
        def go(e): raise Stop(f'jumps to {e.R[4] & 0xFFFFFFFF:08X}')
        e.stub(0x40, fn=go)
        try: e.call(0x924, max_steps=10 ** 6)
        except Stop as x: return out, x.args[0]
def adr(cmd, a): return [ID, cmd | 4, *(a & 0xFFFFFFFF).to_bytes(4, 'big')]
if __name__ == '__main__':
    report('L1', len({b[:0x1000] for b in BINS.values()}) == 1, 'the same 4 KB in every bin')
    r = Loader().run([ID, 0x88], [ID, 0x90], [ID, 0xC0])[0]
    report('L2', [c for c, _ in r] == [0x88, 0x90, 0xC0] and all(len(b) == 6 for _, b in r), f'commands 88, 90, C0 answer six fixed bytes each: {[b.hex() for _, b in r]}')
    l = Loader(); out, end = l.run(adr(0x98, 0xFFFF6000), [ID, 0xA8 | 6, 1, 2, 3, 4, 5, 6], [ID, 0xA8 | 6, 7, 8, 9, 10, 11, 12], adr(0xB0, 0xFFFF600C))
    got = bytes(l.e.read(A(0x6000 + i), 1) for i in range(12))
    report('L3', got == bytes(range(1, 13)) and out[-1] == (0xB0, bytes([78])), f'98 = set address, A8 = store up to six bytes and step on, B0 = 8-bit sum from the start address to the given one: {out[-1][1][0]}')
    def store(a):
        l = Loader(); before = l.e.read(a & 0xFFFFFFFF, 1) if a < 0x100000 or a >= 0xFFFF0000 and a <= 0xFFFFBFFF else None
        w = []; ow = l.e.write
        def write(x, n, v):
            if (x & 0xFFFFFFFF) == (a & 0xFFFFFFFF): w.append(v)
            else: ow(x, n, v)
        l.e.write = write; o, _ = l.run(adr(0x98, a), [ID, 0xA8 | 1, 0x55]); return bool(w), len(o)
    t = {a: store(a) for a in (0x0, 0x8000, 0xD0000, 0xFFFF0000, 0xFFFFBFFE, 0xFFFFC000, 0xFFFFE800, 0xFFFFF718)}
    report('L4', [w for w, _ in t.values()] == [False, False, False, True, True, False, False, False] and all((n == 2) != w for w, n in t.values()), 'a store works only inside RAM 0xFFFF0000..0xFFFFBFFF; ROM and chip registers are refused with a reply: ' + ', '.join(f'{a:08X} {"stored" if w else "refused"}' for a, (w, _) in t.items()))
    out, end = Loader().run(adr(0x98, 0xFFFF6000), [ID, 0xA0])
    report('L5', end == 'jumps to FFFF6000', f'A0: {end}')
    out, end = Loader().run([ID ^ 1, 0x88], [ID, 0x80], [ID, 0x89])
    report('L6', out == [] and end == 'waits', 'another first byte, an unknown command or a wrong length: no answer, it goes on waiting')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
