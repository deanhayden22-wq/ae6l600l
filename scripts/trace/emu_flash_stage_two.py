#!/usr/bin/env python3
"""Row 188: stage 2's command handlers: what they accept, where they write.  Nothing is written to a ROM file."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s)
class Go(Exception): pass
H = {0x10: 0x1A0A, 0x31: 0x1A72, 0x34: 0x1B3C, 0x37: 0x1C10, 0xB6: 0x1C6E}
class Stage2:
    def __init__(s, opened, rom=C):
        s.e = e = mk(rom); s.w = set()
        e.call(0x19F0, regs={4: opened}, max_steps=1000)
    def ask(s, sid, *data):
        """-> 'none', 'yes', 'no xx' or 'starts xxxx'"""
        e, out = s.e, []; m = bytes([sid, len(data), 0, 0, *data])
        for i, b in enumerate(m): e.write(A(0x800E + i), 1, b)
        def reply(e): p = e.R[4]; out.append([e.read((p + i) & 0xFFFFFFFF, 1) for i in range(4)])
        e.stub(0x11F6, fn=reply)
        def go(e): raise Go(e.R[4] & 0xFFFFFFFF)
        e.stub(0x1008, fn=go); ow = e.write
        def write(a, n, v): s.w.add(a & 0xFFFFFFFF); ow(a, n, v)
        e.write = write
        try: e.call(H[sid], regs={4: A(0x800E)}, max_steps=10 ** 6)
        except Go as g: return f'starts {g.args[0]:08X}'
        finally: e.write = ow
        if not out: return 'none'
        return f'no {out[-1][3]:02X}' if out[-1][0] == 0x7F else 'yes'
    def announce(s, a, n): return s.ask(0x34, 4, 0x33, *(a & 0xFFFFFF).to_bytes(3, 'big'), *n.to_bytes(3, 'big'))
    def block(s, a, data=bytes(128)): return s.ask(0xB6, *(a & 0xFFFFFF).to_bytes(3, 'big'), *data)
if __name__ == '__main__':
    report('W1', len({b[0x1000:0x2000] for b in BINS.values()}) == 1, 'the same 4 KB in every bin')
    a = {k: Stage2(0).ask(k, *d) for k, d in {0x10: (2,), 0x31: (1, 2, 2, 2), 0x37: ()}.items()}; b = Stage2(1).ask(0x10, 2)
    report('W2', set(a.values()) == {'none'} and b == 'yes', f'after a power-up commands 10, 31, 37 stay unanswered until 34 has been accepted; coming from the running program 10 answers {b}')
    q = {(x, n): Stage2(0).announce(x, n) for x, n in ((0xFFFF3000, 0x800), (0xFFFF3000, 0x2000), (0xFFFF3000, 0x2080), (0xFFFF3000, 0x7F), (0xFFFF4000, 0x80), (0x0, 0x80), (0x8000, 0x1000), (0xD0000, 0x1000))}
    report('W3', [v for v in q.values()] == ['yes', 'yes'] + ['no 22'] * 6, 'announcing a download: ' + ', '.join(f'{x:08X} + {n:X}: {v}' for (x, n), v in q.items()))
    s = Stage2(0); s.announce(0xFFFF3000, 0x100); s.w.clear(); r = [s.block(0xFFFF3000), s.block(0xFFFF3080), s.ask(0x37)]
    data = sorted(x for x in s.w if 0xFFFF2000 <= x < 0xFFFF8000)
    report('W4', r == ['yes'] * 3 and data[0] == 0xFFFF3000 and data[-1] == 0xFFFF30FC and not any(x < 0x100000 for x in s.w), f'two blocks of 128 bytes and the end mark: {r}; written {data[0]:08X}..{data[-1] + 3:08X}, nothing in ROM')
    o = {}
    for x in (0x8000, 0xFFFF2F80, 0xFFFF4F80, 0xFFFF5000, 0xFFFF3040): s = Stage2(0); s.announce(0xFFFF3000, 0x100); o[x] = s.block(x)
    report('W5', list(o.values()) == ['no 22', 'no 22', 'yes', 'no 22', 'no 22'], 'block address: ' + ', '.join(f'{k:08X}: {v}' for k, v in o.items()))
    s = Stage2(0); s.announce(0xFFFF3000, 0x100); s.block(0xFFFF3000); s.block(0xFFFF3080); s.ask(0x37)
    for i in range(64): s.e.write(A(0x3000 + 4 * i), 4, 0)
    bad = s.ask(0x31, 1, 2, 2, 2); s.e.write(A(0x3000), 4, 0x5AA5A55A); good = s.ask(0x31, 1, 2, 2, 2)
    report('W6', bad == 'no 22' and good == 'starts FFFF3000', f'start command: long sum wrong -> {bad}; sum 5AA5A55A -> {good}')
    s = Stage2(0); s.announce(0xFFFF3000, 0x100); s.block(0xFFFF3000); short = s.ask(0x37)
    report('W7', short == 'no 22', f'end mark before all announced bytes came: {short}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
