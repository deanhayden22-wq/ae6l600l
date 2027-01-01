#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/memory_chip_id_trace.txt -- the 17-character number kept three times in the memory chip
(Batch 14 row 63, corrections item 258).

    python3 scripts/trace/emu_memory_chip_id.py          (a few seconds)

  I1  code identical in 20.19c, stock and 20.19e
  A1  0x02E050: chip words 0x18.., 0x21.., 0x2A.. -> three copies at [2004], [2016], [2028]
  A2  one damaged copy is repaired from the other two and byte [723E] = 0x55 asks for a rewrite
  A3  three different copies: everything 0xFF, no rewrite
  B1  0x0A9A02 answers 1 + 17 characters and leaves out the 18th
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a
TEXT = b'ABCDEFGHJKLMNPRST\x00'


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def boot(copies):
    """run 0x02E050 on a chip that holds three 18-byte copies"""
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    e.write(A(0x723E), 1, 0)
    for a in range(0x2004, 0x2050, 2): e.write(A(a), 2, 0)
    chip = {0x18 + 9 * k + i: int.from_bytes(c[2 * i:2 * i + 2], 'big') for k, c in enumerate(copies) for i in range(9)}
    at = {}

    def address(m): at['w'] = m.R[5] & 0xFFFF; m.R[0] = 0

    def read(m): m.R[0] = chip[at['w']]
    e.stub(0x6B5A, fn=address); e.stub(0x67A6, fn=read)
    e.steps = 0; e.call(0x2E050)
    return e, [bytes(e.read(A(0x2004 + 18 * k + i), 1) for i in range(18)) for k in range(3)], e.read(A(0x723E), 1)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x2E050, 0x2E7E8), (0xA9A02, 0xA9A96))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    e, c, f = boot([TEXT] * 3); report('A1', c == [TEXT] * 3 and f == 0, f'{c[0]} three times, [723E] = {f}')
    bad = bytearray(TEXT); bad[4] ^= 0x40
    r = [boot([bytes(bad) if k == j else TEXT for k in range(3)])[1:] for j in range(3)]
    report('A2', all(x == [TEXT] * 3 and y == 0x55 for x, y in r), f'copy 1, 2 or 3 damaged: repaired, [723E] = {[hex(y) for _, y in r]}')
    b2 = bytearray(TEXT); b2[4] ^= 0x20
    _, c3, f3 = boot([TEXT, bytes(bad), bytes(b2)]); report('A3', c3 == [b'\xff' * 18] * 3 and f3 == 0, f'all three differ: {c3[0][:4]}.., [723E] = {f3}')
    e.stub(0x317C, r0=0); e.stub(0x3190, r0=0); e.steps = 0; e.call(0xA9A02, regs={4: A(0x9F00)})
    out = bytes(e.read(A(0x9F00 + i), 1) for i in range(18))
    report('B1', out == b'\x01' + TEXT[:17] and e.R[0] == 18, f'{out}, length {e.R[0]}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
