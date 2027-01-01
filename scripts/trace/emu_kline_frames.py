#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/kline_frames_trace.txt -- the serial (K-line) scan tool commands, run to the end
(Batch 17 row 88, corrections item 283).

    python3 scripts/trace/emu_kline_frames.py          (a few seconds)

  I1  code identical in 20.19c, stock and 20.19e
  A1  0x05F62A: which addresses may be read and written
  B1  read by address (0xA8) and block read (0xA0) return RAM bytes without the CAN logging patch
  B2  block write (0xB0) reaches RAM; refused outside the writable ranges
  B3  single write (0xB8) calls the routine of the table at 0x064F7C
  C1  an unknown command does nothing
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk(img=C):
    e = T.machine(img); e.init[:] = b'\x01' * len(e.init)
    r, w = e.read, e.write                       # one peripheral register is touched: 0xFFFFEC0A
    e.read = lambda a, n: 0 if a & 0xFFFFFFFF == 0xFFFFEC0A else r(a, n)
    e.write = lambda a, n, v: None if a & 0xFFFFFFFF == 0xFFFFEC0A else w(a, n, v)
    e.stub(0xBE81C, r0=0); e.stub(0xBE82C, r0=0)
    for a in range(0x8F28, 0x9054, 4): e.write(A(a), 4, 0)
    e.write(A(0x8F0B), 1, 0x8C)
    return e


def flags(adr):
    e = mk(); e.write(A(0x9044), 4, adr); e.steps = 0; e.call(0x5F62A); f = e.read(A(0x9048), 2)
    return ('r' if f & 0x10 else '-') + ('w' if f & 0x20 else '-')


def frame(body, setup=(), n=1):
    """body = command byte and what follows; returns (machine, reply data bytes)"""
    e = mk()
    for a, v in setup: e.write(A(a), 1, v)
    for i, b in enumerate([0x80, 0x10, 0xF0, len(body)] + list(body)): e.write(A(0x8F3D + i), 1, b)
    e.steps = 0; e.call(0x5F08C); out = []
    for _ in range(n):
        for i in range(4): e.write(A(0x903C + i), 1, 0xEE)
        e.steps = 0; e.call(0x5F316); out += [e.read(A(0x903C + i), 1) for i in range(4)]
    return e, out


if __name__ == '__main__':
    report('I1', all(x[0x5EC76:0x5F7BE] == C[0x5EC76:0x5F7BE] for x in (T.STOCK, T.REV_E)), '0x05EC76..0x05F7BD identical in the three bins')
    pts = [0x1000, 0x30000, 0xC0000, 0xFFB7F, 0xFFB80, A(0x1FFF), A(0x2000), A(0x3000), A(0x3FE3), A(0x3FE4), A(0x6624), A(0xBF9F), A(0xBFA0), A(0xF000)]
    q = {f'{p & 0xFFFFFF:06X}': flags(p) for p in pts}
    report('A1', [q[k] for k in ('030000', '0C0000', 'FF1FFF', 'FF3000', 'FF3FE4', 'FF6624', 'FFBF9F', 'FFBFA0', 'FFF000')] == ['--', 'rw', '--', 'r-', 'rw', 'rw', 'rw', '--', '--'], f'read / write allowed: {q}')
    ram = [(0x6620 + i, 0x40 + i) for i in range(8)]
    _, a8 = frame([0xA8, 0, 0xFF, 0x66, 0x24, 0xFF, 0x66, 0x21], ram); _, a0 = frame([0xA0, 0, 0xFF, 0x66, 0x20, 7], ram, 2)
    report('B1', a8[:2] == [0x44, 0x41] and a0 == [0x40 + i for i in range(8)], f'0xA8 for FF6624, FF6621 -> {[hex(x) for x in a8[:2]]}; 0xA0 for 8 bytes from FF6620 -> {[hex(x) for x in a0]}')
    e, _ = frame([0xB0, 0xFF, 0xA0, 0x00, 0x11, 0x22, 0x33]); w = [e.read(A(0xA000 + i), 1) for i in range(4)]
    e, _ = frame([0xB0, 0xFF, 0x30, 0x00, 0x11, 0x22, 0x33]); x = [e.read(A(0x3000 + i), 1) for i in range(4)]
    report('B2', w == [0x11, 0x22, 0x33, 0] and x == [0] * 4, f'block write of 11 22 33 to FFA000 -> {w}; to FF3000 (read-only) -> {x}')
    hit = []; e = mk(); tgt = struct.unpack('>I', C[0x64F7C + 4 * 0x70:0x64F80 + 4 * 0x70])[0]
    for i, b in enumerate([0x80, 0x10, 0xF0, 5, 0xB8, 0, 0, 0x70, 0x5A]): e.write(A(0x8F3D + i), 1, b)
    e.stub(tgt, fn=lambda m: hit.append(m.R[4] & 0xFF)); e.steps = 0; e.call(0x5F08C); e.steps = 0; e.call(0x5F316)
    report('B3', hit == [0x5A], f'single write 0x70 = 5A calls 0x{tgt:06X} with {[hex(h) for h in hit]}')
    e, o = frame([0x55, 1, 2, 3]); report('C1', o == [0xEE] * 4 and e.read(A(0x9048), 2) & 1 == 1, f'unknown command: reply buffer untouched, refuse flag set')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
