#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/value_snapshot_trace.txt -- the packed block of running values at 0xFFFF683C
(Batch 15 row 68, corrections item 263).

    python3 scripts/trace/emu_value_snapshot.py          (a few seconds; prints the block's map)

  I1  code identical in 20.19c, stock and 20.19e
  A1  0x0243B6: source, scale and offset of every packed number, found by running it with every RAM cell holding its own address
  B1  0x02487C: source of every packed bit, found by setting one byte at a time
  C1  a real value survives the packing: FLKC, IAM, boost, AFC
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
F0, F1 = 0x683C, 0x6896


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def numbers():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init); calls = []
    for a in range(0x3000, 0xB000, 4): e.write(A(a), 4, T.f2b(float(a)))
    for a in range(F0, F1, 2): e.write(A(a), 2, 0)
    def rec(width):
        def fn(m):
            calls.append((width, *[m.FR[i] if isinstance(m.FR[i], float) else T.b2f(m.FR[i]) for i in (4, 5, 6)])); m.R[0] = len(calls)
        return fn
    e.stub(0xBE5A8, fn=rec(1)); e.stub(0xBE5D8, fn=rec(2)); e.steps = 0; e.call(0x243B6)
    out, a = [], F0
    while a < 0x688F:
        for w in (2, 1):
            v = e.read(A(a), w) if a % w == 0 else 0
            if 0 < v <= len(calls) and calls[v - 1][0] == w: out.append((a, w, int(calls[v - 1][1]), calls[v - 1][2], calls[v - 1][3])); break
        a += out[-1][1] if out and out[-1][0] == a else 1
    return out, len(calls)


SRC = [int(x, 16) for x in '65BD 65C2 65C0 85D7 65BE 65D0 5DB8 5BE3 65BF 65C9 90BE 65C3 65C6 65C7 65C8 65CE 8E46 7BE0 7BE1 7BE2 5D04 6790 81BA 8237 8235 8233 8234 3244 8277 829E 829C 829D 8278 8279 827B 827A 829F'.split()]
FUN = (0x614E4, 0x278D2, 0x29858)


def bits(src=None, val=1, fun=None, fv=1):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in SRC: e.write(A(a), 1, 0)
    for f in FUN: e.stub(f, r0=fv if f == fun else 0)
    if src: e.write(A(src), 1, val)
    e.steps = 0; e.call(0x2487C)
    return [e.read(A(a), 1) for a in range(0x688F, F1)]


def one(src, v, dst, w, scale, off):
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in range(0x3000, 0x9200, 4): e.write(A(a), 4, 0)
    e.write(A(src), 4, T.f2b(v)); e.steps = 0; e.call(0x243B6)
    return round(e.read(A(dst), w) * scale + off, 3)


if __name__ == '__main__':
    R = [T.STOCK, T.REAL, T.REV_E]
    report('I1', all(x[0x243AC:0x24C6C] == C[0x243AC:0x24C6C] for x in R), 'code identical in the three bins')
    N, n = numbers()
    report('A1', len(N) == n, f'{len(N)} of {n} packed numbers placed')
    for a, w, s, k, o in N: print(f'     {a:04X} {"u8 " if w == 1 else "u16"} = ([{s:04X}] - {o:g}) / {k:.6g}')
    z = bits(); m = {}
    for s in SRC:
        for v in ((1, 4) if s == 0x3244 else (1, 2)):
            for i, (x, y) in enumerate(zip(bits(s, v), z)):
                for b in range(8):
                    if (x ^ y) >> b & 1: m.setdefault((i, b), []).append(f'{s:04X}={v}')
    for f in FUN:
        for v in (1, 2):
            for i, (x, y) in enumerate(zip(bits(fun=f, fv=v), z)):
                for b in range(8):
                    if (x ^ y) >> b & 1: m.setdefault((i, b), []).append(f'{f:06X}()={v}')
    report('B1', len(m) >= 35, f'{len(m)} packed bits placed; idle pattern {z}')
    for (i, b), s in sorted(m.items()): print(f'     {0x688F + i:04X} bit {b}  {" ".join(s)}')
    D = {s: (a, w, k, o) for a, w, s, k, o in N}
    t = {s: one(s, v, *D[s]) for s, v in ((0x828C, -2.8), (0x3234, .75), (0x620C, 1900.), (0x76D4, 1.03))}
    print('    ', t)
    report('C1', abs(t[0x828C] + 2.8) < .36 and abs(t[0x3234] - .75) < .07 and abs(t[0x620C] - 1900) < 1.1 and abs(t[0x76D4] - 1.03) < .001, 'values come back within one step')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
