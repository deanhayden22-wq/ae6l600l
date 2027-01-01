#!/usr/bin/env python3
"""Row 209: what the ECU writes down after a program error, and the last chip pieces below 0x010000."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
from sh2e_emu import EmuError
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
class Stop(Exception): pass
# the emulator cannot write SR: blank the two interrupt-mask writes for the emulation only
P = bytearray(C)
for a in (0xE7A0, 0xE780): assert P[a:a + 2] == b'\x40\x0e'; P[a:a + 2] = b'\x00\x09'
P = bytes(P); g = lambda a, R=C: int.from_bytes(R[a:a + 4], 'big'); VBR = 0xFFC50
def rig():
    e = mk(P)
    for a in range(0x2000, 0x2100, 4): e.write(A(a), 4, 0)
    for x in (0xBE81C, 0xBE82C): e.stub(x, r0=0)
    def h(m): raise Stop
    e.stub(0xFBA4, fn=h); return e
def chip(e, pin):
    rd, wr = e.read, e.write
    e.read = lambda a, k: (pin[0] if a & 0xFFFF == 0xED18 else 0) if a & 0xFFFFFFFF >= 0xFFFFC000 else rd(a, k)
    e.write = lambda a, k, v: None if a & 0xFFFFFFFF >= 0xFFFFC000 else wr(a, k, v)
    return e
def error(e, n, pc):
    e.R[15] = 0xFFFFBF00; e.write(0xFFFFBF00, 4, pc); e.write(0xFFFFBF04, 4, 0xF0); e.steps = 0
    try: e.call(g(VBR + 4 * n), max_steps=5000)
    except Stop: return 'stops'
    except EmuError as x:
        if 'rte' not in str(x): raise          # rte = back to the interrupted code
    return 'goes on'
def log(e):
    n = e.read(A(0x2060), 1); return n, [(hex(e.read(A(0x2064 + 12 * i), 2)), hex(e.read(A(0x2068 + 12 * i), 4)), e.read(A(0x206C + 12 * i), 1)) for i in range(min(n, 6))]
KIND = {4: 'illegal instruction', 6: 'illegal instruction after a branch', 9: 'bad address, processor', 10: 'bad address, block copy unit', 12: 'break unit', 13: 'float unit', 14: 'debug port', 40: 'software trap'}
if __name__ == '__main__':
    sp = ((0xE774, 0xE8D8), (0x10800, 0x10828), (0x10B2A, 0x10C1E), (0xFACA, 0xFBF4), (0xAD00, 0xAD6A), (0xBAC, 0xBFE), (0xFFC50, 0xFFFF0))
    report('X1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    r = {}
    for n in KIND:
        e = rig(); s = error(e, n, 0x0F1234); r[KIND[n]] = (s, log(e)[1][0])
    code = {n: 0x1000 + 0x100 * i for i, n in enumerate((4, 6, 9, 10, 12, 13, 14, 40))}
    report('X2', all(r[KIND[n]] == ('stops', (hex(code[n]), '0xf1234', 1)) for n in KIND), f'error at code address 0x0F1234 -> (then, (log code, value, count)): {r}')
    own, unk = [], []
    for n in range(64, 224):
        f = g(VBR + 4 * n)
        if not 0xE000 <= f < 0x12000: continue
        e = chip(rig(), [0]); s = error(e, n, 0); c, v, _ = log(e)[1][0]
        if s == 'stops' and c == '0x4000': (own if v == hex(n) else unk if v == '0x10000' else []).append(n)
    report('X3', own == [184, 186] and len(unk) > 40, f'interrupts nobody uses: code 0x4000, value 0x10000 for {len(unk)} of them, their own number for {own}')
    e = rig(); [error(e, 9, 0xF1000 + 4 * k) for k in range(3)]; a = log(e)
    for n in (4, 6, 10, 12, 13): error(e, n, 0xF2000 + n)
    b = log(e)
    report('X4', a == (1, [('0x1200', '0xf1000', 3)]) and b[0] == 5 and b[1][0] == a[1][0], f'the same error three times {a}: the first address is kept; five kinds fit, a sixth is not kept: {b}')
    pin = [0x8000]; e = chip(rig(), pin)
    e.stub(0xBEAB8, r0=0); s1 = error(e, 11, 0); l1 = log(e); pin[0] = 0; s2 = error(e, 11, 0)
    report('X5', s1 == 'goes on' and l1 == (1, [('0x8000', '0x0', 1)]) and s2 == 'stops' and log(e)[0] == 1, f'NMI pin: a short pulse {s1}, log {l1}; pin still low after the wait {s2}, nothing logged')
    boot = [n for n in range(4, 11) if g(4 * n) == 0xBFA]
    report('X6', boot == list(range(4, 11)) and C[0xBFA:0xBFC] == b'\xaf\xfe', f'first 4 KB (boot stage): errors {boot} go to an endless loop at 0x000BFA without a log entry')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
