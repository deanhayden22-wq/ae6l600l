#!/usr/bin/env python3
"""Plan row 1815, item 1742: one bit of the wastegate's compare word, or of its next-action bits, turned over at any moment: what does the valve see?
The real interrupt routine 0x00EE5C runs; the 16 bit counter, the compare and the pin are modelled here (4 us a count, item 1722)."""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M, emu_requested_torque as T
OK = []; A = lambda a: 0xFFFF0000 | a
CNT, CMP, ACT, FLAG = 0xFFFFF4E0, 0xFFFFF4E2, 0xFFFFF4EB, 0xFFFFF480


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


class Valve:
    def __init__(s, rom, duty, late=5):
        s.e = T.machine(rom); s.reg = {CNT: 0, CMP: 100, ACT: 1, FLAG: 0}; r0, w0 = s.e.read, s.e.write
        s.e.read = lambda a, n: s.reg[a & 0xFFFFFFFF] if a & 0xFFFFFFFF in s.reg else r0(a, n)
        s.e.write = lambda a, n, v: s.reg.__setitem__(a & 0xFFFFFFFF, v & (1 << 8 * n) - 1) if a & 0xFFFFFFFF in s.reg else w0(a, n, v)
        for f in (0xBE81C, 0xBE82C): s.e.stub(f, r0=0)
        s.period = int.from_bytes(rom[0xC009E:0xC00A0], 'big'); s.late = late; s.t = 0; s.pin = 0; s.edges = []
        s.e.write(A(0x4404), 2, s.period); s.e.write(A(0x4408), 2, round(s.period * duty)); s.e.write(A(0x440D), 1, 1)

    def to(s, end):
        """run until count `end`"""
        while True:
            gap = (s.reg[CMP] - s.t) % 65536 or 65536
            if s.t + gap > end: s.t = end; return
            s.t += gap; a = s.reg[ACT] & 7; new = {1: 0, 2: 1}.get(a, s.pin)
            if new != s.pin: s.pin = new; s.edges.append((s.t, new))
            s.reg[CNT] = (s.t + s.late) % 65536; s.e.steps = 0; s.e.call(0xEE5C, max_steps=5000)
            s.t += s.late


def on(edges, a, b, pin0):
    """counts the pin is 1 between a and b"""
    t, p, n = a, pin0, 0
    for x, v in edges:
        if x <= a: p = v; continue
        if x > b: break
        n += (x - t) * p; t, p = x, v
    return n + (b - t) * p


def one(rom, duty, phase, reg, bit):
    v = Valve(rom, duty); P = v.period; t0 = 6 * P + round(phase * P); v.to(t0); v.reg[reg] ^= 1 << bit; end = t0 + 65536 + 5 * P; v.to(end)
    last = [x for x in v.edges if x[0] > t0]; gaps = []; x0, p = t0, None
    want = (round(P * duty), P - round(P * duty)); bad = 0
    E = [x for x in v.edges if x[0] > t0 - P]
    for (a, p), (b, _) in zip(E, E[1:]):
        if b > t0 and abs((b - a) - want[0 if p else 1]) > 2: bad = max(bad, b - t0); gaps.append((p, b - a))
    return bad * .004, max([g * .004 for p, g in gaps if p], default=0), max([g * .004 for p, g in gaps if not p], default=0)


def job(j): return j, one(M.ROMS['20.19c'], *j)


def arm(rom, j, junk):
    """injector j is armed by 0x009F72 over registers that hold `junk`: its start moment and open time afterwards"""
    e = T.machine(rom); reg = {0xFFFFF444 + 2 * j: junk, 0xFFFFF640 + 2 * j: junk}; mine = list(reg); r0, w0 = e.read, e.write; hw = lambda a: (a & 0xFFFFFFFF) >= 0xFFFFC000
    e.read = lambda a, n: reg.get(a & 0xFFFFFFFF, 0) if hw(a) else r0(a, n)
    e.write = lambda a, n, v: reg.__setitem__(a & 0xFFFFFFFF, v & 0xFFFF) if hw(a) else w0(a, n, v)
    for f in (0xBE81C, 0xBE82C, 0xE6E4, 0xE6C4): e.stub(f, r0=0)
    q = 0x4284 + 28 * j
    for a, n, v in ((0x4154, 4, 40000), (0x416C, 4, 16000), (q, 4, 16000), (q + 4, 4, T.f2b(20.)), (q + 23, 1, 1)): w0(A(a), n, v)
    e.call(0x9F72, regs={4: j}, max_steps=20000); return [f'{a & 0xFFFF:04X}={reg[a]}' for a in mine]


if __name__ == '__main__':
    c = M.ROMS['20.19c']; PH = (.05, .2, .4, .6, .75, .95); D = (.3, .5, .8)
    v = Valve(c, .5); v.to(10 * v.period); P = v.period; e = v.edges[4:]
    say('W1', P == 10000 and all(y[0] - x[0] == 5000 for x, y in zip(e, e[1:])), f'undisturbed: {P} counts = {P * .004:.0f} ms a pulse, 25 a second, even at half duty')
    with Pool(6) as p: R = dict(p.map(job, [(d, ph, r, b) for d in D for ph in PH for r, n in ((CMP, 16), (ACT, 3)) for b in range(n)], 8))
    for n, r in (('compare word', CMP), ('next-action bits', ACT)):
        for d in D:
            q = [x for k, x in R.items() if k[0] == d and k[2] == r]
            print(f'   duty {d:.0%}, {n}: in step again after at most {max(x[0] for x in q):.0f} ms; longest on {max(x[1] for x in q):.0f} ms, longest off {max(x[2] for x in q):.0f} ms; over 50 ms in {sum(x[0] > 50 for x in q)} of {len(q)}')
    a, b = ([x for k, x in R.items() if k[2] == r] for r in (CMP, ACT))
    say('W2', max(x[0] for x in a) < 262.2 and max(max(x[1:]) for x in a) < 300, f'compare word: in step after at most {max(x[0] for x in a):.0f} ms, one on or off time up to {max(max(x[1:]) for x in a):.0f} ms; in {sum(x[0] <= 50 for x in a)} of {len(a)} cases under 50 ms')
    say('W3', max(x[0] for x in b) < 80, f'next-action bits: one edge is missing, in step after at most {max(x[0] for x in b):.0f} ms')
    g = [(arm(c, j, 0), arm(c, j, 0xE8E8)) for j in range(4)]; say('W4', all(x == y and len(x) == 2 for x, y in g), f'injector: each arming writes start moment and open time anew, whatever was there ({g[0][0]})')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
