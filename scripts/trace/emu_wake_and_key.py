#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/wake_and_key_trace.txt -- what the key does when the ECU was woken by its own
timer (Batch 16 row 74, corrections item 269).

    python3 scripts/trace/emu_wake_and_key.py          (a few seconds)

  I1  code identical in 20.19c, stock and 20.19e
  A1  0x048E16 with [8EDC] = 0xA5 or 0xFF: the key bit [4483].1 still reaches [65BC], every 4 ms
  B1  0x05AB44: key bit rising while the key-off state [8E98] is not 0 posts event 3 (the halt that ends in a reset); no rise, no event
  C1  0x00FACA: key bit set in the outside register 17 ends the waiting loop in the halt 0x00FBA4
  D1  0x05CB1C: [8EDC] is 0 whenever the wake-up test byte is not 1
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


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


class Halt(Exception):
    pass


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    for a in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(a, r0=0)
    return e


def key_bit(gate, sw):
    e = mk(); e.write(A(0x8EDC), 1, gate); e.write(A(0x4483), 1, sw); e.write(A(0x8E98), 1, 1); e.write(A(0x65BC), 1, 9)
    for a in CALLS:
        if a not in (0x22720, 0x22728): e.stub(a, r0=0)
    e.steps = 0; e.call(0x48E16)
    return e.read(A(0x65BC), 1)


def rise(now, before, state=1):
    e = mk(); ev = []
    e.stub(0x22F92, r0=1); e.stub(0x5CC9A, r0=1); e.stub(0x9ED44, r0=0); e.stub(0x5CA42, r0=0); e.stub(0x5CA32, r0=0)
    e.stub(0xDCE4, fn=lambda m: (ev.append((m.R[4], m.R[5])), m.R.__setitem__(0, 0)))
    for a in range(0x8E98, 0x8EA8, 4): e.write(A(a), 4, 0)
    e.write(A(0x8E98), 1, state); e.write(A(0x8EA6), 1, before); e.write(A(0x65BC), 1, now); e.write(A(0xB000), 1, 0); e.write(A(0x65A9), 1, 0)
    e.write(A(0x8CA0), 1, 0); e.write(A(0x8CAD), 1, 0); e.write(A(0x6C4E), 1, 0); e.R[4] = 1
    e.steps = 0; e.call(0x5AB44)
    return ev


def loop_ends(bit):
    """start at the poll 0x00FB54 inside 0x00FACA; does the bit test lead to the halt?"""
    e = mk()
    e.stub(0x6BC4, r0=bit)
    def h(m): raise Halt
    e.stub(0xFBA4, fn=h)
    e.R[14] = 0x6BC4; e.steps = 0
    try:
        e.call(0xFB54, regs={14: 0x6BC4, 1: A(0x5B68)}, stop_at=(0xFB66,))
    except Halt:
        return True
    return False


def gate(v):
    e = mk(); e.stub(0x5CC9A, r0=v); e.write(A(0x3694), 1, 5); e.write(A(0x8EEE), 1, 7); e.steps = 0; e.call(0x5CB1C)
    return e.read(A(0x8EDC), 1)


if __name__ == '__main__':
    import json
    J = json.load(open(os.path.join(REPO, 'disassembly/maps/function_census.json')))['functions']
    J = J if isinstance(J, list) else list(J.values())
    CALLS = [int(c, 16) for x in J if int(x['entry'], 16) == 0x48E16 for c in x['callees']]
    R = [T.STOCK, T.REAL, T.REV_E]
    spans = ((0x22CB6, 0x22CEA), (0x48E16, 0x48F40), (0x5AA74, 0x5AA9A), (0x5AB44, 0x5AE24), (0xFACA, 0xFBBA), (0x5CB1C, 0x5CB5C))
    report('I1', all(x[a:b] == C[a:b] for x in R for a, b in spans), f'{len(spans)} spans identical in the three bins')
    g = [key_bit(a, b) for a in (0xA5, 0xFF) for b in (0, 2)]
    report('A1', g == [0, 1, 0, 1], f'[65BC] for gate A5/FF, key off/on: {g}')
    r = [rise(1, 0), rise(1, 1), rise(0, 0), rise(1, 0, 0)]
    report('B1', r[0] == [(0, 3)] and r[1:] == [[], [], []], f'rise, steady on, off, rise with state 0: {r}')
    l = [loop_ends(0), loop_ends(2)]
    report('C1', l == [False, True], f'key bit 0 / 1 ends the loop: {l}')
    q = [gate(v) for v in (0, 2, 255, 1)]
    report('D1', q == [0, 0, 0, 0xA5], f'[8EDC] for test byte 0, 2, 255, 1: {[hex(x) for x in q]}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); sys.exit(1 if FAILS else 0)
