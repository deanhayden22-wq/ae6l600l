#!/usr/bin/env python3
"""Plan row 1904: byte [A188], one bit per cylinder, run for the first time.

  The two counting routines of the misfire monitor run as in the whole program, 0x079108 (test A) then 0x0792A2 (tests B and C), firing after firing with the index [9FC6] = 0..3.  What the tests found is set by hand.
  M1  bits: cylinder 1, 3, 2, 4 = bit 0, 1, 2, 3, the same as in [A16F] [A170] [A186]      M2  seen by A and B (or C): counted once      M3  without [A188] it would count twice
  M4  the bit is gone one turn of the four cylinders later, so a later misfire that only A sees is counted      M5  the clearing routine 0x076164 clears the bits      M6  C alone counts only while the two hold-off bits are not both set
"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
from emu_torque_self_tests import A, C, mk, call
BIT = {1: 0, 3: 1, 2: 2, 4: 3}; AT_A = {2: 0, 4: 1, 1: 2, 3: 3}; AT_B = {4: 0, 1: 1, 3: 2, 2: 3}; ok = []


def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t, flush=True)


def machine():
    e = mk(C); [e.stub(s, r0=0) for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4, 0x76032)]
    for a in list(range(0x9FA8, 0x9FE0)) + list(range(0xA160, 0xA190)): e.write(A(a), 1, 0)
    return e


def play(seen, forget=False, hold=0):
    """seen = [(firing, cylinder, tests)]; returns counts of cylinder 1..4, the 400-window total, and [A188] after each firing"""
    e = machine(); tr = []; e.write(A(0xA171), 1, hold); e.write(A(0xA173), 1, hold)
    for n in range(12):
        i = (n + 0) % 4; a = b = c = 0
        for f, cyl, t in seen:
            if n == f + (AT_A[cyl] - AT_B[cyl]) % 4 and 'A' in t: a |= 1 << BIT[cyl]
            if n == f and 'B' in t: b |= 1 << BIT[cyl]
            if n == f and 'C' in t: c |= 1 << BIT[cyl]
        e.write(A(0x9FC6), 1, i); e.write(A(0xA16F), 1, a); e.write(A(0xA186), 1, b); e.write(A(0xA170), 1, c)
        if forget: e.write(A(0xA188), 1, 0)
        call(e, 0x79108); call(e, 0x792A2); tr.append(e.read(A(0xA188), 1))
    return [e.read(A(0x9FD1 + k), 1) for k in range(4)], e.read(A(0x9FA8), 2), tr


if __name__ == '__main__':
    R = {(c, t): play([(AT_B[c], c, t)]) for c in (1, 2, 3, 4) for t in ('A', 'B', 'C', 'AB', 'AC', 'ABC')}
    for (c, t), (n, tot, tr) in R.items(): print(f'   cylinder {c} seen by {t:3s}: counts {n}, total {tot}, [A188] after each firing {tr}')
    say('M1', all(max(R[c, 'B'][2]) == 1 << BIT[c] and R[c, 'B'][0][c - 1] == 1 for c in BIT), 'bit 0, 1, 2, 3 = cylinder 1, 3, 2, 4; set by the routine of tests B and C')
    say('M2', all(R[c, t][1] == 1 and R[c, t][0][c - 1] == 1 for c, t in R), 'one misfire counts once, whichever tests see it')
    say('M3', all(play([(AT_B[c], c, 'AB')], True)[1] == 2 for c in BIT), 'control, [A188] wiped before every firing: the same misfire counts twice')
    say('M4', all(play([(AT_B[c], c, 'B'), (AT_B[c] + 4, c, 'A')])[1] == 2 for c in BIT), 'one seen by B and the next, a cycle later, by A only: both count')
    e = machine(); e.write(A(0xA188), 1, 15); e.stub(0x22F92, r0=1); call(e, 0x76164); say('M5', e.read(A(0xA188), 1) == 0, 'the clearing routine leaves no bit')
    say('M6', all(play([(AT_B[c], c, 'C')], hold=0xF0)[1] == 0 and play([(AT_B[c], c, 'B')], hold=0xF0)[1] == 1 for c in BIT), 'with the high bits of [A171] and [A173] both set test C alone does not count, test B does')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
