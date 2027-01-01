#!/usr/bin/env python3
"""Row 204: who uses the pump step count [3164], the kept air-pump results [24A8].. and the self-test results [8604].."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_air_pump_checks as P
import emu_requested_torque as T
import emu_scan_tool_test_results as Q
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
KEPT = range(0x24A8, 0x24E4)
real = P.mk
LAST = []
def mk_store():
    """item 275's rig, but with the real store function 0x058318"""
    e, log = real()
    for t in (e.stubs,) if hasattr(e, 'stubs') else (): t.pop(0x58318, None)
    LAST[:] = [e]; return e, log
P.mk = mk_store
def shown(*ids):
    """what an OBD app gets for group 71 with the kept cells of the last run"""
    e = Q.new(); [e.write(A(a), 1, LAST[0].read(A(a), 1)) for a in KEPT]
    return {f'{r[1]:02X}': (r[3] * 256 + r[4], r[5] * 256 + r[6], r[7] * 256 + r[8]) for r in Q.rows(Q.ask(e, 0x71)) if r[1] in ids}
if __name__ == '__main__':
    span = ((0x6DD20, 0x6E224), (0x58318, 0x5836C), (0x2FCF0, 0x2FEF6), (0xCBC20, 0xCBC26), (0xCBDEC, 0xCBE00), (0xBC57C, 0xBD75C))
    report('S1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in span), f'{len(span)} spans the same in the three bins')
    r = {}
    for v in (0.0, 0.3): P.noise(v, 1500); r[v] = shown(0x9F, 0xA1)
    good = lambda x: all(lo <= a <= hi for a, lo, hi in x.values())
    report('S2', good(r[0.0]) and not good(r[0.3]) and set(r[0.3]) == {'9F', 'A1'}, f'valve test, voltage jump -> OBD group 71, test: (value, lowest, highest): {r}')
    q = {}
    for v in (0., 150.): P.stop(v); q[v] = shown(0x9E)
    report('S3', good(q[0.]) and not good(q[150.]), f'pump test, pressure left -> {q}')
    def step(conn, n=6):
        e = mk(C)
        for a in range(0x3164, 0x316C, 4): e.write(A(a), 4, 0)
        e.call(0x2FCF0); e.write(A(0x65C1), 1, conn); e.write(A(0x7308), 2, 0)
        for k in range(n):
            for on in (1, 0):
                e.write(A(0x8368), 1, on); e.write(A(0x8369), 1, 0); e.steps = 0; e.call(0x2FE7E)
        c = e.read(A(0x3164), 2); e.write(A(0x3164), 2, 0xFFFF); e.write(A(0x3168), 1, 1); e.write(A(0x726D), 1, 1); e.write(A(0x6350), 4, T.f2b(118.5)); e.write(A(0x7304), 2, 0xFFFF)
        e.write(A(0x7300), 4, T.f2b(9.)); e.steps = 0; e.call(0x2FDE0); return c, T.b2f(e.read(A(0x7300), 4))
    s = {'connector out': step(0), 'connector in': step(1)}
    report('S4', s['connector out'] == (0, 0.0) and s['connector in'][0] > 0 and s['connector in'][1] == 0.0, f'(step count [3164], extra cranking pulse [7300]): {s}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
