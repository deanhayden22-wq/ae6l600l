#!/usr/bin/env python3
"""Row 190: the calibration id and check number (service 09), and what the ECU notices after a flash."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def words(rom, lo, hi, s=0):
    for i in range(lo, hi, 2):
        s = (s + (rom[i] << 8) + rom[i + 1]) & 0xFFFF; s = ((s << 1) | (s >> 15)) & 0xFFFF
    return s
def cvn(rom): return words(rom, 0xC0034, 0xFC004), words(rom, 0x2038, 0xBF604)
def quiet(e):
    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(x, r0=0)
    return e
def real(rom):
    e = quiet(mk(rom)); n = 0
    e.write(A(0xB008) + 12, 4, 0); e.call(0xA9902)
    while not e.read(A(0xB008) + 12, 1) and n < 9000: e.steps = 0; e.call(0xA9914, max_steps=10**5); n += 1
    return (e.read(A(0x3CF8), 2), e.read(A(0x3CFC), 2)), n, e
CH = (0x4BEC, 0x983B4, 0x9845C, 0x11E4C, 0x128D8, 0x14274, 0x1429C, 0x18630, 0x1CA48, 0x2A7CC, 0x2EDE4, 0x3E2B0, 0x3E868, 0x4BF88, 0x4F194, 0x58A9C, 0x593F0,
      0x5AE9E, 0x5CE10, 0x5CF5C, 0x614F4, 0x1382C, 0x5F810, 0x60548)
if __name__ == '__main__':
    n = {k: cvn(r) for k, r in BINS.items()}
    v, calls, e = real(C)
    report('P1', v == n['20.19c'], f'the ECU\'s own sum of 20.19c = {v[0]:04X} {v[1]:04X} after {calls} calls; formula gives the same')
    report('P2', len({x[0] for x in n.values()}) == 3, 'check numbers (tables, code): ' + str({k: f'{a:04X} {b:04X}' for k, (a, b) in n.items()}))
    b = bytearray(C); b[0xD1000] ^= 1; q = cvn(bytes(b)); b = bytearray(C); b[0x3000] ^= 1; q2 = cvn(bytes(b)); b = bytearray(C); b[0x1000] ^= 1; b[0xFD000] ^= 1; b[0xBF700] ^= 1
    report('P3', q[0] != n['20.19c'][0] and q[1] == n['20.19c'][1] and q2[0] == n['20.19c'][0] and q2[1] != n['20.19c'][1] and cvn(bytes(b)) == n['20.19c'],
           'one changed table byte moves the first half, one code byte the second; 0x001000, 0x0BF700 and 0x0FD000 are not covered')
    ids = {}
    for k, r in BINS.items():
        m = quiet(mk(r)); m.call(0xA9A96, regs={4: A(0x9000)}); ids[k] = bytes(m.read(A(0x9000) + i, 1) for i in range(1, 9)).decode('ascii')
    report('P4', set(ids.values()) == {'AE5L600L'}, f'calibration id {ids}')
    e = quiet(mk(C)); [e.write(a, 4, 0) for a in range(A(0x2000), A(0x4000), 4)]
    try: e.call(0x48732, max_steps=3 * 10**7)
    except Exception as x: stop = x
    keep = [e.read(a, 4) for a in range(A(0x2000), A(0x4000), 4)]
    def bad(rom, k=0):
        m = quiet(mk(rom)); [m.write(A(0x2000) + 4 * i, 4, w) for i, w in enumerate(keep)]
        for i in range(k): m.write(A(0x3000) + i, 1, C[0x3324 + i])
        r = 0
        for c in CH: m.steps = 0; m.call(c, max_steps=10**6); r += (m.R[0] & 0xFF) != 0
        return r
    t = {k: bad(r) for k, r in BINS.items()}
    report('P5', set(t.values()) == {0}, f'good kept memory and a changed ROM: checks that object {t}')
    t = {k: bad(C, k) for k in (4, 8, 64, 1024, 4096)}
    report('P6', t[4] == 0 and all(t[k] for k in t if k >= 8), f'program bytes written from 0xFFFF3000 up -> checks that object {t}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
