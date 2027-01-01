#!/usr/bin/env python3
"""Rows 205, 206: key-on checks and start values of the trouble-code tests, 0x070000..0x09FFFF."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def rig(rom=C):
    e = mk(rom)
    for a in range(0x2000, 0xBF00, 4): e.write(A(a), 4, 0)
    for x in (0x317C, 0x3190): e.stub(x, r0=0)
    return e
def go(e, f, r4=0): e.steps = 0; e.call(f, regs={4: r4}, max_steps=10**5); return e.R[0] & 0xFF
CHECKS = (0x7058E, 0x7175A, 0x7D180, 0x7D464, 0x7EF0C, 0x7F6AA, 0x7F91C, 0x7FB0E, 0x7FCCA, 0x82820, 0x84E20, 0x87F1C, 0x88168, 0x8C2C4, 0x8EFF2, 0x8F2C6, 0x8F54E, 0x8F836)
def cells(f):
    e = rig(); out = []
    for x, k in ((0xBE980, 'byte'), (0xBE990, 'word'), (0xBDCB6, 'float')): e.stub(x, r0=0, fn=lambda m, k=k: (out.append((m.R[4] & 0xFFFF, k)), m.R.__setitem__(0, 0))[0])
    go(e, f); return out
def valid(e, L):
    for a, k in L:
        if k == 'float': e.call(0xBDBCC, regs={4: A(a)}, fregs={4: 1.5})
        else: e.write(A(a), 2 if k == 'byte' else 4, 0x00FF if k == 'byte' else 0x0000FFFF)
RESET = {0x70558: 0x2508, 0x71788: 0x2540, 0x7F680: 0x2E2C, 0x7FAE4: 0x2E38, 0x87C76: 0x2F44, 0x87D08: 0x2F46, 0x8EFC8: 0x30B0, 0x8F304: 0x30B4, 0x8F58C: 0x30B8, 0x8F80C: 0x30BC}
REPAIR = {0x7EFC6: (0x2E28, 0x6C3C), 0x7F6D8: (0x2E2C, 0xA370), 0x8284E: (0x2EB8, 0xA44C), 0x87C0E: (0x2F44, 0xA5B6), 0x87F4A: (0x2F48, 0xA5E0)}
if __name__ == '__main__':
    spans = ((0x7058E, 0x705BC), (0x718C8, 0x71994), (0x7D15C, 0x7D35A), (0x7F680, 0x7F70C), (0x8D908, 0x8D9F0), (0x59C0, 0x59EC), (0xC5530, 0xC5538), (0xC49D4, 0xC49D6), (0xD8A8C, 0xD8A90))
    report('K1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in spans), f'{len(spans)} spans the same in the three bins')
    n = bad = 0
    for f in CHECKS:
        L = cells(f); e = rig(); valid(e, L); bad += go(e, f) != 0 or not L
        for a, k in L:
            e = rig(); valid(e, L); e.write(A(a), 1, e.read(A(a), 1) ^ 0x40); bad += go(e, f) != 1; n += 1
    report('K2', bad == 0, f'{len(CHECKS)} checks with {n} kept values: answer 0 when all are good, 1 when any single one is damaged; nothing is repaired there')
    r = {}
    for f, a in RESET.items():
        v = []
        for done in (0, 1):
            e = rig(); e.write(A(a), 2, 0x01FE); e.write(A(0x366C), 1, done); go(e, f); v.append(e.read(A(a), 1))
        r[f'{a:04X}'] = v
    report('K3', all(v == [1, 0] for v in r.values()), f'kept throttle / checksum fault at start-up: (after an unfinished key-off, after a finished one) {r}')
    q = {}
    for f, (k, w) in REPAIR.items():
        e = rig(); [e.stub(x, r0=0) for x in (0x7F70C, 0x7F71A, 0x7F826, 0x82882, 0x8294A, 0x82974, 0x87F7A, 0x8804A)]
        e.write(A(k), 2, 0x0101); e.write(A(w), 1, 1); go(e, f); q[f'{k:04X}'] = hex(e.read(A(k), 2))
    report('K4', set(q.values()) == {'0x1fe'}, f'kept byte damaged while running, working copy 1 -> kept pair {q}')
    def pump(bat=14., lev=40., n67=30000, line=1):
        e = rig(); log = []
        e.stub(0x9ED90, fn=lambda m: log.append(('set', m.R[4]))); e.stub(0x9EDEC, fn=lambda m: log.append(('clear', m.R[4])))
        e.stub(0x584BE, r0=1); e.stub(0x582D2, r0=1); e.stub(0x582AC, r0=1)
        e.write(A(0x4130), 4, T.f2b(bat)); e.write(A(0x637C), 4, T.f2b(lev)); e.write(A(0x67EC), 2, n67); e.write(A(0x8368), 1, 1)
        rd = e.read; e.read = lambda a, s: (0x100 if line else 0) if (a & 0xFFFFFFFF) == 0xFFFFF74E else rd(a, s)
        for k in range(200):
            go(e, 0x718C8)
            if log: return (k + 1,) + log[0]
        return None
    p = {'line A': pump(line=0), 'line B': pump(line=1), '7 V': pump(7.), 'fuel level 9': pump(lev=9.), 'early': pump(n67=22499)}
    report('K5', {p['line A'], p['line B']} == {(79, 'set', 58), (1, 'clear', 58)} and p['7 V'] is p['fuel level 9'] is p['early'] is None, f'P0230: (32 ms passes, action, record) {p}')
    def ratio(a, b):
        e = rig(); e.write(A(0x2E00), 4, a << 16 | (~a & 0xFFFF)); e.write(A(0x2E04), 4, b << 16 | (~b & 0xFFFF)); go(e, 0x7D2C4); x = e.read(A(0xA240), 2)
        go(e, 0x7D312); return x, e.read(A(0x2E00), 2), e.read(A(0x2E04), 2)
    z = {k: ratio(*k) for k in ((50, 100), (100, 100), (0, 0), (0xFFFF, 200))}
    report('K6', z[(50, 100)][0] == 4096 and z[(100, 100)][0] == 8192 and z[(0, 0)][0] == 65535 and z[(0xFFFF, 200)][1:] == (32767, 100), f'cold-start group: (tests, drives) -> (ratio in 1/8192, both after the overflow step) {z}')
    def iat(raw):
        e = rig(); log = []; e.stub(0x9ED90, fn=lambda m: log.append(('set', m.R[4]))); e.stub(0x9EDEC, fn=lambda m: log.append(('clear', m.R[4]))); e.stub(0x584BE, r0=1); e.stub(0x582D2, r0=1)
        e.write(A(0x412C), 2, raw)
        for k in range(30):
            go(e, 0x8D908); s = [x for x in log if x[0] == 'set']
            if s: return k + 1, 'P' + C[0x9A834 + 20 * s[0][1] + 4:0x9A834 + 20 * s[0][1] + 6].hex()
    hi, lo = (int.from_bytes(C[a:a + 2], 'big') for a in (0xD8A8C, 0xD8A8E)); w = {f'raw {x} ({x * 5 / 65536:.2f} V)': iat(x) for x in (hi, hi - 1, lo, lo - 1)}
    report('K7', list(w.values()) == [(9, 'P0113'), None, None, (9, 'P0112')], f'intake air sensor: {w}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
