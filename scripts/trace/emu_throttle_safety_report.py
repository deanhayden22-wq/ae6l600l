#!/usr/bin/env python3
"""Corrections item 321: report of throttle-system and self-test faults, and the two fault numbers kept in the memory chip.

  I1  same code and tables in stock, 20.19c and 20.19e
  R1  0x0707A8: code set by every kept fault byte, and what clears it
  R2  [977C] = 1 with any fault, also while reporting is held off ([AF3D] = 1)
  S1  scan tool "clear codes" 0x098FE4: refused with a fault while the engine runs
  M1  0x070F9C: each fault gets one bit in the kept map [250C]..[251A]
  M2  only self-test faults (rows 3 to 6) are numbered for the memory chip
  M3  the first two different numbers stay for good; the same fault is not stored twice, a third is not stored
  M4  0x02C116 writes the two numbers to word 127 of the chip
"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
g32 = lambda a: int.from_bytes(C[a:a + 4], 'big')
code = lambda r: f'P{int.from_bytes(C[0x9A834 + 20 * r + 4:0x9A834 + 20 * r + 6], "big"):04X}'
KEPT = [[g32(0x63848 + 32 * r + 4 * c) & 0xFFFF for c in range(8)] for r in range(8)]
PASS = {0x2508: 0x9769, 0x2E38: 0xA37F, 0x2560: 0x6AB5, 0x2E3C: 0xA38E, 0x2E3E: 0xA38F, 0x2F48: 0xA5DF, 0x2EB8: 0xA44B, 0x2E2C: 0xA36D}


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def fresh(log=None):
    e = mk(C)
    for s in (0xBE81C, 0xBE82C, 0x3190, 0x317C, 0xE6E4):
        e.stub(s, r0=0)
    for a in range(0x2300, 0x3100, 4):
        e.write(A(a), 4, 0)
    if log is not None:
        e.stub(0x9ED90, fn=lambda m: log.append(('set', m.R[4] & 0xFF)))
        e.stub(0x9EDEC, fn=lambda m: log.append(('ok', m.R[4] & 0xFF)))
    return e


def maps(e):
    return [e.read(A(0x250C + 2 * i), 1) for i in range(8)]


def init_maps(e):
    e.call(0x7069C)


def main():
    rng = ((0x7069C, 0x70768), (0x7076C, 0x7109C), (0x70602, 0x70668), (0x2C078, 0x2C1E0), (0x98FE4, 0x990B6), (0x63828, 0x63948))
    bad = [k for k, b in BINS.items() if any(b[lo:hi] != C[lo:hi] for lo, hi in rng)]
    report('I1', not bad, f'same code and tables {bad}')
    faults = [(r, c, a) for r in range(8) for c, a in enumerate(KEPT[r]) if a != 0x251C]
    got, flag = {}, {}
    for r, c, a in faults:
        log = []
        e = fresh(log)
        e.write(A(a), 1, 1)
        call(e, 0x707A8)
        got[a] = [code(n) for w, n in log if w == 'set']
        flag[a] = e.read(A(0x977C), 1)
    report('R1', sum(bool(v) for v in got.values()) >= 25, 'kept byte -> code: ' + ', '.join(f'[{a:04X}] {"/".join(v) or "none"}' for a, v in got.items()))
    lone = []
    log = []
    e = fresh(log)
    for p in PASS.values():
        e.write(A(p), 1, 1)
    call(e, 0x707A8)
    lone = [code(n) for w, n in log if w == 'ok']
    q = []
    e = fresh(q)
    e.write(A(0xAF3D), 1, 1)
    e.write(A(0x2508), 1, 1)
    call(e, 0x707A8)
    report('R2', all(flag[a] == bool(got[a]) for a in got) and not q and e.read(A(0x977C), 1) == 1, f'[977C] follows the faults that have a code; reporting held off: calls {q}, [977C] = {e.read(A(0x977C), 1)}; "test passed" bytes alone clear {lone}')
    s = {}
    for fault in (0, 1):
        for stop in (0, 1):
            e = fresh()
            ans = []
            for f in (0x98828, 0x9EB58, 0xA6136, 0xDCE4, 0x9CFEE, 0x990B6):
                e.stub(f, r0=0)
            e.stub(0x9884E, fn=lambda m: ans.append((m.R[5] & 0xFF)))
            e.write(A(0x977C), 1, fault)
            e.write(A(0x65F6), 1, stop)
            e.write(A(0x36BE), 2, 0)
            e.call(0x98FE4, regs={4: 0})
            s[fault, stop] = (e.read(A(0x36BE), 2) == 0x4055, [hex(x) for x in ans])
    report('S1', s[0, 0][0] and s[0, 1][0] and s[1, 1][0] and not s[1, 0][0] and s[1, 0][1] == ['0x22'], f'(fault, engine stopped) -> (cleared, refusal): {s}')
    bits, num = {}, {}
    for r, c, a in faults:
        e = fresh()
        init_maps(e)
        e.write(A(a), 1, 1)
        call(e, 0x70F9C)
        bits[a] = maps(e)
        num[a] = e.read(A(0x6C4C), 1), e.read(A(0x6C4D), 1), e.read(A(0x6C4F), 1)
    report('M1', all(sum(bin(x).count('1') for x in bits[a]) == 1 and bits[a][r] == 0x80 >> c for r, c, a in faults), f'{len(faults)} faults, one bit each: row = byte, column 0 = top bit')
    chip = {f'{a:04X}': hex(num[a][0]) for r, c, a in faults if num[a][0]}
    report('M2', all((num[a][0] == (0x80 | r * 8 + 7 - c)) == (3 <= r <= 6) for r, c, a in faults) and all(num[a][2] == (0xA5 if 3 <= r <= 6 else 0) for r, c, a in faults), f'numbered faults: {chip}')
    e = fresh()
    init_maps(e)
    seq = []
    for a in (0x2E24, 0x30BC, 0x30BC, 0x2F44):
        e.write(A(0x6C4F), 1, 0)
        e.write(A(a), 1, 1)
        call(e, 0x70F9C)
        seq.append((f'{a:04X}', hex(e.read(A(0x6C4C), 1)), hex(e.read(A(0x6C4D), 1)), hex(e.read(A(0x6C4F), 1))))
    report('M3', seq[1][1:3] == seq[2][1:3] == seq[3][1:3] == ('0x99', '0xa6') and seq[2][3] == seq[3][3] == '0x0', f'faults one after another (byte, first, second, write asked): {seq}')
    e = fresh()
    w = []
    e.stub(0x6884, r0=0)
    e.stub(0x67DC, r0=0)
    e.stub(0x6828, r0=0)
    e.stub(0x6B5A, fn=lambda m: (w.append((m.R[4] & 0xFF, m.R[5] & 0xFF, m.R[6] & 0xFFFF)), m.R.__setitem__(0, 0)))
    for a, v in ((0x6C4C, 0x9E), (0x6C4D, 0xA1), (0x6C50, 0xA5)):
        e.write(A(a), 1, v)
    call(e, 0x2C116)
    report('M4', (2, 127, 0x9EA1) in w, f'chip commands (operation, word, value): {[(a, b, hex(c)) for a, b, c in w]}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
