#!/usr/bin/env python3
"""Row 216: every address of the Ghidra import script that carried two names; which one the bytes support."""
import re, struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_program_errors as X
import emu_requested_torque as T
import defs, desc_types
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda a: int.from_bytes(C[a:a + 4], 'big')
fl = lambda a: struct.unpack('>f', C[a:a + 4])[0]
def names():
    t = open('disassembly/ghidra/ImportAE5L600L.java').read(); d = {}
    for m in re.finditer(r'\b(?:labelComment|label)\(\s*0x([0-9A-Fa-f]+)L?\s*,\s*"([^"]+)"', t): d.setdefault(int(m[1], 16), set()).add(m[2])
    return d
def run(f, b=(), regs=None, fregs=None, r0=None):
    e = mk(C)
    for p, v in b: e.write(A(p), 1, v)
    for s, v in (r0 or {}).items(): e.stub(s, r0=v)
    e.call(f, regs=regs or {}, fregs=fregs or {}); return e
if __name__ == '__main__':
    N = names(); two = {hex(a): sorted(n) for a, n in N.items() if len(n) > 1}
    report('Z1', not two, f'addresses with two names left in ImportAE5L600L.java: {two or "none"} (85 before)')
    code = {}
    for n in (4, 6, 9, 10, 12, 13, 14): e = X.rig(); X.error(e, n, 0xF1234); code[4 * n] = X.log(e)[1][0][0]
    e = X.chip(X.rig(), [0x8000]); e.stub(0xBEAB8, r0=0); X.error(e, 11, 0); nmi = X.log(e)[1][0][0]
    report('Z2', list(code.values()) == ['0x1000', '0x1100', '0x1200', '0x1300', '0x1400', '0x1500', '0x1600'] and nmi == '0x8000', f'vector offset -> fault code logged by the main table: { {hex(k): v for k, v in code.items()} }, 0x2c -> {nmi} (NMI pin); so 0x24 is a bad address and 0x2C the NMI')
    D = {t.address: t.name for t in (lambda x: x.values() if hasattr(x, 'values') else x)(getattr(defs.load(), 'tables', None) or defs.load()) if getattr(t, 'address', None) is not None}
    crank = {hex(d): D.get(g(d + 8)) for d in (0xAC34C, 0xAC360, 0xAC374)}
    report('Z3', all('Cranking' in v for v in crank.values()), f'records called "TipIn_..." point at: {crank}')
    report('Z4', fl(0xCC064) == -.25 and fl(0xCC068) == .25, f'AFL limits: 0x0CC064 = {fl(0xCC064)}, 0x0CC068 = {fl(0xCC068)}; the names "positive" and "negative" were swapped')
    r = []
    for rpm in (900., 999., 1000., 1050., 1200.):
        e = run(0x436B6, fregs={4: rpm, 5: .5}); r.append((rpm, e.read(A(0x80F8), 1)))
    report('Z5', [v for _, v in r] == [0, 0, 1, 1, 1], f'[80F8], once called "final timing advance", is a 0/1 byte, 1 from {fl(0xD2D38):g} up: {r}')
    a = {(h, w): run(0x21D9A, ((0x6552, h), (0x6553, w))).R[0] & 255 for h in (0, 1) for w in (0, 1)}
    b = {v: run(0x2F8FE, ((0x726E, v),)).R[0] & 255 for v in (0, 1, 2)}
    report('Z6', a == {(0, 0): 0, (0, 1): 1, (1, 0): 2, (1, 1): 2} and b == {0: 0, 1: 1, 2: 0}, f'0x021D9A = front O2 state from ([6552], [6553]): {a}; 0x02F8FE = test connector joined, from [726E]: {b}')
    c = []
    for s in (0, 1): e = run(0x3439E, regs={4: A(0x781C), 5: 0}, r0={0x2BE2C: s}); c.append(T.b2f(e.read(A(0x781C), 4)))
    d = []
    for s in (0, 1): e = run(0x36E60, r0={0x22CF4: s}); d.append(round(T.b2f(e.read(A(0x7A20), 4)), 3))
    report('Z7', c == [0., 0.] and d == [.1, .1], f'0x03439E: [781C] = {c} in both cases; 0x036E60: [7A20] = {d} in both cases')
    s = [run(0x717B2, ((0x979D, h),), regs={4: w}).read(A(0x979D), 1) for h, w in ((3, 3), (3, 4), (255, 255))]
    report('Z8', s == [4, 255, 255], f'0x0717B2 is a step counter (no memory chip in it): right step {s[0]}, wrong step {s[1]}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
