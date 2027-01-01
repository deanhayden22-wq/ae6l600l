"""Item 390: the drive counters of P0111 and P0128.  Runs the real code."""
import sys; sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
F, W, B = 4, 2, 1
KIND = {'P0111': dict(task=0x8D3B6, n=0x3080, d=0x3084, ratio=0xA860, once=0xA868, rec=47, half=0x8D8B8), 'P0128': dict(task=0x8E56C, n=0x30A8, d=0x30AC, ratio=0xA8CA, once=0xA8CC, rec=54, half=0x8EF62)}
def start(rom, k, n=0, d=0):
    e = mk(rom); e.stub(0x582AC, r0=0); e.stub(0x582D2, r0=1)
    e.write(A(k['n']), W, n); e.write(A(k['d']), W, d); return e
def slot(rom, k): p = 0x9A834 + 20 * k['rec']; return rom[p + 2], rom[p + 3]
def go(e, f, n=1):
    for _ in range(n): e.steps = 0; e.call(f, regs={4: 0}, max_steps=10**5)
def cond(e, rom, k, tested, ok, drive, ect=80.):
    s, m = slot(rom, k); e.write(A(0xADAC) + s, B, 0 if tested else m); e.write(A(0xA5A3), B, 0 if ok else 1); e.write(A(0xA59D), B, drive); e.write(A(0x6350), F, T.f2b(ect))
def drive(e, rom, k, tested, dr, passes=30):
    for a in (0, 1): e.write(A(k['once'] + a), B, 0)
    for a in (0xAB5F, 0xAB60, 0xAB61): e.write(A(a), B, 0)
    cond(e, rom, k, False, True, 0); go(e, k['task'], 2); cond(e, rom, k, tested, True, dr); go(e, k['task'], passes)
    return e.read(A(k['n']), W), e.read(A(k['d']), W)
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    r = {}
    for bn, rom in BINS.items():
        for c, k in KIND.items():
            p = 0x9A834 + 20 * k['rec']; code = int.from_bytes(rom[p + 4:p + 6], 'big'); e = start(rom, k, 3, 7)
            r[bn, c] = (f'{code:04X}', rom[0x9A770 + k['rec']], drive(e, rom, k, True, 1), drive(e, rom, k, False, 1), drive(e, rom, k, True, 0), e.read(A(k['ratio']), W))
    want = {c: (c[1:], 1, (4, 8), (4, 9), (5, 9), int(5 / 9 * 8192)) for c in KIND}
    P('Q1', all(v == want[c] for (b, c), v in r.items()), 'three drives from 3 of 7 (tested, not tested, tested without a standard drive): ' + str({c: r['20.19c', c] for c in KIND}))
    k = KIND['P0128']; e = start(C, k); h = []
    for a in (0xAB5F, 0xAB60, 0xAB61): e.write(A(a), B, 0)
    cond(e, C, k, False, True, 1)
    for i in range(1, 20): go(e, k['task']); h.append(e.read(A(k['d']), W))
    P('Q2', h.index(1) + 1 == 11, f'P0128: drive counted at pass {h.index(1) + 1}, only while coolant is under {T.b2f(int.from_bytes(C[0xC542C:0xC5430], "big"))} C')
    q = {}
    for c, k in KIND.items():
        e = start(C, k, 65535, 100); go(e, k['half']); q[c] = (e.read(A(k['n']), W), e.read(A(k['d']), W)); e = start(C, k, 5, 0); go(e, k['task']); q[c] += (e.read(A(k['ratio']), W),)
    P('Q3', all(v == (32767, 50, 65535) for v in q.values()), f'one count at 65535: both halved; no drive yet: ratio 65535: {q}')
    e = mk(C); v = []
    for ect, out in ((90., 20.), (20., 20.), (90., -30.)):
        e.write(A(0x6354), F, T.f2b(ect)); e.write(A(0x30A0), F, T.f2b(out)); e.write(A(0xA8C8), W, 9); go(e, 0x8E5D0); v.append(e.read(A(0xA8C8), W))
    P('Q4', v == [0, 0, 0], f'0x08E5D0, extra time from coolant minus outside temperature: {v} (both constants are 0)')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
