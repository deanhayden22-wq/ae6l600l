#!/usr/bin/env python3
"""Row 215: bit rate and message ids of the two boot stages, against the main program."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def chip(e, ready=lambda a: 0):
    mem = {}; rd, wr = e.read, e.write
    def r(a, n):
        a &= 0xFFFFFFFF
        return (mem.get(a, 0) | ready(a)) if a >= 0xFFFFC000 else rd(a, n)
    def w(a, n, v):
        a &= 0xFFFFFFFF
        if a >= 0xFFFFC000: mem[a] = v
        else: wr(a, n, v)
    e.read, e.write = r, w; return mem
def stage(entry, box, stubs=()):
    e = mk(C); m = chip(e, lambda a: 0xFFFF if a == 0xFFFFD012 else 0); got = []
    for s in stubs: e.stub(s, r0=0)
    e.stub(box, fn=lambda x: got.append((x.R[4] & 255, 'receive' if x.R[5] & 255 == 3 else 'send', 'long' if x.R[7] & 255 else 'short', hex(x.read(x.R[15], 4)))))
    e.call(entry, max_steps=200000); return {k & 0xFFFF: v for k, v in m.items()}, got
if __name__ == '__main__':
    report('N1', all(R[:0x2000] == C[:0x2000] and R[0x5C84:0x5E88] == C[0x5C84:0x5E88] for R in BINS.values()), 'first 8 KB and the main set-up routine the same in the three bins')
    m1, g1 = stage(0x1B4, 0xDE4, (0xDA8, 0xDCC)); m2, g2 = stage(0x105C, 0x1654)
    e = mk(C); regs = []; [e.stub(x, r0=1) for x in (0x11254, 0xBE81C, 0xBE82C, 0x113B4, 0x113EC, 0x11428, 0xFBC0, 0x116EC, 0x11750, 0x11282, 0x1149C, 0x1126C, 0x11334)]
    e.stub(0x117E8, fn=lambda x: regs.append([x.R[5] & 0xFFFF, None]) or x.R.__setitem__(0, A(0x4500))); chip(e)
    seen = {}
    wr = e.write
    def w(a, n, v):
        if (a & 0xFFFFFFFF) == A(0x4500) & 0xFFFFFFFF and regs: seen.setdefault(regs[-1][0], v & 0xFFFF)
        wr(a, n, v)
    e.write = w
    try: e.call(0x16544, max_steps=200000)
    except Exception as x: print('note:', x)
    rate1 = (m1.get(0xD004), m1.get(0xD006)); rate0 = (seen.get(0xD004), seen.get(0xD006))
    report('N2', rate1 == rate0 and None not in rate1, f'bit rate words (D004, D006): boot stage 1 {[hex(x) for x in rate1]}, main program {[hex(x) if x is not None else None for x in rate0]}')
    report('N3', 0xD004 not in m2 and 0xD006 not in m2, 'boot stage 2 leaves the bit rate as it found it')
    report('N4', g1 == [(b + k, d, 'long', i) for b in (0, 32) for k, d, i in ((0, 'receive', '0xffffe'), (1, 'send', '0x21'))], f'stage 1, both network units (box, direction, id length, id): {g1}')
    report('N5', [x[1] for x in g2] == ['receive', 'send'] and [x[3] for x in g2] == ['0x7e0', '0x7e8'], f'stage 2: {g2}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
