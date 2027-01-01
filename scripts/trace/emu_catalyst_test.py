#!/usr/bin/env python3
"""Row 151: the catalyst test P0420 (0x0733DE and helpers) and the closed-loop target table it selects (0x033CC0)."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

ST = BINS['stock']; OK = []
def report(n, ok, s): OK.append(ok); print(n, ' PASS ' if ok else ' FAIL ', s)
F = lambda b, a: struct.unpack('>f', b[a:a+4])[0]
rec = lambda i: 0x9A834 + 20*i
SLOT, MASK = ST[rec(29)+2], ST[rec(29)+3]
fw = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
fr = lambda e, a: T.b2f(e.read(A(a), 4))

def start(img):
    e = mk(img)
    for a in range(0xADAC, 0xADAC+90): e.write(A(a), 1, 0)
    e.write(A(0x36F4), 1, 0)
    for s in (0x9F2A8, 0xA62E0, 0x71A66, 0x71A7A, 0x71A76, 0x71A8A, 0x757C6, 0x757D6, 0x757E6, 0x757F6, 0x75806): e.stub(s, r0=0)
    call(e, 0x9EB62)
    return e
bits = {n: start(b).read(A(0xADAC+SLOT), 1) & MASK for n, b in BINS.items()}
same = [i for i in range(195) if ST[rec(i)+2] == SLOT and ST[rec(i)+3] == MASK]
report('B1', bits['stock'] and not bits['20.19c'] and not bits['20.19e'] and same == [29], f'"test still to do" bit of P0420 after start-up: {bits}; no other code shares the bit: {same}')

SET = {0x77C8: 1.0, 0x6540: 1.0, 0x63A0: .6, 0x7D68: .05, 0x6548: 1.0, 0x77DC: -.009, 0x76D4: 1.0, 0x43FC: .6, 0x639C: .6, 0x65FC: 100., 0x63D8: 30., 0x63C4: 30.,
       0x63FC: 0., 0x69F0: 0., 0x6350: 90., 0x682C: 20., 0x63D0: 50000., 0xA484: 900., 0x93E0: 1.0, 0x2574: 0., 0xA3DC: 0., 0xA3D8: 0., 0x6624: 2500., 0x63F8: .6}
def run(img, passes, front=.02, rear=.0, cut=(600, 12), **chg):
    e = start(img)
    for a in list(range(0x9800, 0x98F4)): e.write(A(a), 1, 0)
    for a in (0x7C9D, 0x6254, 0xA56B, 0xACF0, 0xACEE, 0xACE6): e.write(A(a), 1, 0)
    for a in (0x984A, 0x7912, 0x7913, 0x94B0, 0x6B62, 0x65C5): e.write(A(a), 1, 1)
    e.write(A(0x67EA), 2, 2000); e.write(A(0x67EC), 2, 60000); e.write(A(0x9FA8), 2, 0); e.write(A(0x6A22), 2, 100); e.write(A(0xA48A), 2, 0)
    e.stub(0x582D2, r0=1); e.stub(0x584D2, r0=1); e.stub(0x582AC, r0=0); e.stub(0x3AB20, r0=0); e.stub(0x74770, r0=0); e.stub(0x58318, r0=0)
    log = []
    e.stub(0x9ED90, fn=lambda m: log.append('set %d' % m.R[4])); e.stub(0x9EDEC, fn=lambda m: log.append('clear %d' % m.R[4]))
    for i in range(0x399E, 0x3A60): e.write(A(i), 1, 0)
    for a, v in SET.items(): fw(e, a, chg.get('x%04X' % a, v))
    first = done = None
    for p in range(passes):
        sg = 1 if (p//4) % 2 else -1
        fw(e, 0x6548, 1 + sg*front/2); fw(e, 0x63A0, .6 + sg*rear/2)
        if cut and p >= cut[0]:                       # a fuel cut: the rear sensor falls from 0.6 V through 0.4 V (cut[1] passes) to 0.1 V
            q = p - cut[0]; e.write(A(0x7C9D), 1, 1); fw(e, 0x43FC, .6 if q == 0 else .4 if q <= cut[1] else .1)
            fw(e, 0xA3DC, 600.); fw(e, 0xA3D8, 2500.); e.write(A(0xA3E0), 2, 200)
        call(e, 0x733DE)
        if first is None and e.read(A(0x984D), 1): first = p+1
        if log and done is None: done = (p+1, fr(e, 0x2574), log[0]); break
    return e, first, done

e, first, done = run(ST, 600, rear=.02, cut=None)
report('R0', first is not None and done is None and e.read(A(0x984B), 1) == 1, f'stock, warm steady 100 km/h: [984D] = 1 after {first} passes of 32 ms ({first*.032:.1f} s); the swings are measured ([984B] = 1) but there is no verdict without a fuel cut')
e, first, done = run(ST, 900, rear=.02)
n1 = done[1] if done else 0
report('R1', done and done[2] == 'clear 29' and 1 <= n1 < 1.5, f'then a fuel cut: number {n1:.2f} (rear swing = front swing), {done and done[2]}')
nn = {k: run(ST, 900, rear=k*.02)[2] for k in (4, 10)}; slow = run(ST, 900, rear=.02, cut=(600, 40))[2]
report('R2', nn[10][2] == 'set 29' and nn[4][2] == 'clear 29' and slow[1] > n1, f'rear swing 4 x front: {nn[4][1]:.2f} {nn[4][2]}; 10 x: {nn[10][1]:.2f}, above {F(ST, 0xC4EF4):.2f}, {nn[10][2]} (P0420). A slow rear sensor (40 passes) raises the number from {n1:.2f} to {slow[1]:.2f}')
r = {n: run(BINS[n], 900, rear=.02)[1:] for n in ('20.19c', '20.19e')}
report('R3', all(v == (None, None) for v in r.values()), f'the same drive in the tunes: [984D] never becomes 1 and there is no verdict: {r}')
lim = {}
for k, v in (('x65FC', 55.), ('x63D8', 8.), ('x63D8', 55.), ('x77DC', -.02), ('x76D4', 1.2), ('x6540', 1.12), ('x63FC', .03), ('x6350', 50.)):
    lim[k[1:]+'=%g' % v] = run(ST, 300, rear=.02, **{k: v})[1]
report('R4', all(v is None for v in lim.values()), f'each of these alone keeps the test off: {list(lim)}')

def pick(flag, r5=0, img=C):
    e = mk(img); fw(e, 0x6624, 2500.); fw(e, 0x63F8, .6); e.write(A(0x65C5), 1, 1); e.write(A(0x984D), 1, flag); got = []
    e.stub(0xBE8E4, fn=lambda m: got.append(m.R[4])); e.write(A(0xB000), 4, A(0xB010))
    call(e, 0x33CC0, regs={4: A(0xB000), 5: r5}); return got[0]
report('T1', pick(0) == 0xAD8B8 and pick(1) == 0xAD8F0 and pick(1, 1) == 0xAD8B8, f'closed-loop target table: [984D] = 0 {pick(0):06X} (Compensation A), = 1 {pick(1):06X} (Compensation B)')
def real(flag):
    e = mk(C); got = []; fw(e, 0x6624, 2500.); fw(e, 0x63F8, .6); e.write(A(0x65C5), 1, 1); e.write(A(0x984D), 1, flag)
    e.stub(0xBE8E4, fr0=T.f2b(-.01), fn=lambda m: got.append(m.R[4])); e.call(0x33304); return got
t0, t1 = real(0), real(1)
report('T2', 0xAD8B8 in t0 and 0xAD8F0 not in t0 and 0xAD8F0 in t1 and 0xAD8B8 not in t1, 'the same choice when the real caller 0x033304 runs')
print([(hex(a), round(F(C, a), 5)) for a in (0xC4E88, 0xC4E8C, 0xC4E90)])
CODE = [(0x733DE, 0x75000), (0x33CC0, 0x33D1C), (0x9EB62, 0x9EC42), (0xC4740, 0xC4750), (0xC4860, 0xC4884), (0xC4E88, 0xC4F10)]
report('I1', all(b[x:y] == ST[x:y] for b in BINS.values() for x, y in CODE), 'same code and constants in every bin compared')
print('ALL PASS' if all(OK) else 'SOME FAIL'); sys.exit(not all(OK))
