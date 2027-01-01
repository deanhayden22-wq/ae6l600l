"""Item 392: the last unread start-up and slow-task pieces below 0x020000.  Runs the real code."""
import sys; sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
def go(e, f, **k): e.steps = 0; e.call(f, max_steps=10**5, **k)
def b(e, a, v=None): return e.read(A(a), 1) if v is None else e.write(A(a), 1, v)
def start(rom):
    e = mk(rom); e.stub(0x317C, r0=0); e.stub(0x3190); return e
def gearbox(rom):
    e = start(rom); go(e, 0x16C1E); go(e, 0x16BAE); return {f'{a:04X}': b(e, a) for a in (0x5E91, 0x5E92, 0x5E93, 0x5E94, 0x5E95, 0x5E96, 0x5E97, 0x5E98, 0x5E99, 0x5E9A, 0x5E9B)}
def flag(a, bb, ped, nt):
    e = mk(C); b(e, 0x5F92, a); b(e, 0x5F9A, bb); b(e, 0x64F5, ped); b(e, 0x5DB4, nt); go(e, 0x18534); return b(e, 0x5FB7)
def cut(f):
    """overrun cut: running, then one pass with the request byte = f"""
    e = mk(C); e.stub(0x29AA0, r0=0); e.stub(0x5EB3E, r0=0); e.write(A(0x6624), 4, T.f2b(3000.)); e.write(A(0x67EC), 2, 5000); b(e, 0x5E96, 1); b(e, 0x85D7, 1); b(e, 0x64F5, 1)
    e.write(A(0x7C78), 4, T.f2b(1000.)); b(e, 0x5FB7, 0); r = []
    for i in range(800): go(e, 0x3B3DA); r.append(b(e, 0x7C9E))
    b(e, 0x5FB7, f); go(e, 0x3B3DA); return r[-1], b(e, 0x7C9E)
def fall(**f):
    """requested torque after one pass: old value 200, map value 10, 2000 rpm"""
    e = mk(C); e.stub(0x717B2, r0=0); e.write(A(0x8564), 4, T.f2b(10.)); e.write(A(0x85E4), 4, T.f2b(200.)); e.stub(0xBDCB6, r0=0); e.write(A(0x6624), 4, T.f2b(2000.))
    out = []; e.stub(0xBDBCC, fn=lambda m: out.append(round(m.fr(4), 3)))
    for a in (0x65C0, 0x65D0, 0x5FB6, 0x5FB7): b(e, a, f.get(f'x{a:04X}', 0))
    go(e, 0xBC87C, regs={4: 0}); return out
def gate(o2, neutral, ad44, lamp):
    e = mk(C); b(e, 0x9741, o2); e.stub(0x299AC, r0=neutral); b(e, 0xAD44, ad44); b(e, 0xAE0F, lamp); go(e, 0x1BBF0); return b(e, 0x61C0)
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    g = {n: gearbox(r) for n, r in BINS.items()}
    P('S1', len({str(v) for v in g.values()}) == 1 and g['20.19c']['5E94'] == 0 and g['20.19c']['5E98'] == 0, f'automatic gearbox values with no message: {g["20.19c"]}')
    q = {k: flag(*k) for k in ((1, 1, 1, 0), (0, 1, 1, 0), (1, 0, 1, 0), (1, 1, 0, 0), (1, 1, 1, 1))}
    P('S2', [*q.values()] == [1, 0, 0, 0, 0], f'[5FB7] from (frame 0x501, frame 0x512, pedal released, torque not able): {q}')
    c = cut(0), cut(1); P('S3', c == ((1, 1), (1, 0)), f'overrun cut wanted before and after, request 0 / 1: {c}')
    f = dict(none=fall(), clutch=fall(x65D0=1), request=fall(x5FB7=1), other=fall(x5FB6=1)); P('S4', f['none'] == [25.] and f['request'] == [10.] == f['clutch'], f'torque request 200 -> 10, value after one pass (the run-down starts at the 2000 rpm ceiling, 25): {f}')
    h = gate(0, 0, 0, 0), gate(1, 0, 0, 0), gate(0, 2, 0, 0), gate(0, 0, 1, 0), gate(1, 2, 1, 1); P('S5', h == (0, 1, 1, 1, 0), f'cruise refused [61C0]: none, [9741], neutral switch code, [AD44], all with [AE0F] = 1: {h}')
    e = mk(C); e.write(A(0x43FC), 4, T.f2b(.7)); s = []
    for st, v in ((0, .7), (1, .65), (1, .2), (0, .1), (1, .5)): b(e, 0x7C9D, st); e.write(A(0x43FC), 4, T.f2b(v)); go(e, 0x1FCF0); s.append(round(T.b2f(e.read(A(0x639C), 4)), 2))
    P('S6', s == [0, .65, .65, 0, .5], f'[639C] holds the rear O2 value from the first pass with [7C9D] on: {s}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
