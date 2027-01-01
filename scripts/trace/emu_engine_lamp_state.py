"""Item 393: byte [AD44] is the check-engine lamp, and what it takes away.  Runs the real code."""
import sys; sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
K = (0x3714, 0x3706, 0x3708, 0x3712, 0x370A, 0x370C, 0x370E, 0x3710)
def go(e, f, **k): e.steps = 0; e.call(f, max_steps=10**5, **k)
def b(e, a, v=None): return e.read(A(a), 1) if v is None else e.write(A(a), 1, v)
def lamp(rom, low=None, n=2, keyoff=0):
    e = mk(rom)
    for a in K: b(e, a, 3)
    if low: b(e, low, n)
    b(e, 0x8E98, keyoff); go(e, 0x9DEAC); return e, b(e, 0xAD44), b(e, 0xAD4B), b(e, 0x36EC)
def cruise(e):
    b(e, 0x5FCA, 1); b(e, 0x5FD2, 1); e.stub(0x299AC, r0=0); go(e, 0x1BBF0); go(e, 0x188A8); return b(e, 0x61C0), b(e, 0x5FCA)
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    r = {nm: (lamp(rom)[1:], [lamp(rom, a)[1:] for a in K]) for nm, rom in BINS.items()}
    P('L1', all(v[0][:2] == (0, 0) and all(x == (1, 1, 1) for x in v[1]) for v in r.values()), f'(state, lamp pattern, kept copy): all eight counts at 3, then each one at 2: {r["20.19c"]}; same in all three')
    q = [lamp(C, 0x3714, n)[1] for n in range(4)]; P('L2', q == [1, 1, 1, 0] and lamp(C, 0x3714, 0, 1)[1] == 0, f'good drives 0..3 -> {q}; key off -> 0')
    c = cruise(lamp(C)[0]), cruise(lamp(C, 0x3714)[0]); P('L3', c == ((0, 1), (1, 0)), f'(cruise refused, cruise main) lamp off / on: {c}')
    e = lamp(C)[0]; b(e, 0x9756, 1); go(e, 0x70242); d = cruise(e); P('L4', d == (1, 0), f'lamp off, throttle fault with the 3000 rpm cut: {d}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
