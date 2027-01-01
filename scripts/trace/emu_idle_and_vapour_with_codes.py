"""Item 394: idle air and vapour valve with a stored code.  Runs the real code."""
import re, sys; sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
src = open('scripts/trace/emu_purge_permission.py').read(); ns = {'__file__': 'scripts/trace/emu_purge_permission.py', '__name__': 'purge'}
exec(compile(src[:src.index('\nR = [T.REAL')], 'purge', 'exec'), ns); M = ns['M']
G = {0x297A0: 'speed sensor P0500', 0x297B0: 'coolant sensor', 0x297D0: 'MAP sensor', 0x29808: 'front O2', 0x29828: 'mixture P0171/2', 0x298C8: 'MAF sensor', 0x29B40: 'throttle, 3000 rpm cut', 0x29B60: '[9742]', 0x299BC: 'network [971C]', 0x299AC: 'neutral switch'}
def go(e, f): e.steps = 0; e.call(f, max_steps=10**5)
def quiet(rom, code):
    e = mk(rom)
    for g in G: e.stub(g, r0=2 if g == code else 0)
    for a in (0x29818, 0x29824, 0x29BA4): e.stub(a, r0=0)
    return e
def feedback(rom, code):
    e = quiet(rom, code); f = lambda a, v: e.write(A(a), 4, T.f2b(v)); b = lambda a, v: e.write(A(a), 1, v)
    f(0x6624, 850.); f(0x895C, 800.); f(0x890C, 850.); f(0x8B60, 0.); b(0x6254, 1); b(0x85D7, 1); b(0x65C0, 1); b(0x65C5, 1)
    for a in (0x8914, 0x8916, 0x8918, 0x891A): e.write(A(a), 2, 0)
    e.write(A(0x67EC), 2, 5000); e.write(A(0x8912), 2, 8); r = 0
    for _ in range(60): go(e, 0x50A5A); r |= e.read(A(0x8910), 1)
    return r
def floor(rom, code):
    """minimum idle air, throttle closed at standstill, idle feedback running"""
    e = quiet(rom, code); f = lambda a, v: e.write(A(a), 4, T.f2b(v))
    f(0x6624, 850.); f(0x65FC, 0.); f(0x6350, 90.); e.write(A(0x6254), 1, 1); e.write(A(0x85D7), 1, 1); e.write(A(0x8912), 2, 8); f(0x88F4, 0.)
    for _ in range(60): go(e, 0x50720)
    return round(T.b2f(e.read(A(0x88F4), 4)), 2)
def vapour(code):
    m = M()
    if code: m.e.stub(code, r0=2)
    return m.purge(5).g(0x6A29) >> 7
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    r = {n: {'none': feedback(rom, 0), **{G[g]: feedback(rom, g) for g in G}} for n, rom in BINS.items()}
    P('I1', all([k for k, v in x.items() if not v] == ['speed sensor P0500', 'MAP sensor', '[9742]'] for x in r.values()), f'idle speed feedback [8910] with each code: {r["20.19c"]}')
    q = {n: {'none': floor(rom, 0), **{G[g]: floor(rom, g) for g in (0x297A0, 0x298C8, 0x297D0)}} for n, rom in BINS.items()}
    P('I2', all(list(x.values()) == [0., 1., 1., 0.] for x in q.values()), f'minimum idle air g/s: {q["20.19c"]}')
    v = {'none': vapour(0), **{G[g]: vapour(g) for g in (0x29828, 0x29808, 0x298C8, 0x29B40, 0x297B0, 0x297D0)}}
    P('I3', v['none'] == 1 and v['mixture P0171/2'] == 0, f'closed-loop vapour purge allowed: {v}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
