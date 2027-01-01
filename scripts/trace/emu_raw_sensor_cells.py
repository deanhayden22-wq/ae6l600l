#!/usr/bin/env python3
"""Row 229: what the raw sensor cells 0xFFFF4040..44C4 really hold; each writer run once with a known input."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, C, mk
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda a: struct.unpack('>f', C[a:a+4])[0]
F = lambda e, a, v: e.write(A(a), 4, T.f2b(v))
G = lambda e, a: T.b2f(e.read(A(a), 4))
near = lambda a, b, t=.01: abs(a - b) <= t * max(1, abs(b))
def fresh():
    e = mk(C); e.stub(0x317C, r0=0); e.stub(0x3190, r0=0); e.stub(0xBE81C, r0=0); e.stub(0xBE82C, r0=0); return e
if __name__ == '__main__':
    e = fresh(); r = []
    for v in (1.5, 3.0, 4.38):
        e.write(A(0x4042), 2, round(v * 65536 / 5)); e.steps = 0; e.call(0x4A2C, max_steps=5000); r.append(round(G(e, 0x40B4), 2))
    report('C1', r == sorted(r) and r[0] > 0 and r[2] > 100, f'[4042] at 1.5, 3.0, 4.38 V gives [40B4] = {r} g/s')
    e = fresh(); e.write(A(0x402C), 2, 40000)
    for _ in range(3000): e.steps = 0; e.call(0x5A20, max_steps=5000)
    b = G(e, 0x4130); k = b / 40000
    report('C2', 8 < b < 20, f'[402C] = 40000 settles [4130] at {b:.2f} V (full scale {k*65535:.1f} V)')
    r = []
    for t in (0, 5, 12, 23):
        e = fresh(); e.write(A(0x4174), 4, 20000); e.write(A(0x4184), 4, 0)
        for a, n in ((0x41B8, 1), (0x41B9, 1)): e.write(A(a), n, 0)
        for i in range(6): e.write(A(0x41A0 + 4 * i), 4, 20000)
        for _ in range(7): e.steps = 0; e.call(0x7B14, regs={4: t}, max_steps=5000)
        r.append((t, G(e, 0x4168), round(G(e, 0x4150))))
    ok = all(near(a, (30 * t - 10) % 720) for t, a, _ in r) and len({x[2] for x in r}) == 1 and near(r[0][2], g(0x7C04) / 120000)
    report('C3', ok, f'(step, crank angle [4168], rpm [4150]) with six steps of 20000 ticks: {r}')
    e = fresh(); e.write(A(0x4032), 2, 30000)
    for a in (0x432C, 0x432E): e.write(A(a), 2, 0)
    e.call(0xACFC, max_steps=5000)
    report('C4', e.read(A(0x432C), 2) == 30000 and near(G(e, 0x4328), 30000 * 5 / 65536 * g(0xD8AF0) + g(0xD8AF4)), f'[4032] = 30000 goes to [432C]; [4328] = {G(e, 0x4328):.2f} by the tank pressure scaling 0x0D8AF0')
    e = fresh(); e.write(A(0x4050), 2, 13107); e.call(0xC5FC, max_steps=5000)
    report('C5', near(G(e, 0x43FC), 1.0), f'[4050] = 13107 gives [43FC] = {G(e, 0x43FC):.3f} V')
    e = fresh(); e.write(A(0x4024), 2, 11111); e.write(A(0x4028), 2, 22222); e.write(A(0x44C0), 2, 0)
    for a in (0x8DB8, 0x8DBA): e.write(A(a), 2, 0)
    for a in (0x8DBC, 0x8DBE): e.write(A(a), 2, 65535)
    e.call(0xD64C, max_steps=5000)
    report('C6', e.read(A(0x44BC), 2) == 11111 and e.read(A(0x44BE), 2) == 22222, f'[4024], [4028] go to [44BC], [44BE]; degrees [44B4] = {G(e, 0x44B4):.2f}, [44B8] = {G(e, 0x44B8):.2f}')
    r = []
    for inj, ticks in ((0, 50000), (1, 100000), (3, 70000)):
        e = fresh(); st = []; e.stub(0x11848, fn=lambda m: st.append((m.R[4] & 0xFFFFFFFF, m.R[5] & 0xFFFFFFFF)))
        e.call(0xA4E0, regs={4: inj, 5: ticks}, max_steps=5000); r.append((inj, ticks, e.read(A(0x4294 + 28 * inj), 4), hex(st[0][0]), st[0][1]))
    report('C7', [x[2] for x in r] == [0, 34465, 4465] and all(x[2] + x[4] == x[1] for x in r), f'(injector, ticks wanted, rest [4294+28i], register, ticks set): {r}')
    e = fresh(); pr = e.read
    e.read = lambda a, n, _r=e.read: 7000 + (a & 31) if (a & 0xFFFFFFFF) >= 0xFFFFF800 else _r(a, n)
    e.write(A(0x40AD), 1, 12); e.call(0x43EE, max_steps=5000); r = [e.read(A(0x407C + 2 * i), 2) for i in range(12)]
    report('C8', r == [7000 + 2 * i for i in range(12)], f'channels 12 to 23 of the converter go to [407C]..[4092] in one block: {r[:3]}..')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
