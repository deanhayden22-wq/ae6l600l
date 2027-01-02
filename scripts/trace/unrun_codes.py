#!/usr/bin/env python3
"""Plan row 933, item 1134: statements about codes, sensors, network and cruise that the traces mark "read, not run", each run on the ROM.

    python3 scripts/trace/unrun_codes.py"""
import os, random, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []; rnd = random.Random(933)


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def mk():
    e = E.Emu(IMG)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    return e


def go(e, a, **k): e.steps = 0; e.call(a, **k); return e


# R1 trouble codes P2097 / P2096: limits before and after the code is stored
def count(fn, flag, was, centre):
    e = mk(); e.ram_u8(A(0xA822), 1); e.ram_u8(A(flag), was); e.ram_f32(A(0xA828), centre)
    for a in range(0xA82D, 0xA838): e.ram_u8(A(a), 0)
    for a in (0x3078, 0x307A, 0x307C, 0x307E): e.ram_u16(A(a), 0)
    for _ in range(3): go(e, fn)
    return sum(e.read_u8(A(a)) for a in range(0xA82D, 0xA838)) > 0


lim = {}
for nm, fn, flag, sg in (('P2097', 0x8C578, 0xA824, 1), ('P2096', 0x8C84C, 0xA825, -1)):
    for was in (0, 1):
        on = [k for k in range(0, 60) if count(fn, flag, was, sg * k / 1000.)]; lim[nm, was] = sg * on[0] / 1000. if on else None
print('    counts from a trim centre of', lim)
tell('R1', abs(lim['P2097', 0]) == .028 and lim['P2097', 1] in (.043, .044) and lim['P2096', 0] in (-.024, -.025) and lim['P2096', 1] in (-.030, -.031), 'P2097 / P2096 use +0.043 / -0.030 once the code has failed before')
# R2 CAN fault byte: what clears it
e = mk(); e.ram_u16(A(0x5E40), 0x01FE); e.ram_u16(A(0x5E50), 7); go(e, 0x1675C); a = e.read_u8(A(0x5E40)), e.read_u8(A(0x5E50)); e.ram_u16(A(0x5E40), 0x01FE); e.ram_u16(A(0x5E4A), 9); go(e, 0x16776); b = e.read_u8(A(0x5E40)), e.read_u16(A(0x5E4A))
tell('R2', a == b == (0, 0), 'the network fault byte [5E40] is cleared by the start-up routine and by "clear codes"')
# R3 messages of the automatic gearbox: lost after how many passes
e = mk(); e.stub(0x22CF4, r0=0); e.stub(0x5EA4, r0=1); e.stub(0x16558, r0=0)
for a in range(0x5E40, 0x5EC0, 2): e.ram_u16(A(a), 0)
e.ram_u16(A(0x5E40), 0x00FF); e.ram_u8(A(0x5E42), 1); e.ram_u16(A(0x5EAE), 0x00FF); e.ram_u16(A(0x5EB0), 0x00FF); ch = {}; old = None
for n in range(1, 140):
    go(e, 0x167F0); s = {a: e.read_u8(A(a)) for a in range(0x5E58, 0x5EC0)}
    for k in s:
        if old and old[k] != s[k]: ch.setdefault(k, []).append(n)
    old = s
late = {'%04X' % k: v for k, v in ch.items() if len(v) <= 2 and v[0] > 5}; print('    cells that change late:', late)
tell('R3', late and {v[0] for v in late.values()} <= {62, 63, 64}, 'a missing gearbox message counts as lost at the 63rd pass = 0.5 s (only on a car with the automatic)')


# R4 SI-DRIVE count
def si(pedal):
    e = mk(); e.stub(0x22F92, r0=0); e.ram_f32(A(0x64D8), pedal); e.ram_u8(A(0x5DB5), 3); e.ram_u8(A(0x5E3E), 1); e.ram_u8(A(0x6811), 3); e.ram_f32(A(0x5DE8), -10.); e.ram_u16(A(0x5DEC), 5); go(e, 0x15DB6); return e.read_u16(A(0x5DEC))
v = {p: si(float(p)) for p in (0, 60, 100, 119, 120, 121)}; tell('R4', v == {0: 0, 60: 0, 100: 0, 119: 0, 120: 6, 121: 6}, 'the shift hint count needs a pedal of 120 %% or more, so it stays 0: %s' % v)
# R5 throttle motor supply at start-up
got = []; e = mk(); e.stub(0xE6E4, fn=lambda m: got.append((m.R[4] & 0xFFFFFFFF, m.R[5], m.R[6])), r0=0); e.ram_u8(A(0x8CA8), 1); go(e, 0x55F18)
tell('R5', got == [(0xFFFFF75E, 0x200, 0)] and e.read_u8(A(0x8CA8)) == 0, 'start-up writes 0 to bit 0x0200 of port F75E: throttle motor supply off')
# R6 permanent codes
def perm(v):
    e = mk(); [e.ram_u16(A(0x7204 + 2 * i), 0x300 + i) for i in range(12)]; [e.ram_u16(A(0x3800 + 2 * i), 0x1234) for i in range(8)]; e.ram_u16(A(0x36B8), v << 8 | (v ^ 255)); go(e, 0x2DA5E)
    return [e.read_u16(A(0x7204 + 2 * i)) for i in range(12)], [e.read_u16(A(0x3800 + 2 * i)) for i in range(8)]
x, y = perm(0xA5), perm(0); print('    after the request', x)
tell('R6', x[0] == [0, 0, 0, 0, 0, 65535] * 2 and y[0] == [0x300 + i for i in range(12)], 'the setting 0xA5 in [36B8] empties the four permanent codes in both copies; any other value leaves them')


# R7 cruise: reasons when it is switched off
def why(**k):
    e = mk()
    for a in (0x5E97, 0x5F45, 0x5F47, 0x5EE2, 0x5EE3, 0x6068, 0x8E98): e.ram_u8(A(a), 0)
    e.ram_u8(A(0x5F95), 1); [e.ram_u8(A(0x61CC + i), 0) for i in range(5)]
    for a, v in k.items(): e.ram_u8(A(int(a[1:], 16)), v)
    go(e, 0x1C2A0); return {'%04X' % (0x61CC + i): '%02X' % e.read_u8(A(0x61CC + i)) for i in range(5) if e.read_u8(A(0x61CC + i))}
W = {'ignition going off [8E98]': why(x8E98=1), 'frame 0x512 lost [5F95]': why(x5F95=0), '[6068]': why(x6068=1), 'frames disagree [5F47]': why(x5F47=1), 'frame 0x520 bit [5F45]': why(x5F45=1), 'frame 0x514 [5EE2]': why(x5EE2=1), 'frame 0x514 [5EE3]': why(x5EE3=1), '[5E97] = 2': why(x5E97=2), 'nothing': why()}
for k, v in W.items(): print('    %-28s %s' % (k, v))
tell('R7', not W['nothing'] and len({str(v) for k, v in W.items()}) == 7 and all(len(v) == 1 for k, v in W.items() if k != 'nothing'), 'switched off by ignition or a message: one bit each, in [61CC], [61CE] or [61D0]')
# R8 cruise control after a network fault: the used speed is a fixed 10 km/h (item 290)
def permit(sp):
    e = mk(); e.stub(0x22CF4, r0=1)
    for a in range(0x5F00, 0x61F8): e.ram_u8(A(a), 0)
    e.ram_u8(A(0x8E98), 0); e.ram_u8(A(0x5FCA), 1); e.ram_u8(A(0x5FC0), 5); e.ram_f32(A(0x6624), 2500.); e.ram_f32(A(0x6634), 0.); e.ram_f32(A(0x5FFC), sp); go(e, 0x1A7A4); return e.read_u8(A(0x6165))
v = {s: permit(s) for s in (10., 31.9, 32., 90., 254., 255.)}; tell('R8', v == {10.: 0, 31.9: 0, 32.: 1, 90.: 1, 254.: 1, 255.: 0}, 'cruise control can be set from 32 km/h (20 mph), so not while the speed stands at 10 km/h after a network fault: %s' % v)
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
