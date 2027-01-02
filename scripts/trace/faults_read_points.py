#!/usr/bin/env python3
"""Plan row 962, item 1159: fault-test points that item 1145 had only read.

    python3 scripts/trace/faults_read_points.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
import glob
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def mk(u8=(), u16=(), f=(), lo=0x2100, hi=0xA800):
    """fresh machine: memory 0, then the given cells"""
    e = E.Emu(IMG); e.init[:] = b'\x01' * len(e.init)
    for a in range(lo, hi, 4): e.write(A(a), 4, 0)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    put(e, u8, u16, f); return e


def put(e, u8=(), u16=(), f=()):
    for a, v in dict(u8).items(): e.ram_u8(A(a), v)
    for a, v in dict(u16).items(): e.ram_u16(A(a), v)
    for a, v in dict(f).items(): e.ram_f32(A(a), float(v))


def go(e, a, **k): e.steps = 0; e.call(a, **k); return e


# B1 brake contacts: eight bad stops in one run, and that contact must not change once
def stops(change_at=None, n=3, wait=700):   # starts with six bad stops already counted, to keep this short
    e = mk(u8={0x65C5: 1}, u16={0x24A4: 0x00FF}); go(e, 0x6CE2E); put(e, u8={0x95C5: 1, 0x95C0: 6, 0x95C1: 6, 0x95C2: 6, 0x95C3: 6}); c5 = 0
    for s in range(1, n + 1):
        put(e, f={0x65FC: 50.}, u8={0x5FC4: 0, 0x5FC5: c5}); [go(e, 0x6CE8A) for _ in range(4)]
        put(e, u8={0x5FC4: 1}); [go(e, 0x6CE8A) for _ in range(4)]; put(e, f={0x65FC: 0.})
        for k in range(wait):
            if s == change_at and k == 300: put(e, u8={0x5FC5: 1})
            if s == change_at and k == 350: put(e, u8={0x5FC5: 0})
            go(e, 0x6CE8A)
            if e.read_u16(A(0x24A4)) != 0x00FF: return 6 + s
    return None
r = {'second contact never moves': stops(), 'it moves once, in the 7th stop': stops(1), 'stops of 3 s': stops(None, 3, 375)}
tell('B1', r['second contact never moves'] == 8 and r['stops of 3 s'] is None, f'bad stop at which [24A4] is set (None = not in 9 stops): {r}')
# B2 front sensor test: pauses by itself
def gate():
    e = mk(u8={0xAE09: 1, 0x94B9: 0, 0x94A2: 0, 0x94A3: 60, 0x94A5: 0, 0x7449: 1}, u16={0x67EC: 60000, 0x9486: 0, 0x952A: 6000, 0x952C: 100}, f={0x40C8: 20., 0x6898: 700., 0x6350: 85., 0x653C: 1., 0x9414: 1.})
    for a, v in ((0x582AC, 1), (0x582D2, 1), (0x584C8, 1)): e.stub(a, r0=v)
    sp = E.STACK_TOP - 64; edges = []; last = 0
    for k in range(1, 3000):
        for i, v in enumerate((1, 1, 0, 0)): e.write(sp + 4 * i, 4, v)
        e.write(A(0x94B3), 1, k // 20 & 1); e.write(A(0x94B4), 1, k // 20 & 1); e.steps = 0; e.call(0x693EC, regs={4: 0x97740, 5: 1, 6: 1, 7: 1, 15: sp}); v = e.read_u8(A(0x94B1))
        if v != last: edges.append((k, v)); last = v
    return edges
r = gate(); d = [b[0] - a[0] for a, b in zip(r, r[1:])]
tell('B2', len(d) >= 2 and abs(d[0] - 938) < 8 and abs(d[1] - 938) < 8, f'every condition kept good: (pass, [94B1]) {r}; so on and off for {d} passes of 8 ms = {[round(x * .008, 1) for x in d]} s')
# B3 crank learning: the two load rows above the light one, by rpm column
def rows(learn0):
    e = mk(); e.stub(0x7C4D4, r0=0); w = []; e.stub(0x7C81A, r0=0)
    for c in range(4):
        for row, v in enumerate((100, 200, 300)):
            for col in range(4): e.write(A(0x25CC + 312 * c + 52 * row + 4 * col), 2, v + col); e.write(A(0x25CE + 312 * c + 52 * row + 4 * col), 2, 0xFFFF - v - col)
    go(e, 0x7B2D2); return {row: [e.read_u16(A(0x25CC + 52 * row + 4 * col)) for col in range(4)] for row in range(3)}
r = rows(1); tell('B3', r[1] == [100, 101, 102, 203] and r[2] == [100, 101, 102, 303], f'cylinder 1, start 100.. / 200.. / 300.. by load row; after, columns 700, 1000, 1500, 2000 rpm: {r}')
# B4 front sensor: share of falling time in a stretch of 500 passes or more
def share(rise, fall, length):
    e = mk(u8={0x94AE: 0, 0x953C: 1}, u16={0x9482: rise, 0x9476: fall, 0x947E: length}); e.stub(0x582AC, r0=1); go(e, 0x68F62); return round(e.read_f32(A(0x93D4)), 2), e.read_f32(A(0x93DC)), e.read_f32(A(0x93C0))
r = {k: share(*k) for k in ((400, 400, 1000), (600, 200, 1000), (600, 200, 400))}
tell('B4', r[400, 400, 1000] == (.5, 3200., 3200.) and r[600, 200, 1000][0] == .25 and r[600, 200, 400] == (0., 0., 0.), f'(rising, falling, length in passes): ([93D4] falling share, [93DC] ms rising, [93C0] ms falling) {r}')
# B5 single-cylinder coil test: starts at the asked cylinder, then takes whichever is next
def coil(every, n=60):
    e = mk(u8={0xA157: 1}, u16={0x2BFE: 0xFFFF, 0x9FAE: 1}); e.write(A(0x2BFA), 1, every); e.write(A(0xA17C), 1, 1); e.stub(0x46BCC, r0=0); hit = []
    for k in range(n):
        b = [e.read_u8(A(x)) for x in range(0xA1FA, 0xA1FE)]; c = (0, 2, 1, 3)[k % 4]; go(e, 0x7BF3C, regs={4: c}); n_ = [e.read_u8(A(x)) for x in range(0xA1FA, 0xA1FE)]
        hit += [i for i in range(4) if b[i] == 0 and n_[i] == 1]
    return hit[:8]
r = {x: coil(x) for x in (4, 5, 7)}
tell('B5', all(v[0] == 0 for v in r.values()) and len(set(r[4])) == 1 and len(set(r[5])) > 1, 'cylinder 1 asked for; place in the firing order chosen each time, by "one in N": ' + str({k: [x + 1 for x in v] for k, v in r.items()}))
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
