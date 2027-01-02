#!/usr/bin/env python3
"""Plan row 948, item 1147: points the blind reading of the medium fuel functions turned up.

    python3 scripts/trace/blind_medium_fuel.py"""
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


# M1 forgetting the last start
def forget(coolant, batt, limit=2200):
    e = mk(f={0x6350: coolant, 0x4130: batt}, u16={0x3158: 0x01FE, 0x315A: 0x01FE, 0x315C: 0x01FE}); e.stub(0x24CA0, r0=0); e.stub(0xDCE4, r0=0)
    for n in range(1, limit):
        go(e, 0x2F768)
        if e.read_u8(A(0x3158)) == 0: return n
    return None
r = {(c, b): forget(c, b) for c in (-10., 20., 60., 90.) for b in (12.5, 10.5)}
tell('M1', all(r[c, 10.5] == 63 for c in (-10., 20., 60., 90.)) and r[20., 12.5] > 1000 and r[90., 12.5] == 63, f'key off: passes of 32 ms until the last start is forgotten, by (coolant C, battery V): {r}')
# M2 what marks a restart
def restart(rpm, crank, stopped, old=0):
    e = mk(u16={0x72C6: crank - 1}, u8={0x7E50: stopped, 0x65C2: 1}, f={0x6624: rpm, 0x6350: 50.}); go(e, 0x2F57E); seen = e.read_u8(A(0x315A)), e.read_u8(A(0x315C))
    put(e, u8={0x65C2: 0, 0x7E50: 0}, f={0x6624: 0.}); go(e, 0x2F57E); put(e, u8={0x65C2: 1}); go(e, 0x2F57E); return seen, e.read_u8(A(0x3158))
r = {'ran over 800 rpm': restart(900., 10, 1), 'cranked 500 passes': restart(200., 500, 1), 'cranked shortly': restart(200., 100, 1), 'ran, [7E50] never set': restart(900., 10, 0)}
tell('M2', [v[1] for v in r.values()] == [1, 1, 0, 0], f'([315A], [315C]) after the run, restart mark [3158] at the next crank: {r}')
# M3 start of the rear sensor trim rewrites the kept value
def seed(v):
    e = mk(f={0x318C: v}); go(e, 0x35E88); return round(e.read_f32(A(0x318C)), 4), round(e.read_f32(A(0x7944)), 4)
r = {v: seed(v) for v in (-.03, -.02, -.005, 0., .005, .02, .03)}
tell('M3', r[.03][0] != .03 and r[-.03][0] != -.03 and r[.02][0] == .02, f'kept rear trim [318C] before: (after, [7944]) {r}')
# M4 the step named "write" only compares
def block(diff):
    e = mk(f={0x4130: 12.}); rd = []; e.stub(0x6884, r0=0); e.stub(0x6B5A, fn=lambda m: rd.append((m.R[4], m.R[5])), r0=0); w = [0x1111 * (i + 1) for i in range(6)]
    def six(m):
        for i in range(6): m.ram_u16(A(0x7246 + 2 * i), w[i])
    e.stub(0x2EA98, fn=six, r0=0); k = iter([w[i] ^ (i == 2 and diff) for i in range(6)]); e.stub(0x67A6, fn=lambda m: m.R.__setitem__(0, next(k))); go(e, 0x2E968)
    return rd, [e.read_u8(A(0x725D + i)) for i in range(6)], e.read_u8(A(0x7264))
r = {d: block(d) for d in (0, 1)}
tell('M4', all(x[0] == [(0, 483 + i) for i in range(6)] for x in r.values()) and r[0][1:] == ([0] * 6, 1) and r[1][1] == [0, 0, 1, 0, 0, 0], f'0x02E968 reads six chip words and marks the ones that differ; marks, [7264] = nothing to write: same {r[0][1:]}, one different {r[1][1:]}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
