#!/usr/bin/env python3
"""Plan row 944, item 1144: the statements item 1134 left as only read.

    python3 scripts/trace/unrun_last.py"""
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


def cell(o): return struct.unpack('>I', IMG[o:o + 4])[0]


import struct
# R1 which bins have the rear sensor codes on
T = {'P0137': 0x9A799, 'P0140': 0x9A7E2, 'P013A': 0x9A815}; F = sorted(glob.glob('rom/*.bin')); B = {os.path.basename(f): open(f, 'rb').read() for f in F}; st = B['ae5l600l.bin']
r = {k: (st[a], {b[a] for n, b in B.items() if n != 'ae5l600l.bin'}) for k, a in T.items()}
tell('R1', r['P0137'] == r['P0140'] == (1, {0}) and r['P013A'] == (1, {1}), f'switch byte in stock / in the {len(B) - 1} tuned bins: {r}')
# R2 cam rest angles forgotten
def pair(v): return v << 16 | (~v & 0xFFFF)
e = mk(f={0x24E8: 12., 0x24EC: 13.}, u16={0x24F0: 0x0100}); go(e, 0x6E760); r = [e.read_u32(A(a)) for a in (0x24E8, 0x24EC)], e.read_u16(A(0x24F0))
tell('R2', r == ([0x0000FFFF] * 2, 0x00FF), f'0x06E760: kept cam rest angles [24E8] [24EC] {r[0][0]:08X}, learned byte [24F0] {r[1]:04X} (0 with its inverse)')
# R3 wake-up timer bookkeeping at the start
def wake(timer=0, off=0, stop=0, ask=5., now=9., late=3, n=1, armed=0):
    e = mk(u8={0x8E98: timer, 0x36A0: stop, 0x35F8: armed, 0x369E: late, 0x3694: n, 0x360C: 4}, f={0x3674: ask, 0x8EB0: now}); hit = []
    e.stub(0x973B0, fn=lambda m: hit.append(1)); go(e, 0x9710C); return bool(hit), e.read_u8(A(0x360C)), e.read_u8(A(0x35F4))
r = {'woken by the timer': wake(timer=1), 'early, late count behind': wake(now=3., late=3, n=1), 'early, count caught up': wake(now=3., late=3, n=2), 'in time, count over': wake(now=9., late=1, n=2), 'in time, count short': wake(now=9., late=3, n=1)}
print('   0x09710C (verdict routine called, tries [360C], timer seen working [35F4]):', r)
tell('R3', r['woken by the timer'] == (False, 4, 0) and any(v[0] and v[1] == 5 for v in r.values()) and any(v[1] == 0 and v[2] == 1 for v in r.values()), 'wake-up timer: nothing when the timer itself woke the ECU; otherwise a miss (+1, verdict asked) or a proof (count to 0, [35F4] = 1)')
# R4 short misfire window with a code already stored
def mis(rec=None, bad=1, strong=0):
    e = mk(u8={0xA178: 1, 0xA16C: strong, 0x9FE1: bad, 0x9FD1: 60, 0x9FD2: 1}, u16={0x9FA4: 400}, f={0x9F80: .97}); out = []
    if rec: e.ram_u8(A(0x399E + 2 * IMG[0x9A834 + 20 * rec + 2]), IMG[0x9A834 + 20 * rec + 3])
    e.stub(0x9ED90, fn=lambda m: out.append('stored')); e.stub(0x9EE48, fn=lambda m: out.append('passed')); go(e, 0x79D00); return out[0]
r = {'1 bad window': mis(), '1 bad window, pressure or rpm high': mis(strong=1), '3 bad windows': mis(bad=3), '1 bad window, record 40 stored': mis(40), '1 bad window, record 39 stored': mis(39)}
tell('R4', list(r.values())[:4] == ['passed', 'stored', 'stored', 'stored'], f'short misfire window: {r}')
# R5 P0137
def low(state, maf, n=700):
    e = mk(u8={0xA3D4: state, 0xA3AE: 0x80}, f={0x63C4: maf}); e.stub(0x3AB20, r0=0); out = []; e.stub(0x9ED90, fn=lambda m: out.append(k)); e.stub(0x9EDEC, r0=0)
    for k in range(1, n + 1):
        go(e, 0x8070E)
        if out: return k
    return 0
r = [low(2, 20.), low(2, 5.), low(0, 20.)]
tell('R5', 300 < r[0] < 330 and r[2] == 0, f'P0137 (off in the tune) asked after 64 ms passes: rear sensor low at 20 g/s {r[0]}, low at 5 g/s {r[1]}, not low {r[2]} (0 = never in 700)')
# R6 P0140: highest and lowest rear voltage of the lean fuel cuts
def s16(x): return [cell(x + 4 * i) & 0xFFFF for i in range(13)]
s, t, u = s16(0x97F64), s16(0x97FA0), s16(0x97FD4)
def seen(*volts):
    e = mk(f={t[3]: .3, t[4]: .3})
    for v in volts: e.ram_f32(A(0x43FC), v); go(e, 0x818B0)
    return round(e.read_f32(A(t[3])), 2), round(e.read_f32(A(t[4])), 2)
def half(fn, c, v, ready, bad, good):
    e = mk(u8={ready: 1, s[3]: 1, 0xADAC + IMG[0x9A834 + 2280 + 2]: IMG[0x9A834 + 2280 + 3]}, f={c: v}); e.stub(0x582E0, r0=0); out = []
    e.stub(0x9ED90, fn=lambda m: out.append('stored')); go(e, fn); a = e.read_u8(A(u[bad])), e.read_u8(A(u[good])); go(e, 0x815B4); return a, out
k = seen(.1, .7, .4); r = {f'highest {v}': half(0x81120, t[3], v, u[2], 6, 7) for v in (.5, .6)}; r.update({f'lowest {v}': half(0x81468, t[4], v, u[3], 8, 9) for v in (.1, .2)})
tell('R6', k == (.7, .1) and [x[1] for x in r.values()] == [['stored'], [], [], ['stored']], f'P0140 (off in the tune): first cell keeps the highest, second the lowest rear voltage {k}; (bad, good), verdict: {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
