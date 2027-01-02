#!/usr/bin/env python3
"""Plan row 970, item 1705: 118 functions of the system layer (0x000000 to 0x00FFFF) read blind, the points that differed.

    python3 scripts/trace/blind_system_layer.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


class Chip(E.Emu):
    """the emulator with the chip registers 0xFFFFC000.. as plain memory; `regs` lists every write, `force` fixes what a read gives"""
    def __init__(s):
        super().__init__(IMG); s.init[:] = b'\x01' * len(s.init); s.io = {}; s.regs = []; s.force = {}
        for a in range(0x2000, 0xB000, 4): s.write(A(a), 4, 0)
        for f in (0x317C, 0x3190, 0xBE81C, 0xBE82C): s.stub(f, r0=0)
        s.stub(0xE6E4, fn=lambda m: m.bits(2)); s.stub(0xE6C4, fn=lambda m: m.bits(1))    # these two write the status register, which the emulator refuses

    def bits(s, n):
        a, b = s.R[4], s.R[5] & ((1 << 8 * n) - 1); v = s.read(a, n); s.write(a, n, v | b if s.R[6] & 0xFFFF else v & ~b)

    def read(s, a, n):
        a &= 0xFFFFFFFF
        if a < A(0xC000): return super().read(a, n)
        return s.force[a] if a in s.force else int.from_bytes(bytes(s.io.get(a + i, 0) for i in range(n)), 'big')

    def write(s, a, n, v):
        a &= 0xFFFFFFFF
        if a < A(0xC000): return super().write(a, n, v)
        s.regs.append((a & 0xFFFF, v & ((1 << 8 * n) - 1)))
        for i, b in enumerate((v & ((1 << 8 * n) - 1)).to_bytes(n, 'big')): s.io[a + i] = b

    def go(s, a, **k): s.steps = 0; s.call(a, **k); return s.R[0]


# Q1 throttle sensors 0x00D658: what a bad reading does
e = Chip(); [e.ram_u16(A(a), v) for a, v in ((0x8DB8, 63675), (0x8DBA, 63675), (0x8DBC, 3539), (0x8DBE, 15000), (0x4028, 30000))]; r = []
for raw in (20000, 65000, 65000, 65000, 65000, 20000, 65000, 65000, 20000):
    e.ram_u16(A(0x4024), raw); e.go(0xD658); r.append(round(e.read_f32(A(0x44B4)), 1))
tell('Q1', r == [38.1, 38.1, 38.1, 124.0, 124.0, 38.1, 38.1, 38.1, 38.1], f'plate reading [44B4] for raw 20000, then 4 x 65000 (over the limit), 20000, 2 x 65000, 20000: {r}')
# Q2 0x006642: a counter, or 255 when its overflow mark is set
def q2(i, mark):
    e = Chip(); [e.io.__setitem__(A(0xF680 + 2 * k), 10 + k) for k in range(6)]; e.io[A(0xF69F)] = mark; return e.go(0x6642, regs={4: i})
r = [q2(i, 0) for i in range(6)], [q2(i, 1 << i) for i in range(6)], q2(2, 0x3B); tell('Q2', r == ([10, 11, 12, 13, 14, 15], [255] * 6, 12), f'counters 10..15, no mark / own mark / only the other marks: {r}')
# Q3 0x004826 writes A/D registers, no serial ones
e = Chip(); e.go(0x4826, regs={4: 0}); r = sorted({a for a, _ in e.regs}); serial = [a for a in r if 0xF000 <= a < 0xF030]
tell('Q3', not serial and {0xF818, 0xF819, 0xF838, 0xF839, 0xF76E, 0xF72E} == set(r), f'registers written: {[hex(a) for a in r]}; last mode bytes {e.io[A(0xF818)]:#x} {e.io[A(0xF838)]:#x}')
# Q4 0x00157A: 0 = message complete, -2 = more to come, 1 = wrong order
def q4(length, have, number, last):
    e = Chip(); e.ram_u16(A(0x8098), last); e.ram_u16(A(0x8096), have); e.ram_u8(A(0x800F), length)
    for i in range(8): e.ram_u8(A(0x9000 + i), 0x20 | number if i == 0 else i)
    v = e.go(0x157A, regs={4: A(0x9000)}); return v - (1 << 32) if v >> 31 else v
r = {'13 of 13 bytes': q4(13, 6, 1, 0), '13 of 20 bytes': q4(20, 6, 1, 0), 'frame 2 after 0': q4(20, 6, 2, 0)}; tell('Q4', list(r.values()) == [0, -2, 1], f'answer: {r}')
# Q5 0x00C3DA on a marked cam valve
e = Chip(); e.ram_u8(A(0x43F8), 1); e.ram_u16(A(0x4434), 26214); e.ram_f32(A(0x43DC), 0.3); e.ram_f32(A(0x43BC), .95); r = []
for _ in range(60):
    e.go(0xC3DA); r.append((round(e.read_f32(A(0x43BC)), 4), e.read_u8(A(0x43F8))))
runs = []
for d, _ in r:
    if runs and runs[-1][0] == d: runs[-1][1] += 1
    else: runs.append([d, 1])
tell('Q5', len(runs) == 11 and runs[-1][0] == .3 and r[-1][1] == 0, f'[duty, passes]: {runs}')
# Q6 0x00AA4C: knock reading forced while the window is waiting (4), open (3), done (2)
def q6(state):
    e = Chip(); e.ram_u8(A(0x4327), state); e.ram_u8(A(0x4326), 2); e.ram_u8(A(0x4308), 0xFF); e.ram_f32(A(0x4304), -1.); e.force[A(0xF480)] = 0x20
    e.stub(0x4912, r0=0x8000); e.stub(0xAB60); e.go(0xAA4C); return e.read_u8(A(0x4327)), e.read_u8(A(0x4308)), e.read_f32(A(0x4304))
r = {s: q6(s) for s in (4, 3, 2)}; tell('Q6', r[4] == r[3] == (2, 2, 2.5) and r[2] == (2, 255, -1.), f'(state, cylinder, volts) after it, by state before: {r}')
# Q7 0x00B8A8: how far out of step the timers may be
class Stop(Exception): pass
def q7(off):
    e = Chip(); e.io.update({A(0xF430) + i: b for i, b in enumerate((0x8000 << 4).to_bytes(4, 'big'))})
    for a in (0xF440, 0xF442, 0xF600, 0xF602, 0xF4A0, 0xF4C0, 0xF4E0, 0xF5C0): e.io[A(a)], e.io[A(a + 1)] = ((0x8000 + (off if a == 0xF600 else 0)) & 0xFFFF).to_bytes(2, 'big')
    log = []; e.stub(0x10800, fn=lambda m: log.append((m.R[4], hex(m.R[5] & 0xFFFF))))
    def halt(m): raise Stop
    e.stub(0xFBA4, fn=halt)
    try: e.go(0xB8A8); return 'goes on', log
    except Stop: return 'stops', log
r = {o: q7(o) for o in (0, 14, 15, -14, -15)}; tell('Q7', [v[0] for v in r.values()] == ['goes on', 'goes on', 'stops', 'goes on', 'stops'], f'timer 0xF600 this many counts off, once: {r}')
# Q8 0x0068E0 raises the memory chip's select line, 0x006828 drops it again
e = Chip(); e.stub(0x6984); e.go(0x68E0); a = e.read(A(0xF76C), 2) & 4; e.go(0x6828, regs={4: 0}); b = e.read(A(0xF76C), 2) & 4; tell('Q8', (a, b) == (4, 0), f'port 0xFFFFF76C bit 2 after 0x0068E0 and after the whole command: {a}, {b}')
# Q9 the 1 ms task also drives the slow output (port 0xFFFFF76C bit 0)
def q9(duty, n=2000, off_at=None):
    e = Chip(); [e.stub(f) for f in (0x10A46, 0x109B8, 0x42CA, 0x4A2C, 0xA59C, 0x4CCE, 0x8E30, 0x910A, 0x48DB8, 0x7F44, 0x4B4DE, 0x35A4)]
    e.ram_u32(A(0x4400), int(duty * 65536)); e.go(0xC694); on = []
    for i in range(n):
        if i == off_at: e.ram_u8(A(0x4448), 1)
        e.go(0xE2FC); on.append(e.read(A(0xF76C), 2) & 1)
    return on
on = q9(.5); up = [i for i in range(1, len(on)) if on[i] > on[i - 1]]; r = {'period, ms': up[1] - up[0], 'share on at 0.5': round(sum(on[up[0]:up[3]]) / (up[3] - up[0]), 3)}
x = q9(.5, off_at=300); y = q9(1., off_at=300); r['ms on after the off mark, duty 0.5'] = sum(x[300:]); r['the same, duty 1.0'] = sum(y[300:])
tell('Q9', r['period, ms'] == 262 and r['share on at 0.5'] == .5 and 0 < r['ms on after the off mark, duty 0.5'] < 131 and r['the same, duty 1.0'] == 1700, f'{r}')
# Q10 0x009F72: a second pulse that begins inside the running one is joined to it
def q10(left, angle):
    e = Chip(); b = 0x4284; e.ram_u32(A(b), 16000); e.ram_f32(A(b + 4), angle); e.ram_u32(A(0x4154), 20000); e.ram_u32(A(0x416C), 0)
    e.io[A(0xF640)], e.io[A(0xF641)] = left.to_bytes(2, 'big'); e.force[A(0xF666)] = 1 if left else 0; e.regs.clear(); e.go(0x9F72, regs={4: 0})
    return e.read(A(0xF640), 2), e.read_u8(A(b + 24))
r = {'idle': q10(0, 0.), 'runs 500 more, next at once': q10(500, 0.), 'runs 500 more, next in 30 deg': q10(500, 30.)}
tell('Q10', r['idle'] == (1000, 0) and r['runs 500 more, next at once'][1] == 0 and r['runs 500 more, next in 30 deg'] == (500, 1), f'(counts left, waiting mark): {r}')
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
