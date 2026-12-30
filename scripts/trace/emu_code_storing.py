#!/usr/bin/env python3
"""Row 155: from a failed test to a stored code and the lamp, drive by drive.  Class Car is reused by emu_code_healing.py."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, ' PASS ' if ok else ' FAIL ', s)
W16 = lambda a: int.from_bytes(C[a:a+2], 'big')
IDX = {}
for _i in range(195):
    if C[0x9A770+_i] == 1: IDX.setdefault('P%04X' % W16(0x9A834+20*_i+4), _i)
CNT = dict(general=0x3714, warmups=0x3716, misfire=0x3712, lean=0x3706, rich=0x3708, lean_b=0x370A, rich_b=0x370C, mix1=0x370E, mix2=0x3710)

class Car:
    """The real report / key-on / key-off / lamp functions; only the interrupt mask calls and the event queue are replaced."""
    def __init__(s, rom=C):
        s.e = e = mk(rom); s.q = []
        for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(x, r0=0)
        def queue(m):
            if m.R[5] & 0xFFFF == 0 and m.R[4] & 255 == 0: s.q.append([m.read(m.R[6]+4*i, 4) for i in range(3)])
        e.stub(0xDCE4, fn=queue)
        for a, b in ((0x3400, 0x3E00), (0x2BE0, 0x2C00), (0x2550, 0x2560), (0x2E20, 0x2E22), (0x3078, 0x307C)):
            for x in range(a, b, 2): e.write(A(x), 2, 0x00FF)
        e.write(A(0xB71C), 2, 0); call(e, 0x9E96C)                    # "clear codes": the normal starting point
        e.write(A(0x36F4), 2, 0x00FF)
    def start(s, warm=1, counts=1):
        e = s.e
        for a, b in ((0xAD40, 0xAFA0), (0x9FB0, 0xA000)):
            for x in range(a, b): e.write(A(x), 1, 0)
        e.write(A(0x8E98), 1, 0); e.write(A(0xA179), 1, 0); e.write(A(0x65F6), 1, 0); call(e, 0x9EB62)
        e.write(A(0xAF3B), 1, counts); e.write(A(0xAF3C), 1, warm)
    def test(s, code, bad):
        e = s.e; e.call(0x9ED90 if bad else 0x9EDEC, regs={4: IDX[code]})
        while s.q:
            for k, v in enumerate(s.q.pop(0)): e.write(A(0xBE00)+4*k, 4, v)
            e.call(0xA24DA, regs={4: A(0xBE00)})
    def end(s): call(s.e, 0x9ED4C)
    def bits(s, code):
        r = C[0x9A834+20*IDX[code]:][:20]; b = lambda a: int(bool(s.e.read(A(a), 1) & r[3]))
        return ''.join(n for n, a in (('N', 0xAD52+r[2]), ('p', 0x399E+2*r[2]), ('S', 0x3B06+2*r[2])) if b(a)) or '-'
    def lamp(s): call(s.e, 0x9DEAC); call(s.e, 0x155F8); return s.e.read(A(0x5DE1), 1)
    def cnt(s, n): return s.e.read(A(CNT[n]), 1)
    def drive(s, code, what, **k):
        """what: b = test fails, g = test passes, - = test never runs. Returns bits+lamp while driving, bits after key-off."""
        s.start(**k)
        if what in 'bg': s.test(code, what == 'b')
        r = s.bits(code) + ('*' if s.lamp() else ''); s.end(); return r, s.bits(code)
MIS = ('P0300', 'P0301', 'P0302', 'P0303', 'P0304')
def story(code, plan, **k):
    c = Car(); return c, [c.drive(code, w, **k) for w in plan]

def drives(a): return story(*a)[1]
if __name__ == '__main__':
    from concurrent.futures import ProcessPoolExecutor; pool = ProcessPoolExecutor(6)
    # letters: N = failed this drive, p = failed last time (kept), S = stored for good, * = lamp on
    one = [x for x in IDX if C[0x9A834+20*IDX[x]] == 0 and C[0x9A834+20*IDX[x]+7] == 1]
    two = [x for x in IDX if C[0x9A834+20*IDX[x]] == 0 and C[0x9A834+20*IDX[x]+7] == 2 and x not in MIS]
    r = {x: v[0] for x, v in zip(one, pool.map(drives, [(x, 'b') for x in one], chunksize=8))}
    bad = {x: v for x, v in r.items() if 'S' not in v[0] or '*' not in v[0]}
    report('S1', not bad and len(one) > 60, f'{len(one)} one-drive codes: stored and lamp on in the same drive; exceptions {bad}')
    r = dict(zip(two, pool.map(drives, [(x, 'bb') for x in two], chunksize=6)))
    bad = {x: v for x, v in r.items() if not ('S' not in v[0][0]+v[0][1] and '*' not in v[0][0] and 'S' in v[1][0] and '*' in v[1][0])}
    report('S2', not bad and len(two) > 20, f'{len(two)} two-drive codes: first drive kept as "p" only, no lamp; stored with the lamp in the second; exceptions {bad}')
    a = story('P0101', 'bgb')[1]; b = story('P0101', 'b---b')[1]
    report('S3', 'S' not in a[2][0] and 'S' in b[4][0], f'good drive between: starts over {a}; test not run between: still counts {b}')
    c = Car(); c.start(counts=0); c.test('P0103', True); x = c.bits('P0103')
    d = Car(); d.drive('P0101', 'b'); d.start(counts=0); d.test('P0101', True); y = d.bits('P0101'); d.e.write(A(0xAF3B), 1, 1); d.test('P0101', True); z = d.bits('P0101')
    report('S4', 'S' in x and 'S' not in y and 'S' in z, f'before 1 s of running: one-drive code {x}, second failure of a two-drive code {y}; reported again after 1 s {z}')
    f = [x for x in range(195) if C[0x9A770+x] == 0 and C[0x9A834+20*x] == 0][:20]; hit = []
    for i in f:
        c = Car(); c.start(); IDX['x'] = i; c.test('x', True); hit.append(c.bits('x'))
    report('S5', set(hit) == {'-'}, f'20 codes that are off: a failed test leaves nothing {set(hit)}')
    m = {}
    for rec, cell in ((39, 0x9FE4), (40, 0x9FE2)):
        c = Car(); v = []; IDX['r'] = rec
        for d in range(2):
            c.start(); c.e.write(A(0x9FE4), 2, 0); c.e.write(A(cell), 1, 0xFF); c.test('r', True); v.append((c.bits('P0301'), c.lamp())); c.end()
        m[rec] = v
    report('S7', all(v == [('Np', 0), ('NpS', 1)] for v in m.values()), f'misfire tests (records 39 and 40), code P0301 and lamp over two failing drives: {m}')
    c = Car(); c.start(); a = c.lamp(); c.e.write(A(0xA179), 1, 1); b = c.lamp()
    report('S8', (a, b) == (0, 1), f'lamp also follows bit 0 of [A179] with no code stored: {a} -> {b}')
    v = []
    for mode in (0xFF, 0xA5):
        c = Car(); c.start(); c.e.write(A(0x36F4), 2, mode << 8 | (~mode & 255)); c.test('P0103', True); v.append(c.bits('P0103'))
    report('S9', v == ['N', 'N'], f'in the two service test modes a failed test is only noted for this drive: {v}')
    same = all(BINS[k][0x9A834:0x9A834+20*195] == C[0x9A834:0x9A834+20*195] for k in BINS)
    report('S6', same, 'code record table is the same in stock, 20.19c and 20.19e')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK))
