"""Item 389: which kept values come back after a power cut, and which ones "clear codes" wipes.  Runs the real code."""
import sys, json; sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
LO, HI = 0xFFFF2000, 0xFFFF4000
STUBS = (0x3190, 0xBE81C, 0xBE82C, 0xDCE4, 0x6BF0)
def new(rom=C):
    e = mk(rom)
    for a in STUBS: e.stub(a, r0=0)
    e.stub(0x317C, r0=0); rd, wr = e.read, e.write
    chip = lambda a: (a & 0xFFFFFFFF) >= 0xFFFFC000
    e.read = lambda a, n: 0 if chip(a) else rd(a, n)          # chip registers read 0, writes ignored
    e.write = lambda a, n, v: None if chip(a) else wr(a, n, v)
    return e
def go(e, f): e.steps = 0; e.call(f, regs={}, max_steps=3 * 10**6)
def mem(e, lo=LO, hi=HI): return bytes(e.read(a, 1) for a in range(lo, hi))
def fill(e, v, keep=()):
    for a in range(LO, HI):
        if a not in keep: e.write(a, 1, v)
def changed(a, b, lo=LO): return {lo + i for i, (x, y) in enumerate(zip(a, b)) if x != y}
def runs(s):
    out = []
    for a in sorted(s):
        if out and a - out[-1][1] <= 8: out[-1][1] = a
        else: out.append([a, a])
    return [f'{a & 0xFFFF:04X}-{b & 0xFFFF:04X}' for a, b in out]
def writes(e, f):
    w = set(); old = e.write
    def wr(a, n, v):
        a &= 0xFFFFFFFF
        if LO <= a < HI: w.update(range(a, a + n))
        old(a, n, v)
    e.write = wr
    try: go(e, f)
    finally: e.write = old
    return w
MARK = set(range(0xFFFF3C70, 0xFFFF3C80))
if __name__ == '__main__':
    ok = []
    def P(n, c, s): ok.append(c); print(n, 'PASS' if c else 'FAIL', s)
    e = new(); fill(e, 0); go(e, 0x9E754)
    copies = writes(e, 0x9F90A) - MARK
    def rec(e, a, v): e.steps = 0; e.call(0xBDB92, regs={4: a, 5: v}, max_steps=1000)
    rec(e, 0xFFFF3C70, 0); rec(e, 0xFFFF3C78, 0); go(e, 0x9F2E4); writes(e, 0x9F90A); good = mem(e)      # originals and copies now both well formed
    P('K1', len(copies) > 500, f'key-off writes {len(copies)} bytes of copies: {runs(copies)}')
    # a drive changes every original, then power is cut before a key-off
    def drive(e):
        for a in range(LO, HI):
            if a not in copies and a not in MARK: e.write(a, 1, 0x55)
    drive(e); rec(e, 0xFFFF3C70, 0); rec(e, 0xFFFF3C78, 0)
    back = writes(e, 0x9F2E4) - MARK
    same = all(e.read(a, 1) == good[a - LO] for a in back)
    P('K2', same and len(back) > 500, f'start without a finished key-off: {len(back)} bytes put back, all equal to the last key-off: {same}: {runs(back)}')
    drive(e); rec(e, 0xFFFF3C70, 0); rec(e, 0xFFFF3C78, 0xA5A5A5A5)
    n = writes(e, 0x9F2E4) - MARK; P('K3', not n, f'start after a normal key-off: {len(n)} bytes put back')
    drive(e); rec(e, 0xFFFF3C70, 0); rec(e, 0xFFFF3C78, 0); c = sorted(copies)[0]; e.write(c, 1, e.read(c, 1) ^ 0xFF)
    n = writes(e, 0x9F2E4) - MARK; P('K4', not (n - copies), f'one damaged copy: {len(n - copies)} originals put back ({len(n)} bytes of the copies themselves rewritten)')
    e = new(); fill(e, 0); go(e, 0x9E754); w = writes(e, 0x729DC)
    P('K5', 0xFFFF316C not in w, f'"clear codes", test results step 0x0729DC writes {len(w)} kept bytes: {runs(w)}')
    learned = {0xFFFF316C, 0xFFFF3234, 0xFFFF3248}
    miss = back - w; P('K6', not learned & (back | w), f'learned fuel 316C, IAM 3234 and knock grid 3248 in neither: {not learned & (back | w)}; ' f'put back after a power cut but not wiped by 0x0729DC: {runs(miss)}; wiped but not put back: {runs(w - back - copies)}')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok))
