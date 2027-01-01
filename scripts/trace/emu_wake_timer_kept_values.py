#!/usr/bin/env python3
"""Corrections item 306: the kept values of the key-off wake timer [3674]..[36B2], and the CPU self-test 0x058594.

  I1  same code in stock, 20.19c and 20.19e
  A1  0x05B21A sets all of them to 0 with a good copy; the check 0x05B2E4 then says "good"
  A2  0x05B2E4: which damaged cells it notices
  A3  0x05B574 saves ten results, 0x05B510 puts them back; 0x05B470 notices a damaged saved one
  B1  0x05C94C clears the results once the timer test is done
  C1  0x05C788 / 0x05C874: in random states they only switch the "stay awake" count and their own bytes
  D1  0x058594 (CPU and FPU self-test) answers 0x55555555 on a good CPU (the FPU status flag set by hand, see below)
  D2  0x07EF4A: how many failed self-tests in a row set the fault byte [2E28]
"""
import os, random, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from emu_torque_self_tests import A, BINS, C, mk, call

ok = True
CELLS = [0x367C + 2 * i for i in range(28)]


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def pair(v):
    return v << 8 | (~v & 0xFF)


def snap(e, lo=0x2000, hi=0xBFA0):
    return bytes(e.read(A(a), 1) for a in range(lo, hi))


def main():
    spans = ((0x5B158, 0x5B400), (0x5B470, 0x5B5D8), (0x5B7FA, 0x5B82E), (0x5C788, 0x5CB1C), (0x5CC48, 0x5CC9A), (0x58594, 0x587FC), (0x7EF4A, 0x7EFC6), (0xC4732, 0xC4733))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in spans), 'same code in the three bins')
    r = random.Random(306)
    e = mk(C)
    for a in range(0x3674, 0x36B4):
        e.write(A(a), 1, r.randrange(256))
    call(e, 0x5B21A)
    zero = all(e.read(A(a), 2) == pair(0) for a in CELLS) and e.read(A(0x3674), 4) == 0
    call(e, 0x5B2E4)
    report('A1', zero and e.R[0] & 0xFF == 0, f'all 28 pairs and the seconds [3674] are 0; check says {e.R[0] & 0xFF}')
    seen, blind = [], []
    for a in [0x3674] + CELLS:
        old = e.read(A(a), 2)
        e.write(A(a), 2, old ^ 0x0100)
        call(e, 0x5B2E4)
        (seen if e.R[0] & 0xFF else blind).append(a)
        e.write(A(a), 2, old)
    saved = [a for a in CELLS if a not in seen]
    report('A2', len(seen) == 19 and len(blind) == 10, f'damage noticed in {len(seen)} values; not looked at: {" ".join(f"{a:04X}" for a in blind)}')
    work = {a: r.randrange(256) for a in CELLS}
    for a, v in work.items():
        e.write(A(a), 2, pair(v))
    call(e, 0x5B574)
    copies = {}
    for a in saved:
        v = e.read(A(a), 1)
        copies[a] = [b for b in CELLS if b not in saved and work[b] == v]
    src = [a for a in CELLS if a not in saved and any(copies[s] and a in copies[s] for s in saved)]
    for a in CELLS:
        if a not in saved:
            e.write(A(a), 2, pair(0))
    call(e, 0x5B510)
    back = [a for a in CELLS if a not in saved and e.read(A(a), 2) == pair(work[a]) and work[a]]
    call(e, 0x5B470)
    good = e.R[0] & 0xFF
    hit = 0
    for a in saved:
        old = e.read(A(a), 2)
        e.write(A(a), 2, old ^ 1)
        call(e, 0x5B470)
        hit += bool(e.R[0] & 0xFF)
        e.write(A(a), 2, old)
    report('A3', len(back) == len(saved) and good == 0 and hit == len(saved), f'{len(back)} results saved and put back: {" ".join(f"{a:04X}" for a in back)}; damage noticed in {hit} of {len(saved)} saved ones')
    for a in CELLS:
        e.write(A(a), 2, pair(1))
    out = []
    for run, done in ((1, 1), (0, 0), (0, 1)):
        e.write(A(0x8E98), 1, run)
        e.write(A(0xAD37), 1, done)
        call(e, 0x5C94C)
        out.append(sum(e.read(A(a), 1) == 0 for a in CELLS))
    report('B1', out[:2] == [0, 0] and out[2] > 0, f'cleared cells: key off {out[0]}, not judged yet {out[1]}, key on and judged {out[2]}')
    other = set()
    ups = downs = 0
    for _ in range(400):
        e = mk(C)
        for a in list(range(0x8EA0, 0x8F00)) + list(range(0x3674, 0x36B4)) + [0x34DC, 0xACF7, 0x8E98]:
            e.write(A(a), 1, r.choice((0, 1)))
        ev = []
        e.stub(0xDCE4, fn=lambda m: ev.append(m.R[5]))
        b4 = snap(e, 0x8000, 0x9000), snap(e, 0x3000, 0x3800)
        for f in (0x5C788, 0x5C874):
            call(e, f)
        af = snap(e, 0x8000, 0x9000), snap(e, 0x3000, 0x3800)
        for base, x, y in ((0x8000, b4[0], af[0]), (0x3000, b4[1], af[1])):
            other |= {base + i for i in range(len(x)) if x[i] != y[i]}
        ups += ev.count(5)
        downs += ev.count(6)
    report('C1', other <= {0x8ECE, 0x8EEF, 0x8EF0, 0x8EF4, 0x8EF5, 0x8EF6} and ups and downs, f'cells changed: {" ".join(f"{a:04X}" for a in sorted(other))}; event 5 sent {ups} times, event 6 {downs} times')
    e = mk(C)
    e.steps = 0
    e.call(0x58594, stop_at={0x5872C})          # everything up to the read of the FPU status
    before = e.R[14] & 0xFFFFFFFF
    ends = []
    for flag in (0x40, 0):                        # 0/0 at 0x058712 sets the "invalid" flag on the chip; the emulator does not model flags
        e.fpscr = 0x00040001 | flag
        e.R[14] = before
        e.steps = 0
        e.call(0x5872C, stop_at={0x58770})
        ends.append(e.R[14] & 0xFFFFFFFF)
    report('D1', before == 0x55555555 and ends == [0x55555555, 0xAAAAAAAA], f'all whole-number and float tests: {before:#010x}; with the FPU invalid flag set by hand {ends[0]:#010x}, without {ends[1]:#010x}')
    res = []
    for bad in (False, True):
        e = mk(C)
        for a in (0x2E28, 0x2E2A):
            e.write(A(a), 2, pair(0))
        for a in (0x366C, 0x6C3C, 0xA344):
            e.write(A(a), 1, 0)
        e.stub(0x58594, r0=0xAAAAAAAA if bad else 0x55555555)
        n = None
        for i in range(1, 30):
            call(e, 0x7EF4A)
            if e.read(A(0x2E28), 1):
                n = i
                break
        res.append(n)
    report('D2', res[0] is None and res[1], f'good CPU: never; failing: fault byte after {res[1]} starts')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
