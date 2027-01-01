"""Item 437 (plan row 247): cells that are read but have no writer.
  W1  whole ROM: which bytes are read by a known load and written by nothing (scripts/trace/ram_writers.py)
  W2  the cells of the plan row: writers of those that have one
  W3  the hidden switches: with the byte at 0 the fixed value is ignored, with the switch value it is used"""
import os, struct, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
import ram_writers as RW

SWITCH = [  # name, function, r4, switch cell, value, fixed value cell (or ROM constant), result cell
    ('wastegate duty', 0x1383C, 0, 0x5D00, 90, 0x5C9C, 33., 0x5C98),
    ('target boost', 0x139F0, 0, 0x5D03, 90, None, 1260., 0x5CA8),
    ('vapour valve opening', 0x272E2, 0, 0x6A27, 90, 0x6A1C, .4375, 0x69F0),
    ('injection angle', 0x2F2D8, 0, 0x72A3, 90, 0x727C, 123., 0x7278),
    ('throttle plate target', 0xBBF98, 0, 0x844C, 1, 0x8430, 41., 0x842C),
    ('open loop enrichment', 0x3606C, 0, 0x79C6, 1, 0x79B8, .21875, 0x798C),
]
ROW = [0x97F5, 0x5C4B, 0x6167, 0x6168, 0x7E76, 0x5DE1, 0x5F95, 0x399E, 0x6A29]
# read, no store found, not switches: message and serial buffers, tables filled by index or through pointer lists (not traced one by one), and two dead copies ([6604], [7EE0])
OTHER = [(0x2BFC, 0x2BFF), (0x426B, 0x4278), (0x4330, 0x4387), (0x444C, 0x444C), (0x5C7E, 0x5C83), (0x5E78, 0x5F90), (0x6604, 0x6607), (0x7EE0, 0x7EE3), (0x834E, 0x838F),
         (0x8D6A, 0x8D6A), (0x8EDE, 0x8EE3), (0x8F28, 0x904B), (0x9846, 0x9847), (0xA49A, 0xA49A), (0xA50F, 0xA510)]


def main():
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text)
    rd, wr, run = RW.collect()
    never = sorted(a for a in rd if a not in wr and a not in run)
    sw = {0x5D00, 0x5D03, 0x6A27, 0x72A3, 0x844C, 0x79C6} | {a + i for a in (0x5C9C, 0x6A1C, 0x727C, 0x8430, 0x843C, 0x79B8, 0x79BC) for i in range(4)}
    left = [a for a in never if a not in sw and not any(p <= a <= q for p, q in OTHER)]
    report('W1', sw <= set(never) and not left, f'{len(rd)} bytes read, {len(never)} without a store; switches and their values {len(sw)}; not explained: {[hex(a) for a in left]}')
    own = {a: sorted({'%06X' % x[0] for x in wr.get(a, set()) | run.get(a, set())})[:3] for a in ROW}
    report('W2', all(own.values()), 'cells of the row that do have a writer: ' + ', '.join(f'[{a:04X}] {" ".join(v)}' for a, v in own.items()))
    for path, img in (BINS.items() if isinstance(BINS, dict) else BINS):
        res = []
        for name, fn, r4, cell, val, src, want, out in SWITCH:
            got = []
            for on in (0, val):
                e = mk(img)
                for a, v in ((0x4130, 14.), (0x6898, 760.), (0x6624, 3000.), (0x679C, 3000.), (0x63F8, 1.), (0x6350, 90.), (0x6364, 20.), (0x64D8, 30.), (0x5CA0, 0.), (0x8558, 350.)):
                    e.write(A(a), 4, T.f2b(v))
                for s in (0x717B2, 0x652E, 0x80C6, 0xDCE4, 0xE6C4):
                    e.stub(s, r0=0)
                e.write(A(cell), 1, on)
                if src:
                    e.write(A(src), 4, T.f2b(want))
                e.call(fn, regs={4: r4}, max_steps=200000)
                got.append(round(T.b2f(e.read(A(out), 4)), 6))
            res.append((name, *got, got[1] == want and got[0] != want))
        report('W3', all(r[3] for r in res), f'{path}: result with the switch off / on: {[r[:3] for r in res]}')
    print('ALL PASS %d' % (2 + len(BINS)) if not bad else 'FAIL')


if __name__ == '__main__':
    main()
