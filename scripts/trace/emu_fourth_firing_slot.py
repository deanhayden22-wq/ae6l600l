"""Item 441 (plan row 251): which cylinder is the fourth firing slot.
A crank speed trace is made tooth by tooth in the crank frame of the spark driver (0 deg = top dead centre of coil 0, item 233), measured by the
ROM's window code (0x00BB6C) and judged by the ROM's misfire chain (0x0758DE).  The question is which of the counters [9FD1]..[9FD4]
(they decide P0301..P0304, item 322) goes up when the stroke after coil k's spark fails.
  S1  realistic trace: speed falls during the failed stroke and recovers over the other three
  S2  the same with the fall up to 90 deg earlier
  S3  an even speed counts nothing
  S4  the index tables of the idle balance code give the same order
  S5  code and trim tables are the same in the three ROMs; only the fourth trim table is not zero
  S6  knock windows: arm step 0, 6, 12, 18 for knock slot 0..3, so the window starts 10 deg after the top dead centre of coil 0, 2, 1, 3"""
import os, sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
from concurrent.futures import ProcessPoolExecutor
import desc_types
import emu_misfire_detection as D
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, call

WHEEL = list(range(0, 13)) + list(range(15, 31)) + [33]          # crank teeth, item 303
TDC = (0, 360, 180, 540)                                         # coil 0..3, item 233
RPM = 2000.


def windows(speed, cycles):
    e = T.machine(C); out = []; hit = []; t = 0.; last = 0
    for s in (0xBE81C, 0xBE82C, 0x317C, 0x3190):
        e.stub(s, r0=0)
    e.stub(0xFDB4, fn=lambda m: hit.append(m.R[4] & 0xFF))
    e.call(0xBADC)
    for ch in (0, 1):
        e.steps = 0; e.call(0xBA84, regs={4: C[0xC4753 + ch], 5: C[0xC4755 + ch], 6: ch})
    e.write(A(0x4166), 1, 1)
    for c in range(cycles):
        for turn in (0, 1):
            for slot in WHEEL:
                deg = 720 * c + 360 * turn + 10 * slot
                while last < deg:
                    t += 1 / 6 / speed(last + .5) * 4e6; last += 1
                n = len(hit)
                e.mmio(0xFFFFF434, int(t) & 0xFFFFFFFF); e.write(A(0x4165), 1, slot); e.write(A(0x4167), 1, 12 * turn + slot // 3)
                e.write(A(0x4150), 4, T.f2b(float(speed(deg)))); e.steps = 0; e.call(0xBB6C)
                if 25 in hit[n:]:
                    out.append((e.read(A(0x436C), 1), T.b2f(e.read(A(0x4330), 4))))
    return out


def counts(p):
    k, amp, shift = p
    start = 720 * 8

    def speed(x):                                                # x = wheel position; crank angle = x - 10 (item 233)
        a = x - 10 - TDC[k] - shift
        if a < start or not amp:
            return RPM
        a %= 720
        return RPM + amp / 2 - (amp * a / 180 if a < 180 else amp * (720 - a) / 540)
    e = D.new(RPM, .5, 400., 60., 0); h = [RPM] * 6; base = [0] * 4
    for q, (i, v) in enumerate(windows(speed, 24)):
        h = [v] + h[:5]
        for j, x in enumerate(h):
            e.write(A(0x4330 + 4 * j), 4, T.f2b(x))
        e.write(A(0x4330 + 60), 1, i); e.write(A(0x4330 + 61), 1, 0); call(e, 0x758DE)
        if q == 26:                                              # start-up of the history, before the fault begins
            base = [e.read(A(x), 1) for x in D.CNT]
    return [e.read(A(x), 1) - b for x, b in zip(D.CNT, base)]


def main():
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text)

    first = lambda c, k: c[k] >= 3 and c[k] == max(c) and sum(c) - c[k] <= 1
    with ProcessPoolExecutor(6) as p:
        r = list(p.map(counts, [(k, 60., 0) for k in range(4)] + [(k, 120., 0) for k in range(4)]))
        report('S1', all(first(c, i % 4) for i, c in enumerate(r)), f'coil 0..3 without power, counters of cylinder 1..4: 60 rpm swing {r[:4]}, 120 rpm {r[4:]}')
        s = list(p.map(counts, [(k, 90., x) for x in (-90, -45) for k in range(4)]))
        report('S2', all(first(c, i % 4) for i, c in enumerate(s)), f'fall 90 and 45 deg earlier: {s}')
        z = counts((0, 0., 0))
        report('S3', z == [0] * 4, f'even speed: {z}')
    order = list(C[0x63818:0x6381C])
    want = [TDC.index(180 * i) for i in range(4)]
    report('S4', order == want, f'idle balance 0x023458: window 0..3 -> slot {order}; coils in crank order {want}')
    same = all(b[a:z] == C[a:z] for b in BINS.values() for a, z in ((0xBA08, 0xC33E), (0x75800, 0x79500), (0x4418A, 0x44220), (0x63818, 0x6381C)))
    val = {n: [max(max(x) for x in desc_types.read_table(b, a)['values']) for a in (0xAE5D8, 0xAE5F4, 0xAE610, 0xAE62C)] for n, b in BINS.items()}
    report('S5', same and all(v[:3] == [0, 0, 0] and 1 < v[3] < 1.1 for v in val.values()), f'largest trim of slot 0..3 in degrees: {val}')
    arm = list(C[0x11ABE:0x11AC2]); after = [(30 * a - 10 + 20 - TDC[order[i]]) % 720 for i, a in enumerate(arm)]
    report('S6', arm == [0, 6, 12, 18] and after == [10] * 4, f'knock slot 0..3 armed at step {arm}; window starts {after} deg after the top dead centre of coil {order}')
    print('ALL PASS 6' if not bad else 'FAIL')


if __name__ == '__main__':
    main()
