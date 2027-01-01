#!/usr/bin/env python3
"""What a stored trouble code changes in the engine control (disassembly/analysis/code_effects_trace.txt).

Each reader of a fault byte [9704]..[9724] is run with the byte at 0 and at 1 from the same start state.
"""
import os
import sys
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')]
import emu_requested_torque as T  # noqa: E402

BINS = [('stock', T.STOCK), ('20.19c', T.REAL), ('20.19e', T.REV_E)]
FAIL = []


def A(a):
    return 0xFFFF0000 | a


CRUISE = {0x6624: 3000., 0x679C: 3000., 0x6350: 90., 0x6354: 90., 0x4144: 88., 0x6364: 30., 0x65FC: 80., 0x6600: 80.,
          0x63F8: 1.0, 0x6430: 50., 0x620C: 1000., 0x61FC: 1000., 0x62DC: 20., 0x64D8: 20., 0x4130: 14., 0x6898: 760.,
          0x2240: 740., 0x653C: 1.0}


def state(img, floats=(), bytes_=()):
    e = T.machine(img)
    e.init[:] = b'\x01' * len(e.init)
    for a in range(0x2000, 0xBF00, 4):
        e.write(A(a), 4, 0)
    for a, v in {**CRUISE, **dict(floats)}.items():
        e.write(A(a), 4, T.f2b(v))
    for a, v in dict(bytes_).items():
        e.write(A(a), 1, v)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4):
        e.stub(s, r0=0)
    return e


def f(e, a):
    return round(T.b2f(e.read(A(a), 4)), 3)


def b(e, a):
    return e.read(A(a), 1)


def ab(img, flag, func, out, floats=(), bytes_=(), n=1):
    """(value with the fault byte 0, value with it 1)."""
    r = []
    for v in (0, 1):
        e = state(img, floats, bytes_)
        e.write(A(flag), 1, v)
        for _ in range(n):
            e.steps = 0
            e.call(func)
        r.append(out(e))
    return tuple(r)


def report(tag, ok, text):
    print(('PASS' if ok else 'FAIL'), tag, text)
    if not ok:
        FAIL.append(tag)


def same(tag, what, fn, want):
    got = [fn(img) for _, img in BINS]
    report(tag, all(want(g) for g in got), '%s: without / with the code, stock | 20.19c | 20.19e: %s'
           % (what, ' | '.join(map(str, got))))


def limiter(img, rpm, speed):
    """Bytes the rev-limit routine 0x03B668 leaves behind; [65FC] = speed."""
    e = state(img, {0x6624: rpm, 0x65FC: speed})
    e.write(A(0x65D0), 1, 1)
    e.steps = 0
    e.call(0x3B668, stop_at={0x3D2FC})
    return b(e, 0x7CB9)


def main():
    span = [(0x28210, 0x29750), (0x297A0, 0x29A50), (0x9A834, 0x9B770), (0x2303E, 0x230A0), (0x1F6E0, 0x1F7A0),
            (0x1F97C, 0x1FA10), (0x13D58, 0x14004), (0x1FE46, 0x20380), (0x4438C, 0x44560), (0x45E96, 0x45EE8),
            (0x467F4, 0x46860), (0x61FEA, 0x62116), (0x3BD38, 0x3BDD0)]
    report('I1', all(i[x:y] == T.STOCK[x:y] for _, i in BINS for x, y in span), '%d spans identical in the three bins' % len(span))

    for t, flag in (('S1', 0x9704), ('S2', 0x971C)):
        same(t, 'speed used, 80 km/h real, byte [%X]' % flag, lambda i: ab(i, flag, 0x2303E, lambda e: f(e, 0x65FC)), lambda g: g == (80., 10.))
    same('S3', 'coolant used, 88 C real', lambda i: ab(i, 0x9705, 0x1F6E0, lambda e: f(e, 0x6350)), lambda g: g[0] > 80 and g[1] == 70.)
    same('S4', 'intake air used', lambda i: ab(i, 0x9706, 0x1F97C, lambda e: f(e, 0x6364)), lambda g: g[0] != 20. and g[1] == 20.)
    same('S5', 'atmospheric pressure', lambda i: ab(i, 0x9707, 0x24DE8, lambda e: f(e, 0x2240)), lambda g: g[1] == 760. and g[0] != 760.)
    same('L1', 'load from 1000 mmHg, MAF code', lambda i: ab(i, 0x9714, 0x1FE46, lambda e: f(e, 0x63F8), n=3), lambda g: g[1] > g[0] > 0)
    boost = {0x6624: 3500., 0x679C: 3500., 0x63F8: 2.0, 0x62DC: 85., 0x64D8: 100.}
    for t, flag in (('B1', 0x9707), ('B2', 0x9718), ('B3', 0x971A), ('B4', 0x9721)):
        same(t, 'wastegate duty, byte [%X]' % flag, lambda i: ab(i, flag, 0x13D58, lambda e: f(e, 0x5C98), boost), lambda g: g[0] > 20 and g[1] == 0.)
    same('B5', 'boost-limit fuel cut [7CE8] standing at 1', lambda i: ab(i, 0x9707, 0x3BD38, lambda e: b(e, 0x7CE8), {0x6898: 760., 0x620C: 9000., 0x61FC: 9000., 0x4144: 88.}, {0x7CE8: 1, 0x7CE9: 200, 0x7CF0: 1}), lambda g: g[1] == 0)
    kn = {0x6624: 3000., 0x63F8: 2.0, 0x7F10: 1.0}
    kb = {0x8234: 0, 0x7BE2: 1}
    for t, flag in (('K1', 0x970E), ('K2', 0x9718)):
        same(t, 'FBKC, byte [%X]' % flag, lambda i: ab(i, flag, 0x4438C, lambda e: f(e, 0x81F0), kn, kb), lambda g: g[1] == -5.0 and g[0] == 0.)
    iam = [('stock', .5), ('20.19c', 1.), ('20.19e', 1.)]
    got = [ab(i, 0x971B, 0x45E96, lambda e: f(e, 0x3234), {0x3234: .75}) for _, i in BINS]
    report('C1', [g[1] for g in got] == [v for _, v in iam] and all(g[0] == .75 for g in got), 'IAM 0.75, ignition off, cam code: %s' % got)
    on = [ab(i, 0x971B, 0x45E96, lambda e: f(e, 0x3234), {0x3234: .75}, {0x65BD: 1}) for _, i in BINS]
    report('C2', all(g == (.75, .75) for g in on), 'the same with the ignition on: %s' % on)
    same('C3', 'cam valve duty [91C4]', lambda i: ab(i, 0x971B, 0x61FEA, lambda e: f(e, 0x91C4), {0x9288: 44., 0x928C: 44.}, {0x91F9: 1}), lambda g: g == (44.0, 9.36))
    r = [[limiter(i, rpm, s) for rpm, s in ((4500., 0.), (4500., 10.), (6900., 10.))] for _, i in BINS]
    report('R1', all(x[1] == 0 and x[2] != 0 for x in r) and r[1][0] != 0 and r[2][0] != 0 and r[0][0] == 0,
           'rev-limit byte at 4500 rpm standing / 4500 rpm with speed = 10 / 6900 rpm: %s' % r)
    print('FAILED: %s' % FAIL if FAIL else 'ALL PASS')
    return 1 if FAIL else 0


if __name__ == '__main__':
    sys.exit(main())
