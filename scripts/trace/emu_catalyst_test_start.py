"""Row 163: can the catalyst test P0420, and with it "CL Fueling Target Compensation B (Load)", ever run in the tune?  Item 356."""
import os
import sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call

REC = 0x9A834 + 20 * 29
SLOT, MASK = C[REC + 2], C[REC + 3]
WR = (0x2B334, 0x8578C, 0x9E96C, 0x9EB62, 0x9EE48, 0x9EF14, 0xA1CC0, 0xA4FE4, 0xA50A0, 0xA58D6, 0xA5AF0, 0xA5D40)
GOOD = []


def report(n, ok, s):
    GOOD.append(bool(ok))
    print(n, 'PASS' if ok else 'FAIL', s)


def fw(e, a, v):
    e.write(A(a), 4, T.f2b(v))


def quiet(e):
    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xDCE4):
        e.stub(x, r0=0)
    return e


def todo(e):
    return int(bool(e.read(A(0xADAC + SLOT), 1) & MASK))


def routes(rom, mode):
    """The "still to test" bit of P0420 after each function that fills the list."""
    out = {}
    for n, f in (('memory lost', 0x9E754), ('clear codes', 0x9E96C), ('key-on', 0x9EB62)):
        e = quiet(mk(rom))
        for a in range(0xADAC, 0xADAC + 90):
            e.write(A(a), 1, 0)
        e.write(A(0x36F4), 2, mode << 8 | (~mode & 255))
        e.call(f, max_steps=10**9)
        out[n] = todo(e)
    return out


def drive(key):
    """The real 32 ms test in warm steady cruise; returns the first pass with [984D] = 1, or None."""
    n, mode, bit = key
    e = quiet(mk(BINS[n]))
    for a in range(0x9800, 0x98F4):
        e.write(A(a), 1, 0)
    for a in range(0xADAC, 0xADAC + 90):
        e.write(A(a), 1, 0)
    e.write(A(0xADAC + SLOT), 1, MASK if bit else 0)
    e.write(A(0x36F4), 2, mode << 8 | (~mode & 255))
    for a, v in SET.items():
        fw(e, a, v)
    for a in (0x984A, 0x7912, 0x7913, 0x94B0, 0x6B62, 0x65C5):
        e.write(A(a), 1, 1)
    for a in (0x7C9D, 0x6254, 0xA56B, 0xACF0, 0xACEE, 0xACE6):
        e.write(A(a), 1, 0)
    for a, v in ((0x67EA, 2000), (0x67EC, 60000), (0x9FA8, 0), (0x6A22, 100), (0xA48A, 0)):
        e.write(A(a), 2, v)
    for s in (0x582D2, 0x584D2, 0x584C8):
        e.stub(s, r0=1)
    for s in (0x3AB20, 0x58318, 0x9ED90, 0x9EDEC, 0x74770):
        e.stub(s, r0=0)
    for q in range(400):
        sg = 1 if (q // 4) % 2 else -1
        fw(e, 0x6548, 1 + sg * .01)
        fw(e, 0x63A0, .6 + sg * .01)
        e.call(0x733DE, max_steps=10**9)
        if e.read(A(0x984D), 1):
            return q + 1


SET = {0x77C8: 1.0, 0x6540: 1.0, 0x63A0: .6, 0x7D68: .05, 0x6548: 1.0, 0x77DC: -.009, 0x76D4: 1.0, 0x43FC: .6, 0x639C: .6, 0x65FC: 100., 0x63D8: 30.,
       0x63C4: 30., 0x63FC: 0., 0x69F0: 0., 0x6350: 90., 0x682C: 20., 0x63D0: 50000., 0xA484: 900., 0x6B30: 900., 0x6624: 2500., 0x63F8: .6}

if __name__ == '__main__':
    r = {(n, m): routes(R, m) for n, R in BINS.items() for m in (0, 0xFF, 0xA5)}
    report('L1', all((v['clear codes'], v['key-on']) == ((1, 1) if k[0] == 'stock' else (0, 0)) for k, v in r.items()),
           '"still to test" bit of P0420 after clear codes and after key-on, in all three modes: set in stock, never in the tune')
    with ProcessPoolExecutor(6) as ex:
        ks = [(n, m, b) for n in BINS for m in (0, 0xA5) for b in (0, 1)]
        d = dict(zip(ks, ex.map(drive, ks)))
    print('  ', d)
    report('L2', all((v is None) == (k[2] == 0) for k, v in d.items()),
           'the real test in warm cruise, normal and service mode: [984D] = 1 after about 2 s with the bit, never without it')
    out = {}
    for f in WR:
        e = quiet(mk(C))
        for a in range(0x4000, 0xBF00, 4):
            e.write(A(a), 4, 0x01010101)
        for a in range(0xADAC, 0xADAC + 90):
            e.write(A(a), 1, 0)
        e.call(f, regs={4: 29}, max_steps=3000000)
        out[hex(f)] = todo(e)
    report('L3', not any(out.values()), f'20.19c: every function that writes the list, run once with other memory set to 1: bit stays 0 {out}')
    f = []
    for x in (.5, 1., 2., 5., 10., 20.):
        e = mk(C)
        e.call(0xBE830, regs={4: 0xAB5A8}, fregs={4: x})
        f.append(round(e.fr(0), 4))
    report('L4', f == [1.0] * 6, f'the front sensor factor [93E0] comes from table 0x0AB5A8, which is 1.0 everywhere: {f}')
    print('ALL PASS %d' % len(GOOD) if all(GOOD) else 'FAIL')
    sys.exit(not all(GOOD))
