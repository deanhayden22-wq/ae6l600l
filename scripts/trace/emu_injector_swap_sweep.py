#!/usr/bin/env python3
"""Row 226: with every number of the swap list scaled, do all readers of injector time behave as they do today?"""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
import injector_rescale as J
OK = []
K = 550.669 / 1000
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def G(e, a): return round(T.b2f(e.read(A(a), 4)), 4)
def F(e, a, v): e.write(A(a), 4, T.f2b(v))
def near(x, y, t=.004): return all(abs(a - b) <= t * max(1., abs(a)) for a, b in zip(x, y))
def scaled():
    r = bytearray(C)
    for a, n, how, _ in J.UNDEFINED:
        for i in range(n):
            v = struct.unpack('>f', C[a+4*i:a+4*i+4])[0]; r[a+4*i:a+4*i+4] = struct.pack('>f', v * (K if how == 'k' else 1 / K))
    return bytes(r)
N = scaled()
def heat(rom, pulse, rpm):
    e = mk(rom); e.write(A(0x65F6), 1, 0); F(e, 0x7D94, pulse); F(e, 0x7DA4, 1.); F(e, 0x6624, rpm); F(e, 0x8D7C, 50.); F(e, 0x7BDC, 1.); e.write(A(0xA49C), 1, 1)
    e.call(0x82D76, max_steps=6000); return G(e, 0xA45C)
def pump(rom, pulse, rpm, map_=600.):
    e = mk(rom)
    for a in range(0x7D94, 0x7DA4, 4): F(e, a, pulse)
    for a in range(0x7328, 0x7338, 4): F(e, a, pulse)
    F(e, 0x6624, rpm); F(e, 0x620C, map_); F(e, 0x7DA4, 1.); e.call(0x4BDAA, max_steps=8000); return G(e, 0x8360)
def small(rom, pulse):
    e = mk(rom); F(e, 0x6624, 900.); F(e, 0x7344, pulse); e.call(0x397AC, max_steps=3000); return G(e, 0x7BC4)
if __name__ == '__main__':
    P = ((1500., 800.), (3000., 2400.), (8000., 3000.), (14000., 6000.))
    for n, f, name in (('V1', heat, 'rear sensor test, heat from fuel'), ('V2', pump, 'fuel pump, flow estimate [8360]')):
        now = [f(C, *p) for p in P]; left = [f(C, p * K, r) for p, r in P]; new = [f(N, p * K, r) for p, r in P]
        report(n, near(now, new) and not near(now, left), f'{name}, (us, rpm) {P}: today {now}; 1000 cc left alone {left}; scaled {new}')
    Q = (300., 400., 500., 600., 800.); now = [small(C, p) for p in Q]; new = [small(N, p * K) for p in Q]
    report('V3', near(now, new), f'small-pulse factor for {Q} us: today {now}; scaled {new}')
    vals = {a: {n: R[a:a+4*c].hex() for n, R in BINS.items()} for a, c, _, _ in J.UNDEFINED}
    report('V4', all(len(set(v.values())) == 1 for v in vals.values()), 'the six undefined entries hold the same numbers in stock, 20.19c and 20.19e')
    # every literal word that names a pulse cell, and the reviewed function that owns it
    KNOWN = {0x014CA8, 0x0246C4, 0x02F0EC, 0x02F384, 0x03033C, 0x03035C, 0x0303BC, 0x032C78, 0x032F70, 0x034718, 0x036A80, 0x038E14, 0x0397FC, 0x03A840,
             0x03D18C, 0x03D194, 0x03D6F4, 0x03D6FC, 0x03D700, 0x04BE68, 0x04BE6C, 0x05D5E8, 0x07CD28, 0x07CD2C, 0x07D774, 0x082F54}
    cells = {0xFFFF7000 + x for x in (0x324, 0x328, 0x32C, 0x330, 0x334, 0x338, 0x344, 0x348, 0x34C, 0xD84, 0xD94)}
    hits = {i for i in range(0, 0xF0000, 2) if struct.unpack('>I', C[i:i+4])[0] in cells}
    report('V5', hits - KNOWN <= {0x02F0F0, 0x02F0F4, 0x02F0F8, 0x02F0FC, 0x02F388, 0x02F38C, 0x02F390, 0x07D778, 0x07D77C, 0x07D780} and KNOWN <= hits, f'{len(hits)} literal words name a pulse cell, all in the functions listed in the trace; others: {sorted(hex(h) for h in hits - KNOWN)}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
