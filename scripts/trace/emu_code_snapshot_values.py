#!/usr/bin/env python3
"""Row 180: the values made for a scan tool every 64 ms (0x0A67E2) and which of them a code freezes."""
import struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
import emu_requested_torque as T
from emu_torque_self_tests import BINS, C, A, mk, call
from emu_code_storing import Car
OK = []
def report(n, good, s):
    OK.append(bool(good)); print(n, 'PASS' if good else 'FAIL', s)
F = dict(coolant=(0x4144, 88.), iat=(0x4128, 31.), iat2=(0x6364, 33.), afc=(0x76D4, 1.031), afl=(0x7878, -.043), map=(0x42FC, 1500.), rpm=(0x6624, 3210.), kph=(0x6600, 97.), kph2=(0x65FC, 97.),
         timing=(0x7E90, 21.5), maf=(0x63B4, 88.8), maf2=(0x63C4, 88.8), atm=(0x6898, 755.), map2=(0x61FC, 1500.), rear=(0x43FC, .72), trim=(0x7904, .02), lam=(0x653C, .98), ma=(0x40E0, .5),
         purge=(0x69F0, .4), atm2=(0x689C, 750.), cat=(0x6B30, 640.), volts=(0x4130, 14.1), coldest=(0x682C, 28.), centre=(0x318C, .01), cltgt=(0x77C8, .97), w=(0x73A4, .05), ol=(0x798C, .2), hot=(0x7A20, 0.), tps0=(0x20F4, 12.), pedal=(0x8550, 43.), p1=(0x21D4, .7), p2=(0x21DC, .7))
def live(e, cl=0, **k):
    for n, (a, v) in F.items(): e.write(A(a), 4, T.f2b(k.get(n, v)))
    for a, v in ((0x4024, 1.4), (0x4028, 1.6), (0x4036, 1.2), (0x4038, 1.2)): e.write(A(a), 2, int(v / 5 * 65536))
    e.write(A(0x67EA), 2, 600); e.write(A(0x7452), 1, cl); call(e, 0xA67E2)
def pid(R, e, table, p):
    """the bytes a scan tool gets for one value: ids and pointers at 0x09B99C (live) / 0x09BD88 (frozen)"""
    while R[table] != 0xFF:
        if R[table] == p:
            q = [x for x in struct.unpack_from('>4I', R, table + 4) if x not in (0x9B935, 0x9BD21)]
            return bytes(e.read(x, 1) for x in q)
        table += 20
u = lambda b: int.from_bytes(b, 'big')
SCALE = {0x05: ('coolant', lambda b: b[0]-40, 1), 0x06: ('short trim', lambda b: b[0]/128-1, .008), 0x07: ('long trim', lambda b: b[0]/128-1, .008), 0x0B: ('manifold kPa', lambda b: b[0], 1), 0x0C: ('rpm', lambda b: u(b)/4, .25),
         0x0D: ('km/h', lambda b: b[0], 1), 0x0E: ('timing', lambda b: b[0]/2-64, .5), 0x0F: ('intake air', lambda b: b[0]-40, 1), 0x10: ('MAF g/s', lambda b: u(b)/100, .01), 0x15: ('rear O2 V', lambda b: b[0]/200, .005),
         0x24: ('front lambda', lambda b: u(b[:2])/32768, .001), 0x2E: ('purge', lambda b: b[0]/255, .004), 0x33: ('outside kPa', lambda b: b[0], 1), 0x34: ('front lambda', lambda b: u(b[:2])/32768, .001),
         0x3C: ('catalyst C', lambda b: u(b)/10-40, .1), 0x42: ('battery', lambda b: u(b)/1000, .001), 0x44: ('commanded lambda', lambda b: u(b)/32768, .001), 0x46: ('outside air', lambda b: b[0]-40, 1)}
WANT = {0x05: 88, 0x06: .031, 0x07: -.043, 0x0B: 1500*.133322, 0x0C: 3210, 0x0D: 97, 0x0E: 21.5, 0x0F: 31, 0x10: 88.8, 0x15: .72, 0x24: .98, 0x2E: .4, 0x33: 100, 0x34: .98, 0x3C: 640, 0x42: 14.1, 0x44: 1/1.25, 0x46: 28}
if __name__ == '__main__':
    bad = []
    for name, R in BINS.items():
        e = mk(R); live(e); 
        for p, (n, f, step) in SCALE.items():
            v = f(pid(R, e, 0x9B99C, p))
            if abs(v - WANT[p]) > step * 1.01: bad.append((name, hex(p), n, round(v, 3), WANT[p]))
    report('V1', not bad, f'{len(SCALE)} live values, decoded with the published OBD scales, give back the RAM values within one step, in {", ".join(BINS)}; wrong: {bad}')
    e = mk(C); r = []
    for psi in (30, 36, 37, 38, 40): live(e, map=psi * 51.7149); r.append((psi, pid(C, e, 0x9B99C, 0x0B)[0]))
    report('V2', [b for a, b in r] == [207, 248, 255, 255, 255], f'manifold pressure is one byte of kPa: (psi absolute, kPa sent) {r}; it cannot show more than 36.98 psi absolute')
    r = []
    for cl in (1, 0): live(e, cl=cl); r.append(round(u(pid(C, e, 0x9B99C, 0x44)) / 32768, 3))
    report('V3', r == [.97, .8], f'commanded lambda: closed loop the target [77C8] = {r[0]}, open loop 1 / (1 + [73A4] + [798C] + [7A20]) = {r[1]}')
    r = []
    for maf, rpm in ((88.8, 3210.), (300., 5000.), (440., 6500.)):
        live(e, maf2=maf, rpm=rpm); r.append((round(u(pid(C, e, 0x9B99C, 0x43)) * 100 / 255), round(maf * 120 / rpm / 4 / (2.457 * 1.184 / 4) * 100)))
    report('V4', all(abs(a - b) <= 1 for a, b in r), f'absolute load = air per stroke against 2.457 l at 1.184 g/l: (sent, worked out) % {r}')
    c = Car(); c.start(); live(c.e); c.test('P0103', True); live(c.e, rpm=900., maf=5., map=300., coolant=60., volts=12., ol=0., timing=5., kph=0.)
    call(c.e, 0x98E24); fz = {}; ch = []
    e = mk(C); live(e)
    t = 0x9BD88
    while C[t] != 0xFF:
        p = C[t]; a, b = pid(C, c.e, 0x9BD88, p), pid(C, e, 0x9B99C, p); fz[p] = a == b if b else None
        if b and pid(C, c.e, 0x9B99C, p) != b: ch.append(p)
        t += 20
    report('V5', len(fz) == 37 and all(v for p, v in fz.items() if v is not None) and len(ch) >= 7, f'{len(fz)} frozen values; {sum(v is True for v in fz.values())} have a live twin and equal it at the moment of the code, also after {len(ch)} live ones moved on; no live twin: {[hex(p) for p, v in fz.items() if v is None]}')
    lost = [C[t] for t in range(0x9B99C, 0x9BD0C, 20) if C[t] not in fz]
    report('V6', 0x24 in lost and 0x34 in lost and 0x44 in fz, 'live values that are NOT frozen: ' + ' '.join('%02X' % p for p in lost))
    e = mk(C); e.write(A(0x36EC), 1, 1); e.write(A(0xAFBD), 1, 1); e.write(A(0xAFBC), 1, 1)
    for _ in range(600): call(e, 0xA68D6)
    e.write(A(0x65FC), 4, T.f2b(100.))
    for _ in range(int(360 / .064)): call(e, 0xA8972)
    r = (u(pid(C, e, 0x9B99C, 0x4D)), u(pid(C, e, 0x9B99C, 0x4E)), u(pid(C, e, 0x9B99C, 0x21)))
    report('V7', r[0] == r[1] == 10 and r[2] in (9, 10), f'600 passes of 1.024 s count as 10 minutes (lamp on, since clear) {r[:2]}, so they run 2.4 % slow; 0.1 h at 100 km/h with the lamp on counts {r[2]} km')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
