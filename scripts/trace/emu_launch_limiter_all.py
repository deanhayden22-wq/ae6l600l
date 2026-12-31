#!/usr/bin/env python3
"""Row 268: the launch limiter with everything found around it: when it works, when not, when fuel comes back, and the 70 s limit."""
import json, struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, mk
import emu_editor_limits as M
import emu_requested_torque as T
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
PSI = .0193368
g = lambda rom, a: struct.unpack('>f', rom[a:a+4])[0]
PATCHED = {n: r for n, r in M.ROMS.items() if r[0xF1000:0xF1004] != b'\xff' * 4}


class Limit:
    def __init__(self, rom, speed=0., clutch=1, press=700.):
        e = self.e = mk(rom); e.stub(0x3D2FC, r0=0); e.stub(0x299AC, r0=0); e.stub(0x299BC, r0=0)
        e.write(A(0x65C5), 1, 1); e.write(A(0x7CB8), 4, 0); self.set(speed, clutch, press)

    def set(self, speed, clutch, press):
        e = self.e; e.write(A(0x65FC), 4, T.f2b(speed)); e.write(A(0x65D0), 1, clutch); e.write(A(0x620C), 4, T.f2b(press))

    def step(self, rpm):
        e = self.e; e.write(A(0x6624), 4, T.f2b(rpm)); e.steps = 0; e.call(0x3B668, max_steps=3000); return e.read(A(0x7CB8), 1)


def edges(rom, speed, clutch, press=700.):
    """rpm where the cut starts going up, and where it ends going down (5 rpm steps)"""
    m = Limit(rom, speed, clutch, press); on = off = None
    for r in range(3000, 7205, 5):
        if m.step(float(r)): on = r; break
    for r in range(on or 3000, 2995, -5):
        if not m.step(float(r)): off = r; break
    return on, off


def parked(rom, rpms, seconds, dt, speed=0., clutch=1, coolant=90., released=0):
    e = mk(rom)
    for a in range(0x7CC8, 0x7CDC, 2): e.write(A(a), 2, 0)
    for f in (0x29AA0, 0x297A0, 0x582AC, 0x1CF16, 0x3D2FC): e.stub(f, r0=0)
    e.write(A(0x6350), 4, T.f2b(coolant)); e.write(A(0x65FC), 4, T.f2b(speed)); e.write(A(0x65C0), 1, 0); e.write(A(0x85D7), 1, released)
    n = int(seconds / dt)
    for i in range(n):
        e.write(A(0x6624), 4, T.f2b(float(rpms[i % len(rpms)]))); e.steps = 0; e.call(0x3B8E6, max_steps=4000)
        if e.read(A(0x7CD5), 1): return round((i + 1) * dt, 1)
    return None


if __name__ == '__main__':
    r = {(n): (edges(rom, 0., 1), edges(rom, 0., 0), edges(rom, 8., 1), edges(rom, 8.1, 1), edges(rom, 8.1, 0)) for n, rom in PATCHED.items()}
    kinds = {}
    for n, v in r.items(): kinds.setdefault(v, []).append(n)
    report('L1', all(v[0] == v[1] == v[2] and v[0][0] == 4000 and v[4][0] == 6700 for v in kinds) and r['20.19c'][3][0] == r['20.19e'][3][0] == 6700, f'cut / fuel back rpm: (standing clutch in, clutch out, 8.0 km/h, 8.1 clutch in, 8.1 clutch out): {[(k, len(v), v[0], v[-1]) for k, v in kinds.items()]}')
    C = M.ROMS['20.19c']; res = g(C, 0xCC518); s = {}
    for boost in (5., 9.6, 9.7, 12., 15.):
        s[boost] = edges(C, 0., 1, 760. + boost / PSI)
    report('L2', s[5.][1] == 3975 and s[9.6][1] == 3975 and s[9.7][1] is None and s[15.][1] is None, f'boost psi (over 760 mmHg, as the definition shows it): (cut, fuel back); None = not even at 3000 rpm: {s}; release pressure {res} mmHg = {res*PSI:.2f} psi absolute')
    f = edges(C, 10., 1); report('L3', f[0] == 6700, f'speed fixed at 10 km/h by a speed or network fault: {f}')
    dt = {'8 ms': .008, '16 ms': .016, '32 ms': .032, '64 ms': .064, '128 ms': .128}[next(c['rate'] for c in json.load(open('disassembly/maps/task_calls.json'))['calls'] if c['function'] == '0x03B8E6')]
    p = {'steady 4000': parked(C, [4000], 90, dt), 'steady 3990': parked(C, [3990], 90, dt), 'swinging 3960..4010': parked(C, [3960, 3985, 4010, 3985], 200, dt),
         'swinging 3850..4010': parked(C, [3850, 3930, 4010, 3930], 330, dt), 'steady 3900': parked(C, [3900], 330, dt), 'pedal released': parked(C, [4000], 90, dt, released=1), 'cold 50 C': parked(C, [4000], 90, dt, coolant=50.), '7 km/h': parked(C, [4000], 90, dt, speed=7.)}
    report('L4', p['steady 4000'] and p['pedal released'] is None and p['cold 50 C'] is None and p['7 km/h'] is None, f'parked limit, seconds until all injectors stop (call every {dt} s): {p}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
