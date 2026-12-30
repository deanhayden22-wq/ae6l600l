#!/usr/bin/env python3
"""Row 185: how old a converter word is when it is used, and how manifold pressure and MAF are formed from the 1 ms readings."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk, call
import emu_requested_torque as T
from emu_output_duty_drivers import ports
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s)
GROUPS = ((0xF800, 12), (0xF820, 12), (0xF840, 8))
class Adc:
    """The converter: a start of a group fills its registers with volts(channel, ms); the ECU's own code does the rest."""
    def __init__(s, volts, rom=C, raw=False):
        s.e = e = mk(rom); s.v = volts; s.t = 0; s.raw = raw
        for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(x, r0=0)
        for b, n in GROUPS:
            for i in range(n): e.mmio(0xFFFF0000 + b + 2 * i, 0)
        for a in (0xF818, 0xF819, 0xF838, 0xF839, 0xF858, 0xF859): e.mmio(0xFFFF0000 + a, 0)
        ports(e)
        for a in range(0x40A4, 0x40B4): e.write(A(a), 1, 0)
        e.write(A(0x65F6), 1, 0)
    def ms(s, *after):
        s.t += 1; e = s.e; call(e, 0x4218)
        n = [e.read(A(x), 1) for x in (0x40AB, 0x40AD, 0x40AF)]; call(e, 0x42CA)
        for (b, _), k, first in zip(GROUPS, n, (0, 12, 24)):
            for i in range(k):
                v = s.v(first + i, s.t); e.mmio(0xFFFF0000 + b + 2 * i, v if s.raw else int(v / 5 * 65536))
        for f in after: call(e, f)
    def f32(s, a): return T.b2f(s.e.read(A(a), 4))
def ages(rom):
    d = Adc(lambda c, t: t, rom, raw=True); r = {}
    for _ in range(100):
        d.ms()
        if d.t > 34:
            for c in range(32): r.setdefault(c, []).append(d.t - d.e.read(A(0x4024 + 2 * c), 2))
    return {c: (min(v), max(v)) for c, v in r.items()}
def heater(d):
    e = mk(C); on = []
    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0x5004, 0x5376, 0x6BF0, 0x4CF8, 0x6BC4, 0xE6E4): e.stub(x, r0=0)
    for a in range(0x40E8, 0x40F6): e.write(A(a), 1, 0)
    e.call(0x4B1C, regs={4: 0}, fregs={4: d}, max_steps=10 ** 6)
    for _ in range(1152): call(e, 0x4CCE); on.append(e.read(A(0x40E8), 1))
    return sum(on[128:]) / 1024
def engine(volts, turn, n, start=40):
    """turn = ms per half revolution; reads the cells after every crank step."""
    d = Adc(volts); out = []
    for a, v in ((0x6898, 760.), (0x6624, 30000. / turn), (0x63F8, 1.)): d.e.write(A(a), 4, T.f2b(v))
    d.e.stub(0x297D0, r0=0); d.e.stub(0x2F8EA, r0=0)
    for k in range(1, n):
        d.ms(0x4A2C, 0xA59C, 0x203DC, 0x1D0B0)
        if k % turn == 0:
            call(d.e, 0x1CF80)
            hi, lo = d.f32(0x6420), d.f32(0x6424)
            now = d.f32(0x63B4); [d.e.write(A(a), 4, T.f2b(now)) for a in (0x6420, 0x6424)]
            if k > start: out.append((d.t, (hi + lo) / 2, d.f32(0x61FC)))
    return out
if __name__ == '__main__':
    r = {n: ages(R) for n, R in BINS.items()}; a = r['20.19c']
    fast, mid, slow = ([c for c in a if a[c] == (1, k)] for k in (1, 4, 16))
    report('R1', len(set(map(str, r.values()))) == 1 and fast == [*range(8), *range(12, 16)] and mid == [*range(8, 12), *range(16, 24)] and slow == [*range(24, 32)], f'age of the word a 1 ms task sees: 1 ms for inputs {fast}, 1 to 4 ms for {mid}, 1 to 16 ms for {slow}; the same in {", ".join(BINS)}')
    mapv = lambda ch, t: .5 + .002 * t if ch == 14 else 1.
    w = {}
    for turn in (30, 10, 5):
        o = engine(mapv, turn, 200); w[turn] = [round(t - ((m + 414.0) / 514.2 - .5) / .002, 1) for t, _, m in o][-1]
    report('R2', all(abs(v - (k / 2 + 1)) < 1.6 for k, v in w.items()), f'manifold pressure [61FC] during a steady rise: age in ms at the moment it is renewed, by half-turn time (30, 10, 5 ms = 1000, 3000, 6000 rpm): {w}')
    base = engine(lambda ch, t: 1.5, 10, 100)[-1]
    spike = engine(lambda ch, t: 2.0 if (ch in (14, 15) and t == 85) else 1.5, 10, 100)[-1]
    s = engine(lambda ch, t: 2.0 if ch in (14, 15) else 1.5, 10, 100)[-1]
    share = [(spike[i] - base[i]) / (s[i] - base[i]) for i in (1, 2)]
    report('R3', all(abs(x - .5) < .01 for x in share), f'one single 1 ms reading of 2.0 V among 1.5 V: share of the step that reaches the half-turn value: MAF {share[0]:.2f}, manifold pressure {share[1]:.2f}')
    e = mk(C); lim = [int.from_bytes(C[x:x + 2], 'big') for x in (0xD8AA0, 0xD8AA2)]; z = []
    for v in (lim[0] - 1, lim[0], lim[1], lim[1] - 1): e.write(A(0x4042), 2, v); call(e, 0x4A4E); z.append(e.R[0])
    report('R4', z[2] != z[3] or z[0] != z[1], f'MAF window 0x004A4E at the two limits {[round(x * 5 / 65536, 3) for x in lim]} V: {z}')
    h = {d: heater(d) for d in (0., .25, .5, 1.)}
    report('R5', all(abs(d - v) < .001 for d, v in h.items()), f'0x004DAC switches the front O2 heater line with a period of {int.from_bytes(C[0xC0038:0xC003A], "big")} ms; asked duty: share of time on {h}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
