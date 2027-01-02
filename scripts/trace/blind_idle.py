#!/usr/bin/env python3
"""Plan row 937, item 1136: what the blind readers called wrong or missing in the large throttle, idle and fan functions, run here.

    python3 scripts/trace/blind_idle.py"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as E                                   # noqa: E402
IMG = open('rom/AE5L600L 20g rev 20.19c.bin', 'rb').read(); A = lambda a: 0xFFFF0000 | a; RES = []


def tell(n, c, t): RES.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def mk():
    e = E.Emu(IMG)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    return e


def go(e, a, **k): e.steps = 0; e.call(a, **k); return e


# T1 throttle event list
e = mk()
for a in list(range(0x33A8, 0x33F4)) + [0x65A2, 0x8D04, 0x8CA8, 0x65A1, 0x8E98, 0x726C, 0x2508]: e.ram_u8(A(a), 0)
e.ram_u8(A(0x8D04), 1); first = []
for n in range(1, 13): e.ram_f32(A(0x20F4), float(n)); go(e, 0x4B358); first.append(e.read_f32(A(0x33C0)))
tell('T1', first == [float(min(n, 10)) for n in range(1, 13)] and e.read_u8(A(0x33B5)) == 10, 'kept throttle list: one lasting cause fills all ten places in ten passes, and the readings are those of the LAST entry: %s' % first[:3])
e.ram_u8(A(0x8D04), 0); e.ram_u8(A(0x2508), 1); e.ram_f32(A(0x20F4), 77.); go(e, 0x4B358); a = e.read_f32(A(0x33C4)); e.ram_f32(A(0x20F4), 88.); go(e, 0x4B358)
tell('T2', a == 77. == e.read_f32(A(0x33C4)) and e.read_u8(A(0x33F0)) == 1, 'the second set is stored once, at the first pass with [2508] = 1, also without a cause')
# T3 after-start idle floor
e = mk()
for a in range(0x8940, 0x8998, 4): e.ram_f32(A(a), 0.)
e.ram_u16(A(0x8986), 0xFFFF); e.ram_f32(A(0x4130), 13.5); e.ram_f32(A(0x6354), 20.); e.ram_u16(A(0x67EC), 0); e.ram_u8(A(0x726C), 1); e.ram_f32(A(0x6624), 200.); go(e, 0x51558); c = e.read_f32(A(0x8950))
e.ram_u8(A(0x726C), 0); e.ram_f32(A(0x6624), 900.); v = [e.read_f32(A(0x8950)) for _ in range(900) if go(e, 0x51558)]; hold = sum(x == c for x in v); z = v.index(0.)
tell('T3', c == 650. and 92 <= hold <= 95 and 700 <= z <= 800, 'after-start idle floor [8950]: %d rpm in the start, held %d passes, 0 after %d passes' % (c, hold, z))
# T4 byte [8A9D] on a manual car
e = mk(); got = set()
for a in range(0x8A80, 0x8AC8, 4): e.ram_f32(A(a), 0.)
for cr in (0, 1):
    for nt in (0, 1):
        e.ram_u8(A(0x65C5), 1); e.stub(0x22CF4, r0=1); e.ram_u8(A(0x726C), cr); e.ram_u8(A(0x65C0), nt); e.ram_u8(A(0x8A9D), 0); go(e, 0x536BC); got.add(e.read_u8(A(0x8A9D)))
tell('T4', got == {1}, 'byte [8A9D] is always 1 on a manual car')
# T5 fans while coasting
def coast(wait, gap):
    e = mk()
    for a in range(0x8E00, 0x8E30): e.ram_u8(A(a), 0)
    e.ram_f32(A(0x65FC), 60.); e.ram_f32(A(0x6624), 2000.); e.ram_f32(A(0x6350), 92.)
    def n(lift, want, most=400):
        e.ram_u8(A(0x85D7), lift)
        for k in range(1, most):
            go(e, 0x58CA4)
            if e.read_u8(A(0x8E08)) == want: return k
    e.ram_u8(A(0x85D7), 0); [go(e, 0x58CA4) for _ in range(wait)]; on = n(1, 2); off = n(0, 0); [go(e, 0x58CA4) for _ in range(gap)]; return on, off, n(1, 2)
v = coast(200, 30); tell('T5', v[0] == 2 and v[1] == 1 and 30 <= v[2] <= 36, 'fans on full while coasting: on at pass %d after a long time on the pedal, off at pass %d, and %d passes when the last coast ended 30 passes ago (32 ms each)' % v)
# T6 heater warm-up steps
def heat(kept, start, ect=None):
    e = mk(); e.stub(0xC70C, r0=0)
    for a in range(0x8D7C, 0x8DA0, 4): e.ram_f32(A(a), 0.)
    for a in (0x8E98, 0x726C, 0x9705): e.ram_u8(A(a), 0)
    e.ram_f32(A(0x4130), 13.5); e.ram_f32(A(0x6624), 1500.); e.ram_f32(A(0x63F8), .3); e.ram_f32(A(0x63E8), 10.); e.ram_u16(A(0x67EA), 5); e.ram_u16(A(0x67EE), 200); e.ram_f32(A(0x218C), kept); e.ram_f32(A(0x6354), start); e.ram_f32(A(0x6350), start if ect is None else ect)
    go(e, 0x57FCC); return round(e.read_f32(A(0x8D7C)), 1)
v = {k: heat(k, 20.) for k in (-40., 0., 20., 24., 26., 90.)}; print('    duty at a 20 C start by kept coolant', v, ' at -20 C coolant', heat(90., 20., -20.))
tell('T6', len({v[k] for k in (-40., 0., 20., 24.)}) == 1 and v[26.] == v[90.] > v[20.] and heat(90., 20., -20.) == 0, 'rear sensor heater: the warm-up steps are skipped whenever the kept coolant is less than 5 C over the start coolant, also when it is far under it (-40 after a battery disconnect)')
# T7 plate pressed shut at stop
e = mk(); [e.stub(a, r0=1) for a in (0x567A6,)]
for a in range(0x8C98, 0x8CD0): e.ram_u8(A(a), 0)
e.stub(0x567A6, r0=0); got = {}
for r in (800., 299., 250., 205., 199.): e.ram_f32(A(0x6624), r); e.ram_f32(A(0x63B0), 12.); go(e, 0x5604E); got[r] = e.read_u8(A(0x8CCC))
tell('T7', got == {800.: 1, 299.: 1, 250.: 1, 205.: 1, 199.: 0}, 'the "still turning" flag [8CCC] of the plate sequence clears under 200 rpm, not 300: %s' % got)
# T8 first learning of the slow idle air value
def learn(known):
    e = mk()
    for a in range(0x8BD8, 0x8BF0, 4): e.ram_f32(A(a), 0.)
    e.stub(0x22CF4, r0=1); e.ram_u8(A(0x65C5), 1); e.ram_u8(A(0x65C0), 1); e.ram_u8(A(0x3470), known); e.ram_u8(A(0x8BED), known); e.ram_f32(A(0x3464), 0.); e.ram_u32(A(0x3468), 0xFFFFFFFF); e.ram_u16(A(0x346C), 0); e.ram_u16(A(0x346E), 0xFFFF)
    e.ram_f32(A(0x6354), 20.); e.ram_f32(A(0x6350), 90.); e.ram_f32(A(0x8998), 0.); e.ram_u8(A(0x8A20), 1); e.ram_u16(A(0x67EC), 9000); e.ram_f32(A(0x8A14), 1.); e.ram_u8(A(0x5BE3), 0); e.ram_u16(A(0x8BEE), 260); go(e, 0x550EE); return round(e.read_f32(A(0x3464)), 4)
v = learn(0), learn(1); tell('T8', v[0] > .09 and v[1] < .003, 'slow idle air value: first learning goes by %.3f of the gap per step, later by %.3f' % v)
print('ALL PASS' if all(RES) else 'FAIL', len(RES)); sys.exit(not all(RES))
