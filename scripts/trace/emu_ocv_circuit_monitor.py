#!/usr/bin/env python3
"""Emulation checks for the cam-solenoid circuit monitors 0x072674 = 0x07267E + 0x0727F0 (batch 7, cluster 2,
second family): DTC records 90 / 88 (P2088 / P2092, circuit OPEN) and 89 / 87 (P2089 / P2093, circuit SHORT).

    python3 scripts/trace/emu_ocv_circuit_monitor.py            # exit 0, under a minute
    python3 scripts/trace/emu_ocv_circuit_monitor.py --quick

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/ocv_circuit_monitor_trace.txt.

ROM and a Python transcription start from the same random RAM; every byte written and every report call is
compared.  Stubbed: 0x0582D2(74) (the enable list, not decoded; its answer is an input of the case),
0x09ED90 / 0x09EDEC (the DTC "fail" / "pass" reports; the record number is compared).
Passes: A static, three bins;  B each function and the pair, random and boundary states;  C coverage;
D scenarios: an open circuit takes 126 passes to its first report, a healthy one 126 to its first pass.
"""
import hashlib
import os
import random
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E            # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()   # rebuilt in place; not pinned
BINS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', R19E))

QUICK = '--quick' in sys.argv
RNG = random.Random(2026121903)
NCASE = 0
T0 = time.time()
M32 = 0xFFFFFFFF
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def s8(x):
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def calf(a):
    return struct.unpack_from('>f', ROM, a)[0]


def cals8(a):
    return struct.unpack_from('>b', ROM, a)[0]


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(a, 0)
    def s8(self, a): return s8(self.u8(a))
    def f(self, a): return b2f((self.u8(a) << 24) | (self.u8(a + 1) << 16) | (self.u8(a + 2) << 8) | self.u8(a + 3))

    def w8(self, a, v):
        self.b[a] = v & 0xFF
        self.w[a] = v & 0xFF


def add_sat8(a, b):
    return min((a & 0xFF) + (b & 0xFF), 0xFF)


def enabled(m, lst):
    return m.s8(A | 0xAE09) == 1 and s8(lst) == 1 and ROM[0x0D9E5C] == 0


def channel(m, calls, fail_cond, pass_cond, fail_cnt, pass_cnt, record):
    """The shape both monitors share for one channel."""
    if fail_cond:
        if (m.s8(fail_cnt) & M32) >= (cals8(0x0D8A55) & M32):
            calls.append(('fail', record))
        else:
            m.w8(fail_cnt, add_sat8(m.u8(fail_cnt), 1))
        m.w8(pass_cnt, 0)
    elif pass_cond:
        if (m.s8(pass_cnt) & M32) >= (cals8(0x0D8A56) & M32):
            calls.append(('pass', record))
        else:
            m.w8(pass_cnt, add_sat8(m.u8(pass_cnt), 1))
        m.w8(fail_cnt, 0)
    else:
        m.w8(fail_cnt, 0)
        m.w8(pass_cnt, 0)


def m_07267E(m, lst, calls):
    """Circuit OPEN: full duty commanded, no current measured."""
    base = A | 0x97E8
    if not enabled(m, lst):
        for i in range(4):
            m.w8(base + i, 0)
        return
    for ch, (duty, meas, want, record) in enumerate(((0x91CC, 0x92F0, 0x9300, 90), (0x91D0, 0x92F4, 0x9304, 88))):
        d, i_, w = m.f(A | duty), m.f(A | meas), m.f(A | want)
        diff = abs(w - i_)
        channel(m, calls,
                (not (calf(0x0D8B2C) > d)) and calf(0x0D8B30) > i_,
                calf(0x0D8B34) > diff and not (calf(0x0D8B38) > w),
                base + 2 * ch, base + 2 * ch + 1, record)


def m_0727F0(m, lst, calls):
    """Circuit SHORT: no duty commanded, current measured."""
    base = A | 0x97EC
    if not enabled(m, lst):
        for i in range(4):
            m.w8(base + i, 0)
        return
    for ch, (duty, meas, want, record) in enumerate(((0x91CC, 0x92F0, 0x9300, 89), (0x91D0, 0x92F4, 0x9304, 87))):
        d, i_, w = m.f(A | duty), m.f(A | meas), m.f(A | want)
        diff = abs(w - i_)
        channel(m, calls,
                calf(0x0D8B3C) > d and not (calf(0x0D8B40) > i_),
                calf(0x0D8B34) > diff,
                base + 2 * ch, base + 2 * ch + 1, record)


def m_072674(m, lst, calls):
    m_07267E(m, lst, calls)
    m_0727F0(m, lst, calls)


FLOATS = (0x91CC, 0x91D0, 0x92F0, 0x92F4, 0x9300, 0x9304)
VALS = (0.0, -0.0, 0.05, 0.079999, 0.08, 0.0800001, 0.139999, 0.14, 0.2, 0.2259, 0.226, 0.305999, 0.306, 0.31,
        0.386, 0.389999, 0.39, 0.4, 0.5, 1.0, 9.36, 50.0, 99.6, 99.609, 99.61, 99.62, 100.0, -1.0)


def random_image():
    img = {}
    for off in FLOATS:
        r = RNG.random()
        bits = f2b(RNG.choice(VALS)) if r < 0.8 else (f2b(RNG.uniform(-1.0, 101.0)) if r < 0.95
                                                      else RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000)))
        for i, byte in enumerate(struct.pack('>I', bits)):
            img[A | off + i] = byte
    for off in range(0x97E8, 0x97F0):
        img[A | off] = RNG.choice((0, 1, 124, 125, 126, 127, 128, 254, 255, RNG.randrange(256)))
    img[A | 0xAE09] = RNG.choice((1, 1, 1, 1, 0, 2))
    return img


def new_emu(img, lst, calls):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte

    def lst_stub(em):
        calls.append(('list', em.R[4]))
        em.R[0] = lst & M32
    e.stub(0x0582D2, fn=lst_stub)
    e.stub(0x09ED90, fn=lambda em: calls.append(('fail', em.R[4])))
    e.stub(0x09EDEC, fn=lambda em: calls.append(('pass', em.R[4])))
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()
FUNCS = ((0x07267E, m_07267E, 1), (0x0727F0, m_0727F0, 1), (0x072674, m_072674, 2))


def compare(entry, model, nlist, img, lst, tag):
    calls_e, calls_m = [], []
    e = new_emu(img, lst, calls_e)
    ok(e.call(entry) == 'return', f'{entry:#08x} returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    model(m, lst, calls_m)
    ok([c for c in calls_e if c[0] == 'list'] == [('list', 74)] * nlist, f'{tag}: the enable list is asked for monitor 74')
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    ok([c for c in calls_e if c[0] != 'list'] == calls_m, f'{tag}: reports differ: {calls_e} / {calls_m}')
    return m, calls_m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x072674, 0x0729DC), (0x0D8B2C, 0x0D8B44), (0x0D8A50, 0x0D8A58)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
        ok(rom[0x0D9E5C] == 0, f'{name}: cal byte 0x0D9E5C')
    want = {0x0D8B2C: 99.61, 0x0D8B30: 0.306, 0x0D8B34: 0.08, 0x0D8B38: 0.14, 0x0D8B3C: 0.39, 0x0D8B40: 0.306}
    for a, v in want.items():
        ok(abs(calf(a) - v) < 1e-5, f'float {a:#08x} = {calf(a)}')
    ok(cals8(0x0D8A55) == 125 and cals8(0x0D8A56) == 125, 'pass counts 0x0D8A55 / 0x0D8A56')


def pass_b():
    n = 400 if QUICK else 4000
    for entry, model, nlist in FUNCS:
        for i in range(n):
            compare(entry, model, nlist, random_image(), RNG.choice((1, 1, 1, 1, 0, 2, 0xFF)), f'{entry:#08x} case {i}')


def pass_c():
    import json
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
    import function_census as FC          # noqa: E402
    c = FC.Census(ROM)
    c.lit_addrs = set()
    total, missing = 0, []
    for entry in (0x072674, 0x07267E, 0x0727F0):
        end = int(by[entry]['end'], 16)
        _, visited, _ = c.walk(entry, commit=False, limit=20000)
        body = sorted(a for a in visited if entry <= a < end)
        ok(len(body) == by[entry]['insns'], f'{entry:#08x}: {len(body)} instructions, census {by[entry]["insns"]}')
        total += len(body)
        missing += [a for a in body if a not in EXECUTED]
    # 0x07284A / 0x07284C: the exit taken when cal byte 0x0D9E5C != 0.  It is 0 in every bin (pass A).
    ok(missing == [0x07284A, 0x07284C], f'never executed: {[hex(a) for a in missing]}')
    return total


def scenario(duty, meas, want, steps):
    img = {A | off: 0 for off in range(0x97E8, 0x97F0)}
    for offs, v in (((0x91CC, 0x91D0), duty), ((0x92F0, 0x92F4), meas), ((0x9300, 0x9304), want)):
        for off in offs:
            for i, byte in enumerate(struct.pack('>I', f2b(v))):
                img[A | off + i] = byte
    img[A | 0xAE09] = 1
    first = {}
    for k in range(steps):
        m, calls = compare(0x072674, m_072674, 2, img, 1, f'scenario pass {k}')
        for c in calls:
            first.setdefault(c, k)
        img = dict(m.b)
    return first


def pass_d():
    # open circuit: full duty, no current.  Reported on pass 125 (0-based): the 126th pass of 16 ticks.
    first = scenario(100.0, 0.0, 0.9, 140)
    ok(first == {('fail', 90): 125, ('fail', 88): 125}, f'open circuit: {first}')
    # shorted: no duty, current flowing
    first = scenario(0.0, 0.9, 0.0, 140)
    ok(first == {('fail', 89): 125, ('fail', 87): 125}, f'short circuit: {first}')
    # healthy: measured follows wanted; both monitors pass
    first = scenario(40.0, 0.5, 0.5, 140)
    ok(first == {('pass', 90): 125, ('pass', 88): 125, ('pass', 89): 125, ('pass', 87): 125}, f'healthy: {first}')
    # parked at 9.36 % duty with a small wanted value: the OPEN monitor neither fails nor passes
    first = scenario(9.36, 0.10, 0.10, 140)
    ok(first == {('pass', 89): 125, ('pass', 87): 125}, f'parked: {first}')


def main():
    pass_a()
    pass_b()
    pass_d()
    total = pass_c()
    print(f'coverage: {total - 2} of {total} instructions executed; the other 2 need cal byte 0x0D9E5C != 0')
    print(f'emu_ocv_circuit_monitor: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
