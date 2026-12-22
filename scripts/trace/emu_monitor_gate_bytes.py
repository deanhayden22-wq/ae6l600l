#!/usr/bin/env python3
"""Emulation checks for the monitor gate bytes [AE08] .. [AE0E]: 0x09EED8 and its six callees, 0x09E1CA / 0x0A6122,
and their two loaders 0x0A6136 and 0x09EB58.  Batch 7, cluster 3: "the writers of [AE08]" -- and of [AE09], which
the three cam monitors of cluster 2 need.

    python3 scripts/trace/emu_monitor_gate_bytes.py           # exit 0, a few seconds

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/monitor_gate_bytes_trace.txt.

ROM and a Python transcription start from the same random RAM; every byte written and the two interrupt-mask
calls are compared.  Stubbed: 0x00317C / 0x003190 (the interrupt mask; the emulator does not write SR).

Passes: A static, three bins;  B each function and the whole pass, random and targeted states;
        C scenarios: the delay after a code clear, battery voltage, the chain;  D coverage
"""
import hashlib
import json
import os
import random
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
sys.path.insert(0, os.path.join(REPO, 'scripts', 'mapping'))
import sh2e_emu as E            # noqa: E402
import function_census as FC    # noqa: E402

ROM = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
assert hashlib.md5(STOCK).hexdigest() == 'a8ea39d447f977e270e27ee670243c88', 'wrong stock bin'
R19E = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()   # rebuilt in place; not pinned
BINS = (('stock', STOCK), ('20.19c', ROM), ('20.19e', R19E))

RNG = random.Random(2026121906)
NCASE = 0
T0 = time.time()
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000
VOLT = b2f(struct.unpack_from('>I', ROM, 0x0A6184)[0])        # 10.9, a literal in the code
BARO, FUEL, TEMP = (struct.unpack_from('>f', ROM, a)[0] for a in (0x0D88F8, 0x0D88FC, 0x0D8900))
DELAY = ROM[0x0D88A0]


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def s8(x):
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(A | a, 0)
    def s8(self, a): return s8(self.u8(a))

    def f(self, a):
        return b2f(struct.unpack('>I', bytes(self.b.get((A | a) + i, 0) for i in range(4)))[0])

    def w8(self, a, v):
        self.b[A | a] = v & 0xFF
        self.w[A | a] = v & 0xFF


# ---- the model -------------------------------------------------------------------------------------------
def at_least(limit, v):
    """The ROM tests "limit > v" (fcmp/gt) and answers 0 on it: a NaN therefore counts as "at least"."""
    return not (limit > v)


def m_0A603A(m):
    d = m.u8(0xAE10)
    g = 1 if (m.u8(0x8E98) == 0 and d == 0 and m.u8(0x8F24) != 1) else 0
    m.w8(0xAF55, g)
    m.w8(0xAE08, g)
    if d != 0:
        m.w8(0xAE10, d - 1)


def m_0A6070(m):
    g = 1 if (m.s8(0xAF55) == 1 and at_least(VOLT, m.f(0x4130))) else 0
    m.w8(0xAF56, g)
    m.w8(0xAE09, g)


def m_0A6096(m):
    g = 1 if (m.s8(0xAF56) == 1 and at_least(BARO, m.f(0x6898))) else 0
    m.w8(0xAF57, g)
    m.w8(0xAE0A, g)


def m_0A60BA(m):
    g = 1 if (m.s8(0xAF57) == 1 and at_least(FUEL, m.f(0x637C))) else 0
    m.w8(0xAF58, g)
    m.w8(0xAE0B, g)


def m_0A60DE(m):
    g = 1 if (m.s8(0xAF56) == 1 and at_least(TEMP, m.f(0x682C))) else 0
    m.w8(0xAF59, g)
    m.w8(0xAE0C, g)


def m_0A6102(m):
    g = 1 if (m.u8(0x7D18) == 0 and m.s8(0xAF55) == 1) else 0
    m.w8(0xAF5A, g)
    m.w8(0xAE0D, g)


def m_0A6122(m):
    m.w8(0xAE0E, 1 if at_least(VOLT, m.f(0x4130)) else 0)


def m_09EED8(m):
    for fn in (m_0A603A, m_0A6070, m_0A6096, m_0A60BA, m_0A60DE, m_0A6102):
        fn(m)


def m_0A6136(m):
    for a in range(0xAE08, 0xAE0E):
        m.w8(a, 0)


def m_09EB58(m):
    m.w8(0xAE10, DELAY)


# ---- emulator side ---------------------------------------------------------------------------------------
BYTES = (0xAE08, 0xAE09, 0xAE0A, 0xAE0B, 0xAE0C, 0xAE0D, 0xAE0E, 0xAE10, 0xAF55, 0xAF56, 0xAF57, 0xAF58, 0xAF59,
         0xAF5A, 0x8E98, 0x8F24, 0x7D18)
FLOATS = ((0x4130, (10.8, 10.899, 10.9, 10.901, 12.0, 14.2, 0.0)), (0x6898, (562.9, 563.0, 563.1, 760.0, 0.0)),
          (0x637C, (9.5, 9.6, 9.7, 40.0, 0.0)), (0x682C, (-7.1, -7.0, -6.9, 20.0, -40.0)))


def random_image():
    img = {}
    for a in BYTES:
        img[A | a] = RNG.choice((0, 0, 1, 1, 1, 2, 0xFF, RNG.randrange(256)))
    img[A | 0xAE10] = RNG.choice((0, 0, 0, 1, 2, 63, 0x7F, 0x80, 0xFF))
    for a, vals in FLOATS:
        r = RNG.random()
        bits = (f2b(RNG.choice(vals)) if r < 0.75 else
                RNG.choice((0x7FC00000, 0x7F800000, 0xFF800000, 0x80000000, RNG.randrange(1 << 32))))
        for i, byte in enumerate(struct.pack('>I', bits)):
            img[(A | a) + i] = byte
    return img


def new_emu(img, calls):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte

    def mask(em):
        calls.append(('mask', em.R[4]))
        em.R[0] = 0x5A
    e.stub(0x00317C, fn=mask)
    e.stub(0x003190, fn=lambda em: calls.append(('unmask', em.R[4])))
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()
FUNCS = [(0x0A603A, m_0A603A), (0x0A6070, m_0A6070), (0x0A6096, m_0A6096), (0x0A60BA, m_0A60BA), (0x0A60DE, m_0A60DE),
         (0x0A6102, m_0A6102), (0x0A6122, m_0A6122), (0x09E1CA, m_0A6122), (0x09EED8, m_09EED8), (0x0A6136, m_0A6136),
         (0x09EB58, m_09EB58)]


def compare(entry, model, img, tag):
    calls = []
    e = new_emu(img, calls)
    ok(e.call(entry) == 'return', f'{entry:#08x} returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    model(m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    ok(calls == ([('mask', 16), ('unmask', 0x5A)] if entry == 0x09EED8 else []), f'{tag}: calls {calls}')
    return m


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x09EED8, 0x09EF10), (0x0A603A, 0x0A6148), (0x0A6170, 0x0A61C4), (0x09E1CA, 0x09E1D0),
                       (0x09EB58, 0x09EB62), (0x0D88F8, 0x0D8904), (0x0D88A0, 0x0D88A1), (0x0584BE, 0x058504)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    ok(abs(VOLT - 10.9) < 1e-6 and BARO == 563.0 and abs(FUEL - 9.6) < 1e-6 and TEMP == -7.0, 'the four thresholds')
    ok(DELAY == 63, 'the delay byte 0x0D88A0 is 63')
    # the seven getters 0x0584BE + 10 i: "byte [AE08 + i] == 1"
    for i in range(7):
        g = 0x0584BE + 10 * i
        ok(struct.unpack_from('>HHH', ROM, g + 2) == (0x6060, 0x8801, 0x000B) and ROM[g:g + 1] == b'\xD6'
           and struct.unpack_from('>I', ROM, ((g & ~3) + 4 + ROM[g + 1] * 4))[0] == (A | 0xAE08) + i,
           f'getter {g:#08x} reads [AE{8 + i:02X}]')
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    ok([len(by[0x0584BE + 10 * i]['callers']) for i in range(7)] == [43, 59, 6, 2, 0, 0, 9], 'callers of the getters')
    ok(by[0x09EED8]['callers'] == ['0x049CF0'] and by[0x09E1CA]['callers'] == ['0x049CF0'],
       'both are called from the 32-tick task 0x049CF0')
    ok(by[0x0A6136]['callers'] == ['0x098FE4'] and by[0x09EB58]['callers'] == ['0x098FE4'],
       'the two loaders are called from the service-0x04 handler 0x098FE4 only')
    # every literal-pool reference to the bytes: the getter, the writer -- and one more reader of [AE08]
    starts = sorted(by)
    refs = {}
    for a in range(0, 0xC0000, 4):
        v = struct.unpack_from('>I', ROM, a)[0]
        if (A | 0xAE08) <= v <= (A | 0xAE10):
            for pc in range(max(a - 1024, 0), a, 2):
                op = struct.unpack_from('>H', ROM, pc)[0]
                if op >> 12 == 0xD and (pc & ~3) + 4 + (op & 0xFF) * 4 == a:
                    refs.setdefault(v & 0xFFFF, set()).add(max(s for s in starts if s <= pc))
    want = {0xAE08: {0x0584BE, 0x0A603A, 0x0A6136, 0x0A8D14}, 0xAE09: {0x0584C8, 0x0A6070}, 0xAE0A: {0x0584D2, 0x0A6096},
            0xAE0B: {0x0584DC, 0x0A60BA}, 0xAE0C: {0x0584E6, 0x0A60DE}, 0xAE0D: {0x0584F0, 0x0A6102},
            0xAE0E: {0x0584FA, 0x0A6122}, 0xAE0F: {0x058504, 0x09DEAC}, 0xAE10: {0x09EB58}}
    ok(refs == want, f'literal references: { {hex(k): sorted(hex(x) for x in v) for k, v in refs.items()} }')


def pass_b():
    for entry, model in FUNCS:
        for i in range(1500):
            compare(entry, model, random_image(), f'{entry:#08x} case {i}')
    # targeted: every combination of the three conditions of [AE08]
    for off in (0, 1, 2):
        for delay in (0, 1, 2, 63, 0x80, 0xFF):
            for test in (0, 1, 2):
                img = random_image()
                img.update({A | 0x8E98: off, A | 0xAE10: delay, A | 0x8F24: test})
                m = compare(0x0A603A, m_0A603A, img, f'0x0A603A {off} {delay} {test}')
                ok(m.u8(0xAE08) == (1 if (off == 0 and delay == 0 and test != 1) else 0), '[AE08]')
                ok(m.u8(0xAE10) == (delay - 1 if delay else 0), '[AE10] counts down to 0 and stays')


def pass_c():
    def start():
        img = {A | a: 0 for a in BYTES}
        for a, v in ((0x4130, 14.0), (0x6898, 760.0), (0x637C, 30.0), (0x682C, 20.0)):
            for i, byte in enumerate(struct.pack('>f', v)):
                img[(A | a) + i] = byte
        return img

    def gates(image):
        return [image[A | a] for a in range(0xAE08, 0xAE0E)]

    # 1. from zeroed RAM (a reset): every gate is 1 on the first pass
    m = compare(0x09EED8, m_09EED8, start(), 'reset')
    ok(gates(m.b) == [1, 1, 1, 1, 1, 1], f'first pass after a reset: {gates(m.b)}')
    # 2. after a code clear (0x098FE4: 0x0A6136 and 0x09EB58): gates 0 for 63 passes, 1 on the 64th
    img = dict(m.b)
    img = dict(compare(0x0A6136, m_0A6136, img, 'clear').b)
    img = dict(compare(0x09EB58, m_09EB58, img, 'delay').b)
    ok(gates(img) == [0] * 6 and img[A | 0xAE10] == 63, 'cleared, delay 63')
    seen = []
    for k in range(1, 66):
        img = dict(compare(0x09EED8, m_09EED8, img, f'pass {k}').b)
        seen.append(gates(img))
    ok(all(g == [0] * 6 for g in seen[:63]) and seen[63] == [1] * 6 and seen[64] == [1] * 6,
       f'63 passes closed, open on the 64th: {seen[62:65]}')

    def one(**kw):
        image = start()
        for name, v in kw.items():
            a = {'volt': 0x4130, 'baro': 0x6898, 'fuel': 0x637C, 'temp': 0x682C}.get(name)
            if a is None:
                image[A | {'off': 0x8E98, 'test': 0x8F24, 'b7d18': 0x7D18}[name]] = v
            else:
                for i, byte in enumerate(struct.pack('>f', v)):
                    image[(A | a) + i] = byte
        return gates(compare(0x09EED8, m_09EED8, image, f'{kw}').b)

    # 3. each condition on its own: which gates it takes with it
    ok(one(volt=10.89) == [1, 0, 0, 0, 0, 1], f'battery 10.89: {one(volt=10.89)}')
    ok(one(volt=10.9) == [1] * 6, 'battery 10.9 passes: the test is "not below"')
    ok(one(baro=562.9) == [1, 1, 0, 0, 1, 1], f'barometer 562.9: {one(baro=562.9)}')
    ok(one(fuel=9.5) == [1, 1, 1, 0, 1, 1], f'[637C] 9.5: {one(fuel=9.5)}')
    ok(one(temp=-7.1) == [1, 1, 1, 1, 0, 1], f'[682C] -7.1: {one(temp=-7.1)}')
    ok(one(b7d18=1) == [1, 1, 1, 1, 1, 0], f'[7D18] = 1: {one(b7d18=1)}')
    ok(one(off=1) == [0] * 6 and one(test=1) == [0] * 6, 'key-off state or test mode: everything closed')
    ok(one(test=2) == [1] * 6, 'only [8F24] == 1 closes')


def pass_d():
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    c = FC.Census(ROM)
    c.lit_addrs = set()
    total, missing = 0, []
    for entry in (0x09EED8, 0x0A603A, 0x0A6070, 0x0A6096, 0x0A60BA, 0x0A60DE, 0x0A6102, 0x0A6122, 0x09E1CA, 0x0A6136,
                  0x09EB58):
        end = int(by[entry]['end'], 16)
        _, visited, _ = c.walk(entry, commit=False, limit=20000)
        body = sorted(a for a in visited if entry <= a < end)
        ok(len(body) == by[entry]['insns'], f'{entry:#08x}: {len(body)} instructions, census {by[entry]["insns"]}')
        total += len(body)
        missing += [a for a in body if a not in EXECUTED]
    return total, missing


def main():
    pass_a()
    pass_b()
    pass_c()
    total, missing = pass_d()
    ok(not missing, f'never executed: {[hex(a) for a in missing]}')
    print(f'coverage: {total - len(missing)} of {total} instructions executed')
    print(f'emu_monitor_gate_bytes: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
