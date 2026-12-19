#!/usr/bin/env python3
"""Emulation checks for the output-driver status bytes [97F1] .. [9801] and their summary [97F0]: 0x072F54 with
0x072F5E / 0x00C9E8 (the writer) and 0x073006 / 0x07307E / 0x073118 (the summary).  Batch 7, cluster 3: byte
[97F9], the last open input of the boost duty monitor (item 126).

    python3 scripts/trace/emu_driver_status_bytes.py           # exit 0, about two minutes (35,113 checks); --quick 16 s

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/driver_status_bytes_trace.txt.

ROM and a Python transcription start from the same random RAM; every byte written and every call that leaves the
family are compared.  Stubbed: the critical-section pair 0x0BE81C / 0x0BE82C (they write SR, which the emulator
does not do; the repo's convention), with their arguments compared.

Passes: A static, three bins: the seventeen (chip, channel) pairs, the seven summary records
        B each function, random and targeted states;  C scenarios;  D coverage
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

QUICK = '--quick' in sys.argv
RNG = random.Random(2026121907)
NCASE = 0
T0 = time.time()
M32 = 0xFFFFFFFF
A = 0xFFFF0000
BOX = 0xFFFF4452                           # the mailbox: byte [4452 + 20 * chip + channel]
DUMMY = 0xFFFF9804
# destination, chip, channel -- in the order 0x072F5E makes its seventeen calls
PAIRS = ((0x97F1, 0, 0), (0x97F2, 0, 10), (0x97F3, 1, 9), (0x97F4, 1, 8), (0x97F5, 1, 10), (0x97F6, 0, 1),
         (0x97F7, 1, 1), (0x97F8, 1, 0), (0x97F9, 1, 4), (0x97FA, 0, 2), (0x97FB, 1, 2), (0x97FC, 0, 3),
         (0x97FD, 1, 3), (0x97FE, 0, 16), (0x97FF, 1, 16), (0x9800, 0, 17), (0x9801, 1, 17))
RECORDS = [struct.unpack_from('>I', ROM, 0x097C90 + 4 * i)[0] for i in range(7)]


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

    def u8(self, a): return self.b.get(a, 0)

    def w8(self, a, v):
        self.b[a] = v & 0xFF
        self.w[a] = v & 0xFF


# ---- the model -------------------------------------------------------------------------------------------
def m_00C9E8(m, chip, channel):
    """Read one mailbox byte and leave 0xFF in it; the index is kept as a byte."""
    a = BOX + ((20 * chip + channel) & 0xFF)
    v = m.u8(a)
    m.w8(a, 0xFF)
    return s8(v) & M32


def m_072F5E(m):
    for dst, chip, channel in PAIRS:
        m.w8(A | dst, m_00C9E8(m, chip, channel))


def m_073118(x):
    x &= 0xFF
    return x if x in (0, 1, 2, 3) else 0xFF


def m_07307E(m, rec):
    for j in range(4):
        p = struct.unpack_from('>I', ROM, rec + 8 * j)[0]
        chip = ROM[rec + 8 * j + 4]
        if p == DUMMY:
            continue
        code = m_073118(m.u8(p))
        m.w8(A | (0x9806 if chip else 0x9805), 0)          # this chip has a byte in the table
        if code != 0xFF:
            m.w8(A | (0x9803 if chip else 0x9802), 0)      # and one of them holds a status 0 .. 3


def m_073006(m):
    for a in (0x9802, 0x9803, 0x9805, 0x9806):
        m.w8(A | a, 1)
    for rec in RECORDS:
        m_07307E(m, rec)
    lost = ((m.u8(A | 0x9805) == 0 and m.u8(A | 0x9802) == 1) or
            (m.u8(A | 0x9806) == 0 and m.u8(A | 0x9803) == 1))
    m.w8(A | 0x97F0, 1 if lost else 0)


def m_072F54(m):
    m_072F5E(m)
    m_073006(m)


# ---- emulator side ---------------------------------------------------------------------------------------
def random_image(fresh=None):
    img = {}
    p = RNG.choice((0.0, 0.3, 0.7, 1.0)) if fresh is None else fresh
    for i in range(40):
        img[BOX + i] = RNG.choice((0, 1, 2, 3)) if RNG.random() < p else RNG.choice((0xFF, 0xFF, 4, 0x80, RNG.randrange(256)))
    for a in range(0x97F0, 0x9808):
        img[A | a] = RNG.choice((0, 1, 2, 3, 0xFF, RNG.randrange(256)))
    return img


def new_emu(img, calls):
    e = E.Emu(ROM)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte

    def enter(em):
        calls.append(('enter', em.R[5]))
        em.write(em.R[4], 4, 0x000000A0)
    e.stub(0x0BE81C, fn=enter)
    e.stub(0x0BE82C, fn=lambda em: calls.append(('exit', em.R[4])))
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()


def compare(entry, regs, model, img, tag, result=None, sections=None):
    calls = []
    e = new_emu(img, calls)
    ok(e.call(entry, regs=regs) == 'return', f'{entry:#08x} returns')
    EXECUTED.update(e.executed)
    m = Mem(img)
    want = model(m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    if result:
        ok(e.R[0] == want, f'{tag}: r0 = {e.R[0]:#x}, model {want:#x}')
    if sections is not None:
        ok(calls == [('enter', 224), ('exit', 0xA0)] * sections, f'{tag}: critical sections {calls[:4]}')
    return m, e.R[0]


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x072F54, 0x073164), (0x00C9E8, 0x00CA22), (0x00CAE8, 0x00CAFC), (0x097BB0, 0x097CAC)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    ok(RECORDS == [0x097BB0 + 32 * i for i in range(7)], 'the seven summary records lie at 0x097BB0 + 32 i')
    listed = {}
    for rec in RECORDS:
        for j in range(4):
            p, flag = struct.unpack_from('>I', ROM, rec + 8 * j)[0], ROM[rec + 8 * j + 4]
            ok(flag in (0, 1) and ROM[rec + 8 * j + 5: rec + 8 * j + 8] == b'\x00\x00\x00', 'flag byte 0 or 1')
            if p != DUMMY:
                ok(p not in listed, f'{p:#x} is listed once')
                listed[p] = flag
    ok(listed == {A | dst: chip for dst, chip, channel in PAIRS},
       'the table lists exactly the seventeen bytes 0x072F5E writes, each with the chip it is read from')
    ok(len({(c, ch) for _, c, ch in PAIRS}) == 17, 'seventeen different (chip, channel) pairs')
    ok((0x97F9, 1, 4) in PAIRS, '[97F9] is chip 1, channel 4')


def pass_b():
    n = 300 if QUICK else 2500
    for i in range(n):
        chip, channel = RNG.choice(((0, 0), (1, 4), (1, 17), (0, 19), (1, 19), (RNG.randrange(3), RNG.randrange(24))))
        compare(0x00C9E8, {4: chip, 5: channel}, lambda m: m_00C9E8(m, chip, channel), random_image(),
                f'0x00C9E8({chip}, {channel}) case {i}', result=True, sections=1)
        compare(0x072F5E, {}, m_072F5E, random_image(), f'0x072F5E case {i}', sections=17)
        compare(0x073006, {}, m_073006, random_image(), f'0x073006 case {i}')
        rec = RNG.choice(RECORDS)
        compare(0x07307E, {4: rec}, lambda m: m_07307E(m, rec), random_image(), f'0x07307E case {i}')
        compare(0x072F54, {}, m_072F54, random_image(), f'0x072F54 case {i}', sections=17)
    for x in list(range(8)) + [0x7F, 0x80, 0xFE, 0xFF, 0x100, 0x103]:
        e = new_emu({}, [])
        ok(e.call(0x073118, regs={4: x}) == 'return' and e.R[0] == m_073118(x), f'0x073118({x:#x}) = {e.R[0]:#x}')
        EXECUTED.update(e.executed)


def pass_c():
    def run(box):
        img = {BOX + i: 0xFF for i in range(40)}
        for a in range(0x97F0, 0x9808):
            img[A | a] = 0x55
        for (chip, channel), v in box.items():
            img[BOX + 20 * chip + channel] = v
        m, _ = compare(0x072F54, {}, m_072F54, img, f'scenario {box}', sections=17)
        return m

    every = {(chip, channel): 0 for _, chip, channel in PAIRS}
    # 1. every listed channel reports 0: all seventeen bytes 0, summary 0, and each mailbox byte is used up
    m = run(every)
    ok(all(m.u8(A | dst) == 0 for dst, _, _ in PAIRS) and m.u8(A | 0x97F0) == 0, 'all channels fresh and 0')
    ok(all(m.u8(BOX + 20 * chip + channel) == 0xFF for _, chip, channel in PAIRS), 'every mailbox byte read is left 0xFF')
    # 2. the wastegate channel alone reports 2: only [97F9] changes
    m = run({**every, (1, 4): 2})
    ok(m.u8(A | 0x97F9) == 2 and sum(m.u8(A | dst) for dst, _, _ in PAIRS) == 2 and m.u8(A | 0x97F0) == 0, '[97F9] = 2')
    # 3. a second pass with nothing new in the mailbox: every byte reads 0xFF and the summary byte is 1
    m2, _ = compare(0x072F54, {}, m_072F54, dict(m.b), 'second pass', sections=17)
    ok(all(m2.u8(A | dst) == 0xFF for dst, _, _ in PAIRS) and m2.u8(A | 0x97F0) == 1, 'nothing new: all 0xFF, [97F0] = 1')
    # 4. the summary is per chip: one fresh channel on each chip keeps it 0; chip 1 silent sets it
    m = run({(0, 0): 0, (1, 4): 3})
    ok(m.u8(A | 0x97F0) == 0 and m.u8(A | 0x97F9) == 3, 'one fresh channel per chip is enough')
    m = run({(c, ch): 0 for _, c, ch in PAIRS if c == 0})
    ok(m.u8(A | 0x97F0) == 1 and (m.u8(A | 0x9802), m.u8(A | 0x9803)) == (0, 1), 'chip 1 silent: [97F0] = 1')
    m = run({(c, ch): 0 for _, c, ch in PAIRS if c == 1})
    ok(m.u8(A | 0x97F0) == 1 and (m.u8(A | 0x9802), m.u8(A | 0x9803)) == (1, 0), 'chip 0 silent: [97F0] = 1')
    # 5. a value outside 0 .. 3 is stored as it is but does not count as fresh
    m = run({(c, ch): 4 for _, c, ch in PAIRS})
    ok(m.u8(A | 0x97F9) == 4 and m.u8(A | 0x97F0) == 1, 'status 4: stored, not fresh')


def pass_d():
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    c = FC.Census(ROM)
    c.lit_addrs = set()
    total, missing = 0, []
    for entry in (0x072F54, 0x072F5E, 0x00C9E8, 0x073006, 0x07307E, 0x073118):
        end = int(by[entry]['end'], 16)
        _, visited, _ = c.walk(entry, commit=False, limit=20000)
        body = sorted(a for a in visited if entry <= a < end)
        ok(len(body) == by[entry]['insns'], f'{entry:#08x}: {len(body)} instructions, census {by[entry]["insns"]}')
        total += len(body)
        missing += [a for a in body if a not in EXECUTED]
    ok(by[0x072F54]['callers'] == ['0x04907C'], 'called from the 8-tick task 0x04907C')
    ok(by[0x00C9E8]['callers'] == ['0x072F5E', '0x08CF84'], 'the mailbox reader has one more caller, 0x08CF84')
    return total, missing


def main():
    pass_a()
    pass_b()
    pass_c()
    total, missing = pass_d()
    ok(not missing, f'never executed: {[hex(a) for a in missing]}')
    print(f'coverage: {total - len(missing)} of {total} instructions executed')
    print(f'emu_driver_status_bytes: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
