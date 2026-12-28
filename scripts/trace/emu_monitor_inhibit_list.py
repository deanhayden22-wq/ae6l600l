#!/usr/bin/env python3
"""Emulation checks for the monitor inhibit list 0x0582D2 -> 0x0A6728 -> 0x0A6742 and for the second and third
entries of the cam-monitor block, 0x090942 and 0x090962 (the per-cam in-use ratio counters).  Batch 7: what
cluster 2 left open, and the one routine cluster 3 shares with it.

    python3 scripts/trace/emu_monitor_inhibit_list.py           # exit 0, about two minutes (52,530 checks)
    python3 scripts/trace/emu_monitor_inhibit_list.py --quick

SINGLE READER, 2026-12-19.  Trace: disassembly/analysis/monitor_inhibit_list_trace.txt.

ROM and a Python transcription start from the same RAM; the answer in r0, every byte written and every call that
leaves the family are compared.  Nothing is stubbed: the list routine only reads ROM tables and the kept DTC
array B (0xFFFF3836 + 2 * slot, dtc_flag_bytes_trace.txt), and the library routines 0x0BE53C, 0x0BE554, 0x0BE9B0,
0x0BE598, 0x0BE628, 0x0BE5D8 (decoded by the function programme) are run from the ROM on both sides.

Passes: A static, three bins: the pointer table, the lists, every call site and its monitor number
        B the list: per monitor, all clear -> 1; each listed record alone -> 0; every other bit set -> 1; random
        C the functions under 0x090942 and 0x090962, random and targeted states
        D scenarios: the counters over a run of one-second passes
        E coverage
        F the first loop of the start-up routine 0x09EB62 (34 of its 112 instructions): who sets array C
"""
import bisect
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
ALLON = bytearray(ROM)
ALLON[0x0C474A] = 1                        # a copy with the calibration byte set: the "answer 1" arm of 0x0A6728
ALLON = bytes(ALLON)

QUICK = '--quick' in sys.argv
RNG = random.Random(2026121905)
NCASE = 0
T0 = time.time()
M32 = 0xFFFFFFFF
f2b, b2f = E.f2b, E.b2f
A = 0xFFFF0000
RECORDS, NREC = 0x09A834, 195              # 20 bytes each: +2 slot, +3 mask, +4 code (dtc_flag_bytes_trace.txt)
ARR_B, ARR_C = 0xFFFF3836, 0xFFFFADAC      # kept: set by "fail", cleared by "pass";  volatile: cleared by either
LISTS, NMON = 0x0AA3E4, 111                # 8 bytes per monitor: +0 pointer to its list, +4 the number + 1
NSLOT = max(ROM[RECORDS + 20 * k + 2] for k in range(NREC)) + 1
BANK = ((20, 0x0982F4, 0x09833C), (21, 0x098354, 0x09839C))      # DTC record, cam record, once-flag pointers
SCALE = 0x39000000                         # 1 / 8192


def ok(cond, msg):
    global NCASE
    NCASE += 1
    if not cond:
        raise AssertionError(msg)


def s8(x):
    x &= 0xFF
    return x - 0x100 if x & 0x80 else x


def ptr(rec, off):
    return struct.unpack_from('>I', ROM, rec + off)[0]


def rec(k, rom=ROM):
    return rom[RECORDS + 20 * k + 2], rom[RECORDS + 20 * k + 3]


def mon_list(n, rom=ROM):
    p, out = struct.unpack_from('>I', rom, LISTS + 8 * n)[0], []
    while rom[p] < NREC:
        out.append(rom[p])
        p += 1
    return out


_EMU = None
_CACHE = {}


def _rom(addr, r4, fr):
    global _EMU
    key = (addr, r4, tuple(sorted(fr.items())))
    if key in _CACHE:
        return _CACHE[key]
    if _EMU is None:
        _EMU = E.Emu(ROM)
    e = _EMU
    for k, v in fr.items():
        e.FR[k] = v
    assert e.call(addr, regs={4: r4}) == 'return'
    out = (e.R[0], e.FR[0])
    if len(_CACHE) < 300000:
        _CACHE[key] = out
    return out


def rom_r(addr, r4=0, fr=None):
    return _rom(addr, r4, fr or {})[0]


def rom_f(addr, r4=0, fr=None):
    return _rom(addr, r4, fr or {})[1]


class Mem:
    def __init__(self, image):
        self.b = dict(image)
        self.w = {}

    def u8(self, a): return self.b.get(a, 0)
    def s8(self, a): return s8(self.u8(a))
    def u16(self, a): return (self.u8(a) << 8) | self.u8(a + 1)

    def put(self, a, n, v):
        for i in range(n):
            byte = (v >> (8 * (n - 1 - i))) & 0xFF
            self.b[a + i] = byte
            self.w[a + i] = byte

    def w8(self, a, v): self.put(a, 1, v)
    def w16(self, a, v): self.put(a, 2, v)
    def w32(self, a, v): self.put(a, 4, v)


# ---- the model -------------------------------------------------------------------------------------------
def m_0A6742(m, n, rom=ROM):
    """1 unless the mask bit of a record of monitor n's list is set in the kept array B."""
    for k in mon_list(n, rom):
        slot, mask = rec(k, rom)
        if (m.s8(ARR_B + 2 * slot) & mask) > 0:
            return 0
    return 1


def m_0A6728(m, n, rom=ROM):
    return 1 if rom[0x0C474A] != 0 else s8(m_0A6742(m, n, rom))


def m_0582D2(m, n, rom=ROM):
    return s8(m_0A6728(m, n, rom)) & M32


def m_0910D4(m):
    """The 'cam feedback active' byte [91F9] seen once a pass: total, run length, runs that reached 2."""
    if m.s8(A | 0xAC03) == 2:
        m.w8(A | 0xAC04, min(m.u8(A | 0xAC04) + 1, 0xFF))
    if m.u8(A | 0x91F9) == 1:
        m.w8(A | 0xAC02, min(m.u8(A | 0xAC02) + 1, 0xFF))
        m.w8(A | 0xAC03, min(m.u8(A | 0xAC03) + 1, 0xFF))
    else:
        m.w8(A | 0xAC03, 0)


def m_090EF2(m, cam, en, pending, once):
    num, den = m.u16(ptr(cam, 32)), m.u16(ptr(cam, 36))
    if s8(en) == 1:
        if pending == 0 and m.u8(A | 0xA5A3) == 0 and m.u8(ptr(once, 0)) == 0:
            num = min(num + 1, 0xFFFF)
            m.w8(ptr(once, 0), 1)
        if m.u8(A | 0xA59D) == 1:
            # cmp/hi and cmp/hs on sign-extended bytes: a byte of 0x80 and above counts as large
            if (m.s8(A | 0xAC02) & M32) > 10 or (m.s8(A | 0xAC04) & M32) >= 2:
                if m.u8(ptr(once, 4)) == 0:
                    den = min(den + 1, 0xFFFF)
                    m.w8(ptr(once, 4), 1)
    m.w32(ptr(cam, 32), (num << 16) | (~num & 0xFFFF))
    m.w32(ptr(cam, 36), (den << 16) | (~den & 0xFFFF))


def m_090E8A(m):
    en = m_0582D2(m, 75)
    for k, cam, once in BANK:
        slot, mask = rec(k)
        pending = 1 if (m.s8(ARR_C + slot) & mask) > 0 else 0
        m_090EF2(m, cam, en, pending, once)


def m_090F9E(m, cam):
    num, den = m.u16(ptr(cam, 32)), m.u16(ptr(cam, 36))
    if den == 0:
        m.w16(ptr(cam, 12), 0xFFFF)
        return
    a = rom_f(0x0BE598, num, {4: f2b(1.0), 5: 0})
    b = rom_f(0x0BE598, den, {4: f2b(1.0), 5: 0})
    q = rom_f(0x0BE628, 0, {4: a, 5: b})
    m.w16(ptr(cam, 12), rom_r(0x0BE5D8, 0, {4: q, 5: SCALE, 6: 0}) & 0xFFFF)


def m_090F92(m):
    m_090F9E(m, BANK[0][1])
    m_090F9E(m, BANK[1][1])


def m_091008(m, cam):
    """Both counters are halved when either has reached 0xFFFF; both are rewritten as pairs."""
    den, num = m.u16(ptr(cam, 36)), m.u16(ptr(cam, 32))
    if den == 0xFFFF or num == 0xFFFF:
        den, num = den >> 1, num >> 1
    m.w32(ptr(cam, 36), (den << 16) | (~den & 0xFFFF))
    m.w32(ptr(cam, 32), (num << 16) | (~num & 0xFFFF))


def m_090FFC(m):
    m_091008(m, BANK[0][1])
    m_091008(m, BANK[1][1])


def m_090942(m):
    b = m.u8(A | 0x36F4)
    if b in (0xFF, 0xA5):                      # 0x0582AC answers 1 / 2: nothing is done in those two modes
        return
    m_0910D4(m)
    m_090E8A(m)
    m_090F92(m)


# ---- emulator side ---------------------------------------------------------------------------------------
def random_image(sparse=None):
    img = {}
    p = RNG.choice((0.0, 0.02, 0.2)) if sparse is None else sparse
    for s in range(NSLOT):
        for base, step in ((ARR_B, 2), (ARR_C, 1)):
            v = 0
            for bit in range(8):
                if RNG.random() < p:
                    v |= 1 << bit
            img[base + step * s] = v
            if step == 2:
                img[base + 2 * s + 1] = v ^ 0xFF
    for off, choices in ((0x36F4, (0, 0, 0, 0, 0xFF, 0xA5, 1, 0x5A)), (0x91F9, (0, 1, 1, 2)), (0xA59D, (0, 1, 1, 2)),
                         (0xA5A3, (0, 0, 1, 2)), (0xAC1C, (0, 0, 1)), (0xAC1D, (0, 0, 1)), (0xAC38, (0, 0, 1)),
                         (0xAC39, (0, 0, 1))):
        img[A | off] = RNG.choice(choices)
    for off in (0xAC02, 0xAC03, 0xAC04):
        img[A | off] = RNG.choice((0, 1, 2, 3, 9, 10, 11, 12, 0x7F, 0x80, 0xFE, 0xFF, RNG.randrange(256)))
    for off in (0x30DC, 0x30E0, 0x310C, 0x3110):
        v = RNG.choice((0, 0, 1, 2, 3, 7, 100, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF, RNG.randrange(0x10000)))
        for i, byte in enumerate(struct.pack('>HH', v, ~v & 0xFFFF)):
            img[A | off + i] = byte
    for off in (0xAC1A, 0xAC1B, 0xAC36, 0xAC37):
        img[A | off] = RNG.randrange(256)
    return img


def new_emu(img, rom=ROM):
    e = E.Emu(rom)
    lo, hi = 0xFFFF2000 - E.RAM_LO, 0xFFFFC000 - E.RAM_LO
    e.init[lo:hi] = b'\x01' * (hi - lo)
    for a, byte in img.items():
        e.ram[a - E.RAM_LO] = byte
    return e


def nonstack(e):
    return {a: v for a, v in e.writes.items() if not (E.STACK_TOP - 0x400 <= a < E.STACK_TOP)}


EXECUTED = set()


def compare(entry, regs, model, img, tag, rom=ROM, result=False):
    e = new_emu(img, rom)
    ok(e.call(entry, regs=regs) == 'return', f'{entry:#08x} returns')
    if rom is ROM:
        EXECUTED.update(e.executed)
    m = Mem(img)
    want = model(m)
    got = nonstack(e)
    ok(got == m.w, f'{tag}: bytes differ: '
                   f'{[(hex(a), got.get(a), m.w.get(a)) for a in sorted(set(got) | set(m.w)) if got.get(a) != m.w.get(a)][:8]}')
    if result:
        ok(e.R[0] == want & M32, f'{tag}: r0 = {e.R[0]:#x}, model {want}')
    return m, e.R[0]


def call_sites():
    """Every jsr / bsr to 0x0582D2 in a census function, with r4 as the instruction in its delay slot sets it."""
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    ents = sorted((int(f['entry'], 16), int(f['end'], 16)) for f in cen)
    starts = [x for x, _ in ents]
    sites = {}
    for s, e in ents:
        regs = {}
        for a in range(s, e, 2):
            op = struct.unpack_from('>H', ROM, a)[0]
            if op >> 12 == 0xD:
                regs[(op >> 8) & 15] = struct.unpack_from('>I', ROM, (a & ~3) + 4 + (op & 0xFF) * 4)[0]
            elif (op & 0xF0FF) == 0x400B and regs.get((op >> 8) & 15) == 0x0582D2:
                sites[a] = None
            elif op >> 12 == 0xB:
                d = op & 0xFFF
                if a + 4 + 2 * (d - 0x1000 if d & 0x800 else d) == 0x0582D2:
                    sites[a] = None
    states = {}
    for a in sites:
        slot = struct.unpack_from('>H', ROM, a + 2)[0]
        fn = ents[bisect.bisect_right(starts, a) - 1][0]
        if slot >> 8 == 0xE4:
            sites[a] = s8(slot)
        else:                                              # not in the slot: the census's constant propagation
            if fn not in states:
                states[fn] = FC.reg_states(ROM, fn)
            st = states[fn].get((a + 2, a))
            vals = st[4] if st else None
            sites[a] = next(iter(vals)) if vals is not None and len(vals) == 1 else None
    return sites


def pass_a():
    for name, rom in BINS:
        for lo, hi in ((0x0582AC, 0x0582E0), (0x0A6728, 0x0A67CC), (0x090942, 0x090966), (0x090E8A, 0x09104A),
                       (0x0910C4, 0x09111A), (0x091088, 0x0910C4), (0x09120C, 0x091218), (LISTS, LISTS + 8 * NMON),
                       (0x0A9D78, LISTS), (RECORDS, RECORDS + 20 * NREC), (0x0982F4, 0x0983B4),
                       (0x0C474A, 0x0C474B)):
            ok(rom[lo:hi] == ROM[lo:hi], f'{name}: {lo:#08x}..{hi:#08x} differs from 20.19c')
    ok(ROM[0x0C474A] == 0, 'calibration byte 0x0C474A is 0: the lists are consulted')
    spans = []
    for n in range(NMON):
        p, ident = struct.unpack_from('>II', ROM, LISTS + 8 * n)
        ok(ident == n + 1, f'monitor {n}: second long {ident}')
        lst = mon_list(n)
        ok(ROM[p + len(lst)] == 0xC3, f'monitor {n}: its list ends with 0xC3 (195), got {ROM[p + len(lst)]:#x}')
        spans.append((p, p + len(lst) + 1))
    spans.sort()
    ok(spans[0][0] == 0x0A9D78 and spans[-1][1] <= LISTS, f'the lists lie in 0x0A9D78..{spans[-1][1]:#x}')
    ok(all(spans[i][1] <= spans[i + 1][0] for i in range(NMON - 1)), 'no two lists overlap')
    ok(sum(1 for n in range(NMON) if not mon_list(n)) == 50, "50 of the 111 lists are empty")
    ok(mon_list(74) == [] and mon_list(76) == [], 'monitors 74 and 76 are inhibited by nothing')
    ok(mon_list(75) == [81, 80, 187, 186, 90, 89, 88, 87, 185, 184], f'monitor 75: {mon_list(75)}')
    ok(mon_list(70) == [] and mon_list(71) == [55, 56], 'lists 70 / 71 as boost_control_trace.txt has them')
    ok(len({rec(k) for k in range(NREC)}) == NREC, 'no two records share a status bit')
    # the DTC enable bytes 0x09A770 + k: what the tune switches off, and which lists that touches
    en = 0x09A770
    off = [k for k in range(NREC) if STOCK[en + k] == 1 and ROM[en + k] != 1]
    ok(len(off) == 34 and not [k for k in range(NREC) if STOCK[en + k] != 1 and ROM[en + k] == 1],
       f'20.19c switches off {len(off)} records stock has on, and switches none on')
    ok(sorted(k for k in off if any(k in mon_list(n) for n in range(NMON))) == [24, 25, 41, 44, 48, 50, 70, 77, 114],
       'nine of them are in lists')
    ok([n for n in range(NMON) if set(mon_list(n)) & set(off)] == list(range(10)) + [11, 12, 18, 20, 42],
       'the lists that hold one of them')
    ok(all(rom[en + k] != 1 for rom in (STOCK, ROM, R19E) for k in (184, 185)), 'records 184 / 185 are off in all bins')
    sites = call_sites()
    ok(len(sites) == 110 and None not in sites.values(), f'{len(sites)} call sites of 0x0582D2, all with a constant')
    ok(all(0 <= n < NMON for n in sites.values()), 'every number asked for is in the table')
    ok(len(set(sites.values())) == 67, f'{len(set(sites.values()))} different monitor numbers')
    ok(sorted(a for a, n in sites.items() if n == 75) == [0x09098C, 0x090E94], 'monitor 75 is asked from two places')
    ok(BANK[0][1:] == (0x0982F4, 0x09833C) and [ptr(0x0982F4, o) for o in (12, 32, 36)] ==
       [A | 0xAC1A, A | 0x30DC, A | 0x30E0], 'cam 0 record')
    ok([ptr(0x098354, o) for o in (12, 32, 36)] == [A | 0xAC36, A | 0x310C, A | 0x3110], 'cam 1 record')
    ok([ptr(0x09833C, 0), ptr(0x09833C, 4), ptr(0x09839C, 0), ptr(0x09839C, 4)] ==
       [A | 0xAC1C, A | 0xAC1D, A | 0xAC38, A | 0xAC39], 'the once-per-run bytes')
    ok(rec(20) == (12, 0x04) and rec(21) == (12, 0x08), 'records 20 / 21: slot 12, masks 0x04 / 0x08')
    ok(struct.unpack_from('>HH', ROM, 0x090FF8) == (402, 422), 'the two record offsets 20 * 20 + 2 and 21 * 20 + 2')
    ok(struct.unpack_from('>I', ROM, 0x0910C0)[0] == SCALE and b2f(SCALE) == 1.0 / 8192, 'ratio unit 1 / 8192')


def pass_b():
    def image(bits):
        img = {}
        for s in range(NSLOT):
            img[ARR_B + 2 * s] = bits.get(s, 0)
            img[ARR_B + 2 * s + 1] = bits.get(s, 0) ^ 0xFF
        return img

    every = {}
    for k in range(NREC):
        slot, mask = rec(k)
        every[slot] = every.get(slot, 0) | mask
    for n in range(NMON):
        lst = mon_list(n)
        _, r = compare(0x0582D2, {4: n}, lambda m: m_0582D2(m, n), image({}), f'monitor {n} all clear', result=True)
        ok(r == 1, f'monitor {n}: all clear answers {r}')
        others = dict(every)
        for k in lst:
            slot, mask = rec(k)
            others[slot] &= ~mask & 0xFF
            if not QUICK or k in lst[:2] + lst[-1:]:
                _, r = compare(0x0582D2, {4: n}, lambda m: m_0582D2(m, n), image({slot: mask}),
                               f'monitor {n} record {k}', result=True)
                ok(r == 0, f'monitor {n}: record {k} alone answers {r}')
        # every status bit that is not in the list, and the seven bits of each slot no record uses
        for s in range(NSLOT):
            others[s] = others.get(s, 0) | (~every.get(s, 0) & 0xFF)
        _, r = compare(0x0582D2, {4: n}, lambda m: m_0582D2(m, n), image(others), f'monitor {n} all others',
                       result=True)
        ok(r == 1, f'monitor {n}: every bit outside its list answers {r}')
        _, r = compare(0x0582D2, {4: n}, lambda m: m_0582D2(m, n, ALLON), image(every), f'monitor {n} cal byte set',
                       rom=ALLON, result=True)
        ok(r == 1, f'monitor {n}: with 0x0C474A != 0 the answer is {r}')
    for i in range(300 if QUICK else 3000):
        n = RNG.randrange(NMON)
        entry, model = RNG.choice(((0x0582D2, m_0582D2), (0x0A6728, lambda m, k: m_0A6728(m, k) & M32),
                                   (0x0A6742, m_0A6742)))
        compare(entry, {4: n}, lambda m: model(m, n), random_image(), f'{entry:#08x}({n}) case {i}', result=True)


FUNCS = [
    (0x0910D4, {}, m_0910D4),
    (0x090E8A, {}, m_090E8A),
    (0x090F92, {}, m_090F92),
    (0x090942, {}, m_090942),
    (0x090962, {}, m_090FFC),
]


def pass_c():
    n = 250 if QUICK else 2500
    for entry, regs, model in FUNCS:
        for i in range(n):
            compare(entry, regs, model, random_image(), f'{entry:#08x} case {i}')
    # 0x090EF2 and 0x090F9E on their own, with every argument value
    for i in range(n):
        k, cam, once = RNG.choice(BANK)
        en, pending = RNG.choice((1, 1, 1, 0, 2, 0xFF, 0x101)), RNG.choice((0, 0, 1, 2, 0x100))
        compare(0x090EF2, {4: cam, 5: en, 6: pending, 7: once},
                lambda m: m_090EF2(m, cam, en, pending & 0xFF, once), random_image(), f'0x090EF2 case {i}')
        compare(0x090F9E, {4: cam}, lambda m: m_090F9E(m, cam), random_image(), f'0x090F9E case {i}')
    for num in (0, 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF):
        for den in (0, 1, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF):
            for k, cam, once in BANK:
                img = random_image()
                for off, v in ((ptr(cam, 32), num), (ptr(cam, 36), den)):
                    for i, byte in enumerate(struct.pack('>HH', v, ~v & 0xFFFF)):
                        img[off + i] = byte
                m, _ = compare(0x091008, {4: cam}, lambda mm: m_091008(mm, cam), img, f'0x091008 {num:#x} / {den:#x}')
                halved = 0xFFFF in (num, den)
                ok((m.u16(ptr(cam, 32)), m.u16(ptr(cam, 36))) == ((num >> 1, den >> 1) if halved else (num, den)),
                   f'0x091008 {num:#x} / {den:#x}: halved only when one of them is 0xFFFF')
    # targeted: the two "conditions met" tests of the denominator across their limits
    for ac02 in (0, 10, 11, 0x7F, 0x80, 0xFF):
        for ac04 in (0, 1, 2, 0x7F, 0x80, 0xFF):
            for a59d in (0, 1, 2):
                for done in (0, 1):
                    img = random_image(0.0)
                    img.update({A | 0xAC02: ac02, A | 0xAC04: ac04, A | 0xA59D: a59d, A | 0xAC1D: done,
                                A | 0xAC39: done, A | 0x36F4: 0, A | 0xAC03: 0, A | 0x91F9: 0})
                    compare(0x090E8A, {}, m_090E8A, img, f'0x090E8A ac02={ac02} ac04={ac04} a59d={a59d} done={done}')


def pass_d():
    """One-second passes from zeroed counters (0x04A6FA runs every 1024 ticks, startup_order_trace.txt)."""
    img = random_image(0.0)
    for off in (0x30DC, 0x30E0, 0x310C, 0x3110):
        for i, byte in enumerate(b'\x00\x00\xff\xff'):
            img[A | off + i] = byte
    for off in (0x36F4, 0x91F9, 0xA59D, 0xA5A3, 0xAC02, 0xAC03, 0xAC04, 0xAC1C, 0xAC1D, 0xAC38, 0xAC39):
        img[A | off] = 0
    img[ARR_C + 12] = 0x0C                              # both verdicts still awaited (records 20 and 21)

    def step(**kw):
        nonlocal img
        for name, v in kw.items():
            img[{'active': A | 0x91F9, 'general': A | 0xA59D, 'hold': A | 0xA5A3, 'c12': ARR_C + 12}[name]] = v
        m, _ = compare(0x090942, {}, m_090942, img, 'scenario')
        img = dict(m.b)

    def word(off):
        return (img[A | off] << 8) | img[A | off + 1]

    def state():
        return [word(o) for o in (0x30DC, 0x30E0, 0xAC1A, 0x310C, 0x3110, 0xAC36)]

    step()
    ok(state() == [0, 0, 0xFFFF, 0, 0, 0xFFFF], f'nothing counted, ratio word 0xFFFF: {state()}')
    # 1. feedback active with the general conditions met: 0x0910D4 raises the counts first, 0x090E8A tests them in
    #    the same pass.  Ten passes are not enough (the test is "> 10"); the denominators count on the eleventh.
    for _ in range(10):
        step(active=1, general=1)
    ok(state()[1] == 0 and state()[4] == 0 and [img[A | o] for o in (0xAC02, 0xAC03, 0xAC04)] == [10, 10, 1],
       f'10 passes: {state()}')
    step()
    ok(state() == [0, 1, 0, 0, 1, 0] and img[A | 0xAC02] == 11, f'the eleventh pass: {state()}')
    for _ in range(5):
        step()
    ok(state()[1] == 1 and state()[4] == 1, 'and only once')
    # 2. cam 0's monitor reports a verdict (its bit in array C is cleared): numerator 0 counts once
    step(c12=0x08)
    ok(state() == [1, 1, 8192, 0, 1, 0], f'cam 0 verdict: {state()}')
    step()
    ok(state()[0] == 1, 'once')
    step(c12=0x00)
    ok(state() == [1, 1, 8192, 1, 1, 8192], f'cam 1 verdict: {state()}')
    # 3. two separate runs of two passes also satisfy the denominator: a run is counted on the pass after it
    #    reached two, and the second count is tested in that same pass.
    img2 = dict(img)
    for off in (0xAC02, 0xAC03, 0xAC04, 0xAC1C, 0xAC1D, 0xAC38, 0xAC39):
        img[A | off] = 0
    seen = []
    for v in (1, 1, 0, 1, 1, 0):
        step(active=v)
        seen.append((img[A | 0xAC02], img[A | 0xAC03], img[A | 0xAC04], state()[1]))
    ok(seen == [(1, 1, 0, 1), (2, 2, 0, 1), (2, 0, 1, 1), (3, 1, 1, 1), (4, 2, 1, 1), (4, 0, 2, 2)], f'{seen}')
    ok(state()[0] == 2 and state()[2] == 8192, f'numerator 2 with the verdicts already in: {state()}')
    # 4. the hold byte [A5A3] != 0 stops the numerator only; an inhibiting DTC stops both
    img = dict(img2)
    for off in (0xAC1C, 0xAC1D, 0xAC38, 0xAC39):
        img[A | off] = 0
    step(hold=1)
    ok(state()[0] == 1 and state()[1] == 2, f'[A5A3] = 1: numerator held, denominator counts: {state()}')
    for off in (0xAC1C, 0xAC1D, 0xAC38, 0xAC39):
        img[A | off] = 0
    slot, mask = rec(81)
    img[ARR_B + 2 * slot] = mask
    step(hold=0)
    ok(state()[0] == 1 and state()[1] == 2, f'record 81 flagged: nothing counts: {state()}')
    img[ARR_B + 2 * slot] = 0
    step()
    ok(state()[0] == 2 and state()[1] == 3, f'cleared: both count: {state()}')
    ok(state()[2] == rom_r(0x0BE5D8, 0, {4: f2b(2.0 / 3.0), 5: SCALE, 6: 0}) == 5461, f'ratio 2 / 3: {state()[2]}')


def pass_e():
    cen = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']
    by = {int(f['entry'], 16): f for f in cen}
    c = FC.Census(ROM)
    c.lit_addrs = set()
    total, missing = 0, []
    for entry in (0x0582AC, 0x0582D2, 0x0A6728, 0x0A6742, 0x090942, 0x090962, 0x090E8A, 0x090EF2, 0x090F92, 0x090F9E,
                  0x090FFC, 0x091008, 0x0910D4):
        end = int(by[entry]['end'], 16)
        _, visited, _ = c.walk(entry, commit=False, limit=20000)
        body = sorted(a for a in visited if entry <= a < end)
        ok(len(body) == by[entry]['insns'], f'{entry:#08x}: {len(body)} instructions, census {by[entry]["insns"]}')
        total += len(body)
        missing += [a for a in body if a not in EXECUTED]
    return total, missing


def pass_f():
    """0x09EB62 from 0x047C40 (start-up), run as far as 0x09EBA6: for every DTC record whose enable byte
    0x09A770 + k is 1, the record's mask is ORed into byte [ADAC + slot].  Nothing else is written."""
    for rom, name in ((ROM, '20.19c'), (STOCK, 'stock')):
        for trial in range(3 if QUICK else 12):
            img = {ARR_C + s: (0 if trial == 0 else RNG.randrange(256)) for s in range(NSLOT)}
            e = new_emu(img, rom)
            ok(e.call(0x09EB62, stop_at=(0x09EBA6,)) == 0x09EBA6, 'the loop ends at 0x09EBA6')
            want = dict(img)
            for k in range(NREC):
                if rom[0x09A770 + k] == 1:
                    slot, mask = rec(k, rom)
                    want[ARR_C + slot] |= mask
            got = dict(img)
            got.update(nonstack(e))
            ok(got == want, f'{name} trial {trial}: array C after the loop')
            ok(set(nonstack(e)) <= set(img), 'only array C is written')
    slot, _ = rec(20)
    ok(ROM[0x09A770 + 20] == 1 and ROM[0x09A770 + 21] == 1 and STOCK[0x09A770 + 20] == 1 and STOCK[0x09A770 + 21] == 1,
       'records 20 and 21 are enabled, so their bits (slot 12, 0x04 / 0x08) are set at every start')


def main():
    pass_a()
    pass_b()
    pass_c()
    pass_d()
    total, missing = pass_e()
    pass_f()
    # 0A6732 / 0A6734 run only with calibration byte 0x0C474A != 0 (0 in all three bins); they are executed in
    # pass B on a copy of the bin with the byte set, which is not counted here.
    ok(missing == [0x0A6732, 0x0A6734], f'never executed on the reference bin: {[hex(a) for a in missing]}')
    print(f'coverage: {total - len(missing)} of {total} instructions executed on the reference bin; '
          f'the other {len(missing)} on a copy with 0x0C474A set')
    print(f'emu_monitor_inhibit_list: all passes hold ({NCASE:,} checks, {time.time() - T0:.1f} s)')


if __name__ == '__main__':
    main()
