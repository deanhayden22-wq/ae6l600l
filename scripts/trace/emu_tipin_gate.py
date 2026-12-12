#!/usr/bin/env python3
"""Emulation check for the tip-in gate bytes: 0xFFFF2170, 0xFFFF62A8, 0xFFFF62A9 (the three bytes whose
all-zero state makes 0x01DAAE force byte 0xFFFF6254 = 1), and the cells that drive them
(0xFFFF62D1, 0xFFFF65A9, 0xFFFF366C, 0xFFFF8C98, 0xFFFF8CAD).

    python3 scripts/trace/emu_tipin_gate.py            # all passes, exit 0
    python3 scripts/trace/emu_tipin_gate.py C G        # selected passes

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Trace:         disassembly/analysis/tipin_gate_trace.txt

Every pass runs ROM code in scripts/sh2e_emu.py against a Python model written from the bytes,
prints inputs -> outputs and asserts.

  A  static: the two pointer records at ROM 0x0637E0 / 0x0637F0; every raw long 0xFFFF2170 / 0xFFFF62A8 /
     0xFFFF62A9 / 0x000637E0 in the ROM and every PC-relative load of those pool words; GBR-relative byte
     stores into 0xFFFF62A8..62AC over all census functions; calibration words; the three bins compared
     over every code range and calibration cell the trace uses; call order inside 0x01D31C and inside the
     task-9 pass 0x04907C (byte 0xFFFF8EDC zero and non-zero), counted with and without the two
     critical-section helpers; ROM task records 8 and 9 (both ring index 2)
  B  0x01EC90 / 0x01ECDC / 0x01ED36: the stored-cell check (which cells, in which order)
  C  0x01EF06: the writer of byte [62A9] and of word [2170] = 0x01FE through the pointer record (full grid,
     both records)
  D  0x01EF78: the sampling-window byte [62AA] / [62AF] (grid)
  E  0x01EFAA: the six-deep history, the two running means and the reject byte [62AC] (random + edges)
  F  0x01F148: the store of [2170] / [62A8] / [2172] and of the two records (grid; the [62D1] == 1 arm
     writes both records whatever the reject byte [62AC] is)
  G  0x01ED6C whole (all callees real) against the composed model, 4,000 random states
  H  0x01EBE0 (init), 0x01EC2A / 0x01EC58 / 0x01D1FC (kept-block re-initialisation), 0x05AAB2
  I  the inputs: 0x022CB6 (byte [65A9]), 0x00CF58 / 0x00CFB0 (byte [4483] from external register 17),
     0x055F62 (words [8C98] / [8C9A], byte [8CA0]), 0x0565A2 (byte [8CAD], events 5 / 6)
  J  0x05AB44: every store into words [366C] / [366E] / [3670] and the state byte [8E98], 6,000 random
     states, with the arm taken (1..5) worked out from the listing's order and the [366C] rule and the two
     no-return exits asserted per arm on the EMULATED cells; its call sites in task 0x049CF0; then a
     key-off sequence with 0x022CB6, 0x055F62, 0x0565A2, 0x00DCE4 and 0x05AB44 all real, and the same with
     the bit coming back early
  K  life cycle: init (0x01DA98, 0x01EBE0), then task-9 passes in ROM order (0x01ED6C, 0x01DAAE, 0x055F62)
     for word [366C] = 0x01FE / 0x00FF, a pass with [65A9] == 0, a failed record, a fault byte; each of the
     nine stored cells damaged in turn (0x01ED6C + 0x01EDD4 repair them inside the pass); when the override
     bit [6252] of 0x01DAAE falls
  L  the other readers: 0x0567A6 (the same three bytes -> byte [8CA1]), 0x0563D8 (-> byte [8CA8] and an
     output bit), 0x01DC9E (records [2150] / [2158] / [2160] / [2168] -> the offsets [20F4] / [20FC]);
     scale of [6228] (0x01D8F4) and of [44B4] (0x00D658); 0x0BC468 arm 0 (float [8550] from the three
     definition tables "Target Throttle Plate Position ...") and 0x04FAA8 (the additive term [8578] = 0);
     the two plate tables and 0x0BC468 in the stock bin, 20.19c and 20.19e (the stock Cruise table has a
     second 0.0 cell)
  M  the bound and the override bit, with the whole of 0x01D31C real (all 22 callees) after the init
     pieces 0x022CB6, 0x01DA98, 0x01EBE0, 0x04F26C: the normal window; a start that kept byte [2170] = 1
     (the init still leaves [6252] = 1); an init with byte [366C] != 1 over a kept pair that is already 0;
     byte [844E] == 0 seen inside the window; a stored cell damaged before pass 9 (one pass longer), before
     passes 1..8 (no effect), together with byte [65A9] == 0 in the same pass (the count restarts with no
     abort: 0x01ED6C skips 0x01EF06 on a failed check), and in mid-run; the what-if of byte [65A9]
     changing between the two readers of one pass; the kernel queue 0x003206 for two ids of one ring index

Stubs: 0x00317C / 0x003190 (critical sections; the emulator refuses ldc sr) are replaced by their verified
contracts (rtos_core_trace.txt).  Pass-local stubs are named in each pass.  No claim here depends on the
last bit of a float: float results are compared with a relative tolerance of 2e-6.  Names are neutral.
"""
import hashlib
import json
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E            # noqa: E402
import defs                     # noqa: E402

BIN = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
ROM = open(BIN, 'rb').read()
assert hashlib.md5(ROM).hexdigest() == '92cae8275cd4f9b473a3a9e36efe6449', 'wrong reference bin'
STOCK = open(os.path.join(REPO, 'rom', 'ae5l600l.bin'), 'rb').read()
LATE = open(os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19e.bin'), 'rb').read()
CENSUS = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']

M32 = 0xFFFFFFFF
CHECKS = 0


def ok(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def u8(a): return ROM[a]
def u16(a): return struct.unpack('>H', ROM[a:a + 2])[0]
def u32(a): return struct.unpack('>I', ROM[a:a + 4])[0]
def f32(a): return struct.unpack('>f', ROM[a:a + 4])[0]
def fl(x): return struct.unpack('>f', struct.pack('>f', x))[0]
def pair(v): return ((v & 0xFF) << 8) | (~v & 0xFF)
def pair_ok(w): return ((w >> 8) & 0xFF) == (~w & 0xFF)
def sat16(v): return min(v + 1, 0xFFFF)


def near(a, b):
    if a == b:
        return True
    return abs(a - b) <= 2e-6 * max(abs(a), abs(b), 1e-3)


def ck(bits):
    sx = lambda x: x - 0x10000 if x & 0x8000 else x
    return (~(sx((bits >> 16) & 0xFFFF) + sx(bits & 0xFFFF))) & 0xFFFF


def clamp(x, lo, hi):
    """0x0BE56C (helpers_arith_trace.txt): fr0 = clamp(fr4, lo = fr5, hi = fr6)."""
    if x < lo:
        return lo
    if x > hi:
        return hi
    return x


class Emu(E.Emu):
    """sh2e_emu with a RAM write log, on-chip registers as a logged store and the two critical-section stubs."""

    def __init__(self, rom=ROM):
        super().__init__(rom)
        self.wlog = []
        self.calls = []
        self.periph = {}
        self.pw = []
        self.init = bytearray(b'\x01' * len(self.init))
        self.stub(0x00317C, fn=self._enter)
        self.stub(0x003190, fn=lambda em: em.calls.append(('003190', em.R[4], 0, 0)))

    @staticmethod
    def _enter(em):
        em.calls.append(('00317C', em.R[4], 0, 0))
        em.R[0] = 0

    def read(self, a, n):
        a &= M32
        if a >= 0xFFFFC000:
            v = 0
            for i in range(n):
                v = (v << 8) | self.periph.get(a + i, 0)
            return v
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if a >= 0xFFFFC000:
            v &= (1 << (8 * n)) - 1
            for i in range(n):
                self.periph[a + i] = (v >> (8 * (n - 1 - i))) & 0xFF
            self.pw.append((a, n, v))
            return
        super().write(a, n, v)
        if not (self.stack_low - 64 <= a < E.STACK_TOP):
            self.wlog.append((a, n, v & ((1 << (8 * n)) - 1)))

    def poke(self, a, n, v):
        o = a - E.RAM_LO
        self.ram[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')

    def peek(self, a, n):
        o = a - E.RAM_LO
        return int.from_bytes(self.ram[o:o + n], 'big')

    def pokef(self, a, f): self.poke(a, 4, E.f2b(f))
    def peekf(self, a): return E.b2f(self.peek(a, 4))

    def setrec(self, a, f, good=True):
        """An 8-byte guarded float record (helpers_desc_read_trace.txt): float, check word, check word."""
        b = E.f2b(f)
        c = ck(b) if good else (ck(b) ^ 0x5A5A)
        self.poke(a, 4, b)
        self.poke(a + 4, 2, c)
        self.poke(a + 6, 2, c)

    def rec_ok(self, a):
        c = ck(self.peek(a, 4))
        return c == self.peek(a + 4, 2) or c == self.peek(a + 6, 2)

    def rec(self, addr, name=None, r0=0):
        nm = name or f'{addr:06X}'

        def fn(em):
            em.calls.append((nm, em.R[4], em.R[5], em.R[6]))
            em.R[0] = r0 & M32
        self.stub(addr, fn=fn)

    def written(self):
        out = {}
        for a, n, v in self.wlog:
            for i in range(n):
                out[a + i] = (v >> (8 * (n - 1 - i))) & 0xFF
        return out

    def waddrs(self):
        s = set()
        for a, n, _ in self.wlog:
            s.update(range(a, a + n))
        return s


def census_fn(entry):
    for f in CENSUS:
        if int(f['entry'], 16) == entry:
            return f
    raise KeyError(hex(entry))


# cells ---------------------------------------------------------------------------------------------------
P2170, P2172, P2174, P2176, P2178 = 0xFFFF2170, 0xFFFF2172, 0xFFFF2174, 0xFFFF2176, 0xFFFF2178
R2150, R2158, R2160, R2168 = 0xFFFF2150, 0xFFFF2158, 0xFFFF2160, 0xFFFF2168
B62A8, B62A9, B62AA, B62AC, B62CF, B62D1 = 0xFFFF62A8, 0xFFFF62A9, 0xFFFF62AA, 0xFFFF62AC, 0xFFFF62CF, 0xFFFF62D1
W62C8, W8C98, W8C9A, W8C9C = 0xFFFF62C8, 0xFFFF8C98, 0xFFFF8C9A, 0xFFFF8C9C
B65A9, B972C, B972D, B2E3E, B2EB8, B2F48 = 0xFFFF65A9, 0xFFFF972C, 0xFFFF972D, 0xFFFF2E3E, 0xFFFF2EB8, 0xFFFF2F48
F6228, F622C, F6298, F629C, H62B0 = 0xFFFF6228, 0xFFFF622C, 0xFFFF6298, 0xFFFF629C, 0xFFFF62B0
P366C, P366E, P3670 = 0xFFFF366C, 0xFFFF366E, 0xFFFF3670
S1, S2 = 0x0637E0, 0x0637F0
DEF_A, DEF_B = f32(0x0C3318), f32(0x0C331C)


# ------------------------------------------------------------------ A
def pass_A():
    print('A. static')
    s1 = [u32(S1 + 4 * i) for i in range(4)]
    s2 = [u32(S2 + 4 * i) for i in range(4)]
    ok(s1 == [0xFFFF62C8, 0xFFFF2170, 0xFFFF62A9, 0xFFFF62AA], f'record 0x0637E0 {s1}')
    ok(s2 == [0xFFFF62CA, 0xFFFF2178, 0xFFFF62AE, 0xFFFF62AF], f'record 0x0637F0 {s2}')
    print('   ROM 0x0637E0: ' + ' '.join(f'{x:08X}' for x in s1) + '   (count word, pair, abort byte, window byte)')
    print('   ROM 0x0637F0: ' + ' '.join(f'{x:08X}' for x in s2))

    def refs(v):
        out, i, b = [], 0, struct.pack('>I', v)
        while True:
            i = ROM.find(b, i)
            if i < 0:
                return out
            if i % 2 == 0:
                out.append(i)
            i += 1
    want = {0xFFFF2170: [0x01DBF8, 0x01EE24, 0x01F33C, 0x0568BC, 0x0637E4],
            0xFFFF62A9: [0x01DBF4, 0x01DE6C, 0x0568B8, 0x0637E8],
            0xFFFF62A8: [0x01DBF0, 0x01DE68, 0x0568B4],
            0xFFFF62AA: [0x01F0F8, 0x0637EC],
            0xFFFF62C8: [0x01EE74, 0x0637E0],
            0x000637E0: [0x01EE80],
            0x000637F0: [0x01EE98, 0x01F0E8],
            0xFFFF2171: [], 0xFFFF62D1: [], 0xFFFF62AC: []}
    for v, w in want.items():
        r = refs(v)
        ok(r == w, f'raw long {v:08X}: {[hex(x) for x in r]}')
        print(f'   raw long {v:08X} in the ROM at: ' + (', '.join(f'0x{x:06X}' for x in r) or 'nowhere'))

    # every PC-relative long load (opcode Dnxx) of the pool words that hold these addresses
    def loaders(pool):
        out = []
        for pc in range(pool - 1024, pool, 2):
            w = u16(pc)
            if (w >> 12) == 0xD and ((pc + 4) & ~3) + (w & 0xFF) * 4 == pool:
                out.append(pc)
        return out
    wantl = {0x01DBF8: [0x01DACE], 0x01EE24: [0x01EBF0, 0x01EBFA, 0x01EC32, 0x01EC50, 0x01EC96, 0x01EDA2, 0x01EDAC],
             0x01F33C: [0x01F188, 0x01F196, 0x01F1AC], 0x0568BC: [0x0567BE],
             0x01DBF4: [0x01DACA], 0x01DE6C: [0x01DD58], 0x0568B8: [0x0567BA],
             0x01DBF0: [0x01DAC6], 0x01DE68: [0x01DD50], 0x0568B4: [0x0567B6],
             0x01EE80: [0x01EDB0, 0x01EDB6], 0x01EE98: [0x01EE14], 0x01F0E8: [0x01EE9C]}
    for pool, w in wantl.items():
        ok(loaders(pool) == w, f'loaders of pool {pool:06X}: {[hex(x) for x in loaders(pool)]}')
    print('   loads of those pool words: [2170] at 01DACE, 01EBF0, 01EBFA, 01EC32, 01EC50, 01EC96, 01EDA2, 01EDAC, 01F188, 01F196,')
    print('   01F1AC, 0567BE; [62A9] at 01DACA, 01DD58, 0567BA (all reads); [62A8] at 01DAC6, 01DD50, 0567B6 (all reads);')
    print('   0x0637E0 at 01EDB0, 01EDB6 (0x01ED6C); 0x0637F0 at 01EE14, 01EE9C (0x01EDD4, the twin)')
    # GBR-relative byte stores (opcode C0dd = mov.b r0,@(d,gbr)) into 0xFFFF62A8..62AC and 0xFFFF62D1
    hits = {}
    for f in CENSUS:
        for g in f['gbr']:
            g = int(g, 16)
            lo, hi = int(f['entry'], 16), int(f['end'], 16)
            for pc in range(lo, hi, 2):
                w = u16(pc)
                if (w >> 8) == 0xC0:
                    t = g + (w & 0xFF)
                    if 0xFFFF62A8 <= t <= 0xFFFF62AC or t == 0xFFFF62D1:
                        hits.setdefault(t, []).append(pc)
    ok(hits == {0xFFFF62A8: [0x01F19C], 0xFFFF62AB: [0x01EEE8, 0x01EEFA], 0xFFFF62AC: [0x01F078]}, f'GBR stores {hits}')
    print('   GBR-relative byte stores into 0xFFFF62A8..62AC / 62D1, all census functions: ' +
          '; '.join(f'[{t & 0xFFFF:04X}] at ' + ', '.join(f'0x{p:06X}' for p in ps) for t, ps in sorted(hits.items())))

    cal = {0x0C308C: 3, 0x0C308E: 8, 0x0C3090: 3, 0x0C3092: 8, 0x0C3078: 3, 0x0D61C8: 6, 0x0D61E4: 446,
           0x0D61E8: 1225, 0x0D61EC: 2000, 0x0D97E4: 6, 0x0D97E8: 0, 0x0D61CA: u16(0x0D61CA)}
    for a, v in cal.items():
        ok(u16(a) == v, f'word {a:06X}')
    ok(u8(0x0C303B) == 4, 'byte 0x0C303B')
    fc = {0x0C32F4: 16.534, 0x0C32F8: 27.466, 0x0C32FC: 0.2441, 0x0C3300: 16.534, 0x0C3304: 27.466,
          0x0C3308: 10.88, 0x0C330C: 33.12, 0x0C3310: 125.0, 0x0C3314: 125.0, 0x0C3318: 22.0, 0x0C331C: 22.0,
          0x0C333C: 10.384, 0x0C3388: -0.5, 0x0C338C: 0.5, 0x0C3390: 1.0, 0x0C3394: 9.355, 0x0C3398: 20.645}
    for a, v in fc.items():
        ok(near(f32(a), fl(v)), f'float {a:06X} = {f32(a)}')
    print('   words: ' + ' '.join(f'[{a:06X}]={v}' for a, v in cal.items()) + f' byte [0C303B]={u8(0x0C303B)}')
    print('   floats: ' + ' '.join(f'[{a:06X}]={f32(a):.6g}' for a in fc))
    stock, late = STOCK, LATE
    same = ((0x01EBE0, 0x01F390), (0x0637E0, 0x063800), (0x0C3078, 0x0C3098), (0x0C32F4, 0x0C3320),
            (0x022CB6, 0x022CEA), (0x055F62, 0x055FB8), (0x0565A2, 0x05668E), (0x05AAB2, 0x05ADF2),
            # code used by the trace outside the first block
            (0x01D1FC, 0x01D402), (0x01DA98, 0x01DE14), (0x01F478, 0x01F4E0), (0x00CF58, 0x00D078),
            (0x00E3B2, 0x00E486), (0x047C40, 0x048B50), (0x04907C, 0x049A7A), (0x049CF0, 0x04A03E),
            (0x04F1E8, 0x04F206), (0x04F26C, 0x04F2AC), (0x04F2CC, 0x04F2F4), (0x04FAA8, 0x04FAC8),
            (0x05604E, 0x056220), (0x0563D8, 0x056430), (0x0567A6, 0x0567F6), (0x05AE18, 0x05AE24),
            (0x05CC9A, 0x05CCC0), (0x0BC468, 0x0BC57C), (0x01D8F4, 0x01D994), (0x00D658, 0x00D770),
            (0x003206, 0x003274), (0x002C00, 0x002C32), (0x003F84, 0x004054),
            # calibration cells and records
            (0x0C303B, 0x0C303C), (0x0C32D0, 0x0C32DC), (0x0C333C, 0x0C3340), (0x0C3388, 0x0C339C),
            (0x0C4B04, 0x0C4B08), (0x0D61C8, 0x0D61F0), (0x0D63C0, 0x0D63C4), (0x0D97E4, 0x0D97EC),
            (0x0C00D4, 0x0C00E4), (0x0AF144, 0x0AF160), (0x0AF22C, 0x0AF280), (0x0AF37C, 0x0AF398),
            (0x0FA128, 0x0FA198))
    for lo, hi in same:
        ok(stock[lo:hi] == ROM[lo:hi] == late[lo:hi], f'{lo:06X}..{hi:06X} differs between the three bins')
    print(f'   {len(same)} ranges byte-identical in the stock bin, 20.19c and 20.19e: code 0x01EBE0..0x01F38F, 0x01D1FC..0x01D401,')
    print('   0x01DA98..0x01DE13, 0x01F478.., 0x022CB6.., 0x00CF58.., 0x00E3B2.., 0x047C40..0x048B4F, 0x04907C.., 0x049CF0.., 0x04F1E8..,')
    print('   0x04F26C.., 0x04F2CC.., 0x04FAA8.., 0x055F62.., 0x05604E.., 0x0563D8.., 0x0565A2.., 0x0567A6.., 0x05AAB2..0x05ADF1, 0x05AE18..,')
    print('   0x05CC9A.., 0x0BC468.., 0x01D8F4.., 0x00D658.., kernel 0x003206.., 0x002C00.., task records 0x003F84..; the two pointer')
    print('   records; cells 0x0C303B, 0x0C3078.., 0x0C32D0.., 0x0C32F4.., 0x0C333C, 0x0C3388.., 0x0C4B04, 0x0D61C8.., 0x0D63C0, 0x0D97E4..,')
    print('   0x0C00D4..; records 0x0AF144, 0x0AF22C..0x0AF27F, 0x0AF37C and its data 0x0FA128..0x0FA197.  (The DATA of the three plate')
    print('   tables differ between the stock bin and the two tune bins: pass L.)')

    # call order inside 0x01D31C (every callee stubbed)
    f = census_fn(0x01D31C)
    e = Emu()
    for c in f['callees']:
        a = int(c, 16)
        if a not in (0x00317C, 0x003190):
            e.rec(a)
    e.call(0x01D31C)
    order = [int(n, 16) for n, *_ in e.calls if n not in ('00317C', '003190')]
    want = [0x01F416, 0x01E816, 0x01E9F0, 0x01E208, 0x01EACA, 0x01ED6C, 0x01EDD4, 0x01EECC, 0x01DF06, 0x01D540,
            0x01DC9E, 0x01F3D8, 0x01F478, 0x01F4AE, 0x01F3F6, 0x01F588, 0x01F5F2, 0x01F4E0, 0x01F5D0, 0x01F6C0,
            0x01F492, 0x01DAAE]
    ok(order == want, f'0x01D31C order {[hex(x) for x in order]}')
    print('   0x01D31C calls, in order: ' + ' '.join(f'{x:06X}' for x in order))

    # where 0x01D31C sits in the task-9 pass relative to the counters.  Two conventions: ordinals that leave
    # out the critical-section helpers 0x00317C / 0x003190 (the one the trace uses), and every jsr / bsr.
    f = census_fn(0x04907C)
    names6 = (0x01D31C, 0x04F1E8, 0x055F62, 0x05604E, 0x0563D8, 0x0565A2)
    tot = {}
    for seed in (None, 1, 2, 3):
        for b8320 in (0, 1):
            e = Emu()
            if seed is not None:
                rnd = random.Random(seed)
                for a in range(0xFFFF6000, 0xFFFFA000, 1):
                    e.poke(a, 1, rnd.choice((0, 0, 0, 1)))
            e.poke(0xFFFF8EDC, 1, 0)
            e.poke(0xFFFF8320, 1, b8320)
            for c in f['callees']:
                a = int(c, 16)
                if a not in (0x00317C, 0x003190):
                    e.rec(a)
            e.call(0x04907C)
            allc = [n for n, *_ in e.calls]
            seq = [int(n, 16) for n in allc if n not in ('00317C', '003190')]
            for x in names6:
                ok(seq.count(x) == 1, f'0x04907C calls {x:06X} {seq.count(x)} times (seed {seed})')
            pos = [seq.index(x) + 1 for x in names6]
            ok(pos == [13, 147, 148, 150, 152, 157], f'ordinals without the helpers {pos}')
            posa = [allc.index(f'{x:06X}') + 1 for x in names6]
            ok(posa == [13, 147, 149, 153, 155, 162], f'ordinals counting every call {posa}')
            ok(allc[147] == '00317C' and allc[148] == '055F62' and allc[149] == '003190', '0x055F62 inside a section')
            ok(allc[-1] == '04B358' and allc.count('04B358') == 1 and u16(0x049A6A) == 0x432B, 'the pass ends in a tail jump')
            tot.setdefault(b8320, set()).add((len(seq), len(allc)))
    ok(tot == {0: {(234, 278)}, 1: {(222, 266)}}, f'totals {tot}')
    print('   task-9 pass 0x04907C, byte [8EDC] = 0, 4 RAM fills x byte [8320] = 0 / 1.  Ordinals of 0x01D31C / 0x04F1E8 / 0x055F62 /')
    print(f'   0x05604E / 0x0563D8 / 0x0565A2: {pos} leaving out the helpers 0x00317C / 0x003190 (the convention of the trace),')
    print(f'   {posa} counting every call: 0x055F62 is then the 149th, between 0x00317C (148th) and 0x003190 (150th).')
    print('   Transfers recorded in the pass: 234 without the helpers (278 with) when byte [8320] == 0, 222 (266) when it is 1 -- the')
    print('   difference lies after all six.  The last one is the tail jump at 0x049A6A (jmp -> 0x04B358): 233 (221) are calls.')
    for gate in (0x01, 0xA5, 0xFF):
        e = Emu()
        e.poke(0xFFFF8EDC, 1, gate)
        for c in f['callees']:
            a = int(c, 16)
            if a not in (0x00317C, 0x003190):
                e.rec(a)
        e.call(0x04907C)
        seq = [int(n, 16) for n, *_ in e.calls if n not in ('00317C', '003190')]
        ok(0x01D31C not in seq and 0x055F62 not in seq, f'gate {gate:02X}: {[hex(x) for x in seq]}')
    print('   byte [8EDC] = 0x01 / 0xA5 / 0xFF: the pass calls neither 0x01D31C nor 0x055F62 (RAM otherwise zero)')
    ok(u32(0x048B4C) == 0x0001D1FC and u16(0x0488FE) == 0xD293 and u16(0x048900) == 0x420B, '0x048732 -> 0x01D1FC')
    ok(u32(0x01D45C) == 0x0001EBE0 and u16(0x01D290) == 0xD272 and u16(0x01D292) == 0x420B, '0x01D26A -> 0x01EBE0')
    ok(u32(0x01CB24) == 0x0001D1A0 and u32(0x01D408) == 0x0001ED36, '0x01CA48 -> 0x01D1A0 -> 0x01ED36')
    ok(u32(0x047BD8) == 0x0001CA48 and 0x04793C <= 0x047BD8 < 0x047C40, 'literal 0x01CA48 in the pool of 0x04793C')
    print('   bytes: 0x048732 calls 0x01D1FC at 0x048900; 0x01D26A calls 0x01EBE0 at 0x01D292; 0x04793C (pool 0x047BD8) -> 0x01CA48 -> 0x01D1A0 -> 0x01ED36')
    # 0x01D31C with the helpers shown: which of its calls sit inside a mask-16 section
    f = census_fn(0x01D31C)
    e = Emu()
    for c in f['callees']:
        a = int(c, 16)
        if a not in (0x00317C, 0x003190):
            e.rec(a)
    e.call(0x01D31C)
    allc = [n for n, *_ in e.calls]
    i = allc.index('01ED6C')
    ok(allc[i - 1] == '00317C' and allc[i:i + 4] == ['01ED6C', '01EDD4', '01EECC', '003190'], '0x01ED6C section')
    ok(allc[-3:] == ['00317C', '01DAAE', '003190'], '0x01DAAE section')
    print('   inside 0x01D31C: 0x01ED6C, 0x01EDD4, 0x01EECC run in one mask-16 section; 0x01DAAE in its own, the last')
    # ROM task records (startup_order_trace.txt): id 8 = entry 0x00E3B2, id 9 = entry 0x00E448, both ring index 2
    for tid, entry in ((8, 0x00E3B2), (9, 0x00E448)):
        r = 0x003F84 + 16 * tid
        ok(u8(r + 2) == 2 and u32(r + 8) == entry, f'task record {tid}')
    ok(u32(0x00E430) == 0x0000CFB0 and u32(0x00E444) == 0x00048E16 and u16(0x00E3BC) == 0x420B and u16(0x00E3DA) == 0x430B, 'task 8 body')
    ok(census_fn(0x022CB6)['callers'] == ['0x022760'] and census_fn(0x022760)['callers'] == ['0x02272C'] and
       census_fn(0x02273A)['callers'] == ['0x048E16'] and census_fn(0x048E16)['callers'] == ['0x00E3B2'] and
       census_fn(0x02272C)['callers'] == ['0x047C40'] and census_fn(0x04F26C)['callers'] == ['0x047C40'], 'callers')
    ok(u16(0x003216) == 0x8B1C and u16(0x003244) == 0x3627 and u16(0x003246) == 0x8B12 and u16(0x002C2E) == 0x3016, 'kernel compares')
    print('   ROM task records: id 8 (entry 0x00E3B2: 0x00CFB0 ... 0x048E16 -> 0x02273A -> 0x022760 -> 0x022CB6) and id 9 (entry 0x00E448:')
    print('   0x04907C) both have ring index 2 (bytes 0x004006, 0x004016); census callers of 0x022CB6: 0x022760 only, reached from')
    print('   0x02272C (init 0x047C40) and the thunk 0x02273A (0x048E16 <- 0x00E3B2).  0x04F26C: caller 0x047C40.')


# ------------------------------------------------------------------ B
CHK1 = (('p', P2170), ('r', R2150), ('r', R2160), ('p', P2172))
CHK2 = (('r', R2158), ('r', R2168), ('p', P2178), ('p', P2174), ('p', P2176))


def good_cells(e, v70=0):
    for a in (R2150, R2158, R2160, R2168):
        e.setrec(a, 22.0)
    e.poke(P2170, 2, pair(v70))
    for a in (P2172, P2174, P2176, P2178):
        e.poke(a, 2, pair(1))


def pass_B():
    print('B. 0x01EC90 / 0x01ECDC / 0x01ED36: the stored-cell check')
    n = 0
    for fn, cells in ((0x01EC90, CHK1), (0x01ECDC, CHK2)):
        for bad in range(1 << len(cells)):
            e = Emu()
            good_cells(e)
            for i, (k, a) in enumerate(cells):
                if bad >> i & 1:
                    if k == 'p':
                        e.poke(a, 2, 0x0100)          # value 1, complement missing
                    else:
                        e.setrec(a, 22.0, good=False)
            e.call(fn)
            ok((e.R[0] & 0xFF) == (1 if bad else 0), f'{fn:06X} bad={bad:b} r0={e.R[0]}')
            w = e.waddrs()
            allowed = set()
            for k, a in cells:
                if k == 'r':
                    allowed.update(range(a + 4, a + 8))
            ok(w <= allowed, f'{fn:06X} writes {sorted(hex(x) for x in w - allowed)}')
            n += 1
        print(f'   0x{fn:06X}: r0 = 1 exactly when one of ' + ', '.join(f'{"pair" if k == "p" else "record"} [{a & 0xFFFF:04X}]'
              for k, a in cells) + f' fails ({1 << len(cells)} combinations); writes only check words of valid records')
    # order of the tests: first failing cell ends the walk
    for fn, cells in ((0x01EC90, CHK1), (0x01ECDC, CHK2)):
        e = Emu()
        good_cells(e)
        seen = []
        e.stub(0x0BE980, fn=lambda em: (seen.append(em.R[4]), em.R.__setitem__(0, 0)))
        e.stub(0x0BDCB6, fn=lambda em: (seen.append(em.R[4]), em.R.__setitem__(0, 0)))
        e.call(fn)
        ok(seen == [a for _, a in cells], f'{fn:06X} order {[hex(x) for x in seen]}')
    # 0x01ED36 = both, inside one critical section
    for b1 in (0, 1):
        for b2 in (0, 1):
            e = Emu()
            good_cells(e)
            if b1:
                e.poke(P2172, 2, 0x1234)
            if b2:
                e.setrec(R2168, 22.0, good=False)
            e.call(0x01ED36)
            ok((e.R[0] & 0xFF) == (1 if (b1 or b2) else 0), '0x01ED36')
            ok(e.calls[0][0] == '00317C' and e.calls[0][1] == 16 and e.calls[-1][0] == '003190', '0x01ED36 section')
            n += 1
    print(f'   0x01ED36: r0 = 1 when 0x01EC90 or 0x01ECDC returns non-zero, inside a mask-16 section ({n} cases in all)')


# ------------------------------------------------------------------ C
def m_EF06(st, want, flag, ig, f1, f2, k1, k3):
    """Returns (abort byte, pair word or None)."""
    if ig == (want & 0xFF) or f1 or f2 or k1 == 1 or (flag & 0xFF) == 1 or k3 == 1:
        return 1, 0x01FE
    return 0, None


def pass_C():
    print('C. 0x01EF06: byte @record[8] and word @record[4]')
    n = 0
    for st in (S1, S2):
        p_abort, p_pair = u32(st + 8), u32(st + 4)
        for want in (0, 1):
            for ig in (0, 1, 2, 0xFF):
                for f1 in (0, 1, 0x80):
                    for f2 in (0, 1):
                        for k1 in (0, 1, 2):
                            for flag in (0, 1, 2, 0x101):
                                for k3 in (0, 1, 0xFF):
                                    for prev in (0x00FF, 0x01FE):
                                        e = Emu()
                                        e.poke(B65A9, 1, ig); e.poke(B972C, 1, f1); e.poke(B972D, 1, f2)
                                        e.poke(B2E3E, 1, k1); e.poke(B2F48, 1, k3)
                                        e.poke(p_pair, 2, prev); e.poke(p_abort, 1, 0x55)
                                        e.call(0x01EF06, regs={4: st, 5: want, 6: flag})
                                        ab, pw = m_EF06(st, want, flag, ig, f1, f2, k1, k3)
                                        exp = {p_abort: ab}
                                        if pw is not None:
                                            exp[p_pair] = pw >> 8
                                            exp[p_pair + 1] = pw & 0xFF
                                        ok(e.written() == exp, f'0x01EF06 st={st:06X} want={want} ig={ig} f1={f1} f2={f2} '
                                           f'k1={k1} flag={flag} k3={k3}: {e.written()} != {exp}')
                                        n += 1
    print(f'   {n} states (record x r5 x [65A9] x [972C] x [972D] x [2E3E] x r6 x [2F48] x old pair): exact write set.')
    print('   r4 = 0x0637E0, r5 = 0 (the 0x01ED6C call): byte [62A9] = 1 and word [2170] = 0x01FE when [65A9] == 0, or [972C] != 0,')
    print('   or [972D] != 0, or [2E3E] == 1, or r6 == 1, or [2F48] == 1; otherwise byte [62A9] = 0 and [2170] is not written.')
    for ig, f1, k1, flag in ((1, 0, 0, 0), (0, 0, 0, 0), (1, 1, 0, 0), (1, 0, 1, 0), (1, 0, 0, 1), (1, 0, 2, 2)):
        e = Emu()
        e.poke(B65A9, 1, ig); e.poke(B972C, 1, f1); e.poke(B2E3E, 1, k1); e.poke(P2170, 2, 0x00FF); e.poke(B62A9, 1, 0x55)
        e.call(0x01EF06, regs={4: S1, 5: 0, 6: flag})
        print(f'     [65A9]={ig} [972C]={f1} [2E3E]={k1} r6={flag} -> [62A9]={e.peek(B62A9, 1)} word [2170]={e.peek(P2170, 2):04X}')
    for ig in (0, 1):
        e = Emu()
        e.poke(B65A9, 1, ig); e.poke(P2178, 2, 0x00FF); e.poke(0xFFFF62AE, 1, 0x55)
        e.call(0x01EF06, regs={4: S2, 5: 1, 6: 0})
        print(f'     r4 = 0x0637F0, r5 = 1 (the 0x01EDD4 call): [65A9]={ig} -> [62AE]={e.peek(0xFFFF62AE, 1)} word [2178]={e.peek(P2178, 2):04X}')


# ------------------------------------------------------------------ D
def m_EF78(cnt, lim, pv, a, b):
    return 1 if (cnt >= (lim & 0xFFFF) and pv == 0 and (a & 0xFF) == 1 and (b & 0xFF) == 1) else 0


def pass_D():
    print('D. 0x01EF78: byte @record[12]')
    n = 0
    for st in (S1, S2):
        p_cnt, p_pair, p_win = u32(st), u32(st + 4), u32(st + 12)
        for cnt in (0, 2, 3, 4, 7, 8, 0x7FFF, 0x8000, 0xFFFF):
            for lim in (0, 3, 8, 0x8000, 0xFFFF0003):
                for pv in (0, 1, 0xFF):
                    for a in (0, 1, 2, 0x101):
                        for b in (0, 1, 2):
                            e = Emu()
                            e.poke(p_cnt, 2, cnt); e.poke(p_pair, 2, pair(pv)); e.poke(p_win, 1, 0x55)
                            e.call(0x01EF78, regs={4: st, 5: lim, 6: a, 7: b})
                            ok(e.written() == {p_win: m_EF78(cnt, lim, pv, a, b)}, f'0x01EF78 {cnt} {lim} {pv} {a} {b}')
                            n += 1
    print(f'   {n} states: byte = 1 iff u16 @record[0] >= u16 r5 and byte @record[4] == 0 and u8 r6 == 1 and u8 r7 == 1; else 0.')
    print('   0x01ED6C passes r5 = word [0x0C308C] = 3, r6 = r7 = 1: byte [62AA] = (word [62C8] >= 3 and byte [2170] == 0)')


# ------------------------------------------------------------------ E
def m_EFAA(s):
    """s: dict with hist[6], x (=[6228]), y (=[622C]), win (=[62AA]), prev (=[62CF]), a (=[6298]), b (=[629C]), rej."""
    h = list(s['hist'])
    h = [s['x']] + h[:5]
    n = min(u8(0x0C303B), 5)
    d = abs(fl(h[0] - h[n]))
    a, b, rej = s['a'], s['b'], s['rej']
    if s['prev'] == 0 and s['win'] == 1:
        a, b = h[0], s['y']
    if s['win'] == 1:
        a = fl(fl(h[0] + a) * 0.5)
        b = fl(fl(b + s['y']) * 0.5)
        if f32(0x0C32F4) > h[0] or h[0] > f32(0x0C32F8) or not (f32(0x0C32FC) > d):
            rej = 1
    return dict(hist=h, a=a, b=b, rej=rej, prev=s['win'])


def run_EFAA(s):
    e = Emu()
    for i in range(6):
        e.pokef(H62B0 + 4 * i, s['hist'][i])
    e.pokef(F6228, s['x']); e.pokef(F622C, s['y'])
    e.poke(B62AA, 1, s['win']); e.poke(B62CF, 1, s['prev'])
    e.pokef(F6298, s['a']); e.pokef(F629C, s['b']); e.poke(B62AC, 1, s['rej'])
    e.call(0x01EFAA)
    out = dict(hist=[e.peekf(H62B0 + 4 * i) for i in range(6)], a=e.peekf(F6298), b=e.peekf(F629C),
               rej=e.peek(B62AC, 1), prev=e.peek(B62CF, 1))
    return e, out


def pass_E():
    print('E. 0x01EFAA: history, running means, reject byte')
    rnd = random.Random(5)
    n = 0
    for _ in range(3000):
        s = dict(hist=[fl(rnd.uniform(10, 35)) for _ in range(6)], x=fl(rnd.uniform(10, 35)), y=fl(rnd.uniform(5, 40)),
                 win=rnd.choice((0, 1, 1, 2)), prev=rnd.choice((0, 1, 2)), a=fl(rnd.uniform(10, 35)),
                 b=fl(rnd.uniform(5, 40)), rej=rnd.choice((0, 0, 1)))
        if rnd.random() < 0.5:                     # quiet history: near the accept window
            base = fl(rnd.uniform(16, 28))
            s['hist'] = [fl(base + rnd.uniform(-0.3, 0.3)) for _ in range(6)]
            s['x'] = fl(base + rnd.uniform(-0.3, 0.3))
        e, out = run_EFAA(s)
        m = m_EFAA(s)
        ok(all(near(p, q) for p, q in zip(out['hist'], m['hist'])), 'history')
        ok(near(out['a'], m['a']) and near(out['b'], m['b']), f'means {out} {m}')
        d = abs(fl(m['hist'][0] - m['hist'][4]))
        edge = abs(d - f32(0x0C32FC)) < 1e-5 or abs(m['hist'][0] - f32(0x0C32F4)) < 1e-5 or abs(m['hist'][0] - f32(0x0C32F8)) < 1e-5
        ok(edge or out['rej'] == m['rej'], f'reject {s} -> {out} model {m}')
        ok(out['prev'] == m['prev'], 'prev')
        allowed = set(range(H62B0, H62B0 + 24)) | set(range(F6298, F6298 + 8)) | {B62AC, B62CF}
        ok(e.waddrs() <= allowed, 'write set')
        n += 1
    print(f'   {n} random states: [62B0..62C4] shifted with [62B0] = [6228]; on [62AA] 0 -> 1 the means are seeded;')
    print('   while [62AA] == 1: [6298] = ([62B0] + [6298]) / 2, [629C] = ([629C] + [622C]) / 2; byte [62AC] = 1 (never 0) when')
    print(f'   [62B0] < {f32(0x0C32F4):.3f}, or [62B0] > {f32(0x0C32F8):.3f}, or |[62B0] - [62B0 + 4 * {min(u8(0x0C303B), 5)}]| >= {f32(0x0C32FC):.4f}; [62CF] = [62AA]')
    # edges of the reject test
    for x, old, want in ((22.0, 22.0, 0), (22.0, 22.2, 0), (22.0, 22.3, 1), (16.0, 16.0, 1), (16.6, 16.6, 0), (27.4, 27.4, 0), (27.5, 27.5, 1)):
        s = dict(hist=[fl(old)] * 6, x=fl(x), y=fl(20.0), win=1, prev=1, a=fl(x), b=fl(20.0), rej=0)
        e, out = run_EFAA(s)
        ok(out['rej'] == want, f'reject edge {x} {old}')
        print(f'     [6228]={x} sample 4 passes back={old} -> [62AC]={out["rej"]}')
    s = dict(hist=[fl(22.0)] * 6, x=fl(22.0), y=fl(20.0), win=0, prev=0, a=fl(1.0), b=fl(2.0), rej=1)
    e, out = run_EFAA(s)
    ok(out['rej'] == 1 and out['a'] == 1.0 and out['b'] == 2.0, 'window closed: nothing but the history moves')
    print('     [62AA] == 0: means and [62AC] untouched (a set [62AC] is never cleared here)')


# ------------------------------------------------------------------ F
def m_F148(s):
    """s: d1 (=[62D1]), ab (=[62A9]), cnt (=[8C98]), v70 (byte [2170]), rej (=[62AC]), a (=[6298]), b (=[629C]).
    Returns dict of changes."""
    out = {}
    if s['d1'] == 1:
        out['r50'] = DEF_A
        out['r60'] = DEF_B
        return out
    if s['ab'] != 0 or not (s['cnt'] >= u16(0x0C308E)) or s['v70'] != 0:
        return out
    out['p70'] = 0x01FE
    out['a8'] = 1
    if s['rej'] != 0:
        return out
    out['p72'] = 0x01FE
    v1 = clamp(s['a'], f32(0x0C3300), f32(0x0C3304))
    t = clamp(s['b'], fl(v1 - f32(0x0C3310)), fl(v1 + f32(0x0C3314)))
    out['r50'] = v1
    out['r60'] = clamp(t, f32(0x0C3308), f32(0x0C330C))
    return out


def check_F148_effect(e, m, before):
    exp_addrs = set()
    if 'r50' in m:
        ok(near(e.peekf(R2150), m['r50']) and e.rec_ok(R2150), f'record [2150] {e.peekf(R2150)} != {m["r50"]}')
        ok(near(e.peekf(R2160), m['r60']) and e.rec_ok(R2160), f'record [2160] {e.peekf(R2160)} != {m["r60"]}')
        exp_addrs |= set(range(R2150, R2150 + 8)) | set(range(R2160, R2160 + 8))
    if 'p70' in m:
        ok(e.peek(P2170, 2) == m['p70'] and e.peek(B62A8, 1) == 1, 'pair [2170] / byte [62A8]')
        exp_addrs |= {P2170, P2170 + 1, B62A8}
    if 'p72' in m:
        ok(e.peek(P2172, 2) == m['p72'], 'pair [2172]')
        exp_addrs |= {P2172, P2172 + 1}
    ok(e.waddrs() == exp_addrs, f'0x01F148 write set {sorted(hex(x) for x in e.waddrs() ^ exp_addrs)}')


def pass_F():
    print('F. 0x01F148')
    n = 0
    arm = {}
    rnd = random.Random(7)
    for d1 in (0, 1, 2):
        for ab in (0, 1, 2, 0x80, 0xFF):
            for cnt in (0, 7, 8, 9, 0x7FFF, 0x8000, 0xFFFF):
                for v70 in (0, 1, 0xFF):
                    for rej in (0, 1, 0x80):
                        for a, b in ((22.0, 22.0), (10.0, 5.0), (30.0, 40.0), (20.0, 300.0), (17.0, -200.0),
                                     (fl(rnd.uniform(10, 35)), fl(rnd.uniform(0, 45)))):
                            s = dict(d1=d1, ab=ab, cnt=cnt, v70=v70, rej=rej, a=fl(a), b=fl(b))
                            e = Emu()
                            good_cells(e, v70)
                            e.poke(P2172, 2, 0x00FF)
                            e.setrec(R2150, 19.0); e.setrec(R2160, 25.0)
                            e.poke(B62D1, 1, d1); e.poke(B62A9, 1, ab); e.poke(W8C98, 2, cnt); e.poke(B62AC, 1, rej)
                            e.pokef(F6298, s['a']); e.pokef(F629C, s['b'])
                            e.call(0x01F148)
                            m = m_F148(s)
                            check_F148_effect(e, m, None)
                            if d1 == 1:                      # both records = 22.0 whatever [62AC] is, nothing else
                                ok(m == {'r50': DEF_A, 'r60': DEF_B} and e.peekf(R2150) == DEF_A and e.peekf(R2160) == DEF_B,
                                   '[62D1] == 1 arm')
                            k = ('check failed: records = 22.0' if d1 == 1 else 'no write' if not m else
                                 'pair + [62A8] only (rejected)' if 'r50' not in m else 'pair, [62A8], [2172], records')
                            arm[(k, rej)] = arm.get((k, rej), 0) + 1
                            n += 1
    print(f'   {n} states ([62D1] 0/1/2 x [62A9] 0/1/2/0x80/0xFF x word [8C98] x byte [2170] 0/1/0xFF x [62AC] 0/1/0x80 x means): exact effect.')
    for k in ('check failed: records = 22.0', 'no write', 'pair + [62A8] only (rejected)', 'pair, [62A8], [2172], records'):
        print(f'     {k:32s} with [62AC] = 0 / 1 / 0x80: ' + ' / '.join(str(arm.get((k, r), 0)) for r in (0, 1, 0x80)))
    ok(arm.get(('check failed: records = 22.0', 1), 0) > 0 and arm.get(('check failed: records = 22.0', 0x80), 0) > 0 and
       arm.get(('pair, [62A8], [2172], records', 1), 0) == 0 and arm.get(('pair, [62A8], [2172], records', 0x80), 0) == 0 and
       arm.get(('pair + [62A8] only (rejected)', 0), 0) == 0, 'arms by [62AC]')
    print(f'   [62D1] == 1: records [2150] = [2160] = {DEF_A} and nothing else -- whatever byte [62AC] is.')
    print('   else, only when [62A9] == 0 and word [8C98] >= 8 and byte [2170] == 0: word [2170] = 0x01FE, byte [62A8] = 1; and when')
    print(f'   [62AC] == 0 also word [2172] = 0x01FE, record [2150] = clamp([6298], {f32(0x0C3300):.3f}, {f32(0x0C3304):.3f}), record [2160] =')
    print(f'   clamp(clamp([629C], [2150] - 125, [2150] + 125), {f32(0x0C3308):.2f}, {f32(0x0C330C):.2f}).  cnt 7 -> no store, 8 / 9 / 0x7FFF /')
    print('   0x8000 / 0xFFFF -> store; [62A9] = 2 / 0x80 / 0xFF and byte [2170] = 1 / 0xFF block; [62AC] = 1 / 0x80 leaves [2172] and the records.')


# ------------------------------------------------------------------ G
def m_ED6C(s):
    """Composed model of 0x01ED6C.  s holds the cell state; returns the state after."""
    t = dict(s)
    bad1 = not (pair_ok(s['p70']) and s['r50ok'] and s['r60ok'] and pair_ok(s['p72']))
    bad2 = not (s['r58ok'] and s['r68ok'] and pair_ok(s['p78']) and pair_ok(s['p74']) and pair_ok(s['p76']))
    fail = 1 if (bad1 or bad2) else 0
    t['d1'] = fail
    t['c8'] = s['cnt']
    if fail:
        t['p70'] = 0x00FF
        t['p72'] = 0x00FF
    else:
        ab, pw = m_EF06(S1, 0, s['k2'], s['ig'], s['f1'], s['f2'], s['k1'], s['k3'])
        t['ab'] = ab
        if pw is not None:
            t['p70'] = pw
    t['win'] = m_EF78(t['c8'], 3, t['p70'] >> 8, 1, 1)
    m = m_EFAA(dict(hist=s['hist'], x=s['x'], y=s['y'], win=t['win'], prev=s['prev'], a=s['a'], b=s['b'], rej=s['rej']))
    t['hist'], t['a'], t['b'], t['rej'], t['prev'] = m['hist'], m['a'], m['b'], m['rej'], m['prev']
    f = m_F148(dict(d1=t['d1'], ab=t['ab'], cnt=s['cnt'], v70=t['p70'] >> 8, rej=t['rej'], a=t['a'], b=t['b']))
    if 'r50' in f:
        t['r50'], t['r60'] = f['r50'], f['r60']
        t['r50ok'] = t['r60ok'] = True
    if 'p70' in f:
        t['p70'] = f['p70']
        t['a8'] = 1
    if 'p72' in f:
        t['p72'] = f['p72']
    return t


def load_state(e, s):
    e.poke(P2170, 2, s['p70']); e.poke(P2172, 2, s['p72']); e.poke(P2174, 2, s['p74'])
    e.poke(P2176, 2, s['p76']); e.poke(P2178, 2, s['p78'])
    e.setrec(R2150, s['r50'], s['r50ok']); e.setrec(R2160, s['r60'], s['r60ok'])
    e.setrec(R2158, 22.0, s['r58ok']); e.setrec(R2168, 22.0, s['r68ok'])
    e.poke(B62D1, 1, s['d1']); e.poke(W62C8, 2, s['c8']); e.poke(W8C98, 2, s['cnt'])
    e.poke(B65A9, 1, s['ig']); e.poke(B972C, 1, s['f1']); e.poke(B972D, 1, s['f2'])
    e.poke(B2E3E, 1, s['k1']); e.poke(B2EB8, 1, s['k2']); e.poke(B2F48, 1, s['k3'])
    e.poke(B62A8, 1, s['a8']); e.poke(B62A9, 1, s['ab']); e.poke(B62AA, 1, s['win']); e.poke(B62AC, 1, s['rej'])
    e.poke(B62CF, 1, s['prev'])
    for i in range(6):
        e.pokef(H62B0 + 4 * i, s['hist'][i])
    e.pokef(F6228, s['x']); e.pokef(F622C, s['y']); e.pokef(F6298, s['a']); e.pokef(F629C, s['b'])


def read_state(e, s):
    t = dict(s)
    t.update(p70=e.peek(P2170, 2), p72=e.peek(P2172, 2), d1=e.peek(B62D1, 1), c8=e.peek(W62C8, 2),
             a8=e.peek(B62A8, 1), ab=e.peek(B62A9, 1), win=e.peek(B62AA, 1), rej=e.peek(B62AC, 1), prev=e.peek(B62CF, 1),
             hist=[e.peekf(H62B0 + 4 * i) for i in range(6)], a=e.peekf(F6298), b=e.peekf(F629C),
             r50=e.peekf(R2150), r60=e.peekf(R2160), r50ok=e.rec_ok(R2150), r60ok=e.rec_ok(R2160))
    return t


def rand_state(rnd):
    pw = lambda: rnd.choice((0x00FF, 0x00FF, 0x01FE, 0x01FE, 0x01FE, 0x0100))
    base = fl(rnd.uniform(15, 29))
    quiet = rnd.random() < 0.7
    return dict(p70=rnd.choice((0x00FF, 0x00FF, 0x00FF, 0x01FE, 0x01FE, 0x1234)), p72=pw(), p74=rnd.choice((0x01FE,) * 9 + (0x0001,)),
                p76=0x01FE, p78=rnd.choice((0x00FF, 0x01FE)), r50=fl(rnd.uniform(16, 28)), r60=fl(rnd.uniform(11, 33)),
                r50ok=rnd.random() < 0.93, r60ok=rnd.random() < 0.93, r58ok=rnd.random() < 0.95, r68ok=rnd.random() < 0.95,
                d1=rnd.choice((0, 1)), c8=rnd.randrange(0, 12), cnt=rnd.choice((0, 1, 2, 3, 4, 7, 8, 9, 200, 0xFFFF)),
                ig=rnd.choice((0, 1, 1, 1, 1)), f1=rnd.choice((0,) * 9 + (1,)), f2=rnd.choice((0,) * 9 + (1,)),
                k1=rnd.choice((0,) * 9 + (1,)), k2=rnd.choice((0,) * 9 + (1,)), k3=rnd.choice((0,) * 9 + (1,)),
                a8=rnd.choice((0, 1)), ab=rnd.choice((0, 1)), win=rnd.choice((0, 1)), rej=rnd.choice((0, 0, 0, 1)),
                prev=rnd.choice((0, 1)),
                hist=[fl(base + rnd.uniform(-0.1, 0.1)) if quiet else fl(rnd.uniform(10, 35)) for _ in range(6)],
                x=fl(base + rnd.uniform(-0.1, 0.1)) if quiet else fl(rnd.uniform(10, 35)), y=fl(rnd.uniform(5, 40)),
                a=fl(rnd.uniform(15, 29)), b=fl(rnd.uniform(5, 40)))


def same_state(p, q):
    for k in p:
        if k in ('hist',):
            if not all(near(u, v) for u, v in zip(p[k], q[k])):
                return k
        elif isinstance(p[k], float):
            if not near(p[k], q[k]):
                return k
        elif p[k] != q[k]:
            return k
    return None


def pass_G():
    print('G. 0x01ED6C, all callees real, against the composed model')
    rnd = random.Random(11)
    n = stores = aborts = fails = 0
    for _ in range(4000):
        s = rand_state(rnd)
        e = Emu()
        load_state(e, s)
        e.call(0x01ED6C)
        got = read_state(e, s)
        m = m_ED6C(s)
        # the reject test has float edges; skip the comparison of rej-dependent cells only there
        d = abs(fl(m['hist'][0] - m['hist'][4]))
        edge = abs(d - f32(0x0C32FC)) < 1e-5 or abs(m['hist'][0] - f32(0x0C32F4)) < 1e-5 or abs(m['hist'][0] - f32(0x0C32F8)) < 1e-5
        if edge:
            continue
        k = same_state(got, m)
        ok(k is None, f'0x01ED6C differs in {k}: got {got} model {m} from {s}')
        n += 1
        fails += m['d1']
        aborts += (m['d1'] == 0 and m['ab'] == 1)
        stores += (m['p70'] == 0x01FE and s['p70'] == 0x00FF and m['d1'] == 0 and m['ab'] == 0)
    print(f'   {n} random states: every cell equal to the model ({fails} with a failed check, {aborts} with the abort byte set, '
          f'{stores} with the store of 0x01F148)')
    print('   order inside 0x01ED6C: check -> [62D1]; word [62C8] = word [8C98]; then 0x01EF06 (or, on a failed check, pairs [2170] =')
    print('   [2172] = 0x00FF); 0x01EF78 -> [62AA]; 0x01EFAA; 0x01F148.')
    e = Emu()
    good_cells(e)
    seq = []
    for a in (0x01EC90, 0x01ECDC, 0x01EF06, 0x01EF78, 0x01EFAA, 0x01F148):
        e.stub(a, fn=(lambda em, a=a: (seq.append((a, em.R[4], em.R[5] & 0xFFFF, em.R[6] & 0xFF, em.R[7] & 0xFF)), em.R.__setitem__(0, 0))))
    e.poke(B2EB8, 1, 0x77)
    e.call(0x01ED6C)
    ok([x[0] for x in seq] == [0x01EC90, 0x01ECDC, 0x01EF06, 0x01EF78, 0x01EFAA, 0x01F148], 'callee order')
    ok(seq[2][1:4] == (S1, 0, 0x77), f'0x01EF06 arguments {seq[2]}')
    ok(seq[3][1:] == (S1, 3, 1, 1), f'0x01EF78 arguments {seq[3]}')
    print('   arguments: 0x01EF06(r4 = 0x0637E0, r5 = 0, r6 = byte [2EB8]); 0x01EF78(r4 = 0x0637E0, r5 = 3, r6 = 1, r7 = 1)')


# ------------------------------------------------------------------ H
def pass_H():
    print('H. init and re-initialisation')
    for v in (0, 1, 2, 0xFF):
        for old in (0x00FF, 0x01FE, 0x1234):
            e = Emu()
            e.poke(P366C, 2, pair(v)); e.poke(P2170, 2, old); e.poke(P2172, 2, old); e.pokef(F6228, 21.5)
            e.call(0x01EBE0)
            w = e.written()
            exp = {}
            for i in range(6):
                for j, b in enumerate(struct.pack('>f', 21.5)):
                    exp[H62B0 + 4 * i + j] = b
            if v == 1:
                exp.update({P2170: 0, P2170 + 1: 0xFF, P2172: 0, P2172 + 1: 0xFF})
            ok(w == exp, f'0x01EBE0 [366C]={v} old={old:04X}: {w}')
    print('   0x01EBE0 (init): byte [366C] == 1 -> words [2170] = [2172] = 0x00FF; any other value -> both left as found;')
    print('   always [62B0..62C4] = [6228] (six copies).  12 cases, exact write set.')
    e = Emu()
    e.poke(P2170, 2, 0x01FE); e.poke(P2172, 2, 0x01FE); e.setrec(R2150, 19.0); e.setrec(R2160, 26.0)
    e.call(0x01EC2A)
    ok(e.peek(P2170, 2) == 0x00FF and e.peek(P2172, 2) == 0x00FF, '0x01EC2A pairs')
    ok(e.peekf(R2150) == DEF_A and e.peekf(R2160) == DEF_B and e.rec_ok(R2150) and e.rec_ok(R2160), '0x01EC2A records')
    ok(e.waddrs() == set(range(R2150, R2150 + 8)) | set(range(R2160, R2160 + 8)) | set(range(P2170, P2170 + 4)), '0x01EC2A set')
    print(f'   0x01EC2A: words [2170] = [2172] = 0x00FF, records [2150] = [2160] = {DEF_A}; nothing else')
    e = Emu()
    e.call(0x01EC58)
    ok(all(e.peek(a, 2) == 0x00FF for a in (P2174, P2176, P2178)) and e.peekf(R2158) == DEF_A and e.peekf(R2168) == DEF_B, '0x01EC58')
    ok(e.waddrs() == set(range(R2158, R2158 + 8)) | set(range(R2168, R2168 + 8)) | set(range(P2174, P2174 + 6)), '0x01EC58 set')
    print(f'   0x01EC58: words [2174] = [2176] = [2178] = 0x00FF, records [2158] = [2168] = {DEF_A}')
    e = Emu()
    rnd = random.Random(3)
    for a in range(0xFFFF20E0, 0xFFFF2190):
        e.poke(a, 1, rnd.randrange(256))
    e.call(0x01D1FC)
    w = e.waddrs()
    kept = sorted(a for a in w if 0xFFFF2000 <= a < 0xFFFF4000)
    ok(kept[0] == 0xFFFF20EC and kept[-1] == 0xFFFF2179 and len(kept) == 140, f'0x01D1FC kept writes {len(kept)}')
    ok(e.peek(P2170, 2) == 0x00FF and e.peekf(R2150) == DEF_A and e.peekf(0xFFFF20F4) == f32(0x0C333C), '0x01D1FC values')
    print(f'   0x01D1FC (call 5 of 0x048732): writes {len(kept)} kept bytes 0xFFFF20EC..0xFFFF2179; word [2170] = 0x00FF, record [2150] = '
          f'{DEF_A}, record [20F4] = {f32(0x0C333C):.3f}')
    # after 0x01D1FC the check passes
    e.call(0x01ED36)
    ok((e.R[0] & 0xFF) == 0, 'check after re-init')
    e = Emu()
    e.call(0x05AAB2)
    ok(e.written() == {P366C: 1, P366C + 1: 0xFE, P366E: 1, P366E + 1: 0xFE, P3670: 1, P3670 + 1: 0xFE}, '0x05AAB2')
    print('   0x05AAB2 (call 43 of 0x048732): words [366C] = [366E] = [3670] = 0x01FE')
    n = 0
    for f in CENSUS:
        if '0xFFFF366C' in f['ram'] and '0x047C40' in f['callers']:
            n += 1
    print(f'   census: {n} functions called by the init 0x047C40 load the literal 0xFFFF366C (0x01EBE0 is reached through 0x01D26A)')
    ok(n >= 25, 'init readers of [366C]')


# ------------------------------------------------------------------ I
def pass_I():
    print('I. the inputs')
    n = 0
    for port in (0x00, 0x02, 0xFD, 0xFF):
        for st in (0, 1, 2):
            for old in (0, 1):
                e = Emu()
                e.poke(0xFFFF4483, 1, port); e.poke(0xFFFF8E98, 1, st); e.poke(B65A9, 1, old); e.poke(0xFFFF65BD, 1, old)
                e.call(0x022CB6)
                b = (port >> 1) & 1
                exp = {0xFFFF65A8: b, 0xFFFF65BC: b}
                if b == 0:
                    exp.update({B65A9: 0, 0xFFFF65BD: 0})
                elif st == 0:
                    exp.update({B65A9: 1, 0xFFFF65BD: 1})
                ok(e.written() == exp, f'0x022CB6 port={port:02X} st={st} old={old}: {e.written()}')
                n += 1
    print(f'   0x022CB6 ({n} cases): [65A8] = [65BC] = bit 1 of byte [4483]; [65A9] = [65BD] = 0 when the bit is 0, = 1 when it is 1')
    print('   and byte [8E98] == 0; left as found when the bit is 1 and [8E98] != 0')
    # the port mirror: 0x00CF58 (init) and 0x00CFB0 (periodic) read external register 17 through 0x006BC4
    for reg17 in (0x00, 0x02, 0xA7):
        e = Emu()
        asked = []
        e.stub(0x006BC4, fn=lambda em: (asked.append(em.R[4]), em.R.__setitem__(0, reg17 if em.R[4] == 17 else 0x11)))
        e.rec(0x00D0C0)
        e.call(0x00CF58)
        ok(asked == [25, 17] and e.peek(0xFFFF4483, 1) == reg17 and e.peek(0xFFFF448F, 1) == reg17, '0x00CF58')
    for old, prev, cur in ((0x00, 0x00, 0x02), (0x00, 0x02, 0x02), (0x02, 0x02, 0x00), (0x02, 0x00, 0x00), (0x02, 0x00, 0x02), (0xF0, 0x3C, 0xAA)):
        e = Emu()
        e.stub(0x006BC4, fn=lambda em: em.R.__setitem__(0, cur if em.R[4] == 17 else 0))
        e.rec(0x00D0C0)
        e.poke(0xFFFF4483, 1, old); e.poke(0xFFFF448F, 1, prev)
        e.call(0x00CFB0)
        want = ((prev | cur) & old) | (prev & cur)
        ok(e.peek(0xFFFF4483, 1) == want and e.peek(0xFFFF448F, 1) == cur, f'0x00CFB0 {old:02X} {prev:02X} {cur:02X}')
    print('   0x00CF58 (start): byte [4483] = 0x006BC4(17); 0x00CFB0 (periodic): [4483] = (([448F] | new) & [4483]) | ([448F] & new),')
    print('   [448F] = new -- a bit changes only after two equal reads of external register 17')
    n = 0
    for ig in (0, 1, 2):
        for c98 in (0, 5, 0xFFFE, 0xFFFF):
            for c9a in (0, 5, 6, 0x7FFF, 0xFFFF):
                e = Emu()
                e.poke(B65A9, 1, ig); e.poke(W8C98, 2, c98); e.poke(W8C9A, 2, c9a); e.poke(0xFFFF8CA0, 1, 0x55)
                e.call(0x055F62)
                n9a = sat16(c9a) if ig == 0 else 0
                n98 = sat16(c98) if ig == 1 else 0
                na0 = 1 if (ig == 0 and n9a >= u16(0x0D61C8)) else 0
                ok((e.peek(W8C98, 2), e.peek(W8C9A, 2), e.peek(0xFFFF8CA0, 1)) == (n98, n9a, na0), f'0x055F62 {ig} {c98} {c9a}')
                ok(e.waddrs() == {W8C98, W8C98 + 1, W8C9A, W8C9A + 1, 0xFFFF8CA0}, '0x055F62 set')
                n += 1
    print(f'   0x055F62 ({n} cases): word [8C98] = min([8C98] + 1, 0xFFFF) while [65A9] == 1, else 0; word [8C9A] likewise while')
    print(f'   [65A9] == 0; byte [8CA0] = ([65A9] == 0 and [8C9A] >= {u16(0x0D61C8)})')
    n = 0
    for ig in (0, 1, 2):
        for c9a in (0, 1999, 2000, 0xFFFF):
            for c9c in (0, 1224, 1225, 0x8000):
                for ad in (0, 1):
                    for pcf in (0, 1):
                        for pd0 in (0, 1):
                            e = Emu()
                            e.rec(0x00DCE4)
                            e.poke(B65A9, 1, ig); e.poke(W8C9A, 2, c9a); e.poke(W8C9C, 2, c9c)
                            e.poke(0xFFFF8CAD, 1, ad); e.poke(0xFFFF8CCF, 1, pcf); e.poke(0xFFFF8CD0, 1, pd0)
                            e.call(0x0565A2)
                            nad = ad
                            if ig == 1:
                                nad = 1
                            elif c9a >= u16(0x0D61EC) or c9c >= u16(0x0D61E8):
                                nad = 0
                            ev = []
                            if ig == 0 and pd0 == 1:
                                ev.append(5)
                            if nad == 0 and pcf == 1:
                                ev.append(6)
                            got = [c[2] for c in e.calls if c[0] == '00DCE4']
                            ok(all(c[1] == 0 for c in e.calls if c[0] == '00DCE4'), 'selector 0')
                            ok(got == ev, f'0x0565A2 events {got} != {ev}')
                            ok((e.peek(0xFFFF8CAD, 1), e.peek(0xFFFF8CCF, 1), e.peek(0xFFFF8CD0, 1)) == (nad, nad, ig), '0x0565A2 cells')
                            n += 1
    print(f'   0x0565A2 ({n} cases): byte [8CAD] = 1 while [65A9] == 1; with [65A9] != 1 it is cleared when word [8C9A] >= {u16(0x0D61EC)}')
    print(f'   or word [8C9C] >= {u16(0x0D61E8)}, else kept.  0x00DCE4(0, 5) on [65A9] 1 -> 0; 0x00DCE4(0, 6) on [8CAD] 1 -> 0')
    ok(u32(u32(0x011B98) + 8 * 5 + 4) == 0x0004AF7C and u32(u32(0x011B98) + 8 * 6 + 4) == 0x0004AF82, 'event records 5 / 6')
    ok(u16(u32(0x011B98) + 8 * 5) == 0xFFFF and u16(u32(0x011B98) + 8 * 6) == 0xFFFF, 'direct-call ids')
    ok(u16(0x04AF7C) == 0xD24C and u32(0x04B0B0) == 0x0005AB14 and u32(0x04B0B4) == 0x0005AB2C, 'thunks')
    print('   table 0 records 5 / 6 = {0xFFFF, 0, 0x04AF7C} / {0xFFFF, 0, 0x04AF82}: called at once; they jump to 0x05AB14 ([8E9A] += 1)')
    print('   and 0x05AB2C ([8E9B] += 1)')


# ------------------------------------------------------------------ J
ST = 0xFFFF8E98


def m_AB44(s):
    """Model of 0x05AB44.  s: cells before.  Returns (cells after, calls, stopped_at)."""
    t = dict(s)
    calls = []
    a0, eng = s['b8CA0'], 1 if s['b65F6'] == 1 else 0
    if pair_ok(s['w8ECC']):
        sel = s['w8ECC'] >> 8
        t['b8EF6'] = sel
    else:
        sel = s['b8EF6']
    cnt32 = s['l8EA0']

    def end():
        if sel == 1:
            if not (t['l8EA0'] >= 0xFFFFFFFF):
                t['l8EA0'] = t['l8EA0'] + 1
        else:
            t['l8EA0'] = 0
        t['b8EA4'], t['b8EA5'], t['b8EA6'] = a0, s['b8CAD'], s['b65BC']
        return t, calls, None

    if s['b65BC'] == 1 and s['b8EA6'] == 0 and s['st'] != 0:
        calls += ['09ED44', '05CA42', ('00DCE4', 0, 3)]
        return end()
    if sel == 1:
        t['w8E9E'] = sat16(s['w8E9E'])
        if not (cnt32 >= u32(0x0C4B04)):
            if not (t['w8E9E'] >= 6):
                return end()
            if s['b8E9A'] != s['b8E9B']:
                return end()
        if s['arg'] == 1:
            calls.append('05CA32')
        return t, calls, 0x00FACA
    if s['b8B000'] == 1 and eng == 1:
        return t, calls, 0x00FBA4
    if s['b65A9'] == 1:
        t['w8E9C'] = 0
        t['b8E9A'] = t['b8E9B'] = 0
        t['p366C'] = 0x00FF
        t['p3670'] = 0x00FF
        t['b8E99'] = 1
        return end()
    if s['st'] == 0:
        if s['w8E9C'] >= u16(0x0D97E4):
            t['st'] = 1
            t['p3670'] = 0x01FE
            t['w8E9E'] = 0
            calls.append('04AE6A')
            t['b8E99'] = 0
    else:
        if s['b8CAD'] == 0 and s['b8EA5'] == 1:
            t['p366C'] = 0x01FE
        t['w8E9E'] = sat16(s['w8E9E'])
        go = t['w8E9E'] >= 18750
        if not go:
            go = (t['w8E9E'] >= 6 and s['b8E9A'] == s['b8E9B'] and s['w8E9C'] >= u16(0x0D97E8) and eng == 1 and s['b6C4E'] == 1)
        if go:
            t['st'] = 2
            t['p366E'] = 0x01FE
            calls += ['05AE60', '05CA42']
            if s['arg'] == 1:
                calls.append('05CA32')
            return t, calls, 0x00FACA
    t['w8E9C'] = sat16(s['w8E9C'])
    if a0 == 1 and s['b8EA4'] == 0:
        t['p366E'] = 0x00FF
    return end()


AB44_CELLS = dict(st=(ST, 1), b8E99=(ST + 1, 1), b8E9A=(ST + 2, 1), b8E9B=(ST + 3, 1), w8E9C=(ST + 4, 2), w8E9E=(ST + 6, 2),
                  l8EA0=(ST + 8, 4), b8EA4=(ST + 12, 1), b8EA5=(ST + 13, 1), b8EA6=(ST + 14, 1), p366C=(P366C, 2),
                  p366E=(P366E, 2), p3670=(P3670, 2), b65A9=(B65A9, 1), b8CA0=(0xFFFF8CA0, 1), b65F6=(0xFFFF65F6, 1),
                  b8B000=(0xFFFFB000, 1), b8CAD=(0xFFFF8CAD, 1), b65BC=(0xFFFF65BC, 1), b6C4E=(0xFFFF6C4E, 1),
                  w8ECC=(0xFFFF8ECC, 2), b8EF6=(0xFFFF8EF6, 1))


def run_AB44(s, e=None):
    e = e or Emu()
    for k, (a, n) in AB44_CELLS.items():
        e.poke(a, n, s[k])
    e.calls.clear()
    e.wlog.clear()
    for a in (0x09ED44, 0x05CA42, 0x05CA32, 0x04AE6A, 0x05AE60):
        e.rec(a)
    e.rec(0x00DCE4)
    r = e.call(0x05AB44, regs={4: s['arg']}, stop_at=(0x00FACA, 0x00FBA4))
    got = dict(s)
    for k, (a, n) in AB44_CELLS.items():
        got[k] = e.peek(a, n)
    calls = []
    for c in e.calls:
        if c[0] in ('00317C', '003190'):
            continue
        calls.append(('00DCE4', c[1], c[2]) if c[0] == '00DCE4' else c[0])
    return got, calls, (None if r == 'return' else r)


def pass_J():
    print('J. 0x05AB44')
    rnd = random.Random(13)
    n = 0
    tally = {}
    arms = {}
    exits = {}
    for _ in range(6000):
        s = dict(arg=rnd.choice((0, 1)), st=rnd.choice((0, 0, 1, 1, 2)), b8E99=rnd.choice((0, 1)), b8E9A=rnd.choice((0, 1, 2)),
                 b8E9B=rnd.choice((0, 1, 2)), w8E9C=rnd.choice((0, 5, 6, 7, 300)), w8E9E=rnd.choice((0, 4, 5, 6, 18748, 18749, 18750, 0xFFFF)),
                 l8EA0=rnd.choice((0, 5, 112499, 112500, 0xFFFFFFFE, 0xFFFFFFFF)), b8EA4=rnd.choice((0, 1)), b8EA5=rnd.choice((0, 1)),
                 b8EA6=rnd.choice((0, 1)), p366C=rnd.choice((0x00FF, 0x01FE)), p366E=rnd.choice((0x00FF, 0x01FE)),
                 p3670=rnd.choice((0x00FF, 0x01FE)), b65A9=rnd.choice((0, 0, 1)), b8CA0=rnd.choice((0, 1)), b65F6=rnd.choice((0, 1)),
                 b8B000=rnd.choice((0,) * 6 + (1,)), b8CAD=rnd.choice((0, 1)), b65BC=rnd.choice((0, 0, 1)), b6C4E=rnd.choice((0, 1)),
                 w8ECC=rnd.choice((0x00FF,) * 8 + (0x01FE, 0x1111)), b8EF6=rnd.choice((0, 0, 0, 1)))
        got, calls, stop = run_AB44(s)
        m, mcalls, mstop = m_AB44(s)
        ok(stop == mstop, f'0x05AB44 stop {stop} != {mstop} for {s}')
        ok(calls == mcalls, f'0x05AB44 calls {calls} != {mcalls} for {s}')
        if stop is None:
            bad = [k for k in m if m[k] != got[k]]
        else:                                   # stopped inside: the epilogue stores have not run
            bad = [k for k in m if m[k] != got[k]]
        ok(not bad, f'0x05AB44 cells {bad}: got { {k: got[k] for k in bad} } model { {k: m[k] for k in bad} } from {s}')
        key = ('366C=1' if (m['p366C'] == 0x01FE and s['p366C'] != 0x01FE) else '366C=0' if (m['p366C'] == 0x00FF and s['p366C'] != 0x00FF) else '-')
        tally[key] = tally.get(key, 0) + 1
        # the arm, from the order of the tests in the listing (not from the model), and what the EMULATED cells show
        sel = (s['w8ECC'] >> 8) if pair_ok(s['w8ECC']) else s['b8EF6']
        if s['b65BC'] == 1 and s['b8EA6'] == 0 and s['st'] != 0:
            a = 1
        elif sel == 1:
            a = 2
        elif s['b8B000'] == 1 and s['b65F6'] == 1:
            a = 3
        elif s['b65A9'] == 1:
            a = 4
        else:
            a = 5
        arms[a] = arms.get(a, 0) + 1
        c9e = sat16(s['w8E9E'])
        if a in (1, 2, 3):
            ok(got['p366C'] == s['p366C'], f'arm {a} wrote word [366C]')
        elif a == 4:
            ok(got['p366C'] == 0x00FF, 'arm 4 stores 0x00FF')
        else:
            want = 0x01FE if (s['st'] != 0 and s['b8CAD'] == 0 and s['b8EA5'] == 1) else s['p366C']
            ok(got['p366C'] == want, 'arm 5 rule for word [366C]')
        facb = ((a == 2 and (s['l8EA0'] >= u32(0x0C4B04) or (c9e >= 6 and s['b8E9A'] == s['b8E9B']))) or
                (a == 5 and s['st'] != 0 and (c9e >= 18750 or (c9e >= 6 and s['b8E9A'] == s['b8E9B'] and
                                                               s['b65F6'] == 1 and s['b6C4E'] == 1))))
        ok((stop == 0x00FACA) == facb, f'0x00FACA exit rule (arm {a}) for {s}')
        ok((stop == 0x00FBA4) == (a == 3), f'0x00FBA4 exit rule (arm {a})')
        if stop == 0x00FACA:
            exits[a] = exits.get(a, 0) + 1
        # the two rules the trace states
        if m['p366C'] != s['p366C']:
            if m['p366C'] == 0x01FE:
                ok(s['st'] != 0 and s['b8CAD'] == 0 and s['b8EA5'] == 1 and s['b65A9'] != 1, 'set rule')
            else:
                ok(s['b65A9'] == 1, 'clear rule')
        n += 1
    print(f'   {n} random states: cells, call list and the two no-return exits (0x00FACA, 0x00FBA4) equal to the model.')
    print(f'   word [366C] changed 0x00FF -> 0x01FE in {tally.get("366C=1", 0)} states, 0x01FE -> 0x00FF in {tally.get("366C=0", 0)}:')
    print('   it is set ONLY with state byte [8E98] != 0, [8CAD] == 0 and its previous value [8EA5] == 1 (and [65A9] != 1);')
    print('   it is cleared ONLY on the arm [65A9] == 1 (which also zeroes word [8E9C], bytes [8E9A] [8E9B], word [3670]).')
    print('   arm taken, from the order of the tests (1 = raw bit rose with state != 0; 2 = 0x05CC9A() == 1; 3 = byte [B000] == 1 and')
    print('   byte [65F6] == 1; 4 = byte [65A9] == 1; 5 = the rest): ' + ', '.join(f'arm {a}: {arms.get(a, 0)}' for a in (1, 2, 3, 4, 5)))
    print('   emulated cells: arms 1, 2, 3 never write word [366C]; arm 4 always stores 0x00FF; arm 5 stores 0x01FE exactly when state')
    print('   != 0, [8CAD] == 0 and [8EA5] == 1.  0x00FBA4 is reached on arm 3 and only there.  0x00FACA is reached exactly on arm 2')
    print('   with long [8EA0] >= 112500 or (word [8E9E] + 1 >= 6 and [8E9A] == [8E9B]), and on arm 5 with state != 0 and (word [8E9E] + 1')
    print('   >= 18750, or word [8E9E] + 1 >= 6 and [8E9A] == [8E9B] and byte [65F6] == 1 and byte [6C4E] == 1): '
          + ', '.join(f'arm {a}: {exits.get(a, 0)} exits' for a in sorted(exits)))
    ok(all(arms.get(a, 0) > 100 for a in (1, 2, 3, 4, 5)) and set(exits) == {2, 5}, f'arms {arms} exits {exits}')

    # who calls it: task 0x049CF0 on each of its three arms
    f = census_fn(0x049CF0)
    for gate, want in ((0x00, [1]), (0xFF, [0]), (0x01, [1]), (0xA5, [1])):
        e = Emu()
        e.poke(0xFFFF8EDC, 1, gate)
        for c in f['callees']:
            a = int(c, 16)
            if a not in (0x00317C, 0x003190):
                e.rec(a)
        e.call(0x049CF0)
        got = [c[1] for c in e.calls if c[0] == '05AB44']
        ok(got == want, f'0x049CF0 gate {gate:02X}: 0x05AB44 arguments {got}')
    print('   0x049CF0 calls 0x05AB44 once per run on every arm: r4 = 1 with byte [8EDC] = 0 (at 0x049F2A) and with 0x01 / 0xA5 (tail')
    print('   jump at 0x049D10), r4 = 0 with 0xFF (at 0x049D22)')
    # key-off sequence, all real: one 0x05AB44 call per four task-9 passes (task 0x049CF0 runs every 32 ticks, 0x04907C every 8)
    e = Emu()
    for a in (0x09ED44, 0x05CA42, 0x05CA32, 0x04AE6A, 0x05AE60):
        e.rec(a)
    e.poke(0xFFFF4483, 1, 0x02)
    e.poke(P366C, 2, 0x00FF); e.poke(P366E, 2, 0x01FE); e.poke(P3670, 2, 0x00FF); e.poke(0xFFFF8ECC, 2, 0x00FF)
    e.poke(0xFFFF65F6, 1, 0); e.poke(0xFFFF6C4E, 1, 0)
    log = []
    stop = None
    p = 0
    off_at = 40
    ev = {}

    def snap(tag):
        log.append((p, tag, e.peek(B65A9, 1), e.peek(W8C98, 2), e.peek(W8C9A, 2), e.peek(0xFFFF8CA0, 1), e.peek(0xFFFF8CAD, 1),
                    e.peek(ST, 1), e.peek(ST + 2, 1), e.peek(ST + 3, 1), e.peek(P366C, 2), e.peek(P366E, 2), e.peek(P3670, 2)))
    while p < 2300 and stop is None:
        p += 1
        if p == off_at:
            e.poke(0xFFFF4483, 1, 0x00)            # the device bit drops
        if p == off_at + 60:
            e.poke(0xFFFF65F6, 1, 1)               # engine stopped
            e.poke(0xFFFF6C4E, 1, 1)               # (byte [6C4E] held at 1: nothing else waits)
        e.call(0x022CB6)
        e.call(0x055F62)
        before = (e.peek(ST + 2, 1), e.peek(ST + 3, 1))
        e.call(0x0565A2)
        after = (e.peek(ST + 2, 1), e.peek(ST + 3, 1))
        if after[0] != before[0]:
            ev['5'] = p
            snap('event 5')
        if after[1] != before[1]:
            ev['6'] = p
            snap('event 6')
        if p % 4 == 0:
            st0, c0 = e.peek(ST, 1), e.peek(P366C, 2)
            r = e.call(0x05AB44, regs={4: 1}, stop_at=(0x00FACA, 0x00FBA4))
            if e.peek(ST, 1) != st0:
                ev[f'st{e.peek(ST, 1)}'] = p
                snap(f'state -> {e.peek(ST, 1)}')
            if e.peek(P366C, 2) != c0:
                ev['366C'] = p
                snap('[366C] written')
            if r != 'return':
                stop = r
                ev['stop'] = p
                snap(f'reached 0x{r:06X}')
        if p in (1, 8, off_at - 1, off_at, off_at + 6):
            snap('')
    print('   key-off sequence (0x022CB6, 0x055F62, 0x0565A2 every pass; 0x05AB44 every 4th; 0x00DCE4 and the event thunks real):')
    print('     pass  note                 [65A9] [8C98] [8C9A] [8CA0] [8CAD] [8E98] [8E9A] [8E9B] [366C] [366E] [3670]')
    for r in log:
        print(f'     {r[0]:5d} {r[1]:20s} {r[2]:5d} {r[3]:6d} {r[4]:6d} {r[5]:6d} {r[6]:6d} {r[7]:6d} {r[8]:6d} {r[9]:6d}   {r[10]:04X}   {r[11]:04X}   {r[12]:04X}')
    ok(stop == 0x00FACA, 'the sequence ends in 0x00FACA')
    ok(ev['5'] == off_at and ev['6'] == off_at + 1999, f'events {ev}')
    ok(ev['st1'] < ev['6'] < ev['366C'] <= ev['stop'], f'order {ev}')
    ok(e.peek(P366C, 2) == 0x01FE and e.peek(P366E, 2) == 0x01FE, 'pairs at the end')
    print(f'   -> event 5 in the first pass with [65A9] == 0 (pass {ev["5"]}); state 1 at pass {ev["st1"]}; [8CAD] falls and event 6 is')
    print(f'      posted {ev["6"] - ev["5"] + 1} passes after [65A9] fell (word [8C9A] = {u16(0x0D61EC)}); the next 0x05AB44 call stores word [366C] = 0x01FE')
    print('      and, bytes [8E9A] == [8E9B] again, takes the 0x00FACA exit (state 2, word [366E] = 0x01FE).  Until event 6 the')
    print('      counts differ, so the exit before it needs the 18,750-call timeout.')
    # the same, but the device bit comes back before [8CAD] falls: [366C] stays 0x00FF
    e2 = Emu()
    for a in (0x09ED44, 0x05CA42, 0x05CA32, 0x04AE6A, 0x05AE60):
        e2.rec(a)
    e2.rec(0x00DCE4)
    e2.poke(0xFFFF4483, 1, 0x02); e2.poke(P366C, 2, 0x00FF); e2.poke(0xFFFF8ECC, 2, 0x00FF)
    restart = None
    for p in range(1, 400):
        if p == 40:
            e2.poke(0xFFFF4483, 1, 0x00)
        if p == 200:
            e2.poke(0xFFFF4483, 1, 0x02)
        e2.call(0x022CB6); e2.call(0x055F62); e2.call(0x0565A2)
        if p % 4 == 0:
            e2.calls.clear()
            e2.call(0x05AB44, regs={4: 1}, stop_at=(0x00FACA, 0x00FBA4))
            if any(c[0] == '00DCE4' and c[2] == 3 for c in e2.calls) and restart is None:
                restart = p
    ok(restart is not None and e2.peek(P366C, 2) == 0x00FF and e2.peek(B65A9, 1) == 0, 'early return of the bit')
    t0 = u32(0x011B98)
    ok(u16(t0 + 24) == 3 and u16(t0 + 26) == 0 and u32(t0 + 28) == 0x0005ADF4, 'table 0 record 3')
    ok(u16(0x05AE12) == 0xD211 and u32(0x05AE58) == 0x0000FBA4 and u16(0x05AE14) == 0x422B, '0x05ADF4 ends in jmp 0x00FBA4')
    print(f'   the bit back at pass 200, before [8CAD] fell: 0x05AB44 posts 0x00DCE4(0, 3) at pass {restart} (raw bit [65BC] 0 -> 1 with state != 0;')
    print('   table 0 record 3 = {3, 0, 0x05ADF4}, a routine whose last instruction is jmp 0x00FBA4);')
    print(f'   word [366C] stays 0x00FF and byte [65A9] stays 0 while state byte [8E98] = {e2.peek(ST, 1)} (0x022CB6 does not set it)')


# ------------------------------------------------------------------ K
def life(v366c, kept70=1, ig=1, npass=14, events=None, plate=None, e844=None):
    """Init + task-9 passes in ROM order: 0x01ED6C ... 0x01DAAE ... 0x055F62."""
    events = events or {}
    e = Emu()
    good_cells(e, kept70)
    e.poke(P2172, 2, pair(1))
    e.poke(P366C, 2, pair(v366c))
    e.pokef(F6228, 21.0); e.pokef(F622C, 23.0)
    e.poke(B65A9, 1, ig)
    e.call(0x01DA98)
    e.call(0x01EBE0)
    e.poke(0xFFFF844E, 1, 1)                 # the init 0x04F26C stores 1 (tipin_enrichment_trace.txt)
    rows = []
    for p in range(1, npass + 1):
        for k, v in events.get(p, {}).items():
            if k == 'badrec':
                e.poke(R2160 + 4, 2, 0x1234); e.poke(R2160 + 6, 2, 0x4321)
            else:
                e.poke(k, 1, v)
        if plate:
            e.pokef(0xFFFF62DC, plate.get(p, plate.get('default', 0.0)))
        if e844:
            e.poke(0xFFFF844E, 1, e844.get(p, e844.get('default', 1)))
        e.call(0x01ED6C)
        e.call(0x01DAAE)
        e.call(0x055F62)
        rows.append(dict(p=p, cnt=e.peek(W8C98, 2), d1=e.peek(B62D1, 1), ab=e.peek(B62A9, 1), win=e.peek(B62AA, 1),
                         a8=e.peek(B62A8, 1), p70=e.peek(P2170, 2), p72=e.peek(P2172, 2), r50=e.peekf(R2150), r60=e.peekf(R2160),
                         ov=e.peek(0xFFFF6252, 1), g=e.peek(0xFFFF6254, 1)))
    return rows


def show(rows, title):
    print('   ' + title)
    print('     pass [8C98] [62D1] [62A9] [62AA] [62A8] [2170] [2172] [2150] [2160] [6252] [6254]')
    for r in rows:
        print(f'     {r["p"]:4d} {r["cnt"]:6d} {r["d1"]:6d} {r["ab"]:6d} {r["win"]:6d} {r["a8"]:6d}   {r["p70"]:04X}   {r["p72"]:04X} '
              f'{r["r50"]:6.2f} {r["r60"]:6.2f} {r["ov"]:6d} {r["g"]:6d}')


def pass_K():
    print('K. life cycle ([62DC] = 0 and [844E] = 1 unless stated: the override bit [6252] then stays as the init left it)')
    r = life(1)
    show(r, 'word [366C] = 0x01FE at the init (the state a completed key-off leaves), [65A9] = 1:')
    ok(all(x['p70'] == 0x00FF and x['a8'] == 0 and x['ab'] == 0 for x in r[:8]), 'three bytes zero in passes 1..8')
    ok(all(x['p70'] == 0x01FE and x['a8'] == 1 for x in r[8:]), 'set from pass 9')
    ok([x['win'] for x in r] == [0, 0, 0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0], 'window passes 4..9')
    ok(r[8]['p72'] == 0x01FE and near(r[8]['r50'], 21.0) and near(r[8]['r60'], 23.0), 'records stored in pass 9')
    print('     -> bytes [62A8] [62A9] [2170] are all zero in passes 1..8; pass 9 (the first that sees word [8C98] = 8) stores them')
    r = life(0)
    show(r[:3] + r[-1:], 'word [366C] = 0x00FF at the init (a restart that did not follow a completed key-off), kept [2170] = 1:')
    ok(all(x['p70'] == 0x01FE and x['a8'] == 0 and x['win'] == 0 for x in r), 'kept pair untouched')
    print('     -> [2170] stays 1 from the first pass: the three bytes are never all zero; nothing is sampled or stored')
    r = life(1, events={5: {B65A9: 0}})
    show(r[3:7], 'word [366C] = 0x01FE, byte [65A9] falls to 0 before pass 5:')
    ok(r[4]['ab'] == 1 and r[4]['p70'] == 0x01FE and r[4]['a8'] == 0 and r[-1]['p72'] == 0x00FF, 'abort')
    print('     -> pass 5: [62A9] = 1 and word [2170] = 0x01FE (0x01EF06); no record is stored, [2172] stays 0x00FF')
    r = life(1, events={3: {B972C: 1}})
    ok(r[2]['ab'] == 1 and r[2]['p70'] == 0x01FE and r[1]['p70'] == 0x00FF, 'fault byte')
    print('     byte [972C] != 0 from pass 3: [62A9] = 1 and word [2170] = 0x01FE in pass 3 (same for [972D], [2E3E], [2EB8], [2F48] == 1)')
    r = life(0, events={12: {'badrec': 1}}, npass=16)
    show(r[10:14], 'word [366C] = 0x00FF, kept [2170] = 1, record [2160] damaged before pass 12:')
    ok(r[11]['d1'] == 1 and r[11]['p70'] == 0x00FF and r[11]['a8'] == 0 and r[11]['ab'] == 0, 'failed check pass')
    ok(r[12]['p70'] == 0x01FE and r[12]['a8'] == 1 and r[12]['d1'] == 0, 're-learn next pass')
    print('     -> pass 12: [62D1] = 1, pairs = 0x00FF, records = 22.0 (all three bytes zero for that one pass); pass 13 samples and')
    print('        stores at once because word [8C98] is already >= 8')
    # a failed check repairs itself inside the pass: 0x01ED6C + 0x01EDD4 (the next call of 0x01D31C) rewrite all nine cells
    for k, a in CHK1 + CHK2:
        e = Emu()
        good_cells(e, 1)
        e.poke(B65A9, 1, 1); e.poke(W8C98, 2, 50); e.pokef(F6228, 21.0); e.pokef(F622C, 23.0)
        if k == 'p':
            e.poke(a, 2, 0x0100)
        else:
            e.setrec(a, 22.0, good=False)
        e.call(0x01ED6C)
        ok(e.peek(B62D1, 1) == 1 and e.peek(P2170, 2) == 0x00FF, 'failed pass')
        e.call(0x01EDD4)
        e.call(0x01ED36)
        ok((e.R[0] & 0xFF) == 0, f'cell {a:08X} not repaired in the pass')
        e.call(0x01ED6C)
        ok(e.peek(B62D1, 1) == 0 and e.peek(P2170, 2) == 0x01FE and e.peek(B62A8, 1) == 1, 'pass after the repair')
    print('     each of the nine cells damaged in turn: 0x01ED6C + 0x01EDD4 rewrite all of them in that pass (0x01ED36 then returns 0);')
    print('     the next pass has [62D1] = 0 and, with word [8C98] >= 8, stores [2170] = 0x01FE and [62A8] = 1')
    # with the override bit: when does [6252] fall and what does [6254] do
    pl = {'default': 0.0, 12: 5.0, 13: 5.0, 14: 5.0, 15: 0.3, 16: 0.3, 17: 0.3, 18: 0.3, 19: 0.3, 20: 0.3}
    r = life(1, npass=20, plate=pl)
    show(r[7:], '[366C] = 0x01FE; [844E] held at 1; plate [62DC] 0 -> 5.0 (passes 12..14) -> 0.3:')
    ok(all(x['ov'] == 1 for x in r[:14]) and r[14]['ov'] == 0, '[6252] falls on the plate edge')
    print('     -> [6252] falls in pass 15: the first pass with [62DC] back at or below LO after it had been above HI')
    r = life(1, npass=14, e844={'default': 1, 11: 0, 12: 0, 13: 0}, plate={'default': 0.0, 11: 4.0, 12: 4.0, 13: 4.0})
    show(r[7:], '[366C] = 0x01FE; byte [844E] = 0 and plate 4.0 in passes 11..13:')
    ok(r[9]['ov'] == 1 and r[10]['ov'] == 0 and r[10]['g'] == 0, '[6252] falls with [844E] == 0')
    print('     -> [6252] and [6254] fall in pass 11 (first pass that sees [844E] == 0, three bytes already non-zero)')
    r = life(1, npass=8, e844={'default': 0}, plate={'default': 4.0})
    ok(all(x['ov'] == 1 and x['g'] == 1 for x in r), 'override holds in passes 1..8 whatever [844E] / [62DC]')
    r = life(0, npass=3, e844={'default': 0}, plate={'default': 4.0})
    ok(r[0]['ov'] == 0 and r[0]['g'] == 0, 'kept pair: no override from pass 1')
    print('     passes 1..8 with [844E] = 0 and plate 4.0 all the time: [6252] = [6254] = 1 (the override); with [366C] = 0x00FF and')
    print('     kept [2170] = 1 the same input gives [6252] = [6254] = 0 in pass 1')


# ------------------------------------------------------------------ L
def m_DC9E(s):
    """0x01DC9E: returns ([20F4], [20FC]) to store, plus [625C] / [6260] when written."""
    out = {}
    base = fl(s['f2104'] + s['f20EC'])
    f15 = fl(s['f2140'] + base)
    f12 = fl(s['f2148'] + base)
    a, b = s['f20F4'], s['f20FC']
    if not s['recs_ok']:
        return dict(f20F4=f32(0x0C333C), f20FC=f32(0x0C333C), raw=True)
    done = False
    if s['bA36E'] == 1:
        if s['b212C'] == 0:
            a = b = f32(0x0C333C)
        elif s['b212E'] == 1:
            a = fl(s['f210C'] + f15)
            b = fl(s['f2114'] + f12)
        elif s['b2130'] == 1 and s['b366E'] == 0:
            a = fl(s['f211C'] + f15)
            b = fl(s['f2124'] + f12)
        elif (s['b2130'] == 1 and s['b366E'] == 1 and s['b62A8'] == 1 and s['b62A9'] == 0 and s['b2174'] == 1 and s['b2176'] == 1):
            d1 = clamp(fl(fl(s['r50'] - s['r58']) * f32(0x0C3390)), f32(0x0C3388), f32(0x0C338C))
            d2 = clamp(fl(fl(s['r60'] - s['r68']) * f32(0x0C3390)), f32(0x0C3388), f32(0x0C338C))
            out['f625C'], out['f6260'] = d1, d2
            a = fl(fl(s['f211C'] + d1) + f15)
            b = fl(fl(s['f2124'] + d2) + f12)
    out['f20F4'] = clamp(a, f32(0x0C3394), f32(0x0C3398))
    out['f20FC'] = clamp(b, f32(0x0C3394), f32(0x0C3398))
    return out


def pass_L():
    print('L. the other readers')
    n = 0
    lim = u16(0x0D61CA)
    for ig in (0, 1):
        for c in (0, lim, lim + 1, 0xFFFF):
            for f in (0, 1):
                for a8 in (0, 1):
                    for ab in (0, 1):
                        for v in (0, 1):
                            e = Emu()
                            e.poke(0xFFFF973C, 1, f); e.poke(B62A8, 1, a8); e.poke(B62A9, 1, ab); e.poke(P2170, 2, pair(v))
                            e.call(0x0567A6, regs={4: ig, 5: c})
                            want = 1 if ((ig == 0 and c > lim) or f or (a8 == 0 and ab == 0 and v == 0)) else 0
                            ok((e.R[0] & 0xFF) == want and not e.wlog, f'0x0567A6 {ig} {c} {f} {a8} {ab} {v}')
                            n += 1
    print(f'   0x0567A6(r4 = [65A9], r5 = word [8C9A]) ({n} cases): r0 = 1 when ([65A9] == 0 and [8C9A] > {lim}), or byte [973C] != 0,')
    print('   or bytes [62A8] [62A9] [2170] are all zero; else 0.  0x05604E stores it in byte [8CA1] (0561F0)')
    # 0x0563D8: byte [8CA8] and the output bit
    for a1 in (0, 1):
        for c in (0, 445, 446, 0xFFFF):
            e = Emu()
            e.stub(0x0BE81C, fn=lambda em: E.Emu.write(em, em.R[4], 4, 0))
            e.stub(0x0BE82C, fn=lambda em: None)
            e.rec(0x00E6E4)
            e.poke(0xFFFF8CA1, 1, a1); e.poke(W8C9C, 2, c)
            e.call(0x0563D8)
            want = 1 if (a1 == 0 and c < u16(0x0D61E4)) else 0
            c6 = [x for x in e.calls if x[0] == '00E6E4'][0]
            ok(e.peek(0xFFFF8CA8, 1) == want and c6[1] == 0xFFFFF75E and c6[2] == 0x0200 and (c6[3] & 0xFFFF) == want, f'0x0563D8 {a1} {c}')
    print(f'   0x0563D8: byte [8CA8] = ([8CA1] == 0 and word [8C9C] < {u16(0x0D61E4)}); bit 0x0200 of on-chip word 0xFFFFF75E set / cleared to match')

    # 0x01DC9E
    rnd = random.Random(17)
    cells = dict(f211C=0xFFFF211C, f2124=0xFFFF2124, f20F4=0xFFFF20F4, f20FC=0xFFFF20FC, f2104=0xFFFF2104, f20EC=0xFFFF20EC,
                 f2140=0xFFFF2140, f2148=0xFFFF2148, f210C=0xFFFF210C, f2114=0xFFFF2114)
    n = used = 0
    for _ in range(3000):
        s = {k: fl(rnd.uniform(-0.3, 0.3)) for k in ('f2104', 'f20EC', 'f2140', 'f2148')}
        s.update({k: fl(rnd.uniform(8, 22)) for k in ('f211C', 'f2124', 'f20F4', 'f20FC', 'f210C', 'f2114')})
        s.update(r50=fl(rnd.uniform(16, 28)), r58=fl(rnd.uniform(16, 28)), r60=fl(rnd.uniform(11, 33)), r68=fl(rnd.uniform(11, 33)))
        if rnd.random() < 0.5:
            s['r58'] = fl(s['r50'] + rnd.uniform(-0.8, 0.8))
            s['r68'] = fl(s['r60'] + rnd.uniform(-0.8, 0.8))
        s.update(bA36E=rnd.choice((0, 1, 1, 1)), b212C=rnd.choice((0, 1, 1, 1)), b212E=rnd.choice((0, 0, 0, 1)), b2130=rnd.choice((0, 1, 1, 1)),
                 b366E=rnd.choice((0, 1, 1, 1)), b62A8=rnd.choice((0, 1, 1, 1)), b62A9=rnd.choice((0, 0, 0, 1)), b2174=rnd.choice((0, 1, 1, 1)),
                 b2176=rnd.choice((0, 1, 1, 1)), recs_ok=rnd.random() < 0.9)
        e = Emu()
        for k, a in cells.items():
            e.setrec(a, s[k])
        if not s['recs_ok']:
            e.setrec(0xFFFF20FC, s['f20FC'], good=False)
        e.setrec(R2150, s['r50']); e.setrec(R2158, s['r58']); e.setrec(R2160, s['r60']); e.setrec(R2168, s['r68'])
        e.poke(0xFFFFA36E, 1, s['bA36E']); e.poke(0xFFFF212C, 1, s['b212C']); e.poke(0xFFFF212E, 1, s['b212E'])
        e.poke(0xFFFF2130, 1, s['b2130']); e.poke(P366E, 1, s['b366E']); e.poke(B62A8, 1, s['b62A8']); e.poke(B62A9, 1, s['b62A9'])
        e.poke(P2174, 1, s['b2174']); e.poke(P2176, 1, s['b2176'])
        e.call(0x01DC9E)
        m = m_DC9E(s)
        ok(near(e.peekf(0xFFFF20F4), m['f20F4']) and near(e.peekf(0xFFFF20FC), m['f20FC']),
           f'0x01DC9E got {e.peekf(0xFFFF20F4)} {e.peekf(0xFFFF20FC)} model {m} from {s}')
        ok(e.rec_ok(0xFFFF20F4) and e.rec_ok(0xFFFF20FC), 'records valid after')
        if 'f625C' in m:
            ok(near(e.peekf(0xFFFF625C), m['f625C']) and near(e.peekf(0xFFFF6260), m['f6260']), 'differences')
            used += 1
        ok(e.peek(0xFFFF6264, 4) == (~e.peek(0xFFFF20F4, 4)) & M32, 'complement long [6264]')
        n += 1
    print(f'   0x01DC9E: {n} random states equal to the model; {used} took the arm that uses the stored records:')
    print('   with byte [A36E] == 1, [212C] != 0, [212E] != 1, [2130] == 1, [366E] == 1, [62A8] == 1, [62A9] == 0, [2174] == 1, [2176] == 1:')
    print(f'     record [20F4] = clamp([211C] + clamp(([2150] - [2158]) * {f32(0x0C3390)}, {f32(0x0C3388)}, {f32(0x0C338C)}) + [2140] + [2104] + [20EC], '
          f'{f32(0x0C3394):.3f}, {f32(0x0C3398):.3f})')
    print('     record [20FC] the same from [2124], [2160] - [2168], [2148];  [625C] / [6260] = the two clamped differences')
    print(f'   a failed record [20F4] / [20FC] -> both = {f32(0x0C333C):.3f}; every other arm leaves out the difference term')

    # where the sampled floats and the plate input come from (scale only)
    n = 0
    for _ in range(200):
        e = Emu()
        e.rec(0x01DA36)
        for a in range(0xFFFF6228, 0xFFFF6250, 2):
            e.poke(a, 2, rnd.randrange(0x10000))
        e.poke(0xFFFF9738, 1, rnd.choice((0, 1)))
        e.call(0x01D8F4)
        ok(near(e.peekf(F6228), fl(e.peek(0xFFFF6246, 2) * f32(0x01D990))), '[6228] scale')
        n += 1
    ok(near(f32(0x01D990), 1 / 32.768), 'scale constant')
    print(f'   0x01D8F4 ({n} random states): [6228] = word [6246] * {f32(0x01D990):.8f} (= 1 / 32.768), [6246] rebuilt from words [6244] / [6238]')
    for raw0, raw2 in ((0x2000, 0x4000), (0x3555, 0x8000), (0xFFC0, 0x0000)):
        e = Emu()
        e.poke(0xFFFF4024, 2, raw0); e.poke(0xFFFF4028, 2, raw2)
        e.poke(0xFFFF8DB8, 2, 0xFFFF); e.poke(0xFFFF8DBA, 2, 0xFFFF)       # range words: raw < [8DB8 + 2i] and raw >= [8DBC + 2i]
        e.call(0x00D658)
        v0 = f32(0x0C00DC) + f32(0x0C00D4) * raw0 * f32(0x00D76C)
        v1 = f32(0x0C00E0) + f32(0x0C00D8) * raw2 * f32(0x00D76C)
        ok(abs(e.peekf(0xFFFF44B4) - v0) < 1e-3 and abs(e.peekf(0xFFFF44B8) - v1) < 1e-3, f'[44B4] {e.peekf(0xFFFF44B4)} {v0}')
    print(f'   0x00D658: [44B4] = {f32(0x0C00DC)} + {f32(0x0C00D4)} * (word [44BC] * {f32(0x00D76C):.4e}), [44BC] the accepted copy of converter word [4024];')
    print(f'   [44B8] = {f32(0x0C00E0)} + {f32(0x0C00D8)} * (word [44BE] * {f32(0x00D76C):.4e}) from converter word [4028]')

    # 0x0BC468, arm r4 = 0: [8550]
    d = defs.load()
    names = ('Target Throttle Plate Position Cruise (Requested Torque Ratio)',
             'Target Throttle Plate Position Non-Cruise (Requested Torque Ratio)',
             'Target Throttle Plate Position Maximum (Requested Torque Ratio)',
             'Requested Torque Base (RPM)')
    recs = (0x0AF22C, 0x0AF248, 0x0AF264, 0x0AF144)
    for nm, rec in zip(names, recs):
        t = d.get(nm)
        ptrs = [u32(rec + 4 * i) for i in range(1, 4)]
        ok(t.address in ptrs, f'{nm}: data 0x{t.address:06X} not in record 0x{rec:06X} {[hex(x) for x in ptrs]}')
    print('   records 0x0AF22C / 0x0AF248 / 0x0AF264 / 0x0AF144 point at the data of the definitions')
    for nm in names:
        print(f'     "{nm}"')

    def lk2(rec, x, y):
        em = Emu()
        em.call(0x0BE8E4, regs={4: rec}, fregs={4: x, 5: y})
        return em.fr(0)

    def lk1(rec, x):
        em = Emu()
        em.call(0x0BE830, regs={4: rec}, fregs={4: x})
        return em.fr(0)

    # the records carry their own scale (float at +20): the stored unit is not the definition's display unit
    k_rom = f32(0x0AF22C + 20)
    t0 = d.get(names[0])
    k_def = t0.read(ROM)[3][5] / u16(t0.address + 2 * (3 * 16 + 5))
    ok(near(f32(0x0AF248 + 20), k_rom) and near(f32(0x0AF264 + 20), k_rom), 'one scale for the three records')
    for nm, rec in zip(names[:3], recs[:3]):
        t = d.get(nm)
        v = t.read(ROM)
        ax = {a.type: a for a in t.axes}
        xs = struct.unpack('>16f', ROM[ax['X Axis'].address:ax['X Axis'].address + 64])
        ys = struct.unpack('>16f', ROM[ax['Y Axis'].address:ax['Y Axis'].address + 64])
        for j in (0, 1, 7, 15):
            for i in (0, 1, 8, 15):
                got = lk2(rec, xs[i], ys[j])
                ok(abs(got - v[j][i] * k_rom / k_def) < 2e-3, f'{nm} node ({i},{j}): {got} vs {v[j][i]}')
    print(f'   library lookup 0x0BE8E4 at 16 grid nodes of each = the definition cell * {k_rom / k_def:.4f} (record scale {k_rom:.9f} per count,')
    print(f'   definition scaling {k_def:.9f}): x (+4 axis, fr4) = the ratio axis, y (+8 axis, fr5) = "Engine Speed"')
    n = 0
    for _ in range(300):
        rpm = fl(rnd.uniform(600, 7000)); trq = fl(rnd.uniform(0, 330)); blend = fl(rnd.choice((0.0, 1.0, rnd.random())))
        add = fl(rnd.choice((0.0, 0.0, rnd.uniform(-2, 2))))
        e = Emu()
        e.rec(0x0717B2)
        e.pokef(0xFFFF90A8, blend); e.pokef(0xFFFF8558, trq); e.pokef(0xFFFF679C, rpm); e.pokef(0xFFFF8578, add)
        e.call(0x0BC468, regs={4: 0})
        base = lk1(0x0AF144, rpm)
        ratio = fl(trq / base) if base else 0.0
        want = clamp(add + (1.0 - blend) * lk2(0x0AF22C, ratio, rpm) + blend * lk2(0x0AF248, ratio, rpm), 0.0, lk2(0x0AF264, ratio, rpm))
        got = e.peekf(0xFFFF8550)
        ok(abs(got - want) <= 1e-4 + 2e-5 * abs(want), f'[8550] {got} != {want} (rpm {rpm} trq {trq} blend {blend} add {add})')
        ok(abs(e.peekf(0xFFFF8554) - ratio) <= 1e-5 * max(1.0, abs(ratio)), 'ratio [8554]')
        n += 1
    print(f'   0x0BC468(r4 = 0), {n} random inputs: [8554] = [8558] / "Requested Torque Base (RPM)"([679C]);')
    print('   [8550] = clamp([8578] + (1 - [90A8]) * Cruise + [90A8] * Non-Cruise, 0.0, Maximum), tables read at (x = [8554], y = [679C])')
    # the additive term [8578]: 0x04FAA8 = record 0x0AF37C([8554], [679C]) * [857C]; the record's data are all zero
    dp = u32(0x0AF37C + 12)
    cells = u16(0x0AF37C) * u16(0x0AF37C + 2)
    ok(dp == 0x0FA158 and cells == 32 and not any(ROM[dp:dp + 2 * cells]), 'record 0x0AF37C data')
    ok(not any(STOCK[dp:dp + 2 * cells]) and not any(LATE[dp:dp + 2 * cells]), 'record 0x0AF37C data in the other bins')
    ok(not d.at(dp), 'no definition at 0x0FA158')
    for _ in range(100):
        e = Emu()
        e.pokef(0xFFFF8554, fl(rnd.uniform(0, 400))); e.pokef(0xFFFF679C, fl(rnd.uniform(500, 7000)))
        e.pokef(0xFFFF857C, fl(rnd.uniform(0, 3)))
        e.call(0x04FAA8)
        ok(e.peekf(0xFFFF8578) == 0.0 and e.waddrs() == set(range(0xFFFF8578, 0xFFFF857C)), '[8578]')
    print('   0x04FAA8: [8578] = record 0x0AF37C([8554], [679C]) * [857C]; the record (8 x 4 uint16 at 0x0FA158, no definition) is all')
    print('   zero in the stock bin, 20.19c and 20.19e, so [8578] = 0.0 (100 random inputs)')
    for trq in (0.0, 0.5, 5.0):
        e = Emu()
        e.rec(0x0717B2)
        e.pokef(0xFFFF8558, trq); e.pokef(0xFFFF679C, 800.0)
        e.call(0x0BC468, regs={4: 0})
        v = e.peekf(0xFFFF8550)
        e.pokef(0xFFFF8434, v)
        e.call(0x04F2CC)
        print(f'     [8558] = {trq} at [679C] = 800, [8578] = 0: [8550] = {v:.4f} -> byte [844E] = {e.peek(0xFFFF844E, 1)} (0x04F2CC on [8434] = [8550])')
        ok(e.peek(0xFFFF844E, 1) == (0 if v > 0 else 1), '[844E]')
    # the two plate tables in the three bins: where they hold 0.0
    zc = {}
    for bn, rom in (('stock', STOCK), ('20.19c', ROM), ('20.19e', LATE)):
        for nm in names[:2]:
            t = d.get(nm)
            ax = {a.type: a for a in t.axes}
            xs = struct.unpack('>16f', rom[ax['X Axis'].address:ax['X Axis'].address + 64])
            ys = struct.unpack('>16f', rom[ax['Y Axis'].address:ax['Y Axis'].address + 64])
            v = t.read(rom)
            ok(all(row[0] == 0.0 for row in v) and all(x >= 0 for row in v for x in row), f'{bn} {nm}: column 0')
            zc[(bn, nm)] = [(ys[j], round(xs[i], 4)) for j in range(16) for i in range(1, 16) if v[j][i] == 0.0]
    ok(zc[('stock', names[0])] == [(800.0, 0.05)] and all(not z for k, z in zc.items() if k != ('stock', names[0])), f'zero cells {zc}')
    ok(u16(d.get(names[0]).address + 2) != 0 and struct.unpack('>H', STOCK[d.get(names[0]).address + 2:][:2])[0] == 0, 'raw cell (800, 0.05)')
    print('   both plate tables hold 0.0 in the whole ratio-0 column in all three bins.  Outside it: no 0.0 cell in 20.19c and 20.19e;')
    print('   in the STOCK bin the Cruise table has one more, at (800 rev/min, ratio 0.05) (raw word 0 at 0x0F9006; 79 in 20.19c).')

    def lk1r(rom, rec, x):
        em = Emu(rom)
        em.call(0x0BE830, regs={4: rec}, fregs={4: x})
        return em.fr(0)
    print('   0x0BC468(r4 = 0) with [8578] = 0, per bin (ratio = [8558] / base, [90A8] = blend):')
    res = {}
    for bn, rom in (('stock', STOCK), ('20.19c', ROM), ('20.19e', LATE)):
        for rpm in (700.0, 800.0, 1000.0):
            base = lk1r(rom, 0x0AF144, rpm)
            for ratio in (0.0, 0.006, 0.03, 0.05, 0.051):
                for blend in (0.0, 0.5):
                    e = Emu(rom)
                    e.rec(0x0717B2)
                    e.pokef(0xFFFF90A8, blend); e.pokef(0xFFFF8558, fl(ratio * base)); e.pokef(0xFFFF679C, rpm)
                    e.call(0x0BC468, regs={4: 0})
                    v = e.peekf(0xFFFF8550)
                    e.pokef(0xFFFF8434, v)
                    e.call(0x04F2CC)
                    res[(bn, rpm, ratio, blend)] = (v, e.peek(0xFFFF844E, 1))
                    ok(e.peek(0xFFFF844E, 1) == (0 if v > 0 else 1), '[844E]')
        for rpm in (700.0, 800.0, 1000.0):
            print(f'     {bn:7s} {rpm:5.0f} rev/min, blend 0:   ' + '  '.join(f'ratio {r}: {res[(bn, rpm, r, 0.0)][0]:.4f}' for r in (0.0, 0.006, 0.03, 0.05, 0.051)))
        print(f'     {bn:7s}   800 rev/min, blend 0.5: ' + '  '.join(f'ratio {r}: {res[(bn, 800.0, r, 0.5)][0]:.4f}' for r in (0.0, 0.006, 0.03, 0.05, 0.051)))
    for bn in ('stock', '20.19c', '20.19e'):
        for rpm in (700.0, 800.0, 1000.0):
            for blend in (0.0, 0.5):
                ok(res[(bn, rpm, 0.0, blend)] == (0.0, 1), 'ratio 0 gives target 0.0 and [844E] = 1')
                for ratio in (0.006, 0.03, 0.05, 0.051):
                    zero = (bn == 'stock' and rpm <= 800.0 and blend == 0.0 and ratio <= 0.05)
                    ok((res[(bn, rpm, ratio, blend)][0] == 0.0) == zero, f'{bn} {rpm} {ratio} {blend}: {res[(bn, rpm, ratio, blend)]}')
    print('   -> 20.19c and 20.19e: any ratio above zero gives [8550] > 0 and byte [844E] = 0.  Stock bin: at or below 800 rev/min with')
    print('      [90A8] = 0 a ratio up to 0.05 still gives [8550] = 0.0 and [844E] = 1; above 0.05, above 800 rev/min, or with [90A8] > 0')
    print('      it is positive.')


# ------------------------------------------------------------------ M
R = lambda x: 0xFFFF0000 | x
KCB = 0xFFFF1288


def start(w366c, w2170, init844=True):
    """Kept cells as a previous run left them, volatile RAM zero; then the init pieces in ROM order:
    0x022CB6 (init call 7, through 0x02272C -> 0x022760), 0x01DA98 and 0x01EBE0 (inside 0x01D26A), 0x04F26C."""
    e = Emu()
    good_cells(e, 0)
    e.poke(P2170, 2, w2170)
    for a in (0xFFFF20F4, 0xFFFF20FC):
        e.setrec(a, 10.384)
    e.poke(P366C, 2, w366c)
    e.poke(R(0x4483), 1, 2)                      # device bit on
    e.pokef(F6228, 21.0); e.pokef(F622C, 23.0)
    e.call(0x022CB6)
    e.call(0x01DA98)
    e.call(0x01EBE0)
    if init844:
        e.call(0x04F26C)
    return e


def passes(e, npass, pre=None, mid=None):
    """One task-9 pass = the whole of 0x01D31C (call 13, all callees real), [pre] before it, then [mid] and
    0x055F62 (call 148).  Byte [844E] is whatever [pre] left: its writer 0x04F1E8 (call 147) is not run."""
    rows = []
    for p in range(1, npass + 1):
        if pre:
            pre(e, p)
        e.call(0x01D31C)
        rows.append(dict(p=p, c8=e.peek(W62C8, 2), d1=e.peek(B62D1, 1), ab=e.peek(B62A9, 1), a8=e.peek(B62A8, 1),
                         v70=e.peek(P2170, 1), ov=e.peek(R(0x6252), 1), g=e.peek(R(0x6254), 1), l58=e.peek(R(0x6258), 1),
                         z=int(e.peek(B62A8, 1) == 0 and e.peek(B62A9, 1) == 0 and e.peek(P2170, 1) == 0)))
        if mid:
            mid(e, p)
        e.call(0x055F62)
    return rows


def showm(title, rows):
    print('   ' + title)
    print('     pass      ' + ' '.join(f'{r["p"]:2d}' for r in rows))
    for k, nm in (('c8', '[62C8]'), ('d1', '[62D1]'), ('ab', '[62A9]'), ('a8', '[62A8]'), ('v70', '[2170]'), ('z', 'all zero'),
                  ('l58', '[6258]'), ('ov', '[6252]'), ('g', '[6254]')):
        print(f'     {nm:9s} ' + ' '.join(f'{r[k]:2d}' for r in rows))


def zp(rows): return [r['p'] for r in rows if r['z']]


def pass_M():
    print('M. the bound and the override bit (whole 0x01D31C real; [44B4] = 0 so the plate [62DC] stays 0; [844E] = 1 unless stated)')
    # the init 0x01DA98: exact write set
    e = Emu()
    e.call(0x01DA98)
    ok(e.written() == {R(0x6250): 0, R(0x6251): 3, R(0x6252): 1, R(0x6253): 1, R(0x6254): 1, R(0x6255): 1, R(0x6259): 1}, f'0x01DA98 {e.written()}')
    e = Emu()
    e.call(0x04F26C)
    ok(e.peek(R(0x844E), 1) == 1, '0x04F26C')
    print('   0x01DA98 (init, every start): bytes [6252] = [6253] = [6254] = [6255] = [6259] = 1, word [6250] = 3 -- nothing else, no condition.')
    print('   0x04F26C (init): byte [844E] = 1.')
    r = passes(start(0x01FE, 0x01FE), 14)
    showm('(a) normal start: word [366C] = 0x01FE, kept word [2170] = 0x01FE; no torque request:', r)
    ok(zp(r) == list(range(1, 9)) and all(x['ov'] == 1 and x['g'] == 1 for x in r), '(a)')
    print('       -> all zero in passes 1..8; [6252] = [6254] = 1 in ALL 14 passes: after pass 8 nothing forces the bit, but nothing has')
    print('          cleared it either ([844E] == 0 not seen, no fall of [6256])')
    r = passes(start(0x00FF, 0x01FE), 12)
    ok(zp(r) == [] and all(x['ov'] == 1 and x['g'] == 1 for x in r), '(b)')
    r2 = passes(start(0x00FF, 0x01FE), 8, pre=lambda e, p: e.poke(R(0x844E), 1, 0 if p == 4 else 1))
    showm('(b) restart that kept byte [2170] = 1 (word [366C] = 0x00FF); byte [844E] == 0 before pass 4 only:', r2)
    ok(zp(r2) == [] and [x['ov'] for x in r2] == [1, 1, 1, 0, 0, 0, 0, 0], '(b2)')
    print('       -> no all-zero pass at all, yet [6252] = 1 (from the init) until the first pass that sees [844E] == 0; with [844E]')
    print('          held at 1 it is still 1 after 12 passes')
    for w in (0x00FF, 0x41BE):
        r = passes(start(w, 0x00FF), 12)
        ok(zp(r) == list(range(1, 9)) and r[8]['a8'] == 1, f'(c) {w:04X}')
    print('   (c) init with word [366C] = 0x00FF or 0x41BE (byte != 1) over a kept word [2170] = 0x00FF: 0x01EBE0 stores nothing, the pair')
    print('       is already 0 -> the same all-zero passes 1..8 and the store in pass 9')
    # a kept block whose cells fail the check in pass 1
    e = start(0x41BE, 0x00FF)
    rnd = random.Random(23)
    for a in range(0xFFFF2150, 0xFFFF217A):
        e.poke(a, 1, rnd.randrange(256))
    r = passes(e, 12)
    ok(r[0]['d1'] == 1 and zp(r) == list(range(1, 9)) and r[8]['a8'] == 1, f'(c2) {zp(r)}')
    print('       the same with the nine stored cells filled at random: [62D1] = 1 in pass 1 (cells rewritten in that pass), all zero in')
    print('       passes 1..8, store in pass 9')
    r = passes(start(0x01FE, 0x01FE), 12, pre=lambda e, p: e.poke(R(0x844E), 1, 0 if p == 5 else 1))
    showm('(d) normal start, byte [844E] == 0 before pass 5 only (inside the window):', r)
    ok(zp(r) == list(range(1, 9)) and [x['ov'] for x in r] == [1] * 8 + [0] * 4 and r[3]['l58'] == 0 and r[4]['l58'] == 1, '(d)')
    print('       -> [6258] is latched in pass 5 although the three bytes are all zero; [6252] falls in pass 9, the first pass in')
    print('          which they are not')
    r = passes(start(0x01FE, 0x01FE, init844=False), 12)
    ok([x['ov'] for x in r] == [1] * 8 + [0] * 4 and r[0]['l58'] == 1, '(d2)')
    print('       without 0x04F26C (byte [844E] = 0 from the zero fill): [6258] = 1 in pass 1 and [6252] falls in pass 9 with no')
    print('       request at all -- the init store of [844E] = 1 is what keeps the bit on until a torque request')

    def dmg(cells):
        def pre(e, p):
            if p in cells:
                e.poke(R2160 + 4, 2, 0x1234); e.poke(R2160 + 6, 2, 0x4321)
        return pre
    r = passes(start(0x01FE, 0x01FE), 14, pre=dmg((9,)))
    showm('(e) normal start, record [2160] damaged before pass 9:', r)
    ok(zp(r) == list(range(1, 10)) and r[8]['d1'] == 1 and r[9]['a8'] == 1, '(e)')
    r = passes(start(0x01FE, 0x01FE), 16, pre=dmg((9, 10, 11)))
    ok(zp(r) == list(range(1, 12)) and r[11]['a8'] == 1, '(e2)')
    print('       -> all zero in passes 1..9, store in pass 10; damaged before passes 9, 10 and 11: all zero in passes 1..11, store in 12.')
    for cells in ((1,), (5,), (8,), (2, 4, 6, 8), (1, 2, 3, 4, 5, 6, 7, 8)):
        r = passes(start(0x01FE, 0x01FE), 12, pre=dmg(cells))
        ok(zp(r) == list(range(1, 9)) and r[8]['a8'] == 1 and [x['d1'] for x in r] == [int(p in cells) for p in range(1, 13)], f'(e) early {cells}')
    r = passes(start(0x01FE, 0x01FE), 12, pre=dmg((8, 9)))
    ok(zp(r) == list(range(1, 10)) and r[9]['a8'] == 1, '(e) 8, 9')
    print('          Damaged before pass 1, 5, 8, before 2 + 4 + 6 + 8 or before every one of passes 1..8: all zero in passes 1..8 and')
    print('          the store in pass 9 all the same.  So a failed check postpones the store only when it falls in a pass that')
    print('          would have stored (the ninth or later, pair still 0): one pass each.  In passes 1..8 it costs nothing.')

    def pre5(e, p):
        dmg((5,))(e, p)
        if p == 5:
            e.poke(B65A9, 1, 0)
        if p == 6:
            e.poke(B65A9, 1, 1)
    r = passes(start(0x01FE, 0x01FE), 20, pre=pre5)
    showm('    record [2160] damaged AND byte [65A9] = 0, both for the whole of pass 5 (0x01ED6C skips 0x01EF06 on a failed check):', r)
    ok(zp(r) == list(range(1, 14)) and all(x['ab'] == 0 for x in r) and r[13]['a8'] == 1 and r[5]['c8'] == 0, '(e) with [65A9] == 0')
    print('       -> no abort in pass 5 ([62A9] stays 0: 0x01EF06 is not called in a pass whose check failed), but 0x055F62 zeroes')
    print('          word [8C98]: the eight passes start again, all zero in passes 1..13.  No store inside a pass is needed for')
    print('          this -- only the coincidence of a failed check and [65A9] == 0 in one pass.')
    # a failed check in mid-run: a forced state only while byte [62A8] is still 0
    r = passes(start(0x01FE, 0x01FE), 16, pre=lambda e, p: (dmg((13,))(e, p), e.poke(R(0x844E), 1, 0 if p == 11 else 1)))
    ok(zp(r) == list(range(1, 9)) and r[12]['d1'] == 1 and r[12]['v70'] == 0 and r[12]['a8'] == 1 and r[12]['ov'] == 0 and
       r[13]['v70'] == 1 and [x['ov'] for x in r[10:]] == [0] * 6, f'(e3) {r[10:]}')
    print('       mid-run, after the sample ([62A8] = 1; [6252] cleared in pass 11): the same damage before pass 13 gives byte [2170] = 0')
    print('       for that pass but NOT the forced state -- [62A8] is 1, [6252] stays 0; pass 14 stores word [2170] = 0x01FE again')
    r = passes(start(0x00FF, 0x01FE), 16, pre=lambda e, p: (dmg((12,))(e, p), e.poke(R(0x844E), 1, 0 if p == 4 else 1)))
    showm('    mid-run in a run WITHOUT a sample (kept byte [2170] = 1, [62A8] = 0; [844E] == 0 before pass 4), damage before pass 12:', r[8:])
    ok(zp(r) == [12] and [x['ov'] for x in r] == [1, 1, 1] + [0] * 8 + [1] + [0] * 4 and r[12]['a8'] == 1, f'(e4) {[x["ov"] for x in r]}')
    print('       -> pass 12 is all-zero: [6252] is forced back to 1 for that one pass; pass 13 samples at once (word [8C98] >= 8) and,')
    print('          [6258] being latched, clears [6252] again')

    def mid6(e, p):
        if p == 6:
            e.poke(B65A9, 1, 0)

    def pre7(e, p):
        if p == 7:
            e.poke(B65A9, 1, 1)
    r = passes(start(0x01FE, 0x01FE), 20, pre=pre7, mid=mid6)
    showm('(f) WHAT-IF: byte [65A9] = 0 between call 13 and call 148 of pass 6 only (back at 1 before pass 7):', r)
    ok(zp(r) == list(range(1, 15)) and all(x['ab'] == 0 for x in r) and r[14]['a8'] == 1, '(f)')
    r = passes(start(0x01FE, 0x01FE), 30, pre=lambda e, p: e.poke(B65A9, 1, 1) if (p % 6 == 1 and p > 1) else None,
               mid=lambda e, p: e.poke(B65A9, 1, 0) if p % 6 == 0 else None)
    ok(zp(r) == list(range(1, 31)), '(f2)')
    print('       -> 0x055F62 zeroes word [8C98], 0x01EF06 never sees the 0: no abort, the 8-pass count starts again, all zero in passes')
    print('          1..14; repeated every 6th pass, all 30 passes are all-zero.  This needs a store into [65A9] INSIDE a task-9 pass.')

    def pre6(e, p):
        if p == 6:
            e.poke(B65A9, 1, 0)
        if p == 7:
            e.poke(B65A9, 1, 1)
    r = passes(start(0x01FE, 0x01FE), 14, pre=pre6)
    showm('    contrast: byte [65A9] = 0 for the WHOLE of pass 6 (a change between passes), 1 again from pass 7:', r)
    ok(zp(r) == list(range(1, 6)) and r[5]['ab'] == 1 and r[5]['v70'] == 1 and all(x['a8'] == 0 for x in r), 'contrast')
    print('       -> pass 6: [62A9] = 1 and byte [2170] = 1 (0x01EF06); the window is over, no sample is stored in this run')
    # the kernel queue for two ids of one index: the only writer found for [65A9] runs in task 8, index 2 like task 9
    e = Emu()
    e.poke(KCB + 1, 1, 0)
    e.call(0x0031B0, regs={4: KCB})
    ok(e.peek(KCB, 1) == 0xFF and e.peek(KCB + 6, 2) == 0xFFFF, '0x0031B0')
    out = []
    for tid, idx in ((9, 2), (8, 2), (7, 3)):
        e.call(0x003206, regs={4: KCB, 5: tid, 6: idx})
        out.append((e.R[0], e.peek(KCB, 1), e.peek(KCB + 6, 2)))
    ok(out == [(1, 2, 9), (0, 2, 9), (1, 3, 7)], f'0x003206 {out}')
    print('   (g) kernel queue 0x003206 after 0x0031B0: (id 9, index 2) -> r0 = 1, top index 2, next id 9; then (id 8, index 2) -> r0 = 0,')
    print('       next id still 9 (003216 bf: the ring is not empty, the id is appended behind 9 and the index compare 003244 is not')
    print('       even reached); then (id 7, index 3) -> r0 = 1, next id 7.  So queuing task 8 while task 9 is ready or running marks')
    print('       no switch; a higher index does.')


PASSES = dict(A=pass_A, B=pass_B, C=pass_C, D=pass_D, E=pass_E, F=pass_F, G=pass_G, H=pass_H, I=pass_I, J=pass_J,
              K=pass_K, L=pass_L, M=pass_M)


def main():
    sel = [a.upper() for a in sys.argv[1:]] or list(PASSES)
    for k in sel:
        PASSES[k]()
    print(f'OK  {CHECKS} checks, passes {" ".join(sel)}')


if __name__ == '__main__':
    main()
