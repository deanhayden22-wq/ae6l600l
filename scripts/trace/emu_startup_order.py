#!/usr/bin/env python3
"""Start-up order: can task function 0x04AA58 (and 0x0410D4) run before the init routine 0x047C40 has
set byte 0xFFFF69E6?  Emulation and byte checks for disassembly/analysis/startup_order_trace.txt.

    python3 scripts/trace/emu_startup_order.py        # prints every case, asserts, exits 0  (about a minute)
    python3 scripts/trace/emu_startup_order.py --quick   # the same without pass J (a few seconds)

Self-contained: needs only scripts/sh2e_emu.py, scripts/sh2e_disasm.py and the reference bin
(passes A2, I and J also read disassembly/maps/function_census.json for caller / callee lists and entry
addresses; they are skipped with a note when that file is absent).  Deterministic.

The stock emulator raises on `ldc Rn,sr` and `rte` and reports a fixed interrupt mask.  Class SREmu adds
an I3..I0 field, `ldc Rn,sr`, `ldc.l @Rn+,sr`, `rte`, and on-chip register space (>= 0xFFFFC000): reads
give 0 (or a value set with mmio()), writes are logged.  INTERRUPT ACCEPTANCE IS NOT EMULATED: irq() builds
the exception frame by hand (SR then PC pushed, I := the level) and enters the vector's stub, whatever the
mask is.  The passes that do so say whether the chip could accept that request at that point.

Passes
  A  ROM facts: task records, autostart list, event tables, vector stubs, literal / branch references;
     A2 the event id posted at every call site of 0x00FDB4 and the task id at every call site of 0x002EDC
  B  task 10 (0x00DF14) run with every callee stubbed: the call order, r4 and the SR mask at each call
  C  0x047C40 run with every callee stubbed (0x026634 real): call order on the gate == 0 path, other paths;
     the call order of 0x049CF0, 0x04AA58 and 0x040918; 0x010198 (event 17 -> 0x048732)
  D  the real kernel: kernel start -> first task entry; event posts and interrupt entries while task 10
     runs; task 10's termination and the dispatch order; a control case where the same post DOES switch;
     D6 a refused activation loses its argument (real wrappers, FIFOs and task entries)
  E  the tick chain 0x010D10 and task 12's body 0x010D58: which task / handler runs on which tick
  F  the position routine 0x00773A (events 13 / 14 / 23): all states, catch-up, resync, first sync; the
     sync-lost routine 0x007716, task 10's call 31 (0x007034), 0x0075DE; the argument FIFO, task 6's entry
  G  the latch: the first 0x040918 call on reset-zero RAM after six different histories; the accumulator 0x0204F8
  H  the priority-word and tick-timer writes: 0x00AE1C, 0x00AE50, 0x00AE70, 0x010C9C, 0x010CC0, 0x00F518
  I  static closure of what task 10 calls before 0x026634: the census callee lists, and the same with the
     tail-`bra` edges those lists omit (found here by a walk of each function's own bytes); a lower bound
  J  task 10 run FOR REAL from the kernel start to its jump to 0x0035A4 (every callee executed; register
     waits released by inverting the register a wait loop re-reads): writes to 0xFFFF69E4..69E7, the mask,
     every kernel-service call.  One input state per run -- evidence, not a proof over all states
  Z  the decoded code and tables are byte-identical in every 1 MB image under rom/
"""
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, '..', '..'))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E  # noqa: E402

ROM_PATH = os.path.join(REPO, 'rom', 'AE5L600L 20g rev 20.19c.bin')
ROM_MD5 = '92cae8275cd4f9b473a3a9e36efe6449'
CENSUS = os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')
M32 = 0xFFFFFFFF
MAGIC = E.RETURN_MAGIC

KCB = 0xFFFF1288
VBR = 0x000FFC50
TASKS = 0x003F84
FAKE_PC = 0x000FE000            # erased ROM; used only as the "interrupted PC" stop address
CHECKS = [0]


def ok(cond, msg):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError(msg)


def u32(rom, a):
    return struct.unpack_from('>I', rom, a)[0]


def u16(rom, a):
    return struct.unpack_from('>H', rom, a)[0]


class SREmu(E.Emu):
    """sh2e_emu.Emu + interrupt-mask field, `ldc Rn,sr`, `rte`, tolerant on-chip register space."""

    def __init__(self, rom):
        super().__init__(rom)
        self.imask = 0
        self.sr_log = []
        self.pwrites = []
        self.preads = []

    def sr(self):
        return self.T | (self.S << 1) | (self.imask << 4) | (self.Q << 8) | (self.M << 9)

    def set_sr(self, v):
        v &= 0x3F3
        self.T, self.S = v & 1, (v >> 1) & 1
        self.imask = (v >> 4) & 15
        self.Q, self.M = (v >> 8) & 1, (v >> 9) & 1

    def _exec(self, w, pc, slot, R, n, m, d4, d8, op):
        if (w & 0xF0FF) == 0x400E:                # ldc Rn,sr
            self.set_sr(R[n])
            self.sr_log.append((pc, self.sr()))
            return 'ldc'
        if (w & 0xF0FF) == 0x4007:                # ldc.l @Rn+,sr
            v = self.read(R[n], 4)
            R[n] = (R[n] + 4) & M32
            self.set_sr(v)
            self.sr_log.append((pc, self.sr()))
            return 'ldc.l'
        if w == 0x002B:                           # rte
            newpc = self.read(R[15], 4)
            R[15] = (R[15] + 4) & M32
            self.set_sr(self.read(R[15], 4))
            R[15] = (R[15] + 4) & M32
            self.sr_log.append((pc, self.sr()))
            return ('rte', ('delay', newpc))
        return super()._exec(w, pc, slot, R, n, m, d4, d8, op)

    def read(self, a, n):
        a &= M32
        if a >= 0xFFFFC000:
            self.preads.append((self.pc, a, n))
            return self.mmios.get(a, 0) & ((1 << (8 * n)) - 1)
        return super().read(a, n)

    def write(self, a, n, v):
        a &= M32
        if a >= 0xFFFFC000:
            v &= (1 << (8 * n)) - 1
            self.pwrites.append((self.pc, a, n, v))
            self.mmios[a] = v
            return None
        return super().write(a, n, v)


def run(emu, pc, stop_at, max_steps=3_000_000):
    """Run from pc with the registers as they are, until a pc in stop_at."""
    emu.pc = pc
    n = 0
    while True:
        if emu.pc in stop_at:
            return emu.pc
        if emu.pc in emu.stubs:
            r0, fr0, fn = emu.stubs[emu.pc]
            if fn:
                fn(emu)
            if r0 is not None:
                emu.R[0] = r0 & M32
            emu.pc = emu.pr
            continue
        n += 1
        if n > max_steps:
            raise AssertionError(f'step limit at {emu.pc:06X}')
        emu.step()


def run_stub_all(emu, entry, lo, hi, real=(), stop_at=(), r0_for=None, regs=None):
    """Run the function [lo, hi) from entry.  Every transfer out of [lo, hi) is logged as
    (site, target, SR, r4, r5); a target in `real` is executed, any other returns at once with
    r0 = r0_for.get(target, r0 unchanged).  Stops at the return (PR magic) or at a pc in stop_at."""
    r0_for = r0_for or {}
    for k, v in (regs or {}).items():
        emu.R[k] = v & M32
    emu.R[15] = E.STACK_TOP
    emu.pr = MAGIC
    emu.pc = entry
    calls = []
    n = 0
    while True:
        pc = emu.pc
        if pc == MAGIC:
            return 'return', calls
        if pc in stop_at:
            calls.append((None, pc, emu.sr(), emu.R[4], emu.R[5]))
            return pc, calls
        if not (lo <= pc < hi):
            calls.append((emu.pr - 4 if emu.pr != MAGIC else None, pc, emu.sr(), emu.R[4], emu.R[5]))
            if pc in real:
                ret = emu.pr
                guard = 0
                while emu.pc != ret:
                    emu.step()
                    guard += 1
                    ok(guard < 100000, 'real callee did not return')
            else:
                v = r0_for.get(pc)
                if callable(v):
                    v = v(emu)
                if v is not None:
                    emu.R[0] = v & M32
                emu.pc = emu.pr
            continue
        n += 1
        ok(n < 200000, f'step limit in {entry:06X} at {pc:06X}')
        emu.step()


def load_rom():
    with open(ROM_PATH, 'rb') as fh:
        rom = fh.read()
    ok(hashlib.md5(rom).hexdigest() == ROM_MD5, 'reference bin md5')
    return rom


def find_long(rom, v):
    b = struct.pack('>I', v)
    out, i = [], rom.find(b)
    while i != -1:
        if i % 2 == 0:
            out.append(i)
        i = rom.find(b, i + 1)
    return out


def branch_sites(rom, target):
    """Every even address whose word, read as bsr / bra, reaches target (data included: an upper bound)."""
    out = []
    for a in range(max(0, target - 4100) & ~1, min(len(rom) - 2, target + 4100), 2):
        w = u16(rom, a)
        if (w >> 12) in (0xA, 0xB):
            d = w & 0xFFF
            if d & 0x800:
                d -= 0x1000
            if a + 4 + 2 * d == target:
                out.append(a)
    return out


# ------------------------------------------------------------------ pass A
ENTRY = {}        # task entry address -> id
INDEX = {}        # id -> ready index
BUDGET = {}       # id -> ROM record byte +12
EVT = [0x00FE5C, 0x00FE8E, 0x00FEEC, 0x00FF1E, 0x00FF50, 0x00E52E, 0x00E534, 0x00E54E,
       0x00E55C, 0x00E576, 0x00E590, 0x00E596, 0x00E59C, 0x00FF82, 0x00FFBE]


def pass_a(rom):
    print('== A  ROM facts ==')
    print('   ROM task records at 0x003F84 + 16 * id:  id  index(+2)  RAM record(+4)  entry(+8)  budget(+12)')
    want_entry = [0x00E1B0, 0x00DD52, 0x00DDAC, 0x00DE38, 0x00DE92, 0x00E486, 0x00E4BA, 0x00E2FC,
                  0x00E3B2, 0x00E448, 0x00DF14, 0x00E3E4, 0x00E4E6]
    want_index = [0, 4, 3, 2, 1, 4, 2, 3, 2, 2, 4, 2, 1]
    want_budget = [1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 2, 2]
    ok(u16(rom, 0x003F48) == 13, 'task count word 0x003F48')
    for i in range(13):
        a = TASKS + 16 * i
        ENTRY[u32(rom, a + 8)] = i
        INDEX[i] = rom[a + 2]
        BUDGET[i] = rom[a + 12]
        print(f'      {i:2d}     {rom[a + 2]}       0x{u32(rom, a + 4):08X}   0x{u32(rom, a + 8):06X}      {rom[a + 12]}')
        ok(u32(rom, a + 8) == want_entry[i] and rom[a + 2] == want_index[i] and rom[a + 12] == want_budget[i]
           and u32(rom, a + 4) == 0xFFFF11C8 + 8 * i and rom[a] == 4 and rom[a + 1] == 0, f'ROM record {i}')
    ok(max(INDEX.values()) == 4 and rom[0x004054] == 4, 'top ready index is 4')
    ok([i for i in INDEX if INDEX[i] == 4] == [1, 5, 10], 'ids with index 4')
    ok(u16(rom, 0x00408C) == 2 and u32(rom, 0x004088) == 0x004084 and u16(rom, 0x004084) == 0
       and u16(rom, 0x004086) == 10 and u16(rom, 0x00408E) == 0, 'autostart list {0, 10}')
    print('   autostart list 0x004084 = {0, 10} (count word 0x00408C = 2)')
    ok([u32(rom, 0x011BD4 + 4 * i) for i in range(15)] == EVT, 'event table 0x011BD4')
    ok(find_long(rom, 0x00011BD4) == [0x00FEC4], 'the table base 0x011BD4 is referenced only by the pool of 0x00FDB4')
    print('   event table 0x011BD4 (ids 0..14):', ' '.join(f'{v:06X}' for v in EVT))
    rows = [(u16(rom, 0x011C10 + 8 * i), u16(rom, 0x011C10 + 8 * i + 2), u32(rom, 0x011C10 + 8 * i + 4)) for i in range(5)]
    ok(rows == [(0xFFFF, 1, 0x00E4FE), (0xFFFF, 0, 0x00E502), (0xFFFF, 0, 0x00E508), (0xFFFF, 0, 0x00E50E),
                (0xFFFF, 0, 0x00E52A)], 'table 1 rows 0..4 (events 15..19)')
    ok(list(rom[0x0119B8:0x0119D0]) == [0, 255, 255, 255, 255, 255, 1, 255, 255, 255, 255, 255,
                                        2, 255, 255, 255, 255, 255, 3, 255, 255, 255, 255, 255], 'table 0x0119B8')
    print('   table 0x0119B8 (argument of event 14 by count):', rom[0x0119B8:0x0119D0].hex(' '))
    ok(list(rom[0x011CA8:0x011CAF]) == [6, 7, 8, 9, 10, 11, 12], 'event ids 0x011CA8')
    flag = [i for i in range(36) if rom[0x011969 + 2 * i] & 0x80]
    ok(flag == list(range(0, 36, 3)), 'bit 7 of byte [0x011969 + 2i] for i = 0, 3, .., 33')
    print('   byte [0x011969 + 2*i] has bit 7 set for i =', flag)
    # vectors
    stubs = {v: u32(rom, VBR + 4 * v) for v in (178, 192, 224, 184, 186)}
    ok(stubs[178] == 0x00282C and u32(rom, 0x00282C + 16) == 0x00F320, 'vector 178 -> stub 0x00282C -> 0x00F320')
    ok(stubs[192] == 0x00288C and u32(rom, 0x00288C + 16) == 0x00F518, 'vector 192 -> stub 0x00288C -> 0x00F518')
    ok(stubs[224] == 0x00F6E6 and stubs[184] == 0x00F3F2 and stubs[186] == 0x00F460, 'vectors 224 / 184 / 186 direct')
    direct = [v for v in range(64, 232) if u32(rom, VBR + 4 * v) not in (0x00E852,)
              and not (0x00207C <= u32(rom, VBR + 4 * v) < 0x002B8C)]
    ok(direct == [184, 186, 224], 'the only vectors 64..231 that bypass the kernel stubs')
    print('   vector 178 -> stub 0x00282C -> handler 0x00F320;  vector 192 -> stub 0x00288C -> handler 0x00F518;')
    print('   vectors that do not go through a kernel stub (64..231):', direct, '-> 0x00F3F2, 0x00F460, 0x00F6E6')
    # unique references
    uniq = {0x04AA58: [0x00E62C], 0x00E4BA: [0x003FEC], 0x040918: [0x04ADC4], 0x0410D4: [], 0x047C40: [0x00E180],
            0x026634: [0x048048], 0x026642: [0x04A0A4], 0x026698: [], 0x049CF0: [0x00E670], 0x00DF14: [0x00402C],
            0x010CC0: [0x00E1A0], 0x00AE70: [0x00E184], 0x010C9C: [0x00E034], 0x00E54E: [0x011BF0],
            0x00FFBE: [0x011C0C], 0x00FF82: [0x011C08], 0x010D10: [0x00F65C], 0x00F518: [0x00289C],
            0x00F320: [0x00283C], 0x04907C: [0x00E600], 0x04A03E: [0x00E680], 0x04A94C: [0x00E628],
            0x00E448: [0x00401C], 0x00E486: [0x003FDC], 0x00E4E6: [0x00404C], 0x010D58: [0x00E63C]}
    for v, want in uniq.items():
        got = find_long(rom, v)
        ok(got == want, f'literal references to {v:06X}: {[hex(x) for x in got]}')
    ok(branch_sites(rom, 0x04AA58) == [] and branch_sites(rom, 0x00E4BA) == [], 'no bsr / bra word reaches 0x04AA58 / 0x00E4BA')
    ok(branch_sites(rom, 0x040918) == [] and branch_sites(rom, 0x0410D4) == [0x040926], 'branches to 0x040918 / 0x0410D4')
    ok(branch_sites(rom, 0x026698) == [0x026648] and branch_sites(rom, 0x00773A) == [0x0073E8]
       and branch_sites(rom, 0x0071A8) == [0x007870], 'branches to 0x026698 / 0x00773A / 0x0071A8')
    # 0x048732 has TWO references in the image: the conditional bsr in 0x047C40 and the handler of event 17
    ok(find_long(rom, 0x00048732) == [0x00E644] and branch_sites(rom, 0x048732) == [0x047DA6], 'references to 0x048732')
    ok(u16(rom, 0x00E508) == 0xD34E and ((0x00E508 + 4) & ~3) + 0x4E * 4 == 0x00E644 and u16(rom, 0x00E50A) == 0x432B
       and rows[2][2] == 0x00E508, 'event 17 = row 2 of 0x011C10 = 0x00E508: mov.l @(0x00E644),r3 / jmp @r3 -> 0x048732')
    print('   0x048732: bsr at 0x047DA6 (in 0x047C40) AND long 0x00E644, loaded at 0x00E508 / jmp 0x00E50A = the handler of event 17')
    # the position-chain routines: every bsr / bra word that reaches them (no literal of any of them exists)
    ok(branch_sites(rom, 0x00718A) == [0x007732, 0x007782] and find_long(rom, 0x0000718A) == [], 'two ways into 0x00718A')
    ok(u16(rom, 0x007732) == 0xAD2A and u16(rom, 0x007782) == 0xBD02, '0x007732 bra 0x00718A (in 0x007716); 0x007782 bsr 0x00718A (in 0x00773A)')
    ok(branch_sites(rom, 0x007716) == [0x007076, 0x0072E2] and find_long(rom, 0x00007716) == [], 'callers of 0x007716')
    ok(branch_sites(rom, 0x0075DE) == [0x007390, 0x0073A0] and branch_sites(rom, 0x007886) == [0x007602], '0x0075DE / 0x007886')
    ok(find_long(rom, 0x00007034) == [0x00E0A0] and branch_sites(rom, 0x007034) == [], '0x007034 is call 31 of task 10 only')
    print('   0x00718A (event 23): bsr 0x007782 (0x00773A, argument 1) AND tail bra 0x007732 (0x007716, argument 0);')
    print('   0x007716: bsr 0x007076 (0x007034 = call 31 of task 10) and bsr 0x0072E2 (0x0072A2)')
    # queued-request rows: event 23 = row 8 of 0x011C10 is NOT a direct call -- it is handed to 0x00F870 (queue 0 -> worker id 1)
    ok((u16(rom, 0x011C10 + 64), u16(rom, 0x011C10 + 66), u32(rom, 0x011C10 + 68)) == (0x0000, 1, 0x00E5BC)
       and [u16(rom, 0x011BA4 + 8 * n + 4) for n in range(4)] == [1, 2, 3, 4], 'event 23 -> queue 0 -> worker task 1, function 0x00E5BC')
    # the kernel hook pointer is null in ROM, and every call of 0x00300E is guarded by a test of it
    ok(u32(rom, 0x003F2C) == 0 and find_long(rom, 0x0000300E) == [0x002CE4, 0x002ED4, 0x002F98, 0x0035EC, 0x0036BC], 'hook pointer / 0x00300E')
    for site in (0x002CBC, 0x002E4E, 0x002E96, 0x002F40, 0x0035B6, 0x003690):
        t = u16(rom, site - 4)
        ok(u16(rom, site - 2) == 0x8902 and (t & 0xF00F) == 0x2008 and ((t >> 8) & 15) == ((t >> 4) & 15),
           f'0x00300E call at {site:06X} is skipped by tst Rn,Rn / bt when the hook long is 0')
    ok([u32(rom, 0x004090 + 4 * i) for i in range(4)] == [0x0000379C, 0x000037F0, 0x000037A0, 0x000037F4], 'resume table 0x004090')
    print('   kernel hook long [0x003F2C] = 0x00000000: the six calls of 0x00300E (each behind tst / bt on that long) are never made')
    print('   one literal each: 0x04AA58 @0x00E62C, 0x00E4BA @0x003FEC (ROM record 6), 0x040918 @0x04ADC4, 0x047C40 @0x00E180,')
    print('   0x026634 @0x048048, 0x026642 @0x04A0A4, 0x049CF0 @0x00E670; no bsr / bra word in the image reaches 0x04AA58,')
    print('   0x00E4BA or 0x040918; 0x0410D4 only from 0x040926, 0x026698 only from 0x026648, 0x00773A only from 0x0073E8')


def pass_a2(rom):
    print('== A2 event ids at every call site of 0x00FDB4 (census callers; mov #imm,r4 within 6 instructions of the call) ==')
    if not os.path.exists(CENSUS):
        print('   SKIPPED: disassembly/maps/function_census.json not found')
        return
    import sh2e_disasm as D
    fs = [json.loads(l.rstrip().rstrip(',')) for l in open(CENSUS) if l.startswith('{"entry"')]
    callers = sorted(int(f['entry'], 16) for f in fs if '0x00FDB4' in f['callees'])
    ok(callers == [0x006316, 0x00632C, 0x007160, 0x00718A, 0x0071A8, 0x00773A, 0x007F44, 0x00BC8C, 0x00D940, 0x00FACA,
                   0x010124, 0x010198, 0x010D10, 0x010D58, 0x010E12, 0x010F4C], 'census callers of 0x00FDB4')
    ok(find_long(rom, 0x0000FDB4) == [0x00636C, 0x0071C8, 0x0077DC, 0x007FD4, 0x00BE48, 0x00DBA4, 0x00FD04, 0x010234,
                                      0x010DE0, 0x010F48, 0x011068], 'the 11 pool longs holding 0x0000FDB4, each in a census caller')
    ok(branch_sites(rom, 0x00FDB4) == [], 'no bsr / bra word reaches 0x00FDB4')
    by = {int(f['entry'], 16): f for f in fs}
    got = {}
    for c in callers:
        ins = [(pc, w) for pc, w, t, _ in D.disasm(rom, c, int(by[c]['end'], 16))]
        reg = {}
        for i, (pc, w) in enumerate(ins):
            if (w >> 12) == 0xD:
                reg[(w >> 8) & 15] = u32(rom, ((pc + 4) & ~3) + (w & 0xFF) * 4)
            if (w & 0xF0FF) in (0x400B, 0x402B) and reg.get((w >> 8) & 15) == 0x00FDB4:
                got[pc] = sorted({w2 & 0xFF for pc2, w2 in ins[max(0, i - 6):i + 2] if (w2 & 0xFF00) == 0xE400})
    want = {0x00631A: [29], 0x006330: [28], 0x007178: [22], 0x0071A4: [23], 0x0071BA: [14], 0x0077FE: [13], 0x00784C: [13],
            0x007F58: [27], 0x00BDF2: [25, 26], 0x00DACC: [24], 0x00FB00: [19], 0x010148: [16], 0x01018E: [18], 0x0101AA: [17],
            0x010D1A: [], 0x010D34: [1], 0x010D46: [3], 0x010D4C: [3, 4], 0x010D66: [5], 0x010D96: [15], 0x010D9E: [15],
            0x010EF2: [], 0x011024: []}
    ok(got == want, f'event ids by site: {got}')
    ok(u16(rom, 0x010D1C) == 0x6453 and u16(rom, 0x010D12) == 0xE500, '0x010D1A: r4 = r5 = 0 (event 0)')
    ok(u16(rom, 0x010D4E) == 0xE404 and u16(rom, 0x010D9C) == 0x64D0, '0x010D4C posts 4; 0x010D9E posts byte [r13] (table 0x011CA8 = 6..12)')
    # the activation service 0x002EDC: three pool longs, eight calling functions, the id at each wrapper site
    ok(find_long(rom, 0x00002EDC) == [0x00F96C, 0x00FEDC, 0x00FFEC] and branch_sites(rom, 0x002EDC) == [], 'references to 0x002EDC')
    ok(sorted(f['entry'] for f in fs if '0x002EDC' in f['callees']) ==
       ['0x00F870', '0x00FE5C', '0x00FE8E', '0x00FEEC', '0x00FF1E', '0x00FF50', '0x00FF82', '0x00FFBE'], 'callers of 0x002EDC')
    ids = [(site, u16(rom, site + 2) & 0xFF) for site in (0x00FE6C, 0x00FE9E, 0x00FEFC, 0x00FF2E, 0x00FF60, 0x00FF94, 0x00FFD0)
           if u16(rom, site) == 0x430B and (u16(rom, site + 2) & 0xFF00) == 0xE400]
    ok([i for s_, i in ids] == [7, 8, 11, 9, 12, 5, 6], f'0x002EDC ids at the seven wrapper sites: {ids}')
    print('   0x002EDC(id) call sites: 0x00FE6C 7 | 0x00FE9E 8 | 0x00FEFC 11 | 0x00FF2E 9 | 0x00FF60 12 | 0x00FF94 5 | 0x00FFD0 6;')
    print('   the eighth caller, 0x00F870, passes a queued-request worker id (1..4, revlim_freeze_gate_trace.txt)')
    print('   site -> id:  0x010D1A 0 | 0x010D34 1 | 0x010D46 3 | 0x010D4C 4 | 0x010D66 5 | 0x010D9E byte [0x011CA8 + i] = 6..12 |')
    print('                0x0077FE, 0x00784C 13 | 0x0071BA 14 | 0x010D96 15 | 0x010148 16 | 0x0101AA 17 | 0x01018E 18 | 0x00FB00 19 |')
    print('                0x007178 22 | 0x0071A4 23 | 0x00DACC 24 | 0x00BDF2 25 or 26 | 0x007F58 27 | 0x006330 28 | 0x00631A 29 |')
    print('                0x010EF2, 0x011024: id from memory, in two functions nothing reaches (revlim_freeze_gate_trace.txt)')
    print('   so: event 14 (task 6) only at 0x0071BA; event 13 (task 5) only in 0x00773A; events 0, 1, 3, 4 (tasks 7, 8, 9, 12) only in')
    print('   0x010D10; no site posts event 2 (task 11)')


# ------------------------------------------------------------------ pass B
T10_ORDER = [
    0x00AE50, 0x0100E4, 0x010C9C, 0x00FE58, 0x010962, 0x00F86C, 0x00FC7E, 0x006CD0, 0x0040D4, 0x00CF58,
    0x00C76C, 0x006624, 0x006704, 0x00CB08, 0x00C9CC, 0x005A18, 0x00E51C, 0x004A2C, 0x005978, 0x005790,
    0x005834, 0x006584, 0x00A594, 0x00C5FC, 0x00D64C, 0x00D4EC, 0x0081C0, 0x008124, 0x0056EC, 0x00ACF4,
    0x007034, 0x007D02, 0x00A660, 0x004C68, 0x00BADC, 0x00BE58, 0x00D7BC, 0x009860, 0x0083B8, 0x00C664,
    0x00D140, 0x00637C, 0x0054E4, 0x007DDA, 0x005A80, 0x007FDC, 0x00BF80, 0x04B4D8, 0x008BE4, 0x0090CC,
    0x0108DA, 0x010198, 0x047C40, 0x00AE70, 0x005598, 0x00640A, 0x00804C, 0x00C694, 0x005B0A, 0x00C148,
    0x010CC0, 0x010950, 0x0108DA, 0x00FBBA]


def pass_b(rom):
    print('== B  task 10 (0x00DF14) with every callee stubbed: order, r4, SR mask at each call ==')
    emu = SREmu(rom)
    emu.set_sr(0x000)                          # a fresh task starts with SR = 0 (pass D)
    res, calls = run_stub_all(emu, 0x00DF14, 0x00DF14, 0x00E15E, stop_at={0x0035A4})
    ok(res == 0x0035A4, 'task 10 ends by jumping to 0x0035A4')
    seq = [c[1] for c in calls[:-1]]
    ok(seq == T10_ORDER, 'task 10 call order')
    ok(emu.sr_log == [(0x00DF1E, 0x0D0), (0x00E150, 0x000)], f'task 10 writes SR twice: {emu.sr_log}')
    masks = [c[2] & 0xF0 for c in calls]
    n = len(T10_ORDER)
    ok(all(m == 0xD0 for m in masks[:n - 1]) and masks[n - 1] == 0 and masks[n] == 0, 'mask 0xD at calls 1..63, 0 at the 64th and the exit')
    k47 = seq.index(0x047C40)
    ok(k47 == 52 and seq[50] == 0x0108DA and calls[50][3] == 1 and seq[51] == 0x010198 and seq[53] == 0x00AE70
       and seq[60] == 0x010CC0 and seq[61] == 0x010950 and seq[62] == 0x0108DA and calls[62][3] == 2
       and seq[63] == 0x00FBBA and calls[63][3] == 1, 'positions round 0x047C40')
    ok(seq.index(0x010C9C) == 2 and seq.index(0x00AE50) == 0 and seq.index(0x0100E4) == 1 and seq.index(0x00E51C) == 16, 'early positions')
    for i, c in enumerate(calls):
        note = {0x00AE50: 'IPRL bits 7..4 := 14', 0x0100E4: 'bytes 5B8D / 5B8C / 5B8B / 5B88 := 0',
                0x010C9C: 'CMT channel 1 stopped and configured', 0x00E51C: '-> 0x010124 (events 16 / 18), then 0x047B66',
                0x010198: 'event 17 when byte 5B8D == 1', 0x047C40: 'THE INIT ROUTINE (sets byte 69E6 on the gate == 0 path)',
                0x00AE70: 'timer flags cleared, IPRA..IPRL written', 0x010CC0: 'CMT channel 1 STARTED',
                0x010950: 'TCSR written with TME cleared', 0x00FBBA: 'byte 5B6C := r4',
                0x0035A4: 'TERMINATE (tail jump)'}.get(c[1], '')
        if note:
            site = f'{c[0]:06X}' if c[0] is not None else '00E15A'
            print(f'      call {i + 1:2d} at {site}: 0x{c[1]:06X}  r4 = {c[3] & 0xFF:3d}  SR mask = {(c[2] >> 4) & 15:2d}  {note}')
    print(f'   {n} calls, then jmp 0x0035A4; SR written at 0x00DF1E (mask 13) and 0x00E150 (mask 0) only;')
    print('   no conditional branch: the same 64 calls on every run (the one bra, 0x00E026, skips the literal pool)')
    # no bt / bf in the body
    import sh2e_disasm as D
    cond = [pc for pc, w, text, _ in D.disasm(rom, 0x00DF14, 0x00E02A) if text.split()[0] in ('bt', 'bf', 'bt/s', 'bf/s')]
    cond += [pc for pc, w, text, _ in D.disasm(rom, 0x00E0D8, 0x00E15E) if text.split()[0] in ('bt', 'bf', 'bt/s', 'bf/s')]
    ok(cond == [], 'no conditional branch in task 10')
    return [c[1] for c in calls[:k47]]


# ------------------------------------------------------------------ pass C
def pass_c(rom):
    print('== C  0x047C40 with every callee stubbed (0x026634 real) ==')
    named = {0x026634: 36, 0x030B68: 63, 0x034488: 69, 0x04092A: 94, 0x0594F8: 149}

    def go(gate, dev17, w36be):
        emu = SREmu(rom)
        emu.set_sr(0x0D0)
        emu.ram_u8(0xFFFF8EDC, gate)
        emu.ram_u16(0xFFFF36BE, w36be)
        seq17 = list(dev17)

        def dev(e):
            return seq17.pop(0) if (e.R[4] & 0xFF) == 17 and seq17 else 0x02
        res, calls = run_stub_all(emu, 0x047C40, 0x047C40, 0x0486EE, real={0x026634}, stop_at={0x00FACA},
                                  r0_for={0x006BC4: dev})
        return emu, res, calls

    # gate 0, device bit 1 set (the path that reaches the list)
    pre = None
    for w36 in (0x0000, 0x4055):
        emu, res, calls = go(0x00, [0x02], w36)
        seq = [c[1] for c in calls]
        ok(res == 'return', 'gate 0 returns')
        ok(seq[:4] == [0x006B5A, 0x0067DC, 0x05AA74, 0x006BC4], 'prefix of 0x047C40')
        body = seq[4:]
        if w36 == 0x4055:
            ok(body[0] == 0x048732, 'word 36BE == 0x4055 -> bsr 0x048732 first')
            body = body[1:]
        else:
            ok(0x048732 not in seq, 'no 0x048732 call otherwise')
        ok(len(body) == 263 and body[0] == 0x0588FA and body[-1] == 0x04B500, f'263 straight-line calls ({len(body)})')
        for t, pos in named.items():
            ok(body.index(t) == pos - 1 and body.count(t) == 1, f'position of {t:06X}')
        site = [c[0] for c in calls if c[1] == 0x026634]
        ok(site == [0x047E7E], '0x026634 is called at 0x047E7E')
        ok([emu.read_u8(0xFFFF69E4 + i) for i in range(4)] == [1, 1, 1, 1], 'bytes 69E4..69E7 = 1 after 0x047C40')
        ok(all((c[2] & 0xF0) == 0xD0 for c in calls), '0x047C40 itself never writes SR')
        print(f'   gate 0x00, word [36BE] = 0x{w36:04X}: 4 prefix calls, {"0x048732, " if w36 == 0x4055 else ""}'
              f'263 list calls; 0x026634 is #36 (site 0x047E7E), 0x030B68 #63, 0x034488 #69, 0x04092A #94, 0x0594F8 #149;'
              f' byte [69E6] = {emu.read_u8(0xFFFF69E6)} on return')
        if w36 == 0:
            pre = seq[:4] + body[:35]
    # gate 0, device bit 1 clear on both reads -> 0x00FACA (never returns)
    emu, res, calls = go(0x00, [0x00, 0x00, 0x01], 0)
    seq = [c[1] for c in calls]
    ok(res == 0x00FACA and 0x026634 not in seq and emu.read_u8(0xFFFF69E6) == 0, 'device bit 1 clear twice -> 0x00FACA')
    ok(seq == [0x006B5A, 0x0067DC, 0x05AA74, 0x006BC4, 0x0BEAB8, 0x006BC4, 0x05CD4A, 0x0BE81C, 0x006BC4,
               0x006BF0, 0x0BE82C, 0x00FACA], 'the 0x00FACA path')
    print('   gate 0x00, 0x006BC4(17) bit 1 clear on both reads: 0x0BEAB8(2000), re-read, 0x05CD4A, 0x006BF0(17, value & ~1), 0x00FACA '
          '(does not return); 0x026634 not called')
    # gate 0, bit clear then set -> list
    emu, res, calls = go(0x00, [0x00, 0x02], 0)
    ok(res == 'return' and emu.read_u8(0xFFFF69E6) == 1, 'device bit 1 clear then set -> the list')
    print('   gate 0x00, bit 1 clear then set: delay, re-read, then the list; byte [69E6] = 1')
    # non-zero gate: 0x026634 not called
    for gate in (0xA5, 0xFF, 0x01, 0x80):
        emu, res, calls = go(gate, [0x02], 0)
        seq = [c[1] for c in calls]
        ok(res == 'return' and 0x026634 not in seq and emu.read_u8(0xFFFF69E6) == 0, f'gate {gate:#x}')
        print(f'   gate 0x{gate:02X}: {len(seq)} calls, 0x026634 NOT called, byte [69E6] stays 0')
    # C2: the two task functions' own paths
    for gate in (0x00, 0xA5, 0xFF):
        emu = SREmu(rom)
        emu.ram_u8(0xFFFF8EDC, gate)
        res, calls = run_stub_all(emu, 0x049CF0, 0x049CF0, 0x04A03E)
        seq = [c[1] for c in calls]
        if gate == 0:
            ok(len(seq) == 92 and seq[3] == 0x01FE34 and seq[13] == 0x026642 and seq.count(0x026642) == 1
               and [c[0] for c in calls if c[1] in (0x01FE34, 0x026642)] == [0x049E28, 0x049E64] and seq[-1] == 0x01609C,
               '0x049CF0 gate 0 order')
            print(f'   0x049CF0, gate 0x00: {len(seq) - 1} calls and a tail jump (0x01609C); 0x01FE34 is call 4 (site 0x049E28), '
                  f'0x026642 call 14 (site 0x049E64)')
        else:
            ok(0x026642 not in seq and 0x01FE34 not in seq, '0x049CF0 non-zero gate')
            print(f'   0x049CF0, gate 0x{gate:02X}: {len(seq)} transfers, neither 0x01FE34 nor 0x026642')
    for gate in (0x00, 0x01, 0xA5, 0xFF):
        for arg in (0, 1, 2, 3):
            emu = SREmu(rom)
            emu.ram_u8(0xFFFF8EDC, gate)
            res, calls = run_stub_all(emu, 0x04AA58, 0x04AA58, 0x04AE6A, regs={4: arg})
            seq = [c[1] for c in calls]
            if gate == 0:
                ok(seq.index(0x040918) == 67 and seq.count(0x040918) == 1 and [c[0] for c in calls if c[1] == 0x040918] == [0x04AC00],
                   '0x04AA58 gate 0: 0x040918 is call 68')
            else:
                ok(seq == [], '0x04AA58 returns at once on a non-zero gate')
    print('   0x04AA58, gate 0x00, r4 = 0..3: 0x040918 is call 68 (site 0x04AC00) on every run; gate 0x01 / 0xA5 / 0xFF: no call at all')
    emu = SREmu(rom)
    res, calls = run_stub_all(emu, 0x040918, 0x040918, 0x04092A)
    ok([c[1] for c in calls] == [0x040A9C, 0x040AF6, 0x041030, 0x0410D4], '0x040918 = 0x040A9C, 0x040AF6, 0x041030, tail 0x0410D4')
    # C3: the second way into 0x048732 -- call 52 of task 10 (0x010198) posts event 17 when byte [5B8D] == 1;
    # real 0x00FDB4 -> 0x00DCE4(1, 2) -> 0x00E508 -> jmp 0x048732 (stubbed here), synchronously
    for b in (0, 1, 2, 0xFF):
        emu = SREmu(rom)
        emu.set_sr(0x0D0)
        emu.ram_u8(0xFFFF5B8D, b)
        hit = []
        emu.stub(0x048732, fn=lambda e: hit.append((e.sr() >> 4) & 15))
        ok(emu.call(0x010198) == 'return', '0x010198 returns')
        ok(hit == ([13] if b == 1 else []) and (0xFFFF2000 in emu.writes) == (b == 1)
           and (b != 1 or emu.read_u16(0xFFFF2000) == 0xAA55) and emu.sr() & 0xF0 == 0xD0,
           f'0x010198 with [5B8D] = {b}: {hit}')
    print('   0x010198 (call 52 of task 10): byte [5B8D] == 1 -> event 17 -> 0x00DCE4 row 2 -> 0x00E508 -> 0x048732 (in the caller\'s')
    print('   context, mask unchanged), then word [0xFFFF2000] := 0xAA55; [5B8D] = 0 / 2 / 0xFF -> no post, no marker write')
    return pre


# ------------------------------------------------------------------ pass D
RING_ROWS = [(0, 1, 0xFFFF1272), (2, 7, 0xFFFF1276), (8, 19, 0xFFFF127A), (20, 25, 0xFFFF127E), (26, 32, 0xFFFF1282)]


def rings(emu):
    out = []
    for lo, hi, rec in RING_ROWS:
        h, t = emu.read_u16(rec), emu.read_u16(rec + 2)
        ids = []
        if h != 0xFFFF:
            s = h
            while True:
                ids.append(emu.read_u16(0xFFFF1230 + 2 * s))
                if s == t:
                    break
                s = lo if s == hi else s + 1
        out.append(ids)
    return out


def kstart(rom):
    emu = SREmu(rom)
    emu.set_sr(0x0D0)                           # the reset path's mask when it calls 0x003324 (0x00FA82)
    emu.R[15] = 0xFFFF12DC
    emu.R[4] = 0
    emu.pr = 0x000FE100
    r = run(emu, 0x003324, set(ENTRY) | {0x0035F8, 0x000FE100})
    return emu, r


def kstate(emu):
    return (emu.read_u8(KCB), emu.read_u16(KCB + 4), emu.read_u16(KCB + 6))


def irq(emu, vec, level, stop):
    sr = emu.sr()
    emu.R[15] = (emu.R[15] - 4) & M32
    emu.write(emu.R[15], 4, sr)
    emu.R[15] = (emu.R[15] - 4) & M32
    emu.write(emu.R[15], 4, FAKE_PC)
    emu.imask = level
    return run(emu, u32(emu.rom, VBR + 4 * vec), set(stop) | {FAKE_PC})


def post(emu, ident, arg, stop):
    """Call the real 0x00FDB4(id, arg) from the current context; returns where it ended."""
    emu.pr = FAKE_PC
    emu.R[4], emu.R[5] = ident, arg
    return run(emu, 0x00FDB4, set(stop) | {FAKE_PC})


def pass_d(rom):
    print('== D  the real kernel ==')
    emu, r = kstart(rom)
    ok(r == 0x00DF14 and emu.sr() == 0, 'kernel start dispatches task 10 first, with SR = 0')
    ok(kstate(emu) == (4, 10, 10) and rings(emu) == [[0], [], [], [], [10]], 'ready state at the first dispatch')
    ok(emu.sr_log[-3:] == [(0x0034B6, 0x000), (0x0034BA, 0x0B0), (0x003828, 0x000)], 'dispatch SR trail')
    ok([emu.read_u8(0xFFFF11C8 + 8 * i + 3) for i in range(13)] == [0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 2, 2], 'budgets after autostart')
    print('   D1 0x003324(0) -> 0x0036C4 -> 0x00387C queues ids 0 and 10 -> first task entry reached: 0x00DF14 (task 10), SR = 0x000')
    print(f'      byte [KCB+0] = 4, word [KCB+4] = word [KCB+6] = 10, rings by index = {rings(emu)}')
    sp_task = emu.R[15]
    snapshot = (bytes(emu.ram), bytes(emu.init), list(emu.R), emu.sr())

    def restore(mask):
        e = SREmu(rom)
        e.ram[:] = snapshot[0]
        e.init[:] = snapshot[1]
        e.R = list(snapshot[2])
        e.set_sr(mask)
        return e

    stop = set(ENTRY) | {0x003440, 0x0035FC, 0x0035F8}
    # D2: event posts from task 10's context
    print('   D2 real 0x00FDB4(id, arg) called while task 10 is the running task:  mask  id arg -> ended at   byte[KCB+0] cur next  rings')
    for mask in (0xD0, 0x00):
        e = restore(mask)
        for ident, arg in ((0, 0), (1, 0), (3, 0), (4, 0), (13, 5), (14, 1), (14, 2), (14, 3), (13, 6)):
            r = post(e, ident, arg, stop)
            ok(r == FAKE_PC, f'post {ident} at mask {mask:#x} returned to the caller ({r:#x})')
            ok(kstate(e) == (4, 10, 10), 'task 10 stays the running and the next id')
            ok(e.sr() & 0xF0 == mask, 'mask restored')
            print(f'      0x{mask:02X}  {ident:2d}  {arg}  -> returned          {kstate(e)[0]}        {kstate(e)[1]}  {kstate(e)[2]}   {rings(e)}')
        ok(rings(e) == [[0], [12], [8, 9, 6, 6], [7], [10, 5, 5]], 'ids queued behind task 10')
        ok(e.read_u8(0xFFFF11F8 + 3) == 0, 'task 6 budget used up: the third event 14 was refused')
        ok(0x003440 not in e.executed and not (set(ENTRY) & e.executed - {0x00DF14}), 'no context save, no task entry')
        # event 23 (the one post call 31 of task 10 could make if byte [4166] were 1): handed to 0x00F870 -> 0x002EDC(1)
        r = post(e, 23, 0, stop)
        ok(r == FAKE_PC and kstate(e) == (4, 10, 10) and e.sr() & 0xF0 == mask and 0x00F870 in e.executed
           and rings(e)[4] == [10, 5, 5, 1] and 0x003440 not in e.executed, f'event 23 only queues worker id 1: {rings(e)}')
        print(f'      0x{mask:02X}  23  0  -> returned          {kstate(e)[0]}        {kstate(e)[1]}  {kstate(e)[2]}   {rings(e)}'
              '   (through 0x00F870: worker id 1, index 4)')
    # D3: interrupt entries through the real stubs
    print('   D3 interrupt entry through the real stub (acceptance forced by the test):  mask  vector x n -> all return by rte; rings after')
    for mask in (0xD0, 0x00):
        e = restore(mask)
        for k in range(16):
            r = irq(e, 192, 9, stop)
            ok(r == FAKE_PC and e.R[15] == sp_task and e.sr() & 0xF0 == mask, f'tick {k} returns to the interrupted code')
            ok(kstate(e) == (4, 10, 10), 'tick: task 10 stays')
        rg = rings(e)
        ok(rg[4] == [10] and rg[3] == [7, 7] and rg[2] == [8, 9, 8, 9] and rg[1] == [12, 12], f'after 16 ticks: {rg}')
        print(f'      0x{mask:02X}  192 x 16 -> {rg}   (byte [5BBE] = {e.read_u8(0xFFFF5BBE)})')
        # position interrupt: state chosen so that 0x007368 reaches 0x00773A (register reads give 0)
        e.ram_u8(0xFFFF4172, 0)
        e.ram_u8(0xFFFF418C, 1)
        e.ram_u8(0xFFFF4166, 1)
        e.ram_u8(0xFFFF4167, 23)
        e.ram_u8(0xFFFF4198, 0xFF)
        got6 = 0
        for k in range(12):
            r = irq(e, 178, 11, stop)
            ok(r == FAKE_PC and e.R[15] == sp_task and kstate(e) == (4, 10, 10), f'vector 178 #{k} returns, task 10 stays')
        rg = rings(e)
        got6 = rg[2].count(6)
        ok(got6 >= 1 and rg[4][0] == 10 and 0x00773A in e.executed and 0x0071A8 in e.executed, f'event 14 queued task 6: {rg}')
        print(f'      0x{mask:02X}  178 x 12 -> {rg}')
        if mask == 0xD0:
            print('            (at mask 13 the chip accepts neither request: their levels are below 14 -- pass H; the run shows the kernel')
            print('             would not switch even if a handler ran)')
        # D4: task 10 terminates; each later task is ended at its entry
        e.set_sr(0x000)
        order = []
        pc = 0x0035A4
        for n in range(40):
            r = run(e, pc, set(ENTRY) | {0x0035F8})
            if r == 0x0035F8:
                order.append('idle')
                break
            ok(e.sr() == 0, 'every task starts with SR = 0')
            order.append(ENTRY[r])
            if ENTRY[r] == 0:
                break
            pc = 0x0035A4
        want = []
        for idx in (4, 3, 2, 1, 0):
            want += [i for i in rg[idx] if i != 10]
        ok(order == want, f'dispatch order {order} != {want}')
        ok(order.index(6) > 0 and order[-1] == 0, 'task 6 runs after task 10 ended; task 0 last')
        print(f'   D4 task 10 jumps to 0x0035A4; entries then reached, in order (each ended at once): {order}')
    # D5: control -- the same post DOES switch when the running task has a lower index
    e = restore(0x00)
    pc = 0x0035A4
    r = run(e, pc, set(ENTRY) | {0x0035F8})
    ok(ENTRY[r] == 0 and kstate(e)[1] == 0, 'after task 10 only task 0 is ready')
    r = post(e, 14, 2, set(ENTRY) | {0x0035F8})
    ok(r == 0x00E4BA and kstate(e)[1] == 6 and 0x003440 in e.executed, 'control: event 14 preempts task 0 and task 6 starts')
    print('   D5 control: with task 0 running (index 0, mask 0) the same 0x00FDB4(14, 2) reaches 0x003440 and then task 6\'s entry 0x00E4BA')
    # D6: a refused activation loses its argument.  Real 0x00FDB4, wrappers, 0x002EDC, FIFOs and task entries; only the
    # task FUNCTIONS and the entries' other callees are stubbed.
    e = restore(0x00)
    got5, got6 = [], []
    e.stub(0x04A94C, fn=lambda em: got5.append(em.R[4] & 0xFF))
    e.stub(0x04AA58, fn=lambda em: got6.append(em.R[4] & 0xFF))
    for a in (0x00A878, 0x00D940, 0x009A14, 0x008528, 0x009A34, 0x0085AC, 0x00D3DC):
        e.stub(a)
    for ident, arg in ((14, 0), (13, 22), (14, 1), (13, 23), (14, 2), (13, 0)):
        ok(post(e, ident, arg, stop) == FAKE_PC, 'posts while task 10 runs return')
    ok(e.read_u8(0xFFFF5BAE + 5) == 1 and e.read_u8(0xFFFF5BAE + 6) == 1 and rings(e) == [[0], [], [6, 6], [], [10, 5, 5]],
       'the third activation of ids 5 and 6 is refused and counted in byte [5BAE + id]')
    r = run(e, 0x0035A4, {0x00E1B0, 0x0035F8})
    ok(r == 0x00E1B0 and got5 == [22, 23] and got6 == [0, 1], f'tasks 5, 5, 6, 6 ran with {got5} {got6}')
    r = post(e, 14, 3, {0x0035F8})
    ok(r == FAKE_PC and got6 == [0, 1, 3] and e.sr() == 0 and 0x00364C in e.executed,
       f'event 14 (3) from task 0: task 6 runs at once, then task 0 resumes: {got6}')
    print('   D6 while task 10 runs: events 14 (0), 13 (22), 14 (1), 13 (23), 14 (2), 13 (0) -- the third of each id is refused')
    print(f'      (budget 2; bytes [5BAE+5], [5BAE+6] = 1).  After task 10: 0x04A94C receives {got5}, 0x04AA58 receives {got6[:2]};')
    print(f'      a later event 14 (3) with task 0 running preempts it: 0x04AA58 has received {got6} -- the refused 2 is LOST,')
    print('      not deferred, so two odd arguments follow each other; task 0 then resumes where it was (through 0x0035FC / table 0x004090)')


# ------------------------------------------------------------------ pass E
def pass_e(rom):
    print('== E  the tick chain 0x010D10 (handler of vector 192) and task 12\'s body 0x010D58 ==')
    emu = SREmu(rom)
    emu.set_sr(0x090)
    act = []
    emu.stub(0x002EDC, r0=0, fn=lambda e: act.append(e.R[4] & 0xFF))
    emu.stub(0x0107F4)
    emu.stub(0x00FDEC)
    first = {}
    per_tick = []
    for t in range(1, 513):
        act.clear()
        emu.call(0x010D10)
        c = emu.read_u8(0xFFFF5BBE)
        ok(c == t & 0xFF, 'byte [5BBE] counts ticks')
        want = [7] + ([8] if c & 3 == 3 else []) + ([9, 12] if c & 7 == 5 else [])
        ok(act == want, f'tick {t}: {act} != {want}')
        per_tick.append(list(act))
        for i in act:
            first.setdefault(i, t)
    ok(first == {7: 1, 8: 3, 9: 5, 12: 5}, f'first activations {first}')
    print('   512 ticks from byte [5BBE] = 0:  task 7 every tick (first tick 1);  task 8 when count & 3 == 3 (first 3, every 4);')
    print('   task 9 then task 12 when count & 7 == 5 (first 5, every 8)')
    # task 12 body
    emu = SREmu(rom)
    emu.set_sr(0x000)
    hit = []
    fn_evt = {0x049A7A: 5, 0x049BA4: 6, 0x049CF0: 7, 0x04A03E: 8, 0x04A420: 9, 0x04A674: 10, 0x04A6C6: 11, 0x04A6FA: 12}
    for a in fn_evt:
        emu.stub(a, fn=(lambda aa: (lambda e: hit.append(aa)))(a))
    for a in (0x00C36C, 0x00A844, 0x00C370, 0x005798, 0x00D4FC, 0x00812C, 0x00ACFC, 0x005980, 0x00658C, 0x0081C8):
        emu.stub(a)
    firstp = {}
    for p in range(1, 601):
        hit.clear()
        emu.call(0x010D58)
        c = emu.read_u8(0xFFFF5BBF)
        ok(c == p & 0xFF and emu.read_u16(0xFFFF5BBC) == 12, 'byte [5BBF] counts passes; word [5BBC] = 12 on exit')
        low = [i for i in range(7) if (c >> i) & 1]
        want = [0x049A7A] + ([a for a, ev in fn_evt.items() if low and ev == 6 + low[0]])
        ok(hit == want, f'pass {p}: {[hex(x) for x in hit]}')
        for a in hit:
            firstp.setdefault(a, p)
    ok(firstp == {0x049A7A: 1, 0x049BA4: 1, 0x049CF0: 2, 0x04A03E: 4, 0x04A420: 8, 0x04A674: 16, 0x04A6C6: 32, 0x04A6FA: 64},
       'first pass of each handler')
    print('   task 12 pass p (byte [5BBF] = p mod 256, from 0):  handler function  event  first pass  every  -> first tick  period in ticks')
    for a, ev in fn_evt.items():
        every = 1 if ev == 5 else 2 ** (ev - 5)
        ft = 5 + 8 * (firstp[a] - 1)
        print(f'      0x{a:06X}   {ev:2d}   {firstp[a]:3d}   {every:4d}  -> {ft:4d}   {8 * every:5d}'
              + ('   (no pass when p mod 256 is 0 or 128)' if ev == 12 else ''))
    ok(5 + 8 * (firstp[0x049CF0] - 1) == 13 and 5 + 8 * (firstp[0x04A03E] - 1) == 29, 'first ticks of 0x049CF0 / 0x04A03E')
    hand = {0x00E52E: (0x00E534, [0x049A7A]), 0x00E534: (0x00E54E, [0x00C36C, 0x00A844, 0x049BA4, 0x00C370]),
            0x00E54E: (0x00E55C, [0x005798, 0x049CF0]), 0x00E55C: (0x00E576, [0x00D4FC, 0x00812C, 0x00ACFC, 0x04A03E]),
            0x00E576: (0x00E590, [0x00658C, 0x005980, 0x0081C8, 0x04A420]), 0x00E590: (0x00E596, [0x04A674]),
            0x00E596: (0x00E59C, [0x04A6C6]), 0x00E59C: (0x00E5A2, [0x04A6FA])}
    for a, (hi, want) in hand.items():
        res, calls = run_stub_all(SREmu(rom), a, a, hi)
        ok([c[1] for c in calls] == want, f'handler {a:06X} calls {[hex(c[1]) for c in calls]}')
    print('   handlers of events 5..12, calls in order (the last is a tail jump): '
          + ' | '.join(f'{a:06X}: ' + ', '.join(f'{t:06X}' for t in w) for a, (hi, w) in hand.items()))
    print('   so 0x04907C (task 9): ticks 5, 13, 21, ..;  0x049CF0 (event 7, with it 0x026698): ticks 13, 45, 77, ..;  0x04A03E: 29, 93, ..')
    print('   (tick = one compare match of CMT channel 1; a pass is one activation of the task, taken when the task runs)')


# ------------------------------------------------------------------ pass F
def model_773a(rom, s66, c, p):
    ev = []
    c = (c + 1) & 0xFF
    if c >= 24:
        c = 0
    if p != 0xFF:
        if s66 == 0:
            c, s66 = p, 1
            ev.append((23, 1))
        elif p != c:
            d = (p - c) & 0xFF
            if d >= 0x80:
                d = (d + 24) & 0xFF
            if d <= 1:
                while d & 0xFF:
                    ev.append((13, c))
                    c = (c + 1) & 0xFF
                    d -= 1
                    if c >= 24:
                        c = 0
            c = p
        p = 0xFF
    if s66 == 1:
        ev.append((13, c))
        t = rom[0x0119B8 + c]
        if t != 0xFF:
            ev.append((14, t))
    return ev, s66, c, p


def pass_f(rom):
    print('== F  0x00773A (events 13 / 14 / 23), 0x007716, 0x007034, 0x0075DE, the argument FIFO, task 6\'s entry ==')
    n = 0
    shown = 0
    for s66 in (0, 1, 2):
        for c in range(24):
            for p in [0xFF] + list(range(24)):
                emu = SREmu(rom)
                ev = []
                emu.stub(0x00FDB4, fn=lambda e: ev.append((e.R[4] & 0xFFFF, e.R[5] & 0xFF)))
                for a in (0x0076C2, 0x007B14, 0x007AB8):
                    emu.stub(a)
                emu.ram_u8(0xFFFF4166, s66)
                emu.ram_u8(0xFFFF4167, c)
                emu.ram_u8(0xFFFF4198, p)
                ok(emu.call(0x00773A) == 'return', '0x00773A returns')
                want = model_773a(rom, s66, c, p)
                got = (ev, emu.read_u8(0xFFFF4166), emu.read_u8(0xFFFF4167), emu.read_u8(0xFFFF4198))
                ok(got == want, f'773A s66={s66} c={c} p={p:#x}: {got} != {want}')
                n += 1
                if (s66, p) == (1, 0xFF) and c in (22, 23, 0, 4, 5, 6, 11, 17) or (s66, c, p) in ((0, 3, 0xFF), (0, 3, 12), (1, 3, 5), (1, 3, 9), (2, 3, 0xFF)):
                    shown += 1
                    print(f'      [4166] = {s66} [4167] = {c:2d} [4198] = 0x{p:02X} -> events {ev}  [4166] = {got[1]} [4167] = {got[2]:2d} [4198] = 0x{got[3]:02X}')
    print(f'   {n} cases agree with the model.  With [4166] == 1 and no pending position: one event 13 per call (argument = the count 0..23)')
    print('   and event 14 at counts 0, 6, 12, 18 with arguments 0, 1, 2, 3: one event 14 per 6 calls')
    seq = []
    emu = SREmu(rom)
    emu.stub(0x00FDB4, fn=lambda e: seq.append((e.R[4] & 0xFFFF, e.R[5] & 0xFF)))
    for a in (0x0076C2, 0x007B14, 0x007AB8):
        emu.stub(a)
    emu.ram_u8(0xFFFF4166, 1)
    emu.ram_u8(0xFFFF4167, 23)
    emu.ram_u8(0xFFFF4198, 0xFF)
    for k in range(48):
        emu.call(0x00773A)
    ok([a for i, a in seq if i == 14] == [0, 1, 2, 3, 0, 1, 2, 3] and [a for i, a in seq if i == 13] == list(range(24)) * 2, '48 calls')

    # ---- the cases that BREAK "one event 14 per 6 calls, arguments 0, 1, 2, 3 in rotation" (all on the ROM code)
    def one(s66, c, p):
        emu = SREmu(rom)
        ev = []
        emu.stub(0x00FDB4, fn=lambda e: ev.append((e.R[4] & 0xFFFF, e.R[5] & 0xFF)))
        for a in (0x0076C2, 0x007B14, 0x007AB8):
            emu.stub(a)
        emu.ram_u8(0xFFFF4166, s66)
        emu.ram_u8(0xFFFF4167, c)
        emu.ram_u8(0xFFFF4198, p)
        emu.call(0x00773A)
        return ev, emu.read_u8(0xFFFF4166), emu.read_u8(0xFFFF4167), emu.read_u8(0xFFFF4198)

    print('   catch-up, resync, first sync (s = [4166], c = [4167] before the call, p = [4198]):')
    for c, p, want in ((5, 7, [(13, 6), (13, 7)]), (11, 13, [(13, 12), (13, 13)]), (17, 19, [(13, 18), (13, 19)]),
                       (23, 1, [(13, 0), (13, 1)])):
        got = one(1, c, p)
        ok(got == (want, 1, p, 0xFF), f'catch-up s=1 c={c} p={p}: {got}')
        print(f'      s = 1 c = {c:2d} p = {p:2d} -> {got[0]}: TWO events 13 in one call, and NO event 14 for count {want[0][1]}')
    for s66, c, p, want, cend in ((1, 3, 9, [(13, 9)], 9), (1, 12, 11, [(13, 11)], 11), (1, 3, 12, [(13, 12), (14, 2)], 12),
                                  (0, 3, 6, [(23, 1), (13, 6), (14, 1)], 6), (0, 3, 7, [(23, 1), (13, 7)], 7), (0, 3, 0xFF, [], 4),
                                  (2, 3, 5, [(13, 4)], 5), (2, 3, 0xFF, [], 4), (2, 3, 9, [], 9)):
        got = one(s66, c, p)
        ok(got == (want, 1 if s66 == 0 and p != 0xFF else s66, cend, 0xFF), f's={s66} c={c} p={p:#x}: {got}')
        print(f'      s = {s66} c = {c:2d} p = 0x{p:02X} -> {got[0]}  [4166] = {got[1]} [4167] = {got[2]}')
    # a run of calls with one resync in it: the event-14 arguments are no longer 0, 1, 2, 3 in rotation
    for inject, want14, note in (((8, 13), [0, 1, 3, 0], 'a resync forward over count 12: argument 2 is never posted (1 then 3: two odd)'),
                                 ((13, 11), [0, 1, 2, 2, 3], 'a resync back from 13 to 11: count 12 comes twice (2 then 2)'),
                                 ((5, 7), [0, 2, 3, 0], 'a one-count catch-up over count 6: argument 1 is never posted (0 then 2: two even)')):
        emu = SREmu(rom)
        seq = []
        emu.stub(0x00FDB4, fn=lambda e: seq.append((e.R[4] & 0xFFFF, e.R[5] & 0xFF)))
        for a in (0x0076C2, 0x007B14, 0x007AB8):
            emu.stub(a)
        emu.ram_u8(0xFFFF4166, 1)
        emu.ram_u8(0xFFFF4167, 23)
        emu.ram_u8(0xFFFF4198, 0xFF)
        done = False
        for k in range(60):
            if emu.read_u8(0xFFFF4167) == inject[0] and not done:
                emu.ram_u8(0xFFFF4198, inject[1])
                done = True
            emu.call(0x00773A)
            if len([1 for i, a in seq if i == 14]) >= len(want14):
                break
        got14 = [a for i, a in seq if i == 14]
        ok(got14 == want14, f'inject {inject}: {got14}')
        print(f'      pending position {inject[1]} written when the count is {inject[0]}: event-14 arguments {got14} -- {note}')

    # ---- 0x007716 (the other way into 0x00718A): sync lost
    for s66 in (0, 1, 2):
        emu = SREmu(rom)
        ev = []
        emu.stub(0x00FDB4, fn=lambda e: ev.append((e.R[4] & 0xFFFF, e.R[5] & 0xFF)))
        emu.stub(0x007AB8, fn=lambda e: ev.append('7AB8'))
        emu.ram_u8(0xFFFF4166, s66)
        emu.ram_u8(0xFFFF4197, 0x55)
        emu.ram_u8(0xFFFF4198, 7)
        ok(emu.call(0x007716) == 'return', '0x007716 returns')
        got = (ev, emu.read_u8(0xFFFF4166), emu.read_u8(0xFFFF4197), emu.read_u8(0xFFFF4198))
        ok(got == ([(23, 0)] if s66 == 1 else [], 0 if s66 == 1 else s66, 0, 0xFF), f'0x007716 s={s66}: {got}')
    print('   0x007716: byte [4197] := 0, byte [4198] := 0xFF; when byte [4166] == 1: [4166] := 0 and event 23 with argument 0')
    print('   (tail bra 0x007732 -> 0x00718A; 0x007AB8 is NOT called for argument 0); [4166] = 0 or 2: no event, [4166] kept')
    # ---- task 10's call 31 (0x007034) from every prior state: its stores come BEFORE the tests, so it never posts
    nst = 0
    for s66 in (0, 1, 2):
        for b8c in (0, 1):
            for b70 in (0, 2):
                for p in (0xFF, 5):
                    emu = SREmu(rom)
                    emu.set_sr(0x0D0)
                    for a, v in ((0xFFFF4166, s66), (0xFFFF418C, b8c), (0xFFFF4170, b70), (0xFFFF4198, p), (0xFFFF4171, 9),
                                 (0xFFFF4172, 9), (0xFFFF4191, 9), (0xFFFF4193, 9), (0xFFFF4199, 9), (0xFFFF4165, 3)):
                        emu.ram_u8(a, v)
                    res, calls = run_stub_all(emu, 0x007034, 0x007034, 0x007086, real={0x0072A2, 0x007716})
                    seq = [c[1] for c in calls]
                    ok(res == 'return' and 0x00FDB4 not in emu.executed and 0x00718A not in emu.executed
                       and 0x007730 not in emu.executed, f'call 31 posts nothing ({s66}, {b8c}, {b70}, {p:#x})')
                    ok([emu.read_u8(a) for a in (0xFFFF4170, 0xFFFF4171, 0xFFFF4172, 0xFFFF418C, 0xFFFF4191, 0xFFFF4193,
                                                 0xFFFF4166, 0xFFFF4199)] == [0] * 8 and emu.read_u8(0xFFFF4198) == 0xFF
                       and emu.read_u8(0xFFFF4165) == 36, 'call 31 end state')
                    ok(seq[0] == 0x0071CC and seq[1] == 0x00E6E4 and 0x0072A2 in seq and seq[-1] == 0x007BB2, f'call 31 order {seq}')
                    nst += 1
    print(f'   0x007034 (call 31 of task 10), {nst} prior states ([4166] 0/1/2, [418C] 0/1, [4170] 0/2, [4198] 0xFF/5), 0x0072A2 and')
    print('   0x007716 real: bytes [4170], [4171], [4172], [418C], [4191], [4193], [4166], [4199] = 0, [4198] = 0xFF, [4165] = 36;')
    print('   0x00FDB4 / 0x00718A never reached (byte [418C] and byte [4166] are zeroed before the code that tests them)')
    # ---- where byte [418C] becomes 1 again: 0x0075DE, called by 0x007368 when byte [4165] is 0 or 18
    for b65 in (0, 18, 1, 17, 36):
        emu = SREmu(rom)
        emu.ram_u8(0xFFFF4165, b65)
        emu.ram_u8(0xFFFF418C, 0)
        res, calls = run_stub_all(emu, 0x007368, 0x007368, 0x0073F2)
        seq = [(c[1], c[3] & 0xFF) for c in calls]
        ok(seq[0][0] == 0x0073F2 and ((0x0075DE, {0: 0, 18: 6}.get(b65)) in seq) == (b65 in (0, 18))
           and 0x00773A not in [t for t, _ in seq], f'0x007368 with [4165] = {b65}: {seq}')
    for b8c, b70 in ((0, 0), (0, 2), (1, 0), (1, 2)):
        emu = SREmu(rom)
        for a, v in ((0xFFFF418C, b8c), (0xFFFF4170, b70), (0xFFFF4193, 9), (0xFFFF418F, 9)):
            emu.ram_u8(a, v)
        res = emu.call(0x0075DE, stop_at={0x007886})
        ok(res == ('return' if b70 == 2 else 0x007886) and emu.read_u8(0xFFFF418C) == 1
           and [emu.read_u8(0xFFFF4193), emu.read_u8(0xFFFF418F)] == ([0, 0] if b8c == 0 else [9, 9]), f'0x0075DE ({b8c}, {b70})')
    print('   0x007368 calls 0x0075DE only when byte [4165] is 0 (r4 = 0) or 18 (r4 = 6); 0x0075DE: byte [418C] == 0 -> [418C] := 1,')
    print('   [4193] := 0, [418F] := 0; then tail 0x007886 unless byte [4170] == 2')
    # FIFO + task 6 entry
    emu = SREmu(rom)
    emu.set_sr(0x000)
    ret2edc = [0]
    emu.stub(0x002EDC, fn=lambda e: e.R.__setitem__(0, ret2edc[0]))
    emu.stub(0x0107B6)
    got = []
    emu.stub(0x04AA58, fn=lambda e: got.append(e.R[4] & M32))
    for a in (0x009A34, 0x0085AC, 0x00D3DC):
        emu.stub(a)
    pend = []
    for step, (op, arg) in enumerate([('post', 2), ('run', None), ('post', 3), ('post', 0), ('run', None), ('run', None),
                                      ('post', 1), ('refused', 2), ('run', None)]):
        if op in ('post', 'refused'):
            ret2edc[0] = 4 if op == 'refused' else 0
            emu.call(0x00FFBE, regs={4: arg})
            if op == 'post':
                pend.append(arg)
        else:
            got.clear()
            res = emu.call(0x00E4BA, stop_at={0x0035A4})
            ok(res == 0x0035A4 and got == [pend.pop(0)], f'task 6 entry passes the queued argument to 0x04AA58: {got}')
            print(f'      0x00E4BA -> 0x04AA58(r4 = {got[0]}) then 0x009A34, 0x0085AC, 0x00D3DC, jmp 0x0035A4;  byte [5B90+6] = {emu.read_u8(0xFFFF5B96)}')
    ok(pend == [] and emu.read_u8(0xFFFF5B96) == 0, 'FIFO drained; activation counter back at 0')
    print('   event 14 wrapper 0x00FFBE pushes its argument on the 2-long FIFO at 0xFFFF5B7C only when 0x002EDC(6) returned 0;')
    print('   0x00E4BA pops it (0x00FE22(1)) and passes it to 0x04AA58 in r4')


# ------------------------------------------------------------------ pass G
def pass_g(rom):
    print('== G  the latch: first 0x040918 call (0x040A9C, 0x040AF6, 0x041030, 0x0410D4) on reset-zero RAM ==')
    cases = [('task function BEFORE the init (hypothetical order)', [], 0, 1),
             ('0x026634, then 0x040918 (the order the kernel enforces)', ['set'], 1, 0),
             ('0x026634, 0x026698 with [6350] = [6354] = 20, [63D4] = 0, then 0x040918', ['set', ('clr', 20.0, 0.0)], 1, 0),
             ('0x026634, 0x026698 with [6350] = 69.5, then 0x040918', ['set', ('clr', 69.5, 0.0)], 1, 0),
             ('0x026634, 0x026698 with [6350] = 80 (> 70.0), then 0x040918', ['set', ('clr', 80.0, 0.0)], 0, 1),
             ('0x026634, 0x026698 with [6350] = 20, [63D4] = 5000 (>= table), then 0x040918', ['set', ('clr', 20.0, 5000.0)], 0, 1)]
    for label, pre, want_f9, want_latch in cases:
        emu = SREmu(rom)
        for p in pre:
            if p == 'set':
                emu.call(0x026634)
            else:
                emu.ram_f32(0xFFFF6350, p[1])
                emu.ram_f32(0xFFFF6354, p[1])
                emu.ram_f32(0xFFFF63D4, p[2])
                emu.call(0x026698)
        f9 = emu.read_u8(0xFFFF69E6)
        ok(emu.call(0x040918) == 'return', '0x040918 returns')
        latch = emu.read_u8(0xFFFF7FF4)
        ok(f9 == want_f9 and latch == want_latch and emu.read_f32(0xFFFF7FBC) == 0.0, f'{label}: F9 {f9} latch {latch}')
        print(f'      {label}:  byte [69E6] = {f9} -> latch byte [7FF4] = {latch}, [7FBC] = {emu.read_f32(0xFFFF7FBC)}')
    # the accumulator 0x0204F8
    print('   0x0204F8 (called from 0x049CF0 via 0x01FE34, before 0x026642):  [63D4]  [63CC]  [726C] [7C68] -> [63D4]')
    for acc, rate, b726c, b7c68 in ((0.0, 0.0, 0, 0), (0.0, 10.0, 0, 0), (100.0, 25.0, 0, 0), (100.0, 25.0, 1, 0), (100.0, 25.0, 0, 1),
                                    (100.0, 25.0, 2, 2), (268435.0, 1000.0, 0, 0)):
        emu = SREmu(rom)
        emu.ram_f32(0xFFFF63D4, acc)
        emu.ram_f32(0xFFFF63CC, rate)
        emu.ram_u8(0xFFFF726C, b726c)
        emu.ram_u8(0xFFFF7C68, b7c68)
        emu.writes.clear()
        emu.call(0x0204F8)
        out = emu.read_f32(0xFFFF63D4)
        if b726c == 1 or b7c68 == 1:
            ok(0xFFFF63D4 not in emu.writes and out == acc, 'no write while [726C] == 1 or [7C68] == 1')
        else:
            want = min(acc + rate * 32.0 / 1000.0, 268435.4)
            ok(abs(out - want) <= 1e-3 * max(1.0, want), f'0x0204F8 {out} vs {want}')
        print(f'      {acc:10.3f} {rate:8.2f}    {b726c}     {b7c68}   -> {out:.4f}')


# ------------------------------------------------------------------ pass H
def pass_h(rom):
    print('== H  interrupt-controller and CMT writes ==')
    emu = SREmu(rom)
    for a in range(0xFFFFED00, 0xFFFFED18, 2):
        emu.mmios[a] = 0x5A5A
    emu.call(0x00AE1C)
    w = [(a, v) for pc, a, n, v in emu.pwrites]
    ok(sorted(w) == [(0xFFFFED00 + 2 * i, 0) for i in range(12)], '0x00AE1C zeroes 0xFFFFED00..0xFFFFED16')
    print('   0x00AE1C: words 0xFFFFED00, 02, .., 16 := 0  (12 words)')
    for old in (0x0000, 0xFFFF, 0x99E9, 0x1234):
        emu = SREmu(rom)
        emu.mmios[0xFFFFED16] = old
        emu.call(0x00AE50)
        ok([(a, v) for pc, a, n, v in emu.pwrites] == [(0xFFFFED16, (old & 0xFF0F) | 0xE0)], '0x00AE50')
    print('   0x00AE50: word 0xFFFFED16 := (old & 0xFF0F) | 0x00E0   (0x0000 -> 0x00E0)')
    emu = SREmu(rom)
    emu.stub(0x00B588)
    emu.call(0x00AE70)
    ipr = {a: v for pc, a, n, v in emu.pwrites if 0xFFFFED00 <= a <= 0xFFFFED16}
    want = [0x0999, 0x9000, 0x900B, 0xB099, 0x0990, 0x9090, 0x9099, 0x9999, 0x99B0, 0xD999, 0x9000, 0x99E9]
    ok([ipr[0xFFFFED00 + 2 * i] for i in range(12)] == want, f'IPR words written by 0x00AE70')
    nib = [(0xFFFFED00 + 2 * i, sh, (want[i] >> sh) & 15) for i in range(12) for sh in (12, 8, 4, 0)]
    top = [(a, sh) for a, sh, v in nib if v > 13]
    ok(top == [(0xFFFFED16, 4)] and sorted({v for a, sh, v in nib}) == [0, 9, 11, 13, 14], 'only one field above 13')
    other = [(a, n, v) for pc, a, n, v in emu.pwrites if a in (0xFFFFF712, 0xFFFFF718, 0xFFFFED18)]
    ok(other == [(0xFFFFF712, 2, 0), (0xFFFFF718, 2, 0x40), (0xFFFFED18, 2, 0xFF)], '0x00AE70 CMT / 0xFFFFED18 writes')
    print('   0x00AE70: words 0xFFFFED00..16 :=', ' '.join(f'{v:04X}' for v in want))
    print('             4-bit fields used: {0, 9, 11, 13, 14}; the only field above 13 is bits 7..4 of 0xFFFFED16 (= 14)')
    print('             also word 0xFFFFF712 := 0, word 0xFFFFF718 := 0x0040, word 0xFFFFED18 := 0x00FF')
    emu = SREmu(rom)
    emu.mmios[0xFFFFF710] = 0x0003
    emu.call(0x010C9C)
    ok([(a, n, v) for pc, a, n, v in emu.pwrites] == [(0xFFFFF710, 2, 0x0001), (0xFFFFF718, 2, 0x00C0), (0xFFFFF71C, 2, 0x09C3),
                                                      (0xFFFFF71A, 2, 0)] and emu.read_u16(0xFFFF5BBC) == 12, '0x010C9C')
    print('   0x010C9C: word 0xFFFFF710 &= 0xFFFD (bit 1 cleared); 0xFFFFF718 := 0x00C0; 0xFFFFF71C := 0x09C3 (2499); 0xFFFFF71A := 0; word [5BBC] := 12')
    emu = SREmu(rom)
    emu.set_sr(0x0D0)
    emu.mmios[0xFFFFF710] = 0x0001
    emu.call(0x010CC0)
    ok([(a, n, v) for pc, a, n, v in emu.pwrites] == [(0xFFFFF710, 2, 0x0003)] and emu.sr() & 0xF0 == 0xD0
       and [v & 0xF0 for pc, v in emu.sr_log] == [0xE0, 0xD0], '0x010CC0')
    print('   0x010CC0: word 0xFFFFF710 |= 0x0002 (bit 1 set) inside a 0xE0 section; mask back to the caller\'s')
    emu = SREmu(rom)
    emu.mmios[0xFFFFF718] = 0x00C0
    res, calls = run_stub_all(emu, 0x00F518, 0x00F518, 0x00F536)
    ok([c[1] for c in calls] == [0x004218, 0x007E98, 0x010D10] and (0xFFFFF718, 2, 0x0040) in [(a, n, v) for pc, a, n, v in emu.pwrites], '0x00F518')
    print('   0x00F518 (handler of vector 192): word 0xFFFFF718 &= 0xFF7F (bit 7 cleared), then 0x004218, 0x007E98, tail 0x010D10')
    # every literal-addressed site of 0xFFFFF710 in the image (word literals 0xF710)
    sites = []
    for a in range(0, 0x0C0000, 2):
        w = u16(rom, a)
        if (w >> 12) == 0x9:
            t = a + 4 + (w & 0xFF) * 2
            if t + 2 <= len(rom) and u16(rom, t) == 0xF710:
                sites.append(a)
    ok(sites == [0x010CA4, 0x010CCC, 0x010CEE], f'mov.w sites of literal 0xF710: {[hex(s) for s in sites]}')
    print('   word literal 0xF710 (0xFFFFF710) is loaded at 0x010CA4 (0x010C9C), 0x010CCC (0x010CC0) and 0x010CEE (0x010CE2) only')
    # every mov.w load of a word literal 0xED00..0xED16 (even) in the whole image, data included; and no long literal of them
    isites = []
    for a in range(0, len(rom) - 2, 2):
        w = u16(rom, a)
        if (w >> 12) == 0x9:
            t = a + 4 + (w & 0xFF) * 2
            if t + 2 <= len(rom) and 0xED00 <= u16(rom, t) <= 0xED16 and u16(rom, t) % 2 == 0:
                isites.append(a)
    fn = sorted({next(lo for lo, hi in ((0x00AE1C, 0x00AE50), (0x00AE50, 0x00AE5E), (0x00AE70, 0x00AF46), (0x00AFB0, 0x00B038), (0, 0))
                      if lo <= a < hi or (lo, hi) == (0, 0)) for a in isites})
    ok(len(isites) == 28 and fn == [0x00AE1C, 0x00AE50, 0x00AE70, 0x00AFB0], f'IPR literal sites: {len(isites)} in {[hex(x) for x in fn]}')
    ok(all(find_long(rom, 0xFFFFED00 + 2 * i) == [] for i in range(12)), 'no long literal of a priority word')
    print('   word literals 0xED00..0xED16: 28 mov.w sites in the image, all in 0x00AE1C (3), 0x00AE50 (1), 0x00AE70 (12) and 0x00AFB0 (12,')
    print('   reached from task 0\'s loop through 0x00ADD6); no long literal 0xFFFFED00..16 anywhere')


# ------------------------------------------------------------------ pass I
def _sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def out_branches(rom, entry, end):
    """Walk the function [entry, end) from its entry along its own bytes; return every bra / bt / bf target that
    lies OUTSIDE the extent, as (site, target).  (bsr / jsr / jmp targets are the census's own business.)"""
    seen, st, out = set(), [entry], set()
    while st:
        pc = st.pop()
        while entry <= pc < end and pc not in seen:
            seen.add(pc)
            w = u16(rom, pc)
            op = w >> 12
            if op == 0xA:                                       # bra
                t = pc + 4 + 2 * _sx(w & 0xFFF, 12)
                seen.add(pc + 2)
                if entry <= t < end:
                    st.append(t)
                else:
                    out.add((pc, t))
                break
            if (w >> 8) in (0x89, 0x8B, 0x8D, 0x8F):            # bt / bf / bt/s / bf/s
                t = pc + 4 + 2 * _sx(w & 0xFF, 8)
                if entry <= t < end:
                    st.append(t)
                else:
                    out.add((pc, t))
                if (w >> 8) in (0x8D, 0x8F):
                    seen.add(pc + 2)
                    pc += 4
                else:
                    pc += 2
                continue
            if w in (0x000B, 0x002B) or (w & 0xF0FF) in (0x402B, 0x0023):    # rts / rte / jmp / braf
                seen.add(pc + 2)
                break
            if op == 0xB or (w & 0xF0FF) in (0x400B, 0x0003):   # bsr / jsr / bsrf
                seen.add(pc + 2)
                pc += 4
                continue
            pc += 2
    return out


def spilled_calls(rom, lo, hi):
    """For a function whose `jsr @Rn` targets the census could not resolve: every jsr whose register was just
    reloaded from a stack slot, grouped by slot, with the pool longs that are ever stored to that slot."""
    import sh2e_disasm as D
    ins = [(pc, w) for pc, w, t, _ in D.disasm(rom, lo, hi)]
    lit, r0imm, stored, calls = {}, None, {}, {}
    for i, (pc, w) in enumerate(ins):
        n, m = (w >> 8) & 15, (w >> 4) & 15
        if (w >> 12) == 0xD:                                    # mov.l @(disp,pc),Rn
            lit[n] = u32(rom, ((pc + 4) & ~3) + (w & 0xFF) * 4)
        elif (w & 0xFF00) == 0xE000:                            # mov #imm,r0
            r0imm = _sx(w & 0xFF, 8)
        elif (w >> 12) == 0x1 and n == 15:                      # mov.l Rm,@(disp,r15)
            stored.setdefault((w & 15) * 4, set()).add(lit.get(m))
        elif (w & 0xF00F) == 0x0006 and n == 15:                # mov.l Rm,@(r0,r15)
            stored.setdefault(r0imm, set()).add(lit.get(m))
        elif (w & 0xF0FF) == 0x400B:                            # jsr @Rn
            for pc2, w2 in reversed(ins[max(0, i - 6):i]):
                n2, m2 = (w2 >> 8) & 15, (w2 >> 4) & 15
                if (w2 >> 12) == 0x5 and m2 == 15 and n2 == n:   # mov.l @(disp,r15),Rn
                    calls.setdefault((w2 & 15) * 4, []).append(pc)
                    break
                if (w2 & 0xF00F) == 0x000E and m2 == 15 and n2 == n:   # mov.l @(r0,r15),Rn
                    calls.setdefault(r0imm, []).append(pc)
                    break
                if (w2 >> 12) == 0xD and n2 == n:                # a plain literal load: resolved, not a spill
                    break
    return {slot: (len(sites), sorted(stored.get(slot, set()))) for slot, sites in calls.items()}


def pass_i(rom, t10_before, c47_before):
    print('== I  static closure of what task 10 calls before the 0x026634 call (a lower bound) ==')
    if not os.path.exists(CENSUS):
        print('   SKIPPED: disassembly/maps/function_census.json not found')
        return
    import bisect
    fs = [json.loads(l.rstrip().rstrip(',')) for l in open(CENSUS) if l.startswith('{"entry"')]
    by = {int(f['entry'], 16): f for f in fs}
    ents = sorted(by)

    def owner(t):
        return ents[bisect.bisect_right(ents, t) - 1]

    # tail-branch edges the census callee lists omit (its tail-`bra` pass records an edge only when it CREATES the entry)
    extra, n_entry, n_inside = {}, 0, 0
    for a, f in by.items():
        cal = {int(c, 16) for c in f['callees']}
        for site, t in out_branches(rom, a, int(f['end'], 16)):
            if t not in cal:
                extra.setdefault(a, set()).add((site, t))
                if t in by:
                    n_entry += 1
                else:
                    n_inside += 1
    ok((n_entry, n_inside) == (205, 5), f'branches out of a function extent missing from its census callee list: {n_entry} + {n_inside}')
    ok((0x007732, 0x00718A) in extra[0x007716] and by[0x007716]['callees'] == [] and by[0x00718A]['callers'] == ['0x00773A'],
       'the census has no edge 0x007716 -> 0x00718A')
    print(f'   census callee lists omit {n_entry} bra / bt / bf transfers from one function to ANOTHER FUNCTION\'S ENTRY (e.g. 0x007732 bra')
    print(f'   0x00718A in 0x007716, whose callee list is empty) and {n_inside} into the middle of another function: every closure below is')
    print('   given twice -- census lists alone, and census lists + those edges')

    cut = {0x00FDB4, 0x00DCE4, 0x00FACA, 0x00FBA4, 0x00E774}
    roots = set(t10_before) | set(c47_before) | {0x04793C, 0x048732, 0x00E50E}

    def closure(rts, aug, cutset):
        seen, st = set(), list(rts)
        while st:
            a = st.pop()
            if a in seen:
                continue
            seen.add(a)
            if a in cutset or a not in by:
                continue
            st += [int(c, 16) for c in by[a]['callees']]
            if aug:
                st += [owner(t) for site, t in extra.get(a, ())]
        return seen

    seen0, seen = closure(roots, False, cut), closure(roots, True, cut)
    ok(len(seen0) == 604 and len(seen) == 624 and seen0 <= seen, f'closure sizes {len(seen0)} / {len(seen)}')
    used = sorted((a, site, t) for a in seen for site, t in extra.get(a, ()))
    ok(len(used) == 14 and (0x007716, 0x007732, 0x00718A) in used and (0x007034, 0x007082, 0x007BB2) in used, f'omitted edges inside the closure: {len(used)}')
    never = (0x002EDC, 0x00F870, 0x003206, 0x04AA58, 0x040918, 0x0410D4, 0x026698, 0x026642, 0x049CF0, 0x04907C, 0x04A03E, 0x04A94C,
             0x010CC0, 0x00AE70, 0x010D10, 0x00773A, 0x0071A8, 0x0035A4)
    ok(not [a for a in never if a in seen], f'closure reaches {[hex(a) for a in never if a in seen]}')
    post0 = sorted(a for a in seen0 if a in by and '0x00FDB4' in by[a]['callees'])
    post1 = sorted(a for a in seen if a in by and '0x00FDB4' in by[a]['callees'])
    ok(post0 == [0x010124, 0x010198] and post1 == [0x00718A, 0x010124, 0x010198], f'posters {post0} / {post1}')
    # with the event-23 handler followed as well (0x00FDB4 -> 0x00DCE4 row 8 -> 0x00F870), an ACTIVATION is statically reachable
    seen23 = closure(roots | {0x00F870}, True, cut)
    ok(0x002EDC in seen23 and 0x003206 in seen23 and 0x003440 in seen23, 'through event 23: 0x00F870 -> 0x002EDC -> 0x003206 / 0x003440')
    unres = [(f['entry'], f['unresolved_calls']) for a, f in sorted(by.items()) if a in seen and f['unresolved_calls']]
    ok(unres == [('0x00300E', 1), ('0x0035FC', 1), ('0x003BF4', 1), ('0x022760', 2), ('0x0753C8', 10), ('0x094D44', 61), ('0x0BE830', 1)]
       and unres == [(f['entry'], f['unresolved_calls']) for a, f in sorted(by.items()) if a in seen0 and f['unresolved_calls']],
       f'unresolved indirect transfers in the closure: {unres}')
    sp = {a: spilled_calls(rom, a, int(by[a]['end'], 16)) for a in (0x022760, 0x094D44, 0x0753C8)}
    ok(sp[0x022760] == {72: (2, [0x0BE554])} and sp[0x094D44] == {4: (43, [0x0BE990]), 8: (18, [0x0BE980])}
       and sp[0x0753C8] == {4: (10, [0x0BDCB6])}, f'stack-slot calls: {sp}')
    ok([u32(rom, 0x0BE860 + 4 * i) for i in range(5)] == [0x0BEACC, 0x0BEB20, 0x0BEB6C, 0x0BEAE4, 0x0BEB00], 'dispatch table 0x0BE860')
    ok(list(rom[0x003BD4:0x003BDC]) == [14, 12, 10, 8, 6, 4, 2, 0] and [u16(rom, 0x003C1E + 2 * i) for i in range(9)] == [0x4000] * 7 + [0x000B, 0x62F6],
       'shift ladder 0x003C1E and its offset bytes 0x003BD4')
    # every word in the closure's functions that decodes as ldc Rn,sr / ldc.l @Rn+,sr / rte (pool words included)
    srw = sorted({int(by[a]['entry'], 16) for a in seen if a in by and a not in cut
                  for pc in range(a, int(by[a]['end'], 16), 2)
                  if (u16(rom, pc) & 0xF0FF) in (0x400E, 0x4007) or u16(rom, pc) == 0x002B})
    ok(srw == [0x00317C, 0x003190, 0x0034B4, 0x003664, 0x003820, 0x00E6C4, 0x00E6E4, 0x0BE81C, 0x0BE82C],
       f'SR writers in the closure: {[hex(a) for a in srw]}')
    ok({0x003664, 0x003440, 0x0034B4, 0x0035FC, 0x003820} <= seen and by[0x003190]['callees'] == ['0x003664'], 'the switch path behind 0x003190')
    # the level-14 handler (vector 224): what it reaches
    cut224 = set()
    s224, s224a = closure({0x00F6E6}, False, cut224), closure({0x00F6E6}, True, cut224)
    ok(s224 == s224a and not ({0x002EDC, 0x00F870, 0x00FDB4, 0x00DCE4, 0x003206, 0x0035A4} & s224), 'vector 224 handler closure')
    ok({0x00317C, 0x003190, 0x003664, 0x003440} <= s224 and by[0x010B2A]['callees'] == ['0x0BDA70', '0x0BDAAC', '0x0BDB6E', '0x0BDB80'],
       'vector 224: the bracket 0x00317C / 0x003190 IS in its closure, through 0x010800 -> 0x010B2A')
    ret224 = closure({0x00F6E6}, True, {0x010800, 0x00FBA4})
    ok(ret224 == {0x00F6E6, 0x010AD8, 0x010800, 0x00FBA4, 0x011880, 0x0BE81C, 0x0BE82C}
       and by[0x010AD8]['callees'] == ['0x00FBA4', '0x010800', '0x011880'] and by[0x011880]['callees'] == ['0x0BE81C', '0x0BE82C']
       and u16(rom, 0x00F758) == 0x002B, 'vector 224: the returning path is 0x010AD8 -> 0x011880 only, and the handler ends in its own rte')
    print(f'   roots: the {len(t10_before)} calls of task 10 before 0x047C40, the {len(c47_before)} calls of 0x047C40 before 0x026634,')
    print('   and the handlers of the events task 10 itself posts (16 -> 0x04793C, 17 -> 0x048732, 18 -> 0x00E50E);')
    print('   edges out of 0x00FDB4 / 0x00DCE4 replaced by those handlers; 0x00FACA / 0x00FBA4 / 0x00E774 do not return')
    print(f'   {len(seen0)} functions by the census lists, {len(seen)} with the {len(used)} omitted branch edges that start inside the closure:')
    for a, site, t in used:
        print(f'      fn 0x{a:06X}  site 0x{site:06X} -> 0x{t:06X}' + ('' if t in by else f'  (inside 0x{owner(t):06X})'))
    print('   NOT reached in either: 0x002EDC (activate), 0x00F870, 0x003206, 0x0035A4, 0x04AA58, 0x040918, 0x0410D4, 0x026642, 0x026698,')
    print('   0x049CF0, 0x04907C, 0x04A03E, 0x04A94C, 0x010CC0, 0x00AE70, 0x010D10, 0x00773A, 0x0071A8.')
    print('   Callers of 0x00FDB4 in it: 0x010124 (events 16, 18), 0x010198 (event 17) -- and, by the omitted edge 0x007034 -> 0x007716 ->')
    print('   0x00718A, a THIRD poster: event 23, whose row hands the call to 0x00F870 -> 0x002EDC(1).  So "no activation is reachable"')
    print('   is NOT a static fact; that post needs byte [4166] == 1 at 0x007728, which call 31 has just zeroed (passes F, J).')
    print(f'   functions with indirect transfers the census could not resolve: {unres}')
    print('      0x022760: 2 x jsr through stack slot 72, only 0x0BE554 is stored there;  0x094D44: 43 x slot 4 (0x0BE990), 18 x slot 8')
    print('      (0x0BE980);  0x0753C8: 10 x slot 4 (0x0BDCB6);  0x0BE830: dispatch on the typecode byte through table 0x0BE860;')
    print('      0x003BF4: jmp into the shift ladder 0x003C1E;  0x0035FC: jmp through the resume table 0x004090;  0x00300E: jsr through')
    print('      the hook long [0x003F2C], which is 0 -- its six call sites all test that long first (pass A)')
    print('   words that decode as ldc Rn,sr / ldc.l / rte in the closure lie only in 0x00317C, 0x003190 (-> 0x003664 -> 0x003440 -> 0x0034B4')
    print('   -> 0x0035FC -> 0x003820: the task switch, taken only when the mask being restored is 0 and cur != next), 0x00E6C4 / 0x00E6E4')
    print('   and 0x0BE81C / 0x0BE82C')
    print('   closure of the vector-224 handler 0x00F6E6 (same with the omitted edges): no 0x002EDC, 0x00F870, 0x003206, 0x00FDB4, 0x00DCE4')
    print('   or 0x0035A4.  It DOES contain 0x00317C / 0x003190 (and the switch path behind it): 0x010AD8 -> 0x010800 -> 0x010B2A ->')
    print('   0x0BDAAC, on the expiry path 0x010AEE..0x010B20 only, which ends in jmp 0x00FBA4 (never returns).  The returning path is')
    print('   0x010AD8 -> 0x011880 (0x0BE81C / 0x0BE82C), and the handler returns by its own rte at 0x00F758')


# ------------------------------------------------------------------ pass J
def real_task10(rom, warm, t10_sites, list_sites, total=8_000_000):
    """Run 0x003324(0) -> ... -> task 10 -> its jmp 0x0035A4 with EVERY callee executed.  Not executed: the counting
    delay 0x0BEAB8 (returned from at once) and the external-device read 0x006BC4 (r0 = 2 for device 17, bit 1 set = the
    path of 0x047C40 that reaches the list; else 0).  On-chip register reads give 0; when the code spins in a loop of
    at most 24 bytes that re-reads one register, the value that register returns is inverted (the wait ends).  RAM
    starts as the emulator's zero (the state after the reset DMA for 0xFFFF4000..0xFFFFBF9F; ONE possible state for
    the rest), plus the marker word for `warm`."""
    import collections
    e = SREmu(rom)
    if warm:
        e.ram_u16(0xFFFF2000, 0xAA55)
    e.set_sr(0x0D0)
    e.R[15] = 0xFFFF12DC
    e.R[4] = 0
    e.pr = FAKE_PC
    e.pc = 0x003324
    top = {site: (i + 1, t) for i, (site, t) in enumerate(t10_sites)}
    lst = {site: (i + 1, t) for i, (site, t) in enumerate(list_sites)}
    w69, svc, masks, flips = [], [], [], []
    cur, in10, steps, sp10 = None, False, 0, None
    last_mask, last_rd = e.imask, (0, None, 0)
    recent = collections.deque(maxlen=256)
    watch = (0x002EDC, 0x00F870, 0x003206, 0x003440, 0x00FDB4, 0x00DCE4, 0x00718A, 0x007716, 0x026634, 0x048732, 0x04793C,
             0x00E50E, 0x04AA58, 0x040918, 0x026698)
    inner_write = e.write

    def wr(a, n, v):
        a &= M32
        if a <= 0xFFFF69E7 and a + n > 0xFFFF69E4:
            w69.append((e.pc, a, n, v & ((1 << (8 * n)) - 1)))
        return inner_write(a, n, v)
    e.write = wr
    while True:
        pc = e.pc
        steps += 1
        if steps >= total or pc in (0x00FBA4, 0x00E774, 0x00FACA):
            raise AssertionError(f'real run: step limit or halt at {pc:06X} in {cur}')
        if pc == 0x00DF14:
            in10 = True
        if pc == 0x0035A4:
            break
        if pc == 0x0BEAB8:
            e.pc = e.pr
            continue
        if pc == 0x006BC4:
            e.R[0] = 2 if (e.R[4] & 0xFF) == 17 else 0
            e.pc = e.pr
            continue
        if in10 and pc in watch:
            svc.append((pc, e.R[4] & 0xFFFF, e.R[5] & 0xFFFF, cur, e.read_u8(0xFFFF4166) if pc == 0x007716 else None))
        if in10 and pc in top:
            if sp10 is None:
                sp10 = e.R[15]
            if e.R[15] == sp10:
                cur = ('task 10 call', ) + top[pc]
        elif in10 and pc in lst and cur and (cur[:2] == ('task 10 call', 53) or cur[0] == 'list call'):
            cur = ('list call', ) + lst[pc]
        nrd = len(e.preads)
        e.step()
        recent.append(pc)
        if len(e.preads) > nrd:
            last_rd = (steps, e.preads[-1][1], e.preads[-1][2])
            del e.preads[:-1]
        if e.imask != last_mask:
            masks.append((pc, last_mask, e.imask))
            last_mask = e.imask
        if steps % 512 == 0 and len(recent) == 256 and max(recent) - min(recent) <= 24 and steps - last_rd[0] < 16:
            a, n = last_rd[1], last_rd[2]
            m = (1 << (8 * n)) - 1
            e.mmios[a] = (e.mmios.get(a, 0) ^ m) & m
            flips.append((cur, min(recent), a))
            recent.clear()
    return e, w69, svc, masks, flips, steps


def pass_j(rom, quick):
    print('== J  task 10 run for real, from the kernel start 0x003324(0) to its jmp 0x0035A4 ==')
    if quick:
        print('   SKIPPED (--quick)')
        return
    emu = SREmu(rom)
    emu.set_sr(0)
    res, calls = run_stub_all(emu, 0x00DF14, 0x00DF14, 0x00E15E, stop_at={0x0035A4})
    t10_sites = [(c[0], c[1]) for c in calls[:-1]]
    emu = SREmu(rom)
    emu.set_sr(0x0D0)
    res, calls = run_stub_all(emu, 0x047C40, 0x047C40, 0x0486EE, r0_for={0x006BC4: 2})
    list_sites = [(c[0], c[1]) for c in calls[4:]]
    ok(len(t10_sites) == 64 and len(list_sites) == 263 and list_sites[35] == (0x047E7E, 0x026634), 'call sites for the labels')
    for warm in (False, True):
        e, w69, svc, masks, flips, steps = real_task10(rom, warm, t10_sites, list_sites)
        name = 'marker word [0xFFFF2000] = 0xAA55 ("warm")' if warm else 'RAM all zero ("cold")'
        # 1. the only writes to 0xFFFF69E4..69E7 in the whole of task 10
        ok([(a, n, v) for pc, a, n, v in w69] == [(0xFFFF69E4 + i, 1, 1) for i in range(4)]
           and all(0x026634 <= pc < 0x026642 for pc, a, n, v in w69)
           and [e.read_u8(0xFFFF69E4 + i) for i in range(4)] == [1, 1, 1, 1], f'writes to 69E4..69E7: {w69}')
        # 2. the mask: 13 from 0x00DF1E to 0x00E150, never below
        i0 = [i for i, m in enumerate(masks) if m[0] == 0x00DF1E]
        i1 = [i for i, m in enumerate(masks) if m[0] == 0x00E150]
        ok(len(i0) == 1 and len(i1) == 1 and masks[i0[0]][1:] == (0, 13) and masks[i1[0]][1:] == (13, 0) and i1[0] == len(masks) - 1,
           'task 10 own SR writes in the real run')
        between = masks[i0[0] + 1:i1[0]]
        ok({m[2] for m in between} == {13, 14} and min(m[2] for m in between) == 13, 'mask between 0x00DF1E and 0x00E150')
        # 3. kernel services
        seen = [x[0] for x in svc]
        ok(not ({0x002EDC, 0x00F870, 0x003206, 0x003440, 0x00718A, 0x04AA58, 0x040918, 0x026698} & set(seen)),
           f'no activation, no queued request, no context save, no event 23, no task function: {[hex(x) for x in set(seen)]}')
        posts = [(x[1], x[3][:2] if x[3] else None) for x in svc if x[0] == 0x00FDB4]
        rows = [(x[1], x[2]) for x in svc if x[0] == 0x00DCE4]
        want = ([(16, ('task 10 call', 17))] if warm else []) + [(18, ('task 10 call', 17)), (17, ('task 10 call', 52))]
        ok(posts == want and rows == [(1, i - 15) for i, _ in want], f'event posts in the real run: {posts} {rows}')
        ok(seen.count(0x026634) == 1 and seen.count(0x048732) == 1 and seen.count(0x00E50E) == 1
           and seen.count(0x04793C) == (1 if warm else 0), 'handlers reached')
        s7716 = [(x[3][:2] if x[3] else None, x[4]) for x in svc if x[0] == 0x007716]
        ok(s7716 == [(('task 10 call', 31), 0)], f'0x007716 is entered once, from call 31, with byte [4166] = 0: {s7716}')
        # 4. end state
        ok(kstate(e) == (4, 10, 10) and 0x00E15A in e.executed and e.sr() == 0, 'task 10 reached its jmp 0x0035A4 at mask 0')
        ok((e.read_u8(0xFFFF4166), e.read_u8(0xFFFF418C), e.read_u8(0xFFFF4198), e.read_u8(0xFFFF4165)) == (0, 0, 0xFF, 36)
           and e.read_u8(0xFFFF5BBE) == 0 and e.read_u8(0xFFFF7FF4) == 0 and e.read_u8(0xFFFF8EDC) == 0, 'end state')
        ok([(a, v) for pc, a, n, v in e.pwrites if a == 0xFFFFF710] == [(0xFFFFF710, 0x0000), (0xFFFFF710, 0x0002)]
           and [a for pc, a, n, v in e.pwrites if 0xFFFFED00 <= a <= 0xFFFFED16] == [0xFFFFED16] + [0xFFFFED00 + 2 * i for i in range(12)],
           'priority words: call 1 then call 54; tick timer bit: cleared (call 3), set (call 61)')
        reg = {}
        for c, lo, a in flips:
            reg.setdefault(a, []).append(c[:2] if c else None)
        print(f'   {name}: {steps} steps, no callee abandoned; {len(flips)} register waits released:')
        print('      ' + '; '.join(f'0x{a:08X} x{len(v)} ({", ".join(sorted({f"{c[0]} {c[1]}" for c in v if c}))})' for a, v in sorted(reg.items())))
        print(f'      writes to 0xFFFF69E4..69E7: {[(f"{pc:06X}", f"{a:08X}", v) for pc, a, n, v in w69]} -- nothing else, bytes 1, 1, 1, 1 at the end')
        print(f'      mask: 13 at 0x00DF1E, then {len(between)} changes, every value 13 or 14, until 0 at 0x00E150')
        print(f'      0x00FDB4 calls: {[(i, c[1]) for i, c in posts]} (event, task-10 call) -> 0x00DCE4 rows {[r for _, r in rows]};  0x002EDC, 0x00F870, 0x003206,')
        print('      0x003440, 0x00718A: never entered;  0x007716 entered once (call 31) with byte [4166] = 0')
        print('      at the jmp 0x0035A4: [4166] = 0, [418C] = 0, [4198] = 0xFF, [4165] = 36, [5BBE] = 0, gate [8EDC] = 0, latch [7FF4] = 0')
    print('   what this is NOT: a proof over all inputs.  It is two input states (register reads 0 except where a wait needed the')
    print('   other value; 0x006BC4(17) = 2; RAM zero / marker).  On it, the warm start also took the cold path (0x04793C reported')
    print('   failure: byte [5B8D] = 1), so both runs post event 17.')


# ------------------------------------------------------------------ pass Z
REV_RANGES = [(0x002000, 0x0040A0), (0x00AE1C, 0x00AF46), (0x00DCE4, 0x010E00), (0x007110, 0x00713C), (0x007368, 0x0073F2),
              (0x0071A8, 0x007886), (0x011960, 0x011CC8), (0x047C40, 0x0486EE), (0x026634, 0x0266E0), (0x01FE34, 0x01FE42),
              (0x0204F8, 0x02053E), (0x049CF0, 0x04A03E), (0x04AA58, 0x04AE6A), (0x040918, 0x04092A), (0x0BEAB8, 0x0BEACC),
              (0x0FFC50, 0x100000)]


def pass_z(rom):
    print('== Z  the bytes decoded here in every 1 MB image under rom/ ==')
    import glob
    n = 0
    for f in sorted(glob.glob(os.path.join(REPO, 'rom', '*.bin'))):
        with open(f, 'rb') as fh:
            b = fh.read()
        if len(b) != len(rom):
            continue
        n += 1
        for lo, hi in REV_RANGES:
            ok(b[lo:hi] == rom[lo:hi], f'{os.path.basename(f)} differs in {lo:#x}..{hi:#x}')
    ok(n >= 1, 'at least the reference bin')
    print(f'   {n} images: the kernel and task records 0x002000..0x00409F, 0x00AE1C..0x00AF45, 0x00DCE4..0x010DFF (tasks, events,')
    print('   tick), the position routines, the tables 0x011960..0x011CC7, 0x047C40..0x0486ED, 0x026634..0x0266DF, 0x0204F8..,')
    print('   0x049CF0.., 0x04AA58.., 0x040918.., 0x0BEAB8.. and the vector table 0x0FFC50..0x0FFFFF are identical in all of them')


def main():
    quick = '--quick' in sys.argv[1:]
    rom = load_rom()
    pass_a(rom)
    pass_a2(rom)
    t10_before = pass_b(rom)
    c47_before = pass_c(rom)
    pass_d(rom)
    pass_e(rom)
    pass_f(rom)
    pass_g(rom)
    pass_h(rom)
    pass_i(rom, t10_before, c47_before)
    pass_j(rom, quick)
    pass_z(rom)
    print(f'ALL PASSES OK  ({CHECKS[0]} assertions)')
    return 0


if __name__ == '__main__':
    sys.exit(main())
