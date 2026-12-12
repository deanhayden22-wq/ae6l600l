#!/usr/bin/env python3
"""Emulation check for the two start/run flags: byte 0xFFFF415C (copied to 0xFFFF65F6) and
word 0xFFFF36BE == 0x4055 (the request that makes the next start run 0x048732).

    python3 scripts/trace/emu_flags_415C_36BE.py            # all passes, exit 0
    python3 scripts/trace/emu_flags_415C_36BE.py A K        # selected passes

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Trace:         disassembly/analysis/flags_415C_36BE_trace.txt

Every pass runs ROM code in scripts/sh2e_emu.py against a Python model written from the bytes,
prints inputs -> outputs and asserts.

  A  the four writers of byte 0xFFFF415C: 0x0079BE, 0x0079F4, 0x007A4C, 0x007A6E (full input grid,
     plus a what-if ROM copy with word 0x0C00A8 != 0 to walk the counter branch)
  B  their callers: 0x007110 (vector-178 body), 0x00713C (vectors 86 / 88), 0x0070BA (task 8),
     0x00F320 / 0x00E986 / 0x00E99C (handlers: which status bit each acknowledges), 0x006FFC, 0x022E8A;
     0x007368 over slot x byte [418C] x byte [4170] (when the period is stored and 0x00773A is reached),
     0x0075DE and 0x0072A2 (the set and the clear of byte [418C])
  C  static: vector table, stubs, task records, event table, the 37-entry table at 0x011968 (slot 36 = parked)
  D  0x010D10 (tick -> events), 0x00FE8E (event 1 -> task 8), 0x00FF82 (event 13 -> task 5; the step is
     queued only when 0x002EDC(5) returns 0), 0x00773A against a model over step x byte [4166] x byte [4198]
     (the +1 count, the re-sync from [4198], the catch-up event), task bodies 0x00E3B2 / 0x048E16 /
     0x00E486 / 0x04A94C (call order)
  E  0x022F1C, 0x022DB0, 0x022F92: the copy, the clear and the reader used by the service handler
  F  static: every resolved store into 0xFFFF415C / 0xFFFF4170 / 0xFFFF36BE over all census functions,
     GBR-relative forms included (which functions hold a GBR base within word / long reach is printed);
     0x022F50 / 0x022F56 (the only values byte 0xFFFF4170 can take); 0x010124 emulated on its cold and
     warm arms (the block clear at 0x010174 is the fourth writer of word 0xFFFF36BE)
  G  0x007B14: the speed constant (1.2e8 / sum of six periods) -> counts per second of the period clock;
     its other writes (long [416C], ring index [41B9], call count [41B8]) and the "six calls first" gate
  H  0x098FE4 (service 0x04 handler) over length x byte [977C] x byte [65F6]; 0x05D070; 0x0990B6; 0x0A96B4
  I  0x09CA18 + 0x09CAEA: which handler each service id reaches in both record tables, over the mode byte
     0xFFFFB450 (a handler is called only when it is 0); 0x09D052 (the one-byte take, only when byte
     0xFFFFB6DF == id); 0x00DCE4 tables
  J  the single-address write path: index 0x060 getter / setter (0x05D7A4 / 0x05E76E); 0x05D032 (0xAA55)
  K  0x048732 run to its return: call list; per-callee write sets in the kept block 0xFFFF2000..0xFFFF3FFF
     with the volatile RAM 0xFFFF4000.. zero (as after the reset fill) and seven kept-block fills; which
     written bytes end with a value that depends on what the kept block held; which bytes are skipped
     when the volatile RAM is not zero and the three gate bytes that do it; the named cells; the
     external-memory traffic (READ commands only; static callee closure); the four callees that read
     that memory, each on BOTH of its arms (2-of-3 vote with and without a three-way mismatch for
     0x02D398 / 0x02E050; 16-bit sum == 0xAA55 and != 0xAA55 for 0x02C226 / 0x02E81E)
  L  0x0461D2 (fine-correction cell index) against a model built on the two definition-named axes;
     byte facts of the learner 0x0463BA; 0x047C40's compare at 0x047D9C
  M  the three volatile gate bytes 0xFFFFA59C / 0xFFFF8E30 / 0xFFFF61E0 that make 0x048732 skip 262 bytes:
     their only stores; 0x04793C (event 16) sets all three to 1 exactly when every warm-start check passed
     and word 0xFFFF36BE is 0x4055; 0x05D032 clears them when it writes 0xAA55

Stubs: 0x00317C / 0x003190 / 0x0BE81C / 0x0BE82C (critical sections; the emulator refuses ldc sr) and
0x00E6E4 / 0x00E6C4 (bit set / clear with SR held) are replaced by their verified contracts
(rtos_core_trace.txt, helpers_wrap_trace.txt).  Pass-local stubs are named in each pass.  On-chip
registers (0xFFFFC000 and up) are a plain byte store whose reads and writes are logged.
No claim here depends on the last bit of a float.  Names are neutral.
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
CENSUS = json.load(open(os.path.join(REPO, 'disassembly', 'maps', 'function_census.json')))['functions']

M32 = 0xFFFFFFFF
CHECKS = 0


def ok(cond, msg):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError(msg)


def u8(a, rom=ROM): return rom[a]
def u16(a, rom=ROM): return struct.unpack('>H', rom[a:a + 2])[0]
def u32(a, rom=ROM): return struct.unpack('>I', rom[a:a + 4])[0]
def f32(a, rom=ROM): return struct.unpack('>f', rom[a:a + 4])[0]
def sx8(v): return v - 0x100 if v & 0x80 else v
def sx16(v): return v - 0x10000 if v & 0x8000 else v


class Emu(E.Emu):
    """sh2e_emu with on-chip registers as a logged byte store and a full RAM write log."""

    def __init__(self, rom=ROM):
        super().__init__(rom)
        self.periph = {}
        self.pw = []            # (addr, size, value) register writes
        self.pr_log = []        # register reads
        self.wlog = []          # (addr, size, value, tag) RAM writes outside the stack
        self.tag = None
        self.calls = []         # stub call records
        self.init = bytearray(b'\x01' * len(self.init))

    def read(self, a, n):
        a &= M32
        if a >= 0xFFFFC000:
            v = 0
            for i in range(n):
                v = (v << 8) | self.periph.get(a + i, 0)
            self.pr_log.append((a, n))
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
            self.wlog.append((a, n, v & ((1 << (8 * n)) - 1), self.tag))

    def poke(self, a, n, v):
        o = a - E.RAM_LO
        self.ram[o:o + n] = (v & ((1 << (8 * n)) - 1)).to_bytes(n, 'big')

    def peek(self, a, n):
        o = a - E.RAM_LO
        return int.from_bytes(self.ram[o:o + n], 'big')

    def rec(self, addr, name=None, r0=0):
        """Stub addr: record (name, r4, r5, r6) and return r0."""
        nm = name or f'{addr:06X}'

        def fn(em):
            em.calls.append((nm, em.R[4], em.R[5], em.R[6]))
            em.R[0] = r0 & M32
        self.stub(addr, fn=fn)

    def std_stubs(self):
        def enter(em):
            em.calls.append(('00317C', em.R[4], 0, 0))
            em.R[0] = 0
        self.stub(0x00317C, fn=enter)
        self.stub(0x003190, fn=lambda em: em.calls.append(('003190', em.R[4], 0, 0)))
        self.stub(0x0BE81C, fn=lambda em: E.Emu.write(em, em.R[4], 4, 0))
        self.stub(0x0BE82C, fn=lambda em: None)

        def e6e4(em):
            a = em.R[4]
            w = em.read(a, 2)
            w = (w | em.R[5]) if em.R[6] else (w & ~em.R[5])
            em.write(a, 2, w & 0xFFFF)
        self.stub(0x00E6E4, fn=e6e4)

        def e6c4(em):
            a = em.R[4]
            w = em.read(a, 1)
            w = (w | em.R[5]) if (em.R[6] & 0xFFFF) else (w & ~em.R[5])
            em.write(a, 1, w & 0xFF)
        self.stub(0x00E6C4, fn=e6c4)
        return self

    def written(self):
        """Final byte values of everything written (RAM, non-stack)."""
        out = {}
        for a, n, v, _ in self.wlog:
            for i in range(n):
                out[a + i] = (v >> (8 * (n - 1 - i))) & 0xFF
        return out


def census_fn(entry):
    for f in CENSUS:
        if int(f['entry'], 16) == entry:
            return f
    raise KeyError(hex(entry))


TSR10 = 0xFFFFF6E8
A415C, A419A, A419C, A419D, A4170, A4172 = 0xFFFF415C, 0xFFFF419A, 0xFFFF419C, 0xFFFF419D, 0xFFFF4170, 0xFFFF4172


# ------------------------------------------------------------------ A
def pass_A():
    print('A. the four writers of byte 0xFFFF415C')
    ok(u16(0x0C00A8) == 0, 'word 0x0C00A8 is 0 in this ROM')
    ok(u32(0x0D8AD0) == 2000000, 'long 0x0D8AD0')

    # 0x0079BE: unconditional
    e = Emu()
    e.call(0x0079BE)
    w = e.written()
    ok(w == {A419C: 1, A419D: 1, A415C: 1, A419A: 0xFF, A419A + 1: 0xFF}, f'0x0079BE write set {w}')
    print('   0x0079BE: [419C] = [419D] = [415C] = 1, word [419A] = 0xFFFF (no input read)')

    # 0x0079F4
    def model_79F4(tsr, c, d, cnt, mode, flag, cal):
        w = {}
        if tsr & 1:
            c = 1
            w[A419C] = 1
        a = sx16(cnt) & M32
        k = sx16(cal) & M32
        if a >= k:
            d = 1
            w[A419D] = 1
        else:
            cnt = (cnt + 1) & 0xFFFF
            w[A419A] = cnt >> 8
            w[A419A + 1] = cnt & 0xFF
        src = d if mode == 2 else c
        tail = False
        if src == 1 and flag == 0:
            w[A415C] = 1
            tail = True
        return w, tail

    n = 0
    for romimg, cal in ((ROM, 0), (None, 5)):
        if romimg is None:
            b = bytearray(ROM)
            b[0x0C00A8:0x0C00AA] = struct.pack('>H', cal)
            romimg = bytes(b)
        for tsr in (0x0000, 0x0001, 0x000E, 0x000F, 0xFFFE, 0xFFFF):
            for c in (0, 1, 2, 0xFF):
                for d in (0, 1, 2, 0xFF):
                    for cnt in (0, 1, 4, 5, 6, 0x7FFF, 0x8000, 0xFFFF):
                        for mode in (0, 1, 2, 3, 0xFF):
                            for flag in (0, 1, 2, 0x80, 0xFF):
                                e = Emu(romimg)
                                e.periph[TSR10] = tsr >> 8
                                e.periph[TSR10 + 1] = tsr & 0xFF
                                e.poke(A419C, 1, c); e.poke(A419D, 1, d); e.poke(A419A, 2, cnt)
                                e.poke(A4170, 1, mode); e.poke(A415C, 1, flag)
                                e.rec(0x007160)
                                e.call(0x0079F4)
                                mw, mt = model_79F4(tsr, c, d, cnt, mode, flag, cal)
                                ok(e.written() == mw, f'0x0079F4 writes tsr={tsr:04X} c={c} d={d} cnt={cnt:04X} '
                                   f'mode={mode} flag={flag} cal={cal}: {e.written()} != {mw}')
                                ok((len(e.calls) == 1) == mt, '0x0079F4 tail call to 0x007160')
                                ok(not e.pw, '0x0079F4 writes no register')
                                n += 1
    print(f'   0x0079F4: {n} states (status word x [419C] x [419D] x [419A] x [4170] x [415C], cal 0 and what-if 5): '
          'exact write set and the tail call to 0x007160')
    # the facts the ANSWER leans on, read off the model for this ROM (cal = 0, mode != 2)
    for flag0, c0, tsr in ((0, 0, 1), (0, 1, 0), (0, 0, 0), (1, 1, 1)):
        e = Emu()
        e.periph[TSR10 + 1] = tsr
        e.poke(A419C, 1, c0); e.poke(A419D, 1, 1); e.poke(A419A, 2, 0xFFFF); e.poke(A4170, 1, 0); e.poke(A415C, 1, flag0)
        e.rec(0x007160)
        e.call(0x0079F4)
        print(f'   0x0079F4 [415C]={flag0} [419C]={c0} status bit0={tsr} -> [415C]={e.peek(A415C, 1)} '
              f'[419C]={e.peek(A419C, 1)} 0x007160 called={bool(e.calls)}')
        ok(e.peek(A415C, 1) == (1 if (flag0 == 1 or c0 == 1 or tsr) else 0), 'set rule')

    # 0x007A4C
    n = 0
    for mode in range(256):
        for flag in (0, 1, 0xFF):
            for c in (0, 1):
                e = Emu()
                e.periph[TSR10 + 1] = 0x0F
                e.poke(A4170, 1, mode); e.poke(A415C, 1, flag); e.poke(A419C, 1, c)
                e.call(0x007A4C)
                mw = {A419C: 0}
                if mode != 2:
                    mw[A415C] = 0
                ok(e.written() == mw, f'0x007A4C mode={mode}: {e.written()}')
                ok(e.pw == [(TSR10, 2, 14)], f'0x007A4C register write {e.pw}')
                ok(e.pr_log == [(TSR10, 2), (TSR10, 2)], '0x007A4C reads the status word before and after')
                n += 1
    print(f'   0x007A4C: {n} states: [419C] = 0; [415C] = 0 unless byte [4170] == 2; word 0xFFFFF6E8 read, '
          ':= 0x000E (only bit 0 written as 0), read')

    # 0x007A6E
    n = 0
    for romimg, cal in ((ROM, 0), (None, 5), (None, 0x8000)):
        if romimg is None:
            b = bytearray(ROM)
            b[0x0C00A8:0x0C00AA] = struct.pack('>H', cal)
            romimg = bytes(b)
        for mode in (0, 1, 2, 3, 0xFF):
            for flag in (0, 1):
                e = Emu(romimg)
                e.poke(A4170, 1, mode); e.poke(A415C, 1, flag); e.poke(A419D, 1, 1); e.poke(A419A, 2, 0x1234)
                e.call(0x007A6E)
                mw = {A419A: 0, A419A + 1: 0}
                if cal > 0:                       # cmp/pl on the zero-extended word
                    mw[A419D] = 0
                    if mode == 2:
                        mw[A415C] = 0
                ok(e.written() == mw, f'0x007A6E cal={cal} mode={mode}: {e.written()} != {mw}')
                n += 1
    print(f'   0x007A6E: {n} states: word [419A] = 0 always; with word 0x0C00A8 == 0 (this ROM) nothing else; '
          'what-if cal > 0: [419D] = 0 and, only for byte [4170] == 2, [415C] = 0')


# ------------------------------------------------------------------ B
def pass_B():
    print('B. callers of the writers')
    # 0x007110: gate byte [4172]
    for gate in (0, 1, 2, 0x80, 0xFF):
        for mode in (0, 1, 2):
            for cal90 in (False, True):
                romimg = ROM
                if cal90:
                    b = bytearray(ROM); b[0x0C00AA] = 90; romimg = bytes(b)
                e = Emu(romimg)
                e.poke(A4172, 1, gate); e.poke(A4170, 1, mode); e.poke(A415C, 1, 1); e.poke(A419C, 1, 1)
                for a in (0x0076D2, 0x007368, 0x007C24, 0x0076B0):
                    e.rec(a)
                e.call(0x007110)
                names = [c[0] for c in e.calls]
                if gate == 0:
                    want = ['0076D2', '007368'] + (['007C24'] if cal90 else []) + ['0076B0']
                    ok(e.peek(A419C, 1) == 0, '[419C] cleared')
                    ok(e.peek(A415C, 1) == (1 if mode == 2 else 0), '[415C] cleared unless mode 2')
                    ok(e.pw == [(TSR10, 2, 14)], 'status bit 0 acknowledged')
                else:
                    want = ['0076B0']
                    ok(e.written() == {} and not e.pw, 'gate != 0: nothing written')
                ok(names == want, f'0x007110 gate={gate} calls {names}')
    ok(u8(0x0C00AA) == 0, 'byte 0x0C00AA is 0 in this ROM (0x007C24 not called)')
    print('   0x007110: byte [4172] == 0 -> 0x007A4C, 0x0076D2, 0x007368 (and 0x007C24 only if byte 0x0C00AA == 90; '
          'it is 0), then 0x0076B0;  [4172] != 0 -> 0x0076B0 only, no RAM or register write')

    # 0x00713C
    for gate in (0, 1, 0xFF):
        for arg in (0, 1):
            e = Emu()
            e.poke(A4172, 1, gate); e.poke(A419A, 2, 0x55AA); e.poke(A415C, 1, 1)
            e.rec(0x007704)
            e.call(0x00713C, regs={4: arg})
            if gate == 0:
                ok(e.peek(A419A, 2) == 0 and e.calls == [('007704', arg, e.calls[0][2], e.calls[0][3])],
                   '0x00713C gate 0')
            else:
                ok(e.written() == {} and not e.calls, '0x00713C gated off')
            ok(e.peek(A415C, 1) == 1, '0x00713C never clears [415C] in this ROM')
    print('   0x00713C: byte [4172] == 0 -> 0x007A6E then 0x007704(r4);  else nothing.  [415C] untouched (cal 0)')

    # handlers: which status bit each acknowledges
    e = Emu()
    for a in (0x007110, 0x007D26, 0x00BB6C):
        e.rec(a)
    e.call(0x00F320)
    ok(e.pw == [(TSR10, 2, 11)] and [c[0] for c in e.calls] == ['007110', '007D26', '00BB6C'], '0x00F320')
    e = Emu(); e.rec(0x00713C); e.rec(0x00DBC0)
    e.call(0x00E986)
    ok(e.pw == [(0xFFFFF42C, 2, 0x00FD)] and e.calls[0][:2] == ('00713C', 0) and e.calls[1][0] == '00DBC0', '0x00E986')
    e = Emu(); e.rec(0x00713C); e.rec(0x00DBF4)
    e.call(0x00E99C)
    ok(e.pw == [(0xFFFFF42C, 2, 0x00FB)] and e.calls[0][:2] == ('00713C', 1) and e.calls[1][0] == '00DBF4', '0x00E99C')
    print('   0x00F320 (vector 178): word 0xFFFFF6E8 := 0x000B (bit 2 written 0), then 0x007110, 0x007D26, 0x00BB6C')
    print('   0x00E986 (vector 86):  word 0xFFFFF42C := 0x00FD (bit 1), 0x00713C(0), 0x00DBC0')
    print('   0x00E99C (vector 88):  word 0xFFFFF42C := 0x00FB (bit 2), 0x00713C(1), 0x00DBF4')

    # 0x0070BA: task-8 poll inside a critical section at 0xB0
    e = Emu().std_stubs()
    e.rec(0x007338); e.rec(0x007160)
    e.periph[TSR10 + 1] = 1
    e.poke(A415C, 1, 0)
    e.call(0x0070BA)
    ok([c[0] for c in e.calls] == ['00317C', '007338', '007160', '003190'], f'0x0070BA order {e.calls}')
    ok(e.calls[0][1] == 0xB0 and e.peek(A415C, 1) == 1, '0x0070BA mask 0xB0 and the set')
    print('   0x0070BA: 0x00317C(0xB0); 0x007338; 0x0079F4 (-> [415C] = 1 and 0x007160 when the status bit is seen); 0x003190')

    # 0x006FFC (writer of the gate byte [4172]) and 0x022E8A (its only caller)
    for old in (0, 1, 2, 0xFF):
        for new in (0, 1, 2, 0x101, 0xFF):
            e = Emu().std_stubs()
            e.rec(0x00717C)
            e.poke(A4172, 1, old)
            e.call(0x006FFC, regs={4: new})
            nb = new & 0xFF
            if nb == old:
                ok(e.written() == {} and not e.calls, '0x006FFC unchanged value')
            else:
                ok(e.peek(A4172, 1) == nb, '0x006FFC stores the byte')
                ok(('00717C' in [c[0] for c in e.calls]) == (nb == 1), '0x006FFC calls 0x00717C only on a change to 1')
    for w2220 in (0, 1, 0x7FFF, 0x8000, 0xFFFF):
        for b65e9 in (0, 1, 2):
            for b6620 in (0, 1, 2):
                e = Emu()
                e.rec(0x006FFC)
                e.poke(0xFFFF2220, 2, w2220); e.poke(0xFFFF65E9, 1, b65e9); e.poke(0xFFFF6620, 1, b6620)
                e.call(0x022E8A)
                want = 1 if (b65e9 == 1 or b6620 == 1 or w2220 != 0) else 0
                ok(e.peek(0xFFFF65F5, 1) == want and e.calls == [('006FFC', want, e.calls[0][2], e.calls[0][3])],
                   f'0x022E8A {w2220:04X} {b65e9} {b6620}')
    print('   0x006FFC(r4): byte [4172] := r4 when it differs; on a change to 1 also 0x00717C inside a 0xB0 section')
    print('   0x022E8A: byte [65F5] = 1 if byte [65E9] == 1 or byte [6620] == 1 or word [2220] != 0, else 0; then 0x006FFC([65F5])')

    # 0x007368: when the period is stored and 0x00773A is reached.  0x0073F2 (slot tracking, not decoded) and
    # 0x0075DE are stubbed, so byte [4165] and byte [418C] stay as set.
    n = 0
    for slot in range(37):
        flag = u8(0x011969 + 2 * slot)
        for sync in (0, 1, 2):
            for mode in (0, 1, 2):
                e = Emu()
                for a in (0x0073F2, 0x0075DE, 0x00773A):
                    e.rec(a)
                e.poke(0xFFFF4165, 1, slot); e.poke(0xFFFF418C, 1, sync); e.poke(A4170, 1, mode)
                e.poke(0xFFFF4178, 4, 0x00123456); e.poke(0xFFFF4174, 4, 0x77777777); e.poke(0xFFFF417C, 4, 0x11112222)
                for i, b in enumerate((0x00, 0x20, 0x00, 0x00)):
                    e.periph[0xFFFFF434 + i] = b                      # time stamp 0x00200000
                for i, b in enumerate((0xCA, 0xFE, 0x00, 0x01)):
                    e.periph[0xFFFFF6D0 + i] = b
                e.call(0x007368)
                names = [(c[0], c[1]) for c in e.calls]
                want = [('0073F2', names[0][1])]
                if slot == 0:
                    want.append(('0075DE', 0))
                elif slot == 18:
                    want.append(('0075DE', 6))
                work = (sync == 1) and bool(flag & 0x80)
                if work and mode != 2:
                    want.append(('00773A', names[-1][1]))
                ok(names == want, f'0x007368 slot {slot} [418C]={sync} [4170]={mode}: {names} != {want}')
                ok(e.peek(0xFFFF4184, 4) == 0x00200000 and e.peek(0xFFFF4180, 4) == 0x11112222
                   and e.peek(0xFFFF417C, 4) == 0xCAFE0001, '0x007368 unconditional stores')
                if work:
                    ok(e.peek(0xFFFF4174, 4) == 0x00200000 - 0x00123456 and e.peek(0xFFFF4178, 4) == 0x00200000,
                       'period stored on a marked slot')
                else:
                    ok(e.peek(0xFFFF4174, 4) == 0x77777777 and e.peek(0xFFFF4178, 4) == 0x00123456, 'period untouched')
                n += 1
    print(f'   0x007368 ({n} states: slot 0..36 x byte [418C] 0/1/2 x byte [4170] 0/1/2): always long [4184] = long '
          '[0xFFFFF434], [4180] = [417C], [417C] = long [0xFFFFF6D0], 0x0073F2; 0x0075DE(0) at slot 0, 0x0075DE(6) at slot 18;')
    print('      long [4174] = [4184] - [4178] and [4178] = [4184] only when byte [418C] == 1 AND the slot flag has bit 7; '
          'tail 0x00773A only when also byte [4170] != 2')
    # 0x0075DE: the set of byte [418C]; 0x0072A2: the clear
    for sync in (0, 1, 2, 0xFF):
        for mode in (0, 1, 2):
            for arg in (0, 6):
                e = Emu(); e.rec(0x007886)
                e.poke(0xFFFF418C, 1, sync); e.poke(A4170, 1, mode); e.poke(0xFFFF4193, 1, 9); e.poke(0xFFFF418F, 1, 9)
                e.call(0x0075DE, regs={4: arg})
                ok(e.peek(0xFFFF418C, 1) == (1 if sync == 0 else sync), '0x0075DE: [418C] 0 -> 1, otherwise kept')
                ok((e.peek(0xFFFF4193, 1), e.peek(0xFFFF418F, 1)) == ((0, 0) if sync == 0 else (9, 9)), '0x0075DE side bytes')
                ok([(c[0], c[1]) for c in e.calls] == ([] if mode == 2 else [('007886', arg)]), '0x0075DE tail 0x007886(r4)')
    for sync in (0, 1, 2):
        for mode in (0, 1, 2):
            e = Emu()
            for a in (0x0076B0, 0x007716, 0x0076C2):
                e.rec(a)
            e.poke(0xFFFF418C, 1, sync); e.poke(A4170, 1, mode); e.poke(0xFFFF4165, 1, 7)
            e.call(0x0072A2)
            ok(e.peek(0xFFFF4165, 1) == 36 and e.peek(0xFFFF417C, 4) == M32 and e.peek(0xFFFF4188, 4) == 0, '0x0072A2 stores')
            ok(e.peek(0xFFFF418C, 1) == (0 if sync == 1 else sync), '0x0072A2: [418C] 1 -> 0')
            want = ['0076B0'] + ((['007716'] if mode != 2 else []) + ['0076C2'] if sync == 1 else [])
            ok([c[0] for c in e.calls] == want, f'0x0072A2 calls {e.calls}')
    # the stores 0x007886 makes to byte [4198]: r14 = r4 and r11 = r4 + 12 (bytes only)
    ok(u16(0x00788A) == 0x6E43 and u16(0x007892) == 0x6B43 and u16(0x0078AA) == 0x7B0C and u32(0x0078E4) == 0xFFFF4198
       and u16(0x00789C) == 0xDC11 and [u16(a) for a in (0x0078DA, 0x0078DC, 0x00793E, 0x007940)] == [0x2CE0, 0x2CB0, 0x2CE0, 0x2CB0],
       '0x007886: mov.b r14,@r12 / mov.b r11,@r12 with r12 = 0xFFFF4198, r14 = r4, r11 = r4 + 12')
    print('   0x0075DE(r4): byte [418C] 0 -> 1 (with [4193] = [418F] = 0), then tail 0x007886(r4) unless byte [4170] == 2;  '
          '0x0072A2: byte [4165] = 36, long [417C] = -1, f32 [4188] = 0, byte [418C] 1 -> 0')
    print('   0x007886(r4 = 0 or 6): its four stores to byte [4198] write r4 or r4 + 12 (0x0078DA / 0x0078DC / 0x00793E / 0x007940)')


# ------------------------------------------------------------------ C
def pass_C():
    print('C. static: vectors, stubs, task records, event table, slot table')
    VBR = 0x000FFC50
    for vec, stub, handler in ((178, 0x00282C, 0x00F320), (86, 0x0021CC, 0x00E986), (88, 0x0021E4, 0x00E99C),
                               (192, 0x00288C, 0x00F518)):
        ok(u32(VBR + 4 * vec) == stub, f'vector {vec}')
        ok(u32(stub + 16) == handler, f'stub {stub:06X} handler')
        ok([v for v in range(64, 232) if u32(VBR + 4 * v) == stub] == [vec], 'stub used by one vector')
        print(f'   vector {vec}: table word 0x{VBR + 4 * vec:06X} = 0x{stub:06X}, handler long at stub+16 = 0x{handler:06X}')
    for tid, entry in ((5, 0x00E486), (8, 0x00E3B2), (10, 0x00DF14)):
        ok(u32(0x003F84 + 16 * tid + 8) == entry, f'task {tid} entry')
    ev = [u32(0x011BD4 + 4 * i) for i in range(15)]
    ok(ev[1] == 0x00FE8E and ev[13] == 0x00FF82 and ev[0] == 0x00FE5C and ev[14] == 0x00FFBE, 'event table')
    print('   task records: id 5 -> 0x00E486, id 8 -> 0x00E3B2, id 10 -> 0x00DF14;  event table 0x011BD4: '
          '[1] = 0x00FE8E, [13] = 0x00FF82')
    # the table at 0x011968: {next slot, flags}; 37 entries.  Slots 0..35 are the cycle (bit 7 of the flag byte
    # on every third one); entry 36 = {36, 0x00} points at itself: the parked value 0x0072A2 gives byte [4165]
    nxt = [u8(0x011968 + 2 * i) for i in range(37)]
    flg = [u8(0x011969 + 2 * i) for i in range(37)]
    marked = [i for i in range(37) if flg[i] & 0x80]
    ok(marked == list(range(0, 36, 3)), f'bit-7 slots {marked}')
    ok(len(marked) * 2 == 24, '12 marked slots per 36 = 24 per two passes of the table')
    ok(nxt[36] == 36 and flg[36] == 0, 'entry 36 = {0x24, 0x00}: parked, points at itself')
    ok(all(n <= 36 for n in nxt), 'every next-slot byte stays inside the 37 entries')
    ok(u16(0x0072A2) == 0xE324 and u16(0x0072B2) == 0x2230 and u32(0x007318) == 0xFFFF4165,
       '0x0072A2: mov #36,r3 ... mov.b r3,@r2 with r2 = 0xFFFF4165')
    ok(u16(0x0073F2) == 0xE224 and u16(0x007406) == 0x3327 and u16(0x007408) == 0x8F02,
       '0x0073F2: mov #36,r2 / cmp/gt r2,r3 / bf/s -- a slot number above 36 is the only one refused')
    for name in ('ae5l600l.bin', 'AE5L600L 20g rev 20.19e.bin'):
        b = open(os.path.join(REPO, 'rom', name), 'rb').read()
        ok(b[0x011968:0x0119B2] == ROM[0x011968:0x0119B2], f'{name}: slot table')
    # slots whose "next" is not slot + 1: the three places the table jumps or holds
    odd = [(i, nxt[i]) for i in range(36) if nxt[i] != (i + 1) % 36]
    print(f'   table 0x011968: 37 two-byte entries (same in stock, 20.19c, 20.19e); flag bit 7 set at slots {marked}; '
          f'next-slot bytes that are not slot + 1: {odd}; entry 36 = (36, 0x00), the parked slot 0x0072A2 writes')
    ok(u8(0x0119B8 + 0) == 0 and u8(0x0119B8 + 6) == 1 and u8(0x0119B8 + 12) == 2 and u8(0x0119B8 + 18) == 3, '0x0119B8')
    # task 10 (0x00DF14): 0x007034 (-> 0x0079BE) is called before 0x047C40 (-> 0x022F1C), in straight-line code
    seq, cond, last = [], [], {}
    for pc in range(0x00DF14, 0x00E15E, 2):
        w = u16(pc)
        if (w >> 12) == 0xD:
            last[(w >> 8) & 15] = u32(((pc + 4) & ~3) + (w & 0xFF) * 4)
        elif (w & 0xF0FF) == 0x400B and ((w >> 8) & 15) in last:
            seq.append((pc, last[(w >> 8) & 15]))
        elif (w >> 8) in (0x89, 0x8B, 0x8D, 0x8F) and 0x00DFD4 <= pc <= 0x00E10A:
            cond.append(pc)
    tg = [t for _, t in seq]
    ok((0x00DFD4, 0x007034) in seq and (0x00E10A, 0x047C40) in seq and tg.index(0x007034) < tg.index(0x047C40), 'task 10 order')
    ok(all(not (0x00DFD4 <= c <= 0x00E026 or 0x00E0D8 <= c <= 0x00E10A) for c in cond),
       f'no conditional branch on the path between the two calls: {[hex(c) for c in cond]}')
    ok(u16(0x00E026) == 0xA057 and 0x00E026 + 4 + 2 * 0x057 == 0x00E0D8, 'bra over the literal pool')
    print('   task 10: jsr 0x007034 at 0x00DFD4, bra 0x00E0D8 at 0x00E026 (over the pool), jsr 0x047C40 at 0x00E10A')
    # table 1 record 7 (event 22) and the calibration cells this trace quotes, in the three bins the project compares
    ok(u16(0x011C48) == 2 and u16(0x011C4A) == 0 and u32(0x011C4C) == 0x0000E5A2, 'table 1 record 7')
    for name in ('ae5l600l.bin', 'AE5L600L 20g rev 20.19c.bin', 'AE5L600L 20g rev 20.19e.bin'):
        b = open(os.path.join(REPO, 'rom', name), 'rb').read()
        ok(u32(0x0D8AD0, b) == 2000000 and u16(0x0C00A8, b) == 0 and u8(0x0C00AA, b) == 0, f'{name}: position cal')
        ok(f32(0x0D2EE0, b) == (0.5 if name == 'ae5l600l.bin' else 1.0) and f32(0x0D2EE4, b) == 0.25,
           f'{name}: advance multiplier cal')
        ok(b[0x09B770:0x09B940] == ROM[0x09B770:0x09B940], f'{name}: record tables')
    print('   stock, 20.19c, 20.19e: long 0x0D8AD0 = 2,000,000, word 0x0C00A8 = 0, byte 0x0C00AA = 0, f32 0x0D2EE4 = 0.25, '
          'record tables 0x09B770..0x09B93F identical;  f32 0x0D2EE0 = 0.5 in stock, 1.0 in 20.19c and 20.19e')
    # CMT1 set-up words (function 0x010C9C): 0x00C0 -> 0xFFFFF718, 0x09C3 -> 0xFFFFF71C
    ok(u16(0x010DC4) == 0x00C0 and u16(0x010DC6) == 0xF718 and u16(0x010DC8) == 0x09C3 and u16(0x010DCA) == 0xF71C,
       'tick timer literals')
    print('   tick timer literals at 0x010DC4..: 0x00C0 -> word 0xFFFFF718, 0x09C3 (2499) -> word 0xFFFFF71C')


# ------------------------------------------------------------------ D
def stub_all_callees(e, entry, keep=()):
    for c in census_fn(entry)['callees']:
        a = int(c, 16)
        if a not in keep:
            e.rec(a)


def pass_D():
    print('D. when the writers and the copy / clear run')
    # 0x010D10: tick -> events
    e = Emu()
    e.rec(0x00FDB4)
    cnt = 0xFE
    e.poke(0xFFFF5BBE, 1, cnt)
    hist = {0: 0, 1: 0, 3: 0, 4: 0}
    for k in range(512):
        e.calls.clear()
        e.call(0x010D10)
        cnt = (cnt + 1) & 0xFF
        want = [0] + ([1] if (cnt & 3) == 3 else []) + ([3, 4] if (cnt & 7) == 5 else [])
        got = [c[1] for c in e.calls]
        ok(got == want and e.peek(0xFFFF5BBE, 1) == cnt, f'0x010D10 tick {k}: {got} != {want}')
        for g in got:
            hist[g] += 1
    ok(hist == {0: 512, 1: 128, 3: 64, 4: 64}, f'event counts {hist}')
    print(f'   0x010D10 x 512 ticks: event 0 every tick, event 1 on 1 tick in 4 ((count & 3) == 3), '
          f'events 3 and 4 on 1 tick in 8  {hist}')
    # events 15 and up leave 0x00FDB4 through 0x00DCE4(1, event + 0xFFF1, ...); 0x00DCE4 keeps the low word: event - 15
    for ev in (15, 16, 17, 22):
        e = Emu(); e.rec(0x00DCE4)
        e.call(0x00FDB4, regs={4: ev, 5: 0})
        ok(len(e.calls) == 1 and e.calls[0][1] == 1 and (e.calls[0][2] & 0xFFFF) == ev - 15, f'0x00FDB4({ev})')
    print('   0x00FDB4(event >= 15) -> 0x00DCE4(1, event - 15 in the low word, &arg): 22 -> record 7, 17 -> record 2, 16 -> record 1')
    # event 1 -> task 8; event 13 -> task 5 with its argument queued
    e = Emu().std_stubs()
    e.rec(0x002EDC, r0=0); e.rec(0x0107B6); e.rec(0x0107F4)
    e.call(0x00FE8E)
    ok(('002EDC', 8) == e.calls[1][:2], f'0x00FE8E activates id 8: {e.calls}')
    # 0x00FF82: the argument is queued only when 0x002EDC(5) returns 0 (rtos_core_trace.txt: it returns 0, or 4
    # when the id's activation count is used up and nothing is queued)
    for ret in (0, 1, 2, 4, -1):
        for arg in (0, 5, 23):
            for idx in (0, 1):
                e = Emu().std_stubs()
                e.rec(0x002EDC, r0=ret); e.rec(0x0107B6); e.rec(0x0107F4)
                e.poke(0xFFFF5B78, 1, idx); e.poke(0xFFFF5B70, 4, 0xAAAAAAAA); e.poke(0xFFFF5B74, 4, 0xBBBBBBBB)
                e.call(0x00FF82, regs={4: arg})
                names = [c[:2] for c in e.calls]
                ok(names[0] == ('00317C', 0xE0) and names[1] == ('002EDC', 5) and names[-1][0] == '003190', '0x00FF82 frame')
                q = [e.peek(0xFFFF5B70, 4), e.peek(0xFFFF5B74, 4)]
                if ret == 0:
                    want = [0xAAAAAAAA, 0xBBBBBBBB]; want[idx] = arg
                    ok(names[2] == ('0107F4', 5) and q == want and e.peek(0xFFFF5B78, 1) == (idx + 1) % 2,
                       '0x00FF82: activation accepted -> 0x0107F4(5), argument queued, index wraps at 2')
                else:
                    ok(names[2] == ('0107B6', 5) and q == [0xAAAAAAAA, 0xBBBBBBBB] and e.peek(0xFFFF5B78, 1) == idx,
                       '0x00FF82: activation refused -> 0x0107B6(5), queue untouched')
    # every call site of 0x002EDC: seven pass a literal id in the delay slot, the eighth (in 0x00F870) a register
    sites = {}
    for pc, fn in pool_users(0x00002EDC):
        w = u16(pc + 4)
        sites[pc + 2] = (w & 0xFF) if (w >> 8) == 0xE4 else None
    ok(sites == {0x00F8C8: None, 0x00FE6C: 7, 0x00FE9E: 8, 0x00FEFC: 11, 0x00FF2E: 9, 0x00FF60: 12, 0x00FF94: 5, 0x00FFD0: 6},
       f'0x002EDC call sites {sites}')
    print('   0x002EDC call sites with a literal id: 0x00FE6C (7), 0x00FE9E (8), 0x00FEFC (11), 0x00FF2E (9), 0x00FF60 (12), '
          '0x00FF94 (5), 0x00FFD0 (6); 0x00F8C8 passes a register')
    print('   0x00FE8E (event 1): 0x002EDC(8).   0x00FF82 (event 13, r4 = arg): 0x002EDC(5); when that returns 0: '
          '0x0107F4(5) and long [0xFFFF5B70 + 4 * byte [5B78]] = arg, index wrapping at 2;')
    print('      when it returns non-zero (1, 2, 4, -1 tried): 0x0107B6(5) and the argument is NOT queued')
    # 0x00773A against a model written from the bytes: the +1 count, the re-sync from byte [4198], the catch-up
    T9D0 = ROM[0x0119D0:0x0119D0 + 24]
    T9B8 = ROM[0x0119B8:0x0119B8 + 24]

    def model(step, flag, req):
        calls = []
        step = (step + 1) & 0xFF
        if step >= 24:                                   # 007758 cmp/ge r11,r2 on the zero-extended byte
            step = 0
        if req != 0xFF:                                  # 00776E cmp/eq / 007770 bt/s 0x007828
            if flag == 0:                                # 007776 tst r0,r0 / 007778 bf/s
                step = req; flag = 1
                calls.append(('00718A', 1))
            elif req != step:                            # 00778E cmp/eq / 007790 bt/s 0x007822
                d = (sx8(req) - sx8(step)) & M32
                if (d & 0xFF) >= 0x80:                   # 00779C cmp/ge r3,r0
                    d = (d + 24) & M32
                if not ((d & 0xFF) > 1):                 # 0077A8 cmp/gt r2,r3 / 0077AA bt/s 0x00781C
                    while d & 0xFF:                      # 007816 tst / 007818 bf/s 0x0077E4
                        if T9D0[step]:
                            calls.append(('0076C2', None))
                        calls.append(('007B14', step)); calls.append(('00FDB4', 13, step))
                        step = (step + 1) & 0xFF
                        d = (d - 1) & M32                # 007810, the delay slot: always
                        if step >= 24:
                            step = 0
                step = req                               # 00781C-007820
            req = 0xFF                                   # 007822-007826
        if flag == 1:                                    # 00782C cmp/eq #1 / 00782E bf/s 0x007874
            if T9D0[step]:
                calls.append(('0076C2', None))
            calls.append(('007B14', step)); calls.append(('00FDB4', 13, step))
            if T9B8[step] != 0xFF:
                calls.append(('0071A8', sx8(T9B8[step]) & M32))
        return step, flag, req, calls

    n = 0
    twice = []
    for step in range(24):
        for flag in (0, 1, 2):
            for req in list(range(24)) + [0xFF]:
                e = Emu()
                for a in (0x0076C2, 0x007B14, 0x00FDB4, 0x0071A8, 0x00718A):
                    e.rec(a)
                e.poke(0xFFFF4167, 1, step); e.poke(0xFFFF4198, 1, req); e.poke(0xFFFF4166, 1, flag)
                e.call(0x00773A)
                got = []
                for c in e.calls:
                    if c[0] == '00FDB4':
                        got.append(('00FDB4', c[1], c[2]))
                    elif c[0] == '0076C2':
                        got.append(('0076C2', None))
                    elif c[0] == '007B14':
                        got.append(('007B14', c[1] & 0xFF))
                    else:
                        got.append((c[0], c[1]))
                ws, wf, wr, wc = model(step, flag, req)
                ok((e.peek(0xFFFF4167, 1), e.peek(0xFFFF4166, 1), e.peek(0xFFFF4198, 1)) == (ws, wf, wr) and got == wc,
                   f'0x00773A step {step} [4166]={flag} [4198]={req}: {got} != {wc}')
                ev = [c[2] for c in wc if c[0] == '00FDB4']
                if req == 0xFF:
                    ok(ws == (step + 1) % 24 and ev == ([ws] if flag == 1 else []), 'no request: +1 mod 24; event iff [4166] == 1')
                if len(ev) == 2:
                    twice.append((step, flag, req, ev))
                n += 1
    ok(all(f == 1 and r == (s + 2) % 24 and ev == [(s + 1) % 24, r] for s, f, r, ev in twice) and len(twice) == 24,
       f'two events exactly when [4166] == 1 and the request is one step past the new count: {twice[:3]}')
    e0 = model(5, 1, 7)
    ok(e0[0] == 7 and [c[2] for c in e0[3] if c[0] == '00FDB4'] == [6, 7], 'example: step 5, request 7 -> events 6, 7')
    print(f'   0x00773A ({n} states: step 0..23 x byte [4166] 0/1/2 x byte [4198] 0..23, 0xFF) agrees with the model:')
    print('      [4198] == 0xFF: [4167] = ([4167] + 1) mod 24;  [4198] != 0xFF: [4167] := [4198] (with [4166] 0 -> 1 and '
          '0x00718A(1) on first use), [4198] := 0xFF;')
    print('      when [4166] != 0 and the request is exactly one past the new count, one extra 0x007B14 / 0x00FDB4(13, count) '
          'first (e.g. 5 -> events 6, 7);  the closing 0x00FDB4(13, [4167]) only when byte [4166] == 1')
    # task bodies: call order
    e = Emu().std_stubs()
    stub_all_callees(e, 0x00E3B2)
    e.call(0x00E3B2)
    order = [c[0] for c in e.calls]
    ok(order.index('0070BA') < order.index('048E16'), f'task 8 order {order}')
    print(f'   task 8 body 0x00E3B2 calls, in order: {" ".join(order)}')
    for gate in (0x00, 0x01, 0xA5, 0xFF):
        e = Emu().std_stubs()
        stub_all_callees(e, 0x048E16)
        e.poke(0xFFFF8EDC, 1, gate)
        e.call(0x048E16)
        order = [c[0] for c in e.calls]
        ok(('022F1C' in order) == (gate == 0), f'0x048E16 gate {gate:02X}: {order}')
        if gate == 0:
            ok(order[:2] == ['058918', '022F1C'] and order.index('022F1C') < order.index('022E8A'), '0x048E16 order')
        print(f'   0x048E16 byte [8EDC] = 0x{gate:02X}: first calls {" ".join(order[:4])}')
    e = Emu().std_stubs()
    stub_all_callees(e, 0x00E486)
    e.stub(0x00FE22, r0=0x12345617)
    e.call(0x00E486)
    c = [x for x in e.calls if x[0] == '04A94C']
    ok(len(c) == 1 and c[0][1] == 0x12345617, 'task 5 hands the dequeued long to 0x04A94C')
    for gate in (0x00, 0x01, 0xA5, 0xFF):
        e = Emu().std_stubs()
        stub_all_callees(e, 0x04A94C)
        e.poke(0xFFFF8EDC, 1, gate)
        e.call(0x04A94C, regs={4: 0x12345617})
        order = [(c[0], c[1]) for c in e.calls]
        if gate == 0:
            ok(order[0] == ('043750', 0x17) and order[1] == ('022DB0', 0x17), f'0x04A94C order {order[:3]}')
        else:
            ok(order == [], '0x04A94C gated off')
    print('   0x04A94C(r4): byte [8EDC] == 0 -> 0x043750(r4 & 0xFF), 0x022DB0(r4 & 0xFF), ...;  != 0 -> no call')


# ------------------------------------------------------------------ E
def pass_E():
    print('E. the copy 0x022F1C, the clear 0x022DB0, the reader 0x022F92')
    for v in range(256):
        e = Emu().std_stubs()
        e.rec(0x006FF6)
        e.poke(A415C, 1, v); e.poke(0xFFFF65F6, 1, 0x33); e.poke(0xFFFF65F7, 1, 0x44)
        e.call(0x022F1C)
        ok(e.peek(0xFFFF65F6, 1) == v, '0x022F1C copy')
        if v == 1:
            ok(e.peek(0xFFFF65F7, 1) == 0 and e.calls[-1][:2] == ('006FF6', 0), '0x022F1C v == 1 extras')
        else:
            ok(e.peek(0xFFFF65F7, 1) == 0x44 and not e.calls, '0x022F1C v != 1')
        e2 = Emu()
        e2.poke(0xFFFF65F6, 1, v)
        e2.call(0x022F92)
        ok(e2.R[0] == (1 if v == 1 else 0) and e2.written() == {}, '0x022F92')
    print('   0x022F1C: byte [65F6] = byte [415C] for all 256 values; when 1: byte [65F7] = 0 and 0x006FF6(0)')
    print('   0x022F92: r0 = 1 iff byte [65F6] == 1 (all 256 values), no write')
    e = Emu(); e.call(0x006FF6, regs={4: 0x1A5})
    ok(e.written() == {0xFFFF4171: 0xA5}, '0x006FF6')
    for u in range(256):
        e = Emu().std_stubs()
        e.poke(0xFFFF65F6, 1, 1); e.poke(0xFFFF4154, 4, 4000)
        e.call(0x022DB0, regs={4: 0x1200 | u})
        k = (u >= 6) + (u >= 12) + (u >= 18)
        sel = 2 if u < 6 else 1 if u < 12 else 0 if u < 18 else 3
        ok(e.peek(0xFFFF65F6, 1) == 0 and e.peek(0xFFFF65F0, 1) == u and e.peek(0xFFFF65F1, 1) == (u - 6 * k) & 0xFF
           and e.peek(0xFFFF65F2, 1) == sel and e.read_f32(0xFFFF65EC) == 1000.0, f'0x022DB0 u={u}')
    print('   0x022DB0(r4): byte [65F6] = 0 for every low byte of r4; [65F0] = u, [65F1] = u - 6k, [65F2] = 2/1/0/3, '
          '[65EC] = float([4154] >> 2)')


# ------------------------------------------------------------------ F
def resolved_stores(lo, hi):
    """Linear constant tracking over every census function: stores whose effective address is in [lo, hi]."""
    from sh2e_disasm import decode
    hits = []
    for f in CENSUS:
        e0, e1 = int(f['entry'], 16), int(f['end'], 16)
        reg = {}
        gbrs = [int(g, 16) for g in (f.get('gbr') or [])]
        for pc in range(e0, e1, 2):
            w = u16(pc)
            op, n, m, d = w >> 12, (w >> 8) & 15, (w >> 4) & 15, w & 15
            ea = None
            if op == 0xD:
                reg[n] = u32(((pc + 4) & ~3) + (w & 0xFF) * 4)
                continue
            if op == 0x9:
                reg[n] = sx16(u16(pc + 4 + (w & 0xFF) * 2)) & M32
                continue
            if op == 0xE:
                reg[n] = sx8(w & 0xFF) & M32
                continue
            if op == 0x7:
                if n in reg:
                    reg[n] = (reg[n] + sx8(w & 0xFF)) & M32
                continue
            if op == 0x6 and d == 3:
                if m in reg:
                    reg[n] = reg[m]
                else:
                    reg.pop(n, None)
                continue
            if op == 0x2 and d in (0, 1, 2):
                if n in reg:
                    ea = reg[n]
            elif op == 0x2 and d in (4, 5, 6):
                if n in reg:
                    reg[n] = (reg[n] - (1 << (d - 4))) & M32
                    ea = reg[n]
            elif op == 0x1:
                if n in reg:
                    ea = (reg[n] + d * 4) & M32
            elif (w >> 8) == 0x80:
                if m in reg:
                    ea = (reg[m] + d) & M32
            elif (w >> 8) == 0x81:
                if m in reg:
                    ea = (reg[m] + d * 2) & M32
            elif op == 0x0 and d in (4, 5, 6):
                if n in reg and 0 in reg:
                    ea = (reg[n] + reg[0]) & M32
            elif (w >> 8) in (0xC0, 0xC1, 0xC2):
                sz = 1 << ((w >> 8) - 0xC0)
                for g in gbrs:
                    a = (g + (w & 0xFF) * sz) & M32
                    if lo <= a <= hi:
                        hits.append((pc, decode(w, pc)[0], a))
            elif op == 0xF and d == 0xA:
                if n in reg:
                    ea = reg[n]
            elif op == 0xF and d == 7:
                if n in reg and 0 in reg:
                    ea = (reg[n] + reg[0]) & M32
            if ea is not None and lo <= ea <= hi:
                hits.append((pc, decode(w, pc)[0], ea))
            if op in (0x3, 0x4, 0x5) or (op == 0x6 and d != 3) or (op == 0x0 and d in (0xC, 0xD, 0xE, 2, 0xA)):
                if op == 0x4 and (w & 0xFF) in (0x0B, 0x2B):
                    reg.pop(0, None)
                else:
                    reg.pop(n, None)
            if (w >> 8) in (0x84, 0x85, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                reg.pop(0, None)
    return hits


def pool_users(value):
    out = []
    for f in CENSUS:
        e0, e1 = int(f['entry'], 16), int(f['end'], 16)
        for pc in range(e0, e1, 2):
            w = u16(pc)
            if (w >> 12) == 0xD and u32(((pc + 4) & ~3) + (w & 0xFF) * 4) == value:
                out.append((pc, int(f['entry'], 16)))
    return out


def pass_F():
    print('F. static: resolved stores and literal users')
    s = sorted(p for p, _, _ in resolved_stores(A415C, A415C))
    ok(s == [0x0079CA, 0x007A46, 0x007A60, 0x007A92], f'stores to [415C]: {[hex(x) for x in s]}')
    users = pool_users(A415C)
    ok(sorted(p for p, _ in users) == [0x0079C8, 0x007A3A, 0x007A5E, 0x007A90, 0x00FC26, 0x022F2A], f'literal users {users}')
    # GBR: mov.b @(disp,gbr) reaches base + 255, mov.w base + 510, mov.l base + 1020.  resolved_stores() already
    # evaluates every GBR-relative store of every function against that function's own GBR value(s).
    near = [(int(f['entry'], 16), int(g, 16)) for f in CENSUS for g in (f.get('gbr') or []) if 0 <= A415C - int(g, 16) <= 1020]
    ok(near == [(0x0040D4, 0xFFFF4024)] and A415C - 0xFFFF4024 == 312, f'GBR bases within 1020 below [415C]: {near}')
    gst = []
    for pc in range(0x0040D4, 0x004210, 2):
        w = u16(pc)
        if (w >> 8) in (0xC0, 0xC1, 0xC2):
            gst.append(((w >> 8) - 0xC0, (w & 0xFF) << ((w >> 8) - 0xC0)))
    ok(sorted(gst) == [(0, 128), (0, 133), (0, 134)] + [(1, 2 * k) for k in range(32)],
       f'GBR-relative stores of 0x0040D4: {sorted(gst)}')
    ok(u16(0x0040E0) == 0x4F13 and u16(0x004200) == 0x4F17, '0x0040D4 saves and restores GBR')
    print(f'   stores resolved to 0xFFFF415C over {len(CENSUS)} functions: 0x0079CA 0x007A46 0x007A60 0x007A92 (no other)')
    print('   literal 0xFFFF415C is loaded at: ' + ' '.join(f'0x{p:06X}' for p, _ in sorted(users)) +
          '  (0x00FC26 and 0x022F2A are loads for a READ)')
    print('   GBR: one census function holds a base within 1020 below it -- 0x0040D4, GBR = 0xFFFF4024 (312 below: outside '
          'mov.b reach 255, inside mov.w 510 / mov.l 1020);')
    print('      its GBR-relative stores are words at +0..+62 and bytes at +128, +133, +134: none lands on 0xFFFF415C')
    s = sorted(p for p, _, _ in resolved_stores(A4170, A4170))
    ok(s == [0x006FF4, 0x00704C], f'stores to [4170]: {[hex(x) for x in s]}')
    ok(sorted(census_fn(0x006FF0)['callers']) == ['0x022F50', '0x022F56'], 'callers of 0x006FF0')
    e = Emu(); e.rec(0x006FF0); e.call(0x022F50)
    ok(e.calls == [('006FF0', 0, e.calls[0][2], e.calls[0][3])], '0x022F50 passes 0')
    for r in range(256):
        e = Emu().std_stubs()
        e.stub(0x0299DC, r0=0x5500 | r)
        e.call(0x022F56)
        want = 1 if r == 2 else 0
        ok(e.peek(A4170, 1) == want and e.peek(0xFFFF65F8, 1) == want, f'0x022F56 r0={r}')
    print('   byte [4170]: stored at 0x006FF4 (0x006FF0, callers 0x022F50 -> 0 and 0x022F56 -> 1 iff 0x0299DC() & 0xFF == 2, '
          'else 0; all 256 returns) and 0x00704C (init, 0).  It is never 2 through these.')
    s = sorted(p for p, _, _ in resolved_stores(A4172, A4172))
    ok(s == [0x007014, 0x007056], f'stores to [4172]: {[hex(x) for x in s]}')
    ok(census_fn(0x006FFC)['callers'] == ['0x022E8A'], 'only caller of 0x006FFC')
    print('   byte [4172]: stored at 0x007014 (0x006FFC, only caller 0x022E8A) and 0x007056 (init, 0)')
    s = sorted(p for p, _, _ in resolved_stores(0xFFFF36BE, 0xFFFF36BF))
    ok(s == [0x05D048, 0x05D076, 0x05E772], f'stores to [36BE]: {[hex(x) for x in s]}')
    users = sorted(p for p, _ in pool_users(0xFFFF36BE))
    ok(users == [0x02C288, 0x047968, 0x047C44, 0x04873E, 0x05D046, 0x05D072, 0x05D7A4, 0x05E76E, 0x0A120E], f'{users}')
    print('   stores resolved to 0xFFFF36BE / BF: 0x05D048 (0xAA55), 0x05D076 (0x4055), 0x05E772 (byte, index 0x060 setter)')
    near = sorted(set(int(f['entry'], 16) for f in CENSUS for g in (f.get('gbr') or []) if 0 <= 0xFFFF36BE - int(g, 16) <= 1020))
    ok(len(near) == 19, f'{len(near)} functions with a GBR base within 1020 below [36BE]')
    print(f'   {len(near)} census functions hold a GBR base within 1020 below 0xFFFF36BE; none of their GBR-relative stores '
          'lands on it (same scan)')
    # the fourth writer, through a running pointer: the cold-start block clear in 0x010124
    ok(u32(0x011CDC) == 0xFFFF2000 and u32(0x011CE0) == 0xFFFF3FFF, 'clear bounds')
    ok([u16(a) for a in (0x010174, 0x010176, 0x01017A, 0x01017C)] == [0x2452, 0x7404, 0x3432, 0x8FFA],
       '010174 mov.l r5,@r4 / add #4,r4 / cmp/hs r3,r4 / bf/s 0x010174')
    for marker, post, cold in ((0xAA55, 0, False), (0xAA55, 1, True), (0x1234, 0, True), (0x55AA, 0, True)):
        e = Emu()
        e.rec(0x010448, r0=0)

        def ev(em, post=post):
            em.calls.append(('00FDB4', em.R[4], em.R[5], 0))
            if em.R[4] == 16:
                em.poke(0xFFFF5B8D, 1, post)        # what the event-16 routine 0x04793C leaves through 0x01001C
        e.stub(0x00FDB4, fn=ev)
        for i in range(0x2000, 0x4000):
            e.ram[i] = 0x5A
        e.poke(0xFFFF2000, 2, marker); e.poke(0xFFFF36BE, 2, 0x4055); e.poke(0xFFFF5B8D, 1, 0)
        e.call(0x010124)
        blk = bytes(e.ram[0x2000:0x4000])
        evs = [c[1] for c in e.calls if c[0] == '00FDB4']
        if cold:
            ok(blk[2:] == bytes(0x1FFE) and blk[:2] == b'\x55\xAA' and e.peek(0xFFFF36BE, 2) == 0, 'cold: longs 2000..3FFC zeroed')
            ok(evs == ([16, 18] if marker == 0xAA55 else [18]), f'cold events {evs}')
            lo = min(a for a, n, v, _ in e.wlog if 0xFFFF2000 <= a < 0xFFFF4000 and n == 4)
            hi = max(a for a, n, v, _ in e.wlog if 0xFFFF2000 <= a < 0xFFFF4000 and n == 4)
            ok((lo, hi) == (0xFFFF2000, 0xFFFF3FFC), 'first and last long of the clear')
        else:
            want = bytearray([0x5A]) * 0x2000
            want[0:2] = b'\xAA\x55'; want[0x16BE:0x16C0] = b'\x40\x55'
            ok(blk == bytes(want) and evs == [16] and not [w for w in e.wlog if 0xFFFF2000 <= w[0] < 0xFFFF4000],
               'warm: block untouched')
    print('   0x010124: marker word [2000] != 0xAA55, or event 16 leaving byte [5B8D] = 1 -> longs 0xFFFF2000..0xFFFF3FFC := 0 '
          '(store 0x010174, so word [36BE] := 0), word [2000] := 0x55AA, event 18;  otherwise the block is not touched')
    ok(census_fn(0x05D070)['callers'] == ['0x098FE4'], 'only caller of 0x05D070')
    ok([i for i in range(0, len(ROM) - 3, 2) if u32(i) == 0x00098FE4] == [0x09B7A0, 0x09B8B4], 'longs equal to 0x00098FE4')
    print('   0x05D070 has one caller (0x098FE4); the long 0x00098FE4 occurs at 0x09B7A0 and 0x09B8B4 only')


# ------------------------------------------------------------------ G
def pass_G():
    print('G. 0x007B14: the speed value and the period clock')
    ok(u32(0x007C04) == 0x4CE4E1C0 and f32(0x007C04) == 120000000.0, 'constant 1.2e8')
    for period in (1000, 20000, 66667, 400000):
        e = Emu()
        e.poke(0xFFFF41B8, 1, 0); e.poke(0xFFFF41B9, 1, 0)
        for k in range(6):
            e.poke(0xFFFF4174, 4, period)
            e.call(0x007B14, regs={4: k})
        ok(e.peek(0xFFFF4154, 4) == period and e.peek(0xFFFF4158, 4) == 6 * period, '0x007B14 sum of six')
        v = e.read_f32(0xFFFF4150)
        ok(abs(v - 1.2e8 / (6 * period)) <= 1e-5 * v, '0x007B14 quotient')
        # if [4150] is rev/min and the six periods span 180 degrees: counts per second = 1.2e8 / 30
        print(f'   six periods of {period} counts -> long [4158] = {6 * period}, f32 [4150] = {v:.3f}')
    for step in (0, 1, 2, 23):
        e = Emu()
        e.call(0x007B14, regs={4: step})
        want = 30.0 * step - 10.0
        if want < 0:
            want += 720.0
        ok(abs(e.read_f32(0xFFFF4168) - want) < 1e-3, '0x007B14 angle')
    print('   f32 [4168] = 30 * step - 10 (+720 when negative): one step is 30 units, 24 steps = 720')
    # the other writes: long [416C] = long [4184]; ring index byte [41B9] (+1, wraps at 6); call count byte [41B8]
    # (+1, stops at 255); the sum and the quotient are written only once the count has reached 6
    for cnt0 in (0, 1, 4, 5, 6, 200, 254, 255):
        for idx0 in range(6):
            e = Emu()
            e.poke(0xFFFF41B8, 1, cnt0); e.poke(0xFFFF41B9, 1, idx0)
            for k in range(6):
                e.poke(0xFFFF41A0 + 4 * k, 4, 1000 + k)
            e.poke(0xFFFF4174, 4, 7777); e.poke(0xFFFF4184, 4, 0x0BADF00D)
            e.poke(0xFFFF4158, 4, 0x11111111); e.poke(0xFFFF4150, 4, 0x22222222)
            e.call(0x007B14, regs={4: 3})
            idx = (idx0 + 1) % 6
            cnt = min(cnt0 + 1, 255)
            ring = [1000 + k for k in range(6)]; ring[idx] = 7777
            ok(e.peek(0xFFFF416C, 4) == 0x0BADF00D and e.peek(0xFFFF4154, 4) == 7777, '0x007B14: [416C] = [4184], [4154] = [4174]')
            ok(e.peek(0xFFFF41B9, 1) == idx and e.peek(0xFFFF41B8, 1) == cnt, '0x007B14 ring index and count')
            ok([e.peek(0xFFFF41A0 + 4 * k, 4) for k in range(6)] == ring, '0x007B14 ring')
            if cnt >= 6:
                ok(e.peek(0xFFFF4158, 4) == sum(ring), '0x007B14 sum written')
                ok(abs(e.read_f32(0xFFFF4150) - 1.2e8 / sum(ring)) <= 1e-5 * 1.2e8 / sum(ring), '0x007B14 quotient written')
            else:
                ok(e.peek(0xFFFF4158, 4) == 0x11111111 and e.peek(0xFFFF4150, 4) == 0x22222222, '0x007B14: fewer than 6 calls: no sum')
    print('   also: long [416C] = long [4184]; byte [41B9] = ([41B9] + 1) mod 6 indexes the ring 0xFFFF41A0; byte [41B8] counts '
          'calls up to 255; [4158] and [4150] are written only when [41B8] >= 6')
    print('   [4150] = 1.2e8 / (sum of the last six step periods).  0x0232B4..0x0232BC copy [4150] to 0xFFFF6624.')
    ok(u16(0x0232B4) == 0xD294 and u32(0x023508) == 0xFFFF4150 and u32(0x02350C) == 0xFFFF6648 and u16(0x0232BA) == 0xE0DC
       and u16(0x0232BC) == 0xFC87, 'bytes of the copy to 0xFFFF6648 - 36 = 0xFFFF6624')
    print('   -> if 0xFFFF6624 is rev/min (VERIFIED-BOTH in docs/verification-status.json) the period clock is 4,000,000 counts/s')


# ------------------------------------------------------------------ H
def pass_H():
    print('H. 0x098FE4, the handler registered for service id 0x04')
    ok(u16(0x05D1D8) == 0x4055 and u32(0x05D250) == 0xFFFF36BE, 'literals of 0x05D070')
    e = Emu(); e.poke(0xFFFF36BE, 2, 0xAA55); e.call(0x05D070)
    ok(e.written() == {0xFFFF36BE: 0x40, 0xFFFF36BF: 0x55}, '0x05D070')
    print('   0x05D070: word [36BE] = 0x4055, nothing else')
    ok(ROM[0x09B770:0x09B778] == bytes(8), 'eight zero bytes at 0x09B770')
    n = 0
    for ln in (0, 1, 2, 0xFFFF, 0x10000, 0x10001):
        for g in (0, 1, 2, 0x80, 0xFF):
            for stop in (0, 1, 2, 0xFF):
                for old in (0xAA55, 0x1234):
                    e = Emu().std_stubs()
                    e.rec(0x00DCE4)
                    resp = []

                    def cfee(em):
                        resp.append((em.R[4], bytes(em.read(em.R[5] + i, 1) for i in range(em.R[6]))))
                    e.stub(0x09CFEE, fn=cfee)
                    post_arg = []

                    def dce4(em):
                        post_arg.append((em.R[4], em.R[5], em.read(em.R[6], 4)))
                    e.stub(0x00DCE4, fn=dce4)
                    e.periph.update({0xFFFFF430: 0x12, 0xFFFFF431: 0x34, 0xFFFFF432: 0x56, 0xFFFFF433: 0x78})
                    e.poke(0xFFFF977C, 1, g); e.poke(0xFFFF65F6, 1, stop); e.poke(0xFFFF36BE, 2, old)
                    e.poke(0xFFFFB71C, 1, 0x77); e.poke(0xFFFFAFFC, 1, 0x77)
                    e.call(0x098FE4, regs={4: ln, 5: 1})
                    w = e.written()
                    ok(e.peek(0xFFFFB024, 4) == 0x12345678, '0x098828 timestamp')
                    if ln & 0xFFFF:
                        ok(e.peek(0xFFFF36BE, 2) == old and not resp and not post_arg, 'length != 0: no action')
                        ok([e.peek(0xFFFFB040 + i, 1) for i in range(5)] == [4, 0, 1, 2, 1], 'record {4, 0, 1}')
                        ok(0xFFFFAE10 not in w, 'length != 0 returns before 0x09EB58')
                        kind = 'L'
                    else:
                        ok(e.peek(0xFFFFAE10, 1) == u8(0x0D88A0) and all(e.peek(0xFFFFAE08 + i, 1) == 0 for i in range(6)),
                           '0x09EB58 / 0x0A6136')
                        if g == 0:
                            ok(e.peek(0xFFFF36BE, 2) == 0x4055 and e.peek(0xFFFFB71C, 1) == 1 and e.peek(0xFFFFAFFC, 1) == 0x77,
                               'branch g == 0')
                            ok(post_arg == [(0, 1, 4)] and resp == [(4, b'\x44'), (4, bytes(8))], f'{post_arg} {resp}')
                            ok(0xFFFFB040 not in w and 0xFFFFB030 not in w, 'no record written here')
                            kind = 'A'
                        elif stop == 1:
                            ok(e.peek(0xFFFF36BE, 2) == 0x4055 and e.peek(0xFFFFAFFC, 1) == 1, 'branch stopped')
                            ok(e.peek(0xFFFFB71C, 1) == 0, '0x0990B6 clears [B71C] again')
                            ok(resp == [(4, b'\x44'), (4, bytes(8))] and not post_arg, 'reply 0x44')
                            ok([e.peek(0xFFFFB030 + 4 * i, 4) for i in range(4)] == [4, 1, 8, 0], 'descriptor {4, 1, 8, 0}')
                            ok(e.peek(0xFFFFB043, 1) == 1 and e.peek(0xFFFFB044, 1) == 1, '0x098832 flags')
                            kind = 'B'
                        else:
                            ok(e.peek(0xFFFF36BE, 2) == old and not resp and not post_arg, 'refused: [36BE] kept')
                            ok([e.peek(0xFFFFB040 + i, 1) for i in range(5)] == [4, 0x22, 2, 2, 1], 'record {4, 0x22, 2}')
                            ok(e.peek(0xFFFFB71C, 1) == 0x77 and e.peek(0xFFFFAFFC, 1) == 0x77, 'refused: flags kept')
                            kind = 'R'
                    n += 1
                    if (ln, old) in ((0, 0xAA55), (1, 0xAA55)) and g in (0, 1) and stop in (0, 1):
                        print(f'   length {ln} byte[977C]={g} byte[65F6]={stop} -> word[36BE]=0x{e.peek(0xFFFF36BE, 2):04X} '
                              f'reply={[r[1].hex() for r in resp]} record={[e.peek(0xFFFFB040 + i, 1) for i in range(3)]} ({kind})')
    print(f'   {n} cases: L length != 0 -> record {{4, 0, 1}} only;  A byte [977C] == 0 -> 0x4055, [B71C] = 1, '
          '0x00DCE4(0, 1, {4}), reply 0x44;')
    print('      B [977C] != 0 and byte [65F6] == 1 -> 0x4055, [AFFC] = 1, reply 0x44, 0x0990B6;  '
          'R otherwise -> record {4, 0x22, 2}, [36BE] untouched')
    # 0x0A96B4: the routine the branch-A post names (table 0 index 1)
    ok(u16(0x011D24) == 3 and u16(0x011D26) == 1 and u32(0x011D28) == 0x000A96B4, 'table 0 record 1')
    for arg in (4, 5):
        e = Emu()
        e.rec(0x0A96D4); e.rec(0x0990B6)
        E.Emu.write(e, 0xFFFF9000, 4, arg)
        e.call(0x0A96B4, regs={4: 0xFFFF9000})
        ok([c[0] for c in e.calls] == (['0A96D4', '0990B6'] if arg == 4 else ['0990B6']), '0x0A96B4')
    print('   table 0 record 1 = {id 3, 1 argument, 0x0A96B4}; 0x0A96B4({4}) calls 0x0A96D4 then 0x0990B6')


# ------------------------------------------------------------------ I
def table_records(base):
    out = []
    a = base
    while u8(a) != 0xFF:
        out.append((u8(a), u32(a + 4), u32(a + 8)))
        a += 12
    out.append((0xFF, u32(a + 4), u32(a + 8)))
    return out


def pass_I():
    print('I. the service dispatcher 0x09CA18 / 0x09CAEA and the record tables')
    full, reduced = table_records(0x09B778), table_records(0x09B88C)
    ok([r[0] for r in full] == [1, 2, 3, 4, 6, 7, 8, 9, 0x0A, 0x10, 0x27, 0x28, 0x31, 0x34, 0x35, 0x37, 0x85, 0xA8,
                                0xAA, 0xB6, 0xB7, 0xB8, 0xFF], 'ids of 0x09B778')
    ok([r[0] for r in reduced] == [1, 2, 3, 4, 6, 7, 8, 9, 0x0A, 0x10, 0x28, 0x85, 0xB8, 0xFF], 'ids of 0x09B88C')
    ok(dict((r[0], r[1]) for r in full)[4] == 0x098FE4 and dict((r[0], r[1]) for r in reduced)[4] == 0x098FE4, 'id 4')
    ok(all(r[2] == 1 for r in full[:-1] + reduced[:-1]), 'every mask is 1')
    print('   0x09B778 ids: ' + ' '.join(f'{r[0]:02X}' for r in full[:-1]))
    print('   0x09B88C ids: ' + ' '.join(f'{r[0]:02X}' for r in reduced[:-1]))
    print('   id 0x04 -> 0x098FE4 in both; id 0xB8 -> 0x%06X in both; id 0xA8 -> 0x%06X (0x09B778 only)'
          % (dict((r[0], r[1]) for r in full)[0xB8], dict((r[0], r[1]) for r in full)[0xA8]))
    ok(u16(0x09A760) == 2 and u16(0x09A762) == 3 and u32(0x09A764) == 0x0009CA18, 'table 2 record 0')
    ok(u32(0x011B98 + 8) == 0x0009A760, 'table 2 base')
    handlers = sorted(set(r[1] for r in full[:-1] + reduced[:-1]))
    n = 0
    reached = 0
    for sel in (0, 1, 2, 0xFF, 0x100):
        for sid in (0x04, 0xB8, 0xA8, 0x05, 0x27):
            for ln in (0, 1, 2, 3, 0x10000, 0x10001):
                for mode in (0, 1, 5, 31, 32, 0x80):
                    e = Emu().std_stubs()
                    for h in handlers:
                        e.rec(h)
                    e.rec(0x09D052); e.rec(0x09CB88)
                    e.poke(0xFFFFB450, 1, mode)
                    E.Emu.write(e, 0xFFFF9000, 4, sid); E.Emu.write(e, 0xFFFF9004, 4, ln); E.Emu.write(e, 0xFFFF9008, 4, sel)
                    e.call(0x09CA18, regs={4: 0xFFFF9000})
                    tab = dict((r[0], r[1]) for r in (full if (sel & 0xFF) else reduced)[:-1])
                    names = [(c[0], c[1], c[2], c[3] & 0xFF) for c in e.calls]
                    sb = sel & 0xFF
                    if (ln & 0xFFFF) == 0:
                        want = [('09CB88', sid, 0x12, 1)] if sb in (0, 1) else []
                    else:
                        want = [('09D052', sid, names[0][2], 1)]
                        if sid in tab and mode == 0:
                            want.append((f'{tab[sid]:06X}', sx16((ln - 1) & 0xFFFF) & M32, sel, names[1][3]))
                            reached += 1
                        elif sid not in tab:
                            if sb in (0, 1):
                                want.append(('09CB88', sid, 0x11, 1))
                        else:                               # (1 << byte [B450]) & mask == 0: handler NOT called
                            if sb == 0:
                                want.append(('09CB88', sid, 0x22, 1))
                            elif sb == 1:
                                want.append(('09CB88', sid, 0x11, 1))
                    ok(names == want, f'0x09CA18 sid={sid:02X} len={ln} sel={sel} mode={mode}: {names} != {want}')
                    n += 1
    print(f'   0x09CA18({{id, length, selector}}): {n} cases (selector 0 / 1 / 2 / 0xFF / 0x100, mode byte [B450] 0 / 1 / 5 / '
          f'31 / 32 / 0x80, length 0 / 1 / 2 / 3 / 0x10000 / 0x10001); a handler is called in {reached}, every one with [B450] == 0.')
    print('      (length & 0xFFFF) > 0: 0x09D052(id, buf, 1), then 0x09CAEA(id, length - 1, selector) calls the handler with '
          'r4 = sext16(length - 1), r5 = selector -- ONLY when byte [B450] == 0;')
    print('      with [B450] != 0 no handler is called and 0x09CB88 gets (id, 0x22, 1) for selector byte 0, (id, 0x11, 1) for 1;  '
          'a bare 0x04 (length 1) reaches 0x098FE4 with r4 = 0 in either table')
    # 0x09D052 (real) with the ring reader 0x09CD50 stubbed: the one-byte take needs byte [B6DF] == id
    for held in (0x00, 0x04, 0xB8, 0xFF):
        for sid in (0x04, 0xB8, 0x104):
            e = Emu(); e.rec(0x09CD50)
            e.poke(0xFFFFB6DF, 1, held)
            e.call(0x09D052, regs={4: sid, 5: 0xFFFF9100, 6: 1})
            want = [('09CD50', 0, 0xFFFF9100, 1)] if held == (sid & 0xFF) else []
            ok(e.calls == want and e.written() == {}, f'0x09D052 held={held:02X} id={sid:X}: {e.calls}')
    # 0x09CD50 (real): one byte off ring 0 (0xFFFFB454: read index word +2, write index word +4, data from +6)
    e = Emu()
    e.poke(0xFFFFB456, 2, 3); e.poke(0xFFFFB458, 2, 10); e.poke(0xFFFFB45A + 3, 1, 0x04)
    e.call(0x09CD50, regs={4: 0, 5: 0xFFFF9100, 6: 1})
    ok(e.peek(0xFFFF9100, 1) == 0x04 and e.peek(0xFFFFB456, 2) == 4, '0x09CD50 takes the byte at the read index and advances it')
    e = Emu()
    e.poke(0xFFFFB456, 2, 11); e.poke(0xFFFFB458, 2, 10); e.poke(0xFFFF9100, 1, 0x77)
    e.call(0x09CD50, regs={4: 0, 5: 0xFFFF9100, 6: 1})
    ok(e.peek(0xFFFF9100, 1) == 0 and e.peek(0xFFFFB456, 2) == 11, '0x09CD50: read index == write index + 1 -> stores 0, no advance')
    print('   0x09D052(id, buf, n): calls 0x09CD50(0, buf, n) only when byte [0xFFFFB6DF] == (id & 0xFF); 0x09CD50 takes n bytes '
          'off the ring at 0xFFFFB454 (read index word +2, data from +6) -- or stores 0 when read index == write index + 1')


# ------------------------------------------------------------------ J
def pass_J():
    print('J. the single-address write path and the 0xAA55 marker')
    ok(u32(0x06423C + 4 * 0x60) == 0x0005D7A4 and u32(0x064F7C + 4 * 0x60) == 0x0005E76E, 'index 0x060 stubs')
    others = [i for i in range(848) if u32(0x064F7C + 4 * i) == 0x0005E76E]
    ok(others == [0x60], 'setter 0x05E76E is index 0x060 only')
    for old in (0xAA55, 0x4055, 0x0000, 0x1234):
        for v in (0x40, 0x00, 0xAA, 0x41, 0xFF):
            e = Emu(); e.poke(0xFFFF36BE, 2, old)
            e.call(0x05E76E, regs={4: v})
            ok(e.peek(0xFFFF36BE, 2) == ((v << 8) | (old & 0xFF)), 'setter writes the HIGH byte')
            e.call(0x05D7A4)
            ok(e.R[0] & 0xFF == v, 'getter returns the high byte')
    print('   index 0x060: setter 0x05E76E writes byte 0xFFFF36BE = value (the HIGH byte of the word); getter 0x05D7A4 reads it')
    print('   word 0xAA55 + value 0x40 -> 0x4055;  value 0xAA leaves 0xAA55;  any other value v -> (v << 8) | 0x55')
    e = Emu().std_stubs()
    for a in (0x08707C, 0x097514, 0x0662C4):
        e.rec(a)
    e.poke(0xFFFF36BE, 2, 0x4055)
    e.call(0x05D032)
    ok(e.peek(0xFFFF36BE, 2) == 0xAA55, '0x05D032 writes 0xAA55')
    print('   0x05D032 (called at 0x04863A in 0x047C40): word [36BE] = 0xAA55')
    # 0x047C40: the save at entry and the compare
    ok(u16(0x047C44) == 0xD229 and u32(0x047CEC) == 0xFFFF36BE and u16(0x047C46) == 0x6021 and u16(0x047C48) == 0x81F4, 'save')
    ok(u16(0x047D9C) == 0x85F4 and u16(0x047DA0) == 0x96A9 and u16(0x047EF6) == 0x4055 and u16(0x047DA2) == 0x3260
       and u16(0x047DA4) == 0x8B01 and u16(0x047DA6) == 0xB4C4, 'compare and bsr 0x048732')
    ok(0x047DA6 + 4 + 2 * (u16(0x047DA6) & 0xFFF) == 0x048732, 'bsr target (12-bit displacement 0x4C4, positive)')
    print('   0x047C40: 0x047C44-48 save word [36BE] at @(8,r15); 0x047D9C-A6 cmp/eq with 0x4055, bf skips, bsr 0x048732')
    # 0x047C40 run with every callee stubbed: is 0x048732 called, and is 0x05D032 called after it?
    # 0x00FACA does not return: no rts in it, it ends in a backward bra, and its only way out is bsr 0x00FBA4,
    # which masks interrupts and branches to itself.  Its stub therefore ends the run.
    words = [u16(a) for a in range(0x00FACA, 0x00FBA4, 2)]
    ok(0x000B not in words and 0x002B not in words and u16(0x00FBA0) == 0xAFC4 and u16(0x00FBB6) == 0xAFFE,
       '0x00FACA has no rts / rte and loops; 0x00FBA4 ends in bra-to-self')
    n = 0
    for gate in (0x00, 0x01, 0xA5, 0xFF):
        for word in (0x4055, 0xAA55, 0x0000, 0x4054, 0x5540):
            for reg17 in (0x00, 0x02, 0xFD, 0xFF):
                e = Emu().std_stubs()
                stub_all_callees(e, 0x047C40, keep=(0x0BE81C, 0x0BE82C))
                e.stub(0x006BC4, fn=lambda em, v=reg17: (em.calls.append(('006BC4', em.R[4], 0, 0)), em.R.__setitem__(0, v)))

                def never(em):
                    em.calls.append(('00FACA', em.R[4], 0, 0))
                    em.pr = E.RETURN_MAGIC
                e.stub(0x00FACA, fn=never)
                e.poke(0xFFFF8EDC, 1, gate); e.poke(0xFFFF36BE, 2, word)
                e.call(0x047C40)
                names = [c[0] for c in e.calls]
                on = bool(reg17 & 2)
                if gate == 0 and not on:
                    ok(names[-1] == '00FACA' and not ({'048732', '022F1C', '05D032'} & set(names)),
                       'register 17 bit 1 clear twice: 0x00FACA, and the start goes no further')
                    ok(names.count('006BC4') == 3 and names.count('0BEAB8') == 1,
                       'two tests of register 17 with one 0x0BEAB8(2000) between, then a read-modify-write of it')
                else:
                    want = (gate == 0 and word == 0x4055)
                    ok((names.count('048732') == 1) == want and names.count('048732') <= 1,
                       f'0x047C40 gate={gate:02X} word={word:04X}: 0x048732 called {names.count("048732")}x')
                    ok(('05D032' in names) == (gate == 0), '0x05D032 runs exactly on the gate == 0 arm')
                    ok(('022F1C' in names) == (gate == 0), '0x022F1C runs exactly on the gate == 0 arm')
                    ok('00FACA' not in names, 'no 0x00FACA')
                    if want:
                        ok(names.index('048732') < names.index('022F1C') < names.index('05D032'), 'order')
                n += 1
    print(f'   0x047C40 with every callee stubbed, {n} cases (byte [8EDC] x word [36BE] x the byte 0x006BC4(17) returns):')
    print('      [8EDC] == 0 and bit 1 of 0x006BC4(17) set: 0x048732 is called iff the saved word was 0x4055, then 0x022F1C, '
          'later 0x05D032 (0xAA55)')
    print('      [8EDC] == 0 and that bit clear at both reads: 0x00FACA (never returns) -- no 0x048732, no 0x05D032, the word stays')
    print('      [8EDC] != 0: none of 0x048732 / 0x022F1C / 0x05D032')
    ok(u16(0x011C20) == 0xFFFF and u32(0x011C24) == 0x0000E508, 'table 1 record 2 = direct call 0x00E508')
    # a second routine that tests the word against 0x4055: 0x0A1200 (caller 0x09FA72 <- 0x09ED4C, table 0 record 4)
    ok(u16(0x0A13B0) == 0x4055 and u16(0x0A1280) == 0x9296 and u16(0x0A1282) == 0x3C20 and u16(0x0A129E) == 0x9687
       and u16(0x0A12A0) == 0x3C60, 'the two compares with 0x4055 in 0x0A1200')
    ok(u16(0x011D3C) == 3 and u32(0x011D40) == 0x0009ED4C, 'table 0 record 4')
    seen = {0x4055: set(), 0xAA55: set()}
    for trial in range(300):
        for word in (0x4055, 0xAA55):
            e = Emu().std_stubs()
            for a in (0x02D7E8, 0x02D92C, 0x0A12C0, 0x0BE9B0):
                e.rec(a)
            e.rec(0x0A12EE, r0=trial & 1)
            r2 = random.Random(trial)
            for i in range(4):
                e.poke(0xFFFF3800 + 4 * i, 2, r2.choice((0, 0, 5, 9)))
                e.poke(0xFFFF7204 + 2 * i, 2, r2.choice((0, 5, 9)))
            e.poke(0xFFFF36F4, 1, 0); e.poke(0xFFFF36BE, 2, word)
            e.call(0x0A1200)
            seen[word] |= set(c[0] for c in e.calls)
    ok(not ({'0A12EE', '0A12C0'} & seen[0x4055]) and {'0A12EE', '0A12C0'} <= seen[0xAA55],
       f'0x0A1200: calls seen {seen}')
    print('   0x0A1200 (300 random states of its four word pairs): with word [36BE] == 0x4055 it never calls 0x0A12EE or '
          '0x0A12C0; with 0xAA55 it calls both')
    e = Emu(); e.rec(0x048732); e.call(0x00E508)
    ok([c[0] for c in e.calls] == ['048732'], '0x00E508 goes to 0x048732')
    ok(sorted(census_fn(0x048732)['callers']) == ['0x00E508', '0x047C40'], 'callers of 0x048732')


# ------------------------------------------------------------------ K
LO, HI = 0x048732, 0x048DB8
EXT = ((0x0067A6, 'ext_read'), (0x0067DC, 'ext_67DC'), (0x006828, 'ext_6828'), (0x006856, 'ext_6856'),
       (0x006884, 'ext_6884'), (0x006BC4, 'reg_6BC4'), (0x006BF0, 'reg_6BF0'), (0x00DCE4, 'post_DCE4'),
       (0x00FDB4, 'event_FDB4'), (0x002EDC, 'act_2EDC'))
KEPT_LO, KEPT_HI = 0xFFFF2000, 0xFFFF4000
GATES = (0xFFFFA59C, 0xFFFF8E30, 0xFFFF61E0)
IMG = list(range(0x080, 0x1E3)) + list(range(0x1E9, 0x345))          # the 703 word addresses 0x02C37C reads
NAN = 0x7FC00000


def ext_mem(mem=None):
    """External-memory model: word address (bits 25..16 of the command word) -> value; 0 where not given."""
    mem = dict(mem or {})

    def f(callee, k, cmd):
        return mem.get((cmd >> 16) & 0x3FF, 0)
    return f


def valid_image(rnd, base=None):
    """703 words whose 16-bit sum is 0xAA55 (what 0x02C226 accepts)."""
    mem, s = {}, 0
    for a in IMG[:-1]:
        mem[a] = base if base is not None else rnd.randrange(0x10000)
        s = (s + mem[a]) & 0xFFFF
    mem[IMG[-1]] = (0xAA55 - s) & 0xFFFF
    return mem


def six_block(w0, w1, hb):
    """Six words 0x1E3..0x1E8 = {w0, w1, 0, 0, hb << 8, check} with 16-bit sum 0xAA55 (the 0x02EA98 layout)."""
    ws = [w0, w1, 0, 0, (hb & 0xFF) << 8]
    ws.append((0xAA55 - sum(ws)) & 0xFFFF)
    return {0x1E3 + i: w for i, w in enumerate(ws)}


def run_048732(kept=0, vol=0, seed=7, marker=0x4055, ext=None, gates=None, pokes=()):
    """kept / vol: a byte value or 'rand' for the kept block 0xFFFF2000..3FFF / the volatile RAM 0xFFFF4000..BF9F.
    gates: value for the three gate bytes (None = whatever the fill gave).  pokes: (addr, size, value) applied last."""
    e = Emu().std_stubs()
    rnd = random.Random(seed)
    for lo, hi, f in ((0x2000, 0x4000, kept), (0x4000, 0xBFA0, vol)):
        if f == 'rand':
            for i in range(lo, hi):
                e.ram[i] = rnd.randrange(256)
        elif f:
            for i in range(lo, hi):
                e.ram[i] = f
    e.poke(0xFFFF36BE, 2, marker)
    if gates is not None:
        for g in GATES:
            e.poke(g, 1, gates)
    for a, n, v in pokes:
        e.poke(a, n, v)
    e.before = bytes(e.ram[0x2000:0x4000])
    e.ext = []
    ext = ext or ext_mem()
    cnt = {}
    for a, nm in EXT:
        def mk(nm=nm, a=a):
            def f(em):
                t = em.tag[1] if em.tag else None
                v = 0
                if a == 0x0067A6:
                    k = cnt.get(t, 0)
                    cnt[t] = k + 1
                    v = ext(t, k, em.R[4]) & 0xFFFF
                em.ext.append((em.tag, nm, em.R[4], em.R[5], v))
                em.R[0] = v
            return f
        e.stub(a, fn=mk())
    e.R[15] = E.STACK_TOP
    e.pr = E.RETURN_MAGIC
    e.pc = LO
    order = []
    cur = None
    while e.pc != E.RETURN_MAGIC:
        pc = e.pc
        if LO <= pc < HI:
            cur = None
            e.tag = None
        elif cur is None:
            cur = pc
            order.append(pc)
            e.tag = (len(order) - 1, pc)
        if pc in e.stubs:
            r0, fr0, fn = e.stubs[pc]
            if fn:
                fn(e)
            if r0 is not None:
                e.R[0] = r0 & M32
            e.pc = e.pr
            continue
        e.step()
        ok(e.steps < 3_000_000, 'runaway')
    e.after = bytes(e.ram[0x2000:0x4000])
    return e, order


def per_callee(e):
    d = {}
    for a, n, v, tag in e.wlog:
        for i in range(n):
            d.setdefault(tag, {})[a + i] = (v >> (8 * (n - 1 - i))) & 0xFF
    return d


def kept_only(addrs):
    return {a for a in addrs if KEPT_LO <= a < KEPT_HI}


def kept_written(e):
    s = set()
    for a, n, v, tag in e.wlog:
        for i in range(n):
            if KEPT_LO <= a + i < KEPT_HI:
                s.add(a + i)
    return s


def spans(addrs):
    out, s0, p = [], None, None
    for a in sorted(addrs):
        if s0 is None:
            s0 = p = a
        elif a == p + 1:
            p = a
        else:
            out.append((s0, p)); s0 = p = a
    if s0 is not None:
        out.append((s0, p))
    return out


def fmt(sp):
    return ', '.join(f'{a:08X}..{b:08X}' if a != b else f'{a:08X}' for a, b in sp) or '-'


def rng(lo, hi):
    return set(range(lo, hi + 1))


def ck2(bits):
    """The two check words 0x0BDBCC stores after a float (helpers_desc_read_trace.txt): ~(hi + lo), twice."""
    ck = ~(sx16(bits >> 16) + sx16(bits & 0xFFFF)) & 0xFFFF
    return (ck << 16) | ck


def pair16(b): return ((b & 0xFF) << 8) | (~b & 0xFF)             # 0x0BE9A0: value:~value in a word
def pair32(w): return ((w & 0xFFFF) << 16) | (~w & 0xFFFF)         # 0x0BE9B0: value:~value in a long


GATED = {0xFFFFA59C: rng(0xFFFF2358, 0xFFFF2367) | rng(0xFFFF238C, 0xFFFF2397) | rng(0xFFFF2538, 0xFFFF253F)
         | rng(0xFFFF2590, 0xFFFF2597) | rng(0xFFFF2E00, 0xFFFF2E07) | rng(0xFFFF2E40, 0xFFFF2E47)
         | rng(0xFFFF2E74, 0xFFFF2E8B) | rng(0xFFFF2F20, 0xFFFF2F27) | rng(0xFFFF2F74, 0xFFFF2F7F)
         | rng(0xFFFF3080, 0xFFFF309F) | rng(0xFFFF30A8, 0xFFFF30AF) | rng(0xFFFF30DC, 0xFFFF30E3)
         | rng(0xFFFF310C, 0xFFFF3113) | rng(0xFFFF35DC, 0xFFFF35E3),
         0xFFFF8E30: rng(0xFFFF2200, 0xFFFF2207) | rng(0xFFFF224C, 0xFFFF225D) | rng(0xFFFF2F64, 0xFFFF2F73)
         | rng(0xFFFF2F80, 0xFFFF2F83) | rng(0xFFFF364C, 0xFFFF366B),
         0xFFFF61E0: rng(0xFFFF218C, 0xFFFF219B)}
PRIOR = rng(0xFFFF2AB4, 0xFFFF2BEB) | {0xFFFF3244, 0xFFFF37DE, 0xFFFF37DF}


def pass_K():
    print('K. 0x048732 run to its return')
    # ---- K1: reference run; call list; the body
    ref, order = run_048732()
    full = kept_written(ref)
    # 138 calls: 0x0BDBCC once and 0x0BE9A0 twice from the two start loops, then 135 straight-line calls
    ok(len(order) == 138 and len(set(order)) == 137, f'{len(order)} calls, {len(set(order))} distinct targets')
    ok(order[:3] == [0x0BDBCC, 0x0BE9A0, 0x0BE9A0] and order[-2:] == [0x04B288, 0x04B298], 'first and last calls')
    ok(sorted(set(f'0x{t:06X}' for t in order)) == sorted(census_fn(0x048732)['callees']), 'same callee set as the census')
    body = sorted(pc for pc in ref.executed if LO <= pc < HI)
    ok(len(body) == census_fn(0x048732)['insns'] == 442, f'{len(body)} body instructions executed')
    ok([pc for pc in body if (u16(pc) >> 8) in (0x89, 0x8B, 0x8D, 0x8F)] == [0x0488CC, 0x0488F0], 'conditional branches')
    print('   all 442 instructions of the body execute; its only conditional branches are 0x0488CC and 0x0488F0 (the two loops); '
          '138 calls, 137 distinct targets = the census callee set')

    # ---- K2: volatile RAM zero (the reset fill), seven kept-block fills: the write SET does not depend on the kept block
    fills = [(0, 7), (0xFF, 7), (0x55, 7), (0xAA, 7), ('rand', 11), ('rand', 12), ('rand', 13)]
    runs = [(ref, order)] + [run_048732(kept=k, seed=s) for k, s in fills[1:]]
    pers = [per_callee(e) for e, _ in runs]
    for (e, o), p in zip(runs, pers):
        ok(o == order, 'same call sequence for every kept fill')
        ok(all(kept_only(p.get((i, t), {})) == kept_only(pers[0].get((i, t), {})) for i, t in enumerate(order)),
           'per-callee write set independent of the kept fill')
        ok(kept_written(e) == full, 'same kept-block write set')
        ok(sorted(kept_only(p.get(None, {}))) == [0xFFFF3D18, 0xFFFF3D19, 0xFFFF3D1A, 0xFFFF3D1B], 'body stores: two words at 3D18')
    ok(len(full) == 7096 and min(full) == 0xFFFF2004 and max(full) == 0xFFFF3D1B, f'kept-block bytes written: {len(full)}')
    gaps = spans(set(range(KEPT_LO, KEPT_HI)) - full)
    big = [(a, b) for a, b in gaps if b - a + 1 >= 6]
    ok(big == [(0xFFFF203A, 0xFFFF204F), (0xFFFF205A, 0xFFFF20AB), (0xFFFF233E, 0xFFFF2357), (0xFFFF3614, 0xFFFF3647),
               (0xFFFF3D02, 0xFFFF3D07), (0xFFFF3D10, 0xFFFF3D17), (0xFFFF3D1C, 0xFFFF3FFF)], f'gaps {big}')
    ok(not ({0xFFFF2000, 0xFFFF2001, 0xFFFF36BE, 0xFFFF36BF} & full), 'marker word [2000] and word [36BE] are not written')
    ok(8192 - len(full) == 1096 and sum(b - a + 1 for a, b in big) == 936
       and max(b - a + 1 for a, b in gaps if (a, b) not in big) <= 4, 'unwritten byte counts')
    print(f'   volatile RAM zero, {len(fills)} kept-block fills (0x00 0xFF 0x55 0xAA, 3 random): the same {len(full)} of 8192 bytes '
          f'are written every time; first 0x{min(full):08X}, last 0x{max(full):08X}; 1,096 are not')
    print('   left alone (runs of 6 bytes or more, 936 bytes): ' + fmt(big))
    print('   also left alone (160 bytes in runs of 4 or fewer): 0xFFFF2000..2003 (the start marker word and the two bytes after '
          'it), word [0xFFFF36BE], and the gaps between modules')
    # which written bytes end with a value that depends on what the kept block held
    prior = {a for a in full if len({e.after[a - KEPT_LO] for e, _ in runs}) > 1}
    ok(prior == PRIOR and len(prior) == 315, f'content-dependent bytes: {len(prior)} {fmt(spans(prior))}')
    ok(not ({0xFFFF3756, 0xFFFF3757} & full), 'bytes 3756..3757 are an unwritten gap')
    for e, _ in runs:
        b, a = e.before, e.after
        ok(all(a[x - KEPT_LO] == (b[x - KEPT_LO] & 0xFC) | 0x02 for x in range(0xFFFF2AB4, 0xFFFF2BEC)),
           '2AB4..2BEB: bits 7..2 kept, bits 1..0 := 10b')
        ok(a[0x1244] == (b[0x1244] & 0xF0) | 0x0A, '[3244]: high nibble kept, low nibble := 1010b')
        ok(a[0x17DE:0x17E0] == b[0x1756:0x1758], '37DE..37DF = the old bytes 3756..3757 (136-byte block copy 36F0.. -> 3778..)')
    print(f'   of the written bytes, {len(full) - len(prior)} end with a value that does not depend on what the kept block held; '
          f'{len(prior)} do: {fmt(spans(prior))}')
    print('      0xFFFF2AB4..2BEB (0x074C7E, store 0x07C5B0): old & 0xFC | 0x02;  byte [3244] (0x045874): old & 0xF0 | 0x0A;  '
          '0xFFFF37DE..37DF (0x09E754): a copy of the unwritten bytes 0xFFFF3756..3757')

    # ---- K3: the three gate bytes (pass M: 0x04793C sets them to 1 exactly on the 0x4055 path; 0x05D032 clears them)
    skipped = {}
    for g in GATES:
        e, o = run_048732(pokes=[(g, 1, 1)])
        w = kept_written(e)
        ok(o == order and w <= full and full - w == GATED[g], f'gate {g:08X}: skipped {fmt(spans(full - w))}')
        skipped[g] = full - w
    allg = set().union(*GATED.values())
    ok(len(allg) == 262 and [len(GATED[g]) for g in GATES] == [168, 78, 16], 'gated byte counts')
    for kept, seed in ((0, 7), ('rand', 21), (0xFF, 7)):
        e, o = run_048732(kept=kept, seed=seed, gates=1)
        w = kept_written(e)
        ok(o == order and w == full - allg and len(w) == 6834, f'three gates = 1: {len(w)} bytes written')
        ok(all(e.after[a - KEPT_LO] == e.before[a - KEPT_LO] for a in allg), 'gated bytes keep their content')
    e, o = run_048732(gates=0xFF)
    ok(kept_written(e) == full - allg, 'any non-zero gate value skips (tst / bf)')
    print('   gate bytes (volatile RAM): byte [A59C] != 0 skips %d bytes, byte [8E30] != 0 skips %d, byte [61E0] != 0 skips %d; '
          'all three = 1 (the 0x4055 path, pass M): %d of the %d are written, 262 keep their content'
          % (len(GATED[GATES[0]]), len(GATED[GATES[1]]), len(GATED[GATES[2]]), len(full) - 262, len(full)))
    for g in GATES:
        print(f'      [{g & 0xFFFF:04X}]: {fmt(spans(GATED[g]))}')
    # two records are written from a volatile float through 0x0BDBCC, which refuses a NaN
    e, o = run_048732(pokes=[(0xFFFF4144, 4, NAN)])
    ok(full - kept_written(e) == rng(0xFFFF217C, 0xFFFF2183), 'f32 [4144] NaN: record 217C not written')
    e, o = run_048732(pokes=[(0xFFFF4108, 4, NAN)])
    ok(full - kept_written(e) == rng(0xFFFF2200, 0xFFFF2217), 'f32 [4108] NaN: records 2200 / 2208 / 2210 not written')
    nan = rng(0xFFFF217C, 0xFFFF2183) | rng(0xFFFF2200, 0xFFFF2217)
    # arbitrary volatile fills: nothing outside the 7,096-byte set is ever written, and what goes missing is the above
    miss = set()
    tags = set()
    for vol, seed in ((0xFF, 7), (0x01, 7), (0x80, 7), ('rand', 31), ('rand', 32), ('rand', 33)):
        e, o = run_048732(vol=vol, seed=seed)
        w = kept_written(e)
        ok(o == order and w <= full, 'volatile fill: no byte outside the reference set')
        miss |= full - w
        p = per_callee(e)
        tags |= {t for i, t in enumerate(order) if kept_only(p.get((i, t), {})) != kept_only(pers[0].get((i, t), {}))}
    ok(miss == allg | nan and len(miss) == 286 and len(tags) == 18, f'{len(miss)} bytes in {len(tags)} callees')
    print(f'   six volatile fills (0xFF 0x01 0x80, 3 random): nothing outside the {len(full)} is written; {len(miss)} bytes in '
          f'{len(tags)} callees go missing in at least one:')
    print('      the 262 gated ones, plus 0xFFFF217C..2183 when f32 [4144] is a NaN and 0xFFFF2208..2217 when f32 [4108] is '
          '(0x0BDBCC refuses a NaN)')
    # values that follow the volatile RAM (gates held at 0, the two floats finite)
    vruns = []
    for vol, seed, fa, fb in ((0x01, 7, 20.3, 500.3), (0x3F, 7, -7.7, 760.7), (0x41, 7, 88.3, 1000.9), (0xC1, 7, 40.1, 20.3),
                              ('rand', 41, 0.7, 350.7), ('rand', 42, 101.3, 900.1)):
        e, o = run_048732(vol=vol, seed=seed, gates=0,
                          pokes=[(0xFFFF4144, 4, struct.unpack('>I', struct.pack('>f', fa))[0]),
                                 (0xFFFF4108, 4, struct.unpack('>I', struct.pack('>f', fb))[0])])
        ok(o == order and kept_written(e) == full, 'gates 0, finite floats: the full set again')
        vruns.append(e)
    volv = {a for a in full if len({e.after[a - KEPT_LO] for e in vruns + [ref]}) > 1}
    print(f'   {len(volv)} written bytes take a value that follows other volatile RAM: {fmt(spans(volv))}')
    ok(volv == rng(0xFFFF217C, 0xFFFF2183) | rng(0xFFFF2200, 0xFFFF221B) | rng(0xFFFF2338, 0xFFFF233D)
       | rng(0xFFFF2564, 0xFFFF2571) | rng(0xFFFF307C, 0xFFFF307D), 'volatile-valued bytes')

    # ---- K4: the call table
    rows = []
    for idx, tgt in enumerate(order):
        d = pers[0].get((idx, tgt), {})
        kept = sorted(kept_only(d))
        oth = len(d) - len(kept)
        rows.append((idx, tgt, kept, len(set(kept) & allg), len(set(kept) & prior), len(set(kept) & volv), oth))
    print('   call list in order: target, bytes written in 0xFFFF2000..3FFF with the gates 0 (range), of which: skipped when the '
          'three gate bytes are 1 / value depends on old kept content / value follows volatile RAM; bytes written elsewhere')
    for idx, tgt, kept, ng, npr, nv, oth in rows:
        r = f'{kept[0]:08X}..{kept[-1]:08X}' if kept else '-'
        print(f'     {idx:3d}  0x{tgt:06X}  kept {len(kept):4d}  {r:20s} gated {ng:3d}  prior {npr:3d}  vol {nv:3d}  other {oth:4d}')
    ok(sum(len(r[2]) for r in rows) + 4 >= len(full), 'table covers the set')

    # ---- K5: named cells, in every run of K2 and on the gated path
    for e, _ in runs + [run_048732(kept='rand', seed=5, gates=1)]:
        for c in range(4):
            a = 0xFFFF316C + 8 * c
            ok(e.peek(a, 4) == 0 and e.peek(a + 4, 4) == ck2(0), f'A/F cell {c} = 0.0 with its check words')
        ok(e.peek(0xFFFF3234, 4) == u32(0x0D2EE0) and e.peek(0xFFFF3238, 4) == ck2(u32(0x0D2EE0)), 'record 3234')
        ok(e.peek(0xFFFF323C, 4) == u32(0x0D2EE4) and e.peek(0xFFFF3240, 4) == ck2(u32(0x0D2EE4)), 'record 323C')
        ok(e.peek(0xFFFF3244, 1) & 0x0F == 0x0A, 'byte [3244] low nibble = 1010b')
        for c in range(35):
            a = 0xFFFF3248 + 8 * c
            ok(e.peek(a, 4) == 0 and e.peek(a + 4, 4) == ck2(0), f'grid cell {c} = 0.0 with its check words')
            ok(e.peek(0xFFFF3360 + 2 * c, 2) == 0x00FF, f'grid word {c} = 0x00FF')
        ok(e.peek(0xFFFF3D08, 4) == 0 and e.peek(0xFFFF3D0C, 4) == ck2(0), 'record 3D08 = 0.0')
        ok(e.peek(0xFFFF3D18, 2) == 0x00FF and e.peek(0xFFFF3D1A, 2) == 0x00FF, 'words 3D18 / 3D1A = pair(0)')
    named = rng(0xFFFF316C, 0xFFFF318B) | rng(0xFFFF3234, 0xFFFF3244) | rng(0xFFFF3248, 0xFFFF33A5)
    ok(not (named & allg), 'none of the named cells is behind a gate byte')
    d = defs.load()
    n1 = [t.name for t in d.at(0x0D2EE0)]
    n2 = [t.name for t in d.at(0x0D2EE4)]
    ok(n1 == ['Advance Multiplier (Initial)'] and n2 == ['Advance Multiplier Step Value'], f'{n1} {n2}')
    print(f'   0x0344BA: four records 0xFFFF316C + 8k = 0.0 (float + two check words).   0x045874: record [3234] = f32 [0x0D2EE0] = '
          f'{f32(0x0D2EE0)} ("{n1[0]}"), record [323C] = f32 [0x0D2EE4] = {f32(0x0D2EE4)} ("{n2[0]}"), '
          'byte [3244] bits 3..0 = 1010b')
    print('   0x0460B4: 35 records 0xFFFF3248 + 8k = 0.0 and 35 words 0xFFFF3360 + 2k = 0x00FF   (same with the gate bytes at 1)')

    # ---- K6: external-memory traffic: READ commands only
    for e in [r[0] for r in runs] + vruns:
        ok(sorted(set(x[1] for x in e.ext)) == ['ext_read'], 'external calls: reads only')
    cnt, addrs = {}, {}
    for tag, nm, r4, r5, v in ref.ext:
        cnt[tag[1]] = cnt.get(tag[1], 0) + 1
        a = (r4 >> 16) & 0x3FF
        ok(r4 == 0x18000000 | (a << 16), f'command word {r4:08X} is READ of word {a:03X}')
        addrs.setdefault(tag[1], []).append(a)
    ok(cnt == {0x02D398: 3, 0x02E050: 27, 0x02C226: 703, 0x02E81E: 6}, f'{cnt}')
    ok(addrs[0x02D398] == [0x33, 0x34, 0x35] and addrs[0x02E050] == list(range(0x18, 0x33)) and addrs[0x02C226] == IMG
       and addrs[0x02E81E] == list(range(0x1E3, 0x1E9)), 'word addresses read')
    by = {int(f['entry'], 16): f for f in CENSUS}
    seen, todo = set(), [0x048732]
    while todo:
        a = todo.pop()
        if a in seen or a not in by:
            continue
        seen.add(a)
        todo += [int(c, 16) for c in by[a]['callees']]
    ok(len(seen) == 210 and 0x0067A6 in seen and 0x02D17E in seen and 0x06E834 in seen
       and not (seen & {0x0067DC, 0x006828, 0x006856, 0x006884, 0x00DCE4, 0x00FDB4, 0x002EDC, 0x00F870}),
       'static callee closure')
    print('   external memory: only 0x0067A6 is called (0x02D398 x3: words 0x033..0x035; 0x02E050 x27: 0x018..0x032; '
          '0x02C226 x703: 0x080..0x1E2 and 0x1E9..0x344; 0x02E81E x6: 0x1E3..0x1E8),')
    print('      739 command words, each 0x18000000 | address << 16 = the READ form of the builder 0x006B5A (op 0);')
    print('      static: the census callee closure of 0x048732 (210 functions) holds 0x0067A6 and none of 0x0067DC / 0x006828 / '
          '0x006856 (sends), 0x006884 (busy poll), 0x00DCE4, 0x00FDB4, 0x002EDC, 0x00F870')

    # ---- K7: independence of the word [36BE] read at 0x04873E-40
    a1 = run_048732(kept='rand', vol='rand', seed=3, marker=0x4055)[0]
    a2 = run_048732(kept='rand', vol='rand', seed=3, marker=0xAA55)[0]
    ok(a1.wlog == a2.wlog and a1.pw == a2.pw, 'write log independent of word [36BE]')
    print('   the word [36BE] loaded at 0x04873E-0x048740 is not used: identical write log for 0x4055 and 0xAA55')

    # ---- K8: the four callees that read the external memory, each alone, on both of its arms
    def alone(entry, mem, pokes=()):
        e = Emu().std_stubs()
        for a, n, v in pokes:
            e.poke(a, n, v)

        def rd(em):
            em.R[0] = mem.get((em.R[4] >> 16) & 0x3FF, 0)
        e.stub(0x0067A6, fn=rd)
        for a, nm in EXT[1:]:
            e.rec(a, nm)
        e.call(entry, max_steps=2_000_000)
        ok(not [c for c in e.calls if c[0] not in ('00317C', '003190')], f'0x{entry:06X}: no other primitive called')
        return e, e.written()

    # 0x02D398: three words, 2-of-3; all three different -> six zero words; f32 [314C] = 0.0 always
    for a, b, c, want in ((7, 7, 7, 7), (7, 7, 9, 7), (7, 9, 7, 7), (9, 7, 7, 7), (0x1234, 0x1234, 0, 0x1234), (1, 2, 3, None)):
        e, w = alone(0x02D398, {0x33: a, 0x34: b, 0x35: c},
                     pokes=[(0xFFFF3142, 2, 0xEEEE), (0xFFFF3146, 2, 0xEEEE), (0xFFFF314A, 2, 0xEEEE), (0xFFFF314C, 4, 0x3F800000)])
        got = [e.peek(0xFFFF3140 + 2 * i, 2) for i in range(6)]
        ok(e.peek(0xFFFF314C, 4) == 0, '0x02D398: f32 [314C] = 0.0')
        if want is None:
            ok(got == [0] * 6 and kept_only(w) == rng(0xFFFF3140, 0xFFFF314F), '0x02D398: three different words -> six zero words')
        else:
            ok(got == [want, 0xEEEE, want, 0xEEEE, want, 0xEEEE]
               and kept_only(w) == {0xFFFF3140, 0xFFFF3141, 0xFFFF3144, 0xFFFF3145, 0xFFFF3148, 0xFFFF3149} | rng(0xFFFF314C, 0xFFFF314F),
               f'0x02D398 {a} {b} {c}: {got}')
    print('   0x02D398: words [3140] [3144] [3148] = external words 0x033 0x034 0x035, the odd one overwritten by the other two; '
          'f32 [314C] = 0.0 always (10 bytes);')
    print('      all three different: words [3140] [3142] [3144] [3146] [3148] [314A] = 0 (16 bytes)')
    # 0x02E050: three 18-byte copies, bytewise 2-of-3
    r2 = random.Random(77)
    good = [r2.randrange(0x10000) for _ in range(9)]
    img = lambda: {0x18 + 9 * k + i: good[i] for k in range(3) for i in range(9)}
    raw = lambda m: b''.join(struct.pack('>H', m[0x18 + i]) for i in range(27))
    m = img(); e, w = alone(0x02E050, m)
    ok(bytes(e.ram[0x2004:0x203A]) == raw(m) and kept_only(w) == rng(0xFFFF2004, 0xFFFF2039) and 0xFFFF723E not in w,
       '0x02E050: three equal copies are stored as read')
    m = img(); m[0x21 + 4] ^= 0x0100; e, w = alone(0x02E050, m)
    ok(bytes(e.ram[0x2004:0x203A]) == raw(img()) and e.peek(0xFFFF723E, 1) == 0x55, '0x02E050: one bad copy is repaired, byte [723E] = 0x55')
    m = img(); m[0x18 + 2] ^= 0x0001; m[0x21 + 2] ^= 0x0002; e, w = alone(0x02E050, m)
    ok(bytes(e.ram[0x2004:0x203A]) == b'\xFF' * 54 and 0xFFFF723E not in w, '0x02E050: a byte different in all three copies -> 54 x 0xFF')
    print('   0x02E050: 0xFFFF2004..2015 / 2016..2027 / 2028..2039 = external words 0x018..0x020 / 0x021..0x029 / 0x02A..0x032 '
          '(three copies), repaired bytewise 2-of-3 (then byte [723E] = 0x55);')
    print('      a byte position that differs in all three copies -> all 54 bytes = 0xFF')
    # 0x02C226: 16-bit sum of the 703 words == 0xAA55 -> 0x02D17E; else 0x02D318 -> 0x07C994.  word [313C] = 0x00FF on both
    def arm(e):
        return sorted(a for a in (0x02D17E, 0x07C994) if a in e.executed)
    bad, base_w = [], None
    for mem in ({}, {a: 0x1234 for a in IMG}, {a: 0xFFFF for a in IMG}, {a: r2.randrange(0x10000) for a in IMG}, {a: a for a in IMG}):
        s = sum(mem.get(a, 0) for a in IMG) & 0xFFFF
        ok(s != 0xAA55, 'test stream is not a valid image')
        e, w = alone(0x02C226, mem)
        ok(arm(e) == [0x07C994], 'sum != 0xAA55: 0x07C994')
        ok(kept_only(w) == rng(0xFFFF2C00, 0xFFFF2D37) | {0xFFFF313C, 0xFFFF313D} and e.peek(0xFFFF313C, 2) == 0x00FF, 'bad image: write set')
        kb = bytes(e.ram[0x2C00:0x2D38])
        base_w = base_w or kb
        ok(kb == base_w, 'bad image: 2C00..2D37 get the same bytes whatever was read')
        ok(all(e.peek(0xFFFF6C62 + 2 * i, 2) == mem.get(a, 0) for i, a in enumerate(IMG)), 'mirror = the words read')
        ok({a for a in w if not KEPT_LO <= a < KEPT_HI} == rng(0xFFFF6C62, 0xFFFF71DF) | {0xFFFF71EB}, 'mirror range')
    vals = []
    for seed, basev in ((1, None), (2, None), (3, 0), (4, 0xFFFF), (5, 0x0101)):
        mem = valid_image(random.Random(seed), basev)
        ok(sum(mem[a] for a in IMG) & 0xFFFF == 0xAA55, 'valid image')
        e, w = alone(0x02C226, mem)
        ok(arm(e) == [0x02D17E], 'sum == 0xAA55: 0x02D17E')
        ok(kept_only(w) == rng(0xFFFF25CC, 0xFFFF2AAB) | rng(0xFFFF2AB4, 0xFFFF2BEB) | {0xFFFF313C, 0xFFFF313D}
           and e.peek(0xFFFF313C, 2) == 0x00FF, 'valid image: write set')
        vals.append(bytes(e.ram[0x25CC:0x2BEC]))
    dif = {0xFFFF25CC + i for i in range(len(vals[0])) if len({v[i] for v in vals}) > 1}
    ok(dif == rng(0xFFFF25CC, 0xFFFF2AAB) | rng(0xFFFF2AB4, 0xFFFF2BEB) and len(dif) == 1560, f'valid image: {len(dif)} bytes follow the data')
    print('   0x02C226: mirror words 0xFFFF6C62 + 2i = the 703 words read (plus counter byte [71EB]); word [313C] = 0x00FF on both arms;')
    print('      16-bit sum != 0xAA55 (5 streams): 0x07C994 writes 0xFFFF2C00..2D37 -- the same 312 bytes whatever was read;')
    print('      sum == 0xAA55 (5 streams): 0x02D17E writes 0xFFFF25CC..2AAB and 0xFFFF2AB4..2BEB (1,560 bytes) and all of them '
          'differ between images; 2C00..2D37 untouched')
    # 0x02E81E: six words; sum == 0xAA55 -> longs [24E8] [24EC] and word [24F0] from words 0, 1 and the high byte of word 4
    for mem in ({}, {0x1E3 + i: 0x1234 for i in range(6)}, {0x1E3 + i: r2.randrange(0x10000) for i in range(6)}):
        ok(sum(mem.get(0x1E3 + i, 0) for i in range(6)) & 0xFFFF != 0xAA55, 'not a valid block')
        e, w = alone(0x02E81E, mem)
        ok(kept_only(w) == {0xFFFF3154, 0xFFFF3155} and e.peek(0xFFFF3154, 2) == 0x00FF and len(w) == 2, '0x02E81E bad block')
    for w0, w1, hb in ((0, 0, 0), (0x1234, 0xBEEF, 0x5A), (0xFFFF, 1, 0xFF), (r2.randrange(0x10000), r2.randrange(0x10000), 7)):
        mem = six_block(w0, w1, hb)
        e, w = alone(0x02E81E, mem)
        ok(kept_only(w) == rng(0xFFFF24E8, 0xFFFF24F1) | {0xFFFF3154, 0xFFFF3155} and len(w) == 12, '0x02E81E valid block: write set')
        ok(e.peek(0xFFFF24E8, 4) == pair32(w0) and e.peek(0xFFFF24EC, 4) == pair32(w1) and e.peek(0xFFFF24F0, 2) == pair16(hb)
           and e.peek(0xFFFF3154, 2) == 0x00FF, f'0x02E81E valid block values {w0:04X} {w1:04X} {hb:02X}')
    print('   0x02E81E: word [3154] = 0x00FF always; when the 16-bit sum of external words 0x1E3..0x1E8 == 0xAA55 also '
          'long [24E8] = pair(word 0x1E3), long [24EC] = pair(word 0x1E4), word [24F0] = pair(high byte of word 0x1E7)')

    # ---- K9: the whole routine with other external contents
    e, o = run_048732(ext=ext_mem({0x33: 0x100, 0x34: 0x200, 0x35: 0x300}))
    w = kept_written(e)
    ok(o == order and w - full == {0xFFFF3142, 0xFFFF3143, 0xFFFF3146, 0xFFFF3147, 0xFFFF314A, 0xFFFF314B} and full <= w
       and len(w) == 7102, f'three different words: {len(w)} bytes')
    print(f'   whole routine, external words 0x033..0x035 all different: {len(w)} bytes (0xFFFF3142..43, 3146..47, 314A..4B as well)')
    finals = []
    for kept, seed in ((0, 7), ('rand', 51), (0xFF, 7)):
        mem = valid_image(random.Random(900))
        mem.update(six_block(0x1111, 0x2222, 0x33))
        mem.update({0x33: 5, 0x34: 5, 0x35: 5})
        mem.update({0x18 + 9 * k + i: good[i] for k in range(3) for i in range(9)})
        e, o = run_048732(kept=kept, seed=seed, ext=ext_mem(mem))
        p = per_callee(e)
        ok(o == order and kept_written(e) == full, 'every image valid: the same 7,096-byte set')
        ok(kept_only(p[(134, 0x02C226)]) == rng(0xFFFF25CC, 0xFFFF2AAB) | rng(0xFFFF2AB4, 0xFFFF2BEB) | {0xFFFF313C, 0xFFFF313D},
           'call 134 on its valid arm')
        ok(kept_only(p[(135, 0x02E81E)]) == rng(0xFFFF24E8, 0xFFFF24F1) | {0xFFFF3154, 0xFFFF3155}, 'call 135 on its valid arm')
        ok(e.peek(0xFFFF24E8, 4) == pair32(0x1111) and e.peek(0xFFFF24EC, 4) == pair32(0x2222) and e.peek(0xFFFF24F0, 2) == pair16(0x33),
           'call 135 overwrites what call 87 (0x06E760) wrote')
        ok(bytes(e.ram[0x2004:0x203A]) == raw(mem) and e.peek(0xFFFF3140, 2) == 5, 'calls 132 / 133 store their data')
        finals.append(e.after)
    dep2 = {KEPT_LO + i for i in range(0x2000) if KEPT_LO + i in full and len({f[i] for f in finals}) > 1}
    ok(dep2 == PRIOR, f'valid images: content-dependent bytes {fmt(spans(dep2))}')
    print('   whole routine with every image valid: the same 7,096-byte set; call 134 then writes 25CC..2AAB / 2AB4..2BEB instead of '
          '2C00..2D37, call 135 also 24E8..24F1; the same 315 bytes still depend on old kept content')
    return rows


# ------------------------------------------------------------------ L
def pass_L():
    print('L. the fine-correction grid 0xFFFF3248: cell index 0x0461D2 and the learner 0x0463BA')
    rows = [u32(0x063E98 + 4 * i) for i in range(6)]
    cols = [u32(0x063E88 + 4 * i) for i in range(4)]
    ok(rows == [0x0D2F0C + 4 * i for i in range(6)] and cols == [0x0D2F28 + 4 * i for i in range(4)], 'pointer tables')
    d = defs.load()
    rn = [t.name for t in d.at(0x0D2F0C)]
    cn = [t.name for t in d.at(0x0D2F28)]
    ok(rn == ['Fine Correction Rows (RPM)'] and cn == ['Fine Correction Columns (Load)'], f'{rn} {cn}')
    rthr = [f32(p) for p in rows]
    cthr = [f32(p) for p in cols]
    rh, ch = f32(0x0D2F24), f32(0x0D2F38)
    print(f'   0x063E98 -> {rn[0]} = {rthr}, hysteresis f32 [0x0D2F24] = {rh}')
    print(f'   0x063E88 -> {cn[0]} = {cthr}, hysteresis f32 [0x0D2F38] = {ch}')

    def band(x, thr, hyst, prev):
        r = len(thr)
        for i, t in enumerate(thr):
            if t > x:
                r = i
                break
        if r < prev:
            # here r < prev <= len(thr), so thr[r] exists
            if not ((thr[r] - hyst) > x):
                r += 1
        return r

    n = 0
    rnd = random.Random(11)
    xs = [0.0, 500.0, 1599.0, 1601.0, 2199.0, 2201.0, 2500.0, 3399.0, 3401.0, 3999.0, 4001.0, 4599.0, 4601.0, 7000.0]
    ys = [0.0, 0.5, 0.74, 0.76, 1.09, 1.11, 1.49, 1.51, 1.99, 2.01, 3.5]
    for x in xs + [rnd.uniform(0, 7000) for _ in range(40)]:
        if min(abs(x - t) for t in rthr) < 0.5 or min(abs(x - (t - rh)) for t in rthr) < 0.5:
            continue
        for y in ys + [rnd.uniform(0, 3.5) for _ in range(10)]:
            if min(abs(y - t) for t in cthr) < 0.004 or min(abs(y - (t - ch)) for t in cthr) < 0.004:
                continue
            for pr_ in (0, 3, 6):
                for pc_ in (0, 2, 4):
                    e = Emu()
                    e.poke(0xFFFF6624, 4, E.f2b(x)); e.poke(0xFFFF63F8, 4, E.f2b(y))
                    e.poke(0xFFFF82A8, 1, pr_); e.poke(0xFFFF82A9, 1, pc_); e.poke(0xFFFF8298, 1, 0xEE)
                    e.call(0x0461D2)
                    r = band(x, rthr, rh, pr_)
                    c = band(y, cthr, ch, pc_)
                    idx = 5 * r + c
                    ok(e.peek(0xFFFF82A8, 1) == r and e.peek(0xFFFF82A9, 1) == c, f'bands x={x} y={y}')
                    ok(e.peek(0xFFFF8298, 1) == (idx if idx < 35 else 0xEE), f'index x={x} y={y}: {e.peek(0xFFFF8298, 1)} != {idx}')
                    ok(idx < 35, 'index always below 35 with 7 x 5 bands')
                    n += 1
    print(f'   0x0461D2: {n} points: byte [82A8] = band of f32 [6624] over the six row values (0..6), byte [82A9] = band of '
          'f32 [63F8] over the four column values (0..4), byte [8298] = 5 * [82A8] + [82A9]  (0..34)')
    # learner: byte facts
    ok(u32(0x0465DC) == 0xFFFF3248 and u16(0x0463F0) == 0xDE7A, '0x0463BA loads the grid base')
    ok(u32(0x0465EC) == 0x000D2F48 and u32(0x0465F4) == 0x000D2F44 and u32(0x0465F8) == 0x000D2F4C and u32(0x0465FC) == 0x000BDBCC,
       'literals of the advance arm')
    ok(u32(0x0468D4) == 0x000D2F50, 'retard value literal')
    names = {a: [t.name for t in d.at(a)] for a in (0x0D2F44, 0x0D2F48, 0x0D2F4C, 0x0D2F50)}
    ok(names == {0x0D2F44: ['Fine Correction Advance Limit'], 0x0D2F48: ['Fine Correction Advance Value'],
                 0x0D2F4C: ['Fine Correction Retard Limit'], 0x0D2F50: ['Fine Correction Retard Value']}, f'{names}')
    print('   0x0463BA literal pool: grid base 0xFFFF3248, 0x0D2F48 "%s", 0x0D2F44 "%s", 0x0D2F4C "%s", 0x0D2F50 "%s", writer 0x0BDBCC'
          % (names[0x0D2F48][0], names[0x0D2F44][0], names[0x0D2F4C][0], names[0x0D2F50][0]))


# ------------------------------------------------------------------ M
def pass_M():
    print('M. the three gate bytes [A59C] [8E30] [61E0]: set by 0x04793C on the 0x4055 path, cleared by 0x05D032')
    want = {0xFFFFA59C: ([0x08707A, 0x087082], 0x087074, 0x08707C), 0xFFFF8E30: ([0x059410, 0x09751A], 0x05940A, 0x097514),
            0xFFFF61E0: ([0x01CB22, 0x0662CA], 0x01CB1C, 0x0662C4)}
    for g, (stores, setter, clearer) in want.items():
        s = sorted(p for p, _, _ in resolved_stores(g, g))
        ok(s == stores, f'stores to {g:08X}: {[hex(x) for x in s]}')
        ok(census_fn(setter)['callers'] == ['0x04793C'] and census_fn(clearer)['callers'] == ['0x05D032'], 'callers')
        e = Emu(); e.call(setter); ok(e.written() == {g: 1}, f'0x{setter:06X} writes 1')
        e = Emu(); e.poke(g, 1, 1); e.call(clearer); ok(e.written() == {g: 0}, f'0x{clearer:06X} writes 0')
        print(f'   byte [{g & 0xFFFF:04X}]: stores 0x{stores[0]:06X} (0x{setter:06X}: = 1, only caller 0x04793C) and '
              f'0x{stores[1]:06X} (0x{clearer:06X}: = 0, only caller 0x05D032)')
    ok(census_fn(0x05D032)['callers'] == ['0x047C40'] and census_fn(0x04793C)['callers'] == ['0x00E502'], 'callers of the two routines')
    # the bytes of the branch
    ok([u16(a) for a in (0x047B22, 0x047B24, 0x047B26, 0x047B28)] == [0x629D, 0x9626, 0x3260, 0x8B0D] and u16(0x047B74) == 0x4055,
       '047B22 extu.w r9,r2 / mov.w (0x4055),r6 / cmp/eq r6,r2 / bf 0x047B46')
    ok([u32(a) for a in (0x047C20, 0x047C24, 0x047C28, 0x047C2C)] == [0x00087074, 0x0005940A, 0x0001CB1C, 0x00004BCA], 'the four calls')
    # 0x04793C with its status calls stubbed (0 = pass): what the last test does with the word saved at 0x04796A
    keep = (0x0BDBCC, 0x0BDCB6, 0x0BE980, 0x0BE9A0, 0x087074, 0x05940A, 0x01CB1C, 0x01001C)
    status = [int(c, 16) for c in census_fn(0x04793C)['callees']
              if int(c, 16) not in keep + (0x004BCA, 0x05B5D8, 0x05B690, 0x0951F8, 0x05B73C, 0x05CB1C)]
    ok(len(status) == 25, f'{len(status)} status calls')
    n = 0
    for word in (0x4055, 0xAA55, 0x1234, 0x0000, 0x55AA):
        for b36b8 in (0x00, 0xA5):
            for fail in (None, status[0], status[12], status[24]):
                e = Emu().std_stubs()
                for c in census_fn(0x04793C)['callees']:
                    a = int(c, 16)
                    if a not in keep:
                        e.rec(a, r0=1 if a == fail else 0)
                e.poke(0xFFFF36BE, 2, word); e.poke(0xFFFF36B8, 1, b36b8); e.poke(0xFFFF3D1A, 2, 0x00FF)
                e.poke(0xFFFF5B8D, 1, 0x77)
                e.call(0x04793C)
                good = fail is None and b36b8 != 0xA5
                gates = tuple(e.peek(g, 1) for g in want)
                ok(gates == ((1, 1, 1) if good and word == 0x4055 else (0, 0, 0)), f'gates {gates} word {word:04X}')
                ok(('004BCA' in [c[0] for c in e.calls]) == (good and word == 0x4055), '0x004BCA called on the same branch')
                ok(e.peek(0xFFFF5B8D, 1) == (0 if good and word in (0x4055, 0xAA55) else 1), 'byte [5B8D]: 0 = warm')
                ok(e.peek(0xFFFF36BE, 2) == word, '0x04793C does not write the word')
                n += 1
    print(f'   0x04793C ({n} cases; its 25 status calls stubbed to pass or fail): the three bytes become 1, and 0x004BCA is called, '
          'exactly when every check passed and the word saved at 0x04796A is 0x4055;')
    print('      byte [5B8D] = 0 (warm) only for 0x4055 / 0xAA55 with every check passed -- so a failed check on a 0x4055 start '
          'goes the cold way with the three bytes still 0')
    # 0x05D032 clears them and writes 0xAA55
    e = Emu().std_stubs()
    for g in want:
        e.poke(g, 1, 1)
    e.poke(0xFFFF36BE, 2, 0x4055)
    e.call(0x05D032)
    ok(tuple(e.peek(g, 1) for g in want) == (0, 0, 0) and e.peek(0xFFFF36BE, 2) == 0xAA55, '0x05D032')
    print('   0x05D032: word [36BE] = 0xAA55, then bytes [A59C] = [8E30] = [61E0] = 0')
    # order in task 10: 0x00E51C (-> 0x010124 -> event 16 -> 0x04793C) is called before 0x010198 and 0x047C40
    ok(u16(0x00DF80) == 0xB2CC and 0x00DF80 + 4 + 2 * 0x2CC == 0x00E51C, 'bsr 0x00E51C at 0x00DF80')
    print('   task 10: bsr 0x00E51C at 0x00DF80 (-> 0x010124 -> event 16 -> 0x04793C), jsr 0x010198 at 0x00E104, jsr 0x047C40 at 0x00E10A')


PASSES = {'A': pass_A, 'B': pass_B, 'C': pass_C, 'D': pass_D, 'E': pass_E, 'F': pass_F, 'G': pass_G, 'H': pass_H,
          'I': pass_I, 'J': pass_J, 'K': pass_K, 'L': pass_L, 'M': pass_M}

if __name__ == '__main__':
    want = [a.upper() for a in sys.argv[1:]] or list(PASSES)
    for p in want:
        PASSES[p]()
    print(f'OK  {CHECKS} assertions, passes {" ".join(want)}')
