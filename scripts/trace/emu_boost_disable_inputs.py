#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/boost_disable_inputs_trace.txt -- the inputs of the two boost disables
of item 126: the wastegate-duty monitor 0x08DA2C (records 55 / 56) and the boost-cut report 0x08DBC0 (record 57).

    python3 scripts/trace/emu_boost_disable_inputs.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

The ROM code runs in scripts/sh2e_emu.py and is compared with a Python model written from the bytes.  Constants the
model uses are typed in (K) and checked against the bytes in section I, so a changed calibration fails.

Stubs, and why:
  0x00317C / 0x003190   interrupt mask raise / restore: write SR, no arithmetic
  0x0BE81C / 0x0BE82C   the same with ldc sr (the emulator refuses ldc sr); the stub stores the "old SR" slot
  0x09ED90 / 0x09EDEC   DTC report set / clear: the stub records (set|clr, record).  Their contract is item 126's.
  0x00CC1C              section F/G only: the serial exchange with a driver chip (peripheral registers); the stub
                        returns a reply word chosen by the test

  I  identity: the code of every function here is byte-identical in the three bins; K against the bytes;
     lists 70 / 71 / record code fields; the poll table 0x011B54
  A  the gate chain 0x09EED8 (six writers of [AE08]..[AE0D]) against the model: random and edge state, three bins
  B  a code clear (0x09EB58 + 0x0A6136) then 0x09EED8 in sequence: how many calls [AE08] stays 0
  C  0x00CEE6, the unpack of a chip reply into the mailbox [4452..4479]: every register k, every byte, random slots
  D  0x00C9E8, the fetch: returns the slot and leaves 0xFF
  E  0x00CBAC, the poll: which registers, on which pass
  F  0x00CA72: a reply with high byte 0xD4 is unpacked; anything else is dropped and returns 1
  G  cadence, real code end to end: the task-9 gate in 0x04907C (0x0496F0 .. 0x049712, increment 0x0498C0), the poll,
     0x072F5E, the duty monitor 0x08DA2C and its counters.  Each monitor call sees a fresh reading; counts to a report
     and to a clear; a chip that does not answer
  H  0x08DBC0's gates and the writer of [36F4] (0x0A61C4)
  N  negative control: a one-byte change of a threshold in a ROM copy must make the comparison fail
"""
import hashlib
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, 'scripts'))
import sh2e_emu as E          # noqa: E402

BINS = {
    '20.19c': ('rom/AE5L600L 20g rev 20.19c.bin', '92cae8275cd4f9b473a3a9e36efe6449'),
    'stock': ('rom/ae5l600l.bin', 'a8ea39d447f977e270e27ee670243c88'),
    '20.19e': ('rom/AE5L600L 20g rev 20.19e.bin', '8218227088515ae8565b136be6377e73'),
}
ROMS = {}
for _k, (_p, _md5) in BINS.items():
    with open(os.path.join(REPO, _p), 'rb') as _f:
        _b = _f.read()
    assert hashlib.md5(_b).hexdigest() == _md5, f'wrong bin for {_k}'
    ROMS[_k] = _b
ROM = ROMS['20.19c']
RNG = random.Random(20261223)
FAILS = []
CHECKS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def step(x, n):
    b = struct.unpack('>i', struct.pack('>f', x))[0]
    return struct.unpack('>f', struct.pack('>i', b + (n if x > 0 else -n)))[0]


# ------------------------------------------------------------------ constants, typed in from the bytes
K = {
    'CLEAR_HOLD': (0x0D88A0, 'B', 63),        # [AE10] loaded by 0x09EB58 on a code clear
    'VBATT_MIN': (0x0A6184, 'f', 10.9),       # 0x0A6070: [AE09] needs battery >= this
    'BARO_MIN': (0x0D88F8, 'f', 563.0),       # 0x0A6096: [AE0A]
    'X637C_MIN': (0x0D88FC, 'f', 9.599999),   # 0x0A60BA: [AE0B]; 9.6 rounded toward zero (0x41199999)
    'X682C_MIN': (0x0D8900, 'f', -7.0),       # 0x0A60DE: [AE0C]
    'RPM_RUN': (0x0A641C, 'f', 400.0),        # 0x0A61C4: [36F4] decided once rpm >= this ...
    'VB_RUN': (0x0A6420, 'f', 8.0),           # ... battery >= this ...
    'IGNORE_A5': (0x0C474A, 'B', 0),          # 0x0A6728: inhibit lists walked (0 = yes)
}
for _n, (_a, _t, _v) in K.items():
    _sz = 4 if _t == 'f' else 1
    _got = struct.unpack('>' + _t, ROM[_a:_a + _sz])[0]
    if _t == 'f':
        _got = f32(_got)
    K[_n] = (_a, _t, f32(_v) if _t == 'f' else _v)

FUNCS = [  # (entry, end) of every function the trace decodes
    (0x09EED8, 0x09EF10), (0x0A603A, 0x0A6070), (0x0A6070, 0x0A6094), (0x0A6096, 0x0A60BA), (0x0A60BA, 0x0A60DE),
    (0x0A60DE, 0x0A6102), (0x0A6102, 0x0A6122), (0x0A6136, 0x0A6148), (0x09EB58, 0x09EB62), (0x00C9E8, 0x00CA22),
    (0x00CA72, 0x00CAAA), (0x00CB08, 0x00CB88), (0x00CBAC, 0x00CBEE), (0x00CC1C, 0x00CC80), (0x00CC80, 0x00CEE6),
    (0x00CEE6, 0x00CF44), (0x072F54, 0x072F5E), (0x072F5E, 0x073006), (0x08DA2C, 0x08DBC0), (0x08DBC0, 0x08DC14),
    (0x0A61C4, 0x0A625C), (0x0582AC, 0x0582E0), (0x0A6728, 0x0A67BC), (0x0496F0, 0x049716), (0x0498C0, 0x0498DA),
    (0x00E448, 0x00E486),
]


class Rig(E.Emu):
    def __init__(self, rom):
        super().__init__(rom)
        self.ev = []
        self.init[:] = b'\x01' * len(self.init)
        self.stub(0x00317C, r0=0)
        self.stub(0x003190, r0=0)
        self.stub(0x0BE81C, fn=lambda e: e.write(e.R[4], 4, 0))
        self.stub(0x0BE82C)
        self.stub(0x09ED90, fn=lambda e: e.ev.append(('set', e.R[4])))
        self.stub(0x09EDEC, fn=lambda e: e.ev.append(('clr', e.R[4])))

    def go(self, entry, **kw):
        self.steps = 0
        self.writes.clear()
        self.ev = []
        r = self.call(entry, **kw)
        CHECKS[0] += 1
        return r

    def u8(self, a): return self.read(a, 1)
    def u16(self, a): return self.read(a, 2)


def rnd_f(lo, hi):
    return f32(RNG.uniform(lo, hi))


# ================================================================== I identity
def sec_I():
    same = all(ROMS[k][a:b] == ROM[a:b] for k in ROMS for a, b in FUNCS)
    report('I1', same, f'{len(FUNCS)} functions byte-identical in stock / 20.19c / 20.19e')
    ok = True
    for name, (a, t, v) in K.items():
        for k, r in ROMS.items():
            sz = 4 if t == 'f' else 1
            got = struct.unpack('>' + t, r[a:a + sz])[0]
            if (f32(got) if t == 'f' else got) != v:
                ok = False
                print(f'      {name} {k}: {got} != {v}')
    report('I2', ok, 'constants K: ' + ', '.join(f'{n}={v[2]:g}' for n, v in K.items()))

    def walk(r, n):
        p = struct.unpack('>I', r[0xAA3E4 + 8 * n:0xAA3E4 + 8 * n + 4])[0]
        out = []
        while r[p] != 0xC3:
            out.append(r[p])
            p += 1
        return out
    lists = {k: (walk(r, 70), walk(r, 71)) for k, r in ROMS.items()}
    report('I3', all(v == ([], [55, 56]) for v in lists.values()),
           f'inhibit list 70 = {lists["20.19c"][0]} (empty), list 71 = {lists["20.19c"][1]}, three bins')

    def rec(r, n):
        e = 0x9A834 + 20 * n
        return r[e + 2], r[e + 3], (r[e + 4] << 8) | r[e + 5]
    recs = {k: [rec(r, n) for n in (55, 56, 57)] for k, r in ROMS.items()}
    report('I4', all(v == [(28, 1, 0x0245), (28, 2, 0x0246), recs['20.19c'][2]] for v in recs.values())
           and recs['20.19c'][2][2] == 0x0244,
           'records 55 / 56 / 57: kept byte 28 masks 1 / 2, code fields 0245 / 0246 / '
           f'{recs["20.19c"][2][2]:04X}')
    tbl = [(ROM[0x11B54 + 2 * k], ROM[0x11B55 + 2 * k]) for k in range(16)]
    want = [(0x40, 0), (0x4C, 4), (0x54, 8), (0x58, 12), (0x64, 16), (0x68, 0), (0xB0, 1), (0xBC, 0),
            (0x40, 20), (0x4C, 24), (0x54, 28), (0x58, 32), (0x64, 36), (0x68, 1), (0xB0, 3), (0xBC, 2)]
    report('I5', tbl == want and all(r[0x11B54:0x11B74] == ROM[0x11B54:0x11B74] for r in ROMS.values()),
           'poll table 0x011B54: register k = 9 is command 0x4C on chip 1, slot base 24 ([4452+24] = [446A])')


# ================================================================== A gate chain
GATE_IN = [0xFFFFAE10, 0xFFFF8E98, 0xFFFF8F24, 0xFFFF7D18]


def model_gates(s):
    """s: dict of inputs -> dict of outputs (bytes), from the bytes of 0x0A603A .. 0x0A6102"""
    o = {}
    cnt = s['AE10']
    af55 = 1 if (s['8E98'] == 0 and cnt == 0 and s['8F24'] != 1) else 0
    o[0xFFFFAF55] = o[0xFFFFAE08] = af55
    if cnt:
        o[0xFFFFAE10] = (cnt - 1) & 0xFF
    ge = lambda x, k: not (K[k][2] > x)            # fcmp/gt k,x false -> pass (NaN passes)
    af56 = 1 if (af55 == 1 and ge(s['vb'], 'VBATT_MIN')) else 0
    o[0xFFFFAF56] = o[0xFFFFAE09] = af56
    af57 = 1 if (af56 == 1 and ge(s['baro'], 'BARO_MIN')) else 0
    o[0xFFFFAF57] = o[0xFFFFAE0A] = af57
    af58 = 1 if (af57 == 1 and ge(s['637C'], 'X637C_MIN')) else 0
    o[0xFFFFAF58] = o[0xFFFFAE0B] = af58
    af59 = 1 if (af56 == 1 and ge(s['682C'], 'X682C_MIN')) else 0
    o[0xFFFFAF59] = o[0xFFFFAE0C] = af59
    af5a = 1 if (s['7D18'] == 0 and af55 == 1) else 0
    o[0xFFFFAF5A] = o[0xFFFFAE0D] = af5a
    return o


def gate_case(rom, s):
    e = Rig(rom)
    e.ram_u8(0xFFFFAE10, s['AE10'])
    e.ram_u8(0xFFFF8E98, s['8E98'])
    e.ram_u8(0xFFFF8F24, s['8F24'])
    e.ram_u8(0xFFFF7D18, s['7D18'])
    e.ram_f32(0xFFFF4130, s['vb'])
    e.ram_f32(0xFFFF6898, s['baro'])
    e.ram_f32(0xFFFF637C, s['637C'])
    e.ram_f32(0xFFFF682C, s['682C'])
    e.go(0x09EED8)
    want = model_gates(s)
    got = {a: e.u8(a) for a in want}
    extra = set(e.writes) - set(want)
    return got == want and not extra, (got, want, extra)


def sec_A():
    edges = {
        'vb': [step(K['VBATT_MIN'][2], -1), K['VBATT_MIN'][2], step(K['VBATT_MIN'][2], 1), 14.2, float('nan')],
        'baro': [step(563.0, -1), f32(563.0), 760.0],
        '637C': [step(K['X637C_MIN'][2], -1), K['X637C_MIN'][2], 40.0],
        '682C': [step(-7.0, 1), f32(-7.0), 20.0],
    }
    n = bad = 0
    for k, rom in ROMS.items():
        for i in range(1500):
            s = {'AE10': RNG.choice([0, 0, 0, 1, 2, 63, 255]), '8E98': RNG.choice([0, 0, 0, 1, 2]),
                 '8F24': RNG.choice([0, 0, 1, 2]), '7D18': RNG.choice([0, 0, 1, 0x80])}
            for f in ('vb', 'baro', '637C', '682C'):
                s[f] = RNG.choice(edges[f] + [rnd_f(-50, 900)])
            ok, info = gate_case(rom, s)
            n += 1
            if not ok:
                bad += 1
                if bad < 4:
                    print('     ', k, s, info)
    report('A1', bad == 0, f'0x09EED8 whole call against the model, {n} cases over three bins (edges of 10.9, 563, '
           f'9.6, -7.0 one float apart; NaN; counter 0/1/2/63/255)')


# ================================================================== B code clear
def sec_B():
    e = Rig(ROM)
    for a in range(0xFFFFAE08, 0xFFFFAE0E):
        e.ram_u8(a, 1)
    e.go(0x09EB58)
    e.go(0x0A6136)
    ok0 = e.u8(0xFFFFAE10) == 63 and all(e.u8(a) == 0 for a in range(0xFFFFAE08, 0xFFFFAE0E))
    e.ram_f32(0xFFFF4130, f32(13.8))
    e.ram_f32(0xFFFF6898, f32(760.0))
    e.ram_f32(0xFFFF637C, f32(40.0))
    e.ram_f32(0xFFFF682C, f32(20.0))
    first = None
    for i in range(1, 100):
        e.go(0x09EED8)
        if e.u8(0xFFFFAE08) == 1 and first is None:
            first = i
    report('B1', ok0 and first == 64 and e.u8(0xFFFFAE09) == 1,
           f'code clear: [AE10] = 63, [AE08]..[AE0D] = 0; [AE08] back to 1 on call {first} of 0x09EED8 '
           f'(63 calls x 32 ticks = 2,016 ticks)')


# ================================================================== C unpack
def model_unpack(slots, k, v, rom):
    base = rom[0x11B55 + 2 * k]
    out = {}
    if k in (5, 13):
        out[0xFFFF444C + base] = v
        return out
    for i in range(4):
        f = (v >> (2 * i)) & 3
        a = 0xFFFF4452 + base + i
        if slots[a] == 0xFF or f != 0:
            out[a] = f
    return out


def sec_C():
    n = bad = 0
    for rom in ROMS.values():
        for k in range(16):
            for v in range(256):
                e = Rig(rom)
                slots = {}
                for a in range(0xFFFF444C, 0xFFFF447A):
                    x = RNG.choice([0xFF, 0xFF, 0, 1, 2, 3])
                    e.ram_u8(a, x)
                    slots[a] = x
                e.go(0x00CEE6, regs={4: k, 5: v})
                want = model_unpack(slots, k, v, rom)
                got = {a: e.u8(a) for a in e.writes}
                n += 1
                if got != want:
                    bad += 1
                    if bad < 4:
                        print('      k', k, 'v', v, got, want)
    report('C1', bad == 0, f'0x00CEE6 against the model, {n} cases (16 registers x 256 bytes x 3 bins): two bits '
           f'per output; a 0 only fills an empty (0xFF) slot, a non-zero always overwrites; k = 5 / 13 raw to [444C+]')


# ================================================================== D fetch
def sec_D():
    bad = 0
    for chip in (0, 1):
        for ch in range(20):
            for v in (0, 1, 2, 3, 0xFF, 0x5A):
                e = Rig(ROM)
                a = 0xFFFF4452 + 20 * chip + ch
                e.ram_u8(a, v)
                e.go(0x00C9E8, regs={4: chip, 5: ch})
                if not ((e.R[0] & 0xFF) == v and e.u8(a) == 0xFF and set(e.writes) == {a}):
                    bad += 1
    report('D1', bad == 0, '0x00C9E8(chip, ch) returns [4452 + 20 chip + ch] and leaves 0xFF there; (1, 4) is [446A]')


# ================================================================== E poll
def sec_E():
    e = Rig(ROM)
    calls = []
    e.stub(0x00CA72, fn=lambda x: calls.append(x.R[4] & 0xFF), r0=0)
    e.ram_u8(0xFFFF447A, 3)                # 0x00CB08 at start-up
    seq = []
    for p in range(12):
        calls.clear()
        e.go(0x00CBAC)
        seq.append(list(calls))
    want = [[0, 1, 2, 4, 8, 9, 10, 12] if p % 4 == 0 else [] for p in range(12)]
    report('E1', seq == want, '0x00CBAC from start-up ([447A] = 3): polls registers 0 1 2 4 8 9 10 12 on passes '
           '0, 4, 8 ... of task 9, nothing between')


# ================================================================== F one exchange
def sec_F():
    bad = 0
    for hi in (0xD4, 0xD5, 0x00, 0xFF):
        for lo in (0x00, 0x01, 0x02, 0x03, 0xE4):
            e = Rig(ROM)
            for a in range(0xFFFF444C, 0xFFFF447A):
                e.ram_u8(a, 0xFF)
            e.stub(0x00CC1C, r0=(hi << 8) | lo)
            e.go(0x00CA72, regs={4: 9})
            r0 = e.R[0]
            slot = e.u8(0xFFFF446A)
            if hi == 0xD4:
                ok = r0 == 0 and slot == (lo & 3)
            else:
                ok = r0 == 1 and slot == 0xFF and not e.writes
            bad += not ok
    report('F1', bad == 0, '0x00CA72(9): reply high byte 0xD4 -> low byte unpacked ([446A] = bits 1..0), returns 0; '
           'any other high byte -> nothing written, returns 1')


# ================================================================== G cadence, real code
def mon_ram(e, ae09=1, run=200):
    e.ram_u8(0xFFFFAE09, ae09)
    e.ram_u16(0xFFFF67EC, run)
    e.ram_f32(0xFFFF5C98, f32(50.0))


def task9_pass(e, reply):
    """one task-9 pass of the pieces that matter: 0x00CBAC (poll) then 0x04907C's 1-in-16 block"""
    e.stub(0x00CC1C, fn=lambda x: setattr(x, '_k', 1), r0=reply())
    e.go(0x00CBAC)
    ev = []
    r = e.go(0x0496F0, stop_at=(0x049716, 0x0498C0))
    ran = r == 0x049716
    seen = None
    if ran:
        e.go(0x072F54 + 10)            # 0x072F5E: the seventeen status fetches
        seen = e.u8(0xFFFF97F9)
        e.go(0x08DA2C)
        ev = list(e.ev)
    e.go(0x0498C0, stop_at=(0x0498C8,))
    return ran, seen, ev


def sec_G():
    # G1: alignment.  Polls on n % 4 == 0; the monitor block runs on n % 16 == 0, in the same pass as a poll.
    e = Rig(ROM)
    for a in range(0xFFFF444C, 0xFFFF447A):
        e.ram_u8(a, 0xFF)
    e.ram_u8(0xFFFF447A, 3)
    e.ram_u8(0xFFFF8320, 0)
    mon_ram(e)
    runs, seen = [], []
    for n in range(64):
        ran, s, _ = task9_pass(e, lambda: 0xD400)
        if ran:
            runs.append(n)
            seen.append(s)
    report('G1', runs == [0, 16, 32, 48] and seen == [0, 0, 0, 0],
           f'from reset ([8320] = 0, [447A] = 3): the monitor block runs on passes {runs} (1 in 16 = 128 ticks), '
           f'each time right after a poll, and reads {seen}, never the 0xFF a fetch leaves')

    # G7: what one monitor call sees of the four polls since the last one (passes 16w-12, -8, -4, 16w)
    def window(polls):
        e = Rig(ROM)
        for a in range(0xFFFF444C, 0xFFFF447A):
            e.ram_u8(a, 0xFF)
        e.ram_u8(0xFFFF447A, 3)
        e.ram_u8(0xFFFF8320, 0)
        mon_ram(e)
        it = iter(polls)
        cur = [0xD400]
        seen = []
        for n in range(17):
            if n >= 4 and n % 4 == 0:
                st = next(it)
                cur[0] = 0xD400 | st if st is not None else 0x0000
            ran, s, _ = task9_pass(e, lambda: cur[0])
            if ran:
                seen.append(s)
        return seen[1]
    cases = [([0, 0, 0, 0], 0), ([0, 0, 0, 2], 2), ([2, 0, 0, 0], 2), ([1, 2, 0, 0], 2), ([2, 1, 0, 0], 1),
             ([0, None, None, None], 0), ([None, None, None, None], 0xFF), ([None, None, None, 3], 3)]
    got = [(p, window(p)) for p, _ in cases]
    report('G7', all(g == w for (_, g), (_, w) in zip(got, cases)),
           'one monitor call reads the LAST FAULT (1..3) among the four polls since the previous call, 0 only if '
           'every answering poll read 0, 0xFF if none answered: ' + '; '.join(f'{p} -> {g}' for p, g in got))

    # G2: a chip status of 1 / 2 / 3 counted to the report, then two good readings to clear
    def scenario(status_seq, duty, nfail=None):
        e = Rig(ROM)
        for a in range(0xFFFF444C, 0xFFFF447A):
            e.ram_u8(a, 0xFF)
        e.ram_u8(0xFFFF447A, 3)
        e.ram_u8(0xFFFF8320, 0)
        mon_ram(e)
        e.ram_f32(0xFFFF5C98, f32(duty))
        out = []
        cur = [0]

        def reply():
            return cur[0]
        for n in range(16 * (len(status_seq) - 1) + 1):
            if n % 16 in (0, 1):             # window of call w = passes 16(w-1)+1 .. 16w
                st = status_seq[(n + 15) // 16]
                cur[0] = 0xD400 | st if st is not None else 0x0000
            ran, s, ev = task9_pass(e, reply)
            if ran:
                out.append((s, e.u16(0xFFFFA87C), e.u16(0xFFFFA87E), ev))
        return out
    o = scenario([2] * 6 + [0] * 3, 50.0)
    sets = [i for i, x in enumerate(o) if ('set', 55) in x[3]]
    clrs = [i for i, x in enumerate(o) if ('clr', 55) in x[3]]
    report('G2', sets[:1] == [4] and clrs[:1] == [7],
           f'status 2 at duty 50: record 55 reported from monitor call {sets[:1]} (the 5th, 80 task-9 passes, '
           f'640 ticks); three good windows after it: cleared on call {clrs[:1]} (the 2nd good one)')
    o = scenario([1] * 6, 30.0)
    sets = [i for i, x in enumerate(o) if ('set', 56) in x[3]]
    report('G3', sets[:1] == [4], f'status 1 at duty 30: record 56 from monitor call {sets[:1]}')
    o = scenario([1] * 6, 20.0)
    o2 = scenario([2] * 6, 80.0)
    report('G4', not any(('set', 56) in x[3] for x in o) and not any(('set', 55) in x[3] for x in o2),
           'status 1 at duty 20, status 2 at duty 80: never reported (the 25 / 75 windows of item 126)')
    # G5: a chip that does not answer: [97F9] reads 0xFF, the counts are held, nothing is set or cleared
    o = scenario([2, 2, 2, None, None, None, None, 2, 2], 50.0)
    s55 = [i for i, x in enumerate(o) if ('set', 55) in x[3]]
    held = [x[1] for x in o]
    report('G5', [x[0] for x in o][3:7] == [0xFF] * 4 and held[3:7] == [3] * 4 and s55[:1] == [8],
           f'no answer for four calls: [97F9] = 0xFF, count held at {held[3:7]}, the report still comes on call '
           f'{s55[:1]} (5th bad reading)')
    # G6: monitor disabled: [AE09] = 0 or fewer than 125 passes since cranking -> counts 0, no report
    bad = 0
    for ae09, run in ((0, 200), (1, 124), (2, 200)):
        e = Rig(ROM)
        for a in range(0xFFFF444C, 0xFFFF447A):
            e.ram_u8(a, 0xFF)
        e.ram_u8(0xFFFF447A, 3)
        e.ram_u8(0xFFFF8320, 0)
        mon_ram(e, ae09, run)
        for n in range(16 * 8):
            ran, s, ev = task9_pass(e, lambda: 0xD402)
            if ev and any(x[0] == 'set' for x in ev):
                bad += 1
        bad += e.u8(0xFFFFA880) != 0
    report('G6', bad == 0, 'enable [A880] = 0 with [AE09] != 1 or [67EC] < 125: no report in 8 calls of status 2')


# ================================================================== H the cut report's gates, and [36F4]
def model_36F4(s):
    latch, ae11 = s['AF5C'], s['AE11']
    if s['stopped']:
        latch = 0
    if s['36B8'] == 0xA5:
        ae11 = 0xA5
    elif latch == 0 and not (K['RPM_RUN'][2] > s['rpm']) and not (K['VB_RUN'][2] > s['vb']) and s['67EC'] > 62:
        latch = 1
        if ae11 != 0xA5:
            ae11 = 0xFF if s['65AD'] == 1 else 0
    return latch, ae11, (ae11 << 8) | (~ae11 & 0xFF)


def sec_H():
    bad = n = 0
    for rom in ROMS.values():
        for i in range(2000):
            s = {'AF5C': RNG.choice([0, 1]), 'AE11': RNG.choice([0, 0xFF, 0xA5, 7]), 'stopped': RNG.choice([0, 1]),
                 '36B8': RNG.choice([0, 0xA5, 0xFF]), '65AD': RNG.choice([0, 1, 2]),
                 'rpm': RNG.choice([step(400.0, -1), f32(400.0), 800.0, 0.0]),
                 'vb': RNG.choice([step(8.0, -1), f32(8.0), 13.0]), '67EC': RNG.choice([0, 62, 63, 500])}
            e = Rig(rom)
            e.ram_u8(0xFFFF65F6, s['stopped'])
            e.ram_u8(0xFFFFAF5C, s['AF5C'])
            e.ram_u8(0xFFFFAE11, s['AE11'])
            e.ram_u8(0xFFFF36B8, s['36B8'])
            e.ram_u8(0xFFFF65AD, s['65AD'])
            e.ram_f32(0xFFFF6624, s['rpm'])
            e.ram_f32(0xFFFF4130, s['vb'])
            e.ram_u16(0xFFFF67EC, s['67EC'])
            e.go(0x0A61C4)
            latch, ae11, word = model_36F4(s)
            n += 1
            if (e.u8(0xFFFFAF5C), e.u8(0xFFFFAE11), e.u16(0xFFFF36F4)) != (latch, ae11, word):
                bad += 1
    report('H1', bad == 0, f'0x0A61C4 against the model, {n} cases: [36F4]:[36F5] = v:~v, v = 0xA5 when kept byte '
           f'[36B8] (SSM setting 0x0E8) is 0xA5, else decided once per run (rpm >= 400, battery >= 8, [67EC] > 62): '
           f'0xFF if byte [65AD] == 1, else 0')
    # H2: 0x08DBC0
    bad = n = 0
    for v36 in (0x00, 0xFF, 0xA5, 0x12):
        for ae08 in (0, 1, 2):
            for bits in (0, 1, 2, 3):
                for cut in (0, 1):
                    e = Rig(ROM)
                    e.ram_u8(0xFFFF36F4, v36)
                    e.ram_u8(0xFFFFAE08, ae08)
                    e.ram_u8(0xFFFF3836 + 2 * 28, bits)
                    e.ram_u8(0xFFFF7CE8, cut)
                    e.go(0x08DBC0)
                    act = v36 not in (0xFF, 0xA5) and ae08 == 1 and bits == 0
                    want = [('set' if cut else 'clr', 57)] if act else []
                    n += 1
                    bad += e.ev != want
    report('H2', bad == 0, f'0x08DBC0, {n} cases: reports record 57 (set when cut byte [7CE8] == 1, else clear) only '
           f'with [36F4] not 0xFF / 0xA5, [AE08] == 1 and neither record 55 nor 56 set (kept byte [386E] bits 0, 1)')


# ================================================================== N negative control
def sec_N():
    r = bytearray(ROM)
    r[0x0A6184:0x0A6188] = struct.pack('>f', 11.5)
    s = {'AE10': 0, '8E98': 0, '8F24': 0, '7D18': 0, 'vb': f32(11.0), 'baro': f32(760.0), '637C': f32(40.0),
         '682C': f32(20.0)}
    ok_real, _ = gate_case(ROM, s)
    ok_mut, _ = gate_case(bytes(r), s)
    r2 = bytearray(ROM)
    r2[0x11B55 + 18] = 25                       # k = 9 slot base 24 -> 25
    e = Rig(bytes(r2))
    for a in range(0xFFFF444C, 0xFFFF447A):
        e.ram_u8(a, 0xFF)
    e.go(0x00CEE6, regs={4: 9, 5: 0x02})
    report('N1', ok_real and not ok_mut and e.u8(0xFFFF446A) != 2,
           'battery threshold 10.9 -> 11.5 in a copy: the gate model fails at 11.0 V; slot base 24 -> 25: [446A] '
           'no longer gets the status')


if __name__ == '__main__':
    for f in (sec_I, sec_A, sec_B, sec_C, sec_D, sec_E, sec_F, sec_G, sec_H, sec_N):
        f()
    print(f'\n{CHECKS[0]} emulated calls; {len(FAILS)} failing section(s){": " + " ".join(FAILS) if FAILS else ""}')
    sys.exit(1 if FAILS else 0)
