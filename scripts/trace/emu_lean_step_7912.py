#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/lean_step_7912_trace.txt -- the writer of byte [7912] that item 152 did not
find, the gate bytes it needs, and whether the -0.06 closed-loop step into [77D8] can fire (Batch 9 row 20, corrections
item 158).

    python3 scripts/trace/emu_lean_step_7912.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   identity of the code and constants in the three bins
  P   byte check of the two [7912] stores (through 0x063A88 + 108) and of the false writer at 0x0351BE (a pool word)
  W   every PC-relative literal load of [7912] [7464] [94B1] [A4DD] [63A4] [786B] and how the loaded register is next
      used (load or store) -- a lower bound, CLAUDE.md
  G   0x034F94 (the [7904] rear-O2 controller's enable): every gate held -> [7912] = 1, word [7910] + 1; each gate broken
      singly -> 0 (three bins); the air-mass floor 0x0AD944 by start coolant
  F   0x031528: [7448] from [744B] [744C] [744D] [7452] and the mode r0 of 0x021D9A, random states
  A   0x01FC90: the latch [63A4] from the rear-O2 signal [43FC] (>= 0.45 for 32 passes) or [8D80] >= [63A8]
  Z   0x031A4C: [7464] := 0 while the engine is stopped, untouched otherwise
  E   end to end, three bins: 0x034F94 with the gates held opens [7912]; then the task-64 wrapper 0x033380 latches [786B]
      and, after a lean episode with [43FC] low, puts -0.06 into [77D8]
  N   negative controls: the same drive with [63A4] = 0, and on a copy with the load floor 0x0CC0A0 raised to 5.0 --
      [7912] stays 0, [786B] stays 0 and [77D8] never moves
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
RNG = random.Random(20261230)
FAILS = []
CALLS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def R(a):
    return 0xFFFF0000 | a


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def new(rom, stubs=None):
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    for a, v in (stubs or {}).items():
        e.stub(a, r0=v)
    return e


def run(e, entry, **kw):
    e.call(entry, **kw)
    CALLS[0] += 1


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x034F94, 0x0351FA), (0x035120, 0x0351D8), (0x031528, 0x031600), (0x01FC90, 0x01FDD4), (0x031A4C, 0x031A66),
         (0x031C34, 0x031C3C), (0x063A88, 0x063B00), (0x06394C, 0x063970), (0x0CC094, 0x0CC0B4), (0x0C30F8, 0x0C3100),
         (0x0C302C, 0x0C302D), (0x0AD944, 0x0AD95C), (0x033380, 0x033CC0)]
same = all(ROMS[k][a:z] == ROM[a:z] for k in ROMS for a, z in SPANS)
rec = struct.unpack('>IIII', ROM[0x0AD944:0x0AD954])
same_data = all(ROMS[k][rec[3]:rec[3] + 64] == ROM[rec[3]:rec[3] + 64] for k in ROMS)
report('I1', same and same_data, 'code 0x034F94..0x0351F9, 0x031528..0x0315E3, 0x01FC90..0x01FD7B, 0x031A4C, 0x033380..0x033CBF '
       'with their pools, the pointer tables 0x063A88 / 0x06394C, the constants 0x0CC094..0x0CC0B3, 0x0C30F8, 0x0C302C and '
       'the record 0x0AD944 with its data are identical in stock, 20.19c and 20.19e')
K = dict(rpm=kf(ROM, 0x0CC094), dlo=kf(ROM, 0x0CC098), dhi=kf(ROM, 0x0CC09C), load=kf(ROM, 0x0CC0A0),
         ect=kf(ROM, 0x0CC0A4), o2=kf(ROM, 0x0C30F8), n=ROM[0x0C302C])
report('I2', K['rpm'] == 6000.0 and abs(K['load'] - 0.15) < 1e-6 and K['ect'] == -40.0 and abs(K['o2'] - 0.45) < 1e-6
       and K['n'] == 32 and abs(K['dlo'] - 0.895) < 1e-6 and abs(K['dhi'] - 1.036) < 1e-6,
       'gate constants: ' + ', '.join(f'{k}={v:g}' for k, v in K.items()))

# ------------------------------------------------------------------------------------------------ P the stores
T88 = [struct.unpack('>I', ROM[0x063A88 + 4 * i:0x063A8C + 4 * i])[0] for i in range(30)]
ok = T88[27] == 0xFFFF7912 and T88[26] == 0xFFFF7910
# 035100 mov #108,r0 / 035102 mov.l @(r0,r13),r2 / 035104 mov #1,r5 / 035106 mov.b r5,@r2   (set)
# 0351D8 mov #108,r0 / 0351DA mov.l @(r0,r13),r2 / 0351DC mov #0,r6 / 0351DE mov.b r6,@r2   (clear)
ok &= ROM[0x035100:0x035108] == bytes.fromhex('E06C02DEE5012250')
ok &= ROM[0x0351D8:0x0351E0] == bytes.fromhex('E06C02DEE6002260')
ok &= ROM[0x034FD4:0x034FDA] == bytes.fromhex('D45CE5004F26')            # r4 = 0x063A88, r5 = 0, pop pr, fall through
ok &= struct.unpack('>I', ROM[0x035148:0x03514C])[0] == 0x063A88
ok &= struct.unpack('>I', ROM[0x0351BC:0x0351C0])[0] == 0x000CC094      # so the word at 0x0351BE is 0xC094
report('P1', ok, '0x063A88 + 104 / + 108 = 0xFFFF7910 / 0xFFFF7912; 0x034F94 loads r4 = 0x063A88, r5 = 0, pops PR and '
       'falls into 0x034FDA, whose stores 0x035106 (:= 1) and 0x0351DE (:= 0) go through slot 108; the "store" '
       'find_writers.py reports at 0x0351BE is the low half of the pool word 0x0351BC = 0x000CC094 (0xC094 decodes as a '
       'GBR byte store)')

# ------------------------------------------------------------------------------------------------ W literal-load census


def lit_sites(rom, target):
    out = []
    for pc in range(0, 0x100000, 2):
        w = struct.unpack('>H', rom[pc:pc + 2])[0]
        if w >> 12 != 0xD:
            continue
        la = ((pc + 4) & ~3) + (w & 0xFF) * 4
        if la + 4 <= len(rom) and struct.unpack('>I', rom[la:la + 4])[0] == target:
            out.append((pc, (w >> 8) & 0xF))
    return out


def first_use(rom, pc, n):
    for a in range(pc + 2, pc + 14, 2):
        w = struct.unpack('>H', rom[a:a + 2])[0]
        hi, rn, rm, lo = w >> 12, (w >> 8) & 0xF, (w >> 4) & 0xF, w & 0xF
        if hi == 0x2 and rn == n and lo in (0, 1, 2):
            return 'store'
        if hi == 0x6 and rm == n and lo in (0, 1, 2):
            return 'load'
        if hi == 0xF and rn == n and lo == 0xA:
            return 'store'
        if hi == 0xF and rm == n and lo == 0x8:
            return 'load'
        if (hi in (0xD, 0xE) and rn == n) or (hi == 0x6 and rn == n):
            return 'redefined'
    return 'unresolved'


cen = {}
for a in (0x7912, 0x7464, 0x94B1, 0xA4DD, 0x63A4, 0x786B):
    uses = [(hex(pc), first_use(ROM, pc, n)) for pc, n in lit_sites(ROM, R(a))]
    cen[a] = uses
st = {a: [p for p, u in v if u == 'store'] for a, v in cen.items()}
un = {a: [p for p, u in v if u not in ('load', 'store')] for a, v in cen.items()}
ok = st[0x7912] == [] and st[0x94B1] == [] and st[0xA4DD] == [] and st[0x7464] == ['0x31a5c'] \
    and st[0x63A4] == [] and un[0x63A4] == ['0x1fca4'] and not any(v for a, v in un.items() if a != 0x63A4)
report('W1', ok, 'literal loads and first use: ' + '; '.join(
    f'[{a:04X}] {len(v)} sites, stores at {st[a] or "none"}' for a, v in cen.items())
    + ' -- [94B1] and [A4DD] are never stored through a literal; [7464] only by 0x031A4C (:= 0); [7912] and [63A4] '
    'through a pointer table (P1) and a base register (0x01FCA4 r14 = 0xFFFF63A4, the A1 latch); [786B] only through 0x063A58 (item 152)')

# ------------------------------------------------------------------------------------------------ G 0x034F94 gate


def lut2(rom, x, y):
    e = new(rom)
    run(e, 0x0BE8E4, regs={4: 0x0AD944}, fregs={4: x, 5: y})
    return e.fr(0)


def gate_state(rom):
    return dict(rpm=3000.0, load=0.5, ect=85.0, m63d4=5000.0, x6354=85.0, y6368=0.0, c77c8=1.0, c318c=0.0,
                b6a28=0, b7448=1, b94b1=0, b9711=0, b63a4=1, b7453=1, b7be2=0)


def gate_run(rom, s):
    e = new(rom, {0x029888: 2 if s['b9711'] else 0})
    for a, k in ((0x6624, 'rpm'), (0x63F8, 'load'), (0x6350, 'ect'), (0x63D4, 'm63d4'), (0x6354, 'x6354'),
                 (0x6368, 'y6368'), (0x77C8, 'c77c8'), (0x318C, 'c318c')):
        e.ram_f32(R(a), s[k])
    for a, k in ((0x6A28, 'b6a28'), (0x7448, 'b7448'), (0x94B1, 'b94b1'), (0x9711, 'b9711'), (0x63A4, 'b63a4'),
                 (0x7453, 'b7453'), (0x7BE2, 'b7be2')):
        e.ram_u8(R(a), s[k])
    e.ram_u16(R(0x7910), 7)
    e.ram_u8(R(0x7912), 9)
    run(e, 0x034F94)
    return e.read_u8(R(0x7912)), e.read_u16(R(0x7910))


BREAK = [('rpm', 6000.0), ('load', 0.149), ('ect', -40.5), ('m63d4', 399.0), ('c77c8', 0.894), ('c77c8', 1.036),
         ('b7448', 0), ('b94b1', 1), ('b9711', 1), ('b63a4', 0), ('b7453', 0), ('b7be2', 1)]
okG = True
for rom in ROMS.values():
    okG &= gate_run(rom, gate_state(rom)) == (1, 8)
    for k, v in BREAK:
        s = gate_state(rom)
        s[k] = v
        if k == 'm63d4':
            s['x6354'] = 85.0
        okG &= gate_run(rom, s) == (0, 0)
report('G1', okG, '0x034F94 x 39 (x3 bins): with every gate held [7912] := 1 and [7910] 7 -> 8; breaking any one of the '
       '12 -- rpm 6000, load 0.149, coolant -40.5, air mass [63D4] 399 g, target - centre 0.894 or 1.036, [7448] 0, '
       '[94B1] 1, [9711] set, [63A4] 0, [7453] 0, [7BE2] 1 -- gives [7912] = 0 and [7910] = 0')
fl = [(t, lut2(ROM, float(t), 0.0)) for t in (-40, -20, 0, 10, 20, 40, 60, 80, 110)]
okG2 = fl[0][1] == 4250.0 and fl[-1][1] == 400.0 and all(fl[i][1] >= fl[i + 1][1] for i in range(len(fl) - 1))
okG2 &= all(lut2(ROM, float(t), -10.0) == v for t, v in fl)
report('G2', okG2, 'the air-mass floor 0x0AD944(start coolant [6354], [6368]) in grams of [63D4] (smoothed MAF x 32 ms, '
       'summed since start): ' + ', '.join(f'{t} C {v:g}' for t, v in fl) + '; the [6368] axis (-10, 0) has equal rows')

# ------------------------------------------------------------------------------------------------ F [7448]
okF, seen = True, set()
for rom in ROMS.values():
    for _ in range(400):
        s = dict(b8e98=RNG.choice([0, 0, 1]), b8f08=RNG.choice([0, 0, 1, 2]), b8f24=RNG.choice([0, 1, 1, 2]),
                 mode=RNG.choice([0, 1, 2, 3]), b7452=RNG.choice([0, 1, 1, 2]))
        e = new(rom, {0x021D9A: s['mode']})
        e.ram_u8(R(0x8E98), s['b8e98'])
        e.ram_u8(R(0x8F08), s['b8f08'])
        e.ram_u8(R(0x8F24), s['b8f24'])
        e.ram_u8(R(0x7452), s['b7452'])
        run(e, 0x031528)
        b7449 = int(s['b7452'] == 1 and s['mode'] == 2)
        b744a = int(s['b7452'] == 1 and s['mode'] == 1)
        b7448 = int(s['b8e98'] == 0 and not (s['b8f24'] == 1 and s['b8f08'] != 0) and (b7449 or b744a))
        got = tuple(e.read_u8(R(a)) for a in (0x7448, 0x7449, 0x744A, 0x744B, 0x744C, 0x744D, 0x744E))
        okF &= got == (b7448, b7449, b744a, s['b8e98'], s['b8f08'], s['b8f24'], s['mode'])
        seen.add(b7448)
report('F1', okF and seen == {0, 1}, '0x031528 (task 0x049CF0) x 1,200: [7449] = [7452] == 1 and mode == 2, [744A] = '
       '[7452] == 1 and mode == 1 (mode = r0 of 0x021D9A), [7448] = [744B] == 0 and not ([744D] == 1 and [744C] != 0) '
       'and ([7449] or [744A]); [744B..744E] := [8E98], [8F08], [8F24], mode')

# ------------------------------------------------------------------------------------------------ A [63A4]
okA = True
for rom in ROMS.values():
    for case in ('o2', 'm8d80', 'never'):
        e = new(rom)
        e.ram_f32(R(0x6354), 20.0)
        e.ram_f32(R(0x8D80), 4000.0 if case == 'm8d80' else 100.0)
        hist = []
        for i in range(60):
            v = 0.7 if (case == 'o2' and i >= 10) else 0.1
            if case == 'o2' and i == 20:
                v = 0.1                                       # one dip restarts the count
            e.ram_f32(R(0x43FC), v)
            run(e, 0x01FC90)
            hist.append((e.read_u8(R(0x63A4)), e.read_u8(R(0x63AD))))
        if case == 'o2':
            first = next(i for i, h in enumerate(hist) if h[0] == 1)
            okA &= first == 21 + 31 and all(h[0] == 1 for h in hist[first:])
        elif case == 'm8d80':
            okA &= hist[0][0] == 1
        else:
            okA &= all(h[0] == 0 for h in hist)
    e = new(rom)
    e.ram_u8(R(0x63A4), 1)
    e.ram_f32(R(0x43FC), 0.0)
    run(e, 0x01FC90)
    okA &= e.read_u8(R(0x63A4)) == 1 and abs(e.read_f32(R(0x63A8)) - 3816.8) < 0.1
report('A1', okA, '0x01FC90 (task 0x049CF0): count [63AD] = passes with [43FC] >= 0.45 (reset by one pass below); [63A4] '
       ':= 1 at count 32 (pass 52 of a 0.7 signal from pass 21), or at once when [8D80] >= [63A8] = 0x0AADEC(ECT) = 3816.8; '
       'never cleared (x3 bins)')

# ------------------------------------------------------------------------------------------------ Z [7464]
okZ = True
for rom in ROMS.values():
    for stopped in (0, 1):
        e = new(rom, {0x022F92: stopped})
        e.ram_u8(R(0x7464), 5)
        run(e, 0x031A4C)
        okZ &= e.read_u8(R(0x7464)) == (0 if stopped else 5)
report('Z1', okZ, '0x031A4C: [7464] := 0 while the engine is stopped, untouched otherwise -- its only store (W1), so '
       '[7464] is 0 after every reset and the step\'s [7464] = 0 condition always holds')


# ------------------------------------------------------------------------------------------------ E end to end
def drive(rom, gates=True, b63a4=1):
    e = new(rom, {0x029888: 0, 0x033DBE: 0, 0x022F92: 0})
    s = gate_state(rom)
    s['b63a4'] = b63a4
    for a, k in ((0x6624, 'rpm'), (0x63F8, 'load'), (0x6350, 'ect'), (0x63D4, 'm63d4'), (0x6354, 'x6354'),
                 (0x6368, 'y6368'), (0x77C8, 'c77c8'), (0x318C, 'c318c')):
        e.ram_f32(R(a), s[k])
    for a, k in ((0x7448, 'b7448'), (0x63A4, 'b63a4'), (0x7453, 'b7453')):
        e.ram_u8(R(a), s[k])
    out = []
    seq = [(0, 0, 0.7)] * 5 + [(1, 100, 0.1)] * 30 + [(0, 100, 0.1)] * 40 + [(0, 100, 0.7)] * 10
    for b6554, w6550, v43fc in seq:
        e.ram_u8(R(0x6554), b6554)
        e.ram_u16(R(0x6550), w6550)
        e.ram_f32(R(0x43FC), f32(v43fc))
        if gates:
            run(e, 0x034F94)
        run(e, 0x033380)
        out.append((e.read_u8(R(0x7912)), e.read_u8(R(0x786B)), e.read_u16(R(0x7824)), e.read_f32(R(0x77D8))))
    return out


okE = True
for k, rom in ROMS.items():
    o = drive(rom)
    okE &= o[0][0] == 1 and o[0][1] == 1 and all(x[3] == 0.0 for x in o[:35]) and o[35][2] > 0 \
        and all(x[3] == f32(-0.06) for x in o[35:75]) and o[-1][3] == 0.0
report('E1', okE, f'0x034F94 then 0x033380 per pass (x3 bins), gates held, coolant 85: [7912] = 1 from the first pass and '
       f'[786B] latches 1; a 30-pass lean episode ([6554] = 1, [6550] = 100) ends with [7824] = {o[35][2]}, then '
       f'[77D8] = -0.06 on all 40 passes while [43FC] = 0.1, and decays to {o[-1][3]} once [43FC] = 0.7')

okN = True
for rom in ROMS.values():
    o = drive(rom, b63a4=0)
    okN &= all(x[0] == 0 and x[1] == 0 and x[3] == 0.0 for x in o)
mut = bytearray(ROM)
mut[0x0CC0A0:0x0CC0A4] = struct.pack('>f', 5.0)
o = drive(bytes(mut))
okN &= all(x[0] == 0 and x[1] == 0 and x[3] == 0.0 for x in o)
report('N1', okN, 'negative controls: the same drive with [63A4] = 0 (x3 bins), and on a copy with the load floor '
       '0x0CC0A0 = 5.0: [7912] = 0, [786B] = 0 and [77D8] = 0.0 on every pass -- the step needs the latch')

print(f'{CALLS[0]} emulated calls')
if FAILS:
    print('FAILED:', ' '.join(FAILS))
    sys.exit(1)
print('ALL PASS')
