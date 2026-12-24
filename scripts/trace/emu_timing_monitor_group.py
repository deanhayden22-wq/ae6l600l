#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/timing_monitor_group_trace.txt -- the cold-start monitor group run by
0x02BDDC: its start condition 0x02B2D0, the enables 0x02B334, the three judgements 0x02BC6E / 0x02BCD0 / 0x02BD32
that read the latches [6BEC]/[6BED] (P050B), [6BE8]/[6BE9] (P050E), [6BEA]/[6BEB] (P050A), the DTC reporters
0x07D0E4 / 0x07D102 / 0x07D11C, and the per-drive counter 0x07D1D0 that also reads them.

    python3 scripts/trace/emu_timing_monitor_group.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

The ROM code runs in scripts/sh2e_emu.py; bytes, words and floats are compared exactly against a model written from
the listings.  The DTC set/clear routines 0x09ED90 / 0x09EDEC are stubbed to record their argument; the status
helpers 0x0584D2 / 0x0582D2 return random 0/1; table lookups run as ROM code.

  I   identity of code and constants in the three bins, the DTC records, and the ROM words that can address [6BEC]
  D   0x02BDDC calls its nine functions in order
  J   the three judgements: every input case, the state byte and the DTC report it makes
  S   0x02B2D0, the cold-start condition [6BE4]
  E   0x02B334, the three monitor enables and their pass counts
  R   0x07D1D0, the per-drive counter (numerator / denominator)
  N   negative control: J on a ROM copy with the P050B reporter's record changed must fail
"""
import hashlib
import math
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
RNG = random.Random(20261224)
FAILS = []
CALLS = [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def rz(x):
    """x rounded to f32 toward zero, as the SH7058 FPU does (item 106)."""
    f = f32(x)
    if abs(f) > abs(x):
        b = struct.unpack('>I', struct.pack('>f', f))[0] - 1
        f = struct.unpack('>f', struct.pack('>I', b))[0]
    return f


def close(a, b, ulps=1):
    if a == b:
        return True
    if math.isnan(a) or math.isnan(b):
        return False
    return abs(a - b) <= ulps * max(abs(a), abs(b), 1e-30) * 2 ** -23 + 1e-38


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def kw(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def kl(rom, a):
    return struct.unpack('>I', rom[a:a + 4])[0]


class Emu(E.Emu):
    """Records every RAM read (address, size, float?) so a random state can be built for exactly what is read."""



def new(rom):
    e = E.Emu(rom)
    return e


def dtc_log(e):
    log = []
    e.stub(0x09ED90, fn=lambda m: log.append(('set', m.R[4] & 0xFF)))
    e.stub(0x09EDEC, fn=lambda m: log.append(('clear', m.R[4] & 0xFF)))
    return log


def rec(rom, n):
    q = rom[0x09A834 + 20 * n:0x09A834 + 20 * n + 20]
    return f'P{q[4]:02X}{q[5]:02X}', q[2], q[3], rom[0x09A770 + n]


def table(rom, desc, x):
    e = new(rom)
    e.call(0x0BE830, {4: desc}, {4: x})
    CALLS[0] += 1
    return e.fr(0)


def sat16(x):
    return min(x + 1, 0xFFFF)


def sat8(x):
    return min(x + 1, 0xFF)


def pack(x):
    return ((x << 16) + (~x & 0xFFFF)) & 0xFFFFFFFF


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x02B2D0, 0x02BE02), (0x07D0E4, 0x07D13A), (0x07D1B0, 0x07D2C4)]
same = all(ROMS[k][a:b] == ROM[a:b] for k in ROMS for a, b in SPANS)
report('I1', same, '0x02B2D0..0x02BE02 (the group: 0x02BDDC and its 9 calls), 0x07D0E4..0x07D13A (the three DTC '
       'reporters) and 0x07D1B0..0x07D2C4 (the per-drive counter) byte-identical in stock / 20.19c / 20.19e')

W = {0x0C4A56: 1875, 0x0C4A58: 1, 0x0C4A5A: 94, 0x0C4A5E: 0, 0x0C4A60: 250, 0x0C4A70: 156, 0x0C4A72: 156}
F = {0x0C561C: 0.0, 0x0C5620: 40.0, 0x0C5624: 5.0, 0x0C562C: 0.0, 0x0C5630: 2.0, 0x0C5634: 0.36999997496604919}
ok = all(kw(r, a) == v for r in ROMS.values() for a, v in W.items()) and \
    all(f32(kf(r, a)) == f32(v) for r in ROMS.values() for a, v in F.items()) and \
    all(r[0x0C47BC] == 0 for r in ROMS.values())
t430 = [table(r, 0x0AB430, float(i)) for r in ROMS.values() for i in range(16)]
t660 = [table(r, 0x0AB660, float(t)) for r in ROMS.values() for t in range(-40, 61, 5)]
ok = ok and all(v == 1.0 for v in t430) and len(set(t660)) == 1
report('I2', ok, 'u16 0x0C4A56 1875, 0x0C4A58 1, 0x0C4A5A 94, 0x0C4A5E 0, 0x0C4A60 250, 0x0C4A70 / 72 156; f32 '
       '0x0C561C 0, 0x0C5620 40, 0x0C5624 5, 0x0C562C 0, 0x0C5630 2, 0x0C5634 0.36999997 (1 ulp below 0.37); byte 0x0C47BC 0; table 0x0AB430 '
       f'= 1 everywhere; 0x0AB660 flat {t660[0]:.5f}; all three bins')

RECS = {141: 'P050B', 127: 'P050E', 142: 'P050A'}
line = []
okr = True
for n, c in RECS.items():
    rs = [rec(ROMS[k], n) for k in ('stock', '20.19c', '20.19e')]
    okr = okr and all(x[0] == c and x[3] == 1 for x in rs)
    line.append(f'{n}={rs[1][0]} (status index {rs[1][1]}, mask {rs[1][2]}) enable ' + '/'.join(str(x[3]) for x in rs))
report('I3', okr, 'DTC records, enable stock/20.19c/20.19e: ' + '; '.join(line))

# pool words that can address [6BEC] / [6BED]: direct, or a GBR / register base within 255 bytes below
want = {0xFFFF6BEC: [0x02BD94], 0xFFFF6BED: [0x07D38C]}
near = {}
for a in range(0, len(ROM) - 3, 4):
    v = kl(ROM, a)
    if 0xFFFF6AEE <= v <= 0xFFFF6BED:
        near.setdefault(v, []).append(a)
ok = all(near.get(v) == p for v, p in want.items())
report('I4', ok, f'ROM words equal to 0xFFFF6BEC: {[hex(x) for x in near.get(0xFFFF6BEC, [])]}, to 0xFFFF6BED: '
       f'{[hex(x) for x in near.get(0xFFFF6BED, [])]}; {len(near)} distinct words in 0xFFFF6AEE..6BED (bases a GBR '
       'or displacement read could reach them from; the trace lists the functions that load each)')

# ------------------------------------------------------------------------------------------------ D dispatcher
CALLED = [0x02B2D0, 0x02B334, 0x02B68E, 0x02B7C0, 0x02B940, 0x02BB10, 0x02BC6E, 0x02BCD0, 0x02BD32]
for k in ROMS:
    e = new(ROMS[k])
    order = []
    for a in CALLED:
        e.stub(a, fn=lambda m, a=a: order.append(a))
    e.call(0x02BDDC)
    CALLS[0] += 1
    report('D1', order == CALLED and not e.writes, f'{k} 0x02BDDC calls ' + ' '.join(f'{a:06X}' for a in order) +
           ' in that order, once each, and writes nothing itself')

# ------------------------------------------------------------------------------------------------ J judgements
JUDGES = [  # fn, complete, fail, pass-out, fail-out, state, previous, record
    (0x02BC6E, 0xFFFF6BED, 0xFFFF6BEC, 0xFFFF6BEF, 0xFFFF6BEE, 0xFFFF6BF0, 0xFFFF6C2E, 141),
    (0x02BCD0, 0xFFFF6BE8, 0xFFFF6BE9, 0xFFFF6BF1, 0xFFFF6BF2, 0xFFFF6BF3, 0xFFFF6C2F, 127),
    (0x02BD32, 0xFFFF6BEA, 0xFFFF6BEB, 0xFFFF6BF4, 0xFFFF6BF5, 0xFFFF6BF6, 0xFFFF6C30, 142),
]


def judge_check(rom):
    bad = []
    n = 0
    for fn, comp, fail, po, fo, st, prev, rn in JUDGES:
        for c in (0, 1, 7):
            for f in (0, 1, 0x80):
                for b in (0, 1, 5):
                    for p in (0, 1, 2):
                        e = new(rom)
                        log = dtc_log(e)
                        e.ram_u8(comp, c)
                        e.ram_u8(fail, f)
                        e.ram_u8(0xFFFFB71C, b)
                        e.ram_u8(prev, p)
                        e.call(fn)
                        CALLS[0] += 1
                        n += 1
                        mp = int(c != 0 and f == 0)
                        mf = int(c != 0 and f != 0)
                        ms = 0 if b else (2 if mf else (1 if mp else p))
                        mlog = [] if ms == 0 else [('clear' if ms == 1 else 'set', rn)]
                        got = (e.read_u8(po), e.read_u8(fo), e.read_u8(st), e.read_u8(prev), log)
                        exp = (mp, mf, ms, ms, mlog)
                        wr = {a for a in e.writes if a < 0xFFFFBB00}
                        if got != exp or wr - {po, fo, st, prev}:
                            bad.append((fn, c, f, b, p, got, exp))
    return bad, n


for k in ROMS:
    bad, n = judge_check(ROMS[k])
    report('J1', not bad, f'{k} 0x02BC6E / 0x02BCD0 / 0x02BD32 over every (complete, fail, [B71C], previous) case '
           f'({n} calls): state = 0 if [B71C] != 0, else 2 (fail) if complete and fail, 1 (pass) if complete and '
           'not fail, else the previous state; state 1 reports the record passing (0x09EDEC), 2 failing '
           '(0x09ED90), 0 nothing; records 141 / 127 / 142' + (f'; first bad {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ S start condition
for k in ROMS:
    rom = ROMS[k]
    bad = 0
    for _ in range(1500 if k == '20.19c' else 400):
        ect = RNG.choice((RNG.uniform(-40, 110), RNG.choice((0.0, 40.0, -0.001, 39.999))))
        iat = ect + RNG.choice((RNG.uniform(-12, 12), 5.0, -5.0, 0.0))
        iat = f32(iat)
        x = RNG.choice((RNG.uniform(-5, 5), 0.0))
        cnt = RNG.choice((0, 1874, 1875, RNG.randint(0, 4000)))
        prv = RNG.randint(0, 1)
        e = new(rom)
        e.ram_f32(0xFFFF6350, ect)
        e.ram_f32(0xFFFF6364, iat)
        e.ram_f32(0xFFFF8EAC, x)
        e.ram_u16(0xFFFF67EC, cnt)
        e.ram_u8(0xFFFF6C24, prv)
        e.call(0x02B2D0)
        CALLS[0] += 1
        ect, x = f32(ect), f32(x)
        if cnt >= 1875:
            m = prv
        else:
            d = abs(rz(ect - iat))
            m = int(0.0 <= ect < 40.0 and not d > 5.0 and x >= 0.0)
        if e.read_u8(0xFFFF6BE4) != m or e.read_u8(0xFFFF6C24) != m:
            bad += 1
    report('S1', bad == 0, f'{k} 0x02B2D0: byte [6BE4] = [6C24] = (0 <= ECT [6350] < 40 and |ECT - IAT [6364]| <= 5 '
           'and [8EAC] >= 0) while u16 [67EC] < 1875, else the previous [6C24]; random calls, '
           f'{bad} mismatches')

# ------------------------------------------------------------------------------------------------ E enables 0x02B334
def b(p=0.5):
    return 1 if RNG.random() < p else RNG.choice((0, 0, 2, 0xFF))


for k in ROMS:
    rom = ROMS[k]
    k660 = table(rom, 0x0AB660, 20.0)
    bad = []
    hits = [0, 0, 0]
    n = 3000 if k == '20.19c' else 600
    for _ in range(n):
        s0, s108 = b(0.85), b(0.85)
        v = dict(
            spd=RNG.choice((0.0, 1.0, 2.0, 2.001, RNG.uniform(0, 100))),
            b8910=b(0.5), f62F8=RNG.choice((0.1, 0.37, kf(rom, 0x0C5634), 0.5, RNG.uniform(0, 1))),
            b65C0=RNG.choice((0, 1)), b6C25=RNG.choice((0, 1)), b67FC=b(0.1) if RNG.random() < 0.3 else 0,
            b69E5=b(0.8), b69E7=b(0.8), b8F16=RNG.choice((0, 0, 1, 2, 3, 0xEF, 0xF0, 0xF3, 0xFF)),
            b7F82=RNG.choice((0, 1, 3, 4, 5)), b6BE4=b(0.7),
            f7FBC=RNG.choice((0.0, k660, 5.9, 6.5, RNG.uniform(0, 10))),
            ect=RNG.uniform(-40, 110), u67EC=RNG.choice((0, 249, 250, RNG.randint(0, 4000))), b8A9D=b(0.5),
            c6C00=float(RNG.choice((0, 1, 5, 100))), c6BF8=float(RNG.choice((0, 1, 5))),
            c6BFC=float(RNG.choice((0, 93, 94, 95, 200))), b726C=RNG.choice((0, 1, 1, 2)),
            st127=RNG.choice((0, 4, 0xFF, 0xFB)))
        e = new(rom)
        e.stub(0x0584D2, r0=s0)
        args = []
        e.stub(0x0582D2, fn=lambda m: args.append(m.R[4]), r0=s108)
        e.ram_f32(0xFFFF65FC, v['spd'])
        e.ram_u8(0xFFFF8910, v['b8910'])
        e.ram_f32(0xFFFF62F8, v['f62F8'])
        e.ram_u8(0xFFFF65C0, v['b65C0'])
        e.ram_u8(0xFFFF6C25, v['b6C25'])
        e.ram_u8(0xFFFF67FC, v['b67FC'])
        e.ram_u8(0xFFFF69E5, v['b69E5'])
        e.ram_u8(0xFFFF69E7, v['b69E7'])
        e.ram_u8(0xFFFF8F16, v['b8F16'])
        e.ram_u8(0xFFFF7F82, v['b7F82'])
        e.ram_u8(0xFFFF6BE4, v['b6BE4'])
        e.ram_f32(0xFFFF7FBC, v['f7FBC'])
        e.ram_f32(0xFFFF6350, v['ect'])
        e.ram_u16(0xFFFF67EC, v['u67EC'])
        e.ram_u8(0xFFFF8A9D, v['b8A9D'])
        e.ram_f32(0xFFFF6C00, v['c6C00'])
        e.ram_f32(0xFFFF6BF8, v['c6BF8'])
        e.ram_f32(0xFFFF6BFC, v['c6BFC'])
        e.ram_u8(0xFFFF726C, v['b726C'])
        e.ram_u8(0xFFFFADAC + 60, v['st127'])
        e.call(0x02B334)
        CALLS[0] += 1
        c6C00 = v['c6C00'] + 1 if v['b8910'] else 0.0
        c6BF8 = v['c6BF8'] + 1 if kf(rom, 0x0C5634) > f32(v['f62F8']) else 0.0
        c6BFC = v['c6BFC'] + 1 if v['b6C25'] == v['b65C0'] else 0.0
        r1 = (s0 and s108 and v['b67FC'] == 0 and not f32(v['spd']) > 2.0 and c6BF8 > 0 and v['b726C'] != 1
              and c6BFC > 94)
        e7 = int(bool(c6C00 > 1 and r1 and v['b6BE4'] and (v['st127'] & 4)))
        e6 = int(bool(r1 and v['u67EC'] >= 250 and v['b69E5']))
        e5 = int(bool(v['b7F82'] != 4 and v['b69E7'] and not k660 > f32(v['f7FBC']) and r1 and
                      (v['b8F16'] == 0 or v['b8F16'] >= 0xF0)))
        got = (e.read_u8(0xFFFF6BE5), e.read_u8(0xFFFF6BE6), e.read_u8(0xFFFF6BE7), e.read_f32(0xFFFF6C00),
               e.read_f32(0xFFFF6BF8), e.read_f32(0xFFFF6BFC), e.read_u8(0xFFFF6C25), args)
        exp = (e5, e6, e7, c6C00, c6BF8, c6BFC, v['b65C0'], [108])
        wr = {a & ~3 for a in e.writes if a < 0xFFFFBB00}
        extra = wr - {0xFFFF6BE4, 0xFFFF6C00, 0xFFFF6BF8, 0xFFFF6BFC, 0xFFFF6C24, 0xFFFF6BB8}
        for i, x in enumerate((e5, e6, e7)):
            hits[i] += x
        if got != exp or extra:
            bad.append((v, s0, s108, got, exp, [hex(a) for a in extra]))
    report('E1', not bad and min(hits) > 0,
           f'{k} 0x02B334: the enables [6BE5] (P050B), [6BE6] (P050A), [6BE7] (P050E), the three pass counts '
           f'[6C00] [6BF8] [6BFC] and [6C25] against the model, write set exact apart from [6BB8], in {n} random '
           f'calls (enables set in {hits[0]} / {hits[1]} / {hits[2]})' + (f'; first bad {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ R per-drive counter
for k in ROMS:
    rom = ROMS[k]
    bad = []
    hn = hd = 0
    n = 3000 if k == '20.19c' else 600
    for _ in range(n):
        v = {a: b(0.7) for a in (0xFFFFA59D, 0xFFFF85D7, 0xFFFF69E5, 0xFFFF69E7, 0xFFFF6BEA, 0xFFFF6BED,
                                 0xFFFF6BE8)}
        v[0xFFFFA5A3] = RNG.choice((0, 0, 1))
        v[0xFFFFA242] = RNG.choice((0, 0, 1))
        v[0xFFFFA243] = RNG.choice((0, 0, 1))
        v[0xFFFFA244] = RNG.choice((0, 9, 10, 255, RNG.randint(0, 255)))
        v[0xFFFFA245] = RNG.choice((0, 9, 10, 255, RNG.randint(0, 255)))
        num = RNG.choice((0, 1, 65534, 65535, RNG.randint(0, 65535)))
        den = RNG.choice((0, 1, 65534, 65535, RNG.randint(0, 65535)))
        l108 = b(0.8)
        e = new(rom)
        e.stub(0x0582D2, r0=l108)
        for a, x in v.items():
            e.ram_u8(a, x)
        e.ram_u32(0xFFFF2E00, pack(num))
        e.ram_u32(0xFFFF2E04, pack(den))
        e.call(0x07D1D0)
        CALLS[0] += 1
        m = dict(v)
        mn, md = num, den
        if l108 == 1:
            if (v[0xFFFF6BEA] == 1 and v[0xFFFF6BED] == 1 and v[0xFFFF6BE8] == 1 and v[0xFFFFA5A3] == 0
                    and v[0xFFFFA242] == 0):
                mn = sat16(num)
                m[0xFFFFA242] = 1
                hn += 1
            if v[0xFFFFA59D] == 1 and (v[0xFFFFA244] >= 10 or v[0xFFFFA245] >= 10) and v[0xFFFFA243] == 0:
                md = sat16(den)
                m[0xFFFFA243] = 1
                hd += 1
        if v[0xFFFF85D7] == 1:
            if v[0xFFFF69E5] == 1:
                m[0xFFFFA244] = sat8(v[0xFFFFA244])
            if v[0xFFFF69E7] == 1:
                m[0xFFFFA245] = sat8(v[0xFFFFA245])
        got = {a: e.read_u8(a) for a in v}
        ok = got == m and e.read_u32(0xFFFF2E00) == pack(mn) and e.read_u32(0xFFFF2E04) == pack(md)
        if not ok:
            bad.append((v, num, den, l108, got, m))
    report('R1', not bad and hn and hd,
           f'{k} 0x07D1D0: kept u16 [2E00] +1 (saturating) at most once per [A242] latch when [6BEA], [6BED] and '
           '[6BE8] are all 1, [A5A3] == 0 and inhibit list 108 is clear; kept u16 [2E04] +1 once per [A243] latch '
           'when [A59D] == 1 and pass count [A244] or [A245] >= 10; both stored as value << 16 | ~value; '
           f'{n} random calls (numerator stepped {hn}, denominator {hd})' + (f'; first bad {bad[0]}' if bad else ''))

# ------------------------------------------------------------------------------------------------ W whole chain
def chain(rom, excess, n=200, b71c_at=None):
    """0x02BB10 then 0x02BC6E, n passes in one emulator, slot 0 final - reference = excess; first report of each."""
    e = new(rom)
    log = dtc_log(e)
    e.ram_f32(0xFFFF6350, 20.0)
    for i in range(4):
        e.ram_f32(0xFFFF7E90 + 4 * i, 10.0 + (excess if i == 0 else 0.0))
        e.ram_f32(0xFFFF7EA0 + 4 * i, 10.0)
    first = {}
    for i in range(1, n + 1):
        e.ram_u8(0xFFFF6BE5, 1)
        e.ram_u8(0xFFFFB71C, 1 if b71c_at == i else 0)
        e.call(0x02BB10)
        e.call(0x02BC6E)
        CALLS[0] += 2
        for x in log:
            first.setdefault(x, i)
        log.clear()
    return first, e


for k in ROMS:
    f1, e1 = chain(ROMS[k], 7.375)
    f2, e2 = chain(ROMS[k], 0.0)
    f3, e3 = chain(ROMS[k], 7.375, n=165, b71c_at=165)
    ok = (f1 == {('set', 141): 157} and f2 == {('clear', 141): 157} and e1.read_u8(0xFFFF6BEC) == 1 and
          e2.read_u8(0xFFFF6BEC) == 0 and e2.read_u8(0xFFFF6BED) == 1 and e3.read_u8(0xFFFF6BEC) == 0)
    report('W1', ok, f'{k} 0x02BB10 then 0x02BC6E each pass, timing 7.375 above its reference in slot 0: P050B '
           f'(record 141) first reported failing on pass {f1.get(("set", 141))}; 0.0 above: '
           f'reported passing from pass {f2.get(("clear", 141))}; [B71C] = 1 (on pass 165) clears the fail latch at once; '
           f'reports {sorted(f1)} / {sorted(f2)}')

# ------------------------------------------------------------------------------------------------ N negative control
mut = bytearray(ROM)
assert mut[0x07D0EC:0x07D0EE] == b'\xE4\x8D' and mut[0x07D0F8:0x07D0FA] == b'\xE4\x8D'
mut[0x07D0EC:0x07D0EE] = b'\xE4\x8C'
bad, n = judge_check(bytes(mut))
report('N1', len(bad) > 0, f'the same J1 test on a ROM copy whose P050B reporter passes record 140 fails as it '
       f'should ({len(bad)} of {n} cases)')

print(f'\n{CALLS[0]} emulated calls; {len(FAILS)} failing section(s): {" ".join(FAILS) if FAILS else "none"}')
sys.exit(1 if FAILS else 0)
