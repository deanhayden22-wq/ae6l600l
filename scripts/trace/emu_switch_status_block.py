#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/switch_status_block_trace.txt -- the switch and status byte block
0xFFFF65A8..0xFFFF65E5 written by 0x022760 (Batch 9 row 21, corrections item 216).

    python3 scripts/trace/emu_switch_status_block.py          (about 40 s)

Reference bin: rom/AE5L600L 20g rev 20.19c.bin; also stock and 20.19e.

  I  identity of code, constants and scan-tool getters in the three bins
  M  0x022760 against a Python model written from the listing, random states (inputs, counters and previous outputs)
  S  end to end: each raw input bit alone -> 0x022760 -> the ROM's own scan-tool getters for switch bytes 0x61..0x65 and
     0x121; the one getter bit that moves
  C  received-frame unpackers 0x0178A2 (frame 0x514 byte 3) and 0x017A46 (blower) over all byte values
  T  hold times: clutch, A/C pressure, power steering, wiper, right-hand / left-hand strap latch
  N  negative controls: on a copy with 0x0C303F = 0xAA (automatic) the clutch byte never sets and [65C5] = 0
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
RNG = random.Random(20261229)
FAILS, CALLS = [], [0]


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def R(a):
    return 0xFFFF0000 | a


def new(rom):
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    return e


def run(e, entry, **kw):
    e.call(entry, **kw)
    CALLS[0] += 1


# ---- I
SPANS = [(0x022746, 0x022D24), (0x017798, 0x01794A), (0x016FAA, 0x017704), (0x01799C, 0x0179C8), (0x017A46, 0x017A72),
         (0x0C303E, 0x0C3043), (0x0C30B6, 0x0C30BE), (0x0C1499, 0x0C149A), (0x05D7B6, 0x05DA88), (0x05E3E8, 0x05E47E),
         (0x063690, 0x0637C0)]
report('I1', all(ROMS[k][a:z] == ROM[a:z] for k in ROMS for a, z in SPANS),
       'code 0x022746..0x022D23, the frame unpackers, the constants 0x0C303E..42 / 0x0C30B6..BD / 0x0C1499, the getters '
       'of scan-tool bytes 0x61..0x65 / 0x121 and the message table are identical in stock, 20.19c and 20.19e')
K = dict(ps=ROM[0xC303E], mt=ROM[0xC303F], cl=ROM[0xC3040], acl=ROM[0xC3041], nat=ROM[0xC3042])
W = {a: struct.unpack('>H', ROM[a:a + 2])[0] for a in (0xC30B6, 0xC30B8, 0xC30BA, 0xC30BC)}
report('I2', K == dict(ps=250, mt=0x55, cl=7, acl=90, nat=90) and list(W.values()) == [250, 2500, 750, 750],
       f'constants {K} {[f"{a:06X}={v}" for a, v in W.items()]}')

# ---- M
IN16 = [0x447C, 0x447E, 0x4480, 0x2220, 0x67EC]
IN8 = [0x4482, 0x4483, 0x5EE4, 0x5EE5, 0x5EE6, 0x5EE7, 0x5EF9, 0x6620, 0x69A9, 0x69AA, 0x8E46, 0x8E98]
OUT8 = [a for a in range(0x65A8, 0x65E6) if a not in range(0x65D7, 0x65E0) and a not in (0x65E2, 0x65E3, 0x65CA, 0x65E5)]
OUT16 = [0x65DA, 0x65DC, 0x65E2]


def model(s, k=K):
    o = {}
    b = lambda a, m: int(bool(s[a] & m))      # noqa: E731
    neutral, starter = 1 - b(0x447C, 16), b(0x447C, 1)
    clutch = 1 - b(0x447C, 8)
    acp = 1 - b(0x4482, 8)
    o[0x65AC] = neutral
    o[0x65AA] = o[0x65BE] = b(0x4482, 1)
    o[0x65B0] = o[0x65C4] = b(0x4482, 16)
    o[0x65AB] = 1 - b(0x447E, 1)
    o[0x65CF] = o[0x65D1] = starter
    o[0x65B3] = 1 - b(0x447E, 0x400)
    o[0x65B5] = o[0x65CB] = 1 - b(0x447E, 0x200)
    o[0x65B9] = o[0x65D2] = 1 - b(0x447E, 0x100)
    o[0x65AD] = o[0x65C1] = 1 - b(0x447E, 0x20)
    o[0x65B4], o[0x65AF] = clutch, acp
    for a in (0x65B8, 0x65CE, 0x65BA, 0x65D3, 0x65BB, 0x65D4):
        o[a] = 0
    for a in (0x65B6, 0x65CC, 0x65B7, 0x65CD):
        o[a] = 1
    ign = b(0x4483, 2)
    o[0x65A8] = o[0x65BC] = ign
    o[0x65A9], o[0x65BD] = s[0x65A9], s[0x65BD]
    if not ign:
        o[0x65A9] = o[0x65BD] = 0
    elif s[0x8E98] == 0:
        o[0x65A9] = o[0x65BD] = 1
    o[0x65D5] = o[0x65D6] = int(b(0x4480, 0x2000) and s[0x69A9] == 1)
    if s[0x69A9] == 0:
        ae = 0 if not starter else (1 if s[0x69AA] == 1 else s[0x65AE])
    else:
        ae = o[0x65D6]
    o[0x65AE] = ae
    e0 = 0 if ae == 1 else min(s[0x65E0] + 1, 255)
    o[0x65E0] = e0
    c2 = s[0x65C2]
    if ae == 1 and s[0x6620] == 0 and s[0x2220] == 0 and s[0x8E46] == 0:
        c2 = 1
    elif (ae == 0 and e0 >= 25) or s[0x6620] == 1 or s[0x2220] >= 1 or s[0x8E46] == 1:
        c2 = 0
    o[0x65C2] = c2
    mt = int(k['mt'] != 0xAA)
    o[0x65B1] = o[0x65C5] = mt
    n = 0 if s[0x65E4] != acp else min(s[0x65E2] + 1, 65535)
    o[0x65E2], o[0x65E4] = n, acp
    c3 = s[0x65C3]
    if acp and n >= W[0xC30BA]:
        c3 = 1
    if not acp and n >= W[0xC30BC]:
        c3 = 0
    o[0x65C3] = c3
    da = 0 if ae == 1 else min(s[0x65DA] + 1, 65535)
    o[0x65DA] = da
    if neutral:
        c0 = 1
    elif mt or k['nat'] != 90:
        c0 = 0
    elif ae == 1 or da <= 500:
        c0 = 1
    elif s[0x65E5] != 1:
        c0 = 0
    else:
        c0 = int(s[0x65DC] <= W[0xC30B6])
    o[0x65C0] = c0
    o[0x65DC] = min(s[0x65DC] + 1, 65535)
    o[0x65BF] = int(o[0x65AB] == 1 and s[0x67EC] > k['ps'])
    o[0x65C6] = int(s[0x5EE6] != 0 or s[0x5EE5] != 0)
    o[0x65B2] = int(k['acl'] != 90 and not b(0x4482, 4))
    o[0x65C7] = int(o[0x65B2] != 0 or s[0x5EF9] != 0)
    o[0x65C8] = int(s[0x5EE7] != 0)
    o[0x65C9] = int(s[0x5EE4] == 1)
    e1 = 0 if clutch else min(s[0x65E1] + 1, 255)
    o[0x65E1] = e1
    d0 = s[0x65D0]
    if mt and clutch and k['cl'] != 255:
        d0 = 1
    elif not mt or (not clutch and e1 >= k['cl']):
        d0 = 0
    o[0x65D0] = d0
    return o


def load(e, s):
    for a in IN16 + OUT16:
        e.ram_u16(R(a), s[a])
    for a in s:
        if a not in IN16 and a not in OUT16:
            e.ram_u8(R(a), s[a])


def rnd():
    s = {a: RNG.choice([0, 1, RNG.randrange(65536), 0xFFFF]) for a in IN16}
    s[0x67EC] = RNG.choice([0, 249, 250, 251, 4000, 40000])
    s[0x2220] = RNG.choice([0, 0, 0, 1, 300, 40000])
    s.update({a: RNG.choice([0, 1, 1, 2, 0xFF, RNG.randrange(256)]) for a in IN8})
    for a in (0x6620, 0x8E46, 0x69A9, 0x69AA, 0x8E98):
        s[a] = RNG.choice([0, 0, 1])
    for a in OUT8:
        s[a] = RNG.choice([0, 1])
    s[0x65E0], s[0x65E1] = RNG.choice([0, 23, 24, 255, 9]), RNG.choice([0, 5, 6, 7, 255])
    s[0x65E5] = RNG.choice([0, 1])
    s[0x65DA] = RNG.choice([0, 499, 500, 501, 65535])
    s[0x65DC] = RNG.choice([0, 249, 250, 251, 65535])
    s[0x65E2] = RNG.choice([0, 748, 749, 750, 65535])
    return s


def compare(rom, s, k=K):
    e = new(rom)
    load(e, s)
    run(e, 0x022760)
    m = model(s, k)
    return [(hex(a), v, (e.read_u16 if a in OUT16 else e.read_u8)(R(a))) for a, v in m.items()
            if (e.read_u16 if a in OUT16 else e.read_u8)(R(a)) != v]


N = 700
bad = []
for rom in ROMS.values():
    for _ in range(N):
        bad += compare(rom, rnd())[:2]
report('M1', not bad, f'0x022760 x {3 * N} random states (3 bins): all {len(model(rnd()))} outputs equal the model {bad[:3]}')
AT = bytearray(ROM)
AT[0xC303F] = 0xAA
kat = dict(K, mt=0xAA)
bad = []
for _ in range(500):
    bad += compare(bytes(AT), rnd(), kat)[:2]
report('M2', not bad, f'the same on a copy with 0x0C303F = 0xAA x 500: the automatic-gearbox branch of [65C0] too {bad[:3]}')

# ---- S end to end to the scan-tool switch bytes
GET = {0x61: 0x05D7B6, 0x62: 0x05D8A8, 0x63: 0x05D948, 0x64: 0x05D99C, 0x65: 0x05DA28, 0x121: 0x05E3E8}


def tool(setup, passes=1):
    e = new(ROM)
    base = {a: 0 for a in IN16 + IN8 + OUT8 + OUT16 + [0x65E5]}
    base.update({0x447C: 0x001E, 0x447E: 0xFFFF, 0x4482: 0x08, 0x67EC: 1000})     # every active-low switch open
    base.update(setup)
    load(e, base)
    for _ in range(passes):
        run(e, 0x022760)
    out = {}
    for i, g in GET.items():
        e.stub(0x029B40, r0=0)
        run(e, g)
        out[i] = e.R[0] & 0xFF
    return out


rest = tool({}, 800)
CASES = [('[447C] bit 4 = 0', {0x447C: 0x000E}, (0x62, 7), 'Neutral Position Switch'),
         ('[447C] bit 0 = 1', {0x447C: 0x001F}, (0x63, 6), 'Starter Switch'),
         ('[447C] bit 3 = 0', {0x447C: 0x0016}, (0x121, 7), 'Clutch Switch'),
         ('[447E] bit 0 = 0', {0x447E: 0xFFFE}, (0x62, 2), 'Power Steering Switch'),
         ('[447E] bit 10 = 0', {0x447E: 0xFBFF}, (0x63, 7), 'Handle Switch'),
         ('[447E] bit 9 = 0', {0x447E: 0xFDFF}, (0x65, 0), 'Blow-By Leak Connector'),
         ('[4483] bit 1 = 1', {0x4483: 2}, (0x62, 3), 'Ignition Switch'),
         ('[4482] bit 4 = 1', {0x4482: 0x18}, (0x62, 1), 'Air Conditioning Switch'),
         ('[4482] bit 3 = 0', {0x4482: 0}, (0x64, 0), 'Air Conditioning Mid Pressure Switch'),
         ('[5EE6] = 1', {0x5EE6: 1}, (0x64, 3), 'Light Switch'),
         ('[5EE5] = 1', {0x5EE5: 1}, (0x64, 3), 'Light Switch'),
         ('[5EF9] = 1', {0x5EF9: 1}, (0x64, 4), 'Blower Fan Switch'),
         ('[5EE7] = 1', {0x5EE7: 1}, (0x64, 5), 'Rear Defogger Switch'),
         ('[5EE4] = 1', {0x5EE4: 1}, (0x64, 2), 'Wiper Switch')]
okS, lines = True, []
for name, st, want, title in CASES:
    o = tool(st, 800)
    moved = [(i, b) for i in GET for b in range(8) if (o[i] ^ rest[i]) >> b & 1]
    ok = moved == [want] and (o[want[0]] >> want[1]) & 1 == 1
    okS &= ok
    lines.append(f'{name} -> 0x{want[0]:02X}.{want[1]} {title}{"" if ok else " MOVED " + str(moved)}')
o = tool({0x447E: 0xFFDF}, 3)
moved = [(i, b) for i in GET for b in range(8) if (o[i] ^ rest[i]) >> b & 1]
okS &= moved == [(0x61, 1), (0x61, 5)]
lines.append('[447E] bit 5 = 0 -> 0x61.1 and 0x61.5 (Delivery / Test Mode Connector, Test Mode Signal)')
report('S1', okS, 'one raw input at a time, 800 passes, then the ROM getters:\n        ' + '\n        '.join(lines))
report('S2', rest[0x61] & 0x40 == 0 and tool({}, 1)[0x61] & 0x40 == 0,
       '0x61 bit 6 ("AT Vehicle ID") = 0: the ECU reports a manual, and it is !([65B1] == 1)')

# ---- C frame unpackers
okC = True
for v in range(256):
    e = new(ROM)
    run(e, 0x0178A2, regs={4: v})
    okC &= [e.read_u8(R(a)) for a in (0x5EE4, 0x5EE5, 0x5EE6, 0x5EE7)] == [v >> 6 & 1, v >> 2 & 1, v >> 1 & 1, v & 1]
report('C1', okC, '0x0178A2 x 256: [5EE4..5EE7] = bits 6, 2, 1, 0 of its argument (byte 3 of received frame 0x514)')
okC = True
for a4, a5 in ((0, 1), (1, 0), (1, 1), (0, 0)):
    e = new(ROM)
    e.ram_u8(R(0x5EFA), a4)
    e.ram_u8(R(0x5EFB), a5)
    run(e, 0x017A46)
    okC &= e.read_u8(R(0x5EF9)) == a4
rec = [struct.unpack('>I', ROM[0x63690 + 16 * i:0x63694 + 16 * i])[0] for i in (8, 16)]
buf = [struct.unpack('>I', ROM[0x63698 + 16 * i:0x6369C + 16 * i])[0] for i in (8, 16)]
okC &= rec == [0x514, 0x620] and buf == [0xFFFF5EC9, 0xFFFF5ED1]
report('C2', okC, '0x017A46: [5EF9] = [5EFA] (0x0C1499 = 0), the "level not 0" flag of frame 0x620 byte 0 bits 3..1; record '
       '8 = frame 0x514 into [5EC9], record 16 = frame 0x620 into [5ED1]')

# ---- T hold times


def seq(setup0, setup1, addr, n, warm=800):
    """passes until byte addr changes after the input steps from setup0 to setup1"""
    e = new(ROM)
    base = {a: 0 for a in IN16 + IN8 + OUT8 + OUT16 + [0x65E5]}
    base.update({0x447C: 0x001E, 0x447E: 0xFFFF, 0x4482: 0x08, 0x67EC: 1000})
    load(e, {**base, **setup0})
    for _ in range(warm):
        run(e, 0x022760)
    v0 = e.read_u8(R(addr))
    for a, v in setup1.items():
        (e.ram_u16 if a in IN16 else e.ram_u8)(R(a), v)
    for i in range(1, n):
        run(e, 0x022760)
        if e.read_u8(R(addr)) != v0:
            return v0, i
    return v0, None


t = dict(clutch_on=seq({}, {0x447C: 0x16}, 0x65D0, 20, 20), clutch_off=seq({0x447C: 0x16}, {0x447C: 0x1E}, 0x65D0, 20, 20),
         neutral_on=seq({}, {0x447C: 0x0E}, 0x65C0, 5, 5), neutral_off=seq({0x447C: 0x0E}, {0x447C: 0x1E}, 0x65C0, 5, 5),
         acp_on=seq({}, {0x4482: 0}, 0x65C3, 800), acp_off=seq({0x4482: 0}, {0x4482: 8}, 0x65C3, 800))
report('T1', t == dict(clutch_on=(0, 1), clutch_off=(1, 7), neutral_on=(0, 1), neutral_off=(1, 1), acp_on=(0, 751),
                       acp_off=(1, 751)),
       f'(value before, passes to change): {t}')
e = new(ROM)
run(e, 0x022B9E)
okH = True
for v, want in ((1, 1), (0, 0)):
    e = new(ROM)
    run(e, 0x022B9E)
    e.ram_u8(R(0x65CA), 9)
    e.ram_u8(R(0x65B3), v)
    h = []
    for _ in range(20):
        run(e, 0x022BB0)
        h.append(e.read_u8(R(0x65CA)))
    first = h.index(want)
    e.ram_u8(R(0x65B3), 1 - v)
    for _ in range(300):
        run(e, 0x022BB0)
    okH &= first == 4 and e.read_u8(R(0x65CA)) == want
report('T2', okH, '0x022BB0: [65CA] takes the value of [65B3] after 5 equal passes and then never changes again in a run '
       '(300 passes of the opposite input) -- a latched strap')
e = new(ROM)
e.ram_u8(R(0x65C9), 1)
run(e, 0x022C84)
e.ram_u8(R(0x65C9), 0)
n = 0
while e.read_u8(R(0x65D7)) == 1 and n < 4000:
    run(e, 0x022C84)
    n += 1
report('T3', n == 2501, f'0x022C84: [65D7] stays 1 for 2,500 passes after [65C9] (wiper) drops (0 on pass {n})')

# ---- N
e = new(bytes(AT))
base = {a: 0 for a in IN16 + IN8 + OUT8 + OUT16 + [0x65E5]}
load(e, {**base, 0x65D0: 1})
run(e, 0x022760)
report('N1', e.read_u8(R(0x65D0)) == 0 and e.read_u8(R(0x65C5)) == 0, 'negative control, 0x0C303F = 0xAA: [65C5] = 0 and '
       'the clutch byte is forced to 0 with the clutch input active')

print(f'{CALLS[0]} emulated calls')
if FAILS:
    print('FAILED:', ' '.join(FAILS))
    sys.exit(1)
print('ALL PASS')
