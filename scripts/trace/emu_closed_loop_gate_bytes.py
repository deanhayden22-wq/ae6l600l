#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/closed_loop_gate_bytes_trace.txt -- what [7830] and [7868] are, and the
writer of [77D8] that item 83 said did not exist: 0x033380 (the task-64 wrapper), 0x033AD4 (the counter [7824]) and
0x033A22 (the step [77D8]).

    python3 scripts/trace/emu_closed_loop_gate_bytes.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

  I   identity of the code 0x033380..0x033CC0, the pointer tables 0x063A2C..0x063A6B, the constants and the two tables
  W   0x033380's own stores ([7830] [7834] [7854] [7856] [7866] [7867] [7868]) with 0x033DBE / 0x033AD4 / 0x033A22 stubbed
  C   0x033AD4 against its model, random states, three bins
  S   0x033A22 against its model, random states, three bins -- it WRITES [77D8] through the pointer table 0x063A2C + 8
  E   end to end: the wrapper over a fuel-cut-like sequence of byte [6554] with [43FC] low, then high
  N   negative control: 0x033A22 on a copy with the step 0x0CBFA8 changed to -0.10 against the shipped model must fail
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
import desc_types as D        # noqa: E402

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
RNG = random.Random(20261227)
FAILS = []
CALLS = [0]
A_TAB, B_TAB = 0x063A4C, 0x063A2C


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def f32(x):
    return struct.unpack('>f', struct.pack('>f', x))[0]


def rz_add(a, b):
    """f32 a + b rounded toward zero."""
    from fractions import Fraction
    return E.b2f(E.rz_bits(Fraction(a) + Fraction(b)))


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def kw(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def ptr(rom, tab, i):
    return struct.unpack('>I', rom[tab + 4 * i:tab + 4 * i + 4])[0]


def R(a):
    return 0xFFFF0000 | a


def new(rom):
    e = E.Emu(rom)
    for a in (0x00317C, 0x003190):
        e.stub(a, r0=0)
    return e


def lut16(rom, rec, x):
    e = E.Emu(rom)
    e.call(0x0BE8AC, regs={4: rec}, fregs={4: x})
    CALLS[0] += 1
    return e.R[0] & 0xFFFF


def clamp(x, lo, hi):
    if lo > x:
        return lo
    if x > hi:
        return hi
    return x


# ------------------------------------------------------------------------------------------------ I identity
okI = all(ROMS[k][0x033380:0x033CC0] == ROM[0x033380:0x033CC0] and ROMS[k][0x033E78:0x033E88] == ROM[0x033E78:0x033E88]
          and ROMS[k][0x063A2C:0x063A6C] == ROM[0x063A2C:0x063A6C] and ROMS[k][0x0CBC38:0x0CBC3E] == ROM[0x0CBC38:0x0CBC3E]
          and ROMS[k][0x0CBFA0:0x0CBFB8] == ROM[0x0CBFA0:0x0CBFB8]
          and repr(D.read_table(ROMS[k], 0x0ACE54)) == repr(D.read_table(ROM, 0x0ACE54))
          and repr(D.read_table(ROMS[k], 0x0ACE60)) == repr(D.read_table(ROM, 0x0ACE60)) for k in ROMS)
A = [ptr(ROM, A_TAB, i) for i in range(4)]
B = [ptr(ROM, B_TAB, i) for i in range(4)]
report('I1', okI and A == [0xFFFF782B, 0xFFFF7824, 0xFFFF7834, 0xFFFF786B] and B[2] == 0xFFFF77D8,
       f'code 0x033380..0x033CBF, pool 0x033E78.., pointer tables 0x063A2C..0x063A6B, constants 0x0CBC38..3D and '
       f'0x0CBFA0..B7 and tables 0x0ACE54 / 0x0ACE60 identical in the three bins; table 0x063A4C = '
       f'{[hex(x) for x in A]}, table 0x063A2C slot 2 = {hex(B[2])}; ECT floor {kf(ROM, 0x0CBFB4)}, '
       f'thresholds {kf(ROM, 0x0CBFA4)} / {kf(ROM, 0x0CBFA0)}, steps {kf(ROM, 0x0CBFB0):.3f} / {kf(ROM, 0x0CBFA8):.3f}, '
       f'decay {kf(ROM, 0x0CBFAC):.3f}, caps {kw(ROM, 0x0CBC3A)} / {kw(ROM, 0x0CBC3C)}, [7856] limit {kw(ROM, 0x0CBC38)}; '
       f'0x0ACE54 = {D.read_table(ROM, 0x0ACE54)["values"]}, 0x0ACE60 = {D.read_table(ROM, 0x0ACE60)["values"]} on '
       f'{D.read_table(ROM, 0x0ACE60)["axes"]["x"]}')


# ------------------------------------------------------------------------------------------------ W the wrapper
def m_wrap(s):
    o = dict(s)
    o['b7866'] = s['b7867']
    o['b7867'] = s['b6554']
    o['w7854'] = s['w6550']
    o['b7868'] = 1 if s['b65F6'] == 1 else 0
    o['f7830'] = s['f6350']
    o['f7834'] = s['f43FC']
    if o['b7867'] == 1:
        o['w7856'] = 0
    elif s['w7856'] < kw(ROM, 0x0CBC38):
        o['w7856'] = s['w7856'] + 1
    return o


def st_wrap():
    s = {'b6554': RNG.choice([0, 1]), 'b7867': RNG.choice([0, 1]), 'b7866': RNG.choice([0, 1]),
         'w6550': RNG.randrange(0, 400), 'b65F6': RNG.choice([0, 1, 2]), 'f6350': f32(RNG.uniform(-40, 110)),
         'f43FC': f32(RNG.uniform(0, 1.1)), 'w7856': RNG.choice([0, 5])}
    return s


def put(e, s):
    for k, v in s.items():
        a = R(int(k[1:], 16))
        if k[0] == 'f':
            e.ram_f32(a, v)
        elif k[0] == 'b':
            e.ram_u8(a, v)
        else:
            e.ram_u16(a, v)


def get(e, s):
    o = {}
    for k in s:
        a = R(int(k[1:], 16))
        o[k] = e.read_f32(a) if k[0] == 'f' else e.read_u8(a) if k[0] == 'b' else e.read_u16(a)
    return o


KEYS_W = ['b7866', 'b7867', 'w7854', 'b7868', 'f7830', 'f7834', 'w7856']
bad = 0
for _ in range(400):
    s = st_wrap()
    for k in KEYS_W:
        s.setdefault(k, 0 if k[0] != 'f' else 0.0)
    e = new(ROM)
    for a in (0x033DBE, 0x033AD4, 0x033A22):
        e.stub(a, r0=0)
    put(e, s)
    e.call(0x033380)
    CALLS[0] += 1
    o, m = get(e, s), m_wrap(s)
    bad += any(o[k] != m[k] for k in KEYS_W)
report('W1', bad == 0, f'0x033380: [7866] := old [7867], [7867] := byte [6554], [7854] := u16 [6550], [7868] := '
       f'([65F6] == 1) (engine stopped), [7830] := ECT [6350], [7834] := [43FC], [7856] := 0 when [7867] = 1 (its '
       f'limit 0x0CBC38 is 0, so it never counts up): {400 - bad} of 400 states match')


# ------------------------------------------------------------------------------------------------ C the counter 0x033AD4
def m_counter(rom, s):
    o = dict(s)
    a4dd, f7912, f7464 = s['bA4DD'], s['b7912'], s['b7464']
    r1 = 1 if a4dd == 1 else 0
    if f7912 == 1:
        o['b786B'] = 1
    mode = 4 if (s['b7867'] == 0 and f7464 == 0) else 3
    if kf(rom, 0x0CBFB4) > s['f7830'] or o['b786B'] != 1:
        mode = 2
    elif s['b7866'] == 1 and s['b7867'] == 0:
        mode = 0 if r1 == 1 else 1
    if s['b7868'] == 1:
        mode = 2
    elif r1 == 1:
        if s['b7867'] == 0 and s['w7856'] >= kw(rom, 0x0CBC38) and not (kf(rom, 0x0CBFA4) > s['f7834']):
            mode = 2
    else:
        if s['b7867'] == 0 and s['w7856'] >= kw(rom, 0x0CBC38) and not (kf(rom, 0x0CBFA0) > s['f7834']):
            mode = 2
    c = s['w7824']
    if mode == 0:
        c = min(lut16(rom, 0x0ACE60, f32(s['w7854'] * 64.0)) + c, kw(rom, 0x0CBC3C))
    elif mode == 1:
        c = min(lut16(rom, 0x0ACE54, f32(s['w7854'] * 64.0)) + c, kw(rom, 0x0CBC3A))
    elif mode == 2:
        c = 0
    elif mode == 4 and c > 0:
        c -= 1
    o['w7824'] = c & 0xFFFF
    o['mode'] = mode
    return o


def st_counter():
    return {'bA4DD': RNG.choice([0, 1, 2]), 'b7912': RNG.choice([0, 1]), 'b7464': RNG.choice([0, 0, 1]),
            'b786B': RNG.choice([0, 1, 1]), 'b7866': RNG.choice([0, 1]), 'b7867': RNG.choice([0, 1]),
            'b7868': RNG.choice([0, 0, 0, 1]), 'f7830': f32(RNG.choice([RNG.uniform(-20, 110), 70.0, 69.9])),
            'f7834': f32(RNG.choice([RNG.uniform(0, 1), 0.25, 0.2499])), 'w7856': 0,
            'w7854': RNG.choice([0, 1, 20, 100, 300, RNG.randrange(0, 1000)]),
            'w7824': RNG.choice([0, 1, 2, 500, 653, 654, 2187, 2188, RNG.randrange(0, 3000)])}


KEYS_C = ['b786B', 'w7824']
bad = 0
first = None
modes = set()
for k in ROMS:
    for _ in range(400):
        s = st_counter()
        e = new(ROMS[k])
        put(e, s)
        e.call(0x033AD4, regs={4: A_TAB, 5: 0})
        CALLS[0] += 1
        o, m = get(e, s), m_counter(ROMS[k], s)
        modes.add(m['mode'])
        if any(o[x] != m[x] for x in KEYS_C):
            bad += 1
            first = first or (k, s, o, m)
report('C1', bad == 0 and modes == {0, 1, 2, 3, 4},
       f'0x033AD4 (r4 = 0x063A4C): [786B] latches 1 from byte [7912]; counter u16 [7824] += T(0x0ACE60 or 0x0ACE54, '
       f'[6550] x 64) capped 2188 / 654 on a 1 -> 0 edge of byte [6554] (table by byte [A4DD] == 1), -1 per pass while '
       f'[6554] = [7464] = 0, := 0 when ECT < 70, [786B] = 0, the engine is stopped, or [43FC] >= 0.25 with [6554] = 0: '
       f'{1200 - bad} of 1200 states, modes {sorted(modes)}' + (f'; first mismatch {first}' if first else ''))


# ------------------------------------------------------------------------------------------------ S the step 0x033A22
def m_step(rom, s):
    o = dict(s)
    x = s['f77D8']
    if s['b7868'] == 1 or s['b7464'] != 0 or not (s['w7824'] >= 1):
        o['b782B'] = 0
        x = clamp(min(rz_add(x, kf(rom, 0x0CBFAC)), 0.0), -0.5, 0.5)
        o['f77D8'] = x
        return o
    if s['bA4DD'] == 1:
        if kf(rom, 0x0CBFA4) > s['f7834']:
            o['b782B'] = 1
            o['f77D8'] = clamp(kf(rom, 0x0CBFB0), -0.5, 0.5)
    else:
        if kf(rom, 0x0CBFA0) > s['f7834']:
            o['b782B'] = 1
            o['f77D8'] = clamp(kf(rom, 0x0CBFA8), -0.5, 0.5)
    return o


def st_step():
    return {'b7868': RNG.choice([0, 0, 1]), 'b7464': RNG.choice([0, 0, 1]), 'w7824': RNG.choice([0, 0, 1, 50, 2188]),
            'bA4DD': RNG.choice([0, 1, 2]), 'f7834': f32(RNG.choice([RNG.uniform(0, 1), 0.25, 0.2499, 0.1])),
            'f77D8': f32(RNG.choice([0.0, -0.06, -0.03, -0.0001, RNG.uniform(-0.6, 0.6)])), 'b782B': RNG.choice([0, 1])}


KEYS_S = ['b782B', 'f77D8']


def run_step(rom, s):
    e = new(rom)
    put(e, s)
    e.call(0x033A22, regs={4: A_TAB, 5: B_TAB, 6: 0})
    CALLS[0] += 1
    return get(e, s)


bad = 0
first = None
for k in ROMS:
    for _ in range(400):
        s = st_step()
        o, m = run_step(ROMS[k], s), m_step(ROMS[k], s)
        if any(o[x] != m[x] for x in KEYS_S):
            bad += 1
            first = first or (k, s, o, m)
report('S1', bad == 0, f'0x033A22 (r4 = 0x063A4C, r5 = 0x063A2C, r6 = 0) WRITES [77D8] = slot 2 of 0x063A2C: '
       f'-0.06 (and [782B] := 1) while counter [7824] > 0, the engine runs, byte [7464] = 0 and [43FC] < 0.25; '
       f'otherwise [782B] := 0 and [77D8] := min([77D8] + 0.015, 0) clamped to [-0.5, 0.5]: {1200 - bad} of 1200 '
       f'states' + (f'; first mismatch {first}' if first else ''))


# ------------------------------------------------------------------------------------------------ E end to end
def drive(seq, rom=ROM):
    e = new(rom)
    e.stub(0x033DBE, r0=0)
    e.ram_f32(R(0x6350), 90.0)
    e.ram_u8(R(0x7912), 1)
    out = []
    for b6554, w6550, v43fc in seq:
        e.ram_u8(R(0x6554), b6554)
        e.ram_u16(R(0x6550), w6550)
        e.ram_f32(R(0x43FC), f32(v43fc))
        e.call(0x033380)
        CALLS[0] += 1
        out.append((e.read_u16(R(0x7824)), e.read_f32(R(0x77D8)), e.read_u8(R(0x782B))))
    return out


seq = [(0, 0, 0.7)] * 5 + [(1, 100, 0.1)] * 30 + [(0, 100, 0.1)] * 40 + [(0, 100, 0.7)] * 10
o = drive(seq)
t_cut_end = 35
c_after = o[t_cut_end][0]
lean = [x[1] for x in o[t_cut_end:t_cut_end + 40]]
rich = o[t_cut_end + 40:]
ok = c_after > 0 and min(lean) == f32(-0.06) and all(x[2] == 1 for x in o[t_cut_end:t_cut_end + 40]) \
    and rich[0][0] == 0 and rich[-1][1] == 0.0 and all(x[1] == 0.0 for x in o[:t_cut_end])
report('E1', ok, f'0x033380 with ECT 90, [7912] = 1 and [6550] = 100: while byte [6554] = 1 nothing moves '
       f'([77D8] = 0); at its 1 -> 0 edge [7824] = {c_after}; with [43FC] = 0.1 [77D8] = -0.06 on every pass '
       f'(counter {o[t_cut_end][0]} -> {o[t_cut_end + 39][0]}); when [43FC] rises to 0.7 the counter is cleared and '
       f'[77D8] decays by 0.015 per pass to {rich[-1][1]} ({[round(x[1], 3) for x in rich[:6]]})')
seq2 = [(1, 3, 0.1)] * 10 + [(0, 3, 0.1)] * 400
o2 = drive(seq2)
n_on = sum(1 for x in o2[10:] if x[1] < 0)
report('E2', n_on > 0 and o2[-1][0] == 0,
       f'after a short cut ([6550] = 3) the counter starts at {o2[10][0]} and the -0.06 holds for {n_on} passes '
       f'while [43FC] stays at 0.1; then [77D8] decays to {o2[-1][1]}')

# ------------------------------------------------------------------------------------------------ N negative control
neg = bytearray(ROM)
neg[0x0CBFA8:0x0CBFAC] = struct.pack('>f', -0.10)
neg = bytes(neg)
diff = 0
for _ in range(300):
    s = st_step()
    diff += run_step(neg, s)['f77D8'] != m_step(ROM, s)['f77D8']
report('N1', diff > 20, f'negative control: 0x033A22 on a copy with step 0x0CBFA8 = -0.10 against the shipped model: '
       f'{diff} of 300 states differ')

print(f'{CALLS[0]} emulated calls; ' + ('all checks PASS' if not FAILS else f'FAILED: {FAILS}'))
sys.exit(1 if FAILS else 0)
