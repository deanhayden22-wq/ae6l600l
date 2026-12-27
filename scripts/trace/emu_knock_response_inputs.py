#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/knock_response_inputs_trace.txt -- the unread part of the knock task
0x04AA58: 0x0455E6 (writes [824F] [8250] [8236]), 0x0450AE (writes [8214] [8242] [8244] [822E] [822F] [8230]),
0x045354 (writes [8204] [8208] [8200] [8231] [8228] [8246]), 0x044834 (writes [822A] [822B] [823C]) and the one
reader of [822A] found, 0x045BBC.

    python3 scripts/trace/emu_knock_response_inputs.py

Reference bin: rom/AE5L600L 20g rev 20.19c.bin  md5 92cae8275cd4f9b473a3a9e36efe6449
Also run     : rom/ae5l600l.bin (stock) and rom/AE5L600L 20g rev 20.19e.bin

All five functions and their helpers (0x0BE53C, 0x0BE554, 0x0BE608, 0x0BE830, 0x0BE8E4, 0x0BE960, 0x0BE970) run
unstubbed in scripts/sh2e_emu.py.

  I   identity of the code, pools, constants and the two records 0x0AE120 / 0x0AE648 in the three bins
  M   each function against a model written from its listing, random states, on the shipped bins AND on a
      "populated" copy (every zero step, window and table of this file made non-zero, the two selector bytes
      0x0D29A1 / 0x0D29A5 changed) -- the model is the code, not just its shipped outcome
  S   shipped behaviour: a 3,000-pass chain 0x0455E6 -> 0x045354 -> 0x0450AE -> 0x044834 with random sensors and
      [822D] = 0 (as 0x044E04 writes it, fn_0448F4_trace.txt): [8214] [8204] [8208] [8200] stay 0.0, [822A]
      [822B] never count, [823C] follows [81F0]; [822D] = 10 or 98 forced: still 0.0 (every step is 0.0)
  P   populated copy: the same chain moves [8214] / [8208] / [8200] -- the zeros, not the code, keep them at 0
  B   0x045BBC writes nothing with byte 0x0D29A5 != 0xAA
  N   negative control: M on a ROM copy with the 950 at 0x0D2E64 changed to 900 must fail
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
RNG = random.Random(20261226)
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


def kf(rom, a):
    return struct.unpack('>f', rom[a:a + 4])[0]


def kw(rom, a):
    return struct.unpack('>H', rom[a:a + 2])[0]


def put_f(rom, a, v):
    rom[a:a + 4] = struct.pack('>f', v)


def put_w(rom, a, v):
    rom[a:a + 2] = struct.pack('>H', v)


def sat8(x):
    return min(x + 1, 255)


def sat16(x):
    return min(x + 1, 65535)


NEG = f32(-0.3515625)


def b(a):
    return 0xFFFF0000 | a


# ------------------------------------------------------------------------------------------------ models
def m_0455E6(rom, s):
    """-> ([824F], [8250], [8236])."""
    rpm = s['f6624']
    p824F, p8250 = s['b824F'], s['b8250']
    if kf(rom, 0x0D2E9C) > rpm:
        p824F = 0
    elif not (kf(rom, 0x0D2EA0) > rpm):
        p824F = 1
    if not (kf(rom, 0x0D2EA8) > rpm):
        p8250 = 1
    elif kf(rom, 0x0D2EA4) > rpm:
        p8250 = 0
    x = s['f81F8']
    if (s['b85D7'] == 1 or p824F == 0 or p8250 == 1 or kf(rom, 0x0D2EAC) > x or not (kf(rom, 0x0D2EB0) > x)
            or not (s['b822C'] >= rom[0x0D29A2])):
        out = 1
    else:
        out = 0
    return p824F, p8250, out


def m_0450AE(rom, s):
    """-> dict of the cells it writes."""
    o = {'b822E': s['b822E'], 'b822F': s['b822F'], 'b8230': s['b8230']}
    r12 = r13 = r14 = 0
    if s['b8236'] == 1:
        pass
    elif s['b822D'] == 10:
        if s['b81BA'] == 1:
            if (kf(rom, 0x0D2E60) > s['f6364'] and not (kf(rom, 0x0D2E64) > s['f620C'])
                    and s['w8226'] >= kw(rom, 0x0D29E4)):
                o['b822E'] = 0
                o['b822F'] = sat8(s['b822F'])
                r14 = 2
        else:
            rpm, load = s['f6624'], s['f63F8']
            ok = (not (kf(rom, 0x0D2E4C) > rpm) and kf(rom, 0x0D2E50) > rpm and not (kf(rom, 0x0D2E54) > load)
                  and kf(rom, 0x0D2E58) > load and s['f81F0'] > NEG and not (kf(rom, 0x0D2E5C) > s['f826C'])
                  and s['b8238'] == 0)
            if ok:
                if kf(rom, 0x0D2E68) > s['f825C']:
                    r13 = sat16(s['w8244'])
                    if r13 >= kw(rom, 0x0D29E2):
                        r13 = 0
                        r14 = 1
                else:
                    r12 = sat16(s['w8242'])
                    if r12 >= kw(rom, 0x0D29E2):
                        r12 = 0
                        o['b822E'] = sat8(s['b822E'])
                        r14 = 1
    else:
        r14 = 3
        if s['b822D'] == 98 and s['b8231'] >= rom[0x0D29A1]:
            o['b822E'] = 0
            o['b8230'] = sat8(s['b8230'])
    x = s['f8214']
    if r14 == 1:
        x = min(rz(x + kf(rom, 0x0D2E6C)), 1.0)
    elif r14 == 2:
        x = max(rz(x - kf(rom, 0x0D2E70)), 0.0)
    elif r14 == 3:
        x = max(rz(x - kf(rom, 0x0D2E74)), 0.0)
    o['f8214'] = x
    o['w8242'], o['w8244'] = r12, r13
    return o


def m_045354(rom, s, f8204, lut120):
    """f8204 / lut120: the two table lookups as the emulator returned them (checked separately). -> dict."""
    r13, r14, r11 = s['b8231'], s['w8228'], 0
    if r13 >= rom[0x0D29A1]:
        r13 = r14 = 0
    f8208 = s['f8208']
    w8246 = s['w8246']
    if s['b8236'] == 1:
        pass
    elif s['b822D'] != 98:
        r13 = r14 = 0
        f8208 = max(rz(f8208 - kf(rom, 0x0D2E80)), 0.0)
    else:
        if not (kf(rom, 0x0D2E7C) > s['f8268']) and s['b81BA'] == 1:
            r5 = kw(rom, 0x0D29EA) if kf(rom, 0x0D2E8C) > s['f820C'] else kw(rom, 0x0D29E8)
            if rz(kf(rom, 0x0D2E80) + kf(rom, 0x0D2E84)) > f8208 and s['w8226'] >= r5:
                r13 = sat8(r13)
            f8208 = max(rz(f8208 - kf(rom, 0x0D2E80)), 0.0)
            r14 = 0
        else:
            if (not (lut120 > s['f63F8']) and f8204 > kf(rom, 0x0D2E88) and s['b81BA'] == 0
                    and s['f81F0'] > NEG):
                w8246 = sat16(w8246)
                if w8246 >= kw(rom, 0x0D29E6):
                    w8246 = 0
                    f8208 = min(rz(f8208 + kf(rom, 0x0D2E90)), 1.0)
                    if f8208 > f32(0.99):
                        r14 = sat16(r14)
                        if r14 >= kw(rom, 0x0D29EC):
                            if r13 > 0:
                                r13 -= 1
                            r14 = 0
                r11 = w8246
    return {'b8231': r13, 'w8228': r14, 'w8246': r11, 'f8208': f8208,
            'f8200': rz(rz(f8208 * f8204) * s['f821C']), 'f8204': f8204}


def m_044834(rom, s):
    x = s['f823C']
    big = x > 0.3515625 or x < -0.3515625
    o = {'b822A': s['b822A'], 'b822B': s['b822B'], 'f823C': s['f81F0']}
    rpm, load, d, k = s['f6624'], s['f63F8'], s['f81F8'], s['f8258']
    ok = (not (kf(rom, 0x0D2DEC) > rpm) and kf(rom, 0x0D2DF0) > rpm and not (kf(rom, 0x0D2DF4) > load)
          and kf(rom, 0x0D2DF8) > load and not (kf(rom, 0x0D2DFC) > d) and kf(rom, 0x0D2E00) > d
          and not (kf(rom, 0x0D2E04) > k) and s['b822B'] < rom[0x0D2996])
    if ok:
        if s['b8254'] == 1:
            o['b822A'] = sat8(s['b822A'])
        if not big:
            o['b822B'] = sat8(s['b822B'])
    return o


# ------------------------------------------------------------------------------------------------ emulation
CELLS = {  # name -> (address, kind)
    'f6624': 0x6624, 'f63F8': 0x63F8, 'f6364': 0x6364, 'f620C': 0x620C, 'f6898': 0x6898, 'f81F8': 0x81F8,
    'f81F0': 0x81F0, 'f826C': 0x826C, 'f825C': 0x825C, 'f8214': 0x8214, 'f8208': 0x8208, 'f8268': 0x8268,
    'f820C': 0x820C, 'f821C': 0x821C, 'f8258': 0x8258, 'f823C': 0x823C, 'f3234': 0x3234,
    'b85D7': 0x85D7, 'b824F': 0x824F, 'b8250': 0x8250, 'b822C': 0x822C, 'b8236': 0x8236, 'b822D': 0x822D,
    'b81BA': 0x81BA, 'b8238': 0x8238, 'b822E': 0x822E, 'b822F': 0x822F, 'b8230': 0x8230, 'b8231': 0x8231,
    'b822A': 0x822A, 'b822B': 0x822B, 'b8254': 0x8254, 'b827D': 0x827D, 'b827E': 0x827E,
    'w8226': 0x8226, 'w8242': 0x8242, 'w8244': 0x8244, 'w8228': 0x8228, 'w8246': 0x8246,
    'f8200': 0x8200, 'f8204': 0x8204,
}


def load(e, s):
    for k, v in s.items():
        a = b(CELLS[k])
        if k[0] == 'f':
            e.ram_f32(a, v)
        elif k[0] == 'b':
            e.ram_u8(a, v)
        else:
            e.ram_u16(a, v)


def read(e, k):
    a = b(CELLS[k])
    return e.read_f32(a) if k[0] == 'f' else e.read_u8(a) if k[0] == 'b' else e.read_u16(a)


def run(rom, fn, s):
    e = E.Emu(rom)
    load(e, s)
    e.call(fn)
    CALLS[0] += 1
    return e


def pick(lo, hi, near=()):
    r = RNG.random()
    if near and r < 0.35:
        c = RNG.choice(near)
        return f32(c + RNG.choice((-1, 0, 1)) * RNG.choice((0.0, 1e-3, 0.5, 5.0)))
    return f32(RNG.uniform(lo, hi))


def bsel(*extra):
    return RNG.choice((0, 0, 1, 1, 2, 255) + extra + (RNG.randrange(256),))


def wsel(*extra):
    return RNG.choice((0, 1, 199, 200, 254, 255, 256, 65534, 65535) + extra + (RNG.randrange(65536),))


def state(rom):
    return {
        'f6624': pick(0, 8500, (1000, 1050, 7000, 7200, 8000, 8100, kf(rom, 0x0D2DEC), kf(rom, 0x0D2DF0))),
        'f63F8': pick(0, 4.5, (3.8, 3.9, kf(rom, 0x0D2DF4), kf(rom, 0x0D2DF8))),
        'f6364': pick(-40, 120, (38.0,)), 'f620C': pick(100, 2000, (950.0,)), 'f6898': pick(500, 800, (600, 700)),
        'f81F8': pick(-1.5, 2.0, (-0.1, 1.0, 0.0)), 'f81F0': pick(-12, 0.5, (-0.3515625, 0.0)),
        'f826C': pick(-1, 12, (9.0,)), 'f825C': pick(-1, 2, (0.0,)), 'f8214': pick(-0.5, 1.5, (0.0, 1.0)),
        'f8208': pick(-0.5, 1.5, (0.0, 0.99, 1.0)), 'f8268': pick(-1, 2, (0.0,)), 'f820C': pick(0, 9000, (6000,)),
        'f821C': pick(-2, 2), 'f8258': pick(-1, 10, (0.0,)), 'f823C': pick(-2, 2, (0.3515625, -0.3515625)),
        'f3234': pick(0, 1.0, (0.5, 1.0)),
        'b85D7': bsel(), 'b824F': bsel(), 'b8250': bsel(), 'b822C': bsel(12, 13, 14), 'b8236': bsel(),
        'b822D': RNG.choice((0, 0, 10, 10, 98, 98, 95, RNG.randrange(256))), 'b81BA': bsel(), 'b8238': bsel(),
        'b822E': bsel(), 'b822F': bsel(), 'b8230': bsel(), 'b8231': bsel(), 'b822A': bsel(), 'b822B': bsel(),
        'b8254': bsel(), 'b827D': bsel(), 'b827E': bsel(),
        'w8226': wsel(), 'w8242': wsel(), 'w8244': wsel(), 'w8228': wsel(), 'w8246': wsel(),
    }


def eq(a, c):
    if isinstance(a, float):
        return a == c or (math.isnan(a) and math.isnan(c))
    return a == c


def populated(base):
    r = bytearray(base)
    for a, v in ((0x0D2DEC, 1500.0), (0x0D2DF0, 5000.0), (0x0D2DF4, 0.5), (0x0D2DF8, 2.0), (0x0D2DFC, -0.5),
                 (0x0D2E00, 0.5), (0x0D2E04, 1.0), (0x0D2E68, 0.5), (0x0D2E6C, 0.05), (0x0D2E70, 0.1),
                 (0x0D2E74, 0.02), (0x0D2E7C, 0.5), (0x0D2E80, 0.03), (0x0D2E84, 0.2), (0x0D2E88, 0.1),
                 (0x0D2E90, 0.04)):
        put_f(r, a, v)
    put_w(r, 0x0D29E2, 3)
    put_w(r, 0x0D29E4, 2)
    put_w(r, 0x0D29E6, 3)
    put_w(r, 0x0D29E8, 5)
    put_w(r, 0x0D29EA, 7)
    put_w(r, 0x0D29EC, 2)
    r[0x0D2996] = 200
    r[0x0D29A1] = 40
    r[0x0D29A5] = 0xAA
    r[0x0D29A6] = 3
    # record 0x0AE648 (2-D u8 4x2, data pointer at +12) and 0x0AE120 (1-D u16 x16, data pointer at +8)
    d648 = struct.unpack('>I', r[0x0AE648 + 12:0x0AE648 + 16])[0]
    for i in range(8):
        r[d648 + i] = 40 + 20 * i
    d120 = struct.unpack('>I', r[0x0AE120 + 8:0x0AE120 + 12])[0]
    for i in range(16):
        put_w(r, d120 + 2 * i, 4000 + 1500 * i)
    return bytes(r)


# ------------------------------------------------------------------------------------------------ I identity
SPANS = [(0x044834, 0x0448F4), (0x044A60, 0x044AA0), (0x0450AE, 0x04530A), (0x045354, 0x045572),
         (0x0451E4, 0x045268), (0x045440, 0x0454B8), (0x0455E6, 0x045670), (0x045704, 0x045768),
         (0x045BBC, 0x045BFE), (0x045D94, 0x045DB0), (0x0BE500, 0x0BEC00), (0x0D2996, 0x0D29A7),
         (0x0D29DE, 0x0D29EE), (0x0D2DEC, 0x0D2EB4), (0x0AE120, 0x0AE130), (0x0AE648, 0x0AE65C)]
same = all(ROMS[k][a:c] == ROM[a:c] for k in ROMS for a, c in SPANS if not (a == 0x0D29DE))
same_de = all(ROMS[k][0x0D29E0:0x0D29EE] == ROM[0x0D29E0:0x0D29EE] for k in ROMS)
report('I1', same and same_de,
       'the five functions, their pools, the helpers 0x0BE500..0x0BEBFF, the bytes 0x0D2996..0x0D29A6, the words '
       '0x0D29E0..0x0D29EC, the floats 0x0D2DEC..0x0D2EB0 and the records 0x0AE120 / 0x0AE648 are byte-identical '
       'in stock / 20.19c / 20.19e (0x0D29DE, FBKC delayed-recovery count, differs: 125 / 70 / 70 -- not read here)')


def tbl_data(rom, rec, n, w):
    off = 12 if rec == 0x0AE648 else 8
    d = struct.unpack('>I', rom[rec + off:rec + off + 4])[0]
    return [rom[d + i] if w == 1 else kw(rom, d + 2 * i) for i in range(n)]


z_ok = all(kf(ROM, a) == 0.0 for a in (0x0D2DEC, 0x0D2DF0, 0x0D2DF4, 0x0D2DF8, 0x0D2DFC, 0x0D2E00, 0x0D2E04,
                                         0x0D2E68, 0x0D2E6C, 0x0D2E70, 0x0D2E74, 0x0D2E7C, 0x0D2E80, 0x0D2E84,
                                         0x0D2E88, 0x0D2E90))
report('I2', z_ok and ROM[0x0D299B] == 0 and ROM[0x0D29A1] == 0 and ROM[0x0D29A5] == 0 and ROM[0x0D2996] == 0
       and set(tbl_data(ROM, 0x0AE648, 8, 1)) == {0} and set(tbl_data(ROM, 0x0AE120, 16, 2)) == {0}
       and kw(ROM, 0x0D29EC) == 0,
       'shipped: every step / window float 0x0D2DEC..0x0D2E04, 0x0D2E68..0x0D2E74, 0x0D2E7C..0x0D2E90 is +0.0; '
       'bytes 0x0D299B = 0x0D29A1 = 0x0D29A5 = 0x0D2996 = 0; word 0x0D29EC = 0; all 8 cells of 0x0AE648 and 16 of '
       '0x0AE120 are 0')

# ------------------------------------------------------------------------------------------------ M models
POP = {k: populated(v) for k, v in ROMS.items()}


def check_models(images, n, tag):
    bad = {}
    for name, rom in images.items():
        for _ in range(n):
            s = state(rom)
            # 0x0455E6
            e = run(rom, 0x0455E6, s)
            want = m_0455E6(rom, s)
            got = (read(e, 'b824F'), read(e, 'b8250'), read(e, 'b8236'))
            if got != want:
                bad.setdefault('0455E6', (name, s, got, want))
            # 0x0450AE
            e = run(rom, 0x0450AE, s)
            want = m_0450AE(rom, s)
            for k, v in want.items():
                if not eq(read(e, k), v):
                    bad.setdefault('0450AE', (name, k, read(e, k), v))
            # 0x045354 -- the two lookups are taken from the run itself, then checked against the shipped zeros
            e = run(rom, 0x045354, s)
            f8204 = read(e, 'f8204')
            lut = run_lookup(rom, s['f6624'])
            want = m_045354(rom, s, f8204, lut)
            for k, v in want.items():
                if not eq(read(e, k), v):
                    bad.setdefault('045354', (name, k, read(e, k), v))
            # 0x044834
            e = run(rom, 0x044834, s)
            want = m_044834(rom, s)
            for k, v in want.items():
                if not eq(read(e, k), v):
                    bad.setdefault('044834', (name, k, read(e, k), v))
    return bad


def run_lookup(rom, rpm):
    e = E.Emu(rom)
    e.call(0x0BE830, regs={4: 0x0AE120}, fregs={4: rpm})
    CALLS[0] += 1
    return e.fr(0)


bad = check_models(ROMS, 700, 'shipped')
report('M1', not bad, f'shipped bins: 0x0455E6, 0x0450AE, 0x045354, 0x044834 equal their models on 700 random '
       f'states each per bin ({sorted(bad.items())[:2] if bad else "all cells"})')
bad = check_models(POP, 700, 'populated')
report('M2', not bad, f'populated copies (every zero step / window / table made non-zero, 0x0D29A1 = 40, '
       f'0x0D2996 = 200): the same models hold on 700 random states each ({sorted(bad.items())[:2] if bad else "all cells"})')

# 0x045354's lookups: shipped [8204] is 0.0 for any IAT / atmospheric pressure, 0x0AE120 gives 0.0 for any rpm
okz = True
for name, rom in ROMS.items():
    for _ in range(300):
        s = state(rom)
        e = run(rom, 0x045354, s)
        if read(e, 'f8204') != 0.0 or read(e, 'f8200') != 0.0 or run_lookup(rom, s['f6624']) != 0.0:
            okz = False
report('M3', okz, 'shipped: [8204] = lookup(0x0AE648, IAT [6364], atmospheric [6898]) = 0.0 and the 0x0AE120(rpm) '
       'lookup = 0.0 on 300 random states per bin, so [8200] = [8208] * [8204] * [821C] = 0.0 on every call')
okp = True
for name, rom in POP.items():
    for _ in range(100):
        s = state(rom)
        s['f6364'] = f32(RNG.uniform(5, 55))
        s['f6898'] = f32(RNG.uniform(610, 690))
        e = run(rom, 0x045354, s)
        if not read(e, 'f8204') > 0.0:
            okp = False
report('M4', okp, 'populated: [8204] > 0 inside the axes (IAT 5..55, atm 610..690) -- the lookup is live, its data '
       'is what is zero')

# ------------------------------------------------------------------------------------------------ S / P chains
def chain(rom, passes, mode822D):
    st = state(rom)
    st.update({'f8214': 0.0, 'f8208': 0.0, 'b824F': 0, 'b8250': 0, 'b822A': 0, 'b822B': 0, 'b8231': 0,
               'w8228': 0, 'w8246': 0, 'w8242': 0, 'w8244': 0, 'f823C': 0.0, 'f8200': 0.0, 'f8204': 0.0})
    hist = {'f8214': set(), 'f8208': set(), 'f8200': set(), 'f8204': set(), 'b822A': set(), 'b822B': set(),
            'track': True}
    for i in range(passes):
        nxt = state(rom)
        for k in ('f6624', 'f63F8', 'f6364', 'f620C', 'f6898', 'f81F8', 'f81F0', 'f826C', 'f825C', 'f8268',
                  'f820C', 'f821C', 'f8258', 'b85D7', 'b822C', 'b81BA', 'b8238', 'w8226', 'b8254'):
            st[k] = nxt[k]
        if mode822D is not None:
            st['b822D'] = mode822D
        for fn in (0x0455E6, 0x045354, 0x0450AE, 0x044834):
            e = run(rom, fn, st)
            for k in list(st):
                st[k] = read(e, k)
        if st['f823C'] != st['f81F0']:
            hist['track'] = False
        for k in ('f8214', 'f8208', 'f8204', 'b822A', 'b822B'):  # noqa
            hist[k].add(st[k])
        hist['f8200'].add(st['f8200'])
    return hist


ok = True
for name, rom in ROMS.items():
    for mode in (0, 10, 98):
        h = chain(rom, 1000 if mode == 0 else 500, mode)
        if not (h['f8214'] == {0.0} and h['f8208'] == {0.0} and h['f8204'] == {0.0} and h['f8200'] == {0.0}
                and h['b822A'] == {0}
                and h['b822B'] == {0} and h['track']):
            ok = False
            print('   ', name, mode, {k: sorted(v)[:5] if isinstance(v, set) else v for k, v in h.items()})
report('S1', ok, 'shipped chain 0x0455E6 -> 0x045354 -> 0x0450AE -> 0x044834, 1,000 passes with [822D] = 0 and 500 '
       'each with [822D] forced to 10 and 98, all three bins: [8214] [8208] [8204] [8200] stay +0.0, [822A] '
       '[822B] stay 0, [823C] = [81F0] after every pass')

def chain_fixed(rom, passes, mode822D):
    """A steady no-knock cruise state inside every populated window: rpm 3000, load 1.5, IAT 30, atm 650, FBKC 0."""
    st = state(rom)
    st.update({'f8214': 0.0, 'f8208': 0.0, 'b824F': 0, 'b8250': 0, 'b822A': 0, 'b822B': 0, 'b8231': 0,
               'w8228': 0, 'w8246': 0, 'w8242': 0, 'w8244': 0, 'f823C': 0.0, 'f8200': 0.0, 'f8204': 0.0,
               'f6624': 3000.0, 'f63F8': 1.5, 'f6364': 30.0, 'f6898': 650.0, 'f81F8': 0.2, 'f81F0': 0.0,
               'f826C': 0.0, 'f825C': 1.0, 'f8268': 0.0, 'f8258': 2.0, 'f821C': 1.0, 'b85D7': 0, 'b822C': 50,
               'b81BA': 0, 'b8238': 0, 'b8254': 1, 'b822D': mode822D})
    top = {'f8214': 0.0, 'f8208': 0.0, 'f8200': 0.0, 'b822A': 0, 'b822B': 0}
    for i in range(passes):
        for fn in (0x0455E6, 0x045354, 0x0450AE, 0x044834):
            e = run(rom, fn, st)
            for k in list(st):
                st[k] = read(e, k)
        for k in top:
            top[k] = max(top[k], st[k])
    return top


def widen(rom):
    r = bytearray(rom)
    for a, v in ((0x0D2E4C, 2000.0), (0x0D2E50, 6000.0), (0x0D2E54, 0.2), (0x0D2E58, 3.0), (0x0D2E5C, -1.0),
                 (0x0D2E60, 100.0), (0x0D2E64, 0.0)):
        put_f(r, a, v)
    return bytes(r)


okp = True
seen = {}
for name, rom in POP.items():
    wr = widen(rom)
    for mode in (10, 98):
        seen[(name, mode)] = chain_fixed(wr, 120, mode)
    t10, t98 = seen[(name, 10)], seen[(name, 98)]
    if not (t10['f8214'] > 0.5 and t98['f8208'] > 0.5 and t98['f8200'] > 0.0 and t10['b822A'] > 0
            and t10['b822B'] > 0):
        okp = False
    if chain_fixed(ROMS[name], 120, 10)['f8214'] != 0.0 or chain_fixed(ROMS[name], 120, 98)['f8208'] != 0.0:
        okp = False
t10, t98 = seen[('20.19c', 10)], seen[('20.19c', 98)]
report('P1', okp, f'populated copies with the 0x0D2E4C..0x0D2E64 windows widened, 120 passes of a steady no-knock '
       f'state: [822D] = 10 raises [8214] to {t10["f8214"]:.3f}, [822D] = 98 raises [8208] to {t98["f8208"]:.3f} '
       f'and [8200] to {t98["f8200"]:.3f}, [822A] / [822B] count; the same 120 passes on the shipped bins leave '
       f'[8214] and [8208] at 0.0 -- the zero calibration, not the code, holds them at 0')

# ------------------------------------------------------------------------------------------------ B 0x045BBC
okb = True
for name, rom in ROMS.items():
    for _ in range(300):
        s = state(rom)
        e = E.Emu(rom)
        load(e, s)
        e.writes.clear()
        e.call(0x045BBC)
        CALLS[0] += 1
        if e.writes:
            okb = False
report('B1', okb, '0x045BBC (the only reader of [822A] found) writes nothing when byte 0x0D29A5 != 0xAA: 300 random '
       'states per bin, empty write set')
okb = True
rom = POP['20.19c']
for _ in range(300):
    s = state(rom)
    e = E.Emu(rom)
    load(e, s)
    e.call(0x045BBC)
    CALLS[0] += 1
    w827D, w827E = read(e, 'b827D'), read(e, 'b827E')
    exp = (s['b827D'], s['b827E'])
    if s['b822A'] >= rom[0x0D29A6] and s['b827D'] == 0:
        if kf(rom, 0x0D2EE0) > s['f3234']:
            exp = (s['b827D'], 1)
        elif s['b827E'] == 0:
            exp = (1, s['b827E'])
    if (w827D, w827E) != exp:
        okb = False
report('B2', okb, 'populated (0x0D29A5 = 0xAA, 0x0D29A6 = 3): [822A] >= 3 and [827D] == 0 -> [827E] = 1 if IAM '
       '[3234] < 0x0D2EE0, else [827D] = 1 if [827E] == 0 (300 states)')

# ------------------------------------------------------------------------------------------------ N negative
mut = bytearray(ROM)
put_f(mut, 0x0D2E64, 900.0)
mut = bytes(mut)
popm = bytearray(populated(mut))
nbad = 0
for _ in range(1500):
    s = state(POP['20.19c'])
    s['b8236'], s['b822D'], s['b81BA'] = 0, 10, 1
    s['f6364'] = f32(RNG.uniform(0, 37))
    s['f620C'] = f32(RNG.uniform(900, 950))
    s['w8226'] = 65535
    e = run(bytes(popm), 0x0450AE, s)
    want = m_0450AE(POP['20.19c'], s)
    if any(not eq(read(e, k), v) for k, v in want.items()):
        nbad += 1
report('N1', nbad > 0, f'negative control: 0x0450AE on a copy with 0x0D2E64 = 900 against the model of the reference '
       f'(950): {nbad} of 1500 states differ')

print(f'{CALLS[0]} emulated calls; {"FAIL " + ",".join(FAILS) if FAILS else "all checks PASS"}')
sys.exit(1 if FAILS else 0)
