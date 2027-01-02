#!/usr/bin/env python3
"""Item 821 (plan row 621): cells written by 0x010000..0x017FFF: start-up, air conditioning, front sensor heater, tumble motor, boost, network frames.
   python3 scripts/trace/emu_boost_network_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(821); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); trial = only(M.trial)
ri = random.randint; u = random.uniform; ch = random.choice; F = M.F; W = M.W
f32 = lambda v: T.b2f(T.f2b(v))
puts = lambda e, *v: [K.put(e, a, k, x) for a, k, x in v]
g = lambda e, k, *a: [K.get(e, x, k) for x in a]
up = lambda v, hi, lo, old: 1 if v >= hi else 0 if v < lo else old            # on at hi, off under lo
low = lambda v, lo, hi, old: 1 if v < lo else 0 if v >= hi else old           # on under lo, off at hi
sat = lambda n, top=65535: min(n + 1, top)
run = lambda on, n: ('h', sat(n) if on else 0)                                # a pass counter
inv = lambda v: v ^ 0xFFFFFFFF
pair = lambda v: (v & 65535) << 16 | (~v & 65535)                             # value + its inverse in one long
near = lambda a, b, t=1e-3: abs(a - b) <= t + 1e-5 * abs(b)
_E = []
def rom(fn, regs=None, *fr):
    """the ROM's own helper: float result"""
    if not _E: _E.append(K.machine())
    _E[0].steps = 0; _E[0].call(fn, regs=regs or {}, fregs={4 + i: v for i, v in enumerate(fr)}); return _E[0]
tab = lambda rec, x: rom(0xBE830, {4: rec}, x).fr(0)
tab2 = lambda rec, x, y: rom(0xBE8E4, {4: rec}, x, y).fr(0)
word = lambda rec, x: rom(0xBE8AC, {4: rec}, x).R[0] & 65535
count = lambda rec, n: rom(0xBE8C4, {4: rec, 5: n}).R[0] & 65535
lag = lambda x, old, k, tol=F(0x0547E4): rom(0xBEA40, None, x, old, k, tol).fr(0)
U32 = ('w', (0, 0xFFFFFFFF))
WARM = (-30., 110.)
MAN = {0x65C5: ('b', [1])}                                                     # manual car, as this one
SAMPLE = {0x8912: ('h', [8]), 0x8910: ('b', [1])}                              # an idle sample pass with idle control on


if __name__ == '__main__':
    random.seed(821)
    def chip(e):
        """let writes to the chip's own registers pass"""
        ram = e.write; e.write = lambda a, n, v: None if a & 0xFFFFFFFF >= 0xFFFFC000 else ram(a, n, v); [e.mmio(0xFFFFF700 + i, 0) for i in range(0, 128, 2)]; return e
    u8f = lambda x, scale, off=0.: rom(0xBE5A8, {}, x, scale, off).R[0] & 255
    u16f = lambda x, scale, off=0.: rom(0xBE5D8, {}, x, scale, off).R[0] & 65535
    lng = lambda a: T.b2f(int.from_bytes(K.rom[a:a + 4], 'big'))
    bits = lambda x, *c: sum(0 if a is None else (x[a] == 1) << 7 - i for i, a in enumerate(c))
    # --- A: start-up and housekeeping
    K.fuzz('A1', 0x100AE, {0x5B8B: ('b', B), 0x5B8A: ('b', [9]), 0x5B8C: ('b', [9])}, lambda x: {0x5B8B: 1, **({} if x[0x5B8B] else {0x5B8A: 5, 0x5B8C: 2})}, 10, regs={4: 5}, text='unused request for a ROM sum: [5B8A] = its number, [5B8B] = taken, [5B8C] = 2 pending')
    K.fuzz('A2', 0x100E4, {a: ('b', [9]) for a in (0x5B88, 0x5B8B, 0x5B8C)}, lambda x: dict.fromkeys(x, 0), 3, text='key-on: [5B88], [5B8B], [5B8C] := 0')
    def summed():
        """a record of one long; its complement right or wrong, its addresses right or wrong"""
        e = K.machine({0x106B6: 0, 0x10800: 0}); wrong, off = ri(0, 1), ri(0, 1); e.stub(0x10668, r0=wrong); rd = e.read; e.read = lambda a, n: {0xFFB80: 0x2000, 0xFFB84: 0x2001, 0xFFB88: (0x5AA5A55A - int.from_bytes(K.rom[0x2000:0x2004], 'big') + off) & 0xFFFFFFFF}.get(a) if a in (0xFFB80, 0xFFB84, 0xFFB88) else rd(a, n)
        puts(e, (0x5B8C, 'b', 9)); e.call(0x1002A, regs={4: 0}); return K.get(e, 0x5B8C, 'b') == int(wrong or off), (wrong, off)
    trial('A3', '[5B8C] = 1 when a ROM sum record is wrong, 0 when it is right', 20, summed)
    K.fuzz('A4', 0x1076A, {0x20A8: ('b', [9])}, lambda x: {0x20A8: 0}, 2, text='[20A8] := 0 when the crash log is cleared')
    K.fuzz('A5', 0x10C1E, {0x5BAA: ('b', B)}, lambda x: {0x5BAA: 1}, 4, text='[5BAA] := 1 once the stack was filled at key-on')
    def stack():
        e = K.machine({0x10800: 0}); a = int.from_bytes(K.rom[0x11CD4:0x11CD8], 'big'); n = ch([3, 63, 64, 90]); [e.write(a + 4 * i, 4, 0xC33C3CC3) for i in range(n)]; e.write(a + 4 * n, 4, 1); e.call(0x10A78); return K.get(e, 0x5BAC, 'h') == n, n
    trial('A6', '[5BAC] = words of the stack never used; under 64 goes to the crash log', 12, stack)
    K.fuzz('A7', 0x10DF4, {a: ('h', [9]) for a in (0x5BC0, 0x5BC8, 0x5BD0, 0x5BD2, 0x5BD4, 0x5BD6)}, lambda x: {a: 0x8000 if a in (0x5BD4, 0x5BD6) else 0 for a in x}, 3, text='spare timers: [5BC0], [5BC8], [5BD0], [5BD2] := 0, [5BD4], [5BD6] := 0x8000')
    def tick():
        e = chip(K.machine()); puts(e, (0x5BBC, 'h', ri(0, 99))); e.call(0x10C9C); return K.get(e, 0x5BBC, 'h') == 12
    ok = all(tick() for _ in range(3)); only(lambda sec, t: K.report(sec, ok, t))('A8', '[5BBC] := 12 when the tick timer is set up')
    # --- B: air conditioning
    lim = lambda v: tab(0xAA760, v)
    K.fuzz('B1', 0x12198, {0x65FC: ('f', (0., 120.)), 0x64D8: ('f', (20., 100.)), 0x5C02: ('b', B), 0x5C03: ('b', B), 0x5BE4: ('b', B)}, lambda x: {0x5C02: up(x[0x64D8], lim(x[0x65FC]), max(f32(lim(x[0x65FC]) - 5), 0), x[0x5C02])}, 300, text='[5C02] = pedal at or over the A/C limit for this speed (table 0x0AA760), until 5 % under it')
    K.fuzz('B2', 0x12232, {0x6350: ('f', (109., 114.)), 0x5C06: ('b', B), 0x9705: ('b', B)}, lambda x: {0x5C06: up(x[0x6350], 112, 111, x[0x5C06])}, 100, text='[5C06] = coolant 112 C or more, 0 under 111')
    def off_time():
        e = K.machine(); ped, on, n, f5, f8, c7 = u(50, 90), ri(0, 1), ch([0, 7, 254, 255]), ri(0, 1), ri(0, 1), ri(0, 1); puts(e, (0x64D8, 'f', ped), (0x5BE3, 'b', on), (0x5BFA, 'b', n), (0x5C05, 'b', f5), (0x5C07, 'b', c7)); ped = f32(ped); e.call(0x1229E); c = int(not f5) if ped >= 75 else 0 if ped < 65 else c7
        return g(e, 'b', 0x5BFA, 0x5C07) == [sat(n, 255) if on else 0, c], (on, ped >= 75, ped < 65)
    trial('B3', '[5BFA] = passes the compressor is on (64 ms); [5C07] = pedal just went over 75 %', 400, off_time)
    def ac_out():
        e = chip(K.machine({0xE6E4: 0, 0x281DC: 0})); scan, ask, on, n, st = ch([0, 1, 1]), ri(0, 1), ri(0, 1), ch([0, 4, 5, 255]), ch([0, 1, 2]); e.stub(0x281DC, r0=scan); e.stub(0x5EA72, r0=ask); puts(e, (0x5BE3, 'b', on), (0x5BFC, 'b', n), (0x5BFD, 'b', st), (0x6624, 'f', 1000.)); e.call(0x11F16)
        return g(e, 'b', 0x5BFC, 0x5BFD) == [sat(n, 255) if on else 0, (1 if ask else 2) if scan == 1 else 2 if on and n < 5 else 0], (scan, ask, on)
    trial('B4', '[5BFC] = passes the compressor is wanted, 6 before it starts; [5BFD] = 0 output follows the wish, 1 a scan tool cycles it, 2 output kept as it was (waiting, or test not asked for)', 300, ac_out)
    K.fuzz('B5', 0x11EAA, {0x5BDC: ('h', [5]), 0x64D8: ('f', [0., 90.])}, lambda x: {0x5BDC: 65535}, 4, text='start: [5BDC] := full')
    K.fuzz('B6', 0x127DA, {0x5BEA: ('b', B), 0x5BE2: ('b', B), 0x5C0E: ('b', B), 0x5BDC: ('h', [0, 5, 65535])}, lambda x: {0x5BDC: 65535 if not x[0x5BEA] else 0 if x[0x5BE2] != x[0x5C0E] else sat(x[0x5BDC])}, 60, text='[5BDC] = passes since the compressor switched, in the hot-and-loaded state only')
    K.fuzz('B7', 0x126D8, {0x6624: ('f', (1900., 2100.)), 0x5C0B: ('b', B)}, lambda x: {0x5C0B: int(x[0x6624] >= 2000)}, 60, text='[5C0B] = 2000 rpm or more (factory run)')
    K.fuzz('B8', 0x1278C, {0x6350: ('f', (115., 125.)), 0x5C0D: ('b', B)}, lambda x: {0x5C0D: int(x[0x6350] >= 120)}, 60, text='[5C0D] = coolant 120 C or more')
    # --- C: front sensor heater, tumble motors
    K.fuzz('C1', 0x12928, {0x40C8: ('f', (30., 60.)), 0x5C45: ('b', B), 0x4130: ('f', [12.]), 0x6350: ('f', [20.])}, lambda x: {0x5C45: 1 if x[0x40C8] <= 46 else None}, 60, text='[5C45] := 1 once the front sensor has warmed to 46 ohm or less')
    def stamp():
        e = K.machine({0x317C: 0, 0x3190: 0, 0x4AB2: 0}); p, old, stop, du, was = u(20, 60), u(20, 60), ri(0, 1), u(0, 50), ri(0, 1); old = ch([old, p - .5, p - .4]); puts(e, (0x64D8, 'f', p), (0x5C60, 'f', old), (0x65F6, 'b', stop), (0x5C30, 'f', du), (0x5C71, 'b', 0), (0x67EE, 'h', 500), (0x5C66, 'h', 9), (0x5C72, 'b', 9), (0x5C47, 'b', 1)); p, old = f32(p), f32(old); e.call(0x13108); d = f32(p - old); hot = int(du >= 20 and not stop)
        return near(K.get(e, 0x5C34, 'f'), d) and g(e, 'b', 0x5C48, 0x5C72) == [int(d >= .5 and p >= 36), hot], (d >= .5 and p >= 36, hot)
    trial('C2', '[5C34] = pedal change since the last pass; [5C48] = pedal at 36 % or more and rising 0.5 % or more a pass; [5C72] = last [5C71], heater duty 20 % or more', 400, stamp)
    K.fuzz('C3', 0x1328E, {0x5C71: ('b', B), 0x5C72: ('b', [7]), 0x5C6A: ('b', [7]), 0x5C2C: ('f', [0.])}, lambda x: {0x5C72: x[0x5C71], 0x5C6A: 1, 0x5C2C: ('f', 100.)}, 8, text='start of the heater: [5C6A] := 1, [5C2C] := 100 %')
    def hstop():
        e = K.machine({0x317C: 0, 0x3190: 0, 0x4AB2: 0}); off = ri(0, 1); puts(e, (0x5C46, 'b', off), (0x5C6A, 'b', 1), (0x5C71, 'b', 1), (0x5C72, 'b', 1), (0x5C30, 'f', 50.)); e.call(0x13108); return K.get(e, 0x5C6A, 'b') == 1 - off, off
    trial('C4', '[5C6A] := 0 when a pedal stamp has stopped the heater', 20, hstop)
    def pulse():
        e = chip(K.machine({0xE6E4: 0, 0x317C: 0, 0x3190: 0})); e.mmio(0xFFFFF746, 32 * (v := ri(0, 3))); a, b, t = ri(0, 1), ri(0, 1), ch([21, 21, 3]); puts(e, (0x5C84, 'h', t), (0x5C88, 'h', 5), (0x5C75, 'b', a), (0x5C76, 'b', b), (0x5C94, 'b', 7), (0x5C95, 'b', 7)); e.call(0x13422); due = t == 21
        return g(e, 'b', 0x5C94, 0x5C95) == ([int(not a or not v & 2), int(not b or not v & 1)] if due else [7, 7]), (due, v)
    trial('C5', '[5C94], [5C95] = motor 1 / 2 may be driven again after the sample: its line was low, or was low before', 300, pulse)
    def period():
        e = chip(K.machine({0xE6E4: 0, 0x317C: 0, 0x3190: 0})); w, d = ri(0, 24), ri(0, 2); e.mmio(0xFFFFF74E, 0); puts(e, (0x5C8A, 'h', w), (0x5C87, 'b', d)); e.call(0x13534); return g(e, 'h', 0x5C8C)[0] == w + 3 and g(e, 'b', 0x5C86, 0x5C75) == [d, int(w + 3 > 22)], w > 19
    trial('C6', 'each 24-count period: [5C86] = direction taken over from [5C87], [5C8C] = on-time + 3 counts; over 22 the lines are not judged', 200, period)
    # --- D: boost
    def runner():
        e = K.machine({0x13B88: 0, 0x13B98: 0, 0x141D6: 0, 0x13D58: 0, 0x5C2E: 0, 0x582AC: 0, 0x2F8FE: 0}); scan, ask, was = ri(0, 2), ri(0, 1), ri(0, 1); e.stub(0x281DC, r0=scan); e.stub(0x5EAA2, r0=ask); puts(e, (0x5D17, 'b', was), (0x65FC, 'f', 9.)); e.call(0x1383C); return K.get(e, 0x5D17, 'b') == int(scan == 1 and ask == 1), scan == 1 and ask
    trial('D1', '[5D17] = the scan-tool test of the boost valve ran on this pass', 60, runner)
    K.fuzz('D2', 0x13936, {0x3244: ('b', [1]), **{0x3248 + 8 * i: ('f', (-4., 0.)) for i in range(8)}, 0x5D01: ('b', list(range(8))), 0x5D02: ('b', [0, 1])}, lambda x: {0x5D02: x[0x5D02] + (x[0x3248 + 8 * x[0x5D01]] <= -2)}, 200, text='[5D02] = learned-knock cells at -2 degrees or lower found in this scan')
    def tdyn():
        e = K.machine(); be, tb, iat, n, i0, du, top = u(-6, 6), u(500, 900), u(0, 60), u(1500, 5000), u(-90, 5), u(0, 60), u(20, 80); puts(e, (0x5CA0, 'f', be), (0x5CA4, 'f', tb), (0x6364, 'f', iat), (0x6624, 'f', n), (0x5CB0, 'f', i0), (0x5C98, 'f', du), (0x5CC4, 'f', top), (0x5D0C, 'f', 77.), (0x5D10, 'f', 77.), (0x5D19, 'b', 0), (0x5D1A, 'b', 0)); be, tb, iat, n, du, top = map(f32, (be, tb, iat, n, du, top)); e.call(0x13B98); a, b = g(e, 'f', 0x5D0C, 0x5D10)
        act = not (tb < F(0xC0BD4) or n < F(0xC0BE8))
        down, upw = f32(tab(0xAA928, be) * tab(0xAA8D8, iat)), f32(tab(0xAA93C, be) * tab(0xAA8EC, iat))
        return (a == 77 or act and near(a, down, 2e-3)) and (b == 77 or act and near(b, upw, 2e-3)) and not (a != 77 and b != 77), (a != 77, b != 77)
    trial('D3', 'Turbo Dynamics: [5D0C] = integral step down (too much boost), [5D10] = step up (too little), each from its table x intake air; never both in one pass', 500, tdyn)
    def duty():
        e = K.machine(); n, tq, man, p, i = u(1500, 6500), u(50, 400), u(700, 800), u(-10, 10), u(-20, 5); puts(e, (0x6624, 'f', n), (0x8558, 'f', tq), (0x6898, 'f', man), (0x6364, 'f', 20.), (0x6350, 'f', 80.), (0x5CAC, 'f', p), (0x5CB0, 'f', i), (0x5CE0, 'f', 77.), (0x5D09, 'b', 7), (0x65C5, 'b', 1), (0x85D7, 'b', r := ri(0, 1)), (0x5CDC, 'f', 77.)); e.call(0x13D58); w, lo, used, top = g(e, 'f', 0x5CDC, 0x5CE0, 0x5CB4, 0x5CC4); return lo == 77 and K.get(e, 0x5D09, 'b') in (0, 7) and (used == 0 and w == 77 if r else used == w and 0 <= w <= top), r
    trial('D4', 'wastegate duty: [5CDC] = duty from map, P and I inside the limit, and it is the duty used; the second ceiling [5CE0] and its hold [5D09] never act (switch 0x0C0BAC = 0)', 200, duty)
    # --- E: sent frames
    S0 = {0x16708: 1}
    flags = lambda *c: {a: ('b', B) for a in c if a is not None}
    K.fuzz('E1', 0x14540, {0x5D58: ('f', (0., 500.)), **{a: ('f', (0., 390.)) for a in (0x5D8C, 0x5DA8, 0x5D90)}, 0x5DAC: ('f', (0., 100.)), 0x6624: ('f', (0., 7000.)), **flags(0x6254, 0x85D7, 0x5D79, 0x5D7A, 0x65AB, 0x5BE3, 0x5DD7)}, lambda x: {0x5D28: u8f(x[0x5D8C], lng(0x1478C)), 0x5D29: u8f(x[0x5DA8], lng(0x1478C)), 0x5D2A: u8f(x[0x5D90], lng(0x1478C)), 0x5D2B: u8f(x[0x5DAC], lng(0x14790)), 0x5D2C: u16f(x[0x6624], 1.) & 255, 0x5D2D: u16f(x[0x6624], 1.) >> 8, 0x5D2E: bits(x, 0x6254, 0x85D7, 0x5D79, 0x5D7A, 0x65AB, 0x5BE3, None, 0x5DD7)}, 100, S0, text='frame 0x410: bytes 1 to 7 = [5D28]..[5D2E]: torque asked, own torque after cuts, friction (x 1.6), pedal (x 0.392), rpm low and high, flags')
    F1 = (0x5DDD, 0x5DDE, 0x5D7B, 0x5D7C)
    K.fuzz('E2', 0x1469A, {0x5D20: ('h', [0, 0x1234, 0xFEDC]), 0x5D68: ('f', (0., 99.)), 0x5D76: ('b', [0, 3]), 0x5D6C: ('f', (0., 200.)), **flags(*F1, 0x5DE0, 0x5DB4, 0x5DDF, 0x61B8, 0x61B9, 0x6154, 0x5FCD, 0x5FD9, 0x5FD8, 0x6155, 0x5FCA, 0x5DDC, 0x5DD6, 0x5D83, 0x5D7F, 0x5D7E, 0x5DD9, 0x5DBC, 0x5DE1)}, lambda x: {0x5DF7: (v := bits(x, *F1, None, 0x5DB4, None, 0x5DDF) | 8 * (x[0x5DE0] != 1)), 0x5D2F: v, 0x5D30: x[0x5D20] & 255, 0x5D31: x[0x5D20] >> 8, 0x5D32: u8f(x[0x5D68], lng(0x14A44)), 0x5D33: x[0x5D76], 0x5D34: u8f(x[0x5D6C], 1.), 0x5D35: bits(x, 0x61B8, 0x61B9, 0x6154, 0x5FCD, 0x5FD9, 0x5FD8, 0x6155, 0x5FCA), 0x5D36: bits(x, 0x5DDC, 0x5DD6, 0x5D83, 0x5D7F, 0x5D7E, 0x5DD9, 0x5DBC, 0x5DE1)}, 200, S0, text='frame 0x411: [5D2F]..[5D36] = torque flags (built in [5DF7]), stored code low and high, plate over idle (x 0.392), gear, cruise speed, cruise flags, lamp flags')
    K.fuzz('E3', 0x1497C, {0x5D77: ('b', [0, 200]), 0x5D60: ('f', (0., 500.)), 0x5D5C: ('f', (0., 500.)), 0x62E0: ('f', (0., 99.)), 0x20BC: ('b', [5]), 0x20BE: ('b', [6])}, lambda x: {0x5D37: x[0x5D77], 0x5D38: (a := u16f(x[0x5D60], lng(0x14A60))) & 255, 0x5D39: a >> 8, 0x5D3A: (b := u16f(x[0x5D5C], lng(0x14A60))) & 255, 0x5D3B: b >> 8, 0x5D3C: u8f(x[0x62E0], lng(0x14A44))}, 60, S0, text='frame 0x412: [5D37]..[5D3C] = throttle demand %, own torque less the gearbox cut (x 0.1, low and high), own torque (low and high), plate (x 0.392)')
    def f600():
        e = K.machine({0x15AA4: 0, 0x15A06: 0, 0x15C28: 0, 0x15EEE: 0, 0x15AD2: 0, 0x5FD8: 0}); send = ri(0, 1); e.stub(0x16708, r0=1 - send); x = {a: ri(0, 1) for a in (0x5DE3, 0x8409, 0x5D7D, 0x5D81, 0x5D80, 0x65D0, 0x5D84, 0x65C7)}; lamp, good, spare, cool, n, flow, rp = ri(0, 4), ri(0, 1), ri(0, 4), ri(0, 255), ri(0, 255), u(0, 20000), u(0, 7000); puts(e, *[(a, 'b', v) for a, v in x.items()], (0x5DBE, 'h', P(lamp) ^ (1 - good)), (0x5E3F, 'b', spare), (0x5D25, 'b', cool), (0x5D23, 'b', 42), (0x5D26, 'b', 0), (0x5D22, 'b', n), (0x7D94, 'f', flow), (0x6624, 'f', rp), (0x5E2C, 'f', 77.)); e.call(0x14A18); code = (lamp if good else spare) << 3 & 56; fl = u16f(K.get(e, 0x5D1C, 'f'), lng(0x14CD8)); m = bits(x, 0x5DE3, 0x8409, 0x5D7D, 0x5D81, 0x5D80, 0x65D0, 0x5D84, 0x65C7)
        want = [code, code, fl & 255, fl >> 8, cool, 42, m, m, 0]
        return g(e, 'b', 0x5DFB, 0x5D3F, 0x5D40, 0x5D41, 0x5D42, 0x5D44, 0x5DFA, 0x5D45, 0x5D46) == want and K.get(e, 0x5E2C, 'f') == 77 and (not send or K.get(e, 0x5D43, 'b') == (n + 1) % 256), (send, good)
    trial('E4', 'frame 0x600: [5D3F]..[5D46] = lamp code (built in [5DFB]), fuel use low and high, coolant + 40, message counter, 42, flags (built in [5DFA]), 0; the pressure factor [5E2C] is never used (switch 0x0C148F = 90)', 300, f600)
    K.fuzz('E5', 0x14BEE, {0x3234: ('f', (0., 1.)), 0x5D85: ('b', B), 0x6898: ('f', (600., 800.)), 0x620C: ('f', (200., 800.))}, lambda x: {0x5D48: u8f(x[0x6898], 3., 100.), 0x5D49: 0, 0x5D4A: u8f(x[0x620C], 3., 100.), 0x5DEE: (v := u8f(x[0x3234], lng(0x14D18))), 0x5D4C: v, 0x5D4D: 0, 0x5D4E: 0}, 60, S0, text='frame 0x601: [5D48] = outside pressure, [5D4A] = manifold pressure ((mmHg - 100) / 3), [5D4C] and [5DEE] = knock multiplier x 100, [5D49], [5D4D], [5D4E] = 0')
    # --- F: what the frames say
    K.fuzz('F1', 0x150D0, {0x6350: ('f', (-45., -35.)), 0x5E26: ('b', B)}, lambda x: {0x5E26: int(x[0x6350] < -40)}, 60, text='[5E26] = coolant under -40 C')
    def able():
        e = K.machine(); hot, cold, cl, man, h, f25 = (ri(0, 1) for _ in range(6)); e.stub(0x22CF4, r0=man); e.stub(0xBE800, r0=hot); e.stub(0x164BA, r0=0); e.stub(0x163A6, r0=0); puts(e, (0x4130, 'f', 12.), (0x6350, 'f', 80.), (0x5E25, 'b', f25), (0x5DA4, 'b', cold), (0x7448, 'b', cl)); e.call(0x1511C); return K.get(e, 0x5D9D, 'b') == hot + 2 * (not f25 and cold and not cl) + 4 * (not man), (hot, cold, man)
    trial('F2', '[5D9D] = reasons part 2 why a torque request is refused: 1 coolant over 140 C, 2 very cold, 4 no manual gearbox', 300, able)
    K.fuzz('F3', 0x1539C, {0x62F8: ('f', (0., 50.))}, lambda x: {0x5D64: ('f', 2.)}, 5, text='[5D64] := 2.0 % = plate opening taken as idle')
    K.fuzz('F4', 0x15820, {0x63F8: ('f', (0., 3.)), 0x6812: ('b', [0, 2, 3, 4, 5, 6]), 0x5DD1: ('b', [0, 1, 2]), 0x5DCC: ('f', [9.])}, lambda x: {0x5DCC: ('f', x[0x63F8] if x[0x5DD1] < 2 else 9.)}, 100, text='[5DCC] = load of the shift hint; its factor is 1.0 in every gear')
    def light():
        e = K.machine(); v, n, ld, stop, c, d9, de = ch([50., 106., 108.]), u(600, 6000), u(.1, 1.2), ri(0, 1), ch([0, 1, 20]), ch([0, 3]), ri(0, 1); e.stub(0x22F92, r0=stop); puts(e, (0x65FC, 'f', v), (0x6624, 'f', n), (0x63F8, 'f', ld), (0x5D24, 'b', c), (0x5ED9, 'b', d9), (0x5EDE, 'b', de)); n, ld = f32(n), f32(ld); e.call(0x15AD2); hard = v >= 107 or n >= tab(0xAAA0C, v) or ld >= tab(0xAAA20, n)
        return K.get(e, 0x5D8A, 'b') == int(bool((de or d9 == 3) and (stop or not hard and c == 0))), (hard, stop, c > 0)
    trial('F5', '[5D8A] = light driving for 20 passes or engine stopped, before the switches are asked', 500, light)
    K.fuzz('F6', 0x15C28, {0x5DE2: ('b', [7])}, lambda x: {0x5DE2: 0}, 2, text='[5DE2] := 0')
    K.fuzz('F7', 0x161CA, {0x5DD3: ('b', [7])}, lambda x: {0x5DD3: 0}, 2, text='[5DD3] := 0')
    K.fuzz('F8', 0x15D30, {0x6350: ('f', (50., 60.)), 0x64D8: ('f', (0., 2.)), 0x5D82: ('b', B)}, lambda x: {0x5D82: 1 if x[0x6350] >= 56 and x[0x64D8] < 1 else None}, 80, text='[5D82] := 1 once the pedal is closed with coolant at 56 C or more')
    K.fuzz('F9', 0x15D58, {0x85D7: ('b', B), 0x5E3C: ('h', [0, 5, 65535])}, lambda x: {0x5E3C: run(x[0x85D7], x[0x5E3C])}, 20, text='[5E3C] = passes with the pedal released')
    K.fuzz('FA', 0x15DB6, {0x5DE8: ('f', [-400., -301., -299., -1., 0., 50.]), 0x5E3E: ('b', B), 0x6811: ('b', list(range(7)))}, lambda x: {0x5E3E: 1 if x[0x5DE8] < -300 else 0 if x[0x5DE8] >= 0 else None}, 100, text='[5E3E] = engine speed falls fast: [5DE8] under -300, until it is 0 or more')
    K.fuzz('FB', 0x16022, {0xAF3C: ('b', [0, 1, 2]), 0x5DDB: ('b', B), 0x36F4: ('b', B), 0x20BE: ('h', [P(3)])}, lambda x: {0x5DDB: int(x[0xAF3C] == 1)}, 20, text='[5DDB] = last value of "[AF3C] is 1"')
    def hold():
        e = K.machine(); now, was, h, n = ri(0, 1), ri(0, 1), ri(0, 1), ch([0, 376, 377, 65535]); puts(e, (0x5E24, 'b', was), (0x5E22, 'b', h), (0x5E20, 'h', n)); e.call(0x163A6, regs={4: now}); h = 0 if now else 1 if was else h; n = sat(n) if h else 0; return [K.get(e, 0x5E22, 'b'), K.get(e, 0x5E20, 'h'), K.get(e, 0x5E23, 'b')] == [h, n, int(h and n <= 377)], (now, h)
    trial('FC', '[5E22] = a start request has ended; [5E20] = passes since, 377 held', 200, hold)
    # --- G: network health and the gearbox
    def bus():
        e = K.machine(); a, b, key, n, x8, m, w, v, run_ = ri(0, 1), ri(0, 1), ri(0, 1), ch([0, 998, 999, 4998, 4999, 65535]), ch([0, 1, 2]), ch([0, 434, 435]), ri(0, 1), ch([10., 12.]), ch([0, 749, 750]); e.stub(0x615C, r0=a); e.stub(0x613C, r0=b); puts(e, (0x4130, 'f', v), (0x65BD, 'b', key), (0x67EC, 'h', run_), (0x5E46, 'h', n), (0x5E48, 'b', x8), (0x5E4A, 'h', m), (0x5E44, 'b', w), (0x5E40, 'h', P(0))); e.call(0x16580)
        on = v > 10.9 and key; n = sat(n) if on else 0; j = int(on and n >= 1000); j3 = int(on and n >= (1000 if run_ >= 750 else 5000)); x8 = x8 + 1 if not a and not b else 0; w = 1 if a or b else 0 if x8 >= 2 else w; m = m + 1 if j and w else 0
        return g(e, 'b', 0x5E43, 0x5E44, 0x5E48, 0x5E4E) + g(e, 'h', 0x5E46, 0x5E4A) == [j3, w, x8, int(on), n, m] and K.get(e, 0x5E40, 'b') == int(m >= 436), (on, j, j3, w)
    trial('G1', 'network: [5E4E] = ignition on over 10.9 V, [5E46] = passes of it, [5E43] = a lost unit may be stored (5000 passes, 1000 once the engine ran 750), [5E44] = network hardware in trouble, [5E48] = good passes, [5E4A] = passes in trouble; 436 set the fault', 1500, bus)
    def delay():
        e = K.machine(); ok, c, d = ri(0, 1), ch([0, 188, 189, 190, 255]), ch([0, 50]); puts(e, (0x5E50, 'h', P(c) if ok else 1), (0x5E52, 'b', d)); e.call(0x166BA); m = sat(c if ok else d, 255); return g(e, 'b', 0x5E50, 0x5E52, 0x5E53) == [m, m, int(m < 190)], (ok, m < 190)
    trial('G2', '[5E52] = spare copy of the call count since start; [5E53] = 1 for the first 189 calls', 100, delay)
    K.fuzz('G3', 0x16708, {0x8E98: ('b', [0, 2]), 0x5E4C: ('b', B), 0xB01B: ('b', B)}, lambda x: {0x5E54: int(any(x.values()))}, 40, text='[5E54] = 1: no frame is sent (ECU shutting down, network hardware off, or a scan tool asked for silence)')
    CODE = {0: 0, 1: 1, 2: 2, 3: 4, 4: 8, 5: 16, 6: 32, 7: 64, 15: 15}
    K.fuzz('G4', 0x16C94, {0x5E9D: ('b', (0, 255))}, lambda x: {0x5EA5: x[0x5E9D] >> 5 & 1, 0x5E91: CODE.get(x[0x5E9D] & 15, 128)} if x[0x5E9D] & 15 in (0, 1, 2, 3, 4, 5, 6, 7) else {0x5EA5: x[0x5E9D] >> 5 & 1}, 200, text='automatic: [5E91] = lever code as one bit, [5EA5] = bit 5 of the lever byte')
    K.fuzz('G5', 0x16D42, {0x5E9D: ('b', (0, 255))}, lambda x: {0x5EA4: x[0x5E9D] >> 7}, 30, text='[5EA4] = bit 7 of the lever byte')
    K.fuzz('G6', 0x16DBC, {0x5E9F: ('b', (0, 255))}, lambda x: {0x5EA6: x[0x5E9F] >> 7}, 30, text='[5EA6] = bit 7 of [5E9F]')
    K.fuzz('G7', 0x16E86, {0x5E9F: ('b', (0, 255))}, lambda x: {0x5EA7: x[0x5E9F] >> 6 & 1}, 30, text='[5EA7] = bit 6')
    K.fuzz('G8', 0x16E94, {0x5EA2: ('b', (0, 255))}, lambda x: {0x5EA8: x[0x5EA2] & 1, 0x5EA9: x[0x5EA2] >> 1 & 1}, 30, text='[5EA8], [5EA9] = bits 0, 1 of [5EA2]')
    K.fuzz('G9', 0x16EAE, {0x5EA3: ('b', (0, 255))}, lambda x: {0x5EAA + i: x[0x5EA3] >> i & 1 for i in range(3)}, 30, text='[5EAA]..[5EAC] = bits 0 to 2 of [5EA3]')
    K.fuzz('GA', 0x16EDC, {0x5EA1: ('b', (0, 255))}, lambda x: {0x5E9B: int(x[0x5EA1] >> 4 in (4, 9))}, 100, text='[5E9B] = upper half of [5EA1] is 4 or 9')
    def frames(entry, n, lost, stubs, pre):
        """one pass with each frame arrived (0) or not (1)"""
        e = K.machine({0x317C: 0, 0x3190: 0, 0x16558: 0, **stubs}); it = iter(lost); e.stub(0x5EA4, fn=lambda m: m.R.__setitem__(0, next(it))); puts(e, (0x4130, 'f', 12.), (0x5E40, 'h', P(0)), *pre); e.call(entry); return e
    def gearbox():
        lost = [ri(0, 1) for _ in range(3)]; n = [ch([0, 5, 255]) for _ in range(3)]; j, seen, c, m, old = ri(0, 1), ri(0, 1), ri(0, 3), ch([0, 5, 255]), ri(0, 3); man = int(random.random() < .2); e = frames(0x167F0, 3, lost, {0x22CF4: man, 0x16C1E: 0}, [(0x5E42, 'b', j), *[(0x5EB2 + i, 'b', v) for i, v in enumerate(n)], (0x5EB7, 'b', seen), (0x5E83, 'b', c), (0x5E90, 'b', 9), (0x5EB5, 'b', m), (0x5EB6, 'b', old)])
        now = c if not lost[1] and not man else 9; seen = 1 if not lost[1] else seen
        if man or not j: want = [0, 0, 0, 0, now, 0]
        else: want = [sat(v, 255) if l else 0 for v, l in zip(n, lost)] + [(sat(m, 255) if now == old else 0) if seen else m, now, seen]
        return g(e, 'b', 0x5EB2, 0x5EB3, 0x5EB4, 0x5EB5, 0x5EB6, 0x5EB7) == want and K.get(e, 0x5E90, 'b') == now, (man, j, *lost)
    trial('GB', 'gearbox frames 0x420, 0x421, 0x422: [5EB2]..[5EB4] = passes without each, 63 = lost; [5E90] = message counter of 0x421, [5EB6] = its last value, [5EB5] = passes it stood still (250), [5EB7] = 0x421 has arrived; all 0 on a manual car', 600, gearbox)
    # --- H: body unit, cruise unit, brake unit
    for s, fn, where in (('H1', 0x17848, {0x5EDD: 3}), ('H2', 0x1786C, {0x5EDF: 6, 0x5EE0: 5, 0x5EE1: 3}), ('H3', 0x1790C, {0x5EEF: 7, 0x5EF0: 6}), ('H4', 0x1799C, {0x5EEC: 3, 0x5EED: 2, 0x5EEE: 1}), ('H5', 0x17E84, {0x5F3E: 1, 0x5F3F: 2}), ('H6', 0x17EBE, {0x5F42: 1, 0x5F43: 2})):
        def unpack():
            e = K.machine(); v = ri(0, 255); e.call(fn, regs={4: v}); return all(K.get(e, a, 'b') == v >> i & 1 for a, i in where.items()), v & 1
        trial(s, 'bits of one received byte: ' + ', '.join(f'[{a:04X}] bit {i}' for a, i in where.items()), 60, unpack)
    def byte4():
        e = K.machine(); v = ri(0, 255); e.call(0x178CE, regs={4: v}); return g(e, 'b', 0x5EE8, 0x5EE9, 0x5EEA, 0x5EEB) == [v >> 5 & 1, v >> 3 & 1, v >> 1 & 1, v & 1], v >> 3 & 1
    trial('H7', '0x514 byte 4: [5EE8] bit 5, [5EE9] bit 3, [5EEA] bit 1, [5EEB] bit 0', 60, byte4)
    def blower():
        e = K.machine(); v = ri(0, 255); puts(e, *[(a, 'b', w) for a, w in ((0x5EF7, v), (0x5EF8, v))]); e.call(0x17A46); return K.get(e, 0x5EF6, 'b') == min(v, 7), v > 7
    trial('H8', '[5EF6] = blower level, 7 at most', 30, blower)
    K.fuzz('H9', 0x17A7C, {0x5EDA: ('b', [0, 2, 7, 9]), 0x5F02: ('b', [5])}, lambda x: {0x5F02: int(x[0x5EDA] in (2, 7))}, 20, text='[5F02] = [5EDA] is 2 or 7: always, as [5EDA] is 2')
    deb = lambda raw, out, seen, a, b, lim: (raw, 1, 0, 0) if not seen else ((1 if (a := sat(a, 255)) >= lim else out), 1, a, 0) if raw == 1 else ((0 if (b := sat(b, 255)) >= lim else out), 1, 0, b)
    def body():
        lost = [ri(0, 1), ri(0, 1)]; B_ = [ri(0, 255) for _ in range(8)]; b2 = ri(0, 255); v = {a: ri(0, 1) for a in (0x5F00, 0x5F01, 0x5F03, 0x5F04, 0x5EFE, 0x5EFF, 0x5F16)}; n = {a: ch([0, 1, 8, 9, 29, 255]) for a in (0x5F0C, 0x5F0D, 0x5F10, 0x5F11, 0x5F0E, 0x5F0F, 0x5F08, 0x5F09, 0x5F0A, 0x5F0B, 0x5F12, 0x5F13, 0x5F14)}; c7, c8 = ch([0, 1]), ch([0, 1]); j, boot, old, kn, c0 = ri(0, 1), ch([0, 0, 5]), ri(0, 15), ri(0, 1), ri(0, 15); learned = [ch([0, 0xA5, 0x5A]), ch([0, 0xA5, 0x5A])]
        e = frames(0x16FAA, 2, lost, {0x17798: 0}, [*[(0x5EC9 + i, 'b', w) for i, w in enumerate(B_)], (0x5ED1, 'b', b2), *[(a, 'b', w) for a, w in {**v, **n}.items()], (0x5F17, 'b', c7), (0x5F18, 'b', c8), (0x5E42, 'b', j), (0x5EF5, 'b', boot), (0x5F15, 'b', old), (0x5EC8, 'b', c0), (0x20C0, 'h', P(learned[0])), (0x20C2, 'h', P(learned[1]))]); got = lambda *a: g(e, 'b', *a); w = {}
        if not lost[0]:
            w[0x5F00], w[0x5F01], w[0x5F0C], w[0x5F0D] = deb(B_[0] >> 7, v[0x5F00], v[0x5F01], n[0x5F0C], n[0x5F0D], 10); w[0x5F03], w[0x5F04], w[0x5F10], w[0x5F11] = deb(B_[6] >> 4 & 1, v[0x5F03], v[0x5F04], n[0x5F10], n[0x5F11], 10)
            p, q = int(not B_[4] & 32), int(B_[4] & 40 == 40); w[0x5EFC], w[0x5EFD] = p, q
            for bit, y, a, b in ((p, learned[0], 0x5F08, 0x5F09), (q, learned[1], 0x5F0A, 0x5F0B)): w[a], w[b] = (0, 0) if y in (0xA5, 0x5A) else (sat(n[a], 255), 0) if bit else (0, sat(n[b], 255))
            w[0x5EFE], w[0x5EFF], w[0x5F0E], w[0x5F0F] = deb(B_[7] >> 5 & 1, v[0x5EFE], v[0x5EFF], n[0x5F0E], n[0x5F0F], 10); w[0x5EC8] = B_[6] & 15
            w[0x5F17] = c7 + 1 if B_[6] >> 5 & 1 and boot else 0
        if not lost[1]: w[0x5F18] = c8 + 1 if b2 & 1 and boot else 0
        now = B_[6] & 15 if not lost[0] else c0; w[0x5F15] = now; first = 1 if not lost[0] else v[0x5F16]; w[0x5F16] = first if j else 0
        if j: w[0x5F12], w[0x5F13], w[0x5F14] = sat(n[0x5F12], 255) if lost[0] else 0, sat(n[0x5F13], 255) if lost[1] else 0, (sat(n[0x5F14], 255) if now == old else 0) if first else n[0x5F14]
        else: w[0x5F12] = w[0x5F13] = w[0x5F14] = 0
        bad = {a: (got(a)[0], z) for a, z in w.items() if got(a)[0] != z}
        if bad and len(SHOW) < 4: SHOW.append(1); print('   ', lost, j, {hex(a): z for a, z in bad.items()})
        return not bad, (*lost, j)
    SHOW = []
    trial('HA', 'body unit frames 0x514 and 0x620: every counter and flag [5EC8], [5EFC]..[5F18] against its rule', 1500, body)
    K.fuzz('HB', 0x17798, {a: ('b', [9]) for a in (0x5EC8, 0x5EFC, 0x5EFD, 0x5EFE, 0x5EFF, 0x5F01, 0x5F04)}, lambda x: {a: int(a == 0x5EFC) for a in x}, 3, text='body unit lost: [5EFC] := 1, the others 0')
    def cruise():
        lost = [ri(0, 1), ri(0, 1)]; fit, j, seen, m, old, c = ch([1, 1, 0]), ri(0, 1), ri(0, 1), ch([0, 5, 61, 62, 255]), ri(0, 3), ri(0, 3); n = [ch([0, 5, 255]), ch([0, 5, 255])]; e = frames(0x17AB8, 2, lost, {0x17DBE: 0}, [(0x5F00, 'b', fit), (0x5E42, 'b', j), (0x5F50, 'b', n[0]), (0x5F51, 'b', n[1]), (0x5F52, 'b', m), (0x5F53, 'b', old), (0x5F54, 'b', seen), (0x5F24, 'b', c << 4 | 5), (0x5F3C, 'b', 9), (0x5F4C, 'h', P(0))]); now = c if not lost[1] else 9; seen = 1 if not lost[1] else seen
        if not j: want = [0, 0, 0, 0]
        else: want = [sat(v, 255) if l else 0 for v, l in zip(n, lost)] + [(sat(m, 255) if now == old else 0) if seen else m, seen]
        return g(e, 'b', 0x5F50, 0x5F51, 0x5F52, 0x5F54) == want and g(e, 'b', 0x5F3C, 0x5F53) == [now, now] and K.get(e, 0x5F4C, 'b') == int(bool(j and fit == 1 and seen and want[2] >= 63)), (j, *lost, fit)
    trial('HC', 'cruise unit frames 0x515 and 0x520: [5F50], [5F51] = passes without each, [5F3C] = counter of 0x520, [5F53] = its last value, [5F52] = passes it stood still, [5F54] = 0x520 has arrived; 63 set [5F4C]', 800, cruise)
    def brake():
        lost = [ri(0, 1) for _ in range(3)]; j, seen, m, old, c = ri(0, 1), ri(0, 1), ch([0, 5, 255]), ri(0, 3), ri(0, 3); n = [ch([0, 5, 255]) for _ in range(3)]; e = frames(0x17F1C, 3, lost, {0x9A0C0: 0, 0x9A0E6: 0, 0x18348: 0}, [(0x5E42, 'b', j), *[(0x5FB9 + i, 'b', v) for i, v in enumerate(n)], (0x5FBC, 'b', m), (0x5FBD, 'b', old), (0x5F91, 'b', seen), (0x5F7E, 'b', c), (0x5F78, 'b', 9)]); now = c if not lost[0] else 9; seen = 1 if not lost[0] else seen
        want = [0] * 4 if not j else [sat(v, 255) if l else 0 for v, l in zip(n, lost)] + [(sat(m, 255) if now == old else 0) if seen else m]
        return g(e, 'b', 0x5FB9, 0x5FBA, 0x5FBB, 0x5FBC) == want and g(e, 'b', 0x5F78, 0x5FBD) == [now, now], (j, *lost)
    trial('HD', 'brake unit frames 0x501, 0x512, 0x513: [5FB9]..[5FBB] = passes without each, 63 = lost; [5F78] = counter of 0x501, [5FBD] = its last value, [5FBC] = passes it stood still, 250 set [5F5A]', 800, brake)
    K.done()
