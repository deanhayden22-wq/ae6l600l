#!/usr/bin/env python3
"""Plan row 932, item 1131: statements about the tuned code that the traces mark "read, not emulated", each turned into a rule and run.

    python3 scripts/trace/unrun_statements.py
Random memory, the ROM routine on one side and the sentence written as a formula on the other.  A rule fails at the first case where they differ."""
import os, random, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); R_ = os.path.join(H, '..', '..'); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import sh2e_emu as E, desc_types as DT                # noqa: E402
IMG = open(os.path.join(R_, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read(); A = lambda a: 0xFFFF0000 | a
cf = lambda a: struct.unpack('>f', IMG[a:a + 4])[0]; cu = lambda a: struct.unpack('>H', IMG[a:a + 2])[0]; f32 = lambda x: struct.unpack('>f', struct.pack('>f', x))[0]
ok = []


def say(n, c, t): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t)


def go(addr, pre, stubs=(), e=None, args=()):
    e = e or E.Emu(IMG)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    for s, v in stubs: e.stub(s, r0=v)
    for a, (k, v) in pre.items(): {'f': e.ram_f32, 'b': e.ram_u8, 'w': e.ram_u16}[k](A(a), v)
    for i, v in enumerate(args): e.R[4 + i] = v
    e.steps = 0; e.call(addr); return e


def near(a, b, t=2e-3): return abs(a - b) <= t * max(1, abs(b))


r = random.Random(932)
# 1 base_timing_trace N1
bad = 0
for _ in range(200):
    p, k, cr, on = r.uniform(0, 100), r.uniform(0, 1.2), r.uniform(0, 100), r.randint(0, 1)
    e = E.Emu(IMG); [e.stub(s, r0=0) for s in (0x29B30, 0x29AE0, 0x29AF0, 0x717B2)]
    e.ram_f32(A(0x64A8), p); e.ram_f32(A(0x64DC), k); e.ram_f32(A(0x60A8), cr); e.ram_u8(A(0x6155), on); e.call(0xBB90C, regs={4: 0})
    bad += not near(e.read_f32(A(0x64D8)), max(p, cr) if on else p * k)
say('S1', not bad, 'pedal [64D8] = [64A8] x [64DC]; with cruise on the larger of [64A8] and the cruise request [60A8] (200 cases)')
# 2 injector_path: [7AB4] = 1.0 on every path of 0x037ABA
v = {go(0x37ABA, {0x6364: ('f', i), 0x6350: ('f', c), 0x7AE2: ('b', b)}).read_f32(A(0x7AB4)) for i in (-30., 20., 60., 120.) for c in (-30., 20., 80., 120.) for b in (0, 1)}
say('S2', v == {1.0}, '0x037ABA leaves the fuel factor [7AB4] at 1.0 on all 32 cases: %s' % v)
# 3 injector_path: cranking flag [726C]
bad = 0
for _ in range(300):
    rpm, was, n = r.uniform(0, 1200), r.randint(0, 1), r.randint(0, 3); e = E.Emu(IMG); e.ram_f32(A(0x6350), r.uniform(-30, 100)); e.ram_f32(A(0x6624), rpm); e.ram_u8(A(0x72C8), was); e.ram_u16(A(0x7E4E), n); e.ram_u16(A(0x7E4C), 0)
    e.call(0x2EF56); h = 0 if rpm > 500 else 1 if rpm <= 300 else was; bad += e.read_u8(A(0x726C)) != (0 if h == 0 and n >= e.read_u8(A(0x72A4)) else 1)
say('S3', not bad, 'cranking flag [726C]: off above 500 rpm, on at 300 rpm and less, kept between (300 cases)')
# 4 ffb_cl_side: 0x02F83E
e = E.Emu(IMG); [e.ram_u8(A(a), 9) for a in (0x72C8, 0x726C, 0x726F, 0x7270, 0x7271, 0x7272, 0x72D1)]; e.stub(0x2F22A, r0=0); e.call(0x2F83E)
say('S4', [e.read_u8(A(a)) for a in (0x72C8, 0x726C, 0x726F, 0x7270, 0x7271, 0x7272, 0x72D1)] == [1] * 6 + [0], 'engine stopped: [72C8] [726C] [726F]..[7272] = 1, [72D1] = 0')
# 5 hole9: window of the learned rear trim
bad = 0
def interp(d, x):
    e = E.Emu(IMG); e.call(0xBE830, regs={4: d}, fregs={4: x}); return E.b2f(e.FR[0]) if isinstance(e.FR[0], int) else e.FR[0]
for _ in range(60):
    m, c = r.uniform(0, 300), r.uniform(-.05, .05); e = E.Emu(IMG); e.ram_f32(A(0x63CC), m); e.ram_f32(A(0x318C), c); e.ram_u16(A(0x3190), 0); e.ram_u16(A(0x3192), 0)
    e.call(0x66626); lo, hi = e.read_f32(A(0x9314)), e.read_f32(A(0x9318)); g = lambda a: E.Emu(IMG)
    bad += not (near(lo, c - interp(0xACF64, m), 1e-5) and near(hi, c + interp(0xACF78, m), 1e-5))
say('S5', not bad, 'rear trim window: [9314] = [318C] - table 0x0ACF64, [9318] = [318C] + table 0x0ACF78, by [63CC] (60 cases)')
# 6 overrun_timing: resets while the engine stands
keep = {0x7F03: 0x5BE3, 0x7F04: 0x65BF, 0x7F05: 0x85D7, 0x7F0B: 0x7EED}; bad = 0
for _ in range(60):
    st = r.randint(0, 1); e = E.Emu(IMG); [e.ram_u8(A(a), 77) for a in range(0x7EE8, 0x7F0C)]; e.ram_u8(A(0x65F6), st); [e.ram_u8(A(s), r.randrange(256)) for s in keep.values()]; x = r.uniform(-30, 30); e.ram_f32(A(0x805C), x); e.ram_u8(A(0x7C68), r.randint(0, 1)); e.ram_f32(A(0x6350), 80.)
    e.stub(0x3AB20, fn=None, r0=0); e.call(0x3FACE)
    if st: bad += any(e.read_u8(A(d)) != e.read_u8(A(s)) for d, s in keep.items()) or [e.read_u8(A(a)) for a in (0x7F01, 0x7F02, 0x7F08, 0x7F09, 0x7EEB, 0x7EE8)] != [0, 0, 0, 0, 0, 255] or not near(e.read_f32(A(0x7EF0)), x) or not near(e.read_f32(A(0x7EC0)), 69.65) or not near(e.read_f32(A(0x7EC4)), 69.65)
    else: bad += e.read_u8(A(0x7F01)) != 77
say('S6', not bad, 'timing limits are reset only while the engine stands, to the values the trace lists (60 cases)')
# 7 idle_speed X15
bad = 0
for _ in range(60):
    f = r.randint(0, 1); n = r.choice((0, 5, 65535)); e = E.Emu(IMG); e.ram_u8(A(0x8A0F), f); e.ram_u16(A(0x89E8), n); e.ram_u16(A(0x8912), 3); e.call(0x51C6A); bad += e.read_u16(A(0x89E8)) != (min(65535, n + 1) if f else 0)
say('S7', not bad, '[89E8] counts the passes with [8A0F] = 1, back to 0 otherwise')
# 8 throttle servo: measured plate
bad = 0
for _ in range(300):
    q = {a: r.randrange(65536) for a in (0x6238, 0x6242, 0x6244, 0x6248)}; b = {a: r.randint(0, 1) for a in (0x624F, 0x9738, 0x9739)}; e = E.Emu(IMG); e.stub(0x1DA36, r0=0)
    [e.ram_u16(A(a), v) for a, v in q.items()]; [e.ram_u8(A(a), v) for a, v in b.items()]; e.call(0x1D8F4); w = min(q[0x6242] + 2, 65535) & ~3 if b[0x624F] or b[0x9738] else max(0, min(65535, q[0x6244] - q[0x6238] + 32768))
    bad += e.read_u16(A(0x6246)) != w or e.read_u8(A(0x624C)) != (0 if b[0x624F] or b[0x9738] else 1) or not near(e.read_f32(A(0x6228)), w / 32.768); e.steps = 0; e.call(0x1D968); bad += e.read_u16(A(0x624A)) != (q[0x6248] if b[0x9739] else w)
say('S8', not bad, 'measured plate [6246], [624C], [6228], [624A] as the throttle trace writes them (300 cases)')
# 9 names_fuel_cut 0x039668
R9 = {}
for cl in (0, 1):
    for rdy in (0, 1):
        for rear_ok in (0, 1):
            for v in (-.1, 0., .1, .45, .8, 1.0, 1.1):
                e = E.Emu(IMG); e.ram_f32(A(0x43FC), v); e.ram_u8(A(0x9711), 0); e.ram_u8(A(0x63A4), rear_ok); e.ram_u8(A(0x7448), cl); e.ram_u8(A(0x7453), rdy); e.ram_u8(A(0x6552), 1); e.call(0x39668); R9[cl, rdy, rear_ok, v] = e.read_u8(A(0x7BB0))
on = sorted(k for k, v in R9.items() if v)
say('S9', on == [(1, 0, 1, v) for v in (-.1, 0., .1, .45, .8, 1.0)], '[7BB0] comes at the FIRST call at any rear voltage up to 1.0 V (not "rich long enough"), with closed loop on [7448], [7453] = 0 and the rear sensor ready [63A4]')
e = E.Emu(IMG); e.ram_u8(A(0x7BB0), 1); e.ram_f32(A(0x43FC), .5); e.ram_u8(A(0x63A4), 1); e.ram_u8(A(0x7448), 0); e.ram_u8(A(0x7453), 1); e.ram_u8(A(0x6552), 1); e.call(0x39668); a1 = e.read_u8(A(0x7BB0)); e.ram_u8(A(0x7BB0), 1); e.ram_u8(A(0x7453), 0); e.call(0x39668)
say('S10', (a1, e.read_u8(A(0x7BB0))) == (0, 1), 'it goes away only when [7453] is 1 and the front sensor is warm; closed loop off alone does not end it')
# 12 idle_speed: scan tool flag [8F24]
e = E.Emu(IMG); [e.stub(s, r0=0) for s in (0xBE81C, 0xBE82C)]; e.stub(0x5D078, fn=lambda m: m.write_u8(A(0x8F12), 0)) if hasattr(e, 'write_u8') else e.stub(0x5D078, r0=0); e.ram_u8(A(0x8F12), 90); S = []
e.call(0x5E99E); S.append(e.read_u8(A(0x8F24))); e.ram_u8(A(0x8F12), 0)
for _ in range(9): e.steps = 0; e.call(0x5E99E); S.append(e.read_u8(A(0x8F24)))
say('S11', S == [1] * 7 + [0] * 3, 'scan tool flag [8F24]: %s' % S)
# 12 where the target part [77DC] leaves the window -0.03..0 that [7453] asks for
lim = {}
for load in (.3, .5, .8, 1.0, 1.2):
    for cr in (0, 1):
        for rpm in range(3000, 5200, 10):
            e = E.Emu(IMG); e.stub(0x22CF4, r0=cr); e.ram_f32(A(0x6624), float(rpm)); e.ram_f32(A(0x63F8), load); e.write(A(0xB000), 4, A(0xB010)); e.call(0x33CC0, regs={4: A(0xB000), 5: 0})
            if e.read_f32(A(0xB010)) < cf(0xCBE7C): lim[load, cr] = rpm; break
say('S12', min(lim.values()) >= 4300 and max(lim.values()) <= 4610, 'engine speed from which [7453] is 0, by load and [22CF4] answer: %s' % lim)
# 13 the whole program
import whole_car as W                                  # noqa: E402
c = W.Car('20.19c', 'cruise', force={0x6354: 90., 0x6552: 1, 0x63A4: 1, 0x43FC: .6, 0x653C: 1., 0x6540: 1.}); K = (0x7448, 0x7452, 0x7453, 0x7BB0); seen = []
for lab, st, ms in (('cruise', 'cruise', 4500), ('4400 rpm', dict(rpm=4400., pedal=1.3, map=450., maf=2.25, speed=90.), 1500), ('4800 rpm', dict(rpm=4800., pedal=1.3, map=450., maf=2.3, speed=90.), 2000), ('back', 'cruise', 1500), ('full pedal', 'full pedal', 1500), ('back again', 'cruise', 1500)):
    c.state(st); c.drive(ms); seen.append((lab, tuple(c.b(k) for k in K))); print('    %-11s closed loop on %d, allowed %d, strict %d, hold-off [7BB0] %d, load %.2f, enrichment %.3f' % ((lab,) + seen[-1][1] + (c.f(0x63F8), c.f(0x798C))))
say('S13', [x[1] for x in seen] == [(1, 1, 1, 0), (1, 1, 1, 0), (0, 0, 0, 1), (1, 1, 1, 0), (0, 0, 0, 0), (1, 1, 1, 0)], 'whole program: closed loop is held off at 4800 rpm with light throttle, and comes back by itself below')
print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
