#!/usr/bin/env python3
"""Item 802 (plan row 602): the cells written by the shared pedal, torque and throttle routines 0x0BB400..0x0BD780.  The same routines run
twice: live (argument 0) and as a processor test with fixed inputs (argument 1, 2, 3).     python3 scripts/trace/emu_torque_test_copies.py"""
from cell_meaning import Kit
import random
import desc_types as D
K = Kit(802); c = K.cal; B = [0, 1]
Z = lambda *a, **k: K.fuzz(*a, regs={4: 0}, **k)        # argument 0 = the live run
SLOTS = {0xBB400: {1: {0x5DF0: 1}, 2: {0x5DF1: 1}}, 0xBB52C: {1: {0x6171: 0}, 2: {0x6172: 0}}, 0xBB5C8: {1: {0x64F8: 100.0}, 2: {0x64FC: 100.0}}, 0xBB90C: {1: {0x6500: 45.0}, 2: {0x6504: 8.0}},
         0xBBBF4: {1: {0x6AA6: 1}}, 0xBBC5E: {1: {0x6A9C: 3.0}, 2: {0x6AA0: 6.0}}, 0xBBCF8: {1: {0x6AA4: 1}, 2: {0x6AA5: 1}}, 0xBC608: {1: {0x8650: 100.0}, 2: {0x8654: 100.0}}, 0xBCB2A: {1: {0x8604: 70.0}, 2: {0x8608: 30.0}},
         0xBCEA4: {1: {0x860C: 262.353, 0x8610: 62.353}, 2: {0x8614: 215.625, 0x8618: 15.625}, 3: {0x861C: 114.990, 0x8620: 14.990}}, 0xBD68C: {1: {0x8660: 50.0}, 2: {0x8664: 10.0}, 3: {0x8668: 50.0}},
         0xBCD46: {1: {0x862C: 100.0}, 2: {0x8630: 50.0}}, 0xBC728: {1: {0x8634: 50.0}, 2: {0x8638: 100.0}}, 0xBCBBA: {1: {0x8648: 150.0}, 2: {0x864C: 300.0}}, 0xBC57C: {1: {0x8658: 350.0}, 2: {0x865C: 50.0}},
         0xBD514: {1: {0x866C: 200.0}, 2: {0x8670: 400.0}}, 0xBCAA0: {1: {0x8674: 200.0}, 2: {0x8678: 300.0}}}
BYTES = (0x5FCD, 0x5FCE, 0x6155, 0x6156, 0x6157, 0x6165, 0x8CAB, 0x9769, 0x9774, 0x9775, 0x2508, 0x5E96, 0x5E94, 0x65C5)
FLOATS = (0x60A8, 0x60AC, 0x85E4, 0x8C50, 0x85DC, 0x85C0, 0x64D8, 0x679C, 0x6624, 0x7C78, 0x64C0, 0x64C4, 0x90A8)

FR0 = lambda e: e.fr(0)

if __name__ == '__main__':
    bad = []; n = 0
    for rom in (K.rom, K.stock, K.e19):
        for fn, modes in SLOTS.items():
            for mode, want in modes.items():
                for t in range(4):
                    e = K.machine(rom=rom); r = random.Random(t)
                    if t:
                        for a in BYTES: K.put(e, a, 'b', r.randrange(2))
                        for a in FLOATS: K.put(e, a, 'f', r.uniform(0, 300))
                    e.call(fn, regs={4: mode}); n += 1
                    for a, v in want.items():
                        g = K.get(e, a, 'b' if isinstance(v, int) else 'f')
                        if abs(g - v) > 1e-3: bad.append((hex(fn), mode, hex(a), g))
    K.report('A1', not bad, f'test copies: {sum(len(w) for m in SLOTS.values() for w in m.values())} cells hold one fixed number each, in 20.19c, stock and 20.19e, whatever the live inputs ({n} runs) {bad[:3]}')
    got = {}
    for w in (0.0, 1.0):
        e = K.machine(); K.put(e, 0x90A8, 'f', w); e.call(0xBC468, regs={4: 1}); e.call(0xBC468, regs={4: 2}); got[w] = (round(K.get(e, 0x8624, 'f'), 3), round(K.get(e, 0x8628, 'f'), 3))
    K.report('A2', got[0.0] == got[1.0] == (4.001, 0.0), f'[8624], [8628] by [90A8]: {got} (these two read the real throttle maps, item 301)')
    # --- pedal
    tab = D.read_table(K.rom, 0xAB134); xs, ys = tab['axes']['x'], tab['values']
    def curve(v):
        if v <= xs[0]: return ys[0]
        for i in range(1, len(xs)):
            if v <= xs[i]: return ys[i - 1] + (ys[i] - ys[i - 1]) * (v - xs[i - 1]) / (xs[i] - xs[i - 1])
        return ys[-1]
    lo, hi, rest2, span, span2, dflt = (c('f', a) for a in (0xF8914, 0xC3440, 0xF8918, 0xF891C, 0xF8920, 0xF8924))
    clip = lambda v, a, b: max(a, min(b, v))
    for f1 in (0, 2):
        for f2 in (0, 2):
            def pedal(x):
                t1, t2 = max(x[0x64C0] - x[0x21D4], 0), max(x[0x64C4] - x[0x21DC], 0)
                h1, h2 = (max(h, t) if t >= o else min(h, t) for h, t, o in ((x[0x64B8], t1, x[0x64A0]), (x[0x64BC], t2, x[0x64A4])))
                p1, p2 = clip((h1 - clip(x[0x64D4], lo, hi)) * 100 / (span if x[0x65CA] == 0 else span2), 0, 100), clip((h2 - rest2) * 100 / span, 0, 100)
                return {0x64A0: ('f', t1), 0x64A4: ('f', t2), 0x64B8: ('f', h1), 0x64BC: ('f', h2), 0x64B0: None if f1 == 2 else ('f', p1), 0x64A8: ('f', dflt if f1 == 2 else curve(p1)), 0x64B4: None if f2 == 2 else ('f', p2), 0x64AC: ('f', dflt if f2 == 2 else curve(p2))}
            Z('B1', 0xBB5C8, {0x64C0: ('f', (0.0, 20.0)), 0x64C4: ('f', (0.0, 20.0)), 0x21D4: ('f', (0.5, 2.0)), 0x21DC: ('f', (0.5, 2.0)), 0x64D4: ('f', (0.4, 1.0)), 0x65CA: ('b', B), 0x64B0: ('f', (0.0, 100.0)), 0x64B4: ('f', (0.0, 100.0)), 0x64A8: ('f', [1.0]), 0x64AC: ('f', [1.0]), 0x64B8: ('f', (0.0, 15.0)), 0x64BC: ('f', (0.0, 15.0)), 0x64A0: ('f', (0.0, 15.0)), 0x64A4: ('f', (0.0, 15.0))},
              pedal, 200, stubs={0x29AE0: f1, 0x29AF0: f2, 0x717B2: 0}, text=f'pedal sensors 1 and 2 (bad = 2: {f1}, {f2}): travel, percent, percent through table 0x0AB134; a bad sensor gives {dflt:g} %')
    for f1, f2, mode in ((0, 0, 0), (2, 0, 0), (2, 0, 2), (0, 2, 2), (2, 2, 2)):
        def final(x):
            a, b = x[0x64A8], x[0x64AC]
            if not f1 and not f2: return {0x64D8: ('f', max(a, x[0x60A8]) if x[0x6155] == 1 else a * x[0x64DC])}
            return {0x64D8: ('f', min(a, b) if mode == 2 and not (f1 and f2) else c('f', 0xF8928))}
        Z('B2', 0xBB90C, {0x64A8: ('f', (0.0, 100.0)), 0x64AC: ('f', (0.0, 100.0)), 0x60A8: ('f', (0.0, 60.0)), 0x64DC: ('f', (0.2, 1.0)), 0x6155: ('b', B), 0x64D8: ('f', [0.0])}, final, 100, stubs={0x29AE0: f1, 0x29AF0: f2, 0x29B30: mode, 0x717B2: 0},
          text=f'pedal as used [64D8] with sensor 1 / 2 bad {f1} / {f2}, one-sensor mode {mode}')
    e = K.machine({0x29AE0: 0, 0x29AF0: 0, 0x717B2: 0}); ok = []
    for i in range(40):
        K.put(e, 0x64C0, 'f', K.r.uniform(0, 15)); K.put(e, 0x64C4, 'f', K.r.uniform(0, 15)); e.steps = 0; e.call(0xBB5C8, regs={4: 0})
        ok.append(K.get(e, 0x64B8, 'f') == K.get(e, 0x64A0, 'f') and K.get(e, 0x64BC, 'f') == K.get(e, 0x64A4, 'f'))
    K.report('B3', all(ok) and c('f', 0xF892C) == 0, '[64B8] / [64BC] = travel with the play taken out; the play is 0, so they equal [64A0] / [64A4] on every pass of a run')
    # --- plate, torque
    Z('C1', 0xBBC5E, {0x44B4: ('f', (10.0, 90.0)), 0x44B8: ('f', (10.0, 90.0)), 0x20F4: ('f', (8.0, 16.0)), 0x20FC: ('f', (8.0, 16.0)), 0x8CE0: ('f', (10.0, 90.0)), 0x9739: ('b', B)}, lambda x: {0x975C: ('f', x[0x8CE0] - (x[0x20FC] if x[0x9739] else x[0x20F4]))}, 200, stubs={0x717B2: 0}, text='[975C] motor target above the closed stop')
    Z('C2', 0xBBF98, {0x8444: ('f', (-5.0, 100.0)), 0x8440: ('f', (0.0, 5.0)), 0x8798: ('f', (0.0, 27.0)), 0x844C: ('b', (0, 3)), 0x8430: ('f', (0.0, 60.0)), 0x843C: ('f', (0.0, 20.0)), 0x842C: ('f', [0.0]), 0x8438: ('f', [0.0])},
      lambda x: (lambda v: {0x8438: ('f', v), 0x842C: ('f', v) if x[0x844C] == 0 else None} if x[0x844C] == 0 else {0x8438: ('f', v)})(clip(max(x[0x8444], x[0x8440] + x[0x8798]), 0, 86)), 300, stubs={0x717B2: 0}, text='[8438] plate target before the test-bench choice [844C]; equal to [842C] in normal use')
    Z('C3', 0xBCB2A, {0x85DC: ('f', (0.0, 380.0)), 0x60AC: ('f', (0.0, 380.0)), 0x85C0: ('f', (0.0, 500.0)), 0x6155: ('b', B)}, lambda x: {0x8574: ('f', min(max(x[0x85DC], x[0x60AC]) if x[0x6155] == 1 else x[0x85DC], x[0x85C0]))}, 300, stubs={0x717B2: 0}, text='[8574] = min(pedal request, or the larger of it and cruise control, cap [85C0])')
    base = D.read_table(K.rom, 0xAF144); r = []
    for i in range(200):
        e = K.machine({0x717B2: 0}); tq, rpm, adj, w = K.r.uniform(0, 380), K.r.choice(base['axes']['x']), K.r.uniform(-3, 3), K.r.random()
        for a, v in ((0x8558, tq), (0x679C, rpm), (0x8578, adj), (0x90A8, w)): K.put(e, a, 'f', v)
        e.call(0xBC468, regs={4: 0}); b = base['values'][base['axes']['x'].index(rpm)]; r.append((abs(K.get(e, 0x8554, 'f') - tq / b) < 1e-3, K.get(e, 0x8550, 'f')))
    K.report('C4', all(q[0] for q in r) and 0 <= min(q[1] for q in r) and max(q[1] for q in r) <= 86.1, f'[8554] = request [8558] / base torque (0x0AF144 at that rpm); [8550] = plate angle {min(q[1] for q in r):.1f}..{max(q[1] for q in r):.1f}')
    r = []
    for i in range(30):
        e = K.machine({0x717B2: 0}); last = None
        K.put(e, 0x85C4, 'f', 500.0); K.put(e, 0x65C5, 'b', 1)
        for j in range(4):
            p, rpm = K.r.uniform(0, 100), K.r.uniform(900, 6500)
            K.put(e, 0x64D8, 'f', p); K.put(e, 0x679C, 'f', rpm); K.put(e, 0x6810, 'b', 3); e.steps = 0; e.call(0xBCEA4, regs={4: 0})
            q, d = K.get(e, 0x85B8, 'f'), K.get(e, 0x85BC, 'f'); r.append(abs(d - (0 if last is None else q - last)) < 1e-2 and abs(K.get(e, 0x85A0, 'f') - rpm) < 1e-2); last = q
    K.report('C5', all(r), '[85BC] = change of the pedal request since the last pass (0 on the first); [85A0] = engine speed [679C] used for it')
    m = D.read_table(K.rom, 0xAF2D4); r = []; 
    for i in range(60):
        e = K.machine({0x717B2: 0}); p, rpm = K.r.uniform(5, 70), K.r.uniform(1500, 6000)
        e.call(0xBE8E4, regs={4: 0xAF2D4}, fregs={4: p, 5: rpm}); tq = FR0(e)
        K.put(e, 0x8574, 'f', tq); K.put(e, 0x85A0, 'f', rpm); K.put(e, 0x65C5, 'b', 1); e.steps = 0; e.call(0xBD68C, regs={4: 0}); q = K.get(e, 0x8584, 'f')
        e.call(0xBE8E4, regs={4: 0xAF2D4}, fregs={4: q, 5: rpm}); t2 = FR0(e); r.append((q <= p + .1, abs(t2 - tq) < 1.0))
    K.report('C6', all(a and b for a, b in r), f'[8584] = the smallest pedal percent at which the Sport map gives the request [8574] ({sum(a and b for a, b in r)} of {len(r)})')
    K.done()
