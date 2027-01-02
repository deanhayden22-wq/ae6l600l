#!/usr/bin/env python3
"""Item 805 (plan row 605): cells written by 0x05E000..0x065FFF: scan-tool test bytes, K-line command, starter switch, tumble valves, cams.
   python3 scripts/trace/emu_cam_cruise_cells.py"""
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_idle_cells as M
K = Kit(805); M.K = K; after = M.after; c = K.cal; B = [0, 1]
up = lambda v: min(v + 1, 65535)
hyst = lambda on, off, old: 1 if on else 0 if off else old
PORTS = (0xFFFFF002, 0xFFFFEC0A)                          # serial control register and watchdog-side register: plain memory here
PINS = (0x6BC4, 0x6BF0, 0xE6E4, 0x133D8, 0xDCE4, 0xD118)   # pin and motor drivers, not run
machine0 = K.machine


def machine(stubs=(), rom=None):
    e = machine0(stubs, rom); w0 = e.write
    for f_ in PINS: e.stub(f_, r0=0)
    for p in PORTS: e.mmio(p, 0)
    e.write = lambda a, n, v: e.mmio(a & 0xFFFFFFFF, v) if (a & 0xFFFFFFFF) in PORTS else w0(a, n, v)
    return e


K.machine = machine
TGV_OK = {0x9112: ('b', [1]), 0x9122: ('b', [0]), 0x90BD: ('b', [1])}


def setting(n, v):
    """run the scan-tool write handler of setting n with value v; return the changed bytes of 8F00..8F2F"""
    e = K.machine(); h = int.from_bytes(K.rom[0x64F7C + 4 * n:0x64F80 + 4 * n], 'big')
    e.write(A(0x8F24), 1, 1); e.write(A(0x8F12), 1, 1); o = [K.get(e, a, 'b') for a in range(0x8F00, 0x8F30)]
    e.call(h, regs={4: v}); return {0x8F00 + i: K.get(e, 0x8F00 + i, 'b') for i, q in enumerate(o) if K.get(e, 0x8F00 + i, 'b') != q}


if __name__ == '__main__':
    # --- A: scan-tool bytes and the K-line command
    got = {n: setting(n, 90) for n in (0x083, 0x089, 0x08A, 0x188, 0x18D, 0x18F, 0x190, 0x2A3)}
    want = {0x083: 0x8F11, 0x089: 0x8F1D, 0x08A: 0x8F1E, 0x188: 0x8F1F, 0x18D: 0x8F21, 0x18F: 0x8F20, 0x190: 0x8F23, 0x2A3: 0x8F15}
    K.trials += 8; K.report('A1', all(got[n] == {a: 90} for n, a in want.items()), 'writing 90 to a setting changes: ' + ', '.join(f'0x{n:03X} -> {[f"{a:04X}" for a in g]}' for n, g in got.items()))
    K.fuzz('A2', 0x5E96C, {a: ('b', (0, 255)) for a in want.values()}, lambda x: {0x8F1D: 0xFE, 0x8F1E: 0xFF, 0x8F1F: 0, 0x8F20: 0, 0x8F21: 0xB9, 0x8F23: 0}, 20, text='start values of the test bytes')
    for s, e_, v in (('A3', 0x5F7BE, 0xF0), ('A4', 0x5F7C8, 0xF2)):
        K.fuzz(s, e_, {}, lambda x: {0x904F: v}, 3, text=f'[904F] = own address 0x{v:X} put in replies')
    K.fuzz('A5', 0x5F022, {0x904F: ('b', (0, 255))}, lambda x: {0x903C: 0x80, 0x903D: x[0x904F], 0x903E: 0x10}, 60, text='[904F] is the second byte of a reply')
    K.fuzz('A6', 0x5F08C, {0x8F41: ('b', [0xA0]), 0x8F43: ('b', [0, 0x0A, 0xFF]), 0x8F44: ('b', (0, 255)), 0x8F45: ('b', (0, 255)), 0x8F46: ('b', [1, 50])},
           lambda x: {0x9044: ('w', ((0xFF << 24 if x[0x8F43] & 0xF0 else 0) + (x[0x8F43] << 16) + (x[0x8F44] << 8) + x[0x8F45]) & 0xFFFFFFFF)}, 200, text='[9044] = address asked for by a block read')
    def reply(x, g):
        e_ = (x[0x9044] & 0xFFFFF); return (g(0x903C + x[0x8F3B]) == K.rom[e_], x[0x8F3B])
    after('A7', 0x5F718, {0x9044: ('w', [0xC0000, 0xC1235, 0x2001]), 0x9048: ('h', [0x10]), 0x8F3B: ('b', [0, 1, 2, 3])}, reply, 100, '[903C + [8F3B]] = the byte at [9044]: reply slot number')
    after('A8', 0x5F758, {0x9044: ('w', [A(0x5000), A(0x5001)]), 0x9048: ('h', [0x20, 0]), 0x8F3C: ('b', (1, 255))}, lambda x, g: (g(x[0x9044] & 0xFFFF) == (x[0x8F3C] if x[0x9048] else 0), x[0x9048]), 100, '[8F3C] = the byte a write command puts at [9044]')
    # --- B: starter switch and rev output
    def sw(x):
        n = min(x[0x9073] + 1, 255) if x[0x65D1] == 1 else 0
        return {0x9073: n, 0x9071: 0 if not x[0x65D1] == 1 else 1 if n >= 3 else None}
    K.fuzz('B1', 0x601C2, {0x65D1: ('b', B), 0x9073: ('b', [0, 1, 2, 3, 255]), 0x9071: ('b', B)}, sw, 200, text='[9071] = switch [65D1] on for 3 passes')
    K.fuzz('B2', 0x5FFEE, {0x9071: ('b', B), 0x906C: ('h', [0, 61, 62, 63, 64, 65535]), 0x905C: ('b', B)}, lambda x: {0x905C: int(x[0x9071] and x[0x906C] >= 63), 0x906C: up(x[0x906C]) if x[0x9071] else 0}, 200,
           text='[905C] = switch held for 63 passes of 8 ms, 0.5 s')
    ST = {0x36C4: ('h', [P(0)]), 0x36C6: ('h', [P(3)]), 0x905B: ('b', B), 0x905A: ('b', B), 0x9062: ('h', [0, 1248, 1249, 1250]), 0x905D: ('b', B), 0x9071: ('b', B), 0x9059: ('b', B), 0x69A9: ('b', [1]), 0x65D6: ('b', [1]), 0x65C5: ('b', [1]), 0x65C0: ('b', [1])}
    def st(x, g):
        v = g(0x9059); end = x[0x905B] or x[0x905D] or (x[0x905A] and up(x[0x9062]) >= 1250)
        return (v == 1 if end else v <= x[0x9059], 'ended' if end else 'not ended', v)
    after('B3', 0x5F954, ST, st, 400, '[9059] = 1 when the engine runs, 10 s of cranking are over, or no crank signal came; otherwise it is never set (in neutral)')
    K.fuzz('B4', 0x602DC, {0x4158: ('w', (0, 40000))}, lambda x: {0x9088: ('f', x[0x4158] / 4)}, 200, text='[9088] = [4158] / 4')
    K.fuzz('B5', 0x6032A, {0x65C0: ('b', B), 0x9092: ('b', B), 0x9090: ('h', [0, 5, 65535])}, lambda x: {0x9090: up(x[0x9090]) if x[0x65C0] == x[0x9092] else 0, 0x9092: x[0x65C0]}, 200, text='[9090] = passes since the neutral switch last changed')
    # --- C: tumble valves and the cruise decision
    after('C1', 0x60568, {0x9715: ('b', B), 0x9716: ('b', B), 0x9717: ('b', B), 0x9706: ('b', B), 0x9704: ('b', B), 0x726C: ('b', B)},
          lambda x, g: ([g(a) for a in range(0x910A, 0x910F)] + [g(0x9121)] == [2 * x[a] for a in (0x9715, 0x9716, 0x9717, 0x9706, 0x9704)] + [x[0x726C]],), 200, '[910A]..[910E] = 2 while the fault is set, [9121] = cranking')
    after('C2', 0x6089C, {0x90BA: ('b', B), 0x90BB: ('b', B), 0x9094: ('f', (0., 120.)), 0x90E0: ('f', (-20., 100.)), 0x4130: ('f', (10., 16.))},
          lambda x, g: (abs(g(0x90A4, 'f') - min(100., c('f', 0xD9AE0) if x[0x90BA] else x[0x9094] * g(0x9098, 'f'))) < .01, round(c('f', 0xD9AE0), 1)), 300, '[90A4] = duty to the valve motor: [9094] x battery and coolant factor, top 100; the closing pulse is fixed')
    def slow(x):
        n8 = up(x[0x9108]); n8 = 0 if n8 >= 24 else n8
        if n8: return {0x90B6: None}
        if not x[0x90BD] or x[0x9094] <= 0 or x[0x90C2] != 1: return {0x90B6: 0}
        b8 = 0 if x[0x90BA] else up(x[0x90B8]); return {0x90B6: 0 if b8 < 1 else up(x[0x90B6])}
    K.fuzz('C3', 0x606A6, {0x65BD: ('b', [1]), 0x9108: ('h', [23, 23, 23, 5]), 0x90BD: ('b', B), 0x9094: ('f', [0., 12.5]), 0x90C2: ('b', B), 0x90BA: ('b', B), 0x90B8: ('h', [0, 3]), 0x90B6: ('h', [0, 7, 99, 65535])}, slow, 400, text='[90B6] = time the motor has been holding the valves open, counted every 24th pass')
    OP = {**TGV_OK, 0x90BE: ('b', B), 0x90B6: ('h', [0, 99, 100, 101]), 0x90AC: ('h', [0, 12, 13, 574, 575]), 0x90AE: ('h', [0, 48, 49, 399, 400]), 0x6458: ('f', (0., 100.)), 0x645C: ('f', (0., 100.)),
          0x910A: ('b', [0, 0, 0, 2]), 0x910B: ('b', [0, 0, 0, 2]), 0x910C: ('b', [0, 0, 0, 2]), 0x90C2: ('b', B), 0x90BC: ('b', B), 0x90BA: ('b', B), 0x90C5: ('b', B), 0x90C6: ('b', B), 0x90BB: ('b', B)}
    def op(x):
        if x[0x910A] or x[0x910B] or x[0x910C]: return {0x90C2: 0, 0x90BA: None, 0x90BC: None, 0x90BB: None}
        if x[0x90B6] > 100: return {0x90BA: 1, 0x90BB: 0, 0x90C2: None}
        if not x[0x90BE]: return {0x90BA: 0, 0x90BB: 1, 0x90BC: 0, 0x90C2: int(x[0x90AC] >= 575)}
        return {0x90BA: 0, 0x90BB: 0, 0x90C2: 0, 0x90BC: 1 if x[0x90AE] >= 400 else None}
    K.fuzz('C4', 0x60C04, OP, op, 800, text='opening [90BB] = 1, [90C2] = open travel over; closing: [90BC] = closed travel over; [90BA] = short closing pulse after 100 counts of [90B6]')
    def first(x):
        if x[0x90BD]: return {0x90BD: 1}
        return {0x90BD: int(x[0x90AC] >= 575) if x[0x90C1] else int(x[0x90AE] >= 400)}
    K.fuzz('C5', 0x60AC4, {0x90BD: ('b', B), 0x90C1: ('b', B), 0x90AC: ('h', [0, 574, 575]), 0x90AE: ('h', [0, 399, 400]), 0x90C5: ('b', [0]), 0x90C6: ('b', [0])}, first, 300, text='[90BD] = the first travel after key-on is over')
    K.fuzz('C6', 0x60912, {0x6468: ('f', (0., 40.)), 0x646C: ('f', (0., 40.)), 0x21BC: ('f', [300.]), 0x21C4: ('f', [300.]), 0x21AC: ('f', [10.]), 0x21B4: ('f', [12.]), 0x911D: ('b', B), 0x911E: ('b', B)},
           lambda x: (lambda a, b: {0x911D: a, 0x911E: b, 0x90C6: a | b})(*[hyst(x[v] < x[s] + c('f', 0xD9AEC), x[v] >= x[s] + c('f', 0xD9AF0), x[o]) for v, s, o in ((0x6468, 0x21AC, 0x911D), (0x646C, 0x21B4, 0x911E))]), 400,
           text='[90C6] = a valve is at its learned low stop (within 1, released at 2)')
    K.fuzz('C7', 0x611EC, {0x90A0: ('f', (0., 12.))}, lambda x: {0x90C3: int(x[0x90A0] < 6.25)}, 100, text='[90C3] = few enough valve moves per km')
    def dwell(x):
        lim = M.tab(0xAF630)(x[0x90E8]); t = hyst(x[0x85E4] < lim, x[0x85E4] >= M.tab(0xAF644)(x[0x90E8]), x[0x9116]); m = hyst(x[0x90F0] < 45, x[0x90F0] >= 50, x[0x9117])
        if not t or not m or x[0x5E96]: return {0x90B2: 0, 0x90C8: 0}
        hold = (x[0x910D] == 2 or x[0x910E] == 2) and not x[0x9121] and not x[0x9114]
        if hold or (not x[0x90C3] and not x[0x90B2]): return {0x90B2: 0, 0x90C8: 1}
        return {0x90B2: up(x[0x90B2]), 0x90C8: 0}
    K.fuzz('C8', 0x60ECC, {0x65F6: ('b', [0]), 0x5E96: ('b', [0, 0, 1]), 0x85E4: ('f', (20., 220.)), 0x90E8: ('f', (600., 3600.)), 0x90F0: ('f', (30., 60.)), 0x90E4: ('f', [20.]), 0x9116: ('b', B), 0x9117: ('b', B), 0x910D: ('b', [0, 0, 2]), 0x910E: ('b', [0, 0, 2]),
           0x9121: ('b', B), 0x9114: ('b', B), 0x90C3: ('b', B), 0x90B2: ('h', [0, 10, 65535])}, dwell, 1200, text='[90C8] = load fits the Cruise maps but a fault or too many valve moves holds them off')
    # --- D: cams, permission and zero learning
    LIM = {0x6624: ('f', (-50., 9000.)), 0x6350: ('f', (-10., 130.)), **{a: ('b', B) for a in range(0x9134, 0x913A)}}
    f = lambda a: c('f', a)
    K.fuzz('D1', 0x61514, LIM, lambda x: {0x9134: hyst(x[0x6624] >= f(0xD9F9C), x[0x6624] < f(0xD9F98), x[0x9134]), 0x9135: hyst(x[0x6624] < f(0xD9FA0), x[0x6624] >= f(0xD9FA4), x[0x9135]),
           0x9136: hyst(x[0x6350] < 0, x[0x6350] >= 5, x[0x9136]), 0x9137: hyst(x[0x6350] >= 115, x[0x6350] < 110, x[0x9137]), 0x9138: hyst(x[0x6624] < 200, x[0x6624] >= 300, x[0x9138]), 0x9139: hyst(x[0x6624] >= 8600, x[0x6624] < 8500, x[0x9139])}, 2000,
           text=f'limits: learn rpm from {f(0xD9F9C):.0f} ({f(0xD9F98):.0f}) up to {f(0xD9FA0):.0f} ({f(0xD9FA4):.0f}); cam off below 0 C, from 115 C, below 200 rpm, from 8600 rpm')
    PER = {0x6455: ('b', [0, 1, 1, 1]), 0x9128: ('b', [0, 0, 0, 1]), 0x85D7: ('b', [0, 1, 1]), 0x6624: ('f', [150., 800., 800., 800., 1150., 3000., 9000.]), 0x6350: ('f', [-5., 50., 85., 85., 85., 105., 120.]), 0x67EC: ('h', [0, 124, 125, 1249, 1250, 9000, 9000, 9000]), 0x65FC: ('f', [0., 10.]), 0x9130: ('h', [0, 9, 10, 1250, 1250])}
    def per(x, g):
        s = tuple(g(a) for a in range(0x9124, 0x9128)); off = any(g(a) for a in range(0x9136, 0x913A)) or x[0x67EC] < 125
        if not x[0x6455]: return (s == (0, 1, 0, 0), 'no signal', s)
        if x[0x9128]: return (s == (0, 0, 0, 1), 'duty trouble', s)
        if s[0]: return (s == (1, 0, 0, 0) and x[0x85D7] == 1 and g(0x9134) == g(0x9135) == 1 and x[0x65FC] < 2, 'idle learning', s)
        return (s == ((0, 1, 0, 0) if off else (0, 0, 1, 0)), 'off' if off else 'run', s)
    after('D2', 0x61522, PER, per, 1000, 'exactly one of [9124] idle learning, [9125] cams off, [9126] cams run, [9127] dropped after duty trouble')
    K.fuzz('D3', 0x61B60, {0x36E8: ('h', [P(1)]), 0x91B6: ('b', [1])}, lambda x: {0x36E8: P(0), 0x91B6: 0}, 5, text='memory lost: both learned flags cleared')
    K.fuzz('D4', 0x61F02, {0x971B: ('b', B), 0x91B6: ('b', B), 0x36E8: ('h', [P(0), P(1)])}, lambda x: {0x36E8: P(0) if x[0x971B] else P(1) if x[0x91B6] else None}, 100, text='[36E8] = 1 kept when learned, 0 on a cam code')
    def done(x):
        if x[0x971B]: return {0x91B6: 0}
        if x[0x91B6]: return {0x91B6: 1}
        ok = x[0x91B4] and abs(x[0x9154] - x[0x36D8]) < .5 and abs(x[0x9158] - x[0x36E0]) < .5
        return {0x91B6: int(ok and up(x[0x91BA]) > 63)}
    K.fuzz('D5', 0x61E70, {0x971B: ('b', [0, 0, 1]), 0x91B6: ('b', [0, 0, 1]), 0x91B4: ('b', B), 0x91BA: ('h', [0, 62, 63, 64]), 0x9154: ('f', (29.3, 30.7)), 0x9158: ('f', (29.7, 30.3)), 0x36D8: ('f', [30.]), 0x36E0: ('f', [30.])}, done, 600, text='[91B6] = both rest angles agree with the learned ones within 0.5 for 64 passes')
    after('D6', 0x61C20, {0x91B5: ('b', B), 0x91C0: ('b', B), 0x914C: ('f', (40., 60.)), 0x9150: ('f', (40., 60.)), 0x9154: ('f', [30.]), 0x9158: ('f', [30.])}, lambda x, g: (g(0x91B4) == int(x[0x91B5] and g(0x91C0) and x[0x914C] < 50 and x[0x9150] < 50), g(0x91B4)), 400, '[91B4] = a learning step is made this pass')
    Q = {0x8E09: 0x91BC, 0x5BE2: 0x91BD, 0x65BF: 0x91BE, 0x65C0: 0x91BF}
    def still(x):
        ok = x[0x9124] and abs(x[0x915C]) <= 1 and abs(x[0x9160]) <= 1 and all(x[a] == x[b] for a, b in Q.items()); n = up(x[0x91B8]) if ok else 0
        return {0x91B8: n, 0x91B5: 0 if not ok else 1 if n > 63 else None}
    K.fuzz('D7', 0x61DA0, {0x9124: ('b', [0, 1, 1]), 0x915C: ('f', (-1.2, 1.2)), 0x9160: ('f', (-1.2, 1.2)), **{a: ('b', [1, 1, 1, 0]) for a in (*Q, *Q.values())}, 0x91B8: ('h', [0, 62, 63, 64, 65535]), 0x91B5: ('b', B)}, still, 1500, text='[91B5] = idle learning allowed, cams still and no load switch change for 64 passes')
    # --- E: cam duty and feedback
    def mode(x):
        if x[0x9127] and x[0x91D4] < 63 or x[0x9124] or x[0x9125] or x[0x971B]: return 1
        return 4 if x[0x9127] else 5 if x[0x91F9] else 6
    def md(x, g):
        m, d = mode(x), g(0x91C4, 'f'); cl = lambda v: min(max(v, 9.36), 99.998)
        w = {1: 9.36, 6: 9.36, 4: d, 5: cl(x[0x9288] + x[0x91E0] + x[0x92AC])}[m]
        return (g(0x91D7) == m and abs(d - w) < .01, m)
    after('E1', 0x61FEA, {0x9127: ('b', [0, 0, 1]), 0x91D4: ('h', [0, 62, 63, 200]), 0x9124: ('b', [0, 0, 0, 1]), 0x9125: ('b', [0, 0, 0, 1]), 0x971B: ('b', [0, 0, 0, 1]), 0x91F9: ('b', B), 0x9288: ('f', (25., 52.)), 0x91E0: ('f', (-30., 60.)), 0x92AC: ('f', (-10., 10.)), 0x91C4: ('f', [33.]), 0x91C8: ('f', [33.])},
          md, 800, '[91D7] = where the duty comes from: 1 parked, 4 cleaning pulses after duty trouble, 5 hold duty + feedback + quick term, 6 parked because feedback is off')
    K.fuzz('E2', 0x623EC, {0x6624: ('f', (400., 3200.)), 0x924C: ('f', (0., 5.)), 0x912C: ('f', (50., 70.)), **{a: ('b', B) for a in (0x922D, 0x922E, 0x922F)}}, lambda x: {0x922D: hyst(x[0x6624] > 500, x[0x6624] <= 450, x[0x922D]), 0x922E: int(x[0x6624] >= 3000), 0x922F: hyst(x[0x924C] > 3, x[0x924C] <= 2, x[0x922F])}, 600,
           text='[922D] rpm over 500, [922E] rpm from 3000, [922F] target over 3 degrees')
    FBK = {0x9126: ('b', [0, 1, 1, 1]), 0x67EC: ('h', [1249, 1250, 5000]), 0x912C: ('f', [50., 80.]), 0x36E8: ('h', [P(0), P(1), P(1)]), 0x6364: ('f', [20., 95.]), 0x6624: ('f', [440., 1500., 3500.]), 0x924C: ('f', [0., 10.]), 0x91F8: ('b', [0, 7, 255])}
    def fb(x, g):
        on = x[0x9126] and x[0x67EC] >= 1250 and x[0x912C] >= 60 and x[0x36E8] == P(1) and (x[0x6364] < 90 or x[0x6624] > 500) and (x[0x924C] > 3 or x[0x6624] >= 3000)
        return (g(0x91F9) == int(bool(on)) and g(0x91F8) == (min(x[0x91F8] + 1, 255) if on else x[0x91F8]) and (not on or g(0x9214, 'f') == 1.), g(0x91F9))
    after('E3', 0x623FE, FBK, fb, 800, '[91F9] = cam feedback works: cams run, 10 s since start, 60 C, learned, and target over 3 degrees or 3000 rpm; [91F8] counts its passes to 255; [9214] = 1.0')
    K.fuzz('E4', 0x62A8E, {0x65C2: ('b', B), 0x927A: ('b', B), 0x3654: ('f', (40., 90.)), 0x8E38: ('f', [20.]), 0x364C: ('f', [0., 50.]), 0x925A: ('b', B)}, lambda x: {0x925A: int(x[0x65C2] and not x[0x927A] and x[0x3654] - x[0x8E38] >= 40), 0x927A: x[0x65C2]}, 400, text='[925A] = one pass long at the start switch edge when [3654] is 40 above [8E38]')
    K.fuzz('E5', 0x62A46, {0x61F4: ('b', [0, 128]), 0x65FC: ('f', (0., 100.)), 0x65C5: ('b', B), 0x65C0: ('b', B), 0x9259: ('b', B)}, lambda x: {0x9259: 0}, 200, text='[9259] = 0 always: its speed limit is -10 km/h')
    HD = {0x91F9: ('b', [0, 1, 1]), 0x9230: ('f', [2., 20.]), 0x9234: ('f', [20.]), 0x9298: ('f', [20.]), 0x929C: ('f', [20.]), 0x92A8: ('h', [0, 62, 63, 500]), 0x92AC: ('f', [0., 0., 3.]), 0x92A0: ('f', [20., 25.]), 0x92A4: ('f', [20., 25.]), 0x9164: ('f', [20.]), 0x9168: ('f', [20.]), 0x9280: ('f', [40.]), 0x9284: ('f', [40.]), 0x9288: ('f', [40.]), 0x928C: ('f', [40.]), 0x91C4: ('f', [40., 45.]), 0x91C8: ('f', [40., 45.]), 0x91E0: ('f', [5.]), 0x91E4: ('f', [5.]), 0x9294: ('b', B)}
    def hd(x):
        if not x[0x91F9] or x[0x9230] <= 3 or x[0x92AC] or x[0x92A8] + 1 <= 63: return {0x9294: 0}
        return {0x9294: 1 if (x[0x92A0] == 20 and x[0x91C4] == 45) or (x[0x92A4] == 20 and x[0x91C8] == 45) else None}
    K.fuzz('E6', 0x62F08, HD, hd, 1200, text='[9294] = the hold duty is being corrected: steady target for 64 passes, cam still, duty away from it')
    for s, e_, er, sp, out in (('E7', 0x63150, 0x9184, 0x92BC, 0x92AC), ('E8', 0x631FC, 0x9188, 0x92C0, 0x92B0)):
        K.fuzz(s, e_, {0x91F9: ('b', [0, 1, 1]), er: ('f', (-10., 10.)), sp: ('f', (-10., 10.)), 0x6624: ('f', [2000.]), 0x912C: ('f', [80.]), out: ('f', [7.])},
               lambda x: {out: x[sp] * (1.5 if x[sp] < 0 else 1.25) if x[0x91F9] and abs(x[er]) > 5 and abs(x[sp]) > 5 else 0.}, 400, text=f'[{out:04X}] = quick duty term: 1.25 (behind) or 1.5 (ahead) x fast error part, only when both are over 5 degrees')
    def split(x, g):
        a, o = x[0x9188], x[0x92DC]; flip = (o > 0) != (a > 0) and o * a < 0
        s = 0. if flip else .6 * a + .4 * x[0x92C8]; s = s if flip else min(max(s, min(a, 0.)), max(a, 0.))
        r = [(k, round(g(k, 'f'), 3)) for k in (0x92C0, 0x92C8)]
        return ((flip or abs(g(0x92C0, 'f') - (a - s)) < .01) and abs(g(0x92C8, 'f') - s) < .01 and abs(g(0x92DC, 'f') - a) < .001, flip)
    after('E9', 0x63312, {0x9188: ('f', (-10., 10.)), 0x92DC: ('f', (-10., 10.)), 0x92C8: ('f', (-10., 10.))}, split, 600, '[92C0] = error less its smoothed value [92C8] (smoothing restarts at 0 when the sign flips)')
    K.fuzz('E10', 0x634F2, {0x643C: ('f', (0., 1.)), 0x6448: ('f', (0., 1.)), 0x92F0: ('f', (0., 1.)), 0x92F4: ('f', (0., 1.)), 0x9300: ('f', (0., 1.)), 0x9304: ('f', (0., 1.))},
           lambda x: {0x92F8: ('f', x[0x9300] - (.35 * x[0x643C] + .65 * x[0x92F0])), 0x92FC: ('f', x[0x9304] - (.35 * x[0x6448] + .65 * x[0x92F4]))}, 300, text='[92F8] [92FC] = expected valve current less the smoothed measured one')
    K.same('F1', [(0x5E96C, 0x5E99E), (0x5F022, 0x5F62A), (0x5F954, 0x60044), (0x602DC, 0x6035A), (0x60568, 0x61468), (0x61514, 0x62310), (0x623EC, 0x63550), (0xD9AC4, 0xD9B54), (0xD9E5C, 0xDA018)])
    K.done()
