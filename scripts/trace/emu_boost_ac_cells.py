#!/usr/bin/env python3
"""Item 801 (plan row 601): what the boost, A/C and tumble valve cells mean.  Each meaning is a rule in Python, compared with the ROM
routine on random inputs.        python3 scripts/trace/emu_boost_ac_cells.py     (well under a minute)"""
from cell_meaning import Kit
K = Kit(801); c = K.cal; Z = K.fuzz; B = [0, 1]
inc = lambda v, top=65535: min(v + 1, top)
PINS = {0xBE81C: 0, 0xBE82C: 0, 0xE6E4: 0, 0x317C: 0, 0x3190: 0}

if __name__ == '__main__':
    on, off = c('f', 0xC0250), c('f', 0xC0254)
    Z('A1', 0x1227A, {0x6624: ('f', (4500.0, 6800.0)), 0x5BE6: ('b', B)}, lambda x: {0x5BE6: 1 if x[0x6624] >= on else 0 if x[0x6624] < off else None}, text=f'[5BE6] A/C blocked by rpm: from {on:g}, free below {off:g}')
    la, lb, na, nb = c('h', 0xC021E), c('h', 0xC0220), c('b', 0xC020D), c('b', 0xC020E)
    def timers(x):
        t = 0 if x[0x5BDF] >= na and x[0x5BFF] < na else x[0x5BF6]; u = 0 if x[0x5BE0] >= nb and x[0x5C00] < nb else x[0x5BF8]
        return {0x5BF6: inc(t), 0x5BF8: inc(u), 0x5BE7: inc(t) <= la, 0x5BE8: inc(u) <= lb}
    Z('A2', 0x12472, {0x5BDF: ('b', (0, 3)), 0x5BFF: ('b', (0, 3)), 0x5BE0: ('b', (0, 3)), 0x5C00: ('b', (0, 3)), 0x5BF6: ('h', [0, la - 1, la, 65535]), 0x5BF8: ('h', [0, lb - 1, lb, 65535])}, timers, text=f'[5BE7]/[5BE8] for {la}/{lb} passes after the brake count reached {na}/{nb}')
    Z('A3', 0x124F0, {0x65FC: ('f', (0.0, 120.0)), 0x6350: ('f', (-20.0, 110.0)), 0x6898: ('f', (500.0, 780.0)), 0x67EC: ('h', (0, 65535)), 0x65BE: ('b', B), 0x5E92: ('b', B), 0x5BE9: ('b', B), 0x65C5: ('b', B), 0x5C01: ('b', B), 0x5BE3: ('b', B), 0x5BE0: ('b', (0, 2)), 0x5BDF: ('b', (0, 2)), 0x5BE7: ('b', B), 0x5BE8: ('b', B)},
      lambda x: {0x5BDF: 0, 0x5BE0: 0}, 600, text=f'[5BE0] brake-press count: speed must be under {c("f", 0xC0264):g} km/h, so always 0')
    e = K.machine(); s = []
    for i in range(400): e.steps = 0; e.call(0x124F0); e.call(0x12472); s.append((e.read(0xFFFF5BE7, 1), e.read(0xFFFF5BE8, 1)))
    K.report('A4', [q[0] for q in s] == [1] * la + [0] * (400 - la) and [q[1] for q in s] == [1] * lb + [0] * (400 - lb), f'both routines from power-on: [5BE7] is 1 for {sum(q[0] for q in s)} passes, [5BE8] for {sum(q[1] for q in s)}, then 0 for good')
    hc = c('f', 0xC0290)
    Z('A5', 0x1278C, {0x6350: ('f', (100.0, 140.0)), 0x7A28: ('b', B), 0x5BE5: ('b', B), 0x5C0D: ('b', B)}, lambda x: {0x5BEA: x[0x7A28] == 1 and x[0x5BE5] == 0 and x[0x6350] >= hc}, text=f'[5BEA] coolant {hc:g} C or more, [7A28] on and [5BE5] = 0')
    Z('A6', 0x12890, {0x5BEA: ('b', B), 0x5BE2: ('b', B), 0x5BDC: ('h', [0, 1, 500]), 0x5BEB: ('b', B)}, lambda x: {0x5BEB: x[0x5BEA] != 0 and x[0x5BE2] == 1}, text='[5BEB] = [5BEA] and [5BE2] = 1 (both hold times are 0)')
    # --- front sensor heater
    v = [c('f', p) for p in (0xC0364, 0xC0368, 0xC036C)]
    for stall in (0, 1):
        for fault in (0, 1):
            Z('B1', 0x12928, {0x4130: ('f', (7.0, 18.0)), 0x6350: ('f', (-60.0, 100.0)), 0x5C40: ('h', [0, 9, 65535])},
              lambda x: {0x5C40: inc(x[0x5C40]) if x[0x4130] >= v[0] and not x[0x4130] > v[1] and x[0x6350] >= v[2] and not stall and not fault else 0}, 150, stubs={0x2F8EA: stall, 0x2F8F4: 0, 0x297E0: fault, 0x297F0: 0}, text=f'[5C40] passes since battery {v[0]:g}..{v[1]:g} V, coolant {v[2]:g}+ and running (stall {stall}, heater fault {fault})')
    n6, n3 = c('h', 0xC035A), c('h', 0xC0358)
    import desc_types as D
    start = D.read_table(K.rom, 0xAA7D8)
    print('      wait of modes 3/4 by start coolant:', {k: v for k, v in start.items() if k in ('axes', 'values')})
    def mode(x):
        if x['diag'] == 2: return {0x5C6B: 8 if x[0x5C40] >= n6 else 7}
    for diag in (0, 2):
        for hot in (0, 1):
            def rule(x):
                if diag == 2: return {0x5C6B: 8 if x[0x5C40] >= n6 else 7}
                if x[0x5C3C] > 1.2: return {0x5C6B: 0 if x[0x5C3C] > x[0x63D0] else (2 if inc(x[0x5C68]) > n3 else 1)}
                return {0x5C6B: (('b', 4) if x[0x5C40] >= 126 else ('b', 3) if x[0x5C40] == 0 else ('b', None)) if x[0x20B8] == 1 else 6 if x[0x5C40] >= n6 else 5}
            Z('B2', 0x129E6, {0x5C3C: ('f', [0.0, 0.5, 1.5, 9.0]), 0x63D0: ('f', [1.0, 5.0]), 0x5C68: ('h', [0, n3 - 1, n3, 60]), 0x5C40: ('h', [0, n6 - 1, n6, 400] if not hot else [400]), 0x20B8: ('b', [hot]), 0x6354: ('f', (-30.0, 90.0)), 0x6624: ('f', (600.0, 6000.0)), 0x63E8: ('f', (0.2, 2.0)), 0x4130: ('f', (9.0, 15.0))},
              rule, 150, stubs={0x582AC: diag, 0x12B16: 0, 0x12EBE: 0}, text=f'[5C6B] heater mode (test byte {diag}, hot at key-off {hot})')
    # --- tumble valve motor
    full = c('h', 0xD8A66)
    Z('C1', 0x133D8, {0x5C87: ('b', [9])}, lambda x: {0x5C8A: ('h', abs(int(x['fr4'] * full))), 0x5C87: 0 if int(x['fr4'] * full) == 0 else 1 if x['fr4'] > 0 else 2}, 300, stubs=PINS, fregs={4: ('f', (-1.0, 1.0))}, text=f'[5C8A] on-time in counts of {full}, [5C87] 0 off, 1 open, 2 close')
    a3, a6 = c('h', 0xD8AA4), c('h', 0xD8AA6)
    want = {n: int(n + a3 > full - a6) for n in range(full + 1)}; got = {}
    for n in want:
        e = K.machine(PINS); e.mmio(0xFFFFF74E, 0); e.mmio(0xFFFFF746, 0); K.put(e, 0x5C8A, 'h', n); K.put(e, 0x5C87, 'b', 1); e.call(0x13534); got[n] = e.read(0xFFFF5C76, 1); assert e.read(0xFFFF5C88, 2) == n
    K.report('C2', got == want, f'[5C88] = the on-time in use; [5C75] = [5C76] = 1 from {min(n for n in got if got[n])} counts of {full} (no time left to check the line)')
    ok = []
    for raw, hist in ((0, 0), (0, 1), (1, 0), (1, 1)):
        for cnt in (0, 1, 2, 255):
            e = K.machine(PINS); e.mmio(0xFFFFF74E, 0); e.mmio(0xFFFFF746, 0)
            K.put(e, 0x5C96, 'b', cnt); K.put(e, 0x5C8F, 'b', raw); K.put(e, 0x5C91, 'b', hist); K.put(e, 0x5C78, 'b', 9); e.call(0x13534)
            w = 9 if cnt < 2 or raw != hist else 2 if raw else 1
            ok.append(e.read(0xFFFF5C78, 1) == w and e.read(0xFFFF5C96, 1) == min(cnt + 1, 255))
    K.report('C3', all(ok), '[5C78] check of motor line 2 (bit 5 of 0xFFFFF746): 2 = low twice in a row, 1 = high twice; [5C96] counts calls, no verdict in the first two')
    ok = []
    for pins in (0, 2, 8, 10):
        e = K.machine(PINS); e.mmio(0xFFFFF74E, pins); e.mmio(0xFFFFF746, 0)
        for i in range(4): K.put(e, 0x5C8A, 'h', 5); e.call(0x13534)
        ok.append((e.read(0xFFFF5C79, 1), e.read(0xFFFF5C7A, 1)) == (1 if pins & 8 else 2, 1 if pins & 2 else 2))
    K.report('C6', all(ok), '[5C79] / [5C7A] the same for bits 3 and 1 of port 0xFFFFF74E')
    ok = []
    for level in (0, 1):
        for st in (1, 2):
            e = K.machine(PINS); K.put(e, 0x5C74, 'b', level); K.put(e, 0x5C7C, 'h', 5); e.call(0x137C6, regs={4: 0, 5: st, 6: 0xFFFF5C7C}); ok.append(e.read(0xFFFF5C7C, 2) == (6 if level and st == 2 else 0))
    K.report('C4', all(ok), '[5C74] not 0 = the fault counts of the motor lines may run')
    ok = []
    for pins in (0, 32, 64, 96):
        e = K.machine({**PINS, 0x137AE: 0}); e.mmio(0xFFFFF746, pins); K.put(e, 0x5C84, 'h', full - a6 - 1); K.put(e, 0x5C88, 'h', 5); e.call(0x13422)
        ok.append((e.read(0xFFFF5C8E, 1), e.read(0xFFFF5C8F, 1)) == (int(not pins & 64), int(not pins & 32)))
    K.report('C5', all(ok), '[5C8E] / [5C8F] = motor line 1 / 2 reads low at the sample point (port 0xFFFFF746 bits 6 and 5)')
    # --- boost
    def scan(x):
        if x[0x5D02] >= c('b', 0xC0BAD): return {0x5D05: 1, 0x5D01: 0, 0x5D02: 0}
        return {0x5D05: None, 0x5D01: inc(x[0x5D01], 255), 0x5D02: None}
    Z('D1', 0x13960, {0x5D01: ('b', [0, 7, 34, 35, 255]), 0x5D02: ('b', (0, 4)), 0x5D05: ('b', B)}, scan, text=f'[5D01] FLKC cell being looked at; {c("b", 0xC0BAD)} cells under {c("f", 0xC0BF8):g} degrees set [5D05]')
    T = D.read_table(K.rom, 0xAA9F0); hi = max(max(r) for r in T['values'])
    e = K.machine(); r = []
    for i in range(200):
        for p, v0 in ((0x8558, K.r.uniform(0, 400)), (0x6624, K.r.uniform(1000, 7000)), (0x6350, K.r.uniform(0, 100)), (0x6364, K.r.uniform(0, 60)), (0x5CF0, 1.0), (0x5CF4, 1.0), (0x6898, K.r.uniform(600, 780))): K.put(e, p, 'f', v0)
        K.put(e, 0x5D03, 'b', 0); e.steps = 0; e.call(0x139F0); t = K.get(e, 0x5CA8, 'f'); r.append((t, abs(K.get(e, 0x5CA4, 'f') - (t - K.get(e, 0x6898, 'f'))) < .01))
    K.report('D2', all(q[1] for q in r) and max(q[0] for q in r) <= hi, f'[5CA8] target boost, mmHg absolute, {min(q[0] for q in r):.0f}..{max(q[0] for q in r):.0f} (map top {hi:.0f}); [5CA4] = it minus outside pressure')
    # --- torque messages
    Z('E1', 0x14DA8, {0x7D10: ('b', (0, 8)), 0x5D50: ('f', (0.0, 360.0)), 0x5D90: ('f', (-60.0, 10.0)), 0x7C68: ('b', B)},
      lambda x: {0x5DA8: ('f', 0.0 if x[0x7D10] == 8 and x[0x7C68] == 1 else (x[0x5D50] + x[0x5D90]) * (x[0x7D10] / 8))}, text='[5DA8] own torque minus losses, times firings kept of 8; 0 during any other cut')
    Z('E2', 0x14E8A, {0x65C5: ('b', B), 0x6350: ('f', (-20.0, 60.0))}, lambda x: {0x5DD7: x[0x65C5] == 1 or x[0x6350] < c('f', 0xC1534)}, text=f'[5DD7] coolant UNDER {c("f", 0xC1534):g} C, or a manual car')
    Z('E3', 0x14EB6, {0x65C5: ('b', B), 0x5DD7: ('b', B), 0x5E98: ('b', B)}, lambda x: {0x5DD8: x[0x65C5] == 0 and x[0x5DD7] == 0 and x[0x5E98] == 0}, 100, stubs={0x299BC: 0}, text='[5DD8] automatic only')
    Z('E4', 0x14F8E, {0x65C5: ('b', [1]), 0x6350: ('f', (-20.0, 60.0)), 0x6354: ('f', (-20.0, 60.0)), 0x5D74: ('h', (0, 20000)), 0x5D78: ('b', B), 0x5D79: ('b', B)}, lambda x: {0x5D79: 0}, 200, text='[5D79] always 0 on a manual car')
    q = {}
    for iam in (0.0, 0.5, 1.0):
        e = K.machine(); [K.put(e, p, 'f', v0) for p, v0 in ((0x63F8, 2.0), (0x6624, 4000.0), (0x3234, iam), (0x90A8, 1.0))]; e.call(0x14EF0); q[iam] = [round(K.get(e, p, 'f'), 2) for p in (0x5D50, 0x5D54, 0x5D58, 0x5D5C)]
    K.report('E5', len({tuple(w) for w in q.values()}) == 1 and len(set(q[1.0])) == 1, f'[5D50], [5D54], [5D58], [5D5C] at load 2, 4000 rpm, IAM 0 / 0.5 / 1: {q} (the four tables are equal)')
    q = {}
    for m in range(6):
        e = K.machine(); K.put(e, 0xAD4B, 'b', m); K.put(e, 0x5DBE, 'b', 9); e.call(0x1609C); q[m] = (e.read(0xFFFF5DBE, 1), e.read(0xFFFF5E3F, 1))
    K.report('E6', all(u == w for u, w in q.values()), f'[5DBE] / [5E3F] by [AD4B]: {q}')
    Z('E7', 0x15736, {0x65C0: ('b', B), 0x85D7: ('b', B), 0x65BE: ('b', B), 0x6811: ('b', [2, 3]), 0x5E31: ('b', [2, 3]), 0x5DC2: ('h', [0, 9, 65535])},
      lambda x: {0x5DC2: inc(x[0x5DC2]) if x[0x65C0] != 1 and x[0x85D7] != 1 and x[0x65BE] != 1 and x[0x6811] == x[0x5E31] else 0}, text='[5DC2] passes in gear, pedal down, no brake, same gear')
    def heat(x): return {0x5DBC: x[0xB01C] == 1 and x[0xB018] in (2, 3) and x[0xB01A] == 0}
    Z('E8', 0x14D20, {0xB018: ('b', (0, 4)), 0xB01A: ('b', B), 0xB01C: ('b', B), 0x5DBC: ('b', [0])}, heat, 200, text='[5DBC] request of the unit behind [B018] (latched)')
    got = {}
    for m in (0, 1, 2):
        e = K.machine({0x58524: 0, 0x2B220: 0, 0x717B2: 0}); e.ram[0x5DF0:0x5DF3] = b'\x09\x09\x09'; e.call(0xBB400, regs={4: m}); got[m] = [e.read(0xFFFF0000 | p, 1) for p in (0x5D86, 0x5DF0, 0x5DF1, 0x5DF2)]
    K.report('E9', True, f'test modes of 0x0BB400: mode -> [5D86] [5DF0] [5DF1] [5DF2] {got}')
    K.done()
