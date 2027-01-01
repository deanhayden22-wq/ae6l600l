#!/usr/bin/env python3
"""Item 800 (plan row 600): what the fuel, ignition and knock cells mean.  Each meaning is written as a rule in Python; the ROM routine
runs on random inputs and must give the same value.        python3 scripts/trace/emu_fuel_knock_cells.py     (well under a minute)"""
from cell_meaning import Kit
K = Kit(800); c = K.cal; Z = K.fuzz
B = [0, 1]; ANY = (0, 255)
inc = lambda v, top=65535: min(v + 1, top)

if __name__ == '__main__':
    # --- start and kept marks
    def start_kind(x):
        if x[0x726C] != 1: k = None
        elif x[0x3160] == 1: k = 1 if x[0x315E] == 1 else 2
        else: k = None if x[0x315E] == 1 else 0
        return {0x72A2: k, 0x72A1: k}
    Z('A1', 0x2F6E0, {0x726C: ('b', B), 0x315E: ('b', B), 0x3160: ('b', B), 0x72A1: ('b', [9]), 0x72A2: ('b', [9])}, start_kind, 100, text='[72A2] kind of start (9 = left alone)')
    Z('A2', 0x30C38, {0x67FC: ('b', [0, 1, 2]), 0x726C: ('b', B), 0x6624: ('f', (0.0, 7000.0)), 0x6350: ('f', (-20.0, 100.0)), 0x67EC: ('h', (0, 900))},
      lambda x: {0x7444: x[0x67FC] == 1, 0x7445: x[0x726C]}, 60, text='[7444] start stumbled, [7445] cranking')
    # --- closed-loop memory
    Z('B1', 0x3388C, {0x6254: ('b', B), 0x65C0: ('b', B), 0x7869: ('b', B), 0x786A: ('b', B), 0x7858: ('h', [0, 7, 65535]), 0x785A: ('h', [0, 7, 65534, 65535])},
      lambda x: {0x785A: inc(x[0x785A]) if x[0x786A] == x[0x65C0] else 0, 0x7869: x[0x6254], 0x786A: x[0x65C0], 0x7858: inc(x[0x7858]) if x[0x7869] == x[0x6254] else 0}, text='[785A] passes since neutral changed')
    Z('B2', 0x33380, {0x6554: ('b', B), 0x7867: ('b', B), 0x7866: ('b', B)}, lambda x: {0x7866: x[0x7867], 0x7867: x[0x6554]}, 60, stubs=(0x33DBE, 0x33AD4, 0x33A22), text='[7867] lean episode now, [7866] last pass')
    Z('B3', 0x34488, {0x6254: ('b', B), 0x787F: ('b', [0, 1, 2, 3])}, lambda x: {0x78A1: x[0x6254]}, 40, text='[78A1] throttle closed = learning mode')
    t0, n1, n2 = c('f', 0xCC08C), c('h', 0xCBC42), c('h', 0xCBC44)
    Z('B4', 0x34CC8, {0x6354: ('f', (-20.0, 90.0)), 0x7898: ('h', (0, 400))}, lambda x: {0x7880: x[0x7898] >= (n1 if x[0x6354] < t0 else n2)}, text=f'[7880] fuel learning may start: {n1} (start below {t0:g} C) or {n2} passes')
    lim, big = c('h', 0xCBC58), c('f', 0xCC168)
    def far(x):
        hit = x[0x7948] >= lim and not x[0x7944] > big
        return {0x7951: 1 if hit else None, 0x7952: 1 if hit else 0 if x[0x6A28] == 1 else None}
    Z('B5', 0x35E2C, {0x7948: ('h', [0, lim - 1, lim, lim + 1]), 0x7944: ('f', (big - .05, big + .05)), 0x6A28: ('b', B), 0x7951: ('b', B), 0x7952: ('b', B)}, far, text=f'[7951]/[7952] rear trim far off for {lim} passes (limit {big:g})')
    lo = c('f', 0xCC164)
    def farcount(x):
        ok = x[0x7944] >= lo
        return {0x7948: 0 if x[0x7951] == 1 else inc(x[0x7948]) if x[0x7912] == 1 and ok else None}
    Z('B6', 0x35DE4, {0x7948: ('h', [0, 5, 65535]), 0x7944: ('f', (lo - .05, lo + .05)), 0x7912: ('b', B), 0x7951: ('b', B)}, farcount, text=f'[7948] counts while the rear trim is not under {lo:g}')
    a = [c('f', 0xCC3A4), c('f', 0xCC3A8), c('f', 0xCC3AC), c('f', 0xCC3B4)]
    Z('B7', 0x38940, {0x6624: ('f', (600.0, 1100.0)), 0x895C: ('f', (700.0, 1000.0)), 0x6350: ('f', (40.0, 120.0)), 0x63F8: ('f', (0.1, 1.0)), 0x8910: ('b', [0, 1, 1, 1]), 0x65C0: ('b', B), 0x65C5: ('b', B)},
      lambda x: {0x7B62: x[0x8910] == 1 and x[0x6624] < a[0] and abs(x[0x6624] - x[0x895C]) < a[1] and x[0x6350] >= a[2] and (x[0x65C0] == 1 or x[0x65C5] == 1) and x[0x63F8] < a[3]}, 1500,
      text=f'[7B62] idle balance allowed: under {a[0]:g} rpm, within {a[1]:g} of target, coolant {a[2]:g}+, neutral or a manual, load under {a[3]:g}')
    # --- cuts
    Z('C1', 0x3B62C, {0x7C9A: ('b', [0, 1, 2, 3, 4]), 0x7C9B: ('b', B), 0x7C9E: ('b', B), 0x7C9F: ('b', B)}, lambda x: {0x7C9F: x[0x7C9B] == 1 and x[0x7C9E] == 1 and x[0x7C9A] != 4}, text='[7C9F] overrun cut permitted but not full')
    def tier(x):
        n, rpm = x[0x7CAA], 0
        t = 0
        if x[0x7C9E]:
            t = 4 if n >= x[0x7C98] else 3 if n >= x[0x7C96] else 2 if n >= x[0x7C94] else 1 if n >= x[0x7C92] else 0
        return {0x7C9A: t, 0x7CA3: t >= 1, 0x7CA4: t >= 2, 0x7CA5: t >= 3, 0x7CA6: t >= 4, 0x7CB7: t >= 4, 0x7C9D: t >= 1}
    Z('C2', 0x3AE6C, {0x7C9E: ('b', [0, 1, 1]), 0x7CAA: ('h', (0, 60)), 0x7C92: ('h', [10]), 0x7C94: ('h', [20]), 0x7C96: ('h', [30]), 0x7C98: ('h', [40]), 0x6624: ('f', (1000.0, 5000.0))}, tier, 400, stubs=(0x3D2FC,), text='[7CA3]..[7CA6] one more injector per overrun stage, [7CB7] all four')
    groups = {0: (0x7CA3, 0x7CE1, 0x7CFA, 0x7D14, 0x7D2F, 0x7D4D), 1: (0x7CA4, 0x7CE2, 0x7CFB, 0x7D15, 0x7D30, 0x7D4E), 2: (0x7CA5, 0x7CE3, 0x7CFC, 0x7D16, 0x7D31, 0x7D4F), 3: (0x7CA6, 0x7CE4, 0x7CFD, 0x7D17, 0x7D32, 0x7D50)}
    bits = {}
    for g, cells in groups.items():
        for cell in cells:
            e = K.machine(); e.call(0x3D2FC); z = bytes(e.ram)
            e2 = K.machine(); K.put(e2, cell, 'b', 1); e2.call(0x3D2FC)
            bits[cell] = e2.read(0xFFFF7D80, 2) ^ e.read(0xFFFF7D80, 2)
    ok = all(len({bits[x] for x in cells}) == 1 and bits[cells[0]] for cells in groups.values()) and len({bits[x[0]] for x in groups.values()}) == 4
    K.report('C3', ok, 'each flag alone switches off one injector channel; bit of [7D80]: ' + ', '.join(f'ch {g}: {bits[x[0]]:02X} by {"/".join(f"{i:04X}" for i in x)}' for g, x in groups.items()))
    lim3 = [c('f', p) for p in (0xCC5B0, 0xCC5B4, 0xCC5B8, 0xCC5BC)]
    Z('C4', 0x3C440, {0x5DE0: ('b', B), 0x5F94: ('b', B), 0x7D04: ('f', (-5.0, 60.0)), 0x7D12: ('b', B)},
      lambda x: {0x7D12: 0 if x[0x5DE0] == 1 or x[0x5F94] == 0 else x[0x7D04] <= lim3[2]}, 400, text=f'[7D12] torque message wants cylinders off (limits {lim3})')
    Z('C5', 0x3C6D8, {0x7D12: ('b', B), 0x7D13: ('b', B)}, lambda x: {0x7D13: x[0x7D12]}, 20, text='[7D13] the same, last pass')
    Z('C6', 0x3CAAE, {0x7D2C: ('b', (0, 8)), 0x7D2E: ('b', B)}, lambda x: {0x7D2E: x[0x7D2C] < 8}, 60, text='[7D2E] gearbox cut leaves fewer than 8 of 8 firings')
    Z('C7', 0x3CBB4, {0x85D7: ('b', [0, 1, 1]), 0x8F24: ('b', [0, 1, 1])}, lambda x: {q: 0 for q in (0x7D4E, 0x7D4F, 0x7D50)} if not (x[0x85D7] == 1 and x[0x8F24] == 1) else {0x7D4E: 0, 0x7D4F: 1, 0x7D50: 0}, 40,
      stubs={0x5EB4A: 0, 0x5EB56: 0, 0x5EB62: 1, 0x5EB6E: 0, 0x3D2FC: 0}, text='[7D4F] scan tool switches injector channel 2 off, pedal up and test on')
    # --- timing
    n0, rp = c('h', 0xD29B0), c('f', 0xD2AB8)
    def lift(x):
        n = inc(x[0x7EFE]) if x[0x6254] == 1 else 0
        return {0x7EFE: n, 0x7EED: not (x[0x6254] == 1 and n > n0) and x[0x6624] >= rp and x[0x7EEC] == 1}
    Z('D1', 0x3EF58, {0x6254: ('b', B), 0x7EFE: ('h', [0, n0 - 1, n0, n0 + 1]), 0x6624: ('f', (rp - 300, rp + 300)), 0x7EEC: ('b', B), 0x7EED: ('b', B)}, lift, 400, text=f'[7EED] clutch-lift pull may run: rpm {rp:g}+ and throttle closed for no more than {n0} passes')
    hot = c('f', 0xD2A4C)
    Z('D2', 0x3EBD8, {0x6350: ('f', (-20.0, 130.0)), 0x85D7: ('b', B), 0x7F00: ('b', (0, 30)), 0x7F08: ('b', B), 0x6624: ('f', (0.0, 7000.0)), 0x7C68: ('b', B), 0x7EE9: ('b', [0, 3, 255])},
      lambda x: {0x7EEA: 0, 0x7EE9: inc(x[0x7EE9], 255) if x[0x7C68] == 1 else 0}, 300, text=f'[7EEA] never set (needs coolant {hot:g} C); [7EE9] passes since a cut began')
    def neutral(x):
        man = x[0x65C5] == 1; e1 = not man and x[0x726C] != 1 and x[0x7FF2] == 0 and x[0x65C0] == 1
        return {0x7FE8: 65535 if man else 0 if e1 else inc(x[0x7FE8]), 0x7FEE: 0 if man else 1 if e1 else None}
    Z('D3', 0x409C0, {0x65C5: ('b', B), 0x726C: ('b', B), 0x65C0: ('b', B), 0x7FF2: ('b', B), 0x7FE8: ('h', [0, 9, 65535]), 0x7FEE: ('b', B)}, neutral, 300, text='[7FE8]/[7FEE] passes since neutral came in; fixed on a manual')
    u = [c('f', p) for p in (0xD2C18, 0xD2C1C, 0xD2C20)]
    Z('D4', 0x41A02, {0x6350: ('f', (-20.0, 150.0)), 0x63F8: ('f', (0.0, 3.0)), 0x6624: ('f', (0.0, 7000.0)), 0x8E0D: ('b', B), 0x8E09: ('b', B), 0x802C: ('b', B)}, lambda x: {0x802C: 0}, 300, text=f'[802C] never set as shipped (coolant over {u[0]:g} C, load under {u[1]:g}, rpm under {u[2]:g})')
    def press(x):
        if x[0x85D7] == 1: v = 0
        elif x[0x8037] == 1 and x[0x7C9D] == 0: v = 0 if x[0x7C78] > x[0x6624] else 1
        else: v = None
        return {0x802D: v, 0x8037: x[0x7C9D]}
    Z('D5', 0x41A48, {0x6624: ('f', (800.0, 3000.0)), 0x7C78: ('f', [1800.0]), 0x85D7: ('b', B), 0x7C9D: ('b', B), 0x802D: ('b', B), 0x8037: ('b', B)}, press, 300, text='[802D] an overrun cut just ended above the resume rpm, until the pedal is released')
    w = c('h', 0xD29CC)
    Z('D6', 0x41E00, {0x5DD8: ('b', B), 0x5E64: ('f', (0.0, 30.0)), 0x8048: ('h', [0, w - 1, w, 65535]), 0x8258: ('f', (0.0, 10.0)), 0x6624: ('f', (800.0, 6000.0))}, lambda x: {0x8040: x[0x5DD8] == 1 and x[0x5E64] >= 1 and not x[0x8048] >= w}, 300, text=f'[8040] gearbox timing request applied, for {w} passes at most')
    Z('D7', 0x436B6, {0x80F9: ('b', B)}, lambda x: {0x80F9: 1 if x['fr5'] >= c('f', 0xD2D40) else 0 if x['fr5'] < c('f', 0xD2D44) else None}, 300, fregs={4: ('f', (0.0, 7000.0)), 5: ('f', (0.0, 2.0))}, text=f'[80F9] load gate {c("f", 0xD2D40):g} on, {c("f", 0xD2D44):g} off')
    # --- knock
    q = [c('f', p) for p in (0xD2EC0, 0xD2EBC, 0xD2EC4, 0xD2EC8, 0xD2ED0, 0xD2ECC, 0xD2ED4, 0xD2ED8)]
    def window(x):
        r, l = x[0x6624], x[0x63F8]
        up = lambda v, on, band, old: 1 if v >= on else 0 if v < on - band else old
        return {0x8287: ('b', up(r, max(q[0], q[1]), abs(q[0] - q[1]), x[0x8287])), 0x8288: ('b', 1 if r < q[2] else 0 if r >= q[3] else x[0x8288]),
                0x8289: ('b', up(l, max(q[4], q[5]), abs(q[4] - q[5]), x[0x8289])), 0x828A: ('b', 1 if l < q[6] else 0 if l >= q[7] else x[0x828A])}
    Z('E1', 0x4590A, {0x6624: ('f', (500.0, 7500.0)), 0x63F8: ('f', (0.0, 4.0)), **{z: ('b', B) for z in (0x8287, 0x8288, 0x8289, 0x828A)}}, window, 800, stubs=(0x2999C,), text=f'[8287]..[828A] inside the IAM learning window {q}')
    Z('E2', 0x46978, {0x8296: ('h', [0, 5, 65535]), 0x82A1: ('b', B), 0x82A0: ('b', B), 0x82AC: ('b', B)}, lambda x: {0x8296: inc(x[0x8296]) if x[0x82A1] == 1 and x[0x82A0] == 1 and x[0x82AC] == 0 else None}, 200, text='[8296] learned steps while in large-step mode')
    need = c('b', 0xD29A8)
    Z('E3', 0x4687A, {0x3244: ('b', B), 0x829B: ('b', [5, 34, 35]), 0x829A: ('b', (0, 9)), 0x8299: ('b', (0, 9))},
      lambda x: {0x829F: (0 if not x[0x3244] & 1 else x[0x829A] if x[0x829B] >= 35 else x[0x8299]) >= need}, 300, text=f'[829F] at least {need} of the 35 learned cells are raised')
    def iam(x):
        if x[0x81BA]: k = 0
        elif x[0x8274] == 65535: k = 1
        else: return {0x827A: 0, 0x8279: None, 0x827B: None}
        return {0x827A: 1, 0x8279: 1, 0x827B: k, 0x323C: ('f', x[0x323C] / 2 if x[0x8279] == 1 and x[0x827B] != k else x[0x323C])}
    Z('E5', 0x45BFE, {0x8278: ('b', [1]), 0x81BA: ('b', B), 0x8274: ('h', [0, 65535]), 0x8279: ('b', B), 0x827A: ('b', B), 0x827B: ('b', B), 0x323C: ('f', [0.0625, 0.125, 0.25]), 0x3234: ('f', (0.3, 0.7)), 0x6624: ('f', (1800.0, 6000.0))},
      iam, 300, stubs=(0x29858,), text='[827A] IAM stepped on this pass, [8279] has stepped in this window, [827B] last direction; the step halves when the direction turns')
    d = c('f', 0xCC3B8)
    def worst(x):
        v = [x[0x6774 + 4 * i] for i in range(4)]
        if x[0x7B62] != 1 or min(abs(p - q) for i, p in enumerate(v) for q in v[:i]) <= d: return {0x7B60: 255, 0x7B61: 255}
        return {0x7B60: v.index(min(v)), 0x7B61: v.index(max(v))}
    Z('B8', 0x389C4, {**{0x6764 + 4 * i: ('f', (-30.0, 30.0)) for i in range(4)}, **{0x6774 + 4 * i: ('f', (0.0, 20.0)) for i in range(4)}, **{0x6784 + i: ('b', [1]) for i in range(4)}, 0x7B62: ('b', [0, 1, 1]), 0x7B60: ('b', [255]), 0x7B61: ('b', [255])}, worst, 300, text=f'[7B61] least even cylinder (largest scatter [6774]), [7B60] most even; 255 when two scatters are within {d:g}')
    v = [x for d in (0xAE5D8, 0xAE5F4, 0xAE610) for r in __import__('desc_types').read_table(K.rom, d)['values'] for x in r]
    K.report('E4', not any(v), f'[81DC] [81E0] [81E4]: the three tables behind them hold {len(v)} cells, all {set(v)}')
    hit = []
    for s0 in (-3.0, -0.1):
        for knock in (0, 1):
            for old in (0, 1):
                e = K.machine({0x1CF22: 0, 0x2F8FE: 0, 0x29858: 0, 0x2997C: 0, 0x456E0: 0, 0x4578C: 0, 0x4581A: 0})
                for p, k, v in ((0x81F0, 'f', s0), (0x8234, 'b', 1), (0x8235, 'b', 1), (0x824B, 'b', 1), (0x824C, 'b', 1), (0x81BA, 'b', knock), (0x8237, 'b', old), (0x8224, 'h', 65535), (0x6624, 'f', 3000.0), (0x63F8, 'f', 1.5), (0x3244, 'b', 1), (0x7F10, 'f', 1.0)): K.put(e, p, k, v)
                e.call(0x4438C); hit.append((s0, knock, old, round(K.get(e, 0x81F0, 'f'), 3), e.read(0xFFFF8237, 1)))
    K.report('E6', all(h[4] == (h[2] and not h[1] and h[3] < 0) for h in hit), f'(FBKC, knock, old [8237], new FBKC, new [8237]): {hit}')
    def noise(rom):
        r, e, seen = K.r, K.machine({s: 0 for s in (0x1CF22, 0x2F8FE, 0x29858, 0x2997C)}, rom), set()
        for _ in range(3000):
            for p in (0x8234, 0x8235, 0x824A, 0x824B, 0x824C, 0x81BA, 0x81BB, 0x7BE2, 0x7E76, 0x8248, 0x8238, 0x3244, 0x8278): K.put(e, p, 'b', r.choice((0, 1)))
            K.put(e, 0x822C, 'b', r.randint(0, 255)); K.put(e, 0x822D, 'b', 0); K.put(e, 0x8224, 'h', r.choice((0, 65535))); K.put(e, 0x6624, 'f', r.uniform(600, 7000)); K.put(e, 0x63F8, 'f', r.uniform(0.2, 3)); K.put(e, 0x7F10, 'f', r.choice((1.0, 1.0, 1.1)))
            e.steps = 0; e.call(0x4438C); seen.add(e.read(0xFFFF8237, 1))
        return seen
    s = noise(K.rom); K.report('E7', s == {0}, f'[8237] starting at 0, 3,000 random passes in a row with [822D] = 0 as shipped: only {s}')
    for p in (-50.0, -37.5, -20.0):
        for old in (0, 1):
            for req in (0, 1):
                e = K.machine({0x29A30: 0, 0xE6E4: 0, 0xBE81C: 0, 0xBE82C: 0}); K.put(e, 0xAC6C, 'f', p); K.put(e, 0x7E5C, 'b', old); K.put(e, 0xACDD, 'b', req)
                e.call(0x3E2BC); held = p <= c('f', 0xC56B4) or (old and p <= c('f', 0xC56B8))
                if e.read(0xFFFF7E58, 1) != (req and not held): K.report('F1', False, f'{p} {old} {req}')
    K.report('F1', 'F1' not in K.bad, '[7E58] leak-test output 1 = request and pressure not under the limit (12 cases)')
    K.done()
