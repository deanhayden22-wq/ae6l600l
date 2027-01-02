#!/usr/bin/env python3
"""Item 812 (plan row 612): cells written by 0x072000..0x073FFF and 0x080000..0x080FFF: output line status bytes, catalyst test P0420, rear sensor test P0140.
   python3 scripts/trace/emu_output_line_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(812); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); on = lambda s: not WANT or s in WANT
ri = random.randint; u = random.uniform; ch = random.choice
W, F, put32, get32, trial, copies = M.W, M.F, M.put32, M.get32, M.trial, M.copies
# status byte: (driver chip, channel)
LINES = {0x97F3: (1, 9), 0x97F4: (1, 8), 0x97F6: (0, 1), 0x97F7: (1, 1), 0x97FA: (0, 2), 0x97FB: (1, 2), 0x97FC: (0, 3), 0x97FD: (1, 3), 0x97FF: (1, 16), 0x9800: (0, 17), 0x9801: (1, 17)}
# P0420 stored value byte: source
COPY = {0x9854: 0xAF71, 0x9857: 0xAF74, 0x9858: 0xAF75, 0x9859: 0xAF76, 0x9861: 0xAF7B, 0x9862: 0xAF7C, 0x986A: 0xAF83, 0x987D: 0xAF9F}


if __name__ == '__main__':
    random.seed(812)
    # --- A: output line status
    SRC = {c: 0x4452 + 20 * chip + n for c, (chip, n) in LINES.items()}
    K.fuzz('A1', 0x72F5E, {s: ('b', [0, 1, 2, 3, 255]) for s in SRC.values()}, lambda x: {**{c: x[s] for c, s in SRC.items()}, **{s: 255 for s in SRC.values()}}, 100,
           text='eleven status bytes = latest driver chip status (chip, channel), which is then marked as taken (255)')
    def coil(entry, first, out):
        e = K.machine(); v = [ri(0, 3) for _ in range(4)]; o = [ch([0, 255, 1, 2]) for _ in range(4)]
        for i in range(4): K.put(e, first + i, 'b', v[i]); K.put(e, out + i, 'b', o[i])
        e.call(entry); return [K.get(e, out + i, 'b') for i in range(4)] == [v[i] if o[i] in (0, 255) else o[i] for i in range(4)], tuple(x in (0, 255) for x in o)
    if on('A'): trial('A2', '[97FA]..[97FD] are kept in [A22D]..[A230] as the first non-zero status', 100, lambda: coil(0x7CDCE, 0x97FA, 0xA22D))
    def inj():
        e = K.machine(); v = [ch([0, 1, 2, 3, 255]) for _ in range(4)]; c = [ri(0, 9) for _ in range(4)]; K.put(e, 0xA228, 'b', 1)
        for i in range(4): K.put(e, 0xA22D + i, 'b', v[i]); K.put(e, 0xA229 + i, 'b', c[i])
        e.call(0x7CC30); return [K.get(e, 0xA229 + i, 'b') for i in range(4)] == [c[i] + 1 if v[i] in (1, 2, 3) else 0 for i in range(4)], tuple(v)
    if on('A'):
        trial('A3', 'status 1, 2 or 3 in [A22D + j] raises count [A229 + j], else the count is 0', 100, inj)
        code = lambda r: K.rom[0x9A838 + 20 * r:0x9A838 + 20 * r + 2].hex()
        K.report('A4', [code(r) for r in (130, 133, 132, 131)] == ['0201', '0202', '0203', '0204'] and [code(r) for r in (169, 168, 167, 166)] == ['0351', '0352', '0353', '0354'] and [code(r) for r in (113, 124, 146, 145)] == ['0413', '0416', '2401', '2419'], 'the code records used for these lines are P0201..P0204, P0351..P0354, P0413, P0416, P2401, P2419 in the code table')
        trial('A5', '[97FE]..[9801] are kept in [A239]..[A23C] the same way', 100, lambda: coil(0x7D070, 0x97FE, 0xA239))
    # --- B: copies for the stored values of P0420
    K.fuzz('B1', 0x74770, {s: ('b', (0, 255)) for s in COPY.values()}, lambda x: {**{c: x[s] for c, s in COPY.items()}, 0x985A: 128, 0x985B: 128, 0x986B: 128, 0x986F: 128}, 60, text='copies of the scan tool values; 128 (0 %) where the car has no second bank')
    sat = lambda v, k, o: max(0, min(255, int((v + o) / k + 0.5)))
    K.fuzz('B2', 0xA86C4, {0x4144: ('f', (-60.0, 230.0))}, lambda x: {0xAF74: sat(x[0x4144], 1, 40)}, 60, text='[AF74] = coolant + 40')
    K.fuzz('B3', 0xA86DC, {0x76D4: ('f', (0.0, 2.0))}, lambda x: {0xAF75: sat(x[0x76D4] * 100 - 100, .78125, 100)}, 60, text='[AF75] = short fuel trim from logged AFC [76D4] (1.0 = no trim), 128 = 0 %')
    K.fuzz('B4', 0xA86FE, {0x7878: ('f', (-1.0, 1.0))}, lambda x: {0xAF76: sat(x[0x7878] * 100, .78125, 100)}, 60, text='[AF76] = long fuel trim')
    K.fuzz('B5', 0xA8768, {0x7E90: ('f', (-64.0, 63.0))}, lambda x: {0xAF7B: sat(x[0x7E90], .5, 64)}, 60, text='[AF7B] = timing x 2 + 128')
    K.fuzz('B6', 0xA8782, {0x4128: ('f', (-60.0, 230.0))}, lambda x: {0xAF7C: sat(x[0x4128], 1, 40)}, 60, text='[AF7C] = intake air + 40')
    K.fuzz('B7', 0xA892E, {0x7904: ('f', (-1.0, 1.0))}, lambda x: {0xAF83: sat(x[0x7904] * 100, .78125, 100)}, 60, text='[AF83] = rear trim')
    K.fuzz('B8', 0xA9364, {0x682C: ('f', (-60.0, 230.0))}, lambda x: {0xAF9F: sat(x[0x682C], 1, 40)}, 60, text='[AF9F] = outside air + 40')
    K.fuzz('B9', 0xA85B2, {0x7449: ('b', B)}, lambda x: {0xAF71: 2 if x[0x7449] else 4}, 20, stubs={0x29808: 0, 0x22F92: 0}, text='[AF71] = fuel control state, 2 closed loop, 4 open loop (fault word and cold flag 0)')
    # --- C: catalyst test
    def verdict():
        e = K.machine({0x9ED90: 0, 0x9EDEC: 0}); n, lim, go = u(0, 20), ch([F(0xC4EF4), F(0xC4EF8)]), ri(0, 1)
        put32(e, 0x257C, 7); put32(e, 0x2584, 7); K.put(e, 0x258C, 'h', P(1))
        K.put(e, 0x2574, 'f', n); K.put(e, 0x9850, 'f', lim); K.put(e, 0x9884, 'b', go); e.call(0x744B2)
        v, l, m = get32(e, 0x257C), get32(e, 0x2584), K.get(e, 0x258C, 'h')
        return (abs(v - n * 256) <= 1.1 and abs(l - lim * 256) <= 1.1 and m == P(0)) if go else (v, l, m) == (7, 7, P(1)), (go, n > lim)
    if on('C'):
        trial('C1', f'after a finished test [257C] = test number x 256, [2584] = limit x 256 (number {F(0xC4EF4):g}), [258C] = 0', 200, verdict)
        bad = 0
        for _ in range(20):
            e = K.machine(); v, l, m = ri(0, 65535), ri(0, 65535), ri(0, 1); put32(e, 0x257C, v); put32(e, 0x2584, l); K.put(e, 0x258C, 'h', P(m)); e.call(0x733B2)
            bad += (get32(e, 0x2580), get32(e, 0x2588), K.get(e, 0x258E, 'h')) != (v, l, P(m)); put32(e, 0x257C, 0); put32(e, 0x2584, 0); K.put(e, 0x258C, 'h', P(9)); e.steps = 0; e.call(0x73386)
            bad += (get32(e, 0x257C), get32(e, 0x2584), K.get(e, 0x258C, 'h')) != (v, l, P(m))
        K.trials += 20; K.report('C2', bad == 0, f'[2580], [2588], [258E] are copies of [257C], [2584], [258C], saved and brought back: {bad} differ')
    def speed():
        e = K.machine({a: 0 for a in (0x73A74, 0x73BF0, 0x73EE8, 0x73F26, 0x73FC4, 0x74054, 0x7411E, 0x742C4, 0x74208, 0x744B2)}); v = u(40, 80); K.put(e, 0x65FC, 'f', v); K.put(e, 0x989C, 'b', 5); e.call(0x734E6)
        return K.get(e, 0x989C, 'b') == (v >= F(0xC4E9C)) and K.get(e, 0x9894, 'h') == W(0xC4876) and abs(K.get(e, 0x988C, 'f') - F(0xC4ED4)) < 1e-5 and abs(K.get(e, 0x9888, 'f') - F(0xC4ECC)) < 1e-5, v >= F(0xC4E9C)
    if on('C'): trial('C5', f'[989C] = {F(0xC4E9C):g} km/h or more; [9894] = passes the test needs ({W(0xC4876)}); [988C] = front swing that ends it ({F(0xC4ED4):.3f}), [9888] = lowest front swing to go on ({F(0xC4ECC):.3f})', 100, speed)
    def service():
        e = K.machine({a: 0 for a in (0x74568, 0x745FE, 0x73EE8, 0x73F26, 0x73FC4, 0x74054, 0x7411E, 0x742C4, 0x74208, 0x744B2)}); e.call(0x737F4)
        return K.get(e, 0x9894, 'h') == W(0xC4878) and abs(K.get(e, 0x988C, 'f') - F(0xC4ED8)) < 1e-5, ri(0, 1)
    if on('C'): trial('C6', f'in the service mode test the same cells hold {W(0xC4878)} and {F(0xC4ED8):.3f}', 8, service)
    L = lambda a: int.from_bytes(K.rom[a:a + 4], 'big')
    def swing():
        e = K.machine({0x582AC: 2, 0x74770: 0}); n, s_ = ri(0, 20), u(0.01, 1)
        for a, k, v in ((0x9894, 'h', 10), (0x988C, 'f', .6), (0x9888, 'f', .3), (L(0x97D14), 'h', n), (L(0x97D18), 'f', s_), (L(0x97D1C), 'f', .1)): K.put(e, a, k, v)
        e.call(0x74208, regs={4: A(0x9820), 5: 0x97D14, 6: 0x97D3C}); got = (K.get(e, 0x989A, 'b'), K.get(e, 0x989B, 'b')); want = (1, 1) if n >= 10 and s_ < .3 else (0, 0) if s_ < .6 else (0, 1)
        return got == want and (want != (0, 1) or abs(K.get(e, 0x9820, 'f') - .1 / s_) < 1e-4), want
    if on('C'): trial('C7', 'start over when [9894] passes are reached with front swing under [9888]; go on while it is under [988C]; at [988C] the test number is rear swing / front swing', 200, swing)
    def drives():
        r = ch(B); e = K.machine({0x582D2: r}); dn, pn, done, met, blk = ri(0, 99), ri(0, 99), ri(0, 1), ri(0, 1), ri(0, 1)
        i, b = K.rom[0x9A834 + 0x246], K.rom[0x9A834 + 0x247]; K.put(e, 0xADAC + i, 'b', b * done); K.put(e, 0xA59D, 'b', met); K.put(e, 0xA5A3, 'b', blk); put32(e, 0x2590, dn); put32(e, 0x2594, pn)
        e.call(0x74850); e.steps = 0; e.call(0x74850)   # second call must not count again
        return (get32(e, 0x2590), get32(e, 0x2594)) == (dn + (r and not done and not blk), pn + (r and met)), (r, done, met, blk)
    if on('C'): trial('C3', '[2590] = drives with the P0420 test finished, [2594] = drives on which it could have run; each at most once a drive', 200, drives)
    # --- D: rear sensor test P0140
    K.fuzz('D1', 0x8070E, {0x7C68: ('b', B), 0xA3B6: ('b', [5])}, lambda x: {0xA3B6: x[0x7C68]}, 10, text='[A3B6] = fuel cut on, as the P0137 test sees it')
    LO, HI, SW = F(0xC52C4), F(0xC52B0), F(0xC52C8); CAL = K.rom[0xC479E]; mv = lambda v: v / F_MV; F_MV = T.b2f(0x3A83126E)
    def kept(entry, cell, mark, run, lim, under, gate, flag, start, cal):
        e = K.machine(); i, b = K.rom[0x9A834 + 2282], K.rom[0x9A834 + 2283]
        v, g, f, p = ch([u(0, 1.2), lim + .01, lim - .01]), ri(0, 1), ri(0, 1), ri(0, 1); K.put(e, 0xADAC + i, 'b', b * p); K.put(e, 0xA414, 'b', p)
        K.put(e, run, 'f', v); K.put(e, gate, 'b', g); K.put(e, flag, 'b', f); put32(e, cell, 7); K.put(e, mark, 'h', P(1)); e.call(entry)
        good = (lambda q: q <= lim) if under else (lambda q: q >= lim); rec = None; w = v
        if g and not good(v) and ((p and not f) or cal): rec = v; w = start
        if g and not p: w = start
        if (p or cal) and good(w): rec = w
        x, m = get32(e, cell), K.get(e, mark, 'h')
        return (abs(x - mv(rec)) <= 1.1 and m == P(0)) if rec is not None else (x == 7 and m == P(1)), (rec is None, good(v), g, p), (v, g, f, p, x, m, rec)
    def t3(sec, text, n, one):
        bad, seen, first = 0, set(), None
        for _ in range(n):
            ok, c, d = one(); seen.add(c)
            if not ok: bad += 1; first = first or d
        K.trials += n; K.report(sec, bad == 0 and len(seen) > 1, f'{text}: {n} trials, {bad} differ, {len(seen)} cases seen' + (f' first {first}' if first else ''))
    if on('D'):
        t3('D2', f'[2E48] = highest rear voltage in mV (must reach {HI:g} V), [2E64] = 0 then', 300, lambda: kept(0x81120, 0x2E48, 0x2E64, 0xA3E4, HI, False, 0xA3FC, 0xA401, 0.0, CAL))
        t3('D3', f'[2E50] = lowest rear voltage in mV (must fall to {LO:g} V), [2E60] = 0 then', 300, lambda: kept(0x81468, 0x2E50, 0x2E60, 0xA3E8, LO, True, 0xA3FD, 0xA403, 5.0, CAL))
    def serv():
        gate, run = ri(0, 3) > 0, ri(0, 1); e = K.machine({0x584BE: gate, 0x81766: 0}); hi, lo = u(0, 1.1), u(0, 1.1); hi = ch([hi, max(hi, lo)]); K.put(e, 0xAE0F, 'b', run); K.put(e, 0xA3E4, 'f', hi); K.put(e, 0xA3E8, 'f', lo)
        C = ((0x2E58, 0x2E70), (0x2E48, 0x2E6C), (0x2E50, 0x2E68))
        for c, m in C: put32(e, c, 7); K.put(e, m, 'h', P(1))
        e.call(0x81608); up = gate and hi >= lo
        want = [(hi - lo) if up and (hi >= lo + F(0xC52C8) or not run) else None, hi if up and (hi >= F(0xC52CC) or not run) else None, lo if up and (lo <= F(0xC52D0) or not run) else None]
        got = [(get32(e, c), K.get(e, m, 'h')) for c, m in C]
        return all((abs(x - mv(w)) <= 1.1 and m == P(0)) if w is not None else (x, m) == (7, P(1)) for w, (x, m) in zip(want, got)), tuple(w is None for w in want), (hi, lo, gate, run, got, want)
    if on('D'):
        t3('D4', f'service mode: [2E58] = highest - lowest in mV (must be {F(0xC52C8):g} V), marks [2E70], [2E6C], [2E68] = 0 when swing, highest, lowest are filled in', 400, serv)
        copies('D5', 0x80BFA, 0x80BA4, 0x81986, [0x2E48, 0x2E50, 0x2E58], [0x2E60, 0x2E64, 0x2E68, 0x2E6C, 0x2E70], 'P0140 results')
    def ratio():
        e = K.machine(); d, p = ri(0, 99), ri(0, 99); put32(e, 0x2E40, d); put32(e, 0x2E44, p); e.call(0x80DEC); r = K.get(e, 0xA3F0, 'h')
        return r == 65535 if p == 0 else abs(r - min(65535, d / p * 8192)) <= 1.1, p == 0 or d > p, (d, p, r)
    if on('D'): t3('D6', '[A3F0] = [2E40] / [2E44] x 8192: finished and possible drives of the P0140 test', 200, ratio)
    def drives2():
        r = ch(B); e = K.machine({0x582D2: r}); dn, pn, met, blk = ri(0, 99), ri(0, 99), ri(0, 1), ri(0, 1); f1, p1, f2, p2 = (ri(0, 2) == 0 for _ in range(4))
        for a, v in ((0xA3F4, f1), (0xA3F5, p1), (0xA3F6, f2), (0xA3F7, p2), (0xA59D, met), (0xA5A3, blk)): K.put(e, a, 'b', v)
        put32(e, 0x2E40, dn); put32(e, 0x2E44, pn); e.call(0x80C7C); e.steps = 0; e.call(0x80C7C); fin = f1 or f2 or (p1 and p2)
        g = (get32(e, 0x2E40), get32(e, 0x2E44)); return g == (dn + bool(r and fin and not blk), pn + (r and met)), (r, fin, met, blk), (r, f1, p1, f2, p2, met, blk, dn, pn, g)
    if on('D'): t3('D7', '[2E40] counts drives with the P0140 test finished (one half failed or both halves good), [2E44] drives on which it could have run', 200, drives2)
    def full():
        e = K.machine(); a, b = ch([5, 65535, 100]), ch([7, 65535, 200]); put32(e, 0x2E40, a); put32(e, 0x2E44, b); e.call(0x80D9C); f = 65535 in (a, b)
        return (get32(e, 0x2E40), get32(e, 0x2E44)) == ((a >> 1, b >> 1) if f else (a, b)), f
    if on('D'): trial('D8', 'both are halved when one is full', 40, full)
    sys.exit(K.done())
