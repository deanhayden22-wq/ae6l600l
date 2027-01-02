#!/usr/bin/env python3
"""Item 825 (plan row 625): cells written by 0x07B000..0x07FFFF: cylinder tests, injector and coil counts, cold start share, cylinder mixture, torque self test, idle, throttle motor and neutral switch checks.
   python3 scripts/trace/emu_cylinder_throttle_inner_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(825); M.K = K; B = [0, 1]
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
    random.seed(825)
    lng = lambda a: T.b2f(int.from_bytes(K.rom[a:a + 4], 'big'))
    c = lambda a, k='h': K.cal(k, a)
    R = lambda e, *v: puts(e, *v)
    sat8 = lambda n: min(n + 1, 255)
    s8 = lambda v: v - 256 if v > 127 else v
    u8 = lambda x, step, off=0.: rom(0xBE5A8, None, x, step, off).R[0] & 255
    u16 = lambda x, step, off=0.: rom(0xBE5D8, None, x, step, off).R[0] & 65535
    N0 = {0x2F8EA: 0}
    OFF = {0x9ED90: 0, 0x9EDEC: 0, 0x582E0: 0, 0x58318: 0}
    KB = ('b', [0, 1, 1, 1])
    C = lambda a: F(a)
    n16 = lambda *a: ('h', sorted({0, 1, 65535} | {max(v + d, 0) for v in a for d in (-1, 0, 1)}))
    n8 = lambda *a: ('b', sorted({0, 1, 255} | {min(max(v + d, 0), 255) for v in a for d in (-1, 0, 1)}))
    around = lambda *a: ('f', sorted({v + d * max(abs(v) * .02, .01) for v in a for d in (-1, 0, 1)}))
    bit = lambda idx, t: (t + K.rom[0x9A834 + idx] * (2 if t in (0x3836, 0x3B06) else 1), K.rom[0x9A835 + idx])     # one code state bit: address, mask
    Pk = lambda v: ('h', P(v))
    kept = lambda *v: ('h', [P(i) for i in (v or B)])
    # --- A: cylinder tests from a shop tool
    for s, src_, dst in ((1, 0xA182, 0xA15C), (7, 0xA184, 0xA15E), (13, 0xA183, 0xA15D), (19, 0xA185, 0xA15F)):
        def coil(x, src_=src_, dst=dst):
            o = {a: x[a] for a in (0xA15C, 0xA15D, 0xA15E, 0xA15F)}; o[dst] = x[src_] & 1; return {**o, 0xA15B: int(1 in o.values())}
        K.fuzz('A1', 0x7C1D0, {**{a: ('b', [0, 1, 254, 255]) for a in range(0xA182, 0xA186)}, **{a: ('b', [0, 0, 0, 1]) for a in range(0xA15C, 0xA160)}}, coil, 60, regs={4: s}, text=f'crank step {s}: [{dst:04X}] = coil stop bit taken over from [{src_:04X}]')
    for cy in range(4):
        def pat(x, cy=cy):
            o = {}
            for cnt, bt, on, off in ((0xA1FA, 0xA182, 2, 1), (0xA1FB, 0xA183, 0, 3), (0xA1FC, 0xA184, 3, 2), (0xA1FD, 0xA185, 1, 0)):
                n = sat8(x[cnt]) if x[cnt] else 0; v = x[bt]
                if n > 2:
                    if cy == on: v |= 1; n = 0
                elif cy == off: v &= 254
                o[cnt] = n; o[bt] = v
            return o
        K.fuzz('A2', 0x7BF3C, {**{a: ('b', [0, 1, 2, 3, 255]) for a in range(0xA1FA, 0xA1FE)}, **{a: ('b', B) for a in range(0xA182, 0xA186)}, 0xA157: ('b', [0])}, pat, 200, stubs={0x46BCC: 0}, regs={4: cy}, text=f'firing {cy}: [A1FA] to [A1FD] = firings since the stop of cylinder 1 to 4 was due, [A182] to [A185] = its coil stays off')
    IJ = [(0xA158, 1, 1), (0xA158, 2, 2), (0xA158, 4, 4), (0xA158, 8, 8), (0xA159, 1, 5), (0xA159, 2, 6), (0xA159, 4, 10), (0xA159, 8, 9), (0xA15A, 1, 3), (0xA15A, 2, 12)]
    def inj(x):
        m = 0
        if (x[0xA158] | x[0xA159] | x[0xA15A]) & 15 and not x[0x9FB2] > x[0x2BFC] and x[0xA17D] & 1: m = next(v for a, b_, v in IJ if x[a] & b_)
        return {0xA1F9: m, **{0xA17E + i: m >> i & 1 for i in range(4)}}
    K.fuzz('A3', 0x7C280, {0xA158: ('b', [0, 0, 1, 2, 4, 8]), 0xA159: ('b', [0, 0, 1, 2, 4, 8]), 0xA15A: ('b', [0, 1, 2]), 0x9FB2: ('h', [0, 9, 10, 11]), 0x2BFC: ('h', [10]), 0xA17D: KB, **{a: ('b', B) for a in range(0xA17E, 0xA182)}}, inj, 800, stubs={0x3D2FC: 0}, text='[A1F9] = injectors the test stops now, one bit each; [A17E] to [A181] = the same, one cell each')
    def learned():
        e = K.machine({0x7C510: 0, 0x7C56C: 0, 0x7C81A: 0}); v = [ri(0, 1) for _ in range(3)]; R(e, *[(0x2AB4 + 78 * 3 + i, 'b', b_) for i, b_ in zip((15, 28, 2), v)]); e.call(0x7B2D2); return [q & 1 for q in g(e, 'b', 0xA21A, 0xA21B, 0xA222)] == v, tuple(v)
    trial('A4', '[A21A] [A21B] = 1: the light load cell for 1000 / 1500 rpm of this speed row was learned; [A222] the 700 rpm cell', 60, learned)
    # --- B: injector and coil counts
    for sec, fn, st, cnt, w in (('B1', 0x7CC30, 0xA228, 0xA229, 'injector'), ('B2', 0x7CEF4, 0xA234, 0xA235, 'coil')):
        K.fuzz(sec, fn, {st: KB, **{cnt + i: n8(10) for i in range(4)}, **{cnt + 4 + i: ('b', [0, 1, 2, 3, 4, 255]) for i in range(4)}}, lambda x, st=st, cnt=cnt: {**{cnt + i: x[cnt + i] if x[st] != 1 else sat8(x[cnt + i]) if x[cnt + 4 + i] in (1, 2, 3) else 0 for i in range(4)}, **{cnt + 4 + i: 255 for i in range(4)}}, 400, text=f'[{cnt:04X}] to [{cnt + 3:04X}] = checks in a row with a bad {w} state, cylinder 1 to 4')
    for cut, run_ in ((0, 1), (1, 1), (0, 0)):
        def allow(x, cut=cut, run_=run_):
            top = f32(rom(0xBE628, None, lng(0x7CD40), x[0x6624]).fr(0) + lng(0x7CD44)) if x[0x6624] else 1e9; ps = [f32(x[a] + x[0x734C]) for a in (0x7D94, 0x7D98, 0x7D9C, 0x7DA0)]
            ok = run_ and not cut and x[0x67EC] > 125 and x[0x6624] > 500 and all(1000 < q < top for q in ps) and x[0xA232] == 0; n = sat8(x[0xA231]) if ok else 0
            return {0xA231: n, 0xA232: 0, 0xA228: int(n >= 2)}
        K.fuzz('B3', 0x7CB30, {0x6624: ('f', [300., 499., 501., 900., 3000., 6500.]), **{a: ('f', [200., 900., 3000., 3100., 3200.]) for a in (0x7D94,)}, **{a: ('f', [3000., 3100.]) for a in (0x7D98, 0x7D9C, 0x7DA0)}, 0x734C: ('f', [0., 700., 800.]), 0x67EC: ('h', [125, 126, 900]), 0xA231: n8(2), 0xA232: ('b', [0, 0, 0, 1])}, allow, 500, stubs={0x3AB20: cut, 0x584C8: run_}, text=f'fuel cut {cut}, gate {run_}: [A231] = passes the injector check has been allowed (2 wanted), [A232] = an extra pulse since the last pass, wiped here')
    K.fuzz('B4', 0x7CB28, {0xA232: ('b', [0, 1, 7])}, lambda x: {0xA232: 1}, 10, text='[A232] = 1 after a pulse through 0x03DCB6')
    for run_ in B:
        def ca(x, run_=run_): n = sat8(x[0xA23D]) if run_ and x[0x67EC] > 125 and x[0x6624] > 500 and x[0x4220] > 500 and x[0x82B8] == 0 else 0; return {0xA23D: n, 0xA234: int(n >= 2)}
        K.fuzz('B5', 0x7CE80, {0x67EC: ('h', [125, 126, 900]), 0x6624: ('f', [499., 501., 3000.]), 0x4220: ('h', [500, 501, 900]), 0x82B8: ('h', [0, 0, 1, 8]), 0xA23D: n8(2)}, ca, 300, stubs={0x584C8: run_}, text=f'gate {run_}: [A23D] = passes the coil check has been allowed (2 wanted)')
    # --- C: how often the cold start checks run
    K.fuzz('C1', 0x7D2C4, {0x2E00: ('w', [pair(i) for i in (0, 1, 7, 90, 400)]), 0x2E04: ('w', [pair(i) for i in (0, 1, 8, 100, 300)])}, lambda x: {0xA240: ('h', u16(rom(0xBE628, None, float(x[0x2E00] >> 16), float(x[0x2E04] >> 16)).fr(0), lng(0x7D3B0)) if x[0x2E04] >> 16 else 65535)}, 60, text='[A240] = times the cold start checks were finished / drives that counted, in steps of 1/8192')
    for al in B:
        def iu(x, al=al):
            n, d, a, b_ = x[0x2E00] >> 16, x[0x2E04] >> 16, x[0xA242], x[0xA243]
            if al:
                if x[0x6BEA] == x[0x6BED] == x[0x6BE8] == 1 and x[0xA5A3] == 0 and a == 0: n, a = sat(n), 1
                if x[0xA59D] == 1 and (x[0xA244] >= 10 or x[0xA245] >= 10) and b_ == 0: d, b_ = sat(d), 1
            rel = x[0x85D7] == 1; return {0xA242: a, 0xA243: b_, 0xA244: sat8(x[0xA244]) if rel and x[0x69E5] == 1 else x[0xA244], 0xA245: sat8(x[0xA245]) if rel and x[0x69E7] == 1 else x[0xA245], 0x2E00: ('w', pair(n)), 0x2E04: ('w', pair(d))}
        K.fuzz('C2', 0x7D1D0, {**{a: KB for a in (0x6BEA, 0x6BED, 0x6BE8, 0xA59D, 0x85D7, 0x69E5, 0x69E7)}, **{a: ('b', [0, 0, 1]) for a in (0xA5A3, 0xA242, 0xA243)}, 0xA244: n8(10), 0xA245: n8(10), 0x2E00: ('w', [pair(i) for i in (0, 9, 65535)]), 0x2E04: ('w', [pair(i) for i in (0, 9, 65535)])}, iu, 400, stubs={0x582D2: al}, text=f'gate {al}: [A242] = this drive was counted as finished, [A243] = as a drive; [A244] [A245] = passes with the pedal released and the engine cold')
    # --- D: cylinder mixture P219A
    K.fuzz('D1', 0x7D9F8, {0x85D7: ('b', B), 0x65FC: ('f', [0., 1.9, 2., 2.1, 50.])}, lambda x: {0xA291: int(x[0x85D7] == 1 and not x[0x65FC] > 2)}, 40, text='[A291] = 1: idling, pedal released at 2 km/h or less')
    for fn, ad, lim, w in ((0x7DA1C, 0xA26C, 0xC48C4, 1), (0x7DAB4, 0xA26E, 0xC48C6, 0)):
        K.fuzz('D2', fn, {ad: n16(c(lim)), 0xA290: KB, 0xA291: ('b', B)}, lambda x, ad=ad, lim=lim, w=w: (lambda n: {ad: ('h', sat(n) if x[0xA290] == 1 and x[0xA291] == w else n)})(0 if x[ad] >= c(lim) else x[ad]), 100, text=f'[{ad:04X}] = place in the window of {c(lim)} firings, {"idling" if w else "driving"}')
    def thr(x):
        n = x[0x65C0] == 1; l, r = x[0x63F8], x[0x6624]; return {0xA254: ('f', tab2(0xAC118 if n else 0xAC104, l, r)), 0xA258: ('f', x[0xA254]), 0xA25C: ('f', x[0xA258]), 0xA260: ('f', tab2(0xAC140 if n else 0xAC12C, l, r)), 0xA264: ('f', x[0xA260]), 0xA268: ('f', x[0xA264])}
    K.fuzz('D3', 0x7DB0E, {0x65C0: ('b', B), 0x63F8: ('f', (0., 2.5)), 0x6624: ('f', (600., 6500.)), **{a: ('f', (0., 4000.)) for a in range(0xA254, 0xA26C, 4)}}, thr, 120, text='[A254] and [A260] = least peak that counts, test 1 and test 2, by load and rpm; [A258] [A25C] and [A264] [A268] one and two firings ago')
    def verdict():
        e = K.machine(OFF); fl = [ch([-.2, -.05, 0., .05, .1]) for _ in range(4)]; gl = ch([-.05, -.01, .01]); w1, w2 = ch([900, 900, 500]), ch([2000, 2000, 500]); cs = [[ch([0, 0, 2, 9, 30]) for _ in range(4)] for _ in range(2)]; cl = [[ch([0, 0, 60, 120, 200]) for _ in range(4)] for _ in range(2)]; a2, a3, a4, sim, old = ch(B), ch(B), ch(B), ch(B), ch(B)
        R(e, (0xA290, 'b', 1), (0xA26C, 'h', w1), (0xA26E, 'h', w2), (0xA292, 'b', a2), (0xA293, 'b', a3), (0xA294, 'b', a4), (0xA295, 'b', sim), (0x2E20, 'h', P(old)), (0x318C, 'f', gl), *[(0x316C + 8 * i, 'f', v) for i, v in enumerate(fl)])
        for j, (A_, B_) in enumerate(((0xA270, 0xA280), (0xA278, 0xA288))): R(e, *[(A_ + 2 * i, 'h', v) for i, v in enumerate(cs[j])], *[(B_ + 2 * i, 'h', v) for i, v in enumerate(cl[j])])
        e.call(0x7DC88); lo = min(fl) < C(0xC5088); hi = max(fl) > C(0xC508C); out = [a2, a3]; w = a4
        for j, (on, k) in enumerate(((w1 == 900, 0xC48C8), (w2 == 2000, 0xC48D0))):
            if not on: continue
            bad = lo and gl < C(0xC5090) and (max(cs[j]) > c(k) or sum(cs[j]) > c(k + 2)) or hi and gl < C(0xC5094) and (max(cl[j]) > c(k + 4) or sum(cl[j]) > c(k + 6)); out[j] = int(not bad)
            if not bad and sim == 1: w = 1
        done = out == [1, 1] and w == 1; return (g(e, 'b', 0xA292, 0xA293), K.get(e, 0x2E20, 'h')) == (out, P(1) if done else P(old)), (tuple(out), done)
    trial('D4', '[A292] = last idling window passed, [A293] = last driving window passed; both, in conditions like the kept failure, set the kept pair [2E20]', 800, verdict)
    K.fuzz('D5', 0x7D3EC, {0x2E20: kept()}, lambda x: {0x2E20: Pk(0)}, 10, text='[2E20] back to 0')
    K.fuzz('D6', 0x7D554, {0xA26E: n16(2000), 0xA291: ('b', B), 0xA254: ('f', [5.]), 0xA260: ('f', [5.])}, lambda x: {0xA26E: ('h', 0), 0xA291: 1, 0xA254: ('f', 8000.), 0xA260: ('f', 8000.)}, 20, stubs={0x22F92: 1}, text='engine stopped: counts 0, [A291] = 1, limits 8000 so that nothing counts')
    # --- E: torque self test
    FN = [0x7E664, 0x7E6D2, 0x7E714, 0x7E7D0, 0x7E82A, 0x7E864, 0x7E890, 0x7E8C0, 0x7E8F2, 0x7E91E, 0x7E94A, 0x7E976, 0x7E9B4, 0x7EADC, 0x7EB08, 0x7EB38, 0x7EB7A, 0x7EBA6, 0x7EBD2, 0x7EC02, 0x7EC42, 0x7EC6E, 0x7ECAE, 0x7ECD0, 0x7ECFC, 0x7EE00]
    def torque():
        v = [ch([0, 0, 0, 1]) for _ in FN]; e = K.machine({f_: v[i] for i, f_ in enumerate(FN) if i != 5}); ad, ex, s0, x0 = ri(0, 1 << 30), ri(0, 1 << 30), ch([0, 0, 777]), ch([0, 0, 555]); on = ch([1, 1, 1, 0]); old = [7, 8, ch(B)]
        def fn(q): q.write(0xFFFFA330, 4, s0 + ad); q.write(0xFFFFA338, 4, x0 + ex); return v[5]
        e.stub(0x7E864, r0=v[5], fn=lambda q: (fn(q), None)[1]); R(e, (0x8CAB, 'b', on), (0xA330, 'w', s0), (0xA338, 'w', x0), (0xA2A4, 'b', old[0]), (0xA2A5, 'b', old[1]), (0xA2A7, 'b', old[2])); e.call(0x7E31C); S_, X_ = (s0 + ad, x0 + ex) if on else (0, 0); p0, q0 = (s0, x0) if on else (0, 0); fold = lambda n: (n & 255) + (n >> 8 & 255) & 255
        want = [fold(S_), fold(X_), 1] if p0 == 0 and q0 == 0 else old; return g(e, 'b', *range(0xA30C, 0xA326)) == v and g(e, 'w', 0xA330, 0xA334, 0xA338, 0xA33C) == [S_, p0, X_, q0] and g(e, 'b', 0xA2A4, 0xA2A5, 0xA2A7) == want, (on, p0 == q0 == 0)
    trial('E1', '[A30C] to [A325] = 1: comparison 1 to 26 wrong; [A330] [A338] = sums of the answers and of the fixed answers, [A334] [A33C] = before this round; [A2A4] [A2A5] = the two low bytes of each sum added, [A2A7] = ready to send', 200, torque)
    K.fuzz('E2', 0x7E304, {0x8347: ('b', [0, 1, 2]), 0xA330: ('w', [9, 77]), 0xA338: ('w', [9, 77]), 0xA2A7: ('b', B)}, lambda x: {0xA330: ('w', 0), 0xA338: ('w', 0), 0xA2A7: 0} if x[0x8347] == 1 else {0xA330: ('w', x[0xA330]), 0xA338: ('w', x[0xA338]), 0xA2A7: x[0xA2A7]}, 40, text='sums and [A2A7] wiped once [8347] says the answer was sent')
    K.fuzz('E3', 0x7E664, {0x4036: ('h', (0, 65535)), 0x64C0: ('f', (0., 100.)), 0x249C: ('b', [0]), 0x249E: ('b', [0])}, lambda x: {0xA328: ('f', f32(f32(x[0x4036] * C(0xD8AE8)) * lng(0x7E794))), 0xA32C: ('f', x[0x64C0])}, 60, text='[A328] = pedal worked out again from the converter word')
    K.fuzz('E4', 0x7EC6E, {0x6171: ('b', B), 0x6172: ('b', B), 0x5FD2: ('b', B)}, lambda x: {0xA2F8: ('w', x[0x6171] + x[0x6172])}, 20, text='[A2F8] = the two cruise answers added')
    K.fuzz('E5', 0x7ECAE, {0x6AA6: ('b', [0, 1, 2])}, lambda x: {0xA2FC: ('w', x[0x6AA6])}, 10, text='[A2FC] = the throttle permit answer')
    K.fuzz('E6', 0x7ECFC, {0x6AA4: ('b', B), 0x6AA5: ('b', B)}, lambda x: {0xA304: ('w', x[0x6AA4] + x[0x6AA5])}, 20, text='[A304] = the two throttle fault answers added')
    def cpu():
        v, old = ch([0x55555555, 0x55555555, 0xAAAAAAAA, 0]), ch(B); e = K.machine(); e.stub(0x58594, r0=v); R(e, (0xA344, 'b', old), (0x366C, 'b', 0), (0x2E28, 'h', P(0)), (0x2E2A, 'h', P(0))); e.call(0x7EF4A); return K.get(e, 0xA344, 'b') == (1 if v == 0x55555555 else old), v == 0x55555555
    trial('E7', '[A344] = 1: the processor self test passed in this drive', 30, cpu)
    # --- F: idle speed code
    def win(x):
        p_, lo, hi, r = x[0x620C], x[0xA348], x[0xA34C], x[0xA353]; lim = C(0xC540C)
        if lo > p_:
            lo = p_
            if not lim > abs(f32(hi - lo)): lo = hi = p_; r = 1
        if not hi > p_:
            hi = p_
            if not lim > abs(f32(hi - lo)): lo = hi = p_; r = 1
        return {0xA348: ('f', lo), 0xA34C: ('f', hi), 0xA353: r}
    K.fuzz('F1', 0x7F08A, {0x620C: ('f', (250., 400.)), 0xA348: ('f', (290., 310.)), 0xA34C: ('f', (311., 335.)), 0xA353: ('b', B)}, win, 400, text='[A348] [A34C] = lowest and highest manifold pressure of the window; [A353] = 1: moved over 30 mmHg, start again')
    K.fuzz('F2', 0x7F0E0, {0xA350: n8(40), 0xA353: ('b', B)}, lambda x: {0xA350: 0, 0xA353: 0} if x[0xA353] == 1 else {0xA350: sat8(x[0xA350]), 0xA353: x[0xA353]}, 40, text='[A353] wiped when [A350] starts again')
    K.fuzz('F3', 0x7F106, {0x5BE3: ('b', B), 0xA360: ('b', B), 0x65C0: ('b', B), 0xA361: ('b', B), 0xA35B: n8(40), 0xA35C: n8(40)}, lambda x: {0xA35B: sat8(x[0xA35B]) if x[0x5BE3] == x[0xA360] else 0, 0xA35C: sat8(x[0xA35C]) if x[0x65C0] == x[0xA361] else 0, 0xA360: x[0x5BE3], 0xA361: x[0x65C0]}, 150, stubs={0x584DC: 1, 0x582D2: 1, 0x582AC: 0, 0x22CEA: 1, 0x2F8EA: 0}, text='[A35B] = passes since the A/C clutch last changed, [A35C] = since the neutral switch did; [A360] [A361] = their last state')
    # --- G: closed stop P2109 and motor duty P2119
    def stop(x):
        out = lambda v: C(0xC4B38) > v or v > C(0xC4B3C); q = [(x[0x212E] >> 8, out(x[0x210C])), (x[0x2130] >> 8, out(x[0x211C]))]; v = 2 if (1, True) in q else 1 if (1, False) in q else 0; o = {0xA36F: v, 0xA368: ('h', 0), 0xA36A: ('h', 0), 0xA36D: x[0xA36D], 0xA370: x[0xA370]}
        if x[0xA36C] == 1:
            if x[0x627E] == 1: o[0xA370] = 1
            if v == 2: o[0xA368] = ('h', sat(x[0xA368])); o[0xA370] = 1
            elif v == 1 and x[0x627E] != 1: o[0xA36A] = ('h', sat(x[0xA36A])); o[0xA36D] = 1
        return {**o, 0x2E2C: Pk(1) if o[0xA370] == 1 and x[0xA36C] == 1 and (x[0x627E] == 1 or v == 2) else ('h', x[0x2E2C])}
    K.fuzz('G1', 0x7F71A, {0x210C: around(9.884, 15., 20.116), 0x211C: around(9.884, 15., 20.116), 0x212E: kept(), 0x2130: kept(), 0x627E: ('b', [0, 0, 1]), 0xA36C: KB, 0xA368: n16(1), 0xA36A: n16(1), 0xA36D: ('b', [0]), 0xA370: ('b', [0]), 0x2E2C: kept(0)}, stop, 800, text='[A36F] = 2: a learned closed stop is out of 9.88 to 20.12 %, 1: fine, 0: none learned; [A368] = passes out, [A36A] = passes fine, [A36D] = seen fine in this drive')
    K.fuzz('G2', 0x7F70C, {0x8CAC: ('b', [0, 1, 2])}, lambda x: {0xA36C: int(x[0x8CAC] == 1)}, 10, text='[A36C] = 1: the closed stop check may judge')
    def drop(x):
        g1, h1, k_, q = x[0x212E] >> 8, x[0x2130] >> 8, x[0x2E2C] >> 8, x[0x65BD]; v = x[0xA36E]
        if q == 1: v = (0 if k_ == 1 else 1) if 1 in (g1, h1) else v
        elif h1 == 1: v = 1 if k_ == 0 else v
        else: v = 0
        return {0xA36E: v}
    K.fuzz('G3', 0x7F826, {0x212E: kept(), 0x2130: kept(), 0x2E2C: kept(), 0x65BD: ('b', B), 0xA36E: ('b', B)}, drop, 120, text='[A36E] = 1: a closed stop is learned and P2109 is not set')
    def repair(sec, fn, kp, cp, stubs):
        def one():
            good, v, w = ch(B), ch(B), ch(B); e = K.machine(stubs); R(e, (kp, 'h', P(v) if good else P(v) ^ 1), (cp, 'b', w)); e.call(fn); return (K.get(e, kp, 'h'), K.get(e, cp, 'b')) == ((P(v), v) if good else (P(w), w)), good
        trial(sec, f'[{cp:04X}] = copy of the kept pair [{kp:04X}], put back when the pair is broken', 30, one)
    repair('G4', 0x7F6D8, 0x2E2C, 0xA370, {0x7F70C: 0, 0x7F71A: 0, 0x7F826: 0}); repair('G5', 0x7FB3C, 0x2E38, 0xA380, {0x7FB6C: 0, 0x7FB7A: 0}); repair('G6', 0x7E2D8, 0x2E24, 0xA340, {0x7E31C: 0})
    SUP = {0x7FD6A: 0, 0x7FE28: 0, 0x7FDBE: 0, 0x7FE5C: 0}; repair('H1', 0x7FD08, 0x2E3C, 0xA391, SUP); repair('H1', 0x7FD08, 0x2E3E, 0xA392, SUP)
    K.fuzz('G7', 0x7FB6C, {0x8CAB: ('b', [0, 1, 2])}, lambda x: {0xA37E: int(x[0x8CAB] == 1)}, 10, text='[A37E] = 1: the motor duty check may judge')
    def duty(x):
        o = {0xA378: 0, 0xA37A: 0, 0xA37C: 0}; ok, cp = x[0xA37F], x[0xA380]
        if x[0xA37E] == 1:
            if C(0xC4B0C) > abs(x[0x8D4C]): ok = 1 if x[0xA37C] >= c(0xC47D2) else ok; o[0xA37C] = sat(x[0xA37C])
            elif C(0xC4B10) > x[0x6624]: cp = 1 if x[0xA37A] >= c(0xC47D6) else cp; o[0xA37A] = sat(x[0xA37A])
            else: cp = 1 if x[0xA378] >= c(0xC47D4) else cp; o[0xA378] = sat(x[0xA378])
        return {**{a: ('h', v) for a, v in o.items()}, 0xA37F: ok, 0xA380: cp}
    K.fuzz('G8', 0x7FB7A, {0x8D4C: ('f', [-100., -95., -94., 0., 94., 95., 100.]), 0x6624: ('f', [0., 499., 500., 3000.]), 0xA37E: KB, 0xA378: n16(c(0xC47D4)), 0xA37A: n16(c(0xC47D6)), 0xA37C: n16(c(0xC47D2)), 0xA37F: ('b', B), 0xA380: ('b', B)}, duty, 500, text='[A378] = passes at 95 % motor duty or more (125 = P2119), [A37A] = the same under 500 rpm (313), [A37C] = passes below it, [A37F] = seen fine')
    # --- H: throttle motor supply P2102, P2103
    def low_ok(x):
        v = x[0x63B0]; n = 1 if v >= 11 else 0 if v < 6 else x[0xA390]; return {0xA390: n, 0xA38C: int(n == 1 and x[0x8CA8] == 1 and x[0x233C] == 0 and x[0xAF3D] == 0)}
    K.fuzz('H2', 0x7FD6A, {0x63B0: ('f', [5., 5.9, 6., 8., 10.9, 11., 14.]), 0xA390: ('b', B), 0x8CA8: KB, 0x233C: ('b', [0, 0, 1]), 0xAF3D: ('b', [0, 0, 1])}, low_ok, 300, text='[A390] = battery good: on from 11 V, off under 6 V; [A38C] = 1: the missing supply check may judge')
    K.fuzz('H3', 0x7FE28, {0x63B0: ('f', [5., 5.9, 6., 8., 14.]), 0x8CA8: ('b', [0, 0, 1]), 0x233C: ('b', [0, 0, 1]), 0xAF3D: ('b', [0, 0, 1])}, lambda x: {0xA38D: int(x[0x63B0] >= 6 and not (x[0x8CA8] or x[0x233C] or x[0xAF3D]))}, 150, text='[A38D] = 1: the check for a supply that stays on may judge')
    def miss(x):
        n, m, ok, cp = x[0xA384], 0, x[0xA38E], x[0xA391]
        if x[0xA38C] == 1:
            if x[0x6598] > 5: m = sat(x[0xA386]); ok, n = (1, 0) if x[0xA386] >= c(0xC47E0) else (ok, n)
            else: n = sat(n); cp = 1 if n >= c(0xC47DE) else cp
        return {0xA384: ('h', n), 0xA386: ('h', m), 0xA38E: ok, 0xA391: cp}
    K.fuzz('H4', 0x7FDBE, {0xA38C: KB, 0x6598: ('f', [0., 4.9, 5., 5.1, 13.]), 0xA384: n16(c(0xC47DE)), 0xA386: n16(c(0xC47E0)), 0xA38E: ('b', B), 0xA391: ('b', B)}, miss, 300, text='[A384] = passes without motor supply (22 = P2102), [A386] = passes with it, [A38E] = seen fine')
    def stay(x):
        n, m, ok, cp = x[0xA388], 0, x[0xA38F], x[0xA392]
        if x[0xA38D] == 1:
            if x[0x6598] < 5: m = sat(x[0xA38A]); ok, n, cp = (1, 0, 0) if x[0xA38A] >= c(0xC47E4) else (ok, n, cp)
            else: n = sat(n); cp = 1 if n >= c(0xC47E2) else cp
        return {0xA388: ('h', n), 0xA38A: ('h', m), 0xA38F: ok, 0xA392: cp}
    K.fuzz('H5', 0x7FE5C, {0xA38D: KB, 0x6598: ('f', [0., 4.9, 5., 5.1, 13.]), 0xA388: n16(c(0xC47E2)), 0xA38A: n16(c(0xC47E4)), 0xA38F: ('b', B), 0xA392: ('b', B)}, stay, 300, text='[A388] = passes with supply although switched off (38 = P2103), [A38A] = passes without, [A38F] = seen fine')
    # --- I: neutral switch codes P0851, P0852
    for man in B:
        K.fuzz('I1', 0x7FF40, {0x65AC: ('b', B), **{a: ('b', B) for a in (0xA39B, 0xA39C, 0xA39D, 0xA39E)}}, lambda x, man=man: {**{a: 1 for a in (0xA39B, 0xA39C, 0xA39D, 0xA39E)}, (0xA3A3 if man else 0xA3A2): x[0x65AC]}, 30, stubs={0x22CF4: man}, text=f'gearbox answer {man}: [A39B] to [A39E] = 1 at a start')
    K.fuzz('I2', 0x7FF6E, {a: ('b', [0, 3]) for a in (0xA394, 0xA395, 0xA396, 0xA397, 0xA398, 0xA399, 0xA3A4, 0xA3A5)}, lambda x: {a: 0 for a in x}, 20, stubs={0x22CF4: 1}, text='"clear codes": all counts 0')
    def trips(x):
        s, prev = x[0x65AC], x[0xA3A3]; o = {a: x[a] for a in (0xA396, 0xA397, 0xA398, 0xA399, 0xA3A4, 0xA3A5)}; v, r = x[0x65FC], x[0x6624]
        if x[0xA39A] == 1:
            if (s, prev) in ((0, 1), (1, 0)): o = {a: 0 for a in o}
            idle = not v > C(0xC5554) and 600 <= r <= 900
            for seen, on, off, sp, lo, hi in ((0xA3A4, 0xA396, 0xA397, 0xC5540, 0xC554C, 0xC5550), (0xA3A5, 0xA398, 0xA399, 0xC5560, 0xC5564, 0xC5568)):
                if o[seen] == 0: o[seen] = int(idle)
                elif v >= C(sp) and C(lo) <= r <= C(hi): k_ = on if s else off; o[k_] = sat8(o[k_]); o[seen] = 0
        else: o[0xA3A4] = o[0xA3A5] = 0
        return {**o, 0xA3A3: s}
    K.fuzz('I3', 0x80232, {0x65AC: ('b', B), 0xA3A3: ('b', B), 0xA39A: KB, 0x65FC: ('f', [0., 0., 30., 63., 64., 90.]), 0x6624: ('f', [599., 600., 750., 900., 901., 1599., 1600., 2000., 2550., 2551.]), **{a: n8(3) for a in (0xA396, 0xA397, 0xA398, 0xA399)}, 0xA3A4: ('b', B), 0xA3A5: ('b', B)}, trips, 1500, text='[A398] [A399] = trips with the neutral switch stuck on / off, second count; [A3A5] = idle half of that trip seen')
    K.fuzz('I4', 0x8034C, {0x65AC: ('b', B), 0xA39A: ('b', B), 0xA39D: ('b', B), 0xA39E: ('b', B), **{a: ('b', [0, 3, 9]) for a in (0xA396, 0xA397, 0xA398, 0xA399)}}, lambda x: {0xA39D: 0 if x[0x65AC] == 1 else x[0xA39D], 0xA39E: x[0xA39E] if x[0x65AC] == 1 else 0}, 100, stubs=OFF, text='[A39D] = 1: neutral not yet seen since the start, [A39E] = 1: in gear not yet seen')
    def autor(x):
        s, rg = x[0x65AC], x[0x5E95]; a, b_ = x[0xA39B], x[0xA39C]
        if x[0xA39A] == 1:
            if s != x[0xA3A2]: a = b_ = 0
            else:
                if rg not in (5, 7) and s == 0: a = 0
                if rg in (5, 7) and s == 1: b_ = 0
        return {0xA39B: a, 0xA39C: b_, 0xA3A2: s}
    K.fuzz('I5', 0x800BC, {0x65AC: ('b', B), 0xA3A2: ('b', B), 0x5E95: ('b', [1, 5, 6, 7]), 0xA39A: KB, 0xA39B: ('b', B), 0xA39C: ('b', B)}, autor, 200, text='automatic only: [A39B] [A39C] = 0 once switch and range agreed')
    def autoc(x):
        a, b_, p1, p2 = x[0xA394], x[0xA395], x[0xA39B], x[0xA39C]
        if x[0xA39A] == 1 and x[0x5EAE] >> 8 == 0:
            if x[0x65AC] == 1:
                b_, p2 = (sat8(b_), p2) if p2 == 1 else (0, 1)
                if p2 == 1 and x[0xA39C] != 1 and p1 == 0: a, p1 = 0, 1
            else:
                if p1 == 1: a = sat8(a)
                else:
                    a, p1 = 0, 1
                    if p2 == 0: b_, p2 = 0, 1
        return {0xA394: a, 0xA395: b_, 0xA39B: p1, 0xA39C: p2}
    K.fuzz('I6', 0x8011A, {0x65AC: ('b', B), 0x5EAE: kept(0, 0, 1), 0xA39A: KB, 0xA39B: ('b', B), 0xA39C: ('b', B), 0xA394: n8(100), 0xA395: n8(100)}, autoc, 300, text='automatic only: [A394] = passes the switch stayed off, [A395] = stayed on, without agreeing (100 = code)')
    K.fuzz('I7', 0x801D6, {0xA39A: KB, 0xA394: n8(100), 0xA395: n8(100), 0xA39D: ('b', B), 0xA39E: ('b', B)}, lambda x: {0xA39D: 0 if x[0xA39A] == 1 and x[0xA394] == 0 else x[0xA39D], 0xA39E: 0 if x[0xA39A] == 1 and x[0xA395] == 0 else x[0xA39E]}, 100, stubs=OFF, text='automatic only: the same two cells')
    def since(x):
        n, s = x[0xA39F], x[0xA3A1]
        if x[0x65AE] == 0 and x[0xA3A0] == 1: n, s = 0, 1
        elif s == 1: n = sat8(n)
        return {0xA39F: n, 0xA3A1: s, 0xA3A0: x[0x65AE]}
    K.fuzz('I8', 0x7FFC6, {0x65AE: ('b', B), 0xA3A0: ('b', B), 0xA3A1: ('b', B), 0xA39F: n8(32)}, since, 100, stubs={0x582AC: 0, 0x22CF4: 1, 0x80054: 0}, text='[A3A1] = 1: cranking has ended once, [A39F] = passes since then, [A3A0] = crank request at the last pass')
    K.done()
