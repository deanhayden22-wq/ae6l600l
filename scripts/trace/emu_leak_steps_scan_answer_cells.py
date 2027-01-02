#!/usr/bin/env python3
"""Item 829 (plan row 629): cells written by 0x091000..0x09BFFF: parked and scan-tool tank leak test, line checks, wake timer test P2610, answers to the scan tool.
   python3 scripts/trace/emu_leak_steps_scan_answer_cells.py [section letters]   no letters = all sections"""
import random, sys
from cell_meaning import Kit, A, T
from emu_idle_cells import P
import emu_small_check_cells as M
K = Kit(829); M.K = K; B = [0, 1]
WANT = sys.argv[1] if len(sys.argv) > 1 else ''
only = lambda f: lambda sec, *a, **k: f(sec, *a, **k) if not WANT or sec[0] in WANT else None
K.fuzz = only(K.fuzz); trial = only(M.trial)
on = lambda s: not WANT or s in WANT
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
    random.seed(829)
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
    Z = lambda *a: {x_: 0 for x_ in a}
    LAM = ('f', [0.5, 0.7, 0.76, 0.8, 0.9, 0.97, 1.0, 1.1])
    OHM = ('f', (0., 400.))
    VOLT = ('f', [0., .1, .14, .15, .16, .19, .2, .21, .24, .25, .26, .29, .3, .31, .45, .5, .51, .54, .55, .56, .8])
    window = lambda x: int(x[0x76D4] > max(tab(0xAC4D4, x[0x40C8]), F(0xCBF28)) and x[0x7710] > x[0x76D4])
    stored = lambda idx, t: bit(idx, t)
    ms32 = lambda n: min(n * 32, 65535)
    def nocode(sec, entry, idx, dst, stubs, text, pre={}):
        def one():
            a, m = bit(idx, 0xADAC); v = ch([0, m, 255 ^ m, 255]); e = K.machine({**OFF, **stubs}); R(e, (a, 'b', v), (dst, 'b', 9)); puts(e, *[(p_, k_, q_) for p_, (k_, q_) in pre.items()]); e.call(entry)
            want = int(v & m != 0); return g(e, 'b', dst)[0] == want, want
        trial(sec, text, 40, one)
    sat32 = lambda a, b_: min(a + b_, 0xFFFFFFFF)
    div = lambda a, b_: rom(0xBE628, None, a, b_).fr(0)
    byte8 = lambda rec, x: rom(0xBE874, {4: rec}, x).R[0] & 255
    def counter(x, n, top, on): return 0 if not on else x[n] if x[n] >= top else sat8(x[n])
    import emu_remaining_scan_services as Q
    i16 = lambda v: (v & 65535) - (65536 if v & 32768 else 0)
    q = lambda mm: int(max(-32768., min(32767., mm * 133.322 / .25))) & 65535                  # mmHg -> steps of 0.25 Pa
    get32 = lambda e, a: e.read(A(a), 4)
    w14 = lambda v: ('h', v)
    # --- A: the parked leak test, one pass of 0x091AA4
    STEPV = {k: c(0xC4A9C + 2 * i) for i, k in enumerate('wait avg0 go4 max4 max5 win5 hold5 avg7 max8 early early_end max9 flat9 dip9 n11 max12 max13 win13 hold13 avg15 wait17 end17'.split())}
    FL = {k: C(a) for k, a in dict(lo3=0xC56DC, hi3=0xC56E0, go4=0xC56E4, d5=0xC56E8, w5=0xC56EC, min7=0xC56F0, rise8=0xC56F4, p8=0xC56F8, deep9=0xC56FC, dip9=0xC5700, a10=0xC5704, b10=0xC5708, d11=0xC570C, p11=0xC5710, p12=0xC5714, d13=0xC5718, w13=0xC571C, d15=0xC5720, d18=0xC5724).items()}
    FC = [0xAC68, 0xAC74, 0xAC78, 0xAC7C, 0xAC80, 0xAC84, 0xAC88, 0xAC8C, 0xAC90, 0xAC94, 0xAC98, 0xAC9C]; HC = [0xACC6, 0xACC8, 0xACCA, 0xACCC, 0xACF8, 0xACFE]; BC = list(range(0xACD0, 0xACDB)) + [0xACE2, 0xACF5, 0xAD02]
    KC = list(range(0x3480, 0x34D8, 4)); RC = [0x34E0, 0x34E2, 0x34E4, 0x34E6, 0x34E8]
    V, L_ = STEPV, FL
    def parked(x):
        o = {a: x[a] for a in FC + HC + BC + KC + RC}; s = new = x[0x34D8]; prev = x[0xAD02]; n, m = x[0xACC6], x[0xACF8]; p = x[0xAC6C]; raw = x[0x7E68]; sm = x[0xAC70]; atm = x[0xAC7C]; now = x[0xACC4]
        lo, hi, up_, dn = (tab(r, atm) for r in (0xABB80, 0xABB8C, 0xABBB0, 0xABBA4)); deep = x[0xACA0] - tab(0xABB98, 64. * n); K_ = lambda a, v: o.__setitem__(a, v)
        def zero(*a):
            for y in a: o[y] = 0
        def mean(dst, rel, nxt, a, b_):                                       # average over passes a..b_
            nonlocal new
            if n < b_: o[0xAC68] = f32(o[0xAC68] + raw); o[0xACCC] = o[0xACCC] + 1; o[dst] = p if rel else raw
            elif m < b_: o[dst] = (o[0xAC68] / o[0xACCC] - (atm if rel else 0.)) if o[0xACCC] else (p if rel else raw); new = nxt
        fail = lambda a: o.__setitem__(a, 1)
        def restart(): o[0xAC74] = o[0xAC78] = sm
        if s == 1:
            if prev == 0: n = 0
            elif m < V['wait'] <= n: new = 2
        elif s in (2, 6, 14):
            if prev == s - 1: n = 0; zero(0xAC68, 0xACCC)
            else: mean(*{2: (0xAC7C, 0, 3, 0, V['avg0']), 6: (0xAC84, 1, 7, 0, V['avg7']), 14: (0xAC88, 1, 15, 0, V['avg15'])}[s])
        elif s == 3: new = 4 if L_['lo3'] <= atm < L_['hi3'] else 20
        elif s == 4:
            if prev == 3: n = 0
            else:
                if n < V['go4'] and p <= L_['go4']: fail(0xACDA); K_(0x3480, q(p)); K_(0x3484, q(L_['go4']))
                if o[0xACDA] == 1 and n >= V['max4']: new = 5; K_(0x3488, q(p)); K_(0x348C, q(lo))
                elif lo > p or (o[0xACDA] == 0 and n >= V['go4']): new = 17; fail(0xACD0); K_(0x3480, q(p)); K_(0x3488, q(p)); K_(0x3484, q(L_['go4'])); K_(0x348C, q(lo))
        elif s in (5, 13):
            t0, ref, flag, a, b_, kk, dd, ww, big = (0xACC8, 0xAC98, 0xACD1, 'win5', 'hold5', (0x3490, 0x3494), L_['d5'], L_['w5'], V['max5']) if s == 5 else (0xACCA, 0xAC9C, 0xACD7, 'win13', 'hold13', (0x34B4, 0x34B8), L_['d13'], L_['w13'], V['max13'])
            dt = now - x[t0]; d = abs(p - x[ref]); w = abs(x[0xAC74] - x[0xAC78])
            if prev == s - 1: n = 0; o[t0] = now; restart()
            elif dt >= big: new = 17; fail(flag)
            elif m < V[a] <= n and not (d > dd or w > ww): new = s + 1; K_(kk[0], q(w)); K_(kk[1], q(ww))
            else:
                if m < V[a] <= n: n = 0; K_(kk[0], q(w)); K_(kk[1], q(ww))
                if m < V[b_] <= n: o[ref] = p; restart()
        elif s == 7:
            r = x[0xAC84]
            if L_['min7'] > r: new = 20
            else:
                new = 8 if lo <= r <= hi else 17; o[0xACD2] = o[0xACD2] if new == 8 else 1; K_(0x3498, q(r)); K_(0x349C, q(lo)); K_(0x34A0, q(hi))
        elif s == 8:
            dp = f32(p - x[0xAC84])
            if prev == 7: n = 0
            elif n >= V['max8']: new = 17; fail(0xACD3); K_(0x34A4, q(dp)); K_(0x34A8, q(L_['rise8']))
            elif not (L_['rise8'] > dp and L_['p8'] > p): new = 9; K_(0x34A4, q(dp)); K_(0x34A8, q(L_['rise8']))
        elif s == 9:
            if prev == 8: n = 0; o[0xAC94] = p; o[0xACF5] = 0
            else:
                def done(t): nonlocal new; new = t; o[0xAC8C] = p; K_(0x34AC, u16(float(n), C(0x927A0))); K_(0x34B0, u16(float(V['early_end']), C(0x927A0)))
                if n >= V['max9']: done(10)
                elif not (p > L_['deep9'] and p > deep):
                    if n >= V['early_end']: done(10); o[0xAC90] = p
                    elif x[0xACFE] >= V['early']: done(17); o[0xAC90] = p; fail(0xACD4)
                if m < V['flat9'] <= n: o[0xAC90] = p
                if p >= L_['dip9'] or n >= V['dip9']: o[0xACF5] = 1
                if o[0xACF5] != 1: o[0xAC94] = p
                elif n < V['max9']: o[0xAC94] = min(x[0xAC94], p)
        elif s == 10: new = 11 if L_['a10'] > abs(x[0xAC8C] - x[0xAC90]) and L_['b10'] > abs(x[0xAC94] - x[0xAC8C]) else 20
        elif s == 11:
            if prev == 10: n = 0
            elif n > V['n11']:
                new = 12 if K.rom[0xC47C7] == 0 else 17; o[0xACD5] = o[0xACD5] if new == 12 else 1
            elif abs(p - x[0xAC8C]) > L_['d11'] or p >= L_['p11']: new = 12
        elif s == 12:
            if prev == 11: n = 0
            elif n >= V['max12']: new = 17; fail(0xACD6)
            elif not p > L_['p12']: new = 13
        elif s == 15:
            r = x[0xAC88]; d = abs(x[0xAC84] - r); ok = dn <= r <= up_ and d <= L_['d15']; new = 16 if ok else 17; o[0xACD8] = o[0xACD8] if ok else 1
            for a, v in zip((0x34BC, 0x34C0, 0x34C4, 0x34C8, 0x34CC), (r, dn, up_, d, L_['d15'])): K_(a, q(v))
        elif s == 16:
            new = 17; o[0xACD9] = 1 if x[0xAC8C] > x[0xACA0] else o[0xACD9]; K_(0x34D0, q(x[0xAC8C])); K_(0x34D4, q(x[0xACA0]))
        elif s == 17:
            if 4 <= prev <= 16 and prev not in (6, 10, 14): n = 0; zero(0xAC68, 0xACCC)
            elif n < V['wait17']: o[0xAC80] = raw
            else: mean(0xAC80, 0, 18, 0, V['end17'])
        elif s == 18: r = x[0xAC80]; new = 19 if L_['lo3'] <= r < L_['hi3'] and L_['d18'] > abs(atm - r) else 20
        elif s == 19:
            new = 20; bad = [x[a] for a in range(0xACD0, 0xACDA)]
            o[0x34E0 if any(bad[:4] + bad[5:9]) else 0x34E2 if bad[4] else (0x34E4 if x[0xACA4] > x[0xAC8C] else 0x34E6) if bad[9] else 0x34E8] = 1
            if x[0xACE1] == 1: o[0xACE2] = 1
        o[0xACFE] = x[0xACFE] + 1 if s == 9 and n < V['early_end'] and not (p > L_['deep9'] and p > deep) else 0
        o[0xACC6] = o[0xACF8] = n; o[0xAD02] = s; o[0x34D8] = new
        return o
    ROWS = [(1, '[AD02] is the step of the last pass, [ACF8] the pass count of the last pass; step 1 waits'), (2, 'mean start pressure [AC7C], sum and count in [AC68] and [ACCC]'), (3, 'start pressure in range'), (4, 'pump at its own hole: [ACDA] pump pulled within 109 passes, [ACD0] fail'), (5, 'steady pressure wanted: [ACC8] start time, [AC98] compare pressure, [AC74] / [AC78] extremes, [ACD1] fail'),
            (6, 'mean pressure at the pump hole, first time [AC84]'), (7, 'that pressure in range, else [ACD2]'), (8, 'valve over: pressure must rise, else [ACD3]'), (9, 'pulling on the tank: [AC8C] end, [AC90] late, [AC94] lowest pressure, [ACF5] lowest is kept, [ACD4] too much vacuum early'), (10, 'the three agree'), (11, 'vent step, [ACD5]'), (12, 'valve back, [ACD6]'),
            (13, 'steady pressure again: [ACCA] start time, [AC9C], [ACD7]'), (14, 'mean pressure at the pump hole, second time [AC88]'), (15, 'second in range and near the first, else [ACD8]'), (16, '[ACD9] = the tank stayed above the limit: a leak'), (17, 'pump off, mean pressure at the end [AC80]'), (18, 'end pressure in range'), (19, 'the flags give the result; asked for by the scan tool -> [ACE2]')]
    def one(s):
        def run_():
            e = K.machine(); x = {a: f32(u(-45., 3.)) for a in FC}; x.update({a: 0 for a in HC + BC + KC + RC}); x[0x34D8] = s
            edge = sorted(V.values()); k = ch([0, 1, 2, 3, 4]); prev = s - 1 if k == 0 else s if k < 4 else ri(0, 20); x[0xAD02] = prev
            n = ch([ri(0, 15000), ch(edge), ch(edge) + ri(-1, 1), ri(0, 480)]); x[0xACC6] = max(n, 0); x[0xACF8] = max(x[0xACC6] - ch([0, 1, 1, 1]), 0)
            x[0xAC7C] = f32(ch([u(550., 840.), 740., 760.])); x[0xAC80] = f32(ch([u(550., 840.), 750.])); x[0x7E68] = f32(x[0xAC7C] + u(-45., 3.)); x[0xAC6C] = f32(ch([x[0x7E68] - x[0xAC7C], u(-2.5, 0.), u(-39., -3.)])); x[0xAC70] = f32(x[0xAC6C] + u(-2., 2.))
            x[0xACCC] = ri(0, 156); x[0xAC68] = f32(x[0xACCC] * x[0xAC7C]); x[0xACC4] = ri(100, 1600); x[0xACC8] = x[0xACC4] - ri(0, 60); x[0xACCA] = x[0xACC4] - ri(0, 60); x[0xACFE] = ri(0, 10)
            if ch(B): x[0xAC78] = f32(x[0xAC74] + u(0., 4.)); x[0xAC88] = f32(x[0xAC84] + u(-9., 9.)); x[0xAC6C] = f32(x[0xAC84] + u(0., 3.)) if s == 8 else x[0xAC6C]
            x[0xACA0] = f32(u(-30., -5.)); x[0xACA4] = f32(x[0xACA0] * .377 + .341); x[0xACE1] = ch(B); x[0xACF5] = ch(B); x[0xACDA] = ch(B)
            f_ = ri(0, 11); x.update({0xACD0 + f_: 1} if f_ < 10 and s == 19 else {})
            for a, v in x.items():
                if a in KC: e.write(A(a), 4, 0)
                elif a in RC or a == 0x34D8: K.put(e, a, 'h', P(v))
                else: K.put(e, a, 'f' if a in FC or a in (0x7E68, 0xAC6C, 0xAC70, 0xACA0, 0xACA4) else 'h' if a in HC or a == 0xACC4 else 'b', v)
            e.max_steps = 400000; e.call(0x91AA4); w = parked(x); bad = {}
            for a, v in w.items():
                r = K.get(e, a, 'f') if a in FC else K.get(e, a, 'h') if a in HC else get32(e, a) >> 16 if a in KC else K.get(e, a, 'b')
                good = near(r, v, 2e-3) if a in FC else min((r - v) % 65536, (v - r) % 65536) <= 1 if a in KC else r == v
                if not good: bad[hex(a)] = (r, v)
            if bad and not getattr(K, 'told', {}).get(s): K.told = {**getattr(K, 'told', {}), s: 1}; print('  step', s, 'prev', prev, 'n', x[0xACC6], x[0xACF8], 'p', x[0xAC6C], bad)
            return not bad, (w[0x34D8], n % 2 if s == 10 else w[0xACD9] if s == 16 else tuple(w[a] for a in RC) if s == 19 else 0)
        return run_
    if on('A'):
        for i, (s, text) in enumerate(ROWS): trial(f'A{s}', f'step {s}: {text}', 200, one(s))
    # --- B: may it run, and why not
    BATT = ('f', [9., 10.8, 10.95, 12.5])
    hy = lambda v, lo_, hi_, old: 0 if v < lo_ else 1 if v >= hi_ else old
    TEMP = ('f', [-10., 1.8, 2., 4.3, 4.5, 20., 42.4, 43., 44.9, 45.1, 60.])
    for wk, st in ((1, 1), (0, 1), (1, 0)):
        def may(x, wk=wk, st=st):
            f_, t_ = hy(x[0xACC0], 1.9, 4.4, x[0xAD0F]), hy(x[0xACC0], 42.5, 45., x[0xAD10]); base = x[0x65BD] == 0 and x[0x4130] >= 10.9 and x[0xACC4] < 1641 and x[0x34D8] >> 8 < 20
            plan = wk == 1 and base and x[0x34DE] >> 8 == 1 and x[0x34DA] >> 8 == 1 and f_ == 1 and t_ == 0 and .2 > x[0x31E0] and x[0x3194] >= tab(0xAB6B0, x[0xACC0]) and x[0xACF7] == 0 and x[0xACF6] == 0
            ask_ = x[0x65BD] == 1 and x[0x4130] >= 10.9 and x[0xACC4] < 1641 and x[0x34D8] >> 8 < 20 and st == 1 and f_ == 1 and t_ == 0 and x[0xB005] == 1
            return {0xAD0F: f_, 0xAD10: t_, 0xACDB: int(plan or ask_), 0xACE1: int(ask_ and not plan)}
        K.fuzz('B1', 0x9155E, {0x65BD: ('b', B if st else [1]), 0x4130: ('f', [10.8, 12.5, 12.5, 13.]), 0xACC4: ('h', [0, 1000, 1000, 1640, 1641]), 0x34D8: ('h', [P(5), P(5), P(5), P(20)]), 0x34DE: ('h', [P(0), P(1), P(1), P(1)]), 0x34DA: ('h', [P(0), P(1), P(1), P(1)]), 0x34DC: ('h', [P(0)]), 0x31DC: ('b', [1]), 0x31E0: ('f', [0., 0., .1, .3]), 0x3194: ('f', [0., 20000., 20000., 20000.]), 0xACC0: TEMP, 0xACF7: ('b', [0, 0, 0, 1]), 0xACF6: ('b', [0, 0, 0, 1]), 0xB005: ('b', B), 0xAD0F: ('b', B), 0xAD10: ('b', B)}, may, 500, stubs={0x5CC9A: wk, 0x22F92: st}, text=f'why the parked test may run: [AD0F] warm enough, [AD10] too warm, [34DA] battery and fuel at key-off, [34DE] a drive before, [ACF7] waiting for the next wake-up; asked for by the scan tool -> [ACE1]; woken {wk}, stopped {st}')
    def off(x):
        lv = hy(x[0x637C], 98., 100., x[0xAD04]); edge = x[0xAD06] == 1 and x[0x65BD] == 0
        return {0xAD04: lv, 0xAD06: x[0x65BD], 0x34DA: ('h', P(int(x[0x4130] >= 10.9 and lv == 0)) if edge else x[0x34DA])}
    K.fuzz('B2', 0x914B6, {0x4130: BATT, 0x637C: ('f', [10., 40., 97.9, 99., 100.1]), 0x65BD: ('b', B), 0xAD06: ('b', B), 0xAD04: ('b', B), 0x34DA: ('h', [P(0), P(1)])}, off, 250, stubs={0xBDBCC: 0}, text='key-off: [34DA] = battery and fuel level allow the test, [AD04] tank over full, [AD06] last key')
    for wk in B:
        def wake(x, wk=wk):
            s, w9 = x[0x34D8] >> 8, x[0x3694] >= 9; o = {0xACF7: x[0xACF7], 0xACFA: ('h', 0), 0xACFC: ('h', 0)}
            if x[0xACDB] == 0:
                if wk == 0: s = 20 if s else 0
                elif s == 0 and w9: o[0xACFA] = ('h', sat(x[0xACFA])); s = 20 if x[0xACFA] >= 78 else 0
                elif s >= 4 or (s and w9): s = 20
                elif s == 0: o[0xACF7] = 1 if x[0xACFC] >= 78 else x[0xACF7]; o[0xACFC] = ('h', sat(x[0xACFC]))
                else: o[0xACF7] = 1; s = 0
            o[0x34D8] = ('h', P(s)); return o
        K.fuzz('B3', 0x91944, {0x34D8: ('h', [P(v) for v in (0, 0, 1, 3, 4, 12, 20)]), 0x3694: ('b', [0, 3, 8, 9, 12]), 0xACDB: ('b', [0, 0, 0, 1]), 0xACF7: ('b', [0]), 0xACFA: n16(78), 0xACFC: n16(78)}, wake, 200, stubs={0x5CC9A: wk}, text=f'not allowed: [ACFC] passes to the request for another wake-up [ACF7], [ACFA] passes to giving up after wake-up 9; woken {wk}')
    for cr in B:
        _n = c(0xC4ACA); drive_ = (lambda x, cr=cr: (lambda go, ak: {0xAD03: 0, 0xAD08: x[0xB004], 0x34D8: ('h', P(0) if go or ak else x[0x34D8]), 0x34DC: ('h', P(0) if go or ak else x[0x34DC]), 0x34DE: ('h', P(1) if go or ak else P(0) if cr == 0 else x[0x34DE])})(cr == 0 and x[0x67EC] >= _n, x[0xAD08] == 0 and x[0xB004] == 1))
        K.fuzz('B4', 0x944B4, {0x67EC: n16(_n), 0xB004: ('b', B), 0xAD08: ('b', B), 0xAD03: ('b', B), 0x34D8: ('h', [P(20)]), 0x34DC: ('h', [P(1)]), 0x34DE: ('h', [P(0), P(1)])}, drive_, 100, stubs={0x2F8EA: cr}, text=f'after the start: [34DE] a real drive came before the next stop, [34DC] finished for this stop, [AD08] last request; cranking {cr}')
    K.fuzz('B5', 0x943C8, {0x34D8: ('h', [P(v) for v in range(21)]), 0x34DC: ('h', [P(0), P(1)]), 0xACDD: ('b', [0]), 0xACDE: ('b', [0]), 0xACDF: ('b', [0]), 0xACE0: ('b', [0])}, lambda x: {0x34DC: ('h', P(1) if x[0x34D8] >> 8 == 20 else x[0x34DC])}, 80, text='[34DC] := 1 at step 20: finished for this stop')
    def lim(x): r = x[0xAC88] if x[0x34D8] >> 8 >= 13 else x[0xAC84]; return {0xACA0: ('f', r - C(0xC5728) if x[0xACDB] else x[0xACA0]), 0xACA4: ('f', (r - C(0xC5728)) * C(0xC572C) - C(0xC5730) if x[0xACDB] else x[0xACA4])}
    K.fuzz('B6', 0x9438E, {0xACDB: KB, 0x34D8: ('h', [P(5), P(12), P(13), P(16)]), 0xAC84: ('f', (-30., -10.)), 0xAC88: ('f', (-30., -10.)), 0xACA0: ('f', (-30., -10.)), 0xACA4: ('f', (-12., -4.))}, lim, 80, text='[ACA0] = the pressure at the pump hole: a tight tank must go below it')
    # --- C: the report, drive counts, the scan-tool version
    def rep():
        e = K.machine({**OFF, 0x2F8EA: 0, 0x58404: 0, 0x58458: 0, 0x5836C: 0}); bt, lv, old, ask_, n, ad7, e2 = ch([9., 12.5, 12.5]), ch([40., 97., 99., 101.]), ch(B), ch(B), ch([1000, 1249, 1250, 1251]), ch(B), ch(B); res = ch([None, 0x34E0, 0x34E2, 0x34E4, 0x34E6, 0x34E8])
        R(e, (0x4130, 'f', bt), (0x637C, 'f', lv), (0x67EC, 'h', n), (0xB005, 'b', ask_), (0xAD05, 'b', old), (0xAD07, 'b', ad7), (0xACE2, 'b', e2), (0xACDC, 'b', 0), (0xACE3, 'b', 9), (0xACE4, 'b', 0)); [K.put(e, a, 'h', P(int(a == res))) for a in RC]
        for a in KC: e.write(A(a), 4, pair(0))
        e.call(0x92F1A); l5 = hy(lv, 98., 100., old); ok3 = int((bt >= 10.9 and l5 == 0) or ask_ == 1); s7 = int(n >= 1250); want = int((ad7 == 0 and s7 == 1) or e2 == 1)
        rep_ = int(want and ok3 and res is not None and ask_ == 0); return g(e, 'b', 0xAD05, 0xAD07, 0xACE3) == [l5, s7, ok3] and (K.get(e, 0xACE4, 'b') == rep_), rep_
    trial('C1', 'report at the next start: [AD05] tank over full, [AD07] engine ran long enough, [ACE3] battery and fuel allow the report, [ACDC] report wanted, [ACE4] = a result of a test the car started itself was reported', 200, rep)
    K.fuzz('C2', 0x965C0, {0xACE4: ('b', B), 0xA59E: ('b', B), 0xA5A3: ('b', [0, 0, 1]), 0xAD2E: ('b', B), 0xAD2F: ('b', B), 0x35DC: ('w', [pair(7)]), 0x35E0: ('w', [pair(3)])}, lambda x: {0xAD2E: int(x[0xAD2E] or x[0xA59E] == 1), 0xAD2F: int(x[0xAD2F] or (x[0xACE4] == 1 and x[0xA5A3] == 0)), 0x35DC: ('w', pair(7 + int(x[0xA59E] == 1 and not x[0xAD2E]))), 0x35E0: ('w', pair(3 + int(x[0xACE4] == 1 and not x[0xA5A3] and not x[0xAD2F])))}, 80, text='[AD2E] this drive counted, [AD2F] its test counted')
    def ratio(): a, b_ = ri(0, 60), ri(0, 60); e = K.machine(); e.write(A(0x35DC), 4, pair(a)); e.write(A(0x35E0), 4, pair(b_)); e.call(0x96640); w = 65535 if a == 0 else min(65535, int(b_ / a * 8192 + .5)); return abs(K.get(e, 0xAD2C, 'h') - w) <= 1, a == 0 or b_ > a
    trial('C3', '[AD2C] = finished tests / counted drives, 1/8192; 65535 = no drive', 80, ratio)
    CODES3 = [0x0C82, 0x0C46, 0x0C1E]
    def may2():
        e = K.machine(); bits = [ch([1, 1, 1, 0]) for _ in CODES3]; x = dict(pat=ch([1, 1, 0]), lvl=ch([10., 19.9, 20.1]), t=ch([1999, 2000, 3000]), v=ch([10.8, 12.5]), rpm=ch([1900., 2100.]), dp=ch([190., 210.]), spd=ch([99., 101.]), n=ch([0, 5, 1000, 65534])); mem = {}
        for o_, b_ in zip(CODES3, bits): mem[0xADAC + K.rom[0x9A834 + o_]] = mem.get(0xADAC + K.rom[0x9A834 + o_], 0) | (K.rom[0x9A835 + o_] if b_ else 0)
        for a, v in mem.items(): K.put(e, a, 'b', v)
        R(e, (0x7E59, 'b', x['pat']), (0x637C, 'f', x['lvl']), (0x67EE, 'h', x['t']), (0x4130, 'f', x['v']), (0x6624, 'f', x['rpm']), (0x6898, 'f', 760.), (0x61FC, 'f', 760. - x['dp']), (0x65FC, 'f', x['spd']), (0xAD00, 'h', x['n']), (0xAD0E, 'b', 0), (0xACEB, 'b', 1), (0xACE6, 'b', 0)); e.call(0x94542)
        al = int(all(bits) and x['pat'] and x['lvl'] <= 20. and x['t'] >= c(0xC4ACC) and x['v'] >= 10.9); go = x['rpm'] >= 2000. and x['dp'] >= 200. and x['spd'] >= 100.; w = [al, int(go and x['n'] >= c(0xC4ACE))]
        return g(e, 'b', 0xACE5, 0xAD0E) == w and K.get(e, 0xAD00, 'h') == (sat(x['n']) if go else 0), (al, w[1])
    trial('C4', '[AD00] passes of steady driving (2000 rpm, 200 mmHg vacuum, 100 km/h), [AD0E] enough of them', 250, may2)
    K.fuzz('C5', 0x947A2, {0xACE5: KB, 0x7E68: ('f', (700., 760.)), 0xAC7C: ('f', [750.]), 0xAC70: ('f', (-40., 2.)), 0xAC74: ('f', (-40., 2.)), 0xAC78: ('f', (-40., 2.)), 0xAC6C: ('f', [0.])}, lambda x: (lambda r, s: {0xAC6C: ('f', r), 0xAC70: ('f', s), 0xAC74: ('f', min(s, x[0xAC74])), 0xAC78: ('f', max(s, x[0xAC78]))} if x[0xACE5] == 1 else {a: ('f', 0.) for a in (0xAC6C, 0xAC70, 0xAC74, 0xAC78)})(x[0x7E68] - x[0xAC7C], lag(x[0x7E68] - x[0xAC7C], x[0xAC70], C(0xC56D8), C(0x948E4))), 80, text='[AC70] smoothed tank pressure under the start value, [AC74] its lowest, [AC78] its highest')
    def smean(entry, flag, sumc, dst, nset, hold, n_):
        def one_():
            e = K.machine(); fl, n, k_ = ch([0, 1, 1, 1]), ch([0, 5, max(hold - 1, 0), hold, n_ - 1, n_, n_ + 3]), ch([0, 1, 40]); tot = k_ * 745.; R(e, (0x7E68, 'f', 741.), (flag, 'b', fl), (sumc, 'f', tot), (0xACCC, 'h', k_), (0xACCE, 'h', n), (0xAC7C, 'f', 760.), (0xAC6C, 'f', -19.), (nset, 'b', 0), (dst, 'f', 1.)); e.call(entry)
            if fl == 0: w = (0., 0, 0, None)
            elif n < hold: w = (tot, k_, 0, None)
            elif n < n_: w = (tot + 741., k_ + 1, 0, None)
            else: w = (tot, k_, 1, (tot / k_ if k_ else 741.))
            r = (K.get(e, sumc, 'f'), K.get(e, 0xACCC, 'h'), K.get(e, nset, 'b')); ok = near(r[0], w[0], .1) and r[1:] == w[1:3] and K.get(e, flag, 'b') == 1
            if w[3] is not None: ok = ok and near(K.get(e, dst, 'f'), w[3] - (760. if dst != 0xAC7C else 0.), .05)
            return ok, (fl, w[2])
        return one_
    trial('C6', 'scan-tool step 1: [AD09] entered, [ACCC] readings in the sum, [AC7C] mean', 120, smean(0x9480A, 0xAD09, 0xAC68, 0xAC7C, 0xACE7, 0, c(0xC4AD0)))
    trial('C7', 'scan-tool step 3: [AD0A] entered, [ACCC] readings', 120, smean(0x94914, 0xAD0A, 0xAC68, 0xACA8, 0xACEA, c(0xC4AD2), c(0xC4AD4)))
    def purge():
        e = K.machine(); fl = ch(B); n = ch([0, 5, c(0xC4ADA) - 1, c(0xC4ADA)]); pr = ch([-60., -20., 3.]); R(e, (0xAC6C, 'f', pr), (0x6898, 'f', 760.), (0x61FC, 'f', 500.), (0x637C, 'f', 15.), (0xAD0B, 'b', fl), (0xACB4, 'f', -7.), (0xACCE, 'h', n), (0xACAC, 'f', .1), (0xACB0, 'f', 9.)); e.call(0x94AC4)
        work = fl == 1 and not pr <= C(0xC5760) and n < c(0xC4ADA); duty = tab2(0xABFA8, 260., 15.); return K.get(e, 0xAD0B, 'b') == 1 and near(K.get(e, 0xACB4, 'f'), pr if fl == 0 else -7.) and near(K.get(e, 0xACB0, 'f'), duty if work else 9.), (fl, work)
    trial('C8', 'scan-tool step 7: [AD0B] entered, [ACB4] pressure at its start, [ACB0] largest vapour valve opening, table 0x0ABFA8', 80, purge)
    def valve(): e = K.machine(); z_ = ch(B); R(e, (0xAD0C, 'b', 0), (0xACE6, 'b', z_), (0xAD0D, 'b', 0), (0xAC70, 'f', -3.), (0xACA8, 'f', -3.)); R(e, (0xAC6C, 'f', -3.)); e.call(0x949EC); return K.get(e, 0xAD0D, 'b') == z_, z_
    trial('C9', 'scan-tool step 5: [AD0D] entered', 20, valve)
    def zero_():
        e = K.machine(); cells_ = [0xAD09, 0xAD0A, 0xAD0B, 0xAD0D]; v = ri(1, 9); R(e, *[(a, 'b', v) for a in cells_]); e.call(0x94CC2); return g(e, 'b', *cells_) == [0] * 4, v % 2
    trial('C10', 'all four "entered" marks go to 0 when the scan-tool test ends', 20, zero_)
    # --- D: wheel speed, cam control, electrical checks with the key off
    def cam(x): r = x[0xAC03]; return {0xAC04: sat8(x[0xAC04]) if r == 2 else x[0xAC04], 0xAC02: sat8(x[0xAC02]) if x[0x91F9] == 1 else x[0xAC02], 0xAC03: sat8(r) if x[0x91F9] == 1 else 0}
    K.fuzz('D1', 0x910D4, {0x91F9: KB, 0xAC02: n8(7), 0xAC03: n8(2), 0xAC04: n8(3)}, cam, 120, text='[AC02] passes with cam control, [AC03] on end, [AC04] times it lasted 2 passes')
    def whl(x):
        a, b_ = x[0x5FA8], x[0x5FA4]; n_ = 10
        if x[0xAC64] != 1: return {0xAC65: 0, 0xAC66: 0}
        if a >= 300. or b_ >= 300.: return {0xAC65: 0 if x[0x5F96] else x[0xAC65] if x[0xAC65] >= n_ else x[0xAC65] + 1, 0xAC66: 0}
        return {0xAC65: 0, 0xAC66: (x[0xAC66] if x[0xAC66] >= n_ else x[0xAC66] + 1) if a > 0 and b_ > 0 else 0}
    K.fuzz('D2', 0x91292, {0xAC64: KB, 0x5FA8: ('f', [0., 50., 50., 299., 301.]), 0x5FA4: ('f', [0., 50., 50., 299., 301.]), 0x5F96: ('b', [0, 0, 1]), 0xAC65: n8(10), 0xAC66: n8(10)}, whl, 250, stubs=OFF, text='P0500: [AC65] passes with a wheel speed at 300 km/h or more, [AC66] good passes; 10 each')
    def lines(sec, entry, io, mask, want_, st, bad, n_bad, n_good, c0, kp, name):
        def one_():
            gate, bit_, s_ = ch([1, 1, 1, 0]), ch([0, 1, 1]), ch([0, 1, 2, 3]); a, b_ = ch([0, 3, n_good - 1, n_good, 65535]), ch([0, 3, n_bad - 1, n_bad, 65535]); e = K.machine({0x584FA: gate, 0x584C8: gate}); e.mmio(A(io), mask if (bit_ == want_) else 0) if want_ else e.mmio(A(io), 0 if bit_ else mask)
            R(e, (st, 'b', s_), (c0, 'h', a), (c0 + 2, 'h', b_), (kp, 'h', P(0)), (kp + 2, 'h', P(0))); e.call(entry); go = gate and bit_; f_ = s_ in bad
            w = [0, 0, P(0), P(0)] if not go else [0, sat(b_), P(int(b_ >= n_bad)), P(0)] if f_ else [sat(a), 0, P(0), P(int(a >= n_good))]
            return g(e, 'h', c0, c0 + 2, kp, kp + 2) == w, (bool(go), f_)
        trial(sec, f'{name} with the key off: [{c0 + 2:04X}] BAD passes to the kept fault [{kp:04X}], [{c0:04X}] GOOD passes to the kept "good" [{kp + 2:04X}]', 200, one_)
    lines('D3', 0x95B7E, 0xF74E, 0x4000, 0, 0x97F7, (2, 3), c(0xC4AE0), c(0xC4AE2), 0xAD14, 0x35C8, 'P2419')
    lines('D4', 0x95D28, 0xF74E, 0x4000, 1, 0x97F7, (1,), c(0xC4AE4), c(0xC4AE6), 0xAD18, 0x35C4, 'P2420')
    lines('D5', 0x95F42, 0xF75E, 2, 0, 0x97F6, (2, 3), c(0xC4AE8), c(0xC4AEA), 0xAD1C, 0x35D0, 'P2401')
    lines('D6', 0x960EA, 0xF75E, 2, 1, 0x97F6, (1,), c(0xC4AEC), c(0xC4AEE), 0xAD20, 0x35CC, 'P2402')
    def tank(sec, entry, c0, kp, bad, n_bad, n_good, name):
        def one_():
            gate, v = ch([1, 1, 0]), ch([0, c(0xC4A76) - 1, c(0xC4A76), 30000, c(0xC4A74) - 1, c(0xC4A74), 65535]); a, b_ = ch([0, 3, n_good - 1, n_good, 65535]), ch([0, 3, n_bad - 1, n_bad, 65535]); e = K.machine({0x584FA: gate}); R(e, (c0, 'h', a), (c0 + 2, 'h', b_), (kp, 'h', P(0)), (kp + 2, 'h', P(0))); e.call(entry, regs={4: v}); f_ = bad(v)
            w = [0, 0, P(0), P(0)] if not gate else [0, sat(b_), P(int(b_ >= n_bad)), P(0)] if f_ else [sat(a), 0, P(0), P(int(a >= n_good))]
            return g(e, 'h', c0, c0 + 2, kp, kp + 2) == w, (gate, f_)
        trial(sec, f'{name} while parked: [{c0 + 2:04X}] BAD passes to the kept fault [{kp:04X}], [{c0:04X}] GOOD passes to the kept "good" [{kp + 2:04X}]', 200, one_)
    tank('D7', 0x96308, 0xAD28, 0x35D4, lambda v: v >= c(0xC4A74), c(0xC4AF4), c(0xC4AF2), 'P0453')
    tank('D8', 0x9648E, 0xAD24, 0x35D8, lambda v: v < c(0xC4A76), c(0xC4AF0), c(0xC4AF2), 'P0452')
    # --- E: wake timer test P2610
    def chip_():
        wk, old, bt, st, cnt = ch([1, 1, 1, 0]), ch([0, 0, 1]), ch([12., 12., 10.]), ch([4, 4, 4, 0]), ch([102, 204, 307, 409, 409, 614, 614, 614, 300]); on0, a, b_, d, f_ = ch([1, 1, 0]), ch(B), ch(B), ch(B), ch(B); vals = [ch([1.9, 2.046, 1.0]) for _ in range(3)]; it = iter(vals); F0 = C(0x973A8); vals_ = [F0 if v == 2.046 else v for v in vals]; it = iter(vals_); sh = []
        def rd(m): m.R[0] = 0; m.FR[0] = T.f2b(next(it))
        e = K.machine({0x5CC9A: wk}); e.stub(0x5CC48, fn=rd); e.stub(0x973B0, fn=lambda m: sh.append(1)); R(e, (0x4130, 'f', bt), (0x8EC4, 'h', cnt), (0x8EC7, 'b', st), (0x3610, 'h', P(3)), (0x3600, 'h', P(0)), (0x35FC, 'h', P(0)), (0xAD3A, 'b', on0), (0xAD3B, 'b', a), (0xAD3C, 'b', b_), (0xAD3D, 'b', d), (0xAD3E, 'b', f_), (0xAD41, 'b', old), (0xAD30, 'f', 77.)); e.call(0x971A6)
        on1 = 0 if bt < 10.9 else 1 if wk == 1 and old == 0 else on0; last = 77.
        if on1 == 1 and st == 4:
            if cnt in (102, 204, 307, 409) and not a and not b_:
                for k_, v in enumerate(vals_):
                    last = v
                    if v < F0: a = 1 if cnt == 409 else 0; break
                else: b_ = 1
            if cnt == 614 and not d and not f_:
                for v in vals_:
                    last = v
                    if v == F0: d = 1; break
                else: f_ = 1
            bad = b_ == 1 or f_ == 1; good = a == 1 and d == 1; w2 = [P(4), P(1), P(0)] if bad else [P(0), P(0), P(1)] if good else [P(3), P(0), P(0)]
        else: w2 = [P(3), P(0), P(0)]; bad = good = 0
        return g(e, 'b', 0xAD3A, 0xAD3B, 0xAD3C, 0xAD3D, 0xAD3E, 0xAD41) == [on1, a, b_, d, f_, wk] and g(e, 'h', 0x3610, 0x3600, 0x35FC) == w2 and near(K.get(e, 0xAD30, 'f'), last), (on1, bad, good)
    trial('E1', 'chip step test after a wake-up: [AD3A] on, [AD30] chip seconds read, [AD3B] / [AD3C] still counting at 4 moments good / bad, [AD3D] / [AD3E] full at 614 good / bad, [AD41] woken at the last pass', 500, chip_)
    SNAP = [(0x3640, 'h', 0x8EDE), (0x3642, 'h', 0x8EE0), (0x3644, 'h', 0x8EE2), (0x3614, 'f', 0x3674), (0x3630, 'b', 0x367C), (0x3631, 'b', 0x367E), (0x363D, 'b', 0x8ED2), (0x3628, 'w', 0x8EC0), (0x3618, 'f', 0x8EB4), (0x363E, 'b', 0x8ED3), (0x3632, 'b', 0x8EC6), (0x361C, 'f', 0x8EB8), (0x362C, 'h', 0x8EE6), (0x3633, 'b', 0x8EC8), (0x362E, 'h', 0x8EC4), (0x3620, 'f', 0xAD30), (0x3624, 'f', 0x8EBC), (0x363B, 'b', 0x3694), (0x363C, 'b', 0x369E), (0x3634, 'b', 0x3604), (0x3635, 'b', 0x3608), (0x3636, 'b', 0x3696), (0x3637, 'b', 0x360C), (0x3638, 'b', 0x36B0), (0x3639, 'b', 0x3610), (0x363A, 'b', 0x369A)]
    def snap():
        e = K.machine(); tk = ch([0, 0, 1]); R(e, (0x3648, 'b', tk)); z = {}
        for d, k_, s in SNAP: z[d] = f32(u(0., 900.)) if k_ == 'f' else ri(0, 2 if k_ == 'b' else 65535); e.write(A(s), 4, z[d]) if k_ == 'w' else K.put(e, s, k_, z[d]); e.write(A(d), 4, 0) if k_ == 'w' else K.put(e, d, k_, 0)
        e.call(0x973B0); full = int(tk or any(z[d] >= 2 for d in range(0x3634, 0x363B))); ok = all((e.read(A(d), 4) if k_ == 'w' else K.get(e, d, k_)) == (0 if tk else z[d]) for d, k_, s in SNAP)
        return ok and K.get(e, 0x3648, 'b') == full, (tk, full)
    trial('E2', 'the snapshot of the timer values: 26 copies [3614]..[3644], closed when one failure count is 2', 60, snap)
    def save(): e = K.machine(); v = ri(0, 1); R(e, (0x3648, 'b', v), (0x3649, 'b', 9)); e.call(0x96AB0); return K.get(e, 0x3649, 'b') == v, v
    trial('E3', '[3649] = second copy of [3648]', 20, save)
    def last(): e = K.machine({0x5CC9A: 1, 0x584BE: 0}); v = ri(0, 1); R(e, (0x8E98, 'b', v), (0x3680, 'b', 0), (0xAD40, 'b', 9), (0x4130, 'f', 12.)); e.call(0x96B64); r = K.get(e, 0xAD40, 'b'); return r == v, v
    trial('E4', '[AD40] = key-off sequence [8E98] at the last pass', 20, last)
    # --- F: answers to the scan tool
    def heard():
        e = K.machine(); ig, n, v = ch([1, 1, 0]), ch([0, 248, 249, 250, 65535]), [ch([0, 0, 0, 1]) for _ in range(4)]; R(e, (0x65A9, 'b', ig), (0xB01E, 'h', n), (0xB01A, 'b', 0), *[(a, 'b', y) for a, y in zip((0x5E9C, 0x5EF4, 0x5F9F, 0x5F48), v)]); e.call(0x983E4); m = sat(n) if ig else n
        return K.get(e, 0xB01E, 'h') == m and K.get(e, 0xB01A, 'b') == int(ig and m >= 250 and not any(v)), (ig, m >= 250 and not any(v))
    trial('F1', '[B01E] passes with the ignition on; at 250 with no frame of another unit seen [B01A] = 1, no other unit on the bus', 150, heard)
    def put2(entry, *cells_):
        def one_(): v = [ri(0, 255) for _ in range(3)]; e = K.machine(); e.call(entry, regs={4: v[0], 5: v[1], 6: v[2]}); return [K.get(e, a, 'b') for a in cells_] == v[:len(cells_)], v[0] % 2
        return one_
    for en, cl in ((0x98940, (0xB048, 0xB049)), (0x9894A, (0xB04A,)), (0x98950, (0xB04D, 0xB04E)), (0x98982, (0xB04F, 0xB050))): trial('F2', f'0x{en:06X} keeps its arguments in {" ".join("%04X" % a for a in cl)}; nothing reads them', 20, put2(en, *cl))
    def post(): v, w_ = ch([4, 1]), ri(0, 255); ev = []; e = K.machine(); e.stub(0xDCE4, fn=lambda m: ev.append(m.R[5])); e.call(0x9895A, regs={4: v, 5: w_}); return g(e, 'b', 0xB04B, 0xB04C) == [v, w_] and len(ev) == int(v == 4), v
    trial('F3', '[B04B], [B04C] = the two arguments of the "request came in" call; only 4 wakes the answering task', 30, post)
    def reply():
        e = K.machine(); src = 0xFFFFBE00; v = [ri(0, 2**32 - 1) for _ in range(4)]; [e.write(src + 4 * i, 4, x_) for i, x_ in enumerate(v)]; e.call(0x98832, regs={4: src}); return [e.read(A(0xB030 + 4 * i), 4) for i in range(4)] == v and g(e, 'b', 0xB043, 0xB044) == [1, 1], v[0] % 2
    trial('F4', '[B030]..[B03C] = the waiting answer, [B043] = 1 data, [B044] = 1 waiting', 20, reply)
    def refuse(): v = [ri(0, 255) for _ in range(3)]; e = K.machine(); e.call(0x9884E, regs={4: v[0], 5: v[1], 6: v[2]}); return g(e, 'b', 0xB040, 0xB041, 0xB042, 0xB043, 0xB044) == v + [2, 1], v[0] % 2
    trial('F5', '[B040] service, [B041] reason, [B042] kind of a refusal; [B043] = 2, [B044] = 1', 20, refuse)
    def send():
        e = K.machine(); t0, t1 = ri(0, 2**32 - 1), 0; dt = ch([10, 3999, 4000, 9000]); t1 = (t0 + dt) % 2**32; kind, wait = ch([1, 2]), ch([1, 1, 0]); sent = []; e.mmio(0xFFFFF430, t1); e.stub(0x9CABE, fn=lambda m: sent.append(1)); e.stub(0x98686, fn=lambda m: sent.append(2)); e.write(A(0xB024), 4, t0); e.write(A(0xB028), 4, 7); R(e, (0xB043, 'b', kind), (0xB044, 'b', wait)); e.call(0x987B6); go = wait and dt >= 4000
        return e.read(A(0xB02C), 4) == t1 and e.read(A(0xB028), 4) == (dt if wait else 7) and sent == ([kind] if go else []) and g(e, 'b', 0xB043, 0xB044) == ([0, 0] if go else [kind, wait]), (wait, go)
    trial('F6', '[B02C] timer now, [B028] time since the request; the answer goes out at 4000 or more', 80, send)
    def svc(h, *ids, pre=()):
        e = Q.new(); [e.write(A(a), n_, v) for a, n_, v in pre]; return e, Q.ask(e, h, *ids)
    def lens():
        r = []
        for h, cell, ids, pre in ((0x98E68, 0xB074, (), ()), (0x994D8, 0xB230, (), ()), (0x999FC, 0xB2CC, (), ()), (0x99630, 0xB290, (1,), ()), (0x9A500, 0xB448, (), ()), (0x9A004, 0xB2E8, (3, 1), ((0xB018, 1, 3), (0xB2EA, 1, 3))), (0x9A2E4, 0xB2F0, (2,), ((0xB018, 1, 3),)), (0x99B3C, 0xB2D8, (3,), ((0xB018, 1, 1), (0x4130, 4, T.f2b(12.5))))):
            e, (how, out) = svc(h, *ids, pre=pre); r.append((f'{h:06X}', how, len(out), K.get(e, cell, 'h')))
        return r
    if on('F'):
        r = lens(); K.trials += len(r); K.report('F7', all(h == 'yes' and n_ == v for _, h, n_, v in r), f'length of the answer of a service, in bytes, equals its cell: (service routine, answered, bytes sent, cell) {r}')
        r = []
        for k_ in (0, 1, 2, 3):
            for h, cell, sub in ((0x98E68, 0xB1FC, 0x98F28), (0x994D8, 0xB232, 0x99590), (0x999FC, 0xB2D6, 0x99AB8)):
                e = Q.new(); e.stub(sub, r0=k_); how, out = Q.ask(e, h); r.append((K.get(e, cell, 'b'), k_, out[1], len(out)))
        K.trials += len(r); K.report('F8', all(a == b_ == c_ and n_ == 2 + 2 * b_ for a, b_, c_, n_ in r), '[B1FC] stored, [B232] pending, [B2D6] permanent codes in the answer: second byte of it')
    def frozen(): e = K.machine(); v = [ri(0, 65535) for _ in range(8)]; [K.put(e, 0x36F0 + 104 + 4 * i, 'h', y) for i, y in enumerate(v)]; e.call(0x98E24); return g(e, 'h', *range(0xAFEC, 0xAFFC, 2)) == v, v[0] % 2
    trial('F9', '[AFEC]..[AFFA] = eight words of the kept snapshot [3758]..[3774]', 20, frozen)
    def bits_(): e = K.machine(); R(e, (0xB450, 'b', 7)); e.call(0x98482); return K.get(e, 0xB450, 'b') == 0, ri(0, 1)
    trial('F10', '[B450] := 0 at start-up', 20, bits_)
    def clear():
        e = Q.new(); z = ch(B); e.write(A(0x977C), 1, z); e.write(A(0x65F6), 1, 1); [e.stub(x_, r0=0) for x_ in (0x9EB58, 0xA6136, 0x5D070, 0xDCE4, 0x990B6)]; how, out = Q.ask(e, 0x98FE4)
        return e.read(A(0xAFFC), 1) == z, z
    trial('F11', '[AFFC] = 1 when codes are cleared while [977C] is not 0 and the engine is stopped', 20, clear)
    # --- G: the test result service, one record
    def group():
        idx = ri(0, 30); base = 0x9C8F4
        ids = [K.rom[base + 8 * i] for i in range(40)]; ids = ids[:ids.index(255)]; gi = ri(0, len(ids) - 1); gid = ids[gi]; rec = int.from_bytes(K.rom[base + 8 * gi + 4:base + 8 * gi + 8], 'big')
        e = Q.new(); snaps = []; real = []
        def cap(m):
            if m.R[6] & 0xFFFF == 9: snaps.append({a: m.read(A(a), 2 if a in (0xB226, 0xB228, 0xB22A) else 1) for a in list(range(0xB210, 0xB219)) + [0xB220, 0xB221, 0xB222, 0xB223, 0xB224, 0xB225, 0xB226, 0xB228, 0xB22A, 0xB22C]} | {0xB21C: m.read(A(0xB21C), 4)})
        e.stub(0x9CFEE, fn=cap); e.stub(0x98498, r0=0); mem = {}; n_ = 0
        while K.rom[rec + 24 * n_] != 255:
            r = rec + 24 * n_
            for o_, w_ in ((4, 1), (8, 2), (12, 2), (16, 2)):
                pt = int.from_bytes(K.rom[r + o_:r + o_ + 4], 'big')
                if pt >= 0xFFFF0000: mem.setdefault((pt, w_), ri(0, 1) if w_ == 1 else ri(0, 65535))
            n_ += 1
        for (pt, w_), v in mem.items(): e.write(pt, w_, v)
        rd = lambda pt, w_: int.from_bytes(K.rom[pt:pt + w_], 'big') if pt < 0xFFFF0000 else e.read(pt, w_)
        e.write(A(0x36F4), 1, 0); e.steps = 0; e.call(0x991C4, regs={4: gid}, max_steps=10**6); ok = e.read(A(0xB20C), 4) == gi; j = 0
        for i in range(n_):
            r = rec + 24 * i; lp = [int.from_bytes(K.rom[r + o_:r + o_ + 4], 'big') for o_ in (4, 8, 12, 16, 20)]; mode = K.rom[r + 1]
            if not (mode & 1 and rd(lp[4], 1) == 90): continue
            s = snaps[j]; j += 1; none = rd(lp[0], 1); v = [0 if none else rd(a, 2) for a in lp[1:4]]
            ok = ok and s[0xB210] == gid and s[0xB211] == K.rom[r] == s[0xB223] and s[0xB212] == K.rom[r + 2] == s[0xB224] and s[0xB220] == 1 and s[0xB221] == mode & 1 and s[0xB222] == mode and s[0xB225] == none and s[0xB22C] == 90 and s[0xB21C] == i
            ok = ok and [s[0xB213 + 2 * k_] << 8 | s[0xB214 + 2 * k_] for k_ in range(3)] == v and [s[0xB226], s[0xB228], s[0xB22A]] == [rd(a, 2) for a in lp[1:4]]
        return ok and j == len(snaps), (gi % 2, j > 0)
    trial('G1', '[B20C] group found in the list, [B21C] record of it; [B211] test, [B212] unit, [B213] / [B214] value, [B215] / [B216] lowest, [B217] / [B218] highest as sent; [B220] mode, [B221] / [B222] record allowed in it, [B223] / [B224] test and unit, [B225] no result, [B226] [B228] [B22A] the three words, [B22C] 90 = record in use', 150, group)
    def six():
        gid = ch([0, 0x3C, 0x01, 0xEE]); e = Q.new(); how, out = Q.ask(e, 0x99130, gid); r = e.read(A(0xB208), 1); known = gid in [K.rom[0x9C8F4 + 8 * i] for i in range(40)] and len(out) > 2 or gid == 0; return (r == 0) == known, (gid, r)
    trial('G2', '[B208] = result of the test-result service: 0 = something to answer', 40, six)
    def pids(base): return [K.rom[base + 20 * i] for i in range(200) if 255 not in [K.rom[base + 20 * j] for j in range(i + 1)]]
    def live():
        pid = ch(pids(0x9B99C)); e = Q.new(); buf = 0xFFFFBE00; e.write(buf, 1, pid); got = []; e.stub(0x98498, r0=0); e.stub(0xA68E4, r0=0); e.stub(0x9CFEE, fn=lambda m: got.append(m.R[6] & 0xFFFF)); e.call(0x98A32, regs={4: buf, 5: 1}, max_steps=10**6); return len(got) == 2 and e.read(A(0xB060), 1) == got[1] in (1, 2, 3, 4), got[1]
    trial('G3', '[B060] = data bytes of the value just answered', 40, live)
    def froz():
        pid = ch(pids(0x9BD88)); e = Q.new(); buf = 0xFFFFBE00; e.write(buf, 1, pid); e.write(buf + 1, 1, 0); e.write(A(0x36F0 + 104), 2, 0x0301); got = []; e.stub(0x98498, r0=0); e.stub(0x9CFEE, fn=lambda m: got.append(m.R[6] & 0xFFFF)); e.call(0x98C54, regs={4: buf, 5: 2}, max_steps=10**6); return len(got) == 3 and e.read(A(0xB070), 1) == got[2] in (1, 2, 3, 4), got[2]
    trial('G4', '[B070] = the same for a value of the kept snapshot', 40, froz)
    def info():
        it = ch([2, 4, 6, 8]); e = Q.new(); got = []; e.stub(0x98498, r0=0); e.stub(0x9CFEE, fn=lambda m: got.append((m.R[6] & 0xFFFF, m.read(m.R[5], 1)))); e.write(A(0xB298), 2, 0); e.call(0x998AA, regs={4: it}, max_steps=10**7); ok = e.read(A(0xB2A0), 1) == it
        return ok and (e.read(A(0xB298), 2) == (got[0][0] if got else 0)) and (not got or got[0][1] == it), it
    trial('G5', 'service 09: [B2A0] item asked for, first byte of the answer; [B298] length of the answer', 40, info)
    def silence():
        e = K.machine(); n, z, a_ = ch([0, 24, 25, 26, 65535]), ch(B), ch([0, 0, 1]); R(e, (0xB2EE, 'b', z), (0xB2EC, 'h', n), (0xB01A, 'b', a_), (0xB01B, 'b', 9)); e.call(0x9A106); m = sat(n) if z and not a_ else n; w = int(z and m > 25) if not a_ else 0
        return K.get(e, 0xB2EC, 'h') == m and (K.get(e, 0xB01B, 'b') == w or (a_ == 1)), (z, a_, m > 25)
    trial('G6', '[B2EE] = service 28 (bus silence) was accepted, [B2EC] passes since then; over 25 the ECU stops its messages', 100, silence)
    def reset(): e = K.machine(); z = ch(B); R(e, (0xB2EE, 'b', z), (0xB2EC, 'h', 77), (0xB2EA, 'b', 2)); e.call(0x9A0E6); return g(e, 'b', 0xB2EE, 0xB2EA) == ([1, 2] if z else [0, 0]) and K.get(e, 0xB2EC, 'h') == (77 if z else 0), z
    trial('G7', '[B2EE] = 1 keeps the silence counters, else all go to 0', 30, reset)
    def byidx():
        e = Q.new(); k_ = ri(1, 3); ids = [0]; [ids.extend((0xFF, 0x65, 0xFC)) for _ in range(k_)]; how, out = Q.ask(e, 0x9A3AC, *ids); return how == 'yes' and e.read(A(0xB2F4), 2) == 1 + k_ == len(out) and e.read(A(0xB3F3), 1) == 0xE8 == out[0], k_
    trial('G8', '[B2F4] length and [B3F3] first byte E8 of the logger answer', 30, byidx)
    def wridx():
        e = Q.new(); e.stub(0x9A710, r0=ch([0])); out = []; how, out = Q.ask(e, 0x9A628, 0, 0, 0x60, 0x40); return (how == 'yes') == (e.read(A(0xB44C), 2) == 2), ri(0, 1)
    trial('G9', '[B44C] = 2, length of the answer to a write by number', 20, wridx)
    def listed():
        e = Q.new(); w_ = []
        def chk(m): w_.append((m.R[5] & 255, m.read(A(0xB020), 1))); m.R[0] = 1
        e.stub(0x9886C, fn=chk); e.write(A(0xB020), 1, 9); pid = ch([0x20, 0x40, 0x60, 0x80, 0xA0]); Q.ask(e, 0x99130, pid); return len(w_) > 0 and all(a == b_ for a, b_ in w_), pid
    trial('G10', '[B020] = last of the four mask bytes of the list that is being checked', 30, listed)
    K.done()
