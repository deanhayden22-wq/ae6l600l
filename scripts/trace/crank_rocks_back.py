#!/usr/bin/env python3
"""Plan row 1931: the engine stops, the crank rocks back.  What position does the ECU believe, and can a spark or an injection fall at a wrong place, then or at the next start?

  The crank wheel sensor cannot see the direction: each tooth that passes backwards counts as one more forwards.  The ROM's own decoder gets every edge: 700 rpm, four turns of coasting to a stop, a swing
  back by R degrees in 0.2 s, a pause, then the starter at 200 rpm.  The chip's "no edge for 0.5 s" bit is set when that time has passed and the ROM's own poll 0x0070BA is run, as the program does.
  D  the decoder: 36 stop angles, four swings, three pauses        K  coil events of the ROM's coil code from those steps
    python3 scripts/trace/crank_rocks_back.py [workers]"""
import collections, math, os, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_requested_torque as T, lost_crank_tooth as L
from emu_torque_self_tests import A, C, mk, call
RPM0, COAST, BACK_S, START = 700., 1440., .2, 200.
SWING, PAUSE = (20, 45, 90, 150), (.1, .25, 1.)


def edges(stop, back, pause):
    """[(time s, true crank degrees, kind, cam, phase)], phase 0 coasting, 1 swinging back, 2 starter"""
    low = stop - COAST; w = 6 * RPM0; t1 = low / w; end = t1 + 2 * COAST / w; out = []
    n = int(stop // 720) + 6; mark = [(c * 720 + d, 1, None) for c in range(n) for d in L.TEETH] + [(c * 720 + d - 30.5, 0, k) for c in range(n) for d, cams in L.CHECK.items() for k in cams]
    for d, crank, k in mark:
        if 0 <= d < stop: out.append((d / w if d <= low else t1 + 2 * COAST / w * (1 - math.sqrt(1 - (d - low) / COAST)), d, crank, k, 0))
        if stop - back < d < stop: out.append((end + BACK_S / math.pi * math.acos(1 - 2 * (stop - d) / back), d, crank, k, 1))          # half a swing
        if stop - back < d < stop - back + 1000: out.append((end + BACK_S + pause + (d - stop + back) / (6 * START), d, crank, k, 2))
    return sorted(out, key=lambda x: (x[0], x[2]))


def decoder(stop, back, pause):
    """[(message, value, true degrees, phase, time s, half-turn time, stamp)]"""
    e = mk(C); out = []; now = [0., 0, 0.]
    for a in range(0x4000, 0x4400): e.write(A(a), 1, 0)
    for s in (0x76B0, 0x7A4C, 0x7A6E, 0x71CC, 0xE6E4, 0xE6C4, 0xBE81C, 0xBE82C, 0x317C, 0x3190): e.stub(s, r0=0)
    e.stub(0xFDB4, fn=lambda m: out.append((m.R[4] & 255, m.R[5] & 255, now[0], now[1], now[2], m.read(A(0x4158), 4), m.read(A(0x416C), 4))))
    call(e, 0x7034); call(e, 0x7D02); e.write(A(0x415C), 1, 0); out.clear(); last = 0.
    for t, d, crank, k, ph in edges(stop, back, pause):
        if t - last > .5: now[:] = [d, ph, last + .5]; e.mmio(0xFFFFF6E8, 1); e.steps = 0; e.call(0x79F4); e.mmio(0xFFFFF6E8, 0); e.write(A(0x415C), 1, 0); e.write(A(0x419C), 1, 0)     # 0x007A4C does the last two at the next edge
        now[:] = [d, ph, t]
        if not crank: e.steps = 0; e.call(0x713C, regs={4: k}); continue
        p = t - last if last else .01; last = t; e.mmio(0xFFFFF6D0, min(int(p * 4e6), 0xFFFFFFFF)); e.mmio(0xFFFFF434, int(t * 4e6) & 0xFFFFFFFF); call(e, 0x7110)
    return out


def one(k):
    o = decoder(*k); r = []
    for m, v, d, ph, t, half, _ in o:
        if m == 13: r.append((ph, round(L.off(d, v)), d, v, t, half))
    return k, r, [(m, v, round(d), ph, round(t, 3)) for m, v, d, ph, t, *_ in o if m in (22, 23)], sum(x[0] == 14 and x[3] == 1 for x in o)


def place(stop, back, pause, t):
    """true crank degrees at time t, and the phase (3 = standing still)"""
    low = stop - COAST; w = 6 * RPM0; t1 = low / w; end = t1 + 2 * COAST / w; s0 = end + BACK_S + pause
    if t <= t1: return w * t, 0
    if t <= end: return low + COAST * (1 - (1 - (t - t1) / (end - t1)) ** 2), 0
    if t <= end + BACK_S: return stop - back * (1 - math.cos(math.pi * (t - end) / BACK_S)) / 2, 1
    return (stop - back, 3) if t <= s0 else (stop - back + 6 * START * (t - s0), 2)


def coils(k):
    """the coil code of item 1792 (coil_left_on.run) on these steps -> [(phase, coil, true degrees at the spark, ms on, ended by the timer's own limit?)]"""
    import coil_left_on as K
    (stop, back, pause), ram = k; o = [x for x in decoder(stop, back, pause)]; cut = [x[4] for x in o if x[0] == 23 and x[1] == 0 and x[3]]; ev = [(m, v, st, half, d + 1e6, t * 4e6) for m, v, d, ph, t, half, st in o if not cut or t <= cut[0]]
    ev = [x for x in ev if x[4] - 1e6 > stop - COAST - 200 or x[5] > 4e6 * (stop - COAST) / (6 * RPM0)]; K.decoder = lambda *a: (ev, 0.); r = K.run(('S', stop, COAST, ram)); out = []
    for i, ms, off in r[2]: d, ph = place(stop, back, pause, off / 1000); out.append((ph, i, d, ms))
    return (stop, back, pause), out


if __name__ == '__main__':
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 5; J = [(COAST + 365. + a, b, p) for p in PAUSE for b in SWING for a in range(0, 720, 20)]
    import pickle, tempfile, whole_car as W
    from emu_cold_engine_pull import st
    c = W.Car('20.19e', st('20.19e', 900., .35, 2., 30), gear=3); c.drive(4000); f = tempfile.NamedTemporaryFile(delete=False); f.write(pickle.dumps(bytes(c.e.c.ram))); f.close()
    with get_context('fork').Pool(n) as p: a = p.map_async(one, J, 4); b = p.map_async(coils, [((COAST + 365. + a, b, q), f.name) for q, b in ((1., 45), (1., 90), (.1, 45)) for a in range(0, 720, 20)], 2); R = a.get(); Q = b.get()
    os.unlink(f.name); tdc = {}
    for _, o in Q:
        for ph, i, d, ms in o:
            if ph == 0: tdc.setdefault(i, []).append(d % 720)
    tdc = {i: sorted(v)[len(v) // 2] for i, v in tdc.items()}; print('coil: crank degrees of its spark while coasting (middle, lowest, highest)', {i: round(v) for i, v in sorted(tdc.items())})
    apart = lambda i, d: (d - tdc[i] + 360) % 720 - 360
    ok = []; say = lambda k, g, t: (ok.append(bool(g)), print(k, 'PASS' if g else 'FAIL', t, flush=True)); W3 = {}
    for ps in PAUSE:
        for b in SWING:
            r = [x for x in R if x[0][1:] == (b, ps)]; bad = {ph: [max((abs(s[1]) for s in x[1] if s[0] == ph), default=0) for x in r] for ph in (0, 1, 2)}; N = len(r)
            n2 = [sum(abs(s[1]) > 5 for s in x[1] if s[0] == 2) for x in r]; W3[ps, b] = [sum(v > 5 for v in bad[q]) for q in bad] + [max(n2)]; inj = [x[3] for x in r]
            print(f'   pause {ps} s, back {b}: stops of {N} with a wrong step while coasting {W3[ps, b][0]}, in the swing {W3[ps, b][1]} (worst {max(bad[1])} deg), with the starter {W3[ps, b][2]} (worst {max(bad[2])} deg, at most {max(n2)} steps); half-turn messages in the swing, each can order an injection: {sum(inj)}, at most {max(inj)} in one stop')
    say('D1', all(v[0] == 0 for v in W3.values()), 'coasting forwards the position is right at every stop angle')
    say('D2', all(v[1] > 0 for v in W3.values()), 'a swing back counts as forwards')
    say('D3', all(v[2] == 0 for (ps, b), v in W3.items() if ps > .5), 'starter more than 0.5 s after the last tooth: no wrong step at any stop angle or swing')
    say('D4', all(0 < v[2] and v[3] <= 7 for (ps, b), v in W3.items() if ps < .5), 'starter sooner: the old position is used for at most 7 steps, until the next gap in the wheel does not fit')
    near = lambda i, d: (apart(i, d) + 180) % 360 - 180; S3 = {}              # in starting mode two coils fire together: a spark one turn away from its own is normal
    for q, b in ((1., 45), (1., 90), (.1, 45)):
        r = [o for (s, b2, q2), o in Q if (b2, q2) == (b, q)]; line = []
        for ph, name in ((0, 'coasting'), (1, 'swing'), (3, 'standing'), (2, 'starter')):
            x = [(near(i, d), apart(i, d)) for o in r for p2, i, d, ms in o if p2 == ph]; far = [v for v in x if abs(v[0]) > 25]; w = sum(any(p2 == ph and abs(near(i, d)) > 25 for p2, i, d, ms in o) for o in r); S3[q, b, ph] = (len(far), w)
            line.append(f'{name} {len(x)} sparks, {len(far)} at a wrong place' + (f' ({min(v[1] for v in far):.0f} to {max(v[1] for v in far):.0f} deg from its own, {sum(-130 < v[1] < 0 for v in far)} with the cylinder closed and compressing), in {w} of {len(r)} stops' if far else ''))
        print(f'   coils, back {b}, pause {q}: ' + '; '.join(line))
    say('K1', all(S3[k][0] == 0 for k in S3 if k[2] == 0), 'coasting: no spark at a wrong place')
    say('K2', all(S3[1., b, 1][0] and not S3[1., b, 2][0] for b in (45, 90)), 'swing: one or two late coil ends at a wrong place in some stops; a later start has none')
    say('K3', S3[.1, 45, 2][0] > 0, 'starter within 0.5 s: sparks at a wrong place do happen')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
