#!/usr/bin/env python3
"""Plan row 732, item 932: what starts the richer aim of items 152 and 928, and why some of these steps outlast the cuts before them.

  E1  whole path in the emulator: fuel cut -> rear sensor test bytes [A4D6] [A4D5] [A4DD] (0x083EC0, 0x083F48) -> counter [7824] (0x033AD4) -> step [77D8] (0x033A22), by length of the cut
  E2  the rear sensor coming back ends it      E3  the same with byte [A4DD] held at 0 (control)      E4  a second long cut after the rear sensor test has been judged; 2 minutes under 0.3 V
  L1  lean spells with and without a cut     L2  rows on the step against a counter of 15 s a spell and against one of 140 s after spells of 5 s and more     L3  how long the step lasts, by length of the spell     L4  the longest
  spell = front sensor over lambda 1.18 until under 1.10 (0x021C68); on the step = 0.55 to 1.15 AFR under the closed-loop aim (item 928).  The end by the rear sensor is not in the logs, so a counter is an upper limit.
Logs are only read.
"""
import collections, csv, glob, os, statistics as st, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_rear_sensor_response as RS
import emu_requested_torque as T
from emu_torque_self_tests import A as AD, BINS, call
from lean_step_on_car import A, C, G, K, LOGS
OK = []; md = st.median; HI, LO = 1.18 * 14.7, 1.10 * 14.7; B, W, L = RS.B, RS.W, RS.L


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def emu(a):
    nm, b, cut, rise, held, again, tail = a; e = RS.new(BINS[b]); RS.put(e, {B(0x65F6): 0, B(0x7464): 0}); tr = []

    def run(n, sig):
        for k in range(n):
            RS.step(e, 1, lambda q: sig(k))
            if held: e.write(AD(0xA4DD), 1, 0)
            if e.t % 2 == 0: RS.put(e, {B(0x7912): 1}); call(e, 0x33380)
            tr.append((e.read(AD(0xA4DD), 1), e.read(AD(0x7824), 2), T.b2f(e.read(AD(0x77D8), 4))))
    lo = lambda k: max(.05, .75 - .7 * max(0, k - 8) / 20)
    one = lambda: (run(150, lambda k: {L(0x43FC): .75}), run(cut, lambda k: {B(0x7C9D): 1, B(0x6554): int(k > 5), W(0x6550): max(0, (k - 5) // 2), L(0x43FC): lo(k)}),
                   run(tail, lambda k: {B(0x7C9D): 0, B(0x6554): int(k < 8), W(0x6550): (cut + 3) // 2, L(0x43FC): .05 if k < rise else min(.75, .05 + .7 * (k - rise) / 20)}))
    one(); n1 = len(tr); skip = 0.
    if nm == 'whole':                                                                                                      # 1850 passes (118 s) of steady running left out, both clocks moved on
        e.write(AD(0x7824), 2, e.read(AD(0x7824), 2) - 1850); e.write(AD(0xA524), 2, e.read(AD(0xA524), 2) + 3700); skip = 118.4; run(700, lambda k: {B(0x7C9D): 0, B(0x6554): 0, L(0x43FC): .05})
    if again: one()
    q = tr[n1:] if again else tr; return nm, max(x[1] for x in q), sum(x[2] < -.055 for x in q) * .032 + skip, [(k, c) for _, k, c in e.out if c in (162, 164)]


def log(f):
    R = []
    for q in csv.DictReader(open(f, errors='replace')):
        try: v = [float(q[k]) for k in K]
        except Exception: continue
        if not R or v != R[-1]: R.append(v)
    D = []
    for x in R:
        if x[2] > 0 and x[5] == 8 and x[1] > 500: ld = 60 * x[6] / x[1] * G(x[7] / .01933677, x[1]); D.append(x[4] - 14.7 - A(ld, x[1]) - C(x[3], ld))
        else: D.append(None)
    sp = []; t = None; c15 = c140 = unk = 0.; N = collections.Counter(); unk = 150.
    for i in range(1, len(R)):
        x = R[i]; dt = x[0] - R[i - 1][0]
        if not 0 < dt < 1: unk = 150.; t = None; c15 = c140 = 0.; continue
        unk -= dt; c15 = max(0., c15 - dt); c140 = max(0., c140 - dt)
        if t is None and x[4] > HI: t = i
        elif t is not None and x[4] < LO:
            n = x[0] - R[t][0]; cut = any(y[2] <= 0 for y in R[max(0, t - 30):i + 1]); sp.append((t, i, n, cut, x[3] >= 165)); t = None
            if x[3] >= 158: c15 = min(41.9, c15 + 15.); c140 = 140. if n >= 4.8 else c140
        if i % 5 == 0 and x[3] >= 165 and D[i] is not None and unk <= 0:
            w = [d for d in D[max(0, i - 10):i + 11] if d is not None]
            if len(w) > 15: N['a' if c15 > 0 else 'b' if c140 > 0 else 'c', -1.15 <= md(w) < -.55] += 1
    out = []
    for j, (a, b, n, cut, warm) in enumerate(sp):
        pre = min([R[a][0] - R[u[1]][0] for u in sp[:j] if u[2] >= 4.8] or [999])
        end = R[sp[j + 1][0]][0] if j + 1 < len(sp) else R[-1][0]; t0 = R[b][0]; W_ = []; k = b
        while warm and k < len(R) and R[k][0] < end and R[k][0] - t0 < 170:
            s = int((R[k][0] - t0) // 3); q = []
            while k < len(R) and R[k][0] < end and int((R[k][0] - t0) // 3) == s: q.append(D[k]); k += 1
            q = [d for d in q if d is not None]; W_.append(None if len(q) < 25 else md(q) < -.55)
        g = [i for i, v in enumerate(W_) if v is not None]; last = 0; off = False
        for i in g:
            if W_[i]: last = i + 1
            elif sum(W_[m] is False for m in g if i <= m <= i + 2) >= 2: off = True; break
        out.append((n, cut, last * 3, off, R[a][0], f[len(LOGS):], pre))
    return out, N


if __name__ == '__main__':
    J = [(f'{b} {n}', b, n, 9 ** 9, 0, 0, 30) for b in BINS for n in (60, 130, 158, 166, 230)]; c = list(BINS)[-1]
    J += [('whole', c, 230, 9 ** 9, 0, 0, 200), ('rise', c, 230, 400, 0, 0, 500), ('held', c, 230, 9 ** 9, 1, 0, 560), ('again', c, 230, 200, 0, 1, 300)]; fs = sorted(glob.glob(LOGS + '*20.19*/log*.csv'))
    with Pool(8) as p: X = p.map_async(emu, J, 1); Z = p.map(log, fs, 1); X = {x[0]: x[1:] for x in X.get()}
    say('E1', all((X[f'{b} {n}'][0] > 2000) == (n > 160) and X[f'{b} {n}'][0] in (234, 2188) for b in BINS for n in (60, 130, 158, 166, 230)), 'cuts of 1.9, 4.2 and 5.1 s load the counter with 234 (15 s), cuts of 5.3 and 7.4 s with 2188 (140 s), the same in ' + ', '.join(BINS))
    w, r, h, a = (X[k] for k in ('whole', 'rise', 'held', 'again')); say('E2', 135 < w[1] < 145 and 11 < r[1] < 14.5, f'rear sensor lean throughout: the step lasts {w[1]:.0f} s; rear sensor back 13 s after the cut: {r[1]:.0f} s')
    say('E3', h[0] == 234 and 14 < h[1] < 16.5, f'control, [A4DD] held at 0: {h[0]}, {h[1]:.0f} s'); print(f'   E4 second long cut after a judged test: counter {a[0]}, step {a[1]:.0f} s, verdicts {a[2]}; rear sensor under 0.3 V for 2 minutes: {w[2]}')
    S = [x for z in Z for x in z[0]]; N = sum((z[1] for z in Z), collections.Counter()); nc = [x for x in S if not x[1]]
    say('L1', len(nc) < .05 * len(S), f'{len(S)} lean spells, {len(nc)} without a fuel cut, middle {md(x[0] for x in nc):.1f} s long; step seen after {sum(x[2] >= 6 for x in nc)} of those')
    f = {k: N[k, True] / max(1, N[k, True] + N[k, False]) for k in 'abc'}; say('L2', f['b'] > 3 * f['c'], f'rows on the step: 15 s counter running {f["a"]:.0%} of {N["a", True] + N["a", False]}; only the 140 s counter running {f["b"]:.0%} of {N["b", True] + N["b", False]}; neither {f["c"]:.1%} of {N["c", True] + N["c", False]}')
    tot = N['b', True] + N['c', True]; print(f'   rows on the step that 15 s a cut does not explain: {tot}, of them explained by the 140 s counter {N["b", True]} ({N["b", True] / tot:.0%})')
    for lo, hi in ((0, 2), (2, 4.2), (4.2, 5.2), (5.2, 99)):
        q = [x for x in S if lo <= x[0] < hi and x[2] >= 6 and (x[3] or x[2] > 42)]; print(f'   spells of {lo} to {hi} s with the step and its end seen: {len(q)}; over 21 s {sum(x[2] > 21 for x in q)}, over 42 s {sum(x[2] > 42 for x in q)}, longest {max((x[2] for x in q), default=0)} s')
    lg = sorted([x for x in S if x[2] > 42], key=lambda x: -x[2]); [print(f'   {x[5]} t={x[4]:.0f}: lean {x[0]:.1f} s, step {x[2]} s{" (end seen)" if x[3] else ""}' + (f', last spell of 5 s or more {x[6]:.0f} s earlier' if x[0] < 4.8 else '')) for x in lg]
    good = [x for x in lg if x[0] >= 4.8 or x[6] + x[2] < 155]; say('L3', len(good) >= len(lg) - 1 and max(x[2] for x in lg) <= 147, f'{len(lg)} steps of over 42 s: {sum(x[0] >= 4.8 for x in lg)} straight after a spell of 5 s or more, {len(good) - sum(x[0] >= 4.8 for x in lg)} inside the 140 s of an earlier one, {len(lg) - len(good)} not explained; none over {max(x[2] for x in lg)} s')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
