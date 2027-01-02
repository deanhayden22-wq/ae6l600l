#!/usr/bin/env python3
"""Plan row 1815: one timer register of an output gets a wrong value once (a disturbance): how long is the output wrong, and does it come right by itself?

  W1  wastegate: the edge handler 0x00EE5C on a modelled timer (16 bit, 4 us), 30, 50 and 80 % duty; the time of the next edge replaced by 64 other values
  C1  coil: model of emu_spark_output.py (item 233), switch-on or switch-off time of coil 0 replaced in one 30 degree step; which sparks differ
  I1  injector: model of emu_injector_place.py (item 336), start time or open time of injector 0 replaced once; what the next pulse of that injector does"""
import contextlib, io, os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_requested_torque as T
A = lambda a: 0xFFFF0000 + a; OK = []
_f = os.path.join(H, 'emu_injector_place.py'); P = {'__name__': 'x', '__file__': _f}; exec(open(_f).read().split('\ndef main():')[0], P)     # its model only, not its checks


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def wg(duty, at=None, bad=0, edges=40):
    """[(time of the edge in ms, level it sets)]; edge number `at` finds its next-edge register changed to `bad` counts from now"""
    e = T.machine(T.REAL); per = 10000; on = round(per * duty)
    for s in (0xBE81C, 0xBE82C): e.stub(s, r0=0)
    for o, v in ((0, per), (2, on), (4, on), (6, per - on)): e.write(A(0x4404 + o), 2, v)
    for o, v in ((8, 1), (9, 0), (10, 0)): e.write(A(0x4404 + o), 1, v)
    plain = e.write; e.mmio(A(0xF480), 0); e.mmio(A(0xF4EB), 2); gr = t = 1000; out = []
    e.write = lambda a, n, v: e.mmio(a & 0xFFFFFFFF, v & (1 << 8 * n) - 1) if a & 0xFFFFFFFF in e.mmios else plain(a, n, v)
    for k in range(edges):
        out.append((t * .004, {1: 0, 2: 1}[e.read(A(0xF4EB), 1) & 7])); e.mmio(A(0xF4E2), t & 65535); e.mmio(A(0xF4E0), t & 65535); e.steps = 0; e.call(0xEE5C)
        gr = e.read(A(0xF4E2), 2); d = (gr - t) & 65535 or 65536
        if k == at: d = bad
        t += d
    return out


def wrong(x, duty):
    """ms at the wrong level longer than the longest normal stretch, and the duty of the last ten edges"""
    seg = [(b[0] - a[0], a[1]) for a, b in zip(x, x[1:])]; l = {1: 40 * duty, 0: 40 * (1 - duty)}
    z = seg[-10:]; return max(s - l[v] for s, v in seg), sum(s for s, v in z if v) / sum(s for s, _ in z)


def coil(reg, val, at, rpm=3000., turns=12):
    """sparks (tooth, coil, angle, dwell) with the register of coil 0 replaced in tooth step `at`"""
    with contextlib.redirect_stdout(io.StringIO()):
        src = open(os.path.join(H, 'emu_spark_output.py')).read().split("\nR = [T.REAL")[0]; a = "hw(k, c, q + 15, int(times[k + 1]) >> 4)"; assert src.count(a) == 1
        g = {'__name__': 'x', '__file__': os.path.join(H, 'emu_spark_output.py')}; exec(src.replace(a, f"(w({reg}, (q + {val}) & 0xFFFF) if k == {at} else None); " + a), g)
    return [tuple(round(v, 1) for v in x) for x in g['sim']((20.,) * 4, rpm, turns=turns)[1]]


def wgjob(a):
    duty, at, b = a; return duty, at, b, *wrong(wg(duty, at, b, 24), duty)


def coiljob(a): return a, coil(*a)


if __name__ == '__main__':
    from multiprocessing import Pool
    with Pool(5) as pool:
        W = pool.map(wgjob, [(d, None, 0) for d in (.3, .5, .8)] + [(d, at, b) for d in (.3, .5, .8) for at in (10, 11) for b in (1, 1000, 9000, 40000, 65535)], chunksize=2)
        CJ = pool.map(coiljob, [(0xA604, 0, -1)] + [(reg, v, at) for reg in (0xA604, 0xA614) for at in range(48, 56) for v in (1, 200, 30000, 40000, 60000)], chunksize=3)
        # at two more speeds: the switch-on time of coil 0 just missed
        M = {r: pool.map(coiljob, [(0xA614, 0, -1, r, t)] + [(0xA614, 1, at, r, t) for at in range(49, 54)], chunksize=1) for r, t in ((1000., 8), (6000., 24))}
    R = {d: ([w[3] for w in W if w[0] == d and w[1] is None][0], max(w[3] for w in W if w[0] == d), min(w[4] for w in W if w[0] == d), max(w[4] for w in W if w[0] == d)) for d in (.3, .5, .8)}
    say('W1', all(r[0] < .1 and r[1] < 263 and d - .01 < r[2] and r[3] < d + .01 for d, r in R.items()), 'wastegate: longest extra time at one level, undisturbed / worst; duty of the last edges: ' + '; '.join(f'{d:.0%}: {r[0]:.1f} / {r[1]:.0f} ms, {r[2]:.1%} to {r[3]:.1%}' for d, r in R.items()))
    base = CJ[0][1]; worst = {}
    for (reg, v, at), x in CJ[1:]:
        d = [s for s in x if s not in base]; m = [s for s in base if s not in x]
        worst.setdefault('switch-off' if reg == 0xA604 else 'switch-on', []).append((len(m), len({s[1] for s in m} | {s[1] for s in d}), max([s[3] - base[0][3] for s in d] or [0]), (at, v), d, m))
    for nm, w in worst.items(): print(f'   coil {nm}: trials that changed a spark {sum(x[0] > 0 for x in w)} of {len(w)}; most sparks changed {max(x[0] for x in w)}, coils touched {max(x[1] for x in w)}, longest extra charging {max(x[2] for x in w):.1f} ms; worst {max(w, key=lambda x: (x[0], x[2]))[3:]}')
    off, on = worst['switch-off'], worst['switch-on']; M[3000.] = CJ[:1] + [x for x in CJ[1:] if x[0][0] == 0xA614 and x[0][1] == 1]; G = {}
    for r, l in sorted(M.items()):
        for a, x in l[1:]:
            t = [s[0] for s in l[0][1] if s not in x]; after = [s for s in x if s[0] > max(t or [0])]
            G[r] = max(G.get(r, (0, 0, 0, 0)), (len(t), len({s[1] for s in l[0][1] if s not in x}), round((max(t) - min(t)) * 5 / r, 3) if t else 0, len(after)))
    print('   switch-on time of coil 0 just missed: rpm -> (sparks lost, coils, seconds from first to last lost spark, sparks in order afterwards):', G)
    say('C1', all(x[0] <= 1 and x[1] <= 1 for x in off), 'coil, switch-off time wrong: at most one spark of that coil differs')
    say('C2', all(g[0] > 1 and g[1] == 2 and g[2] < .16 and g[3] > 3 for g in G.values()), 'coil, switch-on time wrong and already past: two coils stay silent for up to 0.13 s plus one turn, then all is right again')
    i = P['place'](3000, 6000, 540.); s0, e0 = i.armed(); i.now(s0 + 30); i.e.mmio(0xFFFFF640, 59392); i.e.mmio(0xFFFFF666, 1); gone = 0; L = []
    for k in range(1, 9):       # the same injector asks again every two turns
        i.now(s0 + 30 + 720 * k - 400); left = 59392 - round((720 * k - 400) / i.dpc); i.e.mmio(0xFFFFF640, max(0, left)); i.call(0x9B2C, 0, 24000, 0, 540.); i.steps(i.deg + 600); L.append(i.e.read(0xFFFFF640, 2) * 4)
        if L[-1] < 7000: break
    n = P['place'](3000, 6000, 540.); usual = n.e.read(0xFFFFF640, 2) * 4
    print('   injector, usual open time register for a 6 ms request:', usual, 'us')
    n.e.mmio(0xFFFFF444, (n.cnt - 50) & 0xFFFF); n.now(n.deg + 500); n.call(0x9B2C, 0, 24000, 0, 540. + 720); n.steps(n.deg + 900); q = [round(x) for x in n.armed()]
    say('I2', abs(q[1] - 1260) < 3 and n.e.read(0xFFFFF640, 2) * 4 == usual, f'injector start time wrong and already past: that injection is lost, the next one of that injector is placed right (start, end {q} degrees)')
    print('   injector: open time register after each later request, us:', L)
    say('I1', L[-1] < 7000, f'injector held open by a wrong open time: closed by the program after {len(L)} later requests of the same injector ({len(L) * 40} ms at 3000 rpm)'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
