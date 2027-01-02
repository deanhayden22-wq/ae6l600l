#!/usr/bin/env python3
"""One crank tooth is not seen: what the position decoder, the coils, the misfire windows and P0336 do (plan row 1714).

The crank wheel and the cam pulses are the modelled ones of items 303 and 320.  Every one of the 60 teeth of two turns is left out once.
Crank degrees count from the first tooth after the single-tooth gap; "late" = the ECU thinks the crank is less far than it is.

  P1  how wrong the position gets, and for how long
  P2  after which teeth the position is lost, and when it is found again
  R1  the engine speed shown in the meantime
  S1  where the four coils fire (the ROM's coil driver 0x0471E8 on a model of the timer, asked for 20 degrees)
  W1  the misfire windows
  M1  how many misfires one lost tooth counts
  C1  P0336: the pulse count of that turn and of the next
"""
import multiprocessing as mp
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_crank_and_valve_line_tests as V
import emu_misfire_detection as D
import emu_requested_torque as T
from emu_torque_self_tests import A, BINS, C, mk, call
CLOCK = 4e6; BASE = 720
WHEEL = list(range(0, 13)) + list(range(15, 31)) + [33]; CHECK = {180: (0, 1), 360: (0,), 540: (1,), 720: (0, 1)}
TEETH = [360 * h + 10 * q for h in (0, 1) for q in WHEEL]
F = lambda e, a: T.b2f(e.read(A(a), 4))
ok = True


def report(k, good, text):
    global ok
    ok &= bool(good)
    print(f'{k:3s} {"PASS" if good else "FAIL"}  {text}')


def run(drop=(), rpm=3000, cycles=4):
    """-> steps (true deg, step, time, half-turn time), lost/found events, rpm per tooth, windows (deg, value), pulse-count states"""
    e = mk(C); st, ev23, win = [], [], []; now = [0., 0.]
    for a in range(0x4000, 0x4400): e.write(A(a), 1, 0)
    for s in (0x76B0, 0x7A4C, 0x7A6E, 0x71CC, 0xE6E4, 0xE6C4, 0xBE81C, 0xBE82C, 0x317C, 0x3190): e.stub(s, r0=0)

    def post(m):
        n, v = m.R[4] & 0xFF, m.R[5] & 0xFF
        if n == 13: st.append((now[0], v, int(now[1]), m.read(A(0x4158), 4)))
        elif n == 23: ev23.append((now[0], v))
        elif n == 25: win.append((now[0], F(m, 0x4330)))
    e.stub(0xFDB4, fn=post); call(e, 0x7034); call(e, 0xBADC)
    for ch in (0, 1): e.steps = 0; e.call(0xBA84, regs={4: C[0xC4753 + ch], 5: C[0xC4755 + ch], 6: ch})
    call(e, 0x7D02); e.write(A(0x41D1), 1, 1)
    st.clear(); ev23.clear(); win.clear()
    ev = [(c * 720 + d, 1, None) for c in range(cycles) for d in TEETH if c * 720 + d not in drop]
    ev += [(c * 720 + d - 30.5, 0, k) for c in range(cycles) for d, cams in CHECK.items() for k in cams]
    prev, t, sp, pc = None, 0., [], []
    for deg, crank, k in sorted(ev, key=lambda x: x[:2]):
        now[0] = deg
        if not crank: e.call(0x713C, regs={4: k}); continue
        p = 10. if prev is None else (deg - prev) / (6 * rpm)
        prev = deg; t += p; now[1] = t * CLOCK
        e.mmio(0xFFFFF6D0, min(int(p * CLOCK), 0xFFFFFFFF)); e.mmio(0xFFFFF434, int(t * CLOCK) & 0xFFFFFFFF); call(e, 0x7110)
        call(e, 0xBB6C)
        call(e, 0x7D26)
        if e.read(A(0x4165), 1) == 0 and deg > 360: pc.append((deg, e.read(A(0x41D0), 1)))
        sp.append((deg, F(e, 0x4150)))
    return st, ev23, sp, win, pc


def off(deg, step): return ((deg - 180 - 30 * step) + 360) % 720 - 360


def reloc(img):
    x = bytearray(img)
    for a in range(0x119E8, 0x11A48, 24):
        for k in range(5): x[a + 4 * k + 2] = 0xA6
    return bytes(x)


def coils(st, rpm, tim=20.):
    """the coil driver, fed with the steps of run(); the timer model of emu_spark_output.py -> [(true deg, coil, degrees before TDC)]"""
    e = T.machine(reloc(C)); e.init[:] = b'\x01' * len(e.init)
    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(x, r0=0)
    f = lambda a, v: e.write(A(a), 4, T.f2b(v)); b = lambda a, v: e.write(A(a), 1, v); w = lambda a, v: e.write(A(a), 2, v); rd = lambda a: e.read(A(a), 2)

    def go(fn, r4=0): e.steps = 0; e.call(fn, regs={4: r4})
    for i in range(4):
        f(0x7E90 + 4 * i, tim)
        for a in (0x41F0 + 8 * i, 0x41F4 + 8 * i, 0x4210 + 4 * i): e.write(A(a), 4, 0)
        for a in (0xA650, 0xA614, 0xA604): w(a + 2 * i, 0)
    w(0xA666, 0); b(0x7E88, 2); b(0x7E75, 0); w(0x82B8, 0); b(0x65F8, 0)
    for a in range(0x82C0, 0x8320): b(a, 0)
    go(0x47018); f(0x4130, 14.); f(0x4150, rpm); go(0x8948)
    on, out = [None] * 4, []; d0, t00 = st[0][0], st[0][2]
    true = lambda q: d0 + (q * 16 - t00) / CLOCK * 6 * rpm

    def hw(t0, t1):
        for i in range(4):
            rel = lambda a: ((rd(a + 2 * i) - t0) & 0xFFFF) + t0
            if rd(0xA666) & (0x100 << i): on[i] = t0; w(0xA666, rd(0xA666) & ~(0x100 << i))
            end = None
            if on[i] is not None and not rd(0xA650 + 2 * i): end = t0
            elif rd(0xA650 + 2 * i):
                if on[i] is None and rel(0xA614) <= t1: on[i] = rel(0xA614)
                if on[i] is not None and rel(0xA604) <= t1: end = rel(0xA604)
            if end is not None:
                # top dead centre of coil 0..3 at step angle 0, 360, 180, 540; step angle = true angle - 190
                a = true(end) - 190; out.append((true(end), i, ((0., 360., 180., 540.)[i] - a + 360) % 720 - 360, (end - on[i]) * .004)); on[i] = None; w(0xA650 + 2 * i, 0)
    for k, (deg, c, now, half) in enumerate(st[:-1]):
        q = now >> 4; nx = st[k + 1][2] >> 4
        e.write(A(0x416C), 4, now); f(0x4168, (30 * c - 10) % 720); e.write(A(0x4158), 4, half)
        w(0xA602, q & 0xFFFF); go(0x8528); hw(q, min(q + 15, max(nx, q))); w(0xA602, (q + 15) & 0xFFFF); b(0x4167, c); go(0x46C68, c); go(0x471E8, c)
        if nx > q: hw(q + 15, nx)
    return out, on


def job(a):
    d, rpm = a
    st, e23, sp, win, pc = run(() if d is None else (BASE + d,), rpm)
    late = [(x[0] - BASE - (d or 0), off(x[0], x[1]), x[1]) for i, x in enumerate(st) if x[0] > BASE - 60 and (i + 1 == len(st) or st[i + 1][0] != x[0])]
    lost = [x[0] for x in e23 if x[1] == 0 and x[0] > BASE]; back = [x[0] for x in e23 if x[1] == 1 and x[0] > BASE]
    end = lost[0] if lost else 1e9
    part = [x for x in st if 360 <= x[0] < end]; per = 5 / rpm * CLOCK          # one steady cycle in front, so that the coil driver has settled
    lead = [(part[0][0] - 30 * k, (part[0][1] - k) % 24, int(part[0][2] - k * per) + 2 ** 26, int(6 * per)) for k in range(24, 0, -1)]
    sk, on = coils(lead + [(x[0], x[1], x[2] + 2 ** 26, x[3]) for x in part], rpm)
    return dict(d=d, late=late, lost=[x - BASE - (d or 0) for x in lost], back=[x - BASE - (d or 0) for x in back], rpm=[x[1] for x in sp if x[0] > BASE - 60],
                spark=[x for x in sk if x[0] > BASE - 90], on=on, win=[x for x in win if x[0] > BASE - 200], pc=[x for x in pc if x[0] > BASE])


def count(vals):
    """misfires counted by 0x0758DE for a list of window values"""
    e = D.new(3000., .6, 500., 60., 0); h = [3000.] * 6
    for i, v in enumerate([3000.] * 12 + list(vals) + [3000.] * 10):
        h = [v] + h[:5]
        for k, x in enumerate(h): e.write(A(0x4330 + 4 * k), 4, T.f2b(x))
        e.write(A(0x4330 + 60), 1, i % 4); e.write(A(0x4330 + 61), 1, 0); call(e, 0x758DE)
    return sum(e.read(A(x), 1) for x in D.CNT), e.read(A(0x9FC9), 1)


def main():
    rng = ((0x7110, 0x7D80), (0x11968, 0x119E8), (0xBA08, 0xC33E), (0x471E8, 0x47468), (0x6F0B8, 0x6F178), (0xD8A40, 0xD8A41), (0xD8AD0, 0xD8B00))
    report('I1', all(b[lo:hi] == C[lo:hi] for b in BINS.values() for lo, hi in rng), 'decoder, windows, coil driver and P0336 are the same in every bin compared')
    jobs = [(None, 3000)] + [(d, 3000) for d in TEETH] + [(d, n) for n in (900, 6000) for d in (60, 110, 160, 290, 330)]
    vals = [(1929., 818.), (942., 1929.), (1841., 818.), (2893.,), (2893., 3115.), (3115., 2893.), (2940.,)]
    with mp.get_context('fork').Pool(8) as p:
        a = p.map_async(job, jobs, chunksize=1); m = p.map(count, vals, chunksize=1); R = a.get()
    base, one, other = R[0], R[1:61], R[61:]
    report('B1', all(x[1] == 0 for x in base['late']) and not base['lost'] and all(abs(x[2] - 20) < .2 for x in base['spark']), 'no tooth missing: position right, sparks at 20.1 degrees, windows at 3000 rpm')
    special = {110, 160, 290, 330}
    wrong = lambda r: [x for x in r['late'] if x[1]]
    plain = [r for r in one if r['d'] % 360 not in special]
    till = [max(x[0] for x in wrong(r)) for r in plain]
    report('P1', len(plain) == 52 and all({x[1] for x in wrong(r)} == {10} or {x[1] for x in wrong(r)} == {30} or {x[1] for x in wrong(r)} <= {10, 30} for r in plain) and max(till) <= 210,
           f'52 of the 60 teeth: the position is one tooth (10 degrees) late until the next gap in the wheel puts it right, {min(till)} to {max(till)} degrees later')
    for k, t in ((110, 'position lost'), (160, 'half a turn out'), (290, '10 degrees early'), (330, 'far out, then lost')):
        r = [x for x in one if x['d'] % 360 == k]
        print(f'        tooth {k}: {t}; degrees late at the steps {sorted({x[1] for q in r for x in wrong(q)})}; lost after {r[0]["lost"]}, found after {r[0]["back"]}')
    lost = [r for r in one if r['lost']]
    report('P2', sorted(r['d'] % 360 for r in lost) == [110, 110, 330, 330] and all(r['back'] and r['back'][0] - r['lost'][0] <= 240 for r in lost), f'position lost for {len(lost)} of 60; gone for {sorted({r["back"][0] - r["lost"][0] for r in lost})} degrees: no crank steps, so no spark is set up in that time')
    lo, hi = min(min(r['rpm']) for r in one), max(max(r['rpm']) for r in one)
    report('R1', lo > 2300 and hi < 3200 and all(2570 < min(r['rpm']) < 2843 for r in plain), f'engine speed [4150] at a true 3000 rpm: lowest {lo:.0f}, highest {hi:.0f}; the 52 plain teeth give 2571')
    sp = lambda r: [round(x[2], 1) for x in r['spark'] if abs(x[2] - 20) > 1]
    n = [len(sp(r)) for r in plain]
    report('S1', all(8 < v < 11 for r in plain for v in sp(r)) and max(n) == 2, f'52 plain teeth: {n.count(1)} times one spark and {n.count(2)} times two sparks 10 degrees late (about 10 instead of 20), the rest right')
    for k in sorted(special):
        r = [x for x in one if x['d'] == k][0]
        print(f'        tooth {k}: (coil, fired at degrees before its top dead centre) {[(x[1], round(x[2], 1)) for x in r["spark"] if abs(x[2] - 20) > 1]}')
    e = [sp(r) for r in one if r['d'] % 360 == 290]
    report('S2', all(39 < v[0] < 41 for v in e), f'the one tooth that makes a spark too EARLY: {e}')
    w = [round(min(x[1] for x in r['win'])) for r in one]
    report('W1', sum(v < 1000 for v in w) == 6, f'misfire windows: below 1000 rpm for {sum(v < 1000 for v in w)} of 60 teeth, 2893 for {w.count(2893)}, no change for {sum(v > 2990 for v in w)}')
    for v, c in zip(vals, m): print(f'        windows {v} then 3000: misfires counted {c[0]}, rough {c[1]}')
    report('M1', max(c[0] for c in m) <= 2, 'one lost tooth counts at most two misfires (a code needs 17 in 2000 firings, item 322)')
    pc = [[x[1] for x in r['pc']].count(2) for r in one]
    q = {k: V.p0336(lambda i, k=k: 2 if i % (k + 1) < k else 1, n=200) for k in (1, 2, 5, 10, 11)}
    report('C1', set(pc) <= {1, 2} and q[1] is None and q[2] is None, f'P0336: wrong turns after one lost tooth {sorted(set(pc))}; wrong turns in a row, then one good -> code: {q}')
    for r, (d, n) in zip(other, jobs[61:]):
        s = [(x[1], round(x[2], 1)) for x in r['spark'] if abs(x[2] - 20) > 1]
        print(f'        {n} rpm, tooth {d}: lowest speed shown {min(r["rpm"]):.0f}, lost {bool(r["lost"])}, sparks off {s}')
    print('ALL PASS' if ok else 'SOME FAILED')
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
