#!/usr/bin/env python3
"""Plan row 1821: the crank position is lost while the engine runs.  Does a coil stay on, and does an injector open at the wrong place?

  The position decoder runs on the modelled crank wheel of item 1725 with one tooth left out.  Its messages drive the 30-degree list of the whole program (RAM from a warm car at that speed and load), the coil code and the injector
  code; eight timer channels (4 coils, 4 injectors, 4 us a count) are played by this script.
  A1  no tooth left out (control)      L1  longest time a coil is on      L2  sparks missing      L3  nothing stays on      E1  the crank stops altogether (stall)
  position_lost_outputs.py [workers]
"""
import os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_requested_torque as T, whole_car as W, lost_crank_tooth as L
from emu_cold_engine_pull import st
from emu_torque_self_tests import A, C, mk, call
CYL = 6; REG = [0xFFFFF602, 0xFFFFF440, 0xFFFFF666, 0xFFFFF66A, 0xFFFFF66C] + [b + 2 * i for b in (0xFFFFF650, 0xFFFFF614, 0xFFFFF604, 0xFFFFF640, 0xFFFFF444) for i in range(4)]


def decoder(drop, rpm, cycles=CYL):
    """[(tick of 4 us, message, value, stamp, half-turn time, true degrees)] from the ROM's decoder"""
    e = mk(C); out = []; now = [0., 0.]
    for a in range(0x4000, 0x4400): e.write(A(a), 1, 0)
    for s in (0x76B0, 0x7A4C, 0x7A6E, 0x71CC, 0xE6E4, 0xE6C4, 0xBE81C, 0xBE82C, 0x317C, 0x3190): e.stub(s, r0=0)
    e.stub(0xFDB4, fn=lambda m: out.append((m.R[4] & 255, m.R[5] & 255, e.read(A(0x416C), 4), m.read(A(0x4158), 4), now[0], now[1])))
    call(e, 0x7034); call(e, 0x7D02); e.write(A(0x41D1), 1, 1); out.clear()
    ev = [(c * 720 + d, 1, None) for c in range(cycles) for d in L.TEETH if c * 720 + d not in drop] + [(c * 720 + d - 30.5, 0, k) for c in range(cycles) for d, cams in L.CHECK.items() for k in cams]
    prev, t = None, 0.
    for deg, crank, k in sorted(ev, key=lambda x: x[:2]):
        if not crank: e.call(0x713C, regs={4: k}); continue
        p = 10. if prev is None else (deg - prev) / (6 * rpm)
        prev = deg; t = t + p; now[:] = [deg, t * 4e6]; e.mmio(0xFFFFF6D0, min(int(p * 4e6), 0xFFFFFFFF)); e.mmio(0xFFFFF434, int(t * 4e6) & 0xFFFFFFFF); call(e, 0x7110)
    return out


def run(k):
    rpm, load, tooth = k; c = W.Car('20.19e', st('20.19e', rpm, load, 2., 30), gear=3); c.drive(9000)
    e = T.machine(C); e.ram[:] = bytes(c.e.c.ram); e.init[:] = b'\x01' * len(e.init); plain = e.write; M = {a: 0 for a in REG}; [e.mmio(a, 0) for a in REG]
    for s in (0xBE81C, 0xBE82C, 0x317C, 0x3190, 0xA694, 0xBB32, 0x7D12, 0xFDB4): e.stub(s, r0=0)
    con = [None] * 4; ion = [None] * 4; spark = []; pulse = []; tick = [0]; D = [0.]

    def write(a, n, v):
        if a not in M: return plain(a, n, v)
        M[a] = v & 0xFFFF; e.mmio(a, M[a])
    e.write = write
    for i in range(4):
        for a in (0x41F0 + 8 * i, 0x41F4 + 8 * i, 0x4210 + 4 * i): plain(A(a), 4, 0)
        for o in range(0, 28, 4): plain(A(0x4284 + 28 * i + o), 4, 0)
    e.stub(0xE6E4, fn=lambda m: None)

    def go(f, r4=0): e.steps = 0; e.call(f, regs={4: r4})
    def normal(): plain(A(0x82B8), 2, 0); plain(A(0x82B4), 1, 0); plain(A(0x65F8), 1, 0)        # coils free, cam sensors in order, as in a running car
    normal(); plain(A(0x7E75), 1, 0)
    for a in range(0x82C0, 0x8320): plain(A(a), 1, 0)
    go(0x47018); go(0x8948)
    deg = lambda q: D[0] + (q - tick[1]) * 4e-6 * 6 * rpm
    ev = decoder(() if tooth is None else (3 * 720 + tooth,), rpm); ev = [x for x in ev if x[4] > 360]; q0 = int(ev[0][5]) >> 4; tick[:] = [q0, q0]; D[0] = ev[0][4]

    def play(to):
        """the eight timers up to tick `to`"""
        q = tick[0]
        while q < to:
            lo = q & 0xFFFF; M[0xFFFFF666] &= 0xFFFF
            for i in range(4):
                b = 0x100 << i; on, off, guard = 0xFFFFF614 + 2 * i, 0xFFFFF604 + 2 * i, 0xFFFFF650 + 2 * i
                if con[i] is None and M[guard] and (M[on] == lo or M[0xFFFFF666] & b): con[i] = [q, M[guard]]
                if con[i] is not None:
                    con[i][1] -= 1
                    if M[off] == lo or con[i][1] <= 0 or not M[guard]: spark.append((i, con[i][0], q, deg(q))); con[i] = None; M[guard] = 0; e.mmio(guard, 0)
                w = 0xFFFFF640 + 2 * i
                if ion[i] is None and M[w] and (M[0xFFFFF444 + 2 * i] == lo or M[0xFFFFF666] & (1 << i)): ion[i] = q
                if ion[i] is not None:
                    M[w] = max(0, M[w] - 1)
                    if M[w] == 0: pulse.append((i, ion[i], q, deg(ion[i]), deg(q))); ion[i] = None
            M[0xFFFFF666] = sum(1 << i for i in range(4) if ion[i] is not None) + sum(0x100 << i for i in range(4) if con[i] is not None); q += 1
        tick[0] = q
        for i in range(4): e.mmio(0xFFFFF640 + 2 * i, M[0xFFFFF640 + 2 * i])
        e.mmio(0xFFFFF666, M[0xFFFFF666]); e.mmio(0xFFFFF602, q & 0xFFFF); e.mmio(0xFFFFF440, q & 0xFFFF)
    notes = []
    for m, v, stamp, half, d, t in ev:
        play(int(t) >> 4)
        if m == 13:
            plain(A(0x416C), 4, int(t) & 0xFFFFFFFF); plain(A(0x4158), 4, half); plain(A(0x4154), 4, half // 6); plain(A(0x4150), 4, T.f2b(30. / (half / 4e6))); plain(A(0x4168), 4, T.f2b(float((30 * v - 10) % 720))); plain(A(0x4167), 1, v)
            for f in (0x9A14, 0x8528): go(f)
            normal(); go(0x4A94C, v)
        elif m in (22, 23):
            notes.append((m, v, d)); plain(0xFFFFBF80, 4, v)
            if m == 23: go(0xE5BC, 0xFFFFBF80)
            else: go(0x99E4)
    last = tick[0]; play(last + 30000); stop = [x for x in spark if x[2] > last]; spark = [x for x in spark if x[2] <= last]
    return k, spark, pulse, notes, stop, [i for i in range(4) if con[i] is not None or ion[i] is not None]


if __name__ == '__main__':
    ok = []
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t, flush=True)
    P = ((900., .35), (3000., .6), (6000., 2.)); DR = (None, 110, 330, 470, 690); J = [(*p, d) for p in P for d in DR]; Q = {}
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 5) as p: R = {r[0]: r for r in p.imap_unordered(run, J, 1)}
    for p in P:
        b = R[(*p, None)]
        for d in DR:
            _, s, q, n, stop, left = R[(*p, d)]; w = (3 * 720 - 360, 4 * 720 + 360); s, q = [x for x in s if w[0] < x[3] < w[1] or (x[2] - x[1]) > 2000], [x for x in q if w[0] < x[4] < w[1]]; Q[p[0], d] = (max((x[2] - x[1]) * .004 for x in s), len(s), len(q), left, stop)
            print(f'   {p[0]:.0f} rpm, load {p[1]}, tooth {d}: messages (number, value, degrees) {[(a, b_, c - 2160) for a, b_, c in n if c > 1800]}')
            print('       sparks (coil, degrees, ms on): ' + ', '.join(f'{i}: {x - 2160:.0f} {(f - o) * .004:.1f}' for i, o, f, x in s))
            print('       pulses (injector, opens, closes, ms): ' + ', '.join(f'{i}: {a - 2160:.0f} {c - 2160:.0f} {(f - o) * .004:.2f}' for i, o, f, a, c in q), '| still on at the end', left, flush=True)
    R_ = [p[0] for p in P]
    say('A1', all(Q[n, None][1] == 8 and Q[n, None][2] in (7, 8, 9) and Q[n, None][0] < 6 for n in R_), 'no tooth left out: eight sparks in four turns, coils on for under 6 ms, and the pulses of four turns')
    say('L1', all(20 < Q[n, d][0] <= 100.1 for n in R_ for d in DR[1:]), 'longest time a coil is on, ms: ' + '; '.join(f'{n:.0f} rpm ' + ', '.join(f'{Q[n, d][0]:.1f}' for d in DR[1:]) for n in R_))
    say('L2', all(Q[n, None][1] - Q[n, d][1] in (0, 1, 2, 3) for n in R_ for d in DR[1:]), 'sparks fewer than normal in four turns (a coil that stayed on counts as a spark): ' + '; '.join(f'{n:.0f} rpm ' + ', '.join(str(Q[n, None][1] - Q[n, d][1]) for d in DR[1:]) for n in R_))
    say('L3', all(not Q[n, d][3] for n in R_ for d in DR), 'no coil and no injector is on at the end')
    z = [(n, d, x[0], round((x[2] - x[1]) * .004, 1)) for n in R_ for d in DR for x in Q[n, d][4]]
    say('E1', z and max(x[3] for x in z) <= 100.1, 'the crank stops at the end of the run: coil still on then, ms in all: ' + ', '.join(str(x) for x in sorted({(n, c, t) for n, d, c, t in z})))
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
