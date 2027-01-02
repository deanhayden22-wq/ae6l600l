#!/usr/bin/env python3
"""Plan row 1905: does a coil stay on when the engine stalls or is switched off, and how often?

  The engine coasts to a stop at every angle of the cycle (speed squared falls evenly with the angle, as with constant friction).  The ROM's own position decoder gets the teeth, its messages drive the
  30-degree list and the coil code, and four timer channels (4 us a count) are played here, as in item 1755 (position_lost_outputs.py).  After the last tooth nothing more arrives; only the timer's own limit is left.
  S  stall: key on, sparks go on        K  key off: the coils are held off from 0.5 s after the key (0x03EB8C), the engine still turns
  coil_left_on.py [workers]
"""
import math, os, pickle, sys, tempfile
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_requested_torque as T, whole_car as W, lost_crank_tooth as L
from emu_cold_engine_pull import st
from emu_torque_self_tests import A, C, mk, call
RPM0 = 700.; STUBS = (0xBE81C, 0xBE82C, 0x317C, 0x3190, 0xA694, 0xBB32, 0x7D12, 0xFDB4)


def decoder(stop, coast):
    """messages [(number, value, stamp, half-turn time, degrees, ticks of 0.25 us)] of a crank that turns at RPM0, then coasts `coast` degrees to a stop at `stop`"""
    e = mk(C); out = []; now = [0., 0.]
    for a in range(0x4000, 0x4400): e.write(A(a), 1, 0)
    for s in (0x76B0, 0x7A4C, 0x7A6E, 0x71CC, 0xE6E4, 0xE6C4, 0xBE81C, 0xBE82C, 0x317C, 0x3190): e.stub(s, r0=0)
    e.stub(0xFDB4, fn=lambda m: out.append((m.R[4] & 255, m.R[5] & 255, e.read(A(0x416C), 4), m.read(A(0x4158), 4), now[0], now[1])))
    call(e, 0x7034); call(e, 0x7D02); e.write(A(0x41D1), 1, 1); out.clear(); free = stop - coast
    at = lambda d: d / (6 * RPM0) if d <= free else free / (6 * RPM0) + 2 * (stop - free) / (6 * RPM0) * (1 - math.sqrt(max(0., 1 - (d - free) / (stop - free))))
    n = int(stop // 720) + 1
    ev = [(c * 720 + d, 1, None) for c in range(n) for d in L.TEETH] + [(c * 720 + d - 30.5, 0, k) for c in range(n) for d, cams in L.CHECK.items() for k in cams]; t = 0.
    for deg, crank, k in sorted(ev, key=lambda x: x[:2]):
        if deg >= stop: break
        if not crank: e.call(0x713C, regs={4: k}); continue
        p = at(deg) - t if deg > 0 else .01; t = at(deg); now[:] = [deg, t * 4e6]; e.mmio(0xFFFFF6D0, min(int(p * 4e6), 0xFFFFFFFF)); e.mmio(0xFFFFF434, int(t * 4e6) & 0xFFFFFFFF); call(e, 0x7110)
    return out, at(stop) * 4e6


def run(k):
    kind, stop, coast, ram = k; e = T.machine(C); e.ram[:] = pickle.load(open(ram, 'rb')); e.init[:] = b'\x01' * len(e.init); plain = e.write
    REG = [0xFFFFF602, 0xFFFFF440, 0xFFFFF666, 0xFFFFF66A, 0xFFFFF66C] + [b + 2 * i for b in (0xFFFFF650, 0xFFFFF614, 0xFFFFF604, 0xFFFFF640, 0xFFFFF444) for i in range(4)]; M = {a: 0 for a in REG}; [e.mmio(a, 0) for a in REG]
    for s in STUBS: e.stub(s, r0=0)
    con = [None] * 4; out = []; q = 0

    def write(a, n, v):
        if a not in M: return plain(a, n, v)
        M[a] = v & 0xFFFF; e.mmio(a, M[a])
    e.write = write
    for i in range(4):
        for a in (0x41F0 + 8 * i, 0x41F4 + 8 * i, 0x4210 + 4 * i): plain(A(a), 4, 0)
        for o in range(0, 28, 4): plain(A(0x4284 + 28 * i + o), 4, 0)
    e.stub(0xE6E4, fn=lambda m: None)
    def go(f, r4=0): e.steps = 0; e.call(f, regs={4: r4})
    def free(off): plain(A(0x82B8), 2, 0xFFFF if off else 0); plain(A(0x82B4), 1, 0); plain(A(0x65F8), 1, 0); plain(A(0x7E75), 1, 0)
    free(0)
    for a in range(0x82C0, 0x8320): plain(A(a), 1, 0)
    for a, v in ((0x726C, 0), (0x7E88, 2), (0x3158, 0)): plain(A(a), 1, v)
    go(0x47018); go(0x8948); ev, t_stop = decoder(stop, coast); ev = [x for x in ev if x[4] > stop - coast - 440]; q = int(ev[0][5]) >> 4; off_at = ev[0][5] + 4e6 * 0.5; mode = []

    def play(to):
        nonlocal q
        while q < to:
            if not any(c is not None for c in con) and not any(M[0xFFFFF650 + 2 * i] for i in range(4)): q = to; break
            lo = q & 0xFFFF
            for i in range(4):
                b = 0x100 << i; on, of, guard = 0xFFFFF614 + 2 * i, 0xFFFFF604 + 2 * i, 0xFFFFF650 + 2 * i
                if con[i] is None and M[guard] and (M[on] == lo or M[0xFFFFF666] & b): con[i] = [q, M[guard]]
                if con[i] is not None:
                    con[i][1] -= 1
                    if M[of] == lo or con[i][1] <= 0 or not M[guard]: out.append((i, con[i][0], q, con[i][1] <= 0)); con[i] = None; M[guard] = 0; e.mmio(guard, 0)
            M[0xFFFFF666] = sum(0x100 << i for i in range(4) if con[i] is not None); q += 1
        e.mmio(0xFFFFF666, M[0xFFFFF666]); e.mmio(0xFFFFF602, q & 0xFFFF); e.mmio(0xFFFFF440, q & 0xFFFF)
    for m, v, stamp, half, d, t in ev:
        play(int(t) >> 4)
        if m != 13: continue
        rpm = 30. / (half / 4e6)
        plain(A(0x416C), 4, int(t) & 0xFFFFFFFF); plain(A(0x4158), 4, half); plain(A(0x4154), 4, half // 6); plain(A(0x4150), 4, T.f2b(rpm)); plain(A(0x4168), 4, T.f2b(float((30 * v - 10) % 720))); plain(A(0x4170), 1, v)
        for a in (0x6624, 0x679C): plain(A(a), 4, T.f2b(rpm))
        go(0x2EF56)
        for f in (0x9A14, 0x8528): go(f)
        free(kind == 'K' and t >= off_at); go(0x4A94C, v); mode.append((round(rpm), e.ram[0x7E88], e.ram[0x726C]))
    last = ev[-1][5] / 16; end = t_stop / 16; held = [i for i in range(4) if con[i] is not None]; play(q + 70000)
    return kind + str(round(coast / 360)), stop, [(i, (b - a) * .004, (b - end) * .004) for i, a, b, g in out if b > end], [(b - a) * .004 for _, a, b, _ in out if b <= end], mode[-3:], held, (end - last) * .004


if __name__ == '__main__':
    ok = []
    def say(n, g, t): ok.append(bool(g)); print(n, 'PASS' if g else 'FAIL', t, flush=True)
    c = W.Car('20.19e', st('20.19e', 900., .35, 2., 30), gear=3); c.drive(9000); f = tempfile.NamedTemporaryFile(delete=False); pickle.dump(bytes(c.e.c.ram), f); f.close()
    J = [(k, c * 360. + 1445 + a, c * 360., f.name) for k, c, n in (('S', 4, 360), ('S', 12, 360), ('K', 4, 180)) for a in range(0, n, 10)]        # two coils, then one: the four work alike
    with Pool(int(sys.argv[1]) if len(sys.argv) > 1 else 5) as p: R = p.map(run, J, 1)
    os.unlink(f.name); G = {}
    for k in ('S4', 'S12', 'K4'):
        r = G[k] = [x for x in R if x[0] == k]; on = [x for x in r if x[2]]
        print(f'{k}: {len(r)} stops, {k[1:]} turns of coasting: a coil is on, or still comes on, in {len(on)}')
        for x in on: print(f'     stops at {x[1] % 720:.0f} deg: ' + ', '.join(f'coil {i} on for {a:.0f} ms, off {b:.0f} ms after the stop' for i, a, b in x[2]), '| last speed, spark mode, start flag', x[4][-1])
    num = lambda k: sum(bool(x[2]) for x in G[k]); ms = lambda k: [a for x in G[k] for _, a, _ in x[2]]
    say('S4', num('S4') == 6 and max(ms('S4')) <= 100.1, f'stall, 4 turns of coasting: {num("S4")} of 36 stop angles, at most {max(ms("S4")):.0f} ms')
    say('S12', num('S12') > 0 and max(ms('S12')) <= 246.1, f'stall, 12 turns of coasting: {num("S12")} of 36 stop angles, at most {max(ms("S12")):.0f} ms; spark mode there {sorted({x[4][-1][1] for x in G["S12"] if x[2]})}')
    say('K4', num('K4') == 0, f'key off: {num("K4")} of 18')
    say('B1', C[0x8642:0x8644] == b'\xd5\x40' and int.from_bytes(C[0x8744:0x8748], 'big') == 0xF000 and int.from_bytes(C[0x8730:0x8732], 'big') == 25000, 'limits in the code: 0xF000 x 4 us = 246 ms while starting, 25000 x 4 us = 100 ms running')
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
