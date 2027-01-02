#!/usr/bin/env python3
"""Plan row 1906: items 1730 (slow cam), 1735 (lasting knock), 1755 (coil left on) by a second reader, with harnesses of their own.

  cam    the ROM's own routines 0x090930 (every 64 ms) and 0x061652 (every 16 ms), not a copy of them; a cam that moves at v degrees per second; pulls of P seconds at 30 degrees with G seconds of target 0 between
  knock  the detector 0x043782 written again in Python from its bytes, compared with the ROM call by call; then the copy is run with other speeds, noise and seeds than item 1735
  coil   the step routine 0x008696 alone, 24 steps of 30 degrees a cycle, then no more steps (the crank stops): which coils are on with no off time, and how long
  three_findings_again.py [workers]
"""
import os, random, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import sh2e_emu as E
ROMF = os.path.join(H, '../../rom/AE5L600L 20g rev 20.19c.bin'); ROM = open(ROMF, 'rb').read(); A = lambda a: 0xFFFF0000 | a; OK = []
F = lambda a: struct.unpack('>f', ROM[a:a + 4])[0]; U = lambda a: int.from_bytes(ROM[a:a + 2], 'big')


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def mach(stubs=()):
    e = E.Emu(ROM); e.ram[:] = bytes(len(e.ram)); e.init[:] = b'\x01' * len(e.init)
    for s in (0xBE81C, 0xBE82C, 0x317C, 0x3190, *stubs): e.stub(s, r0=0)
    return e


def call(e, a, **k): e.steps = 0; return e.call(a, **k)


# ---------------------------------------------------------------- cam
def camrun(k):
    v, P, G, T = k; e = mach((0x58318,)); said = []
    e.stub(0x584C8, r0=1); e.stub(0x582D2, r0=1); e.stub(0x22F92, r0=0); e.stub(0x582AC, r0=0)
    e.stub(0x9ED90, fn=lambda m: said.append(('set', m.R[4] & 255))); e.stub(0x9EDEC, fn=lambda m: said.append(('ok', m.R[4] & 255)))
    f = lambda a, x: e.ram_f32(A(a), x); f(0x6350, 85.); f(0x6624, 4000.); e.ram_u8(A(0x91F9), 1)
    # armed: the sum of targets has to pass 8000 first (0x090A2C)
    f(0xAC0C, 9000.); f(0xAC28, 9000.); pos = 0.; t = 0.; first = None; n = [0, 0]
    while t < 240 and not first:
        g = T if t % (P + G) < P else 0.; d = g - pos; pos += max(-v * .064, min(v * .064, d)); t += .064
        for c in (0, 1): f(0x9244 + 4 * c, g); f(0x91A4 + 4 * c, g - pos); f(0x9164 + 4 * c, pos)
        call(e, 0x90930)
        for w, r in said:
            if r == 20: n[w == 'set'] += 1; first = first or (t if w == 'set' else None)
        said.clear()
    return k, first, n


def latch():
    e = mach(); e.ram_u8(A(0x9294), 1); f = lambda a, x: e.ram_f32(A(a), x); f(0x9288, 40.); f(0x928C, 40.); R = {}
    for name, a, b in (('56.1', 56.1, 40.), ('56.0', 56., 40.), ('other cam', 40., 56.1), ('17.9', 17.9, 40.), ('18.0', 18., 40.)):
        f(0x91C4, a); f(0x91C8, b); e.ram_u8(A(0x9128), 0); e.ram_u16(A(0x9132), 0); R[name] = next((i for i in range(1, 600) if call(e, 0x61652) is None or e.read_u8(A(0x9128)) == 1), None)
    f(0x91C4, 60.); f(0x91C8, 40.); e.ram_u8(A(0x9128), 0); e.ram_u16(A(0x9132), 0)
    for i in range(430): call(e, 0x61652)
    f(0x91C4, 50.); call(e, 0x61652); f(0x91C4, 60.); R['one good pass'] = next((i for i in range(1, 600) if call(e, 0x61652) is None or e.read_u8(A(0x9128)) == 1), None)
    return R


# ---------------------------------------------------------------- knock
class Det:
    """0x043782 in counts, from its bytes.  k: gains [80FC] [8100] [8104]; fl: floor of the spread [815C+4c]; lo: least spread; ta: threshold factor [812C]"""
    def __init__(s): s.base = [60.] * 4; s.off = [0.] * 4; s.sp = [11.] * 4; s.mean = 60.; s.dev = 0.

    def go(s, c, x, k, fl, lo, ta):
        B = s.base[c]; step = max(1., min(abs(x - B) * k[0], abs(s.dev))); s.off[c] += step * ((x > B) - (x < B))
        v = s.sp[c] + step * k[1] * (-2 if B - s.sp[c] < x <= B else 1); hi = fl + 8.; s.sp[c] = lo if v <= lo else hi if v >= hi else v
        s.mean += (x - s.mean) * k[2]; s.base[c] = max(s.off[c] + s.mean, 0.); s.dev += (x - s.mean - s.dev) * .0625
        over = max(0., 2 * (s.sp[c] - fl)); return min(max(s.base[c] + max(s.sp[c] - over, 0.) * ta, 50.), 359.)


KR = [0x80FC, 0x8100, 0x8104]


def rom_det(rpm, load):
    e = mach(); e.ram_u8(A(0x65F6), 1); call(e, 0x43FE0); e.ram_u8(A(0x65F6), 0); e.ram_u16(A(0x67EC), 4000); e.ram_f32(A(0x63F8), load); e.ram_f32(A(0x6624), rpm)
    for i in range(6): call(e, 0x43F78)
    for c in range(4): e.ram_u8(A(0x81AC), c); e.ram_f32(A(0x4304), .1); call(e, 0x43782); call(e, 0x43D68)
    return e


def same(k):
    """the copy against the ROM, call by call; gain step held at 0"""
    rpm, load, seed = k; e = rom_det(rpm, load); r = random.Random(seed); g = lambda a: e.read_f32(A(a)); d = Det(); worst = [0., 0., 0.]; fl = bad = 0
    for c in range(4): e.ram_u8(A(0x81D0 + c), 0); e.ram_u8(A(0x81B6 + c), 0); e.ram_u8(A(0x8254 - 0), 0)
    for i in range(700):
        c = i % 4; e.ram_u8(A(0x81AC), c); v = .05 * 2 ** (r.gauss(0, 11) / 32) * (r.choice((4, 8)) if r.random() < .1 else 1); e.ram_f32(A(0x4304), v)
        kk = [g(a) for a in KR]
        if i == 8: d.base = [g(0x817C + 4 * j) for j in range(4)]; d.off = [g(0x819C + 4 * j) for j in range(4)]; d.sp = [g(0x816C + 4 * j) for j in range(4)]; d.mean = g(0x813C); d.dev = g(0x8140)
        call(e, 0x43782)
        if i >= 8:
            x = g(0x8138); f = F(0xD2D84); lo = LO(e, rpm); th = d.go(c, x, kk, g(0x815C + 4 * c), lo, g(0x812C)); flag = x >= th; worst = [max(a, b) for a, b in zip(worst, (abs(d.base[c] - g(0x8148)), abs(d.sp[c] - g(0x816C + 4 * c)), abs(th - g(0x8154))))]
            fl += e.read_u8(A(0x81BA)); bad += flag != (e.read_u8(A(0x81BA)) == 1)
        call(e, 0x43D68)
    return k, worst, fl, bad


LOC = {}
def LO(e, rpm):
    if rpm not in LOC: LOC[rpm] = e2(rpm)
    return LOC[rpm]
def e2(rpm): e = mach(); e.R[4] = 0xAE290; return call1(e, 0xAE290, rpm)
def call1(e, d, x): e.steps = 0; e.call(0xBE830, regs={4: d}, fregs={4: x}); return e.FR[0] if isinstance(e.FR[0], float) else struct.unpack('>f', struct.pack('>I', e.FR[0] & 0xFFFFFFFF))[0]


WHO = ('all', 'one cylinder', 'one firing in 4', 'one firing in 2')


def knocks(k):
    """the copy only: 200 seeds of each case"""
    rpm, load, noise = k; e = rom_det(rpm, load); K = [e.read_f32(A(a)) for a in KR]; f = [e.read_f32(A(0x815C + 4 * c)) for c in range(4)]; ta = e.read_f32(A(0x812C)); lo = e2(rpm); dt = 30 / rpm; out = {}
    for w in WHO:
        for n in (1, 4, 8, 20):
            late = last = tot = 0.; flags = 0; L = []
            for s in range(60):
                r = random.Random(s * 97 + n); d = Det(); up = 32 * __import__('math').log2(n); t = 0.; i = 0; end = 0.
                while t < 6:
                    c = i % 4; on = i >= 800; hit = on and (w == 'all' or w == 'one cylinder' and c == 2 or w == 'one firing in 4' and r.random() < .25 or w == 'one firing in 2' and r.random() < .5)
                    x = 100 + r.gauss(0, noise) + (up if hit else 0); th = d.go(c, x, K, f[c], lo, ta); i += 1
                    if on:
                        t += dt
                        if x >= th and hit: flags += 1; end = t; late += t > 4
                        tot += hit and t > 4
                L.append(end)
            L.sort(); out[w, n] = flags / 60, L[30], L[57], late / max(tot, 1)
    return k, out


# ---------------------------------------------------------------- coil
def coil(k):
    """steps of 30 degrees at a steady speed; they stop after step `stop` of the second cycle.  For each coil: on without an off time?  on time in ms if the guard ends it"""
    rpm, dwell_ms, stop, spark = k; e = mach(); per = 30 / (6 * rpm) * 1e6 / 4; M = {}
    tab = [int.from_bytes(ROM[0x119E8 + 4 * i:0x119E8 + 4 * i + 4], 'big') for i in range(24)]; wr = e.write
    def write(a, n, v):
        if a & 0xFFFFF000 == 0xFFFFF000: M[a & 0xFFFFFFFF] = v & 0xFFFF; e.mmio(a & 0xFFFFFFFF, v & 0xFFFF); return
        wr(a, n, v)
    for g in range(4):
        for j in range(5): e.mmio(tab[6 * g + j], 0)
    e.mmio(0xFFFFF66A, 0); e.mmio(0xFFFFF66C, 0); e.write = write; ev = [[] for _ in range(4)]
    W = lambda a, n, v: wr(A(a), n, v)
    for c in range(4): e.ram_f32(A(0x41F0 + 8 * c), (180 * c + 180 - spark) % 720); W(0x41F4 + 8 * c, 4, 0x01000000); W(0x4210 + 4 * c, 4, 0)
    W(0x4220, 2, int(dwell_ms * 250)); W(0x422C, 4, int(per * 16)); open_ = {}; arm = {}
    for s in range(24 * 2 + stop + 1):
        now = int(s * per) & 0xFFFF; e.mmio(0xFFFFF602, now); W(0x4230, 2, now); e.ram_f32(A(0x4228), 30. * (s % 24))
        for c in range(4):
            e.mmio(tab[6 * c], 0 if c not in arm else 25000)
            # a coil whose off time has passed is free again
            if c in arm and arm[c][1] is not None and s * per > arm[c][1]: del arm[c]; W(0x41F4 + 8 * c, 4, 0x01000000); M.pop(tab[6 * c], None); e.mmio(tab[6 * c], 0)
            call(e, 0x8696, regs={4: c}); on, off = M.get(tab[6 * c + 1]), M.get(tab[6 * c + 2])
            if e.read_u8(A(0x41F5 + 8 * c)) == 1 and on is not None:
                T = lambda q: s * per + ((q - now + 0x8000) & 0xFFFF) - 0x8000
                arm[c] = (T(on), T(off) if e.read_u8(A(0x41F6 + 8 * c)) == 1 else None)
    end = (24 * 2 + stop + 1) * per; r = [c for c, (a, b) in arm.items() if b is None and a < end + 1e9 and a - s * per < 20000]
    return k, len(r), [round((arm[c][0] - s * per) * .004, 2) for c in r], [M.get(tab[6 * c]) for c in r]


def main():
    W_ = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 4; part = next((a for a in sys.argv[1:] if not a.isdigit()), '')
    with Pool(W_) as p:
        if part in ('', 'cam'):
            R = latch(); print('     passes to the drop-out:', R); say('C1', R['56.1'] == R['other cam'] == R['17.9'] == R['one good pass'] and R['56.0'] is None and R['18.0'] is None, f'either duty over 56 or under 18 for {R["56.1"]} passes in a row; one good pass starts the count again')
            VV = (5., 3., 2., 1., .5); PP = ((1e9, 0), (10, 10), (7, 10), (7, 30), (5, 10)); J = [(v, P, G, 30.) for P, G in PP for v in VV]; T = {k: (a, n) for k, a, n in p.imap_unordered(camrun, J, 1)}
            print('     first P0011 after s (4 min, pulls at 30 degrees) | cam speed ' + ', '.join(f'{v:g}' for v in VV))
            for P, G in PP: print(f'     pull {P:g} s, {G} s off | ' + ', '.join(f'{T[v, P, G, 30.][0]:.0f}' if T[v, P, G, 30.][0] else f'none of {sum(T[v, P, G, 30.][1])}' for v in VV))
            say('C2', all(not T[v, P, G, 30.][0] for P, G in PP for v in VV if v >= 5), 'no code at 5 degrees per second and more, whatever the pulls')
            say('C3', T[1., 7, 10, 30.][0], 'short pulls one after the other, cam at 1 degree per second: the code does come')
        if part in ('', 'knock'):
            R = p.map(same, [(n, l, s) for n in (1500., 3000., 5500.) for l in (.6, 2.) for s in (1, 2)], 1); print('     copy against the ROM, worst difference (base, spread, threshold), flags, flags that differ:'); [print('      ', *r) for r in R[:3]]
            say('K1', max(max(r[1]) for r in R) < .02 and not sum(r[3] for r in R), f'{len(R)} runs of 692 calls, {sum(r[2] for r in R)} flags, {sum(r[3] for r in R)} differ')
            R = p.map(knocks, [(n, 1.5, s) for n in (1500., 2500., 4500., 6500.) for s in (6, 11, 16)], 1); print('     rpm, noise | who, times normal: flags in 6 s, last flag at s (middle, 95 of 100), share flagged after 4 s')
            for (n, _, s), o in R:
                print(f'     {n:5.0f} {s:3d} | ' + ' | '.join(f'{w} x{m}: {o[w, m][0]:.0f}, {o[w, m][1]:.1f}-{o[w, m][2]:.1f}, {100 * o[w, m][3]:.0f}%' for w in WHO for m in (4, 20)))
            say('K2', all(o[w, m][3] < .02 for k, o in R for w in WHO[:2] for m in (4, 8, 20)), 'every firing knocks (all or one cylinder): under 2 % still flagged after 4 s')
            say('K3', all(o['one firing in 4', m][3] > .3 for k, o in R for m in (8, 20)), 'one firing in four, 8 times and more: over 30 % still flagged after 4 s')
        if part in ('', 'coil'):
            J = [(n, 4.6, s, 20.) for n in (200., 900., 3000., 6000.) for s in range(24)]; R = p.map(coil, J, 2); print('     crank stops after a step: rpm | steps of 24 that leave a coil with no off time | guard register')
            for n in (200., 900., 3000., 6000.): q = [r for r in R if r[0][0] == n]; print(f'     {n:5.0f} | {sum(r[1] > 0 for r in q)} | {sorted({x for r in q for x in r[3]}, key=str)} | switched on after the last step, ms: {[x for r in q for x in r[2]][:8]}')
            say('S1', any(r[1] for r in R) and {x for r in R for x in r[3]} == {25000}, 'a coil left on has the guard of 25000 counts of 4 us = 100 ms in its timer, always')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); return not all(OK)


if __name__ == '__main__': sys.exit(main())
