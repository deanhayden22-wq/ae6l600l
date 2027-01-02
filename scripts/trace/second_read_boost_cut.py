#!/usr/bin/env python3
"""Row 700, second reading of items 358, 418, 459, 517: the boost-limit fuel cut (0x03BD38) and P0108 (0x085F96).
Models written from the bytes without the older traces, then run beside the ROM's own code; last part in the whole program (whole_car.py).
About a minute with four cores."""
import os, random, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import sh2e_emu as T, desc_types as DT, emu_editor_limits as M, whole_ecu as W
BINS = ('stock', '20.19c', '20.19e', '20.19f', '20.19g')
A = lambda a: 0xFFFF0000 | a
OK = []
def say(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
fl = lambda r, a: struct.unpack('>f', r[a:a + 4])[0]
u16 = lambda r, a: struct.unpack('>H', r[a:a + 2])[0]
axis = lambda r, a, n: [fl(r, a + 4 * i) for i in range(n)]


def limit(r, atm, rpm):
    """my own two-way interpolation of 0x0D2560 (6 outside pressures x 6 engine speeds, u16, ends held)"""
    y, x = axis(r, 0xD2530, 6), axis(r, 0xD2548, 6)
    c = [[u16(r, 0xD2560 + 2 * (6 * i + j)) for j in range(6)] for i in range(6)]
    def at(a, v):
        v = min(max(v, a[0]), a[-1]); i = max(k for k in range(5) if a[k] <= v); return i, (v - a[i]) / (a[i + 1] - a[i])
    (i, p), (j, q) = at(y, atm), at(x, rpm)
    row = lambda j: c[j][i] * (1 - p) + c[j][i + 1] * p
    return row(j) * (1 - q) + row(j + 1) * q


def cut_model(r, atm, rpm, press, code, latch, n):
    """0x03BD38: returns (limit flag, counter, cut)"""
    L = limit(r, atm, rpm)
    latch = 1 if press >= L else 0 if press < L - fl(r, 0xCC534) else latch
    n = min(n + 1, 255) if latch == 1 and not code else 0
    return latch, n, int(n >= r[0xCBC0D])


def fuzz_cut(name):
    r = M.ROMS[name]; rnd = random.Random(700); e = T.Emu(r); bad = near = 0
    e.stub(0x3D2FC)
    for _ in range(1500):
        atm, rpm = rnd.uniform(400, 800), rnd.uniform(500, 7500); L = limit(r, atm, rpm)
        press = L + rnd.choice((rnd.uniform(-250, 250), rnd.uniform(-900, 400))); code, latch, n = rnd.choice((0, 0, 0, 1, 2)), rnd.choice((0, 1)), rnd.choice((0, 5, 61, 62, 63, 254, 255))
        if abs(press - L) < .2 or abs(press - L + fl(r, 0xCC534)) < .2: near += 1; continue
        for a, v in ((0x6898, atm), (0x620C, press), (0x6624, rpm)): e.ram_f32(A(a), v)
        for a, v in ((0x9707, code), (0x7CF0, latch), (0x7CE9, n), (0x7CE8, 0)): e.ram_u8(A(a), v)
        e.call(0x3BD38); got = tuple(e.read_u8(A(a)) for a in (0x7CF0, 0x7CE9, 0x7CE8))
        bad += got != cut_model(r, atm, rpm, press, code, latch, n)
    return name, bad, near


def blockers(r):
    """list 31 at 0x0AA3E4: record numbers whose kept bit stops the test of P0108"""
    p = struct.unpack('>I', r[0xAA3E4 + 31 * 8:0xAA3E8 + 31 * 8])[0]; out = []
    while r[p] < 0xC3: out.append(r[p]); p += 1
    return out


def fuzz_code(name):
    """0x085F96 over its gates, with the kept bits of every record set one at a time"""
    r = M.ROMS[name]; e = T.Emu(r); rnd = random.Random(701); bad = 0; lst = blockers(r); calls = []
    e.stub(0x9ED90, fn=lambda e: calls.append(('fail', e.R[4]))); e.stub(0x9EDEC, fn=lambda e: calls.append(('pass', e.R[4]))); stops = set()
    for k in range(2200):
        for a in range(0x3836, 0x3876): e.ram_u8(A(a), 0)
        rec = k % 195 if k < 195 else rnd.choice([None] * 3 + (lst or [rnd.randrange(195)])); count = u16(r, 0xD8A88) + rnd.choice((-3000, -1, 0, 1, 2000)) if k >= 195 else 65000
        gate, n = (1, 3) if k < 195 else (rnd.choice((0, 1, 1, 1)), rnd.choice((0, 7, 8, 30, 31, 255)))
        if rec is not None:
            i, m = r[0x9A834 + 20 * rec + 2], r[0x9A834 + 20 * rec + 3]; e.ram_u8(A(0x3836 + 2 * i), m)
        e.ram_u8(A(0xAE08), gate); e.ram_u16(A(0x4300), count); e.ram_u8(A(0xA580), n); calls.clear(); e.call(0x85F96); got = (e.read_u8(A(0xA580)), list(calls))
        if k < 195:
            if got[0] == 0: stops.add(k)
            continue
        if gate != 1 or rec in lst: want = (0, [])
        elif count < u16(r, 0xD8A88): want = (0, [('pass', 53)])
        elif n >= r[0xD8A39]: want = (n, [('fail', 53)])
        else: want = (n + 1, [])
        bad += got != want
    bits = {(r[0x9A834 + 20 * x + 2], r[0x9A834 + 20 * x + 3]) for x in lst}
    same = {x for x in range(195) if (r[0x9A834 + 20 * x + 2], r[0x9A834 + 20 * x + 3]) in bits}
    return name, bad, lst, stops == same, sorted(stops)


def whole(k):
    name, kind = k
    from whole_car import Car, MAP
    c = Car(name, 'full pedal'); c.drive(1200); t0 = c.t; ev = []; last = [None]; r = c.rom
    if kind == 'other codes':                                      # every kept bit of every record set: can any stored code silence P0108?
        own = {(0x3836 + 2 * r[0x9A834 + 20 * x + 2]): r[0x9A834 + 20 * x + 3] for x in range(195) if W.code_name(r, x) == 'P0108'}
        for x in range(0x3836, 0x3876, 2): c.e.put(x, 1, 0xFF & ~own.get(x, 0))
    def look(c, t):
        s = (c.b(0x9707), c.b(0x7CE8), int(c.u16(0x7D80) == 0xFFFF), int(c.f(0x5C98) > 0))
        if s != last[0]: ev.append((t - t0, *s)); last[0] = s
    c.fault({MAP: c.pressure(1950.)}); c.drive(900, look)
    if kind == 'release': c.fault({MAP: c.pressure(1500.)}); c.drive(500, look)
    return k, ev, c.said()


if __name__ == '__main__':
    with Pool(min(6, os.cpu_count())) as p:
        w = p.map_async(whole, [('20.19e', 'release'), ('20.19f', 'release'), ('20.19f', 'other codes')], chunksize=1)
        a = p.map(fuzz_cut, BINS, chunksize=1); b = p.map(fuzz_code, BINS, chunksize=1); w = w.get()
    for n, bad, near in a: say('A ' + n, bad == 0, f'0x03BD38 = my model, 1500 random states ({near} skipped within 0.2 mmHg of an edge)')
    for n, bad, lst, same, stops in b:
        say('B ' + n, bad == 0 and same, f'0x085F96 = my model, 2005 states; codes that stop the test: {[W.code_name(M.ROMS[n], x) for x in lst]}; by trial {len(stops)} of 195 records stop it')
    for n in BINS:
        r = M.ROMS[n]; p = u16(r, 0xD8A88) / 65536 * 5 * fl(r, 0xD8AD8) + fl(r, 0xD8ADC)
        cross = next(x for x in range(1000, 7000, 5) if limit(r, 745., x) > p) if n != 'stock' else None
        atm = next(x / 10 for x in range(6000, 7600) if limit(r, x / 10, 4400.) > p) if n != 'stock' else None
        top = max(limit(r, 745., x) for x in range(1000, 7000, 50))
        say('C ' + n, (cross is None and top < p) or (2250 < cross < 2350 and 690 < atm < 705), f'P0108 from {p:.0f} mmHg = {p / 51.715:.2f} psi; cut limit passes it at {cross} rpm (14.4 psi outside) and at {atm} mmHg outside (4400 rpm); highest cut limit {top:.0f}')
    for (n, kind), ev, said in w:
        print('  ', n, kind, ev, said[-4:])
        codes = [(t, *x) for t, *x in ev]
        if kind == 'release':
            on = next((t for t, c, *_ in codes if c), None); off = next((t for t, c, cut, inj, duty in codes if on and t > on and not c and duty), None)
            say('D ' + n, on and 500 < on < 650 and off and 900 < off < 980 and not any(x[2] for x in codes), f'P0108 acts after {on} ms; pressure back to normal at 900 ms, code inactive and duty back at {off} ms; never a cut')
        else:
            on = next((t for t, c, *_ in codes if c), None)
            say('E ' + n, on and 500 < on < 650 and not any(x[2] for x in codes), f'with the kept bit of every other code set P0108 still acts, after {on} ms')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
