#!/usr/bin/env python3
"""Plan row 1824, item 1752: the gates of item 1601 that were not run to their flag.  A state that lets each test run is FOUND by search, then only the list of stored codes is turned.

    python3 scripts/trace/gates_to_their_flag.py            (under a minute)

Search: start from the car at cruise; change one memory cell the gate reads to a value taken from the numbers the gate compares with (just under, just over),
keep what lets the gate run further or switches more of its cells on.  Then the same state is run with the answer of 0x0582D2 = 1 (no code stored) and 0."""
import ctypes, os, random, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import json, whole_car as W, ram_writers as RW
ASK = (0x582D2, 0xA6728)
#        gate: (codes, flag cells, registers r4..r7, the registers it is called with)
GATE = {0x73A74: ('P0420', (0x984C,), (0x97D3C, 70, 77, 0)), 0x6665E: ('P2195 P2196', (0x932C,), (0, 0, 0, 0)), 0x67B38: ('P014C P014D P015A P015B', (0x94AA, 0x94AB), (0, 0, 0, 0)),
        0x84AC2: ('P013F', (0xA526,), (0, 0, 0, 0))}
F = {int(f['entry'], 16): f for f in RW.FUN}


def values(e, g):
    """the numbers the gate and the functions it calls load from ROM"""
    fl, ints = {0.}, {0, 1, 2, 255}
    for x in {g, *(int(c, 16) for c in F[g]['callees'])}:
        for (a, z, k, _) in static_rom(x):
            v = e.rom[a:a + z]
            if z == 4:
                f = struct.unpack('>f', v)[0]
                if f == f and 1e-6 < abs(f) < 1e7: fl |= {f, f * 1.01, f * .99, f + 1, f - 1}
            else: ints |= {int.from_bytes(v, 'big'), min(65535, int.from_bytes(v, 'big') + 1)}
    return sorted(fl), sorted(ints | {65535})


def static_rom(x):
    import function_census as fc
    C = RW.C; st = fc.reg_states(C, x); out = set()
    for (pc, _), s in st.items():
        w = fc.u16(C, pc); m = (w >> 4) & 15; z = {0x6: {0: 1, 1: 2, 2: 4}, 0xF: {8: 4}}.get(w >> 12, {}).get(w & 15)
        v = fc.single(s[m]) if z else None
        if v is not None and 0xC0000 <= v < 0xE0000: out.add((v, z, 'R', pc))
    return out


def study(e, g, seed):
    codes, flags, regs = GATE[g]; c = e.c; r = random.Random(seed); start = bytes(c.ram); fl, ints = values(e, g); w = {}
    size = {a: z for x in (g, *(int(q, 16) for q in F[g]['callees'])) for a, z, k, _ in RW.static(x)[1]}
    SZ = [a for a in size if 0x4000 <= a < 0xBE00 and a not in flags]
    known = {a + i for a in size for i in range(size[a])} | set(flags)
    def run(ch, ans, n=4):
        ctypes.memmove(c.ram, start, 0xC000)
        for a in ASK: c.stub[a >> 1] = 2; c.stubv[a >> 1] = ans
        for i in range(n):
            for a, (z, v) in ch.items(): e.put(a, z, v)
            ctypes.memset(c.seen, 0, 0xC000); c.steps = 0
            c.gbr = GBR.get(g, c.gbr)
            if e.call(g, regs={4 + k: v for k, v in enumerate(regs)}): e.bad.clear(); return None
        return sum(e.b(f) == 1 for f in flags), c.steps, tuple(e.b(f) for f in flags)
    best = dict(BEGIN.get(g, {})); score = run(best, 1)
    if score is None: return codes, 'cannot run', None
    tries = 0
    while tries < 4000:
        tries += 1; run(best, 1); cells = [a for a in SZ if c.seen[a] & 1]
        odd = {}; i = 0; X = [a for a in range(0x9000, 0xAF00) if c.seen[a] & 1 and a not in known]      # cells reached through a pointer: size from the bytes read together
        while i < len(X):
            n = 1
            while i + n < len(X) and X[i + n] == X[i] + n and n < 4: n += 1
            z = 4 if n == 4 and X[i] % 4 == 0 else 2 if n >= 2 and X[i] % 2 == 0 else 1; odd[X[i]] = z; i += z
        a = r.choice(cells + list(odd)); z = size.get(a) or odd[a]; old = e.raw(a, z); v = struct.unpack('>I', struct.pack('>f', r.choice(fl)))[0] if z == 4 else r.choice(ints) & ((1 << 8 * z) - 1)
        n = dict(best); n[a] = (z, v); s = run(n, 1)
        if s and s[:2] >= score[:2]: best, score = n, s
        if score[0] == len(flags): break
    edges = []
    if score[0] == len(flags):
        for a, (z, v) in sorted(best.items()):
            lim = [struct.unpack('>f', struct.pack('>f', x))[0] for x in fl] if z == 4 else ints
            if z == 1: continue
            for x in lim:
                up, dn = (x + abs(x) * 1e-4 + 1e-6, x - abs(x) * 1e-4 - 1e-6) if z == 4 else (min(65535, x + 1), max(0, x - 1))
                t = [run({**best, a: (z, F32(q) if z == 4 else int(q))}, 1) for q in (dn, up)]
                if None not in t and (t[0][0] == len(flags)) != (t[1][0] == len(flags)): edges.append((f'{a:04X}', 'at least' if t[1][0] == len(flags) else 'at most', round(x, 4)))
    return codes, run(best, 1), run(best, 0), tries, edges, {f'{a:04X}': v for a, (z, v) in best.items()}


GBR = {}
F32 = lambda v: struct.unpack('>I', struct.pack('>f', v))[0]
# P0420: read from the listing 073B1C..073BCC: 600 s and 20 kg of air since the start, hot, converter hot and steady
BEGIN = {0x73A74: {0x67EA: (2, 600), 0x63D0: (4, F32(20000.)), 0x6350: (4, F32(85.)), 0x682C: (4, F32(20.)), 0xA484: (4, F32(900.)), 0x6B62: (1, 1), 0x9FA8: (2, 400), 0x67EC: (2, 30000), 0x984B: (1, 0), 0xAE0A: (1, 1)}}
if __name__ == '__main__':
    import which_code_hides_which as WH
    for g in GATE:
        b = WH.gbr_of(g)
        if b: GBR[g] = b & 0xFFFFFFFF
    car = W.Car('20.19e', 'cruise', force={0x6354: 90.}); car.drive(4000); e = car.e
    for k in range(0xBF00): e.c.flen[k] = 0
    keep = bytes(e.c.ram)
    bad = 0
    for g in GATE:
        for seed in range(4):
            ctypes.memmove(e.c.ram, keep, 0xC000); x = study(e, g, seed)
            if x[2] and x[1] and x[1][0] == len(GATE[g][1]): break
        ok = bool(x[2]) and x[1][0] == len(GATE[g][1]) and x[2][0] == 0; bad += not ok
        print(('PASS ' if ok else 'FAIL '), f'{g:06X} {x[0]}: flag {" ".join("%04X" % f for f in GATE[g][1])} = 1 with no code stored, 0 with one stored, all else equal (state found after {x[3]} tries)')
        if ok:
            for a, w, v in x[4]: print(f'        {a} {w} {v}')
            if '-v' in sys.argv: print('       ', x[5])
    a, b = (open('rom/AE5L600L 20g rev 20.19%s.bin' % k, 'rb').read() for k in 'eg')
    span = [(g, int(F[g].get('end', hex(g + 0x200)), 16)) for g in GATE] + [(0xC4740, 0xC4A00), (0xC4E80, 0xC53E0)]
    same = all(a[x:y] == b[x:y] for x, y in span); bad += not same
    print('PASS ' if same else 'FAIL ', 'gates and their limits are the same in 20.19e and 20.19g')
    print('ALL PASS 5' if not bad else f'{bad} FAIL'); sys.exit(bool(bad))
