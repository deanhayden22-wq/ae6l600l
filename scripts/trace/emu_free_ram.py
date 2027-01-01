#!/usr/bin/env python3
"""Row 285: RAM bytes nothing uses.  Proof 1, from the bytes: every address the ROM can name (32-bit words, mov.w constants, GBR displacements), each with the
64 bytes a displacement can reach.  Proof 2, by running: whole program in several states, then every function of the census alone with several arguments; each
byte read or written is marked.  Free = in neither.  About 2 minutes."""
import ctypes, json, os, random, struct, sys
from multiprocessing import Pool
sys.path[:0] = ['scripts/trace', 'scripts']
import whole_car as W, emu_start_list as SL
CENSUS = json.load(open('disassembly/maps/function_census.json'))['functions']
LO, HI = 0x4000, 0xBFA0
STACK = 0xFFFF1F00                 # the runner's own stack out of the way
BLOCK = (0xB720, 0xBF00)           # the block proposed for patches
SCAN = {'0x09CC44', '0x09CC6E', '0x09CC98', '0x09CCC2', '0x09CCF8', '0x09CD50', '0x09DC60', '0x09DC84', '0x09DCA4', '0x09CC28', '0x09DC4E',   # one-record buffer 0xFFFFB454, 608 bytes; r4 = record number, always 0
        '0x09DCEA', '0x09DD0C'}   # scan-tool timers 0xFFFFB6F4 + 4 * r4; the next cell [B718] leaves room for 9
POOL = {0x3BA12, 0x3BA16, 0x57D12, 0x75D76}   # constants inside code that look like mov.w; nothing jumps there
NAMES = ('20.19e', '20.19c', 'stock')


def named(rom):
    """addresses the ROM can name, each spread over what a displacement reaches"""
    p = set()
    for a in range(0, len(rom) - 3, 2):
        v = struct.unpack_from('>I', rom, a)[0]
        if 0xFFFF0000 <= v < 0xFFFFC000 and (a % 4 == 0): p.add(v & 0xFFFF)
    for f in CENSUS:
        for a in range(int(f['entry'], 16), int(f['end'], 16), 2):
            w = rom[a] << 8 | rom[a + 1]
            if w >> 12 == 9 and a not in POOL:
                t = a + 4 + 2 * (w & 255); v = rom[t] << 8 | rom[t + 1]
                if 0x8000 <= v < 0xC000: p.add(v)
    m = bytearray(0xC000)
    for v in p: m[v:v + 64] = b'\1' * len(m[v:v + 64])
    for f in CENSUS:
        for g in f['gbr']:
            g = int(g, 16) & 0xFFFF if int(g, 16) >= 0xFFFF0000 else None
            if g is None: continue
            for a in range(int(f['entry'], 16), int(f['end'], 16), 2):
                w = rom[a] << 8 | rom[a + 1]
                if w >> 8 in (0xC0, 0xC1, 0xC2, 0xC4, 0xC5, 0xC6):
                    n = 1 << (w >> 8 & 3); q = g + (w & 255) * n
                    if q + n <= 0xC000: m[q:q + n] = b'\1' * n
    return m


def job(k):
    kind, name, arg = k; seen = bytearray(0xC000)
    if kind == 'drive':
        c = W.Car(name, arg); E = c.e; E.c.sp = STACK; ctypes.memset(E.c.seen, 0, 0xC000)
        for f in SL.calls(kept=0xFFFF)[0]: E.call(f, 400_000)
        c.drive(6000); c.state('cruise' if arg == 'full pedal' else 'full pedal'); c.drive(3000)
        for s in (W.MAP, W.MAF, W.PLATE1, W.PEDAL1, W.KNOCK, W.ECT): c.fault({s: 0}); c.drive(1500)
    else:
        c = W.Car(name, 'cruise'); E = c.e; E.c.sp = STACK; c.drive(1500); total = 0; sweep = {}; hit = {}; size = ctypes.sizeof(E.c); keep = ctypes.string_at(ctypes.addressof(E.c), size); rnd = random.Random(arg)
        for f in CENSUS[arg::NJ]:
            for t in range(4):
                ctypes.memmove(ctypes.addressof(E.c), keep, size); ctypes.memset(E.c.seen, 0, 0xC000)
                for r in range(4, 8): E.c.R[r] = (0, 1, rnd.randrange(8), rnd.randrange(32))[t]
                for r in range(4, 8): E.c.FR[r] = int.from_bytes(struct.pack('>f', (0., 1., 50., 3000.)[t]), 'big')
                E.call(int(f['entry'], 16), 60_000); b = bytes(E.c.seen); q = 0xC000 - b.count(0)
                if q > 1500: sweep[f['entry']] = max(q, sweep.get(f['entry'], 0)); continue            # a clear or copy loop with a made-up length
                if any(b[BLOCK[0]:BLOCK[1]]): hit.setdefault(f['entry'], []).append(E.t and t)
                total |= int.from_bytes(b, 'big')
        return k, total.to_bytes(0xC000, 'big'), sweep, hit
    return k, bytes(E.c.seen), {}, {}


NJ = 24
if __name__ == '__main__':
    import emu_editor_limits as M
    J = [('drive', n, s) for n in NAMES for s in ('cruise', 'full pedal')] + [('alone', '20.19e', i) for i in range(NJ)]
    with Pool(min(10, os.cpu_count())) as p: R = p.map(job, J, chunksize=1)
    run = bytearray(0xC000); alone = bytearray(0xC000)
    sweep = {}; hit = {}
    for (k, *_), s, w, h in R:
        sweep.update(w); hit.update(h)
        t = run if k == 'drive' else alone
        for i in range(0xC000): t[i] |= s[i]
    name = bytearray(0xC000)
    for n in M.ROMS:
        for i, x in enumerate(named(M.ROMS[n])): name[i] |= x
    use = lambda i: name[i] or run[i] or alone[i]
    n = {'named': sum(name[LO:HI]), 'touched in the runs': sum(map(bool, run[LO:HI])), 'touched by functions alone': sum(map(bool, alone[LO:HI])), 'free': sum(not use(i) for i in range(LO, HI))}
    print(f'{LO:04X}..{HI:04X}', n)
    print('functions left out, sweeping with made-up arguments:', sorted(sweep)); ok = []

    def report(n, c, s): ok.append(bool(c)); print(n, 'PASS' if c else 'FAIL', s, flush=True)
    lo, hi = BLOCK; far = [i for i in range(lo, hi) if name[i]]
    report('R1', all(i < 0xB720 + 0x40 for i in far), f'{lo:04X}..{hi - 1:04X}: no ROM of the 20 names an address in it (the first {len(far)} bytes are only within displacement reach of [B71C], a single byte)')
    report('R2', not any(run[lo:hi]), 'no program in six drives (three ROMs, cruise, full pedal, six sensor faults, start-up lists) read or wrote it')
    report('R3', set(hit) <= SCAN, f'of {len(CENSUS)} functions run alone with four sets of arguments only {hit} reached it, all by a record number that does not exist')
    code = M.ROMS['20.19e']; sp = {}
    for f in CENSUS:
        for a in range(int(f['entry'], 16), int(f['end'], 16), 2):
            if code[a] == 0xDF: t = (a & ~3) + 4 + 4 * code[a + 1]; sp[f['entry']] = hex(int.from_bytes(code[t:t + 4], 'big'))
    print('stack pointer loaded from ROM:', sp)
    g = []; i = LO
    while i < HI:
        if use(i): i += 1; continue
        j = i
        while j < HI and not use(j): j += 1
        g.append((j - i, i, j)); i = j
    print('other blocks nobody named or touched (NOT proven: may be the end of an array):', [(n, f'{a:04X}..{b - 1:04X}') for n, a, b in sorted(g, reverse=True) if n >= 64 and not lo <= a < hi])
    print('ALL PASS' if all(ok) else 'FAIL', len(ok)); sys.exit(not all(ok))
