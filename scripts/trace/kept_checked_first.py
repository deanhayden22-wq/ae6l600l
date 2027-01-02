#!/usr/bin/env python3
"""Plan row 1816, item 1753: are the kept values tested at key-on before anything writes them again?  The start task runs for real from the kernel start 0x003324 to the return of the key-on check 0x04793C; every read and write of
0xFFFF2000..0xFFFF3FFF and every compare routine entered is noted in order.  Chip registers read 0; a wait loop gets its register turned round (as emu_startup_order.py)."""
import collections, json, os, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_startup_order as S, emu_editor_limits as M
VAL = {0xBE980: 2, 0xBE990: 4, 0xBDCB6: 8, 0xBDC6A: 8, 0xBDC0E: 2, 0xBDC3C: 4}; OK = []
K = lambda a: 0xFFFF2000 <= a < 0xFFFF4000


def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def start(rom, mem=None, pretend=False, bad=None):
    """mem: bytes of 0xFFFF2000..3FFF; pretend: the compare routines only note and answer 'good'.  Returns records {addr: (size, step)}, writes [(step, pc, addr, n)], the cold byte, memory"""
    e = S.SREmu(rom)
    for i, b in enumerate(mem or b''): e.write(0xFFFF2000 + i, 1, b)
    e.write(0xFFFF2000, 2, 0xAA55)
    if bad: e.write(bad, 2, 0x1234)
    e.set_sr(0xD0); e.R[15] = 0xFFFF12DC; e.R[4] = 0; e.pr = S.FAKE_PC; e.pc = 0x3324
    st = 0; recs = {}; wr = []; rc = collections.deque(maxlen=256); last = (0, 0, 0); w0 = e.write; inn = None; t0 = None
    def w(a, n, v):
        a &= 0xFFFFFFFF
        if K(a): wr.append((st, e.pc, a, n))
        return w0(a, n, v)
    e.write = w
    while True:
        pc = e.pc; st += 1
        if st > 4_000_000: raise RuntimeError(hex(pc))
        if pc == 0x4793C and inn is None: inn = e.pr; t0 = st
        elif pc == inn: break
        if pc == 0xBEAB8: e.pc = e.pr; continue
        if pc == 0x6BC4: e.R[0] = 2 if e.R[4] & 255 == 17 else 0; e.pc = e.pr; continue
        if pc in VAL:
            a = e.R[4] & 0xFFFFFFFF
            if K(a): recs.setdefault(a, (VAL[pc], st))
            if pretend: e.R[0] = 0; e.pc = e.pr; continue
        k = len(e.preads); e.step(); rc.append(pc)
        if len(e.preads) > k: last = (st, e.preads[-1][1], e.preads[-1][2]); del e.preads[:-1]
        if st % 512 == 0 and len(rc) == 256 and max(rc) - min(rc) <= 24 and st - last[0] < 16: m = (1 << 8 * last[2]) - 1; e.mmios[last[1]] = (e.mmios.get(last[1], 0) ^ m) & m; rc.clear()
    return recs, wr, e.read_u8(0xFFFF5B8D), t0, bytes(e.read_u8(0xFFFF2000 + i) for i in range(0x2000))


def early(r, w): return {a for a, (n, s) in r.items() for x in w if x[0] < s and x[2] < a + n and x[2] + x[3] > a}
def many(j): r, w, c, t0, _ = start(M.ROMS[j[0]], j[1].to_bytes(4, 'big') * 0x800, True); return {a: v[0] for a, v in r.items()}, sum(x[0] < t0 for x in w), early(r, w), {x[2] for x in w}
def one(j): return j[0], start(M.ROMS['20.19c'], *j[1:])[2]


if __name__ == '__main__':
    F = (0, 0x00FF00FF, 0x0A0A0A0A, 0x01FE01FE, 0x3F800000, 0xFF00FF00); rec = {}; h = lambda q: ', '.join(f'[{a & 0xFFFF:04X}]' for a in sorted(q))
    with Pool(6) as p:
        R = p.map(many, [(b, f) for b in ('20.19c', 'stock', '20.19e') for f in F], 1)
        for r, *_ in R: rec.update(r)
        say('K1', len(rec) > 1500 and not any(x[1] for x in R), f'{len(rec)} kept values are compared; from the kernel start to the check nothing writes to kept memory: {sum(x[1] for x in R)} writes in {len(R)} runs (3 bins, 6 memory fillings)')
        ea = set().union(*(x[2] for x in R)); allw = set().union(*(x[3] for x in R))
        say('K2', ea == {0xFFFF3D08, 0xFFFF3D18, 0xFFFF3694}, f'written inside the check before their own test: {h(ea)}: two cells of the memory test itself and the count of timer wake-ups; all writes in the check: {h(allw)}')
        m = bytearray(b'\1' * 0x2000); m[0x1244:0x1248] = b'\n' * 4; m[0x16BE:0x16C0] = b'\xaa\x55'  # state bytes of 0x02A7CC are 1 or 2 (item 277), [3244] as item 244, request word [36BE] at rest
        import emu_requested_torque as T
        e = T.machine(M.ROMS['20.19c']); [e.stub(x, r0=0) for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C)]
        for a, n in rec.items():
            o = a - 0xFFFF2000
            if n == 8: e.steps = 0; e.call(0xBDBCC, regs={4: a}, fregs={4: 0.}); m[o:o + 8] = bytes(e.read(a + k, 1) for k in range(8))
            else: m[o:o + n] = b'\0\xff' if n == 2 else b'\0\0\xff\xff'
        m = bytes(m); r, w, c, t0, _ = start(M.ROMS['20.19c'], m); t = [a for a in sorted(r) if a not in ea]; pick = t[::max(1, len(t) // 150)] + [0xFFFF36BE]
        B = p.map(one, [(a, m, False, a) for a in pick], 4); miss = [a for a, x in B if x != 1]
    say('K3', c == 0 and not miss, f'real compare routines, all values good: cold start {c}; one of them damaged beforehand, {len(pick)} values spread over the memory and the request word [36BE] tried one at a time: cold start in {len(pick) - len(miss)}')
    J = [q for q in json.load(open(os.path.join(H, '../../disassembly/maps/function_census.json')))['functions'] if int(q['entry'], 16) < 0x3324]
    lit = {int(a, 16) for q in J for a in q['ram'] if K(int(a, 16))}; say('K4', lit <= {0xFFFF3000}, f'the {len(J)} functions below the kernel start name one kept address only, [3000] (the loader of a flash tool, item 379)')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
