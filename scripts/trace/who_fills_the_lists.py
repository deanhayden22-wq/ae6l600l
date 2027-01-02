#!/usr/bin/env python3
"""Plan row 928, item 1129: which function fills the cells that are reached only through the pointer lists at 0x097000 to 0x098400.

  who_fills_the_lists.py
A function gets the start of a list; the list holds RAM addresses.  So: who takes which list start (constants in the code), then each of those functions, with all it calls, run 240 times with
mixed memory (0, 1, random), writing down the function and the instruction that stores to a listed cell.  'sets to 0 only' = every value seen was 0 or the start value 1/0xFFFF."""
import bisect, collections, json, os, random, struct, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import what_every_byte_is as W, ram_writers as RW
TP, EM, C = RW.TP, RW.EM, W.C; LO, HI = 0x97000, 0x98400
FN = sorted((int(f['entry'], 16), int(f['end'], 16)) for f in W.FUN); FE = [a for a, _ in FN]


def owner(pc):
    i = bisect.bisect_right(FE, pc) - 1; return FE[i] if i >= 0 else 0


def cell(o):
    v = struct.unpack('>I', C[o:o + 4])[0]; return v & 0xFFFF if 0xFFFF2000 <= v < 0xFFFFC000 else None


def run(e):
    got = collections.defaultdict(lambda: collections.defaultdict(set))
    class P(TP.P):
        def write(s, a, n, v):
            a &= 0xFFFFFFFF
            if 0xFFFF2000 <= a < 0xFFFFBF00 and a < TP.STACK: got[a & 0xFFFF][s.pc].add(v & ((1 << 8 * n) - 1) if isinstance(v, int) else v)
            super().write(a, n, v)
    for seed in range(240):
        r = random.Random(seed * 7919 + e); m = P(C); k = seed % 4
        m.init[:] = bytes(len(m.init)) if k == 0 else b'\\x01' * len(m.init) if k == 1 else bytes(r.choice((0, 0, 1, 1, 255, r.randrange(256))) for _ in range(len(m.init)))
        m.out = {}; m.setup(seed, e)
        for i in range(4): m.R[4 + i] = r.choice((0, 0, 1, 1, 2, 3)); m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
        m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, e; n = 0
        try:
            while m.pc != EM.RETURN_MAGIC and n < 25000:
                n += 1
                if m.pc in TP.OKCHK or m.pc in TP.STUB0: m.R[0], m.pc = 0, m.pr; continue
                m.step()
        except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return e, {a: {pc: sorted(v)[:6] for pc, v in d.items()} for a, d in got.items()}


if __name__ == '__main__':
    U = collections.defaultdict(set)
    with get_context('fork').Pool(8) as p:
        for f, (_, _, _, r) in zip(W.FUN, p.imap(W.one, [int(f['entry'], 16) for f in W.FUN], 16)):
            for x in r:
                if LO <= x < HI and x % 4 == 0 and any(cell(x + 4 * i) is not None for i in range(4)): U[x].add(int(f['entry'], 16))
        for _ in range(2):      # a list of lists: who takes the outer one reaches the inner ones
            B = sorted(U)
            for o in range(B[0], HI, 4):
                v = struct.unpack('>I', C[o:o + 4])[0]
                if LO <= v < HI and v % 4 == 0 and not any(x <= o < y for x, y in FN): U[v] |= U[B[bisect.bisect_right(B, o) - 1]]
        B = sorted(U); cells = {}
        for o in range(B[0], HI, 4):
            a = cell(o)
            if a is not None and not any(x <= o < y for x, y in FN): cells.setdefault(a, set()).update(U[B[bisect.bisect_right(B, o) - 1]])
        import re
        ask = {int(m[1], 16): (m[2], m[3].split()) for m in re.finditer(r'^ +([0-9A-F]{4}) (\S+) +named ([0-9A-F ]+?) +also .*pointer at', open('disassembly/analysis/new_cell_names_trace.txt').read(), re.M)}      # the 324 cells of item 1117
        direct = collections.defaultdict(set)
        for e, out, _ in p.imap_unordered(RW.static, RW.ENTRY, 20):
            for a, z, k, pc in out:
                if k == 'W' and a in ask: direct[a].add((e, pc))
        cells = {a: cells.get(a, set()) for a in ask}; jobs = sorted({e for v in cells.values() for e in v}); G = dict(p.imap_unordered(run, jobs, 1))
    full = zero = none = 0; print('%d list starts, %d functions take one, %d cells asked' % (len(B), len(jobs), len(cells)))
    print('cell  name | filled by function @ instruction (values seen)')
    for a in sorted(cells):
        w = collections.defaultdict(set); pc1 = {}
        for e in cells[a]:
            for pc, v in G[e].get(a, {}).items():
                f = e if 0xBD000 <= pc < 0xC0000 else owner(pc); w[f] |= set(v); pc1.setdefault(f, pc)      # a shared store helper: name the caller
        live = {f for f, v in w.items() if v - {0, 1, 255, 65535}} or {f for f, v in w.items() if v - {0}}
        for e, pc in direct[a]:
            if '%05X' % e not in ask[a][1]: live.add(e); pc1.setdefault(e, pc)
        for f in list(live):
            if '%05X' % f in ask[a][1] and len(live) > 1: live.discard(f)
        full += bool(live); zero += bool(w) and not live; none += not w
        print('  %04X %-44s %s' % (a, ask[a][0][:44], ', '.join('%06X @ %06X' % (f, pc1[f]) for f in sorted(live)) if live else 'only set to 0, by ' + ', '.join('%06X' % f for f in sorted(w)) if w else 'no store seen'))
    print('filled: %d   only set to 0: %d   no store seen: %d' % (full, zero, none))
