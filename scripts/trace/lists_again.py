#!/usr/bin/env python3
"""Plan row 943, item 1143: the cells of item 1129 with no store seen, asked again with the callers of their routines and with the chip and code checks answering both ways.

    python3 scripts/trace/lists_again.py                    quick: the 33 stores that were found, and the count of the rest
    python3 scripts/trace/lists_again.py --search   the whole search (about 25 minutes on a busy machine)"""
import collections, json, os, random, re, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H]
import who_fills_the_lists as Q
W, TP, EM, C = Q.W, Q.TP, Q.EM, Q.C; SEEDS = 480
T = open('disassembly/analysis/who_fills_the_lists_trace.txt').read()
ASK = {int(m[1], 16): m[2] for m in re.finditer(r'^ +([0-9A-F]{4}) (\S+) +no store seen', T, re.M)}
ASK = {a: n for a, n in ASK.items() if not (0x2398 <= a <= 0x2472)}                        # the front sensor test results: item 1137

FOUND = {0x2ED0: 0x83A78, 0x8ED2: 0x5C0C0, 0x8ED3: 0x5C0C0, 0x953F: 0x67A00, 0x97F3: 0x72F5E, 0x97F4: 0x72F5E, 0x97F6: 0x72F5E, 0x97F7: 0x72F5E, 0x97FA: 0x72F5E, 0x97FB: 0x72F5E, 0x97FC: 0x72F5E, 0x97FD: 0x72F5E, 0x97FF: 0x72F5E, 0x9800: 0x72F5E, 0x9801: 0x72F5E, 0xA51C: 0x84438, 0xA828: 0x8C3F4, 0xA839: 0x8C3F4, 0xAF53: 0xA1200, 0xAFEC: 0x98E24, 0xB030: 0x98832, 0xB038: 0x98832, 0xB040: 0x9884E, 0xB048: 0x98940, 0xB04A: 0x9894A, 0xB04B: 0x9895A, 0xB04D: 0x98950, 0xB04F: 0x98982, 0xB20C: 0x991C4, 0xB290: 0x996BA, 0xB298: 0x9985A, 0xB2EC: 0x9A106, 0xB448: 0x9A500}                       # cell: routine that stores it, from --search


def run(job):
    e, want = job; got = collections.defaultdict(lambda: collections.defaultdict(set))
    class P(TP.P):
        def write(s, a, n, v):
            a &= 0xFFFFFFFF
            if a < TP.STACK and a >= 0xFFFF2000:
                for k in range(0, n, 1):
                    if (a + k) & 0xFFFF in want: got[(a + k) & 0xFFFF][s.pc].add(v & ((1 << 8 * n) - 1) if isinstance(v, int) else v); break
            super().write(a, n, v)
    for seed in range(SEEDS):
        r = random.Random(seed * 7919 + e); m = P(C); k = seed % 4
        m.init[:] = bytes(len(m.init)) if k == 0 else b'\x01' * len(m.init) if k == 1 else bytes(r.choice((0, 0, 1, 1, 255, r.randrange(256))) for _ in range(len(m.init)))
        m.out = {}; m.setup(seed, e); ans = (seed // 4) % 3
        for i in range(4): m.R[4 + i] = r.choice((0, 0, 1, 1, 2, 3, r.randrange(256))); m.FR[4 + i] = TP.T.f2b(2.0 ** r.randint(-3, 11) * 1.0001)
        m.R[15], m.pr, m.pc = EM.STACK_TOP, EM.RETURN_MAGIC, e; n = 0
        try:
            while m.pc != EM.RETURN_MAGIC and n < 30000:
                n += 1
                if m.pc in TP.STUB0: m.R[0], m.pc = 0, m.pr; continue
                if m.pc in TP.OKCHK and ans: m.R[0], m.pc = ans - 1, m.pr; continue         # 0 = fine, 1 = not; every third run uses the real check
                m.step()
        except (EM.EmuError, ZeroDivisionError, OverflowError, ValueError): pass
    return e, {a: {pc: sorted(v)[:8] for pc, v in d.items()} for a, d in got.items()}


if __name__ == '__main__':
    F = {int(f['entry'], 16): f for f in W.FUN}; L = {r['address']: r for r in json.load(open('disassembly/maps/decoded_labels.json'))['records']}
    num = lambda v: int(v, 16) if isinstance(v, str) else v
    call = {e: {num(x) for x in f['callers'] if isinstance(x, (str, int))} for e, f in F.items()}
    todo = collections.defaultdict(set)
    for a in ASK:
        s = {int(x, 16) for x in re.findall(r'0x0([0-9A-F]{5})', L[f'0xFFFF{a:04X}']['comment'].split('read by')[0])} & set(F); seen = set(s)
        for _ in range(3): s = {c for x in s for c in call.get(x, ()) if c in F} - seen; seen |= s
        for x in list(seen)[:60]: todo[x].add(a)
    if '--search' not in sys.argv:
        todo = collections.defaultdict(set)
        for a, x in FOUND.items(): todo[x].add(a)
    print(len(ASK), 'cells,', len(todo), 'routines run', SEEDS, 'times each')
    G = collections.defaultdict(lambda: collections.defaultdict(set))
    with get_context('fork').Pool(4) as p:
        for e, d in p.imap_unordered(run, todo.items(), 1):
            for a, q in d.items():
                for pc, v in q.items(): G[a][pc] |= set(v)
    full = zero = none = 0; print('cell name | instruction (function) values seen')
    for a in sorted(ASK if '--search' in sys.argv else FOUND):
        g = G.get(a, {}); live = {pc: v for pc, v in g.items() if v - {0}}; full += bool(live); zero += bool(g) and not live; none += not g
        print(f'  {a:04X} {ASK[a]:42s}', ', '.join(f'{pc:06X} ({Q.owner(pc):06X}) {sorted(v)[:3]}' for pc, v in sorted((live or g).items())[:4]) or 'no store seen')
    print(f'filled: {full}   only set to 0: {zero}   no store seen: {none}' + ('' if '--search' in sys.argv else f'   not shown: {len(ASK) - len(FOUND)} cells for which --search found no store of a value'))
    sys.exit('--search' not in sys.argv and full != len(FOUND))
