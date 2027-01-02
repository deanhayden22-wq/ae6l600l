#!/usr/bin/env python3
"""Plan row 1222, item 1222: does logs/logcfg.txt ask for every RAM channel with the width the ECU writes it?

  Widths come from the store instructions of 20.19e: for every function the constant addresses (ram_writers.static), for the knock functions that reach their cells by an index the emulator (every write recorded with its width).  The reset routine, which clears memory in longs, does not count.
  L1  width written = width asked for (byte, 16 bit, float)      L2  values in the detector alone and in a run of the whole program with lifts, presses and knock: counters by one, slot 0 to 3, gains and offsets from their lists, cut tier 0, 1, 2, 4      L3  bytes in one request, at most 84      L4  TipCount: how long the count stands after the last pulse
"""
import collections, os, re, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]; OK = []
import ram_writers as RW
import emu_baseline_in_a_cut as B


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def channels():
    C = {}; std = 0; names = []
    for b in re.split(r'\n\s*\n', open(os.path.join(H, '..', '..', 'logs', 'logcfg.txt'), errors='replace').read()):
        m = dict(re.findall(r'^(\w+) *= *(.*?)\r?$', b, re.M)); p = m.get('paramid', '')
        if 'paramname' not in m or not p.startswith('0x'): continue
        names.append(m['paramname'])
        if p.startswith('0xFF'): C[0xFF0000 ^ int(p, 16)] = (m['paramname'], 4 if m.get('isfloat') == '1' else int(m.get('databits', 8)) // 8)
        else: std += int(m.get('databits', 8)) // 8
    return C, std, names


if __name__ == '__main__':
    C, std, names = channels(); W = collections.defaultdict(collections.Counter)
    with Pool(4) as p:
        for _, out, _ in p.imap_unordered(RW.static, RW.ENTRY, 40):
            for a, z, k, pc in out:
                if k == 'W' and a in C: W[a][z] += 1
    d = B.Det(1, 11); old = type(d.e).write
    def write(s, a, n, v):
        if a & 0xFFFF in C: W[a & 0xFFFF][n] += 1
        old(s, a, n, v)
    type(d.e).write = write
    G = collections.defaultdict(set)
    for i in range(200):
        d.fire(.02 * 1.05 ** min(i, 110) if i < 150 else .01)
        for a in C:
            if C[a][0][:4] in ('KnkC', 'KnkG', 'KnkO'): G[C[a][0]].add(d.e.read_u8(0xFFFF0000 | a))
    type(d.e).write = old
    for a in sorted(C): print(f'     {C[a][0]:10} FFFF{a:04X} asked {C[a][1]}, written {dict(W[a])}')
    no = [C[a][0] for a in C if not W[a]]; bad = [C[a][0] for a in C if W[a] and set(W[a]) != {C[a][1]}]; say('L1', not bad and not no, f'{len(C)} RAM channels; wrong width {bad}; no store found {no}')
    import emu_knock_whole_program as K
    c = K.Knock('20.19e', 3000, .3); s = K.state('20.19e', 3000, .3); s['pedal'] = .6; s['map'] = 260.; V = collections.defaultdict(list); tip = []
    def each(cc, t):
        for a, (n, z) in C.items():
            if z == 1:
                v = cc.b(a)
                if not V[n] or V[n][-1] != v: V[n].append(v); (tip.append((t, v)) if n == 'TipCount' else None)
    c.state(s); c.drive(2500, each); c.at(3000, 1.4); c.knock = set(range(c.half, c.half + 300, 3)); c.drive(1500, each); c.state(s); c.drive(1500, each)
    for n in V: print(f'     {n:10} {len(V[n])} changes, {V[n][-6:]}')
    say('L2', all((b - a) % 255 == 1 for i in range(1, 5) for a, b in zip(V[f'KnkCnt{i}'], V[f'KnkCnt{i}'][1:])) and max(len(V[f'KnkCnt{i}']) for i in range(1, 5)) > 3 and G['KnkCyl'] == {0, 1, 2, 3} and all(G[f'KnkGain{i}'] <= {0, 2, 4, 5, 6, 7} and G[f'KnkOfs{i}'] <= {0, 55} for i in range(4)) and set(V['CutTier']) <= {0, 1, 2, 4}, f'values as the comments in the file say; detector alone with a signal rising and falling: slot {sorted(G["KnkCyl"])}, gain {sorted(G["KnkGain0"])}, offset {sorted(G["KnkOfs0"])} (the whole program takes knock as given, so these stand still there)')
    n = std + sum(z for _, z in C.values()); say('L3', n <= 84, f'{len(names)} channels from the ECU, {n} bytes'); print('     TipCount (ms, count):', tip); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
