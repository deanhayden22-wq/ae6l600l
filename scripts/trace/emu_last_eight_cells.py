#!/usr/bin/env python3
"""Plan row 1256, item 1256: the eight RAM cells of the old open points that had no record.

  E1  [78A7] / [78A8]: 0x034DD6 run with [7448] / [7453] at 1 and at 0      E2  [94AD]: 0x0685C0 run with it at 0 and 1: which cells change      E3  [9680] / [9685] and the three kernel cells: where their addresses stand in the ROM (pointer tables and literals) against the traces that describe them
"""
import os, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import emu_editor_limits as M, log_replay as P
OK = []; ROM = M.ROMS['20.19c']


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


if __name__ == '__main__':
    r = {'RPM': 2000., 'MAF': 15., 'mrp': -5., 'ATM(psi)': 14.3, 'MPH': 30., 'Accelerator': 5., 'Throttle': 8., 'ECT': 185., 'IAT': 80., 'AFC': 0., 'AFL': 0.}; e = P.Replay('20.19c', r).e; t = []
    for gate, cell in ((0x7448, 0x78A7), (0x7453, 0x78A8)):
        for g in (1, 0):
            e.set({gate: g}); e.put(cell, 1, 5); o = []
            for _ in range(3): e.call(0x34DD6); o.append(e.b(cell))
            t.append((hex(cell), g, o))
        e.free(gate)
    say('E1', all(o == ([6, 7, 8] if g else [0, 0, 0]) for _, g, o in t), str(t))
    mem = lambda: [e.b(a) for a in range(0x9480, 0x9560)]; res = {}
    for g in (0, 1):
        for a, v in ((0x94AD, g),): e.put(a, 1, v)
        pt = struct.unpack('>27I', ROM[0x97590:0x97590 + 108]); cnt, tot, air = (p & 0xFFFF for p in (pt[20], pt[11], pt[13])); e.put(cnt, 2, 3); [e.put(a, 4, struct.unpack('>I', struct.pack('>f', 1.))[0]) for a in (tot, air)]; b = (e.b(cnt) * 256 + e.b(cnt + 1), e.f(tot), e.f(air)); e.call(0x685C0); res[g] = (b, (e.b(cnt) * 256 + e.b(cnt + 1), e.f(tot), e.f(air)))
    say('E2', res[0][1][0] == 3 and res[1][1][0] == 4, f'passes counted, sum, air sum ([{cnt:04X}] [{tot:04X}] [{air:04X}]): with 0 {res[0]}, with 1 {res[1]}'); w = {}
    for a in (0x9680, 0x9685, 0x1289, 0x1290, 0x1298):
        p = struct.pack('>HH', 0xFFFF, a); i = 0; w[a] = []
        while (i := ROM.find(p, i)) >= 0: w[a].append(hex(i)); i += 1
    say('E3', w[0x9680] == ['0x97928', '0x979c0'] and w[0x9685] == ['0x97964', '0x979c4'], '; '.join(f'[{a:04X}] {v or "only by offset from a neighbour"}' for a, v in w.items())); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
