#!/usr/bin/env python3
"""Plan row 1264, item 1264: the RAM cells and functions that two lines of the night named differently: how many, between which lines, and the one pair that contradicts.

  C1  addresses with two new names, newest branch of each line (scripts/check_lines.py), by pair of lines      C2  [94B4]: 0x069B10 run with [950C] under, at and over [9510]; which cells its pointer table names
"""
import collections, json, os, struct, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import check_lines as K, emu_editor_limits as M, log_replay as P
OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def names(ref):
    o = json.loads(K.git('show', f'{ref}:disassembly/maps/decoded_labels.json')); o = o if isinstance(o, list) else next(v for v in o.values() if isinstance(v, list)); return {r['address'].upper(): r['name'] for r in o}


if __name__ == '__main__':
    L = K.newest(); base = names('origin/main'); D = [names(r) for r in L]; C = collections.Counter(); print('     lines: ' + ', '.join(L))
    for a in sorted(set().union(*D)):
        v = {i: d[a] for i, d in enumerate(D) if a in d and d[a] != base.get(a)}
        if len(set(v.values())) > 1: C[tuple(v)] += 1; print(f'     {a}: ' + ' | '.join(f'{i + 1} {n}' for i, n in v.items()))
    say('C1', True, f'{sum(C.values())} addresses; by lines (1 first run, 2 tandem, 3 lane3, 4 lane4): ' + (', '.join(f'{"+".join(str(i + 1) for i in k)}: {n}' for k, n in C.items()) or 'none'))
    r = {'RPM': 2000., 'MAF': 15., 'mrp': -5., 'ATM(psi)': 14.3, 'MPH': 30., 'Accelerator': 5., 'Throttle': 8., 'ECT': 185., 'IAT': 80., 'AFC': 0., 'AFL': 0.}; e = P.Replay('20.19c', r).e; R = M.ROMS['20.19c']; p = [struct.unpack('>I', R[0x97740 + o:0x97744 + o])[0] & 0xFFFF for o in (0, 52, 264, 268)]; f = lambda x: struct.unpack('>I', struct.pack('>f', x))[0]; o = []
    for x in (-.03, 0., .03): e.put(p[0], 1, 1); e.put(p[2], 4, f(x)); e.put(p[3], 4, f(0.)); e.put(p[1], 1, 7); e.call(0x69B10); o.append(e.b(p[1]))
    say('C2', p == [0x94B1, 0x94B4, 0x950C, 0x9510] and o == [1, 1, 0], f'0x069B10 compares [{p[2]:04X}] with [{p[3]:04X}] (copies of the fuel model values [76DC] and [76D8], item 445), no sensor: under, at, over = {o}'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
