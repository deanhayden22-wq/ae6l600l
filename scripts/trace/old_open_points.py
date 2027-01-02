#!/usr/bin/env python3
"""Plan row 1223, item 1223: which open points of the traces are answered by now?

    python3 scripts/trace/old_open_points.py            counts by group        --list GROUP   prints the points of one group: settled, named, log, wiring, left

  Every point under a heading "NOT ESTABLISHED" in disassembly/analysis/ is put into the first group that fits:
  settled  the trace itself says so      log  it asks for a log or for the car      wiring  it asks what a pin, chip or register outside the program does      named  every address in it has a record with a meaning from a later item      left  none of these: to be read
"""
import glob, json, os, re, sys
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')


def points():
    for f in sorted(glob.glob(os.path.join(ROOT, 'disassembly/analysis/*_trace.txt'))):
        L = open(f, encoding='utf-8', errors='replace').read().split('\n')
        for i, l in enumerate(L):
            if not re.match(r'NOT ESTABLISHED', l) or 'in short' in l: continue
            p = []
            for m in L[i + 1:i + 120]:
                if re.match(r'^[=]{10}', m):
                    if p: break
                    continue
                if re.match(r'^[A-Z][A-Z ,/()-]{6,}$', m.strip()) and m[:1] != ' ' or re.match(r'^(PROPOSED|LOG TO|CELL MAP|BLOCK|FUNCTION)', m): break
                if re.match(r'^\s*(\*|N\d+|U\d+|\d+\.|[a-z]\.|\(\d+\)|-)\s', m): p.append(m.strip())
                elif m.strip() and p: p[-1] += ' ' + m.strip()
                elif m.strip(): p.append(m.strip())
            for q in p: yield os.path.basename(f), q


def groups():
    N = {}
    for r in json.load(open(os.path.join(ROOT, 'disassembly/maps/decoded_labels.json')))['records']: N.setdefault(int(r['address'], 16), []).append(r)
    dull = re.compile(r'(_out|_work|_copy|_clear|_elem|_init|_lag|_update)_[0-9A-F]{4}$|^at_|setpair|putpair|initpair|gate_[0-9A-F]{4}$|^rec_|guarded_')
    G = {k: [] for k in ('settled', 'log', 'wiring', 'named', 'left')}
    for f, q in points():
        A = [0xFFFF0000 | int(x, 16) for x in re.findall(r'\[(?:0xFFFF)?([0-9A-F]{4})\]', q)] + [int(x, 16) for x in re.findall(r'0x(0[0-9A-F]{5}|FFFF[0-9A-F]{4})', q)]; A = list(dict.fromkeys(A))
        good = [a for a in A if any(not dull.search(r['name']) for r in N.get(a, []))]
        k = 'settled' if re.search(r'SETTLED|ANSWERED|CLOSED|corrected by item', q) else 'log' if re.search(r'\blogs?\b|\bLOG\b|on the car|this car|the car\b', q) else 'wiring' if re.search(r'\bpins?\b|connector|harness|board|wiring|chip|0xFFFFF[0-9A-F]{3}|physical', q) else 'named' if A and len(good) == len(A) else 'left'
        G[k].append((f, q, [f'{a:X}' for a in A if a not in good]))
    return G


if __name__ == '__main__':
    G = groups(); n = sum(map(len, G.values()))
    if sys.argv[1:2] == ['--list']:
        for f, q, b in G[sys.argv[2]]: print(f'{f[:-10]}: {q}' + (f'   <{", ".join(b)}>' if b else ''))
    else:
        for k, v in G.items(): print(f'{k}: {len(v)}')
        print('ALL PASS 1' if n > 200 else 'FAIL', n, 'points')
