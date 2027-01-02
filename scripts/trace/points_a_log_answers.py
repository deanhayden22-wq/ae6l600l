#!/usr/bin/env python3
"""Plan row 1241, item 1241: which open points that need a log are answered by the channels of logs/logcfg.txt, and which need a group of docs/car-log-list.md?

    python3 scripts/trace/points_a_log_answers.py            counts        --list GROUP   prints the points of one group: next, group, none, words

  next   every RAM cell the point names is in logs/logcfg.txt      group   all are in logcfg.txt or in one of the groups of docs/car-log-list.md      none   at least one cell is in neither      words   it names no RAM cell
  P1  every one of the points of old_open_points.py --list log falls in one group      P2  control: an address that is in no file must come out as none
"""
import os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(H, '..', '..'); sys.path[:0] = [H]
import old_open_points as P


def cells(t): return {int(x, 16) for x in re.findall(r'0xFFFF([0-9A-Fa-f]{4})', t)} | {int(x, 16) for x in re.findall(r'\[([0-9A-F]{4})\]', t)}
def logged(t):
    s = set()
    for l in t.split('\n'):
        if not l.strip().startswith(';'): s |= {int(x, 16) for x in re.findall(r'(?i)0x(?:FF)?FF([0-9A-F]{4})\b', l)}
    return s
def kind(q, A, B): c = cells(q); return 'words' if not c else 'next' if c <= A else 'group' if c <= A | B else 'none'


if __name__ == '__main__':
    A = logged(open(os.path.join(ROOT, 'logs', 'logcfg.txt'), errors='replace').read()); B = cells(open(os.path.join(ROOT, 'docs', 'car-log-list.md'), encoding='utf-8').read()); L = P.groups()['log']; G = {k: [] for k in ('next', 'group', 'none', 'words')}
    for f, q, _ in L: G[kind(q, A, B)].append((f, q))
    if sys.argv[1:2] == ['--list']:
        for f, q in G[sys.argv[2]]: print(f'{f[:-10]}: {q}')
        sys.exit()
    print(f'     {len(A)} RAM cells in logcfg.txt, {len(B)} named in car-log-list.md'); print('     ' + ', '.join(f'{k}: {len(v)}' for k, v in G.items())); a = sum(map(len, G.values())) == len(L) > 0; b = kind('[0001]', A, B) == 'none' and len(A) > 10; print('P1', 'PASS' if a else 'FAIL', len(L), 'points'); print('P2', 'PASS' if b else 'FAIL', 'control'); print('ALL PASS 2' if a and b else 'FAIL 2'); sys.exit(not (a and b))
