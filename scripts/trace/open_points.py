#!/usr/bin/env python3
"""Row 913: every sentence of docs/corrections.md that leaves something open, and what is known today about each address it names.

    python3 scripts/trace/open_points.py            counts, and the addresses with no meaning yet
    python3 scripts/trace/open_points.py --lines    every sentence, for reading
An address counts as answered when its label tells a meaning.  "Written by ..." alone is not a meaning; no label at all is worse."""
import collections, json, os, re, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'); rd = lambda p: open(os.path.join(R, p), encoding='utf-8').read()
K = re.compile(r'not established|not traced|not known|unknown|no writer|no reader|not decoded|not looked at|not settled|still open|not searched|not checked|not read\b|not found|not identified|not covered|remains open|left open|unread|not followed|not tested|unfound|unidentified', re.I)
DONE = re.compile(r'ANSWERS|CLOSES|SETTLES|ANSWERED|settled in item|~~')
AD = re.compile(r'0x0[0-9A-F]{5}\b|(?<![0-9A-F])\[[0-9A-F]{4}\]|0xFFFF[0-9A-F]{4}')


def sentences():
    p = re.split(r'\n(?=#{2,3} (\d+)\. )', rd('docs/corrections.md'))
    for i in range(1, len(p) - 1, 2):
        sec = False
        for b in re.split(r'\n(?=[*|#-]|\d\. |\n)', p[i + 1]):
            b = ' '.join(b.split())
            if b.startswith('##') and not re.match(r'#+ \d+\. ', b): sec = bool(K.search(b)); continue
            for s in re.split(r'(?<=[.;])\s+(?=[A-Z`*(\[])', b):
                if s and (sec or K.search(s)): yield int(p[i]), s


def main():
    lab = {}
    for r in json.loads(rd('disassembly/maps/decoded_labels.json'))['records']: lab[int(r['address'], 16)] = (r['name'], r['comment'])
    cen = {int(f['entry'], 16): f for f in json.loads(rd('disassembly/maps/function_census.json'))['functions']}
    L = list(sentences()); op = [(n, s) for n, s in L if not DONE.search(s)]; seen = collections.defaultdict(set)
    for n, s in op:
        for a in AD.findall(s): seen[0xFFFF0000 | int(a[1:5], 16) if a[0] == '[' else int(a, 16)].add(n)
    print(f'{len(L)} sentences leave something open; {len(L) - len(op)} say themselves which item answers them; {len(op)} left, in {len({n for n, _ in op})} items, naming {len(seen)} addresses')
    if '--lines' in sys.argv: [print(n, '|', s) for n, s in op]; return
    weak = []
    for a, it in sorted(seen.items()):
        nm, c = lab.get(a, ('', ''))
        if a >= 0xFFFF0000: bad = not c or re.match(r'(u8|u16|32 bit|s16|f32|16 bit|8 bit)?:? ?(worked out in the writer|no store|no writer)', c)
        elif a in cen: bad = cen[a]['analysed_pct'] < 90 or not c
        else: bad = False
        if bad: weak.append((a, nm, c, it))
    print(f'{len(seen) - len(weak)} of them have a meaning or a full trace today; {len(weak)} do not:')
    for a, nm, c, it in weak: print(f'  {a:08X}  items {sorted(it)}  {nm or "no label"}  {c[:150]}')


if __name__ == '__main__': main()
