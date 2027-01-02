#!/usr/bin/env python3
"""What is this label called today?  Old names come from disassembly/ghidra/RetireStaleLabels.java (address, retired name), today's names from
disassembly/maps/decoded_labels.json.
   old_name.py NAME [NAME ...]     address and today's name; part of a name is enough
   old_name.py --comments          label comments that still quote a retired name (exit 1 if there are any)
   old_name.py --comments --fix    write today's name into them
A retired name that some label carries today, or that belonged to two addresses with different names today, is left alone."""
import collections, json, os, re, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
LAB = os.path.join(R, 'disassembly', 'maps', 'decoded_labels.json')
TOK = re.compile(r'(?<![\w/.])[A-Za-z_][A-Za-z0-9_]{5,}(?![\w.]*\.(?:txt|py|md))')


def load():
    raw = open(LAB).read(); L = json.loads(raw); now = {int(r['address'], 16): r['name'] for r in L['records']}; old = collections.defaultdict(set)
    for a, n in re.findall(r'(0x[0-9A-Fa-f]+)L?"?\s*,\s*"(\w+)"', open(os.path.join(R, 'disassembly', 'ghidra', 'RetireStaleLabels.java')).read()):
        if int(a, 16) in now: old[n].add(int(a, 16))
    live = set(now.values())
    return raw, L, now, old, {n: now[min(a)] for n, a in old.items() if n not in live and len({now[x] for x in a}) == 1 and '_' in n}


def quoted(L, sure):
    return [(r, [t for t in dict.fromkeys(TOK.findall(r['comment'])) if t in sure]) for r in L['records'] if any(t in sure for t in TOK.findall(r['comment']))]


if __name__ == '__main__':
    raw, L, now, old, sure = load(); arg = [a for a in sys.argv[1:] if a[:2] != '--']
    if '--comments' in sys.argv:
        q = quoted(L, sure)
        for r, t in q[:None if '--fix' not in sys.argv else 0]: print(r['address'], r['name'], ':', ', '.join(f'{x} -> {sure[x]}' for x in t))
        if '--fix' in sys.argv:
            for r, _ in q: r['comment'] = TOK.sub(lambda m: sure.get(m[0], m[0]), r['comment'])
            open(LAB, 'w').write(json.dumps(L, indent=1 if raw.startswith('{\n "') else 2, ensure_ascii='\\u' in raw) + ('\n' if raw.endswith('\n') else ''))
            print(len(q), 'comments changed')
            sys.exit()
        print(len(q), 'comments quote a retired name'); sys.exit(bool(q))
    for n in arg:
        hit = sorted((a, o) for o, s in old.items() for a in s if n in o) + sorted((a, x) for a, x in now.items() if n in x)
        for a, o in hit[:40]: print(f'0x{a:08X}' if a > 0xFFFFFF else f'0x{a:06X}', o, '->' if now[a] != o else 'is', now[a] if now[a] != o else 'the name today')
        if not hit: print(n, 'not found')
