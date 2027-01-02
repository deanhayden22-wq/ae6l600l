#!/usr/bin/env python3
"""Find an address by words, or the meaning of an address.  Reads disassembly/maps/decoded_labels.json (about 18,000 labels).
   find_label.py fuel pump duty           RAM cells, routines and numbers whose name or comment holds all the words
   find_label.py --ram throttle sensor    only RAM cells (also --fn routines, --rom tables and numbers)
   find_label.py FFFF8354 0x0CC500        what is this address?
   find_label.py --log FFFF8354 FFFF9FBE  lines for logs/logcfg.txt, with the width the ECU stores (item 689)
Words also match inside names, and a few have a second word (wastegate also finds wg_).  Hits with all words in the name come first."""
import json, os, re, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
LAB = os.path.join(R, 'disassembly', 'maps', 'decoded_labels.json')
FORM = os.path.join(R, 'disassembly', 'maps', 'ram_cell_forms.json')
ADDR = re.compile(r'^(0x)?(FFFF)?([0-9A-Fa-f]{4,8})$')

ALSO = {'wastegate': 'wg_', 'thermostat': 'p0128', 'catalyst': 'p0420', 'ignition': 'timing', 'leak': 'evap', 'boost': 'manifold_pressure'}      # other words the names use


def labels():
    return json.load(open(LAB))['records']


def address(w):
    """number of an address as people write it: FFFF8354, 0xFFFF8354, 0x0CC500, CC500; None for a word"""
    m = ADDR.match(w)
    if not m or not (m[1] or m[2] or re.search(r'\d', w)): return None
    return (0xFFFF0000 if m[2] else 0) + int(m[3], 16)


def search(words, kinds=(), recs=None):
    w = [x.lower() for x in words]; out = []
    for r in recs or labels():
        if kinds and r['kind'] not in kinds: continue
        n, c = r['name'].lower(), r['comment'].lower()
        if all(x in n or x in c or ALSO.get(x, x) in n for x in w): out.append((-sum(x in n or ALSO.get(x, x) in n for x in w), len(n), r['address'], r))
    return [x[3] for x in sorted(out, key=lambda x: x[:3])]


def log_lines(r, forms):
    a = int(r['address'], 16) & 0xFFFF; f = forms.get(f'{a:04X}', ['?'])[0]
    t = {'f32': ['isfloat = 1'], 'long': ['isfloat = 1'], '4 bytes': ['isfloat = 1'], 'u16': ['databits = 16'], '2 bytes': ['databits = 16'], 'u16 pair': ['databits = 16'], 'u8': [], 'u8 pair': []}.get(f)
    if t is None: return [f'; {r["address"]} {r["name"]}: width not known, left out']
    note = '  (copied as four bytes: float or whole number)' if f in ('long', '4 bytes') else '  (kept value)' if 'pair' in f else ''
    if r['comment'][:2] in ('s8', 's1'): note += f'  (SIGNED: a logged number over {127 if "u8" in f else 32767} means that number less {256 if "u8" in f else 65536})'
    return [f'; {r["comment"][:110]}{note}', f'paramname = {r["name"][:24]}', f'paramid = 0xFF{a:04X}'] + t + ['scalingrpn = x', '']


if __name__ == '__main__':
    arg = sys.argv[1:]; words = [a for a in arg if a[:2] != '--']; recs = labels(); kinds = ()
    have = {r['kind'] for r in recs}
    if '--ram' in arg: kinds = ('ram',)
    if '--fn' in arg: kinds = ('function',)
    if '--rom' in arg: kinds = tuple(have - {'ram', 'function'})
    if not words: sys.exit(__doc__)
    nums = [address(w) for w in words]
    hits = [r for n in nums for r in recs if int(r['address'], 16) == n] if None not in nums else search(words, kinds, recs)
    if '--log' in arg:
        forms = json.load(open(FORM)); ram = [r for r in hits if r['kind'] == 'ram'][:20]
        print('\n'.join(x for r in ram for x in log_lines(r, forms)) or 'no RAM cell found')
    else:
        for r in hits[:30]: print(r['address'], r['name'], '|', r['comment'][:150])
        print(f'{len(hits)} found' + (', the first 30 shown' if len(hits) > 30 else ''))
    sys.exit(not hits)
