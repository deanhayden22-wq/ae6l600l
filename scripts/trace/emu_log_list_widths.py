#!/usr/bin/env python3
"""Item 890 (plan row 690): do the log lists ask for the width the ECU stores?  The stores: disassembly/maps/ram_cell_forms.json (item 689).
   L1 logs/*.txt channel lists; L2 the groups and parked reads of scripts/trace/car_log_groups.py; L3 cells named with a type in docs/*.md and CLAUDE.md;
   L4 each width asked for twice in the same file is the same"""
import glob, json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path.insert(0, H)
import car_log_groups as G
FO = json.load(open(os.path.join(R, 'disassembly/maps/ram_cell_forms.json')))
W = {'f32': 4, 'long': 4, '4 bytes': 4, 'u16': 2, '2 bytes': 2, 'u16 pair': 2, 'u8': 1, 'u8 pair': 1}
WORD = {'f32': 4, 'float': 4, 'floats': 4, 'u32': 4, 'u16': 2, '16 bit': 2, 'u8': 1, 'byte': 1, 'bytes': 1}
SKIP = {'corrections.md', 'verification-status.md', 'analysis-plan.md'}                        # history and the generated register
CLEARED = {'4486': 2, '40A8': 1, '40AC': 1}                                                   # item 689


def width(a):
    return CLEARED.get(a) or W.get(FO.get(a, ['?'])[0])


def check(tag, what, rows):
    known = [(a, w, s) for a, w, s in rows if width(a)]; bad = [(a, w, width(a), s) for a, w, s in known if w != width(a)]
    print('FAIL ' if bad or not known else 'PASS ', f'{tag}  {what}: {len(rows)} entries, {len(rows) - len(known)} without a known store, {len(bad)} with a wrong width', bad[:8]); return not bad and bool(known)


if __name__ == '__main__':
    rows = []
    for p in sorted(glob.glob(os.path.join(R, 'logs', 'logcfg*.txt'))):
        for b in re.split(r'(?m)^\s*paramname', open(p, errors='replace').read())[1:]:
            b = '\n'.join(l for l in b.splitlines() if not l.lstrip().startswith(';')); m = re.search(r'paramid\s*=\s*0x(?:FF)?FF([0-9A-Fa-f]{4})\b', b)
            if m: rows.append((m[1].upper(), 4 if re.search(r'isfloat\s*=\s*1', b) else int((re.search(r'databits\s*=\s*(\d+)', b) or [0, 8])[1]) // 8, os.path.basename(p)))
    ok = check('L1', 'channel lists', rows)
    ok &= check('L2', 'car log groups and parked reads', [(f'{r[0]:04X}', G.SIZE[r[1]], k) for k, _, _, q in G.G for r in q] + [(f'{a:04X}', G.SIZE[t], 'parked') for w, a, t, *_ in G.PARKED])
    txt = []
    for p in sorted(glob.glob(os.path.join(R, 'docs', '*.md'))) + [os.path.join(R, 'CLAUDE.md')]:
        if os.path.basename(p) in SKIP: continue
        t = open(p, errors='replace').read(); s = os.path.basename(p)
        txt += [(m[2].upper(), WORD[m[1].lower()], s) for m in re.finditer(r'\b(f32|floats?|u32|u16|u8|bytes?) `?(?:0xFFFF|\[)([0-9A-F]{4})\b', t, re.I)]
        txt += [(m[1].upper(), WORD[m[2].lower()], s) for m in re.finditer(r'`0xFFFF([0-9A-F]{4})` \| (float|16 bit|byte|u16|u8|f32) \|', t)]
    ok &= check('L3', 'pages', txt)
    tw = {}
    for a, w, s in rows + txt: tw.setdefault((a, s), set()).add(w)
    b = [k for k, v in tw.items() if len(v) > 1]; print('FAIL ' if b else 'PASS ', f'L4  {len(tw)} cells, {len(b)} named with two widths on one page', b[:6])
    ok &= not b; n = len(rows) + len(txt); print(f'\n{n} entries.', 'ALL PASS' if ok else 'FAILED'); sys.exit(not ok)
