#!/usr/bin/env python3
"""Row 911: lines on the pages and label comments that cite an item which a LATER item corrects, without citing the later one.  A reading list, not a verdict: most such lines quote a part that still holds.

    python3 scripts/trace/stale_quotes.py            counts, and the pairs
    python3 scripts/trace/stale_quotes.py --lines    every line to read
A correction is read from the heading of an item ("CORRECTS item N", "REPLACES ...") or from a sentence of its text ("Correction of item N", "item N was wrong")."""
import collections, glob, json, os, re, sys
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'); rd = lambda p: open(os.path.join(R, p), encoding='utf-8').read()
SKIP = ('corrections.md', 'analysis-plan.md', 'verification-status.md')


def items():
    p = re.split(r'\n(?=#{2,3} (\d+)\. )', rd('docs/corrections.md')); return {int(p[i]): p[i + 1] for i in range(1, len(p) - 1, 2)}


def corrected(It):
    c = collections.defaultdict(set)
    for n, b in It.items():
        head, _, body = b.partition('\n')
        for m in re.finditer(r'(?:CORRECTS?|RETRACTS?|REPLACES|WITHDRAWS)([^;—*]*)', head):
            for x in re.findall(r'(?:items?|and|,)\s*(\d{1,4})', m[1]): c[int(x)].add(n)
        for z in re.split(r'(?<=[.;])\s|\n', body):
            for m in re.finditer(r'(?:[Cc]orrect(?:s|ion of|ed:?) items?|CORRECTS(?: the \w+ in)? items?) (\d+)(?:,? and (\d+))?|[Ii]tem (\d+)(?:\'s [^.]*?)? (?:was|is) wrong', z):
                for x in m.groups():
                    if x: c[int(x)].add(n)
    return {x: sorted(n for n in v if n > x) for x, v in c.items() if x in It and any(n > x for n in v)}


def pages(C):
    for f in ['CLAUDE.md'] + sorted('docs/' + os.path.basename(f) for f in glob.glob(R + '/docs/*.md') if os.path.basename(f) not in SKIP):
        L = rd(f).split('\n')
        for i, l in enumerate(L, 1):
            near = ' '.join(L[max(0, i - 3):i + 3])
            for x in {int(v) for m in re.finditer(r'items?\s+(?:\d+(?:,\s*|\s+and\s+|/)?)+|\(\d{2,4}(?:,\s*\d{2,4})*\)', l) for v in re.findall(r'\d+', m[0])} & C.keys():
                miss = [n for n in C[x] if not re.search(r'\b%d\b' % n, near)]
                if miss: yield f, i, x, miss, l


def labels(C, It):
    """a label whose newest item is corrected by an item that speaks about the same address"""
    for r in json.loads(rd('disassembly/maps/decoded_labels.json'))['records']:
        ids = [int(v) for v in re.findall(r'item (\d+)', r['comment'])]; a = r['address'].upper().replace('0X', '').lstrip('0')
        for m in C.get(max(ids), []) if ids else []:
            if m not in ids and re.search((r'\[%s\]' % a[-4:] if a.startswith('FFFF') else r'0x0*' + a) + r'|0x' + a, It[m], re.I): yield r['address'], r['name'], max(ids), m


if __name__ == '__main__':
    It = items(); C = corrected(It); P = list(pages(C)); B = list(labels(C, It)); print(f'{len(It)} items, {len(C)} of them corrected by a later one')
    print(f'{len(P)} lines on the pages cite such an item without the later one:', dict(collections.Counter(p[0].replace("docs/", "") for p in P).most_common(8))); print(f'{len(B)} labels rest on such an item, where the later one names the same address:')
    for b in B: print('  ', *b[:2], f'(item {b[2]}, corrected by {b[3]})')
    if '--lines' in sys.argv:
        for f, i, x, m, l in P: print(f'{f}:{i} item {x}, later {m} | {l.strip()[:200]}')
