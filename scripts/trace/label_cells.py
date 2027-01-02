#!/usr/bin/env python3
"""Does a function touch the cells and tables its label names? (plan row 901)

    python3 scripts/trace/label_cells.py            # the counts
    python3 scripts/trace/label_cells.py --list     # also every name that is not touched

For each function record of decoded_labels.json every `[XXXX]` and every 0x address in the comment is looked up in the function:
  own      an address the code forms (literal, displacement, GBR; ram_writers.static) or any literal in its pool
  near     within 64 bytes of a literal it loads (a block it walks through)
  list     in a ROM list of pointers the function, or its caller, loads (the code reads its cells through it)
  callee   the same for a function it calls, down to three calls deep
  caller   a cell or literal of a function that calls it (an argument)
  NONE     nowhere: a line to read.  The comment may speak of another function on purpose ("read by 0x...").
"""
import argparse, collections, json, os, re, struct, sys
from multiprocessing import Pool
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(R_, 'scripts', 'trace'), os.path.join(R_, 'scripts'), os.path.join(R_, 'scripts', 'mapping')]
import ram_writers as W             # noqa: E402
import function_census as fc        # noqa: E402

FUN = {int(f['entry'], 16): f for f in W.FUN}


def own(e):
    """(addresses the code forms, literals in its pool, calls)"""
    _, out, args = W.static(e)
    ad = {0xFFFF0000 + a for a, *_ in out}
    f = FUN[e]
    lit = {int(x, 16) for k in ('ram', 'periph', 'descriptors', 'cal', 'gbr') for x in f[k] if x}
    st = fc.reg_states(W.C, e)
    for (pc, _) in st:
        w = fc.u16(W.C, pc)
        if w >> 12 == 0xD: lit.add(fc.u32(W.C, (pc & ~3) + 4 + (w & 255) * 4)); lit.add((pc & ~3) + 4 + (w & 255) * 4)
        if w >> 12 == 0x9:
            v = fc.u16(W.C, pc + 4 + (w & 255) * 2); lit.add(0xFFFF0000 + v if v & 0x8000 else v)
        if w >> 8 == 0xC7: lit.add((pc & ~3) + 4 + (w & 255) * 4)
    to = {a[1] for a in args if a[0] == 'to' and a[1]} | {int(x, 16) for x in f['callees']}
    a4 = {a[1] for a in args if a[0] in (4, 5, 6, 7)}
    return e, ad | a4, lit, to, {pc for pc, _ in st}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--list', action='store_true'); ap.add_argument('--control', type=int, default=0)
    a = ap.parse_args()
    with Pool(4) as p: D = {e: (ad, lit, to, pcs) for e, ad, lit, to, pcs in p.map(own, sorted(FUN), chunksize=40)}
    callers = collections.defaultdict(set)
    for e, d in D.items():
        for t in d[2]: callers[t].add(e)

    def near(e, x): return any(-64 <= x - q <= 128 for q in D[e][0] | D[e][1] if q >= 0xFFFF0000 or 0xA0000 <= q < 0x100000)

    def lists(e):       # RAM addresses in the ROM lists of pointers the function (or its caller) is given
        if e not in L:
            L[e] = set()
            for q in D[e][0] | D[e][1]:
                if 0x50000 <= q < 0xA0000 and q % 4 == 0:
                    for i in range(80):
                        v = fc.u32(W.C, q + 4 * i)
                        if v >= 0xFFFF0000 or 0xC0000 <= v < 0xE0000: L[e].add(v)
                        elif i and not (0x50000 <= v < 0xF0000): break
        return L[e]
    L = {}

    def where(e, x):
        if x in D[e][0] or x in D[e][1] or x in D[e][2] or x in D[e][3]: return 'own'
        if near(e, x): return 'near'
        if x in lists(e): return 'list'
        seen, lev = {e}, {e}
        for _ in range(3):
            lev = {t for q in lev for t in D[q][2] if t in D} - seen; seen |= lev
            if any(x in D[t][0] or x in D[t][1] or x in D[t][2] for t in lev) or any(near(t, x) for t in lev): return 'callee'
        if x in callers[e] or any(x in D[c][0] or x in D[c][1] or x in D[c][2] or near(c, x) for c in callers[e]): return 'caller'
        if any(x in lists(c) for c in callers[e]): return 'list'
        return 'NONE'
    rec = [r for r in json.load(open(os.path.join(R_, 'disassembly/maps/decoded_labels.json')))['records'] if r['kind'] == 'function']
    cnt, bad = collections.Counter(), []
    for i, r in enumerate(rec):
        e = int(r['address'], 16)
        if e not in D: cnt['function not in the census'] += 1; continue
        c = rec[(i + a.control) % len(rec)]['comment'] if a.control else r['comment']
        c2 = re.sub(r'(?i)(read|used|called|written|caller|reached|entered|from|runs in|see)[^.;()]*?by [^.;]*', '', c)
        xs = {0xFFFF0000 + int(m, 16) for m in re.findall(r'\[([2-9A-F][0-9A-F]{3})\]', c2)} | {int(m, 16) for m in re.findall(r'0x(0[0-9A-F]{5}|FFFF[0-9A-F]{4})\b', c2)}
        for x in xs:
            w = where(e, x); cnt[w] += 1
            if w == 'NONE': bad.append((r, x))
    print('%d function labels; names in their comments: %s' % (len(rec), dict(cnt)))
    if a.list:
        for r, x in bad: print('  %s %-38s %08X | %s' % (r['address'], r['name'][:38], x, r['comment'][:260]))


if __name__ == '__main__': main()
