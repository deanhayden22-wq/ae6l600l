#!/usr/bin/env python3
"""Plan row 755, item 955: does the page of results of items 900 to 954 say what the items say?

  Y1  every item named in the section exists, and is in 900..954      Y2  every number in a row stands in the text or trace of the item it names
  Y3  control: the same test with every item number moved on by one must fail      Y4  every address of the log groups K to N stands in the item it names, and every group fits one request
"""
import os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(H, '..', '..'); sys.path[:0] = [H]
import car_log_groups as G
OK = []; rd = lambda p: open(os.path.join(ROOT, p), encoding='utf-8').read(); NUM = re.compile(r'(?<![\w.])\d+(?:\.\d+)?')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


if __name__ == '__main__':
    C = rd('docs/corrections.md'); I = {int(m[1]): m[0] for m in re.finditer(r'^## (\d+)\. .*?(?=^## \d+\. |\Z)', C, re.M | re.S)}
    D = os.path.join(ROOT, 'disassembly', 'analysis')
    for f in os.listdir(D):
        if f.endswith('_trace.txt'):
            t = open(os.path.join(D, f), encoding='utf-8', errors='replace').read(); m = re.search(r'\bitem (9\d\d)\b', t[:600], re.I)
            if m and int(m[1]) in I: I[int(m[1])] += t
    page = rd('docs/findings-for-the-tune.md'); i = page.index('## What the logs of April'); sec = page[i:page.index('\n## ', i + 5)]
    rows = [l for l in sec.splitlines() if l.startswith('|') and re.search(r'\(9\d\d\)', l)]; named = {int(x) for l in rows for x in re.findall(r'\((9\d\d)\)', l)}
    say('Y1', named <= set(I) and max(named) < 955, f'{len(rows)} rows name {len(named)} items, all there')
    def missing(shift):
        o = []
        for l in rows:
            its = [int(x) + shift for x in re.findall(r'\((9\d\d)\)', l)]; txt = ' '.join(I.get(k, '') for k in its); have = set(NUM.findall(txt)) | {x.lstrip('+-') for x in re.findall(r'[+-]\d+(?:\.\d+)?', txt)}
            o += [(x, its) for x in NUM.findall(re.sub(r'\(9\d\d\)|P013F', '', l)) if x not in have]
        return o
    m = missing(0); n = sum(len(NUM.findall(re.sub(r'\(9\d\d\)|P013F', '', l))) for l in rows); say('Y2', not m, f'{n} numbers, not found in their item: {m or "none"}'); q = missing(1); say('Y3', len(q) > n * .3, f'control, item numbers moved on by one: {len(q)} of {n} not found')
    bad = []; big = []
    for g in G.G:
        b = sum(G.SIZE[c[1]] for c in g[3])
        if b > G.LIMIT - G.BASE: big.append((g[0], b))
        if g[0] in 'KLMN': bad += [(g[0], f'{c[0]:04X}') for c in g[3] if not any(f'{c[0]:04X}' in I.get(int(k), '') for k in re.findall(r'\d+', str(c[5])))]
    say('Y4', not bad and not big, f'groups K to N: addresses not in their item {bad or "none"}; groups too big for one request {big or "none"}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
