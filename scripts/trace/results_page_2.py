#!/usr/bin/env python3
"""Plan row 1226, item 1226: does the page of results of items 956 to 1225 say what the items say?

  Z1  every item named in the section exists      Z2  every number in a row stands in the text or trace of an item it names      Z3  control: the same test with every item number moved on by one must fail
"""
import os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.join(H, '..', '..'); OK = []; rd = lambda p: open(os.path.join(ROOT, p), encoding='utf-8', errors='replace').read(); NUM = re.compile(r'(?<![\w.])\d+(?:,\d{3})*(?:\.\d+)?'); IT = re.compile(r'\((9\d\d|1[012]\d\d)\)')


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t)


if __name__ == '__main__':
    I = {int(m[1]): m[0] for m in re.finditer(r'^## (\d+)\. .*?(?=^## \d+\. |\Z)', rd('docs/corrections.md'), re.M | re.S)}; D = os.path.join(ROOT, 'disassembly', 'analysis')
    for k in list(I):
        m = re.search(r'disassembly/analysis/(\w+_trace\.txt)', I[k])
        if k > 955 and m and os.path.exists(os.path.join(D, m[1])): I[k] += rd('disassembly/analysis/' + m[1])
    page = rd('docs/findings-for-the-tune.md'); i = page.index('## Knock and the rest, from items 956'); sec = page[i:page.index('\n## ', i + 5)]; rows = [l for l in sec.splitlines() if l.startswith('|') and IT.search(l)]; named = {int(x) for l in rows for x in IT.findall(l)}; say('Z1', named <= set(I), f'{len(rows)} rows name {len(named)} items')
    def missing(shift):
        o = []
        for l in rows:
            its = [int(x) + shift for x in IT.findall(l)]; have = set(NUM.findall(' '.join(I.get(k, '') for k in its)))
            o += [(x, its) for x in NUM.findall(re.sub(r'20\.1\d\w?|`[^`]*`', '', IT.sub('', l))) if x not in have]
        return o
    n = sum(len(NUM.findall(re.sub(r'20\.1\d\w?|`[^`]*`', '', IT.sub('', l)))) for l in rows); m = missing(0); say('Z2', not m, f'{n} numbers, not in their item: {m or "none"}'); q = missing(1); say('Z3', len(q) > n * .3, f'control: {len(q)} of {n} not found'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
