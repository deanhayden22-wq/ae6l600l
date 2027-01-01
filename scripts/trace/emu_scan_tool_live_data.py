#!/usr/bin/env python3
"""Row 184: plays an OBD app against services 01 and 02 (0x0989A4, 0x098BC4) and checks the reply bytes."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_code_snapshot_values import *
OK.clear()
def ask(e, svc, *ids):
    """Runs the real handler with the bytes after the service number; returns the reply bytes, or how it was refused."""
    out, how = [], []
    def rd(m): [m.write(m.R[5] + i, 1, ids[i] if i < len(ids) else 0) for i in range(m.R[6] & 0xFFFF)]
    def wr(m): out.extend(m.read(m.R[5] + i, 1) for i in range(m.R[6] & 0xFFFF))
    for a in (0x317C, 0x3190, 0x98828): e.stub(a, r0=0)
    e.stub(0x9D052, fn=rd); e.stub(0x9CFEE, fn=wr)
    e.stub(0x98832, fn=lambda m: how.append('sent')); e.stub(0x9884E, fn=lambda m: how.append('silent'))
    e.call({1: 0x989A4, 2: 0x98BC4}[svc], regs={4: len(ids), 5: 0, 6: 0}, max_steps=10**8)
    return (bytes(out[:-8]).hex(' ') if how == ['sent'] else None), how
def masks(e, svc=1):
    s = []
    for b in range(0, 0xE0, 0x20):
        r = ask(e, svc, b, *([0] if svc == 2 else []))[0]
        if not r: continue
        v = int(''.join(r.split()[-4:]), 16); s += [b + 1 + i for i in range(32) if v >> (31 - i) & 1]
    return [x for x in s if x % 32]
def refused(r): return r == (None, ['silent'])
if __name__ == '__main__':
    e = mk(C); live(e); six = (0x0C, 0x0D, 0x0E, 0x10, 0x05, 0x0B)
    a, b = ask(e, 1, 0x0C)[0], ask(e, 1, *six)[0]
    report('L1', a == '41 0c 32 28' and b == '41 0c 32 28 0d 61 0e ab 10 22 b0 05 80 0b c8', f'one value: {a}; six in one request: {b}')
    r = [ask(e, 1, *six, 0x0F), ask(e, 1, 0, 0x0C), ask(e, 1, 0x5C), ask(e, 1, 0x80), ask(e, 1)]
    report('L2', all(map(refused, r)) and ask(e, 1, 0x5C, 0x0C)[0] == a, 'no answer at all: seven ids, a list request mixed with a value, an unknown id alone, no id; an unknown id next to a known one is left out')
    r = {}
    for n, R in BINS.items():
        e2 = mk(R); live(e2); m = masks(e2); t = [R[x] for x in range(0x9B99C, 0x9BD0C, 20)]; r[n] = len(m), [hex(x) for x in t if x not in m], [x for x in m if x not in t]
    report('L3', all(v == (42, ['0x53', '0x56'], []) for v in r.values()), f'values announced, values in the table that are never announced or answered, announced without an entry: {r}')
    r = [ask(e, 1, x) for x in (0x53, 0x56)]
    report('L4', all(map(refused, r)), 'ids 53 and 56 asked directly: no answer')
    c = Car(); c.start(); live(c.e); q = ask(c.e, 2, 0x0C, 0), ask(c.e, 2, 2, 0)[0]
    c.test('P0103', True); live(c.e, rpm=900.); f = ask(c.e, 2, 2, 0)[0], ask(c.e, 2, 0x0C, 0)[0], ask(c.e, 1, 0x0C)[0]
    report('L5', refused(q[0]) and q[1] == '42 02 00 00 00' and f == ('42 02 00 01 03', '42 0c 00 32 28', '41 0c 0e 10'), f'service 02 without a stored code: only id 02 answers, {q[1]}; after P0103 at 3210 rpm: {f[0]}, frozen rpm {f[1]}, live rpm {f[2]}')
    r = [ask(c.e, 2, 0x0C, 1), ask(c.e, 2, 0x0C)]
    report('L6', all(map(refused, r)), 'service 02 with frame 1, or without a frame number: no answer')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
