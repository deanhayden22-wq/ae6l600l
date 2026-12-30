#!/usr/bin/env python3
"""Row 207: what lost memory and "clear codes" write in the code memory; the overlay tool at 0x0BF6E4; small leftovers."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
def rig(fill=0):
    e = mk(C)
    for a in range(0x2000, 0xBF00, 4): e.write(A(a), 4, fill)
    for x in (0x317C, 0x3190): e.stub(x, r0=0)
    return e
def written(f):
    e = rig(0xA5A5A5A5); s = {}; o = e.write
    def wr(a, n, v):
        p = a & 0xFFFF
        if 0x2000 <= p < 0xBC00: s.update({p + i: v >> 8 * (n - 1 - i) & 255 for i in range(n)})
        return o(a, n, v)
    e.write = wr; e.steps = 0; e.call(f, max_steps=10**6); return s
def spans(L):
    r = []
    for a in sorted(L):
        if r and a - r[-1][1] <= 1: r[-1][1] = a
        else: r.append([a, a])
    return ' '.join(f'{a:04X}-{b:04X}' for a, b in r)
W = lambda s: int.from_bytes(s.encode(), 'big')
def tool(cmd, page=3, src=0x4000, val=0):
    e = rig(); io = {}; big = {}; rd, wr = e.read, e.write
    e.read = lambda a, n: io.get(a & 0xFFFF, 0) if (a & 0xFFFFF000) == 0xFFFFE000 else rd(a, n)
    def w(a, n, v):
        a &= 0xFFFFFFFF
        if (a & 0xFFFFF000) == 0xFFFFE000: io[a & 0xFFFF] = v & 0xFFFF
        elif 0xFFFB0000 <= a < 0xFFFF0000: big[a] = v
        else: wr(a, n, v)
    e.write = w
    for i in range(16): wr(A(src + 4 * i), 4, 0x1000 + i)
    wr(A(0xBFC0), 4, W(cmd)); wr(A(0xBFBC), 4, val if cmd == 'ESTR' else A(src)); wr(A(0xBFC4), 2, page); wr(A(0xBFC8), 4, 0x55)
    e.call(0xBF6E4); return e.read(A(0xBFC0), 4) == W('CRDY'), {hex(k): hex(v) for k, v in io.items()}, (hex(min(big)), len(big)) if big else None, hex(e.read(A(0xBFC8), 4))
if __name__ == '__main__':
    sp = ((0x9E754, 0x9EB42), (0xA6464, 0xA66CE), (0xBF6E4, 0xBF858), (0xBDAE8, 0xBDB30), (0x9ECD0, 0x9ED44))
    report('L1', all(R[a:b] == C[a:b] for R in BINS.values() for a, b in sp), f'{len(sp)} spans the same in the three bins')
    a, b = written(0x9E754), written(0x9E96C)
    lost, clear = spans(set(a) - set(b)), spans(set(b) - set(a) - set(range(0xA000, 0xBC00)))
    report('L2', lost == '36F4-36F5 3800-3835 3C70-3C7F' and not clear, f'kept bytes set by lost memory but left by "clear codes": {lost}; the other way round: {clear or "none"}; by both {len(set(a) & set(b))}')
    e = rig(); g = {}
    for f, cnt, tgt in ((0xA64C6, 0x3702, 0x75826), (0xA650E, 0x3704, 0x75846), (0xA6556, 0x36FA, 0x8C3D0), (0xA6626, 0x36FE, 0x7D3B8)):
        h = []
        for n, healed in ((79, 0), (80, 0), (0, 1)):
            e = rig(); hit = []; e.stub(tgt, fn=lambda m: hit.append(1)); e.stub(0xA115E, r0=healed); e.write(A(cnt), 1, n); e.steps = 0; e.call(f); h.append(len(hit))
        g[f'{cnt:04X}'] = h
    report('L3', all(v == [0, 1, 1] for v in g.values()), f'running conditions of a code forgotten at (79 other good drives, 80, code healed): {g}')
    r = {c: tool(c, val=0x003FC000 if c == 'ESTR' else 0) for c in ('TRNS', 'ESTR', 'EEND', 'RMOD', 'IMOD', 'CRDY')}
    lit = [k for k in (0xBF6E4, 0xBDAE8) if any(R.find(k.to_bytes(4, 'big')) >= 0 for R in BINS.values())]
    report('L4', all(v[0] for v in r.values()) and r['TRNS'][2] == ('0xfffbc000', 4096) and not lit, f'0x0BF6E4, command -> (ready again, chip registers, first address and number of longs copied, mode word): {r}; no pointer to it or to 0x0BDAE8 in any bin')
    def pair(x, y, s1, s2):
        e = rig(); [e.write(A(0x4000 + 2 * i), 2, v) for i, v in enumerate((x, y, s1, s2))]; e.call(0xBDAE8, regs={4: A(0x4000), 5: 0x1234}); return e.R[0] & 0xFFFFFFFF
    n = ~(0x11 + 0x22) & 0xFFFF; q = [pair(0x11, 0x22, n, 0), pair(0x11, 0x22, 0, n), pair(0x11, 0x22, 0, 0)]
    report('L5', q == [0x110022, 0x110022, 0x1234], f'0x0BDAE8, one of two check words right, the other right, both wrong: {[hex(x) for x in q]}')
    e = rig(); ev = []; e.stub(0xDCE4, fn=lambda m: ev.append(m.R[5])); done = [0]; e.stub(0x5AE18, fn=lambda m: m.R.__setitem__(0, done[0])); e.write(A(0x8E9A), 1, 5)
    for k in range(8):
        e.write(A(0x8E98), 1, int(k > 1)); done[0] = int(k > 5); e.write(A(0x8E9B), 1, 2 if k == 6 else 0); e.steps = 0; e.call(0x9ECD0)
    report('L6', ev == [5, 4], f'0x09ECD0: messages during one key-off {ev} (5 once at the start, 4 near the end); [AF3D] = {e.read(A(0xAF3D), 1)}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
