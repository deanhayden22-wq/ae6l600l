#!/usr/bin/env python3
"""Row 192: OBD service 06: which self-test results a scan tool can read, and what it shows for a test that has not run."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda R, a: int.from_bytes(R[a:a + 4], 'big')
def table(R):
    i, out = 0x9C8F4, {}
    while R[i] != 0xFF:
        t, L = g(R, i + 4), []
        while R[t] != 0xFF: L.append((R[t], R[t + 1], R[t + 2], *(g(R, t + k) for k in (4, 8, 12, 16, 20)))); t += 24
        out[R[i]] = L; i += 8
    return out
def new(R=C, mode=0):
    e = mk(R)
    for a in range(0x2000, 0xBF00, 4): e.write(A(a), 4, 0)
    e.write(A(0x36F4), 1, mode); return e
def ask(e, *ids):
    out, how = [], []
    def rd(m): [m.write(m.R[5] + i, 1, ids[i] if i < len(ids) else 0) for i in range(m.R[6] & 0xFFFF)]
    e.stub(0x98828, r0=0); e.stub(0x9D052, fn=rd)
    e.stub(0x9CFEE, fn=lambda m: out.extend(m.read(m.R[5] + i, 1) for i in range(m.R[6] & 0xFFFF)))
    e.stub(0x98832, fn=lambda m: how.append('sent')); e.stub(0x9884E, fn=lambda m: how.append('silent'))
    e.steps = 0; e.call(0x99130, regs={4: len(ids), 5: 0, 6: 0}, max_steps=10**7)
    return bytes(out[:-8]) if how == ['sent'] else None
def rows(r): r = r or b''; return [tuple(r[i:i + 9]) for i in range(1, len(r), 9)]
if __name__ == '__main__':
    TT = {n: table(R) for n, R in BINS.items()}; T = TT['20.19c']
    n = sum(map(len, T.values()))
    report('R1', all(t == T for t in TT.values()) and all(R[0x99130:0x994D8] == C[0x99130:0x994D8] and R[0xD88BE:0xD88E4] == C[0xD88BE:0xD88E4] for R in BINS.values()),
           f'{len(T)} test groups with {n} results; code, list and switches the same in stock, 20.19c and 20.19e')
    s = [i for i in range(256) if i % 32 and ask(new(), i) is not None]
    report('R2', set(s) == set(T), f'groups that get an answer: {" ".join(f"{i:02X}" for i in s)}; listed but silent: {" ".join(f"{i:02X}" for i in set(T) - set(s)) or "none"}')
    cnt = {m: {i: [r[1] for r in rows(ask(new(mode=v), i))] for i in s} for m, v in (('normal', 0), ('connector', 0xFF), ('SSM', 0xA5))}
    same = [f'{i:02X}' for i in s if len({tuple(c[i]) for c in cnt.values()}) > 1]
    report('R3', same, f'results shown in normal mode {sum(map(len, cnt["normal"].values()))}, with the test-mode connector {sum(map(len, cnt["connector"].values()))}, SSM setting {sum(map(len, cnt["SSM"].values()))}; groups that differ {same}')
    off = [(f'{i:02X}', f'{t:02X}') for i, L in T.items() for t, m, u, k, v, lo, hi, en in L if C[en] != 90]
    report('R4', True, f'switched off by a byte: {off}')
    bad = 0; num = 0
    for i in s:
        e = new(); L = [x for x in T[i] if x[1] & 1 and C[x[7]] == 90]
        for j, (t, m, u, k, v, lo, hi, en) in enumerate(L):
            for a, w in ((v, 1000 + j), (lo, 10 + j), (hi, 5000 + j)):
                if a > 0xFFFF0000: e.write(a, 2, w)
        q = lambda a: e.read(a, 2)
        num += len(L); bad += rows(ask(e, i)) != [(i, t, u, *(b for a in (v, lo, hi) for b in divmod(q(a), 256))) for t, m, u, k, v, lo, hi, en in L]
        for x in L: e.write(x[3], 1, 1)
        bad += any(r[3:] != (0,) * 6 for r in rows(ask(e, i)))
    report('R5', bad == 0, f'{num} results: answer = group, test, unit, value, lowest, highest; all three are 0 while the "no result yet" byte is not 0')
    def mis(run):
        e = new(); e.write(A(0xAF3B), 1, run)
        for k, w in enumerate((10, 1, 2, 3, 4)): e.write(A(0x9FBC + 2 * k), 2, w); e.write(A(0x2D90 + 16 * k), 2, 50 + w)
        e.call(0x79770); return {f'{i:02X}': [r[3] * 256 + r[4] for r in rows(ask(e, i)) if r[1] == 0x0C][0] for i in (0xA1, 0xA2, 0xA3, 0xA4, 0xA5)}
    a, b = mis(1), mis(0)
    report('R6', list(a.values()) == [10, 1, 2, 3, 4] and list(b.values()) == [60, 51, 52, 53, 54], f'misfires, test 0C: after 1 s of running the counts of this drive {a}; before that the kept ones of the last drive {b}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
