#!/usr/bin/env python3
"""Plan row 1823: the 13 "over / under" statements that items 1146 and 1160 did not reach.  There the cell was held at a value next to the number, but in these functions the cell comes
as a pointer from the caller or is worked out before the compare.

Here the CALLER runs, every RAM byte holds its own random value, and the branches inside the function are steered to the number.  At the compare the other side is looked up among
everything read or written so far: which cell held exactly that value?  The side is read from the compare itself.  The number is replaced by a marker, so it cannot be mistaken.

    python3 scripts/trace/constants_sides_last.py            the 13
    python3 scripts/trace/constants_sides_last.py LIST       the statements of a list written by constants_sides.py / constants_sides_steered.py"""
import collections, json, os, random, struct, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..')]
import constants_sides as C, constants_sides_steered as S                                    # noqa: E402
E = C.E; IMG = S.IMG
LAST = '0D9FB4 0CBC36 0CBF00 0CBF04 0CBF08 0CBF74 0CBF78 0CBFA0 0CBFA4 0CBBFD 0C0356 0C30A0 0D6236'.split()
F = {int(f['entry'], 16): f for f in json.load(open('disassembly/maps/function_census.json'))['functions']}


class Trace(S.Steer):
    def execute(self, w, pc, slot):
        if self.there and w >> 8 in (0x89, 0x8B, 0x8D, 0x8F) and pc in self.succ and self.rng.random() < .4: self.T ^= 1       # past the number: try both ways, the second compare may be further on
        elif not self.there and w >> 8 in (0x89, 0x8B, 0x8D, 0x8F) and pc not in self.succ and self.rng.random() < self.turn: self.T ^= 1                     # in the caller: get to the call
        return super().execute(w, pc, slot)

    def read(self, a, n):
        v = E.Emu.read(self, a, n); a &= 0xFFFFFFFF
        if 0xFFFF2000 <= a < 0xFFFFC000: self.at[n, v].add(a & 0xFFFF)
        return v

    def write(self, a, n, v):
        a &= 0xFFFFFFFF
        if 0xFFFF2000 <= a < 0xFFFFC000: self.at[n, v & ((1 << 8 * n) - 1)].add(a & 0xFFFF)
        E.Emu.write(self, a, n, v)


def job(a):
    row, seeds = a; page, num, t, left, rel, cell, fns = row; hit = collections.Counter(); size = len(C.OWN[t])
    own = bytearray(IMG); own[num:num + size] = C.OWN[t]; own = bytes(own); K = int.from_bytes(C.OWN[t], 'big')       # float registers hold the bits
    for fn in fns:
        succ, lit = S.graph(fn); goals = [p for p, v in lit.items() if v == num]
        for top in [int(x, 16) for x in F[fn]['callers']] + [fn]:
            for goal in goals:
                d = S.dist(succ, [goal])
                for s in range(seeds):
                    e = Trace(own); e.rng = r = random.Random(s * 977 + goal); e.at = collections.defaultdict(set); e.cell = None; e.init[:] = b'\x01' * len(e.init); e.seen = []; e.turn = (0, .1, .25, .5)[s // 4 % 4]
                    e.succ, e.d, e.goal = succ, d, (goal,); e.loose = (0, 0, .15, .3)[s % 4]
                    for x in (0x317C, 0x3190, 0xBE81C, 0xBE82C, 0xE6E4): e.stub(x, r0=0)
                    for i in range(0x2000, 0xC000, 4): e.ram[i:i + 4] = struct.pack('>f', r.uniform(-300, 300)) if t == 'f32' else r.randbytes(4)
                    try: e.call(top, max_steps=C.LIMIT)
                    except Exception: pass
                    for pc, op, p, q, T in e.seen:
                        if (p == K) == (q == K) or not goal <= pc < goal + 0x60: continue
                        y = q if p == K else p; w = e.at.get((size, y & 0xFFFFFFFF), set())
                        said = {'it': p == K, 'cell': q == K}[left] and (op in ('>=', 'hs', 'ge')) == (rel == '>=')
                        hit[f'{pc:06X}', op, 'number' if p == K else 'value', 'this cell' if cell in w else 'other: ' + ' '.join(f'{c:04X}' for c in sorted(w)[:3]), said, top] += 1
    return row, hit


if __name__ == '__main__':
    L = {tuple(l.split()) for l in open(sys.argv[1])} if len(sys.argv) > 1 else None; seen = set(); bad = 0
    R = [r for r in C.rows() if (f'{r[1]:06X}' in LAST if L is None else (f'0x{r[1]:06X}', r[2], r[3], r[4], f'{r[5]:04X}') in L)]
    with Pool(int(os.environ.get('WORKERS', 5))) as p:
        for row, h in p.imap(job, [(r, 60) for r in R]):
            good = collections.Counter(); wrong = 0
            for (pc, op, side, who, said, top), n in h.items():
                if who == 'this cell': good[pc, top] += n if said else 0; wrong += 0 if said else n
            ok = sum(good.values()) >= 5 and not wrong; bad += not ok; seen.add(row[1])
            print('PASS' if ok else 'FAIL', f'0x{row[1]:06X} {row[3]:>4} {row[4]} [{row[5]:04X}]', 'compare at', ', '.join(f'{pc} (run from 0x{top:06X}, {n} times)' for (pc, top), n in good.most_common(2)) or dict(h.most_common(3)))
    print('ALL PASS' if not bad and (L or len(seen) == 13) else f'{bad} NOT PROVEN of', len(R), 'statements,', len(seen), 'numbers'); sys.exit(bool(bad))
