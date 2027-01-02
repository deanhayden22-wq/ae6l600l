#!/usr/bin/env python3
"""Plan row 795, item 994: do the four files named 20.19g leave wrong numbers in the docs?

  F1  what each file changes against 20.19f, table by table (by commit, so it says the same whatever rom/ holds)      F2  which tables are the same in all four: items that rest only on them hold for the newest file
  F3  first knock step after a pedal press, by time: item 642 tells the two edits apart by "within 0.3 s"      Bins and logs are only read.
"""
import collections, glob, hashlib, os, subprocess, sys
from multiprocessing import Pool
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.dirname(H)]
import defs, tip_in_pull_19g as T
W = (('first', '5651a22', '3e6ba689'), ('second', 'a21d01e', 'abdea718'), ('third', 'd22d4a1', ''), ('newest', 'fb8cf11', '2434179d')); OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def flat(v): return [x for r in v for x in flat(r)] if isinstance(v, (list, tuple)) else [v]


if __name__ == '__main__':
    B = {n: subprocess.run(['git', 'show', c + ':rom/AE5L600L 20g rev 20.19g.bin'], cwd=H, capture_output=True, check=True).stdout for n, c, h in W}; f = open(glob.glob(os.path.join(H, '..', '..', 'rom', '*20.19f.bin'))[0], 'rb').read()
    say('F0', all(hashlib.sha256(B[n]).hexdigest().startswith(h) for n, c, h in W) and len({bytes(b) for b in B.values()}) == 4, 'four different files'); C = {}
    for t in defs.load().tables:
        try: a = flat(t.read(f)); d = {n: [(x, y) for x, y in zip(a, flat(t.read(b))) if x != y] for n, b in B.items()}
        except Exception: continue
        if any(d.values()): C[t.name] = d
    for o, n, s in ((0xD2C9C, 'tip-in pull, 0xD2C9C and 0xD2CA4', 12), (0xCC410, 'extra fuel after a cut, 0xCC410', 16)): C[n] = {k: [(f[i], b[i]) for i in range(o, o + s) if f[i] != b[i]] for k, b in B.items()}
    for n, d in C.items(): print(f'     {n[:62]:62} ' + ', '.join(f'{k} {len(v)}' for k, v in d.items()))
    same = [n for n, d in C.items() if len({str(v) for v in d.values()}) == 1]; say('F2', sum('Timing' in n or 'AVCS' in n or 'MAF' in n for n in same) >= 7, f'{len(same)} tables are changed alike in all four: ' + '; '.join(same))
    with Pool(4) as p: E = [e for o in p.map(T.log, [x for x in sorted(glob.glob(T.L + '*20.*/log[0-9]*.csv')) if '_stale' not in x], 2) for e in o]
    k = [e[8][0] * .04 for e in E if e[8]]; say('F3', sum(x < .3 for x in k) * 10 < len(k), f'{len(E)} held presses, {len(k)} with a knock step: ' + ', '.join(f'{a} to {b} s {sum(a <= x < b for x in k)}' for a, b in ((0, .3), (.3, .5), (.5, .8), (.8, 1.2), (1.2, 1.6)))); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
