#!/usr/bin/env python3
"""Plan row 1920: the restart while rolling (item 1760) and the trouble codes of that drive.

  The real report, key-on, key-off and lamp routines (class Car of emu_code_storing.py).  The restart = key-off code routine 0x09ED4C (0x05ADF4 calls it first), then all working memory 0x4000..0xBF9F to 0,
  kept memory left as it is, then the key-on routine 0x09EB62.  "raw" (r) = the same without the key-off routine, as after a reset by the watchdog in the middle of a drive.
  R1  codes stored at the first failure      R2  codes that need two drives      R3  the lamp going out      R4  control: a second failure without a restart"""
import os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
from concurrent.futures import ProcessPoolExecutor
import emu_code_storing as S
A, C = S.A, S.C


class Car(S.Car):
    def restart(s, end=True):
        if end: s.end()
        s.q.clear()
        for a in range(0x4000, 0xBFA0, 4): s.e.write(A(a), 4, 0)
        s.start()


def run(a):
    """steps: b fail, g pass, R restart, r restart without the key-off routine; the bits and the lamp after each"""
    code, plan = a; c = Car(); c.start(); o = []
    for w in plan:
        if w in 'Rr': c.restart(w == 'R')
        else: c.test(code, w == 'b')
        o.append(c.bits(code) + ('*' if c.lamp() else ''))
    return o


if __name__ == '__main__':
    OK = []
    def say(n, ok, t): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', t, flush=True)
    rec = lambda x: C[0x9A834 + 20 * S.IDX[x]:][:20]; one = [x for x in S.IDX if rec(x)[0] == 0 and rec(x)[7] == 1]; two = [x for x in S.IDX if rec(x)[0] == 0 and rec(x)[7] == 2 and x not in S.MIS]
    with ProcessPoolExecutor(4) as p:
        X = {k: dict(zip(L, p.map(run, [(x, plan) for x in L], chunksize=8))) for k, L, plan in (('1R', one, 'bR'), ('1r', one, 'br'), ('2R', two, 'bRb'), ('2r', two, 'brb'), ('2c', two, 'bb'), ('2g', two, 'bRgRb'), ('3', one[:12], 'bRgRgRgRg'), ('3c', one[:12], 'bggggg'))}
    print('letters: N failed in this drive, p failed in the last one (kept), S stored, * lamp on')
    for k, v in X.items(): q = {}; [q.setdefault(' > '.join(o), []).append(c) for c, o in v.items()]; print(f'   {k:3s}', '; '.join(f'{o}  ({len(c)} codes{": " + " ".join(c) if len(c) < 4 else ""})' for o, c in q.items()))
    say('R1', all('S' in o[1] and '*' in o[1] for k in ('1R', '1r') for o in X[k].values()), f'{len(one)} codes stored at the first failure: still stored, lamp still on after the restart, with and without the key-off routine')
    say('R2', all('S' not in o[1] and 'p' in o[1] and 'S' in o[2] and '*' in o[2] for o in X['2R'].values()), f'{len(two)} codes that need two drives: failure, restart, failure = stored with the lamp: the restart counts as a new drive')
    say('R2b', all(o[1] == '-' and 'S' not in o[2] for o in X['2r'].values()), 'without the key-off routine the first failure is forgotten')
    say('R4', all('S' not in o[1] for o in X['2c'].values()), 'control: two failures without a restart store nothing'); say('R5', all('S' not in o[4] for o in X['2g'].values()), 'a pass between the two starts the count again')
    L = {o.index(next(z for z in o[1:] if '*' not in z)) if any('*' not in z for z in o) else None for o in X['3'].values()}; say('R3', L == {7} or len(L) == 1 and None not in L, f'lamp after a repair goes out after {sorted((i + 1) // 2 - 1 if i else i for i in L)} restarts with a passed test (step {sorted(L)}); without a restart it stays on: {all("*" in o[-1] for o in X["3c"].values())}')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
