#!/usr/bin/env python3
"""Row 156: how a stored code heals, drive by drive.  Uses the real key-on, report, key-off and lamp functions."""
import sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_code_storing import *
FL = (0x255C, 0x255E, 0x2560, 0x2562, 0x2BEC, 0x2BEE, 0x2BF0, 0x2BF2, 0x2BF4, 0x2BF6, 0x307A, 0x3078, 0x2E20)
def heal(a):
    """Plan letters b g -, and G = good drive with the test passed in similar conditions. Returns (last drive with the lamp, last drive after which the code is stored, last drive with a kept 'failed last' bit)."""
    code, plan, warm = a; c = Car(); lamp = stored = pend = 0
    both = {'P0171': 'P0172', 'P0172': 'P0171'}.get(code)
    for d, w in enumerate(plan, 1):
        c.start(warm=warm)
        for x in FL: c.e.write(A(x), 2, 0x01FE if w == 'G' else 0x00FF)
        if w != '-':
            c.test(code, w == 'b')
            if both and w != 'b': c.test(both, False)
        if c.lamp(): lamp = d
        c.end(); b = c.bits(code)
        if 'S' in b: stored = d
        if 'p' in b: pend = d
    return lamp, stored, pend
JOBS = [('P0103', 'b'+'g'*46, 1), ('P0101', 'bb'+'g'*46, 1), ('P0101', 'bb'+'g'*46, 0), ('P0101', 'bb'+'-'*46, 1), ('P0103', 'b'+'gg-'*4, 1), ('P0103', 'bggb'+'g'*6, 1),
        ('P0171', 'bb'+'G'*46, 1), ('P0171', 'bb'+'g'*90, 1), ('P0171', 'bG', 1), ('P0171', 'b'+'g'*84, 1), ('P0172', 'bb'+'g'*5+'GGG'+'g'*3, 1),
        ('P219A', 'bb'+'G'*46, 1), ('P219A', 'bb'+'g'*46, 1), ('P2610', 'bbbb', 1)]
if __name__ == '__main__':
    from concurrent.futures import ProcessPoolExecutor
    OK.clear()
    with ProcessPoolExecutor(6) as p: r = list(p.map(heal, JOBS))
    report('H1', r[0] == (4, 40, 1), f'P0103 repaired after drive 1, all drives good: lamp / stored / failed-last last seen in drive {r[0]}')
    report('H2', r[1] == (5, 41, 2), f'two-drive code, failed in drives 1 and 2: {r[1]}')
    report('H3', r[2] == (5, 48, 2), f'same, but never fully warmed up: lamp off as before, code stays {r[2]}')
    report('H4', r[3] == (48, 48, 48), f'test never runs again: lamp and code stay {r[3]}')
    report('H5', r[4][0] == 5 and r[5][0] == 7, f'untested drives do not count {r[4]}; a new failure starts the count again {r[5]}')
    report('H6', r[6] == (5, 41, 2), f'P0171, good drives in conditions like the failure: {r[6]}')
    report('H7', r[7] == (92, 92, 92), f'P0171, 90 good drives never in similar conditions: lamp stays {r[7]}')
    report('H8', r[8] == (0, 0, 1) and r[9][1] == 0 and 78 <= r[9][2] <= 82, f'P0171 failed once: gone after one similar good drive {r[8]}, or after about 80 other good drives {r[9]}')
    report('H9', r[10][0] == 10, f'P0172: 5 other good drives, then 3 similar ones: lamp last on in drive {r[10][0]}')
    report('H10', r[11] == (5, 41, 2) and r[12] == (48, 48, 48), f'P219A follows the same rule: similar {r[11]}, not similar {r[12]}')
    c = Car(); c.drive('P2610', 'b'); c.start(); c.e.write(A(0x3604), 2, 0x02FD); c.test('P2610', True)
    report('H11', r[13][1] == 0 and 'S' in c.bits('P2610'), f'P2610: 4 failing drives do not store it {r[13]}; with one of its fault counts at 2 the second does ({c.bits("P2610")})')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK))
