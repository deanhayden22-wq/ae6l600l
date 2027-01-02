#!/usr/bin/env python3
"""Plan row 1906, item 1773: items 1730 (slow cam), 1735 (lasting knock) and 1755 (coil when the position is lost) read again by someone who did not write them.

  K  one cylinder that knocks at every firing: level and threshold of EACH cylinder against its own value before (item 1735 gave the mean of all four)
  C  the cam watch 0x061652 alone: 438 passes in a row over 56 % or under 18 % on EITHER cam, one good pass starts again
  S  the coil's one-shot time and the 0.5 ms rule in the bytes        second_read_knock_cam_coil.py      (1 to 2 minutes)"""
import collections, os, struct, sys
from multiprocessing import get_context
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import emu_baseline_in_a_cut as B
OK = []


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def knock(n):
    d = B.Det(0, 11, 3000., 1.5); L = .02; v, w = collections.defaultdict(list), collections.defaultdict(list); flags = collections.Counter(); last = t = 0
    for _ in range(300): d.fire(L)
    for _ in range(80): x = d.fire(L); v[d.c].append(x[1:3])
    for i in range(600):
        c = (d.c + 1) % 4; x = d.fire(L * (n if c == 2 else 1)); t += x[4] / 1000
        if x[0]: flags[d.c] += 1; last = t
        if i >= 520: w[d.c].append(x[1:3])
    m = lambda q, k: sum(z[k] for z in q) / len(q)
    return n, {c: tuple(round(m(w[c], k) - m(v[c], k)) for k in (0, 1)) for c in sorted(v)}, dict(flags), round(last, 2)


def cam(d1, d2, passes, gap=None):
    """passes until [9128] is set, or None"""
    import fast_emu as FE; f = lambda x: struct.pack(">f", x)
    e = FE.Fast(ROM)
    for a, v in ((0x91C4, d1), (0x91C8, d2), (0x9288, 40.), (0x928C, 40.)): e.put(a, 4, struct.unpack('>I', f(v))[0])
    e.put(0x9294, 1, 1); e.put(0x91D6, 1, 0); e.put(0x9128, 1, 0); e.put(0x9132, 2, 0)
    for i in range(passes):
        if gap == i: e.put(0x91C4, 4, struct.unpack('>I', f(40.))[0])
        r = e.call(0x61652)
        assert not r, r
        if gap == i: e.put(0x91C4, 4, struct.unpack('>I', f(d1))[0])
        if e.b(0x9128): return i + 1
    return None


ROM = open('rom/AE5L600L 20g rev 20.19g.bin', 'rb').read()
if __name__ == '__main__':
    with get_context('fork').Pool(3) as p: K = p.map(knock, (4, 8, 20))
    for n, q, fl, last in K: print(f'   x{n}: level, threshold over its own normal by cylinder slot {q}; flags {fl}, last after {last} s')
    say('K1', all(q[2][1] > 60 and abs(q[2][0] - s) <= 8 for (n, q, _, _), s in zip(K, (64, 96, 138))), 'the loud cylinder itself stands 65 to 140 counts higher, as much as its own signal')
    say('K2', all(abs(q[c][1]) <= 10 for _, q, _, _ in K for c in (0, 1, 3)), 'the other three stay within 10 counts')
    say('K3', all(set(fl) == {2} and last < 1 for _, _, fl, last in K), 'flags only on the loud cylinder and only in the first second')
    r = dict(high=cam(57., 40., 600), second=cam(40., 57., 600), low=cam(17., 40., 600), good=cam(55., 19., 600), gap=cam(57., 40., 1000, 200)); say('C1', r == dict(high=438, second=438, low=438, good=None, gap=639), f'passes until the drop-out {r}')
    say('S1', int.from_bytes(ROM[0x8730:0x8732], 'big') == 25000 and ROM[0x8856:0x885A] == bytes.fromhex('E27D3B23'), 'one-shot 25000 counts of 4 us = 100 ms; off time written only when under 125 counts = 0.5 ms are left after this step')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
