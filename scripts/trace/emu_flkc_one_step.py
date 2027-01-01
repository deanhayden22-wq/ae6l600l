#!/usr/bin/env python3
"""What can take exactly 1.01 degrees off a learned knock cell (FLKC -1.0 in the logs)?  The learn routine 0x0463BA and the read-back 0x046296
run on random states in 20.19f.  About 15 seconds.

  P1  knock flag [81BA] = 0: no state lowers a cell
  P2  [81BA] = 1, [81BB] = 0: the cell falls by 1.01 or not at all, and it falls in exactly the states of the gate list
  P3  [81BA] = 1, [81BB] = 1 (the upper threshold): also 1.01, because 0x0D2F40 = 100 skips the 2.8 step
  P4  read-back: from a clean table the applied value [828C] never goes below 0
  P5  the knock code and its constants are the same bytes in 20.19c, 20.19e and 20.19f (the FLKC load axis apart)
"""
import os, random, sys
HERE = os.path.dirname(os.path.abspath(__file__)); REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402
rom = lambda n: open(os.path.join(REPO, 'rom', f'AE5L600L 20g rev {n}.bin'), 'rb').read()
IMG = rom('20.19f'); A = lambda a: 0xFFFF0000 | a
BAD = []


def say(n, ok, t):
    print('PASS' if ok else 'FAIL', n, t, flush=True); BAD.extend([] if ok else [n])


e = T.machine(IMG); e.init[:] = b'\x01' * len(e.init)
for x in (0x317C, 0x3190, 0x0BE81C, 0x0BE82C): e.stub(x, r0=0)
for lo, hi in ((0x8060, 0x8090), (0x8230, 0x82C0), (0x3230, 0x33B0), (0x9700, 0x9720)):
    for a in range(lo, hi, 4): e.write(A(a), 4, 0)
b = lambda a, v: e.write(A(a), 1, v)
f = lambda a, v: e.write(A(a), 4, T.f2b(v))
gf = lambda a: T.b2f(e.read(A(a), 4))


def call(x, **k): e.steps = 0; e.call(x, **k)


def learn(rng, flag, high):
    """one random state; returns (gates open?, change of the cell)"""
    i = rng.randrange(35); c0 = rng.choice((0., 0., -1.01, -.51, -3.0)); g = dict(x7D18=rng.choice((0, 0, 0, 1)), x3244=rng.choice((5, 5, 5, 6, 10, 0)),
              x8233=rng.choice((0, 0, 0, 1)), x829E=rng.choice((1, 1, 1, 0)))
    call(0xBDBCC, regs={4: A(0x3248 + 8 * i)}, fregs={4: c0})
    for k, v in g.items(): b(int(k[1:], 16), v)
    special = rng.choice((0, 0, 0, 2)); b(0x970E, special)
    b(0x81BA, flag); b(0x81BB, high); b(0x8298, i); b(0x82AA, rng.choice((i, i, rng.randrange(35)))); b(0x829C, rng.choice((0, 1)))
    b(0x82A1, rng.choice((0, 1))); e.write(A(0x8294), 2, rng.choice((0, 50, 89, 90, 500))); f(0x8258, rng.choice((0., 3.5, 5.3, 7.4))); f(0x3234, rng.choice((1., 1., .5, 0.)))
    call(0x463BA)
    r0 = g['x3244'] & 1 and not g['x7D18'] and not g['x8233'] and g['x829E'] and special != 2
    return bool(r0), round(gf(0x3248 + 8 * i) - c0, 3)


rng = random.Random(1); N = 1500
r = [learn(rng, 0, rng.choice((0, 1))) for _ in range(N)]
say('P1', min(d for _, d in r) >= 0 and max(d for _, d in r) == .25, f'{N} states, knock flag 0: change of the cell between {min(d for _, d in r)} and {max(d for _, d in r)}')
r = [learn(rng, 1, 0) for _ in range(N)]
say('P2', all(d == (-1.01 if o else 0) for o, d in r), f'{N} states, knock flag 1: {sum(o for o, _ in r)} with every gate open, all -1.01; the others 0. Values seen {sorted({d for _, d in r})}')
r = [learn(rng, 1, 1) for _ in range(N)]
say('P3', all(d == (-1.01 if o else 0) for o, d in r), f'upper threshold too: values seen {sorted({d for _, d in r})}')
for i in range(35): call(0xBDBCC, regs={4: A(0x3248 + 8 * i)}, fregs={4: 0.})
lo = 0.
for _ in range(N):
    b(0x8298, rng.randrange(35)); b(0x81BA, rng.choice((0, 1))); b(0x6790, rng.choice((0, 1))); b(0x822D, 0); f(0x826C, 0.); f(0x8268, 0.); f(0x8258, rng.choice((0., 5.3, 7.4))); f(0x3234, rng.choice((1., .5, 0.)))
    call(0x46296); lo = min(lo, gf(0x828C))
say('P4', lo >= 0, f'{N} read-backs from a clean table: lowest applied value {lo}')
c, d = rom('20.19c'), rom('20.19e'); sp = ((0xA600, 0xAD00), (0x43750, 0x46AEC), (0xD2980, 0xD2F28), (0xD2F38, 0xD3000), (0xAE000, 0xAE300), (0xAE6D4, 0xAE778))
say('P5', all(x[a:z] == IMG[a:z] for x in (c, d) for a, z in sp), 'same bytes in 20.19c, 20.19e, 20.19f')
print('ALL PASS' if not BAD else BAD); sys.exit(bool(BAD))
