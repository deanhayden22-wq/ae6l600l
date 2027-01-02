#!/usr/bin/env python3
"""Plan row 924, item 1124: can the start bits of network frames 0x514 / 0x620 shut the injectors while the car drives?  Path: 0x016FAA -> [5F05], [5F06]; 0x017722 -> [5F07]; 0x03CB90 -> [7D48]; 0x03D2FC cuts.

  The ROM's own routines, one pass = 0x016FAA, 0x017704, 0x017722 as in 0x04907C (every 8 ms).  Frame 0x514 byte 6 bit 5 and frame 0x620 byte 0 bit 0 are the start bits.
  B1  bits that come on k passes after key-on: up to which k is the request taken        B2  bits on from key-on and held: how long it lasts, what one pass without a bit does, and whether it can come back
  B3  battery under 8 V holds the count                                                  B4  messages that stop while the bits are on          B5  the same start value of the count in every bin of rom/"""
import glob, os, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..')); sys.path[:0] = [H, os.path.join(H, '..')]
import emu_unit_messages as U
OK = []; b, B, F = U.b, U.B, U.F; ON = [0] * 6 + [0x20, 0, 1]; OFF = [0] * 9


def say(n, c, t): OK.append(bool(c)); print(n, 'PASS' if c else 'FAIL', t, flush=True)


def step(e, data, n=1):
    for _ in range(n):
        e.n = getattr(e, 'n', 0) + 1; U.frame(e, data[:6] + [data[6] | e.n & 15] + data[7:])      # byte 6 carries the running number of the message
        for a in (0x16FAA, 0x17704, 0x17722): e.steps = 0; e.call(a)
    return b(e, 0x5F07)


def fresh(volt=12.5): e = U.mk(volt=volt); B(e, 0x61E4, 3); e.steps = 0; e.call(0x17758); e.call(0x17722); return e


def late(k):
    e = fresh(); step(e, OFF, k); return step(e, ON, 10)


if __name__ == '__main__':
    lo, hi = 0, 600; assert late(lo) and not late(hi)
    while hi - lo > 1: m = (lo + hi) // 2; lo, hi = (m, hi) if late(m) else (lo, m)
    say('B1', hi <= 251 and not any(late(k) for k in (260, 400, 1000, 3000)), 'the request is taken when both bits come on up to %d passes after key-on (%.2f s), not from %d on; also not after 260, 400, 1000 and 3000 passes' % (lo, lo * .008, hi))
    e = fresh(); first = next(i for i in range(1, 20) if step(e, ON)); held = step(e, ON, 3000); one = step(e, OFF); back = step(e, ON, 50)
    say('B2', held == 1 and one == 0 and back == 0, 'bits on from key-on: taken after %d passes, still there after 3000 more; one pass without them: %d; on again after that: %d' % (first, one, back))
    e = fresh(); step(e, ON, 5); x = step(e, [0] * 8 + [1]); say('B2b', x == 0, 'one of the two bits alone: %d' % x)
    e = fresh(7.5); step(e, OFF, 1000); c = b(e, 0x5EF5); F(e, 0x4130, 12.5); y = step(e, ON, 10); say('B3', c == 250 and y == 1, 'at 7.5 V the count stays %d for 1000 passes, and the request is still taken when the battery is back' % c)
    e = fresh(); step(e, ON, 5); e.miss = {8, 16}; z = step(e, ON, 400); say('B4', z == 1 and b(e, 0x5EBC) == 1, 'both messages stop while the bits are on: after 400 passes the unit counts as lost [5EBC] = 1, and the request is still %d' % z)
    v = {open(f, 'rb').read()[0xC149B] for f in glob.glob('rom/*.bin')}; say('B5', v == {250}, 'start value of the count (0x0C149B) in all bins: %s' % v)
    print('ALL PASS' if all(OK) else 'NOT ALL PASS', len(OK))
