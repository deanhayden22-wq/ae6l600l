#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/second_chip_answers_trace.txt -- the answers the ECU sends to its second chip
(Batch 19 row 104, corrections item 299).

    python3 scripts/trace/emu_second_chip_answers.py          (a few seconds)

  I1  code and constants identical in 20.19c, stock and 20.19e
  A1  0x04B50C with all monitors good: which chip registers get which pair, over two rounds
  A2  0x04B5EC reads the same registers back; its copies hold the un-inverted pairs
  B1  0x087D28 sums 10 small fixed regions while running (answer 90 / 255); 0x087C9E checks the whole ROM once at key-on
  B2  0x0717EC: the count answer is the constant 8 when 25 calls were counted, else 7
  C1  0x056CDE: the restart command (register 32 := 0x5A) while driving: never; it is sent at key-on and in the key-off tests
  C2  0x02BF00: P0606 counting is off for 3 passes after a restart command, with the motor off, and in the key-off test window
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [os.path.join(REPO, 'scripts'), HERE]
import emu_requested_torque as T          # noqa: E402

FAILS = []
C = T.REAL
A = lambda a: 0xFFFF0000 | a


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk(img=C):
    e = T.machine(img); e.init[:] = b'\x01' * len(e.init); reg = {k: 0 for k in range(40)}; log = []

    def wr(m): reg[m.R[4] & 0xFF] = m.R[5] & 0xFF; log.append((m.R[4] & 0xFF, m.R[5] & 0xFF))
    e.stub(0x6BF0, fn=wr); e.stub(0x6BC4, fn=lambda m: m.R.__setitem__(0, reg[m.R[4] & 0xFF]))
    e.stub(0x317C, r0=0); e.stub(0x3190, r0=0)
    return e, reg, log


def go(e, f): e.steps = 0; e.call(f); return e.R[0]
def b(e, a, v=None): return e.read(A(a), 1) if v is None else e.write(A(a), 1, v)
def w(e, a, v): e.write(A(a), 2, v)


def rounds(n=14):
    e, reg, log = mk()
    for a in range(0x8330, 0x8354): b(e, a, 0)
    for a in (0x6ACA, 0x6ACC, 0x6AD4, 0x6AD6, 0x8CFC): b(e, a, 0)
    w(e, 0x8C9C, 0); w(e, 0x2570, 0x00FF); b(e, 0x8350, 1); b(e, 0x834A, 5); b(e, 0x8349, 1)
    for a, v in ((0xA5B8, 1), (0xA5B9, 90), (0xA594, 1), (0xA595, 0x37), (0xA596, 0x37), (0x979E, 1), (0x9794, 8), (0xA2A7, 1), (0xA2A4, 0x5C), (0xA2A5, 0x5C)): b(e, a, v)
    out = []; back = []
    for _ in range(n):
        log.clear(); go(e, 0x4B50C); q = [x for x in log if x[0] not in (13,)]; out.append((b(e, 0x8336), q)); go(e, 0x4B5EC)
        s = b(e, 0x8336); back.append(((b(e, 0x8330), b(e, 0x8331)), (b(e, 0x8333), b(e, 0x8334)), (b(e, 0x8336 + 2 * s), b(e, 0x8337 + 2 * s))))
    return out, back


def romsum(img, flip=None):
    im = bytearray(img)
    if flip is not None: im[flip] ^= 1
    e, _, _ = mk(bytes(im)); r = []
    for a in range(0xA5B4, 0xA5DC): b(e, a, 0)
    b(e, 0xAF3D, 1); w(e, 0xA5D2, 1)
    for _ in range(11): e.steps = -10 ** 7; e.call(0x87D28); r.append(b(e, 0xA5B9))
    return r


def keyon(bad):
    e, _, _ = mk(); w(e, 0x2F44, 0x00FF); e.stub(0x1002A, r0=0); e.stub(0x100CE, r0=bad); go(e, 0x87C9E); return b(e, 0x2F44), b(e, 0xA5B9)


def start(done, kept):
    e, _, log = mk(); w(e, 0x366C, 0x01FE if done else 0x00FF); w(e, 0x307C, 0x01FE if kept else 0x00FF); go(e, 0x56CB4); return int((32, 0x5A) in log)


def restart(passes=5, count=0, contact=0):
    e, _, log = mk()
    for a in range(0x8CFC, 0x8D02): b(e, a, 0)
    w(e, 0x2570, 0x00FF); w(e, 0x8C9C, count); b(e, 0x65A2, contact)
    for a in (0x6ACC, 0x6AD4, 0x6AD7): b(e, a, 0)
    r = []
    for _ in range(passes): log.clear(); go(e, 0x56CDE); r.append(int((32, 0x5A) in log))
    return r


def gate(after, motor=1, count=0):
    e, _, _ = mk(); b(e, 0x8CFC, 1); b(e, 0x8CAB, motor); w(e, 0x8C9C, count); b(e, 0x6C44, 0); r = []
    for k in range(after + 1): go(e, 0x2BF00); r.append(b(e, 0x6C45)); b(e, 0x8CFC, 0)
    return r


def main():
    sp = ((0x4B50C, 0x4B918), (0x56CB4, 0x56D82), (0x2BEF6, 0x2BF54), (0x6C1E, 0x6CD0), (0x11940, 0x11954), (0x87C64, 0x87EDE), (0x717A8, 0x71888), (0x7E304, 0x7EE2C), (0x63F0C, 0x63FBC),
          (0xD6177, 0xD6179), (0xD600C, 0xD600E), (0xC473C, 0xC4744), (0xC4B90, 0xC4DDC), (0xD61DE, 0xD61E8))
    report('I1', all(C[x:y] == i[x:y] for x, y in sp for i in (T.STOCK, T.REV_E)), f'{len(sp)} spans identical in the three bins')
    out, back = rounds()
    want = [(1, [(3, 1), (4, 0)])] + [(k, [(2 * k + 1, v), (2 * k + 2, v)]) for k, v in ((2, 90), (3, 0x37), (4, 8), (5, 0x5C))]
    inv = [want[0]] + [(k, [(r, v ^ 0xFF) for r, v in q]) for k, q in want[1:]]
    report('A1', out[0:5] == want and out[5:10] == inv and out[10:14] == want[:4], f'round 1: {out[:5]}; round 2 inverted: {out[6][1]} ..')
    plain = [(1, 0), (90, 90), (0x37, 0x37), (8, 8), (0x5C, 0x5C)]
    report('A2', all(s == r for s, r, _ in back) and [c for _, _, c in back[:10]] == plain * 2, f'read back = sent in all {len(back)} passes; the copies [8338].. hold the un-inverted pairs in both rounds: {[c for _, _, c in back[5:10]]}')
    good = [romsum(i) for i in (T.STOCK, C, T.REV_E)]; bad = romsum(C, 0xBC000); tab = romsum(C, 0xC0BCC)
    report('B1', all(g == [90] * 11 for g in good) and bad == [90] + [255] * 10 and tab == [90] * 11 and keyon(0) == (0, 90) and keyon(1) == (1, 255), f'as flashed: {[set(g) for g in good]}; one code byte at 0x0BC000 changed: {bad}; one table byte changed: not seen here; whole-ROM sum at key-on good / bad: ([2F44], answer) = {keyon(0)} / {keyon(1)}')
    r = []
    for n in (24, 25, 26):
        e, _, _ = mk(); b(e, 0xAF3D, 1); b(e, 0x979D, n); w(e, 0x2540, 0x00FF); go(e, 0x717A8); r.append(b(e, 0x9794))
    report('B2', r == [7, 8, 7], f'24 / 25 / 26 counted: {r}')
    r = restart(), restart(contact=1), restart(count=425), [start(d, k) for d, k in ((1, 1), (0, 0), (0, 1))]
    report('C1', r == ([0] * 5, [0] * 5, [1] * 5, [1, 1, 0]), f'driving: {r[0]}, with [65A2] = 1: {r[1]}, key-off count 425: {r[2]}; at key-on after a complete key-off / not complete / not complete and P0606 stored: {r[3]}')
    r = gate(4), gate(4, motor=0), gate(4, count=430)
    report('C2', r == ([0, 0, 0, 1, 1], [0] * 5, [0] * 5), f'motor on / motor off / key-off count 430: {r}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    sys.exit(main())
