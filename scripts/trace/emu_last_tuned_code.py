#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/last_tuned_code_trace.txt -- the last unread functions of 0x02E000..0x046FFF
(Batch 19 row 103, corrections item 298).

    python3 scripts/trace/emu_last_tuned_code.py          (a few seconds)

  I1  0x02E45C..0x02E7D8 and the small functions identical in 20.19c, stock and 20.19e
  A1  0x02E45C: a new VIN (copy 1 in RAM) is copied to copies 2 and 3 and written to chip words 0x18..0x32, then the request ends
  A2  0x02E67C: the repair writes the same 27 words and clears [723E]
  A3  0x02E67C: a chip that stays busy after five words: about 255 tries, then the writing ends with the rest not written
  B1  every reset function that asks "engine stopped" clears its cells only when [65F6] = 1
  B2  0x045098 keeps the lower of IAT and [8210]
  B3  0x030C10 counts calls while [7C9D] = 1 and starts at 0 again otherwise; 0x044DE0 counts calls without knock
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
TEXT = b'ABCDEFGHJKLMNPRST\x00'


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


def mk():
    e = T.machine(C); e.init[:] = b'\x01' * len(e.init)
    e.stub(0x317C, r0=0); e.stub(0x3190, r0=0)
    return e


def writer(fn, busy=lambda n: 0, copies=(TEXT, b'\0' * 18, b'\0' * 18), calls=400):
    e = mk(); chip = {}; log = []; st = {'n': 0}
    for a in range(0x7234, 0x7244): e.write(A(a), 1, 0)
    for k, c in enumerate(copies):
        for i, v in enumerate(c): e.write(A(0x2004 + 18 * k + i), 1, v)
    e.write(A(0x6C48), 1, 0); e.write(A(0x7234), 1, 1); e.write(A(0x7235), 1, 1); e.write(A(0x7236), 1, 0xAA); e.write(A(0x723E), 1, 0x55)

    def frame(m): st['f'] = (m.R[4] & 0xFF, m.R[5] & 0xFFFF, m.R[6] & 0xFFFF); m.R[0] = 0

    def command(m): log.append(st['f'][0])

    def write(m):
        op, w, v = st['f']; assert op == 2; chip[w] = v; log.append(w)

    def ready(m): st['n'] += 1; m.R[0] = busy(st['n'])
    e.stub(0x6B5A, fn=frame); e.stub(0x67DC, fn=command); e.stub(0x6828, fn=write); e.stub(0x6884, fn=ready)
    e.stub(0x67A6, fn=lambda m: m.R.__setitem__(0, chip[st['f'][1]]))
    n = 0
    while n < calls:
        e.steps = 0; e.call(fn); n += 1
        if e.read(A(0x6C48), 1) == 0: break
    return e, chip, n


def words(copies): return {0x18 + 9 * k + i: int.from_bytes(c[2 * i:2 * i + 2], 'big') for k, c in enumerate(copies) for i in range(9)}


def cells(e, spec): return [T.b2f(e.read(A(a), 4)) if n == 4 else e.read(A(a), n) for a, n in spec]


def main():
    sp = ((0x2E45C, 0x2E7D8), (0x2E808, 0x2E820), (0x30C10, 0x30C38), (0x33278, 0x332A2), (0x37A74, 0x37ABA), (0x3AB60, 0x3AB90), (0x4343C, 0x43464), (0x4356C, 0x4359C), (0x44DE0, 0x44E04), (0x45098, 0x450AE))
    report('I1', all(C[x:y] == i[x:y] for x, y in sp for i in (T.STOCK, T.REV_E)), f'{len(sp)} spans identical in the three bins')
    e, chip, n = writer(0x2E45C); got = [bytes(e.read(A(0x2004 + 18 * k + i), 1) for i in range(18)) for k in range(3)]
    fl = [e.read(A(a), 1) for a in (0x7234, 0x7235, 0x7236, 0x7238)]
    report('A1', chip == words([TEXT] * 3) and got == [TEXT] * 3 and fl == [0] * 4, f'{len(chip)} words 0x{min(chip):X}..0x{max(chip):X} in {n} calls, three equal copies, request bytes {fl}')
    e, chip, n = writer(0x2E67C, copies=(TEXT,) * 3)
    report('A2', chip == words([TEXT] * 3) and e.read(A(0x723E), 1) == 0, f'{len(chip)} words in {n} calls, [723E] = {e.read(A(0x723E), 1)}')
    e, chip, n = writer(0x2E67C, busy=lambda k: 1 if k > 5 else 0, copies=(TEXT,) * 3, calls=1500)
    report('A3', len(chip) == 5 and n < 1500 and e.read(A(0x6C48), 1) == 0, f'chip busy after the 5th word: {len(chip)} words written, ended after {n} calls')
    R = ((0x4343C, ((0x80E8, 4), (0x80EC, 1))), (0x4356C, ((0x80F0, 4),)), (0x37B4C, ((0x7ADD, 1), (0x7ADE, 1))), (0x39952, ((0x7BD0, 1), (0x7BCC, 4))), (0x42A18, ((0x8084, 4),)),
         (0x432B8, ((0x80C4, 4), (0x80C9, 1), (0x80CA, 1))), (0x4421E, ((0x81DC, 4), (0x81E0, 4), (0x81E4, 4), (0x81E8, 4))), (0x4427C, ((0x81EC, 4),)))
    ok = []
    for f, spec in R:
        for stopped in (0, 1):
            e = mk(); e.stub(0x436B6, r0=0)
            for a, k in spec: e.write(A(a), k, T.f2b(5.) if k == 4 else 5)
            e.write(A(0x65F6), 1, stopped); e.steps = 0; e.call(f); ok.append(cells(e, spec) == [0 if stopped else 5] * len(spec))
    report('B1', all(ok), f'{len(R)} functions: cleared when [65F6] = 1, left alone when 0')
    r = []
    for iat, old in ((20., 35.), (40., 35.)):
        e = mk(); e.write(A(0x6364), 4, T.f2b(iat)); e.write(A(0x8210), 4, T.f2b(old)); e.steps = 0; e.call(0x45098); r.append(T.b2f(e.read(A(0x8210), 4)))
    report('B2', r == [20., 35.], f'IAT 20 / 40 with [8210] = 35: {r}')
    r = []
    for f, flag, cnt, on in ((0x30C10, 0x7C9D, 0x7442, 1), (0x44DE0, 0x81BA, 0x8224, 0)):
        e = mk(); e.write(A(cnt), 2, 0); e.write(A(flag), 1, on)
        for _ in range(7): e.steps = 0; e.call(f)
        a = e.read(A(cnt), 2); e.write(A(flag), 1, 1 - on); e.steps = 0; e.call(f); r.append((a, e.read(A(cnt), 2)))
    report('B3', r == [(7, 0)] * 2, f'after 7 calls, then one with the flag the other way: {r}')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    sys.exit(main())
