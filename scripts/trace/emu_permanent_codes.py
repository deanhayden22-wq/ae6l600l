#!/usr/bin/env python3
"""Emulation check for disassembly/analysis/permanent_codes_trace.txt -- the block [7204]..[721B] in the memory chip
(Batch 19 row 98, corrections item 293).

    python3 scripts/trace/emu_permanent_codes.py          (a few seconds)

  I1  code and tables identical in 20.19c, stock and 20.19e
  I2  which codes the tune switches off against stock
  A1  0x02D718 loads 12 chip words from address 54 on
  A2  0x02D92C writes a slot in both copies with a sum and its inverse; 0x02D7E8 accepts it
  A3  0x02D7E8 repairs one damaged copy from the other; both damaged: all empty
  B1  0x02DFE6 accepts only a code of the ROM's own list whose enable byte is 1
  B2  0x0A3AC8 puts a new code in the first free slot of [3800]; four at most; never twice
  B3  0x0A1200 copies [3800] into the block; a code leaves only with eight counters at 3 or more
  C1  the scan tool reply 0x4A + count + codes (0x099AB8)
  D1  saving at key-off: every chip word equals the block afterwards; no save when nothing changed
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
CODE = lambda n: int.from_bytes(C[0x9A838 + 20 * n:0x9A83A + 20 * n], 'big')


def report(sec, ok, text):
    print(f'{"PASS" if ok else "FAIL"}  {sec}  {text}', flush=True)
    if not ok:
        FAILS.append(sec)


b = lambda e, a: e.read(A(a), 1)
w = lambda e, a: e.read(A(a), 2)
W = lambda e, a, v: e.write(A(a), 2, v & 0xFFFF)
B = lambda e, a, v: e.write(A(a), 1, v)
pair = lambda e, a, v: e.write(A(a), 4, (v << 16) | (v ^ 0xFFFF))
block = lambda e: [w(e, 0x7204 + 2 * i) for i in range(12)]
slots = lambda e: [w(e, 0x3800 + 4 * i) for i in range(4)]
good = lambda v: list(v) + [sum(v) & 0xFFFF, ~sum(v) & 0xFFFF]


def mk(vals=(0, 0, 0, 0), chip=None):
    e = T.machine(C); e.chip = dict(chip or {}); e.log = []
    for i, v in enumerate(good(vals) * 2): W(e, 0x7204 + 2 * i, v)
    for i in range(4): pair(e, 0x3800 + 4 * i, vals[i])
    for a in range(0x721C, 0x7234): B(e, a, 0)
    for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C): e.stub(s, r0=0)
    # chip driver: 0x6B5A builds a command from r4 = kind, r5 = address, r6 = data; the next routine carries it out
    e.stub(0x6B5A, fn=lambda m: setattr(m, 'cmd', (m.R[4] & 0xFFFF, m.R[5] & 0xFFFF, m.R[6] & 0xFFFF)) or m.R.__setitem__(0, 0))
    e.stub(0x67A6, fn=lambda m: (m.log.append(('r', m.cmd[1])), m.R.__setitem__(0, m.chip.get(m.cmd[1], 0xFFFF))))
    e.stub(0x6828, fn=lambda m: (m.log.append(('w', m.cmd[1], m.cmd[2])), m.chip.__setitem__(m.cmd[1], m.cmd[2]), m.R.__setitem__(0, 0)))
    e.stub(0x67DC, fn=lambda m: m.R.__setitem__(0, 0)); e.stub(0x6884, r0=0)
    return e


def call(e, fn, r4=0, r5=0): e.steps = 0; e.R[4] = r4; e.R[5] = r5; e.call(fn); return e.R[0] & 0xFF


def main():
    rng = [(0x02D718, 0x02E050), (0x0A1200, 0x0A1460), (0x0A3AC8, 0x0A3BEC), (0x099AB8, 0x099B3C), (0x0999FC, 0x099AB8), (0x9F28C, 0x9F2A8), (0x9A838, 0x9A838 + 3900)]
    report('I1', all(C[x:y] == i[x:y] for x, y in rng for i in (T.STOCK, T.REV_E)), 'the same in three bins (enable bytes apart)')
    nm = lambda n: 'PCBU'[CODE(n) >> 14] + f'{CODE(n) & 0x3FFF:04X}'
    d = [nm(n) for n in range(195) if T.STOCK[0x9A770 + n] != C[0x9A770 + n]]; d2 = [n for n in range(195) if T.REV_E[0x9A770 + n] != C[0x9A770 + n]]
    report('I2', not d2 and all(C[0x9A770 + n] == 0 for n in range(195) if T.STOCK[0x9A770 + n] != C[0x9A770 + n]), f'codes switched off in the tune, on in stock: {d}; 20.19e = 20.19c')
    P = [n for n in range(195) if C[0x9A770 + n] == 1 and CODE(n)]; off = [n for n in range(195) if C[0x9A770 + n] != 1 and CODE(n)]
    c = [CODE(n) for n in P[:6]]

    e = mk(chip={54 + i: v for i, v in enumerate(good([c[0], c[1], 0, 0]) * 2)}); call(e, 0x2D718)
    report('A1', [x[1] for x in e.log] == list(range(54, 66)) and block(e) == good([c[0], c[1], 0, 0]) * 2, f'reads {e.log[0]}..{e.log[-1]}; block {[hex(x) for x in block(e)[:6]]}')
    e = mk(); call(e, 0x2D92C, 2, c[3]); keep = block(e); r = call(e, 0x2D7E8)
    report('A2', keep == good([0, 0, c[3], 0]) * 2 and r == 0 and block(e) == keep, f'{[hex(x) for x in keep[:6]]} twice; check returns {r}')
    e = mk([c[0], 0, 0, 0]); W(e, 0x7204, 0x1234); r1 = call(e, 0x2D7E8); b1 = block(e)
    e = mk([c[0], 0, 0, 0]); W(e, 0x7210, 0x1234); r2 = call(e, 0x2D7E8); b2 = block(e)
    e = mk([c[0], 0, 0, 0]); W(e, 0x7204, 1); W(e, 0x7210, 2); r3 = call(e, 0x2D7E8); b3 = block(e); g = good([c[0], 0, 0, 0]) * 2
    report('A3', b1 == g and b2 == g and b3 == good([0] * 4) * 2 and (r1, r2, r3) == (0, 0, 1), f'returns {(r1, r2, r3)}')

    ok = [call(mk(), 0x2DFE6, x) for x in [0] + c + [0x1234] + [CODE(n) for n in off if CODE(n) not in {CODE(k) for k in P}]]
    report('B1', ok == [0] + [0] * 6 + [1] * (len(ok) - 7), f'1 = refused; {ok.count(1)} refused: 0x1234 and {len(ok) - 8} switched-off codes')
    e = mk(); seq = []
    for n in (P[0], P[1], P[0], P[2], P[3], P[4]): call(e, 0xA3AC8, n); seq.append([hex(x) for x in slots(e)])
    report('B2', slots(e) == c[:4] and seq[2] == seq[1], f'{seq[-1]}')

    def upd(new, cnt, word, keepv, mode=0):
        e = mk(keepv); [pair(e, 0x3800 + 4 * i, v) for i, v in enumerate(new)]; B(e, 0x36F4, mode); W(e, 0x36BE, word)
        e.stub(0x9DE3C, r0=1 if cnt else 0); call(e, 0xA1200); return block(e)[:4], slots(e)
    u = {'new code': upd([c[0], 0, 0, 0], 0, 0, [0] * 4), 'stays': upd([c[0], 0, 0, 0], 0, 0, [c[0], 0, 0, 0]), 'three good drives': upd([c[0], 0, 0, 0], 1, 0, [c[0], 0, 0, 0]),
         'cleared by tool, 0x4055': upd([0] * 4, 0, 0x4055, [c[0], 0, 0, 0]), 'three good, 0x4055': upd([c[0], 0, 0, 0], 1, 0x4055, [c[0], 0, 0, 0])}
    n0 = [0] * 4; k0 = [c[0], 0, 0, 0]
    report('B3', u['new code'][0] == k0 and u['stays'] == (k0, k0) and u['three good drives'] == (n0, n0) and u['cleared by tool, 0x4055'][0] == k0 and u['three good, 0x4055'][0] == k0, str(u))
    e = mk([c[0], 0, c[2], 0]); B(e, 0xAF53, 0); n = call(e, 0x99AB8, A(0xB2CE)); out = [w(e, 0xB2CE + 2 * i) for i in range(2)]
    report('C1', n == 2 and out == [c[0], c[2]] and b'\xE2\x4A' == C[0x99A34:0x99A36], f'count {n}, codes {[hex(x) for x in out]}; reply byte 0x{C[0x99A35]:02X}')

    # D1: 0x02D7BC once a pass at key-off
    def save(e, n=400):
        B(e, 0x8E98, 1); W(e, 0x8E9E, 100); T_ = 0
        e.write(A(0x4130), 4, T.f2b(12.5)); B(e, 0x6C48, 0); B(e, 0x8E9B, 5); B(e, 0x8E9A, 7); B(e, 0x7232, 1); e.write(A(0x3150), 2, 0x00FF); e.stub(0xDCE4, r0=0)
        for T_ in range(1, n + 1):
            call(e, 0x2D7BC)
            if b(e, 0x722F) == 1: break
        return T_
    e = mk([c[0], c[1], 0, 0], chip={54 + i: v for i, v in enumerate(good([0] * 4) * 2)}); n = save(e); wr = [x for x in e.log if x[0] == 'w']
    same = [e.chip.get(54 + i) for i in range(12)] == block(e)
    e2 = mk([c[0], 0, 0, 0], chip={54 + i: v for i, v in enumerate(good([c[0], 0, 0, 0]) * 2)}); n2 = save(e2); wr2 = [x for x in e2.log if x[0] == 'w']
    report('D1', same and wr and not wr2 and {x[1] for x in wr} <= set(range(54, 66)), f'changed: {n} passes, {len(wr)} writes at {sorted({x[1] for x in wr})}, chip = block {same}; unchanged: {n2} passes, {len(wr2)} writes')
    print('ALL PASS' if not FAILS else f'FAILED: {FAILS}'); return bool(FAILS)


if __name__ == '__main__':
    sys.exit(main())
