#!/usr/bin/env python3
"""Row 210: what each of the 848 standard logger ids (table 0x06423C) sends. --write makes docs/ssm-ids.md from the same measurement."""
import re, struct, sys
sys.path[:0] = ['scripts/trace', 'scripts']
from emu_torque_self_tests import A, BINS, C, mk
OK = []
def report(n, ok, s): OK.append(bool(ok)); print(n, 'PASS' if ok else 'FAIL', s, flush=True)
g = lambda a, R=C: int.from_bytes(R[a:a + 4], 'big')
T = [g(0x6423C + 4 * i) for i in range(848)]
EMPTY, THISDRIVE, STORED = (0x5D1D0, 0x5D1CA), 0x5DCAE, 0x5DCCE
def ram(a, n): return (a & 0xFFFFFFFF) >= 0xFFFF0000 and 0x2000 <= (a & 0xFFFF) < 0xB400
def run(i, cells=None, stub=True):
    """returns low byte, RAM cells read, conversions (bits, step, offset)"""
    e = mk(C); seen, conv, rd = [], [], e.read
    for (p, n), v in (cells or {}).items(): e.write(A(p), n, v)
    def f(a, n):
        if ram(a, n) and (a & 0xFFFF, n) not in seen: seen.append((a & 0xFFFF, n))
        return 0 if 0xFFFFC000 <= (a & 0xFFFFFFFF) else rd(a, n)
    e.read = f
    def h(bits, ret):
        def fn(m): conv.append((bits, m.fr(5), m.fr(6))); m.R[0] = ret
        return fn
    if stub: e.stub(0xBE5D8, fn=h(16, 0x1234)); e.stub(0xBE5A8, fn=h(8, 0x56))
    e.steps = 0; e.call(T[i], regs={4: i}, max_steps=20000); return e.R[0] & 0xFF, seen, conv
def measured(i, seen, c, o):
    """step and offset of cell against raw byte.  The conversion alone misleads where the routine changes the value first (0x009: cell - 1, 0x032: cell x 100), corrections item 572"""
    if not c or c[0] != 8 or len(seen) != 1 or seen[0][1] != 4: return c
    fb = lambda v: struct.unpack('>I', struct.pack('>f', v))[0]; send = lambda v: run(i, {seen[0]: fb(v)}, stub=False)[0]
    if abs(send(c[2] + 100.01 * c[1]) - 100) <= 1: return c
    def edge(raw):
        a, b = -1e4, 1e4
        for _ in range(60): m = (a + b) / 2; a, b = (m, b) if send(m) < raw else (a, m)
        return b
    x, y = edge(50), edge(200); return (8, round((y - x) / 150, 7), round(y - 200 * (y - x) / 150, 2) + 0.)
def bits(i):
    base, seen, _ = run(i); out = {}
    for p, n in seen:
        for v in (1, 2, 4, 8, 16, 32, 64, 128):
            x = run(i, {(p, 1): v})[0]
            if x != base: out[(x ^ base).bit_length() - 1 if bin(x ^ base).count('1') == 1 else hex(x ^ base)] = (f'{p:04X}', 'on' if x > base else 'inverted'); break
    return out
def scan():
    num, flag, const = [], [], []
    for i, t in enumerate(T):
        if t in EMPTY or t in (THISDRIVE, STORED): continue
        o, seen, conv = run(i)
        if not seen: const.append((i, run(i, stub=False)[0]))
        elif conv: num.append((i, seen, conv[0], o))
        elif len(seen) > 1 or (len(seen) == 1 and i in (0x69, 0x6A, 0x6E, 0xD5, 0xD6, 0x193)): flag.append((i, bits(i)))
        else: num.append((i, seen, None, o))
    return num, flag, const
def label():
    t = open('disassembly/ghidra/ImportAE5L600L.java').read()
    return {a[-4:].upper(): n for a, n in re.findall(r'labelComment\(0x(FFFF[0-9A-Fa-f]{4})L?, "([^"]+)"', t)}
def doc(num, flag, const):
    N = label(); nm = lambda c: N.get(c, '')
    L = ['# Standard logger ids of this ROM', '', 'Made by `scripts/trace/emu_ssm_ids.py --write` from the ROM code itself (corrections item 400). ROM 20.19c; same table in stock and 20.19e.', '',
         'A standard id (`paramid = 0x0000NN`) costs **one byte** of the log request per id. A RAM float costs four. Where both exist, the id is cheaper but coarser.', '',
         '**value = raw x step + offset**, in the unit of the RAM cell (pressures are in mmHg, so one step of 7.5 = 1 kPa). Two ids for one value = high byte and low byte: read the first with `databits = 16`.',
         'Cell names are project labels: a lead, not proof. The cell, step and offset are measured.', '', '## Numbers', '', '| Id | RAM cell | Project label | Step | Offset |', '|---|---|---|---|---|']
    for i, seen, c, o in num:
        c = measured(i, seen, c, o); cs = ' and '.join(f'`[{p:04X}]`' for p, n in seen); half = {0x12: ' (high byte)', 0x34: ' (low byte)'}.get(o, '') if c and c[0] == 16 else ''
        L.append(f'| `0x{i:03X}` | {cs}{half} | {", ".join(filter(None, (nm(f"{p:04X}") for p, n in seen)))} | ' + (f'{c[1]:.6g} | {c[2]:.6g} |' if c else 'raw byte | |'))
    L += ['', '## Switches: one id, up to eight bits', '', '"inverted" = the bit is 0 when the cell is 1.', '', '| Id | Bits |', '|---|---|']
    for i, b in flag: L.append(f'| `0x{i:03X}` | ' + ', '.join(f'bit {k}: `[{c}]`{" " + nm(c) if nm(c) else ""}{" (inverted)" if s == "inverted" else ""}' for k, (c, s) in sorted(b.items(), key=lambda x: str(x[0]))) + ' |')
    rng = lambda t: ', '.join(f'`0x{i:03X}`' for i in range(848) if T[i] == t)
    L += ['', '## Trouble codes, eight per id', '', f'This drive: {rng(THISDRIVE)}', '', f'Stored: {rng(STORED)}', '', '## Ids that always send the same byte', '', 'Of no use in a log. The value is what the ROM sends with all RAM at 0.', '',
          ', '.join(f'`0x{i:03X}` = {v}' for i, v in const), '', f'All other ids below `0x350` ({sum(t in EMPTY for t in T)} of 848) are empty.', '']
    return '\n'.join(L)
if __name__ == '__main__':
    num, flag, const = scan(); text = doc(num, flag, const)
    if '--write' in sys.argv: open('docs/ssm-ids.md', 'w').write(text); print('written'); sys.exit()
    report('I1', all(R[0x6423C:0x64F7C] == C[0x6423C:0x64F7C] and R[0x5D1CA:0x5E76A] == C[0x5D1CA:0x5E76A] for R in BINS.values()), 'id table and all routines the same in the three bins')
    n = (len(num), len(flag), len(const), sum(t in (THISDRIVE, STORED) for t in T), sum(t in EMPTY for t in T))
    report('I2', sum(n) == 848, f'848 ids = {n[0]} numbers, {n[1]} switch bytes, {n[2]} fixed, {n[3]} trouble-code bytes, {n[4]} empty')
    D = {i: (f'{s[0][0]:04X}', round(c[1], 4), round(c[2], 2)) for i, s, c, o in num if c}
    want = {0x08: ('4144', 1, -40), 0x0E: ('6624', .25, 0), 0x13: ('63C4', .01, 0), 0x1D: ('4042', .02, 0), 0x29: ('64D8', .3922, 0), 0xF9: ('3234', .0625, 0), 0x3D: ('9168', 1, -50), 0x30: ('5C98', .392, 0)}
    report('I3', all(D[k] == v for k, v in want.items()), f'channels already in the log come out as known: {len(want)} of {len(want)}')
    cheap = {k: D[k] for k in (0x1C, 0x3B, 0x3C, 0x3E, 0x3F, 0xD0, 0xFA)}
    report('I4', cheap[0xFA][0] == '8D4C' and cheap[0x3B][0] == '8354' and cheap[0xD0][0] == '7904', f'one-byte ids for values so far read as four-byte RAM: {cheap}')
    F = dict(flag); report('I5', F[0x121][7][0] == '65D0' and F[0x121][3][0] == '5FC4' and F[0x62][7][0] == '65AC' and F[0x196][7][0] == 'AD44', f'clutch, brake (0x121): {F[0x121]}; neutral, pedal released (0x062): {F[0x62]}; lamp (0x196): {F[0x196]}')
    try: same = open('docs/ssm-ids.md').read().split('## ')[1:] == text.split('## ')[1:]
    except OSError: same = False
    report('I6', same, 'docs/ssm-ids.md matches this measurement')
    print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
