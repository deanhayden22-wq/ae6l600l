"""Item 440 (plan row 250): short names for functions that had a trace but no name.
  N1  "[X] := number" in a comment: the function is run with random cells (engine stopped) and the cell must hold that number afterwards
  N2  every cell a comment names is reached by the function, a function it calls, or a pointer they load
  N3  the 24 interior entries of the shift routines shift by the count in their name
  N4  each named entry is an entry of the function census, and no name is used twice"""
import json, os, random, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, '..')]
import emu_requested_torque as T
import ram_writers as RW
from emu_torque_self_tests import C, mk

ITEM, M = 440, 0xFFFFFFFF
MAPS = os.path.join(HERE, '../../disassembly/maps/')
# not runnable here: they write SR or chip registers, or jump through the kernel
SKIP = {0x54A, 0x598, 0x19F0, 0xBF04, 0xDC58, 0x10950, 0xC76C}


def number(s):
    if s.startswith(('0x', '-0x')):
        return int(s, 16)
    return float(s) if '.' in s else int(s)


def run(a):
    out = []
    for seed in range(4):
        e = mk(C)
        rnd = random.Random(seed)
        for x in range(0xFFFF4000, 0xFFFFB800, 4):
            e.write(x, 4, T.f2b(rnd.uniform(0, 9)))
        e.write(0xFFFF65F6, 1, 1)
        e.write(0xFFFF65F8, 1, 0)
        for s in (0x317C, 0x3190, 0xBE81C, 0xBE82C):
            e.stub(s, r0=0)
        e.call(a, regs={4: 0, 5: 0, 6: 0}, max_steps=60000)
        out.append(e)
    return out


def same(e, cell, v):
    x = 0xFFFF0000 | cell
    if isinstance(v, float):
        return abs(T.b2f(e.read(x, 4)) - v) < 1e-6
    got = [e.read(x, 1)] + ([e.read(x, 2)] if not x & 1 else []) + ([e.read(x, 4)] if not x & 3 else [])
    return any(g == v & ((1 << 8 * n) - 1) for g, n in zip(got, (1, 2, 4)))


def shift(a):
    vals = (0x12345678, 0x89ABCDEF, 0xFFFFFFFF, 0x80000001, 0xC0F0A55A)
    r = []
    for v in vals:
        e = mk(C)
        e.call(a, regs={0: v, 1: 5}, max_steps=200)
        r.append(e.R[0] & M)
    return vals, r


def main():
    rec = [r for r in json.load(open(MAPS + 'decoded_labels.json'))['records'] if r['item'] == ITEM]
    fn = {int(f['entry'], 16): f for f in json.load(open(MAPS + 'function_census.json'))['functions']}
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text)

    n, miss, off = 0, [], []
    for r in rec:
        a = int(r['address'], 16)
        claims = re.findall(r'((?:\[[0-9A-F]{4}\](?:, | and | )?)+) := (-?0x[0-9A-F]+|-?\d+(?:\.\d+)?)(?![\w]|\.\d| when| /| or| with| while| \*)', r['comment'])
        if not claims or a in SKIP or ' when ' in r['comment'].split(' := ')[0]:
            continue
        try:
            es = run(a)
        except Exception as x:
            off.append((f'{a:06X}', str(x)[:40]))
            continue
        for cells, v in claims:
            for c in re.findall(r'\[([0-9A-F]{4})\]', cells):
                n += 1
                if not all(same(e, int(c, 16), number(v)) for e in es):
                    miss.append((f'{a:06X}', c, v))
    report('N1', n > 50 and not miss and not off, f'{n} stored numbers seen in the runs; wrong {miss}; not run {off}; left out {[hex(x) for x in sorted(SKIP)]}')

    miss, n = [], 0
    for r in rec:
        a = int(r['address'], 16)
        want = {int(c, 16) for c in re.findall(r'\[([0-9A-F]{4})\]', r['comment'])}
        if not want:
            continue
        near, todo, seen = set(), [(a, 0)], set()
        while todo:
            f, d = todo.pop()
            if f in seen or f not in fn:
                continue
            seen.add(f)
            _, out, args = RW.static(f)
            near |= {o[0] & 0xFFFF for o in out}
            end = int(fn[f]['end'], 16)
            for pc in range(f, end, 2):                       # pool words and longs
                w = C[pc] << 8 | C[pc + 1]
                if w >> 12 == 0xD:
                    p = (pc & ~3) + 4 + (w & 255) * 4
                    v = int.from_bytes(C[p:p + 4], 'big')
                    if v >> 16 == 0xFFFF:
                        near |= set(range((v & 0xFFFF) - 128, (v & 0xFFFF) + 129))
                if w >> 12 == 0x9:
                    p = pc + 4 + (w & 255) * 2
                    near |= {C[p] << 8 | C[p + 1]}
            if d < 2:
                todo += [(x[1], d + 1) for x in args if x[0] == 'to' and x[1]]
        for c in want:
            n += 1
            if c not in near:
                miss.append((f'{a:06X}', f'{c:04X}'))
    report('N2', not miss, f'{n} cells named in the comments are reached by the code; not found {miss}')

    n, miss = 0, []
    for r in rec:
        m = re.fullmatch(r'shift_(left|right_negative|right_logical)_tail_(\d+)', r['name'])
        if not m:
            continue
        n += 1
        k = int(m[2])
        vals, got = shift(int(r['address'], 16))
        for v, g in zip(vals, got):
            s = v - (1 << 32)
            want = v << k & M if m[1] == 'left' else v >> k if m[1] == 'right_logical' else s >> k & M
            if m[1] == 'right_negative' and not v >> 31:
                continue
            if g != want:
                miss.append((r['address'], hex(v), hex(g)))
    report('N3', n >= 23 and not miss, f'{n} shift entries; wrong {miss}')

    names = [r['name'] for r in rec]
    odd = [r['address'] for r in rec if int(r['address'], 16) not in fn]
    report('N4', len(set(names)) == len(names) and not odd, f'{len(rec)} names, all different; not in the census {odd}')
    print('ALL PASS 4' if not bad else 'FAIL')


if __name__ == '__main__':
    main()
