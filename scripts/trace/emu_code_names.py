"""Code names older than the function programme (corrections item 431).
Byte checks of the groups that can be checked by rule, and the short functions run with every input that matters."""
import json, re, struct, sys
sys.path[:0] = ['scripts', 'scripts/trace']
from emu_torque_self_tests import A, BINS, C, mk
import emu_requested_torque as T
bad = 0
def ok(c, t):
    global bad
    print(('PASS ' if c else 'FAIL ') + t); bad += not c
IMP = open('disassembly/ghidra/ImportAE5L600L.java').read()
lab = {int(a, 16): n for a, n in re.findall(r'labelComment\(\s*(0x[0-9A-Fa-f]+)L?\s*,\s*"([^"]+)"', IMP)}
F = {int(f['entry'], 16): int(f['end'], 16) for f in json.load(open('disassembly/maps/function_census.json'))['functions']}
rec = {int(r['address'], 16): r for r in json.load(open('disassembly/maps/decoded_labels.json'))['records'] if r['item'] == 431}
for path in ('rom/ae5l600l.bin', 'rom/AE5L600L 20g rev 20.19c.bin', 'rom/AE5L600L 20g rev 20.19e.bin'):
    d = open(path, 'rb').read(); b = path.split('/')[-1]
    L = lambda a: struct.unpack('>I', d[a:a+4])[0]
    W = lambda a: struct.unpack('>H', d[a:a+2])[0]
    vec = {}
    for i in range((0x100000 - 0xFFC50) // 4): vec.setdefault(L(0xFFC50 + 4 * i), []).append(i)
    want = {'IRQ%d' % i: 64 + i for i in range(8)} | {'ATU_ITV': 80, 'CMT_CMI0': 172, 'ADI0': 176, 'WDT': 204}
    ok(all(want[n[4:]] in vec.get(a, []) for a, n in lab.items() if n[4:] in want and n.startswith('ISR_')), f'{b}: 12 interrupt names stand on their vector')
    sl = [(a, int(n[14:])) for a, n in lab.items() if re.match(r'stubpool_slot_\d+$', n)]
    ok(len(sl) == 53 and all(a == 0xE5EC + 4 * i for a, i in sl), f'{b}: 53 pool slot names have the right number')
    z = [a for a, n in lab.items() if n.startswith('return_0_stub')]
    ok(all({W(a), W(a+2)} == {0x000B, 0xE000} for a in z), f'{b}: {len(z)} return-0 names are rts with mov #0,r0')
    k = w = 0
    for a, n in lab.items():
        m = re.match(r'cal_([PU][0-9A-F]{4})_', n)
        if m and 0x9A770 <= a < 0x9A834:
            k += 1; x = W(0x9A834 + 20 * (a - 0x9A770) + 4)
            code = 'PCBU'[x >> 14] + '%04X' % (x & 0x3FFF)
            w += code != m[1]
    ok(k == 151 and w == 0, f'{b}: {k} fault code switch names agree with the code in the record table, {w} differ')
    e = [a for a, r in rec.items() if r['name'].startswith('empty_fn')]
    ok(all(W(a) == 0x000B and W(a+2) == 9 for a in e), f'{b}: {len(e)} empty functions are rts, nop')
    jumps = {0x85AC: 0x8948, 0x3605E: 0x3643A, 0x36C3C: 0x36C48, 0x39528: 0x39668, 0x3A222: 0x3A230, 0x662D0: 0x665C0, 0xC36C: 0xC374, 0xC370: 0xC3DA}
    def bra(a):
        o = W(a); s = o & 0xFFF; s -= 0x1000 * (s > 0x7FF); return o >> 12 == 0xA and a + 4 + 2 * s
    ok(all(bra(a) == t for a, t in jumps.items()), f'{b}: {len(jumps)} jumps go where the name says')
mid = [a for a, r in rec.items() if r['name'].startswith('mid_')]
ok(all(a not in F and any(s < a < e for s, e in F.items()) for a in mid), f'{len(mid)} names "mid_": inside a function and not its first instruction')
ok(all(a in F for a, r in rec.items() if r['kind'] == 'function'), 'every function name stands on a function start')
for path in ('rom/ae5l600l.bin', 'rom/AE5L600L 20g rev 20.19c.bin'):
    d = open(path, 'rb').read(); b = path.split('/')[-1]; e = mk(d)
    def rb(f, cell, vals, fn):
        for v in vals:
            e.steps = 0; e.write(0xFFFF0000 + cell, 1, v); e.call(f, regs={4: 0})
            if (e.R[0] & 0xFF) != fn(v): return False
        return True
    ok(all(rb(f, c, (0, 1, 2, 255), lambda v: int(v == 1)) for f, c in ((0x281CC, 0x96A0), (0x23E48, 0x67FC), (0x2F8EA, 0x726C), (0x584BE, 0xAE08), (0x584C8, 0xAE09))), f'{b}: five "is 1" readers')
    ok(rb(0x5D1DA, 0x8F0B, (0, 7, 255), lambda v: v) and rb(0x29AD0, 0x9737, (0, 1, 9), lambda v: 2 * (v != 0)) and rb(0x5D1FE, 0xAF73, (0, 9, 200), lambda v: v), f'{b}: three byte readers')
    def run(f, **r):
        e.steps = 0; e.call(f, regs={int(k[1:]): v for k, v in r.items()}); return e.R[0] & 0xFFFFFFFF
    ok(all(run(0x117E8, r4=c, r5=0xFFFFD000) == 0xFFFFD000 + 0x800 * (c != 0) for c in (0, 1, 2)), f'{b}: 0x0117E8 adds 0x800 for the second CAN unit')
    ops = [0x08000000, 0x03000000, 0x04000000, 0x01000000, 0]
    ok(all(run(0x6B5A, r4=o, r5=a, r6=0x1234) == 0x10000000 + ops[o] + (a << 16) + 0x1234 for o in range(5) for a in (0, 5, 0x3FF)), f'{b}: 0x006B5A composes the memory chip command')
    def st(f, cell, start, r4=0):
        e.write(0xFFFF0000 + cell, 1, start); run(f, r4=r4); return e.read(0xFFFF0000 + cell, 1)
    ok(st(0x9ED44, 0xAF3D, 0) == 1 and st(0x8C31E, 0xA827, 0) == 2 and st(0x5E76E, 0x36BE, 0, 0x5A) == 0x5A, f'{b}: three byte setters')
    e.write(0xFFFF8274, 2, 77); run(0x45EEA); ok(e.read(0xFFFF8274, 2) == 0, f'{b}: 0x045EEA clears [8274]')
    run(0x5E774, r4=200); ok(T.b2f(e.read(0xFFFF8F04, 4)) == 200.0, f'{b}: 0x05E774 stores r4 as a float')
print('ALL PASS' if not bad else f'{bad} FAIL'); sys.exit(bool(bad))
