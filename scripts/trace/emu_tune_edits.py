"""Item 436 (plan row 246): does each table the tune changed reach the engine?

Every table and axis that differs between stock and 20.19c is put back to stock, one at a time, in a copy of the
20.19c image; the function that reads it runs on both images with the same inputs, and the RAM results are compared.
  E1  which edits change a result, which do not
  E2  the list of edits without effect in docs/tune-edits.md is exactly the expected one
  E3  full pedal: boost target and wastegate duty by gear (350 torque limit in gears 4-6)
  E4  wastegate duty cells above the 80 % cap; no plate cell above the maximum table
  E5  changed bytes that belong to no table
"""
import bisect, os, random, sys
from multiprocessing import Pool
R_ = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(R_, 'scripts', 'trace'), os.path.join(R_, 'scripts'), os.path.join(R_, 'scripts', 'mapping')]
import constant_uses as CU, definition_tables as T, table_probe as TP
rd = lambda p: open(os.path.join(R_, 'rom', p), 'rb').read()
S, C, E = rd('ae5l600l.bin'), T.C, rd('AE5L600L 20g rev 20.19e.bin')
F = T.P.T.f2b
DEFS = {t.address: t for t in T.defs.load().tables if t.address}
W = {'float': 4, 'uint16': 2, 'int16': 2, 'uint8': 1, 'int8': 1}
FL = [0, 1]
LEARN = {0x8294: [89, 95, 110, 130, 60000], 0x3234: [1.], 0x8258: [7.], 0x8298: [5], 0x3270: [-14.5, -12., -11.5, -3., -.3]}
CALM = {0x8233: [0], 0x829E: [1], 0x7D18: [0], 0x3244: [1], 0x829C: [1], 0x82AA: [5], 0x81BA: [0]}
ADV = {0x7BE2: [1], 0x7BE1: [1], 0x7BE0: [1], 0x81BA: [0], 0x80C0: [255]}
RPM, LOAD = [500., 700., 800., 900., 1000., 1200., 1500., 2000., 2500., 3000., 5000., 6400., 6600., 6800., 7000.], [.7, .74, .76, .8, .85, .9, .94, .96, 1.2, 2.9, 3., 3.2, 3.4, 3.9]
# functions that get load or speed in a register, or need a rare state: (function, cells, float arguments)
AIMED = {
    0xCC4A0: (0x3A684, {0x62E4: [.8505, .852, .8499], 0x6254: [0], 0x726C: [0], 0x65F6: [0]}, []),
    0xD2CF4: (0x42F48, {0x3234: [.599, .6005, .61], **ADV}, []),
    0xD2CD8: (0x42F48, {0x3234: [.8], 0x8258: [7.], 0x8260: [2.], 0x80B8: [2.9, 9.], **ADV}, []),
    0xD38A0: (0x42F48, {0x3234: [1.], 0x8258: [7.], 0x8260: [7.], 0x80B8: [0., 2.], 0x6364: [20., 50.], **ADV}, []),
    0xD2DAC: (0x4578C, {0x824B: FL, 0x824C: FL}, [RPM]),
    0xD2DA4: (0x456E0, {0x824A: FL}, [LOAD]),
    0xD2F7C: (0x46A4A, {0x63F8: LOAD, 0x82AF: FL, 0x82B0: FL}, [LOAD, RPM + LOAD]),
    0xD2EBC: (0x45F9A, {0x6624: RPM, 0x8287: FL, 0x8288: FL}, [RPM, RPM]),
    0xD2ECC: (0x45F9A, {0x63F8: LOAD, 0x8289: FL, 0x828A: FL}, [LOAD, LOAD]),
    0xD29EE: (0x463BA, {**LEARN, **CALM}, []), 0xD2F48: (0x463BA, {**LEARN, **CALM}, []), 0xD2F4C: (0x463BA, LEARN, []),
    0xD29DE: (0x4438C, {0x8224: [69, 75, 100, 130], 0x81F0: [-1.4, -2.8], 0x3234: [1.], 0x8258: [7.], 0x61F4: [0], 0x7E76: [0], 0x7F10: [1.], 0x824A: [0], 0x824B: [0], 0x824C: [0], 0x970E: [0], 0x9718: [0]}, []),
}
for a in (0xCC500, 0xCC504, 0xCC50C, 0xCC514):
    AIMED[a] = (0x3B668, {0x6624: [6640., 6655., 6670., 6690.], 0x65FC: [60.], 0x7CB8: FL, 0x7CB9: FL, 0x7CBA: FL, 0x8EDC: [0], 0x620C: [900.]}, [])
IN_CODE = {0x357C8: 0x355B8, 0x14004: 0x13D58, 0x20384: 0x1FE46, 0x35FFC: 0x35F48, 0xAAE20: 0x1FE46}
RUN = {0x6254: 0, 0x726C: 0, 0x65F6: 0}
FORCED = {0xCC16C: {0x3234: F(.42)}, 0xCC4A4: {0x7C30: F(1.15), **RUN}, 0xCD118: RUN, 0xCD14C: RUN}
# read and different in the emulator, but the result goes nowhere (docs/tables-without-effect.md, item 417)
USELESS = {0xCED50, 0xCD165, 0xD6F74, 0xF9C60, 0xF9EE0, 0xF98A0, 0xD2D38, 0xD2D40, 0xCC1D8, 0xCC1F4, 0xCC204, 0xCC180, 0xCBC5A, 0xCC178, 0xCC174}
NOTHING = USELESS | {0xD0244, 0xD0404, 0xD05C4, 0xD1740, 0xD5454, 0xF8954, 0xCC50C, 0xCC4A0, 0xD2CF4, 0xC3BB0}


def cells(t):
    out = []
    for o in [t] + list(t.axes):
        if getattr(o, 'address', None):
            v = o.read_raw(C)
            out.append((o.address, len(T.flat(v if isinstance(v, list) else [v])) * W[o.scaling.storagetype]))
    return out


def aimed(fn, img, seed, want, fr):
    e = TP.P(img)
    e.init[:] = b'\x01' * len(e.init)
    e.out = {}
    e.setup(seed, fn)
    r = random.Random(seed * 7 + 1)
    e.force = {0xFFFF0000 + c: (F(r.choice(v)) if isinstance(v[0], float) else r.choice(v)) for c, v in want.items()}
    for s in set(TP.OKCHK) | set(TP.STUB0) | {0x29858}:
        e.stub(s, r0=0)
    e.call(fn, regs={4: 1, 5: 1, 6: 0, 7: 0}, fregs={i + 4: r.choice(v) for i, v in enumerate(fr)}, max_steps=20000)
    return dict(out={a: v for a, v in e.out.items() if a < TP.STACK}, ret=0, end=1)


def job(j):
    a, fns, img = j
    n = 0
    for f in fns:
        for s in range(1500 if a in AIMED or a in FORCED else 400):
            if a in AIMED:
                x, y = (aimed(f, i, s, *AIMED[a][1:]) for i in (C, img))
            else:
                fo = {0xFFFF0000 + c: v for c, v in FORCED.get(a, {}).items()} if s % 2 else None
                x, y = T.P.run(f, s, force=fo, steps=20000), T.P.run(f, s, force=fo, img=img, steps=20000)
            n += x['out'] != y['out'] or bool(x['end'] and y['end'] and x['ret'] != y['ret'])
            if n > 1:
                return a, n
    return a, n


def ip(ax, v, x):
    if x <= ax[0]:
        return v[0]
    if x >= ax[-1]:
        return v[-1]
    i = bisect.bisect_right(ax, x) - 1
    return v[i] + (v[i + 1] - v[i]) * (x - ax[i]) / (ax[i + 1] - ax[i])


def ip2(a, img, x, y):
    ax, ay = [q.read(img) for q in DEFS[a].axes]
    return ip(ay, [ip(ax, r, x) for r in DEFS[a].read(img)], y)


def main():
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text)
    rec, uses, jobs, codes, patch = T.records(), CU.collect(0x4000, 0xC0000), [], 0, 0
    changed, covered = [], set()
    for t in DEFS.values():
        try:
            ps = cells(t)
        except Exception:
            codes += 'Diagnostic Trouble' in t.category and S[t.address] != C[t.address]
            continue
        for a, n in ps:
            covered |= set(range(a, a + n))
        if all(S[a:a + n] == C[a:a + n] for a, n in ps):
            continue
        if 'Diagnostic Trouble' in t.category:
            codes += 1
            continue
        if t.address >= 0xF1000 and t.address < 0xF1100:
            patch += 1
            continue
        changed.append(t.address)
        im = bytearray(C)
        for a, n in ps:
            im[a:a + n] = S[a:a + n]
        if t.address in AIMED:
            fns = {AIMED[t.address][0]}
        elif t.address in IN_CODE:
            fns = {IN_CODE[t.address]}
        elif t.address in rec:
            fns = {f for r, fs in rec[t.address] for f in fs}
        else:
            fns = {k[0] for b in range(t.address, t.address + ps[0][1]) for k in uses.get(b, {})}
        jobs.append((t.address, sorted(fns), bytes(im)))
    with Pool(8) as p:
        res = dict(p.imap_unordered(job, jobs))
    dead = {a for a in changed if not res[a]} | (USELESS & set(changed))
    report('E1', dead == NOTHING, f'{len(changed)} changed tables and numbers (and {codes} code switches, {patch} launch values): {len(changed) - len(dead)} have an effect, {len(dead)} have none; '
           f'unexpected: {[hex(a) for a in sorted(dead ^ NOTHING)]}')
    doc = open(os.path.join(R_, 'docs', 'tune-edits.md')).read()
    part = doc.split('## Edits without effect')[1].split('\n## ')[0]
    import re
    listed = {int(x, 16) for x in re.findall(r'`0x0([0-9A-F]{5})`', '\n'.join(l.split('|')[1] + l.split('|')[2] for l in part.split('\n') if l.startswith('| ') and '0x' in l))}
    report('E2', listed == NOTHING, f'docs/tune-edits.md lists exactly these; difference {[hex(a) for a in sorted(listed ^ NOTHING)]}')
    for name, img in (('stock', S), ('20.19c', C), ('20.19e', E)):
        rows = []
        for r in range(2000, 6001, 400):
            q = ip2(0xF99E0, img, 100, r)
            lim = [ip2(0xF9788, img, r, g) for g in (3, 4)]
            rows.append([r] + [round(ip2(a, img, min(q, l), r), 1) for a in (0xC1340, 0xC1150) for l in lim])
        diff = [x for x in rows if x[1] != x[2] or x[3] != x[4]]
        report('E3', bool(diff) == (name != 'stock'), f'{name} full pedal, rpm / boost target in gears 1-3 and 4-6 / first duty in 1-3 and 4-6: {rows}')
    over = [sum(x > 80 for x in T.flat(DEFS[0xC0F58].read(i))) for i in (C, E)]
    top = [max(T.flat(DEFS[0xC1150].read(i))) for i in (C, E)]
    plate = max(ip2(a, C, q / 200, r) - ip2(0xF9504, C, q / 200, r) for a in (0xF9004, 0xF9284) for r in range(800, 6801, 200) for q in range(201))
    report('E4', over == [75, 75] and max(top) <= 80 and plate <= 1e-6, f'duty cells above 80 in "Max Wastegate Duty": {over} of 195; highest "Initial" cell {top}; plate above the maximum table {plate:.3f}')
    rest = [i for i in range(0xA0000, 0x100000) if S[i] != C[i] and i not in covered and not 0xF1000 <= i < 0xF1058 and i < 0xFFB00]
    import json; known = [(0xC009E, 0xC009F), (0xD29C4, 0xD29C5)] + [(int(q['start'], 16), int(q['end'], 16)) for q in json.load(open(os.path.join(R_, 'docs/allocation.json')))['rom'] if q.get('kind') == 'undefined-cal-edit']
    report('E5', all(any(x <= i <= y for x, y in known) for i in rest), f'changed bytes outside every table (launch patch and checksums left out): {[hex(i) for i in rest]}')
    print('ALL PASS 7' if not bad else 'FAIL')


if __name__ == '__main__':
    main()
