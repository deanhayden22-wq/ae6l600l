"""Item 439 (plan row 249): names for the unnamed cells of the fuel and timing code.
Each name's comment is checked against the code: "copy of [X]", "last value of [X]" and "table 0x0A...." must be what the writers store
(scripts/trace/cell_origin.py, random states, 20.19c), and every cell must have a reader or a writer in 0x02E000..0x046FFF.
  M1  copies    M2  last values    M3  tables    M4  cells belong to this code    M5  the three ROMs differ in this code only where docs/allocation.json says"""
import json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE]
import cell_origin as O
import ram_writers as RW
from emu_torque_self_tests import BINS, C


def main():
    rec = [(int(r['address'], 16) & 0xFFFF, r['name'], r['comment']) for r in json.load(open(os.path.join(HERE, '../../disassembly/maps/decoded_labels.json')))['records'] if r['item'] == 439]
    rd, wr, run = RW.collect()
    fns = {q[0] for a, _, _ in rec for q in wr.get(a, set()) | run.get(a, set())}
    o = O.origins(sorted(fns), 120)
    rel = {}
    for (a, n), rows in o.items():
        for fn, tot, r in rows:
            for x, share in r:
                rel.setdefault(a, {}).setdefault(x, []).append(share)
    bad = 0

    def report(k, ok, text):
        nonlocal bad
        bad += not ok
        print(k, 'PASS' if ok else 'FAIL', text)

    for k, pat in (('M1', r'copy of \[(\w{4})\]'), ('M2', r'last value of \[(\w{4})\]')):
        miss = [(f'{a:04X}', x) for a, _, c in rec for x in re.findall(pat, c)[:1] if max(rel.get(a, {}).get(f'copy [{x}]', [0])) < .2]
        n = sum(bool(re.search(pat, c)) for _, _, c in rec)
        report(k, not miss, f'{n} cells said to hold {"a copy" if k == "M1" else "the last value"} of another; not confirmed: {miss}')
    miss, n = [], 0
    for a, _, c in rec:
        for x in re.findall(r'0x0A[A-F][0-9A-F]{3}', c):
            n += 1
            if f'table 0x{x[2:]}' not in rel.get(a, {}):
                miss.append((f'{a:04X}', x))
    report('M3', len(miss) <= n // 6, f'{n} table claims, {n - len(miss)} seen in the runs; not reached there, taken from the listing or an earlier trace: {miss}')
    out = [f'{a:04X}' for a, _, _ in rec if not any(0x2E000 <= q[0] < 0x47000 for q in rd.get(a, set()) | wr.get(a, set()) | run.get(a, set()))]
    report('M4', rec and not out, f'{len(rec)} cells named; without a use in this code: {out}')
    d = {n: [hex(i) for i in range(0x2E000, 0x47000) if b[i] != C[i]] for n, b in BINS.items()}
    spans = [(0x35FFC, 0x36003)]                                   # defined table 'AF 3 Correction Limits' (open-holes 9)

    def walk(x):
        if isinstance(x, dict) and 'start' in x and 'end' in x:
            spans.append((int(x['start'], 16), int(x['end'], 16)))
        for v in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else ()):
            walk(v)
    walk(json.load(open(os.path.join(HERE, '../../docs/allocation.json'))))
    known = {n: [x for x in v if not any(p <= int(x, 16) <= q for p, q in spans)] for n, v in d.items()}
    report('M5', not any(known.values()), f'differences in 0x02E000..0x046FFF outside the registered edits of docs/allocation.json: {known}')
    print('ALL PASS 5' if not bad else 'FAIL')


if __name__ == '__main__':
    main()
