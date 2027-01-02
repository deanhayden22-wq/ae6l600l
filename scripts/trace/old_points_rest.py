#!/usr/bin/env python3
"""Plan row 1249, item 1249: the old open points that name none of fuel, timing, boost, throttle and the like.

  The points of old_open_points.py --list left from traces before item 215, less those about method or the locks and less those item 1240 read.  They were read by eye; this counts how many of the RAM cells they ask about have got a meaning since.
  Q1  how many points, how many cells, how many of these cells have a record in decoded_labels.json, and how many of those a name that says more than who writes it      Q2  control: the same for the cells of items 444 to 449, which mostly got writer names only
"""
import glob, json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.join(H, '..', '..'); sys.path[:0] = [H]; os.chdir(R)
import old_open_points as P
OK = []
SKIP = re.compile(r'confirmed|immobil|anti-theft|access.?lock|artefact|lower bound|rounding|Inf/NaN|fdiv', re.I); KEY = re.compile(r'fuel|inject|pulse|timing|ignit|boost|duty|wastegate|throttle|pedal|torque|knock|AVCS|cam |load|lambda|AFR|idle|MAF|O2', re.I)


def say(n, ok, t): OK.append(ok); print(n, 'PASS' if ok else 'FAIL', t, flush=True)


def records(x):
    if isinstance(x, dict):
        if 'address' in x and 'name' in x: yield x
        for v in x.values(): yield from records(v)
    elif isinstance(x, list):
        for v in x: yield from records(v)


if __name__ == '__main__':
    I = {}
    for p in glob.glob('disassembly/analysis/*_trace.txt'): m = re.search(r'item (\d+)', open(p, errors='replace').read(1500)); I[os.path.basename(p)] = int(m.group(1)) if m else 0
    L = [q for f, q, b in P.groups()['left'] if I.get(f, 0) < 215 and not SKIP.search(q) and not KEY.search(q)]; C = {c.upper() for q in L for c in re.findall(r'\[(?:0x)?(?:FFFF)?([0-9A-Fa-f]{4})\]', q)}
    N = {r['address'].upper().replace('0XFFFF', ''): r for r in records(json.load(open('disassembly/maps/decoded_labels.json'))) if r.get('kind') == 'ram'}; real = lambda r: not re.search(r'_out_[0-9A-F]{4}$|^ram_', r['name'])
    have = [c for c in C if c in N]; good = [c for c in have if real(N[c])]; say('Q1', len(L) > 100, f'{len(L)} points ask about {len(C)} cells: {len(have)} have a record now, {len(good)} of them a name that says what they are'); print('     without a record: ' + ', '.join(sorted(C - set(have))))
    w = [r for r in N.values() if 444 <= int(r.get('item') or 0) <= 449]; g = sum(map(real, w)); say('Q2', g / len(w) < len(good) / len(have), f'cells of items 444 to 449: {g} of {len(w)} say what they are'); print('ALL PASS' if all(OK) else 'FAIL', len(OK)); sys.exit(not all(OK))
