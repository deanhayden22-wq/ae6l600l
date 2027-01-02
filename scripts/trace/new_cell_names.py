#!/usr/bin/env python3
"""Plan row 916, item 1117: the writers named in the cell labels of items 800 to 836 (tandem line) against the code.

    python3 scripts/trace/cell_writers.py --save F          stores and loads of every function (3 to 6 minutes)
    python3 scripts/trace/new_cell_names.py F [LABELS]      LABELS = git revision that holds the label file

  W1  a writer that is named and that the code does not show
  W2  a list that looks complete ("Written by A, B.") but other functions store to the cell too; sorted by how the store reaches it:
      through a list of pointers in ROM, or at an address the code builds itself"""
import collections, json, os, re, struct, subprocess, sys
H = os.path.dirname(os.path.abspath(__file__)); sys.path[:0] = [H, os.path.join(H, '..'), os.path.join(H, '..', 'mapping')]
import cell_writers as CW
R_ = os.path.join(H, '..', '..'); REV = sys.argv[2] if len(sys.argv) > 2 else 'origin/tandem-cruise-sensor-helper-cells-2027-01-02'
rd, ws, wr = ({int(k, 16): {e for e, _ in v} for k, v in d.items()} for d in json.load(open(sys.argv[1])))
rec = json.loads(subprocess.run(['git', '-C', R_, 'show', REV + ':disassembly/maps/decoded_labels.json'], capture_output=True, text=True, check=True).stdout)['records']
rom = open(os.path.join(R_, 'rom', 'AE5L600L 20g rev 20.19c.bin'), 'rb').read(); PT = collections.defaultdict(list)
for o in range(0x97000, 0x9B000, 4):
    v = struct.unpack('>I', rom[o:o + 4])[0]
    if 0xFFFF2000 <= v < 0xFFFFC000: PT[v & 0xFFFF].append(o)
new = [r for r in rec if r['address'].startswith('0xFFFF') and 800 <= (r.get('item') or 0) <= 836 and 'Written by' in r['comment']]
bad, short = [], []
for r in new:
    x = int(r['address'], 16) & 0xFFFF; t = r['comment'].split('Written by', 1)[1]; A = [int(q, 16) for q in re.findall(r'0x(0[0-9A-F]{5})', t.split('(item')[0])]
    st, ru = ws.get(x, set()), wr.get(x, set()); near = set()
    for a in A:
        f = CW.fn(a) or a; n = {f} | CW.CALL.get(f, set()) | CW.CALR[f]
        if not n & (st | ru): bad.append((r, a))
        near |= {f} | CW.CALL.get(f, set())
    if ' more' in t: continue
    o = sorted(st - near) if not PT.get(x) else sorted((st | ru) - near)
    if o or PT.get(x): short.append((r, A, o, PT.get(x)))
print('%d cell labels of items 800 to 836 name their writers' % len(new))
print('W1  named writer not seen in the code: %d' % len(bad))
for r, a in bad: print('      %s %-40s %06X' % (r['address'][6:], r['name'], a))
p = [s for s in short if s[3]]; q = [s for s in short if not s[3]]
print('W2  reached through a list of pointers in ROM: %d cells, other writers seen for %d' % (len(p), sum(bool(s[2]) for s in p)))
for r, A, o, k in p: print('      %s %-44s named %-20s also %-34s pointer at %05X' % (r['address'][6:], r['name'][:44], ' '.join('%05X' % a for a in A), ' '.join('%05X' % a for a in o[:5]) or '-', k[0]))
print('    other lists that leave out a store at a known address: %d' % len(q))
for r, A, o, k in q: print('      %s %-44s named %-20s also %s' % (r['address'][6:], r['name'][:44], ' '.join('%05X' % a for a in A), ' '.join('%05X' % a for a in o[:5])))
v = [r for r in new if re.match(r'(u8|u16|u32|s16|s8|f32|u\w+ pair|s\w+ pair|f32 pair)?:? ?(Kept: )?(The same|1 = (it did|the same)|Same )', r['comment'])]
print('W3  comments that only make sense next to the cell before them ("The same for ...", "1 = it did"): %d' % len(v))
for r in v[:12]: print('      %s %-40s %s' % (r['address'][6:], r['name'][:40], r['comment'][:110]))
