#!/usr/bin/env python3
"""Plan row 954, item 1153: is a sentence that tonight's blind readings corrected still standing somewhere else?

Each entry: what was corrected, the words of the old statement (a pattern over one line), and the item that corrected it.  All pages, traces and labels are
searched.  A line that names the correcting item, or that belongs to that item's own trace or entry, is not a leftover.

    python3 scripts/trace/copies_of_corrections.py"""
import glob, json, os, re, sys
H = os.path.dirname(os.path.abspath(__file__)); os.chdir(os.path.join(H, '..', '..'))
OLD = [
 ('0x02E968 writes the kept block', r'writes the kept block step by step', 1147),
 ('over 800 rpm ends the restart mark', r'cranking, ends it', 1147),
 ('the last start is remembered by coolant only', r'(2 to 60 s since|2 s at 50 C and up, 60 s at 40 C and down|off for 63\.\.1875 passes)', 1147),
 ('[7C20] over load 5.0 and 301 km/h', r'over 301 km/h|over load 5\.0', 1148),
 ('[7AC0] = 1.0 after a cut', r'\[7AC0\] = 1\.0 after', 1148),
 ('[7BDC] is 0.95 or 1.05', r'target, 0\.95 or 1\.05|from 1\.05 to 0\.95(?! and then)', 1148),
 ('after-start fuel always gone in 33 to 40 s', r'gone before 40 s|0 after about 33 s', 1148),
 ('retard request [803C]: log it', r'NOT established:\*\* that frame .0x421', 1149),
 ('idle balance after 5 s of idling', r'within 300 of target, coolant >= 75, for 5 s', 1149),
 ('idle regulator every 8 ms', r'[Ee]very 8 ms,? (only while idle|the regulator)', 1150),
 ('wipe upward only with IAM 0.35', r'same limits hold upward \(\+3\.8\);', 1150),
 ('closed stop from the plate down', r"starts at the plate's place|from the plate down by 0\.4", 1150),
 ('[366E] = key-off unfinished', r'key_off_unfinished', 1151),
 ('[8DF0] = fan on', r'0xFFFF8DF0L?, "fan_on|`0x0D93[23]C` \| Radiator Fan.*sets `\[8DF0\]` \|', 1151),
 ('P0137 / P0140 off in stock', r'P01(37|40)[^.|]{0,40}off in stock too', 1144),
 ('front sensor delay table taken off', r'0x0ABED0[^.]{0,60}(taken off|subtracted|less the)', 1145)]
files = [p for g in ('docs/**/*.md', 'disassembly/analysis/*.txt', 'disassembly/maps/decoded_labels.json', 'disassembly/ghidra/ImportAE5L600L.java') for p in glob.glob(g, recursive=True)]
OWN = re.compile(r'(blind_\w+|unrun_last|copies_of_corrections|read_points)_trace')
texts = {p: open(p, encoding='utf-8', errors='replace').read().split('\n') for p in files if not OWN.search(p)}
bad = 0
for what, pat, item in OLD:
    rx, hit, marked = re.compile(pat), [], 0
    for p, L in texts.items():
        sec = None
        for n, l in enumerate(L, 1):
            if p.endswith('corrections.md') and (m := re.match(r'## (\d+)\.', l)): sec = int(m[1])
            if not rx.search(l): continue
            near = ' '.join(L[max(0, n - 4):n + 4])
            if sec and sec >= 1139 or re.search(r'item (11[3-5]\d)', near) or 'docs/analysis-plan.md' == p: marked += 1
            else: hit.append(f'{p}:{n}')
    bad += len(hit); print('clean' if not hit else 'LEFT ', f'{what} (item {item}): {len(hit)} left, {marked} marked as corrected', *hit[:4])
print(len(texts), 'files searched;', 'nothing left' if not bad else f'{bad} left'); sys.exit(bad > 0)
