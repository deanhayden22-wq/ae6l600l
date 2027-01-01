"""Item 453 (plan row 265): the numbers and pointers in CLAUDE.md against the repo.  A text check, no emulation.
  M1  every script, page and map that CLAUDE.md names exists
  M2  every item number it cites exists in docs/corrections.md
  M3  the coverage numbers are those of the census and of decoded_labels.json
  M4  no RAM or ROM address in it is called by a name that was retired (names in backquotes against RetireStaleLabels.java), unless the text says so"""
import json, os, re, sys
R_ = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
rd = lambda p: open(os.path.join(R_, p), encoding='utf-8').read()
OLD = 'was|labelled|wrong|swapped|retract|contradict|inferred|stated|claim|proximity|read'


def main():
    T, K = rd('CLAUDE.md'), rd('docs/corrections.md')
    F = json.loads(rd('disassembly/maps/function_census.json'))['functions']
    J = json.loads(rd('disassembly/maps/decoded_labels.json'))['records']
    paths = {p for p in re.findall(r'`((?:docs|scripts|disassembly|definitions|logs|pipeline)/[\w./ -]+)`', T) if '<' not in p}
    lost = sorted(p for p in paths if not os.path.exists(os.path.join(R_, p)))
    have = {int(x) for x in re.findall(r'^## (\d+)\.', K, re.M)}
    cited = {int(x) for g in re.findall(r'items? ((?:\d+(?:, | and |[-–])?)+)', T) for x in re.findall(r'\d+', g) if 30 < int(x) < 1000}
    n = sum(f['insns'] for f in F)
    done = sum(f['insns'] * f.get('analysed_pct', 0) / 100 for f in F)
    c = {k: sum(r['kind'] == k for r in J) for k in ('function', 'ram', 'rom')}
    num = {'code reached': f'{n:,} instructions' in T, 'share analysed': f'{100 * done / n:.1f} % of' in T, 'functions': f'{len(F):,} functions' in T,
           '90 %': f"{sum(f.get('analysed_pct', 0) >= 90 for f in F):,} / {sum(not f.get('analysed_pct', 0) and not f.get('traced_pct', 0) for f in F):,} of" in T,
           'names, within 5 %': (lambda m: bool(m) and all(abs(int(a.replace(',', '')) - b) <= .05 * b + 20 for a, b in zip(m.groups(), (c['function'], c['ram'], c['rom']))))(
               re.search(r'\| ([\d,]+) functions, ([\d,]+) RAM cells, ([\d,]+) ROM', T))}
    gone = {m for m in re.findall(r'"([a-z]\w{7,})"', rd('disassembly/ghidra/RetireStaleLabels.java'))} - {r['name'] for r in J}
    P = [p for p in re.split(r'\n(?=- \*\*|\||\n)', T)]
    bad = sorted({w for p in P for w in re.findall(r'`(\w{8,})`', p) if w in gone and not re.search(OLD, p)})
    r = [('M1', len(paths) > 30 and not lost, f'{len(paths)} paths; missing {lost}'), ('M2', cited <= have, f'{len(cited)} items cited; unknown {sorted(cited - have)}'), ('M3', all(num.values()), num), ('M4', not bad, bad)]
    for k, ok, t in r:
        print(k, 'PASS' if ok else 'FAIL', t)
    print('ALL PASS 4' if all(x[1] for x in r) else 'FAIL')


if __name__ == '__main__':
    main()
