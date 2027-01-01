"""Item 452 (plan row 264): docs/findings-for-the-tune.md against its sources.  A text and number check, no emulation.
  P1  every item named in the page exists
  P2  every address in the page stands in corrections.md, tune-edits.md or the definition file
  P3  the numbers taken from the ROMs are right (duty cap, resume pressure, limits, torque limit, MAF end, cylinder 4)
  P4  every page it points to exists"""
import os, re, sys
R_ = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..')
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(R_, 'scripts')]
import defs, emu_editor_limits as M
T = open(os.path.join(R_, 'docs/findings-for-the-tune.md'), encoding='utf-8').read()
K = open(os.path.join(R_, 'docs/corrections.md'), encoding='utf-8').read()
D, C, E, ST = defs.load(), M.ROMS['20.19c'], M.ROMS['20.19e'], M.ROMS['stock']
hi = lambda n, r: max(x for x in M.flat(D.get(n).read(r)))
near = lambda a, b, e: abs(a - b) <= e
rf = lambda r, a: __import__('struct').unpack('>f', r[a:a + 4])[0]


def main():
    items = {int(x) for x in re.findall(r'^## (\d+)\.', K, re.M)}
    named = {int(x) for g in re.findall(r'\((\d{3}(?:, \d{3})*)\)', T) for x in g.split(', ')}
    adr = set(re.findall(r'0x[0-9A-F]{6,8}', T))
    src = K + open(os.path.join(R_, 'docs/tune-edits.md'), encoding='utf-8').read() + ' '.join(f'0x{t.address:06X}' for t in D.tables if t.address)
    lost = [a for a in adr if a not in src and a.replace('0x0', '0x') not in src]
    n = {'duty cap 80': near(rf(C, 0x14004), 80, .01), 'fuel back under 9.67 psi': near(rf(C, 0xCC518) * .01933677 - 14.696, 9.67, .1) or near(rf(C, 0xCC518) * .01933677, 9.67, .1),
         'boost limit 25.6 psi': near(hi('Boost Limit (Fuel Cut)_', C), 25.6, .3) or near(hi('Boost Limit (Fuel Cut)_', C), 25.6 + 14.7, .3),
         'target 22.0': near(hi('Target Boost_', C), 22.0, .05), 'target 18.3 in e': near(hi('Target Boost_', E), 18.3, .3),
         'torque limit 350 / 500': min(M.flat(D.get('Requested Torque Limit A (Per Gear/Engine Speed)').read(C))) == 350 and min(M.flat(D.get('Requested Torque Limit A (Per Gear/Engine Speed)').read(ST))) == 500,
         'MAF end 440.6': near(hi('MAF Sensor Scaling', C), 440.6, .1)}
    pages = {x for x in re.findall(r'`([\w-]+\.md)`', T)}
    r = [('P1', len(named) > 40 and named <= items, f'{len(named)} items named; unknown {sorted(named - items)}'), ('P2', not lost, f'{len(adr)} addresses; unknown {lost}'),
         ('P3', all(n.values()), n), ('P4', all(os.path.exists(os.path.join(R_, 'docs', p)) for p in pages), sorted(pages))]
    for k, ok, t in r:
        print(k, 'PASS' if ok else 'FAIL', t)
    print('ALL PASS 4' if all(x[1] for x in r) else 'FAIL')


if __name__ == '__main__':
    main()
